/*
 * Regression tests for SDV-3, MLI-1, MLI-2, and VWC-1:
 *   sdv3  (SDV-3 + #634)  i386 tt_NtGetContextThread CFI unwind on stack-end fault + RtlCaptureContext hook in NtQueueApcThreadEx2
 *   mli1  (MLI-1)         host [stack] and hidden runtime ranges rejected by Read/WriteProcessMemory and NtRead/WriteVirtualMemory (x64 & i386 LAA)
 *   mli2  (MLI-2)         cross-process ReadProcessMemory rejects addresses above target user limit and target host [stack] with ERROR_PARTIAL_COPY (299)
 *   vwc1  (VWC-1)         cross-process write/delete/truncate blocked while SEC_IMAGE section/view, LOAD_LIBRARY_AS_DATAFILE, or LOAD_LIBRARY_AS_IMAGE_RESOURCE is active, allowed once unmapped
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifndef LOAD_LIBRARY_AS_IMAGE_RESOURCE
#define LOAD_LIBRARY_AS_IMAGE_RESOURCE 0x00000020u
#endif
#ifndef QUEUE_USER_APC_CALLBACK_DATA_CONTEXT
#define QUEUE_USER_APC_CALLBACK_DATA_CONTEXT 0x00010000u
#endif
#ifndef STATUS_CANNOT_DELETE
#define STATUS_CANNOT_DELETE ((LONG)0xC0000121L)
#endif

#define SEED 0xBADC0DEu
static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(" (err=%lu)\n", (unsigned long)GetLastError()); \
    } \
} while (0)

typedef LONG (NTAPI *nt_copy_t)(HANDLE, void *, void *, SIZE_T, SIZE_T *);
typedef LONG (NTAPI *nt_get_ctx_t)(HANDLE, CONTEXT *);
typedef LONG (NTAPI *nt_qapc2_t)(HANDLE, HANDLE, ULONG, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
typedef struct { LONG Status; ULONG_PTR Information; } IOSB_;
typedef LONG (NTAPI *nt_set_info_file_t)(HANDLE, IOSB_ *, void *, ULONG, ULONG);

static ULONG_PTR find_host_stack(ULONG_PTR *hi_out)
{
    char line[600];
    unsigned long long lo = 0, hi = 0;
    FILE *f = fopen("Z:\\proc\\self\\maps", "r");
    while (f && fgets(line, sizeof line, f)) {
        if (strstr(line, "[stack]") && sscanf(line, "%llx-%llx", &lo, &hi) == 2) break;
        lo = hi = 0;
    }
    if (f) fclose(f);
    if (hi_out) *hi_out = (ULONG_PTR)hi;
    return (ULONG_PTR)lo;
}

#ifndef _WIN64
/* CORE-9 separates i386 TEB arena from hidden SYSSTACK(0x1000 guard + 0x4000) + ALTSTACK(0x10000);
 * locate the real hidden 0x14000 rw-p block above its 0x1000 ---p guard in /proc/self/maps. */
static ULONG_PTR find_hidden_altstack(ULONG_PTR lim)
{
    char line[600];
    unsigned long long guard_hi = 0;
    ULONG_PTR found = 0;
    FILE *f = fopen("Z:\\proc\\self\\maps", "r");
    while (f && fgets(line, sizeof line, f)) {
        unsigned long long lo = 0, hi = 0;
        char perms[8] = "";
        int pos = 0;
        if (sscanf(line, "%llx-%llx %7s %*x %*x:%*x %*u%n", &lo, &hi, perms, &pos) != 3) continue;
        const char *tail = line + pos;
        while (*tail == ' ' || *tail == '\t') tail++;
        BOOL anon = (*tail == '\0' || *tail == '\n' || *tail == '\r');
        if (anon && !strcmp(perms, "---p") && hi - lo == 0x1000u) {
            guard_hi = hi;
            continue;
        }
        if (anon && !strcmp(perms, "rw-p") && lo == guard_hi && hi - lo == 0x14000u && hi <= lim) {
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof mbi);
            if (VirtualQuery((void *)(ULONG_PTR)(lo + 0x4000u), &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_FREE) {
                found = (ULONG_PTR)(lo + 0x4000u);
                break;
            }
        }
        guard_hi = 0;
    }
    if (f) fclose(f);
    return found;
}
#endif

static BOOL read_raw_mem(ULONG_PTR at, BYTE *buf, DWORD n)
{
    HANDLE f = CreateFileW(L"Z:\\proc\\self\\mem", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    LARGE_INTEGER o;
    o.QuadPart = (LONGLONG)(ULONGLONG)at;
    DWORD got = 0;
    BOOL ok = SetFilePointerEx(f, o, NULL, FILE_BEGIN) && ReadFile(f, buf, n, &got, NULL) && got == n;
    CloseHandle(f);
    return ok;
}

/* Spawn a copy of this exe with LAA bit forced to `laa`, running `args`. Returns exit code. */
static DWORD run_self_copy(BOOL laa, const char *args)
{
    WCHAR me[MAX_PATH], tmp[MAX_PATH], file[MAX_PATH + 64], cmd[MAX_PATH + 160];
    DWORD pe = 0, n = 0, code = 99;
    WORD flags = 0;
    GetModuleFileNameW(NULL, me, MAX_PATH);
    GetTempPathW(MAX_PATH, tmp);
    swprintf(file, MAX_PATH + 64, L"%lsmemiso_%lu_%d.exe", tmp, (unsigned long)GetCurrentProcessId(), laa ? 1 : 0);
    if (!CopyFileW(me, file, FALSE)) { CHECK(0, "CopyFileW"); return 99; }
    HANDLE f = CreateFileW(file, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "open copy");
    if (f != INVALID_HANDLE_VALUE) {
        SetFilePointer(f, 0x3C, NULL, FILE_BEGIN);
        ReadFile(f, &pe, 4, &n, NULL);
        SetFilePointer(f, pe + 22, NULL, FILE_BEGIN);
        ReadFile(f, &flags, 2, &n, NULL);
        flags = (WORD)((flags & ~IMAGE_FILE_LARGE_ADDRESS_AWARE) | (laa ? IMAGE_FILE_LARGE_ADDRESS_AWARE : 0));
        SetFilePointer(f, pe + 22, NULL, FILE_BEGIN);
        WriteFile(f, &flags, 2, &n, NULL);
        CloseHandle(f);
    }
    STARTUPINFOW si = { .cb = sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    swprintf(cmd, MAX_PATH + 160, L"\"%ls\" %hs", file, args);
    BOOL ok = CreateProcessW(file, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW(%hs)", args);
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "wait %hs", args);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    DeleteFileW(file);
    return code;
}

/* ---- 1. SDV-3: i386 NtGetContextThread CFI unwind + NtQueueApcThreadEx2 callback data context ---- */
static volatile LONG g_apc_ran;
static volatile ULONG_PTR g_apc_param;
static volatile BOOL g_apc_has_ctx;

static void WINAPI apc_ctx_cb(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    struct { ULONG_PTR Parameter; CONTEXT *ContextRecord; ULONG_PTR Reserved0, Reserved1; } *cbd = (void *)a2;
    if (a1 == 0x11 && a3 == 0x33 && cbd && cbd->Parameter == 0x22 && cbd->ContextRecord) {
        g_apc_param = cbd->Parameter;
        g_apc_has_ctx = TRUE;
    }
    InterlockedIncrement(&g_apc_ran);
}

static void test_apc_ctx_cb(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_qapc2_t qapc2 = (nt_qapc2_t)(void *)GetProcAddress(nt, "NtQueueApcThreadEx2");
    CHECK(qapc2 != NULL, "missing NtQueueApcThreadEx2");
    if (!qapc2) return;

    g_apc_ran = 0;
    g_apc_param = 0;
    g_apc_has_ctx = FALSE;
    LONG st = qapc2(GetCurrentThread(), NULL, QUEUE_USER_APC_CALLBACK_DATA_CONTEXT, (void *)apc_ctx_cb, 0x11, 0x22, 0x33);
    CHECK(st == 0, "NtQueueApcThreadEx2 st=%#lx", (unsigned long)st);
    SleepEx(0, TRUE);
    CHECK(g_apc_ran == 1 && g_apc_has_ctx && g_apc_param == 0x22,
          "APC callback data context failed (ran=%ld has_ctx=%d param=%Ix)",
          (long)g_apc_ran, g_apc_has_ctx, g_apc_param);
}

#ifndef _WIN64
static volatile LONG g_sdv3_caught;
static volatile DWORD g_sdv3_code;

struct seh_rec {
    struct seh_rec *prev;
    void *handler;
    DWORD saved_esp, saved_ebp, saved_ebx, saved_esi, saved_edi, resume_eip;
};
static struct seh_rec *g_sdv3_rec;

static int __cdecl sdv3_seh_handler(EXCEPTION_RECORD *er, void *frame, CONTEXT *ctx, void *disp)
{
    (void)frame; (void)disp;
    if (er->ExceptionFlags & 6) return 1 /* ExceptionContinueSearch */;
    if (er->ExceptionCode != STATUS_STACK_OVERFLOW && er->ExceptionCode != STATUS_ACCESS_VIOLATION)
        return 1;
    InterlockedIncrement(&g_sdv3_caught);
    g_sdv3_code = er->ExceptionCode;
    ctx->Esp = g_sdv3_rec->saved_esp;
    ctx->Ebp = g_sdv3_rec->saved_ebp;
    ctx->Ebx = g_sdv3_rec->saved_ebx;
    ctx->Esi = g_sdv3_rec->saved_esi;
    ctx->Edi = g_sdv3_rec->saved_edi;
    ctx->Eip = g_sdv3_rec->resume_eip;
    return 0 /* ExceptionContinueExecution */;
}

static CONTEXT g_sdv3_ctx;
static DWORD g_sdv3_ssn;
static volatile LONG g_sdv3_so_count;

static __attribute__((noinline)) void sdv3_hit_at(size_t off)
{
    char *dealloc = *(char **)((char *)NtCurrentTeb() + 0xE0C);
    char *limit = *(char **)((char *)NtCurrentTeb() + 0x08);
    /* Commit down to dealloc+0x8000 while esp is high so no overflow yet; dealloc+0x7000 becomes the guard page
     * right at the top of the 0x7000-byte stack overflow room (dealloc+0x1000+0x7000 = dealloc+0x8000). */
    char *p = limit;
    while (p > dealloc + 0x8000) {
        p -= 0x1000;
        *(volatile char *)p = 0;
    }
    char *target_esp = dealloc + 0x8000 + off;
    g_sdv3_ctx.ContextFlags = CONTEXT_CONTROL;
    void *ctxp = (void *)&g_sdv3_ctx;
    DWORD ssn = g_sdv3_ssn;
    __asm__ __volatile__(
        "movl %%esp, %%esi\n\t"
        "movl %[tesp], %%esp\n\t"
        "pushl %[ctx]\n\t"
        "pushl $-2\n\t"
        "pushl $0\n\t"      /* dummy ret slot matching ntdll stub's [esp+4]=arg1, [esp+8]=arg2 */
        "movl %[ssn], %%eax\n\t"
        "call *%%fs:0xC0\n\t"
        "movl %%esi, %%esp\n\t"
        :
        : [tesp] "r"(target_esp), [ctx] "r"(ctxp), [ssn] "r"(ssn)
        : "eax", "ecx", "edx", "esi", "cc", "memory"
    );
}

static __attribute__((noinline)) int sdv3_call_guarded(void (*fn)(size_t), size_t arg)
{
    struct seh_rec rec;
    memset(&rec, 0, sizeof rec);
    rec.handler = (void *)sdv3_seh_handler;
    g_sdv3_rec = &rec;
    g_sdv3_caught = 0;
    g_sdv3_code = 0;
    int caught = 0;
    __asm__ __volatile__(
        "movl %%fs:0, %%eax\n\t"
        "movl %%eax, %[prev]\n\t"
        "movl %%esp, %[sesp]\n\t"
        "movl %%ebp, %[sebp]\n\t"
        "movl %%ebx, %[sebx]\n\t"
        "movl %%esi, %[sesi]\n\t"
        "movl %%edi, %[sedi]\n\t"
        "movl $1f, %[reip]\n\t"
        "leal %[rec], %%eax\n\t"
        "movl %%eax, %%fs:0\n\t"
        "pushl %[arg]\n\t"
        "call *%[fn]\n\t"
        "addl $4, %%esp\n\t"
        "jmp 2f\n\t"
        "1:\n\t"
        "movl $1, %[caught]\n\t"
        "2:\n\t"
        "movl %[prev], %%eax\n\t"
        "movl %%eax, %%fs:0\n\t"
        : [prev] "=m"(rec.prev), [sesp] "=m"(rec.saved_esp), [sebp] "=m"(rec.saved_ebp),
          [sebx] "=m"(rec.saved_ebx), [sesi] "=m"(rec.saved_esi), [sedi] "=m"(rec.saved_edi),
          [reip] "=m"(rec.resume_eip), [caught] "+r"(caught)
        : [rec] "m"(rec), [arg] "r"(arg), [fn] "r"(fn)
        : "eax", "ecx", "edx", "cc", "memory"
    );
    return caught;
}

static DWORD WINAPI sdv3_worker(void *arg)
{
    size_t off = (size_t)(ULONG_PTR)arg;
    int r = sdv3_call_guarded(sdv3_hit_at, off);
    if (r && g_sdv3_code == STATUS_STACK_OVERFLOW) {
        InterlockedIncrement(&g_sdv3_so_count);
        return 0;
    }
    if (r) {
        CHECK(0, "SDV-3 off=%#lx caught unexpected exc %#lx", (unsigned long)off, (unsigned long)g_sdv3_code);
        return 1;
    }
    return 0;
}

static void test_sdv3_i386_cfi(void)
{
    BYTE *stub = (BYTE *)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtGetContextThread");
    CHECK(stub != NULL && stub[0] == 0xB8, "NtGetContextThread stub");
    if (!stub || stub[0] != 0xB8) return;
    memcpy(&g_sdv3_ssn, stub + 1, 4);
    g_sdv3_so_count = 0;
    /* Sweep off = 72..120 above dealloc+0x8000 so after tt_wow64_transition, faults inside
     * tt_NtGetContextThread (after andl $-16; subl $4) and tt_nt_get_context_entry32 must unwind
     * cleanly through tt_NtGetContextThread via CFI to deliver STATUS_STACK_OVERFLOW. */
    int ncases = 0;
    for (size_t off = 72; off <= 120; off += 4) {
        ncases++;
        HANDLE t = CreateThread(NULL, 0x100000, sdv3_worker, (void *)(ULONG_PTR)off, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(t != NULL, "CreateThread off=%#lx", (unsigned long)off);
        if (!t) break;
        DWORD w = WaitForSingleObject(t, 3000);
        DWORD ec = 99;
        GetExitCodeThread(t, &ec);
        CloseHandle(t);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "SDV-3 off=%#lx wait=%lu ec=%#lx", (unsigned long)off, (unsigned long)w, (unsigned long)ec);
    }
    CHECK(g_sdv3_so_count == ncases, "SDV-3 CFI unwind missed STATUS_STACK_OVERFLOW (%ld/%d)", (long)g_sdv3_so_count, ncases);
}
#endif

/* ---- 2. MLI-1: host [stack] & hidden ranges below max_app_address ---- */
static void test_mli1_body(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    ULONG_PTR lim = (ULONG_PTR)si.lpMaximumApplicationAddress + 1;
    ULONG_PTR shi = 0;
    ULONG_PTR slo = find_host_stack(&shi);
    CHECK(slo != 0 && shi > slo, "could not find [stack] in /proc/self/maps");
    if (!slo) return;
    /* Pick a page inside [stack] strictly below lim */
    ULONG_PTR at = slo;
    if (at + 0x1000 > lim) {
        CHECK(0, "expected host [stack] (%p..%p) below lim (%p)", (void *)slo, (void *)shi, (void *)lim);
        return;
    }
    BYTE before[16], after[16], mine[16];
    memset(mine, 0xA5, sizeof mine);
    CHECK(read_raw_mem(at, before, sizeof before), "read_raw_mem host stack %p", (void *)at);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_copy_t nt_read = (nt_copy_t)(void *)GetProcAddress(nt, "NtReadVirtualMemory");
    nt_copy_t nt_write = (nt_copy_t)(void *)GetProcAddress(nt, "NtWriteVirtualMemory");
    HANDLE self = GetCurrentProcess();

    /* Test both host [stack] AND hidden ALTSTACK (on x64 directly below TEB; on i386 separate per CORE-9) */
#ifdef _WIN64
    void *alt_p = (void *)((ULONG_PTR)NtCurrentTeb() - 0x4000);
#else
    ULONG_PTR alt_addr = find_hidden_altstack(lim);
    CHECK(alt_addr != 0, "could not find hidden SYSSTACK+ALTSTACK in /proc/self/maps");
    void *alt_p = (void *)alt_addr;
#endif
    void *targets[2] = { (void *)at, alt_p };
    const char *tnames[2] = { "host_stack", "hidden_altstack" };
    for (int t = 0; t < 2; t++) {
        void *p = targets[t];
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        CHECK(VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_FREE,
              "MLI-1 VirtualQuery %s (%p) state=%#lx (want MEM_FREE)", tnames[t], p, (unsigned long)mbi.State);
        SIZE_T got = 0x5555;
        SetLastError(SEED);
        CHECK(!ReadProcessMemory(self, mine, p, 16, &got) && GetLastError() == ERROR_PARTIAL_COPY && got == 0,
              "MLI-1 RPM into %s (%p) err=%lu got=%Ix", tnames[t], p, (unsigned long)GetLastError(), got);

        got = 0x5555;
        SetLastError(SEED);
        CHECK(!ReadProcessMemory(self, p, mine, 16, &got) && GetLastError() == ERROR_PARTIAL_COPY && got == 0,
              "MLI-1 RPM from %s (%p) err=%lu got=%Ix", tnames[t], p, (unsigned long)GetLastError(), got);

        got = 0x5555;
        SetLastError(SEED);
        CHECK(!WriteProcessMemory(self, p, mine, 16, &got) && GetLastError() == ERROR_NOACCESS && got == 0x5555,
              "MLI-1 WPM to %s (%p) err=%lu got=%Ix", tnames[t], p, (unsigned long)GetLastError(), got);

        got = 0x5555;
        SetLastError(SEED);
        CHECK(!WriteProcessMemory(self, mine, p, 16, &got) && got == 0,
              "MLI-1 WPM from %s (%p) err=%lu got=%Ix", tnames[t], p, (unsigned long)GetLastError(), got);

        got = 0x5555;
        CHECK(nt_read(self, mine, p, 16, &got) < 0, "MLI-1 NtReadVM into %s", tnames[t]);
        CHECK(nt_read(self, p, mine, 16, &got) < 0, "MLI-1 NtReadVM from %s", tnames[t]);
        CHECK(nt_write(self, p, mine, 16, &got) < 0, "MLI-1 NtWriteVM to %s", tnames[t]);
        CHECK(nt_write(self, mine, p, 16, &got) < 0, "MLI-1 NtWriteVM from %s", tnames[t]);

        /* Review #824 #1: done out-param pointing into host [stack] or hidden ALTSTACK must be rejected without mutating memory */
        BYTE done_before[sizeof(SIZE_T)], done_after[sizeof(SIZE_T)];
        BYTE ok_src[16], ok_dst[16];
        memset(ok_src, 0x33, sizeof ok_src);
        memset(ok_dst, 0x77, sizeof ok_dst);
        CHECK(read_raw_mem((ULONG_PTR)p, done_before, sizeof done_before), "read_raw_mem %s before done", tnames[t]);
        SetLastError(SEED);
        CHECK(!ReadProcessMemory(self, ok_src, ok_dst, sizeof ok_src, (SIZE_T *)p) && GetLastError() == ERROR_NOACCESS,
              "MLI-1 RPM done=%s (%p) err=%lu", tnames[t], p, (unsigned long)GetLastError());
        SetLastError(SEED);
        CHECK(!WriteProcessMemory(self, ok_dst, ok_src, sizeof ok_src, (SIZE_T *)p) && GetLastError() == ERROR_NOACCESS,
              "MLI-1 WPM done=%s (%p) err=%lu", tnames[t], p, (unsigned long)GetLastError());
        CHECK(nt_read(self, ok_src, ok_dst, sizeof ok_src, (SIZE_T *)p) == (LONG)0xC0000005L,
              "MLI-1 NtReadVM done=%s (%p)", tnames[t], p);
        CHECK(nt_write(self, ok_dst, ok_src, sizeof ok_src, (SIZE_T *)p) == (LONG)0xC0000005L,
              "MLI-1 NtWriteVM done=%s (%p)", tnames[t], p);
        CHECK(read_raw_mem((ULONG_PTR)p, done_after, sizeof done_after) && memcmp(done_before, done_after, sizeof done_before) == 0,
              "MLI-1 done out-param mutated %s (%p)", tnames[t], p);

        for (int k = 0; k < 16; k++) {
            if (mine[k] != 0xA5) { CHECK(0, "MLI-1 guest buf mutated at %d for %s", k, tnames[t]); break; }
        }
    }

    CHECK(read_raw_mem(at, after, sizeof after) && memcmp(before, after, sizeof before) == 0,
          "MLI-1 host [stack] bytes were modified!");

    /* Normal guest Read/WriteProcessMemory must keep working */
    BYTE src[32], dst[32];
    memset(src, 0x5A, sizeof src);
    memset(dst, 0, sizeof dst);
    SIZE_T got = 0;
    CHECK(ReadProcessMemory(self, src, dst, sizeof src, &got) && got == sizeof src && dst[31] == 0x5A, "normal RPM");
    memset(dst, 0, sizeof dst);
    CHECK(WriteProcessMemory(self, dst, src, sizeof src, &got) && got == sizeof src && dst[31] == 0x5A, "normal WPM");
}

static void test_mli1(void)
{
#ifdef _WIN64
    test_mli1_body();
#else
    /* Review #824 #2: non-LAA i386 buf > max with large n reaching a hidden span must NOT recurse with buf=NULL -> ERROR_NOACCESS */
    {
        BYTE src[16] = { 1 };
        SIZE_T got = 0x5555;
        SetLastError(SEED);
        CHECK(!ReadProcessMemory(GetCurrentProcess(), src, (void *)0x80000000u, 0x7FFE2000u, &got) &&
              GetLastError() == ERROR_PARTIAL_COPY && got == 0,
              "MLI-1 i386 buf>max large-n err=%lu got=%Ix (want 299)", (unsigned long)GetLastError(), got);
    }
    /* On i386, run inside an LAA copy so host [stack] lies below lpMaximumApplicationAddress (0xFFFEFFFF) */
    DWORD ec = run_self_copy(TRUE, "mli1_child");
    CHECK(ec == 0, "MLI-1 LAA child failed with %lu", (unsigned long)ec);
#endif
}

/* ---- 3. MLI-2: cross-process RPM above target limit & target host [stack] ---- */
static BYTE g_mli2_magic[16] = "TITANIA_MLI2_OK";

static unsigned long linux_self_pid(void)
{
    unsigned long lpid = 0;
    FILE *f = fopen("Z:\\proc\\self\\stat", "r");
    if (f) { if (fscanf(f, "%lu", &lpid) != 1) lpid = 0; fclose(f); }
    return lpid;
}

static BOOL wait_proc_stopped_state(unsigned long lpid, BOOL want_stopped)
{
    char path[64], buf[512];
    snprintf(path, sizeof path, "Z:\\proc\\%lu\\stat", lpid);
    for (int i = 0; i < 400; i++) {
        FILE *f = fopen(path, "r");
        if (f) {
            size_t r = fread(buf, 1, sizeof buf - 1, f);
            fclose(f);
            buf[r] = 0;
            const char *e = strrchr(buf, ')');
            BOOL st = (e && e[1] == ' ' && (e[2] == 'T' || e[2] == 't'));
            if (st == want_stopped) return TRUE;
        }
        Sleep(5);
    }
    return FALSE;
}

static ULONG_PTR find_high_readable_nonstack(void)
{
    char line[600];
    unsigned long long lo = 0, hi = 0;
    char perms[8];
    FILE *f = fopen("Z:\\proc\\self\\maps", "r");
    ULONG_PTR found = 0;
    while (f && fgets(line, sizeof line, f)) {
        if (sscanf(line, "%llx-%llx %4s", &lo, &hi, perms) == 3 &&
            perms[0] == 'r' && lo >= 0x80000000ULL && lo < 0xFFFE0000ULL && !strstr(line, "[stack]")) {
            found = (ULONG_PTR)lo;
            break;
        }
    }
    if (f) fclose(f);
    return found;
}

static int mli2_child_main(const char *ev_name)
{
    ULONG_PTR shi = 0;
    ULONG_PTR slo = find_host_stack(&shi);
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    unsigned long lpid = linux_self_pid();
    ULONG_PTR extra = 0, alt = (ULONG_PTR)NtCurrentTeb() - 0x4000;
#ifdef _WIN64
    void *below6t = VirtualAlloc((void *)0x5FFFFFFF0000ULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (below6t) memset(below6t, 0x42, 0x10000);
    extra = (ULONG_PTR)below6t;
#else
    extra = find_high_readable_nonstack();
#endif
    printf("READY %llu %llu %llu %lu %llu %llu\n",
           (unsigned long long)(ULONG_PTR)g_mli2_magic,
           (unsigned long long)slo,
           (unsigned long long)(ULONG_PTR)si.lpMaximumApplicationAddress,
           lpid,
           (unsigned long long)extra,
           (unsigned long long)alt);
    fflush(stdout);
    HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, ev_name);
    if (ev) {
        WaitForSingleObject(ev, 10000);
        CloseHandle(ev);
    }
    return 0;
}

static void test_mli2_one(BOOL target_laa)
{
    char ev_name[64];
    snprintf(ev_name, sizeof ev_name, "Local\\titania_mli2_%lu_%d", (unsigned long)GetCurrentProcessId(), target_laa ? 1 : 0);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(ev != NULL, "CreateEvent");

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rpipe = NULL, wpipe = NULL;
    CHECK(CreatePipe(&rpipe, &wpipe, &sa, 0), "CreatePipe");
    SetHandleInformation(rpipe, HANDLE_FLAG_INHERIT, 0);

    WCHAR me[MAX_PATH], tmp[MAX_PATH], file[MAX_PATH + 64], cmd[MAX_PATH + 160];
    GetModuleFileNameW(NULL, me, MAX_PATH);
    GetTempPathW(MAX_PATH, tmp);
    swprintf(file, MAX_PATH + 64, L"%lsmli2_%lu_%d.exe", tmp, (unsigned long)GetCurrentProcessId(), target_laa ? 1 : 0);
    CHECK(CopyFileW(me, file, FALSE), "CopyFileW mli2");
#ifndef _WIN64
    {
        HANDLE f = CreateFileW(file, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD pe = 0, n = 0; WORD fl = 0;
            SetFilePointer(f, 0x3C, NULL, FILE_BEGIN); ReadFile(f, &pe, 4, &n, NULL);
            SetFilePointer(f, pe + 22, NULL, FILE_BEGIN); ReadFile(f, &fl, 2, &n, NULL);
            fl = (WORD)((fl & ~IMAGE_FILE_LARGE_ADDRESS_AWARE) | (target_laa ? IMAGE_FILE_LARGE_ADDRESS_AWARE : 0));
            SetFilePointer(f, pe + 22, NULL, FILE_BEGIN); WriteFile(f, &fl, 2, &n, NULL);
            CloseHandle(f);
        }
    }
#endif
    STARTUPINFOW si = { .cb = sizeof si, .dwFlags = STARTF_USESTDHANDLES, .hStdOutput = wpipe, .hStdError = GetStdHandle(STD_ERROR_HANDLE) };
    PROCESS_INFORMATION pi = { 0 };
    swprintf(cmd, MAX_PATH + 160, L"\"%ls\" mli2_child %hs", file, ev_name);
    BOOL ok = CreateProcessW(file, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wpipe);
    CHECK(ok, "CreateProcess mli2_child laa=%d", target_laa);
    if (ok) {
        char buf[256] = { 0 };
        DWORD total = 0, got = 0;
        while (total + 1 < sizeof buf && ReadFile(rpipe, buf + total, 1, &got, NULL) && got == 1) {
            if (buf[total] == '\n') { buf[total] = 0; break; }
            total++;
        }
        unsigned long long magic_addr = 0, stack_addr = 0, tmax = 0, extra_addr = 0, alt_addr = 0;
        unsigned long child_lpid = 0;
        CHECK(sscanf(buf, "READY %llu %llu %llu %lu %llu %llu",
                     &magic_addr, &stack_addr, &tmax, &child_lpid, &extra_addr, &alt_addr) == 6 &&
              magic_addr && stack_addr,
              "child ready line: '%s'", buf);

        HANDLE hp = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pi.dwProcessId);
        CHECK(hp != NULL, "OpenProcess child");
        if (hp && magic_addr && stack_addr) {
            BYTE out[16];
            SIZE_T nread = 0;
            memset(out, 0, sizeof out);
            CHECK(ReadProcessMemory(hp, (const void *)(ULONG_PTR)magic_addr, out, sizeof out, &nread) &&
                  nread == sizeof out && memcmp(out, g_mli2_magic, sizeof out) == 0,
                  "MLI-2 valid remote RPM failed (laa=%d)", target_laa);

            /* Reading child's host [stack] MUST fail with ERROR_PARTIAL_COPY (299) and nread == 0 */
            memset(out, 0xCC, sizeof out);
            nread = 0x5555;
            SetLastError(SEED);
            BOOL rok = ReadProcessMemory(hp, (const void *)(ULONG_PTR)stack_addr, out, sizeof out, &nread);
            CHECK(!rok && GetLastError() == ERROR_PARTIAL_COPY && nread == 0,
                  "MLI-2 remote RPM of child host [stack] (%p, laa=%d, tmax=%#llx): ok=%d err=%lu got=%Ix",
                  (void *)(ULONG_PTR)stack_addr, target_laa, tmax, rok, (unsigned long)GetLastError(), nread);

#ifdef _WIN64
            /* Also above 64-bit user limit */
            nread = 0x5555;
            SetLastError(SEED);
            rok = ReadProcessMemory(hp, (const void *)(ULONG_PTR)(tmax + 0x10001ULL), out, sizeof out, &nread);
            CHECK(!rok && GetLastError() == ERROR_PARTIAL_COPY && nread == 0,
                  "MLI-2 remote RPM above 64-bit limit: ok=%d err=%lu got=%Ix", rok, (unsigned long)GetLastError(), nread);

            CHECK(alt_addr != 0 && extra_addr != 0, "MLI-2 x64 child alt=%#llx extra=%#llx", alt_addr, extra_addr);
            /* Review #824 #3: x64 [6 TB, 8 TB) host window walk: direct ALTSTACK and crossing 0x5FFFFFFF0000 -> 0x60000000000 */
            if (alt_addr) {
                nread = 0x5555;
                SetLastError(SEED);
                rok = ReadProcessMemory(hp, (const void *)(ULONG_PTR)alt_addr, out, sizeof out, &nread);
                CHECK(!rok && GetLastError() == ERROR_PARTIAL_COPY && nread == 0,
                      "MLI-2 x64 remote RPM of child ALTSTACK (%p): ok=%d err=%lu got=%Ix",
                      (void *)(ULONG_PTR)alt_addr, rok, (unsigned long)GetLastError(), nread);
            }
            if (extra_addr) {
                BYTE *big = (BYTE *)VirtualAlloc(NULL, 0x20000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                CHECK(big != NULL, "VirtualAlloc big");
                if (big) {
                    memset(big, 0xAA, 0x20000);
                    nread = 0x5555;
                    SetLastError(SEED);
                    rok = ReadProcessMemory(hp, (const void *)(ULONG_PTR)extra_addr, big, 0x20000, &nread);
                    CHECK(!rok && GetLastError() == ERROR_PARTIAL_COPY && nread == 0x10000 && big[0] == 0x42 && big[0x10000] == 0xAA,
                          "MLI-2 x64 cross-6TB remote RPM: ok=%d err=%lu got=%Ix", rok, (unsigned long)GetLastError(), nread);
                    VirtualFree(big, 0, MEM_RELEASE);
                }
            }
#else
            /* Review #824 #4: stopped i386 non-LAA target with merged 0x7FFE1000.. PROT_NONE seal must still clamp at 0x7FFEFFFF */
            if (!target_laa && GetEnvironmentVariableA("TT_STOPME", NULL, 0) > 0) {
                CHECK(extra_addr != 0 && child_lpid != 0, "MLI-2 i386 child extra=%#llx lpid=%lu", extra_addr, child_lpid);
                if (extra_addr && child_lpid) {
                    printf("STOPME %lu \n", child_lpid);
                    fflush(stdout);
                    CHECK(wait_proc_stopped_state(child_lpid, TRUE), "wait child SIGSTOP");
                    HANDLE hp_stopped = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pi.dwProcessId);
                    CHECK(hp_stopped != NULL, "OpenProcess stopped child");
                    if (hp_stopped) {
                        nread = 0x5555;
                        SetLastError(SEED);
                        rok = ReadProcessMemory(hp_stopped, (const void *)(ULONG_PTR)extra_addr, out, sizeof out, &nread);
                        CHECK(!rok && GetLastError() == ERROR_PARTIAL_COPY && nread == 0,
                              "MLI-2 stopped non-LAA child high mapping (%p): ok=%d err=%lu got=%Ix",
                              (void *)(ULONG_PTR)extra_addr, rok, (unsigned long)GetLastError(), nread);
                        CloseHandle(hp_stopped);
                    }
                    printf("CONTME %lu \n", child_lpid);
                    fflush(stdout);
                    CHECK(wait_proc_stopped_state(child_lpid, FALSE), "wait child SIGCONT");
                }
            }
#endif
        }
        if (hp) CloseHandle(hp);
        SetEvent(ev);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(rpipe);
    CloseHandle(ev);
    DeleteFileW(file);
}

static void test_mli2(void)
{
    test_mli2_one(FALSE);
#ifndef _WIN64
    test_mli2_one(TRUE);
#endif
}

/* ---- 4. VWC-1: cross-process SEC_IMAGE section/view, LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_IMAGE_RESOURCE ---- */
static int vwc1_child_main(const char *mode, const WCHAR *path, const char *ev_ready_name, const char *ev_release_name, const char *ev_done_name)
{
    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_ready_name);
    HANDLE ev_rel = OpenEventA(SYNCHRONIZE, FALSE, ev_release_name);
    HANDLE ev_done = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_done_name);
    if (!ev_ready || !ev_rel || !ev_done) return 2;

    HANDLE sec = NULL;
    void *view = NULL;
    HMODULE mod = NULL;

    if (!strcmp(mode, "sec_image_sec")) {
        HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) return 3;
        sec = CreateFileMappingW(f, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
        CloseHandle(f);
        if (!sec) return 4;
    } else if (!strcmp(mode, "sec_image_view")) {
        HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) return 3;
        sec = CreateFileMappingW(f, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
        CloseHandle(f);
        if (!sec) return 4;
        view = MapViewOfFile(sec, FILE_MAP_READ, 0, 0, 0);
        CloseHandle(sec);
        sec = NULL;
        if (!view) return 5;
    } else if (!strcmp(mode, "datafile")) {
        mod = LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
        if (!mod) return 6;
    } else if (!strcmp(mode, "imgres")) {
        mod = LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        if (!mod) return 7;
    } else {
        return 8;
    }

    SetEvent(ev_ready);
    WaitForSingleObject(ev_rel, 10000);

    if (view) UnmapViewOfFile(view);
    if (sec) CloseHandle(sec);
    if (mod) FreeLibrary(mod);

    SetEvent(ev_done);
    CloseHandle(ev_ready);
    CloseHandle(ev_rel);
    CloseHandle(ev_done);
    return 0;
}

static void test_vwc1_case(const char *mode, BOOL is_image)
{
    WCHAR me[MAX_PATH], tmp[MAX_PATH], path[MAX_PATH + 64], cmd[MAX_PATH + 256];
    GetModuleFileNameW(NULL, me, MAX_PATH);
    GetTempPathW(MAX_PATH, tmp);
    swprintf(path, MAX_PATH + 64, L"%lsvwc1_%lu_%hs.exe", tmp, (unsigned long)GetCurrentProcessId(), mode);
    CHECK(CopyFileW(me, path, FALSE), "VWC-1 CopyFileW %s", mode);

    char e1[64], e2[64], e3[64];
    snprintf(e1, sizeof e1, "Local\\vwc1_r_%lu_%s", (unsigned long)GetCurrentProcessId(), mode);
    snprintf(e2, sizeof e2, "Local\\vwc1_u_%lu_%s", (unsigned long)GetCurrentProcessId(), mode);
    snprintf(e3, sizeof e3, "Local\\vwc1_d_%lu_%s", (unsigned long)GetCurrentProcessId(), mode);
    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, e1);
    HANDLE ev_rel = CreateEventA(NULL, TRUE, FALSE, e2);
    HANDLE ev_done = CreateEventA(NULL, TRUE, FALSE, e3);

    STARTUPINFOW si = { .cb = sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    swprintf(cmd, MAX_PATH + 256, L"\"%ls\" vwc1_child %hs \"%ls\" %hs %hs %hs", me, mode, path, e1, e2, e3);
    BOOL ok = CreateProcessW(me, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "VWC-1 spawn %s", mode);
    if (ok) {
        CHECK(WaitForSingleObject(ev_ready, 5000) == WAIT_OBJECT_0, "VWC-1 %s child ready", mode);

        if (is_image) {
            /* Cross-process write open -> ERROR_SHARING_VIOLATION (32) */
            SetLastError(SEED);
            HANDLE hw = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hw == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION,
                  "VWC-1 %s cross-proc GENERIC_WRITE: h=%p err=%lu (want 32)", mode, hw, (unsigned long)GetLastError());
            if (hw != INVALID_HANDLE_VALUE) CloseHandle(hw);

            /* Cross-process DeleteFileW -> ERROR_ACCESS_DENIED (5) */
            SetLastError(SEED);
            BOOL dok = DeleteFileW(path);
            CHECK(!dok && GetLastError() == ERROR_ACCESS_DENIED,
                  "VWC-1 %s cross-proc DeleteFileW: ok=%d err=%lu (want 5)", mode, dok, (unsigned long)GetLastError());

            /* Cross-process FileDispositionInformation -> STATUS_CANNOT_DELETE (0xC0000121) */
            nt_set_info_file_t nt_sif = (nt_set_info_file_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationFile");
            HANDLE hd = CreateFileW(path, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hd != INVALID_HANDLE_VALUE, "VWC-1 %s open DELETE", mode);
            if (hd != INVALID_HANDLE_VALUE && nt_sif) {
                IOSB_ iosb = { 0, 0 };
                BYTE del = 1;
                LONG st = nt_sif(hd, &iosb, &del, sizeof del, 13 /* FileDispositionInformation */);
                CHECK(st == STATUS_CANNOT_DELETE, "VWC-1 %s FileDispositionInfo st=%#lx (want 0xC0000121)", mode, (unsigned long)st);
                CloseHandle(hd);
            }
        } else {
            /* LOAD_LIBRARY_AS_DATAFILE: write open succeeds (Win11), but shrinking / CREATE_ALWAYS truncate -> ERROR_USER_MAPPED_FILE (1224) */
            HANDLE hw = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hw != INVALID_HANDLE_VALUE, "VWC-1 datafile write open should succeed");
            if (hw != INVALID_HANDLE_VALUE) {
                SetFilePointer(hw, 0, NULL, FILE_BEGIN);
                SetLastError(SEED);
                BOOL tok = SetEndOfFile(hw);
                CHECK(!tok && GetLastError() == ERROR_USER_MAPPED_FILE,
                      "VWC-1 datafile cross-proc SetEndOfFile(0): ok=%d err=%lu (want 1224)", tok, (unsigned long)GetLastError());
                CloseHandle(hw);
            }
            SetLastError(SEED);
            HANDLE hc = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, 0, NULL);
            CHECK(hc == INVALID_HANDLE_VALUE && GetLastError() == ERROR_USER_MAPPED_FILE,
                  "VWC-1 datafile cross-proc CREATE_ALWAYS: h=%p err=%lu (want 1224)", hc, (unsigned long)GetLastError());
            if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        }

        /* Release mapping in child and verify write/truncate/delete now succeed */
        SetEvent(ev_rel);
        CHECK(WaitForSingleObject(ev_done, 5000) == WAIT_OBJECT_0, "VWC-1 %s child released", mode);
        WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "VWC-1 %s child exit=%lu", mode, (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        HANDLE hw2 = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hw2 != INVALID_HANDLE_VALUE, "VWC-1 %s write after unmap", mode);
        if (hw2 != INVALID_HANDLE_VALUE) {
            SetFilePointer(hw2, 0, NULL, FILE_BEGIN);
            CHECK(SetEndOfFile(hw2), "VWC-1 %s truncate after unmap", mode);
            CloseHandle(hw2);
        }
        CHECK(DeleteFileW(path), "VWC-1 %s DeleteFileW after unmap", mode);
    }

    CloseHandle(ev_ready);
    CloseHandle(ev_rel);
    CloseHandle(ev_done);
    DeleteFileW(path);
}

static void test_vwc1(void)
{
    test_vwc1_case("sec_image_sec", TRUE);
    test_vwc1_case("sec_image_view", TRUE);
    test_vwc1_case("datafile", FALSE);
    test_vwc1_case("imgres", TRUE);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);

    if (argc >= 2 && !strcmp(argv[1], "mli1_child")) {
        test_mli1_body();
        return fails ? 1 : 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "mli2_child")) {
        return mli2_child_main(argv[2]);
    }
    if (argc >= 7 && !strcmp(argv[1], "vwc1_child")) {
        WCHAR wpath[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, argv[3], -1, wpath, MAX_PATH);
        return vwc1_child_main(argv[2], wpath, argv[4], argv[5], argv[6]);
    }

    test_apc_ctx_cb();
#ifndef _WIN64
    test_sdv3_i386_cfi();
#endif
    test_mli1();
    test_mli2();
    test_vwc1();

    if (fails) {
        printf("TEST_MEM_ISOLATION_1440 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_MEM_ISOLATION_1440 OK\n");
    return 0;
}
