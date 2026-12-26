/*
 * Hunt-17 SEH / at_end=false / Shell32 Host-Staging Regression Tests:
 *   - H17E-9  (src/seh.cpp):           tt_NtRaiseException + raise_via_kued frame < 4 KiB (no guard-page skip)
 *   - H17E-11 (src/seh.cpp):           RtlInstallFunctionTableCallback rejects len==0, wraparound, NULL/NX cb;
 *                                      lookup_entry checks tt_code_callable before invoking cb
 *   - SIB-H17AE-20 (src/advapi32_ext.cpp): ReadEncryptedFileRaw / WriteEncryptedFileRaw at_end=false tt_heap_free
 *                                      (SEH unwind + TerminateThread + guest-heap buffer + round-trip)
 *   - SIB-H17AE-20 (src/dplay.cpp):    IDirectPlayLobby3::EnumAddress & IDirectPlay4::Enum{Players,Groups,GroupPlayers}
 *                                      at_end=false tt_heap_free (SEH unwind + TerminateThread + guest buffer)
 *   - H17G-7 / SIB-H16CB2-15 (src/shell32_ui.cpp): Control_RunDLLW rest_buf staged in guest heap (not host malloc)
 *                                      + SEH unwind; SHCreateShellFolderView GetItemObject guest-stack IIDs
 */
#define CINTERFACE
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define H17_SEH_CODE 0xE0171441u
struct seh_ctx { DWORD code; };

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    struct seh_frame32 f;
    volatile int caught = 0;
    f.handler = (void *)seh_call_handler;
    f.ctx = ctx;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.prev));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    if (setjmp(f.jb) == 0) {
        fn(arg);
    } else {
        caught = 1;
    }
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.prev) : "memory");
    return caught;
}
#endif

static int is_guest_addr(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#else
    if ((uintptr_t)p >= 0x0000800000000000ULL) return 0;
#endif
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    return mbi.State == MEM_COMMIT;
}

/* =====================================================================
 * 1. H17E-9 (x64): NtRaiseException near 4 KiB PAGE_GUARD stack page
 * ===================================================================== */
#ifdef __x86_64__
#define H17_GUARD_EXC 0xE0179009u
static CONTEXT g_guard_resume_ctx;
static volatile LONG g_guard_veh_hit = 0;
static volatile uintptr_t g_guard_limit_before = 0;
static volatile uintptr_t g_guard_limit_after = 0;

static LONG CALLBACK guard_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == H17_GUARD_EXC) {
        g_guard_limit_after = (uintptr_t)((NT_TIB *)NtCurrentTeb())->StackLimit;
        InterlockedIncrement(&g_guard_veh_hit);
        RtlRestoreContext(&g_guard_resume_ctx, NULL);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef LONG (NTAPI *fn_NtRaiseException)(PEXCEPTION_RECORD, PCONTEXT, BOOLEAN);

static EXCEPTION_RECORD g_guard_rec;
static CONTEXT g_guard_ctx;

static __attribute__((noinline)) void invoke_nt_raise_near_guard(fn_NtRaiseException pNtRaise,
                                                                 uintptr_t commit_base)
{
    volatile char probe = 0;
    uintptr_t cur = (uintptr_t)&probe;
    /* Step down by ~768 bytes at a time until RSP is ~400..1100 bytes above commit_base
     * (right above the single 4 KiB PAGE_GUARD page, with uncommitted MEM_RESERVE 4 KiB below). */
    if (cur > commit_base + 1100) {
        volatile char pad[640];
        pad[0] = 1;
        pad[639] = 2;
        (void)pad[0];
        invoke_nt_raise_near_guard(pNtRaise, commit_base);
        return;
    }

    memset(&g_guard_rec, 0, sizeof(g_guard_rec));
    g_guard_rec.ExceptionCode = H17_GUARD_EXC;
    memset(&g_guard_ctx, 0, sizeof(g_guard_ctx));
    g_guard_ctx.ContextFlags = CONTEXT_FULL;
    RtlCaptureContext(&g_guard_ctx);

    /* Capture resume context before arming the single 4 KiB guard page right below RSP. */
    RtlCaptureContext(&g_guard_resume_ctx);
    if (InterlockedCompareExchange(&g_guard_veh_hit, 0, 0) != 0)
        return;

    /* Confirm [commit_base - 4096, commit_base) is still PAGE_GUARD and commit_base - 8192 is MEM_RESERVE. */
    MEMORY_BASIC_INFORMATION gm, rm;
    memset(&gm, 0, sizeof(gm));
    memset(&rm, 0, sizeof(rm));
    if (!VirtualQuery((void *)(commit_base - 4096), &gm, sizeof(gm)) || !(gm.Protect & PAGE_GUARD))
        ExitProcess(21);
    if (!VirtualQuery((void *)(commit_base - 8192), &rm, sizeof(rm)) || rm.State != MEM_RESERVE)
        ExitProcess(22);

    g_guard_limit_before = commit_base;
    g_guard_limit_after = 0;
    pNtRaise(&g_guard_rec, &g_guard_ctx, TRUE);
}

static LPVOID g_guard_main_fiber = NULL;
static volatile DWORD g_guard_fiber_rc = 99;

static VOID WINAPI seh_guard_fiber(LPVOID arg)
{
    (void)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtRaiseException pNtRaise = (fn_NtRaiseException)GetProcAddress(nt, "NtRaiseException");
    if (!pNtRaise) { g_guard_fiber_rc = 10; SwitchToFiber(g_guard_main_fiber); }

    ULONG_PTR limit = (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit;
    MEMORY_BASIC_INFORMATION gmbi, rmbi;
    ULONG_PTR guard_base = limit;
    while (VirtualQuery((void *)(guard_base - 4096), &gmbi, sizeof(gmbi)) &&
           gmbi.State == MEM_COMMIT && (gmbi.Protect & PAGE_GUARD)) {
        guard_base = (ULONG_PTR)gmbi.BaseAddress;
    }
    if (guard_base == limit) {
        g_guard_fiber_rc = 13; SwitchToFiber(g_guard_main_fiber);
    }
    memset(&rmbi, 0, sizeof(rmbi));
    if (!VirtualQuery((void *)(guard_base - 4096), &rmbi, sizeof(rmbi)) || rmbi.State != MEM_RESERVE) {
        g_guard_fiber_rc = 14; SwitchToFiber(g_guard_main_fiber);
    }
    /* Leave exactly one 4 KiB PAGE_GUARD page directly above MEM_RESERVE so any >4 KiB frame skips it. */
    if (limit > guard_base + 4096) {
        DWORD oldp = 0;
        if (!VirtualProtect((void *)(guard_base + 4096), limit - (guard_base + 4096), PAGE_READWRITE, &oldp)) {
            g_guard_fiber_rc = 17; SwitchToFiber(g_guard_main_fiber);
        }
        ((NT_TIB *)NtCurrentTeb())->StackLimit = (void *)(guard_base + 4096);
    }

    PVOID veh = AddVectoredExceptionHandler(1, guard_veh);
    if (!veh) { g_guard_fiber_rc = 15; SwitchToFiber(g_guard_main_fiber); }
    g_guard_veh_hit = 0;
    invoke_nt_raise_near_guard(pNtRaise, guard_base + 4096);
    RemoveVectoredExceptionHandler(veh);
    /* Before H17E-9 fix, tt_NtRaiseException (9.6 KiB) + raise_via_kued (4.6 KiB) dropped StackLimit by >= 16 KiB.
     * After splitting AVX-512/dbg frames, total growth into the guard region stays <= 8 KiB (<= 16 KiB on AVX-512). */
    uintptr_t max_grow = ((GetEnabledXStateFeatures() & 0xe0ULL) != 0) ? 16384u : 8192u;
    if (g_guard_veh_hit != 1) g_guard_fiber_rc = 16;
    else if (!g_guard_limit_after || g_guard_limit_after > g_guard_limit_before ||
             (g_guard_limit_before - g_guard_limit_after) > max_grow)
        g_guard_fiber_rc = 23;
    else
        g_guard_fiber_rc = 0;
    SwitchToFiber(g_guard_main_fiber);
}

static int run_child_seh_guard(void)
{
    g_guard_main_fiber = ConvertThreadToFiber(NULL);
    if (!g_guard_main_fiber) return 2;
    LPVOID f = CreateFiberEx(8192, 256 * 1024, 0, seh_guard_fiber, NULL);
    if (!f) return 3;
    g_guard_fiber_rc = 99;
    SwitchToFiber(f);
    DeleteFiber(f);
    return (int)g_guard_fiber_rc;
}

static void test_h17e9_seh_guard(void)
{
    char exe[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameA failed");
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-seh-guard", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA --child-seh-guard failed (gle=%lu)", GetLastError());
    if (!ok) return;
    DWORD wr = WaitForSingleObject(pi.hProcess, 4000);
    DWORD ec = 0xDEAD;
    if (wr == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    else TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(wr == WAIT_OBJECT_0 && ec == 0,
          "H17E-9 NtRaiseException near 4 KiB guard page failed (wr=%lu ec=0x%lX)", wr, ec);
}

/* =====================================================================
 * 2. H17E-11 (x64): RtlInstallFunctionTableCallback validation & lookup
 * ===================================================================== */
static void test_h17e11_func_table_cb(void)
{
    typedef BOOLEAN (NTAPI *fn_Install)(DWORD64, DWORD64, DWORD, void *, void *, LPCWSTR);
    typedef BOOLEAN (NTAPI *fn_Delete)(PRUNTIME_FUNCTION);
    typedef PRUNTIME_FUNCTION (NTAPI *fn_Lookup)(DWORD64, PDWORD64, PUNWIND_HISTORY_TABLE);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_Install pInstall = (fn_Install)GetProcAddress(nt, "RtlInstallFunctionTableCallback");
    fn_Delete pDelete = (fn_Delete)GetProcAddress(nt, "RtlDeleteFunctionTable");
    fn_Lookup pLookup = (fn_Lookup)GetProcAddress(nt, "RtlLookupFunctionEntry");
    CHECK(pInstall && pDelete && pLookup, "resolve RtlInstallFunctionTableCallback/Delete/Lookup");
    if (!pInstall || !pDelete || !pLookup) return;

    BYTE *exec_pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    BYTE *data_pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(exec_pg && data_pg, "VirtualAlloc for H17E-11");
    if (!exec_pg || !data_pg) return;
    /* xor eax, eax; ret */
    exec_pg[0] = 0x31; exec_pg[1] = 0xC0; exec_pg[2] = 0xC3;

    DWORD64 id_base = 0x0000171100000003ULL;
    /* len == 0 must fail */
    BOOLEAN r = pInstall(id_base, 0x0000200000000000ULL, 0, exec_pg, NULL, NULL);
    CHECK(!r, "H17E-11: len==0 must return FALSE");
    if (r) pDelete((PRUNTIME_FUNCTION)id_base);

    /* base + len wraparound must fail */
    r = pInstall(id_base + 4, 0xFFFFFFFFFFFFF000ULL, 0x2000u, exec_pg, NULL, NULL);
    CHECK(!r, "H17E-11: wraparound base+len<base must return FALSE");
    if (r) pDelete((PRUNTIME_FUNCTION)(id_base + 4));

    /* NULL callback must fail */
    r = pInstall(id_base + 8, 0x0000200000000000ULL, 0x1000u, NULL, NULL, NULL);
    CHECK(!r, "H17E-11: NULL cb must return FALSE");
    if (r) pDelete((PRUNTIME_FUNCTION)(id_base + 8));

    /* Non-executable callback must fail */
    r = pInstall(id_base + 12, 0x0000200000000000ULL, 0x1000u, data_pg, NULL, NULL);
    CHECK(!r, "H17E-11: non-executable cb must return FALSE");
    if (r) pDelete((PRUNTIME_FUNCTION)(id_base + 12));

    /* Low 2 bits != 3 must fail */
    r = pInstall(id_base + 1, 0x0000200000000000ULL, 0x1000u, exec_pg, NULL, NULL);
    CHECK(!r, "H17E-11: (id & 3) != 3 must return FALSE");

    /* Valid install succeeds; then flip callback page to PAGE_READONLY and verify lookup_entry doesn't fault */
    DWORD64 valid_id = id_base + 16;
    DWORD64 fake_code = 0x0000200012340000ULL;
    r = pInstall(valid_id, fake_code, 0x1000u, exec_pg, NULL, NULL);
    CHECK(r != 0, "H17E-11: valid install must return TRUE");
    if (r) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(exec_pg, 4096, PAGE_READONLY, &oldp) != 0, "VirtualProtect PAGE_READONLY");
        DWORD64 img_base = 0;
        PRUNTIME_FUNCTION fe = pLookup(fake_code + 0x20, &img_base, NULL);
        CHECK(fe == NULL, "H17E-11: lookup_entry with revoked-NX cb must safely return NULL");
        CHECK(pDelete((PRUNTIME_FUNCTION)valid_id) != 0, "H17E-11: RtlDeleteFunctionTable");
    }

    VirtualFree(exec_pg, 0, MEM_RELEASE);
    VirtualFree(data_pg, 0, MEM_RELEASE);
}
#endif

/* =====================================================================
 * 3. SIB-H17AE-20 (advapi32_ext.cpp): EFS raw Read/Write unwind & term
 * ===================================================================== */
typedef DWORD (WINAPI *fn_OpenEncryptedFileRawW)(LPCWSTR, ULONG, PVOID *);
typedef DWORD (WINAPI *fn_ReadEncryptedFileRaw)(PFE_EXPORT_FUNC, PVOID, PVOID);
typedef DWORD (WINAPI *fn_WriteEncryptedFileRaw)(PFE_IMPORT_FUNC, PVOID, PVOID);
typedef void  (WINAPI *fn_CloseEncryptedFileRaw)(PVOID);

typedef struct {
    int mode; /* 0 = normal, 1 = raise SEH, 2 = park for TerminateThread */
    int calls;
    int bad_addr;
    HANDLE ev_in;
    char data[64];
    DWORD data_len;
} EfsCbCtx;

static DWORD WINAPI efs_import_cb(PBYTE pbData, PVOID pvCtx, PULONG ulLength)
{
    EfsCbCtx *c = (EfsCbCtx *)pvCtx;
    c->calls++;
    if (!is_guest_addr(pbData)) c->bad_addr++;
    if (c->mode == 1) RaiseException(H17_SEH_CODE, 0, 0, NULL);
    if (c->mode == 2) {
        SetEvent(c->ev_in);
        Sleep(INFINITE);
    }
    if (c->calls == 1) {
        memcpy(pbData, c->data, c->data_len);
        *ulLength = c->data_len;
    } else {
        *ulLength = 0;
    }
    return ERROR_SUCCESS;
}

static DWORD WINAPI efs_export_cb(PBYTE pbData, PVOID pvCtx, ULONG ulLength)
{
    EfsCbCtx *c = (EfsCbCtx *)pvCtx;
    c->calls++;
    if (!is_guest_addr(pbData)) c->bad_addr++;
    if (c->mode == 1) RaiseException(H17_SEH_CODE, 0, 0, NULL);
    if (c->mode == 2) {
        SetEvent(c->ev_in);
        Sleep(INFINITE);
    }
    if (ulLength > 0 && c->data_len + ulLength <= sizeof(c->data)) {
        memcpy(c->data + c->data_len, pbData, ulLength);
        c->data_len += ulLength;
    }
    return ERROR_SUCCESS;
}

typedef struct {
    fn_ReadEncryptedFileRaw fn_r;
    fn_WriteEncryptedFileRaw fn_w;
    int is_write;
    PVOID efs_ctx;
    EfsCbCtx *cb_ctx;
} EfsCallArg;

static void efs_seh_tramp(void *p)
{
    EfsCallArg *a = (EfsCallArg *)p;
    if (a->is_write) a->fn_w(efs_import_cb, a->cb_ctx, a->efs_ctx);
    else a->fn_r(efs_export_cb, a->cb_ctx, a->efs_ctx);
}

static DWORD WINAPI efs_term_thread(LPVOID p)
{
    efs_seh_tramp(p);
    return 0;
}

static void test_efs_raw_unwind(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibraryA(advapi32)");
    if (!adv) return;
    fn_OpenEncryptedFileRawW pOpen = (fn_OpenEncryptedFileRawW)GetProcAddress(adv, "OpenEncryptedFileRawW");
    fn_ReadEncryptedFileRaw pRead = (fn_ReadEncryptedFileRaw)GetProcAddress(adv, "ReadEncryptedFileRaw");
    fn_WriteEncryptedFileRaw pWrite = (fn_WriteEncryptedFileRaw)GetProcAddress(adv, "WriteEncryptedFileRaw");
    fn_CloseEncryptedFileRaw pClose = (fn_CloseEncryptedFileRaw)GetProcAddress(adv, "CloseEncryptedFileRaw");
    CHECK(pOpen && pRead && pWrite && pClose, "resolve EFS raw functions");
    if (!pOpen || !pRead || !pWrite || !pClose) return;

    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tdir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tdir, L"efs", 0, tfile) != 0, "GetTempFileNameW");

    /* Write round-trip + SEH unwind + TerminateThread */
    PVOID ctx = NULL;
    DWORD rc = pOpen(tfile, CREATE_FOR_IMPORT, &ctx);
    CHECK(rc == ERROR_SUCCESS && ctx != NULL, "OpenEncryptedFileRawW(IMPORT) rc=%lu", rc);
    if (rc == ERROR_SUCCESS && ctx) {
        EfsCbCtx c;
        memset(&c, 0, sizeof(c));
        memcpy(c.data, "H17-EFS-DATA", 12);
        c.data_len = 12;
        rc = pWrite(efs_import_cb, &c, ctx);
        CHECK(rc == ERROR_SUCCESS && c.calls == 2 && c.bad_addr == 0,
              "WriteEncryptedFileRaw normal rc=%lu calls=%d bad=%d", rc, c.calls, c.bad_addr);

        /* SEH unwind */
        memset(&c, 0, sizeof(c));
        c.mode = 1;
        EfsCallArg arg = { pRead, pWrite, 1, ctx, &c };
        struct seh_ctx sctx = { 0 };
        int caught = seh_call(efs_seh_tramp, &arg, &sctx);
        CHECK(caught && sctx.code == H17_SEH_CODE && c.bad_addr == 0,
              "WriteEncryptedFileRaw SEH caught=%d code=0x%lX", caught, sctx.code);

        /* TerminateThread inside callback */
        memset(&c, 0, sizeof(c));
        c.mode = 2;
        c.ev_in = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, efs_term_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread WriteEncryptedFileRaw term");
        if (th) {
            CHECK(WaitForSingleObject(c.ev_in, 2000) == WAIT_OBJECT_0, "EFS write worker entered cb");
            CHECK(TerminateThread(th, 1) != 0, "TerminateThread EFS write");
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "EFS write worker joined");
            CloseHandle(th);
        }
        CloseHandle(c.ev_in);
        pClose(ctx);
    }

    /* Read round-trip + SEH unwind + TerminateThread */
    ctx = NULL;
    rc = pOpen(tfile, 0, &ctx);
    CHECK(rc == ERROR_SUCCESS && ctx != NULL, "OpenEncryptedFileRawW(EXPORT) rc=%lu", rc);
    if (rc == ERROR_SUCCESS && ctx) {
        EfsCbCtx c;
        memset(&c, 0, sizeof(c));
        rc = pRead(efs_export_cb, &c, ctx);
        CHECK(rc == ERROR_SUCCESS && c.data_len == 12 && memcmp(c.data, "H17-EFS-DATA", 12) == 0 && c.bad_addr == 0,
              "ReadEncryptedFileRaw normal rc=%lu len=%lu bad=%d", rc, c.data_len, c.bad_addr);

        memset(&c, 0, sizeof(c));
        c.mode = 1;
        EfsCallArg arg = { pRead, pWrite, 0, ctx, &c };
        struct seh_ctx sctx = { 0 };
        int caught = seh_call(efs_seh_tramp, &arg, &sctx);
        CHECK(caught && sctx.code == H17_SEH_CODE && c.bad_addr == 0,
              "ReadEncryptedFileRaw SEH caught=%d code=0x%lX", caught, sctx.code);

        memset(&c, 0, sizeof(c));
        c.mode = 2;
        c.ev_in = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, efs_term_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread ReadEncryptedFileRaw term");
        if (th) {
            CHECK(WaitForSingleObject(c.ev_in, 2000) == WAIT_OBJECT_0, "EFS read worker entered cb");
            CHECK(TerminateThread(th, 1) != 0, "TerminateThread EFS read");
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "EFS read worker joined");
            CloseHandle(th);
        }
        CloseHandle(c.ev_in);
        pClose(ctx);
    }

    /* Verify heap is intact and no FD leaked */
    void *hp = HeapAlloc(GetProcessHeap(), 0, 256);
    CHECK(hp != NULL && HeapFree(GetProcessHeap(), 0, hp), "process heap intact after EFS TerminateThread");
    CHECK(DeleteFileW(tfile) != 0, "DeleteFileW temp EFS file");
}

/* =====================================================================
 * 3b. SIB-H17AE-20 (advapi32_ext.cpp): TreeSetNamedSecurityInfoW progress
 *     callback gbuf_undo at_end=false (SEH unwind + TerminateThread)
 * ===================================================================== */
typedef void (WINAPI *fn_TreeProgress)(LPWSTR, DWORD, int *, PVOID, BOOL);
typedef DWORD (WINAPI *fn_TreeSetNamedSecurityInfoW)(
    LPWSTR, DWORD, SECURITY_INFORMATION, PSID, PSID, PACL, PACL,
    DWORD, fn_TreeProgress, DWORD, PVOID);

typedef struct {
    int mode; /* 0 = normal, 1 = SEH, 2 = park */
    int calls;
    int bad_addr;
    HANDLE ev_in;
} TreeCbCtx;

static void WINAPI tree_progress_cb(LPWSTR name, DWORD status, int *next, PVOID args, BOOL set)
{
    TreeCbCtx *c = (TreeCbCtx *)args;
    (void)status; (void)set;
    c->calls++;
    if (!is_guest_addr(name) || !is_guest_addr(next)) c->bad_addr++;
    if (c->mode == 1) RaiseException(H17_SEH_CODE, 0, 0, NULL);
    if (c->mode == 2) { SetEvent(c->ev_in); Sleep(INFINITE); }
}

typedef struct {
    fn_TreeSetNamedSecurityInfoW fn;
    WCHAR *path;
    TreeCbCtx *cb;
} TreeCallArg;

static void tree_seh_tramp(void *p)
{
    TreeCallArg *a = (TreeCallArg *)p;
    a->fn(a->path, 1 /* SE_FILE_OBJECT */, 0 /* SecurityInfo=0 */, NULL, NULL, NULL, NULL,
          1 /* TREE_SEC_INFO_SET */, tree_progress_cb, 2 /* ProgressInvokeEveryObject */, a->cb);
}

static DWORD WINAPI tree_term_thread(LPVOID p) { tree_seh_tramp(p); return 0; }

static void test_tree_sec_atend(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    if (!adv) return;
    fn_TreeSetNamedSecurityInfoW pTree = (fn_TreeSetNamedSecurityInfoW)GetProcAddress(adv, "TreeSetNamedSecurityInfoW");
    CHECK(pTree != NULL, "resolve TreeSetNamedSecurityInfoW");
    if (!pTree) return;

    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tdir) > 0, "GetTempPathW(tree)");
    CHECK(GetTempFileNameW(tdir, L"trs", 0, tfile) != 0, "GetTempFileNameW(tree)");

    /* Normal */
    TreeCbCtx c = { 0, 0, 0, NULL };
    DWORD rc = pTree(tfile, 1, 0, NULL, NULL, NULL, NULL, 1, tree_progress_cb, 2, &c);
    CHECK(rc == ERROR_SUCCESS && c.calls >= 1 && c.bad_addr == 0,
          "TreeSetNamedSecurityInfoW normal rc=%lu calls=%d bad=%d", rc, c.calls, c.bad_addr);

    /* SEH unwind */
    TreeCbCtx cs = { 1, 0, 0, NULL };
    TreeCallArg arg = { pTree, tfile, &cs };
    struct seh_ctx sctx = { 0 };
    int caught = seh_call(tree_seh_tramp, &arg, &sctx);
    CHECK(caught && sctx.code == H17_SEH_CODE && cs.bad_addr == 0,
          "TreeSetNamedSecurityInfoW SEH caught=%d code=0x%lX", caught, sctx.code);

    /* TerminateThread inside progress callback */
    TreeCbCtx ct = { 2, 0, 0, CreateEventA(NULL, TRUE, FALSE, NULL) };
    arg.cb = &ct;
    HANDLE th = CreateThread(NULL, 0, tree_term_thread, &arg, 0, NULL);
    CHECK(th != NULL, "CreateThread TreeSetNamedSecurityInfoW term");
    if (th) {
        CHECK(WaitForSingleObject(ct.ev_in, 2000) == WAIT_OBJECT_0, "TreeSetNamedSecurityInfoW entered cb");
        CHECK(TerminateThread(th, 1) != 0, "TerminateThread TreeSetNamedSecurityInfoW");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "TreeSetNamedSecurityInfoW worker joined");
        CloseHandle(th);
    }
    CloseHandle(ct.ev_in);
    void *hp = HeapAlloc(GetProcessHeap(), 0, 128);
    CHECK(hp != NULL && HeapFree(GetProcessHeap(), 0, hp), "process heap intact after TreeSetNamedSecurityInfoW TerminateThread");
    DeleteFileW(tfile);
}

/* =====================================================================
 * 4. SIB-H17AE-20 (dplay.cpp): EnumAddress & DP4 Enum* unwind & term
 * ===================================================================== */
static const GUID IID_IDirectPlayLobby3A_t = { 0x2db72491, 0x652c, 0x11d1, { 0xa7,0xa8,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID IID_IDirectPlay4A_t      = { 0x0ab1c531, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID DPSPGUID_TCPIP_t         = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
static const GUID DPAID_INet_t             = { 0xc4a54da0, 0xe0af, 0x11cf, { 0x9c,0x4e,0x00,0xa0,0xc9,0x05,0x42,0x5e } };
static const GUID APP_GUID_t               = { 0x17171440, 0x1234, 0x5678, { 0x9a,0xbc,0xde,0xf0,0x11,0x22,0x33,0x44 } };

typedef struct DPL3_t DPL3_t;
typedef struct DPL3Vtbl_t {
    HRESULT (WINAPI *QueryInterface)(DPL3_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(DPL3_t *);
    ULONG   (WINAPI *Release)(DPL3_t *);
    HRESULT (WINAPI *Connect)(DPL3_t *, DWORD, void **, void *);
    HRESULT (WINAPI *CreateAddress)(DPL3_t *, const GUID *, const GUID *, const void *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *EnumAddress)(DPL3_t *, void *, const void *, DWORD, void *);
} DPL3Vtbl_t;
struct DPL3_t { const DPL3Vtbl_t *lpVtbl; };

typedef struct {
    DWORD dwSize, dwFlags;
    union { WCHAR *lpszShortName; char *lpszShortNameA; };
    union { WCHAR *lpszLongName;  char *lpszLongNameA; };
} DPNAME_t;

typedef struct {
    DWORD dwSize, dwFlags;
    GUID guidInstance, guidApplication;
    DWORD dwMaxPlayers, dwCurrentPlayers;
    union { WCHAR *lpszSessionName; char *lpszSessionNameA; };
    union { WCHAR *lpszPassword;    char *lpszPasswordA; };
    DWORD dwReserved1, dwReserved2;
    DWORD dwUser1, dwUser2, dwUser3, dwUser4;
} DPSESSIONDESC2_t;

typedef struct DP4A_t DP4A_t;
typedef struct DP4AVtbl_t {
    HRESULT (WINAPI *QueryInterface)(DP4A_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(DP4A_t *);
    ULONG   (WINAPI *Release)(DP4A_t *);
    HRESULT (WINAPI *AddPlayerToGroup)(DP4A_t *, DWORD, DWORD);
    HRESULT (WINAPI *Close)(DP4A_t *);
    HRESULT (WINAPI *CreateGroup)(DP4A_t *, DWORD *, DPNAME_t *, void *, DWORD, DWORD);
    HRESULT (WINAPI *CreatePlayer)(DP4A_t *, DWORD *, DPNAME_t *, HANDLE, void *, DWORD, DWORD);
    HRESULT (WINAPI *DeletePlayerFromGroup)(DP4A_t *, DWORD, DWORD);
    HRESULT (WINAPI *DestroyGroup)(DP4A_t *, DWORD);
    HRESULT (WINAPI *DestroyPlayer)(DP4A_t *, DWORD);
    HRESULT (WINAPI *EnumGroupPlayers)(DP4A_t *, DWORD, GUID *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumGroups)(DP4A_t *, GUID *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumPlayers)(DP4A_t *, GUID *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumSessions)(DP4A_t *, DPSESSIONDESC2_t *, DWORD, void *, void *, DWORD);
    void *pad_get[10];
    HRESULT (WINAPI *Open)(DP4A_t *, DPSESSIONDESC2_t *, DWORD);
} DP4AVtbl_t;
struct DP4A_t { const DP4AVtbl_t *lpVtbl; };

typedef struct {
    int mode; /* 0 = normal, 1 = SEH, 2 = park */
    int calls;
    int bad_addr;
    HANDLE ev_in;
} DpCbCtx;

static BOOL WINAPI dp_enum_addr_cb(const GUID *dt, DWORD sz, const void *data, void *ctx)
{
    DpCbCtx *c = (DpCbCtx *)ctx;
    (void)sz;
    c->calls++;
    if (!is_guest_addr(dt) || (sz > 0 && !is_guest_addr(data))) c->bad_addr++;
    if (c->mode == 1) RaiseException(H17_SEH_CODE, 0, 0, NULL);
    if (c->mode == 2) { SetEvent(c->ev_in); Sleep(INFINITE); }
    return TRUE;
}

static BOOL WINAPI dp_enum_players_cb(DWORD id, DWORD type, const DPNAME_t *name, DWORD flags, void *ctx)
{
    DpCbCtx *c = (DpCbCtx *)ctx;
    (void)id; (void)type; (void)flags;
    c->calls++;
    if (!is_guest_addr(name) || (name->lpszShortNameA && !is_guest_addr(name->lpszShortNameA))) c->bad_addr++;
    if (c->mode == 1) RaiseException(H17_SEH_CODE, 0, 0, NULL);
    if (c->mode == 2) { SetEvent(c->ev_in); Sleep(INFINITE); }
    return TRUE;
}

typedef struct {
    DPL3_t *dpl;
    const void *addr;
    DWORD addr_sz;
    DP4A_t *dp4;
    DWORD grp;
    int which; /* 0 = EnumAddress, 1 = EnumPlayers, 2 = EnumGroups, 3 = EnumGroupPlayers */
    DpCbCtx *cb;
} DpCallArg;

static void dp_tramp(void *p)
{
    DpCallArg *a = (DpCallArg *)p;
    if (a->which == 0) a->dpl->lpVtbl->EnumAddress(a->dpl, (void *)dp_enum_addr_cb, a->addr, a->addr_sz, a->cb);
    else if (a->which == 1) a->dp4->lpVtbl->EnumPlayers(a->dp4, NULL, (void *)dp_enum_players_cb, a->cb, 0);
    else if (a->which == 2) a->dp4->lpVtbl->EnumGroups(a->dp4, NULL, (void *)dp_enum_players_cb, a->cb, 0);
    else if (a->which == 3) a->dp4->lpVtbl->EnumGroupPlayers(a->dp4, a->grp, NULL, (void *)dp_enum_players_cb, a->cb, 0);
}

static DWORD WINAPI dp_term_thread(LPVOID p) { dp_tramp(p); return 0; }

static void test_dplay_atend(void)
{
    HMODULE h = LoadLibraryA("dplayx.dll");
    CHECK(h != NULL, "LoadLibraryA(dplayx)");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_DPLC)(const GUID *, void **, void *, void *, DWORD);
    typedef HRESULT (WINAPI *fn_DPC)(const GUID *, void **, void *);
    fn_DPLC pDPLC = (fn_DPLC)GetProcAddress(h, "DirectPlayLobbyCreateA");
    fn_DPC pDPC = (fn_DPC)GetProcAddress(h, "DirectPlayCreate");
    CHECK(pDPLC && pDPC, "resolve DirectPlayLobbyCreateA/DirectPlayCreate");
    if (!pDPLC || !pDPC) return;

    /* 1) IDirectPlayLobby3::EnumAddress */
    IUnknown *dpl_u = NULL;
    HRESULT hr = pDPLC(NULL, (void **)&dpl_u, NULL, NULL, 0);
    CHECK(SUCCEEDED(hr) && dpl_u, "DirectPlayLobbyCreateA hr=0x%lX", hr);
    if (SUCCEEDED(hr) && dpl_u) {
        DPL3_t *dpl = NULL;
        hr = IUnknown_QueryInterface(dpl_u, &IID_IDirectPlayLobby3A_t, (void **)&dpl);
        IUnknown_Release(dpl_u);
        CHECK(SUCCEEDED(hr) && dpl, "QI IDirectPlayLobby3A hr=0x%lX", hr);
        if (SUCCEEDED(hr) && dpl) {
            BYTE abuf[256];
            DWORD asz = sizeof(abuf);
            const char *host = "127.0.0.1";
            hr = dpl->lpVtbl->CreateAddress(dpl, &DPSPGUID_TCPIP_t, &DPAID_INet_t, host, (DWORD)strlen(host) + 1, abuf, &asz);
            CHECK(SUCCEEDED(hr) && asz > 0, "DPL CreateAddress hr=0x%lX sz=%lu", hr, asz);

            DpCbCtx c = { 0, 0, 0, NULL };
            hr = dpl->lpVtbl->EnumAddress(dpl, (void *)dp_enum_addr_cb, abuf, asz, &c);
            CHECK(SUCCEEDED(hr) && c.calls >= 2 && c.bad_addr == 0,
                  "DPL EnumAddress normal hr=0x%lX calls=%d bad=%d", hr, c.calls, c.bad_addr);

            /* SEH unwind */
            DpCbCtx cs = { 1, 0, 0, NULL };
            DpCallArg arg = { dpl, abuf, asz, NULL, 0, 0, &cs };
            struct seh_ctx sctx = { 0 };
            int caught = seh_call(dp_tramp, &arg, &sctx);
            CHECK(caught && sctx.code == H17_SEH_CODE && cs.bad_addr == 0,
                  "DPL EnumAddress SEH caught=%d code=0x%lX", caught, sctx.code);

            /* TerminateThread inside EnumAddress */
            DpCbCtx ct = { 2, 0, 0, CreateEventA(NULL, TRUE, FALSE, NULL) };
            arg.cb = &ct;
            HANDLE th = CreateThread(NULL, 0, dp_term_thread, &arg, 0, NULL);
            CHECK(th != NULL, "CreateThread DPL EnumAddress term");
            if (th) {
                CHECK(WaitForSingleObject(ct.ev_in, 2000) == WAIT_OBJECT_0, "DPL EnumAddress entered cb");
                CHECK(TerminateThread(th, 1) != 0, "TerminateThread DPL EnumAddress");
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "DPL EnumAddress worker joined");
                CloseHandle(th);
            }
            CloseHandle(ct.ev_in);
            dpl->lpVtbl->Release(dpl);
        }
    }

    /* 2) IDirectPlay4A::EnumPlayers / EnumGroups / EnumGroupPlayers */
    IUnknown *dp_u = NULL;
    hr = pDPC(&DPSPGUID_TCPIP_t, (void **)&dp_u, NULL);
    CHECK(SUCCEEDED(hr) && dp_u, "DirectPlayCreate hr=0x%lX", hr);
    if (SUCCEEDED(hr) && dp_u) {
        DP4A_t *dp4 = NULL;
        hr = IUnknown_QueryInterface(dp_u, &IID_IDirectPlay4A_t, (void **)&dp4);
        IUnknown_Release(dp_u);
        CHECK(SUCCEEDED(hr) && dp4, "QI IDirectPlay4A hr=0x%lX", hr);
        if (SUCCEEDED(hr) && dp4) {
            DPSESSIONDESC2_t sd;
            memset(&sd, 0, sizeof(sd));
            sd.dwSize = sizeof(sd);
            sd.guidApplication = APP_GUID_t;
            sd.dwMaxPlayers = 8;
            sd.lpszSessionNameA = "H17Sess";
            hr = dp4->lpVtbl->Open(dp4, &sd, 2u /* DPOPEN_CREATE */);
            CHECK(SUCCEEDED(hr), "DP4 Open(CREATE) hr=0x%lX", hr);

            DWORD pid = 0, gid = 0;
            DPNAME_t pn = { sizeof(DPNAME_t), 0, { (WCHAR *)"P1" }, { (WCHAR *)"PlayerOne" } };
            DPNAME_t gn = { sizeof(DPNAME_t), 0, { (WCHAR *)"G1" }, { (WCHAR *)"GroupOne" } };
            hr = dp4->lpVtbl->CreatePlayer(dp4, &pid, &pn, NULL, NULL, 0, 0);
            CHECK(SUCCEEDED(hr) && pid != 0, "DP4 CreatePlayer hr=0x%lX", hr);
            hr = dp4->lpVtbl->CreateGroup(dp4, &gid, &gn, NULL, 0, 0);
            CHECK(SUCCEEDED(hr) && gid != 0, "DP4 CreateGroup hr=0x%lX", hr);
            hr = dp4->lpVtbl->AddPlayerToGroup(dp4, gid, pid);
            CHECK(SUCCEEDED(hr), "DP4 AddPlayerToGroup hr=0x%lX", hr);

            for (int w = 1; w <= 3; w++) {
                DpCbCtx c = { 0, 0, 0, NULL };
                DpCallArg a = { NULL, NULL, 0, dp4, gid, w, &c };
                dp_tramp(&a);
                CHECK(c.calls >= 1 && c.bad_addr == 0, "DP4 enum(%d) normal calls=%d bad=%d", w, c.calls, c.bad_addr);

                DpCbCtx cs = { 1, 0, 0, NULL };
                a.cb = &cs;
                struct seh_ctx sctx = { 0 };
                int caught = seh_call(dp_tramp, &a, &sctx);
                CHECK(caught && sctx.code == H17_SEH_CODE && cs.bad_addr == 0,
                      "DP4 enum(%d) SEH caught=%d code=0x%lX", w, caught, sctx.code);
            }

            /* TerminateThread inside EnumPlayers */
            DpCbCtx ct = { 2, 0, 0, CreateEventA(NULL, TRUE, FALSE, NULL) };
            DpCallArg at = { NULL, NULL, 0, dp4, gid, 1, &ct };
            HANDLE th = CreateThread(NULL, 0, dp_term_thread, &at, 0, NULL);
            CHECK(th != NULL, "CreateThread DP4 EnumPlayers term");
            if (th) {
                CHECK(WaitForSingleObject(ct.ev_in, 2000) == WAIT_OBJECT_0, "DP4 EnumPlayers entered cb");
                CHECK(TerminateThread(th, 1) != 0, "TerminateThread DP4 EnumPlayers");
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "DP4 EnumPlayers worker joined");
                CloseHandle(th);
            }
            CloseHandle(ct.ev_in);
            dp4->lpVtbl->Close(dp4);
            dp4->lpVtbl->Release(dp4);
        }
    }
}

/* =====================================================================
 * 5. H17G-7 / SIB-H16CB2-15 (shell32_ui.cpp): Control_RunDLLW & ShellView
 * ===================================================================== */
static volatile LONG g_cpl_start_calls = 0;
static volatile LONG g_cpl_guest_ok = 0;
static volatile LONG g_cpl_param_ok = 0;
static volatile LONG g_cpl_exit_calls = 0;
static volatile LONG g_cpl_raise = 0;

__declspec(dllexport) LONG WINAPI CPlApplet(HWND hWnd, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    (void)hWnd; (void)lParam1;
    if (uMsg == 1 /* CPL_INIT */) return 1;
    if (uMsg == 2 /* CPL_GETCOUNT */) return 1;
    if (uMsg == 10 /* CPL_STARTWPARMSW */) {
        InterlockedIncrement(&g_cpl_start_calls);
        const WCHAR *p = (const WCHAR *)lParam2;
        /* Verify p is in guest memory AND allocated from the guest process heap (not host glibc malloc). */
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        if (is_guest_addr(p) && VirtualQuery(p, &mbi, sizeof(mbi)) &&
            mbi.Type == MEM_PRIVATE && HeapValidate(GetProcessHeap(), 0, p))
            InterlockedIncrement(&g_cpl_guest_ok);
        if (p && wcscmp(p, L"h17_param_test") == 0) InterlockedIncrement(&g_cpl_param_ok);
        if (g_cpl_raise) RaiseException(H17_SEH_CODE, 0, 0, NULL);
        return 1;
    }
    if (uMsg == 7 /* CPL_EXIT */) {
        InterlockedIncrement(&g_cpl_exit_calls);
        return 0;
    }
    return 0;
}

typedef void (WINAPI *fn_Control_RunDLLW)(HWND, HINSTANCE, LPCWSTR, int);
typedef void (WINAPI *fn_Control_RunDLLA)(HWND, HINSTANCE, LPCSTR, int);
typedef struct {
    fn_Control_RunDLLW fn;
    LPCWSTR cmd;
} CplCallArg;
typedef struct {
    fn_Control_RunDLLA fn;
    LPCSTR cmd;
} CplCallArgA;

static void cpl_seh_tramp(void *p)
{
    CplCallArg *a = (CplCallArg *)p;
    a->fn(NULL, NULL, a->cmd, SW_SHOWNORMAL);
}
static void cpl_seh_tramp_a(void *p)
{
    CplCallArgA *a = (CplCallArgA *)p;
    a->fn(NULL, NULL, a->cmd, SW_SHOWNORMAL);
}

/* Mock IShellFolder to verify SHCreateShellFolderView::GetItemObject passes guest-stack IIDs */
static const GUID IID_IShellFolder_t = { 0x000214e6, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IContextMenu_t = { 0x000214e4, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct MockSF MockSF;
typedef struct MockSFVtbl {
    HRESULT (WINAPI *QueryInterface)(MockSF *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockSF *);
    ULONG   (WINAPI *Release)(MockSF *);
    HRESULT (WINAPI *ParseDisplayName)(MockSF *, HWND, void *, LPWSTR, ULONG *, void **, ULONG *);
    HRESULT (WINAPI *EnumObjects)(MockSF *, HWND, DWORD, void **);
    HRESULT (WINAPI *BindToObject)(MockSF *, const void *, void *, REFIID, void **);
    HRESULT (WINAPI *BindToStorage)(MockSF *, const void *, void *, REFIID, void **);
    HRESULT (WINAPI *CompareIDs)(MockSF *, LPARAM, const void *, const void *);
    HRESULT (WINAPI *CreateViewObject)(MockSF *, HWND, REFIID, void **);
} MockSFVtbl;
struct MockSF {
    const MockSFVtbl *lpVtbl;
    LONG refs;
    int qi_calls;
    int cvo_calls;
    int bad_riid;
};

static HRESULT WINAPI msf_qi(MockSF *m, REFIID riid, void **ppv)
{
    m->qi_calls++;
    if (!is_guest_addr(riid)) m->bad_riid++;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IShellFolder_t)) {
        InterlockedIncrement(&m->refs);
        *ppv = m;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI msf_addref(MockSF *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI msf_release(MockSF *m) { return (ULONG)InterlockedDecrement(&m->refs); }
static HRESULT WINAPI msf_stub4(MockSF *m, HWND h, void *b, LPWSTR s, ULONG *e, void **p, ULONG *a) { (void)m;(void)h;(void)b;(void)s;(void)e;(void)p;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI msf_stub5(MockSF *m, HWND h, DWORD f, void **p) { (void)m;(void)h;(void)f;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI msf_stub6(MockSF *m, const void *p, void *b, REFIID r, void **o) { (void)m;(void)p;(void)b;(void)r;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI msf_stub7(MockSF *m, LPARAM l, const void *a, const void *b) { (void)m;(void)l;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI msf_cvo(MockSF *m, HWND h, REFIID riid, void **ppv)
{
    (void)h;
    m->cvo_calls++;
    if (!is_guest_addr(riid)) m->bad_riid++;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static const MockSFVtbl g_msf_vtbl = {
    msf_qi, msf_addref, msf_release,
    msf_stub4, msf_stub5, msf_stub6, msf_stub6, msf_stub7, msf_cvo
};

typedef struct SFV_CREATE_t {
    UINT cbSize;
    void *pshf;
    void *psvOuter;
    void *psfvcb;
} SFV_CREATE_t;

typedef struct ISV_t ISV_t;
typedef struct ISVVtbl_t {
    HRESULT (WINAPI *QueryInterface)(ISV_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISV_t *);
    ULONG   (WINAPI *Release)(ISV_t *);
    void *pad[11]; /* GetWindow, ContextSensitiveHelp, TranslateAccelerator, EnableModeless, UIActivate, Refresh, CreateViewWindow, DestroyViewWindow, GetCurrentInfo, AddPropertySheetPages, SaveViewState */
    HRESULT (WINAPI *SelectItem)(ISV_t *, const void *, UINT);
    HRESULT (WINAPI *GetItemObject)(ISV_t *, UINT, REFIID, void **);
} ISVVtbl_t;
struct ISV_t { const ISVVtbl_t *lpVtbl; };

static void test_shell32_ui_guest_staging(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "LoadLibraryA(shell32)");
    if (!sh) return;

    /* 1) Control_RunDLLW rest_buf guest-heap staging + SEH unwind */
    fn_Control_RunDLLW pRunW = (fn_Control_RunDLLW)GetProcAddress(sh, "Control_RunDLLW");
    CHECK(pRunW != NULL, "resolve Control_RunDLLW");
    if (pRunW) {
        /* Confirm self-export CPlApplet is resolvable */
        void *self_cb = (void *)GetProcAddress(GetModuleHandleA(NULL), "CPlApplet");
        CHECK(self_cb != NULL, "self exe exports CPlApplet");

        WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
        DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
        CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\",h17_param_test", exe);

        g_cpl_start_calls = g_cpl_guest_ok = g_cpl_param_ok = g_cpl_exit_calls = g_cpl_raise = 0;
        pRunW(NULL, NULL, cmd, SW_SHOWNORMAL);
        CHECK(g_cpl_start_calls == 1, "Control_RunDLLW CPlApplet start calls=%ld", g_cpl_start_calls);
        CHECK(g_cpl_guest_ok == 1, "H17G-7: Control_RunDLLW rest_buf must be in guest memory (not host malloc)");
        CHECK(g_cpl_param_ok == 1, "Control_RunDLLW rest_buf string content mismatch");
        CHECK(g_cpl_exit_calls == 1, "Control_RunDLLW CPL_EXIT calls=%ld", g_cpl_exit_calls);

        /* SEH unwind out of CPlApplet */
        g_cpl_start_calls = g_cpl_guest_ok = g_cpl_param_ok = g_cpl_exit_calls = 0;
        g_cpl_raise = 1;
        CplCallArg arg = { pRunW, cmd };
        struct seh_ctx sctx = { 0 };
        int caught = seh_call(cpl_seh_tramp, &arg, &sctx);
        g_cpl_raise = 0;
        CHECK(caught && sctx.code == H17_SEH_CODE && g_cpl_guest_ok == 1,
              "Control_RunDLLW SEH unwind caught=%d code=0x%lX guest_ok=%ld", caught, sctx.code, g_cpl_guest_ok);
    }

    /* 1b) Control_RunDLLA guest-heap staging + SEH unwind (no host std::string/wstr leak) */
    fn_Control_RunDLLA pRunA = (fn_Control_RunDLLA)GetProcAddress(sh, "Control_RunDLLA");
    CHECK(pRunA != NULL, "resolve Control_RunDLLA");
    if (pRunA) {
        char exe_a[MAX_PATH], cmd_a[MAX_PATH + 64];
        DWORD n = GetModuleFileNameA(NULL, exe_a, MAX_PATH);
        CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameA(Control_RunDLLA)");
        snprintf(cmd_a, sizeof(cmd_a), "\"%s\",h17_param_test", exe_a);

        g_cpl_start_calls = g_cpl_guest_ok = g_cpl_param_ok = g_cpl_exit_calls = g_cpl_raise = 0;
        pRunA(NULL, NULL, cmd_a, SW_SHOWNORMAL);
        CHECK(g_cpl_start_calls == 1 && g_cpl_guest_ok == 1 && g_cpl_param_ok == 1 && g_cpl_exit_calls == 1,
              "Control_RunDLLA normal start=%ld guest=%ld param=%ld exit=%ld",
              g_cpl_start_calls, g_cpl_guest_ok, g_cpl_param_ok, g_cpl_exit_calls);

        g_cpl_start_calls = g_cpl_guest_ok = g_cpl_param_ok = g_cpl_exit_calls = 0;
        g_cpl_raise = 1;
        CplCallArgA arga = { pRunA, cmd_a };
        struct seh_ctx sctxa = { 0 };
        int caught_a = seh_call(cpl_seh_tramp_a, &arga, &sctxa);
        g_cpl_raise = 0;
        CHECK(caught_a && sctxa.code == H17_SEH_CODE && g_cpl_guest_ok == 1,
              "Control_RunDLLA SEH unwind caught=%d code=0x%lX guest_ok=%ld", caught_a, sctxa.code, g_cpl_guest_ok);
    }

    /* 2) SHCreateShellFolderView GetItemObject guest-stack IIDs */
    typedef HRESULT (WINAPI *fn_SHCreateSFV)(const SFV_CREATE_t *, ISV_t **);
    fn_SHCreateSFV pSFV = (fn_SHCreateSFV)GetProcAddress(sh, "SHCreateShellFolderView");
    CHECK(pSFV != NULL, "resolve SHCreateShellFolderView");
    if (pSFV) {
        MockSF sf = { &g_msf_vtbl, 1, 0, 0, 0 };
        SFV_CREATE_t cr = { sizeof(SFV_CREATE_t), &sf, NULL, NULL };
        ISV_t *sv = NULL;
        HRESULT hr = pSFV(&cr, &sv);
        CHECK(SUCCEEDED(hr) && sv != NULL, "SHCreateShellFolderView hr=0x%lX", hr);
        if (SUCCEEDED(hr) && sv) {
            void *out = NULL;
            sv->lpVtbl->GetItemObject(sv, 0 /* SVGIO_BACKGROUND */, &IID_IContextMenu_t, &out);
            CHECK(sf.qi_calls >= 1 && sf.cvo_calls == 1 && sf.bad_riid == 0,
                  "H17G-7: ShellFolderView GetItemObject guest IIDs (qi=%d cvo=%d bad_riid=%d)",
                  sf.qi_calls, sf.cvo_calls, sf.bad_riid);
            sv->lpVtbl->Release(sv);
        }
    }
}

int main(int argc, char **argv)
{
#ifdef __x86_64__
    if (argc >= 2 && strcmp(argv[1], "--child-seh-guard") == 0)
        return run_child_seh_guard();
    test_h17e9_seh_guard();
    test_h17e11_func_table_cb();
#else
    (void)argc; (void)argv;
#endif
    test_efs_raw_unwind();
    test_tree_sec_atend();
    test_dplay_atend();
    test_shell32_ui_guest_staging();

    printf("test_h17_sehtail_1440: pass=%ld fail=%ld\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_H17_SEHTAIL_1440 OK\n");
        return 0;
    }
    return 1;
}
