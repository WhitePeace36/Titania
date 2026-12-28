/* Regression test for Bug Hunt 19 Slice 1 Core / Anti-Cheat / Handle-Inherit / SEH / Caps:
 *   - H19A-4: Atomic HANDLE_FLAG_INHERIT on file mappings, \KnownDlls sections, and mailslots.
 *   - H19A-5: TT_NT_BRIDGE + tt_hooked_nt on RtlQueryModuleInformation, VirtualProtectFromApp,
 *             UnmapViewOfFile2, Wow64SuspendThread, TerminateProcessOnMemoryExhaustion,
 *             RtlGetNativeSystemInformation, RtlWow64SuspendThread (+ x64 RtlWow64Get/SetThreadContext).
 *   - H19A-6: tt_vm_hide_range on process_suspend pe_recs and file_map map_image_view staging tmp.
 *   - H19A-7: UnwindUndo on qbuf in get_thread_desc_via_nt (no guest-heap leak on SEH unwind).
 *   - H19A-8: Artificial cap removals & fallible allocation in ntdll_ktm_syscalls, ntdll_syscalls_ext,
 *             ntdll_sysinfo, ntdll_proc_rtl, spawn, and kernel32_win10_txf. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;
#define ST_OK                    ((NTSTATUS)0x00000000)
#define ST_INFO_LENGTH_MISMATCH  ((NTSTATUS)0xC0000004)
#define ST_INVALID_PARAMETER     ((NTSTATUS)0xC000000D)
#define ST_BUFFER_TOO_SMALL      ((NTSTATUS)0xC0000023)
#define ST_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

static int g_pass, g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* ================================================================== SEH helper (x64 & i386) */
struct seh_ctx {
    DWORD code;
};

#ifdef _WIN64
int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
static struct seh_ctx *volatile g_seh64_ctx;
__asm__(
    ".text\n"
    ".globl seh_call\n"
    ".def seh_call; .scl 2; .type 32; .endef\n"
    ".seh_proc seh_call\n"
    "seh_call:\n"
    "\tsubq $56, %rsp\n"
    "\t.seh_stackalloc 56\n"
    "\t.seh_endprologue\n"
    "\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, g_seh64_ctx(%rip)\n"
    "\tmovq %rcx, %rax\n"
    "\tmovq %rdx, %rcx\n"
    "\tcall *%rax\n"
    "\txorl %eax, %eax\n"
    ".globl seh_call_land\n"
    "seh_call_land:\n"
    "\taddq $56, %rsp\n"
    "\tretq\n"
    ".seh_endproc\n");

__attribute__((used))
EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (g_seh64_ctx) g_seh64_ctx->code = r->ExceptionCode;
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

/* ================================================================== Inline hook helper */
typedef struct {
    void *addr;
    BYTE orig[16];
    SIZE_T len;
} hook_t;

static int hook_install(void *target, void *detour, hook_t *h)
{
    DWORD old = 0;
#ifdef _WIN64
    BYTE patch[12];
    uintptr_t dst = (uintptr_t)detour;
    patch[0] = 0x48; patch[1] = 0xB8;
    memcpy(patch + 2, &dst, 8);
    patch[10] = 0xFF; patch[11] = 0xE0;
    h->len = sizeof patch;
#else
    BYTE patch[5];
    int32_t rel = (int32_t)((uintptr_t)detour - ((uintptr_t)target + 5));
    patch[0] = 0xE9;
    memcpy(patch + 1, &rel, 4);
    h->len = sizeof patch;
#endif
    h->addr = target;
    memcpy(h->orig, target, h->len);
    if (!VirtualProtect(target, h->len, PAGE_EXECUTE_READWRITE, &old)) return 0;
    memcpy(target, patch, h->len);
    FlushInstructionCache(GetCurrentProcess(), target, h->len);
    VirtualProtect(target, h->len, old, &old);
    return 1;
}

static void hook_remove(hook_t *h)
{
    DWORD old = 0;
    if (!h->addr) return;
    if (VirtualProtect(h->addr, h->len, PAGE_EXECUTE_READWRITE, &old)) {
        memcpy(h->addr, h->orig, h->len);
        FlushInstructionCache(GetCurrentProcess(), h->addr, h->len);
        VirtualProtect(h->addr, h->len, old, &old);
    }
    h->addr = NULL;
}

/* ================================================================== 1. H19A-6: Hidden mmaps (pe_recs + map_image_view tmp) */
#define H6_BASE_CAP 512
typedef struct {
    uintptr_t bases[H6_BASE_CAP];
    int nbases;
    volatile LONG stop;
    volatile LONG leaked;
    uintptr_t leak_base;
    SIZE_T leak_size;
} h6_scan_t;

static int h6_in_baseline(const h6_scan_t *s, uintptr_t b)
{
    for (int i = 0; i < s->nbases; i++) if (s->bases[i] == b) return 1;
    return 0;
}

static void h6_snapshot(h6_scan_t *s, SIZE_T min_sz, SIZE_T max_sz)
{
    s->nbases = 0;
    uintptr_t addr = 0x10000u;
    MEMORY_BASIC_INFORMATION mbi;
    for (;;) {
        memset(&mbi, 0, sizeof mbi);
        if (!VirtualQuery((const void *)addr, &mbi, sizeof mbi) || !mbi.RegionSize) break;
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.Protect == PAGE_READWRITE &&
            mbi.RegionSize >= min_sz && mbi.RegionSize <= max_sz && s->nbases < H6_BASE_CAP) {
            s->bases[s->nbases++] = (uintptr_t)mbi.AllocationBase;
        }
        uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }
}

static DWORD WINAPI h6_dummy_thread(void *arg)
{
    WaitForSingleObject((HANDLE)arg, 5000);
    return 0;
}

static DWORD WINAPI h6_img_scanner(void *arg)
{
    h6_scan_t *s = (h6_scan_t *)arg;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        uintptr_t addr = 0x10000u;
        MEMORY_BASIC_INFORMATION mbi;
        for (;;) {
            memset(&mbi, 0, sizeof mbi);
            if (!VirtualQuery((const void *)addr, &mbi, sizeof mbi) || !mbi.RegionSize) break;
            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.Protect == PAGE_READWRITE &&
                mbi.RegionSize >= (5u << 20) && mbi.RegionSize <= (8u << 20) &&
                !h6_in_baseline(s, (uintptr_t)mbi.AllocationBase)) {
                s->leak_base = (uintptr_t)mbi.BaseAddress;
                s->leak_size = mbi.RegionSize;
                InterlockedIncrement(&s->leaked);
                return 0;
            }
            uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
            if (next <= addr) break;
            addr = next;
        }
    }
    return 0;
}

static int create_big_pe_file(const WCHAR *path, DWORD img_sz)
{
    BYTE hdr[4096];
    memset(hdr, 0, sizeof hdr);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)hdr;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(hdr + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x0000000140000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x10000000u;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(nt->OptionalHeader);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x1000;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = img_sz;
    nt->OptionalHeader.SizeOfHeaders = 0x1000;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.DllCharacteristics = IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec->Name, ".rdata\0", 8);
    sec->Misc.VirtualSize = img_sz - 0x1000;
    sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = img_sz - 0x1000;
    sec->PointerToRawData = 0x1000;
    sec->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, hdr, sizeof hdr, &wr, NULL) && wr == sizeof hdr;
    if (ok) {
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)img_sz;
        ok = SetFilePointerEx(hf, li, NULL, FILE_BEGIN) && SetEndOfFile(hf);
    }
    CloseHandle(hf);
    return ok ? 1 : 0;
}

static void test_h19a6_hidden_mmaps(void)
{
    /* 6a. pe_recs in process_suspend.cpp: first SuspendThread allocates PE_ALL * sizeof(pe_rec) (~100-200 KiB). */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, h6_dummy_thread, ev, 0, NULL);
    CHECK(ev && th, "H19A-6a setup");
    if (ev && th) {
        Sleep(10);
        h6_scan_t base;
        memset(&base, 0, sizeof base);
        h6_snapshot(&base, 0x10000u, 0x200000u);

        DWORD sc = SuspendThread(th);
        CHECK(sc != (DWORD)-1, "H19A-6a SuspendThread (%lu)", GetLastError());
        if (sc != (DWORD)-1) ResumeThread(th);

        /* Scan for any new MEM_PRIVATE PAGE_READWRITE region >= 64 KiB (pe_recs). */
        uintptr_t addr = 0x10000u, leaked_base = 0;
        SIZE_T leaked_sz = 0;
        MEMORY_BASIC_INFORMATION mbi;
        for (;;) {
            memset(&mbi, 0, sizeof mbi);
            if (!VirtualQuery((const void *)addr, &mbi, sizeof mbi) || !mbi.RegionSize) break;
            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.Protect == PAGE_READWRITE &&
                mbi.RegionSize >= 0x10000u && mbi.RegionSize <= 0x200000u &&
                !h6_in_baseline(&base, (uintptr_t)mbi.AllocationBase)) {
                leaked_base = (uintptr_t)mbi.BaseAddress;
                leaked_sz = mbi.RegionSize;
                break;
            }
            uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
            if (next <= addr) break;
            addr = next;
        }
        SetEvent(ev);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CloseHandle(ev);
        CHECK(leaked_base == 0, "H19A-6a pe_recs host mmap exposed to VirtualQuery (base=%p size=%#Ix)",
              (void *)leaked_base, leaked_sz);
    }

    /* 6b. map_image_view staging tmp in file_map.cpp: 6 MiB SEC_IMAGE mapping. */
    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "H19A-6b GetTempPathW");
    if (!n) return;
    swprintf(fpath, MAX_PATH, L"%sh19a6_img_%lu.dll", tmpdir, GetCurrentProcessId());
    CHECK(create_big_pe_file(fpath, 6u << 20), "H19A-6b create 6 MiB PE");

    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE hm = (hf != INVALID_HANDLE_VALUE) ? CreateFileMappingW(hf, NULL, PAGE_EXECUTE_READ | SEC_IMAGE, 0, 0, NULL) : NULL;
    CHECK(hm != NULL, "H19A-6b CreateFileMapping(SEC_IMAGE) (%lu)", GetLastError());
    if (hm) {
        h6_scan_t sc;
        memset(&sc, 0, sizeof sc);
        h6_snapshot(&sc, 5u << 20, 8u << 20);
        HANDLE sth = CreateThread(NULL, 0, h6_img_scanner, &sc, 0, NULL);
        CHECK(sth != NULL, "H19A-6b scanner thread");
        if (sth) {
            for (int i = 0; i < 40 && !InterlockedCompareExchange(&sc.leaked, 0, 0); i++) {
                void *v = MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 0);
                if (v) UnmapViewOfFile(v);
            }
            InterlockedExchange(&sc.stop, 1);
            WaitForSingleObject(sth, 5000);
            CloseHandle(sth);
        }
        CloseHandle(hm);
        CHECK(sc.leaked == 0, "H19A-6b map_image_view staging tmp exposed to VirtualQuery (base=%p size=%#Ix)",
              (void *)sc.leak_base, sc.leak_size);
    }
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    DeleteFileW(fpath);
}

/* ================================================================== 2. H19A-4: Atomic HANDLE_FLAG_INHERIT */
static void test_h19a4_atomic_inherit(void)
{
    SECURITY_ATTRIBUTES sa_inh = { sizeof sa_inh, NULL, TRUE };
    SECURITY_ATTRIBUTES sa_no  = { sizeof sa_no, NULL, FALSE };
    DWORD flags = 0;

    /* 4a. File mapping */
    HANDLE hm1 = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa_inh, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(hm1 && GetHandleInformation(hm1, &flags) && (flags & HANDLE_FLAG_INHERIT) != 0,
          "H19A-4a CreateFileMappingW inherit=TRUE flags=%#lx", flags);
    if (hm1) CloseHandle(hm1);
    HANDLE hm0 = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa_no, PAGE_READWRITE, 0, 4096, NULL);
    flags = 0xFF;
    CHECK(hm0 && GetHandleInformation(hm0, &flags) && (flags & HANDLE_FLAG_INHERIT) == 0,
          "H19A-4a CreateFileMappingW inherit=FALSE flags=%#lx", flags);
    if (hm0) CloseHandle(hm0);

    /* 4b. \KnownDlls section via NtOpenSection(OBJ_INHERIT) */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *open_sec_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
    open_sec_t pOpenSec = (open_sec_t)(void *)GetProcAddress(nt, "NtOpenSection");
    CHECK(pOpenSec != NULL, "H19A-4b NtOpenSection");
    if (pOpenSec) {
#ifdef _WIN64
        const WCHAR *kd_path = L"\\KnownDlls\\kernel32.dll";
#else
        const WCHAR *kd_path = L"\\KnownDlls32\\kernel32.dll";
#endif
        UNICODE_STRING_ us = { (USHORT)(wcslen(kd_path) * 2), (USHORT)((wcslen(kd_path) + 1) * 2), (PWSTR)kd_path };
        OBJECT_ATTRIBUTES_ oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        oa.ObjectName = &us;
        oa.Attributes = 0x42 /* OBJ_CASE_INSENSITIVE | OBJ_INHERIT */;
        HANDLE hs = NULL;
        NTSTATUS st = pOpenSec(&hs, SECTION_MAP_READ, &oa);
        flags = 0;
        CHECK(st == ST_OK && hs != NULL && GetHandleInformation(hs, &flags) && (flags & HANDLE_FLAG_INHERIT) != 0,
              "H19A-4b KnownDlls NtOpenSection(OBJ_INHERIT) st=%#lx flags=%#lx", (unsigned long)st, flags);
        if (hs) CloseHandle(hs);
    }

    /* 4c. Mailslot */
    WCHAR ms_name[128];
    swprintf(ms_name, 128, L"\\\\.\\mailslot\\h19a4_%lu", GetCurrentProcessId());
    HANDLE hms = CreateMailslotW(ms_name, 0, 0, &sa_inh);
    flags = 0;
    CHECK(hms != INVALID_HANDLE_VALUE && GetHandleInformation(hms, &flags) && (flags & HANDLE_FLAG_INHERIT) != 0,
          "H19A-4c CreateMailslotW inherit=TRUE flags=%#lx err=%lu", flags, GetLastError());
    if (hms != INVALID_HANDLE_VALUE) CloseHandle(hms);
}

/* ================================================================== 3. H19A-5: TT_NT_BRIDGE + tt_hooked_nt */
static HMODULE g_kb, g_exe;
static uintptr_t g_kb_lo, g_kb_hi, g_exe_lo, g_exe_hi;
static volatile LONG g_h5_hits[9];
static volatile LONG g_h5_bad;
static char g_h5_bad_msg[256];

static void h5_bad(const char *what, const char *why, const void *a, const void *b)
{
    if (InterlockedIncrement(&g_h5_bad) == 1)
        snprintf(g_h5_bad_msg, sizeof g_h5_bad_msg, "%s: %s (%p, %p)", what, why, a, b);
}

static int in_mod(uintptr_t pc, uintptr_t lo, uintptr_t hi) { return pc >= lo && pc < hi; }

#ifdef _WIN64
static __attribute__((noinline)) void h5_check_unwind(void *ret, const char *what)
{
    CONTEXT c;
    RtlCaptureContext(&c);
    int own = 1, i;
    for (i = 0; i < 24; i++) {
        DWORD64 base = 0, frame = 0, sp = c.Rsp;
        void *hd = NULL;
        if (own && c.Rip == (DWORD64)(uintptr_t)ret) own = 0;
        if (!own && !in_mod((uintptr_t)c.Rip, g_kb_lo, g_kb_hi)) break;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(c.Rip, &base, NULL);
        if (!rf) { h5_bad(what, "no RUNTIME_FUNCTION during unwind", (void *)(uintptr_t)c.Rip, (void *)(intptr_t)i); return; }
        if (base != (DWORD64)(uintptr_t)(own ? g_exe : g_kb)) {
            h5_bad(what, own ? "hook frame left exe" : "kernelbase frame base mismatch", (void *)(uintptr_t)base, (void *)(uintptr_t)c.Rip);
            return;
        }
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c.Rip, rf, &c, &hd, &frame, NULL);
        if (c.Rsp <= sp) { h5_bad(what, "rsp did not grow", (void *)(uintptr_t)sp, (void *)(uintptr_t)c.Rsp); return; }
    }
    if (own || i == 24) { h5_bad(what, "failed to unwind through kernelbase", (void *)(uintptr_t)c.Rip, ret); return; }
    if (!in_mod((uintptr_t)c.Rip, g_exe_lo, g_exe_hi)) {
        h5_bad(what, "unwound outside test exe (missing TT_NT_BRIDGE?)", (void *)(uintptr_t)c.Rip, (void *)g_exe);
        return;
    }
    DWORD64 base = 0;
    if (!RtlLookupFunctionEntry(c.Rip, &base, NULL) || base != (DWORD64)(uintptr_t)g_exe) {
        h5_bad(what, "caller frame has no exe RUNTIME_FUNCTION", (void *)(uintptr_t)c.Rip, (void *)(uintptr_t)base);
        return;
    }
}
#endif

static __attribute__((noinline)) void h5_seen(void *ret, int idx, const char *what)
{
    InterlockedIncrement(&g_h5_hits[idx]);
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    if (!in_mod((uintptr_t)ret, g_kb_lo, g_kb_hi)) {
        h5_bad(what, "return address not in kernelbase.dll", ret, (void *)g_kb);
        return;
    }
    if (!VirtualQuery(ret, &mbi, sizeof mbi) || mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE || mbi.AllocationBase != (void *)g_kb) {
        h5_bad(what, "return address not MEM_IMAGE in kernelbase", ret, mbi.AllocationBase);
        return;
    }
#ifdef _WIN64
    h5_check_unwind(ret, what);
#endif
}

static volatile LONG g_h5_qsi_mode;
static NTSTATUS WINAPI detour_NtQuerySystemInformation(int cls, void *buf, ULONG len, ULONG *ret)
{
    (void)buf; (void)len;
    LONG m = InterlockedCompareExchange(&g_h5_qsi_mode, 0, 0);
    if (m == 1) {
        h5_seen(__builtin_return_address(0), 0, "RtlQueryModuleInformation");
        if (ret) *ret = (ULONG)sizeof(void *);
        return ST_OK;
    }
    if (m == 2 && cls == 0) {
        h5_seen(__builtin_return_address(0), 1, "RtlGetNativeSystemInformation");
        if (ret) *ret = 0;
        return ST_OK;
    }
    return ST_INVALID_PARAMETER;
}

static NTSTATUS WINAPI detour_NtProtectVirtualMemory(HANDLE proc, void **base, SIZE_T *sz, ULONG prot, ULONG *oldp)
{
    (void)proc; (void)base; (void)sz; (void)prot;
    h5_seen(__builtin_return_address(0), 2, "VirtualProtectFromApp");
    if (oldp) *oldp = PAGE_READWRITE;
    return ST_OK;
}

static NTSTATUS WINAPI detour_NtUnmapViewOfSection(HANDLE proc, void *base)
{
    (void)proc; (void)base;
    h5_seen(__builtin_return_address(0), 3, "UnmapViewOfFile2");
    return ST_OK;
}

static NTSTATUS WINAPI detour_RtlWow64SuspendThread(HANDLE h, ULONG *prev)
{
    (void)h;
    h5_seen(__builtin_return_address(0), 4, "Wow64SuspendThread");
    if (prev) *prev = 0;
    return ST_OK;
}

static NTSTATUS WINAPI detour_NtSuspendThread(HANDLE h, ULONG *prev)
{
    (void)h;
    h5_seen(__builtin_return_address(0), 5, "RtlWow64SuspendThread");
    if (prev) *prev = 0;
    return ST_OK;
}

static NTSTATUS WINAPI detour_NtTerminateProcess(HANDLE h, NTSTATUS code)
{
    (void)h; (void)code;
    h5_seen(__builtin_return_address(0), 6, "TerminateProcessOnMemoryExhaustion");
    RaiseException(0xE0019A50u, 0, 0, NULL);
    return ST_OK;
}

#ifdef _WIN64
static NTSTATUS WINAPI detour_NtQueryInformationThread_h5(HANDLE h, ULONG cls, void *buf, ULONG len, ULONG *ret)
{
    (void)h; (void)cls; (void)buf; (void)len; (void)ret;
    h5_seen(__builtin_return_address(0), 7, "RtlWow64GetThreadContext");
    return ST_OK;
}

static NTSTATUS WINAPI detour_NtSetInformationThread_h5(HANDLE h, ULONG cls, const void *buf, ULONG len)
{
    (void)h; (void)cls; (void)buf; (void)len;
    h5_seen(__builtin_return_address(0), 8, "RtlWow64SetThreadContext");
    return ST_OK;
}
#endif

typedef void (WINAPI *tpome_t)(SIZE_T);
static void call_tpome(void *arg)
{
    ((tpome_t)arg)(4096);
}

static void test_h19a5_nt_bridge_and_qmi(void)
{
    g_kb = GetModuleHandleA("kernelbase.dll");
    g_exe = GetModuleHandleA(NULL);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(g_kb && g_exe && nt, "H19A-5 base modules");
    if (!g_kb || !g_exe || !nt) return;

    IMAGE_NT_HEADERS *kb_nt = (IMAGE_NT_HEADERS *)((BYTE *)g_kb + ((IMAGE_DOS_HEADER *)g_kb)->e_lfanew);
    IMAGE_NT_HEADERS *ex_nt = (IMAGE_NT_HEADERS *)((BYTE *)g_exe + ((IMAGE_DOS_HEADER *)g_exe)->e_lfanew);
    g_kb_lo = (uintptr_t)g_kb; g_kb_hi = g_kb_lo + kb_nt->OptionalHeader.SizeOfImage;
    g_exe_lo = (uintptr_t)g_exe; g_exe_hi = g_exe_lo + ex_nt->OptionalHeader.SizeOfImage;

    /* 1 & 2. RtlQueryModuleInformation + RtlGetNativeSystemInformation */
    typedef NTSTATUS (WINAPI *qmi_t)(ULONG *, ULONG, void *);
    typedef NTSTATUS (WINAPI *gnsi_t)(int, void *, ULONG, ULONG *);
    qmi_t pQMI = (qmi_t)(void *)GetProcAddress(nt, "RtlQueryModuleInformation");
    gnsi_t pGNSI = (gnsi_t)(void *)GetProcAddress(nt, "RtlGetNativeSystemInformation");
    FARPROC pQSI = GetProcAddress(nt, "NtQuerySystemInformation");
    CHECK(pQMI && pGNSI && pQSI, "H19A-5 QMI/GNSI/QSI exports");
    if (pQMI && pGNSI && pQSI) {
        hook_t hk; memset(&hk, 0, sizeof hk);
        if (hook_install(pQSI, (void *)detour_NtQuerySystemInformation, &hk)) {
            InterlockedExchange(&g_h5_qsi_mode, 1);
            ULONG ilen = 0;
            (void)pQMI(&ilen, sizeof(void *), NULL);
#ifdef _WIN64
            InterlockedExchange(&g_h5_qsi_mode, 2);
            BYTE sbi[64] = {0};
            ULONG rlen = 0;
            (void)pGNSI(0, sbi, sizeof sbi, &rlen);
#endif
            InterlockedExchange(&g_h5_qsi_mode, 0);
            hook_remove(&hk);
        }
    }

    /* 3. VirtualProtectFromApp */
    typedef BOOL (WINAPI *vpfa_t)(void *, SIZE_T, ULONG, ULONG *);
    vpfa_t pVPFA = (vpfa_t)(void *)GetProcAddress(g_kb, "VirtualProtectFromApp");
    FARPROC pNtPV = GetProcAddress(nt, "NtProtectVirtualMemory");
    CHECK(pVPFA && pNtPV, "H19A-5 VPFA/NtPV exports");
    if (pVPFA && pNtPV) {
        hook_t hk; memset(&hk, 0, sizeof hk);
        if (hook_install(pNtPV, (void *)detour_NtProtectVirtualMemory, &hk)) {
            ULONG oldp = 0;
            (void)pVPFA((void *)&g_h5_bad, 4096, PAGE_READWRITE, &oldp);
            hook_remove(&hk);
        }
    }

    /* 4. UnmapViewOfFile2 (cross-process path -> NtUnmapViewOfSection) */
    typedef BOOL (WINAPI *uv2_t)(HANDLE, void *, ULONG);
    uv2_t pUV2 = (uv2_t)(void *)GetProcAddress(g_kb, "UnmapViewOfFile2");
    FARPROC pNtUV = GetProcAddress(nt, "NtUnmapViewOfSection");
    CHECK(pUV2 && pNtUV, "H19A-5 UV2/NtUV exports");
    if (pUV2 && pNtUV) {
        WCHAR self_exe[MAX_PATH], cmd[MAX_PATH + 32];
        GetModuleFileNameW(NULL, self_exe, MAX_PATH);
        swprintf(cmd, MAX_PATH + 32, L"\"%ls\" child_sleep", self_exe);
        STARTUPINFOW si; PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        BOOL spawned = CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        CHECK(spawned, "H19A-5 spawn suspended child (%lu)", GetLastError());
        if (spawned) {
            hook_t hk; memset(&hk, 0, sizeof hk);
            if (hook_install(pNtUV, (void *)detour_NtUnmapViewOfSection, &hk)) {
                BOOL ok = pUV2(pi.hProcess, (void *)(uintptr_t)0x10000u, 0);
                CHECK(ok, "H19A-5 UnmapViewOfFile2 cross-proc failed (%lu)", GetLastError());
                hook_remove(&hk);
            }
            TerminateProcess(pi.hProcess, 0);
            WaitForSingleObject(pi.hProcess, 3000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* 5. Wow64SuspendThread (hooks RtlWow64SuspendThread) */
    typedef DWORD (WINAPI *wst_t)(HANDLE);
    wst_t pWST = (wst_t)(void *)GetProcAddress(g_kb, "Wow64SuspendThread");
    FARPROC pRWST = GetProcAddress(nt, "RtlWow64SuspendThread");
    CHECK(pWST && pRWST, "H19A-5 WST/RWST exports");
    if (pWST && pRWST) {
        hook_t hk; memset(&hk, 0, sizeof hk);
        if (hook_install(pRWST, (void *)detour_RtlWow64SuspendThread, &hk)) {
            (void)pWST(GetCurrentThread());
            hook_remove(&hk);
        }
    }

    /* 6. RtlWow64SuspendThread (hooks NtSuspendThread) */
    typedef NTSTATUS (WINAPI *rwst_t)(HANDLE, ULONG *);
    FARPROC pNtST = GetProcAddress(nt, "NtSuspendThread");
    CHECK(pRWST && pNtST, "H19A-5 RWST/NtST exports");
    if (pRWST && pNtST) {
        hook_t hk; memset(&hk, 0, sizeof hk);
        if (hook_install(pNtST, (void *)detour_NtSuspendThread, &hk)) {
            ULONG prev = 0;
            (void)((rwst_t)(void *)pRWST)(GetCurrentThread(), &prev);
            hook_remove(&hk);
        }
    }

    /* 7. TerminateProcessOnMemoryExhaustion (hooks NtTerminateProcess + SEH unwind) */
    tpome_t pTPOME = (tpome_t)(void *)GetProcAddress(g_kb, "TerminateProcessOnMemoryExhaustion");
    FARPROC pNtTP = GetProcAddress(nt, "NtTerminateProcess");
    CHECK(pTPOME && pNtTP, "H19A-5 TPOME/NtTP exports");
    if (pTPOME && pNtTP) {
        hook_t hk; memset(&hk, 0, sizeof hk);
        if (hook_install(pNtTP, (void *)detour_NtTerminateProcess, &hk)) {
            struct seh_ctx ctx = { 0 };
            int caught = seh_call(call_tpome, (void *)pTPOME, &ctx);
            hook_remove(&hk);
            CHECK(caught && ctx.code == 0xE0019A50u, "H19A-5 TPOME SEH unwind caught=%d code=%#lx", caught, ctx.code);
        }
    }

#ifdef _WIN64
    /* 8 & 9. RtlWow64GetThreadContext / RtlWow64SetThreadContext (x64) */
    typedef NTSTATUS (WINAPI *rwgtc_t)(HANDLE, void *);
    typedef NTSTATUS (WINAPI *rwstc_t)(HANDLE, const void *);
    rwgtc_t pRWGTC = (rwgtc_t)(void *)GetProcAddress(nt, "RtlWow64GetThreadContext");
    rwstc_t pRWSTC = (rwstc_t)(void *)GetProcAddress(nt, "RtlWow64SetThreadContext");
    FARPROC pNtQIT = GetProcAddress(nt, "NtQueryInformationThread");
    FARPROC pNtSIT = GetProcAddress(nt, "NtSetInformationThread");
    if (pRWGTC && pNtQIT) {
        hook_t hk; memset(&hk, 0, sizeof hk);
        if (hook_install(pNtQIT, (void *)detour_NtQueryInformationThread_h5, &hk)) {
            BYTE wctx[716] = { 0 };
            (void)pRWGTC(GetCurrentThread(), wctx);
            hook_remove(&hk);
        }
    }
    if (pRWSTC && pNtSIT) {
        hook_t hk; memset(&hk, 0, sizeof hk);
        if (hook_install(pNtSIT, (void *)detour_NtSetInformationThread_h5, &hk)) {
            BYTE wctx[716] = { 0 };
            (void)pRWSTC(GetCurrentThread(), wctx);
            hook_remove(&hk);
        }
    }
#endif

    CHECK(g_h5_hits[0] >= 1, "H19A-5 RtlQueryModuleInformation hook hit=%ld", g_h5_hits[0]);
#ifdef _WIN64
    CHECK(g_h5_hits[1] >= 1, "H19A-5 RtlGetNativeSystemInformation hook hit=%ld", g_h5_hits[1]);
#endif
    CHECK(g_h5_hits[2] >= 1, "H19A-5 VirtualProtectFromApp hook hit=%ld", g_h5_hits[2]);
    CHECK(g_h5_hits[3] >= 1, "H19A-5 UnmapViewOfFile2 hook hit=%ld", g_h5_hits[3]);
    CHECK(g_h5_hits[4] >= 1, "H19A-5 Wow64SuspendThread hook hit=%ld", g_h5_hits[4]);
    CHECK(g_h5_hits[5] >= 1, "H19A-5 RtlWow64SuspendThread hook hit=%ld", g_h5_hits[5]);
    CHECK(g_h5_hits[6] >= 1, "H19A-5 TerminateProcessOnMemoryExhaustion hook hit=%ld", g_h5_hits[6]);
#ifdef _WIN64
    CHECK(g_h5_hits[7] >= 1, "H19A-5 RtlWow64GetThreadContext hook hit=%ld", g_h5_hits[7]);
    CHECK(g_h5_hits[8] >= 1, "H19A-5 RtlWow64SetThreadContext hook hit=%ld", g_h5_hits[8]);
#endif
    CHECK(g_h5_bad == 0, "H19A-5 bridge/hook violation (%ld): %s", g_h5_bad, g_h5_bad_msg);
}

/* ================================================================== 4. H19A-7: get_thread_desc_via_nt qbuf leak */
typedef HRESULT (WINAPI *gtd_t)(HANDLE, PWSTR *);
static volatile LONG g_h7_mode; /* 1=raise on 1st call, 2=grow to 16384 then raise on 2nd call */
static volatile LONG g_h7_call_idx;

static NTSTATUS WINAPI detour_NtQueryInformationThread_h7(HANDLE h, ULONG cls, void *buf, ULONG len, ULONG *ret)
{
    (void)h; (void)buf;
    if (cls == 38 /* ThreadNameInformation */) {
        LONG m = InterlockedCompareExchange(&g_h7_mode, 0, 0);
        LONG idx = InterlockedIncrement(&g_h7_call_idx);
        if (m == 1) {
            RaiseException(0xE0019A70u, 0, 0, NULL);
        } else if (m == 2) {
            if (idx == 1 && len < 16384) {
                if (ret) *ret = 16384;
                return ST_BUFFER_TOO_SMALL;
            }
            RaiseException(0xE0019A71u, 0, 0, NULL);
        }
    }
    return ST_INVALID_PARAMETER;
}

static void call_gtd(void *arg)
{
    PWSTR desc = NULL;
    (void)((gtd_t)arg)(GetCurrentThread(), &desc);
    if (desc) LocalFree(desc);
}

static SIZE_T heap_busy_bytes(HANDLE hp)
{
    SIZE_T total = 0;
    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof e);
    HeapLock(hp);
    while (HeapWalk(hp, &e)) {
        if (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) total += e.cbData;
    }
    HeapUnlock(hp);
    return total;
}

static void test_h19a7_thread_desc_seh_leak(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    gtd_t pGTD = (gtd_t)(void *)GetProcAddress(k32, "GetThreadDescription");
    FARPROC pNtQIT = GetProcAddress(nt, "NtQueryInformationThread");
    CHECK(pGTD && pNtQIT, "H19A-7 exports");
    if (!pGTD || !pNtQIT) return;

    hook_t hk; memset(&hk, 0, sizeof hk);
    CHECK(hook_install(pNtQIT, (void *)detour_NtQueryInformationThread_h7, &hk), "H19A-7 hook NtQIT");
    if (!hk.addr) return;

    /* Warm up once */
    struct seh_ctx ctx = { 0 };
    InterlockedExchange(&g_h7_mode, 1);
    InterlockedExchange(&g_h7_call_idx, 0);
    (void)seh_call(call_gtd, (void *)pGTD, &ctx);

    HANDLE hp = GetProcessHeap();
    SIZE_T before = heap_busy_bytes(hp);
    int ok1 = 0, ok2 = 0;
    for (int i = 0; i < 64; i++) {
        ctx.code = 0;
        InterlockedExchange(&g_h7_mode, 1);
        InterlockedExchange(&g_h7_call_idx, 0);
        if (seh_call(call_gtd, (void *)pGTD, &ctx) && ctx.code == 0xE0019A70u) ok1++;
    }
    for (int i = 0; i < 64; i++) {
        ctx.code = 0;
        InterlockedExchange(&g_h7_mode, 2);
        InterlockedExchange(&g_h7_call_idx, 0);
        if (seh_call(call_gtd, (void *)pGTD, &ctx) && ctx.code == 0xE0019A71u) ok2++;
    }
    SIZE_T after = heap_busy_bytes(hp);
    hook_remove(&hk);

    CHECK(ok1 == 64 && ok2 == 64, "H19A-7 SEH unwinds ok1=%d ok2=%d", ok1, ok2);
    SIZE_T delta = (after > before) ? (after - before) : 0;
    /* Without UnwindUndo, 64*272 + 64*16384 = ~1.06 MiB leaks permanently on the process heap. */
    CHECK(delta < 65536, "H19A-7 qbuf leaked on SEH unwind: heap grew by %Iu bytes (before=%Iu after=%Iu)",
          delta, before, after);
}

/* ================================================================== 5. H19A-8: Artificial cap removals */
static void test_h19a8_caps(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");

    /* 8a. KTM: >1024-WCHAR description & >16 MiB blobs */
    typedef NTSTATUS (WINAPI *ctm_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, UNICODE_STRING_ *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *rtm_t)(HANDLE);
    typedef NTSTATUS (WINAPI *crm_t)(HANDLE *, ACCESS_MASK, HANDLE, GUID *, OBJECT_ATTRIBUTES_ *, ULONG, UNICODE_STRING_ *);
    typedef NTSTATUS (WINAPI *ctx_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, UNICODE_STRING_ *);
    typedef NTSTATUS (WINAPI *cen_t)(HANDLE *, ACCESS_MASK, HANDLE, HANDLE, OBJECT_ATTRIBUTES_ *, ULONG, ULONG, PVOID);
    typedef NTSTATUS (WINAPI *qtx_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (WINAPI *stx_t)(HANDLE, ULONG, PVOID, ULONG);
    typedef NTSTATUS (WINAPI *regp_t)(HANDLE, const GUID *, ULONG, const void *, ULONG);
    typedef NTSTATUS (WINAPI *propc_t)(HANDLE, ULONG, ULONG, const void *);
    typedef NTSTATUS (WINAPI *sen_t)(HANDLE, ULONG, const void *, ULONG);
    typedef NTSTATUS (WINAPI *qen_t)(HANDLE, ULONG, void *, ULONG, ULONG *);

    ctm_t pCTM = (ctm_t)(void *)GetProcAddress(nt, "NtCreateTransactionManager");
    rtm_t pRTM = (rtm_t)(void *)GetProcAddress(nt, "NtRecoverTransactionManager");
    crm_t pCRM = (crm_t)(void *)GetProcAddress(nt, "NtCreateResourceManager");
    ctx_t pCTX = (ctx_t)(void *)GetProcAddress(nt, "NtCreateTransaction");
    cen_t pCEN = (cen_t)(void *)GetProcAddress(nt, "NtCreateEnlistment");
    qtx_t pQTX = (qtx_t)(void *)GetProcAddress(nt, "NtQueryInformationTransaction");
    stx_t pSTX = (stx_t)(void *)GetProcAddress(nt, "NtSetInformationTransaction");
    regp_t pRegP = (regp_t)(void *)GetProcAddress(nt, "NtRegisterProtocolAddressInformation");
    propc_t pPropC = (propc_t)(void *)GetProcAddress(nt, "NtPropagationComplete");
    sen_t pSEN = (sen_t)(void *)GetProcAddress(nt, "NtSetInformationEnlistment");
    qen_t pQEN = (qen_t)(void *)GetProcAddress(nt, "NtQueryInformationEnlistment");

    CHECK(pCTM && pRTM && pCRM && pCTX && pCEN && pQTX && pSTX && pRegP && pPropC && pSEN && pQEN, "H19A-8a KTM exports");
    if (pCTM && pRTM && pCRM && pCTX && pCEN && pQTX && pSTX && pRegP && pPropC && pSEN && pQEN) {
        OBJECT_ATTRIBUTES_ oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        HANDLE hTM = NULL, hRM = NULL, hTx = NULL, hEn = NULL;
        NTSTATUS st = pCTM(&hTM, 0x000F003Fu, &oa, NULL, 1 /* VOLATILE */, 0);
        CHECK(st == ST_OK && hTM, "H19A-8a CreateTM st=%#lx", (unsigned long)st);
        if (hTM) CHECK(pRTM(hTM) == ST_OK, "H19A-8a RecoverTM");

        WCHAR *long_desc = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, 2001 * sizeof(WCHAR));
        for (int i = 0; i < 2000; i++) long_desc[i] = (WCHAR)(L'A' + (i % 26));
        long_desc[2000] = 0;
        UNICODE_STRING_ desc_us = { 2000 * 2, 2001 * 2, long_desc };

        if (hTM) {
            st = pCRM(&hRM, 0x001F007Fu, hTM, NULL, &oa, 1 /* VOLATILE */, &desc_us);
            CHECK(st == ST_OK && hRM, "H19A-8a CreateRM(>1024-char desc) st=%#lx", (unsigned long)st);
            st = pCTX(&hTx, 0x001F003Fu, &oa, NULL, hTM, 0, 0, 0, NULL, &desc_us);
            CHECK(st == ST_OK && hTx, "H19A-8a CreateTx(>1024-char desc) st=%#lx", (unsigned long)st);
        }
        if (hTx) {
            /* NtSetInformationTransaction(TransactionPropertiesInformation) with 2000-WCHAR desc */
            ULONG prop_sz = 24 + 2000 * 2;
            BYTE *pbuf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, prop_sz);
            ULONG dlen = 2000 * 2;
            memcpy(pbuf + 20, &dlen, 4);
            memcpy(pbuf + 24, long_desc, dlen);
            st = pSTX(hTx, 1, pbuf, prop_sz);
            CHECK(st == ST_OK, "H19A-8a SetInfoTx(>1024-char desc) st=%#lx", (unsigned long)st);
            ULONG retl = 0;
            BYTE *qbuf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, prop_sz + 16);
            st = pQTX(hTx, 1, qbuf, prop_sz + 16, &retl);
            ULONG got_dlen = 0;
            memcpy(&got_dlen, qbuf + 20, 4);
            CHECK(st == ST_OK && got_dlen == dlen && memcmp(qbuf + 24, long_desc, dlen) == 0,
                  "H19A-8a QueryInfoTx(>1024-char desc) st=%#lx got_dlen=%lu", (unsigned long)st, got_dlen);
            HeapFree(GetProcessHeap(), 0, qbuf);
            HeapFree(GetProcessHeap(), 0, pbuf);

            /* Review #2: enforce Win11 UNICODE_STRING spec limit (0xFFFE bytes) on DescriptionLength */
            ULONG max_sz = 24 + 0x10000u;
            BYTE *mbuf = (BYTE *)VirtualAlloc(NULL, max_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (mbuf) {
                ULONG over_len = 0x10000u;
                memcpy(mbuf + 20, &over_len, 4);
                st = pSTX(hTx, 1, mbuf, max_sz);
                CHECK(st == ST_INVALID_PARAMETER, "H19A-8a SetInfoTx(0x10000 > UNICODE_STRING max) st=%#lx (want 0xC000000D)",
                      (unsigned long)st);
                ULONG spec_len = 0xFFFEu;
                memcpy(mbuf + 20, &spec_len, 4);
                memset(mbuf + 24, 0x41, spec_len);
                st = pSTX(hTx, 1, mbuf, 24 + spec_len);
                CHECK(st == ST_OK, "H19A-8a SetInfoTx(0xFFFE max UNICODE_STRING) st=%#lx", (unsigned long)st);
                VirtualFree(mbuf, 0, MEM_RELEASE);
            }
        }
        if (hRM && hTx) {
            const ULONG big_sz = 17u * 1024u * 1024u; /* > 16 MiB */
            BYTE *big = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(big != NULL, "H19A-8a VirtualAlloc 17 MiB");
            if (big) {
                big[0] = 0x5Au;
                big[big_sz - 1] = 0xA5u;
                GUID pid = { 0x19a80001, 0x1440, 0x4000, { 1, 2, 3, 4, 5, 6, 7, 8 } };
                st = pRegP(hRM, &pid, big_sz, big, 0);
                CHECK(st == ST_OK, "H19A-8a NtRegisterProtocolAddressInformation(17 MiB) st=%#lx", (unsigned long)st);
                st = pPropC(hRM, 77, big_sz, big);
                CHECK(st == ST_OK, "H19A-8a NtPropagationComplete(17 MiB) st=%#lx", (unsigned long)st);

                st = pCEN(&hEn, 0x000F001Fu, hRM, hTx, &oa, 0, 0xFu, (PVOID)(uintptr_t)1);
                CHECK(st == ST_OK && hEn, "H19A-8a CreateEnlistment st=%#lx", (unsigned long)st);
                if (hEn) {
                    st = pSEN(hEn, 1 /* EnlistmentRecoveryInformation */, big, big_sz);
                    CHECK(st == ST_OK, "H19A-8a NtSetInformationEnlistment(17 MiB) st=%#lx", (unsigned long)st);
                    ULONG rneed = 0;
                    st = pQEN(hEn, 1, NULL, 0, &rneed);
                    CHECK(st == ST_BUFFER_TOO_SMALL && rneed == big_sz,
                          "H19A-8a NtQueryInformationEnlistment(17 MiB size) st=%#lx need=%lu", (unsigned long)st, rneed);
                    CloseHandle(hEn);
                }
                VirtualFree(big, 0, MEM_RELEASE);
            }
        }
        HeapFree(GetProcessHeap(), 0, long_desc);
        if (hTx) CloseHandle(hTx);
        if (hRM) CloseHandle(hRM);
        if (hTM) CloseHandle(hTM);
    }

    /* 8b. CPU sets > 65536 entries (ntdll_sysinfo.cpp copy_ids) */
    typedef BOOL (WINAPI *spcs_t)(HANDLE, const ULONG *, ULONG);
    typedef BOOL (WINAPI *gpcs_t)(HANDLE, ULONG *, ULONG, ULONG *);
    typedef BOOL (WINAPI *stcs_t)(HANDLE, const ULONG *, ULONG);
    typedef BOOL (WINAPI *gtcs_t)(HANDLE, ULONG *, ULONG, ULONG *);
    spcs_t pSPCS = (spcs_t)(void *)GetProcAddress(k32, "SetProcessDefaultCpuSets");
    gpcs_t pGPCS = (gpcs_t)(void *)GetProcAddress(k32, "GetProcessDefaultCpuSets");
    stcs_t pSTCS = (stcs_t)(void *)GetProcAddress(k32, "SetThreadSelectedCpuSets");
    gtcs_t pGTCS = (gtcs_t)(void *)GetProcAddress(k32, "GetThreadSelectedCpuSets");
    CHECK(pSPCS && pGPCS && pSTCS && pGTCS, "H19A-8b CpuSets exports");
    if (pSPCS && pGPCS && pSTCS && pGTCS) {
        const ULONG cnt = 70000u; /* > 65536 */
        ULONG *ids = (ULONG *)VirtualAlloc(NULL, cnt * sizeof(ULONG), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(ids != NULL, "H19A-8b VirtualAlloc ids");
        if (ids) {
            for (ULONG i = 0; i < cnt; i++) ids[i] = 0x100u;
            ULONG out[4] = { 0 }, req = 0;
            CHECK(pSPCS(GetCurrentProcess(), ids, cnt), "H19A-8b SetProcessDefaultCpuSets(70000) err=%lu", GetLastError());
            CHECK(pGPCS(GetCurrentProcess(), out, 4, &req) && req == 1 && out[0] == 0x100u,
                  "H19A-8b GetProcessDefaultCpuSets req=%lu out0=%#lx", req, out[0]);
            CHECK(pSPCS(GetCurrentProcess(), NULL, 0), "H19A-8b reset process cpu sets");

            CHECK(pSTCS(GetCurrentThread(), ids, cnt), "H19A-8b SetThreadSelectedCpuSets(70000) err=%lu", GetLastError());
            req = 0; out[0] = 0;
            CHECK(pGTCS(GetCurrentThread(), out, 4, &req) && req == 1 && out[0] == 0x100u,
                  "H19A-8b GetThreadSelectedCpuSets req=%lu out0=%#lx", req, out[0]);
            CHECK(pSTCS(GetCurrentThread(), NULL, 0), "H19A-8b reset thread cpu sets");
            VirtualFree(ids, 0, MEM_RELEASE);
        }
    }

    /* 8c. RtlGetPersistedStateLocation > 4096 WCHARs (ntdll_proc_rtl.cpp) */
    typedef NTSTATUS (WINAPI *gpsl_t)(const WCHAR *, const WCHAR *, const WCHAR *, ULONG, WCHAR *, ULONG, ULONG *);
    gpsl_t pGPSL = (gpsl_t)(void *)GetProcAddress(nt, "RtlGetPersistedStateLocation");
    CHECK(pGPSL != NULL, "H19A-8c RtlGetPersistedStateLocation");
    if (pGPSL) {
        const size_t nch = 5000;
        WCHAR *dp = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (nch + 1) * sizeof(WCHAR));
        WCHAR *ob = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (nch + 2) * sizeof(WCHAR));
        for (size_t i = 0; i < nch; i++) dp[i] = (WCHAR)(L'a' + (i % 26));
        dp[nch] = 0;
        ULONG req = 0;
        NTSTATUS st = pGPSL(L"Src", NULL, dp, 0, ob, (ULONG)((nch + 1) * sizeof(WCHAR)), &req);
        CHECK(st == ST_OK && req == (ULONG)((nch + 1) * sizeof(WCHAR)) && memcmp(ob, dp, (nch + 1) * sizeof(WCHAR)) == 0,
              "H19A-8c RtlGetPersistedStateLocation(5000) st=%#lx req=%lu want=%lu",
              (unsigned long)st, req, (ULONG)((nch + 1) * sizeof(WCHAR)));
        HeapFree(GetProcessHeap(), 0, ob);
        HeapFree(GetProcessHeap(), 0, dp);
    }

    /* 8d. NtEnumerateSystemEnvironmentValuesEx (>4 MiB) + SetFirmwareEnvironmentVariableW/A (>4096 chars) */
    if (getenv("TITANIA_TEST_EFI_ROOT")) {
        typedef NTSTATUS (WINAPI *adj_t)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *);
        typedef NTSTATUS (WINAPI *esevx_t)(ULONG, void *, ULONG *);
        typedef BOOL (WINAPI *sfevw_t)(LPCWSTR, LPCWSTR, PVOID, DWORD);
        typedef BOOL (WINAPI *sfeva_t)(LPCSTR, LPCSTR, PVOID, DWORD);
        adj_t pAdj = (adj_t)(void *)GetProcAddress(nt, "RtlAdjustPrivilege");
        esevx_t pESEVX = (esevx_t)(void *)GetProcAddress(nt, "NtEnumerateSystemEnvironmentValuesEx");
        sfevw_t pSFEVW = (sfevw_t)(void *)GetProcAddress(k32, "SetFirmwareEnvironmentVariableW");
        sfeva_t pSFEVA = (sfeva_t)(void *)GetProcAddress(k32, "SetFirmwareEnvironmentVariableA");
        BOOLEAN prev = FALSE;
        if (pAdj && pAdj(22 /* SeSystemEnvironmentPrivilege */, TRUE, FALSE, &prev) == ST_OK) {
            if (pESEVX) {
                ULONG elen = 0;
                NTSTATUS st = pESEVX(2, NULL, &elen);
                CHECK(st == ST_BUFFER_TOO_SMALL && elen > (4u << 20),
                      "H19A-8d NtEnumerateSystemEnvironmentValuesEx(>4 MiB) st=%#lx len=%lu", (unsigned long)st, elen);
                if (elen > (4u << 20) && elen < (16u << 20)) {
                    BYTE *ebuf = (BYTE *)VirtualAlloc(NULL, elen, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                    if (ebuf) {
                        ULONG blen = elen;
                        st = pESEVX(2, ebuf, &blen);
                        CHECK(st == ST_OK && blen == elen,
                              "H19A-8d NtEnumerateSystemEnvironmentValuesEx fill st=%#lx blen=%lu", (unsigned long)st, blen);
                        /* Walk NextEntryOffset chain to verify integrity */
                        ULONG off = 0, entries = 0;
                        while (off + 32 <= blen && entries < 1000) {
                            ULONG next = 0;
                            memcpy(&next, ebuf + off, 4);
                            entries++;
                            if (!next) break;
                            off += next;
                        }
                        CHECK(entries >= 5, "H19A-8d EFI chain entries=%lu (want >=5)", entries);
                        VirtualFree(ebuf, 0, MEM_RELEASE);
                    }
                }
            }
            if (pSFEVW && pSFEVA) {
                WCHAR *wn = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, 5001 * sizeof(WCHAR));
                char *an = (char *)HeapAlloc(GetProcessHeap(), 0, 5001);
                for (int i = 0; i < 5000; i++) { wn[i] = L'V'; an[i] = 'V'; }
                wn[5000] = 0; an[5000] = 0;
                SetLastError(0);
                BOOL r1 = pSFEVW(wn, L"{8be4df61-93ca-11d2-aa0d-00e098032b8c}", NULL, 0);
                DWORD e1 = GetLastError();
                CHECK(!r1 && e1 == ERROR_ACCESS_DENIED, "H19A-8d SetFirmwareEnvironmentVariableW(5000) r=%d err=%lu (want 5)", r1, e1);
                SetLastError(0);
                BOOL r2 = pSFEVA(an, "{8be4df61-93ca-11d2-aa0d-00e098032b8c}", NULL, 0);
                DWORD e2 = GetLastError();
                CHECK(!r2 && e2 == ERROR_ACCESS_DENIED, "H19A-8d SetFirmwareEnvironmentVariableA(5000) r=%d err=%lu (want 5)", r2, e2);
                HeapFree(GetProcessHeap(), 0, an);
                HeapFree(GetProcessHeap(), 0, wn);
            }
            pAdj(22, prev, FALSE, &prev);
        }
    }

    /* 8e. NtCreateUserProcess UP_ATTR_HANDLE_LIST & UP_ATTR_JOB_LIST > 65536 bytes (spawn.cpp) */
    typedef NTSTATUS (WINAPI *ntcup_t)(HANDLE *, HANDLE *, ACCESS_MASK, ACCESS_MASK, void *, void *, ULONG, ULONG, void *, void *, void *);
    ntcup_t pNtCUP = (ntcup_t)(void *)GetProcAddress(nt, "NtCreateUserProcess");
    CHECK(pNtCUP != NULL, "H19A-8e NtCreateUserProcess");
    if (pNtCUP) {
        struct { SIZE_T Size; ULONG State;
#ifdef _WIN64
            ULONG Pad0;
            BYTE Data[72];
#else
            BYTE Data[64];
#endif
        } ci;
        struct {
            SIZE_T TotalLength;
            struct { ULONG_PTR Attribute; SIZE_T Size; ULONG_PTR Value; SIZE_T *ReturnLength; } a[2];
        } al;
        /* Minimal RTL_USER_PROCESS_PARAMETERS */
        BYTE rupp[1024];
        memset(rupp, 0, sizeof rupp);
        ULONG rupp_len = sizeof rupp, rupp_flags = 1;
        memcpy(rupp + 0, &rupp_len, 4);
        memcpy(rupp + 4, &rupp_len, 4);
        memcpy(rupp + 8, &rupp_flags, 4);

        const WCHAR *bad_img = L"\\??\\C:\\h19a8_nonexistent_1440.exe";
        const SIZE_T big_list_bytes = 65536u + sizeof(HANDLE);
        const SIZE_T big_list_cnt = big_list_bytes / sizeof(HANDLE);

        /* UP_ATTR_HANDLE_LIST (0x2000B) > 65536 bytes with UP_PROC_INHERIT_HANDLES (4) and NULL at tail:
         * Must accept the >64 KiB list, validate all entries through the tail, and return STATUS_INVALID_HANDLE (0xC0000008),
         * NOT STATUS_INFO_LENGTH_MISMATCH (old 65536 cap). */
        HANDLE *hlist = (HANDLE *)VirtualAlloc(NULL, big_list_bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        SECURITY_ATTRIBUTES sa_inh = { sizeof sa_inh, NULL, TRUE };
        HANDLE ev = CreateEventW(&sa_inh, TRUE, FALSE, NULL);
        if (hlist && ev) {
            for (SIZE_T i = 0; i + 1 < big_list_cnt; i++) hlist[i] = ev;
            hlist[big_list_cnt - 1] = NULL;
            memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            al.TotalLength = sizeof(SIZE_T) + 2 * sizeof(al.a[0]);
            al.a[0].Attribute = 0x20005u /* PS_ATTRIBUTE_IMAGE_NAME */;
            al.a[0].Size = wcslen(bad_img) * sizeof(WCHAR);
            al.a[0].Value = (ULONG_PTR)bad_img;
            al.a[0].ReturnLength = NULL;
            al.a[1].Attribute = 0x2000Bu /* PS_ATTRIBUTE_HANDLE_LIST */;
            al.a[1].Size = big_list_bytes;
            al.a[1].Value = (ULONG_PTR)hlist;
            al.a[1].ReturnLength = NULL;
            HANDLE ph = NULL, th = NULL;
            NTSTATUS st = pNtCUP(&ph, &th, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 4 /* INHERIT_HANDLES */, 0, rupp, &ci, &al);
            CHECK(st == (NTSTATUS)0xC0000008, "H19A-8e UP_ATTR_HANDLE_LIST(>64 KiB) st=%#lx (want STATUS_INVALID_HANDLE, not 0xC0000004)",
                  (unsigned long)st);
        }
        if (ev) CloseHandle(ev);

        /* UP_ATTR_JOB_LIST (0x20013) > 65536 bytes (> 4096 jobs):
         * Must pass job list validation and fail at image open (STATUS_OBJECT_NAME_NOT_FOUND),
         * NOT STATUS_INFO_LENGTH_MISMATCH. */
        HANDLE hj = CreateJobObjectW(NULL, NULL);
        if (hlist && hj) {
            for (SIZE_T i = 0; i < big_list_cnt; i++) hlist[i] = hj;
            memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            al.TotalLength = sizeof(SIZE_T) + 2 * sizeof(al.a[0]);
            al.a[0].Attribute = 0x20005u /* PS_ATTRIBUTE_IMAGE_NAME */;
            al.a[0].Size = wcslen(bad_img) * sizeof(WCHAR);
            al.a[0].Value = (ULONG_PTR)bad_img;
            al.a[0].ReturnLength = NULL;
            al.a[1].Attribute = 0x20013u /* PS_ATTRIBUTE_JOB_LIST */;
            al.a[1].Size = big_list_bytes;
            al.a[1].Value = (ULONG_PTR)hlist;
            al.a[1].ReturnLength = NULL;
            HANDLE ph = NULL, th = NULL;
            NTSTATUS st = pNtCUP(&ph, &th, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, rupp, &ci, &al);
            CHECK(st == ST_OBJECT_NAME_NOT_FOUND, "H19A-8e UP_ATTR_JOB_LIST(>64 KiB / >4096) st=%#lx (want 0xC0000034, not 0xC0000004)",
                  (unsigned long)st);
        }
        if (hj) CloseHandle(hj);
        if (hlist) VirtualFree(hlist, 0, MEM_RELEASE);
    }

    /* 8f. SetFileShortNameW/A (>260 chars -> ERROR_INVALID_PARAMETER, not ERROR_NOACCESS)
     *     & SetNamedPipeAttribute (>1024-char name & >65536-byte value) (kernel32_win10_txf.cpp) */
    typedef BOOL (WINAPI *ssnw_t)(HANDLE, LPCWSTR);
    typedef BOOL (WINAPI *ssna_t)(HANDLE, LPCSTR);
    typedef BOOL (WINAPI *snpa_t)(HANDLE, DWORD, LPSTR, PVOID, SIZE_T);
    ssnw_t pSSNW = (ssnw_t)(void *)GetProcAddress(k32, "SetFileShortNameW");
    ssna_t pSSNA = (ssna_t)(void *)GetProcAddress(k32, "SetFileShortNameA");
    snpa_t pSNPA = (snpa_t)(void *)GetProcAddress(k32, "SetNamedPipeAttribute");
    CHECK(pSSNW && pSSNA && pSNPA, "H19A-8f txf/pipe exports");
    if (pSSNW && pSSNA) {
        WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        swprintf(fpath, MAX_PATH, L"%sh19a8_sn_%lu.txt", tmpdir, GetCurrentProcessId());
        HANDLE hf = CreateFileW(fpath, GENERIC_WRITE | DELETE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            WCHAR lw[301]; char la[301];
            for (int i = 0; i < 300; i++) { lw[i] = L'A'; la[i] = 'A'; }
            lw[300] = 0; la[300] = 0;
            SetLastError(0);
            BOOL r1 = pSSNW(hf, lw);
            DWORD e1 = GetLastError();
            CHECK(!r1 && e1 == ERROR_INVALID_PARAMETER, "H19A-8f SetFileShortNameW(300) r=%d err=%lu (want 87, not 998)", r1, e1);
            SetLastError(0);
            BOOL r2 = pSSNA(hf, la);
            DWORD e2 = GetLastError();
            CHECK(!r2 && e2 == ERROR_INVALID_PARAMETER, "H19A-8f SetFileShortNameA(300) r=%d err=%lu (want 87, not 998)", r2, e2);
            CloseHandle(hf);
            DeleteFileW(fpath);
        }
    }
    if (pSNPA) {
        WCHAR pname[128];
        swprintf(pname, 128, L"\\\\.\\pipe\\h19a8_np_%lu", GetCurrentProcessId());
        HANDLE hp = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        if (hp != INVALID_HANDLE_VALUE) {
            char *aname = (char *)HeapAlloc(GetProcessHeap(), 0, 1201);
            BYTE *aval = (BYTE *)VirtualAlloc(NULL, 70000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            memset(aname, 'x', 1200); aname[1200] = 0;
            memset(aval, 0x3C, 70000);
            BOOL ok = pSNPA(hp, 0, aname, aval, 70000);
            CHECK(ok, "H19A-8f SetNamedPipeAttribute(1200-char name, 70000-byte val) err=%lu", GetLastError());
            VirtualFree(aval, 0, MEM_RELEASE);
            HeapFree(GetProcessHeap(), 0, aname);
            CloseHandle(hp);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "child_sleep") == 0) {
        Sleep(10000);
        return 0;
    }

    /* Run H19A-6a FIRST before any SuspendThread allocates pe_recs */
    test_h19a6_hidden_mmaps();
    test_h19a4_atomic_inherit();
    test_h19a5_nt_bridge_and_qmi();
    test_h19a7_thread_desc_seh_leak();
    test_h19a8_caps();

    if (g_fail == 0) {
        printf("TEST_H19_COREAC_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H19_COREAC_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
