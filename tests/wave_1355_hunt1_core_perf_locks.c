/*
 * Wave 1355 regression test: Hunt-1 Core Locks, tt_nosuspend, Hot-Path Perf,
 * Loader/VM/Timers & ActCtx ABI (dual-arch x86_64 + i386).
 *
 * Covers all 10 Wave 1355 findings:
 *  1. H1A-7 + H1A-3: Contended locks (mem_lock, mem_handle_lock, dead_lock, flocks_m,
 *     share_lock, atom local_lock/futex, shobj page_lock) stay stoppable by SuspendThread
 *     without deadlocking.
 *  2. H1B-3: GetCurrentProcessId() matches TEB ClientId & GetProcessId(GetCurrentProcess()).
 *  3. H1B-4: DefineDosDeviceW drive bitmask fast-path (set, lookup via path, remove).
 *  4. H1B-5 + H1B-14: Lock-free native PE EAT lookup (name + ordinal), forwarded export
 *     fallback, bad-name AV, GetModuleHandleW/A(NULL) + named + API-set + O(1) hash lookup.
 *  5. H1B-7: Threadpool & waitable timer intrusive O(log N) min-heaps (scrambled deadlines,
 *     cancellation, earlier re-arm, periodic ticks).
 *  6. H1B-10: VirtualQuery over hidden ranges & caught AVs (lazy_export_dir O(1) bailout).
 *  7. H1B-13: GetCurrentProcessorNumber() (rdtscp) + NtDelayExecution(FALSE, &zero) + errors.
 *  8. H1D-7: ntdll!RtlCreateActivationContext real 6-arg (@24) prototype & error codes.
 *  9. H1E-10: >64 static TLS DLLs simultaneously loaded + live-thread array growth & retirement.
 * 10. H1E-11: LOAD_LIBRARY_AS_DATAFILE(_EXCLUSIVE) (MEM_MAPPED, PAGE_READONLY, GetMappedFileNameW,
 *     RVA->file-offset resources, write AV) and LOAD_LIBRARY_AS_IMAGE_RESOURCE (MEM_IMAGE,
 *     PAGE_READONLY, GetMappedFileNameW, resources, write AV).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pNtDelayExecution_t)(BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pRtlCreateActivationContext_t)(ULONG, const void *, ULONG, void *, void *, HANDLE *);
typedef void (WINAPI *pRtlReleaseActivationContext_t)(HANDLE);
typedef DWORD (WINAPI *pK32GetMappedFileNameW_t)(HANDLE, LPVOID, LPWSTR, DWORD);

static void make_temp_dir(WCHAR *out, DWORD cap)
{
    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    _snwprintf(out, cap, L"%sw1355_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(out, NULL);
}

static BOOL write_all(const WCHAR *path, const void *buf, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, buf, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

/* ================================================================== VEH write-fault probe */

static volatile LONG g_veh_armed = 0;
static volatile LONG g_veh_caught = 0;
static volatile DWORD g_veh_code = 0;
static void *volatile g_veh_target = NULL;
static void *volatile g_veh_resume = NULL;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_veh_armed, 0, 1) == 1) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        InterlockedIncrement(&g_veh_caught);
#ifdef _WIN64
        ep->ContextRecord->Rip = (DWORD64)(uintptr_t)g_veh_resume;
#else
        ep->ContextRecord->Eip = (DWORD)(uintptr_t)g_veh_resume;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

extern char w1355_wr_resume[] __asm__("w1355_wr_resume");
extern char w1355_rd_resume[] __asm__("w1355_rd_resume");

static __attribute__((noinline)) DWORD probe_write_fault(volatile uint8_t *addr)
{
    g_veh_caught = 0;
    g_veh_code = 0;
    g_veh_target = (void *)addr;
    g_veh_resume = (void *)w1355_wr_resume;
    InterlockedExchange(&g_veh_armed, 1);
    __asm__ volatile(
        "movb $0x42, (%0)\n\t"
        ".globl w1355_wr_resume\n"
        "w1355_wr_resume:\n\t"
        : : "r"(addr) : "memory"
    );
    InterlockedExchange(&g_veh_armed, 0);
    return g_veh_caught ? g_veh_code : 0;
}

static __attribute__((noinline)) DWORD probe_read_fault(const volatile uint8_t *addr)
{
    g_veh_caught = 0;
    g_veh_code = 0;
    g_veh_target = (void *)addr;
    g_veh_resume = (void *)w1355_rd_resume;
    InterlockedExchange(&g_veh_armed, 1);
    uint8_t dummy = 0;
    __asm__ volatile(
        "movb (%1), %0\n\t"
        ".globl w1355_rd_resume\n"
        "w1355_rd_resume:\n\t"
        : "=r"(dummy) : "r"(addr) : "memory"
    );
    (void)dummy;
    InterlockedExchange(&g_veh_armed, 0);
    return g_veh_caught ? g_veh_code : 0;
}

/* ================================================================== Minimal PE DLL builders */

static void put16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

/* Builds a PE32/PE32+ DLL with:
 *  - .text (RVA 0x1000, raw 0x200): AddOne(int x) -> x + 1
 *  - .rdata (RVA 0x2000, raw 0x400): EAT with AddOne (#1) and FwdGetPid (#2 -> KERNEL32.GetCurrentProcessId)
 *  - .rsrc (RVA 0x3000, raw 0x600): RT_RCDATA(10) / ID 1 / lang 0x0409 -> "W1355_RSRC_DATA!" at RVA 0x3100 (raw 0x700)
 */
static BOOL build_test_dll(const WCHAR *path)
{
    uint8_t buf[0x800];
    memset(buf, 0, sizeof buf);
#ifdef _WIN64
    const int is64 = 1;
    const uint16_t mach = 0x8664;
    const uint16_t opt_magic = 0x020B;
    const uint16_t opt_sz = 0xF0;
    const uint32_t dd_off = 0x70;
    const uint64_t img_base = 0x180000000ULL;
#else
    const int is64 = 0;
    const uint16_t mach = 0x014C;
    const uint16_t opt_magic = 0x010B;
    const uint16_t opt_sz = 0xE0;
    const uint32_t dd_off = 0x60;
    const uint64_t img_base = 0x10000000ULL;
#endif
    /* DOS header */
    buf[0] = 'M'; buf[1] = 'Z';
    put32(buf + 0x3C, 0x80);
    /* NT header at 0x80 */
    uint8_t *nt = buf + 0x80;
    memcpy(nt, "PE\0\0", 4);
    put16(nt + 4, mach);
    put16(nt + 6, 3);                      /* NumberOfSections */
    put16(nt + 20, opt_sz);
    put16(nt + 22, 0x2022);                /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL */
    uint8_t *opt = nt + 24;
    put16(opt + 0, opt_magic);
    put32(opt + 16, 0);                    /* AddressOfEntryPoint = 0 */
    if (is64) put64(opt + 24, img_base);
    else put32(opt + 28, (uint32_t)img_base);
    put32(opt + 32, 0x1000);               /* SectionAlignment */
    put32(opt + 36, 0x200);                /* FileAlignment */
    put16(opt + 40, 6);                    /* MajorOperatingSystemVersion */
    put16(opt + 48, 6);                    /* MajorSubsystemVersion */
    put32(opt + 56, 0x4000);               /* SizeOfImage */
    put32(opt + 60, 0x200);                /* SizeOfHeaders */
    put16(opt + 68, 3);                    /* Subsystem = CUI */
    put16(opt + 70, 0x0160);               /* DYNAMIC_BASE | NX_COMPAT | HIGH_ENTROPY_VA */
    put32(opt + (is64 ? 108 : 92), 16);    /* NumberOfRvaAndSizes */
    /* DataDirectory[0] = Export (RVA 0x2000, size 0x100) */
    put32(opt + dd_off + 0, 0x2000);
    put32(opt + dd_off + 4, 0x100);
    /* DataDirectory[2] = Resource (RVA 0x3000, size 0x120) */
    put32(opt + dd_off + 16, 0x3000);
    put32(opt + dd_off + 20, 0x120);

    /* Section headers */
    uint8_t *sh = opt + opt_sz;
    /* .text */
    memcpy(sh + 0, ".text", 5);
    put32(sh + 8, 0x100); put32(sh + 12, 0x1000); put32(sh + 16, 0x200); put32(sh + 20, 0x200);
    put32(sh + 36, 0x60000020u);
    /* .rdata */
    sh += 40;
    memcpy(sh + 0, ".rdata", 6);
    put32(sh + 8, 0x100); put32(sh + 12, 0x2000); put32(sh + 16, 0x200); put32(sh + 20, 0x400);
    put32(sh + 36, 0x40000040u);
    /* .rsrc */
    sh += 40;
    memcpy(sh + 0, ".rsrc", 5);
    put32(sh + 8, 0x200); put32(sh + 12, 0x3000); put32(sh + 16, 0x200); put32(sh + 20, 0x600);
    put32(sh + 36, 0x40000040u);

    /* .text at raw 0x200 (RVA 0x1000): int WINAPI AddOne(int x) { return x + 1; } */
#ifdef _WIN64
    static const uint8_t code[] = { 0x8D, 0x41, 0x01, 0xC3 }; /* lea eax, [rcx+1]; ret */
#else
    static const uint8_t code[] = { 0x8B, 0x44, 0x24, 0x04, 0x40, 0xC2, 0x04, 0x00 }; /* mov eax,[esp+4]; inc eax; ret 4 */
#endif
    memcpy(buf + 0x200, code, sizeof code);

    /* .rdata at raw 0x400 (RVA 0x2000): IMAGE_EXPORT_DIRECTORY */
    uint8_t *ed = buf + 0x400;
    put32(ed + 12, 0x2060);                /* Name -> "w1355_test.dll" */
    put32(ed + 16, 1);                     /* Base = 1 */
    put32(ed + 20, 2);                     /* NumberOfFunctions = 2 */
    put32(ed + 24, 2);                     /* NumberOfNames = 2 */
    put32(ed + 28, 0x2030);                /* AddressOfFunctions */
    put32(ed + 32, 0x2040);                /* AddressOfNames (sorted alphabetically!) */
    put32(ed + 36, 0x2050);                /* AddressOfNameOrdinals */
    /* Functions[0..1] at +0x30 */
    put32(ed + 0x30, 0x1000);              /* ordinal 1 -> AddOne */
    put32(ed + 0x34, 0x20A0);              /* ordinal 2 -> forwarder string inside [0x2000, 0x2100) */
    /* Names[0..1] at +0x40 ("AddOne" < "FwdGetPid") */
    put32(ed + 0x40, 0x2078);
    put32(ed + 0x44, 0x2088);
    /* NameOrdinals[0..1] at +0x50 */
    put16(ed + 0x50, 0);
    put16(ed + 0x52, 1);
    /* Strings */
    strcpy((char *)(ed + 0x60), "w1355_test.dll");
    strcpy((char *)(ed + 0x78), "AddOne");
    strcpy((char *)(ed + 0x88), "FwdGetPid");
    strcpy((char *)(ed + 0xA0), "KERNEL32.GetCurrentProcessId");

    /* .rsrc at raw 0x600 (RVA 0x3000):
     *   +0x00: root dir (1 id entry: type 10 -> +0x20 | 0x80000000)
     *   +0x20: name dir (1 id entry: id 1   -> +0x40 | 0x80000000)
     *   +0x40: lang dir (1 id entry: 0x0409 -> +0x60)
     *   +0x60: IMAGE_RESOURCE_DATA_ENTRY { OffsetToData = 0x3100, Size = 16 }
     *   +0x100 (RVA 0x3100, raw 0x700): "W1355_RSRC_DATA!"
     */
    uint8_t *rs = buf + 0x600;
    put16(rs + 0x00 + 14, 1);
    put32(rs + 0x00 + 16, 10); put32(rs + 0x00 + 20, 0x80000020u);
    put16(rs + 0x20 + 14, 1);
    put32(rs + 0x20 + 16, 1);  put32(rs + 0x20 + 20, 0x80000040u);
    put16(rs + 0x40 + 14, 1);
    put32(rs + 0x40 + 16, 0x0409); put32(rs + 0x40 + 20, 0x60);
    put32(rs + 0x60 + 0, 0x3100);          /* OffsetToData RVA */
    put32(rs + 0x60 + 4, 16);              /* Size */
    memcpy(rs + 0x100, "W1355_RSRC_DATA!", 16);

    return write_all(path, buf, sizeof buf);
}

/* Builds a PE32/PE32+ DLL with a real relocated IMAGE_TLS_DIRECTORY + exported "TlsIndex" data symbol.
 *  - .rdata (RVA 0x1000, raw 0x200): IMAGE_TLS_DIRECTORY at +0x00, EAT at +0x40
 *  - .data  (RVA 0x2000, raw 0x400): TLS template [0x00..0x0F], DWORD TlsIndex at +0x20
 *  - .reloc (RVA 0x3000, raw 0x600): base relocations for TLS dir's 3 pointers
 */
static BOOL build_tls_dll(const WCHAR *path, uint32_t id)
{
    uint8_t buf[0x800];
    memset(buf, 0, sizeof buf);
#ifdef _WIN64
    const int is64 = 1;
    const uint16_t mach = 0x8664;
    const uint16_t opt_magic = 0x020B;
    const uint16_t opt_sz = 0xF0;
    const uint32_t dd_off = 0x70;
    const uint64_t img_base = 0x180000000ULL + ((uint64_t)id << 16);
    const uint16_t rel_type = 10 << 12; /* IMAGE_REL_BASED_DIR64 */
    const uint32_t tls_sz = 40;
#else
    const int is64 = 0;
    const uint16_t mach = 0x014C;
    const uint16_t opt_magic = 0x010B;
    const uint16_t opt_sz = 0xE0;
    const uint32_t dd_off = 0x60;
    const uint64_t img_base = 0x20000000ULL + ((uint64_t)id << 16);
    const uint16_t rel_type = 3 << 12;  /* IMAGE_REL_BASED_HIGHLOW */
    const uint32_t tls_sz = 24;
#endif
    buf[0] = 'M'; buf[1] = 'Z';
    put32(buf + 0x3C, 0x80);
    uint8_t *nt = buf + 0x80;
    memcpy(nt, "PE\0\0", 4);
    put16(nt + 4, mach);
    put16(nt + 6, 3);
    put16(nt + 20, opt_sz);
    put16(nt + 22, 0x2022);
    uint8_t *opt = nt + 24;
    put16(opt + 0, opt_magic);
    if (is64) put64(opt + 24, img_base);
    else put32(opt + 28, (uint32_t)img_base);
    put32(opt + 32, 0x1000);
    put32(opt + 36, 0x200);
    put16(opt + 40, 6);
    put16(opt + 48, 6);
    put32(opt + 56, 0x4000);
    put32(opt + 60, 0x200);
    put16(opt + 68, 3);
    put16(opt + 70, 0x0160);
    put32(opt + (is64 ? 108 : 92), 16);
    /* Export dir (idx 0) at RVA 0x1040, size 0x80 */
    put32(opt + dd_off + 0, 0x1040); put32(opt + dd_off + 4, 0x80);
    /* BaseReloc (idx 5) at RVA 0x3000, size 16 */
    put32(opt + dd_off + 40, 0x3000); put32(opt + dd_off + 44, 16);
    /* TLS dir (idx 9) at RVA 0x1000, size tls_sz */
    put32(opt + dd_off + 72, 0x1000); put32(opt + dd_off + 76, tls_sz);

    uint8_t *sh = opt + opt_sz;
    memcpy(sh, ".rdata", 6);
    put32(sh + 8, 0x100); put32(sh + 12, 0x1000); put32(sh + 16, 0x200); put32(sh + 20, 0x200);
    put32(sh + 36, 0x40000040u);
    sh += 40;
    memcpy(sh, ".data", 5);
    put32(sh + 8, 0x100); put32(sh + 12, 0x2000); put32(sh + 16, 0x200); put32(sh + 20, 0x400);
    put32(sh + 36, 0xC0000040u);
    sh += 40;
    memcpy(sh, ".reloc", 6);
    put32(sh + 8, 0x100); put32(sh + 12, 0x3000); put32(sh + 16, 0x200); put32(sh + 20, 0x600);
    put32(sh + 36, 0x42000040u);

    /* .rdata +0x00: IMAGE_TLS_DIRECTORY */
    uint8_t *td = buf + 0x200;
    if (is64) {
        put64(td + 0, img_base + 0x2000);   /* StartAddressOfRawData */
        put64(td + 8, img_base + 0x2010);   /* EndAddressOfRawData */
        put64(td + 16, img_base + 0x2020);  /* AddressOfIndex */
        put64(td + 24, 0);                  /* AddressOfCallBacks */
        put32(td + 32, 16);                 /* SizeOfZeroFill */
    } else {
        put32(td + 0, (uint32_t)(img_base + 0x2000));
        put32(td + 4, (uint32_t)(img_base + 0x2010));
        put32(td + 8, (uint32_t)(img_base + 0x2020));
        put32(td + 12, 0);
        put32(td + 16, 16);
    }
    /* .rdata +0x40 (RVA 0x1040): EAT exporting "TlsIndex" -> RVA 0x2020 */
    uint8_t *ed = buf + 0x240;
    put32(ed + 12, 0x1090); /* Name */
    put32(ed + 16, 1);      /* Base */
    put32(ed + 20, 1);      /* NumberOfFunctions */
    put32(ed + 24, 1);      /* NumberOfNames */
    put32(ed + 28, 0x1070); /* AddressOfFunctions */
    put32(ed + 32, 0x1078); /* AddressOfNames */
    put32(ed + 36, 0x1080); /* AddressOfNameOrdinals */
    put32(ed + 0x30, 0x2020);
    put32(ed + 0x38, 0x10A0);
    put16(ed + 0x40, 0);
    strcpy((char *)(ed + 0x50), "w1355_tls.dll");
    strcpy((char *)(ed + 0x60), "TlsIndex");

    /* .data at raw 0x400 (RVA 0x2000): distinct template + TlsIndex sentinel */
    uint8_t *dt = buf + 0x400;
    put32(dt + 0x00, 0x55000000u + id);
    put32(dt + 0x04, 0xCAFEBABEu);
    put32(dt + 0x08, id ^ 0xA5A5u);
    put32(dt + 0x0C, 0x13551355u);
    put32(dt + 0x20, 0xFFFFFFFFu);

    /* .reloc at raw 0x600 (RVA 0x3000): 3 entries for Start/End/Index at RVA 0x1000 */
    uint8_t *rl = buf + 0x600;
    put32(rl + 0, 0x1000);
    put32(rl + 4, 16);
    put16(rl + 8,  rel_type | 0);
    put16(rl + 10, rel_type | (is64 ? 8 : 4));
    put16(rl + 12, rel_type | (is64 ? 16 : 8));
    put16(rl + 14, 0); /* padding */

    return write_all(path, buf, sizeof buf);
}

/* ================================================================== Test 1: H1A-7 + H1A-3 */

static volatile LONG g_lock_stop = 0;
static WCHAR g_lock_file[MAX_PATH];

static DWORD WINAPI lock_contender(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    HANDLE hf = CreateFileW(g_lock_file, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    while (!InterlockedCompareExchange(&g_lock_stop, 0, 0)) {
        /* mem_lock */
        void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (p) {
            DWORD old = 0;
            VirtualProtect(p, 4096, PAGE_READONLY, &old);
            VirtualFree(p, 0, MEM_RELEASE);
        }
        /* mem_handle_lock */
        HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 64);
        if (g) {
            void *gp = GlobalLock(g);
            if (gp) GlobalUnlock(g);
            GlobalFree(g);
        }
        /* atom local_lock + shared futex */
        WCHAR aname[32];
        _snwprintf(aname, 32, L"w1355_atom_%d", id & 3);
        ATOM a = GlobalAddAtomW(aname);
        if (a) GlobalDeleteAtom(a);
        /* flocks_m + share_lock */
        if (hf != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov = {0};
            if (LockFileEx(hf, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov))
                UnlockFileEx(hf, 0, 1, 0, &ov);
        }
    }
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    return 0;
}

static void test_locks_suspend(const WCHAR *dir)
{
    _snwprintf(g_lock_file, MAX_PATH, L"%s\\flock.bin", dir);
    write_all(g_lock_file, "abcd", 4);
    g_lock_stop = 0;

    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, lock_contender, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread lock_contender %d", i);
    }

    int susp_ok = 0;
    for (int r = 0; r < 16; r++) {
        HANDLE t = th[r & 3];
        if (!t) continue;
        DWORD sc = SuspendThread(t);
        if (sc != (DWORD)-1) {
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_CONTROL;
            GetThreadContext(t, &ctx);
            DWORD rc = ResumeThread(t);
            if (rc != (DWORD)-1) susp_ok++;
        }
        Sleep(1);
    }
    CHECK(susp_ok == 16, "SuspendThread/ResumeThread under lock contention: %d/16", susp_ok);

    InterlockedExchange(&g_lock_stop, 1);
    DWORD wr = WaitForMultipleObjects(4, th, TRUE, 5000);
    CHECK(wr == WAIT_OBJECT_0, "lock contenders exited cleanly (wr=%lu)", (unsigned long)wr);
    for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
}

/* ================================================================== Test 2: H1B-3 PID */

static DWORD WINAPI pid_worker(LPVOID arg)
{
    DWORD *out = (DWORD *)arg;
    *out = GetCurrentProcessId();
    return 0;
}

static void test_pid(void)
{
    DWORD pid1 = GetCurrentProcessId();
    DWORD pid2 = GetProcessId(GetCurrentProcess());
    CHECK(pid1 != 0, "GetCurrentProcessId non-zero");
    CHECK(pid1 == pid2, "GetCurrentProcessId (%lu) == GetProcessId(-1) (%lu)",
          (unsigned long)pid1, (unsigned long)pid2);
#ifdef _WIN64
    DWORD teb_pid = (DWORD)*(ULONG_PTR *)((uint8_t *)NtCurrentTeb() + 0x40);
#else
    DWORD teb_pid = (DWORD)*(ULONG_PTR *)((uint8_t *)NtCurrentTeb() + 0x20);
#endif
    CHECK(pid1 == teb_pid, "PID (%lu) == TEB ClientId.UniqueProcess (%lu)",
          (unsigned long)pid1, (unsigned long)teb_pid);

    DWORD wpid = 0;
    HANDLE th = CreateThread(NULL, 0, pid_worker, &wpid, 0, NULL);
    CHECK(th != NULL, "CreateThread pid_worker");
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(wpid == pid1, "worker PID (%lu) == main PID (%lu)", (unsigned long)wpid, (unsigned long)pid1);
}

/* ================================================================== Test 3: H1B-4 DosDev mask */

static void test_dosdev_mask(const WCHAR *dir)
{
    WCHAR target[MAX_PATH];
    _snwprintf(target, MAX_PATH, L"%s", dir);
    WCHAR file_c[MAX_PATH], file_q[MAX_PATH];
    _snwprintf(file_c, MAX_PATH, L"%s\\dosdev_probe.txt", dir);
    CHECK(write_all(file_c, "DOSDEV_OK", 9), "write dosdev_probe.txt");

    /* Pick an unused drive letter (Q:) */
    BOOL def_ok = DefineDosDeviceW(0, L"Q:", target);
    CHECK(def_ok, "DefineDosDeviceW(Q:) err=%lu", (unsigned long)GetLastError());

    _snwprintf(file_q, MAX_PATH, L"Q:\\dosdev_probe.txt");
    HANDLE h = CreateFileW(file_q, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open via Q: after DefineDosDeviceW err=%lu", (unsigned long)GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        char rd[16] = {0}; DWORD got = 0;
        CHECK(ReadFile(h, rd, 9, &got, NULL) && got == 9 && memcmp(rd, "DOSDEV_OK", 9) == 0,
              "read via Q: content");
        CloseHandle(h);
    }

    BOOL rem_ok = DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"Q:", NULL);
    CHECK(rem_ok, "DefineDosDeviceW(REMOVE Q:) err=%lu", (unsigned long)GetLastError());

    HANDLE h2 = CreateFileW(file_q, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h2 == INVALID_HANDLE_VALUE, "Q: lookup fails after removal");
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
}

/* ================================================================== Test 4 + 10: Loader GPA/GMH & Datafile/ImageRes */

typedef int (WINAPI *pAddOne_t)(int);
typedef DWORD (WINAPI *pGetPid_t)(void);

static void check_rsrc_payload(HMODULE h, const char *tag)
{
    HRSRC hr = FindResourceW(h, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(10) /* RT_RCDATA */);
    CHECK(hr != NULL, "%s: FindResourceW err=%lu", tag, (unsigned long)GetLastError());
    if (!hr) return;
    DWORD sz = SizeofResource(h, hr);
    CHECK(sz == 16, "%s: SizeofResource=%lu (want 16)", tag, (unsigned long)sz);
    HGLOBAL hg = LoadResource(h, hr);
    CHECK(hg != NULL, "%s: LoadResource err=%lu", tag, (unsigned long)GetLastError());
    const void *p = hg ? LockResource(hg) : NULL;
    CHECK(p != NULL && memcmp(p, "W1355_RSRC_DATA!", 16) == 0, "%s: resource payload mismatch", tag);
}

static void test_loader_and_datafiles(const WCHAR *dir)
{
    WCHAR dll_path[MAX_PATH];
    _snwprintf(dll_path, MAX_PATH, L"%s\\w1355_test.dll", dir);
    CHECK(build_test_dll(dll_path), "build_test_dll");

    /* --- H1B-14: GetModuleHandleW/A(NULL) + named + API-set --- */
    HMODULE m_w = GetModuleHandleW(NULL);
    HMODULE m_a = GetModuleHandleA(NULL);
    CHECK(m_w != NULL && m_w == m_a, "GetModuleHandleW/A(NULL) match");
    HMODULE k32_w = GetModuleHandleW(L"kernel32.dll");
    HMODULE k32_a = GetModuleHandleA("KERNEL32");
    CHECK(k32_w != NULL && k32_w == k32_a, "GetModuleHandle kernel32 O(1) hash lookup");
    HMODULE api_h = GetModuleHandleW(L"api-ms-win-core-synch-l1-2-0.dll");
    CHECK(api_h != NULL, "GetModuleHandleW api-ms-win-core-synch-l1-2-0.dll");
    SetLastError(0);
    CHECK(GetModuleHandleW(L"no_such_w1355_module_xyz.dll") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
          "GetModuleHandleW missing -> ERROR_MOD_NOT_FOUND");
    SetLastError(0);
    CHECK(GetModuleHandleW(L"kernel32.dll.dll") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
          "GetModuleHandleW double-.dll does not false-match kernel32");

    /* --- H1E-11: LOAD_LIBRARY_AS_DATAFILE / _EXCLUSIVE / AS_IMAGE_RESOURCE (BEFORE normal load!) --- */
    pK32GetMappedFileNameW_t pGetMapName = (pK32GetMappedFileNameW_t)(void *)GetProcAddress(k32_w, "K32GetMappedFileNameW");
    CHECK(pGetMapName != NULL, "K32GetMappedFileNameW export");
    if (pGetMapName) {
        /* a 32-bit system DLL is mapped from SysWOW64 (Win11 26100, RUN17 part X), one in a folder that WOW64 does not redirect from System32 */
        WCHAR spool[MAX_PATH], mname[512];
        UINT sl = GetSystemDirectoryW(spool, MAX_PATH);
        wcscpy(spool + sl, L"\\spool");
        CreateDirectoryW(spool, NULL);
        wcscat(spool, L"\\w1355_spool.dll");
        CHECK(build_test_dll(spool), "build_test_dll in System32\\spool");
        HMODULE hs = LoadLibraryW(spool);
        CHECK(hs != NULL, "LoadLibraryW(System32\\spool) err=%lu", (unsigned long)GetLastError());
        const struct { HMODULE h; const WCHAR *tail; } sys[2] = {
            { k32_w, sizeof(void *) == 4 ? L"\\Windows\\SysWOW64\\kernel32.dll" : L"\\Windows\\System32\\kernel32.dll" },
            { hs, L"\\Windows\\System32\\spool\\w1355_spool.dll" } };
        for (int i = 0; i < 2; i++) {
            DWORD mn = pGetMapName(GetCurrentProcess(), (void *)sys[i].h, mname, 512);
            size_t tl = wcslen(sys[i].tail);
            CHECK(mn > tl && !_wcsicmp(mname + mn - tl, sys[i].tail), "mapped name of a system DLL: %ls", mn ? mname : L"-");
        }
        if (hs) FreeLibrary(hs);
        DeleteFileW(spool);
    }

    const DWORD modes[3] = {
        LOAD_LIBRARY_AS_DATAFILE,
        LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE,
        LOAD_LIBRARY_AS_IMAGE_RESOURCE
    };
    const char *mnames[3] = { "AS_DATAFILE", "AS_DATAFILE_EXCLUSIVE", "AS_IMAGE_RESOURCE" };
    for (int i = 0; i < 3; i++) {
        HMODULE h = LoadLibraryExW(dll_path, NULL, modes[i]);
        CHECK(h != NULL, "%s: LoadLibraryExW err=%lu", mnames[i], (unsigned long)GetLastError());
        if (!h) continue;
        uintptr_t tag_bits = (uintptr_t)h & 3u;
        uintptr_t want_bits = (modes[i] == LOAD_LIBRARY_AS_IMAGE_RESOURCE) ? 2u : 1u;
        CHECK(tag_bits == want_bits, "%s: handle tag bits=%u want=%u", mnames[i], (unsigned)tag_bits, (unsigned)want_bits);

        uint8_t *base = (uint8_t *)((uintptr_t)h & ~(uintptr_t)3u);
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        SIZE_T q = VirtualQuery(base, &mbi, sizeof mbi);
        DWORD want_type = (modes[i] == LOAD_LIBRARY_AS_IMAGE_RESOURCE) ? MEM_IMAGE : MEM_MAPPED;
        CHECK(q == sizeof mbi, "%s: VirtualQuery returned %Iu", mnames[i], q);
        CHECK(mbi.State == MEM_COMMIT, "%s: State=%#lx want MEM_COMMIT", mnames[i], (unsigned long)mbi.State);
        CHECK(mbi.Type == want_type, "%s: Type=%#lx want %#lx", mnames[i], (unsigned long)mbi.Type, (unsigned long)want_type);
        CHECK(mbi.Protect == PAGE_READONLY, "%s: Protect=%#lx want PAGE_READONLY", mnames[i], (unsigned long)mbi.Protect);
        if (modes[i] == LOAD_LIBRARY_AS_IMAGE_RESOURCE)
            CHECK(mbi.AllocationProtect == PAGE_READONLY || mbi.AllocationProtect == PAGE_EXECUTE_WRITECOPY,
                  "%s: AllocationProtect=%#lx", mnames[i], (unsigned long)mbi.AllocationProtect);
        else
            CHECK(mbi.AllocationProtect == PAGE_READONLY, "%s: AllocationProtect=%#lx want PAGE_READONLY",
                  mnames[i], (unsigned long)mbi.AllocationProtect);

        if (pGetMapName) {
            WCHAR mname[512] = {0};
            DWORD mn = pGetMapName(GetCurrentProcess(), base, mname, 512);
            CHECK(mn > 0 && wcsstr(mname, L"w1355_test.dll") != NULL,
                  "%s: GetMappedFileNameW len=%lu (%ls)", mnames[i], (unsigned long)mn, mname);
        }

        check_rsrc_payload(h, mnames[i]);

        /* Verify mapping is actually read-only (write faults with AV) */
        DWORD fc = probe_write_fault(base);
        CHECK(fc == EXCEPTION_ACCESS_VIOLATION, "%s: write fault code=%#lx want AV", mnames[i], (unsigned long)fc);

        CHECK(FreeLibrary(h), "%s: FreeLibrary err=%lu", mnames[i], (unsigned long)GetLastError());
        memset(&mbi, 0, sizeof mbi);
        if (VirtualQuery(base, &mbi, sizeof mbi) == sizeof mbi)
            CHECK(mbi.State == MEM_FREE, "%s: freed region State=%#lx want MEM_FREE", mnames[i], (unsigned long)mbi.State);
    }

    /* --- H1B-5: Native PE DLL lock-free non-forwarded GPA + forwarded GPA + ordinal + error cases --- */
    HMODULE dll = LoadLibraryW(dll_path);
    CHECK(dll != NULL, "LoadLibraryW(w1355_test.dll) err=%lu", (unsigned long)GetLastError());
    if (dll) {
        CHECK(GetModuleHandleW(L"w1355_test.dll") == dll, "GetModuleHandleW finds loaded native DLL via hash");
        CHECK(GetModuleHandleA("W1355_TEST") == dll, "GetModuleHandleA finds loaded native DLL case-insensitively");

        pAddOne_t pAdd = (pAddOne_t)(void *)GetProcAddress(dll, "AddOne");
        pAddOne_t pOrd1 = (pAddOne_t)(void *)GetProcAddress(dll, (LPCSTR)(uintptr_t)1);
        CHECK(pAdd != NULL && pAdd == pOrd1, "native PE non-forwarded GPA name & ordinal match");
        if (pAdd) CHECK(pAdd(41) == 42, "native PE AddOne(41) == 42");

        pGetPid_t pFwd = (pGetPid_t)(void *)GetProcAddress(dll, "FwdGetPid");
        CHECK(pFwd != NULL, "native PE forwarded export FwdGetPid resolved");
        if (pFwd) CHECK(pFwd() == GetCurrentProcessId(), "FwdGetPid() == GetCurrentProcessId()");

        SetLastError(0);
        CHECK(GetProcAddress(dll, "NoSuchExport") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND,
              "native PE missing name -> ERROR_PROC_NOT_FOUND (got %lu)", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(GetProcAddress(dll, (LPCSTR)(uintptr_t)99) == NULL && GetLastError() == ERROR_INVALID_ORDINAL,
              "native PE missing ordinal -> ERROR_INVALID_ORDINAL (got %lu)", (unsigned long)GetLastError());
        void *bad_name = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        CHECK(bad_name != NULL && (uintptr_t)bad_name > 0xFFFF, "VirtualAlloc PAGE_NOACCESS bad_name=%p", bad_name);
        if (bad_name) {
            SetLastError(0);
            CHECK(GetProcAddress(dll, (LPCSTR)bad_name) == NULL && GetLastError() == ERROR_NOACCESS,
                  "native PE bad name ptr -> ERROR_NOACCESS (got %lu)", (unsigned long)GetLastError());
            VirtualFree(bad_name, 0, MEM_RELEASE);
        }

        CHECK(FreeLibrary(dll), "FreeLibrary(w1355_test.dll)");
        CHECK(GetModuleHandleW(L"w1355_test.dll") == NULL, "unloaded native DLL removed from hash index");
    }
}

/* ================================================================== Test 5: H1B-7 Min-heap timers */

static volatile LONG g_tp_fired[64];
static volatile LONG g_tp_order_idx = 0;
static volatile LONG g_tp_first_id = -1;

static VOID CALLBACK tp_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst; (void)timer;
    int id = (int)(intptr_t)ctx;
    LONG prev = InterlockedIncrement(&g_tp_fired[id]);
    if (prev == 1) {
        if (InterlockedIncrement(&g_tp_order_idx) == 1)
            InterlockedExchange(&g_tp_first_id, id);
    }
}

static void test_timers_minheap(void)
{
    /* Threadpool min-heap: 64 timers with scrambled due times, cancel odd ones, re-arm #42 earliest */
    PTP_TIMER tps[64];
    memset((void *)g_tp_fired, 0, sizeof g_tp_fired);
    g_tp_order_idx = 0;
    g_tp_first_id = -1;

    for (int i = 0; i < 64; i++) {
        tps[i] = CreateThreadpoolTimer(tp_timer_cb, (PVOID)(intptr_t)i, NULL);
        CHECK(tps[i] != NULL, "CreateThreadpoolTimer %d", i);
    }
    for (int i = 0; i < 64; i++) {
        /* Scrambled delays between 40ms and 160ms */
        int ms = 40 + (((i * 37) % 64) * 2);
        ULARGE_INTEGER u;
        u.QuadPart = (ULONGLONG)(-(LONGLONG)ms * 10000LL);
        FILETIME ft = { u.LowPart, u.HighPart };
        SetThreadpoolTimer(tps[i], &ft, 0, 0);
    }
    /* Cancel all odd timers */
    for (int i = 1; i < 64; i += 2) SetThreadpoolTimer(tps[i], NULL, 0, 0);
    /* Re-arm timer #42 to fire earliest (8ms) -> moves heap root earlier! */
    {
        ULARGE_INTEGER u;
        u.QuadPart = (ULONGLONG)(-8LL * 10000LL);
        FILETIME ft = { u.LowPart, u.HighPart };
        SetThreadpoolTimer(tps[42], &ft, 0, 0);
    }

    /* Wait up to 2s for all 32 even timers to fire */
    DWORD t0 = GetTickCount();
    for (;;) {
        int even_done = 0;
        for (int i = 0; i < 64; i += 2) if (InterlockedCompareExchange(&g_tp_fired[i], 0, 0) > 0) even_done++;
        if (even_done == 32 || GetTickCount() - t0 > 2000) break;
        Sleep(10);
    }
    for (int i = 0; i < 64; i++) {
        WaitForThreadpoolTimerCallbacks(tps[i], TRUE);
        CloseThreadpoolTimer(tps[i]);
    }
    int even_cnt = 0, odd_cnt = 0;
    for (int i = 0; i < 64; i++) {
        LONG v = InterlockedCompareExchange(&g_tp_fired[i], 0, 0);
        if ((i & 1) == 0 && v > 0) even_cnt++;
        if ((i & 1) == 1 && v > 0) odd_cnt++;
    }
    CHECK(even_cnt == 32, "threadpool heap: all 32 even timers fired (got %d)", even_cnt);
    CHECK(odd_cnt == 0, "threadpool heap: 0 cancelled odd timers fired (got %d)", odd_cnt);
    CHECK(g_tp_first_id == 42, "threadpool heap: earliest re-armed timer #42 fired first (got %ld)", (long)g_tp_first_id);

    /* WaitableTimer min-heap: 60 timers scrambled, cancel half, re-arm #30 earliest + periodic */
    HANDLE wt[60];
    for (int i = 0; i < 60; i++) {
        wt[i] = CreateWaitableTimerW(NULL, TRUE, NULL);
        CHECK(wt[i] != NULL, "CreateWaitableTimerW %d", i);
    }
    for (int i = 0; i < 60; i++) {
        LARGE_INTEGER due;
        due.QuadPart = -(LONGLONG)(50 + ((i * 29) % 60) * 2) * 10000LL;
        CHECK(SetWaitableTimer(wt[i], &due, 0, NULL, NULL, FALSE), "SetWaitableTimer %d", i);
    }
    for (int i = 1; i < 60; i += 2) CHECK(CancelWaitableTimer(wt[i]), "CancelWaitableTimer %d", i);
    /* Re-arm #30 to fire earliest (5ms) */
    {
        LARGE_INTEGER due;
        due.QuadPart = -5LL * 10000LL;
        CHECK(SetWaitableTimer(wt[30], &due, 0, NULL, NULL, FALSE), "SetWaitableTimer #30 early");
    }
    CHECK(WaitForSingleObject(wt[30], 1000) == WAIT_OBJECT_0, "waitable timer heap: earliest #30 fired promptly");
    /* Wait for all even timers */
    int wt_even = 0, wt_odd = 0;
    for (int i = 0; i < 60; i += 2) {
        if (WaitForSingleObject(wt[i], 2000) == WAIT_OBJECT_0) wt_even++;
    }
    for (int i = 1; i < 60; i += 2) {
        if (WaitForSingleObject(wt[i], 0) == WAIT_OBJECT_0) wt_odd++;
    }
    CHECK(wt_even == 30, "waitable timer heap: all 30 even timers fired (got %d)", wt_even);
    CHECK(wt_odd == 0, "waitable timer heap: 0 cancelled odd timers fired (got %d)", wt_odd);
    for (int i = 0; i < 60; i++) CloseHandle(wt[i]);
}

/* ================================================================== Test 6: H1B-10 VM hidden spans + lazy export bailout */

static DWORD WINAPI noop_thread(LPVOID arg) { (void)arg; return 0; }

static void test_vm_hidden_and_fault(void)
{
    /* Spawn/reap threads to exercise tt_vm_hide_range/tt_vm_unhide_range on sorted seqlock spans */
    for (int i = 0; i < 8; i++) {
        HANDLE t = CreateThread(NULL, 0, noop_thread, NULL, 0, NULL);
        if (t) { WaitForSingleObject(t, 5000); CloseHandle(t); }
    }
    /* VirtualQuery walk around a freshly allocated range */
    void *p = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc 64K");
    if (p) {
        MEMORY_BASIC_INFORMATION mbi;
        SIZE_T n = VirtualQuery(p, &mbi, sizeof mbi);
        CHECK(n == sizeof mbi && mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE,
              "VirtualQuery on committed private page");
        VirtualFree(p, 0, MEM_RELEASE);
        /* Fault on released page -> exercises tt_lazy_export_dir O(1) bailout */
        DWORD fc = probe_read_fault((const volatile uint8_t *)p);
        CHECK(fc == EXCEPTION_ACCESS_VIOLATION, "caught AV on unmapped page (code=%#lx)", (unsigned long)fc);
    }
}

/* ================================================================== Test 7: H1B-13 CPU ID + NtDelayExecution */

static void test_cpu_and_delay(void)
{
    DWORD cpu = GetCurrentProcessorNumber();
    CHECK(cpu < 1024, "GetCurrentProcessorNumber=%lu (< 1024)", (unsigned long)cpu);
    /* Call in a short loop to hit initialized rdtscp fast path */
    for (int i = 0; i < 16; i++) {
        DWORD c = GetCurrentProcessorNumber();
        CHECK(c < 1024, "GetCurrentProcessorNumber loop=%lu", (unsigned long)c);
    }

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtDelayExecution_t pDelay = (pNtDelayExecution_t)(void *)GetProcAddress(ntdll, "NtDelayExecution");
    CHECK(pDelay != NULL, "NtDelayExecution export");
    if (pDelay) {
        LARGE_INTEGER zero; zero.QuadPart = 0;
        NTSTATUS st = pDelay(FALSE, &zero);
        CHECK(st == 0, "NtDelayExecution(FALSE, 0) = %#lx", (unsigned long)st);

        LARGE_INTEGER short_rel; short_rel.QuadPart = -10000LL; /* 1 ms */
        st = pDelay(FALSE, &short_rel);
        CHECK(st == 0, "NtDelayExecution(FALSE, -1ms) = %#lx", (unsigned long)st);

        void *bad_delay = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        CHECK(bad_delay != NULL, "VirtualAlloc PAGE_NOACCESS bad_delay");
        if (bad_delay) {
            st = pDelay(FALSE, (const LARGE_INTEGER *)bad_delay);
            CHECK(st == (NTSTATUS)0xC0000005, "NtDelayExecution(bad ptr) = %#lx want AV", (unsigned long)st);
            VirtualFree(bad_delay, 0, MEM_RELEASE);
        }
    }
}

/* ================================================================== Test 8: H1D-7 RtlCreateActivationContext @24 */

static void test_rtl_actctx_abi(const WCHAR *dir)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pRtlCreateActivationContext_t pCreate = (pRtlCreateActivationContext_t)(void *)GetProcAddress(ntdll, "RtlCreateActivationContext");
    pRtlReleaseActivationContext_t pRelease = (pRtlReleaseActivationContext_t)(void *)GetProcAddress(ntdll, "RtlReleaseActivationContext");
    CHECK(pCreate != NULL && pRelease != NULL, "RtlCreateActivationContext / RtlReleaseActivationContext exports");
    if (!pCreate || !pRelease) return;

    /* Write a minimal valid manifest */
    WCHAR mpath[MAX_PATH];
    _snwprintf(mpath, MAX_PATH, L"%s\\w1355.manifest", dir);
    static const char manifest_xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity type=\"win32\" name=\"W1355.Test\" version=\"1.0.0.0\"/>\r\n"
        "</assembly>\r\n";
    CHECK(write_all(mpath, manifest_xml, (DWORD)(sizeof manifest_xml - 1)), "write w1355.manifest");

    /* Error cases (6 args: Flags, Data, ExtraBytes, Notify, NotifyCtx, ActCtx) */
    HANDLE h = (HANDLE)(uintptr_t)0xDEAD;
    NTSTATUS st = pCreate(0, NULL, 0, NULL, NULL, NULL);
    CHECK(st == (NTSTATUS)0xC000000D, "RtlCreateActivationContext(NULL out) = %#lx", (unsigned long)st);

    st = pCreate(1, NULL, 0, NULL, NULL, &h);
    CHECK(st == (NTSTATUS)0xC000000D && h == NULL, "RtlCreateActivationContext(Flags=1) = %#lx h=%p", (unsigned long)st, h);

    h = (HANDLE)(uintptr_t)0xDEAD;
    st = pCreate(0, NULL, 0, NULL, NULL, &h);
    CHECK(st == (NTSTATUS)0xC000000D && h == NULL, "RtlCreateActivationContext(NULL data) = %#lx h=%p", (unsigned long)st, h);

    void *bad_out = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_out != NULL, "VirtualAlloc PAGE_NOACCESS bad_out");
    if (bad_out) {
        st = pCreate(0, NULL, 0, NULL, NULL, (HANDLE *)bad_out);
        CHECK(st == (NTSTATUS)0xC0000005, "RtlCreateActivationContext(bad out ptr) = %#lx", (unsigned long)st);
        VirtualFree(bad_out, 0, MEM_RELEASE);
    }

    /* Valid ACTCTXW via 6-arg @24 call (if i386 still had @8, stack would corrupt immediately!) */
    ACTCTXW ac;
    memset(&ac, 0, sizeof ac);
    ac.cbSize = sizeof ac;
    ac.lpSource = mpath;
    h = NULL;
    st = pCreate(0, &ac, 0, NULL, NULL, &h);
    CHECK(st == 0 && h != NULL && h != INVALID_HANDLE_VALUE,
          "RtlCreateActivationContext(6-arg ACTCTXW) = %#lx h=%p", (unsigned long)st, h);
    if (st == 0 && h) {
        ULONG_PTR cookie = 0;
        CHECK(ActivateActCtx(h, &cookie), "ActivateActCtx on RtlCreateActivationContext handle");
        CHECK(DeactivateActCtx(0, cookie), "DeactivateActCtx");
        pRelease(h);
    }

    /* Valid binary ACTIVATION_CONTEXT_DATA ('Actx') header */
    struct { ULONG Magic, HeaderSize, FormatVersion, TotalSize; ULONG Pad[6]; } actx_blob;
    memset(&actx_blob, 0, sizeof actx_blob);
    actx_blob.Magic = 0x78746341u;
    actx_blob.HeaderSize = sizeof actx_blob;
    actx_blob.FormatVersion = 1;
    actx_blob.TotalSize = sizeof actx_blob;
    h = NULL;
    st = pCreate(0, &actx_blob, 0, NULL, NULL, &h);
    CHECK(st == 0 && h != NULL, "RtlCreateActivationContext(Actx blob) = %#lx h=%p", (unsigned long)st, h);
    if (st == 0 && h) pRelease(h);
}

/* ================================================================== Test 9: H1E-10 >64 static TLS DLLs */

enum { NUM_TLS_DLLS = 70 };

struct tls_check_ctx {
    HANDLE ev_ready;
    HANDLE ev_go;
    DWORD indices[NUM_TLS_DLLS];
    int ok_count;
};

static int verify_tls_slots_on_current_thread(const DWORD *indices)
{
#ifdef _WIN64
    void **tls_arr = *(void ***)((uint8_t *)NtCurrentTeb() + 0x58);
#else
    void **tls_arr = *(void ***)((uint8_t *)NtCurrentTeb() + 0x2C);
#endif
    if (!tls_arr) return -1;
    int ok = 0;
    for (int i = 0; i < NUM_TLS_DLLS; i++) {
        DWORD idx = indices[i];
        if (idx == 0 || idx == 0xFFFFFFFFu) continue;
        uint32_t *blk = (uint32_t *)tls_arr[idx];
        if (blk && blk[0] == (0x55000000u + (uint32_t)i) && blk[1] == 0xCAFEBABEu && blk[2] == ((uint32_t)i ^ 0xA5A5u))
            ok++;
    }
    return ok;
}

static DWORD WINAPI tls_preexisting_worker(LPVOID arg)
{
    struct tls_check_ctx *c = (struct tls_check_ctx *)arg;
    SetEvent(c->ev_ready);
    WaitForSingleObject(c->ev_go, 10000);
    c->ok_count = verify_tls_slots_on_current_thread(c->indices);
    return 0;
}

static DWORD WINAPI tls_fresh_worker(LPVOID arg)
{
    struct tls_check_ctx *c = (struct tls_check_ctx *)arg;
    c->ok_count = verify_tls_slots_on_current_thread(c->indices);
    return 0;
}

static void test_dynamic_static_tls(const WCHAR *dir)
{
    struct tls_check_ctx pre_ctx;
    memset(&pre_ctx, 0, sizeof pre_ctx);
    pre_ctx.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    pre_ctx.ev_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th_pre = CreateThread(NULL, 0, tls_preexisting_worker, &pre_ctx, 0, NULL);
    CHECK(th_pre != NULL, "CreateThread tls_preexisting_worker");
    if (th_pre) WaitForSingleObject(pre_ctx.ev_ready, 5000);

    HMODULE mods[NUM_TLS_DLLS];
    memset(mods, 0, sizeof mods);
    DWORD max_idx = 0;
    int loaded = 0;

    for (int i = 0; i < NUM_TLS_DLLS; i++) {
        WCHAR dp[MAX_PATH];
        _snwprintf(dp, MAX_PATH, L"%s\\tls_%03d.dll", dir, i);
        CHECK(build_tls_dll(dp, (uint32_t)i), "build_tls_dll %d", i);
        mods[i] = LoadLibraryW(dp);
        if (!mods[i]) {
            CHECK(0, "LoadLibraryW(tls_%03d.dll) failed err=%lu (64-slot cap regression?)",
                  i, (unsigned long)GetLastError());
            break;
        }
        loaded++;
        DWORD *pidx = (DWORD *)(void *)GetProcAddress(mods[i], "TlsIndex");
        CHECK(pidx != NULL, "GetProcAddress(tls_%03d, TlsIndex)", i);
        DWORD idx = pidx ? *pidx : 0xFFFFFFFFu;
        pre_ctx.indices[i] = idx;
        if (idx > max_idx) max_idx = idx;
    }
    CHECK(loaded == NUM_TLS_DLLS, "loaded all %d TLS DLLs (got %d)", NUM_TLS_DLLS, loaded);
    CHECK(max_idx >= 64, "static TLS index grew past 64 (max_idx=%lu)", (unsigned long)max_idx);

    /* Main thread sees all 70 TLS blocks */
    int main_ok = verify_tls_slots_on_current_thread(pre_ctx.indices);
    CHECK(main_ok == NUM_TLS_DLLS, "main thread TLS blocks: %d/%d", main_ok, NUM_TLS_DLLS);

    /* Pre-existing thread (whose tls_blocks grew & retired old array!) sees all 70 TLS blocks */
    SetEvent(pre_ctx.ev_go);
    if (th_pre) { WaitForSingleObject(th_pre, 5000); CloseHandle(th_pre); }
    CHECK(pre_ctx.ok_count == NUM_TLS_DLLS, "pre-existing thread TLS blocks after growth: %d/%d",
          pre_ctx.ok_count, NUM_TLS_DLLS);

    /* Fresh thread created after all 70 DLLs loaded sees all 70 TLS blocks */
    struct tls_check_ctx fresh_ctx;
    memcpy(&fresh_ctx, &pre_ctx, sizeof fresh_ctx);
    fresh_ctx.ok_count = 0;
    HANDLE th_fresh = CreateThread(NULL, 0, tls_fresh_worker, &fresh_ctx, 0, NULL);
    if (th_fresh) { WaitForSingleObject(th_fresh, 5000); CloseHandle(th_fresh); }
    CHECK(fresh_ctx.ok_count == NUM_TLS_DLLS, "fresh thread TLS blocks: %d/%d",
          fresh_ctx.ok_count, NUM_TLS_DLLS);

    CloseHandle(pre_ctx.ev_ready);
    CloseHandle(pre_ctx.ev_go);
    for (int i = 0; i < NUM_TLS_DLLS; i++) {
        if (mods[i]) CHECK(FreeLibrary(mods[i]), "FreeLibrary(tls_%03d.dll)", i);
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    WCHAR dir[MAX_PATH];
    make_temp_dir(dir, MAX_PATH);

    test_locks_suspend(dir);
    test_pid();
    test_dosdev_mask(dir);
    test_loader_and_datafiles(dir);
    test_timers_minheap();
    test_vm_hidden_and_fault();
    test_cpu_and_delay();
    test_rtl_actctx_abi(dir);
    test_dynamic_static_tls(dir);

    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail == 0) {
        printf("WAVE_1355_HUNT1_CORE_PERF_LOCKS OK\n");
        fflush(stdout);
        return 0;
    }
    printf("WAVE_1355_HUNT1_CORE_PERF_LOCKS FAILED (%d)\n", g_fail);
    fflush(stdout);
    return 1;
}
