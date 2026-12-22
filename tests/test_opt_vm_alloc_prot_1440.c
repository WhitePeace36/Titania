/* Wave 1440: Regression tests for VM alloc/protect/ws_evict/VEH/lazy-export-dir fixes (x64 + i386):
 *   1. Multi-page VEH VirtualProtect(PAGE_NOACCESS -> RW) preserves QueryWorkingSetEx Valid=0
 *      on untouched sibling pages while allowing retry on the faulting page.
 *   2. Raw compiler __builtin_longjmp out of a VEH does not leave stale fault_addr poisoning
 *      subsequent non-VEH ws_evict / QueryWorkingSetEx Valid=0 parity.
 *   3. VirtualFree(MEM_RELEASE) of VirtualLock'd pool memory returns zeroed pages on reuse.
 *   4. Lazy builtin export directory read with PAGE_GUARD armed succeeds cleanly in a single pass.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef BOOL (WINAPI *pQueryWorkingSetEx_t)(HANDLE, PVOID, DWORD);
static pQueryWorkingSetEx_t pQueryWorkingSetEx;

/* ---- 1. Multi-page VEH VirtualProtect keeps untouched sibling Valid=0 ---- */
static BYTE *g_mp_base = NULL;
static volatile LONG g_mp_hits = 0;

static LONG CALLBACK multipage_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_ACCESS_VIOLATION ||
        ep->ExceptionRecord->NumberParameters < 2)
        return EXCEPTION_CONTINUE_SEARCH;
    uintptr_t fa = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
    if (g_mp_base && fa >= (uintptr_t)g_mp_base && fa < (uintptr_t)g_mp_base + 8192u) {
        DWORD old = 0;
        InterlockedIncrement(&g_mp_hits);
        if (VirtualProtect(g_mp_base, 8192, PAGE_READWRITE, &old))
            return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_multipage_veh_ws_evict(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL, "multipage VirtualAlloc");
    if (!p) return;
    p[0] = 0x3C;
    p[4096] = 0x7E;

    DWORD old = 0;
    CHECK(VirtualProtect(p, 8192, PAGE_NOACCESS, &old) && old == PAGE_READWRITE, "multipage NOACCESS");

    g_mp_base = p;
    g_mp_hits = 0;
    PVOID vh = AddVectoredExceptionHandler(1, multipage_veh);
    CHECK(vh != NULL, "multipage AddVEH");
    if (vh) {
        /* Fault on page 0 only; VEH unlocks [p, p+8192) and retries page 0. */
        BYTE v0 = *(volatile BYTE *)p;
        CHECK(v0 == 0x3C, "multipage p[0]=0x%02x want 0x3C", v0);
        CHECK(g_mp_hits == 1, "multipage VEH hits=%ld want 1", (long)g_mp_hits);
        CHECK(RemoveVectoredExceptionHandler(vh) != 0, "multipage RemoveVEH");
    }
    g_mp_base = NULL;

    PSAPI_WORKING_SET_EX_INFORMATION ws[2];
    memset(ws, 0, sizeof(ws));
    ws[0].VirtualAddress = p;
    ws[1].VirtualAddress = p + 4096;
    CHECK(pQueryWorkingSetEx(GetCurrentProcess(), ws, sizeof(ws)), "multipage QueryWorkingSetEx(1)");
    CHECK(ws[0].VirtualAttributes.Valid == 1, "multipage touched page0 Valid=%u want 1",
          (unsigned)ws[0].VirtualAttributes.Valid);
    CHECK(ws[1].VirtualAttributes.Valid == 0 && ws[1].VirtualAttributes.Win32Protection == 0,
          "multipage untouched sibling page1 Valid=%u prot=%u want 0,0",
          (unsigned)ws[1].VirtualAttributes.Valid, (unsigned)ws[1].VirtualAttributes.Win32Protection);

    /* Touching sibling page 1 brings it back to Valid=1 with data intact. */
    BYTE v1 = *(volatile BYTE *)(p + 4096);
    CHECK(v1 == 0x7E, "multipage p[4096]=0x%02x want 0x7E", v1);
    memset(&ws[1], 0, sizeof(ws[1]));
    ws[1].VirtualAddress = p + 4096;
    CHECK(pQueryWorkingSetEx(GetCurrentProcess(), &ws[1], sizeof(ws[1])), "multipage QueryWorkingSetEx(2)");
    CHECK(ws[1].VirtualAttributes.Valid == 1 && ws[1].VirtualAttributes.Win32Protection != 0,
          "multipage touched sibling page1 Valid=%u prot=%u",
          (unsigned)ws[1].VirtualAttributes.Valid, (unsigned)ws[1].VirtualAttributes.Win32Protection);

    CHECK(VirtualFree(p, 0, MEM_RELEASE), "multipage VirtualFree");
}

/* ---- 2. Raw __builtin_longjmp out of VEH does not poison subsequent ws_evict ---- */
static void *g_lj_buf[5];
static BYTE *g_lj_page = NULL;
static volatile LONG g_lj_hits = 0;

static LONG CALLBACK raw_longjmp_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_ACCESS_VIOLATION ||
        ep->ExceptionRecord->NumberParameters < 2)
        return EXCEPTION_CONTINUE_SEARCH;
    uintptr_t fa = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
    if (g_lj_page && fa >= (uintptr_t)g_lj_page && fa < (uintptr_t)g_lj_page + 4096u) {
        InterlockedIncrement(&g_lj_hits);
        __builtin_longjmp(g_lj_buf, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static __attribute__((noinline)) void trigger_av_deep(volatile BYTE *p)
{
    volatile BYTE pad[256];
    pad[0] = 1;
    pad[255] = *p;
    (void)pad;
}

static __attribute__((noinline)) void test_raw_longjmp_veh_ws_evict(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL, "longjmp VirtualAlloc");
    if (!p) return;
    p[0] = 0xA7;

    DWORD old = 0;
    CHECK(VirtualProtect(p, 4096, PAGE_NOACCESS, &old) && old == PAGE_READWRITE, "longjmp NOACCESS");

    g_lj_page = p;
    g_lj_hits = 0;
    PVOID vh = AddVectoredExceptionHandler(1, raw_longjmp_veh);
    CHECK(vh != NULL, "longjmp AddVEH");
    if (vh) {
        if (__builtin_setjmp(g_lj_buf) == 0) {
            trigger_av_deep(p);
            CHECK(0, "longjmp AV did not trigger");
        }
        CHECK(g_lj_hits == 1, "longjmp VEH hits=%ld want 1", (long)g_lj_hits);
        CHECK(RemoveVectoredExceptionHandler(vh) != 0, "longjmp RemoveVEH");
    }
    g_lj_page = NULL;

    /* Now outside VEH (higher SP than stale veh_calls entry): restoring RW must still arm ws_evict. */
    CHECK(VirtualProtect(p, 4096, PAGE_READWRITE, &old) && old == PAGE_NOACCESS, "longjmp restore RW");
    PSAPI_WORKING_SET_EX_INFORMATION ws;
    memset(&ws, 0, sizeof(ws));
    ws.VirtualAddress = p;
    CHECK(pQueryWorkingSetEx(GetCurrentProcess(), &ws, sizeof(ws)), "longjmp QueryWorkingSetEx(1)");
    CHECK(ws.VirtualAttributes.Valid == 0 && ws.VirtualAttributes.Win32Protection == 0,
          "post-longjmp ws_evict poisoned: Valid=%u prot=%u want 0,0",
          (unsigned)ws.VirtualAttributes.Valid, (unsigned)ws.VirtualAttributes.Win32Protection);

    CHECK(*(volatile BYTE *)p == 0xA7, "post-longjmp page lost contents");
    memset(&ws, 0, sizeof(ws));
    ws.VirtualAddress = p;
    CHECK(pQueryWorkingSetEx(GetCurrentProcess(), &ws, sizeof(ws)), "longjmp QueryWorkingSetEx(2)");
    CHECK(ws.VirtualAttributes.Valid == 1, "post-longjmp re-touched Valid=%u want 1",
          (unsigned)ws.VirtualAttributes.Valid);

    CHECK(VirtualFree(p, 0, MEM_RELEASE), "longjmp VirtualFree");
}

/* ---- 3. VirtualFree(MEM_RELEASE) of VirtualLock'd pool memory zeroes pages on reuse ---- */
static void test_vlock_release_zeroed(void)
{
    for (int round = 0; round < 8; round++) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(p != NULL, "vlock alloc round %d", round);
        if (!p) return;
        memset(p, 0x5A, 65536);
        /* VirtualLock may fail if RLIMIT_MEMLOCK is 0, which is fine; when it succeeds,
         * madvise(MADV_DONTNEED) returns EINVAL and VirtualFree must fall back to mmap(MAP_FIXED). */
        (void)VirtualLock(p, 65536);
        CHECK(VirtualFree(p, 0, MEM_RELEASE), "vlock free round %d", round);

        BYTE *q = (BYTE *)VirtualAlloc(p, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!q) q = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(q != NULL, "vlock realloc round %d", round);
        if (q) {
            BYTE dirty = 0;
            for (size_t off = 0; off < 65536; off += 4096) dirty |= q[off];
            CHECK(dirty == 0, "vlock reused page not zeroed (round %d, dirty=0x%02x)", round, dirty);
            CHECK(VirtualFree(q, 0, MEM_RELEASE), "vlock cleanup round %d", round);
        }
    }
}

/* ---- 4. Lazy builtin export directory read with PAGE_GUARD armed ---- */
static void test_lazy_export_dir_with_guard_armed(void)
{
    /* Arm a PAGE_GUARD page so vm_guards == 1 inside kernel32_vm.cpp. */
    BYTE *gp = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
    CHECK(gp != NULL, "guard alloc");

    /* Load a builtin DLL unlikely to be preloaded and read its PE export directory directly. */
    HMODULE mod = LoadLibraryA("cabinet.dll");
    CHECK(mod != NULL, "LoadLibraryA(cabinet.dll)");
    if (mod) {
        const BYTE *base = (const BYTE *)mod;
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
        CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE, "cabinet MZ");
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
        CHECK(nt->Signature == IMAGE_NT_SIGNATURE, "cabinet PE");
        DWORD exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        DWORD exp_sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
        CHECK(exp_rva != 0 && exp_sz >= sizeof(IMAGE_EXPORT_DIRECTORY), "cabinet export dir present");
        if (exp_rva && exp_sz >= sizeof(IMAGE_EXPORT_DIRECTORY)) {
            const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + exp_rva);
            CHECK(ed->NumberOfFunctions > 0 && ed->NumberOfNames > 0,
                  "cabinet exports nf=%lu nn=%lu",
                  (unsigned long)ed->NumberOfFunctions, (unsigned long)ed->NumberOfNames);
            const char *dll_name = (const char *)(base + ed->Name);
            CHECK(dll_name && dll_name[0] != '\0', "cabinet export name readable");
        }
        FreeLibrary(mod);
    }
    if (gp) CHECK(VirtualFree(gp, 0, MEM_RELEASE), "guard free");
}

int main(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pQueryWorkingSetEx = k32 ? (pQueryWorkingSetEx_t)(void *)GetProcAddress(k32, "K32QueryWorkingSetEx") : NULL;
    CHECK(pQueryWorkingSetEx != NULL, "resolve K32QueryWorkingSetEx");
    if (!pQueryWorkingSetEx) return 1;

    test_multipage_veh_ws_evict();
    test_raw_longjmp_veh_ws_evict();
    test_vlock_release_zeroed();
    test_lazy_export_dir_with_guard_armed();

    if (g_fail) {
        printf("TEST_OPT_VM_ALLOC_PROT_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_OPT_VM_ALLOC_PROT_1440 OK\n");
    return 0;
}
