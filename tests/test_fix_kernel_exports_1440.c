/* What kernel32 and kernelbase export, against the export tables of Windows 11 10.0.26100 (kernel_exports_26100.inc, from
 * tests/win_oracle/q1440). Bugs: kernel32 lacked 41 names (GetPackageId, CheckTokenCapability, CreateEnclave ...), had some
 * that only kernelbase exports, about 140 forwarders were functions of the DLL's own and 16 the other way round, and the
 * export directories gave the DLL's name in lower case. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "k32_names.h"
#include "raises.h"

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

static const struct { BYTE who; const char *name, *fwd; } rows[] = {
#define R(who, name, fwd) { who, name, fwd },
#include "kernel_exports_26100.inc"
};
#define NROWS (sizeof rows / sizeof *rows)
#ifdef _WIN64
#define K32 1
#define KB 2
#else
#define K32 4
#define KB 8
#endif

/* the export directory's own entry of a name: its address, or the forwarder string (*fwd); names are sorted */
static BYTE *dir_entry(HMODULE m, const char *name, const char **fwd)
{
    BYTE *b = (BYTE *)m;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY d = nt->OptionalHeader.DataDirectory[0];
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + d.VirtualAddress);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames), lo = 0, hi = ed->NumberOfNames;
    *fwd = NULL;
    while (lo < hi) {
        DWORD mid = (lo + hi) / 2;
        int c = strcmp(name, (const char *)b + names[mid]);
        if (!c) {
            DWORD r = ((DWORD *)(b + ed->AddressOfFunctions))[((WORD *)(b + ed->AddressOfNameOrdinals))[mid]];
            if (r >= d.VirtualAddress && r < d.VirtualAddress + d.Size) *fwd = (const char *)b + r;
            return b + r;
        }
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return NULL;
}

/* names of older Windows that neither DLL's recording has, and Titania's kernel32 had */
static void test_foreign(HMODULE k32)
{
    static const char *const old[] = { "MapSL", "UnMapLS", "BaseCheckRunApp", "FlsSetValue2", "GetDaylightFlag", "HeapCreateTagsW", "PerfAddCounters",
                                       "NlsWriteEtwEvent", "WerpStringLookup", "ConvertToGlobalHandle", "dprintf",
#ifndef _WIN64
        "uaw_wcsicmp", "CreateUmsCompletionList", "RtlRaiseException", "RtlCopyMemory",
#endif
    };
    const char *f;
    for (size_t i = 0; i < sizeof old / sizeof *old; i++) {
        SetLastError(0);
        CHECK(!GetProcAddress(k32, old[i]) && GetLastError() == ERROR_PROC_NOT_FOUND && !dir_entry(k32, old[i], &f), "kernel32!%s: Windows has no such export", old[i]);
    }
    /* the whole directory: nothing beside the recorded names but wine_* and __wine_* */
    IMAGE_NT_HEADERS *h = (IMAGE_NT_HEADERS *)((BYTE *)k32 + ((IMAGE_DOS_HEADER *)k32)->e_lfanew);
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)((BYTE *)k32 + h->OptionalHeader.DataDirectory[0].VirtualAddress);
    const DWORD *names = (const DWORD *)((BYTE *)k32 + ed->AddressOfNames);
    int wine = 0;
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *n = (const char *)k32 + names[i];
        if (!strncmp(n, "wine_", 5) || !strncmp(n, "__wine_", 7)) wine++;
        else CHECK(k32_recorded(n), "kernel32 exports %s", n);
    }
    CHECK(wine == 2 && GetProcAddress(k32, "wine_get_unix_file_name"), "%d wine names", wine);
}

/* every recorded name is there; what only kernelbase exports is not in kernel32 */
static void test_names(HMODULE k32, HMODULE kb)
{
    int in32 = 0, only = 0;
    for (size_t i = 0; i < NROWS; i++) {
        const char *n = rows[i].name, *f;
        if (rows[i].who & KB) CHECK(GetProcAddress(kb, n) && dir_entry(kb, n, &f), "kernelbase!%s missing", n);
        if (rows[i].who & K32) {
            in32++;
            CHECK(GetProcAddress(k32, n) && dir_entry(k32, n, &f), "kernel32!%s missing", n);
        }
        if ((rows[i].who & KB) && !(rows[i].who & K32)) {
            int other = (i && !strcmp(rows[i - 1].name, n) && (rows[i - 1].who & K32)) ||   /* another row: other forwarder */
                        (i + 1 < NROWS && !strcmp(rows[i + 1].name, n) && (rows[i + 1].who & K32));
            if (other) continue;
            only++;
            SetLastError(0);
            CHECK(!GetProcAddress(k32, n) && GetLastError() == ERROR_PROC_NOT_FOUND && !dir_entry(k32, n, &f), "kernel32!%s: only kernelbase has it", n);
        }
    }
    printf("%d names of kernel32, %d only in kernelbase\n", in32, only);
#ifdef _WIN64
    CHECK(in32 == 1692 && only == 960, "%d and %d names", in32, only);
#else
    CHECK(in32 == 1664 && only == 957, "%d and %d names", in32, only);
    CHECK(!GetProcAddress(k32, "RtlVirtualUnwind2"), "kernel32!RtlVirtualUnwind2 is x64's");
#endif
}

/* forwarders are the recorded ones, spelled as Windows does, and give the target's function; everything else is no forwarder */
static void test_forwarders(HMODULE m, const char *dll, int bit)
{
    int fwds = 0;
    for (size_t i = 0; i < NROWS; i++) {
        const char *n = rows[i].name, *want = rows[i].fwd, *f, *dot;
        char lib[80];
        if (!(rows[i].who & bit)) continue;
        BYTE *at = dir_entry(m, n, &f);
        /* functions of their own in Titania, whose ntdll twins take other arguments (scans/bugs.tsv KEXP-1) */
        BOOL own = bit == KB && (!strcmp(n, "GetFeatureToggleConfiguration") || !strcmp(n, "GetFeatureTogglesChangeToken"));
        if (!own) CHECK(want ? f && !strcmp(f, want) : !f, "%s!%s forwards to %s, Windows: %s", dll, n, f ? f : "-", want ? want : "-");
        if (!f || !(dot = strchr(f, '.'))) continue;
        fwds++;
        snprintf(lib, sizeof lib, "%.*s.dll", (int)(dot - f), f);
        FARPROC p = GetProcAddress(m, n), t = GetProcAddress(LoadLibraryA(lib), dot + 1);
        CHECK(p && p == t && (BYTE *)p != at, "%s!%s is %p, %s is %p", dll, n, (void *)p, f, (void *)t);
    }
    printf("%s: %d forwarders\n", dll, fwds);
}

/* the changed names still work, through import, GetProcAddress and a call */
static void test_calls(HMODULE k32, HMODULE kb)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK((FARPROC)TryAcquireSRWLockExclusive == GetProcAddress(nt, "RtlTryAcquireSRWLockExclusive"), "import of TryAcquireSRWLockExclusive");
    CHECK((FARPROC)SetLastError == GetProcAddress(k32, "SetLastError"), "import of SetLastError");
    CHECK((FARPROC)GetCurrentThreadStackLimits == GetProcAddress(kb, "GetCurrentThreadStackLimits"), "import of GetCurrentThreadStackLimits");
    void (WINAPI *set)(DWORD) = (void *)GetProcAddress(k32, "SetLastError"), (WINAPI *setb)(DWORD) = (void *)GetProcAddress(kb, "SetLastError");
    set(1234);
    CHECK(GetLastError() == 1234, "kernel32!SetLastError");
    setb(4321);
    CHECK(GetLastError() == 4321, "kernelbase!SetLastError");
    SRWLOCK l = SRWLOCK_INIT;
    void (WINAPI *acq)(SRWLOCK *) = (void *)GetProcAddress(kb, "AcquireSRWLockExclusive"), (WINAPI *rel)(SRWLOCK *) = (void *)GetProcAddress(kb, "ReleaseSRWLockExclusive");
    acq(&l);
    CHECK(!TryAcquireSRWLockExclusive(&l), "kernelbase!AcquireSRWLockExclusive");
    rel(&l);
    CHECK(TryAcquireSRWLockExclusive(&l), "kernelbase!ReleaseSRWLockExclusive");
    void *(WINAPI *al)(HANDLE, DWORD, SIZE_T) = (void *)GetProcAddress(kb, "HeapAlloc");
    BOOL (WINAPI *fr)(HANDLE, DWORD, void *) = (void *)GetProcAddress(kb, "HeapFree");
    void *p = al(GetProcessHeap(), HEAP_ZERO_MEMORY, 100);
    CHECK(p && HeapSize(GetProcessHeap(), 0, p) == 100 && fr(GetProcessHeap(), 0, p) == TRUE, "kernelbase!HeapAlloc, HeapFree");
    BOOL (WINAPI *qpc)(LARGE_INTEGER *) = (void *)GetProcAddress(kb, "QueryPerformanceCounter"), (WINAPI *qpf)(LARGE_INTEGER *) = (void *)GetProcAddress(kb, "QueryPerformanceFrequency");
    LARGE_INTEGER a = { { 0 } }, b = { { 0 } }, c = { { 0 } }, q = { { 0 } };
    CHECK(QueryPerformanceCounter(&a) && qpc(&b) == TRUE && QueryPerformanceCounter(&c) && a.QuadPart <= b.QuadPart && b.QuadPart <= c.QuadPart, "kernelbase!QueryPerformanceCounter");
    CHECK(qpf(&q) == TRUE && QueryPerformanceFrequency(&a) && a.QuadPart == q.QuadPart, "kernelbase!QueryPerformanceFrequency");
    /* a bad pointer raises an access violation in all three DLLs (recorded on Windows 26100: RUN18 CQ 6) */
    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY), *bad[] = { NULL, (void *)0x1000, ro };
    static const char *const fn[2][2] = { { "QueryPerformanceCounter", "RtlQueryPerformanceCounter" }, { "QueryPerformanceFrequency", "RtlQueryPerformanceFrequency" } };
    for (int i = 0; i < 18; i++) {
        HMODULE m = i % 3 == 0 ? k32 : i % 3 == 1 ? kb : nt;
        const char *name = fn[i / 9][i % 3 == 2];
        BOOL (WINAPI *get)(void *) = (void *)GetProcAddress(m, name);
        CHECK(get && RAISES_AV(get(bad[i / 3 % 3])), "%s(%p) of DLL %d raised nothing", name, bad[i / 3 % 3], i % 3);
    }
    VirtualFree(ro, 0, MEM_RELEASE);
    BOOL (WINAPI *qui)(ULONGLONG *) = (void *)GetProcAddress(kb, "QueryUnbiasedInterruptTime");
    ULONGLONG u = 0, v = 0;
    CHECK(QueryUnbiasedInterruptTime(&u) && qui(&v) == TRUE && v >= u, "kernelbase!QueryUnbiasedInterruptTime");
    BYTE s[4] = { 1, 2, 3, 4 }, d[4] = { 0 };
    void (WINAPI *mv)(void *, const void *, SIZE_T) = (void *)GetProcAddress(k32, "RtlMoveMemory");
    mv(d, s, 4);
    CHECK(!memcmp(d, s, 4), "kernel32!RtlMoveMemory");
    CONTEXT ctx = { 0 }, ctn = { 0 };
    ctx.ContextFlags = ctn.ContextFlags = CONTEXT_FULL;
    void (WINAPI *cap)(CONTEXT *) = (void *)GetProcAddress(k32, "RtlCaptureContext"), (WINAPI *capn)(CONTEXT *) = (void *)GetProcAddress(nt, "RtlCaptureContext");
    cap(&ctx);
    capn(&ctn);
#ifdef _WIN64
    CHECK(ctx.Rsp == ctn.Rsp && ctx.Rbp == ctn.Rbp && ctx.Rip < ctn.Rip && ctn.Rip - ctx.Rip < 64 && ctx.Rip - (ULONG_PTR)GetModuleHandleA(NULL) < 0x100000,
          "kernel32!RtlCaptureContext rip %#llx rsp %#llx, ntdll's %#llx %#llx", (unsigned long long)ctx.Rip, (unsigned long long)ctx.Rsp, (unsigned long long)ctn.Rip, (unsigned long long)ctn.Rsp);
#else   /* (goes by ebp: eip and esp are those of this function's caller, if it keeps a frame) */
    CHECK(ctx.Esp == ctn.Esp && ctx.Ebp == ctn.Ebp && ctx.Eip == ctn.Eip && ctx.Ebp, "kernel32!RtlCaptureContext eip %#lx esp %#lx, ntdll's %#lx %#lx", ctx.Eip, ctx.Esp, ctn.Eip, ctn.Esp);
#endif
}

/* imports by name from kernel32 */
__declspec(dllimport) LONG WINAPI GetPackageId(HANDLE, UINT32 *, BYTE *);
__declspec(dllimport) BOOL WINAPI CheckTokenCapability(HANDLE, PSID, PBOOL);
static void test_imports(HMODULE k32)
{
    UINT32 len = 0;
    LONG r = GetPackageId(GetCurrentProcess(), &len, NULL);
    CHECK(r == 15700 /* APPMODEL_ERROR_NO_PACKAGE */, "GetPackageId: %ld", (long)r);
    CHECK((FARPROC)GetPackageId == GetProcAddress(k32, "GetPackageId"), "import and GetProcAddress differ for GetPackageId");
    CHECK((FARPROC)CheckTokenCapability == GetProcAddress(k32, "CheckTokenCapability"), "import and GetProcAddress differ for CheckTokenCapability");
}

/* the DLL's name in its export directory: "dll_name" of exports_win26100_2026-12-10_125dlls.json.gz */
static void test_dll_names(void)
{
    static const char *const names[] = { "ntdll.dll", "KERNEL32.dll", "KERNELBASE.dll", "USER32.dll", "GDI32.dll", "ADVAPI32.dll", "WS2_32.dll",
        "SHLWAPI.dll", "bcryptPrimitives.dll", "UxTheme.dll", "WINSPOOL.DRV", "IPHLPAPI.DLL", "ole32.dll", "msvcrt.dll", "win32u.dll" };
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        BYTE *b = (BYTE *)LoadLibraryA(names[i]);
        CHECK(b, "LoadLibrary %s", names[i]);
        if (!b) continue;
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
        const char *n = (const char *)b + ((IMAGE_EXPORT_DIRECTORY *)(b + nt->OptionalHeader.DataDirectory[0].VirtualAddress))->Name;
        CHECK(!strcmp(n, names[i]), "%s, Windows: %s", n, names[i]);
    }
}

int main(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll"), kb = GetModuleHandleA("kernelbase.dll");
    test_names(k32, kb);
    test_foreign(k32);
    test_imports(k32);
    test_forwarders(k32, "kernel32", K32);
    test_forwarders(kb, "kernelbase", KB);
    test_calls(k32, kb);
    test_dll_names();
    if (!g_fail) printf("TEST_FIX_KERNEL_EXPORTS_1440 OK\n");
    return g_fail != 0;
}
