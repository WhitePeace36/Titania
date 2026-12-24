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

/* Inline hooks on ntdll must still fire when called through kernel32's non-forwarded pass-through stubs
 * (BDO-HOOK-1: BlackDesert64 hooks ntdll!RtlPcToFileHeader for manually-mapped XignCode RTTI) and through
 * builtin vcruntime x64 RTTI col_base (__RTtypeid on signature-0 CompleteObjectLocator). */
typedef struct {
    BYTE *addr;
    BYTE orig[16];
    size_t len;
    DWORD old_prot;
} hook_state;

static int patch_fn(FARPROC target, void *detour, hook_state *st)
{
    st->addr = (BYTE *)target;
#ifdef _WIN64
    st->len = 14;
#else
    st->len = 5;
#endif
    if (!VirtualProtect(st->addr, st->len, PAGE_EXECUTE_READWRITE, &st->old_prot)) return 0;
    memcpy(st->orig, st->addr, st->len);
#ifdef _WIN64
    BYTE jmp[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t dst = (uint64_t)(uintptr_t)detour;
    memcpy(jmp + 6, &dst, 8);
#else
    BYTE jmp[5] = { 0xE9 };
    int32_t rel = (int32_t)((uintptr_t)detour - ((uintptr_t)st->addr + 5));
    memcpy(jmp + 1, &rel, 4);
#endif
    memcpy(st->addr, jmp, st->len);
    FlushInstructionCache(GetCurrentProcess(), st->addr, st->len);
    return 1;
}

static void unpatch_fn(const hook_state *st)
{
    DWORD dummy = 0;
    memcpy(st->addr, st->orig, st->len);
    FlushInstructionCache(GetCurrentProcess(), st->addr, st->len);
    VirtualProtect(st->addr, st->len, st->old_prot, &dummy);
}

static void *g_pctfh_priv;
static int g_pctfh_hits;
static PVOID WINAPI hook_pctfh(PVOID pc, PVOID *base_out)
{
    g_pctfh_hits++;
    if (g_pctfh_priv && (uintptr_t)pc >= (uintptr_t)g_pctfh_priv &&
        (uintptr_t)pc < (uintptr_t)g_pctfh_priv + 0x1000u) {
        if (base_out) *base_out = g_pctfh_priv;
        return g_pctfh_priv;
    }
    if (base_out) *base_out = NULL;
    return NULL;
}

static int g_setle_hits;
static DWORD g_setle_arg;
static void WINAPI hook_setle(DWORD err)
{
    g_setle_hits++;
    g_setle_arg = err;
}

#ifdef _WIN64
static int g_lookup_hits;
static RUNTIME_FUNCTION g_fake_rf = { 0x10, 0x20, 0x30 };
static PRUNTIME_FUNCTION WINAPI hook_lookup(DWORD64 pc, PDWORD64 base_out, PVOID hist)
{
    (void)pc; (void)hist;
    g_lookup_hits++;
    if (base_out) *base_out = 0x12340000ULL;
    return &g_fake_rf;
}

static int g_move_hits;
static void WINAPI hook_move(void *dst, const void *src, SIZE_T len)
{
    (void)src;
    g_move_hits++;
    memset(dst, 0xEE, len);
}
#endif

static void test_ntdll_hooks(HMODULE k32)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll missing");
    if (!nt) return;

    /* 1. RtlPcToFileHeader: kernel32 keeps a distinct non-forwarded stub inside kernel32, yet hits ntdll's hook */
    FARPROC k32_pc = GetProcAddress(k32, "RtlPcToFileHeader");
    FARPROC nt_pc = GetProcAddress(nt, "RtlPcToFileHeader");
    MEMORY_BASIC_INFORMATION mbi = { 0 };
    CHECK(k32_pc && nt_pc && k32_pc != nt_pc, "RtlPcToFileHeader k32=%p nt=%p", (void *)k32_pc, (void *)nt_pc);
    CHECK(VirtualQuery((void *)k32_pc, &mbi, sizeof mbi) == sizeof mbi && mbi.AllocationBase == (void *)k32,
          "kernel32!RtlPcToFileHeader not inside kernel32");

    BYTE *priv = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(priv != NULL, "VirtualAlloc priv");
    if (priv && k32_pc && nt_pc) {
        g_pctfh_priv = priv;
        g_pctfh_hits = 0;
        PVOID base = (PVOID)(uintptr_t)0xDEAD;
        PVOID ret = NULL;
        hook_state st;
        if (patch_fn(nt_pc, (void *)hook_pctfh, &st)) {
            ret = ((PVOID (WINAPI *)(PVOID, PVOID *))k32_pc)(priv + 0x40, &base);
            unpatch_fn(&st);
            CHECK(g_pctfh_hits == 1 && ret == priv && base == priv,
                  "kernel32!RtlPcToFileHeader bypassed ntdll hook (hits=%d ret=%p base=%p want=%p)",
                  g_pctfh_hits, ret, base, (void *)priv);
        } else {
            CHECK(0, "patch ntdll!RtlPcToFileHeader failed");
        }
#ifdef _WIN64
        /* vcruntime col_base (__RTtypeid on signature-0 CompleteObjectLocator in private memory) */
        HMODULE msv = LoadLibraryA("msvcrt.dll");
        const void *(__cdecl *p_rttypeid)(void *) = msv ? (const void *(__cdecl *)(void *))GetProcAddress(msv, "__RTtypeid") : NULL;
        CHECK(p_rttypeid != NULL, "msvcrt!__RTtypeid missing");
        if (p_rttypeid) {
            struct { void *vt; char *undec; char dec[32]; } ti = { NULL, NULL, ".?AVPrivBdoTest@@" };
            struct { UINT td, nc; int to, vd, vo; UINT attr, hier; } bd = { 0x200, 0, 0, -1, 0, 0, 0x100 };
            UINT bases_arr[1] = { 0x180 };
            struct { UINT sig, attr, cnt, bases; } hier = { 0, 0, 1, 0x160 };
            struct { UINT sig; int off; UINT cd, td, hier, self; } col = { 0, 0, 0, 0x200, 0x100, 0 };
            void *vt[2] = { priv + 0x080, NULL };
            void *obj = priv + 0x040 + sizeof(void *);
            memcpy(priv + 0x200, &ti, sizeof ti);
            memcpy(priv + 0x180, &bd, sizeof bd);
            memcpy(priv + 0x160, bases_arr, sizeof bases_arr);
            memcpy(priv + 0x100, &hier, sizeof hier);
            memcpy(priv + 0x080, &col, sizeof col);
            memcpy(priv + 0x040, vt, sizeof vt);
            memcpy(priv + 0x020, &obj, sizeof obj);

            g_pctfh_hits = 0;
            const void *rt = NULL;
            if (patch_fn(nt_pc, (void *)hook_pctfh, &st)) {
                rt = p_rttypeid(priv + 0x020);
                unpatch_fn(&st);
                CHECK(g_pctfh_hits >= 1 && rt == priv + 0x200 && !strcmp((const char *)rt + 2 * sizeof(void *), ".?AVPrivBdoTest@@"),
                      "vcruntime __RTtypeid bypassed ntdll!RtlPcToFileHeader hook (hits=%d rt=%p want=%p)",
                      g_pctfh_hits, rt, (void *)(priv + 0x200));
            } else {
                CHECK(0, "patch ntdll!RtlPcToFileHeader for __RTtypeid failed");
            }
        }
#endif
        g_pctfh_priv = NULL;
        VirtualFree(priv, 0, MEM_RELEASE);
    }

    /* 2. SetLastError -> ntdll!RtlSetLastWin32Error (both arches) */
    FARPROC k32_se = GetProcAddress(k32, "SetLastError");
    FARPROC nt_se = GetProcAddress(nt, "RtlSetLastWin32Error");
    CHECK(k32_se && nt_se && k32_se != nt_se, "SetLastError k32=%p nt=%p", (void *)k32_se, (void *)nt_se);
    if (k32_se && nt_se) {
        g_setle_hits = 0;
        g_setle_arg = 0;
        hook_state st;
        if (patch_fn(nt_se, (void *)hook_setle, &st)) {
            ((void (WINAPI *)(DWORD))k32_se)(0x5A5A1234u);
            unpatch_fn(&st);
            CHECK(g_setle_hits == 1 && g_setle_arg == 0x5A5A1234u,
                  "kernel32!SetLastError bypassed ntdll!RtlSetLastWin32Error hook (hits=%d arg=%#lx)",
                  g_setle_hits, (unsigned long)g_setle_arg);
        } else {
            CHECK(0, "patch ntdll!RtlSetLastWin32Error failed");
        }
    }

#ifdef _WIN64
    /* 3. RtlLookupFunctionEntry (x64) */
    FARPROC k32_lu = GetProcAddress(k32, "RtlLookupFunctionEntry");
    FARPROC nt_lu = GetProcAddress(nt, "RtlLookupFunctionEntry");
    CHECK(k32_lu && nt_lu && k32_lu != nt_lu, "RtlLookupFunctionEntry k32=%p nt=%p", (void *)k32_lu, (void *)nt_lu);
    if (k32_lu && nt_lu) {
        g_lookup_hits = 0;
        DWORD64 img_base = 0;
        PRUNTIME_FUNCTION rf = NULL;
        hook_state st;
        if (patch_fn(nt_lu, (void *)hook_lookup, &st)) {
            rf = ((PRUNTIME_FUNCTION (WINAPI *)(DWORD64, PDWORD64, PVOID))k32_lu)(0x12340040ULL, &img_base, NULL);
            unpatch_fn(&st);
            CHECK(g_lookup_hits == 1 && rf == &g_fake_rf && img_base == 0x12340000ULL,
                  "kernel32!RtlLookupFunctionEntry bypassed ntdll hook (hits=%d rf=%p base=%#llx)",
                  g_lookup_hits, (void *)rf, (unsigned long long)img_base);
        } else {
            CHECK(0, "patch ntdll!RtlLookupFunctionEntry failed");
        }
    }

    /* 4. RtlMoveMemory (x64) */
    FARPROC k32_mv = GetProcAddress(k32, "RtlMoveMemory");
    FARPROC nt_mv = GetProcAddress(nt, "RtlMoveMemory");
    CHECK(k32_mv && nt_mv && k32_mv != nt_mv, "RtlMoveMemory k32=%p nt=%p", (void *)k32_mv, (void *)nt_mv);
    if (k32_mv && nt_mv) {
        g_move_hits = 0;
        BYTE src[4] = { 1, 2, 3, 4 }, dst[4] = { 0 };
        hook_state st;
        if (patch_fn(nt_mv, (void *)hook_move, &st)) {
            ((void (WINAPI *)(void *, const void *, SIZE_T))k32_mv)(dst, src, sizeof dst);
            unpatch_fn(&st);
            CHECK(g_move_hits == 1 && dst[0] == 0xEE && dst[3] == 0xEE,
                  "kernel32!RtlMoveMemory bypassed ntdll hook (hits=%d dst=%02x%02x%02x%02x)",
                  g_move_hits, dst[0], dst[1], dst[2], dst[3]);
        } else {
            CHECK(0, "patch ntdll!RtlMoveMemory failed");
        }
    }
#endif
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
    test_ntdll_hooks(k32);
    test_dll_names();
    if (!g_fail) printf("TEST_FIX_KERNEL_EXPORTS_1440 OK\n");
    return g_fail != 0;
}
