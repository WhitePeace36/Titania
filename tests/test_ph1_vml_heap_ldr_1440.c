/* Regression test for PerfHunt 1 SEH / Loader / Heap / WriteWatch P0-P2 fixes:
 *   PH1-VML-04 / PH1-SYN-06: UNWIND_HISTORY_TABLE Search=1 population, built_pdata[512],
 *                            tt_walk_module multi-frame unwind, 2-epoch dyn_reclaim_detach_locked.
 *   PH1-VML-06 / 11 / 12 / 14: 8-slot TLS GPA cache, perm->exports in gpa_slow, dynamic GPA_NAMES
 *                              growth (>1536 ntdll exports), lazy_dir O(1), modtab/modpath, SBO GetModuleFileName.
 *   PH1-VML-07 / 09 / 13: O(1) counting bloom (>4096 tagged blocks, move, update, purge),
 *                         16+ private heaps LFH dynamic overflow, TLSF fine bins + bin_max.
 *   PH1-VML-08: Word-wide uint64_t WriteWatch latched bitmap scan/clear across word boundaries.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; char *Buffer; } ASTR_;
typedef NTSTATUS_ (WINAPI *fn_LdrGetProcedureAddress)(HMODULE, const ASTR_ *, ULONG, void **);
typedef BOOLEAN (WINAPI *fn_RtlGetUserInfoHeap)(HANDLE, ULONG, void *, void **, ULONG *);
typedef BOOLEAN (WINAPI *fn_RtlSetUserValueHeap)(HANDLE, ULONG, void *, void *);
typedef BOOLEAN (WINAPI *fn_RtlSetUserFlagsHeap)(HANDLE, ULONG, void *, ULONG, ULONG);
typedef LONGLONG (WINAPI *fn_TitaniaHeapTest)(HANDLE, int);

#ifdef _WIN64
typedef struct {
    DWORD64 ImageBase;
    PRUNTIME_FUNCTION FunctionEntry;
} UHT_ENTRY_;
typedef struct {
    DWORD Count;
    BYTE LocalHint;
    BYTE GlobalHint;
    BYTE Search;
    BYTE Once;
    DWORD64 LowAddress;
    DWORD64 HighAddress;
    UHT_ENTRY_ Entry[12];
} UHT_;

static volatile int g_seh_depth_caught;
static jmp_buf g_seh_jmp;
static volatile LONG g_dyn_stop;
static BYTE *g_dyn_code;
static RUNTIME_FUNCTION g_dyn_rfs[64];

__attribute__((noinline))
static void seh_recurse_raise(int depth)
{
    volatile int local = depth * 7 + 3;
    if (depth > 0) {
        seh_recurse_raise(depth - 1);
        return;
    }
    RaiseException(0xE0001440u, 0, 0, NULL);
    (void)local;
}

static LONG WINAPI uef_catch_1440(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        g_seh_depth_caught = 1;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI dyn_reader_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_dyn_stop, 0, 0)) {
        for (int i = 0; i < 64; i++) {
            DWORD64 base = 0;
            RtlLookupFunctionEntry((DWORD64)(uintptr_t)(g_dyn_code + 0x100 + i * 0x20 + 4), &base, NULL);
        }
    }
    return 0;
}

static void test_seh_ph1(void)
{
    /* 1. Win11 UNWIND_HISTORY_TABLE parity:
     *    Search=0 (UNWIND_HISTORY_TABLE_NONE) records Entry[] without mutating Search and does NOT serve stale entries;
     *    Search=2 (UNWIND_HISTORY_TABLE_LOCAL) searches Entry[] and updates/uses LocalHint. */
    BYTE *code = (BYTE *)VirtualAlloc(NULL, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(code != NULL, "VirtualAlloc code");
    if (!code) return;
    RUNTIME_FUNCTION rfs[4];
    for (int i = 0; i < 4; i++) {
        rfs[i].BeginAddress = 0x100u + (DWORD)i * 0x40u;
        rfs[i].EndAddress   = 0x130u + (DWORD)i * 0x40u;
        rfs[i].UnwindData   = 0x800u;
    }
    BYTE ui[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };
    memcpy(code + 0x800, ui, sizeof ui);
    CHECK(RtlAddFunctionTable(rfs, 4, (DWORD64)(uintptr_t)code), "RtlAddFunctionTable");

    UHT_ ht;
    memset(&ht, 0, sizeof ht);
    DWORD64 base = 0;
    DWORD64 pc0 = (DWORD64)(uintptr_t)(code + 0x108);
    DWORD64 pc1 = (DWORD64)(uintptr_t)(code + 0x148);
    PRUNTIME_FUNCTION fe0 = RtlLookupFunctionEntry(pc0, &base, (PUNWIND_HISTORY_TABLE)&ht);
    CHECK(fe0 == &rfs[0] && base == (DWORD64)(uintptr_t)code, "cold lookup 0 mismatch");
    CHECK(ht.Count == 1 && ht.Search == 0, "Search=0 must stay 0 (recording-only), got cnt=%lu search=%u",
          (unsigned long)ht.Count, (unsigned)ht.Search);
    PRUNTIME_FUNCTION fe1 = RtlLookupFunctionEntry(pc1, &base, (PUNWIND_HISTORY_TABLE)&ht);
    CHECK(fe1 == &rfs[1] && ht.Count == 2 && ht.Search == 0, "cold lookup 1 mismatch cnt=%lu search=%u",
          (unsigned long)ht.Count, (unsigned)ht.Search);
    CHECK(ht.LowAddress <= pc0 && pc1 < ht.HighAddress, "ht bounds invalid");

    /* Delete the dynamic table: Search=0 MUST query live tables and return NULL (no stale hit) */
    CHECK(RtlDeleteFunctionTable(rfs), "RtlDeleteFunctionTable");
    DWORD64 base_hit = 0;
    CHECK(RtlLookupFunctionEntry(pc0, &base_hit, (PUNWIND_HISTORY_TABLE)&ht) == NULL,
          "Search=0 returned stale entry after RtlDeleteFunctionTable");

    /* Switch to Search=2 (UNWIND_HISTORY_TABLE_LOCAL): must hit Entry[1], update LocalHint=1, then hit via LocalHint */
    ht.Search = 2;
    ht.LocalHint = 0;
    base_hit = 0;
    PRUNTIME_FUNCTION fe_hit = RtlLookupFunctionEntry(pc1, &base_hit, (PUNWIND_HISTORY_TABLE)&ht);
    CHECK(fe_hit == &rfs[1] && base_hit == (DWORD64)(uintptr_t)code && ht.LocalHint == 1,
          "UNWIND_HISTORY_TABLE Search=2/LocalHint mismatch (fe=%p hint=%u)", (void *)fe_hit, (unsigned)ht.LocalHint);
    base_hit = 0;
    fe_hit = RtlLookupFunctionEntry(pc1, &base_hit, (PUNWIND_HISTORY_TABLE)&ht);
    CHECK(fe_hit == &rfs[1] && base_hit == (DWORD64)(uintptr_t)code && ht.LocalHint == 1,
          "UNWIND_HISTORY_TABLE LocalHint fast hit mismatch");

    /* Lookup without ht must return NULL since table was deleted */
    base_hit = 0;
    CHECK(RtlLookupFunctionEntry(pc0, &base_hit, NULL) == NULL, "deleted dyn table still found without ht");

    /* 2. Multi-builtin RtlLookupFunctionEntry/Table (>16 builtins, no built_pdata[16] thrash) */
    const char *dlls[] = {
        "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll",
        "advapi32.dll", "ole32.dll", "oleaut32.dll", "rpcrt4.dll", "shlwapi.dll",
        "ws2_32.dll", "ucrtbase.dll", "msvcrt.dll", "version.dll", "winmm.dll",
        "crypt32.dll", "bcrypt.dll", "sechost.dll", "combase.dll", "shell32.dll"
    };
    int loaded_cnt = 0;
    for (int i = 0; i < (int)(sizeof(dlls) / sizeof(dlls[0])); i++) {
        HMODULE hm = LoadLibraryA(dlls[i]);
        if (!hm) continue;
        loaded_cnt++;
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)hm;
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((BYTE *)hm + dos->e_lfanew);
        IMAGE_DATA_DIRECTORY *ed = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (ed->VirtualAddress && ed->Size >= sizeof(RUNTIME_FUNCTION)) {
            RUNTIME_FUNCTION *rf = (RUNTIME_FUNCTION *)((BYTE *)hm + ed->VirtualAddress);
            DWORD64 pc = (DWORD64)(uintptr_t)((BYTE *)hm + rf[0].BeginAddress);
            DWORD64 b = 0;
            PRUNTIME_FUNCTION got = RtlLookupFunctionEntry(pc, &b, NULL);
            CHECK(got != NULL && b == (DWORD64)(uintptr_t)hm, "builtin %s pdata lookup failed", dlls[i]);
        }
    }
    CHECK(loaded_cnt >= 18, "loaded %d builtins", loaded_cnt);

    /* 3. Deep 24-frame Phase-1 (dispatch_frames_walk) + Phase-2 (longjmp->RtlUnwindEx) unwind via tt_walk_module */
    LPTOP_LEVEL_EXCEPTION_FILTER prev_uef = SetUnhandledExceptionFilter(uef_catch_1440);
    g_seh_depth_caught = 0;
    if (setjmp(g_seh_jmp) == 0) {
        seh_recurse_raise(24);
    }
    SetUnhandledExceptionFilter(prev_uef);
    CHECK(g_seh_depth_caught == 1, "deep 24-frame SEH Phase 1 + Phase 2 unwind failed");

    /* 4. Concurrent dyn_table add/delete under active readers (2-epoch dyn_reclaim_detach_locked) */
    g_dyn_code = code;
    g_dyn_stop = 0;
    for (int i = 0; i < 64; i++) {
        g_dyn_rfs[i].BeginAddress = 0x100u + (DWORD)i * 0x20u;
        g_dyn_rfs[i].EndAddress   = 0x118u + (DWORD)i * 0x20u;
        g_dyn_rfs[i].UnwindData   = 0x800u;
    }
    HANDLE ths[3];
    for (int t = 0; t < 3; t++) ths[t] = CreateThread(NULL, 0, dyn_reader_thread, NULL, 0, NULL);
    for (int round = 0; round < 120; round++) {
        for (int i = 0; i < 16; i++)
            RtlAddFunctionTable(&g_dyn_rfs[i], 1, (DWORD64)(uintptr_t)code);
        for (int i = 0; i < 16; i++)
            RtlDeleteFunctionTable(&g_dyn_rfs[i]);
    }
    InterlockedExchange(&g_dyn_stop, 1);
    WaitForMultipleObjects(3, ths, TRUE, 10000);
    for (int t = 0; t < 3; t++) CloseHandle(ths[t]);
    VirtualFree(code, 0, MEM_RELEASE);
}
#endif

static volatile LONG g_gpa_stop;
static HMODULE g_gpa_nt;
static HMODULE g_gpa_k32;
static const char **g_nt_names;
static DWORD g_nt_name_count;

static DWORD WINAPI gpa_worker(void *arg)
{
    fn_LdrGetProcedureAddress pLdr = (fn_LdrGetProcedureAddress)arg;
    for (int round = 0; round < 4; round++) {
        for (DWORD i = 0; i < g_nt_name_count; i++) {
            FARPROC p = GetProcAddress(g_gpa_nt, g_nt_names[i]);
            if (!p) { InterlockedIncrement(&g_gpa_stop); return 1; }
            if (pLdr && (i & 7) == 0) {
                ASTR_ as;
                as.Buffer = (char *)g_nt_names[i];
                as.Length = (USHORT)strlen(g_nt_names[i]);
                as.MaximumLength = as.Length + 1;
                void *lp = NULL;
                if (pLdr(g_gpa_nt, &as, 0, &lp) != 0 || lp != (void *)p) {
                    InterlockedIncrement(&g_gpa_stop);
                    return 2;
                }
            }
            if ((i & 15) == 0) {
                if (!GetProcAddress(g_gpa_k32, "GetLastError")) {
                    InterlockedIncrement(&g_gpa_stop);
                    return 3;
                }
            }
        }
    }
    return 0;
}

static void test_loader_ph1(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE u32 = LoadLibraryA("user32.dll");
    HMODULE g32 = LoadLibraryA("gdi32.dll");
    HMODULE a32 = LoadLibraryA("advapi32.dll");
    HMODULE o32 = LoadLibraryA("ole32.dll");
    HMODULE w32 = LoadLibraryA("ws2_32.dll");
    HMODULE uc = LoadLibraryA("ucrtbase.dll");
    CHECK(nt && k32 && kb && u32 && g32 && a32 && o32 && w32 && uc, "core builtins failed to load");

    fn_LdrGetProcedureAddress pLdr = (fn_LdrGetProcedureAddress)(void *)GetProcAddress(nt, "LdrGetProcedureAddress");
    CHECK(pLdr != NULL, "LdrGetProcedureAddress missing");

    /* 1. Alternating GetProcAddress across 9 builtins (tests 8-slot TLS + perm->exports in gpa_slow) */
    struct { HMODULE h; const char *sym; } pairs[9] = {
        { nt,  "NtClose" },
        { k32, "GetCurrentThreadId" },
        { kb,  "GetLastError" },
        { u32, "GetDesktopWindow" },
        { g32, "CreateCompatibleDC" },
        { a32, "RegCloseKey" },
        { o32, "CoInitializeEx" },
        { w32, "WSAGetLastError" },
        { uc,  "malloc" },
    };
    FARPROC expect[9];
    for (int i = 0; i < 9; i++) {
        expect[i] = GetProcAddress(pairs[i].h, pairs[i].sym);
        CHECK(expect[i] != NULL, "GetProcAddress(%s) failed", pairs[i].sym);
    }
    for (int r = 0; r < 64; r++) {
        for (int i = 0; i < 9; i++) {
            FARPROC got = GetProcAddress(pairs[i].h, pairs[i].sym);
            CHECK(got == expect[i], "alternating GetProcAddress(%s) mismatch", pairs[i].sym);
        }
    }

    /* 2. Enumerate ALL ntdll EAT names (>1536, exercising dynamic gpa_name_tab growth beyond old cap) */
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)nt;
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)nt + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY *edd = &nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_EXPORT_DIRECTORY *exp = (IMAGE_EXPORT_DIRECTORY *)((BYTE *)nt + edd->VirtualAddress);
    DWORD *name_rvas = (DWORD *)((BYTE *)nt + exp->AddressOfNames);
    DWORD nnames = exp->NumberOfNames;
    CHECK(nnames > 1600, "expected ntdll to have >1600 exports, got %lu", (unsigned long)nnames);

    const char **names = (const char **)malloc(nnames * sizeof(char *));
    CHECK(names != NULL, "malloc names");
    DWORD valid = 0;
    for (DWORD i = 0; i < nnames; i++) {
        const char *nm = (const char *)((BYTE *)nt + name_rvas[i]);
        FARPROC p = GetProcAddress(nt, nm);
        if (p) names[valid++] = nm;
    }
    CHECK(valid > 1600, "expected >1600 resolved ntdll exports, got %lu", (unsigned long)valid);

    /* Concurrent multi-thread GPA + LdrGetProcedureAddress stress across all resolved ntdll exports */
    g_gpa_stop = 0;
    g_gpa_nt = nt;
    g_gpa_k32 = k32;
    g_nt_names = names;
    g_nt_name_count = valid;
    HANDLE ths[4];
    for (int t = 0; t < 4; t++) ths[t] = CreateThread(NULL, 0, gpa_worker, (void *)pLdr, 0, NULL);
    WaitForMultipleObjects(4, ths, TRUE, 30000);
    for (int t = 0; t < 4; t++) CloseHandle(ths[t]);
    CHECK(g_gpa_stop == 0, "concurrent GPA worker mismatch count=%ld", (long)g_gpa_stop);
    free(names);

    /* Negative lookup memoization & exact error codes (cold + warm) */
    for (int r = 0; r < 3; r++) {
        SetLastError(0);
        CHECK(GetProcAddress(nt, "NoSuchPerfHunt1Export_1440") == NULL, "bogus export resolved");
        CHECK(GetLastError() == ERROR_PROC_NOT_FOUND, "bogus export err=%lu", (unsigned long)GetLastError());
    }

    /* 3. GetModuleFileNameW / GetModuleFileNameA SBO fast path + edge cases */
    WCHAR wpath[MAX_PATH], wshort[8];
    char apath[MAX_PATH], ashort[8];
    DWORD wn = GetModuleFileNameW(k32, wpath, MAX_PATH);
    DWORD an = GetModuleFileNameA(k32, apath, MAX_PATH);
    CHECK(wn > 10 && wn == an, "GetModuleFileName k32 len W=%lu A=%lu", (unsigned long)wn, (unsigned long)an);
    CHECK(GetModuleHandleA(apath) == k32, "GetModuleHandleA(full path %s) failed", apath);

    SetLastError(0);
    DWORD wt = GetModuleFileNameW(k32, wshort, 8);
    CHECK(wt == 8 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wshort[7] == 0,
          "GetModuleFileNameW trunc wt=%lu err=%lu", (unsigned long)wt, (unsigned long)GetLastError());
    SetLastError(0);
    DWORD at = GetModuleFileNameA(k32, ashort, 8);
    CHECK(at == 8 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && ashort[7] == 0,
          "GetModuleFileNameA trunc at=%lu err=%lu", (unsigned long)at, (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetModuleFileNameW(k32, wpath, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GMFNW size=0");
    SetLastError(0);
    CHECK(GetModuleFileNameA(k32, apath, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GMFNA size=0");
}

static DWORD WINAPI heap_priv_worker(void *arg)
{
    HANDLE *hs = (HANDLE *)arg;
    for (int r = 0; r < 64; r++) {
        for (int i = 0; i < 16; i++) {
            void *p = HeapAlloc(hs[i], 0, 64);
            if (!p) return 1;
            memset(p, (int)(i + r), 64);
            if (!HeapFree(hs[i], 0, p)) return 2;
        }
    }
    return 0;
}

static DWORD WINAPI destroy_half_thread(void *arg)
{
    HANDLE *hs = (HANDLE *)arg;
    for (int i = 0; i < 8; i++) HeapDestroy(hs[i]);
    return 0;
}

static void test_heap_ph1(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_RtlGetUserInfoHeap pGetUI = (fn_RtlGetUserInfoHeap)(void *)GetProcAddress(nt, "RtlGetUserInfoHeap");
    fn_RtlSetUserValueHeap pSetUV = (fn_RtlSetUserValueHeap)(void *)GetProcAddress(nt, "RtlSetUserValueHeap");
    fn_RtlSetUserFlagsHeap pSetUF = (fn_RtlSetUserFlagsHeap)(void *)GetProcAddress(nt, "RtlSetUserFlagsHeap");
    fn_TitaniaHeapTest pTest = (fn_TitaniaHeapTest)(void *)GetProcAddress(k32, "TitaniaHeapTest");
    CHECK(pGetUI && pSetUV && pSetUF, "Rtl*UserInfoHeap exports missing");

    /* 1. PH1-VML-07: >4096 tagged blocks (grows counting bloom, O(1) erase, update-no-drift, move, purge) */
    HANDLE ph = GetProcessHeap();
    enum { NTAG = 5000 };
    void **ptrs = (void **)malloc(NTAG * sizeof(void *));
    CHECK(ptrs != NULL, "malloc ptrs");
    for (int i = 0; i < NTAG; i++) {
        ptrs[i] = HeapAlloc(ph, 0x100u /* HEAP_SETTABLE_USER_VALUE */ | 0x200u, 32 + (i & 63));
        CHECK(ptrs[i] != NULL, "HeapAlloc tagged %d", i);
        if (pSetUV) CHECK(pSetUV(ph, 0, ptrs[i], (void *)(uintptr_t)(0x10000 + i)), "SetUV %d", i);
        /* Repeat SetUV/SetUF on existing entry to ensure counting bloom counts do not drift */
        if ((i & 31) == 0 && pSetUV && pSetUF) {
            CHECK(pSetUV(ph, 0, ptrs[i], (void *)(uintptr_t)(0x20000 + i)), "SetUV2 %d", i);
            CHECK(pSetUF(ph, 0, ptrs[i], 0, 0x400u), "SetUF %d", i);
        }
    }
    /* Verify get & realloc move */
    for (int i = 0; i < NTAG; i++) {
        void *uv = NULL; ULONG uf = 0;
        CHECK(pGetUI(ph, 0, ptrs[i], &uv, &uf), "GetUI %d", i);
        uintptr_t exp_v = ((i & 31) == 0) ? (uintptr_t)(0x20000 + i) : (uintptr_t)(0x10000 + i);
        CHECK((uintptr_t)uv == exp_v, "GetUI val %d got=%p exp=%p", i, uv, (void *)exp_v);
        if ((i & 31) == 0) CHECK((uf & 0x600u) == 0x600u, "GetUI flags %d got=%#lx", i, (unsigned long)uf);
    }
    for (int i = 0; i < 64; i++) {
        void *np = HeapReAlloc(ph, 0, ptrs[i], 4096 + i * 16);
        CHECK(np != NULL, "HeapReAlloc tagged %d", i);
        ptrs[i] = np;
        void *uv = NULL; ULONG uf = 0;
        CHECK(pGetUI(ph, 0, np, &uv, &uf), "GetUI after realloc %d", i);
        uintptr_t exp_v = ((i & 31) == 0) ? (uintptr_t)(0x20000 + i) : (uintptr_t)(0x10000 + i);
        CHECK((uintptr_t)uv == exp_v, "GetUI val after realloc %d", i);
    }
    /* Private heap purge test */
    HANDLE uh = HeapCreate(0, 0, 0);
    CHECK(uh != NULL, "HeapCreate uh");
    for (int i = 0; i < 400; i++) {
        void *p = HeapAlloc(uh, 0x100u, 48);
        if (p && pSetUV) pSetUV(uh, 0, p, (void *)(uintptr_t)(0x9000 + i));
    }
    CHECK(HeapDestroy(uh), "HeapDestroy uh");

    /* Free all 5000 tagged blocks in reverse order (O(N), zero O(N^2) rebuild) */
    for (int i = NTAG - 1; i >= 0; i--) CHECK(HeapFree(ph, 0, ptrs[i]), "HeapFree tagged %d", i);
    free(ptrs);

    /* Untagged alloc/free after all tagged blocks freed */
    for (int i = 0; i < 200; i++) {
        void *u = HeapAlloc(ph, 0, 64);
        CHECK(u != NULL && HeapFree(ph, 0, u), "untagged after purge %d", i);
    }

    /* 2. PH1-VML-09: 16 private heaps LFH overflow (0 locks in steady state, 0 evictions, thread exit + orphan recycle) */
    HANDLE hs[16];
    ULONG lfh_val = 2;
    for (int i = 0; i < 16; i++) {
        hs[i] = HeapCreate(0, 0, 0);
        CHECK(hs[i] != NULL, "HeapCreate priv %d", i);
        HeapSetInformation(hs[i], HeapCompatibilityInformation, &lfh_val, sizeof lfh_val);
        /* Warm up LFH slabs on each heap */
        void *warm[32];
        for (int k = 0; k < 32; k++) warm[k] = HeapAlloc(hs[i], 0, 64);
        for (int k = 0; k < 32; k++) HeapFree(hs[i], 0, warm[k]);
    }
    LONGLONG ev0 = pTest ? pTest(ph, 1) : 0;
    LONGLONG lk0 = 0;
    if (pTest) for (int i = 0; i < 16; i++) lk0 += pTest(hs[i], 0);
    for (int r = 0; r < 64; r++) {
        for (int i = 0; i < 16; i++) {
            void *p = HeapAlloc(hs[i], 0, 64);
            CHECK(p != NULL && HeapFree(hs[i], 0, p), "priv16 alloc/free %d", i);
        }
    }
    if (pTest) {
        LONGLONG lk1 = 0;
        for (int i = 0; i < 16; i++) lk1 += pTest(hs[i], 0);
        LONGLONG ev1 = pTest(ph, 1);
        CHECK(lk1 == lk0, "16 private heaps steady-state took %lld locks", (long long)(lk1 - lk0));
        CHECK(ev1 == ev0, "16 private heaps evicted %lld caches", (long long)(ev1 - ev0));
    }
    /* Worker thread uses all 16 heaps and exits (exercises lfh_tc_thread_end overflow cleanup) */
    HANDLE wt = CreateThread(NULL, 0, heap_priv_worker, hs, 0, NULL);
    CHECK(wt != NULL, "CreateThread heap_priv_worker");
    if (wt) {
        WaitForSingleObject(wt, 10000);
        DWORD ec = 99;
        GetExitCodeThread(wt, &ec);
        CHECK(ec == 0, "heap_priv_worker exit=%lu", (unsigned long)ec);
        CloseHandle(wt);
    }
    /* Destroy inline-tail heap on current thread then switch to overflow heaps (pinning xheap_destroy + lfh_tc_switch) */
    CHECK(HeapDestroy(hs[8]), "HeapDestroy tail hs[8]");
    hs[8] = HeapCreate(0, 0, 0);
    CHECK(hs[8] != NULL, "HeapCreate hs[8] replacement");
    HeapSetInformation(hs[8], HeapCompatibilityInformation, &lfh_val, sizeof lfh_val);
    for (int i = 0; i < 16; i++) {
        void *p = HeapAlloc(hs[i], 0, 64);
        CHECK(p != NULL && HeapFree(hs[i], 0, p), "post-tail-destroy switch %d", i);
    }
    /* Destroy 8 heaps on another thread, then create 16 fresh ones (exercises orphan recycling in overflow table) */
    HANDLE dt = CreateThread(NULL, 0, destroy_half_thread, hs, 0, NULL);
    if (dt) { WaitForSingleObject(dt, 10000); CloseHandle(dt); }
    for (int i = 0; i < 8; i++) {
        hs[i] = HeapCreate(0, 0, 0);
        HeapSetInformation(hs[i], HeapCompatibilityInformation, &lfh_val, sizeof lfh_val);
        void *p = HeapAlloc(hs[i], 0, 64);
        CHECK(p != NULL && HeapFree(hs[i], 0, p), "recycled priv heap %d", i);
    }
    for (int i = 0; i < 16; i++) CHECK(HeapDestroy(hs[i]), "HeapDestroy priv %d", i);

    /* 3. PH1-VML-13: Medium/large bins (>16 KiB) with many smaller chunks + largest-at-head + per-bin bin_max */
    HANDLE bh = HeapCreate(0, 0, 0);
    CHECK(bh != NULL, "HeapCreate bh");
    enum { NB = 80 };
    void *bigs[NB], *seps[NB];
    for (int i = 0; i < NB; i++) {
        size_t sz = (i == 0) ? 268 * 1024 : (i & 1) ? 260 * 1024 : 132 * 1024;
        bigs[i] = HeapAlloc(bh, 0, sz);
        seps[i] = HeapAlloc(bh, 0, 64);   /* prevent coalescing */
        CHECK(bigs[i] != NULL && seps[i] != NULL, "big alloc %d", i);
    }
    /* Free all big blocks: bin[256K] holds one 268K + 39x 260K; bin[128K] holds 40x 132K */
    for (int i = 0; i < NB; i++) CHECK(HeapFree(bh, 0, bigs[i]), "free big %d", i);
    /* First 264K request should grab the 268K chunk cleanly */
    void *fit1 = HeapAlloc(bh, 0, 264 * 1024);
    CHECK(fit1 != NULL, "fit1 264K failed");
    /* Repeated alternating requests > max in each bin (tests per-bin bin_max O(1) rejection) */
    void *extra[8];
    for (int i = 0; i < 4; i++) {
        extra[i * 2]     = HeapAlloc(bh, 0, 264 * 1024);
        extra[i * 2 + 1] = HeapAlloc(bh, 0, 136 * 1024);
        CHECK(extra[i * 2] && extra[i * 2 + 1], "extra %d", i);
    }
    CHECK(HeapFree(bh, 0, fit1), "free fit1");
    for (int i = 0; i < 8; i++) CHECK(HeapFree(bh, 0, extra[i]), "free extra %d", i);
    for (int i = 0; i < NB; i++) CHECK(HeapFree(bh, 0, seps[i]), "free sep %d", i);
    CHECK(HeapValidate(bh, 0, NULL), "HeapValidate bh");
    CHECK(HeapCompact(bh, 0) > 0, "HeapCompact bh");
    CHECK(HeapDestroy(bh), "HeapDestroy bh");
}

static void test_writewatch_ph1(void)
{
    enum { NPAGES = 1024 }; /* 4 MiB = 16 uint64_t words in latched bitmap */
    size_t region_sz = (size_t)NPAGES * 4096u;
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, region_sz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!mem) {
        DWORD err = GetLastError();
        if (err == ERROR_NOT_SUPPORTED) {
            printf("  WriteWatch unsupported on host kernel — skipped\n");
            return;
        }
        CHECK(0, "VirtualAlloc(MEM_WRITE_WATCH) failed err=%lu", (unsigned long)err);
        return;
    }

    /* Touch pages across multiple 64-page word boundaries */
    const size_t touched[] = { 0, 1, 63, 64, 65, 127, 128, 300, 511, 512, 1022, 1023 };
    const size_t ntouched = sizeof(touched) / sizeof(touched[0]);
    for (size_t i = 0; i < ntouched; i++) mem[touched[i] * 4096u] = (BYTE)(i + 1);

    /* VirtualProtect latches dirty pages into w->latched (and preserves them) */
    DWORD oldp = 0;
    CHECK(VirtualProtect(mem, region_sz, PAGE_READONLY, &oldp), "VirtualProtect RO");
    CHECK(VirtualProtect(mem, region_sz, PAGE_READWRITE, &oldp), "VirtualProtect RW");

    /* Truncated GetWriteWatch(RESET) in chunks of 3 pages: must return exact ascending order */
    void *collected[32];
    size_t total = 0;
    for (int iter = 0; iter < 16; iter++) {
        void *out[3];
        ULONG_PTR cnt = 3;
        ULONG gran = 0;
        CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, mem, region_sz, out, &cnt, &gran) == 0,
              "GetWriteWatch chunk %d", iter);
        CHECK(gran == 4096, "gran=%lu", (unsigned long)gran);
        for (ULONG_PTR k = 0; k < cnt; k++) {
            CHECK(total < 32, "too many pages returned");
            if (total < 32) collected[total++] = out[k];
        }
        if (cnt < 3) break;
    }
    CHECK(total == ntouched, "expected %zu latched pages, got %zu", ntouched, total);
    for (size_t i = 0; i < total && i < ntouched; i++) {
        void *exp = mem + touched[i] * 4096u;
        CHECK(collected[i] == exp, "page[%zu] got=%p exp=%p", i, collected[i], exp);
    }

    /* Clean scan with latched!=NULL & latched_count==0: must return 0 */
    {
        void *out[4];
        ULONG_PTR cnt = 4;
        ULONG gran = 0;
        CHECK(GetWriteWatch(0, mem, region_sz, out, &cnt, &gran) == 0 && cnt == 0,
              "clean scan after drain returned cnt=%lu", (unsigned long)cnt);
    }

    /* Sub-range ResetWriteWatch across partial-word and multi-word boundaries */
    for (size_t i = 0; i < ntouched; i++) mem[touched[i] * 4096u] = (BYTE)(0x80 + i);
    CHECK(VirtualProtect(mem, region_sz, PAGE_READONLY, &oldp), "VP RO 2");
    CHECK(VirtualProtect(mem, region_sz, PAGE_READWRITE, &oldp), "VP RW 2");
    /* Reset [page 63 .. page 512) -> clears 63, 64, 65, 127, 128, 300, 511; keeps 0, 1, 512, 1022, 1023 */
    CHECK(ResetWriteWatch(mem + 63u * 4096u, (512u - 63u) * 4096u) == 0, "ResetWriteWatch subrange");
    {
        const size_t remain[] = { 0, 1, 512, 1022, 1023 };
        void *out[16];
        ULONG_PTR cnt = 16;
        ULONG gran = 0;
        CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, mem, region_sz, out, &cnt, &gran) == 0, "GWW after subrange reset");
        CHECK(cnt == 5, "expected 5 remaining pages, got %lu", (unsigned long)cnt);
        for (ULONG_PTR i = 0; i < cnt && i < 5; i++) {
            void *exp = mem + remain[i] * 4096u;
            CHECK(out[i] == exp, "remain[%lu] got=%p exp=%p", (unsigned long)i, out[i], exp);
        }
    }

    /* Full-range ResetWriteWatch fast memset path */
    for (size_t i = 0; i < ntouched; i++) mem[touched[i] * 4096u] = (BYTE)(0x40 + i);
    CHECK(VirtualProtect(mem, region_sz, PAGE_READONLY, &oldp), "VP RO 3");
    CHECK(VirtualProtect(mem, region_sz, PAGE_READWRITE, &oldp), "VP RW 3");
    CHECK(ResetWriteWatch(mem, region_sz) == 0, "ResetWriteWatch full");
    {
        void *out[4];
        ULONG_PTR cnt = 4;
        ULONG gran = 0;
        CHECK(GetWriteWatch(0, mem, region_sz, out, &cnt, &gran) == 0 && cnt == 0,
              "full reset left cnt=%lu", (unsigned long)cnt);
    }

    CHECK(VirtualFree(mem, 0, MEM_RELEASE), "VirtualFree ww");
}

int main(void)
{
#ifdef _WIN64
    test_seh_ph1();
#endif
    test_loader_ph1();
    test_heap_ph1();
    test_writewatch_ph1();
    if (g_fails) {
        fprintf(stderr, "TEST_PH1_VML_HEAP_LDR_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_PH1_VML_HEAP_LDR_1440 OK\n");
    return 0;
}
