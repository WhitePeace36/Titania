/* Hunt-9 Wave 1 Batch 1C regression test (H9P-1, H9P-2, H9P-6, H9P-7, H9P-9, H9H-2):
 *  - H9P-2: O(1) builtin export index parity (shlwapi Wrap*, kernelbase cross-DLL forwards,
 *           ntdll Nt/Zw + CRT allowlist, ucrtbase _o_* & nullptr tombstones, combase/gdi32/
 *           ncrypt/wsock32/urlmon/sechost/shcore, and cold miss storm).
 *  - H9P-6: non-KnownDLL search_order() load & miss parity (PATH deduplication, proton filter).
 *  - H9P-7: >= 4 MiB VirtualFree / UnmapViewOfFile + concurrent large VA churn (i386 & x64).
 *  - H9P-9: concurrent FreeLibrary (modlist_synchronize) under heavy ModListRead contention.
 *  - H9H-2: concurrent __wine_set_unix_env unset/set + unlocked getenv() canary preservation. */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pfn_wine_set_unix_env)(const char *, const char *);
typedef NTSTATUS (WINAPI *pfn_wine_get_unix_env)(const char *, char *, unsigned int);
typedef BOOL (WINAPI *pfn_k32_enum_mods)(HANDLE, HMODULE *, DWORD, LPDWORD);

static void check_export_present(HMODULE m, const char *dll, const char *sym)
{
    SetLastError(0);
    FARPROC p = GetProcAddress(m, sym);
    CHECK(p != NULL, "%s!%s unexpectedly NULL (gle=%lu)", dll, sym, (unsigned long)GetLastError());
}

static void check_export_absent(HMODULE m, const char *dll, const char *sym)
{
    SetLastError(0);
    FARPROC p = GetProcAddress(m, sym);
    DWORD gle = GetLastError();
    CHECK(p == NULL && gle == ERROR_PROC_NOT_FOUND,
          "%s!%s unexpectedly %p (gle=%lu)", dll, sym, (void *)p, (unsigned long)gle);
}

static void test_h9p2_exports(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    HMODULE msvc = LoadLibraryA("msvcrt.dll");
    HMODULE comb = LoadLibraryA("combase.dll");
    HMODULE gdi  = LoadLibraryA("gdi32.dll");
    HMODULE ncr  = LoadLibraryA("ncrypt.dll");
    HMODULE ws32 = LoadLibraryA("wsock32.dll");
    HMODULE urlm = LoadLibraryA("urlmon.dll");
    HMODULE sech = LoadLibraryA("sechost.dll");
    HMODULE shco = LoadLibraryA("shcore.dll");

    CHECK(nt && kb && shlw && ucrt && msvc && comb && gdi && ncr && ws32 && urlm && sech && shco,
          "builtin DLL load failed");
    if (!(nt && kb && shlw && ucrt && msvc && comb && gdi && ncr && ws32 && urlm && sech && shco)) return;

    /* ntdll: Nt/Zw parity, excluded ZwGetTickCount, CRT subset vs blocked CRT/kernel32 exports */
    check_export_present(nt, "ntdll", "NtCreateEvent");
    check_export_present(nt, "ntdll", "ZwCreateEvent");
    check_export_present(nt, "ntdll", "NtGetTickCount");
    check_export_absent(nt, "ntdll", "ZwGetTickCount");
    check_export_present(nt, "ntdll", "memcpy");
    check_export_present(nt, "ntdll", "_vsnprintf");
    check_export_absent(nt, "ntdll", "fopen");
    check_export_absent(nt, "ntdll", "NtVdm64CreateProcessInternalW");

    /* kernelbase: cross-DLL allowlisted forwards */
    check_export_present(kb, "kernelbase", "PathFileExistsW");
    check_export_present(kb, "kernelbase", "GetFileVersionInfoSizeW");
    check_export_present(kb, "kernelbase", "CommandLineToArgvW");
    check_export_present(kb, "kernelbase", "CharUpperW");
    check_export_present(kb, "kernelbase", "InternetTimeFromSystemTimeW");
    check_export_present(kb, "kernelbase", "DsCrackNamesW");
    check_export_present(kb, "kernelbase", "exit");

    /* shlwapi: own exports, DelayLoadFailureHook forwarder, and ordinal Wrap* aliases */
    check_export_present(shlw, "shlwapi", "PathFileExistsW");
    check_export_present(shlw, "shlwapi", "DelayLoadFailureHook");
    CHECK(GetProcAddress(shlw, (LPCSTR)(ULONG_PTR)25) != NULL, "shlwapi #25 (IsCharAlphaWrapW) NULL");
    CHECK(GetProcAddress(shlw, (LPCSTR)(ULONG_PTR)36) != NULL, "shlwapi #36 (AppendMenuWrapW) NULL");
    CHECK(GetProcAddress(shlw, (LPCSTR)(ULONG_PTR)38) != NULL, "shlwapi #38 (CharLowerWrapW) NULL");
    CHECK(GetProcAddress(shlw, (LPCSTR)(ULONG_PTR)42) != NULL, "shlwapi #42 (CharToOemWrapW) NULL");

    /* ucrtbase: _o_malloc works; nullptr tombstones suppress msvcrt fallback */
    void *(__cdecl *o_malloc)(size_t) = (void *(__cdecl *)(size_t))GetProcAddress(ucrt, "_o_malloc");
    void (__cdecl *o_free)(void *) = (void (__cdecl *)(void *))GetProcAddress(ucrt, "_o_free");
    CHECK(o_malloc != NULL && o_free != NULL, "ucrtbase!_o_malloc/_o_free missing");
    if (o_malloc && o_free) {
        void *p = o_malloc(64);
        CHECK(p != NULL, "ucrtbase!_o_malloc returned NULL");
        o_free(p);
    }
    check_export_absent(ucrt, "ucrtbase", "__crtCompareStringW");
    check_export_absent(ucrt, "ucrtbase", "__crtLCMapStringW");
    check_export_absent(ucrt, "ucrtbase", "__crtGetLocaleInfoW");
    check_export_absent(ucrt, "ucrtbase", "_fmode");
    check_export_present(msvc, "msvcrt", "_fmode");

    /* Cross-DLL forwards & group fallbacks */
    check_export_present(comb, "combase", "RoInitialize");
    check_export_present(comb, "combase", "WindowsCreateString");
    check_export_present(comb, "combase", "WindowsIsStringEmpty");
    check_export_present(gdi, "gdi32", "ScriptItemize");
    check_export_present(gdi, "gdi32", "LpkPresent");
    check_export_present(ncr, "ncrypt", "BCryptGenRandom");
    check_export_present(ws32, "wsock32", "AcceptEx");
    check_export_present(urlm, "urlmon", "VariantCompare");
    check_export_present(urlm, "urlmon", "InitVariantFromBuffer");
    check_export_present(sech, "sechost", "OpenSCManagerW");
    check_export_present(shco, "shcore", "GetDpiForMonitor");

    /* Cold miss storm across shlwapi (WrapW + plain), kernelbase, ucrtbase, sechost, combase */
    char sym[64];
    for (int i = 0; i < 200; i++) {
        snprintf(sym, sizeof sym, "H9P2_Miss_%dWrapW", i);
        check_export_absent(shlw, "shlwapi", sym);
        snprintf(sym, sizeof sym, "H9P2_KB_Miss_%d", i);
        check_export_absent(kb, "kernelbase", sym);
        snprintf(sym, sizeof sym, "H9P2_UCRT_Miss_%d", i);
        check_export_absent(ucrt, "ucrtbase", sym);
        snprintf(sym, sizeof sym, "H9P2_SECH_Miss_%d", i);
        check_export_absent(sech, "sechost", sym);
    }

    FreeLibrary(shco); FreeLibrary(sech); FreeLibrary(urlm); FreeLibrary(ws32);
    FreeLibrary(ncr);  FreeLibrary(gdi);  FreeLibrary(comb); FreeLibrary(msvc);
    FreeLibrary(ucrt); FreeLibrary(shlw);
}

static void test_h9p6_dll_search(void)
{
    static const char *const non_known[] = { "version.dll", "winmm.dll", "hid.dll", "uxtheme.dll", "dwmapi.dll" };
    for (size_t i = 0; i < sizeof non_known / sizeof *non_known; i++) {
        HMODULE m = LoadLibraryA(non_known[i]);
        CHECK(m != NULL, "LoadLibraryA(%s) failed: %lu", non_known[i], (unsigned long)GetLastError());
        if (m) FreeLibrary(m);
    }
    for (int i = 0; i < 16; i++) {
        char name[64];
        snprintf(name, sizeof name, "nonexistent_h9p6_%d.dll", i);
        SetLastError(0);
        HMODULE m = LoadLibraryA(name);
        DWORD gle = GetLastError();
        CHECK(m == NULL && gle == ERROR_MOD_NOT_FOUND,
              "LoadLibraryA(%s) = %p gle=%lu", name, (void *)m, (unsigned long)gle);
    }
}

/* H9P-7: repeated >= 8 MiB VirtualFree + UnmapViewOfFile & concurrent large VA churn */
static volatile LONG g_vm_err;
static DWORD WINAPI vm_churn_worker(void *arg)
{
    int id = (int)(INT_PTR)arg;
    const SIZE_T sz = (SIZE_T)8u << 20;
    for (int i = 0; i < 16; i++) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!p) { InterlockedIncrement(&g_vm_err); break; }
        p[0] = (BYTE)(id + i);
        p[sz - 4096] = (BYTE)(id ^ i);
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery(p, &mbi, sizeof mbi) != sizeof mbi || mbi.State != MEM_COMMIT)
            InterlockedIncrement(&g_vm_err);
        if (!VirtualFree(p, 0, MEM_RELEASE)) { InterlockedIncrement(&g_vm_err); break; }
    }
    return 0;
}

static void test_h9p7_vm_away(void)
{
    const SIZE_T sz = (SIZE_T)8u << 20;
    /* Single-threaded 8 MiB VirtualFree & UnmapViewOfFile (0 waiters -> 0 FUTEX_WAKE on i386) */
    for (int i = 0; i < 8; i++) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p != NULL, "VirtualAlloc 8 MiB failed (%lu)", (unsigned long)GetLastError());
        if (p) {
            p[0] = 0x5A; p[sz - 4096] = 0xA5;
            CHECK(VirtualFree(p, 0, MEM_RELEASE), "VirtualFree 8 MiB failed (%lu)", (unsigned long)GetLastError());
        }
        HANDLE sec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)sz, NULL);
        CHECK(sec != NULL, "CreateFileMapping 8 MiB failed (%lu)", (unsigned long)GetLastError());
        if (sec) {
            BYTE *v = (BYTE *)MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0);
            CHECK(v != NULL, "MapViewOfFile 8 MiB failed (%lu)", (unsigned long)GetLastError());
            if (v) {
                v[0] = 0x33; v[sz - 4096] = 0xCC;
                CHECK(UnmapViewOfFile(v), "UnmapViewOfFile 8 MiB failed (%lu)", (unsigned long)GetLastError());
            }
            CloseHandle(sec);
        }
    }
    /* Concurrent 8 MiB VirtualAlloc/VirtualFree churn */
    g_vm_err = 0;
    HANDLE th[3];
    for (int i = 0; i < 3; i++) {
        th[i] = CreateThread(NULL, 0, vm_churn_worker, (void *)(INT_PTR)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread vm_churn failed");
    }
    for (int i = 0; i < 3; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "vm_churn worker timed out");
            CloseHandle(th[i]);
        }
    }
    CHECK(g_vm_err == 0, "vm_churn_worker recorded %ld errors", (long)g_vm_err);
}

/* H9P-9: concurrent FreeLibrary (modlist_synchronize) under active ModListRead contention */
static volatile LONG g_mod_stop;
static volatile LONG g_mod_reads;
static pfn_k32_enum_mods g_enum_mods;

static DWORD WINAPI modlist_reader_worker(void *arg)
{
    void *addr = arg;
    HMODULE mods[64];
    DWORD needed = 0;
    while (!InterlockedCompareExchange(&g_mod_stop, 0, 0)) {
        HMODULE h = NULL;
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)addr, &h);
        if (g_enum_mods) g_enum_mods(GetCurrentProcess(), mods, sizeof mods, &needed);
        InterlockedIncrement(&g_mod_reads);
    }
    return 0;
}

static void test_h9p9_modlist_sync(void)
{
    char tmpdir[MAX_PATH], dllpath[MAX_PATH + 64];
    DWORD n = GetTempPathA(sizeof tmpdir, tmpdir);
    CHECK(n > 0 && n < sizeof tmpdir, "GetTempPathA failed");
    if (!n || n >= sizeof tmpdir) return;
    snprintf(dllpath, sizeof dllpath, "%sh9p9_mod_%lu.dll", tmpdir, (unsigned long)GetCurrentProcessId());
    if (!CopyFileA("fakedll.dll", dllpath, FALSE)) {
        /* Fallback when launched from outside build/tests: locate fakedll.dll beside exe */
        char exe[MAX_PATH];
        if (GetModuleFileNameA(NULL, exe, sizeof exe)) {
            char *sl = strrchr(exe, '\\');
            if (sl) {
                snprintf(sl + 1, sizeof exe - (size_t)(sl + 1 - exe), "fakedll.dll");
                CopyFileA(exe, dllpath, FALSE);
            }
        }
    }
    DWORD attr = GetFileAttributesA(dllpath);
    CHECK(attr != INVALID_FILE_ATTRIBUTES, "could not stage temp fakedll.dll at %s", dllpath);
    if (attr == INVALID_FILE_ATTRIBUTES) return;

    g_enum_mods = (pfn_k32_enum_mods)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32EnumProcessModules");
    g_mod_stop = 0;
    g_mod_reads = 0;
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, modlist_reader_worker, (void *)&test_h9p9_modlist_sync, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread modlist_reader failed");
    }
    while (InterlockedCompareExchange(&g_mod_reads, 0, 0) < 20) Sleep(1);

    for (int i = 0; i < 30; i++) {
        HMODULE m = LoadLibraryA(dllpath);
        CHECK(m != NULL, "LoadLibraryA(%s) iter %d failed (%lu)", dllpath, i, (unsigned long)GetLastError());
        if (m) {
            CHECK(FreeLibrary(m), "FreeLibrary iter %d failed (%lu)", i, (unsigned long)GetLastError());
        }
    }

    InterlockedExchange(&g_mod_stop, 1);
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0, "modlist_reader timed out");
            CloseHandle(th[i]);
        }
    }
    DeleteFileA(dllpath);
    CHECK(g_mod_reads > 100, "modlist readers barely ran (%ld)", (long)g_mod_reads);
}

/* H9H-2: concurrent unix env unset/set + unlocked getenv() canary preservation */
static pfn_wine_set_unix_env g_set_uenv;
static pfn_wine_get_unix_env g_get_uenv;
static volatile LONG g_env_stop;
static volatile LONG g_env_err;

static DWORD WINAPI env_writer_worker(void *arg)
{
    int base = (int)(INT_PTR)arg * 6;
    char name[32], val[32];
    for (int iter = 0; iter < 150; iter++) {
        for (int k = 0; k < 6; k++) {
            snprintf(name, sizeof name, "H9H2_TMP_%d", base + k);
            snprintf(val, sizeof val, "v%d_%d", iter, k);
            if (g_set_uenv(name, val) != 0) InterlockedIncrement(&g_env_err);
        }
        for (int k = 0; k < 6; k++) {
            snprintf(name, sizeof name, "H9H2_TMP_%d", base + k);
            if (g_set_uenv(name, NULL) != 0) InterlockedIncrement(&g_env_err);
        }
    }
    return 0;
}

static DWORD WINAPI env_reader_worker(void *arg)
{
    int id = (int)(INT_PTR)arg;
    char buf[64];
    int n = 0;
    while (!InterlockedCompareExchange(&g_env_stop, 0, 0)) {
        NTSTATUS st = g_get_uenv("H9H2_CANARY", buf, sizeof buf);
        if (st != 0 || strcmp(buf, "alive_1440") != 0) {
            InterlockedIncrement(&g_env_err);
            break;
        }
        /* Trigger unlocked host getenv() paths concurrently with env_unset_locked */
        if ((n++ & 15) == 0) {
            char probe[64];
            snprintf(probe, sizeof probe, "nonexistent_h9h2_%d_%d.dll", id, n & 7);
            LoadLibraryA(probe);
        }
    }
    return 0;
}

static void test_h9h2_unix_env_unset(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    g_set_uenv = (pfn_wine_set_unix_env)GetProcAddress(nt, "__wine_set_unix_env");
    g_get_uenv = (pfn_wine_get_unix_env)GetProcAddress(nt, "__wine_get_unix_env");
    CHECK(g_set_uenv != NULL && g_get_uenv != NULL, "__wine_{get,set}_unix_env missing");
    if (!g_set_uenv || !g_get_uenv) return;

    /* Place temporary vars BEFORE H9H2_CANARY in environ[] to stress array-shift races */
    char name[32];
    for (int k = 0; k < 12; k++) {
        snprintf(name, sizeof name, "H9H2_TMP_%d", k);
        CHECK(g_set_uenv(name, "init") == 0, "seed %s failed", name);
    }
    CHECK(g_set_uenv("H9H2_CANARY", "alive_1440") == 0, "seed H9H2_CANARY failed");

    g_env_stop = 0;
    g_env_err = 0;
    HANDLE wr[2], rd[2];
    for (int i = 0; i < 2; i++) rd[i] = CreateThread(NULL, 0, env_reader_worker, (void *)(INT_PTR)i, 0, NULL);
    for (int i = 0; i < 2; i++) wr[i] = CreateThread(NULL, 0, env_writer_worker, (void *)(INT_PTR)i, 0, NULL);
    for (int i = 0; i < 2; i++) {
        if (wr[i]) { CHECK(WaitForSingleObject(wr[i], 15000) == WAIT_OBJECT_0, "env writer timed out"); CloseHandle(wr[i]); }
    }
    InterlockedExchange(&g_env_stop, 1);
    for (int i = 0; i < 2; i++) {
        if (rd[i]) { CHECK(WaitForSingleObject(rd[i], 15000) == WAIT_OBJECT_0, "env reader timed out"); CloseHandle(rd[i]); }
    }
    CHECK(g_env_err == 0, "concurrent unix env unset/get had %ld errors", (long)g_env_err);

    char buf[64] = "";
    CHECK(g_get_uenv("H9H2_CANARY", buf, sizeof buf) == 0 && strcmp(buf, "alive_1440") == 0,
          "H9H2_CANARY lost/corrupted: '%s'", buf);
    CHECK(g_set_uenv("H9H2_CANARY", NULL) == 0, "unset H9H2_CANARY failed");
    CHECK(g_get_uenv("H9H2_CANARY", buf, sizeof buf) == (NTSTATUS)0xC0000100,
          "H9H2_CANARY still present after unset");
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--noop")) return 0;
    test_h9p2_exports();
    test_h9p6_dll_search();
    test_h9p7_vm_away();
    test_h9p9_modlist_sync();
    test_h9h2_unix_env_unset();
    if (!g_fails) printf("TEST_H9_W1C_STARTUP_LOADER_1440 OK\n");
    return g_fails != 0;
}
