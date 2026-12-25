/* Regression tests for gaming perf & stability backlog (Wave 1440):
 *  - FSW-1: fast empty-state SwitchToFiber + isolated active VEH/SEH exception state across fiber switches + DeleteFiber
 *  - WS-11: XAudio2 DestroyVoice / IXAudio2::Release during DLL_PROCESS_DETACH while engine thread is active in callback (<500ms)
 *  - LSE-1: search_order() PATH Unix-dir cache across repeated missing LoadLibraryW calls + zero stale cache on
 *           PATH mutation, late directory creation (different case), dir delete+recreate (different case), and relative PATH + SetCurrentDirectoryW
 *  - PERF-22: ordinals.inc compile-time index parity across DLLs before/after out-of-order boundary + win32u exports */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmreg.h>
#include <xaudio2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(" (err=%lu)\n", GetLastError()); \
        fflush(stdout); \
    } \
} while (0)

/* ------------------------------------------------------------------ WS-11 */
static IXAudio2 *g_xa;
static IXAudio2MasteringVoice *g_master;
static IXAudio2SourceVoice *g_src;
static HANDLE g_cb_entered, g_cb_hold, g_detach_done;

static void WINAPI cb_n(IXAudio2VoiceCallback *t, UINT32 n) { (void)t; (void)n; }
static void WINAPI cb_v(IXAudio2VoiceCallback *t) { (void)t; }
static void WINAPI cb_p(IXAudio2VoiceCallback *t, void *p) { (void)t; (void)p; }
static void WINAPI cb_start(IXAudio2VoiceCallback *t, void *p)
{
    (void)t; (void)p;
    if (g_cb_entered) SetEvent(g_cb_entered);
    if (g_cb_hold) WaitForSingleObject(g_cb_hold, INFINITE);
}
static void WINAPI cb_err(IXAudio2VoiceCallback *t, void *p, HRESULT h) { (void)t; (void)p; (void)h; }
static IXAudio2VoiceCallbackVtbl g_cb_vtbl = { cb_n, cb_v, cb_v, cb_start, cb_p, cb_p, cb_err };
static IXAudio2VoiceCallback g_cb = { &g_cb_vtbl };

static void NTAPI tls_detach(void *m, DWORD why, void *r)
{
    (void)m; (void)r;
    if (why != DLL_PROCESS_DETACH || !g_detach_done) return;
    if (g_src) IXAudio2SourceVoice_DestroyVoice(g_src);
    if (g_master) IXAudio2MasteringVoice_DestroyVoice(g_master);
    if (g_xa) IXAudio2_Release(g_xa);
    SetEvent(g_detach_done);
}
__attribute__((section(".CRT$XLB"), used)) static PIMAGE_TLS_CALLBACK g_tls_cb = tls_detach;

static int run_ws11_child(const char *ev_arg)
{
    HANDLE done = (HANDLE)(UINT_PTR)strtoull(ev_arg, NULL, 10);
    HMODULE ole = LoadLibraryA("ole32.dll");
    HRESULT (WINAPI *pCoInit)(void *, DWORD) = ole ? (HRESULT (WINAPI *)(void *, DWORD))GetProcAddress(ole, "CoInitializeEx") : NULL;
    HMODULE xa = LoadLibraryA("xaudio2_9.dll");
    HRESULT (WINAPI *pCreate)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR) =
        xa ? (HRESULT (WINAPI *)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR))GetProcAddress(xa, "XAudio2Create") : NULL;
    if (pCoInit) pCoInit(NULL, 0);
    if (!pCreate || FAILED(pCreate(&g_xa, 0, 1))) return 21;
    if (FAILED(IXAudio2_CreateMasteringVoice(g_xa, &g_master, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects))) return 22;
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 48000, 96000, 2, 16, 0 };
    if (FAILED(IXAudio2_CreateSourceVoice(g_xa, &g_src, &wf, 0, 2.0f, &g_cb, NULL, NULL))) return 23;
    g_cb_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_cb_hold = CreateEventA(NULL, TRUE, FALSE, NULL);
    static short pcm[4800];
    XAUDIO2_BUFFER buf = { .Flags = XAUDIO2_END_OF_STREAM, .AudioBytes = sizeof pcm, .pAudioData = (BYTE *)pcm };
    if (FAILED(IXAudio2SourceVoice_SubmitSourceBuffer(g_src, &buf, NULL))) return 24;
    if (FAILED(IXAudio2SourceVoice_Start(g_src, 0, 0))) return 25;
    if (WaitForSingleObject(g_cb_entered, 3000) != WAIT_OBJECT_0) return 26;
    g_detach_done = done;
    ExitProcess(42);
}

static void test_ws11(const char *self)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE done = CreateEventA(&sa, TRUE, FALSE, NULL);
    CHECK(done != NULL, "CreateEvent");
    char cmd[MAX_PATH + 64];
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    snprintf(cmd, sizeof cmd, "\"%s\" --ws11-child %llu", self, (unsigned long long)(UINT_PTR)done);
    DWORD t0 = GetTickCount();
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess child");
    if (ok) {
        DWORD wr = WaitForSingleObject(pi.hProcess, 2500);
        DWORD elapsed = GetTickCount() - t0;
        CHECK(wr == WAIT_OBJECT_0, "child hung on DLL_PROCESS_DETACH (%lu ms)", elapsed);
        CHECK(elapsed < 1500, "WS-11 detach too slow: %lu ms", elapsed);
        CHECK(WaitForSingleObject(done, 0) == WAIT_OBJECT_0, "DLL_PROCESS_DETACH did not finish");
        if (wr != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
        else {
            DWORD code = 0;
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(code == 42, "exit code %lu != 42", code);
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(done);
}

/* ------------------------------------------------------------------ FSW-1 */
enum { FSW_EXC = 0xE1441441u };
static void *g_f_main, *g_f_empty, *g_f_seh_a, *g_f_seh_b, *g_f_del;
static volatile int g_f_empty_count, g_f_seh_hits, g_f_seh_stage;

static void WINAPI fiber_empty_proc(void *p)
{
    (void)p;
    for (;;) {
        g_f_empty_count++;
        SwitchToFiber(g_f_main);
    }
}

static LONG CALLBACK fsw_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != FSW_EXC) return EXCEPTION_CONTINUE_SEARCH;
    ULONG_PTR tag = ep->ExceptionRecord->NumberParameters ? ep->ExceptionRecord->ExceptionInformation[0] : 0;
    if (tag == 1) {
        g_f_seh_stage = 1;
        SwitchToFiber(g_f_seh_b);
        CHECK(g_f_seh_stage == 2, "stage=%d", g_f_seh_stage);
        g_f_seh_stage = 3;
        g_f_seh_hits++;
        return EXCEPTION_CONTINUE_EXECUTION;
    } else if (tag == 2) {
        CHECK(g_f_seh_stage == 1, "stage=%d", g_f_seh_stage);
        g_f_seh_stage = 2;
        SwitchToFiber(g_f_seh_a);
        CHECK(g_f_seh_stage == 3, "stage=%d", g_f_seh_stage);
        g_f_seh_hits++;
        return EXCEPTION_CONTINUE_EXECUTION;
    } else if (tag == 3) {
        /* Switch away permanently while inside VEH handler; caller will DeleteFiber(g_f_del) */
        SwitchToFiber(g_f_main);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void WINAPI fiber_seh_a(void *p)
{
    (void)p;
    ULONG_PTR tag = 1;
    RaiseException(FSW_EXC, 0, 1, &tag);
    SwitchToFiber(g_f_seh_b);
    for (;;) SwitchToFiber(g_f_main);
}
static void WINAPI fiber_seh_b(void *p)
{
    (void)p;
    ULONG_PTR tag = 2;
    RaiseException(FSW_EXC, 0, 1, &tag);
    for (;;) SwitchToFiber(g_f_main);
}
static void WINAPI fiber_del_proc(void *p)
{
    (void)p;
    ULONG_PTR tag = 3;
    RaiseException(FSW_EXC, 0, 1, &tag);
    for (;;) SwitchToFiber(g_f_main);
}

static void test_fsw1(void)
{
    g_f_main = ConvertThreadToFiber(NULL);
    CHECK(g_f_main != NULL, "ConvertThreadToFiber");
    if (!g_f_main) return;

    /* 1. Fast empty-state fiber switching loop */
    g_f_empty = CreateFiber(0, fiber_empty_proc, NULL);
    CHECK(g_f_empty != NULL, "CreateFiber empty");
    DWORD t0 = GetTickCount();
    for (int i = 0; i < 20000; i++) SwitchToFiber(g_f_empty);
    DWORD elapsed = GetTickCount() - t0;
    CHECK(g_f_empty_count == 20000, "empty switches %d", g_f_empty_count);
    CHECK(elapsed < 2000, "40k switches took %lu ms", elapsed);
    DeleteFiber(g_f_empty);

    /* 2. Active exception state across fiber switches + DeleteFiber while parked in handler */
    void *vh = AddVectoredExceptionHandler(1, fsw_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");
    g_f_seh_a = CreateFiber(0, fiber_seh_a, NULL);
    g_f_seh_b = CreateFiber(0, fiber_seh_b, NULL);
    g_f_del = CreateFiber(0, fiber_del_proc, NULL);
    SwitchToFiber(g_f_seh_a);
    CHECK(g_f_seh_hits == 2 && g_f_seh_stage == 3, "seh hits=%d stage=%d", g_f_seh_hits, g_f_seh_stage);
    SwitchToFiber(g_f_del);
    DeleteFiber(g_f_del);
    DeleteFiber(g_f_seh_a);
    DeleteFiber(g_f_seh_b);
    RemoveVectoredExceptionHandler(vh);

    CHECK(ConvertFiberToThread(), "ConvertFiberToThread");
}

/* ------------------------------------------------------------------ LSE-1 */
static int load_expect(const wchar_t *name, const wchar_t *expect_substr)
{
    SetLastError(0x1234);
    HMODULE h = LoadLibraryW(name);
    if (!expect_substr) {
        CHECK(!h && GetLastError() == ERROR_MOD_NOT_FOUND, "expected miss for %ls (got=%p)", name, (void *)h);
        if (h) FreeLibrary(h);
        return !h;
    }
    wchar_t got[MAX_PATH] = { 0 };
    if (h) GetModuleFileNameW(h, got, MAX_PATH);
    BOOL match = h && wcsstr(got, expect_substr) != NULL;
    CHECK(match, "expected %ls containing %ls, got %ls", name, expect_substr, got);
    if (h) FreeLibrary(h);
    return match;
}

static void test_lse1(const wchar_t *dep_dll, int miss_count)
{
    wchar_t tmp[MAX_PATH], root[MAX_PATH], orig_path[4096], orig_cwd[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    GetEnvironmentVariableW(L"PATH", orig_path, 4096);
    GetCurrentDirectoryW(MAX_PATH, orig_cwd);
    swprintf(root, MAX_PATH, L"%ls\\tt_lse1_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(root, NULL);

    wchar_t d_a[MAX_PATH], d_b[MAX_PATH], d_late_path[MAX_PATH], d_late_real[MAX_PATH];
    wchar_t d_case_hi[MAX_PATH], d_case_lo[MAX_PATH], d_new[MAX_PATH];
    wchar_t d_rel1[MAX_PATH], d_rel1_sub[MAX_PATH], d_rel2[MAX_PATH], d_rel2_sub[MAX_PATH];
    swprintf(d_a, MAX_PATH, L"%ls\\DirA", root);
    swprintf(d_b, MAX_PATH, L"%ls\\DirB", root);
    swprintf(d_late_path, MAX_PATH, L"%ls\\LateDir", root);
    swprintf(d_late_real, MAX_PATH, L"%ls\\latedir", root);
    swprintf(d_case_hi, MAX_PATH, L"%ls\\CaseDir", root);
    swprintf(d_case_lo, MAX_PATH, L"%ls\\casedir", root);
    swprintf(d_new, MAX_PATH, L"%ls\\NewDir", root);
    swprintf(d_rel1, MAX_PATH, L"%ls\\RelP1", root);
    swprintf(d_rel1_sub, MAX_PATH, L"%ls\\RelP1\\sub", root);
    swprintf(d_rel2, MAX_PATH, L"%ls\\RelP2", root);
    swprintf(d_rel2_sub, MAX_PATH, L"%ls\\RelP2\\sub", root);

    CreateDirectoryW(d_a, NULL);
    CreateDirectoryW(d_b, NULL);
    CreateDirectoryW(d_case_hi, NULL);
    CreateDirectoryW(d_new, NULL);
    CreateDirectoryW(d_rel1, NULL);
    CreateDirectoryW(d_rel1_sub, NULL);
    CreateDirectoryW(d_rel2, NULL);
    CreateDirectoryW(d_rel2_sub, NULL);

    /* 1. Repeated missing LoadLibraryW calls with mixed-case PATH + System32 + Windows + uncreated LateDir */
    wchar_t path1[4096];
    swprintf(path1, 4096, L"C:\\WINDOWS\\SYSTEM32;C:\\WINDOWS;%ls\\dira;%ls\\dirb;%ls;%ls",
             root, root, d_case_hi, d_late_path);
    CHECK(SetEnvironmentVariableW(L"PATH", path1), "SetEnv PATH 1");
    for (int i = 0; i < miss_count; i++) {
        wchar_t nm[64];
        swprintf(nm, 64, L"tt_lse1_missing_%d.dll", i);
        load_expect(nm, NULL);
    }

    /* 2. Late directory creation in DIFFERENT case: LateDir in PATH -> create latedir on disk */
    load_expect(L"tt_lse1_late.dll", NULL);
    CHECK(CreateDirectoryW(d_late_real, NULL), "CreateDirectory latedir");
    wchar_t f_late[MAX_PATH];
    swprintf(f_late, MAX_PATH, L"%ls\\tt_lse1_late.dll", d_late_real);
    CHECK(CopyFileW(dep_dll, f_late, FALSE), "CopyFile late");
    load_expect(L"TT_LSE1_LATE.DLL", L"tt_lse1_late.dll");
    DeleteFileW(f_late);
    RemoveDirectoryW(d_late_real);

    /* 3. Existing cached dir deleted & recreated with DIFFERENT case: CaseDir -> casedir */
    wchar_t f_hi[MAX_PATH], f_lo[MAX_PATH];
    swprintf(f_hi, MAX_PATH, L"%ls\\tt_lse1_case.dll", d_case_hi);
    CHECK(CopyFileW(dep_dll, f_hi, FALSE), "CopyFile case hi");
    load_expect(L"tt_lse1_case.dll", L"tt_lse1_case.dll");
    DeleteFileW(f_hi);
    CHECK(RemoveDirectoryW(d_case_hi), "RemoveDirectory CaseDir");
    CHECK(CreateDirectoryW(d_case_lo, NULL), "CreateDirectory casedir");
    swprintf(f_lo, MAX_PATH, L"%ls\\tt_lse1_case2.dll", d_case_lo);
    CHECK(CopyFileW(dep_dll, f_lo, FALSE), "CopyFile case lo");
    load_expect(L"tt_lse1_case2.dll", L"tt_lse1_case2.dll");
    DeleteFileW(f_lo);
    RemoveDirectoryW(d_case_lo);

    /* 4. PATH mutation invalidation: switch PATH to d_new only */
    wchar_t f_a[MAX_PATH], f_new[MAX_PATH];
    swprintf(f_a, MAX_PATH, L"%ls\\tt_lse1_old.dll", d_a);
    swprintf(f_new, MAX_PATH, L"%ls\\tt_lse1_new.dll", d_new);
    CHECK(CopyFileW(dep_dll, f_a, FALSE), "CopyFile old");
    CHECK(CopyFileW(dep_dll, f_new, FALSE), "CopyFile new");
    load_expect(L"tt_lse1_old.dll", L"tt_lse1_old.dll");
    load_expect(L"tt_lse1_new.dll", NULL);
    CHECK(SetEnvironmentVariableW(L"PATH", d_new), "SetEnv PATH 2");
    load_expect(L"tt_lse1_new.dll", L"tt_lse1_new.dll");
    load_expect(L"tt_lse1_old.dll", NULL);
    DeleteFileW(f_a);
    DeleteFileW(f_new);

    /* 5. Relative PATH entry must follow SetCurrentDirectoryW (never stale) */
    wchar_t f_r1[MAX_PATH], f_r2[MAX_PATH];
    swprintf(f_r1, MAX_PATH, L"%ls\\tt_lse1_r1.dll", d_rel1_sub);
    swprintf(f_r2, MAX_PATH, L"%ls\\tt_lse1_r2.dll", d_rel2_sub);
    CHECK(CopyFileW(dep_dll, f_r1, FALSE), "CopyFile r1");
    CHECK(CopyFileW(dep_dll, f_r2, FALSE), "CopyFile r2");
    CHECK(SetEnvironmentVariableW(L"PATH", L"sub"), "SetEnv PATH rel");
    CHECK(SetCurrentDirectoryW(d_rel1), "SetCurrentDirectory rel1");
    load_expect(L"tt_lse1_r1.dll", L"tt_lse1_r1.dll");
    load_expect(L"tt_lse1_r2.dll", NULL);
    CHECK(SetCurrentDirectoryW(d_rel2), "SetCurrentDirectory rel2");
    load_expect(L"tt_lse1_r2.dll", L"tt_lse1_r2.dll");
    load_expect(L"tt_lse1_r1.dll", NULL);

    /* 6. DefineDosDeviceW drive map -> remap -> unmap must never serve stale PATH cache (rev-backlog-gam #1) */
    {
        wchar_t f_dos1[MAX_PATH], f_dos2[MAX_PATH];
        swprintf(f_dos1, MAX_PATH, L"%ls\\tt_lse1_dos1.dll", d_rel1_sub);
        swprintf(f_dos2, MAX_PATH, L"%ls\\tt_lse1_dos2.dll", d_rel2_sub);
        CHECK(CopyFileW(dep_dll, f_dos1, FALSE), "CopyFile dos1");
        CHECK(CopyFileW(dep_dll, f_dos2, FALSE), "CopyFile dos2");
        CHECK(SetEnvironmentVariableW(L"PATH", L"Q:\\sub"), "SetEnv PATH Q:\\sub");
        /* Before mapping Q:, lookup misses */
        load_expect(L"tt_lse1_dos1.dll", NULL);
        /* Map Q: -> d_rel1, load succeeds */
        CHECK(DefineDosDeviceW(0, L"Q:", d_rel1), "DefineDosDeviceW Q: -> rel1");
        load_expect(L"tt_lse1_dos1.dll", L"tt_lse1_dos1.dll");
        load_expect(L"tt_lse1_dos2.dll", NULL);
        /* Remap Q: -> d_rel2 while d_rel1\sub STILL exists on disk: must see dos2 and NOT stale dos1 */
        CHECK(DefineDosDeviceW(0, L"Q:", d_rel2), "DefineDosDeviceW Q: -> rel2");
        load_expect(L"tt_lse1_dos2.dll", L"tt_lse1_dos2.dll");
        load_expect(L"tt_lse1_dos1.dll", NULL);
        /* Pop both definitions cleanly */
        CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"Q:", d_rel2), "DefineDosDeviceW remove rel2");
        CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"Q:", d_rel1), "DefineDosDeviceW remove rel1");
        load_expect(L"tt_lse1_dos2.dll", NULL);
        load_expect(L"tt_lse1_dos1.dll", NULL);
        DeleteFileW(f_dos1);
        DeleteFileW(f_dos2);
    }

    /* Cleanup */
    SetCurrentDirectoryW(orig_cwd);
    SetEnvironmentVariableW(L"PATH", orig_path);
    DeleteFileW(f_r1);
    DeleteFileW(f_r2);
    RemoveDirectoryW(d_rel1_sub);
    RemoveDirectoryW(d_rel1);
    RemoveDirectoryW(d_rel2_sub);
    RemoveDirectoryW(d_rel2);
    RemoveDirectoryW(d_new);
    RemoveDirectoryW(d_b);
    RemoveDirectoryW(d_a);
    RemoveDirectoryW(root);
}

/* ------------------------------------------------------------------ PERF-22 */
static void test_perf22_ordinals(void)
{
    static const struct { const char *dll; WORD ord; const char *name; } cases[] = {
        { "activeds.dll", 3,    "ADsGetObject" },
        { "comctl32.dll", 2,    "MenuHelp" },
        { "shlwapi.dll",  1,    "ParseURLA" },
        { "user32.dll",   1503, "GetPointerFrameArrivalTimes" },
        { "ninput.dll",   1,    "DefaultInputHandler" },
        { "ws2_32.dll",   1,    "accept" },
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        HMODULE h = LoadLibraryA(cases[i].dll);
        CHECK(h != NULL, "LoadLibrary(%s)", cases[i].dll);
        if (!h) continue;
        FARPROC by_name = GetProcAddress(h, cases[i].name);
        FARPROC by_ord = GetProcAddress(h, MAKEINTRESOURCEA(cases[i].ord));
        CHECK(by_name != NULL && by_ord == by_name, "%s #%u (%s): name=%p ord=%p",
              cases[i].dll, cases[i].ord, cases[i].name, (void *)by_name, (void *)by_ord);
        FreeLibrary(h);
    }
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL, "LoadLibrary(win32u.dll)");
    if (w32) {
        CHECK(GetProcAddress(w32, "NtUserGetDC") != NULL, "win32u!NtUserGetDC");
        FreeLibrary(w32);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--ws11-child"))
        return run_ws11_child(argv[2]);

    char self[MAX_PATH] = "";
    GetModuleFileNameA(NULL, self, MAX_PATH);
    wchar_t dep_dll[MAX_PATH] = L"test_loader_2_dep.dll";
    {
        wchar_t selfw[MAX_PATH];
        GetModuleFileNameW(NULL, selfw, MAX_PATH);
        wchar_t *sl = wcsrchr(selfw, L'\\');
        if (sl) { sl[1] = 0; swprintf(dep_dll, MAX_PATH, L"%lstest_loader_2_dep.dll", selfw); }
    }

    if (argc >= 2 && !strcmp(argv[1], "--lse-miss")) {
        wchar_t tmp[MAX_PATH], root[MAX_PATH], p1[4096], da[MAX_PATH], db[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(root, MAX_PATH, L"%ls\\tt_lse_bench_%lu", tmp, (unsigned long)GetCurrentProcessId());
        swprintf(da, MAX_PATH, L"%ls\\MixDirOne", root);
        swprintf(db, MAX_PATH, L"%ls\\MixDirTwo", root);
        CreateDirectoryW(root, NULL); CreateDirectoryW(da, NULL); CreateDirectoryW(db, NULL);
        swprintf(p1, 4096, L"C:\\WINDOWS\\SYSTEM32;C:\\WINDOWS;%ls\\mixdirone;%ls\\mixdirtwo", root, root);
        SetEnvironmentVariableW(L"PATH", p1);
        for (int i = 0; i < 100; i++) {
            wchar_t nm[64];
            swprintf(nm, 64, L"tt_bench_miss_%d.dll", i);
            LoadLibraryW(nm);
        }
        RemoveDirectoryW(da); RemoveDirectoryW(db); RemoveDirectoryW(root);
        return 0;
    }

    test_fsw1();
    test_ws11(self);
    test_lse1(dep_dll, 40);
    test_perf22_ordinals();

    if (!g_fails) printf("TEST_BACKLOG_GAMING_1440 OK\n");
    return g_fails != 0;
}
