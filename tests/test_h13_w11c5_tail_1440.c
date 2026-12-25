/*
 * Hunt-13 Wave 11C-5 (FINAL Hunt-13 Batch) regression tests:
 *   H13Z-58: portal.cpp tt_portal_choose UnwindUndo across pump_messages() and EnableWindow()
 *   H13Z-59: builtin_programs.cpp & redist_dotnet.cpp non-blocking S_ISREG open() (no FIFO hang)
 *   H13Z-60: qwave.cpp QOSCreateHandle & sensapi.cpp IsNetworkAlive guest pointer probing
 *   H13Z-61: netsh.cpp interface show NULL FriendlyName guard & output
 *   H13Z-69: hhctrl.cpp nothrow allocations & HtmlHelpA/W lifecycle
 *   H13Z-70: rasapi32_pbk.cpp / taskschd_model.cpp / skeleton.cpp / builtin_programs.cpp EINTR resilience
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commdlg.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s (", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(")\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ================================================================ H13Z-60: qwave & sensapi probes */

typedef struct { USHORT MajorVersion, MinorVersion; } QOS_VERSION_;
typedef BOOL (WINAPI *pfn_QOSCreateHandle)(QOS_VERSION_ *, HANDLE *);
typedef BOOL (WINAPI *pfn_QOSCloseHandle)(HANDLE);
typedef BOOL (WINAPI *pfn_IsNetworkAlive)(DWORD *);

static void test_h13z60_qwave_sensapi(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY");
    void *bad = (void *)(uintptr_t)0x1000;

    HMODULE hq = LoadLibraryA("qwave.dll");
    CHECK(hq != NULL, "LoadLibrary qwave.dll");
    if (hq) {
        pfn_QOSCreateHandle pCreate = (pfn_QOSCreateHandle)(void *)GetProcAddress(hq, "QOSCreateHandle");
        pfn_QOSCloseHandle pClose = (pfn_QOSCloseHandle)(void *)GetProcAddress(hq, "QOSCloseHandle");
        CHECK(pCreate && pClose, "qwave exports");
        if (pCreate && pClose) {
            QOS_VERSION_ ver = { 1, 0 };
            HANDLE h = (HANDLE)(uintptr_t)0xCAFE;

            SetLastError(0);
            CHECK(!pCreate((QOS_VERSION_ *)bad, &h) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "QOSCreateHandle bad v err=%lu", (unsigned long)GetLastError());

            SetLastError(0);
            CHECK(!pCreate(&ver, (HANDLE *)bad) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "QOSCreateHandle bad out err=%lu", (unsigned long)GetLastError());

            if (ro) {
                SetLastError(0);
                CHECK(!pCreate(&ver, (HANDLE *)ro) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "QOSCreateHandle ro out err=%lu", (unsigned long)GetLastError());
            }

            /* Valid & unaligned pointers still work */
            BYTE raw[32];
            memset(raw, 0, sizeof raw);
            QOS_VERSION_ *uv = (QOS_VERSION_ *)(raw + 1);
            HANDLE *uh = (HANDLE *)(raw + 9);
            memcpy(uv, &ver, sizeof ver);
            CHECK(pCreate(uv, uh), "QOSCreateHandle unaligned valid err=%lu", (unsigned long)GetLastError());
            HANDLE out_h = NULL;
            memcpy(&out_h, uh, sizeof out_h);
            CHECK(out_h != NULL, "QOSCreateHandle returned non-NULL");
            if (out_h) CHECK(pClose(out_h), "QOSCloseHandle valid");
        }
        FreeLibrary(hq);
    }

    HMODULE hs = LoadLibraryA("sensapi.dll");
    CHECK(hs != NULL, "LoadLibrary sensapi.dll");
    if (hs) {
        pfn_IsNetworkAlive pAlive = (pfn_IsNetworkAlive)(void *)GetProcAddress(hs, "IsNetworkAlive");
        CHECK(pAlive != NULL, "sensapi IsNetworkAlive");
        if (pAlive) {
            SetLastError(0);
            CHECK(!pAlive((DWORD *)bad) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "IsNetworkAlive bad flags err=%lu", (unsigned long)GetLastError());

            if (ro) {
                SetLastError(0);
                CHECK(!pAlive((DWORD *)ro) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "IsNetworkAlive ro flags err=%lu", (unsigned long)GetLastError());
            }

            /* Valid + unaligned flags pointer */
            BYTE raw[16];
            memset(raw, 0xCC, sizeof raw);
            DWORD *uf = (DWORD *)(raw + 1);
            SetLastError(12345);
            (void)pAlive(uf);
            CHECK(GetLastError() == 0, "IsNetworkAlive valid err=%lu", (unsigned long)GetLastError());
        }
        FreeLibrary(hs);
    }

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
}

/* ================================================================ H13Z-59: FIFO non-blocking open */

typedef DWORD (WINAPI *pfn_GetFileVersionInfoSizeW)(LPCWSTR, LPDWORD);
typedef BOOL (WINAPI *pfn_SfcIsFileProtected)(HANDLE, LPCWSTR);

static void test_h13z59_fifo(void)
{
    WCHAR fifo_dir[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"H13_FIFO_DIR", fifo_dir, MAX_PATH);
    if (n && n < MAX_PATH) {
        HMODULE hv = LoadLibraryA("version.dll");
        CHECK(hv != NULL, "LoadLibrary version.dll");
        if (hv) {
            pfn_GetFileVersionInfoSizeW pVer = (pfn_GetFileVersionInfoSizeW)(void *)GetProcAddress(hv, "GetFileVersionInfoSizeW");
            CHECK(pVer != NULL, "GetFileVersionInfoSizeW");
            if (pVer) {
                WCHAR p1[MAX_PATH * 2], p2[MAX_PATH * 2];
                swprintf(p1, MAX_PATH * 2, L"%ls\\cmd.exe", fifo_dir);
                swprintf(p2, MAX_PATH * 2, L"%ls\\ddraw.dll", fifo_dir);
                DWORD h = 0xDEAD;
                DWORD t0 = GetTickCount();
                DWORD sz1 = pVer(p1, &h);
                DWORD dt1 = GetTickCount() - t0;
                CHECK(sz1 == 0 && dt1 < 1500, "FIFO cmd.exe sz=%lu dt=%lu ms", (unsigned long)sz1, (unsigned long)dt1);
                t0 = GetTickCount();
                (void)pVer(p2, &h); /* exercises tt_builtin_image_at -> file_is_image on FIFO without hanging */
                DWORD dt2 = GetTickCount() - t0;
                CHECK(dt2 < 1500, "FIFO ddraw.dll non-blocking dt=%lu ms", (unsigned long)dt2);
            }
            FreeLibrary(hv);
        }
    }

    WCHAR sfc_fifo[MAX_PATH];
    DWORD sn = GetEnvironmentVariableW(L"H13_SFC_FIFO", sfc_fifo, MAX_PATH);
    if (sn && sn < MAX_PATH) {
        HMODULE hs = LoadLibraryA("sfc.dll");
        CHECK(hs != NULL, "LoadLibrary sfc.dll");
        if (hs) {
            pfn_SfcIsFileProtected pSfc = (pfn_SfcIsFileProtected)(void *)GetProcAddress(hs, "SfcIsFileProtected");
            CHECK(pSfc != NULL, "SfcIsFileProtected");
            if (pSfc) {
                DWORD t0 = GetTickCount();
                BOOL prot = pSfc(NULL, sfc_fifo); /* exercises tt_builtin_stub_file -> file_is_stub on FIFO */
                DWORD dt = GetTickCount() - t0;
                CHECK(!prot && dt < 1500, "SfcIsFileProtected FIFO prot=%d dt=%lu ms", (int)prot, (unsigned long)dt);
            }
            FreeLibrary(hs);
        }
    }
}

/* ================================================================ H13Z-61: netsh interface show */

static int run_capture(const char *cmd, char *buf, size_t cap)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    char mutable_cmd[512];
    snprintf(mutable_cmd, sizeof mutable_cmd, "%s", cmd);
    BOOL ok = CreateProcessA(NULL, mutable_cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return -1; }

    size_t off = 0;
    for (;;) {
        DWORD got = 0;
        char tmp[256];
        if (!ReadFile(rd, tmp, sizeof tmp, &got, NULL) || got == 0) break;
        size_t take = (off + 1 < cap) ? ((cap - 1 - off < got) ? (cap - 1 - off) : got) : 0;
        if (take) { memcpy(buf + off, tmp, take); off += take; }
    }
    buf[off] = 0;
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 5000);
    DWORD code = 99;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

static void test_h13z61_netsh(void)
{
    char out[4096];
    int rc1 = run_capture("C:\\windows\\system32\\netsh.exe interface show interface", out, sizeof out);
    CHECK(rc1 == 0 && strstr(out, "Interface Name") != NULL, "netsh interface show rc=%d", rc1);

    int rc2 = run_capture("C:\\windows\\system32\\netsh.exe interface ipv4 show addresses", out, sizeof out);
    CHECK(rc2 == 0, "netsh interface ipv4 show addresses rc=%d", rc2);
}

/* ================================================================ H13Z-69: hhctrl lifecycle */

typedef HANDLE (WINAPI *pfn_HtmlHelpA)(HWND, LPCSTR, UINT, DWORD_PTR);
typedef HANDLE (WINAPI *pfn_HtmlHelpW)(HWND, LPCWSTR, UINT, DWORD_PTR);

typedef struct {
    int cbStruct;
    BOOL fUniCodeStrings;
    const WCHAR *pszType;
    DWORD fsValidMembers;
    DWORD fsWinProperties;
    const WCHAR *pszCaption;
    DWORD dwStyles;
    DWORD dwExStyles;
    RECT rcWindowPos;
    int nShowState;
    HWND hwndHelp;
    HWND hwndCaller;
    DWORD *paInfoTypes;
    HWND hwndToolBar;
    HWND hwndNavigation;
    HWND hwndHTML;
    int iNavWidth;
    RECT rcHTML;
    const WCHAR *pszToc;
    const WCHAR *pszIndex;
    const WCHAR *pszFile;
    const WCHAR *pszHome;
    DWORD fsToolBarFlags;
    BOOL fNotExpanded;
    int curNavType;
    int tabpos;
    int idNotify;
    BYTE tabOrder[20];
    int cHistory;
    const WCHAR *pszJump1;
    const WCHAR *pszJump2;
    const WCHAR *pszUrlJump1;
    const WCHAR *pszUrlJump2;
    RECT rcMinSize;
    int cbInfoTypes;
    const WCHAR *pszCustomTabs;
} HH_WINTYPEW_;

static void test_h13z69_hhctrl(void)
{
    HMODULE hh = LoadLibraryA("hhctrl.ocx");
    CHECK(hh != NULL, "LoadLibrary hhctrl.ocx");
    if (!hh) return;
    pfn_HtmlHelpW pW = (pfn_HtmlHelpW)(void *)GetProcAddress(hh, "HtmlHelpW");
    pfn_HtmlHelpA pA = (pfn_HtmlHelpA)(void *)GetProcAddress(hh, "HtmlHelpA");
    CHECK(pW && pA, "hhctrl exports");
    if (pW && pA) {
        DWORD_PTR cookie = 0;
        pW(NULL, NULL, 0x001C /* HH_INITIALIZE */, (DWORD_PTR)&cookie);
        CHECK(cookie != 0, "HH_INITIALIZE cookie=%p", (void *)cookie);

        HH_WINTYPEW_ wt;
        memset(&wt, 0, sizeof wt);
        wt.cbStruct = (int)sizeof wt;
        wt.fUniCodeStrings = TRUE;
        wt.pszType = L"H13TailWin";
        wt.pszCaption = L"TailHelp";
        pW(NULL, L"tail.chm", 0x0004 /* HH_SET_WIN_TYPE */, (DWORD_PTR)&wt);

        HH_WINTYPEW_ *got = NULL;
        pW(NULL, L"tail.chm>H13TailWin", 0x0005 /* HH_GET_WIN_TYPE */, (DWORD_PTR)&got);
        CHECK(got != NULL && got->pszCaption && wcscmp(got->pszCaption, L"TailHelp") == 0, "HH_GET_WIN_TYPE");

        HANDLE hw = pW(NULL, L"tail.chm>H13TailWin", 0x0000 /* HH_DISPLAY_TOPIC */, 0);
        CHECK(hw != NULL && IsWindow((HWND)hw), "HH_DISPLAY_TOPIC hwnd=%p", hw);

        pA(NULL, NULL, 0x0012 /* HH_CLOSE_ALL */, 0);
        pW(NULL, NULL, 0x001D /* HH_UNINITIALIZE */, cookie);
    }
    FreeLibrary(hh);
}

/* ================================================================ H13Z-70: EINTR resilience (RAS pbk under SIGUSR1) */

typedef DWORD (WINAPI *pfn_RasSetEntryPropertiesW)(LPCWSTR, LPCWSTR, void *, DWORD, BYTE *, DWORD);
typedef DWORD (WINAPI *pfn_RasGetEntryPropertiesW)(LPCWSTR, LPCWSTR, void *, DWORD *, BYTE *, DWORD *);
typedef DWORD (WINAPI *pfn_RasDeleteEntryW)(LPCWSTR, LPCWSTR);

static volatile LONG g_storm_stop;
static DWORD WINAPI suspend_storm_thread(void *arg)
{
    HANDLE target = (HANDLE)arg;
    while (!InterlockedCompareExchange(&g_storm_stop, 0, 0)) {
        if (SuspendThread(target) != (DWORD)-1) {
            ResumeThread(target);
        }
        Sleep(1);
    }
    return 0;
}

static void test_h13z70_eintr_pbk(void)
{
    HMODULE hr = LoadLibraryA("rasapi32.dll");
    CHECK(hr != NULL, "LoadLibrary rasapi32.dll");
    if (!hr) return;
    pfn_RasSetEntryPropertiesW pSet = (pfn_RasSetEntryPropertiesW)(void *)GetProcAddress(hr, "RasSetEntryPropertiesW");
    pfn_RasGetEntryPropertiesW pGet = (pfn_RasGetEntryPropertiesW)(void *)GetProcAddress(hr, "RasGetEntryPropertiesW");
    pfn_RasDeleteEntryW pDel = (pfn_RasDeleteEntryW)(void *)GetProcAddress(hr, "RasDeleteEntryW");
    CHECK(pSet && pGet && pDel, "rasapi32 exports");
    if (!pSet || !pGet || !pDel) { FreeLibrary(hr); return; }

    WCHAR tmpdir[MAX_PATH], pbk[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(pbk, MAX_PATH, L"%lsh13_w11c5_eintr_%lu.pbk", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(pbk);

    /* Query RASENTRYW size and populate valid default fields via RasGetEntryPropertiesW(NULL, L"", ...) */
    DWORD sz = 0;
    (void)pGet(NULL, L"", NULL, &sz, NULL, NULL);
    CHECK(sz >= 2048, "default RASENTRYW size=%lu", (unsigned long)sz);
    BYTE *entry = sz ? (BYTE *)calloc(1, sz) : NULL;
    CHECK(entry != NULL, "calloc RASENTRYW");
    if (entry) {
        *(DWORD *)entry = sz;
        DWORD dsz = sz;
        CHECK(pGet(NULL, L"", entry, &dsz, NULL, NULL) == 0, "RasGetEntryPropertiesW default");
        HANDLE self_dup = NULL;
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_dup,
                        THREAD_SUSPEND_RESUME, FALSE, 0);
        InterlockedExchange(&g_storm_stop, 0);
        HANDLE thr = self_dup ? CreateThread(NULL, 0, suspend_storm_thread, self_dup, 0, NULL) : NULL;

        for (int i = 0; i < 12; i++) {
            WCHAR name[64];
            swprintf(name, 64, L"Entry%d", i);
            DWORD rc1 = pSet(pbk, name, entry, sz, NULL, 0);
            DWORD gsz = sz;
            DWORD rc2 = pGet(pbk, name, entry, &gsz, NULL, NULL);
            DWORD rc3 = pDel(pbk, name);
            CHECK(rc1 == 0 && rc2 == 0 && rc3 == 0, "pbk iter %d set=%lu get=%lu del=%lu",
                  i, (unsigned long)rc1, (unsigned long)rc2, (unsigned long)rc3);
        }

        InterlockedExchange(&g_storm_stop, 1);
        if (thr) { WaitForSingleObject(thr, 3000); CloseHandle(thr); }
        if (self_dup) CloseHandle(self_dup);
        free(entry);
    }
    DeleteFileW(pbk);
    FreeLibrary(hr);
}

/* ================================================================ H13Z-58: portal UnwindUndo */

static jmp_buf g_portal_jb;
static int g_unwind_mode; /* 1 = unwind in WM_APP+1 (pump_messages), 2 = unwind in WM_ENABLE(FALSE) */
static int g_saw_disabled;
static int g_unwound_count;

static LRESULT CALLBACK portal_unwind_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (g_unwind_mode == 1 && m == WM_APP + 1) {
        g_saw_disabled = !IsWindowEnabled(h);
        g_unwound_count++;
        longjmp(g_portal_jb, 1);
    }
    if (g_unwind_mode == 2 && m == WM_ENABLE && wp == FALSE) {
        g_saw_disabled = !IsWindowEnabled(h);
        g_unwound_count++;
        longjmp(g_portal_jb, 2);
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_h13z58_portal_unwind(void)
{
    HMODULE hcd = LoadLibraryA("comdlg32.dll");
    CHECK(hcd != NULL, "LoadLibrary comdlg32.dll");
    if (!hcd) return;
    typedef BOOL (WINAPI *pfn_GetOpenFileNameW)(LPOPENFILENAMEW);
    pfn_GetOpenFileNameW pOFN = (pfn_GetOpenFileNameW)(void *)GetProcAddress(hcd, "GetOpenFileNameW");
    CHECK(pOFN != NULL, "GetOpenFileNameW");
    if (!pOFN) { FreeLibrary(hcd); return; }

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = portal_unwind_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TtH13Z58PortalOwner";
    RegisterClassW(&wc);
    HWND owner = CreateWindowExW(0, wc.lpszClassName, L"owner", WS_OVERLAPPEDWINDOW,
                                 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(owner != NULL && IsWindowEnabled(owner), "portal owner created and enabled");
    if (!owner) { FreeLibrary(hcd); return; }

    WCHAR dir[MAX_PATH], file[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, dir);

    /* Case 1: SEH/longjmp unwind during pump_messages() (repeat 10x to exercise D-Bus cleanup too) */
    for (int iter = 0; iter < 10; iter++) {
        file[0] = 0;
        OPENFILENAMEW o;
        memset(&o, 0, sizeof o);
        o.lStructSize = sizeof o;
        o.hwndOwner = owner;
        o.lpstrFile = file;
        o.nMaxFile = MAX_PATH;
        o.lpstrInitialDir = dir;
        o.lpstrTitle = L"slow_cancel";
        o.Flags = OFN_NOCHANGEDIR;

        g_saw_disabled = 0;
        g_unwind_mode = 1;
        PostMessageW(owner, WM_APP + 1, 0, 0);
        int jumped = setjmp(g_portal_jb);
        if (!jumped) {
            (void)pOFN(&o);
        }
        g_unwind_mode = 0;
        CHECK(jumped == 1, "iter %d jumped=%d", iter, jumped);
        CHECK(g_saw_disabled == 1, "iter %d owner was disabled during pump", iter);
        CHECK(IsWindowEnabled(owner) == TRUE, "iter %d owner re-enabled after pump_messages unwind", iter);
        if (!IsWindowEnabled(owner)) EnableWindow(owner, TRUE);
    }

    /* Case 2: SEH/longjmp unwind during WM_ENABLE(FALSE) inside EnableWindow(owner, FALSE) */
    {
        file[0] = 0;
        OPENFILENAMEW o;
        memset(&o, 0, sizeof o);
        o.lStructSize = sizeof o;
        o.hwndOwner = owner;
        o.lpstrFile = file;
        o.nMaxFile = MAX_PATH;
        o.lpstrInitialDir = dir;
        o.lpstrTitle = L"slow_cancel";
        o.Flags = OFN_NOCHANGEDIR;

        g_saw_disabled = 0;
        g_unwind_mode = 2;
        int jumped = setjmp(g_portal_jb);
        if (!jumped) {
            (void)pOFN(&o);
        }
        g_unwind_mode = 0;
        CHECK(jumped == 2, "WM_ENABLE unwind jumped=%d", jumped);
        CHECK(g_saw_disabled == 1, "WM_ENABLE owner already disabled when WM_ENABLE(FALSE) arrived");
        CHECK(IsWindowEnabled(owner) == TRUE, "WM_ENABLE owner re-enabled after unwind");
        if (!IsWindowEnabled(owner)) EnableWindow(owner, TRUE);
    }

    /* Case 3: Normal portal dialog still works cleanly afterwards */
    {
        file[0] = 0;
        OPENFILENAMEW o;
        memset(&o, 0, sizeof o);
        o.lStructSize = sizeof o;
        o.hwndOwner = owner;
        o.lpstrFile = file;
        o.nMaxFile = MAX_PATH;
        o.lpstrInitialDir = dir;
        o.lpstrTitle = L"cancel";
        o.Flags = OFN_NOCHANGEDIR;
        BOOL ok = pOFN(&o);
        CHECK(!ok && IsWindowEnabled(owner) == TRUE, "post-unwind normal cancel ok=%d enabled=%d",
              (int)ok, (int)IsWindowEnabled(owner));
    }

    DestroyWindow(owner);
    FreeLibrary(hcd);
}

int main(int argc, char **argv)
{
    /* When invoked as dotnet.exe --runtimeconfig <fifo> dummy.dll (H13Z-59 redist_dotnet.cpp) */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--runtimeconfig") == 0) {
            printf("DOTNET FIFO OK\n");
            fflush(stdout);
            return 0;
        }
    }

    const char *mode = argc > 1 ? argv[1] : "core";
    if (strcmp(mode, "qwave-sens") == 0) {
        test_h13z60_qwave_sensapi();
        if (!g_fails) printf("TEST_H13_W11C5_TAIL_1440 QWAVE_SENS OK\n");
    } else if (strcmp(mode, "fifo") == 0) {
        test_h13z59_fifo();
        if (!g_fails) printf("TEST_H13_W11C5_TAIL_1440 FIFO OK\n");
    } else if (strcmp(mode, "portal") == 0) {
        test_h13z58_portal_unwind();
        if (!g_fails) printf("TEST_H13_W11C5_TAIL_1440 PORTAL OK\n");
    } else {
        test_h13z60_qwave_sensapi();
        test_h13z59_fifo();
        test_h13z61_netsh();
        test_h13z69_hhctrl();
        test_h13z70_eintr_pbk();
        if (!g_fails) printf("TEST_H13_W11C5_TAIL_1440 CORE OK\n");
    }
    fflush(stdout);
    return g_fails ? 1 : 0;
}
