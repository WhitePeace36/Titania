/*
 * Wave U (w1439) Phase-1 Win11 10.0.26100 conformance regression test:
 *   - shell32: SHAppBarMessage work-area change ABN_POSCHANGED broadcast & convergence,
 *     multi-bar stacking/removal, window-destroy cleanup, ABM_GETTASKBARPOS, cbSize/NULL guards
 *   - lz32: LZOpenFileA/W OF_EXIST compressed-fallback szPathName & cBytes preservation
 *   - cmd: dir /? and dir /* exit codes and stdout/stderr routing
 *   - wbemprox: Win32_WinSAT types, WQL LIKE wildcards + unescaped backslash rejection,
 *     GetObject whitespace-around-'=' rejection
 *   - winhttp: offline/unresolvable host ERROR_WINHTTP_NAME_NOT_RESOLVED (12007) and
 *     WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT state error (12019) without crash
 */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <shellapi.h>
#include <lzexpand.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <winhttp.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fails++; \
    } \
} while (0)

#define MSG_APPBAR_TEST (WM_APP + 1)

typedef struct {
    HWND hwnd;
    UINT edge;
    RECT desired;
    RECT allocated;
    int pos_changed_count;
    int active;
} AppBarInfo;

static void appbar_reposition(AppBarInfo *info)
{
    APPBARDATA abd;
    ZeroMemory(&abd, sizeof(abd));
    abd.cbSize = sizeof(abd);
    abd.hWnd = info->hwnd;
    abd.uEdge = info->edge;
    abd.rc = info->desired;
    CHECK(SHAppBarMessage(ABM_QUERYPOS, &abd) == TRUE, "ABM_QUERYPOS failed");
    switch (info->edge) {
    case ABE_BOTTOM:
        CHECK(abd.rc.top == info->desired.top, "QUERYPOS altered top %ld -> %ld", info->desired.top, abd.rc.top);
        abd.rc.top = abd.rc.bottom - (info->desired.bottom - info->desired.top);
        break;
    case ABE_TOP:
        CHECK(abd.rc.bottom == info->desired.bottom, "QUERYPOS altered bottom %ld -> %ld", info->desired.bottom, abd.rc.bottom);
        abd.rc.bottom = abd.rc.top + (info->desired.bottom - info->desired.top);
        break;
    case ABE_RIGHT:
        CHECK(abd.rc.left == info->desired.left, "QUERYPOS altered left %ld -> %ld", info->desired.left, abd.rc.left);
        abd.rc.left = abd.rc.right - (info->desired.right - info->desired.left);
        break;
    case ABE_LEFT:
        CHECK(abd.rc.right == info->desired.right, "QUERYPOS altered right %ld -> %ld", info->desired.right, abd.rc.right);
        abd.rc.right = abd.rc.left + (info->desired.right - info->desired.left);
        break;
    }
    CHECK(SHAppBarMessage(ABM_SETPOS, &abd) == TRUE, "ABM_SETPOS failed");
    info->allocated = abd.rc;
}

static LRESULT CALLBACK appbar_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == MSG_APPBAR_TEST && wp == ABN_POSCHANGED) {
        AppBarInfo *info = (AppBarInfo *)GetWindowLongPtrA(hwnd, GWLP_USERDATA);
        if (info && info->active) {
            info->pos_changed_count++;
            if (info->pos_changed_count <= 20)
                appbar_reposition(info);
        }
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void pump_messages(void)
{
    MSG msg;
    int limit = 200;
    while (limit-- > 0 && PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
}

static void test_shell32_appbar(void)
{
    WNDCLASSEXA wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = appbar_wndproc;
    wc.lpszClassName = "WaveUAppBarTest";
    RegisterClassExA(&wc);

    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);
    if (sw <= 0) sw = 1920;
    if (sh <= 0) sh = 1080;

    /* Invalid parameter / cbSize / NULL guards */
    APPBARDATA abd;
    ZeroMemory(&abd, sizeof(abd));
    CHECK(SHAppBarMessage(ABM_NEW, NULL) == 0, "ABM_NEW(NULL)");
    CHECK(SHAppBarMessage(ABM_NEW, &abd) == 0, "ABM_NEW(cbSize=0)");
    abd.cbSize = sizeof(abd);
    CHECK(SHAppBarMessage(ABM_NEW, &abd) == 0, "ABM_NEW(hWnd=NULL)");
    CHECK(SHAppBarMessage(ABM_ACTIVATE, NULL) == 0, "ABM_ACTIVATE(NULL)");
    abd.cbSize = 4;
    CHECK(SHAppBarMessage(ABM_ACTIVATE, &abd) == 0, "ABM_ACTIVATE(cbSize=4)");
    CHECK(SHAppBarMessage(ABM_WINDOWPOSCHANGED, &abd) == 0, "ABM_WINDOWPOSCHANGED(cbSize=4)");
    CHECK(SHAppBarMessage(ABM_SETSTATE, &abd) == 0, "ABM_SETSTATE(cbSize=4)");
    abd.cbSize = sizeof(abd);
    CHECK(SHAppBarMessage(ABM_ACTIVATE, &abd) == 1, "ABM_ACTIVATE(valid)");

    /* ABM_GETTASKBARPOS preserves low 32 bits of hWnd and fills edge/rect */
    memset(&abd, 0xcc, sizeof(abd));
    abd.cbSize = sizeof(abd);
    CHECK(SHAppBarMessage(ABM_GETTASKBARPOS, &abd) == 1, "ABM_GETTASKBARPOS");
    CHECK(abd.hWnd == (HWND)(uintptr_t)0xccccccccu, "hWnd=%p", (void *)abd.hWnd);
    CHECK(abd.uEdge <= ABE_BOTTOM, "uEdge=%u", abd.uEdge);
    CHECK(abd.rc.right > abd.rc.left && abd.rc.bottom > abd.rc.top, "empty taskbar rect");

    /* Single appbar: first ABM_SETPOS shrinks work area -> notifies self once and converges */
    AppBarInfo bars[3];
    ZeroMemory(bars, sizeof(bars));
    for (int i = 0; i < 3; i++) {
        bars[i].hwnd = CreateWindowExA(WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
                                       "WaveUAppBarTest", "bar", WS_POPUP | WS_VISIBLE,
                                       0, 0, 0, 0, NULL, NULL, NULL, NULL);
        CHECK(bars[i].hwnd != NULL, "CreateWindow bar %d", i);
    }

    ZeroMemory(&abd, sizeof(abd));
    abd.cbSize = sizeof(abd);
    abd.hWnd = bars[0].hwnd;
    abd.uCallbackMessage = MSG_APPBAR_TEST;
    CHECK(SHAppBarMessage(ABM_NEW, &abd) == TRUE, "ABM_NEW bar0");
    CHECK(SHAppBarMessage(ABM_NEW, &abd) == FALSE, "ABM_NEW bar0 dup");
    pump_messages();
    CHECK(bars[0].pos_changed_count == 0, "unexpected ABN_POSCHANGED before ABM_SETPOS: %d", bars[0].pos_changed_count);

    bars[0].edge = ABE_BOTTOM;
    SetRect(&bars[0].desired, 0, sh - 15, sw, sh);
    bars[0].active = 1;
    SetWindowLongPtrA(bars[0].hwnd, GWLP_USERDATA, (LONG_PTR)&bars[0]);
    appbar_reposition(&bars[0]);
    pump_messages();
    CHECK(bars[0].pos_changed_count == 1, "expected 1 work-area ABN_POSCHANGED on bar0, got %d", bars[0].pos_changed_count);

    /* Calling ABM_SETPOS again with unchanged rect must NOT loop or notify */
    appbar_reposition(&bars[0]);
    pump_messages();
    CHECK(bars[0].pos_changed_count == 1, "unchanged ABM_SETPOS re-notified: %d", bars[0].pos_changed_count);

    /* Stack bar1 above bar0 on ABE_BOTTOM and bar2 on ABE_RIGHT */
    abd.hWnd = bars[1].hwnd;
    CHECK(SHAppBarMessage(ABM_NEW, &abd) == TRUE, "ABM_NEW bar1");
    bars[1].edge = ABE_BOTTOM;
    SetRect(&bars[1].desired, 0, sh - 10, sw, sh);
    bars[1].active = 1;
    SetWindowLongPtrA(bars[1].hwnd, GWLP_USERDATA, (LONG_PTR)&bars[1]);
    appbar_reposition(&bars[1]);
    pump_messages();

    RECT inter;
    CHECK(!IntersectRect(&inter, &bars[0].allocated, &bars[1].allocated), "bar0/bar1 overlap");
    CHECK(bars[0].allocated.bottom > bars[1].allocated.bottom, "bar0 not below bar1");
    CHECK(bars[1].pos_changed_count >= 1 && bars[1].pos_changed_count <= 4, "bar1 notify count %d", bars[1].pos_changed_count);

    abd.hWnd = bars[2].hwnd;
    CHECK(SHAppBarMessage(ABM_NEW, &abd) == TRUE, "ABM_NEW bar2");
    bars[2].edge = ABE_RIGHT;
    SetRect(&bars[2].desired, sw - 15, 0, sw, sh);
    bars[2].active = 1;
    SetWindowLongPtrA(bars[2].hwnd, GWLP_USERDATA, (LONG_PTR)&bars[2]);
    appbar_reposition(&bars[2]);
    pump_messages();
    CHECK(!IntersectRect(&inter, &bars[0].allocated, &bars[2].allocated), "bar0/bar2 overlap");
    CHECK(!IntersectRect(&inter, &bars[1].allocated, &bars[2].allocated), "bar1/bar2 overlap");
    CHECK(bars[2].allocated.bottom == bars[1].allocated.top, "bar2 bottom=%ld != bar1 top=%ld",
          bars[2].allocated.bottom, bars[1].allocated.top);

    /* Destroy bar0 without ABM_REMOVE -> bar1 drops into bar0's space & bar2 expands */
    LONG expected_bottom = bars[0].allocated.bottom;
    bars[0].active = 0;
    DestroyWindow(bars[0].hwnd);
    bars[0].hwnd = NULL;
    pump_messages();
    CHECK(bars[1].allocated.bottom == expected_bottom, "bar1 bottom=%ld expected=%ld after destroy",
          bars[1].allocated.bottom, expected_bottom);
    CHECK(bars[2].allocated.bottom == bars[1].allocated.top, "bar2 did not expand after bar0 destroy");

    /* Remove remaining bars -> work area resets cleanly so next registration notifies again */
    bars[1].active = 0;
    abd.hWnd = bars[1].hwnd;
    CHECK(SHAppBarMessage(ABM_REMOVE, &abd) == TRUE, "ABM_REMOVE bar1");
    bars[2].active = 0;
    abd.hWnd = bars[2].hwnd;
    CHECK(SHAppBarMessage(ABM_REMOVE, &abd) == TRUE, "ABM_REMOVE bar2");
    pump_messages();

    /* Re-register bar1: work-area reset ensures fresh ABN_POSCHANGED */
    bars[1].pos_changed_count = 0;
    abd.hWnd = bars[1].hwnd;
    CHECK(SHAppBarMessage(ABM_NEW, &abd) == TRUE, "ABM_NEW bar1 cycle 2");
    bars[1].active = 1;
    appbar_reposition(&bars[1]);
    pump_messages();
    CHECK(bars[1].pos_changed_count == 1, "cycle 2 expected 1 ABN_POSCHANGED, got %d", bars[1].pos_changed_count);

    bars[1].active = 0;
    SHAppBarMessage(ABM_REMOVE, &abd);
    DestroyWindow(bars[1].hwnd);
    DestroyWindow(bars[2].hwnd);
}

static void test_lz32_of_exist_fallback(void)
{
    static const struct { const char *in_a; const WCHAR *in_w; const char *exp_tail; } cases[] = {
        { "waveu_noexist.xxx",  L"waveu_noexist.xxx",  "waveu_noexist.xx_" },
        { "waveu_dotless",      L"waveu_dotless",      "waveu_dotless._" },
        { "waveu_extless.",     L"waveu_extless.",     "waveu_extless._" },
        { "_waveu_term.xxxx_",  L"_waveu_term.xxxx_",  "_waveu_term.xxxx_" },
    };
    char cwd[MAX_PATH];
    DWORD n = GetCurrentDirectoryA(MAX_PATH, cwd);
    CHECK(n > 0 && n < MAX_PATH, "GetCurrentDirectoryA failed");

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char expected[MAX_PATH];
        snprintf(expected, sizeof(expected), "%s%s%s", cwd, (n > 0 && cwd[n - 1] == '\\') ? "" : "\\", cases[i].exp_tail);

        OFSTRUCT ofs;
        memset(&ofs, 0xA5, sizeof(ofs));
        SetLastError(0xfaceabee);
        INT r = LZOpenFileA((LPSTR)cases[i].in_a, &ofs, OF_EXIST);
        CHECK(r == LZERROR_BADINHANDLE, "LZOpenFileA[%u] r=%d", (unsigned)i, r);
        CHECK(GetLastError() == ERROR_FILE_NOT_FOUND, "LZOpenFileA[%u] gle=%lu", (unsigned)i, GetLastError());
        CHECK(ofs.cBytes == 0xA5, "LZOpenFileA[%u] cBytes=%u", (unsigned)i, (unsigned)ofs.cBytes);
        CHECK(ofs.nErrCode == ERROR_FILE_NOT_FOUND, "LZOpenFileA[%u] nErrCode=%u", (unsigned)i, (unsigned)ofs.nErrCode);
        CHECK(lstrcmpA(ofs.szPathName, expected) == 0, "LZOpenFileA[%u] got '%s' want '%s'", (unsigned)i, ofs.szPathName, expected);

        memset(&ofs, 0xA5, sizeof(ofs));
        SetLastError(0xfaceabee);
        r = LZOpenFileW((LPWSTR)cases[i].in_w, &ofs, OF_EXIST);
        CHECK(r == LZERROR_BADINHANDLE, "LZOpenFileW[%u] r=%d", (unsigned)i, r);
        CHECK(GetLastError() == ERROR_FILE_NOT_FOUND, "LZOpenFileW[%u] gle=%lu", (unsigned)i, GetLastError());
        CHECK(ofs.cBytes == 0xA5, "LZOpenFileW[%u] cBytes=%u", (unsigned)i, (unsigned)ofs.cBytes);
        CHECK(ofs.nErrCode == ERROR_FILE_NOT_FOUND, "LZOpenFileW[%u] nErrCode=%u", (unsigned)i, (unsigned)ofs.nErrCode);
        CHECK(lstrcmpA(ofs.szPathName, expected) == 0, "LZOpenFileW[%u] got '%s' want '%s'", (unsigned)i, ofs.szPathName, expected);
    }
}

static DWORD run_cmd_capture(const char *args, DWORD *out_len, DWORD *err_len)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE out_r = NULL, out_w = NULL, err_r = NULL, err_w = NULL;
    CreatePipe(&out_r, &out_w, &sa, 0);
    CreatePipe(&err_r, &err_w, &sa, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = out_w;
    si.hStdError = err_w;
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));

    char cmd[256];
    snprintf(cmd, sizeof(cmd), "cmd.exe /d /c %s", args);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(out_w);
    CloseHandle(err_w);
    CHECK(ok, "CreateProcessA(%s) failed %lu", cmd, GetLastError());
    DWORD o = 0, e = 0, got;
    char buf[512];
    if (ok) {
        while (ReadFile(out_r, buf, sizeof(buf), &got, NULL) && got) o += got;
        while (ReadFile(err_r, buf, sizeof(buf), &got, NULL) && got) e += got;
        WaitForSingleObject(pi.hProcess, 10000);
        DWORD ec = 999;
        GetExitCodeProcess(pi.hProcess, &ec);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        CloseHandle(out_r);
        CloseHandle(err_r);
        *out_len = o;
        *err_len = e;
        return ec;
    }
    CloseHandle(out_r);
    CloseHandle(err_r);
    *out_len = 0;
    *err_len = 0;
    return 999;
}

static void test_cmd_dir_switches(void)
{
    DWORD out_len = 0, err_len = 0;
    DWORD ec = run_cmd_capture("dir /*", &out_len, &err_len);
    CHECK(ec == 1, "dir /* exit=%lu", ec);
    CHECK(out_len == 0 && err_len > 0, "dir /* out=%lu err=%lu", out_len, err_len);

    ec = run_cmd_capture("dir /?", &out_len, &err_len);
    CHECK(ec == 1, "dir /? exit=%lu", ec);
    CHECK(out_len > 0 && err_len == 0, "dir /? out=%lu err=%lu", out_len, err_len);
}

static void test_wbemprox_parity(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", hr);
    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc, "CoCreateInstance WbemLocator hr=%#lx", hr);
    if (!loc) { CoUninitialize(); return; }

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc, "ConnectServer hr=%#lx", hr);
    if (!svc) { IWbemLocator_Release(loc); CoUninitialize(); return; }

    BSTR wql = SysAllocString(L"WQL");

    /* Win32_WinSAT types */
    BSTR q = SysAllocString(L"SELECT * FROM Win32_WinSAT");
    IEnumWbemClassObject *enm = NULL;
    hr = IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &enm);
    SysFreeString(q);
    CHECK(hr == S_OK && enm, "Win32_WinSAT query hr=%#lx", hr);
    if (enm) {
        IWbemClassObject *obj = NULL;
        ULONG cnt = 0;
        hr = IEnumWbemClassObject_Next(enm, 5000, 1, &obj, &cnt);
        CHECK(hr == S_OK && cnt == 1 && obj, "Win32_WinSAT Next hr=%#lx cnt=%lu", hr, cnt);
        if (obj) {
            VARIANT v; CIMTYPE ct = 0;
            VariantInit(&v);
            hr = IWbemClassObject_Get(obj, L"CPUScore", 0, &v, &ct, NULL);
            CHECK(hr == S_OK && V_VT(&v) == VT_R4 && ct == CIM_REAL32, "CPUScore hr=%#lx vt=%u ct=%ld", hr, V_VT(&v), ct);
            VariantClear(&v);
            hr = IWbemClassObject_Get(obj, L"WinSATAssessmentState", 0, &v, &ct, NULL);
            CHECK(hr == S_OK && V_VT(&v) == VT_I4 && ct == CIM_UINT32, "WinSATAssessmentState hr=%#lx vt=%u ct=%ld", hr, V_VT(&v), ct);
            VariantClear(&v);
            IWbemClassObject_Release(obj);
        }
        IEnumWbemClassObject_Release(enm);
    }

    /* WQL LIKE wildcards against own process caption */
    q = SysAllocString(L"SELECT Caption FROM Win32_Process WHERE Caption LIKE '%wave_u_conf_shell_cmd_1439.e_e'");
    enm = NULL;
    hr = IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &enm);
    SysFreeString(q);
    CHECK(hr == S_OK && enm, "LIKE self query hr=%#lx", hr);
    if (enm) {
        IWbemClassObject *obj = NULL;
        ULONG cnt = 0;
        hr = IEnumWbemClassObject_Next(enm, 5000, 1, &obj, &cnt);
        CHECK(hr == S_OK && cnt == 1 && obj, "LIKE self Next hr=%#lx cnt=%lu", hr, cnt);
        if (obj) IWbemClassObject_Release(obj);
        IEnumWbemClassObject_Release(enm);
    }

    /* Unescaped backslash in WQL LIKE string -> WBEM_E_INVALID_QUERY */
    q = SysAllocString(L"SELECT * FROM Win32_NetworkAdapter WHERE PNPDeviceID LIKE \"PCI\\%\"");
    enm = NULL;
    hr = IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &enm);
    SysFreeString(q);
    CHECK(hr == (HRESULT)WBEM_E_INVALID_QUERY, "unescaped LIKE backslash hr=%#lx", hr);
    if (enm) IEnumWbemClassObject_Release(enm);

    /* GetObject whitespace around '=' -> WBEM_E_INVALID_OBJECT_PATH; without spaces -> S_OK */
    IWbemClassObject *disk = NULL;
    BSTR bad_path = SysAllocString(L"Win32_LogicalDisk = \"C:\"");
    hr = IWbemServices_GetObject(svc, bad_path, 0, NULL, &disk, NULL);
    SysFreeString(bad_path);
    CHECK(hr == (HRESULT)WBEM_E_INVALID_OBJECT_PATH, "GetObject spaces hr=%#lx", hr);
    if (disk) { IWbemClassObject_Release(disk); disk = NULL; }

    BSTR good_path = SysAllocString(L"Win32_LogicalDisk=\"C:\"");
    hr = IWbemServices_GetObject(svc, good_path, 0, NULL, &disk, NULL);
    SysFreeString(good_path);
    CHECK(hr == S_OK && disk, "GetObject exact hr=%#lx", hr);
    if (disk) IWbemClassObject_Release(disk);

    SysFreeString(wql);
    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
    CoUninitialize();
}

static void test_winhttp_offline_error_parity(void)
{
    HINTERNET ses = WinHttpOpen(L"wave-u-test", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen failed %lu", GetLastError());
    if (!ses) return;

    HINTERNET con = WinHttpConnect(ses, L"nonexistent.waveu.invalid", INTERNET_DEFAULT_HTTPS_PORT, 0);
    CHECK(con != NULL, "WinHttpConnect failed %lu", GetLastError());
    if (con) {
        HINTERNET req = WinHttpOpenRequest(con, L"GET", L"/", NULL, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        CHECK(req != NULL, "WinHttpOpenRequest failed %lu", GetLastError());
        if (req) {
            SetLastError(0xdeadbeef);
            BOOL ok = WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, NULL, 0, 0, 0);
            DWORD err = GetLastError();
            CHECK(!ok && err == ERROR_WINHTTP_NAME_NOT_RESOLVED,
                  "expected NAME_NOT_RESOLVED (12007), ok=%d err=%lu", ok, err);

            void *chain = (void *)(uintptr_t)0xdeadbeef;
            DWORD sz = sizeof(chain);
            SetLastError(0xdeadbeef);
            ok = WinHttpQueryOption(req, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, &chain, &sz);
            err = GetLastError();
            CHECK(!ok && err == ERROR_WINHTTP_INCORRECT_HANDLE_STATE && chain == NULL,
                  "cert chain query ok=%d err=%lu chain=%p", ok, err, chain);
            WinHttpCloseHandle(req);
        }
        WinHttpCloseHandle(con);
    }
    WinHttpCloseHandle(ses);
}

int main(void)
{
    test_shell32_appbar();
    test_lz32_of_exist_fallback();
    test_cmd_dir_switches();
    test_wbemprox_parity();
    test_winhttp_offline_error_parity();

    if (fails) {
        printf("TEST_WAVE_U_CONF_SHELL_CMD_1439 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_WAVE_U_CONF_SHELL_CMD_1439 OK\n");
    return 0;
}
