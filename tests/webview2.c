/* Microsoft Edge WebView2 through Microsoft's WebView2Loader.dll (from the WebView2 SDK, next to the
 * program) on the installed Evergreen runtime (tests/webview2_native.sh installs it):
 *   webview2.exe probe     GetAvailableCoreWebView2BrowserVersionString: prints "WEBVIEW2 VERSION <v>" or
 *                          "WEBVIEW2 NONE 0x<hr>"; with no runtime the loader must say
 *                          HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), as on Windows
 *   webview2.exe key [sub] opens HKLM\Software\Microsoft\EdgeUpdate\ClientState\{F3017226-...}[\sub] as WebView2Loader
 *                          does and prints "KEY <error>" (tests/redist_webview2.sh: the open starts the runtime's install)
 *   webview2.exe           a window, CreateCoreWebView2EnvironmentWithOptions, a controller on the window,
 *                          Navigate to a data: URL whose script sets the title, ExecuteScript on
 *                          NavigationCompleted, the JSON result back; the start-up times on the way.
 *                          Prints WEBVIEW2 OK.
 *   webview2.exe show <ms> the same with a page of one solid colour (#00c080, a small black square moving on it:
 *                          frames all the time) that stays on screen <ms> after the
 *                          script result ("WEBVIEW2 SHOWN": the runner takes a compositor screenshot then)
 * The interfaces are declared here by their vtable slots (WebView2.h of SDK 1.0.4370.26: the slot
 * numbers below were checked against it); only the methods the test calls have prototypes. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef struct Unk { void **vt; } Unk;
#define VCALL(o, slot, type, ...) ((type)((Unk *)(o))->vt[slot])((void *)(o), ##__VA_ARGS__)
typedef HRESULT (WINAPI *create_env_t)(const WCHAR *, const WCHAR *, void *, void *);
typedef HRESULT (WINAPI *version_t)(const WCHAR *, WCHAR **);
/* slots: ICoreWebView2Environment 3 CreateCoreWebView2Controller, 5 get_BrowserVersionString;
 * ICoreWebView2Controller 6 put_Bounds, 24 Close, 25 get_CoreWebView2;
 * ICoreWebView2 5 Navigate, 15 add_NavigationCompleted, 25 add_ProcessFailed, 29 ExecuteScript, 37 get_BrowserProcessId;
 * ICoreWebView2NavigationCompletedEventArgs 3 get_IsSuccess, 4 get_WebErrorStatus */
enum { ENV_CREATE_CONTROLLER = 3, ENV_VERSION = 5, CTL_PUT_BOUNDS = 6, CTL_CLOSE = 24, CTL_GET_WEBVIEW = 25,
       WV_NAVIGATE = 5, WV_ADD_NAVCOMPLETED = 15, WV_ADD_PROCESSFAILED = 25, WV_EXECUTE = 29, WV_PID = 37,
       NAV_IS_SUCCESS = 3, NAV_ERROR_STATUS = 4, FAILED_KIND = 3 };

static const GUID IID_IUnknown_ = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID IID_EnvCompleted = { 0x4e8a3389, 0xc9d8, 0x4bd2, { 0xb6, 0xb5, 0x12, 0x4f, 0xee, 0x6c, 0xc1, 0x4d } };
static const GUID IID_CtlCompleted = { 0x6c4819f3, 0xc9b7, 0x4260, { 0x81, 0x27, 0xc9, 0xf5, 0xbd, 0xe7, 0xf6, 0x8c } };
static const GUID IID_ScriptCompleted = { 0x49511172, 0xcc67, 0x4bca, { 0x99, 0x23, 0x13, 0x71, 0x12, 0xf4, 0xc4, 0xcc } };
static const GUID IID_NavCompleted = { 0xd33a35bf, 0x1c49, 0x4f98, { 0x93, 0xab, 0x00, 0x6e, 0x05, 0x33, 0xfe, 0x1c } };
static const GUID IID_ProcFailed = { 0x79e0aea4, 0x990b, 0x42d9, { 0xaa, 0x1d, 0x0f, 0xcc, 0x2e, 0x5b, 0xc7, 0xf1 } };

static HWND win;
static void *env, *ctl, *wv;
static LARGE_INTEGER t0, freq;
static int done;
static WCHAR result[256];
static int hold_ms;   /* show mode */
static double ms(void) { LARGE_INTEGER t; QueryPerformanceCounter(&t); return (t.QuadPart - t0.QuadPart) * 1000.0 / freq.QuadPart; }

/* a handler: one object per interface, statically allocated, Invoke given by the instance */
typedef struct Handler { void **vt; const GUID *iid; } Handler;
static HRESULT WINAPI h_qi(Handler *h, const GUID *iid, void **out)
{
    if (!memcmp(iid, &IID_IUnknown_, sizeof *iid) || !memcmp(iid, h->iid, sizeof *iid)) { *out = h; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI h_ref(Handler *h) { return 1; }

static void finish(void) { done = 1; PostMessageW(win, WM_CLOSE, 0, 0); }

static HRESULT WINAPI script_done(Handler *h, HRESULT hr, const WCHAR *json)
{
    printf("script result after %.0f ms: hr 0x%08lx %ls\n", ms(), hr, json ? json : L"(null)");
    CHECK(hr == S_OK);
    if (json) lstrcpynW(result, json, 256);
    if (hold_ms) { printf("WEBVIEW2 SHOWN\n"); SetTimer(win, 2, (UINT)hold_ms, NULL); return S_OK; }
    finish();
    return S_OK;
}
static void *script_vt[] = { h_qi, h_ref, h_ref, script_done };
static Handler script_h = { script_vt, &IID_ScriptCompleted };

static HRESULT WINAPI nav_done(Handler *h, void *sender, void *args)
{
    BOOL ok = FALSE; int status = -1;
    VCALL(args, NAV_IS_SUCCESS, HRESULT (WINAPI *)(void *, BOOL *), &ok);
    VCALL(args, NAV_ERROR_STATUS, HRESULT (WINAPI *)(void *, int *), &status);
    printf("navigation completed after %.0f ms: success %d, web error status %d\n", ms(), ok, status);
    CHECK(ok);
    HRESULT hr = VCALL(wv, WV_EXECUTE, HRESULT (WINAPI *)(void *, const WCHAR *, void *), L"document.title + ':' + (6 * 7)", &script_h);
    CHECK(hr == S_OK);
    if (hr != S_OK) finish();
    return S_OK;
}
static void *nav_vt[] = { h_qi, h_ref, h_ref, nav_done };
static Handler nav_h = { nav_vt, &IID_NavCompleted };

static HRESULT WINAPI proc_failed(Handler *h, void *sender, void *args)
{
    int kind = -1;
    VCALL(args, FAILED_KIND, HRESULT (WINAPI *)(void *, int *), &kind);
    printf("FAIL: browser process failed after %.0f ms (kind %d)\n", ms(), kind);
    fails++;
    finish();
    return S_OK;
}
static void *failed_vt[] = { h_qi, h_ref, h_ref, proc_failed };
static Handler failed_h = { failed_vt, &IID_ProcFailed };

static HRESULT WINAPI ctl_done(Handler *h, HRESULT hr, void *c)
{
    printf("controller after %.0f ms: hr 0x%08lx\n", ms(), hr);
    CHECK(hr == S_OK && c);
    if (hr != S_OK || !c) { finish(); return S_OK; }
    ctl = c;
    VCALL(ctl, 1, ULONG (WINAPI *)(void *));   /* AddRef: the handler's argument is borrowed */
    RECT r; GetClientRect(win, &r);
    VCALL(ctl, CTL_PUT_BOUNDS, HRESULT (WINAPI *)(void *, RECT), r);
    CHECK(VCALL(ctl, CTL_GET_WEBVIEW, HRESULT (WINAPI *)(void *, void **), &wv) == S_OK && wv);
    if (!wv) { finish(); return S_OK; }
    UINT32 pid = 0;
    VCALL(wv, WV_PID, HRESULT (WINAPI *)(void *, UINT32 *), &pid);
    printf("browser process %u\n", pid);
    CHECK(pid != 0);
    INT64 tok;
    CHECK(VCALL(wv, WV_ADD_NAVCOMPLETED, HRESULT (WINAPI *)(void *, void *, INT64 *), &nav_h, &tok) == S_OK);
    CHECK(VCALL(wv, WV_ADD_PROCESSFAILED, HRESULT (WINAPI *)(void *, void *, INT64 *), &failed_h, &tok) == S_OK);
    hr = VCALL(wv, WV_NAVIGATE, HRESULT (WINAPI *)(void *, const WCHAR *), hold_ms ? L"data:text/html,<html><head><title>wv2</title><style>@keyframes a{to{margin-left:200px}}</style></head>"
                                                                                    L"<body style='margin:0;background:%2300c080'><div style='width:20px;height:20px;background:%23000;animation:a 1s infinite alternate'></div></body></html>"
                                                                                  : L"data:text/html,<title>wv2</title><p id=x>Titania</p>");
    CHECK(hr == S_OK);
    if (hr != S_OK) finish();
    return S_OK;
}
static void *ctl_vt[] = { h_qi, h_ref, h_ref, ctl_done };
static Handler ctl_h = { ctl_vt, &IID_CtlCompleted };

static HRESULT WINAPI env_done(Handler *h, HRESULT hr, void *e)
{
    printf("environment after %.0f ms: hr 0x%08lx\n", ms(), hr);
    CHECK(hr == S_OK && e);
    if (hr != S_OK || !e) { finish(); return S_OK; }
    env = e;
    VCALL(env, 1, ULONG (WINAPI *)(void *));
    WCHAR *v = NULL;
    if (VCALL(env, ENV_VERSION, HRESULT (WINAPI *)(void *, WCHAR **), &v) == S_OK && v) { printf("browser version %ls\n", v); CoTaskMemFree(v); }
    hr = VCALL(env, ENV_CREATE_CONTROLLER, HRESULT (WINAPI *)(void *, HWND, void *), win, &ctl_h);
    CHECK(hr == S_OK);
    if (hr != S_OK) finish();
    return S_OK;
}
static void *env_vt[] = { h_qi, h_ref, h_ref, env_done };
static Handler env_h = { env_vt, &IID_EnvCompleted };

static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_TIMER && w == 2) { KillTimer(h, 2); finish(); return 0; }   /* show mode: shown long enough */
    if (m == WM_TIMER) { printf("FAIL: no result after %.0f ms\n", ms()); fails++; DestroyWindow(h); return 0; }
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, w, l);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "key")) {
        WCHAR k[300] = L"SOFTWARE\\Microsoft\\EdgeUpdate\\ClientState\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
        if (argc > 2) { wcscat(k, L"\\"); MultiByteToWideChar(CP_ACP, 0, argv[2], -1, k + wcslen(k), 64); }
        HKEY h = NULL;
        LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, k, 0, KEY_READ | KEY_WOW64_32KEY, &h);
        if (!r) RegCloseKey(h);
        printf("KEY %ld\n", r);
        return 0;
    }
    QueryPerformanceFrequency(&freq); QueryPerformanceCounter(&t0);
    if (argc > 2 && !strcmp(argv[1], "show")) hold_ms = atoi(argv[2]);
    HMODULE lib = LoadLibraryW(L"WebView2Loader.dll");
    if (!lib) { printf("WEBVIEW2 SKIP: no WebView2Loader.dll next to the program (error %lu)\n", GetLastError()); return 0; }
    create_env_t create = (create_env_t)GetProcAddress(lib, "CreateCoreWebView2EnvironmentWithOptions");
    version_t version = (version_t)GetProcAddress(lib, "GetAvailableCoreWebView2BrowserVersionString");
    CHECK(create && version);
    if (!create || !version) return 1;

    WCHAR *v = NULL;
    HRESULT hr = version(NULL, &v);
    if (argc > 1 && !strcmp(argv[1], "probe")) {
        if (hr == S_OK && v) printf("WEBVIEW2 VERSION %ls\n", v);
        else printf("WEBVIEW2 NONE 0x%08lx\n", hr);
        return 0;
    }
    CHECK(hr == S_OK && v);
    if (v) { printf("installed runtime %ls\n", v); CoTaskMemFree(v); }
    /* a browser folder that does not exist: the loader fails at once, the handler is not called */
    WCHAR tmp[MAX_PATH], nodir[MAX_PATH], udf[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(nodir, MAX_PATH, L"%lsno-such-webview2-folder", tmp);
    hr = create(nodir, NULL, NULL, &env_h);
    printf("missing browser folder: 0x%08lx\n", hr);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    CHECK(env == NULL);
    hr = create(NULL, NULL, NULL, NULL);
    CHECK(hr == E_POINTER);

    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK);
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = wndproc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"wv2test";
    RegisterClassW(&wc);
    win = CreateWindowW(L"wv2test", L"WebView2 test", WS_OVERLAPPEDWINDOW, 0, 0, hold_ms ? 800 : 640, hold_ms ? 600 : 480, NULL, NULL, wc.hInstance, NULL);
    CHECK(win != NULL);
    ShowWindow(win, SW_SHOW);
    SetTimer(win, 1, 90000, NULL);
    swprintf(udf, MAX_PATH, L"%lswebview2-test-udf", tmp);
    if (GetEnvironmentVariableW(L"TT_WEBVIEW2_UDF", udf, MAX_PATH) - 1 >= MAX_PATH - 1) swprintf(udf, MAX_PATH, L"%lswebview2-test-udf", tmp);   /* tests/webview2_sandbox.sh */
    QueryPerformanceCounter(&t0);
    hr = create(NULL, udf, NULL, &env_h);
    printf("CreateCoreWebView2EnvironmentWithOptions: 0x%08lx\n", hr);
    CHECK(hr == S_OK);
    MSG msg;
    if (hr == S_OK) while (GetMessageW(&msg, NULL, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    double total = ms();
    CHECK(done);
    CHECK(!wcscmp(result, L"\"wv2:42\""));
    if (ctl) { VCALL(ctl, CTL_CLOSE, HRESULT (WINAPI *)(void *)); VCALL(ctl, 2, ULONG (WINAPI *)(void *)); }
    if (env) VCALL(env, 2, ULONG (WINAPI *)(void *));
    printf("start-up to script result: %.0f ms\n", total);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("WEBVIEW2 OK\n");
    return 0;
}
