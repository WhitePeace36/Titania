/*
 * Regression test for w1440-sib-cxa-api-direct4:
 * Exercises hot paths across all 11 files converted from uncached tt_builtin_lookup /
 * guarded statics to per-call-site compile-time-literal-enforced tt_cached_builtin slots:
 *   1. kernel32_ext.cpp  (Get/SetProcessPreferredUILanguages, GetProcessInformation, GetAppContainerRegistryLocation)
 *   2. winhttp.cpp       (WinHttpOpen, WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT, WinHttpGetDefaultProxyConfiguration)
 *   3. process_env.cpp   (SetCurrentDirectoryW / GetCurrentDirectoryW PEB CWD reopen)
 *   4. misc.cpp          (_beginthreadex, _beginthread, CoAddRefServerProcess / CoReleaseServerProcess)
 *   5. mftransform.cpp   (MFTEnumEx, MFTGetInfo, ColorConvertDMO IPropertyStore tear-off)
 *   6. mfsinks.cpp       (MFCreateVideoRenderer, MFCreateAudioRenderer)
 *   7. debugapi.cpp      (IsDebuggerPresent, CheckRemoteDebuggerPresent, ntdll debug exports)
 *   8. ws2_32_ws1.cpp    (WSASetBlockingHook default hook, WSASendDisconnect/WSARecvDisconnect, wsock32 WsControl)
 *   9. winmm_mci.cpp     (MCI waveaudio open/capability/close + mciGetCreatorTask)
 *  10. user32_events.cpp (DefWindowProcW/A WM_CTLCOLOR*, WM_PAINT, WM_SETCURSOR)
 *  11. quartz.cpp        (FilterGraph IFilterMapper2 ensure_mapper + AddSourceFilter registry detection)
 * Plus a multi-threaded burst verifying concurrent lock-free cached-slot initialization and reuse.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <mmsystem.h>
#include <objbase.h>
#include <process.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

/* 1. kernel32_ext.cpp */
static void test_kernel32_ext(void)
{
    typedef BOOL (WINAPI *get_ui_t)(DWORD, PULONG, WCHAR *, PULONG);
    typedef BOOL (WINAPI *set_ui_t)(DWORD, PCWSTR, PULONG);
    typedef BOOL (WINAPI *gpi_t)(HANDLE, int, void *, DWORD);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    get_ui_t get_ui = (get_ui_t)GetProcAddress(k32, "GetProcessPreferredUILanguages");
    set_ui_t set_ui = (set_ui_t)GetProcAddress(k32, "SetProcessPreferredUILanguages");
    gpi_t gpi = (gpi_t)GetProcAddress(k32, "GetProcessInformation");
    CHECK(get_ui != NULL && set_ui != NULL && gpi != NULL, "kernel32_ext exports missing");

    for (int i = 0; i < 4; i++) {
        ULONG num = 0, len = 0;
        if (set_ui) {
            BOOL ok = set_ui(0x0008 /* MUI_LANGUAGE_NAME */, L"en-US\0", &num);
            CHECK(ok, "SetProcessPreferredUILanguages iter %d failed err=%lu", i, GetLastError());
        }
        if (get_ui) {
            WCHAR buf[64] = {0};
            len = 64;
            BOOL ok = get_ui(0x0008, &num, buf, &len);
            CHECK(ok && num >= 1, "GetProcessPreferredUILanguages iter %d failed ok=%d num=%lu err=%lu",
                  i, ok, num, GetLastError());
        }
        if (gpi) {
            ULONG prio = 0;
            BOOL ok = gpi(GetCurrentProcess(), 0 /* ProcessMemoryPriority */, &prio, sizeof(prio));
            CHECK(ok, "GetProcessInformation(ProcessMemoryPriority) iter %d failed err=%lu", i, GetLastError());
        }
    }
    if (set_ui) set_ui(0, NULL, NULL);

    HMODULE ue = LoadLibraryA("userenv.dll");
    if (ue) {
        typedef HRESULT (WINAPI *gacrl_t)(DWORD, HKEY *);
        gacrl_t gacrl = (gacrl_t)GetProcAddress(ue, "GetAppContainerRegistryLocation");
        if (gacrl) {
            for (int i = 0; i < 2; i++) {
                HKEY hk = NULL;
                HRESULT hr = gacrl(KEY_READ, &hk);
                CHECK(SUCCEEDED(hr) && hk != NULL, "GetAppContainerRegistryLocation iter %d hr=0x%08lx", i, (unsigned long)hr);
                if (hk) RegCloseKey(hk);
            }
        }
        FreeLibrary(ue);
    }
}

/* 2. winhttp.cpp */
static void test_winhttp(void)
{
    for (int i = 0; i < 4; i++) {
        HINTERNET h = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        CHECK(h != NULL, "WinHttpOpen iter %d failed err=%lu", i, GetLastError());
        if (!h) continue;

        HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev1 && ev2, "CreateEventW failed");
        if (ev1 && ev2) {
            /* Set twice to exercise old unload_event CloseHandle path in WinHttpSetOption + ~whandle */
            BOOL ok1 = WinHttpSetOption(h, 99 /* WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT */, &ev1, sizeof(ev1));
            BOOL ok2 = WinHttpSetOption(h, 99 /* WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT */, &ev2, sizeof(ev2));
            CHECK(ok1 && ok2, "WinHttpSetOption(UNLOAD_NOTIFY_EVENT) failed ok1=%d ok2=%d err=%lu",
                  ok1, ok2, GetLastError());
        }
        WINHTTP_PROXY_INFO pi;
        memset(&pi, 0, sizeof(pi));
        BOOL gp = WinHttpGetDefaultProxyConfiguration(&pi);
        CHECK(gp, "WinHttpGetDefaultProxyConfiguration iter %d failed err=%lu", i, GetLastError());
        if (pi.lpszProxy) GlobalFree(pi.lpszProxy);
        if (pi.lpszProxyBypass) GlobalFree(pi.lpszProxyBypass);

        CHECK(WinHttpCloseHandle(h), "WinHttpCloseHandle failed");
        if (ev2) {
            DWORD w = WaitForSingleObject(ev2, 2000);
            CHECK(w == WAIT_OBJECT_0, "WinHTTP unload event not signaled (w=%lu)", w);
        }
        if (ev1) CloseHandle(ev1);
        if (ev2) CloseHandle(ev2);
    }
}

/* 3. process_env.cpp */
static void test_process_env(void)
{
    WCHAR orig[MAX_PATH] = {0}, tmp[MAX_PATH] = {0}, cur[MAX_PATH] = {0};
    DWORD n1 = GetCurrentDirectoryW(MAX_PATH, orig);
    DWORD n2 = GetTempPathW(MAX_PATH, tmp);
    CHECK(n1 > 0 && n2 > 0, "GetCurrentDirectoryW/GetTempPathW failed");
    for (int i = 0; i < 4; i++) {
        CHECK(SetCurrentDirectoryW(tmp), "SetCurrentDirectoryW(tmp) iter %d failed err=%lu", i, GetLastError());
        CHECK(GetCurrentDirectoryW(MAX_PATH, cur) > 0, "GetCurrentDirectoryW failed");
        CHECK(SetCurrentDirectoryW(orig), "SetCurrentDirectoryW(orig) iter %d failed err=%lu", i, GetLastError());
    }
}

/* 4. misc.cpp */
static unsigned __stdcall crt_worker_ex(void *arg)
{
    LONG *cnt = (LONG *)arg;
    InterlockedIncrement(cnt);
    _endthreadex(42);
    return 0;
}

static void __cdecl crt_worker_plain(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    SetEvent(ev);
    _endthread();
}

static void test_misc(void)
{
    LONG cnt = 0;
    for (int i = 0; i < 6; i++) {
        uintptr_t th = _beginthreadex(NULL, 0, crt_worker_ex, &cnt, 0, NULL);
        CHECK(th != 0, "_beginthreadex iter %d failed", i);
        if (th) {
            CHECK(WaitForSingleObject((HANDLE)th, 5000) == WAIT_OBJECT_0, "_beginthreadex wait failed");
            DWORD code = 0;
            GetExitCodeThread((HANDLE)th, &code);
            CHECK(code == 42, "_endthreadex exit code=%lu expected 42", code);
            CloseHandle((HANDLE)th);
        }
    }
    CHECK(cnt == 6, "crt_worker_ex count=%ld expected 6", cnt);

    for (int i = 0; i < 4; i++) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        uintptr_t th = _beginthread(crt_worker_plain, 0, ev);
        CHECK(th != (uintptr_t)-1, "_beginthread iter %d failed", i);
        CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "_beginthread wait failed");
        CloseHandle(ev);
    }

    /* CoAddRefServerProcess / CoReleaseServerProcess (exercises CoSuspendClassObjects on 0) */
    ULONG r1 = CoAddRefServerProcess();
    ULONG r2 = CoReleaseServerProcess();
    CHECK(r1 >= 1 && r2 == r1 - 1, "CoAddRef/ReleaseServerProcess r1=%lu r2=%lu", r1, r2);
}

/* 5. mftransform.cpp + 6. mfsinks.cpp */
static void test_mf(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    CHECK(mfplat != NULL, "LoadLibraryA(mfplat.dll) failed");
    if (!mfplat) return;

    typedef HRESULT (WINAPI *mf_startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shutdown_t)(void);
    typedef HRESULT (WINAPI *mft_enum_ex_t)(GUID, UINT32, const void *, const void *, void ***, UINT32 *);
    typedef HRESULT (WINAPI *mft_get_info_t)(GUID, LPWSTR *, void **, UINT32 *, void **, UINT32 *, void **);
    mf_startup_t fn_start = (mf_startup_t)GetProcAddress(mfplat, "MFStartup");
    mf_shutdown_t fn_shut = (mf_shutdown_t)GetProcAddress(mfplat, "MFShutdown");
    mft_enum_ex_t fn_enum = (mft_enum_ex_t)GetProcAddress(mfplat, "MFTEnumEx");
    mft_get_info_t fn_info = (mft_get_info_t)GetProcAddress(mfplat, "MFTGetInfo");
    CHECK(fn_start && fn_shut && fn_enum && fn_info, "mfplat exports missing");
    if (!fn_start || !fn_shut) { FreeLibrary(mfplat); return; }

    HRESULT hr = fn_start(0x00020070u /* MF_VERSION */, 0);
    CHECK(SUCCEEDED(hr), "MFStartup failed hr=0x%08lx", (unsigned long)hr);

    /* MFT_CATEGORY_VIDEO_PROCESSOR */
    static const GUID kCatVP = { 0x302ea3fc, 0xaa5f, 0x47f9, { 0x9f, 0x7a, 0xc2, 0x18, 0x8b, 0xb1, 0x63, 0x02 } };
    /* CLSID_CColorConvertDMO */
    static const GUID kCLSID_ColorConv = { 0x98230571, 0x0087, 0x4204, { 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3 } };
    static const GUID kIID_IPropertyStore = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };

    for (int i = 0; i < 3; i++) {
        void **acts = NULL;
        UINT32 count = 0;
        hr = fn_enum(kCatVP, 0x00000001u /* MFT_ENUM_FLAG_SYNCMFT */, NULL, NULL, &acts, &count);
        CHECK(SUCCEEDED(hr), "MFTEnumEx iter %d failed hr=0x%08lx", i, (unsigned long)hr);
        if (acts) {
            for (UINT32 j = 0; j < count; j++) {
                if (acts[j]) ((IUnknown *)acts[j])->lpVtbl->Release((IUnknown *)acts[j]);
            }
            CoTaskMemFree(acts);
        }

        LPWSTR name = NULL;
        hr = fn_info(kCLSID_ColorConv, &name, NULL, NULL, NULL, NULL, NULL);
        if (SUCCEEDED(hr) && name) CoTaskMemFree(name);
    }

    /* Exercise Transform::PropStoreTearOff::ensure_store (PSCreateMemoryPropertyStore) */
    IUnknown *cc = NULL;
    hr = CoCreateInstance(&kCLSID_ColorConv, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&cc);
    if (SUCCEEDED(hr) && cc) {
        typedef struct IPropStoreVtbl_ {
            HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetCount)(void *, DWORD *);
        } IPropStoreVtbl_;
        typedef struct IPropStore_ { const IPropStoreVtbl_ *lpVtbl; } IPropStore_;
        IPropStore_ *ps = NULL;
        if (SUCCEEDED(cc->lpVtbl->QueryInterface(cc, &kIID_IPropertyStore, (void **)&ps)) && ps) {
            for (int i = 0; i < 3; i++) {
                DWORD cprops = 0xdeadbeefu;
                HRESULT phr = ps->lpVtbl->GetCount(ps, &cprops);
                CHECK(SUCCEEDED(phr) && cprops != 0xdeadbeefu, "MFT IPropertyStore::GetCount iter %d hr=0x%08lx",
                      i, (unsigned long)phr);
            }
            ps->lpVtbl->Release(ps);
        }
        cc->lpVtbl->Release(cc);
    }

    /* 6. mfsinks.cpp: MFCreateVideoRenderer / MFCreateAudioRenderer */
    HMODULE mf = LoadLibraryA("mf.dll");
    if (mf) {
        typedef HRESULT (WINAPI *create_sink_t)(void *, void **);
        create_sink_t fn_vr = (create_sink_t)GetProcAddress(mf, "MFCreateVideoRenderer");
        create_sink_t fn_ar = (create_sink_t)GetProcAddress(mf, "MFCreateAudioRenderer");
        static const GUID kIID_IMFMediaSink = { 0x6ef2a660, 0x47c0, 0x4666, { 0xb1, 0x3d, 0xcb, 0xb7, 0x17, 0xf2, 0xfa, 0x2c } };
        if (fn_vr) {
            for (int i = 0; i < 2; i++) {
                IUnknown *sink = NULL;
                hr = fn_vr((void *)&kIID_IMFMediaSink, (void **)&sink);
                CHECK(SUCCEEDED(hr) && sink != NULL, "MFCreateVideoRenderer iter %d hr=0x%08lx", i, (unsigned long)hr);
                if (sink) sink->lpVtbl->Release(sink);
            }
        }
        if (fn_ar) {
            for (int i = 0; i < 2; i++) {
                IUnknown *sink = NULL;
                hr = fn_ar(NULL, (void **)&sink);
                if (SUCCEEDED(hr) && sink) sink->lpVtbl->Release(sink);
            }
        }
        FreeLibrary(mf);
    }

    fn_shut();
    FreeLibrary(mfplat);
}

/* 7. debugapi.cpp */
static void test_debugapi(void)
{
    BOOL remote = TRUE;
    CHECK(CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && !remote,
          "CheckRemoteDebuggerPresent unexpected remote=%d", remote);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll missing");
    if (nt) {
        CHECK(GetProcAddress(nt, "DbgBreakPoint") != NULL, "DbgBreakPoint missing");
        CHECK(GetProcAddress(nt, "DbgUiRemoteBreakin") != NULL, "DbgUiRemoteBreakin missing");
    }
}

/* 8. ws2_32_ws1.cpp */
static BOOL CALLBACK dummy_blocking_hook(void) { return FALSE; }

static void test_ws2_32_ws1(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(1, 1), &wd) == 0, "WSAStartup(1.1) failed");

    /* WSASetBlockingHook returns tt_default_blocking_hook; invoke it twice to exercise cached PeekMessageA */
    typedef FARPROC (WINAPI *set_bh_t)(FARPROC);
    typedef BOOL (WINAPI *unhook_t)(void);
    HMODULE ws = GetModuleHandleA("ws2_32.dll");
    set_bh_t fn_sbh = (set_bh_t)GetProcAddress(ws, "WSASetBlockingHook");
    unhook_t fn_ubh = (unhook_t)GetProcAddress(ws, "WSAUnhookBlockingHook");
    if (fn_sbh && fn_ubh) {
        FARPROC def_hook = fn_sbh((FARPROC)dummy_blocking_hook);
        CHECK(def_hook != NULL, "WSASetBlockingHook returned NULL");
        if (def_hook) {
            BOOL (WINAPI *hook_fn)(void) = (BOOL (WINAPI *)(void))def_hook;
            (void)hook_fn();
            (void)hook_fn();
        }
        CHECK(fn_ubh() == 0, "WSAUnhookBlockingHook failed");
    }

    /* WSASendDisconnect / WSARecvDisconnect on loopback TCP pair */
    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (srv != INVALID_SOCKET && cli != INVALID_SOCKET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(srv, 1) == 0) {
            int slen = sizeof(sa);
            getsockname(srv, (struct sockaddr *)&sa, &slen);
            if (connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
                SOCKET acc = accept(srv, NULL, NULL);
                if (acc != INVALID_SOCKET) {
                    CHECK(WSASendDisconnect(cli, NULL) == 0, "WSASendDisconnect failed err=%d", WSAGetLastError());
                    WSABUF wb = { 16, (char *)"x" };
                    CHECK(WSARecvDisconnect(acc, &wb) == 0 && wb.len == 0,
                          "WSARecvDisconnect failed err=%d len=%lu", WSAGetLastError(), wb.len);
                    closesocket(acc);
                }
            }
        }
    }
    if (cli != INVALID_SOCKET) closesocket(cli);
    if (srv != INVALID_SOCKET) closesocket(srv);

    /* wsock32!WsControl -> ip_table + GetIfTable / GetIpStatistics / GetUdpStatistics / GetTcpStatistics */
    HMODULE ws1 = LoadLibraryA("wsock32.dll");
    if (ws1) {
        typedef DWORD (WINAPI *wsc_t)(DWORD, DWORD, void *, DWORD *, void *, DWORD *);
        wsc_t fn_wsc = (wsc_t)GetProcAddress(ws1, "WsControl");
        if (fn_wsc) {
            struct { ULONG entity, instance, cls, type, id; } req;
            BYTE resp[2048];
            for (int i = 0; i < 2; i++) {
                /* ENTITY_LIST_ID (GetIfTable) */
                req.entity = 0; req.instance = 0; req.cls = 0x100; req.type = 0x100; req.id = 0;
                DWORD rl = sizeof(req), ol = sizeof(resp);
                DWORD r = fn_wsc(IPPROTO_TCP, 0, &req, &rl, resp, &ol);
                CHECK(r == 0 && ol >= 8, "WsControl(ENTITY_LIST) iter %d r=%lu ol=%lu", i, r, ol);

                /* CL_NL IP stats, CL_TL UDP stats, CO_TL TCP stats */
                ULONG ents[3] = { 0x301, 0x401, 0x400 };
                for (int e = 0; e < 3; e++) {
                    req.entity = ents[e]; req.instance = 0; req.cls = 0x200; req.type = 0x100; req.id = 1;
                    rl = sizeof(req); ol = sizeof(resp);
                    r = fn_wsc(IPPROTO_TCP, 0, &req, &rl, resp, &ol);
                    CHECK(r == 0 && ol >= 20, "WsControl(stats 0x%lx) iter %d r=%lu ol=%lu", ents[e], i, r, ol);
                }
            }
        }
        FreeLibrary(ws1);
    }

    WSACleanup();
}

/* 9. winmm_mci.cpp */
static void test_winmm_mci(void)
{
    for (int i = 0; i < 3; i++) {
        WCHAR out[128] = {0};
        MCIERROR e = mciSendStringW(L"open new type waveaudio alias t1440", out, 128, NULL);
        CHECK(e == 0, "mci open waveaudio iter %d failed e=%lu", i, (unsigned long)e);
        if (e == 0) {
            MCIDEVICEID id = mciGetDeviceIDW(L"t1440");
            CHECK(id != 0, "mciGetDeviceIDW returned 0");
            MCI_GETDEVCAPS_PARMS cap;
            memset(&cap, 0, sizeof(cap));
            cap.dwItem = 0x4001 /* MCI_WAVE_GETDEVCAPS_INPUTS */;
            CHECK(mciSendCommandW(id, MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM, (DWORD_PTR)&cap) == 0,
                  "mci MCI_WAVE_GETDEVCAPS_INPUTS failed");
            memset(&cap, 0, sizeof(cap));
            cap.dwItem = 0x4002 /* MCI_WAVE_GETDEVCAPS_OUTPUTS */;
            CHECK(mciSendCommandW(id, MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM, (DWORD_PTR)&cap) == 0,
                  "mci MCI_WAVE_GETDEVCAPS_OUTPUTS failed");
            CHECK(mciGetCreatorTask(id) != NULL, "mciGetCreatorTask returned NULL");
            CHECK(mciSendStringW(L"close t1440", out, 128, NULL) == 0, "mci close failed");
        }
    }
}

/* 10. user32_events.cpp */
static void test_user32_events(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaDirect4Cls";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, L"TitaniaDirect4Cls", L"t", WS_OVERLAPPEDWINDOW,
                              0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW failed err=%lu", GetLastError());
    if (hw) {
        HDC hdc = GetDC(hw);
        for (int i = 0; i < 4; i++) {
            LRESULT br1 = DefWindowProcW(hw, WM_CTLCOLORBTN, (WPARAM)hdc, (LPARAM)hw);
            LRESULT br2 = DefWindowProcW(hw, WM_CTLCOLOREDIT, (WPARAM)hdc, (LPARAM)hw);
            CHECK(br1 != 0 && br2 != 0, "DefWindowProcW(WM_CTLCOLOR*) iter %d br1=%p br2=%p",
                  i, (void *)br1, (void *)br2);
            (void)DefWindowProcW(hw, WM_PAINT, 0, 0);
            LRESULT sc = DefWindowProcW(hw, WM_SETCURSOR, (WPARAM)hw, MAKELPARAM(HTLEFT, WM_MOUSEMOVE));
            CHECK(sc == TRUE, "DefWindowProcW(WM_SETCURSOR HTLEFT) iter %d sc=%ld", i, (long)sc);
            LRESULT brA = DefWindowProcA(hw, WM_CTLCOLORSTATIC, (WPARAM)hdc, (LPARAM)hw);
            CHECK(brA != 0, "DefWindowProcA(WM_CTLCOLORSTATIC) iter %d returned 0", i);
        }
        if (hdc) ReleaseDC(hw, hdc);
        DestroyWindow(hw);
    }
    UnregisterClassW(L"TitaniaDirect4Cls", wc.hInstance);
}

/* 11. quartz.cpp */
static void test_quartz(void)
{
    static const GUID kCLSID_FilterGraph = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
    static const GUID kIID_IGraphBuilder = { 0x56a868a9, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
    static const GUID kIID_IFilterMapper2 = { 0xb79bb0b0, 0x33c1, 0x11d1, { 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75 } };

    typedef struct IGraphBuilderVtbl_ {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        void *AddFilter, *RemoveFilter, *EnumFilters, *FindFilterByName, *ConnectDirect, *Reconnect, *Disconnect, *SetDefaultSyncSource;
        void *Connect, *Render, *RenderFile;
        HRESULT (WINAPI *AddSourceFilter)(void *, LPCWSTR, LPCWSTR, void **);
    } IGraphBuilderVtbl_;
    typedef struct IGraphBuilder_ { const IGraphBuilderVtbl_ *lpVtbl; } IGraphBuilder_;

    for (int i = 0; i < 2; i++) {
        IGraphBuilder_ *gb = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IGraphBuilder, (void **)&gb);
        CHECK(SUCCEEDED(hr) && gb != NULL, "CoCreateInstance(FilterGraph) iter %d hr=0x%08lx", i, (unsigned long)hr);
        if (!gb) continue;

        /* Exercises Graph::ensure_mapper -> CoCreateInstance cached slot */
        IUnknown *fm = NULL;
        hr = gb->lpVtbl->QueryInterface(gb, &kIID_IFilterMapper2, (void **)&fm);
        CHECK(SUCCEEDED(hr) && fm != NULL, "FilterGraph QI(IFilterMapper2) iter %d hr=0x%08lx", i, (unsigned long)hr);
        if (fm) fm->lpVtbl->Release(fm);

        /* Exercises detect_source_for_file registry lookups (nonexistent file returns error cleanly) */
        void *src = NULL;
        hr = gb->lpVtbl->AddSourceFilter(gb, L"C:\\titania_nonexistent_1440.wav", L"src", &src);
        CHECK(FAILED(hr), "AddSourceFilter on missing file unexpectedly succeeded");
        if (src) ((IUnknown *)src)->lpVtbl->Release((IUnknown *)src);

        gb->lpVtbl->Release(gb);
    }
}

/* Concurrent lock-free cached-slot stress */
static DWORD WINAPI mt_stress_worker(void *arg)
{
    (void)arg;
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *gpi_t)(HANDLE, int, void *, DWORD);
    gpi_t gpi = (gpi_t)GetProcAddress(k32, "GetProcessInformation");
    for (int i = 0; i < 16; i++) {
        if (gpi) {
            ULONG prio = 0;
            gpi(GetCurrentProcess(), 0, &prio, sizeof(prio));
        }
        WINHTTP_PROXY_INFO pi;
        memset(&pi, 0, sizeof(pi));
        if (WinHttpGetDefaultProxyConfiguration(&pi)) {
            if (pi.lpszProxy) GlobalFree(pi.lpszProxy);
            if (pi.lpszProxyBypass) GlobalFree(pi.lpszProxyBypass);
        }
    }
    return 0;
}

static void test_mt_stress(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, mt_stress_worker, NULL, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread %d failed", i);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0, "stress worker %d timeout", i);
            CloseHandle(th[i]);
        }
    }
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx failed");

    test_kernel32_ext();
    test_winhttp();
    test_process_env();
    test_misc();
    test_mf();
    test_debugapi();
    test_ws2_32_ws1();
    test_winmm_mci();
    test_user32_events();
    test_quartz();
    test_mt_stress();

    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_SIB_CXA_API_DIRECT4_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_CXA_API_DIRECT4_1440 OK\n");
    return 0;
}
