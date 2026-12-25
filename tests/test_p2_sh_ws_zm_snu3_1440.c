/*
 * Pre-Hunt-9 P2 Batch 15a regression test:
 *   1. S-H (src/shdocvw.cpp): InternetShortcut::Resolve (IShellLinkW & IShellLinkA)
 *      checks local/file: target existence, supports relative-path recovery, and fails
 *      on empty or missing targets instead of returning fake S_OK.
 *   2. S-H (src/comdlg.cpp): IFileDialogCustomize::SetControlLabel (and live control
 *      mutators) propagates updates to the live dialog child HWNDs while showing.
 *   3. WS-2 (src/webservices_channel.cpp): WS_MESSAGE guards WsSetHeader, WsWriteBody,
 *      and sibling mutators against concurrent multi-thread access with
 *      WS_E_INVALID_OPERATION while preserving same-thread reentrancy and doneCallback.
 *   4. ZM-1 (src/urlmon.cpp): Win11 ZoneMap Domains '*' wildcard subkeys, IPv4 Ranges,
 *      ProtocolDefaults, Policies precedence, and Security_HKLM_only enforcement.
 *   5. SNU-3 (src/qmgr.cpp): BITS_JOB_PROPERTY_MAX_DOWNLOAD_SIZE enforced on HTTP
 *      Content-Length, dynamic streaming, multi-file cumulative total, and local file://
 *      downloads with BG_E_MAX_DOWNLOAD_SIZE_LIMIT_REACHED (0x80200064).
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define INITGUID
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <intshcut.h>
#include <urlmon.h>
#include <webservices.h>
#include <bits.h>
#include <bits5_0.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifndef BG_E_MAX_DOWNLOAD_SIZE_LIMIT_REACHED
#define BG_E_MAX_DOWNLOAD_SIZE_LIMIT_REACHED ((HRESULT)0x80200064L)
#endif
#ifndef WS_E_INVALID_OPERATION
#define WS_E_INVALID_OPERATION ((HRESULT)0x803D0003L)
#endif

static volatile LONG g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* ============================================================================
 * 1. S-H (part 1): shdocvw InternetShortcut::Resolve
 * ============================================================================ */

static void test_shdocvw_resolve(void)
{
    IUniformResourceLocatorW *urlw = NULL;
    IShellLinkW *slw = NULL;
    IShellLinkA *sla = NULL;
    IPersistFile *pf = NULL;

    HRESULT hr = CoCreateInstance(&CLSID_InternetShortcut, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IUniformResourceLocatorW, (void **)&urlw);
    CHECK(hr == S_OK && urlw != NULL, "CoCreateInstance(InternetShortcut) hr=%#lx", (unsigned long)hr);
    if (!urlw) return;

    CHECK(urlw->lpVtbl->QueryInterface(urlw, &IID_IShellLinkW, (void **)&slw) == S_OK && slw,
          "QI IShellLinkW");
    CHECK(urlw->lpVtbl->QueryInterface(urlw, &IID_IShellLinkA, (void **)&sla) == S_OK && sla,
          "QI IShellLinkA");
    CHECK(urlw->lpVtbl->QueryInterface(urlw, &IID_IPersistFile, (void **)&pf) == S_OK && pf,
          "QI IPersistFile");

    if (slw && sla && pf) {
        /* Empty shortcut must fail Resolve */
        hr = IShellLinkW_Resolve(slw, NULL, SLR_NO_UI);
        CHECK(FAILED(hr), "empty InternetShortcut ResolveW should fail, got %#lx", (unsigned long)hr);
        hr = IShellLinkA_Resolve(sla, NULL, SLR_NO_UI);
        CHECK(FAILED(hr), "empty InternetShortcut ResolveA should fail, got %#lx", (unsigned long)hr);

        /* Missing local path must fail Resolve */
        WCHAR tmpdir[MAX_PATH] = L"";
        GetTempPathW(MAX_PATH, tmpdir);
        WCHAR missing_path[MAX_PATH], missing_url[MAX_PATH + 16];
        swprintf(missing_path, MAX_PATH, L"%ls\\sh1440_missing_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
        DeleteFileW(missing_path);

        CHECK(IShellLinkW_SetPath(slw, missing_path) == S_OK, "SetPath missing");
        hr = IShellLinkW_Resolve(slw, NULL, SLR_NO_UI);
        CHECK(FAILED(hr), "missing local path ResolveW should fail, got %#lx", (unsigned long)hr);
        hr = IShellLinkA_Resolve(sla, NULL, SLR_NO_UI);
        CHECK(FAILED(hr), "missing local path ResolveA should fail, got %#lx", (unsigned long)hr);

        /* Missing file:/// URL must fail Resolve */
        swprintf(missing_url, MAX_PATH + 16, L"file:///%ls", missing_path);
        for (WCHAR *p = missing_url; *p; p++) if (*p == L'\\') *p = L'/';
        CHECK(urlw->lpVtbl->SetURL(urlw, missing_url, 0) == S_OK, "SetURL missing file:");
        hr = IShellLinkW_Resolve(slw, NULL, SLR_NO_UI);
        CHECK(FAILED(hr), "missing file: URL ResolveW should fail, got %#lx", (unsigned long)hr);

        /* Existing local file succeeds for both path and file:/// URL, then fails once deleted */
        WCHAR live_path[MAX_PATH], live_url[MAX_PATH + 16];
        swprintf(live_path, MAX_PATH, L"%ls\\sh1440_live_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(live_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create live_path err=%lu", GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "ok", 2, &wr, NULL);
            CloseHandle(hf);
        }

        CHECK(IShellLinkW_SetPath(slw, live_path) == S_OK, "SetPath live");
        hr = IShellLinkW_Resolve(slw, NULL, SLR_NO_UI);
        CHECK(hr == S_OK, "live local path ResolveW hr=%#lx", (unsigned long)hr);
        hr = IShellLinkA_Resolve(sla, NULL, SLR_NO_UI);
        CHECK(hr == S_OK, "live local path ResolveA hr=%#lx", (unsigned long)hr);

        swprintf(live_url, MAX_PATH + 16, L"file:///%ls", live_path);
        for (WCHAR *p = live_url; *p; p++) if (*p == L'\\') *p = L'/';
        CHECK(urlw->lpVtbl->SetURL(urlw, live_url, 0) == S_OK, "SetURL live file:");
        hr = IShellLinkW_Resolve(slw, NULL, SLR_NO_UI);
        CHECK(hr == S_OK, "live file: URL ResolveW hr=%#lx", (unsigned long)hr);

        /* Relative path fallback when original target disappears */
        WCHAR alt_name[64], alt_path[MAX_PATH], lnk_path[MAX_PATH];
        swprintf(alt_name, 64, L"sh1440_rel_%lu.txt", (unsigned long)GetCurrentProcessId());
        swprintf(alt_path, MAX_PATH, L"%ls\\%ls", tmpdir, alt_name);
        swprintf(lnk_path, MAX_PATH, L"%ls\\sh1440_%lu.url", tmpdir, (unsigned long)GetCurrentProcessId());
        hf = CreateFileW(alt_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

        CHECK(IShellLinkW_SetPath(slw, live_path) == S_OK, "SetPath live for rel");
        CHECK(IPersistFile_Save(pf, lnk_path, TRUE) == S_OK, "Save .url");
        CHECK(IShellLinkW_SetRelativePath(slw, alt_name, 0) == S_OK, "SetRelativePath");
        DeleteFileW(live_path);

        hr = IShellLinkW_Resolve(slw, NULL, SLR_NO_UI);
        CHECK(hr == S_OK, "relative fallback ResolveW hr=%#lx", (unsigned long)hr);
        WCHAR got_path[MAX_PATH] = L"";
        CHECK(IShellLinkW_GetPath(slw, got_path, MAX_PATH, NULL, 0) == S_OK && wcsstr(got_path, alt_name) != NULL,
              "relative fallback updated path: %ls", got_path);

        DeleteFileW(alt_path);
        DeleteFileW(lnk_path);
        hr = IShellLinkW_Resolve(slw, NULL, SLR_NO_UI);
        CHECK(FAILED(hr), "deleted target ResolveW should fail, got %#lx", (unsigned long)hr);

        /* Valid network URL still returns S_OK */
        CHECK(urlw->lpVtbl->SetURL(urlw, L"https://example.invalid/page", 0) == S_OK, "SetURL https");
        hr = IShellLinkW_Resolve(slw, NULL, SLR_NO_UI);
        CHECK(hr == S_OK, "https URL ResolveW hr=%#lx", (unsigned long)hr);
    }

    if (pf) IPersistFile_Release(pf);
    if (sla) IShellLinkA_Release(sla);
    if (slw) IShellLinkW_Release(slw);
    urlw->lpVtbl->Release(urlw);
}

/* ============================================================================
 * 2. S-H (part 2): comdlg IFileDialogCustomize::SetControlLabel live update
 * ============================================================================ */

typedef struct {
    IFileDialogEvents ev;
    LONG ref;
    int ran;
    int btn_ok;
    int chk_ok;
    int txt_ok;
    int txt_empty_ok;
    int edit_ok;
    int state_ok;
    int chk_state_ok;
    int hid_ok;
} ComdlgSink;

typedef struct {
    DWORD target_id;
    HWND found;
} FindIdCtx;

static BOOL CALLBACK enum_find_id(HWND h, LPARAM lp)
{
    FindIdCtx *ctx = (FindIdCtx *)lp;
    if ((DWORD)GetDlgCtrlID(h) == ctx->target_id) {
        ctx->found = h;
        return FALSE;
    }
    return TRUE;
}

static HWND find_ctrl_by_id(HWND root, DWORD id)
{
    FindIdCtx ctx = { id, NULL };
    EnumChildWindows(root, enum_find_id, (LPARAM)&ctx);
    return ctx.found;
}

static HRESULT WINAPI cd_qi(IFileDialogEvents *i, REFIID riid, void **ppv)
{
    ComdlgSink *s = (ComdlgSink *)i;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IFileDialogEvents)) {
        InterlockedIncrement(&s->ref);
        *ppv = i;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI cd_addref(IFileDialogEvents *i) { return (ULONG)InterlockedIncrement(&((ComdlgSink *)i)->ref); }
static ULONG WINAPI cd_release(IFileDialogEvents *i) { return (ULONG)InterlockedDecrement(&((ComdlgSink *)i)->ref); }
static HRESULT WINAPI cd_ok(IFileDialogEvents *i, IFileDialog *d) { (void)i; (void)d; return S_OK; }
static HRESULT WINAPI cd_changing(IFileDialogEvents *i, IFileDialog *d, IShellItem *s) { (void)i; (void)d; (void)s; return S_OK; }
static HRESULT WINAPI cd_simple(IFileDialogEvents *i, IFileDialog *d) { (void)i; (void)d; return S_OK; }
static HRESULT WINAPI cd_share(IFileDialogEvents *i, IFileDialog *d, IShellItem *s, FDE_SHAREVIOLATION_RESPONSE *r) { (void)i; (void)d; (void)s; (void)r; return S_OK; }
static HRESULT WINAPI cd_over(IFileDialogEvents *i, IFileDialog *d, IShellItem *s, FDE_OVERWRITE_RESPONSE *r) { (void)i; (void)d; (void)s; (void)r; return S_OK; }

static HRESULT WINAPI cd_folder_change(IFileDialogEvents *i, IFileDialog *pfd)
{
    ComdlgSink *s = (ComdlgSink *)i;
    s->ran = 1;
    IOleWindow *ow = NULL;
    IFileDialogCustomize *fdc = NULL;
    HWND hwnd = NULL;
    if (SUCCEEDED(IFileDialog_QueryInterface(pfd, &IID_IOleWindow, (void **)&ow)) && ow) {
        IOleWindow_GetWindow(ow, &hwnd);
        IOleWindow_Release(ow);
    }
    if (hwnd && SUCCEEDED(IFileDialog_QueryInterface(pfd, &IID_IFileDialogCustomize, (void **)&fdc)) && fdc) {
        HWND hbtn = find_ctrl_by_id(hwnd, 101);
        HWND hchk = find_ctrl_by_id(hwnd, 102);
        HWND htxt = find_ctrl_by_id(hwnd, 103);
        HWND hed  = find_ctrl_by_id(hwnd, 104);
        WCHAR buf[128] = L"";

        if (hbtn) {
            IFileDialogCustomize_SetControlLabel(fdc, 101, L"live_btn");
            GetWindowTextW(hbtn, buf, 128);
            s->btn_ok = (wcscmp(buf, L"live_btn") == 0);
            IFileDialogCustomize_SetControlState(fdc, 101, CDCS_VISIBLE);
            s->state_ok = (!IsWindowEnabled(hbtn));
        }
        if (hchk) {
            IFileDialogCustomize_SetControlLabel(fdc, 102, L"live_chk");
            GetWindowTextW(hchk, buf, 128);
            s->chk_ok = (wcscmp(buf, L"live_chk") == 0);
            IFileDialogCustomize_SetCheckButtonState(fdc, 102, TRUE);
            s->chk_state_ok = (SendMessageW(hchk, BM_GETCHECK, 0, 0) == BST_CHECKED);
        }
        if (htxt) {
            IFileDialogCustomize_SetControlLabel(fdc, 103, L"live_txt");
            GetWindowTextW(htxt, buf, 128);
            s->txt_ok = (wcscmp(buf, L"live_txt") == 0);
            IFileDialogCustomize_SetControlLabel(fdc, 103, L"");
            buf[0] = L'X';
            GetWindowTextW(htxt, buf, 128);
            s->txt_empty_ok = (buf[0] == 0);
        }
        if (hed) {
            IFileDialogCustomize_SetEditBoxText(fdc, 104, L"live_edit");
            GetWindowTextW(hed, buf, 128);
            s->edit_ok = (wcscmp(buf, L"live_edit") == 0);
        }
        HWND hhid = find_ctrl_by_id(hwnd, 105);
        if (hhid && !(GetWindowLongW(hhid, GWL_STYLE) & WS_VISIBLE)) {
            IFileDialogCustomize_SetControlState(fdc, 105, CDCS_ENABLEDVISIBLE);
            IFileDialogCustomize_SetControlLabel(fdc, 105, L"live_revealed");
            buf[0] = 0;
            GetWindowTextW(hhid, buf, 128);
            s->hid_ok = ((GetWindowLongW(hhid, GWL_STYLE) & WS_VISIBLE) != 0 &&
                         wcscmp(buf, L"live_revealed") == 0);
        }
        IFileDialogCustomize_Release(fdc);
    }
    if (hwnd) PostMessageW(hwnd, WM_COMMAND, IDCANCEL, 0);
    return S_OK;
}

static IFileDialogEventsVtbl g_cd_vtbl = {
    cd_qi, cd_addref, cd_release, cd_ok, cd_changing, cd_folder_change,
    cd_simple, cd_share, cd_simple, cd_over
};

static void test_comdlg_set_control_label(void)
{
    IFileDialog *pfd = NULL;
    IFileDialogCustomize *fdc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileDialog, (void **)&pfd);
    CHECK(hr == S_OK && pfd, "CoCreateInstance(FileOpenDialog) hr=%#lx", (unsigned long)hr);
    if (!pfd) return;
    hr = IFileDialog_QueryInterface(pfd, &IID_IFileDialogCustomize, (void **)&fdc);
    CHECK(hr == S_OK && fdc, "QI IFileDialogCustomize hr=%#lx", (unsigned long)hr);
    if (!fdc) { IFileDialog_Release(pfd); return; }

    CHECK(IFileDialogCustomize_AddPushButton(fdc, 101, L"orig_btn") == S_OK, "AddPushButton");
    CHECK(IFileDialogCustomize_AddCheckButton(fdc, 102, L"orig_chk", FALSE) == S_OK, "AddCheckButton");
    CHECK(IFileDialogCustomize_AddText(fdc, 103, L"orig_txt") == S_OK, "AddText");
    CHECK(IFileDialogCustomize_AddEditBox(fdc, 104, L"orig_edit") == S_OK, "AddEditBox");
    CHECK(IFileDialogCustomize_AddPushButton(fdc, 105, L"orig_hid") == S_OK, "AddPushButton hidden");
    CHECK(IFileDialogCustomize_SetControlState(fdc, 105, CDCS_ENABLED) == S_OK, "hide 105 before Show");

    ComdlgSink sink;
    memset(&sink, 0, sizeof(sink));
    sink.ev.lpVtbl = &g_cd_vtbl;
    sink.ref = 1;
    DWORD cookie = 0;
    CHECK(IFileDialog_Advise(pfd, &sink.ev, &cookie) == S_OK, "Advise");
    hr = IFileDialog_Show(pfd, NULL);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANCELLED), "Show hr=%#lx", (unsigned long)hr);
    CHECK(sink.ran, "OnFolderChange ran");
    CHECK(sink.btn_ok, "SetControlLabel did not update live PushButton HWND");
    CHECK(sink.chk_ok, "SetControlLabel did not update live CheckButton HWND");
    CHECK(sink.txt_ok, "SetControlLabel did not update live Text HWND");
    CHECK(sink.txt_empty_ok, "SetControlLabel(L\"\") did not clear live Text HWND");
    CHECK(sink.edit_ok, "SetEditBoxText did not update live EditBox HWND");
    CHECK(sink.state_ok, "SetControlState did not disable live PushButton HWND");
    CHECK(sink.chk_state_ok, "SetCheckButtonState did not check live CheckButton HWND");
    CHECK(sink.hid_ok, "hidden-before-Show control did not update/reveal live");
    CHECK(IFileDialog_Unadvise(pfd, cookie) == S_OK, "Unadvise");

    /* Post-Show SetControlLabel must still succeed cleanly without stale HWND access */
    CHECK(IFileDialogCustomize_SetControlLabel(fdc, 101, L"after_close") == S_OK, "post-Show SetControlLabel");

    IFileDialogCustomize_Release(fdc);
    IFileDialog_Release(pfd);
}

/* ============================================================================
 * 3. WS-2: webservices WS_MESSAGE concurrent multi-thread guard
 * ============================================================================ */

HRESULT WINAPI WsAbandonMessage(WS_CHANNEL *, WS_MESSAGE *, WS_ERROR *);

static WS_XML_STRING g_ws_act = WS_XML_STRING_VALUE("urn:ws2-test/act");
static WS_XML_STRING g_ws_loc = WS_XML_STRING_VALUE("val");
static WS_XML_STRING g_ws_ns  = WS_XML_STRING_VALUE("urn:ws2-test");
static WS_XML_STRING g_ws_hdr = WS_XML_STRING_VALUE("X-Test-Hdr");
static WS_ELEMENT_DESCRIPTION g_ws_body_desc = { &g_ws_loc, &g_ws_ns, WS_INT32_TYPE, NULL };
static WS_MESSAGE_DESCRIPTION g_ws_msg_desc  = { &g_ws_act, &g_ws_body_desc };

typedef struct {
    WS_CHANNEL *ch;
    WS_MESSAGE *msg;
    HANDLE ev_started;
    HRESULT hr;
    int got_val;
} WsRecvArg;

static DWORD WINAPI ws_recv_thread(void *p)
{
    WsRecvArg *a = (WsRecvArg *)p;
    const WS_MESSAGE_DESCRIPTION *d = &g_ws_msg_desc;
    SetEvent(a->ev_started);
    /* Retry if main's startup WsResetMessage readiness probe overlaps entry */
    for (int i = 0; i < 200; i++) {
        a->hr = WsReceiveMessage(a->ch, a->msg, &d, 1, WS_RECEIVE_REQUIRED_MESSAGE,
                                 WS_READ_REQUIRED_VALUE, NULL, &a->got_val, sizeof(a->got_val),
                                 NULL, NULL, NULL);
        if (a->hr != WS_E_INVALID_OPERATION) break;
        Sleep(1);
    }
    return 0;
}

typedef struct {
    WS_MESSAGE *msg;
    volatile LONG *stop;
    volatile LONG ok_cnt;
    volatile LONG refused_cnt;
    volatile LONG bad_cnt;
} WsContendArg;

static DWORD WINAPI ws_contend_thread(void *p)
{
    WsContendArg *a = (WsContendArg *)p;
    WS_STRING val = WS_STRING_VALUE(L"v1");
    for (int i = 0; i < 200 && !*a->stop; i++) {
        HRESULT hr1 = WsSetHeader(a->msg, WS_ACTION_HEADER, WS_XML_STRING_TYPE,
                                  WS_WRITE_REQUIRED_VALUE, &g_ws_act, sizeof(g_ws_act), NULL);
        HRESULT hr2 = WsAddMappedHeader(a->msg, &g_ws_hdr, WS_STRING_TYPE,
                                        WS_WRITE_REQUIRED_VALUE, &val, sizeof(val), NULL);
        HRESULT hr3 = WsRemoveMappedHeader(a->msg, &g_ws_hdr, NULL);
        HRESULT hrs[3] = { hr1, hr2, hr3 };
        for (int k = 0; k < 3; k++) {
            if (hrs[k] == S_OK) InterlockedIncrement(&a->ok_cnt);
            else if (hrs[k] == WS_E_INVALID_OPERATION) InterlockedIncrement(&a->refused_cnt);
            else InterlockedIncrement(&a->bad_cnt);
        }
    }
    return 0;
}

static volatile LONG g_done_cb_ran;
static HRESULT g_done_cb_reset_hr = E_FAIL;
static void CALLBACK ws_done_cb(void *state)
{
    WS_MESSAGE *m = (WS_MESSAGE *)state;
    InterlockedIncrement(&g_done_cb_ran);
    g_done_cb_reset_hr = WsResetMessage(m, NULL);
}

static USHORT pick_free_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    int al = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(s, (struct sockaddr *)&a, sizeof(a));
    listen(s, 4);
    getsockname(s, (struct sockaddr *)&a, &al);
    USHORT port = ntohs(a.sin_port);
    closesocket(s);
    return port;
}

typedef struct {
    WS_LISTENER *listener;
    WS_CHANNEL *srv;
    HRESULT hr;
} WsAcceptArg;

static DWORD WINAPI ws_accept_thread(void *p)
{
    WsAcceptArg *a = (WsAcceptArg *)p;
    a->hr = WsAcceptChannel(a->listener, a->srv, NULL, NULL);
    return 0;
}

static void test_ws_message_concurrency(void)
{
    USHORT port = pick_free_port();
    WCHAR url_buf[64];
    swprintf(url_buf, 64, L"net.tcp://127.0.0.1:%u/ws2", (unsigned)port);
    WS_STRING url = { (ULONG)wcslen(url_buf), url_buf };

    WS_LISTENER *listener = NULL;
    WS_CHANNEL *cli = NULL, *srv = NULL;
    WS_MESSAGE *msg_r = NULL, *msg_s = NULL;

    CHECK(WsCreateListener(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING,
                           NULL, 0, NULL, &listener, NULL) == S_OK && listener, "WsCreateListener");
    CHECK(WsOpenListener(listener, &url, NULL, NULL) == S_OK, "WsOpenListener");
    CHECK(WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING,
                          NULL, 0, NULL, &cli, NULL) == S_OK && cli, "WsCreateChannel");
    CHECK(WsCreateChannelForListener(listener, NULL, 0, &srv, NULL) == S_OK && srv, "WsCreateChannelForListener");

    WsAcceptArg acc = { listener, srv, E_FAIL };
    HANDLE hacc = CreateThread(NULL, 0, ws_accept_thread, &acc, 0, NULL);
    WS_ENDPOINT_ADDRESS addr;
    memset(&addr, 0, sizeof(addr));
    addr.url = url;
    CHECK(WsOpenChannel(cli, &addr, NULL, NULL) == S_OK, "WsOpenChannel");
    CHECK(WaitForSingleObject(hacc, 3000) == WAIT_OBJECT_0 && acc.hr == S_OK, "WsAcceptChannel hr=%#lx", (unsigned long)acc.hr);
    CloseHandle(hacc);

    CHECK(WsCreateMessageForChannel(cli, NULL, 0, &msg_r, NULL) == S_OK && msg_r, "WsCreateMessageForChannel r");
    CHECK(WsCreateMessageForChannel(srv, NULL, 0, &msg_s, NULL) == S_OK && msg_s, "WsCreateMessageForChannel s");

    /* Subtest A: While Thread A is blocked in WsReceiveMessage(cli, msg_r), Thread B mutators MUST get WS_E_INVALID_OPERATION */
    WsRecvArg rarg = { cli, msg_r, CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL, 0 };
    HANDLE hrecv = CreateThread(NULL, 0, ws_recv_thread, &rarg, 0, NULL);
    WaitForSingleObject(rarg.ev_started, 2000);
    /* Wait until msg_r is actually inside WsReceiveMessage (WsResetMessage returns WS_E_INVALID_OPERATION) */
    for (int i = 0; i < 200; i++) {
        if (WsResetMessage(msg_r, NULL) == WS_E_INVALID_OPERATION) break;
        Sleep(1);
    }

    BOOL fault_val = TRUE;
    int body_v = 99;
    WS_STRING mval = WS_STRING_VALUE(L"abc");
    CHECK(WsSetMessageProperty(msg_r, WS_MESSAGE_PROPERTY_IS_FAULT, &fault_val, sizeof(fault_val), NULL) == WS_E_INVALID_OPERATION,
          "concurrent WsSetMessageProperty during WsReceiveMessage");
    CHECK(WsSetHeader(msg_r, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE, &g_ws_act, sizeof(g_ws_act), NULL) == WS_E_INVALID_OPERATION,
          "concurrent WsSetHeader during WsReceiveMessage");
    CHECK(WsAddCustomHeader(msg_r, &g_ws_body_desc, WS_WRITE_REQUIRED_VALUE, &body_v, sizeof(body_v), 0, NULL) == WS_E_INVALID_OPERATION,
          "concurrent WsAddCustomHeader during WsReceiveMessage");
    CHECK(WsAddMappedHeader(msg_r, &g_ws_hdr, WS_STRING_TYPE, WS_WRITE_REQUIRED_VALUE, &mval, sizeof(mval), NULL) == WS_E_INVALID_OPERATION,
          "concurrent WsAddMappedHeader during WsReceiveMessage");
    CHECK(WsWriteBody(msg_r, &g_ws_body_desc, WS_WRITE_REQUIRED_VALUE, &body_v, sizeof(body_v), NULL) == WS_E_INVALID_OPERATION,
          "concurrent WsWriteBody during WsReceiveMessage");
    CHECK(WsInitializeMessage(msg_r, WS_BLANK_MESSAGE, NULL, NULL) == WS_E_INVALID_OPERATION,
          "concurrent WsInitializeMessage during WsReceiveMessage");

    /* Send message from server to unblock receiver and verify clean completion */
    int send_val = 42;
    CHECK(WsSendMessage(srv, msg_s, &g_ws_msg_desc, WS_WRITE_REQUIRED_VALUE, &send_val, sizeof(send_val), NULL, NULL) == S_OK,
          "server WsSendMessage");
    CHECK(WaitForSingleObject(hrecv, 3000) == WAIT_OBJECT_0 && rarg.hr == S_OK && rarg.got_val == 42,
          "WsReceiveMessage hr=%#lx val=%d", (unsigned long)rarg.hr, rarg.got_val);
    CloseHandle(hrecv);
    CloseHandle(rarg.ev_started);

    /* Subtest B: doneCallback on WsWriteEnvelopeEnd can call WsResetMessage on same thread */
    CHECK(WsResetMessage(msg_s, NULL) == S_OK, "reset msg_s");
    CHECK(WsInitializeMessage(msg_s, WS_BLANK_MESSAGE, NULL, NULL) == S_OK, "init msg_s");
    CHECK(WsSetHeader(msg_s, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE, &g_ws_act, sizeof(g_ws_act), NULL) == S_OK, "set action msg_s");
    WS_XML_WRITER *writer = NULL;
    CHECK(WsCreateWriter(NULL, 0, &writer, NULL) == S_OK && writer, "WsCreateWriter");
    WS_XML_WRITER_TEXT_ENCODING enc = { { WS_XML_WRITER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_WRITER_BUFFER_OUTPUT out = { { WS_XML_WRITER_OUTPUT_TYPE_BUFFER } };
    CHECK(WsSetOutput(writer, &enc.encoding, &out.output, NULL, 0, NULL) == S_OK, "WsSetOutput");

    g_done_cb_ran = 0;
    g_done_cb_reset_hr = E_FAIL;
    CHECK(WsWriteEnvelopeStart(msg_s, writer, ws_done_cb, msg_s, NULL) == S_OK, "WsWriteEnvelopeStart");
    CHECK(WsWriteBody(msg_s, &g_ws_body_desc, WS_WRITE_REQUIRED_VALUE, &send_val, sizeof(send_val), NULL) == S_OK, "WsWriteBody");
    CHECK(WsWriteEnvelopeEnd(msg_s, NULL) == S_OK, "WsWriteEnvelopeEnd");
    CHECK(g_done_cb_ran == 1 && g_done_cb_reset_hr == S_OK, "doneCallback WsResetMessage ran=%ld hr=%#lx",
          (long)g_done_cb_ran, (unsigned long)g_done_cb_reset_hr);
    WsFreeWriter(writer);

    /* Subtest C: Standalone 2-thread contention on one initialized WS_MESSAGE */
    CHECK(WsResetMessage(msg_s, NULL) == S_OK, "reset msg_s for contend");
    CHECK(WsInitializeMessage(msg_s, WS_BLANK_MESSAGE, NULL, NULL) == S_OK, "init msg_s for contend");
    volatile LONG stop_contend = 0;
    WsContendArg c1 = { msg_s, &stop_contend, 0, 0, 0 };
    WsContendArg c2 = { msg_s, &stop_contend, 0, 0, 0 };
    HANDLE ct[2] = {
        CreateThread(NULL, 0, ws_contend_thread, &c1, 0, NULL),
        CreateThread(NULL, 0, ws_contend_thread, &c2, 0, NULL)
    };
    CHECK(WaitForMultipleObjects(2, ct, TRUE, 4000) == WAIT_OBJECT_0, "ws contend threads finish");
    CloseHandle(ct[0]);
    CloseHandle(ct[1]);
    CHECK(c1.bad_cnt == 0 && c2.bad_cnt == 0 && (c1.ok_cnt + c2.ok_cnt) > 0,
          "ws contend ok=%ld+%ld refused=%ld+%ld bad=%ld+%ld",
          (long)c1.ok_cnt, (long)c2.ok_cnt, (long)c1.refused_cnt, (long)c2.refused_cnt,
          (long)c1.bad_cnt, (long)c2.bad_cnt);

    /* Subtest D: Deferred WsFreeMessage while linked to channel / during WsReceiveMessage + terminated owner */
    WS_MESSAGE *msg_def = NULL;
    CHECK(WsCreateMessageForChannel(cli, NULL, 0, &msg_def, NULL) == S_OK && msg_def, "create msg_def");
    WsRecvArg darg = { cli, msg_def, CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL, 0 };
    HANDLE hdef = CreateThread(NULL, 0, ws_recv_thread, &darg, 0, NULL);
    WaitForSingleObject(darg.ev_started, 2000);
    for (int i = 0; i < 200; i++) {
        if (WsResetMessage(msg_def, NULL) == WS_E_INVALID_OPERATION) break;
        Sleep(1);
    }
    CHECK(WsAbandonMessage(cli, msg_def, NULL) == WS_E_INVALID_OPERATION, "WsAbandonMessage while busy");
    WsFreeMessage(msg_def); /* deferred until WsReceiveMessage finishes */
    CHECK(WsSetHeader(msg_def, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE,
                      &g_ws_act, sizeof(g_ws_act), NULL) == E_INVALIDARG, "WsSetHeader on deferred-freed msg");
    send_val = 84;
    CHECK(WsResetMessage(msg_s, NULL) == S_OK, "reset msg_s for deferred");
    CHECK(WsSendMessage(srv, msg_s, &g_ws_msg_desc, WS_WRITE_REQUIRED_VALUE, &send_val, sizeof(send_val), NULL, NULL) == S_OK,
          "send for deferred recv");
    CHECK(WaitForSingleObject(hdef, 3000) == WAIT_OBJECT_0 && darg.hr == S_OK && darg.got_val == 84,
          "deferred WsFreeMessage recv hr=%#lx val=%d", (unsigned long)darg.hr, darg.got_val);
    CloseHandle(hdef);
    CloseHandle(darg.ev_started);

    /* Deferred WsFreeMessage while linked via WsWriteMessageStart + MessageUse release unlinks cleanly */
    WS_MESSAGE *msg_link = NULL;
    CHECK(WsCreateMessageForChannel(srv, NULL, 0, &msg_link, NULL) == S_OK && msg_link, "create msg_link");
    CHECK(WsInitializeMessage(msg_link, WS_BLANK_MESSAGE, NULL, NULL) == S_OK, "init msg_link");
    CHECK(WsSetHeader(msg_link, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE,
                      &g_ws_act, sizeof(g_ws_act), NULL) == S_OK, "set action msg_link");
    CHECK(WsWriteMessageStart(srv, msg_link, NULL, NULL) == S_OK, "WsWriteMessageStart msg_link");
    volatile LONG stop_link = 0;
    WsContendArg lc = { msg_link, &stop_link, 0, 0, 0 };
    HANDLE hlink = CreateThread(NULL, 0, ws_contend_thread, &lc, 0, NULL);
    Sleep(2);
    WsFreeMessage(msg_link);
    InterlockedExchange(&stop_link, 1);
    CHECK(WaitForSingleObject(hlink, 3000) == WAIT_OBJECT_0, "link contend thread finishes");
    CloseHandle(hlink);
    /* Reclaiming a deferred-freed message after owner TerminateThread via WsResetMessage & WsAbandonMessage */
    WS_MESSAGE *msg_t1 = NULL, *msg_t2 = NULL;
    CHECK(WsCreateMessageForChannel(cli, NULL, 0, &msg_t1, NULL) == S_OK && msg_t1, "create msg_t1");
    CHECK(WsCreateMessageForChannel(cli, NULL, 0, &msg_t2, NULL) == S_OK && msg_t2, "create msg_t2");
    WsRecvArg ta1 = { cli, msg_t1, CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL, 0 };
    HANDLE ht1 = CreateThread(NULL, 0, ws_recv_thread, &ta1, 0, NULL);
    WaitForSingleObject(ta1.ev_started, 2000);
    for (int i = 0; i < 200; i++) {
        if (WsResetMessage(msg_t1, NULL) == WS_E_INVALID_OPERATION) break;
        Sleep(1);
    }
    WsFreeMessage(msg_t1);
    TerminateThread(ht1, 1);
    WaitForSingleObject(ht1, 2000);
    CloseHandle(ht1);
    CloseHandle(ta1.ev_started);
    CHECK(WsResetMessage(msg_t1, NULL) == E_INVALIDARG, "WsResetMessage reclaims freed msg after TerminateThread");

    WsRecvArg ta2 = { cli, msg_t2, CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL, 0 };
    HANDLE ht2 = CreateThread(NULL, 0, ws_recv_thread, &ta2, 0, NULL);
    WaitForSingleObject(ta2.ev_started, 2000);
    for (int i = 0; i < 200; i++) {
        if (WsResetMessage(msg_t2, NULL) == WS_E_INVALID_OPERATION) break;
        Sleep(1);
    }
    WsFreeMessage(msg_t2);
    TerminateThread(ht2, 1);
    WaitForSingleObject(ht2, 2000);
    CloseHandle(ht2);
    CloseHandle(ta2.ev_started);
    CHECK(WsAbandonMessage(cli, msg_t2, NULL) == E_INVALIDARG, "WsAbandonMessage reclaims freed msg after TerminateThread");

    WsCloseChannel(cli, NULL, NULL);
    WsCloseChannel(srv, NULL, NULL);
    WsCloseListener(listener, NULL, NULL);
    WsFreeMessage(msg_r);
    WsFreeMessage(msg_s);
    WsFreeChannel(cli);
    WsFreeChannel(srv);
    WsFreeListener(listener);
}

/* ============================================================================
 * 4. ZM-1: urlmon ZoneMap Domains '*', Ranges, ProtocolDefaults, Policies, HKLM_only
 * ============================================================================ */

static void reg_put_dw(HKEY root, const WCHAR *sub, const WCHAR *name, DWORD val)
{
    HKEY hk = NULL;
    if (RegCreateKeyExW(root, sub, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
        RegSetValueExW(hk, name, 0, REG_DWORD, (const BYTE *)&val, sizeof(val));
        RegCloseKey(hk);
    }
}

static void reg_put_sz(HKEY root, const WCHAR *sub, const WCHAR *name, const WCHAR *val)
{
    HKEY hk = NULL;
    if (RegCreateKeyExW(root, sub, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
        RegSetValueExW(hk, name, 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }
}

static void reg_del_val(HKEY root, const WCHAR *sub, const WCHAR *name)
{
    HKEY hk = NULL;
    if (RegOpenKeyExW(root, sub, 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS && hk) {
        RegDeleteValueW(hk, name);
        RegCloseKey(hk);
    }
}

static void zm_reload(IInternetSecurityManager *sm)
{
    IInternetSecurityManager_SetZoneMapping(sm, URLZONE_TRUSTED, L"http://zm1440-reload.invalid", SZM_CREATE);
    IInternetSecurityManager_SetZoneMapping(sm, URLZONE_TRUSTED, L"http://zm1440-reload.invalid", SZM_DELETE);
}

static DWORD zm_map(IInternetSecurityManager *sm, const WCHAR *url)
{
    DWORD z = 0xDEADBEEFu;
    HRESULT hr = IInternetSecurityManager_MapUrlToZone(sm, url, &z, 0);
    CHECK(hr == S_OK, "MapUrlToZone(%ls) hr=%#lx", url, (unsigned long)hr);
    return z;
}

static void test_urlmon_zonemap_precedence(void)
{
    static const WCHAR kIE[]    = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    static const WCHAR kPolIE[] = L"Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

    IInternetSecurityManager *sm = NULL;
    HRESULT hr = CoInternetCreateSecurityManager(NULL, &sm, 0);
    CHECK(hr == S_OK && sm, "CoInternetCreateSecurityManager hr=%#lx", (unsigned long)hr);
    if (!sm) return;

    /* 4a. Wildcard '*' subkey under ZoneMap\Domains */
    reg_put_dw(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains\\zm1440w.invalid\\*", L"http", URLZONE_TRUSTED);
    zm_reload(sm);
    CHECK(zm_map(sm, L"http://sub.zm1440w.invalid/") == URLZONE_TRUSTED, "Domains\\* single subdomain");
    CHECK(zm_map(sm, L"http://a.b.zm1440w.invalid/") == URLZONE_TRUSTED, "Domains\\* multi subdomain");

    /* 4b. ZoneMap\Ranges IPv4 range & wildcard octet */
    reg_put_sz(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Ranges\\RangeZm1440A", L":Range", L"198.51.100.10-198.51.100.50");
    reg_put_dw(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Ranges\\RangeZm1440A", L"http", URLZONE_TRUSTED);
    reg_put_sz(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Ranges\\RangeZm1440B", L":Range", L"203.0.113.*");
    reg_put_dw(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Ranges\\RangeZm1440B", L"https", URLZONE_UNTRUSTED);
    zm_reload(sm);
    CHECK(zm_map(sm, L"http://198.51.100.42/") == URLZONE_TRUSTED, "Ranges in-range IPv4");
    CHECK(zm_map(sm, L"http://198.51.100.99/") == URLZONE_INTERNET, "Ranges out-of-range IPv4");
    CHECK(zm_map(sm, L"https://203.0.113.7/") == URLZONE_UNTRUSTED, "Ranges wildcard IPv4");

    /* 4c. ZoneMap\ProtocolDefaults */
    reg_put_dw(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\ProtocolDefaults", L"zmproto1440", URLZONE_TRUSTED);
    zm_reload(sm);
    CHECK(zm_map(sm, L"zmproto1440://host.invalid/p") == URLZONE_TRUSTED, "ProtocolDefaults custom scheme");

    /* 4d. Group Policy precedence (HKLM Policies beats HKCU user) + Security_HKLM_only */
    reg_put_dw(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains\\zm1440p.invalid", L"http", URLZONE_TRUSTED);
    reg_put_dw(HKEY_LOCAL_MACHINE, L"Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains\\zm1440p.invalid", L"http", URLZONE_UNTRUSTED);
    reg_put_dw(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains\\zm1440h.invalid", L"http", URLZONE_TRUSTED);
    reg_put_dw(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains\\zm1440h.invalid", L"http", URLZONE_INTRANET);
    zm_reload(sm);
    CHECK(zm_map(sm, L"http://zm1440p.invalid/") == URLZONE_UNTRUSTED, "HKLM Policy ZoneMap overrides HKCU");
    CHECK(zm_map(sm, L"http://zm1440h.invalid/") == URLZONE_TRUSTED, "without Security_HKLM_only, HKCU beats HKLM");

    /* Enable Security_HKLM_only = 1: HKCU ZoneMap and HKCU Zones are ignored */
    reg_put_dw(HKEY_LOCAL_MACHINE, kPolIE, L"Security_HKLM_only", 1);
    zm_reload(sm);
    CHECK(zm_map(sm, L"http://zm1440h.invalid/") == URLZONE_INTRANET, "Security_HKLM_only ignores HKCU ZoneMap");
    CHECK(zm_map(sm, L"http://198.51.100.42/") == URLZONE_INTERNET, "Security_HKLM_only ignores HKCU Ranges");

    /* Policy Zones action override beats HKCU Zones */
    reg_put_dw(HKEY_LOCAL_MACHINE, L"Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Zones\\2", L"1400", URLPOLICY_DISALLOW);
    reg_put_dw(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains\\zm1440polz.invalid", L"http", URLZONE_TRUSTED);
    zm_reload(sm);
    DWORD pol = 99;
    hr = IInternetSecurityManager_ProcessUrlAction(sm, L"http://zm1440polz.invalid/", URLACTION_SCRIPT_RUN, (BYTE *)&pol, sizeof(pol), NULL, 0, PUAF_NOUI, 0);
    CHECK(hr == S_FALSE && pol == URLPOLICY_DISALLOW, "Policy Zones\\2\\1400 overrides default hr=%#lx pol=%lu", (unsigned long)hr, (unsigned long)pol);
    reg_del_val(HKEY_LOCAL_MACHINE, kPolIE, L"Security_HKLM_only");

    /* 4e. Non-trailing IPv4 wildcard must NOT overmatch */
    reg_put_sz(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Ranges\\RangeZm1440Bad", L":Range", L"10.*.1.1");
    reg_put_dw(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Ranges\\RangeZm1440Bad", L"http", URLZONE_TRUSTED);
    zm_reload(sm);
    CHECK(zm_map(sm, L"http://10.5.99.99/") == URLZONE_INTERNET, "non-trailing IPv4 wildcard rejected");

    /* 4f. IntranetName=0 disables dotless-host Intranet mapping */
    reg_put_dw(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap", L"IntranetName", 0);
    zm_reload(sm);
    CHECK(zm_map(sm, L"http://zm1440dotless/") == URLZONE_INTERNET, "IntranetName=0 maps dotless to Internet");
    reg_del_val(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap", L"IntranetName");
    zm_reload(sm);
    CHECK(zm_map(sm, L"http://zm1440dotless/") == URLZONE_INTRANET, "default IntranetName maps dotless to Intranet");

    /* 4g. IEHarden: HKCU=0 overrides HKLM=1 (Domains), HKCU=1 uses EscDomains */
    reg_put_dw(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains\\zm1440esc.invalid", L"http", URLZONE_TRUSTED);
    reg_put_dw(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\EscDomains\\zm1440esc.invalid", L"http", URLZONE_UNTRUSTED);
    reg_put_dw(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap", L"IEHarden", 1);
    reg_put_dw(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap", L"IEHarden", 0);
    zm_reload(sm);
    CHECK(zm_map(sm, L"http://zm1440esc.invalid/") == URLZONE_TRUSTED, "HKCU IEHarden=0 overrides HKLM IEHarden=1");
    reg_put_dw(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap", L"IEHarden", 1);
    zm_reload(sm);
    CHECK(zm_map(sm, L"http://zm1440esc.invalid/") == URLZONE_UNTRUSTED, "HKCU IEHarden=1 selects EscDomains");
    reg_del_val(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap", L"IEHarden");
    reg_del_val(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap", L"IEHarden");

    /* 4h. Deleted ZoneMap is not recreated once Zones\0 exists */
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap");
    IInternetSecurityManager *sm2 = NULL;
    CHECK(CoInternetCreateSecurityManager(NULL, &sm2, 0) == S_OK && sm2, "CoInternetCreateSecurityManager after ZoneMap delete");
    if (sm2) {
        CHECK(zm_map(sm2, L"http://example.invalid/") == URLZONE_INTERNET, "MapUrlToZone with deleted ZoneMap");
        HKEY hchk = NULL;
        LONG ro = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap", 0, KEY_READ, &hchk);
        if (ro == ERROR_SUCCESS && hchk) RegCloseKey(hchk);
        CHECK(ro == ERROR_FILE_NOT_FOUND, "deleted ZoneMap not recreated ro=%ld", (long)ro);
        IInternetSecurityManager_Release(sm2);
    }
    /* Recreate ZoneMap\Domains for clean post-test state */
    {
        HKEY hrest = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains",
                            0, NULL, 0, KEY_WRITE, NULL, &hrest, NULL) == ERROR_SUCCESS && hrest)
            RegCloseKey(hrest);
    }

    /* Cleanup remaining HKLM/Policy test keys */
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains\\zm1440h.invalid");
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains\\zm1440polz.invalid");
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains\\zm1440p.invalid");
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Zones\\2");
    (void)kIE;
    zm_reload(sm);
    IInternetSecurityManager_Release(sm);
}

/* ============================================================================
 * 5. SNU-3: qmgr BITS_JOB_PROPERTY_MAX_DOWNLOAD_SIZE enforcement
 * ============================================================================ */

static SOCKET g_bits_lsock = INVALID_SOCKET;
static volatile LONG g_bits_stop;
static char g_bits_payload[8192];

static void bits_send_all(SOCKET s, const char *p, int n)
{
    while (n > 0) {
        int k = send(s, p, n, 0);
        if (k <= 0) break;
        p += k;
        n -= k;
    }
}

static DWORD WINAPI bits_srv_thread(void *p)
{
    (void)p;
    while (!g_bits_stop) {
        SOCKET c = accept(g_bits_lsock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[1024] = "";
        int got = recv(c, req, sizeof(req) - 1, 0);
        if (got > 0) {
            char hdr[256];
            if (!strncmp(req, "GET /exact ", 11)) {
                int n = snprintf(hdr, sizeof(hdr), "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n");
                bits_send_all(c, hdr, n);
                bits_send_all(c, g_bits_payload, 4096);
            } else if (!strncmp(req, "GET /over_cl ", 13)) {
                int n = snprintf(hdr, sizeof(hdr), "HTTP/1.1 200 OK\r\nContent-Length: 8192\r\nConnection: close\r\n\r\n");
                bits_send_all(c, hdr, n);
                bits_send_all(c, g_bits_payload, 8192);
            } else if (!strncmp(req, "GET /over_dyn ", 14)) {
                int n = snprintf(hdr, sizeof(hdr), "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
                bits_send_all(c, hdr, n);
                bits_send_all(c, g_bits_payload, 8192);
            } else if (!strncmp(req, "GET /part ", 10)) {
                int n = snprintf(hdr, sizeof(hdr), "HTTP/1.1 200 OK\r\nContent-Length: 3000\r\nConnection: close\r\n\r\n");
                bits_send_all(c, hdr, n);
                bits_send_all(c, g_bits_payload, 3000);
            } else {
                int n = snprintf(hdr, sizeof(hdr), "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                bits_send_all(c, hdr, n);
            }
        }
        closesocket(c);
    }
    return 0;
}

static BG_JOB_STATE wait_bits_state(IBackgroundCopyJob *job)
{
    BG_JOB_STATE st = BG_JOB_STATE_QUEUED;
    for (int i = 0; i < 300; i++) {
        IBackgroundCopyJob_GetState(job, &st);
        if (st == BG_JOB_STATE_TRANSFERRED || st == BG_JOB_STATE_ERROR || st == BG_JOB_STATE_TRANSIENT_ERROR)
            return st;
        Sleep(10);
    }
    return st;
}

static HRESULT get_bits_error_code(IBackgroundCopyJob *job)
{
    IBackgroundCopyError *err = NULL;
    HRESULT code = S_OK;
    if (IBackgroundCopyJob_GetError(job, &err) == S_OK && err) {
        BG_ERROR_CONTEXT ctx = BG_ERROR_CONTEXT_NONE;
        IBackgroundCopyError_GetError(err, &ctx, &code);
        IBackgroundCopyError_Release(err);
    }
    return code;
}

static void test_bits_max_download_size(void)
{
    for (int i = 0; i < (int)sizeof(g_bits_payload); i++) g_bits_payload[i] = (char)('A' + (i % 26));

    g_bits_lsock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    int al = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(g_bits_lsock, (struct sockaddr *)&a, sizeof(a)) == 0 && listen(g_bits_lsock, 16) == 0 &&
          getsockname(g_bits_lsock, (struct sockaddr *)&a, &al) == 0, "bits server listen");
    USHORT port = ntohs(a.sin_port);
    g_bits_stop = 0;
    HANDLE hsrv = CreateThread(NULL, 0, bits_srv_thread, NULL, 0, NULL);

    IBackgroundCopyManager *mgr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_BackgroundCopyManager, NULL, CLSCTX_LOCAL_SERVER,
                                  &IID_IBackgroundCopyManager, (void **)&mgr);
    CHECK(hr == S_OK && mgr, "CoCreateInstance(BITS) hr=%#lx", (unsigned long)hr);
    if (mgr) {
        WCHAR tmpdir[MAX_PATH] = L"";
        GetTempPathW(MAX_PATH, tmpdir);
        DWORD pid = GetCurrentProcessId();

        /* 5a. Within cap (4096 <= 4096) succeeds */
        {
            GUID id;
            IBackgroundCopyJob *job = NULL;
            IBackgroundCopyJob5 *job5 = NULL;
            WCHAR url[128], dst[MAX_PATH];
            swprintf(url, 128, L"http://127.0.0.1:%u/exact", (unsigned)port);
            swprintf(dst, MAX_PATH, L"%ls\\snu3_exact_%lu.bin", tmpdir, (unsigned long)pid);
            DeleteFileW(dst);
            CHECK(IBackgroundCopyManager_CreateJob(mgr, L"snu3_exact", BG_JOB_TYPE_DOWNLOAD, &id, &job) == S_OK && job, "CreateJob exact");
            if (job) {
                CHECK(IBackgroundCopyJob_QueryInterface(job, &IID_IBackgroundCopyJob5, (void **)&job5) == S_OK && job5, "QI Job5");
                if (job5) {
                    BITS_JOB_PROPERTY_VALUE v;
                    memset(&v, 0, sizeof(v));
                    v.Uint64 = 4096;
                    CHECK(IBackgroundCopyJob5_SetProperty(job5, BITS_JOB_PROPERTY_MAX_DOWNLOAD_SIZE, v) == S_OK, "SetProperty max=4096");
                    IBackgroundCopyJob5_Release(job5);
                }
                CHECK(IBackgroundCopyJob_AddFile(job, url, dst) == S_OK, "AddFile exact");
                CHECK(IBackgroundCopyJob_Resume(job) == S_OK, "Resume exact");
                BG_JOB_STATE st = wait_bits_state(job);
                CHECK(st == BG_JOB_STATE_TRANSFERRED, "exact within cap state=%d (err=%#lx)", (int)st, (unsigned long)get_bits_error_code(job));
                CHECK(IBackgroundCopyJob_Complete(job) == S_OK, "Complete exact");
                WIN32_FILE_ATTRIBUTE_DATA fad;
                CHECK(GetFileAttributesExW(dst, GetFileExInfoStandard, &fad) && fad.nFileSizeLow == 4096, "exact file size");
                DeleteFileW(dst);
                IBackgroundCopyJob_Release(job);
            }
        }

        /* 5b. Exceeds cap via Content-Length (8192 > 4096) -> BG_JOB_STATE_ERROR + BG_E_MAX_DOWNLOAD_SIZE_LIMIT_REACHED */
        {
            GUID id;
            IBackgroundCopyJob *job = NULL;
            IBackgroundCopyJob5 *job5 = NULL;
            WCHAR url[128], dst[MAX_PATH];
            swprintf(url, 128, L"http://127.0.0.1:%u/over_cl", (unsigned)port);
            swprintf(dst, MAX_PATH, L"%ls\\snu3_overcl_%lu.bin", tmpdir, (unsigned long)pid);
            DeleteFileW(dst);
            CHECK(IBackgroundCopyManager_CreateJob(mgr, L"snu3_overcl", BG_JOB_TYPE_DOWNLOAD, &id, &job) == S_OK && job, "CreateJob over_cl");
            if (job) {
                if (IBackgroundCopyJob_QueryInterface(job, &IID_IBackgroundCopyJob5, (void **)&job5) == S_OK && job5) {
                    BITS_JOB_PROPERTY_VALUE v;
                    memset(&v, 0, sizeof(v));
                    v.Uint64 = 4096;
                    CHECK(IBackgroundCopyJob5_SetProperty(job5, BITS_JOB_PROPERTY_MAX_DOWNLOAD_SIZE, v) == S_OK, "SetProperty max=4096");
                    IBackgroundCopyJob5_Release(job5);
                }
                CHECK(IBackgroundCopyJob_AddFile(job, url, dst) == S_OK, "AddFile over_cl");
                CHECK(IBackgroundCopyJob_Resume(job) == S_OK, "Resume over_cl");
                BG_JOB_STATE st = wait_bits_state(job);
                HRESULT ec = get_bits_error_code(job);
                CHECK(st == BG_JOB_STATE_ERROR && ec == BG_E_MAX_DOWNLOAD_SIZE_LIMIT_REACHED,
                      "over_cl expected ERROR/0x80200064, got state=%d err=%#lx", (int)st, (unsigned long)ec);
                CHECK(GetFileAttributesW(dst) == INVALID_FILE_ATTRIBUTES, "over_cl dst must not exist");
                IBackgroundCopyJob_Cancel(job);
                IBackgroundCopyJob_Release(job);
            }
        }

        /* 5c. Exceeds cap via streaming dynamic content without Content-Length */
        {
            GUID id;
            IBackgroundCopyJob *job = NULL;
            IBackgroundCopyJob5 *job5 = NULL;
            WCHAR url[128], dst[MAX_PATH];
            swprintf(url, 128, L"http://127.0.0.1:%u/over_dyn", (unsigned)port);
            swprintf(dst, MAX_PATH, L"%ls\\snu3_overdyn_%lu.bin", tmpdir, (unsigned long)pid);
            DeleteFileW(dst);
            CHECK(IBackgroundCopyManager_CreateJob(mgr, L"snu3_overdyn", BG_JOB_TYPE_DOWNLOAD, &id, &job) == S_OK && job, "CreateJob over_dyn");
            if (job) {
                if (IBackgroundCopyJob_QueryInterface(job, &IID_IBackgroundCopyJob5, (void **)&job5) == S_OK && job5) {
                    BITS_JOB_PROPERTY_VALUE v;
                    memset(&v, 0, sizeof(v));
                    v.Enable = TRUE;
                    CHECK(IBackgroundCopyJob5_SetProperty(job5, BITS_JOB_PROPERTY_DYNAMIC_CONTENT, v) == S_OK, "SetProperty dynamic=1");
                    memset(&v, 0, sizeof(v));
                    v.Uint64 = 4096;
                    CHECK(IBackgroundCopyJob5_SetProperty(job5, BITS_JOB_PROPERTY_MAX_DOWNLOAD_SIZE, v) == S_OK, "SetProperty max=4096 dyn");
                    IBackgroundCopyJob5_Release(job5);
                }
                CHECK(IBackgroundCopyJob_AddFile(job, url, dst) == S_OK, "AddFile over_dyn");
                CHECK(IBackgroundCopyJob_Resume(job) == S_OK, "Resume over_dyn");
                BG_JOB_STATE st = wait_bits_state(job);
                HRESULT ec = get_bits_error_code(job);
                BG_JOB_PROGRESS prog;
                memset(&prog, 0, sizeof(prog));
                IBackgroundCopyJob_GetProgress(job, &prog);
                CHECK(st == BG_JOB_STATE_ERROR && ec == BG_E_MAX_DOWNLOAD_SIZE_LIMIT_REACHED && prog.BytesTransferred <= 4096,
                      "over_dyn expected ERROR/0x80200064 <=4096B, got state=%d err=%#lx xfer=%llu",
                      (int)st, (unsigned long)ec, (unsigned long long)prog.BytesTransferred);
                IBackgroundCopyJob_Cancel(job);
                IBackgroundCopyJob_Release(job);
            }
        }

        /* 5d. Multi-file cumulative cap (3000 + 3000 > 5000) */
        {
            GUID id;
            IBackgroundCopyJob *job = NULL;
            IBackgroundCopyJob5 *job5 = NULL;
            WCHAR url[128], dst1[MAX_PATH], dst2[MAX_PATH];
            swprintf(url, 128, L"http://127.0.0.1:%u/part", (unsigned)port);
            swprintf(dst1, MAX_PATH, L"%ls\\snu3_p1_%lu.bin", tmpdir, (unsigned long)pid);
            swprintf(dst2, MAX_PATH, L"%ls\\snu3_p2_%lu.bin", tmpdir, (unsigned long)pid);
            DeleteFileW(dst1);
            DeleteFileW(dst2);
            CHECK(IBackgroundCopyManager_CreateJob(mgr, L"snu3_multi", BG_JOB_TYPE_DOWNLOAD, &id, &job) == S_OK && job, "CreateJob multi");
            if (job) {
                if (IBackgroundCopyJob_QueryInterface(job, &IID_IBackgroundCopyJob5, (void **)&job5) == S_OK && job5) {
                    BITS_JOB_PROPERTY_VALUE v;
                    memset(&v, 0, sizeof(v));
                    v.Uint64 = 5000;
                    CHECK(IBackgroundCopyJob5_SetProperty(job5, BITS_JOB_PROPERTY_MAX_DOWNLOAD_SIZE, v) == S_OK, "SetProperty max=5000");
                    IBackgroundCopyJob5_Release(job5);
                }
                CHECK(IBackgroundCopyJob_AddFile(job, url, dst1) == S_OK, "AddFile p1");
                CHECK(IBackgroundCopyJob_AddFile(job, url, dst2) == S_OK, "AddFile p2");
                CHECK(IBackgroundCopyJob_Resume(job) == S_OK, "Resume multi");
                BG_JOB_STATE st = wait_bits_state(job);
                HRESULT ec = get_bits_error_code(job);
                CHECK(st == BG_JOB_STATE_ERROR && ec == BG_E_MAX_DOWNLOAD_SIZE_LIMIT_REACHED,
                      "multi expected ERROR/0x80200064, got state=%d err=%#lx", (int)st, (unsigned long)ec);
                IBackgroundCopyJob_Cancel(job);
                IBackgroundCopyJob_Release(job);
            }
        }

        /* 5e. Local file:// download over cap (512 > 100) */
        {
            GUID id;
            IBackgroundCopyJob *job = NULL;
            IBackgroundCopyJob5 *job5 = NULL;
            WCHAR src[MAX_PATH], dst[MAX_PATH], url[MAX_PATH + 16];
            swprintf(src, MAX_PATH, L"%ls\\snu3_locsrc_%lu.bin", tmpdir, (unsigned long)pid);
            swprintf(dst, MAX_PATH, L"%ls\\snu3_locdst_%lu.bin", tmpdir, (unsigned long)pid);
            DeleteFileW(dst);
            HANDLE hf = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, g_bits_payload, 512, &wr, NULL);
                CloseHandle(hf);
            }
            swprintf(url, MAX_PATH + 16, L"file://%ls", src);
            CHECK(IBackgroundCopyManager_CreateJob(mgr, L"snu3_local", BG_JOB_TYPE_DOWNLOAD, &id, &job) == S_OK && job, "CreateJob local");
            if (job) {
                if (IBackgroundCopyJob_QueryInterface(job, &IID_IBackgroundCopyJob5, (void **)&job5) == S_OK && job5) {
                    BITS_JOB_PROPERTY_VALUE v;
                    memset(&v, 0, sizeof(v));
                    v.Uint64 = 100;
                    CHECK(IBackgroundCopyJob5_SetProperty(job5, BITS_JOB_PROPERTY_MAX_DOWNLOAD_SIZE, v) == S_OK, "SetProperty max=100");
                    IBackgroundCopyJob5_Release(job5);
                }
                CHECK(IBackgroundCopyJob_AddFile(job, url, dst) == S_OK, "AddFile local");
                CHECK(IBackgroundCopyJob_Resume(job) == S_OK, "Resume local");
                BG_JOB_STATE st = wait_bits_state(job);
                HRESULT ec = get_bits_error_code(job);
                CHECK(st == BG_JOB_STATE_ERROR && ec == BG_E_MAX_DOWNLOAD_SIZE_LIMIT_REACHED,
                      "local file:// expected ERROR/0x80200064, got state=%d err=%#lx", (int)st, (unsigned long)ec);
                IBackgroundCopyJob_Cancel(job);
                IBackgroundCopyJob_Release(job);
            }
            DeleteFileW(src);
        }

        IBackgroundCopyManager_Release(mgr);
    }

    g_bits_stop = 1;
    closesocket(g_bits_lsock);
    WaitForSingleObject(hsrv, 3000);
    CloseHandle(hsrv);
}

int main(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_shdocvw_resolve();
    test_comdlg_set_control_label();
    test_ws_message_concurrency();
    test_urlmon_zonemap_precedence();
    test_bits_max_download_size();

    CoUninitialize();
    WSACleanup();
    if (!g_fails) printf("TEST_P2_SH_WS_ZM_SNU3_1440 OK\n");
    return (int)g_fails;
}
