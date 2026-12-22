/*
 * Wave CC (1439): Win11 26100 regression tests for:
 *  1. COM CoMarshalInterface(MSHLFLAGS_TABLESTRONG) -> CoDisconnectObject -> CoUnmarshalInterface
 *     same-apartment CO_E_OBJNOTCONNECTED vs cross-apartment TABLEWEAK CO_E_OBJNOTREG (src/marshal.cpp)
 *  2. Edit EM_SETSEL unfocused WM_CTLCOLOREDIT suppression & ES_NOHIDESEL / ComboBox killfocus
 *     (src/stdctrls.cpp, user32:msg:16422)
 *  3. Clipboard viewer re-entrant WM_DRAWCLIPBOARD suppression & guard cleanup
 *     (src/clipboard.cpp, user32:msg:18844)
 *  4. UnregisterDeviceNotification faulting-pointer ERROR_SERVICE_SPECIFIC_ERROR parity
 *     (src/devenum.cpp, user32:input:5661)
 *  5. HKLM\System\CurrentControlSet\Control\Keyboard Layouts\<KLID> Layout File/Text seeding
 *     (src/registry.cpp, user32:input:795)
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <dbt.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ------------------------------------------------------------------ 1. COM marshal disconnect */
static LONG g_obj_refs = 1;
static HRESULT WINAPI obj_qi(IUnknown *u, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = u; InterlockedIncrement(&g_obj_refs); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI obj_addref(IUnknown *u) { (void)u; return (ULONG)InterlockedIncrement(&g_obj_refs); }
static ULONG WINAPI obj_release(IUnknown *u) { (void)u; return (ULONG)InterlockedDecrement(&g_obj_refs); }
static IUnknownVtbl g_obj_vtbl = { obj_qi, obj_addref, obj_release };
static IUnknown g_obj = { &g_obj_vtbl };

struct xapt_ctx {
    IStream *st;
    HANDLE ready, quit;
    HRESULT marshal_hr, release_hr;
};

static DWORD WINAPI xapt_host_thread(void *arg)
{
    struct xapt_ctx *c = (struct xapt_ctx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    c->marshal_hr = CoMarshalInterface(c->st, &IID_IUnknown, &g_obj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLEWEAK);
    LARGE_INTEGER z = {{0, 0}};
    IStream_Seek(c->st, z, STREAM_SEEK_SET, NULL);
    c->release_hr = CoReleaseMarshalData(c->st);
    SetEvent(c->ready);
    WaitForSingleObject(c->quit, 5000);
    CoUninitialize();
    return 0;
}

static void test_marshal_disconnect(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx: 0x%08lx", hr);

    /* 1a. Same-apartment TABLESTRONG -> CoDisconnectObject -> CO_E_OBJNOTCONNECTED */
    IStream *st = NULL;
    LARGE_INTEGER z = {{0, 0}};
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK && st, "CreateStreamOnHGlobal");
    if (st) {
        g_obj_refs = 1;
        CHECK(CoMarshalInterface(st, &IID_IUnknown, &g_obj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG) == S_OK,
              "TABLESTRONG marshal");
        CHECK(CoDisconnectObject(&g_obj, 0) == S_OK && g_obj_refs == 1,
              "CoDisconnectObject refs=%ld", g_obj_refs);
        IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
        void *got = (void *)(ULONG_PTR)1;
        hr = CoUnmarshalInterface(st, &IID_IUnknown, &got);
        CHECK(hr == CO_E_OBJNOTCONNECTED && got == NULL,
              "same-apt TABLESTRONG unmarshal after disconnect: hr=0x%08lx got=%p", hr, got);
        IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
        CHECK(CoReleaseMarshalData(st) == S_OK && g_obj_refs == 1,
              "CoReleaseMarshalData after disconnect refs=%ld", g_obj_refs);
        IStream_Release(st);
    }

    /* 1a2. Same-apartment TABLESTRONG -> CoReleaseMarshalData -> CO_E_OBJNOTREG (marshal.c:132 parity) */
    st = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK && st, "CreateStreamOnHGlobal rel");
    if (st) {
        g_obj_refs = 1;
        CHECK(CoMarshalInterface(st, &IID_IUnknown, &g_obj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG) == S_OK,
              "TABLESTRONG marshal for release");
        IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
        CHECK(CoReleaseMarshalData(st) == S_OK && g_obj_refs == 1, "TABLESTRONG release");
        IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
        void *got = (void *)(ULONG_PTR)1;
        hr = CoUnmarshalInterface(st, &IID_IUnknown, &got);
        CHECK(hr == CO_E_OBJNOTREG && got == NULL,
              "same-apt TABLESTRONG unmarshal after release: hr=0x%08lx got=%p", hr, got);
        IStream_Release(st);
    }

    /* 1b. Same-apartment NORMAL double unmarshal -> CO_E_OBJNOTCONNECTED */
    st = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK && st, "CreateStreamOnHGlobal normal");
    if (st) {
        g_obj_refs = 1;
        CHECK(CoMarshalInterface(st, &IID_IUnknown, &g_obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK,
              "NORMAL marshal");
        IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
        IUnknown *p1 = NULL;
        CHECK(CoUnmarshalInterface(st, &IID_IUnknown, (void **)&p1) == S_OK && p1, "1st normal unmarshal");
        IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
        void *p2 = (void *)(ULONG_PTR)1;
        hr = CoUnmarshalInterface(st, &IID_IUnknown, &p2);
        CHECK(hr == CO_E_OBJNOTCONNECTED && p2 == NULL,
              "2nd normal unmarshal: hr=0x%08lx p2=%p", hr, p2);
        if (p1) IUnknown_Release(p1);
        CHECK(g_obj_refs == 1, "normal unmarshal refs=%ld", g_obj_refs);
        IStream_Release(st);
    }

    /* 1c. Cross-apartment TABLEWEAK after CoReleaseMarshalData -> CO_E_OBJNOTREG */
    st = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK && st, "CreateStreamOnHGlobal xapt");
    if (st) {
        g_obj_refs = 1;
        struct xapt_ctx ctx = { st, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), E_FAIL, E_FAIL };
        HANDLE th = CreateThread(NULL, 0, xapt_host_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread xapt");
        if (th) {
            WaitForSingleObject(ctx.ready, 5000);
            CHECK(ctx.marshal_hr == S_OK && ctx.release_hr == S_OK,
                  "xapt TABLEWEAK marshal=0x%08lx release=0x%08lx", ctx.marshal_hr, ctx.release_hr);
            IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
            void *p = (void *)(ULONG_PTR)1;
            hr = CoUnmarshalInterface(st, &IID_IUnknown, &p);
            CHECK(hr == CO_E_OBJNOTREG && p == NULL,
                  "xapt TABLEWEAK unmarshal after release: hr=0x%08lx p=%p", hr, p);
            SetEvent(ctx.quit);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CloseHandle(ctx.ready);
        CloseHandle(ctx.quit);
        IStream_Release(st);
    }

    CoUninitialize();
}

/* ------------------------------------------------------------------ 2. Edit EM_SETSEL WM_CTLCOLOREDIT */
static int g_ctlcolor_cnt = 0;
static int g_ctlcolor_before_focus = 0;
static int g_got_edit_setfocus = 0;
static WNDPROC g_old_edit_proc = NULL;
static HWND g_nested_kf_edit = NULL;
static int g_nested_kf_armed = 0;
static int g_ctlcolor_after_nested_kf = 0;
static int g_nested_kf_ran = 0;

static LRESULT CALLBACK edit_watch_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETFOCUS) {
        g_ctlcolor_before_focus = g_ctlcolor_cnt;
        g_got_edit_setfocus++;
    }
    return CallWindowProcA(g_old_edit_proc, h, m, wp, lp);
}

static LRESULT CALLBACK dlg_watch_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CTLCOLOREDIT) {
        g_ctlcolor_cnt++;
        if (g_nested_kf_ran) g_ctlcolor_after_nested_kf++;
    } else if (m == WM_COMMAND && LOWORD(wp) == 3 && HIWORD(wp) == CBN_SELENDCANCEL && g_nested_kf_armed) {
        g_nested_kf_armed = 0;
        SendMessageA(g_nested_kf_edit, WM_KILLFOCUS, 0, 0);
        /* Re-select so outer CBEC_KILLCOMBOFOCUS's EM_SETSEL(0,0) has a real selection change to clear. */
        SendMessageA(g_nested_kf_edit, EM_SETSEL, 0, 3);
        g_nested_kf_ran = 1;
        g_ctlcolor_after_nested_kf = 0;
    }
    return DefDlgProcA(h, m, wp, lp);
}

static void test_edit_setsel_ctlcolor(void)
{
    HINSTANCE hi = GetModuleHandleA(NULL);
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = dlg_watch_proc;
    wc.hInstance = hi;
    wc.cbWndExtra = DLGWINDOWEXTRA;
    wc.lpszClassName = "WaveCcDlg";
    RegisterClassA(&wc);

    WNDCLASSA ewc = {0};
    CHECK(GetClassInfoA(NULL, "Edit", &ewc), "GetClassInfoA Edit");
    g_old_edit_proc = ewc.lpfnWndProc;
    ewc.hInstance = hi;
    ewc.lpfnWndProc = edit_watch_proc;
    ewc.lpszClassName = "WaveCcEdit";
    RegisterClassA(&ewc);

    HWND hdlg = CreateWindowExA(WS_EX_DLGMODALFRAME, "WaveCcDlg", NULL,
                                WS_VISIBLE | WS_CAPTION | WS_SYSMENU | WS_DLGFRAME,
                                0, 0, 200, 140, NULL, NULL, hi, NULL);
    HWND hedit1 = CreateWindowExA(0, "WaveCcEdit", NULL,
                                  WS_CHILD | WS_BORDER | WS_VISIBLE | WS_TABSTOP,
                                  10, 10, 120, 22, hdlg, (HMENU)1, hi, NULL);
    HWND hedit_nohidesel = CreateWindowExA(0, "Edit", NULL,
                                           WS_CHILD | WS_BORDER | WS_VISIBLE | ES_NOHIDESEL,
                                           10, 40, 120, 22, hdlg, (HMENU)2, hi, NULL);
    HWND hcombo = CreateWindowExA(0, "ComboBox", "abc",
                                  WS_CHILD | WS_VISIBLE | CBS_DROPDOWN,
                                  10, 70, 120, 80, hdlg, (HMENU)3, hi, NULL);
    CHECK(hdlg && hedit1 && hedit_nohidesel && hcombo, "create controls");

    SendMessageA(hedit1, WM_SETTEXT, 0, (LPARAM)"hello");
    SendMessageA(hedit_nohidesel, WM_SETTEXT, 0, (LPARAM)"world");

    /* 2a. DefDlgProc(WM_SETFOCUS) on unfocused Edit: EM_SETSEL before SetFocus must NOT emit WM_CTLCOLOREDIT */
    SetFocus(NULL);
    g_ctlcolor_cnt = 0;
    g_ctlcolor_before_focus = -1;
    g_got_edit_setfocus = 0;
    DefDlgProcA(hdlg, WM_SETFOCUS, 0, 0);
    CHECK(GetFocus() == hedit1, "DefDlgProc(WM_SETFOCUS) focused hedit1");
    CHECK(SendMessageA(hedit1, EM_GETSEL, 0, 0) == MAKELRESULT(0, 5), "hedit1 selection 0..5");
    CHECK(g_got_edit_setfocus == 1 && g_ctlcolor_before_focus == 0,
          "no WM_CTLCOLOREDIT before WM_SETFOCUS (before=%d total=%d)", g_ctlcolor_before_focus, g_ctlcolor_cnt);
    CHECK(g_ctlcolor_cnt == 1, "WM_SETFOCUS emitted 1 WM_CTLCOLOREDIT (got %d)", g_ctlcolor_cnt);

    /* 2b. Unfocused Edit WITHOUT ES_NOHIDESEL: EM_SETSEL emits 0 WM_CTLCOLOREDIT */
    SetFocus(NULL);
    SendMessageA(hedit1, EM_SETSEL, 0, 0);
    g_ctlcolor_cnt = 0;
    SendMessageA(hedit1, EM_SETSEL, 1, 4);
    CHECK(g_ctlcolor_cnt == 0, "unfocused Edit EM_SETSEL emits 0 WM_CTLCOLOREDIT (got %d)", g_ctlcolor_cnt);

    /* 2c. Unfocused Edit WITH ES_NOHIDESEL: EM_SETSEL DOES emit WM_CTLCOLOREDIT */
    SendMessageA(hedit_nohidesel, EM_SETSEL, 0, 0);
    g_ctlcolor_cnt = 0;
    SendMessageA(hedit_nohidesel, EM_SETSEL, 0, 4);
    CHECK(g_ctlcolor_cnt == 1, "unfocused ES_NOHIDESEL Edit EM_SETSEL emits 1 WM_CTLCOLOREDIT (got %d)", g_ctlcolor_cnt);

    /* 2d. ComboBox child Edit losing focus still emits WM_CTLCOLOREDIT on CBEC_KILLCOMBOFOCUS EM_SETSEL(0,0) */
    SetFocus(hcombo);
    g_ctlcolor_cnt = 0;
    SetFocus(hdlg);
    CHECK(g_ctlcolor_cnt >= 1, "ComboBox killfocus EM_SETSEL(0,0) still emits WM_CTLCOLOREDIT (got %d)", g_ctlcolor_cnt);

    /* 2e. Nested WM_KILLFOCUS inside CBN_SELENDCANCEL must restore e->in_killfocus so outer EM_SETSEL(0,0) still emits WM_CTLCOLOREDIT */
    COMBOBOXINFO cbi = { sizeof(cbi) };
    CHECK(GetComboBoxInfo(hcombo, &cbi) && cbi.hwndItem != NULL, "GetComboBoxInfo hcombo");
    if (cbi.hwndItem) {
        SetFocus(hcombo);
        SendMessageA(cbi.hwndItem, EM_SETSEL, 0, 3);
        g_nested_kf_edit = cbi.hwndItem;
        g_nested_kf_armed = 1;
        g_nested_kf_ran = 0;
        g_ctlcolor_after_nested_kf = 0;
        SetFocus(hdlg);
        g_nested_kf_ran = 0;
        g_nested_kf_edit = NULL;
        CHECK(g_ctlcolor_after_nested_kf >= 1,
              "outer CBEC_KILLCOMBOFOCUS EM_SETSEL(0,0) emits WM_CTLCOLOREDIT after nested WM_KILLFOCUS (got %d)",
              g_ctlcolor_after_nested_kf);
    }

    DestroyWindow(hdlg);
}

/* ------------------------------------------------------------------ 3. Clipboard recursive WM_DRAWCLIPBOARD */
static int g_draw_clip_cnt = 0;
static WPARAM g_draw_clip_wps[8];
static int g_recurse_on_draw = 0;

static LRESULT CALLBACK clip_viewer_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DRAWCLIPBOARD) {
        if (g_recurse_on_draw) {
            g_recurse_on_draw = 0;
            if (OpenClipboard(h)) {
                EmptyClipboard();
                CloseClipboard();
            }
        }
        if (g_draw_clip_cnt < 8) g_draw_clip_wps[g_draw_clip_cnt] = wp;
        g_draw_clip_cnt++;
        return 0;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static LONG g_exit_thread_draw_seen = 0;
static LRESULT CALLBACK clip_exit_viewer_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DRAWCLIPBOARD) {
        InterlockedIncrement(&g_exit_thread_draw_seen);
        ExitThread(0);
    }
    return DefWindowProcA(h, m, wp, lp);
}

static DWORD WINAPI clip_exit_worker(void *arg)
{
    (void)arg;
    HWND w = CreateWindowExA(0, "WaveCcClipExit", "ve", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40, NULL, NULL, GetModuleHandleA(NULL), NULL);
    if (w) {
        /* SetClipboardViewer delivers WM_DRAWCLIPBOARD synchronously on this thread, which calls ExitThread(0). */
        SetClipboardViewer(w);
        DestroyWindow(w);
    }
    return 1;
}

static DWORD WINAPI clip_reuse_worker(void *arg)
{
    int *got_draw = (int *)arg;
    *got_draw = 0;
    HWND w = CreateWindowExA(0, "WaveCcClip", "vr", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40, NULL, NULL, GetModuleHandleA(NULL), NULL);
    if (w) {
        g_draw_clip_cnt = 0;
        g_recurse_on_draw = 0;
        HWND prev = SetClipboardViewer(w);
        *got_draw = g_draw_clip_cnt;
        ChangeClipboardChain(w, prev);
        DestroyWindow(w);
    }
    return 0;
}

static void test_clipboard_recursive_draw(void)
{
    HINSTANCE hi = GetModuleHandleA(NULL);
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = clip_viewer_proc;
    wc.hInstance = hi;
    wc.lpszClassName = "WaveCcClip";
    RegisterClassA(&wc);

    WNDCLASSA wc2 = {0};
    wc2.lpfnWndProc = clip_exit_viewer_proc;
    wc2.hInstance = hi;
    wc2.lpszClassName = "WaveCcClipExit";
    RegisterClassA(&wc2);

    HWND w1 = CreateWindowExA(0, "WaveCcClip", "v1", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, hi, NULL);
    HWND w2 = CreateWindowExA(0, "WaveCcClip", "v2", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, hi, NULL);
    CHECK(w1 && w2, "create clip windows");

    HWND orig = SetClipboardViewer(w1);
    g_draw_clip_cnt = 0;
    g_recurse_on_draw = 1;
    CHECK(OpenClipboard(w2) && EmptyClipboard() && CloseClipboard(), "clear clipboard as w2");
    CHECK(g_draw_clip_cnt == 1, "recursive WM_DRAWCLIPBOARD suppressed (cnt=%d)", g_draw_clip_cnt);
    CHECK(g_draw_clip_wps[0] == (WPARAM)w2, "WM_DRAWCLIPBOARD wParam=%p expected w2=%p",
          (void *)g_draw_clip_wps[0], (void *)w2);
    CHECK(GetClipboardOwner() == w1, "clipboard owner updated to w1 inside handler");

    /* Guard must be cleared so subsequent clipboard changes still notify viewer */
    g_draw_clip_cnt = 0;
    g_recurse_on_draw = 0;
    CHECK(OpenClipboard(w2) && EmptyClipboard() && CloseClipboard(), "2nd clear clipboard as w2");
    CHECK(g_draw_clip_cnt == 1 && g_draw_clip_wps[0] == (WPARAM)w2,
          "post-recursion WM_DRAWCLIPBOARD delivered (cnt=%d)", g_draw_clip_cnt);

    ChangeClipboardChain(w1, orig);
    DestroyWindow(w1);
    DestroyWindow(w2);

    /* ExitThread inside WM_DRAWCLIPBOARD must not poison subsequent worker threads reusing pthread_t */
    g_exit_thread_draw_seen = 0;
    HANDLE et = CreateThread(NULL, 0, clip_exit_worker, NULL, 0, NULL);
    CHECK(et != NULL, "create clip_exit_worker");
    if (et) {
        DWORD wr = WaitForSingleObject(et, 5000);
        DWORD ec = 99;
        GetExitCodeThread(et, &ec);
        CloseHandle(et);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0 && g_exit_thread_draw_seen == 1,
              "clip_exit_worker exited in WM_DRAWCLIPBOARD (wr=%lu ec=%lu seen=%ld)", wr, ec, g_exit_thread_draw_seen);
    }
    for (int i = 0; i < 4; i++) {
        int got = 0;
        HANDLE rt = CreateThread(NULL, 0, clip_reuse_worker, &got, 0, NULL);
        CHECK(rt != NULL, "create clip_reuse_worker %d", i);
        if (rt) {
            WaitForSingleObject(rt, 5000);
            CloseHandle(rt);
        }
        CHECK(got == 1, "reused worker %d still receives WM_DRAWCLIPBOARD (got=%d)", i, got);
    }
}

/* ------------------------------------------------------------------ 4. UnregisterDeviceNotification */
static void test_unregister_devnotify(void)
{
    const char *readable_garbage = "not a devnotify";
    SetLastError(0xdeadbeef);
    CHECK(!UnregisterDeviceNotification(NULL) && GetLastError() == ERROR_INVALID_HANDLE,
          "NULL -> ERROR_INVALID_HANDLE (gle=%lu)", GetLastError());

    SetLastError(0xdeadbeef);
    CHECK(!UnregisterDeviceNotification((HDEVNOTIFY)readable_garbage) && GetLastError() == ERROR_INVALID_HANDLE,
          "readable garbage -> ERROR_INVALID_HANDLE (gle=%lu)", GetLastError());

    SetLastError(0xdeadbeef);
    CHECK(!UnregisterDeviceNotification((HDEVNOTIFY)(ULONG_PTR)0xdeadbeef) && GetLastError() == ERROR_SERVICE_SPECIFIC_ERROR,
          "faulting ptr -> ERROR_SERVICE_SPECIFIC_ERROR (gle=%lu)", GetLastError());

    HWND w = CreateWindowExA(0, "STATIC", "", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, GetModuleHandleA(NULL), NULL);
    DEV_BROADCAST_DEVICEINTERFACE_A flt = {0};
    flt.dbcc_size = sizeof(flt);
    flt.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE;
    HDEVNOTIFY h = RegisterDeviceNotificationA(w, &flt, DEVICE_NOTIFY_WINDOW_HANDLE | DEVICE_NOTIFY_ALL_INTERFACE_CLASSES);
    CHECK(h != NULL, "RegisterDeviceNotificationA");
    if (h) {
        CHECK(UnregisterDeviceNotification(h), "UnregisterDeviceNotification valid");
        SetLastError(0xdeadbeef);
        CHECK(!UnregisterDeviceNotification(h) && GetLastError() == ERROR_INVALID_HANDLE,
              "double UnregisterDeviceNotification -> ERROR_INVALID_HANDLE (gle=%lu)", GetLastError());
    }
    if (w) DestroyWindow(w);
}

/* ------------------------------------------------------------------ 5. Keyboard Layouts registry */
static void test_keyboard_layouts_reg(void)
{
    WCHAR path[MAX_PATH] = L"System\\CurrentControlSet\\Control\\Keyboard Layouts\\";
    WCHAR val[MAX_PATH] = {0};
    DWORD sz = sizeof(val);
    CHECK(GetKeyboardLayoutNameW(path + wcslen(path)), "GetKeyboardLayoutNameW");
    LONG st = RegGetValueW(HKEY_LOCAL_MACHINE, path, L"Layout File", RRF_RT_REG_SZ, NULL, val, &sz);
    CHECK(st == ERROR_SUCCESS && val[0] != 0,
          "active layout %ls Layout File: st=%ld val=%ls", path, st, val);

    sz = sizeof(val);
    st = RegGetValueW(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Control\\Keyboard Layouts\\00000409",
                      L"Layout File", RRF_RT_REG_SZ, NULL, val, &sz);
    CHECK(st == ERROR_SUCCESS && _wcsicmp(val, L"KBDUS.DLL") == 0,
          "00000409 Layout File: st=%ld val=%ls", st, val);

    sz = sizeof(val);
    st = RegGetValueW(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Control\\Keyboard Layouts\\00000407",
                      L"Layout File", RRF_RT_REG_SZ, NULL, val, &sz);
    CHECK(st == ERROR_SUCCESS && _wcsicmp(val, L"KBDGR.DLL") == 0,
          "00000407 Layout File: st=%ld val=%ls", st, val);

    sz = sizeof(val);
    st = RegGetValueW(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Control\\Keyboard Layouts\\0000081a",
                      L"Layout File", RRF_RT_REG_SZ, NULL, val, &sz);
    CHECK(st == ERROR_SUCCESS && _wcsicmp(val, L"KBDYCL.DLL") == 0,
          "0000081a Layout File: st=%ld val=%ls", st, val);
}

int main(void)
{
    test_marshal_disconnect();
    test_edit_setsel_ctlcolor();
    test_clipboard_recursive_draw();
    test_unregister_devnotify();
    test_keyboard_layouts_reg();
    printf("pass=%d fail=%d\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_WAVE_CC_U32_AUX_MARSHAL_1439 OK\n");
    return g_fail ? 1 : 0;
}
