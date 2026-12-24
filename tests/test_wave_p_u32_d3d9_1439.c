/*
 * Regression test for Wave P (1439):
 * 1. explorer.exe IShellDispatch2 slots 32-38 (FindPrinter..ShowBrowserBar) without OOB vtable jump
 *    + IShellWindows Register/Item/FindWindowSW/Revoke (ExpDispRef AppCall).
 * 2. user32_misc: RealChildWindowFromPoint groupbox fallback, WindowFromPoint HTTRANSPARENT,
 *    WaitForInputIdle CUI process -> WAIT_FAILED, RealGetWindowClassW rwlock + SetThreadDesktop exit cleanup.
 * 3. nonclient: WM_NCPAINT HRGN clipping + themed scrollbar hover unclipping.
 * 4. controls (ListBox): WM_CTLCOLORLISTBOX before each WM_DRAWITEM, ODA_FOCUS on WM_SETFOCUS,
 *    WM_LBTRACKPOINT + deferred LBN_SELCHANGE on WM_LBUTTONUP.
 * 5. combobox: CB_SETCURSEL clearing edit on empty list + immediate WM_CTLCOLOREDIT/WM_DRAWITEM on visible
 *    owner-draw combo (skipped when hidden) + WM_SIZE closed-height clamp.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <olectl.h>
#include <exdisp.h>
#include <shlobj.h>
#include <shldisp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s: ", __FILE__, __LINE__, #cond); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

static const GUID SID_STopLevelBrowser_local = { 0x4C96BE40, 0x915C, 0x11CF, { 0x99, 0xD3, 0x00, 0xAA, 0x00, 0x4A, 0xE8, 0x37 } };

/* ------------------------------------------------------------------ 1. Explorer IShellDispatch2 slots 32-38 + ExpDispRef */
typedef struct {
    IDispatchVtbl *lpVtbl;
    LONG refs;
    LONG addrefs;
    LONG releases;
} DummyDisp;

static HRESULT STDMETHODCALLTYPE dd_qi(IDispatch *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        *out = self;
        IDispatch_AddRef(self);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dd_addref(IDispatch *self)
{
    DummyDisp *d = (DummyDisp *)self;
    InterlockedIncrement(&d->addrefs);
    return (ULONG)InterlockedIncrement(&d->refs);
}
static ULONG STDMETHODCALLTYPE dd_release(IDispatch *self)
{
    DummyDisp *d = (DummyDisp *)self;
    InterlockedIncrement(&d->releases);
    return (ULONG)InterlockedDecrement(&d->refs);
}
static HRESULT STDMETHODCALLTYPE dd_gtic(IDispatch *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE dd_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dd_gid(IDispatch *s, REFIID r, LPOLESTR *nm, UINT c, LCID l, DISPID *id) { (void)s; (void)r; (void)nm; (void)c; (void)l; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT STDMETHODCALLTYPE dd_inv(IDispatch *s, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *a) { (void)s; (void)d; (void)r; (void)l; (void)f; (void)p; (void)res; (void)e; (void)a; return DISP_E_MEMBERNOTFOUND; }

static IDispatchVtbl g_dd_vtbl = { dd_qi, dd_addref, dd_release, dd_gtic, dd_gti, dd_gid, dd_inv };

static void test_explorer_shelldispatch2(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", hr);

    IShellWindows *sw = NULL;
    hr = CoCreateInstance(&CLSID_ShellWindows, NULL, CLSCTX_LOCAL_SERVER, &IID_IShellWindows, (void **)&sw);
    CHECK(SUCCEEDED(hr) && sw, "CLSID_ShellWindows hr=%#lx", hr);
    if (!sw) { CoUninitialize(); return; }

    /* Exercise ExpDispRef AddRef/Release via Register / Item / Revoke */
    DummyDisp dd = { &g_dd_vtbl, 1, 0, 0 };
    long cookie = 0;
    hr = IShellWindows_Register(sw, (IDispatch *)&dd, (long)(LONG_PTR)GetDesktopWindow(), SWC_BROWSER, &cookie);
    CHECK(hr == S_OK && cookie != 0, "Register hr=%#lx cookie=%ld", hr, cookie);
    if (hr == S_OK && cookie != 0) {
        VARIANT idx;
        VariantInit(&idx);
        V_VT(&idx) = VT_I4;
        V_I4(&idx) = 0;
        IDispatch *got = NULL;
        hr = IShellWindows_Item(sw, idx, &got);
        CHECK(hr == S_OK && got != NULL, "Item(0) hr=%#lx got=%p", hr, got);
        if (got) IDispatch_Release(got);
        hr = IShellWindows_Revoke(sw, cookie);
        CHECK(hr == S_OK, "Revoke hr=%#lx", hr);
    }

    /* Walk desktop -> IShellBrowser -> IShellView -> IShellFolderViewDual -> IShellDispatch2 */
    VARIANT loc, root, empty, vout;
    long hwnd = 0;
    VariantInit(&loc); VariantInit(&root); VariantInit(&empty); VariantInit(&vout);
    V_VT(&loc) = VT_I4; V_I4(&loc) = CSIDL_DESKTOP;

    IDispatch *disp = NULL;
    IServiceProvider *sp = NULL;
    IShellBrowser *br = NULL;
    IShellView *view = NULL;
    IShellFolderViewDual *fv = NULL;
    IDispatch *app = NULL;
    IShellDispatch2 *sd = NULL;

    hr = IShellWindows_FindWindowSW(sw, &loc, &root, SWC_DESKTOP, &hwnd, SWFO_NEEDDISPATCH, &disp);
    CHECK(hr == S_OK && disp && hwnd, "FindWindowSW(SWC_DESKTOP) hr=%#lx", hr);
    if (disp) {
        hr = IDispatch_QueryInterface(disp, &IID_IServiceProvider, (void **)&sp);
        CHECK(SUCCEEDED(hr) && sp, "QI IServiceProvider hr=%#lx", hr);
    }
    if (sp) {
        hr = IServiceProvider_QueryService(sp, &SID_STopLevelBrowser_local, &IID_IShellBrowser, (void **)&br);
        CHECK(SUCCEEDED(hr) && br, "QueryService IShellBrowser hr=%#lx", hr);
    }
    if (br) {
        hr = IShellBrowser_QueryActiveShellView(br, &view);
        CHECK(SUCCEEDED(hr) && view, "QueryActiveShellView hr=%#lx", hr);
    }
    if (view) {
        IDispatch *bg = NULL;
        hr = IShellView_GetItemObject(view, SVGIO_BACKGROUND, &IID_IDispatch, (void **)&bg);
        CHECK(SUCCEEDED(hr) && bg, "GetItemObject hr=%#lx", hr);
        if (bg) {
            hr = IDispatch_QueryInterface(bg, &IID_IShellFolderViewDual, (void **)&fv);
            CHECK(SUCCEEDED(hr) && fv, "QI IShellFolderViewDual hr=%#lx", hr);
            IDispatch_Release(bg);
        }
    }
    if (fv) {
        hr = IShellFolderViewDual_get_Application(fv, &app);
        CHECK(SUCCEEDED(hr) && app, "get_Application hr=%#lx", hr);
    }
    if (app) {
        hr = IDispatch_QueryInterface(app, &IID_IShellDispatch2, (void **)&sd);
        CHECK(SUCCEEDED(hr) && sd, "QI IShellDispatch2 hr=%#lx", hr);
    }
    if (sd) {
        /* Slots 32-38: previously truncated vtable (OOB jump)! Must return E_NOTIMPL cleanly. */
        BSTR b = SysAllocString(L"test");
        hr = IShellDispatch2_FindPrinter(sd, b, NULL, NULL);
        CHECK(hr == E_NOTIMPL, "FindPrinter hr=%#lx", hr);

        VariantInit(&vout);
        hr = IShellDispatch2_GetSystemInformation(sd, b, &vout);
        CHECK(hr == E_NOTIMPL, "GetSystemInformation hr=%#lx", hr);

        VariantInit(&vout);
        hr = IShellDispatch2_ServiceStart(sd, b, empty, &vout);
        CHECK(hr == E_NOTIMPL, "ServiceStart hr=%#lx", hr);

        VariantInit(&vout);
        hr = IShellDispatch2_ServiceStop(sd, b, empty, &vout);
        CHECK(hr == E_NOTIMPL, "ServiceStop hr=%#lx", hr);

        VariantInit(&vout);
        hr = IShellDispatch2_IsServiceRunning(sd, b, &vout);
        CHECK(hr == E_NOTIMPL, "IsServiceRunning hr=%#lx", hr);

        VariantInit(&vout);
        hr = IShellDispatch2_CanStartStopService(sd, b, &vout);
        CHECK(hr == E_NOTIMPL, "CanStartStopService hr=%#lx", hr);

        VariantInit(&vout);
        hr = IShellDispatch2_ShowBrowserBar(sd, b, empty, &vout);
        CHECK(hr == E_NOTIMPL, "ShowBrowserBar hr=%#lx", hr);

        SysFreeString(b);
        IShellDispatch2_Release(sd);
    }
    if (app) IDispatch_Release(app);
    if (fv) IShellFolderViewDual_Release(fv);
    if (view) IShellView_Release(view);
    if (br) IShellBrowser_Release(br);
    if (sp) IServiceProvider_Release(sp);
    if (disp) IDispatch_Release(disp);
    IShellWindows_Release(sw);
    CoUninitialize();
}

/* ------------------------------------------------------------------ 2. user32_misc */
static DWORD WINAPI desk_worker(void *param)
{
    HDESK h = (HDESK)param;
    if (!SetThreadDesktop(h)) return 1;
    return 0;
}

static void test_user32_misc(const char *argv0)
{
    /* RealChildWindowFromPoint groupbox fallback + WindowFromPoint HTTRANSPARENT */
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WavePMiscParent";
    RegisterClassA(&wc);

    HWND par = CreateWindowExA(0, "WavePMiscParent", NULL, WS_POPUP | WS_VISIBLE,
                               120, 120, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "parent create");

    HWND gb1 = CreateWindowExA(0, "Button", "g1", WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                               0, 0, 100, 100, par, NULL, wc.hInstance, NULL);
    HWND gb2 = CreateWindowExA(0, "Button", "g2", WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                               0, 0, 100, 100, par, NULL, wc.hInstance, NULL);
    HWND pb  = CreateWindowExA(0, "Button", "ok", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                               0, 0, 100, 100, par, NULL, wc.hInstance, NULL);
    POINT pt = { 50, 50 };
    HWND hit = RealChildWindowFromPoint(par, pt);
    CHECK(hit == pb, "RealChildWindowFromPoint expected pb %p got %p", pb, hit);
    DestroyWindow(pb);

    hit = RealChildWindowFromPoint(par, pt);
    CHECK(hit == gb2, "RealChildWindowFromPoint groupbox fallback 1 expected gb2 %p got %p", gb2, hit);
    DestroyWindow(gb2);

    hit = RealChildWindowFromPoint(par, pt);
    CHECK(hit == gb1, "RealChildWindowFromPoint groupbox fallback 2 expected gb1 %p got %p", gb1, hit);
    DestroyWindow(gb1);

    hit = RealChildWindowFromPoint(par, pt);
    CHECK(hit == par, "RealChildWindowFromPoint empty expected par %p got %p", par, hit);

    /* WindowFromPoint skips Static (HTTRANSPARENT) and hits Button */
    HWND st = CreateWindowExA(0, "Static", "s", WS_CHILD | WS_VISIBLE,
                              0, 0, 100, 100, par, NULL, wc.hInstance, NULL);
    POINT spt = { 50, 50 };
    ClientToScreen(par, &spt);
    HWND wfp = WindowFromPoint(spt);
    CHECK(wfp == par, "WindowFromPoint over Static expected par %p got %p", par, wfp);
    DestroyWindow(st);

    HWND btn = CreateWindowExA(0, "Button", "b", WS_CHILD | WS_VISIBLE,
                               0, 0, 100, 100, par, NULL, wc.hInstance, NULL);
    wfp = WindowFromPoint(spt);
    CHECK(wfp == btn, "WindowFromPoint over Button expected btn %p got %p", btn, wfp);

    /* RealGetWindowClassW exercises g_real_cls_lock rwlock */
    WCHAR cname[64] = { 0 };
    UINT clen = RealGetWindowClassW(btn, cname, 64);
    CHECK(clen == 6 && lstrcmpiW(cname, L"Button") == 0, "RealGetWindowClassW got %u", clen);
    DestroyWindow(btn);
    DestroyWindow(par);
    UnregisterClassA("WavePMiscParent", wc.hInstance);

    /* desktop_thread_exit cleanup even for OpenDesktop("Default") handle */
    HDESK hd = OpenDesktopA("Default", 0, FALSE, DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS);
    CHECK(hd != NULL, "OpenDesktop Default");
    if (hd) {
        HANDLE th = CreateThread(NULL, 0, desk_worker, hd, 0, NULL);
        CHECK(th != NULL, "CreateThread desk_worker");
        if (th) {
            WaitForSingleObject(th, 5000);
            DWORD ec = 99;
            GetExitCodeThread(th, &ec);
            CHECK(ec == 0, "desk_worker ec=%lu", ec);
            CloseHandle(th);
        }
        BOOL closed = CloseDesktop(hd);
        CHECK(closed, "CloseDesktop after thread exit failed err=%lu", GetLastError());
    }

    /* WaitForInputIdle: current process and CUI child both return WAIT_FAILED / ERROR_NOT_GUI_PROCESS (Win11 26100) */
    SetLastError(0);
    CHECK(WaitForInputIdle(GetCurrentProcess(), 0) == WAIT_FAILED && GetLastError() == ERROR_NOT_GUI_PROCESS,
          "WaitForInputIdle(self) err=%lu", GetLastError());
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" child_cui", argv0);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        DWORD w = WaitForInputIdle(pi.hProcess, 500);
        CHECK(w == WAIT_FAILED, "WaitForInputIdle(CUI child) got %#lx expected WAIT_FAILED", w);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        CHECK(0, "CreateProcess child_cui failed err=%lu", GetLastError());
    }

    /* Swapping a live CUI child's .exe on disk with a truncated PE must NOT change its creation-time CUI subsystem */
    {
        char tdir[MAX_PATH] = { 0 }, texe[MAX_PATH] = { 0 }, texe_run[MAX_PATH] = { 0 }, texe_trunc[MAX_PATH] = { 0 };
        DWORD n = GetTempPathA(sizeof tdir, tdir);
        CHECK(n > 0 && n < sizeof tdir, "GetTempPathA");
        DWORD pid = GetCurrentProcessId();
        snprintf(texe, sizeof texe, "%swave_p_trunc_pe_%lu.exe", tdir, pid);
        snprintf(texe_run, sizeof texe_run, "%swave_p_trunc_pe_%lu.run.exe", tdir, pid);
        snprintf(texe_trunc, sizeof texe_trunc, "%swave_p_trunc_pe_%lu.trunc.exe", tdir, pid);
        if (CopyFileA(argv0, texe, FALSE) && CopyFileA(argv0, texe_trunc, FALSE)) {
            HANDLE hf = CreateFileA(texe_trunc, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "open trunc temp exe for patch err=%lu", GetLastError());
            BOOL patched = FALSE;
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD lfanew = 0, nr = 0;
                SetFilePointer(hf, 60, NULL, FILE_BEGIN);
                if (ReadFile(hf, &lfanew, 4, &nr, NULL) && nr == 4) {
                    WORD tiny_opt = 32; /* < 70: Subsystem at +68 lies past SizeOfOptionalHeader */
                    SetFilePointer(hf, (LONG)(lfanew + 20), NULL, FILE_BEGIN);
                    patched = WriteFile(hf, &tiny_opt, 2, &nr, NULL) && nr == 2;
                    FlushFileBuffers(hf);
                }
                CloseHandle(hf);
            }
            CHECK(patched, "patch SizeOfOptionalHeader in trunc temp exe");

            char ev_name[64];
            snprintf(ev_name, sizeof ev_name, "wave_p_trunc_pe_ready_%lu", pid);
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
            CHECK(ev != NULL, "CreateEventA ready failed err=%lu", GetLastError());
            char tcmd[MAX_PATH + 96];
            snprintf(tcmd, sizeof tcmd, "\"%s\" child_cui %s", texe, ev_name);
            STARTUPINFOA tsi = { sizeof tsi };
            PROCESS_INFORMATION tpi = { 0 };
            if (ev && patched && CreateProcessA(texe, tcmd, NULL, NULL, FALSE, 0, NULL, NULL, &tsi, &tpi)) {
                /* Wait until child finishes loading texe, then swap in the truncated PE at texe's path */
                DWORD wr = WaitForSingleObject(ev, 5000);
                CHECK(wr == WAIT_OBJECT_0, "child ready event wait got %#lx", wr);
                CHECK(WaitForInputIdle(tpi.hProcess, 50) == WAIT_FAILED, "WaitForInputIdle(live CUI) expected WAIT_FAILED");
                BOOL mv1 = MoveFileExA(texe, texe_run, MOVEFILE_REPLACE_EXISTING);
                BOOL mv2 = mv1 && MoveFileExA(texe_trunc, texe, MOVEFILE_REPLACE_EXISTING);
                CHECK(mv1 && mv2, "swap truncated PE into texe path failed (mv1=%d mv2=%d err=%lu)", mv1, mv2, GetLastError());
                if (mv1 && mv2) {
                    SetLastError(0);
                    DWORD w2 = WaitForInputIdle(tpi.hProcess, 50);
                    CHECK(w2 == WAIT_FAILED && GetLastError() == ERROR_NOT_GUI_PROCESS,
                          "WaitForInputIdle(truncated SizeOfOptionalHeader) got %#lx err=%lu expected WAIT_FAILED/1471",
                          w2, GetLastError());
                }
                TerminateProcess(tpi.hProcess, 0);
                WaitForSingleObject(tpi.hProcess, 5000);
                CloseHandle(tpi.hThread);
                CloseHandle(tpi.hProcess);
            } else if (ev && patched) {
                CHECK(0, "CreateProcess temp exe failed err=%lu", GetLastError());
            }
            if (ev) CloseHandle(ev);
            DeleteFileA(texe);
            DeleteFileA(texe_run);
            DeleteFileA(texe_trunc);
        } else {
            DeleteFileA(texe);
            DeleteFileA(texe_trunc);
            CHECK(0, "CopyFileA temp exe failed err=%lu", GetLastError());
        }
    }
}

/* ------------------------------------------------------------------ 3. nonclient WM_NCPAINT HRGN clipping */
static int g_nc_offset = 0;
static LRESULT CALLBACK nc_child_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NCPAINT) {
        RECT r;
        GetWindowRect(hwnd, &r);
        HRGN rgn = CreateRectRgn(r.left, r.top, r.right, r.bottom - g_nc_offset);
        DefWindowProcA(hwnd, msg, (WPARAM)rgn, lp);
        DeleteObject(rgn);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void test_nonclient_ncpaint_clip(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.hbrBackground = (HBRUSH)GetStockObject(LTGRAY_BRUSH);
    wc.lpszClassName = "WavePNcPar";
    RegisterClassA(&wc);

    wc.lpfnWndProc = nc_child_proc;
    wc.hbrBackground = (HBRUSH)GetStockObject(GRAY_BRUSH);
    wc.lpszClassName = "WavePNcChild";
    RegisterClassA(&wc);

    HWND par = CreateWindowA("WavePNcPar", "", WS_POPUP | WS_VISIBLE, 100, 100, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "nc parent");
    POINT old_pos;
    GetCursorPos(&old_pos);

    int px = 50 - GetSystemMetrics(SM_CXVSCROLL) / 2;
    int py = 50 - GetSystemMetrics(SM_CYHSCROLL) / 2;

    /* Offset = SM_CYHSCROLL: scrollbar completely clipped out -> parent LTGRAY_BRUSH 0xc0c0c0 remains */
    g_nc_offset = GetSystemMetrics(SM_CYHSCROLL);
    HWND ch = CreateWindowA("WavePNcChild", "", WS_CHILD | WS_HSCROLL | WS_VISIBLE, 0, 0, 50, 50, par, NULL, wc.hInstance, NULL);
    HDC hdc = GetDC(par);
    SetCursorPos(0, 0);
    RedrawWindow(ch, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW | RDW_ERASENOW | RDW_FRAME);
    COLORREF c1 = GetPixel(hdc, px, py);
    CHECK(c1 == 0xc0c0c0, "clipped scrollbar pixel expected 0xc0c0c0 got %#lx", c1);

    POINT sp = { px, py };
    ClientToScreen(ch, &sp);
    SetCursorPos(sp.x, sp.y);
    RedrawWindow(ch, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW | RDW_ERASENOW | RDW_FRAME);
    COLORREF c2 = GetPixel(hdc, px, py);
    CHECK(c2 == c1, "clipped scrollbar after cursor move expected %#lx got %#lx", c1, c2);
    ReleaseDC(par, hdc);
    DestroyWindow(ch);

    /* Offset = SM_CYHSCROLL - 1: 1px overlaps scrollbar -> hover redraw reveals scrollbar */
    g_nc_offset = GetSystemMetrics(SM_CYHSCROLL) - 1;
    ch = CreateWindowA("WavePNcChild", "", WS_CHILD | WS_HSCROLL | WS_VISIBLE, 0, 0, 50, 50, par, NULL, wc.hInstance, NULL);
    hdc = GetDC(par);
    SetCursorPos(0, 0);
    RedrawWindow(ch, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW | RDW_ERASENOW | RDW_FRAME);
    COLORREF c3 = GetPixel(hdc, px, py);
    SetCursorPos(sp.x, sp.y);
    RedrawWindow(ch, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW | RDW_ERASENOW | RDW_FRAME);
    COLORREF c4 = GetPixel(hdc, px, py);
    CHECK(c4 != c3, "1px scrollbar hover expected color change from %#lx got %#lx", c3, c4);

    SetCursorPos(old_pos.x, old_pos.y);
    ReleaseDC(par, hdc);
    DestroyWindow(ch);
    DestroyWindow(par);
    UnregisterClassA("WavePNcChild", wc.hInstance);
    UnregisterClassA("WavePNcPar", wc.hInstance);
}

/* ------------------------------------------------------------------ 4. ListBox & 5. ComboBox */
static int g_lb_ctlcolor = 0, g_lb_draw_select = 0, g_lb_draw_focus = 0, g_lb_trackpoint = 0, g_lb_selchange = 0;
static int g_cb_ctlcoloredit = 0, g_cb_drawitem = 0;
static HWND g_lb_reset_on_track = NULL;
static HWND g_lb_destroy_on_capchg = NULL;
static int g_capchg_destroyed = 0;

static LRESULT CALLBACK ctrl_parent_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_MEASUREITEM:
        ((MEASUREITEMSTRUCT *)lp)->itemHeight = 16;
        return TRUE;
    case WM_CTLCOLORLISTBOX:
        g_lb_ctlcolor++;
        return (LRESULT)GetStockObject(WHITE_BRUSH);
    case WM_CTLCOLOREDIT:
        g_cb_ctlcoloredit++;
        return (LRESULT)GetStockObject(WHITE_BRUSH);
    case WM_DRAWITEM: {
        const DRAWITEMSTRUCT *di = (const DRAWITEMSTRUCT *)lp;
        if (di->CtlType == ODT_LISTBOX) {
            if (di->itemAction == ODA_SELECT) g_lb_draw_select++;
            else if (di->itemAction == ODA_FOCUS) g_lb_draw_focus++;
        } else if (di->CtlType == ODT_COMBOBOX) {
            g_cb_drawitem++;
        }
        return TRUE;
    }
    case 0x0131: /* WM_LBTRACKPOINT */
        g_lb_trackpoint++;
        if (g_lb_reset_on_track) {
            HWND target = g_lb_reset_on_track;
            g_lb_reset_on_track = NULL;
            SendMessageA(target, LB_RESETCONTENT, 0, 0);
        }
        return 0;
    case WM_CAPTURECHANGED:
        if (g_lb_destroy_on_capchg) {
            HWND target = g_lb_destroy_on_capchg;
            g_lb_destroy_on_capchg = NULL;
            g_capchg_destroyed++;
            DestroyWindow(target);
        }
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == 501 && HIWORD(wp) == LBN_SELCHANGE) g_lb_selchange++;
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static int g_cb_poschanging = 0;
static int g_cb_destroy_on_clamp = 0;
static WNDPROC g_orig_cb_proc = NULL;
static LRESULT CALLBACK cb_sub_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_WINDOWPOSCHANGING) {
        g_cb_poschanging++;
        if (g_cb_destroy_on_clamp && g_cb_poschanging == 2) {
            g_cb_destroy_on_clamp = 0;
            DestroyWindow(hwnd);
            return 0;
        }
    }
    return CallWindowProcA(g_orig_cb_proc, hwnd, msg, wp, lp);
}

static void test_listbox_and_combobox(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = ctrl_parent_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WavePCtrlPar";
    RegisterClassA(&wc);

    HWND par = CreateWindowA("WavePCtrlPar", "", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             50, 50, 300, 300, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "ctrl parent");

    /* ListBox */
    HWND lb = CreateWindowExA(0, "ListBox", NULL,
                              WS_CHILD | WS_VISIBLE | LBS_NOTIFY | LBS_OWNERDRAWVARIABLE | LBS_HASSTRINGS,
                              10, 10, 100, 100, par, (HMENU)501, wc.hInstance, NULL);
    CHECK(lb != NULL, "listbox create");
    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"a");
    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"b");
    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"c");

    SendMessageA(lb, LB_SETCURSEL, 0, 0);
    g_lb_ctlcolor = g_lb_draw_select = 0;
    SendMessageA(lb, LB_SETCURSEL, 1, 0);
    CHECK(g_lb_ctlcolor == 2 && g_lb_draw_select == 2,
          "LB_SETCURSEL 0->1 expected 2 ctlcolor & 2 draw_select, got %d & %d",
          g_lb_ctlcolor, g_lb_draw_select);

    g_lb_draw_focus = g_lb_trackpoint = g_lb_selchange = 0;
    SendMessageA(lb, WM_LBUTTONDOWN, 0, MAKELPARAM(5, 2));
    CHECK(g_lb_trackpoint == 1, "WM_LBUTTONDOWN expected WM_LBTRACKPOINT=1 got %d", g_lb_trackpoint);
    CHECK(g_lb_draw_focus >= 2, "WM_LBUTTONDOWN expected ODA_FOCUS draws >=2 got %d", g_lb_draw_focus);
    CHECK(g_lb_selchange == 0, "WM_LBUTTONDOWN must defer LBN_SELCHANGE until WM_LBUTTONUP, got %d", g_lb_selchange);
    SendMessageA(lb, WM_LBUTTONUP, 0, 0);
    CHECK(g_lb_selchange == 1, "WM_LBUTTONUP expected LBN_SELCHANGE=1 got %d", g_lb_selchange);

    /* LB_RESETCONTENT inside WM_LBTRACKPOINT must guard idx < count(b) cleanly */
    g_lb_reset_on_track = lb;
    SendMessageA(lb, WM_LBUTTONDOWN, 0, MAKELPARAM(5, 2));
    SendMessageA(lb, WM_LBUTTONUP, 0, 0);
    CHECK(SendMessageA(lb, LB_GETCOUNT, 0, 0) == 0 && SendMessageA(lb, LB_GETCURSEL, 0, 0) == LB_ERR,
          "LB_RESETCONTENT in WM_LBTRACKPOINT left bad count/cursel");

    /* DestroyWindow(lb) inside WM_CAPTURECHANGED during SetCapture(lb) must not UAF */
    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"x");
    SetCapture(par);
    g_capchg_destroyed = 0;
    g_lb_destroy_on_capchg = lb;
    SendMessageA(lb, WM_LBUTTONDOWN, 0, MAKELPARAM(5, 2));
    CHECK(g_capchg_destroyed == 1 && !IsWindow(lb), "DestroyWindow in WM_CAPTURECHANGED failed (%d)", g_capchg_destroyed);
    ReleaseCapture();

    /* ComboBox: CB_SETCURSEL clears edit on empty list */
    HWND cb1 = CreateWindowExA(0, "ComboBox", "init", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN,
                               10, 10, 100, 100, par, (HMENU)502, wc.hInstance, NULL);
    SetFocus(cb1);
    SendMessageA(cb1, WM_SETTEXT, 0, (LPARAM)"typed");
    LRESULT r = SendMessageA(cb1, CB_SETCURSEL, 0, 0);
    char tbuf[32] = "dirty";
    GetWindowTextA(cb1, tbuf, sizeof tbuf);
    CHECK(r == CB_ERR && tbuf[0] == '\0', "empty CB_SETCURSEL(0) expected CB_ERR & empty text, got r=%Id '%s'", r, tbuf);
    DestroyWindow(cb1);

    /* ComboBox: visible owner-draw CB_SETCURSEL paints immediately; hidden does not; SetWindowPos clamps in WM_SIZE */
    HWND cb2 = CreateWindowExA(0, "ComboBox", "", WS_CHILD | WS_VISIBLE | CBS_OWNERDRAWFIXED | CBS_DROPDOWNLIST,
                               10, 10, 100, 100, par, (HMENU)503, wc.hInstance, NULL);
    SendMessageA(cb2, CB_ADDSTRING, 0, (LPARAM)"item 0");
    g_cb_ctlcoloredit = g_cb_drawitem = 0;
    SendMessageA(cb2, CB_SETCURSEL, 0, 0);
    CHECK(g_cb_ctlcoloredit >= 1 && g_cb_drawitem == 1,
          "visible owner-draw CB_SETCURSEL expected ctlcoloredit>=1 & drawitem==1, got %d & %d",
          g_cb_ctlcoloredit, g_cb_drawitem);

    ShowWindow(cb2, SW_HIDE);
    g_cb_ctlcoloredit = g_cb_drawitem = 0;
    SendMessageA(cb2, CB_SETCURSEL, 0, 0);
    CHECK(g_cb_ctlcoloredit == 0 && g_cb_drawitem == 0,
          "hidden owner-draw CB_SETCURSEL expected 0 paints, got %d & %d",
          g_cb_ctlcoloredit, g_cb_drawitem);

    g_orig_cb_proc = (WNDPROC)SetWindowLongPtrA(cb2, GWLP_WNDPROC, (LONG_PTR)cb_sub_proc);
    g_cb_poschanging = 0;
    SetWindowPos(cb2, NULL, 10, 10, 120, 130, SWP_NOZORDER);
    RECT cr;
    GetWindowRect(cb2, &cr);
    CHECK(g_cb_poschanging == 2 && (cr.bottom - cr.top) < 130,
          "SetWindowPos expected 2 WM_WINDOWPOSCHANGING & closed height, got %d & h=%ld",
          g_cb_poschanging, cr.bottom - cr.top);

    /* DestroyWindow inside ComboBox WM_SIZE closed-height clamp set_pos must not UAF in layout() */
    g_cb_poschanging = 0;
    g_cb_destroy_on_clamp = 1;
    SetWindowPos(cb2, NULL, 10, 10, 120, 140, SWP_NOZORDER);
    CHECK(!IsWindow(cb2), "cb2 should be destroyed during clamp");
    DestroyWindow(par);
    UnregisterClassA("WavePCtrlPar", wc.hInstance);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "child_cui") == 0) {
        if (argc >= 3) {
            HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[2]);
            if (ev) {
                SetEvent(ev);
                CloseHandle(ev);
            }
            Sleep(60000);
            return 0;
        }
        Sleep(100);
        return 0;
    }
    test_explorer_shelldispatch2();
    test_user32_misc(argv[0]);
    test_nonclient_ncpaint_clip();
    test_listbox_and_combobox();
    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_P_U32_D3D9_1439 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_P_U32_D3D9_1439 OK\n");
    return 0;
}
