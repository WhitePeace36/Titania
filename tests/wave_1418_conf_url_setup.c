/*
 * Wave 1418: Win11 10.0.26100 Wine conformance burn-down regression test
 * Covers mscms (18 BUG -> 0), comdlg32 (24 BUG -> 0), setupapi (31 BUG -> 0),
 * and urlmon (BindProtocol built-in scheme resolution + GetBindInfo on network protocols).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <commdlg.h>
#include <commctrl.h>
#include <shobjidl.h>
#include <setupapi.h>
#include <urlmon.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " #cond " — ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

/* ================================================================== 1. mscms */

typedef struct {
    DWORD dwType;
    PVOID pProfileData;
    DWORD cbDataSize;
} T_PROFILE;

static void test_mscms(void)
{
    HMODULE m = LoadLibraryA("mscms.dll");
    CHECK(m != NULL, "LoadLibrary(mscms)");
    if (!m) return;

    HANDLE (WINAPI *pOpenA)(T_PROFILE *, DWORD, DWORD, DWORD) = (void *)GetProcAddress(m, "OpenColorProfileA");
    HANDLE (WINAPI *pOpenW)(T_PROFILE *, DWORD, DWORD, DWORD) = (void *)GetProcAddress(m, "OpenColorProfileW");
    BOOL   (WINAPI *pClose)(HANDLE) = (void *)GetProcAddress(m, "CloseColorProfile");
    BOOL   (WINAPI *pCount)(HANDLE, DWORD *) = (void *)GetProcAddress(m, "GetCountColorProfileElements");
    BOOL   (WINAPI *pGetEl)(HANDLE, DWORD, DWORD, DWORD *, void *, BOOL *) = (void *)GetProcAddress(m, "GetColorProfileElement");
    BOOL   (WINAPI *pSetEl)(HANDLE, DWORD, DWORD, DWORD *, void *) = (void *)GetProcAddress(m, "SetColorProfileElement");
    BOOL   (WINAPI *pGetStdA)(LPCSTR, DWORD, LPSTR, DWORD *) = (void *)GetProcAddress(m, "GetStandardColorSpaceProfileA");
    BOOL   (WINAPI *pAssocA)(LPCSTR, LPCSTR, LPCSTR) = (void *)GetProcAddress(m, "AssociateColorProfileWithDeviceA");
    BOOL   (WINAPI *pDisassocA)(LPCSTR, LPCSTR, LPCSTR) = (void *)GetProcAddress(m, "DisassociateColorProfileFromDeviceA");
    HANDLE (WINAPI *pCreateMulti)(HANDLE *, DWORD, DWORD *, DWORD, DWORD, DWORD) = (void *)GetProcAddress(m, "CreateMultiProfileTransform");
    BOOL   (WINAPI *pDelXform)(HANDLE) = (void *)GetProcAddress(m, "DeleteColorTransform");
    BOOL   (WINAPI *pTransBits)(HANDLE, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD, DWORD, void *, LPARAM) = (void *)GetProcAddress(m, "TranslateBitmapBits");
    CHECK(pOpenA && pOpenW && pClose && pCount && pGetEl && pSetEl && pGetStdA && pAssocA && pDisassocA && pCreateMulti && pDelXform && pTransBits, "mscms exports");

    char std_prof[MAX_PATH] = "";
    DWORD sz = sizeof(std_prof);
    CHECK(pGetStdA(NULL, 0x73524742u /* LCS_sRGB */, std_prof, &sz) && std_prof[0], "GetStandardColorSpaceProfileA");

    /* OpenColorProfileA/W rejects dwCreationMode == 0 and access == 0 */
    T_PROFILE pr = { 1 /* PROFILE_FILENAME */, std_prof, (DWORD)strlen(std_prof) + 1 };
    CHECK(pOpenA(&pr, 0, 0, 0) == NULL, "OpenColorProfileA(0,0,0) must fail");
    CHECK(pOpenA(&pr, 1 /* PROFILE_READ */, 0, 0) == NULL, "OpenColorProfileA(READ,0,0) must fail");
    CHECK(pOpenA(&pr, 3, 0, 0) == NULL, "OpenColorProfileA(READ|RW,0,0) must fail");

    WCHAR std_profW[MAX_PATH] = L"";
    MultiByteToWideChar(CP_ACP, 0, std_prof, -1, std_profW, MAX_PATH);
    T_PROFILE prW = { 1, std_profW, (DWORD)(wcslen(std_profW) + 1) * 2 };
    CHECK(pOpenW(&prW, 0, 0, 0) == NULL, "OpenColorProfileW(0,0,0) must fail");
    CHECK(pOpenW(&prW, 1, 0, 0) == NULL, "OpenColorProfileW(READ,0,0) must fail");

    /* Standard sRGB profile has 17 ICC v2 tags and 'cprt' text tag starting with "text\0\0\0\0Copyright" */
    HANDLE h = pOpenA(&pr, 1 /* PROFILE_READ */, 0, OPEN_EXISTING);
    CHECK(h != NULL, "OpenColorProfileA(OPEN_EXISTING)");
    if (h) {
        DWORD cnt = 0;
        CHECK(pCount(h, &cnt) && cnt > 15 && cnt < 20, "GetCountColorProfileElements=%lu", (unsigned long)cnt);

        char buf[256] = {};
        DWORD bsz = sizeof(buf);
        BOOL ref = FALSE;
        static const char expect[] = "text\0\0\0\0Copyright";
        CHECK(pGetEl(h, 0x63707274u /* 'cprt' */, 0, &bsz, buf, &ref), "GetColorProfileElement(cprt) err=%lu", (unsigned long)GetLastError());
        CHECK(bsz > 0 && memcmp(buf, expect, sizeof(expect) - 1) == 0, "cprt payload mismatch");

        /* Single non-devicelink profile -> ERROR_INVALID_TRANSFORM (2020) */
        DWORD intents[2] = { 0, 0 };
        SetLastError(0xdeadbeef);
        HANDLE bad_xf = pCreateMulti(&h, 1, intents, 1, 0, 0);
        CHECK(bad_xf == NULL && GetLastError() == 2020, "CreateMultiProfileTransform(1) err=%lu", (unsigned long)GetLastError());

        /* Two profiles + TranslateBitmapBits zeroes padding byte of BM_xBGRQUADS / BM_xRGBQUADS */
        HANDLE pair[2] = { h, h };
        HANDLE xf = pCreateMulti(pair, 2, intents, 1, 0, 0);
        CHECK(xf != NULL, "CreateMultiProfileTransform(2)");
        if (xf) {
            BYTE src[3] = { 0x00, 0x00, 0xff };
            BYTE dst[4] = { 0xaa, 0xaa, 0xaa, 0xaa };
            const BYTE exp_xbgr[4] = { 0xff, 0x00, 0x00, 0x00 };
            const BYTE exp_xrgb[4] = { 0x00, 0x00, 0xff, 0x00 };
            CHECK(pTransBits(xf, src, 0x0002 /* BM_RGBTRIPLETS */, 1, 1, 3, dst, 0x0010 /* BM_xBGRQUADS */, 4, NULL, 0), "Translate xBGR");
            CHECK(memcmp(dst, exp_xbgr, 4) == 0, "xBGR=%02x %02x %02x %02x", dst[0], dst[1], dst[2], dst[3]);
            memset(dst, 0xaa, 4);
            CHECK(pTransBits(xf, src, 0x0002 /* BM_RGBTRIPLETS */, 1, 1, 3, dst, 0x0008 /* BM_xRGBQUADS */, 4, NULL, 0), "Translate xRGB");
            CHECK(memcmp(dst, exp_xrgb, 4) == 0, "xRGB=%02x %02x %02x %02x", dst[0], dst[1], dst[2], dst[3]);
            pDelXform(xf);
        }
        pClose(h);
    }

    /* Associate/Disassociate: NULL profile/device must return ERROR_INVALID_PARAMETER before machine ERROR_NOT_SUPPORTED */
    SetLastError(0xdeadbeef);
    CHECK(!pAssocA("machine", std_prof, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "Assoc(machine, prof, NULL) err=%lu", (unsigned long)GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!pAssocA("machine", NULL, "dev") && GetLastError() == ERROR_INVALID_PARAMETER, "Assoc(machine, NULL, dev) err=%lu", (unsigned long)GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!pAssocA("machine", "", "dev") && GetLastError() == ERROR_INVALID_PARAMETER, "Assoc(machine, empty, dev) err=%lu", (unsigned long)GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!pAssocA("machine", std_prof, "dev") && GetLastError() == ERROR_NOT_SUPPORTED, "Assoc(machine, prof, dev) err=%lu", (unsigned long)GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!pDisassocA("machine", std_prof, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "Disassoc(machine, prof, NULL) err=%lu", (unsigned long)GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!pDisassocA("machine", NULL, "dev") && GetLastError() == ERROR_INVALID_PARAMETER, "Disassoc(machine, NULL, dev) err=%lu", (unsigned long)GetLastError());

    FreeLibrary(m);
}

/* ================================================================== 2. comdlg32 */

static int g_ofn_got_idlist = 0;
static int g_ofn_got_toolbar = 0;
static int g_ofn_got_sizebox = 0;
static int g_ofn_min_clamped = 0;
static int g_ofn_ctrl_moved = 0;
static int g_ofn_ro_safe = 0;

static UINT_PTR CALLBACK ofn_hook(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (msg == WM_NOTIFY) {
        NMHDR *nm = (NMHDR *)lp;
        HWND parent = GetParent(dlg);
        if (nm->code == CDN_FOLDERCHANGE) {
            /* CDM_GETFOLDERIDLIST small buffer untouched + full buffer positive */
            BYTE small_buf[8];
            memset(small_buf, 0x66, sizeof(small_buf));
            LRESULT cb = SendMessageA(parent, CDM_GETFOLDERIDLIST, 5, (LPARAM)small_buf);
            if (cb > 5 && small_buf[0] == 0x66 && small_buf[1] == 0x66) {
                BYTE big_buf[512] = {};
                LRESULT cb2 = SendMessageA(parent, CDM_GETFOLDERIDLIST, sizeof(big_buf), (LPARAM)big_buf);
                if (cb2 == cb) g_ofn_got_idlist = 1;
            }
            /* ToolbarWindow32 child exists with TB_ADDSTRINGA==0 and TB_GETTEXTROWS==0 */
            for (HWND c = GetWindow(parent, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT)) {
                char cls[32] = "";
                GetClassNameA(c, cls, sizeof(cls));
                if (!strncmp(cls, "Toolbar", 7)) {
                    LRESULT r1 = SendMessageA(c, TB_ADDSTRINGA, 0, (LPARAM)"w1418\0\0");
                    LRESULT r2 = SendMessageA(c, TB_GETTEXTROWS, 0, 0);
                    if (r1 == 0 && r2 == 0) g_ofn_got_toolbar = 1;
                    break;
                }
            }
            /* OFN_ENABLESIZING -> WS_SIZEBOX, min-size clamp, and control reposition on WM_SIZE */
            if (GetWindowLongA(parent, GWL_STYLE) & WS_SIZEBOX) {
                g_ofn_got_sizebox = 1;
                RECT r0, r1, r2;
                GetWindowRect(parent, &r0);
                HWND cmb1 = GetDlgItem(parent, 0x0470);
                RECT c0 = {}, c1 = {};
                if (cmb1) { GetWindowRect(cmb1, &c0); MapWindowPoints(NULL, parent, (LPPOINT)&c0, 2); }
                MoveWindow(parent, r0.left, r0.top, (r0.right - r0.left) - 20, (r0.bottom - r0.top) - 20, TRUE);
                GetWindowRect(parent, &r1);
                if ((r1.right - r1.left) == (r0.right - r0.left) && (r1.bottom - r1.top) == (r0.bottom - r0.top))
                    g_ofn_min_clamped = 1;
                MoveWindow(parent, r0.left, r0.top, (r0.right - r0.left) + 16, (r0.bottom - r0.top) + 16, TRUE);
                GetWindowRect(parent, &r2);
                if (cmb1) {
                    GetWindowRect(cmb1, &c1);
                    MapWindowPoints(NULL, parent, (LPPOINT)&c1, 2);
                    if (c1.top == c0.top + 16 && (c1.right - c1.left) == (c0.right - c0.left) + 16)
                        g_ofn_ctrl_moved = 1;
                }
            }
            /* Unprobed RO guest pointer safety for WM_GETMINMAXINFO / CDM_GETFOLDERIDLIST / CDM_GETFOLDERPATH */
            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            if (ro) {
                LRESULT r_mmi = SendMessageA(parent, WM_GETMINMAXINFO, 0, (LPARAM)ro);
                LRESULT r_idl = SendMessageA(parent, CDM_GETFOLDERIDLIST, 512, (LPARAM)ro);
                LRESULT r_fp  = SendMessageA(parent, CDM_GETFOLDERPATH, 512, (LPARAM)ro);
                if (r_mmi == 0 && r_idl == -1 && r_fp == -1) g_ofn_ro_safe = 1;
                VirtualFree(ro, 0, MEM_RELEASE);
            }
            PostMessageA(parent, WM_COMMAND, IDCANCEL, 0);
        }
    }
    return 0;
}

/* IFileDialogEvents + IFileDialogControlEvents test sink */
typedef struct {
    IFileDialogEvents ev;
    IFileDialogControlEvents cev;
    LONG ref;
    int qi_calls;
    int on_changing, on_change, on_type;
    int allow_ctrl_qi;
    int click_btn;
    int btn_clicked;
    int chk_toggled;
    int chk_focus_ok;
    int fv2_ok;
    int check_custom_ctrls;
    int custom_ctrls_ok;
    int change_filetype;
} FdSink;

static HWND find_child_by_text(HWND parent, const WCHAR *want)
{
    for (HWND c = GetWindow(parent, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT)) {
        WCHAR txt[256] = L"";
        GetWindowTextW(c, txt, 256);
        if (wcscmp(txt, want) == 0) return c;
        HWND sub = find_child_by_text(c, want);
        if (sub) return sub;
    }
    return NULL;
}

static HRESULT WINAPI fd_qi(IFileDialogEvents *iface, REFIID riid, void **ppv)
{
    FdSink *s = (FdSink *)iface;
    s->qi_calls++;
    *ppv = NULL;
    if (s->allow_ctrl_qi && IsEqualIID(riid, &IID_IFileDialogControlEvents)) {
        InterlockedIncrement(&s->ref);
        *ppv = &s->cev;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fd_addref(IFileDialogEvents *iface) { return InterlockedIncrement(&((FdSink *)iface)->ref); }
static ULONG WINAPI fd_release(IFileDialogEvents *iface) { return InterlockedDecrement(&((FdSink *)iface)->ref); }
static HRESULT WINAPI fd_fileok(IFileDialogEvents *i, IFileDialog *f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI fd_changing(IFileDialogEvents *i, IFileDialog *f, IShellItem *si) { (void)f; (void)si; ((FdSink *)i)->on_changing++; return S_OK; }
static HRESULT WINAPI fd_selchange(IFileDialogEvents *i, IFileDialog *f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI fd_share(IFileDialogEvents *i, IFileDialog *f, IShellItem *si, FDE_SHAREVIOLATION_RESPONSE *r) { (void)i; (void)f; (void)si; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI fd_type(IFileDialogEvents *i, IFileDialog *f) { (void)f; ((FdSink *)i)->on_type++; return S_OK; }
static HRESULT WINAPI fd_overwrite(IFileDialogEvents *i, IFileDialog *f, IShellItem *si, FDE_OVERWRITE_RESPONSE *r) { (void)i; (void)f; (void)si; (void)r; return E_NOTIMPL; }

static HRESULT WINAPI fd_change(IFileDialogEvents *iface, IFileDialog *pfd)
{
    FdSink *s = (FdSink *)iface;
    s->on_change++;
    IOleWindow *ow = NULL;
    HWND hwnd = NULL;
    if (SUCCEEDED(IFileDialog_QueryInterface(pfd, &IID_IOleWindow, (void **)&ow)) && ow) {
        IOleWindow_GetWindow(ow, &hwnd);
        IOleWindow_Release(ow);
    }
    if (hwnd && s->change_filetype) {
        HWND cb = find_child_by_text(hwnd, L"TypeA");
        if (cb) {
            SendMessageW(cb, CB_SHOWDROPDOWN, 1, 0);
            SendMessageW(cb, CB_SETCURSEL, 1, 0);
            SendMessageW(cb, WM_LBUTTONDOWN, 0, -1);
            SendMessageW(cb, WM_LBUTTONUP, 0, -1);
        }
    }
    if (hwnd && s->check_custom_ctrls) {
        HWND c1 = find_child_by_text(hwnd, L"short_chk");
        HWND c2 = find_child_by_text(hwnd, L"long_chk with a label that is definitely too long for one single line");
        HWND t2 = find_child_by_text(hwnd, L"updated_text");
        HWND r1 = find_child_by_text(hwnd, L"radio_opt1");
        WCHAR cls1[64] = L"", cls2[64] = L"", cls3[64] = L"";
        RECT rc1 = {}, rc2 = {};
        if (c1 && c2 && t2 && r1) {
            GetWindowRect(c1, &rc1);
            GetWindowRect(c2, &rc2);
            GetClassNameW(GetParent(c1), cls1, 64);
            GetClassNameW(GetParent(r1), cls2, 64);
            GetClassNameW(GetParent(GetParent(r1)), cls3, 64);
            if ((rc2.bottom - rc2.top) > (rc1.bottom - rc1.top) &&
                wcscmp(cls1, L"FloatNotifySink") == 0 &&
                wcscmp(cls2, L"RadioButtonList") == 0 &&
                wcscmp(cls3, L"FloatNotifySink") == 0)
                s->custom_ctrls_ok = 1;
        }
    }
    if (hwnd && s->click_btn) {
        /* BN_SETFOCUS must NOT toggle CheckButton or trigger PushButton click */
        HWND c1 = find_child_by_text(hwnd, L"short_chk");
        HWND btn = find_child_by_text(hwnd, L"clickMe");
        if (c1) SendMessageW(GetParent(c1), WM_COMMAND, MAKEWPARAM(10, BN_SETFOCUS), (LPARAM)c1);
        if (btn) SendMessageW(GetParent(btn), WM_COMMAND, MAKEWPARAM(777, BN_SETFOCUS), (LPARAM)btn);
        IFileDialogCustomize *pfdc = NULL;
        if (SUCCEEDED(IFileDialog_QueryInterface(pfd, &IID_IFileDialogCustomize, (void **)&pfdc)) && pfdc) {
            BOOL ch = TRUE;
            if (SUCCEEDED(IFileDialogCustomize_GetCheckButtonState(pfdc, 10, &ch)) && !ch && s->chk_toggled == 0 && s->btn_clicked == 0)
                s->chk_focus_ok = 1;
            IFileDialogCustomize_Release(pfdc);
        }
        if (btn) SendMessageW(btn, BM_CLICK, 0, 0);
    }
    if (hwnd) PostMessageW(hwnd, WM_COMMAND, IDCANCEL, 0);
    return S_OK;
}

static IFileDialogEventsVtbl g_fd_vtbl = {
    fd_qi, fd_addref, fd_release, fd_fileok, fd_changing, fd_change, fd_selchange, fd_share, fd_type, fd_overwrite
};

static FdSink *sink_from_cev(IFileDialogControlEvents *c)
{
    return (FdSink *)((char *)c - offsetof(FdSink, cev));
}
static HRESULT WINAPI cev_qi(IFileDialogControlEvents *c, REFIID r, void **p) { return fd_qi(&sink_from_cev(c)->ev, r, p); }
static ULONG WINAPI cev_addref(IFileDialogControlEvents *c) { return fd_addref(&sink_from_cev(c)->ev); }
static ULONG WINAPI cev_release(IFileDialogControlEvents *c) { return fd_release(&sink_from_cev(c)->ev); }
static HRESULT WINAPI cev_sel(IFileDialogControlEvents *c, IFileDialogCustomize *p, DWORD id, DWORD item) { (void)c; (void)p; (void)id; (void)item; return E_NOTIMPL; }
static HRESULT WINAPI cev_chk(IFileDialogControlEvents *c, IFileDialogCustomize *p, DWORD id, BOOL ch) { (void)p; (void)id; (void)ch; sink_from_cev(c)->chk_toggled++; return S_OK; }
static HRESULT WINAPI cev_act(IFileDialogControlEvents *c, IFileDialogCustomize *p, DWORD id) { (void)c; (void)p; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI cev_btn(IFileDialogControlEvents *c, IFileDialogCustomize *pfdc, DWORD id)
{
    FdSink *s = sink_from_cev(c);
    if (id == 777) s->btn_clicked++;
    IServiceProvider *sp = NULL;
    if (SUCCEEDED(IFileDialogCustomize_QueryInterface(pfdc, &IID_IServiceProvider, (void **)&sp)) && sp) {
        IFolderView2 *fv2 = NULL;
        if (SUCCEEDED(IServiceProvider_QueryService(sp, &IID_IFolderView, &IID_IFolderView2, (void **)&fv2)) && fv2) {
            IShellItemArray *arr = NULL;
            DWORD cnt = 0;
            if (SUCCEEDED(IFolderView2_GetSelection(fv2, TRUE, &arr)) && arr) {
                if (SUCCEEDED(IShellItemArray_GetCount(arr, &cnt)) && cnt == 1) s->fv2_ok = 1;
                IShellItemArray_Release(arr);
            }
            IFolderView2_Release(fv2);
        }
        IServiceProvider_Release(sp);
    }
    return S_OK;
}
static IFileDialogControlEventsVtbl g_cev_vtbl = { cev_qi, cev_addref, cev_release, cev_sel, cev_btn, cev_chk, cev_act };

static void test_comdlg32(void)
{
    /* GetOpenFileNameA headless: CDM_GETFOLDERIDLIST, Toolbar, OFN_ENABLESIZING */
    OPENFILENAMEA ofn = {};
    char file[MAX_PATH] = "";
    char dir[MAX_PATH] = "";
    GetTempPathA(MAX_PATH, dir);
    ofn.lStructSize = OPENFILENAME_SIZE_VERSION_400A;
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrInitialDir = dir;
    ofn.lpstrFilter = "Text\0*.txt\0All\0*.*\0\0";
    ofn.Flags = OFN_ENABLEHOOK | OFN_EXPLORER | OFN_ENABLESIZING;
    ofn.lpfnHook = ofn_hook;
    GetOpenFileNameA(&ofn);
    CHECK(g_ofn_got_idlist, "CDM_GETFOLDERIDLIST failed");
    CHECK(g_ofn_got_toolbar, "ToolbarWindow32 check failed");
    CHECK(g_ofn_got_sizebox && g_ofn_min_clamped && g_ofn_ctrl_moved, "OFN_ENABLESIZING resize failed");
    CHECK(g_ofn_ro_safe, "ofn_headless_wndproc RO lParam guard failed");

    /* IFileOpenDialog: GetResult preserves out-ptr on E_UNEXPECTED, lazy QI, events, custom controls, IFolderView2 */
    OleInitialize(NULL);
    IFileDialog *pfd = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileDialog, (void **)&pfd);
    CHECK(hr == S_OK && pfd, "CoCreateInstance(FileOpenDialog) hr=0x%08lx", (unsigned long)hr);
    if (pfd) {
        IShellItem *psi = (IShellItem *)(uintptr_t)0xdeadbeef;
        hr = IFileDialog_GetResult(pfd, &psi);
        CHECK(hr == E_UNEXPECTED && psi == (IShellItem *)(uintptr_t)0xdeadbeef, "GetResult clobbered psi");

        /* Before Show(), QueryService(IFolderView) must still return E_NOTIMPL */
        IServiceProvider *sp = NULL;
        if (SUCCEEDED(IFileDialog_QueryInterface(pfd, &IID_IServiceProvider, (void **)&sp)) && sp) {
            IFolderView2 *fv2 = NULL;
            CHECK(IServiceProvider_QueryService(sp, &IID_IFolderView, &IID_IFolderView2, (void **)&fv2) == E_NOTIMPL, "pre-Show QueryService(IFolderView)");
            IServiceProvider_Release(sp);
        }

        /* Show with no filetypes: OnFolderChanging==1, OnFolderChange==1, OnTypeChange==0, QI==0 */
        FdSink sink = {};
        sink.ev.lpVtbl = &g_fd_vtbl;
        sink.cev.lpVtbl = &g_cev_vtbl;
        sink.ref = 1;
        DWORD cookie = 0;
        CHECK(IFileDialog_Advise(pfd, &sink.ev, &cookie) == S_OK, "Advise");
        CHECK(sink.qi_calls == 0, "Advise must not eagerly QI IFileDialogControlEvents (calls=%d)", sink.qi_calls);
        IFileDialog_Show(pfd, NULL);
        CHECK(sink.on_changing == 1 && sink.on_change == 1 && sink.on_type == 0 && sink.qi_calls == 0,
              "no-types events: chgng=%d chg=%d type=%d qi=%d", sink.on_changing, sink.on_change, sink.on_type, sink.qi_calls);
        IFileDialog_Unadvise(pfd, cookie);
        IFileDialog_Release(pfd);
    }

    /* Show with filetypes + custom controls + PushButton click -> OnButtonClicked + IFolderView2 */
    pfd = NULL;
    hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileDialog, (void **)&pfd);
    if (SUCCEEDED(hr) && pfd) {
        COMDLG_FILTERSPEC specs[2] = { { L"TypeA", L"*.txt" }, { L"TypeB", L"*.log" } };
        CHECK(IFileDialog_SetFileTypes(pfd, 2, specs) == S_OK, "SetFileTypes");
        IFileDialogCustomize *pfdc = NULL;
        CHECK(IFileDialog_QueryInterface(pfd, &IID_IFileDialogCustomize, (void **)&pfdc) == S_OK && pfdc, "QI Customize");
        if (pfdc) {
            IFileDialogCustomize_AddCheckButton(pfdc, 10, L"short_chk", FALSE);
            IFileDialogCustomize_AddCheckButton(pfdc, 11, L"long_chk with a label that is definitely too long for one single line", FALSE);
            IFileDialogCustomize_AddText(pfdc, 12, L"initial_text");
            IFileDialogCustomize_SetControlLabel(pfdc, 12, L"updated_text");
            IFileDialogCustomize_AddRadioButtonList(pfdc, 13);
            IFileDialogCustomize_AddControlItem(pfdc, 13, 0, L"radio_opt1");
            IFileDialogCustomize_AddPushButton(pfdc, 777, L"clickMe");
            IFileDialogCustomize_Release(pfdc);
        }
        FdSink sink = {};
        sink.ev.lpVtbl = &g_fd_vtbl;
        sink.cev.lpVtbl = &g_cev_vtbl;
        sink.ref = 1;
        sink.allow_ctrl_qi = 1;
        sink.check_custom_ctrls = 1;
        sink.change_filetype = 1;
        sink.click_btn = 1;
        DWORD cookie = 0;
        CHECK(IFileDialog_Advise(pfd, &sink.ev, &cookie) == S_OK, "Advise 2");
        IFileDialog_Show(pfd, NULL);
        CHECK(sink.on_changing == 1 && sink.on_change == 1 && sink.on_type == 2,
              "with-types events: chgng=%d chg=%d type=%d", sink.on_changing, sink.on_change, sink.on_type);
        CHECK(sink.custom_ctrls_ok, "custom controls FloatNotifySink/RadioButtonList/multiline failed");
        CHECK(sink.btn_clicked == 1 && sink.chk_toggled == 0 && sink.chk_focus_ok && sink.fv2_ok,
              "PushButton clicks=%d chk_toggled=%d focus_ok=%d IFolderView2=%d",
              sink.btn_clicked, sink.chk_toggled, sink.chk_focus_ok, sink.fv2_ok);
        IFileDialog_Unadvise(pfd, cookie);
        IFileDialog_Release(pfd);
    }
    OleUninitialize();
}

/* ================================================================== 3. setupapi */

static void write_str_file(const char *path, const char *content)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(h, content, (DWORD)strlen(content), &wr, NULL);
        CloseHandle(h);
    }
}

static UINT WINAPI abort_copy_cb(PVOID ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    if (n == SPFILENOTIFY_NEEDMEDIA || n == SPFILENOTIFY_COPYERROR) return FILEOP_ABORT;
    return SetupDefaultQueueCallbackA(ctx, n, p1, p2);
}

typedef struct {
    PVOID def_ctx;
    int arch_co_seen;
    int plain_co_seen;
} CoInstTrack;

static UINT WINAPI coinst_track_cb(PVOID ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    CoInstTrack *t = (CoInstTrack *)ctx;
    if (n == SPFILENOTIFY_STARTCOPY && p1) {
        const FILEPATHS_A *fp = (const FILEPATHS_A *)p1;
        if (fp->Source && strstr(fp->Source, "w1418_co_arch.dat")) t->arch_co_seen++;
        if (fp->Source && strstr(fp->Source, "w1418_co_plain.dat")) t->plain_co_seen++;
    }
    return SetupDefaultQueueCallbackA(t->def_ctx, n, p1, p2);
}

typedef struct {
    HRESULT (WINAPI *pDSAddA)(PCSTR, PVOID, PVOID, WORD, PSTR, DWORD *);
    const char *inf_path;
    WORD arch;
    HRESULT hr;
} DsStressArg;

static DWORD WINAPI ds_stress_thread(LPVOID p)
{
    DsStressArg *a = (DsStressArg *)p;
    char out[MAX_PATH] = "";
    DWORD sz = sizeof(out);
    a->hr = a->pDSAddA(a->inf_path, NULL, NULL, a->arch, out, &sz);
    return 0;
}

static void test_setupapi(void)
{
    HMODULE sp = LoadLibraryA("setupapi.dll");
    CHECK(sp != NULL, "LoadLibrary(setupapi)");
    if (!sp) return;

    typedef struct { GUID fmtid; DWORD pid; } T_DEVPROPKEY;
    BOOL (WINAPI *pSetDevPropW)(HDEVINFO, PSP_DEVINFO_DATA, const T_DEVPROPKEY *, DWORD, const BYTE *, DWORD, DWORD) =
        (void *)GetProcAddress(sp, "SetupDiSetDevicePropertyW");
    BOOL (WINAPI *pUninstOemA)(PCSTR, DWORD, PVOID) = (void *)GetProcAddress(sp, "SetupUninstallOEMInfA");
    BOOL (WINAPI *pQueryOrigA)(PSP_INF_INFORMATION, UINT, PSP_ALTPLATFORM_INFO, PSP_ORIGINAL_FILE_INFO_A) =
        (void *)GetProcAddress(sp, "SetupQueryInfOriginalFileInformationA");
    HRESULT (WINAPI *pDSFindA)(PCSTR, PVOID, PVOID, WORD, PVOID, PSTR, DWORD *) = (void *)GetProcAddress(sp, "DriverStoreFindDriverPackageA");
    HRESULT (WINAPI *pDSAddA)(PCSTR, PVOID, PVOID, WORD, PSTR, DWORD *) = (void *)GetProcAddress(sp, "DriverStoreAddDriverPackageA");
    HRESULT (WINAPI *pDSDelA)(PCSTR, PVOID, PVOID) = (void *)GetProcAddress(sp, "DriverStoreDeleteDriverPackageA");
    CHECK(pSetDevPropW && pUninstOemA && pQueryOrigA && pDSFindA && pDSAddA && pDSDelA, "setupapi exports");

    /* 3a. SPDRP_CLASSGUID lowercase + SPDRP_FRIENDLYNAME delete-nonexistent fails then succeeds */
    static const GUID test_cls = { 0x6a55b5a4, 0x3f65, 0x11db, { 0xb7, 0x04, 0x00, 0x11, 0x95, 0x5c, 0x2b, 0xdb } };
    static const GUID dev_fmt  = { 0xa45c254e, 0xdf1c, 0x4efd, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } };
    HDEVINFO set = SetupDiCreateDeviceInfoList(NULL, NULL);
    SP_DEVINFO_DATA dev = { sizeof(dev) };
    CHECK(SetupDiCreateDeviceInfoW(set, L"ROOT\\W1418_PROP\\0001", &test_cls, NULL, NULL, 0, &dev), "CreateDeviceInfo");
    T_DEVPROPKEY k_cls = { dev_fmt, 10 /* SPDRP_CLASSGUID + 2 */ };
    CHECK(pSetDevPropW(set, &dev, &k_cls, 13 /* DEVPROP_TYPE_GUID */, (const BYTE *)&test_cls, sizeof(test_cls), 0), "SetDevicePropertyW(ClassGuid)");
    WCHAR gbuf[64] = L"";
    DWORD rtype = 0, rsz = 0;
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_CLASSGUID, &rtype, (BYTE *)gbuf, sizeof(gbuf), &rsz), "GetRegProp(ClassGuid)");
    CHECK(wcscmp(gbuf, L"{6a55b5a4-3f65-11db-b704-0011955c2bdb}") == 0, "SPDRP_CLASSGUID case mismatch: %ls", gbuf);

    CHECK(!SetupDiSetDeviceRegistryPropertyA(set, &dev, SPDRP_FRIENDLYNAME, NULL, 0), "delete absent FriendlyName must fail");
    CHECK(SetupDiSetDeviceRegistryPropertyA(set, &dev, SPDRP_FRIENDLYNAME, (const BYTE *)"W1418", 6), "set FriendlyName");
    CHECK(SetupDiSetDeviceRegistryPropertyA(set, &dev, SPDRP_FRIENDLYNAME, NULL, 0), "delete present FriendlyName must succeed");
    SetupDiRemoveDevice(set, &dev);
    SetupDiDestroyDeviceInfoList(set);

    /* 3b. Device enumeration order: live HDEVINFO keeps creation order; after close, alphabetical */
    static const GUID ord_cls = { 0x6a55b5a9, 0x3f65, 0x11db, { 0xb7, 0x04, 0x00, 0x11, 0x95, 0x5c, 0x2b, 0xdb } };
    static const char *names[3] = { "ROOT\\W1418_ORD\\3000", "ROOT\\W1418_ORD2\\4000", "ROOT\\W1418_ORD\\1000" };
    set = SetupDiCreateDeviceInfoList(NULL, NULL);
    for (int i = 0; i < 3; i++) {
        SP_DEVINFO_DATA d = { sizeof(d) };
        CHECK(SetupDiCreateDeviceInfoA(set, names[i], &ord_cls, NULL, NULL, 0, &d), "Create ord %d", i);
        CHECK(SetupDiRegisterDeviceInfo(set, &d, 0, NULL, NULL, NULL), "Reg ord %d", i);
    }
    HDEVINFO q1 = SetupDiGetClassDevsA(&ord_cls, NULL, NULL, 0);
    for (int i = 0; i < 3; i++) {
        SP_DEVINFO_DATA d = { sizeof(d) };
        char id[128] = "";
        CHECK(SetupDiEnumDeviceInfo(q1, i, &d) && SetupDiGetDeviceInstanceIdA(q1, &d, id, sizeof(id), NULL) && !_stricmp(id, names[i]),
              "live order[%d] got=%s want=%s", i, id, names[i]);
    }
    SetupDiDestroyDeviceInfoList(q1);
    SetupDiDestroyDeviceInfoList(set);

    HDEVINFO q2 = SetupDiGetClassDevsA(&ord_cls, NULL, NULL, 0);
    /* ASCII sort: '2' (0x32) < '\\' (0x5C), so ORD2\4000 precedes ORD\1000 and ORD\3000 */
    static const char *alpha[3] = { "ROOT\\W1418_ORD2\\4000", "ROOT\\W1418_ORD\\1000", "ROOT\\W1418_ORD\\3000" };
    for (int i = 0; i < 3; i++) {
        SP_DEVINFO_DATA d = { sizeof(d) };
        char id[128] = "";
        CHECK(SetupDiEnumDeviceInfo(q2, i, &d) && SetupDiGetDeviceInstanceIdA(q2, &d, id, sizeof(id), NULL) && !_stricmp(id, alpha[i]),
              "closed order[%d] got=%s want=%s", i, id, alpha[i]);
    }
    for (int i = 0; i < 3; i++) {
        SP_DEVINFO_DATA d = { sizeof(d) };
        if (SetupDiEnumDeviceInfo(q2, i, &d)) SetupDiRemoveDevice(q2, &d);
    }
    SetupDiDestroyDeviceInfoList(q2);

    /* 3c. SetupCopyOEMInf + DriverStore + SetupQueryInfOriginalFileInformation + locked cat abort */
    SYSTEM_INFO si, nsi;
    GetSystemInfo(&si);
    GetNativeSystemInfo(&nsi);
    const char *arch_tok = (nsi.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64) ? "NTamd64" :
                           (nsi.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL) ? "NTx86" : "NT";
    SetLastError(0xdeadbeef);
    CHECK(!SetupCopyOEMInfA("", NULL, 0, SP_COPY_NOOVERWRITE, NULL, 0, NULL, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "SetupCopyOEMInfA empty err=%lu", (unsigned long)GetLastError());

    char tmp[MAX_PATH] = "", dir[MAX_PATH] = "", infp[MAX_PATH] = "", catp[MAX_PATH] = "";
    GetTempPathA(MAX_PATH, tmp);
    snprintf(dir, sizeof(dir), "%sw1418_drv_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);
    snprintf(infp, sizeof(infp), "%s\\w1418.inf", dir);
    snprintf(catp, sizeof(catp), "%s\\w1418.cat", dir);
    char inf_buf[1024];
    snprintf(inf_buf, sizeof(inf_buf),
        "[Version]\nSignature=\"$Chicago$\"\nCatalogFile=w1418.cat\nClass=System\n"
        "ClassGUID={4d36e97d-e325-11ce-bfc1-08002be10318}\n"
        "[Manufacturer]\nmfg1=mfg_s,%s\n"
        "[mfg_s.%s]\ndesc1=dev_s,w1418_hwid\n"
        "[dev_s.%s]\nCopyFiles=fsec\n"
        "[fsec]\nw1418.cat\n"
        "[SourceDisksFiles]\nw1418.cat=1\n"
        "[SourceDisksNames]\n1=\n"
        "[DestinationDirs]\nDefaultDestDir=11\n",
        arch_tok, arch_tok, arch_tok);
    write_str_file(infp, inf_buf);

    /* Missing catalog -> ERROR_NO_CATALOG_FOR_OEM_INF (0xE000022F), dest untouched */
    char dest[MAX_PATH];
    memset(dest, 0xcc, sizeof(dest));
    DWORD dsz = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    CHECK(!SetupCopyOEMInfA(infp, NULL, SPOST_NONE, SP_COPY_DELETESOURCE, dest, sizeof(dest), &dsz, NULL) &&
          GetLastError() == 0xE000022Fu && dest[0] == (char)0xcc && dsz == 0xdeadbeef &&
          GetFileAttributesA(infp) != INVALID_FILE_ATTRIBUTES,
          "missing cat check err=0x%08lx", (unsigned long)GetLastError());

    /* DriverStoreFind not-found sets *size == 0 */
    dsz = MAX_PATH;
    memset(dest, 0xcc, sizeof(dest));
    HRESULT hr = pDSFindA(infp, NULL, NULL, si.wProcessorArchitecture, NULL, dest, &dsz);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_NOT_FOUND) && dest[0] == 0 && dsz == 0,
          "DSFind not-found hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)dsz);

    /* Create catalog -> SetupCopyOEMInf stages in DriverStore + records original INF name + honors SP_COPY_DELETESOURCE on reuse */
    write_str_file(catp, "dummycat");
    char *fpart = NULL;
    CHECK(SetupCopyOEMInfA(infp, NULL, SPOST_NONE, 0, dest, sizeof(dest), NULL, &fpart) && fpart, "SetupCopyOEMInfA");
    if (fpart) {
        HINF hinf = SetupOpenInfFileA(dest, NULL, INF_STYLE_WIN4, NULL);
        CHECK(hinf != INVALID_HANDLE_VALUE, "Open OEM inf");
        if (hinf != INVALID_HANDLE_VALUE) {
            DWORD req = 0;
            SetupGetInfInformationA(hinf, INFINFO_INF_SPEC_IS_HINF, NULL, 0, &req);
            SP_INF_INFORMATION *info = (SP_INF_INFORMATION *)malloc(req);
            if (info && SetupGetInfInformationA(hinf, INFINFO_INF_SPEC_IS_HINF, info, req, NULL)) {
                SP_ORIGINAL_FILE_INFO_A oi = { sizeof(oi) };
                CHECK(pQueryOrigA(info, 0, NULL, &oi) && strcmp(oi.OriginalInfName, "w1418.inf") == 0,
                      "OriginalInfName=%s", oi.OriginalInfName);
            }
            free(info);
            SetupCloseInfFile(hinf);
        }
        char ds_dest[MAX_PATH] = "";
        dsz = MAX_PATH;
        CHECK(pDSFindA(infp, NULL, NULL, si.wProcessorArchitecture, NULL, ds_dest, &dsz) == 0, "DSFind after CopyOEMInf");
        CHECK(SetupCopyOEMInfA(infp, NULL, SPOST_NONE, SP_COPY_DELETESOURCE, NULL, 0, NULL, NULL) &&
              GetFileAttributesA(infp) == INVALID_FILE_ATTRIBUTES, "SP_COPY_DELETESOURCE on existing OEM inf");
        CHECK(pUninstOemA(fpart, 0, NULL), "SetupUninstallOEMInfA");
    }

    /* Locked catalog causes SetupDiInstallDevice to fail with ERROR_OPERATION_ABORTED (arch-aware INF) */
    write_str_file(infp, inf_buf);
    HANDLE lock = CreateFileA(catp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(lock != INVALID_HANDLE_VALUE, "lock cat");
    set = SetupDiCreateDeviceInfoList(NULL, NULL);
    memset(&dev, 0, sizeof(dev)); dev.cbSize = sizeof(dev);
    static const GUID sys_cls = { 0x4d36e97d, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
    static const char hwid[] = "w1418_hwid\0";
    SetupDiCreateDeviceInfoA(set, "Root\\w1418_lock\\1", &sys_cls, NULL, NULL, 0, &dev);
    SetupDiSetDeviceRegistryPropertyA(set, &dev, SPDRP_HARDWAREID, (const BYTE *)hwid, sizeof(hwid));
    SetupDiRegisterDeviceInfo(set, &dev, 0, NULL, NULL, NULL);
    SP_DEVINSTALL_PARAMS_A dp = { sizeof(dp) };
    SetupDiGetDeviceInstallParamsA(set, &dev, &dp);
    dp.Flags |= DI_ENUMSINGLEINF | DI_QUIETINSTALL;
    dp.InstallMsgHandler = abort_copy_cb;
    dp.InstallMsgHandlerContext = SetupInitDefaultQueueCallback(NULL);
    strcpy(dp.DriverPath, infp);
    SetupDiSetDeviceInstallParamsA(set, &dev, &dp);
    SetupDiBuildDriverInfoList(set, &dev, SPDIT_COMPATDRIVER);
    SetupDiSelectBestCompatDrv(set, &dev);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiInstallDevice(set, &dev) && GetLastError() == ERROR_OPERATION_ABORTED,
          "SetupDiInstallDevice locked cat err=%lu", (unsigned long)GetLastError());
    CloseHandle(lock);
    SetupTermDefaultQueueCallback(dp.InstallMsgHandlerContext);
    SetupDiRemoveDevice(set, &dev);
    SetupDiDestroyDeviceInfoList(set);

    /* 3d. Arch-aware .CoInstallers precedence: when both [dev_s.<arch>.CoInstallers] and [dev_s.CoInstallers] exist, run ONLY decorated */
    char co_arch_p[MAX_PATH] = "", co_plain_p[MAX_PATH] = "", co_infp[MAX_PATH] = "", co_out_dir[MAX_PATH] = "";
    snprintf(co_arch_p, sizeof(co_arch_p), "%s\\w1418_co_arch.dat", dir);
    snprintf(co_plain_p, sizeof(co_plain_p), "%s\\w1418_co_plain.dat", dir);
    snprintf(co_infp, sizeof(co_infp), "%s\\w1418_co.inf", dir);
    snprintf(co_out_dir, sizeof(co_out_dir), "%s\\co_out", dir);
    CreateDirectoryA(co_out_dir, NULL);
    write_str_file(co_arch_p, "arch_co");
    write_str_file(co_plain_p, "plain_co");
    char co_inf[1536];
    snprintf(co_inf, sizeof(co_inf),
        "[Version]\nSignature=\"$Chicago$\"\nClass=System\n"
        "ClassGUID={4d36e97d-e325-11ce-bfc1-08002be10318}\n"
        "[Manufacturer]\nmfg1=mfg_s,%s\n"
        "[mfg_s.%s]\ndesc1=dev_s,w1418_co_hwid\n"
        "[dev_s.%s]\nCopyFiles=main_sec\n"
        "[dev_s.%s.CoInstallers]\nCopyFiles=co_arch_sec\n"
        "[dev_s.CoInstallers]\nCopyFiles=co_plain_sec\n"
        "[main_sec]\n"
        "[co_arch_sec]\nw1418_co_arch.dat\n"
        "[co_plain_sec]\nw1418_co_plain.dat\n"
        "[SourceDisksFiles]\nw1418_co_arch.dat=1\nw1418_co_plain.dat=1\n"
        "[SourceDisksNames]\n1=\n"
        "[DestinationDirs]\nDefaultDestDir=10,Temp\n",
        arch_tok, arch_tok, arch_tok, arch_tok);
    write_str_file(co_infp, co_inf);
    set = SetupDiCreateDeviceInfoList(NULL, NULL);
    memset(&dev, 0, sizeof(dev)); dev.cbSize = sizeof(dev);
    static const char co_hwid[] = "w1418_co_hwid\0";
    SetupDiCreateDeviceInfoA(set, "Root\\w1418_co\\1", &sys_cls, NULL, NULL, 0, &dev);
    SetupDiSetDeviceRegistryPropertyA(set, &dev, SPDRP_HARDWAREID, (const BYTE *)co_hwid, sizeof(co_hwid));
    SetupDiRegisterDeviceInfo(set, &dev, 0, NULL, NULL, NULL);
    memset(&dp, 0, sizeof(dp)); dp.cbSize = sizeof(dp);
    SetupDiGetDeviceInstallParamsA(set, &dev, &dp);
    CoInstTrack track = { SetupInitDefaultQueueCallback(NULL), 0, 0 };
    dp.Flags |= DI_ENUMSINGLEINF | DI_QUIETINSTALL;
    dp.InstallMsgHandler = coinst_track_cb;
    dp.InstallMsgHandlerContext = &track;
    strcpy(dp.DriverPath, co_infp);
    SetupDiSetDeviceInstallParamsA(set, &dev, &dp);
    SetupDiBuildDriverInfoList(set, &dev, SPDIT_COMPATDRIVER);
    SetupDiSelectBestCompatDrv(set, &dev);
    CHECK(SetupDiInstallDriverFiles(set, &dev) && track.arch_co_seen == 1 && track.plain_co_seen == 0,
          "CoInstallers precedence arch=%d plain=%d", track.arch_co_seen, track.plain_co_seen);
    SetupTermDefaultQueueCallback(track.def_ctx);
    SetupDiRemoveDevice(set, &dev);
    SetupDiDestroyDeviceInfoList(set);
    {
        char wdir[MAX_PATH] = "", copied[MAX_PATH] = "";
        GetWindowsDirectoryA(wdir, MAX_PATH);
        snprintf(copied, sizeof(copied), "%s\\Temp\\w1418_co_arch.dat", wdir);
        DeleteFileA(copied);
        snprintf(copied, sizeof(copied), "%s\\Temp\\w1418_co_plain.dat", wdir);
        DeleteFileA(copied);
    }

    /* 3e. DriverStore delete unpublishes oem65.inf past old gap limit + concurrent DriverStoreAdd stress */
    char gap_inf[MAX_PATH] = "", win_dir[MAX_PATH] = "", oem65[MAX_PATH] = "";
    snprintf(gap_inf, sizeof(gap_inf), "%s\\w1418_gap.inf", dir);
    char gap_content[512];
    snprintf(gap_content, sizeof(gap_content),
        "[Version]\nSignature=\"$Chicago$\"\nClass=System\n"
        "ClassGUID={4d36e97d-e325-11ce-bfc1-08002be10318}\n"
        "; unique_w1418_gap_%lu\n", (unsigned long)GetCurrentProcessId());
    write_str_file(gap_inf, gap_content);
    char staged_gap[MAX_PATH] = "";
    dsz = sizeof(staged_gap);
    CHECK(pDSAddA(gap_inf, NULL, NULL, si.wProcessorArchitecture, staged_gap, &dsz) == 0, "DSAdd gap pkg");
    GetWindowsDirectoryA(win_dir, MAX_PATH);
    snprintf(oem65, sizeof(oem65), "%s\\inf\\oem65.inf", win_dir);
    CHECK(CopyFileA(gap_inf, oem65, FALSE), "seed oem65.inf");
    CHECK(pDSDelA(gap_inf, NULL, NULL) == 0, "DSDel gap pkg");
    CHECK(GetFileAttributesA(oem65) == INVALID_FILE_ATTRIBUTES, "oem65.inf past gap must be unpublished");
    DeleteFileA(oem65);

    DsStressArg sargs[4];
    HANDLE sth[4] = {};
    for (int i = 0; i < 4; i++) {
        sargs[i].pDSAddA = pDSAddA;
        sargs[i].inf_path = gap_inf;
        sargs[i].arch = si.wProcessorArchitecture;
        sargs[i].hr = E_FAIL;
        sth[i] = CreateThread(NULL, 0, ds_stress_thread, &sargs[i], 0, NULL);
    }
    WaitForMultipleObjects(4, sth, TRUE, 5000);
    for (int i = 0; i < 4; i++) {
        if (sth[i]) CloseHandle(sth[i]);
        CHECK(sargs[i].hr == 0, "concurrent DSAdd[%d] hr=0x%08lx", i, (unsigned long)sargs[i].hr);
    }
    CHECK(pDSDelA(gap_inf, NULL, NULL) == 0, "DSDel after concurrent stress");

    DeleteFileA(gap_inf);
    DeleteFileA(co_infp);
    DeleteFileA(co_arch_p);
    DeleteFileA(co_plain_p);
    RemoveDirectoryA(co_out_dir);
    DeleteFileA(catp);
    DeleteFileA(infp);
    RemoveDirectoryA(dir);
    FreeLibrary(sp);
}

/* ================================================================== 4. urlmon */

typedef struct {
    IUnknown unk;
    LONG ref;
} MiniTrackedUnk;

static HRESULT WINAPI mtu_qi(IUnknown *i, REFIID r, void **p) { *p = NULL; if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((MiniTrackedUnk *)i)->ref); *p = i; return S_OK; } return E_NOINTERFACE; }
static ULONG WINAPI mtu_addref(IUnknown *i) { return InterlockedIncrement(&((MiniTrackedUnk *)i)->ref); }
static ULONG WINAPI mtu_release(IUnknown *i) { return InterlockedDecrement(&((MiniTrackedUnk *)i)->ref); }
static IUnknownVtbl g_mtu_vtbl = { mtu_qi, mtu_addref, mtu_release };

typedef struct {
    IInternetBindInfo bi;
    LONG ref;
    int get_bind_info_calls;
    int bi_aligned;
    MiniTrackedUnk *tracked_unk;
} MiniBindInfo;

static HRESULT WINAPI mbi_qi(IInternetBindInfo *i, REFIID r, void **p) { *p = NULL; if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetBindInfo)) { *p = i; return S_OK; } return E_NOINTERFACE; }
static ULONG WINAPI mbi_addref(IInternetBindInfo *i) { return InterlockedIncrement(&((MiniBindInfo *)i)->ref); }
static ULONG WINAPI mbi_release(IInternetBindInfo *i) { return InterlockedDecrement(&((MiniBindInfo *)i)->ref); }
static HRESULT WINAPI mbi_getinfo(IInternetBindInfo *i, DWORD *f, BINDINFO *bi)
{
    MiniBindInfo *m = (MiniBindInfo *)i;
    m->get_bind_info_calls++;
    if (f) *f = 0;
    if (bi) {
        if (((uintptr_t)bi & 7u) == 0) m->bi_aligned = 1;
        bi->dwBindVerb = BINDVERB_GET;
        if (m->tracked_unk && bi->cbSize >= offsetof(BINDINFO, pUnk) + sizeof(IUnknown *)) {
            InterlockedIncrement(&m->tracked_unk->ref);
            bi->pUnk = &m->tracked_unk->unk;
        }
    }
    return S_OK;
}
static HRESULT WINAPI mbi_getstr(IInternetBindInfo *i, ULONG t, LPOLESTR *s, ULONG el, ULONG *f) { (void)i; (void)t; (void)s; (void)el; if (f) *f = 0; return E_NOTIMPL; }
static IInternetBindInfoVtbl g_mbi_vtbl = { mbi_qi, mbi_addref, mbi_release, mbi_getinfo, mbi_getstr };

typedef struct {
    IInternetProtocolSink sink;
    LONG ref;
    int got_result;
    HRESULT result_hr;
} MiniSink;

static HRESULT WINAPI ms_qi(IInternetProtocolSink *i, REFIID r, void **p) { *p = NULL; if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetProtocolSink)) { *p = i; return S_OK; } return E_NOINTERFACE; }
static ULONG WINAPI ms_addref(IInternetProtocolSink *i) { return InterlockedIncrement(&((MiniSink *)i)->ref); }
static ULONG WINAPI ms_release(IInternetProtocolSink *i) { return InterlockedDecrement(&((MiniSink *)i)->ref); }
static HRESULT WINAPI ms_switch(IInternetProtocolSink *i, PROTOCOLDATA *d) { (void)i; (void)d; return S_OK; }
static HRESULT WINAPI ms_prog(IInternetProtocolSink *i, ULONG s, LPCWSTR t) { (void)i; (void)s; (void)t; return S_OK; }
static HRESULT WINAPI ms_data(IInternetProtocolSink *i, DWORD f, ULONG p, ULONG m) { (void)i; (void)f; (void)p; (void)m; return S_OK; }
static HRESULT WINAPI ms_res(IInternetProtocolSink *i, HRESULT hr, DWORD err, LPCWSTR t) { (void)err; (void)t; ((MiniSink *)i)->got_result = 1; ((MiniSink *)i)->result_hr = hr; return S_OK; }
static IInternetProtocolSinkVtbl g_ms_vtbl = { ms_qi, ms_addref, ms_release, ms_switch, ms_prog, ms_data, ms_res };

static SOCKET g_srv_sock = INVALID_SOCKET;
static DWORD WINAPI mini_http_thread(LPVOID arg)
{
    (void)arg;
    SOCKET c = accept(g_srv_sock, NULL, NULL);
    if (c != INVALID_SOCKET) {
        char req[1024];
        recv(c, req, sizeof(req), 0);
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nHELLO1418!";
        send(c, resp, (int)strlen(resp), 0);
        closesocket(c);
    }
    return 0;
}

static void test_urlmon(void)
{
    CoInitialize(NULL);

    /* 4a. FtpProtocol::Start calls GetBindInfo before failing on unreachable host */
    IClassFactory *cf = NULL;
    HRESULT hr = CoGetClassObject(&CLSID_FtpProtocol, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf, "CoGetClassObject(CLSID_FtpProtocol) hr=0x%08lx", (unsigned long)hr);
    if (cf) {
        IInternetProtocol *prot = NULL;
        hr = IClassFactory_CreateInstance(cf, NULL, &IID_IInternetProtocol, (void **)&prot);
        IClassFactory_Release(cf);
        CHECK(hr == S_OK && prot, "CreateInstance(FtpProtocol)");
        if (prot) {
            MiniTrackedUnk tu = { { &g_mtu_vtbl }, 1 };
            MiniBindInfo mbi = { { &g_mbi_vtbl }, 1, 0, 0, &tu };
            MiniSink ms = { { &g_ms_vtbl }, 1, 0, E_FAIL };
            IInternetProtocol_Start(prot, L"ftp://127.0.0.1:1/nope", &ms.sink, &mbi.bi, 0, 0);
            CHECK(mbi.get_bind_info_calls == 1 && mbi.bi_aligned && tu.ref == 1,
                  "FtpProtocol::Start GetBindInfo calls=%d aligned=%d pUnk.ref=%ld",
                  mbi.get_bind_info_calls, mbi.bi_aligned, (long)tu.ref);
            IInternetProtocol_Release(prot);
        }
    }

    /* 4a2. MkProtocol::Start also uses 8-byte aligned BINDINFO and calls ReleaseBindInfo */
    cf = NULL;
    hr = CoGetClassObject(&CLSID_MkProtocol, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    if (hr == S_OK && cf) {
        IInternetProtocol *prot = NULL;
        hr = IClassFactory_CreateInstance(cf, NULL, &IID_IInternetProtocol, (void **)&prot);
        IClassFactory_Release(cf);
        if (hr == S_OK && prot) {
            MiniTrackedUnk tu = { { &g_mtu_vtbl }, 1 };
            MiniBindInfo mbi = { { &g_mbi_vtbl }, 1, 0, 0, &tu };
            MiniSink ms = { { &g_ms_vtbl }, 1, 0, E_FAIL };
            IInternetProtocol_Start(prot, L"mk:@MSITStore:nonexistent.chm::/a.htm", &ms.sink, &mbi.bi, 0, 0);
            CHECK(mbi.get_bind_info_calls == 1 && mbi.bi_aligned && tu.ref == 1,
                  "MkProtocol::Start GetBindInfo calls=%d aligned=%d pUnk.ref=%ld",
                  mbi.get_bind_info_calls, mbi.bi_aligned, (long)tu.ref);
            IInternetProtocol_Release(prot);
        }
    }

    /* 4b. IInternetSession::CreateBinding resolves built-in http:// (no MK_E_SYNTAX) and fetches loopback response */
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    g_srv_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = {};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(g_srv_sock != INVALID_SOCKET && bind(g_srv_sock, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(g_srv_sock, 1) == 0,
          "loopback http listen");
    int slen = sizeof(sa);
    getsockname(g_srv_sock, (struct sockaddr *)&sa, &slen);
    WORD port = ntohs(sa.sin_port);
    HANDLE th = CreateThread(NULL, 0, mini_http_thread, NULL, 0, NULL);

    IInternetSession *sess = NULL;
    hr = CoInternetGetSession(0, &sess, 0);
    CHECK(hr == S_OK && sess, "CoInternetGetSession");
    if (sess) {
        WCHAR url[128];
        swprintf(url, 128, L"http://127.0.0.1:%u/test", (unsigned)port);
        IInternetProtocol *bp = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, url, NULL, NULL, &bp, 0);
        CHECK(hr == S_OK && bp, "CreateBinding(http) hr=0x%08lx", (unsigned long)hr);
        if (bp) {
            MiniTrackedUnk tu = { { &g_mtu_vtbl }, 1 };
            MiniBindInfo mbi = { { &g_mbi_vtbl }, 1, 0, 0, &tu };
            MiniSink ms = { { &g_ms_vtbl }, 1, 0, E_FAIL };
            hr = IInternetProtocol_Start(bp, url, &ms.sink, &mbi.bi, 0, 0);
            CHECK(hr == S_OK && mbi.get_bind_info_calls >= 1 && mbi.bi_aligned && tu.ref == 1 && ms.got_result && ms.result_hr == S_OK,
                  "CreateBinding(http)::Start hr=0x%08lx gbi=%d aligned=%d ref=%ld res=%d/0x%08lx",
                  (unsigned long)hr, mbi.get_bind_info_calls, mbi.bi_aligned, (long)tu.ref, ms.got_result, (unsigned long)ms.result_hr);
            char body[64] = "";
            ULONG got = 0;
            IInternetProtocol_Read(bp, body, sizeof(body) - 1, &got);
            CHECK(got == 10 && memcmp(body, "HELLO1418!", 10) == 0, "body got=%lu '%s'", (unsigned long)got, body);
            IInternetProtocol_Terminate(bp, 0);
            IInternetProtocol_Release(bp);
        }
        IInternetSession_Release(sess);
    }
    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
    if (g_srv_sock != INVALID_SOCKET) closesocket(g_srv_sock);
    WSACleanup();
    CoUninitialize();
}

int main(void)
{
    test_mscms();
    test_comdlg32();
    test_setupapi();
    test_urlmon();
    if (g_fail) {
        fprintf(stderr, "WAVE_1418_CONF_URL_SETUP FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1418_CONF_URL_SETUP OK\n");
    return 0;
}
