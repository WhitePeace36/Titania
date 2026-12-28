/*
 * P1 Stubs Wave 12 regression test (UI/COM/OLE/OLEAut/URLMon):
 *  1. comctl32: NativeFontCtl window class proc applying DEFAULT_GUI_FONT via NFS_* styles
 *  2. controls: MDI Window menu "&More Windows..." (idFirstChild + 9) modal selector dialog
 *  3. shlwapi: SHExpandEnvironmentStringsForUserW/A with non-NULL user token
 *  4. combase: RoReportUnhandledError (stores IRestrictedErrorInfo) & RoFailFastWithErrorContext* (EXCEPTION_RECORD)
 *  5. ole32: ClassMoniker/ObjrefMoniker::ParseDisplayName & CleanROTForApartment
 *  6. ole32_moniker: FileMoniker::RelativePathTo across differing leading ".." counts
 *  7. oleaut32: CreateTypeInfoView/CreateTypeLibView live tables, CustData, ITypeComp, Invoke + DispTypeInfo::GetTypeComp
 *  8. Win11 26100 E_NOTIMPL parity invariants (BindCtx::EnumObjectParam, Composite EnumMoniker::Clone,
 *     ClassMoniker::IsRunning, Uri_PROPERTY_ZONE, CreateUriWithFlags encoding mask, DispTypeInfo::GetContainingTypeLib)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <urlmon.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#ifndef NFS_EDIT
#define NFS_EDIT         0x0001
#define NFS_STATIC       0x0002
#define NFS_LISTCOMBO    0x0004
#define NFS_BUTTON       0x0008
#define NFS_ALL          0x0010
#define NFS_USEFONTASSOC 0x0020
#endif
#ifndef ICC_NATIVEFNTCTL_CLASS
#define ICC_NATIVEFNTCTL_CLASS 0x00002000
#endif

/* ================================================================== 1. NativeFontCtl */

static void test_native_font_ctl(void)
{
    /* Win11 26100 (p8s5/nfc_class, nfc_apply): comctl32 v5 rejects v6-only ICC_STANDARD_CLASSES
     * while still registering NativeFontCtl with a custom WndProc, and NativeFontCtl does not stamp
     * stock DEFAULT_GUI_FONT onto sibling controls of a STATIC parent across NFS_* styles. */
    INITCOMMONCONTROLSEX icc_v5 = { sizeof(icc_v5), ICC_NATIVEFNTCTL_CLASS | ICC_STANDARD_CLASSES };
    CHK(!InitCommonControlsEx(&icc_v5), "v5 InitCommonControlsEx(ICC_STANDARD_CLASSES) must return FALSE");
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_NATIVEFNTCTL_CLASS };
    CHK(InitCommonControlsEx(&icc), "InitCommonControlsEx(ICC_NATIVEFNTCTL_CLASS) failed");

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    CHK(GetClassInfoW(NULL, L"NativeFontCtl", &wc), "GetClassInfoW(NativeFontCtl) failed");
    CHK(wc.lpfnWndProc != NULL && wc.lpfnWndProc != DefWindowProcW,
        "NativeFontCtl wndproc must not be bare DefWindowProcW (%p)", (void *)wc.lpfnWndProc);

    HFONT gui_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    CHK(gui_font != NULL, "DEFAULT_GUI_FONT null");

    /* Case A: NFS_EDIT | NFS_BUTTON */
    HWND par1 = CreateWindowExW(0, L"STATIC", L"nfc1", WS_OVERLAPPEDWINDOW, 0, 0, 200, 150, NULL, NULL, NULL, NULL);
    CHK(par1 != NULL, "parent1 failed");
    if (par1) {
        HWND hEdit = CreateWindowExW(0, L"EDIT", L"e", WS_CHILD, 0, 0, 50, 20, par1, (HMENU)1, NULL, NULL);
        HWND hStat = CreateWindowExW(0, L"STATIC", L"s", WS_CHILD, 0, 20, 50, 20, par1, (HMENU)2, NULL, NULL);
        HWND hBtn  = CreateWindowExW(0, L"BUTTON", L"b", WS_CHILD, 0, 40, 50, 20, par1, (HMENU)3, NULL, NULL);
        HWND hLb   = CreateWindowExW(0, L"LISTBOX", L"l", WS_CHILD, 0, 60, 50, 20, par1, (HMENU)4, NULL, NULL);
        HWND hCb   = CreateWindowExW(0, L"COMBOBOX", L"c", WS_CHILD, 0, 80, 50, 20, par1, (HMENU)5, NULL, NULL);
        CHK(hEdit && hStat && hBtn && hLb && hCb, "child controls failed");

        HWND nfc = CreateWindowExW(0, L"NativeFontCtl", L"", WS_CHILD | NFS_EDIT | NFS_BUTTON,
                                   0, 0, 0, 0, par1, (HMENU)9, NULL, NULL);
        CHK(nfc != NULL, "NativeFontCtl create 1 failed");
        CHK((HFONT)SendMessageW(hEdit, WM_GETFONT, 0, 0) != gui_font, "Edit font unexpectedly stamped");
        CHK((HFONT)SendMessageW(hBtn,  WM_GETFONT, 0, 0) != gui_font, "Button font unexpectedly stamped");
        CHK((HFONT)SendMessageW(hStat, WM_GETFONT, 0, 0) == NULL, "Static font unexpectedly set");
        CHK((HFONT)SendMessageW(hLb,   WM_GETFONT, 0, 0) == NULL, "ListBox font unexpectedly set");
        CHK((HFONT)SendMessageW(hCb,   WM_GETFONT, 0, 0) == NULL, "ComboBox font unexpectedly set");
        DestroyWindow(par1);
    }

    /* Case B: NFS_STATIC | NFS_LISTCOMBO */
    HWND par2 = CreateWindowExW(0, L"STATIC", L"nfc2", WS_OVERLAPPEDWINDOW, 0, 0, 200, 150, NULL, NULL, NULL, NULL);
    if (par2) {
        HWND hEdit = CreateWindowExW(0, L"EDIT", L"e", WS_CHILD, 0, 0, 50, 20, par2, (HMENU)1, NULL, NULL);
        HWND hStat = CreateWindowExW(0, L"STATIC", L"s", WS_CHILD, 0, 20, 50, 20, par2, (HMENU)2, NULL, NULL);
        HWND hLb   = CreateWindowExW(0, L"LISTBOX", L"l", WS_CHILD, 0, 40, 50, 20, par2, (HMENU)3, NULL, NULL);
        HWND hCb   = CreateWindowExW(0, L"COMBOBOX", L"c", WS_CHILD, 0, 60, 50, 20, par2, (HMENU)4, NULL, NULL);
        HWND nfc = CreateWindowExW(0, L"NativeFontCtl", L"", WS_CHILD | NFS_STATIC | NFS_LISTCOMBO,
                                   0, 0, 0, 0, par2, (HMENU)9, NULL, NULL);
        CHK(nfc != NULL, "NativeFontCtl create 2 failed");
        CHK((HFONT)SendMessageW(hStat, WM_GETFONT, 0, 0) != gui_font, "Static font unexpectedly stamped");
        CHK((HFONT)SendMessageW(hLb,   WM_GETFONT, 0, 0) != gui_font, "ListBox font unexpectedly stamped");
        CHK((HFONT)SendMessageW(hCb,   WM_GETFONT, 0, 0) != gui_font, "ComboBox font unexpectedly stamped");
        CHK((HFONT)SendMessageW(hEdit, WM_GETFONT, 0, 0) == NULL, "Edit font unexpectedly set");
        DestroyWindow(par2);
    }

    /* Case C: NativeFontCtl created BEFORE siblings with NFS_ALL + WM_SHOWWINDOW */
    HWND par3 = CreateWindowExW(0, L"STATIC", L"nfc3", WS_OVERLAPPEDWINDOW, 0, 0, 200, 150, NULL, NULL, NULL, NULL);
    if (par3) {
        HWND nfc = CreateWindowExW(0, L"NativeFontCtl", L"", WS_CHILD | NFS_ALL,
                                   0, 0, 0, 0, par3, (HMENU)9, NULL, NULL);
        HWND hEdit = CreateWindowExW(0, L"EDIT", L"e", WS_CHILD, 0, 0, 50, 20, par3, (HMENU)1, NULL, NULL);
        HWND hStat = CreateWindowExW(0, L"STATIC", L"s", WS_CHILD, 0, 20, 50, 20, par3, (HMENU)2, NULL, NULL);
        HWND hBtn  = CreateWindowExW(0, L"BUTTON", L"b", WS_CHILD, 0, 40, 50, 20, par3, (HMENU)3, NULL, NULL);
        SendMessageW(nfc, WM_SHOWWINDOW, TRUE, 0);
        CHK((HFONT)SendMessageW(hEdit, WM_GETFONT, 0, 0) != gui_font, "NFS_ALL Edit font unexpectedly stamped");
        CHK((HFONT)SendMessageW(hStat, WM_GETFONT, 0, 0) != gui_font, "NFS_ALL Static font unexpectedly stamped");
        CHK((HFONT)SendMessageW(hBtn,  WM_GETFONT, 0, 0) != gui_font, "NFS_ALL Button font unexpectedly stamped");
        DestroyWindow(par3);
    }
}

/* ================================================================== 2. MDI More Windows... */

static HWND g_mdi_client = NULL;
static int g_mdi_dlg_seen = 0;
static int g_mdi_lb_count = 0;
static WCHAR g_mdi_item10[64] = { 0 };
static int g_mdi_select_idx = 10;
static int g_mdi_action_btn = IDOK;

static LRESULT CALLBACK mdi_frame_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_TIMER && wp == 42) {
        HWND dlg = FindWindowW(L"#32770", L"Select Window");
        if (dlg) {
            g_mdi_dlg_seen++;
            HWND lb = GetDlgItem(dlg, 100);
            if (lb) {
                g_mdi_lb_count = (int)SendMessageW(lb, LB_GETCOUNT, 0, 0);
                if (g_mdi_lb_count > 10) {
                    SendMessageW(lb, LB_GETTEXT, 10, (LPARAM)g_mdi_item10);
                }
                SendMessageW(lb, LB_SETCURSEL, (WPARAM)g_mdi_select_idx, 0);
            }
            SendMessageW(dlg, WM_COMMAND, MAKEWPARAM(g_mdi_action_btn, BN_CLICKED), 0);
            KillTimer(h, 42);
        }
        return 0;
    }
    return DefFrameProcW(h, g_mdi_client, m, wp, lp);
}

static LRESULT CALLBACK mdi_child_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return DefMDIChildProcW(h, m, wp, lp);
}

static void test_mdi_more_windows(void)
{
    WNDCLASSW fc = { 0 }, cc = { 0 };
    fc.lpfnWndProc = mdi_frame_wndproc;
    fc.hInstance = GetModuleHandleW(NULL);
    fc.lpszClassName = L"W12MdiFrame";
    cc.lpfnWndProc = mdi_child_wndproc;
    cc.hInstance = fc.hInstance;
    cc.lpszClassName = L"W12MdiChild";
    RegisterClassW(&fc);
    RegisterClassW(&cc);

    HMENU bar = CreateMenu();
    HMENU winm = CreatePopupMenu();
    AppendMenuW(bar, MF_POPUP, (UINT_PTR)winm, L"&Window");

    HWND frame = CreateWindowExW(0, L"W12MdiFrame", L"MDI Frame", WS_OVERLAPPEDWINDOW,
                                 0, 0, 400, 300, NULL, bar, fc.hInstance, NULL);
    CHK(frame != NULL, "MDI frame failed");
    if (!frame) return;

    CLIENTCREATESTRUCT ccs = { winm, 5000 };
    g_mdi_client = CreateWindowExW(0, L"MDICLIENT", NULL, WS_CHILD | WS_CLIPCHILDREN | WS_VISIBLE,
                                   0, 0, 380, 260, frame, (HMENU)1, fc.hInstance, &ccs);
    CHK(g_mdi_client != NULL, "MDICLIENT failed");
    if (!g_mdi_client) { DestroyWindow(frame); return; }

    HWND kids[11] = { 0 };
    for (int i = 0; i < 11; i++) {
        WCHAR title[32];
        wsprintfW(title, L"Child %d", i);
        MDICREATESTRUCTW mcs = { 0 };
        mcs.szClass = L"W12MdiChild";
        mcs.szTitle = title;
        mcs.hOwner = fc.hInstance;
        mcs.x = CW_USEDEFAULT; mcs.y = CW_USEDEFAULT;
        mcs.cx = 150; mcs.cy = 100;
        kids[i] = (HWND)SendMessageW(g_mdi_client, WM_MDICREATE, 0, (LPARAM)&mcs);
        CHK(kids[i] != NULL, "MDI child %d failed", i);
    }

    /* Activate child 0 first so child 10 is NOT active */
    SendMessageW(g_mdi_client, WM_MDIACTIVATE, (WPARAM)kids[0], 0);
    CHK((HWND)SendMessageW(g_mdi_client, WM_MDIGETACTIVE, 0, 0) == kids[0], "initial active != child 0");

    /* Verify menu item 5009 is "&More Windows..." */
    WCHAR mtext[64] = { 0 };
    GetMenuStringW(winm, 5009, mtext, 64, MF_BYCOMMAND);
    CHK(wcscmp(mtext, L"&More Windows...") == 0, "menu item 5009 got '%ls'", mtext);

    /* Open "More Windows..." modal dialog, select child 10 (11th child), click OK */
    g_mdi_dlg_seen = 0;
    g_mdi_lb_count = 0;
    g_mdi_item10[0] = 0;
    g_mdi_select_idx = 10;
    g_mdi_action_btn = IDOK;
    SetTimer(frame, 42, 15, NULL);
    SendMessageW(frame, WM_COMMAND, MAKEWPARAM(5009, 0), 0);
    KillTimer(frame, 42);

    CHK(g_mdi_dlg_seen == 1, "More Windows modal dialog did not appear (seen=%d)", g_mdi_dlg_seen);
    CHK(g_mdi_lb_count == 11, "More Windows listbox count=%d expected 11", g_mdi_lb_count);
    CHK(wcscmp(g_mdi_item10, L"Child 10") == 0, "More Windows item 10 got '%ls'", g_mdi_item10);
    HWND act = (HWND)SendMessageW(g_mdi_client, WM_MDIGETACTIVE, 0, 0);
    CHK(act == kids[10], "More Windows OK did not activate child 10 (got %p want %p)", (void *)act, (void *)kids[10]);

    /* Open again, select child 0, click Cancel -> active must remain child 10 */
    g_mdi_dlg_seen = 0;
    g_mdi_select_idx = 0;
    g_mdi_action_btn = IDCANCEL;
    SetTimer(frame, 42, 15, NULL);
    SendMessageW(frame, WM_COMMAND, MAKEWPARAM(5009, 0), 0);
    KillTimer(frame, 42);
    CHK(g_mdi_dlg_seen == 1, "More Windows Cancel dialog did not appear");
    act = (HWND)SendMessageW(g_mdi_client, WM_MDIGETACTIVE, 0, 0);
    CHK(act == kids[10], "More Windows Cancel changed active child");

    DestroyWindow(frame);
    g_mdi_client = NULL;
    UnregisterClassW(L"W12MdiChild", fc.hInstance);
    UnregisterClassW(L"W12MdiFrame", fc.hInstance);
}

/* ================================================================== 3. SHExpandEnvironmentStringsForUser */

typedef DWORD (WINAPI *pfn_SHExpandEnvUserW)(HANDLE, LPCWSTR, LPWSTR, DWORD);
typedef DWORD (WINAPI *pfn_SHExpandEnvUserA)(HANDLE, LPCSTR, LPSTR, DWORD);

static void test_sh_expand_env_for_user(void)
{
    HMODULE sh = LoadLibraryW(L"shlwapi.dll");
    CHK(sh != NULL, "LoadLibrary shlwapi failed");
    if (!sh) return;
    pfn_SHExpandEnvUserW fnW = (pfn_SHExpandEnvUserW)GetProcAddress(sh, "SHExpandEnvironmentStringsForUserW");
    pfn_SHExpandEnvUserA fnA = (pfn_SHExpandEnvUserA)GetProcAddress(sh, "SHExpandEnvironmentStringsForUserA");
    CHK(fnW != NULL && fnA != NULL, "SHExpandEnvironmentStringsForUserW/A missing");
    if (!fnW || !fnA) { FreeLibrary(sh); return; }

    HANDLE hTok = NULL;
    CHK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &hTok) && hTok,
        "OpenProcessToken failed le=%lu", GetLastError());

    if (hTok) {
        WCHAR wbuf[512];
        memset(wbuf, 0, sizeof(wbuf));
        SetLastError(0);
        DWORD n = fnW(hTok, L"%SystemRoot%\\w12_test\\%NO_SUCH_VAR_W12%", wbuf, 512);
        CHK(n > 0 && n <= 512, "SHExpandEnvironmentStringsForUserW(hTok) returned %lu le=%lu", n, GetLastError());
        CHK(wcsstr(wbuf, L"\\w12_test\\%NO_SUCH_VAR_W12%") != NULL && wbuf[0] != L'%',
            "SHExpandEnvironmentStringsForUserW expanded='%ls'", wbuf);

        /* Small buffer query returns required length */
        WCHAR smallw[4] = { 0 };
        DWORD req = fnW(hTok, L"%SystemRoot%\\w12_test\\%NO_SUCH_VAR_W12%", smallw, 4);
        CHK(req == n, "SHExpandEnvironmentStringsForUserW size query got %lu want %lu", req, n);

        /* ANSI variant */
        char abuf[512];
        memset(abuf, 0, sizeof(abuf));
        SetLastError(0);
        DWORD na = fnA(hTok, "%SystemRoot%\\w12_test\\%NO_SUCH_VAR_W12%", abuf, 512);
        CHK(na > 0 && na <= 512, "SHExpandEnvironmentStringsForUserA(hTok) returned %lu le=%lu", na, GetLastError());
        CHK(strstr(abuf, "\\w12_test\\%NO_SUCH_VAR_W12%") != NULL && abuf[0] != '%',
            "SHExpandEnvironmentStringsForUserA expanded='%s'", abuf);

        char smalla[4] = { 0 };
        DWORD reqa = fnA(hTok, "%SystemRoot%\\w12_test\\%NO_SUCH_VAR_W12%", smalla, 4);
        CHK(reqa == na, "SHExpandEnvironmentStringsForUserA size query got %lu want %lu", reqa, na);

        CloseHandle(hTok);
    }

    /* NULL token still works */
    WCHAR wnull[256] = { 0 };
    CHK(fnW(NULL, L"%SystemRoot%", wnull, 256) > 0 && wnull[0] != L'%', "SHExpandEnvironmentStringsForUserW(NULL) failed");

    /* Invalid token fails cleanly (ERROR_INVALID_HANDLE, not ERROR_NOT_SUPPORTED) */
    WCHAR wbad[64] = { 0 };
    SetLastError(0);
    DWORD nb = fnW((HANDLE)(uintptr_t)0x0BADF00D, L"%SystemRoot%", wbad, 64);
    CHK(nb == 0 && GetLastError() == ERROR_INVALID_HANDLE,
        "invalid token got n=%lu le=%lu", nb, GetLastError());

    FreeLibrary(sh);
}

/* ================================================================== 4. RoReportUnhandledError & RoFailFastWithErrorContext* */

typedef HRESULT (WINAPI *pfn_RoOriginateError)(HRESULT, void *);
typedef HRESULT (WINAPI *pfn_GetRestrictedErrorInfo)(IUnknown **);
typedef HRESULT (WINAPI *pfn_SetRestrictedErrorInfo)(IUnknown *);
typedef HRESULT (WINAPI *pfn_RoReportUnhandledError)(IUnknown *);
typedef void    (WINAPI *pfn_RoFailFast)(HRESULT);
typedef void    (WINAPI *pfn_RoFailFast2)(HRESULT, ULONG, void *);
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(LPCWSTR, UINT32, void **);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(void *);

typedef struct {
    IUnknown unk;
    LONG refs;
} DummyUnk;

static HRESULT WINAPI dunk_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = iface;
        IUnknown_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dunk_addref(IUnknown *iface) { return InterlockedIncrement(&((DummyUnk *)iface)->refs); }
static ULONG WINAPI dunk_release(IUnknown *iface) { return InterlockedDecrement(&((DummyUnk *)iface)->refs); }
static IUnknownVtbl g_dunk_vtbl = { dunk_qi, dunk_addref, dunk_release };

static int run_failfast_child(const WCHAR *arg, DWORD *exit_code, char *err_buf, size_t err_cap)
{
    WCHAR exe[MAX_PATH] = { 0 };
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) return 0;
    WCHAR cmd[MAX_PATH + 64];
    wsprintfW(cmd, L"\"%ls\" %ls", exe, arg);

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return 0;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return 0; }

    size_t got = 0;
    for (;;) {
        DWORD n = 0;
        if (got + 1 >= err_cap) break;
        if (!ReadFile(rd, err_buf + got, (DWORD)(err_cap - 1 - got), &n, NULL) || n == 0) break;
        got += n;
    }
    err_buf[got] = 0;
    CloseHandle(rd);

    WaitForSingleObject(pi.hProcess, 5000);
    GetExitCodeProcess(pi.hProcess, exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 1;
}

static void test_ro_error_and_failfast(void)
{
    HMODULE cb = LoadLibraryW(L"combase.dll");
    CHK(cb != NULL, "LoadLibrary combase failed");
    if (!cb) return;

    pfn_RoOriginateError fnOrig = (pfn_RoOriginateError)GetProcAddress(cb, "RoOriginateError");
    pfn_GetRestrictedErrorInfo fnGet = (pfn_GetRestrictedErrorInfo)GetProcAddress(cb, "GetRestrictedErrorInfo");
    pfn_SetRestrictedErrorInfo fnSet = (pfn_SetRestrictedErrorInfo)GetProcAddress(cb, "SetRestrictedErrorInfo");
    pfn_RoReportUnhandledError fnRep = (pfn_RoReportUnhandledError)GetProcAddress(cb, "RoReportUnhandledError");
    pfn_WindowsCreateString fnCstr = (pfn_WindowsCreateString)GetProcAddress(cb, "WindowsCreateString");
    pfn_WindowsDeleteString fnDstr = (pfn_WindowsDeleteString)GetProcAddress(cb, "WindowsDeleteString");
    CHK(fnOrig && fnGet && fnSet && fnRep && fnCstr && fnDstr, "combase WinRT error exports missing");

    if (fnOrig && fnGet && fnSet && fnRep && fnCstr && fnDstr) {
        CHK(fnRep(NULL) == E_INVALIDARG, "RoReportUnhandledError(NULL) != E_INVALIDARG");

        DummyUnk non_rei = { { &g_dunk_vtbl }, 1 };
        HRESULT hbad = fnRep(&non_rei.unk);
        CHK(FAILED(hbad), "RoReportUnhandledError(non-IRestrictedErrorInfo) should fail, got 0x%08lx", hbad);

        void *hmsg = NULL;
        fnCstr(L"w12 unhandled", 13, &hmsg);
        fnOrig(E_ACCESSDENIED, hmsg);
        fnDstr(hmsg);

        IUnknown *rei = NULL;
        CHK(fnGet(&rei) == S_OK && rei != NULL, "GetRestrictedErrorInfo after Originate failed");
        if (rei) {
            /* Clear thread slot, verify empty */
            fnSet(NULL);
            IUnknown *check_empty = NULL;
            CHK(fnGet(&check_empty) == S_FALSE && check_empty == NULL, "thread REI not cleared");

            /* Win11 26100 (Wave F13 #54): RoReportUnhandledError succeeds without installing REI into thread TLS */
            CHK(fnRep(rei) == S_OK, "RoReportUnhandledError(rei) failed");
            IUnknown *got = NULL;
            CHK(fnGet(&got) == S_FALSE && got == NULL, "GetRestrictedErrorInfo after RoReportUnhandledError must be S_FALSE");
            if (got) IUnknown_Release(got);
            IUnknown_Release(rei);
        }
    }

    /* FailFast child checks: verify RaiseFailFastException receives hrError and stowed exception pointers */
    DWORD ec1 = 0, ec2 = 0;
    char log1[1024] = { 0 }, log2[1024] = { 0 };
    CHK(run_failfast_child(L"--child-ff1", &ec1, log1, sizeof(log1)), "spawn child-ff1 failed");
    CHK(ec1 == 0xC0000409u, "child-ff1 exit=0x%08lx want 0xC0000409", ec1);
    CHK(strstr(log1, "0x80070057") != NULL, "RoFailFastWithErrorContext lost hrError in EXCEPTION_RECORD: '%s'", log1);

    CHK(run_failfast_child(L"--child-ff2", &ec2, log2, sizeof(log2)), "spawn child-ff2 failed");
    CHK(ec2 == 0xC0000409u, "child-ff2 exit=0x%08lx want 0xC0000409", ec2);
    CHK(strstr(log2, "0x80070005") != NULL && strstr(log2, "0x2") != NULL,
        "RoFailFastWithErrorContextInternal2 lost hr/stowed in EXCEPTION_RECORD: '%s'", log2);

    FreeLibrary(cb);
}

/* ================================================================== 5. ClassMoniker/ObjrefMoniker::ParseDisplayName & CleanROTForApartment */

static const CLSID CLSID_W12ParseTest = { 0x77121440, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };

typedef struct {
    IParseDisplayName pdn;
    LONG refs;
    int parse_calls;
} TestPdnObj;

static HRESULT WINAPI tpdn_qi(IParseDisplayName *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IParseDisplayName)) {
        *ppv = iface;
        IParseDisplayName_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tpdn_addref(IParseDisplayName *iface) { return InterlockedIncrement(&((TestPdnObj *)iface)->refs); }
static ULONG WINAPI tpdn_release(IParseDisplayName *iface) { return InterlockedDecrement(&((TestPdnObj *)iface)->refs); }
static HRESULT WINAPI tpdn_parse(IParseDisplayName *iface, IBindCtx *pbc, LPOLESTR name, ULONG *eaten, IMoniker **out)
{
    (void)pbc;
    TestPdnObj *self = (TestPdnObj *)iface;
    self->parse_calls++;
    if (!name || !eaten || !out) return E_INVALIDARG;
    *eaten = (ULONG)wcslen(name);
    return CreateFileMoniker(name, out);
}
static IParseDisplayNameVtbl g_tpdn_vtbl = { tpdn_qi, tpdn_addref, tpdn_release, tpdn_parse };

typedef struct {
    HANDLE ready_ev;
    HANDLE done_ev;
    DWORD tid;
    DWORD cookie;
    IMoniker *mk;
    HRESULT hr;
} RotThreadCtx;

static DWORD WINAPI rot_worker_thread(LPVOID arg)
{
    RotThreadCtx *ctx = (RotThreadCtx *)arg;
    ctx->tid = GetCurrentThreadId();
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IRunningObjectTable *rot = NULL;
    ctx->hr = GetRunningObjectTable(0, &rot);
    if (SUCCEEDED(ctx->hr) && rot) {
        DummyUnk obj = { { &g_dunk_vtbl }, 1 };
        ctx->hr = IRunningObjectTable_Register(rot, 0, &obj.unk, ctx->mk, &ctx->cookie);
        SetEvent(ctx->ready_ev);
        WaitForSingleObject(ctx->done_ev, 5000);
        IRunningObjectTable_Release(rot);
    } else {
        SetEvent(ctx->ready_ev);
    }
    CoUninitialize();
    return 0;
}

typedef HRESULT (WINAPI *pfn_CleanROTForApartment)(DWORD);

static void test_moniker_parse_and_clean_rot(void)
{
    IBindCtx *bc = NULL;
    CHK(CreateBindCtx(0, &bc) == S_OK && bc, "CreateBindCtx failed");
    if (!bc) return;

    /* Win11 invariant: BindCtx::EnumObjectParam returns E_NOTIMPL + NULL */
    IEnumString *es = (IEnumString *)(uintptr_t)1;
    CHK(IBindCtx_EnumObjectParam(bc, &es) == E_NOTIMPL && es == NULL, "BindCtx::EnumObjectParam Win11 invariant broken");

    /* ClassMoniker::ParseDisplayName */
    TestPdnObj pdn_cls = { { &g_tpdn_vtbl }, 1, 0 };
    DWORD reg = 0;
    CHK(CoRegisterClassObject(&CLSID_W12ParseTest, (IUnknown *)&pdn_cls.pdn, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg) == S_OK,
        "CoRegisterClassObject failed");

    IMoniker *cm = NULL;
    CHK(CreateClassMoniker(&CLSID_W12ParseTest, &cm) == S_OK && cm, "CreateClassMoniker failed");
    if (cm) {
        /* Win11 invariant: ClassMoniker::IsRunning returns E_NOTIMPL */
        CHK(IMoniker_IsRunning(cm, bc, NULL, NULL) == E_NOTIMPL, "ClassMoniker::IsRunning Win11 invariant broken");

        ULONG eaten = 0;
        IMoniker *out = NULL;
        CHK(IMoniker_ParseDisplayName(cm, bc, NULL, (LPOLESTR)L"item_abc", &eaten, NULL) == E_POINTER,
            "ClassMoniker::ParseDisplayName(NULL out)");
        CHK(IMoniker_ParseDisplayName(cm, bc, NULL, (LPOLESTR)L"item_abc", NULL, &out) == E_POINTER,
            "ClassMoniker::ParseDisplayName(NULL eaten)");
        HRESULT hr = IMoniker_ParseDisplayName(cm, bc, NULL, (LPOLESTR)L"item_abc", &eaten, &out);
        CHK(hr == S_OK && eaten == 8 && out != NULL && pdn_cls.parse_calls == 1,
            "ClassMoniker::ParseDisplayName hr=0x%08lx eaten=%lu out=%p calls=%d", hr, eaten, (void *)out, pdn_cls.parse_calls);
        if (out) {
            LPOLESTR dn = NULL;
            CHK(IMoniker_GetDisplayName(out, bc, NULL, &dn) == S_OK && dn && wcscmp(dn, L"item_abc") == 0,
                "ClassMoniker parsed display name='%ls'", dn ? dn : L"(null)");
            if (dn) CoTaskMemFree(dn);
            IMoniker_Release(out);
        }
        IMoniker_Release(cm);
    }
    if (reg) CoRevokeClassObject(reg);

    /* ObjrefMoniker::ParseDisplayName */
    TestPdnObj pdn_obj = { { &g_tpdn_vtbl }, 1, 0 };
    IMoniker *om = NULL;
    CHK(CreateObjrefMoniker((IUnknown *)&pdn_obj.pdn, &om) == S_OK && om, "CreateObjrefMoniker failed");
    if (om) {
        ULONG eaten = 0;
        IMoniker *out = NULL;
        HRESULT hr = IMoniker_ParseDisplayName(om, bc, NULL, (LPOLESTR)L"sub_xyz", &eaten, &out);
        CHK(hr == S_OK && eaten == 7 && out != NULL && pdn_obj.parse_calls == 1,
            "ObjrefMoniker::ParseDisplayName hr=0x%08lx eaten=%lu out=%p calls=%d", hr, eaten, (void *)out, pdn_obj.parse_calls);
        if (out) {
            LPOLESTR dn = NULL;
            CHK(IMoniker_GetDisplayName(out, bc, NULL, &dn) == S_OK && dn && wcscmp(dn, L"sub_xyz") == 0,
                "ObjrefMoniker parsed display name='%ls'", dn ? dn : L"(null)");
            if (dn) CoTaskMemFree(dn);
            IMoniker_Release(out);
        }
        IMoniker_Release(om);
    }

    /* ObjrefMoniker wrapping non-IParseDisplayName returns E_NOINTERFACE (not E_NOTIMPL) */
    DummyUnk no_pdn = { { &g_dunk_vtbl }, 1 };
    IMoniker *om2 = NULL;
    if (CreateObjrefMoniker(&no_pdn.unk, &om2) == S_OK && om2) {
        ULONG eaten = 99;
        IMoniker *out = (IMoniker *)(uintptr_t)1;
        HRESULT hr = IMoniker_ParseDisplayName(om2, bc, NULL, (LPOLESTR)L"x", &eaten, &out);
        CHK(hr == E_NOINTERFACE && out == NULL && eaten == 0,
            "ObjrefMoniker(non-PDN)::ParseDisplayName hr=0x%08lx", hr);
        IMoniker_Release(om2);
    }

    /* CleanROTForApartment */
    HMODULE ole = GetModuleHandleW(L"ole32.dll");
    pfn_CleanROTForApartment fnClean = ole ? (pfn_CleanROTForApartment)GetProcAddress(ole, "CleanROTForApartment") : NULL;
    CHK(fnClean != NULL, "CleanROTForApartment missing");
    IRunningObjectTable *rot = NULL;
    if (fnClean && GetRunningObjectTable(0, &rot) == S_OK && rot) {
        IMoniker *mkA = NULL, *mkB = NULL;
        CreateItemMoniker(L"!", L"W12RotAptA", &mkA);
        CreateItemMoniker(L"!", L"W12RotAptB", &mkB);
        DummyUnk objA = { { &g_dunk_vtbl }, 1 };
        DWORD ckA = 0;
        CHK(IRunningObjectTable_Register(rot, 0, &objA.unk, mkA, &ckA) == S_OK, "ROT Register A failed");

        RotThreadCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ctx.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ctx.mk = mkB;
        HANDLE th = CreateThread(NULL, 0, rot_worker_thread, &ctx, 0, NULL);
        WaitForSingleObject(ctx.ready_ev, 5000);
        CHK(ctx.hr == S_OK && ctx.tid != 0 && ctx.tid != GetCurrentThreadId(),
            "worker ROT Register failed hr=0x%08lx tid=%lu", ctx.hr, ctx.tid);

        CHK(IRunningObjectTable_IsRunning(rot, mkA) == S_OK, "mkA not running before clean");
        CHK(IRunningObjectTable_IsRunning(rot, mkB) == S_OK, "mkB not running before clean");

        /* Win11 26100 (p8s4): foreign TID and 0 return S_OK without revoking entries; own STA TID revokes own entry */
        CHK(fnClean(ctx.tid) == S_OK, "CleanROTForApartment(tidB) failed");
        CHK(IRunningObjectTable_IsRunning(rot, mkB) == S_OK, "mkB must stay running after foreign CleanROTForApartment(tidB)");
        CHK(IRunningObjectTable_IsRunning(rot, mkA) == S_OK, "mkA wrongly revoked by CleanROTForApartment(tidB)");

        CHK(fnClean(0) == S_OK, "CleanROTForApartment(0) failed");
        CHK(IRunningObjectTable_IsRunning(rot, mkA) == S_OK, "mkA must stay running after CleanROTForApartment(0)");

        CHK(fnClean(GetCurrentThreadId()) == S_OK, "CleanROTForApartment(self) failed");
        CHK(IRunningObjectTable_IsRunning(rot, mkA) == S_FALSE, "mkA still running after CleanROTForApartment(self)");
        if (ctx.cookie) IRunningObjectTable_Revoke(rot, ctx.cookie);

        SetEvent(ctx.done_ev);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CloseHandle(ctx.ready_ev);
        CloseHandle(ctx.done_ev);
        if (mkA) IMoniker_Release(mkA);
        if (mkB) IMoniker_Release(mkB);
        IRunningObjectTable_Release(rot);
    }

    IBindCtx_Release(bc);
}

/* ================================================================== 6. FileMoniker::RelativePathTo differing anti */

static void test_file_moniker_relative_path(void)
{
    IBindCtx *bc = NULL;
    CHK(CreateBindCtx(0, &bc) == S_OK && bc, "CreateBindCtx failed");
    if (!bc) return;

    IMoniker *a = NULL, *b = NULL, *rel = NULL, *comp = NULL;
    LPOLESTR dn = NULL;

    /* Win11 26100 (S147-RP-16): RelativePathTo excludes `this` leaf filename segment */
    /* anti=0 ("a\b") -> anti=1 ("..\c") => "..\..\c" */
    CreateFileMoniker(L"a\\b", &a);
    CreateFileMoniker(L"..\\c", &b);
    HRESULT hr = IMoniker_RelativePathTo(a, b, &rel);
    CHK(hr == S_OK && rel != NULL, "RelativePathTo(a\\b, ..\\c) hr=0x%08lx", hr);
    if (rel) {
        IMoniker_GetDisplayName(rel, bc, NULL, &dn);
        CHK(dn && wcscmp(dn, L"..\\..\\c") == 0, "RelativePathTo(a\\b, ..\\c) got '%ls'", dn ? dn : L"(null)");
        if (dn) { CoTaskMemFree(dn); dn = NULL; }
        IMoniker_Release(rel); rel = NULL;
    }
    IMoniker_Release(a); IMoniker_Release(b);

    /* anti=1 ("..\x") -> anti=2 ("..\..\y\z") => "..\y\z" */
    CreateFileMoniker(L"..\\x", &a);
    CreateFileMoniker(L"..\\..\\y\\z", &b);
    hr = IMoniker_RelativePathTo(a, b, &rel);
    CHK(hr == S_OK && rel != NULL, "RelativePathTo(..\\x, ..\\..\\y\\z) hr=0x%08lx", hr);
    if (rel) {
        IMoniker_GetDisplayName(rel, bc, NULL, &dn);
        CHK(dn && wcscmp(dn, L"..\\y\\z") == 0, "RelativePathTo(..\\x, ..\\..\\y\\z) got '%ls'", dn ? dn : L"(null)");
        if (dn) { CoTaskMemFree(dn); dn = NULL; }
        IMoniker_Release(rel); rel = NULL;
    }
    IMoniker_Release(a); IMoniker_Release(b);

    /* ComposeWith relative anti accumulation still works ("..\x" + "..\..\y\z" == "..\..\y\z") */
    CreateFileMoniker(L"..\\x", &a);
    CreateFileMoniker(L"..\\..\\y\\z", &b);
    CHK(IMoniker_ComposeWith(a, b, FALSE, &comp) == S_OK && comp && IMoniker_IsEqual(comp, b) == S_OK,
        "ComposeWith(..\\x, ..\\..\\y\\z) != ..\\..\\y\\z");
    if (comp) { IMoniker_Release(comp); comp = NULL; }
    IMoniker_Release(a); IMoniker_Release(b);

    /* anti=2 ("..\..\x") -> anti=1 ("..\y"): cannot descend without knowing parent name => MK_S_HIM */
    CreateFileMoniker(L"..\\..\\x", &a);
    CreateFileMoniker(L"..\\y", &b);
    hr = IMoniker_RelativePathTo(a, b, &rel);
    CHK(hr == MK_S_HIM && rel == b, "RelativePathTo(..\\..\\x, ..\\y) expected MK_S_HIM got 0x%08lx", hr);
    if (rel) { IMoniker_Release(rel); rel = NULL; }
    IMoniker_Release(a); IMoniker_Release(b);

    /* Absolute ("C:\dir\x") -> relative ("..\y") => MK_S_HIM */
    CreateFileMoniker(L"C:\\dir\\x", &a);
    CreateFileMoniker(L"..\\y", &b);
    hr = IMoniker_RelativePathTo(a, b, &rel);
    CHK(hr == MK_S_HIM && rel == b, "RelativePathTo(C:\\dir\\x, ..\\y) expected MK_S_HIM got 0x%08lx", hr);
    if (rel) { IMoniker_Release(rel); rel = NULL; }
    IMoniker_Release(a); IMoniker_Release(b);

    /* Win11 invariant: CompositeMoniker IEnumMoniker::Clone returns E_NOTIMPL + NULL */
    IMoniker *m1 = NULL, *m2 = NULL, *gc = NULL;
    CreateItemMoniker(L"!", L"p1", &m1);
    CreateItemMoniker(L"!", L"p2", &m2);
    if (CreateGenericComposite(m1, m2, &gc) == S_OK && gc) {
        IEnumMoniker *em = NULL;
        if (IMoniker_Enum(gc, TRUE, &em) == S_OK && em) {
            IEnumMoniker *cl = (IEnumMoniker *)(uintptr_t)1;
            CHK(IEnumMoniker_Clone(em, &cl) == E_NOTIMPL && cl == NULL,
                "CompositeMoniker Enum::Clone Win11 invariant broken");
            IEnumMoniker_Release(em);
        }
        IMoniker_Release(gc);
    }
    if (m1) IMoniker_Release(m1);
    if (m2) IMoniker_Release(m2);
    IBindCtx_Release(bc);
}

/* ================================================================== 7. oleaut32 CreateTypeInfoView / CreateTypeLibView / DispTypeInfo */

typedef struct ICalcMock ICalcMock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ICalcMock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ICalcMock *);
    ULONG   (WINAPI *Release)(ICalcMock *);
    HRESULT (WINAPI *Add)(ICalcMock *, LONG a, LONG b, LONG *out);
    HRESULT (WINAPI *Sub)(ICalcMock *, LONG a, LONG b, LONG *out);
    HRESULT (WINAPI *MakeVar)(ICalcMock *, VARIANT *inVar, VARIANT *outVar);
    HRESULT (WINAPI *MakeDec)(ICalcMock *, DECIMAL *outDec);
    HRESULT (WINAPI *FailHr)(ICalcMock *);
    HRESULT (WINAPI *OkVoid)(ICalcMock *);
    HRESULT (WINAPI *PutProp)(ICalcMock *, LONG val);
} ICalcMockVtbl;
struct ICalcMock { const ICalcMockVtbl *lpVtbl; LONG last_prop; };

static HRESULT WINAPI calc_qi(ICalcMock *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI calc_ar(ICalcMock *s) { (void)s; return 1; }
static ULONG WINAPI calc_rl(ICalcMock *s) { (void)s; return 1; }
static HRESULT WINAPI calc_add(ICalcMock *s, LONG a, LONG b, LONG *out) { (void)s; if (!out) return E_POINTER; *out = a + b; return S_OK; }
static HRESULT WINAPI calc_sub(ICalcMock *s, LONG a, LONG b, LONG *out) { (void)s; if (!out) return E_POINTER; *out = a - b; return S_OK; }
static HRESULT WINAPI calc_makevar(ICalcMock *s, VARIANT *inVar, VARIANT *outVar)
{
    (void)s;
    if (!inVar || !outVar) return E_POINTER;
    VariantInit(outVar);
    V_VT(outVar) = VT_I4;
    V_I4(outVar) = (V_VT(inVar) == VT_I4) ? V_I4(inVar) + 100 : -1;
    return S_OK;
}
static HRESULT WINAPI calc_makedec(ICalcMock *s, DECIMAL *outDec)
{
    (void)s;
    if (!outDec) return E_POINTER;
    memset(outDec, 0, sizeof(*outDec)); /* wReserved = 0 overwrites VARIANT::vt if callee isn't guarded! */
    outDec->Lo32 = 12345;
    outDec->scale = 2;
    return S_OK;
}
static HRESULT WINAPI calc_failhr(ICalcMock *s) { (void)s; return E_FAIL; }
static HRESULT WINAPI calc_okvoid(ICalcMock *s) { (void)s; return S_OK; }
static HRESULT WINAPI calc_putprop(ICalcMock *s, LONG val) { s->last_prop = val; return S_OK; }
static const ICalcMockVtbl g_calc_vtbl = {
    calc_qi, calc_ar, calc_rl, calc_add, calc_sub, calc_makevar, calc_makedec, calc_failhr, calc_okvoid, calc_putprop
};

typedef struct {
    IUnknown unk;
    LONG refs;
    ITypeInfo *reenter_ti;
    int reentered;
    int throw_on_addref;
} ReenterCustUnk;

static HRESULT WINAPI rcu_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = iface; IUnknown_AddRef(iface); return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rcu_addref(IUnknown *iface)
{
    ReenterCustUnk *s = (ReenterCustUnk *)iface;
    if (s->throw_on_addref) RaiseException(0xE0001440u, 0, 0, NULL);
    return InterlockedIncrement(&s->refs);
}
static ULONG WINAPI rcu_release(IUnknown *iface)
{
    ReenterCustUnk *s = (ReenterCustUnk *)iface;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 1 && s->reenter_ti) {
        TYPEATTR *ta = NULL;
        if (ITypeInfo_GetTypeAttr(s->reenter_ti, &ta) == S_OK && ta) {
            ITypeInfo_ReleaseTypeAttr(s->reenter_ti, ta);
            s->reentered++;
        }
    }
    return (ULONG)r;
}
static jmp_buf g_seh_jmp;
static DWORD g_seh_tid = 0;
static DWORD g_seh_want = 0;
static DWORD g_seh_got = 0;
static LONG CALLBACK w12_veh(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() == g_seh_tid && g_seh_want && ep->ExceptionRecord->ExceptionCode == g_seh_want) {
        g_seh_got = g_seh_want;
        g_seh_want = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static IUnknownVtbl g_rcu_vtbl = { rcu_qi, rcu_addref, rcu_release };

typedef struct {
    void *vtbl;
} DispPingObj;
static LONG WINAPI ping_fn(DispPingObj *s, LONG x) { (void)s; return x * 3; }

static const GUID kGuidLib   = { 0x11111440, 1, 1, { 1,2,3,4,5,6,7,8 } };
static const GUID kGuidType  = { 0x22221440, 1, 1, { 1,2,3,4,5,6,7,8 } };
static const GUID kGuidFunc  = { 0x33331440, 1, 1, { 1,2,3,4,5,6,7,8 } };
static const GUID kGuidParam = { 0x44441440, 1, 1, { 1,2,3,4,5,6,7,8 } };
static const GUID kGuidVar   = { 0x55551440, 1, 1, { 1,2,3,4,5,6,7,8 } };
static const GUID kGuidImpl  = { 0x66661440, 1, 1, { 1,2,3,4,5,6,7,8 } };

static void test_oleaut_views_and_typecomp(void)
{
    WCHAR tmpdir[MAX_PATH] = { 0 }, tlbpath[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(tlbpath, L"%lsw12_view_test_%lu.tlb", tmpdir, GetCurrentProcessId());

    ICreateTypeLib2 *ctl = NULL;
    CHK(CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlbpath, &ctl) == S_OK && ctl,
        "CreateTypeLib2 failed");
    if (!ctl) return;

    ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"TestLibW12");
    VARIANT vLib; VariantInit(&vLib); V_VT(&vLib) = VT_I4; V_I4(&vLib) = 111;
    CHK(ICreateTypeLib2_SetCustData(ctl, &kGuidLib, &vLib) == S_OK, "lib SetCustData failed");

    /* Create TKIND_INTERFACE IFoo with Add(LONG a, LONG b, [out,retval] LONG *res) */
    ICreateTypeInfo *cti = NULL;
    CHK(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IFoo", TKIND_INTERFACE, &cti) == S_OK && cti,
        "CreateTypeInfo(IFoo) failed");
    ICreateTypeInfo2 *cti2 = NULL;
    ITypeInfo2 *ti2 = NULL;
    if (cti) {
        ICreateTypeInfo_QueryInterface(cti, &IID_ICreateTypeInfo2, (void **)&cti2);
        ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo2, (void **)&ti2);
        CHK(cti2 && ti2, "QI ICreateTypeInfo2/ITypeInfo2 failed");

        ELEMDESC params[3];
        memset(params, 0, sizeof(params));
        params[0].tdesc.vt = VT_I4;
        params[0].paramdesc.wParamFlags = PARAMFLAG_FIN;
        params[1].tdesc.vt = VT_I4;
        params[1].paramdesc.wParamFlags = PARAMFLAG_FIN;
        TYPEDESC td_i4; memset(&td_i4, 0, sizeof(td_i4)); td_i4.vt = VT_I4;
        params[2].tdesc.vt = VT_PTR;
        params[2].tdesc.lptdesc = &td_i4;
        params[2].paramdesc.wParamFlags = PARAMFLAG_FOUT | PARAMFLAG_FRETVAL;

        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 100;
        fd.lprgelemdescParam = params;
        fd.funckind = FUNC_PUREVIRTUAL;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.cParams = 3;
        fd.oVft = (SHORT)(3 * sizeof(void *));
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHK(ICreateTypeInfo_AddFuncDesc(cti, 0, &fd) == S_OK, "AddFuncDesc failed");

        LPOLESTR fnames[4] = { (LPOLESTR)L"Add", (LPOLESTR)L"a", (LPOLESTR)L"b", (LPOLESTR)L"ret" };
        CHK(ICreateTypeInfo_SetFuncAndParamNames(cti, 0, fnames, 4) == S_OK, "SetFuncAndParamNames failed");

        VARIANT vT, vF, vP;
        VariantInit(&vT); V_VT(&vT) = VT_I4; V_I4(&vT) = 222;
        VariantInit(&vF); V_VT(&vF) = VT_I4; V_I4(&vF) = 333;
        VariantInit(&vP); V_VT(&vP) = VT_I4; V_I4(&vP) = 444;
        CHK(ICreateTypeInfo2_SetCustData(cti2, &kGuidType, &vT) == S_OK, "SetCustData failed");
        CHK(ICreateTypeInfo2_SetFuncCustData(cti2, 0, &kGuidFunc, &vF) == S_OK, "SetFuncCustData failed");
        CHK(ICreateTypeInfo2_SetParamCustData(cti2, 0, 1, &kGuidParam, &vP) == S_OK, "SetParamCustData failed");
        CHK(ICreateTypeInfo2_SetFuncCustData(cti2, 99, &kGuidFunc, &vF) == TYPE_E_ELEMENTNOTFOUND,
            "SetFuncCustData OOB should fail");
        CHK(ICreateTypeInfo2_SetParamCustData(cti2, 0, 99, &kGuidParam, &vP) == TYPE_E_ELEMENTNOTFOUND,
            "SetParamCustData OOB should fail");

        /* Test CreateTypeInfoView::GetNames */
        BSTR gotNames[4] = { 0 };
        UINT cnt = 0;
        CHK(ITypeInfo2_GetNames(ti2, 100, gotNames, 4, &cnt) == S_OK && cnt == 4,
            "CreateTypeInfoView::GetNames failed cnt=%u", cnt);
        if (cnt == 4) {
            CHK(gotNames[0] && wcscmp(gotNames[0], L"Add") == 0, "GetNames[0]='%ls'", gotNames[0] ? gotNames[0] : L"");
            CHK(gotNames[1] && wcscmp(gotNames[1], L"a") == 0, "GetNames[1]='%ls'", gotNames[1] ? gotNames[1] : L"");
            CHK(gotNames[2] && wcscmp(gotNames[2], L"b") == 0, "GetNames[2]='%ls'", gotNames[2] ? gotNames[2] : L"");
            CHK(gotNames[3] && wcscmp(gotNames[3], L"ret") == 0, "GetNames[3]='%ls'", gotNames[3] ? gotNames[3] : L"");
        }
        for (UINT i = 0; i < 4; i++) if (gotNames[i]) SysFreeString(gotNames[i]);
        CHK(ITypeInfo2_GetNames(ti2, 999, gotNames, 4, &cnt) == TYPE_E_ELEMENTNOTFOUND && cnt == 0,
            "GetNames missing memid");

        /* Test CreateTypeInfoView::GetFuncIndexOfMemId */
        UINT fidx = 99;
        CHK(ITypeInfo2_GetFuncIndexOfMemId(ti2, 100, INVOKE_FUNC, &fidx) == S_OK && fidx == 0,
            "GetFuncIndexOfMemId failed idx=%u", fidx);
        CHK(ITypeInfo2_GetFuncIndexOfMemId(ti2, 100, INVOKE_PROPERTYGET, &fidx) == TYPE_E_ELEMENTNOTFOUND,
            "GetFuncIndexOfMemId wrong invkind");

        /* Test GetFuncCustData / GetParamCustData / GetAll*CustData */
        VARIANT outV; VariantInit(&outV);
        CHK(ITypeInfo2_GetFuncCustData(ti2, 0, &kGuidFunc, &outV) == S_OK && V_VT(&outV) == VT_I4 && V_I4(&outV) == 333,
            "GetFuncCustData vt=%u val=%ld", V_VT(&outV), V_I4(&outV));
        VariantClear(&outV);
        CHK(ITypeInfo2_GetParamCustData(ti2, 0, 1, &kGuidParam, &outV) == S_OK && V_VT(&outV) == VT_I4 && V_I4(&outV) == 444,
            "GetParamCustData vt=%u val=%ld", V_VT(&outV), V_I4(&outV));
        VariantClear(&outV);

        CUSTDATA cd = { 0, NULL };
        CHK(ITypeInfo2_GetAllCustData(ti2, &cd) == S_OK && cd.cCustData == 1 && cd.prgCustData &&
            IsEqualGUID(&cd.prgCustData[0].guid, &kGuidType) && V_I4(&cd.prgCustData[0].varValue) == 222,
            "GetAllCustData failed c=%lu", cd.cCustData);
        ClearCustData(&cd);
        CHK(ITypeInfo2_GetAllFuncCustData(ti2, 0, &cd) == S_OK && cd.cCustData == 1 && cd.prgCustData &&
            V_I4(&cd.prgCustData[0].varValue) == 333, "GetAllFuncCustData failed c=%lu", cd.cCustData);
        ClearCustData(&cd);
        CHK(ITypeInfo2_GetAllParamCustData(ti2, 0, 1, &cd) == S_OK && cd.cCustData == 1 && cd.prgCustData &&
            V_I4(&cd.prgCustData[0].varValue) == 444, "GetAllParamCustData failed c=%lu", cd.cCustData);
        ClearCustData(&cd);

        /* Test CreateTypeInfoView::GetTypeComp */
        ITypeComp *tc = NULL;
        CHK(ITypeInfo2_GetTypeComp(ti2, &tc) == S_OK && tc != NULL, "CreateTypeInfoView::GetTypeComp failed");
        if (tc) {
            ITypeInfo *bti = NULL;
            DESCKIND dk = DESCKIND_NONE;
            BINDPTR bp; memset(&bp, 0, sizeof(bp));
            CHK(ITypeComp_Bind(tc, (LPOLESTR)L"Add", 0, INVOKE_FUNC, &bti, &dk, &bp) == S_OK &&
                dk == DESCKIND_FUNCDESC && bti != NULL && bp.lpfuncdesc && bp.lpfuncdesc->memid == 100,
                "TypeComp::Bind(Add) dk=%d", (int)dk);
            if (bti && bp.lpfuncdesc) ITypeInfo_ReleaseFuncDesc(bti, bp.lpfuncdesc);
            if (bti) ITypeInfo_Release(bti);
            ITypeComp_Release(tc);
        }

        /* Test CreateTypeInfoView::Invoke */
        ICalcMock calc = { &g_calc_vtbl, 0 };
        VARIANT args[2];
        VariantInit(&args[0]); V_VT(&args[0]) = VT_I4; V_I4(&args[0]) = 20; /* b (reverse order) */
        VariantInit(&args[1]); V_VT(&args[1]) = VT_I4; V_I4(&args[1]) = 10; /* a */
        DISPPARAMS dp = { args, NULL, 2, 0 };
        VARIANT res; VariantInit(&res);
        HRESULT ihr = ITypeInfo2_Invoke(ti2, &calc, 100, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        CHK(ihr == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == 30,
            "CreateTypeInfoView::Invoke hr=0x%08lx vt=%u val=%ld", ihr, V_VT(&res), V_I4(&res));
        VariantClear(&res);

        /* R1 #2a/#2b/#2c/#2d: Add Sub, MakeVar(VARIANT*, [out,retval]VARIANT*), MakeDec([out,retval]DECIMAL*), FailHr, OkVoid, PutProp */
        FUNCDESC fd2;
        memset(&fd2, 0, sizeof(fd2));
        fd2.memid = 101; fd2.lprgelemdescParam = params; fd2.funckind = FUNC_PUREVIRTUAL;
        fd2.invkind = INVOKE_FUNC; fd2.callconv = CC_STDCALL; fd2.cParams = 3;
        fd2.oVft = (SHORT)(4 * sizeof(void *)); fd2.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHK(ICreateTypeInfo_AddFuncDesc(cti, 1, &fd2) == S_OK, "AddFuncDesc(Sub) failed");
        LPOLESTR snames[4] = { (LPOLESTR)L"Sub", (LPOLESTR)L"a", (LPOLESTR)L"b", (LPOLESTR)L"ret" };
        ICreateTypeInfo_SetFuncAndParamNames(cti, 1, snames, 4);

        /* Named args out-of-order: b=3 (slot 1), a=10 (slot 0) => 10 - 3 = 7 */
        VARIANT nargs[2]; DISPID ndids[2] = { 1, 0 };
        VariantInit(&nargs[0]); V_VT(&nargs[0]) = VT_I4; V_I4(&nargs[0]) = 3;
        VariantInit(&nargs[1]); V_VT(&nargs[1]) = VT_I4; V_I4(&nargs[1]) = 10;
        DISPPARAMS ndp = { nargs, ndids, 2, 2 };
        VariantInit(&res);
        ihr = ITypeInfo2_Invoke(ti2, &calc, 101, DISPATCH_METHOD, &ndp, &res, NULL, NULL);
        CHK(ihr == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == 7,
            "R1 #2d named-args Sub hr=0x%08lx val=%ld", ihr, V_I4(&res));
        VariantClear(&res);
        DISPID bad_did[2] = { 99, 0 };
        DISPPARAMS bdp = { nargs, bad_did, 2, 2 };
        CHK(ITypeInfo2_Invoke(ti2, &calc, 101, DISPATCH_METHOD, &bdp, &res, NULL, NULL) == DISP_E_PARAMNOTFOUND,
            "R1 #2d unknown named arg must return DISP_E_PARAMNOTFOUND");
        DISPID dup_did[2] = { 0, 0 };
        DISPPARAMS ddp = { nargs, dup_did, 2, 2 };
        CHK(ITypeInfo2_Invoke(ti2, &calc, 101, DISPATCH_METHOD, &ddp, &res, NULL, NULL) == E_INVALIDARG,
            "R1 #2d duplicate named arg must return E_INVALIDARG");

        /* MakeVar(VARIANT *inVar, [out,retval] VARIANT *outVar) */
        TYPEDESC td_var; memset(&td_var, 0, sizeof(td_var)); td_var.vt = VT_VARIANT;
        ELEMDESC mv_params[2]; memset(mv_params, 0, sizeof(mv_params));
        mv_params[0].tdesc.vt = VT_PTR; mv_params[0].tdesc.lptdesc = &td_var; mv_params[0].paramdesc.wParamFlags = PARAMFLAG_FIN;
        mv_params[1].tdesc.vt = VT_PTR; mv_params[1].tdesc.lptdesc = &td_var; mv_params[1].paramdesc.wParamFlags = PARAMFLAG_FOUT | PARAMFLAG_FRETVAL;
        FUNCDESC fd3; memset(&fd3, 0, sizeof(fd3));
        fd3.memid = 102; fd3.lprgelemdescParam = mv_params; fd3.funckind = FUNC_PUREVIRTUAL;
        fd3.invkind = INVOKE_FUNC; fd3.callconv = CC_STDCALL; fd3.cParams = 2;
        fd3.oVft = (SHORT)(5 * sizeof(void *)); fd3.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHK(ICreateTypeInfo_AddFuncDesc(cti, 2, &fd3) == S_OK, "AddFuncDesc(MakeVar) failed");
        VARIANT vin; VariantInit(&vin); V_VT(&vin) = VT_I4; V_I4(&vin) = 23;
        DISPPARAMS mvdp = { &vin, NULL, 1, 0 };
        VariantInit(&res);
        ihr = ITypeInfo2_Invoke(ti2, &calc, 102, DISPATCH_METHOD, &mvdp, &res, NULL, NULL);
        CHK(ihr == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == 123,
            "R1 #2a/#2b MakeVar(VARIANT*, [out,retval]VARIANT*) hr=0x%08lx vt=%u val=%ld", ihr, V_VT(&res), V_I4(&res));
        VariantClear(&res);

        /* MakeDec([out,retval] DECIMAL *outDec) */
        TYPEDESC td_dec; memset(&td_dec, 0, sizeof(td_dec)); td_dec.vt = VT_DECIMAL;
        ELEMDESC md_param; memset(&md_param, 0, sizeof(md_param));
        md_param.tdesc.vt = VT_PTR; md_param.tdesc.lptdesc = &td_dec; md_param.paramdesc.wParamFlags = PARAMFLAG_FOUT | PARAMFLAG_FRETVAL;
        FUNCDESC fd4; memset(&fd4, 0, sizeof(fd4));
        fd4.memid = 103; fd4.lprgelemdescParam = &md_param; fd4.funckind = FUNC_PUREVIRTUAL;
        fd4.invkind = INVOKE_FUNC; fd4.callconv = CC_STDCALL; fd4.cParams = 1;
        fd4.oVft = (SHORT)(6 * sizeof(void *)); fd4.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHK(ICreateTypeInfo_AddFuncDesc(cti, 3, &fd4) == S_OK, "AddFuncDesc(MakeDec) failed");
        DISPPARAMS mddp = { NULL, NULL, 0, 0 };
        VariantInit(&res);
        ihr = ITypeInfo2_Invoke(ti2, &calc, 103, DISPATCH_METHOD, &mddp, &res, NULL, NULL);
        CHK(ihr == S_OK && V_VT(&res) == VT_DECIMAL && res.decVal.Lo32 == 12345 && res.decVal.scale == 2,
            "R1 #2a MakeDec([out,retval]DECIMAL*) hr=0x%08lx vt=%u lo=%lu", ihr, V_VT(&res), res.decVal.Lo32);
        VariantClear(&res);

        /* FailHr() -> DISP_E_EXCEPTION + ei.scode == E_FAIL; OkVoid() -> S_OK, pVarResult stays VT_EMPTY */
        FUNCDESC fd5; memset(&fd5, 0, sizeof(fd5));
        fd5.memid = 104; fd5.funckind = FUNC_PUREVIRTUAL; fd5.invkind = INVOKE_FUNC;
        fd5.callconv = CC_STDCALL; fd5.cParams = 0; fd5.oVft = (SHORT)(7 * sizeof(void *)); fd5.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHK(ICreateTypeInfo_AddFuncDesc(cti, 4, &fd5) == S_OK, "AddFuncDesc(FailHr) failed");
        EXCEPINFO ei; memset(&ei, 0, sizeof(ei));
        ihr = ITypeInfo2_Invoke(ti2, &calc, 104, DISPATCH_METHOD, &mddp, &res, &ei, NULL);
        CHK(ihr == DISP_E_EXCEPTION && ei.scode == E_FAIL,
            "R1 #2c FailHr hr=0x%08lx ei.scode=0x%08lx", ihr, ei.scode);

        FUNCDESC fd6; memset(&fd6, 0, sizeof(fd6));
        fd6.memid = 105; fd6.funckind = FUNC_PUREVIRTUAL; fd6.invkind = INVOKE_FUNC;
        fd6.callconv = CC_STDCALL; fd6.cParams = 0; fd6.oVft = (SHORT)(8 * sizeof(void *)); fd6.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHK(ICreateTypeInfo_AddFuncDesc(cti, 5, &fd6) == S_OK, "AddFuncDesc(OkVoid) failed");
        VariantInit(&res);
        ihr = ITypeInfo2_Invoke(ti2, &calc, 105, DISPATCH_METHOD, &mddp, &res, NULL, NULL);
        CHK(ihr == S_OK && V_VT(&res) == VT_EMPTY, "R1 #2c OkVoid hr=0x%08lx vt=%u", ihr, V_VT(&res));

        /* PutProp(LONG val) requires DISPID_PROPERTYPUT */
        ELEMDESC pp_param; memset(&pp_param, 0, sizeof(pp_param));
        pp_param.tdesc.vt = VT_I4; pp_param.paramdesc.wParamFlags = PARAMFLAG_FIN;
        FUNCDESC fd7; memset(&fd7, 0, sizeof(fd7));
        fd7.memid = 106; fd7.lprgelemdescParam = &pp_param; fd7.funckind = FUNC_PUREVIRTUAL;
        fd7.invkind = INVOKE_PROPERTYPUT; fd7.callconv = CC_STDCALL; fd7.cParams = 1;
        fd7.oVft = (SHORT)(9 * sizeof(void *)); fd7.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHK(ICreateTypeInfo_AddFuncDesc(cti, 6, &fd7) == S_OK, "AddFuncDesc(PutProp) failed");
        VARIANT pv; VariantInit(&pv); V_VT(&pv) = VT_I4; V_I4(&pv) = 77;
        DISPPARAMS pp_no_did = { &pv, NULL, 1, 0 };
        CHK(ITypeInfo2_Invoke(ti2, &calc, 106, DISPATCH_PROPERTYPUT, &pp_no_did, NULL, NULL, NULL) == DISP_E_PARAMNOTFOUND,
            "R1 #2d PROPERTYPUT without DISPID_PROPERTYPUT must fail");
        DISPID pp_did = DISPID_PROPERTYPUT;
        DISPPARAMS pp_ok = { &pv, &pp_did, 1, 1 };
        CHK(ITypeInfo2_Invoke(ti2, &calc, 106, DISPATCH_PROPERTYPUT, &pp_ok, NULL, NULL, NULL) == S_OK && calc.last_prop == 77,
            "R1 #2d PROPERTYPUT with DISPID_PROPERTYPUT failed prop=%ld", calc.last_prop);

        /* R1 #4: GetAll*CustData checks NULL p BEFORE OOB index -> E_INVALIDARG, and SEH unwind releases partial items */
        CHK(ITypeInfo2_GetAllFuncCustData(ti2, 99, NULL) == E_INVALIDARG, "R1 #4 GetAllFuncCustData(99, NULL) != E_INVALIDARG");
        CHK(ITypeInfo2_GetAllParamCustData(ti2, 99, 0, NULL) == E_INVALIDARG, "R1 #4 GetAllParamCustData(99, 0, NULL) != E_INVALIDARG");
        CHK(ITypeInfo2_GetAllVarCustData(ti2, 99, NULL) == E_INVALIDARG, "R1 #4 GetAllVarCustData(99, NULL) != E_INVALIDARG");
        CHK(ITypeInfo2_GetAllImplTypeCustData(ti2, 99, NULL) == E_INVALIDARG, "R1 #4 GetAllImplTypeCustData(99, NULL) != E_INVALIDARG");
        {
            ICreateTypeInfo *seh_cti = NULL;
            if (ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"ISehCust", TKIND_INTERFACE, &seh_cti) == S_OK && seh_cti) {
                ICreateTypeInfo2 *seh_cti2 = NULL;
                ITypeInfo2 *seh_ti2 = NULL;
                ICreateTypeInfo_QueryInterface(seh_cti, &IID_ICreateTypeInfo2, (void **)&seh_cti2);
                ICreateTypeInfo_QueryInterface(seh_cti, &IID_ITypeInfo2, (void **)&seh_ti2);
                ReenterCustUnk keep_u = { { &g_rcu_vtbl }, 1, NULL, 0, 0 };
                ReenterCustUnk boom_u = { { &g_rcu_vtbl }, 1, NULL, 0, 0 };
                VARIANT vk, vb;
                VariantInit(&vk); V_VT(&vk) = VT_UNKNOWN; V_UNKNOWN(&vk) = &keep_u.unk;
                VariantInit(&vb); V_VT(&vb) = VT_UNKNOWN; V_UNKNOWN(&vb) = &boom_u.unk;
                CHK(ICreateTypeInfo2_SetCustData(seh_cti2, &kGuidType, &vk) == S_OK, "SEH SetCustData keep");
                CHK(ICreateTypeInfo2_SetCustData(seh_cti2, &kGuidFunc, &vb) == S_OK, "SEH SetCustData boom");
                LONG refs_before = keep_u.refs;
                boom_u.throw_on_addref = 1;
                PVOID vh = AddVectoredExceptionHandler(1, w12_veh);
                g_seh_got = 0; g_seh_tid = GetCurrentThreadId(); g_seh_want = 0xE0001440u;
                CUSTDATA scd = { 0, NULL };
                if (setjmp(g_seh_jmp) == 0) {
                    ITypeInfo2_GetAllCustData(seh_ti2, &scd);
                }
                g_seh_want = 0;
                RemoveVectoredExceptionHandler(vh);
                boom_u.throw_on_addref = 0;
                CHK(g_seh_got == 0xE0001440u, "R1 #4 GetAllCustData SEH not raised (got=0x%lx)", g_seh_got);
                CHK(keep_u.refs == refs_before, "R1 #4 GetAllCustData SEH leaked item[0] ref (%ld vs %ld)", keep_u.refs, refs_before);
                if (seh_ti2) ITypeInfo2_Release(seh_ti2);
                if (seh_cti2) ICreateTypeInfo2_Release(seh_cti2);
                ICreateTypeInfo_Release(seh_cti);
            }
        }

        /* R1 #3: Auto-assigned MEMBERID_NIL function looked up BEFORE LayOut() */
        ICreateTypeInfo *auto_cti = NULL;
        if (ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IAutoMemId", TKIND_INTERFACE, &auto_cti) == S_OK && auto_cti) {
            ITypeInfo2 *auto_ti2 = NULL;
            ICreateTypeInfo_QueryInterface(auto_cti, &IID_ITypeInfo2, (void **)&auto_ti2);
            FUNCDESC afd; memset(&afd, 0, sizeof(afd));
            afd.memid = MEMBERID_NIL; afd.funckind = FUNC_PUREVIRTUAL; afd.invkind = INVOKE_FUNC;
            afd.callconv = CC_STDCALL; afd.elemdescFunc.tdesc.vt = VT_HRESULT;
            CHK(ICreateTypeInfo_AddFuncDesc(auto_cti, 0, &afd) == S_OK, "AutoMemId AddFuncDesc");
            LPOLESTR aname = (LPOLESTR)L"AutoFn";
            ICreateTypeInfo_SetFuncAndParamNames(auto_cti, 0, &aname, 1);
            UINT aidx = 99;
            CHK(ITypeInfo2_GetFuncIndexOfMemId(auto_ti2, 0x60000000, INVOKE_FUNC, &aidx) == S_OK && aidx == 0,
                "R1 #3 GetFuncIndexOfMemId(0x60000000) before LayOut failed idx=%u", aidx);
            BSTR ab = NULL; UINT ac = 0;
            CHK(ITypeInfo2_GetNames(auto_ti2, 0x60000000, &ab, 1, &ac) == S_OK && ac == 1 && ab && wcscmp(ab, L"AutoFn") == 0,
                "R1 #3 GetNames(0x60000000) before LayOut failed");
            if (ab) SysFreeString(ab);
            CHK(ITypeInfo2_GetNames(auto_ti2, MEMBERID_NIL, &ab, 1, &ac) == TYPE_E_ELEMENTNOTFOUND,
                "R1 #3 GetNames(MEMBERID_NIL) must not match laid-out func");
            if (auto_ti2) ITypeInfo2_Release(auto_ti2);
            ICreateTypeInfo_Release(auto_cti);
        }

        /* R1 #5: Inherited interface ITypeComp::Bind resolves base interface member */
        ICreateTypeInfo *der_cti = NULL;
        if (ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IFooDerived", TKIND_INTERFACE, &der_cti) == S_OK && der_cti) {
            ITypeInfo2 *der_ti2 = NULL;
            ICreateTypeInfo_QueryInterface(der_cti, &IID_ITypeInfo2, (void **)&der_ti2);
            HREFTYPE bhref = 0;
            CHK(ICreateTypeInfo_AddRefTypeInfo(der_cti, (ITypeInfo *)ti2, &bhref) == S_OK, "IFooDerived AddRefTypeInfo");
            CHK(ICreateTypeInfo_AddImplType(der_cti, 0, bhref) == S_OK, "IFooDerived AddImplType");
            ITypeComp *dtc2 = NULL;
            CHK(ITypeInfo2_GetTypeComp(der_ti2, &dtc2) == S_OK && dtc2, "IFooDerived GetTypeComp");
            if (dtc2) {
                ITypeInfo *bti = NULL; DESCKIND dk = DESCKIND_NONE; BINDPTR bp; memset(&bp, 0, sizeof(bp));
                CHK(ITypeComp_Bind(dtc2, (LPOLESTR)L"Add", 0, INVOKE_FUNC, &bti, &dk, &bp) == S_OK &&
                    dk == DESCKIND_FUNCDESC && bti != NULL && bp.lpfuncdesc && bp.lpfuncdesc->memid == 100,
                    "R1 #5 inherited TypeComp::Bind(Add) failed dk=%d", (int)dk);
                if (bti && bp.lpfuncdesc) ITypeInfo_ReleaseFuncDesc(bti, bp.lpfuncdesc);
                if (bti) ITypeInfo_Release(bti);
                ITypeComp_Release(dtc2);
            }
            if (der_ti2) ITypeInfo2_Release(der_ti2);
            ICreateTypeInfo_Release(der_cti);
        }

        /* R2 #1: Cyclic TKIND_INTERFACE inheritance must not overflow stack in LiveTypeComp::Bind */
        ICreateTypeInfo *cyc_cti = NULL;
        if (ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"ICycSelf", TKIND_INTERFACE, &cyc_cti) == S_OK && cyc_cti) {
            ITypeInfo2 *cyc_ti2 = NULL;
            ICreateTypeInfo_QueryInterface(cyc_cti, &IID_ITypeInfo2, (void **)&cyc_ti2);
            HREFTYPE chref = 0;
            CHK(ICreateTypeInfo_AddRefTypeInfo(cyc_cti, (ITypeInfo *)cyc_ti2, &chref) == S_OK, "ICycSelf AddRefTypeInfo");
            CHK(ICreateTypeInfo_AddImplType(cyc_cti, 0, chref) == S_OK, "ICycSelf AddImplType");
            ITypeComp *ctc = NULL;
            CHK(ITypeInfo2_GetTypeComp(cyc_ti2, &ctc) == S_OK && ctc, "ICycSelf GetTypeComp");
            if (ctc) {
                ITypeInfo *bti = (ITypeInfo *)(ULONG_PTR)0x1; DESCKIND dk = DESCKIND_FUNCDESC; BINDPTR bp; memset(&bp, 0, sizeof(bp));
                CHK(ITypeComp_Bind(ctc, (LPOLESTR)L"Missing", 0, INVOKE_FUNC, &bti, &dk, &bp) == S_OK &&
                    dk == DESCKIND_NONE && bti == NULL,
                    "R2 #1 self-cyclic TypeComp::Bind(Missing) failed dk=%d bti=%p", (int)dk, bti);
                ITypeComp_Release(ctc);
            }
            if (cyc_ti2) ITypeInfo2_Release(cyc_ti2);
            ICreateTypeInfo_Release(cyc_cti);
        }
        ICreateTypeInfo *cyca = NULL, *cycb = NULL;
        if (ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"ICycA", TKIND_INTERFACE, &cyca) == S_OK && cyca &&
            ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"ICycB", TKIND_INTERFACE, &cycb) == S_OK && cycb) {
            ITypeInfo2 *ta = NULL, *tb = NULL;
            ICreateTypeInfo_QueryInterface(cyca, &IID_ITypeInfo2, (void **)&ta);
            ICreateTypeInfo_QueryInterface(cycb, &IID_ITypeInfo2, (void **)&tb);
            HREFTYPE ha = 0, hb = 0;
            CHK(ICreateTypeInfo_AddRefTypeInfo(cyca, (ITypeInfo *)tb, &hb) == S_OK && ICreateTypeInfo_AddImplType(cyca, 0, hb) == S_OK,
                "ICycA -> ICycB");
            CHK(ICreateTypeInfo_AddRefTypeInfo(cycb, (ITypeInfo *)ta, &ha) == S_OK && ICreateTypeInfo_AddImplType(cycb, 0, ha) == S_OK,
                "ICycB -> ICycA");
            ITypeComp *tc_a = NULL;
            CHK(ITypeInfo2_GetTypeComp(ta, &tc_a) == S_OK && tc_a, "ICycA GetTypeComp");
            if (tc_a) {
                ITypeInfo *bti = (ITypeInfo *)(ULONG_PTR)0x1; DESCKIND dk = DESCKIND_FUNCDESC; BINDPTR bp; memset(&bp, 0, sizeof(bp));
                CHK(ITypeComp_Bind(tc_a, (LPOLESTR)L"Missing", 0, INVOKE_FUNC, &bti, &dk, &bp) == S_OK &&
                    dk == DESCKIND_NONE && bti == NULL,
                    "R2 #1 mutual-cyclic TypeComp::Bind(Missing) failed dk=%d bti=%p", (int)dk, bti);
                ITypeComp_Release(tc_a);
            }
            if (ta) ITypeInfo2_Release(ta);
            if (tb) ITypeInfo2_Release(tb);
        }
        if (cyca) ICreateTypeInfo_Release(cyca);
        if (cycb) ICreateTypeInfo_Release(cycb);
    }

    /* Create TKIND_ENUM MyEnum with VAR_CONST ValOne=42 */
    ICreateTypeInfo *ecti = NULL;
    if (ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"MyEnum", TKIND_ENUM, &ecti) == S_OK && ecti) {
        ICreateTypeInfo2 *ecti2 = NULL;
        ITypeInfo2 *eti2 = NULL;
        ICreateTypeInfo_QueryInterface(ecti, &IID_ICreateTypeInfo2, (void **)&ecti2);
        ICreateTypeInfo_QueryInterface(ecti, &IID_ITypeInfo2, (void **)&eti2);

        VARIANT vVal; VariantInit(&vVal); V_VT(&vVal) = VT_I4; V_I4(&vVal) = 42;
        VARDESC vd; memset(&vd, 0, sizeof(vd));
        vd.memid = 200;
        vd.varkind = VAR_CONST;
        vd.elemdescVar.tdesc.vt = VT_I4;
        vd.lpvarValue = &vVal;
        CHK(ICreateTypeInfo_AddVarDesc(ecti, 0, &vd) == S_OK, "AddVarDesc failed");
        CHK(ICreateTypeInfo_SetVarName(ecti, 0, (LPOLESTR)L"ValOne") == S_OK, "SetVarName failed");

        VARIANT vV; VariantInit(&vV); V_VT(&vV) = VT_I4; V_I4(&vV) = 555;
        CHK(ICreateTypeInfo2_SetVarCustData(ecti2, 0, &kGuidVar, &vV) == S_OK, "SetVarCustData failed");

        UINT vidx = 99;
        CHK(ITypeInfo2_GetVarIndexOfMemId(eti2, 200, &vidx) == S_OK && vidx == 0,
            "GetVarIndexOfMemId failed idx=%u", vidx);
        BSTR vname = NULL; UINT vcnt = 0;
        CHK(ITypeInfo2_GetNames(eti2, 200, &vname, 1, &vcnt) == S_OK && vcnt == 1 && vname && wcscmp(vname, L"ValOne") == 0,
            "GetNames(var) failed");
        if (vname) SysFreeString(vname);

        VARIANT outV; VariantInit(&outV);
        CHK(ITypeInfo2_GetVarCustData(eti2, 0, &kGuidVar, &outV) == S_OK && V_I4(&outV) == 555,
            "GetVarCustData failed");
        VariantClear(&outV);
        CUSTDATA cd = { 0, NULL };
        CHK(ITypeInfo2_GetAllVarCustData(eti2, 0, &cd) == S_OK && cd.cCustData == 1 && V_I4(&cd.prgCustData[0].varValue) == 555,
            "GetAllVarCustData failed");
        ClearCustData(&cd);

        /* R1 #1: DeleteVarDesc & DeleteVarDescByMemId must release VarCustData COM objects OFF-LOCK */
        VARDESC vd2; memset(&vd2, 0, sizeof(vd2));
        vd2.memid = 201; vd2.varkind = VAR_CONST; vd2.elemdescVar.tdesc.vt = VT_I4; vd2.lpvarValue = &vVal;
        CHK(ICreateTypeInfo_AddVarDesc(ecti, 1, &vd2) == S_OK, "AddVarDesc(201)");
        VARDESC vd3; memset(&vd3, 0, sizeof(vd3));
        vd3.memid = 202; vd3.varkind = VAR_CONST; vd3.elemdescVar.tdesc.vt = VT_I4; vd3.lpvarValue = &vVal;
        CHK(ICreateTypeInfo_AddVarDesc(ecti, 2, &vd3) == S_OK, "AddVarDesc(202)");

        ReenterCustUnk rcu1 = { { &g_rcu_vtbl }, 1, (ITypeInfo *)eti2, 0, 0 };
        ReenterCustUnk rcu2 = { { &g_rcu_vtbl }, 1, (ITypeInfo *)eti2, 0, 0 };
        VARIANT vu1, vu2;
        VariantInit(&vu1); V_VT(&vu1) = VT_UNKNOWN; V_UNKNOWN(&vu1) = &rcu1.unk;
        VariantInit(&vu2); V_VT(&vu2) = VT_UNKNOWN; V_UNKNOWN(&vu2) = &rcu2.unk;
        CHK(ICreateTypeInfo2_SetVarCustData(ecti2, 1, &kGuidVar, &vu1) == S_OK && rcu1.refs == 2, "SetVarCustData(rcu1)");
        CHK(ICreateTypeInfo2_SetVarCustData(ecti2, 2, &kGuidVar, &vu2) == S_OK && rcu2.refs == 2, "SetVarCustData(rcu2)");
        CHK(ICreateTypeInfo2_DeleteVarDesc(ecti2, 1) == S_OK && rcu1.refs == 1 && rcu1.reentered == 1,
            "R1 #1 DeleteVarDesc off-lock release failed refs=%ld reentered=%d", rcu1.refs, rcu1.reentered);
        CHK(ICreateTypeInfo2_DeleteVarDescByMemId(ecti2, 202) == S_OK && rcu2.refs == 1 && rcu2.reentered == 1,
            "R1 #1 DeleteVarDescByMemId off-lock release failed refs=%ld reentered=%d", rcu2.refs, rcu2.reentered);

        if (eti2) ITypeInfo2_Release(eti2);
        if (ecti2) ICreateTypeInfo2_Release(ecti2);
        ICreateTypeInfo_Release(ecti);
    }

    /* Create TKIND_COCLASS MyCo with ImplType CustData */
    ICreateTypeInfo *ccti = NULL;
    if (ti2 && ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"MyCo", TKIND_COCLASS, &ccti) == S_OK && ccti) {
        ICreateTypeInfo2 *ccti2 = NULL;
        ITypeInfo2 *co2 = NULL;
        ICreateTypeInfo_QueryInterface(ccti, &IID_ICreateTypeInfo2, (void **)&ccti2);
        ICreateTypeInfo_QueryInterface(ccti, &IID_ITypeInfo2, (void **)&co2);
        HREFTYPE href = 0;
        CHK(ICreateTypeInfo_AddRefTypeInfo(ccti, (ITypeInfo *)ti2, &href) == S_OK, "AddRefTypeInfo failed");
        CHK(ICreateTypeInfo_AddImplType(ccti, 0, href) == S_OK, "AddImplType failed");

        VARIANT vI; VariantInit(&vI); V_VT(&vI) = VT_I4; V_I4(&vI) = 666;
        CHK(ICreateTypeInfo2_SetImplTypeCustData(ccti2, 0, &kGuidImpl, &vI) == S_OK, "SetImplTypeCustData failed");
        VARIANT outI; VariantInit(&outI);
        CHK(ITypeInfo2_GetImplTypeCustData(co2, 0, &kGuidImpl, &outI) == S_OK && V_I4(&outI) == 666,
            "GetImplTypeCustData failed");
        VariantClear(&outI);
        CUSTDATA cd = { 0, NULL };
        CHK(ITypeInfo2_GetAllImplTypeCustData(co2, 0, &cd) == S_OK && cd.cCustData == 1 && V_I4(&cd.prgCustData[0].varValue) == 666,
            "GetAllImplTypeCustData failed");
        ClearCustData(&cd);

        if (co2) ITypeInfo2_Release(co2);
        if (ccti2) ICreateTypeInfo2_Release(ccti2);
        ICreateTypeInfo_Release(ccti);
    }

    /* Test CreateTypeLibView::GetAllCustData & GetTypeComp */
    ITypeLib2 *tl2 = NULL;
    CHK(ICreateTypeLib2_QueryInterface(ctl, &IID_ITypeLib2, (void **)&tl2) == S_OK && tl2, "QI ITypeLib2 failed");
    if (tl2) {
        CUSTDATA cd = { 0, NULL };
        CHK(ITypeLib2_GetAllCustData(tl2, &cd) == S_OK && cd.cCustData == 1 && cd.prgCustData &&
            IsEqualGUID(&cd.prgCustData[0].guid, &kGuidLib) && V_I4(&cd.prgCustData[0].varValue) == 111,
            "CreateTypeLibView::GetAllCustData failed c=%lu", cd.cCustData);
        ClearCustData(&cd);

        ITypeComp *tlc = NULL;
        CHK(ITypeLib2_GetTypeComp(tl2, &tlc) == S_OK && tlc != NULL, "CreateTypeLibView::GetTypeComp failed");
        if (tlc) {
            ITypeInfo *bti = NULL;
            ITypeComp *btc = NULL;
            CHK(ITypeComp_BindType(tlc, (LPOLESTR)L"IFoo", 0, &bti, &btc) == S_OK && bti != NULL && btc == NULL,
                "CreateTypeLibView TypeComp::BindType(IFoo) failed");
            if (bti) ITypeInfo_Release(bti);

            bti = NULL;
            DESCKIND dk = DESCKIND_NONE;
            BINDPTR bp; memset(&bp, 0, sizeof(bp));
            CHK(ITypeComp_Bind(tlc, (LPOLESTR)L"ValOne", 0, 0, &bti, &dk, &bp) == S_OK &&
                dk == DESCKIND_VARDESC && bti != NULL && bp.lpvardesc &&
                bp.lpvardesc->lpvarValue && V_I4(bp.lpvardesc->lpvarValue) == 42,
                "CreateTypeLibView TypeComp::Bind(ValOne) dk=%d", (int)dk);
            if (bti && bp.lpvardesc) ITypeInfo_ReleaseVarDesc(bti, bp.lpvardesc);
            if (bti) ITypeInfo_Release(bti);
            ITypeComp_Release(tlc);
        }
        ITypeLib2_Release(tl2);
    }

    if (ti2) ITypeInfo2_Release(ti2);
    if (cti2) ICreateTypeInfo2_Release(cti2);
    if (cti) ICreateTypeInfo_Release(cti);
    ICreateTypeLib2_Release(ctl);
    DeleteFileW(tlbpath);

    /* DispTypeInfo::GetTypeComp + GetContainingTypeLib Win11 invariant */
    PARAMDATA pdata[1] = { { (OLECHAR *)L"x", VT_I4 } };
    METHODDATA mdata[1] = { { (OLECHAR *)L"Ping", pdata, 7, 0, CC_STDCALL, 1, DISPATCH_METHOD, VT_I4 } };
    INTERFACEDATA idata = { mdata, 1 };
    ITypeInfo *dti = NULL;
    CHK(CreateDispTypeInfo(&idata, LOCALE_NEUTRAL, &dti) == S_OK && dti, "CreateDispTypeInfo failed");
    if (dti) {
        ITypeLib *dtl = (ITypeLib *)(uintptr_t)1;
        UINT didx = 0;
        CHK(ITypeInfo_GetContainingTypeLib(dti, &dtl, &didx) == E_NOTIMPL && dtl == NULL,
            "DispTypeInfo::GetContainingTypeLib Win11 invariant broken");

        /* Win11 26100 (p8s4): DispTypeInfo::GetTypeComp returns E_NOTIMPL + NULL */
        ITypeComp *dtc = (ITypeComp *)(uintptr_t)1;
        CHK(ITypeInfo_GetTypeComp(dti, &dtc) == E_NOTIMPL && dtc == NULL, "DispTypeInfo::GetTypeComp Win11 E_NOTIMPL");
        (void)ping_fn;
        ITypeInfo_Release(dti);
    }
}

/* ================================================================== 8. urlmon Win11 E_NOTIMPL invariants */

static void test_urlmon_win11_invariants(void)
{
    IUri *uri = NULL;
    CHK(CreateUri(L"https://example.com/path", Uri_CREATE_CANONICALIZE, 0, &uri) == S_OK && uri, "CreateUri failed");
    if (uri) {
        DWORD z = 123;
        CHK(IUri_GetPropertyDWORD(uri, Uri_PROPERTY_ZONE, &z, 0) == E_NOTIMPL && z == URLZONE_INVALID,
            "Uri_PROPERTY_ZONE Win11 invariant broken: z=0x%lx", z);
        IUriBuilder *ub = NULL;
        if (CreateIUriBuilder(uri, 0, 0, &ub) == S_OK && ub) {
            IUriBuilder_SetHost(ub, L"other.example.com");
            IUri *out = (IUri *)(uintptr_t)1;
            CHK(IUriBuilder_CreateUriWithFlags(ub, Uri_CREATE_CANONICALIZE, 0, 1, 0, &out) == E_NOTIMPL && out == NULL,
                "CreateUriWithFlags encoding mask Win11 invariant broken");
            IUriBuilder_Release(ub);
        }
        IUri_Release(uri);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child-ff1") == 0) {
        HMODULE cb = LoadLibraryW(L"combase.dll");
        pfn_RoFailFast fn = cb ? (pfn_RoFailFast)GetProcAddress(cb, "RoFailFastWithErrorContext") : NULL;
        if (fn) fn(E_INVALIDARG);
        return 1;
    }
    if (argc > 1 && strcmp(argv[1], "--child-ff2") == 0) {
        HMODULE cb = LoadLibraryW(L"combase.dll");
        pfn_RoFailFast2 fn = cb ? (pfn_RoFailFast2)GetProcAddress(cb, "RoFailFastWithErrorContextInternal2") : NULL;
        static void *stowed[2] = { (void *)(uintptr_t)0x11110000, (void *)(uintptr_t)0x22220000 };
        if (fn) fn(E_ACCESSDENIED, 2, stowed);
        return 1;
    }

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_native_font_ctl();
    test_mdi_more_windows();
    test_sh_expand_env_for_user();
    test_ro_error_and_failfast();
    test_moniker_parse_and_clean_rot();
    test_file_moniker_relative_path();
    test_oleaut_views_and_typecomp();
    test_urlmon_win11_invariants();

    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_STUBS_P1_W12_1440 OK\n");
        return 0;
    }
    printf("TEST_STUBS_P1_W12_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
