/*
 * Regression test for Pass-2 Wave R4 Win11 26100 parity fixes (p8r5 UI pools):
 *   1. LockWindowUpdate(NULL) when unlocked (FALSE, ERROR_INVALID_PARAMETER) + full lifecycle
 *   2. EnumDesktopWindows invalid HDESK vs NULL callback precedence + enumeration round-trip
 *   3. GetInputLocaleInfo(NULL), GetMagnificationDesktopSamplingMode, GetDesktopID,
 *      CheckProcessForClipboardAccess (narrow triggers + full lifecycles)
 *   4. CreateIconFromResourceEx(NULL) LastError preservation + LookupIconIdFromDirectoryEx
 *      ignoring hdr.type + DIB icon/cursor end-to-end round-trip
 *   5. compstui!SetCPSUIUserData / GetCPSUIUserData rejecting non-CPSUI windows while
 *      working end-to-end inside a real CommonPropertySheetUIW CPSUI page dialog
 *   6. CreateDialogIndirectParamW LastError=0 on valid dialogs (no 1421 leak) + menu failure
 *      (1812), unknown dialog class (1407), empty item class (0 / DS_NOFAILCREATE), unknown
 *      first item class (1407)
 *   7. Standard EDIT EM_UNDO after EM_REPLACESEL within pending UNDO_INSERT span + redo/partial
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <prsht.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

static const DWORD kSentinelErr = 0x55AA1234u;

/* ---- 1. LockWindowUpdate & EnumDesktopWindows ---- */
static HWND g_enum_target = NULL;
static int  g_enum_found  = 0;

static BOOL CALLBACK r4_enum_cb(HWND hwnd, LPARAM lp)
{
    (void)lp;
    if (hwnd == g_enum_target) g_enum_found++;
    return TRUE;
}

static void test_lock_and_enum_desktop(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"R4LockEnumCls";
    RegisterClassW(&wc);

    HWND w1 = CreateWindowExW(0, L"R4LockEnumCls", L"W1", WS_OVERLAPPEDWINDOW,
                              0, 0, 80, 60, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, L"R4LockEnumCls", L"W2", WS_OVERLAPPEDWINDOW,
                              10, 10, 80, 60, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 && w2, "create lock/enum windows");

    /* Narrow trigger: LockWindowUpdate(NULL) when unlocked -> FALSE, GLE=87 */
    SetLastError(kSentinelErr);
    CHECK(!LockWindowUpdate(NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "LockWindowUpdate(NULL) unlocked err=%lu", (unsigned long)GetLastError());

    /* Full lifecycle: lock w1, refuse w2, unlock w1, second unlock fails */
    CHECK(LockWindowUpdate(w1), "LockWindowUpdate(w1)");
    CHECK(!LockWindowUpdate(w2), "LockWindowUpdate(w2) refused while w1 locked");
    CHECK(LockWindowUpdate(NULL), "LockWindowUpdate(NULL) unlocks w1");
    SetLastError(0);
    CHECK(!LockWindowUpdate(NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "second LockWindowUpdate(NULL) fails err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!LockWindowUpdate((HWND)(uintptr_t)0xDEADBEEF) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "LockWindowUpdate(bad) err=%lu", (unsigned long)GetLastError());

    /* Destroying locked window then unlocking returns FALSE, GLE=87 */
    CHECK(LockWindowUpdate(w2), "LockWindowUpdate(w2)");
    DestroyWindow(w2);
    w2 = NULL;
    SetLastError(0);
    CHECK(!LockWindowUpdate(NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "LockWindowUpdate(NULL) after locked window destroyed err=%lu", (unsigned long)GetLastError());

    /* EnumDesktopWindows: invalid HDESK takes precedence over NULL callback -> GLE=6 */
    SetLastError(kSentinelErr);
    CHECK(!EnumDesktopWindows((HDESK)(uintptr_t)0xDEADBEEFu, NULL, 0) &&
          GetLastError() == ERROR_INVALID_HANDLE,
          "EnumDesktopWindows(bad, NULL) err=%lu", (unsigned long)GetLastError());

    /* Valid desktop + NULL callback -> GLE=87 */
    HDESK cur = GetThreadDesktop(GetCurrentThreadId());
    SetLastError(kSentinelErr);
    CHECK(!EnumDesktopWindows(cur, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "EnumDesktopWindows(cur, NULL) err=%lu", (unsigned long)GetLastError());
    SetLastError(kSentinelErr);
    CHECK(!EnumDesktopWindows(NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "EnumDesktopWindows(NULL, NULL) err=%lu", (unsigned long)GetLastError());

    /* Happy-path enumeration finds w1 on current desktop and NULL desktop */
    g_enum_target = w1;
    g_enum_found = 0;
    CHECK(EnumDesktopWindows(cur, r4_enum_cb, 0) && g_enum_found == 1,
          "EnumDesktopWindows(cur) found=%d", g_enum_found);
    g_enum_found = 0;
    CHECK(EnumDesktopWindows(NULL, r4_enum_cb, 0) && g_enum_found == 1,
          "EnumDesktopWindows(NULL) found=%d", g_enum_found);

    if (w1) DestroyWindow(w1);
    if (w2) DestroyWindow(w2);
}

/* ---- 2. GetInputLocaleInfo, MagSamplingMode, GetDesktopID, CheckProcessForClipboardAccess ---- */
static void test_user32_ext_apis(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "user32 handle");
    if (!u32) return;

    typedef BOOL (WINAPI *pfn_GetInputLocaleInfo)(HKL, WCHAR *);
    typedef BOOL (WINAPI *pfn_ControlMagnification)(DWORD, void *);
    typedef BOOL (WINAPI *pfn_GetMagSampling)(DWORD *);
    typedef BOOL (WINAPI *pfn_SetMagSampling)(DWORD);
    typedef BOOL (WINAPI *pfn_GetDesktopID)(HDESK, ULONG_PTR *);
    typedef BOOL (WINAPI *pfn_CheckClip)(DWORD, BOOL *);

    pfn_GetInputLocaleInfo   pLocale = (pfn_GetInputLocaleInfo)(void *)GetProcAddress(u32, "GetInputLocaleInfo");
    pfn_ControlMagnification pCtrl   = (pfn_ControlMagnification)(void *)GetProcAddress(u32, "ControlMagnification");
    pfn_GetMagSampling       pGetSm  = (pfn_GetMagSampling)(void *)GetProcAddress(u32, "GetMagnificationDesktopSamplingMode");
    pfn_SetMagSampling       pSetSm  = (pfn_SetMagSampling)(void *)GetProcAddress(u32, "SetMagnificationDesktopSamplingMode");
    pfn_GetDesktopID         pDeskId = (pfn_GetDesktopID)(void *)GetProcAddress(u32, "GetDesktopID");
    pfn_CheckClip            pClip   = (pfn_CheckClip)(void *)GetProcAddress(u32, "CheckProcessForClipboardAccess");
    CHECK(pLocale && pCtrl && pGetSm && pSetSm && pDeskId && pClip, "resolve user32 ext exports");
    if (!pLocale || !pCtrl || !pGetSm || !pSetSm || !pDeskId || !pClip) return;

    /* GetInputLocaleInfo: NULL HKL fails, valid HKL returns 8 hex chars */
    WCHAR klid[16];
    memset(klid, 0, sizeof(klid));
    CHECK(!pLocale(NULL, klid), "GetInputLocaleInfo(NULL) must fail");
    HKL hkl = GetKeyboardLayout(0);
    CHECK(hkl != NULL && pLocale(hkl, klid) && wcslen(klid) == 8,
          "GetInputLocaleInfo(valid) len=%u", (unsigned)wcslen(klid));

    /* GetMagnificationDesktopSamplingMode: FALSE before activation/set, round-trips once set or active */
    DWORD sm = 99;
    CHECK(!pGetSm(&sm), "GetMagnificationDesktopSamplingMode before init must fail");
    CHECK(pSetSm(1), "SetMagnificationDesktopSamplingMode(1)");
    CHECK(pGetSm(&sm) && sm == 1, "GetMagnificationDesktopSamplingMode after set == %lu", (unsigned long)sm);
    CHECK(!pSetSm(2) && GetLastError() == ERROR_INVALID_PARAMETER, "SetMagnificationDesktopSamplingMode rejects 2");
    CHECK(pCtrl(2 /* RESET */, NULL), "ControlMagnification(RESET)");
    CHECK(!pGetSm(&sm), "GetMagnificationDesktopSamplingMode after RESET fails again");
    CHECK(pCtrl(1 /* START */, NULL), "ControlMagnification(START)");
    sm = 99;
    CHECK(pGetSm(&sm) && sm == 0, "GetMagnificationDesktopSamplingMode while active == %lu", (unsigned long)sm);
    CHECK(pCtrl(2 /* RESET */, NULL), "ControlMagnification(RESET cleanup)");

    /* GetDesktopID: NULL -> ERROR_INVALID_HANDLE, valid HDESK without SeTcbPrivilege -> ERROR_ACCESS_DENIED */
    ULONG_PTR did = 0x1234u;
    SetLastError(0);
    CHECK(!pDeskId(NULL, &did) && GetLastError() == ERROR_INVALID_HANDLE,
          "GetDesktopID(NULL) err=%lu", (unsigned long)GetLastError());
    HDESK cur = GetThreadDesktop(GetCurrentThreadId());
    SetLastError(0);
    CHECK(!pDeskId(cur, &did) && GetLastError() == ERROR_ACCESS_DENIED,
          "GetDesktopID(cur) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pDeskId(cur, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetDesktopID(NULL out) err=%lu", (unsigned long)GetLastError());

    /* CheckProcessForClipboardAccess: PID 0 fails; self background -> TRUE/allow=0; self foreground -> TRUE/allow=1 */
    BOOL allow = TRUE;
    CHECK(!pClip(0, &allow) && allow == FALSE, "CheckProcessForClipboardAccess(0)");
    allow = TRUE;
    CHECK(pClip(GetCurrentProcessId(), &allow) && allow == FALSE,
          "CheckProcessForClipboardAccess(self bg) allow=%d", allow);

    HWND fgw = CreateWindowExW(0, L"STATIC", L"r4fg", WS_OVERLAPPEDWINDOW,
                               0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(fgw != NULL, "create fgw");
    if (fgw) {
        ShowWindow(fgw, SW_SHOW);
        SetForegroundWindow(fgw);
        if (GetForegroundWindow() == fgw) {
            allow = FALSE;
            CHECK(pClip(GetCurrentProcessId(), &allow) && allow == TRUE,
                  "CheckProcessForClipboardAccess(self fg) allow=%d", allow);
        }
        DestroyWindow(fgw);
    }
    allow = TRUE;
    CHECK(pClip(GetCurrentProcessId(), &allow) && allow == FALSE,
          "CheckProcessForClipboardAccess(after destroy) allow=%d", allow);
}

/* ---- 3. CursorIcon: CreateIconFromResourceEx(NULL) & LookupIconIdFromDirectoryEx ---- */
static void test_cursoricon(void)
{
    /* CreateIconFromResourceEx(NULL, 0, ...) leaves LastError untouched */
    SetLastError(kSentinelErr);
    HICON hbad = CreateIconFromResourceEx(NULL, 0, TRUE, 0x00030000, 16, 16, 0);
    CHECK(hbad == NULL && GetLastError() == kSentinelErr,
          "CreateIconFromResourceEx(NULL, 0) err=0x%lx", (unsigned long)GetLastError());

    SetLastError(kSentinelErr);
    hbad = CreateIconFromResourceEx(NULL, 64, TRUE, 0x00030000, 16, 16, 0);
    CHECK(hbad == NULL && GetLastError() == kSentinelErr,
          "CreateIconFromResourceEx(NULL, 64) err=0x%lx", (unsigned long)GetLastError());

    /* LookupIconIdFromDirectoryEx ignores hdr.type (Win11 26100 mut_ico_dir) */
#pragma pack(push, 1)
    struct {
        WORD reserved, type, count;
        struct { BYTE w, h, colors, res; WORD planes, bpp; DWORD bytes; WORD id; } e[2];
    } dir = {
        0, 1, 2, {
            { 16, 16, 0, 0, 1, 32, 120, 42 },
            { 32, 32, 0, 0, 1, 32, 120, 99 }
        }
    };
#pragma pack(pop)
    CHECK(LookupIconIdFromDirectoryEx((PBYTE)&dir, TRUE, 16, 16, 0) == 42, "lookup icon 16x16");
    CHECK(LookupIconIdFromDirectoryEx((PBYTE)&dir, FALSE, 16, 16, 0) == 42, "lookup type=1 with fIcon=FALSE uses icon layout");
    /* 2-entry type=1 dir with zeroed 2nd entry (p8r5 mut_ico_dir seed=14): entry 0 (4x4, id=1) wins */
    memset(&dir.e[1], 0, sizeof(dir.e[1]));
    dir.e[0].w = 4; dir.e[0].h = 4; dir.e[0].id = 1;
    CHECK(LookupIconIdFromDirectoryEx((PBYTE)&dir, FALSE, 16, 16, 0) == 1, "lookup type=1 with zeroed 2nd entry");
    dir.e[0].w = 16; dir.e[0].h = 16; dir.e[0].id = 42;
    dir.e[1].w = 32; dir.e[1].h = 32; dir.e[1].planes = 1; dir.e[1].bpp = 32; dir.e[1].id = 99;
    dir.type = 5;
    CHECK(LookupIconIdFromDirectoryEx((PBYTE)&dir, TRUE, 32, 32, 0) == 99, "lookup type=5 with fIcon=TRUE");
    dir.reserved = 1;
    CHECK(LookupIconIdFromDirectoryEx((PBYTE)&dir, TRUE, 16, 16, 0) == 0, "lookup nonzero reserved rejected");
    dir.reserved = 0;
    dir.count = 0;
    CHECK(LookupIconIdFromDirectoryEx((PBYTE)&dir, TRUE, 16, 16, 0) == 0, "lookup zero count rejected");

    /* End-to-end valid 4x4 32bpp DIB icon creation + GetIconInfo + DestroyIcon */
    static const uint8_t dib[] = {
        0x28,0x00,0x00,0x00, 0x04,0x00,0x00,0x00, 0x08,0x00,0x00,0x00,
        0x01,0x00, 0x20,0x00, 0x00,0x00,0x00,0x00, 0x40,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,
        0xFF,0x00,0x00,0xFF, 0x00,0xFF,0x00,0xFF, 0x00,0x00,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,
        0xFF,0x00,0x00,0xFF, 0x00,0xFF,0x00,0xFF, 0x00,0x00,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,
        0xFF,0x00,0x00,0xFF, 0x00,0xFF,0x00,0xFF, 0x00,0x00,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,
        0xFF,0x00,0x00,0xFF, 0x00,0xFF,0x00,0xFF, 0x00,0x00,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,
        0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00
    };
    HICON ic = CreateIconFromResourceEx((PBYTE)dib, sizeof(dib), TRUE, 0x00030000, 0, 0, 0);
    CHECK(ic != NULL, "CreateIconFromResourceEx valid 4x4");
    if (ic) {
        ICONINFO ii;
        memset(&ii, 0, sizeof(ii));
        CHECK(GetIconInfo(ic, &ii) && ii.fIcon && ii.hbmMask && ii.hbmColor, "GetIconInfo valid");
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
        if (ii.hbmColor) DeleteObject(ii.hbmColor);
        CHECK(DestroyIcon(ic), "DestroyIcon");
    }
}

/* ---- 4. CompStUI: SetCPSUIUserData / GetCPSUIUserData ---- */
typedef LONG      (WINAPI *pfn_CommonPropertySheetUIW)(HWND, void *, LPARAM, DWORD *);
typedef ULONG_PTR (WINAPI *pfn_GetCPSUIUserData)(HWND);
typedef BOOL      (WINAPI *pfn_SetCPSUIUserData)(HWND, ULONG_PTR);
typedef LONG_PTR  (WINAPI *pfn_ComPropSheet)(HANDLE, UINT, LPARAM, LPARAM);

struct r4_psui_info {
    WORD cbSize, Version, Flags, Reason;
    HANDLE hComPropSheet;
    pfn_ComPropSheet pfnComPropSheet;
    LPARAM lParamInit;
    ULONG_PTR UserData;
    ULONG_PTR Result;
};

#pragma pack(push, 2)
static const struct {
    DLGTEMPLATE dt;
    WORD menu, cls, title;
} g_cpsui_tpl = {
    { WS_CHILD | WS_CAPTION, 0, 0, 0, 0, 100, 60 }, 0, 0, 0
};
#pragma pack(pop)

static pfn_SetCPSUIUserData g_pSetCpsui = NULL;
static pfn_GetCPSUIUserData g_pGetCpsui = NULL;
static HWND      g_cpsui_page_hwnd = NULL;
static int       g_cpsui_dlg_ok    = 0;

static INT_PTR CALLBACK r4_cpsui_page_dlgproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        g_cpsui_page_hwnd = hwnd;
        BOOL s1 = g_pSetCpsui(hwnd, (ULONG_PTR)0x13579Bu);
        ULONG_PTR g1 = g_pGetCpsui(hwnd);
        BOOL s2 = g_pSetCpsui(hwnd, (ULONG_PTR)0xCAFEBABEu);
        ULONG_PTR g2 = g_pGetCpsui(hwnd);
        if (s1 && g1 == (ULONG_PTR)0x13579Bu && s2 && g2 == (ULONG_PTR)0xCAFEBABEu)
            g_cpsui_dlg_ok = 1;
        PostMessageW(GetParent(hwnd), PSM_PRESSBUTTON, PSBTN_OK, 0);
    }
    return FALSE;
}

static LONG WINAPI r4_cpsui_cb(struct r4_psui_info *info, LPARAM lp)
{
    (void)lp;
    if (info->Reason == 0 /* PROPSHEETUI_REASON_INIT */ && info->pfnComPropSheet) {
        PROPSHEETPAGEW psp;
        memset(&psp, 0, sizeof(psp));
        psp.dwSize = sizeof(psp);
        psp.dwFlags = PSP_DLGINDIRECT;
        psp.pResource = &g_cpsui_tpl.dt;
        psp.pfnDlgProc = r4_cpsui_page_dlgproc;
        /* CPSFUNC_ADD_PROPSHEETPAGEW = 1 */
        info->pfnComPropSheet(info->hComPropSheet, 1, (LPARAM)&psp, 0);
        info->pfnComPropSheet(info->hComPropSheet, 9 /* CPSFUNC_SET_RESULT */, 0, 1);
    }
    return 1;
}

static void test_compstui(void)
{
    HMODULE hcp = LoadLibraryA("compstui.dll");
    CHECK(hcp != NULL, "LoadLibrary compstui");
    if (!hcp) return;
    pfn_CommonPropertySheetUIW pUI = (pfn_CommonPropertySheetUIW)(void *)GetProcAddress(hcp, "CommonPropertySheetUIW");
    g_pSetCpsui = (pfn_SetCPSUIUserData)(void *)GetProcAddress(hcp, "SetCPSUIUserData");
    g_pGetCpsui = (pfn_GetCPSUIUserData)(void *)GetProcAddress(hcp, "GetCPSUIUserData");
    CHECK(pUI && g_pSetCpsui && g_pGetCpsui, "resolve compstui exports");
    if (!pUI || !g_pSetCpsui || !g_pGetCpsui) { FreeLibrary(hcp); return; }

    /* Non-CPSUI windows and NULL must be rejected */
    HWND plain = CreateWindowExW(0, L"STATIC", L"plain", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(plain != NULL, "create plain window");
    CHECK(!g_pSetCpsui(NULL, 1u) && g_pGetCpsui(NULL) == 0, "compstui NULL rejected");
    CHECK(!g_pSetCpsui(plain, (ULONG_PTR)0x13579Bu) && g_pGetCpsui(plain) == 0,
          "compstui non-CPSUI window rejected");
    if (plain) DestroyWindow(plain);

    /* Real CPSUI page dialog round-trip + post-destroy cleanup */
    g_cpsui_page_hwnd = NULL;
    g_cpsui_dlg_ok = 0;
    DWORD res = 0;
    LONG r = pUI(NULL, (void *)r4_cpsui_cb, 0, &res);
    CHECK(r == 1 && res == 1 && g_cpsui_dlg_ok == 1 && g_cpsui_page_hwnd != NULL,
          "CPSUI page Set/GetCPSUIUserData round-trip r=%ld res=%lu ok=%d", (long)r, (unsigned long)res, g_cpsui_dlg_ok);
    CHECK(!g_pSetCpsui(g_cpsui_page_hwnd, 1u) && g_pGetCpsui(g_cpsui_page_hwnd) == 0,
          "CPSUI page rejected after destroy");

    FreeLibrary(hcp);
}

/* ---- 5. Dialog: CreateDialogIndirectParamW GLE=0 + invalid template errors ---- */
static INT_PTR CALLBACK r4_dlgproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)hwnd; (void)wp; (void)lp;
    return (msg == WM_INITDIALOG) ? TRUE : FALSE;
}

static void test_dialog_gle(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    HWND par = CreateWindowExW(0, L"STATIC", L"dp", WS_POPUP, 0, 0, 20, 20, NULL, NULL, hi, NULL);
    CHECK(par != NULL, "create dialog parent");

    /* 5a. Valid modeless dialog without IDOK control must return GLE=0 (no 1421 leak!) */
#pragma pack(push, 2)
    struct {
        DLGTEMPLATE hdr;
        WORD menu, cls, title;
        DLGITEMTEMPLATE it1;
        WORD it1_ff, it1_atom, it1_txt, it1_ex;
        WORD pad1;
        DLGITEMTEMPLATE it2;
        WORD it2_ff, it2_atom, it2_txt, it2_ex;
    } valid_tpl;
#pragma pack(pop)
    memset(&valid_tpl, 0, sizeof(valid_tpl));
    valid_tpl.hdr.style = WS_POPUP | WS_CAPTION;
    valid_tpl.hdr.cdit = 2;
    valid_tpl.hdr.cx = 120; valid_tpl.hdr.cy = 80;
    valid_tpl.it1.style = WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX;
    valid_tpl.it1.x = 5; valid_tpl.it1.y = 5; valid_tpl.it1.cx = 50; valid_tpl.it1.cy = 14;
    valid_tpl.it1.id = 101;
    valid_tpl.it1_ff = 0xFFFF; valid_tpl.it1_atom = 0x0080; /* Button */
    valid_tpl.it2.style = WS_CHILD;
    valid_tpl.it2.x = 5; valid_tpl.it2.y = 25; valid_tpl.it2.cx = 60; valid_tpl.it2.cy = 14;
    valid_tpl.it2.id = 102;
    valid_tpl.it2_ff = 0xFFFF; valid_tpl.it2_atom = 0x0082; /* Static */

    SetLastError(kSentinelErr);
    HWND dlg = CreateDialogIndirectParamW(hi, &valid_tpl.hdr, par, r4_dlgproc, 0);
    DWORD gle = GetLastError();
    CHECK(dlg != NULL && gle == 0, "valid modeless dialog gle=%lu (expected 0)", (unsigned long)gle);
    if (dlg) {
        CHECK(SetDlgItemTextW(dlg, 102, L"42"), "SetDlgItemTextW");
        BOOL ok_int = FALSE;
        CHECK(GetDlgItemInt(dlg, 102, &ok_int, FALSE) == 42 && ok_int, "GetDlgItemInt == 42");
        CHECK(CheckDlgButton(dlg, 101, BST_CHECKED) && IsDlgButtonChecked(dlg, 101) == BST_CHECKED, "CheckDlgButton");
        RECT r = { 0, 0, 10, 10 };
        CHECK(MapDialogRect(dlg, &r) && r.right > 0 && r.bottom > 0, "MapDialogRect");
        DestroyWindow(dlg);
    }

    /* 5b. Template with missing menu ordinal -> NULL, GLE=1812 (ERROR_RESOURCE_DATA_NOT_FOUND) */
#pragma pack(push, 2)
    struct {
        DLGTEMPLATE hdr;
        WORD menu_ff, menu_ord, cls, title;
        WORD pad;
        DLGITEMTEMPLATE it1;
        WORD it1_cls, it1_txt, it1_ex;
    } bad_menu_tpl;
#pragma pack(pop)
    memset(&bad_menu_tpl, 0, sizeof(bad_menu_tpl));
    bad_menu_tpl.hdr.style = WS_POPUP | WS_CAPTION;
    bad_menu_tpl.hdr.cdit = 1;
    bad_menu_tpl.hdr.cx = 100; bad_menu_tpl.hdr.cy = 60;
    bad_menu_tpl.menu_ff = 0xFFFF; bad_menu_tpl.menu_ord = 0x7FFF;
    SetLastError(kSentinelErr);
    dlg = CreateDialogIndirectParamW(hi, &bad_menu_tpl.hdr, par, r4_dlgproc, 0);
    gle = GetLastError();
    CHECK(dlg == NULL && gle == ERROR_RESOURCE_DATA_NOT_FOUND,
          "bad menu dialog gle=%lu (expected 1812)", (unsigned long)gle);

    /* 5c. Template with nonexistent dialog class + empty item class -> NULL, GLE=1407 */
#pragma pack(push, 2)
    struct {
        DLGTEMPLATE hdr;
        WORD menu;
        WCHAR cls[12];
        WORD title;
        WORD pad;
        DLGITEMTEMPLATE it1;
        WORD it1_cls, it1_txt, it1_ex;
    } bad_cls_tpl;
#pragma pack(pop)
    memset(&bad_cls_tpl, 0, sizeof(bad_cls_tpl));
    bad_cls_tpl.hdr.style = WS_POPUP | WS_CAPTION;
    bad_cls_tpl.hdr.cdit = 1;
    bad_cls_tpl.hdr.cx = 100; bad_cls_tpl.hdr.cy = 60;
    wcscpy(bad_cls_tpl.cls, L"NoSuchR4Cls");
    SetLastError(kSentinelErr);
    dlg = CreateDialogIndirectParamW(hi, &bad_cls_tpl.hdr, par, r4_dlgproc, 0);
    gle = GetLastError();
    CHECK(dlg == NULL && gle == ERROR_CANNOT_FIND_WND_CLASS,
          "bad dialog class gle=%lu (expected 1407)", (unsigned long)gle);

    /* 5d. Empty item class -> NULL, GLE=0 (without DS_NOFAILCREATE); succeeds with DS_NOFAILCREATE */
#pragma pack(push, 2)
    struct {
        DLGTEMPLATE hdr;
        WORD menu, cls, title;
        DLGITEMTEMPLATE it1;
        WORD it1_cls, it1_txt, it1_ex;
    } empty_item_tpl;
#pragma pack(pop)
    memset(&empty_item_tpl, 0, sizeof(empty_item_tpl));
    empty_item_tpl.hdr.style = WS_POPUP | WS_CAPTION;
    empty_item_tpl.hdr.cdit = 1;
    empty_item_tpl.hdr.cx = 100; empty_item_tpl.hdr.cy = 60;
    SetLastError(kSentinelErr);
    dlg = CreateDialogIndirectParamW(hi, &empty_item_tpl.hdr, par, r4_dlgproc, 0);
    gle = GetLastError();
    CHECK(dlg == NULL && gle == 0, "empty item class gle=%lu (expected 0)", (unsigned long)gle);

    empty_item_tpl.hdr.style = WS_POPUP | WS_CAPTION | DS_NOFAILCREATE;
    SetLastError(kSentinelErr);
    dlg = CreateDialogIndirectParamW(hi, &empty_item_tpl.hdr, par, r4_dlgproc, 0);
    gle = GetLastError();
    CHECK(dlg != NULL && gle == 0, "empty item class DS_NOFAILCREATE gle=%lu", (unsigned long)gle);
    if (dlg) DestroyWindow(dlg);

    /* 5e. Non-empty unknown first item class -> NULL, GLE=1407 */
#pragma pack(push, 2)
    struct {
        DLGTEMPLATE hdr;
        WORD menu, cls, title;
        DLGITEMTEMPLATE it1;
        WCHAR it1_cls[12];
        WORD it1_txt, it1_ex;
    } bad_item_tpl;
#pragma pack(pop)
    memset(&bad_item_tpl, 0, sizeof(bad_item_tpl));
    bad_item_tpl.hdr.style = WS_POPUP | WS_CAPTION;
    bad_item_tpl.hdr.cdit = 1;
    bad_item_tpl.hdr.cx = 100; bad_item_tpl.hdr.cy = 60;
    wcscpy(bad_item_tpl.it1_cls, L"NoSuchItemC");
    SetLastError(kSentinelErr);
    dlg = CreateDialogIndirectParamW(hi, &bad_item_tpl.hdr, par, r4_dlgproc, 0);
    gle = GetLastError();
    CHECK(dlg == NULL && gle == ERROR_CANNOT_FIND_WND_CLASS,
          "bad first item class gle=%lu (expected 1407)", (unsigned long)gle);

    if (par) DestroyWindow(par);
}

/* ---- 6. Standard EDIT EM_UNDO after EM_REPLACESEL ---- */
static void test_edit_undo(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    HWND par = CreateWindowExW(0, L"STATIC", L"ep", WS_POPUP, 0, 0, 120, 80, NULL, NULL, hi, NULL);
    HWND ed  = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | ES_MULTILINE, 0, 0, 100, 60, par, (HMENU)21, hi, NULL);
    CHECK(par && ed, "create edit");
    if (!ed) { if (par) DestroyWindow(par); return; }

    /* Exact p8r5 seed 14 sequence: 3x (EM_SETSEL(0,-1) + EM_REPLACESEL(TRUE, "beta")), then EM_UNDO -> len 0 */
    for (int i = 0; i < 3; i++) {
        SendMessageW(ed, EM_SETSEL, 0, -1);
        SendMessageW(ed, EM_REPLACESEL, TRUE, (LPARAM)L"beta");
    }
    CHECK(GetWindowTextLengthW(ed) == 4, "len before undo == 4");
    CHECK(SendMessageW(ed, EM_UNDO, 0, 0) == TRUE, "EM_UNDO 1 returns TRUE");
    CHECK(GetWindowTextLengthW(ed) == 0, "EM_UNDO restores empty buffer (len=%d)", GetWindowTextLengthW(ed));
    CHECK(SendMessageW(ed, EM_UNDO, 0, 0) == TRUE && GetWindowTextLengthW(ed) == 4,
          "second EM_UNDO redoes beta (len=%d)", GetWindowTextLengthW(ed));

    /* Replacing within pending UNDO_INSERT span with different word still undoes to empty */
    SendMessageW(ed, EM_SETSEL, 0, -1);
    SendMessageW(ed, EM_REPLACESEL, TRUE, (LPARAM)L"delta");
    CHECK(GetWindowTextLengthW(ed) == 5, "replaced with delta");
    CHECK(SendMessageW(ed, EM_UNDO, 0, 0) == TRUE && GetWindowTextLengthW(ed) == 0,
          "EM_UNDO after delta replaces beta restores empty (len=%d)", GetWindowTextLengthW(ed));

    /* Partial sub-range replace inside pending UNDO_INSERT span preserves original deleted text */
    WCHAR buf[32] = { 0 };
    SetWindowTextW(ed, L"XY");
    SendMessageW(ed, EM_SETSEL, 0, 1);
    SendMessageW(ed, EM_REPLACESEL, TRUE, (LPARAM)L"abcd"); /* "abcdY" */
    SendMessageW(ed, EM_SETSEL, 1, 3);
    SendMessageW(ed, EM_REPLACESEL, TRUE, (LPARAM)L"123");  /* "a123dY" */
    GetWindowTextW(ed, buf, 32);
    CHECK(wcscmp(buf, L"a123dY") == 0, "partial replace text='%ls'", buf);
    CHECK(SendMessageW(ed, EM_UNDO, 0, 0) == TRUE, "partial undo");
    GetWindowTextW(ed, buf, 32);
    CHECK(wcscmp(buf, L"XY") == 0, "partial undo restored '%ls'", buf);
    CHECK(SendMessageW(ed, EM_UNDO, 0, 0) == TRUE, "partial redo");
    GetWindowTextW(ed, buf, 32);
    CHECK(wcscmp(buf, L"a123dY") == 0, "partial redo restored '%ls'", buf);

    /* Inserting then deleting exact inserted span on empty buffer leaves nothing to undo */
    SetWindowTextW(ed, L"");
    SendMessageW(ed, EM_SETSEL, 0, -1);
    SendMessageW(ed, EM_REPLACESEL, TRUE, (LPARAM)L"temp");
    SendMessageW(ed, EM_SETSEL, 0, 4);
    SendMessageW(ed, EM_REPLACESEL, TRUE, (LPARAM)L"");
    CHECK(GetWindowTextLengthW(ed) == 0 && SendMessageW(ed, EM_CANUNDO, 0, 0) == FALSE,
          "insert+delete exact span clears CANUNDO");

    DestroyWindow(ed);
    DestroyWindow(par);
}

int main(void)
{
    test_lock_and_enum_desktop();
    test_user32_ext_apis();
    test_cursoricon();
    test_compstui();
    test_dialog_gle();
    test_edit_undo();
    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_R4_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_FUZZ_R4_1440 OK\n");
    return 0;
}
