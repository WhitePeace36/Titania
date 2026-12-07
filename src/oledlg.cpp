/*
 * oledlg.dll: OLE 2.0 User Interface dialog & verb/link helper exports (all 23 standard Windows
 * ordinals #1..#23 in src/ordinals.inc), giving oledlg.dll a real populated PE Export Directory
 * and clean Windows-parity parameter validation on both x86_64 and i386.
 */
#include "titania.h"
#include <stdarg.h>
#include <string.h>

namespace {

constexpr UINT OLEUI_CANCEL_                 = 2;
constexpr UINT OLEUI_ERR_STRUCTURENULL_      = 101;
constexpr UINT OLEUI_ERR_CBSTRUCTINCORRECT_  = 103;
constexpr int  IDCANCEL_                     = 2;

/* Every OLEUI* modal dialog parameter structure begins with DWORD cbStruct.
 * Validate pointer readability and minimum structure size (matching Windows OLEUI_ERR_* codes). */
static UINT validate_oleui_struct(const void *p, DWORD min_cb)
{
    if (!p || !tt_mem_readable(p, sizeof(DWORD))) return OLEUI_ERR_STRUCTURENULL_;
    DWORD cb = 0;
    memcpy(&cb, p, sizeof cb);
    if (cb < min_cb || !tt_mem_readable(p, cb)) return OLEUI_ERR_CBSTRUCTINCORRECT_;
    return 0;
}

static UINT run_oleui_dialog(const void *p, DWORD min_cb)
{
    if (UINT err = validate_oleui_struct(p, min_cb)) return err;
    return OLEUI_CANCEL_;
}

/* Minimum sizes of OLEUI* structures (identical header layout on x86_64/i386; sizeof(void*) scaled). */
constexpr DWORD MIN_OLEUI_HDR = (DWORD)(sizeof(DWORD) * 2 + sizeof(void *) * 3);

} // namespace

static WINAPI BOOL tt_OleUIAddVerbMenuW(void *lpOleObj, LPCWSTR lpszShortType, HANDLE hMenu,
                                        UINT uPos, UINT uIDVerbMin, UINT uIDVerbMax,
                                        BOOL bAddConvert, UINT idConvert, HANDLE *lphMenu)
{
    (void)lpOleObj; (void)lpszShortType; (void)uPos; (void)uIDVerbMin; (void)uIDVerbMax;
    (void)bAddConvert; (void)idConvert;
    if (lphMenu) {
        if (!tt_mem_writable(lphMenu, sizeof *lphMenu)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *lphMenu = NULL;
    }
    if (!hMenu || !lpOleObj) return FALSE;
    return FALSE;
}

static WINAPI BOOL tt_OleUIAddVerbMenuA(void *lpOleObj, LPCSTR lpszShortType, HANDLE hMenu,
                                        UINT uPos, UINT uIDVerbMin, UINT uIDVerbMax,
                                        BOOL bAddConvert, UINT idConvert, HANDLE *lphMenu)
{
    (void)lpszShortType;
    return tt_OleUIAddVerbMenuW(lpOleObj, NULL, hMenu, uPos, uIDVerbMin, uIDVerbMax, bAddConvert, idConvert, lphMenu);
}

static WINAPI BOOL tt_OleUICanConvertOrActivateAs(const void *rClsid, BOOL fIsLinkedObject, WORD wFormat)
{
    (void)fIsLinkedObject; (void)wFormat;
    if (!rClsid || !tt_mem_readable(rClsid, 16 /* sizeof(GUID) */)) return FALSE;
    return FALSE;
}

static WINAPI UINT tt_OleUIInsertObjectA(void *lpIO)     { return run_oleui_dialog(lpIO, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIInsertObjectW(void *lpIO)     { return run_oleui_dialog(lpIO, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIPasteSpecialA(void *lpPS)     { return run_oleui_dialog(lpPS, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIPasteSpecialW(void *lpPS)     { return run_oleui_dialog(lpPS, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIEditLinksA(void *lpEL)        { return run_oleui_dialog(lpEL, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIEditLinksW(void *lpEL)        { return run_oleui_dialog(lpEL, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIChangeIconA(void *lpCI)       { return run_oleui_dialog(lpCI, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIChangeIconW(void *lpCI)       { return run_oleui_dialog(lpCI, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIConvertA(void *lpCV)          { return run_oleui_dialog(lpCV, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIConvertW(void *lpCV)          { return run_oleui_dialog(lpCV, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIBusyA(void *lpBZ)             { return run_oleui_dialog(lpBZ, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIBusyW(void *lpBZ)             { return run_oleui_dialog(lpBZ, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIObjectPropertiesA(void *lpOP) { return run_oleui_dialog(lpOP, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIObjectPropertiesW(void *lpOP) { return run_oleui_dialog(lpOP, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIChangeSourceA(void *lpCS)     { return run_oleui_dialog(lpCS, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIChangeSourceW(void *lpCS)     { return run_oleui_dialog(lpCS, MIN_OLEUI_HDR); }

static WINAPI BOOL tt_OleUIUpdateLinksW(void *lpOleUILinkCntr, HWND hwndParent, LPWSTR lpszTitle, int cLinks)
{
    (void)hwndParent; (void)lpszTitle;
    if (!lpOleUILinkCntr || !tt_mem_readable(lpOleUILinkCntr, sizeof(void *))) return FALSE;
    return cLinks <= 0 ? TRUE : FALSE;
}

static WINAPI BOOL tt_OleUIUpdateLinksA(void *lpOleUILinkCntr, HWND hwndParent, LPSTR lpszTitle, int cLinks)
{
    (void)lpszTitle;
    return tt_OleUIUpdateLinksW(lpOleUILinkCntr, hwndParent, NULL, cLinks);
}

static CDECL int tt_OleUIPromptUserA(int nTemplate, HWND hwndParent, ...)
{
    if (nTemplate <= 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return IDCANCEL_;
    }
    if (hwndParent) {
        typedef BOOL (WINAPI *iw_t)(HWND);
        static void *slot_;
        auto pIw = (iw_t)tt_cached_builtin(&slot_, "user32", "IsWindow");
        if (pIw && !pIw(hwndParent)) {
            tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
            return IDCANCEL_;
        }
    }
    tt_va_list ap;
    tt_va_start(ap, hwndParent);
    const char *title = __builtin_va_arg(ap, const char *);
    tt_va_end(ap);
    if (title && !tt_mem_readable(title, 1)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return IDCANCEL_;
    }
    return IDCANCEL_;
}

static CDECL int tt_OleUIPromptUserW(int nTemplate, HWND hwndParent, ...)
{
    if (nTemplate <= 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return IDCANCEL_;
    }
    if (hwndParent) {
        typedef BOOL (WINAPI *iw_t)(HWND);
        static void *slot_;
        auto pIw = (iw_t)tt_cached_builtin(&slot_, "user32", "IsWindow");
        if (pIw && !pIw(hwndParent)) {
            tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
            return IDCANCEL_;
        }
    }
    tt_va_list ap;
    tt_va_start(ap, hwndParent);
    const WCHAR *title = __builtin_va_arg(ap, const WCHAR *);
    tt_va_end(ap);
    if (title && !tt_mem_readable(title, sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return IDCANCEL_;
    }
    return IDCANCEL_;
}

TT_EXPORTS("oledlg", oledlg,
    TT_X(OleUIAddVerbMenuA),
    TT_X(OleUICanConvertOrActivateAs),
    TT_X(OleUIInsertObjectA),
    TT_X(OleUIPasteSpecialA),
    TT_X(OleUIEditLinksA),
    TT_X(OleUIChangeIconA),
    TT_X(OleUIConvertA),
    TT_X(OleUIBusyA),
    TT_X(OleUIUpdateLinksA),
    TT_X(OleUIPromptUserA),
    TT_X(OleUIObjectPropertiesA),
    TT_X(OleUIChangeSourceA),
    TT_X(OleUIPromptUserW),
    TT_X(OleUIAddVerbMenuW),
    TT_X(OleUIBusyW),
    TT_X(OleUIChangeIconW),
    TT_X(OleUIChangeSourceW),
    TT_X(OleUIConvertW),
    TT_X(OleUIEditLinksW),
    TT_X(OleUIInsertObjectW),
    TT_X(OleUIObjectPropertiesW),
    TT_X(OleUIPasteSpecialW),
    TT_X(OleUIUpdateLinksW))
