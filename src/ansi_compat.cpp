/*
 * ANSI entry points and small Win32 pieces that MFC programs import (4Classic's TClient left
 * these as unresolved import stubs): user32 character tests and case mapping, GetKeyNameTextA,
 * SetClassLong(Ptr)A, accelerator tables, tabbed text, SendNotifyMessageA, DDE lParam packing,
 * context help ids, GrayString, DrawState, WinHelp; kernel32 GlobalFlags/LocalFlags,
 * GetShortPathNameA; advapi32 RegSetValueA; shell32 SHGetFileInfoA, SHAddToRecentDocs; shlwapi
 * StrFormatKBSizeA; uxtheme GetThemeSysColor; winspool printers (none exist).
 *
 * The ANSI code page is UTF-8 (GetACP), so single-byte character functions act on ASCII and
 * leave the bytes of multi-byte sequences alone.
 */
#include "titania.h"
#include "user.h"
#include <string>
#include <vector>

template <class F> static F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

/* ------------------------------------------------------------------ characters */

static bool a_lower(unsigned char c) { return c >= 'a' && c <= 'z'; }
static bool a_upper(unsigned char c) { return c >= 'A' && c <= 'Z'; }
static WINAPI DWORD tt_CharUpperBuffA(LPSTR s, DWORD n)
{
    if (!s) return 0;
    for (DWORD i = 0; i < n; i++) if (a_lower((unsigned char)s[i])) s[i] = (char)(s[i] - 32);
    return n;
}
static WINAPI DWORD tt_CharLowerBuffA(LPSTR s, DWORD n)
{
    if (!s) return 0;
    for (DWORD i = 0; i < n; i++) if (a_upper((unsigned char)s[i])) s[i] = (char)(s[i] + 32);
    return n;
}
static WINAPI BOOL tt_IsCharLowerA(char c) { return a_lower((unsigned char)c); }
static WINAPI BOOL tt_IsCharUpperA(char c) { return a_upper((unsigned char)c); }
static WINAPI BOOL tt_IsCharAlphaA(char c) { return a_lower((unsigned char)c) || a_upper((unsigned char)c); }
static WINAPI BOOL tt_IsCharAlphaNumericA(char c) { return tt_IsCharAlphaA(c) || (c >= '0' && c <= '9'); }

/* the W function's UTF-16 result in the caller's ANSI buffer: characters copied, without the NUL */
static int to_ansi(const WCHAR *w, int wl, LPSTR out, int n)
{
    if (!out || n <= 0) return 0;
    int k = tt_utf16_to_utf8(w, wl, out, n - 1);
    if (k < 0) k = 0;
    out[k] = 0;
    return k;
}
static WINAPI int tt_GetKeyNameTextA(LONG lp, LPSTR buf, int n)
{
    WCHAR w[64];
    int k = api<int (WINAPI *)(LONG, LPWSTR, int)>("user32", "GetKeyNameTextW")(lp, w, 64);
    return to_ansi(w, k, buf, n);
}

/* ------------------------------------------------------------------ classes, messages */

#define GCLP_MENUNAME_ (-8)
static WINAPI ULONG_PTR tt_SetClassLongPtrA(HWND h, int idx, LONG_PTR v)
{
    auto w = api<ULONG_PTR (WINAPI *)(HWND, int, LONG_PTR)>("user32", "SetClassLongPtrW");
    if (idx == GCLP_MENUNAME_ && (ULONG_PTR)v >> 16) {   /* a menu name string: kept as UTF-16 */
        tt::U16 s((const char *)v);
        return w(h, idx, (LONG_PTR)s.c_str());
    }
    return w(h, idx, v);
}
static WINAPI DWORD tt_SetClassLongA(HWND h, int idx, LONG v)
{
    if (idx == GCLP_MENUNAME_) return (DWORD)tt_SetClassLongPtrA(h, idx, v);
    return api<DWORD (WINAPI *)(HWND, int, LONG)>("user32", "SetClassLongW")(h, idx, v);
}
static WINAPI BOOL tt_SendNotifyMessageA(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return api<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", "SendNotifyMessageW")(h, m, w, l);
}

/* accelerator tables: ACCEL.key of a character entry (no FVIRTKEY) is an ANSI character */
typedef struct { BYTE fVirt; WORD key; WORD cmd; } ACCEL_;
static WINAPI HANDLE tt_CreateAcceleratorTableA(const ACCEL_ *a, int n)
{
    if (!a || n <= 0) return api<HANDLE (WINAPI *)(const ACCEL_ *, int)>("user32", "CreateAcceleratorTableW")(a, n);
    std::vector<ACCEL_> w(a, a + n);
    for (ACCEL_ &e : w) if (!(e.fVirt & 1 /* FVIRTKEY */)) e.key = (BYTE)e.key;   /* ASCII = UTF-16; high byte ignored */
    return api<HANDLE (WINAPI *)(const ACCEL_ *, int)>("user32", "CreateAcceleratorTableW")(w.data(), n);
}
static WINAPI int tt_CopyAcceleratorTableA(HANDLE h, ACCEL_ *out, int n)
{
    int r = api<int (WINAPI *)(HANDLE, ACCEL_ *, int)>("user32", "CopyAcceleratorTableW")(h, out, n);
    if (out) for (int i = 0; i < r; i++) if (!(out[i].fVirt & 1) && out[i].key > 0x7F) out[i].key = 0;   /* not representable in one ANSI byte */
    return r;
}

/* DDE lParams: WM_DDE_ACK/ADVISE/DATA/POKE carry two UINT_PTRs in a global handle on Win32 */
#define WM_DDE_ACK_ 0x03E4
#define WM_DDE_ADVISE_ 0x03E2
#define WM_DDE_DATA_ 0x03E5
#define WM_DDE_POKE_ 0x03E7
static bool dde_packed(UINT m) { return m == WM_DDE_ACK_ || m == WM_DDE_ADVISE_ || m == WM_DDE_DATA_ || m == WM_DDE_POKE_; }
static WINAPI LPARAM tt_PackDDElParam(UINT m, UINT_PTR lo, UINT_PTR hi)
{
    if (!dde_packed(m)) return (LPARAM)(ULONG_PTR)(((DWORD)hi << 16) | (WORD)lo);
    void *g = api<void *(WINAPI *)(UINT, SIZE_T)>("kernel32", "GlobalAlloc")(0x0042 /* GHND */, 2 * sizeof(UINT_PTR));
    if (!g) return 0;
    UINT_PTR *p = (UINT_PTR *)api<void *(WINAPI *)(void *)>("kernel32", "GlobalLock")(g);
    p[0] = lo; p[1] = hi;
    api<BOOL (WINAPI *)(void *)>("kernel32", "GlobalUnlock")(g);
    return (LPARAM)g;
}
static WINAPI BOOL tt_UnpackDDElParam(UINT m, LPARAM l, UINT_PTR *lo, UINT_PTR *hi)
{
    if (!dde_packed(m)) {
        if (lo) *lo = (WORD)(ULONG_PTR)l;
        if (hi) *hi = (WORD)((ULONG_PTR)l >> 16);
        return TRUE;
    }
    if (!l) { if (lo) *lo = 0; if (hi) *hi = 0; return FALSE; }
    UINT_PTR *p = (UINT_PTR *)api<void *(WINAPI *)(void *)>("kernel32", "GlobalLock")((void *)l);
    if (!p) { if (lo) *lo = 0; if (hi) *hi = 0; return FALSE; }
    if (lo) *lo = p[0];
    if (hi) *hi = p[1];
    api<BOOL (WINAPI *)(void *)>("kernel32", "GlobalUnlock")((void *)l);
    return TRUE;
}
static WINAPI BOOL tt_FreeDDElParam(UINT m, LPARAM l)
{
    if (!dde_packed(m) || !l) return TRUE;
    return api<void *(WINAPI *)(void *)>("kernel32", "GlobalFree")((void *)l) == nullptr;
}
static WINAPI LPARAM tt_ReuseDDElParam(LPARAM l, UINT in, UINT out, UINT_PTR lo, UINT_PTR hi)
{
    if (dde_packed(in) && dde_packed(out) && l) {   /* the same handle, new contents */
        UINT_PTR *p = (UINT_PTR *)api<void *(WINAPI *)(void *)>("kernel32", "GlobalLock")((void *)l);
        if (p) { p[0] = lo; p[1] = hi; api<BOOL (WINAPI *)(void *)>("kernel32", "GlobalUnlock")((void *)l); return l; }
    }
    tt_FreeDDElParam(in, l);
    return tt_PackDDElParam(out, lo, hi);
}

/* context help ids: a window property, as Windows keeps them */
static WINAPI BOOL tt_SetWindowContextHelpId(HWND h, DWORD id)
{
    auto set = api<BOOL (WINAPI *)(HWND, LPCWSTR, HANDLE)>("user32", "SetPropW");
    auto rem = api<HANDLE (WINAPI *)(HWND, LPCWSTR)>("user32", "RemovePropW");
    if (!api<BOOL (WINAPI *)(HWND)>("user32", "IsWindow")(h)) { tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return FALSE; }
    if (!id) { rem(h, (LPCWSTR)u"SysContextHelpId"); return TRUE; }
    return set(h, (LPCWSTR)u"SysContextHelpId", (HANDLE)(ULONG_PTR)id);
}
static WINAPI DWORD tt_GetWindowContextHelpId(HWND h)
{
    return (DWORD)(ULONG_PTR)api<HANDLE (WINAPI *)(HWND, LPCWSTR)>("user32", "GetPropW")(h, (LPCWSTR)u"SysContextHelpId");
}
/* WinHelp: there is no WinHlp32 viewer; HELP_QUIT and friends succeed, opening help fails */
static WINAPI BOOL tt_WinHelpW(HWND h, LPCWSTR file, UINT cmd, ULONG_PTR data)
{
    (void)h; (void)file; (void)data;
    if (cmd == 2 /* HELP_QUIT */) return TRUE;
    tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */);
    return FALSE;
}
static WINAPI BOOL tt_WinHelpA(HWND h, LPCSTR file, UINT cmd, ULONG_PTR data) { (void)file; return tt_WinHelpW(h, nullptr, cmd, data); }

/* ------------------------------------------------------------------ text and state drawing */

static WINAPI LONG tt_TabbedTextOutA(HDC dc, int x, int y, LPCSTR s, int n, int ntabs, const INT *tabs, int origin)
{
    if (!s) return 0;
    tt::U16 w(s, n < 0 ? (int)strlen(s) : n);
    return api<LONG (WINAPI *)(HDC, int, int, LPCWSTR, int, int, const INT *, int)>("user32", "TabbedTextOutW")(dc, x, y, w.c_str(), (int)tt_wcslen(w.c_str()), ntabs, tabs, origin);
}
static WINAPI DWORD tt_GetTabbedTextExtentA(HDC dc, LPCSTR s, int n, int ntabs, const INT *tabs)
{
    if (!s) return 0;
    tt::U16 w(s, n < 0 ? (int)strlen(s) : n);
    return api<DWORD (WINAPI *)(HDC, LPCWSTR, int, int, const INT *)>("user32", "GetTabbedTextExtentW")(dc, w.c_str(), (int)tt_wcslen(w.c_str()), ntabs, tabs);
}

typedef BOOL (WINAPI *graystr_cb)(HDC, LPARAM, int);
typedef BOOL (WINAPI *drawstate_cb)(HDC, LPARAM, WPARAM, int, int);
#define COLOR_GRAYTEXT_ 17
#define COLOR_3DHILIGHT_ 20
#define COLOR_3DSHADOW_ 16
/* text drawn in a colour, transparent background */
static void color_text(HDC dc, int x, int y, LPCWSTR s, int n, DWORD color, bool prefix, int cx, int cy)
{
    auto settc = api<DWORD (WINAPI *)(HDC, DWORD)>("gdi32", "SetTextColor");
    auto setbk = api<int (WINAPI *)(HDC, int)>("gdi32", "SetBkMode");
    DWORD oc = settc(dc, color); int om = setbk(dc, 1 /* TRANSPARENT */);
    if (prefix) {
        RECT r = { x, y, x + (cx ? cx : 0x7FFF), y + (cy ? cy : 0x7FFF) };
        api<int (WINAPI *)(HDC, LPCWSTR, int, RECT *, UINT)>("user32", "DrawTextW")(dc, s, n, &r, 0x100 /* DT_NOCLIP */);
    } else api<BOOL (WINAPI *)(HDC, int, int, LPCWSTR, int)>("gdi32", "TextOutW")(dc, x, y, s, n);
    settc(dc, oc); setbk(dc, om);
}
static DWORD syscolor(int i) { return api<DWORD (WINAPI *)(int)>("user32", "GetSysColor")(i); }
/* GrayString without an output function draws the text in COLOR_GRAYTEXT (the solid gray Windows
 * documents for disabled text); with one, the callback draws (in the given colour context) */
static BOOL gray_string(HDC dc, HBRUSH br, graystr_cb fn, LPARAM data, int n, int x, int y, int cx, int cy, bool wide)
{
    (void)br;
    if (fn) return fn(dc, data, n);
    if (!data) return FALSE;
    std::u16string w;
    if (wide) { const WCHAR *s = (const WCHAR *)data; w.assign((const char16_t *)s, n > 0 ? (size_t)n : tt_wcslen(s)); }
    else { const char *s = (const char *)data; tt::U16 u(s, n > 0 ? n : (int)strlen(s)); w = (const char16_t *)u.c_str(); }
    color_text(dc, x, y, (LPCWSTR)w.c_str(), (int)w.size(), syscolor(COLOR_GRAYTEXT_), false, cx, cy);
    return TRUE;
}
static WINAPI BOOL tt_GrayStringW(HDC dc, HBRUSH br, graystr_cb fn, LPARAM data, int n, int x, int y, int cx, int cy) { return gray_string(dc, br, fn, data, n, x, y, cx, cy, true); }
static WINAPI BOOL tt_GrayStringA(HDC dc, HBRUSH br, graystr_cb fn, LPARAM data, int n, int x, int y, int cx, int cy) { return gray_string(dc, br, fn, data, n, x, y, cx, cy, false); }

/* DrawState: DST_TEXT, DST_PREFIXTEXT, DST_ICON, DST_BITMAP, DST_COMPLEX; DSS_DISABLED embosses
 * (highlight offset by one pixel, then shadow), DSS_UNION/DSS_MONO draw in the brush colour */
#define DST_COMPLEX 0
#define DST_TEXT 1
#define DST_PREFIXTEXT 2
#define DST_ICON 3
#define DST_BITMAP 4
#define DSS_DISABLED 0x20
#define DSS_MONO 0x80
#define DSS_UNION 0x10
#define DSS_HIDEPREFIX 0x200
static BOOL draw_state(HDC dc, HBRUSH br, drawstate_cb fn, LPARAM l, WPARAM wp, int x, int y, int cx, int cy, UINT flags, bool wide)
{
    UINT type = flags & 0xF;
    std::u16string w;
    if (type == DST_TEXT || type == DST_PREFIXTEXT) {
        if (!l) return FALSE;
        int n = (int)wp;
        if (wide) { const WCHAR *s = (const WCHAR *)l; w.assign((const char16_t *)s, n > 0 ? (size_t)n : tt_wcslen(s)); }
        else { const char *s = (const char *)l; tt::U16 u(s, n > 0 ? n : (int)strlen(s)); w = (const char16_t *)u.c_str(); }
        if (!cx || !cy) {   /* the size from the text */
            SIZE sz = {};
            api<BOOL (WINAPI *)(HDC, LPCWSTR, int, SIZE *)>("gdi32", "GetTextExtentPoint32W")(dc, (LPCWSTR)w.c_str(), (int)w.size(), &sz);
            if (!cx) cx = sz.cx;
            if (!cy) cy = sz.cy;
        }
        bool prefix = type == DST_PREFIXTEXT;
        if (flags & DSS_HIDEPREFIX) prefix = true;
        if (flags & DSS_DISABLED) {
            color_text(dc, x + 1, y + 1, (LPCWSTR)w.c_str(), (int)w.size(), syscolor(COLOR_3DHILIGHT_), prefix, cx, cy);
            color_text(dc, x, y, (LPCWSTR)w.c_str(), (int)w.size(), syscolor(COLOR_3DSHADOW_), prefix, cx, cy);
            return TRUE;
        }
        DWORD color = api<DWORD (WINAPI *)(HDC)>("gdi32", "GetTextColor")(dc);
        if ((flags & (DSS_UNION | DSS_MONO)) && br) {
            struct { UINT style; DWORD color; ULONG_PTR hatch; } lb = {};
            if (api<int (WINAPI *)(HANDLE, int, void *)>("gdi32", "GetObjectW")(br, sizeof lb, &lb)) color = lb.color;
        }
        color_text(dc, x, y, (LPCWSTR)w.c_str(), (int)w.size(), color, prefix, cx, cy);
        return TRUE;
    }
    if (type == DST_ICON) {
        return api<BOOL (WINAPI *)(HDC, int, int, HANDLE, int, int, UINT, HBRUSH, UINT)>("user32", "DrawIconEx")(dc, x, y, (HANDLE)l, cx, cy, 0, nullptr, 3 /* DI_NORMAL */);
    }
    if (type == DST_BITMAP) {
        HDC mem = api<HDC (WINAPI *)(HDC)>("gdi32", "CreateCompatibleDC")(dc);
        if (!mem) return FALSE;
        HANDLE old = api<HANDLE (WINAPI *)(HDC, HANDLE)>("gdi32", "SelectObject")(mem, (HANDLE)l);
        if (!cx || !cy) {
            struct { LONG type, w, h, wb; WORD planes, bpp; void *bits; } bm = {};
            if (api<int (WINAPI *)(HANDLE, int, void *)>("gdi32", "GetObjectW")((HANDLE)l, sizeof bm, &bm)) { if (!cx) cx = bm.w; if (!cy) cy = bm.h; }
        }
        BOOL r = api<BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, DWORD)>("gdi32", "BitBlt")(dc, x, y, cx, cy, mem, 0, 0, 0x00CC0020 /* SRCCOPY */);
        api<HANDLE (WINAPI *)(HDC, HANDLE)>("gdi32", "SelectObject")(mem, old);
        api<BOOL (WINAPI *)(HDC)>("gdi32", "DeleteDC")(mem);
        return r;
    }
    if (type == DST_COMPLEX) {
        if (!fn) return FALSE;
        auto save = api<int (WINAPI *)(HDC)>("gdi32", "SaveDC"); auto restore = api<BOOL (WINAPI *)(HDC, int)>("gdi32", "RestoreDC");
        auto org = api<BOOL (WINAPI *)(HDC, int, int, POINT *)>("gdi32", "OffsetViewportOrgEx");
        int s = save(dc);
        org(dc, x, y, nullptr);   /* the callback draws at 0,0 */
        BOOL r = fn(dc, l, wp, cx, cy);
        restore(dc, s);
        return r;
    }
    return FALSE;
}
static WINAPI BOOL tt_DrawStateW(HDC dc, HBRUSH br, drawstate_cb fn, LPARAM l, WPARAM wp, int x, int y, int cx, int cy, UINT f) { return draw_state(dc, br, fn, l, wp, x, y, cx, cy, f, true); }
static WINAPI BOOL tt_DrawStateA(HDC dc, HBRUSH br, drawstate_cb fn, LPARAM l, WPARAM wp, int x, int y, int cx, int cy, UINT f) { return draw_state(dc, br, fn, l, wp, x, y, cx, cy, f, false); }

/* ------------------------------------------------------------------ kernel32, advapi32 */

/* global memory is always fixed here: no lock count, never discarded */
static WINAPI UINT tt_GlobalFlags(HANDLE h)
{
    if (!h) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return 0x8000; /* GMEM_INVALID_HANDLE */ }
    return 0;
}
static WINAPI UINT tt_LocalFlags(HANDLE h) { if (!h) { tt_set_last_error(6); return 0x8000; /* LMEM_INVALID_HANDLE */ } return 0; }
static WINAPI DWORD tt_GetShortPathNameA(LPCSTR s, LPSTR d, DWORD n)
{
    if (!s) { tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */); return 0; }
    tt::U16 w(s);
    DWORD need = api<DWORD (WINAPI *)(LPCWSTR, LPWSTR, DWORD)>("kernel32", "GetShortPathNameW")(w.c_str(), nullptr, 0);
    if (!need) return 0;
    std::vector<WCHAR> b(need + 1);
    DWORD k = api<DWORD (WINAPI *)(LPCWSTR, LPWSTR, DWORD)>("kernel32", "GetShortPathNameW")(w.c_str(), b.data(), need + 1);
    if (!k) return 0;
    int al = tt_utf16_to_utf8(b.data(), (int)k, nullptr, 0);
    if (!d || (DWORD)al >= n) return (DWORD)al + 1;
    to_ansi(b.data(), (int)k, d, (int)n);
    return (DWORD)al;
}
static WINAPI LONG tt_RegSetValueA(HANDLE k, LPCSTR sub, DWORD type, LPCSTR data, DWORD len)
{
    (void)len;
    if (type != 1 /* REG_SZ */ || !data) return 87;   /* ERROR_INVALID_PARAMETER */
    tt::U16 s(sub ? sub : ""), d(data);
    return api<LONG (WINAPI *)(HANDLE, LPCWSTR, DWORD, LPCWSTR, DWORD)>("advapi32", "RegSetValueW")(k, sub ? s.c_str() : nullptr, type, d.c_str(), 0);
}

/* ------------------------------------------------------------------ shell32, shlwapi, uxtheme */

typedef struct { HANDLE hIcon; int iIcon; DWORD dwAttributes; WCHAR szDisplayName[260]; WCHAR szTypeName[80]; } SHFILEINFOW_;
typedef struct { HANDLE hIcon; int iIcon; DWORD dwAttributes; char szDisplayName[260]; char szTypeName[80]; } SHFILEINFOA_;
#define SHGFI_PIDL_ 0x8
static WINAPI DWORD_PTR tt_SHGetFileInfoA(LPCSTR path, DWORD attrs, SHFILEINFOA_ *info, UINT n, UINT flags)
{
    SHFILEINFOW_ w = {};
    if (info && n >= sizeof *info) w.dwAttributes = info->dwAttributes;
    tt::U16 p((flags & SHGFI_PIDL_) || !path ? "" : path);
    LPCWSTR wp = (flags & SHGFI_PIDL_) ? (LPCWSTR)path : path ? p.c_str() : nullptr;
    DWORD_PTR r = api<DWORD_PTR (WINAPI *)(LPCWSTR, DWORD, SHFILEINFOW_ *, UINT, UINT)>("shell32", "SHGetFileInfoW")(wp, attrs, info ? &w : nullptr, info ? sizeof w : 0, flags);
    if (info && n >= sizeof *info) {
        info->hIcon = w.hIcon; info->iIcon = w.iIcon; info->dwAttributes = w.dwAttributes;
        to_ansi(w.szDisplayName, -1, info->szDisplayName, sizeof info->szDisplayName);
        to_ansi(w.szTypeName, -1, info->szTypeName, sizeof info->szTypeName);
    }
    return r;
}
/* the recent-documents list is not kept */
static WINAPI void tt_SHAddToRecentDocs(UINT flags, const void *pv) { (void)flags; (void)pv; }
static WINAPI LPSTR tt_StrFormatKBSizeA(LONGLONG v, LPSTR buf, UINT cap)
{
    if (!buf || !cap) return nullptr;
    WCHAR w[64];
    if (!api<WCHAR *(WINAPI *)(LONGLONG, WCHAR *, UINT)>("shlwapi", "StrFormatKBSizeW")(v, w, 64)) return nullptr;
    int need = tt_utf16_to_utf8(w, -1, nullptr, 0);
    if (need > (int)cap) return nullptr;
    to_ansi(w, -1, buf, (int)cap);
    return buf;
}
/* no visual styles: the theme colour is the system colour */
static WINAPI DWORD tt_GetThemeSysColor(HANDLE theme, int i) { (void)theme; return syscolor(i); }

/* ------------------------------------------------------------------ winspool: no printers */

#define ERROR_INVALID_PRINTER_NAME_ 1801
static WINAPI BOOL tt_OpenPrinterW(LPWSTR name, HANDLE *h, void *def) { (void)name; (void)def; if (h) *h = nullptr; tt_set_last_error(ERROR_INVALID_PRINTER_NAME_); return FALSE; }
static WINAPI BOOL tt_OpenPrinterA(LPSTR name, HANDLE *h, void *def) { (void)name; return tt_OpenPrinterW(nullptr, h, def); }
static WINAPI BOOL tt_ClosePrinter(HANDLE h) { (void)h; tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
static WINAPI LONG tt_DocumentPropertiesW(HWND w, HANDLE h, LPWSTR name, void *out, void *in, DWORD mode) { (void)w; (void)h; (void)name; (void)out; (void)in; (void)mode; tt_set_last_error(6); return -1; }
static WINAPI LONG tt_DocumentPropertiesA(HWND w, HANDLE h, LPSTR name, void *out, void *in, DWORD mode) { (void)name; return tt_DocumentPropertiesW(w, h, nullptr, out, in, mode); }

TT_EXPORTS("user32", ansi_compat_user,
    TT_X(CharUpperBuffA), TT_X(CharLowerBuffA), TT_X(IsCharLowerA), TT_X(IsCharUpperA), TT_X(IsCharAlphaA), TT_X(IsCharAlphaNumericA),
    TT_X(GetKeyNameTextA), TT_X(SetClassLongPtrA), TT_X(SetClassLongA), TT_X(SendNotifyMessageA),
    TT_X(CreateAcceleratorTableA), TT_X(CopyAcceleratorTableA), TT_X(PackDDElParam), TT_X(UnpackDDElParam), TT_X(FreeDDElParam),
    TT_X(ReuseDDElParam), TT_X(SetWindowContextHelpId), TT_X(GetWindowContextHelpId), TT_X(WinHelpW), TT_X(WinHelpA),
    TT_X(TabbedTextOutA), TT_X(GetTabbedTextExtentA), TT_X(GrayStringW), TT_X(GrayStringA), TT_X(DrawStateW), TT_X(DrawStateA))
TT_EXPORTS("kernel32", ansi_compat_k32, TT_X(GlobalFlags), TT_X(LocalFlags), TT_X(GetShortPathNameA))
TT_EXPORTS("advapi32", ansi_compat_adv, TT_X(RegSetValueA))
TT_EXPORTS("shell32", ansi_compat_shell, TT_X(SHGetFileInfoA), TT_X(SHAddToRecentDocs))
TT_EXPORTS("shlwapi", ansi_compat_shlwapi, TT_X(StrFormatKBSizeA))
TT_EXPORTS("uxtheme", ansi_compat_uxtheme, TT_X(GetThemeSysColor))
TT_EXPORTS("winspool.drv", ansi_compat_winspool, TT_X(OpenPrinterW), TT_X(OpenPrinterA), TT_X(ClosePrinter), TT_X(DocumentPropertiesW), TT_X(DocumentPropertiesA))
