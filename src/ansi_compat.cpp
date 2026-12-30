/*
 * ANSI entry points and small Win32 pieces that MFC programs import (4Classic's TClient left
 * these as unresolved import stubs): user32 character tests and case mapping, GetKeyNameTextA,
 * accelerator tables, tabbed text, DDE lParam packing,
 * context help ids, GrayString, DrawState, WinHelp; kernel32
 * GetShortPathNameA; shell32 SHGetFileInfoA, SHAddToRecentDocs; shlwapi
 * StrFormatKBSizeA; uxtheme GetThemeSysColor. (winspool: src/winspool.cpp.)
 *
 * Character functions use the ANSI code page (GetACP, codepage.cpp); with UTF-8 they act on ASCII
 * and leave the bytes of multi-byte sequences alone.
 */
#include "titania.h"
#include "util/k32_alloc.h"
#include "util/guest_probe.h"
#include "util/code_ptr.h"
#include "util/fd_io.h"
#include "util/open_eintr.h"
#include "util/str_conv.h"
#include "util/unwind_undo.h"
#include "user.h"
#include "lnk.h"
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string>
#include <vector>

template <class F> static F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

/* ------------------------------------------------------------------ characters */

/* the ANSI code page's characters (codepage.cpp): its case pairs and the classes of the Unicode
 * characters its bytes decode to */
static WINAPI DWORD tt_CharUpperBuffA(LPSTR s, DWORD n)
{
    if (!s) return 0;
    tt_acp_case(s, n, true);
    return n;
}
static WINAPI DWORD tt_CharLowerBuffA(LPSTR s, DWORD n)
{
    if (!s) return 0;
    tt_acp_case(s, n, false);
    return n;
}
static WINAPI BOOL tt_IsCharLowerA(char c) { return (tt_acp_class((unsigned char)c) & 4) != 0; }
static WINAPI BOOL tt_IsCharUpperA(char c) { return (tt_acp_class((unsigned char)c) & 2) != 0; }
static WINAPI BOOL tt_IsCharAlphaA(char c) { return (tt_acp_class((unsigned char)c) & 1) != 0; }
static WINAPI BOOL tt_IsCharAlphaNumericA(char c) { return (tt_acp_class((unsigned char)c) & 9) != 0; }

/* the W function's UTF-16 result in the caller's ANSI buffer: characters copied, without the NUL */
static int to_ansi(const WCHAR *w, int wl, LPSTR out, int n)
{
    if (!out || n <= 0) return 0;
    int k = tt_utf16_to_acp(w, wl, out, n - 1);
    if (k < 0) k = 0;
    out[k] = 0;
    return k;
}
static WINAPI int tt_GetKeyNameTextA(LONG lp, LPSTR buf, int n)
{
    if (!buf || n < 0) return 0;
    NTSTATUS pst = 0;
    if (n == 0) {
        if (!tt_probe_write_range(buf, 1, &pst)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        buf[0] = 0;
        return 0;
    }
    struct KeyBuf { WCHAR w[64]; };
    tt::GuestScratch<KeyBuf> w;
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    int k = api<int (WINAPI *)(LONG, LPWSTR, int)>("user32", "GetKeyNameTextW")(lp, w->w, 64);
    if (k < 0) k = 0;
    if (k > 63) k = 63;
    while (k > 0 && tt_utf16_to_acp(w->w, k, nullptr, 0) > n - 1) k--;
    char tmp[256];
    int copy = k > 0 ? tt_utf16_to_acp(w->w, k, tmp, (int)sizeof(tmp)) : 0;
    if (copy < 0) copy = 0;
    if (copy > n - 1) copy = n - 1;
    if (!tt_probe_write_range(buf, (size_t)copy + 1, &pst)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (copy > 0) memcpy(buf, tmp, (size_t)copy);
    buf[copy] = 0;
    return copy;
}

/* ------------------------------------------------------------------ classes, messages */

/* accelerator tables: ACCEL.key of a character entry (no FVIRTKEY) is an ANSI character */
typedef struct { BYTE fVirt; WORD key; WORD cmd; } ACCEL_;
static WINAPI HANDLE tt_CreateAcceleratorTableA(const ACCEL_ *a, int n)
{
    if (!a || n <= 0 || n > 32767) return api<HANDLE (WINAPI *)(const ACCEL_ *, int)>("user32", "CreateAcceleratorTableW")(a, n);
    if (!tt_mem_readable(a, (size_t)n * sizeof(ACCEL_))) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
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

/* DDE lParams: WM_DDE_ACK/ADVISE/DATA/POKE carry two UINT_PTRs in a global handle on Win32;
 * WM_DDE_EXECUTE passes hi directly as the lParam (lo is unused/0). */
#define WM_DDE_ACK_ 0x03E4
#define WM_DDE_ADVISE_ 0x03E2
#define WM_DDE_DATA_ 0x03E5
#define WM_DDE_POKE_ 0x03E7
#define WM_DDE_EXECUTE_ 0x03E8
static bool dde_packed(UINT m) { return m == WM_DDE_ACK_ || m == WM_DDE_ADVISE_ || m == WM_DDE_DATA_ || m == WM_DDE_POKE_; }
static WINAPI LPARAM tt_PackDDElParam(UINT m, UINT_PTR lo, UINT_PTR hi)
{
    if (m == WM_DDE_EXECUTE_) return (LPARAM)hi;
    if (!dde_packed(m)) return (LPARAM)(int32_t)(((DWORD)hi << 16) | (WORD)lo);
    void *g = tt_GlobalAlloc(0x0042 /* GHND */, 2 * sizeof(UINT_PTR));
    if (!g) return 0;
    UINT_PTR *p = (UINT_PTR *)tt_GlobalLock(g);
    if (!p) { tt_GlobalFree(g); return 0; }
    p[0] = lo; p[1] = hi;
    /* Windows leaves the packed HGLOBAL locked once (FreeDDElParam releases it) */
    return (LPARAM)g;
}
static WINAPI BOOL tt_UnpackDDElParam(UINT m, LPARAM l, UINT_PTR *lo, UINT_PTR *hi)
{
    if ((lo && !tt_mem_writable(lo, sizeof(*lo))) || (hi && !tt_mem_writable(hi, sizeof(*hi)))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (m == WM_DDE_EXECUTE_) {
        if (lo) *lo = 0;
        if (hi) *hi = (UINT_PTR)l;
        return TRUE;
    }
    if (!dde_packed(m)) {
        if (lo) *lo = (WORD)(ULONG_PTR)l;
        if (hi) *hi = (WORD)((ULONG_PTR)l >> 16);
        return TRUE;
    }
    if (!l) { if (lo) *lo = 0; if (hi) *hi = 0; return FALSE; }
    SIZE_T sz = tt_GlobalSize((void *)l);
    if (sz < 2 * sizeof(UINT_PTR)) { if (lo) *lo = 0; if (hi) *hi = 0; return FALSE; }
    UINT_PTR *p = (UINT_PTR *)tt_GlobalLock((void *)l);
    if (!p) { if (lo) *lo = 0; if (hi) *hi = 0; return FALSE; }
    if (lo) *lo = p[0];
    if (hi) *hi = p[1];
    tt_GlobalUnlock((void *)l);
    return TRUE;
}
static WINAPI BOOL tt_FreeDDElParam(UINT m, LPARAM l)
{
    if (!dde_packed(m) || !l) return TRUE;
    return tt_GlobalFree((void *)l) == nullptr;
}
static WINAPI LPARAM tt_ReuseDDElParam(LPARAM l, UINT in, UINT out, UINT_PTR lo, UINT_PTR hi)
{
    if (dde_packed(in) && dde_packed(out) && l) {   /* the same handle, new contents */
        SIZE_T sz = tt_GlobalSize((void *)l);
        if (sz >= 2 * sizeof(UINT_PTR)) {
            UINT_PTR *p = (UINT_PTR *)tt_GlobalLock((void *)l);
            if (p) { p[0] = lo; p[1] = hi; tt_GlobalUnlock((void *)l); return l; }
        }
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
    int slen = n;
    if (slen < 0) {
        size_t l = 0;
        if (!tt_safe_cstrnlen(s, SIZE_MAX, &l) || l > (size_t)INT_MAX) return 0;
        slen = (int)l;
    } else if (slen > 0 && !tt_mem_readable(s, (size_t)slen)) {
        return 0;
    }
    std::string snap;
    if (slen > 0) {
        if (!tt::try_str_reset_resize(snap, (size_t)slen) || !tt_probe_peek_copy(&snap[0], s, (size_t)slen)) return 0;
    }
    std::u16string w;
    if (!snap.empty() && !tt_acp_to_u16(snap, w)) return 0;
    if (w.size() > (size_t)INT_MAX) return 0;
    return api<LONG (WINAPI *)(HDC, int, int, LPCWSTR, int, int, const INT *, int)>("user32", "TabbedTextOutW")(dc, x, y, (LPCWSTR)w.c_str(), (int)w.size(), ntabs, tabs, origin);
}
static WINAPI DWORD tt_GetTabbedTextExtentA(HDC dc, LPCSTR s, int n, int ntabs, const INT *tabs)
{
    if (!s) return 0;
    int slen = n;
    if (slen < 0) {
        size_t l = 0;
        if (!tt_safe_cstrnlen(s, SIZE_MAX, &l) || l > (size_t)INT_MAX) return 0;
        slen = (int)l;
    } else if (slen > 0 && !tt_mem_readable(s, (size_t)slen)) {
        return 0;
    }
    std::string snap;
    if (slen > 0) {
        if (!tt::try_str_reset_resize(snap, (size_t)slen) || !tt_probe_peek_copy(&snap[0], s, (size_t)slen)) return 0;
    }
    std::u16string w;
    if (!snap.empty() && !tt_acp_to_u16(snap, w)) return 0;
    if (w.size() > (size_t)INT_MAX) return 0;
    return api<DWORD (WINAPI *)(HDC, LPCWSTR, int, int, const INT *)>("user32", "GetTabbedTextExtentW")(dc, (LPCWSTR)w.c_str(), (int)w.size(), ntabs, tabs);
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
    if (!dc || !api<DWORD (WINAPI *)(HANDLE)>("gdi32", "GetObjectType")((HANDLE)dc)) return FALSE;
    if (fn) {
        if (!tt_code_callable((const void *)fn)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt::AppCall app;
        return fn(dc, data, n);
    }
    if (!data) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* a string it cannot read is the program's access violation (sweep112, GrayStringW) */
    auto unreadable = [data] { tt_raise_av(false, (const void *)data); return FALSE; };
    std::u16string w;
    if (wide) {
        const WCHAR *s = (const WCHAR *)data;
        size_t len = 0;
        if (n > 0) {
            size_t cb = 0;
            if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &cb) || !tt_mem_readable(s, cb)) return unreadable();
            len = (size_t)n;
        } else if (!tt_safe_wcsnlen(s, (size_t)INT_MAX, &len)) return unreadable();
        else if (len >= (size_t)INT_MAX) return FALSE;
        if (len) {
            if (!tt::try_str_reset_resize(w, len)) return FALSE;
            if (!tt_probe_peek_copy(&w[0], s, len * sizeof(WCHAR))) return unreadable();
        }
    } else {
        const char *s = (const char *)data;
        size_t len = 0;
        if (n > 0) { if (!tt_mem_readable(s, (size_t)n)) return unreadable(); len = (size_t)n; }
        else if (!tt_safe_strnlen(s, 1, (size_t)INT_MAX, &len)) return n ? unreadable() : FALSE;   /* length 0 is lstrlenA's: 0 for a bad pointer (own-tests run5, wave_890) */
        else if (len >= (size_t)INT_MAX) return FALSE;
        if (len) {
            std::string a;
            if (!tt::try_str_reset_resize(a, len)) return FALSE;
            if (!tt_probe_peek_copy(&a[0], s, len)) return unreadable();
            if (!tt_acp_to_u16(a, w)) return FALSE;
        }
    }
    if (w.size() > (size_t)INT_MAX) return FALSE;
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
#define DSS_DEFAULT 0x40
#define DSS_HIDEPREFIX 0x200
/* An image in a DSS_UNION/DISABLED/DEFAULT/MONO state, as Windows draws it: `jam` draws the image at 0,0 onto a white
 * 1-bpp cx x cy mask, DSS_UNION ORs a 55AA dither into it, and the mask's black pixels are painted with a brush
 * (PSDPxax): DSS_DISABLED COLOR_3DHILIGHT one pixel down-right then COLOR_3DSHADOW, DSS_DEFAULT a COLOR_3DSHADOW
 * shadow then the brush, else the brush (black when NULL). Reproduces the live Win11 DST_BITMAP canvases. */
template <class Jam> static BOOL draw_state_masked(HDC dc, HBRUSH br, int x, int y, int cx, int cy, UINT flags, Jam jam)
{
    auto cbm = api<HANDLE (WINAPI *)(int, int, UINT, UINT, const void *)>("gdi32", "CreateBitmap");
    auto sel = api<HANDLE (WINAPI *)(HDC, HANDLE)>("gdi32", "SelectObject");
    auto del = api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteObject");
    auto patblt = api<BOOL (WINAPI *)(HDC, int, int, int, int, DWORD)>("gdi32", "PatBlt");
    auto blt = api<BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, DWORD)>("gdi32", "BitBlt");
    auto sysbr = api<HANDLE (WINAPI *)(int)>("user32", "GetSysColorBrush");
    if (cx <= 0 || cy <= 0) return FALSE;   /* CreateBitmap(0, 0) would hand out the stock 1x1 bitmap */
    HANDLE mask = cbm(cx, cy, 1, 1, nullptr);
    HDC mdc = mask ? api<HDC (WINAPI *)(HDC)>("gdi32", "CreateCompatibleDC")(dc) : nullptr;
    BOOL ok = FALSE;
    if (mdc) {
        HANDLE om = sel(mdc, mask);
        struct MaskGuard {
            HDC mdc;
            HANDLE om;
            HANDLE mask;
            HANDLE (WINAPI *sel)(HDC, HANDLE);
            BOOL (WINAPI *del_dc)(HDC);
            BOOL (WINAPI *del)(HANDLE);
        };
        auto del_dc = api<BOOL (WINAPI *)(HDC)>("gdi32", "DeleteDC");
        auto *mg = (MaskGuard *)malloc(sizeof(MaskGuard));
        if (!mg) {
            if (om) sel(mdc, om);
            del_dc(mdc);
            del(mask);
            return FALSE;
        }
        *mg = { mdc, om, mask, sel, del_dc, del };
        auto cleanup_mask = [](void *p) {
            auto *g = (MaskGuard *)p;
            HDC m = g->mdc; HANDLE oldm = g->om; HANDLE mk = g->mask;
            auto sfn = g->sel; auto ddc = g->del_dc; auto dob = g->del;
            free(g);
            if (oldm) sfn(m, oldm);
            ddc(m);
            dob(mk);
        };
        tt::UnwindUndo undo(mg, cleanup_mask);
        ok = om && patblt(mdc, 0, 0, cx, cy, 0x00FF0062 /* WHITENESS */) && jam(mdc);
        if (ok && (flags & DSS_UNION)) {
            static const WORD k55aa[8] = { 0x5555, 0xAAAA, 0x5555, 0xAAAA, 0x5555, 0xAAAA, 0x5555, 0xAAAA };
            HANDLE pat = cbm(8, 8, 1, 1, k55aa);
            HANDLE pb = pat ? api<HANDLE (WINAPI *)(HANDLE)>("gdi32", "CreatePatternBrush")(pat) : nullptr;
            HANDLE ob = pb ? sel(mdc, pb) : nullptr;
            ok = ob && patblt(mdc, 0, 0, cx, cy, 0x00FA0089 /* DPo */);
            if (ob) sel(mdc, ob);
            if (pb) del(pb);
            if (pat) del(pat);
        }
        if (ok) {
            auto settc = api<DWORD (WINAPI *)(HDC, DWORD)>("gdi32", "SetTextColor");
            auto setbk = api<DWORD (WINAPI *)(HDC, DWORD)>("gdi32", "SetBkColor");
            DWORD otc = settc(dc, 0), obk = setbk(dc, 0xFFFFFF);   /* mask black = brush, white = dest kept */
            auto paint = [&](HANDLE b, int px, int py) {
                HANDLE ob = sel(dc, b);
                BOOL r = blt(dc, px, py, cx, cy, mdc, 0, 0, 0x00B8074A /* PSDPxax */);
                if (ob) sel(dc, ob);
                return r;
            };
            if (flags & (DSS_DISABLED | DSS_DEFAULT)) ok = paint(sysbr((flags & DSS_DISABLED) ? COLOR_3DHILIGHT_ : COLOR_3DSHADOW_), x + 1, y + 1);
            HANDLE fill = (flags & DSS_DISABLED) ? sysbr(COLOR_3DSHADOW_)
                        : br ? (HANDLE)br : api<HANDLE (WINAPI *)(int)>("gdi32", "GetStockObject")(4 /* BLACK_BRUSH */);
            if (ok) ok = paint(fill, x, y);
            settc(dc, otc); setbk(dc, obk);
        }
        undo.end();
        cleanup_mask(mg);
        return ok;
    }
    if (mask) del(mask);
    return ok;
}
static BOOL draw_state(HDC dc, HBRUSH br, drawstate_cb fn, LPARAM l, WPARAM wp, int x, int y, int cx, int cy, UINT flags, bool wide)
{
    UINT type = flags & 0xF;
    if (type > DST_BITMAP) return FALSE;
    std::u16string w;
    if (type == DST_TEXT || type == DST_PREFIXTEXT) {
        if (!dc || !api<DWORD (WINAPI *)(HANDLE)>("gdi32", "GetObjectType")((HANDLE)dc)) {
            tt_set_last_error(6 /* ERROR_INVALID_HANDLE */);
            return FALSE;
        }
        if (!l) return FALSE;
        int n = (int)wp;
        if (wide) {
            const WCHAR *s = (const WCHAR *)l;
            size_t len = 0, cb = 0;
            if (n > 0) {
                NTSTATUS pst = 0;
                if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &cb) || !tt_probe_read_range(s, cb, &pst)) return FALSE;
                len = (size_t)n;
            } else {
                if (!tt_safe_cwcsnlen(s, SIZE_MAX / sizeof(WCHAR), &len) || len > (size_t)INT_MAX) return FALSE;
                if (!tt::checked_mul(len, sizeof(WCHAR), &cb)) return FALSE;
            }
            if (len) {
                if (!tt::try_str_reset_resize(w, len) || !tt_probe_peek_copy(&w[0], s, cb)) return FALSE;
            }
        } else {
            const char *s = (const char *)l;
            size_t len = 0;
            if (n > 0) { NTSTATUS pst = 0; if (!tt_probe_read_range(s, (size_t)n, &pst)) return FALSE; len = (size_t)n; }
            else if (!tt_safe_cstrnlen(s, SIZE_MAX, &len) || len > (size_t)INT_MAX) return FALSE;
            if (len) {
                std::string a;
                if (!tt::try_str_reset_resize(a, len) || !tt_probe_peek_copy(&a[0], s, len)) return FALSE;
                if (!tt_acp_to_u16(a, w)) return FALSE;
            }
        }
        if (w.size() > (size_t)INT_MAX) return FALSE;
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
    bool normal = !(flags & (DSS_UNION | DSS_DISABLED | DSS_DEFAULT | DSS_MONO));
    if (type == DST_ICON) {
        /* TRUE whatever happens, NULL/invalid icon or DC too (Win11 26100). DSS_NORMAL draws at the icon's own size:
         * cx/cy only size the state mask (Windows, Wine cursoricon.c tests). */
        auto die = api<BOOL (WINAPI *)(HDC, int, int, HANDLE, int, int, UINT, HBRUSH, UINT)>("user32", "DrawIconEx");
        if (normal) { die(dc, x, y, (HANDLE)l, 0, 0, 0, nullptr, 3 /* DI_NORMAL */); return TRUE; }
        if (!cx || !cy) {
            struct { BOOL icon; DWORD hx, hy; HANDLE mask, color; } ii = {};
            struct { LONG type, w, h, wb; WORD planes, bpp; void *bits; } bm = {};
            if (l && api<BOOL (WINAPI *)(HANDLE, void *)>("user32", "GetIconInfo")((HANDLE)l, &ii)) {
                auto gob = api<int (WINAPI *)(HANDLE, int, void *)>("gdi32", "GetObjectW");
                auto del = api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteObject");
                if (gob(ii.color ? ii.color : ii.mask, sizeof bm, &bm) && !ii.color) bm.h /= 2;   /* AND over XOR */
                if (ii.mask) del(ii.mask);
                if (ii.color) del(ii.color);
            }
            if (!cx) cx = bm.w;
            if (!cy) cy = bm.h;
        }
        draw_state_masked(dc, br, x, y, cx, cy, flags, [&](HDC m) { return die(m, 0, 0, (HANDLE)l, 0, 0, 0, nullptr, 3); });   /* no icon drawn: no state blit */
        return TRUE;
    }
    if (type == DST_BITMAP) {
        if (!cx || !cy) {
            struct { LONG type, w, h, wb; WORD planes, bpp; void *bits; } bm = {};
            if (api<int (WINAPI *)(HANDLE, int, void *)>("gdi32", "GetObjectW")((HANDLE)l, sizeof bm, &bm)) { if (!cx) cx = bm.w; if (!cy) cy = bm.h; }
        }
        auto jam = [&](HDC to, int px, int py) {
            HDC mem = api<HDC (WINAPI *)(HDC)>("gdi32", "CreateCompatibleDC")(dc);
            if (!mem) return FALSE;
            HANDLE old = api<HANDLE (WINAPI *)(HDC, HANDLE)>("gdi32", "SelectObject")(mem, (HANDLE)l);
            if (!old) {   /* NULL/invalid/already selected: no stock 1x1 blit */
                api<BOOL (WINAPI *)(HDC)>("gdi32", "DeleteDC")(mem);
                return FALSE;
            }
            BOOL r = api<BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, DWORD)>("gdi32", "BitBlt")(to, px, py, cx, cy, mem, 0, 0, 0x00CC0020 /* SRCCOPY */);
            api<HANDLE (WINAPI *)(HDC, HANDLE)>("gdi32", "SelectObject")(mem, old);
            api<BOOL (WINAPI *)(HDC)>("gdi32", "DeleteDC")(mem);
            return r;
        };
        return normal ? jam(dc, x, y) : draw_state_masked(dc, br, x, y, cx, cy, flags, [&](HDC m) { return jam(m, 0, 0); });
    }
    if (type == DST_COMPLEX) {
        if (!cx && !cy) return TRUE;
        if (!fn) return FALSE;
        if (!tt_code_callable((const void *)fn)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!dc || !api<DWORD (WINAPI *)(HANDLE)>("gdi32", "GetObjectType")((HANDLE)dc)) {
            tt_set_last_error(6 /* ERROR_INVALID_HANDLE */);
            return FALSE;
        }
        if (!normal) return draw_state_masked(dc, br, x, y, cx, cy, flags, [&](HDC m) { tt::AppCall app; return fn(m, l, wp, cx, cy); });
        auto save = api<int (WINAPI *)(HDC)>("gdi32", "SaveDC"); auto restore = api<BOOL (WINAPI *)(HDC, int)>("gdi32", "RestoreDC");
        auto org = api<BOOL (WINAPI *)(HDC, int, int, POINT *)>("gdi32", "OffsetViewportOrgEx");
        struct DcGuard { HDC dc; int s; BOOL (WINAPI *restore)(HDC, int); };
        auto *dg = (DcGuard *)malloc(sizeof(DcGuard));
        if (!dg) return FALSE;
        int s = save(dc);
        *dg = { dc, s, restore };
        auto cleanup_dc = [](void *p) {
            auto *g = (DcGuard *)p;
            HDC d = g->dc; int sv = g->s; auto rfn = g->restore;
            free(g);
            if (sv) rfn(d, sv);
        };
        tt::UnwindUndo undo(dg, cleanup_dc);
        org(dc, x, y, nullptr);   /* the callback draws at 0,0 */
        BOOL r;
        { tt::AppCall app; r = fn(dc, l, wp, cx, cy); }
        undo.end();
        cleanup_dc(dg);
        return r;
    }
    return FALSE;
}
static WINAPI BOOL tt_DrawStateW(HDC dc, HBRUSH br, drawstate_cb fn, LPARAM l, WPARAM wp, int x, int y, int cx, int cy, UINT f) { return draw_state(dc, br, fn, l, wp, x, y, cx, cy, f, true); }
static WINAPI BOOL tt_DrawStateA(HDC dc, HBRUSH br, drawstate_cb fn, LPARAM l, WPARAM wp, int x, int y, int cx, int cy, UINT f) { return draw_state(dc, br, fn, l, wp, x, y, cx, cy, f, false); }

/* ------------------------------------------------------------------ kernel32, advapi32 */

static WINAPI DWORD tt_GetShortPathNameA(LPCSTR s, LPSTR d, DWORD n)
{
    std::string src;
    if (!s || !tt_read_guest_astr(s, src, 32768)) { tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */); return 0; }
    tt::A16 w(src.c_str());
    auto pW = api<DWORD (WINAPI *)(LPCWSTR, LPWSTR, DWORD)>("kernel32", "GetShortPathNameW");
    DWORD need = pW(w.c_str(), nullptr, 0);
    if (!need) return 0;
    WCHAR *b = nullptr;
    size_t b_cap = 0;
    DWORD k = 0;
    for (int attempt = 0; attempt < 4; attempt++) {
        if (need >= (DWORD)INT_MAX) { free(b); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        size_t want = (size_t)need + 1u, bytes = 0;
        if (!tt::checked_mul(want, sizeof(WCHAR), &bytes)) { free(b); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        if (want > b_cap) {
            WCHAR *nb = (WCHAR *)malloc(bytes);
            if (!nb) { free(b); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            free(b);
            b = nb;
            b_cap = want;
        }
        k = pW(w.c_str(), b, (DWORD)want);
        if (!k) { free(b); return 0; }
        if (k < b_cap) break;
        need = k;
    }
    if (!b || k >= b_cap) { free(b); return 0; }
    int al = tt_utf16_to_acp(b, (int)k, nullptr, 0);
    if (al < 0) { free(b); return 0; }
    if (!d || (DWORD)al >= n) { free(b); return (DWORD)al + 1; }
    if (!tt_mem_writable(d, (size_t)al + 1)) { free(b); tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    to_ansi(b, (int)k, d, al + 1);
    free(b);
    return (DWORD)al;
}

/* ------------------------------------------------------------------ shell32, shlwapi, uxtheme */

typedef struct { HANDLE hIcon; int iIcon; DWORD dwAttributes; WCHAR szDisplayName[260]; WCHAR szTypeName[80]; } SHFILEINFOW_;
typedef struct { HANDLE hIcon; int iIcon; DWORD dwAttributes; char szDisplayName[260]; char szTypeName[80]; } SHFILEINFOA_;
#define SHGFI_PIDL_ 0x8
static WINAPI DWORD_PTR tt_SHGetFileInfoA(LPCSTR path, DWORD attrs, SHFILEINFOA_ *info, UINT n, UINT flags)
{
    SHFILEINFOW_ w = {};
    if (info && n >= sizeof *info) {
        if (!tt_mem_readable(info, sizeof *info) || !tt_mem_writable(info, sizeof *info)) return 0;
        SHFILEINFOA_ in = {};
        memcpy(&in, info, sizeof in);
        w.hIcon = in.hIcon;
        w.iIcon = in.iIcon;
        w.dwAttributes = in.dwAttributes;
    }
    std::string pstr;
    if (!(flags & SHGFI_PIDL_) && path) {
        if (!tt_read_guest_astr(path, pstr, 32768)) return 0;
    }
    tt::A16 p((flags & SHGFI_PIDL_) || !path ? "" : pstr.c_str());
    LPCWSTR wp = (flags & SHGFI_PIDL_) ? (LPCWSTR)path : path ? p.c_str() : nullptr;
    DWORD_PTR r = api<DWORD_PTR (WINAPI *)(LPCWSTR, DWORD, SHFILEINFOW_ *, UINT, UINT)>("shell32", "SHGetFileInfoW")(wp, attrs, info ? &w : nullptr, info ? sizeof w : 0, flags);
    if (r && info && n >= sizeof *info) {
        SHFILEINFOA_ out = {};
        out.hIcon = w.hIcon; out.iIcon = w.iIcon; out.dwAttributes = w.dwAttributes;
        to_ansi(w.szDisplayName, -1, out.szDisplayName, sizeof out.szDisplayName);
        to_ansi(w.szTypeName, -1, out.szTypeName, sizeof out.szTypeName);
        memcpy(info, &out, sizeof out);
    }
    return r;
}
/* SHAddToRecentDocs: manages .lnk entries in the prefix's Recent folder safely (O_NOFOLLOW) */
static pthread_mutex_t recent_docs_lock = PTHREAD_MUTEX_INITIALIZER;

static std::string recent_docs_dir_unix(bool create)
{
    static const struct { DWORD d1; WORD d2, d3; BYTE d4[8]; } FOLDERID_Recent_ = {
        0xAE50C081u, 0xEBD2u, 0x438Au, { 0x86, 0x55, 0x8A, 0x09, 0x2E, 0x34, 0x98, 0x7A }
    };
    auto get_kf = api<LONG (WINAPI *)(const void *, DWORD, HANDLE, LPWSTR *)>("shell32", "SHGetKnownFolderPath");
    auto co_free = api<void (WINAPI *)(void *)>("ole32", "CoTaskMemFree");
    if (!get_kf || !co_free) return {};
    LPWSTR wdir = nullptr;
    DWORD flags = create ? 0x8000u /* KF_FLAG_CREATE */ : 0x4000u /* KF_FLAG_DONT_VERIFY */;
    if (get_kf(&FOLDERID_Recent_, flags, nullptr, &wdir) < 0 || !wdir) return {};
    std::string out;
    if (wdir[0]) {
        tt::U8 u8(wdir);
        if (u8.c_str() && u8.c_str()[0]) {
            char *unix_p = tt_win_to_unix(u8.c_str());
            if (unix_p) {
                out.assign(unix_p);
                free(unix_p);
            }
        }
    }
    co_free(wdir);
    return out;
}

static bool recent_safe_basename(const std::u16string &path, std::string &out_utf8)
{
    size_t pos = path.find_last_of(u"\\/");
    std::u16string base = (pos == std::u16string::npos) ? path : path.substr(pos + 1);
    while (!base.empty() && (base.back() == u' ' || base.back() == u'.')) base.pop_back();
    if (base.empty() || base == u"." || base == u"..") return false;
    for (char16_t c : base) {
        if (c < 0x20 || c == u'/' || c == u'\\' || c == u':' || c == u'*' || c == u'?' ||
            c == u'"' || c == u'<' || c == u'>' || c == u'|') return false;
    }
    tt::U8 u8(reinterpret_cast<const WCHAR *>(base.c_str()), (int)base.size());
    if (!u8.c_str() || !u8.c_str()[0]) return false;
    out_utf8 = std::string(u8.c_str()) + ".lnk";
    return out_utf8.size() <= 250;
}

static WINAPI void tt_SHAddToRecentDocs(UINT flags, const void *pv)
{
    tt_set_last_error(0);
    if (!pv) {
        std::string dir = recent_docs_dir_unix(false);
        pthread_mutex_lock(&recent_docs_lock);
        if (!dir.empty()) {
            int dfd = tt_open_eintr(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (dfd >= 0) {
                DIR *d = fdopendir(dfd);
                if (d) {
                    struct dirent *de;
                    while ((de = readdir(d)) != nullptr) {
                        const char *name = de->d_name;
                        size_t nlen = strlen(name);
                        if (nlen <= 4 || strcmp(name + nlen - 4, ".lnk") != 0) continue;
                        struct stat st;
                        if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
                            unlinkat(dfd, name, 0);
                        }
                    }
                    closedir(d);
                } else {
                    close(dfd);
                }
            }
        }
        pthread_mutex_unlock(&recent_docs_lock);
        return;
    }

    std::u16string target;
    UINT kind = flags & 0xFFFFu;
    if (kind == 0x0002 /* SHARD_PATHA */) {
        size_t len = 0;
        if (!tt_safe_strnlen(pv, 1, 32768, &len) || len == 0) return;
        WCHAR *w = tt_acp2w((const char *)pv, (int)len);
        if (!w) return;
        target.assign(reinterpret_cast<const char16_t *>(w));
        free(w);
    } else if (kind == 0x0003 /* SHARD_PATHW */) {
        size_t len = 0;
        if (!tt_safe_wcsnlen((const WCHAR *)pv, 32768, &len) || len == 0) return;
        target.resize(len);
        memcpy(target.data(), pv, len * sizeof(WCHAR));
    } else if (kind == 0x0001 /* SHARD_PIDL */) {
        /* Probe entire PIDL chain up to the terminating 0-length SHITEMID before handing to shell32 */
        const BYTE *p = (const BYTE *)pv;
        size_t walked = 0;
        bool pidl_ok = false;
        while (walked + sizeof(USHORT) <= 65536) {
            if (!tt_mem_readable(p, sizeof(USHORT))) break;
            USHORT cb = 0;
            memcpy(&cb, p, sizeof cb);
            if (cb == 0) { pidl_ok = true; break; }
            if (cb < sizeof(USHORT) || walked + cb > 65536 || !tt_mem_readable(p, cb)) break;
            p += cb;
            walked += cb;
        }
        if (!pidl_ok) return;
        auto get_name = api<LONG (WINAPI *)(const void *, DWORD, LPWSTR *)>("shell32", "SHGetNameFromIDList");
        auto co_free = api<void (WINAPI *)(void *)>("ole32", "CoTaskMemFree");
        LPWSTR wpath = nullptr;
        if (!get_name || !co_free || get_name(pv, 0x80058000u /* SIGDN_FILESYSPATH */, &wpath) < 0 || !wpath) return;
        if (wpath[0]) target.assign(reinterpret_cast<const char16_t *>(wpath));
        co_free(wpath);
        if (target.empty()) return;
    } else {
        return;
    }

    std::string lnk_name;
    if (!recent_safe_basename(target, lnk_name)) return;

    std::string dir = recent_docs_dir_unix(true);
    if (dir.empty()) return;

    tt_lnk l;
    l.path.assign(reinterpret_cast<const WCHAR *>(target.data()), target.size());
    std::vector<uint8_t> blob = tt_lnk_build(l);
    if (blob.empty()) return;

    int dfd = tt_open_eintr(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd >= 0) {
        static uint64_t tmp_seq;
        char tmp_name[64];
        snprintf(tmp_name, sizeof tmp_name, ".recent-%d-%llu.tmp",
                 (int)getpid(), (unsigned long long)__atomic_fetch_add(&tmp_seq, 1, __ATOMIC_RELAXED));
        int fd = tt_openat_eintr(dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            bool ok = tt_write_all_fd(fd, blob.data(), blob.size());
            if (close(fd) != 0) ok = false;
            if (ok) {
                pthread_mutex_lock(&recent_docs_lock);
                if (renameat(dfd, tmp_name, dfd, lnk_name.c_str()) != 0)
                    unlinkat(dfd, tmp_name, 0);
                pthread_mutex_unlock(&recent_docs_lock);
            } else {
                unlinkat(dfd, tmp_name, 0);
            }
        }
        close(dfd);
    }
}
static WINAPI LPSTR tt_StrFormatKBSizeA(LONGLONG v, LPSTR buf, UINT cap)
{
    if (!buf || !cap) return nullptr;
    WCHAR w[64];
    if (!api<WCHAR *(WINAPI *)(LONGLONG, WCHAR *, UINT)>("shlwapi", "StrFormatKBSizeW")(v, w, 64)) return nullptr;
    int need = tt_utf16_to_acp(w, -1, nullptr, 0);
    if (need <= 0 || (size_t)need > (size_t)cap || !tt_mem_writable(buf, (size_t)need)) return nullptr;
    int k = tt_utf16_to_acp(w, -1, buf, need);
    if (k <= 0) return nullptr;
    buf[k - 1] = 0;
    return buf;
}
/* no visual styles: the theme colour is the system colour */
extern int tt_ux_theme_class(HANDLE h);
static WINAPI DWORD tt_GetThemeSysColor(HANDLE theme, int i)
{
    if (theme && !tt_ux_theme_class(theme)) { tt_set_last_error(0x80070006u /* E_HANDLE */); return 0; }
    if (!theme) tt_set_last_error(0);
    return syscolor(i);
}

TT_EXPORTS("user32", ansi_compat_user,
    TT_X(CharUpperBuffA), TT_X(CharLowerBuffA), TT_X(IsCharLowerA), TT_X(IsCharUpperA), TT_X(IsCharAlphaA), TT_X(IsCharAlphaNumericA),
    TT_X(GetKeyNameTextA),
    TT_X(CreateAcceleratorTableA), TT_X(CopyAcceleratorTableA), TT_X(PackDDElParam), TT_X(UnpackDDElParam), TT_X(FreeDDElParam),
    TT_X(ReuseDDElParam), TT_X(SetWindowContextHelpId), TT_X(GetWindowContextHelpId), TT_X(WinHelpW), TT_X(WinHelpA),
    TT_X(TabbedTextOutA), TT_X(GetTabbedTextExtentA), TT_X(GrayStringW), TT_X(GrayStringA), TT_X(DrawStateW), TT_X(DrawStateA))
TT_EXPORTS("kernel32", ansi_compat_k32, TT_X(GetShortPathNameA))
TT_EXPORTS("shell32", ansi_compat_shell, TT_X(SHGetFileInfoA), TT_X(SHAddToRecentDocs))
TT_EXPORTS("shlwapi", ansi_compat_shlwapi, TT_X(StrFormatKBSizeA))
TT_EXPORTS("uxtheme", ansi_compat_uxtheme, TT_X(GetThemeSysColor))
