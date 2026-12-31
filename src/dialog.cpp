/*
 * The dialog manager (user32): dialog templates, modal and modeless dialogs, DefDlgProc and keyboard
 * navigation.
 *
 *   - DLGTEMPLATE and DLGTEMPLATEEX (menu, class, title, font, items with creation data); controls
 *     by name or by the predefined class ordinals; dialog units from the template font's average
 *     character width and height (Windows' formula), so MapDialogRect matches control placement.
 *   - DialogBox(Indirect)Param(A/W): disables the owner, runs the modal loop through
 *     IsDialogMessage, re-enables the owner, returns EndDialog's result; WM_QUIT ends it and is
 *     re-posted. CreateDialog(Indirect)Param(A/W): modeless, shown if the template says WS_VISIBLE.
 *   - DefDlgProc: DWLP_MSGRESULT/DWLP_DLGPROC/DWLP_USER in the window's extra bytes, the dialog
 *     procedure's special return values (WM_CTLCOLOR*, WM_INITDIALOG, ...), DM_GETDEFID/DM_SETDEFID,
 *     WM_NEXTDLGCTL, focus save/restore, WM_CLOSE -> IDCANCEL.
 *   - IsDialogMessage: Tab/Shift+Tab, arrow keys inside groups (auto radio buttons follow), Enter ->
 *     default button or IDOK, Escape -> IDCANCEL, honouring WM_GETDLGCODE.
 *   - GetNextDlgTabItem/GetNextDlgGroupItem (descending into WS_EX_CONTROLPARENT children),
 *     CheckRadioButton, EndDialog, MapDialogRect.
 * The dialog window class is "#32770". Windows are Wayland toplevels like any other popup.
 */
#include "titania.h"
#include "user.h"
extern "C" void tt_set_real_class(HWND h, const char *cls);
#include "controls_ref.h"
#include "util/code_ptr.h"
#include "util/unwind_undo.h"
#include "util/box_vec.h"
#include <mutex>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

extern void tt_ux_dialog_erase(HWND w);
extern void tt_ux_dialog_theme_changed(HWND w);
extern HANDLE tt_ux_dialog_ctlcolor(HWND dlg, UINT msg, HDC hdc, HWND child);

namespace {

#define LOWORD_(l) ((WORD)((ULONG_PTR)(l) & 0xFFFF))
#define HIWORD_(l) ((WORD)(((ULONG_PTR)(l) >> 16) & 0xFFFF))
#define MAKELONG_(a, b) ((LONG)(((WORD)(a)) | ((DWORD)((WORD)(b))) << 16))
template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
#define FN(dll, T, n) using n##_t = T; static n##_t n##_ = nullptr; if (!n##_) n##_ = api<n##_t>(dll, #n)

typedef INT_PTR (WINAPI *DLGPROC)(HWND, UINT, WPARAM, LPARAM);
constexpr int DWLP_MSGRESULT = 0, DWLP_DLGPROC = (int)sizeof(LRESULT), DWLP_USER = DWLP_DLGPROC + (int)sizeof(DLGPROC);
constexpr int DLGWINDOWEXTRA = 30;
constexpr DWORD WS_POPUP_ = 0x80000000, WS_CHILD_ = 0x40000000, WS_VISIBLE_ = 0x10000000, WS_DISABLED_ = 0x08000000, WS_CAPTION_ = 0xC00000,
    WS_SYSMENU_ = 0x80000, WS_GROUP_ = 0x20000, WS_TABSTOP_ = 0x10000, WS_CLIPSIBLINGS_ = 0x04000000;
constexpr DWORD WS_EX_DLGMODALFRAME = 0x1, WS_EX_NOPARENTNOTIFY = 0x4, WS_EX_CONTROLPARENT = 0x10000;
constexpr DWORD DS_ABSALIGN = 0x1, DS_SETFONT = 0x40, DS_MODALFRAME = 0x80, DS_NOIDLEMSG = 0x100, DS_FIXEDSYS = 0x8, DS_NOFAILCREATE = 0x10,
    DS_CONTROL = 0x400, DS_CENTER = 0x800, DS_CENTERMOUSE = 0x1000;
enum { WM_SETFOCUS_ = 7, WM_KILLFOCUS_ = 8, WM_ACTIVATE_ = 6, WM_CLOSE_ = 0x10, WM_ERASEBKGND_ = 0x14, WM_SHOWWINDOW_ = 0x18, WM_SETFONT_ = 0x30,
       WM_GETFONT_ = 0x31, WM_NCDESTROY_ = 0x82, WM_GETDLGCODE_ = 0x87, WM_KEYDOWN_ = 0x100, WM_CHAR_ = 0x102, WM_SYSCHAR_ = 0x106,
       WM_INITDIALOG_ = 0x110, WM_COMMAND_ = 0x111, WM_ENTERIDLE_ = 0x121, WM_QUIT_ = 0x12, WM_NEXTDLGCTL_ = 0x28, WM_CTLCOLORMSGBOX_ = 0x132,
       WM_CTLCOLORDLG_ = 0x136, WM_CTLCOLORSTATIC_ = 0x138, WM_CTLCOLORBTN_ = 0x135, WM_COMPAREITEM_ = 0x39, WM_VKEYTOITEM_ = 0x2E,
       WM_CHARTOITEM_ = 0x2F, WM_QUERYDRAGICON_ = 0x37, DM_GETDEFID = 0x400, DM_SETDEFID = 0x401, DM_REPOSITION = 0x402 };
enum { DLGC_WANTARROWS = 1, DLGC_WANTTAB = 2, DLGC_WANTALLKEYS = 4, DLGC_HASSETSEL = 8, DLGC_DEFPUSHBUTTON = 0x10, DLGC_UNDEFPUSHBUTTON = 0x20,
       DLGC_RADIOBUTTON = 0x40, DLGC_WANTCHARS = 0x80, DLGC_STATIC = 0x100, DLGC_BUTTON = 0x2000, DLGC_WANTMESSAGE = 4 };
constexpr WORD DC_HASDEFID = 0x534B;
constexpr int IDOK = 1, IDCANCEL = 2;

struct dialog : tt::ctl_base {
    HANDLE font = nullptr;
    bool own_font = false;
    int xbase = 8, ybase = 16;                /* dialog base units: average char width and height in pixels */
    UINT defid = 0;
    HWND focus = nullptr;                     /* restored when the dialog is reactivated */
    bool modal = false, ended = false, ansi = false, owner_disabled = false;
    INT_PTR result = 0;
    HWND owner = nullptr;
    ~dialog()
    {
        if (own_font && font) {
            FN("gdi32", BOOL (WINAPI *)(HANDLE), DeleteObject);
            DeleteObject_(font);
        }
    }
};
using dlg_ref = tt::CtlRef<dialog>;
pthread_mutex_t dlg_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HWND, dialog *> dialogs;
alignas(64) uint64_t dlg_bloom = 0;
inline uint64_t dlg_bloom_bits(HWND h)
{
    uint64_t x = (uint64_t)(uintptr_t)h * 0x9e3779b97f4a7c15ull;
    x ^= x >> 33;
    return (1ull << (x & 63u)) | (1ull << ((x >> 6) & 63u));
}
inline bool dlg_bloom_may_match(uint64_t bloom, HWND h)
{
    if (!bloom) return false;
    uint64_t bits = dlg_bloom_bits(h);
    return (bloom & bits) == bits;
}
inline void dlg_bloom_add_locked(HWND h)
{
    __atomic_store_n(&dlg_bloom, __atomic_load_n(&dlg_bloom, __ATOMIC_RELAXED) | dlg_bloom_bits(h), __ATOMIC_SEQ_CST);
}
void dlg_bloom_sync_locked()
{
    if (dialogs.empty()) { __atomic_store_n(&dlg_bloom, 0ull, __ATOMIC_RELEASE); return; }
    if (dialogs.size() > 32) return;
    uint64_t b = 0;
    for (const auto &kv : dialogs) b |= dlg_bloom_bits(kv.first);
    __atomic_store_n(&dlg_bloom, b, __ATOMIC_RELEASE);
}
inline __attribute__((always_inline)) dlg_ref info(HWND h)
{
    if (!dlg_bloom_may_match(__atomic_load_n(&dlg_bloom, __ATOMIC_ACQUIRE), h)) return {};
    dialog *d = nullptr;
    {
        tt::ScopedLock l(dlg_lock);
        auto it = dialogs.find(h);
        if (it != dialogs.end()) {
            d = it->second;
            __atomic_add_fetch(&d->refs, 1u, __ATOMIC_RELAXED);
        }
    }
    return dlg_ref(d, dlg_ref::adopt_t{});
}
inline __attribute__((always_inline)) dlg_ref ensure_info(HWND h)
{
    if (!h) return dlg_ref{};
    dialog *d = nullptr;
    dialog *drop = nullptr;
    {
        tt::ScopedLock l(dlg_lock);
        auto it = dialogs.find(h);
        if (it != dialogs.end()) {
            d = it->second;
            __atomic_add_fetch(&d->refs, 1u, __ATOMIC_RELAXED);
        } else {
            tt_window *w = tt_window_get(h);
            if (w && !__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE)) {
                d = new (std::nothrow) dialog();
                if (d) {
                    __atomic_add_fetch(&d->refs, 1u, __ATOMIC_RELAXED); /* map's ref */
                    dialogs[h] = d;
                    dlg_bloom_add_locked(h);
                    /* Dekker pair with user32_window.cpp w->destroyed SEQ_CST exchange */
                    if (__atomic_load_n(&w->destroyed, __ATOMIC_SEQ_CST)) {
                        dialogs.erase(h);
                        dlg_bloom_sync_locked();
                        d->dead = true;
                        __atomic_sub_fetch(&d->refs, 1u, __ATOMIC_RELAXED); /* map's ref */
                        drop = d;
                        d = nullptr;
                    }
                }
            }
        }
    }
    if (drop) tt::ctl_release(drop);
    return dlg_ref(d, dlg_ref::adopt_t{});
}

LRESULT send(HWND h, UINT m, WPARAM w, LPARAM l) { FN("user32", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), SendMessageW); return SendMessageW_(h, m, w, l); }
LONG_PTR get_long(HWND h, int i) { FN("user32", LONG_PTR (WINAPI *)(HWND, int), GetWindowLongPtrW); return GetWindowLongPtrW_(h, i); }
LONG_PTR set_long(HWND h, int i, LONG_PTR v) { FN("user32", LONG_PTR (WINAPI *)(HWND, int, LONG_PTR), SetWindowLongPtrW); return SetWindowLongPtrW_(h, i, v); }
HWND get_window(HWND h, UINT c) { FN("user32", HWND (WINAPI *)(HWND, UINT), GetWindow); return GetWindow_(h, c); }
bool is_window(HWND h) { tt_window *w = tt_window_get(h); return w && !w->destroyed; }
DWORD style_of(HWND h) { tt_window *w = tt_window_get(h); return w ? w->style : 0; }
DWORD exstyle_of(HWND h) { tt_window *w = tt_window_get(h); return w ? w->exstyle : 0; }
bool visible(HWND h) { tt_window *w = tt_window_get(h); return w && (w->style & WS_VISIBLE_); }
bool enabled(HWND h) { tt_window *w = tt_window_get(h); return w && w->enabled && !(w->style & WS_DISABLED_); }
HWND get_focus() { FN("user32", HWND (WINAPI *)(void), GetFocus); return GetFocus_(); }
void set_focus(HWND h) { FN("user32", HWND (WINAPI *)(HWND), SetFocus); SetFocus_(h); }
bool is_child(HWND p, HWND c) { FN("user32", BOOL (WINAPI *)(HWND, HWND), IsChild); return IsChild_(p, c); }
HWND dlg_item(HWND d, int id) { FN("user32", HWND (WINAPI *)(HWND, int), GetDlgItem); return GetDlgItem_(d, id); }
void enable_window(HWND h, bool on) { FN("user32", BOOL (WINAPI *)(HWND, BOOL), EnableWindow); EnableWindow_(h, on); }
void show_window(HWND h, int cmd) { FN("user32", BOOL (WINAPI *)(HWND, int), ShowWindow); ShowWindow_(h, cmd); }
bool destroy_window(HWND h) { FN("user32", BOOL (WINAPI *)(HWND), DestroyWindow); return DestroyWindow_(h); }

/* ---- templates ---- */
struct item_tpl { DWORD style, exstyle, help; short x, y, cx, cy; DWORD id; const WCHAR *cls; WORD cls_ord; const WCHAR *title; WORD title_ord; const void *data; };
struct dlg_tpl {
    DWORD style, exstyle, help; WORD count; short x, y, cx, cy;
    const WCHAR *menu; WORD menu_ord; const WCHAR *cls; WORD cls_ord; const WCHAR *title;
    WORD point; WORD weight; BYTE italic, charset; const WCHAR *face; bool ex;
};
static inline __attribute__((always_inline)) bool peek_u8(const void *a, uint8_t *out)
{
    unsigned v;
    __asm__ goto("1: movzbl (%1), %0\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : "=r"(v) : "r"(a) : : fault);
    *out = (uint8_t)v;
    return true;
fault:
    return false;
}
/* fault-safe, bounds-checked dialog template cursor: truncated or crafted templates fail cleanly instead of faulting */
struct tpl_cur {
    const BYTE *base, *p;
    size_t limit;
    size_t pos() const { return (size_t)(p - base); }
    bool avail(size_t n) const { return n <= limit && pos() <= limit - n; }
    bool align4()
    {
        uintptr_t a = (uintptr_t)p, na = (a + 3) & ~(uintptr_t)3;
        if (na < a) return false;
        size_t pad = (size_t)(na - a);
        if (!avail(pad)) return false;
        p += pad;
        return true;
    }
    bool u16(WORD *out)
    {
        if (!avail(2)) return false;
        uint16_t v;
        if (!tt_peek_u16(p, &v)) return false;
        *out = v;
        p += 2;
        return true;
    }
    bool u32(DWORD *out)
    {
        WORD lo, hi;
        if (!u16(&lo) || !u16(&hi)) return false;
        *out = (DWORD)lo | ((DWORD)hi << 16);
        return true;
    }
    bool i16(short *out) { WORD w; if (!u16(&w)) return false; *out = (short)w; return true; }
    bool sz_or_ord(const WCHAR **s, WORD *ord)
    {
        *s = nullptr; *ord = 0;
        const BYTE *start = p;
        WORD w;
        if (!u16(&w)) return false;
        if (w == 0) return true;
        if (w == 0xFFFF) return u16(ord);
        *s = (const WCHAR *)start;
        for (size_t n = 1; n < 32768; n++) {
            if (!u16(&w)) return false;
            if (w == 0) return true;
        }
        return false;
    }
    bool str(const WCHAR **s)
    {
        const BYTE *start = p;
        for (size_t n = 0; n < 32768; n++) {
            WORD w;
            if (!u16(&w)) return false;
            if (w == 0) { *s = (const WCHAR *)start; return true; }
        }
        return false;
    }
    bool skip_bytes(size_t n)
    {
        if (!n) return true;
        if (!avail(n)) return false;
        uintptr_t a = (uintptr_t)p, last = a + n - 1;
        if (last < a) return false;
        for (uintptr_t cur = a;;) {
            uint8_t b;
            if (!peek_u8((const void *)cur, &b)) return false;
            uintptr_t next = (cur | 4095) + 1;
            if (!next || next > last) break;
            cur = next;
        }
        p += n;
        return true;
    }
};
bool parse_template(const void *t, size_t limit, dlg_tpl *d, std::vector<item_tpl> *items)
{
    if (!t || !limit || ((uintptr_t)t & 1)) return false;
    size_t span = (size_t)(~(uintptr_t)0 - (uintptr_t)t);
    if (limit > span) limit = span;
    tpl_cur c{ (const BYTE *)t, (const BYTE *)t, limit };
    memset(d, 0, sizeof *d);
    WORD w0, w1;
    if (!c.u16(&w0) || !c.u16(&w1)) return false;
    if (w1 == 0xFFFF) {
        if (w0 != 1) return false;   /* DLGTEMPLATEEX requires dlgVer == 1 */
        d->ex = true;
        if (!c.u32(&d->help) || !c.u32(&d->exstyle) || !c.u32(&d->style)) return false;
    } else {
        d->style = (DWORD)w0 | ((DWORD)w1 << 16);
        if (!c.u32(&d->exstyle)) return false;
    }
    if (!c.u16(&d->count) || !c.i16(&d->x) || !c.i16(&d->y) || !c.i16(&d->cx) || !c.i16(&d->cy)) return false;
    WORD ign;
    if (!c.sz_or_ord(&d->menu, &d->menu_ord) || !c.sz_or_ord(&d->cls, &d->cls_ord) || !c.sz_or_ord(&d->title, &ign)) return false;
    if (d->style & DS_SETFONT) {
        if (!c.u16(&d->point)) return false;
        if (d->ex) {
            WORD ic;
            if (!c.u16(&d->weight) || !c.u16(&ic)) return false;
            d->italic = (BYTE)(ic & 0xFF); d->charset = (BYTE)(ic >> 8);
        }
        if (!c.str(&d->face)) return false;
    }
    if (items) { items->clear(); items->reserve(d->count < 64 ? d->count : 64); }
    for (WORD i = 0; i < d->count; i++) {
        if (!c.align4()) return false;
        item_tpl it = {};
        if (d->ex) {
            if (!c.u32(&it.help) || !c.u32(&it.exstyle) || !c.u32(&it.style)) return false;
        } else {
            if (!c.u32(&it.style) || !c.u32(&it.exstyle)) return false;
        }
        if (!c.i16(&it.x) || !c.i16(&it.y) || !c.i16(&it.cx) || !c.i16(&it.cy)) return false;
        if (d->ex) { if (!c.u32(&it.id)) return false; }
        else { WORD id16; if (!c.u16(&id16)) return false; it.id = (DWORD)(int32_t)(int16_t)id16; }
        if (!c.sz_or_ord(&it.cls, &it.cls_ord)) return false;
        if (!c.sz_or_ord(&it.title, &it.title_ord)) return false;
        const BYTE *extra_at = c.p;
        WORD extra;
        if (!c.u16(&extra)) return false;
        if (extra) {
            it.data = (const void *)extra_at;   /* lpParam points at the size WORD, as on Windows */
            if (!c.skip_bytes(extra)) return false;
        }
        if (items) items->push_back(it);
    }
    return true;
}
const char16_t *class_from_ordinal(WORD o)
{
    switch (o) {
    case 0x80: return u"Button"; case 0x81: return u"Edit"; case 0x82: return u"Static";
    case 0x83: return u"ListBox"; case 0x84: return u"ScrollBar"; case 0x85: return u"ComboBox";
    }
    return nullptr;
}

/* Windows' dialog base units for a font: average width of the alphabet ((cx / 26 + 1) / 2) and the line height */
void base_units(HANDLE font, int *x, int *y)
{
    FN("user32", HDC (WINAPI *)(HWND), GetDC);
    FN("user32", int (WINAPI *)(HWND, HDC), ReleaseDC);
    FN("gdi32", HANDLE (WINAPI *)(HDC, HANDLE), SelectObject);
    FN("gdi32", BOOL (WINAPI *)(HDC, LPCWSTR, int, SIZE *), GetTextExtentPoint32W);
    FN("gdi32", BOOL (WINAPI *)(HDC, void *), GetTextMetricsW);
    HDC dc = GetDC_(nullptr);
    if (!dc) return;
    HANDLE old = SelectObject_(dc, font);
    static const char16_t alpha[] = u"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    SIZE sz = {};
    LONG tm[16] = {};
    if (GetTextExtentPoint32W_(dc, (LPCWSTR)alpha, 52, &sz) && sz.cx > 0) *x = (sz.cx / 26 + 1) / 2;
    if (GetTextMetricsW_(dc, tm) && tm[0] > 0) *y = tm[0];
    SelectObject_(dc, old);
    ReleaseDC_(nullptr, dc);
}
HANDLE create_font(const dlg_tpl &t, bool *own)
{
    *own = false;
    FN("gdi32", HANDLE (WINAPI *)(int), GetStockObject);
    if (!(t.style & DS_SETFONT) || !t.face) return nullptr;
    if (t.point == 0x7FFF) return GetStockObject_(17 /* DEFAULT_GUI_FONT */);   /* the message box font */
    FN("gdi32", HANDLE (WINAPI *)(const void *), CreateFontIndirectW);
    struct { LONG h, w, esc, orient, weight; BYTE italic, underline, strike, charset, outprec, clipprec, quality, pitch; WCHAR face[32]; } lf = {};
    lf.h = -(LONG)((t.point * 96 + 36) / 72);                         /* 96 DPI, like the rest of Titania's GDI */
    lf.weight = t.weight ? t.weight : 400;
    lf.italic = t.italic; lf.charset = t.charset ? t.charset : 1 /* DEFAULT_CHARSET */;
    size_t n = 0; while (t.face[n] && n < 31) { lf.face[n] = t.face[n]; n++; }
    /* "MS Shell Dlg" is a font substitute name; fontconfig resolves it like any other face */
    HANDLE f = CreateFontIndirectW_(&lf);
    if (f) *own = true;
    return f ? f : GetStockObject_(17);
}

int dlu_x(const dialog *d, int v) { return (v * d->xbase + (v >= 0 ? 2 : -2)) / 4; }
int dlu_y(const dialog *d, int v) { return (v * d->ybase + (v >= 0 ? 4 : -4)) / 8; }

/* ---- navigation ---- */
/* the dialog's controls in tab order: children by z-order, WS_EX_CONTROLPARENT children opened up */
void collect(HWND parent, std::vector<HWND> &out)
{
    for (HWND c = get_window(parent, 5 /* GW_CHILD */); c; c = get_window(c, 2 /* GW_HWNDNEXT */)) {
        if (exstyle_of(c) & WS_EX_CONTROLPARENT) { if (visible(c) && enabled(c)) collect(c, out); }
        else out.push_back(c);
    }
}
bool tabbable(HWND h) { return visible(h) && enabled(h) && (style_of(h) & WS_TABSTOP_); }
HWND first_child_control(HWND dlg)
{
    std::vector<HWND> v;
    collect(dlg, v);
    for (HWND c : v) if (visible(c) && enabled(c)) return c;
    return v.empty() ? nullptr : v[0];
}
HWND get_parent(HWND h) { FN("user32", HWND (WINAPI *)(HWND, UINT), GetAncestor); return GetAncestor_(h, 1 /* GA_PARENT */); }
/* When ctl lies beneath an ancestor without WS_EX_CONTROLPARENT, collect from its enclosing container */
HWND fallback_container(HWND dlg, HWND ctl)
{
    if (!is_child(dlg, ctl)) return nullptr;
    HWND p = get_parent(ctl);
    while (p && p != dlg && (exstyle_of(p) & WS_EX_CONTROLPARENT)) p = get_parent(p);
    return (p && p != dlg) ? p : nullptr;
}
HWND next_tab(HWND dlg, HWND ctl, bool prev)
{
    if (ctl == dlg) ctl = nullptr;
    if (!ctl && prev) return nullptr;
    std::vector<HWND> v;
    collect(dlg, v);
    if (v.empty()) return nullptr;
    int n = (int)v.size(), start = -1;
    for (int i = 0; i < n; i++) if (v[i] == ctl) { start = i; break; }
    if (ctl && start < 0) {
        if (HWND p = fallback_container(dlg, ctl)) {
            v.clear();
            collect(p, v);
            n = (int)v.size();
            for (int i = 0; i < n; i++) if (v[i] == ctl) { start = i; break; }
        }
        if (!n) return nullptr;
    }
    for (int k = 1; k <= n; k++) {
        int i = start < 0 ? (k - 1) : ((start + (prev ? -k : k)) % n + n) % n;
        if (tabbable(v[i])) return v[i];
    }
    return ctl && start >= 0 ? ctl : nullptr;
}
HWND next_group(HWND dlg, HWND ctl, bool prev)
{
    if (ctl == dlg) ctl = nullptr;
    if (!ctl && prev) return nullptr;
    std::vector<HWND> v;
    collect(dlg, v);
    int n = (int)v.size(), at = -1;
    if (!n) return nullptr;
    for (int i = 0; i < n; i++) if (v[i] == ctl) { at = i; break; }
    if (ctl && at < 0) {
        if (HWND p = fallback_container(dlg, ctl)) {
            v.clear();
            collect(p, v);
            n = (int)v.size();
            for (int i = 0; i < n; i++) if (v[i] == ctl) { at = i; break; }
        }
        if (!n) return nullptr;
    }
    if (at < 0) {
        for (int i = 0; i < n; i++) if (visible(v[i]) && enabled(v[i])) return v[i];
        return nullptr;
    }
    /* Circular group boundaries so a group at the end wraps through the dialog start until the next WS_GROUP */
    int first = at;
    while (!(style_of(v[first]) & WS_GROUP_)) {
        int pi = (first - 1 + n) % n;
        if (pi == at) break;
        first = pi;
    }
    int last = at;
    for (;;) {
        int ni = (last + 1) % n;
        if (ni == first || (style_of(v[ni]) & WS_GROUP_)) break;
        last = ni;
    }
    int size = (last - first + n) % n + 1;
    int pos = (at - first + n) % n;
    for (int k = 1; k < size; k++) {
        int i = (first + (pos + (prev ? -k : k) + size) % size) % n;
        if (visible(v[i]) && enabled(v[i])) return v[i];
    }
    return ctl;
}
UINT dlgcode(HWND h, const MSG *m) { return (UINT)send(h, WM_GETDLGCODE_, m ? m->wParam : 0, (LPARAM)m); }
UINT find_default(HWND dlg);
void show_dialog(HWND h);
/* focus a control the way the dialog manager does: edits get their text selected, pushbuttons get BS_DEFPUSHBUTTON */
void focus_control(HWND dlg, HWND ctl)
{
    if (!ctl) return;
    HWND old_focus = get_focus();
    UINT tcode = dlgcode(ctl, nullptr);
    if (tcode & DLGC_HASSETSEL) send(ctl, 0x00B1 /* EM_SETSEL */, 0, 0x7fffffff);
    set_focus(ctl);
    if (!is_window(dlg) || !is_window(ctl)) return;
    tcode = dlgcode(ctl, nullptr);
    if (old_focus && is_child(dlg, old_focus)) {
        if (old_focus != ctl && (style_of(old_focus) & 0xF) == 1 /* BS_DEFPUSHBUTTON */ &&
            (dlgcode(old_focus, nullptr) & DLGC_DEFPUSHBUTTON))
            send(old_focus, 0x00F4 /* BM_SETSTYLE */, 0 /* BS_PUSHBUTTON */, TRUE);
        dlgcode(dlg, nullptr);
    }
    DWORD def = (DWORD)send(dlg, DM_GETDEFID, 0, 0);
    UINT def_id = (HIWORD_(def) == DC_HASDEFID) ? LOWORD_(def) : 0;
    if (!def_id) {
        dlg_ref dr = info(dlg);
        dialog *d = dr.get();
        def_id = (d && d->defid) ? d->defid : 0;
    }
    DWORD saved_err = tt_get_last_error();
    HWND def_btn = def_id ? dlg_item(dlg, (int)def_id) : nullptr;
    tt_set_last_error(saved_err);
    if (tcode & (DLGC_UNDEFPUSHBUTTON | DLGC_DEFPUSHBUTTON)) {
        if (def_btn && def_btn != ctl && (dlgcode(def_btn, nullptr) & DLGC_DEFPUSHBUTTON))
            send(def_btn, 0x00F4, 0 /* BS_PUSHBUTTON */, TRUE);
        if (tcode & DLGC_UNDEFPUSHBUTTON)
            send(ctl, 0x00F4, 1 /* BS_DEFPUSHBUTTON */, TRUE);
    } else {
        if (def_btn && (dlgcode(def_btn, nullptr) & DLGC_UNDEFPUSHBUTTON))
            send(def_btn, 0x00F4, 1 /* BS_DEFPUSHBUTTON */, TRUE);
    }
}
UINT find_default(HWND dlg)
{
    tt::BoxVec<HWND> v;
    if (!v.v) return 0;
    collect(dlg, *v.v);
    for (HWND c : *v.v) if (dlgcode(c, nullptr) & DLGC_DEFPUSHBUTTON) { tt_window *w = tt_window_get(c); return w ? (UINT)w->id : 0; }
    return 0;
}
/* the default push button moves to id: old one back to BS_PUSHBUTTON, new one BS_DEFPUSHBUTTON */
void set_default(HWND dlg, dialog *d, UINT id)
{
    HWND old = d->defid ? dlg_item(dlg, (int)d->defid) : nullptr, nw = dlg_item(dlg, (int)id);
    if (old && old != nw && (dlgcode(old, nullptr) & DLGC_DEFPUSHBUTTON)) send(old, 0x00F4 /* BM_SETSTYLE */, 0 /* BS_PUSHBUTTON */, TRUE);
    if (d->dead) return;
    if (nw && (dlgcode(nw, nullptr) & DLGC_UNDEFPUSHBUTTON)) send(nw, 0x00F4, 1 /* BS_DEFPUSHBUTTON */, TRUE);
    if (d->dead) return;
    d->defid = id;
}

/* the result of messages whose dialog-procedure return value is the message result */
bool returns_directly(UINT m)
{
    return (m >= 0x132 && m <= 0x138) /* WM_CTLCOLOR* */ || m == 0x000C /* WM_SETTEXT */ ||
           m == WM_COMPAREITEM_ || m == WM_VKEYTOITEM_ || m == WM_CHARTOITEM_ ||
           m == WM_QUERYDRAGICON_ || m == WM_INITDIALOG_;
}

LRESULT dialog_default(HWND h, UINT m, WPARAM wp, LPARAM lp, bool ansi)
{
    FN("user32", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), DefWindowProcW);
    FN("user32", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), DefWindowProcA);
    dlg_ref dr = info(h);
    dialog *d = dr.get();
    switch (m) {
    case WM_ERASEBKGND_: {
        tt_ux_dialog_erase(h);
        FN("user32", int (WINAPI *)(HDC, const RECT *, HANDLE), FillRect);
        FN("user32", BOOL (WINAPI *)(HWND, RECT *), GetClientRect);
        FN("user32", HANDLE (WINAPI *)(int), GetSysColorBrush);
        HANDLE br = (HANDLE)send(h, WM_CTLCOLORDLG_, wp, (LPARAM)h);
        if ((d && d->dead) || !is_window(h)) return 1;
        if (!br) br = GetSysColorBrush_(15 /* COLOR_3DFACE */);
        RECT r; GetClientRect_(h, &r);
        FillRect_((HDC)wp, &r, br);
        return 1;
    }
    case 0x031A /* WM_THEMECHANGED */: {
        tt_ux_dialog_theme_changed(h);
        break;
    }
    case WM_CTLCOLORMSGBOX_: case WM_CTLCOLORDLG_: case WM_CTLCOLORSTATIC_: case WM_CTLCOLORBTN_: {
        if (HANDLE ubr = tt_ux_dialog_ctlcolor(h, m, (HDC)wp, (HWND)lp)) return (LRESULT)ubr;
        FN("gdi32", DWORD (WINAPI *)(HDC, DWORD), SetBkColor);
        FN("user32", DWORD (WINAPI *)(int), GetSysColor);
        FN("user32", HANDLE (WINAPI *)(int), GetSysColorBrush);
        SetBkColor_((HDC)wp, GetSysColor_(15));
        return (LRESULT)GetSysColorBrush_(15);
    }
    case WM_SHOWWINDOW_: if (!wp && d) { HWND f = get_focus(); d->focus = (f && is_child(h, f)) ? f : nullptr; } break;
    case WM_ACTIVATE_:
        if (!d) { dr = ensure_info(h); d = dr.get(); }
        if (d) {
            if (LOWORD_(wp)) {
                HWND f = d->focus;
                d->focus = nullptr;
                if (f && is_window(f) && is_child(h, f) && enabled(f))
                    set_focus(f);
            } else {
                HWND f = get_focus();
                d->focus = (f && is_child(h, f)) ? f : nullptr;
            }
        }
        return 0;
    case WM_SETFOCUS_: {
        HWND f = (d && d->focus && is_window(d->focus) && is_child(h, d->focus) && enabled(d->focus))
                     ? d->focus : next_tab(h, nullptr, false);
        if (!f) f = first_child_control(h);
        if (f) {
            if (dlgcode(f, nullptr) & DLGC_HASSETSEL) send(f, 0x00B1 /* EM_SETSEL */, 0, 0x7fffffff);
            set_focus(f);
        } else {
            dlgcode(h, nullptr);
        }
        return 0;
    }
    case DM_SETDEFID:
        if (!d) { dr = ensure_info(h); d = dr.get(); }
        if (d && !d->dead) set_default(h, d, (UINT)wp);
        return TRUE;
    case DM_GETDEFID: {
        if (d && d->ended) return 0;
        if (d && d->defid) return MAKELONG_(d->defid, DC_HASDEFID);
        UINT id = find_default(h);
        return id ? MAKELONG_(id, DC_HASDEFID) : 0;
    }
    case DM_REPOSITION: {
        if (!(style_of(h) & (WS_CHILD_ | 0x20000000u /* WS_MINIMIZE */))) {
            FN("user32", BOOL (WINAPI *)(HWND, RECT *), GetWindowRect);
            FN("user32", BOOL (WINAPI *)(UINT, UINT, void *, UINT), SystemParametersInfoW);
            FN("user32", HANDLE (WINAPI *)(HWND, DWORD), MonitorFromWindow);
            FN("user32", BOOL (WINAPI *)(HANDLE, void *), GetMonitorInfoW);
            FN("user32", BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT), SetWindowPos);
            RECT r = {}, wa = {};
            if (GetWindowRect_ && GetWindowRect_(h, &r)) {
                struct MI_ { DWORD cbSize; RECT rcMonitor, rcWork; DWORD dwFlags; } mi = { sizeof(MI_) };
                HANDLE mon = MonitorFromWindow_ ? MonitorFromWindow_(h, 1 /* MONITOR_DEFAULTTOPRIMARY */) : nullptr;
                if (mon && GetMonitorInfoW_ && GetMonitorInfoW_(mon, &mi)) wa = mi.rcWork;
                else if (SystemParametersInfoW_) SystemParametersInfoW_(0x0030 /* SPI_GETWORKAREA */, 0, &wa, 0);
                int x = r.left, y = r.top;
                if (wa.right > wa.left && wa.bottom > wa.top) {
                    if (r.right > wa.right) x -= (r.right - wa.right);
                    if (x < wa.left) x = wa.left;
                    if (r.bottom > wa.bottom) y -= (r.bottom - wa.bottom);
                    if (y < wa.top) y = wa.top;
                }
                if (SetWindowPos_) SetWindowPos_(h, nullptr, x, y, 0, 0, 0x0001 /* SWP_NOSIZE */ | 0x0004 /* SWP_NOZORDER */ | 0x0010 /* SWP_NOACTIVATE */);
            }
        }
        return 0;
    }
    case WM_NEXTDLGCTL_: {
        if (!d) { dr = ensure_info(h); d = dr.get(); }
        HWND target = lp ? (HWND)wp : next_tab(h, get_focus(), wp != 0);
        if (target && (lp || is_child(h, target))) focus_control(h, target);
        return 0;
    }
    case WM_GETFONT_: return d ? (LRESULT)d->font : 0;
    case WM_SETFONT_: if (d) d->font = (HANDLE)wp; return 0;
    case WM_CLOSE_: {
        HWND cancel = dlg_item(h, IDCANCEL);
        if (cancel && !enabled(cancel)) { FN("user32", BOOL (WINAPI *)(UINT), MessageBeep); MessageBeep_(0); }
        else { FN("user32", BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM), PostMessageW); PostMessageW_(h, WM_COMMAND_, MAKELONG_(IDCANCEL, 0), (LPARAM)cancel); }
        return 0;
    }
    }
    return ansi ? DefWindowProcA_(h, m, wp, lp) : DefWindowProcW_(h, m, wp, lp);
}

void cleanup_dialog(HWND h)
{
    if (!dlg_bloom_may_match(__atomic_load_n(&dlg_bloom, __ATOMIC_SEQ_CST), h)) return;
    dialog *d = nullptr;
    {
        tt::ScopedLock l(dlg_lock);
        auto it = dialogs.find(h);
        if (it != dialogs.end()) {
            d = it->second;
            d->dead = true;
            dialogs.erase(it);
            dlg_bloom_sync_locked();
        }
    }
    tt::ctl_release(d);
}

INT_PTR call_dlgproc(DLGPROC p, HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (!p || !tt_code_callable((const void *)p)) return 0;
    tt::AppCall app;
    return p(h, m, wp, lp);
}

struct dlg_create_undo {
    dialog *d = nullptr;
    HMENU menu = nullptr;
    static void run(void *p)
    {
        auto *u = static_cast<dlg_create_undo *>(p);
        if (!u) return;
        dialog *d = u->d;
        HMENU m = u->menu;
        delete u;
        if (m) {
            FN("user32", BOOL (WINAPI *)(HMENU), DestroyMenu);
            if (DestroyMenu_) DestroyMenu_(m);
        }
        if (d && d->owner_disabled) {
            HWND re = d->owner;
            d->owner_disabled = false;
            if (re && is_window(re)) enable_window(re, true);
        }
    }
};

HWND create(HINSTANCE inst, const void *tpl, size_t limit, HWND owner, DLGPROC proc, LPARAM param, bool modal, bool ansi, bool *init_ended = nullptr, INT_PTR *init_result = nullptr)
{
    if (init_ended) *init_ended = false;
    dlg_tpl t;
    tt::BoxVec<item_tpl> items;
    if (!items.v) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (!parse_template(tpl, limit, &t, items.v)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    dialog *raw_d = new (std::nothrow) dialog();
    if (!raw_d) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    dlg_ref dr(raw_d, dlg_ref::adopt_t{});
    dialog *d = dr.get();
    d->modal = modal; d->ansi = ansi; d->owner = owner;
    d->font = create_font(t, &d->own_font);
    if (d->font) base_units(d->font, &d->xbase, &d->ybase);
    else { FN("user32", LONG (WINAPI *)(void), GetDialogBaseUnits); LONG u = GetDialogBaseUnits_(); d->xbase = LOWORD_(u); d->ybase = HIWORD_(u); }

    DWORD style = t.style | 0x0004u /* DS_3DLOOK */, ex = t.exstyle;
    if (style & DS_MODALFRAME) ex |= WS_EX_DLGMODALFRAME;
    if (style & DS_CONTROL) { style &= ~(WS_CAPTION_ | WS_SYSMENU_); ex |= WS_EX_CONTROLPARENT; }
    if (!(style & WS_CHILD_)) { style |= WS_CLIPSIBLINGS_; ex |= WS_EX_CONTROLPARENT; }
    bool show = style & WS_VISIBLE_;
    style &= ~WS_VISIBLE_;

    /* size from the client area in dialog units, position relative to the owner (or centred) */
    RECT r = { 0, 0, dlu_x(d, t.cx), dlu_y(d, t.cy) };
    FN("user32", BOOL (WINAPI *)(RECT *, DWORD, BOOL, DWORD), AdjustWindowRectEx);
    AdjustWindowRectEx_(&r, style, t.menu || t.menu_ord, ex);
    int w = r.right - r.left, hgt = r.bottom - r.top, x = dlu_x(d, t.x), y = dlu_y(d, t.y);
    if (style & WS_CHILD_) { /* child dialogs (property pages): template position inside the parent */ }
    else if (style & (DS_CENTER | DS_CENTERMOUSE)) {
        RECT ref = {};
        FN("user32", BOOL (WINAPI *)(HWND, RECT *), GetWindowRect);
        FN("user32", HWND (WINAPI *)(void), GetDesktopWindow);
        if (!owner || !GetWindowRect_(owner, &ref)) GetWindowRect_(GetDesktopWindow_(), &ref);
        x = ref.left + (ref.right - ref.left - w) / 2; y = ref.top + (ref.bottom - ref.top - hgt) / 2;
    } else if (owner && !(style & DS_ABSALIGN)) {
        FN("user32", BOOL (WINAPI *)(HWND, POINT *), ClientToScreen);
        POINT o = { 0, 0 }; ClientToScreen_(owner, &o);
        x += o.x; y += o.y;
    }
    auto *cu = new (std::nothrow) dlg_create_undo{ d, nullptr };
    if (!cu) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tt::UnwindUndo create_undo(cu, dlg_create_undo::run);
    HMENU menu = nullptr;
    if (t.menu || t.menu_ord) {
        FN("user32", HMENU (WINAPI *)(HINSTANCE, LPCWSTR), LoadMenuW);
        menu = LoadMenuW_(inst, t.menu ? t.menu : (LPCWSTR)(ULONG_PTR)t.menu_ord);
        if (!menu) { create_undo.end(); delete cu; return nullptr; }
        cu->menu = menu;
    }
    /* For modal dialogs, resolve the owner by walking up while WS_CHILD (stopping at the first
     * non-WS_CHILD ancestor, matching Windows) and disable it BEFORE CreateWindowEx
     * (Win11: WM_CANCELMODE precedes HCBT_CREATEWND). */
    if (modal && owner) {
        FN("user32", HWND (WINAPI *)(HWND, UINT), GetAncestor);
        auto step_up = [&](HWND cur) -> HWND {
            if (!cur || (style_of(cur) & (WS_CHILD_ | WS_POPUP_)) != WS_CHILD_) return nullptr;
            HWND up = GetAncestor_(cur, 1 /* GA_PARENT */);
            return (up && up != cur && is_window(up)) ? up : nullptr;
        };
        HWND modal_owner = owner, slow = owner;
        bool step_slow = false;
        while (HWND up = step_up(modal_owner)) {
            modal_owner = up;
            if (step_slow) slow = step_up(slow);
            step_slow = !step_slow;
            if (modal_owner == slow) break;
        }
        owner = modal_owner;
        d->owner = modal_owner;
        if (modal_owner && enabled(modal_owner)) {
            d->owner_disabled = true;
            enable_window(modal_owner, false);
        }
    }
    auto bail = [&]() -> HWND {
        if (cu->menu) {
            HMENU m = cu->menu;
            cu->menu = nullptr;
            FN("user32", BOOL (WINAPI *)(HMENU), DestroyMenu);
            if (DestroyMenu_) DestroyMenu_(m);
        }
        if (d->owner_disabled) {
            HWND re = d->owner;
            d->owner_disabled = false;
            if (re && is_window(re)) enable_window(re, true);
        }
        if (init_ended && d->ended) { *init_ended = true; if (init_result) *init_result = d->result; }
        create_undo.end();
        delete cu;
        return nullptr;
    };

    /* the dialog and its controls are of the creating API's kind (DialogBox*A: ANSI, as on Windows) */
    auto CreateWindowExW_ = [d](DWORD e, LPCWSTR c, LPCWSTR t, DWORD s, int x, int y, int cx, int cy, HWND p, HMENU mn, HINSTANCE i, void *pr) {
        return tt_create_window_kind(e, c, t, s, x, y, cx, cy, p, mn, i, pr, !d->ansi);
    };
    LPCWSTR cls = t.cls ? t.cls : t.cls_ord ? (LPCWSTR)(ULONG_PTR)t.cls_ord : (LPCWSTR)u"#32770";
    static const WCHAR empty[1] = { 0 };
    HWND h = CreateWindowExW_(ex, cls, t.title ? t.title : empty, style, x, y, w, hgt, owner, menu, inst, nullptr);
    if (!h) return bail();
    cu->menu = nullptr;   /* window now owns menu */
    if (tt_window *tw = tt_window_get(h)) { tw->is_dialog = true; tw->dlgproc_unicode = !ansi; }
    {
        dialog *old_d = nullptr;
        dialog *roll_d = nullptr;
        {
            tt::ScopedLock l(dlg_lock);
            auto it = dialogs.find(h);
            if (it != dialogs.end()) {
                it->second->dead = true;
                old_d = it->second;
            }
            __atomic_add_fetch(&d->refs, 1u, __ATOMIC_RELAXED);   /* map's ref */
            dialogs[h] = d;
            dlg_bloom_add_locked(h);
            tt_window *tw = tt_window_get(h);
            if (!tw || __atomic_load_n(&tw->destroyed, __ATOMIC_SEQ_CST)) {
                dialogs.erase(h);
                dlg_bloom_sync_locked();
                d->dead = true;
                roll_d = d;
            }
        }
        tt::ctl_release(old_d);
        tt::ctl_release(roll_d);
    }
    /* a builtin dialog's procedure (message box, common dialogs, property sheet) is stored as its image thunk: the
     * program reads these bytes itself (GetWindowLongPtr), and DefDlgProc calls what they hold */
    if (ansi) {
        FN("user32", LONG_PTR (WINAPI *)(HWND, int, LONG_PTR), SetWindowLongPtrA);
        SetWindowLongPtrA_(h, DWLP_DLGPROC, (LONG_PTR)tt_image_proc((const void *)proc));
    } else {
        set_long(h, DWLP_DLGPROC, (LONG_PTR)tt_image_proc((const void *)proc));
    }
    if (d->font && proc) {
        send(h, WM_SETFONT_, (WPARAM)d->font, FALSE);
        if (d->dead || !is_window(h)) return bail();
    }

    /* the controls */
    bool made_child = false;
    for (const item_tpl &it : *items.v) {
        if (!it.cls && !it.cls_ord) {
            if (t.style & DS_NOFAILCREATE) continue;
            destroy_window(h);
            tt_set_last_error(0);
            return bail();
        }
        LPCWSTR icls = it.cls ? it.cls : (LPCWSTR)class_from_ordinal(it.cls_ord);
        if (!icls) icls = (LPCWSTR)(ULONG_PTR)it.cls_ord;
        WCHAR ord_title[3] = { 0xFFFF, it.title_ord, 0 };                  /* Windows passes resource titles as {0xFFFF, id} */
        LPCWSTR ititle = it.title ? it.title : it.title_ord ? ord_title : empty;
        DWORD istyle = (it.style | WS_CHILD_) & ~WS_POPUP_;
        DWORD iex = it.exstyle | WS_EX_NOPARENTNOTIFY;
        auto is_edit_cls = [](const WCHAR *s) {
            static const char e[] = "edit";
            for (int k = 0; k < 4; k++) if (!s[k] || (s[k] | 0x20) != (WCHAR)e[k]) return false;
            return s[4] == 0;
        };
        /* Windows 4.0+ dialog templates convert WS_BORDER to WS_EX_CLIENTEDGE on Edit controls and WS_POPUP items */
        if (((it.cls_ord == 0x81 || (it.cls && is_edit_cls(it.cls))) || (it.style & WS_POPUP_)) && (istyle & 0x00800000u /* WS_BORDER */)) {
            istyle &= ~0x00800000u;
            iex |= 0x00000200u /* WS_EX_CLIENTEDGE */;
        }
        HWND c = CreateWindowExW_(iex, icls, ititle, istyle,
                                  dlu_x(d, it.x), dlu_y(d, it.y), dlu_x(d, it.cx), dlu_y(d, it.cy), h, (HMENU)(INT_PTR)(int32_t)it.id, inst, (void *)it.data);
        if (d->dead || !is_window(h)) return bail();
        if (!c) {
            if (t.style & DS_NOFAILCREATE) continue;
            /* Win11 26100: modeless CreateDialogIndirectParam keeps ERROR_CANNOT_FIND_WND_CLASS when no earlier
             * control was created; modal DialogBoxParam and multi-control teardown leave 0 (dialog.c:1949) */
            DWORD err = (made_child || modal) ? 0 : tt_get_last_error();
            destroy_window(h);
            tt_set_last_error(err);
            return bail();
        }
        made_child = true;
        if (d->font) send(c, WM_SETFONT_, (WPARAM)d->font, FALSE);
        if (d->dead || !is_window(h)) return bail();
        if (!d->defid && (dlgcode(c, nullptr) & DLGC_DEFPUSHBUTTON)) d->defid = it.id;
        if (d->dead || !is_window(h)) return bail();
    }
    if (!d->defid) d->defid = IDOK;

    /* WM_INITDIALOG: wParam is the control that would get the focus; TRUE asks the system to focus it */
    if (proc) {
        HWND first = next_tab(h, nullptr, false);
        if (!first) first = first_child_control(h);
        if (send(h, WM_INITDIALOG_, (WPARAM)first, param) && !d->dead && is_window(h)) {
            if (!(t.style & DS_CONTROL) || show) {
                HWND f = next_tab(h, nullptr, false);
                if (!f) f = first_child_control(h);
                if (f && is_window(f)) focus_control(h, f);
                else if (!(t.style & WS_CHILD_)) set_focus(h);
            }
        } else if (!d->dead && is_window(h)) {
            /* FALSE: the procedure set the focus itself; it is the control activation restores */
            HWND f = get_focus();
            if (f && is_child(h, f)) d->focus = f;
        }
    }
    if (d->dead || !is_window(h)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return bail();
    }
    if (show && !modal && !d->ended) {
        show_dialog(h);
        if (!d->dead && is_window(h)) tt_ux_dialog_erase(h);
    }
    if (d->dead || !is_window(h)) return bail();
    create_undo.end();
    delete cu;
    tt_set_last_error(0);
    return h;
}

void show_dialog(HWND h)
{
    if (visible(h)) return;
    if (style_of(h) & WS_CHILD_) { show_window(h, 5 /* SW_SHOW */); return; }
    send(h, WM_SHOWWINDOW_, TRUE, 0);
    if (!is_window(h)) return;
    FN("user32", HWND (WINAPI *)(HWND), SetActiveWindow);
    FN("user32", BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT), SetWindowPos);
    FN("user32", LONG_PTR (WINAPI *)(HWND, int), GetWindowLongPtrW);
    DWORD ex = GetWindowLongPtrW_ ? (DWORD)GetWindowLongPtrW_(h, -20 /* GWL_EXSTYLE */) : 0;
    if (SetActiveWindow_ && !(style_of(h) & WS_DISABLED_) && !(ex & 0x08000000u /* WS_EX_NOACTIVATE */))
        SetActiveWindow_(h);
    if (!is_window(h)) return;
    if (SetWindowPos_)
        SetWindowPos_(h, nullptr, 0, 0, 0, 0, 0x0040 /* SWP_SHOWWINDOW */ | 0x0010 /* SWP_NOACTIVATE */ | 0x0001 /* SWP_NOSIZE */ | 0x0002 /* SWP_NOMOVE */);
    else
        show_window(h, 5 /* SW_SHOW */);
}

INT_PTR modal_loop(HWND h, HWND owner)
{
    dlg_ref dr = info(h);
    dialog *d = dr.get();
    if (!d) return -1;
    HWND idle_owner = d->owner;
    if (!idle_owner && owner) {
        FN("user32", HWND (WINAPI *)(HWND, UINT), GetAncestor);
        auto step_up = [&](HWND cur) -> HWND {
            if (!cur || !(style_of(cur) & WS_CHILD_)) return nullptr;
            HWND up = GetAncestor_(cur, 1 /* GA_PARENT */);
            return (up && up != cur && is_window(up)) ? up : nullptr;
        };
        idle_owner = owner;
        HWND slow = owner;
        bool step_slow = false;
        while (HWND up = step_up(idle_owner)) {
            idle_owner = up;
            if (step_slow) slow = step_up(slow);
            step_slow = !step_slow;
            if (idle_owner == slow) break;
        }
    }
    FN("user32", BOOL (WINAPI *)(void), ReleaseCapture);
    if (ReleaseCapture_) ReleaseCapture_();
    FN("user32", BOOL (WINAPI *)(MSG *, HWND, UINT, UINT, UINT), PeekMessageW);
    FN("user32", BOOL (WINAPI *)(void), WaitMessage);
    FN("user32", BOOL (WINAPI *)(const MSG *), TranslateMessage);
    FN("user32", LRESULT (WINAPI *)(const MSG *), DispatchMessageW);
    FN("user32", BOOL (WINAPI *)(HWND, MSG *), IsDialogMessageW);
    FN("user32", void (WINAPI *)(int), PostQuitMessage);
    tt::GuestScratch<MSG> m_buf;
    tt::UnwindUndo m_undo(m_buf.heap ? (void *)m_buf.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    MSG *mp = m_buf ? m_buf.get() : &m_buf.local;
    bool shown = visible(h);
    bool idle_sent = false;
    bool quit_exit = false;
    while (!d->dead && is_window(h) && !d->ended) {
        if (!PeekMessageW_(mp, nullptr, 0, 0, 1 /* PM_REMOVE */)) {
            if (!shown && !d->ended && is_window(h)) { shown = true; show_dialog(h); continue; }
            if (!idle_sent && idle_owner && !(style_of(h) & DS_NOIDLEMSG)) { idle_sent = true; send(idle_owner, WM_ENTERIDLE_, 0 /* MSGF_DIALOGBOX */, (LPARAM)h); }
            if (d->dead || !is_window(h) || d->ended) break;
            WaitMessage_();
            continue;
        }
        idle_sent = false;
        if (mp->message == WM_QUIT_) {
            PostQuitMessage_((int)mp->wParam);
            quit_exit = true;
            break;
        }
        if (!shown && (mp->message == 0x000Fu /* WM_PAINT */ || mp->message == 0x0113u /* WM_TIMER */) &&
            !d->dead && !d->ended && is_window(h)) {
            shown = true;
            show_dialog(h);
        }
        if (!IsDialogMessageW_(h, mp)) { TranslateMessage_(mp); DispatchMessageW_(mp); }
    }
    FN("user32", void (WINAPI *)(DWORD, HWND, LONG, LONG), NotifyWinEvent);
    if (NotifyWinEvent_ && is_window(h)) NotifyWinEvent_(0x0011 /* EVENT_SYSTEM_DIALOGEND */, h, 0, 0);
    INT_PTR r = d->ended ? d->result : (quit_exit ? 1 : 0);
    /* Win11: only EndDialog (and creation failure bail()) re-enable the owner; WM_QUIT / DestroyWindow leave it disabled. */
    if (is_window(h)) destroy_window(h);
    return r;
}

const void *find_template(HINSTANCE inst, LPCWSTR name, bool ansi_name, size_t *size)
{
    FN("kernel32", HANDLE (WINAPI *)(HINSTANCE, LPCWSTR, LPCWSTR), FindResourceW);
    FN("kernel32", HANDLE (WINAPI *)(HINSTANCE, LPCSTR, LPCSTR), FindResourceA);
    FN("kernel32", HANDLE (WINAPI *)(HINSTANCE, HANDLE), LoadResource);
    FN("kernel32", void *(WINAPI *)(HANDLE), LockResource);
    FN("kernel32", DWORD (WINAPI *)(HINSTANCE, HANDLE), SizeofResource);
    HANDLE res = ansi_name ? FindResourceA_(inst, (LPCSTR)name, (LPCSTR)(ULONG_PTR)5) : FindResourceW_(inst, name, (LPCWSTR)(ULONG_PTR)5 /* RT_DIALOG */);
    if (!res) return nullptr;
    HANDLE g = LoadResource_(inst, res);
    if (!g) return nullptr;
    if (size) *size = (size_t)SizeofResource_(inst, res);
    return LockResource_(g);
}

} // namespace

/* DefDlgProcA/W: the dialog procedure gets the message in the kind it came in (user32 translated it for
 * this procedure's kind), the rest goes to DefWindowProcA/W. A dialog made by the A functions has
 * DefDlgProcA (user32 create_window), so an ANSI dialog procedure sees ANSI text and characters (review 99
 * M3: every dialog was Unicode and its ANSI procedure got UTF-16) */
static LRESULT def_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp, bool ansi)
{
    if (!is_window(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    tt_window *tw = tt_window_get(h);
    /* ValidateDialogPwnd: a window without the dialog's extra bytes is no dialog (its own bytes are not
     * DWLP_MSGRESULT/DWLP_DLGPROC); WM_NCCREATE then fails and no window is made. Any message makes one with them
     * a #32770 (RealGetWindowClass, Win11) */
    if (!tw || tw->wnd_extra < DLGWINDOWEXTRA) { tt_set_last_error(1420 /* ERROR_WINDOW_NOT_DIALOG */); return 0; }
    tt_set_real_class(h, "#32770");
    if (!tw->is_dialog) { tw->is_dialog = true; tw->dlgproc_unicode = !ansi; }
    dlg_ref dr = info(h);
    extern void *tt_dlgproc_raw(HWND h);
    DLGPROC p = (DLGPROC)tt_dlgproc_raw(h);
    set_long(h, DWLP_MSGRESULT, 0);
    INT_PTR r = call_dlgproc(p, h, m, wp, lp);
    /* Windows frees dialog state on WM_NCDESTROY even when DLGPROC returns non-zero */
    if (m == WM_NCDESTROY_) {
        cleanup_dialog(h);
        if (!is_window(h)) return 0;
        return r ? get_long(h, DWLP_MSGRESULT) : dialog_default(h, m, wp, lp, ansi);
    }
    if ((dr && dr->dead) || !is_window(h)) return returns_directly(m) ? r : 0;
    dr.reset();
    if (!r) return dialog_default(h, m, wp, lp, ansi);
    return returns_directly(m) ? r : get_long(h, DWLP_MSGRESULT);
}
static WINAPI LRESULT tt_DefDlgProcW(HWND h, UINT m, WPARAM wp, LPARAM lp) { return def_dlg_proc(h, m, wp, lp, false); }
static WINAPI LRESULT tt_DefDlgProcA(HWND h, UINT m, WPARAM wp, LPARAM lp) { return def_dlg_proc(h, m, wp, lp, true); }
/* user32.cpp: an A-made dialog gets DefDlgProcA; both take messages in their own kind */
extern const void *const tt_defdlgproc_w = (const void *)tt_DefDlgProcW;
extern const void *const tt_defdlgproc_a = (const void *)tt_DefDlgProcA;

static WINAPI HWND tt_CreateDialogIndirectParamW(HINSTANCE inst, const void *tpl, HWND owner, DLGPROC proc, LPARAM param)
{ return create(inst, tpl, SIZE_MAX, owner, proc, param, false, false); }
static WINAPI HWND tt_CreateDialogIndirectParamA(HINSTANCE inst, const void *tpl, HWND owner, DLGPROC proc, LPARAM param)
{ return create(inst, tpl, SIZE_MAX, owner, proc, param, false, true); }
static WINAPI HWND tt_CreateDialogIndirectParamAorW(HINSTANCE inst, const void *tpl, HWND owner, DLGPROC proc, LPARAM param, DWORD flags)
{ return create(inst, tpl, SIZE_MAX, owner, proc, param, false, !(flags & 2)); }
static WINAPI HWND tt_CreateDialogParamW(HINSTANCE inst, LPCWSTR name, HWND owner, DLGPROC proc, LPARAM param)
{ size_t sz = 0; const void *t = find_template(inst, name, false, &sz); return t ? create(inst, t, sz, owner, proc, param, false, false) : nullptr; }
static WINAPI HWND tt_CreateDialogParamA(HINSTANCE inst, LPCSTR name, HWND owner, DLGPROC proc, LPARAM param)
{ size_t sz = 0; const void *t = find_template(inst, (LPCWSTR)name, true, &sz); return t ? create(inst, t, sz, owner, proc, param, false, true) : nullptr; }

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static WINAPI INT_PTR tt_DialogBoxIndirectParamW(HINSTANCE inst, const void *tpl, HWND owner, DLGPROC proc, LPARAM param)
{
    if (owner && !is_window(owner)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (!tpl) { ULONG_PTR info[2] = { 0, 0 }; tt_RaiseException(0xC0000005u, 0, 2, info); return -1; }
    bool ended = false; INT_PTR res = -1;
    HWND h = create(inst, tpl, SIZE_MAX, owner, proc, param, true, false, &ended, &res);
    return h ? modal_loop(h, owner) : (ended ? res : -1);
}
static WINAPI INT_PTR tt_DialogBoxIndirectParamA(HINSTANCE inst, const void *tpl, HWND owner, DLGPROC proc, LPARAM param)
{
    if (owner && !is_window(owner)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (!tpl) { ULONG_PTR info[2] = { 0, 0 }; tt_RaiseException(0xC0000005u, 0, 2, info); return -1; }
    bool ended = false; INT_PTR res = -1;
    HWND h = create(inst, tpl, SIZE_MAX, owner, proc, param, true, true, &ended, &res);
    return h ? modal_loop(h, owner) : (ended ? res : -1);
}
static WINAPI INT_PTR tt_DialogBoxIndirectParamAorW(HINSTANCE inst, const void *tpl, HWND owner, DLGPROC proc, LPARAM param, DWORD flags)
{ return (flags & 2) ? tt_DialogBoxIndirectParamW(inst, tpl, owner, proc, param) : tt_DialogBoxIndirectParamA(inst, tpl, owner, proc, param); }
static WINAPI INT_PTR tt_DialogBoxParamW(HINSTANCE inst, LPCWSTR name, HWND owner, DLGPROC proc, LPARAM param)
{
    if (owner && !is_window(owner)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    size_t sz = 0;
    const void *t = find_template(inst, name, false, &sz);
    if (!t) return -1;
    bool ended = false; INT_PTR res = -1;
    HWND h = create(inst, t, sz, owner, proc, param, true, false, &ended, &res);
    return h ? modal_loop(h, owner) : (ended ? res : -1);
}
static WINAPI INT_PTR tt_DialogBoxParamA(HINSTANCE inst, LPCSTR name, HWND owner, DLGPROC proc, LPARAM param)
{
    if (owner && !is_window(owner)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    size_t sz = 0;
    const void *t = find_template(inst, (LPCWSTR)name, true, &sz);
    if (!t) return -1;
    bool ended = false; INT_PTR res = -1;
    HWND h = create(inst, t, sz, owner, proc, param, true, true, &ended, &res);
    return h ? modal_loop(h, owner) : (ended ? res : -1);
}

/* modal: the loop ends and returns result; modeless: just hidden (DestroyWindow ends it) */
static WINAPI BOOL tt_EndDialog(HWND h, INT_PTR result)
{
    if (!is_window(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    dlg_ref dr = info(h);
    dialog *d = dr.get();
    if (!d) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }      /* not a dialog */
    d->result = result;
    d->ended = true;
    /* Windows enables the dialog's current top-level owner (walking up WS_CHILD chains, matching create()),
     * whoever disabled it: a nested dialog that ends enables an owner an outer one had disabled (Wine user32:win) */
    d->owner_disabled = false;
    tt_window *tw = tt_window_get(h);
    HWND reenable = tw ? (tw->parent ? tw->parent : tw->owner) : nullptr;
    if (reenable && is_window(reenable))
        enable_window(reenable, true);   /* before hiding: ShowWindow(SW_HIDE) returns activation to the owner */
    if (!d->dead && is_window(h)) {
        FN("user32", HWND (WINAPI *)(void), GetActiveWindow);
        FN("user32", HWND (WINAPI *)(HWND), SetActiveWindow);
        FN("user32", BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT), SetWindowPos);
        bool was_active = GetActiveWindow_ && GetActiveWindow_() == h;
        if (SetWindowPos_)
            SetWindowPos_(h, nullptr, 0, 0, 0, 0, 0x0080 /* SWP_HIDEWINDOW */ | 0x0010 /* SWP_NOACTIVATE */ | 0x0004 /* SWP_NOZORDER */ | 0x0002 /* SWP_NOMOVE */ | 0x0001 /* SWP_NOSIZE */);
        else
            show_window(h, 0 /* SW_HIDE */);
        if (was_active && SetActiveWindow_) {
            if (reenable && is_window(reenable) && visible(reenable) && enabled(reenable))
                SetActiveWindow_(reenable);
            else if (GetActiveWindow_() == h)
                SetActiveWindow_(nullptr);
        }
        if (!d->dead && is_window(h)) {
            FN("user32", BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM), PostMessageW);
            PostMessageW_(h, 0 /* WM_NULL: wake the modal loop */, 0, 0);
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_IsDialogMessageW(HWND dlg, MSG *m)
{
    if (!dlg || !m || !is_window(dlg)) return FALSE;
    if (tt_msg_filter(m, 0 /* MSGF_DIALOGBOX */)) return TRUE;   /* (message boxes run a dialog too) */
    if (m->hwnd != dlg && !is_child(dlg, m->hwnd)) return FALSE;
    FN("user32", BOOL (WINAPI *)(const MSG *), TranslateMessage);
    FN("user32", LRESULT (WINAPI *)(const MSG *), DispatchMessageW);
    FN("user32", SHORT (WINAPI *)(int), GetKeyState);
    HWND focus = m->hwnd;
    switch (m->message) {
    case WM_KEYDOWN_: {
        UINT code = dlgcode(focus, m);
        if (code & (DLGC_WANTALLKEYS | DLGC_WANTMESSAGE)) break;
        switch (m->wParam) {
        case 0x09:                                                                    /* VK_TAB */
            if (code & DLGC_WANTTAB) break;
            if (HWND next = next_tab(dlg, focus, GetKeyState_(0x10) < 0))
                focus_control(dlg, next);
            return TRUE;
        case 0x25: case 0x26: case 0x27: case 0x28: {                                 /* arrows */
            if (code & DLGC_WANTARROWS) break;
            HWND n = next_group(dlg, focus, m->wParam == 0x25 || m->wParam == 0x26);
            if (n && n != focus) {
                UINT ncode = dlgcode(n, m);
                focus_control(dlg, n);
                if ((ncode & DLGC_RADIOBUTTON) && (style_of(n) & 0xF) == 9 /* BS_AUTORADIOBUTTON */ && !send(n, 0x00F0 /* BM_GETCHECK */, 0, 0))
                    send(n, 0x00F5 /* BM_CLICK */, 1, 0);
            }
            return TRUE;
        }
        case 0x1B: case 0x03:                                                         /* VK_ESCAPE, VK_CANCEL */
            send(dlg, WM_COMMAND_, MAKELONG_(IDCANCEL, 0), (LPARAM)dlg_item(dlg, IDCANCEL));
            return TRUE;
        case 0x0D: case 0x2B: {                                                       /* VK_RETURN, VK_EXECUTE */
            HWND gf = get_focus();
            if (gf && is_child(dlg, gf) && (dlgcode(gf, nullptr) & DLGC_DEFPUSHBUTTON)) {
                tt_window *w = tt_window_get(gf);
                if (w && enabled(gf)) send(dlg, WM_COMMAND_, MAKELONG_(LOWORD_(w->id), 0 /* BN_CLICKED */), (LPARAM)gf);
                return TRUE;
            }
            DWORD def = (DWORD)send(dlg, DM_GETDEFID, 0, 0);
            HWND b = nullptr;
            UINT id = IDOK;
            if (HIWORD_(def) == DC_HASDEFID) {
                id = LOWORD_(def);
                b = dlg_item(dlg, (int)id);
                if (!b) {
                    std::vector<HWND> v;
                    collect(dlg, v);
                    for (HWND c : v) {
                        tt_window *w = tt_window_get(c);
                        if (w && LOWORD_(w->id) == id) { b = c; break; }
                    }
                }
            } else {
                /* Non-dialog windows (DefWindowProc returns 0 for DM_GETDEFID): find BS_DEFPUSHBUTTON child */
                tt::BoxVec<HWND> v;
                if (v.v) {
                    collect(dlg, *v.v);
                    for (HWND c : *v.v) {
                        if (dlgcode(c, nullptr) & DLGC_DEFPUSHBUTTON) {
                            b = c;
                            tt_window *w = tt_window_get(c);
                            id = w ? LOWORD_(w->id) : IDOK;
                            break;
                        }
                    }
                }
                if (!b) b = dlg_item(dlg, IDOK);
            }
            if (!b || enabled(b)) {
                HWND target = dlg;
                if (b) {
                    tt_window *bw = tt_window_get(b);
                    if (bw && bw->parent && bw->parent != dlg) target = bw->parent;
                }
                send(target, WM_COMMAND_, MAKELONG_(id, 0), (LPARAM)b);
            }
            return TRUE;
        }
        }
        break;
    }
    case WM_CHAR_: {
        UINT code = dlgcode(focus, m);
        if (code & (DLGC_WANTCHARS | DLGC_WANTALLKEYS | DLGC_WANTMESSAGE)) break;
        if (m->wParam == '\t' && !(code & DLGC_WANTTAB)) return TRUE;               /* the Tab already moved the focus */
        if (m->wParam == '\r' || m->wParam == 0x1B) return TRUE;
        break;
    }
    }
    TranslateMessage_(m);
    DispatchMessageW_(m);
    return TRUE;
}
/* the ANSI character in UTF-16 for the dialog's controls (bug: the byte reached them as a UTF-16 code);
 * a DBCS lead byte is kept for its trail byte and the message counts as handled */
static WINAPI BOOL tt_IsDialogMessageA(HWND dlg, MSG *m)
{
    if (!m) return tt_IsDialogMessageW(dlg, m);
    if (!dlg || !is_window(dlg)) return FALSE;
    if (m->hwnd != dlg && !is_child(dlg, m->hwnd)) {
        if (tt_msg_filter(m, 0 /* MSGF_DIALOGBOX */)) return TRUE;
        return FALSE;
    }
    tt::GuestScratch<MSG> ws;
    tt::UnwindUndo w_undo(ws.heap ? (void *)ws.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    MSG *wp = ws ? ws.get() : &ws.local;
    *wp = *m;
    if (!tt_msg_char_atow(wp)) return TRUE;
    return tt_IsDialogMessageW(dlg, wp);
}

static WINAPI HWND tt_GetNextDlgTabItem(HWND dlg, HWND ctl, BOOL prev)
{
    if (!is_window(dlg) || (ctl && ctl != dlg && !is_child(dlg, ctl))) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return nullptr; }
    return next_tab(dlg, ctl, prev);
}
static WINAPI HWND tt_GetNextDlgGroupItem(HWND dlg, HWND ctl, BOOL prev)
{
    if (!is_window(dlg) || (ctl && ctl != dlg && !is_child(dlg, ctl))) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return nullptr; }
    return next_group(dlg, ctl, prev);
}
static WINAPI BOOL tt_CheckRadioButton(HWND dlg, int first, int last, int check)
{
    if (!is_window(dlg)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (first > last) { int t = first; first = last; last = t; }
    tt::BoxVec<HWND> v;
    if (!v.v) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    collect(dlg, *v.v);
    bool any = false;
    for (HWND c : *v.v) {
        tt_window *w = tt_window_get(c);
        if (!w || (int)w->id < first || (int)w->id > last) continue;
        send(c, 0x00F1 /* BM_SETCHECK */, (int)w->id == check ? 1 : 0, 0);
        any = true;
    }
    if (!any) { tt_set_last_error(1421 /* ERROR_CONTROL_ID_NOT_FOUND */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_MapDialogRect(HWND h, RECT *r)
{
    dlg_ref dr = info(h);
    dialog *d = dr.get();
    if (!d) {
        tt_window *tw = tt_window_get(h);
        if (!tw || tw->destroyed) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        if (!tw->is_dialog) { tt_set_last_error(1420 /* ERROR_WINDOW_NOT_DIALOG */); return FALSE; }
    }
    if (!r) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(r, sizeof *r)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!d) { *r = {}; return TRUE; }   /* Win11 26100: raw CreateWindowEx("#32770") has (0,0) base units -> TRUE + {0,0,0,0} */
    r->left = dlu_x(d, r->left); r->right = dlu_x(d, r->right);
    r->top = dlu_y(d, r->top); r->bottom = dlu_y(d, r->bottom);
    return TRUE;
}

/* fault-safe, bounds-checked check of a DLGTEMPLATE/DLGTEMPLATEEX (for callers with a known block size) */
bool tt_dialog_template_valid(const void *tpl, size_t limit)
{
    dlg_tpl d;
    return parse_template(tpl, limit, &d, nullptr);
}

void tt_dialog_forget(HWND h) { cleanup_dialog(h); }

/* the "#32770" dialog class for controls.cpp's tt_system_class_proc */
WNDPROC tt_dialog_class_proc(const WCHAR *name, int *wnd_extra, UINT *style)
{
    static const char16_t cls[] = u"#32770";
    for (int i = 0; i < 7; i++) if (name[i] != cls[i]) return nullptr;
    *wnd_extra = DLGWINDOWEXTRA > DWLP_USER + (int)sizeof(LONG_PTR) ? DLGWINDOWEXTRA : DWLP_USER + (int)sizeof(LONG_PTR);
    *style = 0x8 /* CS_DBLCLKS */ | 0x800 /* CS_SAVEBITS */;
    return (WNDPROC)tt_DefDlgProcW;
}

TT_EXPORTS("user32", dialog,
    TT_X(DefDlgProcW), TT_X(DefDlgProcA), TT_X(CreateDialogIndirectParamW), TT_X(CreateDialogIndirectParamA), TT_X(CreateDialogIndirectParamAorW),
    TT_X(CreateDialogParamW), TT_X(CreateDialogParamA), TT_X(DialogBoxIndirectParamW), TT_X(DialogBoxIndirectParamA),
    TT_X(DialogBoxIndirectParamAorW), TT_X(DialogBoxParamW), TT_X(DialogBoxParamA), TT_X(EndDialog), TT_X(IsDialogMessageW),
    TT_X(IsDialogMessageA), { "IsDialogMessage", (void *)tt_IsDialogMessageA }, TT_X(GetNextDlgTabItem), TT_X(GetNextDlgGroupItem),
    TT_X(CheckRadioButton), TT_X(MapDialogRect))
/* user32!DefDlgProcA/W forward to ntdll on Windows; share the exact function pointer so
 * runtime_takes_unicode() (user32_xlate.cpp) and DefDlgProc == NtdllDialogWndProc identity hold */
TT_EXPORTS("ntdll", dialog_ntdll_procs,
    { "NtdllDialogWndProc_A", (void *)tt_DefDlgProcA }, { "NtdllDialogWndProc_W", (void *)tt_DefDlgProcW })
