/*
 * COMBOBOX (user32): simple, drop-down and drop-down list combo boxes built from an EDIT child
 * (id 1001) and a ComboLBox list child (id 1000), as Windows builds them.
 *
 *  - CB_* map onto the list's LB_* (strings, item data, sorting, owner-draw, find/select, heights,
 *    locale, top index, extents) plus the combo's own state: edit selection and limit, the drop-down,
 *    extended UI, dropped width, minimum visible items, COMBOBOXINFO.
 *  - Notifications: CBN_SELCHANGE / SELENDOK / SELENDCANCEL / DROPDOWN / CLOSEUP / EDITCHANGE /
 *    EDITUPDATE / SETFOCUS / KILLFOCUS / DBLCLK as WM_COMMAND to the parent.
 *  - Keyboard (arrows, Home/End/PgUp/PgDn, F4 and Alt+arrows, Enter/Esc while dropped, type-ahead in
 *    drop-down lists) and mouse (button/field clicks, list clicks).
 *  - Owner-draw: the list's WM_MEASUREITEM/DRAWITEM/DELETEITEM/COMPAREITEM reach the parent as
 *    ODT_COMBOBOX from the combo; the selection field is drawn with ODS_COMBOBOXEDIT.
 *  - WM_CTLCOLOREDIT/LISTBOX from the children go to the parent.
 *
 * While open, the drop-down list is an xdg_popup of the combo's toplevel (with a grab: a click
 * elsewhere closes it, WM_CANCELMODE), placed below the combo in screen coordinates and free to
 * leave the window, as Windows' popup list does. Without a Wayland surface (headless, or
 * TITANIA_XDG_POPUP=0) it stays a child of the combo, which then grows to its dropped height while
 * open. As on Windows, the height a drop-down combo is created or sized with is the dropped height;
 * the window keeps the closed height.
 * Strings pass through unconverted: the children are created ANSI for an ANSI combo.
 */
#include "titania.h"
#include "user.h"
#include "controls_ref.h"
#include "nls.h"
#include "util/counting_bloom.h"
#include "util/guest_copy.h"
#include "util/guest_scratch.h"
#include "util/sent_text.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <wctype.h>

#define LOWORD_(l) ((WORD)((ULONG_PTR)(l) & 0xFFFF))
#define HIWORD_(l) ((WORD)(((ULONG_PTR)(l) >> 16) & 0xFFFF))
#define MAKELONG_(a, b) ((LONG)(((WORD)(a)) | ((DWORD)((WORD)(b))) << 16))

void tt_combo_forget(HWND h);
extern "C" void tt_set_real_class(HWND, const char *);
WNDPROC tt_stdctrl_class_proc(const WCHAR *, int *, UINT *);
namespace {

#define FN(dll, n, ...) using n##_t = __VA_ARGS__; static void *n##_slot_ = nullptr; n##_t n##_ = (n##_t)tt_cached_builtin(&n##_slot_, "" dll, "" #n)

typedef LRESULT (WINAPI *wndproc_t)(HWND, UINT, WPARAM, LPARAM);
struct CREATESTRUCT_ { void *params; HINSTANCE inst; HMENU menu; HWND parent; int cy, cx, y, x; LONG style; const void *name, *cls; DWORD exstyle; };
struct WINDOWPOS_ { HWND hwnd, after; int x, y, cx, cy; UINT flags; };
struct MEASUREITEMSTRUCT_ { UINT CtlType, CtlID, itemID, itemWidth, itemHeight; ULONG_PTR itemData; };
struct DRAWITEMSTRUCT_ { UINT CtlType, CtlID, itemID, itemAction, itemState; HWND hwndItem; HDC hDC; RECT rcItem; ULONG_PTR itemData; };
struct DELETEITEMSTRUCT_ { UINT CtlType, CtlID, itemID; HWND hwndItem; ULONG_PTR itemData; };
struct COMPAREITEMSTRUCT_ { UINT CtlType, CtlID; HWND hwndItem; UINT itemID1; ULONG_PTR itemData1; UINT itemID2; ULONG_PTR itemData2; DWORD dwLocaleId; };
struct COMBOBOXINFO_ { DWORD cbSize; RECT rcItem, rcButton; DWORD stateButton; HWND hwndCombo, hwndItem, hwndList; };
struct TEXTMETRICW_ { LONG tmHeight, tmAscent, tmDescent, tmInternalLeading, tmExternalLeading, tmAveCharWidth, tmMaxCharWidth, tmWeight, tmOverhang, tmDigitizedAspectX, tmDigitizedAspectY; WCHAR tmFirstChar, tmLastChar, tmDefaultChar, tmBreakChar; BYTE tmItalic, tmUnderlined, tmStruckOut, tmPitchAndFamily, tmCharSet; };
struct PAINTSTRUCT_ { HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore, fIncUpdate; BYTE rgbReserved[32]; };
struct MSG_ { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; POINT pt; };

enum : UINT {
    CBS_SIMPLE = 1, CBS_DROPDOWN = 2, CBS_DROPDOWNLIST = 3, CBS_OWNERDRAWFIXED = 0x10, CBS_OWNERDRAWVARIABLE = 0x20,
    CBS_AUTOHSCROLL = 0x40, CBS_OEMCONVERT = 0x80, CBS_SORT = 0x100, CBS_HASSTRINGS = 0x200, CBS_NOINTEGRALHEIGHT = 0x400,
    CBS_DISABLENOSCROLL = 0x800, CBS_UPPERCASE = 0x2000, CBS_LOWERCASE = 0x4000,
};
enum { CBN_SELCHANGE = 1, CBN_DBLCLK = 2, CBN_SETFOCUS = 3, CBN_KILLFOCUS = 4, CBN_EDITCHANGE = 5, CBN_EDITUPDATE = 6,
       CBN_DROPDOWN = 7, CBN_CLOSEUP = 8, CBN_SELENDOK = 9, CBN_SELENDCANCEL = 10 };
enum : UINT { LB_ADDSTRING = 0x180, LB_INSERTSTRING = 0x181, LB_DELETESTRING = 0x182, LB_RESETCONTENT = 0x184,
       LB_SETCURSEL = 0x186, LB_GETCURSEL = 0x188, LB_GETTEXT = 0x189, LB_GETTEXTLEN = 0x18A, LB_GETCOUNT = 0x18B,
       LB_SELECTSTRING = 0x18C, LB_GETTOPINDEX = 0x18E, LB_FINDSTRING = 0x18F, LB_GETHORIZONTALEXTENT = 0x193,
       LB_SETHORIZONTALEXTENT = 0x194, LB_SETTOPINDEX = 0x197, LB_GETITEMDATA = 0x199, LB_SETITEMDATA = 0x19A,
       LB_SETITEMHEIGHT = 0x1A0, LB_GETITEMHEIGHT = 0x1A1, LB_FINDSTRINGEXACT = 0x1A2, LB_SETLOCALE = 0x1A5,
       LB_GETLOCALE = 0x1A6, LB_INITSTORAGE = 0x1A8 };
constexpr LRESULT CB_ERR = -1;
constexpr int BORDER = 3, ID_LIST = 1000, ID_EDIT = 1001;

struct Combo : tt::ctl_base {
    Combo *next;        /* the list of live ones, under combos_lock */
    HWND hwnd, parent, edit, list;
    UINT style;
    bool unicode, dropped, extended_ui, focused, pressed, resizing, v6, in_sync;
    bool redraw = true;
    bool popup;         /* the open list is an xdg_popup (else a child) */
    DWORD cancel_tick;  /* when a click outside closed the popup list */
    DWORD search_tick;  /* incremental search timestamp for sorted CBS_DROPDOWNLIST */
    WCHAR search_buf[64];
    int search_len;
    int field_h;        /* the selection field (CB_GETITEMHEIGHT -1) */
    int dropped_h;      /* total height while dropped */
    int dropped_width;  /* CB_SETDROPPEDWIDTH, 0: the combo's width */
    int min_visible;
    int sel_at_drop;
    int closed_w;       /* the width before a wider drop-down */
    HANDLE font;
    wndproc_t edit_old, list_old;
};

UINT type_of(const Combo *c) { UINT t = c->style & 3; return t ? t : CBS_SIMPLE; }
bool has_edit(const Combo *c) { return type_of(c) != CBS_DROPDOWNLIST; }
bool drops(const Combo *c) { return type_of(c) != CBS_SIMPLE; }
bool owner_draw(const Combo *c) { return c->style & (CBS_OWNERDRAWFIXED | CBS_OWNERDRAWVARIABLE); }

LRESULT send(HWND h, UINT m, WPARAM w, LPARAM l) { return tt_send_raw(h, m, w, l); }   /* untranslated: the strings are in the windows' own kind (c->unicode / w->unicode) */
/* The live combo boxes: GetComboBoxInfo answers from any thread without a message (Wine user32:combo
 * test_combo_info: a thread that does not handle messages hung the caller), so it must find the state of a combo box,
 * not of another control, and keep it while the window goes */
pthread_mutex_t combos_lock = PTHREAD_MUTEX_INITIALIZER;
Combo *combos;
tt::CountingBloom<2048> combos_bloom;
inline __attribute__((always_inline)) tt::CtlRef<Combo> find_combo(HWND h)
{
    if (!combos_bloom.may_match((uintptr_t)h)) return {};
    Combo *c = nullptr;
    {
        tt::ScopedLock l(combos_lock);
        c = combos;
        while (c && c->hwnd != h) c = c->next;
        if (c) __atomic_add_fetch(&c->refs, 1u, __ATOMIC_RELAXED);
    }
    return tt::CtlRef<Combo>(c, tt::CtlRef<Combo>::adopt_t{});
}
inline __attribute__((always_inline)) tt::CtlRef<Combo> find_combo_by_edit(HWND eh)
{
    if (combos_bloom.empty()) return {};
    Combo *c = nullptr;
    {
        tt::ScopedLock l(combos_lock);
        c = combos;
        while (c && c->edit != eh) c = c->next;
        if (c) __atomic_add_fetch(&c->refs, 1u, __ATOMIC_RELAXED);
    }
    return tt::CtlRef<Combo>(c, tt::CtlRef<Combo>::adopt_t{});
}
void invalidate(HWND h) { FN("user32", InvalidateRect, BOOL (WINAPI *)(HWND, const RECT *, BOOL)); InvalidateRect_(h, nullptr, TRUE); }
void client(HWND h, RECT *r) { FN("user32", GetClientRect, BOOL (WINAPI *)(HWND, RECT *)); *r = {}; GetClientRect_(h, r); }
void set_pos(HWND h, HWND after, int x, int y, int w, int hh, UINT f) { FN("user32", SetWindowPos, BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT)); SetWindowPos_(h, after, x, y, w, hh, f); }
void show(HWND h, bool on) { FN("user32", ShowWindow, BOOL (WINAPI *)(HWND, int)); ShowWindow_(h, on ? 5 /* SW_SHOW */ : 0); }
void set_focus(HWND h) { FN("user32", SetFocus, HWND (WINAPI *)(HWND)); SetFocus_(h); }
int ctl_id(HWND h) { FN("user32", GetDlgCtrlID, int (WINAPI *)(HWND)); return GetDlgCtrlID_(h); }
int count(Combo *c) { return (int)send(c->list, LB_GETCOUNT, 0, 0); }
int cur(Combo *c) { return (int)send(c->list, LB_GETCURSEL, 0, 0); }
int closed_h(Combo *c) { return c->field_h + 2 * BORDER; }
int width(Combo *c) { RECT r; client(c->hwnd, &r); return r.right - r.left; }
int button_w(void) { FN("user32", GetSystemMetrics, int (WINAPI *)(int)); return GetSystemMetrics_(2 /* SM_CXVSCROLL */); }

void notify(Combo *c, int code)
{
    if (c->parent) send(c->parent, 0x0111 /* WM_COMMAND */, (WPARAM)MAKELONG_(ctl_id(c->hwnd), code), (LPARAM)c->hwnd);
}

/* the font's line height */
int font_height(Combo *c)
{
    FN("user32", GetDC, HDC (WINAPI *)(HWND));
    FN("user32", ReleaseDC, int (WINAPI *)(HWND, HDC));
    FN("gdi32", SelectObject, HANDLE (WINAPI *)(HDC, HANDLE));
    FN("gdi32", GetTextMetricsW, BOOL (WINAPI *)(HDC, TEXTMETRICW_ *));
    HDC dc = GetDC_(c->hwnd);
    HANDLE old = c->font ? SelectObject_(dc, c->font) : nullptr;
    TEXTMETRICW_ tm = {};
    GetTextMetricsW_(dc, &tm);
    if (old) SelectObject_(dc, old);
    ReleaseDC_(c->hwnd, dc);
    return tm.tmHeight > 0 ? tm.tmHeight : 16;
}

/* item heights from the font, or from the parent for owner-draw combos */
void measure(Combo *c)
{
    int fh = font_height(c);
    c->field_h = fh + 2;
    int item_h = fh;
    if (owner_draw(c) && c->parent) {
        tt::GuestScratch<MEASUREITEMSTRUCT_> mi;
        if (mi) {
            tt::UnwindUndo mi_undo(mi.heap ? mi.get() : nullptr, tt::GuestScratchBuf::free_buf);
            *mi.get() = { 3 /* ODT_COMBOBOX */, (UINT)ctl_id(c->hwnd), (UINT)-1, 0, (UINT)(fh + 2), 0 };
            send(c->parent, 0x002C /* WM_MEASUREITEM */, (WPARAM)ctl_id(c->hwnd), (LPARAM)mi.get());
            if (c->dead) return;
            c->field_h = (int)mi->itemHeight;
            if (c->style & CBS_OWNERDRAWFIXED) {
                *mi.get() = { 3, (UINT)ctl_id(c->hwnd), 0, 0, (UINT)fh, 0 };
                send(c->parent, 0x002C, (WPARAM)ctl_id(c->hwnd), (LPARAM)mi.get());
                if (c->dead) return;
                item_h = (int)mi->itemHeight;
            }
        }
    }
    if (!(c->style & CBS_OWNERDRAWVARIABLE)) send(c->list, LB_SETITEMHEIGHT, 0, item_h);
}

RECT field_rect(Combo *c)
{
    int w = width(c);
    RECT r = { BORDER, BORDER, w - BORDER - (drops(c) ? button_w() : 0), BORDER + c->field_h };
    return r;
}
RECT button_rect(Combo *c)
{
    int w = width(c);
    RECT r = { w - BORDER - button_w(), BORDER, w - BORDER, BORDER + c->field_h };
    if (!drops(c)) r = { 0, 0, 0, 0 };
    return r;
}
/* the list's height when shown */
int list_h(Combo *c)
{
    if (!drops(c)) { RECT r; client(c->hwnd, &r); return r.bottom - closed_h(c) > 0 ? r.bottom - closed_h(c) : 0; }
    int ih = (int)send(c->list, LB_GETITEMHEIGHT, 0, 0);
    if (ih <= 0) ih = 16;
    int nc = 2; /* WS_BORDER (1px top + 1px bottom) on ComboLBox */
    int cnt = count(c);
    int avail = c->dropped_h - closed_h(c) - nc;
    if (c->style & CBS_NOINTEGRALHEIGHT) {
        int h = avail > 0 ? avail : 0;
        int64_t total = (int64_t)cnt * ih;
        if (c->v6 && total < h) h = (int)total;
        return h + nc;
    }
    if (c->v6) {
        int n = cnt < c->min_visible ? cnt : c->min_visible;
        if (n < 0) n = 0;
        return n * ih + nc;
    }
    int max_n = avail > 0 ? avail / ih : 0;
    int n = cnt < max_n ? cnt : max_n;
    if (n < 0) n = 0;
    return n * ih + nc;
}

void layout(Combo *c)
{
    int w = width(c);
    RECT f = field_rect(c);
    if (c->edit) set_pos(c->edit, nullptr, f.left, f.top, f.right - f.left, f.bottom - f.top, 0x14 /* SWP_NOZORDER | SWP_NOACTIVATE */);
    int lw = c->dropped && c->dropped_width > w ? c->dropped_width : w;
    if (c->popup) {   /* below the combo, in screen coordinates */
        FN("user32", GetWindowRect, BOOL (WINAPI *)(HWND, RECT *));
        RECT wr; GetWindowRect_(c->hwnd, &wr);
        set_pos(c->list, nullptr, wr.left, wr.top + closed_h(c), lw, list_h(c), 0x14);
    } else set_pos(c->list, nullptr, 0, closed_h(c), lw, list_h(c), 0x14);
}

void combo_release_dc_unwind(void *p)
{
    if (!p) return;
    FN("user32", ReleaseDC, int (WINAPI *)(HWND, HDC));
    if (ReleaseDC_) ReleaseDC_(nullptr, (HDC)p);
}

void combo_end_paint_unwind(void *p)
{
    HDC dc = (HDC)p;
    if (!dc) return;
    FN("user32", WindowFromDC, HWND (WINAPI *)(HDC));
    FN("user32", EndPaint, BOOL (WINAPI *)(HWND, const PAINTSTRUCT_ *));
    FN("user32", ReleaseDC, int (WINAPI *)(HWND, HDC));
    HWND w = WindowFromDC_ ? WindowFromDC_(dc) : nullptr;
    if (w && EndPaint_) { PAINTSTRUCT_ ps = {}; ps.hdc = dc; EndPaint_(w, &ps); }
    else if (ReleaseDC_) ReleaseDC_(nullptr, dc);
}

void paint_field_now(Combo *c, int i)
{
    if (c->edit || !c->redraw) return;
    FN("user32", IsWindowVisible, BOOL (WINAPI *)(HWND));
    FN("user32", GetDC, HDC (WINAPI *)(HWND));
    FN("user32", ReleaseDC, int (WINAPI *)(HWND, HDC));
    FN("user32", IsWindowEnabled, BOOL (WINAPI *)(HWND));
    if (!IsWindowVisible_(c->hwnd)) return;
    HDC dc = GetDC_(c->hwnd);
    if (!dc) return;
    tt::UnwindUndo dc_undo(dc, combo_release_dc_unwind);
    if (c->parent) send(c->parent, 0x0133 /* WM_CTLCOLOREDIT */, (WPARAM)dc, (LPARAM)c->hwnd);
    if (!c->dead && owner_draw(c) && c->parent) {
        bool hot = c->focused && !c->dropped;
        bool enabled = IsWindowEnabled_(c->hwnd);
        RECT f = field_rect(c);
        ULONG_PTR idata = i >= 0 ? (ULONG_PTR)send(c->list, LB_GETITEMDATA, (WPARAM)i, 0) : 0;
        if (!c->dead) {
            tt::GuestScratch<DRAWITEMSTRUCT_> di;
            if (di) {
                tt::UnwindUndo di_undo(di.heap ? di.get() : nullptr, tt::GuestScratchBuf::free_buf);
                *di.get() = { 3 /* ODT_COMBOBOX */, (UINT)ctl_id(c->hwnd), (UINT)i, 1 /* ODA_DRAWENTIRE */,
                              (UINT)(0x1000 /* ODS_COMBOBOXEDIT */ | (hot ? 0x11 /* ODS_SELECTED | ODS_FOCUS */ : 0) | (enabled ? 0 : 4 /* ODS_DISABLED */)),
                              c->hwnd, dc, f, idata };
                send(c->parent, 0x002B /* WM_DRAWITEM */, (WPARAM)ctl_id(c->hwnd), (LPARAM)di.get());
            }
        }
    }
    dc_undo.end();
    ReleaseDC_(c->hwnd, dc);
}
/* text of the list's item i, in the combo box's kind of characters */
__attribute__((always_inline)) inline tt::ItemText item_text(Combo *c, int i)
{
    return { [c](UINT m, WPARAM w, LPARAM l) { return send(c->list, m, w, l); }, LB_GETTEXT, (WPARAM)i, c->unicode };
}
/* the field's text from the list's selection */
void sync_text(Combo *c, bool immediate_paint = false)
{
    int i = cur(c);
    if (!c->edit) {
        if (immediate_paint && i >= 0) {
            item_text(c, i);   /* only for its messages */
            if (!c->dead) paint_field_now(c, i);
        }
        if (!c->dead) invalidate(c->hwnd);
        return;
    }
    if (i < 0) {
        tt::GuestScratch<WCHAR> empty;
        if (empty) {
            tt::UnwindUndo empty_undo(empty.heap ? empty.get() : nullptr, tt::GuestScratchBuf::free_buf);
            bool prev_sync = c->in_sync;
            c->in_sync = true;
            send(c->edit, 0x000C /* WM_SETTEXT */, 0, (LPARAM)empty.get());
            c->in_sync = prev_sync;
        }
        if (!c->dead && c->focused) send(c->edit, 0x00B1 /* EM_SETSEL */, 0, 0x7FFFFFFF /* INT_MAX */);
        return;
    }
    {
        tt::ItemText t = item_text(c, i);
        if (!t.data) return;
        if (!c->dead) {
            bool prev_sync = c->in_sync;
            c->in_sync = true;
            send(c->edit, 0x000C, 0, (LPARAM)t.data);
            c->in_sync = prev_sync;
        }
    }
    if (!c->dead && c->focused) send(c->edit, 0x00B1 /* EM_SETSEL */, 0, 0x7FFFFFFF /* INT_MAX */);
}

void drop(Combo *c, bool on)
{
    if (!drops(c) || !c->list || c->dropped == on) return;
    tt_window *lw_style = tt_window_get(c->list);
    bool keep_vscroll = lw_style && (lw_style->style & 0x00200000u /* WS_VSCROLL */);
    auto restore_vscroll = [&]() {
        if (keep_vscroll) {
            if (tt_window *tw = tt_window_get(c->list)) tw->style |= 0x00200000u;
        }
    };
    if (on) {
        c->search_len = 0;
        notify(c, CBN_DROPDOWN);
        if (c->dead) return;
        c->sel_at_drop = cur(c);
        c->dropped = true;
        if (tt_window *tw = tt_window_get(c->list)) tw->exstyle |= 0x8u /* WS_EX_TOPMOST */;
        int w = width(c), lw = c->dropped_width > w ? c->dropped_width : w;
        c->closed_w = w;
        c->popup = tt_window_set_popup(c->list, c->hwnd, true);
        if (!c->popup) {   /* the child list: the combo grows over what is below it */
            c->resizing = true;
            set_pos(c->hwnd, (HWND)0 /* HWND_TOP */, 0, 0, lw, closed_h(c) + list_h(c), 0x12 /* SWP_NOMOVE | SWP_NOACTIVATE */);
            c->resizing = false;
        }
        layout(c);
        int i = cur(c);
        if (i >= 0) send(c->list, LB_SETTOPINDEX, (WPARAM)i, 0);
        show(c->list, true);
        restore_vscroll();
    } else {
        show(c->list, false);
        c->dropped = false;
        if (c->popup) {   /* back to a hidden child */
            c->popup = false;
            tt_window_set_popup(c->list, c->hwnd, false);
            layout(c);
            restore_vscroll();
            notify(c, CBN_CLOSEUP);
            if (!c->dead) invalidate(c->hwnd);
            return;
        }
        FN("user32", GetWindowRect, BOOL (WINAPI *)(HWND, RECT *));
        RECT big; GetWindowRect_(c->hwnd, &big);
        c->resizing = true;
        set_pos(c->hwnd, nullptr, 0, 0, c->closed_w, closed_h(c), 0x16 /* SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE */);
        c->resizing = false;
        layout(c);
        restore_vscroll();
        /* the parent repaints what the list covered */
        FN("user32", MapWindowPoints, int (WINAPI *)(HWND, HWND, POINT *, UINT));
        FN("user32", InvalidateRect, BOOL (WINAPI *)(HWND, const RECT *, BOOL));
        if (c->parent) { MapWindowPoints_(nullptr, c->parent, (POINT *)&big, 2); InvalidateRect_(c->parent, &big, TRUE); }
        notify(c, CBN_CLOSEUP);
    }
    if (!c->dead) invalidate(c->hwnd);
}
void cleanup_popup(Combo *c)
{
    if (!drops(c) || !c->list) return;
    HWND l = c->list;
    bool was_popup = c->popup;
    c->list = nullptr;
    c->dropped = false;
    c->popup = false;
    if (was_popup) {
        show(l, false);
        tt_window_set_popup(l, c->hwnd, false);
    }
    tt_window *lw = tt_window_get(l);
    if (lw && !lw->destroyed && (was_popup || lw->parent == c->hwnd || lw->owner == c->hwnd)) {
        FN("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
        if (DestroyWindow_) DestroyWindow_(l);
    }
}
void close_up(Combo *c, bool ok)
{
    if (!c->dropped) return;
    notify(c, ok ? CBN_SELENDOK : CBN_SELENDCANCEL);
    if (c->dead) return;
    drop(c, false);
}

/* a selection change made by the user */
void user_select(Combo *c, int i)
{
    int n = count(c);
    if (n <= 0) return;
    if (i < 0) i = 0;
    if (i >= n) i = n - 1;
    if (i == cur(c)) return;
    send(c->list, LB_SETCURSEL, (WPARAM)i, 0);
    if (c->dead) return;
    /* Windows sends CBN_SELCHANGE before updating the edit child text (the list selection is already updated). */
    notify(c, CBN_SELCHANGE);
    if (c->dead) return;
    sync_text(c);
}

/* keys for the combo (drop-down lists) or routed from its edit */
bool key(Combo *c, UINT vk, bool alt)
{
    int i = cur(c), page = c->dropped ? list_h(c) / ((int)send(c->list, LB_GETITEMHEIGHT, 0, 0) ? (int)send(c->list, LB_GETITEMHEIGHT, 0, 0) : 1) : 1;
    if (page < 1) page = 1;
    if (vk == 0x73 /* VK_F4 */ || (alt && (vk == 0x26 || vk == 0x28))) {
        if (!drops(c)) return false;
        if (c->dropped) close_up(c, true); else drop(c, true);
        return true;
    }
    switch (vk) {
    case 0x28: if (c->extended_ui && drops(c) && !c->dropped) { drop(c, true); return true; } user_select(c, i < 0 ? 0 : i + 1); return true;   /* VK_DOWN */
    case 0x26: user_select(c, i < 0 ? 0 : i - 1); return true;   /* VK_UP */
    case 0x0D: if (c->dropped) { close_up(c, true); return true; } return false;   /* VK_RETURN */
    case 0x1B:   /* VK_ESCAPE: back to the selection before the drop */
        if (!c->dropped) return false;
        if (cur(c) != c->sel_at_drop) { send(c->list, LB_SETCURSEL, (WPARAM)c->sel_at_drop, 0); if (!c->dead) sync_text(c); }
        if (!c->dead) close_up(c, false);
        return true;
    }
    if (has_edit(c)) return false;   /* the edit handles the rest */
    switch (vk) {
    case 0x24: user_select(c, 0); return true;             /* VK_HOME */
    case 0x23: user_select(c, count(c) - 1); return true;  /* VK_END */
    case 0x21: user_select(c, i - page); return true;      /* VK_PRIOR */
    case 0x22: user_select(c, i + page); return true;      /* VK_NEXT */
    }
    return false;
}

/* focus entering or leaving the combo (its edit and list count as the combo) */
void focus_change(Combo *c, bool gained, HWND other)
{
    if (!gained && other && (other == c->hwnd || other == c->edit || other == c->list)) return;
    if (gained == c->focused) return;
    c->focused = gained;
    if (gained) {
        if (c->edit) send(c->edit, 0x00B1 /* EM_SETSEL */, 0, 0x7FFFFFFF /* INT_MAX */);
        if (c->dead) return;
        notify(c, CBN_SETFOCUS);
    } else {
        if (c->dropped) {
            close_up(c, false);
        } else if (drops(c)) {
            /* Win11 26100 (user32:msg:8264,8278): CBKillFocusHelper calls CBHideListBoxWindow -> WM_LBUTTONUP + CBN_SELENDCANCEL */
            send(c->hwnd, 0x0202 /* WM_LBUTTONUP */, 0, (LPARAM)-1);
            if (c->dead) return;
            notify(c, CBN_SELENDCANCEL);
        }
        if (c->dead) return;
        if (c->edit) send(c->edit, 0x00B1, 0, 0);
        if (c->dead) return;
        notify(c, CBN_KILLFOCUS);
    }
    if (!c->dead) invalidate(c->hwnd);
}

/* the list: a click outside the popup list (the compositor ends its grab) closes it */
LRESULT WINAPI list_sub(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    FN("user32", GetParent, HWND (WINAPI *)(HWND));
    tt_window *lw = tt_window_get(h);
    HWND owner = lw ? (lw->parent ? lw->parent : lw->owner) : GetParent_(h);
    tt::CtlRef<Combo> pin = tt::ctl_pin<Combo>(owner);
    Combo *c = pin.get();
    if (!c || !c->list_old) {
        FN("user32", DefWindowProcW, wndproc_t);
        return DefWindowProcW_ ? DefWindowProcW_(h, m, wp, lp) : 0;
    }
    WNDPROC old = (WNDPROC)c->list_old;
    if (m == 0x001F /* WM_CANCELMODE */ && c->dropped && c->popup) {
        FN("kernel32", GetTickCount, DWORD (WINAPI *)(void));
        c->cancel_tick = GetTickCount_();
        close_up(c, false);
        if (c->dead) return 0;
    }
    LRESULT r = tt_call_proc_raw(old, h, m, wp, lp);
    if (c->dead) return r;
    if (m == 0x0202 /* WM_LBUTTONUP */ && c->dropped) {
        sync_text(c);
        if (!c->dead) close_up(c, true);
    }
    return r;
}
LRESULT WINAPI edit_sub(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    FN("user32", GetParent, HWND (WINAPI *)(HWND));
    tt::CtlRef<Combo> pin = find_combo(GetParent_(h));
    Combo *c = pin.get();
    if (!c || c->edit != h) {
        /* Reparented out of its ComboBox (or parent destroyed): forward to original Edit proc without Combo interception. */
        tt::CtlRef<Combo> orig = find_combo_by_edit(h);
        if (orig && orig->edit_old) return tt_call_proc_raw((WNDPROC)orig->edit_old, h, m, wp, lp);
        int ex = 0; UINT st = 0;
        if (WNDPROC ep = tt_stdctrl_class_proc((const WCHAR *)u"Edit", &ex, &st))
            return tt_call_proc_raw(ep, h, m, wp, lp);
        FN("user32", DefWindowProcW, wndproc_t);
        return DefWindowProcW_ ? DefWindowProcW_(h, m, wp, lp) : 0;
    }
    if (!c->edit_old) {
        FN("user32", DefWindowProcW, wndproc_t);
        return DefWindowProcW_ ? DefWindowProcW_(h, m, wp, lp) : 0;
    }
    WNDPROC old = (WNDPROC)c->edit_old;
    switch (m) {
    case 0x0100:   /* WM_KEYDOWN */
        if (key(c, (UINT)wp, false)) return 0;
        if (!pin.alive()) return 0;
        break;
    case 0x0104:   /* WM_SYSKEYDOWN */
        if ((wp == 0x26 || wp == 0x28) && key(c, (UINT)wp, true)) return 0;
        if (!pin.alive()) return 0;
        break;
    case 0x0102:   /* WM_CHAR: Enter/Esc while dropped were handled as keys */
        if (c->dropped && (wp == '\r' || wp == 0x1B)) return 0;
        break;
    case 0x0087: {   /* WM_GETDLGCODE: Enter/Esc belong to an open list */
        LRESULT r = tt_call_proc_raw(old, h, m, wp, lp);
        return (pin.alive() && c->dropped) ? r | 0x4 /* DLGC_WANTALLKEYS */ : r;
    }
    case 0x0007:   /* WM_SETFOCUS: let Edit run first and send EN_SETFOCUS to combo */
        {
            LRESULT r = tt_call_proc_raw(old, h, m, wp, lp);
            if (pin.alive() && !c->focused) focus_change(c, true, (HWND)wp);
            return r;
        }
    }
    return tt_call_proc_raw(old, h, m, wp, lp);
}
/* as a program reads it from the combo box's list and edit windows (GWLP_WNDPROC): a thunk in user32's image (include/titania.h) */
TT_IMAGE_PROCS("user32", wndproc_combo_subs, (void *)list_sub, (void *)edit_sub)

void paint(Combo *c)
{
    FN("user32", BeginPaint, HDC (WINAPI *)(HWND, PAINTSTRUCT_ *));
    FN("user32", EndPaint, BOOL (WINAPI *)(HWND, const PAINTSTRUCT_ *));
    FN("user32", FillRect, int (WINAPI *)(HDC, const RECT *, HANDLE));
    FN("user32", GetSysColorBrush, HANDLE (WINAPI *)(int));
    FN("user32", GetSysColor, DWORD (WINAPI *)(int));
    FN("user32", DrawEdge, BOOL (WINAPI *)(HDC, RECT *, UINT, UINT));
    FN("user32", DrawFrameControl, BOOL (WINAPI *)(HDC, RECT *, UINT, UINT));
    FN("user32", DrawFocusRect, BOOL (WINAPI *)(HDC, const RECT *));
    FN("user32", DrawTextW, int (WINAPI *)(HDC, const WCHAR *, int, RECT *, UINT));
    FN("user32", IsWindowEnabled, BOOL (WINAPI *)(HWND));
    FN("gdi32", SelectObject, HANDLE (WINAPI *)(HDC, HANDLE));
    FN("gdi32", SetBkMode, int (WINAPI *)(HDC, int));
    FN("gdi32", SetTextColor, DWORD (WINAPI *)(HDC, DWORD));
    PAINTSTRUCT_ ps;
    HDC dc = BeginPaint_(c->hwnd, &ps);
    if (!dc) return;
    tt::UnwindUndo paint_undo(dc, combo_end_paint_unwind);
    bool enabled = IsWindowEnabled_(c->hwnd);
    RECT all = { 0, 0, width(c), closed_h(c) };
    RECT cli = all;
    if (!drops(c)) { client(c->hwnd, &cli); all = cli; all.bottom = closed_h(c); }
    HANDLE bg = c->parent ? (HANDLE)send(c->parent, has_edit(c) ? 0x0133 /* WM_CTLCOLOREDIT */ : 0x0134 /* WM_CTLCOLORLISTBOX */, (WPARAM)dc, (LPARAM)c->hwnd) : nullptr;
    if (c->dead) { paint_undo.end(); EndPaint_(c->hwnd, &ps); return; }
    FillRect_(dc, &all, bg ? bg : GetSysColorBrush_(5 /* COLOR_WINDOW */));
    if (!drops(c) && c->parent) {
        HANDLE lbg = (HANDLE)send(c->parent, 0x0134 /* WM_CTLCOLORLISTBOX */, (WPARAM)dc, (LPARAM)(c->list ? c->list : c->hwnd));
        if (c->dead) { paint_undo.end(); EndPaint_(c->hwnd, &ps); return; }
        if (cli.bottom > all.bottom) {
            RECT low = { cli.left, all.bottom, cli.right, cli.bottom };
            FillRect_(dc, &low, lbg ? lbg : GetSysColorBrush_(5 /* COLOR_WINDOW */));
        }
    }
    DrawEdge_(dc, &all, 0xA /* EDGE_SUNKEN */, 0xF /* BF_RECT */);
    if (drops(c)) {
        RECT b = button_rect(c);
        DrawFrameControl_(dc, &b, 3 /* DFC_SCROLL */, 5 /* DFCS_SCROLLCOMBOBOX */ | (c->pressed ? 0x200 /* DFCS_PUSHED */ : 0) | (enabled ? 0 : 0x100 /* DFCS_INACTIVE */));
    }
    if (!has_edit(c)) {
        RECT f = field_rect(c);
        int i = cur(c);
        bool hot = c->focused && !c->dropped;
        if (owner_draw(c) && c->parent) {
            ULONG_PTR idata = i >= 0 ? (ULONG_PTR)send(c->list, LB_GETITEMDATA, (WPARAM)i, 0) : 0;
            if (!c->dead) {
                tt::GuestScratch<DRAWITEMSTRUCT_> di;
                if (di) {
                    tt::UnwindUndo di_undo(di.heap ? di.get() : nullptr, tt::GuestScratchBuf::free_buf);
                    *di.get() = { 3 /* ODT_COMBOBOX */, (UINT)ctl_id(c->hwnd), (UINT)i, 1 /* ODA_DRAWENTIRE */,
                                  (UINT)(0x1000 /* ODS_COMBOBOXEDIT */ | (hot ? 0x11 /* ODS_SELECTED | ODS_FOCUS */ : 0) | (enabled ? 0 : 4 /* ODS_DISABLED */)),
                                  c->hwnd, dc, f, idata };
                    send(c->parent, 0x002B /* WM_DRAWITEM */, (WPARAM)ctl_id(c->hwnd), (LPARAM)di.get());
                }
            }
        } else {
            FillRect_(dc, &f, GetSysColorBrush_(hot ? 13 /* COLOR_HIGHLIGHT */ : 5));
            if (i >= 0) {
                tt::ItemText s = item_text(c, i);
                WCHAR *a = s.data && !c->unicode ? tt_acp2w((const char *)s.data, -1) : nullptr;
                if (const WCHAR *w = a ? a : c->unicode ? (const WCHAR *)s.data : nullptr) {
                    HANDLE old = c->font ? SelectObject_(dc, c->font) : nullptr;
                    SetBkMode_(dc, 1 /* TRANSPARENT */);
                    SetTextColor_(dc, GetSysColor_(!enabled ? 17 /* COLOR_GRAYTEXT */ : hot ? 14 /* COLOR_HIGHLIGHTTEXT */ : 8 /* COLOR_WINDOWTEXT */));
                    RECT t = f; t.left += 2;
                    DrawTextW_(dc, w, -1, &t, 0x24 /* DT_SINGLELINE | DT_VCENTER */ | 0x800 /* DT_NOPREFIX */);
                    if (old) SelectObject_(dc, old);
                    free(a);
                }
            }
            if (hot) DrawFocusRect_(dc, &f);
        }
    }
    paint_undo.end();
    EndPaint_(c->hwnd, &ps);
}

/* text of the selected item (WM_GETTEXT of a drop-down list) */
LRESULT get_text(Combo *c, WPARAM size, void *buf, bool len_only)
{
    int i = cur(c);
    size_t cs = c->unicode ? 2 : 1;
    if (i < 0) { if (!len_only && buf && size) (void)tt_poke_zero(buf, cs); return 0; }
    if (len_only || !buf || !size) {
        int n = (int)send(c->list, LB_GETTEXTLEN, (WPARAM)i, 0);
        return len_only && n > 0 ? n : 0;
    }
    tt::ItemText t = item_text(c, i);
    if (t.len < 0) return 0;
    if (!t.data) { (void)tt_poke_zero(buf, cs); return 0; }
    size_t k = (size_t)t.len < size - 1 ? (size_t)t.len : size - 1;
    if ((k && !tt_poke_copy(buf, t.data, k * cs)) || !tt_poke_zero((char *)buf + k * cs, cs)) return 0;
    return (LRESULT)k;
}

LRESULT create(HWND h, const CREATESTRUCT_ *cs_in)
{
    CREATESTRUCT_ cs_copy = {};
    if (!cs_in || !tt_peek_copy(&cs_copy, cs_in, sizeof cs_copy)) return -1;
    const CREATESTRUCT_ *cs = &cs_copy;
    FN("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
    FN("user32", CreateWindowExA, HWND (WINAPI *)(DWORD, const char *, const char *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
    FN("user32", SetWindowLongPtrW, LONG_PTR (WINAPI *)(HWND, int, LONG_PTR));
    FN("user32", SetWindowLongPtrA, LONG_PTR (WINAPI *)(HWND, int, LONG_PTR));
    tt_window *tw = tt_window_get(h);
    if (tt::ctl_state<Combo>(h)) return 0;   /* WM_CREATE sent once more by a program */
    Combo *c = tt::ctl_attach<Combo>(h);
    if (!c) return -1;
    tt::CtlRef<Combo> pin = tt::ctl_pin<Combo>(h);   /* a hook on a child's creation may destroy the combo box */
    c->hwnd = h; c->parent = cs->parent; c->style = (UINT)cs->style; c->unicode = !tw || tw->unicode;
    c->v6 = comctl_v6_active();
    c->min_visible = 30; c->sel_at_drop = -1;
    { tt::ScopedLock l(combos_lock); c->next = combos; combos = c; combos_bloom.add_locked((uintptr_t)h); }
    /* as on Windows the combo has no frame or scroll bars of its own: those belong to its list */
    DWORD orig_scroll = tw ? (tw->style & 0x00300000u /* WS_HSCROLL | WS_VSCROLL */) : 0;
    if (tw && ((tw->style & 0x00B00000 /* WS_BORDER | WS_HSCROLL | WS_VSCROLL */) || (tw->exstyle & 0x200 /* WS_EX_CLIENTEDGE */))) {
        tw->exstyle &= ~0x200u;
        SetWindowLongPtrW_(h, -16 /* GWL_STYLE */, (LONG_PTR)(tw->style & ~0x00B00000u));
    }
    bool simple = !drops(c);
    DWORD ls = 0x40000000 /* WS_CHILD */ | 0x04000000 /* WS_CLIPSIBLINGS */ | 0x8000 /* LBS_COMBOBOX */ | 0x0001 /* LBS_NOTIFY */
             | (simple ? 0x10000000u /* WS_VISIBLE */ : 0x00800000u /* WS_BORDER */)
             | orig_scroll
             | (!owner_draw(c) || (c->style & CBS_HASSTRINGS) ? 0x0040u /* LBS_HASSTRINGS */ : 0u)
             | (c->style & CBS_SORT ? 0x0002u : 0u) | (c->style & CBS_OWNERDRAWFIXED ? 0x0010u : 0u) | (c->style & CBS_OWNERDRAWVARIABLE ? 0x0020u : 0u)
             | (c->style & CBS_NOINTEGRALHEIGHT ? 0x0100u : 0u) | (c->style & CBS_DISABLENOSCROLL ? 0x1000u : 0u);
    DWORD lex = simple ? 0x00000200u /* WS_EX_CLIENTEDGE */ : 0x00000080u /* WS_EX_TOOLWINDOW */;
    static const WCHAR lbw[] = { 'C', 'o', 'm', 'b', 'o', 'L', 'B', 'o', 'x', 0 }, edw[] = { 'E', 'd', 'i', 't', 0 };
    HMENU lid = (HMENU)(ULONG_PTR)ID_LIST, eid = (HMENU)(ULONG_PTR)ID_EDIT;
    c->list = c->unicode ? CreateWindowExW_(lex, lbw, nullptr, ls, 0, 0, cs->cx, 10, h, lid, cs->inst, nullptr)
                         : CreateWindowExA_(lex, "ComboLBox", nullptr, ls, 0, 0, cs->cx, 10, h, lid, cs->inst, nullptr);
    if (!c->list) return -1;
    /* the subclasses keep the children's kind (the A function on an ANSI combo box): the strings the combo
     * box hands on are in that kind (bug, topic 99: the W function made the list Unicode and CallWindowProcW
     * translated its ANSI strings once more); the subclasses hand messages on untranslated (tt_call_proc_raw) */
    auto subclass = c->unicode ? SetWindowLongPtrW_ : SetWindowLongPtrA_;
    c->list_old = (wndproc_t)subclass(c->list, -4 /* GWLP_WNDPROC */, (LONG_PTR)list_sub);
    if (has_edit(c)) {
        DWORD es = 0x40000000 | 0x10000000 | (c->style & CBS_AUTOHSCROLL ? 0x0080 /* ES_AUTOHSCROLL */ : 0) | (c->style & CBS_UPPERCASE ? 0x0008 : 0)
                 | (c->style & CBS_LOWERCASE ? 0x0010 : 0) | (c->style & CBS_OEMCONVERT ? 0x0400 : 0);
        c->edit = c->unicode ? CreateWindowExW_(0, edw, (const WCHAR *)cs->name, es, 0, 0, cs->cx, 10, h, eid, cs->inst, nullptr)
                             : CreateWindowExA_(0, "Edit", (const char *)cs->name, es, 0, 0, cs->cx, 10, h, eid, cs->inst, nullptr);
        if (!c->edit) return -1;
        c->edit_old = (wndproc_t)subclass(c->edit, -4 /* GWLP_WNDPROC */, (LONG_PTR)edit_sub);
    }
    measure(c);
    if (c->dead) return -1;
    c->dropped_h = cs->cy;
    if (drops(c)) {
        c->resizing = true;
        set_pos(h, nullptr, 0, 0, cs->cx, closed_h(c), 0x16);
        c->resizing = false;
    }
    layout(c);
    return 0;
}

BOOL get_info(Combo *c, COMBOBOXINFO_ *ci)
{
    if (!ci) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cb = 0;
    if (!tt_peek_u32(&ci->cbSize, &cb)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (cb != sizeof *ci) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    COMBOBOXINFO_ out = {};
    out.cbSize = sizeof out;
    out.rcItem = field_rect(c);
    out.rcButton = button_rect(c);
    out.stateButton = !drops(c) ? 0x8000 /* STATE_SYSTEM_INVISIBLE */ : c->pressed ? 0x8 /* STATE_SYSTEM_PRESSED */ : 0;
    out.hwndCombo = c->hwnd; out.hwndItem = c->edit ? c->edit : c->hwnd; out.hwndList = c->list;
    if (!tt_mem_writable(ci, sizeof out) || !tt_poke_copy(ci, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
LRESULT combo_msg(Combo *c, UINT m, WPARAM wp, LPARAM lp, bool *handled)
{
    *handled = true;
    switch (m) {
    case 0x0140: if (!c->edit) return CB_ERR; return send(c->edit, 0x00B0 /* EM_GETSEL */, wp, lp);   /* CB_GETEDITSEL */
    case 0x0141: if (c->edit) send(c->edit, 0x00C5 /* EM_LIMITTEXT */, wp, 0); return TRUE;           /* CB_LIMITTEXT */
    case 0x0142:                                                                                        /* CB_SETEDITSEL */
        if (!c->edit) return CB_ERR;
        send(c->edit, 0x00B1, (WPARAM)(LONG_PTR)(short)LOWORD_(lp), (LPARAM)(short)HIWORD_(lp));
        return TRUE;
    case 0x0143: { LRESULT r = send(c->list, LB_ADDSTRING, 0, lp); if (c->dropped) layout(c); return r; }               /* CB_ADDSTRING */
    case 0x014A: { LRESULT r = send(c->list, LB_INSERTSTRING, wp, lp); if (c->dropped) layout(c); return r; }           /* CB_INSERTSTRING */
    case 0x0144: { int was = cur(c); LRESULT r = send(c->list, LB_DELETESTRING, wp, 0); if (!c->edit && was == (int)wp) invalidate(c->hwnd); return r; }   /* CB_DELETESTRING */
    case 0x0145: { LRESULT r = send(c->list, 0x018D /* LB_DIR */, wp, lp); if (c->dropped) layout(c); return r; } /* CB_DIR */
    case 0x0146: return send(c->list, LB_GETCOUNT, 0, 0);                                              /* CB_GETCOUNT */
    case 0x0147: return send(c->list, LB_GETCURSEL, 0, 0);                                             /* CB_GETCURSEL */
    case 0x0148: return send(c->list, LB_GETTEXT, wp, lp);                                             /* CB_GETLBTEXT */
    case 0x0149: return send(c->list, LB_GETTEXTLEN, wp, 0);                                           /* CB_GETLBTEXTLEN */
    case 0x014B:                                                                                        /* CB_RESETCONTENT */
        send(c->list, LB_RESETCONTENT, 0, 0);
        if (c->edit && !c->dead) {
            tt::GuestScratch<WCHAR> empty;
            if (empty) {
                tt::UnwindUndo empty_undo(empty.heap ? empty.get() : nullptr, tt::GuestScratchBuf::free_buf);
                send(c->edit, 0x000C, 0, (LPARAM)empty.get());
            }
        }
        if (!c->dead) invalidate(c->hwnd);
        return TRUE;
    case 0x014C: return send(c->list, LB_FINDSTRING, wp, lp);                                          /* CB_FINDSTRING */
    case 0x0158: return send(c->list, LB_FINDSTRINGEXACT, wp, lp);                                     /* CB_FINDSTRINGEXACT */
    case 0x014D: {                                                                                      /* CB_SELECTSTRING */
        LRESULT i = send(c->list, LB_FINDSTRING, wp, lp);
        if (i < 0) return CB_ERR;
        send(c->list, LB_SETCURSEL, (WPARAM)i, 0);
        sync_text(c);
        return i;
    }
    case 0x014E: {                                                                                      /* CB_SETCURSEL */
        LRESULT r = send(c->list, LB_SETCURSEL, wp, 0);
        if (r >= 0) send(c->list, LB_SETTOPINDEX, wp, 0);
        if (!c->dead) sync_text(c, true);
        return r;
    }
    case 0x014F:                                                                                        /* CB_SHOWDROPDOWN */
        if (wp) drop(c, true); else close_up(c, false);
        return TRUE;
    case 0x0150: return send(c->list, LB_GETITEMDATA, wp, 0);                                          /* CB_GETITEMDATA */
    case 0x0151: return send(c->list, LB_SETITEMDATA, wp, lp);                                         /* CB_SETITEMDATA */
    case 0x0152: {                                                                                      /* CB_GETDROPPEDCONTROLRECT */
        if (!lp) return CB_ERR;
        FN("user32", GetWindowRect, BOOL (WINAPI *)(HWND, RECT *));
        RECT wr;
        GetWindowRect_(c->hwnd, &wr);
        int w = width(c), lw = c->dropped_width > w ? c->dropped_width : w;
        RECT out = { wr.left, wr.top, wr.left + lw, wr.top + (drops(c) ? c->dropped_h : wr.bottom - wr.top) };
        if (!tt_poke_copy((void *)lp, &out, sizeof out)) return CB_ERR;
        return TRUE;
    }
    case 0x0153:                                                                                        /* CB_SETITEMHEIGHT */
        if ((int)lp <= 0 || lp > 32767) return CB_ERR;
        if ((int)wp == -1) {
            int old_fh = c->field_h;
            c->field_h = (int)lp;
            if (drops(c)) c->dropped_h += c->field_h - old_fh;
            if (drops(c) && !c->dropped) { c->resizing = true; set_pos(c->hwnd, nullptr, 0, 0, width(c), closed_h(c), 0x16); c->resizing = false; }
            layout(c);
            invalidate(c->hwnd);
            return 0;
        }
        return send(c->list, LB_SETITEMHEIGHT, wp, lp);
    case 0x0154: return (int)wp == -1 ? c->field_h : send(c->list, LB_GETITEMHEIGHT, wp, 0);         /* CB_GETITEMHEIGHT */
    case 0x0155: c->extended_ui = wp != 0; return 0;                                                   /* CB_SETEXTENDEDUI */
    case 0x0156: return c->extended_ui;                                                                 /* CB_GETEXTENDEDUI */
    case 0x0157: return c->dropped;                                                                     /* CB_GETDROPPEDSTATE */
    case 0x0159: return send(c->list, LB_SETLOCALE, wp, 0);                                            /* CB_SETLOCALE */
    case 0x015A: return send(c->list, LB_GETLOCALE, 0, 0);                                             /* CB_GETLOCALE */
    case 0x015B: return send(c->list, LB_GETTOPINDEX, 0, 0);                                           /* CB_GETTOPINDEX */
    case 0x015C: return send(c->list, LB_SETTOPINDEX, wp, 0);                                          /* CB_SETTOPINDEX */
    case 0x015D: return send(c->list, LB_GETHORIZONTALEXTENT, 0, 0);                                   /* CB_GETHORIZONTALEXTENT */
    case 0x015E: send(c->list, LB_SETHORIZONTALEXTENT, wp, 0); return 0;                               /* CB_SETHORIZONTALEXTENT */
    case 0x015F: { int w = width(c); return c->dropped_width > w ? c->dropped_width : w; }            /* CB_GETDROPPEDWIDTH */
    case 0x0160: {                                                                                      /* CB_SETDROPPEDWIDTH */
        if ((int)wp < 0) c->dropped_width = 0;
        else if ((int)wp > 0) c->dropped_width = (int)wp;
        int w = width(c);
        return c->dropped_width > w ? c->dropped_width : w;
    }
    case 0x0161: return send(c->list, LB_INITSTORAGE, wp, lp);                                         /* CB_INITSTORAGE */
    case 0x0164: {                                                                                      /* CB_GETCOMBOBOXINFO */
        COMBOBOXINFO_ *ci = (COMBOBOXINFO_ *)lp;
        return get_info(c, ci);
    }
    case 0x1701: if ((int)wp < 1) return FALSE; c->min_visible = (int)wp; return TRUE;               /* CB_SETMINVISIBLE */
    case 0x1702: return c->min_visible;                                                                 /* CB_GETMINVISIBLE */
    }
    *handled = false;
    return 0;
}

LRESULT WINAPI combo_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    FN("user32", DefWindowProcW, wndproc_t);
    tt::CtlRef<Combo> pin = tt::ctl_pin<Combo>(h);   /* the window may go during a notification */
    Combo *c = pin.get();
    if (m == 0x0081 /* WM_NCCREATE */ || m == 0x0001 /* WM_CREATE */)
        if (!comctl_v6_active()) tt_set_real_class(h, "ComboBox");
    if (m == 0x0001 /* WM_CREATE */) return create(h, (CREATESTRUCT_ *)lp);
    if (!c) return DefWindowProcW_(h, m, wp, lp);
    bool handled;
    LRESULT r = combo_msg(c, m, wp, lp, &handled);
    if (handled) return r;
    switch (m) {
    case 0x000B:                                                        /* WM_SETREDRAW */
        c->redraw = wp != 0;
        if (c->edit) send(c->edit, m, wp, lp);
        if (c->dead) return 0;
        if (c->list) send(c->list, m, wp, lp);
        if (c->dead) return 0;
        break;
    case 0x000F: paint(c); return 0;                                    /* WM_PAINT */
    case 0x0014: return 1;                                              /* WM_ERASEBKGND */
    case 0x0005: {                                                      /* WM_SIZE: a drop-down combo clamps back to its closed height */
        if (!c->resizing) {
            int cx = (short)LOWORD_(lp), cy = (short)HIWORD_(lp);
            if (drops(c) && !c->dropped) {
                if (!owner_draw(c)) {
                    int min_fh = font_height(c) + 2;
                    if (c->field_h < min_fh && cy > min_fh + 2 * BORDER) c->field_h = min_fh;
                }
                if (cy > closed_h(c)) c->dropped_h = cy;
                if (cy != closed_h(c)) {
                    c->resizing = true;
                    set_pos(h, nullptr, 0, 0, cx, closed_h(c), 0x16 /* SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE */);
                    c->resizing = false;
                }
            }
            if (!c->dead) layout(c);
        }
        return 0;
    }
    case 0x007D: /* WM_STYLECHANGED */
        { FN("user32", RedrawWindow, BOOL (WINAPI *)(HWND, const RECT *, HANDLE, UINT)); if (RedrawWindow_) RedrawWindow_(h, nullptr, nullptr, 0x0001 | 0x0004 | 0x0200 /* RDW_INVALIDATE | RDW_ERASE | RDW_ERASENOW */); return 0; }
    case 0x031A: /* WM_THEMECHANGED */
        { FN("user32", InvalidateRect, BOOL (WINAPI *)(HWND, const RECT *, BOOL)); if (InvalidateRect_) InvalidateRect_(h, nullptr, TRUE); return 0; }
    case 0x0030:                                                        /* WM_SETFONT */
        c->font = (HANDLE)wp;
        if (c->edit) send(c->edit, m, wp, 0);
        send(c->list, m, wp, 0);
        if (!(c->style & CBS_OWNERDRAWFIXED)) {
            int old_fh = c->field_h;
            measure(c);
            if (c->dead) return 0;
            if (drops(c)) c->dropped_h += c->field_h - old_fh;
            if (drops(c) && !c->dropped) { c->resizing = true; set_pos(h, nullptr, 0, 0, width(c), closed_h(c), 0x16); c->resizing = false; }
        }
        layout(c);
        if (lp) invalidate(h);
        return 0;
    case 0x0031: return (LRESULT)c->font;                               /* WM_GETFONT */
    case 0x000A: {                                                      /* WM_ENABLE */
        FN("user32", EnableWindow, BOOL (WINAPI *)(HWND, BOOL));
        if (c->edit) EnableWindow_(c->edit, (BOOL)wp);
        EnableWindow_(c->list, (BOOL)wp);
        if (!wp) close_up(c, false);
        invalidate(h);
        return 0;
    }
    case 0x000C:                                                        /* WM_SETTEXT */
        if (c->edit) {
            if (c->unicode) { FN("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)); return SendMessageW_(c->edit, m, wp, lp); }
            FN("user32", SendMessageA, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
            return SendMessageA_(c->edit, m, wp, lp);
        }
        {
            LRESULT i = lp ? send(c->list, LB_FINDSTRINGEXACT, (WPARAM)-1, lp) : CB_ERR;
            if (i < 0) return CB_ERR;
            send(c->list, LB_SETCURSEL, (WPARAM)i, 0);
            invalidate(h);
            return TRUE;
        }
    case 0x000D:                                                        /* WM_GETTEXT */
        if (c->edit) {
            if (c->unicode) { FN("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)); return SendMessageW_(c->edit, m, wp, lp); }
            FN("user32", SendMessageA, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
            return SendMessageA_(c->edit, m, wp, lp);
        }
        return get_text(c, wp, (void *)lp, false);
    case 0x000E:                                                        /* WM_GETTEXTLENGTH */
        if (c->edit) {
            if (c->unicode) { FN("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)); return SendMessageW_(c->edit, m, wp, lp); }
            FN("user32", SendMessageA, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
            return SendMessageA_(c->edit, m, wp, lp);
        }
        return get_text(c, 0, nullptr, true);
    case 0x0007:                                                        /* WM_SETFOCUS */
        if (c->edit) { set_focus(c->edit); return 0; }
        focus_change(c, true, (HWND)wp);
        return 0;
    case 0x0008: focus_change(c, false, (HWND)wp); return 0;            /* WM_KILLFOCUS */
    case 0x0167: focus_change(c, false, (HWND)wp); return 0;            /* CBEC_KILLCOMBOFOCUS from child Edit */
    case 0x0087: {                                                      /* WM_GETDLGCODE */
        LRESULT code = 0x0001 | 0x0080;   /* DLGC_WANTARROWS | DLGC_WANTCHARS */
        const MSG_ *msg = (const MSG_ *)lp;
        if (msg && c->dropped && msg->message == 0x0100 && (msg->wParam == 0x0D || msg->wParam == 0x1B)) code |= 0x0004 /* DLGC_WANTMESSAGE */;
        return code;
    }
    case 0x0100: if (key(c, (UINT)wp, false)) return 0; break;          /* WM_KEYDOWN */
    case 0x0104: if ((wp == 0x26 || wp == 0x28) && key(c, (UINT)wp, true)) return 0; break;   /* WM_SYSKEYDOWN */
    case 0x0102:                                                        /* WM_CHAR: forward to edit, or type-ahead in a drop-down list */
        if (c->edit) return send(c->edit, m, wp, lp);
        if (wp >= 0x20) {
            LRESULT i = CB_ERR;
            if (c->style & CBS_SORT) {
                FN("kernel32", GetTickCount, DWORD (WINAPI *)(void));
                DWORD now = GetTickCount_();
                if (now - c->search_tick >= 2000 || c->search_len >= 62) c->search_len = 0;
                c->search_tick = now;
                c->search_buf[c->search_len++] = (WCHAR)wp;
                c->search_buf[c->search_len] = 0;
                struct SearchTmp { WCHAR w[64]; };
                tt::GuestScratch<SearchTmp> st;
                if (st) {
                    tt::UnwindUndo st_undo(st.heap ? st.get() : nullptr, tt::GuestScratchBuf::free_buf);
                    if (c->unicode) {
                        memcpy(st->w, c->search_buf, (size_t)(c->search_len + 1) * sizeof(WCHAR));
                        i = send(c->list, LB_FINDSTRING, (WPARAM)-1, (LPARAM)st->w);
                    } else {
                        char *a = reinterpret_cast<char *>(st->w);
                        for (int k = 0; k <= c->search_len; k++) a[k] = (char)c->search_buf[k];
                        i = send(c->list, LB_FINDSTRING, (WPARAM)-1, (LPARAM)a);
                    }
                }
            } else {
                struct SingleTmp { WCHAR w[2]; };
                tt::GuestScratch<SingleTmp> st;
                if (st) {
                    tt::UnwindUndo st_undo(st.heap ? st.get() : nullptr, tt::GuestScratchBuf::free_buf);
                    if (c->unicode) { st->w[0] = (WCHAR)wp; st->w[1] = 0; }
                    else { char *a = reinterpret_cast<char *>(st->w); a[0] = (char)wp; a[1] = 0; }
                    int start = cur(c);
                    i = send(c->list, LB_FINDSTRING, (WPARAM)(LONG_PTR)start, (LPARAM)st->w);
                }
            }
            if (i >= 0) user_select(c, (int)i);
            return 0;
        }
        break;
    case 0x020A:                                                        /* WM_MOUSEWHEEL */
        if (!c->dropped) { user_select(c, cur(c) + ((short)HIWORD_(wp) > 0 ? -1 : 1)); return 0; }
        return send(c->list, m, wp, lp);
    case 0x0201: case 0x0203: {                                         /* WM_LBUTTONDOWN / DBLCLK */
        POINT p = { (short)LOWORD_(lp), (short)HIWORD_(lp) };
        set_focus(c->edit ? c->edit : h);
        RECT b = button_rect(c);
        bool on_button = p.x >= b.left && p.x < b.right && p.y >= b.top && p.y < b.bottom;
        bool in_field = p.y < closed_h(c);
        if (drops(c) && in_field && (on_button || !c->edit)) {
            FN("kernel32", GetTickCount, DWORD (WINAPI *)(void));
            if (c->dropped) close_up(c, true);
            else if (c->cancel_tick && GetTickCount_() - c->cancel_tick < 250) c->cancel_tick = 0;   /* this click closed the popup list */
            else { c->pressed = true; drop(c, true); c->pressed = false; }
        }
        return 1;
    }
    case 0x0202:                                                        /* WM_LBUTTONUP */
        return 1;
    case 0x0111: {                                                      /* WM_COMMAND from the children */
        HWND from = (HWND)lp;
        int code = HIWORD_(wp);
        if (from == c->list) {
            if (code == 1 /* LBN_SELCHANGE: a click in the list */) {
                sync_text(c);
                notify(c, CBN_SELCHANGE);
            } else if (code == 2 /* LBN_DBLCLK */) notify(c, CBN_DBLCLK);
            else if (code == 4 /* LBN_SETFOCUS: keep the focus on the field */) set_focus(c->edit ? c->edit : h);
        } else if (from == c->edit && c->edit) {
            if (code == 0x100 /* EN_SETFOCUS */) focus_change(c, true, nullptr);
            else if (code == 0x300 /* EN_CHANGE */) {
                if (c->in_sync) return 0;
                notify(c, CBN_EDITCHANGE);
                if (c->dead) return 0;
                if (c->dropped) {   /* the list follows what is typed */
                    int n = std::max(0, (int)send(c->edit, 0x000E, 0, 0));
                    if (c->dead) return 0;
                    size_t bytes = 0;
                    if (!tt::checked_mul((size_t)n + 2u, c->unicode ? 2u : 1u, &bytes)) return 0;
                    tt::GuestScratchBuf buf(bytes);   /* guest-heap + one extra NUL: ends even when a subclass fills it */
                    if (!buf) return 0;
                    send(c->edit, 0x000D, (WPARAM)n + 1, (LPARAM)buf.get());
                    if (!c->dead) {
                        LRESULT i = n ? send(c->list, LB_FINDSTRING, (WPARAM)-1, (LPARAM)buf.get()) : CB_ERR;
                        if (!c->dead) {
                            send(c->list, LB_SETCURSEL, (WPARAM)i, 0);
                            if (!c->dead && i >= 0) send(c->list, LB_SETTOPINDEX, (WPARAM)i, 0);
                        }
                    }
                }
            } else if (code == 0x400 /* EN_UPDATE */) {
                if (!c->in_sync) notify(c, CBN_EDITUPDATE);
            }
        }
        return 0;
    }
    case 0x002B: case 0x002C: case 0x002D: case 0x0039: {               /* WM_DRAWITEM / MEASUREITEM / DELETEITEM / COMPAREITEM from the list */
        if (m == 0x002C && !c->list) return 0;   /* measure() sends WM_MEASUREITEM after list creation */
        if (!lp) return 0;
        UINT id = (UINT)ctl_id(h);
        if (m == 0x002B) {
            DRAWITEMSTRUCT_ *d = (DRAWITEMSTRUCT_ *)lp;
            if (!tt_poke(&d->CtlType, 3u) || !tt_poke(&d->CtlID, id) || !tt_poke(&d->hwndItem, h)) return 0;
        } else if (m == 0x002C) {
            MEASUREITEMSTRUCT_ *d = (MEASUREITEMSTRUCT_ *)lp;
            if (!tt_poke(&d->CtlType, 3u) || !tt_poke(&d->CtlID, id)) return 0;
        } else if (m == 0x002D) {
            DELETEITEMSTRUCT_ *d = (DELETEITEMSTRUCT_ *)lp;
            if (!tt_poke(&d->CtlType, 3u) || !tt_poke(&d->CtlID, id) || !tt_poke(&d->hwndItem, h)) return 0;
        } else {
            COMPAREITEMSTRUCT_ *d = (COMPAREITEMSTRUCT_ *)lp;
            if (!tt_poke(&d->CtlType, 3u) || !tt_poke(&d->CtlID, id) || !tt_poke(&d->hwndItem, h)) return 0;
        }
        return c->parent ? send(c->parent, m, (WPARAM)id, lp) : 0;
    }
    case 0x0019:                                                        /* WM_CTLCOLOR */
    case 0x0132: case 0x0133: case 0x0134: case 0x0135:                 /* WM_CTLCOLOR* */
    case 0x0136: case 0x0137: case 0x0138:
        return c->parent ? send(c->parent, m, wp, lp) : (c->v6 ? 0 : DefWindowProcW_(h, m, wp, lp));
    case 0x0002:                                                        /* WM_DESTROY */
        cleanup_popup(c);
        break;
    case 0x0082: {                                                      /* WM_NCDESTROY */
        cleanup_popup(c);
        tt_combo_forget(h);
        tt::ctl_detach<Combo>(h);
        break;
    }
    }
    return DefWindowProcW_(h, m, wp, lp);
}

}   /* namespace */

void tt_combo_forget(HWND h)
{
    if (!combos_bloom.may_match((uintptr_t)h)) return;
    tt::ScopedLock l(combos_lock);
    for (Combo **pp = &combos; *pp; pp = &(*pp)->next) {
        if ((*pp)->hwnd == h) {
            *pp = (*pp)->next;
            combos_bloom.remove_locked((uintptr_t)h);
            break;
        }
    }
}

bool tt_is_combobox(HWND h)
{
    if (!h || !combos_bloom.may_match((uintptr_t)h)) return false;
    tt::ScopedLock l(combos_lock);
    for (Combo *c = combos; c; c = c->next)
        if (c->hwnd == h) return true;
    return false;
}

/* what a program reads as these classes' procedure: thunks in user32's image (include/titania.h) */
TT_IMAGE_PROCS("user32", wndproc_combobox, (void *)combo_proc)
/* class lookup for controls.cpp's tt_system_class_proc */
WNDPROC tt_combobox_class_proc(const WCHAR *name, int *wnd_extra, UINT *style)
{
    static const char want[] = "combobox";
    size_t i = 0;
    for (; want[i] && name[i]; i++) if (tt_downcase16_hot(name[i]) != (WCHAR)(unsigned char)want[i]) return nullptr;
    if (want[i] || name[i]) return nullptr;
    *wnd_extra = (int)sizeof(void *);
    *style = 0x8 /* CS_DBLCLKS */ | 0x80 /* CS_PARENTDC */ | 0x1 | 0x2 /* CS_VREDRAW | CS_HREDRAW */;
    return (WNDPROC)combo_proc;
}

static WINAPI BOOL tt_GetComboBoxInfo(HWND h, void *info)
{
    FN("user32", SendMessageW, wndproc_t);
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::CtlRef<Combo> c = find_combo(h);
    if (c) return get_info(c.get(), (COMBOBOXINFO_ *)info);
    if (!SendMessageW_(h, 0x0164 /* CB_GETCOMBOBOXINFO */, 0, (LPARAM)info)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

TT_EXPORTS("user32", combobox, TT_X(GetComboBoxInfo))
