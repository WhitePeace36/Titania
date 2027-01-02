/*
 * Menus (user32): data, menu bars and popup menus.
 *
 * Menus are real data: built by CreateMenu/AppendMenu/InsertMenuItem or loaded from RT_MENU
 * templates (standard and extended), queried and changed like on Windows.
 *
 * Menu bars are drawn in the non-client area (nonclient.cpp asks for their height and paint).
 * Popup menus are windows of class #32768 owned by the menu's owner; while that window is shown
 * they are drawn into its Wayland surface (no surface of their own, so they stay inside the
 * owner's window), else they become toplevels. Tracking is a modal loop as on Windows: mouse
 * (hover, press, release, clicks outside), keyboard (arrows, Home/End, Enter, Escape, Alt/F10,
 * mnemonics, WM_MENUCHAR), and the notifications WM_ENTERMENULOOP, WM_INITMENU, WM_INITMENUPOPUP,
 * WM_MENUSELECT, WM_UNINITMENUPOPUP, WM_EXITMENULOOP; the chosen command is posted as WM_COMMAND
 * (WM_MENUCOMMAND with MNS_NOTIFYBYPOS) or returned (TPM_RETURNCMD).
 */
#include "ui.h"
#include "nls.h"
#include "xwindow.h"
#include "util/acp_cut.h"
#include "util/box_vec.h"
#include "util/counting_bloom.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/kernel_callback.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/sysv_lock.h"
bool tt_window_popups_free(HWND owner);   /* user32.cpp: popups are xdg_popups, not drawn into the owner */
extern HWND tt_user_menu_capture(HWND h, bool enter);   /* user32_events.cpp */
extern void tt_user_ensure_gui_thread(void);            /* user32.cpp */
extern struct tt_msgq *tt_user_thread_msgq_peek(tt_thread *t);   /* user32_rawinput.cpp */
extern struct tt_msgq *tt_user_cur_msgq_peek(void);
extern struct tt_msgq *tt_user_cur_msgq_pin_existing(void);
extern void tt_user_msgq_unpin(struct tt_msgq *q);
extern void *tt_user_msgq_get_menu(struct tt_msgq *q);
extern void tt_user_msgq_set_menu(struct tt_msgq *q, void *p);
#include <sys/syscall.h>
#include <unistd.h>
#include <wctype.h>
#include <algorithm>
#include <memory>
#include <new>
#include <string>
#include <unordered_set>
#include <vector>

using namespace tt_ui;

#ifndef IS_INTRESOURCE
#define IS_INTRESOURCE(p) (((ULONG_PTR)(p) >> 16) == 0)
#endif
#define RT_MENU_ ((LPCWSTR)(ULONG_PTR)4)
static const void *resource(HINSTANCE inst, LPCWSTR name, LPCWSTR type, DWORD *size)
{
    UI("kernel32", FindResourceW, HANDLE (WINAPI *)(HMODULE, LPCWSTR, LPCWSTR));
    UI("kernel32", LoadResource, HANDLE (WINAPI *)(HMODULE, HANDLE));
    UI("kernel32", SizeofResource, DWORD (WINAPI *)(HMODULE, HANDLE));
    UI("kernel32", LockResource, void *(WINAPI *)(HANDLE));
    HANDLE r = FindResourceW_((HMODULE)inst, name, type);
    if (!r) return nullptr;
    HANDLE g = LoadResource_((HMODULE)inst, r);
    if (size) *size = SizeofResource_((HMODULE)inst, r);
    return g ? LockResource_(g) : nullptr;
}

/* ------------------------------------------------------------------ menus */

namespace {
struct menu;
struct item {
    UINT type = 0, state = 0, id = 0;
    HMENU sub = nullptr;               /* the handle, resolved with sub_of(): the submenu may be destroyed while the item stays */
    menu *sub_ref = nullptr;           /* locked submenu ref so TrackPopupMenu still opens it after DestroyMenu(sub) */
    HANDLE checked = nullptr, unchecked = nullptr, bmp = nullptr;
    ULONG_PTR data = 0;
    std::u16string text; bool has_text = false;
    RECT rect = {};                    /* layout: in the menu bar or the popup window */
};
struct menu {
    uint32_t magic = 0x4D454E55;
    HMENU handle = nullptr;
    bool popup = false;
    std::vector<item> items;
    DWORD style = 0, help = 0; UINT maxheight = 0; HANDLE back = nullptr; ULONG_PTR mdata = 0;
    UINT def = (UINT)-1; bool def_bypos = false;
    int width = 0, height = 0;         /* a popup's size from its layout */
    HWND wnd = nullptr;                /* its window while open */
    RECT last_rect = {};               /* last popup screen rect (persists after TrackPopupMenu) */
    bool laid_out = false;
    int lock_refs = 0;                 /* all live refs: MenuRef + persistent pins (under menu_lock) */
    int pin_refs = 0;                  /* persistent pins held by parent items or windows (under menu_lock) */
    bool destroyed = false;            /* DestroyMenu called (removed from menu_slots; freed when lock_refs == 0) */
    menu *next_retired = nullptr;      /* intrusive retired list for at_end unwinds (under menu_lock, zero alloc) */
    menu *next_grave = nullptr;        /* intrusive graveyard list while menu_trackers > 0 (under menu_lock, zero alloc) */
};
struct tracker;
std::vector<std::pair<HWND, menu *>> win_menus; /* under menu_lock: menus locked by SetMenu */
constexpr uint32_t MENU_HANDLE_TAG = 0x00A00000u;
constexpr size_t MAX_MENU_HANDLES = 65536;
struct menu_slot { menu *m = nullptr; uint8_t gen = 0; };
pthread_mutex_t menu_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
__attribute__((constructor)) static void menu_lock_region(void) { tt_mutex_region(&menu_lock); }
int menu_trackers;                   /* open menu loops and other menu_holds; destroyed menus wait in menu_graveyard_head until none is left */
menu *menu_graveyard_head = nullptr;
menu *menu_retired_head = nullptr;       /* menus deferred from at_end unwinds (under menu_lock) */
tracker *tracker_retired_head = nullptr; /* trackers deferred from TerminateThread unwinds (under menu_lock) */
bool menu_has_retired = false;           /* atomic fast-path flag for menu_reap_retired() */
std::vector<menu_slot> menu_slots;   /* 32-bit handle table: HMENU fits in positive 32-bit LONG */
std::vector<uint32_t> menu_free_slots;
void menu_reap_retired();
TT_RETIRE_DRAIN_HOOK(g_menu_retire_drain_hook, menu_reap_retired)
tt::CountingBloom<2048> win_menus_bloom;
}
#define MF_BYPOSITION_ 0x400
#define MF_POPUP_ 0x10
#define MF_SEPARATOR_ 0x800
#define MF_BITMAP_ 0x4
#define MF_OWNERDRAW_ 0x100
#define MF_TYPEMASK_ (MF_BITMAP_ | MF_OWNERDRAW_ | MF_SEPARATOR_ | 0x20 | 0x40 | 0x200 | 0x2000 | 0x4000)
#define MF_STATEMASK_ (0x1 | 0x2 | 0x8 | 0x80 | 0x1000)
#define MIIM_STATE_ 0x1
#define MIIM_ID_ 0x2
#define MIIM_SUBMENU_ 0x4
#define MIIM_CHECKMARKS_ 0x8
#define MIIM_TYPE_ 0x10
#define MIIM_DATA_ 0x20
#define MIIM_STRING_ 0x40
#define MIIM_BITMAP_ 0x80
#define MIIM_FTYPE_ 0x100

static inline HMENU menu_handle(const menu *m) { return m ? m->handle : nullptr; }
static void free_menu_claimed(menu *m);
static void menu_add_lock(menu *m)
{
    if (!m) return;
    tt::SysvScopedLock l(menu_lock);
    m->lock_refs++;
}
static void menu_release_lock(menu *m)
{
    if (!m) return;
    bool do_free = false;
    {
        tt::SysvScopedLock l(menu_lock);
        if (m->lock_refs > 0) m->lock_refs--;
        do_free = (m->lock_refs == 0 && m->destroyed);
    }
    if (do_free) free_menu_claimed(m);
}
static void menu_add_pin(menu *m)
{
    if (!m) return;
    tt::SysvScopedLock l(menu_lock);
    m->pin_refs++;
    m->lock_refs++;
}
static void menu_release_pin(menu *m)
{
    if (!m) return;
    bool do_free = false;
    {
        tt::SysvScopedLock l(menu_lock);
        if (m->pin_refs > 0) m->pin_refs--;
        if (m->lock_refs > 0) m->lock_refs--;
        do_free = (m->lock_refs == 0 && m->destroyed);
    }
    if (do_free) free_menu_claimed(m);
}
struct MenuRef {
    menu *m = nullptr;
    MenuRef() = default;
    explicit MenuRef(menu *p) : m(p) {}   /* adopts an already-incremented lock_refs */
    MenuRef(const MenuRef &o) : m(o.m) { if (m) menu_add_lock(m); }
    MenuRef(MenuRef &&o) noexcept : m(o.m) { o.m = nullptr; }
    MenuRef &operator=(const MenuRef &o)
    {
        if (this != &o) {
            if (o.m) menu_add_lock(o.m);
            if (m) menu_release_lock(m);
            m = o.m;
        }
        return *this;
    }
    MenuRef &operator=(MenuRef &&o) noexcept
    {
        if (this != &o) {
            if (m) menu_release_lock(m);
            m = o.m;
            o.m = nullptr;
        }
        return *this;
    }
    ~MenuRef() { if (m) menu_release_lock(m); }
    menu *get() const { return m; }
    menu *operator->() const { return m; }
    explicit operator bool() const { return m != nullptr; }
};
static MenuRef get_menu(HMENU h)
{
    uintptr_t raw = (uintptr_t)h;
    if (!raw || raw > 0x7FFFFFFFu) return {};
    uint32_t v = (uint32_t)raw;
    if ((v & 0x00F00003u) != MENU_HANDLE_TAG) return {};
    size_t idx = (v >> 2) & 0xFFFFu;
    tt::SysvScopedLock l(menu_lock);
    if (idx >= menu_slots.size()) return {};
    menu *m = menu_slots[idx].m;
    if (!m || m->handle != h) return {};
    m->lock_refs++;
    return MenuRef(m);
}
static bool menu_alive(menu *m)
{
    if (!m) return false;
    tt::SysvScopedLock l(menu_lock);
    return !m->destroyed || m->pin_refs > 0;
}
static MenuRef new_menu(bool popup)
{
    menu_reap_retired();
    menu *m = new (std::nothrow) menu();
    if (!m) return {};
    bool ok = false;
    {
        tt::SysvScopedLock l(menu_lock);
        size_t idx;
        if (!menu_free_slots.empty()) {
            idx = menu_free_slots.back();
            menu_free_slots.pop_back();
            ok = true;
        } else {
            idx = menu_slots.size();
            if (idx < MAX_MENU_HANDLES &&
                tt::try_vec_grow(menu_slots, idx + 1u) &&
                tt::try_vec_grow(menu_free_slots, idx + 1u)) {
                menu_slots.push_back({});
                ok = true;
            }
        }
        if (ok) {
            uint8_t gen = (uint8_t)((menu_slots[idx].gen + 1u) & 0x7Fu);
            if (!gen) gen = 1;
            m->popup = popup;
            m->lock_refs = 1;
            m->handle = (HMENU)(uintptr_t)(MENU_HANDLE_TAG | ((uint32_t)gen << 24) | ((uint32_t)idx << 2));
            menu_slots[idx].m = m;
            menu_slots[idx].gen = gen;
        }
    }
    if (!ok) {
        delete m;
        return {};
    }
    return MenuRef(m);
}
static menu *claim_menu(HMENU h)
{
    uintptr_t raw = (uintptr_t)h;
    if (!raw || raw > 0x7FFFFFFFu) return nullptr;
    uint32_t v = (uint32_t)raw;
    if ((v & 0x00F00003u) != MENU_HANDLE_TAG) return nullptr;
    size_t idx = (v >> 2) & 0xFFFFu;
    tt::SysvScopedLock l(menu_lock);
    if (idx >= menu_slots.size()) return nullptr;
    menu *m = menu_slots[idx].m;
    if (!m || m->handle != h) return nullptr;
    menu_slots[idx].m = nullptr;
    if (tt::try_vec_grow(menu_free_slots, menu_free_slots.size() + 1u))
        menu_free_slots.push_back((uint32_t)idx);
    return m;
}
/* the submenu an item opens; stays locked by the parent item even after DestroyMenu(sub) (caller holds menu_lock) */
static MenuRef sub_of(const item &i)
{
    if (i.sub_ref) { menu_add_lock(i.sub_ref); return MenuRef(i.sub_ref); }
    return i.sub ? get_menu(i.sub) : MenuRef{};
}
static void menu_destroy_claimed(menu *m)
{
    if (!m) return;
    bool do_free = false;
    {
        tt::SysvScopedLock l(menu_lock);
        m->destroyed = true;
        do_free = (m->lock_refs == 0);
    }
    if (do_free) free_menu_claimed(m);
}
static void free_menu_claimed(menu *m)
{
    std::vector<item> items;
    {
        tt::SysvScopedLock l(menu_lock);
        items.swap(m->items);
    }
    for (item &i : items) {
        menu *sr = i.sub_ref;
        HMENU sh = i.sub;
        i.sub_ref = nullptr;
        i.sub = nullptr;
        if (menu *s = sh ? claim_menu(sh) : nullptr) menu_destroy_claimed(s);
        if (sr) menu_release_pin(sr);
    }
    tt::kill_magic(m->magic);
    {   /* an open menu loop may still draw it */
        tt::SysvScopedLock l(menu_lock);
        if (menu_trackers) { m->next_grave = menu_graveyard_head; menu_graveyard_head = m; return; }
    }
    delete m;
}
static bool win_menu_set(HWND h, menu *m)
{
    if (!m && !win_menus_bloom.may_match_seq_cst((uintptr_t)h)) return true;
    menu *old = nullptr;
    menu *rollback = nullptr;
    bool ok = true;
    {
        tt::SysvScopedLock l(menu_lock);
        bool found = false;
        for (size_t k = 0; k < win_menus.size(); k++) {
            if (win_menus[k].first == h) {
                found = true;
                old = win_menus[k].second;
                if (m) {
                    m->pin_refs++; m->lock_refs++;
                    win_menus[k].second = m;
                } else {
                    win_menus.erase(win_menus.begin() + (long)k);
                    win_menus_bloom.remove_locked((uintptr_t)h);
                }
                break;
            }
        }
        if (!found && m) {
            if (!tt::try_vec_grow(win_menus, win_menus.size() + 1u)) {
                ok = false;
            } else {
                m->pin_refs++; m->lock_refs++;
                win_menus.push_back({ h, m });
                win_menus_bloom.add_seq_cst_locked((uintptr_t)h);
            }
        }
        if (ok && m) {
            /* Dekker pair with user32_window.cpp w->destroyed SEQ_CST exchange */
            tt_window *tw = tt_window_get(h);
            if (!tw || __atomic_load_n(&tw->destroyed, __ATOMIC_SEQ_CST)) {
                for (size_t k = 0; k < win_menus.size(); k++) {
                    if (win_menus[k].first == h) {
                        win_menus.erase(win_menus.begin() + (long)k);
                        win_menus_bloom.remove_locked((uintptr_t)h);
                        rollback = m;
                        break;
                    }
                }
            }
        }
    }
    if (old) menu_release_pin(old);
    if (rollback) menu_release_pin(rollback);
    return ok;
}
static MenuRef win_menu_get(HWND h, HMENU hm)
{
    if (MenuRef m = get_menu(hm)) return m;
    if (!hm || !win_menus_bloom.may_match((uintptr_t)h)) return {};
    tt::SysvScopedLock l(menu_lock);
    for (const auto &p : win_menus)
        if (p.first == h && p.second && p.second->handle == hm) { p.second->lock_refs++; return MenuRef(p.second); }
    return {};
}
constexpr int MAX_MENU_DEPTH = 30;   /* Wine's MAXMENUDEPTH */
/* may an item of owner open sub: not when sub holds owner (a cycle) or is too deep (caller holds menu_lock) */
static bool submenu_ok(const menu *owner, const menu *sub, int depth = 1)
{
    if (sub == owner || depth > MAX_MENU_DEPTH) return false;
    for (const item &i : sub->items) if (MenuRef s = sub_of(i)) if (!submenu_ok(owner, s.get(), depth + 1)) return false;
    return true;
}
/* MF_BYCOMMAND searches submenus too, and takes an item that opens a submenu only when nothing else has the ID
 * (its ID is its submenu's handle); *owner gets the menu holding the item (caller holds menu_lock) */
static item *find_item(menu *m, UINT pos, bool bypos, menu **owner = nullptr, int *index = nullptr, int depth = 0)
{
    if (bypos) {
        if (pos >= m->items.size()) return nullptr;
        if (owner) *owner = m;
        if (index) *index = (int)pos;
        return &m->items[pos];
    }
    item *popup = nullptr;
    for (size_t k = 0; k < m->items.size(); k++) {
        item &i = m->items[k];
        /* only live submenus: a destroyed one's items are gone for command lookups (GetMenuState by command: -1),
         * though the item keeps it locked for menu tracking (sub_of) */
        MenuRef live = i.sub ? get_menu(i.sub) : MenuRef{};
        if (menu *s = depth < 2 * MAX_MENU_DEPTH ? live.get() : nullptr) if (item *r = find_item(s, pos, false, owner, index, depth + 1)) return r;
        if (i.id != pos) continue;
        if (i.sub) { if (!popup) popup = &i; continue; }
        popup = &i;
        break;
    }
    if (popup && owner) *owner = m;
    if (popup && index) *index = (int)(popup - m->items.data());
    return popup;
}
static WINAPI HMENU tt_CreateMenu(void) { MenuRef m = new_menu(false); return menu_handle(m.get()); }
static WINAPI HMENU tt_CreatePopupMenu(void) { MenuRef m = new_menu(true); return menu_handle(m.get()); }
static WINAPI BOOL tt_IsMenu(HMENU h) { menu_reap_retired(); if (!get_menu(h)) { tt_set_last_error(1401); return FALSE; } return TRUE; }
static WINAPI BOOL tt_DestroyMenu(HMENU h)
{
    menu *m = claim_menu(h);
    if (!m) { tt_set_last_error(1401 /* ERROR_INVALID_MENU_HANDLE */); return FALSE; }
    menu_destroy_claimed(m);
    menu_reap_retired();
    return TRUE;
}
/* Where a new item really goes: before the system buttons at the end of a bar (bitmaps HBMMENU_SYSTEM 1 to
 * HBMMENU_MBAR_CLOSE_D 6 stay rightmost on Windows, whatever their ID: Wine user32:menu test_InsertMenu); the system
 * icon only with MF_HELP */
static size_t insert_at(const menu *m, size_t at)
{
    auto stays_last = [](const auto &i) { INT_PTR b = (INT_PTR)i.bmp; return b >= 1 && b <= 7 && (b != 1 || (i.type & 0x4000 /* MF_HELP */)); };
    while (at > 0 && stays_last(m->items[at - 1])) at--;
    return at;
}
static bool insert_flags(menu *m, UINT pos, UINT flags, UINT_PTR id, const WCHAR *text);   /* below set_info */
static bool copy_flags_text(UINT flags, LPCWSTR text, std::u16string *out, const WCHAR **use)
{
    *use = text;
    if ((flags & (MF_OWNERDRAW_ | MF_BITMAP_ | MF_SEPARATOR_)) || !text) return true;
    tt_probe_str_status st = tt_peek_cstr_u16(text, *out, SIZE_MAX, false);
    if (st != TT_PROBE_STR_OK) {
        tt_set_last_error(st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return false;
    }
    *use = (const WCHAR *)out->c_str();
    return true;
}
static WINAPI BOOL tt_AppendMenuW(HMENU h, UINT flags, UINT_PTR id, LPCWSTR text)
{
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return FALSE; }
    std::u16string tbuf; const WCHAR *tptr = nullptr;
    if (!copy_flags_text(flags, text, &tbuf, &tptr)) return FALSE;
    tt::SysvScopedLock l(menu_lock);
    return insert_flags(m.get(), (UINT)-1, flags & ~MF_BYPOSITION_, id, tptr);
}
static bool copy_flags_text_a(LPCSTR text, std::string *out)
{
    tt_probe_str_status st = tt_peek_cstr_u8(text, *out, SIZE_MAX, false);
    if (st != TT_PROBE_STR_OK) {
        tt_set_last_error(st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return false;
    }
    return true;
}
static WINAPI BOOL tt_AppendMenuA(HMENU h, UINT flags, UINT_PTR id, LPCSTR text)
{
    if (flags & (MF_BITMAP_ | MF_OWNERDRAW_ | MF_SEPARATOR_) || !text) return tt_AppendMenuW(h, flags, id, (LPCWSTR)text);
    std::string snap;
    if (!copy_flags_text_a(text, &snap)) return FALSE;
    tt::A16 w(snap.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return tt_AppendMenuW(h, flags, id, w.c_str());
}
static WINAPI BOOL tt_InsertMenuW(HMENU h, UINT pos, UINT flags, UINT_PTR id, LPCWSTR text)
{
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return FALSE; }
    std::u16string tbuf; const WCHAR *tptr = nullptr;
    if (!copy_flags_text(flags, text, &tbuf, &tptr)) return FALSE;
    tt::SysvScopedLock l(menu_lock);
    return insert_flags(m.get(), pos, flags, id, tptr);
}
static WINAPI BOOL tt_InsertMenuA(HMENU h, UINT pos, UINT flags, UINT_PTR id, LPCSTR text)
{
    if (flags & (MF_BITMAP_ | MF_OWNERDRAW_ | MF_SEPARATOR_) || !text) return tt_InsertMenuW(h, pos, flags, id, (LPCWSTR)text);
    std::string snap;
    if (!copy_flags_text_a(text, &snap)) return FALSE;
    tt::A16 w(snap.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return tt_InsertMenuW(h, pos, flags, id, w.c_str());
}
static bool remove_item(HMENU h, UINT pos, UINT flags, bool destroy)
{
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return false; }
    HMENU sub = nullptr;
    menu *sub_ref = nullptr;
    {
        tt::SysvScopedLock l(menu_lock);
        menu *o; int k;
        item *i = find_item(m.get(), pos, flags & MF_BYPOSITION_, &o, &k);
        if (!i) return false;
        sub = i->sub;
        sub_ref = i->sub_ref;
        o->items.erase(o->items.begin() + k);
        o->laid_out = false;
    }
    if (menu *s = destroy && sub ? claim_menu(sub) : nullptr) menu_destroy_claimed(s);
    if (sub_ref) menu_release_pin(sub_ref);
    return true;
}
static WINAPI BOOL tt_RemoveMenu(HMENU h, UINT pos, UINT flags) { return remove_item(h, pos, flags, false); }
static WINAPI BOOL tt_DeleteMenu(HMENU h, UINT pos, UINT flags) { return remove_item(h, pos, flags, true); }
static WINAPI int tt_GetMenuItemCount(HMENU h)
{
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return -1; }
    tt::SysvScopedLock l(menu_lock);
    return (int)m->items.size();
}
static WINAPI UINT tt_GetMenuItemID(HMENU h, int pos)
{
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return (UINT)-1; }
    tt::SysvScopedLock l(menu_lock);
    if (pos < 0 || (size_t)pos >= m->items.size()) return (UINT)-1;
    return m->items[pos].sub ? (UINT)-1 : m->items[pos].id;
}
static WINAPI HMENU tt_GetSubMenu(HMENU h, int pos)
{
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return nullptr; }
    tt::SysvScopedLock l(menu_lock);
    if (pos < 0 || (size_t)pos >= m->items.size()) return nullptr;
    return m->items[pos].sub;
}
static WINAPI UINT tt_GetMenuState(HMENU h, UINT pos, UINT flags)
{
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return (UINT)-1; }
    tt::SysvScopedLock l(menu_lock);
    item *i = find_item(m.get(), pos, flags & MF_BYPOSITION_);
    if (!i) return (UINT)-1;
    MenuRef sub = i->sub ? get_menu(i->sub) : MenuRef{};
    if (i->sub && !sub) return (UINT)-1;   /* destroyed */
    if (sub) return ((UINT)sub->items.size() << 8) | MF_POPUP_ | (i->state & 0xFF) | (i->type & 0xFF);
    return i->state | i->type;
}
static WINAPI DWORD tt_CheckMenuItem(HMENU h, UINT pos, UINT flags)
{
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return (DWORD)-1; }
    tt::SysvScopedLock l(menu_lock);
    item *i = find_item(m.get(), pos, flags & MF_BYPOSITION_);
    if (!i) return (DWORD)-1;
    DWORD old = i->state & 8;
    i->state = (i->state & ~8u) | (flags & 8);
    return old;
}
static WINAPI BOOL tt_EnableMenuItem(HMENU h, UINT pos, UINT flags)
{
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return -1; }
    tt::SysvScopedLock l(menu_lock);
    item *i = find_item(m.get(), pos, flags & MF_BYPOSITION_);
    if (!i) return -1;
    BOOL old = (BOOL)(i->state & 3);
    i->state = (i->state & ~3u) | (flags & 3);
    return old;
}
static WINAPI BOOL tt_CheckMenuRadioItem(HMENU h, UINT first, UINT last, UINT check, UINT flags)
{
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return FALSE; }
    tt::SysvScopedLock l(menu_lock);
    menu *o = nullptr; int kf = 0;
    bool bypos = (flags & MF_BYPOSITION_) != 0;
    /* FALSE with an item of [first, last] missing: ERROR_MENU_ITEM_NOT_FOUND; FALSE with check outside the range:
     * no error (Win11) */
    auto not_found = [] { tt_set_last_error(1456 /* ERROR_MENU_ITEM_NOT_FOUND */); return FALSE; };
    if (bypos) {
        if (first > last) return not_found();
        if (first >= m->items.size()) return not_found();
        size_t end = std::min((size_t)last, m->items.size() - 1);
        bool checked = false, found = false;
        for (size_t k = first; k <= end; k++) {
            item &i = m->items[k];
            if (i.type & MF_SEPARATOR_) continue;
            found = true;
            if (k == check) { i.state |= 8; i.type |= 0x200; /* MFT_RADIOCHECK */ checked = true; }
            else i.state &= ~8u;
        }
        if (checked) return TRUE;
        return last >= m->items.size() || !found ? not_found() : FALSE;   /* only separators: none found */
    }
    if (first > last) return not_found();
    /* MF_BYCOMMAND: locate the menu containing first (or any item in [first, last] if first isn't exact) */
    if (!find_item(m.get(), first, false, &o, &kf)) {
        if (!find_item(m.get(), check, false, &o, &kf)) return not_found();
    }
    bool checked = false;
    for (item &i : o->items) {
        if (i.type & MF_SEPARATOR_) continue;
        if (i.id >= first && i.id <= last) {
            if (i.id == check) { i.state |= 8; i.type |= 0x200; checked = true; }
            else i.state &= ~8u;
        }
    }
    if (checked) return TRUE;
    if ((size_t)(last - first) >= o->items.size()) return not_found();   /* more IDs than items: one is missing */
    for (UINT id = first;; id++) {
        bool found = false;
        for (const item &i : o->items) if (i.id == id) { found = true; break; }
        if (!found) return not_found();
        if (id == last) break;
    }
    return FALSE;
}
/* failure (Win11): an empty buffer, ERROR_INVALID_PARAMETER for a bad menu, ERROR_MENU_ITEM_NOT_FOUND for a bad item */
template <class C> static int menu_string_fail(C *buf, int n, DWORD err)
{
    if (buf && n > 0 && tt_mem_writable(buf, sizeof(C))) { C z = 0; tt_poke_copy(buf, &z, sizeof z); }
    tt_set_last_error(err);
    return 0;
}
static WINAPI int tt_GetMenuStringW(HMENU h, UINT pos, LPWSTR buf, int n, UINT flags)
{
    std::u16string text;
    bool found = false, oom = false;
    {
        MenuRef m = get_menu(h);
        if (!m) return menu_string_fail(buf, n, ERROR_INVALID_PARAMETER);
        tt::SysvScopedLock l(menu_lock);
        item *i = find_item(m.get(), pos, flags & MF_BYPOSITION_);
        if (i) {
            if (!tt::try_str_reserve(text, i->text.size())) oom = true;
            else { found = true; text = i->text; }
        }
    }
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (!found) return menu_string_fail(buf, n, 1456 /* ERROR_MENU_ITEM_NOT_FOUND */);
    int len = (int)text.size();
    if (!buf || n <= 0) return len;
    if (len > n - 1) len = n - 1;
    WCHAR nul = 0;
    if (!tt_mem_writable(buf, ((size_t)len + 1) * sizeof(WCHAR)) ||
        (len && !tt_poke_copy(buf, text.data(), (size_t)len * 2)) || !tt_poke_copy(buf + len, &nul, sizeof nul)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    return len;
}
static WINAPI BOOL tt_SetMenuDefaultItem(HMENU h, UINT pos, UINT bypos)
{
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return FALSE; }
    tt::SysvScopedLock l(menu_lock);
    for (item &i : m->items) i.state &= ~0x1000u;
    m->def = pos; m->def_bypos = bypos;
    if (pos == (UINT)-1) return TRUE;
    item *i = find_item(m.get(), pos, bypos);
    if (!i) return FALSE;
    i->state |= 0x1000;   /* MFS_DEFAULT */
    return TRUE;
}
static UINT menu_default_item_locked(const menu *m, UINT bypos, UINT flags, const menu **seen, int depth)
{
    seen[depth] = m;
    for (size_t k = 0; k < m->items.size(); k++) {
        const item &it = m->items[k];
        if (!(it.state & 0x1000u /* MFS_DEFAULT */)) continue;
        if ((it.state & 3u /* MF_GRAYED | MF_DISABLED */) && !(flags & 1u /* GMDI_USEDISABLED */))
            continue;
        if (it.sub && (flags & 2u /* GMDI_GOINTOPOPUPS */) && depth < MAX_MENU_DEPTH) {
            MenuRef sub = get_menu(it.sub);
            if (sub) {
                bool cyc = false;
                for (int j = 0; j <= depth; j++) if (seen[j] == sub.get()) { cyc = true; break; }
                if (!cyc) {
                    UINT r = menu_default_item_locked(sub.get(), bypos, flags, seen, depth + 1);
                    if (r != (UINT)-1) return r;
                }
            }
        }
        return bypos ? (UINT)k : it.id;
    }
    return (UINT)-1;
}
static WINAPI UINT tt_GetMenuDefaultItem(HMENU h, UINT bypos, UINT flags)
{
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return (UINT)-1; }
    tt::SysvScopedLock l(menu_lock);
    const menu *seen[MAX_MENU_DEPTH + 1];
    return menu_default_item_locked(m.get(), bypos, flags, seen, 0);
}
typedef struct { UINT cbSize, fMask, fType, fState, wID; HMENU hSubMenu; HANDLE hbmpChecked, hbmpUnchecked; ULONG_PTR dwItemData; LPWSTR dwTypeData; UINT cch; HANDLE hbmpItem; } MII;
TT_ASSERT64(sizeof(MII) == 80, "MENUITEMINFOW layout");
struct MiiPrep {
    MII mi = {};
    bool has_text = false;
    std::u16string text;
    bool has_resolved_bmp = false;
    HANDLE resolved_bmp = nullptr;
};
/* Copies guest text and resolves GDI bitmap handles OUTSIDE menu_lock so set_info never reads guest memory or calls GDI under lock. */
static bool prep_mii(const MII &in, bool ansi, MiiPrep *out)
{
    out->mi = in;
    out->has_text = false;
    out->text.clear();
    out->has_resolved_bmp = false;
    out->resolved_bmp = nullptr;
    UINT f = in.fMask;
    if (f & MIIM_TYPE_) {
        f |= MIIM_FTYPE_;
        if (in.fType & MF_BITMAP_) {
            UINT_PTR raw = (UINT_PTR)in.dwTypeData;
            WORD lo = (WORD)(raw & 0xFFFFu);
            if (raw == (UINT_PTR)-1 || raw == (UINT_PTR)0xFFFFFFFFu) {
                out->resolved_bmp = (HANDLE)(INT_PTR)-1;
            } else if (raw > 11 && (lo == 0xFFFFu || (lo >= 1 && lo <= 11))) {
                DWORD saved_err = tt_get_last_error();
                UI("gdi32", GetObjectType, DWORD (WINAPI *)(HANDLE));
                DWORD ot = GetObjectType_ ? GetObjectType_((HANDLE)raw) : 0;
                tt_set_last_error(saved_err);
                out->resolved_bmp = ot ? (HANDLE)raw : (lo == 0xFFFFu ? (HANDLE)(INT_PTR)-1 : (HANDLE)(ULONG_PTR)lo);
            } else out->resolved_bmp = (HANDLE)raw;
            out->has_resolved_bmp = true;
        } else if (!(in.fType & (MF_SEPARATOR_ | MF_OWNERDRAW_))) {
            f |= MIIM_STRING_;
        }
    }
    if ((f & MIIM_STRING_) && in.dwTypeData) {
        bool oom = false;
        if (ansi) {
            std::string tmp;
            if (!tt_peek_guest_astr((const char *)in.dwTypeData, tmp, false, &oom)) {
                tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
                return false;
            }
            tt::A16 w(tmp.c_str());
            if (!w.c_str()) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return false;
            }
            out->text = (const char16_t *)w.c_str();
        } else {
            if (!tt_peek_guest_wstr(in.dwTypeData, out->text, false, &oom)) {
                tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
                return false;
            }
        }
        out->has_text = true;
    }
    return true;
}
/* item i of menu owner becomes what p says (caller holds menu_lock; guest text/GDI already prepared in p) */
static bool set_info_prep(menu *owner, item *i, const MiiPrep &p)
{
    const MII *mi = &p.mi;
    UINT f = mi->fMask;
    if (f & MIIM_TYPE_) {   /* the old combined form: type plus string or bitmap */
        f |= MIIM_FTYPE_;
        if (mi->fType & MF_BITMAP_) i->bmp = p.has_resolved_bmp ? p.resolved_bmp : (HANDLE)mi->dwTypeData;
        else if (!(mi->fType & (MF_SEPARATOR_ | MF_OWNERDRAW_))) f |= MIIM_STRING_;
    }
    if (f & MIIM_FTYPE_) i->type = mi->fType & MF_TYPEMASK_;
    if (f & MIIM_STRING_) { i->has_text = p.has_text; i->text = p.has_text ? p.text : std::u16string(); }
    if (f & MIIM_STATE_) i->state = mi->fState & MF_STATEMASK_;
    if (f & MIIM_ID_) i->id = mi->wID;
    if (f & MIIM_SUBMENU_) {
        MenuRef sub = mi->hSubMenu ? get_menu(mi->hSubMenu) : MenuRef{};
        if (mi->hSubMenu && !sub) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        if (sub && !submenu_ok(owner, sub.get())) return false;
        menu *old_ref = i->sub_ref;
        i->sub = mi->hSubMenu;
        i->sub_ref = sub.get();
        if (sub) { menu_add_pin(sub.get()); sub->popup = true; }
        if (old_ref) menu_release_pin(old_ref);
    }
    if (f & MIIM_CHECKMARKS_) { i->checked = mi->hbmpChecked; i->unchecked = mi->hbmpUnchecked; }
    if (f & MIIM_DATA_) i->data = mi->dwItemData;
    if (f & MIIM_BITMAP_) i->bmp = mi->hbmpItem;
    if (!i->has_text && !(i->type & (MF_OWNERDRAW_ | MF_SEPARATOR_)) && !i->bmp)   /* nothing to show: a separator, as on Windows, */
        i->type = MF_SEPARATOR_;                                                  /* and nothing else (Win11 26100) */
    if (i->type & MF_SEPARATOR_) {   /* a separator is grayed and disabled, never radio-checked (one asked for keeps MFT_RIGHTJUSTIFY/MF_HELP) */
        i->type &= ~0x200u;   /* MFT_RADIOCHECK */
        i->state |= 3u;
    }
    owner->laid_out = false;
    return true;
}
static bool set_info_host(menu *owner, item *i, const MII *mi)
{
    MiiPrep p;
    p.mi = *mi;
    UINT f = mi->fMask;
    if (f & MIIM_TYPE_) {
        if (mi->fType & MF_BITMAP_) { p.has_resolved_bmp = true; p.resolved_bmp = (HANDLE)mi->dwTypeData; }
        else if (!(mi->fType & (MF_SEPARATOR_ | MF_OWNERDRAW_))) f |= MIIM_STRING_;
    }
    if ((f & MIIM_STRING_) && mi->dwTypeData) {
        p.has_text = true;
        p.text = (const char16_t *)mi->dwTypeData;
    }
    return set_info_prep(owner, i, p);
}
static bool insert_item(menu *m, size_t at, item &&it)
{
    if (!tt::try_vec_grow(m->items, m->items.size() + 1u)) {
        if (it.sub_ref) { menu *sr = it.sub_ref; it.sub_ref = nullptr; menu_release_pin(sr); }
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    m->items.insert(m->items.begin() + (long)insert_at(m, at), std::move(it));
    m->laid_out = false;
    return true;
}
/* the old flags of AppendMenu, InsertMenu and ModifyMenu as item information (Wine's MENU_mnu2mnuii): a text clears
 * the bitmap and the other way round, a string item without text is a separator, a separator is grayed and
 * disabled, the ID of an item that opens a submenu is its handle */
static bool flags_info(UINT flags, UINT_PTR id, const WCHAR *text, MII *out)
{
    MII mi = {};
    mi.cbSize = sizeof mi;
    mi.fMask = MIIM_STATE_ | MIIM_ID_ | MIIM_FTYPE_;
    if (flags & MF_OWNERDRAW_) { mi.fMask |= MIIM_DATA_; mi.dwItemData = (ULONG_PTR)text; }
    else if (flags & MF_BITMAP_) { mi.fMask |= MIIM_BITMAP_ | MIIM_STRING_; mi.hbmpItem = (HANDLE)text; }
    else if (!(flags & MF_SEPARATOR_)) {
        mi.fMask |= MIIM_BITMAP_ | MIIM_STRING_;
        mi.dwTypeData = (LPWSTR)text;
    }
    if (flags & MF_POPUP_) {
        if (get_menu((HMENU)id)) { mi.fMask |= MIIM_SUBMENU_; mi.hSubMenu = (HMENU)id; }
        else { tt_set_last_error(1401 /* ERROR_INVALID_MENU_HANDLE */); return false; }
    }
    if (flags & MF_SEPARATOR_) flags |= 0x3;   /* MF_GRAYED | MF_DISABLED */
    mi.fState = flags & MF_STATEMASK_ & ~0x1000u;
    mi.fType = flags;
    mi.wID = (UINT)id;
    *out = mi;
    return true;
}
static bool insert_flags(menu *m, UINT pos, UINT flags, UINT_PTR id, const WCHAR *text)
{
    menu *o = m;
    int k;
    size_t at = m->items.size();
    if (pos != (UINT)-1) {
        if (flags & MF_BYPOSITION_) at = std::min((size_t)pos, at);
        else if (find_item(m, pos, false, &o, &k)) at = (size_t)k;
    }
    MII mi;
    if (!flags_info(flags, id, text, &mi)) return false;
    item it;
    if (!set_info_host(o, &it, &mi)) return false;
    return insert_item(o, at, std::move(it));
}
static WINAPI BOOL tt_ModifyMenuW(HMENU h, UINT pos, UINT flags, UINT_PTR id, LPCWSTR text)
{
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return FALSE; }
    std::u16string tbuf; const WCHAR *tptr = nullptr;
    if (!copy_flags_text(flags, text, &tbuf, &tptr)) return FALSE;
    HMENU old = nullptr, new_sub = nullptr;
    bool replace_sub = false;
    {
        tt::SysvScopedLock l(menu_lock);
        menu *o; int k;
        if (!find_item(m.get(), pos, flags & MF_BYPOSITION_, &o, &k)) {
            if (!(flags & MF_BYPOSITION_) && pos == 0xF130 /* SC_TASKLIST */) return TRUE;
            tt_set_last_error(1456 /* ERROR_MENU_ITEM_NOT_FOUND */); return FALSE;
        }
        MII mi;
        if (!flags_info(flags, id, tptr, &mi)) return FALSE;
        replace_sub = (mi.fMask & MIIM_SUBMENU_) != 0;
        new_sub = mi.hSubMenu;
        item &i = o->items[k];
        old = i.sub;
        if (!set_info_host(o, &i, &mi)) return FALSE;
    }
    if (replace_sub && old && old != new_sub) tt_DestroyMenu(old);   /* Win11: only MF_POPUP replaces & destroys old submenu */
    return TRUE;
}
/* What Windows answers (Wine user32:menu test_menu_iteminfo, win32u get_menu_item_info): MIIM_TYPE excludes the
 * newer STRING/FTYPE/BITMAP bits; with it a bitmap item answers the bitmap in dwTypeData and hbmpItem, an
 * owner-drawn item or separator NULL, both with cch 0 and nothing written through the caller's pointer (bug: the
 * text was copied through whatever dwTypeData held, a bitmap handle after an earlier call). A text that was
 * never set gives an empty string; cch is the length copied, or the whole length when no buffer was given */
static bool get_info(const item *i, MII *mi, bool ansi)
{
    UINT f = mi->fMask;
    bool skip_str_copy = false;
    if (f & MIIM_TYPE_) {
        mi->fType = i->type & MF_TYPEMASK_;
        INT_PTR magic = (INT_PTR)i->bmp;   /* HBMMENU_*: -1 and 1..11 are no real bitmaps */
        if (i->bmp && !(magic >= -1 && magic < 12)) mi->fType |= MF_BITMAP_;
        mi->hbmpItem = i->bmp;
        if (!(f & MIIM_SUBMENU_)) mi->hSubMenu = nullptr;
        if (mi->fType & MF_BITMAP_) {
            mi->dwTypeData = (LPWSTR)i->bmp;
            if (!i->has_text) mi->cch = 0;
            else if (ansi) { tt::A8 s((const WCHAR *)i->text.c_str()); if (!s.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; } mi->cch = (UINT)strlen(s.c_str()); }
            else mi->cch = (UINT)i->text.size();
            skip_str_copy = true;
        } else if (mi->fType & (MF_OWNERDRAW_ | MF_SEPARATOR_)) {
            mi->dwTypeData = nullptr;
            if (!i->has_text) mi->cch = 0;
            else if (ansi) { tt::A8 s((const WCHAR *)i->text.c_str()); if (!s.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; } mi->cch = (UINT)strlen(s.c_str()); }
            else mi->cch = (UINT)i->text.size();
            skip_str_copy = true;
        }
    }
    if ((f & MIIM_STRING_) || ((f & MIIM_TYPE_) && !skip_str_copy)) {
        bool buf = mi->dwTypeData && mi->cch;
        if (!i->has_text) {
            if (buf) {
                if (ansi) { char z = 0; if (!tt_poke_copy(mi->dwTypeData, &z, sizeof z)) { tt_set_last_error(ERROR_NOACCESS); return false; } }
                else { WCHAR z = 0; if (!tt_mem_writable(mi->dwTypeData, sizeof z) || !tt_poke_copy(mi->dwTypeData, &z, sizeof z)) { tt_set_last_error(ERROR_NOACCESS); return false; } }
            }
            mi->cch = 0;
        } else {
            std::string a; if (ansi) { tt::A8 s((const WCHAR *)i->text.c_str()); if (!s.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; } a = s.c_str(); }
            UINT len = ansi ? (UINT)a.size() : (UINT)i->text.size();
            if (buf) {
                if (ansi) {
                    size_t cap = std::min<size_t>(mi->cch, a.size() + 1);
                    std::string tmp(cap, '\0');
                    tt_utf16_to_acp_cut((const WCHAR *)i->text.data(), i->text.size(), tmp.data(), cap);
                    size_t n = strlen(tmp.c_str());
                    if (!tt_mem_writable(mi->dwTypeData, n + 1) || !tt_poke_copy(mi->dwTypeData, tmp.c_str(), n + 1)) { tt_set_last_error(ERROR_NOACCESS); return false; }
                    mi->cch = (UINT)n;
                } else {
                    UINT n = len < mi->cch - 1 ? len : mi->cch - 1;
                    WCHAR nul = 0;
                    if (!tt_mem_writable(mi->dwTypeData, ((size_t)n + 1) * sizeof(WCHAR)) ||
                        (n && !tt_poke_copy(mi->dwTypeData, i->text.data(), (size_t)n * 2)) ||
                        !tt_poke_copy(mi->dwTypeData + n, &nul, sizeof nul)) {
                        tt_set_last_error(ERROR_NOACCESS); return false;
                    }
                    mi->cch = n;
                }
            } else mi->cch = len;
        }
    }
    if (f & MIIM_FTYPE_) mi->fType = i->type & MF_TYPEMASK_;
    if (f & MIIM_STATE_) mi->fState = i->state;
    if (f & MIIM_ID_) mi->wID = i->id;
    if (f & MIIM_SUBMENU_) mi->hSubMenu = i->sub;
    if (f & MIIM_CHECKMARKS_) { mi->hbmpChecked = i->checked; mi->hbmpUnchecked = i->unchecked; }
    if (f & MIIM_DATA_) mi->dwItemData = i->data;
    if (f & MIIM_BITMAP_) mi->hbmpItem = i->bmp;
    return true;
}
/* MENUITEMINFO: Windows takes the current size and the pre-Windows 2000 one without hbmpItem (80/72 bytes, 48/44 on
 * i386, A and W alike); any other cbSize is ERROR_INVALID_PARAMETER before the menu is looked at, and a GET writes
 * no further than cbSize (Wine's MENU_NormalizeMenuItemInfoStruct and GetMenuItemInfo). Bug: cbSize was ignored, so
 * an old-size GET with MIIM_BITMAP wrote hbmpItem past the caller's struct and a garbage cbSize was accepted */
static bool mii_in(const MII *mi, MII *out, bool set, UINT *orig_cb = nullptr)
{
    if (!mi) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    NTSTATUS pst = 0;
    UINT cb = 0;
    if (!tt_probe_read_val(&mi->cbSize, &cb, &pst)) { tt_set_last_error(ERROR_NOACCESS); return false; }
    if (cb != sizeof(MII) && cb != offsetof(MII, hbmpItem)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    memset(out, 0, sizeof *out);
    if (!tt_probe_read_range(mi, cb, &pst)) { tt_set_last_error(ERROR_NOACCESS); return false; }
    memcpy(out, mi, cb);
    out->cbSize = sizeof *out;
    if (orig_cb) *orig_cb = cb;
    /* MIIM_TYPE excludes the bits that replaced it; those name a bitmap with MIIM_BITMAP, not with a type */
    if ((out->fMask & MIIM_TYPE_ && out->fMask & (MIIM_STRING_ | MIIM_FTYPE_ | MIIM_BITMAP_)) ||
        (set && out->fMask & MIIM_FTYPE_ && out->fType & MF_BITMAP_)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    return true;
}
static BOOL mii_get(HMENU h, UINT pos, BOOL bypos, MII *mi, bool ansi)
{
    MII t;
    UINT cb = 0;
    if (!mii_in(mi, &t, false, &cb)) return FALSE;
    item snap;
    {
        MenuRef m = get_menu(h);
        if (!m) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        tt::SysvScopedLock l(menu_lock);
        item *i = find_item(m.get(), pos, bypos);
        if (!i) { tt_set_last_error(1456); return FALSE; }
        snap = *i;
        snap.sub_ref = nullptr;
    }
    if (!tt_mem_writable(mi, cb)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!get_info(&snap, &t, ansi)) return FALSE;
    t.cbSize = cb;
    if (!tt_mem_writable(mi, cb) || !tt_poke_copy(mi, &t, cb)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static BOOL mii_insert(HMENU h, UINT pos, BOOL bypos, const MII *mi, bool ansi)
{
    MII t;
    if (!mii_in(mi, &t, true)) return FALSE;
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return FALSE; }
    MiiPrep p;
    if (!prep_mii(t, ansi, &p)) return FALSE;
    tt::SysvScopedLock l(menu_lock);
    size_t at = m->items.size();
    menu *o = m.get(); int k;
    if (bypos) at = std::min((size_t)pos, at);
    else if (find_item(m.get(), pos, false, &o, &k)) at = (size_t)k;
    if ((t.fMask & MIIM_STATE_) && (t.fState & 0x1000 /* MFS_DEFAULT */))   /* a menu has one default item (Win11 26100) */
        for (const item &x : o->items) if (x.state & 0x1000) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    item it;
    if (!set_info_prep(o, &it, p)) return FALSE;
    if ((it.type & 0x2000 /* MFT_RIGHTORDER */) && it.has_text) it.type |= 0x4000 /* MFT_RIGHTJUSTIFY */;   /* only here, not in SetMenuItemInfo (Win11 26100) */
    return insert_item(o, at, std::move(it)) ? TRUE : FALSE;
}
static BOOL mii_set(HMENU h, UINT pos, BOOL bypos, const MII *mi, bool ansi)
{
    MII t;
    if (!mii_in(mi, &t, true)) return FALSE;
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return FALSE; }
    MiiPrep p;
    if (!prep_mii(t, ansi, &p)) return FALSE;
    tt::SysvScopedLock l(menu_lock);
    menu *o = nullptr;
    item *i = find_item(m.get(), pos, bypos, &o);
    if (!i) {
        if (!bypos && pos == 0xF130 /* SC_TASKLIST */) return TRUE;
        tt_set_last_error(1456); return FALSE;
    }
    return set_info_prep(o, i, p);
}
static WINAPI BOOL tt_InsertMenuItemW(HMENU h, UINT pos, BOOL bypos, const MII *mi) { return mii_insert(h, pos, bypos, mi, false); }
static WINAPI BOOL tt_InsertMenuItemA(HMENU h, UINT pos, BOOL bypos, const MII *mi) { return mii_insert(h, pos, bypos, mi, true); }
static WINAPI BOOL tt_SetMenuItemInfoW(HMENU h, UINT pos, BOOL bypos, const MII *mi) { return mii_set(h, pos, bypos, mi, false); }
static WINAPI BOOL tt_SetMenuItemInfoA(HMENU h, UINT pos, BOOL bypos, const MII *mi) { return mii_set(h, pos, bypos, mi, true); }
static WINAPI BOOL tt_GetMenuItemInfoW(HMENU h, UINT pos, BOOL bypos, MII *mi) { return mii_get(h, pos, bypos, mi, false); }
static WINAPI BOOL tt_GetMenuItemInfoA(HMENU h, UINT pos, BOOL bypos, MII *mi) { return mii_get(h, pos, bypos, mi, true); }
typedef struct { DWORD cbSize, fMask, dwStyle; UINT cyMax; HANDLE hbrBack; DWORD dwContextHelpID; ULONG_PTR dwMenuData; } MENUINFO_;
/* MENUINFO: cbSize must be sizeof(MENUINFO), checked before the handle (Wine's menu tests: a NULL pointer or cbSize 0
 * with a NULL menu are ERROR_INVALID_PARAMETER). Bug: cbSize was ignored, NULL gave ERROR_INVALID_MENU_HANDLE */
static WINAPI BOOL tt_GetMenuInfo(HMENU h, MENUINFO_ *mi)
{
    if (!mi) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    MENUINFO_ snap{};
    if (!tt_peek_copy(&snap, mi, sizeof snap)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (snap.cbSize != sizeof snap) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD style, help; UINT maxheight; HANDLE back; ULONG_PTR mdata;
    {
        MenuRef m = get_menu(h);
        if (!m) { tt_set_last_error(1401); return FALSE; }
        tt::SysvScopedLock l(menu_lock);
        style = m->style; maxheight = m->maxheight; back = m->back; help = m->help; mdata = m->mdata;
    }
    if (snap.fMask & 0x10) snap.dwStyle = style;          /* MIM_STYLE */
    if (snap.fMask & 0x01) snap.cyMax = maxheight;        /* MIM_MAXHEIGHT */
    if (snap.fMask & 0x02) snap.hbrBack = back;           /* MIM_BACKGROUND */
    if (snap.fMask & 0x04) snap.dwContextHelpID = help;   /* MIM_HELPID */
    if (snap.fMask & 0x08) snap.dwMenuData = mdata;       /* MIM_MENUDATA */
    if (!tt_mem_writable(mi, sizeof snap) || !tt_poke_copy(mi, &snap, sizeof snap)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetMenuInfo(HMENU h, const MENUINFO_ *mi)
{
    if (!mi || !tt_mem_readable(mi, sizeof *mi) || mi->cbSize != sizeof *mi) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    MENUINFO_ info = *mi;
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return FALSE; }
    std::vector<HMENU> subs;
    {
        tt::SysvScopedLock l(menu_lock);
        if (info.fMask & 0x10) m->style = info.dwStyle;
        if (info.fMask & 0x01) m->maxheight = info.cyMax;
        if (info.fMask & 0x02) m->back = info.hbrBack;
        if (info.fMask & 0x04) m->help = info.dwContextHelpID;
        if (info.fMask & 0x08) m->mdata = info.dwMenuData;
        if ((info.fMask & 0x80000000) && (info.fMask & 0x10)) { /* MIM_APPLYTOSUBMENUS */
            size_t sub_n = 0;
            for (const item &i : m->items) if (i.sub) sub_n++;
            if (sub_n && tt::try_vec_grow(subs, sub_n))
                for (const item &i : m->items) if (i.sub) subs.push_back(i.sub);
        }
    }
    for (HMENU s : subs) tt_SetMenuInfo(s, &info);
    return TRUE;
}
static WINAPI HMENU tt_GetMenu(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) {
        UI("user32", GetDesktopWindow, HWND (WINAPI *)(void));
        if ((GetDesktopWindow_ && h == GetDesktopWindow_()) || tt_xwin_owner(h, NULL)) return nullptr;
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return nullptr;
    }
    return w->menu;
}
static WINAPI BOOL tt_SetMenu(HWND h, HMENU m)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    MenuRef mm = m ? get_menu(m) : MenuRef{};
    if (m && !mm) { tt_set_last_error(1401); return FALSE; }
    /* a child has no menu bar: its menu slot is its control ID, which SetMenu must not overwrite (Windows: WS_POPUP
     * makes it a popup again; Wine user32:win test_SetMenu) */
    if (tt_is_child_style(w->style)) { tt_set_last_error(1436 /* ERROR_CHILD_WINDOW_MENU */); return FALSE; }
    HMENU prev = w->menu;
    w->menu = m;
    if (!win_menu_set(h, mm.get())) {
        w->menu = prev;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    tt_window_frame_changed(h);   /* the menu bar takes (or leaves) its place above the client area */
    return TRUE;
}
static WINAPI BOOL tt_DrawMenuBar(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (tt_is_child_style(w->style)) return TRUE;   /* Win11: child windows have no menu bar (msg.c:6093) */
    tt_window_frame_changed(h);
    return TRUE;
}
/* the window menus: created on first use, gone with their window */
static pthread_mutex_t sys_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::pair<HWND, HMENU>> sys;
static tt::CountingBloom<2048> sys_bloom;
void tt_menu_window_attach(HWND h, HMENU hm)
{
    MenuRef mm = hm ? get_menu(hm) : MenuRef{};
    if (h && mm) win_menu_set(h, mm.get());
}
bool tt_menu_valid(HMENU h) { return (bool)get_menu(h); }   /* (user32_geom.cpp: GWLP_ID of a top-level window) */
void tt_menu_window_destroyed(HWND h, HMENU menu)
{
    if (menu) tt_DestroyMenu(menu);
    win_menu_set(h, nullptr);
    extern void tt_menu_owner_destroyed(HWND h);
    tt_menu_owner_destroyed(h);
    if (!sys_bloom.may_match_seq_cst((uintptr_t)h)) return;
    HMENU sys_m = nullptr;
    {
        tt::SysvScopedLock lk(sys_lock);
        for (size_t k = 0; k < sys.size(); k++)
            if (sys[k].first == h) {
                sys_m = sys[k].second;
                sys.erase(sys.begin() + (long)k);
                sys_bloom.remove_locked((uintptr_t)h);
                break;
            }
    }
    if (sys_m) tt_DestroyMenu(sys_m);
}
static WINAPI HMENU tt_GetSystemMenu(HWND h, BOOL revert)
{
    tt_window *w = tt_window_get(h);
    if (!w) {
        if (tt_xwin_owner(h, NULL)) return nullptr;
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return nullptr;
    }
    if (revert && !sys_bloom.may_match_seq_cst((uintptr_t)h)) return nullptr;
    HMENU rollback_m = nullptr;
    {
        tt::SysvScopedLock lk(sys_lock);
        for (size_t k = 0; k < sys.size(); k++)
            if (sys[k].first == h) {
                if (!revert) return sys[k].second;
                tt_DestroyMenu(sys[k].second); sys.erase(sys.begin() + (long)k); sys_bloom.remove_locked((uintptr_t)h);
                return nullptr;
            }
        if (revert || !(w->style & 0x00080000u /* WS_SYSMENU */)) return nullptr;
        bool noclose = w->cls && (w->cls->style & 0x0200u /* CS_NOCLOSE */);
        HMENU m = tt_CreatePopupMenu();
        if (!m) return nullptr;
        tt_AppendMenuW(m, 0, 0xF120, (LPCWSTR)u"&Restore");
        tt_AppendMenuW(m, 0, 0xF010, (LPCWSTR)u"&Move");
        tt_AppendMenuW(m, 0, 0xF000, (LPCWSTR)u"&Size");
        tt_AppendMenuW(m, 0, 0xF020, (LPCWSTR)u"Mi&nimize");
        tt_AppendMenuW(m, 0, 0xF030, (LPCWSTR)u"Ma&ximize");
        if (!noclose) {
            tt_AppendMenuW(m, MF_SEPARATOR_, 0, nullptr);
            tt_AppendMenuW(m, 0, 0xF060, (LPCWSTR)u"&Close\tAlt+F4");
        }
        if (MenuRef mm = get_menu(m)) {
            tt::SysvScopedLock l(menu_lock);
            mm->style |= 0x04000000u /* MNS_CHECKORBMP */;
            for (item &it : mm->items) {
                if (it.id == 0xF120) it.bmp = (HANDLE)9;       /* HBMMENU_POPUP_RESTORE */
                else if (it.id == 0xF020) it.bmp = (HANDLE)11; /* HBMMENU_POPUP_MINIMIZE */
                else if (it.id == 0xF030) it.bmp = (HANDLE)10; /* HBMMENU_POPUP_MAXIMIZE */
                else if (it.id == 0xF060) it.bmp = (HANDLE)8;  /* HBMMENU_POPUP_CLOSE */
            }
        }
        if (!noclose) tt_SetMenuDefaultItem(m, 0xF060, FALSE);
        if (!tt::try_vec_grow(sys, sys.size() + 1u)) {
            rollback_m = m;
        } else {
            sys.push_back({ h, m });
            sys_bloom.add_seq_cst_locked((uintptr_t)h);
            /* Dekker pair with user32_window.cpp w->destroyed SEQ_CST exchange */
            tt_window *tw = tt_window_get(h);
            if (!tw || __atomic_load_n(&tw->destroyed, __ATOMIC_SEQ_CST)) {
                sys.pop_back();
                sys_bloom.remove_locked((uintptr_t)h);
                rollback_m = m;
            } else {
                return m;
            }
        }
    }
    if (rollback_m) tt_DestroyMenu(rollback_m);
    return nullptr;
}

/* RT_MENU: the standard template (items: WORD flags [WORD id] string) and the extended one */
/* menu templates come from a program's resources: every read is checked against the end, a text without a NUL and
 * popups nested without end stop there. Items without text are separators, as the functions make them. The reads
 * are fault-safe: LoadMenuIndirect's template in memory has no size (1 MiB assumed), one without MF_END stops at
 * an unreadable page instead of faulting in here */
static const WORD *load_items(menu *m, const WORD *p, const WORD *end, int depth = 0)
{
    for (;;) {
        WORD flags, w;
        if (end - p < 2 || !tt_peek_u16(p, &flags)) return end;
        p++;
        UINT_PTR id = 0;
        if (!(flags & MF_POPUP_)) { if (!tt_peek_u16(p, &w)) return end; id = w; p++; }
        std::u16string text;
        for (;;) {
            if (p >= end || !tt_peek_u16(p, &w)) return end;
            p++;
            if (!w) break;
            text += (char16_t)w;
        }
        MenuRef sub;
        if (flags & MF_POPUP_) {
            if (depth >= MAX_MENU_DEPTH || !(sub = new_menu(true))) return end;
            p = load_items(sub.get(), p, end, depth + 1);
            id = (UINT_PTR)menu_handle(sub.get());
        }
        {
            tt::SysvScopedLock l(menu_lock);
            insert_flags(m, (UINT)-1, flags & ~0x80u, id, text.empty() && !sub ? nullptr : (const WCHAR *)text.c_str());
        }
        if (flags & 0x80) return p;   /* MF_END */
    }
}
static const BYTE *load_items_ex(menu *m, const BYTE *p, const BYTE *end, int depth = 0)
{
    for (;;) {
        p = (const BYTE *)(((uintptr_t)p + 3) & ~(uintptr_t)3);
        if (end - p < 14) return end;
        MII mi = {};
        WORD h[7];   /* DWORD type, state, id; WORD flags */
        for (int k = 0; k < 7; k++) if (!tt_peek_u16(p + 2 * k, &h[k])) return end;
        mi.fType = h[0] | (UINT)h[1] << 16; mi.fState = h[2] | (UINT)h[3] << 16; mi.wID = h[4] | (UINT)h[5] << 16;
        WORD res = h[6];
        p += 14;
        std::u16string text;
        for (WORD ch; end - p >= 2;) {
            if (!tt_peek_u16(p, &ch)) return end;
            p += 2;
            if (!ch) break;
            text += (char16_t)ch;
        }
        mi.fMask = MIIM_FTYPE_ | MIIM_STATE_ | MIIM_ID_ | MIIM_STRING_;
        if (!text.empty() || res & 1) mi.dwTypeData = (LPWSTR)text.c_str();
        if (res & 1) {   /* a popup: a help id, then its items */
            p = (const BYTE *)(((uintptr_t)p + 3) & ~(uintptr_t)3);
            MenuRef sub = depth < MAX_MENU_DEPTH && end - p >= 4 ? new_menu(true) : MenuRef{};
            if (!sub) return end;
            p = load_items_ex(sub.get(), p + 4, end, depth + 1);
            mi.fMask |= MIIM_SUBMENU_; mi.hSubMenu = menu_handle(sub.get());
        }
        {
            tt::SysvScopedLock l(menu_lock);
            item it;
            if (set_info_host(m, &it, &mi)) {
                if (tt::try_vec_grow(m->items, m->items.size() + 1u)) m->items.push_back(std::move(it));
                else if (it.sub_ref) { menu *sr = it.sub_ref; it.sub_ref = nullptr; menu_release_pin(sr); }
            }
        }
        if (res & 0x80) return p;
    }
}
static HMENU menu_from_template(const void *t, size_t size)
{
    const WORD *w = (const WORD *)t;
    WORD ver, off;
    if (size < 4 || !tt_peek_u16(w, &ver) || !tt_peek_u16(w + 1, &off) || off > size - 4) return nullptr;
    MenuRef m = new_menu(false);
    if (!m) return nullptr;
    if (ver == 1) load_items_ex(m.get(), (const BYTE *)t + 4 + off, (const BYTE *)t + size);
    else load_items(m.get(), w + 2 + off / 2, (const WORD *)((const BYTE *)t + (size & ~(size_t)1)));
    return menu_handle(m.get());
}
static WINAPI HMENU tt_LoadMenuW(HINSTANCE inst, LPCWSTR name)
{
    DWORD size = 0;
    const void *t = resource(inst, name, RT_MENU_, &size);
    if (!t) return nullptr;
    return menu_from_template(t, size);
}
HMENU tt_menu_load(HINSTANCE inst, const WCHAR *name) { return tt_LoadMenuW(inst, name); }
static WINAPI HMENU tt_LoadMenuA(HINSTANCE inst, LPCSTR name)
{
    if (IS_INTRESOURCE(name)) return tt_LoadMenuW(inst, (LPCWSTR)name);
    std::string snap;
    if (!copy_flags_text_a(name, &snap)) return nullptr;
    tt::A16 w(snap.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return tt_LoadMenuW(inst, w.c_str());
}
static WINAPI HMENU tt_LoadMenuIndirectW(const void *t) { return t ? menu_from_template(t, 1 << 20) : nullptr; }


/* ------------------------------------------------------------------ layout and drawing
 *
 * Menu bars are laid out in rows of SM_CYMENU pixels that wrap when the window is too narrow;
 * MFT_RIGHTJUSTIFY moves the rest of a row to the right edge. Popups have a raised border, a
 * column for check marks, the text (an accelerator after a tab is right-aligned), a column for
 * submenu arrows, and new columns at MFT_MENUBREAK. Owner-drawn items are measured and drawn by
 * the owner (WM_MEASUREITEM / WM_DRAWITEM, ODT_MENU). Glyphs come from DrawFrameControl(DFC_MENU). */

#define MF_CHECKED_ 0x8
#define MFT_RADIOCHECK_ 0x200
#define MFT_RIGHTJUSTIFY_ 0x4000
#define MFT_MENUBARBREAK_ 0x20
#define MFT_MENUBREAK_ 0x40
#define MFS_HILITE_ 0x80
#define MFS_DEFAULT_ 0x1000
constexpr int BAR_PAD = 7, BORDER = 3, CHECK_W = 21, ARROW_W = 16, SEP_H = 9, ACCEL_GAP = 16;

namespace {
struct MEASUREITEMSTRUCT_ { UINT CtlType, CtlID, itemID, itemWidth, itemHeight; ULONG_PTR itemData; };
struct DRAWITEMSTRUCT_ { UINT CtlType, CtlID, itemID, itemAction, itemState; HWND hwndItem; HDC hDC; RECT rcItem; ULONG_PTR itemData; };
struct BITMAP_ { LONG type, width, height, widthBytes; WORD planes, bpp; void *bits; };

bool grayed(const item &i) { return i.state & 3; }
bool is_sep(const item &i) { return i.type & MF_SEPARATOR_; }
bool owner_drawn(const item &i) { return i.type & MF_OWNERDRAW_; }
HANDLE item_bitmap(const item &i) { if (i.type & MF_BITMAP_) return i.bmp; return (ULONG_PTR)i.bmp > 11 ? i.bmp : nullptr; }   /* HBMMENU_* are not drawn */
SIZE bitmap_size(HANDLE b)
{
    UI("gdi32", GetObjectW, int (WINAPI *)(HANDLE, int, void *));
    BITMAP_ bm = {};
    if (!b || !GetObjectW_(b, sizeof bm, &bm)) return { 0, 0 };
    return { bm.width, bm.height < 0 ? -bm.height : bm.height };
}
/* a screen DC with the menu font: what text measurements use */
struct measure_dc {
    HDC dc; HANDLE old;
    measure_dc() { UI("user32", GetDC, HDC (WINAPI *)(HWND)); dc = GetDC_(nullptr); old = gdi(dc).select(default_font()); }
    ~measure_dc() { UI("user32", ReleaseDC, int (WINAPI *)(HWND, HDC)); gdi(dc).select(old); ReleaseDC_(nullptr, dc); }
};
void measure_dc_unwind(void *p)
{
    if (!p) return;
    UI("user32", ReleaseDC, int (WINAPI *)(HWND, HDC));
    if (ReleaseDC_) ReleaseDC_(nullptr, (HDC)p);
}
void menu_ref_unwind(void *p)
{
    menu *m = (menu *)p;
    if (!m) return;
    tt::PlainLock l(menu_lock);
    if (m->lock_refs > 0 && --m->lock_refs == 0 && m->destroyed) {
        m->next_retired = menu_retired_head;
        menu_retired_head = m;
        __atomic_store_n(&menu_has_retired, true, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&g_menu_retire_drain_hook);
    }
}
/* Atomic at_end=true MenuRef guard: acquires+arms under NoSuspend and releases+disarms under menu_lock (zero pre-arm/post-disarm window). */
struct MenuRefGuard {
    menu *m = nullptr;
    tt::UnwindUndo u;
    __attribute__((always_inline)) MenuRefGuard() : u(nullptr, menu_ref_unwind, /*at_end=*/true) {}
    __attribute__((always_inline)) ~MenuRefGuard() { reset(); }
    __attribute__((always_inline)) void acquire_handle(HMENU h) {
        tt::NoSuspend ns;
        MenuRef r = get_menu(h);
        if (r) { m = r.m; r.m = nullptr; u.held(m); }
    }
    __attribute__((always_inline)) void acquire_win(HWND h, HMENU hm) {
        tt::NoSuspend ns;
        MenuRef r = win_menu_get(h, hm);
        if (r) { m = r.m; r.m = nullptr; u.held(m); }
    }
    __attribute__((always_inline)) void acquire_locked(menu *p) {   /* caller holds menu_lock (and NoSuspend) */
        if (p) { p->lock_refs++; m = p; u.held(m); }
    }
    __attribute__((always_inline)) void reset() {
        if (!m) return;
        bool need_reap = false;
        {
            tt::SysvScopedLock l(menu_lock);
            if (m->lock_refs > 0 && --m->lock_refs == 0 && m->destroyed) {
                m->next_retired = menu_retired_head;
                menu_retired_head = m;
                __atomic_store_n(&menu_has_retired, true, __ATOMIC_RELEASE);
                tt_retire_drain_mark(&g_menu_retire_drain_hook);
                need_reap = true;
            }
            m = nullptr;
            u.end();
        }
        if (need_reap) menu_reap_retired();
    }
    __attribute__((always_inline)) menu *get() const { return m; }
    __attribute__((always_inline)) menu *operator->() const { return m; }
    __attribute__((always_inline)) explicit operator bool() const { return m != nullptr; }
    MenuRefGuard(const MenuRefGuard &) = delete;
    MenuRefGuard &operator=(const MenuRefGuard &) = delete;
};
void menu_aborted_unwind(void *p);
HANDLE bold_font()
{
    struct LOGFONTW_ { LONG h, w, esc, ori, weight; BYTE it, ul, so, cs, op, cp, q, pf; WCHAR face[32]; } lf;
    UI("gdi32", GetObjectW, int (WINAPI *)(HANDLE, int, void *));
    UI("gdi32", CreateFontIndirectW, HANDLE (WINAPI *)(const void *));
    if (!GetObjectW_(default_font(), sizeof lf, &lf)) return nullptr;
    lf.weight = 700;
    return CreateFontIndirectW_(&lf);
}
std::u16string label(const item &i) { size_t t = i.text.find(u'\t'); return t == std::u16string::npos ? i.text : i.text.substr(0, t); }
std::u16string accel(const item &i) { size_t t = i.text.find(u'\t'); return t == std::u16string::npos ? std::u16string() : i.text.substr(t + 1); }
int text_width(HDC dc, const std::u16string &s)
{
    if (s.empty()) return 0;
    RECT r = { 0, 0, 0, 0 };
    gdi(dc).text_rect(s, &r, 0x400 | 0x20 /* DT_CALCRECT | DT_SINGLELINE */);   /* without the & prefixes */
    return r.right - r.left;
}
int item_height(HDC dc) { int lh = gdi(dc).line_height() + 6; int m = metric(15 /* SM_CYMENU */); return lh > m ? lh : m; }
int menu_avechar(HDC dc)
{
    UI("gdi32", GetTextMetricsW, BOOL (WINAPI *)(HDC, void *));
    LONG tm[16] = {};
    return (GetTextMetricsW_ && GetTextMetricsW_(dc, tm) && tm[5] > 0) ? (int)tm[5] : 6;
}
static tt::FiberVal<bool> menu_aborted_tls;
struct tracker;
static tt::FiberVal<tracker *> cur_tls;
static inline bool menu_aborted() { return menu_aborted_tls.get(); }
void menu_mark_aborted();
void menu_aborted_unwind(void *p) { menu_aborted_tls.set((p != nullptr) || (cur_tls.get() && menu_aborted_tls.get())); }
LRESULT guarded_send(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    /* Win11 26100 (sweep143 cb2): menu notifications (WM_INITMENUPOPUP, etc.) run as kernel callbacks -> C000041D */
    tt::KernelCallback kernel;
    return send(h, msg, wp, lp);
}
void guarded_dispatch(const MSG *m)
{
    if (m && (uintptr_t)m > tt_probe_user_max()) {
        tt::GuestScratch<MSG> mb;
        if (!mb) { menu_mark_aborted(); return; }
        tt::UnwindUndo mb_undo(mb.heap ? (void *)mb.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        *mb.get() = *m;
        DWORD code = 0;
        if (!tt_seh_guard([](void *p) { dispatch((const MSG *)p); }, (void *)mb.get(), nullptr, nullptr, &code))
            menu_mark_aborted();
        return;
    }
    DWORD code = 0;
    if (!tt_seh_guard([](void *p) { dispatch((const MSG *)p); }, (void *)m, nullptr, nullptr, &code))
        menu_mark_aborted();
}
HWND guarded_create_popup(int x, int y, int w, int h, HWND owner)
{
    struct Arg { int x, y, w, h; HWND owner, res; } a = { x, y, w, h, owner, nullptr };
    DWORD code = 0;
    if (!tt_seh_guard([](void *p) {
        Arg *x = (Arg *)p;
        UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
        x->res = CreateWindowExW_(0x80 | 0x8 /* WS_EX_TOOLWINDOW | WS_EX_TOPMOST */, (const WCHAR *)u"#32768", nullptr, 0x80000000 /* WS_POPUP */,
                                  x->x, x->y, x->w, x->h, x->owner, nullptr, nullptr, nullptr);
    }, &a, nullptr, nullptr, &code)) {
        menu_mark_aborted();
        return nullptr;
    }
    return a.res;
}
void guarded_show_popup(HWND wnd, int x, int y, int w, int h)
{
    struct Arg { HWND wnd; int x, y, w, h; } a = { wnd, x, y, w, h };
    DWORD code = 0;
    if (!tt_seh_guard([](void *p) {
        Arg *x = (Arg *)p;
        UI("user32", SetWindowPos, BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT));
        SetWindowPos_(x->wnd, (HWND)(intptr_t)-1 /* HWND_TOPMOST */, x->x, x->y, x->w, x->h, 0x0040 | 0x0010 | 0x0200 /* SWP_SHOWWINDOW | SWP_NOACTIVATE | SWP_NOOWNERZORDER */);
    }, &a, nullptr, nullptr, &code))
        menu_mark_aborted();
}
void guarded_destroy_window(HWND wnd)
{
    DWORD code = 0;
    if (!tt_seh_guard([](void *p) {
        UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
        DestroyWindow_((HWND)p);
    }, (void *)wnd, nullptr, nullptr, &code))
        menu_mark_aborted();
}
void guarded_redraw_frame(HWND h)
{
    DWORD code = 0;
    if (!tt_seh_guard([](void *p) { tt_window_redraw_frame((HWND)p); }, (void *)h, nullptr, nullptr, &code))
        menu_mark_aborted();
}

bool copy_item(menu *m, int idx, item *out, MenuRef *sub_out = nullptr)
{
    if (!m || idx < 0) return false;
    tt::SysvScopedLock l(menu_lock);
    if ((size_t)idx >= m->items.size()) return false;
    const item &src = m->items[(size_t)idx];
    if (sub_out) *sub_out = sub_of(src);
    *out = src;
    out->sub_ref = nullptr;
    return true;
}
size_t item_count(menu *m)
{
    if (!m) return 0;
    tt::SysvScopedLock l(menu_lock);
    return m->items.size();
}
std::vector<item> snap_items(menu *m)
{
    if (!m) return {};
    tt::SysvScopedLock l(menu_lock);
    std::vector<item> out = m->items;
    for (item &i : out) i.sub_ref = nullptr;
    return out;
}
SIZE measure_owner(HWND owner, UINT id, ULONG_PTR data)
{
    UI("user32", GetDialogBaseUnits, LONG (WINAPI *)(void));
    UINT def_h = GetDialogBaseUnits_ ? (UINT)((DWORD)GetDialogBaseUnits_() >> 16) : 16u;
    tt::GuestScratch<MEASUREITEMSTRUCT_> mis;
    if (!mis) return { 0, (LONG)def_h };
    tt::UnwindUndo mis_u(mis.heap ? (void *)mis.get() : nullptr, tt_heap_free);
    *mis.get() = { 1 /* ODT_MENU */, 0, id, 0, def_h, data };
    if (owner) guarded_send(owner, 0x002C /* WM_MEASUREITEM */, 0, (LPARAM)mis.get());
    return { (LONG)mis->itemWidth, (LONG)mis->itemHeight };
}

/* menu bar: item rectangles relative to the bar's top-left; the bar's height */
int layout_bar(menu *m, HWND owner, int width)
{
    if (!m || !item_count(m)) return 0;
    measure_dc md;
    tt::UnwindUndo md_undo(md.dc, measure_dc_unwind);
    int ave = menu_avechar(md.dc);
    int rowh = metric(15 /* SM_CYMENU */), x = 0, y = 0;
    size_t row_start = 0, just = (size_t)-1;
    auto finish_row = [&](size_t end) {
        if (just == (size_t)-1 || just >= end) return;
        tt::SysvScopedLock l(menu_lock);
        end = std::min(end, m->items.size());
        if (!end || just >= end) return;
        int shift = width - m->items[end - 1].rect.right;   /* the right-justified rest of the row goes to the edge */
        if (shift > 0) for (size_t k = just; k < end; k++) { m->items[k].rect.left += shift; m->items[k].rect.right += shift; }
    };
    for (size_t k = 0; !menu_aborted(); k++) {
        item i;
        if (!copy_item(m, (int)k, &i)) break;
        int w;
        const UINT type = i.type;   /* (the handler of measure_owner's message may change the items) */
        if (owner_drawn(i)) {
            UINT mid = i.id; ULONG_PTR mdata = i.data;
            std::u16string().swap(i.text);   /* free heap text before synchronous WM_MEASUREITEM */
            SIZE s = measure_owner(owner, mid, mdata);
            w = s.cx + 2 * ave;
            if (menu_aborted()) break;
        }
        else if (HANDLE b = item_bitmap(i)) w = bitmap_size(b).cx + 2 * BAR_PAD;
        else if (is_sep(i)) w = 0;
        else w = text_width(md.dc, label(i)) + 2 * BAR_PAD;
        if ((k > row_start && x + w > width) || (k && (type & (MFT_MENUBREAK_ | MFT_MENUBARBREAK_)))) {
            finish_row(k);
            x = 0; y += rowh; row_start = k; just = (size_t)-1;
        }
        if ((type & MFT_RIGHTJUSTIFY_) && just == (size_t)-1) just = k;
        {
            tt::SysvScopedLock l(menu_lock);
            if (k >= m->items.size()) break;
            m->items[k].rect = { x, y, x + w, y + (rowh > 1 ? rowh - 1 : rowh) };
        }
        x += w;
    }
    if (menu_aborted()) return 0;
    finish_row(item_count(m));
    {
        tt::SysvScopedLock l(menu_lock);
        m->laid_out = true;
    }
    return y + rowh;
}
/* popup: item rectangles relative to the popup window; its size */
void layout_popup(menu *m, HWND owner)
{
    measure_dc md;
    tt::UnwindUndo md_undo(md.dc, measure_dc_unwind);
    int ave = menu_avechar(md.dc);
    int ih = item_height(md.dc), x = BORDER, y = BORDER, colw = 0, maxy = BORDER;
    size_t col_start = 0;
    auto finish_col = [&](size_t end) {
        tt::SysvScopedLock l(menu_lock);
        for (size_t k = col_start; k < std::min(end, m->items.size()); k++) m->items[k].rect.right = m->items[k].rect.left + colw;
    };
    int accel_w = 0;   /* accelerators line up in one column */
    for (const item &i : snap_items(m)) if (!owner_drawn(i) && !is_sep(i) && !item_bitmap(i)) { int a = text_width(md.dc, accel(i)); if (a > accel_w) accel_w = a; }
    for (size_t k = 0; !menu_aborted(); k++) {
        item i;
        if (!copy_item(m, (int)k, &i)) break;
        if (i.type & (MFT_MENUBREAK_ | MFT_MENUBARBREAK_)) {
            if (k) { finish_col(k); x += colw + 4; y = BORDER; colw = 0; col_start = k; }
            else x += 4;
        }
        int w, h;
        if (owner_drawn(i)) {
            UINT mid = i.id; ULONG_PTR mdata = i.data;
            std::u16string().swap(i.text);   /* free heap text before synchronous WM_MEASUREITEM */
            SIZE s = measure_owner(owner, mid, mdata);
            w = s.cx + 2 * ave; h = s.cy;
            if (menu_aborted()) break;
        }
        else if (is_sep(i)) { w = CHECK_W + ARROW_W; h = SEP_H; }
        else if (HANDLE b = item_bitmap(i)) { SIZE s = bitmap_size(b); w = CHECK_W + s.cx + ARROW_W; h = s.cy > ih ? s.cy : ih; if (!i.text.empty()) w += text_width(md.dc, label(i)) + 4; }
        else { w = CHECK_W + text_width(md.dc, label(i)) + (accel_w ? ACCEL_GAP + accel_w : 0) + ARROW_W; h = ih; }
        {
            tt::SysvScopedLock l(menu_lock);
            if (k >= m->items.size()) break;   /* removed by measure_owner's handler */
            m->items[k].rect = { x, y, x + w, y + h };
        }
        y += h;
        if (w > colw) colw = w;
        if (y > maxy) maxy = y;
    }
    if (menu_aborted()) return;
    finish_col(item_count(m));
    tt::SysvScopedLock l(menu_lock);
    m->width = x + colw + BORDER;
    m->height = maxy + BORDER;
    if (m->items.empty()) { m->width = 2 * BORDER + CHECK_W + ARROW_W; m->height = 2 * BORDER + ih / 2; }
}

/* a DFC_MENU glyph in color c: DrawFrameControl draws black on white, ROP 0xB8074A (PSDPxax) keeps
 * the destination where the source is white and puts the brush where it is black */
void glyph(HDC dc, RECT r, UINT kind, DWORD c)
{
    UI("gdi32", CreateCompatibleDC, HDC (WINAPI *)(HDC)); UI("gdi32", CreateCompatibleBitmap, HANDLE (WINAPI *)(HDC, int, int));
    UI("gdi32", DeleteDC, BOOL (WINAPI *)(HDC)); UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
    UI("gdi32", CreateSolidBrush, HANDLE (WINAPI *)(DWORD)); UI("gdi32", BitBlt, BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, DWORD));
    int w = r.right - r.left, h = r.bottom - r.top;
    if (w <= 0 || h <= 0) return;
    HDC mem = CreateCompatibleDC_(dc);
    HANDLE bmp = CreateCompatibleBitmap_(dc, w, h);
    HANDLE ob = gdi(mem).select(bmp);
    RECT g = { 0, 0, w, h };
    gdi(mem).fctl(g, 2 /* DFC_MENU */, kind);
    HANDLE br = CreateSolidBrush_(c), obr = gdi(dc).select(br);
    BitBlt_(dc, r.left, r.top, w, h, mem, 0, 0, 0x00B8074A);
    gdi(dc).select(obr); DeleteObject_(br);
    gdi(mem).select(ob); DeleteObject_(bmp); DeleteDC_(mem);
}
void draw_bitmap(HDC dc, HANDLE b, int x, int y, int w, int h)
{
    UI("gdi32", CreateCompatibleDC, HDC (WINAPI *)(HDC)); UI("gdi32", DeleteDC, BOOL (WINAPI *)(HDC));
    HDC mem = CreateCompatibleDC_(dc);
    HANDLE o = gdi(mem).select(b);
    gdi(dc).blit(x, y, w, h, mem, 0, 0);
    gdi(mem).select(o); DeleteDC_(mem);
}
void draw_owner(HWND owner, HDC dc, menu *m, const item &i, const RECT &r, bool sel)
{
    if (!owner) return;
    tt::GuestScratch<DRAWITEMSTRUCT_> dis;
    if (!dis) return;
    tt::UnwindUndo dis_u(dis.heap ? (void *)dis.get() : nullptr, tt_heap_free);
    *dis.get() = { 1 /* ODT_MENU */, 0, i.id, 1 /* ODA_DRAWENTIRE */, 0, (HWND)menu_handle(m), dc, r, i.data };
    if (sel) dis->itemState |= 1;                         /* ODS_SELECTED */
    if (i.state & 1) dis->itemState |= 2;                 /* ODS_GRAYED */
    if (i.state & 2) dis->itemState |= 4;                 /* ODS_DISABLED */
    if (i.state & MF_CHECKED_) dis->itemState |= 8;       /* ODS_CHECKED */
    if (i.state & MFS_DEFAULT_) dis->itemState |= 0x20;   /* ODS_DEFAULT */
    /* Catch WM_DRAWITEM exceptions so TrackPopupMenuEx unwinds cur/menu_trackers cleanly (wave_999),
     * while WM_INITMENUPOPUP and other menu notifications keep tt::KernelCallback (CBK-1). */
    struct Arg { HWND h; LPARAM lp; } a = { owner, (LPARAM)dis.get() };
    DWORD code = 0;
    if (!tt_seh_guard([](void *p) { Arg *x = (Arg *)p; send(x->h, 0x002B /* WM_DRAWITEM */, 0, x->lp); }, &a, nullptr, nullptr, &code))
        menu_mark_aborted();
}
/* text in an item: grey when disabled (embossed when not selected), highlight colors when selected */
void draw_text(gdi &g, const std::u16string &s, RECT r, UINT fmt, bool sel, bool gray)
{
    int om = g.mode(1 /* TRANSPARENT */);
    if (gray && !sel) { g.fg(syscolor(COLOR_BTNHIGHLIGHT)); RECT e = { r.left + 1, r.top + 1, r.right + 1, r.bottom + 1 }; g.text(s, e, fmt); g.fg(syscolor(COLOR_GRAYTEXT)); }
    else g.fg(gray ? syscolor(COLOR_GRAYTEXT) : syscolor(sel ? COLOR_HIGHLIGHTTEXT : COLOR_MENUTEXT));
    g.text(s, r, fmt);
    g.mode(om);
}
void paint_bar_items(menu *m, HWND owner, HDC dc, POINT org, int sel)
{
    gdi g(dc);
    HANDLE of = g.select(default_font());
    for (size_t k = 0; !menu_aborted(); k++) {
        item i;
        if (!copy_item(m, (int)k, &i)) break;
        RECT r = { i.rect.left + org.x, i.rect.top + org.y, i.rect.right + org.x, i.rect.bottom + org.y };
        if (rect_empty(r)) continue;
        bool hi = (int)k == sel || (i.state & MFS_HILITE_);
        if (owner_drawn(i)) { draw_owner(owner, dc, m, i, r, hi); continue; }
        g.fill(r, sysbrush(hi ? COLOR_HIGHLIGHT : COLOR_MENU));
        if (HANDLE b = item_bitmap(i)) { SIZE s = bitmap_size(b); draw_bitmap(dc, b, r.left + BAR_PAD, r.top + (r.bottom - r.top - s.cy) / 2, s.cx, s.cy); continue; }
        draw_text(g, label(i), r, 0x1 | 0x4 | 0x20 /* DT_CENTER | DT_VCENTER | DT_SINGLELINE */, hi, grayed(i));
    }
    g.select(of);
}
void paint_popup(menu *m, HWND owner, HDC dc, int sel)
{
    gdi g(dc);
    int mw, mh; HANDLE mback;
    { tt::SysvScopedLock l(menu_lock); mw = m->width; mh = m->height; mback = m->back; }
    RECT all = { 0, 0, mw, mh };
    g.fill(all, mback ? mback : sysbrush(COLOR_MENU));
    g.edge(all, 0x5 /* EDGE_RAISED */, 0xF /* BF_RECT */);
    HANDLE of = g.select(default_font());
    for (size_t k = 0; !menu_aborted(); k++) {
        item i;
        if (!copy_item(m, (int)k, &i)) break;
        RECT r = i.rect;
        bool hi = (int)k == sel && !is_sep(i);
        if (owner_drawn(i)) { draw_owner(owner, dc, m, i, r, hi); continue; }
        if (is_sep(i)) { RECT s = { r.left + 1, r.top + SEP_H / 2, r.right - 1, r.top + SEP_H / 2 + 2 }; g.edge(s, 0x2 | 0x4 /* EDGE_ETCHED */, 0x2 /* BF_TOP */); continue; }
        g.fill(r, hi ? sysbrush(COLOR_HIGHLIGHT) : (mback ? mback : sysbrush(COLOR_MENU)));
        DWORD fg = grayed(i) ? syscolor(COLOR_GRAYTEXT) : syscolor(hi ? COLOR_HIGHLIGHTTEXT : COLOR_MENUTEXT);
        RECT chk = { r.left, r.top, r.left + CHECK_W, r.bottom };
        HANDLE cb = (i.state & MF_CHECKED_) ? i.checked : i.unchecked;
        if (cb) { SIZE s = bitmap_size(cb); draw_bitmap(dc, cb, chk.left + (CHECK_W - s.cx) / 2, chk.top + (r.bottom - r.top - s.cy) / 2, s.cx, s.cy); }
        else if (i.state & MF_CHECKED_) {
            int gs = metric(71 /* SM_CXMENUCHECK */);
            RECT gr = { chk.left + (CHECK_W - gs) / 2, chk.top + (r.bottom - r.top - gs) / 2, 0, 0 }; gr.right = gr.left + gs; gr.bottom = gr.top + gs;
            glyph(dc, gr, (i.type & MFT_RADIOCHECK_) ? 2 /* DFCS_MENUBULLET */ : 1 /* DFCS_MENUCHECK */, fg);
        }
        RECT tr = { r.left + CHECK_W, r.top, r.right - ARROW_W, r.bottom };
        if (HANDLE b = item_bitmap(i)) {
            SIZE s = bitmap_size(b);
            draw_bitmap(dc, b, tr.left, r.top + (r.bottom - r.top - s.cy) / 2, s.cx, s.cy);
            tr.left += s.cx + 4;
        }
        HANDLE bold = (i.state & MFS_DEFAULT_) ? bold_font() : nullptr;
        HANDLE ofb = bold ? g.select(bold) : nullptr;
        draw_text(g, label(i), tr, 0x4 | 0x20 /* DT_VCENTER | DT_SINGLELINE */, hi, grayed(i));
        std::u16string a = accel(i);
        if (!a.empty()) draw_text(g, a, tr, 0x2 | 0x4 | 0x20 | 0x800 /* DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX */, hi, grayed(i));
        if (bold) { g.select(ofb); UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE)); DeleteObject_(bold); }
        if (i.sub) {
            int gs = metric(71);
            RECT ar = { r.right - ARROW_W + (ARROW_W - gs) / 2, r.top + (r.bottom - r.top - gs) / 2, 0, 0 }; ar.right = ar.left + gs; ar.bottom = ar.top + gs;
            glyph(dc, ar, 0 /* DFCS_MENUARROW */, fg);
        }
    }
    g.select(of);
}

/* ------------------------------------------------------------------ tracking */

struct level { MenuRef m; HWND wnd = nullptr; int sel = -1; };
static void menu_hold_release(void *p)
{
    if (!p) return;
    tt::PlainLock l(menu_lock);
    if (menu_trackers > 0) menu_trackers--;
    if (menu_graveyard_head || menu_retired_head || tracker_retired_head) {
        __atomic_store_n(&menu_has_retired, true, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&g_menu_retire_drain_hook);
    }
}
struct menu_hold {   /* menus destroyed while one exists stay allocated until it goes */
    tt::UnwindUndo undo;
    __attribute__((always_inline)) menu_hold() : undo(nullptr, menu_hold_release, true)
    {
        tt::SysvScopedLock l(menu_lock);
        menu_trackers++;
        undo.held((void *)(uintptr_t)1);
    }
    __attribute__((always_inline)) ~menu_hold()
    {
        menu *dead = nullptr;
        {
            tt::SysvScopedLock l(menu_lock);
            if (menu_trackers > 0 && !--menu_trackers) { dead = menu_graveyard_head; menu_graveyard_head = nullptr; }
            undo.end();
        }
        while (dead) { menu *next = dead->next_grave; dead->next_grave = nullptr; delete dead; dead = next; }
        menu_reap_retired();
    }
    menu_hold(const menu_hold &) = delete;
};
struct tracker {
    HWND owner = nullptr;          /* gets the notifications and the command */
    HWND barwnd = nullptr;         /* the window whose menu bar is tracked, or none (TrackPopupMenu) */
    MenuRef bar;
    MenuRef root;                  /* root popup menu ref (heap-owned so SEH unwind drops lock_refs) */
    int bar_sel = -1;
    std::vector<level> pops;       /* open popups, outermost first (mutated under tt::NoSuspend) */
    HWND pre_wnd = nullptr;        /* #32768 popup created before open_popup adopts it into pops */
    std::vector<std::pair<MenuRef, HWND>> uninit_stack;   /* popups in WM_UNINITMENUPOPUP (visible to GetMenuBarInfo; mutated under tt::NoSuspend) */
    std::vector<MenuRef> held;     /* transient MenuRefs held across callbacks (mutated under tt::NoSuspend) */
    UINT flags = 0;                /* TPM_* */
    bool done = false, execute = false, notify_by_pos = false, sys_mode = false, captured = false;
    WPARAM exit_vk = 0;
    UINT cmd = 0; MenuRef cmd_menu; int cmd_pos = -1;
    RECT exclude = {};
    tracker *outer = nullptr;      /* saved per-fiber mode state on heap (never stack pointers in UnwindUndo) */
    struct tt_msgq *owner_q = nullptr; /* owning OS thread's queue (pinned via q->users until unlinked under menu_lock) */
    tracker *q_outer = nullptr;    /* previous active_menu on owner_q (under menu_lock) */
    DWORD my_tid = 0, prev_tid = 0, prev_flags = 0;
    bool prev_aborted = false;
    bool mode_restored = true;
    tracker *next_retired = nullptr; /* intrusive retired list for TerminateThread unwinds (under menu_lock) */
};
static void menu_repush_trackers(void *p)
{
    auto *rem = static_cast<tracker *>(p);
    if (!rem) return;
    tracker *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(menu_lock);
        tail->next_retired = tracker_retired_head;
        tracker_retired_head = rem;
        __atomic_store_n(&menu_has_retired, true, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_menu_retire_drain_hook);
}
static void menu_repush_retired(void *p)
{
    auto *rem = static_cast<menu *>(p);
    if (!rem) return;
    menu *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(menu_lock);
        tail->next_retired = menu_retired_head;
        menu_retired_head = rem;
        __atomic_store_n(&menu_has_retired, true, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_menu_retire_drain_hook);
}
static void menu_repush_graveyard(void *p)
{
    auto *rem = static_cast<menu *>(p);
    if (!rem) return;
    menu *tail = rem;
    while (tail->next_grave) tail = tail->next_grave;
    {
        tt::PlainLock l(menu_lock);
        tail->next_grave = menu_graveyard_head;
        menu_graveyard_head = rem;
        __atomic_store_n(&menu_has_retired, true, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_menu_retire_drain_hook);
}
void menu_reap_retired()
{
    if (__builtin_expect(!__atomic_load_n(&menu_has_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_menu_retire_drain_hook);
        return;
    }
    tt::UnwindUndo repush_tr(nullptr, menu_repush_trackers, /*at_end=*/true);
    tt::UnwindUndo repush_mr(nullptr, menu_repush_retired, /*at_end=*/true);
    tt::UnwindUndo repush_dead(nullptr, menu_repush_graveyard, /*at_end=*/true);
    for (;;) {
        tracker *tr = nullptr;
        menu *mr = nullptr;
        menu *dead = nullptr;
        {
            tt::SysvScopedLock l(menu_lock);
            tr = tracker_retired_head;
            tracker_retired_head = nullptr;
            mr = menu_retired_head;
            menu_retired_head = nullptr;
            if (!menu_trackers && menu_graveyard_head) { dead = menu_graveyard_head; menu_graveyard_head = nullptr; }
            repush_tr.held(tr);
            repush_mr.held(mr);
            repush_dead.held(dead);
            if (!tr && !mr && !dead) {
                if (!menu_graveyard_head)
                    __atomic_store_n(&menu_has_retired, false, __ATOMIC_RELEASE);
                repush_dead.end();
                repush_mr.end();
                repush_tr.end();
                return;
            }
        }
        while (tr) {
            tracker *cur = tr;
            {
                tt::NoStop ns;
                tr = cur->next_retired;
                repush_tr.held(tr);
                cur->next_retired = nullptr;
            }
            delete cur;
        }
        while (mr) {
            menu *cur = mr;
            {
                tt::NoStop ns;
                mr = cur->next_retired;
                repush_mr.held(mr);
                cur->next_retired = nullptr;
            }
            free_menu_claimed(cur);
        }
        while (dead) {
            menu *cur = dead;
            {
                tt::NoStop ns;
                dead = cur->next_grave;
                repush_dead.held(dead);
                cur->next_grave = nullptr;
            }
            delete cur;
        }
    }
}
struct tracker_ref {               /* pins a MenuRef on heap tracker under tt::NoSuspend (zero stack MenuRef across callbacks) */
    tracker *t;
    size_t idx;
    menu *m;
    tracker_ref(tracker *tr, menu *p) : t(tr), m(p)
    {
        tt::NoSuspend ns;
        if (p) menu_add_lock(p);
        idx = t->held.size();
        t->held.push_back(MenuRef(p));
    }
    tracker_ref(tracker *tr, MenuRef &&r) : t(tr), m(r.get())
    {
        tt::NoSuspend ns;
        idx = t->held.size();
        t->held.push_back(std::move(r));
    }
    ~tracker_ref()
    {
        tt::NoSuspend ns;
        if (idx + 1 == t->held.size()) t->held.pop_back();
        else t->held[idx] = {};
    }
    menu *get() const { return m; }
    tracker_ref(const tracker_ref &) = delete;
};
static DWORD menu_mode_tid;
static DWORD menu_mode_flags;

static inline bool tracker_done(const tracker *t) { return __atomic_load_n(&t->done, __ATOMIC_ACQUIRE); }
static inline void tracker_set_done(tracker *t) { __atomic_store_n(&t->done, true, __ATOMIC_RELEASE); }
static inline tracker *active_tracker()
{
    if (struct tt_msgq *q = tt_user_cur_msgq_peek()) {
        if (tracker *c = (tracker *)tt_user_msgq_get_menu(q)) return c;
    }
    return cur_tls.get();
}
static void tracker_unlink_q_locked(tracker *t)
{
    struct tt_msgq *q = t->owner_q;
    if (!q) return;
    tracker *head = (tracker *)tt_user_msgq_get_menu(q);
    tracker *prev = nullptr;
    for (tracker *it = head; it; prev = it, it = it->q_outer) {
        if (it == t) {
            if (prev) prev->q_outer = t->q_outer;
            else tt_user_msgq_set_menu(q, t->q_outer);
            break;
        }
    }
    t->q_outer = nullptr;
    t->owner_q = nullptr;
    tt_user_msgq_unpin(q);
}
void menu_mark_aborted()
{
    menu_aborted_tls.set(true);
    if (active_tracker()) {
        tt::SysvScopedLock lk(menu_lock);
        if (tracker *c = active_tracker()) tracker_set_done(c);
    }
}
void cleanup_aborted(tracker *t)
{
    while (!t->pops.empty()) {
        menu *mp;
        HWND wnd;
        MenuRef fallback_keep;
        {
            tt::SysvScopedLock lk(menu_lock);
            level &bk = t->pops.back();
            mp = bk.m.get(); wnd = bk.wnd;
            if (tt::try_vec_grow(t->held, t->held.size() + 1u)) t->held.push_back(std::move(bk.m));
            else fallback_keep = std::move(bk.m);
            t->pops.pop_back();
            if (mp) mp->wnd = nullptr;
        }
        if (wnd) guarded_destroy_window(wnd);
    }
    if (t->pre_wnd) {
        HWND pw = t->pre_wnd;
        t->pre_wnd = nullptr;
        if (tt_window_get(pw)) guarded_destroy_window(pw);
    }
    {
        std::vector<std::pair<MenuRef, HWND>> drop_uninit;
        std::vector<MenuRef> drop_held;
        {
            tt::SysvScopedLock lk(menu_lock);
            drop_uninit.swap(t->uninit_stack);
            drop_held.swap(t->held);
        }
    }
    if (t->owner && t->captured) {
        t->captured = false;
        DWORD code = 0;
        tt_seh_guard([](void *p) { tt_user_menu_capture((HWND)p, false); }, (void *)t->owner, nullptr, nullptr, &code);
    }
}
static void menu_mode_restore_globals_locked(tracker *t)
{
    if (t->mode_restored) return;
    t->mode_restored = true;
    if (t->outer || t->q_outer) {
        if (__atomic_load_n(&menu_mode_tid, __ATOMIC_ACQUIRE) == t->my_tid) {
            __atomic_store_n(&menu_mode_flags, t->prev_flags, __ATOMIC_RELEASE);
            __atomic_store_n(&menu_mode_tid, t->prev_tid, __ATOMIC_RELEASE);
        }
    } else {
        DWORD exp = t->my_tid;
        if (__atomic_compare_exchange_n(&menu_mode_tid, &exp, 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            __atomic_store_n(&menu_mode_flags, 0u, __ATOMIC_RELEASE);
    }
}
static void menu_tracker_unwind(void *p)
{
    tracker *t = (tracker *)p;
    if (!t) return;
    cur_tls.set(t->outer);
    {
        tt::NoSuspend ns;
        tt::PlainLock lk(menu_lock);
        menu_mode_restore_globals_locked(t);
        tracker_unlink_q_locked(t);
    }
    menu_aborted_tls.set(t->prev_aborted);
    cleanup_aborted(t);
    {
        MenuRef drop_bar, drop_root, drop_cmd;
        tt::NoSuspend ns;
        drop_bar = std::move(t->bar);
        drop_root = std::move(t->root);
        drop_cmd = std::move(t->cmd_menu);
    }
    menu_aborted_tls.set(t->prev_aborted);
}
static void menu_tracker_end_undo(void *p)
{
    tracker *t = (tracker *)p;
    if (!t) return;
    tt::PlainLock lk(menu_lock);
    menu_mode_restore_globals_locked(t);
    tracker_unlink_q_locked(t);
    for (level &l : t->pops)
        if (l.m) l.m->wnd = nullptr;
    t->next_retired = tracker_retired_head;
    tracker_retired_head = t;
    __atomic_store_n(&menu_has_retired, true, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_menu_retire_drain_hook);
}
struct menu_mode_guard {
    tracker *t;
    tt::UnwindUndo end_undo;       /* at_end=true: pure host cleanup (globals, m->wnd, delete t) */
    tt::UnwindUndo unwind_undo;    /* at_end=false: thread-local restore + popup/capture teardown */
    __attribute__((always_inline)) explicit menu_mode_guard(tracker *tp)
        : t(tp),
          end_undo(tp, menu_tracker_end_undo, true),
          unwind_undo(nullptr, menu_tracker_unwind, false)
    {
        t->outer = cur_tls.get();
        t->my_tid = (DWORD)syscall(SYS_gettid);
        t->prev_tid = __atomic_load_n(&menu_mode_tid, __ATOMIC_RELAXED);
        t->prev_flags = __atomic_load_n(&menu_mode_flags, __ATOMIC_RELAXED);
        t->prev_aborted = menu_aborted_tls.get();
        menu_aborted_tls.set(false);
        DWORD my_flags = 0x4 /* GUI_INMENUMODE */ | ((!t->bar && !t->sys_mode) ? 0x10u /* GUI_POPUPMENUMODE */ : 0u);
        tt_user_ensure_gui_thread();
        tt_nosuspend_enter();
        t->mode_restored = false;
        if (struct tt_msgq *q = tt_user_cur_msgq_pin_existing()) {
            tt::PlainLock lk(menu_lock);
            t->owner_q = q;
            t->q_outer = (tracker *)tt_user_msgq_get_menu(q);
            tt_user_msgq_set_menu(q, t);
        }
        cur_tls.set(t);
        __atomic_store_n(&menu_mode_flags, my_flags, __ATOMIC_RELEASE);
        __atomic_store_n(&menu_mode_tid, t->my_tid, __ATOMIC_RELEASE);
        unwind_undo.held(t);
        tt_nosuspend_leave();
    }
    __attribute__((always_inline)) ~menu_mode_guard()
    {
        tt_nosuspend_enter();
        unwind_undo.end();
        end_undo.end();
        cur_tls.set(t->outer);
        {
            tt::PlainLock lk(menu_lock);
            menu_mode_restore_globals_locked(t);
            tracker_unlink_q_locked(t);
        }
        menu_aborted_tls.set(t->prev_aborted);
        tt_nosuspend_leave();
    }
    menu_mode_guard(const menu_mode_guard &) = delete;
};

bool notify_ok(tracker *t) { return !(t->flags & 0x80 /* TPM_NONOTIFY */); }
RECT bar_screen_rect(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) return {};
    tt_nc_parts p; tt_nc_layout(w, &p);
    RECT wr; window_rect(h, &wr);
    return { wr.left + p.menu.left, wr.top + p.menu.top, wr.left + p.menu.right, wr.top + p.menu.bottom };
}
void redraw_bar(tracker *t)
{
    if (menu_aborted() || !t->barwnd || !t->bar) return;
    tt_window *w = tt_window_get(t->barwnd);
    if (!w || !w->visible) return;
    tt_nc_parts p; tt_nc_layout(w, &p);
    if (rect_empty(p.menu)) return;
    window_dc d(t->barwnd, true);
    if (!d.dc) return;
    gdi(d.dc).fill(p.menu, sysbrush(COLOR_MENU));
    layout_bar(t->bar.get(), t->barwnd, p.menu.right - p.menu.left);
    if (!menu_aborted()) paint_bar_items(t->bar.get(), t->barwnd, d.dc, { p.menu.left, p.menu.top }, t->bar_sel);
}
void redraw_popup(tracker *t, menu *m, HWND wnd, int sel)
{
    if (menu_aborted() || !wnd || !m) return;
    window_dc d(wnd, false);
    if (d.dc) paint_popup(m, t->owner, d.dc, sel);
}
void redraw_all(tracker *t)
{
    redraw_bar(t);
    for (size_t k = 0; !menu_aborted() && k < t->pops.size(); k++) {
        tracker_ref mr(t, t->pops[k].m.get());
        redraw_popup(t, mr.get(), t->pops[k].wnd, t->pops[k].sel);
    }
}
/* the owner's toplevel and everything in it are painted again (a popup drawn over them went away) */
void repaint_under(HWND owner)
{
    UI("user32", GetWindow, HWND (WINAPI *)(HWND, UINT));
    tt_window *w = tt_window_get(owner);
    while (w && (w->style & 0x40000000) && w->parent) w = tt_window_get(w->parent);
    if (!w) return;
    tt::BoxVec<HWND> todo;
    if (!todo.v || !tt::try_vec_grow(*todo.v, 1)) return;
    todo.v->push_back(w->hwnd);
    auto *seen = new (std::nothrow) std::unordered_set<HWND>();
    tt::UnwindUndo seen_u(seen, [](void *p) { delete static_cast<std::unordered_set<HWND> *>(p); });
    if (seen && tt::try_hash_insert_probe(*seen)) seen->insert(w->hwnd);
    for (size_t k = 0; !menu_aborted() && k < todo.v->size(); k++) {
        HWND cur = (*todo.v)[k];
        guarded_redraw_frame(cur);
        for (HWND c = GetWindow_(cur, 5 /* GW_CHILD */); c; c = GetWindow_(c, 2 /* GW_HWNDNEXT */)) {
            if (seen) {
                if (seen->count(c)) break;
                if (!tt::try_hash_insert_probe(*seen)) break;
                seen->insert(c);
            }
            if (!tt::try_vec_grow(*todo.v, todo.v->size() + 1)) break;
            todo.v->push_back(c);
        }
    }
    seen_u.end();
    delete seen;
}
void menu_select(tracker *t, menu *m, int idx, bool mouse)
{
    if (menu_aborted() || !notify_ok(t) || !m || idx < 0) return;
    UINT type = 0, state = 0, id = 0;
    bool has_sub = false;
    {
        tt::SysvScopedLock l(menu_lock);
        if ((size_t)idx >= m->items.size()) return;
        const item &src = m->items[(size_t)idx];
        type = src.type;
        state = src.state;
        id = src.id;
        has_sub = src.sub != nullptr;
    }
    UINT f = (type & 0xFF & ~(UINT)MF_POPUP_) | (state & 0xFF) | MFS_HILITE_ | (has_sub ? MF_POPUP_ : 0) | (mouse ? 0x8000 /* MF_MOUSESELECT */ : 0);
    guarded_send(t->owner, 0x011F /* WM_MENUSELECT */, (WPARAM)(DWORD)UI_MAKELONG(has_sub ? (WORD)idx : (WORD)id, (WORD)f), (LPARAM)menu_handle(m));
}
void select_item(tracker *t, size_t lv, int idx, bool mouse)
{
    if (menu_aborted() || lv >= t->pops.size()) return;
    int prev = t->pops[lv].sel;
    if (prev == idx) return;
    __atomic_store_n(&t->pops[lv].sel, idx, __ATOMIC_RELAXED);
    tracker_ref mr(t, t->pops[lv].m.get());
    HWND wnd = t->pops[lv].wnd;
    {
        tt::SysvScopedLock lk(menu_lock);
        if (prev >= 0 && (size_t)prev < mr.get()->items.size()) mr.get()->items[(size_t)prev].state &= ~MFS_HILITE_;
        if (idx >= 0 && (size_t)idx < mr.get()->items.size()) mr.get()->items[(size_t)idx].state |= MFS_HILITE_;
    }
    redraw_popup(t, mr.get(), wnd, idx);
    if (!menu_aborted() && idx >= 0 && lv < t->pops.size() && t->pops[lv].m.get() == mr.get())
        menu_select(t, mr.get(), idx, mouse);
}
void close_from(tracker *t, size_t lv)
{
    bool any = false;
    while (t->pops.size() > lv) {
        menu *mp;
        HWND wnd;
        int sel;
        MenuRef fallback_keep;
        bool pushed_uninit = false;
        {
            tt::SysvScopedLock lk(menu_lock);
            level &bk = t->pops.back();
            mp = bk.m.get(); wnd = bk.wnd; sel = bk.sel;
            /* Windows keeps hwndMenu visible to GetMenuBarInfo during WM_UNINITMENUPOPUP (Wine user32:menu) */
            if (tt::try_vec_grow(t->uninit_stack, t->uninit_stack.size() + 1u)) {
                t->uninit_stack.push_back({ std::move(bk.m), wnd });
                pushed_uninit = true;
            } else {
                fallback_keep = std::move(bk.m);
            }
            t->pops.pop_back();
            if (sel >= 0 && (size_t)sel < mp->items.size()) mp->items[(size_t)sel].state &= ~MFS_HILITE_;
            mp->wnd = nullptr;
        }
        HMENU hm = menu_handle(mp);
        if (wnd) { guarded_destroy_window(wnd); any = true; }
        if (!menu_aborted() && notify_ok(t)) guarded_send(t->owner, 0x0125 /* WM_UNINITMENUPOPUP */, (WPARAM)hm, 0);
        if (pushed_uninit) {
            MenuRef drop;
            {
                tt::SysvScopedLock lk(menu_lock);
                if (!t->uninit_stack.empty()) {
                    drop = std::move(t->uninit_stack.back().first);
                    t->uninit_stack.pop_back();
                }
            }
        }
    }
    if (any && !menu_aborted()) repaint_under(t->owner);
}
/* where popups may go: the owner's surface when they are drawn into it, else the nearest monitor's
 * work area (as xdg_popups the compositor keeps them on screen) */
RECT bounds_of(HWND owner, POINT pt)
{
    RECT r = {};
    if (!tt_window_popups_free(owner)) {
        tt_window *w = tt_window_get(owner);
        while (w && (w->style & 0x40000000) && w->parent) w = tt_window_get(w->parent);
        if (w && w->visible) {
            tt_window_surface_rect(w, &r);
            if (!rect_empty(r)) return r;
        }
    }
    UI("user32", MonitorFromRect, HANDLE (WINAPI *)(const RECT *, DWORD));
    UI("user32", GetMonitorInfoW, BOOL (WINAPI *)(HANDLE, void *));
    if (MonitorFromRect_ && GetMonitorInfoW_) {
        struct MonScratch { RECT at; struct { DWORD cb; RECT mon, work; DWORD flags; } mi; };
        tt::GuestScratch<MonScratch> sc;
        if (sc) {
            sc->at = { pt.x, pt.y, pt.x < INT32_MAX ? pt.x + 1 : pt.x, pt.y < INT32_MAX ? pt.y + 1 : pt.y };
            sc->mi = { sizeof sc->mi, {}, {}, 0 };
            if (HANDLE mon = MonitorFromRect_(&sc->at, 2 /* MONITOR_DEFAULTTONEAREST */); mon && GetMonitorInfoW_(mon, &sc->mi) && !rect_empty(sc->mi.work))
                return sc->mi.work;
        }
    }
    UI("user32", GetDesktopWindow, HWND (WINAPI *)(void));
    if (GetDesktopWindow_ && window_rect(GetDesktopWindow_(), &r) && !rect_empty(r)) return r;
    return { 0, 0, metric(0), metric(1) };
}
/* open popup m at (x, y), or beside `anchor` (a submenu: right of the item, else left);
 * when pre_wnd is non-null (TrackPopupMenuEx root), reuse the already-created #32768 window */
bool open_popup(tracker *t, menu *m, int x, int y, const RECT *anchor, int parent_index, HWND pre_wnd = nullptr)
{
    if (menu_aborted() || !m) return false;
    if (notify_ok(t)) guarded_send(t->owner, 0x0117 /* WM_INITMENUPOPUP */, (WPARAM)menu_handle(m), UI_MAKELONG(parent_index, 0));
    if (menu_aborted() || !menu_alive(m) || !item_count(m)) return false;   /* destroyed or empty after WM_INITMENUPOPUP */
    layout_popup(m, t->owner);
    if (menu_aborted()) return false;
    RECT b = bounds_of(t->owner, anchor ? POINT{ anchor->left, anchor->top } : POINT{ x, y });
    int w, h;
    { tt::SysvScopedLock l(menu_lock); w = m->width; h = m->height; }
    if (anchor) {   /* a submenu */
        x = anchor->right - BORDER; y = anchor->top - BORDER;
        if (x + w > b.right && anchor->left + BORDER - w >= b.left) x = anchor->left + BORDER - w;
    } else {
        UINT f = t->flags;
        if (f & 0x8 /* TPM_RIGHTALIGN */) x -= w; else if (f & 0x4 /* TPM_CENTERALIGN */) x -= w / 2;
        if (f & 0x20 /* TPM_BOTTOMALIGN */) y -= h; else if (f & 0x10 /* TPM_VCENTERALIGN */) y -= h / 2;
        RECT e = t->exclude, mine = { x, y, x + w, y + h }, x2;
        UI("user32", IntersectRect, BOOL (WINAPI *)(RECT *, const RECT *, const RECT *));
        if (!rect_empty(e) && IntersectRect_(&x2, &mine, &e)) { if (f & 0x40 /* TPM_VERTICAL */) y = e.bottom; else x = e.right; }
        if (x + w > b.right) x = x - w >= b.left ? x - w : b.right - w;   /* flip at the edges, as at the screen's */
        if (y + h > b.bottom) y = y - h >= b.top ? y - h : b.bottom - h;
    }
    if (x + w > b.right) x = b.right - w;
    if (y + h > b.bottom) y = b.bottom - h;
    if (x < b.left) x = b.left;
    if (y < b.top) y = b.top;
    HWND wnd = pre_wnd ? (tt_window_get(pre_wnd) ? pre_wnd : nullptr) : guarded_create_popup(0, 0, 0, 0, t->owner);   /* (a callback may have destroyed it) */
    if (!wnd || menu_aborted()) { if (wnd && !pre_wnd) guarded_destroy_window(wnd); return false; }
    bool pushed = false;
    {
        tt::SysvScopedLock l(menu_lock);
        if (tt::try_vec_grow(t->pops, t->pops.size() + 1u)) {
            m->wnd = wnd;
            m->last_rect = { x, y, x + w, y + h };
            m->laid_out = true;
            m->lock_refs++;
            t->pops.push_back({ MenuRef(m), wnd, -1 });
            if (wnd == t->pre_wnd) t->pre_wnd = nullptr;
            pushed = true;
        }
    }
    if (!pushed) { if (!pre_wnd) guarded_destroy_window(wnd); return false; }
    guarded_show_popup(wnd, x, y, w, h);
    if (!menu_aborted() && !t->pops.empty() && t->pops.back().wnd == wnd) redraw_popup(t, m, wnd, t->pops.back().sel);
    return !menu_aborted();
}
int first_selectable(menu *m, int from, int dir)
{
    std::vector<item> items = snap_items(m);
    int n = (int)items.size();
    for (int k = 0; k < n; k++) {
        int i = ((from + dir * (k + 1)) % n + n) % n;
        if (!is_sep(items[i])) return i;
    }
    return -1;
}
/* open the submenu of the selected item of level lv (select its first item: keyboard) */
void open_sub(tracker *t, size_t lv, bool first)
{
    if (menu_aborted() || lv >= t->pops.size()) return;
    {
        item i; MenuRef sub;
        if (!copy_item(t->pops[lv].m.get(), t->pops[lv].sel, &i, &sub) || !i.sub || grayed(i)) return;
        if (t->pops.size() > lv + 1 && t->pops[lv + 1].m.get() == sub.get()) return;
    }
    close_from(t, lv + 1);
    if (menu_aborted() || lv >= t->pops.size()) return;
    item i; MenuRef sub;
    int sel = t->pops[lv].sel;
    HWND lwnd = t->pops[lv].wnd;
    if (!copy_item(t->pops[lv].m.get(), sel, &i, &sub)) return;
    tracker_ref sr(t, std::move(sub));
    RECT wr; window_rect(lwnd, &wr);
    const RECT ir = i.rect;
    RECT a = { wr.left + ir.left, wr.top + ir.top, wr.left + ir.right, wr.top + ir.bottom };
    if (open_popup(t, sr.get(), 0, 0, &a, sel) && first && !t->pops.empty())
        select_item(t, t->pops.size() - 1, first_selectable(sr.get(), -1, 1), false);
}
/* the bar item idx becomes the selection; its popup opens when `open` */
void select_bar(tracker *t, int idx, bool open, bool first)
{
    if (menu_aborted() || !t->bar) return;
    if (idx != t->bar_sel || !open) close_from(t, 0);
    if (menu_aborted()) return;
    bool changed = idx != t->bar_sel;
    __atomic_store_n(&t->bar_sel, idx, __ATOMIC_RELAXED);
    redraw_bar(t);
    if (changed) menu_select(t, t->bar.get(), idx, !first);
    if (menu_aborted() || !open || idx < 0 || !t->pops.empty()) return;
    item i;
    if (!copy_item(t->bar.get(), idx, &i) || !i.sub || grayed(i)) return;
    RECT br = bar_screen_rect(t->barwnd);
    layout_bar(t->bar.get(), t->barwnd, br.right - br.left);
    MenuRef sub;
    if (menu_aborted() || !copy_item(t->bar.get(), idx, &i, &sub)) return;
    tracker_ref sr(t, std::move(sub));
    int x = br.left + i.rect.left, y = br.top + i.rect.bottom;
    if (open_popup(t, sr.get(), x, y, nullptr, idx) && first && !t->pops.empty())
        select_item(t, 0, first_selectable(sr.get(), -1, 1), false);
}
void execute(tracker *t, menu *m, int idx, bool from_mouse = false)
{
    item i;
    if (!copy_item(m, idx, &i) || is_sep(i) || i.sub) return;
    if (grayed(i)) { if (!from_mouse) tracker_set_done(t); return; }
    bool nbp = false;
    {
        tt::SysvScopedLock lk(menu_lock);
        menu *root = t->bar ? t->bar.get() : (!t->pops.empty() && t->pops[0].m ? t->pops[0].m.get() : m);
        if (root && (root->style & 0x08000000 /* MNS_NOTIFYBYPOS */)) nbp = true;
    }
    tracker_set_done(t);
    t->execute = true; t->notify_by_pos = nbp; t->cmd = i.id; t->cmd_pos = idx;
    {
        tt::NoSuspend ns;
        if (m) menu_add_lock(m);
        t->cmd_menu = MenuRef(m);
    }
}
/* where a screen point falls: (level, item) in a popup, (-1, item) on the bar, (-2, -1) nowhere */
void locate(tracker *t, POINT pt, int *lv, int *idx)
{
    for (int k = (int)t->pops.size() - 1; k >= 0; k--) {
        RECT wr; window_rect(t->pops[k].wnd, &wr);
        if (!pt_in(wr, pt)) continue;
        *lv = k; *idx = -1;
        POINT c = { pt.x - wr.left, pt.y - wr.top };
        std::vector<item> items = snap_items(t->pops[k].m.get());
        for (size_t i = 0; i < items.size(); i++) if (pt_in(items[i].rect, c)) { *idx = (int)i; break; }
        return;
    }
    if (t->bar) {
        RECT br = bar_screen_rect(t->barwnd);
        if (pt_in(br, pt)) {
            layout_bar(t->bar.get(), t->barwnd, br.right - br.left);
            POINT c = { pt.x - br.left, pt.y - br.top };
            *lv = -1; *idx = -1;
            std::vector<item> items = snap_items(t->bar.get());
            for (size_t i = 0; i < items.size(); i++) if (pt_in(items[i].rect, c)) { *idx = (int)i; break; }
            return;
        }
    }
    *lv = -2; *idx = -1;
}
void mouse(tracker *t, UINT msg, POINT pt)
{
    int lv, idx;
    locate(t, pt, &lv, &idx);
    bool right = t->flags & 0x2 /* TPM_RIGHTBUTTON */;
    bool down = msg == 0x0201 || msg == 0x00A1 || msg == 0x0204 || msg == 0x00A4 || msg == 0x0203 || msg == 0x00A3;
    bool up = msg == 0x0202 || msg == 0x00A2 || (right && (msg == 0x0205 || msg == 0x00A5));
    bool move = msg == 0x0200 || msg == 0x00A0;
    if (lv == -2) {
        if (down) tracker_set_done(t);   /* a click elsewhere closes the menu */
        else if (move && !t->pops.empty()) {
            int sel = t->pops.back().sel;
            item i;
            bool has = copy_item(t->pops.back().m.get(), sel, &i);
            if (sel >= 0 && !(has && i.sub)) select_item(t, t->pops.size() - 1, -1, true);
        }
        return;
    }
    if (lv == -1) {   /* the menu bar */
        if (idx < 0) return;
        if (down && idx == t->bar_sel && !t->pops.empty()) { tracker_set_done(t); return; }   /* a second click closes */
        if (down || (move && idx != t->bar_sel && !t->pops.empty())) select_bar(t, idx, true, false);
        else if (up) { item i; if (copy_item(t->bar.get(), idx, &i) && !i.sub) execute(t, t->bar.get(), idx, true); }
        return;
    }
    if (lv < 0 || (size_t)lv >= t->pops.size()) return;
    if (move || down) {
        if (idx < 0) return;
        tracker_ref mr(t, t->pops[lv].m.get());
        bool need_close = false;
        {
            item i; MenuRef sub;
            bool has = copy_item(mr.get(), idx, &i, &sub);
            need_close = (size_t)lv + 1 < t->pops.size() && !(has && t->pops[lv + 1].m.get() == sub.get());
        }
        if (need_close) close_from(t, (size_t)lv + 1);
        item i;
        if (menu_aborted() || !copy_item(mr.get(), idx, &i) || (size_t)lv >= t->pops.size()) return;
        select_item(t, (size_t)lv, idx, true);
        if (!menu_aborted() && (size_t)lv < t->pops.size() && copy_item(mr.get(), idx, &i) && i.sub) open_sub(t, (size_t)lv, false);
        return;
    }
    if (up && idx >= 0) execute(t, t->pops[lv].m.get(), idx, true);
}
/* the mnemonic: the character after an unescaped '&' */
WCHAR mnemonic(const item &i)
{
    for (size_t k = 0; k + 1 < i.text.size(); k++) {
        if (i.text[k] != u'&') continue;
        if (i.text[k + 1] == u'&') { k++; continue; }
        return (WCHAR)tt_upcase16_hot(i.text[k + 1]);
    }
    return 0;
}
void key(tracker *t, WPARAM vk)
{
    bool popup_mode = !t->bar;
    switch (vk) {
    case 0x1B:   /* VK_ESCAPE */
        if (t->pops.empty() || (t->pops.size() == 1 && popup_mode)) { tracker_set_done(t); return; }
        close_from(t, t->pops.size() - 1);
        if (!t->pops.empty()) {
            tracker_ref mr(t, t->pops.back().m.get());
            redraw_popup(t, mr.get(), t->pops.back().wnd, t->pops.back().sel);
        }
        return;
    case 0x12: case 0x79:   /* VK_MENU, VK_F10: consume keyup before exiting so DefWindowProc does not re-open menu */
        t->exit_vk = vk;
        return;
    case 0x26: case 0x28: case 0x24: case 0x23: {   /* VK_UP, VK_DOWN, VK_HOME, VK_END */
        if (t->pops.empty()) { if (t->bar && (vk == 0x28 || vk == 0x26)) select_bar(t, t->bar_sel, true, true); return; }
        menu *mp = t->pops.back().m.get();
        int sel = t->pops.back().sel;
        int cnt = (int)item_count(mp);
        int n;
        if (vk == 0x24) n = first_selectable(mp, -1, 1);
        else if (vk == 0x23) n = first_selectable(mp, cnt, -1);
        else n = first_selectable(mp, sel < 0 ? (vk == 0x28 ? -1 : cnt) : sel, vk == 0x28 ? 1 : -1);
        select_item(t, t->pops.size() - 1, n, false);
        return;
    }
    case 0x25:   /* VK_LEFT */
        if (t->pops.size() > 1) { close_from(t, t->pops.size() - 1); return; }
        if (t->bar && item_count(t->bar.get())) {
            bool open = !t->pops.empty();
            int n = first_selectable(t->bar.get(), t->bar_sel < 0 ? 0 : t->bar_sel, -1);
            select_bar(t, n, false, true);
            if (open) select_bar(t, n, true, true);
        }
        return;
    case 0x27: {   /* VK_RIGHT */
        if (!t->pops.empty()) {
            item i;
            if (copy_item(t->pops.back().m.get(), t->pops.back().sel, &i) && i.sub && !grayed(i)) { open_sub(t, t->pops.size() - 1, true); return; }
        }
        if (t->bar && item_count(t->bar.get())) {
            bool open = !t->pops.empty();
            int n = first_selectable(t->bar.get(), t->bar_sel, 1);
            select_bar(t, n, false, true);
            if (open) select_bar(t, n, true, true);
        }
        return;
    }
    case 0x0D: {   /* VK_RETURN */
        if (t->pops.empty()) { if (t->bar && t->bar_sel >= 0) select_bar(t, t->bar_sel, true, true); return; }
        item i; bool has_sub = false;
        {
            MenuRef sub;
            if (!copy_item(t->pops.back().m.get(), t->pops.back().sel, &i, &sub)) return;
            has_sub = (bool)sub;
        }
        if (has_sub) open_sub(t, t->pops.size() - 1, true);
        else if (i.sub) tracker_set_done(t);   /* its submenu was destroyed */
        else execute(t, t->pops.back().m.get(), t->pops.back().sel);
        return;
    }
    }
}
void character(tracker *t, WCHAR ch)
{
    tracker_ref mr(t, t->pops.empty() ? t->bar.get() : t->pops.back().m.get());
    std::vector<item> items = snap_items(mr.get());
    if (!mr.get() || !ch || items.empty()) return;
    WCHAR up = (WCHAR)tt_upcase16_hot(ch);
    int start = t->pops.empty() ? t->bar_sel : t->pops.back().sel, n = (int)items.size(), found = -1, count = 0;
    for (int k = 1; k <= n; k++) {
        int i = ((start < 0 ? -1 : start) + k) % n;
        if (mnemonic(items[i]) == up) { if (found < 0) found = i; count++; }
    }
    if (found < 0) {
        LRESULT r = guarded_send(t->owner, 0x0120 /* WM_MENUCHAR */, (WPARAM)(DWORD)UI_MAKELONG(ch, t->pops.empty() ? 0 : MF_POPUP_), (LPARAM)menu_handle(mr.get()));
        if (menu_aborted()) return;
        switch (UI_HIWORD(r)) {
        case 1: tracker_set_done(t); return;                                                          /* MNC_CLOSE */
        case 2: case 3: {
            found = UI_LOWORD(r);
            item dummy;
            if (!copy_item(mr.get(), found, &dummy)) return;
            count = UI_HIWORD(r) == 2 ? 1 : 2;
            break;                                                                               /* MNC_EXECUTE, MNC_SELECT */
        }
        default: { UI("user32", MessageBeep, BOOL (WINAPI *)(UINT)); MessageBeep_(0); return; }    /* MNC_IGNORE */
        }
    }
    if (t->pops.empty()) {
        select_bar(t, found, count == 1, true);
        if (!menu_aborted() && count == 1) {
            item i;
            if (copy_item(t->bar.get(), found, &i) && !i.sub) execute(t, t->bar.get(), found);
        }
        return;
    }
    select_item(t, t->pops.size() - 1, found, false);
    if (menu_aborted() || count != 1) return;   /* several share the letter: the next one is selected */
    item i;
    if (copy_item(mr.get(), found, &i) && i.sub && !t->pops.empty()) open_sub(t, t->pops.size() - 1, true);
    else execute(t, mr.get(), found);
}
/* the modal loop; true when an item was chosen */
bool run(tracker *t)
{
    if (!t->captured) { t->captured = true; tt_user_menu_capture(t->owner, true); }
    bool idle = false;
    tt::GuestScratch<MSG> m_buf;
    tt::UnwindUndo m_undo(m_buf.heap ? (void *)m_buf.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    MSG *mp = m_buf ? m_buf.get() : &m_buf.local;
    while (!tracker_done(t) && !menu_aborted() && tt_window_get(t->owner)) {
        MSG &m = *mp;
        if (!peek(mp, nullptr, 0, 0, 1 /* PM_REMOVE */)) {
            if (!tt_window_get(t->owner) || get_capture() != t->owner) break;   /* someone else took the mouse or owner died */
            if (!idle) {   /* once per wait, the owner may post what the menu waits for (Wine user32:menu hung there) */
                idle = true;
                if (notify_ok(t)) guarded_send(t->owner, 0x0121 /* WM_ENTERIDLE */, 2 /* MSGF_MENU */, t->pops.empty() ? 0 : (LPARAM)t->pops.back().wnd);
                continue;
            }
            wait_input(0xFFFFFFFF);
            continue;
        }
        idle = false;
        if (m.message == 0x0012 /* WM_QUIT */) { UI("user32", PostQuitMessage, void (WINAPI *)(int)); PostQuitMessage_((int)m.wParam); break; }
        if (tt_msg_filter(&m, 2 /* MSGF_MENU */)) continue;
        if ((m.message >= 0x0200 && m.message <= 0x0209) || (m.message >= 0x00A0 && m.message <= 0x00A9)) { mouse(t, m.message, m.pt); continue; }
        if (m.message == 0x0100 || m.message == 0x0104) {   /* WM_KEYDOWN, WM_SYSKEYDOWN */
            /* the character keys go through TranslateMessage: their WM_CHAR picks the mnemonic (bug: not
             * translated, no WM_CHAR came and "&Beta" + B did nothing); the navigation keys do not */
            switch (m.wParam) {
            case 0x12: case 0x79: case 0x24: case 0x23: case 0x25: case 0x26: case 0x27: case 0x28: case 0x1B: case 0x0D: break;
            default: translate(&m);
            }
            if (m.wParam != 0x12 && m.wParam != 0x79) t->exit_vk = 0;
            key(t, m.wParam);
            continue;
        }
        if (m.message == 0x0102 || m.message == 0x0106) { if (m.wParam != 0x1B && m.wParam != '\r') character(t, (WCHAR)m.wParam); continue; }
        if (m.message == 0x0101 || m.message == 0x0105) {
            if (t->exit_vk && m.wParam == t->exit_vk) tracker_set_done(t);
            continue;   /* key releases */
        }
        translate(&m);
        guarded_dispatch(&m);
        if (menu_aborted()) break;
        if (m.message == 0x001F /* WM_CANCELMODE */ && m.hwnd == t->owner) { tracker_set_done(t); break; }
        if (m.message == 0x000F /* WM_PAINT */ || m.message == 0x0113 /* WM_TIMER */) redraw_all(t);   /* the owner may have painted over them */
        if ((!tt_window_get(t->owner) || get_capture() != t->owner) && !tracker_done(t)) break;
    }
    if (menu_aborted()) {
        cleanup_aborted(t);
        return false;
    }
    if (t->captured) { t->captured = false; tt_user_menu_capture(t->owner, false); }
    close_from(t, 0);
    int was = t->bar_sel;
    __atomic_store_n(&t->bar_sel, -1, __ATOMIC_RELAXED);
    if (was >= 0) redraw_bar(t);
    if (!menu_aborted() && notify_ok(t) && tt_window_get(t->owner)) {
        guarded_send(t->owner, 0x011F /* WM_MENUSELECT */, (WPARAM)(DWORD)UI_MAKELONG(0, 0xFFFF), 0);
        if (!menu_aborted()) guarded_send(t->owner, 0x0212 /* WM_EXITMENULOOP */, t->bar || t->sys_mode ? FALSE : TRUE, 0);
    }
    return !menu_aborted() && t->execute;
}
void begin(tracker *t, HMENU init)
{
    if (menu_aborted() || !notify_ok(t)) return;
    guarded_send(t->owner, 0x0211 /* WM_ENTERMENULOOP */, t->bar || t->sys_mode ? FALSE : TRUE, 0);
    if (!menu_aborted() && !t->captured && tt_window_get(t->owner)) {
        t->captured = true;
        tt_user_menu_capture(t->owner, true);
    }
    if (!menu_aborted()) guarded_send(t->owner, 0x0116 /* WM_INITMENU */, (WPARAM)init, 0);
}
/* the chosen command reaches the owner (posted, after the menu closed) */
void deliver(tracker *t)
{
    if (!t->execute) return;
    if (t->cmd_menu && t->notify_by_pos) post(t->owner, 0x0126 /* WM_MENUCOMMAND */, (WPARAM)t->cmd_pos, (LPARAM)menu_handle(t->cmd_menu.get()));
    else post(t->owner, 0x0111 /* WM_COMMAND */, t->cmd & 0xFFFF, 0);
}
/* the window that owns the menu bar for a key press in h: h or an ancestor */
HWND menu_window(HWND h)
{
    for (tt_window *w = tt_window_get(h); w; w = tt_window_get(w->parent)) {
        if (!(w->style & 0x40000000)) { MenuRef m = win_menu_get(w->hwnd, w->menu); return m && item_count(m.get()) ? w->hwnd : nullptr; }
        if (!w->parent) break;
    }
    return nullptr;
}
}   // namespace

void tt_menu_thread_ended(tt_thread *th)
{
    struct tt_msgq *q = tt_user_thread_msgq_peek(th);
    if (!q || !tt_user_msgq_get_menu(q)) return;
    tt::NoSuspend ns;
    tt::PlainLock lk(menu_lock);
    tracker *t = (tracker *)tt_user_msgq_get_menu(q);
    if (!t) return;
    tt_user_msgq_set_menu(q, nullptr);
    while (t) {
        tracker *next = t->q_outer;
        menu_mode_restore_globals_locked(t);
        t->q_outer = nullptr;
        t->owner_q = nullptr;
        tracker_set_done(t);
        for (level &l : t->pops)
            if (l.m) l.m->wnd = nullptr;
        tt_user_msgq_unpin(q);
        t = next;
    }
}
[[gnu::noinline]] void tt_menu_owner_destroyed(HWND h)
{
    if (active_tracker()) tt_undo_left();
    if (!active_tracker()) return;
    tt::SysvScopedLock lk(menu_lock);
    if (tracker *c = active_tracker(); c && c->owner == h) tracker_set_done(c);
}
[[gnu::noinline]] void tt_menu_cancel_mode(HWND h)
{
    if (active_tracker()) tt_undo_left();
    HWND owner = nullptr;
    if (active_tracker()) {
        tt::SysvScopedLock lk(menu_lock);
        if (tracker *c = active_tracker(); c && (!h || c->owner == h || c->barwnd == h)) {
            tracker_set_done(c);
            owner = c->owner;
        }
    }
    if (owner) post(owner, 0, 0, 0);
}
WINAPI [[gnu::noinline]] bool tt_menu_in_mode(void)
{
    if (active_tracker()) tt_undo_left();
    return active_tracker() != nullptr;
}
[[gnu::noinline]] DWORD tt_menu_gui_flags(DWORD tid)
{
    if (active_tracker()) tt_undo_left();
    return tid && __atomic_load_n(&menu_mode_tid, __ATOMIC_ACQUIRE) == tid
        ? __atomic_load_n(&menu_mode_flags, __ATOMIC_ACQUIRE) : 0u;
}

/* popup menu windows (class #32768): drawn by the tracking code */
extern "C" void tt_set_real_class(HWND h, const char *cls);
static LRESULT WINAPI menu_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == 0x0081) tt_set_real_class(h, "#32768");
    switch (m) {
    case 0x0081: return TRUE;                  /* WM_NCCREATE */
    case 0x0014: return 1;                     /* WM_ERASEBKGND */
    case 0x0021: return 3;                     /* WM_MOUSEACTIVATE: MA_NOACTIVATE */
    case 0x001F: {                             /* WM_CANCELMODE: the compositor dismissed the popup */
        HWND owner = nullptr;
        if (active_tracker()) {
            tt::SysvScopedLock lk(menu_lock);
            if (tracker *c = active_tracker()) { tracker_set_done(c); owner = c->owner; }
        }
        if (owner) post(owner, 0, 0, 0);
        return 0;
    }
    case 0x000F: {                             /* WM_PAINT */
        painter p(h);
        if (p.dc && active_tracker()) {
            MenuRefGuard mr;
            HWND owner = nullptr;
            int sel = -1;
            {
                tt::SysvScopedLock lk(menu_lock);
                if (tracker *c = active_tracker()) {
                    owner = c->owner;
                    for (const level &l : c->pops) {
                        if (l.wnd == h) {
                            mr.acquire_locked(l.m.get());
                            sel = __atomic_load_n(&l.sel, __ATOMIC_RELAXED);
                            break;
                        }
                    }
                }
            }
            if (mr) paint_popup(mr.get(), owner, p.dc, sel);
        }
        return 0;
    }
    case 0x01E1:                               /* MN_GETHMENU */
        if (active_tracker()) {
            tt::SysvScopedLock lk(menu_lock);
            if (tracker *c = active_tracker())
                for (const level &l : c->pops) if (l.wnd == h) return (LRESULT)menu_handle(l.m.get());
        }
        return 0;
    }
    return defproc(h, m, wp, lp);
}
/* what a program reads as these classes' procedure: thunks in user32's image (include/titania.h) */
TT_IMAGE_PROCS("user32", wndproc_menu, (void *)menu_wndproc)
WNDPROC tt_menu_class_proc(const WCHAR *name, int *wnd_extra, UINT *style)
{
    static const char n[] = "#32768";
    size_t i = 0;
    for (; n[i] && name[i]; i++) if (name[i] != (WCHAR)n[i]) return nullptr;
    if (n[i] || name[i]) return nullptr;
    *wnd_extra = (int)sizeof(void *);
    *style = 0x0800 /* CS_SAVEBITS */ | 0x8 /* CS_DBLCLKS */;
    return (WNDPROC)menu_wndproc;
}

/* ------------------------------------------------------------------ for the non-client area */

int tt_menu_bar_height(HWND h, int width)
{
    tt_window *w = tt_window_get(h);
    if (!w || !w->menu) return 0;
    menu_hold hold;   /* a WM_MEASUREITEM handler may destroy the window and so its menu */
    MenuRefGuard m;
    m.acquire_win(h, w->menu);
    if (!m) return 0;
    bool prev = false;
    tt::UnwindUndo ab_undo([&]() -> void * { prev = menu_aborted(); return (void *)(uintptr_t)prev; }, menu_aborted_unwind);
    menu_aborted_tls.set(false);
    int res = layout_bar(m.get(), h, width);
    ab_undo.back();
    menu_aborted_tls.set(prev || (cur_tls.get() && menu_aborted()));
    return res;
}
void tt_menu_paint_bar(HWND h, HDC dc, const RECT &r)
{
    gdi(dc).fill(r, sysbrush(COLOR_MENU));
    tt_window *w = tt_window_get(h);
    menu_hold hold;   /* (as above, WM_DRAWITEM too) */
    MenuRefGuard m;
    if (w) m.acquire_win(h, w->menu);
    if (!m) return;
    bool prev = false;
    tt::UnwindUndo ab_undo([&]() -> void * { prev = menu_aborted(); return (void *)(uintptr_t)prev; }, menu_aborted_unwind);
    menu_aborted_tls.set(false);
    layout_bar(m.get(), h, r.right - r.left);
    if (!menu_aborted()) {
        int bar_sel = -1;
        if (active_tracker()) {
            tt::SysvScopedLock lk(menu_lock);
            if (tracker *c = active_tracker(); c && c->barwnd == h)
                bar_sel = __atomic_load_n(&c->bar_sel, __ATOMIC_RELAXED);
        }
        paint_bar_items(m.get(), h, dc, { r.left, r.top }, bar_sel);
    }
    ab_undo.back();
    menu_aborted_tls.set(prev || (cur_tls.get() && menu_aborted()));
}
/* SC_MOUSEMENU: a press on the menu bar */
[[gnu::noinline]] void tt_menu_track_bar(HWND h, POINT screen)
{
    if (active_tracker()) tt_undo_left();
    tt_window *w = tt_window_get(h);
    MenuRef m = w ? win_menu_get(h, w->menu) : MenuRef{};
    if (!m || active_tracker()) return;
    menu_hold hold;
    std::unique_ptr<tracker> tp(new (std::nothrow) tracker);
    if (!tp) return;
    tracker &t = *tp;
    t.owner = h; t.barwnd = h; t.bar = std::move(m);
    bool aborted = false;
    {
        menu_mode_guard mg(tp.get());   /* GUI_INMENUMODE active during WM_ENTERMENULOOP / WM_CAPTURECHANGED / run */
        begin(&t, menu_handle(t.bar.get()));
        if (!menu_aborted()) mouse(&t, 0x0201, screen);
        if (menu_aborted()) {
            cleanup_aborted(&t);
            return;
        }
        if (t.bar_sel < 0) tracker_set_done(&t);
        run(&t);
        aborted = menu_aborted();
    }
    if (!aborted) deliver(&t);
}
/* SC_KEYMENU: Alt or F10 (ch 0) selects the first bar item (or system menu if no bar), Alt+letter opens the matching menu */
[[gnu::noinline]] void tt_menu_track_key(HWND h, WCHAR ch)
{
    if (active_tracker()) tt_undo_left();
    if (active_tracker()) return;
    HWND mw = (ch != ' ') ? menu_window(h) : nullptr;
    if (!mw) {
        /* No menu bar (or Alt+Space): track the top-level window's system menu when WS_SYSMENU is set (msg.c:10781, 10881, 10901, 10911). */
        tt_window *tw = tt_window_get(h);
        if (!tw || (tw->style & 0x40000000) || !(tw->style & 0x00080000 /* WS_SYSMENU */)) return;
        HMENU sm = tt_GetSystemMenu(tw->hwnd, FALSE);
        if (!sm) return;
        menu_hold hold;
        std::unique_ptr<tracker> tp(new (std::nothrow) tracker);
        if (!tp) return;
        tracker &t = *tp;
        t.owner = tw->hwnd; t.sys_mode = true;
        {
            menu_mode_guard mg(tp.get());
            begin(&t, sm);
            if (!menu_aborted()) {
                if (ch && ch != ' ') {
                    LRESULT r = guarded_send(t.owner, 0x0120 /* WM_MENUCHAR */, (WPARAM)(DWORD)UI_MAKELONG((WORD)ch, 0x2000 /* MF_SYSMENU */), (LPARAM)sm);
                    if (UI_HIWORD(r) != 2 && UI_HIWORD(r) != 3) tracker_set_done(&t);
                } else {
                    guarded_send(t.owner, 0x011F /* WM_MENUSELECT */, (WPARAM)(DWORD)UI_MAKELONG(0, 0x2000 | 0x0010 | 0x0080 /* MF_SYSMENU|MF_POPUP|MF_HILITE */), (LPARAM)sm);
                }
            }
            if (menu_aborted()) {
                cleanup_aborted(&t);
                return;
            }
            run(&t);
        }
        return;
    }
    tt_window *tw = tt_window_get(mw);
    MenuRef m = tw ? win_menu_get(mw, tw->menu) : MenuRef{};
    if (!m) return;
    int found = -1;
    if (ch) {
        WCHAR up = (WCHAR)tt_upcase16_hot(ch);
        std::vector<item> items = snap_items(m.get());
        for (size_t k = 0; k < items.size() && found < 0; k++) if (mnemonic(items[k]) == up) found = (int)k;
        if (found < 0) { UI("user32", MessageBeep, BOOL (WINAPI *)(UINT)); MessageBeep_(0); return; }
    }
    menu_hold hold;
    std::unique_ptr<tracker> tp(new (std::nothrow) tracker);
    if (!tp) return;
    tracker &t = *tp;
    t.owner = mw; t.barwnd = mw; t.bar = std::move(m);
    bool aborted = false;
    {
        menu_mode_guard mg(tp.get());
        begin(&t, menu_handle(t.bar.get()));
        if (!menu_aborted()) {
            if (ch) {
                select_bar(&t, found, true, true);
                if (!menu_aborted()) {
                    item i;
                    if (copy_item(t.bar.get(), found, &i) && !i.sub && !is_sep(i)) execute(&t, t.bar.get(), found);
                }
            } else {
                select_bar(&t, first_selectable(t.bar.get(), -1, 1), false, true);
            }
        }
        if (menu_aborted()) {
            cleanup_aborted(&t);
            return;
        }
        run(&t);
        aborted = menu_aborted();
    }
    if (!aborted) deliver(&t);
}

/* ------------------------------------------------------------------ API */

struct TPMPARAMS_ { UINT cbSize; RECT rcExclude; };
static WINAPI __attribute__((noinline)) BOOL tt_TrackPopupMenuEx(HMENU h, UINT flags, int x, int y, HWND w, const TPMPARAMS_ *tpm)
{
    if (active_tracker()) tt_undo_left();
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401 /* ERROR_INVALID_MENU_HANDLE */); return FALSE; }
    if (!tt_window_get(w)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (active_tracker()) { tt_set_last_error(1446 /* ERROR_POPUP_ALREADY_ACTIVE */); return FALSE; }
    TPMPARAMS_ tpm_snap = {};
    if (tpm) {
        if (!tt_peek_copy(&tpm_snap, tpm, sizeof tpm_snap)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        if (tpm_snap.cbSize != sizeof tpm_snap) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    menu_hold hold;
    std::unique_ptr<tracker> tp(new (std::nothrow) tracker);
    if (!tp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tracker &t = *tp;
    t.owner = w; t.flags = flags; t.root = std::move(m);
    if (tpm) t.exclude = tpm_snap.rcExclude;
    DWORD saved_err = tt_get_last_error();
    bool chosen = false, aborted = false;
    {
        menu_mode_guard mg(tp.get());   /* GUI_INMENUMODE | GUI_POPUPMENUMODE active during WM_CAPTURECHANGED (win.c:4371, 4402) */
        /* Win11: create #32768 popup window before WM_ENTERMENULOOP -> capture -> WM_INITMENU -> WM_INITMENUPOPUP (msg.c:20541..20613) */
        HWND pre_wnd = guarded_create_popup(0, 0, 0, 0, w);
        t.pre_wnd = pre_wnd;
        if (!pre_wnd || menu_aborted()) {
            cleanup_aborted(&t);
            return FALSE;
        }
        begin(&t, h);
        bool opened = !menu_aborted() && open_popup(&t, t.root.get(), x, y, nullptr, 0, pre_wnd);
        if (menu_aborted()) {
            cleanup_aborted(&t);
            return FALSE;
        }
        if (!opened) {
            if (t.captured) { t.captured = false; tt_user_menu_capture(w, false); }
            if (notify_ok(&t) && tt_window_get(w)) guarded_send(w, 0x0212 /* WM_EXITMENULOOP */, TRUE, 0);
            if (t.pre_wnd) {
                HWND pw = t.pre_wnd;
                t.pre_wnd = nullptr;
                if (tt_window_get(pw)) guarded_destroy_window(pw);
            }
            if (!menu_aborted() && notify_ok(&t) && tt_window_get(w)) guarded_send(w, 0x0125 /* WM_UNINITMENUPOPUP */, (WPARAM)h, 0);
            tt_set_last_error(saved_err);   /* Win11 26100: empty popup menu leaves LastError unchanged (menu.c:3529) */
            return FALSE;
        }
        tt_set_last_error(0);
        chosen = run(&t);
        aborted = menu_aborted();
    }
    if (aborted) return FALSE;
    if (flags & 0x100 /* TPM_RETURNCMD */) return chosen ? (BOOL)t.cmd : 0;
    deliver(&t);
    return TRUE;
}
static WINAPI BOOL tt_TrackPopupMenu(HMENU h, UINT flags, int x, int y, int r, HWND w, const RECT *rc)
{
    (void)r; (void)rc;
    return tt_TrackPopupMenuEx(h, flags, x, y, w, nullptr);
}
static WINAPI __attribute__((noinline)) BOOL tt_EndMenu(void)
{
    if (active_tracker()) tt_undo_left();
    HWND owner = nullptr;
    if (active_tracker()) {
        tt::SysvScopedLock lk(menu_lock);
        if (tracker *c = active_tracker()) {
            tracker_set_done(c);
            owner = c->owner;
        }
    }
    if (owner) post(owner, 0, 0, 0);   /* wake the loop */
    return TRUE;
}
/* the screen rectangle of an item of h's menu bar or of an open popup */
static bool item_screen_rect(HWND h, menu *m, int pos, RECT *r)
{
    item it;
    if (!copy_item(m, pos, &it)) return false;
    tt_window *w = tt_window_get(h);
    if (w && get_menu(w->menu).get() == m) {
        RECT br = bar_screen_rect(h);
        if (rect_empty(br)) {
            RECT wr{};
            window_rect(h, &wr);
            int bw = wr.right - wr.left;
            layout_bar(m, h, bw > 0 ? bw : 200);
            if (menu_aborted() || !copy_item(m, pos, &it)) return false;
            const RECT &i = it.rect;
            *r = { wr.left + i.left, wr.top + i.top, wr.left + i.right, wr.top + i.bottom };
            return true;
        }
        layout_bar(m, h, br.right - br.left);
        if (menu_aborted() || !copy_item(m, pos, &it)) return false;
        const RECT &i = it.rect;
        *r = { br.left + i.left, br.top + i.top, br.left + i.right, br.top + i.bottom };
        return true;
    }
    HWND mwnd; bool laid; RECT last_r;
    { tt::SysvScopedLock l(menu_lock); mwnd = m->wnd; laid = m->laid_out; last_r = m->last_rect; }
    if (mwnd) {
        RECT wr; window_rect(mwnd, &wr);
        const RECT &i = it.rect;
        *r = { wr.left + i.left, wr.top + i.top, wr.left + i.right, wr.top + i.bottom };
        return true;
    }
    if (!laid) {
        if (!h) return false;   /* closed popup menu with NULL hwnd fails (GetMenuItemRect) */
        POINT pt = { 0, 0 };
        UI("user32", ClientToScreen, BOOL (WINAPI *)(HWND, POINT *)); if (ClientToScreen_) ClientToScreen_(h, &pt);
        *r = { pt.x, pt.y, pt.x, pt.y };
        return true;
    }
    if (!h) return false;   /* NULL hwnd only succeeds while the popup window is live */
    const RECT &i = it.rect;
    *r = { last_r.left + i.left, last_r.top + i.top,
           last_r.left + i.right, last_r.top + i.bottom };
    return true;
}
static WINAPI BOOL tt_GetMenuItemRect(HWND h, HMENU hm, UINT pos, RECT *r)
{
    menu_hold hold;
    MenuRefGuard m;
    m.acquire_handle(hm);
    if (!m) { tt_set_last_error(1401); return FALSE; }
    if (!r || !tt_mem_writable(r, sizeof *r)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (h && !tt_window_get(h) && !tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    bool prev = false;
    tt::UnwindUndo ab_undo([&]() -> void * { prev = menu_aborted(); return (void *)(uintptr_t)prev; }, menu_aborted_unwind);
    menu_aborted_tls.set(false);
    RECT out = {};
    bool ok = item_screen_rect(h, m.get(), (int)pos, &out);
    ab_undo.back();
    menu_aborted_tls.set(prev || (cur_tls.get() && menu_aborted()));
    if (!ok) return FALSE;
    if (!tt_mem_writable(r, sizeof out) || !tt_poke_copy(r, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI int tt_MenuItemFromPoint(HWND h, HMENU hm, POINT pt)
{
    menu_hold hold;
    MenuRefGuard m;
    m.acquire_handle(hm);
    if (!m) { tt_set_last_error(1401); return -1; }
    bool prev = false;
    tt::UnwindUndo ab_undo([&]() -> void * { prev = menu_aborted(); return (void *)(uintptr_t)prev; }, menu_aborted_unwind);
    menu_aborted_tls.set(false);
    int res = -1;
    int n = (int)item_count(m.get());
    for (int k = 0; !menu_aborted() && k < n; k++) { RECT r; if (item_screen_rect(h, m.get(), k, &r) && pt_in(r, pt)) { res = k; break; } }
    ab_undo.back();
    menu_aborted_tls.set(prev || (cur_tls.get() && menu_aborted()));
    return res;
}
struct MENUBARINFO_ { DWORD cbSize; RECT rcBar; HMENU hMenu; HWND hwndMenu; BOOL fFocused; };   /* fBarFocused:1, fFocused:1 */
static WINAPI BOOL tt_GetMenuBarInfo(HWND h, LONG obj, LONG id, MENUBARINFO_ *mbi)
{
    tt_window *w = tt_window_get(h);
    DWORD cb = 0;
    if (!w) {
        if (!tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        if (!mbi || !tt_mem_writable(mbi, sizeof *mbi) || !tt_peek_u32(&mbi->cbSize, &cb) || cb != sizeof *mbi) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return FALSE;
    }
    if (!mbi || !tt_mem_writable(mbi, sizeof *mbi) || !tt_peek_u32(&mbi->cbSize, &cb) || cb != sizeof *mbi) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (id < 0) return FALSE;
    menu_hold hold;
    MenuRefGuard m; HWND mwnd = nullptr;
    bool prev = false;
    tt::UnwindUndo ab_undo([&]() -> void * { prev = menu_aborted(); return (void *)(uintptr_t)prev; }, menu_aborted_unwind);
    menu_aborted_tls.set(false);
    BOOL ret = FALSE;
    if (obj == -3 /* OBJID_MENU */) { if (!(w->style & 0x40000000)) m.acquire_handle(w->menu); }
    else if (obj == -4 /* OBJID_CLIENT */) { m.acquire_handle((HMENU)guarded_send(h, 0x01E1 /* MN_GETHMENU */, 0, 0)); }
    else if (obj != -1 /* OBJID_SYSMENU */) goto out;
    if (menu_aborted()) goto out;
    if (!m) { if (obj == -4) tt_set_last_error(1401); goto out; }
    {
        size_t cnt = item_count(m.get());
        if (id > (LONG)cnt) goto out;
        RECT r = {};
        bool laid = false;
        { tt::SysvScopedLock l(menu_lock); laid = m->laid_out; }
        if (id == 0) {
            if (cnt) {
                if (obj == -3) {
                    r = laid ? bar_screen_rect(h) : RECT{};
                    if (r.bottom - r.top > 1) r.bottom--;
                } else window_rect(h, &r);
            }
        } else if (obj == -3) {
            item it;
            if (laid && copy_item(m.get(), (int)(id - 1), &it)) {
                RECT br = bar_screen_rect(h);
                const RECT &i = it.rect;
                r = { br.left + i.left, br.top + i.top, br.left + i.right, br.top + i.bottom };
            }
        } else if (!item_screen_rect(nullptr, m.get(), id - 1, &r)) r = {};
        if (menu_aborted()) goto out;
        MENUBARINFO_ out_mbi;
        memset(&out_mbi, 0, sizeof out_mbi);
        out_mbi.cbSize = sizeof out_mbi;
        out_mbi.rcBar = r;
        out_mbi.hMenu = menu_handle(m.get());
        item mi; MenuRef sub;
        bool has_mi = (id > 0) && copy_item(m.get(), (int)(id - 1), &mi, &sub);
        bool bar_focus = false;
        if (active_tracker()) {
            tt::SysvScopedLock lk(menu_lock);
            if (tracker *c = active_tracker()) {
                if (id > 0 && has_mi && sub) {
                    if (obj == -3 && c->barwnd == h) {
                        if (!c->pops.empty() && c->pops[0].m.get() == sub.get()) mwnd = c->pops[0].wnd;
                        else if (!c->uninit_stack.empty() && c->uninit_stack.back().first.get() == sub.get()) mwnd = c->uninit_stack.back().second;
                    } else if (obj == -4) {
                        for (size_t k = 0; k + 1 < c->pops.size(); k++)
                            if (c->pops[k].wnd == h && c->pops[k + 1].m.get() == sub.get()) { mwnd = c->pops[k + 1].wnd; break; }
                    }
                }
                bar_focus = (obj == -3 && c->barwnd == h) || obj == -4;
            }
        }
        out_mbi.hwndMenu = mwnd;
        bool item_focus = (id == 0) ? bar_focus
                                    : (bar_focus && has_mi && (mi.state & MFS_HILITE_));
        out_mbi.fFocused = (bar_focus ? 1 : 0) | (item_focus ? 2 : 0);
        if (!tt_mem_writable(mbi, sizeof out_mbi) || !tt_poke_copy(mbi, &out_mbi, sizeof out_mbi)) { tt_set_last_error(ERROR_NOACCESS); goto out; }
        ret = TRUE;
    }
out:
    ab_undo.back();
    menu_aborted_tls.set(prev || (cur_tls.get() && menu_aborted()));
    return ret;
}
static WINAPI BOOL tt_HiliteMenuItem(HWND h, HMENU hm, UINT pos, UINT flags)
{
    MenuRefGuard m;
    m.acquire_handle(hm);
    if (!m) { tt_set_last_error(1401); return FALSE; }
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    {
        tt::SysvScopedLock l(menu_lock);
        item *i = find_item(m.get(), pos, flags & MF_BYPOSITION_);
        if (!i) return TRUE;
        if (flags & MFS_HILITE_) i->state |= MFS_HILITE_; else i->state &= ~(UINT)MFS_HILITE_;
    }
    if (get_menu(w->menu).get() == m.get()) {
        menu_hold hold;
        bool prev = false;
        tt::UnwindUndo ab_undo([&]() -> void * { prev = menu_aborted(); return (void *)(uintptr_t)prev; }, menu_aborted_unwind);
        menu_aborted_tls.set(false);
        RECT br = bar_screen_rect(h);
        if (br.right > br.left) layout_bar(m.get(), h, br.right - br.left);
        if (!menu_aborted()) guarded_redraw_frame(h);
        ab_undo.back();
    menu_aborted_tls.set(prev || (cur_tls.get() && menu_aborted()));
    }
    return TRUE;
}
static WINAPI LONG tt_GetMenuCheckMarkDimensions(void) { return UI_MAKELONG(metric(71 /* SM_CXMENUCHECK */), metric(72)); }
static WINAPI DWORD tt_GetMenuContextHelpId(HMENU h) { MenuRef m = get_menu(h); if (!m) { tt_set_last_error(1401); return 0; } tt::SysvScopedLock l(menu_lock); return m->help; }
static WINAPI BOOL tt_SetMenuContextHelpId(HMENU h, DWORD id) { MenuRef m = get_menu(h); if (!m) { tt_set_last_error(1401); return FALSE; } tt::SysvScopedLock l(menu_lock); m->help = id; return TRUE; }
static WINAPI BOOL tt_SetMenuItemBitmaps(HMENU h, UINT pos, UINT flags, HANDLE unchecked, HANDLE checked)
{
    MenuRef m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return FALSE; }
    tt::SysvScopedLock l(menu_lock);
    item *i = find_item(m.get(), pos, flags & MF_BYPOSITION_);
    if (!i) { tt_set_last_error(1456 /* ERROR_MENU_ITEM_NOT_FOUND */); return FALSE; }
    i->checked = checked; i->unchecked = unchecked;
    return TRUE;
}
static WINAPI int tt_GetMenuStringA(HMENU h, UINT pos, LPSTR buf, int n, UINT flags)
{
    std::u16string text;
    bool found = false, oom = false;
    {
        MenuRef m = get_menu(h);
        if (!m) return menu_string_fail(buf, n, ERROR_INVALID_PARAMETER);
        tt::SysvScopedLock l(menu_lock);
        item *i = find_item(m.get(), pos, flags & MF_BYPOSITION_);
        if (i) {
            if (!tt::try_str_reserve(text, i->text.size())) oom = true;
            else { found = true; text = i->text; }
        }
    }
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (!found) return menu_string_fail(buf, n, 1456 /* ERROR_MENU_ITEM_NOT_FOUND */);
    if (!buf || n <= 0) {
        tt::A8 s((const WCHAR *)text.c_str());
        if (!s.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        return (int)strlen(s.c_str());
    }
    size_t max_bytes = text.size() <= (SIZE_MAX - 1) / 4 ? text.size() * 4 + 1 : SIZE_MAX;
    size_t cap = std::min<size_t>((size_t)n, max_bytes);
    std::string tmp;
    if (!tt::try_str_reset_resize(tmp, cap)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    tt_utf16_to_acp_cut((const WCHAR *)text.data(), text.size(), tmp.data(), cap);
    size_t len = strlen(tmp.c_str());
    if (!tt_mem_writable(buf, len + 1) || !tt_poke_copy(buf, tmp.c_str(), len + 1)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    return (int)len;
}
static WINAPI BOOL tt_ModifyMenuA(HMENU h, UINT pos, UINT flags, UINT_PTR id, LPCSTR text)
{
    if (flags & (MF_BITMAP_ | MF_OWNERDRAW_ | MF_SEPARATOR_) || !text) return tt_ModifyMenuW(h, pos, flags, id, (LPCWSTR)text);
    std::string snap;
    if (!copy_flags_text_a(text, &snap)) return FALSE;
    tt::A16 w(snap.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return tt_ModifyMenuW(h, pos, flags, id, w.c_str());
}

TT_EXPORTS("user32", menu,
    TT_X(CreateMenu), TT_X(CreatePopupMenu), TT_X(IsMenu), TT_X(DestroyMenu), TT_X(AppendMenuW), TT_X(AppendMenuA), TT_X(InsertMenuW),
    TT_X(InsertMenuA), TT_X(ModifyMenuW), TT_X(RemoveMenu), TT_X(DeleteMenu), TT_X(GetMenuItemCount), TT_X(GetMenuItemID), TT_X(GetSubMenu),
    TT_X(GetMenuState), TT_X(CheckMenuItem), TT_X(EnableMenuItem), TT_X(CheckMenuRadioItem), TT_X(GetMenuStringW), TT_X(SetMenuDefaultItem),
    TT_X(GetMenuDefaultItem), TT_X(InsertMenuItemW), TT_X(InsertMenuItemA), TT_X(SetMenuItemInfoW), TT_X(SetMenuItemInfoA),
    TT_X(GetMenuItemInfoW), TT_X(GetMenuItemInfoA), TT_X(GetMenuInfo), TT_X(SetMenuInfo), TT_X(GetMenu), TT_X(SetMenu), TT_X(DrawMenuBar),
    TT_X(GetSystemMenu), TT_X(TrackPopupMenu), TT_X(TrackPopupMenuEx), TT_X(EndMenu), TT_X(LoadMenuW), TT_X(LoadMenuA), TT_X(LoadMenuIndirectW),
    { "LoadMenuIndirectA", (void *)tt_LoadMenuIndirectW }, TT_X(GetMenuItemRect), TT_X(MenuItemFromPoint), TT_X(GetMenuBarInfo), TT_X(HiliteMenuItem),
    TT_X(GetMenuCheckMarkDimensions), TT_X(GetMenuContextHelpId), TT_X(SetMenuContextHelpId), TT_X(SetMenuItemBitmaps), TT_X(GetMenuStringA),
    TT_X(ModifyMenuA))
