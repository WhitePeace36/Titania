/*
 * Menus (user32): data, menu bars and popup menus.
 */
#include "ui.h"
#include <wctype.h>
#include <string>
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
    menu *sub = nullptr;
    HANDLE checked = nullptr, unchecked = nullptr, bmp = nullptr;
    ULONG_PTR data = 0;
    std::u16string text; bool has_text = false;
};
struct menu {
    uint32_t magic = 0x4D454E55;
    bool popup = false;
    std::vector<item> items;
    DWORD style = 0, help = 0; UINT maxheight = 0; HANDLE back = nullptr; ULONG_PTR mdata = 0;
    UINT def = (UINT)-1; bool def_bypos = false;
};
pthread_mutex_t menu_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<menu *> menus;   /* live menus: HMENU validation */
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

static menu *get_menu(HMENU h)
{
    tt::ScopedLock l(menu_lock);
    for (menu *m : menus) if ((HMENU)m == h) return m;
    return nullptr;
}
static menu *new_menu(bool popup)
{
    menu *m = new menu(); m->popup = popup;
    tt::ScopedLock l(menu_lock);
    menus.push_back(m);
    return m;
}
static void free_menu(menu *m)
{
    for (item &i : m->items) if (i.sub && get_menu((HMENU)i.sub)) free_menu(i.sub);
    { tt::ScopedLock l(menu_lock); for (size_t k = 0; k < menus.size(); k++) if (menus[k] == m) { menus.erase(menus.begin() + (long)k); break; } }
    m->magic = 0;
    delete m;
}
/* MF_BYCOMMAND searches submenus too; *owner gets the menu holding the item */
static item *find_item(menu *m, UINT pos, bool bypos, menu **owner = nullptr, int *index = nullptr)
{
    if (bypos) {
        if (pos >= m->items.size()) return nullptr;
        if (owner) *owner = m;
        if (index) *index = (int)pos;
        return &m->items[pos];
    }
    for (size_t k = 0; k < m->items.size(); k++) {
        item &i = m->items[k];
        if (i.sub) { if (item *r = find_item(i.sub, pos, false, owner, index)) return r; }
        if (i.id == pos && !(i.sub && i.id == 0)) { if (owner) *owner = m; if (index) *index = (int)k; return &i; }
    }
    return nullptr;
}
static WINAPI HMENU tt_CreateMenu(void) { return (HMENU)new_menu(false); }
static WINAPI HMENU tt_CreatePopupMenu(void) { return (HMENU)new_menu(true); }
static WINAPI BOOL tt_IsMenu(HMENU h) { return get_menu(h) != nullptr; }
static WINAPI BOOL tt_DestroyMenu(HMENU h)
{
    menu *m = get_menu(h);
    if (!m) { tt_set_last_error(1401 /* ERROR_INVALID_MENU_HANDLE */); return FALSE; }
    free_menu(m);
    return TRUE;
}
static bool insert_flags(menu *m, UINT pos, UINT flags, UINT_PTR id, const WCHAR *text)
{
    item it;
    it.type = flags & MF_TYPEMASK_; it.state = flags & MF_STATEMASK_ & ~0x80u;
    if (flags & MF_POPUP_) { it.sub = get_menu((HMENU)id); if (it.sub) it.sub->popup = true; }
    else it.id = (UINT)id;
    if (flags & MF_BITMAP_) it.bmp = (HANDLE)text;
    else if (!(flags & (MF_SEPARATOR_ | MF_OWNERDRAW_)) && text) { it.text = (const char16_t *)text; it.has_text = true; }
    else if (flags & MF_OWNERDRAW_) it.data = (ULONG_PTR)text;
    size_t at = m->items.size();
    if (pos != (UINT)-1) {
        if (flags & MF_BYPOSITION_) at = pos < m->items.size() ? pos : m->items.size();
        else { menu *o; int k; if (find_item(m, pos, false, &o, &k)) { if (o != m) { o->items.insert(o->items.begin() + k, it); return true; } at = (size_t)k; } }
    }
    m->items.insert(m->items.begin() + (long)at, it);
    return true;
}
static WINAPI BOOL tt_AppendMenuW(HMENU h, UINT flags, UINT_PTR id, LPCWSTR text)
{
    menu *m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return FALSE; }
    return insert_flags(m, (UINT)-1, flags & ~MF_BYPOSITION_, id, text);
}
static WINAPI BOOL tt_AppendMenuA(HMENU h, UINT flags, UINT_PTR id, LPCSTR text)
{
    if (flags & (MF_BITMAP_ | MF_OWNERDRAW_ | MF_SEPARATOR_) || !text) return tt_AppendMenuW(h, flags, id, (LPCWSTR)text);
    tt::U16 w(text); return tt_AppendMenuW(h, flags, id, w.c_str());
}
static WINAPI BOOL tt_InsertMenuW(HMENU h, UINT pos, UINT flags, UINT_PTR id, LPCWSTR text)
{
    menu *m = get_menu(h);
    if (!m) { tt_set_last_error(1401); return FALSE; }
    return insert_flags(m, pos, flags, id, text);
}
static WINAPI BOOL tt_InsertMenuA(HMENU h, UINT pos, UINT flags, UINT_PTR id, LPCSTR text)
{
    if (flags & (MF_BITMAP_ | MF_OWNERDRAW_ | MF_SEPARATOR_) || !text) return tt_InsertMenuW(h, pos, flags, id, (LPCWSTR)text);
    tt::U16 w(text); return tt_InsertMenuW(h, pos, flags, id, w.c_str());
}
static WINAPI BOOL tt_ModifyMenuW(HMENU h, UINT pos, UINT flags, UINT_PTR id, LPCWSTR text)
{
    menu *m = get_menu(h), *o; int k;
    if (!m) { tt_set_last_error(1401); return FALSE; }
    if (!find_item(m, pos, flags & MF_BYPOSITION_, &o, &k)) { tt_set_last_error(1456 /* ERROR_MENU_ITEM_NOT_FOUND */); return FALSE; }
    o->items.erase(o->items.begin() + k);
    return insert_flags(o, (UINT)k, flags | MF_BYPOSITION_, id, text);
}
static bool remove_item(HMENU h, UINT pos, UINT flags, bool destroy)
{
    menu *m = get_menu(h), *o; int k;
    if (!m) { tt_set_last_error(1401); return false; }
    item *i = find_item(m, pos, flags & MF_BYPOSITION_, &o, &k);
    if (!i) { tt_set_last_error(1456); return false; }
    menu *sub = i->sub;
    o->items.erase(o->items.begin() + k);
    if (destroy && sub && get_menu((HMENU)sub)) free_menu(sub);
    return true;
}
static WINAPI BOOL tt_RemoveMenu(HMENU h, UINT pos, UINT flags) { return remove_item(h, pos, flags, false); }
static WINAPI BOOL tt_DeleteMenu(HMENU h, UINT pos, UINT flags) { return remove_item(h, pos, flags, true); }
static WINAPI int tt_GetMenuItemCount(HMENU h) { menu *m = get_menu(h); if (!m) { tt_set_last_error(1401); return -1; } return (int)m->items.size(); }
static WINAPI UINT tt_GetMenuItemID(HMENU h, int pos)
{
    menu *m = get_menu(h);
    if (!m || pos < 0 || (size_t)pos >= m->items.size()) return (UINT)-1;
    return m->items[pos].sub ? (UINT)-1 : m->items[pos].id;
}
static WINAPI HMENU tt_GetSubMenu(HMENU h, int pos)
{
    menu *m = get_menu(h);
    if (!m || pos < 0 || (size_t)pos >= m->items.size()) return nullptr;
    return (HMENU)m->items[pos].sub;
}
static WINAPI UINT tt_GetMenuState(HMENU h, UINT pos, UINT flags)
{
    menu *m = get_menu(h);
    item *i = m ? find_item(m, pos, flags & MF_BYPOSITION_) : nullptr;
    if (!i) return (UINT)-1;
    if (i->sub) return ((UINT)i->sub->items.size() << 8) | MF_POPUP_ | (i->state & 0xFF) | (i->type & 0xFF);
    return i->state | i->type;
}
static WINAPI DWORD tt_CheckMenuItem(HMENU h, UINT pos, UINT flags)
{
    menu *m = get_menu(h);
    item *i = m ? find_item(m, pos, flags & MF_BYPOSITION_) : nullptr;
    if (!i) return (DWORD)-1;
    DWORD old = i->state & 8;
    i->state = (i->state & ~8u) | (flags & 8);
    return old;
}
static WINAPI BOOL tt_EnableMenuItem(HMENU h, UINT pos, UINT flags)
{
    menu *m = get_menu(h);
    item *i = m ? find_item(m, pos, flags & MF_BYPOSITION_) : nullptr;
    if (!i) return -1;
    BOOL old = (BOOL)(i->state & 3);
    i->state = (i->state & ~3u) | (flags & 3);
    return old;
}
static WINAPI BOOL tt_CheckMenuRadioItem(HMENU h, UINT first, UINT last, UINT check, UINT flags)
{
    menu *m = get_menu(h), *o = nullptr; int kf, kl;
    if (!m) return FALSE;
    bool bypos = flags & MF_BYPOSITION_;
    if (!find_item(m, first, bypos, &o, &kf)) return FALSE;
    menu *o2 = nullptr;
    if (!find_item(m, last, bypos, &o2, &kl) || o2 != o) return FALSE;
    menu *oc = nullptr; int kc;
    if (!find_item(m, check, bypos, &oc, &kc) || oc != o) return FALSE;
    for (int k = kf; k <= kl; k++) { item &i = o->items[k]; if (k == kc) { i.state |= 8; i.type |= 0x200; /* MFT_RADIOCHECK */ } else i.state &= ~8u; }
    return TRUE;
}
static WINAPI int tt_GetMenuStringW(HMENU h, UINT pos, LPWSTR buf, int n, UINT flags)
{
    menu *m = get_menu(h);
    item *i = m ? find_item(m, pos, flags & MF_BYPOSITION_) : nullptr;
    if (!i) return 0;
    int len = (int)i->text.size();
    if (!buf || n <= 0) return len;
    if (len > n - 1) len = n - 1;
    memcpy(buf, i->text.data(), (size_t)len * 2); buf[len] = 0;
    return len;
}
static WINAPI BOOL tt_SetMenuDefaultItem(HMENU h, UINT pos, UINT bypos)
{
    menu *m = get_menu(h);
    if (!m) return FALSE;
    for (item &i : m->items) i.state &= ~0x1000u;
    m->def = pos; m->def_bypos = bypos;
    if (pos == (UINT)-1) return TRUE;
    item *i = find_item(m, pos, bypos);
    if (!i) return FALSE;
    i->state |= 0x1000;   /* MFS_DEFAULT */
    return TRUE;
}
static WINAPI UINT tt_GetMenuDefaultItem(HMENU h, UINT bypos, UINT flags)
{
    (void)flags;
    menu *m = get_menu(h);
    if (!m) return (UINT)-1;
    for (size_t k = 0; k < m->items.size(); k++)
        if (m->items[k].state & 0x1000) return bypos ? (UINT)k : m->items[k].id;
    return (UINT)-1;
}
typedef struct { UINT cbSize, fMask, fType, fState, wID; HMENU hSubMenu; HANDLE hbmpChecked, hbmpUnchecked; ULONG_PTR dwItemData; LPWSTR dwTypeData; UINT cch; HANDLE hbmpItem; } MII;
TT_ASSERT64(sizeof(MII) == 80, "MENUITEMINFOW layout");
static void set_info(item *i, const MII *mi, bool ansi)
{
    UINT f = mi->fMask;
    if (f & MIIM_TYPE_) {   /* the old combined form: type plus string or bitmap */
        i->type = mi->fType;
        if (!(mi->fType & (MF_BITMAP_ | MF_SEPARATOR_ | MF_OWNERDRAW_)) && mi->dwTypeData) {
            if (ansi) { tt::U16 w((const char *)mi->dwTypeData); i->text = (const char16_t *)w.c_str(); } else i->text = (const char16_t *)mi->dwTypeData;
            i->has_text = true;
        }
    }
    if (f & MIIM_FTYPE_) i->type = mi->fType;
    if (f & MIIM_STRING_) {
        if (mi->dwTypeData) { if (ansi) { tt::U16 w((const char *)mi->dwTypeData); i->text = (const char16_t *)w.c_str(); } else i->text = (const char16_t *)mi->dwTypeData; i->has_text = true; }
        else { i->text.clear(); i->has_text = false; }
    }
    if (f & MIIM_STATE_) i->state = mi->fState;
    if (f & MIIM_ID_) i->id = mi->wID;
    if (f & MIIM_SUBMENU_) { i->sub = get_menu(mi->hSubMenu); if (i->sub) i->sub->popup = true; }
    if (f & MIIM_CHECKMARKS_) { i->checked = mi->hbmpChecked; i->unchecked = mi->hbmpUnchecked; }
    if (f & MIIM_DATA_) i->data = mi->dwItemData;
    if (f & MIIM_BITMAP_) i->bmp = mi->hbmpItem;
}
static BOOL get_info(const item *i, MII *mi, bool ansi)
{
    UINT f = mi->fMask;
    if (f & (MIIM_TYPE_ | MIIM_FTYPE_)) mi->fType = i->type;
    if (f & MIIM_STATE_) mi->fState = i->state;
    if (f & MIIM_ID_) mi->wID = i->id;
    if (f & MIIM_SUBMENU_) mi->hSubMenu = (HMENU)i->sub;
    if (f & MIIM_CHECKMARKS_) { mi->hbmpChecked = i->checked; mi->hbmpUnchecked = i->unchecked; }
    if (f & MIIM_DATA_) mi->dwItemData = i->data;
    if (f & MIIM_BITMAP_) mi->hbmpItem = i->bmp;
    if ((f & (MIIM_STRING_ | MIIM_TYPE_)) && !(i->type & (MF_BITMAP_ | MF_SEPARATOR_ | MF_OWNERDRAW_))) {
        std::string a; if (ansi) { tt::U8 s((const WCHAR *)i->text.c_str()); a = s.c_str(); }
        UINT len = ansi ? (UINT)a.size() : (UINT)i->text.size();
        if (mi->dwTypeData && mi->cch) {
            UINT n = len < mi->cch - 1 ? len : mi->cch - 1;
            if (ansi) { memcpy(mi->dwTypeData, a.data(), n); ((char *)mi->dwTypeData)[n] = 0; }
            else { memcpy(mi->dwTypeData, i->text.data(), (size_t)n * 2); mi->dwTypeData[n] = 0; }
        }
        mi->cch = len;
    }
    return TRUE;
}
static WINAPI BOOL tt_InsertMenuItemW(HMENU h, UINT pos, BOOL bypos, const MII *mi)
{
    menu *m = get_menu(h);
    if (!m || !mi) { tt_set_last_error(m ? ERROR_INVALID_PARAMETER : 1401); return FALSE; }
    item it; set_info(&it, mi, false);
    size_t at = m->items.size();
    menu *o = m; int k;
    if (bypos) at = pos < m->items.size() ? pos : m->items.size();
    else if (find_item(m, pos, false, &o, &k)) at = (size_t)k;
    o->items.insert(o->items.begin() + (long)at, it);
    return TRUE;
}
static WINAPI BOOL tt_InsertMenuItemA(HMENU h, UINT pos, BOOL bypos, const MII *mi)
{
    menu *m = get_menu(h);
    if (!m || !mi) return FALSE;
    item it; set_info(&it, mi, true);
    size_t at = bypos ? (pos < m->items.size() ? pos : m->items.size()) : m->items.size();
    menu *o = m; int k;
    if (!bypos && find_item(m, pos, false, &o, &k)) at = (size_t)k;
    o->items.insert(o->items.begin() + (long)at, it);
    return TRUE;
}
static WINAPI BOOL tt_SetMenuItemInfoW(HMENU h, UINT pos, BOOL bypos, const MII *mi)
{
    menu *m = get_menu(h);
    item *i = m && mi ? find_item(m, pos, bypos) : nullptr;
    if (!i) { tt_set_last_error(1456); return FALSE; }
    set_info(i, mi, false);
    return TRUE;
}
static WINAPI BOOL tt_SetMenuItemInfoA(HMENU h, UINT pos, BOOL bypos, const MII *mi)
{
    menu *m = get_menu(h);
    item *i = m && mi ? find_item(m, pos, bypos) : nullptr;
    if (!i) { tt_set_last_error(1456); return FALSE; }
    set_info(i, mi, true);
    return TRUE;
}
static WINAPI BOOL tt_GetMenuItemInfoW(HMENU h, UINT pos, BOOL bypos, MII *mi)
{
    menu *m = get_menu(h);
    item *i = m && mi ? find_item(m, pos, bypos) : nullptr;
    if (!i) { tt_set_last_error(1456); return FALSE; }
    return get_info(i, mi, false);
}
static WINAPI BOOL tt_GetMenuItemInfoA(HMENU h, UINT pos, BOOL bypos, MII *mi)
{
    menu *m = get_menu(h);
    item *i = m && mi ? find_item(m, pos, bypos) : nullptr;
    if (!i) { tt_set_last_error(1456); return FALSE; }
    return get_info(i, mi, true);
}
typedef struct { DWORD cbSize, fMask, dwStyle; UINT cyMax; HANDLE hbrBack; DWORD dwContextHelpID; ULONG_PTR dwMenuData; } MENUINFO_;
static WINAPI BOOL tt_GetMenuInfo(HMENU h, MENUINFO_ *mi)
{
    menu *m = get_menu(h);
    if (!m || !mi) { tt_set_last_error(1401); return FALSE; }
    if (mi->fMask & 0x10) mi->dwStyle = m->style;          /* MIM_STYLE */
    if (mi->fMask & 0x01) mi->cyMax = m->maxheight;        /* MIM_MAXHEIGHT */
    if (mi->fMask & 0x02) mi->hbrBack = m->back;           /* MIM_BACKGROUND */
    if (mi->fMask & 0x04) mi->dwContextHelpID = m->help;   /* MIM_HELPID */
    if (mi->fMask & 0x08) mi->dwMenuData = m->mdata;       /* MIM_MENUDATA */
    return TRUE;
}
static WINAPI BOOL tt_SetMenuInfo(HMENU h, const MENUINFO_ *mi)
{
    menu *m = get_menu(h);
    if (!m || !mi) { tt_set_last_error(1401); return FALSE; }
    if (mi->fMask & 0x10) m->style = mi->dwStyle;
    if (mi->fMask & 0x01) m->maxheight = mi->cyMax;
    if (mi->fMask & 0x02) m->back = mi->hbrBack;
    if (mi->fMask & 0x04) m->help = mi->dwContextHelpID;
    if (mi->fMask & 0x08) m->mdata = mi->dwMenuData;
    if ((mi->fMask & 0x80000000) && (mi->fMask & 0x10))   /* MIM_APPLYTOSUBMENUS */
        for (item &i : m->items) if (i.sub) tt_SetMenuInfo((HMENU)i.sub, mi);
    return TRUE;
}
static WINAPI HMENU tt_GetMenu(HWND h) { tt_window *w = tt_window_get(h); return w ? w->menu : nullptr; }
static WINAPI BOOL tt_SetMenu(HWND h, HMENU m)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (m && !get_menu(m)) { tt_set_last_error(1401); return FALSE; }
    w->menu = m;
    tt_window_frame_changed(h);   /* the menu bar takes (or leaves) its place above the client area */
    return TRUE;
}
static WINAPI BOOL tt_DrawMenuBar(HWND h)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt_window_frame_changed(h);
    return TRUE;
}
/* the window menu: created on first use */
static WINAPI HMENU tt_GetSystemMenu(HWND h, BOOL revert)
{
    static pthread_mutex_t l = PTHREAD_MUTEX_INITIALIZER;
    static std::vector<std::pair<HWND, HMENU>> sys;
    tt::ScopedLock lk(l);
    for (size_t k = 0; k < sys.size(); k++)
        if (sys[k].first == h) {
            if (!revert) return sys[k].second;
            tt_DestroyMenu(sys[k].second); sys.erase(sys.begin() + (long)k);
            return nullptr;
        }
    if (revert || !tt_window_get(h)) return nullptr;
    HMENU m = tt_CreatePopupMenu();
    tt_AppendMenuW(m, 0, 0xF120, (LPCWSTR)u"&Restore");
    tt_AppendMenuW(m, 0, 0xF010, (LPCWSTR)u"&Move");
    tt_AppendMenuW(m, 0, 0xF000, (LPCWSTR)u"&Size");
    tt_AppendMenuW(m, 0, 0xF020, (LPCWSTR)u"Mi&nimize");
    tt_AppendMenuW(m, 0, 0xF030, (LPCWSTR)u"Ma&ximize");
    tt_AppendMenuW(m, MF_SEPARATOR_, 0, nullptr);
    tt_AppendMenuW(m, 0, 0xF060, (LPCWSTR)u"&Close\tAlt+F4");
    tt_SetMenuDefaultItem(m, 0xF060, FALSE);
    sys.push_back({ h, m });
    return m;
}
static WINAPI BOOL tt_TrackPopupMenuEx(HMENU h, UINT flags, int x, int y, HWND w, const void *tpm)
{
    (void)x; (void)y; (void)w; (void)tpm;
    if (!get_menu(h)) { tt_set_last_error(1401); return FALSE; }
    TT_FIXME("TrackPopupMenu: menus are not drawn yet; reporting a cancelled menu\n");
    return (flags & 0x100 /* TPM_RETURNCMD */) ? 0 : TRUE;
}
static WINAPI BOOL tt_TrackPopupMenu(HMENU h, UINT flags, int x, int y, int r, HWND w, const RECT *rc) { (void)r; (void)rc; return tt_TrackPopupMenuEx(h, flags, x, y, w, nullptr); }
static WINAPI BOOL tt_EndMenu(void) { return TRUE; }

/* RT_MENU: the standard template (items: WORD flags [WORD id] string) and the extended one */
static const WORD *load_items(menu *m, const WORD *p, const WORD *end)
{
    for (;;) {
        if (p + 1 > end) return end;
        WORD flags = *p++;
        UINT_PTR id = 0;
        if (!(flags & MF_POPUP_)) id = *p++;
        const WCHAR *text = (const WCHAR *)p;
        while (p < end && *p) p++;
        p++;
        if (flags & MF_POPUP_) {
            menu *sub = new_menu(true);
            p = load_items(sub, p, end);
            insert_flags(m, (UINT)-1, (flags & ~0x80u) | MF_POPUP_, (UINT_PTR)sub, text);
        } else if (!flags && !id && !*text) insert_flags(m, (UINT)-1, MF_SEPARATOR_, 0, nullptr);
        else insert_flags(m, (UINT)-1, flags & ~0x80u, id, text);
        if (flags & 0x80) return p;   /* MF_END */
    }
}
static const BYTE *load_items_ex(menu *m, const BYTE *p, const BYTE *end)
{
    for (;;) {
        p = (const BYTE *)(((uintptr_t)p + 3) & ~(uintptr_t)3);
        if (p + 14 > end) return end;
        DWORD type, state, id; WORD res;
        memcpy(&type, p, 4); memcpy(&state, p + 4, 4); memcpy(&id, p + 8, 4); memcpy(&res, p + 12, 2);
        p += 14;
        const WCHAR *text = (const WCHAR *)p;
        while (p + 1 < end && (p[0] || p[1])) p += 2;
        p += 2;
        item it; it.type = type; it.state = state; it.id = id;
        if (*text) { it.text = (const char16_t *)text; it.has_text = true; }
        if (res & 1) {   /* a popup: a help id, then its items */
            p = (const BYTE *)(((uintptr_t)p + 3) & ~(uintptr_t)3);
            p += 4;
            menu *sub = new_menu(true);
            p = load_items_ex(sub, p, end);
            it.sub = sub;
        }
        m->items.push_back(it);
        if (res & 0x80) return p;
    }
}
static HMENU menu_from_template(const void *t, size_t size)
{
    const WORD *w = (const WORD *)t;
    menu *m = new_menu(false);
    if (w[0] == 1) load_items_ex(m, (const BYTE *)t + 4 + w[1], (const BYTE *)t + size);
    else load_items(m, w + 2 + w[1] / 2, (const WORD *)((const BYTE *)t + size));
    return (HMENU)m;
}
static WINAPI HMENU tt_LoadMenuW(HINSTANCE inst, LPCWSTR name)
{
    DWORD size = 0;
    const void *t = resource(inst, name, RT_MENU_, &size);
    if (!t) { tt_set_last_error(1814); return nullptr; }
    return menu_from_template(t, size);
}
static WINAPI HMENU tt_LoadMenuA(HINSTANCE inst, LPCSTR name)
{
    if (IS_INTRESOURCE(name)) return tt_LoadMenuW(inst, (LPCWSTR)name);
    tt::U16 w(name); return tt_LoadMenuW(inst, w.c_str());
}
static WINAPI HMENU tt_LoadMenuIndirectW(const void *t) { return t ? menu_from_template(t, 1 << 20) : nullptr; }


/* ------------------------------------------------------------------ menu bar (stub) */
int tt_menu_bar_height(HWND h, int width)
{
    (void)width;
    tt_window *w = tt_window_get(h);
    menu *m = w ? get_menu(w->menu) : nullptr;
    return m && !m->items.empty() ? metric(15 /* SM_CYMENU */) : 0;
}
void tt_menu_paint_bar(HWND h, HDC dc, const RECT &r) { (void)h; gdi(dc).fill(r, sysbrush(COLOR_MENU)); }
void tt_menu_track_bar(HWND h, POINT screen) { (void)h; (void)screen; }
void tt_menu_track_key(HWND h, WCHAR ch) { (void)h; (void)ch; }

TT_EXPORTS("user32", menu,
    TT_X(CreateMenu), TT_X(CreatePopupMenu), TT_X(IsMenu), TT_X(DestroyMenu), TT_X(AppendMenuW), TT_X(AppendMenuA), TT_X(InsertMenuW),
    TT_X(InsertMenuA), TT_X(ModifyMenuW), TT_X(RemoveMenu), TT_X(DeleteMenu), TT_X(GetMenuItemCount), TT_X(GetMenuItemID), TT_X(GetSubMenu),
    TT_X(GetMenuState), TT_X(CheckMenuItem), TT_X(EnableMenuItem), TT_X(CheckMenuRadioItem), TT_X(GetMenuStringW), TT_X(SetMenuDefaultItem),
    TT_X(GetMenuDefaultItem), TT_X(InsertMenuItemW), TT_X(InsertMenuItemA), TT_X(SetMenuItemInfoW), TT_X(SetMenuItemInfoA),
    TT_X(GetMenuItemInfoW), TT_X(GetMenuItemInfoA), TT_X(GetMenuInfo), TT_X(SetMenuInfo), TT_X(GetMenu), TT_X(SetMenu), TT_X(DrawMenuBar),
    TT_X(GetSystemMenu), TT_X(TrackPopupMenu), TT_X(TrackPopupMenuEx), TT_X(EndMenu), TT_X(LoadMenuW), TT_X(LoadMenuA), TT_X(LoadMenuIndirectW))
