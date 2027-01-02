/*
 * shlwapi window, menu, message box and policy helpers: SHCreateWorkerWindowA/W, SHSetParentHwnd,
 * SHRegisterClassA/W, SHUnregisterClassesA/W, SHIsChildOrSelf, SHPropagateMessage, SHFillRectClr,
 * the menu helpers (SHGetMenuFromID, SHMenuIndexFromID, GetMenuPosFromID, SHRemoveAllSubMenus,
 * SHEnableMenuItem, SHCheckMenuItem, SHLoadMenuPopup), SHMessageBoxCheck(Ex)A/W, ShellMessageBoxA/W,
 * SHGetRestriction/SHRestrictionLookup, SHGetIniStringW/SHSetIniStringW, SHSearchMapInt,
 * SHGetObjectCompatFlags, GetUIVersion, WhichPlatform, SHIsLowMemoryMachine.
 */
#include "shlwapi_int.h"
#include "user.h"
#include "util/k32_alloc.h"
#include "util/guid.h"
#include "util/com_slots.h"
#include "util/com_box.h"
#include "util/code_ptr.h"
#include "util/guest_probe.h"
#include "util/call_refs.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <memory>
#include <new>
#include <pthread.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace shl;
using tt::IUnknown;

namespace {
#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
#define U32(name, ret, ...) SHL_API("user32", name, ret, __VA_ARGS__)
#define ADV(name, ret, ...) SHL_API("advapi32", name, ret, __VA_ARGS__)
constexpr DWORD WS_POPUP_ = 0x80000000, WS_CHILD_ = 0x40000000;
constexpr int GWL_STYLE_ = -16, GWLP_WNDPROC_ = -4;
const HANDLE HKLM = (HANDLE)(ULONG_PTR)0x80000002, HKCU = (HANDLE)(ULONG_PTR)0x80000001;
struct WNDCLASS_ { UINT style; void *proc; int cls_extra, wnd_extra; HINSTANCE inst; HICON icon; HCURSOR cursor; HBRUSH brush; const void *menu, *name; };
struct MENUITEMINFO_ { UINT cbSize, fMask, fType, fState, wID; HMENU hSubMenu; void *hbmpChecked, *hbmpUnchecked; ULONG_PTR dwItemData; WCHAR *dwTypeData; UINT cch; void *hbmpItem; };
struct RECT_ { LONG l, t, r, b; };
HINSTANCE shlwapi_instance() { return (HINSTANCE)SHL_API("kernel32", GetModuleHandleW, HMODULE, const WCHAR *)((const WCHAR *)u"shlwapi.dll"); }
inline bool is_intres(const void *p) { return (ULONG_PTR)p >> 16 == 0; }
} // namespace

/* SHRegisterClass: registers the class unless the instance already has it (TRUE then) */
static WINAPI DWORD tt_SHRegisterClassA(WNDCLASS_ *wc)
{
    if (!wc) return FALSE;
    WNDCLASS_ old;
    if (U32(GetClassInfoA, BOOL, HINSTANCE, const char *, WNDCLASS_ *)(wc->inst, (const char *)wc->name, &old)) return TRUE;
    return U32(RegisterClassA, WORD, const WNDCLASS_ *)(wc);
}
static WINAPI DWORD tt_SHRegisterClassW(WNDCLASS_ *wc)
{
    if (!wc) return FALSE;
    WNDCLASS_ old;
    if (U32(GetClassInfoW, BOOL, HINSTANCE, const WCHAR *, WNDCLASS_ *)(wc->inst, (const WCHAR *)wc->name, &old)) return TRUE;
    return U32(RegisterClassW, WORD, const WNDCLASS_ *)(wc);
}
static WINAPI void tt_SHUnregisterClassesA(HINSTANCE inst, const char **names, int n)
{
    for (; n > 0 && names; n--, names++) U32(UnregisterClassA, BOOL, const char *, HINSTANCE)(*names, inst);
}
static WINAPI void tt_SHUnregisterClassesW(HINSTANCE inst, const WCHAR **names, int n)
{
    for (; n > 0 && names; n--, names++) U32(UnregisterClassW, BOOL, const WCHAR *, HINSTANCE)(*names, inst);
}

/* SHCreateWorkerWindow: a "WorkerA"/"WorkerW" window (shlwapi's class: no style, one LONG_PTR of
 * window bytes, button-face background) holding 'extra' in those bytes, with wndproc as its
 * window procedure if given */
template <bool W> static HWND create_worker(void *wndproc, HWND parent, DWORD exstyle, DWORD style, HMENU menu, LONG_PTR extra)
{
    static const char16_t wname[] = u"WorkerW";
    static const char aname[] = "WorkerA";
    WNDCLASS_ wc = {};
    wc.proc = W ? TT_CACHED_FN("user32", "DefWindowProcW") : TT_CACHED_FN("user32", "DefWindowProcA");
    wc.wnd_extra = sizeof(LONG_PTR);
    wc.inst = shlwapi_instance();
    wc.cursor = U32(LoadCursorW, HCURSOR, HINSTANCE, const WCHAR *)(nullptr, (const WCHAR *)(ULONG_PTR)32512 /* IDC_ARROW */);
    wc.brush = (HBRUSH)(ULONG_PTR)(15 + 1);   /* COLOR_BTNFACE + 1 */
    wc.name = W ? (const void *)wname : (const void *)aname;
    HWND h;
    if (W) {
        tt_SHRegisterClassW(&wc);
        h = U32(CreateWindowExW, HWND, DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *)(
            exstyle, (const WCHAR *)wname, nullptr, style, 0, 0, 0, 0, parent, menu, wc.inst, nullptr);
    } else {
        tt_SHRegisterClassA(&wc);
        h = U32(CreateWindowExA, HWND, DWORD, const char *, const char *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *)(
            exstyle, aname, nullptr, style, 0, 0, 0, 0, parent, menu, wc.inst, nullptr);
    }
    if (h) {
        U32(SetWindowLongPtrW, LONG_PTR, HWND, int, LONG_PTR)(h, 0, extra);
        if (wndproc) {
            if (W) U32(SetWindowLongPtrW, LONG_PTR, HWND, int, LONG_PTR)(h, GWLP_WNDPROC_, (LONG_PTR)wndproc);
            else U32(SetWindowLongPtrA, LONG_PTR, HWND, int, LONG_PTR)(h, GWLP_WNDPROC_, (LONG_PTR)wndproc);
        }
    }
    return h;
}
static WINAPI HWND tt_SHCreateWorkerWindowA(void *proc, HWND parent, DWORD exstyle, DWORD style, HMENU menu, LONG_PTR extra)
{ return create_worker<false>(proc, parent, exstyle, style, menu, extra); }
static WINAPI HWND tt_SHCreateWorkerWindowW(void *proc, HWND parent, DWORD exstyle, DWORD style, HMENU menu, LONG_PTR extra)
{ return create_worker<true>(proc, parent, exstyle, style, menu, extra); }

/* SHSetParentHwnd: a new parent makes the window WS_CHILD (and returns the previous GetParent);
 * no parent makes it WS_POPUP and returns NULL. Nothing changes for a window that already has no
 * parent and gets none. (Windows' results as Wine's ordinal.c records them, incl. its todo_wine
 * cases: Wine returns early when the parent is unchanged.) */
static WINAPI HWND tt_SHSetParentHwnd(HWND h, HWND parent)
{
    if (!h) return nullptr;
    /* GetParent's rule, WS_POPUP first: the owner of a popup, the parent of a child, else none */
    auto get_parent = [](HWND w) -> HWND {
        DWORD st = (DWORD)U32(GetWindowLongW, LONG, HWND, int)(w, GWL_STYLE_);
        if (st & WS_POPUP_) return U32(GetWindow, HWND, HWND, UINT)(w, 4 /* GW_OWNER */);
        if (st & WS_CHILD_) return U32(GetAncestor, HWND, HWND, UINT)(w, 1 /* GA_PARENT */);
        return nullptr;
    };
    auto set_bits = [&](DWORD flags) {
        LONG old = U32(GetWindowLongW, LONG, HWND, int)(h, GWL_STYLE_);
        LONG v = (LONG)(((DWORD)old & ~(WS_CHILD_ | WS_POPUP_)) | flags);
        if (v != old) U32(SetWindowLongW, LONG, HWND, int, LONG)(h, GWL_STYLE_, v);
    };
    HWND old = get_parent(h);
    if (!parent) {
        if (!old) return nullptr;
        set_bits(WS_POPUP_);
        U32(SetParent, HWND, HWND, HWND)(h, nullptr);
        return nullptr;
    }
    set_bits(WS_CHILD_);
    U32(SetParent, HWND, HWND, HWND)(h, parent);
    return old;
}

/* SHIsChildOrSelf: FALSE when child is parent itself or one of its descendants (sic: the name
 * reads the other way round); NULL windows give TRUE */
static WINAPI BOOL tt_SHIsChildOrSelf(HWND parent, HWND child)
{
    if (!parent || !child) return TRUE;
    if (parent == child) return FALSE;
    return !U32(IsChild, BOOL, HWND, HWND)(parent, child);
}
/* SHPropagateMessage: the message to every child window (sent or posted, A/W per window) */
namespace {
struct PropagateData { UINT msg; WPARAM wp; LPARAM lp; BOOL send; };
WINAPI BOOL propagate_proc(HWND h, LPARAM lp)
{
    PropagateData *d = (PropagateData *)lp;
    bool uni = U32(IsWindowUnicode, BOOL, HWND)(h);
    if (d->send) {
        if (uni) U32(SendMessageW, LRESULT, HWND, UINT, WPARAM, LPARAM)(h, d->msg, d->wp, d->lp);
        else U32(SendMessageA, LRESULT, HWND, UINT, WPARAM, LPARAM)(h, d->msg, d->wp, d->lp);
    } else {
        if (uni) U32(PostMessageW, BOOL, HWND, UINT, WPARAM, LPARAM)(h, d->msg, d->wp, d->lp);
        else U32(PostMessageA, BOOL, HWND, UINT, WPARAM, LPARAM)(h, d->msg, d->wp, d->lp);
    }
    return TRUE;
}
} // namespace
static WINAPI void tt_SHPropagateMessage(HWND h, UINT msg, WPARAM wp, LPARAM lp, BOOL send)
{
    if (!h) return;
    PropagateData d = { msg, wp, lp, send };
    U32(EnumChildWindows, BOOL, HWND, void *, LPARAM)(h, (void *)propagate_proc, (LPARAM)&d);
}
/* SHFillRectClr: fill a rectangle with a color (an opaque ExtTextOut, as Windows does it) */
static WINAPI DWORD tt_SHFillRectClr(HDC dc, const RECT_ *r, DWORD color)
{
    DWORD old = SHL_API("gdi32", SetBkColor, DWORD, HDC, DWORD)(dc, color);
    SHL_API("gdi32", ExtTextOutW, BOOL, HDC, int, int, UINT, const RECT_ *, const WCHAR *, UINT, const int *)(dc, 0, 0, 2 /* ETO_OPAQUE */, r, nullptr, 0, nullptr);
    SHL_API("gdi32", SetBkColor, DWORD, HDC, DWORD)(dc, old);
    return 0;
}

/* menus */
static WINAPI HMENU tt_SHGetMenuFromID(HMENU m, UINT id)
{
    MENUITEMINFO_ mi = {};
    mi.cbSize = sizeof mi;
    mi.fMask = 4;   /* MIIM_SUBMENU */
    if (!U32(GetMenuItemInfoW, BOOL, HMENU, UINT, BOOL, MENUITEMINFO_ *)(m, id, FALSE, &mi)) return nullptr;
    return mi.hSubMenu;
}
static WINAPI int tt_GetMenuPosFromID(HMENU m, UINT id)
{
    int n = U32(GetMenuItemCount, int, HMENU)(m);
    for (int i = 0; i < n; i++) {
        MENUITEMINFO_ mi = {};
        mi.cbSize = sizeof mi;
        mi.fMask = 2;   /* MIIM_ID */
        if (U32(GetMenuItemInfoW, BOOL, HMENU, UINT, BOOL, MENUITEMINFO_ *)(m, (UINT)i, TRUE, &mi) && mi.wID == id) return i;
    }
    return -1;
}
static WINAPI DWORD tt_SHMenuIndexFromID(HMENU m, UINT id) { return (DWORD)tt_GetMenuPosFromID(m, id); }
/* removes (does not destroy) every item that opens a submenu; the result is -1, as Windows */
static WINAPI DWORD tt_SHRemoveAllSubMenus(HMENU m)
{
    int i = U32(GetMenuItemCount, int, HMENU)(m) - 1;
    for (; i >= 0; i--)
        if (U32(GetSubMenu, HMENU, HMENU, int)(m, i)) U32(RemoveMenu, BOOL, HMENU, UINT, UINT)(m, (UINT)i, 0x400 /* MF_BYPOSITION */);
    return (DWORD)i;
}
static WINAPI UINT tt_SHEnableMenuItem(HMENU m, UINT id, BOOL enable)
{ return (UINT)U32(EnableMenuItem, BOOL, HMENU, UINT, UINT)(m, id, enable ? 0 /* MF_ENABLED */ : 1 /* MF_GRAYED */); }
static WINAPI DWORD tt_SHCheckMenuItem(HMENU m, UINT id, BOOL check)
{ return U32(CheckMenuItem, DWORD, HMENU, UINT, UINT)(m, id, check ? 8 /* MF_CHECKED */ : 0); }
/* SHLoadMenuPopup: whether the menu resource loads (it is destroyed again) */
static WINAPI BOOL tt_SHLoadMenuPopup(HINSTANCE inst, const WCHAR *name)
{
    HMENU m = U32(LoadMenuW, HMENU, HINSTANCE, const WCHAR *)(inst, name);
    if (!m) return FALSE;
    if (U32(GetSubMenu, HMENU, HMENU, int)(m, 0)) U32(RemoveMenu, BOOL, HMENU, UINT, UINT)(m, 0, 0x400);
    U32(DestroyMenu, BOOL, HMENU)(m);
    return TRUE;
}

/* SHMessageBoxCheck: a message box with an "In the future, do not show me this dialog box" check
 * box. Ticked when a button closes it: HKCU\...\Explorer\LowRegistry\DontShowMeThisDialogAgain\<id> =
 * "NO" (where Windows records it since Vista; the pre-Vista key without LowRegistry is read too), and
 * from then on the call returns iDefault without showing anything. The button clicked is returned
 * (IDOK, IDCANCEL, IDYES, IDNO; the close box and Escape give IDCANCEL), -1 when no box can be shown.
 * (Before: no check box, the value was only read, so a box could never be turned off.) */
static const char16_t dont_show_key[] = u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\LowRegistry\\DontShowMeThisDialogAgain";
static const char16_t dont_show_key_old[] = u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\DontShowMeThisDialogAgain";
constexpr int IDC_DONT_SHOW = 0x3001, IDC_MSG_TEXT = 0x3002, IDC_MSG_ICON = 0x3003;
/* suppressed: the value reads as false (SHRegGetBoolUSValue: "no"/"false"/"0", or a DWORD 0) */
static bool dont_show(const WCHAR *id)
{
    if (!id) return false;
    for (const char16_t *key : { dont_show_key, dont_show_key_old }) {
        BYTE v[64] = {}; DWORD n = sizeof v - 2, type = 0;
        if (ADV(RegGetValueW, LONG, HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *)(HKCU, (const WCHAR *)key, id, 0x1000001a /* RRF_RT_REG_SZ | RRF_RT_REG_DWORD | RRF_NOEXPAND */, &type, v, &n))
            continue;
        if (type == 4 /* REG_DWORD */) return *(DWORD *)v == 0;
        const WCHAR *w = (const WCHAR *)v;
        return !sicmp(w, (const WCHAR *)u"NO") || !sicmp(w, (const WCHAR *)u"FALSE") || !sicmp(w, (const WCHAR *)u"0");
    }
    return false;
}
struct MsgCheck {
    LONG refs = 1;
    std::u16string id;
    bool has_id = false;
    UINT type = 0;
    HWND bound_hwnd = nullptr;
};
static pthread_mutex_t msgcheck_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, MsgCheck *> g_msgchecks;
static std::unordered_set<MsgCheck *> g_msgcheck_valid;
static void msgcheck_unref(void *p)
{
    MsgCheck *m = static_cast<MsgCheck *>(p);
    if (m && __atomic_sub_fetch(&m->refs, 1, __ATOMIC_ACQ_REL) == 0) delete m;
}
static void msgcheck_box_cleanup(void *p)
{
    MsgCheck *m = static_cast<MsgCheck *>(p);
    if (!m) return;
    MsgCheck *detached = nullptr;
    {
        tt::SysvScopedLock l(msgcheck_lock);
        g_msgcheck_valid.erase(m);
        if (m->bound_hwnd && !tt_window_get(m->bound_hwnd)) {
            auto it = g_msgchecks.find(m->bound_hwnd);
            if (it != g_msgchecks.end() && it->second == m) {
                detached = it->second;
                g_msgchecks.erase(it);
            }
            m->bound_hwnd = nullptr;
        }
    }
    if (detached) msgcheck_unref(detached);
    msgcheck_unref(m);
}
static WINAPI INT_PTR msgcheck_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x110 /* WM_INITDIALOG */) {
        UINT ic = 0;
        {
            tt::SysvScopedLock l(msgcheck_lock);
            auto it = g_msgchecks.find(h);
            MsgCheck *m = it != g_msgchecks.end() ? it->second : nullptr;
            if (!m) {
                auto *cand = (MsgCheck *)lp;
                if (!cand || g_msgcheck_valid.find(cand) == g_msgcheck_valid.end() || cand->bound_hwnd) return FALSE;
                if (!tt::try_hash_insert_probe(g_msgchecks)) return FALSE;
                m = cand;
                __atomic_add_fetch(&m->refs, 1, __ATOMIC_RELAXED);
                m->bound_hwnd = h;
                g_msgchecks[h] = m;
            }
            ic = (m->type >> 4) & 0xF;
        }
        static const WORD icons[] = { 0, 32513 /* IDI_HAND */, 32514 /* IDI_QUESTION */, 32515 /* IDI_EXCLAMATION */, 32516 /* IDI_ASTERISK */ };
        if (ic >= 1 && ic <= 4) {
            HICON i = U32(LoadIconW, HICON, HINSTANCE, const WCHAR *)(nullptr, (const WCHAR *)(ULONG_PTR)icons[ic]);
            U32(SendDlgItemMessageW, LRESULT, HWND, int, UINT, WPARAM, LPARAM)(h, IDC_MSG_ICON, 0x170 /* STM_SETICON */, (WPARAM)i, 0);
        }
        return TRUE;
    }
    if (msg == 0x0082 /* WM_NCDESTROY */) {
        MsgCheck *m = nullptr;
        {
            tt::SysvScopedLock l(msgcheck_lock);
            auto it = g_msgchecks.find(h);
            if (it != g_msgchecks.end()) {
                m = it->second;
                if (m->bound_hwnd == h) m->bound_hwnd = nullptr;
                g_msgchecks.erase(it);
            }
        }
        msgcheck_unref(m);
        return FALSE;
    }
    if (msg == 0x111 /* WM_COMMAND */) {
        WORD id = (WORD)(wp);
        if (id != 1 && id != 2 && id != 6 && id != 7) return FALSE;   /* IDOK IDCANCEL IDYES IDNO */
        bool has_id = false;
        {
            tt::SysvScopedLock l(msgcheck_lock);
            auto it = g_msgchecks.find(h);
            has_id = it != g_msgchecks.end() && it->second->has_id;
        }
        if (has_id && U32(IsDlgButtonChecked, UINT, HWND, int)(h, IDC_DONT_SHOW) == 1) {
            std::u16string id_copy;
            bool ok = false;
            {
                tt::SysvScopedLock l(msgcheck_lock);
                auto it = g_msgchecks.find(h);
                if (it != g_msgchecks.end() && it->second->has_id) { ok = true; id_copy = it->second->id; }
            }
            if (ok)
                ADV(RegSetKeyValueW, LONG, HANDLE, const WCHAR *, const WCHAR *, DWORD, const void *, DWORD)(HKCU, (const WCHAR *)dont_show_key, (const WCHAR *)id_copy.c_str(), 1 /* REG_SZ */, u"NO", 6);
        }
        U32(EndDialog, BOOL, HWND, INT_PTR)(h, id);
        return TRUE;
    }
    return FALSE;
}
/* this dialog's procedure as a program reads it (DWLP_DLGPROC): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("shlwapi", dlgproc_msgcheck, (void *)msgcheck_proc)
/* the dialog template: icon, text, check box, the buttons uType asks for (MB_OK, MB_OKCANCEL, MB_YESNO) */
static void put_w(std::vector<WORD> &t, const char16_t *s) { do t.push_back(*s); while (*s++); }
static void put_item(std::vector<WORD> &t, DWORD style, short x, short y, short cx, short cy, WORD id, WORD cls, const char16_t *text)
{
    while (t.size() & 1) t.push_back(0);   /* DWORD aligned */
    style |= 0x50000000;                   /* WS_CHILD | WS_VISIBLE */
    t.push_back((WORD)(style)); t.push_back((WORD)(style >> 16)); t.push_back(0); t.push_back(0);   /* style, exstyle */
    t.push_back((WORD)x); t.push_back((WORD)y); t.push_back((WORD)cx); t.push_back((WORD)cy); t.push_back(id);
    t.push_back(0xFFFF); t.push_back(cls);
    put_w(t, text);
    t.push_back(0);   /* no creation data */
}
static int msgcheck_box(HWND owner, const WCHAR *text, const WCHAR *caption, UINT type, const WCHAR *id)
{
    std::u16string body = text ? (const char16_t *)text : u"";
    /* the text's height: its lines at about 50 characters each */
    int lines = 0;
    for (size_t s = 0; s <= body.size();) {
        size_t e = body.find(u'\n', s); if (e == std::u16string::npos) e = body.size();
        lines += 1 + (int)((e - s) / 50);
        s = e + 1;
    }
    if (lines > 30) lines = 30;
    bool icon = ((type >> 4) & 0xF) >= 1 && ((type >> 4) & 0xF) <= 4;
    short tx = icon ? 36 : 8, th = (short)(lines * 9), cy = (short)(th < 22 ? 22 : th);
    short cbY = (short)(8 + cy + 6), btY = (short)(cbY + 16), h = (short)(btY + 20);
    UINT buttons = type & 0xF;
    std::vector<WORD> t;
    DWORD style = 0x80000000 | 0x00C00000 | 0x00080000 | 0x80 | 0x800 | 0x40;   /* WS_POPUP WS_CAPTION WS_SYSMENU DS_MODALFRAME DS_CENTER DS_SETFONT */
    WORD n = (WORD)((icon ? 1 : 0) + 2 + (buttons == 0 ? 1 : 2));
    t.push_back((WORD)(style)); t.push_back((WORD)(style >> 16)); t.push_back(0); t.push_back(0);
    t.push_back(n); t.push_back(0); t.push_back(0); t.push_back(260); t.push_back((WORD)h);
    t.push_back(0); t.push_back(0);   /* no menu, the dialog class */
    put_w(t, caption ? (const char16_t *)caption : u"Error!");
    t.push_back(8); put_w(t, u"MS Shell Dlg");
    if (icon) put_item(t, 0x3 /* SS_ICON */, 8, 8, 21, 20, IDC_MSG_ICON, 0x82, u"");
    put_item(t, 0x80 /* SS_NOPREFIX */, tx, 8, (short)(252 - tx), cy, IDC_MSG_TEXT, 0x82, body.c_str());
    put_item(t, 0x3 /* BS_AUTOCHECKBOX */ | 0x10000 /* WS_TABSTOP */, tx, cbY, (short)(252 - tx), 10, IDC_DONT_SHOW, 0x80, u"In the future, do not show me this dialog box");
    if (buttons == 4) {   /* MB_YESNO */
        put_item(t, 0x1 /* BS_DEFPUSHBUTTON */ | 0x10000, 146, btY, 50, 14, 6, 0x80, u"&Yes");
        put_item(t, 0x10000, 202, btY, 50, 14, 7, 0x80, u"&No");
    } else if (buttons == 1) {   /* MB_OKCANCEL */
        put_item(t, 0x1 | 0x10000, 146, btY, 50, 14, 1, 0x80, u"OK");
        put_item(t, 0x10000, 202, btY, 50, 14, 2, 0x80, u"Cancel");
    } else put_item(t, 0x1 | 0x10000, 202, btY, 50, 14, 1, 0x80, u"OK");   /* MB_OK (other values: undefined on Windows) */
    MsgCheck *m = new (std::nothrow) MsgCheck{ 1, id ? std::u16string((const char16_t *)id) : std::u16string(), id != nullptr, type, nullptr };
    if (!m) return -1;
    {
        tt::SysvScopedLock l(msgcheck_lock);
        if (g_msgcheck_valid.find(m) == g_msgcheck_valid.end() && !tt::try_hash_insert_probe(g_msgcheck_valid)) {
            l.unlock();
            delete m;
            return -1;
        }
        g_msgcheck_valid.insert(m);
    }
    tt::UnwindUndo u_m(m, msgcheck_box_cleanup);
    int r = (int)U32(DialogBoxIndirectParamW, INT_PTR, HINSTANCE, const void *, HWND, void *, LPARAM)(shlwapi_instance(), t.data(), owner, (void *)msgcheck_proc, (LPARAM)m);
    u_m.end();
    msgcheck_box_cleanup(m);
    return r;
}
/* a text or caption given as MAKEINTRESOURCE: the program's string resource (review F11: it was read
 * as a string pointer) */
static std::u16string res_or_str(const WCHAR *s)
{
    if (!s) return u"";
    if (!is_intres(s)) return (const char16_t *)s;
    WCHAR buf[1024];
    HINSTANCE exe = (HINSTANCE)SHL_API("kernel32", GetModuleHandleW, HMODULE, const WCHAR *)(nullptr);
    if (U32(LoadStringW, int, HINSTANCE, UINT, WCHAR *, int)(exe, (UINT)(ULONG_PTR)s, buf, 1024) <= 0) buf[0] = 0;
    return (const char16_t *)buf;
}
/* a guest string argument: NULL, a resource ID, or readable up to its terminator */
template <class C> static bool str_arg_ok(const C *s, size_t max = 32768)
{
    size_t n = 0;
    return is_intres(s) || (tt_safe_strnlen(s, sizeof(C), max, &n) && n < max);
}
/* the registry value name: NULL or a readable string (a resource ID is no name) */
template <class C> static bool id_arg_ok(const C *s) { return !s || (!is_intres(s) && str_arg_ok(s, 16384)); }
static WINAPI int tt_SHMessageBoxCheckW(HWND h, const WCHAR *text, const WCHAR *caption, UINT type, int def, const WCHAR *id)
{
    if (!str_arg_ok(text) || !str_arg_ok(caption) || !id_arg_ok(id)) return -1;   /* unreadable: no box */
    if (dont_show(id)) return def;
    std::u16string t = res_or_str(text), c = caption ? res_or_str(caption) : u"Error!";
    /* the same policy as MessageBox (review F1): no compositor or TITANIA_MSGBOX=auto -> MessageBox's
     * logged automatic answer, nothing recorded; a real box only when boxes are shown */
    if (tt_msgbox_auto()) {
        int r = U32(MessageBoxW, int, HWND, const WCHAR *, const WCHAR *, UINT)(h, (const WCHAR *)t.c_str(), (const WCHAR *)c.c_str(), type);
        if (r == 0 && tt_get_last_error() == 1400 /* ERROR_INVALID_WINDOW_HANDLE */)
            tt_set_last_error((type & 0xFFFF0000u) ? (DWORD)ERROR_INVALID_PARAMETER : 0u);
        return r;
    }
    return msgcheck_box(h, (const WCHAR *)t.c_str(), (const WCHAR *)c.c_str(), type, id);
}
static WINAPI int tt_SHMessageBoxCheckA(HWND h, const char *text, const char *caption, UINT type, int def, const char *id)
{
    if (!str_arg_ok(text) || !str_arg_ok(caption) || !id_arg_ok(id)) return -1;
    wstr t = is_intres(text) ? wstr() : to_w(text), c = is_intres(caption) ? wstr() : to_w(caption), i = to_w(id);
    const WCHAR *tw = is_intres(text) ? (const WCHAR *)text : t.c_str(), *cw = is_intres(caption) ? (const WCHAR *)caption : c.c_str();
    return tt_SHMessageBoxCheckW(h, tw, cw, type, def, id ? i.c_str() : nullptr);
}

/* SHMessageBoxCheckEx (#291/#292): the program's own dialog template (hInst, name) with SHMessageBoxCheck's
 * "do not show again" behaviour. Its procedure (optional) sees WM_INITDIALOG with the program's lParam and
 * every other message; Yes and No close as IDOK and IDCANCEL; a ticked check box (control 0x1202, the ID of
 * Windows' shlwapi template, as Wine's resource.h) records the suppression; the procedure may keep the dialog
 * open by handling the command. Suppressed, or in a run nobody can answer, iRet comes back at once. */
struct MsgCheckEx {
    LONG refs = 1;
    void *proc = nullptr;
    LPARAM lp = 0;
    std::u16string id;
    bool has_id = false;
    HWND bound_hwnd = nullptr;
};
static std::unordered_map<HWND, MsgCheckEx *> g_msgcheckexs;
static std::unordered_set<MsgCheckEx *> g_msgcheckex_valid;
static void msgcheckex_unref(void *p)
{
    MsgCheckEx *m = static_cast<MsgCheckEx *>(p);
    if (m && __atomic_sub_fetch(&m->refs, 1, __ATOMIC_ACQ_REL) == 0) delete m;
}
static void msgcheckex_box_cleanup(void *p)
{
    MsgCheckEx *m = static_cast<MsgCheckEx *>(p);
    if (!m) return;
    MsgCheckEx *detached = nullptr;
    {
        tt::SysvScopedLock l(msgcheck_lock);
        g_msgcheckex_valid.erase(m);
        if (m->bound_hwnd && !tt_window_get(m->bound_hwnd)) {
            auto it = g_msgcheckexs.find(m->bound_hwnd);
            if (it != g_msgcheckexs.end() && it->second == m) {
                detached = it->second;
                g_msgcheckexs.erase(it);
            }
            m->bound_hwnd = nullptr;
        }
    }
    if (detached) msgcheckex_unref(detached);
    msgcheckex_unref(m);
}
constexpr int IDC_DONT_SHOW_EX = 0x1202;
static INT_PTR call_dlgproc(void *proc, HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (!proc || !tt_code_callable(proc)) return 0;
    tt::AppCall app;
    return ((INT_PTR (WINAPI *)(HWND, UINT, WPARAM, LPARAM))proc)(h, msg, wp, lp);
}
static WINAPI INT_PTR msgcheckex_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x110 /* WM_INITDIALOG */) {
        void *proc = nullptr;
        LPARAM mlp = 0;
        {
            tt::SysvScopedLock l(msgcheck_lock);
            auto it = g_msgcheckexs.find(h);
            MsgCheckEx *m = it != g_msgcheckexs.end() ? it->second : nullptr;
            if (!m) {
                auto *cand = (MsgCheckEx *)lp;
                if (!cand || g_msgcheckex_valid.find(cand) == g_msgcheckex_valid.end() || cand->bound_hwnd) return FALSE;
                if (!tt::try_hash_insert_probe(g_msgcheckexs)) return FALSE;
                m = cand;
                __atomic_add_fetch(&m->refs, 1, __ATOMIC_RELAXED);
                m->bound_hwnd = h;
                g_msgcheckexs[h] = m;
            }
            proc = m->proc;
            mlp = m->lp;
        }
        return proc ? call_dlgproc(proc, h, msg, wp, mlp) : TRUE;
    }
    if (msg == 0x0082 /* WM_NCDESTROY */) {
        MsgCheckEx *m = nullptr;
        void *proc = nullptr;
        {
            tt::SysvScopedLock l(msgcheck_lock);
            auto it = g_msgcheckexs.find(h);
            if (it != g_msgcheckexs.end()) {
                m = it->second;
                proc = m->proc;
                if (m->bound_hwnd == h) m->bound_hwnd = nullptr;
                g_msgcheckexs.erase(it);
            }
        }
        msgcheckex_unref(m);
        return proc ? call_dlgproc(proc, h, msg, wp, lp) : FALSE;
    }
    void *proc = nullptr;
    bool has_id = false;
    {
        tt::SysvScopedLock l(msgcheck_lock);
        auto it = g_msgcheckexs.find(h);
        if (it != g_msgcheckexs.end()) {
            proc = it->second->proc;
            has_id = it->second->has_id;
        }
    }
    if (msg == 0x111 /* WM_COMMAND */) {
        WORD id = (WORD)wp;
        if (id == 6 /* IDYES */) wp = (wp & ~(WPARAM)0xFFFF) | 1 /* IDOK */;
        else if (id == 7 /* IDNO */) wp = (wp & ~(WPARAM)0xFFFF) | 2 /* IDCANCEL */;
        if (id == 1 || id == 2 || id == 6 || id == 7) {
            if (has_id && U32(IsDlgButtonChecked, UINT, HWND, int)(h, IDC_DONT_SHOW_EX) == 1) {
                std::u16string id_copy;
                bool ok = false;
                {
                    tt::SysvScopedLock l(msgcheck_lock);
                    auto it = g_msgcheckexs.find(h);
                    if (it != g_msgcheckexs.end() && it->second->has_id) { ok = true; id_copy = it->second->id; }
                }
                if (ok)
                    ADV(RegSetKeyValueW, LONG, HANDLE, const WCHAR *, const WCHAR *, DWORD, const void *, DWORD)(HKCU, (const WCHAR *)dont_show_key, (const WCHAR *)id_copy.c_str(), 1 /* REG_SZ */, u"NO", 6);
            }
            if (!proc || !call_dlgproc(proc, h, msg, wp, lp))
                U32(EndDialog, BOOL, HWND, INT_PTR)(h, (INT_PTR)wp);
            return TRUE;
        }
    }
    return proc ? call_dlgproc(proc, h, msg, wp, lp) : FALSE;
}
TT_IMAGE_PROCS("shlwapi", dlgproc_msgcheckex, (void *)msgcheckex_proc)
static WINAPI INT_PTR tt_SHMessageBoxCheckExW(HWND h, HINSTANCE inst, const WCHAR *name, void *proc, LPARAM lp, INT_PTR ret, const WCHAR *id)
{
    if (!id_arg_ok(id) || !str_arg_ok(name)) return -1;   /* unreadable key or template name: no dialog */
    if (dont_show(id)) return ret;
    if (tt_msgbox_auto()) return ret;   /* the program's dialog cannot be answered: its "not shown" value */
    MsgCheckEx *m = new (std::nothrow) MsgCheckEx{ 1, proc, lp, id ? std::u16string((const char16_t *)id) : std::u16string(), id != nullptr, nullptr };
    if (!m) return -1;
    {
        tt::SysvScopedLock l(msgcheck_lock);
        if (g_msgcheckex_valid.find(m) == g_msgcheckex_valid.end() && !tt::try_hash_insert_probe(g_msgcheckex_valid)) {
            l.unlock();
            delete m;
            return -1;
        }
        g_msgcheckex_valid.insert(m);
    }
    tt::UnwindUndo u_m(m, msgcheckex_box_cleanup);
    INT_PTR r = U32(DialogBoxParamW, INT_PTR, HINSTANCE, const WCHAR *, HWND, void *, LPARAM)(inst, name, h, (void *)msgcheckex_proc, (LPARAM)m);
    u_m.end();
    msgcheckex_box_cleanup(m);
    return r;
}
static WINAPI INT_PTR tt_SHMessageBoxCheckExA(HWND h, HINSTANCE inst, const char *name, void *proc, LPARAM lp, INT_PTR ret, const char *id)
{
    if (!id_arg_ok(id) || !str_arg_ok(name)) return -1;
    wstr n = is_intres(name) ? wstr() : to_w(name), i = to_w(id);
    return tt_SHMessageBoxCheckExW(h, inst, is_intres(name) ? (const WCHAR *)name : n.c_str(), proc, lp, ret, id ? i.c_str() : nullptr);
}

/* ShellMessageBox: text and caption may be string resource IDs of hInst; the text is a FormatMessage
 * template for the variable arguments; no caption takes the owner window's title. The A version
 * formats with FormatMessageA on the ANSI template, so its %1 inserts are char strings (review M2;
 * bug: it went through FormatMessageW, which read them as WCHAR strings). */
static const WCHAR *caption_or_title(HWND h, const WCHAR *c, WCHAR *title)
{
    if (c && *c) return c;
    title[0] = 0;
    if (h) U32(GetWindowTextW, int, HWND, WCHAR *, int)(h, title, 255);
    title[255] = 0;
    return title;
}
static int shell_message_box(HINSTANCE inst, HWND h, const WCHAR *text, const WCHAR *caption, UINT type, tt_va_list ap)
{
    WCHAR tbuf[1024], cbuf[256], title[256] = {};
    auto load = [&](const WCHAR *s, WCHAR *buf, int cap) -> const WCHAR * {
        if (!s || !is_intres(s)) return s;
        if (U32(LoadStringW, int, HINSTANCE, UINT, WCHAR *, int)(inst, (UINT)(ULONG_PTR)s, buf, cap) <= 0) buf[0] = 0;
        return buf;
    };
    const WCHAR *t = load(text, tbuf, 1024), *c = caption_or_title(h, load(caption, cbuf, 256), title);
    WCHAR *msg = nullptr;
    if (t) SHL_API("kernel32", FormatMessageW, DWORD, DWORD, const void *, DWORD, DWORD, WCHAR *, DWORD, tt_va_list *)(
        0x500 /* FORMAT_MESSAGE_FROM_STRING | ALLOCATE_BUFFER */, t, 0, 0, (WCHAR *)&msg, 0, &ap);
    int r = U32(MessageBoxW, int, HWND, const WCHAR *, const WCHAR *, UINT)(h, msg ? msg : t, c, type);
    if (msg) tt_LocalFree(msg);
    return r;
}
static CDECL int tt_ShellMessageBoxW(HINSTANCE inst, HWND h, const WCHAR *text, const WCHAR *caption, UINT type, ...)
{
    tt_va_list ap; tt_va_start(ap, type);
    int r = shell_message_box(inst, h, text, caption, type, ap);
    tt_va_end(ap);
    return r;
}
static CDECL int tt_ShellMessageBoxA(HINSTANCE inst, HWND h, const char *text, const char *caption, UINT type, ...)
{
    char tbuf[1024], cbuf[256];
    auto load = [&](const char *s, char *buf, int cap) -> const char * {
        if (!s || !is_intres(s)) return s;
        if (U32(LoadStringA, int, HINSTANCE, UINT, char *, int)(inst, (UINT)(ULONG_PTR)s, buf, cap) <= 0) buf[0] = 0;
        return buf;
    };
    const char *t = load(text, tbuf, 1024), *c = load(caption, cbuf, 256);
    char *msg = nullptr;
    tt_va_list ap; tt_va_start(ap, type);
    if (t) SHL_API("kernel32", FormatMessageA, DWORD, DWORD, const void *, DWORD, DWORD, char *, DWORD, tt_va_list *)(
        0x500 /* FORMAT_MESSAGE_FROM_STRING | ALLOCATE_BUFFER */, t, 0, 0, (char *)&msg, 0, &ap);
    tt_va_end(ap);
    wstr tw = to_w(msg ? msg : t), cw = to_w(c);
    if (msg) tt_LocalFree(msg);
    WCHAR title[256] = {};
    return U32(MessageBoxW, int, HWND, const WCHAR *, const WCHAR *, UINT)(h, t ? tw.c_str() : nullptr, caption_or_title(h, c ? cw.c_str() : nullptr, title), type);
}

/* SHGetRestriction: a policy DWORD from HKLM (else HKCU) ...\Policies\<sub>\<value>; 0 if unset */
static WINAPI DWORD tt_SHGetRestriction(const WCHAR *key, const WCHAR *sub, const WCHAR *value)
{
    static const char16_t policies[] = u"Software\\Microsoft\\Windows\\CurrentVersion\\Policies";
    std::u16string key_s, sub_s, val_s;
    if (key) {
        if (!tt_peek_guest_wstr(key, key_s)) return 0;
    } else {
        key_s = policies;
    }
    if (sub && !tt_peek_guest_wstr(sub, sub_s)) return 0;
    if (value && !tt_peek_guest_wstr(value, val_s)) return 0;
    std::u16string path = key_s;
    if (!sub_s.empty()) { path += u'\\'; path += sub_s; }
    auto get = ADV(RegGetValueW, LONG, HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    const WCHAR *valp = value ? (const WCHAR *)val_s.c_str() : nullptr;
    DWORD v = 0, n = sizeof v;
    if (!get(HKLM, (const WCHAR *)path.c_str(), valp, 0x18 /* RRF_RT_REG_DWORD | RRF_RT_REG_BINARY */, nullptr, &v, &n)) return v;
    n = sizeof v; v = 0;
    if (!get(HKCU, (const WCHAR *)path.c_str(), valp, 0x18, nullptr, &v, &n)) return v;
    return 0;
}
/* SHRestrictionLookup: a policy table ({id, app, value} up to id 0) with a parallel cache
 * (~0 = not read yet) */
struct POLICYDATA_ { DWORD policy; const WCHAR *app, *key; };
static WINAPI DWORD tt_SHRestrictionLookup(DWORD policy, const WCHAR *initial, const POLICYDATA_ *table, DWORD *cache,
                                           ULONG_PTR /* a5 */, ULONG_PTR /* a6 */)
{
    if (!table || !cache) return 0;
    std::u16string init_s;
    if (initial && !tt_peek_guest_wstr(initial, init_s)) return 0;
    const WCHAR *initp = initial ? (const WCHAR *)init_s.c_str() : nullptr;
    for (size_t i = 0; i < 4096; i++, table++, cache++) {
        if (!tt_mem_readable(table, sizeof(*table))) return 0;
        POLICYDATA_ pd{};
        memcpy(&pd, table, sizeof(pd));
        if (!pd.policy) break;
        if (pd.policy == policy) {
            if (!tt_mem_writable(cache, sizeof(*cache))) return 0;
            DWORD cur = *cache;
            if (cur == ~0u) {
                cur = tt_SHGetRestriction(initp, pd.app, pd.key);
                *cache = cur;
            }
            return cur;
        }
    }
    return 0;
}

/* SHGetIniStringW: one profile string (the key list when key is NULL, of which the length of the
 * first name is returned); "" and 0 when missing. SHSetIniStringW: WritePrivateProfileStringW. */
static WINAPI DWORD tt_SHGetIniStringW(const WCHAR *app, const WCHAR *key, WCHAR *out, DWORD len, const WCHAR *file)
{
    if (!len || !out) return 0;
    auto gpps = SHL_API("kernel32", GetPrivateProfileStringW, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, const WCHAR *);
    if (app && key) {
        DWORD r = gpps(app, key, nullptr, out, len, file);
        if (!r) {
            if (tt_mem_writable(out, sizeof(WCHAR))) out[0] = 0;
            return 0;
        }
        return (DWORD)slen(out);
    }
    /* Key/section list: only the first name is returned; cap temp buffer to avoid 32-bit len+1 wrap and OOM */
    DWORD cap = len < 65536u ? len : 65536u;
    std::unique_ptr<WCHAR[]> buf(new (std::nothrow) WCHAR[(size_t)cap + 1u]());
    if (!buf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    DWORD r = gpps(app, key, nullptr, buf.get(), cap, file);
    if (!r) {
        if (tt_mem_writable(out, sizeof(WCHAR))) out[0] = 0;
        return 0;
    }
    size_t n = slen(buf.get());
    if (n >= len) n = (size_t)len - 1u;
    if (!tt_mem_writable(out, (n + 1u) * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    put(out, buf.get(), n, len);
    return (DWORD)n;
}
static WINAPI BOOL tt_SHSetIniStringW(const WCHAR *app, const WCHAR *key, const WCHAR *val, const WCHAR *file)
{
    return SHL_API("kernel32", WritePrivateProfileStringW, BOOL, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *)(app, key, val, file);
}

/* SHSearchMapInt: the value paired with the first matching key, else -1 */
static WINAPI int tt_SHSearchMapInt(const int *keys, const int *values, int n, int key)
{
    if (!keys || !values) return -1;
    for (int i = 0; i < n; i++) if (keys[i] == key) return values[i];
    return -1;
}

/* SHGetObjectCompatFlags: the OBJCOMPATFLAGs a shell extension class has under
 * HKLM\...\ShellCompatibility\Objects\{clsid} (value names); the CLSID may come from the object's
 * IPersist::GetClassID */
static WINAPI DWORD tt_SHGetObjectCompatFlags(IUnknown *obj, const GUID *clsid)
{
    static const struct { const char *name; DWORD flag; } names[] = {
        { "OTNEEDSSFCACHE", 0x1 }, { "NO_WEBVIEW", 0x2 }, { "UNBINDABLE", 0x4 }, { "PINDLL", 0x8 }, { "NEEDSFILESYSANCESTOR", 0x10 },
        { "NOTAFILESYSTEM", 0x20 }, { "CTXMENU_NOVERBS", 0x40 }, { "CTXMENU_LIMITEDQI", 0x80 }, { "COCREATESHELLFOLDERONLY", 0x100 },
        { "NEEDSSTORAGEANCESTOR", 0x200 }, { "NOLEGACYWEBVIEW", 0x400 }, { "CTXMENU_XPQCMFLAGS", 0x1000 }, { "NOIPROPERTYSTORE", 0x2000 },
    };
    GUID g{};
    if (!clsid) {
        if (!tt_probe_com_slots(obj, {0}, false)) return 0;
        static const GUID IID_IPersist_ = { 0x0000010c, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
        GUID giid = IID_IPersist_;
        asm volatile("" : "+m"(giid));
        void *p = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = obj->QueryInterface(giid, &p); }
        if (qhr < 0 || !p) return 0;
        tt::CallRefs refs;
        refs.hold(p, [](void *x) { tt::com_release_safe((IUnknown *)x); });
        HRESULT hr = E_FAIL;
        if (tt_probe_com_slots(p, {3}, false)) {
            typedef HRESULT (WINAPI *get_t)(void *, GUID *);
            tt::AppCall app;
            hr = (*(get_t **)p)[3](p, &g);   /* IPersist::GetClassID */
        }
        if (hr < 0) return 0;
        clsid = &g;
    } else {
        if (!tt_probe_read_guid(clsid, &g)) return 0;
        clsid = &g;
    }
    char gbuf[40], path[160];
    tt_guid_format_a(*clsid, gbuf, sizeof gbuf, true, true);
    snprintf(path, sizeof path, "Software\\Microsoft\\Windows\\CurrentVersion\\ShellCompatibility\\Objects\\%s", gbuf);
    wstr wp = to_w(path);
    HANDLE k = nullptr;
    if (ADV(RegOpenKeyExW, LONG, HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)(HKLM, wp.c_str(), 0, 0x20019, &k)) return 0;
    DWORD flags = 0;
    for (DWORD i = 0;; i++) {
        WCHAR name[64]; DWORD n = 64;
        LONG e = ADV(RegEnumValueW, LONG, HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *)(k, i, name, &n, nullptr, nullptr, nullptr, nullptr);
        if (e == 259 /* ERROR_NO_MORE_ITEMS */) break;
        if (e == 234 /* ERROR_MORE_DATA: a name we do not know anyway */) continue;
        if (e) break;   /* any other error ends the walk (review L5; bug: it went on through every index) */
        for (auto &f : names) if (!sicmp(name, to_w(f.name).c_str())) { flags |= f.flag; break; }
    }
    ADV(RegCloseKey, LONG, HANDLE)(k);
    return flags;
}

/* the shell is Windows 10's (shell32 6.x) and integrated */
static WINAPI DWORD tt_GetUIVersion(void) { return 6; }
static WINAPI UINT tt_WhichPlatform(void) { return 2; /* PLATFORM_INTEGRATED */ }
/* SHIsLowMemoryMachine(ILMM_IE4): below 64 MB of physical memory */
static WINAPI BOOL tt_SHIsLowMemoryMachine(DWORD type)
{
    if (type) return FALSE;
    struct { DWORD len, load; uint64_t total, avail, tpage, apage, tvirt, avirt, aext; } ms = { sizeof ms };
    if (!SHL_API("kernel32", GlobalMemoryStatusEx, BOOL, void *)(&ms)) return FALSE;
    return ms.total < 64ull * 1024 * 1024;
}

TT_EXPORTS("shlwapi", shlwapi_ui,
    TT_X(SHRegisterClassA), TT_X(SHRegisterClassW), TT_X(SHUnregisterClassesA), TT_X(SHUnregisterClassesW), TT_X(SHCreateWorkerWindowA),
    TT_X(SHCreateWorkerWindowW), TT_X(SHSetParentHwnd), TT_X(SHIsChildOrSelf), TT_X(SHPropagateMessage), TT_X(SHFillRectClr),
    TT_X(SHGetMenuFromID), TT_X(GetMenuPosFromID), TT_X(SHMenuIndexFromID), TT_X(SHRemoveAllSubMenus), TT_X(SHEnableMenuItem),
    TT_X(SHCheckMenuItem), TT_X(SHLoadMenuPopup), TT_X(SHMessageBoxCheckW), TT_X(SHMessageBoxCheckA), TT_X(SHMessageBoxCheckExW), TT_X(SHMessageBoxCheckExA), TT_X(ShellMessageBoxW),
    TT_X(ShellMessageBoxA), TT_X(SHGetRestriction), TT_X(SHRestrictionLookup), TT_X(SHGetIniStringW), TT_X(SHSetIniStringW),
    TT_X(SHSearchMapInt), TT_X(SHGetObjectCompatFlags), TT_X(GetUIVersion), TT_X(WhichPlatform), TT_X(SHIsLowMemoryMachine))
