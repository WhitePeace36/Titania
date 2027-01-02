/*
 * comdlg32 remaining dialogs (8 exports):
 *   FindTextA/W, ReplaceTextA/W (modeless Win32 dialogs sending FINDMSGSTRING),
 *   ChooseColorA/W (modal RGB color picker dialog),
 *   ChooseFontA/W (modal font face/style/size/effects picker dialog).
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/stdcall_takes.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include "controls_ref.h"
#include "ui.h"
#include <mutex>
#include <new>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <string.h>
#include <unordered_map>
#include <vector>

void tt_comdlg_set_error(DWORD e); /* src/comdlg.cpp */

namespace {

typedef std::basic_string<WCHAR> cd_wstr;

#if !TT_64
#pragma pack(push, 1)
#endif
struct FINDREPLACE_ {
    DWORD lStructSize;
    HWND hwndOwner;
    HINSTANCE hInstance;
    DWORD Flags;
    void *lpstrFindWhat;
    void *lpstrReplaceWith;
    WORD wFindWhatLen;
    WORD wReplaceWithLen;
    LPARAM lCustData;
    void *lpfnHook;
    const void *lpTemplateName;
};
struct CHOOSECOLOR_ {
    DWORD lStructSize;
    HWND hwndOwner;
    HWND hInstance;
    DWORD rgbResult;
    DWORD *lpCustColors;
    DWORD Flags;
    LPARAM lCustData;
    void *lpfnHook;
    const void *lpTemplateName;
};
struct CHOOSEFONT_ {
    DWORD lStructSize;
    HWND hwndOwner;
    HDC hDC;
    void *lpLogFont;
    INT iPointSize;
    DWORD Flags;
    DWORD rgbColors;
    LPARAM lCustData;
    void *lpfnHook;
    const void *lpTemplateName;
    HINSTANCE hInstance;
    void *lpszStyle;
    WORD nFontType;
    WORD pad;
    INT nSizeMin;
    INT nSizeMax;
};
#if !TT_64
#pragma pack(pop)
#endif

static_assert(sizeof(FINDREPLACE_) == (TT_64 ? 80 : 40), "FINDREPLACE ABI");
static_assert(sizeof(CHOOSECOLOR_) == (TT_64 ? 72 : 36), "CHOOSECOLOR ABI");
static_assert(sizeof(CHOOSEFONT_) == (TT_64 ? 104 : 60), "CHOOSEFONT ABI");

struct LOGFONTA_ {
    LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight;
    BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily;
    char lfFaceName[32];
};
struct LOGFONTW_ {
    LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight;
    BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily;
    WCHAR lfFaceName[32];
};
static_assert(sizeof(LOGFONTA_) == 60 && sizeof(LOGFONTW_) == 92, "LOGFONT ABI");

/* CommDlgExtendedError codes */
enum : DWORD {
    CDERR_DIALOGFAILURE_ = 0xFFFF,
    CDERR_STRUCTSIZE_ = 1,
    CDERR_INITIALIZATION_ = 2,
    CDERR_MEMALLOCFAILURE_ = 0x0009,
    CDERR_NOHOOK_ = 0x000B,
    CDERR_NOHINSTANCE_ = 0x0004,
    CDERR_FINDRESFAILURE_ = 0x0006,
    CFERR_NOFONTS_ = 0x2001,
    CFERR_MAXLESSTHANMIN_ = 0x2002,
    FRERR_BUFFERLENGTHZERO_ = 0x4001,
};

/* FindReplace flags */
enum : DWORD {
    FR_DOWN_ = 0x00000001,
    FR_WHOLEWORD_ = 0x00000002,
    FR_MATCHCASE_ = 0x00000004,
    FR_FINDNEXT_ = 0x00000008,
    FR_REPLACE_ = 0x00000010,
    FR_REPLACEALL_ = 0x00000020,
    FR_DIALOGTERM_ = 0x00000040,
    FR_ENABLEHOOK_ = 0x00000100,
    FR_ENABLETEMPLATE_ = 0x00000200,
    FR_NOUPDOWN_ = 0x00000400,
    FR_NOMATCHCASE_ = 0x00000800,
    FR_NOWHOLEWORD_ = 0x00001000,
    FR_ENABLETEMPLATEHANDLE_ = 0x00002000,
    FR_HIDEUPDOWN_ = 0x00004000,
    FR_HIDEMATCHCASE_ = 0x00008000,
    FR_HIDEWHOLEWORD_ = 0x00010000,
};

/* ChooseColor flags */
enum : DWORD {
    CC_RGBINIT_ = 0x00000001,
    CC_ENABLEHOOK_ = 0x00000010,
};

/* ChooseFont flags */
enum : DWORD {
    CF_SCREENFONTS_ = 0x00000001,
    CF_PRINTERFONTS_ = 0x00000002,
    CF_ENABLEHOOK_ = 0x00000008,
    CF_INITTOLOGFONTSTRUCT_ = 0x00000040,
    CF_EFFECTS_ = 0x00000100,
    CF_LIMITSIZE_ = 0x00002000,
    CF_NOSCRIPTSEL_ = 0x00800000,
};

/* Standard dlgs.h control IDs */
enum {
    IDOK_ = 1, IDCANCEL_ = 2,
    psh1 = 0x0400, psh2 = 0x0401,
    chx1 = 0x0410, chx2 = 0x0411,
    rad1 = 0x0420, rad2 = 0x0421,
    cmb1 = 0x0470, cmb2 = 0x0471, cmb3 = 0x0472,
    edt1 = 0x0480, edt2 = 0x0481,
    COLOR_RED = 706, COLOR_GREEN = 707, COLOR_BLUE = 708,
};

typedef UINT_PTR (WINAPI *hook_proc_t)(HWND, UINT, WPARAM, LPARAM);
UINT_PTR call_comdlg_hook(void *fn, HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    if (!fn || !tt_code_callable(fn)) return 0;
    tt::AppCall app;
    return ((hook_proc_t)fn)(d, msg, wp, lp);
}

cd_wstr from_acp(const char *s) { if (!s) return cd_wstr(); tt::A16 w(s); return w.c_str() ? cd_wstr(w.c_str()) : cd_wstr(); }
std::string to_acp(const cd_wstr &s) { tt::A8 a(s.c_str()); return a.c_str() ? a.c_str() : ""; }
cd_wstr read_buf_str(const void *p, size_t max_chars, bool wide)
{
    if (!p || !max_chars) return cd_wstr();
    if (wide) {
        const WCHAR *w = (const WCHAR *)p;
        size_t n = 0;
        while (n < max_chars && w[n]) n++;
        return cd_wstr(w, n);
    }
    const char *a = (const char *)p;
    size_t n = strnlen(a, max_chars);
    return from_acp(std::string(a, n).c_str());
}
void write_buf_str(void *p, size_t max_chars, const cd_wstr &s, bool wide)
{
    if (!p || !max_chars) return;
    if (wide) {
        size_t n = s.size() < max_chars - 1 ? s.size() : max_chars - 1;
        memcpy(p, s.c_str(), n * sizeof(WCHAR));
        ((WCHAR *)p)[n] = 0;
    } else {
        std::string a = to_acp(s);
        size_t n = a.size() < max_chars - 1 ? a.size() : max_chars - 1;
        memcpy(p, a.c_str(), n);
        ((char *)p)[n] = 0;
    }
}

LRESULT dlg_send(HWND d, int id, UINT m, WPARAM w, LPARAM l)
{
    UI("user32", SendDlgItemMessageW, LRESULT (WINAPI *)(HWND, int, UINT, WPARAM, LPARAM));
    return SendDlgItemMessageW_ ? SendDlgItemMessageW_(d, id, m, w, l) : 0;
}
void set_item_text(HWND d, int id, const cd_wstr &s)
{
    UI("user32", SetDlgItemTextW, BOOL (WINAPI *)(HWND, int, const WCHAR *));
    if (SetDlgItemTextW_) SetDlgItemTextW_(d, id, s.c_str());
}
cd_wstr get_item_text(HWND d, int id)
{
    UI("user32", GetDlgItemTextW, UINT (WINAPI *)(HWND, int, WCHAR *, int));
    if (!GetDlgItemTextW_) return {};
    LRESULT len = dlg_send(d, id, 0x000E /* WM_GETTEXTLENGTH */, 0, 0);
    if (len < 0) len = 0;
    WCHAR sbuf[256];
    if ((size_t)len < sizeof(sbuf) / sizeof(sbuf[0])) {
        sbuf[0] = 0;
        UINT got = GetDlgItemTextW_(d, id, sbuf, (int)(sizeof(sbuf) / sizeof(sbuf[0])));
        sbuf[got < sizeof(sbuf) / sizeof(sbuf[0]) ? got : (sizeof(sbuf) / sizeof(sbuf[0]) - 1)] = 0;
        return cd_wstr(sbuf);
    }
    size_t want = (size_t)len + 1u;
    if (want > (size_t)INT_MAX) want = (size_t)INT_MAX;
    cd_wstr out;
    if (!tt::try_str_reset_resize(out, want)) return {};
    UINT got = GetDlgItemTextW_(d, id, &out[0], (int)want);
    if (got >= want) got = (UINT)(want - 1u);
    out.resize(got);
    return out;
}
void set_check(HWND d, int id, bool on) { dlg_send(d, id, 0x00F1 /* BM_SETCHECK */, on ? 1 : 0, 0); }
bool is_checked(HWND d, int id) { return dlg_send(d, id, 0x00F0 /* BM_GETCHECK */, 0, 0) == 1; }
void enable_item(HWND d, int id, bool on)
{
    UI("user32", GetDlgItem, HWND (WINAPI *)(HWND, int));
    UI("user32", EnableWindow, BOOL (WINAPI *)(HWND, BOOL));
    if (GetDlgItem_ && EnableWindow_) if (HWND c = GetDlgItem_(d, id)) EnableWindow_(c, on);
}
void show_item(HWND d, int id, bool vis)
{
    UI("user32", GetDlgItem, HWND (WINAPI *)(HWND, int));
    UI("user32", ShowWindow, BOOL (WINAPI *)(HWND, int));
    if (GetDlgItem_ && ShowWindow_) if (HWND c = GetDlgItem_(d, id)) ShowWindow_(c, vis ? 5 : 0);
}
void end_dlg(HWND d, INT_PTR r)
{
    UI("user32", EndDialog, BOOL (WINAPI *)(HWND, INT_PTR));
    if (EndDialog_) EndDialog_(d, r);
}
/* Private HWND -> dialog-state map so guest hooks may freely use DWLP_USER (C4). */
pthread_mutex_t &dlg_state_mu()
{
    static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    return m;
}
using DlgStateMap = std::unordered_map<HWND, void *>;
DlgStateMap *g_dlg_state_map = nullptr;
static WINAPI __attribute__((noinline, cold)) DlgStateMap *dlg_state_map_init_slow()
{
    alignas(DlgStateMap) static unsigned char buf[sizeof(DlgStateMap)];
    static DlgStateMap *mp = new (buf) DlgStateMap();
    __atomic_store_n(&g_dlg_state_map, mp, __ATOMIC_RELEASE);
    return mp;
}
static inline DlgStateMap &dlg_state_map()
{
    DlgStateMap *p = __atomic_load_n(&g_dlg_state_map, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *dlg_state_map_init_slow();
}
void *get_dlg_state(HWND d)
{
    tt::SysvScopedLock g(dlg_state_mu());
    auto &mp = dlg_state_map();
    auto it = mp.find(d);
    return it == mp.end() ? nullptr : it->second;
}
bool set_dlg_state(HWND d, void *p)
{
    tt::SysvScopedLock g(dlg_state_mu());
    auto &mp = dlg_state_map();
    if (!p) { mp.erase(d); return true; }
    auto it = mp.find(d);
    if (it != mp.end()) { it->second = p; return true; }
    if (!tt::try_hash_insert_probe(mp)) return false;
    mp.emplace(d, p);
    return true;
}
void *take_dlg_state(HWND d)
{
    tt::SysvScopedLock g(dlg_state_mu());
    auto &mp = dlg_state_map();
    auto it = mp.find(d);
    if (it == mp.end()) return nullptr;
    void *p = it->second;
    mp.erase(it);
    return p;
}
template <class T> void dlg_ctl_drop(void *p) { if (p) tt::ctl_release((T *)p); }
template <class T> struct DlgPin {
    T *s;
    tt::UnwindUndo *u;
    ~DlgPin() { if (s) { u->end(); tt::ctl_release(s); } }
};
bool has_dlg_state(HWND d)
{
    tt::SysvScopedLock g(dlg_state_mu());
    return dlg_state_map().count(d) != 0;
}
template <class T> bool attach_dlg_state(HWND d, T *s)
{
    tt::SysvScopedLock g(dlg_state_mu());
    auto &mp = dlg_state_map();
    if (mp.count(d) || !tt::try_hash_insert_probe(mp)) return false;
    __atomic_add_fetch(&s->refs, 1u, __ATOMIC_RELAXED);
    mp.emplace(d, s);
    return true;
}
template <class T> T *retain_dlg_state(HWND d)
{
    tt::SysvScopedLock g(dlg_state_mu());
    auto &mp = dlg_state_map();
    auto it = mp.find(d);
    if (it == mp.end() || !it->second) return nullptr;
    auto *s = static_cast<T *>(it->second);
    __atomic_add_fetch(&s->refs, 1u, __ATOMIC_RELAXED);
    return s;
}

enum : WORD { C_BUTTON = 0x80, C_EDIT = 0x81, C_STATIC = 0x82, C_COMBO = 0x85 };
enum : DWORD {
    TAB_ = 0x10000, GROUP_ = 0x20000, GROUPBOX_ = 7, RADIO_ = 9, CHECK_ = 3, DEFPUSH_ = 1,
    DROPLIST_ = 0x200003, EDIT_ = 0x800080,
};
struct dlg_tpl {
    std::vector<WORD> t;
    void w(const char16_t *s) { do t.push_back(*s); while (*s++); }
    dlg_tpl(const char16_t *title, short cx, short cy, bool visible = false)
    {
        DWORD style = 0x80000000u | 0x00C00000u | 0x00080000u | 0x80u | 0x800u | 0x40u | (visible ? 0x10000000u : 0u);
        t = { (WORD)style, (WORD)(style >> 16), 0, 0, 0, 0, 0, (WORD)cx, (WORD)cy, 0, 0 };
        w(title);
        t.push_back(8); w(u"MS Shell Dlg");
    }
    void item(DWORD style, short x, short y, short cx, short cy, WORD id, WORD cls, const char16_t *text)
    {
        while (t.size() & 1) t.push_back(0);
        style |= 0x50000000u;
        t.insert(t.end(), { (WORD)style, (WORD)(style >> 16), 0, 0, (WORD)x, (WORD)y, (WORD)cx, (WORD)cy, id, 0xFFFF, cls });
        w(text);
        t.push_back(0);
        t[4]++;
    }
};

/* ================================================================== FindText / ReplaceText */

struct fr_state : tt::ctl_base {
    FINDREPLACE_ *fr = nullptr;
    bool wide = true;
    bool replace = false;
    UINT find_msg = 0;
};
struct fr_init_arg {
    fr_state *s;
    bool attached;
};

inline __attribute__((always_inline)) tt::CtlRef<fr_state> pin_fr_state(HWND d)
{
    fr_state *s = nullptr;
    {
        tt::SysvScopedLock g(dlg_state_mu());
        auto &mp = dlg_state_map();
        auto it = mp.find(d);
        if (it != mp.end() && it->second) {
            s = (fr_state *)it->second;
            __atomic_add_fetch(&s->refs, 1u, __ATOMIC_RELAXED);
        }
    }
    return tt::CtlRef<fr_state>(s, tt::CtlRef<fr_state>::adopt_t{});
}

void fr_sync_to_caller(HWND d, fr_state *s, DWORD action_flag)
{
    if (!s || s->dead) return;
    tt::CtlRef<fr_state> pin(s);
    FINDREPLACE_ *fr = s->fr;
    if (!fr) return;
    NTSTATUS st = 0;
    if (!tt_probe_write_range(fr, sizeof(FINDREPLACE_), &st)) return;
    bool wide = s->wide, replace = s->replace;
    size_t csz = wide ? sizeof(WCHAR) : 1;
    if (fr->lpstrFindWhat && fr->wFindWhatLen) {
        cd_wstr txt = get_item_text(d, edt1);
        if (!pin.alive() || !tt_probe_write_range(fr, sizeof(FINDREPLACE_), &st)) return;
        if (fr->lpstrFindWhat && fr->wFindWhatLen && tt_probe_write_range(fr->lpstrFindWhat, (size_t)fr->wFindWhatLen * csz, &st))
            write_buf_str(fr->lpstrFindWhat, fr->wFindWhatLen, txt, wide);
    }
    if (replace && fr->lpstrReplaceWith && fr->wReplaceWithLen) {
        cd_wstr txt = get_item_text(d, edt2);
        if (!pin.alive() || !tt_probe_write_range(fr, sizeof(FINDREPLACE_), &st)) return;
        if (fr->lpstrReplaceWith && fr->wReplaceWithLen &&
            tt_probe_write_range(fr->lpstrReplaceWith, (size_t)fr->wReplaceWithLen * csz, &st))
            write_buf_str(fr->lpstrReplaceWith, fr->wReplaceWithLen, txt, wide);
    }
    bool c1 = is_checked(d, chx1);
    if (!pin.alive()) return;
    bool c2 = is_checked(d, chx2);
    if (!pin.alive()) return;
    bool r2 = !replace && is_checked(d, rad2);
    if (!pin.alive() || !tt_probe_write_range(fr, sizeof(FINDREPLACE_), &st)) return;
    fr->Flags &= ~(DWORD)(FR_FINDNEXT_ | FR_REPLACE_ | FR_REPLACEALL_ | FR_DIALOGTERM_ | FR_DOWN_ | FR_WHOLEWORD_ | FR_MATCHCASE_);
    fr->Flags |= action_flag;
    if (c1) fr->Flags |= FR_WHOLEWORD_;
    if (c2) fr->Flags |= FR_MATCHCASE_;
    if (r2) fr->Flags |= FR_DOWN_;
}

INT_PTR WINAPI fr_dlg_proc(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x0110 /* WM_INITDIALOG */) {
        if (has_dlg_state(d)) return FALSE;
        fr_init_arg *arg = (fr_init_arg *)lp;
        if (!arg || !arg->s) return FALSE;
        tt::CtlRef<fr_state> pin(arg->s);
        fr_state *s = pin.get();
        if (!set_dlg_state(d, s)) return FALSE;
        arg->attached = true;
        FINDREPLACE_ *fr = s->fr;
        FINDREPLACE_ fr_snap{};
        if (!fr || !tt_peek_copy(&fr_snap, fr, sizeof(fr_snap))) return FALSE;
        size_t csz = s->wide ? sizeof(WCHAR) : 1;
        if (fr_snap.lpstrFindWhat && fr_snap.wFindWhatLen &&
            tt_mem_readable(fr_snap.lpstrFindWhat, (size_t)fr_snap.wFindWhatLen * csz)) {
            set_item_text(d, edt1, read_buf_str(fr_snap.lpstrFindWhat, fr_snap.wFindWhatLen, s->wide));
            if (!pin.alive()) return FALSE;
        }
        if (s->replace && fr_snap.lpstrReplaceWith && fr_snap.wReplaceWithLen &&
            tt_mem_readable(fr_snap.lpstrReplaceWith, (size_t)fr_snap.wReplaceWithLen * csz)) {
            set_item_text(d, edt2, read_buf_str(fr_snap.lpstrReplaceWith, fr_snap.wReplaceWithLen, s->wide));
            if (!pin.alive()) return FALSE;
        }
        set_check(d, chx1, (fr_snap.Flags & FR_WHOLEWORD_) != 0);
        if (!pin.alive()) return FALSE;
        set_check(d, chx2, (fr_snap.Flags & FR_MATCHCASE_) != 0);
        if (!pin.alive()) return FALSE;
        if (fr_snap.Flags & FR_NOWHOLEWORD_) { enable_item(d, chx1, false); if (!pin.alive()) return FALSE; }
        if (fr_snap.Flags & FR_NOMATCHCASE_) { enable_item(d, chx2, false); if (!pin.alive()) return FALSE; }
        if (fr_snap.Flags & FR_HIDEWHOLEWORD_) { show_item(d, chx1, false); if (!pin.alive()) return FALSE; }
        if (fr_snap.Flags & FR_HIDEMATCHCASE_) { show_item(d, chx2, false); if (!pin.alive()) return FALSE; }
        if (!s->replace) {
            set_check(d, rad1, (fr_snap.Flags & FR_DOWN_) == 0);
            if (!pin.alive()) return FALSE;
            set_check(d, rad2, (fr_snap.Flags & FR_DOWN_) != 0);
            if (!pin.alive()) return FALSE;
            if (fr_snap.Flags & FR_NOUPDOWN_) { enable_item(d, rad1, false); if (!pin.alive()) return FALSE; enable_item(d, rad2, false); if (!pin.alive()) return FALSE; }
            if (fr_snap.Flags & FR_HIDEUPDOWN_) { show_item(d, rad1, false); if (!pin.alive()) return FALSE; show_item(d, rad2, false); if (!pin.alive()) return FALSE; }
        }
        if ((fr_snap.Flags & FR_ENABLEHOOK_) && fr_snap.lpfnHook && tt_code_callable(fr_snap.lpfnHook)) {
            return (INT_PTR)call_comdlg_hook(fr_snap.lpfnHook, d, msg, wp, (LPARAM)fr);
        }
        return TRUE;
    }
    if (msg == 0x0082 /* WM_NCDESTROY */) {
        fr_state *s = (fr_state *)take_dlg_state(d);
        if (s) {
            s->dead = true;
            FINDREPLACE_ fr_snap{};
            void *hook = (s->fr && tt_peek_copy(&fr_snap, s->fr, sizeof(fr_snap)) && (fr_snap.Flags & FR_ENABLEHOOK_)) ? fr_snap.lpfnHook : nullptr;
            tt::ctl_release(s);
            if (hook) call_comdlg_hook(hook, d, msg, wp, lp);
        }
        return FALSE;
    }
    tt::CtlRef<fr_state> pin = pin_fr_state(d);
    fr_state *s = pin.get();
    FINDREPLACE_ fr_snap{};
    if (pin.alive() && s->fr && tt_peek_copy(&fr_snap, s->fr, sizeof(fr_snap)) &&
        (fr_snap.Flags & FR_ENABLEHOOK_) && fr_snap.lpfnHook) {
        UINT_PTR hr = call_comdlg_hook(fr_snap.lpfnHook, d, msg, wp, lp);
        if (hr) return (INT_PTR)hr;
    }
    if (!pin.alive()) return FALSE;
    if (msg == 0x0111 /* WM_COMMAND */) {
        WORD id = (WORD)wp;
        UI("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
        UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
        auto notify_owner = [&]() {
            FINDREPLACE_ cur{};
            if (s->fr && tt_peek_copy(&cur, s->fr, sizeof(cur)) && SendMessageW_ && cur.hwndOwner)
                SendMessageW_(cur.hwndOwner, s->find_msg, 0, (LPARAM)s->fr);
        };
        if (id == IDOK_) {
            fr_sync_to_caller(d, s, FR_FINDNEXT_);
            if (!pin.alive()) return TRUE;
            notify_owner();
            return TRUE;
        }
        if (s->replace && id == psh1) {
            fr_sync_to_caller(d, s, FR_REPLACE_);
            if (!pin.alive()) return TRUE;
            notify_owner();
            return TRUE;
        }
        if (s->replace && id == psh2) {
            fr_sync_to_caller(d, s, FR_REPLACEALL_);
            if (!pin.alive()) return TRUE;
            notify_owner();
            return TRUE;
        }
        if (id == IDCANCEL_) {
            fr_sync_to_caller(d, s, FR_DIALOGTERM_);
            if (!pin.alive()) return TRUE;
            notify_owner();
            if (pin.alive() && DestroyWindow_) DestroyWindow_(d);
            return TRUE;
        }
    } else if (msg == 0x0010 /* WM_CLOSE */) {
        UI("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
        UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
        fr_sync_to_caller(d, s, FR_DIALOGTERM_);
        if (!pin.alive()) return TRUE;
        FINDREPLACE_ cur{};
        if (s->fr && tt_peek_copy(&cur, s->fr, sizeof(cur)) && SendMessageW_ && cur.hwndOwner)
            SendMessageW_(cur.hwndOwner, s->find_msg, 0, (LPARAM)s->fr);
        if (pin.alive() && DestroyWindow_) DestroyWindow_(d);
        return TRUE;
    }
    return FALSE;
}
/* this dialog's procedure as a program reads it (DWLP_DLGPROC): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("comdlg32", dlgproc_fr, (void *)fr_dlg_proc)

HWND find_replace_common(FINDREPLACE_ *fr, bool replace, bool wide)
{
    tt_comdlg_set_error(0);
    NTSTATUS st = 0;
    if (!fr || !tt_probe_read_range(fr, sizeof(FINDREPLACE_), &st) ||
        !tt_probe_write_range(fr, sizeof(FINDREPLACE_), &st)) {
        tt_comdlg_set_error(CDERR_INITIALIZATION_);
        return nullptr;
    }
    if (fr->lStructSize != sizeof(FINDREPLACE_)) {
        tt_comdlg_set_error(CDERR_STRUCTSIZE_);
        return nullptr;
    }
    UI("user32", IsWindow, BOOL (WINAPI *)(HWND));
    if (!fr->hwndOwner || !IsWindow_ || !IsWindow_(fr->hwndOwner)) {
        tt_comdlg_set_error(CDERR_DIALOGFAILURE_);
        return nullptr;
    }
    size_t csz = wide ? sizeof(WCHAR) : 1;
    if (!fr->lpstrFindWhat || fr->wFindWhatLen == 0 || !tt_probe_write_range(fr->lpstrFindWhat, (size_t)fr->wFindWhatLen * csz, &st)) {
        tt_comdlg_set_error(FRERR_BUFFERLENGTHZERO_);
        return nullptr;
    }
    if (replace && (!fr->lpstrReplaceWith || (fr->wReplaceWithLen && !tt_probe_write_range(fr->lpstrReplaceWith, (size_t)fr->wReplaceWithLen * csz, &st)))) {
        tt_comdlg_set_error(FRERR_BUFFERLENGTHZERO_);
        return nullptr;
    }
    if ((fr->Flags & FR_ENABLEHOOK_) && !fr->lpfnHook) {
        tt_comdlg_set_error(CDERR_NOHOOK_);
        return nullptr;
    }
    if (fr->Flags & FR_ENABLETEMPLATEHANDLE_) {
        if (!fr->hInstance) { tt_comdlg_set_error(CDERR_NOHINSTANCE_); return nullptr; }
    } else if (fr->Flags & FR_ENABLETEMPLATE_) {
        if (!fr->hInstance || !fr->lpTemplateName) { tt_comdlg_set_error(CDERR_FINDRESFAILURE_); return nullptr; }
    }

    UI("user32", RegisterWindowMessageW, UINT (WINAPI *)(const WCHAR *));
    UI("user32", CreateDialogIndirectParamW, HWND (WINAPI *)(HINSTANCE, const void *, HWND, void *, LPARAM));
    if (!RegisterWindowMessageW_ || !CreateDialogIndirectParamW_) {
        tt_comdlg_set_error(CDERR_DIALOGFAILURE_);
        return nullptr;
    }

    dlg_tpl t(replace ? u"Replace" : u"Find", 236, replace ? 94 : 62, true);
    t.item(0, 4, 8, 46, 8, 0xFFFF, C_STATIC, u"Fi&nd what:");
    t.item(EDIT_ | TAB_, 52, 6, 120, 12, edt1, C_EDIT, u"");
    t.item(DEFPUSH_ | TAB_, 178, 5, 52, 14, IDOK_, C_BUTTON, u"&Find Next");
    if (replace) {
        t.item(0, 4, 24, 46, 8, 0xFFFF, C_STATIC, u"Re&place with:");
        t.item(EDIT_ | TAB_, 52, 22, 120, 12, edt2, C_EDIT, u"");
        t.item(TAB_, 178, 22, 52, 14, psh1, C_BUTTON, u"&Replace");
        t.item(TAB_, 178, 39, 52, 14, psh2, C_BUTTON, u"Replace &All");
        t.item(TAB_, 178, 56, 52, 14, IDCANCEL_, C_BUTTON, u"Cancel");
        t.item(CHECK_ | TAB_, 4, 44, 100, 10, chx1, C_BUTTON, u"Match &whole word only");
        t.item(CHECK_ | TAB_, 4, 58, 100, 10, chx2, C_BUTTON, u"Match &case");
    } else {
        t.item(TAB_, 178, 22, 52, 14, IDCANCEL_, C_BUTTON, u"Cancel");
        t.item(CHECK_ | TAB_, 4, 26, 98, 10, chx1, C_BUTTON, u"Match &whole word only");
        t.item(CHECK_ | TAB_, 4, 40, 98, 10, chx2, C_BUTTON, u"Match &case");
        t.item(GROUPBOX_, 106, 22, 66, 32, 0xFFFF, C_BUTTON, u"Direction");
        t.item(RADIO_ | TAB_ | GROUP_, 112, 34, 24, 10, rad1, C_BUTTON, u"&Up");
        t.item(RADIO_, 138, 34, 30, 10, rad2, C_BUTTON, u"&Down");
    }

    fr_state *s = new (std::nothrow) fr_state();
    if (!s) {
        tt_comdlg_set_error(CDERR_MEMALLOCFAILURE_);
        return nullptr;
    }
    s->fr = fr;
    s->wide = wide;
    s->replace = replace;
    s->find_msg = RegisterWindowMessageW_((const WCHAR *)u"commdlg_FindReplace");

    fr_init_arg init_arg = { s, false };
    HWND hdlg = CreateDialogIndirectParamW_(nullptr, t.t.data(), fr->hwndOwner, (void *)fr_dlg_proc, (LPARAM)&init_arg);
    if (!hdlg || !init_arg.attached) {
        bool had_dlg = hdlg != nullptr;
        if (hdlg) {
            UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
            if (DestroyWindow_) DestroyWindow_(hdlg);
            hdlg = nullptr;
        }
        if (!init_arg.attached) tt::ctl_release(s);
        tt_comdlg_set_error(had_dlg ? CDERR_MEMALLOCFAILURE_ : CDERR_DIALOGFAILURE_);
    }
    return hdlg;
}

/* ================================================================== ChooseColor */

struct cc_state : tt::ctl_base {
    CHOOSECOLOR_ *cc = nullptr;
    DWORD flags = 0;
    void *hook = nullptr;
    DWORD rgb = 0;
};

static int parse_byte_field(HWND d, int id, int fallback)
{
    cd_wstr s = get_item_text(d, id);
    if (s.empty()) return fallback;
    long v = 0;
    for (WCHAR c : s) {
        if (c < '0' || c > '9') return fallback;
        v = v * 10 + (c - '0');
        if (v > 255) return 255;
    }
    return (int)v;
}

INT_PTR WINAPI cc_dlg_proc(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x0110 /* WM_INITDIALOG */) {
        if (has_dlg_state(d)) return FALSE;
        cc_state *s = (cc_state *)lp;
        if (!s || !attach_dlg_state(d, s)) {
            tt_comdlg_set_error(CDERR_MEMALLOCFAILURE_);
            end_dlg(d, -1);
            return FALSE;
        }
        __atomic_add_fetch(&s->refs, 1u, __ATOMIC_RELAXED);
        tt::UnwindUndo s_undo(s, dlg_ctl_drop<cc_state>);
        DlgPin<cc_state> pin{ s, &s_undo };
        char b[16];
        snprintf(b, sizeof b, "%u", (unsigned)(s->rgb & 0xFF));
        set_item_text(d, COLOR_RED, from_acp(b));
        if (s->dead) return FALSE;
        snprintf(b, sizeof b, "%u", (unsigned)((s->rgb >> 8) & 0xFF));
        set_item_text(d, COLOR_GREEN, from_acp(b));
        if (s->dead) return FALSE;
        snprintf(b, sizeof b, "%u", (unsigned)((s->rgb >> 16) & 0xFF));
        set_item_text(d, COLOR_BLUE, from_acp(b));
        if (s->dead) return FALSE;
        if ((s->flags & CC_ENABLEHOOK_) && s->hook && tt_code_callable(s->hook)) {
            return (INT_PTR)call_comdlg_hook(s->hook, d, msg, wp, (LPARAM)s->cc);
        }
        return TRUE;
    }
    if (msg == 0x0082 /* WM_NCDESTROY */) {
        cc_state *s = (cc_state *)take_dlg_state(d);
        if (s) {
            tt::UnwindUndo drop_undo(s, dlg_ctl_drop<cc_state>);
            DlgPin<cc_state> drop{ s, &drop_undo };
            s->dead = true;
            if ((s->flags & CC_ENABLEHOOK_) && s->hook)
                call_comdlg_hook(s->hook, d, msg, wp, lp);
        }
        return FALSE;
    }
    cc_state *s = retain_dlg_state<cc_state>(d);
    if (!s) return FALSE;
    tt::UnwindUndo s_undo(s, dlg_ctl_drop<cc_state>);
    DlgPin<cc_state> pin{ s, &s_undo };
    if (!s->dead && (s->flags & CC_ENABLEHOOK_) && s->hook) {
        UINT_PTR hr = call_comdlg_hook(s->hook, d, msg, wp, lp);
        if (hr) return (INT_PTR)hr;
    }
    if (msg == 0x0111 /* WM_COMMAND */ && !s->dead) {
        WORD id = (WORD)wp;
        if (id == IDOK_) {
            int r = parse_byte_field(d, COLOR_RED, (int)(s->rgb & 0xFF));
            int g = parse_byte_field(d, COLOR_GREEN, (int)((s->rgb >> 8) & 0xFF));
            int b = parse_byte_field(d, COLOR_BLUE, (int)((s->rgb >> 16) & 0xFF));
            if (!s->dead) s->rgb = (DWORD)((r & 0xFF) | ((g & 0xFF) << 8) | ((b & 0xFF) << 16));
            end_dlg(d, IDOK_);
            return TRUE;
        }
        if (id == IDCANCEL_) {
            end_dlg(d, IDCANCEL_);
            return TRUE;
        }
    }
    return FALSE;
}
/* this dialog's procedure as a program reads it (DWLP_DLGPROC): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("comdlg32", dlgproc_cc, (void *)cc_dlg_proc)

BOOL choose_color_common(CHOOSECOLOR_ *cc)
{
    tt_comdlg_set_error(0);
    NTSTATUS st = 0;
    if (!cc || !tt_probe_read_range(cc, sizeof(CHOOSECOLOR_), &st) || !tt_probe_write_range(cc, sizeof(CHOOSECOLOR_), &st)) {
        tt_comdlg_set_error(CDERR_INITIALIZATION_);
        tt_set_last_error(0);
        return FALSE;
    }
    if (cc->lStructSize != sizeof(CHOOSECOLOR_)) {
        tt_comdlg_set_error(CDERR_STRUCTSIZE_);
        return FALSE;
    }
    if (!cc->lpCustColors || !tt_probe_read_range(cc->lpCustColors, 16 * sizeof(DWORD), &st)) {
        tt_comdlg_set_error(CDERR_INITIALIZATION_);
        return FALSE;
    }
    if ((cc->Flags & CC_ENABLEHOOK_) && !cc->lpfnHook) {
        tt_comdlg_set_error(CDERR_NOHOOK_);
        return FALSE;
    }
    dlg_tpl t(u"Color", 160, 88);
    t.item(GROUPBOX_, 6, 4, 148, 56, 0xFFFF, C_BUTTON, u"RGB Color");
    t.item(0, 14, 18, 30, 8, 0xFFFF, C_STATIC, u"&Red:");
    t.item(EDIT_ | TAB_, 52, 16, 40, 12, COLOR_RED, C_EDIT, u"0");
    t.item(0, 14, 32, 30, 8, 0xFFFF, C_STATIC, u"&Green:");
    t.item(EDIT_ | TAB_, 52, 30, 40, 12, COLOR_GREEN, C_EDIT, u"0");
    t.item(0, 14, 46, 30, 8, 0xFFFF, C_STATIC, u"&Blue:");
    t.item(EDIT_ | TAB_, 52, 44, 40, 12, COLOR_BLUE, C_EDIT, u"0");
    t.item(DEFPUSH_ | TAB_, 46, 68, 50, 14, IDOK_, C_BUTTON, u"OK");
    t.item(TAB_, 104, 68, 50, 14, IDCANCEL_, C_BUTTON, u"Cancel");

    cc_state *s = new (std::nothrow) cc_state();
    if (!s) { tt_comdlg_set_error(CDERR_MEMALLOCFAILURE_); return FALSE; }
    tt::UnwindUndo s_undo(s, dlg_ctl_drop<cc_state>);
    DlgPin<cc_state> own{ s, &s_undo };
    s->cc = cc;
    s->flags = cc->Flags;
    s->hook = cc->lpfnHook;
    s->rgb = (cc->Flags & CC_RGBINIT_) ? (cc->rgbResult & 0x00FFFFFFu) : 0;

    UI("user32", DialogBoxIndirectParamW, INT_PTR (WINAPI *)(HINSTANCE, const void *, HWND, void *, LPARAM));
    if (!DialogBoxIndirectParamW_) { tt_comdlg_set_error(CDERR_DIALOGFAILURE_); return FALSE; }
    INT_PTR r = DialogBoxIndirectParamW_(nullptr, t.t.data(), cc->hwndOwner, (void *)cc_dlg_proc, (LPARAM)s);
    if (r != IDOK_) return FALSE;
    if (!tt_mem_writable(cc, sizeof(CHOOSECOLOR_))) { tt_comdlg_set_error(CDERR_INITIALIZATION_); return FALSE; }
    cc->rgbResult = s->rgb;
    return TRUE;
}

/* ================================================================== ChooseFont */

struct cf_state : tt::ctl_base {
    CHOOSEFONT_ *cf = nullptr;
    DWORD flags = 0;
    void *hook = nullptr;
    HDC hdc = nullptr;
    bool wide = true;
    LOGFONTW_ lf = {};
    INT point_size = 100;
    std::vector<std::pair<cd_wstr, BYTE>> face_charsets;
};

static bool cf_ieq(const WCHAR *a, const char *b)
{
    while (*a && *b) {
        WCHAR ca = *a++, cb = (WCHAR)(unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return false;
    }
    return *a == 0 && *b == 0;
}

static LRESULT dlg_send_wstr(HWND d, int id, UINT m, WPARAM w, const WCHAR *s)
{
    if (!s) return dlg_send(d, id, m, w, 0);
    size_t len = 0;
    while (s[len]) len++;
    size_t bytes = 0;
    if (!tt::checked_mul(len + 1u, sizeof(WCHAR), &bytes)) return 0;
    WCHAR *g = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
    if (!g) return 0;
    tt::UnwindUndo u(g, tt_heap_free);
    memcpy(g, s, bytes);
    LRESULT r = dlg_send(d, id, m, w, (LPARAM)g);
    u.end();
    tt_heap_free(g);
    return r;
}

static int WINAPI enum_font_cb(const void *elf, const void *ntm, DWORD font_type, LPARAM lp)
{
    (void)ntm; (void)font_type;
    HWND d = (HWND)lp;
    const LOGFONTW_ *lf = (const LOGFONTW_ *)elf;
    if (lf && lf->lfFaceName[0]) {
        if (cf_state *s = (cf_state *)get_dlg_state(d)) {
            cd_wstr fn(lf->lfFaceName);
            bool seen = false;
            for (const auto &fc : s->face_charsets) {
                if (fc.first == fn) { seen = true; break; }
            }
            if (!seen) s->face_charsets.push_back({ std::move(fn), lf->lfCharSet });
        }
        if (dlg_send_wstr(d, cmb1, 0x0158 /* CB_FINDSTRINGEXACT */, (WPARAM)-1, lf->lfFaceName) == -1)
            dlg_send_wstr(d, cmb1, 0x0143 /* CB_ADDSTRING */, 0, lf->lfFaceName);
    }
    return 1;
}

INT_PTR WINAPI cf_dlg_proc(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x0110 /* WM_INITDIALOG */) {
        if (has_dlg_state(d)) return FALSE;
        cf_state *s = (cf_state *)lp;
        if (!s || !attach_dlg_state(d, s)) {
            tt_comdlg_set_error(CDERR_MEMALLOCFAILURE_);
            end_dlg(d, -1);
            return FALSE;
        }
        __atomic_add_fetch(&s->refs, 1u, __ATOMIC_RELAXED);
        tt::UnwindUndo s_undo(s, dlg_ctl_drop<cf_state>);
        DlgPin<cf_state> pin{ s, &s_undo };
        /* Populate font families */
        UI("user32", GetDC, HDC (WINAPI *)(HWND));
        UI("user32", ReleaseDC, int (WINAPI *)(HWND, HDC));
        UI("gdi32", EnumFontFamiliesExW, int (WINAPI *)(HDC, void *, void *, LPARAM, DWORD));
        if (GetDC_ && EnumFontFamiliesExW_) {
            HDC hdc = s->hdc ? s->hdc : GetDC_(nullptr);
            if (hdc) {
                LOGFONTW_ q = {}; q.lfCharSet = 1 /* DEFAULT_CHARSET */;
                EnumFontFamiliesExW_(hdc, &q, (void *)enum_font_cb, (LPARAM)d, 0);
                if (!s->hdc && ReleaseDC_) ReleaseDC_(nullptr, hdc);
            }
        }
        if (s->dead) return FALSE;
        if (s->lf.lfFaceName[0]) set_item_text(d, cmb1, s->lf.lfFaceName);
        else dlg_send(d, cmb1, 0x014E /* CB_SETCURSEL */, 0, 0);

        static const char16_t *const styles[] = { u"Regular", u"Italic", u"Bold", u"Bold Italic" };
        for (const char16_t *st : styles) dlg_send_wstr(d, cmb2, 0x0143, 0, (const WCHAR *)st);
        int st_idx = (s->lf.lfWeight >= 600 ? 2 : 0) | (s->lf.lfItalic ? 1 : 0);
        dlg_send(d, cmb2, 0x014E, (WPARAM)st_idx, 0);

        static const int sizes[] = { 8, 9, 10, 11, 12, 14, 16, 18, 20, 24, 28, 36, 48, 72 };
        int sz_sel = 2;
        for (int i = 0; i < (int)(sizeof(sizes) / sizeof(sizes[0])); i++) {
            char b[16]; snprintf(b, sizeof b, "%d", sizes[i]);
            cd_wstr ws = from_acp(b);
            dlg_send_wstr(d, cmb3, 0x0143, 0, ws.c_str());
            if (sizes[i] * 10 == s->point_size) sz_sel = i;
        }
        dlg_send(d, cmb3, 0x014E, (WPARAM)sz_sel, 0);
        set_check(d, chx1, s->lf.lfStrikeOut != 0);
        set_check(d, chx2, s->lf.lfUnderline != 0);
        if (!s->dead && (s->flags & CF_ENABLEHOOK_) && s->hook && tt_code_callable(s->hook)) {
            return (INT_PTR)call_comdlg_hook(s->hook, d, msg, wp, (LPARAM)s->cf);
        }
        return TRUE;
    }
    if (msg == 0x0082 /* WM_NCDESTROY */) {
        cf_state *s = (cf_state *)take_dlg_state(d);
        if (s) {
            tt::UnwindUndo drop_undo(s, dlg_ctl_drop<cf_state>);
            DlgPin<cf_state> drop{ s, &drop_undo };
            s->dead = true;
            if ((s->flags & CF_ENABLEHOOK_) && s->hook)
                call_comdlg_hook(s->hook, d, msg, wp, lp);
        }
        return FALSE;
    }
    cf_state *s = retain_dlg_state<cf_state>(d);
    if (!s) return FALSE;
    tt::UnwindUndo s_undo(s, dlg_ctl_drop<cf_state>);
    DlgPin<cf_state> pin{ s, &s_undo };
    if (!s->dead && (s->flags & CF_ENABLEHOOK_) && s->hook) {
        UINT_PTR hr = call_comdlg_hook(s->hook, d, msg, wp, lp);
        if (hr) return (INT_PTR)hr;
    }
    if (msg == 0x0111 /* WM_COMMAND */ && !s->dead) {
        WORD id = (WORD)wp;
        if (id == IDOK_) {
            cd_wstr face = get_item_text(d, cmb1);
            if (s->dead) return TRUE;
            if (!face.empty()) write_buf_str(s->lf.lfFaceName, 32, face, true);
            LRESULT st_idx = dlg_send(d, cmb2, 0x0147 /* CB_GETCURSEL */, 0, 0);
            if (s->dead) return TRUE;
            if (st_idx >= 0) {
                s->lf.lfWeight = (st_idx & 2) ? 700 : 400;
                s->lf.lfItalic = (st_idx & 1) ? 1 : 0;
            }
            cd_wstr szs = get_item_text(d, cmb3);
            if (s->dead) return TRUE;
            int64_t pts = 0;
            for (WCHAR c : szs) {
                if (c >= '0' && c <= '9') {
                    pts = pts * 10 + (c - '0');
                    if (pts > 1000) break;
                }
            }
            if (pts >= 4 && pts <= 400) {
                s->point_size = (INT)(pts * 10);
                s->lf.lfHeight = -(LONG)((pts * 96 + 36) / 72);
            }
            s->lf.lfStrikeOut = is_checked(d, chx1) ? 1 : 0;
            s->lf.lfUnderline = is_checked(d, chx2) ? 1 : 0;
            if (s->flags & CF_NOSCRIPTSEL_) {
                s->lf.lfCharSet = 1 /* DEFAULT_CHARSET */;
            } else {
                bool found_sym = cf_ieq(s->lf.lfFaceName, "Symbol") || cf_ieq(s->lf.lfFaceName, "Wingdings") ||
                                 cf_ieq(s->lf.lfFaceName, "Webdings") || cf_ieq(s->lf.lfFaceName, "Marlett");
                for (const auto &fc : s->face_charsets) {
                    if (fc.first == s->lf.lfFaceName) {
                        if (fc.second == 2 /* SYMBOL_CHARSET */) found_sym = true;
                        break;
                    }
                }
                if (found_sym) s->lf.lfCharSet = 2 /* SYMBOL_CHARSET */;
            }
            end_dlg(d, IDOK_);
            return TRUE;
        }
        if (id == IDCANCEL_) {
            end_dlg(d, IDCANCEL_);
            return TRUE;
        }
    }
    return FALSE;
}
/* this dialog's procedure as a program reads it (DWLP_DLGPROC): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("comdlg32", dlgproc_cf, (void *)cf_dlg_proc)

BOOL choose_font_common(CHOOSEFONT_ *cf, bool wide)
{
    tt_comdlg_set_error(0);
    NTSTATUS st = 0;
    if (!cf || !tt_probe_read_range(cf, sizeof(CHOOSEFONT_), &st) || !tt_probe_write_range(cf, sizeof(CHOOSEFONT_), &st)) {
        tt_comdlg_set_error(CDERR_INITIALIZATION_);
        tt_set_last_error(0);
        return FALSE;
    }
    if (cf->lStructSize != sizeof(CHOOSEFONT_)) {
        tt_comdlg_set_error(CDERR_STRUCTSIZE_);
        return FALSE;
    }
    if (!cf->lpLogFont || !tt_probe_write_range(cf->lpLogFont, wide ? sizeof(LOGFONTW_) : sizeof(LOGFONTA_), &st)) {
        tt_comdlg_set_error(CDERR_INITIALIZATION_);
        return FALSE;
    }
    if ((cf->Flags & CF_ENABLEHOOK_) && !cf->lpfnHook) {
        tt_comdlg_set_error(CDERR_NOHOOK_);
        return FALSE;
    }
    if ((cf->Flags & CF_LIMITSIZE_) && cf->nSizeMax < cf->nSizeMin) {
        tt_comdlg_set_error(CFERR_MAXLESSTHANMIN_);
        return FALSE;
    }
    if (!(cf->Flags & (CF_SCREENFONTS_ | CF_PRINTERFONTS_))) {
        tt_comdlg_set_error(CFERR_NOFONTS_);
        return FALSE;
    }

    cf_state *s = new (std::nothrow) cf_state();
    if (!s) { tt_comdlg_set_error(CDERR_MEMALLOCFAILURE_); return FALSE; }
    tt::UnwindUndo s_undo(s, dlg_ctl_drop<cf_state>);
    DlgPin<cf_state> own{ s, &s_undo };
    s->cf = cf;
    s->flags = cf->Flags;
    s->hook = cf->lpfnHook;
    s->hdc = cf->hDC;
    s->wide = wide;
    s->lf.lfHeight = -13;
    s->lf.lfWeight = 400;
    s->point_size = 100;
    write_buf_str(s->lf.lfFaceName, 32, (const WCHAR *)u"Arial", true);
    if (cf->Flags & CF_INITTOLOGFONTSTRUCT_) {
        if (wide) {
            memcpy(&s->lf, cf->lpLogFont, sizeof(LOGFONTW_));
            s->lf.lfFaceName[31] = 0;
        } else {
            LOGFONTA_ la = {};
            memcpy(&la, cf->lpLogFont, sizeof la);
            memcpy(&s->lf, &la, offsetof(LOGFONTA_, lfFaceName));
            write_buf_str(s->lf.lfFaceName, 32, read_buf_str(la.lfFaceName, 32, false), true);
        }
        if (s->lf.lfHeight) {
            int64_t h = s->lf.lfHeight < 0 ? -(int64_t)s->lf.lfHeight : (int64_t)s->lf.lfHeight;
            if (h > 1000000) h = 1000000;
            int64_t ps = (h * 720 + 48) / 96;
            if (ps < 10) ps = 10;
            if (ps > 16380) ps = 16380;
            s->point_size = (INT)ps;
        }
    }

    dlg_tpl t(u"Font", 240, 108);
    t.item(0, 8, 6, 100, 8, 0xFFFF, C_STATIC, u"&Font:");
    t.item(DROPLIST_ | TAB_, 8, 16, 110, 96, cmb1, C_COMBO, u"");
    t.item(0, 124, 6, 60, 8, 0xFFFF, C_STATIC, u"Font st&yle:");
    t.item(DROPLIST_ | TAB_, 124, 16, 64, 80, cmb2, C_COMBO, u"");
    t.item(0, 194, 6, 38, 8, 0xFFFF, C_STATIC, u"&Size:");
    t.item(DROPLIST_ | TAB_, 194, 16, 38, 80, cmb3, C_COMBO, u"");
    t.item(CHECK_ | TAB_, 8, 42, 80, 10, chx1, C_BUTTON, u"Stri&keout");
    t.item(CHECK_ | TAB_, 8, 56, 80, 10, chx2, C_BUTTON, u"&Underline");
    t.item(DEFPUSH_ | TAB_, 124, 86, 50, 14, IDOK_, C_BUTTON, u"OK");
    t.item(TAB_, 182, 86, 50, 14, IDCANCEL_, C_BUTTON, u"Cancel");

    UI("user32", DialogBoxIndirectParamW, INT_PTR (WINAPI *)(HINSTANCE, const void *, HWND, void *, LPARAM));
    if (!DialogBoxIndirectParamW_) { tt_comdlg_set_error(CDERR_DIALOGFAILURE_); return FALSE; }
    INT_PTR r = DialogBoxIndirectParamW_(nullptr, t.t.data(), cf->hwndOwner, (void *)cf_dlg_proc, (LPARAM)s);
    if (r != IDOK_) return FALSE;

    if (!tt_mem_writable(cf, sizeof(CHOOSEFONT_))) {
        tt_comdlg_set_error(CDERR_INITIALIZATION_);
        return FALSE;
    }
    void *dst_lf = cf->lpLogFont;
    if (!dst_lf || !tt_mem_writable(dst_lf, wide ? sizeof(LOGFONTW_) : sizeof(LOGFONTA_))) {
        tt_comdlg_set_error(CDERR_INITIALIZATION_);
        return FALSE;
    }
    if (wide) {
        memcpy(dst_lf, &s->lf, sizeof(LOGFONTW_));
    } else {
        LOGFONTA_ la = {};
        memcpy(&la, &s->lf, offsetof(LOGFONTA_, lfFaceName));
        write_buf_str(la.lfFaceName, 32, read_buf_str(s->lf.lfFaceName, 32, true), false);
        memcpy(dst_lf, &la, sizeof la);
    }
    cf->iPointSize = s->point_size;
    cf->nFontType = 0x2000 /* SCREEN_FONTTYPE */ | (s->lf.lfWeight >= 600 ? 0x0100 /* BOLD_FONTTYPE */ : 0x0400 /* REGULAR_FONTTYPE */) | (s->lf.lfItalic ? 0x0200 /* ITALIC_FONTTYPE */ : 0);
    return TRUE;
}

} /* anonymous namespace */

static WINAPI HWND tt_FindTextW(void *fr) { return find_replace_common((FINDREPLACE_ *)fr, false, true); }
static WINAPI HWND tt_FindTextA(void *fr) { return find_replace_common((FINDREPLACE_ *)fr, false, false); }
static WINAPI HWND tt_ReplaceTextW(void *fr) { return find_replace_common((FINDREPLACE_ *)fr, true, true); }
static WINAPI HWND tt_ReplaceTextA(void *fr) { return find_replace_common((FINDREPLACE_ *)fr, true, false); }
static WINAPI BOOL tt_ChooseColorW(void *cc) { return choose_color_common((CHOOSECOLOR_ *)cc); }
static WINAPI BOOL tt_ChooseColorA(void *cc) { return choose_color_common((CHOOSECOLOR_ *)cc); }
static WINAPI BOOL tt_ChooseFontW(void *cf) { return choose_font_common((CHOOSEFONT_ *)cf, true); }
static WINAPI BOOL tt_ChooseFontA(void *cf) { return choose_font_common((CHOOSEFONT_ *)cf, false); }

static WINAPI HANDLE tt_LoadAlterBitmap(int id, DWORD rgbReplace, DWORD rgbInstead)
{
    UI("kernel32", GetModuleHandleW, HMODULE (WINAPI *)(const WCHAR *));
    UI("kernel32", FindResourceW, HANDLE (WINAPI *)(HMODULE, const WCHAR *, const WCHAR *));
    UI("kernel32", LoadResource, HANDLE (WINAPI *)(HMODULE, HANDLE));
    UI("kernel32", LockResource, void *(WINAPI *)(HANDLE));
    UI("kernel32", SizeofResource, DWORD (WINAPI *)(HMODULE, HANDLE));
    UI("gdi32", CreateDIBSection, HANDLE (WINAPI *)(HDC, const void *, UINT, void **, HANDLE, DWORD));
    UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
    if (!GetModuleHandleW_ || !FindResourceW_ || !LoadResource_ || !LockResource_ || !SizeofResource_ || !CreateDIBSection_)
        return nullptr;

    static const WCHAR kComdlg[] = { 'c','o','m','d','l','g','3','2','.','d','l','l',0 };
    const WCHAR *res_name = (const WCHAR *)(uintptr_t)(WORD)id;
    const WCHAR *rt_bitmap = (const WCHAR *)(uintptr_t)2;
    HMODULE hmod = GetModuleHandleW_(kComdlg);
    HANDLE hres = hmod ? FindResourceW_(hmod, res_name, rt_bitmap) : nullptr;
    if (!hres) {
        hmod = GetModuleHandleW_(nullptr);
        hres = hmod ? FindResourceW_(hmod, res_name, rt_bitmap) : nullptr;
    }
    if (!hres) {
        /* Win11 26100: comdlg32 has no RT_BITMAP resources so FindResourceW reports ERROR_RESOURCE_TYPE_NOT_FOUND (1813). */
        DWORD gle = tt_get_last_error();
        if (gle == 0 || gle == 1812u /* ERROR_RESOURCE_DATA_NOT_FOUND */)
            tt_set_last_error(1813u /* ERROR_RESOURCE_TYPE_NOT_FOUND */);
        return nullptr;
    }

    DWORD rsize = SizeofResource_(hmod, hres);
    HANDLE hglob = LoadResource_(hmod, hres);
    const BYTE *src = hglob ? (const BYTE *)LockResource_(hglob) : nullptr;
    if (!src || rsize < 40 || !tt_mem_readable(src, rsize)) return nullptr;

    struct Bih_ {
        DWORD biSize;
        LONG  biWidth, biHeight;
        WORD  biPlanes, biBitCount;
        DWORD biCompression, biSizeImage;
        LONG  biXPelsPerMeter, biYPelsPerMeter;
        DWORD biClrUsed, biClrImportant;
    };
    Bih_ bih{};
    if (!tt_probe_peek_copy(&bih, src, sizeof(bih))) return nullptr;
    if (bih.biSize < 40 || bih.biSize > rsize || bih.biWidth <= 0 || bih.biHeight == 0)
        return nullptr;
    DWORD height = (DWORD)(bih.biHeight < 0 ? -(int64_t)bih.biHeight : (int64_t)bih.biHeight);
    if (bih.biCompression != 0 && !(bih.biCompression == 3 /* BI_BITFIELDS */ && bih.biBitCount == 32))
        return nullptr;

    DWORD ncolors = 0;
    if (bih.biBitCount <= 8) {
        if (bih.biBitCount != 1 && bih.biBitCount != 4 && bih.biBitCount != 8) return nullptr;
        ncolors = bih.biClrUsed ? bih.biClrUsed : (1u << bih.biBitCount);
        if (ncolors > 256) return nullptr;
    } else if (bih.biBitCount != 24 && bih.biBitCount != 32) {
        return nullptr;
    }
    size_t mask_bytes = (bih.biCompression == 3 && bih.biSize == 40) ? 12u : 0u;
    size_t extra_hdr = (size_t)ncolors * 4u + mask_bytes;
    if (extra_hdr > (size_t)rsize - (size_t)bih.biSize) return nullptr;
    size_t hdr_bytes = (size_t)bih.biSize + extra_hdr;

    std::vector<BYTE> hdr;
    if (!tt::try_vec_grow(hdr, hdr_bytes)) return nullptr;
    hdr.resize(hdr_bytes);
    memcpy(hdr.data(), &bih, sizeof(bih));
    if (hdr_bytes > sizeof(bih) &&
        !tt_probe_peek_copy(hdr.data() + sizeof(bih), src + sizeof(bih), hdr_bytes - sizeof(bih)))
        return nullptr;
    BYTE rep_r = (BYTE)(rgbReplace & 0xFFu);
    BYTE rep_g = (BYTE)((rgbReplace >> 8) & 0xFFu);
    BYTE rep_b = (BYTE)((rgbReplace >> 16) & 0xFFu);
    BYTE ins_r = (BYTE)(rgbInstead & 0xFFu);
    BYTE ins_g = (BYTE)((rgbInstead >> 8) & 0xFFu);
    BYTE ins_b = (BYTE)((rgbInstead >> 16) & 0xFFu);

    if (ncolors > 0) {
        BYTE *pal = hdr.data() + bih.biSize;
        for (DWORD i = 0; i < ncolors; i++) {
            BYTE *q = pal + i * 4;
            if (q[0] == rep_b && q[1] == rep_g && q[2] == rep_r) {
                q[0] = ins_b; q[1] = ins_g; q[2] = ins_r;
            }
        }
    }

    uint64_t row_bits = (uint64_t)(uint32_t)bih.biWidth * (uint64_t)bih.biBitCount;
    if (row_bits > UINT64_MAX - 31u) return nullptr;
    uint64_t stride64 = ((row_bits + 31u) / 32u) * 4u;
    uint64_t img64 = 0;
    if (__builtin_mul_overflow(stride64, (uint64_t)height, &img64)) return nullptr;
    if (img64 > (uint64_t)((size_t)rsize - hdr_bytes)) return nullptr;
    size_t stride = (size_t)stride64;
    size_t img_bytes = (size_t)img64;

    void *bits = nullptr;
    HANDLE hbmp = CreateDIBSection_(nullptr, hdr.data(), 0 /* DIB_RGB_COLORS */, &bits, nullptr, 0);
    if (!hbmp || !bits) {
        if (hbmp && DeleteObject_) DeleteObject_(hbmp);
        return nullptr;
    }
    if (img_bytes && !tt_probe_peek_copy(bits, src + hdr_bytes, img_bytes)) {
        if (DeleteObject_) DeleteObject_(hbmp);
        return nullptr;
    }

    if (ncolors == 0 && bih.biCompression == 0 /* BI_RGB */) {
        size_t bpp = bih.biBitCount / 8u;
        BYTE *dst = (BYTE *)bits;
        for (DWORD y = 0; y < height; y++) {
            BYTE *row = dst + (size_t)y * stride;
            for (LONG x = 0; x < bih.biWidth; x++) {
                BYTE *px = row + (size_t)x * bpp;
                if (px[0] == rep_b && px[1] == rep_g && px[2] == rep_r) {
                    px[0] = ins_b; px[1] = ins_g; px[2] = ins_r;
                }
            }
        }
    }
    return hbmp;
}

static WINAPI LRESULT tt_WantArrows(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (msg == 0x0087 /* WM_GETDLGCODE */)
        return 0x0001 /* DLGC_WANTARROWS */;
    UI("user32", DefWindowProcW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    return DefWindowProcW_ ? DefWindowProcW_(hwnd, msg, wParam, lParam) : 0;
}

static WINAPI LRESULT tt_dwLBSubclass(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    UI("user32", DefWindowProcW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    return DefWindowProcW_ ? DefWindowProcW_(hwnd, msg, wParam, lParam) : 0;
}

static WINAPI LRESULT tt_dwOKSubclass(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    UI("user32", DefWindowProcW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    return DefWindowProcW_ ? DefWindowProcW_(hwnd, msg, wParam, lParam) : 0;
}

static WINAPI LONG tt_DllCanUnloadNow(void)
{
    return 1; /* S_FALSE */
}

static WINAPI LONG tt_DllGetClassObject(const void *rclsid, const void *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return (LONG)0x80004003u; /* E_POINTER */
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, 16) || !tt_mem_readable(riid, 16))
        return (LONG)0x80070057u; /* E_INVALIDARG */
    return (LONG)0x80040111u; /* CLASS_E_CLASSNOTAVAILABLE */
}

static WINAPI void tt_Ssync_ANSI_UNICODE_Struct_For_WOW(HWND hDlg, BOOL fAnsiToUnicode, UINT dwStructType)
{
    (void)hDlg;
    (void)fAnsiToUnicode;
    (void)dwStructType;
}

static WINAPI INT_PTR tt_FormatCharDlgProc(HWND hDlg, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
    (void)lParam;
    if (uMsg == 0x0110u /* WM_INITDIALOG */) return 1;
    if (uMsg == 0x0111u /* WM_COMMAND */) {
        WORD id = (WORD)(wParam & 0xFFFFu);
        if (id == 1u /* IDOK */ || id == 2u /* IDCANCEL */) {
            UI("user32", EndDialog, BOOL (WINAPI *)(HWND, INT_PTR));
            if (EndDialog_) EndDialog_(hDlg, (INT_PTR)id);
            return 1;
        }
    }
    return 0;
}

[[gnu::noinline]] static WINAPI HANDLE tt_comdlg32_ord101(int id, DWORD rgbReplace, DWORD rgbInstead)
{
    /* Win11 26100 (S146-RP-10): ordinal #101 is a distinct 3-arg export from #117 (LoadAlterBitmap). */
    asm volatile("");
    return tt_LoadAlterBitmap(id, rgbReplace, rgbInstead);
}

TT_EXPORTS("comdlg32", comdlg32_extra,
    TT_X(FindTextA), TT_X(FindTextW),
    TT_X(ReplaceTextA), TT_X(ReplaceTextW),
    TT_X(ChooseColorA), TT_X(ChooseColorW),
    TT_X(ChooseFontA), TT_X(ChooseFontW),
    TT_X(LoadAlterBitmap), TT_X(WantArrows),
    TT_X(dwLBSubclass), TT_X(dwOKSubclass),
    TT_X(DllCanUnloadNow), TT_X(DllGetClassObject),
    TT_X(Ssync_ANSI_UNICODE_Struct_For_WOW),
    { "#100", (void *)tt_FormatCharDlgProc }, { "#101", (void *)tt_comdlg32_ord101 })
