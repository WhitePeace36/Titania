/*
 * hhctrl.ocx: Microsoft HTML Help Control builtin.
 * Implements all 3 exports:
 *   doWinMain (#13), HtmlHelpA (#14), HtmlHelpW (#15).
 *
 * Supports HH_INITIALIZE, HH_UNINITIALIZE, HH_SET_WIN_TYPE, HH_GET_WIN_TYPE,
 * HH_GET_WIN_HANDLE, HH_DISPLAY_TOPIC, HH_DISPLAY_TOC, HH_DISPLAY_INDEX,
 * HH_DISPLAY_SEARCH, HH_HELP_CONTEXT, HH_SAFE_DISPLAY_TOPIC, HH_CLOSE_ALL,
 * HH_GET_LAST_ERROR, HH_PRETRANSLATEMESSAGE, and HH_SET_GLOBAL_PROPERTY.
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/oleaut_decl.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <ctype.h>
#include <map>
#include <new>
#include <pthread.h>
#include <set>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>

namespace {

typedef LONG HRESULT;

constexpr UINT HH_DISPLAY_TOPIC        = 0x0000;
constexpr UINT HH_DISPLAY_TOC          = 0x0001;
constexpr UINT HH_DISPLAY_INDEX        = 0x0002;
constexpr UINT HH_DISPLAY_SEARCH       = 0x0003;
constexpr UINT HH_SET_WIN_TYPE         = 0x0004;
constexpr UINT HH_GET_WIN_TYPE         = 0x0005;
constexpr UINT HH_GET_WIN_HANDLE       = 0x0006;
constexpr UINT HH_SYNC                 = 0x0009;
constexpr UINT HH_KEYWORD_LOOKUP       = 0x000D;
constexpr UINT HH_DISPLAY_TEXT_POPUP   = 0x000E;
constexpr UINT HH_HELP_CONTEXT         = 0x000F;
constexpr UINT HH_TP_HELP_CONTEXTMENU  = 0x0010;
constexpr UINT HH_TP_HELP_WM_HELP      = 0x0011;
constexpr UINT HH_CLOSE_ALL            = 0x0012;
constexpr UINT HH_ALINK_LOOKUP         = 0x0013;
constexpr UINT HH_GET_LAST_ERROR       = 0x0014;
constexpr UINT HH_INITIALIZE           = 0x001C;
constexpr UINT HH_UNINITIALIZE         = 0x001D;
constexpr UINT HH_SAFE_DISPLAY_TOPIC   = 0x0020;
constexpr UINT HH_SET_GLOBAL_PROPERTY  = 0x00FC;
constexpr UINT HH_PRETRANSLATEMESSAGE  = 0x00FD;

constexpr DWORD HHWIN_PARAM_PROPERTIES     = (1u << 1);
constexpr DWORD HHWIN_PARAM_STYLES         = (1u << 2);
constexpr DWORD HHWIN_PARAM_EXSTYLES       = (1u << 3);
constexpr DWORD HHWIN_PARAM_RECT           = (1u << 4);
constexpr DWORD HHWIN_PARAM_NAV_WIDTH      = (1u << 5);
constexpr DWORD HHWIN_PARAM_SHOWSTATE      = (1u << 6);
constexpr DWORD HHWIN_PARAM_INFOTYPES      = (1u << 7);
constexpr DWORD HHWIN_PARAM_TB_FLAGS       = (1u << 8);
constexpr DWORD HHWIN_PARAM_EXPANSION      = (1u << 9);
constexpr DWORD HHWIN_PARAM_TABPOS         = (1u << 10);
constexpr DWORD HHWIN_PARAM_TABORDER       = (1u << 11);
constexpr DWORD HHWIN_PARAM_HISTORY_COUNT  = (1u << 12);
constexpr DWORD HHWIN_PARAM_CUR_TAB        = (1u << 13);

struct HhRect { LONG left, top, right, bottom; };

template <class C> struct HhWinType {
    int cbStruct;
    BOOL fUniCodeStrings;
    const C *pszType;
    DWORD fsValidMembers;
    DWORD fsWinProperties;
    const C *pszCaption;
    DWORD dwStyles;
    DWORD dwExStyles;
    HhRect rcWindowPos;
    int nShowState;
    HANDLE hwndHelp;
    HANDLE hwndCaller;
    DWORD *paInfoTypes;
    HANDLE hwndToolBar;
    HANDLE hwndNavigation;
    HANDLE hwndHTML;
    int iNavWidth;
    HhRect rcHTML;
    const C *pszToc;
    const C *pszIndex;
    const C *pszFile;
    const C *pszHome;
    DWORD fsToolBarFlags;
    BOOL fNotExpanded;
    int curNavType;
    int tabpos;
    int idNotify;
    BYTE tabOrder[20];
    int cHistory;
    const C *pszJump1;
    const C *pszJump2;
    const C *pszUrlJump1;
    const C *pszUrlJump2;
    HhRect rcMinSize;
    int cbInfoTypes;
    const C *pszCustomTabs;
};

struct HhLastError {
    int cbStruct;
    HRESULT hr;
    WCHAR *description; /* BSTR */
};
static_assert(sizeof(HhLastError) == (TT_64 ? 16 : 12), "HH_LAST_ERROR");

/* Published snapshot handed out by HH_GET_WIN_TYPE: strings and config fields stay immutable
 * across later HH_SET_WIN_TYPE calls, while hwndHelp/hwndCaller update atomically in place on
 * the active view until retired. */
struct WinTypeView {
    std::u16string s_type, s_caption, s_toc, s_index, s_file, s_home;
    std::u16string s_jump1, s_jump2, s_url1, s_url2, s_custom;
    std::string a_type, a_caption, a_toc, a_index, a_file, a_home;
    std::string a_jump1, a_jump2, a_url1, a_url2, a_custom;
    HhWinType<WCHAR> wt_w = {};
    HhWinType<char> wt_a = {};
    bool handed_out = false;
    WinTypeView *next_retired = nullptr;
};

template <typename S>
bool try_copy_str(S &dst, const S &src)
{
    if (!tt::try_str_reserve(dst, src.size())) return false;
    dst = src;
    return true;
}

template <typename S>
bool try_assign_str(S &dst, const typename S::value_type *p, size_t n)
{
    if (!tt::try_str_reserve(dst, n)) return false;
    dst.assign(p, n);
    return true;
}

struct HelpWinState {
    std::string key;
    std::string file;
    std::string topic;
    DWORD_PTR last_context = 0;
    HANDLE hwnd = nullptr;
    HANDLE caller = nullptr;

    /* Owned string backing for internal state */
    std::u16string s_type, s_caption, s_toc, s_index, s_file, s_home;
    std::u16string s_jump1, s_jump2, s_url1, s_url2, s_custom;
    std::string a_type, a_caption, a_toc, a_index, a_file, a_home;
    std::string a_jump1, a_jump2, a_url1, a_url2, a_custom;

    HhWinType<WCHAR> wt_w = {};
    HhWinType<char> wt_a = {};

    WinTypeView *pub_view = nullptr;
    WinTypeView *retired_views = nullptr;

    ~HelpWinState()
    {
        delete pub_view;
        for (WinTypeView *v = retired_views; v;) {
            WinTypeView *next = v->next_retired;
            delete v;
            v = next;
        }
    }

    void invalidate_pub_view()
    {
        if (!pub_view) return;
        if (pub_view->handed_out) {
            pub_view->next_retired = retired_views;
            retired_views = pub_view;
        } else {
            delete pub_view;
        }
        pub_view = nullptr;
    }

    WinTypeView *ensure_pub_view()
    {
        if (pub_view) return pub_view;
        auto *v = new (std::nothrow) WinTypeView;
        if (!v) return nullptr;
        if (!try_copy_str(v->s_type, s_type) || !try_copy_str(v->s_caption, s_caption) ||
            !try_copy_str(v->s_toc, s_toc) || !try_copy_str(v->s_index, s_index) ||
            !try_copy_str(v->s_file, s_file) || !try_copy_str(v->s_home, s_home) ||
            !try_copy_str(v->s_jump1, s_jump1) || !try_copy_str(v->s_jump2, s_jump2) ||
            !try_copy_str(v->s_url1, s_url1) || !try_copy_str(v->s_url2, s_url2) ||
            !try_copy_str(v->s_custom, s_custom) ||
            !try_copy_str(v->a_type, a_type) || !try_copy_str(v->a_caption, a_caption) ||
            !try_copy_str(v->a_toc, a_toc) || !try_copy_str(v->a_index, a_index) ||
            !try_copy_str(v->a_file, a_file) || !try_copy_str(v->a_home, a_home) ||
            !try_copy_str(v->a_jump1, a_jump1) || !try_copy_str(v->a_jump2, a_jump2) ||
            !try_copy_str(v->a_url1, a_url1) || !try_copy_str(v->a_url2, a_url2) ||
            !try_copy_str(v->a_custom, a_custom)) {
            delete v;
            return nullptr;
        }
        v->wt_w = wt_w;
        v->wt_a = wt_a;
        auto wptr = [](const std::u16string &s) -> const WCHAR * {
            return s.empty() ? nullptr : (const WCHAR *)s.c_str();
        };
        auto aptr = [](const std::string &s) -> const char * {
            return s.empty() ? nullptr : s.c_str();
        };
        v->wt_w.pszType = wptr(v->s_type);
        v->wt_w.pszCaption = wptr(v->s_caption);
        v->wt_w.pszToc = wptr(v->s_toc);
        v->wt_w.pszIndex = wptr(v->s_index);
        v->wt_w.pszFile = wptr(v->s_file);
        v->wt_w.pszHome = wptr(v->s_home);
        v->wt_w.pszJump1 = wptr(v->s_jump1);
        v->wt_w.pszJump2 = wptr(v->s_jump2);
        v->wt_w.pszUrlJump1 = wptr(v->s_url1);
        v->wt_w.pszUrlJump2 = wptr(v->s_url2);
        v->wt_w.pszCustomTabs = wptr(v->s_custom);
        v->wt_a.pszType = aptr(v->a_type);
        v->wt_a.pszCaption = aptr(v->a_caption);
        v->wt_a.pszToc = aptr(v->a_toc);
        v->wt_a.pszIndex = aptr(v->a_index);
        v->wt_a.pszFile = aptr(v->a_file);
        v->wt_a.pszHome = aptr(v->a_home);
        v->wt_a.pszJump1 = aptr(v->a_jump1);
        v->wt_a.pszJump2 = aptr(v->a_jump2);
        v->wt_a.pszUrlJump1 = aptr(v->a_url1);
        v->wt_a.pszUrlJump2 = aptr(v->a_url2);
        v->wt_a.pszCustomTabs = aptr(v->a_custom);
        pub_view = v;
        return v;
    }

    void sync_hwnds()
    {
        wt_w.hwndHelp = hwnd;
        wt_w.hwndCaller = caller;
        wt_a.hwndHelp = hwnd;
        wt_a.hwndCaller = caller;
        if (pub_view) {
            __atomic_store_n(&pub_view->wt_w.hwndHelp, hwnd, __ATOMIC_RELEASE);
            __atomic_store_n(&pub_view->wt_w.hwndCaller, caller, __ATOMIC_RELEASE);
            __atomic_store_n(&pub_view->wt_a.hwndHelp, hwnd, __ATOMIC_RELEASE);
            __atomic_store_n(&pub_view->wt_a.hwndCaller, caller, __ATOMIC_RELEASE);
        }
    }

    bool sync_views()
    {
        auto wptr = [](const std::u16string &s) -> const WCHAR * {
            return s.empty() ? nullptr : (const WCHAR *)s.c_str();
        };
        auto u16_to_a = [](const std::u16string &s, std::string &dst) -> bool {
            if (s.empty()) { dst.clear(); return true; }
            char *u = tt_w2u((const WCHAR *)s.c_str(), (int)s.size());
            if (!u) return false;
            bool ok = false;
            {
                tt::UA a(u);
                const char *cs = a.c_str();
                if (cs) ok = try_assign_str(dst, cs, strlen(cs));
            }
            free(u);
            return ok;
        };
        auto aptr = [](const std::string &s) -> const char * {
            return s.empty() ? nullptr : s.c_str();
        };

        wt_w.cbStruct = (int)sizeof(HhWinType<WCHAR>);
        wt_w.fUniCodeStrings = TRUE;
        wt_w.hwndHelp = hwnd;
        wt_w.hwndCaller = caller;
        wt_w.pszType = wptr(s_type);
        wt_w.pszCaption = wptr(s_caption);
        wt_w.pszToc = wptr(s_toc);
        wt_w.pszIndex = wptr(s_index);
        wt_w.pszFile = wptr(s_file);
        wt_w.pszHome = wptr(s_home);
        wt_w.pszJump1 = wptr(s_jump1);
        wt_w.pszJump2 = wptr(s_jump2);
        wt_w.pszUrlJump1 = wptr(s_url1);
        wt_w.pszUrlJump2 = wptr(s_url2);
        wt_w.pszCustomTabs = wptr(s_custom);

        bool ok = u16_to_a(s_type, a_type) &&
                  u16_to_a(s_caption, a_caption) &&
                  u16_to_a(s_toc, a_toc) &&
                  u16_to_a(s_index, a_index) &&
                  u16_to_a(s_file, a_file) &&
                  u16_to_a(s_home, a_home) &&
                  u16_to_a(s_jump1, a_jump1) &&
                  u16_to_a(s_jump2, a_jump2) &&
                  u16_to_a(s_url1, a_url1) &&
                  u16_to_a(s_url2, a_url2) &&
                  u16_to_a(s_custom, a_custom);

        memset(&wt_a, 0, sizeof wt_a);
        wt_a.cbStruct = (int)sizeof(HhWinType<char>);
        wt_a.fUniCodeStrings = FALSE;
        wt_a.fsValidMembers = wt_w.fsValidMembers;
        wt_a.fsWinProperties = wt_w.fsWinProperties;
        wt_a.dwStyles = wt_w.dwStyles;
        wt_a.dwExStyles = wt_w.dwExStyles;
        wt_a.rcWindowPos = wt_w.rcWindowPos;
        wt_a.nShowState = wt_w.nShowState;
        wt_a.hwndHelp = hwnd;
        wt_a.hwndCaller = caller;
        wt_a.paInfoTypes = wt_w.paInfoTypes;
        wt_a.hwndToolBar = wt_w.hwndToolBar;
        wt_a.hwndNavigation = wt_w.hwndNavigation;
        wt_a.hwndHTML = wt_w.hwndHTML;
        wt_a.iNavWidth = wt_w.iNavWidth;
        wt_a.rcHTML = wt_w.rcHTML;
        wt_a.fsToolBarFlags = wt_w.fsToolBarFlags;
        wt_a.fNotExpanded = wt_w.fNotExpanded;
        wt_a.curNavType = wt_w.curNavType;
        wt_a.tabpos = wt_w.tabpos;
        wt_a.idNotify = wt_w.idNotify;
        memcpy(wt_a.tabOrder, wt_w.tabOrder, sizeof wt_a.tabOrder);
        wt_a.cHistory = wt_w.cHistory;
        wt_a.rcMinSize = wt_w.rcMinSize;
        wt_a.cbInfoTypes = wt_w.cbInfoTypes;
        wt_a.pszType = aptr(a_type);
        wt_a.pszCaption = aptr(a_caption);
        wt_a.pszToc = aptr(a_toc);
        wt_a.pszIndex = aptr(a_index);
        wt_a.pszFile = aptr(a_file);
        wt_a.pszHome = aptr(a_home);
        wt_a.pszJump1 = aptr(a_jump1);
        wt_a.pszJump2 = aptr(a_jump2);
        wt_a.pszUrlJump1 = aptr(a_url1);
        wt_a.pszUrlJump2 = aptr(a_url2);
        wt_a.pszCustomTabs = aptr(a_custom);
        invalidate_pub_view();
        return ok;
    }
};

pthread_mutex_t g_hh_mu = PTHREAD_MUTEX_INITIALIZER;
std::set<DWORD_PTR> *g_hh_cookies = nullptr;
std::map<std::string, HelpWinState *> *g_hh_wins = nullptr;
DWORD_PTR g_hh_cookie_next = 0x1001;
HRESULT g_hh_last_hr = 0;
const char16_t *g_hh_last_desc = nullptr;

void set_hh_error_locked(HRESULT hr, const char16_t *desc)
{
    g_hh_last_hr = hr;
    g_hh_last_desc = desc;
}

void set_hh_oom()
{
    pthread_mutex_lock(&g_hh_mu);
    set_hh_error_locked((HRESULT)0x8007000Eu /* E_OUTOFMEMORY */, u"Out of memory");
    pthread_mutex_unlock(&g_hh_mu);
}

bool try_to_lower_ascii(const std::string &s, std::string &out)
{
    if (!try_copy_str(out, s)) return false;
    for (char &c : out) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    return true;
}

/* Bad/NULL pointers read as empty; only OOM fails. */
bool try_safe_copy_w(const WCHAR *w, std::u16string &out)
{
    bool oom = false;
    return tt_peek_guest_wstr(w, out, true, &oom) || !oom;
}

bool try_safe_copy_a(const char *a, std::string &out)
{
    bool oom = false;
    return tt_peek_guest_astr(a, out, true, &oom) || !oom;
}

bool try_w_to_u8(const WCHAR *w, std::string &out)
{
    out.clear();
    std::u16string tmp;
    if (!try_safe_copy_w(w, tmp) || tmp.size() > (size_t)INT_MAX) return false;
    if (tmp.empty()) return true;
    char *s = tt_w2u((const WCHAR *)tmp.c_str(), (int)tmp.size());
    if (!s) return false;
    bool ok = try_assign_str(out, s, strlen(s));
    free(s);
    return ok;
}

bool try_safe_a_to_u8(const char *a, std::string &out)
{
    out.clear();
    std::string tmp;
    if (!try_safe_copy_a(a, tmp)) return false;
    if (tmp.empty()) return true;
    tt::AU u(tmp.c_str());
    return u.c_str() ? try_assign_str(out, u.c_str(), strlen(u.c_str())) : false;
}

bool try_safe_a_to_u16(const char *a, std::u16string &out)
{
    out.clear();
    std::string tmp;
    if (!try_safe_copy_a(a, tmp)) return false;
    if (tmp.empty()) return true;
    tt::AU u(tmp.c_str());
    if (!u.c_str()) return false;
    tt::U16 w(u.c_str());
    if (!w.c_str()) return false;
    return try_assign_str(out, (const char16_t *)w.c_str(), tt_wcslen(w.c_str()));
}

/* Parse "file.chm[::/topic.htm][>window]" */
bool try_parse_hh_spec(const std::string &raw, std::string &file, std::string &topic, std::string &win)
{
    file.clear(); topic.clear(); win.clear();
    const char *p = raw.data();
    size_t len = raw.size();
    if (len >= 7 && !strncasecmp(p, "ms-its:", 7)) { p += 7; len -= 7; }
    else if (len >= 4 && !strncasecmp(p, "its:", 4)) { p += 4; len -= 4; }
    else if (len >= 14 && !strncasecmp(p, "mk:@MSITStore:", 14)) { p += 14; len -= 14; }

    const char *gt = nullptr;
    for (size_t i = len; i > 0; i--) {
        if (p[i - 1] == '>') { gt = p + i - 1; break; }
    }
    if (gt) {
        size_t wlen = (size_t)((p + len) - (gt + 1));
        if (!try_assign_str(win, gt + 1, wlen)) return false;
        len = (size_t)(gt - p);
    }
    const char *cc = nullptr;
    for (size_t i = 0; i + 1 < len; i++) {
        if (p[i] == ':' && p[i + 1] == ':') { cc = p + i; break; }
    }
    if (cc) {
        size_t tlen = (size_t)((p + len) - (cc + 2));
        if (!try_assign_str(topic, cc + 2, tlen)) return false;
        len = (size_t)(cc - p);
    }
    return try_assign_str(file, p, len);
}

HANDLE create_help_hwnd(HANDLE caller, const std::u16string &caption, const HhRect *rc)
{
    typedef HANDLE (WINAPI *create_win_w_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HANDLE, HANDLE, HANDLE, void *);
    static void *cw_slot_ = nullptr;
    auto fn = (create_win_w_t)tt_cached_builtin(&cw_slot_, "user32", "CreateWindowExW");
    if (!fn) return nullptr;
    const WCHAR *title = caption.empty() ? (const WCHAR *)u"HTML Help" : (const WCHAR *)caption.c_str();
    int x = 0, y = 0, w = 640, h = 480;
    if (rc && rc->right > rc->left && rc->bottom > rc->top) {
        x = (int)rc->left; y = (int)rc->top;
        w = (int)(rc->right - rc->left);
        h = (int)(rc->bottom - rc->top);
    }
    /* Hidden overlapped window: valid Win32 HWND (IsWindow == TRUE) without popping UI in headless runs */
    constexpr DWORD WS_OVERLAPPEDWINDOW = 0x00CF0000u;
    return fn(0, (const WCHAR *)u"STATIC", title, WS_OVERLAPPEDWINDOW, x, y, w, h, caller, nullptr, nullptr, nullptr);
}

BOOL is_live_hwnd(HANDLE hwnd)
{
    if (!hwnd) return FALSE;
    typedef BOOL (WINAPI *is_win_t)(HANDLE);
    static void *iw_slot_ = nullptr;
    auto fn = (is_win_t)tt_cached_builtin(&iw_slot_, "user32", "IsWindow");
    return fn ? fn(hwnd) : FALSE;
}

void destroy_help_hwnd(HANDLE hwnd)
{
    if (!hwnd) return;
    typedef BOOL (WINAPI *destroy_win_t)(HANDLE);
    static void *dw_slot_ = nullptr;
    auto fn = (destroy_win_t)tt_cached_builtin(&dw_slot_, "user32", "DestroyWindow");
    if (fn && is_live_hwnd(hwnd)) fn(hwnd);
}

bool take_open_windows_locked(std::vector<HANDLE> &to_destroy, HANDLE *fb, size_t fb_cap, size_t *fb_n)
{
    *fb_n = 0;
    if (!g_hh_wins) return false;
    size_t count = 0;
    for (const auto &kv : *g_hh_wins) {
        if (kv.second->hwnd) count++;
    }
    if (count == 0) return false;
    bool use_vec = count > fb_cap && tt::try_vec_grow(to_destroy, count);
    for (auto &kv : *g_hh_wins) {
        if (!kv.second->hwnd) continue;
        if (use_vec) {
            to_destroy.push_back(kv.second->hwnd);
        } else {
            if (*fb_n >= fb_cap) return true;
            fb[(*fb_n)++] = kv.second->hwnd;
        }
        kv.second->hwnd = nullptr;
        kv.second->sync_hwnds();
    }
    return false;
}

HelpWinState *find_or_create_win_locked(const std::string &key, const std::string &win, bool init_type)
{
    if (!g_hh_wins) g_hh_wins = new (std::nothrow) std::map<std::string, HelpWinState *>();
    if (!g_hh_wins) return nullptr;
    auto it = g_hh_wins->find(key);
    if (it != g_hh_wins->end()) return it->second;
    HelpWinState *st = new (std::nothrow) HelpWinState;
    if (!st) return nullptr;
    std::string map_key;
    if (!try_copy_str(st->key, key) || !try_copy_str(map_key, key)) {
        delete st;
        return nullptr;
    }
    if (init_type) {
        tt::U16 wt(win.c_str());
        if (!wt.c_str() || !try_assign_str(st->s_type, (const char16_t *)wt.c_str(), tt_wcslen(wt.c_str())) ||
            !st->sync_views()) {
            delete st;
            return nullptr;
        }
    }
    constexpr size_t kWinNodeBytes = sizeof(void *) * 6 + sizeof(std::pair<const std::string, HelpWinState *>);
    if (!tt::try_alloc_probe(kWinNodeBytes)) {
        delete st;
        return nullptr;
    }
    g_hh_wins->emplace(std::move(map_key), st);
    return st;
}

struct WinTypeSnap {
    HhWinType<WCHAR> wt = {};
    std::u16string s_type, s_caption, s_toc, s_index, s_file, s_home;
    std::u16string s_jump1, s_jump2, s_url1, s_url2, s_custom;
    bool has_type = false, has_caption = false, has_toc = false, has_index = false, has_file = false, has_home = false;
    bool has_jump1 = false, has_jump2 = false, has_url1 = false, has_url2 = false, has_custom = false;
};

void apply_wintype_snap(HelpWinState *st, WinTypeSnap &in)
{
    DWORD m = in.wt.fsValidMembers;
    st->wt_w.fsValidMembers |= m;
    if (m & HHWIN_PARAM_PROPERTIES)    st->wt_w.fsWinProperties = in.wt.fsWinProperties;
    if (m & HHWIN_PARAM_STYLES)        st->wt_w.dwStyles = in.wt.dwStyles;
    if (m & HHWIN_PARAM_EXSTYLES)      st->wt_w.dwExStyles = in.wt.dwExStyles;
    if (m & HHWIN_PARAM_RECT)          st->wt_w.rcWindowPos = in.wt.rcWindowPos;
    if (m & HHWIN_PARAM_NAV_WIDTH)     st->wt_w.iNavWidth = in.wt.iNavWidth;
    if (m & HHWIN_PARAM_SHOWSTATE)     st->wt_w.nShowState = in.wt.nShowState;
    if (m & HHWIN_PARAM_TB_FLAGS)      st->wt_w.fsToolBarFlags = in.wt.fsToolBarFlags;
    if (m & HHWIN_PARAM_EXPANSION)     st->wt_w.fNotExpanded = in.wt.fNotExpanded;
    if (m & HHWIN_PARAM_TABPOS)        st->wt_w.tabpos = in.wt.tabpos;
    if (m & HHWIN_PARAM_TABORDER)      memcpy(st->wt_w.tabOrder, in.wt.tabOrder, sizeof st->wt_w.tabOrder);
    if (m & HHWIN_PARAM_HISTORY_COUNT) st->wt_w.cHistory = in.wt.cHistory;
    if (m & HHWIN_PARAM_CUR_TAB)       st->wt_w.curNavType = in.wt.curNavType;
    if (in.wt.idNotify) st->wt_w.idNotify = in.wt.idNotify;
    if (in.has_type && !in.s_type.empty()) st->s_type = std::move(in.s_type);
    if (in.has_caption) st->s_caption = std::move(in.s_caption);
    if (in.has_toc) st->s_toc = std::move(in.s_toc);
    if (in.has_index) st->s_index = std::move(in.s_index);
    if (in.has_file) st->s_file = std::move(in.s_file);
    if (in.has_home) st->s_home = std::move(in.s_home);
    if (in.has_jump1) st->s_jump1 = std::move(in.s_jump1);
    if (in.has_jump2) st->s_jump2 = std::move(in.s_jump2);
    if (in.has_url1) st->s_url1 = std::move(in.s_url1);
    if (in.has_url2) st->s_url2 = std::move(in.s_url2);
    if (in.has_custom) st->s_custom = std::move(in.s_custom);
}

HANDLE html_help_core(HANDLE caller, const std::string &raw_file, UINT cmd, DWORD_PTR data, bool ansi_caller)
{
    switch (cmd) {
    case HH_INITIALIZE: {
        if (!data || !tt_mem_writable((void *)data, sizeof(DWORD_PTR))) {
            pthread_mutex_lock(&g_hh_mu);
            set_hh_error_locked((HRESULT)0x80070057u /* E_INVALIDARG */, u"Invalid cookie pointer");
            pthread_mutex_unlock(&g_hh_mu);
            return nullptr;
        }
        pthread_mutex_lock(&g_hh_mu);
        if (!g_hh_cookies) g_hh_cookies = new (std::nothrow) std::set<DWORD_PTR>();
        constexpr size_t kCookieNodeBytes = sizeof(void *) * 6 + sizeof(DWORD_PTR);
        if (!g_hh_cookies || !tt::try_alloc_probe(kCookieNodeBytes)) {
            set_hh_error_locked((HRESULT)0x8007000Eu /* E_OUTOFMEMORY */, u"Out of memory");
            pthread_mutex_unlock(&g_hh_mu);
            return nullptr;
        }
        DWORD_PTR cookie = g_hh_cookie_next++;
        g_hh_cookies->insert(cookie);
        set_hh_error_locked(0, nullptr);
        pthread_mutex_unlock(&g_hh_mu);
        if (!tt_poke_copy((void *)data, &cookie, sizeof cookie)) {
            pthread_mutex_lock(&g_hh_mu);
            if (g_hh_cookies) g_hh_cookies->erase(cookie);
            set_hh_error_locked((HRESULT)0x80070057u /* E_INVALIDARG */, u"Invalid cookie pointer");
            pthread_mutex_unlock(&g_hh_mu);
        }
        return nullptr;
    }
    case HH_UNINITIALIZE: {
        std::vector<HANDLE> to_destroy;
        HANDLE fb[32];
        size_t fb_n = 0;
        bool first_pass = true, should_close = false, more = false;
        do {
            to_destroy.clear();
            fb_n = 0;
            more = false;
            pthread_mutex_lock(&g_hh_mu);
            if (first_pass && g_hh_cookies) {
                g_hh_cookies->erase(data);
                should_close = g_hh_cookies->empty();
            }
            if (should_close)
                more = take_open_windows_locked(to_destroy, fb, sizeof fb / sizeof fb[0], &fb_n);
            if (!more) set_hh_error_locked(0, nullptr);
            pthread_mutex_unlock(&g_hh_mu);
            for (HANDLE h : to_destroy) destroy_help_hwnd(h);
            for (size_t i = 0; i < fb_n; i++) destroy_help_hwnd(fb[i]);
            first_pass = false;
        } while (more);
        return nullptr;
    }
    case HH_CLOSE_ALL: {
        std::vector<HANDLE> to_destroy;
        HANDLE fb[32];
        size_t fb_n = 0;
        bool more = false;
        do {
            to_destroy.clear();
            fb_n = 0;
            pthread_mutex_lock(&g_hh_mu);
            more = take_open_windows_locked(to_destroy, fb, sizeof fb / sizeof fb[0], &fb_n);
            if (!more) set_hh_error_locked(0, nullptr);
            pthread_mutex_unlock(&g_hh_mu);
            for (HANDLE h : to_destroy) destroy_help_hwnd(h);
            for (size_t i = 0; i < fb_n; i++) destroy_help_hwnd(fb[i]);
        } while (more);
        return nullptr;
    }
    case HH_SET_WIN_TYPE: {
        if (!data) {
            pthread_mutex_lock(&g_hh_mu);
            set_hh_error_locked((HRESULT)0x80070057u, u"NULL HH_WINTYPE");
            pthread_mutex_unlock(&g_hh_mu);
            return nullptr;
        }
        std::string file, topic, win;
        if (!try_parse_hh_spec(raw_file, file, topic, win)) { set_hh_oom(); return nullptr; }
        /* Snapshot guest struct and strings before taking g_hh_mu. */
        WinTypeSnap snap;
        bool oom = false;
        if (ansi_caller) {
            const auto *inA = (const HhWinType<char> *)data;
            HhWinType<char> a = {};
            if (!tt_mem_readable(inA, sizeof a)) {
                pthread_mutex_lock(&g_hh_mu);
                set_hh_error_locked((HRESULT)0x80070057u, u"Invalid HH_WINTYPEA");
                pthread_mutex_unlock(&g_hh_mu);
                return nullptr;
            }
            memcpy(&a, inA, sizeof a);
            if (a.cbStruct != (int)sizeof a) {
                pthread_mutex_lock(&g_hh_mu);
                set_hh_error_locked((HRESULT)0x80070057u, u"Invalid HH_WINTYPEA");
                pthread_mutex_unlock(&g_hh_mu);
                return nullptr;
            }
            snap.wt.cbStruct = (int)sizeof snap.wt;
            snap.wt.fUniCodeStrings = TRUE;
            snap.wt.fsValidMembers = a.fsValidMembers;
            snap.wt.fsWinProperties = a.fsWinProperties;
            snap.wt.dwStyles = a.dwStyles;
            snap.wt.dwExStyles = a.dwExStyles;
            snap.wt.rcWindowPos = a.rcWindowPos;
            snap.wt.nShowState = a.nShowState;
            snap.wt.iNavWidth = a.iNavWidth;
            snap.wt.fsToolBarFlags = a.fsToolBarFlags;
            snap.wt.fNotExpanded = a.fNotExpanded;
            snap.wt.curNavType = a.curNavType;
            snap.wt.tabpos = a.tabpos;
            snap.wt.idNotify = a.idNotify;
            memcpy(snap.wt.tabOrder, a.tabOrder, sizeof snap.wt.tabOrder);
            snap.wt.cHistory = a.cHistory;
            if (a.pszType)       { snap.has_type = true;    oom |= !try_safe_a_to_u16(a.pszType, snap.s_type); }
            if (a.pszCaption)    { snap.has_caption = true; oom |= !try_safe_a_to_u16(a.pszCaption, snap.s_caption); }
            if (a.pszToc)        { snap.has_toc = true;     oom |= !try_safe_a_to_u16(a.pszToc, snap.s_toc); }
            if (a.pszIndex)      { snap.has_index = true;   oom |= !try_safe_a_to_u16(a.pszIndex, snap.s_index); }
            if (a.pszFile)       { snap.has_file = true;    oom |= !try_safe_a_to_u16(a.pszFile, snap.s_file); }
            if (a.pszHome)       { snap.has_home = true;    oom |= !try_safe_a_to_u16(a.pszHome, snap.s_home); }
            if (a.pszJump1)      { snap.has_jump1 = true;   oom |= !try_safe_a_to_u16(a.pszJump1, snap.s_jump1); }
            if (a.pszJump2)      { snap.has_jump2 = true;   oom |= !try_safe_a_to_u16(a.pszJump2, snap.s_jump2); }
            if (a.pszUrlJump1)   { snap.has_url1 = true;    oom |= !try_safe_a_to_u16(a.pszUrlJump1, snap.s_url1); }
            if (a.pszUrlJump2)   { snap.has_url2 = true;    oom |= !try_safe_a_to_u16(a.pszUrlJump2, snap.s_url2); }
            if (a.pszCustomTabs) { snap.has_custom = true;  oom |= !try_safe_a_to_u16(a.pszCustomTabs, snap.s_custom); }
            if (!oom && win.empty() && !snap.s_type.empty()) {
                char *u = tt_w2u((const WCHAR *)snap.s_type.c_str(), (int)snap.s_type.size());
                if (!u || !try_assign_str(win, u, strlen(u))) oom = true;
                free(u);
            }
        } else {
            const auto *inW = (const HhWinType<WCHAR> *)data;
            if (!tt_mem_readable(inW, sizeof snap.wt)) {
                pthread_mutex_lock(&g_hh_mu);
                set_hh_error_locked((HRESULT)0x80070057u, u"Invalid HH_WINTYPEW");
                pthread_mutex_unlock(&g_hh_mu);
                return nullptr;
            }
            memcpy(&snap.wt, inW, sizeof snap.wt);
            if (snap.wt.cbStruct != (int)sizeof snap.wt) {
                pthread_mutex_lock(&g_hh_mu);
                set_hh_error_locked((HRESULT)0x80070057u, u"Invalid HH_WINTYPEW");
                pthread_mutex_unlock(&g_hh_mu);
                return nullptr;
            }
            if (snap.wt.pszType)       { snap.has_type = true;    oom |= !try_safe_copy_w(snap.wt.pszType, snap.s_type); }
            if (snap.wt.pszCaption)    { snap.has_caption = true; oom |= !try_safe_copy_w(snap.wt.pszCaption, snap.s_caption); }
            if (snap.wt.pszToc)        { snap.has_toc = true;     oom |= !try_safe_copy_w(snap.wt.pszToc, snap.s_toc); }
            if (snap.wt.pszIndex)      { snap.has_index = true;   oom |= !try_safe_copy_w(snap.wt.pszIndex, snap.s_index); }
            if (snap.wt.pszFile)       { snap.has_file = true;    oom |= !try_safe_copy_w(snap.wt.pszFile, snap.s_file); }
            if (snap.wt.pszHome)       { snap.has_home = true;    oom |= !try_safe_copy_w(snap.wt.pszHome, snap.s_home); }
            if (snap.wt.pszJump1)      { snap.has_jump1 = true;   oom |= !try_safe_copy_w(snap.wt.pszJump1, snap.s_jump1); }
            if (snap.wt.pszJump2)      { snap.has_jump2 = true;   oom |= !try_safe_copy_w(snap.wt.pszJump2, snap.s_jump2); }
            if (snap.wt.pszUrlJump1)   { snap.has_url1 = true;    oom |= !try_safe_copy_w(snap.wt.pszUrlJump1, snap.s_url1); }
            if (snap.wt.pszUrlJump2)   { snap.has_url2 = true;    oom |= !try_safe_copy_w(snap.wt.pszUrlJump2, snap.s_url2); }
            if (snap.wt.pszCustomTabs) { snap.has_custom = true;  oom |= !try_safe_copy_w(snap.wt.pszCustomTabs, snap.s_custom); }
            if (!oom && win.empty() && !snap.s_type.empty()) {
                char *u = tt_w2u((const WCHAR *)snap.s_type.c_str(), (int)snap.s_type.size());
                if (!u || !try_assign_str(win, u, strlen(u))) oom = true;
                free(u);
            }
        }
        if (oom) { set_hh_oom(); return nullptr; }
        if (win.empty()) win = "Main";
        std::string key;
        if (!try_to_lower_ascii(win, key)) { set_hh_oom(); return nullptr; }
        std::u16string fallback_type;
        if (snap.s_type.empty()) {
            tt::U16 u16(win.c_str());
            if (!u16.c_str() || !try_assign_str(fallback_type, (const char16_t *)u16.c_str(), tt_wcslen(u16.c_str()))) {
                set_hh_oom();
                return nullptr;
            }
        }
        pthread_mutex_lock(&g_hh_mu);
        HelpWinState *st = find_or_create_win_locked(key, win, false);
        if (!st) {
            set_hh_error_locked((HRESULT)0x8007000Eu /* E_OUTOFMEMORY */, u"Out of memory");
            pthread_mutex_unlock(&g_hh_mu);
            return nullptr;
        }
        if (!file.empty()) st->file = std::move(file);
        st->caller = caller;
        apply_wintype_snap(st, snap);
        if (st->s_type.empty() && !fallback_type.empty()) st->s_type = std::move(fallback_type);
        if (!st->sync_views()) {
            set_hh_error_locked((HRESULT)0x8007000Eu /* E_OUTOFMEMORY */, u"Out of memory");
            pthread_mutex_unlock(&g_hh_mu);
            return nullptr;
        }
        set_hh_error_locked(0, nullptr);
        pthread_mutex_unlock(&g_hh_mu);
        return nullptr;
    }
    case HH_GET_WIN_TYPE: {
        if (!data || !tt_mem_writable((void *)data, sizeof(void *))) {
            pthread_mutex_lock(&g_hh_mu);
            set_hh_error_locked((HRESULT)0x80070057u, u"Invalid HH_WINTYPE** pointer");
            pthread_mutex_unlock(&g_hh_mu);
            return (HANDLE)(intptr_t)-1;
        }
        std::string file, topic, win, key;
        if (!try_parse_hh_spec(raw_file, file, topic, win)) {
            set_hh_oom();
            void *nullp = nullptr;
            (void)tt_poke_copy((void *)data, &nullp, sizeof nullp);
            return (HANDLE)(intptr_t)-1;
        }
        if (win.empty()) win = "Main";
        if (!try_to_lower_ascii(win, key)) {
            set_hh_oom();
            void *nullp = nullptr;
            (void)tt_poke_copy((void *)data, &nullp, sizeof nullp);
            return (HANDLE)(intptr_t)-1;
        }
        pthread_mutex_lock(&g_hh_mu);
        if (!g_hh_wins) {
            set_hh_error_locked((HRESULT)0x80004005u /* E_FAIL */, u"Window type not found");
            pthread_mutex_unlock(&g_hh_mu);
            void *nullp = nullptr;
            (void)tt_poke_copy((void *)data, &nullp, sizeof nullp);
            return (HANDLE)(intptr_t)-1;
        }
        auto it = g_hh_wins->find(key);
        if (it == g_hh_wins->end()) {
            set_hh_error_locked((HRESULT)0x80004005u /* E_FAIL */, u"Window type not found");
            pthread_mutex_unlock(&g_hh_mu);
            void *nullp = nullptr;
            (void)tt_poke_copy((void *)data, &nullp, sizeof nullp);
            return (HANDLE)(intptr_t)-1;
        }
        HelpWinState *st = it->second;
        WinTypeView *view = st->ensure_pub_view();
        if (!view) {
            set_hh_error_locked((HRESULT)0x8007000Eu /* E_OUTOFMEMORY */, u"Out of memory");
            pthread_mutex_unlock(&g_hh_mu);
            void *nullp = nullptr;
            (void)tt_poke_copy((void *)data, &nullp, sizeof nullp);
            return (HANDLE)(intptr_t)-1;
        }
        view->handed_out = true;
        void *wt_ptr = ansi_caller ? (void *)&view->wt_a : (void *)&view->wt_w;
        HANDLE hwnd = st->hwnd;
        set_hh_error_locked(0, nullptr);
        pthread_mutex_unlock(&g_hh_mu);
        if (!tt_poke_copy((void *)data, &wt_ptr, sizeof wt_ptr))
            return (HANDLE)(intptr_t)-1;
        return hwnd;
    }
    case HH_GET_WIN_HANDLE: {
        std::string file, topic, win, key;
        if (!try_parse_hh_spec(raw_file, file, topic, win)) { set_hh_oom(); return nullptr; }
        if (win.empty() && data) {
            bool ok = ansi_caller ? try_safe_a_to_u8((const char *)data, win) : try_w_to_u8((const WCHAR *)data, win);
            if (!ok) { set_hh_oom(); return nullptr; }
        }
        if (win.empty()) win = "Main";
        if (!try_to_lower_ascii(win, key)) { set_hh_oom(); return nullptr; }
        pthread_mutex_lock(&g_hh_mu);
        HANDLE hwnd = nullptr;
        if (g_hh_wins) {
            auto it = g_hh_wins->find(key);
            if (it != g_hh_wins->end()) hwnd = it->second->hwnd;
        }
        set_hh_error_locked(0, nullptr);
        pthread_mutex_unlock(&g_hh_mu);
        return (hwnd && is_live_hwnd(hwnd)) ? hwnd : nullptr;
    }
    case HH_DISPLAY_TOPIC:
    case HH_DISPLAY_TOC:
    case HH_DISPLAY_INDEX:
    case HH_DISPLAY_SEARCH:
    case HH_HELP_CONTEXT:
    case HH_SAFE_DISPLAY_TOPIC:
    case HH_SYNC:
    case HH_KEYWORD_LOOKUP:
    case HH_ALINK_LOOKUP: {
        std::string file, topic, win, key;
        if (!try_parse_hh_spec(raw_file, file, topic, win)) { set_hh_oom(); return nullptr; }
        if (win.empty()) win = "Main";
        if (!try_to_lower_ascii(win, key)) { set_hh_oom(); return nullptr; }

        if (file.empty()) {
            pthread_mutex_lock(&g_hh_mu);
            auto it = g_hh_wins ? g_hh_wins->find(key) : std::map<std::string, HelpWinState *>::iterator();
            bool have_existing = g_hh_wins && it != g_hh_wins->end() && !it->second->file.empty();
            if (!have_existing) {
                set_hh_error_locked((HRESULT)0x80070057u /* E_INVALIDARG */, u"No help file specified");
                pthread_mutex_unlock(&g_hh_mu);
                return nullptr;
            }
            pthread_mutex_unlock(&g_hh_mu);
        }

        if ((cmd == HH_DISPLAY_TOPIC || cmd == HH_DISPLAY_TOC || cmd == HH_SAFE_DISPLAY_TOPIC) && data) {
            bool ok = ansi_caller ? try_safe_a_to_u8((const char *)data, topic)
                                  : try_w_to_u8((const WCHAR *)data, topic);
            if (!ok) { set_hh_oom(); return nullptr; }
        }

        HANDLE existing_hwnd = nullptr;
        std::u16string caption;
        HhRect rc = {};
        bool have_rect = false;
        pthread_mutex_lock(&g_hh_mu);
        HelpWinState *st = find_or_create_win_locked(key, win, true);
        if (!st) {
            set_hh_error_locked((HRESULT)0x8007000Eu /* E_OUTOFMEMORY */, u"Out of memory");
            pthread_mutex_unlock(&g_hh_mu);
            return nullptr;
        }
        if (!file.empty()) st->file = std::move(file);
        if (!topic.empty()) st->topic = std::move(topic);
        if (cmd == HH_HELP_CONTEXT) st->last_context = data;
        st->caller = caller;
        st->sync_hwnds();
        existing_hwnd = st->hwnd;
        if (!try_copy_str(caption, st->s_caption)) {
            set_hh_error_locked((HRESULT)0x8007000Eu /* E_OUTOFMEMORY */, u"Out of memory");
            pthread_mutex_unlock(&g_hh_mu);
            return nullptr;
        }
        if (st->wt_w.fsValidMembers & HHWIN_PARAM_RECT) { rc = st->wt_w.rcWindowPos; have_rect = true; }
        pthread_mutex_unlock(&g_hh_mu);

        bool created = !(existing_hwnd && is_live_hwnd(existing_hwnd));
        HANDLE hwnd = created ? create_help_hwnd(caller, caption, have_rect ? &rc : nullptr) : existing_hwnd;
        HANDLE dup_to_destroy = nullptr;

        pthread_mutex_lock(&g_hh_mu);
        if (g_hh_wins) {
            auto it2 = g_hh_wins->find(key);
            if (it2 != g_hh_wins->end()) {
                HelpWinState *s2 = it2->second;
                if (created) {
                    if (s2->hwnd && s2->hwnd != existing_hwnd) {
                        dup_to_destroy = hwnd;
                        hwnd = s2->hwnd;
                    } else {
                        s2->hwnd = hwnd;
                        s2->sync_hwnds();
                    }
                } else if (s2->hwnd) {
                    hwnd = s2->hwnd;
                }
            } else if (created) {
                dup_to_destroy = hwnd;
                hwnd = nullptr;
            }
        } else if (created) {
            dup_to_destroy = hwnd;
            hwnd = nullptr;
        }
        set_hh_error_locked(hwnd ? 0 : (HRESULT)0x80004005u, hwnd ? nullptr : u"Failed to create help window");
        pthread_mutex_unlock(&g_hh_mu);
        if (dup_to_destroy) destroy_help_hwnd(dup_to_destroy);
        return hwnd;
    }
    case HH_GET_LAST_ERROR: {
        if (!data || !tt_mem_writable((void *)data, sizeof(HhLastError))) return nullptr;
        auto *le = (HhLastError *)data;
        if (le->cbStruct != (int)sizeof(HhLastError)) return nullptr;
        pthread_mutex_lock(&g_hh_mu);
        HRESULT hr = g_hh_last_hr;
        const char16_t *desc = g_hh_last_desc;
        pthread_mutex_unlock(&g_hh_mu);
        le->hr = hr;
        le->description = nullptr;
        if (desc && *desc)
            le->description = tt_SysAllocString((const WCHAR *)desc);
        return (HANDLE)(uintptr_t)1;
    }
    case HH_DISPLAY_TEXT_POPUP:
    case HH_TP_HELP_CONTEXTMENU:
    case HH_TP_HELP_WM_HELP:
    case HH_SET_GLOBAL_PROPERTY: {
        pthread_mutex_lock(&g_hh_mu);
        set_hh_error_locked(0, nullptr);
        pthread_mutex_unlock(&g_hh_mu);
        return nullptr;
    }
    case HH_PRETRANSLATEMESSAGE:
        return nullptr;
    default:
        pthread_mutex_lock(&g_hh_mu);
        set_hh_error_locked((HRESULT)0x80004001u /* E_NOTIMPL */, u"Unsupported HTML Help command");
        pthread_mutex_unlock(&g_hh_mu);
        return nullptr;
    }
}

} // namespace

static WINAPI HANDLE tt_HtmlHelpW(HANDLE caller, const WCHAR *file, UINT cmd, DWORD_PTR data)
{
    std::string f;
    if (file && !try_w_to_u8(file, f)) {
        set_hh_oom();
        return (cmd == HH_GET_WIN_TYPE) ? (HANDLE)(intptr_t)-1 : nullptr;
    }
    return html_help_core(caller, f, cmd, data, false);
}

static WINAPI HANDLE tt_HtmlHelpA(HANDLE caller, const char *file, UINT cmd, DWORD_PTR data)
{
    std::string f;
    if (file && !try_safe_a_to_u8(file, f)) {
        set_hh_oom();
        return (cmd == HH_GET_WIN_TYPE) ? (HANDLE)(intptr_t)-1 : nullptr;
    }
    return html_help_core(caller, f, cmd, data, true);
}

static WINAPI int tt_doWinMain(HANDLE hinst, char *cmdline)
{
    (void)hinst;
    if (!cmdline) return 0;
    size_t n = 0;
    if (!tt_safe_strnlen(cmdline, 1, 8192, &n) || n == 0) return 0;
    std::string s;
    if (!try_assign_str(s, cmdline, n)) return 0;
    size_t pos = 0;
    while (pos < s.size() && isspace((unsigned char)s[pos])) pos++;
    int mapid = -1;
    if (pos < s.size() && s[pos] == '-') {
        size_t sp = s.find(' ', pos);
        if (sp == std::string::npos) return 0;
        size_t opt_len = sp - (pos + 1);
        const char *opt = s.data() + pos + 1;
        pos = sp + 1;
        while (pos < s.size() && isspace((unsigned char)s[pos])) pos++;
        if (opt_len == 5 && !strncasecmp(opt, "mapid", 5)) {
            size_t sp2 = s.find(' ', pos);
            if (sp2 == std::string::npos) return 0;
            mapid = atoi(s.c_str() + pos);
            pos = sp2 + 1;
            while (pos < s.size() && isspace((unsigned char)s[pos])) pos++;
        } else {
            return 0;
        }
    }
    if (pos >= s.size()) return 0;
    std::string file;
    if (s[pos] == '"') {
        size_t endq = s.find('"', pos + 1);
        size_t flen = (endq == std::string::npos) ? (s.size() - (pos + 1)) : (endq - (pos + 1));
        if (!try_assign_str(file, s.data() + pos + 1, flen)) return 0;
    } else {
        size_t end = s.size();
        while (end > pos && isspace((unsigned char)s[end - 1])) end--;
        if (!try_assign_str(file, s.data() + pos, end - pos)) return 0;
    }
    if (file.empty()) return 0;
    HANDLE hwnd = (mapid >= 0)
                      ? tt_HtmlHelpA(nullptr, file.c_str(), HH_HELP_CONTEXT, (DWORD_PTR)(unsigned)mapid)
                      : tt_HtmlHelpA(nullptr, file.c_str(), HH_DISPLAY_TOPIC, 0);
    if (hwnd) tt_HtmlHelpA(nullptr, nullptr, HH_CLOSE_ALL, 0);
    return 0;
}

TT_EXPORTS("hhctrl.ocx", hhctrl,
    TT_X(doWinMain),  { "#13", (void *)tt_doWinMain },
    TT_X(HtmlHelpA),  { "#14", (void *)tt_HtmlHelpA },
    TT_X(HtmlHelpW),  { "#15", (void *)tt_HtmlHelpW })
