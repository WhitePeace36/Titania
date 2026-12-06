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
#include <algorithm>
#include <ctype.h>
#include <map>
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

struct HelpWinState {
    std::string key;
    std::string file;
    std::string topic;
    DWORD_PTR last_context = 0;
    HANDLE hwnd = nullptr;
    HANDLE caller = nullptr;

    /* Owned string backing for stable HH_WINTYPEW / HH_WINTYPEA pointers */
    std::u16string s_type, s_caption, s_toc, s_index, s_file, s_home;
    std::u16string s_jump1, s_jump2, s_url1, s_url2, s_custom;
    std::string a_type, a_caption, a_toc, a_index, a_file, a_home;
    std::string a_jump1, a_jump2, a_url1, a_url2, a_custom;

    HhWinType<WCHAR> wt_w = {};
    HhWinType<char> wt_a = {};

    void sync_hwnds()
    {
        wt_w.hwndHelp = hwnd;
        wt_w.hwndCaller = caller;
        wt_a.hwndHelp = hwnd;
        wt_a.hwndCaller = caller;
    }

    void sync_views()
    {
        auto wptr = [](const std::u16string &s) -> const WCHAR * {
            return s.empty() ? nullptr : (const WCHAR *)s.c_str();
        };
        auto u16_to_a = [](const std::u16string &s) -> std::string {
            if (s.empty()) return {};
            char *u = tt_w2u((const WCHAR *)s.c_str(), (int)s.size());
            if (!u) return {};
            std::string res;
            { tt::UA a(u); res = a.c_str() ? a.c_str() : ""; }
            free(u);
            return res;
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

        a_type = u16_to_a(s_type);
        a_caption = u16_to_a(s_caption);
        a_toc = u16_to_a(s_toc);
        a_index = u16_to_a(s_index);
        a_file = u16_to_a(s_file);
        a_home = u16_to_a(s_home);
        a_jump1 = u16_to_a(s_jump1);
        a_jump2 = u16_to_a(s_jump2);
        a_url1 = u16_to_a(s_url1);
        a_url2 = u16_to_a(s_url2);
        a_custom = u16_to_a(s_custom);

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
    }
};

pthread_mutex_t g_hh_mu = PTHREAD_MUTEX_INITIALIZER;
std::set<DWORD_PTR> *g_hh_cookies = nullptr;
std::map<std::string, HelpWinState *> *g_hh_wins = nullptr;
DWORD_PTR g_hh_cookie_next = 0x1001;
HRESULT g_hh_last_hr = 0;
std::u16string g_hh_last_desc;

void set_hh_error_locked(HRESULT hr, const char16_t *desc)
{
    g_hh_last_hr = hr;
    g_hh_last_desc = desc ? std::u16string(desc) : std::u16string();
}

std::string to_lower_ascii(const std::string &s)
{
    std::string r = s;
    for (char &c : r) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    return r;
}

std::string w_to_u8(const WCHAR *w, size_t max_chars = 8192)
{
    if (!w) return {};
    size_t n = 0;
    if (!tt_safe_wcsnlen(w, max_chars, &n) || n == 0) return {};
    char *s = tt_w2u(w, (int)n);
    std::string r = s ? s : "";
    free(s);
    return r;
}

std::u16string safe_copy_w(const WCHAR *w, size_t max_chars = 4096)
{
    if (!w) return {};
    size_t n = 0;
    if (!tt_safe_wcsnlen(w, max_chars, &n) || n == 0) return {};
    return std::u16string((const char16_t *)w, n);
}

std::string safe_a_to_u8(const char *a, size_t max_chars = 4096)
{
    if (!a) return {};
    size_t n = 0;
    if (!tt_safe_strnlen(a, 1, max_chars, &n) || n == 0) return {};
    std::string tmp(a, n);
    tt::AU u(tmp.c_str());
    return u.c_str() ? std::string(u.c_str()) : std::string();
}

std::u16string safe_a_to_u16(const char *a, size_t max_chars = 4096)
{
    if (!a) return {};
    size_t n = 0;
    if (!tt_safe_strnlen(a, 1, max_chars, &n) || n == 0) return {};
    std::string tmp(a, n);
    tt::AU u(tmp.c_str());
    tt::U16 w(u.c_str());
    return w.c_str() ? std::u16string((const char16_t *)w.c_str()) : std::u16string();
}

/* Parse "file.chm[::/topic.htm][>window]" */
void parse_hh_spec(const std::string &raw, std::string &file, std::string &topic, std::string &win)
{
    file.clear(); topic.clear(); win.clear();
    std::string s = raw;
    if (!strncasecmp(s.c_str(), "ms-its:", 7)) s = s.substr(7);
    else if (!strncasecmp(s.c_str(), "its:", 4)) s = s.substr(4);
    else if (!strncasecmp(s.c_str(), "mk:@MSITStore:", 14)) s = s.substr(14);

    size_t gt = s.rfind('>');
    if (gt != std::string::npos) {
        win = s.substr(gt + 1);
        s.resize(gt);
    }
    size_t cc = s.find("::");
    if (cc != std::string::npos) {
        topic = s.substr(cc + 2);
        s.resize(cc);
    }
    file = s;
}

HANDLE create_help_hwnd(HANDLE caller, const std::u16string &caption, const HhRect *rc)
{
    typedef HANDLE (WINAPI *create_win_w_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HANDLE, HANDLE, HANDLE, void *);
    auto fn = (create_win_w_t)tt_builtin_lookup("user32", "CreateWindowExW");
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
    auto fn = (is_win_t)tt_builtin_lookup("user32", "IsWindow");
    return fn ? fn(hwnd) : FALSE;
}

void destroy_help_hwnd(HANDLE hwnd)
{
    if (!hwnd) return;
    typedef BOOL (WINAPI *destroy_win_t)(HANDLE);
    auto fn = (destroy_win_t)tt_builtin_lookup("user32", "DestroyWindow");
    if (fn && is_live_hwnd(hwnd)) fn(hwnd);
}

void close_all_windows_unlocked(std::vector<HANDLE> &to_destroy)
{
    if (!g_hh_wins) return;
    for (auto &kv : *g_hh_wins) {
        if (kv.second->hwnd) {
            to_destroy.push_back(kv.second->hwnd);
            kv.second->hwnd = nullptr;
            kv.second->sync_hwnds();
        }
    }
}

void apply_wintype_w(HelpWinState *st, const HhWinType<WCHAR> &in, bool do_sync = true)
{
    DWORD m = in.fsValidMembers;
    st->wt_w.fsValidMembers |= m;
    if (m & HHWIN_PARAM_PROPERTIES)    st->wt_w.fsWinProperties = in.fsWinProperties;
    if (m & HHWIN_PARAM_STYLES)        st->wt_w.dwStyles = in.dwStyles;
    if (m & HHWIN_PARAM_EXSTYLES)      st->wt_w.dwExStyles = in.dwExStyles;
    if (m & HHWIN_PARAM_RECT)          st->wt_w.rcWindowPos = in.rcWindowPos;
    if (m & HHWIN_PARAM_NAV_WIDTH)     st->wt_w.iNavWidth = in.iNavWidth;
    if (m & HHWIN_PARAM_SHOWSTATE)     st->wt_w.nShowState = in.nShowState;
    if (m & HHWIN_PARAM_TB_FLAGS)      st->wt_w.fsToolBarFlags = in.fsToolBarFlags;
    if (m & HHWIN_PARAM_EXPANSION)     st->wt_w.fNotExpanded = in.fNotExpanded;
    if (m & HHWIN_PARAM_TABPOS)        st->wt_w.tabpos = in.tabpos;
    if (m & HHWIN_PARAM_TABORDER)      memcpy(st->wt_w.tabOrder, in.tabOrder, sizeof st->wt_w.tabOrder);
    if (m & HHWIN_PARAM_HISTORY_COUNT) st->wt_w.cHistory = in.cHistory;
    if (m & HHWIN_PARAM_CUR_TAB)       st->wt_w.curNavType = in.curNavType;
    if (in.idNotify) st->wt_w.idNotify = in.idNotify;
    if (in.pszType) { auto v = safe_copy_w(in.pszType); if (!v.empty()) st->s_type = std::move(v); }
    if (in.pszCaption) st->s_caption = safe_copy_w(in.pszCaption);
    if (in.pszToc) st->s_toc = safe_copy_w(in.pszToc);
    if (in.pszIndex) st->s_index = safe_copy_w(in.pszIndex);
    if (in.pszFile) st->s_file = safe_copy_w(in.pszFile);
    if (in.pszHome) st->s_home = safe_copy_w(in.pszHome);
    if (in.pszJump1) st->s_jump1 = safe_copy_w(in.pszJump1);
    if (in.pszJump2) st->s_jump2 = safe_copy_w(in.pszJump2);
    if (in.pszUrlJump1) st->s_url1 = safe_copy_w(in.pszUrlJump1);
    if (in.pszUrlJump2) st->s_url2 = safe_copy_w(in.pszUrlJump2);
    if (in.pszCustomTabs) st->s_custom = safe_copy_w(in.pszCustomTabs);
    if (do_sync) st->sync_views();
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
        if (!g_hh_cookies) g_hh_cookies = new std::set<DWORD_PTR>();
        DWORD_PTR cookie = g_hh_cookie_next++;
        g_hh_cookies->insert(cookie);
        set_hh_error_locked(0, nullptr);
        pthread_mutex_unlock(&g_hh_mu);
        *(DWORD_PTR *)data = cookie;
        return nullptr;
    }
    case HH_UNINITIALIZE: {
        std::vector<HANDLE> to_destroy;
        pthread_mutex_lock(&g_hh_mu);
        if (g_hh_cookies) {
            g_hh_cookies->erase(data);
            if (g_hh_cookies->empty()) close_all_windows_unlocked(to_destroy);
        }
        set_hh_error_locked(0, nullptr);
        pthread_mutex_unlock(&g_hh_mu);
        for (HANDLE h : to_destroy) destroy_help_hwnd(h);
        return nullptr;
    }
    case HH_CLOSE_ALL: {
        std::vector<HANDLE> to_destroy;
        pthread_mutex_lock(&g_hh_mu);
        close_all_windows_unlocked(to_destroy);
        set_hh_error_locked(0, nullptr);
        pthread_mutex_unlock(&g_hh_mu);
        for (HANDLE h : to_destroy) destroy_help_hwnd(h);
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
        parse_hh_spec(raw_file, file, topic, win);
        if (ansi_caller) {
            const auto *inA = (const HhWinType<char> *)data;
            if (!tt_mem_readable(inA, sizeof *inA) || inA->cbStruct != (int)sizeof *inA) {
                pthread_mutex_lock(&g_hh_mu);
                set_hh_error_locked((HRESULT)0x80070057u, u"Invalid HH_WINTYPEA");
                pthread_mutex_unlock(&g_hh_mu);
                return nullptr;
            }
            std::u16string wtype = safe_a_to_u16(inA->pszType);
            if (win.empty() && !wtype.empty()) {
                char *u = tt_w2u((const WCHAR *)wtype.c_str(), (int)wtype.size());
                if (u) { win = u; free(u); }
            }
            if (win.empty()) win = "Main";
            std::string key = to_lower_ascii(win);
            pthread_mutex_lock(&g_hh_mu);
            if (!g_hh_wins) g_hh_wins = new std::map<std::string, HelpWinState *>();
            HelpWinState *&st = (*g_hh_wins)[key];
            if (!st) { st = new HelpWinState; st->key = key; }
            if (!file.empty()) st->file = file;
            st->caller = caller;
            HhWinType<WCHAR> tmpW = {};
            tmpW.cbStruct = (int)sizeof tmpW;
            tmpW.fUniCodeStrings = TRUE;
            tmpW.fsValidMembers = inA->fsValidMembers;
            tmpW.fsWinProperties = inA->fsWinProperties;
            tmpW.dwStyles = inA->dwStyles;
            tmpW.dwExStyles = inA->dwExStyles;
            tmpW.rcWindowPos = inA->rcWindowPos;
            tmpW.nShowState = inA->nShowState;
            tmpW.iNavWidth = inA->iNavWidth;
            tmpW.fsToolBarFlags = inA->fsToolBarFlags;
            tmpW.fNotExpanded = inA->fNotExpanded;
            tmpW.curNavType = inA->curNavType;
            tmpW.tabpos = inA->tabpos;
            tmpW.idNotify = inA->idNotify;
            memcpy(tmpW.tabOrder, inA->tabOrder, sizeof tmpW.tabOrder);
            tmpW.cHistory = inA->cHistory;
            apply_wintype_w(st, tmpW, false);
            if (!wtype.empty()) st->s_type = wtype;
            else { tt::U16 u16(win.c_str()); if (u16.c_str()) st->s_type = (const char16_t *)u16.c_str(); }
            if (inA->pszCaption) st->s_caption = safe_a_to_u16(inA->pszCaption);
            if (inA->pszToc) st->s_toc = safe_a_to_u16(inA->pszToc);
            if (inA->pszIndex) st->s_index = safe_a_to_u16(inA->pszIndex);
            if (inA->pszFile) st->s_file = safe_a_to_u16(inA->pszFile);
            if (inA->pszHome) st->s_home = safe_a_to_u16(inA->pszHome);
            if (inA->pszJump1) st->s_jump1 = safe_a_to_u16(inA->pszJump1);
            if (inA->pszJump2) st->s_jump2 = safe_a_to_u16(inA->pszJump2);
            if (inA->pszUrlJump1) st->s_url1 = safe_a_to_u16(inA->pszUrlJump1);
            if (inA->pszUrlJump2) st->s_url2 = safe_a_to_u16(inA->pszUrlJump2);
            if (inA->pszCustomTabs) st->s_custom = safe_a_to_u16(inA->pszCustomTabs);
            st->sync_views();
            set_hh_error_locked(0, nullptr);
            pthread_mutex_unlock(&g_hh_mu);
            return nullptr;
        } else {
            const auto *inW = (const HhWinType<WCHAR> *)data;
            if (!tt_mem_readable(inW, sizeof *inW) || inW->cbStruct != (int)sizeof *inW) {
                pthread_mutex_lock(&g_hh_mu);
                set_hh_error_locked((HRESULT)0x80070057u, u"Invalid HH_WINTYPEW");
                pthread_mutex_unlock(&g_hh_mu);
                return nullptr;
            }
            if (win.empty() && inW->pszType) win = w_to_u8(inW->pszType);
            if (win.empty()) win = "Main";
            std::string key = to_lower_ascii(win);
            pthread_mutex_lock(&g_hh_mu);
            if (!g_hh_wins) g_hh_wins = new std::map<std::string, HelpWinState *>();
            HelpWinState *&st = (*g_hh_wins)[key];
            if (!st) { st = new HelpWinState; st->key = key; }
            if (!file.empty()) st->file = file;
            st->caller = caller;
            apply_wintype_w(st, *inW, false);
            if (st->s_type.empty()) { tt::U16 u16(win.c_str()); if (u16.c_str()) st->s_type = (const char16_t *)u16.c_str(); }
            st->sync_views();
            set_hh_error_locked(0, nullptr);
            pthread_mutex_unlock(&g_hh_mu);
            return nullptr;
        }
    }
    case HH_GET_WIN_TYPE: {
        if (!data || !tt_mem_writable((void *)data, sizeof(void *))) {
            pthread_mutex_lock(&g_hh_mu);
            set_hh_error_locked((HRESULT)0x80070057u, u"Invalid HH_WINTYPE** pointer");
            pthread_mutex_unlock(&g_hh_mu);
            return (HANDLE)(intptr_t)-1;
        }
        std::string file, topic, win;
        parse_hh_spec(raw_file, file, topic, win);
        if (win.empty()) win = "Main";
        std::string key = to_lower_ascii(win);
        pthread_mutex_lock(&g_hh_mu);
        if (!g_hh_wins) {
            set_hh_error_locked((HRESULT)0x80004005u /* E_FAIL */, u"Window type not found");
            pthread_mutex_unlock(&g_hh_mu);
            *(void **)data = nullptr;
            return (HANDLE)(intptr_t)-1;
        }
        auto it = g_hh_wins->find(key);
        if (it == g_hh_wins->end()) {
            set_hh_error_locked((HRESULT)0x80004005u /* E_FAIL */, u"Window type not found");
            pthread_mutex_unlock(&g_hh_mu);
            *(void **)data = nullptr;
            return (HANDLE)(intptr_t)-1;
        }
        HelpWinState *st = it->second;
        *(void **)data = ansi_caller ? (void *)&st->wt_a : (void *)&st->wt_w;
        HANDLE hwnd = st->hwnd;
        set_hh_error_locked(0, nullptr);
        pthread_mutex_unlock(&g_hh_mu);
        return hwnd;
    }
    case HH_GET_WIN_HANDLE: {
        std::string file, topic, win;
        parse_hh_spec(raw_file, file, topic, win);
        if (win.empty() && data) {
            win = ansi_caller ? safe_a_to_u8((const char *)data) : w_to_u8((const WCHAR *)data);
        }
        if (win.empty()) win = "Main";
        std::string key = to_lower_ascii(win);
        pthread_mutex_lock(&g_hh_mu);
        HANDLE hwnd = nullptr;
        if (g_hh_wins) {
            auto it = g_hh_wins->find(key);
            if (it != g_hh_wins->end() && is_live_hwnd(it->second->hwnd)) hwnd = it->second->hwnd;
        }
        set_hh_error_locked(0, nullptr);
        pthread_mutex_unlock(&g_hh_mu);
        return hwnd;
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
        std::string file, topic, win;
        parse_hh_spec(raw_file, file, topic, win);
        if (win.empty()) win = "Main";
        std::string key = to_lower_ascii(win);

        if (file.empty()) {
            pthread_mutex_lock(&g_hh_mu);
            bool have_existing = g_hh_wins && g_hh_wins->find(key) != g_hh_wins->end() && !(*g_hh_wins)[key]->file.empty();
            if (!have_existing) {
                set_hh_error_locked((HRESULT)0x80070057u /* E_INVALIDARG */, u"No help file specified");
                pthread_mutex_unlock(&g_hh_mu);
                return nullptr;
            }
            pthread_mutex_unlock(&g_hh_mu);
        }

        if ((cmd == HH_DISPLAY_TOPIC || cmd == HH_DISPLAY_TOC || cmd == HH_SAFE_DISPLAY_TOPIC) && data) {
            topic = ansi_caller ? safe_a_to_u8((const char *)data, 4096) : w_to_u8((const WCHAR *)data, 4096);
        }

        HANDLE existing_hwnd = nullptr;
        std::u16string caption;
        HhRect rc = {};
        bool have_rect = false;
        pthread_mutex_lock(&g_hh_mu);
        if (!g_hh_wins) g_hh_wins = new std::map<std::string, HelpWinState *>();
        HelpWinState *&st = (*g_hh_wins)[key];
        if (!st) {
            st = new HelpWinState;
            st->key = key;
            tt::U16 wt(win.c_str());
            if (wt.c_str()) st->s_type = (const char16_t *)wt.c_str();
            st->sync_views();
        }
        if (!file.empty()) st->file = file;
        if (!topic.empty()) st->topic = topic;
        if (cmd == HH_HELP_CONTEXT) st->last_context = data;
        st->caller = caller;
        st->sync_hwnds();
        existing_hwnd = st->hwnd;
        caption = st->s_caption;
        if (st->wt_w.fsValidMembers & HHWIN_PARAM_RECT) { rc = st->wt_w.rcWindowPos; have_rect = true; }
        pthread_mutex_unlock(&g_hh_mu);

        HANDLE hwnd = (existing_hwnd && is_live_hwnd(existing_hwnd))
                          ? existing_hwnd
                          : create_help_hwnd(caller, caption, have_rect ? &rc : nullptr);

        pthread_mutex_lock(&g_hh_mu);
        if (g_hh_wins && g_hh_wins->count(key)) {
            HelpWinState *s2 = (*g_hh_wins)[key];
            s2->hwnd = hwnd;
            s2->sync_hwnds();
        }
        set_hh_error_locked(hwnd ? 0 : (HRESULT)0x80004005u, hwnd ? nullptr : u"Failed to create help window");
        pthread_mutex_unlock(&g_hh_mu);
        return hwnd;
    }
    case HH_GET_LAST_ERROR: {
        if (!data || !tt_mem_writable((void *)data, sizeof(HhLastError))) return nullptr;
        auto *le = (HhLastError *)data;
        if (le->cbStruct != (int)sizeof(HhLastError)) return nullptr;
        pthread_mutex_lock(&g_hh_mu);
        HRESULT hr = g_hh_last_hr;
        std::u16string desc = g_hh_last_desc;
        pthread_mutex_unlock(&g_hh_mu);
        le->hr = hr;
        le->description = nullptr;
        if (!desc.empty()) {
            typedef WCHAR *(WINAPI *sys_alloc_t)(const WCHAR *);
            auto fn = (sys_alloc_t)tt_builtin_lookup("oleaut32", "SysAllocString");
            if (fn) le->description = fn((const WCHAR *)desc.c_str());
        }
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
    std::string f = file ? w_to_u8(file) : "";
    return html_help_core(caller, f, cmd, data, false);
}

static WINAPI HANDLE tt_HtmlHelpA(HANDLE caller, const char *file, UINT cmd, DWORD_PTR data)
{
    std::string f;
    if (file) {
        size_t n = 0;
        if (tt_safe_strnlen(file, 1, 8192, &n) && n) {
            std::string tmp(file, n);
            tt::AU u(tmp.c_str());
            f = u.c_str();
        }
    }
    return html_help_core(caller, f, cmd, data, true);
}

static WINAPI int tt_doWinMain(HANDLE hinst, char *cmdline)
{
    (void)hinst;
    if (!cmdline) return 0;
    size_t n = 0;
    if (!tt_safe_strnlen(cmdline, 1, 8192, &n) || n == 0) return 0;
    std::string s(cmdline, n);
    size_t pos = 0;
    while (pos < s.size() && isspace((unsigned char)s[pos])) pos++;
    int mapid = -1;
    if (pos < s.size() && s[pos] == '-') {
        size_t sp = s.find(' ', pos);
        if (sp == std::string::npos) return 0;
        std::string opt = s.substr(pos + 1, sp - pos - 1);
        pos = sp + 1;
        while (pos < s.size() && isspace((unsigned char)s[pos])) pos++;
        if (!strcasecmp(opt.c_str(), "mapid")) {
            size_t sp2 = s.find(' ', pos);
            if (sp2 == std::string::npos) return 0;
            mapid = atoi(s.substr(pos, sp2 - pos).c_str());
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
        file = (endq == std::string::npos) ? s.substr(pos + 1) : s.substr(pos + 1, endq - pos - 1);
    } else {
        file = s.substr(pos);
        while (!file.empty() && isspace((unsigned char)file.back())) file.pop_back();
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
