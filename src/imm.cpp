/*
 * imm32: input contexts and composition, driven by the compositor's input method through
 * text-input-v3 (wayland.cpp).
 *
 *  - Input contexts: a default one for every window, ImmCreateContext / ImmDestroyContext,
 *    ImmAssociateContext(Ex) (NULL disables the IME for a window, IACE_CHILDREN / IACE_DEFAULT),
 *    ImmGetContext / ImmReleaseContext, ImmDisableIME, open status, conversion status.
 *  - The composition: ImmGetCompositionStringA/W (GCS_COMPSTR, GCS_COMPATTR, GCS_COMPCLAUSE,
 *    GCS_CURSORPOS, GCS_DELTASTART, GCS_RESULTSTR, GCS_RESULTCLAUSE; sizes in bytes, ANSI in the
 *    code page), ImmSetCompositionStringA/W (SCS_SETSTR), ImmNotifyIME (NI_COMPOSITIONSTR: complete
 *    or cancel), ImmSetCompositionWindow / ImmSetCandidateWindow (and Get), which also tell the
 *    compositor where the text cursor is (set_cursor_rectangle). ImmGetCandidateListA/W: no lists (the
 *    input method's own popup shows the candidates; text-input-v3 does not send them).
 *  - The input method's preedit and commit strings become WM_IME_STARTCOMPOSITION,
 *    WM_IME_COMPOSITION (GCS_* flags in lParam) and WM_IME_ENDCOMPOSITION on the focus window's
 *    thread; DefWindowProc turns a result into WM_IME_CHAR and that into WM_CHAR (user32.cpp), so
 *    programs that know nothing about IMEs get the committed text as characters. A window without an
 *    input context (or with the IME closed) gets committed text as WM_CHAR directly. delete_surrounding
 *    becomes Backspace / Delete key presses.
 *  - WM_IME_SETCONTEXT goes to the windows that lose and gain the focus; ImmGetDefaultIMEWnd is the
 *    thread's hidden "IME" window.
 */
#include "user.h"
#include "xwindow.h"
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <new>

extern HWND tt_user_focus_window(void);
extern bool tt_caret_info(HWND *h, RECT *r, bool *visible);
template <class F> static F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

namespace {

enum { GCS_COMPREADSTR = 1, GCS_COMPREADATTR = 2, GCS_COMPREADCLAUSE = 4, GCS_COMPSTR = 8, GCS_COMPATTR = 0x10, GCS_COMPCLAUSE = 0x20,
       GCS_CURSORPOS = 0x80, GCS_DELTASTART = 0x100, GCS_RESULTREADSTR = 0x200, GCS_RESULTREADCLAUSE = 0x400, GCS_RESULTSTR = 0x800,
       GCS_RESULTCLAUSE = 0x1000 };
enum { ATTR_INPUT = 0, ATTR_TARGET_CONVERTED = 1, ATTR_CONVERTED = 2 };
enum { WM_IME_STARTCOMPOSITION = 0x010D, WM_IME_ENDCOMPOSITION = 0x010E, WM_IME_COMPOSITION = 0x010F, WM_IME_SETCONTEXT = 0x0281,
       WM_IME_NOTIFY = 0x0282, WM_IME_CHAR = 0x0286 };
enum { IMN_SETCONVERSIONMODE = 6, IMN_SETOPENSTATUS = 8, IMN_SETCANDIDATEPOS = 9, IMN_SETCOMPOSITIONWINDOW = 0xB };
enum { NI_COMPOSITIONSTR = 0x15, CPS_COMPLETE = 1, CPS_CONVERT = 2, CPS_REVERT = 3, CPS_CANCEL = 4 };
enum { SCS_SETSTR = 9 };
enum { IACE_CHILDREN = 1, IACE_DEFAULT = 0x10, IACE_IGNORENOCONTEXT = 0x20 };
constexpr LONG IMM_ERROR_NODATA = -1, IMM_ERROR_GENERAL = -2;
constexpr uint32_t IMC_MAGIC = 0x434D4954;   /* "TIMC" */
constexpr DWORD ISC_SHOWUIALL = 0xC000000F;

struct COMPOSITIONFORM_ { DWORD dwStyle; POINT ptCurrentPos; RECT rcArea; };
struct CANDIDATEFORM_ { DWORD dwIndex, dwStyle; POINT ptCurrentPos; RECT rcArea; };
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
struct INPUTCONTEXT_ {
    HWND hWnd;
    BOOL fOpen;
    POINT ptStatusWndPos;
    POINT ptSoftKbdPos;
    DWORD fdwConversion;
    DWORD fdwSentence;
    union { LOGFONTA_ A; LOGFONTW_ W; } lfFont;
    COMPOSITIONFORM_ cfCompForm;
    CANDIDATEFORM_ cfCandForm[4];
    HANDLE hCompStr;
    HANDLE hCandInfo;
    HANDLE hGuideLine;
    HANDLE hPrivate;
    DWORD dwNumMsgBuf;
    HANDLE hMsgBuf;
    DWORD fdwInit;
    DWORD dwReserve[3];
};

struct imc {
    uint32_t magic = IMC_MAGIC;
    uint32_t refs = 1;   /* under imm_lock (live_imcs holds 1 until ImmDestroyContext) */
    DWORD tid = 0;
    uint32_t lock_count = 0;
    bool open = true, composing = false, app_comp = false;
    bool ti_opt_in = false;   /* explicit ImmSetOpenStatus(TRUE)/Composition/Candidate/StatusWindow opt-in for Wayland text-input-v3 */
    bool has_status_pos = false;
    bool used = false;   /* an Imm* call took it (Windows locked it): ImmDestroyContext then clears the last error */
    std::u16string comp, result;
    int cursor = 0, target_begin = -1, target_end = -1, delta = 0;
    DWORD conversion = 1 /* IME_CMODE_NATIVE */, sentence = 8 /* IME_SMODE_PHRASEPREDICT */;
    COMPOSITIONFORM_ cf = {};
    CANDIDATEFORM_ cand[4] = {};
    POINT status_pos = {};
    UINT last_vk = 0;
    INPUTCONTEXT_ ic = {};
};
struct reg_word {
    DWORD hkl;
    DWORD style;
    std::u16string reading;
    std::u16string word;
};
struct IMEINFO_ {
    DWORD dwPrivateDataSize;
    DWORD fdwProperty;
    DWORD fdwConversionCaps;
    DWORD fdwSentenceCaps;
    DWORD fdwUICaps;
    DWORD fdwSCSCaps;
    DWORD fdwSelectCaps;
};
static_assert(sizeof(IMEINFO_) == 28, "IMEINFO size");

struct installed_ime {
    std::u16string path;
    std::u16string filename;
    std::u16string desc;
    HINSTANCE mod = nullptr;
    IMEINFO_ info = {};
    bool pinned = false;
    bool unload_pending = false;
    int in_use = 0;
};
pthread_mutex_t imm_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
__attribute__((constructor)) static void imm_lock_region(void) { tt_mutex_region(&imm_lock); }
imc default_imc;
std::unordered_set<imc *> live_imcs;     /* created IMCs not yet destroyed */
std::unordered_set<imc *> locked_imcs;   /* IMCs with active ImmLockIMC refs (may outlive ImmDestroyContext) */
std::unordered_map<HWND, imc *> assoc;   /* windows with another context; nullptr: no IME */
std::vector<DWORD> disabled_threads;     /* ImmDisableIME */
bool disabled_process;
bool legacy_ime_disabled;
std::unordered_set<DWORD> tsf_disabled_threads; /* ImmDisableTextFrameService */
bool tsf_disabled_process;
std::unordered_set<DWORD> registered_ime_hkls;  /* explicitly registered IME HKLs */
std::unordered_map<DWORD, installed_ime> installed_imes;
std::vector<reg_word> registered_words;
std::unordered_map<DWORD, HWND> ime_windows;   /* ImmGetDefaultIMEWnd per thread */
std::unordered_map<DWORD, void *> active_ime_layouts; /* ImmActivateLayout per thread */
DWORD g_ctf_toolbar_state = 0;
DWORD g_next_installed_hkl = 0xE0100409u;
HWND ti_wanted_top = nullptr;   /* toplevel HWND currently requesting Wayland text-input-v3 (under imm_lock) */

void delete_imc(imc *del);
void ensure_imc_imccs_locked(imc *p);

struct imc_ref {
    imc *c = nullptr;
    imc_ref() = default;
    explicit imc_ref(imc *p) : c(p) {}
    imc_ref(const imc_ref &) = delete;
    imc_ref &operator=(const imc_ref &) = delete;
    imc_ref(imc_ref &&o) noexcept : c(o.c) { o.c = nullptr; }
    imc_ref &operator=(imc_ref &&o) noexcept { if (this != &o) { reset(); c = o.c; o.c = nullptr; } return *this; }
    ~imc_ref() { reset(); }
    void reset()
    {
        if (!c) return;
        imc *del = nullptr;
        if (c != &default_imc) {
            tt::ScopedLock l(imm_lock);
            if (--c->refs == 0) del = c;
        }
        c = nullptr;
        if (del) delete_imc(del);
    }
    explicit operator bool() const { return c != nullptr; }
    imc *operator->() const { return c; }
    imc *get() const { return c; }
};

imc_ref ctx_of(void *h)
{
    if (!h) return {};
    imc *c = (imc *)h;
    if (c == &default_imc) return imc_ref(c);
    tt::ScopedLock l(imm_lock);
    if (!live_imcs.count(c)) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return {}; }
    c->refs++;
    c->used = true;
    return imc_ref(c);
}
DWORD current_tid() { return api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentThreadId")(); }
bool thread_disabled(DWORD tid)
{
    tt::ScopedLock l(imm_lock);
    if (disabled_process) return true;
    for (DWORD t : disabled_threads) if (t == tid) return true;
    return false;
}
/* the context a window uses: its association (walking up for IACE_CHILDREN ones), else the default */
imc_ref window_ctx(HWND h)
{
    tt::ScopedLock l(imm_lock);
    auto it = assoc.find(h);
    if (it != assoc.end()) {
        imc *c = it->second;
        if (c && c != &default_imc) c->refs++;
        return imc_ref(c);
    }
    return imc_ref(&default_imc);
}
LRESULT send(HWND h, UINT m, WPARAM w, LPARAM l) { return api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", "SendMessageW")(h, m, w, l); }
void send_notify(HWND h, UINT m, WPARAM w, LPARAM l) { api<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", "SendNotifyMessageW")(h, m, w, l); }
HWND focus_window() { return tt_user_focus_window(); }
/* the window a context is used by now: the focus window if it uses it */
HWND owner_of(imc *c) { HWND f = focus_window(); return f && window_ctx(f).get() == c ? f : nullptr; }

std::string to_acp(const std::u16string &s)
{
    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    w2m_t w2m = api<w2m_t>("kernel32", "WideCharToMultiByte");
    int n = w2m(0 /* CP_ACP */, 0, (const WCHAR *)s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string out((size_t)(n > 0 ? n : 0), '\0');
    if (n > 0) w2m(0, 0, (const WCHAR *)s.data(), (int)s.size(), &out[0], n, nullptr, nullptr);
    return out;
}
std::u16string from_acp(const char *s, int len)
{
    if (!s || len <= 0) return {};
    typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    m2w_t m2w = api<m2w_t>("kernel32", "MultiByteToWideChar");
    int n = m2w(0, 0, s, len, nullptr, 0);
    std::u16string out((size_t)(n > 0 ? n : 0), u'\0');
    if (n > 0) m2w(0, 0, s, len, (WCHAR *)&out[0], n);
    return out;
}
int acp_len(const std::u16string &s, int chars) { return (int)to_acp(s.substr(0, (size_t)chars)).size(); }

/* the text cursor for the compositor's candidate window: the composition form, else the caret, in
 * the toplevel surface's coordinates */
void report_cursor(HWND h)
{
    if (!h) return;
    imc_ref c = window_ctx(h);
    POINT p = { 0, 0 }; int height = 16;
    bool have_pos = false;
    if (c) {
        tt::ScopedLock l(imm_lock);
        if (c->cand[0].dwStyle & 0x40 /* CFS_CANDIDATEPOS */) { p = c->cand[0].ptCurrentPos; have_pos = true; }
        else if (c->cf.dwStyle & (2 /* CFS_POINT */ | 1 /* CFS_RECT */ | 0x20 /* CFS_FORCE_POSITION */)) { p = c->cf.ptCurrentPos; have_pos = true; }
    }
    if (!have_pos) api<BOOL (WINAPI *)(POINT *)>("user32", "GetCaretPos")(&p);
    api<BOOL (WINAPI *)(HWND, POINT *)>("user32", "ClientToScreen")(h, &p);
    tt_window *top = tt_window_get(api<HWND (WINAPI *)(HWND, UINT)>("user32", "GetAncestor")(h, 2 /* GA_ROOT */));
    if (!top) return;
    RECT sr; tt_window_surface_rect(top, &sr);
    tt_wl_text_input_cursor(top->wl, p.x - sr.left, p.y - sr.top, 1, height);
}

/* builtin text-input controls (EDIT, RichEdit*, Msftedit) accept text without an explicit Imm* opt-in */
bool is_text_input_class(tt_window *w)
{
    if (!w || !w->cls) return false;
    const WCHAR *n = w->cls->name;
    auto lo = [](WCHAR c) -> WCHAR { return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c; };
    auto eq = [&](const char *s) {
        size_t i = 0;
        for (; s[i] && n[i]; i++) if (lo(n[i]) != (WCHAR)(unsigned char)s[i]) return false;
        return !s[i] && !n[i];
    };
    auto pfx = [&](const char *s) {
        for (size_t i = 0; s[i]; i++) if (lo(n[i]) != (WCHAR)(unsigned char)s[i]) return false;
        return true;
    };
    return eq("edit") || pfx("richedit") || eq("msftedit");
}
bool has_active_caret(HWND h)
{
    if (!h) return false;
    HWND ch = nullptr;
    RECT cr = {};
    bool vis = false;
    return tt_caret_info(&ch, &cr, &vis) && ch == h;
}
/* gate Wayland zwp_text_input_v3 so plain game windows do not trigger compositor hold-for-accents/IME popups */
void sync_text_input(HWND h)
{
    DWORD saved_err = tt_get_last_error();
    tt_window *w = h ? tt_window_get(h) : nullptr;
    HWND top_hwnd = w ? api<HWND (WINAPI *)(HWND, UINT)>("user32", "GetAncestor")(h, 2 /* GA_ROOT */) : nullptr;
    tt_window *top = top_hwnd ? tt_window_get(top_hwnd) : nullptr;
    bool enable = false;
    if (w && top && !thread_disabled(current_tid())) {
        imc_ref c = window_ctx(h);
        if (c) {
            bool open = false, opt_in = false;
            { tt::ScopedLock l(imm_lock); open = c->open; opt_in = c->ti_opt_in; }
            if (open && (opt_in || is_text_input_class(w) || has_active_caret(h)))
                enable = true;
        }
    }
    { tt::ScopedLock l(imm_lock); ti_wanted_top = enable ? top_hwnd : nullptr; }
    tt_wl_text_input_enable(top ? top->wl : nullptr, enable);
    tt_set_last_error(saved_err);
}

/* messages for a composition change, on the window's thread */
void composition_changed(HWND h, imc *c, bool had_result)
{
    if (!h) return;
    bool start = false, send_comp = false, send_gone = false, end = false;
    WPARAM res_ch = 0, comp_ch = 0;
    {
        tt::ScopedLock l(imm_lock);
        if (!c->composing && (!c->comp.empty() || had_result)) { c->composing = true; start = true; }
        if (had_result) res_ch = c->result.empty() ? 0 : c->result[0];
        if (!c->comp.empty()) { send_comp = true; comp_ch = c->comp.back(); }
        else if (c->composing && !had_result) send_gone = true;
        if (c->composing && c->comp.empty()) { c->composing = false; end = true; }
    }
    if (start) send(h, WM_IME_STARTCOMPOSITION, 0, 0);
    if (had_result) send(h, WM_IME_COMPOSITION, res_ch, GCS_RESULTSTR | GCS_RESULTCLAUSE);
    if (send_comp) send(h, WM_IME_COMPOSITION, comp_ch, GCS_COMPSTR | GCS_COMPATTR | GCS_COMPCLAUSE | GCS_CURSORPOS | GCS_DELTASTART);
    else if (send_gone) send(h, WM_IME_COMPOSITION, 0, 0);   /* the composition went away */
    if (end) send(h, WM_IME_ENDCOMPOSITION, 0, 0);
}
/* bumped on focus/context/open-status changes and app composition edits so an input-ordered
 * ime_event held back behind a skipped key/button message during filtered PeekMessage is dropped
 * rather than replaying stale preedit/commit/deletions after focus bounced or composition reset */
uint64_t ime_state_gen;
/* one text-input "done": preedit (cursor range in UTF-16 units, -1 hidden), commit, deletions */
struct ime_event { HWND target; uint64_t gen; std::u16string preedit, commit; int cbegin, cend; unsigned del_before, del_after; };
void apply(void *p)
{
    ime_event *e = (ime_event *)p;
    HWND h = e->target;
    if (h && tt_window_get(h) && focus_window() == h && __atomic_load_n(&ime_state_gen, __ATOMIC_ACQUIRE) == e->gen) {
        /* deletions first, characters with them, and the rest of the event (commit, preedit) only
         * after the program retrieved them: a second call in the order of input runs after the posted
         * keys (bug: the Backspace's WM_CHAR came after the commit and deleted the new text; then, for a
         * program reading GCS_RESULTSTR itself, the result was sent before the posted keys arrived) */
        if (e->del_before || e->del_after) {
            /* keys and the second stage go where this event was, ahead of input queued after it */
            unsigned b = e->del_before, d = e->del_after;
            e->del_before = e->del_after = 0;
            if (tt_post_ime_keys_then_call(h, b, d, apply, e)) return;
        }
        imc_ref c = thread_disabled(current_tid()) ? imc_ref() : window_ctx(h);
        bool open = false;
        if (c) { tt::ScopedLock l(imm_lock); open = c->open; }
        if (!c || !open) {   /* no IME here: committed text arrives as characters */
            for (char16_t ch : e->commit) { WCHAR wc = ch; tt_post_chars(h, 0x0102 /* WM_CHAR */, &wc, 1, 1); }   /* an ANSI window: its ANSI bytes (bug: UTF-16 codes) */
        } else {
            bool had_result = !e->commit.empty();
            {
                tt::ScopedLock l(imm_lock);
                if (had_result) c->result = e->commit;
                size_t old = c->comp.size();
                c->comp = e->preedit;
                c->app_comp = false;
                size_t common = 0; while (common < old && common < c->comp.size()) common++;
                c->delta = (int)common;
                c->cursor = e->cbegin >= 0 ? e->cbegin : (int)c->comp.size();
                c->target_begin = e->cbegin; c->target_end = e->cend;
            }
            composition_changed(h, c.get(), had_result);
        }
    }
    delete e;
}

}   // namespace

/* text-input-v3 (event thread) or the test hook: what the input method did in one "done" */
void tt_imm_on_text_input(const char16_t *preedit, int cbegin, int cend, const char16_t *commit, unsigned del_before, unsigned del_after)
{
    uint64_t gen = __atomic_load_n(&ime_state_gen, __ATOMIC_ACQUIRE);
    HWND target = focus_window();   /* GetFocus only reads user32's focus variable: safe on the event thread */
    tt_window *w = tt_window_get(target);
    if (!w || !w->thread) return;
    ime_event *e = new ime_event{ target, gen, preedit ? preedit : u"", commit ? commit : u"", cbegin, cend, del_before, del_after };
    /* in the order of input: text committed after a key that is still queued comes after that key */
    if (!tt_post_thread_call_input(w->thread, apply, e)) delete e;
}
/* the default IME window, when it exists, is not one of the program's */
bool tt_imm_thread_has_window(void)
{
    DWORD tid = current_tid();
    if (thread_disabled(tid)) return false;   /* (no IME there) */
    HWND ime = nullptr;
    { tt::ScopedLock l(imm_lock); auto it = ime_windows.find(tid); if (it != ime_windows.end()) ime = it->second; }
    return tt_thread_has_window(ime);
}
/* user32: w is activated, on its own thread: IMM initialises COM there (misc.cpp) */
void tt_imm_window_active(tt_window *w)
{
    if (!tt_com_imm_entered() && w->thread == tt_ensure_thread() && !thread_disabled(current_tid())) tt_com_imm_enter();
}
/* user32: one of the thread's windows is gone */
void tt_imm_window_destroyed(void) { if (tt_com_imm_entered() && !tt_imm_thread_has_window()) tt_com_imm_leave(); }
/* user32's SetFocus: WM_IME_SETCONTEXT to both windows; text-input follows the new focus */
void tt_imm_focus_changed(HWND old_focus, HWND new_focus)
{
    __atomic_add_fetch(&ime_state_gen, 1, __ATOMIC_RELEASE);
    if (old_focus && old_focus != new_focus) {
        tt::ScopedLock l(imm_lock);
        default_imc.ti_opt_in = false;
    }
    if (old_focus && tt_window_get(old_focus) && window_ctx(old_focus)) send_notify(old_focus, WM_IME_SETCONTEXT, FALSE, (LPARAM)ISC_SHOWUIALL);
    imc_ref c = new_focus ? window_ctx(new_focus) : imc_ref();
    if (tt_window *w = new_focus ? tt_window_get(new_focus) : nullptr) tt_imm_window_active(w);
    if (c) { send_notify(new_focus, WM_IME_SETCONTEXT, TRUE, (LPARAM)ISC_SHOWUIALL); report_cursor(new_focus); }
    if (!new_focus || new_focus == focus_window()) sync_text_input(new_focus);
}
/* user32's CreateCaret/DestroyCaret/SetCaretPos/ShowCaret: sync text-input activation & cursor rect */
WINAPI void tt_imm_caret_changed(void)
{
    HWND f = focus_window();
    if (!f) return;
    tt_window *fw = tt_window_get(f);
    if (!fw || fw->thread != tt_ensure_thread()) return;
    DWORD saved_err = tt_get_last_error();
    report_cursor(f);
    sync_text_input(f);
    tt_set_last_error(saved_err);
}
/* test hook (TITANIA_TEST_HOOKS=1): 1 if IMM currently requests text-input-v3 for h's toplevel (or any if !h) */
int tt_imm_test_text_input_wanted(HWND h)
{
    HWND top = h ? api<HWND (WINAPI *)(HWND, UINT)>("user32", "GetAncestor")(h, 2 /* GA_ROOT */) : nullptr;
    tt::ScopedLock l(imm_lock);
    return ti_wanted_top && (!top || ti_wanted_top == top) ? 1 : 0;
}

static WINAPI void *tt_ImmGetContext(HWND h)
{
    if (!h) return nullptr;
    if (!tt_window_get(h)) {
        if (tt_xwin_owner(h, NULL)) return nullptr;
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return nullptr;
    }
    if (thread_disabled(current_tid())) return nullptr;
    return window_ctx(h).get();
}
static WINAPI BOOL tt_ImmReleaseContext(HWND h, void *himc) { (void)h; (void)himc; return TRUE; }
static WINAPI void *tt_ImmCreateContext(void)
{
    imc *c = new (std::nothrow) imc();
    if (!c) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    c->open = false;
    c->tid = current_tid();
    DWORD saved_err = tt_get_last_error();
    tt::ScopedLock l(imm_lock);
    ensure_imc_imccs_locked(c);
    live_imcs.insert(c);
    tt_set_last_error(saved_err);
    return c;
}
static WINAPI BOOL tt_ImmDestroyContext(void *himc)
{
    imc *c = (imc *)himc;
    imc *del = nullptr;
    bool reassoc = false;
    {
        tt::ScopedLock l(imm_lock);
        if (c == &default_imc) return FALSE;   /* the thread's own: refused, the last error as it was */
        if (!c || !live_imcs.erase(c)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        for (auto &a : assoc) if (a.second == c) { a.second = &default_imc; reassoc = true; }
        if (c->used) reassoc = true;
        if (--c->refs == 0) del = c;
    }
    if (del) delete_imc(del);
    /* its windows went back to the default context, or it was ever used: ERROR_SUCCESS (Win11 26100) */
    if (reassoc) tt_set_last_error(0);
    return TRUE;
}
static WINAPI void *tt_ImmAssociateContext(HWND h, void *himc)
{
    if (!h) return nullptr;
    if (!tt_window_get(h)) { tt_set_last_error(1400); return nullptr; }
    imc *old = nullptr;
    {
        tt::ScopedLock l(imm_lock);
        imc *c = nullptr;
        if (himc) {
            imc *p = (imc *)himc;
            if (p != &default_imc && !live_imcs.count(p)) { tt_set_last_error(87); return nullptr; }
            c = p;
        }
        auto it = assoc.find(h);
        old = it != assoc.end() ? it->second : &default_imc;
        assoc[h] = c;
    }
    if (h == focus_window()) tt_imm_focus_changed(nullptr, h);
    tt_set_last_error(0);
    return old;
}
static WINAPI BOOL tt_ImmAssociateContextEx(HWND h, void *himc, DWORD flags)
{
    if (himc && !(flags & IACE_DEFAULT) && !ctx_of(himc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_window_get(h)) { tt_set_last_error(1400); return FALSE; }
    std::vector<HWND> targets = { h };
    if (flags & IACE_CHILDREN) {   /* every descendant too */
        typedef HWND (WINAPI *gw_t)(HWND, UINT); gw_t gw = api<gw_t>("user32", "GetWindow");
        for (size_t k = 0; k < targets.size() && k < 4096; k++)
            for (HWND ch = gw(targets[k], 5 /* GW_CHILD */); ch; ch = gw(ch, 2 /* GW_HWNDNEXT */)) targets.push_back(ch);
    }
    {
        tt::ScopedLock l(imm_lock);
        imc *c = nullptr;
        if (himc && !(flags & IACE_DEFAULT)) {
            imc *p = (imc *)himc;
            if (p != &default_imc && !live_imcs.count(p)) { tt_set_last_error(87); return FALSE; }
            c = p;
        }
        for (HWND t : targets) {
            if (flags & IACE_DEFAULT) assoc.erase(t);
            else if ((flags & IACE_IGNORENOCONTEXT) && assoc.count(t) && !assoc[t]) continue;
            else assoc[t] = c;
        }
    }
    HWND f = focus_window();
    for (HWND t : targets) if (t == f) tt_imm_focus_changed(nullptr, f);
    return TRUE;
}
static bool valid_own_tid(DWORD tid)
{
    if (tid == 0 || tid == (DWORD)-1 || tid == current_tid()) return true;
    DWORD saved = tt_get_last_error();
    auto ot = api<HANDLE (WINAPI *)(DWORD, BOOL, DWORD)>("kernel32", "OpenThread");
    auto gpit = api<DWORD (WINAPI *)(HANDLE)>("kernel32", "GetProcessIdOfThread");
    auto gpid = api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentProcessId");
    auto ch = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    bool ok = false;
    if (ot && gpit && gpid && ch) {
        HANDLE ht = ot(0x1000 /* THREAD_QUERY_LIMITED_INFORMATION */, FALSE, tid);
        if (ht) {
            ok = (gpit(ht) == gpid());
            ch(ht);
        }
    }
    tt_set_last_error(saved);
    return ok;
}
static WINAPI BOOL tt_ImmDisableIME(DWORD tid)
{
    if (!valid_own_tid(tid)) return FALSE;
    {
        tt::ScopedLock l(imm_lock);
        if (tid == (DWORD)-1) disabled_process = true;
        else disabled_threads.push_back(tid ? tid : current_tid());
    }
    if (HWND f = focus_window()) {
        tt_window *fw = tt_window_get(f);
        if (fw && fw->thread == tt_ensure_thread()) sync_text_input(f);
    }
    return TRUE;
}
/* ImmDisableTextFrameService: records Text Services Framework (Cicero) disable state per-thread
 * (0: current thread, specific TID) or process-wide (-1). */
static WINAPI BOOL tt_ImmDisableTextFrameService(DWORD tid)
{
    if (!valid_own_tid(tid)) return FALSE;
    tt::ScopedLock l(imm_lock);
    if (tid == (DWORD)-1) tsf_disabled_process = true;
    else tsf_disabled_threads.insert(tid ? tid : current_tid());
    return TRUE;
}
/* ImmIsIME: an IME keyboard layout (high word 0xE000..0xEFFF, e.g. 0xE0010411) or a registered IME HKL; any other
 * layout is the text services framework's IME's (Windows 8+: TRUE) unless ImmDisableTextFrameService turned that off
 * for the thread or the process. NULL: FALSE. */
static bool real_ime(void *hkl)   /* an IME layout itself, not TSF's: what the other Imm* functions act on */
{
    if (!hkl) return false;
    DWORD kl = (DWORD)(uintptr_t)hkl;
    if (((kl >> 16) & 0xF000u) == 0xE000u) return true;
    tt::ScopedLock l(imm_lock);
    return registered_ime_hkls.count(kl) != 0;
}
static WINAPI BOOL tt_ImmIsIME(void *hkl)
{
    if (!hkl) return FALSE;
    if (real_ime(hkl)) return TRUE;
    DWORD tid = current_tid();
    tt::ScopedLock l(imm_lock);
    return !(tsf_disabled_process || tsf_disabled_threads.count(tid)) ? TRUE : FALSE;
}
/* GetOpen/ConversionStatus and AssociateContext: ERROR_SUCCESS when they succeed (Windows) */
static WINAPI BOOL tt_ImmGetOpenStatus(void *himc)
{
    imc_ref c = ctx_of(himc);
    if (!c) return FALSE;
    tt_set_last_error(0);
    tt::ScopedLock l(imm_lock);
    return c->open;
}
static WINAPI BOOL tt_ImmSetOpenStatus(void *himc, BOOL open)
{
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    bool want = open != 0;
    bool open_changed = false, opt_changed = false, was_composing = false;
    {
        tt::ScopedLock l(imm_lock);
        open_changed = (c->open != want);
        opt_changed = (c->ti_opt_in != want);
        c->open = want;
        c->ti_opt_in = want;
        if (!c->open && c->composing) { c->comp.clear(); was_composing = true; }
    }
    if (!open_changed) {
        if (opt_changed) {
            if (HWND h = owner_of(c.get())) sync_text_input(h);
        }
        return TRUE;
    }
    __atomic_add_fetch(&ime_state_gen, 1, __ATOMIC_RELEASE);
    HWND h = owner_of(c.get());
    if (h) {
        if (was_composing) composition_changed(h, c.get(), false);
        send(h, WM_IME_NOTIFY, IMN_SETOPENSTATUS, 0);
        sync_text_input(h);
    } else if (was_composing) {
        tt::ScopedLock l(imm_lock);
        if (c->comp.empty()) c->composing = false;
    }
    return TRUE;
}
static WINAPI BOOL tt_ImmGetConversionStatus(void *himc, DWORD *conv, DWORD *sent)
{
    imc_ref c = ctx_of(himc);
    if (!c) return FALSE;
    DWORD cv, st;   /* program memory is written without the lock: a fault there would leave it locked (so below) */
    { tt::ScopedLock l(imm_lock); cv = c->conversion; st = c->sentence; }
    if (conv) *conv = cv;
    if (sent) *sent = st;
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_ImmSetConversionStatus(void *himc, DWORD conv, DWORD sent)
{
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    bool changed;
    {
        tt::ScopedLock l(imm_lock);
        changed = c->conversion != conv || c->sentence != sent;
        c->conversion = conv; c->sentence = sent;
    }
    HWND h = owner_of(c.get());
    if (h && changed) send(h, WM_IME_NOTIFY, IMN_SETCONVERSIONMODE, 0);
    return TRUE;
}

struct COMPOSITIONSTRING_IMM_ {
    DWORD dwSize;
    DWORD dwCompReadAttrLen, dwCompReadAttrOffset;
    DWORD dwCompReadClauseLen, dwCompReadClauseOffset;
    DWORD dwCompReadStrLen, dwCompReadStrOffset;
    DWORD dwCompAttrLen, dwCompAttrOffset;
    DWORD dwCompClauseLen, dwCompClauseOffset;
    DWORD dwCompStrLen, dwCompStrOffset;
    DWORD dwCursorPos, dwDeltaStart;
    DWORD dwResultReadClauseLen, dwResultReadClauseOffset;
    DWORD dwResultReadStrLen, dwResultReadStrOffset;
    DWORD dwResultClauseLen, dwResultClauseOffset;
    DWORD dwResultStrLen, dwResultStrOffset;
    DWORD dwPrivateSize, dwPrivateOffset;
};
static_assert(sizeof(COMPOSITIONSTRING_IMM_) == 100, "COMPOSITIONSTRING ABI size");

static WINAPI void *tt_ImmLockIMCC(HANDLE hIMCC);
static WINAPI BOOL tt_ImmUnlockIMCC(HANDLE hIMCC);
static WINAPI DWORD tt_ImmGetIMCCSize(HANDLE hIMCC);

static bool read_comp_imcc(imc *c, DWORD index, bool ansi, std::string &out_bytes, LONG *scalar_out)
{
    HANDLE h = nullptr;
    {
        tt::ScopedLock l(imm_lock);
        h = c->ic.hCompStr;
    }
    if (!h) return false;
    void *p = tt_ImmLockIMCC(h);
    if (!p) return false;
    DWORD sz = tt_ImmGetIMCCSize(h);
    if (sz < sizeof(COMPOSITIONSTRING_IMM_) || sz > (16u << 20)) { tt_ImmUnlockIMCC(h); return false; }
    std::vector<uint8_t> raw((const uint8_t *)p, (const uint8_t *)p + sz);
    tt_ImmUnlockIMCC(h);
    COMPOSITIONSTRING_IMM_ cs{};
    memcpy(&cs, raw.data(), sizeof cs);
    if (cs.dwSize <= sizeof(COMPOSITIONSTRING_IMM_) && !cs.dwCursorPos && !cs.dwDeltaStart) return false;
    uint64_t str_chars = (uint64_t)cs.dwCompReadStrLen + cs.dwCompStrLen + cs.dwResultReadStrLen + cs.dwResultStrLen;
    uint64_t non_str = (uint64_t)cs.dwCompReadAttrLen + cs.dwCompReadClauseLen + cs.dwCompAttrLen +
                       cs.dwCompClauseLen + cs.dwResultReadClauseLen + cs.dwResultClauseLen + cs.dwPrivateSize;
    bool src_wide = str_chars ? ((uint64_t)cs.dwSize >= sizeof(COMPOSITIONSTRING_IMM_) + non_str + str_chars * 2u) : true;
    auto copy_raw = [&](DWORD off, DWORD len) -> bool {
        if (!len) { out_bytes.clear(); return true; }
        if ((uint64_t)off + len > raw.size()) return false;
        out_bytes.assign((const char *)raw.data() + off, len);
        return true;
    };
    auto copy_str = [&](DWORD off, DWORD chars) -> bool {
        if (!chars) { out_bytes.clear(); return true; }
        uint64_t blen = (uint64_t)chars * (src_wide ? 2u : 1u);
        if ((uint64_t)off + blen > raw.size()) return false;
        if (src_wide && !ansi) {
            out_bytes.assign((const char *)raw.data() + off, (size_t)blen);
        } else if (!src_wide && ansi) {
            out_bytes.assign((const char *)raw.data() + off, (size_t)blen);
        } else if (src_wide && ansi) {
            std::u16string w(chars, 0);
            memcpy(w.data(), raw.data() + off, (size_t)blen);
            out_bytes = to_acp(w);
        } else {
            std::string a((const char *)raw.data() + off, (size_t)blen);
            std::u16string w = from_acp(a.data(), a.size());
            out_bytes.assign((const char *)w.data(), w.size() * 2);
        }
        return true;
    };
    switch (index) {
    case GCS_COMPREADSTR:    return copy_str(cs.dwCompReadStrOffset, cs.dwCompReadStrLen);
    case GCS_COMPREADATTR:   return copy_raw(cs.dwCompReadAttrOffset, cs.dwCompReadAttrLen);
    case GCS_COMPREADCLAUSE: return copy_raw(cs.dwCompReadClauseOffset, cs.dwCompReadClauseLen);
    case GCS_COMPSTR:        return copy_str(cs.dwCompStrOffset, cs.dwCompStrLen);
    case GCS_COMPATTR:       return copy_raw(cs.dwCompAttrOffset, cs.dwCompAttrLen);
    case GCS_COMPCLAUSE:     return copy_raw(cs.dwCompClauseOffset, cs.dwCompClauseLen);
    case GCS_RESULTREADSTR:  return copy_str(cs.dwResultReadStrOffset, cs.dwResultReadStrLen);
    case GCS_RESULTREADCLAUSE: return copy_raw(cs.dwResultReadClauseOffset, cs.dwResultReadClauseLen);
    case GCS_RESULTSTR:      return copy_str(cs.dwResultStrOffset, cs.dwResultStrLen);
    case GCS_RESULTCLAUSE:   return copy_raw(cs.dwResultClauseOffset, cs.dwResultClauseLen);
    case GCS_CURSORPOS:      *scalar_out = (LONG)cs.dwCursorPos; return true;
    case GCS_DELTASTART:     *scalar_out = (LONG)cs.dwDeltaStart; return true;
    default: return false;
    }
}

/* ImmGetCompositionString: sizes in bytes; the attributes are one byte per character (per byte in
 * ANSI), clauses DWORD offsets */
static LONG get_comp(void *himc, DWORD index, void *buf, DWORD len, bool ansi)
{
    imc_ref c = ctx_of(himc);
    if (!c) return 0;
    std::u16string comp, result;
    int cursor = 0, target_begin = -1, target_end = -1, delta = 0;
    {
        tt::ScopedLock l(imm_lock);
        comp = c->comp; result = c->result;
        cursor = c->cursor; target_begin = c->target_begin; target_end = c->target_end; delta = c->delta;
    }
    std::string bytes;
    LONG imcc_scalar = 0;
    if (comp.empty() && result.empty() && read_comp_imcc(c.get(), index, ansi, bytes, &imcc_scalar)) {
        if (index == GCS_CURSORPOS || index == GCS_DELTASTART) return imcc_scalar;
        if (!buf || !len) return (LONG)bytes.size();
        size_t n = bytes.size() < len ? bytes.size() : len;
        if (n && !tt_mem_writable(buf, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return IMM_ERROR_GENERAL; }
        if (n) memcpy(buf, bytes.data(), n);
        return (LONG)n;
    }
    switch (index) {
    case GCS_COMPSTR: case GCS_COMPREADSTR:
        bytes = ansi ? to_acp(comp) : std::string((const char *)comp.data(), comp.size() * 2); break;
    case GCS_RESULTSTR: case GCS_RESULTREADSTR:
        bytes = ansi ? to_acp(result) : std::string((const char *)result.data(), result.size() * 2); break;
    case GCS_COMPATTR: case GCS_COMPREADATTR:
        for (size_t i = 0; i < comp.size(); i++) {
            BYTE a = ((int)i >= target_begin && (int)i < target_end) ? ATTR_TARGET_CONVERTED : ATTR_INPUT;
            int n = ansi ? (int)to_acp(comp.substr(i, 1)).size() : 1;
            bytes.append((size_t)n, (char)a);
        }
        break;
    case GCS_COMPCLAUSE: case GCS_COMPREADCLAUSE: case GCS_RESULTCLAUSE: case GCS_RESULTREADCLAUSE: {
        const std::u16string &s = (index == GCS_RESULTCLAUSE || index == GCS_RESULTREADCLAUSE) ? result : comp;
        if (s.empty()) break;
        DWORD cl[2] = { 0, ansi ? (DWORD)to_acp(s).size() : (DWORD)s.size() };
        bytes.assign((const char *)cl, sizeof cl);
        break;
    }
    case GCS_CURSORPOS: return ansi ? acp_len(comp, cursor) : cursor;
    case GCS_DELTASTART: return ansi ? acp_len(comp, delta) : delta;
    default: return IMM_ERROR_GENERAL;
    }
    if (!buf || !len) return (LONG)bytes.size();
    size_t n = bytes.size() < len ? bytes.size() : len;
    if (n && !tt_mem_writable(buf, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return IMM_ERROR_GENERAL; }
    if (n) memcpy(buf, bytes.data(), n);
    return (LONG)n;
}
static WINAPI LONG tt_ImmGetCompositionStringW(void *himc, DWORD index, void *buf, DWORD len) { return get_comp(himc, index, buf, len, false); }
static WINAPI LONG tt_ImmGetCompositionStringA(void *himc, DWORD index, void *buf, DWORD len) { return get_comp(himc, index, buf, len, true); }
static BOOL set_comp(void *himc, DWORD index, const void *comp, DWORD clen, bool ansi)
{
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (index != SCS_SETSTR) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (clen > (1u << 20)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string s;
    if (comp && clen) {
        if (!tt_mem_readable(comp, clen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        s = ansi ? from_acp((const char *)comp, (int)clen) : std::u16string((const char16_t *)comp, clen / 2);
    }
    while (!s.empty() && !s.back()) s.pop_back();
    {
        tt::ScopedLock l(imm_lock);
        c->comp = s; c->app_comp = !s.empty(); c->cursor = (int)s.size(); c->target_begin = c->target_end = -1; c->delta = 0;
    }
    __atomic_add_fetch(&ime_state_gen, 1, __ATOMIC_RELEASE);
    composition_changed(owner_of(c.get()), c.get(), false);
    return TRUE;
}
static WINAPI BOOL tt_ImmSetCompositionStringW(void *himc, DWORD index, const void *comp, DWORD clen, const void *read, DWORD rlen) { (void)read; (void)rlen; return set_comp(himc, index, comp, clen, false); }
static WINAPI BOOL tt_ImmSetCompositionStringA(void *himc, DWORD index, const void *comp, DWORD clen, const void *read, DWORD rlen) { (void)read; (void)rlen; return set_comp(himc, index, comp, clen, true); }
/* NI_COMPOSITIONSTR: CPS_COMPLETE turns the composition into the result, CPS_CANCEL drops it */
static WINAPI BOOL tt_ImmNotifyIME(void *himc, DWORD action, DWORD index, DWORD value)
{
    (void)value;
    imc_ref c = ctx_of(himc);
    if (!c) return FALSE;
    if (action != NI_COMPOSITIONSTR) return action == 0x10 /* NI_OPENCANDIDATE */ || action == 0x11 || action == 0x12 || action == 0x13 ? TRUE : FALSE;
    HWND h = owner_of(c.get());
    bool had_result = false;
    switch (index) {
    case CPS_COMPLETE: {
        tt::ScopedLock l(imm_lock);
        if (c->comp.empty()) return FALSE;
        c->result = c->comp; c->comp.clear(); c->cursor = 0;
        if (c->app_comp) { c->composing = false; c->app_comp = false; }
        had_result = true;
        break;
    }
    case CPS_CANCEL: {
        tt::ScopedLock l(imm_lock);
        if (c->comp.empty()) return FALSE;
        c->comp.clear(); c->app_comp = false; c->cursor = 0;
        break;
    }
    case CPS_CONVERT: case CPS_REVERT: return FALSE;   /* the input method converts, not the program */
    default: return FALSE;
    }
    __atomic_add_fetch(&ime_state_gen, 1, __ATOMIC_RELEASE);
    composition_changed(h, c.get(), had_result);
    if (h) {   /* the input method starts over too */
        tt_window *top = tt_window_get(api<HWND (WINAPI *)(HWND, UINT)>("user32", "GetAncestor")(h, 2));
        if (top) tt_wl_text_input_enable(top->wl, false);
        sync_text_input(h);
    }
    return TRUE;
}
static WINAPI BOOL tt_ImmSetCompositionWindow(void *himc, const COMPOSITIONFORM_ *cf)
{
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    if (!cf) { tt_set_last_error(87); return FALSE; }
    const COMPOSITIONFORM_ in = *cf;
    { tt::ScopedLock l(imm_lock); c->cf = in; c->ti_opt_in = true; }
    HWND h = owner_of(c.get());
    if (h) { send(h, WM_IME_NOTIFY, IMN_SETCOMPOSITIONWINDOW, 0); report_cursor(h); sync_text_input(h); }
    return TRUE;
}
static WINAPI BOOL tt_ImmGetCompositionWindow(void *himc, COMPOSITIONFORM_ *cf) { imc_ref c = ctx_of(himc); if (!c || !cf) return FALSE; COMPOSITIONFORM_ out; { tt::ScopedLock l(imm_lock); out = c->cf; } *cf = out; return TRUE; }
static WINAPI BOOL tt_ImmSetCandidateWindow(void *himc, const CANDIDATEFORM_ *cand)
{
    if (!cand || !tt_mem_readable(cand, sizeof(CANDIDATEFORM_))) return FALSE;
    const CANDIDATEFORM_ in = *cand;
    if (in.dwIndex > 3) return FALSE;
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    { tt::ScopedLock l(imm_lock); c->cand[in.dwIndex] = in; c->ti_opt_in = true; }
    HWND h = owner_of(c.get());
    if (h) { send(h, WM_IME_NOTIFY, IMN_SETCANDIDATEPOS, (LPARAM)(1u << in.dwIndex)); report_cursor(h); sync_text_input(h); }
    return TRUE;
}
static WINAPI BOOL tt_ImmGetCandidateWindow(void *himc, DWORD index, CANDIDATEFORM_ *cand)
{
    imc_ref c = ctx_of(himc);
    if (!c || !cand || index > 3) return FALSE;
    CANDIDATEFORM_ out;
    { tt::ScopedLock l(imm_lock); out = c->cand[index]; }
    if (!out.dwStyle) return FALSE;
    *cand = out;
    return TRUE;
}
struct CANDIDATEINFO_IMM_ {
    DWORD dwSize;
    DWORD dwCount;
    DWORD dwOffset[32];
    DWORD dwPrivateSize;
    DWORD dwPrivateOffset;
};
static_assert(sizeof(CANDIDATEINFO_IMM_) == 144, "CANDIDATEINFO ABI size");

struct CANDIDATELIST_HDR_ {
    DWORD dwSize;
    DWORD dwStyle;
    DWORD dwCount;
    DWORD dwSelection;
    DWORD dwPageStart;
    DWORD dwPageSize;
};
static_assert(sizeof(CANDIDATELIST_HDR_) == 24, "CANDIDATELIST header ABI size");

static constexpr DWORD kMaxCandImcc = 16u << 20;
static bool snapshot_cand_info(void *himc, std::vector<uint8_t> *out)
{
    out->clear();
    imc_ref c = ctx_of(himc);
    if (!c) return false;
    HANDLE h = nullptr;
    {
        tt::ScopedLock l(imm_lock);
        if (!c->ic.hCandInfo) ensure_imc_imccs_locked(c.get());
        h = c->ic.hCandInfo;
    }
    if (!h) return false;
    void *p = tt_ImmLockIMCC(h);
    if (!p) return false;
    DWORD sz = tt_ImmGetIMCCSize(h);
    bool ok = (sz >= sizeof(CANDIDATEINFO_IMM_) && sz <= kMaxCandImcc);
    if (ok) out->assign((const uint8_t *)p, (const uint8_t *)p + sz);
    tt_ImmUnlockIMCC(h);
    return ok;
}

static bool build_cand_list(const std::vector<uint8_t> &raw, DWORD index, bool want_wide,
                            bool src_wide, std::vector<uint8_t> *out)
{
    out->clear();
    if (raw.size() < sizeof(CANDIDATEINFO_IMM_)) return false;
    CANDIDATEINFO_IMM_ ci{};
    memcpy(&ci, raw.data(), sizeof(ci));
    if (index >= ci.dwCount || index >= 32u) return false;
    DWORD off = ci.dwOffset[index];
    if (off < sizeof(CANDIDATEINFO_IMM_) || off >= raw.size() || raw.size() - off < sizeof(CANDIDATELIST_HDR_))
        return false;
    CANDIDATELIST_HDR_ cl{};
    memcpy(&cl, raw.data() + off, sizeof(cl));
    if (cl.dwSize < sizeof(CANDIDATELIST_HDR_) || cl.dwSize > raw.size() - off) return false;
    if (cl.dwCount > (cl.dwSize - sizeof(CANDIDATELIST_HDR_)) / sizeof(DWORD)) return false;

    const uint8_t *base = raw.data() + off;
    if (want_wide == src_wide) {
        out->assign(base, base + cl.dwSize);
        return true;
    }

    size_t slots = cl.dwCount ? (size_t)cl.dwCount : 1u;
    size_t hdr_bytes = sizeof(CANDIDATELIST_HDR_) + slots * sizeof(DWORD);
    if (hdr_bytes > kMaxCandImcc) return false;
    out->assign(hdr_bytes, 0);
    for (DWORD i = 0; i < cl.dwCount; ++i) {
        DWORD src_off = 0;
        memcpy(&src_off, base + sizeof(CANDIDATELIST_HDR_) + (size_t)i * sizeof(DWORD), sizeof(DWORD));
        DWORD dst_off = (DWORD)out->size();
        memcpy(out->data() + sizeof(CANDIDATELIST_HDR_) + (size_t)i * sizeof(DWORD), &dst_off, sizeof(DWORD));
        if (src_wide) {
            std::u16string ws;
            if (src_off < cl.dwSize) {
                size_t max_chars = (cl.dwSize - src_off) / sizeof(char16_t);
                const uint8_t *sp = base + src_off;
                for (size_t j = 0; j < max_chars; ++j) {
                    char16_t ch = 0;
                    memcpy(&ch, sp + j * 2, 2);
                    if (ch == 0) break;
                    ws.push_back(ch);
                }
            }
            std::string as = ws.empty() ? std::string() : to_acp(ws);
            size_t add = 0;
            if (!tt::checked_add(as.size(), (size_t)1, &add) || add > (size_t)kMaxCandImcc - out->size()) {
                out->clear();
                return false;
            }
            out->insert(out->end(), (const uint8_t *)as.data(), (const uint8_t *)as.data() + as.size());
            out->push_back(0);
        } else {
            std::string as;
            if (src_off < cl.dwSize) {
                size_t max_chars = cl.dwSize - src_off;
                size_t slen = strnlen((const char *)(base + src_off), max_chars);
                as.assign((const char *)(base + src_off), slen);
            }
            std::u16string ws = as.empty() ? std::u16string() : from_acp(as.data(), (int)as.size());
            size_t wb = 0, add = 0;
            if (!tt::checked_mul(ws.size(), sizeof(char16_t), &wb) ||
                !tt::checked_add(wb, (size_t)2, &add) || add > (size_t)kMaxCandImcc - out->size()) {
                out->clear();
                return false;
            }
            if (wb) out->insert(out->end(), (const uint8_t *)ws.data(), (const uint8_t *)ws.data() + wb);
            out->push_back(0); out->push_back(0);
        }
    }
    cl.dwSize = (DWORD)out->size();
    memcpy(out->data(), &cl, sizeof(cl));
    return true;
}

static DWORD candidate_list(void *himc, DWORD index, void *buf, DWORD len, bool want_wide)
{
    std::vector<uint8_t> raw, out;
    if (!snapshot_cand_info(himc, &raw)) return 0;
    if (!build_cand_list(raw, index, want_wide, true /* IME_PROP_UNICODE */, &out)) return 0;
    DWORD need = (DWORD)out.size();
    if (!buf || len == 0) return need;
    if (len < need) return 0;
    if (!tt_mem_writable(buf, need)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    memcpy(buf, out.data(), need);
    return need;
}
static WINAPI DWORD tt_ImmGetCandidateListW(void *himc, DWORD index, void *buf, DWORD len) { return candidate_list(himc, index, buf, len, true); }
static WINAPI DWORD tt_ImmGetCandidateListA(void *himc, DWORD index, void *buf, DWORD len) { return candidate_list(himc, index, buf, len, false); }
static DWORD candidate_list_count(void *himc, DWORD *count, bool want_wide)
{
    if (!count || !tt_mem_writable(count, sizeof(DWORD))) return 0;
    *count = 0;
    std::vector<uint8_t> raw;
    if (!snapshot_cand_info(himc, &raw)) return 0;
    CANDIDATEINFO_IMM_ ci{};
    memcpy(&ci, raw.data(), sizeof(ci));
    if (ci.dwSize < sizeof(CANDIDATEINFO_IMM_) || ci.dwCount > 32u) return 0;
    DWORD total = (DWORD)sizeof(CANDIDATEINFO_IMM_);
    for (DWORD i = 0; i < ci.dwCount; ++i) {
        std::vector<uint8_t> one;
        if (build_cand_list(raw, i, want_wide, true, &one)) {
            if (!tt::checked_add(total, (DWORD)one.size(), &total)) return 0;
        }
    }
    *count = ci.dwCount;
    return total;
}
static WINAPI DWORD tt_ImmGetCandidateListCountW(void *himc, DWORD *count) { return candidate_list_count(himc, count, true); }
static WINAPI DWORD tt_ImmGetCandidateListCountA(void *himc, DWORD *count) { return candidate_list_count(himc, count, false); }
/* the thread's hidden IME window */
static WINAPI HWND tt_ImmGetDefaultIMEWnd(HWND h)
{
    if (h && !tt_window_get(h)) {
        if (tt_xwin_owner(h, NULL)) return nullptr;
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return nullptr;
    }
    DWORD tid = current_tid();
    {
        tt::ScopedLock l(imm_lock);
        auto it = ime_windows.find(tid);
        if (it != ime_windows.end() && tt_window_get(it->second)) return it->second;
    }
    if (!h) return nullptr;
    typedef WORD (WINAPI *rc_t)(const void *);
    struct WNDCLASSW_ { UINT style; void *proc; int cls, wnd; HINSTANCE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *name; } wc = {};
    wc.proc = api<void *>("user32", "DefWindowProcW"); wc.name = (const WCHAR *)u"IME";
    api<rc_t>("user32", "RegisterClassW")(&wc);
    HWND ime = api<HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *)>("user32", "CreateWindowExW")(
        0, (const WCHAR *)u"IME", (const WCHAR *)u"Default IME", 0x80000000 /* WS_POPUP */, 0, 0, 1, 1, nullptr, nullptr, nullptr, nullptr);
    tt::ScopedLock l(imm_lock);
    ime_windows[tid] = ime;
    return ime;
}
static WINAPI UINT tt_ImmGetIMEFileNameW(void *hkl, WCHAR *buf, UINT n)
{
    DWORD kl = (DWORD)(uintptr_t)hkl;
    std::u16string name;
    {
        tt::ScopedLock l(imm_lock);
        auto it = installed_imes.find(kl);
        if (it != installed_imes.end()) name = it->second.filename;
    }
    if (name.empty()) { if (buf && n && tt_mem_writable(buf, sizeof(WCHAR))) buf[0] = 0; return 0; }
    if (!buf || n == 0) return (UINT)name.size();
    UINT copy = (UINT)std::min(name.size(), (size_t)(n - 1));
    if (!tt_mem_writable(buf, ((size_t)copy + 1) * sizeof(WCHAR))) return 0;
    memcpy(buf, name.data(), copy * sizeof(WCHAR));
    buf[copy] = 0;
    return copy;
}
struct ime_mod_guard {
    DWORD kl = 0;
    HINSTANCE mod = nullptr;
    IMEINFO_ info = {};
    bool active = false;

    static void unload_mod(HINSTANCE m)
    {
        if (!m) return;
        auto gpa = api<void *(WINAPI *)(HINSTANCE, const char *)>("kernel32", "GetProcAddress");
        auto fl = api<BOOL (WINAPI *)(HINSTANCE)>("kernel32", "FreeLibrary");
        if (gpa) {
            auto destroy = (BOOL (WINAPI *)(UINT))gpa(m, "ImeDestroy");
            if (destroy) destroy(0);
        }
        if (fl) fl(m);
    }

    bool acquire(void *hkl, bool pin = false)
    {
        kl = (DWORD)(uintptr_t)hkl;
        std::u16string path;
        {
            tt::ScopedLock l(imm_lock);
            auto it = installed_imes.find(kl);
            if (it == installed_imes.end()) return false;
            if (it->second.mod) {
                mod = it->second.mod;
                info = it->second.info;
                if (pin) it->second.pinned = true;
                it->second.unload_pending = false;
                it->second.in_use++;
                active = true;
                return true;
            }
            path = it->second.path;
        }
        auto llw = api<HINSTANCE (WINAPI *)(LPCWSTR)>("kernel32", "LoadLibraryW");
        auto gpa = api<void *(WINAPI *)(HINSTANCE, const char *)>("kernel32", "GetProcAddress");
        auto fl = api<BOOL (WINAPI *)(HINSTANCE)>("kernel32", "FreeLibrary");
        if (!llw || !gpa) return false;
        HINSTANCE m = llw((LPCWSTR)path.c_str());
        if (!m) return false;
        IMEINFO_ ii = {};
        WCHAR uic[64] = {};
        auto inquire = (BOOL (WINAPI *)(IMEINFO_ *, WCHAR *, LPCWSTR))gpa(m, "ImeInquire");
        if (inquire && !inquire(&ii, uic, nullptr)) {
            if (fl) fl(m);
            return false;
        }
        HINSTANCE dup = nullptr;
        {
            tt::ScopedLock l(imm_lock);
            auto it = installed_imes.find(kl);
            if (it == installed_imes.end()) {
                dup = m;
            } else if (it->second.mod) {
                dup = m;
                mod = it->second.mod;
                info = it->second.info;
                if (pin) it->second.pinned = true;
                it->second.unload_pending = false;
                it->second.in_use++;
                active = true;
            } else {
                it->second.mod = m;
                it->second.info = ii;
                if (pin) it->second.pinned = true;
                it->second.unload_pending = false;
                it->second.in_use++;
                mod = m;
                info = ii;
                active = true;
            }
        }
        if (dup) unload_mod(dup);
        return active;
    }

    void *proc(const char *name) const
    {
        if (!mod) return nullptr;
        auto gpa = api<void *(WINAPI *)(HINSTANCE, const char *)>("kernel32", "GetProcAddress");
        return gpa ? gpa(mod, name) : nullptr;
    }

    ~ime_mod_guard()
    {
        if (!active) return;
        HINSTANCE to_free = nullptr;
        {
            tt::ScopedLock l(imm_lock);
            auto it = installed_imes.find(kl);
            if (it != installed_imes.end()) {
                if (it->second.in_use > 0) it->second.in_use--;
                if (it->second.in_use == 0 && it->second.mod &&
                    (it->second.unload_pending || (!it->second.pinned && (it->second.info.fdwProperty & 1u /* IME_PROP_END_UNLOAD */)))) {
                    to_free = it->second.mod;
                    it->second.mod = nullptr;
                    it->second.unload_pending = false;
                }
            }
        }
        if (to_free) unload_mod(to_free);
    }
};

static WINAPI UINT tt_ImmGetIMEFileNameA(void *hkl, char *buf, UINT n)
{
    WCHAR wbuf[260];
    UINT wlen = tt_ImmGetIMEFileNameW(hkl, wbuf, 260);
    if (!wlen) { if (buf && n && tt_mem_writable(buf, 1)) buf[0] = 0; return 0; }
    std::string a = to_acp(std::u16string((const char16_t *)wbuf, wlen));
    if (!buf || n == 0) return (UINT)a.size();
    if (n < a.size()) {
        if (tt_mem_writable(buf, 1)) buf[0] = 0;
        return 0;
    }
    if (!tt_mem_writable(buf, a.size())) return 0;
    memcpy(buf, a.data(), a.size());
    if (tt_mem_writable(buf + a.size(), 1)) buf[a.size()] = 0;
    return (UINT)a.size();
}
static WINAPI DWORD tt_ImmGetProperty(void *hkl, DWORD index)
{
    if (!hkl) return 0;
    ime_mod_guard g;
    if (g.acquire(hkl)) {
        switch (index) {
        case (DWORD)-4 /* IGP_GETIMEVERSION */: return 0x00040000u;
        case 4 /* IGP_PROPERTY */: return g.info.fdwProperty;
        case 8 /* IGP_CONVERSION */: return g.info.fdwConversionCaps;
        case 12 /* IGP_SENTENCE */: return g.info.fdwSentenceCaps;
        case 16 /* IGP_UI */: return g.info.fdwUICaps;
        case 20 /* IGP_SETCOMPSTR */: return g.info.fdwSCSCaps;
        case 24 /* IGP_SELECT */: return g.info.fdwSelectCaps;
        default: return 0;
        }
    }
    if (index == (DWORD)-4 /* IGP_GETIMEVERSION */) return 0x00040000u;
    if (!real_ime(hkl)) return 0;
    switch (index) {
    case 4 /* IGP_PROPERTY */: return 0x00010000 /* IME_PROP_UNICODE */ | 0x00020000 /* IME_PROP_COMPLETE_ON_UNSELECT */;
    case 0x14 /* IGP_SETCOMPSTR */: return 1 /* SCS_CAP_COMPSTR */;
    default: return 0;
    }
}

/* ---- additional imm32 documented & internal exports ---- */

namespace {
std::u16string ime_description_for(void *hkl)
{
    DWORD kl = (DWORD)(uintptr_t)hkl;
    {
        tt::ScopedLock l(imm_lock);
        auto it = installed_imes.find(kl);
        if (it != installed_imes.end() && !it->second.desc.empty()) return it->second.desc;
    }
    if (!real_ime(hkl)) return u"";
    WORD lang = (WORD)(kl & 0xFFFFu);
    switch (lang & 0x3FFu) {
    case 0x11: return u"Microsoft IME (Japanese)";
    case 0x12: return u"Microsoft IME (Korean)";
    case 0x04: return u"Microsoft IME (Chinese)";
    default:   return u"Microsoft IME";
    }
}

void logfont_w_to_a(const LOGFONTW_ &w, LOGFONTA_ &a)
{
    a.lfHeight = w.lfHeight; a.lfWidth = w.lfWidth;
    a.lfEscapement = w.lfEscapement; a.lfOrientation = w.lfOrientation;
    a.lfWeight = w.lfWeight; a.lfItalic = w.lfItalic;
    a.lfUnderline = w.lfUnderline; a.lfStrikeOut = w.lfStrikeOut;
    a.lfCharSet = w.lfCharSet; a.lfOutPrecision = w.lfOutPrecision;
    a.lfClipPrecision = w.lfClipPrecision; a.lfQuality = w.lfQuality;
    a.lfPitchAndFamily = w.lfPitchAndFamily;
    size_t len = 0;
    while (len < 32 && w.lfFaceName[len]) len++;
    std::string s = to_acp(std::u16string((const char16_t *)w.lfFaceName, len));
    memset(a.lfFaceName, 0, sizeof a.lfFaceName);
    size_t copy = std::min(s.size(), sizeof(a.lfFaceName) - 1);
    if (copy) memcpy(a.lfFaceName, s.data(), copy);
}

void logfont_a_to_w(const LOGFONTA_ &a, LOGFONTW_ &w)
{
    w.lfHeight = a.lfHeight; w.lfWidth = a.lfWidth;
    w.lfEscapement = a.lfEscapement; w.lfOrientation = a.lfOrientation;
    w.lfWeight = a.lfWeight; w.lfItalic = a.lfItalic;
    w.lfUnderline = a.lfUnderline; w.lfStrikeOut = a.lfStrikeOut;
    w.lfCharSet = a.lfCharSet; w.lfOutPrecision = a.lfOutPrecision;
    w.lfClipPrecision = a.lfClipPrecision; w.lfQuality = a.lfQuality;
    w.lfPitchAndFamily = a.lfPitchAndFamily;
    size_t len = strnlen(a.lfFaceName, sizeof a.lfFaceName);
    std::u16string s = from_acp(a.lfFaceName, (int)len);
    memset(w.lfFaceName, 0, sizeof w.lfFaceName);
    size_t copy = std::min(s.size(), (size_t)31);
    if (copy) memcpy(w.lfFaceName, s.data(), copy * sizeof(WCHAR));
}

bool is_ime_ui_msg(UINT msg)
{
    return (msg >= 0x010D /* WM_IME_STARTCOMPOSITION */ && msg <= 0x010F /* WM_IME_KEYLAST */) ||
           (msg >= 0x0281 /* WM_IME_SETCONTEXT */ && msg <= 0x0285 /* WM_IME_SELECT */);
}
} // namespace

static WINAPI UINT tt_ImmGetDescriptionW(void *hkl, LPWSTR lpszDescription, UINT uBufLen)
{
    std::u16string desc = ime_description_for(hkl);
    if (desc.empty()) {
        if (lpszDescription && uBufLen && tt_mem_writable(lpszDescription, sizeof(WCHAR))) lpszDescription[0] = 0;
        return 0;
    }
    if (!lpszDescription || uBufLen == 0) return (UINT)desc.size();
    UINT copy = (UINT)std::min(desc.size(), (size_t)(uBufLen - 1));
    if (!tt_mem_writable(lpszDescription, ((size_t)copy + 1) * sizeof(WCHAR))) return 0;
    memcpy(lpszDescription, desc.data(), copy * sizeof(WCHAR));
    lpszDescription[copy] = 0;
    return copy;
}

static WINAPI UINT tt_ImmGetDescriptionA(void *hkl, LPSTR lpszDescription, UINT uBufLen)
{
    std::u16string desc = ime_description_for(hkl);
    if (desc.empty()) {
        if (lpszDescription && uBufLen && tt_mem_writable(lpszDescription, 1)) lpszDescription[0] = 0;
        return 0;
    }
    std::string a = to_acp(desc);
    if (!lpszDescription || uBufLen == 0) return (UINT)a.size();
    if (uBufLen < a.size()) {
        if (tt_mem_writable(lpszDescription, 1)) lpszDescription[0] = 0;
        return 0;
    }
    if (!tt_mem_writable(lpszDescription, a.size())) return 0;
    memcpy(lpszDescription, a.data(), a.size());
    if (tt_mem_writable(lpszDescription + a.size(), 1)) lpszDescription[a.size()] = 0;
    return (UINT)a.size();
}

static WINAPI BOOL tt_ImmConfigureIMEW(void *hkl, HWND hwnd, DWORD dwMode, void *lpData)
{
    (void)dwMode; (void)lpData;
    if (hwnd && !tt_window_get(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!hkl) return FALSE;
    return real_ime(hkl) ? TRUE : FALSE;
}
static WINAPI BOOL tt_ImmConfigureIMEA(void *hkl, HWND hwnd, DWORD dwMode, void *lpData)
{
    return tt_ImmConfigureIMEW(hkl, hwnd, dwMode, lpData);
}

static WINAPI BOOL tt_ImmDisableIme(DWORD idThread) { return tt_ImmDisableIME(idThread); }

static WINAPI BOOL tt_ImmDisableLegacyIME(void)
{
    tt::ScopedLock l(imm_lock);
    legacy_ime_disabled = true;
    return TRUE;
}

typedef BOOL (WINAPI *IMCENUMPROC_)(void *, LPARAM);
static bool imm_code_ptr_ok(const void *fn)
{
    if (!fn || !tt_mem_readable(fn, 1)) return false;
    struct MBI_ { void *Base, *AllocBase; DWORD AllocProt; SIZE_T Size; DWORD State, Protect, Type; };
    MBI_ mbi = {};
    DWORD err = 0;
    if (tt_virtual_query(fn, &mbi, sizeof mbi, &err) && mbi.State == 0x1000u && (mbi.Protect & 0xF0u) == 0) return false;
    return true;
}
static WINAPI BOOL tt_ImmEnumInputContext(DWORD idThread, IMCENUMPROC_ lpfn, LPARAM lParam)
{
    if (!lpfn) return FALSE;
    if (!valid_own_tid(idThread)) return FALSE;
    if (!imm_code_ptr_ok((const void *)lpfn)) return FALSE;
    DWORD target_tid = (idThread == 0) ? current_tid() : idThread;
    std::vector<imc *> snap;
    {
        tt::ScopedLock l(imm_lock);
        snap.push_back(&default_imc);
        for (imc *c : live_imcs) {
            if (target_tid == (DWORD)-1 || c->tid == 0 || c->tid == target_tid) {
                c->refs++;
                snap.push_back(c);
            }
        }
    }
    BOOL ret = TRUE;
    for (size_t i = 0; i < snap.size(); i++) {
        if (!lpfn(snap[i], lParam)) { ret = FALSE; break; }
    }
    for (imc *c : snap) {
        if (c == &default_imc) continue;
        imc_ref drop(c);
    }
    return ret;
}

static BOOL call_ime_reg_word(void *hkl, const void *reading, DWORD style, const void *word, bool wide, bool unregister)
{
    ime_mod_guard g;
    if (!g.acquire(hkl)) return -1;
    auto fn = (BOOL (WINAPI *)(const void *, DWORD, const void *))g.proc(unregister ? "ImeUnregisterWord" : "ImeRegisterWord");
    if (!fn) return FALSE;
    bool ime_u = (g.info.fdwProperty & 0x00010000u /* IME_PROP_UNICODE */) != 0;
    if (wide == ime_u) return fn(reading, style, word);
    if (wide && !ime_u) {
        std::string r_a, w_a;
        if (reading) {
            size_t n = 0;
            if (!tt_safe_wcsnlen((const WCHAR *)reading, 65536, &n)) return FALSE;
            r_a = to_acp(std::u16string((const char16_t *)reading, n));
        }
        if (word) {
            size_t n = 0;
            if (!tt_safe_wcsnlen((const WCHAR *)word, 65536, &n)) return FALSE;
            w_a = to_acp(std::u16string((const char16_t *)word, n));
        }
        return fn(reading ? r_a.c_str() : nullptr, style, word ? w_a.c_str() : nullptr);
    }
    std::u16string r_w, w_w;
    if (reading) {
        size_t n = 0;
        if (tt_safe_cstrnlen((const char *)reading, 65536, &n)) r_w = from_acp((const char *)reading, (int)n);
    }
    if (word) {
        size_t n = 0;
        if (tt_safe_cstrnlen((const char *)word, 65536, &n)) w_w = from_acp((const char *)word, (int)n);
    }
    return fn(reading ? r_w.c_str() : nullptr, style, word ? w_w.c_str() : nullptr);
}

static WINAPI BOOL tt_ImmRegisterWordW(void *hkl, LPCWSTR lpszReading, DWORD dwStyle, LPCWSTR lpszRegister)
{
    BOOL dr = call_ime_reg_word(hkl, lpszReading, dwStyle, lpszRegister, true, false);
    if (dr != -1) return dr;
    if (!real_ime(hkl) || !lpszRegister || !lpszRegister[0]) return FALSE;
    DWORD kl = (DWORD)(uintptr_t)hkl;
    std::u16string rd = lpszReading ? std::u16string((const char16_t *)lpszReading) : u"";
    std::u16string wd((const char16_t *)lpszRegister);
    tt::ScopedLock l(imm_lock);
    for (const auto &rw : registered_words)
        if (rw.hkl == kl && rw.style == dwStyle && rw.reading == rd && rw.word == wd) return TRUE;
    registered_words.push_back({ kl, dwStyle, std::move(rd), std::move(wd) });
    return TRUE;
}

static WINAPI BOOL tt_ImmRegisterWordA(void *hkl, LPCSTR lpszReading, DWORD dwStyle, LPCSTR lpszRegister)
{
    BOOL dr = call_ime_reg_word(hkl, lpszReading, dwStyle, lpszRegister, false, false);
    if (dr != -1) return dr;
    if (!real_ime(hkl)) return FALSE;
    size_t rlen = 0, wlen = 0;
    if (!lpszRegister || !tt_safe_cstrnlen(lpszRegister, 65536, &wlen) || !wlen) return FALSE;
    if (lpszReading && !tt_safe_cstrnlen(lpszReading, 65536, &rlen)) return FALSE;
    std::u16string rd = lpszReading ? from_acp(lpszReading, (int)rlen) : u"";
    std::u16string wd = from_acp(lpszRegister, (int)wlen);
    return tt_ImmRegisterWordW(hkl, lpszReading ? (LPCWSTR)rd.c_str() : nullptr, dwStyle, (LPCWSTR)wd.c_str());
}

static WINAPI BOOL tt_ImmUnregisterWordW(void *hkl, LPCWSTR lpszReading, DWORD dwStyle, LPCWSTR lpszUnregister)
{
    BOOL dr = call_ime_reg_word(hkl, lpszReading, dwStyle, lpszUnregister, true, true);
    if (dr != -1) return dr;
    if (!real_ime(hkl) || !lpszUnregister) return FALSE;
    DWORD kl = (DWORD)(uintptr_t)hkl;
    std::u16string rd = lpszReading ? std::u16string((const char16_t *)lpszReading) : u"";
    std::u16string wd((const char16_t *)lpszUnregister);
    tt::ScopedLock l(imm_lock);
    for (size_t i = 0; i < registered_words.size(); i++) {
        const auto &rw = registered_words[i];
        if (rw.hkl == kl && (!dwStyle || rw.style == dwStyle) && (!lpszReading || rw.reading == rd) && rw.word == wd) {
            registered_words.erase(registered_words.begin() + (long)i);
            return TRUE;
        }
    }
    return FALSE;
}

static WINAPI BOOL tt_ImmUnregisterWordA(void *hkl, LPCSTR lpszReading, DWORD dwStyle, LPCSTR lpszUnregister)
{
    BOOL dr = call_ime_reg_word(hkl, lpszReading, dwStyle, lpszUnregister, false, true);
    if (dr != -1) return dr;
    if (!real_ime(hkl)) return FALSE;
    size_t rlen = 0, wlen = 0;
    if (!lpszUnregister || !tt_safe_cstrnlen(lpszUnregister, 65536, &wlen)) return FALSE;
    if (lpszReading && !tt_safe_cstrnlen(lpszReading, 65536, &rlen)) return FALSE;
    std::u16string rd = lpszReading ? from_acp(lpszReading, (int)rlen) : u"";
    std::u16string wd = from_acp(lpszUnregister, (int)wlen);
    return tt_ImmUnregisterWordW(hkl, lpszReading ? (LPCWSTR)rd.c_str() : nullptr, dwStyle, (LPCWSTR)wd.c_str());
}

typedef int (WINAPI *REGWORDENUMW_)(LPCWSTR, DWORD, LPCWSTR, void *);
typedef int (WINAPI *REGWORDENUMA_)(LPCSTR, DWORD, LPCSTR, void *);

static WINAPI UINT tt_ImmEnumRegisterWordW(void *hkl, REGWORDENUMW_ lpfnEnumProc, LPCWSTR lpszReading, DWORD dwStyle, LPCWSTR lpszRegister, void *lpData)
{
    if (!lpfnEnumProc || !real_ime(hkl)) return 0;
    DWORD kl = (DWORD)(uintptr_t)hkl;
    std::u16string rd = lpszReading ? std::u16string((const char16_t *)lpszReading) : u"";
    std::u16string wd = lpszRegister ? std::u16string((const char16_t *)lpszRegister) : u"";
    std::vector<reg_word> matches;
    {
        tt::ScopedLock l(imm_lock);
        for (const auto &rw : registered_words) {
            if (rw.hkl != kl) continue;
            if (dwStyle && rw.style != dwStyle) continue;
            if (lpszReading && rw.reading != rd) continue;
            if (lpszRegister && rw.word != wd) continue;
            matches.push_back(rw);
        }
    }
    UINT ret = 0;
    for (const auto &rw : matches) {
        ret = (UINT)lpfnEnumProc((LPCWSTR)rw.reading.c_str(), rw.style, (LPCWSTR)rw.word.c_str(), lpData);
        if (!ret) break;
    }
    return ret;
}

static WINAPI UINT tt_ImmEnumRegisterWordA(void *hkl, REGWORDENUMA_ lpfnEnumProc, LPCSTR lpszReading, DWORD dwStyle, LPCSTR lpszRegister, void *lpData)
{
    if (!lpfnEnumProc || !real_ime(hkl)) return 0;
    size_t rlen = 0, wlen = 0;
    if (lpszReading && !tt_safe_cstrnlen(lpszReading, 65536, &rlen)) return 0;
    if (lpszRegister && !tt_safe_cstrnlen(lpszRegister, 65536, &wlen)) return 0;
    DWORD kl = (DWORD)(uintptr_t)hkl;
    std::u16string rd = lpszReading ? from_acp(lpszReading, (int)rlen) : u"";
    std::u16string wd = lpszRegister ? from_acp(lpszRegister, (int)wlen) : u"";
    std::vector<reg_word> matches;
    {
        tt::ScopedLock l(imm_lock);
        for (const auto &rw : registered_words) {
            if (rw.hkl != kl) continue;
            if (dwStyle && rw.style != dwStyle) continue;
            if (lpszReading && rw.reading != rd) continue;
            if (lpszRegister && rw.word != wd) continue;
            matches.push_back(rw);
        }
    }
    UINT ret = 0;
    for (const auto &rw : matches) {
        std::string ard = to_acp(rw.reading), awd = to_acp(rw.word);
        ret = (UINT)lpfnEnumProc(ard.c_str(), rw.style, awd.c_str(), lpData);
        if (!ret) break;
    }
    return ret;
}

struct STYLEBUFW_ { DWORD dwStyle; WCHAR szDescription[32]; };
struct STYLEBUFA_ { DWORD dwStyle; char szDescription[32]; };
static WINAPI UINT tt_ImmGetRegisterWordStyleW(void *hkl, UINT nItem, STYLEBUFW_ *lpStyleBuf)
{
    if (!real_ime(hkl)) return 0;
    if (nItem == 0 || !lpStyleBuf) return 1;
    if (!tt_mem_writable(lpStyleBuf, sizeof(STYLEBUFW_))) return 0;
    lpStyleBuf[0].dwStyle = 1 /* IME_REGWORD_STYLE_EUDC */;
    static const WCHAR nm[] = { 'G','e','n','e','r','a','l',0 };
    memcpy(lpStyleBuf[0].szDescription, nm, sizeof nm);
    return 1;
}
static WINAPI UINT tt_ImmGetRegisterWordStyleA(void *hkl, UINT nItem, STYLEBUFA_ *lpStyleBuf)
{
    if (!real_ime(hkl)) return 0;
    if (nItem == 0 || !lpStyleBuf) return 1;
    if (!tt_mem_writable(lpStyleBuf, sizeof(STYLEBUFA_))) return 0;
    lpStyleBuf[0].dwStyle = 1;
    memcpy(lpStyleBuf[0].szDescription, "General", 8);
    return 1;
}

static LRESULT call_ime_escape(void *hkl, void *himc, UINT uEscape, void *lpData, bool wide)
{
    ime_mod_guard g;
    if (!g.acquire(hkl)) return -1;
    auto fn = (LRESULT (WINAPI *)(void *, UINT, void *))g.proc("ImeEscape");
    if (!fn) return 0;
    bool ime_u = (g.info.fdwProperty & 0x00010000u /* IME_PROP_UNICODE */) != 0;
    if (wide == ime_u || !lpData) return fn(himc, uEscape, lpData);
    switch (uEscape) {
    case 0x1003 /* IME_ESC_GET_EUDC_DICTIONARY */:
    case 0x1006 /* IME_ESC_IME_NAME */:
    case 0x100b /* IME_ESC_GETHELPFILENAME */:
        if (wide) {
            char abuf[512] = {};
            LRESULT r = fn(himc, uEscape, abuf);
            if (r) {
                abuf[sizeof(abuf) - 1] = 0;
                std::u16string w = from_acp(abuf, (int)strlen(abuf));
                size_t bytes = (w.size() + 1) * sizeof(WCHAR);
                if (tt_mem_writable(lpData, bytes)) memcpy(lpData, w.c_str(), bytes);
            }
            return r;
        } else {
            WCHAR wbuf[512] = {};
            LRESULT r = fn(himc, uEscape, wbuf);
            if (r) {
                wbuf[511] = 0;
                std::string a = to_acp(std::u16string((const char16_t *)wbuf));
                if (tt_mem_writable(lpData, a.size() + 1)) memcpy(lpData, a.c_str(), a.size() + 1);
            }
            return r;
        }
    case 0x1004 /* IME_ESC_SET_EUDC_DICTIONARY */:
    case 0x1008 /* IME_ESC_HANJA_MODE */:
        if (wide) {
            std::string a;
            if (tt_mem_readable(lpData, sizeof(WCHAR))) {
                const char16_t *ws = (const char16_t *)lpData;
                size_t len = 0;
                while (len < 511 && tt_mem_readable(ws + len, sizeof(WCHAR)) && ws[len]) len++;
                a = to_acp(std::u16string(ws, len));
            }
            char abuf[512] = {};
            size_t cp = std::min(a.size(), sizeof(abuf) - 1);
            memcpy(abuf, a.data(), cp);
            return fn(himc, uEscape, abuf);
        } else {
            std::u16string w;
            size_t n = 0;
            if (tt_safe_cstrnlen((const char *)lpData, 511, &n)) w = from_acp((const char *)lpData, (int)n);
            WCHAR wbuf[512] = {};
            size_t cp = std::min(w.size(), (size_t)511);
            memcpy(wbuf, w.data(), cp * sizeof(WCHAR));
            return fn(himc, uEscape, wbuf);
        }
    default:
        return fn(himc, uEscape, lpData);
    }
}

static WINAPI LRESULT tt_ImmEscapeW(void *hkl, void *himc, UINT uEscape, void *lpData)
{
    LRESULT dr = call_ime_escape(hkl, himc, uEscape, lpData, true);
    if (dr != -1) return dr;
    (void)himc;
    if (!real_ime(hkl)) return 0;
    switch (uEscape) {
    case 0x1000 /* IME_ESC_QUERY_SUPPORT */: {
        if (!lpData || !tt_mem_readable(lpData, sizeof(UINT))) return FALSE;
        UINT q = *(const UINT *)lpData;
        return (q == 0x1000 || q == 0x1006 /* IME_ESC_IME_NAME */ || q == 0x1005 /* IME_ESC_MAXKEY */) ? TRUE : FALSE;
    }
    case 0x1005 /* IME_ESC_MAXKEY */: return 4;
    case 0x1006 /* IME_ESC_IME_NAME */: {
        if (!lpData) return FALSE;
        return tt_ImmGetDescriptionW(hkl, (LPWSTR)lpData, 64) > 0 ? TRUE : FALSE;
    }
    default: return 0;
    }
}
static WINAPI LRESULT tt_ImmEscapeA(void *hkl, void *himc, UINT uEscape, void *lpData)
{
    LRESULT dr = call_ime_escape(hkl, himc, uEscape, lpData, false);
    if (dr != -1) return dr;
    if (!real_ime(hkl)) return 0;
    if (uEscape == 0x1006 /* IME_ESC_IME_NAME */) {
        if (!lpData) return FALSE;
        return tt_ImmGetDescriptionA(hkl, (LPSTR)lpData, 64) > 0 ? TRUE : FALSE;
    }
    return tt_ImmEscapeW(hkl, himc, uEscape, lpData);
}

static constexpr DWORD INIT_LOGFONT_ = 0x00000008u;

static WINAPI BOOL tt_ImmGetCompositionFontW(void *himc, LOGFONTW_ *lplf)
{
    imc_ref c = ctx_of(himc);
    if (!c || !lplf || !tt_mem_writable(lplf, sizeof(LOGFONTW_))) return FALSE;
    tt::ScopedLock l(imm_lock);
    if (!(c->ic.fdwInit & INIT_LOGFONT_)) return FALSE;
    *lplf = c->ic.lfFont.W;
    return TRUE;
}
static WINAPI BOOL tt_ImmGetCompositionFontA(void *himc, LOGFONTA_ *lplf)
{
    LOGFONTW_ w = {};
    if (!tt_ImmGetCompositionFontW(himc, &w)) return FALSE;
    if (!lplf || !tt_mem_writable(lplf, sizeof(LOGFONTA_))) return FALSE;
    logfont_w_to_a(w, *lplf);
    return TRUE;
}
static WINAPI BOOL tt_ImmSetCompositionFontW(void *himc, const LOGFONTW_ *lplf)
{
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    if (!lplf || !tt_mem_readable(lplf, sizeof(LOGFONTW_))) return FALSE;
    {
        tt::ScopedLock l(imm_lock);
        c->ic.lfFont.W = *lplf;
        c->ic.fdwInit |= INIT_LOGFONT_;
    }
    HWND h = owner_of(c.get());
    if (h) send(h, WM_IME_NOTIFY, 0x000A /* IMN_SETCOMPOSITIONFONT */, 0);
    return TRUE;
}
static WINAPI BOOL tt_ImmSetCompositionFontA(void *himc, const LOGFONTA_ *lplf)
{
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!lplf || !tt_mem_readable(lplf, sizeof(LOGFONTA_))) return FALSE;
    LOGFONTW_ w = {};
    logfont_a_to_w(*lplf, w);
    return tt_ImmSetCompositionFontW(himc, &w);
}

struct CANDIDATELIST_IMM_ {
    DWORD dwSize;
    DWORD dwStyle;
    DWORD dwCount;
    DWORD dwSelection;
    DWORD dwPageStart;
    DWORD dwPageSize;
    DWORD dwOffset[1];
};
static_assert(sizeof(CANDIDATELIST_IMM_) == 28, "CANDIDATELIST ABI size");

static WINAPI DWORD tt_ImmGetConversionListW(void *hkl, void *himc, LPCWSTR lpSrc, void *lpDst, DWORD dwBufLen, UINT uFlag)
{
    (void)hkl;
    DWORD saved = tt_get_last_error();
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(saved); return 0; }
    if (!lpSrc) return 0;
    if (uFlag != 1 /* GCL_CONVERSION */ && uFlag != 2 /* GCL_REVERSECONVERSION */ && uFlag != 3 /* GCL_REVERSE_LENGTH */)
        return 0;
    size_t len = 0;
    if (!tt_safe_wcsnlen(lpSrc, 4096, &len) || len == 0 || len >= 4096) return 0;
    if (uFlag == 3 /* GCL_REVERSE_LENGTH */) return (DWORD)len;
    size_t str_bytes = (len + 1) * sizeof(WCHAR);
    DWORD need = (DWORD)(sizeof(CANDIDATELIST_IMM_) + str_bytes);
    if (dwBufLen == 0) return need;
    if (!lpDst || dwBufLen < need || !tt_mem_writable(lpDst, need)) return 0;
    std::u16string copy(len, 0);
    memcpy(copy.data(), lpSrc, len * sizeof(WCHAR));
    CANDIDATELIST_IMM_ hdr = {};
    hdr.dwSize = need;
    hdr.dwStyle = 1 /* IME_CAND_READ */;
    hdr.dwCount = 1;
    hdr.dwSelection = 0;
    hdr.dwPageStart = 0;
    hdr.dwPageSize = 1;
    hdr.dwOffset[0] = sizeof(CANDIDATELIST_IMM_);
    memcpy(lpDst, &hdr, sizeof hdr);
    memcpy((BYTE *)lpDst + sizeof hdr, copy.data(), len * sizeof(WCHAR));
    WCHAR nul = 0;
    memcpy((BYTE *)lpDst + sizeof hdr + len * sizeof(WCHAR), &nul, sizeof nul);
    return need;
}
static WINAPI DWORD tt_ImmGetConversionListA(void *hkl, void *himc, LPCSTR lpSrc, void *lpDst, DWORD dwBufLen, UINT uFlag)
{
    (void)hkl;
    DWORD saved = tt_get_last_error();
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(saved); return 0; }
    if (!lpSrc) return 0;
    if (uFlag != 1 && uFlag != 2 && uFlag != 3) return 0;
    size_t len = 0;
    if (!tt_safe_strnlen(lpSrc, 1, 4096, &len) || len == 0 || len >= 4096) return 0;
    if (uFlag == 3 /* GCL_REVERSE_LENGTH */) return (DWORD)len;
    size_t str_bytes = len + 1;
    DWORD need = (DWORD)(sizeof(CANDIDATELIST_IMM_) + str_bytes);
    if (dwBufLen == 0) return need;
    if (!lpDst || dwBufLen < need || !tt_mem_writable(lpDst, need)) return 0;
    std::string copy(len, '\0');
    memcpy(copy.data(), lpSrc, len);
    CANDIDATELIST_IMM_ hdr = {};
    hdr.dwSize = need;
    hdr.dwStyle = 1;
    hdr.dwCount = 1;
    hdr.dwSelection = 0;
    hdr.dwPageStart = 0;
    hdr.dwPageSize = 1;
    hdr.dwOffset[0] = sizeof(CANDIDATELIST_IMM_);
    memcpy(lpDst, &hdr, sizeof hdr);
    memcpy((BYTE *)lpDst + sizeof hdr, copy.data(), len);
    ((BYTE *)lpDst)[sizeof hdr + len] = 0;
    return need;
}

static WINAPI DWORD tt_ImmGetGuideLineW(void *himc, DWORD dwIndex, LPWSTR lpBuf, DWORD dwBufLen)
{
    imc_ref c = ctx_of(himc);
    if (!c) return 0;
    if (dwIndex == 1 /* GGL_LEVEL */ || dwIndex == 2 /* GGL_INDEX */) return 0;
    if (lpBuf && dwBufLen >= sizeof(WCHAR) && tt_mem_writable(lpBuf, sizeof(WCHAR))) lpBuf[0] = 0;
    return 0;
}
static WINAPI DWORD tt_ImmGetGuideLineA(void *himc, DWORD dwIndex, LPSTR lpBuf, DWORD dwBufLen)
{
    imc_ref c = ctx_of(himc);
    if (!c) return 0;
    if (dwIndex == 1 || dwIndex == 2) return 0;
    if (lpBuf && dwBufLen >= 1 && tt_mem_writable(lpBuf, 1)) lpBuf[0] = 0;
    return 0;
}

static WINAPI DWORD tt_ImmGetImeMenuItemsW(void *himc, DWORD dwFlags, DWORD dwType, void *lpImeParentMenu, void *lpImeMenu, DWORD dwSize)
{
    (void)dwFlags; (void)dwType; (void)lpImeParentMenu; (void)lpImeMenu; (void)dwSize;
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return 0; }
    return 0;
}
static WINAPI DWORD tt_ImmGetImeMenuItemsA(void *himc, DWORD dwFlags, DWORD dwType, void *lpImeParentMenu, void *lpImeMenu, DWORD dwSize)
{
    return tt_ImmGetImeMenuItemsW(himc, dwFlags, dwType, lpImeParentMenu, lpImeMenu, dwSize);
}

static WINAPI BOOL tt_ImmGetStatusWindowPos(void *himc, POINT *lpptPos)
{
    imc_ref c = ctx_of(himc);
    if (!c || !lpptPos || !tt_mem_writable(lpptPos, sizeof(POINT))) return FALSE;
    tt::ScopedLock l(imm_lock);
    *lpptPos = c->status_pos;
    return TRUE;
}
static WINAPI BOOL tt_ImmSetStatusWindowPos(void *himc, const POINT *lpptPos)
{
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    if (!lpptPos || !tt_mem_readable(lpptPos, sizeof(POINT))) return FALSE;
    {
        tt::ScopedLock l(imm_lock);
        c->status_pos = *lpptPos;
        c->has_status_pos = true;
        c->ti_opt_in = true;
    }
    HWND h = owner_of(c.get());
    if (h) { send(h, WM_IME_NOTIFY, 0x000C /* IMN_SETSTATUSWINDOWPOS */, 0); sync_text_input(h); }
    return TRUE;
}

static WINAPI UINT tt_ImmGetVirtualKey(HWND hWnd)
{
    if (!hWnd) return 0xE5 /* VK_PROCESSKEY */;
    if (!tt_window_get(hWnd)) {
        if (tt_xwin_owner(hWnd, NULL)) return 0xE5;
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0xE5;
    }
    imc_ref c = window_ctx(hWnd);
    if (!c) return 0xE5;
    tt::ScopedLock l(imm_lock);
    return c->last_vk ? c->last_vk : (c->composing ? 0xE5u : 0u);
}

static WINAPI void *tt_ImmInstallIMEW(LPCWSTR lpszIMEFileName, LPCWSTR lpszLayoutText)
{
    size_t fnlen = 0;
    if (!lpszIMEFileName || !tt_safe_wcsnlen(lpszIMEFileName, 65536, &fnlen) || !fnlen) {
        tt_set_last_error(123 /* ERROR_INVALID_NAME */);
        return nullptr;
    }
    std::u16string path((const char16_t *)lpszIMEFileName, fnlen);
    size_t slash = path.find_last_of(u"\\/");
    if (slash != std::u16string::npos) {
        auto gfa = api<DWORD (WINAPI *)(LPCWSTR)>("kernel32", "GetFileAttributesW");
        if (gfa && gfa(lpszIMEFileName) == 0xFFFFFFFFu) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return nullptr;
        }
    }
    std::u16string text(lpszLayoutText ? (const char16_t *)lpszLayoutText : (const char16_t *)lpszIMEFileName);
    std::u16string base = (slash != std::u16string::npos) ? path.substr(slash + 1) : path;
    tt::ScopedLock l(imm_lock);
    DWORD kl = g_next_installed_hkl;
    g_next_installed_hkl += 0x00010000u;
    registered_ime_hkls.insert(kl);
    installed_ime &e = installed_imes[kl];
    e.path = std::move(path);
    e.filename = std::move(base);
    e.desc = std::move(text);
    return (void *)(uintptr_t)kl;
}
static WINAPI void *tt_ImmInstallIMEA(LPCSTR lpszIMEFileName, LPCSTR lpszLayoutText)
{
    size_t fnlen = 0, ltlen = 0;
    if (!lpszIMEFileName || !tt_safe_cstrnlen(lpszIMEFileName, 65536, &fnlen) || !fnlen) {
        tt_set_last_error(123 /* ERROR_INVALID_NAME */);
        return nullptr;
    }
    if (lpszLayoutText && !tt_safe_cstrnlen(lpszLayoutText, 65536, &ltlen)) return nullptr;
    std::u16string fn = from_acp(lpszIMEFileName, (int)fnlen);
    std::u16string lt = lpszLayoutText ? from_acp(lpszLayoutText, (int)ltlen) : fn;
    return tt_ImmInstallIMEW((LPCWSTR)fn.c_str(), (LPCWSTR)lt.c_str());
}

static WINAPI BOOL tt_ImmIsUIMessageW(HWND hWndIME, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (!is_ime_ui_msg(msg)) return FALSE;
    if (hWndIME && tt_window_get(hWndIME)) send(hWndIME, msg, wParam, lParam);
    return TRUE;
}
static WINAPI BOOL tt_ImmIsUIMessageA(HWND hWndIME, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (!is_ime_ui_msg(msg)) return FALSE;
    if (hWndIME && tt_window_get(hWndIME))
        api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", "SendMessageA")(hWndIME, msg, wParam, lParam);
    return TRUE;
}

static WINAPI LRESULT tt_ImmRequestMessageW(void *himc, WPARAM wParam, LPARAM lParam)
{
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return 0; }
    HWND h = owner_of(c.get());
    return h ? send(h, 0x0288 /* WM_IME_REQUEST */, wParam, lParam) : 0;
}
static WINAPI LRESULT tt_ImmRequestMessageA(void *himc, WPARAM wParam, LPARAM lParam)
{
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return 0; }
    HWND h = owner_of(c.get());
    return h ? api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", "SendMessageA")(h, 0x0288, wParam, lParam) : 0;
}

static WINAPI BOOL tt_ImmSimulateHotKey(HWND hWnd, DWORD dwHotKeyID)
{
    if (!tt_window_get(hWnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    imc_ref c = window_ctx(hWnd);
    if (!c) return FALSE;
    switch (dwHotKeyID) {
    case 0x10 /* IME_CHOTKEY_IME_NONIME_TOGGLE */:
    case 0x30 /* IME_JHOTKEY_CLOSE_OPEN */:
    case 0x70 /* IME_THOTKEY_IME_NONIME_TOGGLE */:
        return tt_ImmSetOpenStatus(c.get(), !tt_ImmGetOpenStatus(c.get()));
    case 0x11 /* IME_CHOTKEY_SHAPE_TOGGLE */:
    case 0x71 /* IME_THOTKEY_SHAPE_TOGGLE */:
    case 0x51 /* IME_KHOTKEY_SHAPE_TOGGLE */: {
        DWORD conv = 0, sent = 0;
        tt_ImmGetConversionStatus(c.get(), &conv, &sent);
        return tt_ImmSetConversionStatus(c.get(), conv ^ 8u /* IME_CMODE_FULLSHAPE */, sent);
    }
    case 0x50 /* IME_KHOTKEY_ENGLISH */: {
        DWORD conv = 0, sent = 0;
        tt_ImmGetConversionStatus(c.get(), &conv, &sent);
        return tt_ImmSetConversionStatus(c.get(), conv ^ 1u /* IME_CMODE_NATIVE */, sent);
    }
    default:
        return FALSE;
    }
}

/* ---- internal / undocumented imm32 & CtfImm exports ---- */

static WINAPI DWORD tt_CtfImmHideToolbarWnd(void)
{
    tt::ScopedLock l(imm_lock);
    DWORD prev = g_ctf_toolbar_state;
    g_ctf_toolbar_state = 0;
    return prev;
}
static WINAPI BOOL tt_CtfImmIsCiceroEnabled(void)
{
    tt::ScopedLock l(imm_lock);
    if (tsf_disabled_process || tsf_disabled_threads.count(current_tid())) return FALSE;
    return TRUE;
}
static WINAPI void tt_CtfImmRestoreToolbarWnd(DWORD dwShowFlags)
{
    tt::ScopedLock l(imm_lock);
    g_ctf_toolbar_state = dwShowFlags;
}

static WINAPI BOOL tt_ImmActivateLayout(void *hkl)
{
    if (!hkl) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD tid = current_tid();
    tt::ScopedLock l(imm_lock);
    if (active_ime_layouts.size() >= 4096 && !active_ime_layouts.count(tid))
        active_ime_layouts.erase(active_ime_layouts.begin());
    active_ime_layouts[tid] = hkl;
    return TRUE;
}
static WINAPI BOOL tt_ImmFreeLayout(void *hkl)
{
    DWORD kl = (DWORD)(uintptr_t)hkl;
    HINSTANCE to_free = nullptr;
    {
        tt::ScopedLock l(imm_lock);
        active_ime_layouts.erase(current_tid());
        auto it = installed_imes.find(kl);
        if (it != installed_imes.end()) {
            it->second.pinned = false;
            if (it->second.mod) {
                if (it->second.in_use == 0) {
                    to_free = it->second.mod;
                    it->second.mod = nullptr;
                    it->second.unload_pending = false;
                } else {
                    it->second.unload_pending = true;
                }
            }
        }
    }
    if (to_free) ime_mod_guard::unload_mod(to_free);
    return TRUE;
}
static WINAPI BOOL tt_ImmLoadIME(void *hkl)
{
    DWORD kl = (DWORD)(uintptr_t)hkl;
    bool is_installed = false;
    {
        tt::ScopedLock l(imm_lock);
        is_installed = installed_imes.count(kl) != 0;
    }
    if (is_installed) {
        ime_mod_guard g;
        return g.acquire(hkl, true) ? TRUE : FALSE;
    }
    return real_ime(hkl) ? TRUE : FALSE;
}

static WINAPI HANDLE tt_ImmCreateIMCC(DWORD dwSize)
{
    if (dwSize > (256u << 20)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    auto galloc = api<HANDLE (WINAPI *)(UINT, SIZE_T)>("kernel32", "GlobalAlloc");
    if (!galloc) return nullptr;
    return galloc(0x0042u /* GHND = GMEM_MOVEABLE | GMEM_ZEROINIT */, dwSize < 4u ? 4u : dwSize);
}

static WINAPI HANDLE tt_ImmDestroyIMCC(HANDLE hIMCC)
{
    if (!hIMCC) return nullptr;
    auto gfree = api<HANDLE (WINAPI *)(HANDLE)>("kernel32", "GlobalFree");
    return gfree ? gfree(hIMCC) : nullptr;
}

static WINAPI void *tt_ImmLockIMCC(HANDLE hIMCC)
{
    if (!hIMCC) return nullptr;
    auto glock = api<void *(WINAPI *)(HANDLE)>("kernel32", "GlobalLock");
    return glock ? glock(hIMCC) : nullptr;
}

static WINAPI BOOL tt_ImmUnlockIMCC(HANDLE hIMCC)
{
    if (!hIMCC) return FALSE;
    auto gunlock = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "GlobalUnlock");
    return gunlock ? gunlock(hIMCC) : FALSE;
}

static WINAPI DWORD tt_ImmGetIMCCLockCount(HANDLE hIMCC)
{
    if (!hIMCC) return 0;
    auto gflags = api<UINT (WINAPI *)(HANDLE)>("kernel32", "GlobalFlags");
    if (!gflags) return 0;
    UINT f = gflags(hIMCC);
    return (f == 0x8000u /* GMEM_INVALID_HANDLE */) ? 0 : (DWORD)(f & 0xFFu /* GMEM_LOCKCOUNT */);
}

static WINAPI DWORD tt_ImmGetIMCCSize(HANDLE hIMCC)
{
    if (!hIMCC) return 0;
    auto gsize = api<SIZE_T (WINAPI *)(HANDLE)>("kernel32", "GlobalSize");
    return gsize ? (DWORD)gsize(hIMCC) : 0;
}

static WINAPI HANDLE tt_ImmReSizeIMCC(HANDLE hIMCC, DWORD dwSize)
{
    if (!hIMCC) return nullptr;
    auto grealloc = api<HANDLE (WINAPI *)(HANDLE, SIZE_T, UINT)>("kernel32", "GlobalReAlloc");
    if (!grealloc) return nullptr;
    return grealloc(hIMCC, dwSize < 4u ? 4u : dwSize, 0x0042u /* GHND */);
}

namespace {
HANDLE create_imcc_with_header(DWORD sz, bool set_dwsize)
{
    HANDLE h = tt_ImmCreateIMCC(sz);
    if (h && set_dwsize && sz >= sizeof(DWORD)) {
        if (void *p = tt_ImmLockIMCC(h)) {
            memcpy(p, &sz, sizeof(DWORD));
            tt_ImmUnlockIMCC(h);
        }
    }
    return h;
}
void ensure_imc_imccs_locked(imc *p)
{
    /* Windows initializes all 5 INPUTCONTEXT IMCC blocks with their header dwSize */
    if (!p->ic.hCompStr)   p->ic.hCompStr   = create_imcc_with_header(100 /* sizeof(COMPOSITIONSTRING) */, true);
    if (!p->ic.hCandInfo)  p->ic.hCandInfo  = create_imcc_with_header(144 /* sizeof(CANDIDATEINFO) */, true);
    if (!p->ic.hGuideLine) p->ic.hGuideLine = create_imcc_with_header(28  /* sizeof(GUIDELINE) */, true);
    if (!p->ic.hPrivate)   p->ic.hPrivate   = create_imcc_with_header(4, false);
    if (!p->ic.hMsgBuf)    p->ic.hMsgBuf    = create_imcc_with_header(4, false);
}
void delete_imc(imc *del)
{
    tt_ImmDestroyIMCC(del->ic.hCompStr);
    tt_ImmDestroyIMCC(del->ic.hCandInfo);
    tt_ImmDestroyIMCC(del->ic.hGuideLine);
    tt_ImmDestroyIMCC(del->ic.hPrivate);
    tt_ImmDestroyIMCC(del->ic.hMsgBuf);
    tt::kill_magic(del->magic);
    delete del;
}
}

static WINAPI INPUTCONTEXT_ *tt_ImmLockIMC(void *himc)
{
    imc_ref c = ctx_of(himc);
    if (!c) return nullptr;
    tt::ScopedLock l(imm_lock);
    imc *p = c.get();
    ensure_imc_imccs_locked(p);
    if (p != &default_imc) {
        p->refs++; /* held until matching ImmUnlockIMC */
        locked_imcs.insert(p);
    }
    p->lock_count++;
    p->ic.hWnd = owner_of(p);
    p->ic.fOpen = p->open ? TRUE : FALSE;
    p->ic.ptStatusWndPos = p->status_pos;
    p->ic.fdwConversion = p->conversion;
    p->ic.fdwSentence = p->sentence;
    p->ic.cfCompForm = p->cf;
    memcpy(p->ic.cfCandForm, p->cand, sizeof p->cand);
    return &p->ic;
}

static WINAPI BOOL tt_ImmUnlockIMC(void *himc)
{
    if (!himc) return FALSE;
    imc *p = (imc *)himc;
    imc *del = nullptr;
    {
        tt::ScopedLock l(imm_lock);
        if (p != &default_imc && !live_imcs.count(p) && !locked_imcs.count(p)) {
            tt_set_last_error(6 /* ERROR_INVALID_HANDLE */);
            return FALSE;
        }
        if (p->lock_count == 0) return FALSE;
        p->open = p->ic.fOpen != FALSE;
        p->status_pos = p->ic.ptStatusWndPos;
        p->conversion = p->ic.fdwConversion;
        p->sentence = p->ic.fdwSentence;
        p->cf = p->ic.cfCompForm;
        memcpy(p->cand, p->ic.cfCandForm, sizeof p->cand);
        p->lock_count--;
        if (p != &default_imc) {
            if (p->lock_count == 0) locked_imcs.erase(p);
            if (--p->refs == 0) del = p;
        }
    }
    if (del) delete_imc(del);
    return TRUE;
}

static WINAPI DWORD tt_ImmGetIMCLockCount(void *himc)
{
    if (!himc) return 0;
    imc *p = (imc *)himc;
    tt::ScopedLock l(imm_lock);
    if (p != &default_imc && !live_imcs.count(p) && !locked_imcs.count(p)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    return p->lock_count;
}

static WINAPI HWND tt_ImmCreateSoftKeyboard(UINT uType, HWND hOwner, int x, int y)
{
    if ((uType != 1u && uType != 2u) || !hOwner || !tt_window_get(hOwner)) return nullptr;
    return api<HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *)>("user32", "CreateWindowExW")(
        0, (const WCHAR *)u"STATIC", (const WCHAR *)u"", 0x80000000 /* WS_POPUP */, x, y, 200, 80, hOwner, nullptr, nullptr, nullptr);
}
static WINAPI BOOL tt_ImmDestroySoftKeyboard(HWND hSoftKbdWnd)
{
    if (!tt_window_get(hSoftKbdWnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    return api<BOOL (WINAPI *)(HWND)>("user32", "DestroyWindow")(hSoftKbdWnd);
}
static WINAPI BOOL tt_ImmShowSoftKeyboard(HWND hSoftKbdWnd, int nCmdShow)
{
    if (!hSoftKbdWnd) return FALSE;
    if (!tt_window_get(hSoftKbdWnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    return api<BOOL (WINAPI *)(HWND, int)>("user32", "ShowWindow")(hSoftKbdWnd, nCmdShow);
}

static WINAPI BOOL tt_ImmGenerateMessage(void *himc)
{
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    return TRUE;
}

namespace {
struct hotkey_rec { UINT mod; UINT vk; void *hkl; };
std::unordered_map<DWORD, hotkey_rec> g_hotkeys;
DWORD g_ctf_compat_flags = 0;
thread_local BOOL g_ctf_cicero_started = FALSE;
thread_local int g_ctf_coinit_skip = 0;
std::unordered_map<HWND, BOOL> g_winnls_enabled;
} /* anonymous namespace */

static WINAPI BOOL tt_ImmGetHotKey(DWORD dwHotKeyID, UINT *lpuModifiers, UINT *lpuVKey, void **lphKL)
{
    if ((lpuModifiers && !tt_mem_writable(lpuModifiers, sizeof(UINT))) ||
        (lpuVKey && !tt_mem_writable(lpuVKey, sizeof(UINT))) ||
        (lphKL && !tt_mem_writable(lphKL, sizeof(void *))))
        return FALSE;
    UINT mod = 0, vk = 0;
    void *hkl = nullptr;
    bool found = false;
    {
        tt::ScopedLock l(imm_lock);
        auto it = g_hotkeys.find(dwHotKeyID);
        if (it != g_hotkeys.end()) {
            mod = it->second.mod;
            vk = it->second.vk;
            hkl = it->second.hkl;
            found = true;
        }
    }
    if (!found) {
        switch (dwHotKeyID) {
        case 0x10 /* IME_CHOTKEY_IME_NONIME_TOGGLE */:
        case 0x70 /* IME_THOTKEY_IME_NONIME_TOGGLE */: mod = 0x0002 /* MOD_CONTROL */; vk = 0x20 /* VK_SPACE */; break;
        case 0x30 /* IME_JHOTKEY_CLOSE_OPEN */:        mod = 0; vk = 0x19 /* VK_KANJI */; break;
        case 0x50 /* IME_KHOTKEY_ENGLISH */:           mod = 0; vk = 0x15 /* VK_HANGUL */; break;
        default:
            if (dwHotKeyID != 0) tt_set_last_error(1419 /* ERROR_HOTKEY_NOT_REGISTERED */);
            return FALSE;
        }
    }
    if (lpuModifiers) *lpuModifiers = mod;
    if (lpuVKey) *lpuVKey = vk;
    if (lphKL) *lphKL = hkl;
    return TRUE;
}

static WINAPI BOOL tt_ImmProcessKey(HWND hWnd, void *hKL, UINT vKey, LPARAM lKeyData, DWORD dwHotKeyID)
{
    (void)hKL; (void)lKeyData; (void)dwHotKeyID;
    if (!hWnd) return FALSE;
    if (!tt_window_get(hWnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    imc_ref c = window_ctx(hWnd);
    if (c) { tt::ScopedLock l(imm_lock); c->last_vk = vKey; }
    return FALSE;
}

static WINAPI BOOL tt_ImmSetActiveContext(HWND hWnd, void *himc, BOOL fFlag)
{
    if (himc && fFlag && !ctx_of(himc)) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    if (hWnd && !tt_window_get(hWnd)) return FALSE;
    tt_com_imm_enter();
    if (hWnd) send_notify(hWnd, WM_IME_SETCONTEXT, fFlag ? 1 : 0, (LPARAM)ISC_SHOWUIALL);
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_ImmTranslateMessage(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    (void)lParam;
    if (!tt_window_get(hWnd)) return FALSE;
    if (msg != 0x0100 /* WM_KEYDOWN */ && msg != 0x0101 /* WM_KEYUP */ &&
        msg != 0x0104 /* WM_SYSKEYDOWN */ && msg != 0x0105 /* WM_SYSKEYUP */ &&
        msg != 0x0290 /* WM_IME_KEYDOWN */ && msg != 0x0291 /* WM_IME_KEYUP */)
        return FALSE;
    imc_ref c = window_ctx(hWnd);
    if (!c) return FALSE;
    tt::ScopedLock l(imm_lock);
    if (!c->open || !c->composing) return FALSE;
    c->last_vk = (UINT)wParam;
    return (wParam == 0xE5u /* VK_PROCESSKEY */) ? TRUE : FALSE;
}

/* the test hook: text-input events without an input method (TITANIA_TEST_HOOKS=1 only) */
static WINAPI BOOL tt_TitaniaInjectIme(const WCHAR *preedit, int cbegin, int cend, const WCHAR *commit, unsigned del_before, unsigned del_after)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return FALSE;
    tt_imm_on_text_input((const char16_t *)preedit, cbegin, cend, (const char16_t *)commit, del_before, del_after);
    return TRUE;
}

/* ---- Remaining IMM32 / CtfImm / WINNLS / HotKey exports (137/137 Wine .spec coverage) ---- */

static WINAPI BOOL tt_ImmSetHotKey(DWORD dwHotKeyID, UINT uModifiers, UINT uVKey, void *hKL)
{
    if (dwHotKeyID == 0) return FALSE;
    tt::ScopedLock l(imm_lock);
    if (uModifiers == 0 && uVKey == 0) {
        g_hotkeys.erase(dwHotKeyID);
    } else {
        g_hotkeys[dwHotKeyID] = { uModifiers, uVKey, hKL };
    }
    return TRUE;
}

static WINAPI UINT tt_GetKeyboardLayoutCP(WORD wLangID)
{
    WORD pri = (WORD)(wLangID & 0x03FFu);
    switch (pri) {
    case 0x11: return 932;  /* Japanese */
    case 0x12: return 949;  /* Korean */
    case 0x04: return (wLangID == 0x0804 || wLangID == 0x1004) ? 936 : 950; /* Chinese */
    case 0x19: case 0x22: case 0x02: return 1251; /* Cyrillic */
    case 0x08: return 1253; /* Greek */
    case 0x1F: return 1254; /* Turkish */
    case 0x0D: return 1255; /* Hebrew */
    case 0x01: return 1256; /* Arabic */
    case 0x1E: return 874;  /* Thai */
    case 0x2A: return 1258; /* Vietnamese */
    case 0x15: case 0x05: case 0x0E: case 0x1B: case 0x18: return 1250; /* Central European */
    default:   return 1252; /* Western European / US */
    }
}

static WINAPI BOOL tt_ImmWINNLSEnableIME(HWND hWnd, BOOL bEnable)
{
    tt::ScopedLock l(imm_lock);
    BOOL prev = TRUE;
    auto it = g_winnls_enabled.find(hWnd);
    if (it != g_winnls_enabled.end()) prev = it->second;
    g_winnls_enabled[hWnd] = bEnable ? TRUE : FALSE;
    return prev;
}

static WINAPI BOOL tt_ImmWINNLSGetEnableStatus(HWND hWnd)
{
    tt::ScopedLock l(imm_lock);
    auto it = g_winnls_enabled.find(hWnd);
    return (it != g_winnls_enabled.end()) ? it->second : TRUE;
}

static WINAPI UINT tt_ImmWINNLSGetIMEHotkey(HWND hWnd)
{
    if (hWnd && !tt_window_get(hWnd)) {
        if (tt_xwin_owner(hWnd, NULL)) return 0;
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    tt::ScopedLock l(imm_lock);
    auto eit = g_winnls_enabled.find(hWnd);
    if (eit != g_winnls_enabled.end() && !eit->second) return 0;
    static const DWORD k_ids[] = { 0x30u /* IME_JHOTKEY_CLOSE_OPEN */, 0x10u /* IME_CHOTKEY_IME_NONIME_TOGGLE */, 0x50u /* IME_KHOTKEY_ENGLISH */ };
    for (DWORD id : k_ids) {
        auto it = g_hotkeys.find(id);
        if (it != g_hotkeys.end() && it->second.vk) return it->second.vk;
    }
    return 0;
}

static WINAPI BOOL tt_ImmIMPGetIMEA(HWND hWnd, void *lpIme)
{
    (void)hWnd;
    if (!lpIme || !tt_mem_writable(lpIme, sizeof(DWORD))) return FALSE;
    return FALSE;
}
static WINAPI BOOL tt_ImmIMPGetIMEW(HWND hWnd, void *lpIme) { return tt_ImmIMPGetIMEA(hWnd, lpIme); }
static WINAPI BOOL tt_ImmIMPQueryIMEA(void *lpIme)
{
    if (!lpIme || !tt_mem_writable(lpIme, sizeof(DWORD))) return FALSE;
    return FALSE;
}
static WINAPI BOOL tt_ImmIMPQueryIMEW(void *lpIme) { return tt_ImmIMPQueryIMEA(lpIme); }
static WINAPI BOOL tt_ImmIMPSetIMEA(HWND hWnd, void *lpIme)
{
    (void)hWnd;
    if (!lpIme || !tt_mem_readable(lpIme, sizeof(DWORD))) return FALSE;
    return FALSE;
}
static WINAPI BOOL tt_ImmIMPSetIMEW(HWND hWnd, void *lpIme) { return tt_ImmIMPSetIMEA(hWnd, lpIme); }

struct IMEDPI_ {
    void     *pNext;
    HINSTANCE hInst;
    void     *hKL;
    IMEINFO_  ImeInfo;
    DWORD     dwCodePage;
    WCHAR     szUIClass[16];
    DWORD     cLockObj;
    DWORD     dwFlags;
    void     *pfn[20]; /* ImeInquire..ImeEscape/Notify/Select/SetActiveContext/ToAsciiEx/etc. */
};
static_assert(sizeof(IMEDPI_) >= 160, "IMEDPI_ full layout size");
static std::unordered_map<void *, IMEDPI_ *> g_ime_dpis;
static std::unordered_set<HINSTANCE> g_imm_clients;
static std::unordered_map<HWND, BOOL> g_console_ime_active;
static void *g_ctf_remote_hkl = nullptr;

static LRESULT send_ime_message_ex_common(HWND hWnd, LPARAM lParam, bool unicode)
{
    (void)unicode;
    if (hWnd) {
        auto is_win = api<BOOL (WINAPI *)(HWND)>("user32", "IsWindow");
        if (is_win && !is_win(hWnd)) return 0;
    }
    if (!lParam) return 0;
    auto glock = api<void *(WINAPI *)(HANDLE)>("kernel32", "GlobalLock");
    auto gunlock = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "GlobalUnlock");
    if (!glock || !gunlock) return 0;
    void *p = glock((HANDLE)(uintptr_t)lParam);
    if (!p) return 0;
    struct IMESTRUCT_HDR_ { UINT fnc; WPARAM wParam; };
    if (tt_mem_writable(p, sizeof(IMESTRUCT_HDR_))) {
        IMESTRUCT_HDR_ hdr = {};
        memcpy(&hdr, p, sizeof(hdr));
        hdr.wParam = 1u; /* IME_RS_ERROR: legacy Win3.1 IME subfunction unsupported */
        memcpy(p, &hdr, sizeof(hdr));
    }
    gunlock((HANDLE)(uintptr_t)lParam);
    return 0;
}

static WINAPI LRESULT tt_ImmSendIMEMessageExA(HWND hWnd, LPARAM lParam)
{
    return send_ime_message_ex_common(hWnd, lParam, false);
}
static WINAPI LRESULT tt_ImmSendIMEMessageExW(HWND hWnd, LPARAM lParam)
{
    return send_ime_message_ex_common(hWnd, lParam, true);
}
static WINAPI LRESULT tt_ImmSendMessageToActiveDefImeWndW(UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0) return 0;
    HWND focus = tt_user_focus_window();
    HWND def_ime = tt_ImmGetDefaultIMEWnd(focus);
    if (!def_ime) return 0;
    auto smw = api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", "SendMessageW");
    return smw ? smw(def_ime, msg, wp, lp) : 0;
}
static WINAPI BOOL tt_ImmGetImeInfoEx(void *pImeInfoEx, DWORD searchType, const void *pvSearchKey)
{
    (void)searchType; (void)pvSearchKey;
    if (!pImeInfoEx || !tt_mem_writable(pImeInfoEx, sizeof(DWORD))) return FALSE;
    return FALSE;
}
static WINAPI BOOL tt_ImmLoadLayout(void *hkl, void *pImeInfoEx)
{
    (void)hkl;
    if (!pImeInfoEx || !tt_mem_writable(pImeInfoEx, sizeof(DWORD))) return FALSE;
    return FALSE;
}
static WINAPI void *tt_ImmLockClientImc(void *himc) { return tt_ImmLockIMC(himc); }
static WINAPI void tt_ImmUnlockClientImc(void *pClientImc)
{
    if (!pClientImc) return;
    imc *found = nullptr;
    {
        tt::ScopedLock l(imm_lock);
        if (pClientImc == &default_imc.ic || pClientImc == &default_imc) {
            found = &default_imc;
        } else {
            for (imc *p : locked_imcs) {
                if (&p->ic == pClientImc || p == pClientImc) { found = p; break; }
            }
            if (!found) {
                for (imc *p : live_imcs) {
                    if (&p->ic == pClientImc || p == pClientImc) { found = p; break; }
                }
            }
        }
    }
    if (found) tt_ImmUnlockIMC(found);
}
static WINAPI void *tt_ImmLockImeDpi(void *hkl)
{
    if (!hkl || !real_ime(hkl)) return nullptr;
    tt::ScopedLock l(imm_lock);
    auto it = g_ime_dpis.find(hkl);
    if (it != g_ime_dpis.end()) {
        it->second->cLockObj++;
        return it->second;
    }
    if (g_ime_dpis.size() >= 64) return nullptr;
    IMEDPI_ *dpi = new (std::nothrow) IMEDPI_{};
    if (!dpi) return nullptr;
    dpi->hKL = hkl;
    dpi->dwCodePage = 65001u;
    dpi->cLockObj = 1;
    g_ime_dpis[hkl] = dpi;
    return dpi;
}
static WINAPI void tt_ImmUnlockImeDpi(void *pImeDpi)
{
    if (!pImeDpi) return;
    tt::ScopedLock l(imm_lock);
    for (auto it = g_ime_dpis.begin(); it != g_ime_dpis.end(); ++it) {
        if (it->second == pImeDpi) {
            if (it->second->cLockObj > 0) it->second->cLockObj--;
            if (it->second->cLockObj == 0) {
                delete it->second;
                g_ime_dpis.erase(it);
            }
            return;
        }
    }
}
static WINAPI BOOL tt_ImmPenAuxInput(HWND hWnd, void *pData)
{
    if (hWnd) {
        auto is_win = api<BOOL (WINAPI *)(HWND)>("user32", "IsWindow");
        if (is_win && !is_win(hWnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    }
    if (!pData || !tt_mem_readable(pData, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return FALSE;
}
static WINAPI DWORD tt_ImmPutImeMenuItemsIntoMappedFile(void *himc)
{
    imc_ref c = ctx_of(himc);
    if (!c) return 0;
    return 0; /* no custom IME menu items */
}
static WINAPI BOOL tt_ImmRegisterClient(void *pSharedInfo, HINSTANCE hDll)
{
    if (!pSharedInfo || !tt_mem_readable(pSharedInfo, sizeof(void *)) || !hDll) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock l(imm_lock);
    if (g_imm_clients.size() < 64) g_imm_clients.insert(hDll);
    return TRUE;
}
static WINAPI BOOL tt_ImmSetActiveContextConsoleIME(HWND hWnd, BOOL fFlag)
{
    if (!hWnd) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::ScopedLock l(imm_lock);
    if (g_console_ime_active.size() >= 128 && !g_console_ime_active.count(hWnd))
        g_console_ime_active.erase(g_console_ime_active.begin());
    g_console_ime_active[hWnd] = fFlag ? TRUE : FALSE;
    return TRUE;
}
static WINAPI LRESULT tt_ImmSystemHandler(void *himc, WPARAM wParam, LPARAM lParam)
{
    imc_ref c = ctx_of(himc);
    if (!c) return 0;
    if (wParam == 0x1Bu /* IMS_SETOPENSTATUS */) {
        tt_ImmSetOpenStatus(himc, lParam != 0);
        return 1;
    }
    return 0;
}

static WINAPI LRESULT tt___wine_ime_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, BOOL unicode)
{
    auto defw = api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", unicode ? "DefWindowProcW" : "DefWindowProcA");
    return defw ? defw(hwnd, msg, wp, lp) : 0;
}

/* ---- CtfImm* exports ---- */
static WINAPI BOOL tt_CtfImmAppCompatEnableIMEonProtectedCode(void) { return TRUE; }
static WINAPI void tt_CtfImmCoUninitialize(void) {}
static WINAPI LRESULT tt_CtfImmDispatchDefImeMessage(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    auto defw = api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", "DefWindowProcW");
    return defw ? defw(hwnd, msg, wp, lp) : 0;
}
static WINAPI void tt_CtfImmEnterCoInitCountSkipMode(void) { g_ctf_coinit_skip++; }
static WINAPI void tt_CtfImmLeaveCoInitCountSkipMode(void) { if (g_ctf_coinit_skip > 0) g_ctf_coinit_skip--; }
static WINAPI BOOL tt_CtfImmGenerateMessage(void *himc, BOOL fAnsi)
{
    (void)fAnsi;
    return tt_ImmGenerateMessage(himc);
}
static WINAPI void *tt_CtfImmGetCompatibleKeyboardLayout(void *hkl) { return hkl; }
static WINAPI LONG tt_CtfImmGetGuidAtom(void *himc, BYTE bAttr, DWORD *pGuidAtom)
{
    (void)himc; (void)bAttr;
    if (!pGuidAtom || !tt_mem_writable(pGuidAtom, sizeof(DWORD))) return (LONG)0x80070057u;
    *pGuidAtom = 0;
    return 0;
}
static WINAPI UINT tt_CtfImmGetIMEFileName(void *hkl, WCHAR *buf)
{
    if (!buf || !tt_mem_writable(buf, sizeof(WCHAR))) return 0;
    return tt_ImmGetIMEFileNameW(hkl, buf, 260);
}
static WINAPI DWORD tt_CtfImmGetTMAEFlags(void) { return 0; }
static WINAPI BOOL tt_CtfImmIsCiceroStartedInThread(void) { return g_ctf_cicero_started; }
static WINAPI BOOL tt_CtfImmIsGuidMapEnable(void *himc)
{
    imc_ref c = ctx_of(himc);
    if (!c) return FALSE;
    tt::ScopedLock l(imm_lock);
    if (tsf_disabled_process) return FALSE;
    return FALSE;
}
static WINAPI BOOL tt_CtfImmIsTextFrameServiceDisabled(void)
{
    tt::ScopedLock l(imm_lock);
    return (tsf_disabled_process || tsf_disabled_threads.count(current_tid())) ? TRUE : FALSE;
}
static WINAPI LONG tt_CtfImmLastEnabledWndDestroy(LPARAM lParam)
{
    HWND hwnd = (HWND)(uintptr_t)lParam;
    if (hwnd) {
        tt::ScopedLock l(imm_lock);
        assoc.erase(hwnd);
        g_console_ime_active.erase(hwnd);
    }
    return 0;
}
static WINAPI LONG tt_CtfImmNotify(void *himc, DWORD dw1, DWORD dw2)
{
    imc_ref c = ctx_of(himc);
    if (!c) return (LONG)0x80070057u; /* E_INVALIDARG */
    if (dw1 == NI_COMPOSITIONSTR)
        return tt_ImmNotifyIME(himc, dw1, dw2, 0) ? 0 : (LONG)0x80004005u;
    return 0;
}
static WINAPI void tt_CtfImmSetAppCompatFlags(DWORD flags)
{
    tt::ScopedLock l(imm_lock);
    g_ctf_compat_flags = flags;
}
static WINAPI void tt_CtfImmSetCiceroStartInThread(BOOL fStart) { g_ctf_cicero_started = fStart ? TRUE : FALSE; }
static WINAPI LONG tt_CtfImmSetDefaultRemoteKeyboardLayout(void *hkl, DWORD flags)
{
    if (flags & ~0xFFFFu) return (LONG)0x80070057u; /* E_INVALIDARG */
    tt::ScopedLock l(imm_lock);
    g_ctf_remote_hkl = hkl;
    return 0;
}
static WINAPI LONG tt_CtfImmGetGlobalIMEStatus(DWORD *pdwStatus, DWORD *pdwConversion)
{
    if (pdwStatus && !tt_mem_writable(pdwStatus, sizeof(DWORD))) return (LONG)0x80004003u; /* E_POINTER */
    if (pdwConversion && !tt_mem_writable(pdwConversion, sizeof(DWORD))) return (LONG)0x80004003u;
    tt::ScopedLock l(imm_lock);
    DWORD st = (g_ctf_cicero_started && !tsf_disabled_process) ? 1u : 0u;
    if (pdwStatus) *pdwStatus = st;
    if (pdwConversion) *pdwConversion = 0u;
    return 0; /* S_OK */
}
static WINAPI BOOL tt_CtfImmIsComStartedInThread(void)
{
    return g_ctf_cicero_started ? TRUE : FALSE;
}
static WINAPI BOOL tt_ImmCallImeConsoleIME(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam, UINT *puVKey)
{
    (void)msg; (void)wParam; (void)lParam;
    if (!hWnd) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (puVKey && !tt_mem_writable(puVKey, sizeof(UINT))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return FALSE;
}
static WINAPI DWORD tt_ImmGetAppCompatFlags(void *himc)
{
    (void)himc;
    tt::ScopedLock l(imm_lock);
    return g_ctf_compat_flags;
}
static WINAPI LONG tt_CtfImmTIMActivate(void *hkl, DWORD flags)
{
    if (flags & ~0xFFFFu) return (LONG)0x80070057u; /* E_INVALIDARG */
    tt::ScopedLock l(imm_lock);
    if (tsf_disabled_process || tsf_disabled_threads.count(current_tid())) return (LONG)0x80004005u; /* E_FAIL */
    if (hkl) active_ime_layouts[current_tid()] = hkl;
    g_ctf_cicero_started = TRUE;
    return 0;
}

TT_EXPORTS("imm32", imm32_core,
    TT_X(ImmGetContext), TT_X(ImmReleaseContext), TT_X(ImmCreateContext), TT_X(ImmDestroyContext), TT_X(ImmAssociateContext),
    TT_X(ImmAssociateContextEx), TT_X(ImmDisableIME), TT_X(ImmDisableIme), TT_X(ImmDisableLegacyIME), TT_X(ImmDisableTextFrameService),
    TT_X(ImmIsIME), TT_X(ImmGetOpenStatus), TT_X(ImmSetOpenStatus),
    TT_X(ImmGetConversionStatus), TT_X(ImmSetConversionStatus),
    TT_X(ImmGetCompositionStringW), TT_X(ImmGetCompositionStringA), { "ImmGetCompositionString", (void *)tt_ImmGetCompositionStringA },
    TT_X(ImmSetCompositionStringW), TT_X(ImmSetCompositionStringA), TT_X(ImmNotifyIME), TT_X(ImmSetCompositionWindow),
    TT_X(ImmGetCompositionWindow), TT_X(ImmSetCandidateWindow), TT_X(ImmGetCandidateWindow), TT_X(ImmGetCandidateListW), TT_X(ImmGetCandidateListA),
    TT_X(ImmGetCandidateListCountW), TT_X(ImmGetCandidateListCountA), TT_X(ImmGetDefaultIMEWnd),
    TT_X(ImmGetIMEFileNameW), TT_X(ImmGetIMEFileNameA), TT_X(ImmGetProperty),
    TT_X(ImmConfigureIMEA), TT_X(ImmConfigureIMEW), TT_X(ImmEnumInputContext),
    TT_X(ImmEnumRegisterWordA), TT_X(ImmEnumRegisterWordW), TT_X(ImmEscapeA), TT_X(ImmEscapeW),
    TT_X(ImmGetCompositionFontA), TT_X(ImmGetCompositionFontW), TT_X(ImmSetCompositionFontA), TT_X(ImmSetCompositionFontW),
    TT_X(ImmGetConversionListA), TT_X(ImmGetConversionListW),
    TT_X(ImmGetDescriptionA), TT_X(ImmGetDescriptionW),
    TT_X(ImmGetGuideLineA), TT_X(ImmGetGuideLineW),
    TT_X(ImmGetImeMenuItemsA), TT_X(ImmGetImeMenuItemsW),
    TT_X(ImmGetRegisterWordStyleA), TT_X(ImmGetRegisterWordStyleW),
    TT_X(ImmGetStatusWindowPos), TT_X(ImmSetStatusWindowPos),
    TT_X(ImmGetVirtualKey), TT_X(ImmInstallIMEA), TT_X(ImmInstallIMEW),
    TT_X(ImmIsUIMessageA), TT_X(ImmIsUIMessageW),
    TT_X(ImmRegisterWordA), TT_X(ImmRegisterWordW), TT_X(ImmUnregisterWordA), TT_X(ImmUnregisterWordW),
    TT_X(ImmRequestMessageA), TT_X(ImmRequestMessageW), TT_X(ImmSimulateHotKey),
    TT_X(CtfImmHideToolbarWnd), TT_X(CtfImmIsCiceroEnabled), TT_X(CtfImmRestoreToolbarWnd),
    TT_X(CtfImmAppCompatEnableIMEonProtectedCode), TT_X(CtfImmCoUninitialize),
    TT_X(CtfImmDispatchDefImeMessage), TT_X(CtfImmEnterCoInitCountSkipMode),
    TT_X(CtfImmGenerateMessage), TT_X(CtfImmGetCompatibleKeyboardLayout),
    TT_X(CtfImmGetGuidAtom), TT_X(CtfImmGetIMEFileName), TT_X(CtfImmGetTMAEFlags),
    TT_X(CtfImmIsCiceroStartedInThread), TT_X(CtfImmIsGuidMapEnable),
    TT_X(CtfImmIsTextFrameServiceDisabled), TT_X(CtfImmLastEnabledWndDestroy),
    TT_X(CtfImmLeaveCoInitCountSkipMode), TT_X(CtfImmNotify),
    TT_X(CtfImmSetAppCompatFlags), TT_X(CtfImmSetCiceroStartInThread),
    TT_X(CtfImmSetDefaultRemoteKeyboardLayout), TT_X(CtfImmTIMActivate),
    TT_X(CtfImmGetGlobalIMEStatus), TT_X(CtfImmIsComStartedInThread),
    TT_X(ImmCallImeConsoleIME), TT_X(ImmGetAppCompatFlags),
    TT_X(GetKeyboardLayoutCP),
    TT_X(ImmGetImeInfoEx), TT_X(ImmIMPGetIMEA), TT_X(ImmIMPGetIMEW),
    TT_X(ImmIMPQueryIMEA), TT_X(ImmIMPQueryIMEW), TT_X(ImmIMPSetIMEA), TT_X(ImmIMPSetIMEW),
    TT_X(ImmLoadLayout), TT_X(ImmLockClientImc), TT_X(ImmLockImeDpi),
    TT_X(ImmPenAuxInput), TT_X(ImmPutImeMenuItemsIntoMappedFile), TT_X(ImmRegisterClient),
    TT_X(ImmSendIMEMessageExA), TT_X(ImmSendIMEMessageExW),
    TT_X(ImmSendMessageToActiveDefImeWndW), TT_X(ImmSetActiveContextConsoleIME),
    TT_X(ImmSetHotKey), TT_X(ImmSystemHandler),
    TT_X(ImmUnlockClientImc), TT_X(ImmUnlockImeDpi),
    TT_X(ImmWINNLSEnableIME), TT_X(ImmWINNLSGetEnableStatus), TT_X(ImmWINNLSGetIMEHotkey),
    TT_X(__wine_ime_wnd_proc),
    TT_X(ImmActivateLayout), TT_X(ImmFreeLayout), TT_X(ImmLoadIME),
    TT_X(ImmCreateIMCC), TT_X(ImmDestroyIMCC), TT_X(ImmLockIMCC), TT_X(ImmUnlockIMCC),
    TT_X(ImmGetIMCCLockCount), TT_X(ImmGetIMCCSize), TT_X(ImmReSizeIMCC),
    TT_X(ImmLockIMC), TT_X(ImmUnlockIMC), TT_X(ImmGetIMCLockCount),
    TT_X(ImmCreateSoftKeyboard), TT_X(ImmDestroySoftKeyboard), TT_X(ImmShowSoftKeyboard),
    TT_X(ImmGenerateMessage), TT_X(ImmGetHotKey), TT_X(ImmProcessKey), TT_X(ImmSetActiveContext), TT_X(ImmTranslateMessage),
    TT_X(TitaniaInjectIme))
