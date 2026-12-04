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
#include <string>
#include <unordered_map>
#include <vector>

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

struct imc {
    uint32_t magic = IMC_MAGIC;
    bool open = true, composing = false;
    std::u16string comp, result;
    int cursor = 0, target_begin = -1, target_end = -1, delta = 0;
    DWORD conversion = 1 /* IME_CMODE_NATIVE */, sentence = 8 /* IME_SMODE_PHRASEPREDICT */;
    COMPOSITIONFORM_ cf = {};
    CANDIDATEFORM_ cand[4] = {};
};
pthread_mutex_t imm_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
imc default_imc;
std::unordered_map<HWND, imc *> assoc;   /* windows with another context; nullptr: no IME */
std::vector<DWORD> disabled_threads;     /* ImmDisableIME */
bool disabled_process;
std::unordered_map<DWORD, HWND> ime_windows;   /* ImmGetDefaultIMEWnd per thread */

imc *ctx_of(void *h) { imc *c = (imc *)h; if (c == &default_imc) return c; return c && c->magic == IMC_MAGIC ? c : nullptr; }
DWORD current_tid() { return api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentThreadId")(); }
bool thread_disabled(DWORD tid)
{
    if (disabled_process) return true;
    for (DWORD t : disabled_threads) if (t == tid) return true;
    return false;
}
/* the context a window uses: its association (walking up for IACE_CHILDREN ones), else the default */
imc *window_ctx(HWND h)
{
    tt::ScopedLock l(imm_lock);
    auto it = assoc.find(h);
    if (it != assoc.end()) return it->second;
    return &default_imc;
}
LRESULT send(HWND h, UINT m, WPARAM w, LPARAM l) { return api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", "SendMessageW")(h, m, w, l); }
HWND focus_window() { return api<HWND (WINAPI *)(void)>("user32", "GetFocus")(); }
/* the window a context is used by now: the focus window if it uses it */
HWND owner_of(imc *c) { HWND f = focus_window(); return f && window_ctx(f) == c ? f : nullptr; }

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
    imc *c = window_ctx(h);
    POINT p = { 0, 0 }; int height = 16;
    if (c && (c->cand[0].dwStyle & 0x40 /* CFS_CANDIDATEPOS */)) p = c->cand[0].ptCurrentPos;
    else if (c && (c->cf.dwStyle & (2 /* CFS_POINT */ | 1 /* CFS_RECT */ | 0x20 /* CFS_FORCE_POSITION */))) p = c->cf.ptCurrentPos;
    else api<BOOL (WINAPI *)(POINT *)>("user32", "GetCaretPos")(&p);
    api<BOOL (WINAPI *)(HWND, POINT *)>("user32", "ClientToScreen")(h, &p);
    tt_window *top = tt_window_get(api<HWND (WINAPI *)(HWND, UINT)>("user32", "GetAncestor")(h, 2 /* GA_ROOT */));
    if (!top) return;
    RECT sr; tt_window_surface_rect(top, &sr);
    tt_wl_text_input_cursor(top->wl, p.x - sr.left, p.y - sr.top, 1, height);
}

/* messages for a composition change, on the window's thread */
void composition_changed(HWND h, imc *c, bool had_result)
{
    if (!h) return;
    if (!c->composing && (!c->comp.empty() || had_result)) { c->composing = true; send(h, WM_IME_STARTCOMPOSITION, 0, 0); }
    if (had_result) send(h, WM_IME_COMPOSITION, c->result.empty() ? 0 : c->result[0], GCS_RESULTSTR | GCS_RESULTCLAUSE);
    if (!c->comp.empty()) send(h, WM_IME_COMPOSITION, c->comp.back(), GCS_COMPSTR | GCS_COMPATTR | GCS_COMPCLAUSE | GCS_CURSORPOS | GCS_DELTASTART);
    else if (c->composing && !had_result) send(h, WM_IME_COMPOSITION, 0, 0);   /* the composition went away */
    if (c->composing && c->comp.empty()) { c->composing = false; send(h, WM_IME_ENDCOMPOSITION, 0, 0); }
}
/* one text-input "done": preedit (cursor range in UTF-16 units, -1 hidden), commit, deletions */
struct ime_event { HWND target; std::u16string preedit, commit; int cbegin, cend; unsigned del_before, del_after; };
void apply(void *p)
{
    ime_event *e = (ime_event *)p;
    HWND h = e->target;
    if (h && tt_window_get(h)) {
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
        imc *c = thread_disabled(current_tid()) ? nullptr : window_ctx(h);
        if (!c || !c->open) {   /* no IME here: committed text arrives as characters */
            for (char16_t ch : e->commit) { WCHAR c = ch; tt_post_chars(h, 0x0102 /* WM_CHAR */, &c, 1, 1); }   /* an ANSI window: its ANSI bytes (bug: UTF-16 codes) */
        } else {
            bool had_result = !e->commit.empty();
            if (had_result) c->result = e->commit;
            size_t old = c->comp.size();
            c->comp = e->preedit;
            size_t common = 0; while (common < old && common < c->comp.size()) common++;
            c->delta = (int)common;
            c->cursor = e->cbegin >= 0 ? e->cbegin : (int)c->comp.size();
            c->target_begin = e->cbegin; c->target_end = e->cend;
            composition_changed(h, c, had_result);
        }
    }
    delete e;
}

}   // namespace

/* text-input-v3 (event thread) or the test hook: what the input method did in one "done" */
void tt_imm_on_text_input(const char16_t *preedit, int cbegin, int cend, const char16_t *commit, unsigned del_before, unsigned del_after)
{
    HWND target = focus_window();   /* GetFocus only reads user32's focus variable: safe on the event thread */
    tt_window *w = tt_window_get(target);
    if (!w || !w->thread) return;
    ime_event *e = new ime_event{ target, preedit ? preedit : u"", commit ? commit : u"", cbegin, cend, del_before, del_after };
    /* in the order of input: text committed after a key that is still queued comes after that key */
    if (!tt_post_thread_call_input(w->thread, apply, e)) delete e;
}
/* user32's SetFocus: WM_IME_SETCONTEXT to both windows; text-input follows the new focus */
void tt_imm_focus_changed(HWND old_focus, HWND new_focus)
{
    if (old_focus && tt_window_get(old_focus) && window_ctx(old_focus)) send(old_focus, WM_IME_SETCONTEXT, FALSE, (LPARAM)ISC_SHOWUIALL);
    imc *c = new_focus ? window_ctx(new_focus) : nullptr;
    tt_window *top = new_focus ? tt_window_get(api<HWND (WINAPI *)(HWND, UINT)>("user32", "GetAncestor")(new_focus, 2)) : nullptr;
    if (top) tt_wl_text_input_enable(top->wl, c && c->open && !thread_disabled(current_tid()));
    if (c) { send(new_focus, WM_IME_SETCONTEXT, TRUE, (LPARAM)ISC_SHOWUIALL); report_cursor(new_focus); }
}

static WINAPI void *tt_ImmGetContext(HWND h)
{
    if (!tt_window_get(h)) { tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return nullptr; }
    if (thread_disabled(current_tid())) return nullptr;
    return window_ctx(h);
}
static WINAPI BOOL tt_ImmReleaseContext(HWND h, void *himc) { (void)h; return ctx_of(himc) != nullptr; }
static WINAPI void *tt_ImmCreateContext(void) { return new imc(); }
static WINAPI BOOL tt_ImmDestroyContext(void *himc)
{
    imc *c = ctx_of(himc);
    if (!c || c == &default_imc) { tt_set_last_error(87); return FALSE; }
    {
        tt::ScopedLock l(imm_lock);
        for (auto &a : assoc) if (a.second == c) a.second = &default_imc;
    }
    tt::kill_magic(c->magic); delete c;
    return TRUE;
}
static WINAPI void *tt_ImmAssociateContext(HWND h, void *himc)
{
    if (!tt_window_get(h)) { tt_set_last_error(1400); return nullptr; }
    imc *c = himc ? ctx_of(himc) : nullptr;
    if (himc && !c) { tt_set_last_error(87); return nullptr; }
    imc *old = window_ctx(h);
    { tt::ScopedLock l(imm_lock); assoc[h] = c; }
    if (h == focus_window()) tt_imm_focus_changed(nullptr, h);
    return old;
}
static WINAPI BOOL tt_ImmAssociateContextEx(HWND h, void *himc, DWORD flags)
{
    if (!tt_window_get(h)) { tt_set_last_error(1400); return FALSE; }
    imc *c = himc ? ctx_of(himc) : nullptr;
    if (himc && !c && !(flags & IACE_DEFAULT)) { tt_set_last_error(87); return FALSE; }
    std::vector<HWND> targets = { h };
    if (flags & IACE_CHILDREN) {   /* every descendant too */
        typedef HWND (WINAPI *gw_t)(HWND, UINT); gw_t gw = api<gw_t>("user32", "GetWindow");
        for (size_t k = 0; k < targets.size() && k < 4096; k++)
            for (HWND ch = gw(targets[k], 5 /* GW_CHILD */); ch; ch = gw(ch, 2 /* GW_HWNDNEXT */)) targets.push_back(ch);
    }
    {
        tt::ScopedLock l(imm_lock);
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
static WINAPI BOOL tt_ImmDisableIME(DWORD tid)
{
    tt::ScopedLock l(imm_lock);
    if (tid == (DWORD)-1) disabled_process = true;
    else disabled_threads.push_back(tid ? tid : current_tid());
    return TRUE;
}
/* ImmDisableTextFrameService: turns off the Text Services Framework (Cicero) for a thread (0: this one, -1: the process).
 * Titania's IME is the compositor's text-input protocol, never TSF, so there is nothing to tear down: TRUE, as
 * Windows answers once TSF is off. */
static WINAPI BOOL tt_ImmDisableTextFrameService(DWORD tid) { (void)tid; return TRUE; }
static WINAPI BOOL tt_ImmIsIME(void *hkl) { (void)hkl; return tt_wl_text_input_available(); }
static WINAPI BOOL tt_ImmGetOpenStatus(void *himc) { imc *c = ctx_of(himc); return c && c->open; }
static WINAPI BOOL tt_ImmSetOpenStatus(void *himc, BOOL open)
{
    imc *c = ctx_of(himc);
    if (!c) { tt_set_last_error(87); return FALSE; }
    if (c->open == (open != 0)) return TRUE;
    c->open = open != 0;
    HWND h = owner_of(c);
    if (h) {
        if (!c->open && c->composing) { c->comp.clear(); composition_changed(h, c, false); }
        send(h, WM_IME_NOTIFY, IMN_SETOPENSTATUS, 0);
        tt_window *top = tt_window_get(api<HWND (WINAPI *)(HWND, UINT)>("user32", "GetAncestor")(h, 2));
        if (top) tt_wl_text_input_enable(top->wl, c->open);
    }
    return TRUE;
}
static WINAPI BOOL tt_ImmGetConversionStatus(void *himc, DWORD *conv, DWORD *sent)
{
    imc *c = ctx_of(himc);
    if (!c) return FALSE;
    if (conv) *conv = c->conversion;
    if (sent) *sent = c->sentence;
    return TRUE;
}
static WINAPI BOOL tt_ImmSetConversionStatus(void *himc, DWORD conv, DWORD sent)
{
    imc *c = ctx_of(himc);
    if (!c) return FALSE;
    bool changed = c->conversion != conv || c->sentence != sent;
    c->conversion = conv; c->sentence = sent;
    HWND h = owner_of(c);
    if (h && changed) send(h, WM_IME_NOTIFY, IMN_SETCONVERSIONMODE, 0);
    return TRUE;
}

/* ImmGetCompositionString: sizes in bytes; the attributes are one byte per character (per byte in
 * ANSI), clauses DWORD offsets */
static LONG get_comp(void *himc, DWORD index, void *buf, DWORD len, bool ansi)
{
    imc *c = ctx_of(himc);
    if (!c) return 0;
    std::string bytes;
    switch (index) {
    case GCS_COMPSTR: case GCS_COMPREADSTR:
        bytes = ansi ? to_acp(c->comp) : std::string((const char *)c->comp.data(), c->comp.size() * 2); break;
    case GCS_RESULTSTR: case GCS_RESULTREADSTR:
        bytes = ansi ? to_acp(c->result) : std::string((const char *)c->result.data(), c->result.size() * 2); break;
    case GCS_COMPATTR: case GCS_COMPREADATTR:
        for (size_t i = 0; i < c->comp.size(); i++) {
            BYTE a = ((int)i >= c->target_begin && (int)i < c->target_end) ? ATTR_TARGET_CONVERTED : ATTR_INPUT;
            int n = ansi ? (int)to_acp(c->comp.substr(i, 1)).size() : 1;
            bytes.append((size_t)n, (char)a);
        }
        break;
    case GCS_COMPCLAUSE: case GCS_COMPREADCLAUSE: case GCS_RESULTCLAUSE: case GCS_RESULTREADCLAUSE: {
        const std::u16string &s = (index == GCS_RESULTCLAUSE || index == GCS_RESULTREADCLAUSE) ? c->result : c->comp;
        if (s.empty()) break;
        DWORD cl[2] = { 0, ansi ? (DWORD)to_acp(s).size() : (DWORD)s.size() };
        bytes.assign((const char *)cl, sizeof cl);
        break;
    }
    case GCS_CURSORPOS: return ansi ? acp_len(c->comp, c->cursor) : c->cursor;
    case GCS_DELTASTART: return ansi ? acp_len(c->comp, c->delta) : c->delta;
    default: return IMM_ERROR_GENERAL;
    }
    if (!buf || !len) return (LONG)bytes.size();
    size_t n = bytes.size() < len ? bytes.size() : len;
    memcpy(buf, bytes.data(), n);
    return (LONG)n;
}
static WINAPI LONG tt_ImmGetCompositionStringW(void *himc, DWORD index, void *buf, DWORD len) { return get_comp(himc, index, buf, len, false); }
static WINAPI LONG tt_ImmGetCompositionStringA(void *himc, DWORD index, void *buf, DWORD len) { return get_comp(himc, index, buf, len, true); }
static BOOL set_comp(void *himc, DWORD index, const void *comp, DWORD clen, bool ansi)
{
    imc *c = ctx_of(himc);
    if (!c || index != SCS_SETSTR) { tt_set_last_error(87); return FALSE; }
    std::u16string s;
    if (comp) s = ansi ? from_acp((const char *)comp, (int)clen) : std::u16string((const char16_t *)comp, clen / 2);
    while (!s.empty() && !s.back()) s.pop_back();
    c->comp = s; c->cursor = (int)s.size(); c->target_begin = c->target_end = -1; c->delta = 0;
    composition_changed(owner_of(c), c, false);
    return TRUE;
}
static WINAPI BOOL tt_ImmSetCompositionStringW(void *himc, DWORD index, const void *comp, DWORD clen, const void *read, DWORD rlen) { (void)read; (void)rlen; return set_comp(himc, index, comp, clen, false); }
static WINAPI BOOL tt_ImmSetCompositionStringA(void *himc, DWORD index, const void *comp, DWORD clen, const void *read, DWORD rlen) { (void)read; (void)rlen; return set_comp(himc, index, comp, clen, true); }
/* NI_COMPOSITIONSTR: CPS_COMPLETE turns the composition into the result, CPS_CANCEL drops it */
static WINAPI BOOL tt_ImmNotifyIME(void *himc, DWORD action, DWORD index, DWORD value)
{
    (void)value;
    imc *c = ctx_of(himc);
    if (!c) return FALSE;
    if (action != NI_COMPOSITIONSTR) return action == 0x10 /* NI_OPENCANDIDATE */ || action == 0x11 || action == 0x12 || action == 0x13 ? TRUE : FALSE;
    HWND h = owner_of(c);
    switch (index) {
    case CPS_COMPLETE:
        if (c->comp.empty()) return FALSE;
        c->result = c->comp; c->comp.clear(); c->cursor = 0;
        composition_changed(h, c, true);
        break;
    case CPS_CANCEL:
        if (c->comp.empty()) return FALSE;
        c->comp.clear(); c->cursor = 0;
        composition_changed(h, c, false);
        break;
    case CPS_CONVERT: case CPS_REVERT: return FALSE;   /* the input method converts, not the program */
    default: return FALSE;
    }
    if (h) {   /* the input method starts over too */
        tt_window *top = tt_window_get(api<HWND (WINAPI *)(HWND, UINT)>("user32", "GetAncestor")(h, 2));
        if (top) { tt_wl_text_input_enable(top->wl, false); tt_wl_text_input_enable(top->wl, c->open); }
    }
    return TRUE;
}
static WINAPI BOOL tt_ImmSetCompositionWindow(void *himc, const COMPOSITIONFORM_ *cf)
{
    imc *c = ctx_of(himc);
    if (!c || !cf) { tt_set_last_error(87); return FALSE; }
    c->cf = *cf;
    HWND h = owner_of(c);
    if (h) { send(h, WM_IME_NOTIFY, IMN_SETCOMPOSITIONWINDOW, 0); report_cursor(h); }
    return TRUE;
}
static WINAPI BOOL tt_ImmGetCompositionWindow(void *himc, COMPOSITIONFORM_ *cf) { imc *c = ctx_of(himc); if (!c || !cf) return FALSE; *cf = c->cf; return TRUE; }
static WINAPI BOOL tt_ImmSetCandidateWindow(void *himc, const CANDIDATEFORM_ *cand)
{
    imc *c = ctx_of(himc);
    if (!c || !cand || cand->dwIndex > 3) { tt_set_last_error(87); return FALSE; }
    c->cand[cand->dwIndex] = *cand;
    HWND h = owner_of(c);
    if (h) { send(h, WM_IME_NOTIFY, IMN_SETCANDIDATEPOS, (LPARAM)(1u << cand->dwIndex)); report_cursor(h); }
    return TRUE;
}
static WINAPI BOOL tt_ImmGetCandidateWindow(void *himc, DWORD index, CANDIDATEFORM_ *cand)
{
    imc *c = ctx_of(himc);
    if (!c || !cand || index > 3 || !c->cand[index].dwStyle) return FALSE;
    *cand = c->cand[index];
    return TRUE;
}
/* The candidate lists of a context. The compositor's input method draws its own candidate popup and
 * text-input-v3 does not hand the candidates to clients, so a Titania input context holds none: 0 (no list
 * at that index, as Windows returns for an index >= the context's list count) for every context, and the
 * buffer stays untouched. An invalid context is 0 as well (seen missing in a real game, topic 231). */
static DWORD candidate_list(void *himc, DWORD index, void *buf, DWORD len) { (void)himc; (void)index; (void)buf; (void)len; return 0; }
static WINAPI DWORD tt_ImmGetCandidateListW(void *himc, DWORD index, void *buf, DWORD len) { return candidate_list(himc, index, buf, len); }
static WINAPI DWORD tt_ImmGetCandidateListA(void *himc, DWORD index, void *buf, DWORD len) { return candidate_list(himc, index, buf, len); }
/* the thread's hidden IME window */
static WINAPI HWND tt_ImmGetDefaultIMEWnd(HWND h)
{
    tt_window *w = h ? tt_window_get(h) : nullptr;
    if (h && !w) return nullptr;
    DWORD tid = current_tid();
    {
        tt::ScopedLock l(imm_lock);
        auto it = ime_windows.find(tid);
        if (it != ime_windows.end() && tt_window_get(it->second)) return it->second;
    }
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
static WINAPI UINT tt_ImmGetIMEFileNameW(void *hkl, WCHAR *buf, UINT n) { (void)hkl; if (buf && n) buf[0] = 0; return 0; }
static WINAPI UINT tt_ImmGetIMEFileNameA(void *hkl, char *buf, UINT n) { (void)hkl; if (buf && n) buf[0] = 0; return 0; }
static WINAPI DWORD tt_ImmGetProperty(void *hkl, DWORD index)
{
    (void)hkl;
    switch (index) {
    case 4 /* IGP_PROPERTY */: return 0x00010000 /* IME_PROP_UNICODE */ | 0x00020000 /* IME_PROP_COMPLETE_ON_UNSELECT */;
    case 0x14 /* IGP_SETCOMPSTR */: return 1 /* SCS_CAP_COMPSTR */;
    default: return 0;
    }
}
/* the test hook: text-input events without an input method (TITANIA_TEST_HOOKS=1 only) */
static WINAPI BOOL tt_TitaniaInjectIme(const WCHAR *preedit, int cbegin, int cend, const WCHAR *commit, unsigned del_before, unsigned del_after)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return FALSE;
    tt_imm_on_text_input((const char16_t *)preedit, cbegin, cend, (const char16_t *)commit, del_before, del_after);
    return TRUE;
}

TT_EXPORTS("imm32", imm32_core,
    TT_X(ImmGetContext), TT_X(ImmReleaseContext), TT_X(ImmCreateContext), TT_X(ImmDestroyContext), TT_X(ImmAssociateContext),
    TT_X(ImmAssociateContextEx), TT_X(ImmDisableIME), TT_X(ImmDisableTextFrameService), TT_X(ImmIsIME), TT_X(ImmGetOpenStatus), TT_X(ImmSetOpenStatus),
    TT_X(ImmGetConversionStatus), TT_X(ImmSetConversionStatus), TT_X(ImmGetCompositionStringW), TT_X(ImmGetCompositionStringA),
    TT_X(ImmSetCompositionStringW), TT_X(ImmSetCompositionStringA), TT_X(ImmNotifyIME), TT_X(ImmSetCompositionWindow),
    TT_X(ImmGetCompositionWindow), TT_X(ImmSetCandidateWindow), TT_X(ImmGetCandidateWindow), TT_X(ImmGetCandidateListW), TT_X(ImmGetCandidateListA), TT_X(ImmGetDefaultIMEWnd),
    TT_X(ImmGetIMEFileNameW), TT_X(ImmGetIMEFileNameA), TT_X(ImmGetProperty), TT_X(TitaniaInjectIme))
