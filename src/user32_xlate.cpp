/* user32_xlate.cpp: A/W message translation, window procedures, SendMessage to other threads (split from user32.cpp) */
#include "user32_internal.h"
#include "module_lookup.h"
#include "util/code_ptr.h"
#include "util/counting_bloom.h"
#include "util/fiber_tls.h"
#include "util/guest_copy.h"
#include "util/nosuspend.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include <unordered_map>
#include <vector>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

#define XLATE_CACHED_BUILTIN_(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

/* ------------------------------------------------------------------ A/W message translation */
/* Windows translates the parameters of character and text messages whenever the API that hands a message
 * over (SendMessageA/W & co., DispatchMessageA/W, CallWindowProcA/W, CreateWindowExA/W) and the procedure
 * that gets it are not of the same kind (Wine: winproc.c WINPROC_CallProcAtoW / WtoA, message.c
 * map_wparam_AtoW / WtoA). Posted characters are queued in UTF-16; GetMessageA/PeekMessageA give them in
 * the ANSI code page, a double-byte character as two WM_CHARs. Same kinds, and every other message, go
 * through untouched (the fast path is one bit test). A UTF-8 ANSI code page keeps characters as UTF-16
 * codes (topic 67), text is still converted. The procedure's kind: the API that installed it
 * (w->proc_unicode); Titania's own control procedures take characters as UTF-16 whatever their kind,
 * text in the kind of the window (w->unicode, which their code reads). */
static __thread uint8_t map_lead[MAP_N];      /* per path: a DBCS lead byte waiting for its trail byte */
__thread MSG tt_user32::get_trail;            /* GetMessageA/PeekMessageA: the trail byte of a double-byte WM_CHAR (message 0: none) */
bool tt_user32::value_char_msg(UINT m) { return is_char_msg(m) || m == 0x0286 || m == 0x002F || m == 0x0120 || m == 0x00CC; }
/* does procedure p of kind `unicode` take message m in UTF-16 when it runs for window w (may be NULL)?
 * An application procedure: its kind. Titania's own: the A/W default procedures take their own kind;
 * the control procedures take characters as UTF-16 and text in the window's kind (w->unicode, which
 * their code reads), whatever kind a caller takes them to be (review 99 M3: a raw control procedure
 * from GetClassLongPtr/GetClassInfo, or one set back by SetWindowLongPtrA, got text of the caller's
 * kind; DefDlgProcA/DefMDIChildProcA as class procedures got UTF-16 characters for ANSI code) */
static const void *defproc_targets[2][4];   /* [0] ANSI, [1] Wide: DefWindowProc, DefDlgProc, DefMDIChildProc, DefFrameProc */
static int defproc_targets_state;
static pthread_mutex_t defprocs_lock = PTHREAD_MUTEX_INITIALIZER;
static const char *const pe_defproc_names[4] = { "NtdllDefWindowProc_A", "NtdllDefWindowProc_W", "NtdllDialogWndProc_A", "NtdllDialogWndProc_W" };
static WNDPROC pe_defproc_cache[4];
/* Return the PE-facing in-image thunk (GetProcAddress(user32.dll, "DefWindowProcA") is the same address) for a default
 * window/dialog procedure, falling back to the host ELF pointer. Asked of ntdll, where user32's forwarders lead: a forwarder
 * takes tt_loader_lock, and the first RegisterClass is here inside a pthread_once (LLK-1: a DllMain that asked for a class
 * waited for that once, which waited for the DllMain). */
WNDPROC tt_user32::pe_defproc(int id, WNDPROC fallback)
{
    WNDPROC cached = __atomic_load_n(&pe_defproc_cache[id], __ATOMIC_ACQUIRE);
    if (cached) return cached;
    /* Builtin ntdll.dll is never unloaded; resolve outside ModListRead since tt_get_proc_address may take locks. */
    tt_module *nt = tt::with_module_by_name("ntdll.dll", [](tt_module *m) { return m && m->builtin ? m : nullptr; });
    if (nt) {
        if (void *fn = tt_get_proc_address(nt, pe_defproc_names[id], 0)) {
            __atomic_store_n(&pe_defproc_cache[id], (WNDPROC)fn, __ATOMIC_RELEASE);
            return (WNDPROC)fn;
        }
    }
    return fallback;
}
/* host_proc_out's answers, remembered: programs call GetWindowLongPtr(GWLP_WNDPROC) often, and builtin images are never
 * unmapped. Open addressing, exact: a slot is claimed once for one host procedure (host written before thunk) and
 * never changes, so readers need no lock; a procedure whose home slot is taken lives in the next free one. */
enum { OUT_SLOTS = 256 };   /* a power of two, several times the TT_IMAGE_PROCS in the tree; full: looked up every time */
static struct { const void *host, *thunk; } out_cache[OUT_SLOTS];
static inline unsigned out_home(const void *p) { return (unsigned)((uintptr_t)p >> 4) & (OUT_SLOTS - 1); }
static void out_remember(const void *p, const void *t)
{
    for (unsigned n = 0, i = out_home(p); n < OUT_SLOTS; n++, i = (i + 1) & (OUT_SLOTS - 1)) {
        const void *none = nullptr;
        if (__atomic_compare_exchange_n(&out_cache[i].host, &none, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) || none == p) {
            __atomic_store_n(&out_cache[i].thunk, t, __ATOMIC_RELEASE);   /* a racing thread stores the same thunk */
            return;
        }
    }
}
/* TITANIA_DEBUG: a procedure of Titania's that a program is about to read as a host address (VirtualQuery: MEM_FREE),
 * once each. It lacks a TT_IMAGE_PROCS line, or its DLL is not loaded (docs/arch/loader.md). */
static __attribute__((noinline)) void trace_host_proc(const void *p)
{
    static const void *told[32];
    for (auto &t : told) {
        const void *none = nullptr;
        if (__atomic_compare_exchange_n(&t, &none, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            tt_log("user32: window procedure %p has no thunk in a loaded builtin image (TT_IMAGE_PROCS missing?): a program reads the host address\n", p);
            return;
        }
        if (none == p) return;
    }
}
/* not remembered yet: a default procedure a runtime class was registered with (comctl32's unimplemented classes, the
 * IME window) is user32's export, a class procedure its TT_IMAGE_PROCS thunk */
extern "C" bool tt_image_proc_is_versioned(const void *fn);   /* loader.cpp */
static __attribute__((noinline)) WNDPROC host_proc_lookup(WNDPROC p)
{
    const void *const def[4] = { (const void *)tt_DefWindowProcA, (const void *)tt_DefWindowProcW, tt_defdlgproc_a, tt_defdlgproc_w };
    const void *t = nullptr;
    for (int i = 0; i < 4 && !t; i++) if ((const void *)p == def[i]) t = (const void *)tt_user32::pe_defproc(i, p);
    if (!t) t = tt_image_proc((const void *)p);
    /* Versioned comctl32 procs depend on live ActCtx (v5 vs v6); do not freeze one version in out_cache. */
    if (t != (const void *)p && !tt_image_proc_is_versioned((const void *)p)) out_remember((const void *)p, t);
    else if (t == (const void *)p && tt_debug) trace_host_proc((const void *)p);
    return (WNDPROC)t;
}
/* Titania's procedure p (host code) as a program reads it: an address in the owning DLL's image */
__attribute__((noinline)) WNDPROC tt_user32::host_proc_out(WNDPROC p)
{
    for (unsigned n = 0, i = out_home((const void *)p); n < OUT_SLOTS; n++, i = (i + 1) & (OUT_SLOTS - 1)) {
        const void *h = __atomic_load_n(&out_cache[i].host, __ATOMIC_ACQUIRE);
        if (!h) break;
        if (h != (const void *)p) continue;
        if (const void *t = __atomic_load_n(&out_cache[i].thunk, __ATOMIC_ACQUIRE)) return (WNDPROC)t;
        break;   /* claimed, its thunk not stored yet */
    }
    return host_proc_lookup(p);
}
/* Cache the host ELF target pointers of the A/W default procedures once; tt_builtin_thunk_target()
 * unwraps any builtin DLL's in-image .text thunk (including user32 -> ntdll forwarders and
 * TITANIA_RELAY=1 trampolines) back to these exact targets on both x64 and i386. */
static __attribute__((noinline)) void defproc_targets_init(void)
{
    pthread_mutex_lock(&defprocs_lock);
    if (!__atomic_load_n(&defproc_targets_state, __ATOMIC_RELAXED)) {
        defproc_targets[0][0] = (const void *)tt_DefWindowProcA;
        defproc_targets[0][1] = tt_defdlgproc_a;
        defproc_targets[0][2] = tt_defmdichildproc_a;
        defproc_targets[0][3] = tt_builtin_thunk_target(XLATE_CACHED_BUILTIN_("user32", "DefFrameProcA"));
        defproc_targets[1][0] = (const void *)tt_DefWindowProcW;
        defproc_targets[1][1] = tt_defdlgproc_w;
        defproc_targets[1][2] = tt_defmdichildproc_w;
        defproc_targets[1][3] = tt_builtin_thunk_target(XLATE_CACHED_BUILTIN_("user32", "DefFrameProcW"));
        __atomic_store_n(&defproc_targets_state, 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&defprocs_lock);
}
extern const void *const tt_comctl32_subclass_proc;   /* comctl32.cpp: SetWindowSubclass's master procedure */
static bool is_defproc_target(const void *t, bool *is_w)
{
    if (!__atomic_load_n(&defproc_targets_state, __ATOMIC_ACQUIRE)) defproc_targets_init();
    for (int i = 0; i < 4; i++) {
        if (defproc_targets[0][i] && t == defproc_targets[0][i]) { if (is_w) *is_w = false; return true; }
        if (defproc_targets[1][i] && t == defproc_targets[1][i]) { if (is_w) *is_w = true; return true; }
    }
    return false;
}
bool tt_user32::is_defproc(const void *p, bool *is_w)
{
    return is_defproc_target(tt_builtin_thunk_target(p), is_w);
}
__attribute__((noinline)) bool tt_user32::runtime_takes_unicode(const tt_window *w, const void *p, bool unicode, UINT m)
{
    const void *t = tt_builtin_thunk_target(p);
    bool def_w = false;
    if (is_defproc_target(t, &def_w)) return def_w;
    if (!runtime_proc_elf(t)) return unicode;
    /* SetWindowSubclass's procedure is Unicode on any window (Windows installs it with SetWindowLongPtrW; SUBCLASSPROCs
     * take W messages). Bug: on an ANSI EDIT it took the window's kind, so DefSubclassProc's CallWindowProcW turned
     * the ANSI buffer of GetWindowTextA into UTF-16 and SetWindowTextA's string into "?" (UpDown buddies) */
    if (t == tt_comctl32_subclass_proc) return true;
    bool dual_w = false;
    if (dual_thunk_base((WNDPROC)t, &dual_w)) return dual_w;
    /* Only dual A/W system controls follow w->unicode; Unicode-registered runtime procs (comctl32 controls)
     * take the proc's own kind even when superclassed or installed on an ANSI window. */
    return (value_char_msg(m) && !(m == 0x00CC && w && !w->unicode && (!w->cls || !w->cls->dual))) || m == 0x0087 /* WM_GETDLGCODE: the MSG's character */ ||
           (w && w->cls ? (w->cls->dual ? w->unicode : (w->cls->system ? w->cls->unicode : (unicode || w->cls->unicode))) : unicode);
}
/* The code page of ANSI character messages is that of the thread's keyboard layout (Win11 26100: a Greek one gives 1253
 * bytes). The host's Latin layout is no such choice: Linux input methods type Japanese or Russian on it, where Windows
 * would have the language's own layout, so there the ANSI code page counts (bug: a Japanese ANSI game got '?'). */
static unsigned kbd_char_cp(void)
{
    typedef int (WINAPI *gli_t)(DWORD, DWORD, WCHAR *, int);
    static void *s_gli;
    HANDLE hkl = tt_user_thread_hkl();
    WORD lang = (WORD)(uintptr_t)hkl;
    if (!lang) return tt_acp;
    static __thread WORD cached_lang;
    static __thread unsigned cached_cp;
    auto choose = [hkl](unsigned cp) { return cp == 1252 && tt_acp != 1252 && hkl == tt_kbd_active() ? tt_acp : cp; };
    if (lang == cached_lang && cached_cp) return choose(cached_cp);
    auto gli = (gli_t)tt_cached_builtin(&s_gli, "kernel32", "GetLocaleInfoW");
    DWORD saved_err = tt_get_last_error();
    DWORD cp = 0;
    if (gli) gli((DWORD)lang, 0x20001004u /* LOCALE_RETURN_NUMBER | LOCALE_IDEFAULTANSICODEPAGE */, (WCHAR *)&cp, 2);
    tt_set_last_error(saved_err);
    cached_lang = lang;
    cached_cp = cp ? (unsigned)cp : tt_acp;
    return choose(cached_cp);
}
static bool kbd_cp_lead(unsigned cp, unsigned char b)
{
    if (cp == tt_acp) return tt_acp_lead(b);
    typedef BOOL (WINAPI *idlb_t)(UINT, BYTE);
    static void *s_idlb;
    auto idlb = (idlb_t)tt_cached_builtin(&s_idlb, "kernel32", "IsDBCSLeadByteEx");
    if (!idlb) return tt_acp_lead(b);
    DWORD saved_err = tt_get_last_error();
    BOOL r = idlb(cp, b);
    tt_set_last_error(saved_err);
    return r != 0;
}
static WCHAR acp_char(const char *b, int n)
{
    WCHAR c[2] = { 0, 0 };
    unsigned cp = kbd_char_cp();
    int r = (cp == tt_acp) ? tt_acp_to_utf16(b, n, c, 2) : tt_mb_to_utf16(cp, b, n, c, 2);
    return r >= 1 ? c[0] : 0;
}
int tt_user32::char_acp(WCHAR c, unsigned char out[2])   /* 1 or 2 bytes */
{
    char b[8];
    unsigned cp = kbd_char_cp();
    int n = (cp == tt_acp) ? tt_utf16_to_acp(&c, 1, b, (int)sizeof b) : tt_utf16_to_mb(cp, &c, 1, b, (int)sizeof b);
    if (n <= 0) { out[0] = '?'; return 1; }
    out[0] = (unsigned char)b[0]; out[1] = n > 1 ? (unsigned char)b[1] : 0;
    return n > 1 ? 2 : 1;
}
/* an ANSI character message's wParam in UTF-16 (map_wparam_AtoW). false: a WM_CHAR lead byte, kept for
 * the trail byte of the next one on the same path; nothing is delivered */
bool tt_user32::char_atow(UINT m, WPARAM *wp, int slot)
{
    if (tt_cp_is_utf8(tt_acp)) return true;
    unsigned cp = kbd_char_cp();
    char ch[2];
    unsigned char lo = (unsigned char)*wp, hi = (unsigned char)(*wp >> 8);
    WCHAR c;
    if (m == WM_CHAR) {
        if (hi) { ch[0] = (char)lo; ch[1] = (char)hi; c = acp_char(ch, 2); map_lead[slot] = 0; }   /* both bytes at once: lead in the low byte */
        else if (map_lead[slot]) { ch[0] = (char)map_lead[slot]; ch[1] = (char)lo; c = acp_char(ch, 2); map_lead[slot] = 0; }
        else if (!kbd_cp_lead(cp, lo)) { ch[0] = (char)lo; c = acp_char(ch, 1); }
        else { map_lead[slot] = lo; return false; }
        *wp = c;
        return true;
    }
    if (m == 0x0286) {   /* WM_IME_CHAR: lead byte in the high byte */
        if (hi) { ch[0] = (char)hi; ch[1] = (char)lo; c = acp_char(ch, 2); } else { ch[0] = (char)lo; c = acp_char(ch, 1); }
    } else if (hi && kbd_cp_lead(cp, lo)) { ch[0] = (char)lo; ch[1] = (char)hi; c = acp_char(ch, 2); }
    else { ch[0] = (char)lo; c = acp_char(ch, 1); }
    *wp = (*wp & ~(WPARAM)0xFFFF) | c;
    return true;
}
/* a UTF-16 character message's wParam in the ANSI code page for a procedure (not WM_CHAR: that one is
 * called once per byte) */
WPARAM tt_user32::char_wtoa(WPARAM wp)
{
    if (tt_cp_is_utf8(tt_acp)) return wp;
    unsigned char b[2];
    int n = char_acp((WCHAR)wp, b);
    return (wp & ~(WPARAM)0xFFFF) | (n == 2 ? (WPARAM)((b[0] << 8) | b[1]) : b[0]);
}
/* GetMessageA / PeekMessageA: a retrieved UTF-16 character in the ANSI code page; a double-byte WM_CHAR
 * gives its lead byte now and its trail byte on the next retrieval (when it was removed) */
void tt_user32::msg_wtoa(MSG *m, bool remove)
{
    if (!value_char_msg(m->message) || tt_cp_is_utf8(tt_acp)) return;
    unsigned char b[2];
    if (m->message == WM_CHAR && !(m->wParam >> 16)) {
        int n = char_acp((WCHAR)m->wParam, b);
        /* a double-byte layout under a single-byte ANSI code page: both bytes in one message (Win11 26100) */
        if (n == 2 && !tt_acp_dbcs()) { m->wParam = b[0] | (WPARAM)b[1] << 8; return; }
        if (n == 2 && remove) { get_trail = *m; get_trail.wParam = b[1]; }
        m->wParam = b[0];
        return;
    }
    if (m->message == 0x0286) { m->wParam = char_wtoa(m->wParam); return; }
    int n = char_acp((WCHAR)m->wParam, b);
    m->wParam = (m->wParam & ~(WPARAM)0xFFFF) | b[0] | (n == 2 ? (WPARAM)b[1] << 8 : 0);
}
/* the kept trail byte, when the call's filters let a WM_CHAR of its window through (review 99 L5: the
 * hWnd filter was ignored) */
bool tt_user32::get_trail_take(MSG *m, HWND h, UINT first, UINT last, bool remove)
{
    if (!get_trail.message || !m) return false;
    if ((first || last) && (first > WM_CHAR || last < WM_CHAR)) return false;
    if (!hwnd_matches(h, get_trail.hwnd)) return false;
    *m = get_trail;
    if (remove) get_trail.message = 0;
    return true;
}
/* LB_/CB_ string messages carry strings only for list boxes with strings (else item data) */
bool tt_user32::lb_strings(tt_window *w, UINT m)
{
    DWORD s = w ? w->style : 0;
    if (m < 0x0180) return !(s & 0x30 /* CBS_OWNERDRAWFIXED | VARIABLE */) || (s & 0x200 /* CBS_HASSTRINGS */);
    return !(s & 0x30 /* LBS_OWNERDRAWFIXED | VARIABLE */) || (s & 0x40 /* LBS_HASSTRINGS */);
}
/* whole characters of the n-character UTF-16 string s into out (cap bytes, no NUL) */
int tt_user32::w2a_cut(const WCHAR *s, int n, char *out, int cap)
{
    if (n <= 0 || cap <= 0) return 0;
    char *a = tt_w2acp(s, n);
    if (!a) return 0;
    int k = 0, len = (int)strlen(a);
    while (k < len) { int step = (int)(tt_cp_next_char(tt_acp, a + k) - (a + k)); if (step <= 0) step = 1; if (k + step > cap) break; k += step; }
    memcpy(out, a, (size_t)k); free(a);
    return k;
}
int tt_user32::a2w_cut(const char *s, int n, WCHAR *out, int cap)
{
    if (n <= 0 || cap <= 0) return 0;
    WCHAR *w = tt_acp2w(s, n);
    if (!w) return 0;
    int k = (int)tt_wcslen(w); if (k > cap) k = cap;
    memcpy(out, w, (size_t)k * 2); free(w);
    return k;
}
/* one string of a create structure in the other kind (an atom or NULL stays); resource ordinals
 * ({0xFF, lo, hi} <-> {0xFFFF, id, 0}) are handled by xl_ansi_ordinal on lpszName/mdi.title only */
void *tt_user32::xl_str(const void *s, bool to_uni)
{
    if ((uintptr_t)s < 0x10000) return nullptr;
    return to_uni ? (void *)tt_acp2w((const char *)s, -1) : (void *)tt_w2acp((const WCHAR *)s, -1);
}
/* window procedure handles: GetWindowLongPtrA/W(GWLP_WNDPROC) of a procedure of the other kind gives
 * 0xFFFF0000 | index instead of the procedure (Windows and Wine do the same), and CallWindowProcA/W
 * translate through it */
#define PROC_SLOTS 4096
static struct { WNDPROC proc; bool unicode; uint8_t gen; } proc_slot[PROC_SLOTS];
static int proc_slots, proc_next;
static pthread_mutex_t proc_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, std::vector<std::pair<WNDPROC, bool>>> subproc_map;
static tt::CountingBloom<2048> subproc_bloom;
bool tt_user32::proc_from_handle(const void *h, WNDPROC *p, bool *unicode)
{
    unsigned raw = (unsigned)((uintptr_t)h & 0xFFFFu);
    unsigned idx = raw & 0x0FFFu;
    uint8_t gen = (uint8_t)((raw >> 12) & 0xFu);
    tt::ScopedLock lk(proc_lock);
    bool ok = idx < (unsigned)proc_slots && proc_slot[idx].proc && proc_slot[idx].gen == gen;
    if (ok) { *p = proc_slot[idx].proc; *unicode = proc_slot[idx].unicode; }
    return ok;
}
namespace tt_user32 {
void proc_subclass_note(HWND h, WNDPROC p, bool unicode)
{
    if (!h || !p) return;
    tt::ScopedLock lk(proc_lock);
    auto it = subproc_map.find(h);
    bool ins = false;
    if (it == subproc_map.end()) {
        if (!tt::try_hash_insert_probe(subproc_map, sizeof(std::pair<WNDPROC, bool>))) return;
        auto r = subproc_map.emplace(h, std::vector<std::pair<WNDPROC, bool>>{});
        it = r.first;
        ins = r.second;
    }
    auto &v = it->second;
    bool dup = false;
    for (const auto &e : v) if (e.first == p && e.second == unicode) { dup = true; break; }
    if (!dup && tt::try_vec_grow(v, v.size() + 1u)) v.push_back({ p, unicode });
    if (ins) {
        if (v.empty()) subproc_map.erase(it);
        else subproc_bloom.add_locked((uintptr_t)h);
    }
}
void proc_subclass_clear(HWND h)
{
    if (!h || !subproc_bloom.may_match((uintptr_t)h)) return;
    tt::ScopedLock lk(proc_lock);
    if (subproc_map.erase(h)) subproc_bloom.remove_locked((uintptr_t)h);
}
void proc_handle_invalidate(WNDPROC p, bool unicode)
{
    tt::ScopedLock lk(proc_lock);
    bool pinned = false;
    for (const auto &kv : subproc_map) {
        for (const auto &e : kv.second) {
            if (e.first == p && e.second == unicode) { pinned = true; break; }
        }
        if (pinned) break;
    }
    if (!pinned) {
        for (int i = 0; i < proc_slots; i++) {
            if (proc_slot[i].proc == p && proc_slot[i].unicode == unicode) {
                proc_slot[i].proc = nullptr;
                proc_slot[i].gen = (uint8_t)((proc_slot[i].gen + 1u) & 0xFu);
            }
        }
    }
}
}
/* procedure p of kind `unicode` as a caller of kind want_unicode sees it */
WNDPROC tt_user32::proc_for(WNDPROC p, bool unicode, bool want_unicode, bool force_handle)
{
    /* Titania's own procedure is one image address for both kinds, never a handle: a program that asks VirtualQuery
     * about it expects a module. Deliberately not Windows to the letter: there most system classes have two
     * addresses (an A and a W procedure, each run as is), and a W-made EDIT read with the A API gives a 0xFFFFxxxx
     * handle. CallWindowProcA/W translate for the one address by the window's kind (runtime_takes_unicode). */
    if (!p) return p;
    if (is_builtin_proc((const void *)p, tt_defdlgproc_a) || is_builtin_proc((const void *)p, tt_defdlgproc_w))
        return want_unicode ? pe_defproc(PE_DEFDLG_W, (WNDPROC)tt_defdlgproc_w) : pe_defproc(PE_DEFDLG_A, (WNDPROC)tt_defdlgproc_a);
    WNDPROC out = proc_out(p);
    /* SetWindowSubclass's master proc and comctl32 v6 Unicode classes are always Unicode: A callers
     * receive a WNDPROC handle (0xFFFFxxxx) rather than the raw image thunk, matching Windows. */
    if (unicode == want_unicode || (!force_handle && out != p && (const void *)p != tt_comctl32_subclass_proc)) return out;
    tt::ScopedLock lk(proc_lock);
    int i = -1;
    for (int j = 0; j < proc_slots; j++) {
        if (proc_slot[j].proc == p && proc_slot[j].unicode == unicode) { i = j; break; }
    }
    if (i < 0) {
        for (int step = 0; step < proc_slots; step++) {
            int cand = (proc_next + step) % proc_slots;
            if (!proc_slot[cand].proc) { i = cand; proc_next = (cand + 1) % PROC_SLOTS; break; }
        }
    }
    if (i < 0) {
        if (proc_slots == PROC_SLOTS) return p;
        i = proc_slots++;
        proc_next = (i + 1) % PROC_SLOTS;
    }
    proc_slot[i].proc = p;
    proc_slot[i].unicode = unicode;
    uint8_t gen = proc_slot[i].gen;
    return (WNDPROC)(uintptr_t)(0xFFFF0000u | ((unsigned)gen << 12) | (unsigned)i);
}
/* Distinct A/W in-image procedures for dual user32 system control classes (Win11 26100, RUN17 K):
 * each address runs in its own A/W kind whichever CallWindowProc calls it, translating to/from the
 * underlying host control procedure when the window's kind differs. */
enum { DUAL_SLOTS = 16 };
static WNDPROC dual_base[DUAL_SLOTS];
static int dual_count;
static pthread_mutex_t dual_lock = PTHREAD_MUTEX_INITIALIZER;
static WINAPI __attribute__((noinline, cold)) LRESULT dual_dispatch_xlate_ms(
    tt_window *w, WNDPROC base, HWND h, UINT m, WPARAM wp, LPARAM lp, bool is_w)
{
    bool to = takes_unicode(w, (const void *)base, is_w, m);
    if (to != is_w)
        return translate(w, m, wp, lp, to, MAP_CALL, [&](UINT m2, WPARAM a, LPARAM b) {
            return call_proc_in_ctx(w, base, h, m2, a, b);
        });
    return call_proc_in_ctx(w, base, h, m, wp, lp);
}
static WINAPI __attribute__((noinline, cold)) LRESULT dual_dispatch_nowin_ms(
    WNDPROC base, HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt::AppCall app;
    return base(h, m, wp, lp);
}
static WINAPI TT_NOSP LRESULT dual_dispatch(HWND h, UINT m, WPARAM wp, LPARAM lp, unsigned slot_w)
{
    WNDPROC base = __atomic_load_n(&dual_base[slot_w >> 1], __ATOMIC_ACQUIRE);
    if (__builtin_expect(!base, 0)) return 0;
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return dual_dispatch_nowin_ms(base, h, m, wp, lp);
    if (__builtin_expect(xlate_msg(m), 0))
        return dual_dispatch_xlate_ms(w, base, h, m, wp, lp, (slot_w & 1u) != 0);
    return call_proc_in_ctx(w, base, h, m, wp, lp);
}
template <int I> static LRESULT WINAPI TT_NOSP dual_proc_a(HWND h, UINT m, WPARAM wp, LPARAM lp) { return dual_dispatch(h, m, wp, lp, (unsigned)(I << 1)); }
template <int I> static LRESULT WINAPI TT_NOSP dual_proc_w(HWND h, UINT m, WPARAM wp, LPARAM lp) { return dual_dispatch(h, m, wp, lp, (unsigned)((I << 1) | 1)); }
static WNDPROC const dual_a_fns[DUAL_SLOTS] = {
    dual_proc_a<0>,  dual_proc_a<1>,  dual_proc_a<2>,  dual_proc_a<3>,
    dual_proc_a<4>,  dual_proc_a<5>,  dual_proc_a<6>,  dual_proc_a<7>,
    dual_proc_a<8>,  dual_proc_a<9>,  dual_proc_a<10>, dual_proc_a<11>,
    dual_proc_a<12>, dual_proc_a<13>, dual_proc_a<14>, dual_proc_a<15>,
};
static WNDPROC const dual_w_fns[DUAL_SLOTS] = {
    dual_proc_w<0>,  dual_proc_w<1>,  dual_proc_w<2>,  dual_proc_w<3>,
    dual_proc_w<4>,  dual_proc_w<5>,  dual_proc_w<6>,  dual_proc_w<7>,
    dual_proc_w<8>,  dual_proc_w<9>,  dual_proc_w<10>, dual_proc_w<11>,
    dual_proc_w<12>, dual_proc_w<13>, dual_proc_w<14>, dual_proc_w<15>,
};
TT_IMAGE_PROCS("user32", wndproc_user32_aw,
    (void *)dual_proc_a<0>,  (void *)dual_proc_w<0>,  (void *)dual_proc_a<1>,  (void *)dual_proc_w<1>,
    (void *)dual_proc_a<2>,  (void *)dual_proc_w<2>,  (void *)dual_proc_a<3>,  (void *)dual_proc_w<3>,
    (void *)dual_proc_a<4>,  (void *)dual_proc_w<4>,  (void *)dual_proc_a<5>,  (void *)dual_proc_w<5>,
    (void *)dual_proc_a<6>,  (void *)dual_proc_w<6>,  (void *)dual_proc_a<7>,  (void *)dual_proc_w<7>,
    (void *)dual_proc_a<8>,  (void *)dual_proc_w<8>,  (void *)dual_proc_a<9>,  (void *)dual_proc_w<9>,
    (void *)dual_proc_a<10>, (void *)dual_proc_w<10>, (void *)dual_proc_a<11>, (void *)dual_proc_w<11>,
    (void *)dual_proc_a<12>, (void *)dual_proc_w<12>, (void *)dual_proc_a<13>, (void *)dual_proc_w<13>,
    (void *)dual_proc_a<14>, (void *)dual_proc_w<14>, (void *)dual_proc_a<15>, (void *)dual_proc_w<15>)
WNDPROC tt_user32::dual_thunk_base(WNDPROC p, bool *is_w)
{
    if (!p) return nullptr;
    int n = __atomic_load_n(&dual_count, __ATOMIC_ACQUIRE);
    for (int i = 0; i < n; i++) {
        if (p == dual_a_fns[i]) { if (is_w) *is_w = false; return __atomic_load_n(&dual_base[i], __ATOMIC_ACQUIRE); }
        if (p == dual_w_fns[i]) { if (is_w) *is_w = true; return __atomic_load_n(&dual_base[i], __ATOMIC_ACQUIRE); }
    }
    return nullptr;
}
WNDPROC tt_user32::dual_ctrl_proc(WNDPROC p, bool unicode)
{
    if (!p) return p;
    WNDPROC base = proc_in(p);
    if (WNDPROC b2 = dual_thunk_base(base)) base = b2;
    int n = __atomic_load_n(&dual_count, __ATOMIC_ACQUIRE);
    for (int i = 0; i < n; i++)
        if (__atomic_load_n(&dual_base[i], __ATOMIC_ACQUIRE) == base)
            return proc_out(unicode ? dual_w_fns[i] : dual_a_fns[i]);
    pthread_mutex_lock(&dual_lock);
    n = dual_count;
    int slot = -1;
    for (int i = 0; i < n; i++) if (dual_base[i] == base) { slot = i; break; }
    if (slot < 0 && n < DUAL_SLOTS) {
        slot = n;
        __atomic_store_n(&dual_base[slot], base, __ATOMIC_RELEASE);
        __atomic_store_n(&dual_count, n + 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&dual_lock);
    return slot >= 0 ? proc_out(unicode ? dual_w_fns[slot] : dual_a_fns[slot]) : proc_out(p);
}

/* calls window w's procedure with a message handed over by an API of kind from_unicode; the translation
 * is out of line so that the common case stays a bit test and a call */
__attribute__((noinline)) LRESULT tt_user32::call_wndproc_xlate(tt_window *w, WNDPROC p, UINT m, WPARAM wp, LPARAM lp, bool to, int slot)
{
    return translate(w, m, wp, lp, to, slot, [&](UINT m2, WPARAM a, LPARAM b) { return call_proc_in_ctx(w, p, w->hwnd, m2, a, b); });
}

/* sent messages are handled in the order they were sent (bug: the list was a stack, so two
 * SendNotifyMessage calls arrived reversed) */
enum { WEV_QUEUE_MAX = 1024 };
bool tt_user32::queue_sent(tt_thread *t, tt_sent *s)
{
    queue_ref ref(t);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) { if (s->kind != SENT_WAIT) sent_free_unwaited(s); return false; }   /* the thread ended (a waiting sender sees it finished and stops) */
    s->next = NULL;
    s->queued_ms = awake_ms();
    tt_sent *drop = NULL;
    msgq_lock(q);
    if (__builtin_expect(__atomic_load_n(&t->msgq, __ATOMIC_RELAXED) != q, 0)) {   /* the thread ended since the lookup: its waiting messages were given back already */
        msgq_unlock(q);
        if (s->kind != SENT_WAIT) sent_free_unwaited(s);
        return false;
    }
    if (s->kind == SENT_WINEVENT) {
        /* a window's LOCATIONCHANGEs for one hook while the hooking thread does not pump: the newest replaces the
         * one still waiting, if nothing was queued after it. A thread with WEV_QUEUE_MAX events waiting loses the
         * oldest (a hook thread that never pumps, e.g. one whose in-context hook hears other processes,
         * must not make the queue grow without end; Windows drops events for hung hook threads, too). */
        tt_sent *l = q->wev_loc;
        if (s->msg == 0x800B && l && l == q->sent_tail && l->hwnd == s->hwnd && l->w == s->w && l->l == s->l && l->cb_data == s->cb_data) {
            l->arg[1] = s->arg[1];
            msgq_unlock(q);
            sent_free_unwaited(s);
            return true;
        }
        if (q->wev_n >= WEV_QUEUE_MAX) {
            tt_sent **p = &q->sent;
            while (*p && (*p)->kind != SENT_WINEVENT) p = &(*p)->next;
            if (*p) {
                drop = *p;
                if (p == &q->sent) __atomic_store_n(&q->sent, drop->next, __ATOMIC_RELEASE);
                else *p = drop->next;
                if (q->sent_tail == drop) { q->sent_tail = NULL; for (tt_sent *x = q->sent; x; x = x->next) q->sent_tail = x; }
                if (q->wev_loc == drop) q->wev_loc = NULL;
                q->wev_n--;
            }
        }
        q->wev_n++;
        q->wev_loc = s->msg == 0x800B ? s : NULL;
    } else q->wev_loc = NULL;
    if (q->sent_tail) q->sent_tail->next = s; else __atomic_store_n(&q->sent, s, __ATOMIC_RELEASE);
    q->sent_tail = s;
    msgq_unlock(q);
    if (drop) sent_free_unwaited(drop);
    __atomic_or_fetch(&q->changed, (uint32_t)QS_SENDMESSAGE_, __ATOMIC_RELEASE);
    tt_thread_wake_msg(t);
    if (__atomic_load_n(&q->xwaiting, __ATOMIC_SEQ_CST)) {
        uint64_t one = 1;
        ssize_t k;
        do { k = write(q->xwait_fd1 - 1, &one, sizeof one); } while (k < 0 && errno == EINTR);
    }   /* it waits for another process */
    return true;
}
/* the receiving thread is hung (SMTO_ABORTIFHUNG, IsHungAppWindow) once a message sent to it has waited 5 s: how long until then at least, 0: it is */
static uint32_t hung_in_ms(tt_thread *t)
{
    queue_ref ref(t);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) return 5000;
    msgq_lock(q);
    uint64_t waited = q->sent ? awake_ms() - q->sent->queued_ms : 0;
    msgq_unlock(q);
    return waited >= 5000 ? 0 : (uint32_t)(5000 - waited);
}
bool tt_user32::thread_hung(tt_thread *t) { return !hung_in_ms(t); }
/* a SENT_WAIT handled (receiver) or given up (sender): the second one frees it. Another process's
 * message is answered right here, on the receiving thread (one thread switch less on the round trip
 * than through the connection's thread): done goes 0 -> 3 (answering: the connection thread neither
 * gives up nor closes the socket meanwhile) -> 1. */
struct LocalMarshal {
    enum Kind : uint8_t { LM_NONE = 0, LM_IN_ONLY, LM_FIXED_OUT, LM_TEXT_OUT, LM_GETSEL, LM_NCCALCSIZE };
    Kind kind = LM_NONE;
    bool ansi = false;
    WPARAM orig_w = 0;
    LPARAM orig_l = 0;
    size_t out_bytes = 0;
    void *buf = nullptr;
    void *aux = nullptr;
    ~LocalMarshal() { if (buf) tt_heap_free(buf); if (aux) tt_heap_free(aux); }
};
static inline void free_local_marshal(tt_sent *s)
{
    if (s->xkind == 1 && s->xbuf) {
        delete static_cast<LocalMarshal *>(s->xbuf);
        s->xbuf = nullptr;
        s->xkind = 0;
    }
}
static inline void free_local_sent(tt_sent *s)
{
    free_local_marshal(s);
    free(s);
}
static inline bool is_ownerdraw_no_strings(const tt_window *w, UINT m)
{
    if (!w) return false;
    bool is_cb = (m == 0x0143 || m == 0x014A || m == 0x014C || m == 0x014D || m == 0x0158);
    bool is_lb = (m == 0x0180 || m == 0x0181 || m == 0x018C || m == 0x018F || m == 0x01A2);
    if (is_cb) return (w->style & 0x0030u) && !(w->style & 0x0200u);   /* CBS_OWNERDRAW* without CBS_HASSTRINGS */
    if (is_lb) return (w->style & 0x0030u) && !(w->style & 0x0040u);   /* LBS_OWNERDRAW* without LBS_HASSTRINGS */
    return false;
}
/* Marshal same-process cross-thread SendMessageTimeout pointer buffers into heap storage owned by s so
 * timing out while WndProc is running never UAFs the sender's stack. Returns 1 marshaled, 0 unmarshaled, -1 error. */
[[gnu::noinline]] static int local_marshal_pack(const tt_window *w, UINT m, WPARAM wp, LPARAM lp, uint8_t from, tt_sent *s)
{
    auto attach = [&](LocalMarshal *lm, WPARAM nw, LPARAM nl) -> int {
        s->w = nw; s->l = nl; s->xbuf = lm; s->xkind = 1;
        return 1;
    };
    auto fail = [](DWORD err) -> int { tt_set_last_error(err); return -1; };
    auto make_lm = [&](LocalMarshal::Kind k) -> LocalMarshal * {
        auto *lm = new (std::nothrow) LocalMarshal();
        if (!lm) return nullptr;
        lm->kind = k; lm->ansi = (from == 1); lm->orig_w = wp; lm->orig_l = lp;
        return lm;
    };
    auto pack_str_in = [&]() -> int {
        if (!lp || is_ownerdraw_no_strings(w, m)) {
            auto *lm = make_lm(LocalMarshal::LM_IN_ONLY);
            return lm ? attach(lm, wp, lp) : fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        size_t len = 0;
        size_t unit = (from == 1) ? 1u : sizeof(WCHAR);
        bool ok = (from == 1) ? tt_peek_len((const char *)lp, &len) : tt_peek_len((const WCHAR *)lp, &len);
        if (!ok) return fail(ERROR_NOACCESS);
        size_t bytes = 0;
        if (!tt::checked_mul(len + 1u, unit, &bytes)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        void *buf = tt_heap_alloc(bytes, false);
        if (!buf) return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (!tt_peek_copy(buf, (const void *)lp, bytes)) { tt_heap_free(buf); return fail(ERROR_NOACCESS); }
        memset((uint8_t *)buf + len * unit, 0, unit);
        auto *lm = make_lm(LocalMarshal::LM_IN_ONLY);
        if (!lm) { tt_heap_free(buf); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        lm->buf = buf;
        return attach(lm, wp, (LPARAM)buf);
    };
    auto pack_fixed = [&](size_t sz, bool in_copy, bool out_copy) -> int {
        if (!lp) {
            auto *lm = make_lm(LocalMarshal::LM_IN_ONLY);
            return lm ? attach(lm, wp, lp) : fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        if (out_copy && !tt_mem_writable((void *)lp, sz)) return fail(ERROR_NOACCESS);
        if (in_copy && !tt_mem_readable((const void *)lp, sz)) return fail(ERROR_NOACCESS);
        void *buf = tt_heap_alloc(sz, true);
        if (!buf) return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (in_copy && !tt_peek_copy(buf, (const void *)lp, sz)) { tt_heap_free(buf); return fail(ERROR_NOACCESS); }
        auto *lm = make_lm(out_copy ? LocalMarshal::LM_FIXED_OUT : LocalMarshal::LM_IN_ONLY);
        if (!lm) { tt_heap_free(buf); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        lm->buf = buf; lm->out_bytes = out_copy ? sz : 0;
        return attach(lm, wp, (LPARAM)buf);
    };
    switch (m) {
    case 0x000C: case 0x00C2: case 0x001A: case 0x001B:
    case 0x0143: case 0x0145: case 0x014A: case 0x014C: case 0x014D: case 0x0158:
    case 0x0180: case 0x0181: case 0x018C: case 0x018D: case 0x018F: case 0x0196: case 0x01A2:
        return pack_str_in();
    case 0x000D: case 0x030C: { /* WM_GETTEXT, WM_ASKCBFORMATNAME */
        if (!lp || (int)wp <= 0) {
            auto *lm = make_lm(LocalMarshal::LM_IN_ONLY);
            return lm ? attach(lm, wp, lp) : fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        size_t unit = (from == 1) ? 1u : sizeof(WCHAR);
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)(UINT)wp, unit, &bytes)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (!tt_mem_writable((void *)lp, bytes)) return fail(ERROR_NOACCESS);
        void *buf = tt_heap_alloc(bytes, true);
        if (!buf) return fail(ERROR_NOT_ENOUGH_MEMORY);
        auto *lm = make_lm(LocalMarshal::LM_TEXT_OUT);
        if (!lm) { tt_heap_free(buf); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        lm->buf = buf; lm->out_bytes = bytes;
        return attach(lm, wp, (LPARAM)buf);
    }
    case 0x00C4: { /* EM_GETLINE */
        if (!lp) {
            auto *lm = make_lm(LocalMarshal::LM_IN_ONLY);
            return lm ? attach(lm, wp, lp) : fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        uint16_t cap = 0;
        if (!tt_peek_copy(&cap, (const void *)lp, sizeof cap)) return fail(ERROR_NOACCESS);
        size_t unit = (from == 1) ? 1u : sizeof(WCHAR);
        size_t bytes = std::max<size_t>(sizeof(uint16_t), (size_t)cap * unit);
        if (!tt_mem_writable((void *)lp, bytes)) return fail(ERROR_NOACCESS);
        void *buf = tt_heap_alloc(bytes, true);
        if (!buf) return fail(ERROR_NOT_ENOUGH_MEMORY);
        memcpy(buf, &cap, sizeof cap);
        auto *lm = make_lm(LocalMarshal::LM_FIXED_OUT);
        if (!lm) { tt_heap_free(buf); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        lm->buf = buf; lm->out_bytes = bytes;
        return attach(lm, wp, (LPARAM)buf);
    }
    case 0x004A: { /* WM_COPYDATA */
        if (!lp) {
            auto *lm = make_lm(LocalMarshal::LM_IN_ONLY);
            return lm ? attach(lm, wp, lp) : fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        struct CopyData_ { ULONG_PTR dwData; DWORD cbData; void *lpData; };
        CopyData_ cds{};
        if (!tt_peek_copy(&cds, (const void *)lp, sizeof cds)) return fail(ERROR_NOACCESS);
        void *payload = nullptr;
        if (cds.cbData && cds.lpData) {
            if (!tt_mem_readable(cds.lpData, cds.cbData)) return fail(ERROR_NOACCESS);
            payload = tt_heap_alloc(cds.cbData, false);
            if (!payload) return fail(ERROR_NOT_ENOUGH_MEMORY);
            if (!tt_peek_copy(payload, cds.lpData, cds.cbData)) { tt_heap_free(payload); return fail(ERROR_NOACCESS); }
        }
        auto *copy = (CopyData_ *)tt_heap_alloc(sizeof(CopyData_), false);
        if (!copy) { if (payload) tt_heap_free(payload); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        *copy = cds;
        copy->lpData = payload;
        auto *lm = make_lm(LocalMarshal::LM_IN_ONLY);
        if (!lm) { tt_heap_free(copy); if (payload) tt_heap_free(payload); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        lm->buf = copy; lm->aux = payload;
        return attach(lm, wp, (LPARAM)copy);
    }
    case 0x0024: return pack_fixed(40, true, true);                 /* WM_GETMINMAXINFO */
    case 0x0046: return pack_fixed(sizeof(WINDOWPOS), true, true);  /* WM_WINDOWPOSCHANGING */
    case 0x0047: return pack_fixed(sizeof(WINDOWPOS), true, false); /* WM_WINDOWPOSCHANGED */
    case 0x007C: return pack_fixed(8, true, true);                  /* WM_STYLECHANGING */
    case 0x007D: return pack_fixed(8, true, false);                 /* WM_STYLECHANGED */
    case 0x0087: return pack_fixed(sizeof(MSG), true, false);       /* WM_GETDLGCODE */
    case 0x00B2: case 0x0152: case 0x0198: return pack_fixed(16, false, true); /* EM_GETRECT, CB_GETDROPPEDCONTROLRECT, LB_GETITEMRECT */
    case 0x00B3: case 0x00B4: return pack_fixed(16, true, false);   /* EM_SETRECT(NP) */
    case 0x0214: case 0x0216: return pack_fixed(16, true, true);    /* WM_SIZING, WM_MOVING */
    case 0x00E9: return pack_fixed(28, true, false);                /* SBM_SETSCROLLINFO */
    case 0x00EA: return pack_fixed(28, true, true);                 /* SBM_GETSCROLLINFO */
    case 0x00EB: return pack_fixed(60, true, true);                 /* SBM_GETSCROLLBARINFO */
    case 0x0229: return pack_fixed(sizeof(BOOL), false, true);      /* WM_MDIGETACTIVE */
    case 0x00B0: case 0x0140: case 0x00E3: { /* EM_GETSEL, CB_GETEDITSEL, SBM_GETRANGE */
        if (!wp && !lp) {
            auto *lm = make_lm(LocalMarshal::LM_IN_ONLY);
            return lm ? attach(lm, wp, lp) : fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        if (wp && !tt_mem_writable((void *)wp, sizeof(DWORD))) return fail(ERROR_NOACCESS);
        if (lp && !tt_mem_writable((void *)lp, sizeof(DWORD))) return fail(ERROR_NOACCESS);
        auto *pair = (DWORD *)tt_heap_alloc(2 * sizeof(DWORD), true);
        if (!pair) return fail(ERROR_NOT_ENOUGH_MEMORY);
        auto *lm = make_lm(LocalMarshal::LM_GETSEL);
        if (!lm) { tt_heap_free(pair); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        lm->buf = pair;
        return attach(lm, wp ? (WPARAM)&pair[0] : 0, lp ? (LPARAM)&pair[1] : 0);
    }
    case 0x0083: { /* WM_NCCALCSIZE */
        if (!lp) {
            auto *lm = make_lm(LocalMarshal::LM_IN_ONLY);
            return lm ? attach(lm, wp, lp) : fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        if (!wp) return pack_fixed(16, true, true);
        struct NcCalc_ { RECT rgrc[3]; WINDOWPOS *lppos; };
        if (!tt_mem_writable((void *)lp, sizeof(NcCalc_))) return fail(ERROR_NOACCESS);
        NcCalc_ nc{};
        if (!tt_peek_copy(&nc, (const void *)lp, sizeof nc)) return fail(ERROR_NOACCESS);
        WINDOWPOS *wpos = nullptr;
        if (nc.lppos) {
            if (!tt_mem_writable(nc.lppos, sizeof(WINDOWPOS))) return fail(ERROR_NOACCESS);
            wpos = (WINDOWPOS *)tt_heap_alloc(sizeof(WINDOWPOS), false);
            if (!wpos) return fail(ERROR_NOT_ENOUGH_MEMORY);
            if (!tt_peek_copy(wpos, nc.lppos, sizeof(WINDOWPOS))) { tt_heap_free(wpos); return fail(ERROR_NOACCESS); }
        }
        auto *copy = (NcCalc_ *)tt_heap_alloc(sizeof(NcCalc_), false);
        if (!copy) { if (wpos) tt_heap_free(wpos); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        *copy = nc; copy->lppos = wpos;
        auto *lm = make_lm(LocalMarshal::LM_NCCALCSIZE);
        if (!lm) { tt_heap_free(copy); if (wpos) tt_heap_free(wpos); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        lm->buf = copy; lm->aux = wpos;
        return attach(lm, wp, (LPARAM)copy);
    }
    case 0x0219: { /* WM_DEVICECHANGE */
        if (!(wp & 0x8000u) || !lp) {
            auto *lm = make_lm(LocalMarshal::LM_IN_ONLY);
            return lm ? attach(lm, wp, lp) : fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        DWORD dsz = 0;
        if (!tt_peek_copy(&dsz, (const void *)lp, sizeof dsz)) return fail(ERROR_NOACCESS);
        if (dsz < sizeof(DWORD)) return fail(ERROR_INVALID_PARAMETER);
        if (!tt_mem_readable((const void *)lp, dsz)) return fail(ERROR_NOACCESS);
        void *buf = tt_heap_alloc(dsz, false);
        if (!buf) return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (!tt_peek_copy(buf, (const void *)lp, dsz)) { tt_heap_free(buf); return fail(ERROR_NOACCESS); }
        auto *lm = make_lm(LocalMarshal::LM_IN_ONLY);
        if (!lm) { tt_heap_free(buf); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        lm->buf = buf;
        return attach(lm, wp, (LPARAM)buf);
    }
    case 0x00CB: case 0x0192: case 0x0191: { /* EM_SETTABSTOPS, LB_SETTABSTOPS, LB_GETSELITEMS */
        if (!wp || !lp) {
            auto *lm = make_lm(LocalMarshal::LM_IN_ONLY);
            return lm ? attach(lm, wp, lp) : fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)(UINT)wp, sizeof(DWORD), &bytes)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        bool is_out = (m == 0x0191);
        return pack_fixed(bytes, !is_out, is_out);
    }
    default:
        return 0;
    }
}
[[gnu::noinline]] static void local_marshal_unpack(LocalMarshal *lm, LRESULT res)
{
    if (!lm) return;
    switch (lm->kind) {
    case LocalMarshal::LM_FIXED_OUT:
        if (lm->orig_l && lm->buf && lm->out_bytes)
            tt_poke_copy((void *)lm->orig_l, lm->buf, lm->out_bytes);
        break;
    case LocalMarshal::LM_TEXT_OUT:
        if (lm->orig_l && lm->buf && lm->out_bytes) {
            size_t unit = lm->ansi ? 1u : sizeof(WCHAR);
            size_t copy_n = lm->out_bytes;
            if (res >= 0) {
                size_t want = 0;
                if (tt::checked_mul((size_t)res + 1u, unit, &want) && want < copy_n) copy_n = want;
            }
            tt_poke_copy((void *)lm->orig_l, lm->buf, copy_n);
        }
        break;
    case LocalMarshal::LM_GETSEL:
        if (lm->buf) {
            const DWORD *pair = (const DWORD *)lm->buf;
            if (lm->orig_w) tt_poke_copy((void *)lm->orig_w, &pair[0], sizeof(DWORD));
            if (lm->orig_l) tt_poke_copy((void *)lm->orig_l, &pair[1], sizeof(DWORD));
        }
        break;
    case LocalMarshal::LM_NCCALCSIZE:
        if (lm->orig_l && lm->buf) {
            struct NcCalc_ { RECT rgrc[3]; WINDOWPOS *lppos; };
            const auto *copy = (const NcCalc_ *)lm->buf;
            tt_poke_copy((void *)lm->orig_l, copy->rgrc, sizeof(copy->rgrc));
            NcCalc_ orig{};
            if (lm->aux && tt_peek_copy(&orig, (const void *)lm->orig_l, sizeof orig) && orig.lppos)
                tt_poke_copy(orig.lppos, lm->aux, sizeof(WINDOWPOS));
        }
        break;
    default:
        break;
    }
}

static tt_sent *sent_finish_nofree(tt_sent *s)
{
    int z = 0;
    if (!s->sender && s->xsock) {
        if (!__atomic_compare_exchange_n(&s->done, &z, 3, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return nullptr;   /* abandoned; receiver's sent_xunref() drops its ref when WndProc finishes */
        xm_answer(s);
        __atomic_store_n(&s->done, 1, __ATOMIC_RELEASE);
        tt_futex_wake((uint32_t *)&s->done, 1);
        return nullptr;
    }
    tt_thread *snd = s->sender;   /* snapshot before CAS: waking sender frees s as soon as done == 1 */
    if (__atomic_load_n(&s->done, __ATOMIC_ACQUIRE) == 5) z = 5;   /* claimed by this thread: the sender cannot change 5 */
    if (__atomic_compare_exchange_n(&s->done, &z, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        if (snd) tt_thread_wake(snd);
        else tt_futex_wake((uint32_t *)&s->done, 1);   /* another process's: its connection thread waits on done */
        return nullptr;
    }
    return s;   /* abandoned: caller frees s outside NoSuspend */
}
/* a handle is its low 32 bits, whatever a 64-bit program keeps above them */
static inline bool same_hwnd(HWND a, HWND b) { return (uint32_t)(uintptr_t)a == (uint32_t)(uintptr_t)b; }
/* s will never be answered (its window or the receiving thread went): whoever waits for it hears that now. s is off the queue.
 * Returns true if the caller must release s outside NoSuspend via sent_drop_free_one(). */
static bool sent_drop_nofree(tt_sent *s)
{
    if (s->kind != SENT_WAIT) return true;
    int z = 0;
    tt_thread *snd = s->sender;   /* (read first: once it says 4, the waiter may free s) */
    if (!snd && s->xsock) {
        if (__atomic_compare_exchange_n(&s->done, &z, 3, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            xm_answer(s, ERROR_INVALID_WINDOW_HANDLE);
            __atomic_store_n(&s->done, 1, __ATOMIC_RELEASE);
            tt_futex_wake((uint32_t *)&s->done, 1);
        }
        return true;
    }
    while (z != 2 && !__atomic_compare_exchange_n(&s->done, &z, 4, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { }
    if (z == 2) return true;   /* abandoned */
    if (snd) tt_thread_wake(snd);
    else tt_futex_wake((uint32_t *)&s->done, 1);   /* (a futex wake on freed memory wakes nobody) */
    return false;
}
static void sent_drop_free_one(tt_sent *s)
{
    if (s->kind != SENT_WAIT) sent_free_unwaited(s);
    else if (!s->sender && s->xsock) sent_xunref(s);
    else free_local_sent(s);
}
/* The messages in q that somebody waits for are never answered: those to the window h, which is destroyed, or all (NULL: the thread
 * ended). The waiters sleep without a time limit, so the end of the window or thread has to tell them; the mark of that end is set
 * before this is called, and a sender looks at it after it queued. */
void tt_user32::sent_drop_waiting(struct tt_msgq *q, HWND h)
{
    if (!__atomic_load_n(&q->sent, __ATOMIC_SEQ_CST)) return;
    tt_sent *gone = NULL, **end = &gone, *last = NULL, *to_free = NULL;
    {
        tt::NoSuspend whole;   /* terminated in here, the thread would leave the others waiting */
        msgq_lock(q);
        for (tt_sent **p = &q->sent; tt_sent *s = *p; ) {
            if (s->kind != SENT_WAIT || (h && !same_hwnd(s->hwnd, h))) { last = s; p = &s->next; continue; }
            __atomic_store_n(p, s->next, __ATOMIC_RELEASE);
            s->next = NULL; *end = s; end = &s->next;
        }
        q->sent_tail = last;
        msgq_unlock(q);
        while (tt_sent *s = gone) {
            gone = s->next;
            if (sent_drop_nofree(s)) { s->next = to_free; to_free = s; }
        }
    }
    while (tt_sent *s = to_free) { to_free = s->next; sent_drop_free_one(s); }
}
/* false: it was handled meanwhile (the result is valid; the caller frees it), or the receiver claimed a pointer message (5) */
bool tt_user32::sent_abandon(tt_sent *s)
{
    int z = 0;
    return __atomic_compare_exchange_n(&s->done, &z, 2, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}
/* a longjmp out of a message this thread handled while it waited for the answer to s */
static void send_unwound(void *p)
{
    tt_sent *s = (tt_sent *)p;
    if (tt_thread *me = tt_current(); __atomic_load_n(&me->msg_waiting, __ATOMIC_RELAXED)) __atomic_sub_fetch(&me->msg_waiting, 1, __ATOMIC_RELEASE);
    int z = 5;
    if (!sent_abandon(s) && !__atomic_compare_exchange_n(&s->done, &z, 2, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) free_local_sent(s);   /* else the receiver frees it */
}
/* the window procedure of the calling thread's window; from as below but not 0, 3: a builtin control (user mode, no translation) */
static inline LRESULT send_call(tt_window *w, UINT m, WPARAM wp, LPARAM lp, uint8_t from)
{
    if (__builtin_expect(from == 3 || sent_hooked(), 0)) return from == 3 ? call_wndproc_user(w, m, wp, lp) : call_wndproc_hooked(w, m, wp, lp, from, MAP_SEND, true);
    return call_wndproc_from_nohook(w, m, wp, lp, from == 2, MAP_SEND);
}
LRESULT tt_user32::send_same_thread(tt_window *w, UINT m, WPARAM wp, LPARAM lp, uint8_t from)
{
    if (!(cur_input_src_device | cur_input_src_origin)) return send_call(w, m, wp, lp, from);
    input_src_scope scope(0);
    return send_call(w, m, wp, lp, from);
}
static __thread tt_sent *sent_free_head;
static __thread uint8_t sent_free_n;
static inline tt_sent *sent_alloc(void)
{
    if (tt_sent *s = sent_free_head) {
        sent_free_head = s->next;
        sent_free_n--;
        memset(s, 0, sizeof *s);
        return s;
    }
    return (tt_sent *)calloc(1, sizeof(tt_sent));
}
static inline void sent_recycle(tt_sent *s)
{
    free_local_marshal(s);
    if (sent_free_n < 4) {
        s->next = sent_free_head;
        sent_free_head = s;
        sent_free_n++;
    } else free(s);
}
/* SendMessage(Timeout). from: 0 Titania's own callers (no translation; Windows' kernel sends these), 1 an A function, 2 a W function
 * (A/W translation for the receiving procedure, on the receiver's thread). Another thread's window: the
 * message is queued to the owner and the sender waits, handling the messages sent to itself meanwhile
 * (Windows: two threads that send to each other do not deadlock; bug: the wait only slept). false:
 * timeout (ERROR_TIMEOUT), hung receiver, or the window or its thread went away. */
bool tt_user32::send_message_ex(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from, UINT flags, UINT timeout, LRESULT *res)
{
    *res = 0;
    tt_window *w = tt_window_get(h);
    if (!w) {
        if (h == tt_GetDesktopWindow()) {
            if (m == WM_NCHITTEST) *res = 1 /* HTCLIENT */;
            else if (m == WM_ERASEBKGND) *res = 1;
            return true;
        }
        if (tt_xwin_owner(h, NULL)) return xproc_send(h, m, wp, lp, from, flags, timeout, res);
        if (from) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return false;
    }
    tt_thread *me = tt_ensure_thread();
    if (!w->thread || w->thread == me) {
        if (from) *res = send_same_thread(w, m, wp, lp, from);
        else { input_src_scope scope(0); *res = call_wndproc(w, m, wp, lp); }
        return true;
    }
    if ((flags & SMTO_ABORTIFHUNG_) && thread_hung(w->thread)) { tt_set_last_error(1460 /* ERROR_TIMEOUT */); return false; }
    tt_sent *s = sent_alloc();
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    s->hwnd = h; s->msg = m; s->w = wp; s->l = lp; s->sender = me; s->kind = SENT_WAIT; s->from = from;
    if (timeout != XM_NO_TIMEOUT && pointer_message(m, wp, lp)) {
        if (local_marshal_pack(w, m, wp, lp, from, s) < 0) { sent_recycle(s); return false; }
    }
    tt_thread *const receiver = w->thread;
    if (!queue_sent(receiver, s)) { sent_recycle(s); tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
    uint64_t start = timeout != XM_NO_TIMEOUT ? awake_ms() : 0;
    int gave_up = 0;   /* abandoned (the receiver frees s): 1 timeout, 2 the receiver went away */
    int late = 0;      /* the same, for unmarshaled pointer messages already started (done 5): wait, then fail */
    int d;
    bool pump_sent_msg = !(flags & SMTO_BLOCK_);
    if (pump_sent_msg) __atomic_add_fetch(&me->msg_waiting, 1, __ATOMIC_SEQ_CST);
    tt::UnwindUndo on_unwind(s, send_unwound);
    static __thread unsigned send_spin_misses, send_spin_skips;
    bool spun = false;
    /* Marshaled pointer messages (xkind == 1) abandon immediately on timeout without waiting for WndProc;
     * late covers only unmarshaled opaque pointer messages (done 5), where SMTO_BLOCK pumps to avoid deadlock. */
    auto give_up = [&](int why) {
        if (sent_abandon(s)) gave_up = why;
        else if (__atomic_load_n(&s->done, __ATOMIC_ACQUIRE) == 5) {
            late = why;
            if (!pump_sent_msg) { pump_sent_msg = true; __atomic_add_fetch(&me->msg_waiting, 1, __ATOMIC_SEQ_CST); }
        }
    };
    while (!(d = __atomic_load_n(&s->done, __ATOMIC_ACQUIRE)) || d == 5) {
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        struct tt_msgq *mq = pump_sent_msg ? __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE) : NULL;   /* made by whoever sends to us first */
        if (mq && mq != &dead_queue && __atomic_load_n(&mq->sent, __ATOMIC_ACQUIRE)) { process_sent(mq); continue; }
        if ((d = __atomic_load_n(&s->done, __ATOMIC_ACQUIRE)) && d != 5) break;
        /* Adaptive short spin at most once per wait: cross-thread SendMessage ping-pong avoids both
         * sender futex_wait and receiver futex_wake syscalls; long waits decay gradually and probe at 1/4 budget. */
        if (!spun && timeout != 0) {
            spun = true;
            int base = tt_wait_spin_budget();
            int spin = 0;
            if (base > 0) {
                if (send_spin_misses >= 3u) {
                    if (++send_spin_skips >= 32u) { send_spin_skips = 0; spin = (base + 3) >> 2; }
                } else {
                    send_spin_skips = 0;
                    spin = send_spin_misses == 2u ? ((base + 3) >> 2)
                         : send_spin_misses == 1u ? ((base + 1) >> 1) : base;
                }
            }
            if (spin > 0) {
                bool woke = false;
                for (int sp = 0; sp < spin; sp++) {
                    d = __atomic_load_n(&s->done, __ATOMIC_ACQUIRE);
                    if (d && d != 5) { woke = true; break; }
                    if (pump_sent_msg) {
                        mq = __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE);
                        if (mq && mq != &dead_queue && __atomic_load_n(&mq->sent, __ATOMIC_ACQUIRE)) { woke = true; break; }
                    }
                    __builtin_ia32_pause();
                }
                if (woke) {
                    if (send_spin_misses) send_spin_misses--;
                    if (d && d != 5) break;
                    continue;
                }
                if (send_spin_misses < 3u) send_spin_misses++;
            }
        }
        /* Whatever ends the wait wakes this thread (bug: it looked every 5 ms, 200 times a second): the answer, a message sent to it,
         * and the end of the window or its thread (sent_drop). Those two are looked at once more here: they may have come before
         * the message was queued. A handler that destroys its own window and goes on (WM_CLOSE, a "quit" message) still answers:
         * only a message not started yet is given up with its window (M5: the result was lost) */
        if (__atomic_load_n(&receiver->finished, __ATOMIC_ACQUIRE) || (__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE) && !late && !__atomic_load_n(&s->started, __ATOMIC_ACQUIRE))) {
            int z = 5;
            if (!late) give_up(2);
            else if (__atomic_compare_exchange_n(&s->done, &z, 2, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) gave_up = late;
            if (gave_up) break;
            continue;
        }
        uint32_t wait_ms = XM_NO_TIMEOUT;
        if (timeout != XM_NO_TIMEOUT && !late) {
            uint64_t el = awake_ms() - start;
            if (el < timeout) wait_ms = (uint32_t)(timeout - el);
            else if (!(flags & SMTO_NOTIMEOUTIFNOTHUNG_) || !(wait_ms = hung_in_ms(receiver))) {
                give_up(1);
                if (gave_up) break;
                continue;
            }
        }
        struct timespec ts, *limit = NULL;
        if (wait_ms != XM_NO_TIMEOUT) { ts = { (time_t)(wait_ms / 1000), (long)(wait_ms % 1000) * 1000000L }; limit = &ts; }
        __atomic_exchange_n(&me->wake_sleeping, 1, __ATOMIC_SEQ_CST);
        d = __atomic_load_n(&s->done, __ATOMIC_ACQUIRE);
        if ((!d || d == 5) && __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) == seq)
            tt_futex_wait(&me->wake_seq, seq, limit);
        __atomic_store_n(&me->wake_sleeping, 0, __ATOMIC_RELAXED);
    }
    if (pump_sent_msg) __atomic_sub_fetch(&me->msg_waiting, 1, __ATOMIC_RELEASE);
    if (gave_up) {   /* abandoned: the receiver frees it when (if ever) it gets to it */
        tt_set_last_error(gave_up == 1 ? 1460 /* ERROR_TIMEOUT */ : ERROR_INVALID_WINDOW_HANDLE);
        return false;
    }
    if (d == 4) {   /* its window or the receiving thread went (sent_drop) */
        sent_recycle(s);
        tt_set_last_error(late == 1 ? 1460 /* ERROR_TIMEOUT */ : ERROR_INVALID_WINDOW_HANDLE);
        return false;
    }
    *res = s->result;
    if (!late && s->xkind == 1 && s->xbuf)
        local_marshal_unpack(static_cast<LocalMarshal *>(s->xbuf), *res);
    sent_recycle(s);
    if (late) {   /* answered only after the sender had given up: the result is not returned */
        *res = 0;
        tt_set_last_error(late == 1 ? 1460 /* ERROR_TIMEOUT */ : ERROR_INVALID_WINDOW_HANDLE);
        return false;
    }
    return true;
}
namespace tt_process { extern __thread tt_thread *bound_thread; }
static WINAPI __attribute__((noinline, cold))
LRESULT send_same_thread_slow(tt_window *w, UINT m, WPARAM wp, LPARAM lp, uint8_t from)
{
    return send_same_thread(w, m, wp, lp, from);
}
static WINAPI __attribute__((noinline, cold))
LRESULT send_message_from_slow(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from)
{
    LRESULT r;
    send_message_ex(h, m, wp, lp, from, 0, XM_NO_TIMEOUT, &r);
    return r;
}
/* from: 1 or 2 */
WINAPI TT_NOSP LRESULT tt_user32::send_message_from(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from)
{
    tt_window *w = tt_window_get(h);
    tt_thread *me = tt_process::bound_thread;
    if (__builtin_expect(w != nullptr && me != nullptr && w->thread == me, 1)) {   /* fast path: same-thread non-translated unhooked */
        if (__builtin_expect((cur_input_src_device | cur_input_src_origin) || from == 3 || sent_hooked() || xlate_msg(m), 0))
            return send_same_thread_slow(w, m, wp, lp, from);
        WNDPROC p = w->proc;
        if (__builtin_expect(!p, 0)) return 0;
        return call_proc_in_ctx(w, p, w->hwnd, m, wp, lp);
    }
    /* cross-thread, foreign host thread without TEB, or another process */
    return send_message_from_slow(h, m, wp, lp, from);
}
LRESULT tt_user32::send_message(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    LRESULT r;
    send_message_ex(h, m, wp, lp, 0, 0, XM_NO_TIMEOUT, &r);
    return r;
}

enum : DWORD {
    ISMEX_NOSEND_   = 0x00000000,
    ISMEX_SEND_     = 0x00000001,
    ISMEX_NOTIFY_   = 0x00000002,
    ISMEX_CALLBACK_ = 0x00000004,
    ISMEX_REPLIED_  = 0x00000008,
};
struct tt_sent_frame {   /* on the heap: a jump nobody reports (__builtin_longjmp) must not leave the thread with a dead frame's */
    tt_sent *s;
    DWORD flags;
    bool replied;
    tt_sent_frame *prev;      /* per-fiber stack (SentFiberTls::active) */
    tt_sent *xs;              /* another process's: referenced until the handler is done */
    bool run;                 /* an operation of Titania's own (tt_sent.run): the program does not see it */
    bool in_q;                /* linked into q->active_frames (protected by msgq_lock(q)) */
    tt_msgq *q;               /* receiving queue (pinned via q->users until frame is released) */
    tt_sent_frame *q_prev;    /* doubly-linked in q->active_frames (protected by msgq_lock(q)) */
    tt_sent_frame *q_next;
};
using sent_frame = tt_sent_frame;
static inline void frame_q_link_locked(tt_msgq *q, sent_frame *f)
{
    f->q = q;
    f->in_q = true;
    f->q_prev = nullptr;
    f->q_next = q->active_frames;
    if (q->active_frames) q->active_frames->q_prev = f;
    q->active_frames = f;
    __atomic_add_fetch(&q->users, 1, __ATOMIC_SEQ_CST);
}
static inline void frame_q_unlink_locked(tt_msgq *q, sent_frame *f)
{
    if (!f->in_q) return;
    if (f->q_prev) f->q_prev->q_next = f->q_next;
    else q->active_frames = f->q_next;
    if (f->q_next) f->q_next->q_prev = f->q_prev;
    f->q_prev = f->q_next = nullptr;
    f->in_q = false;
}
struct SentFiberTls {
    sent_frame *active = nullptr;   /* the messages this fiber is handling, the innermost first */
    sent_frame *free_head = nullptr;
    uint8_t free_n = 0;
    ~SentFiberTls()
    {
        tt_sent *drop_list = nullptr, *xunref_list = nullptr;
        sent_frame *free_list = nullptr;
        {
            tt::NoSuspend whole;
            while (sent_frame *f = active) {
                active = f->prev;
                tt_msgq *q = f->q;
                tt_sent *s = nullptr, *xs = nullptr;
                if (q) {
                    msgq_lock(q);
                    frame_q_unlink_locked(q, f);
                    s = f->replied ? nullptr : f->s;
                    xs = f->replied ? f->xs : nullptr;
                    f->s = f->xs = nullptr;
                    __atomic_store_n(&f->replied, true, __ATOMIC_RELEASE);
                    f->q = nullptr;
                    msgq_unlock(q);
                    __atomic_sub_fetch(&q->users, 1, __ATOMIC_RELEASE);
                }
                if (s && sent_drop_nofree(s)) { s->next = drop_list; drop_list = s; }
                if (xs) { xs->next = xunref_list; xunref_list = xs; }
                f->prev = free_list;
                free_list = f;
            }
        }
        while (sent_frame *f = free_list) { free_list = f->prev; free(f); }
        while (tt_sent *s = drop_list) { drop_list = s->next; sent_drop_free_one(s); }
        while (tt_sent *xs = xunref_list) { xunref_list = xs->next; sent_xunref(xs); }
        while (sent_frame *f = free_head) { free_head = f->prev; free(f); }
        free_n = 0;
    }
};
static tt::FiberObj<SentFiberTls> sent_fiber_tls;
static inline sent_frame *frame_alloc(void)
{
    if (SentFiberTls *sft = sent_fiber_tls.peek(); sft && sft->free_head) {
        sent_frame *f = sft->free_head;
        sft->free_head = f->prev;
        sft->free_n--;
        return f;
    }
    return (sent_frame *)malloc(sizeof(sent_frame));
}
static inline void frame_recycle(sent_frame *f)
{
    if (SentFiberTls *sft = sent_fiber_tls.peek(); sft && sft->free_n < 4) {
        f->prev = sft->free_head;
        sft->free_head = f;
        sft->free_n++;
    } else free(f);
}
void tt_user32_sent_tls_cleanup(void)
{
    while (tt_sent *s = sent_free_head) { sent_free_head = s->next; free(s); }
    sent_free_n = 0;
    if (SentFiberTls *sft = sent_fiber_tls.peek()) {
        while (sent_frame *f = sft->free_head) { sft->free_head = f->prev; free(f); }
        sft->free_n = 0;
    }
}
static inline sent_frame *program_frame(void)
{
    const SentFiberTls *sft = sent_fiber_tls.peek();
    sent_frame *f = sft ? sft->active : nullptr;
    while (f && f->run) f = f->prev;
    return f;
}

WINAPI DWORD tt_user_in_send_message_ex(void *reserved)
{
    if (reserved != NULL) return ISMEX_NOSEND_;
    const sent_frame *f = program_frame();
    return f ? f->flags : ISMEX_NOSEND_;
}

bool tt_user_query_active_sent(MSG *out)
{
    sent_frame *f = program_frame();
    if (!f || !out) return false;
    HWND hwnd = nullptr; UINT msg = 0; WPARAM w = 0; LPARAM l = 0;
    bool ok = false;
    {
        tt::NoSuspend whole;
        tt_msgq *q = f->q;
        if (q) msgq_lock(q);
        if (!f->replied && f->s) {
            hwnd = f->s->hwnd; msg = f->s->msg; w = f->s->w; l = f->s->l;
            ok = true;
        }
        if (q) msgq_unlock(q);
    }
    if (!ok) return false;
    out->hwnd = hwnd;
    out->message = msg;
    out->wParam = w;
    out->lParam = l;
    out->time = msg_time();
    out->pt = cursor_pos_get();
    return true;
}

struct sent_deferred {
    tt_sent *queue_cb = nullptr;
    tt_sent *free_raw = nullptr;
    tt_sent *free_local = nullptr;
    tt_sent *xunref = nullptr;
    void run() const
    {
        if (queue_cb) queue_sent(queue_cb->sender, queue_cb);
        if (free_raw) sent_async_free(free_raw);
        if (free_local) free_local_sent(free_local);
        if (xunref) sent_xunref(xunref);
    }
};

WINAPI BOOL tt_user_reply_message(LRESULT r)
{
    sent_frame *f = program_frame();
    if (!f) return FALSE;
    if (__atomic_load_n(&f->replied, __ATOMIC_ACQUIRE)) return TRUE;
    sent_deferred def;
    {
        tt::NoSuspend whole;   /* terminated in between, the thread would leave the sender waiting */
        tt_msgq *q = f->q;
        tt_sent *s = nullptr;
        if (q) msgq_lock(q);
        if (!f->replied) {
            s = f->s;
            f->s = nullptr;
            __atomic_store_n(&f->replied, true, __ATOMIC_RELEASE);
            if (s && s->kind != SENT_NOTIFY) f->flags |= ISMEX_REPLIED_;
        }
        if (q) msgq_unlock(q);
        if (s) {
            if (s->kind == SENT_NOTIFY) {
                /* On Windows, ReplyMessage during SendNotifyMessage returns TRUE without setting ISMEX_REPLIED */
                def.free_raw = s;
            } else {
                s->result = r;
                if (s->kind == SENT_CALLBACK) {
                    if (s->cb) { s->kind = SENT_REPLY; def.queue_cb = s; }
                    else def.free_raw = s;
                } else {
                    def.free_local = sent_finish_nofree(s);
                }
            }
        }
    }
    def.run();
    return TRUE;
}

/* s was handled (s->result): finish under NoSuspend and collect any heap teardown into def. */
static void sent_done_nofree(tt_sent *s, sent_deferred &def)
{
    if (s->kind == SENT_NOTIFY) { def.free_raw = s; return; }
    if (s->kind == SENT_CALLBACK) {
        if (s->cb) { s->kind = SENT_REPLY; def.queue_cb = s; }
        else def.free_raw = s;
        return;
    }
    bool is_xproc = !s->sender && s->xsock != 0;
    def.free_local = sent_finish_nofree(s);
    if (is_xproc) def.xunref = s;
}
/* the procedure returned r */
static void sent_frame_done(sent_frame *f, LRESULT r)
{
    sent_deferred def;
    {
        tt::NoSuspend whole;
        if (SentFiberTls *sft = sent_fiber_tls.peek()) {
            sent_frame **p = &sft->active;
            while (*p && *p != f) p = &(*p)->prev;   /* (one that a jump left is ended with newer ones in front) */
            if (*p) *p = f->prev;
        }
        tt_msgq *q = f->q;
        tt_sent *s = nullptr, *xs = nullptr;
        bool replied = true;
        if (q) {
            msgq_lock(q);
            frame_q_unlink_locked(q, f);
            replied = f->replied;
            s = replied ? nullptr : f->s;
            xs = replied ? f->xs : nullptr;
            f->s = f->xs = nullptr;
            __atomic_store_n(&f->replied, true, __ATOMIC_RELEASE);
            f->q = nullptr;
            msgq_unlock(q);
            __atomic_sub_fetch(&q->users, 1, __ATOMIC_RELEASE);
        }
        if (!replied && s) { s->result = r; sent_done_nofree(s, def); }
        else if (xs) def.xunref = xs;
    }
    frame_recycle(f);
    def.run();
}
/* t ended (ExitThread, TerminateThread) in the messages it was handling: nobody will answer them. Called by t itself, or once t is
 * stopped for good. The frames stay: a later unwind of the thread's end may still find their entries. */
void tt_user32::sent_frames_ended(tt_thread *t)
{
    if (!t) return;
    const bool self = pthread_equal(t->pthread, pthread_self());
    if (!self && __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE) != 1) return;   /* (it could not be stopped) */
    const intptr_t there = self ? 0 : (intptr_t)t->pthread - (intptr_t)pthread_self();   /* (as tt_undo_thread_ended) */
    tt_sent *drop_list = nullptr, *xunref_list = nullptr;
    {
        tt::NoSuspend whole;
        /* Drop every unreplied sent_frame received from t's queue, even if t switched to another fiber
         * (Win11 xxxDestroyThreadInfo aborts all SMS owned by the dying thread regardless of active fiber). */
        tt_msgq *q = __atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE);
        if (q && q != &dead_queue) {
            tt_sent *pending = nullptr;
            msgq_lock(q);
            while (sent_frame *f = q->active_frames) {
                frame_q_unlink_locked(q, f);
                if (!f->replied) {
                    tt_sent *s = f->s;
                    f->s = f->xs = nullptr;
                    __atomic_store_n(&f->replied, true, __ATOMIC_RELEASE);
                    if (s) { s->next = pending; pending = s; }
                }
            }
            msgq_unlock(q);
            while (tt_sent *s = pending) {
                pending = s->next;
                if (sent_drop_nofree(s)) { s->next = drop_list; drop_list = s; }
            }
        }
        /* Also drop frames on t's currently executing fiber (replied xproc xs refs, or frames migrated from another queue). */
        const tt_fiber_tls *ft = self ? tt_cur_fiber_tls : *(tt_fiber_tls *const *)((intptr_t)&tt_cur_fiber_tls + there);
        const SentFiberTls *sft = sent_fiber_tls.peek_from(ft);
        for (sent_frame *f = sft ? sft->active : nullptr; f; f = f->prev) {
            tt_msgq *fq = f->q;
            tt_sent *s = nullptr, *xs = nullptr;
            if (fq) {
                msgq_lock(fq);
                frame_q_unlink_locked(fq, f);
                s = f->replied ? nullptr : f->s;
                xs = f->replied ? f->xs : nullptr;
                f->s = f->xs = nullptr;
                __atomic_store_n(&f->replied, true, __ATOMIC_RELEASE);
                msgq_unlock(fq);
            }
            if (s && sent_drop_nofree(s)) { s->next = drop_list; drop_list = s; }
            if (xs) { xs->next = xunref_list; xunref_list = xs; }
        }
    }
    while (tt_sent *s = drop_list) { drop_list = s->next; sent_drop_free_one(s); }
    while (tt_sent *xs = xunref_list) { xunref_list = xs->next; sent_xunref(xs); }
}
/* a message sent to the window w of the calling thread (out of line: a second UnwindUndo in process_sent's own frame takes tt_undo_grow's slow way for each message) */
static __attribute__((noinline)) LRESULT deliver_sent(tt_window *w, const tt_sent *s)
{
    input_src_scope scope(0);
    return sent_hooked() ? call_wndproc_hooked(w, s->msg, s->w, s->l, s->from, MAP_SEND, false)
         : s->from ? call_wndproc_from(w, s->msg, s->w, s->l, s->from == 2, MAP_SEND)
         : call_wndproc(w, s->msg, s->w, s->l);
}
[[gnu::noinline]] void tt_user32::process_sent(struct tt_msgq *q)
{
    /* The kernel's calls on Windows: an exception ends the process (bug: the window thread's own handler took it and the
     * sender waited for good). A longjmp out of the procedure answers 0. */
    __atomic_store_n(&q->last_pump_100ns, tt_awake_fast_100ns(), __ATOMIC_RELEASE);
    if (!__atomic_load_n(&q->sent, __ATOMIC_ACQUIRE)) return;   /* fast path: PeekMessage polls this */
    tt_undo_left();   /* drain stale guest-calling UnwindUndo entries before KernelCallback / tt::NoSuspend */
    tt::KernelCallback kernel;
    while (__atomic_load_n(&q->sent, __ATOMIC_ACQUIRE)) {
        sent_frame *frame = frame_alloc();
        SentFiberTls *sft = sent_fiber_tls.get();
        tt::NoSuspend taken;   /* until the message is in a frame: terminated in between, the thread would leave the sender waiting */
        msgq_lock(q);
        tt_sent *s = q->sent;
        if (s) {
            __atomic_store_n(&q->sent, s->next, __ATOMIC_RELEASE);
            if (!s->next) q->sent_tail = NULL;
            if (q->wev_loc == s) q->wev_loc = NULL;
            if (s->kind == SENT_WINEVENT) q->wev_n--;
        }
        if (!s) {
            msgq_unlock(q);
            taken.leave();
            if (frame) frame_recycle(frame);
            return;
        }
        if (s->kind == SENT_REPLY) {
            msgq_unlock(q);
            SENDASYNCPROC_ cb = s->cb; HWND sh = s->hwnd; UINT sm = s->msg; ULONG_PTR cd = s->cb_data; LRESULT sr = s->result;
            taken.leave();
            if (frame) frame_recycle(frame);
            sent_async_free(s);
            if (cb && tt_code_callable((const void *)cb)) {
                { tt::AppCall app; cb(sh, sm, cd, sr); }
                tt_undo_left_below();   /* drain stale entries left by cb() while preserving same-frame kernel */
            }
            continue;
        }
        if (s->kind == SENT_WINEVENT) {
            msgq_unlock(q);
            taken.leave();
            if (frame) frame_recycle(frame);
            {
                tt::UnwindUndo on_unref(s, [](void *p) { sent_free_unwaited((tt_sent *)p); });
                wev_run(s);
                on_unref.end();
            }
            sent_free_unwaited(s);
            continue;
        }   /* (its window may be gone: EVENT_OBJECT_DESTROY) */
        /* Win11: if a SendMessageTimeout sender already timed out before the receiver starts the message,
         * drop it without calling WndProc (pointer messages also claim done=5 so buffers stay alive once started). */
        if (s->kind == SENT_WAIT && s->sender) {
            if (!s->xkind && pointer_message(s->msg, s->w, s->l)) {
                int z = 0;
                if (!__atomic_compare_exchange_n(&s->done, &z, 5, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    msgq_unlock(q);
                    taken.leave();
                    if (frame) frame_recycle(frame);
                    free_local_sent(s);
                    continue;
                }
            } else if (__atomic_load_n(&s->done, __ATOMIC_ACQUIRE) == 2) {
                msgq_unlock(q);
                taken.leave();
                if (frame) frame_recycle(frame);
                free_local_sent(s);
                continue;
            }
        }
        bool is_xproc = !s->sender && s->xsock != 0;
        __atomic_store_n(&s->started, 1, __ATOMIC_RELEASE);
        DWORD ismex = s->kind == SENT_WAIT ? ISMEX_SEND_ :
                      s->kind == SENT_CALLBACK ? ISMEX_CALLBACK_ : ISMEX_NOTIFY_;
        if (!frame || !sft) {
            msgq_unlock(q);
            s->result = 0;
            sent_deferred def;
            sent_done_nofree(s, def);
            taken.leave();
            if (frame) frame_recycle(frame);
            def.run();
            continue;
        }
        *frame = { s, ismex, false, sft->active, is_xproc ? s : nullptr, s->run != NULL, false, nullptr, nullptr, nullptr };
        sft->active = frame;
        frame_q_link_locked(q, frame);
        msgq_unlock(q);
        tt_window *sw = tt_window_get(s->hwnd);
        taken.leave();
        LRESULT res = 0;   /* (no window: destroyed meanwhile) */
        {
            tt::UnwindUndo on_unwind(frame, [](void *f) { sent_frame_done((sent_frame *)f, 0); });
            if (s->run) {
                if (sw || !s->hwnd) res = s->run(s);   /* (no window: a low-level hook's call) */
            } else if (sw) res = deliver_sent(sw, s);
        }
        sent_frame_done(frame, res);
    }
}

