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
#include "tsf_ime_bridge.h"
#include "util/code_ptr.h"
#include "util/counting_bloom.h"
#include "util/acp_cut.h"
#include "util/box_vec.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/utf8_span.h"
#include "util/win_id.h"
#include "xwindow.h"
#include "util/sysv_lock.h"
#include <atomic>
#include <climits>
#include <deque>
#include <list>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <new>

extern HWND tt_user_focus_window(void);
extern bool tt_caret_info(HWND *h, RECT *r, bool *visible);
template <size_t N> struct ImmApiLit {
    char s[N];
    constexpr ImmApiLit(const char (&p)[N]) { for (size_t i = 0; i < N; i++) s[i] = p[i]; }
};
template <ImmApiLit Dll, ImmApiLit Name> static inline void *api_slot_raw()
{
    static void *slot = nullptr;
    return tt_cached_builtin(&slot, Dll.s, Name.s);
}
template <class F, ImmApiLit Dll, ImmApiLit Name> static inline F api() { return (F)api_slot_raw<Dll, Name>(); }

namespace {

enum { GCS_COMPREADSTR = 1, GCS_COMPREADATTR = 2, GCS_COMPREADCLAUSE = 4, GCS_COMPSTR = 8, GCS_COMPATTR = 0x10, GCS_COMPCLAUSE = 0x20,
       GCS_CURSORPOS = 0x80, GCS_DELTASTART = 0x100, GCS_RESULTREADSTR = 0x200, GCS_RESULTREADCLAUSE = 0x400, GCS_RESULTSTR = 0x800,
       GCS_RESULTCLAUSE = 0x1000 };
enum { ATTR_INPUT = 0, ATTR_TARGET_CONVERTED = 1, ATTR_CONVERTED = 2 };
enum { WM_IME_STARTCOMPOSITION = 0x010D, WM_IME_ENDCOMPOSITION = 0x010E, WM_IME_COMPOSITION = 0x010F, WM_IME_SETCONTEXT = 0x0281,
       WM_IME_NOTIFY = 0x0282, WM_IME_CONTROL = 0x0283, WM_IME_COMPOSITIONFULL = 0x0284, WM_IME_SELECT = 0x0285,
       WM_IME_CHAR = 0x0286, WM_IME_SYSTEM = 0x0287, WM_IME_REQUEST = 0x0288, WM_IME_KEYDOWN = 0x0290, WM_IME_KEYUP = 0x0291 };
enum { IMN_CLOSESTATUSWINDOW = 1, IMN_OPENSTATUSWINDOW = 2, IMN_CHANGECANDIDATE = 3, IMN_CLOSECANDIDATE = 4, IMN_OPENCANDIDATE = 5,
       IMN_SETCONVERSIONMODE = 6, IMN_SETSENTENCEMODE = 7, IMN_SETOPENSTATUS = 8, IMN_SETCANDIDATEPOS = 9,
       IMN_SETCOMPOSITIONFONT = 0xA, IMN_SETCOMPOSITIONWINDOW = 0xB, IMN_SETSTATUSWINDOWPOS = 0xC };
enum { IMC_SETCONVERSIONMODE = 2, IMC_SETSENTENCEMODE = 4, IMC_SETOPENSTATUS = 6, IMC_SETCANDIDATEPOS = 8,
       IMC_SETCOMPOSITIONFONT = 0xA, IMC_SETCOMPOSITIONWINDOW = 0xC, IMC_SETSTATUSWINDOWPOS = 0x10 };
enum { NI_CONTEXTUPDATED = 3, NI_COMPOSITIONSTR = 0x15, CPS_COMPLETE = 1, CPS_CONVERT = 2, CPS_REVERT = 3, CPS_CANCEL = 4 };
enum { SCS_SETSTR = 9, SCS_CHANGEATTR = 0x12, SCS_CHANGECLAUSE = 0x24 };
enum { IACE_CHILDREN = 1, IACE_DEFAULT = 0x10, IACE_IGNORENOCONTEXT = 0x20 };
enum { INIT_STATUSWNDPOS_ = 1, INIT_CONVERSION_ = 2, INIT_SENTENCE_ = 4, INIT_LOGFONT_ = 8, INIT_COMPFORM_ = 0x10, INIT_SOFTKBDPOS_ = 0x20 };
enum { IME_PROP_END_UNLOAD_ = 1u, IME_PROP_KBD_CHAR_FIRST_ = 2u, IME_PROP_IGNORE_UPKEYS_ = 4u,
       IME_PROP_AT_CARET_ = 0x00010000u, IME_PROP_UNICODE_ = 0x00080000u, IME_PROP_COMPLETE_ON_UNSELECT_ = 0x00100000u };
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

struct hkl_imc_cache {
    BOOL fOpen = FALSE;
    DWORD fdwConversion = 0;
    DWORD fdwSentence = 0;
    bool has_open = false;
    bool has_conv = false;
};
struct imc {
    uint32_t magic = IMC_MAGIC;
    uint32_t refs = 1;   /* under imm_lock (live_imcs or thread_default_imcs holds 1) */
    DWORD tid = 0;
    bool is_default = false;
    uint32_t lock_count = 0;
    bool composing = false, app_comp = false;
    bool ti_opt_in = false;   /* explicit ImmSetOpenStatus(TRUE)/Composition/Candidate/StatusWindow opt-in for Wayland text-input-v3 */
    bool used = false;   /* an Imm* call took it (Windows locked it): ImmDestroyContext then clears the last error */
    std::u16string comp, result;
    int cursor = 0, target_begin = -1, target_end = -1, delta = 0;
    UINT last_vk = 0xE5u /* VK_PROCESSKEY */;
    bool vk_pending = false;
    DWORD selected_hkl = 0;
    std::unordered_map<DWORD, hkl_imc_cache> hkl_cache;
    INPUTCONTEXT_ ic = {};
    imc *next_retired = nullptr;   /* intrusive deferred-delete list (under imm_lock, zero alloc in at_end unwind) */
    imc() {
        for (int i = 0; i < 4; i++) ic.cfCandForm[i].dwIndex = (DWORD)-1;
    }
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

struct IMEINFOEX_ {
    void *hkl;
    IMEINFO_ ImeInfo;
    WCHAR wszUIClass[16];
    DWORD fdwInitConvMode;
    BOOL fInitOpen;
    BOOL fLoadFlag;
    DWORD dwProdVersion;
    DWORD dwImeWinVersion;
    WCHAR wszImeDescription[50];
    WCHAR wszImeFile[80];
    DWORD fFlags;
};
#if TT_64
static_assert(sizeof(IMEINFOEX_) == 352, "IMEINFOEX x64 size");
#else
static_assert(sizeof(IMEINFOEX_) == 348, "IMEINFOEX i386 size");
#endif

struct IMEMENUITEMINFOW_ {
    UINT cbSize;
    UINT fType;
    UINT fState;
    UINT wID;
    HANDLE hbmpChecked;
    HANDLE hbmpUnchecked;
    DWORD dwItemData;
    WCHAR szString[80];
    HANDLE hbmpItem;
};
struct IMEMENUITEMINFOA_ {
    UINT cbSize;
    UINT fType;
    UINT fState;
    UINT wID;
    HANDLE hbmpChecked;
    HANDLE hbmpUnchecked;
    DWORD dwItemData;
    char szString[80];
    HANDLE hbmpItem;
};

struct installed_ime {
    std::u16string path;
    std::u16string filename;
    std::u16string desc;
    std::u16string ui_class;
    HINSTANCE mod = nullptr;
    IMEINFO_ info = {};
    bool info_cached = false;
    bool pinned = false;
    bool unload_pending = false;
    bool erase_on_unload = false;
    bool deferred_cleanup = false;
    int in_use = 0;
};
struct ime_wnd_state {
    HWND def_wnd = nullptr;
    HWND ui_wnd = nullptr;
    DWORD ui_hkl = 0;
    void *ui_himc = nullptr;
};
pthread_mutex_t imm_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
__attribute__((constructor)) static void imm_lock_region(void) { tt_mutex_region(&imm_lock); }

template <class C>
static bool imm_hash_insert_oom_ok(const C &c) noexcept
{
    return tt::try_hash_insert_probe(c);
}
std::unordered_map<DWORD, imc *> thread_default_imcs; /* per-thread default IMC (never destroyed by ImmDestroyContext) */
std::unordered_set<imc *> live_imcs;     /* created IMCs not yet destroyed */
std::vector<imc *> locked_imcs;          /* IMCs pinned by lock_count > 0 (vector so erase in at_end unwind never frees) */
std::unordered_map<HWND, imc *> assoc;   /* windows with another context; nullptr: no IME */
std::vector<DWORD> disabled_threads;     /* ImmDisableIME */
bool disabled_process;
bool legacy_ime_disabled;
std::unordered_set<DWORD> tsf_disabled_threads; /* ImmDisableTextFrameService */
bool tsf_disabled_process;
std::unordered_set<DWORD> registered_ime_hkls;  /* explicitly registered IME HKLs */
std::unordered_map<DWORD, installed_ime> installed_imes;
std::vector<reg_word> registered_words;
std::unordered_map<DWORD, ime_wnd_state> ime_windows;   /* ImmGetDefaultIMEWnd + UI child per thread */
std::unordered_map<DWORD, void *> active_ime_layouts; /* ImmActivateLayout per thread */
DWORD g_ctf_toolbar_state = 0;
HWND ti_wanted_top = nullptr;   /* toplevel HWND currently requesting Wayland text-input-v3 (under imm_lock) */
HWND xembed_ime_hwnd = nullptr; /* last foreign xembed child that sent enable state (under imm_lock) */
bool xembed_ime_enable = false; /* its requested text-input-v3 enable state (under imm_lock) */
std::vector<DWORD> creating_ime_tids;    /* threads currently creating an IME / IME UI window (under imm_lock; vector so erase never frees) */
std::unordered_map<HWND, BOOL> g_winnls_enabled;
std::unordered_map<HWND, BOOL> g_console_ime_active;
uint32_t g_ime_windows_live = 0;      /* atomic non-empty flag for ime_windows (under imm_lock) */
uint32_t g_imm_hwnd_state_live = 0;   /* atomic flag for assoc|g_winnls_enabled|g_console_ime_active|ti_wanted_top */
tt::CountingBloom<2048> g_imm_thr_bloom;

static inline void imm_sync_ime_windows_locked()
{
    __atomic_store_n(&g_ime_windows_live, ime_windows.empty() ? 0u : 1u, __ATOMIC_RELEASE);
}
static inline void imm_sync_hwnd_state_locked()
{
    uint32_t live = (!assoc.empty() || !g_winnls_enabled.empty() ||
                     !g_console_ime_active.empty() || ti_wanted_top != nullptr) ? 1u : 0u;
    __atomic_store_n(&g_imm_hwnd_state_live, live, __ATOMIC_RELEASE);
}
static inline bool active_ime_layout_put_locked(DWORD tid, void *hkl)
{
    auto it = active_ime_layouts.find(tid);
    if (it != active_ime_layouts.end()) {
        it->second = hkl;
        return true;
    }
    if (!tt::try_hash_insert_probe(active_ime_layouts)) return false;
    active_ime_layouts.emplace(tid, hkl);
    g_imm_thr_bloom.add_locked(tid);
    return true;
}
static inline void active_ime_layout_erase_locked(DWORD tid)
{
    if (active_ime_layouts.erase(tid)) g_imm_thr_bloom.remove_locked(tid);
}
static inline void console_ime_erase_locked(HWND h)
{
    g_console_ime_active.erase(h);
}

void destroy_imc_imccs(imc *del);
void delete_imc(imc *del);
void ensure_imc_imccs_locked(imc *p);
DWORD current_tid();
struct ImcSnap { std::vector<imc *> v; ImcSnap *next_retired = nullptr; };
struct DeferredFreeLib { HINSTANCE mod; DeferredFreeLib *next = nullptr; };
std::atomic<bool> has_deferred_imm{false};
std::atomic<bool> has_retired_imm_host{false};
imc *deferred_del_imcs_head = nullptr;
ImcSnap *deferred_del_snaps_head = nullptr;
DeferredFreeLib *deferred_free_libs_head = nullptr;
void drain_retired_imm_host(void);
TT_RETIRE_DRAIN_HOOK(imm_retire_hook, drain_retired_imm_host)

static inline bool locked_imcs_has_locked(imc *p)
{
    for (imc *x : locked_imcs) if (x == p) return true;
    return false;
}
static inline bool locked_imcs_insert_locked(imc *p)
{
    if (locked_imcs_has_locked(p)) return true;
    if (!tt::try_vec_grow(locked_imcs, locked_imcs.size() + 1u)) return false;
    locked_imcs.push_back(p);
    return true;
}
static inline bool locked_imcs_erase_locked(imc *p)
{
    for (size_t i = 0; i < locked_imcs.size(); i++) {
        if (locked_imcs[i] == p) {
            locked_imcs[i] = locked_imcs.back();
            locked_imcs.pop_back();
            return true;
        }
    }
    return false;
}
static inline bool creating_ime_tid_has_locked(DWORD tid)
{
    for (DWORD t : creating_ime_tids) if (t == tid) return true;
    return false;
}
static inline bool creating_ime_tid_push_locked(DWORD tid)
{
    if (!tt::try_vec_grow(creating_ime_tids, creating_ime_tids.size() + 1u)) return false;
    creating_ime_tids.push_back(tid);
    g_imm_thr_bloom.add_locked(tid);
    return true;
}
static inline void creating_ime_tid_erase_one_locked(DWORD tid)
{
    for (size_t i = 0; i < creating_ime_tids.size(); i++) {
        if (creating_ime_tids[i] == tid) {
            creating_ime_tids[i] = creating_ime_tids.back();
            creating_ime_tids.pop_back();
            g_imm_thr_bloom.remove_locked(tid);
            return;
        }
    }
}
static inline void creating_ime_tid_erase_all_locked(DWORD tid)
{
    for (size_t i = 0; i < creating_ime_tids.size(); ) {
        if (creating_ime_tids[i] == tid) {
            creating_ime_tids[i] = creating_ime_tids.back();
            creating_ime_tids.pop_back();
            g_imm_thr_bloom.remove_locked(tid);
        } else {
            i++;
        }
    }
}
static inline void retire_imc_locked(imc *c)
{
    c->next_retired = deferred_del_imcs_head;
    deferred_del_imcs_head = c;
    has_retired_imm_host.store(true, std::memory_order_release);
    has_deferred_imm.store(true, std::memory_order_release);
    tt_retire_drain_mark(&imm_retire_hook);
}

void imc_unref_unwind(void *p)
{
    imc *c = (imc *)p;
    if (!c) return;
    tt_mutex_lock_plain(&imm_lock);
    if (--c->refs == 0) retire_imc_locked(c);
    tt_mutex_unlock_plain(&imm_lock);
}

void drop_imc_snap_unwind(void *p)
{
    auto *s = (ImcSnap *)p;
    if (!s) return;
    tt_mutex_lock_plain(&imm_lock);
    for (imc *c : s->v) {
        if (--c->refs == 0) retire_imc_locked(c);
    }
    s->next_retired = deferred_del_snaps_head;
    deferred_del_snaps_head = s;
    has_retired_imm_host.store(true, std::memory_order_release);
    has_deferred_imm.store(true, std::memory_order_release);
    tt_retire_drain_mark(&imm_retire_hook);
    tt_mutex_unlock_plain(&imm_lock);
}
imc *default_imc_for_locked(DWORD tid)
{
    auto it = thread_default_imcs.find(tid);
    if (it != thread_default_imcs.end()) return it->second;
    if (!tt::try_hash_insert_probe(thread_default_imcs)) return nullptr;
    imc *c = new (std::nothrow) imc();
    if (!c) return nullptr;
    c->tid = tid;
    c->is_default = true;
    c->ic.fOpen = TRUE;
    c->ic.fdwConversion = 0;
    c->ic.fdwSentence = 0;
    if (!tt::try_hash_insert_probe(thread_default_imcs)) {
        delete c;
        return nullptr;
    }
    thread_default_imcs.emplace(tid, c);
    g_imm_thr_bloom.add_locked(tid);
    DWORD saved_err = tt_get_last_error();
    ensure_imc_imccs_locked(c);
    tt_set_last_error(saved_err);
    return c;
}
inline __attribute__((always_inline)) bool is_live_imc_locked(imc *c)
{
    if (!c) return false;
    if (live_imcs.count(c)) return true;
    for (auto &kv : thread_default_imcs) {
        if (kv.second == c) return true;
    }
    return false;
}

struct imc_ref {
    imc *c = nullptr;
    imc_ref() = default;
    explicit imc_ref(imc *p) : c(p) {}
    imc_ref(const imc_ref &) = delete;
    imc_ref &operator=(const imc_ref &) = delete;
    imc_ref(imc_ref &&o) noexcept : c(o.c) { o.c = nullptr; }
    imc_ref &operator=(imc_ref &&o) noexcept { if (this != &o) { reset(); c = o.c; o.c = nullptr; } return *this; }
    ~imc_ref() { reset(); }
    void reset(tt::UnwindUndo *u = nullptr)
    {
        if (!c) { if (u) u->end(); return; }
        bool retired = false;
        {
            tt::SysvScopedLock l(imm_lock);
            if (u) u->end();
            if (--c->refs == 0) {
                retire_imc_locked(c);
                retired = true;
            }
        }
        c = nullptr;
        if (retired) drain_retired_imm_host();
    }
    explicit operator bool() const { return c != nullptr; }
    imc *operator->() const { return c; }
    imc *get() const { return c; }
};

imc *ctx_of_raw(void *h, tt::UnwindUndo *u = nullptr)
{
    if (!h) return nullptr;
    imc *c = (imc *)h;
    tt::SysvScopedLock l(imm_lock);
    if (live_imcs.count(c)) {
        c->refs++;
        c->used = true;
        if (u) u->held(c);
        return c;
    }
    for (auto &kv : thread_default_imcs) {
        if (kv.second == c) {
            c->refs++;
            if (u) u->held(c);
            return c;
        }
    }
    tt_set_last_error(6 /* ERROR_INVALID_HANDLE */);
    return nullptr;
}
imc_ref ctx_of(void *h) { return imc_ref(ctx_of_raw(h)); }
DWORD current_tid() { return (DWORD)*(volatile ULONG_PTR *)(tt_teb() + TEB_ClientId + sizeof(ULONG_PTR)); }
DWORD hwnd_tid(HWND h)
{
    tt_window *w = h ? tt_window_get(h) : nullptr;
    return (w && w->thread) ? tt_win_id(w->thread->tid) : current_tid();
}
bool thread_disabled(DWORD tid)
{
    tt::SysvScopedLock l(imm_lock);
    if (disabled_process) return true;
    for (DWORD t : disabled_threads) if (t == tid) return true;
    return false;
}
/* the context a window uses: its association, else its owning thread's default IMC */
[[gnu::noinline]] imc *window_ctx_raw(HWND h, tt::UnwindUndo *u = nullptr)
{
    DWORD wtid = hwnd_tid(h);
    tt::SysvScopedLock l(imm_lock);
    auto it = assoc.find(h);
    if (it != assoc.end()) {
        imc *c = it->second;
        if (c) {
            c->refs++;
            if (u) u->held(c);
        }
        return c;
    }
    imc *def = default_imc_for_locked(wtid);
    if (def) {
        def->refs++;
        if (u) u->held(def);
    }
    return def;
}
imc_ref window_ctx(HWND h) { return imc_ref(window_ctx_raw(h)); }

struct imc_unwind_guard {
    tt::UnwindUndo undo;
    imc_ref r;
    __attribute__((always_inline)) imc_unwind_guard()
        : undo(nullptr, imc_unref_unwind, /*at_end=*/true) {}
    __attribute__((always_inline)) ~imc_unwind_guard() { r.reset(&undo); }
    void acquire_ctx(void *h) { r.c = ctx_of_raw(h, &undo); }
    void acquire_window(HWND h) { r.c = window_ctx_raw(h, &undo); }
    void adopt_locked(imc *p) { r.c = p; undo.held(p); }
    void reset() { r.reset(&undo); }
    explicit operator bool() const { return (bool)r; }
    imc *operator->() const { return r.get(); }
    imc *get() const { return r.get(); }
    imc_unwind_guard(const imc_unwind_guard &) = delete;
    imc_unwind_guard &operator=(const imc_unwind_guard &) = delete;
};
LRESULT send(HWND h, UINT m, WPARAM w, LPARAM l) { return api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">()(h, m, w, l); }
void send_notify(HWND h, UINT m, WPARAM w, LPARAM l) { api<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendNotifyMessageW">()(h, m, w, l); }
HWND focus_window() { return tt_user_focus_window(); }
/* the window a context is used by now: its ic.hWnd, else focus window if associated */
HWND owner_of(imc *c)
{
    if (!c) return nullptr;
    HWND hw = nullptr;
    { tt::SysvScopedLock l(imm_lock); hw = c->ic.hWnd; }
    if (hw && tt_window_get(hw)) return hw;
    HWND f = focus_window();
    return f && window_ctx(f).get() == c ? f : nullptr;
}
/* strict ic.hWnd for Win11 IME notifications (tests clear ctx->hWnd=0 to suppress window messages) */
HWND ic_hwnd_of(imc *c)
{
    if (!c) return nullptr;
    tt::SysvScopedLock l(imm_lock);
    return (c->ic.hWnd && tt_window_get(c->ic.hWnd)) ? c->ic.hWnd : nullptr;
}
bool active_ime_is_unicode(void *hkl = nullptr);
bool notify_active_ime(void *himc, DWORD action, DWORD index, DWORD value, BOOL *out = nullptr);
void update_ui_himc_locked(DWORD tid, void *himc);
void sync_ui_himc(DWORD tid);
void sync_ime_ui_window(DWORD tid, void *hkl);

bool try_to_acp(const WCHAR *src, size_t wlen, tt::TryBuf *out)
{
    *out = tt::TryBuf();
    if (!src || !wlen) return true;
    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    w2m_t w2m = api<w2m_t, "kernel32", "WideCharToMultiByte">();
    if (!w2m) return false;
    size_t off = 0;
    while (off < wlen) {
        size_t chunk = wlen - off;
        if (chunk > (1u << 24)) {
            chunk = (1u << 24);
            WCHAR last = 0;
            memcpy(&last, src + off + chunk - 1, sizeof(WCHAR));
            if (last >= 0xD800u && last <= 0xDBFFu) chunk--;
        }
        int n = w2m(0 /* CP_ACP */, 0, src + off, (int)chunk, nullptr, 0, nullptr, nullptr);
        if (n < 0) return false;
        if (n > 0) {
            tt::Malloc<char> tmp((char *)malloc((size_t)n));
            if (!tmp) return false;
            int w = w2m(0, 0, src + off, (int)chunk, tmp.get(), n, nullptr, nullptr);
            if (w <= 0 || !out->append(tmp.get(), (size_t)w)) return false;
        }
        off += chunk;
    }
    return true;
}
bool try_from_acp(const char *src, size_t len, tt::TryBuf *out)
{
    *out = tt::TryBuf();
    if (!src || !len) return true;
    if (len > (size_t)INT_MAX) return false;
    typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    m2w_t m2w = api<m2w_t, "kernel32", "MultiByteToWideChar">();
    if (!m2w) return false;
    int n = m2w(0, 0, src, (int)len, nullptr, 0);
    if (n <= 0) return n == 0;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes)) return false;
    tt::Malloc<WCHAR> tmp((WCHAR *)malloc(bytes));
    if (!tmp) return false;
    int w = m2w(0, 0, src, (int)len, tmp.get(), n);
    if (w <= 0) return false;
    return out->append(tmp.get(), (size_t)w * sizeof(WCHAR));
}

std::string to_acp(const std::u16string &s)
{
    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    w2m_t w2m = api<w2m_t, "kernel32", "WideCharToMultiByte">();
    int n = w2m(0 /* CP_ACP */, 0, (const WCHAR *)s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string out((size_t)(n > 0 ? n : 0), '\0');
    if (n > 0) w2m(0, 0, (const WCHAR *)s.data(), (int)s.size(), &out[0], n, nullptr, nullptr);
    return out;
}
std::u16string from_acp(const char *s, int len)
{
    if (!s || len <= 0) return {};
    typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    m2w_t m2w = api<m2w_t, "kernel32", "MultiByteToWideChar">();
    int n = m2w(0, 0, s, len, nullptr, 0);
    std::u16string out((size_t)(n > 0 ? n : 0), u'\0');
    if (n > 0) m2w(0, 0, s, len, (WCHAR *)&out[0], n);
    return out;
}
int acp_len(const std::u16string &s, int chars) { return (int)to_acp(s.substr(0, (size_t)chars)).size(); }

/* Cross-process xembed IME wire sub-opcodes and fixed-width 32<->64 payloads (XM_IME). */
enum : uint32_t { IME_XPROC_ENABLE = 1, IME_XPROC_CURSOR = 2, IME_XPROC_INPUT = 3 };
struct ime_xproc_enable_wire { uint32_t enable; };
struct ime_xproc_cursor_wire { int32_t x, y, w, h; };
struct ime_xproc_input_wire  { int32_t cbegin, cend; uint32_t del_before, del_after, pre_units, com_units; };
static_assert(sizeof(ime_xproc_enable_wire) == 4 && sizeof(ime_xproc_cursor_wire) == 16 &&
              sizeof(ime_xproc_input_wire) == 24, "fixed-width 32/64 wire layout");

/* Async dispatcher for TEB-less Wayland event thread so xembed IME forwarding never blocks Wayland. */
struct xproc_ime_job { pid_t pid; HWND h; uint32_t sub; std::vector<uint8_t> data; };
pthread_mutex_t xproc_ime_mu = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t  xproc_ime_cv = PTHREAD_COND_INITIALIZER;
std::deque<xproc_ime_job> xproc_ime_q;
bool xproc_ime_started = false;

static void *xproc_ime_worker(void *)
{
    pthread_setname_np(pthread_self(), "tt-ime-xproc");
    for (;;) {
        xproc_ime_job job{};
        pthread_mutex_lock(&xproc_ime_mu);
        while (xproc_ime_q.empty()) pthread_cond_wait(&xproc_ime_cv, &xproc_ime_mu);
        job = std::move(xproc_ime_q.front());
        xproc_ime_q.pop_front();
        pthread_mutex_unlock(&xproc_ime_mu);
        tt_xwin_send_ime(job.pid, job.h, job.sub, job.data.empty() ? nullptr : job.data.data(), job.data.size(), false);
    }
    return nullptr;
}

static void xproc_ime_dispatch(pid_t pid, HWND h, uint32_t sub, const void *data, size_t len)
{
    if (pid <= 0) return;
    if (tt_thread_has_teb()) {
        tt_xwin_send_ime(pid, h, sub, data, len, true);
        return;
    }
    pthread_mutex_lock(&xproc_ime_mu);
    if (!xproc_ime_started) {
        pthread_t th; pthread_attr_t at; pthread_attr_init(&at);
        pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&at, 256 << 10);
        if (pthread_create(&th, &at, xproc_ime_worker, nullptr) == 0) xproc_ime_started = true;
        pthread_attr_destroy(&at);
    }
    if (xproc_ime_started) {
        xproc_ime_job j;
        j.pid = pid; j.h = h; j.sub = sub;
        bool ok = true;
        if (data && len) {
            if (tt::try_vec_grow(j.data, len)) j.data.assign((const uint8_t *)data, (const uint8_t *)data + len);
            else ok = false;
        }
        if (ok && tt::try_deque_push_ok(xproc_ime_q, 128u)) {
            xproc_ime_q.push_back(std::move(j));
            pthread_cond_signal(&xproc_ime_cv);
        }
    }
    pthread_mutex_unlock(&xproc_ime_mu);
}

/* the text cursor for the compositor's candidate window: TSF GetTextExt/GetScreenExt, else
 * composition/candidate form, else caret, in the toplevel surface's coordinates */
void report_cursor(HWND h)
{
    if (!h) return;
    int sx = 0, sy = 0, width = 1, height = 16;
    RECT tsf_rc = {};
    if (tt_msctf_get_cursor_rect(h, &tsf_rc)) {
        sx = tsf_rc.left;
        sy = tsf_rc.top;
        if (tsf_rc.right > tsf_rc.left) width = tsf_rc.right - tsf_rc.left;
        if (tsf_rc.bottom > tsf_rc.top) height = tsf_rc.bottom - tsf_rc.top;
    } else {
        imc_ref c = window_ctx(h);
        POINT p = { 0, 0 };
        bool have_pos = false;
        if (c) {
            tt::SysvScopedLock l(imm_lock);
            if (c->ic.cfCandForm[0].dwIndex != (DWORD)-1 &&
                (c->ic.cfCandForm[0].dwStyle & (0x40 /* CFS_CANDIDATEPOS */ | 0x80 /* CFS_EXCLUDE */))) {
                p = c->ic.cfCandForm[0].ptCurrentPos;
                if (c->ic.cfCandForm[0].dwStyle & 0x80 /* CFS_EXCLUDE */) {
                    int rw = c->ic.cfCandForm[0].rcArea.right - c->ic.cfCandForm[0].rcArea.left;
                    int rh = c->ic.cfCandForm[0].rcArea.bottom - c->ic.cfCandForm[0].rcArea.top;
                    if (rw > 0) width = rw;
                    if (rh > 0) height = rh;
                }
                have_pos = true;
            } else if ((c->ic.fdwInit & INIT_COMPFORM_) &&
                       (c->ic.cfCompForm.dwStyle & (2 /* CFS_POINT */ | 1 /* CFS_RECT */ | 0x20 /* CFS_FORCE_POSITION */))) {
                p = c->ic.cfCompForm.ptCurrentPos;
                if (c->ic.cfCompForm.dwStyle & 1 /* CFS_RECT */) {
                    int rh = c->ic.cfCompForm.rcArea.bottom - c->ic.cfCompForm.rcArea.top;
                    if (rh > 0) height = rh;
                }
                have_pos = true;
            }
        }
        tt::GuestScratch<POINT> ps;
        if (!ps) return;
        *ps.get() = p;
        if (!have_pos) {
            HWND ch = nullptr; RECT cr = {}; bool vis = false;
            if (tt_caret_info(&ch, &cr, &vis) && ch == h) {
                ps->x = cr.left; ps->y = cr.top;
                if (cr.right > cr.left) width = cr.right - cr.left;
                if (cr.bottom > cr.top) height = cr.bottom - cr.top;
            } else {
                api<BOOL (WINAPI *)(POINT *), "user32", "GetCaretPos">()(ps.get());
            }
        }
        if (tt_window *w = tt_window_get(h)) {
            LONG ox = 0, oy = 0;
            tt_window_client_origin(w, &ox, &oy);
            if (w->exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */) {
                RECT wc = tt_rect_load(&w->client);
                sx = ox + (wc.right - wc.left) - ps->x;
            } else {
                sx = ox + ps->x;
            }
            sy = oy + ps->y;
        } else {
            api<BOOL (WINAPI *)(HWND, POINT *), "user32", "ClientToScreen">()(h, ps.get());
            sx = ps->x; sy = ps->y;
        }
    }
    if (HWND eroot = tt_user_embed_root(h)) {
        if (pid_t host = tt_xembed_host(eroot)) {
            ime_xproc_cursor_wire cw = { sx, sy, width > 0 ? width : 1, height > 0 ? height : 1 };
            xproc_ime_dispatch(host, h, IME_XPROC_CURSOR, &cw, sizeof cw);
            return;
        }
    }
    tt_window *top = tt_window_get(api<HWND (WINAPI *)(HWND, UINT), "user32", "GetAncestor">()(h, 2 /* GA_ROOT */));
    if (!top) return;
    RECT sr; tt_window_surface_rect(top, &sr);
    tt_wl_text_input_cursor(top->wl, sx - sr.left, sy - sr.top, width > 0 ? width : 1, height > 0 ? height : 1);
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
    HWND eroot = w ? tt_user_embed_root(h) : nullptr;
    pid_t ehost = eroot ? tt_xembed_host(eroot) : 0;
    HWND top_hwnd = (w && !ehost) ? api<HWND (WINAPI *)(HWND, UINT), "user32", "GetAncestor">()(h, 2 /* GA_ROOT */) : nullptr;
    tt_window *top = top_hwnd ? tt_window_get(top_hwnd) : nullptr;
    bool enable = false;
    if (w && (top || ehost)) {
        if (tt_msctf_has_focus_doc(h)) {
            enable = true;
        } else if (!thread_disabled(current_tid())) {
            imc_ref c = window_ctx(h);
            if (c) {
                bool open = false, opt_in = false;
                { tt::SysvScopedLock l(imm_lock); open = c->ic.fOpen != 0; opt_in = c->ti_opt_in; }
                if (open && (opt_in || is_text_input_class(w) || has_active_caret(h)))
                    enable = true;
            }
        }
        if (ehost) {
            ime_xproc_enable_wire ew = { enable ? 1u : 0u };
            xproc_ime_dispatch(ehost, h, IME_XPROC_ENABLE, &ew, sizeof ew);
            { tt::SysvScopedLock l(imm_lock); ti_wanted_top = enable ? eroot : nullptr; imm_sync_hwnd_state_locked(); }
            tt_set_last_error(saved_err);
            return;
        }
    } else if (h && !w) {
        if (HWND xtop = tt_xembed_focus_top(h)) {
            top_hwnd = xtop;
            top = tt_window_get(xtop);
            tt::SysvScopedLock l(imm_lock);
            enable = (xembed_ime_hwnd == h) ? xembed_ime_enable : false;
        }
    }
    { tt::SysvScopedLock l(imm_lock); ti_wanted_top = enable ? top_hwnd : nullptr; imm_sync_hwnd_state_locked(); }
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
        tt::SysvScopedLock l(imm_lock);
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
/* Convert Wayland UTF-8 byte counts (delete_surrounding_text) to exact Backspace / Delete
 * keypress counts for built-in EDIT/RichEdit controls without over-deleting CJK or splitting emoji. */
void convert_surrounding_del(HWND h, unsigned *del_before, unsigned *del_after)
{
    tt_window *w = tt_window_get(h);
    if (!w || !is_text_input_class(w)) return;
    DWORD *sel = (DWORD *)tt_heap_alloc(sizeof(DWORD) * 2, true);
    if (!sel) return;
    tt::UnwindUndo sel_guard(sel, tt_heap_free);
    send(h, 0x00B0 /* EM_GETSEL */, (WPARAM)&sel[0], (LPARAM)&sel[1]);
    size_t sel_lo = sel[0], sel_hi = sel[1];
    sel_guard.end();
    tt_heap_free(sel);

    LRESULT tlen_lr = send(h, 0x000E /* WM_GETTEXTLENGTH */, 0, 0);
    if (tlen_lr <= 0) { *del_before = 0; *del_after = 0; return; }
    size_t tlen = (size_t)tlen_lr;
    size_t wbytes = 0;
    if (!tt::checked_mul(tlen + 1u, sizeof(WCHAR), &wbytes)) return;
    WCHAR *wbuf = (WCHAR *)tt_heap_alloc(wbytes, true);
    if (!wbuf) return;
    tt::UnwindUndo txt_guard(wbuf, tt_heap_free);
    LRESULT got_lr = send(h, 0x000D /* WM_GETTEXT */, (WPARAM)(tlen + 1u), (LPARAM)wbuf);
    size_t got = (got_lr > 0 && (size_t)got_lr <= tlen) ? (size_t)got_lr : 0;
    if (sel_lo > got) sel_lo = got;
    if (sel_hi > got) sel_hi = got;
    if (sel_lo > sel_hi) std::swap(sel_lo, sel_hi);
    if (*del_before > 0) {
        size_t u16_b = 0;
        tt_utf8_bytes_before_u16((const char16_t *)wbuf, sel_lo, *del_before, &u16_b, nullptr);
        size_t keys_b = u16_b;
        for (size_t k = sel_lo - u16_b; k + 1 < sel_lo; k++) {
            if (wbuf[k] == u'\r' && wbuf[k + 1] == u'\n') { keys_b--; k++; }
        }
        *del_before = (unsigned)keys_b;
    }
    if (*del_after > 0) {
        size_t u16_a = 0;
        tt_utf8_bytes_after_u16((const char16_t *)wbuf + sel_hi, got - sel_hi, *del_after, &u16_a, nullptr);
        size_t keys_a = u16_a;
        for (size_t k = sel_hi; k + 1 < sel_hi + u16_a; k++) {
            if (wbuf[k] == u'\r' && wbuf[k + 1] == u'\n') { keys_a--; k++; }
        }
        *del_after = (unsigned)keys_a;
    }
    txt_guard.end();
    tt_heap_free(wbuf);
}

/* one text-input "done": preedit (cursor range in UTF-16 units, -1 hidden), commit, deletions */
struct ime_event { HWND target; uint64_t gen; std::u16string preedit, commit; int cbegin, cend; unsigned del_before, del_after; bool del_from_keys; };
void apply(void *p)
{
    ime_event *e = (ime_event *)p;
    HWND h = e->target;
    if (h && tt_window_get(h) && focus_window() == h && __atomic_load_n(&ime_state_gen, __ATOMIC_ACQUIRE) == e->gen) {
        /* TSF first: when the focused thread has an active TSF ITfContext with an advised
         * ITextStoreACP, deliver preedit/commit/delete to TSF without double-delivering to IMM. */
        if (!e->del_from_keys && tt_msctf_on_text_input(h, e->preedit.c_str(), e->cbegin, e->cend,
                                                        e->commit.c_str(), e->del_before, e->del_after)) {
            delete e;
            return;
        }
        /* deletions first, characters with them, and the rest of the event (commit, preedit) only
         * after the program retrieved them: a second call in the order of input runs after the posted
         * keys (bug: the Backspace's WM_CHAR came after the commit and deleted the new text; then, for a
         * program reading GCS_RESULTSTR itself, the result was sent before the posted keys arrived) */
        if (e->del_before || e->del_after) {
            /* keys and the second stage go where this event was, ahead of input queued after it */
            unsigned b = e->del_before, d = e->del_after;
            convert_surrounding_del(h, &b, &d);
            e->del_before = e->del_after = 0;
            e->del_from_keys = true;
            if ((b || d) && tt_post_ime_keys_then_call(h, b, d, apply, e)) return;
        }
        imc_unwind_guard c;
        if (!thread_disabled(current_tid())) c.acquire_window(h);
        bool open = false;
        if (c) { tt::SysvScopedLock l(imm_lock); open = c->ic.fOpen != 0; }
        if (!c || !open) {   /* no IME here: committed text arrives as characters */
            c.reset();
            for (char16_t ch : e->commit) { WCHAR wc = ch; tt_post_chars(h, 0x0102 /* WM_CHAR */, &wc, 1, 1); }   /* an ANSI window: its ANSI bytes (bug: UTF-16 codes) */
        } else {
            bool had_result = !e->commit.empty();
            {
                tt::SysvScopedLock l(imm_lock);
                if (had_result) c->result = e->commit;
                std::u16string old_comp = std::move(c->comp);
                c->comp = e->preedit;
                c->app_comp = false;
                size_t common = 0;
                while (common < old_comp.size() && common < c->comp.size() && old_comp[common] == c->comp[common]) common++;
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
    HWND target = focus_window();   /* GetFocus only reads user32's focus variable: safe on the event thread */
    if (!target) return;
    tt_window *w = tt_window_get(target);
    if (!w) {
        if (tt_xembed_owns_child(target)) {
            pid_t pid = tt_xwin_owner(target, nullptr);
            if (pid > 0) {
                std::u16string pre = preedit ? preedit : u"";
                std::u16string com = commit ? commit : u"";
                if (pre.size() <= UINT32_MAX && com.size() <= UINT32_MAX) {
                    ime_xproc_input_wire hdr = { (int32_t)cbegin, (int32_t)cend, del_before, del_after,
                                                 (uint32_t)pre.size(), (uint32_t)com.size() };
                    size_t str_bytes = 0, total = 0;
                    if (tt::checked_mul(pre.size() + com.size(), sizeof(char16_t), &str_bytes) &&
                        tt::checked_add(sizeof hdr, str_bytes, &total)) {
                        std::vector<uint8_t> pkt(total);
                        memcpy(pkt.data(), &hdr, sizeof hdr);
                        size_t off = sizeof hdr;
                        if (!pre.empty()) { memcpy(pkt.data() + off, pre.data(), pre.size() * 2); off += pre.size() * 2; }
                        if (!com.empty()) memcpy(pkt.data() + off, com.data(), com.size() * 2);
                        xproc_ime_dispatch(pid, target, IME_XPROC_INPUT, pkt.data(), pkt.size());
                    }
                }
            }
        }
        return;
    }
    if (!w->thread) return;
    uint64_t gen = __atomic_load_n(&ime_state_gen, __ATOMIC_ACQUIRE);
    ime_event *e = new (std::nothrow) ime_event{ target, gen, preedit ? preedit : u"", commit ? commit : u"", cbegin, cend, del_before, del_after, false };
    if (!e) return;
    /* in the order of input: text committed after a key that is still queued comes after that key */
    if (!tt_post_thread_call_input(w->thread, apply, e)) delete e;
}

bool tt_imm_xproc_handle(pid_t peer, HWND h, uint32_t sub, const uint8_t *data, size_t len)
{
    if (!h || peer <= 0) return false;
    if (sub == IME_XPROC_ENABLE) {
        if (len != sizeof(ime_xproc_enable_wire)) return false;
        if (tt_xwin_owner(h, nullptr) != peer) return false;
        ime_xproc_enable_wire ew{};
        memcpy(&ew, data, sizeof ew);
        bool en = ew.enable != 0;
        HWND top_hwnd = tt_xembed_focus_top(h);
        tt_window *top = top_hwnd ? tt_window_get(top_hwnd) : nullptr;
        {
            tt::SysvScopedLock l(imm_lock);
            HWND f = focus_window();
            if (!xembed_ime_hwnd || f != xembed_ime_hwnd || h == xembed_ime_hwnd) {
                xembed_ime_hwnd = h;
                xembed_ime_enable = en;
            }
            if (top && f == h) {
                ti_wanted_top = en ? top_hwnd : nullptr;
                imm_sync_hwnd_state_locked();
            } else {
                top = nullptr;
            }
        }
        if (top) tt_wl_text_input_enable(top->wl, en);
        return true;
    }
    if (sub == IME_XPROC_CURSOR) {
        if (len != sizeof(ime_xproc_cursor_wire)) return false;
        if (tt_xwin_owner(h, nullptr) != peer) return false;
        if (focus_window() != h) return false;
        HWND top_hwnd = tt_xembed_focus_top(h);
        tt_window *top = top_hwnd ? tt_window_get(top_hwnd) : nullptr;
        if (!top) return false;
        ime_xproc_cursor_wire cw{};
        memcpy(&cw, data, sizeof cw);
        RECT sr; tt_window_surface_rect(top, &sr);
        tt_wl_text_input_cursor(top->wl, cw.x - sr.left, cw.y - sr.top, cw.w > 0 ? cw.w : 1, cw.h > 0 ? cw.h : 1);
        return true;
    }
    if (sub == IME_XPROC_INPUT) {
        if (len < sizeof(ime_xproc_input_wire)) return false;
        tt_window *w = tt_window_get(h);
        if (!w || !w->thread) return false;
        HWND eroot = tt_user_embed_root(h);
        if (!eroot || tt_xembed_host(eroot) != peer) return false;
        ime_xproc_input_wire hdr{};
        memcpy(&hdr, data, sizeof hdr);
        size_t units = 0, str_bytes = 0, total = 0;
        if (!tt::checked_add((size_t)hdr.pre_units, (size_t)hdr.com_units, &units) ||
            !tt::checked_mul(units, sizeof(char16_t), &str_bytes) ||
            !tt::checked_add(sizeof hdr, str_bytes, &total) || total != len)
            return false;
        std::u16string pre, com;
        size_t off = sizeof hdr;
        if (hdr.pre_units) {
            if (!tt::try_str_reset_resize(pre, hdr.pre_units)) return false;
            memcpy(&pre[0], data + off, (size_t)hdr.pre_units * 2);
            off += (size_t)hdr.pre_units * 2;
        }
        if (hdr.com_units) {
            if (!tt::try_str_reset_resize(com, hdr.com_units)) return false;
            memcpy(&com[0], data + off, (size_t)hdr.com_units * 2);
        }
        uint64_t gen = __atomic_load_n(&ime_state_gen, __ATOMIC_ACQUIRE);
        ime_event *e = new (std::nothrow) ime_event{ h, gen, std::move(pre), std::move(com),
                                                     hdr.cbegin, hdr.cend, hdr.del_before, hdr.del_after, false };
        if (!e) return false;
        if (!tt_post_thread_call_input(w->thread, apply, e)) { delete e; return false; }
        return true;
    }
    return false;
}

void tt_imm_xembed_focus_changed(HWND top_hwnd, HWND child_focus)
{
    tt_window *top = top_hwnd ? tt_window_get(top_hwnd) : nullptr;
    bool en = false;
    {
        tt::SysvScopedLock l(imm_lock);
        if (child_focus) {
            en = (xembed_ime_hwnd == child_focus) ? xembed_ime_enable : false;
            ti_wanted_top = (en && top) ? top_hwnd : nullptr;
            imm_sync_hwnd_state_locked();
        } else if (!focus_window() || !tt_window_get(focus_window())) {
            ti_wanted_top = nullptr;
            imm_sync_hwnd_state_locked();
        } else {
            return;
        }
    }
    tt_wl_text_input_enable(top ? top->wl : nullptr, en);
}

void tt_imm_sync_text_input(HWND h)
{
    if (!h) return;
    tt_window *w = tt_window_get(h);
    if (!w || w->thread != tt_ensure_thread()) return;
    if (h != focus_window()) return;
    DWORD saved_err = tt_get_last_error();
    sync_text_input(h);
    if (tt_msctf_has_focus_doc(h)) report_cursor(h);
    tt_set_last_error(saved_err);
}
static WINAPI LRESULT ime_default_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    HWND ui = nullptr;
    {
        tt::ScopedLock l(imm_lock);
        for (auto &kv : ime_windows) {
            if (kv.second.def_wnd == hwnd) { ui = kv.second.ui_wnd; break; }
        }
    }
    if (ui && tt_window_get(ui)) {
        switch (msg) {
        case WM_IME_STARTCOMPOSITION:
        case WM_IME_ENDCOMPOSITION:
        case WM_IME_COMPOSITION:
        case WM_IME_SETCONTEXT:
        case WM_IME_NOTIFY:
        case WM_IME_COMPOSITIONFULL:
        case WM_IME_SELECT:
            return send(ui, msg, wp, lp);
        default: break;
        }
    }
    if (msg == 0x0082 /* WM_NCDESTROY */) {
        tt::ScopedLock l(imm_lock);
        for (auto it = ime_windows.begin(); it != ime_windows.end(); ++it) {
            if (it->second.def_wnd == hwnd) {
                it->second.def_wnd = nullptr;
                it->second.ui_wnd = nullptr;
                it->second.ui_hkl = 0;
                break;
            }
        }
    }
    auto defw = api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "DefWindowProcW">();
    return defw ? defw(hwnd, msg, wp, lp) : 0;
}
/* LIFO: imm32 is checked first when loaded, falling back to user32 before imm32.dll loads */
TT_IMAGE_PROCS("user32", wndproc_ime_u32, (void *)ime_default_wndproc)
TT_IMAGE_PROCS("imm32", wndproc_ime, (void *)ime_default_wndproc)

bool tt_imm_is_ime_window(HWND h)
{
    if (!h) return false;
    tt::SysvScopedLock l(imm_lock);
    for (const auto &kv : ime_windows) {
        if (kv.second.def_wnd == h || kv.second.ui_wnd == h) return true;
    }
    return false;
}

static void clear_creating_ime_tid_unwind(void *tid)
{
    if (!tid) return;
    tt_mutex_lock_plain(&imm_lock);
    creating_ime_tid_erase_one_locked((DWORD)(uintptr_t)tid);
    tt_mutex_unlock_plain(&imm_lock);
}

static HWND create_default_ime_wnd_for_current_thread(void)
{
    DWORD tid = current_tid();
    if (thread_disabled(tid)) return nullptr;
    tt::UnwindUndo create_undo(nullptr, clear_creating_ime_tid_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(imm_lock);
        if (creating_ime_tid_has_locked(tid)) return nullptr;
        auto it = ime_windows.find(tid);
        if (it != ime_windows.end() && it->second.def_wnd && tt_window_get(it->second.def_wnd))
            return it->second.def_wnd;
        if (!creating_ime_tid_push_locked(tid)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        create_undo.held((void *)(uintptr_t)tid);
    }
    DWORD saved_err = tt_get_last_error();
    typedef WORD (WINAPI *rc_t)(const void *);
    struct WNDCLASSW_ { UINT style; void *proc; int cls, wnd; HINSTANCE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *name; } wc = {};
    wc.proc = (void *)ime_default_wndproc;
    wc.wnd = (int)(2 * sizeof(LONG_PTR));
    wc.name = (const WCHAR *)u"IME";
    api<rc_t, "user32", "RegisterClassW">()(&wc);
    HWND ime = api<HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *), "user32", "CreateWindowExW">()(
        0, (const WCHAR *)u"IME", (const WCHAR *)u"Default IME",
        0x8C000000u /* WS_POPUP | WS_DISABLED | WS_CLIPSIBLINGS */, 0, 0, 0, 0, nullptr, nullptr, nullptr, nullptr);
    {
        tt::SysvScopedLock l(imm_lock);
        creating_ime_tid_erase_one_locked(tid);
        create_undo.end();
    }
    tt_set_last_error(saved_err);
    if (ime) {
        /* Keep the hidden default IME window at the bottom of Z-order so EnumWindows sees app windows first (Unity). */
        if (auto swp = api<BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT), "user32", "SetWindowPos">())
            swp(ime, (HWND)1 /* HWND_BOTTOM */, 0, 0, 0, 0, 0x0013u /* SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE */ | 0x0008u /* SWP_NOREDRAW */);
        void *def_h = nullptr;
        void *cur_hkl = tt_user_thread_hkl();
        bool oom = false;
        {
            tt::SysvScopedLock l(imm_lock);
            auto it = ime_windows.find(tid);
            bool ins = false;
            if (it == ime_windows.end()) {
                if (!tt::try_hash_insert_probe(ime_windows)) {
                    oom = true;
                } else {
                    auto r = ime_windows.emplace(tid, ime_wnd_state{});
                    it = r.first;
                    ins = r.second;
                }
            }
            if (!oom) {
                if (ins) g_imm_thr_bloom.add_locked(tid);
                auto &st = it->second;
                st.def_wnd = ime;
                def_h = default_imc_for_locked(tid);
                st.ui_himc = def_h;
                imm_sync_ime_windows_locked();
            }
        }
        if (oom) {
            if (auto dw = api<BOOL (WINAPI *)(HWND), "user32", "DestroyWindow">()) dw(ime);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        sync_ime_ui_window(tid, cur_hkl);
    }
    return ime;
}

static void destroy_thread_ime_wnd(DWORD tid)
{
    HWND def = nullptr, ui = nullptr;
    {
        tt::SysvScopedLock l(imm_lock);
        auto it = ime_windows.find(tid);
        if (it != ime_windows.end()) {
            def = it->second.def_wnd;
            ui = it->second.ui_wnd;
            ime_windows.erase(it);
            g_imm_thr_bloom.remove_locked(tid);
            imm_sync_ime_windows_locked();
        }
    }
    DWORD saved_err = tt_get_last_error();
    auto dw = api<BOOL (WINAPI *)(HWND), "user32", "DestroyWindow">();
    if (dw) {
        if (ui && tt_window_get(ui)) dw(ui);
        if (def && tt_window_get(def)) dw(def);
    }
    tt_set_last_error(saved_err);
}

/* user32: called right after WM_NCCREATE succeeds, before WM_NCCALCSIZE/WM_CREATE */
void tt_imm_window_created(tt_window *w)
{
    if (!w) return;
    if (w->message_only) return;
    if (w->parent) { if (tt_window *p = tt_window_get(w->parent); p && p->message_only) return; }
    if (w->owner)  { if (tt_window *o = tt_window_get(w->owner);  o && o->message_only) return; }
    if (w->cls && w->cls->name[0]) {
        const WCHAR *n = w->cls->name;
        if ((n[0] == 'I' || n[0] == 'i') && (n[1] == 'M' || n[1] == 'm') && (n[2] == 'E' || n[2] == 'e') && !n[3])
            return;
    }
    if (w->thread != tt_ensure_thread()) return;
    create_default_ime_wnd_for_current_thread();
}

/* the default IME window, when it exists, is not one of the program's */
bool tt_imm_thread_has_window(void)
{
    DWORD tid = current_tid();
    if (thread_disabled(tid)) return false;   /* (no IME there) */
    HWND ime = nullptr;
    if (__atomic_load_n(&g_ime_windows_live, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock l(imm_lock);
        auto it = ime_windows.find(tid);
        if (it != ime_windows.end()) ime = it->second.def_wnd;
    }
    return tt_thread_has_window(ime);
}
/* user32: w is activated, on its own thread: IMM initialises COM there (misc.cpp) */
void tt_imm_window_active(tt_window *w)
{
    if (!tt_com_imm_entered() && w->thread == tt_ensure_thread() && !thread_disabled(current_tid())) tt_com_imm_enter();
}
extern "C" {
void tt_imm_thread_exit(DWORD tid);
}
/* user32: one of the thread's windows is gone */
void tt_imm_window_destroyed(bool on_thread_exit)
{
    DWORD tid = current_tid();
    HWND ime = nullptr;
    if (__atomic_load_n(&g_ime_windows_live, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock l(imm_lock);
        auto it = ime_windows.find(tid);
        if (it != ime_windows.end()) ime = it->second.def_wnd;
    }
    if (ime && !tt_thread_has_window(ime)) {
        if (on_thread_exit) {
            tt::SysvScopedLock l(imm_lock);
            if (ime_windows.erase(tid)) g_imm_thr_bloom.remove_locked(tid);
            imm_sync_ime_windows_locked();
        } else {
            destroy_thread_ime_wnd(tid);
        }
    }
    if (on_thread_exit) tt_imm_thread_exit(tid);
    if (tt_com_imm_entered() && !tt_imm_thread_has_window()) tt_com_imm_leave();
}
static void drain_deferred_imm();
static WINAPI BOOL tt_ImmSetActiveContext(HWND hWnd, void *himc, BOOL fFlag);
/* user32's SetFocus & activation_run: WM_IME_SETCONTEXT to both windows; TSF & text-input follow focus */
void tt_imm_focus_changed(HWND old_focus, HWND new_focus)
{
    __atomic_add_fetch(&ime_state_gen, 1, __ATOMIC_RELEASE);
    if (old_focus && old_focus != new_focus) {
        tt::SysvScopedLock l(imm_lock);
        if (imc *def = default_imc_for_locked(hwnd_tid(old_focus))) def->ti_opt_in = false;
    }
    if (old_focus && old_focus != new_focus && tt_window_get(old_focus) &&
        !thread_disabled(hwnd_tid(old_focus)) && !thread_disabled(current_tid())) {
        imc_unwind_guard oc;
        oc.acquire_window(old_focus);
        if (oc) {
            bool cancel_wl_comp = false;
            {
                tt::SysvScopedLock l(imm_lock);
                if (oc->composing && !oc->app_comp) {
                    oc->comp.clear();
                    oc->cursor = 0;
                    cancel_wl_comp = true;
                }
            }
            if (cancel_wl_comp) composition_changed(old_focus, oc.get(), false);
            tt_ImmSetActiveContext(old_focus, oc.get(), FALSE);
        }
    }
    tt_msctf_focus_changed(old_focus, new_focus);
    imc_unwind_guard c;
    if (new_focus) c.acquire_window(new_focus);
    if (tt_window *w = new_focus ? tt_window_get(new_focus) : nullptr) tt_imm_window_active(w);
    if (new_focus && tt_window_get(new_focus)) {
        {
            tt::SysvScopedLock l(imm_lock);
            update_ui_himc_locked(hwnd_tid(new_focus), c.get());
        }
        sync_ui_himc(hwnd_tid(new_focus));
        if (c && !thread_disabled(hwnd_tid(new_focus)) && !thread_disabled(current_tid())) {
            tt_ImmSetActiveContext(new_focus, c.get(), TRUE);
            report_cursor(new_focus);
        } else if (tt_msctf_has_focus_doc(new_focus)) {
            report_cursor(new_focus);
        }
    }
    if (new_focus == focus_window()) sync_text_input(new_focus);
}
LRESULT tt_imm_def_window_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp, bool unicode)
{
    if (msg == WM_IME_COMPOSITION && (lp & GCS_RESULTSTR) && !tt_imm_is_ime_window(h) && unicode) {
        void *himc = api<void *(WINAPI *)(HWND), "imm32", "ImmGetContext">()(h);
        if (himc) {
            auto gcs = api<LONG (WINAPI *)(void *, DWORD, void *, DWORD), "imm32", "ImmGetCompositionStringW">();
            LONG n = gcs(himc, GCS_RESULTSTR, nullptr, 0);
            if (n > 0) {
                size_t cnt = (size_t)(n / 2);
                tt::BoxVec<WCHAR> bv;
                if (bv.v && tt::try_vec_grow(*bv.v, cnt + 1)) {
                    bv.v->resize(cnt + 1);
                    LONG got = gcs(himc, GCS_RESULTSTR, bv.v->data(), (DWORD)n);
                    LONG chars = got > 0 ? std::min<LONG>(got / 2, (LONG)cnt) : 0;
                    for (LONG i = 0; i < chars; i++) send(h, WM_IME_CHAR, (*bv.v)[(size_t)i], 1);
                }
            }
        }
    }
    switch (msg) {
    case WM_IME_STARTCOMPOSITION:
    case WM_IME_ENDCOMPOSITION:
    case WM_IME_COMPOSITION:
    case WM_IME_SETCONTEXT:
    case WM_IME_NOTIFY: {
        if (tt_imm_is_ime_window(h)) return 0;
        HWND def = nullptr;
        {
            tt::SysvScopedLock l(imm_lock);
            auto it = ime_windows.find(hwnd_tid(h));
            if (it != ime_windows.end() && it->second.def_wnd && tt_window_get(it->second.def_wnd))
                def = it->second.def_wnd;
        }
        if (def && def != h) {
            if (unicode) return send(def, msg, wp, lp);
            return api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageA">()(def, msg, wp, lp);
        }
        return 0;
    }
    case WM_IME_KEYDOWN:
        api<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "PostMessageW">()(h, 0x0100 /* WM_KEYDOWN */, wp, lp);
        return 0;
    case WM_IME_KEYUP:
        api<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "PostMessageW">()(h, 0x0101 /* WM_KEYUP */, wp, lp);
        return 0;
    default:
        return 0;
    }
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
    HWND top = h ? api<HWND (WINAPI *)(HWND, UINT), "user32", "GetAncestor">()(h, 2 /* GA_ROOT */) : nullptr;
    tt::SysvScopedLock l(imm_lock);
    return ti_wanted_top && (!top || ti_wanted_top == top) ? 1 : 0;
}

static WINAPI void *tt_ImmGetContext(HWND h)
{
    if (!h) return nullptr;
    tt_window *w = tt_window_get(h);
    if (!w) {
        if (tt_xwin_owner(h, NULL)) return nullptr;
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return nullptr;
    }
    DWORD wtid = w->thread ? tt_win_id(w->thread->tid) : current_tid();
    if (thread_disabled(wtid)) return nullptr;
    return window_ctx(h).get();
}
static WINAPI BOOL tt_ImmReleaseContext(HWND h, void *himc) { (void)h; (void)himc; return TRUE; }
static WINAPI void *tt_ImmCreateContext(void)
{
    drain_deferred_imm();
    imc *c = new (std::nothrow) imc();
    if (!c) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    c->ic.fOpen = FALSE;
    c->tid = current_tid();
    DWORD saved_err = tt_get_last_error();
    {
        tt::SysvScopedLock l(imm_lock);
        if (!tt::try_hash_insert_probe(live_imcs)) {
            l.unlock();
            delete c;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        ensure_imc_imccs_locked(c);
        if (live_imcs.insert(c).second) g_imm_thr_bloom.add_locked(c->tid);
    }
    tt_set_last_error(saved_err);
    return c;
}
static void unselect_ime_for_imc(DWORD sel_kl, void *himc);
static WINAPI BOOL tt_ImmDestroyContext(void *himc)
{
    drain_deferred_imm();
    imc *c = (imc *)himc;
    bool retired = false;
    bool reassoc = false;
    DWORD cur_tid = current_tid();
    DWORD sel_kl = 0;
    tt::UnwindUndo ref_undo(nullptr, imc_unref_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(imm_lock);
        if (!c) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        for (auto &kv : thread_default_imcs) {
            if (kv.second == c) return FALSE;   /* the thread's own: refused, the last error as it was */
        }
        auto it = live_imcs.find(c);
        if (it == live_imcs.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (c->tid != cur_tid) return FALSE;   /* cross-thread destroy refused */
        sel_kl = c->selected_hkl;
        c->selected_hkl = 0;
        c->refs++; /* keep alive across ImeSelect(FALSE) */
        ref_undo.held(c);
    }
    if (sel_kl) unselect_ime_for_imc(sel_kl, c);
    std::vector<DWORD> sync_ui_tids;
    {
        tt::SysvScopedLock l(imm_lock);
        ref_undo.end();
        c->refs--;
        if (live_imcs.erase(c)) {
            g_imm_thr_bloom.remove_locked(c->tid);
            imc *def = default_imc_for_locked(cur_tid);
            for (auto &a : assoc) if (a.second == c) { a.second = def; reassoc = true; }
            for (auto &kv : ime_windows) {
                if (kv.second.ui_himc == c) {
                    kv.second.ui_himc = (kv.first == cur_tid) ? def : default_imc_for_locked(kv.first);
                    if (tt::try_vec_grow(sync_ui_tids, sync_ui_tids.size() + 1u))
                        sync_ui_tids.push_back(kv.first);
                }
            }
            if (c->used) reassoc = true;
            if (--c->refs == 0) { retire_imc_locked(c); retired = true; }
        } else if (c->refs == 0) {
            retire_imc_locked(c);
            retired = true;
        }
    }
    if (!sync_ui_tids.empty()) {
        DWORD saved_err = tt_get_last_error();
        for (DWORD stid : sync_ui_tids) sync_ui_himc(stid);
        tt_set_last_error(saved_err);
    }
    if (retired) drain_retired_imm_host();
    /* its windows went back to the default context, or it was ever used: ERROR_SUCCESS (Win11 26100) */
    if (reassoc) tt_set_last_error(0);
    return TRUE;
}
UINT tt_imm_associate_context_ex(HWND h, void *himc, DWORD flags, bool notify)
{
    tt_window *w = h ? tt_window_get(h) : nullptr;
    if (!w) { tt_set_last_error(1400); return 2 /* AICR_FAILED */; }
    DWORD cur_tid = current_tid();
    DWORD wtid = w->thread ? tt_win_id(w->thread->tid) : cur_tid;
    imc *target_c = nullptr;
    imc_unwind_guard target_ref;
    if (himc && !(flags & IACE_DEFAULT)) {
        tt::SysvScopedLock l(imm_lock);
        imc *p = (imc *)himc;
        if (!is_live_imc_locked(p)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 2; }
        if (p->tid != cur_tid || wtid != cur_tid) return 2;
        p->refs++;
        target_ref.adopt_locked(p);
        target_c = p;
    }
    HWND f = nullptr;
    imc *focus_old = nullptr, *focus_new = nullptr;
    bool focus_changed = false;
    {
        std::vector<HWND> targets;
        if (!tt::try_vec_grow(targets, 1)) return 2;
        targets.push_back(h);
        if (flags & IACE_CHILDREN) {   /* every descendant too */
            typedef HWND (WINAPI *gw_t)(HWND, UINT); gw_t gw = api<gw_t, "user32", "GetWindow">();
            std::unordered_set<HWND> seen;
            if (imm_hash_insert_oom_ok(seen)) seen.insert(h);
            for (size_t k = 0; k < targets.size(); k++) {
                for (HWND ch = gw(targets[k], 5 /* GW_CHILD */); ch; ch = gw(ch, 2 /* GW_HWNDNEXT */)) {
                    if (seen.count(ch)) break;
                    if (!imm_hash_insert_oom_ok(seen)) break;
                    seen.insert(ch);
                    if (!tt::try_vec_grow(targets, targets.size() + 1)) break;
                    targets.push_back(ch);
                }
            }
        }
        f = focus_window();
        tt::SysvScopedLock l(imm_lock);
        if (target_c && !is_live_imc_locked(target_c)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 2; }
        for (HWND t : targets) {
            DWORD ttid = hwnd_tid(t);
            imc *def = default_imc_for_locked(ttid);
            auto it = assoc.find(t);
            imc *old_c = (it != assoc.end()) ? it->second : def;
            imc *new_c = old_c;
            if (flags & IACE_DEFAULT) {
                assoc.erase(t);
                new_c = def;
            } else if ((flags & IACE_IGNORENOCONTEXT) && it != assoc.end() && !it->second) {
                continue;
            } else {
                if (it == assoc.end() && !tt::try_hash_insert_probe(assoc)) {
                    imm_sync_hwnd_state_locked();
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return 2;
                }
                assoc[t] = target_c;
                new_c = target_c;
            }
            if (t == f && old_c != new_c) {
                focus_changed = true;
                focus_old = old_c;
                focus_new = new_c;
            }
        }
        if (focus_changed) update_ui_himc_locked(hwnd_tid(f), focus_new);
        imm_sync_hwnd_state_locked();
    }
    target_ref.reset();
    if (focus_changed) sync_ui_himc(hwnd_tid(f));
    if (focus_changed && notify) {
        if (focus_old) tt_ImmSetActiveContext(f, focus_old, FALSE);
        else send_notify(f, WM_IME_SETCONTEXT, FALSE, (LPARAM)ISC_SHOWUIALL);
        if (focus_new) {
            tt_ImmSetActiveContext(f, focus_new, TRUE);
            report_cursor(f);
        } else {
            send_notify(f, WM_IME_SETCONTEXT, TRUE, (LPARAM)ISC_SHOWUIALL);
        }
        sync_text_input(f);
    }
    return focus_changed ? 1u /* AICR_FOCUS_CHANGED */ : 0u /* AICR_OK */;
}
static WINAPI void *tt_ImmAssociateContext(HWND h, void *himc)
{
    if (!h) return nullptr;
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(1400); return nullptr; }
    DWORD cur_tid = current_tid();
    DWORD wtid = w->thread ? tt_win_id(w->thread->tid) : cur_tid;
    imc *old = nullptr;
    imc *c = nullptr;
    {
        tt::SysvScopedLock l(imm_lock);
        if (himc) {
            imc *p = (imc *)himc;
            if (!is_live_imc_locked(p)) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
            if (p->tid != cur_tid || wtid != cur_tid) return nullptr;
            c = p;
        }
        imc *def = default_imc_for_locked(wtid);
        auto it = assoc.find(h);
        old = (it != assoc.end()) ? it->second : def;
        if (it == assoc.end() && !tt::try_hash_insert_probe(assoc)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        assoc[h] = c;
        imm_sync_hwnd_state_locked();
    }
    if (h == focus_window() && old != c) {
        {
            tt::SysvScopedLock l(imm_lock);
            update_ui_himc_locked(wtid, c);
        }
        sync_ui_himc(wtid);
        if (old) tt_ImmSetActiveContext(h, old, FALSE);
        else send_notify(h, WM_IME_SETCONTEXT, FALSE, (LPARAM)ISC_SHOWUIALL);
        if (c) {
            tt_ImmSetActiveContext(h, c, TRUE);
            report_cursor(h);
        } else {
            send_notify(h, WM_IME_SETCONTEXT, TRUE, (LPARAM)ISC_SHOWUIALL);
        }
        sync_text_input(h);
    }
    tt_set_last_error(0);
    return old;
}
static WINAPI BOOL tt_ImmAssociateContextEx(HWND h, void *himc, DWORD flags)
{
    return tt_imm_associate_context_ex(h, himc, flags, true) != 2u ? TRUE : FALSE;
}
static bool valid_own_tid(DWORD tid)
{
    if (tid == 0 || tid == (DWORD)-1 || tid == current_tid()) return true;
    DWORD saved = tt_get_last_error();
    auto ot = api<HANDLE (WINAPI *)(DWORD, BOOL, DWORD), "kernel32", "OpenThread">();
    auto gpit = api<DWORD (WINAPI *)(HANDLE), "kernel32", "GetProcessIdOfThread">();
    auto gpid = api<DWORD (WINAPI *)(void), "kernel32", "GetCurrentProcessId">();
    auto ch = api<BOOL (WINAPI *)(HANDLE), "kernel32", "CloseHandle">();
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
static void destroy_ime_wnd_cb(void *p)
{
    (void)p;
    destroy_thread_ime_wnd(current_tid());
}
static WINAPI BOOL tt_ImmDisableIME(DWORD tid)
{
    DWORD cur = current_tid();
    if (tid != 0 && tid != (DWORD)-1 && tid != cur) return FALSE;
    std::vector<tt_thread *> other_threads;
    {
        tt::SysvScopedLock l(imm_lock);
        if (tid == (DWORD)-1) {
            disabled_process = true;
            for (auto &kv : ime_windows) {
                if (kv.first != cur && kv.second.def_wnd) {
                    if (tt_window *dw = tt_window_get(kv.second.def_wnd); dw && dw->thread) {
                        if (tt::try_vec_grow(other_threads, other_threads.size() + 1u))
                            other_threads.push_back(dw->thread);
                    }
                }
            }
        } else {
            bool seen = false;
            for (DWORD d : disabled_threads) if (d == cur) { seen = true; break; }
            if (!seen) {
                if (!tt::try_vec_grow(disabled_threads, disabled_threads.size() + 1u)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                disabled_threads.push_back(cur);
                g_imm_thr_bloom.add_locked(cur);
            }
        }
    }
    destroy_thread_ime_wnd(cur);
    for (tt_thread *t : other_threads) tt_post_thread_call(t, destroy_ime_wnd_cb, nullptr);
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
    tt::SysvScopedLock l(imm_lock);
    if (tid == (DWORD)-1) tsf_disabled_process = true;
    else {
        DWORD target = tid ? tid : current_tid();
        if (tsf_disabled_threads.find(target) == tsf_disabled_threads.end()) {
            if (!tt::try_hash_insert_probe(tsf_disabled_threads)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            if (tsf_disabled_threads.insert(target).second) g_imm_thr_bloom.add_locked(target);
        }
    }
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
    tt::SysvScopedLock l(imm_lock);
    return registered_ime_hkls.count(kl) != 0;
}
static WINAPI BOOL tt_ImmIsIME(void *hkl)
{
    if (!hkl) return FALSE;
    if (real_ime(hkl)) return TRUE;
    DWORD tid = current_tid();
    tt::SysvScopedLock l(imm_lock);
    return !(tsf_disabled_process || tsf_disabled_threads.count(tid)) ? TRUE : FALSE;
}
/* GetOpen/ConversionStatus and AssociateContext: ERROR_SUCCESS when they succeed (Windows) */
static WINAPI BOOL tt_ImmGetOpenStatus(void *himc)
{
    imc_ref c = ctx_of(himc);
    if (!c) return FALSE;
    tt_set_last_error(0);
    tt::SysvScopedLock l(imm_lock);
    return c->ic.fOpen;
}
static WINAPI BOOL tt_ImmSetOpenStatus(void *himc, BOOL open)
{
    imc_unwind_guard c;
    c.acquire_ctx(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    if (c->tid != current_tid()) return FALSE;
    bool open_changed = false, opt_changed = false, was_composing = false;
    {
        tt::SysvScopedLock l(imm_lock);
        open_changed = (c->ic.fOpen != open);
        bool want = open != 0;
        opt_changed = (c->ti_opt_in != want);
        c->ic.fOpen = open;
        c->ti_opt_in = want;
        if (!want && c->composing) { c->comp.clear(); was_composing = true; }
    }
    if (!open_changed) {
        if (opt_changed) {
            if (HWND h = owner_of(c.get())) sync_text_input(h);
        }
        return TRUE;
    }
    __atomic_add_fetch(&ime_state_gen, 1, __ATOMIC_RELEASE);
    notify_active_ime(himc, NI_CONTEXTUPDATED, 0, IMC_SETOPENSTATUS);
    HWND h = ic_hwnd_of(c.get());
    if (h) {
        if (was_composing) composition_changed(h, c.get(), false);
        send(h, WM_IME_NOTIFY, IMN_SETOPENSTATUS, 0);
        sync_text_input(h);
    } else if (was_composing) {
        tt::SysvScopedLock l(imm_lock);
        if (c->comp.empty()) c->composing = false;
    }
    return TRUE;
}
static WINAPI BOOL tt_ImmGetConversionStatus(void *himc, DWORD *conv, DWORD *sent)
{
    imc_ref c = ctx_of(himc);
    if (!c) return FALSE;
    DWORD cv, st;   /* program memory is written without the lock: a fault there would leave it locked (so below) */
    { tt::SysvScopedLock l(imm_lock); cv = c->ic.fdwConversion; st = c->ic.fdwSentence; }
    c.reset();   /* drop IMC ref before guest writes so an SEH fault on conv or sent cannot leak c->refs */
    if (conv) *conv = cv;
    if (sent) *sent = st;
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_ImmSetConversionStatus(void *himc, DWORD conv, DWORD sent)
{
    imc_unwind_guard c;
    c.acquire_ctx(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    if (c->tid != current_tid()) return FALSE;
    bool conv_changed, sent_changed;
    DWORD old_conv, old_sent;
    {
        tt::SysvScopedLock l(imm_lock);
        old_conv = c->ic.fdwConversion;
        old_sent = c->ic.fdwSentence;
        conv_changed = old_conv != conv;
        sent_changed = old_sent != sent;
        c->ic.fdwConversion = conv;
        c->ic.fdwSentence = sent;
        c->ic.fdwInit |= INIT_CONVERSION_ | INIT_SENTENCE_;
    }
    HWND h = ic_hwnd_of(c.get());
    if (conv_changed) {
        notify_active_ime(himc, NI_CONTEXTUPDATED, old_conv, IMC_SETCONVERSIONMODE);
        if (h) send(h, WM_IME_NOTIFY, IMN_SETCONVERSIONMODE, 0);
    }
    if (sent_changed) {
        notify_active_ime(himc, NI_CONTEXTUPDATED, old_sent, IMC_SETSENTENCEMODE);
        if (h) send(h, WM_IME_NOTIFY, IMN_SETSENTENCEMODE, 0);
    }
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
static WINAPI HANDLE tt_ImmReSizeIMCC(HANDLE hIMCC, DWORD sz);

static bool read_comp_imcc(imc *c, DWORD index, bool ansi, tt::TryBuf &out_bytes, LONG *scalar_out)
{
    out_bytes = tt::TryBuf();
    HANDLE h = nullptr;
    {
        tt::SysvScopedLock l(imm_lock);
        h = c->ic.hCompStr;
    }
    if (!h) return false;
    void *p = tt_ImmLockIMCC(h);
    if (!p) return false;
    DWORD sz = tt_ImmGetIMCCSize(h);
    if (sz < sizeof(COMPOSITIONSTRING_IMM_) || !tt_mem_readable(p, sz)) { tt_ImmUnlockIMCC(h); return false; }
    uint8_t *raw_buf = (uint8_t *)malloc(sz);
    if (!raw_buf) { tt_ImmUnlockIMCC(h); return false; }
    bool copied = tt_peek_copy(raw_buf, p, sz);
    tt_ImmUnlockIMCC(h);
    if (!copied) { free(raw_buf); return false; }
    struct RawGuard { uint8_t *p; ~RawGuard() { free(p); } } raw_guard{ raw_buf };
    struct RawView {
        const uint8_t *p; size_t n;
        const uint8_t *data() const { return p; }
        size_t size() const { return n; }
    } raw{ raw_buf, sz };
    COMPOSITIONSTRING_IMM_ cs{};
    memcpy(&cs, raw.data(), sizeof cs);
    if (cs.dwSize <= sizeof(COMPOSITIONSTRING_IMM_) && !cs.dwCursorPos && !cs.dwDeltaStart) return false;
    uint64_t str_chars = (uint64_t)cs.dwCompReadStrLen + cs.dwCompStrLen + cs.dwResultReadStrLen + cs.dwResultStrLen;
    uint64_t non_str = (uint64_t)cs.dwCompReadAttrLen + cs.dwCompReadClauseLen + cs.dwCompAttrLen +
                       cs.dwCompClauseLen + cs.dwResultReadClauseLen + cs.dwResultClauseLen + cs.dwPrivateSize;
    bool src_wide = str_chars ? ((uint64_t)cs.dwSize >= sizeof(COMPOSITIONSTRING_IMM_) + non_str + str_chars * 2u) : true;
    auto copy_raw = [&](DWORD off, DWORD len) -> bool {
        if (!len) { out_bytes = tt::TryBuf(); return true; }
        if ((uint64_t)off + len > raw.size()) return false;
        return out_bytes.append(raw.data() + off, len);
    };
    auto copy_str = [&](DWORD off, DWORD chars) -> bool {
        if (!chars) { out_bytes = tt::TryBuf(); return true; }
        uint64_t blen = (uint64_t)chars * (src_wide ? 2u : 1u);
        if ((uint64_t)off + blen > raw.size()) return false;
        if (src_wide == !ansi) {
            return out_bytes.append(raw.data() + off, (size_t)blen);
        } else if (src_wide && ansi) {
            tt::Malloc<WCHAR> w((WCHAR *)malloc((size_t)blen));
            if (!w) return false;
            memcpy(w.get(), raw.data() + off, (size_t)blen);
            return try_to_acp(w.get(), chars, &out_bytes);
        } else {
            return try_from_acp((const char *)raw.data() + off, (size_t)blen, &out_bytes);
        }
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
        tt::SysvScopedLock l(imm_lock);
        comp = c->comp; result = c->result;
        cursor = c->cursor; target_begin = c->target_begin; target_end = c->target_end; delta = c->delta;
    }
    tt::TryBuf imcc_bytes;
    LONG imcc_scalar = 0;
    bool from_imcc = comp.empty() && result.empty() && read_comp_imcc(c.get(), index, ansi, imcc_bytes, &imcc_scalar);
    c.reset();
    if (from_imcc) {
        if (index == GCS_CURSORPOS || index == GCS_DELTASTART) return imcc_scalar;
        if (!buf || !len) return (LONG)imcc_bytes.size();
        size_t n = imcc_bytes.size() < len ? imcc_bytes.size() : len;
        if (n && !tt_poke_copy(buf, imcc_bytes.data(), n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return IMM_ERROR_GENERAL; }
        return (LONG)n;
    }
    std::string bytes;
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
    bool is_str_idx = (index == GCS_COMPSTR || index == GCS_COMPREADSTR || index == GCS_RESULTSTR || index == GCS_RESULTREADSTR);
    size_t n = bytes.size() < len ? bytes.size() : len;
    if (n && !tt_poke_copy(buf, bytes.data(), n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return IMM_ERROR_GENERAL; }
    /* Win11: ImmGetCompositionStringA fills what fits but returns 0 when the buffer is smaller than the ANSI string */
    if (ansi && is_str_idx && len < bytes.size()) return 0;
    return (LONG)n;
}
static WINAPI LONG tt_ImmGetCompositionStringW(void *himc, DWORD index, void *buf, DWORD len) { return get_comp(himc, index, buf, len, false); }
static WINAPI LONG tt_ImmGetCompositionStringA(void *himc, DWORD index, void *buf, DWORD len) { return get_comp(himc, index, buf, len, true); }
static BOOL call_ime_set_comp(void *himc, DWORD index, const void *comp, DWORD clen, const void *read, DWORD rlen, bool ansi);
static BOOL set_comp(void *himc, DWORD index, const void *comp, DWORD clen, const void *read, DWORD rlen, bool ansi)
{
    imc_unwind_guard c;
    c.acquire_ctx(himc);
    if (!c) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (c->tid != current_tid()) return FALSE;
    if (index != SCS_SETSTR && index != SCS_CHANGEATTR && index != SCS_CHANGECLAUSE &&
        index != 0x00010000u /* SCS_SETRECONVERTSTRING */ && index != 0x00020000u /* SCS_QUERYRECONVERTSTRING */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    BOOL dr = call_ime_set_comp(himc, index, comp, clen, read, rlen, ansi);
    if (dr != -1) return dr;
    if (index != SCS_SETSTR) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string s;
    if (comp && clen) {
        if (!tt_mem_readable(comp, clen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt::Malloc<BYTE> raw((BYTE *)malloc(clen));
        if (!raw) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!tt_peek_copy(raw.get(), comp, clen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt::TryBuf wide;
        const char16_t *wp = nullptr;
        size_t wlen = 0;
        if (ansi) {
            if (!try_from_acp((const char *)raw.get(), clen, &wide)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            wp = (const char16_t *)wide.data();
            wlen = wide.size() / sizeof(char16_t);
        } else {
            wp = (const char16_t *)raw.get();
            wlen = clen / sizeof(char16_t);
        }
        while (wlen > 0 && wp[wlen - 1] == 0) wlen--;
        if (wlen > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (wlen) {
            size_t need = 0;
            if (wlen > s.max_size() || !tt::checked_mul(wlen + 1, sizeof(char16_t), &need)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            if (wlen > 7 && !tt::try_alloc_probe(need)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            std::u16string(wp, wlen).swap(s);
        }
    }
    {
        tt::SysvScopedLock l(imm_lock);
        c->comp = std::move(s); c->app_comp = !c->comp.empty(); c->cursor = (int)c->comp.size(); c->target_begin = c->target_end = -1; c->delta = 0;
    }
    __atomic_add_fetch(&ime_state_gen, 1, __ATOMIC_RELEASE);
    composition_changed(owner_of(c.get()), c.get(), false);
    return TRUE;
}
static WINAPI BOOL tt_ImmSetCompositionStringW(void *himc, DWORD index, const void *comp, DWORD clen, const void *read, DWORD rlen) { return set_comp(himc, index, comp, clen, read, rlen, false); }
static WINAPI BOOL tt_ImmSetCompositionStringA(void *himc, DWORD index, const void *comp, DWORD clen, const void *read, DWORD rlen) { return set_comp(himc, index, comp, clen, read, rlen, true); }
/* NI_COMPOSITIONSTR: CPS_COMPLETE turns the composition into the result, CPS_CANCEL drops it */
static WINAPI BOOL tt_ImmNotifyIME(void *himc, DWORD action, DWORD index, DWORD value)
{
    if (!himc) { tt_set_last_error(0); return FALSE; }
    imc_unwind_guard c;
    c.acquire_ctx(himc);
    if (!c) return FALSE;
    BOOL dr = FALSE;
    if (notify_active_ime(himc, action, index, value, &dr)) return dr;
    if (action != NI_COMPOSITIONSTR) return action == 0x10 /* NI_OPENCANDIDATE */ || action == 0x11 || action == 0x12 || action == 0x13 ? TRUE : FALSE;
    HWND h = owner_of(c.get());
    bool had_result = false;
    switch (index) {
    case CPS_COMPLETE: {
        tt::SysvScopedLock l(imm_lock);
        if (c->comp.empty()) return TRUE;   /* Win11 26100: completing an empty composition succeeds without WM_IME_COMPOSITION */
        c->result = c->comp; c->comp.clear(); c->cursor = 0;
        if (c->app_comp) { c->composing = false; c->app_comp = false; }
        had_result = true;
        break;
    }
    case CPS_CANCEL: {
        tt::SysvScopedLock l(imm_lock);
        if (c->comp.empty()) return TRUE;   /* Win11: canceling an empty composition succeeds without WM_IME_COMPOSITION */
        c->comp.clear(); c->app_comp = false; c->cursor = 0;
        break;
    }
    case CPS_CONVERT: case CPS_REVERT: return FALSE;   /* the input method converts, not the program */
    default: return FALSE;
    }
    __atomic_add_fetch(&ime_state_gen, 1, __ATOMIC_RELEASE);
    composition_changed(h, c.get(), had_result);
    if (h) {   /* the input method starts over too */
        tt_window *top = tt_window_get(api<HWND (WINAPI *)(HWND, UINT), "user32", "GetAncestor">()(h, 2));
        if (top) tt_wl_text_input_enable(top->wl, false);
        sync_text_input(h);
    }
    return TRUE;
}
static WINAPI BOOL tt_ImmSetCompositionWindow(void *himc, const COMPOSITIONFORM_ *cf)
{
    imc_unwind_guard c;
    c.acquire_ctx(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    if (c->tid != current_tid()) return FALSE;
    if (!cf || !tt_mem_readable(cf, sizeof(COMPOSITIONFORM_))) { tt_set_last_error(87); return FALSE; }
    const COMPOSITIONFORM_ in = *cf;
    {
        tt::SysvScopedLock l(imm_lock);
        c->ic.cfCompForm = in;
        c->ic.fdwInit |= INIT_COMPFORM_;
        c->ti_opt_in = true;
    }
    notify_active_ime(himc, NI_CONTEXTUPDATED, 0, IMC_SETCOMPOSITIONWINDOW);
    HWND h = ic_hwnd_of(c.get());
    if (h) { send(h, WM_IME_NOTIFY, IMN_SETCOMPOSITIONWINDOW, 0); report_cursor(h); sync_text_input(h); }
    return TRUE;
}
static WINAPI BOOL tt_ImmGetCompositionWindow(void *himc, COMPOSITIONFORM_ *cf)
{
    imc_ref c = ctx_of(himc);
    if (!c || !cf || !tt_mem_writable(cf, sizeof(COMPOSITIONFORM_))) return FALSE;
    COMPOSITIONFORM_ out;
    {
        tt::SysvScopedLock l(imm_lock);
        if (!(c->ic.fdwInit & INIT_COMPFORM_)) return FALSE;
        out = c->ic.cfCompForm;
    }
    c.reset();
    *cf = out;
    return TRUE;
}
static WINAPI BOOL tt_ImmSetCandidateWindow(void *himc, const CANDIDATEFORM_ *cand)
{
    if (!cand || !tt_mem_readable(cand, sizeof(CANDIDATEFORM_))) return FALSE;
    const CANDIDATEFORM_ in = *cand;
    if (in.dwIndex > 3) return FALSE;
    imc_unwind_guard c;
    c.acquire_ctx(himc);
    if (!c) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (c->tid != current_tid()) return FALSE;
    {
        tt::SysvScopedLock l(imm_lock);
        c->ic.cfCandForm[in.dwIndex] = in;
        c->ti_opt_in = true;
    }
    notify_active_ime(himc, NI_CONTEXTUPDATED, 0, IMC_SETCANDIDATEPOS);
    HWND h = ic_hwnd_of(c.get());
    if (h) { send(h, WM_IME_NOTIFY, IMN_SETCANDIDATEPOS, (LPARAM)(1u << in.dwIndex)); report_cursor(h); sync_text_input(h); }
    return TRUE;
}
static WINAPI BOOL tt_ImmGetCandidateWindow(void *himc, DWORD index, CANDIDATEFORM_ *cand)
{
    imc_ref c = ctx_of(himc);
    if (!c || !cand || !tt_mem_writable(cand, sizeof(CANDIDATEFORM_))) return FALSE;
    if (index == 4) { c.reset(); return tt_poke_zero(cand, sizeof *cand) ? TRUE : FALSE; }   /* Win11 quirk tested by imm32:imm32 L6130 */
    if (index > 3) return FALSE;
    CANDIDATEFORM_ out;
    {
        tt::SysvScopedLock l(imm_lock);
        out = c->ic.cfCandForm[index];
    }
    c.reset();
    if (out.dwIndex == (DWORD)-1) return FALSE;
    return tt_poke_copy(cand, &out, sizeof out) ? TRUE : FALSE;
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

static bool snapshot_cand_info(void *himc, tt::TryBuf *out)
{
    *out = tt::TryBuf();
    imc_ref c = ctx_of(himc);
    if (!c) return false;
    HANDLE h = nullptr;
    {
        tt::SysvScopedLock l(imm_lock);
        if (!c->ic.hCandInfo) ensure_imc_imccs_locked(c.get());
        h = c->ic.hCandInfo;
    }
    if (!h) return false;
    void *p = tt_ImmLockIMCC(h);
    if (!p) return false;
    DWORD sz = tt_ImmGetIMCCSize(h);
    uint8_t *tmp = nullptr;
    bool ok = (sz >= sizeof(CANDIDATEINFO_IMM_) && tt_mem_readable(p, sz));
    if (ok) {
        tmp = (uint8_t *)malloc(sz);
        ok = (tmp != nullptr) && tt_peek_copy(tmp, p, sz);
    }
    tt_ImmUnlockIMCC(h);
    if (ok) ok = out->append(tmp, sz);
    free(tmp);
    return ok;
}

static bool build_cand_list(const tt::TryBuf &raw, DWORD index, bool want_wide,
                            bool src_wide, tt::TryBuf *out)
{
    *out = tt::TryBuf();
    if (raw.size() < sizeof(CANDIDATEINFO_IMM_)) return false;
    const uint8_t *rdata = (const uint8_t *)raw.data();
    CANDIDATEINFO_IMM_ ci{};
    memcpy(&ci, rdata, sizeof(ci));
    if (index >= ci.dwCount || index >= 32u) return false;
    DWORD off = ci.dwOffset[index];
    if (off < sizeof(CANDIDATEINFO_IMM_) || off >= raw.size() || raw.size() - off < sizeof(CANDIDATELIST_HDR_))
        return false;
    CANDIDATELIST_HDR_ cl{};
    memcpy(&cl, rdata + off, sizeof(cl));
    if (cl.dwSize < sizeof(CANDIDATELIST_HDR_) || cl.dwSize > raw.size() - off) return false;
    if (cl.dwCount > (cl.dwSize - sizeof(CANDIDATELIST_HDR_)) / sizeof(DWORD)) return false;

    const uint8_t *base = rdata + off;
    if (want_wide == src_wide) return out->append(base, cl.dwSize);

    size_t slots = cl.dwCount ? (size_t)cl.dwCount : 1u;
    size_t slots_bytes = 0, hdr_bytes = 0;
    if (!tt::checked_mul(slots, sizeof(DWORD), &slots_bytes) ||
        !tt::checked_add(sizeof(CANDIDATELIST_HDR_), slots_bytes, &hdr_bytes) ||
        hdr_bytes > UINT32_MAX)
        return false;
    tt::Malloc<uint8_t> hdr_zero((uint8_t *)calloc(1, hdr_bytes));
    if (!hdr_zero || !out->append(hdr_zero.get(), hdr_bytes)) return false;
    for (DWORD i = 0; i < cl.dwCount; ++i) {
        DWORD src_off = 0;
        memcpy(&src_off, base + sizeof(CANDIDATELIST_HDR_) + (size_t)i * sizeof(DWORD), sizeof(DWORD));
        DWORD dst_off = (DWORD)out->size();
        memcpy(const_cast<char *>(out->data()) + sizeof(CANDIDATELIST_HDR_) + (size_t)i * sizeof(DWORD), &dst_off, sizeof(DWORD));
        if (src_wide) {
            tt::TryBuf as;
            if (src_off < cl.dwSize) {
                size_t max_chars = (cl.dwSize - src_off) / sizeof(char16_t);
                const uint8_t *sp = base + src_off;
                size_t wlen = 0;
                for (; wlen < max_chars; ++wlen) {
                    WCHAR ch = 0;
                    memcpy(&ch, sp + wlen * sizeof(WCHAR), sizeof(WCHAR));
                    if (ch == 0) break;
                }
                if (wlen) {
                    tt::Malloc<WCHAR> ws((WCHAR *)malloc(wlen * sizeof(WCHAR)));
                    if (!ws) { *out = tt::TryBuf(); return false; }
                    memcpy(ws.get(), sp, wlen * sizeof(WCHAR));
                    if (!try_to_acp(ws.get(), wlen, &as)) { *out = tt::TryBuf(); return false; }
                }
            }
            size_t add = 0;
            if (!tt::checked_add(as.size(), (size_t)1, &add) || add > (size_t)UINT32_MAX - out->size()) {
                *out = tt::TryBuf();
                return false;
            }
            static const uint8_t z1 = 0;
            if ((as.size() && !out->append(as.data(), as.size())) || !out->append(&z1, 1)) {
                *out = tt::TryBuf();
                return false;
            }
        } else {
            tt::TryBuf ws;
            if (src_off < cl.dwSize) {
                size_t max_chars = cl.dwSize - src_off;
                size_t slen = strnlen((const char *)(base + src_off), max_chars);
                if (slen && !try_from_acp((const char *)(base + src_off), slen, &ws)) {
                    *out = tt::TryBuf();
                    return false;
                }
            }
            size_t add = 0;
            if (!tt::checked_add(ws.size(), (size_t)2, &add) || add > (size_t)UINT32_MAX - out->size()) {
                *out = tt::TryBuf();
                return false;
            }
            static const uint8_t z2[2] = { 0, 0 };
            if ((ws.size() && !out->append(ws.data(), ws.size())) || !out->append(z2, 2)) {
                *out = tt::TryBuf();
                return false;
            }
        }
    }
    cl.dwSize = (DWORD)out->size();
    memcpy(const_cast<char *>(out->data()), &cl, sizeof(cl));
    return true;
}

static DWORD candidate_list(void *himc, DWORD index, void *buf, DWORD len, bool want_wide)
{
    tt::TryBuf raw, out;
    if (!snapshot_cand_info(himc, &raw)) return 0;
    if (!build_cand_list(raw, index, want_wide, active_ime_is_unicode(), &out)) return 0;
    DWORD need = (DWORD)out.size();
    if (!buf || len == 0) return need;
    if (len < need) return 0;
    if (!tt_poke_copy(buf, out.data(), need)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return need;
}
static WINAPI DWORD tt_ImmGetCandidateListW(void *himc, DWORD index, void *buf, DWORD len) { return candidate_list(himc, index, buf, len, true); }
static WINAPI DWORD tt_ImmGetCandidateListA(void *himc, DWORD index, void *buf, DWORD len) { return candidate_list(himc, index, buf, len, false); }
static DWORD candidate_list_count(void *himc, DWORD *count, bool want_wide)
{
    if (!count || !tt_mem_writable(count, sizeof(DWORD))) return 0;
    *count = 0;
    tt::TryBuf raw;
    if (!snapshot_cand_info(himc, &raw)) return 0;
    CANDIDATEINFO_IMM_ ci{};
    memcpy(&ci, raw.data(), sizeof(ci));
    if (ci.dwSize < sizeof(CANDIDATEINFO_IMM_) || ci.dwCount > 32u) return 0;
    bool src_wide = active_ime_is_unicode();
    DWORD total = (DWORD)sizeof(CANDIDATEINFO_IMM_);
    for (DWORD i = 0; i < ci.dwCount; ++i) {
        tt::TryBuf one;
        if (build_cand_list(raw, i, want_wide, src_wide, &one)) {
            if (!tt::checked_add(total, (DWORD)one.size(), &total)) return 0;
        } else if (want_wide != src_wide) {
            if (!tt::checked_add(total, (DWORD)28u /* sizeof(CANDIDATELIST) */, &total)) return 0;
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
    DWORD tid = current_tid();
    if (h) {
        tt_window *w = tt_window_get(h);
        if (!w) {
            if (tt_xwin_owner(h, NULL)) return nullptr;
            tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
            return nullptr;
        }
        tid = w->thread ? tt_win_id(w->thread->tid) : tid;
    }
    tt::ScopedLock l(imm_lock);
    auto it = ime_windows.find(tid);
    if (it != ime_windows.end() && it->second.def_wnd && tt_window_get(it->second.def_wnd))
        return it->second.def_wnd;
    return nullptr;
}
static WINAPI UINT tt_ImmGetIMEFileNameW(void *hkl, WCHAR *buf, UINT n)
{
    DWORD kl = (DWORD)(uintptr_t)hkl;
    std::u16string name;
    {
        tt::SysvScopedLock l(imm_lock);
        auto it = installed_imes.find(kl);
        if (it != installed_imes.end()) name = it->second.filename;
    }
    if (name.empty()) { if (buf && n) { WCHAR z = 0; (void)tt_poke_copy(buf, &z, sizeof z); } return 0; }
    if (!buf || n == 0) return (UINT)name.size();
    UINT copy = (UINT)std::min(name.size(), (size_t)(n - 1));
    WCHAR nul = 0;
    if (!tt_mem_writable(buf, ((size_t)copy + 1) * sizeof(WCHAR)) ||
        (copy && !tt_poke_copy(buf, name.data(), copy * sizeof(WCHAR))) ||
        !tt_poke_copy(buf + copy, &nul, sizeof(WCHAR))) return 0;
    return copy;
}
struct ime_mod_guard {
    DWORD kl = 0;
    HINSTANCE mod = nullptr;
    IMEINFO_ info = {};
    bool active = false;
    tt::UnwindUndo undo;

    __attribute__((always_inline)) ime_mod_guard()
        : undo(nullptr, release_in_use_unwind, /*at_end=*/true) {}

    static HINSTANCE release_in_use_locked(DWORD target_kl)
    {
        HINSTANCE to_free = nullptr;
        auto it = installed_imes.find(target_kl);
        if (it != installed_imes.end()) {
            if (it->second.in_use > 0) it->second.in_use--;
            if (it->second.in_use == 0) {
                it->second.deferred_cleanup = false;
                if (it->second.mod &&
                    (it->second.unload_pending || it->second.erase_on_unload ||
                     (!it->second.pinned && (it->second.info.fdwProperty & IME_PROP_END_UNLOAD_)))) {
                    to_free = it->second.mod;
                    it->second.mod = nullptr;
                    it->second.unload_pending = false;
                }
                if (it->second.erase_on_unload) {
                    installed_imes.erase(it);
                    if (__atomic_load_n(&tt_imm_has_installed, __ATOMIC_RELAXED) > 0)
                        __atomic_sub_fetch(&tt_imm_has_installed, 1, __ATOMIC_RELEASE);
                }
            }
        }
        return to_free;
    }

    static void release_in_use_unwind(void *hkl)
    {
        DWORD target_kl = (DWORD)(uintptr_t)hkl;
        if (!target_kl) return;
        tt_mutex_lock_plain(&imm_lock);
        auto it = installed_imes.find(target_kl);
        if (it != installed_imes.end()) {
            if (it->second.in_use > 0) it->second.in_use--;
            if (it->second.in_use == 0) {
                bool need_unload = it->second.mod &&
                    (it->second.unload_pending || it->second.erase_on_unload ||
                     (!it->second.pinned && (it->second.info.fdwProperty & IME_PROP_END_UNLOAD_)));
                if (need_unload) it->second.unload_pending = true;
                if (need_unload || it->second.erase_on_unload) {
                    it->second.deferred_cleanup = true;
                    has_deferred_imm.store(true, std::memory_order_release);
                }
            }
        }
        tt_mutex_unlock_plain(&imm_lock);
    }

    static void detach_ui_windows_for_hkl(DWORD kl_target)
    {
        tt::BoxVec<std::pair<DWORD, HWND>> stale_uis;
        if (!stale_uis.v) return;
        {
            tt::SysvScopedLock l(imm_lock);
            for (auto &kv : ime_windows) {
                if (kv.second.ui_hkl == kl_target && kv.second.ui_wnd) {
                    if (tt::try_vec_grow(*stale_uis.v, stale_uis.v->size() + 1)) {
                        stale_uis.v->push_back({ kv.first, kv.second.ui_wnd });
                        kv.second.ui_wnd = nullptr;
                        kv.second.ui_hkl = 0;
                    }
                }
            }
        }
        if (stale_uis.v->empty()) return;
        DWORD cur_tid = current_tid();
        auto dw = api<BOOL (WINAPI *)(HWND), "user32", "DestroyWindow">();
        auto pm = api<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "PostMessageW">();
        for (auto &[wtid, ui] : *stale_uis.v) {
            if (!tt_window_get(ui)) continue;
            if (wtid == cur_tid) { if (dw) dw(ui); }
            else if (pm) pm(ui, 0x0010 /* WM_CLOSE */, 0, 0);
        }
    }

    static void free_lib_node_unwind(void *p)
    {
        auto *n = (DeferredFreeLib *)p;
        if (!n) return;
        tt_mutex_lock_plain(&imm_lock);
        n->next = deferred_free_libs_head;
        deferred_free_libs_head = n;
        has_deferred_imm.store(true, std::memory_order_release);
        tt_mutex_unlock_plain(&imm_lock);
    }

    static void unload_mod_guarded(HINSTANCE m, tt::UnwindUndo *fl_undo, DeferredFreeLib *fl_node)
    {
        if (!m) {
            if (fl_undo) { tt::NoStop ns; fl_undo->end(); }
            delete fl_node;
            return;
        }
        auto gpa = api<void *(WINAPI *)(HINSTANCE, const char *), "kernel32", "GetProcAddress">();
        auto fl = api<BOOL (WINAPI *)(HINSTANCE), "kernel32", "FreeLibrary">();
        if (gpa) {
            auto destroy = (BOOL (WINAPI *)(UINT))gpa(m, "ImeDestroy");
            if (destroy && tt_code_callable((const void *)destroy)) { tt::AppCall ac; destroy(0); }
        }
        if (fl_undo) { tt::NoStop ns; fl_undo->end(); }
        delete fl_node;
        if (fl) fl(m);
    }

    static void unload_mod(HINSTANCE m)
    {
        if (!m) return;
        tt::UnwindUndo fl_undo(nullptr, free_lib_node_unwind, /*at_end=*/true);
        DeferredFreeLib *fl_node = new (std::nothrow) DeferredFreeLib{ m, nullptr };
        if (fl_node) { tt::NoStop ns; fl_undo.held(fl_node); }
        unload_mod_guarded(m, &fl_undo, fl_node);
    }

    bool acquire(void *hkl, bool pin = false)
    {
        drain_deferred_imm();
        kl = (DWORD)(uintptr_t)hkl;
        auto llw = api<HINSTANCE (WINAPI *)(LPCWSTR), "kernel32", "LoadLibraryW">();
        auto gpa = api<void *(WINAPI *)(HINSTANCE, const char *), "kernel32", "GetProcAddress">();
        auto fl = api<BOOL (WINAPI *)(HINSTANCE), "kernel32", "FreeLibrary">();
        HINSTANCE m = nullptr;
        {
            tt::BoxVec<WCHAR> path_buf;
            if (!path_buf.v) return false;
            {
                tt::SysvScopedLock l(imm_lock);
                auto it = installed_imes.find(kl);
                if (it == installed_imes.end() || it->second.erase_on_unload) return false;
                if (it->second.mod) {
                    mod = it->second.mod;
                    info = it->second.info;
                    if (pin) it->second.pinned = true;
                    it->second.unload_pending = false;
                    it->second.deferred_cleanup = false;
                    it->second.in_use++;
                    active = true;
                    undo.held((void *)(uintptr_t)kl);
                    return true;
                }
                if (!llw || !gpa) return false;
                if (!tt::try_vec_grow(*path_buf.v, it->second.path.size() + 1)) return false;
                path_buf.v->assign(it->second.path.begin(), it->second.path.end());
                path_buf.v->push_back(0);
            }
            m = llw(path_buf.v->data());
        }
        if (!m) return false;
        tt::UnwindUndo mod_undo(nullptr, free_lib_node_unwind, /*at_end=*/true);
        DeferredFreeLib *mod_node = new (std::nothrow) DeferredFreeLib{ m, nullptr };
        if (mod_node) { tt::NoStop ns; mod_undo.held(mod_node); }
        IMEINFO_ ii = {};
        WCHAR uic[64] = {};
        auto inquire = (BOOL (WINAPI *)(IMEINFO_ *, WCHAR *, DWORD))gpa(m, "ImeInquire");
        if (inquire && tt_code_callable((const void *)inquire)) {
            BOOL ok;
            { tt::AppCall ac; ok = inquire(&ii, uic, 0); }
            if (!ok) {
                { tt::NoStop ns; mod_undo.end(); }
                delete mod_node;
                if (fl) fl(m);
                return false;
            }
        }
        std::u16string ui_cls;
        if (ii.fdwProperty & IME_PROP_UNICODE_) {
            size_t ulen = 0;
            while (ulen < 63 && uic[ulen]) ulen++;
            ui_cls.assign((const char16_t *)uic, ulen);
        } else {
            const char *auic = (const char *)uic;
            size_t ulen = strnlen(auic, sizeof(uic) - 1);
            ui_cls = from_acp(auic, (int)ulen);
        }
        HINSTANCE dup = nullptr;
        DeferredFreeLib *drop_node = nullptr;
        {
            tt::SysvScopedLock l(imm_lock);
            auto it = installed_imes.find(kl);
            if (it == installed_imes.end() || it->second.erase_on_unload) {
                dup = m;
            } else if (it->second.mod) {
                dup = m;
                mod = it->second.mod;
                info = it->second.info;
                if (pin) it->second.pinned = true;
                it->second.unload_pending = false;
                it->second.deferred_cleanup = false;
                it->second.in_use++;
                active = true;
                undo.held((void *)(uintptr_t)kl);
            } else {
                it->second.mod = m;
                mod_undo.end();
                drop_node = mod_node;
                mod_node = nullptr;
                it->second.info = ii;
                it->second.info_cached = true;
                it->second.ui_class = std::move(ui_cls);
                if (pin) it->second.pinned = true;
                it->second.unload_pending = false;
                it->second.deferred_cleanup = false;
                it->second.in_use++;
                mod = m;
                info = ii;
                active = true;
                undo.held((void *)(uintptr_t)kl);
            }
        }
        delete drop_node;
        if (dup) unload_mod_guarded(dup, &mod_undo, mod_node);
        return active;
    }

    void *proc(const char *name) const
    {
        if (!mod) return nullptr;
        auto gpa = api<void *(WINAPI *)(HINSTANCE, const char *), "kernel32", "GetProcAddress">();
        void *fn = gpa ? gpa(mod, name) : nullptr;
        return tt_code_callable(fn) ? fn : nullptr;
    }

    ~ime_mod_guard()
    {
        if (!active) return;
        active = false;
        /* Host-only destructor: decrement in_use and defer UI detach / FreeLibrary to drain_deferred_imm(). */
        tt::SysvScopedLock l(imm_lock);
        auto it = installed_imes.find(kl);
        if (it != installed_imes.end()) {
            if (it->second.in_use > 0) it->second.in_use--;
            if (it->second.in_use == 0) {
                bool need_unload = it->second.mod &&
                    (it->second.unload_pending || it->second.erase_on_unload ||
                     (!it->second.pinned && (it->second.info.fdwProperty & IME_PROP_END_UNLOAD_)));
                if (need_unload) it->second.unload_pending = true;
                if (need_unload || it->second.erase_on_unload) {
                    it->second.deferred_cleanup = true;
                    has_deferred_imm.store(true, std::memory_order_release);
                }
            }
        }
        undo.end();
    }
};

namespace {
void repush_retired_snaps_unwind(void *p)
{
    auto *cur = static_cast<ImcSnap *>(p);
    if (!cur) return;
    ImcSnap *tail = cur;
    while (tail->next_retired) tail = tail->next_retired;
    tt_mutex_lock_plain(&imm_lock);
    tail->next_retired = deferred_del_snaps_head;
    deferred_del_snaps_head = cur;
    has_retired_imm_host.store(true, std::memory_order_release);
    tt_retire_drain_mark(&imm_retire_hook);
    tt_mutex_unlock_plain(&imm_lock);
}
void repush_retired_imcs_unwind(void *p)
{
    auto *cur = static_cast<imc *>(p);
    if (!cur) return;
    imc *tail = cur;
    while (tail->next_retired) tail = tail->next_retired;
    tt_mutex_lock_plain(&imm_lock);
    tail->next_retired = deferred_del_imcs_head;
    deferred_del_imcs_head = cur;
    has_retired_imm_host.store(true, std::memory_order_release);
    tt_retire_drain_mark(&imm_retire_hook);
    tt_mutex_unlock_plain(&imm_lock);
}
void drain_retired_imm_host(void)
{
    if (__builtin_expect(!has_retired_imm_host.load(std::memory_order_acquire), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending, 0)) {
        tt_retire_drain_mark(&imm_retire_hook);
        return;
    }
    bool has_teb = tt_thread_has_teb();
    DWORD saved_err = has_teb ? tt_get_last_error() : 0;
    tt::UnwindUndo err_u(has_teb ? &saved_err : nullptr, [](void *e) {
        if (e && !tt_unwind_ending && tt_thread_has_teb()) tt_set_last_error(*static_cast<DWORD *>(e));
    });
    for (;;) {
        ImcSnap *snaps = nullptr;
        imc *imcs = nullptr;
        bool more_imcs = false;
        tt::UnwindUndo snap_u(nullptr, repush_retired_snaps_unwind, /*at_end=*/true);
        tt::UnwindUndo imc_u(nullptr, repush_retired_imcs_unwind, /*at_end=*/true);
        {
            tt::SysvScopedLock l(imm_lock);
            if (deferred_del_snaps_head) {
                snaps = deferred_del_snaps_head;
                deferred_del_snaps_head = nullptr;
                snap_u.held(snaps);
            }
            if (has_teb && deferred_del_imcs_head) {
                imcs = deferred_del_imcs_head;
                deferred_del_imcs_head = nullptr;
                imc_u.held(imcs);
            } else {
                more_imcs = deferred_del_imcs_head != nullptr;
            }
            if (!more_imcs && !deferred_del_snaps_head && !deferred_del_imcs_head)
                has_retired_imm_host.store(false, std::memory_order_release);
        }
        if (!snaps && !imcs) {
            snap_u.end();
            imc_u.end();
            if (more_imcs) tt_retire_drain_mark(&imm_retire_hook);
            break;
        }
        while (snaps) {
            tt::NoStop ns;
            ImcSnap *cur = snaps;
            snaps = cur->next_retired;
            cur->next_retired = nullptr;
            snap_u.held(snaps);
            delete cur;
        }
        snap_u.end();
        while (imcs) {
            imc *cur = imcs;
            tt::UnwindUndo cur_u(nullptr, repush_retired_imcs_unwind, /*at_end=*/true);
            {
                tt::NoStop ns;
                imcs = cur->next_retired;
                cur->next_retired = nullptr;
                cur_u.held(cur);
                imc_u.held(imcs);
            }
            destroy_imc_imccs(cur);
            {
                tt::NoStop ns;
                cur_u.end();
                tt::kill_magic(cur->magic);
                delete cur;
            }
        }
        imc_u.end();
    }
    if (has_teb) {
        err_u.end();
        tt_set_last_error(saved_err);
    }
}
}

static void drain_deferred_imm()
{
    if (__builtin_expect(!has_deferred_imm.load(std::memory_order_acquire), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
    drain_retired_imm_host();
    auto fl = api<BOOL (WINAPI *)(HINSTANCE), "kernel32", "FreeLibrary">();
    for (;;) {
        DeferredFreeLib *n = nullptr;
        tt::UnwindUndo fl_u(nullptr, ime_mod_guard::free_lib_node_unwind, /*at_end=*/true);
        {
            tt::SysvScopedLock l(imm_lock);
            n = deferred_free_libs_head;
            if (n) {
                deferred_free_libs_head = n->next;
                n->next = nullptr;
                fl_u.held(n);
            }
        }
        if (!n) break;
        HINSTANCE m = n->mod;
        { tt::NoStop ns; fl_u.end(); }
        delete n;
        if (fl && m) fl(m);
    }
    for (;;) {
        DWORD kl = 0;
        HINSTANCE m = nullptr;
        DeferredFreeLib *fl_node = nullptr;
        bool found = false;
        tt::UnwindUndo fl_undo(nullptr, ime_mod_guard::free_lib_node_unwind, /*at_end=*/true);
        {
            tt::SysvScopedLock l(imm_lock);
            for (auto it = installed_imes.begin(); it != installed_imes.end(); ++it) {
                if (it->second.deferred_cleanup && it->second.in_use == 0) {
                    kl = it->first;
                    found = true;
                    m = ime_mod_guard::release_in_use_locked(kl);
                    if (m) {
                        fl_node = new (std::nothrow) DeferredFreeLib{ m, nullptr };
                        if (fl_node) fl_undo.held(fl_node);
                    }
                    break;
                }
            }
            if (!found) {
                if (!deferred_del_imcs_head && !deferred_del_snaps_head && !deferred_free_libs_head)
                    has_deferred_imm.store(false, std::memory_order_release);
                break;
            }
        }
        if (m) {
            ime_mod_guard::detach_ui_windows_for_hkl(kl);
            ime_mod_guard::unload_mod_guarded(m, &fl_undo, fl_node);
        }
    }
}

static void unselect_ime_for_imc(DWORD sel_kl, void *himc)
{
    void *sel_hkl = (void *)(intptr_t)(int32_t)sel_kl;
    ime_mod_guard g;
    if (g.acquire(sel_hkl)) {
        if (auto sfn = (BOOL (WINAPI *)(void *, BOOL))g.proc("ImeSelect")) {
            tt::AppCall ac;
            sfn(himc, FALSE);
        }
    }
}

namespace {
bool active_ime_is_unicode(void *hkl)
{
    if (!hkl) hkl = tt_user_thread_hkl();
    DWORD kl = (DWORD)(uintptr_t)hkl;
    tt::SysvScopedLock l(imm_lock);
    auto it = installed_imes.find(kl);
    if (it != installed_imes.end() && it->second.mod)
        return (it->second.info.fdwProperty & IME_PROP_UNICODE_) != 0;
    return true;
}

bool notify_active_ime(void *himc, DWORD action, DWORD index, DWORD value, BOOL *out)
{
    void *hkl = tt_user_thread_hkl();
    ime_mod_guard g;
    if (!g.acquire(hkl)) return false;
    auto fn = (BOOL (WINAPI *)(void *, DWORD, DWORD, DWORD))g.proc("NotifyIME");
    BOOL r = FALSE;
    if (fn) {
        tt::AppCall ac;
        r = fn(himc, action, index, value);
    }
    if (out) *out = r;
    return true;
}

/* the input context the thread's IME user interface window works on; then sync_ui_himc(tid) without imm_lock */
void update_ui_himc_locked(DWORD tid, void *himc)
{
    auto it = ime_windows.find(tid);
    if (it != ime_windows.end()) it->second.ui_himc = himc;
}
/* Not under imm_lock: for a window of another thread SetWindowLongPtrW takes win_lock, and user32 asks for imm_lock under
 * win_lock (tt_imm_is_ime_window; bug: both threads waited for each other for good). */
void sync_ui_himc(DWORD tid)
{
    HWND last_ui = nullptr;
    void *last = nullptr;
    for (;;) {   /* once more if it changed meanwhile: of two threads' calls the later change stays */
        HWND ui = nullptr;
        void *himc = nullptr;
        {
            tt::SysvScopedLock l(imm_lock);
            auto it = ime_windows.find(tid);
            if (it != ime_windows.end()) { ui = it->second.ui_wnd; himc = it->second.ui_himc; }
        }
        if (!ui || (ui == last_ui && himc == last) || !tt_window_get(ui)) return;
        auto swl = api<LONG_PTR (WINAPI *)(HWND, int, LONG_PTR), "user32", "SetWindowLongPtrW">();
        if (!swl) return;
        swl(ui, 0 /* IMMGWL_IMC */, (LONG_PTR)himc);
        last_ui = ui; last = himc;
    }
}

void sync_ime_ui_window(DWORD tid, void *hkl)
{
    DWORD kl = (DWORD)(uintptr_t)hkl;
    HWND def = nullptr, old_ui = nullptr;
    HINSTANCE mod = nullptr;
    void *cur_himc = nullptr;
    bool has_loaded = false;
    {
        tt::SysvScopedLock l(imm_lock);
        auto wit = ime_windows.find(tid);
        if (wit == ime_windows.end() || !wit->second.def_wnd || !tt_window_get(wit->second.def_wnd))
            return;
        def = wit->second.def_wnd;
        if (wit->second.ui_hkl == kl && wit->second.ui_wnd && tt_window_get(wit->second.ui_wnd))
            return;
        old_ui = wit->second.ui_wnd;
        wit->second.ui_wnd = nullptr;
        wit->second.ui_hkl = 0;
        cur_himc = wit->second.ui_himc ? wit->second.ui_himc : default_imc_for_locked(tid);
        auto iit = installed_imes.find(kl);
        has_loaded = (iit != installed_imes.end() && !iit->second.erase_on_unload &&
                      iit->second.mod && !iit->second.ui_class.empty());
    }
    DWORD saved_err = tt_get_last_error();
    if (old_ui && tt_window_get(old_ui)) {
        auto dw = api<BOOL (WINAPI *)(HWND), "user32", "DestroyWindow">();
        if (dw) dw(old_ui);
    }
    if (has_loaded && def && tt_window_get(def)) {
        ime_mod_guard g;
        if (g.acquire(hkl)) {
            tt::BoxVec<WCHAR> ui_cls;
            if (ui_cls.v) {
                tt::SysvScopedLock l(imm_lock);
                auto iit = installed_imes.find(kl);
                if (iit != installed_imes.end() && iit->second.mod && !iit->second.ui_class.empty() &&
                    tt::try_vec_grow(*ui_cls.v, iit->second.ui_class.size() + 1)) {
                    ui_cls.v->assign(iit->second.ui_class.begin(), iit->second.ui_class.end());
                    ui_cls.v->push_back(0);
                    mod = iit->second.mod;
                }
            }
            if (ui_cls.v && ui_cls.v->size() > 1 && mod && tt_window_get(def)) {
                tt::UnwindUndo create_undo(nullptr, clear_creating_ime_tid_unwind, /*at_end=*/true);
                bool pushed = false;
                {
                    tt::SysvScopedLock l(imm_lock);
                    pushed = creating_ime_tid_push_locked(tid);
                    if (pushed) create_undo.held((void *)(uintptr_t)tid);
                }
                if (pushed) {
                    HWND ui = api<HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *), "user32", "CreateWindowExW">()(
                        0, ui_cls.v->data(), (const WCHAR *)u"",
                        0x88000000u /* WS_POPUP | WS_DISABLED */, 0, 0, 0, 0, def, nullptr, mod, nullptr);
                    {
                        tt::SysvScopedLock l(imm_lock);
                        creating_ime_tid_erase_one_locked(tid);
                        create_undo.end();
                    }
                    if (ui) {
                        auto swl = api<LONG_PTR (WINAPI *)(HWND, int, LONG_PTR), "user32", "SetWindowLongPtrW">();
                        if (swl) swl(ui, 0 /* IMMGWL_IMC */, (LONG_PTR)cur_himc);
                        tt::SysvScopedLock l(imm_lock);
                        auto wit = ime_windows.find(tid);
                        if (wit != ime_windows.end() && wit->second.def_wnd == def) {
                            wit->second.ui_wnd = ui;
                            wit->second.ui_hkl = kl;
                        }
                    }
                }
            }
        }
    }
    tt_set_last_error(saved_err);
}
}   // namespace

static void *stage_guest_pair(bool has_a, const void *a, size_t a_bytes, size_t a_nul,
                              bool has_b, const void *b, size_t b_bytes, size_t b_nul,
                              const void **out_a, const void **out_b)
{
    *out_a = nullptr;
    *out_b = nullptr;
    if (!has_a && !has_b) return nullptr;
    size_t sz_a = 0, sz_b = 0, total = 0;
    if (has_a) {
        if (!tt::checked_add(a_bytes, a_nul, &sz_a) || !tt::checked_add(sz_a, (size_t)7u, &sz_a)) return nullptr;
        sz_a &= ~(size_t)7u;
        if (!sz_a) sz_a = 8u;
    }
    if (has_b) {
        if (!tt::checked_add(b_bytes, b_nul, &sz_b) || !tt::checked_add(sz_b, (size_t)7u, &sz_b)) return nullptr;
        sz_b &= ~(size_t)7u;
        if (!sz_b) sz_b = 8u;
    }
    if (!tt::checked_add(sz_a, sz_b, &total)) return nullptr;
    BYTE *blk = (BYTE *)tt_heap_alloc(total, true);
    if (!blk) return nullptr;
    if (has_a) {
        if (a_bytes) memcpy(blk, a, a_bytes);
        *out_a = blk;
    }
    if (has_b) {
        if (b_bytes) memcpy(blk + sz_a, b, b_bytes);
        *out_b = blk + sz_a;
    }
    return blk;
}

static BOOL call_ime_set_comp(void *himc, DWORD index, const void *comp, DWORD clen, const void *read, DWORD rlen, bool ansi)
{
    void *hkl = tt_user_thread_hkl();
    ime_mod_guard g;
    if (!g.acquire(hkl)) return -1;
    auto fn = (BOOL (WINAPI *)(void *, DWORD, const void *, DWORD, const void *, DWORD))g.proc("ImeSetCompositionString");
    if (!fn) return FALSE;
    bool ime_u = (g.info.fdwProperty & IME_PROP_UNICODE_) != 0;
    bool caller_u = !ansi;
    if (caller_u == ime_u) { tt::AppCall ac; return fn(himc, index, comp, clen, read, rlen); }
    if (index == SCS_SETSTR) {
        const void *gc = nullptr, *gr = nullptr;
        DWORD gclen = 0, grlen = 0;
        void *blk = nullptr;
        if (caller_u && !ime_u) {
            tt::TryBuf ca, ra;
            if (comp && clen) {
                if (!tt_mem_readable(comp, clen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
                tt::Malloc<WCHAR> cw((WCHAR *)malloc(clen));
                if (!cw) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                if (!tt_peek_copy(cw.get(), comp, clen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
                if (!try_to_acp(cw.get(), clen / sizeof(WCHAR), &ca) || ca.size() > UINT32_MAX) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
                }
            }
            if (read && rlen) {
                if (!tt_mem_readable(read, rlen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
                tt::Malloc<WCHAR> rw((WCHAR *)malloc(rlen));
                if (!rw) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                if (!tt_peek_copy(rw.get(), read, rlen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
                if (!try_to_acp(rw.get(), rlen / sizeof(WCHAR), &ra) || ra.size() > UINT32_MAX) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
                }
            }
            gclen = (DWORD)ca.size();
            grlen = (DWORD)ra.size();
            blk = stage_guest_pair(comp != nullptr, ca.data(), ca.size(), 1, read != nullptr, ra.data(), ra.size(), 1, &gc, &gr);
        } else {
            tt::TryBuf cw, rw;
            if (comp && clen) {
                if (!tt_mem_readable(comp, clen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
                tt::Malloc<char> ca((char *)malloc(clen));
                if (!ca) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                if (!tt_peek_copy(ca.get(), comp, clen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
                if (!try_from_acp(ca.get(), clen, &cw) || cw.size() > UINT32_MAX) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
                }
            }
            if (read && rlen) {
                if (!tt_mem_readable(read, rlen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
                tt::Malloc<char> ra((char *)malloc(rlen));
                if (!ra) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                if (!tt_peek_copy(ra.get(), read, rlen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
                if (!try_from_acp(ra.get(), rlen, &rw) || rw.size() > UINT32_MAX) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
                }
            }
            gclen = (DWORD)cw.size();
            grlen = (DWORD)rw.size();
            blk = stage_guest_pair(comp != nullptr, cw.data(), cw.size(), 2, read != nullptr, rw.data(), rw.size(), 2, &gc, &gr);
        }
        if ((comp || read) && !blk) return FALSE;
        tt::UnwindUndo u_blk(blk, tt_heap_free);
        BOOL ret;
        { tt::AppCall ac; ret = fn(himc, index, gc, gclen, gr, grlen); }
        u_blk.end();
        if (blk) tt_heap_free(blk);
        return ret;
    }
    tt::AppCall ac;
    return fn(himc, index, comp, clen, read, rlen);
}

static UINT copy_u16_to_acp_buf(const WCHAR *w, size_t wlen, char *buf, UINT n)
{
    std::string a = to_acp(std::u16string((const char16_t *)w, wlen));
    if (!buf || n == 0) return (UINT)a.size();
    if (n == 1) {
        char z = 0;
        (void)tt_poke_copy(buf, &z, 1);
        return 0;
    }
    if ((size_t)n > a.size()) {
        if (!tt_poke_copy(buf, a.data(), a.size() + 1)) return 0;
        return (UINT)a.size();
    }
    char stack_tmp[512];
    char *tmp = (size_t)n <= sizeof(stack_tmp) ? stack_tmp : (char *)malloc(n);
    if (!tmp) return 0;
    tt_utf16_to_acp_cut(w, wlen, tmp, n);
    size_t len = strnlen(tmp, (size_t)n - 1);
    UINT ret = 0;
    char nul = 0;
    if (tt_mem_writable(buf, len + 1) && (!len || tt_poke_copy(buf, tmp, len)) && tt_poke_copy(buf + len, &nul, 1))
        ret = (UINT)len;
    if (tmp != stack_tmp) free(tmp);
    return ret;
}

static WINAPI UINT tt_ImmGetIMEFileNameA(void *hkl, char *buf, UINT n)
{
    DWORD kl = (DWORD)(uintptr_t)hkl;
    std::u16string name;
    {
        tt::SysvScopedLock l(imm_lock);
        auto it = installed_imes.find(kl);
        if (it != installed_imes.end()) name = it->second.filename;
    }
    if (name.empty()) { if (buf && n && tt_mem_writable(buf, 1)) buf[0] = 0; return 0; }
    return copy_u16_to_acp_buf((const WCHAR *)name.data(), name.size(), buf, n);
}
static WINAPI DWORD tt_ImmGetProperty(void *hkl, DWORD index)
{
    if (!hkl) return 0;
    DWORD kl = (DWORD)(uintptr_t)hkl;
    IMEINFO_ cached_info = {};
    bool have_cached = false;
    {
        tt::SysvScopedLock l(imm_lock);
        auto it = installed_imes.find(kl);
        if (it != installed_imes.end() && it->second.info_cached) {
            cached_info = it->second.info;
            have_cached = true;
        }
    }
    if (!have_cached) {
        ime_mod_guard g;
        if (g.acquire(hkl)) {
            cached_info = g.info;
            have_cached = true;
        }
    }
    if (have_cached) {
        switch (index) {
        case (DWORD)-4 /* IGP_GETIMEVERSION */: return 0x00040000u;
        case 4 /* IGP_PROPERTY */: return cached_info.fdwProperty;
        case 8 /* IGP_CONVERSION */: return cached_info.fdwConversionCaps;
        case 12 /* IGP_SENTENCE */: return cached_info.fdwSentenceCaps;
        case 16 /* IGP_UI */: return cached_info.fdwUICaps;
        case 20 /* IGP_SETCOMPSTR */: return cached_info.fdwSCSCaps;
        case 24 /* IGP_SELECT */: return cached_info.fdwSelectCaps;
        default: return 0;
        }
    }
    if (index == (DWORD)-4 /* IGP_GETIMEVERSION */) return 0x00040000u;
    if (index == 4 /* IGP_PROPERTY */) {
        if (real_ime(hkl)) return IME_PROP_UNICODE_ | IME_PROP_AT_CARET_ | IME_PROP_COMPLETE_ON_UNSELECT_;
        return IME_PROP_UNICODE_ | IME_PROP_AT_CARET_;
    }
    if (!real_ime(hkl)) return 0;
    switch (index) {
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
        tt::SysvScopedLock l(imm_lock);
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
    switch (msg) {
    case WM_IME_STARTCOMPOSITION:
    case WM_IME_ENDCOMPOSITION:
    case WM_IME_COMPOSITION:
    case WM_IME_SETCONTEXT:
    case WM_IME_NOTIFY:
    case WM_IME_COMPOSITIONFULL:
    case WM_IME_SELECT:
    case WM_IME_SYSTEM:
        return true;
    default:
        return false;
    }
}
} // namespace

static WINAPI UINT tt_ImmGetDescriptionW(void *hkl, LPWSTR lpszDescription, UINT uBufLen)
{
    std::u16string desc = ime_description_for(hkl);
    if (desc.empty()) {
        if (lpszDescription && uBufLen) { WCHAR z = 0; (void)tt_poke_copy(lpszDescription, &z, sizeof z); }
        return 0;
    }
    if (!lpszDescription || uBufLen == 0) return (UINT)desc.size();
    UINT copy = (UINT)std::min(desc.size(), (size_t)(uBufLen - 1));
    WCHAR nul = 0;
    if (!tt_mem_writable(lpszDescription, ((size_t)copy + 1) * sizeof(WCHAR)) ||
        (copy && !tt_poke_copy(lpszDescription, desc.data(), copy * sizeof(WCHAR))) ||
        !tt_poke_copy(lpszDescription + copy, &nul, sizeof(WCHAR))) return 0;
    return copy;
}

static WINAPI UINT tt_ImmGetDescriptionA(void *hkl, LPSTR lpszDescription, UINT uBufLen)
{
    std::u16string desc = ime_description_for(hkl);
    if (desc.empty()) {
        if (lpszDescription && uBufLen && tt_mem_writable(lpszDescription, 1)) lpszDescription[0] = 0;
        return 0;
    }
    return copy_u16_to_acp_buf((const WCHAR *)desc.c_str(), desc.size(), lpszDescription, uBufLen);
}

static WINAPI BOOL tt_ImmConfigureIMEW(void *hkl, HWND hwnd, DWORD dwMode, void *lpData)
{
    if (!hwnd || !tt_window_get(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!hkl) return FALSE;
    ime_mod_guard g;
    if (g.acquire(hkl)) {
        auto fn = (BOOL (WINAPI *)(void *, HWND, DWORD, void *))g.proc("ImeConfigure");
        if (!fn) return FALSE;
        tt::AppCall ac;
        return fn(hkl, hwnd, dwMode, lpData);
    }
    return FALSE;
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
static WINAPI BOOL tt_ImmEnumInputContext(DWORD idThread, IMCENUMPROC_ lpfn, LPARAM lParam)
{
    drain_deferred_imm();
    if (!lpfn) return FALSE;
    if (!valid_own_tid(idThread)) return FALSE;
    if (!tt_code_callable((const void *)lpfn)) return FALSE;
    DWORD target_tid = (idThread == 0) ? current_tid() : idThread;
    ImcSnap *snap_box = nullptr;
    tt::UnwindUndo snap_undo(nullptr, drop_imc_snap_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(imm_lock);
        snap_box = new (std::nothrow) ImcSnap();
        if (!snap_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        std::vector<imc *> *snap = &snap_box->v;
        bool oom = false;
        auto add_snap = [&](imc *p) -> bool {
            if (!tt::try_vec_grow(*snap, snap->size() + 1u)) { oom = true; return false; }
            p->refs++;
            snap->push_back(p);
            return true;
        };
        if (target_tid == (DWORD)-1) {
            if (imc *d = default_imc_for_locked(current_tid())) add_snap(d);
            for (auto &kv : thread_default_imcs) {
                if (oom) break;
                if (kv.first != current_tid() && kv.second) add_snap(kv.second);
            }
        } else {
            if (imc *d = default_imc_for_locked(target_tid)) add_snap(d);
        }
        if (!oom) {
            for (imc *c : live_imcs) {
                if (target_tid == (DWORD)-1 || c->tid == 0 || c->tid == target_tid) {
                    if (!add_snap(c)) break;
                }
            }
        }
        if (oom) {
            for (imc *c : *snap) c->refs--;
            delete snap_box;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        snap_undo.held(snap_box);
    }
    std::vector<imc *> *snap = &snap_box->v;
    BOOL ret = TRUE;
    for (size_t i = 0; i < snap->size(); i++) {
        BOOL cont;
        { tt::AppCall ac; cont = lpfn((*snap)[i], lParam); }
        if (!cont) { ret = FALSE; break; }
    }
    bool retired = false;
    {
        tt::SysvScopedLock l(imm_lock);
        snap_undo.end();
        for (imc *c : *snap) {
            if (--c->refs == 0) { retire_imc_locked(c); retired = true; }
        }
    }
    delete snap_box;
    if (retired) drain_retired_imm_host();
    return ret;
}

static BOOL call_ime_reg_word(void *hkl, const void *reading, DWORD style, const void *word, bool wide, bool unregister)
{
    ime_mod_guard g;
    if (!g.acquire(hkl)) return -1;
    auto fn = (BOOL (WINAPI *)(const void *, DWORD, const void *))g.proc(unregister ? "ImeUnregisterWord" : "ImeRegisterWord");
    if (!fn) return FALSE;
    bool ime_u = (g.info.fdwProperty & IME_PROP_UNICODE_) != 0;
    if (wide == ime_u) { tt::AppCall ac; return fn(reading, style, word); }
    const void *gr = nullptr, *gw = nullptr;
    void *blk = nullptr;
    if (wide && !ime_u) {
        std::string r_a, w_a;
        if (reading) {
            std::u16string r_u16;
            if (!tt_peek_guest_wstr((const WCHAR *)reading, r_u16)) return FALSE;
            r_a = to_acp(r_u16);
        }
        if (word) {
            std::u16string w_u16;
            if (!tt_peek_guest_wstr((const WCHAR *)word, w_u16)) return FALSE;
            w_a = to_acp(w_u16);
        }
        blk = stage_guest_pair(reading != nullptr, r_a.data(), r_a.size(), 1, word != nullptr, w_a.data(), w_a.size(), 1, &gr, &gw);
    } else {
        std::u16string r_w, w_w;
        if (reading) {
            std::string r_s;
            if (!tt_peek_guest_astr((const char *)reading, r_s)) return FALSE;
            r_w = from_acp(r_s.c_str(), (int)r_s.size());
        }
        if (word) {
            std::string w_s;
            if (!tt_peek_guest_astr((const char *)word, w_s)) return FALSE;
            w_w = from_acp(w_s.c_str(), (int)w_s.size());
        }
        blk = stage_guest_pair(reading != nullptr, r_w.data(), r_w.size() * 2, 2, word != nullptr, w_w.data(), w_w.size() * 2, 2, &gr, &gw);
    }
    if ((reading || word) && !blk) return FALSE;
    tt::UnwindUndo u_blk(blk, tt_heap_free);
    BOOL ret;
    { tt::AppCall ac; ret = fn(gr, style, gw); }
    u_blk.end();
    if (blk) tt_heap_free(blk);
    return ret;
}

static WINAPI BOOL tt_ImmRegisterWordW(void *hkl, LPCWSTR lpszReading, DWORD dwStyle, LPCWSTR lpszRegister)
{
    BOOL dr = call_ime_reg_word(hkl, lpszReading, dwStyle, lpszRegister, true, false);
    if (dr != -1) return dr;
    if (!real_ime(hkl) || !lpszRegister) return FALSE;
    std::u16string rd, wd;
    if (!tt_peek_guest_wstr(lpszRegister, wd) || wd.empty()) return FALSE;
    if (!tt_peek_guest_wstr(lpszReading, rd, true)) return FALSE;
    DWORD kl = (DWORD)(uintptr_t)hkl;
    tt::SysvScopedLock l(imm_lock);
    for (const auto &rw : registered_words)
        if (rw.hkl == kl && rw.style == dwStyle && rw.reading == rd && rw.word == wd) return TRUE;
    if (!tt::try_vec_grow(registered_words, registered_words.size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    registered_words.push_back({ kl, dwStyle, std::move(rd), std::move(wd) });
    return TRUE;
}

static WINAPI BOOL tt_ImmRegisterWordA(void *hkl, LPCSTR lpszReading, DWORD dwStyle, LPCSTR lpszRegister)
{
    BOOL dr = call_ime_reg_word(hkl, lpszReading, dwStyle, lpszRegister, false, false);
    if (dr != -1) return dr;
    if (!real_ime(hkl)) return FALSE;
    std::string rd_a, wd_a;
    if (!lpszRegister || !tt_peek_guest_astr(lpszRegister, wd_a) || wd_a.empty()) return FALSE;
    if (!tt_peek_guest_astr(lpszReading, rd_a, true)) return FALSE;
    std::u16string rd = lpszReading ? from_acp(rd_a.c_str(), (int)rd_a.size()) : u"";
    std::u16string wd = from_acp(wd_a.c_str(), (int)wd_a.size());
    return tt_ImmRegisterWordW(hkl, lpszReading ? (LPCWSTR)rd.c_str() : nullptr, dwStyle, (LPCWSTR)wd.c_str());
}

static WINAPI [[gnu::noipa]] BOOL tt_ImmUnregisterWordW(void *hkl, LPCWSTR lpszReading, DWORD dwStyle, LPCWSTR lpszUnregister)
{
    BOOL dr = call_ime_reg_word(hkl, lpszReading, dwStyle, lpszUnregister, true, true);
    if (dr != -1) return dr;
    if (!real_ime(hkl) || !lpszUnregister) return FALSE;
    std::u16string rd, wd;
    if (!tt_peek_guest_wstr(lpszUnregister, wd)) return FALSE;
    if (!tt_peek_guest_wstr(lpszReading, rd, true)) return FALSE;
    DWORD kl = (DWORD)(uintptr_t)hkl;
    tt::SysvScopedLock l(imm_lock);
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
    std::string rd_a, wd_a;
    if (!lpszUnregister || !tt_peek_guest_astr(lpszUnregister, wd_a)) return FALSE;
    if (!tt_peek_guest_astr(lpszReading, rd_a, true)) return FALSE;
    std::u16string rd = lpszReading ? from_acp(rd_a.c_str(), (int)rd_a.size()) : u"";
    std::u16string wd = from_acp(wd_a.c_str(), (int)wd_a.size());
    return tt_ImmUnregisterWordW(hkl, lpszReading ? (LPCWSTR)rd.c_str() : nullptr, dwStyle, (LPCWSTR)wd.c_str());
}

typedef int (WINAPI *REGWORDENUMW_)(LPCWSTR, DWORD, LPCWSTR, void *);
typedef int (WINAPI *REGWORDENUMA_)(LPCSTR, DWORD, LPCSTR, void *);

struct enum_regword_thunk_a2w { REGWORDENUMW_ cb; void *user; };
static int WINAPI enum_regword_a2w_cb(LPCSTR reading, DWORD style, LPCSTR word, void *data)
{
    auto *ctx = (enum_regword_thunk_a2w *)data;
    const void *gr = nullptr, *gw = nullptr;
    void *blk = nullptr;
    {
        std::u16string r, w;
        if (reading) { std::string rs; if (tt_peek_guest_astr(reading, rs)) r = from_acp(rs.c_str(), (int)rs.size()); }
        if (word)    { std::string ws; if (tt_peek_guest_astr(word, ws))    w = from_acp(ws.c_str(), (int)ws.size()); }
        blk = stage_guest_pair(reading != nullptr, r.data(), r.size() * 2, 2, word != nullptr, w.data(), w.size() * 2, 2, &gr, &gw);
    }
    if ((reading || word) && !blk) return 0;
    tt::UnwindUndo u_blk(blk, tt_heap_free);
    int ret;
    { tt::AppCall ac; ret = ctx->cb((LPCWSTR)gr, style, (LPCWSTR)gw, ctx->user); }
    u_blk.end();
    if (blk) tt_heap_free(blk);
    return ret;
}
struct enum_regword_thunk_w2a { REGWORDENUMA_ cb; void *user; };
static int WINAPI enum_regword_w2a_cb(LPCWSTR reading, DWORD style, LPCWSTR word, void *data)
{
    auto *ctx = (enum_regword_thunk_w2a *)data;
    const void *gr = nullptr, *gw = nullptr;
    void *blk = nullptr;
    {
        std::string r, w;
        if (reading) { std::u16string rs; if (tt_peek_guest_wstr(reading, rs)) r = to_acp(rs); }
        if (word)    { std::u16string ws; if (tt_peek_guest_wstr(word, ws))    w = to_acp(ws); }
        blk = stage_guest_pair(reading != nullptr, r.data(), r.size(), 1, word != nullptr, w.data(), w.size(), 1, &gr, &gw);
    }
    if ((reading || word) && !blk) return 0;
    tt::UnwindUndo u_blk(blk, tt_heap_free);
    int ret;
    { tt::AppCall ac; ret = ctx->cb((LPCSTR)gr, style, (LPCSTR)gw, ctx->user); }
    u_blk.end();
    if (blk) tt_heap_free(blk);
    return ret;
}

static UINT call_ime_enum_reg_word(void *hkl, void *proc, const void *reading, DWORD style, const void *word, void *data, bool wide, bool *handled)
{
    *handled = false;
    ime_mod_guard g;
    if (!g.acquire(hkl)) return 0;
    *handled = true;
    auto fn = (UINT (WINAPI *)(void *, const void *, DWORD, const void *, void *))g.proc("ImeEnumRegisterWord");
    if (!fn) return 0;
    bool ime_u = (g.info.fdwProperty & IME_PROP_UNICODE_) != 0;
    if (wide == ime_u) { tt::AppCall ac; return fn(proc, reading, style, word, data); }
    const void *gr = nullptr, *gw = nullptr;
    void *blk = nullptr;
    if (wide && !ime_u) {
        {
            std::string r_a, w_a;
            if (reading) { std::u16string rs; if (!tt_peek_guest_wstr((const WCHAR *)reading, rs)) return 0; r_a = to_acp(rs); }
            if (word)    { std::u16string ws; if (!tt_peek_guest_wstr((const WCHAR *)word, ws)) return 0;    w_a = to_acp(ws); }
            blk = stage_guest_pair(reading != nullptr, r_a.data(), r_a.size(), 1, word != nullptr, w_a.data(), w_a.size(), 1, &gr, &gw);
        }
        if ((reading || word) && !blk) return 0;
        enum_regword_thunk_a2w thunk{ (REGWORDENUMW_)proc, data };
        tt::UnwindUndo u_blk(blk, tt_heap_free);
        UINT ret;
        { tt::AppCall ac; ret = fn((void *)enum_regword_a2w_cb, gr, style, gw, &thunk); }
        u_blk.end();
        if (blk) tt_heap_free(blk);
        return ret;
    }
    {
        std::u16string r_w, w_w;
        if (reading) { std::string rs; if (!tt_peek_guest_astr((const char *)reading, rs)) return 0; r_w = from_acp(rs.c_str(), (int)rs.size()); }
        if (word)    { std::string ws; if (!tt_peek_guest_astr((const char *)word, ws)) return 0;    w_w = from_acp(ws.c_str(), (int)ws.size()); }
        blk = stage_guest_pair(reading != nullptr, r_w.data(), r_w.size() * 2, 2, word != nullptr, w_w.data(), w_w.size() * 2, 2, &gr, &gw);
    }
    if ((reading || word) && !blk) return 0;
    enum_regword_thunk_w2a thunk{ (REGWORDENUMA_)proc, data };
    tt::UnwindUndo u_blk(blk, tt_heap_free);
    UINT ret;
    { tt::AppCall ac; ret = fn((void *)enum_regword_w2a_cb, gr, style, gw, &thunk); }
    u_blk.end();
    if (blk) tt_heap_free(blk);
    return ret;
}

static WINAPI UINT tt_ImmEnumRegisterWordW(void *hkl, REGWORDENUMW_ lpfnEnumProc, LPCWSTR lpszReading, DWORD dwStyle, LPCWSTR lpszRegister, void *lpData)
{
    if (!tt_code_callable((const void *)lpfnEnumProc)) return 0;
    bool handled = false;
    UINT dr = call_ime_enum_reg_word(hkl, (void *)lpfnEnumProc, lpszReading, dwStyle, lpszRegister, lpData, true, &handled);
    if (handled) return dr;
    if (!real_ime(hkl)) return 0;
    std::u16string rd_snap, wd_snap;
    if (!tt_peek_guest_wstr(lpszReading, rd_snap, true)) return 0;
    if (!tt_peek_guest_wstr(lpszRegister, wd_snap, true)) return 0;
    DWORD kl = (DWORD)(uintptr_t)hkl;
    struct FlatW { const WCHAR *r; const WCHAR *w; DWORD style; };
    BYTE *flat = nullptr;
    size_t count = 0;
    {
        std::u16string rd = std::move(rd_snap);
        std::u16string wd = std::move(wd_snap);
        std::vector<reg_word> matches;
        {
            tt::SysvScopedLock l(imm_lock);
            for (const auto &rw : registered_words) {
                if (rw.hkl != kl) continue;
                if (dwStyle && rw.style != dwStyle) continue;
                if (lpszReading && rw.reading != rd) continue;
                if (lpszRegister && rw.word != wd) continue;
                reg_word copy;
                copy.hkl = rw.hkl;
                copy.style = rw.style;
                if (!tt::try_str_reserve(copy.reading, rw.reading.size()) ||
                    !tt::try_str_reserve(copy.word, rw.word.size()) ||
                    !tt::try_vec_grow(matches, matches.size() + 1u)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return 0;
                }
                copy.reading.assign(rw.reading);
                copy.word.assign(rw.word);
                matches.push_back(std::move(copy));
            }
        }
        count = matches.size();
        if (!count) return 0;
        size_t hdr = 0;
        if (!tt::checked_mul(count, sizeof(FlatW), &hdr) || !tt::checked_add(hdr, (size_t)7u, &hdr)) return 0;
        hdr &= ~(size_t)7u;
        size_t total = hdr;
        for (const auto &rw : matches) {
            size_t rb = (rw.reading.size() + 1) * sizeof(WCHAR);
            size_t wb = (rw.word.size() + 1) * sizeof(WCHAR);
            if (!tt::checked_add(total, rb, &total) || !tt::checked_add(total, wb, &total)) return 0;
        }
        flat = (BYTE *)tt_heap_alloc(total, true);
        if (!flat) return 0;
        auto *ents = (FlatW *)flat;
        size_t off = hdr;
        for (size_t i = 0; i < count; i++) {
            const auto &rw = matches[i];
            size_t rb = (rw.reading.size() + 1) * sizeof(WCHAR);
            size_t wb = (rw.word.size() + 1) * sizeof(WCHAR);
            ents[i].r = (const WCHAR *)(flat + off);
            if (!rw.reading.empty()) memcpy(flat + off, rw.reading.data(), rw.reading.size() * sizeof(WCHAR));
            off += rb;
            ents[i].w = (const WCHAR *)(flat + off);
            if (!rw.word.empty()) memcpy(flat + off, rw.word.data(), rw.word.size() * sizeof(WCHAR));
            off += wb;
            ents[i].style = rw.style;
        }
    }
    tt::UnwindUndo u_flat(flat, tt_heap_free);
    const auto *ents = (const FlatW *)flat;
    UINT ret = 0;
    for (size_t i = 0; i < count; i++) {
        { tt::AppCall ac; ret = (UINT)lpfnEnumProc(ents[i].r, ents[i].style, ents[i].w, lpData); }
        if (!ret) break;
    }
    u_flat.end();
    tt_heap_free(flat);
    return ret;
}

static WINAPI UINT tt_ImmEnumRegisterWordA(void *hkl, REGWORDENUMA_ lpfnEnumProc, LPCSTR lpszReading, DWORD dwStyle, LPCSTR lpszRegister, void *lpData)
{
    if (!tt_code_callable((const void *)lpfnEnumProc)) return 0;
    bool handled = false;
    UINT dr = call_ime_enum_reg_word(hkl, (void *)lpfnEnumProc, lpszReading, dwStyle, lpszRegister, lpData, false, &handled);
    if (handled) return dr;
    if (!real_ime(hkl)) return 0;
    std::string rd_a, wd_a;
    if (!tt_peek_guest_astr(lpszReading, rd_a, true)) return 0;
    if (!tt_peek_guest_astr(lpszRegister, wd_a, true)) return 0;
    DWORD kl = (DWORD)(uintptr_t)hkl;
    struct FlatA { const char *r; const char *w; DWORD style; };
    BYTE *flat = nullptr;
    size_t count = 0;
    {
        std::u16string rd = lpszReading ? from_acp(rd_a.c_str(), (int)rd_a.size()) : u"";
        std::u16string wd = lpszRegister ? from_acp(wd_a.c_str(), (int)wd_a.size()) : u"";
        std::vector<reg_word> raw;
        {
            tt::SysvScopedLock l(imm_lock);
            for (const auto &rw : registered_words) {
                if (rw.hkl != kl) continue;
                if (dwStyle && rw.style != dwStyle) continue;
                if (lpszReading && rw.reading != rd) continue;
                if (lpszRegister && rw.word != wd) continue;
                reg_word copy;
                copy.hkl = rw.hkl;
                copy.style = rw.style;
                if (!tt::try_str_reserve(copy.reading, rw.reading.size()) ||
                    !tt::try_str_reserve(copy.word, rw.word.size()) ||
                    !tt::try_vec_grow(raw, raw.size() + 1u)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return 0;
                }
                copy.reading.assign(rw.reading);
                copy.word.assign(rw.word);
                raw.push_back(std::move(copy));
            }
        }
        count = raw.size();
        if (!count) return 0;
        struct MatchA { std::string r, w; DWORD style; };
        std::vector<MatchA> matches;
        if (!tt::try_vec_grow(matches, count)) return 0;
        for (const auto &rw : raw) matches.push_back({ to_acp(rw.reading), to_acp(rw.word), rw.style });
        size_t hdr = 0;
        if (!tt::checked_mul(count, sizeof(FlatA), &hdr) || !tt::checked_add(hdr, (size_t)7u, &hdr)) return 0;
        hdr &= ~(size_t)7u;
        size_t total = hdr;
        for (const auto &m : matches) {
            if (!tt::checked_add(total, m.r.size() + 1, &total) || !tt::checked_add(total, m.w.size() + 1, &total)) return 0;
        }
        flat = (BYTE *)tt_heap_alloc(total, true);
        if (!flat) return 0;
        auto *ents = (FlatA *)flat;
        size_t off = hdr;
        for (size_t i = 0; i < count; i++) {
            const auto &m = matches[i];
            ents[i].r = (const char *)(flat + off);
            if (!m.r.empty()) memcpy(flat + off, m.r.data(), m.r.size());
            off += m.r.size() + 1;
            ents[i].w = (const char *)(flat + off);
            if (!m.w.empty()) memcpy(flat + off, m.w.data(), m.w.size());
            off += m.w.size() + 1;
            ents[i].style = m.style;
        }
    }
    tt::UnwindUndo u_flat(flat, tt_heap_free);
    const auto *ents = (const FlatA *)flat;
    UINT ret = 0;
    for (size_t i = 0; i < count; i++) {
        { tt::AppCall ac; ret = (UINT)lpfnEnumProc(ents[i].r, ents[i].style, ents[i].w, lpData); }
        if (!ret) break;
    }
    u_flat.end();
    tt_heap_free(flat);
    return ret;
}

struct STYLEBUFW_ { DWORD dwStyle; WCHAR szDescription[32]; };
struct STYLEBUFA_ { DWORD dwStyle; char szDescription[32]; };
static WINAPI UINT tt_ImmGetRegisterWordStyleW(void *hkl, UINT nItem, STYLEBUFW_ *lpStyleBuf)
{
    ime_mod_guard g;
    if (g.acquire(hkl)) {
        auto fn = (UINT (WINAPI *)(UINT, void *))g.proc("ImeGetRegisterWordStyle");
        if (!fn) return 0;
        bool ime_u = (g.info.fdwProperty & IME_PROP_UNICODE_) != 0;
        if (!lpStyleBuf || nItem == 0 || ime_u) { tt::AppCall ac; return fn(nItem, lpStyleBuf); }
        size_t tmp_bytes = 0;
        if (!tt::checked_mul((size_t)nItem, sizeof(STYLEBUFA_), &tmp_bytes)) return 0;
        auto *tmp = (STYLEBUFA_ *)tt_heap_alloc(tmp_bytes, true);
        if (!tmp) return 0;
        tt::UnwindUndo u_tmp(tmp, tt_heap_free);
        UINT r;
        { tt::AppCall ac; r = fn(nItem, tmp); }
        size_t out_bytes = 0;
        if (r > 0 && r <= nItem && tt::checked_mul((size_t)r, sizeof(STYLEBUFW_), &out_bytes) &&
            tt_mem_writable(lpStyleBuf, out_bytes)) {
            for (UINT i = 0; i < r; i++) {
                STYLEBUFW_ dst = {};
                dst.dwStyle = tmp[i].dwStyle;
                size_t len = strnlen(tmp[i].szDescription, 32);
                std::u16string w = from_acp(tmp[i].szDescription, (int)len);
                size_t cp = std::min(w.size(), (size_t)31);
                if (cp) memcpy(dst.szDescription, w.data(), cp * sizeof(WCHAR));
                if (!tt_poke_copy(&lpStyleBuf[i], &dst, sizeof(dst))) break;
            }
        }
        u_tmp.end();
        tt_heap_free(tmp);
        return r;
    }
    if (!real_ime(hkl)) return 0;
    if (nItem == 0 || !lpStyleBuf) return 1;
    STYLEBUFW_ sb{};
    sb.dwStyle = 1 /* IME_REGWORD_STYLE_EUDC */;
    static const WCHAR nm[] = { 'G','e','n','e','r','a','l',0 };
    memcpy(sb.szDescription, nm, sizeof nm);
    return tt_poke_copy(lpStyleBuf, &sb, sizeof sb) ? 1 : 0;
}
static WINAPI UINT tt_ImmGetRegisterWordStyleA(void *hkl, UINT nItem, STYLEBUFA_ *lpStyleBuf)
{
    ime_mod_guard g;
    if (g.acquire(hkl)) {
        auto fn = (UINT (WINAPI *)(UINT, void *))g.proc("ImeGetRegisterWordStyle");
        if (!fn) return 0;
        bool ime_u = (g.info.fdwProperty & IME_PROP_UNICODE_) != 0;
        if (!lpStyleBuf || nItem == 0 || !ime_u) { tt::AppCall ac; return fn(nItem, lpStyleBuf); }
        size_t tmp_bytes = 0;
        if (!tt::checked_mul((size_t)nItem, sizeof(STYLEBUFW_), &tmp_bytes)) return 0;
        auto *tmp = (STYLEBUFW_ *)tt_heap_alloc(tmp_bytes, true);
        if (!tmp) return 0;
        tt::UnwindUndo u_tmp(tmp, tt_heap_free);
        UINT r;
        { tt::AppCall ac; r = fn(nItem, tmp); }
        size_t out_bytes = 0;
        if (r > 0 && r <= nItem && tt::checked_mul((size_t)r, sizeof(STYLEBUFA_), &out_bytes) &&
            tt_mem_writable(lpStyleBuf, out_bytes)) {
            for (UINT i = 0; i < r; i++) {
                STYLEBUFA_ dst = {};
                dst.dwStyle = tmp[i].dwStyle;
                size_t len = 0;
                while (len < 32 && tmp[i].szDescription[len]) len++;
                std::string a = to_acp(std::u16string((const char16_t *)tmp[i].szDescription, len));
                size_t cp = std::min(a.size(), (size_t)31);
                if (cp) memcpy(dst.szDescription, a.data(), cp);
                if (!tt_poke_copy(&lpStyleBuf[i], &dst, sizeof(dst))) break;
            }
        }
        u_tmp.end();
        tt_heap_free(tmp);
        return r;
    }
    if (!real_ime(hkl)) return 0;
    if (nItem == 0 || !lpStyleBuf) return 1;
    STYLEBUFA_ sb{};
    sb.dwStyle = 1;
    memcpy(sb.szDescription, "General", 8);
    return tt_poke_copy(lpStyleBuf, &sb, sizeof sb) ? 1 : 0;
}

static LRESULT call_ime_escape(void *hkl, void *himc, UINT uEscape, void *lpData, bool wide, bool *handled)
{
    *handled = false;
    ime_mod_guard g;
    if (!g.acquire(hkl)) return 0;
    *handled = true;
    auto fn = (LRESULT (WINAPI *)(void *, UINT, void *))g.proc("ImeEscape");
    if (!fn) return 0;
    bool ime_u = (g.info.fdwProperty & IME_PROP_UNICODE_) != 0;
    if (wide == ime_u || !lpData) { tt::AppCall ac; return fn(himc, uEscape, lpData); }
    switch (uEscape) {
    case 0x1003 /* IME_ESC_GET_EUDC_DICTIONARY */:
    case 0x1006 /* IME_ESC_IME_NAME */:
    case 0x100b /* IME_ESC_GETHELPFILENAME */: {
        const size_t max_chars = (uEscape == 0x1006) ? 64u
                               : (uEscape == 0x1003) ? 80u
                               : 260u /* MAX_PATH */;
        if (wide) {
            char abuf[512] = {};
            LRESULT r;
            { tt::AppCall ac; r = fn(himc, uEscape, abuf); }
            if (r) {
                abuf[sizeof(abuf) - 1] = 0;
                std::u16string w = from_acp(abuf, (int)strlen(abuf));
                size_t copy = std::min(w.size(), max_chars - 1);
                if (copy > 0 && copy < w.size() && (w[copy - 1] & 0xFC00u) == 0xD800u) copy--;
                size_t bytes = (copy + 1) * sizeof(WCHAR);
                WCHAR nul = 0;
                if (tt_mem_writable(lpData, bytes)) {
                    if (!copy || tt_poke_copy(lpData, w.data(), copy * sizeof(WCHAR)))
                        (void)tt_poke_copy((WCHAR *)lpData + copy, &nul, sizeof(WCHAR));
                }
            }
            return r;
        } else {
            WCHAR wbuf[512] = {};
            LRESULT r;
            { tt::AppCall ac; r = fn(himc, uEscape, wbuf); }
            if (r) {
                wbuf[511] = 0;
                size_t wlen = 0;
                while (wlen < 511 && wbuf[wlen]) wlen++;
                char out[260];
                tt_utf16_to_acp_cut(wbuf, wlen, out, max_chars);
                size_t bytes = strlen(out) + 1;
                (void)tt_poke_copy(lpData, out, bytes);
            }
            return r;
        }
    }
    case 0x1004 /* IME_ESC_SET_EUDC_DICTIONARY */:
    case 0x1008 /* IME_ESC_HANJA_MODE */:
        if (wide) {
            char abuf[512] = {};
            {
                std::u16string ws;
                if (tt_peek_guest_wstr((const WCHAR *)lpData, ws) && !ws.empty()) {
                    std::string a = to_acp(ws);
                    size_t cp = std::min(a.size(), sizeof(abuf) - 1);
                    if (cp) memcpy(abuf, a.data(), cp);
                }
            }
            tt::AppCall ac;
            return fn(himc, uEscape, abuf);
        } else {
            WCHAR wbuf[512] = {};
            {
                std::string as;
                if (tt_peek_guest_astr((const char *)lpData, as) && !as.empty()) {
                    std::u16string w = from_acp(as.c_str(), (int)as.size());
                    size_t cp = std::min(w.size(), (size_t)511);
                    if (cp) memcpy(wbuf, w.data(), cp * sizeof(WCHAR));
                }
            }
            tt::AppCall ac;
            return fn(himc, uEscape, wbuf);
        }
    default:
        { tt::AppCall ac; return fn(himc, uEscape, lpData); }
    }
}

static WINAPI LRESULT tt_ImmEscapeW(void *hkl, void *himc, UINT uEscape, void *lpData)
{
    bool handled = false;
    LRESULT dr = call_ime_escape(hkl, himc, uEscape, lpData, true, &handled);
    if (handled) return dr;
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
    bool handled = false;
    LRESULT dr = call_ime_escape(hkl, himc, uEscape, lpData, false, &handled);
    if (handled) return dr;
    if (!real_ime(hkl)) return 0;
    if (uEscape == 0x1006 /* IME_ESC_IME_NAME */) {
        if (!lpData) return FALSE;
        return tt_ImmGetDescriptionA(hkl, (LPSTR)lpData, 64) > 0 ? TRUE : FALSE;
    }
    return tt_ImmEscapeW(hkl, himc, uEscape, lpData);
}

static WINAPI BOOL tt_ImmGetCompositionFontW(void *himc, LOGFONTW_ *lplf)
{
    imc_ref c = ctx_of(himc);
    if (!c || !lplf || !tt_mem_writable(lplf, sizeof(LOGFONTW_))) return FALSE;
    bool ime_u = active_ime_is_unicode();
    LOGFONTW_ out = {};
    {
        tt::SysvScopedLock l(imm_lock);
        if (!(c->ic.fdwInit & INIT_LOGFONT_)) return FALSE;
        if (ime_u) out = c->ic.lfFont.W;
        else logfont_a_to_w(c->ic.lfFont.A, out);
    }
    c.reset();
    *lplf = out;
    return TRUE;
}
static WINAPI BOOL tt_ImmGetCompositionFontA(void *himc, LOGFONTA_ *lplf)
{
    imc_ref c = ctx_of(himc);
    if (!c || !lplf || !tt_mem_writable(lplf, sizeof(LOGFONTA_))) return FALSE;
    bool ime_u = active_ime_is_unicode();
    LOGFONTA_ out = {};
    {
        tt::SysvScopedLock l(imm_lock);
        if (!(c->ic.fdwInit & INIT_LOGFONT_)) return FALSE;
        if (ime_u) logfont_w_to_a(c->ic.lfFont.W, out);
        else out = c->ic.lfFont.A;
    }
    c.reset();
    *lplf = out;
    return TRUE;
}
static WINAPI BOOL tt_ImmSetCompositionFontW(void *himc, const LOGFONTW_ *lplf)
{
    imc_unwind_guard c;
    c.acquire_ctx(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    if (c->tid != current_tid()) return FALSE;
    if (!lplf || !tt_mem_readable(lplf, sizeof(LOGFONTW_))) return FALSE;
    bool ime_u = active_ime_is_unicode();
    const LOGFONTW_ in = *lplf;
    {
        tt::SysvScopedLock l(imm_lock);
        if (ime_u) c->ic.lfFont.W = in;
        else logfont_w_to_a(in, c->ic.lfFont.A);
        c->ic.fdwInit |= INIT_LOGFONT_;
    }
    notify_active_ime(himc, NI_CONTEXTUPDATED, 0, IMC_SETCOMPOSITIONFONT);
    HWND h = ic_hwnd_of(c.get());
    if (h) send(h, WM_IME_NOTIFY, IMN_SETCOMPOSITIONFONT, 0);
    return TRUE;
}
static WINAPI BOOL tt_ImmSetCompositionFontA(void *himc, const LOGFONTA_ *lplf)
{
    imc_unwind_guard c;
    c.acquire_ctx(himc);
    if (!c) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (c->tid != current_tid()) return FALSE;
    if (!lplf || !tt_mem_readable(lplf, sizeof(LOGFONTA_))) return FALSE;
    bool ime_u = active_ime_is_unicode();
    const LOGFONTA_ in = *lplf;
    {
        tt::SysvScopedLock l(imm_lock);
        if (ime_u) logfont_a_to_w(in, c->ic.lfFont.W);
        else c->ic.lfFont.A = in;
        c->ic.fdwInit |= INIT_LOGFONT_;
    }
    notify_active_ime(himc, NI_CONTEXTUPDATED, 0, IMC_SETCOMPOSITIONFONT);
    HWND h = ic_hwnd_of(c.get());
    if (h) send(h, WM_IME_NOTIFY, IMN_SETCOMPOSITIONFONT, 0);
    return TRUE;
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
    std::u16string src_w;
    if (!tt_peek_guest_wstr(lpSrc, src_w) || src_w.empty() || src_w.size() > UINT32_MAX) return 0;
    size_t len = src_w.size();
    if (uFlag == 3 /* GCL_REVERSE_LENGTH */) return (DWORD)len;
    size_t len_plus_1 = 0, str_bytes = 0, total = 0;
    if (!tt::checked_add(len, (size_t)1, &len_plus_1) ||
        !tt::checked_mul(len_plus_1, sizeof(WCHAR), &str_bytes) ||
        !tt::checked_add(sizeof(CANDIDATELIST_IMM_), str_bytes, &total) ||
        total > UINT32_MAX) return 0;
    DWORD need = (DWORD)total;
    if (dwBufLen == 0) return need;
    if (!lpDst || dwBufLen < need || !tt_mem_writable(lpDst, need)) return 0;
    size_t src_bytes = len * sizeof(WCHAR);
    CANDIDATELIST_IMM_ hdr = {};
    hdr.dwSize = need;
    hdr.dwStyle = 1 /* IME_CAND_READ */;
    hdr.dwCount = 1;
    hdr.dwSelection = 0;
    hdr.dwPageStart = 0;
    hdr.dwPageSize = 1;
    hdr.dwOffset[0] = sizeof(CANDIDATELIST_IMM_);
    WCHAR nul = 0;
    if (!tt_poke_copy(lpDst, &hdr, sizeof hdr) ||
        !tt_poke_copy((BYTE *)lpDst + sizeof hdr, src_w.data(), src_bytes) ||
        !tt_poke_copy((BYTE *)lpDst + sizeof hdr + src_bytes, &nul, sizeof nul)) return 0;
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
    std::string src_a;
    if (!tt_peek_guest_astr(lpSrc, src_a) || src_a.empty() || src_a.size() > UINT32_MAX) return 0;
    size_t len = src_a.size();
    if (uFlag == 3 /* GCL_REVERSE_LENGTH */) return (DWORD)len;
    size_t str_bytes = 0, total = 0;
    if (!tt::checked_add(len, (size_t)1, &str_bytes) ||
        !tt::checked_add(sizeof(CANDIDATELIST_IMM_), str_bytes, &total) ||
        total > UINT32_MAX) return 0;
    DWORD need = (DWORD)total;
    if (dwBufLen == 0) return need;
    if (!lpDst || dwBufLen < need || !tt_mem_writable(lpDst, need)) return 0;
    CANDIDATELIST_IMM_ hdr = {};
    hdr.dwSize = need;
    hdr.dwStyle = 1;
    hdr.dwCount = 1;
    hdr.dwSelection = 0;
    hdr.dwPageStart = 0;
    hdr.dwPageSize = 1;
    hdr.dwOffset[0] = sizeof(CANDIDATELIST_IMM_);
    char nul = 0;
    if (!tt_poke_copy(lpDst, &hdr, sizeof hdr) ||
        !tt_poke_copy((BYTE *)lpDst + sizeof hdr, src_a.data(), len) ||
        !tt_poke_copy((BYTE *)lpDst + sizeof hdr + len, &nul, 1)) return 0;
    return need;
}

static WINAPI DWORD tt_ImmGetGuideLineW(void *himc, DWORD dwIndex, LPWSTR lpBuf, DWORD dwBufLen)
{
    imc_ref c = ctx_of(himc);
    if (!c) return 0;
    c.reset();
    if (dwIndex == 1 /* GGL_LEVEL */ || dwIndex == 2 /* GGL_INDEX */) return 0;
    if (lpBuf && dwBufLen >= sizeof(WCHAR) && tt_mem_writable(lpBuf, sizeof(WCHAR))) lpBuf[0] = 0;
    return 0;
}
static WINAPI DWORD tt_ImmGetGuideLineA(void *himc, DWORD dwIndex, LPSTR lpBuf, DWORD dwBufLen)
{
    imc_ref c = ctx_of(himc);
    if (!c) return 0;
    c.reset();
    if (dwIndex == 1 || dwIndex == 2) return 0;
    if (lpBuf && dwBufLen >= 1 && tt_mem_writable(lpBuf, 1)) lpBuf[0] = 0;
    return 0;
}

static DWORD get_ime_menu_items_impl(void *himc, DWORD dwFlags, DWORD dwType, void *lpImeParentMenu, void *lpImeMenu, DWORD dwSize, bool wide)
{
    imc_unwind_guard c;
    c.acquire_ctx(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return 0; }
    size_t item_sz = wide ? sizeof(IMEMENUITEMINFOW_) : sizeof(IMEMENUITEMINFOA_);
    if (lpImeParentMenu && !tt_mem_readable(lpImeParentMenu, item_sz)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    if (lpImeMenu) {
        if (dwSize < item_sz) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (!tt_mem_writable(lpImeMenu, dwSize)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    }
    void *hkl = nullptr;
    {
        tt::SysvScopedLock l(imm_lock);
        if (c->selected_hkl) hkl = (void *)(intptr_t)(int32_t)c->selected_hkl;
        else {
            auto it = active_ime_layouts.find(c->tid);
            if (it != active_ime_layouts.end()) hkl = it->second;
        }
    }
    if (hkl && real_ime(hkl)) {
        ime_mod_guard g;
        if (g.acquire(hkl) && g.mod) {
            typedef DWORD (WINAPI *gmi_t)(void *, DWORD, DWORD, void *, void *, DWORD);
            auto gpa = api<void *(WINAPI *)(HINSTANCE, const char *), "kernel32", "GetProcAddress">();
            auto fn = gpa ? (gmi_t)gpa(g.mod, "ImeGetImeMenuItems") : nullptr;
            if (fn && tt_code_callable((const void *)fn)) {
                tt::AppCall ac;
                return fn(himc, dwFlags, dwType, lpImeParentMenu, lpImeMenu, dwSize);
            }
        }
    }
    return 0;
}
static WINAPI DWORD tt_ImmGetImeMenuItemsW(void *himc, DWORD dwFlags, DWORD dwType, void *lpImeParentMenu, void *lpImeMenu, DWORD dwSize)
{
    return get_ime_menu_items_impl(himc, dwFlags, dwType, lpImeParentMenu, lpImeMenu, dwSize, true);
}
static WINAPI DWORD tt_ImmGetImeMenuItemsA(void *himc, DWORD dwFlags, DWORD dwType, void *lpImeParentMenu, void *lpImeMenu, DWORD dwSize)
{
    return get_ime_menu_items_impl(himc, dwFlags, dwType, lpImeParentMenu, lpImeMenu, dwSize, false);
}

static WINAPI BOOL tt_ImmGetStatusWindowPos(void *himc, POINT *lpptPos)
{
    imc_ref c = ctx_of(himc);
    if (!c || !lpptPos || !tt_mem_writable(lpptPos, sizeof(POINT))) return FALSE;
    POINT out = {};
    {
        tt::SysvScopedLock l(imm_lock);
        if (!(c->ic.fdwInit & INIT_STATUSWNDPOS_)) return FALSE;
        out = c->ic.ptStatusWndPos;
    }
    c.reset();
    *lpptPos = out;
    return TRUE;
}
static WINAPI BOOL tt_ImmSetStatusWindowPos(void *himc, const POINT *lpptPos)
{
    imc_unwind_guard c;
    c.acquire_ctx(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    if (c->tid != current_tid()) return FALSE;
    if (!lpptPos || !tt_mem_readable(lpptPos, sizeof(POINT))) return FALSE;
    const POINT in = *lpptPos;
    {
        tt::SysvScopedLock l(imm_lock);
        c->ic.ptStatusWndPos = in;
        c->ic.fdwInit |= INIT_STATUSWNDPOS_;
        c->ti_opt_in = true;
    }
    notify_active_ime(himc, NI_CONTEXTUPDATED, 0, IMC_SETSTATUSWINDOWPOS);
    HWND h = ic_hwnd_of(c.get());
    if (h) { send(h, WM_IME_NOTIFY, IMN_SETSTATUSWINDOWPOS, 0); sync_text_input(h); }
    return TRUE;
}

static WINAPI __attribute__((noinline)) UINT imm_get_virtual_key_impl(HWND hWnd)
{
    if (!tt_window_get(hWnd)) {
        if (tt_xwin_owner(hWnd, NULL)) return 0xE5;
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0xE5;
    }
    imc_ref c = window_ctx(hWnd);
    if (!c) return 0xE5;
    tt::SysvScopedLock l(imm_lock);
    return c->vk_pending ? c->last_vk : 0xE5u /* VK_PROCESSKEY */;
}
static WINAPI __attribute__((no_stack_protector)) UINT tt_ImmGetVirtualKey(HWND hWnd)
{
    if (!hWnd) return 0xE5 /* VK_PROCESSKEY */;
    return imm_get_virtual_key_impl(hWnd);
}

uint32_t tt_imm_has_installed = 0;

static WORD read_ime_lang_id(LPCWSTR path)
{
    DWORD saved = tt_get_last_error();
    WORD lang = 0x0409u;
    auto gvis = api<DWORD (WINAPI *)(LPCWSTR, DWORD *), "version", "GetFileVersionInfoSizeW">();
    auto gvi  = api<BOOL (WINAPI *)(LPCWSTR, DWORD, DWORD, void *), "version", "GetFileVersionInfoW">();
    auto vqv  = api<BOOL (WINAPI *)(const void *, LPCWSTR, void **, UINT *), "version", "VerQueryValueW">();
    if (gvis && gvi && vqv) {
        DWORD dummy = 0;
        DWORD sz = gvis(path, &dummy);
        if (sz > 0) {
            tt::Malloc<uint8_t> buf((uint8_t *)malloc(sz));
            if (buf && gvi(path, 0, sz, buf.get())) {
                void *tr = nullptr;
                UINT tr_len = 0;
                if (vqv(buf.get(), (LPCWSTR)u"\\VarFileInfo\\Translation", &tr, &tr_len) && tr && tr_len >= 4) {
                    WORD w0 = 0;
                    memcpy(&w0, tr, sizeof(WORD));
                    if (w0) lang = w0;
                }
            }
        }
    }
    tt_set_last_error(saved);
    return lang;
}

static WINAPI void *tt_ImmInstallIMEW(LPCWSTR lpszIMEFileName, LPCWSTR lpszLayoutText)
{
    std::u16string path;
    if (!lpszIMEFileName || !tt_peek_guest_wstr(lpszIMEFileName, path) || path.empty()) {
        tt_set_last_error(123 /* ERROR_INVALID_NAME */);
        return nullptr;
    }
    size_t slash = path.find_last_of(u"\\/");
    if (slash != std::u16string::npos) {
        auto gfa = api<DWORD (WINAPI *)(LPCWSTR), "kernel32", "GetFileAttributesW">();
        if (gfa && gfa((LPCWSTR)path.c_str()) == 0xFFFFFFFFu) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return nullptr;
        }
    }
    std::u16string text;
    if (lpszLayoutText) {
        if (!tt_peek_guest_wstr(lpszLayoutText, text)) {
            tt_set_last_error(ERROR_NOACCESS);
            return nullptr;
        }
    } else {
        text = path;
    }
    std::u16string base = (slash != std::u16string::npos) ? path.substr(slash + 1) : path;
    for (char16_t &ch : base) if (ch >= u'a' && ch <= u'z') ch = (char16_t)(ch - 32);

    WORD lang = read_ime_lang_id((LPCWSTR)path.c_str());
    DWORD saved_err = tt_get_last_error();
    auto rck = api<LONG (WINAPI *)(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HANDLE *, DWORD *), "advapi32", "RegCreateKeyExW">();
    auto rok = api<LONG (WINAPI *)(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *), "advapi32", "RegOpenKeyExW">();
    auto rsv = api<LONG (WINAPI *)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD), "advapi32", "RegSetValueExW">();
    auto rcl = api<LONG (WINAPI *)(HANDLE), "advapi32", "RegCloseKey">();
    HANDLE hklm = (HANDLE)(uintptr_t)0x80000002u;

    DWORD kl = 0;
    {
        tt::SysvScopedLock l(imm_lock);
        for (DWORD hi = 0xE020u; hi <= 0xE0FFu; ++hi) {
            DWORD cand = (hi << 16) | lang;
            if (installed_imes.count(cand)) continue;
            if (rok && rcl) {
                char sub_a[96];
                snprintf(sub_a, sizeof sub_a, "System\\CurrentControlSet\\Control\\Keyboard Layouts\\%08x", cand);
                std::u16string sub_w(sub_a, sub_a + strlen(sub_a));
                HANDLE hk = nullptr;
                if (rok(hklm, (LPCWSTR)sub_w.c_str(), 0, 0x20019 /* KEY_READ */, &hk) == 0) {
                    rcl(hk);
                    continue;
                }
            }
            kl = cand;
            break;
        }
        if (!kl) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        std::u16string base_copy, text_copy;
        if (!tt::try_str_reserve(base_copy, base.size()) ||
            !tt::try_str_reserve(text_copy, text.size())) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        base_copy.assign(base);
        text_copy.assign(text);
        bool need_reg = !registered_ime_hkls.count(kl);
        size_t b1 = 0, b2 = 0, total = 0;
        if ((need_reg && !tt::hash_insert_probe_bytes(registered_ime_hkls, &b1)) ||
            !tt::hash_insert_probe_bytes(installed_imes, &b2) ||
            __builtin_add_overflow(b1, b2, &total) ||
            !tt::try_alloc_probe(total)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        if (need_reg) registered_ime_hkls.insert(kl);
        installed_ime &e = installed_imes[kl];
        e.path = std::move(path);
        e.filename = std::move(base_copy);
        e.desc = std::move(text_copy);
        __atomic_add_fetch(&tt_imm_has_installed, 1, __ATOMIC_RELEASE);
    }

    if (rck && rsv && rcl) {
        char sub_a[96];
        snprintf(sub_a, sizeof sub_a, "System\\CurrentControlSet\\Control\\Keyboard Layouts\\%08x", kl);
        std::u16string sub_w(sub_a, sub_a + strlen(sub_a));
        HANDLE hk = nullptr;
        if (rck(hklm, (LPCWSTR)sub_w.c_str(), 0, nullptr, 0, 0xF003Fu /* KEY_ALL_ACCESS */, nullptr, &hk, nullptr) == 0) {
            rsv(hk, (LPCWSTR)u"Ime File", 0, 1 /* REG_SZ */, (const BYTE *)base.c_str(), (DWORD)((base.size() + 1) * sizeof(WCHAR)));
            rsv(hk, (LPCWSTR)u"Layout Text", 0, 1 /* REG_SZ */, (const BYTE *)text.c_str(), (DWORD)((text.size() + 1) * sizeof(WCHAR)));
            static const WCHAR kbdus[] = { 'k','b','d','u','s','.','d','l','l',0 };
            rsv(hk, (LPCWSTR)u"Layout File", 0, 1 /* REG_SZ */, (const BYTE *)kbdus, (DWORD)sizeof(kbdus));
            rcl(hk);
        }
    }
    tt_set_last_error(saved_err);
    return (void *)(intptr_t)(int32_t)kl;
}
static WINAPI void *tt_ImmInstallIMEA(LPCSTR lpszIMEFileName, LPCSTR lpszLayoutText)
{
    std::string fn_a, lt_a;
    if (!lpszIMEFileName || !tt_peek_guest_astr(lpszIMEFileName, fn_a) || fn_a.empty()) {
        tt_set_last_error(123 /* ERROR_INVALID_NAME */);
        return nullptr;
    }
    if (!tt_peek_guest_astr(lpszLayoutText, lt_a, true)) return nullptr;
    std::u16string fn = from_acp(fn_a.c_str(), (int)fn_a.size());
    std::u16string lt = lpszLayoutText ? from_acp(lt_a.c_str(), (int)lt_a.size()) : fn;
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
        api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageA">()(hWndIME, msg, wParam, lParam);
    return TRUE;
}

static bool valid_imr_request(WPARAM wParam, LPARAM lParam)
{
    switch (wParam) {
    case 1 /* IMR_COMPOSITIONWINDOW */:
    case 3 /* IMR_COMPOSITIONFONT */:
    case 6 /* IMR_QUERYCHARPOSITION */:
        return lParam != 0;
    case 2 /* IMR_CANDIDATEWINDOW */:
        if (!lParam || !tt_mem_readable((const void *)lParam, sizeof(CANDIDATEFORM_))) return false;
        return ((const CANDIDATEFORM_ *)lParam)->dwIndex <= 3;
    case 4 /* IMR_RECONVERTSTRING */:
    case 5 /* IMR_CONFIRMRECONVERTSTRING */:
    case 7 /* IMR_DOCUMENTFEED */: {
        if (!lParam) return true;
        DWORD cb = 0;
        if (!tt_peek_copy(&cb, (const void *)lParam, sizeof cb)) return false;
        return cb >= 32u /* sizeof(RECONVERTSTRING) */;
    }
    default:
        return false;
    }
}
static WINAPI LRESULT tt_ImmRequestMessageW(void *himc, WPARAM wParam, LPARAM lParam)
{
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return 0; }
    if (c->tid != current_tid()) return 0;
    if (!valid_imr_request(wParam, lParam)) return 0;
    HWND h = ic_hwnd_of(c.get());
    c.reset();
    return h ? send(h, WM_IME_REQUEST, wParam, lParam) : 0;
}
static WINAPI LRESULT tt_ImmRequestMessageA(void *himc, WPARAM wParam, LPARAM lParam)
{
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return 0; }
    if (c->tid != current_tid()) return 0;
    if (!valid_imr_request(wParam, lParam)) return 0;
    HWND h = ic_hwnd_of(c.get());
    c.reset();
    return h ? api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageA">()(h, WM_IME_REQUEST, wParam, lParam) : 0;
}

static WINAPI BOOL tt_ImmSimulateHotKey(HWND hWnd, DWORD dwHotKeyID)
{
    if (!tt_window_get(hWnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    imc_unwind_guard c;
    c.acquire_window(hWnd);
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

static void select_thread_imcs_for_layout(DWORD tid, void *old_hkl, void *new_hkl, bool has_ime_wnd, bool from_activate_kbd_layout)
{
    DWORD old_kl = (DWORD)(uintptr_t)old_hkl;
    DWORD new_kl = (DWORD)(uintptr_t)new_hkl;
    ImcSnap *snap_ptr = nullptr;
    tt::UnwindUndo snap_undo(nullptr, drop_imc_snap_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(imm_lock);
        snap_ptr = new (std::nothrow) ImcSnap();
        if (!snap_ptr) { tt_user_set_thread_hkl(new_hkl); return; }
        std::vector<imc *> &snap = snap_ptr->v;
        bool oom = false;
        auto add_snap = [&](imc *p) -> bool {
            if (!tt::try_vec_grow(snap, snap.size() + 1u)) { oom = true; return false; }
            p->refs++;
            snap.push_back(p);
            return true;
        };
        if (imc *def = default_imc_for_locked(tid)) add_snap(def);
        if (!oom) {
            for (imc *c : live_imcs) {
                if (c->tid == tid && !add_snap(c)) break;
            }
        }
        if (oom) {
            for (imc *c : snap) c->refs--;
            delete snap_ptr;
            tt_user_set_thread_hkl(new_hkl);
            return;
        }
        snap_undo.held(snap_ptr);
    }
    std::vector<imc *> &snap = snap_ptr->v;
    auto release_snap = [&]() {
        bool retired = false;
        {
            tt::SysvScopedLock l(imm_lock);
            snap_undo.end();
            for (imc *c : snap) {
                if (--c->refs == 0) { retire_imc_locked(c); retired = true; }
            }
        }
        delete snap_ptr;
        if (retired) drain_retired_imm_host();
    };

    /* 1. Deactivate old installed IME if any */
    if (old_kl && old_kl != new_kl) {
        bool old_is_inst = false;
        { tt::SysvScopedLock l(imm_lock); old_is_inst = installed_imes.count(old_kl) != 0; }
        if (old_is_inst) {
            ime_mod_guard g;
            if (g.acquire(old_hkl, true)) {
                auto notify_fn = (BOOL (WINAPI *)(void *, DWORD, DWORD, DWORD))g.proc("NotifyIME");
                auto select_fn = (BOOL (WINAPI *)(void *, BOOL))g.proc("ImeSelect");
                tt_user_set_thread_hkl(old_hkl);
                if (notify_fn) {
                    for (imc *c : snap) { tt::AppCall ac; notify_fn(c, NI_COMPOSITIONSTR, CPS_CANCEL, 0); }
                }
                if (has_ime_wnd) {
                    HWND ui = nullptr;
                    { tt::SysvScopedLock l(imm_lock); auto it = ime_windows.find(tid); if (it != ime_windows.end()) ui = it->second.ui_wnd; }
                    if (ui && tt_window_get(ui)) {
                        send(ui, WM_IME_NOTIFY, IMN_CLOSESTATUSWINDOW, 0);
                        send(ui, WM_IME_SELECT, FALSE, (LPARAM)old_hkl);
                    }
                }
                /* Save open/conv status for the installed IME before switching away */
                {
                    tt::SysvScopedLock l(imm_lock);
                    for (imc *c : snap) {
                        auto it = c->hkl_cache.find(old_kl);
                        if (it == c->hkl_cache.end()) {
                            if (!tt::try_hash_insert_probe(c->hkl_cache)) continue;
                            it = c->hkl_cache.emplace(old_kl, hkl_imc_cache{}).first;
                        }
                        auto &cache = it->second;
                        cache.fOpen = c->ic.fOpen;
                        cache.fdwConversion = c->ic.fdwConversion;
                        cache.fdwSentence = c->ic.fdwSentence;
                        cache.has_open = true;
                        cache.has_conv = true;
                    }
                }
                tt_user_set_thread_hkl(new_hkl);
                if (select_fn) {
                    for (imc *c : snap) {
                        bool do_unselect = false;
                        {
                            tt::SysvScopedLock l(imm_lock);
                            if (c->selected_hkl == old_kl) { c->selected_hkl = 0; do_unselect = true; }
                        }
                        if (do_unselect) { tt::AppCall ac; select_fn(c, FALSE); }
                    }
                }
            }
        }
    }

    tt_user_set_thread_hkl(new_hkl);

    /* 2. Restore cached open/conv status for new_hkl (or default layout defaults for non-IME layout) */
    {
        tt::SysvScopedLock l(imm_lock);
        bool new_inst_now = installed_imes.count(new_kl) != 0;
        for (imc *c : snap) {
            if (new_inst_now) {
                auto it = c->hkl_cache.find(new_kl);
                if (it != c->hkl_cache.end()) {
                    if (it->second.has_open) c->ic.fOpen = it->second.fOpen ? TRUE : FALSE;
                    if (it->second.has_conv) {
                        c->ic.fdwConversion = it->second.fdwConversion;
                        c->ic.fdwSentence = it->second.fdwSentence;
                    }
                }
            } else {
                DWORD kept = c->ic.fdwConversion & 0x200u /* IME_CMODE_SOFTKBD / preserved bit */;
                c->ic.fOpen = c->is_default ? TRUE : FALSE;
                c->ic.fdwConversion = kept;
                c->ic.fdwSentence = 0;
            }
        }
    }

    /* 3. Activate new installed IME if any */
    bool new_is_inst = false;
    { tt::SysvScopedLock l(imm_lock); new_is_inst = installed_imes.count(new_kl) != 0; }
    if (new_is_inst) {
        ime_mod_guard g;
        if (g.acquire(new_hkl, true)) {
            auto select_fn = (BOOL (WINAPI *)(void *, BOOL))g.proc("ImeSelect");
            if (select_fn) {
                for (imc *c : snap) {
                    bool do_select = false;
                    {
                        tt::SysvScopedLock l(imm_lock);
                        if (c->selected_hkl != new_kl) { c->selected_hkl = new_kl; do_select = true; }
                    }
                    if (do_select) {
                        if (g.info.dwPrivateDataSize > 0) {
                            HANDLE hp = nullptr;
                            { tt::SysvScopedLock l(imm_lock); ensure_imc_imccs_locked(c); hp = c->ic.hPrivate; }
                            if (hp) {
                                HANDLE nh = tt_ImmReSizeIMCC(hp, g.info.dwPrivateDataSize);
                                if (nh) { tt::SysvScopedLock l(imm_lock); c->ic.hPrivate = nh; }
                            }
                        }
                        { tt::AppCall ac; select_fn(c, TRUE); }
                    }
                }
            }
            if (has_ime_wnd) {
                sync_ime_ui_window(tid, new_hkl);
                HWND ui = nullptr;
                { tt::SysvScopedLock l(imm_lock); auto it = ime_windows.find(tid); if (it != ime_windows.end()) ui = it->second.ui_wnd; }
                if (ui && tt_window_get(ui)) {
                    send(ui, WM_IME_SELECT, TRUE, (LPARAM)new_hkl);
                    send(ui, WM_IME_NOTIFY, IMN_OPENSTATUSWINDOW, 0);
                    if (from_activate_kbd_layout) {
                        send(ui, WM_IME_NOTIFY, IMN_SETOPENSTATUS, 0);
                        send(ui, WM_IME_NOTIFY, IMN_SETCONVERSIONMODE, 0);
                        send(ui, WM_IME_NOTIFY, IMN_SETSENTENCEMODE, 0);
                    }
                }
            }
        }
    } else if (has_ime_wnd) {
        sync_ime_ui_window(tid, new_hkl);
    }

    release_snap();
}

template <bool Sysv>
static inline bool imm_is_installed_hkl_impl(HANDLE hkl)
{
    if (!hkl) return false;
    DWORD kl = (DWORD)(uintptr_t)hkl;
    std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(imm_lock);
    return installed_imes.count(kl) != 0;
}

bool tt_imm_is_installed_hkl(HANDLE hkl)
{
    return imm_is_installed_hkl_impl<true>(hkl);
}

void tt_imm_on_layout_activated(HANDLE old_hkl, HANDLE new_hkl)
{
    DWORD tid = current_tid();
    bool has_wnd = false;
    {
        tt::SysvScopedLock l(imm_lock);
        auto it = ime_windows.find(tid);
        has_wnd = (it != ime_windows.end() && it->second.def_wnd && tt_window_get(it->second.def_wnd));
    }
    /* Win11: ActivateKeyboardLayout without a default IME window does not invoke ImeInquire/ImeSelect */
    if (!has_wnd) return;
    select_thread_imcs_for_layout(tid, old_hkl, new_hkl, true, true);
}

extern "C" WINAPI bool tt_imm_is_installed_hkl_ms(HANDLE hkl) { return imm_is_installed_hkl_impl<false>(hkl); }
extern "C" WINAPI void tt_imm_on_layout_activated_ms(HANDLE old_hkl, HANDLE new_hkl) { tt_imm_on_layout_activated(old_hkl, new_hkl); }

bool tt_imm_unload_hkl(HANDLE hkl)
{
    if (!hkl) return false;
    DWORD kl = (DWORD)(uintptr_t)hkl;
    HINSTANCE to_free = nullptr;
    bool found = false;
    {
        tt::SysvScopedLock l(imm_lock);
        auto it = installed_imes.find(kl);
        if (it != installed_imes.end()) {
            found = true;
            registered_ime_hkls.erase(kl);
            if (it->second.in_use == 0) {
                to_free = it->second.mod;
                installed_imes.erase(it);
                if (__atomic_load_n(&tt_imm_has_installed, __ATOMIC_RELAXED) > 0)
                    __atomic_sub_fetch(&tt_imm_has_installed, 1, __ATOMIC_RELEASE);
            } else {
                it->second.pinned = false;
                it->second.unload_pending = true;
                it->second.erase_on_unload = true;
            }
        }
    }
    if (found) ime_mod_guard::detach_ui_windows_for_hkl(kl);
    if (to_free) ime_mod_guard::unload_mod(to_free);
    drain_deferred_imm();
    return found;
}

static WINAPI BOOL tt_ImmActivateLayout(void *hkl)
{
    if (!hkl) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD tid = current_tid();
    void *prev = tt_user_thread_hkl();
    if (prev == hkl) return TRUE;
    {
        tt::SysvScopedLock l(imm_lock);
        if (!active_ime_layout_put_locked(tid, hkl)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }
    bool has_wnd = false;
    {
        tt::SysvScopedLock l(imm_lock);
        auto it = ime_windows.find(tid);
        has_wnd = (it != ime_windows.end() && it->second.def_wnd && tt_window_get(it->second.def_wnd));
    }
    select_thread_imcs_for_layout(tid, prev, hkl, has_wnd, false);
    return TRUE;
}
static WINAPI BOOL tt_ImmFreeLayout(void *hkl)
{
    DWORD kl = (DWORD)(uintptr_t)hkl;
    HINSTANCE to_free = nullptr;
    {
        tt::SysvScopedLock l(imm_lock);
        active_ime_layout_erase_locked(current_tid());
        auto it = installed_imes.find(kl);
        if (it != installed_imes.end()) {
            it->second.pinned = false;
            it->second.info_cached = false;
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
    if (to_free) {
        ime_mod_guard::detach_ui_windows_for_hkl(kl);
        ime_mod_guard::unload_mod(to_free);
    }
    drain_deferred_imm();
    return TRUE;
}
static WINAPI BOOL tt_ImmLoadIME(void *hkl)
{
    DWORD kl = (DWORD)(uintptr_t)hkl;
    bool is_installed = false;
    {
        tt::SysvScopedLock l(imm_lock);
        is_installed = installed_imes.count(kl) != 0;
    }
    if (is_installed) {
        ime_mod_guard g;
        bool ok = g.acquire(hkl, true);
        if (ok) sync_ime_ui_window(current_tid(), hkl);
        return ok ? TRUE : FALSE;
    }
    return real_ime(hkl) ? TRUE : FALSE;
}

static WINAPI HANDLE tt_ImmCreateIMCC(DWORD dwSize)
{
    return tt_GlobalAlloc(0x0042u /* GHND = GMEM_MOVEABLE | GMEM_ZEROINIT */, dwSize < 4u ? 4u : dwSize);
}

static WINAPI HANDLE tt_ImmDestroyIMCC(HANDLE hIMCC)
{
    return hIMCC ? tt_GlobalFree(hIMCC) : nullptr;
}

static WINAPI void *tt_ImmLockIMCC(HANDLE hIMCC)
{
    return hIMCC ? tt_GlobalLock(hIMCC) : nullptr;
}

static WINAPI BOOL tt_ImmUnlockIMCC(HANDLE hIMCC)
{
    if (!hIMCC) return FALSE;
    /* LocalUnlock as Windows: a destroyed IMCC is FALSE (GlobalUnlock says TRUE, imm32:imm32:2480) */
    return tt_LocalUnlock(hIMCC);
}

static WINAPI DWORD tt_ImmGetIMCCLockCount(HANDLE hIMCC)
{
    if (!hIMCC) return 0;
    auto gflags = api<UINT (WINAPI *)(HANDLE), "kernel32", "GlobalFlags">();
    if (!gflags) return 0;
    UINT f = gflags(hIMCC);
    return (f == 0x8000u /* GMEM_INVALID_HANDLE */) ? 0 : (DWORD)(f & 0xFFu /* GMEM_LOCKCOUNT */);
}

static WINAPI DWORD tt_ImmGetIMCCSize(HANDLE hIMCC)
{
    return hIMCC ? (DWORD)tt_GlobalSize(hIMCC) : 0;
}

static WINAPI HANDLE tt_ImmReSizeIMCC(HANDLE hIMCC, DWORD dwSize)
{
    return hIMCC ? tt_GlobalReAlloc(hIMCC, dwSize < 4u ? 4u : dwSize, 0x0042u /* GHND */) : nullptr;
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
void destroy_imc_imccs(imc *del)
{
    auto drop = [](void *&h) {
        if (void *x = h) {
            h = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_ImmDestroyIMCC(x);
        }
    };
    drop(del->ic.hCompStr);
    drop(del->ic.hCandInfo);
    drop(del->ic.hGuideLine);
    drop(del->ic.hPrivate);
    drop(del->ic.hMsgBuf);
}
void delete_imc(imc *del)
{
    destroy_imc_imccs(del);
    tt::kill_magic(del->magic);
    delete del;
}
}

static bool unlock_imc_locked(imc *p, imc **del_out);
static void unlock_imc_unwind(void *arg)
{
    imc *p = (imc *)arg;
    if (!p) return;
    imc *del = nullptr;
    tt_mutex_lock_plain(&imm_lock);
    unlock_imc_locked(p, &del);
    if (del) retire_imc_locked(del);
    tt_mutex_unlock_plain(&imm_lock);
}

static INPUTCONTEXT_ *lock_imc_impl(void *himc, bool require_ime_wnd)
{
    imc_unwind_guard c;
    c.acquire_ctx(himc);
    if (!c) return nullptr;
    imc *p = c.get();
    bool need_select = false;
    void *cur_hkl = tt_user_thread_hkl();
    DWORD cur_kl = (DWORD)(uintptr_t)cur_hkl;
    tt::UnwindUndo lock_undo(nullptr, unlock_imc_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(imm_lock);
        if (!p->is_default && require_ime_wnd) {
            auto wit = ime_windows.find(p->tid);
            if (wit == ime_windows.end() || !wit->second.def_wnd || !tt_window_get(wit->second.def_wnd))
                return nullptr;
        }
        ensure_imc_imccs_locked(p);
        if (installed_imes.count(cur_kl) && p->selected_hkl != cur_kl)
            need_select = true;
        if (p->lock_count < 0xFFu /* GMEM_LOCKCOUNT */) {
            if (p->lock_count == 0) {
                if (!locked_imcs_insert_locked(p)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return nullptr;
                }
                p->refs++;
            }
            p->lock_count++;
            if (need_select) lock_undo.held(p);
        }
    }
    if (need_select) {
        ime_mod_guard g;
        if (g.acquire(cur_hkl)) {
            if (g.info.dwPrivateDataSize > 0) {
                HANDLE hp = nullptr;
                { tt::SysvScopedLock l(imm_lock); hp = p->ic.hPrivate; }
                if (hp) {
                    HANDLE nh = tt_ImmReSizeIMCC(hp, g.info.dwPrivateDataSize);
                    if (nh) { tt::SysvScopedLock l(imm_lock); p->ic.hPrivate = nh; }
                }
            }
            bool do_select = false;
            {
                tt::SysvScopedLock l(imm_lock);
                if (p->selected_hkl != cur_kl) { p->selected_hkl = cur_kl; do_select = true; }
            }
            if (do_select) {
                if (auto sfn = (BOOL (WINAPI *)(void *, BOOL))g.proc("ImeSelect")) {
                    tt::AppCall ac;
                    sfn(p, TRUE);
                }
            }
        }
    }
    lock_undo.end();
    return &p->ic;
}
static WINAPI INPUTCONTEXT_ *tt_ImmLockIMC(void *himc) { return lock_imc_impl(himc, true); }

static bool unlock_imc_locked(imc *p, imc **del_out)
{
    bool live = is_live_imc_locked(p);
    if (!live && !locked_imcs_has_locked(p)) return false;
    if (p->lock_count > 0) {
        p->lock_count--;
        if (p->lock_count == 0 && locked_imcs_erase_locked(p)) {
            if (--p->refs == 0) *del_out = p;
        }
    }
    return live;
}

static WINAPI BOOL tt_ImmUnlockIMC(void *himc)
{
    if (!himc) return FALSE;
    imc *p = (imc *)himc;
    imc *del = nullptr;
    bool ok = false;
    {
        tt::SysvScopedLock l(imm_lock);
        ok = unlock_imc_locked(p, &del);
    }
    if (del) delete_imc(del);
    if (!ok) {
        tt_set_last_error(6 /* ERROR_INVALID_HANDLE */);
        return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_ImmGetIMCLockCount(void *himc)
{
    if (!himc) return 0;
    imc *p = (imc *)himc;
    tt::ScopedLock l(imm_lock);
    if (!is_live_imc_locked(p)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    return p->lock_count;
}

static WINAPI HWND tt_ImmCreateSoftKeyboard(UINT uType, HWND hOwner, int x, int y)
{
    if ((uType != 1u && uType != 2u) || !hOwner || !tt_window_get(hOwner)) return nullptr;
    return api<HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *), "user32", "CreateWindowExW">()(
        0, (const WCHAR *)u"STATIC", (const WCHAR *)u"", 0x80000000 /* WS_POPUP */, x, y, 200, 80, hOwner, nullptr, nullptr, nullptr);
}
static WINAPI BOOL tt_ImmDestroySoftKeyboard(HWND hSoftKbdWnd)
{
    if (!tt_window_get(hSoftKbdWnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    return api<BOOL (WINAPI *)(HWND), "user32", "DestroyWindow">()(hSoftKbdWnd);
}
static WINAPI BOOL tt_ImmShowSoftKeyboard(HWND hSoftKbdWnd, int nCmdShow)
{
    if (!hSoftKbdWnd) return FALSE;
    if (!tt_window_get(hSoftKbdWnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    return api<BOOL (WINAPI *)(HWND, int), "user32", "ShowWindow">()(hSoftKbdWnd, nCmdShow);
}

struct TRANSMSG_ { UINT message; WPARAM wParam; LPARAM lParam; };
struct TRANSMSGLIST_ { UINT uMsgCount; TRANSMSG_ TransMsg[256]; };

static WINAPI BOOL tt_ImmGenerateMessage(void *himc)
{
    imc_ref c = ctx_of(himc);
    if (!c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    if (c->tid != current_tid()) return FALSE;
    DWORD n = 0;
    HANDLE hmsg = nullptr;
    HWND hwnd = nullptr;
    {
        tt::SysvScopedLock l(imm_lock);
        n = c->ic.dwNumMsgBuf;
        c->ic.dwNumMsgBuf = 0;
        hmsg = c->ic.hMsgBuf;
        hwnd = c->ic.hWnd;
    }
    c.reset();
    if (!n || !hmsg || !hwnd || !tt_window_get(hwnd)) return TRUE;
    TRANSMSG_ *msgs = nullptr;
    DWORD count = 0;
    if (void *p = tt_ImmLockIMCC(hmsg)) {
        DWORD sz = tt_ImmGetIMCCSize(hmsg);
        DWORD max_n = sz / (DWORD)sizeof(TRANSMSG_);
        if (n > max_n) n = max_n;
        size_t bytes = 0;
        if (n && tt::checked_mul((size_t)n, sizeof(TRANSMSG_), &bytes) && tt_mem_readable(p, bytes)) {
            msgs = (TRANSMSG_ *)malloc(bytes);
            if (msgs && tt_peek_copy(msgs, p, bytes)) count = n;
            else { free(msgs); msgs = nullptr; }
        }
        tt_ImmUnlockIMCC(hmsg);
    }
    if (!msgs) return TRUE;
    tt::UnwindUndo msgs_undo(msgs, free);
    bool ime_u = active_ime_is_unicode();
    auto send_a = api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageA">();
    for (DWORD i = 0; i < count; i++) {
        const TRANSMSG_ &m = msgs[i];
        if (ime_u || !send_a) send(hwnd, m.message, m.wParam, m.lParam);
        else send_a(hwnd, m.message, m.wParam, m.lParam);
    }
    msgs_undo.end();
    free(msgs);
    return TRUE;
}

namespace {
struct hotkey_rec { UINT mod; UINT vk; void *hkl; };
std::unordered_map<DWORD, hotkey_rec> g_hotkeys;
DWORD g_ctf_compat_flags = 0;
thread_local BOOL g_ctf_cicero_started = FALSE;
thread_local int g_ctf_coinit_skip = 0;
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
    (void)dwHotKeyID;
    if (!hWnd) return FALSE;
    if (!tt_window_get(hWnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    imc_unwind_guard c;
    c.acquire_window(hWnd);
    if (!c) return FALSE;
    ime_mod_guard g;
    if (!g.acquire(hKL)) return FALSE;
    auto fn = (BOOL (WINAPI *)(void *, UINT, LPARAM, BYTE *))g.proc("ImeProcessKey");
    if (!fn) return FALSE;
    struct KstateScratch { BYTE kstate[256]; };
    BOOL r = FALSE;
    {
        tt::GuestScratch<KstateScratch> ks;
        if (!ks) return FALSE;
        memset(ks->kstate, 0, sizeof(ks->kstate));
        tt::UnwindUndo ks_undo(ks.heap ? (void *)ks.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        if (auto gks = api<BOOL (WINAPI *)(BYTE *), "user32", "GetKeyboardState">()) gks(ks->kstate);
        { tt::AppCall ac; r = fn(c.get(), vKey, lKeyData, ks->kstate); }
        ks_undo.end();
    }
    if (r) {
        tt::SysvScopedLock l(imm_lock);
        c->last_vk = vKey;
        c->vk_pending = true;
        return 2;   /* Win11 returns 2 (IPK_PROCESSKEY) when ImeProcessKey consumes the key */
    }
    return FALSE;
}

static WINAPI BOOL tt_ImmSetActiveContext(HWND hWnd, void *himc, BOOL fFlag)
{
    imc_unwind_guard c;
    if (himc) {
        c.acquire_ctx(himc);
        if (fFlag && !c) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    }
    if (hWnd && !tt_window_get(hWnd)) return FALSE;
    tt_com_imm_enter();
    if (c) {
        if (fFlag) {
            tt::SysvScopedLock l(imm_lock);
            c->ic.hWnd = hWnd;
        } else {
            bool was_comp = false;
            {
                tt::SysvScopedLock l(imm_lock);
                if (c->composing || !c->comp.empty()) {
                    c->comp.clear();
                    c->app_comp = false;
                    c->composing = false;
                    was_comp = true;
                }
            }
            if (was_comp && hWnd) send(hWnd, WM_IME_ENDCOMPOSITION, 0, 0);
        }
        void *hkl = tt_user_thread_hkl();
        DWORD kl = (DWORD)(uintptr_t)hkl;
        ime_mod_guard g;
        if (g.acquire(hkl)) {
            bool do_select = false;
            {
                tt::SysvScopedLock l(imm_lock);
                if (c->selected_hkl != kl) { c->selected_hkl = kl; do_select = true; }
            }
            if (do_select) {
                if (auto sfn = (BOOL (WINAPI *)(void *, BOOL))g.proc("ImeSelect")) {
                    tt::AppCall ac;
                    sfn(c.get(), TRUE);
                }
            }
            if (auto afn = (BOOL (WINAPI *)(void *, BOOL))g.proc("ImeSetActiveContext")) {
                tt::AppCall ac;
                afn(c.get(), fFlag ? TRUE : FALSE);
            }
        }
    }
    if (hWnd) send_notify(hWnd, WM_IME_SETCONTEXT, fFlag ? 1 : 0, (LPARAM)ISC_SHOWUIALL);
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_ImmTranslateMessage(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (!tt_window_get(hWnd)) return FALSE;
    if (msg != 0x0100 /* WM_KEYDOWN */ && msg != 0x0101 /* WM_KEYUP */ &&
        msg != 0x0104 /* WM_SYSKEYDOWN */ && msg != 0x0105 /* WM_SYSKEYUP */ &&
        msg != 0x0290 /* WM_IME_KEYDOWN */ && msg != 0x0291 /* WM_IME_KEYUP */)
        return FALSE;
    imc_unwind_guard c;
    c.acquire_window(hWnd);
    if (!c) return FALSE;
    UINT orig_vk = 0;
    bool had_pending = false;
    {
        tt::SysvScopedLock l(imm_lock);
        had_pending = c->vk_pending;
        orig_vk = c->last_vk;
        c->vk_pending = false;
        c->last_vk = 0xE5u /* VK_PROCESSKEY */;
    }
    if (!had_pending) return FALSE;
    void *hkl = tt_user_thread_hkl();
    ime_mod_guard g;
    if (!g.acquire(hkl)) return FALSE;
    auto fn = (UINT (WINAPI *)(UINT, UINT, BYTE *, TRANSMSGLIST_ *, UINT, void *))g.proc("ImeToAsciiEx");
    if (!fn) return FALSE;
    struct ImmTransScratch {
        BYTE kstate[256];
        WCHAR ch[4];
        TRANSMSGLIST_ list;
    };
    auto *sc = (ImmTransScratch *)tt_heap_alloc(sizeof(ImmTransScratch), true);
    if (!sc) return FALSE;
    tt::UnwindUndo sc_undo(sc, tt_heap_free);
    if (auto gks = api<BOOL (WINAPI *)(BYTE *), "user32", "GetKeyboardState">()) gks(sc->kstate);
    UINT vkey = orig_vk;
    UINT vsc = (UINT)((lParam >> 16) & 0xFFFFu);
    if ((g.info.fdwProperty & IME_PROP_KBD_CHAR_FIRST_) && !(vsc & 0x8000u)) {
        auto tu = api<int (WINAPI *)(UINT, UINT, const BYTE *, LPWSTR, int, UINT, void *), "user32", "ToUnicodeEx">();
        if (tu) {
            int r = tu(orig_vk, vsc & 0xFFu, sc->kstate, sc->ch, 4, 0, hkl);
            if (r <= 0) r = tu(orig_vk, vsc & 0xFFu, sc->kstate, sc->ch, 4, 0, (void *)(uintptr_t)0x04090409u);
            if (r == 1 && sc->ch[0]) vkey = (orig_vk & 0xFFFFu) | ((UINT)sc->ch[0] << 16);
        }
    }
    sc->list.uMsgCount = 256;
    UINT count;
    { tt::AppCall ac; count = fn(vkey, vsc, sc->kstate, &sc->list, 0, c.get()); }
    if (count == 0 || count == ~0u || count > 256u) { sc_undo.end(); tt_heap_free(sc); return FALSE; }
    bool ime_u = (g.info.fdwProperty & IME_PROP_UNICODE_) != 0;
    auto post_w = api<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "PostMessageW">();
    auto post_a = api<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "PostMessageA">();
    for (UINT i = 0; i < count; i++) {
        if (ime_u || !post_a) post_w(hWnd, sc->list.TransMsg[i].message, sc->list.TransMsg[i].wParam, sc->list.TransMsg[i].lParam);
        else post_a(hWnd, sc->list.TransMsg[i].message, sc->list.TransMsg[i].wParam, sc->list.TransMsg[i].lParam);
    }
    sc_undo.end();
    tt_heap_free(sc);
    return TRUE;
}

void tt_imm_filter_key_msg(MSG *m)
{
    if (!m || !m->hwnd || m->wParam == 0xE5u /* VK_PROCESSKEY */) return;
    void *hkl = tt_user_thread_hkl();
    if (!tt_imm_is_installed_hkl(hkl)) return;
    if (tt_ImmProcessKey(m->hwnd, hkl, (UINT)m->wParam, m->lParam, 0))
        m->wParam = 0xE5u /* VK_PROCESSKEY */;
}

WINAPI BOOL tt_imm_translate_key_msg(const MSG *m)
{
    if (!m || !m->hwnd) return FALSE;
    return tt_ImmTranslateMessage(m->hwnd, m->message, m->wParam, m->lParam);
}

/* the test hook: text-input events without an input method (TITANIA_TEST_HOOKS=1 only) */
static WINAPI BOOL tt_TitaniaInjectIme(const WCHAR *preedit, int cbegin, int cend, const WCHAR *commit, unsigned del_before, unsigned del_after)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return FALSE;
    if (!preedit && !commit && cbegin == -2 && cend == -2) {
        tt_wl_test_text_input_leave();
        return TRUE;
    }
    tt_imm_on_text_input((const char16_t *)preedit, cbegin, cend, (const char16_t *)commit, del_before, del_after);
    return TRUE;
}

/* ---- Remaining IMM32 / CtfImm / WINNLS / HotKey exports (137/137 Wine .spec coverage) ---- */

static WINAPI BOOL tt_ImmSetHotKey(DWORD dwHotKeyID, UINT uModifiers, UINT uVKey, void *hKL)
{
    if (dwHotKeyID == 0) return FALSE;
    tt::SysvScopedLock l(imm_lock);
    if (uModifiers == 0 && uVKey == 0) {
        g_hotkeys.erase(dwHotKeyID);
    } else {
        if (!g_hotkeys.count(dwHotKeyID) && !tt::try_hash_insert_probe(g_hotkeys)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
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
    tt::SysvScopedLock l(imm_lock);
    BOOL prev = TRUE;
    auto it = g_winnls_enabled.find(hWnd);
    if (it != g_winnls_enabled.end()) {
        prev = it->second;
        it->second = bEnable ? TRUE : FALSE;
    } else {
        if (!tt::try_hash_insert_probe(g_winnls_enabled)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return prev;
        }
        g_winnls_enabled.emplace(hWnd, bEnable ? TRUE : FALSE);
    }
    imm_sync_hwnd_state_locked();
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
static void *g_ctf_remote_hkl = nullptr;

extern "C" {
void tt_imm_hwnd_destroyed(HWND h)
{
    if (!h || !__atomic_load_n(&g_imm_hwnd_state_live, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(imm_lock);
    assoc.erase(h);
    g_winnls_enabled.erase(h);
    console_ime_erase_locked(h);
    if (ti_wanted_top == h) ti_wanted_top = nullptr;
    imm_sync_hwnd_state_locked();
}
void tt_imm_thread_exit(DWORD tid)
{
    if (!tid) return;
    tid = tt_win_id(tid);   /* (all of this file keeps the ids programs see) */
    if (!g_imm_thr_bloom.may_match(tid)) return;
    std::vector<imc *> to_del;
    bool retired = false;
    {
        tt::SysvScopedLock l(imm_lock);
        imc *first_dying = nullptr;
        std::unordered_set<imc *> dying_set;
        auto erase_assoc_one = [&](imc *c) {
            for (auto ait = assoc.begin(); ait != assoc.end(); ) {
                if (ait->second == c) ait = assoc.erase(ait);
                else ++ait;
            }
        };
        auto note_dying = [&](imc *c) {
            if (!c) return;
            if (!first_dying) { first_dying = c; return; }
            if (first_dying == c) return;
            if (dying_set.empty()) {
                if (!tt::try_hash_insert_probe(dying_set)) {
                    erase_assoc_one(c);
                    return;
                }
                dying_set.insert(first_dying);
            }
            if (!dying_set.count(c)) {
                if (!tt::try_hash_insert_probe(dying_set)) {
                    erase_assoc_one(c);
                    return;
                }
                dying_set.insert(c);
            }
        };
        auto it = thread_default_imcs.find(tid);
        if (it != thread_default_imcs.end()) {
            imc *c = it->second;
            thread_default_imcs.erase(it);
            g_imm_thr_bloom.remove_locked(tid);
            note_dying(c);
            if (c && --c->refs == 0) {
                if (tt::try_vec_grow(to_del, to_del.size() + 1u)) to_del.push_back(c);
                else { retire_imc_locked(c); retired = true; }
            }
        }
        for (auto lit = live_imcs.begin(); lit != live_imcs.end(); ) {
            imc *c = *lit;
            if (c && c->tid == tid) {
                lit = live_imcs.erase(lit);
                g_imm_thr_bloom.remove_locked(tid);
                note_dying(c);
                if (--c->refs == 0) {
                    if (tt::try_vec_grow(to_del, to_del.size() + 1u)) to_del.push_back(c);
                    else { retire_imc_locked(c); retired = true; }
                }
            } else {
                ++lit;
            }
        }
        if (first_dying) {
            for (auto ait = assoc.begin(); ait != assoc.end(); ) {
                bool match = dying_set.empty() ? (ait->second == first_dying) : (dying_set.count(ait->second) != 0);
                if (match) ait = assoc.erase(ait);
                else ++ait;
            }
        }
        if (tsf_disabled_threads.erase(tid)) g_imm_thr_bloom.remove_locked(tid);
        if (ime_windows.erase(tid)) g_imm_thr_bloom.remove_locked(tid);
        imm_sync_ime_windows_locked();
        active_ime_layout_erase_locked(tid);
        creating_ime_tid_erase_all_locked(tid);
        imm_sync_hwnd_state_locked();
        for (size_t i = 0; i < disabled_threads.size(); ) {
            if (disabled_threads[i] == tid) {
                disabled_threads[i] = disabled_threads.back();
                disabled_threads.pop_back();
                g_imm_thr_bloom.remove_locked(tid);
            } else {
                i++;
            }
        }
    }
    for (imc *d : to_del) delete_imc(d);
    if (retired) drain_retired_imm_host();
}
}

static LRESULT send_ime_message_ex_common(HWND hWnd, LPARAM lParam, bool unicode)
{
    (void)unicode;
    if (hWnd) {
        auto is_win = api<BOOL (WINAPI *)(HWND), "user32", "IsWindow">();
        if (is_win && !is_win(hWnd)) return 0;
    }
    if (!lParam) return 0;
    struct IMESTRUCT_HDR_ { UINT fnc; WPARAM wParam; };
    HANDLE hmem = (HANDLE)(uintptr_t)lParam;
    if (tt_GlobalSize(hmem) < sizeof(IMESTRUCT_HDR_)) return 0;
    void *p = tt_GlobalLock(hmem);
    if (!p) return 0;
    if (tt_mem_writable(p, sizeof(IMESTRUCT_HDR_))) {
        (void)tt_poke((WPARAM *)((BYTE *)p + offsetof(IMESTRUCT_HDR_, wParam)), (WPARAM)1u);
    }
    tt_GlobalUnlock(hmem);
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
    auto smw = api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">();
    return smw ? smw(def_ime, msg, wp, lp) : 0;
}
static void copy_u16_trunc(WCHAR *dst, size_t cap, const std::u16string &src)
{
    if (!cap) return;
    size_t n = std::min(src.size(), cap - 1);
    if (n) memcpy(dst, src.data(), n * sizeof(WCHAR));
    dst[n] = 0;
}

static bool u16_ascii_ieq_imm(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t x = a[i], y = b[i];
        if (x >= u'A' && x <= u'Z') x = (char16_t)(x + 32);
        if (y >= u'A' && y <= u'Z') y = (char16_t)(y + 32);
        if (x != y) return false;
    }
    return true;
}

static void fill_ime_info_ex(IMEINFOEX_ &ex, void *hkl, const installed_ime *e)
{
    memset(&ex, 0, sizeof ex);
    ex.hkl = hkl;
    ex.dwImeWinVersion = 0x00040000u;
    if (e) {
        if (e->info_cached) {
            ex.ImeInfo = e->info;
        } else {
            ex.ImeInfo.fdwProperty = IME_PROP_UNICODE_ | IME_PROP_AT_CARET_ | IME_PROP_COMPLETE_ON_UNSELECT_;
            ex.ImeInfo.fdwConversionCaps = 0x000Fu;
            ex.ImeInfo.fdwSentenceCaps = 0x000Fu;
            ex.ImeInfo.fdwSCSCaps = 0x0003u;
            ex.ImeInfo.fdwSelectCaps = 0x0003u;
        }
        copy_u16_trunc(ex.wszUIClass, 16, e->ui_class);
        copy_u16_trunc(ex.wszImeDescription, 50, e->desc);
        copy_u16_trunc(ex.wszImeFile, 80, e->filename);
        ex.fLoadFlag = e->mod ? 1 : 0;
    } else {
        ex.ImeInfo.fdwProperty = IME_PROP_UNICODE_ | IME_PROP_AT_CARET_ | IME_PROP_COMPLETE_ON_UNSELECT_;
        WCHAR fn[80] = {};
        if (tt_ImmGetIMEFileNameW(hkl, fn, 80) > 0) memcpy(ex.wszImeFile, fn, sizeof fn);
        WCHAR desc[50] = {};
        if (tt_ImmGetDescriptionW(hkl, desc, 50) > 0) memcpy(ex.wszImeDescription, desc, sizeof desc);
    }
}

static bool is_known_kbd_layout(void *hkl)
{
    if (!hkl) return false;
    uintptr_t kl = (uintptr_t)hkl & 0xFFFFFFFFu;
    if (((uintptr_t)tt_user_thread_hkl() & 0xFFFFFFFFu) == kl) return true;
    auto gkll = api<int (WINAPI *)(int, HANDLE *), "user32", "GetKeyboardLayoutList">();
    if (!gkll) return false;
    int n = gkll(0, nullptr);
    if (n <= 0) return false;
    std::vector<HANDLE> list((size_t)n);
    int got = gkll(n, list.data());
    for (int i = 0; i < got && i < n; i++)
        if (((uintptr_t)list[(size_t)i] & 0xFFFFFFFFu) == kl) return true;
    return false;
}

static WINAPI BOOL tt_ImmGetImeInfoEx(void *pImeInfoEx, DWORD searchType, const void *pvSearchKey)
{
    if (!pImeInfoEx || !tt_mem_writable(pImeInfoEx, sizeof(IMEINFOEX_)) || !pvSearchKey) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    IMEINFOEX_ ex{};
    bool found = false;
    if (searchType == 0u /* ImeInfoExKeyboardLayout */ || searchType == 1u /* ImeInfoExKeyboardLayoutTFS */) {
        void *hkl = nullptr;
        if (!tt_peek_copy(&hkl, pvSearchKey, sizeof hkl)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        if (!hkl) return FALSE;
        DWORD kl = (DWORD)(uintptr_t)hkl;
        bool tsf_disabled = false;
        {
            tt::SysvScopedLock l(imm_lock);
            auto it = installed_imes.find(kl);
            if (it != installed_imes.end()) {
                fill_ime_info_ex(ex, hkl, &it->second);
                found = true;
            } else {
                tsf_disabled = tsf_disabled_process || tsf_disabled_threads.count(current_tid()) != 0;
            }
        }
        if (!found && !tsf_disabled && is_known_kbd_layout(hkl)) {
            fill_ime_info_ex(ex, hkl, nullptr);
            found = true;
        }
    } else if (searchType == 2u /* ImeInfoExImeWindow */ || searchType == 3u /* ImeInfoExImeFileName */) {
        std::u16string key;
        bool oom = false;
        if (!tt_peek_guest_wstr((LPCWSTR)pvSearchKey, key, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (key.empty()) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt::SysvScopedLock l(imm_lock);
        for (const auto &kv : installed_imes) {
            const std::u16string &cand = (searchType == 2u) ? kv.second.ui_class : kv.second.filename;
            if (!cand.empty() && u16_ascii_ieq_imm(cand, key)) {
                fill_ime_info_ex(ex, (void *)(intptr_t)(int32_t)kv.first, &kv.second);
                found = true;
                break;
            }
        }
    } else {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!found) return FALSE;
    return tt_poke_copy(pImeInfoEx, &ex, sizeof ex) ? TRUE : FALSE;
}
static WINAPI BOOL tt_ImmLoadLayout(void *hkl, void *pImeInfoEx)
{
    if (!hkl || !pImeInfoEx || !tt_mem_writable(pImeInfoEx, sizeof(IMEINFOEX_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    {
        ime_mod_guard g;
        g.acquire(hkl);
    }
    return tt_ImmGetImeInfoEx(pImeInfoEx, 0u /* ImeInfoExKeyboardLayout */, &hkl);
}
static WINAPI void *tt_ImmLockClientImc(void *himc) { return lock_imc_impl(himc, false); }
static WINAPI void tt_ImmUnlockClientImc(void *pClientImc)
{
    if (!pClientImc) return;
    imc *del = nullptr;
    bool invalid = false;
    {
        tt::SysvScopedLock l(imm_lock);
        imc *found = nullptr;
        for (auto &kv : thread_default_imcs) {
            if (&kv.second->ic == pClientImc || kv.second == pClientImc) { found = kv.second; break; }
        }
        if (!found) {
            for (imc *p : live_imcs) {
                if (&p->ic == pClientImc || p == pClientImc) { found = p; break; }
            }
        }
        if (!found) {
            for (imc *p : locked_imcs) {
                if (&p->ic == pClientImc || p == pClientImc) { found = p; break; }
            }
        }
        if (found) invalid = !unlock_imc_locked(found, &del);
    }
    if (del) delete_imc(del);
    if (invalid) tt_set_last_error(6 /* ERROR_INVALID_HANDLE */);
}
static WINAPI void *tt_ImmLockImeDpi(void *hkl)
{
    if (!hkl || !real_ime(hkl)) return nullptr;
    tt::SysvScopedLock l(imm_lock);
    auto it = g_ime_dpis.find(hkl);
    if (it != g_ime_dpis.end()) {
        it->second->cLockObj++;
        return it->second;
    }
    IMEDPI_ *dpi = new (std::nothrow) IMEDPI_{};
    if (!dpi) return nullptr;
    if (!tt::try_hash_insert_probe(g_ime_dpis)) {
        delete dpi;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    dpi->hKL = hkl;
    dpi->dwCodePage = 65001u;
    dpi->cLockObj = 1;
    g_ime_dpis[hkl] = dpi;
    return dpi;
}
static WINAPI void tt_ImmUnlockImeDpi(void *pImeDpi)
{
    if (!pImeDpi) return;
    tt::SysvScopedLock l(imm_lock);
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
        auto is_win = api<BOOL (WINAPI *)(HWND), "user32", "IsWindow">();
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
    c.reset();
    DWORD count = tt_ImmGetImeMenuItemsW(himc, 0, 0, nullptr, nullptr, 0);
    if (!count) return 0;
    size_t items_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(IMEMENUITEMINFOW_), &items_bytes)) return 0;
    size_t total = 0;
    if (!tt::checked_add(sizeof(DWORD), items_bytes, &total) || total > UINT32_MAX) return 0;
    typedef HANDLE (WINAPI *cfm_t)(HANDLE, void *, DWORD, DWORD, DWORD, LPCWSTR);
    typedef void *(WINAPI *mvof_t)(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
    typedef BOOL (WINAPI *uvof_t)(const void *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto pCfm = api<cfm_t, "kernel32", "CreateFileMappingW">();
    auto pMap = api<mvof_t, "kernel32", "MapViewOfFile">();
    auto pUnmap = api<uvof_t, "kernel32", "UnmapViewOfFile">();
    auto pClose = api<ch_t, "kernel32", "CloseHandle">();
    if (!pCfm || !pMap || !pUnmap || !pClose) return 0;
    HANDLE hm = pCfm(INVALID_HANDLE_VALUE, nullptr, 0x04 /* PAGE_READWRITE */, 0, (DWORD)total, (LPCWSTR)u"ImmMenuInfo");
    if (!hm) return 0;
    void *view = pMap(hm, 0x0002 /* FILE_MAP_WRITE */, 0, 0, total);
    if (!view) { pClose(hm); return 0; }
    struct MapCleanup { HANDLE hm; void *view; uvof_t pUnmap; ch_t pClose; };
    auto *mc = new (std::nothrow) MapCleanup{ hm, view, pUnmap, pClose };
    if (!mc) { pUnmap(view); pClose(hm); return 0; }
    DWORD written = 0;
    {
        tt::UnwindUndo map_guard(mc, [](void *p) {
            auto *m = static_cast<MapCleanup *>(p);
            MapCleanup copy = *m;
            delete m;
            if (copy.view) copy.pUnmap(copy.view);
            if (copy.hm) copy.pClose(copy.hm);
        });
        written = tt_ImmGetImeMenuItemsW(himc, 0, 0, nullptr, (BYTE *)view + sizeof(DWORD), (DWORD)items_bytes);
        (void)tt_poke_copy(view, &written, sizeof(DWORD));
        map_guard.end();
        delete mc;
    }
    pUnmap(view);
    pClose(hm);
    return written;
}
static WINAPI BOOL tt_ImmRegisterClient(void *pSharedInfo, HINSTANCE hDll)
{
    if (!pSharedInfo || !tt_mem_readable(pSharedInfo, sizeof(void *)) || !hDll) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_ImmSetActiveContextConsoleIME(HWND hWnd, BOOL fFlag)
{
    if (!hWnd) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock l(imm_lock);
    auto it = g_console_ime_active.find(hWnd);
    if (it != g_console_ime_active.end()) {
        it->second = fFlag ? TRUE : FALSE;
    } else {
        if (!imm_hash_insert_oom_ok(g_console_ime_active)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_console_ime_active.emplace(hWnd, fFlag ? TRUE : FALSE);
    }
    imm_sync_hwnd_state_locked();
    return TRUE;
}
static WINAPI LRESULT tt_ImmSystemHandler(void *himc, WPARAM wParam, LPARAM lParam)
{
    imc_ref c = ctx_of(himc);
    if (!c) return 0;
    c.reset();
    if (wParam == 0x1Bu /* IMS_SETOPENSTATUS */) {
        tt_ImmSetOpenStatus(himc, lParam != 0);
        return 1;
    }
    return 0;
}

static WINAPI LRESULT tt___wine_ime_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, BOOL unicode)
{
    auto defw = unicode ? api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "DefWindowProcW">() : api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "DefWindowProcA">();
    return defw ? defw(hwnd, msg, wp, lp) : 0;
}

/* ---- CtfImm* exports ---- */
static WINAPI BOOL tt_CtfImmAppCompatEnableIMEonProtectedCode(void) { return TRUE; }
static WINAPI void tt_CtfImmCoUninitialize(void) {}
static WINAPI LRESULT tt_CtfImmDispatchDefImeMessage(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    auto defw = api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "DefWindowProcW">();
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
    (void)bAttr;
    if (!pGuidAtom || !tt_mem_writable(pGuidAtom, sizeof(DWORD))) return (LONG)0x80070057u;
    *pGuidAtom = 0;
    imc_ref c = ctx_of(himc);
    if (!c) return (LONG)0x80004005u; /* E_FAIL */
    /* Win11 26100: plain HIMCs without an active CTF IME guid-map return E_FAIL even after ITfThreadMgr::Activate. */
    return (LONG)0x80004005u; /* E_FAIL */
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
    /* Win11 26100: FALSE unless the HIMC has an active CTF IME guid-map (not merely ITfThreadMgr::Activate). */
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
        tt::SysvScopedLock l(imm_lock);
        assoc.erase(hwnd);
        console_ime_erase_locked(hwnd);
        imm_sync_hwnd_state_locked();
    }
    return 0;
}
static WINAPI LONG tt_CtfImmNotify(void *himc, DWORD dw1, DWORD dw2)
{
    imc_ref c = ctx_of(himc);
    if (!c) return (LONG)0x80070057u; /* E_INVALIDARG */
    c.reset();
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
    DWORD st;
    {
        tt::ScopedLock l(imm_lock);
        st = (g_ctf_cicero_started && !tsf_disabled_process) ? 1u : 0u;
    }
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
    auto is_win = api<BOOL (WINAPI *)(HWND), "user32", "IsWindow">();
    if (!hWnd || (is_win && !is_win(hWnd))) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (puVKey && !tt_mem_writable(puVKey, sizeof(UINT))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    bool console_active = false;
    {
        tt::ScopedLock l(imm_lock);
        auto it = g_console_ime_active.find(hWnd);
        if (it != g_console_ime_active.end()) console_active = (it->second != FALSE);
    }
    if (!console_active) {
        if (puVKey && (msg == 0x0100u || msg == 0x0104u)) *puVKey = (UINT)(wParam & 0xFFFFu);
        return FALSE;
    }
    void *himc = tt_ImmGetContext(hWnd);
    if (!himc) return FALSE;
    BOOL open = tt_ImmGetOpenStatus(himc);
    BOOL handled = FALSE;
    if (open && (msg == 0x0100u /* WM_KEYDOWN */ || msg == 0x0104u /* WM_SYSKEYDOWN */)) {
        UINT vk = (UINT)(wParam & 0xFFFFu);
        if (vk != 0 && vk != 0xE5u) {
            void *hkl = nullptr;
            {
                tt::ScopedLock l(imm_lock);
                auto it = active_ime_layouts.find(current_tid());
                if (it != active_ime_layouts.end()) hkl = it->second;
            }
            if (hkl && tt_ImmProcessKey(hWnd, hkl, vk, (DWORD)lParam, 0)) {
                if (puVKey) *puVKey = 0xE5u /* VK_PROCESSKEY */;
                handled = TRUE;
            } else if (puVKey) {
                *puVKey = vk;
            }
        }
    } else if (puVKey && (msg == 0x0100u || msg == 0x0101u || msg == 0x0104u || msg == 0x0105u)) {
        *puVKey = (UINT)(wParam & 0xFFFFu);
    }
    tt_ImmReleaseContext(hWnd, himc);
    return handled;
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
    tt::SysvScopedLock l(imm_lock);
    if (tsf_disabled_process || tsf_disabled_threads.count(current_tid())) return (LONG)0x80004005u; /* E_FAIL */
    if (hkl && !active_ime_layout_put_locked(current_tid(), hkl)) return (LONG)0x8007000Eu; /* E_OUTOFMEMORY */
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
