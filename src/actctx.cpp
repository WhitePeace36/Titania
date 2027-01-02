/*
 * Activation contexts (kernel32): CreateActCtx, Activate/Deactivate, AddRef/Release,
 * GetCurrentActCtx, QueryActCtx(W), FindActCtxSectionString/Guid, ZombifyActCtx, and the
 * side-by-side binding the loader does with them.
 *
 * A manifest (an executable's RT_MANIFEST resource 1, a DLL's resource 2, a file) names the
 * assemblies it depends on: <dependency><dependentAssembly><assemblyIdentity name= version=
 * processorArchitecture= publicKeyToken=/>. A context resolves each one:
 *   1. publisher policy: the newest C:\Windows\WinSxS\Manifests\<arch>_policy.<major>.<minor>.<name>_
 *      <token>_<version>_*.manifest whose <bindingRedirect oldVersion= newVersion=> covers the
 *      wanted version replaces it (a program built against the VC++ 2008 RTM runtime 9.0.21022.8
 *      gets the installed 9.0.30729.6161);
 *   2. the shared assembly WinSxS\Manifests\<arch>_<name>_<token>_<version>_<language>_<hash>.manifest
 *      with its files in WinSxS\<the same name>\ (the hash is not computed: the identity is matched);
 *   3. else a private assembly next to the program: <dir>\<name>.manifest (files in <dir>) or
 *      <dir>\<name>\<name>.manifest (files there), as programs ship Microsoft.VC90.CRT.
 * The <file name=> entries of a resolved assembly's manifest are what it redirects: the loader
 * (tt_sxs_find_dll, called before the ordinary search) takes msvcr90.dll from the assembly the
 * importing module's manifest, the thread's active context or the program's manifest names, and
 * FindActCtxSectionString answers for those names in the DLL redirection section (Microsoft's
 * msvcr80/msvcr90 refuse to initialise, R6034, when they were not loaded through a manifest).
 * One module of a name per process, as everywhere in the loader: two versions of an assembly
 * side by side are not supported. Other sections (window classes, COM) report "not found":
 * Titania has one version of each builtin DLL (comctl32 v6 behaviour included).
 *
 * The per-thread activation stack and cookies behave as on Windows, which MFC checks (its
 * CActivationContext ENSUREs every call and throws CInvalidArgException on failure).
 */
#include "titania.h"

#define ACTCTX_BUILTIN(dll, name) ({ \
    static void *tt_cached_slot_ = nullptr; \
    tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); \
})
#include "util/try_alloc.h"
#include "util/host_name.h"
#include "util/wow64_mirror.h"
#include "fingerprint.h"
#include "util/told_version.h"
#include "util/fnv1a.h"
#include "util/guid.h"
#include "util/ascii.h"
#include "util/guid_hash.h"
#include "util/rwlock.h"
#include "util/pe_view.h"
#include "util/keep_errno.h"
#include "util/fd_io.h"
#include "util/file_sources.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/random.h"
#include "util/sysv_lock.h"
#include "nt_internal.h"
#include "sxs_com.h"
#include "module_lookup.h"
#include <algorithm>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <unistd.h>
#include <dirent.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <map>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#define TT_NOSP __attribute__((no_stack_protector))
#define ERROR_SXS_KEY_NOT_FOUND 14007
#define ERROR_SXS_SECTION_NOT_FOUND 14000   /* (bug: 14001, ERROR_SXS_CANT_GEN_ACTCTX) */
#define ERROR_SXS_PROCESS_DEFAULT_ALREADY_SET 14011
#define ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID 0x4
#define ACTCTX_FLAG_RESOURCE_NAME_VALID 0x8
#define ACTCTX_FLAG_SET_PROCESS_DEFAULT 0x10
#define ACTCTX_FLAG_HMODULE_VALID 0x80
#define QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX 0x4
#define QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE 0x8
#define QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS 0x10
#define QUERY_ACTCTX_FLAG_NO_ADDREF         0x80000000u

namespace {
/* a resolved dependency: where its files are and which names it redirects */
struct sxs_asm { std::string name, version, dir, manifest, manifest_xml; std::vector<std::string> files; };
/* registration-free COM/CLR/windowClass & assembly info: what FindActCtxSection* and QueryActCtxW hand out */
struct sxs_class { GUID clsid, alias; tt_sxs_class info; ULONG roster = 1; bool is_clr = false; std::string dll_name; std::vector<std::string> progids; std::vector<BYTE> data; uint32_t sec_off = 0, sec_len = 0; };
struct sxs_proxy { GUID iid, proxy; ULONG roster = 1; std::vector<BYTE> data; uint32_t sec_off = 0, sec_len = 0; };
struct sxs_surrogate { GUID clsid; ULONG roster = 1; std::vector<BYTE> data; uint32_t sec_off = 0, sec_len = 0; };
struct sxs_wndclass { std::string orig, low, redir, dll; ULONG roster = 1; };
struct sxs_activatable { std::string orig, low, module, file; DWORD threading_model = 0; ULONG roster = 1; };
struct sxs_typelib { GUID tlbid; std::string dll, helpdir; WORD langid = 0, flags = 0, major = 0, minor = 0; ULONG roster = 1; uint32_t sec_off = 0, sec_len = 0; };
struct sxs_wc_loc { uint32_t off = 0, len = 0; ULONG roster = 1; };
struct sxs_asm_info { std::string encoded_id, manifest_win, dir_win; ULONG file_count = 0; std::vector<std::string> files; uint32_t sec_off = 0, sec_len = 0; };
struct sxs_set {
    bool resolved = false;
    bool dep_failed = false;
    unsigned generation = 0;
    std::string root_manifest_win, app_dir_win;
    std::vector<std::string> own_files;
    std::string own_dir;   /* the folder own_files are in; "": they are not redirected */
    std::vector<sxs_asm> asms;
    std::vector<sxs_asm_info> asm_infos;
    std::vector<sxs_class> classes;
    std::unordered_set<GUID, tt::GuidHash> class_ids;   /* of classes */
    std::vector<sxs_proxy> proxies;
    std::vector<sxs_surrogate> surrogates;
    std::vector<sxs_wndclass> wndclasses;
    std::vector<sxs_activatable> activatables;
    std::vector<sxs_typelib> typelibs;
    std::vector<BYTE> class_sec, proxy_sec, surrogate_sec, progid_sec, dll_sec, wndclass_sec, asm_info_sec, tlib_sec, activatable_sec;
    uint32_t tlib_names_off = 0, tlib_names_len = 0;
    std::unordered_map<std::string, uint32_t> progid_map;   /* lowercase progid -> offset in progid_sec */
    std::unordered_map<std::string, ULONG> progid_roster;   /* lowercase progid -> assembly roster index */
    std::unordered_map<std::string, sxs_wc_loc> dll_map;    /* lowercase dll -> entry in dll_sec */
    std::unordered_map<std::string, sxs_wc_loc> wndclass_map; /* lowercase windowClass -> entry in wndclass_sec */
    std::unordered_map<std::string, sxs_wc_loc> activatable_map; /* lowercase classId -> entry in activatable_sec */
};
/* refs: every reference, 0: not a context (any more). handles: those the program has and gives back with ReleaseActCtx (bug: one release
 * too many took the reference of a thread's frame). names: see redirected_names. The memory of one that ended is used for the next context
 * and for nothing else (next_free), so refs may be looked at without live_lock. */
struct actctx { DWORD magic; LONG refs, handles; WCHAR *source; WCHAR *asm_dir; bool zombie, no_inherit; char *manifest; size_t manifest_len; sxs_set *sxs; alignas(8) uint64_t names; actctx *next_free; };
/* What the TEB shows of the thread's stack of activated contexts, Windows' layout: TEB.ActivationContextStackPointer
 * -> ACTIVATION_CONTEXT_STACK.ActiveFrame -> RTL_ACTIVATION_CONTEXT_STACK_FRAME (Previous, ActivationContext, Flags).
 * Programs and Microsoft's DLLs read it directly (bug: the pointer stayed NULL). */
struct RTL_ACTCTX_FRAME_ { RTL_ACTCTX_FRAME_ *Previous; void *ActivationContext; ULONG Flags; };
struct ACTCTX_STACK_ { RTL_ACTCTX_FRAME_ *ActiveFrame; LIST_ENTRY FrameListCache; ULONG Flags, NextCookieSequenceNumber, StackId; };
static_assert(sizeof(RTL_ACTCTX_FRAME_) == (TT_64 ? 24 : 12) && offsetof(RTL_ACTCTX_FRAME_, ActivationContext) == (TT_64 ? 8 : 4) &&
              offsetof(RTL_ACTCTX_FRAME_, Flags) == (TT_64 ? 16 : 8), "RTL_ACTIVATION_CONTEXT_STACK_FRAME");
static_assert(sizeof(ACTCTX_STACK_) == (TT_64 ? 40 : 24) && offsetof(ACTCTX_STACK_, FrameListCache) == (TT_64 ? 8 : 4) &&
              offsetof(ACTCTX_STACK_, Flags) == (TT_64 ? 24 : 12) && offsetof(ACTCTX_STACK_, StackId) == (TT_64 ? 32 : 20), "ACTIVATION_CONTEXT_STACK");
/* shown: the frame the TEB's chain holds for this entry: rtl, or the caller's own frame (the "unsafe fast" calls) */
struct act_frame { actctx *ctx; ULONG_PTR cookie; RTL_ACTCTX_FRAME_ rtl; RTL_ACTCTX_FRAME_ *shown; };
}
#define ACTCTX_MAGIC 0x58544341u   /* "ACTX" */
/* one per thread (act_own), and one per fiber CreateFiber made, as on Windows: act_cur is the running fiber's, NULL
 * for the thread's own (bug: a fiber's activations stayed active in the fiber switched to) */
struct act_state { act_frame *stack; int depth, cap; ACTCTX_STACK_ teb; };   /* stack: allocated by the first activation, which few threads and fibers make; grows dynamically */
static __thread act_state act_own, *act_cur, *act_thread_heap;
static inline act_state &act(void) { return act_cur ? *act_cur : act_own; }
#define act_stack (act().stack)
#define act_depth (act().depth)
#define act_teb (act().teb)
#define TEB_ACT_STACK (*(void **)(tt_teb() + (TT_64 ? 0x2c8 : 0x1a8)))   /* TEB.ActivationContextStackPointer */
/* after every push and pop: the TEB's view follows act_stack */
__attribute__((always_inline)) static inline void act_publish(void)
{
    act_state &s = act();
    s.teb.ActiveFrame = s.depth ? s.stack[s.depth - 1].shown : nullptr;
    s.teb.FrameListCache.Flink = s.teb.FrameListCache.Blink = &s.teb.FrameListCache;
    TEB_ACT_STACK = &s.teb;
}
static inline void ctx_release(actctx *c);
[[gnu::noinline, gnu::cold]] static WINAPI bool act_push_grow(act_state *s, actctx *c);
static constexpr int ACT_COOKIE_TYPE_SHIFT = (int)(sizeof(ULONG_PTR) * 8 - 4);
static constexpr ULONG_PTR ACT_COOKIE_TYPE_MASK = (ULONG_PTR)0xFu << ACT_COOKIE_TYPE_SHIFT;
static constexpr ULONG_PTR ACT_COOKIE_TYPE_NORMAL = (ULONG_PTR)1u << ACT_COOKIE_TYPE_SHIFT;
static constexpr ULONG_PTR ACT_COOKIE_SEQ_MASK = TT_64 ? (ULONG_PTR)0xFFFFFFFFu : (ULONG_PTR)0xFFFu;
static constexpr ULONG_PTR ACT_COOKIE_PREFIX_MASK = ~ACT_COOKIE_SEQ_MASK;
__attribute__((noinline, cold)) static ULONG_PTR act_cookie_prefix_init(void)
{
    ULONG_PTR r = 0;
    tt_getrandom_full(&r, sizeof r);
    ULONG_PTR tag = r & (ACT_COOKIE_PREFIX_MASK & ~ACT_COOKIE_TYPE_MASK);
    if (!tag) tag = (ULONG_PTR)0xA5A5u << (TT_64 ? 32 : 12);
    return ACT_COOKIE_TYPE_NORMAL | tag;
}
static const ULONG_PTR act_cookie_prefix = act_cookie_prefix_init();
static ULONG_PTR next_cookie = 0x100;
__thread bool tt_actctx_used;   /* false: no context is active on this thread (threadpool.cpp asks at a submit and after a callback) */
/* pushes c (the frame takes its reference) on the running stack; its cookie, 0 when there is no room (c released) */
__attribute__((always_inline)) static inline ULONG_PTR act_push(actctx *c)
{
    act_state &s = act();
    if (__builtin_expect(s.depth == s.cap, 0)) {
        if (!act_push_grow(&s, c)) return 0;
    }
    ULONG_PTR seq;
    while (!(seq = __atomic_add_fetch(&next_cookie, 1, __ATOMIC_RELAXED) & ACT_COOKIE_SEQ_MASK)) {}   /* 0: no cookie (a wrap on i386) */
    ULONG_PTR k = act_cookie_prefix | seq;
    act_frame &f = s.stack[s.depth];
    f = { c, k, { s.depth ? s.stack[s.depth - 1].shown : nullptr, c, 8 /* heap allocated: not a caller's frame */ }, nullptr };
    f.shown = &f.rtl;
    s.depth++;
    tt_actctx_used = true;
    act_publish();
    return k;
}
/* loader.cpp, at a thread's start and end: every thread has the (empty) stack from its start, as on Windows, where
 * code reads ActivationContextStackPointer->ActiveFrame without a check; the block lives in the thread's TLS, so
 * the TEB stops pointing at it when the thread ends */
static WINAPI void tt_RtlFreeThreadActivationContextStack(void);
void *tt_actctx_fiber_new(void);
void tt_actctx_fiber_free(void *state);
static pthread_mutex_t inherit_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t inherit_count = 0;
using InheritMap = std::unordered_map<uint64_t, actctx *>;
static pthread_once_t inherit_map_once = PTHREAD_ONCE_INIT;
static InheritMap *inherit_map_ptr = nullptr;
alignas(InheritMap) static unsigned char inherit_map_buf[sizeof(InheritMap)];
static void inherit_map_construct(void)
{
    InheritMap *m = new (inherit_map_buf) InheritMap();
    __atomic_store_n(&inherit_map_ptr, m, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static InheritMap *inherit_map_init(void)
{
    pthread_once(&inherit_map_once, inherit_map_construct);
    return __atomic_load_n(&inherit_map_ptr, __ATOMIC_ACQUIRE);
}
static inline InheritMap &inherit_map()
{
    InheritMap *m = __atomic_load_n(&inherit_map_ptr, __ATOMIC_ACQUIRE);
    return __builtin_expect(m != nullptr, 1) ? *m : *inherit_map_init();
}
extern bool tt_tp_owns_thread(const tt_thread *t);   /* threadpool.cpp */
void tt_actctx_thread_prepare(const tt_thread *t)
{
    actctx *c = act_depth ? act_stack[act_depth - 1].ctx : nullptr;
    if (!c || c->no_inherit || tt_tp_owns_thread(t)) return;   /* (a thread of a pool serves everybody, not the one that caused its start) */
    const uint64_t serial = t->serial;
    __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
    actctx *old = nullptr;
    pthread_mutex_lock(&inherit_lock);
    auto &m = inherit_map();
    auto it = m.find(serial);
    if (it != m.end()) { old = it->second; it->second = c; }
    else { m[serial] = c; __atomic_add_fetch(&inherit_count, 1, __ATOMIC_RELEASE); }
    pthread_mutex_unlock(&inherit_lock);
    if (old) ctx_release(old);
}
void tt_actctx_thread_cancel(uint64_t serial)
{
    if (!__atomic_load_n(&inherit_count, __ATOMIC_ACQUIRE)) return;
    actctx *c = nullptr;
    pthread_mutex_lock(&inherit_lock);
    auto &m = inherit_map();
    auto it = m.find(serial);
    if (it != m.end()) { c = it->second; m.erase(it); __atomic_sub_fetch(&inherit_count, 1, __ATOMIC_RELEASE); }
    pthread_mutex_unlock(&inherit_lock);
    if (c) ctx_release(c);
}
void tt_actctx_thread_init(void)
{
    if (!act_thread_heap && !act_cur) {
        act_thread_heap = (act_state *)tt_actctx_fiber_new();
        if (act_thread_heap) act_cur = act_thread_heap;
    }
    act_publish();
    if (!__atomic_load_n(&inherit_count, __ATOMIC_ACQUIRE)) return;
    tt_thread *t = tt_thread_has_teb() ? tt_current() : nullptr;
    if (!t) return;
    actctx *c = nullptr;
    pthread_mutex_lock(&inherit_lock);
    auto &m = inherit_map();
    auto it = m.find(t->serial);
    if (it != m.end()) { c = it->second; m.erase(it); __atomic_sub_fetch(&inherit_count, 1, __ATOMIC_RELEASE); }
    pthread_mutex_unlock(&inherit_lock);
    if (c && act_push(c)) act_stack[act_depth - 1].cookie = 0;   /* (tt_actctx_thread_ends) */
}
extern "C" {
void tt_combase_winrt_thread_exit(uint64_t serial);
void tt_rpcrt4_thread_exit(uint64_t serial);
void tt_win32u_thread_exit(DWORD tid);
void tt_imm_thread_exit(DWORD tid);
}

void tt_actctx_thread_exit(void)
{
    if (uint64_t s = tt_issuer()) {
        tt_combase_winrt_thread_exit(s);
        tt_rpcrt4_thread_exit(s);
    }
    if (tt_thread_has_teb()) {
        DWORD tid = (DWORD)tt_current()->tid;
        tt_win32u_thread_exit(tid);
        tt_imm_thread_exit(tid);
    }
    tt_RtlFreeThreadActivationContextStack();
    if (act_thread_heap) {
        act_state *h = act_thread_heap;
        act_thread_heap = nullptr;
        if (act_cur == h) act_cur = nullptr;
        tt_actctx_fiber_free(h);
    }
    if (act_cur) { act_cur = nullptr; tt_RtlFreeThreadActivationContextStack(); }   /* ended in a fiber: the thread's own too */
    TEB_ACT_STACK = nullptr;
    free(act_own.stack);
    act_own.stack = nullptr;
    act_own.cap = 0;
}
/* fiber.cpp */
void *tt_actctx_fiber_new(void)
{
    act_state *s = (act_state *)calloc(1, sizeof(act_state));
    if (s) s->teb.FrameListCache.Flink = s->teb.FrameListCache.Blink = &s->teb.FrameListCache;
    return s;
}
void *tt_actctx_fiber_promote(void)
{
    if (act_thread_heap && (!act_cur || act_cur == act_thread_heap)) {
        act_state *s = act_thread_heap;
        act_thread_heap = nullptr;
        act_cur = s;
        act_publish();
        return s;
    }
    act_state *s = (act_state *)calloc(1, sizeof(act_state));
    if (!s) return nullptr;
    s->stack = act_own.stack;
    s->depth = act_own.depth;
    s->cap = act_own.cap;
    s->teb = act_own.teb;
    s->teb.FrameListCache.Flink = s->teb.FrameListCache.Blink = &s->teb.FrameListCache;
    memset(&act_own, 0, sizeof act_own);
    act_own.teb.FrameListCache.Flink = act_own.teb.FrameListCache.Blink = &act_own.teb.FrameListCache;
    act_cur = s;
    act_publish();
    return s;
}
void tt_actctx_fiber_demote(void)
{
    act_state *s = act_cur;
    if (!s) return;
    if (act_thread_heap && act_thread_heap != s) {
        act_state *old = act_thread_heap;
        act_thread_heap = nullptr;
        tt_actctx_fiber_free(old);
    }
    act_thread_heap = s;
    act_publish();
}
void *tt_actctx_fiber_switch(void *to)   /* returns what is left */
{
    act_state *from = &act();
    act_cur = (act_state *)to;
    TEB_ACT_STACK = act_cur ? &act_cur->teb : &act_own.teb;   /* up to date: every push and pop publishes */
    if (act_depth) tt_actctx_used = true;   /* (the fiber may come from another thread) */
    return from;
}
void tt_actctx_fiber_free(void *state)
{
    act_state *s = (act_state *)state;
    if (!s) return;
    if (act_thread_heap == s) act_thread_heap = nullptr;
    if (act_cur == s) { act_cur = nullptr; act_publish(); }   /* (ConvertFiberToThread, then DeleteFiber of that fiber) */
    while (s->depth > 0) ctx_release(s->stack[--s->depth].ctx);
    free(s->stack);
    free(s);
}

/* the live contexts: a handle is looked up, never dereferenced first (a probe of the memory cost
 * ~500 ns per Activate/Deactivate pair, and a readable block holding the magic passed) */
static pthread_rwlock_t live_lock = PTHREAD_RWLOCK_INITIALIZER;
using LiveSet = std::unordered_set<const actctx *>;
static pthread_once_t live_once = PTHREAD_ONCE_INIT;
static LiveSet *live_ptr = nullptr;
alignas(LiveSet) static unsigned char live_buf[sizeof(LiveSet)];
static void live_construct(void)
{
    LiveSet *s = new (live_buf) LiveSet();
    __atomic_store_n(&live_ptr, s, __ATOMIC_RELEASE);
}
static WINAPI __attribute__((noinline, cold)) LiveSet *live_init(void)
{
    pthread_once(&live_once, live_construct);
    return __atomic_load_n(&live_ptr, __ATOMIC_ACQUIRE);
}
static inline LiveSet &live()
{
    LiveSet *s = __atomic_load_n(&live_ptr, __ATOMIC_ACQUIRE);
    return __builtin_expect(s != nullptr, 1) ? *s : *live_init();
}
static actctx *ctx_unused;   /* under live_lock */
static actctx *ctx_new(void)
{
    {
        tt::SysvScopedWrLock lk(live_lock);
        if (actctx *c = ctx_unused) {
            ctx_unused = c->next_free;
            c->next_free = nullptr;
            return c;
        }
    }
    return (actctx *)calloc(1, sizeof(actctx));
}
static void ctx_free(actctx *c)   /* its refs are 0 */
{
    free(c->source); free(c->asm_dir); free(c->manifest); delete c->sxs;
    c->source = c->asm_dir = nullptr; c->manifest = nullptr; c->sxs = nullptr;
    c->magic = 0; c->handles = 0; c->zombie = c->no_inherit = false; c->manifest_len = 0; c->names = 0;
    tt::SysvScopedWrLock lk(live_lock);
    c->next_free = ctx_unused;
    ctx_unused = c;
}
static bool ctx_publish(actctx *c, LONG handles = 1)   /* with one reference; 1: the program's */
{
    tt::SysvScopedWrLock lk(live_lock);
    auto &lv = live();
    if (lv.find(c) == lv.end() && !tt::try_hash_insert_probe(lv)) return false;
    c->magic = ACTCTX_MAGIC;
    c->handles = handles;
    lv.insert(c);
    __atomic_store_n(&c->refs, 1, __ATOMIC_RELEASE);
    return true;
}
/* a garbage handle is ERROR_INVALID_PARAMETER on Windows, never a crash (bug: it was dereferenced).
 * Looking up and taking a reference are one step under the lock, and the count reaches zero only
 * under it: a handle released on another thread meanwhile is either still alive with our reference
 * or not found (bug: found, then freed by the releasing thread, then released again: a double free) */
static WINAPI actctx *ctx_ref(HANDLE h)
{
    actctx *c = (actctx *)h;
    if (!c || c == (actctx *)INVALID_HANDLE_VALUE) return nullptr;
    tt::ScopedRdLock lk(live_lock);
    bool ok = live().count(c) != 0;
    if (ok) __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
    return ok ? c : nullptr;
}
/* the same for the context this thread activated last, without the lock: MFC does it for every message */
static __thread actctx *act_last;
static inline actctx *ctx_ref_last(HANDLE h)
{
    actctx *c = act_last;
    if (!c || c != (actctx *)h) return nullptr;
    for (LONG r = __atomic_load_n(&c->refs, __ATOMIC_ACQUIRE); r > 0; )
        if (__atomic_compare_exchange_n(&c->refs, &r, r + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return c;
    return nullptr;
}
[[gnu::noinline, gnu::cold]] static WINAPI void ctx_release_last(actctx *c)
{
    bool last = false;
    {
        tt::SysvScopedWrLock lk(live_lock);
        last = !__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
        if (last) live().erase(c);
    }
    if (last) ctx_free(c);
}
__attribute__((always_inline)) static inline void ctx_release(actctx *c)
{
    if (!c) return;
    for (LONG r = __atomic_load_n(&c->refs, __ATOMIC_ACQUIRE); r > 1; )   /* not the last: no lock */
        if (__atomic_compare_exchange_n(&c->refs, &r, r - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return;
    ctx_release_last(c);
}
[[gnu::noinline, gnu::cold]] static WINAPI bool act_push_grow(act_state *s, actctx *c)
{
    int ncap = 0;
    if (!s->cap) ncap = 16;
    else if (s->cap <= INT_MAX / 2) ncap = s->cap * 2;
    else if (s->cap < INT_MAX) ncap = INT_MAX;
    else { ctx_release(c); return false; }
    size_t nbytes = 0;
    act_frame *n = !tt::mul_overflow((size_t)ncap, sizeof *n, &nbytes) ? (act_frame *)malloc(nbytes) : nullptr;
    if (!n && ncap > s->depth + 1) {
        ncap = s->depth + 1;
        if (!tt::mul_overflow((size_t)ncap, sizeof *n, &nbytes)) n = (act_frame *)malloc(nbytes);
    }
    if (!n) { ctx_release(c); return false; }
    /* the frames' own rtl move: rebase the chain's pointers to them (a caller's UnsafeFast frame stays, its Previous is rebased) */
    uintptr_t lo = (uintptr_t)s->stack, hi = lo + (size_t)s->depth * sizeof *n;
    auto rebase = [&](RTL_ACTCTX_FRAME_ *f) {
        uintptr_t a = (uintptr_t)f;
        return a >= lo && a < hi ? (RTL_ACTCTX_FRAME_ *)((uintptr_t)n + (a - lo)) : f;
    };
    for (int i = 0; i < s->depth; i++) {
        n[i] = s->stack[i];
        n[i].rtl.Previous = rebase(n[i].rtl.Previous);
        RTL_ACTCTX_FRAME_ *own = rebase(n[i].shown), *prev = nullptr;
        NTSTATUS st = 0;
        if (own != n[i].shown) n[i].shown = own;
        else if (tt_probe_read_val(&own->Previous, &prev, &st) && rebase(prev) != prev)   /* a caller's frame */
            tt_probe_write_val(&own->Previous, rebase(prev), &st);
    }
    free(s->stack);
    s->stack = n; s->cap = ncap;
    return true;
}
/* threadpool.cpp: the context of a callback environment (h NULL: the one that is active), held by its object (NULL: there is none), and
 * active around a callback */
void *tt_actctx_active(void) { return act_depth ? act_stack[act_depth - 1].ctx : nullptr; }
void *tt_actctx_hold(void *h)
{
    if (h) return ctx_ref((HANDLE)h);
    actctx *c = (actctx *)tt_actctx_active();
    if (c) __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
    return c;
}
void tt_actctx_unhold(void *c) { ctx_release((actctx *)c); }
int tt_actctx_enter(void *c)   /* -> for tt_actctx_leave, tt_actctx_alone; -1: no memory */
{
    const int depth = act_depth;
    __atomic_add_fetch(&((actctx *)c)->refs, 1, __ATOMIC_ACQ_REL);
    return act_push((actctx *)c) ? depth : -1;
}
/* what tt_actctx_enter made active is on top, and nothing else was left above `depth` (the program can also change the list in the TEB) */
bool tt_actctx_alone(int depth, void *c)
{
    return act_depth == depth + 1 && act_stack[depth].ctx == c && act_teb.ActiveFrame == act_stack[depth].shown;
}
void tt_actctx_leave(int depth)   /* and what was activated since (0: all) */
{
    while (act_depth > depth) ctx_release(act_stack[--act_depth].ctx);
    act_publish();
    if (!act_depth) tt_actctx_used = false;
}
/* loader.cpp, around a DLL's entry point: its own context (-> cookie, 0: none). It goes wherever it stands by then: what the DLL activated itself
 * stays until the DLL gives it back (ACV-3; not recorded, as before) */
ULONG_PTR tt_actctx_enter_own(void *h)
{
    actctx *c = ctx_ref((HANDLE)h);
    return c ? act_push(c) : 0;
}
void tt_actctx_leave_own(ULONG_PTR cookie)
{
    act_state &s = act();
    int i = s.depth - 1;
    while (i >= 0 && s.stack[i].cookie != cookie) i--;
    if (i < 0) return;
    actctx *c = s.stack[i].ctx;
    for (s.depth--; i < s.depth; i++) {   /* those above move down one */
        act_frame &f = s.stack[i];
        const bool callers = s.stack[i + 1].shown != &s.stack[i + 1].rtl;   /* (its Previous only if it still names the frame that was here) */
        RTL_ACTCTX_FRAME_ *was = nullptr;
        NTSTATUS st = 0;
        f = s.stack[i + 1];
        f.rtl.Previous = i ? s.stack[i - 1].shown : nullptr;
        if (!callers) f.shown = &f.rtl;
        else if (tt_probe_read_val(&f.shown->Previous, &was, &st) && was == &f.rtl) tt_probe_write_val(&f.shown->Previous, f.rtl.Previous, &st);
    }
    act_publish();
    if (!s.depth) tt_actctx_used = false;
    ctx_release(c);
}
/* loader.cpp, a thread that ends: what was activated on it goes, also the context of the DLL whose DllMain it ended in; the one it was made
 * with stays for the DLLs' detach calls (sweep422 inside, thread_that_leaves_A_active) */
void tt_actctx_thread_ends(void)
{
    const int inherited = act_depth && !act_stack[0].cookie;
    if (act_depth > inherited) tt_actctx_leave(inherited);
}
/* a reference of ours becomes one of the program's */
static inline void ctx_give(actctx *c) { if (c) __atomic_add_fetch(&c->handles, 1, __ATOMIC_ACQ_REL); }
/* ReleaseActCtx on a handle: the lookup and the release are one step too */
static void ctx_release_handle(HANDLE h)
{
    actctx *c = (actctx *)h;
    if (!c || c == (actctx *)INVALID_HANDLE_VALUE) return;
    bool last = false;
    {
        tt::SysvScopedWrLock lk(live_lock);
        if (!live().count(c) || __atomic_load_n(&c->handles, __ATOMIC_ACQUIRE) <= 0) return;
        __atomic_sub_fetch(&c->handles, 1, __ATOMIC_ACQ_REL);
        if (!__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL)) { last = true; live().erase(c); }
    }
    if (last) ctx_free(c);
}

/* ---- manifest text: an RT_MANIFEST resource of a module, or a manifest file */
static char *module_manifest(HMODULE mod, LPCWSTR name, size_t *len, DWORD *why = nullptr)
{
    typedef HANDLE (WINAPI *find_t)(HMODULE, LPCWSTR, LPCWSTR);
    typedef void *(WINAPI *load_t)(HMODULE, HANDLE);
    typedef DWORD (WINAPI *size_t_)(HMODULE, HANDLE);
    find_t find = (find_t)ACTCTX_BUILTIN("kernel32", "FindResourceW");
    load_t load = (load_t)ACTCTX_BUILTIN("kernel32", "LoadResource");
    size_t_ size = (size_t_)ACTCTX_BUILTIN("kernel32", "SizeofResource");
    if (!find || !load || !size) return nullptr;
    DWORD err = tt_get_last_error();   /* a module without a manifest is no error of the caller's */
    tt_set_last_error(0);
    HANDLE r = find(mod, name, (LPCWSTR)(uintptr_t)24 /* RT_MANIFEST */);
    const void *data = r ? load(mod, r) : nullptr;
    DWORD n = data ? size(mod, r) : 0;
    if (why) *why = tt_get_last_error();
    tt_set_last_error(err);
    size_t alloc = 0;
    if (!n || !tt::checked_add((size_t)n, (size_t)1u, &alloc)) return nullptr;
    char *m = (char *)malloc(alloc);
    if (!m) return nullptr;
    memcpy(m, data, n); m[n] = 0;
    *len = n;
    return m;
}
static int open_reg_ro_nb(const char *path, struct stat *st_out)
{
    tt::KeepErrno keep_errno;
    if (!path || !path[0]) return -1;
    int fd = tt_open_regular_ro(path, st_out);
    if (fd < 0) return -1;
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    return fd;
}
static char *file_manifest(const WCHAR *path, LPCWSTR resname, size_t *len, DWORD *why)
{
    tt::U8 u(path);
    if (path && !u.c_str()) { *why = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
    char *p = tt_win_to_unix(u.c_str());
    struct stat st = {};
    int fd = open_reg_ro_nb(p, &st);
    free(p);
    if (fd < 0) { *why = ERROR_FILE_NOT_FOUND; return nullptr; }
    char head[2] = {};
    size_t got = 0;
    while (got < 2) {
        ssize_t r = read(fd, head + got, 2 - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += (size_t)r;
    }
    if (got == 2 && head[0] == 'M' && head[1] == 'Z') {   /* a PE file: its manifest resource */
        close(fd);
        typedef HMODULE (WINAPI *lle_t)(LPCWSTR, HANDLE, DWORD);
        typedef BOOL (WINAPI *free_t)(HMODULE);
        lle_t lle = (lle_t)ACTCTX_BUILTIN("kernel32", "LoadLibraryExW");
        free_t fl = (free_t)ACTCTX_BUILTIN("kernel32", "FreeLibrary");
        DWORD err = tt_get_last_error();
        HMODULE m = lle ? lle(path, nullptr, 0x2 /* LOAD_LIBRARY_AS_DATAFILE */) : nullptr;
        DWORD rwhy = 0;
        char *r = m ? module_manifest(m, resname ? resname : (LPCWSTR)(uintptr_t)1, len, &rwhy) : nullptr;
        if (m && fl) fl(m);
        tt_set_last_error(err);
        if (!r) *why = rwhy ? rwhy : 1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */;
        return r;
    }
    char *m = st.st_size > 0 && (uint64_t)st.st_size <= (uint64_t)(SIZE_MAX - 1) ? (char *)malloc((size_t)st.st_size + 1) : nullptr;
    if (m) {
        size_t n = (size_t)st.st_size;
        if (!tt_pread_all(fd, m, n, 0)) { free(m); m = nullptr; }
        else { m[n] = 0; *len = n; }
    }
    close(fd);
    if (!m) *why = st.st_size ? 14001 /* ERROR_SXS_CANT_GEN_ACTCTX */ : 1006 /* ERROR_FILE_INVALID */;
    return m;
}
/* the process default context: the main executable's manifest (resource 1 or external <exe>.manifest),
 * or one installed via CreateActCtx(ACTCTX_FLAG_SET_PROCESS_DEFAULT), read once */
static char *process_manifest;
static size_t process_manifest_len;
static pthread_once_t process_manifest_once = PTHREAD_ONCE_INIT;
static actctx *process_default_ctx;  /* atomic: set once by ACTCTX_FLAG_SET_PROCESS_DEFAULT */
static xmlDocPtr parse_manifest(char *m, size_t *len);
static std::string child_ci(const std::string &dir, const std::string &name);
/* <exe>.manifest beside a program (its path may be a name alone), in any case; "": none */
static std::string external_manifest(const std::string &exe)
{
    const size_t slash = exe.rfind('/');
    return child_ci(slash == std::string::npos ? "." : exe.substr(0, slash), exe.substr(slash + 1) + ".manifest");
}
static char *read_raw_process_manifest(size_t *out_len)
{
    typedef HMODULE (WINAPI *gmh_t)(LPCWSTR);
    gmh_t gmh = (gmh_t)ACTCTX_BUILTIN("kernel32", "GetModuleHandleW");
    size_t n = 0;
    char *m = gmh ? module_manifest(gmh(nullptr), (LPCWSTR)(uintptr_t)1, &n) : nullptr;
    if (!m && tt_main_module && tt_main_module->unix_path) {
        std::string mpath = external_manifest(tt_main_module->unix_path);
        struct stat st = {};
        int fd = open_reg_ro_nb(mpath.c_str(), &st);
        if (fd >= 0) {
            if (st.st_size > 0 && (uint64_t)st.st_size <= (uint64_t)(SIZE_MAX - 1)) {
                size_t sz = (size_t)st.st_size;
                m = (char *)malloc(sz + 1);
                if (m) {
                    if (tt_pread_all(fd, m, sz, 0)) { m[sz] = 0; n = sz; }
                    else { free(m); m = nullptr; }
                }
            }
            close(fd);
        }
    }
    if (out_len) *out_len = n;
    return m;
}
/* Pre-PRCTL#3 EOS fast filter: skip lazy-dlopen'ing libxml2 during tt_load_exe() when a raw UTF-8/ASCII
 * manifest has no <file element and no non-Common-Controls <dependentAssembly/<dependency element. */
static bool ascii_mem_has_ci(const char *hay, size_t hlen, const char *needle)
{
    size_t nlen = strlen(needle);
    if (!nlen || hlen < nlen) return false;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t j = 0;
        while (j < nlen && tt_ascii_tolower((unsigned char)hay[i + j]) == tt_ascii_tolower((unsigned char)needle[j])) j++;
        if (j == nlen) return true;
    }
    return false;
}
static bool xml_open_tag_prefix(const char *xml, size_t pos)
{
    if (pos == 0 || (xml[pos - 1] != '<' && xml[pos - 1] != ':')) return false;
    size_t k = pos;
    while (k > 0 && xml[k - 1] != '<') k--;
    return k > 0 && xml[k] != '/';
}
static bool xml_tag_end_char(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '>' || c == '/'; }
static bool manifest_needs_sxs_xml(const char *xml, size_t len, bool *out_cc6 = nullptr)
{
    if (out_cc6) *out_cc6 = false;
    if (!xml || !len) return false;
    while (len && !xml[len - 1]) len--;
    if (!len) return false;
    if (memchr(xml, '\0', len)) return true;   /* UTF-16: fall through to libxml2 */
    std::string nocom;
    const char *s = xml;
    size_t slen = len;
    if (ascii_mem_has_ci(xml, len, "<!--")) {
        if (!tt::try_str_reserve(nocom, len)) return true;
        for (size_t i = 0; i < len; ) {
            if (i + 4 <= len && !memcmp(xml + i, "<!--", 4)) {
                const char *end = (const char *)memmem(xml + i + 4, len - (i + 4), "-->", 3);
                if (!end) return true;   /* unterminated comment: fall through to libxml2 */
                nocom.push_back(' ');
                i = (size_t)(end - xml) + 3u;
            } else {
                nocom.push_back(xml[i++]);
            }
        }
        s = nocom.data();
        slen = nocom.size();
    }
    auto count_open = [&](const char *tag) -> size_t {
        size_t tl = strlen(tag), cnt = 0;
        for (size_t i = 0; i + tl <= slen; i++) {
            size_t j = 0;
            while (j < tl && tt_ascii_tolower((unsigned char)s[i + j]) == tt_ascii_tolower((unsigned char)tag[j])) j++;
            if (j == tl && xml_open_tag_prefix(s, i) && (i + tl == slen || xml_tag_end_char(s[i + tl]))) {
                cnt++;
                i += tl - 1;
            }
        }
        return cnt;
    };
    if (count_open("file") > 0) return true;
    const bool has_cc = ascii_mem_has_ci(s, slen, "Microsoft.Windows.Common-Controls");
    const bool has_cc6 = has_cc && (ascii_mem_has_ci(s, slen, "version=\"6.") || ascii_mem_has_ci(s, slen, "version='6."));
    size_t da = count_open("dependentAssembly");
    if (da == 0) return count_open("dependency") > 0;
    if (da == 1 && has_cc6) {
        if (out_cc6) *out_cc6 = true;
        return false;
    }
    return true;
}
static bool eos_pre_named(void)
{
    extern bool tt_anticheat_eos_game(void);
    extern bool tt_anticheat_game_named(void);
    return tt_anticheat_eos_game() && !tt_anticheat_game_named();
}
struct eos_pre_manifest_info { bool has_manifest, needs_xml, has_cc6; };
static const eos_pre_manifest_info &eos_pre_manifest(void)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    static eos_pre_manifest_info info;
    pthread_once(&once, [] {
        size_t n = 0;
        char *m = read_raw_process_manifest(&n);
        info.has_manifest = (m != nullptr);
        info.needs_xml = manifest_needs_sxs_xml(m, n, &info.has_cc6);
        free(m);
    });
    return info;
}
int tt_actctx_eos_pre_comctl32_v6(void)
{
    if (!tt_main_module) return 0;
    if (act_depth || __atomic_load_n(&process_default_ctx, __ATOMIC_ACQUIRE)) return -1;
    const auto &info = eos_pre_manifest();
    if (info.needs_xml) return -1;
    return info.has_cc6 ? 1 : 0;
}
static void load_process_manifest(void)
{
    size_t n = 0;
    char *m = read_raw_process_manifest(&n);
    if (m) xmlFreeDoc(parse_manifest(m, &n));   /* trims padding, as CreateActCtx does */
    process_manifest = m; process_manifest_len = n;
}
static const char *default_manifest(size_t *len)
{
    if (actctx *pd = __atomic_load_n(&process_default_ctx, __ATOMIC_ACQUIRE)) {
        *len = pd->manifest_len;
        return pd->manifest;
    }
    pthread_once(&process_manifest_once, load_process_manifest);
    *len = process_manifest_len;
    return process_manifest;
}

static bool ns_is(const xmlNode *n, const char *uri) { return n->ns && n->ns->href && !strcmp((const char *)n->ns->href, uri); }
/* the assembly namespaces: asm.v1 elements may come in the v2 and v3 namespaces too (ntdll's xml_elem_cmp) */
static bool asm_ns(const xmlNode *n)
{
    return ns_is(n, "urn:schemas-microsoft-com:asm.v1") || ns_is(n, "urn:schemas-microsoft-com:asm.v2") || ns_is(n, "urn:schemas-microsoft-com:asm.v3");
}
static bool has_child_element(const xmlNode *n)
{
    for (const xmlNode *c = n->children; c; c = c->next) if (c->type == XML_ELEMENT_NODE) return true;
    return false;
}
/* <assembly><application><windowsSettings><NAME xmlns=NS>value: only the first application element
 * with content counts (Windows: a later one is never looked at). Returns malloc'd UTF-8 or NULL. */
static char *manifest_setting(const char *xml, size_t len, const char *ns, const char *name)
{
    if (!xml || !len || len > INT32_MAX) return nullptr;
    xmlDocPtr d = xmlReadMemory(xml, (int)len, nullptr, nullptr, XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
    if (!d) return nullptr;
    char *r = nullptr;
    xmlNode *root = xmlDocGetRootElement(d);
    xmlNode *app = nullptr;
    for (xmlNode *c = root ? root->children : nullptr; c && !app; c = c->next)
        if (c->type == XML_ELEMENT_NODE && !strcmp((const char *)c->name, "application") && asm_ns(c) && has_child_element(c)) app = c;
    for (xmlNode *ws = app ? app->children : nullptr; ws && !r; ws = ws->next) {
        if (ws->type != XML_ELEMENT_NODE || strcmp((const char *)ws->name, "windowsSettings") || !asm_ns(ws)) continue;
        for (xmlNode *e = ws->children; e; e = e->next)
            if (e->type == XML_ELEMENT_NODE && !strcmp((const char *)e->name, name) && ns_is(e, ns)) {
                xmlChar *t = xmlNodeGetContent(e);
                r = strdup(t ? (const char *)t : "");
                if (t) xmlFree(t);
                break;
            }
    }
    xmlFreeDoc(d);
    return r;
}

/* ------------------------------------------------------------------ side-by-side binding */

static const char *const SXS_ARCH = TT_64 ? "amd64" : "x86";
static pthread_rwlock_t sxs_lock = PTHREAD_RWLOCK_INITIALIZER;   /* resolving (wr), the caches below (rd/wr) */

static std::string lower(std::string s) { for (char &c : s) if (c >= 'A' && c <= 'Z') c = (char)(c + 32); return s; }
static __thread tt::FileSources *sxs_note;   /* set while an answer is made that is kept (tt_sxs_find_dll_xml) */
static void reads_from(const std::string &path) { if (sxs_note) sxs_note->add(path); }

bool tt_resolve_comp_in_dir(const char *dir_path, const char *comp, size_t cl, char out[NAME_MAX + 1]);   /* process_env.cpp */
/* the entry of dir called name in any case: its real path, "" when there is none */
static std::string child_ci(const std::string &dir, const std::string &name)
{
    reads_from(dir);
    std::string exact = dir + "/" + name;
    struct stat st;
    if (!stat(exact.c_str(), &st)) return exact;
    char real[NAME_MAX + 1];
    return tt_resolve_comp_in_dir(dir.c_str(), name.c_str(), name.size(), real) ? dir + "/" + real : "";
}
static bool read_file(const std::string &path, std::string &out)
{
    reads_from(path);
    return tt_read_regular_file(path.c_str(), out, SIZE_MAX) && !out.empty();
}
static bool parse_version(const char *v, uint64_t *out)
{
    unsigned a, b, c, d; char tail;
    if (!v || sscanf(v, "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) != 4 || a > 65535 || b > 65535 || c > 65535 || d > 65535) return false;
    *out = (uint64_t)a << 48 | (uint64_t)b << 32 | (uint64_t)c << 16 | d;
    return true;
}
static std::string attr(const xmlNode *n, const char *name)
{
    xmlChar *v = xmlGetNoNsProp(n, (const xmlChar *)name);
    std::string r = v ? (const char *)v : "";
    if (v) xmlFree(v);
    return r;
}
static const xmlNode *child_el(const xmlNode *n, const char *name, const xmlNode *after = nullptr)
{
    for (const xmlNode *c = after ? after->next : (n ? n->children : nullptr); c; c = c->next)
        if (c->type == XML_ELEMENT_NODE && !strcmp((const char *)c->name, name) && asm_ns(c)) return c;
    return nullptr;
}
struct sxs_identity { std::string name, version, arch, token, type, lang; bool optional = false; };
static sxs_identity identity_of(const xmlNode *n)
{
    sxs_identity id;
    id.name = attr(n, "name"); id.version = attr(n, "version"); id.arch = lower(attr(n, "processorArchitecture"));
    id.token = lower(attr(n, "publicKeyToken")); id.type = lower(attr(n, "type"));
    id.lang = lower(attr(n, "language"));
    return id;
}
static xmlDocPtr parse_xml(const char *xml, size_t len)
{
    if (!xml || !len || len > INT32_MAX) return nullptr;
    return xmlReadMemory(xml, (int)len, nullptr, nullptr, XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
}
static bool is_hex_str(const std::string &s)
{
    for (unsigned char c : s)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    return true;
}
static bool validate_manifest_doc(xmlDocPtr d)
{
    xmlNode *root = d ? xmlDocGetRootElement(d) : nullptr;
    if (!root || strcmp((const char *)root->name, "assembly") || !asm_ns(root)) return false;
    bool has_ver = false;
    for (xmlAttr *a = root->properties; a; a = a->next) {
        if (!strcmp((const char *)a->name, "manifestVersion")) {
            xmlChar *v = xmlNodeListGetString(d, a->children, 1);
            bool ok = v && !strcmp((const char *)v, "1.0");
            if (v) xmlFree(v);
            if (!ok) return false;
            has_ver = true;
        } else if (strcmp((const char *)a->name, "copyright") && !a->ns) {
            return false;   /* (those with a namespace are ignored: sweep413, sweep437 unknown_attribute) */
        }
    }
    if (!has_ver) return false;
    int exec_level_cnt = 0;
    for (xmlNode *ch = root->children; ch; ch = ch->next) {
        if (ch->type != XML_ELEMENT_NODE) continue;
        const char *raw_nm = (const char *)ch->name;
        const char *colon = strchr(raw_nm, ':');
        /* another namespace or none: ignored, but not a Signature that is none (a colon: a prefix nobody declared) */
        if (!colon && !asm_ns(ch) && (strcmp(raw_nm, "Signature") || ns_is(ch, "http://www.w3.org/2000/09/xmldsig#"))) continue;
        const char *nm = colon ? colon + 1 : raw_nm;
        if (!strcmp(nm, "assemblyIdentity") || !strcmp(nm, "dependency") || !strcmp(nm, "noInheritable") ||
            !strcmp(nm, "noInherit") || !strcmp(nm, "comInterfaceExternalProxyStub") || !strcmp(nm, "clrClass") ||
            !strcmp(nm, "clrSurrogate") || !strcmp(nm, "description") ||
            /* ignored, but taken (sweep438 list_assembly) */
            !strcmp(nm, "deployment") || !strcmp(nm, "entryPoint") || !strcmp(nm, "publisherIdentity") || !strcmp(nm, "registryKeys") ||
            !strcmp(nm, "memberships") || !strcmp(nm, "configuration") || !strcmp(nm, "localization") || !strcmp(nm, "migration") || !strcmp(nm, "feature")) {
            continue;
        } else if (!strcmp(nm, "file")) {
            std::string fn = attr(ch, "name");
            if (fn.empty()) return false;
            std::string hash = attr(ch, "hash"), alg = lower(attr(ch, "hashalg"));
            if (!hash.empty()) {
                if (!is_hex_str(hash) || (hash.size() & 1)) return false;
                if (alg == "sha1" && hash.size() != 40) return false;
            }
            for (xmlNode *fc = ch->children; fc; fc = fc->next) {
                if (fc->type != XML_ELEMENT_NODE) continue;
                if (!strcmp((const char *)fc->name, "activatableClass")) {
                    if (!ns_is(fc, "urn:schemas-microsoft-com:winrt.v1")) return false;
                }
            }
        } else if (!strcmp(nm, "application")) {
            int ws_cnt = 0;
            for (xmlNode *ws = ch->children; ws; ws = ws->next) {
                if (ws->type == XML_ELEMENT_NODE && !strcmp((const char *)ws->name, "windowsSettings") && asm_ns(ws)) {
                    if (++ws_cnt > 1) return false;
                }
            }
        } else if (!strcmp(nm, "trustInfo")) {
            for (xmlNode *sec = ch->children; sec; sec = sec->next) {
                if (sec->type != XML_ELEMENT_NODE || strcmp((const char *)sec->name, "security")) continue;
                for (xmlNode *rp = sec->children; rp; rp = rp->next) {
                    if (rp->type != XML_ELEMENT_NODE || strcmp((const char *)rp->name, "requestedPrivileges")) continue;
                    for (xmlNode *rel = rp->children; rel; rel = rel->next) {
                        if (rel->type != XML_ELEMENT_NODE || strcmp((const char *)rel->name, "requestedExecutionLevel")) continue;
                        if (attr(rel, "level").empty()) return false;
                        if (++exec_level_cnt > 1) return false;
                    }
                }
            }
        } else if (!strcmp(nm, "compatibility")) {
            continue;
        } else {
            return false;
        }
    }
    return true;
}
/* Parse XML as-is (UTF-16 too), else after trimming leading/trailing NULs and ASCII whitespace that resource tools leave. */
static xmlDocPtr parse_xml_trimmed(const char *xml, size_t len, size_t *out_a = nullptr, size_t *out_len = nullptr)
{
    xmlDocPtr d = parse_xml(xml, len);
    if (d || !xml) {
        if (out_a) *out_a = 0;
        if (out_len) *out_len = len;
        return d;
    }
    size_t a = 0, e = len;
    while (a < e && (!xml[a] || strchr(" \t\r\n", xml[a]))) a++;
    while (e > a && (!xml[e - 1] || strchr(" \t\r\n", xml[e - 1]))) e--;
    d = parse_xml(xml + a, e - a);
    if (out_a) *out_a = a;
    if (out_len) *out_len = e - a;
    return d;
}
/* a manifest's document: as it is (UTF-16 too), else without the NUL or blank padding resource tools leave, which is
 * then kept in m (ctx_sxs/manifest_deps/manifest_com parse it again later); NULL when malformed */
static xmlDocPtr parse_manifest(char *m, size_t *len)
{
    size_t a = 0, nlen = *len;
    xmlDocPtr d = parse_xml_trimmed(m, *len, &a, &nlen);
    if (d && m && (a || nlen != *len)) { memmove(m, m + a, nlen); *len = nlen; }
    return d;
}
/* a name, version, token or architecture that can stand in a path component (review 73b L2: a private
 * assembly named "../outside/evil" bound DLLs from outside the program's directory; Windows refuses it) */
static bool path_safe(const std::string &v)
{
    return v != "." && v != ".." && v.find_first_of("/\\:") == std::string::npos && v.find('\0') == std::string::npos;
}
/* the dependencies a manifest names; own: its own name */
static std::vector<sxs_identity> manifest_deps(const char *xml, size_t len, std::string *own = nullptr)
{
    std::vector<sxs_identity> deps;
    xmlDocPtr d = parse_xml(xml, len);
    const xmlNode *root = d ? xmlDocGetRootElement(d) : nullptr;
    if (const xmlNode *ai = own && root ? child_el(root, "assemblyIdentity") : nullptr) *own = attr(ai, "name");
    if (root && !strcmp((const char *)root->name, "assembly") && asm_ns(root))
        for (const xmlNode *dep = child_el(root, "dependency"); dep; dep = child_el(root, "dependency", dep)) {
            bool dep_opt = lower(attr(dep, "optional")) == "yes";
            for (const xmlNode *da = child_el(dep, "dependentAssembly"); da; da = child_el(dep, "dependentAssembly", da)) {
                bool da_opt = dep_opt || lower(attr(da, "allowDelayedBinding")) == "true";
                if (const xmlNode *ai = child_el(da, "assemblyIdentity")) {
                    sxs_identity id = identity_of(ai);
                    id.optional = da_opt;
                    if (!id.name.empty() && path_safe(id.name) && path_safe(id.version) && path_safe(id.token) && path_safe(id.arch) && path_safe(id.lang)) deps.push_back(id);
                    else if (!id.name.empty()) TT_TRACE("sxs: dependency name \"%s\" refused (a path)\n", id.name.c_str());
                }
            }
        }
    if (d) xmlFreeDoc(d);
    return deps;
}
/* an assembly manifest's file names (lowercase); false when invalid or its identity is another assembly's */
static bool manifest_files_xml(std::string &xml, const sxs_identity &want, bool check_version, std::vector<std::string> &files, std::string *lang = nullptr)
{
    size_t a = 0, nlen = xml.size();
    xmlDocPtr d = parse_xml_trimmed(xml.data(), xml.size(), &a, &nlen);
    if (d && (a || nlen != xml.size())) xml.assign(xml.data() + a, nlen);
    bool ok = false;
    if (d && validate_manifest_doc(d)) {
        const xmlNode *root = xmlDocGetRootElement(d);
        const xmlNode *ai = child_el(root, "assemblyIdentity");
        sxs_identity id = ai ? identity_of(ai) : sxs_identity();
        if (lang) *lang = id.lang;
        ok = ai && !strcasecmp(id.name.c_str(), want.name.c_str()) &&
             (!check_version || want.version.empty() || id.version == want.version);
        for (const xmlNode *f = ok ? child_el(root, "file") : nullptr; f; f = child_el(root, "file", f)) {
            std::string n = lower(attr(f, "name"));
            if (!n.empty() && path_safe(n)) files.push_back(n);
        }
    }
    if (d) xmlFreeDoc(d);
    return ok;
}
static bool manifest_files(const std::string &path, const sxs_identity &want, bool check_version, std::vector<std::string> &files)
{
    std::string xml;
    if (!read_file(path, xml)) return false;
    return manifest_files_xml(xml, want, check_version, files);
}
/* Lock-free PE .rsrc reader for private assembly DLLs (avoids LoadLibraryExW/tt_loader_lock under sxs_lock). */
static bool dll_manifest_smallest_id(const std::string &unix_path, std::string &xml_out, WORD *id = nullptr)
{
    reads_from(unix_path);
    struct stat st = {};
    int fd = open_reg_ro_nb(unix_path.c_str(), &st);
    if (fd < 0) return false;
    if (st.st_size < 0x40) { close(fd); return false; }
    uint64_t fsize = (uint64_t)st.st_size;
    size_t hdr_len = fsize < 65536u ? (size_t)fsize : 65536u;
    std::unique_ptr<uint8_t[]> hdr(new (std::nothrow) uint8_t[hdr_len]);
    if (!hdr || !tt_pread_all(fd, hdr.get(), hdr_len, 0)) { close(fd); return false; }
    tt_pe_view pv{};
    if (!tt_pe_parse(hdr.get(), hdr_len, &pv, false)) {
        if (hdr[0] != 'M' || hdr[1] != 'Z') { close(fd); return false; }
        uint32_t e_lfanew = tt_pe_rd32(hdr.get() + 0x3Cu);
        uint8_t coff[24];
        size_t need_hdr = 0;
        if (e_lfanew < 0x40u || (uint64_t)e_lfanew + 24u > fsize || !tt_pread_all(fd, coff, sizeof coff, e_lfanew) ||
            tt_pe_rd32(coff) != 0x00004550u) {
            close(fd); return false;
        }
        uint16_t num_sec = tt_pe_rd16(coff + 6u);
        uint16_t opt_sz = tt_pe_rd16(coff + 20u);
        if (__builtin_add_overflow((size_t)e_lfanew, (size_t)24u + opt_sz, &need_hdr) ||
            __builtin_add_overflow(need_hdr, (size_t)num_sec * 40u, &need_hdr) ||
            (uint64_t)need_hdr > fsize || !tt::can_alloc_hw(need_hdr)) { close(fd); return false; }
        hdr.reset(new (std::nothrow) uint8_t[need_hdr]);
        if (!hdr || !tt_pread_all(fd, hdr.get(), need_hdr, 0) || !tt_pe_parse(hdr.get(), need_hdr, &pv, true)) {
            close(fd); return false;
        }
    } else if (!pv.sections_in_buf) {
        size_t need_hdr = 0;
        if (__builtin_add_overflow(pv.sections_off, (size_t)pv.num_sections * 40u, &need_hdr) ||
            (uint64_t)need_hdr > fsize || !tt::can_alloc_hw(need_hdr)) { close(fd); return false; }
        hdr.reset(new (std::nothrow) uint8_t[need_hdr]);
        if (!hdr || !tt_pread_all(fd, hdr.get(), need_hdr, 0) || !tt_pe_parse(hdr.get(), need_hdr, &pv, true)) {
            close(fd); return false;
        }
    }
    auto rva_to_off64 = [&](uint32_t rva, uint32_t need, uint64_t *foff_out) -> bool {
        if (rva < pv.size_of_headers) {
            if ((uint64_t)rva <= fsize && (uint64_t)need <= fsize - rva && (need > 0u || (uint64_t)rva < fsize)) {
                *foff_out = (uint64_t)rva;
                return true;
            }
            return false;
        }
        for (uint16_t i = 0; i < pv.num_sections; i++) {
            const uint8_t *sh = pv.base + pv.sections_off + (size_t)i * 40u;
            uint32_t vsize   = tt_pe_rd32(sh + 8u);
            uint32_t va      = tt_pe_rd32(sh + 12u);
            uint32_t raw_sz  = tt_pe_rd32(sh + 16u);
            uint32_t raw_ptr = tt_pe_rd32(sh + 20u);
            uint32_t span    = vsize > raw_sz ? vsize : raw_sz;
            if (rva >= va && (rva - va) < span) {
                uint32_t delta = rva - va;
                if (delta >= raw_sz || need > raw_sz - delta) return false;
                uint64_t foff = (uint64_t)raw_ptr + (uint64_t)delta;
                if (foff > fsize || (uint64_t)need > fsize - foff || (need == 0u && foff >= fsize)) return false;
                *foff_out = foff;
                return true;
            }
        }
        return false;
    };

    uint32_t rsrc_rva = 0, rsrc_sz = 0;
    if (!tt_pe_dir(&pv, 2u /* IMAGE_DIRECTORY_ENTRY_RESOURCE */, &rsrc_rva, &rsrc_sz) ||
        !rsrc_rva || rsrc_sz < 16u) { close(fd); return false; }
    uint64_t rsrc_off = 0;
    if (!rva_to_off64(rsrc_rva, 16u, &rsrc_off)) { close(fd); return false; }
    uint64_t rsrc_len = std::min<uint64_t>((uint64_t)rsrc_sz, fsize - rsrc_off);
    if (rsrc_len < 16u) { close(fd); return false; }

    auto dir_counts = [&](uint32_t off, uint32_t &n_named, uint32_t &n_id) -> bool {
        if ((uint64_t)off > rsrc_len || rsrc_len - off < 16u) return false;
        uint8_t dh[16];
        if (!tt_pread_all(fd, dh, sizeof dh, rsrc_off + off)) return false;
        n_named = tt_pe_rd16(dh + 12u);
        n_id    = tt_pe_rd16(dh + 14u);
        return (uint64_t)n_named + n_id <= (rsrc_len - off - 16u) / 8u;
    };

    auto scan_id_entries = [&](uint32_t dir_off, uint32_t n_named, uint32_t n_id, auto &&cb) -> bool {
        uint64_t base = rsrc_off + dir_off + 16u + (uint64_t)n_named * 8u;
        uint8_t chunk[64 * 8];
        uint32_t done = 0;
        while (done < n_id) {
            uint32_t batch = std::min<uint32_t>(n_id - done, 64u);
            if (!tt_pread_all(fd, chunk, (size_t)batch * 8u, base + (uint64_t)done * 8u)) return false;
            for (uint32_t k = 0; k < batch; k++) {
                uint32_t eid = tt_pe_rd32(chunk + (size_t)k * 8u);
                uint32_t sub = tt_pe_rd32(chunk + (size_t)k * 8u + 4u);
                if (!cb(eid, sub)) return true;
            }
            done += batch;
        }
        return true;
    };

    /* Level 1: Type == 24 (RT_MANIFEST) */
    uint32_t n_named = 0, n_id = 0, type_off = 0;
    bool found_type = false;
    if (!dir_counts(0, n_named, n_id)) { close(fd); return false; }
    if (!scan_id_entries(0, n_named, n_id, [&](uint32_t eid, uint32_t sub) {
        if (eid == 24u && (sub & 0x80000000u)) { found_type = true; type_off = sub & 0x7FFFFFFFu; return false; }
        return true;
    }) || !found_type) { close(fd); return false; }

    /* Level 2: smallest numeric RT_MANIFEST ID */
    if (!dir_counts(type_off, n_named, n_id)) { close(fd); return false; }
    bool found_id = false;
    WORD min_id = 0xFFFFu;
    uint32_t id_off = 0;
    if (!scan_id_entries(type_off, n_named, n_id, [&](uint32_t eid, uint32_t sub) {
        if (eid <= 0xFFFFu && (sub & 0x80000000u)) {
            WORD wid = (WORD)eid;
            if (!found_id || wid < min_id) { found_id = true; min_id = wid; id_off = sub & 0x7FFFFFFFu; }
        }
        return true;
    }) || !found_id) { close(fd); return false; }

    /* Level 3: best language match */
    if (!dir_counts(id_off, n_named, n_id)) { close(fd); return false; }
    typedef WORD (WINAPI *uil_t)(void);
    auto uil = (uil_t)ACTCTX_BUILTIN("kernel32", "GetUserDefaultUILanguage");
    WORD ui_lang = uil ? uil() : 0x0409u;
    bool found_lang = false;
    WORD best_lang = 0;
    int best_rank = 999;
    uint32_t data_ent_off = 0;
    if (!scan_id_entries(id_off, n_named, n_id, [&](uint32_t eid, uint32_t sub) {
        if (eid <= 0xFFFFu && !(sub & 0x80000000u)) {
            WORD lang = (WORD)eid;
            int rank = 5;
            if (lang == 0) rank = 0;
            else if (lang == ui_lang) rank = 1;
            else if ((lang & 0x3FFu) == (ui_lang & 0x3FFu) && (lang >> 10) == 0) rank = 2;
            else if (lang == 0x0409u) rank = 3;
            if (!found_lang || rank < best_rank || (rank == best_rank && lang < best_lang)) {
                found_lang = true; best_rank = rank; best_lang = lang; data_ent_off = sub;
            }
        }
        return true;
    }) || !found_lang || (uint64_t)data_ent_off > rsrc_len || rsrc_len - data_ent_off < 16u) { close(fd); return false; }

    uint8_t data_ent[8];
    if (!tt_pread_all(fd, data_ent, sizeof data_ent, rsrc_off + data_ent_off)) { close(fd); return false; }
    uint32_t data_rva = tt_pe_rd32(data_ent);
    uint32_t data_sz  = tt_pe_rd32(data_ent + 4u);
    if (!data_sz) { close(fd); return false; }
    uint64_t data_foff = 0;
    if (!rva_to_off64(data_rva, data_sz, &data_foff)) { close(fd); return false; }
    if (!tt::try_str_reset_resize(xml_out, (size_t)data_sz)) { close(fd); return false; }
    bool ok = tt_pread_all(fd, &xml_out[0], data_sz, data_foff);
    close(fd);
    if (!ok) xml_out.clear();
    if (id) *id = min_id;
    return ok;
}
static std::string winsxs_dir()
{
    std::string win = child_ci(std::string(tt_prefix) + "/drive_c", "windows");
    return win.empty() ? "" : child_ci(win, "winsxs");
}
/* ---- the system's assemblies in WinSxS (every prefix start: new prefixes and older ones without them) ----
 * Windows keeps C:\Windows\WinSxS with Manifests\ and Catalogs\ on every installation, and in it the assemblies of the
 * OS. Programs and their installers read it: Plutonium's launcher enumerates WinSxS for x86_microsoft.vc?0.crt_*
 * (Directory.EnumerateDirectories threw DirectoryNotFoundException in a prefix without it, topic 214b), installers
 * and detectors look for the Common-Controls assembly. The OS assembly Titania provides is Microsoft.Windows.
 * Common-Controls 6.0 (its builtin comctl32 is the v6 one): its directory and manifest (amd64 and x86, as a 64-bit
 * Windows has both) and the publisher policy that sends 6.0.0.0 (what program manifests ask for) to it. The
 * assembly directory holds no comctl32.dll (system32 holds no builtin DLL either): set_find falls back to the normal
 * search, which loads the builtin, and FindActCtxSectionString reports comctl32.dll redirected as on Windows. The
 * VC++ 2005/2008 runtimes come from Microsoft's installers (src/redist.cpp, msi_package.cpp), never from here.
 * Never overwritten: a file that exists stays. */
#define TT_COMCTL_ASM_VERSION "6.0." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR)   /* Win11 26100.3775 from fingerprint.h */
/* a directory below `dir` in any case, created as `name` when there is none */
static std::string mkdir_ci(const std::string &dir, const char *name)
{
    std::string p = child_ci(dir, name);
    if (!p.empty()) return p;
    p = dir + "/" + name;
    if (mkdir(p.c_str(), 0755) && errno != EEXIST) return "";
    return p;
}
static void write_new(const std::string &path, const std::string &body)
{
    int fd;
    do { fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return;
    size_t off = 0;
    while (off < body.size()) {
        ssize_t w = write(fd, body.data() + off, body.size() - off);
        if (w < 0) { if (errno == EINTR) continue; break; }
        if (w == 0) break;
        off += (size_t)w;
    }
    close(fd);
}
/* the key's trailing hash: Windows hashes the identity with its own function; lookups match the identity, so any
 * stable value does (msi_package.cpp does the same for the assemblies it installs) */
static std::string key_hash(const std::string &s)
{
    uint64_t h = tt_fnv1a_64(s.data(), s.size());
    char b[17]; snprintf(b, sizeof b, "%016llx", (unsigned long long)h);
    return b;
}
void tt_sxs_prefix_init(const char *prefix)
{
    std::string win = child_ci(std::string(prefix) + "/drive_c", "windows");
    if (win.empty()) return;
    std::string sxs = mkdir_ci(win, "winsxs");   /* as Titania's msi creates it and its tests read it (Windows: WinSxS; names match in any case) */
    if (sxs.empty()) return;
    std::string man = mkdir_ci(sxs, "Manifests");
    mkdir_ci(sxs, "Catalogs");
    if (man.empty()) return;
    static const char tok[] = "6595b64144ccf1df", ver[] = TT_COMCTL_ASM_VERSION;
    for (const char *arch : { "amd64", "x86" }) {
        std::string key = std::string(arch) + "_microsoft.windows.common-controls_" + tok + "_" + ver + "_none_";
        key += key_hash(key);
        std::string mpath = man + "/" + key + ".manifest";
        mkdir_ci(sxs, key.c_str());
        struct stat st;
        if (stat(mpath.c_str(), &st)) {
            write_new(mpath, std::string("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
                "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
                "  <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=\"") + ver +
                "\" processorArchitecture=\"" + arch + "\" publicKeyToken=\"" + tok + "\" language=\"*\"/>\r\n"
                "  <file name=\"comctl32.dll\"/>\r\n</assembly>\r\n");
        }
        std::string pkey = std::string(arch) + "_policy.6.0.microsoft.windows.common-controls_" + tok + "_" + ver + "_none_";
        pkey += key_hash(pkey);
        std::string ppath = man + "/" + pkey + ".manifest";
        if (stat(ppath.c_str(), &st))
            write_new(ppath, std::string("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
                "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
                "  <assemblyIdentity type=\"win32-policy\" name=\"policy.6.0.Microsoft.Windows.Common-Controls\" version=\"") + ver +
                "\" processorArchitecture=\"" + arch + "\" publicKeyToken=\"" + tok + "\"/>\r\n"
                "  <dependency>\r\n    <dependentAssembly>\r\n"
                "      <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" processorArchitecture=\"" + arch +
                "\" publicKeyToken=\"" + tok + "\"/>\r\n"
                "      <bindingRedirect oldVersion=\"6.0.0.0-" + ver + "\" newVersion=\"" + ver + "\"/>\r\n"
                "    </dependentAssembly>\r\n  </dependency>\r\n</assembly>\r\n");
    }
}
/* publisher policy: the version the newest policy assembly for <major>.<minor> of this identity
 * redirects `id.version` to (unchanged without one) */
static std::string apply_policy(const std::string &mdir, const sxs_identity &id, const char *arch)
{
    uint64_t want;
    if (!parse_version(id.version.c_str(), &want)) return id.version;
    char mm[32]; snprintf(mm, sizeof mm, "%u.%u", (unsigned)(want >> 48), (unsigned)(want >> 32 & 0xFFFF));
    std::string pre = lower(std::string(arch) + "_policy." + mm + "." + id.name + "_" + id.token + "_");
    DIR *d = opendir(mdir.c_str());
    if (!d) return id.version;
    std::string best; uint64_t best_v = 0;
    while (struct dirent *de = readdir(d)) {
        std::string n = lower(de->d_name);
        if (n.size() <= pre.size() + 9 || n.compare(0, pre.size(), pre) || n.compare(n.size() - 9, 9, ".manifest")) continue;
        uint64_t v;
        std::string ver = n.substr(pre.size(), n.find('_', pre.size()) - pre.size());
        if (parse_version(ver.c_str(), &v) && (best.empty() || v > best_v)) { best = mdir + "/" + de->d_name; best_v = v; }
    }
    closedir(d);
    std::string xml, result = id.version;
    if (best.empty() || !read_file(best, xml)) return result;
    xmlDocPtr doc = parse_xml(xml.data(), xml.size());
    const xmlNode *root = doc ? xmlDocGetRootElement(doc) : nullptr;
    for (const xmlNode *dep = root ? child_el(root, "dependency") : nullptr; dep; dep = child_el(root, "dependency", dep))
        for (const xmlNode *da = child_el(dep, "dependentAssembly"); da; da = child_el(dep, "dependentAssembly", da)) {
            const xmlNode *ai = child_el(da, "assemblyIdentity");
            if (!ai || strcasecmp(attr(ai, "name").c_str(), id.name.c_str())) continue;
            for (const xmlNode *br = child_el(da, "bindingRedirect"); br; br = child_el(da, "bindingRedirect", br)) {
                std::string oldv = attr(br, "oldVersion"), newv = attr(br, "newVersion");
                size_t dash = oldv.find('-');
                uint64_t lo, hi, nv;
                if (!parse_version(oldv.substr(0, dash).c_str(), &lo) || !parse_version(newv.c_str(), &nv)) continue;
                hi = lo;
                if (dash != std::string::npos && !parse_version(oldv.substr(dash + 1).c_str(), &hi)) continue;
                if (want >= lo && want <= hi) result = newv;
            }
        }
    if (doc) xmlFreeDoc(doc);
    return result;
}
/* one dependency: shared in WinSxS (after policy), else private next to the program */
static bool resolve_dep(sxs_identity id, const std::string &app_dir, sxs_asm &out)
{
    if (id.type == "win32-policy") return false;
    const char *arch = SXS_ARCH;
    bool arch_match = id.arch.empty() || id.arch == "*" || id.arch == arch;
    std::string sxs = winsxs_dir(), mdir = sxs.empty() ? "" : child_ci(sxs, "Manifests");
    if (arch_match && !mdir.empty() && !id.token.empty()) {
        reads_from(mdir);
        id.version = apply_policy(mdir, id, arch);
        std::string pre = lower(std::string(arch) + "_" + id.name + "_" + id.token + "_" + id.version + "_");
        std::string found;
        if (DIR *d = opendir(mdir.c_str())) {
            while (struct dirent *de = readdir(d)) {
                std::string n = lower(de->d_name);
                if (n.size() > pre.size() + 9 && !n.compare(0, pre.size(), pre) && !n.compare(n.size() - 9, 9, ".manifest")) { found = de->d_name; break; }
            }
            closedir(d);
        }
        if (!found.empty()) {
            std::string dir = child_ci(sxs, found.substr(0, found.size() - 9));
            out.files.clear();
            if (!dir.empty() && manifest_files(mdir + "/" + found, id, true, out.files)) { out.name = id.name; out.version = id.version; out.dir = dir; out.manifest = mdir + "/" + found; return true; }
        }
    }
    if (app_dir.empty()) return false;
    /* private: when a specific language is requested, look under <dir>\<lang>\ only;
     * probe <dir>\<name>.dll with a fitting RT_MANIFEST 1 (sweep422 order), <dir>\<name>.manifest,
     * <dir>\<name>.dll with another RT_MANIFEST, then the same three in <dir>\<name>\ */
    std::string base_dir = app_dir;
    if (!id.lang.empty() && id.lang != "*") {
        base_dir = child_ci(app_dir, id.lang);
        if (base_dir.empty() && id.lang == "neutral") base_dir = app_dir;
        if (base_dir.empty()) return false;
    }
    std::string sub_dir = child_ci(base_dir, id.name);
    out.files.clear();
    out.manifest_xml.clear();
    for (int pi = 0; pi < 6; pi++) {
        const std::string &dir = pi < 3 ? base_dir : sub_dir;
        const bool dll = pi % 3 != 1, first = pi % 3 == 0;
        const std::string path = dir.empty() ? "" : child_ci(dir, id.name + (dll ? ".dll" : ".manifest"));
        if (path.empty()) continue;
        std::string xml, lang;
        WORD res = 0;
        if (dll ? !dll_manifest_smallest_id(path, xml, &res) || (first && res != 1) : !read_file(path, xml)) continue;
        out.files.clear();
        if (!manifest_files_xml(xml, id, true, out.files, &lang)) {
            if (first) continue;
            return false;
        }
        /* a DLL of a certain language (x-ww: every language) nobody asked for: the .manifest beside it as before */
        if (first && (id.lang.empty() || id.lang == "*") && !lang.empty() && lang != "*" && lang != "neutral" && lang != "x-ww") continue;
        out.name = id.name; out.version = id.version; out.dir = dir;
        out.manifest = path; out.manifest_xml = std::move(xml);
        return true;
    }
    return false;
}
/* CreateProcess (spawn.cpp): Windows does not start a program with an empty <program>.manifest beside it, unless one is inside it. What else
 * it refuses there waits for the names of real manifests (branch w1440-parked-actctx-refusals). */
extern "C" DWORD tt_manifest_start_error(const char *exe)
{
    const std::string program = exe, path = external_manifest(program);
    std::string xml;
    struct stat st;
    return !path.empty() && !stat(path.c_str(), &st) && S_ISREG(st.st_mode) && !st.st_size && !dll_manifest_smallest_id(program, xml) ? 1006 /* ERROR_FILE_INVALID */ : 0;
}
/* ---- registration-free COM ---- */
static bool guid_of(const std::string &s, GUID *g)
{
    return tt_guid_parse_a(s.data(), s.size(), g, TT_GUID_BRACED_ONLY);
}
/* miscStatus="recomposeonresize,insideout": OLEMISC flags */
static DWORD olemisc_of(const std::string &list)
{
    static const char *const names[] = { "recomposeonresize", "onlyiconic", "insertnotreplace", "static", "cantlinkinside", "canlinkbyole1", "islinkobject",
        "insideout", "activatewhenvisible", "renderingisdeviceindependent", "invisibleatruntime", "alwaysrun", "actslikebutton", "actslikelabel",
        "nouiactivate", "alignable", "simpleframe", "setclientsitefirst", "imemode", "ignoreactivatewhenvisible", "wantstomenumerge", "supportsmultilevelundo" };
    DWORD r = 0;
    for (size_t i = 0; i < list.size();) {
        size_t e = list.find(',', i);
        std::string w = lower(list.substr(i, e == std::string::npos ? e : e - i).c_str());
        for (unsigned k = 0; k < sizeof names / sizeof *names; k++) if (w == names[k]) r |= 1u << k;
        if (e == std::string::npos) break;
        i = e + 1;
    }
    return r;
}
/* the records FindActCtxSectionGuid returns: offsets count from the record, which is also the section's base */
struct comclass_redirect { ULONG size, flags; DWORD model; GUID clsid, alias, clsid2, tlbid; ULONG name_len, name_offset, progid_len, progid_offset, clr_len, clr_offset; DWORD misc[5]; };
struct clrclass_redirect { ULONG size; DWORD res[2]; ULONG mod_len, mod_off; ULONG name_len, name_off, ver_len, ver_off; DWORD res2[2]; };
struct clrsurrogate_redirect { ULONG size; DWORD res; GUID clsid; ULONG ver_offset, ver_len, name_offset, name_len; };
struct proxy_redirect { ULONG size; DWORD mask; GUID iid; ULONG methods; GUID tlbid, base; ULONG name_len, name_offset; };
struct alignas(8) sxs_asm_info_hdr {
    ULONG size, flags;
    ULONG encoded_id_len, encoded_id_off;
    ULONG manifest_path_type, manifest_path_len, manifest_path_off;
    ULONG pad0;
    uint64_t manifest_last_write;
    ULONG policy_path_type, policy_path_len, policy_path_off, pad1;
    uint64_t policy_last_write;
    ULONG metadata_roster, unused2;
    ULONG manifest_ver_major, manifest_ver_minor, policy_ver_major, policy_ver_minor;
    ULONG asm_dir_len, asm_dir_off;
    ULONG file_count;
    ULONG pad2[3];
};
static_assert(sizeof(comclass_redirect) == 120 && sizeof(proxy_redirect) == 68, "the records' Windows layout");
static_assert(sizeof(clrclass_redirect) == 44 && offsetof(clrclass_redirect, mod_len) == 12 && offsetof(clrclass_redirect, mod_off) == 16 &&
              offsetof(clrclass_redirect, name_len) == 20 && offsetof(clrclass_redirect, ver_off) == 32 &&
              offsetof(clrclass_redirect, res2) == 36, "clrclass_redirect ABI");
static_assert(sizeof(clrsurrogate_redirect) == 40 && offsetof(clrsurrogate_redirect, ver_offset) == 24 && offsetof(clrsurrogate_redirect, name_len) == 36, "clrsurrogate_redirect ABI");
static_assert(sizeof(sxs_asm_info_hdr) == 112 &&
              offsetof(sxs_asm_info_hdr, encoded_id_len) == 8 && offsetof(sxs_asm_info_hdr, encoded_id_off) == 12 &&
              offsetof(sxs_asm_info_hdr, manifest_path_len) == 20 && offsetof(sxs_asm_info_hdr, manifest_path_off) == 24 &&
              offsetof(sxs_asm_info_hdr, asm_dir_len) == 88 && offsetof(sxs_asm_info_hdr, asm_dir_off) == 92 &&
              offsetof(sxs_asm_info_hdr, file_count) == 96, "sxs_asm_info_hdr ABI");
template <class T> struct sxs_str_field { std::string text; ULONG T::*length; ULONG T::*offset; };
template <class T> static std::vector<BYTE> sxs_record(T rec, std::initializer_list<sxs_str_field<T>> strings)
{
    std::vector<BYTE> out(sizeof rec);
    for (const auto &f : strings) {
        if (f.text.empty()) continue;
        int n = tt_utf8_to_utf16(f.text.c_str(), -1, nullptr, 0);   /* with the terminator */
        if (n <= 0) continue;
        std::vector<WCHAR> w((size_t)n);
        tt_utf8_to_utf16(f.text.c_str(), -1, w.data(), n);
        rec.*(f.length) = (ULONG)(n - 1) * 2;
        rec.*(f.offset) = (ULONG)out.size();
        out.insert(out.end(), (BYTE *)w.data(), (BYTE *)(w.data() + n));
    }
    memcpy(out.data(), &rec, sizeof rec);
    return out;
}
static DWORD threading_model(const std::string &s)
{
    static const char *const names[] = { "", "apartment", "free", "single", "both", "neutral" };
    std::string l = lower(s.c_str());
    for (DWORD i = 1; i < 6; i++) if (l == names[i]) return i;
    return 3;
}
static GUID gen_sxs_alias(const GUID &orig)
{
    static uint64_t seq = 0;
    uint64_t n = __atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED);
    GUID g = {};
    uint64_t a = (n * 0x9E3779B97F4A7C15ULL) ^ 0xA55A5AA5C33C3CC3ULL;
    uint64_t b = ((n ^ 0x517CC1B727220A95ULL) * 0xBF58476D1CE4E5B9ULL);
    memcpy(&g, &a, 8);
    memcpy((uint8_t *)&g + 8, &b, 8);
    g.d3 = (WORD)((g.d3 & 0x0FFFu) | 0x4000u);   /* UUID v4 */
    g.d4[0] = (BYTE)((g.d4[0] & 0x3Fu) | 0x80u);
    if (g == orig) g.d1 ^= 1u;
    return g;
}
/* path: the file dll names, "" when it is not there */
static void add_class(sxs_set &set, const GUID &clsid, const xmlNode *n, const std::string &dll, const std::string &path, ULONG roster, bool is_clr = false)
{
    sxs_class c;
    c.clsid = clsid;
    c.alias = gen_sxs_alias(clsid);
    c.roster = roster;
    c.is_clr = is_clr;
    c.info.clsid = clsid;
    c.info.file = path.empty() ? dll : path;
    c.info.progid = attr(n, "progid");
    if (!c.info.progid.empty()) c.progids.push_back(c.info.progid);
    for (const xmlNode *p = child_el(n, "progid"); p; p = child_el(n, "progid", p))
        if (xmlChar *t = xmlNodeGetContent(p)) { c.progids.push_back((const char *)t); xmlFree(t); }
    static const char *const misc[] = { "miscStatus", "miscStatusIcon", "miscStatusContent", "miscStatusThumbnail", "miscStatusDocprint" };
    for (unsigned i = 0; i < 5; i++) {
        std::string v = attr(n, misc[i]);
        if (v.empty()) continue;
        c.info.misc_mask |= 1u << i;
        c.info.misc[i] = olemisc_of(v);
    }
    comclass_redirect r = {};
    r.size = sizeof r;
    r.flags = c.info.misc_mask << 8;
    r.model = threading_model(attr(n, "threadingModel"));
    r.clsid = r.clsid2 = clsid;
    r.alias = c.alias;
    guid_of(attr(n, "tlbid"), &r.tlbid);
    const DWORD *m = c.info.misc;
    const DWORD order[5] = { m[0], m[2], m[3], m[1], m[4] };   /* default, content, thumbnail, icon, docprint */
    memcpy(r.misc, order, sizeof r.misc);
    if (is_clr) {
        /* Windows/Wine layout for <clrClass>: comclass_redirect (120) -> clrclass_redirect (44+strings) -> progid.
         * comclass_redirect::name_offset -> L"MSCOREE.DLL" and clrclass_redirect::mod_off -> L"mscoree.dll"
         * are patched to lpSectionBase-relative offsets in build_sxs_sections(). */
        clrclass_redirect cr = {};
        cr.size = sizeof cr;
        cr.res[0] = 0;
        cr.res[1] = 2;
        std::vector<BYTE> csub = sxs_record<clrclass_redirect>(cr, {
            { attr(n, "name"), &clrclass_redirect::name_len, &clrclass_redirect::name_off },
            { attr(n, "runtimeVersion"), &clrclass_redirect::ver_len, &clrclass_redirect::ver_off },
        });
        size_t clr_off = sizeof(comclass_redirect);
        r.clr_offset = (ULONG)clr_off;
        r.clr_len = (ULONG)csub.size();
        c.data.assign(clr_off + csub.size(), 0);
        memcpy(c.data.data() + clr_off, csub.data(), csub.size());
        if (!c.info.progid.empty()) {
            int pn = tt_utf8_to_utf16(c.info.progid.c_str(), -1, nullptr, 0);
            if (pn > 0) {
                std::vector<WCHAR> pw((size_t)pn);
                tt_utf8_to_utf16(c.info.progid.c_str(), -1, pw.data(), pn);
                r.progid_len = (ULONG)(pn - 1) * 2;
                r.progid_offset = (ULONG)c.data.size();
                c.data.insert(c.data.end(), (BYTE *)pw.data(), (BYTE *)(pw.data() + pn));
            }
        }
        memcpy(c.data.data(), &r, sizeof r);
    } else {
        c.dll_name = dll;
        c.data = sxs_record<comclass_redirect>(r, {
            { c.info.progid, &comclass_redirect::progid_len, &comclass_redirect::progid_offset },
        });
    }
    set.classes.push_back(std::move(c));
    set.class_ids.insert(clsid);
}
static void add_surrogate(sxs_set &set, const GUID &clsid, const xmlNode *n, ULONG roster)
{
    sxs_surrogate s;
    s.clsid = clsid;
    s.roster = roster;
    clrsurrogate_redirect r = {};
    r.size = sizeof r;
    r.clsid = clsid;
    s.data = sxs_record<clrsurrogate_redirect>(r, {
        { attr(n, "runtimeVersion"), &clrsurrogate_redirect::ver_len, &clrsurrogate_redirect::ver_offset },
        { attr(n, "name"), &clrsurrogate_redirect::name_len, &clrsurrogate_redirect::name_offset },
    });
    set.surrogates.push_back(std::move(s));
}
static void add_proxy(sxs_set &set, const xmlNode *n, const std::string &dll, const std::string &path, ULONG roster)
{
    sxs_proxy p;
    p.roster = roster;
    if (!guid_of(attr(n, "iid"), &p.iid)) return;
    GUID ps32 = {};
    bool has_ps32 = guid_of(attr(n, "proxyStubClsid32"), &ps32);
    /* Win11: <comInterfaceProxyStub> inside <file> always uses iid as proxy CLSID;
     * <comInterfaceExternalProxyStub> uses proxyStubClsid32 when present, else iid. */
    p.proxy = (!dll.empty() || !has_ps32) ? p.iid : ps32;
    proxy_redirect r = {};
    r.size = sizeof r;
    r.iid = p.proxy;
    r.methods = (ULONG)strtoul(attr(n, "numMethods").c_str(), nullptr, 10);
    if (guid_of(attr(n, "baseInterface"), &r.base)) r.mask |= 1;
    guid_of(attr(n, "tlbid"), &r.tlbid);
    if (r.methods) r.mask |= 2;
    p.data = sxs_record<proxy_redirect>(r, { { attr(n, "name"), &proxy_redirect::name_len, &proxy_redirect::name_offset } });
    if (!dll.empty()) {
        GUID cls = has_ps32 ? ps32 : p.iid;
        if (!set.class_ids.count(cls)) add_class(set, cls, n, dll, path, roster);
    }
    set.proxies.push_back(std::move(p));
}
/* SxS binary section headers (Windows FindActCtxSectionString/Guid lpSectionBase layout) */
struct sxs_strsection_hdr {
    DWORD magic;
    ULONG size;
    DWORD unk1[3];
    ULONG count;
    ULONG index_offset;
    DWORD unk2[2];
    ULONG global_offset;
    ULONG global_len;
};
struct sxs_guidsection_hdr {
    DWORD magic;
    ULONG size;
    DWORD unk[3];
    ULONG count;
    ULONG index_offset;
    DWORD unk2;
    ULONG names_offset;
    ULONG names_len;
};
struct sxs_guid_index {
    GUID guid;
    ULONG data_offset;
    ULONG data_len;
    ULONG rosterindex;
};
struct sxs_strsection_entry {
    ULONG hash;
    ULONG name_offset;
    ULONG name_len;
    ULONG data_offset;
    ULONG data_len;
    ULONG rosterindex;
};
struct sxs_progid_redirect {
    ULONG size;
    DWORD reserved;
    ULONG clsid_offset;
};
struct wndclass_redirect_data {
    ULONG size;
    DWORD res;
    ULONG name_len;
    ULONG name_offset;
    ULONG module_len;
    ULONG module_offset;
};
struct tlibredirect_data {
    ULONG size;
    DWORD res;
    ULONG name_len;
    ULONG name_offset;
    WORD langid;
    WORD flags;
    ULONG help_len;
    ULONG help_offset;
    WORD major_version;
    WORD minor_version;
};
static_assert(sizeof(sxs_strsection_hdr) == 44 && sizeof(sxs_strsection_entry) == 24 &&
              sizeof(sxs_guidsection_hdr) == 40 && sizeof(sxs_guid_index) == 28 &&
              sizeof(sxs_progid_redirect) == 12 && sizeof(wndclass_redirect_data) == 24 &&
              sizeof(tlibredirect_data) == 32, "SxS section ABI");

static std::string encode_asm_identity(const xmlNode *ai)
{
    if (!ai) return "";
    std::string name = attr(ai, "name");
    if (name.empty()) return "";
    std::string out = name;
    auto add_attr = [&](const char *k) {
        std::string v = attr(ai, k);
        if (!v.empty()) { out += ","; out += k; out += "=\""; out += v; out += "\""; }
    };
    add_attr("processorArchitecture");
    add_attr("publicKeyToken");
    add_attr("type");
    add_attr("version");
    add_attr("language");
    return out;
}

static std::string win_dir_of(const std::string &win_path)
{
    size_t sl = win_path.find_last_of("\\/");
    if (sl == std::string::npos) return "";
    return win_path.substr(0, sl + 1);
}

static std::string unix_to_win_str(const std::string &u)
{
    if (u.empty()) return "";
    return tt_host_to_dos_path(u);
}

/* a manifest's COM/CLR/windowClass elements and assembly metadata; dir: where its files are */
static void manifest_com(sxs_set &set, const char *xml, size_t len, const std::string &dir, bool is_own,
                         ULONG roster, const std::string &manifest_win, const std::string &dir_win)
{
    sxs_asm_info info;
    info.manifest_win = manifest_win;
    info.dir_win = dir_win;
    if (xml && len) {
        xmlDocPtr d = parse_xml(xml, len);
        const xmlNode *root = d ? xmlDocGetRootElement(d) : nullptr;
        if (root && !strcmp((const char *)root->name, "assembly") && asm_ns(root)) {
            const xmlNode *ai = child_el(root, "assemblyIdentity");
            std::string asm_ver = ai ? attr(ai, "version") : "";
            info.encoded_id = encode_asm_identity(ai);
            for (const xmlNode *f = child_el(root, "file"); f; f = child_el(root, "file", f)) {
                std::string dll = attr(f, "name");
                if (dll.empty() || !path_safe(dll)) continue;
                info.file_count++;
                info.files.push_back(dll);
                if (is_own) set.own_files.push_back(lower(dll.c_str()));
                GUID g;
                const std::string path = !dir.empty() && (child_el(f, "comClass") || child_el(f, "comInterfaceProxyStub")) ? child_ci(dir, dll) : "";
                for (const xmlNode *c = child_el(f, "comClass"); c; c = child_el(f, "comClass", c))
                    if (guid_of(attr(c, "clsid"), &g)) add_class(set, g, c, dll, path, roster, false);
                for (const xmlNode *c = child_el(f, "comInterfaceProxyStub"); c; c = child_el(f, "comInterfaceProxyStub", c))
                    add_proxy(set, c, dll, path, roster);
                for (const xmlNode *wc = child_el(f, "windowClass"); wc; wc = child_el(f, "windowClass", wc)) {
                    xmlChar *txt = xmlNodeGetContent(wc);
                    std::string cls = txt ? (const char *)txt : "";
                    if (txt) xmlFree(txt);
                    size_t b = cls.find_first_not_of(" \t\r\n");
                    size_t e = cls.find_last_not_of(" \t\r\n");
                    cls = (b == std::string::npos) ? std::string() : cls.substr(b, e - b + 1);
                    if (cls.empty()) continue;
                    std::string ver_attr = lower(attr(wc, "versioned").c_str());
                    bool versioned = (ver_attr != "no");
                    std::string redir = (versioned && !asm_ver.empty()) ? (asm_ver + "!" + cls) : cls;
                    set.wndclasses.push_back({ cls, lower(cls.c_str()), std::move(redir), dll, roster });
                }
                for (const xmlNode *tl = child_el(f, "typelib"); tl; tl = child_el(f, "typelib", tl)) {
                    if (!guid_of(attr(tl, "tlbid"), &g)) continue;
                    sxs_typelib t;
                    t.tlbid = g;
                    t.dll = dll;
                    t.helpdir = attr(tl, "helpdir");
                    t.roster = roster;
                    std::string ver = attr(tl, "version");
                    unsigned maj = 0, min = 0;
                    if (!ver.empty()) sscanf(ver.c_str(), "%x.%x", &maj, &min);
                    t.major = (WORD)maj;
                    t.minor = (WORD)min;
                    std::string fl = attr(tl, "flags");
                    for (size_t pos = 0; pos < fl.size(); ) {
                        size_t comma = fl.find(',', pos);
                        std::string tok = fl.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
                        size_t b = tok.find_first_not_of(" \t\r\n");
                        size_t e = tok.find_last_not_of(" \t\r\n");
                        tok = (b == std::string::npos) ? std::string() : lower(tok.substr(b, e - b + 1).c_str());
                        if (tok == "restricted") t.flags |= 1u;
                        else if (tok == "control") t.flags |= 2u;
                        else if (tok == "hidden") t.flags |= 4u;
                        else if (tok == "hasdiskimage") t.flags |= 8u;
                        if (comma == std::string::npos) break;
                        pos = comma + 1;
                    }
                    set.typelibs.push_back(std::move(t));
                }
                std::string ac_path;
                bool ac_path_checked = false;
                for (const xmlNode *ac = f->children; ac; ac = ac->next) {
                    if (ac->type != XML_ELEMENT_NODE || strcmp((const char *)ac->name, "activatableClass") || !ns_is(ac, "urn:schemas-microsoft-com:winrt.v1")) continue;
                    std::string cname = attr(ac, "name");
                    if (cname.empty()) continue;
                    if (!ac_path_checked) {
                        ac_path = !dir.empty() ? (!path.empty() ? path : child_ci(dir, dll)) : "";
                        ac_path_checked = true;
                    }
                    std::string tm = lower(attr(ac, "threadingModel"));
                    DWORD model = 0; /* WINRT_THREADING_MODEL_BOTH */
                    if (tm == "sta") model = 1;
                    else if (tm == "mta") model = 2;
                    set.activatables.push_back({ cname, lower(cname.c_str()), dll, ac_path.empty() ? dll : ac_path, model, roster });
                }
            }
            GUID g;
            for (const xmlNode *c = child_el(root, "clrClass"); c; c = child_el(root, "clrClass", c))
                if (guid_of(attr(c, "clsid"), &g)) add_class(set, g, c, "", "", roster, true);
            for (const xmlNode *c = child_el(root, "clrSurrogate"); c; c = child_el(root, "clrSurrogate", c))
                if (guid_of(attr(c, "clsid"), &g)) add_surrogate(set, g, c, roster);
            for (const xmlNode *c = child_el(root, "comInterfaceExternalProxyStub"); c; c = child_el(root, "comInterfaceExternalProxyStub", c))
                add_proxy(set, c, "", "", roster);
        }
        if (d) xmlFreeDoc(d);
    }
    if (roster >= 1) {
        if (set.asm_infos.size() < roster) set.asm_infos.resize(roster);
        set.asm_infos[roster - 1] = std::move(info);
    }
}
static ULONG sxs_str_hash(const WCHAR *w, size_t wn)
{
    ULONG h = 0;
    for (size_t k = 0; k < wn; k++) {
        WCHAR ch = w[k];
        if (ch >= u'a' && ch <= u'z') ch = (WCHAR)(ch - 32);
        h = h * 65599u + ch;
    }
    return h;
}
static void build_sxs_sections(sxs_set &set)
{
    auto init_sec = [](std::vector<BYTE> &sec, size_t hdr_sz, size_t count, size_t ent_sz) -> bool {
        size_t idx_bytes = 0, hdr_end = 0;
        if (!tt::checked_mul(count, ent_sz, &idx_bytes) ||
            __builtin_add_overflow(hdr_sz, idx_bytes, &hdr_end) ||
            !tt::try_vec_grow(sec, hdr_end))
            return false;
        sec.assign(hdr_end, 0);
        return true;
    };
    auto try_resize_pad = [](std::vector<BYTE> &buf, size_t align_mask, size_t extra, size_t *off_out) -> bool {
        if (buf.size() > (size_t)UINT32_MAX - align_mask) return false;
        size_t off = (buf.size() + align_mask) & ~align_mask;
        size_t total = 0;
        if (__builtin_add_overflow(off, extra, &total) || total > (size_t)UINT32_MAX || !tt::try_vec_grow(buf, total))
            return false;
        buf.resize(total, 0);
        *off_out = off;
        return true;
    };
    auto append_pad4 = [&](std::vector<BYTE> &buf, const void *src, size_t n) -> uint32_t {
        size_t off = 0;
        if (!try_resize_pad(buf, 3u, n, &off)) return 0;
        if (n) memcpy(buf.data() + off, src, n);
        return (uint32_t)off;
    };
    auto append_u16 = [&](std::vector<BYTE> &buf, const std::string &s, ULONG *out_bytes) -> uint32_t {
        if (s.empty()) { if (out_bytes) *out_bytes = 0; return 0; }
        WCHAR *w = tt_u2w(s.c_str(), -1);
        size_t wn = w ? tt_wcslen(w) : 0;
        uint32_t off = w ? append_pad4(buf, w, (wn + 1) * sizeof(WCHAR)) : 0;
        free(w);
        if (out_bytes) *out_bytes = off ? (ULONG)(wn * sizeof(WCHAR)) : 0;
        return off;
    };
    if (!set.classes.empty()) {
        std::vector<BYTE> &sec = set.class_sec;
        size_t idx_count = 0;
        std::vector<sxs_guid_index> idx;
        if (tt::checked_mul(set.classes.size(), (size_t)2, &idx_count) &&
            init_sec(sec, sizeof(sxs_guidsection_hdr), idx_count, sizeof(sxs_guid_index)) &&
            tt::try_vec_grow(idx, idx_count)) {
            idx.resize(idx_count);
            bool any_clr = false;
            for (const sxs_class &c : set.classes) if (c.is_clr) { any_clr = true; break; }
            ULONG mscoree_up_len = 0, mscoree_lo_len = 0;
            uint32_t mscoree_up_off = any_clr ? append_u16(sec, "MSCOREE.DLL", &mscoree_up_len) : 0;
            uint32_t mscoree_lo_off = any_clr ? append_u16(sec, "mscoree.dll", &mscoree_lo_len) : 0;
            for (size_t i = 0; i < set.classes.size(); i++) {
                sxs_class &c = set.classes[i];
                c.sec_off = append_pad4(sec, c.data.data(), c.data.size());
                c.sec_len = c.sec_off ? (uint32_t)c.data.size() : 0;
                /* comclass_redirect::name_offset and clrclass_redirect::mod_off are relative to lpSectionBase,
                 * whereas progid_offset / clr_offset are relative to the record itself */
                if (c.sec_off && c.sec_len >= sizeof(comclass_redirect)) {
                    comclass_redirect hdr_c;
                    memcpy(&hdr_c, sec.data() + c.sec_off, sizeof hdr_c);
                    if (c.is_clr) {
                        hdr_c.name_len = mscoree_up_len;
                        hdr_c.name_offset = mscoree_up_off;
                        memcpy(sec.data() + c.sec_off, &hdr_c, sizeof hdr_c);
                        if (hdr_c.clr_offset <= c.sec_len && hdr_c.clr_len >= sizeof(clrclass_redirect) &&
                            hdr_c.clr_len <= c.sec_len - hdr_c.clr_offset) {
                            clrclass_redirect cr;
                            memcpy(&cr, sec.data() + c.sec_off + hdr_c.clr_offset, sizeof cr);
                            cr.mod_len = mscoree_lo_len;
                            cr.mod_off = mscoree_lo_off;
                            memcpy(sec.data() + c.sec_off + hdr_c.clr_offset, &cr, sizeof cr);
                        }
                    } else if (!c.dll_name.empty()) {
                        ULONG nlen = 0;
                        uint32_t noff = append_u16(sec, c.dll_name, &nlen);
                        hdr_c.name_len = nlen;
                        hdr_c.name_offset = noff;
                        memcpy(sec.data() + c.sec_off, &hdr_c, sizeof hdr_c);
                    }
                }
                idx[i * 2] = { c.clsid, c.sec_off, c.sec_len, c.roster };
                idx[i * 2 + 1] = { c.alias, c.sec_off, c.sec_len, c.roster };
            }
            sxs_guidsection_hdr hdr = {};
            hdr.magic = 0x64487347u;   /* "GsHd" */
            hdr.size = sizeof hdr;
            hdr.count = (ULONG)idx_count;
            hdr.index_offset = sizeof hdr;
            memcpy(sec.data(), &hdr, sizeof hdr);
            memcpy(sec.data() + sizeof hdr, idx.data(), idx.size() * sizeof(sxs_guid_index));
        } else {
            sec.clear();
        }
    }
    if (!set.proxies.empty()) {
        std::vector<BYTE> &sec = set.proxy_sec;
        std::vector<sxs_guid_index> idx;
        if (init_sec(sec, sizeof(sxs_guidsection_hdr), set.proxies.size(), sizeof(sxs_guid_index)) &&
            tt::try_vec_grow(idx, set.proxies.size())) {
            idx.resize(set.proxies.size());
            for (size_t i = 0; i < set.proxies.size(); i++) {
                sxs_proxy &p = set.proxies[i];
                p.sec_off = append_pad4(sec, p.data.data(), p.data.size());
                p.sec_len = p.sec_off ? (uint32_t)p.data.size() : 0;
                idx[i] = { p.iid, p.sec_off, p.sec_len, p.roster };
            }
            sxs_guidsection_hdr hdr = {};
            hdr.magic = 0x64487347u;
            hdr.size = sizeof hdr;
            hdr.count = (ULONG)set.proxies.size();
            hdr.index_offset = sizeof hdr;
            memcpy(sec.data(), &hdr, sizeof hdr);
            memcpy(sec.data() + sizeof hdr, idx.data(), idx.size() * sizeof(sxs_guid_index));
        } else {
            sec.clear();
        }
    }
    if (!set.surrogates.empty()) {
        std::vector<BYTE> &sec = set.surrogate_sec;
        std::vector<sxs_guid_index> idx;
        if (init_sec(sec, sizeof(sxs_guidsection_hdr), set.surrogates.size(), sizeof(sxs_guid_index)) &&
            tt::try_vec_grow(idx, set.surrogates.size())) {
            idx.resize(set.surrogates.size());
            for (size_t i = 0; i < set.surrogates.size(); i++) {
                sxs_surrogate &s = set.surrogates[i];
                s.sec_off = append_pad4(sec, s.data.data(), s.data.size());
                s.sec_len = s.sec_off ? (uint32_t)s.data.size() : 0;
                idx[i] = { s.clsid, s.sec_off, s.sec_len, s.roster };
            }
            sxs_guidsection_hdr hdr = {};
            hdr.magic = 0x64487347u;
            hdr.size = sizeof hdr;
            hdr.count = (ULONG)set.surrogates.size();
            hdr.index_offset = sizeof hdr;
            memcpy(sec.data(), &hdr, sizeof hdr);
            memcpy(sec.data() + sizeof hdr, idx.data(), idx.size() * sizeof(sxs_guid_index));
        } else {
            sec.clear();
        }
    }
    struct progid_item { std::string orig, low; size_t cls_idx; };
    std::vector<progid_item> items;
    std::unordered_set<std::string> seen_pid;
    for (size_t i = 0; i < set.classes.size(); i++) {
        for (const std::string &pid : set.classes[i].progids) {
            std::string lp = lower(pid.c_str());
            if (lp.empty() || !seen_pid.insert(lp).second) continue;
            if (!tt::try_vec_grow(items, items.size() + 1)) break;
            items.push_back({ pid, std::move(lp), i });
        }
    }
    if (!items.empty()) {
        std::vector<BYTE> &sec = set.progid_sec;
        std::vector<uint32_t> alias_offs;
        std::vector<sxs_strsection_entry> idx;
        if (init_sec(sec, sizeof(sxs_strsection_hdr), items.size(), sizeof(sxs_strsection_entry)) &&
            tt::try_vec_grow(alias_offs, set.classes.size()) &&
            tt::try_vec_grow(idx, items.size())) {
            alias_offs.assign(set.classes.size(), 0);
            idx.resize(items.size());
            uint32_t guids_off = (uint32_t)sec.size();
            for (size_t i = 0; i < set.classes.size(); i++) {
                alias_offs[i] = append_pad4(sec, &set.classes[i].alias, sizeof(GUID));
            }
            uint32_t guids_len = (uint32_t)(sec.size() - guids_off);
            for (size_t i = 0; i < items.size(); i++) {
                const progid_item &it = items[i];
                WCHAR *w = tt_u2w(it.orig.c_str(), -1);
                size_t wn = w ? tt_wcslen(w) : 0;
                ULONG h = w ? sxs_str_hash(w, wn) : 0;
                uint32_t name_off = w ? append_pad4(sec, w, (wn + 1) * sizeof(WCHAR)) : 0;
                free(w);
                sxs_progid_redirect pr = { sizeof(sxs_progid_redirect), 0, alias_offs[it.cls_idx] };
                uint32_t data_off = append_pad4(sec, &pr, sizeof pr);
                ULONG roster = set.classes[it.cls_idx].roster;
                if (data_off) {
                    set.progid_map[it.low] = data_off;
                    set.progid_roster[it.low] = roster;
                }
                idx[i] = { h, name_off, name_off ? (ULONG)(wn * sizeof(WCHAR)) : 0, data_off, data_off ? (ULONG)sizeof(sxs_progid_redirect) : 0, roster };
            }
            sxs_strsection_hdr hdr = {};
            hdr.magic = 0x64487353u;   /* "SsHd" */
            hdr.size = sizeof hdr;
            hdr.count = (ULONG)items.size();
            hdr.index_offset = sizeof hdr;
            hdr.global_offset = guids_off;
            hdr.global_len = guids_len;
            memcpy(sec.data(), &hdr, sizeof hdr);
            memcpy(sec.data() + sizeof hdr, idx.data(), idx.size() * sizeof(sxs_strsection_entry));
        } else {
            sec.clear();
        }
    }
    struct dll_item { std::string low; ULONG roster; };
    std::vector<dll_item> dll_items;
    std::unordered_set<std::string> seen_dll;
    for (const std::string &f : set.own_files)
        if (!f.empty() && seen_dll.insert(f).second && tt::try_vec_grow(dll_items, dll_items.size() + 1)) dll_items.push_back({ f, 1 });
    for (size_t i = 0; i < set.asms.size(); i++)
        for (const std::string &f : set.asms[i].files)
            if (!f.empty() && seen_dll.insert(f).second && tt::try_vec_grow(dll_items, dll_items.size() + 1)) dll_items.push_back({ f, (ULONG)i + 2 });
    if (!dll_items.empty()) {
        std::vector<BYTE> &sec = set.dll_sec;
        std::vector<sxs_strsection_entry> idx;
        if (init_sec(sec, sizeof(sxs_strsection_hdr), dll_items.size(), sizeof(sxs_strsection_entry)) &&
            tt::try_vec_grow(idx, dll_items.size())) {
            idx.resize(dll_items.size());
            static const ULONG dll_redir_data[5] = { 20, 2, 0, 0, 0 };
            for (size_t i = 0; i < dll_items.size(); i++) {
                const dll_item &it = dll_items[i];
                WCHAR *w = tt_u2w(it.low.c_str(), -1);
                size_t wn = w ? tt_wcslen(w) : 0;
                ULONG h = w ? sxs_str_hash(w, wn) : 0;
                uint32_t name_off = w ? append_pad4(sec, w, (wn + 1) * sizeof(WCHAR)) : 0;
                free(w);
                uint32_t data_off = append_pad4(sec, dll_redir_data, sizeof dll_redir_data);
                if (data_off) set.dll_map[it.low] = { data_off, (uint32_t)sizeof dll_redir_data, it.roster };
                idx[i] = { h, name_off, name_off ? (ULONG)(wn * sizeof(WCHAR)) : 0, data_off, data_off ? (ULONG)sizeof dll_redir_data : 0, it.roster };
            }
            sxs_strsection_hdr hdr = {};
            hdr.magic = 0x64487353u;   /* "SsHd" */
            hdr.size = sizeof hdr;
            hdr.count = (ULONG)dll_items.size();
            hdr.index_offset = sizeof hdr;
            memcpy(sec.data(), &hdr, sizeof hdr);
            memcpy(sec.data() + sizeof hdr, idx.data(), idx.size() * sizeof(sxs_strsection_entry));
        } else {
            sec.clear();
        }
    }
    if (!set.wndclasses.empty()) {
        std::vector<const sxs_wndclass *> wc_items;
        std::unordered_set<std::string> seen_wc;
        for (const sxs_wndclass &wc : set.wndclasses)
            if (!wc.low.empty() && seen_wc.insert(wc.low).second && tt::try_vec_grow(wc_items, wc_items.size() + 1)) wc_items.push_back(&wc);
        if (!wc_items.empty()) {
            std::vector<BYTE> &sec = set.wndclass_sec;
            std::vector<sxs_strsection_entry> idx;
            if (init_sec(sec, sizeof(sxs_strsection_hdr), wc_items.size(), sizeof(sxs_strsection_entry)) &&
                tt::try_vec_grow(idx, wc_items.size())) {
                idx.resize(wc_items.size());
                for (size_t i = 0; i < wc_items.size(); i++) {
                    const sxs_wndclass &wc = *wc_items[i];
                    WCHAR *kw = tt_u2w(wc.orig.c_str(), -1);
                    size_t kwn = kw ? tt_wcslen(kw) : 0;
                    ULONG h = kw ? sxs_str_hash(kw, kwn) : 0;
                    uint32_t name_off = kw ? append_pad4(sec, kw, (kwn + 1) * sizeof(WCHAR)) : 0;
                    free(kw);

                    WCHAR *rw = tt_u2w(wc.redir.c_str(), -1);
                    size_t rwn = rw ? tt_wcslen(rw) : 0;
                    WCHAR *mw = tt_u2w(wc.dll.c_str(), -1);
                    size_t mwn = mw ? tt_wcslen(mw) : 0;

                    ULONG name_bytes = (ULONG)(rwn * sizeof(WCHAR));
                    ULONG mod_bytes = (ULONG)(mwn * sizeof(WCHAR));
                    ULONG total_len = (ULONG)sizeof(wndclass_redirect_data) + name_bytes + (ULONG)sizeof(WCHAR) + mod_bytes + (ULONG)sizeof(WCHAR);
                    size_t data_off = 0;
                    if (try_resize_pad(sec, 3u, total_len, &data_off)) {
                        wndclass_redirect_data rec = {
                            (ULONG)sizeof(wndclass_redirect_data), 0,
                            name_bytes, (ULONG)sizeof(wndclass_redirect_data),
                            mod_bytes, (ULONG)(data_off + sizeof(wndclass_redirect_data) + name_bytes + sizeof(WCHAR))
                        };
                        memcpy(sec.data() + data_off, &rec, sizeof rec);
                        if (rw) memcpy(sec.data() + data_off + sizeof(wndclass_redirect_data), rw, (rwn + 1) * sizeof(WCHAR));
                        if (mw) memcpy(sec.data() + rec.module_offset, mw, (mwn + 1) * sizeof(WCHAR));
                        set.wndclass_map[wc.low] = { (uint32_t)data_off, (uint32_t)total_len, wc.roster };
                        idx[i] = { h, name_off, name_off ? (ULONG)(kwn * sizeof(WCHAR)) : 0, (ULONG)data_off, total_len, wc.roster };
                    } else {
                        idx[i] = { h, name_off, name_off ? (ULONG)(kwn * sizeof(WCHAR)) : 0, 0, 0, wc.roster };
                    }
                    free(rw);
                    free(mw);
                }
                sxs_strsection_hdr hdr = {};
                hdr.magic = 0x64487353u;   /* "SsHd" */
                hdr.size = sizeof hdr;
                hdr.count = (ULONG)wc_items.size();
                hdr.index_offset = sizeof hdr;
                memcpy(sec.data(), &hdr, sizeof hdr);
                memcpy(sec.data() + sizeof hdr, idx.data(), idx.size() * sizeof(sxs_strsection_entry));
            } else {
                sec.clear();
            }
        }
    }
    if (!set.activatables.empty()) {
        struct activatable_class_rec { ULONG size; DWORD unk, module_len, module_offset, threading_model; };
        std::vector<const sxs_activatable *> ac_items;
        std::unordered_set<std::string> seen_ac;
        for (const sxs_activatable &ac : set.activatables)
            if (!ac.low.empty() && seen_ac.insert(ac.low).second && tt::try_vec_grow(ac_items, ac_items.size() + 1)) ac_items.push_back(&ac);
        if (!ac_items.empty()) {
            std::vector<BYTE> &sec = set.activatable_sec;
            std::vector<sxs_strsection_entry> idx;
            if (init_sec(sec, sizeof(sxs_strsection_hdr), ac_items.size(), sizeof(sxs_strsection_entry)) &&
                tt::try_vec_grow(idx, ac_items.size())) {
                idx.resize(ac_items.size());
                for (size_t i = 0; i < ac_items.size(); i++) {
                    const sxs_activatable &ac = *ac_items[i];
                    WCHAR *kw = tt_u2w(ac.orig.c_str(), -1);
                    size_t kwn = kw ? tt_wcslen(kw) : 0;
                    ULONG h = kw ? sxs_str_hash(kw, kwn) : 0;
                    uint32_t name_off = kw ? append_pad4(sec, kw, (kwn + 1) * sizeof(WCHAR)) : 0;
                    free(kw);
                    ULONG mod_bytes = 0;
                    uint32_t mod_off = append_u16(sec, ac.module, &mod_bytes);
                    activatable_class_rec rec = { (ULONG)sizeof(activatable_class_rec), 0, mod_bytes, mod_off, ac.threading_model };
                    uint32_t data_off = append_pad4(sec, &rec, sizeof rec);
                    if (data_off) set.activatable_map[ac.low] = { data_off, (uint32_t)sizeof rec, ac.roster };
                    idx[i] = { h, name_off, name_off ? (ULONG)(kwn * sizeof(WCHAR)) : 0, data_off, data_off ? (ULONG)sizeof rec : 0, ac.roster };
                }
                sxs_strsection_hdr hdr = {};
                hdr.magic = 0x64487353u;   /* "SsHd" */
                hdr.size = sizeof hdr;
                hdr.count = (ULONG)ac_items.size();
                hdr.index_offset = sizeof hdr;
                memcpy(sec.data(), &hdr, sizeof hdr);
                memcpy(sec.data() + sizeof hdr, idx.data(), idx.size() * sizeof(sxs_strsection_entry));
            } else {
                sec.clear();
            }
        }
    }
    if (!set.asm_infos.empty()) {
        std::vector<BYTE> &sec = set.asm_info_sec;
        std::vector<sxs_strsection_entry> idx;
        if (init_sec(sec, sizeof(sxs_strsection_hdr), set.asm_infos.size(), sizeof(sxs_strsection_entry)) &&
            tt::try_vec_grow(idx, set.asm_infos.size())) {
            idx.resize(set.asm_infos.size());
            for (size_t i = 0; i < set.asm_infos.size(); i++) {
                sxs_asm_info &ai = set.asm_infos[i];
                WCHAR *kw = ai.encoded_id.empty() ? nullptr : tt_u2w(ai.encoded_id.c_str(), -1);
                size_t kwn = kw ? tt_wcslen(kw) : 0;
                ULONG kh = kw ? sxs_str_hash(kw, kwn) : 0;
                uint32_t key_off = kw ? append_pad4(sec, kw, (kwn + 1) * sizeof(WCHAR)) : 0;
                free(kw);
                size_t rec_off = 0;
                if (try_resize_pad(sec, 7u, sizeof(sxs_asm_info_hdr), &rec_off)) {
                    sxs_asm_info_hdr h = {};
                    h.size = sizeof h;
                    h.flags = (i == 0) ? 1u /* ROOT_ASSEMBLY */ : 0u;
                    h.metadata_roster = (ULONG)(i + 1);
                    h.file_count = ai.file_count;
                    h.encoded_id_off = append_u16(sec, ai.encoded_id, &h.encoded_id_len);
                    h.manifest_path_type = ai.manifest_win.empty() ? 1u /* NONE */ : 2u /* WIN32_FILE */;
                    h.manifest_path_off = append_u16(sec, ai.manifest_win, &h.manifest_path_len);
                    h.asm_dir_off = append_u16(sec, ai.dir_win, &h.asm_dir_len);
                    memcpy(sec.data() + rec_off, &h, sizeof h);
                    ai.sec_off = (uint32_t)rec_off;
                    ai.sec_len = (uint32_t)sizeof(sxs_asm_info_hdr);
                } else {
                    ai.sec_off = 0;
                    ai.sec_len = 0;
                }
                idx[i] = { kh, key_off, key_off ? (ULONG)(kwn * sizeof(WCHAR)) : 0, ai.sec_off, ai.sec_len, (ULONG)(i + 1) };
            }
            sxs_strsection_hdr sh = {};
            sh.magic = 0x64487353u;   /* "SsHd" */
            sh.size = sizeof sh;
            sh.count = (ULONG)set.asm_infos.size();
            sh.index_offset = sizeof sh;
            memcpy(sec.data(), &sh, sizeof sh);
            memcpy(sec.data() + sizeof sh, idx.data(), idx.size() * sizeof(sxs_strsection_entry));
        } else {
            sec.clear();
        }
    }
    if (!set.typelibs.empty()) {
        std::vector<BYTE> &sec = set.tlib_sec;
        std::vector<sxs_guid_index> idx;
        if (init_sec(sec, sizeof(sxs_guidsection_hdr), set.typelibs.size(), sizeof(sxs_guid_index)) &&
            tt::try_vec_grow(idx, set.typelibs.size())) {
            idx.resize(set.typelibs.size());
            std::unordered_map<std::string, std::pair<uint32_t, ULONG>> name_map;
            uint32_t names_off = (uint32_t)sec.size();
            for (const sxs_typelib &tl : set.typelibs) {
                std::string key = lower(tl.dll.c_str());
                if (name_map.find(key) == name_map.end()) {
                    ULONG nlen = 0;
                    uint32_t noff = append_u16(sec, tl.dll, &nlen);
                    name_map[key] = { noff, nlen };
                }
            }
            uint32_t names_len = (uint32_t)(sec.size() - names_off);
            set.tlib_names_off = names_off;
            set.tlib_names_len = names_len;
            for (size_t i = 0; i < set.typelibs.size(); i++) {
                sxs_typelib &tl = set.typelibs[i];
                auto it = name_map.find(lower(tl.dll.c_str()));
                WCHAR *hw = tl.helpdir.empty() ? nullptr : tt_u2w(tl.helpdir.c_str(), -1);
                size_t hwn = hw ? tt_wcslen(hw) : 0;
                ULONG help_bytes = (ULONG)(hwn * sizeof(WCHAR));
                ULONG total_len = (ULONG)sizeof(tlibredirect_data) + (hwn ? (help_bytes + (ULONG)sizeof(WCHAR)) : 0u);
                size_t data_off = 0;
                if (try_resize_pad(sec, 3u, total_len, &data_off)) {
                    tlibredirect_data rec = {};
                    rec.size = (ULONG)sizeof(tlibredirect_data);
                    rec.name_len = it != name_map.end() ? it->second.second : 0u;
                    rec.name_offset = it != name_map.end() ? it->second.first : 0u;
                    rec.langid = tl.langid;
                    rec.flags = tl.flags;
                    rec.help_len = help_bytes;
                    rec.help_offset = hwn ? (ULONG)sizeof(tlibredirect_data) : 0u;
                    rec.major_version = tl.major;
                    rec.minor_version = tl.minor;
                    memcpy(sec.data() + data_off, &rec, sizeof rec);
                    if (hw && hwn) memcpy(sec.data() + data_off + sizeof(tlibredirect_data), hw, (hwn + 1) * sizeof(WCHAR));
                    tl.sec_off = (uint32_t)data_off;
                    tl.sec_len = total_len;
                } else {
                    tl.sec_off = 0;
                    tl.sec_len = 0;
                }
                free(hw);
                idx[i] = { tl.tlbid, tl.sec_off, tl.sec_len, tl.roster };
            }
            sxs_guidsection_hdr hdr = {};
            hdr.magic = 0x64487347u;   /* "GsHd" */
            hdr.size = sizeof hdr;
            hdr.count = (ULONG)set.typelibs.size();
            hdr.index_offset = sizeof hdr;
            hdr.names_offset = names_off;
            hdr.names_len = names_len;
            memcpy(sec.data(), &hdr, sizeof hdr);
            memcpy(sec.data() + sizeof hdr, idx.data(), idx.size() * sizeof(sxs_guid_index));
        } else {
            sec.clear();
        }
    }
}
/* Records retired by tt_sxs_flush stay alive so lpData previously returned by FindActCtxSectionGuid never dangles (under sxs_lock). */
using RetiredSxsVec = std::vector<std::vector<BYTE>>;
static pthread_once_t retired_sxs_once = PTHREAD_ONCE_INIT;
static RetiredSxsVec *retired_sxs_ptr = nullptr;
alignas(RetiredSxsVec) static unsigned char retired_sxs_buf[sizeof(RetiredSxsVec)];
static void retired_sxs_construct(void)
{
    RetiredSxsVec *v = new (retired_sxs_buf) RetiredSxsVec();
    __atomic_store_n(&retired_sxs_ptr, v, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static RetiredSxsVec *retired_sxs_init(void)
{
    pthread_once(&retired_sxs_once, retired_sxs_construct);
    return __atomic_load_n(&retired_sxs_ptr, __ATOMIC_ACQUIRE);
}
static inline RetiredSxsVec &retired_sxs_records()
{
    RetiredSxsVec *v = __atomic_load_n(&retired_sxs_ptr, __ATOMIC_ACQUIRE);
    return __builtin_expect(v != nullptr, 1) ? *v : *retired_sxs_init();
}

/* a new set in the place of an old one (sxs_lock held for writing) */
static void put_set(sxs_set &set, sxs_set &&fresh)
{
    for (sxs_class &c : set.classes) if (!c.data.empty()) retired_sxs_records().push_back(std::move(c.data));
    for (sxs_proxy &p : set.proxies) if (!p.data.empty()) retired_sxs_records().push_back(std::move(p.data));
    for (sxs_surrogate &s : set.surrogates) if (!s.data.empty()) retired_sxs_records().push_back(std::move(s.data));
    for (std::vector<BYTE> *sec : { &set.class_sec, &set.proxy_sec, &set.surrogate_sec, &set.progid_sec, &set.dll_sec, &set.wndclass_sec,
                                    &set.asm_info_sec, &set.tlib_sec, &set.activatable_sec })
        if (!sec->empty()) retired_sxs_records().push_back(std::move(*sec));
    set = std::move(fresh);
}
/* fills a new set. It looks for files and reads them: never under sxs_lock */
static void resolve_set(sxs_set &set, const char *xml, size_t len, const std::string &app_dir, const std::string &root_manifest_win = "", const std::string &app_dir_win_override = "")
{
    set.root_manifest_win = root_manifest_win;
    set.app_dir_win = !app_dir_win_override.empty() ? app_dir_win_override : (!root_manifest_win.empty() ? win_dir_of(root_manifest_win) : unix_to_win_str(app_dir));
    if (!set.app_dir_win.empty() && set.app_dir_win.back() != '\\') set.app_dir_win += '\\';
    if (xml && len)
        manifest_com(set, xml, len, app_dir, true, 1, set.root_manifest_win, "");
    std::string own;
    std::vector<sxs_identity> deps = manifest_deps(xml, len, &own);
    const size_t direct = deps.size();   /* behind them: what the assemblies found need themselves */
    for (size_t i = 0; i < deps.size(); i++) {
        const sxs_identity dep = deps[i];
        sxs_asm a;
        if (i >= direct && !strcasecmp(dep.name.c_str(), own.c_str())) continue;
        if (resolve_dep(dep, app_dir, a)) {
            bool there = false;   /* A needs B, B needs A: each once */
            for (const sxs_asm &o : set.asms) there |= o.manifest == a.manifest;
            if (there && i >= direct) continue;
            ULONG roster = (ULONG)set.asms.size() + 2;
            std::string dep_win_m = unix_to_win_str(a.manifest);
            if (!a.manifest_xml.empty())   /* a private one: Windows adds .MANIFEST or .DLL to the name (sweep442) */
                for (size_t k = dep_win_m.rfind('.'); k < dep_win_m.size(); k++) dep_win_m[k] = (char)tt_ascii_toupper((unsigned char)dep_win_m[k]);
            std::string dep_win_d = unix_to_win_str(a.dir);
            if (!dep_win_d.empty() && dep_win_d.back() != '\\') dep_win_d += '\\';
            std::string text = a.manifest_xml;
            if (!text.empty() || read_file(a.manifest, text)) {
                manifest_com(set, text.data(), text.size(), a.dir, false, roster, dep_win_m, dep_win_d);
                if (!there) for (sxs_identity &n : manifest_deps(text.data(), text.size())) deps.push_back(std::move(n));
            } else
                manifest_com(set, nullptr, 0, a.dir, false, roster, dep_win_m, dep_win_d);
            set.asms.push_back(a);
        } else {
            if (!dep.optional && i < direct) set.dep_failed = true;   /* (a lower level is left out: w1440-parked-actctx-refusals) */
            TT_TRACE("sxs: %s %s (%s) is not installed\n", dep.name.c_str(), dep.version.c_str(), dep.arch.c_str());
        }
    }
    build_sxs_sections(set);
    set.resolved = true;
}
/* the folders in which the assemblies of a set have a file of this name (no file access: sxs_lock is held) */
static void set_dirs(const sxs_set &set, const std::string &lname, std::vector<std::string> &dirs)
{
    if (!set.own_dir.empty() && std::find(set.own_files.begin(), set.own_files.end(), lname) != set.own_files.end()) dirs.push_back(set.own_dir);
    for (const sxs_asm &a : set.asms)
        for (const std::string &f : a.files)
            if (f == lname) { dirs.push_back(a.dir); break; }
}
static bool find_in_dirs(const std::vector<std::string> &dirs, const std::string &lname, std::string *path)
{
    for (const std::string &d : dirs) {
        std::string p = child_ci(d, lname);
        struct stat st;
        if (p.empty() || stat(p.c_str(), &st) || !S_ISREG(st.st_mode)) continue;   /* a directory: the normal search */
        *path = p;
        return true;
    }
    return false;
}
static std::string dir_of(const char *unix_path)
{
    std::string p = unix_path ? unix_path : "";
    size_t sl = p.rfind('/');
    return sl == std::string::npos ? "" : p.substr(0, sl);
}
/* the sets of the program (its manifest: resource 1, else <exe>.manifest) and of DLLs with a manifest
 * of their own (resource 2); under sxs_lock */
static sxs_set process_set;
static int sxs_proc_has_classes = -1;       /* -1 unresolved, 0 resolved & empty, 1 resolved & non-empty (atomic fast-path for CoCreateInstance) */
static int sxs_proc_has_activatables = -1;  /* same fast-path for RoGetActivationFactory */
struct module_set { std::string path; sxs_set set; };
using ModuleSetMap = std::map<const void *, module_set>;
static pthread_once_t module_sets_once = PTHREAD_ONCE_INIT;
static ModuleSetMap *module_sets_ptr = nullptr;
alignas(ModuleSetMap) static unsigned char module_sets_buf[sizeof(ModuleSetMap)];
static void module_sets_construct(void)
{
    ModuleSetMap *m = new (module_sets_buf) ModuleSetMap();
    __atomic_store_n(&module_sets_ptr, m, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static ModuleSetMap *module_sets_init(void)
{
    pthread_once(&module_sets_once, module_sets_construct);
    return __atomic_load_n(&module_sets_ptr, __ATOMIC_ACQUIRE);
}
static inline ModuleSetMap &module_sets()
{
    ModuleSetMap *m = __atomic_load_n(&module_sets_ptr, __ATOMIC_ACQUIRE);
    return __builtin_expect(m != nullptr, 1) ? *m : *module_sets_init();
}
/* tt_sxs_flush counts it up: created contexts resolve again */
static unsigned sxs_generation;
alignas(8) static uint64_t sxs_proc_names;

static inline bool set_ready(const sxs_set &set) { return set.resolved && set.generation == sxs_generation; }
static inline bool ctx_sxs_ready(const actctx *c) { return c->sxs && set_ready(*c->sxs); }
static inline bool process_sxs_ready()
{
    if (actctx *pd = __atomic_load_n(&process_default_ctx, __ATOMIC_ACQUIRE))
        return ctx_sxs_ready(pd);
    return set_ready(process_set);
}
static inline const sxs_set &ctx_sxs_rd(const actctx *c) { return *c->sxs; }
static inline const sxs_set &process_sxs_rd()
{
    if (actctx *pd = __atomic_load_n(&process_default_ctx, __ATOMIC_ACQUIRE))
        return ctx_sxs_rd(pd);
    return process_set;
}
/* What is asked for each LoadLibrary and GetModuleHandle, in one word that is read without sxs_lock: which generation (never 0), and a bit
 * for each DLL a set redirects. A DLL whose bit is not there is none of them. */
static inline uint64_t names_tag(unsigned generation) { return (uint64_t)((generation & 0x7FFF) + 1) << 48; }
static inline uint64_t name_bit(const char *s)   /* (without the extension, which the caller may leave out) */
{
    unsigned h = 0;
    for (; *s && *s != '.'; s++) h = h * 31 + ((unsigned char)*s | 0x20);
    return 1ull << (h % 48);
}
static uint64_t redirected_names(const sxs_set &set)
{
    uint64_t r = names_tag(set.generation);
    for (const sxs_asm &a : set.asms) for (const std::string &f : a.files) r |= name_bit(f.c_str());
    if (!set.own_dir.empty()) for (const std::string &f : set.own_files) r |= name_bit(f.c_str());
    return r;
}
/* what is known of the program's set without a lock (sxs_lock held for writing) */
static void process_flags(const sxs_set &set)
{
    __atomic_store_n(&sxs_proc_has_classes, set.classes.empty() ? 0 : 1, __ATOMIC_RELEASE);
    __atomic_store_n(&sxs_proc_has_activatables, set.activatables.empty() ? 0 : 1, __ATOMIC_RELEASE);
    __atomic_store_n(&sxs_proc_names, redirected_names(set), __ATOMIC_RELEASE);
}
/* A set that is not there yet, or not since the last flush, is made with no lock held (bug: every LoadLibrary of the other threads waited
 * while manifests were read), then put in its place. Another thread may do the same meanwhile: the first one's stays. */
static bool ctx_sxs_make(actctx *c)
{
    {
        tt::SysvScopedRdLock rl(sxs_lock);
        if (ctx_sxs_ready(c)) return true;
    }
    sxs_set *fresh = new (std::nothrow) sxs_set;
    if (!fresh) return false;
    fresh->generation = __atomic_load_n(&sxs_generation, __ATOMIC_ACQUIRE);
    static const WCHAR none[1] = { 0 };
    tt::U8 src(c->source ? c->source : none);
    if (!src.c_str()) { delete fresh; return false; }
    char *u = tt_win_to_unix(src.c_str());
    std::string search_dir = dir_of(u);
    std::string adir_win;
    if (c->asm_dir && c->asm_dir[0]) {
        tt::U8 ad(c->asm_dir);
        if (!ad.c_str()) { free(u); delete fresh; return false; }
        adir_win = ad.c_str();
        if (char *au = tt_win_to_unix(ad.c_str())) {
            search_dir = au;
            free(au);
        }
    }
    resolve_set(*fresh, c->manifest, c->manifest_len, search_dir, src.c_str(), adir_win);
    /* the DLL's for a manifest in a DLL; the assembly directory does not matter (sweep422 file, sweep442 res). The program's own manifest was
     * not asked: as before */
    if (!u || !tt_main_module || !tt_main_module->unix_path || strcmp(u, tt_main_module->unix_path)) fresh->own_dir = dir_of(u);
    free(u);
    {
        tt::SysvScopedWrLock wl(sxs_lock);
        if (!ctx_sxs_ready(c)) {
            __atomic_store_n(&c->names, redirected_names(*fresh), __ATOMIC_RELEASE);
            if (!c->sxs) { c->sxs = fresh; fresh = nullptr; }
            else put_set(*c->sxs, std::move(*fresh));
            if (c == __atomic_load_n(&process_default_ctx, __ATOMIC_ACQUIRE)) process_flags(*c->sxs);
        }
    }
    delete fresh;
    return true;
}
static bool process_sxs_make()
{
    if (actctx *pd = __atomic_load_n(&process_default_ctx, __ATOMIC_ACQUIRE)) return ctx_sxs_make(pd);
    {
        tt::SysvScopedRdLock rl(sxs_lock);
        if (process_sxs_ready()) return true;
    }
    sxs_set fresh;
    fresh.generation = __atomic_load_n(&sxs_generation, __ATOMIC_ACQUIRE);
    size_t len = 0;
    const char *xml = default_manifest(&len);
    std::string mwin;
    if (xml && tt_main_module && tt_main_module->unix_path) {
        size_t mlen = 0;
        char *emb = module_manifest((HMODULE)tt_main_module->base, (LPCWSTR)(uintptr_t)1, &mlen);
        const std::string ext = emb ? "" : external_manifest(tt_main_module->unix_path);
        free(emb);
        mwin = unix_to_win_str(ext.empty() ? tt_main_module->unix_path : ext);
    }
    resolve_set(fresh, xml, len, tt_main_module ? dir_of(tt_main_module->unix_path) : "", mwin);
    tt::SysvScopedWrLock wl(sxs_lock);
    if (process_sxs_ready() || __atomic_load_n(&process_default_ctx, __ATOMIC_ACQUIRE)) return true;
    put_set(process_set, std::move(fresh));
    process_flags(process_set);
    return true;
}
static void module_sxs_make(const tt_module *m)
{
    sxs_set fresh;
    fresh.generation = __atomic_load_n(&sxs_generation, __ATOMIC_ACQUIRE);
    size_t len = 0;
    char *xml = module_manifest((HMODULE)m->base, (LPCWSTR)(uintptr_t)2, &len);
    resolve_set(fresh, xml, len, dir_of(m->unix_path));
    free(xml);
    tt::SysvScopedWrLock wl(sxs_lock);
    module_set &ms = module_sets()[m->base];
    ms.path = m->unix_path;
    put_set(ms.set, std::move(fresh));
}
template <class F> static bool with_sxs_sets(actctx *c, bool want_proc, F &&fn)
{
    want_proc = want_proc && tt_main_module;
    for (;;) {
        {
            tt::SysvScopedRdLock rl(sxs_lock);
            if ((!c || ctx_sxs_ready(c)) && (!want_proc || process_sxs_ready()))
                return fn(c ? &ctx_sxs_rd(c) : nullptr, want_proc ? &process_sxs_rd() : nullptr);
        }
        if (c && !ctx_sxs_make(c)) return false;
        if (want_proc && !process_sxs_make()) return false;
    }
}

/* The loader, before its ordinary search: the file an activation context redirects `name` (a bare
 * DLL name) to. Looked up in the importing module's own manifest (a DLL's resource 2), the calling
 * thread's active context, then the program's. Called with the loader lock held. */
extern "C" char *tt_sxs_dll_path(tt_module *importer, const char *name, bool *missing)   /* free it; NULL: not redirected */
/* missing: set, and the path is where the file would be, when the active context's own manifest names it and no manifest's file is there: a loaded
 * module of that name from elsewhere is not it (sweep442 res). NULL: not redirected then */
{
    const bool want_imp = importer && importer != tt_main_module && !importer->builtin && importer->unix_path;
    actctx *c = act_depth ? act_stack[act_depth - 1].ctx : nullptr;
    if (!c && !__atomic_load_n(&process_default_ctx, __ATOMIC_ACQUIRE) && eos_pre_named()) {
        bool need_proc = tt_main_module && eos_pre_manifest().needs_xml;
        bool need_imp = false;
        if (want_imp) {
            size_t ilen = 0;
            char *ixml = module_manifest((HMODULE)importer->base, (LPCWSTR)(uintptr_t)2, &ilen);
            need_imp = manifest_needs_sxs_xml(ixml, ilen);
            free(ixml);
        }
        if (!need_proc && !need_imp) return NULL;
    }
    if (!want_imp) {
        const uint64_t tag = names_tag(__atomic_load_n(&sxs_generation, __ATOMIC_ACQUIRE));
        const uint64_t p = __atomic_load_n(&sxs_proc_names, __ATOMIC_ACQUIRE) ^ tag, a = c ? __atomic_load_n(&c->names, __ATOMIC_ACQUIRE) ^ tag : 0;
        if (!((p | a) >> 48) && (!(p | a) || !((p | a) & name_bit(name)))) return NULL;
    }
    std::string lname = lower(name);
    if (lname.find('.') == std::string::npos) lname += ".dll";
    std::string path, gone;
    std::vector<std::string> dirs;   /* of the importer's manifest first, then of the active context, then of the program */
    for (;;) {
        bool imp_ready = true;
        {
            tt::SysvScopedRdLock rl(sxs_lock);
            const sxs_set *imp_set = nullptr;
            if (want_imp) {
                auto it = module_sets().find(importer->base);
                imp_ready = it != module_sets().end() && set_ready(it->second.set) && it->second.path == importer->unix_path;
                if (imp_ready) imp_set = &it->second.set;
            }
            if (imp_ready && (!c || ctx_sxs_ready(c)) && (!tt_main_module || process_sxs_ready())) {
                if (imp_set) set_dirs(*imp_set, lname, dirs);
                if (c) {
                    const sxs_set &set = ctx_sxs_rd(c);
                    set_dirs(set, lname, dirs);
                    if (missing && !set.own_dir.empty() && std::find(set.own_files.begin(), set.own_files.end(), lname) != set.own_files.end()) gone = set.own_dir;
                }
                if (tt_main_module) set_dirs(process_sxs_rd(), lname, dirs);
                break;
            }
        }
        if (!imp_ready) module_sxs_make(importer);
        if (c && !ctx_sxs_make(c)) return NULL;
        if (tt_main_module && !process_sxs_make()) return NULL;
    }
    const bool found = find_in_dirs(dirs, lname, &path);
    if (found) TT_TRACE("sxs: %s -> %s\n", name, path.c_str());
    else if (!gone.empty()) {
        char *real = realpath(gone.c_str(), nullptr);   /* (as tt_module.unix_path) */
        path = std::string(real ? real : gone.c_str()) + "/" + lname;
        free(real);
        *missing = true;
    }
    return found || !gone.empty() ? strdup(path.c_str()) : NULL;
}
extern "C" bool tt_sxs_find_dll(tt_module *importer, const char *name, char *out, size_t outsz, bool *missing)
{
    char *path = tt_sxs_dll_path(importer, name, missing);
    if (path) snprintf(out, outsz, "%s", path);
    free(path);
    return path != NULL;
}
extern "C" void tt_sxs_module_unloaded(const void *base)
{
    if (!base) return;
    tt::SysvScopedWrLock wl(sxs_lock);
    module_sets().erase(base);
}
/* the loader's import scan (src/loader.cpp, redist_scan) for a DLL file not mapped yet: `xml` is its manifest (resource 2),
 * `unix_path` the file; what tt_sxs_find_dll would find through that DLL's own manifest once it is loaded.
 * The scan asks for every import of a DLL in turn, so the last DLL's set is kept (bug: resolved again for every import). It
 * ends with another DLL or manifest text, and when a file or folder it was read from changed, whoever changed it.
 * A set of its own touches no shared caches or retired_sxs_records, so no sxs_lock is needed. */
extern "C" bool tt_sxs_find_dll_xml(const char *xml, size_t len, const char *unix_path, const char *name, char *out, size_t outsz)
{
    if (eos_pre_named() && !manifest_needs_sxs_xml(xml, len)) return false;
    std::string lname = lower(name);
    if (lname.find('.') == std::string::npos) lname += ".dll";
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    struct scan_set { std::string path, xml; tt::FileSources from; sxs_set set; };
    static scan_set *kept;
    std::string path;
    tt::SysvScopedLock l(lock);
    if (!kept || kept->path != unix_path || kept->xml.compare(0, std::string::npos, xml, len) || !kept->from.current()) {
        delete kept;
        kept = new (std::nothrow) scan_set{ unix_path, std::string(xml, len), {}, {} };
        if (!kept) return false;
        sxs_note = &kept->from;
        resolve_set(kept->set, xml, len, dir_of(unix_path));
        sxs_note = nullptr;
    }
    std::vector<std::string> dirs;
    set_dirs(kept->set, lname, dirs);
    bool found = find_in_dirs(dirs, lname, &path);
    if (found) snprintf(out, outsz, "%s", path.c_str());
    return found;
}
/* assemblies were installed (src/redist.cpp): everything resolves again at its next use */
extern "C" void tt_sxs_flush(void)
{
    tt::SysvScopedWrLock wl(sxs_lock);
    module_sets().clear();
    __atomic_add_fetch(&sxs_generation, 1, __ATOMIC_ACQ_REL);
    __atomic_store_n(&sxs_proc_has_classes, -1, __ATOMIC_RELEASE);
    __atomic_store_n(&sxs_proc_has_activatables, -1, __ATOMIC_RELEASE);
}

/* the first match in the calling thread's context, then in the program's manifest (read-first under sxs_lock). owner: the context */
template <class F> static bool sxs_search_locked(F match, actctx **owner = nullptr)
{
    actctx *c = act_depth ? act_stack[act_depth - 1].ctx : nullptr;
    return with_sxs_sets(c, true, [&](const sxs_set *cs, const sxs_set *ps) {
        if (cs && match(*cs)) { if (owner) *owner = c; return true; }
        return ps && match(*ps);
    });
}
static const sxs_class *find_class(const sxs_set &set, const GUID &clsid)
{
    for (const sxs_class &c : set.classes) if (c.clsid == clsid || c.alias == clsid) return &c;
    return nullptr;
}
static const sxs_proxy *find_proxy(const sxs_set &set, const GUID &iid)
{
    for (const sxs_proxy &p : set.proxies) if (p.iid == iid) return &p;
    return nullptr;
}
static const sxs_surrogate *find_surrogate(const sxs_set &set, const GUID &clsid)
{
    for (const sxs_surrogate &s : set.surrogates) if (s.clsid == clsid) return &s;
    return nullptr;
}
static const sxs_typelib *find_typelib(const sxs_set &set, const GUID &tlbid)
{
    for (const sxs_typelib &tl : set.typelibs) if (tl.tlbid == tlbid) return &tl;
    return nullptr;
}
bool tt_sxs_com_class(const GUID &clsid, tt_sxs_class *out)
{
    if (!act_depth && __atomic_load_n(&sxs_proc_has_classes, __ATOMIC_ACQUIRE) == 0)
        return false;
    bool ok = sxs_search_locked([&](const sxs_set &set) { const sxs_class *c = find_class(set, clsid); if (c) *out = c->info; return c != nullptr; });
    if (ok && !out->file.empty() && out->file[0] == '/') {
        std::string w = tt_host_to_dos_path(out->file);
        if (!w.empty()) out->file = std::move(w);
    }
    return ok;
}
bool tt_sxs_com_progid(const char *progid, GUID *clsid)
{
    return sxs_search_locked([&](const sxs_set &set) {
        for (const sxs_class &c : set.classes)
            for (const std::string &p : c.progids) if (!strcasecmp(p.c_str(), progid)) { *clsid = c.alias; return true; }
        return false;
    });
}
bool tt_sxs_com_proxy(const GUID &iid, GUID *proxy)
{
    return sxs_search_locked([&](const sxs_set &set) { const sxs_proxy *p = find_proxy(set, iid); if (p) *proxy = p->proxy; return p != nullptr; });
}
bool tt_sxs_winrt_class(const char *class_name, tt_sxs_activatable *out)
{
    if (!class_name || !*class_name || !out) return false;
    if (!act_depth && __atomic_load_n(&sxs_proc_has_activatables, __ATOMIC_ACQUIRE) == 0)
        return false;
    std::string low = lower(class_name);
    bool ok = sxs_search_locked([&](const sxs_set &set) {
        for (const sxs_activatable &ac : set.activatables) {
            if (ac.low == low) {
                out->file = ac.file;
                out->threading_model = ac.threading_model;
                return true;
            }
        }
        return false;
    });
    if (ok && !out->file.empty() && out->file[0] == '/') {
        std::string w = tt_host_to_dos_path(out->file);
        if (!w.empty()) out->file = std::move(w);
    }
    return ok;
}

typedef struct { ULONG cbSize; DWORD dwFlags; LPCWSTR lpSource; USHORT wProcessorArchitecture; WORD wLangId; LPCWSTR lpAssemblyDirectory;
                 LPCWSTR lpResourceName; LPCWSTR lpApplicationName; HMODULE hModule; } ACTCTXW_;
typedef struct { ULONG cbSize; DWORD dwFlags; LPCSTR lpSource; USHORT wProcessorArchitecture; WORD wLangId; LPCSTR lpAssemblyDirectory;
                 LPCSTR lpResourceName; LPCSTR lpApplicationName; HMODULE hModule; } ACTCTXA_;

/* the full path, however long (bug: from 1024 characters on a relative one stayed relative, the name of a module was cut); as it is when that fails */
static std::u16string full_path(const WCHAR *path)
{
    if (path && path[0] == '\\' && path[1] == '\\' && path[2] == '?' && path[3] == '\\')
        return std::u16string((const char16_t *)path, tt_wcslen(path));
    typedef DWORD (WINAPI *gfpn_t)(LPCWSTR, DWORD, LPWSTR, LPWSTR *);
    const gfpn_t gfpn = (gfpn_t)ACTCTX_BUILTIN("kernel32", "GetFullPathNameW");
    std::u16string r;
    DWORD n = MAX_PATH;
    while (gfpn && n && n >= r.size()) { r.resize(n + 1); n = gfpn(path, (DWORD)r.size(), (WCHAR *)r.data(), nullptr); }
    if (n && gfpn) r.resize(n); else r.assign((const char16_t *)path, tt_wcslen(path));
    return r;
}
static std::u16string module_path(HMODULE mod)
{
    typedef DWORD (WINAPI *gmfn_t)(HMODULE, LPWSTR, DWORD);
    const gmfn_t gmfn = (gmfn_t)ACTCTX_BUILTIN("kernel32", "GetModuleFileNameW");
    std::u16string r;
    DWORD n = 0;
    while (gmfn && n == r.size()) {
        size_t next = r.empty() ? 1024u : r.size() * 2u;
        if (next <= r.size() || next > (size_t)UINT32_MAX || !tt::try_str_reserve(r, next)) break;
        r.resize(next);
        n = gmfn(mod, (WCHAR *)r.data(), (DWORD)r.size());
    }
    r.resize(n);
    return r;
}
static HANDLE create(const WCHAR *source, bool from_module, HMODULE mod, LPCWSTR resname, const WCHAR *asm_dir, bool set_proc_default)
{
    if (set_proc_default) {
        size_t dlen = 0;
        if (__atomic_load_n(&process_default_ctx, __ATOMIC_ACQUIRE) || default_manifest(&dlen)) {
            tt_set_last_error(ERROR_SXS_PROCESS_DEFAULT_ALREADY_SET);
            return INVALID_HANDLE_VALUE;
        }
    }
    std::u16string path;
    if (from_module || !source) {
        if (from_module && mod && !((uintptr_t)mod & 3) && !tt::locate_module_by_addr(mod).found) {
            tt_set_last_error(ERROR_MOD_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
        path = module_path(from_module ? mod : nullptr);
    } else {
        if (!source[0]) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
        std::u16string joined_src;
        if (asm_dir && asm_dir[0]) {
            bool is_abs = (source[0] == '\\' || source[0] == '/') ||
                          (source[0] && source[1] == ':');
            if (!is_abs) {
                tt::U8 adu(asm_dir);
                if (!adu.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
                char *adp = tt_win_to_unix(adu.c_str());
                struct stat adst;
                bool ad_ok = adp && !stat(adp, &adst) && S_ISDIR(adst.st_mode);
                free(adp);
                if (!ad_ok) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
                joined_src.assign((const char16_t *)asm_dir, tt_wcslen(asm_dir));
                if (!joined_src.empty() && joined_src.back() != '\\' && joined_src.back() != '/')
                    joined_src.push_back('\\');
                joined_src.append((const char16_t *)source, tt_wcslen(source));
                source = (const WCHAR *)joined_src.c_str();
            }
        }
        tt::U8 u(source);
        if (!u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
        char *p = tt_win_to_unix(u.c_str());
        struct stat st;
        bool ok = p && !stat(p, &st);
        free(p);
        if (!ok) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
        path = full_path(source);
    }
    actctx *c = ctx_new();
    auto fail = [&](DWORD err) { if (c) ctx_free(c); tt_set_last_error(err); return INVALID_HANDLE_VALUE; };
    auto copy = [](const std::u16string &from) {
        WCHAR *to = (WCHAR *)malloc((from.size() + 1) * sizeof(WCHAR));
        return to ? (WCHAR *)memcpy(to, from.c_str(), (from.size() + 1) * sizeof(WCHAR)) : nullptr;
    };
    if (!c || !(c->source = copy(path))) return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (asm_dir && asm_dir[0] && !(c->asm_dir = copy(full_path(asm_dir)))) return fail(ERROR_NOT_ENOUGH_MEMORY);
    DWORD why = 0;
    if (from_module) c->manifest = module_manifest(mod, resname ? resname : (LPCWSTR)(uintptr_t)1, &c->manifest_len, &why);
    else c->manifest = file_manifest(c->source, resname, &c->manifest_len, &why);
    if (!c->manifest) {
        if (!resname && why == 1814 /* ERROR_RESOURCE_NAME_NOT_FOUND */) why = 1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */;
        return fail(why ? why : (from_module ? 1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */ : 14001 /* ERROR_SXS_CANT_GEN_ACTCTX */));
    }
    {   /* malformed or schema-invalid manifest: no context */
        xmlDocPtr d = parse_manifest(c->manifest, &c->manifest_len);
        const bool ok = d && validate_manifest_doc(d);
        const xmlNode *first = ok ? xmlDocGetRootElement(d)->children : nullptr;
        while (first && first->type != XML_ELEMENT_NODE) first = first->next;
        c->no_inherit = first && asm_ns(first) && !strcmp((const char *)first->name, "noInherit");   /* (documented: it is the first one) */
        if (d) xmlFreeDoc(d);
        if (!ok) return fail(14001 /* ERROR_SXS_CANT_GEN_ACTCTX */);
    }
    if (!ctx_sxs_make(c)) return fail(ERROR_NOT_ENOUGH_MEMORY);   /* now, while the manifests it needs are still on the disk (Windows reads them in CreateActCtx) */
    if (c->sxs->dep_failed) return fail(14001 /* ERROR_SXS_CANT_GEN_ACTCTX */);
    if (set_proc_default) {   /* (its handle is never given to the program) */
        if (!ctx_publish(c, 0)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        {   /* under sxs_lock: its readers see the old or the new one */
            tt::SysvScopedWrLock wl(sxs_lock);
            actctx *expected = nullptr;
            if (__atomic_compare_exchange_n(&process_default_ctx, &expected, c, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) process_flags(*c->sxs);
            else set_proc_default = false;
        }
        if (!set_proc_default) ctx_release(c);
        tt_set_last_error(set_proc_default ? 0 : ERROR_SXS_PROCESS_DEFAULT_ALREADY_SET);
        return set_proc_default ? nullptr : INVALID_HANDLE_VALUE;   /* Win11: CreateActCtx(ACTCTX_FLAG_SET_PROCESS_DEFAULT) returns NULL on success */
    }
    if (!ctx_publish(c)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    tt_set_last_error(0);
    return (HANDLE)c;
}
/* loader.cpp: true when the main program has an embedded (res 1) or external (<exe>.manifest) manifest (ACX-12) */
bool tt_main_has_manifest(void)
{
    if (__atomic_load_n(&process_default_ctx, __ATOMIC_ACQUIRE)) return true;
    if (eos_pre_named() && tt_main_module) return eos_pre_manifest().has_manifest;
    size_t len = 0;
    return default_manifest(&len) != nullptr;
}
/* loader.cpp: a DLL's own context, from its manifest resource 2; NULL: it has none, or Windows would not make one of it */
void *tt_actctx_of_dll(HMODULE dll)
{
    size_t len = 0;
    char *xml = module_manifest(dll, (LPCWSTR)(uintptr_t)2, &len);
    if (!xml) return nullptr;
    free(xml);
    const DWORD err = tt_get_last_error();
    HANDLE h = create(nullptr, true, dll, (LPCWSTR)(uintptr_t)2, nullptr, false);
    tt_set_last_error(err);
    return h == INVALID_HANDLE_VALUE ? nullptr : h;
}
template <class T> static size_t actctx_min_size(DWORD flags)
{
    size_t req = offsetof(T, lpSource) + sizeof(((T *)nullptr)->lpSource);
    auto need = [&](size_t v) { if (v > req) req = v; };
    if (flags & 0x01 /* PROCESSOR_ARCHITECTURE_VALID */) need(offsetof(T, wProcessorArchitecture) + sizeof(USHORT));
    if (flags & 0x02 /* LANGID_VALID */)                 need(offsetof(T, wLangId) + sizeof(WORD));
    if (flags & 0x04 /* ASSEMBLY_DIRECTORY_VALID */)     need(offsetof(T, lpAssemblyDirectory) + sizeof(void *));
    if (flags & 0x08 /* RESOURCE_NAME_VALID */)          need(offsetof(T, lpResourceName) + sizeof(void *));
    if (flags & 0x20 /* APPLICATION_NAME_VALID */)       need(offsetof(T, lpApplicationName) + sizeof(void *));
    if (flags & 0x80 /* HMODULE_VALID */)                need(sizeof(T));
    return req;
}
static bool snap_guest_wstr(LPCWSTR p, std::u16string &out, bool *oom = nullptr)
{
    return tt_peek_guest_wstr(p, out, false, oom);
}
static bool snap_guest_cstr(LPCSTR p, std::string &out, bool *oom = nullptr)
{
    return tt_peek_guest_astr(p, out, false, oom);
}
static WINAPI HANDLE tt_CreateActCtxW(const ACTCTXW_ *a)
{
    if (!a) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (!tt_mem_readable(a, sizeof(ULONG))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    ULONG cb = 0;
    if (!tt_peek_copy(&cb, a, sizeof cb)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    if (cb < offsetof(ACTCTXW_, lpSource) + sizeof(a->lpSource)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    size_t probe_sz = cb < sizeof(ACTCTXW_) ? cb : sizeof(ACTCTXW_);
    if (!tt_mem_readable(a, probe_sz)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    ACTCTXW_ snap = {};
    if (!tt_peek_copy(&snap, a, probe_sz)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    snap.cbSize = cb;
    if ((snap.dwFlags & ~0xFFu /* ACTCTX_FLAGS_ALL */) || cb < actctx_min_size<ACTCTXW_>(snap.dwFlags)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    bool mod = cb >= sizeof(ACTCTXW_) && (snap.dwFlags & ACTCTX_FLAG_HMODULE_VALID);
    if (!snap.lpSource && !mod) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    std::u16string src_s, adir_s, res_s;
    bool oom = false;
    if (snap.lpSource && !snap_guest_wstr(snap.lpSource, src_s, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    LPCWSTR adir = (snap.dwFlags & ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID) && cb >= offsetof(ACTCTXW_, lpAssemblyDirectory) + sizeof(snap.lpAssemblyDirectory) ? snap.lpAssemblyDirectory : nullptr;
    if (adir && !snap_guest_wstr(adir, adir_s, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    LPCWSTR res = (snap.dwFlags & ACTCTX_FLAG_RESOURCE_NAME_VALID) && cb >= offsetof(ACTCTXW_, lpResourceName) + sizeof(snap.lpResourceName) ? snap.lpResourceName : nullptr;
    if ((snap.dwFlags & ACTCTX_FLAG_RESOURCE_NAME_VALID) && !res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    bool res_is_str = res && ((uintptr_t)res >> 16);
    if (res_is_str && !snap_guest_wstr(res, res_s, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    return create(snap.lpSource ? (LPCWSTR)src_s.c_str() : nullptr, mod, mod ? snap.hModule : nullptr,
                  res_is_str ? (LPCWSTR)res_s.c_str() : res,
                  adir ? (LPCWSTR)adir_s.c_str() : nullptr,
                  (snap.dwFlags & ACTCTX_FLAG_SET_PROCESS_DEFAULT) != 0);
}
static WINAPI HANDLE tt_CreateActCtxA(const ACTCTXA_ *a)
{
    if (!a) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (!tt_mem_readable(a, sizeof(ULONG))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    ULONG cb = 0;
    if (!tt_peek_copy(&cb, a, sizeof cb)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    if (cb < offsetof(ACTCTXA_, lpSource) + sizeof(a->lpSource)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    size_t probe_sz = cb < sizeof(ACTCTXA_) ? cb : sizeof(ACTCTXA_);
    if (!tt_mem_readable(a, probe_sz)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    ACTCTXA_ snap = {};
    if (!tt_peek_copy(&snap, a, probe_sz)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    snap.cbSize = cb;
    if ((snap.dwFlags & ~0xFFu /* ACTCTX_FLAGS_ALL */) || cb < actctx_min_size<ACTCTXA_>(snap.dwFlags)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    bool mod = cb >= sizeof(ACTCTXA_) && (snap.dwFlags & ACTCTX_FLAG_HMODULE_VALID);
    if (!snap.lpSource && !mod) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    std::string src_s, adir_s, res_s;
    bool oom = false;
    if (snap.lpSource && !snap_guest_cstr(snap.lpSource, src_s, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    LPCSTR adira = (snap.dwFlags & ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID) && cb >= offsetof(ACTCTXA_, lpAssemblyDirectory) + sizeof(snap.lpAssemblyDirectory) ? snap.lpAssemblyDirectory : nullptr;
    if (adira && !snap_guest_cstr(adira, adir_s, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    LPCSTR resa = (snap.dwFlags & ACTCTX_FLAG_RESOURCE_NAME_VALID) && cb >= offsetof(ACTCTXA_, lpResourceName) + sizeof(snap.lpResourceName) ? snap.lpResourceName : nullptr;
    if ((snap.dwFlags & ACTCTX_FLAG_RESOURCE_NAME_VALID) && !resa) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    bool res_is_str = resa && ((uintptr_t)resa >> 16);
    if (res_is_str && !snap_guest_cstr(resa, res_s, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    WCHAR *src = snap.lpSource ? tt_acp2w(src_s.c_str(), -1) : nullptr;
    WCHAR *adir = adira ? tt_acp2w(adir_s.c_str(), -1) : nullptr;
    WCHAR *res = res_is_str ? tt_acp2w(res_s.c_str(), -1) : (WCHAR *)resa;
    if ((snap.lpSource && !src) || (adira && !adir) || (res_is_str && !res)) {
        if (res_is_str) free(res);
        free(adir);
        free(src);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE h = create(src, mod, mod ? snap.hModule : nullptr, res, adir, (snap.dwFlags & ACTCTX_FLAG_SET_PROCESS_DEFAULT) != 0);
    if (res_is_str) free(res);
    free(adir);
    free(src);
    return h;
}
static WINAPI void tt_AddRefActCtx(HANDLE h) { ctx_give(ctx_ref(h)); }
static WINAPI void tt_ReleaseActCtx(HANDLE h) { ctx_release_handle(h); }
void tt_actctx_release(void *h) { ctx_release_handle((HANDLE)h); }   /* loader_api.cpp: tt_actctx_of_dll's */
static WINAPI BOOL tt_ZombifyActCtx(HANDLE h)
{
    actctx *c = ctx_ref(h);
    if (!c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    c->zombie = true;
    ctx_release(c);
    return TRUE;
}
[[gnu::noinline, gnu::cold]] static WINAPI void act_pop_top_cold(void)
{
    act_state &s = act();
    if (s.depth > 0) { s.depth--; ctx_release(s.stack[s.depth].ctx); act_publish(); }
}
static WINAPI BOOL tt_ActivateActCtx(HANDLE h, ULONG_PTR *cookie)
{
    if (__builtin_expect(!cookie, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (__builtin_expect(!tt_poke<false>(cookie, (ULONG_PTR)0), 0)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    actctx *c = ctx_ref_last(h);   /* NULL activates the process default (no context); the frame's reference */
    if (__builtin_expect(!c && h != nullptr, 0)) c = act_last = ctx_ref(h);
    if (__builtin_expect(h && !c, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* a caller that ignores the FALSE and deactivates its cookie finds 0 there (a no-op), not stack garbage */
    ULONG_PTR k = act_push(c);
    if (__builtin_expect(!k, 0)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (__builtin_expect(!tt_poke<false>(cookie, k), 0)) {
        act_pop_top_cold();
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static WINAPI BOOL tt_DeactivateActCtx(DWORD flags, ULONG_PTR cookie)
{
    if (flags & ~1u /* DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!cookie) return TRUE;
    if (__builtin_expect((cookie - act_cookie_prefix) - 1u >= ACT_COOKIE_SEQ_MASK, 0)) {
        tt_RaiseException(0xC000000D /* STATUS_INVALID_PARAMETER */, EXCEPTION_NONCONTINUABLE, 0, nullptr);
        return FALSE;
    }
    if (act_depth == 0) return TRUE; /* Win11 26100 (S126-WO-03): empty stack returns TRUE, LastError untouched */
    int i = act_depth - 1;
    while (i >= 0 && act_stack[i].cookie != cookie) i--;
    /* Win11 26100 raises STATUS_INVALID_PARAMETER for untagged cookies, STATUS_SXS_INVALID_DEACTIVATION for valid-format
     * cookies not on the stack, and STATUS_SXS_EARLY_DEACTIVATION below the top (continuable when forced, non-continuable else). */
    if (i < 0) { tt_RaiseException(0xC0150010 /* STATUS_SXS_INVALID_DEACTIVATION */, EXCEPTION_NONCONTINUABLE, 0, nullptr); return FALSE; }
    if (i != act_depth - 1) {
        tt_RaiseException(0xC015000F /* STATUS_SXS_EARLY_DEACTIVATION */, (flags & 1) ? 0 : EXCEPTION_NONCONTINUABLE, 0, nullptr);
        if (!(flags & 1)) return FALSE;
    }
    while (act_depth > i) { act_depth--; ctx_release(act_stack[act_depth].ctx); }
    act_publish();
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetCurrentActCtx(HANDLE *h)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(h, sizeof *h, &pst)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    HANDLE cur = nullptr;
    ACTCTX_STACK_ *stk = *(ACTCTX_STACK_ *volatile *)(tt_teb() + (TT_64 ? 0x2c8 : 0x1a8));
    RTL_ACTCTX_FRAME_ *fr = nullptr;
    if (stk && tt_peek_copy(&fr, &stk->ActiveFrame, sizeof(fr)) && fr) {
        void *ctx_ptr = nullptr;
        if (tt_peek_copy(&ctx_ptr, &fr->ActivationContext, sizeof(ctx_ptr)))
            cur = (HANDLE)ctx_ptr;
    }
    if (cur) ctx_give(ctx_ref(cur));
    *h = cur;
    return TRUE;
}
/* classes: 1 ActivationContextBasicInformation, 2 ActivationContextDetailedInformation,
 * 3 AssemblyDetailedInformationInActivationContext, 4 FileInformationInAssemblyOfAssemblyInActivationContext,
 * 5 RunlevelInformationInActivationContext, 6 CompatibilityInformationInActivationContext */
struct ACTCTX_DETAILED_INFO_ {
    DWORD dwFlags;
    DWORD ulFormatVersion;
    DWORD ulAssemblyCount;
    DWORD ulRootManifestPathType;
    DWORD ulRootManifestPathChars;
    DWORD ulRootConfigurationPathType;
    DWORD ulRootConfigurationPathChars;
    DWORD ulAppDirPathType;
    DWORD ulAppDirPathChars;
    LPCWSTR lpRootManifestPath;
    LPCWSTR lpRootConfigurationPath;
    LPCWSTR lpAppDirPath;
};
struct alignas(8) ACTCTX_ASM_DETAILED_INFO_ {
    DWORD ulFlags;
    DWORD ulEncodedAssemblyIdentityLength;
    DWORD ulManifestPathType;
    DWORD ulManifestPathLength;
    uint64_t liManifestLastWriteTime;
    DWORD ulPolicyPathType;
    DWORD ulPolicyPathLength;
    uint64_t liPolicyLastWriteTime;
    DWORD ulMetadataSatelliteRosterIndex;
    DWORD ulManifestVersionMajor;
    DWORD ulManifestVersionMinor;
    DWORD ulPolicyVersionMajor;
    DWORD ulPolicyVersionMinor;
    DWORD ulAssemblyDirectoryNameLength;
    LPCWSTR lpAssemblyEncodedAssemblyIdentity;
    LPCWSTR lpAssemblyManifestPath;
    LPCWSTR lpAssemblyPolicyPath;
    LPCWSTR lpAssemblyDirectoryName;
    DWORD ulFileCount;
};
static_assert(sizeof(ACTCTX_DETAILED_INFO_) == (TT_64 ? 64 : 48), "ACTIVATION_CONTEXT_DETAILED_INFORMATION ABI");
static_assert(sizeof(ACTCTX_ASM_DETAILED_INFO_) == (TT_64 ? 104 : 88) &&
              offsetof(ACTCTX_ASM_DETAILED_INFO_, liManifestLastWriteTime) == 16 &&
              offsetof(ACTCTX_ASM_DETAILED_INFO_, liPolicyLastWriteTime) == 32 &&
              offsetof(ACTCTX_ASM_DETAILED_INFO_, lpAssemblyEncodedAssemblyIdentity) == 64 &&
              offsetof(ACTCTX_ASM_DETAILED_INFO_, ulFileCount) == (TT_64 ? 96 : 80),
              "ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION ABI");

struct COMPAT_ELEM_ {
    GUID Id;
    DWORD Type;
    DWORD pad;
    alignas(8) uint64_t MaxVersionTested;
};
struct COMPAT_INFO_HDR_ {
    DWORD ElementCount;
    DWORD pad;
};
static_assert(sizeof(COMPAT_ELEM_) == 32 && offsetof(COMPAT_ELEM_, MaxVersionTested) == 24, "COMPATIBILITY_CONTEXT_ELEMENT ABI");
static_assert(sizeof(COMPAT_INFO_HDR_) == 8, "ACTIVATION_CONTEXT_COMPATIBILITY_INFORMATION header ABI");

static bool parse_maxver_id(const std::string &s, uint64_t *out)
{
    unsigned p[4] = { 0, 0, 0, 0 };
    int idx = 0;
    size_t i = 0;
    if (s.empty()) return false;
    while (i < s.size()) {
        if (idx >= 4) return false;
        size_t start = i;
        unsigned v = 0;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
            v = v * 10u + (unsigned)(s[i] - '0');
            if (v > 65535u) return false;
            i++;
        }
        if (i == start) return false;
        p[idx++] = v;
        if (i < s.size()) {
            if (s[i] != '.') return false;
            i++;
            if (i == s.size()) return false;
        }
    }
    if (idx < 2) return false;
    *out = ((uint64_t)p[0] << 48) | ((uint64_t)p[1] << 32) | ((uint64_t)p[2] << 16) | (uint64_t)p[3];
    return true;
}

/* an element of <compatibility> has its namespace: one in asm.v1 does not count (recorded: run21 q1440.manifest) */
static bool compat_ns(const xmlNode *n) { return !n->ns || ns_is(n, "urn:schemas-microsoft-com:compatibility.v1"); }
/* unread: it is not well-formed */
static std::vector<COMPAT_ELEM_> manifest_compat_elems(const char *xml, size_t len, bool *unread = nullptr)
{
    std::vector<COMPAT_ELEM_> out;
    if (!xml || !len || len > INT32_MAX) return out;
    xmlDocPtr d = xmlReadMemory(xml, (int)len, nullptr, nullptr, XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
    if (!d) { if (unread) *unread = xml[0] != 0; return out; }   /* (a zero: an empty resource) */
    xmlNode *root = xmlDocGetRootElement(d);
    for (xmlNode *c = root ? root->children : nullptr; c; c = c->next) {
        if (c->type != XML_ELEMENT_NODE || strcmp((const char *)c->name, "compatibility") || !compat_ns(c)) continue;
        for (xmlNode *app = c->children; app; app = app->next) {
            if (app->type != XML_ELEMENT_NODE || strcmp((const char *)app->name, "application") || !compat_ns(app)) continue;
            for (xmlNode *e = app->children; e; e = e->next) {
                if (e->type != XML_ELEMENT_NODE || !compat_ns(e)) continue;
                if (!strcmp((const char *)e->name, "supportedOS")) {
                    GUID g = {};
                    if (guid_of(attr(e, "Id"), &g)) {
                        COMPAT_ELEM_ el = {};
                        el.Id = g;
                        el.Type = 1 /* ACTCTX_COMPATIBILITY_ELEMENT_TYPE_OS */;
                        if (!tt::try_vec_grow(out, out.size() + 1)) goto compat_done;
                        out.push_back(el);
                    }
                } else if (!strcmp((const char *)e->name, "maxversiontested")) {
                    uint64_t v = 0;
                    if (parse_maxver_id(attr(e, "Id"), &v)) {
                        COMPAT_ELEM_ el = {};
                        el.Type = 3 /* ACTCTX_COMPATIBILITY_ELEMENT_TYPE_MAXVERSIONTESTED */;
                        el.MaxVersionTested = v;
                        if (!tt::try_vec_grow(out, out.size() + 1)) goto compat_done;
                        out.push_back(el);
                    }
                }
            }
        }
    }
compat_done:
    xmlFreeDoc(d);
    return out;
}

tt_version3 tt_told_version;
/* The version the program is told (recorded: q1440vers, run21): the highest one its manifest names, older ones and unknown ones
 * are 6.2.9200; without any name the higher of the PE header's OS and subsystem version counts the same way. Subsystem 10.0 is
 * 10.0 whatever the manifest names. The PEB keeps the real version.
 * Windows does not start a program whose manifest is not well-formed; Titania does, and tells it the real one. */
void tt_actctx_apply_exe_os_version(WORD os_major, WORD os_minor, WORD sub_major, WORD sub_minor)
{
    if (!tt_peb) return;
    /* the program's context is complete before its first code, as on Windows; not on its stack, at the first GetModuleHandle */
    with_sxs_sets(nullptr, true, [](const sxs_set *, const sxs_set *) { return true; });
    size_t len = 0;
    const char *xml = default_manifest(&len);
    static const GUID g_win81 = { 0x1f676c76u, 0x80e1, 0x4239, { 0x95, 0xbb, 0x83, 0xd0, 0xf6, 0xd0, 0xda, 0x78 } };
    static const GUID g_win10 = { 0x8e0f7a12u, 0xbfb3, 0x4fe8, { 0xb9, 0xa5, 0x48, 0xfd, 0x50, 0xa1, 0x5a, 0x9a } };
    bool any_os = false, has_81 = false, has_10 = false, unread = false;
    for (const COMPAT_ELEM_ &e : manifest_compat_elems(xml, len, &unread)) {
        if (e.Type != 1) continue;
        any_os = true;
        if (!memcmp(&e.Id, &g_win10, sizeof(GUID))) has_10 = true;
        else if (!memcmp(&e.Id, &g_win81, sizeof(GUID))) has_81 = true;
    }
    if (!any_os) {
        const uint32_t pe = std::max((uint32_t)os_major << 16 | os_minor, (uint32_t)sub_major << 16 | sub_minor);
        has_10 = pe >= 10u << 16;
        has_81 = pe >= (6u << 16 | 3);
    }
    if (sub_major >= 10) has_10 = true;
    if (has_10 || (unread && !any_os)) return;
    tt_told_version = has_81 ? tt_version3{ 6, 3, 9600 } : tt_version3{ 6, 2, 9200 };
    extern void tt_crt_told_version(unsigned major, unsigned minor, unsigned build);   /* msvcrt.cpp */
    tt_crt_told_version(tt_told_version.major, tt_told_version.minor, tt_told_version.build);
}

static WINAPI BOOL tt_QueryActCtxW(DWORD flags, HANDLE h, void *sub, ULONG cls, void *buf, SIZE_T size, SIZE_T *written)
{
    if (written && !tt_mem_writable(written, sizeof(*written))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (written) *written = 0;
    /* 0x1 is ntdll's USE_ACTIVE flag, 0x2 is ntdll's HMODULE flag (RtlQueryInformationActivationContext comes here too) */
    const DWORD use_active = flags & (QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX | 1u);
    const DWORD is_hmod    = flags & (QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE | 2u);
    const DWORD is_addr    = flags & QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS;
    DWORD src_flags = (use_active ? QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX : 0u) |
                      (is_hmod    ? QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE : 0u) |
                      is_addr;
    if ((src_flags & (src_flags - 1)) != 0 || (use_active && h) || cls == 0 || cls > 6 || ((cls == 3 || cls == 4) && !sub) ||
        (is_hmod && !h) || ((flags & QUERY_ACTCTX_FLAG_NO_ADDREF) && (cls == 2 || cls == 3 || cls == 4))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    HMODULE mod_target = nullptr;
    if (is_hmod) {
        auto loc = tt::locate_module_by_addr(h);
        if (!loc.found || loc.base != h) { tt_set_last_error(ERROR_MOD_NOT_FOUND); return FALSE; }
        mod_target = (HMODULE)loc.base;
    } else if (is_addr) {
        auto loc = tt::locate_module_by_addr(h);
        if (!loc.found) { tt_set_last_error(ERROR_MOD_NOT_FOUND); return FALSE; }
        mod_target = (HMODULE)loc.base;
    }
    /* the fixed-size classes check the buffer before the handle, as Windows */
    if ((cls == 1 || cls == 5) && (!buf || size < (cls == 1 ? 2 * sizeof(void *) : 3 * sizeof(DWORD)))) {
        if (written) *written = cls == 1 ? 2 * sizeof(void *) : 3 * sizeof(DWORD);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    actctx *c = nullptr;   /* a reference of ours, handed to the caller by class 1 */
    if (use_active) {
        c = act_depth ? act_stack[act_depth - 1].ctx : nullptr;
        if (c) __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);   /* the frame holds one: safe */
    } else if (is_hmod || is_addr) {
        /* ACX-2 (Win11 26100 RUN26 IS 3): only a non-builtin DLL with manifest resource 2 has a context */
        bool need_lazy = false;
        tt::with_module_by_addr(mod_target, [&](tt_module *m) {
            if (!m || m->base != (uint8_t *)mod_target || m == tt_main_module || m->builtin || m->unloading || !m->ldr) return;
            void *ep = __atomic_load_n(&m->ldr->EntryPointActivationContext, __ATOMIC_ACQUIRE);
            if (ep) c = ctx_ref((HANDLE)ep);
            else need_lazy = true;
        });
        if (!c && need_lazy) {
            if (void *fresh = tt_actctx_of_dll(mod_target)) {
                bool installed = false;
                tt::with_module_by_addr(mod_target, [&](tt_module *m) {
                    if (!m || m->base != (uint8_t *)mod_target || m == tt_main_module || m->builtin || m->unloading || !m->ldr) return;
                    void *expected = nullptr;
                    if (__atomic_compare_exchange_n(&m->ldr->EntryPointActivationContext, &expected, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                        c = ctx_ref((HANDLE)fresh);
                        installed = true;
                    } else if (expected) {
                        c = ctx_ref((HANDLE)expected);
                    }
                });
                if (!installed) tt_actctx_release(fresh);
            }
        }
    } else {
        c = ctx_ref(h);
        if (h && h != INVALID_HANDLE_VALUE && !c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    auto to_u16 = [](const std::string &s) -> std::vector<WCHAR> {
        if (s.empty()) return {};
        WCHAR *w = tt_u2w(s.c_str(), -1);
        if (!w) return {};
        size_t n = tt_wcslen(w);
        std::vector<WCHAR> v(w, w + n + 1);
        free(w);
        return v;
    };
    const bool allow_proc = !c && !(is_hmod || is_addr) && h != INVALID_HANDLE_VALUE;
    if (cls == 2) {
        std::string rm, ad;
        ULONG asm_count = 0;
        with_sxs_sets(c, allow_proc, [&](const sxs_set *cs, const sxs_set *ps) {
            const sxs_set *set = cs ? cs : ps;
            if (set && (c || !set->asm_infos.empty() || !set->root_manifest_win.empty())) {
                rm = set->root_manifest_win;
                ad = set->app_dir_win;
                asm_count = (ULONG)set->asm_infos.size();
            }
            return true;
        });
        std::vector<WCHAR> w_rm = to_u16(rm), w_ad = to_u16(ad);
        SIZE_T need = sizeof(ACTCTX_DETAILED_INFO_) + w_rm.size() * sizeof(WCHAR) + w_ad.size() * sizeof(WCHAR);
        bool any = c || asm_count || !w_rm.empty() || !w_ad.empty();
        if (written && (any || (buf && size >= need))) *written = need;   /* no context: 0 while the buffer is too small */
        if (!buf || size < need) { ctx_release(c); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, need)) { ctx_release(c); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        memset(buf, 0, need);
        ACTCTX_DETAILED_INFO_ info = {};
        if (any) {
            info.ulFormatVersion = 1;
            info.ulAssemblyCount = asm_count;
            BYTE *tail = (BYTE *)buf + sizeof(ACTCTX_DETAILED_INFO_);
            if (!w_rm.empty()) {
                info.ulRootManifestPathType = 2 /* ACTIVATION_CONTEXT_PATH_TYPE_WIN32_FILE */;
                info.ulRootManifestPathChars = (DWORD)(w_rm.size() - 1);
                info.lpRootManifestPath = (LPCWSTR)tail;
                memcpy(tail, w_rm.data(), w_rm.size() * sizeof(WCHAR));
                tail += w_rm.size() * sizeof(WCHAR);
            } else {
                info.ulRootManifestPathType = 1 /* ACTIVATION_CONTEXT_PATH_TYPE_NONE */;
            }
            info.ulRootConfigurationPathType = 1 /* NONE */;
            if (!w_ad.empty()) {
                info.ulAppDirPathType = 2 /* WIN32_FILE */;
                info.ulAppDirPathChars = (DWORD)(w_ad.size() - 1);
                info.lpAppDirPath = (LPCWSTR)tail;
                memcpy(tail, w_ad.data(), w_ad.size() * sizeof(WCHAR));
            } else {
                info.ulAppDirPathType = 1 /* NONE */;
            }
        }
        memcpy(buf, &info, sizeof info);
        ctx_release(c);
        return TRUE;
    }
    if (cls == 3) {
        if (!tt_mem_readable(sub, sizeof(DWORD))) { ctx_release(c); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        DWORD idx = 0;
        memcpy(&idx, sub, sizeof idx);
        sxs_asm_info ai;
        bool ok = false;
        with_sxs_sets(c, allow_proc, [&](const sxs_set *cs, const sxs_set *ps) {
            const sxs_set *set = cs ? cs : ps;
            if (set && idx >= 1 && idx <= set->asm_infos.size()) {
                ai = set->asm_infos[idx - 1];
                ok = true;
            }
            return ok;
        });
        if (!ok) { ctx_release(c); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        std::vector<WCHAR> w_id = to_u16(ai.encoded_id), w_mp = to_u16(ai.manifest_win), w_ad = to_u16(ai.dir_win);
        SIZE_T need = sizeof(ACTCTX_ASM_DETAILED_INFO_) +
                      (w_id.size() + w_mp.size() + w_ad.size()) * sizeof(WCHAR);
        if (written) *written = need;
        if (!buf || size < need) { ctx_release(c); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, need)) { ctx_release(c); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        memset(buf, 0, need);
        ACTCTX_ASM_DETAILED_INFO_ info = {};
        info.ulManifestVersionMajor = 1;
        info.ulFileCount = (idx == 1 && ai.dir_win.empty()) ? 0 : ai.file_count;
        BYTE *tail = (BYTE *)buf + sizeof(ACTCTX_ASM_DETAILED_INFO_);
        if (!w_id.empty()) {
            info.ulEncodedAssemblyIdentityLength = (DWORD)((w_id.size() - 1) * sizeof(WCHAR));
            info.lpAssemblyEncodedAssemblyIdentity = (LPCWSTR)tail;
            memcpy(tail, w_id.data(), w_id.size() * sizeof(WCHAR));
            tail += w_id.size() * sizeof(WCHAR);
        }
        if (!w_mp.empty()) {
            info.ulManifestPathType = 2 /* WIN32_FILE */;
            info.ulManifestPathLength = (DWORD)((w_mp.size() - 1) * sizeof(WCHAR));
            info.lpAssemblyManifestPath = (LPCWSTR)tail;
            memcpy(tail, w_mp.data(), w_mp.size() * sizeof(WCHAR));
            tail += w_mp.size() * sizeof(WCHAR);
        } else {
            info.ulManifestPathType = 1 /* NONE */;
        }
        info.ulPolicyPathType = 1 /* NONE */;
        if (!w_ad.empty()) {
            info.ulAssemblyDirectoryNameLength = (DWORD)((w_ad.size() - 1) * sizeof(WCHAR));
            info.lpAssemblyDirectoryName = (LPCWSTR)tail;
            memcpy(tail, w_ad.data(), w_ad.size() * sizeof(WCHAR));
        }
        memcpy(buf, &info, sizeof info);
        ctx_release(c);
        return TRUE;
    }
    if (cls == 4) {   /* FileInformationInAssemblyOfAssemblyInActivationContext */
        struct QUERY_INDEX_ { ULONG asm_idx, file_idx; };
        struct FILE_DETAILED_INFO_ { DWORD ulFlags, ulFilenameLength, ulPathLength; LPCWSTR lpFileName, lpFilePath; };
        if (!tt_mem_readable(sub, sizeof(QUERY_INDEX_))) { ctx_release(c); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        QUERY_INDEX_ q = {};
        memcpy(&q, sub, sizeof q);
        std::string fname;
        bool ok = false;
        with_sxs_sets(c, allow_proc, [&](const sxs_set *cs, const sxs_set *ps) {
            const sxs_set *set = cs ? cs : ps;
            if (set && q.asm_idx < set->asm_infos.size() && q.file_idx < set->asm_infos[q.asm_idx].files.size()) {
                fname = set->asm_infos[q.asm_idx].files[q.file_idx];
                ok = true;
            }
            return ok;
        });
        if (!ok) { ctx_release(c); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        std::vector<WCHAR> w_fn = to_u16(fname);
        SIZE_T need = sizeof(FILE_DETAILED_INFO_) + w_fn.size() * sizeof(WCHAR);
        if (!buf || size < need) {
            if (written) *written = need;
            ctx_release(c);
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        if (!tt_mem_writable(buf, need)) { ctx_release(c); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        memset(buf, 0, need);
        FILE_DETAILED_INFO_ info = {};
        info.ulFlags = 2;
        if (!w_fn.empty()) {
            info.ulFilenameLength = (DWORD)((w_fn.size() - 1) * sizeof(WCHAR));
            BYTE *tail = (BYTE *)buf + sizeof(FILE_DETAILED_INFO_);
            info.lpFileName = (LPCWSTR)tail;
            memcpy(tail, w_fn.data(), w_fn.size() * sizeof(WCHAR));
        }
        memcpy(buf, &info, sizeof info);
        if (written) *written = 0;   /* Win11: class 4 writes 0 to *lpWrittenOrRequired on success */
        ctx_release(c);
        return TRUE;
    }
    if (cls == 6) {
        const char *xml = nullptr;
        size_t len = 0;
        if (c) {
            xml = c->manifest;
            len = c->manifest_len;
        } else if (h != INVALID_HANDLE_VALUE && !(is_hmod || is_addr)) {
            xml = default_manifest(&len);
        }
        if (!xml) { ctx_release(c); return TRUE; }   /* no manifest: nothing, 0 bytes, as Windows */
        std::vector<COMPAT_ELEM_> elems = manifest_compat_elems(xml, len);
        SIZE_T need = sizeof(COMPAT_INFO_HDR_) + elems.size() * sizeof(COMPAT_ELEM_);
        if (written) *written = need;
        if (!buf || size < need) { ctx_release(c); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, need)) { ctx_release(c); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        memset(buf, 0, need);
        COMPAT_INFO_HDR_ hdr = {};
        hdr.ElementCount = (DWORD)elems.size();
        memcpy(buf, &hdr, sizeof hdr);
        if (!elems.empty())
            memcpy((BYTE *)buf + sizeof(COMPAT_INFO_HDR_), elems.data(), elems.size() * sizeof(COMPAT_ELEM_));
        ctx_release(c);
        return TRUE;
    }
    SIZE_T need = cls == 1 ? 2 * sizeof(void *) : 3 * sizeof(DWORD);
    if (written) *written = need;
    if (!tt_mem_writable(buf, need)) { ctx_release(c); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    memset(buf, 0, need);
    switch (cls) {
    case 1: ((HANDLE *)buf)[0] = (HANDLE)c; if (!(flags & QUERY_ACTCTX_FLAG_NO_ADDREF)) { ctx_give(c); c = nullptr; } break;   /* the caller releases it unless NO_ADDREF */
    case 5: {
        DWORD rl = 0 /* ACTCTX_RUN_LEVEL_UNSPECIFIED */, uia = 0;
        const char *xml = c ? c->manifest : nullptr;
        size_t xlen = c ? c->manifest_len : 0;
        if (!c && h != INVALID_HANDLE_VALUE && !(is_hmod || is_addr))
            xml = default_manifest(&xlen);
        if (xml && xlen && xlen <= INT32_MAX) {
            if (xmlDocPtr d = xmlReadMemory(xml, (int)xlen, nullptr, nullptr, XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING)) {
                auto walk = [&](auto &&self, xmlNode *n) -> void {
                    for (; n; n = n->next) {
                        if (n->type != XML_ELEMENT_NODE) continue;
                        if (!strcmp((const char *)n->name, "requestedExecutionLevel")) {
                            std::string lv = attr(n, "level"), ua = attr(n, "uiAccess");
                            if (!strcasecmp(lv.c_str(), "asInvoker")) rl = 1;
                            else if (!strcasecmp(lv.c_str(), "highestAvailable")) rl = 2;
                            else if (!strcasecmp(lv.c_str(), "requireAdministrator")) rl = 3;
                            if (!strcasecmp(ua.c_str(), "true") || ua == "1") uia = 1;
                        }
                        self(self, n->children);
                    }
                };
                walk(walk, xmlDocGetRootElement(d));
                xmlFreeDoc(d);
            }
        }
        ((DWORD *)buf)[1] = rl;
        ((DWORD *)buf)[2] = uia;
        break;
    }
    }
    ctx_release(c);
    return TRUE;
}
/* <windowsSettings> values (dpiAware, dpiAwareness, longPathAware, ...): NULL is the process default
 * context (the executable's manifest); the namespace defaults to the 2005 WindowsSettings one */
static WINAPI BOOL tt_QueryActCtxSettingsW(DWORD flags, HANDLE h, LPCWSTR ns, LPCWSTR name, LPWSTR buf, SIZE_T size, SIZE_T *written)
{
    static const char *const known[] = {
        "http://schemas.microsoft.com/SMI/2005/WindowsSettings", "http://schemas.microsoft.com/SMI/2011/WindowsSettings",
        "http://schemas.microsoft.com/SMI/2016/WindowsSettings", "http://schemas.microsoft.com/SMI/2017/WindowsSettings",
        "http://schemas.microsoft.com/SMI/2019/WindowsSettings", "http://schemas.microsoft.com/SMI/2020/WindowsSettings" };
    if (written) {
        if (!tt_mem_writable(written, sizeof(*written))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        *written = 0;
    }
    if (flags || !name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string ns_w, name_w;
    bool oom = false;
    if (ns && !tt_peek_guest_wstr(ns, ns_w, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */); return FALSE; }
    if (!tt_peek_guest_wstr(name, name_w, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */); return FALSE; }
    const char *nsu = known[0];
    if (ns) {
        tt::U8 n8((const WCHAR *)ns_w.c_str());
        if (!n8.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        nsu = nullptr;
        for (const char *k : known) if (!strcmp(n8.c_str(), k)) nsu = k;   /* case-sensitive, as XML namespaces are */
        if (!nsu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    const char *xml; size_t len = 0;
    actctx *held = nullptr;
    if (!h) xml = default_manifest(&len);
    else {
        held = ctx_ref(h);   /* kept while the manifest is read */
        if (!held) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        xml = held->manifest; len = held->manifest_len;
    }
    tt::U8 name8((const WCHAR *)name_w.c_str());
    if (!name8.c_str()) { ctx_release(held); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    char *v = manifest_setting(xml, len, nsu, name8.c_str());
    ctx_release(held);
    if (!v) { tt_set_last_error(ERROR_SXS_KEY_NOT_FOUND); return FALSE; }
    WCHAR *w = tt_u2w(v, -1);
    free(v);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    SIZE_T n = tt_wcslen(w);
    if (written) *written = n + 1;
    /* Win11 26100 accepts size == n and writes the NUL at buf[n]; probe full (n + 1) WCHARs so page-end/bad buf never crashes host. */
    if (size < n || !buf) { free(w); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, (n + 1) * sizeof(WCHAR))) { free(w); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    memcpy(buf, w, (n + 1) * sizeof(WCHAR));
    free(w);
    return TRUE;
}
/* ACTCTX_SECTION_KEYED_DATA (full Vista+ layout: XP 2600 prefix + ulFlags + AssemblyMetadata) */
typedef struct {
    void *lpInformation;
    void *lpSectionBase;
    ULONG ulSectionLength;
    void *lpSectionGlobalDataBase;
    ULONG ulSectionGlobalDataLength;
} KEYED_DATA_ASM_META;
typedef struct {
    ULONG cbSize, ulDataFormatVersion;
    void *lpData; ULONG ulLength;
    void *lpSectionGlobalData; ULONG ulSectionGlobalDataLength;
    void *lpSectionBase; ULONG ulSectionTotalLength;
    HANDLE hActCtx;
    ULONG ulAssemblyRosterIndex;
    ULONG ulFlags;
    KEYED_DATA_ASM_META AssemblyMetadata;
} KEYED_DATA;
static_assert(sizeof(KEYED_DATA_ASM_META) == (TT_64 ? 40 : 20), "ACTCTX_SECTION_KEYED_DATA_ASSEMBLY_METADATA ABI");
static_assert(sizeof(KEYED_DATA) == (TT_64 ? 112 : 64), "ACTCTX_SECTION_KEYED_DATA ABI");
static_assert(offsetof(KEYED_DATA, hActCtx) == (TT_64 ? 56 : 32), "ACTCTX_SECTION_KEYED_DATA.hActCtx offset");
static_assert(offsetof(KEYED_DATA, ulAssemblyRosterIndex) == (TT_64 ? 64 : 36), "ACTCTX_SECTION_KEYED_DATA.ulAssemblyRosterIndex offset");
static_assert(offsetof(KEYED_DATA, ulFlags) == (TT_64 ? 68 : 40), "ACTCTX_SECTION_KEYED_DATA.ulFlags offset");
static_assert(offsetof(KEYED_DATA, AssemblyMetadata) == (TT_64 ? 72 : 44), "ACTCTX_SECTION_KEYED_DATA.AssemblyMetadata offset");
#define FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX 1
#define FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS 2
#define FIND_ACTCTX_SECTION_KEY_RETURN_ASSEMBLY_METADATA 4
/* what a DLL redirection entry of a shared assembly looks like (ACTIVATION_CONTEXT_DATA_DLL_REDIRECTION:
 * the path omits the assembly root, no path segments) */
static const ULONG dll_redirection[5] = { 20, 2, 0, 0, 0 };

/* validate flags and caller-supplied ACTCTX_SECTION_KEYED_DATA without assuming alignment or valid memory */
static bool actctx_keyed_data_ok(DWORD flags, const void *ext, void *data, ULONG *out_size)
{
    if (!data || (flags & ~7u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    if (!tt_mem_readable(data, sizeof(ULONG)) || (ext && !tt_mem_readable(ext, 16))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return false; }
    ULONG cb = 0;
    memcpy(&cb, data, sizeof cb);
    ULONG min_cb = (ULONG)offsetof(KEYED_DATA, ulAssemblyRosterIndex);
    if (flags & FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS)
        min_cb = (ULONG)(offsetof(KEYED_DATA, ulFlags) + sizeof(ULONG));
    if (flags & FIND_ACTCTX_SECTION_KEY_RETURN_ASSEMBLY_METADATA)
        min_cb = (ULONG)sizeof(KEYED_DATA);
    if (cb < min_cb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    if (!tt_mem_writable(data, cb)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return false; }
    *out_size = cb;
    return true;
}

/* Window class redirection (section 3) for Microsoft.Windows.Common-Controls 6.0 */
struct wndclass_redirect_entry {
    std::string lower_name;
    std::vector<uint8_t> blob;
};

using WndclassRedirectTable = std::vector<wndclass_redirect_entry>;
static pthread_once_t comctl_wndclass_once = PTHREAD_ONCE_INIT;
static const WndclassRedirectTable *comctl_wndclass_ptr = nullptr;
alignas(WndclassRedirectTable) static unsigned char comctl_wndclass_buf[sizeof(WndclassRedirectTable)];
static void comctl_wndclass_construct(void)
{
    static const char *const classes[] = {
        "Button", "ComboBox", "ComboLBox", "Edit", "ListBox", "ScrollBar", "Static",
        "ComboBoxEx32", "msctls_hotkey32", "msctls_progress32", "msctls_statusbar32",
        "msctls_trackbar32", "msctls_updown32", "NativeFontCtl", "ReBarWindow32",
        "SysAnimate32", "SysDateTimePick32", "SysHeader32", "SysIPAddress32", "SysLink",
        "SysListView32", "SysMonthCal32", "SysPager", "SysTabControl32", "SysTreeView32",
        "ToolbarWindow32", "tooltips_class32",
    };
    static const char mod_name[] = "comctl32.dll";
    WndclassRedirectTable *out = new (comctl_wndclass_buf) WndclassRedirectTable();
    out->reserve(sizeof(classes) / sizeof(classes[0]));
    for (const char *cls : classes) {
        std::string ver_name = std::string(TT_COMCTL_ASM_VERSION "!") + cls;
        ULONG name_bytes = (ULONG)(ver_name.size() * sizeof(WCHAR));
        ULONG mod_bytes = (ULONG)((sizeof(mod_name) - 1) * sizeof(WCHAR));
        ULONG name_off = (ULONG)sizeof(wndclass_redirect_data);
        ULONG mod_off = name_off + name_bytes + sizeof(WCHAR);
        ULONG total = mod_off + mod_bytes + sizeof(WCHAR);
        wndclass_redirect_entry e;
        e.lower_name = lower(cls);
        e.blob.resize(total, 0);
        wndclass_redirect_data hdr = { (ULONG)sizeof(wndclass_redirect_data), 0, name_bytes, name_off, mod_bytes, mod_off };
        memcpy(e.blob.data(), &hdr, sizeof hdr);
        WCHAR *dst_name = (WCHAR *)(e.blob.data() + name_off);
        for (size_t i = 0; i < ver_name.size(); i++) dst_name[i] = (WCHAR)(unsigned char)ver_name[i];
        WCHAR *dst_mod = (WCHAR *)(e.blob.data() + mod_off);
        for (size_t i = 0; i < sizeof(mod_name) - 1; i++) dst_mod[i] = (WCHAR)(unsigned char)mod_name[i];
        out->push_back(std::move(e));
    }
    __atomic_store_n(&comctl_wndclass_ptr, out, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static const WndclassRedirectTable *comctl_wndclass_init(void)
{
    pthread_once(&comctl_wndclass_once, comctl_wndclass_construct);
    return __atomic_load_n(&comctl_wndclass_ptr, __ATOMIC_ACQUIRE);
}
static inline const WndclassRedirectTable &comctl_wndclass_table()
{
    const WndclassRedirectTable *t = __atomic_load_n(&comctl_wndclass_ptr, __ATOMIC_ACQUIRE);
    return __builtin_expect(t != nullptr, 1) ? *t : *comctl_wndclass_init();
}

static void fill_asm_meta(KEYED_DATA_ASM_META &meta, DWORD flags, ULONG size, const sxs_set &set, ULONG roster)
{
    if (size < sizeof(KEYED_DATA) || !(flags & FIND_ACTCTX_SECTION_KEY_RETURN_ASSEMBLY_METADATA)) return;
    if (roster < 1 || roster > set.asm_infos.size() || set.asm_info_sec.empty()) return;
    const sxs_asm_info &ai = set.asm_infos[roster - 1];
    if (ai.sec_off >= set.asm_info_sec.size()) return;
    meta.lpInformation = (void *)(set.asm_info_sec.data() + ai.sec_off);
    meta.lpSectionBase = (void *)set.asm_info_sec.data();
    meta.ulSectionLength = (ULONG)set.asm_info_sec.size();
}

/* Section 1 (Assembly information, keyed by full encoded assembly identity), Section 2 (DLL redirection),
 * Section 3 (Window class redirection), Section 7 (COM ProgID redirection), and Section 12 (WinRT activatable classes). */
static WINAPI BOOL tt_FindActCtxSectionStringW(DWORD flags, const void *ext, ULONG id, LPCWSTR str, void *data)
{
    ULONG size = 0;
    if (!str) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string wstr_snap;
    bool str_oom = false;
    if (!tt_peek_guest_wstr(str, wstr_snap, false, &str_oom)) {
        tt_set_last_error(str_oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!actctx_keyed_data_ok(flags, ext, data, &size)) return FALSE;
    if (ext || (id != 1 /* ACTIVATION_CONTEXT_SECTION_ASSEMBLY_INFORMATION */ &&
                id != 2 /* ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION */ &&
                id != 3 /* ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION */ &&
                id != 7 /* ACTIVATION_CONTEXT_SECTION_COM_PROGID_REDIRECTION */ &&
                id != 12 /* ACTIVATION_CONTEXT_SECTION_WINRT_ACTIVATABLE_CLASSES */)) {
        tt_set_last_error(id >= 1 && id <= 11 ? ERROR_SXS_KEY_NOT_FOUND : ERROR_SXS_SECTION_NOT_FOUND);
        return FALSE;
    }
    tt::U8 u(reinterpret_cast<const WCHAR *>(wstr_snap.c_str()));
    if (!u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::string lname = lower(u.c_str());
    actctx *c = act_depth ? act_stack[act_depth - 1].ctx : nullptr, *owner = nullptr;
    ULONG roster = 0;
    bool found = false;
    const void *lp_data = (const void *)dll_redirection;
    ULONG data_len = (ULONG)sizeof dll_redirection;
    const void *sec_base = lp_data;
    ULONG sec_len = data_len;
    const void *global_data = nullptr;
    ULONG global_len = 0;
    KEYED_DATA_ASM_META asm_meta = {};

    if (id == 1) {
        auto in_asm = [&](const sxs_set &set) -> bool {
            if (set.asm_info_sec.size() < sizeof(sxs_strsection_hdr)) return false;
            for (size_t i = 0; i < set.asm_infos.size(); i++) {
                const sxs_asm_info &ai = set.asm_infos[i];
                std::string eid = lower(ai.encoded_id.c_str());
                /* Win11 10.0.26100 (kernel32:actctx:2774): Section 1 matches full encoded assembly identity, never bare short name */
                if (!eid.empty() && eid == lname) {
                    sec_base = set.asm_info_sec.data();
                    sec_len = (ULONG)set.asm_info_sec.size();
                    lp_data = set.asm_info_sec.data() + ai.sec_off;
                    data_len = ai.sec_len;
                    roster = (ULONG)(i + 1);
                    fill_asm_meta(asm_meta, flags, size, set, roster);
                    return true;
                }
            }
            return false;
        };
        with_sxs_sets(c, true, [&](const sxs_set *cs, const sxs_set *ps) {
            if (cs && in_asm(*cs)) { found = true; owner = c; return true; }
            if (ps && in_asm(*ps)) { found = true; return true; }
            return false;
        });
        if (!found) { tt_set_last_error(ERROR_SXS_KEY_NOT_FOUND); return FALSE; }
    } else if (id == 7) {
        auto in_progid = [&](const sxs_set &set) -> bool {
            auto it = set.progid_map.find(lname);
            if (it == set.progid_map.end() || set.progid_sec.size() < sizeof(sxs_strsection_hdr)) return false;
            const sxs_strsection_hdr *hdr = (const sxs_strsection_hdr *)set.progid_sec.data();
            sec_base = set.progid_sec.data();
            sec_len = (ULONG)set.progid_sec.size();
            lp_data = set.progid_sec.data() + it->second;
            data_len = (ULONG)sizeof(sxs_progid_redirect);
            global_data = set.progid_sec.data() + hdr->global_offset;
            global_len = hdr->global_len;
            auto rit = set.progid_roster.find(lname);
            roster = (rit != set.progid_roster.end()) ? rit->second : 1;
            fill_asm_meta(asm_meta, flags, size, set, roster);
            return true;
        };
        with_sxs_sets(c, true, [&](const sxs_set *cs, const sxs_set *ps) {
            if (cs && in_progid(*cs)) { found = true; owner = c; return true; }
            if (ps && in_progid(*ps)) { found = true; return true; }
            return false;
        });
        if (!found) { tt_set_last_error(ERROR_SXS_KEY_NOT_FOUND); return FALSE; }
    } else if (id == 3) {
        auto in_wc = [&](const sxs_set &set) -> bool {
            auto it = set.wndclass_map.find(lname);
            if (it != set.wndclass_map.end() && set.wndclass_sec.size() >= sizeof(sxs_strsection_hdr)) {
                sec_base = set.wndclass_sec.data();
                sec_len = (ULONG)set.wndclass_sec.size();
                lp_data = set.wndclass_sec.data() + it->second.off;
                data_len = it->second.len;
                roster = it->second.roster;
                fill_asm_meta(asm_meta, flags, size, set, roster);
                return true;
            }
            for (const auto &e : comctl_wndclass_table()) {
                if (e.lower_name != lname) continue;
                for (size_t i = 0; i < set.asms.size(); i++)
                    for (const std::string &f : set.asms[i].files)
                        if (f == "comctl32.dll") {
                            lp_data = e.blob.data();
                            data_len = (ULONG)e.blob.size();
                            sec_base = lp_data;
                            sec_len = data_len;
                            roster = (ULONG)i + 2;
                            fill_asm_meta(asm_meta, flags, size, set, roster);
                            return true;
                        }
                break;
            }
            return false;
        };
        with_sxs_sets(c, true, [&](const sxs_set *cs, const sxs_set *ps) {
            if (cs && in_wc(*cs)) { found = true; owner = c; return true; }
            if (ps && in_wc(*ps)) { found = true; return true; }
            return false;
        });
        if (!found) { tt_set_last_error(ERROR_SXS_KEY_NOT_FOUND); return FALSE; }
    } else if (id == 12) {
        bool has_sec = false;
        auto in_ac = [&](const sxs_set &set) -> bool {
            if (set.activatable_sec.size() < sizeof(sxs_strsection_hdr)) return false;
            has_sec = true;
            auto it = set.activatable_map.find(lname);
            if (it == set.activatable_map.end()) return false;
            const sxs_strsection_hdr *hdr = (const sxs_strsection_hdr *)set.activatable_sec.data();
            sec_base = set.activatable_sec.data();
            sec_len = (ULONG)set.activatable_sec.size();
            lp_data = set.activatable_sec.data() + it->second.off;
            data_len = it->second.len;
            global_data = set.activatable_sec.data() + hdr->global_offset;
            global_len = hdr->global_len;
            roster = it->second.roster;
            fill_asm_meta(asm_meta, flags, size, set, roster);
            return true;
        };
        with_sxs_sets(c, true, [&](const sxs_set *cs, const sxs_set *ps) {
            if (cs && in_ac(*cs)) { found = true; owner = c; return true; }
            if (ps && in_ac(*ps)) { found = true; return true; }
            return false;
        });
        if (!found) { tt_set_last_error(has_sec ? ERROR_SXS_KEY_NOT_FOUND : ERROR_SXS_SECTION_NOT_FOUND); return FALSE; }
    } else {
        auto in_dll = [&](const sxs_set &set) -> bool {
            auto it = set.dll_map.find(lname);
            if (it != set.dll_map.end() && set.dll_sec.size() >= sizeof(sxs_strsection_hdr)) {
                sec_base = set.dll_sec.data();
                sec_len = (ULONG)set.dll_sec.size();
                lp_data = set.dll_sec.data() + it->second.off;
                data_len = it->second.len;
                roster = it->second.roster;
                fill_asm_meta(asm_meta, flags, size, set, roster);
                return true;
            }
            return false;
        };
        with_sxs_sets(c, true, [&](const sxs_set *cs, const sxs_set *ps) {
            if (cs && in_dll(*cs)) { found = true; owner = c; return true; }
            if (ps && in_dll(*ps)) { found = true; return true; }
            return false;
        });
        if (!found) { tt_set_last_error(ERROR_SXS_KEY_NOT_FOUND); return FALSE; }
    }
    KEYED_DATA out = {};
    ULONG fill = size < sizeof out ? size : (ULONG)sizeof out;
    out.cbSize = fill;
    out.ulDataFormatVersion = 1;
    out.lpData = (void *)lp_data; out.ulLength = data_len;
    out.lpSectionGlobalData = (void *)global_data; out.ulSectionGlobalDataLength = global_len;
    out.lpSectionBase = (void *)sec_base; out.ulSectionTotalLength = sec_len;
    if (size >= offsetof(KEYED_DATA, hActCtx) + sizeof(HANDLE) && (flags & FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX)) {
        if (owner) { __atomic_add_fetch(&owner->refs, 1, __ATOMIC_ACQ_REL); ctx_give(owner); }   /* the frame holds one: safe; the caller releases this one */
        out.hActCtx = (HANDLE)owner;
    }
    if (size >= offsetof(KEYED_DATA, ulAssemblyRosterIndex) + sizeof(ULONG)) out.ulAssemblyRosterIndex = roster;
    if (size >= offsetof(KEYED_DATA, ulFlags) + sizeof(ULONG) && (flags & FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS))
        out.ulFlags = owner ? 0u : 1u /* ACTIVATION_CONTEXT_SECTION_KEYED_DATA_FLAG_FOUND_IN_PROCESS_DEFAULT */;
    if (size >= sizeof(KEYED_DATA) && (flags & FIND_ACTCTX_SECTION_KEY_RETURN_ASSEMBLY_METADATA)) out.AssemblyMetadata = asm_meta;
    memcpy(data, &out, fill);
    return TRUE;
}
/* the string in the ANSI code page (bug: read as UTF-8) */
static WINAPI BOOL tt_FindActCtxSectionStringA(DWORD flags, const void *ext, ULONG id, LPCSTR str, void *data)
{
    if (!str) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string s;
    bool str_oom = false;
    if (!tt_peek_guest_astr(str, s, false, &str_oom)) {
        tt_set_last_error(str_oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    WCHAR *w = tt_acp2w(s.c_str(), -1);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOL r = tt_FindActCtxSectionStringW(flags, ext, id, w, data);
    free(w);
    return r;
}
/* Section 4 (COM/CLR servers), 5 (interface proxies), and 9 (CLR surrogates). */
static WINAPI BOOL tt_FindActCtxSectionGuid(DWORD flags, const void *ext, ULONG id, const void *guid, void *data)
{
    ULONG size = 0;
    if (!guid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(guid, 16)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!actctx_keyed_data_ok(flags, ext, data, &size)) return FALSE;
    GUID g;
    memcpy(&g, guid, sizeof g);
    void *rec_data = nullptr, *sec_base = nullptr, *glob_data = nullptr;
    ULONG rec_len = 0, sec_len = 0, glob_len = 0, roster = 1;
    KEYED_DATA_ASM_META asm_meta = {};
    actctx *owner = nullptr;
    bool want_hactctx = size >= offsetof(KEYED_DATA, hActCtx) + sizeof(HANDLE) && (flags & FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX);
    if (!ext && (id == 4 || id == 5 || id == 6 || id == 9)) {
        sxs_search_locked([&](const sxs_set &set) {
            if (id == 4) {
                if (const sxs_class *c = find_class(set, g); c && !set.class_sec.empty()) {
                    sec_base = (void *)set.class_sec.data();
                    sec_len = (ULONG)set.class_sec.size();
                    rec_data = (void *)(set.class_sec.data() + c->sec_off);
                    rec_len = c->sec_len;
                    roster = c->roster;
                    glob_data = sec_base;
                    glob_len = 0;
                }
            } else if (id == 5) {
                if (const sxs_proxy *p = find_proxy(set, g); p && !set.proxy_sec.empty()) {
                    sec_base = (void *)set.proxy_sec.data();
                    sec_len = (ULONG)set.proxy_sec.size();
                    rec_data = (void *)(set.proxy_sec.data() + p->sec_off);
                    rec_len = p->sec_len;
                    roster = p->roster;
                }
            } else if (id == 6) {
                if (const sxs_typelib *tl = find_typelib(set, g); tl && !set.tlib_sec.empty()) {
                    sec_base = (void *)set.tlib_sec.data();
                    sec_len = (ULONG)set.tlib_sec.size();
                    rec_data = (void *)(set.tlib_sec.data() + tl->sec_off);
                    rec_len = tl->sec_len;
                    roster = tl->roster;
                    glob_data = (void *)(set.tlib_sec.data() + set.tlib_names_off);
                    glob_len = set.tlib_names_len;
                }
            } else if (const sxs_surrogate *s = find_surrogate(set, g); s && !set.surrogate_sec.empty()) {
                sec_base = (void *)set.surrogate_sec.data();
                sec_len = (ULONG)set.surrogate_sec.size();
                rec_data = (void *)(set.surrogate_sec.data() + s->sec_off);
                rec_len = s->sec_len;
                roster = s->roster;
            }
            if (rec_data) fill_asm_meta(asm_meta, flags, size, set, roster);
            return rec_data != nullptr;
        }, &owner);
        if (rec_data && want_hactctx && owner) { __atomic_add_fetch(&owner->refs, 1, __ATOMIC_ACQ_REL); ctx_give(owner); }
    }
    if (!rec_data) { tt_set_last_error(id >= 1 && id <= 11 ? ERROR_SXS_KEY_NOT_FOUND : ERROR_SXS_SECTION_NOT_FOUND); return FALSE; }
    KEYED_DATA out = {};
    out.cbSize = size < sizeof out ? size : (ULONG)sizeof out;
    out.ulDataFormatVersion = 1;
    out.lpData = rec_data;
    out.ulLength = rec_len;
    out.lpSectionGlobalData = glob_data;
    out.ulSectionGlobalDataLength = glob_len;
    out.lpSectionBase = sec_base;
    out.ulSectionTotalLength = sec_len;
    if (want_hactctx) out.hActCtx = (HANDLE)owner;
    if (size >= offsetof(KEYED_DATA, ulAssemblyRosterIndex) + sizeof(ULONG)) out.ulAssemblyRosterIndex = roster;
    if (size >= offsetof(KEYED_DATA, ulFlags) + sizeof(ULONG) && (flags & FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS))
        out.ulFlags = owner ? 0u : 1u /* ACTIVATION_CONTEXT_SECTION_KEYED_DATA_FLAG_FOUND_IN_PROCESS_DEFAULT */;
    if (size >= sizeof(KEYED_DATA) && (flags & FIND_ACTCTX_SECTION_KEY_RETURN_ASSEMBLY_METADATA)) out.AssemblyMetadata = asm_meta;
    memcpy(data, &out, out.cbSize);
    return TRUE;
}

static WINAPI void tt_RtlFreeThreadActivationContextStack(void)
{
    while (act_depth > 0) {
        act_depth--;
        ctx_release(act_stack[act_depth].ctx);
    }
    act_teb.ActiveFrame = nullptr;
}

#ifdef __x86_64__
#define TT_ACTCTX_FASTCALL WINAPI
#else
#define TT_ACTCTX_FASTCALL __attribute__((fastcall))
#endif

struct RTL_CALLER_ACTCTX_FRAME_ {
    SIZE_T Size;
    ULONG Format;
    TT_PAD64(p0)
    RTL_ACTCTX_FRAME_ Frame;
    void *Extra1, *Extra2, *Extra3, *Extra4;
};

static NTSTATUS actctx_err_to_nt(DWORD err)
{
    switch (err) {
    case 0: return 0;
    case ERROR_INSUFFICIENT_BUFFER: return (NTSTATUS)0xC0000023; /* STATUS_BUFFER_TOO_SMALL */
    case ERROR_FILE_NOT_FOUND:      return (NTSTATUS)0xC0000034; /* STATUS_OBJECT_NAME_NOT_FOUND */
    case ERROR_NOT_ENOUGH_MEMORY:   return (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
    case 998 /* ERROR_NOACCESS */:  return (NTSTATUS)0xC0000005; /* STATUS_ACCESS_VIOLATION */
    case ERROR_SXS_SECTION_NOT_FOUND: return (NTSTATUS)0xC0150001; /* STATUS_SXS_SECTION_NOT_FOUND */
    case ERROR_SXS_KEY_NOT_FOUND:     return (NTSTATUS)0xC0150008; /* STATUS_SXS_KEY_NOT_FOUND */
    default: return (NTSTATUS)0xC000000D; /* STATUS_INVALID_PARAMETER */
    }
}

static WINAPI NTSTATUS tt_RtlCreateActivationContext(ULONG Flags, const void *Data, ULONG ExtraBytes, void *Notify, void *NotifyCtx, HANDLE *ActCtx)
{
    (void)ExtraBytes; (void)Notify; (void)NotifyCtx;
    NTSTATUS pst = 0;
    if (!ActCtx) return (NTSTATUS)0xC000000D;
    if (!tt_probe_write_val(ActCtx, (HANDLE)nullptr, &pst)) return pst;
    if (Flags != 0 || !Data) return (NTSTATUS)0xC000000D;
    ULONG hdr = 0;
    if (!tt_probe_read_val((const ULONG *)Data, &hdr, &pst)) return pst;
    if (hdr == 0x78746341u /* 'Actx' ACTIVATION_CONTEXT_DATA */) {
        struct actctx_data_hdr { ULONG Magic, HeaderSize, FormatVersion, TotalSize; };
        actctx_data_hdr dh = {};
        if (!tt_probe_read_range(Data, sizeof dh, &pst)) return pst;
        memcpy(&dh, Data, sizeof dh);
        if (dh.HeaderSize < 36 || dh.TotalSize < dh.HeaderSize) return (NTSTATUS)0xC000000D;
        if (!tt_probe_read_range(Data, dh.HeaderSize, &pst)) return pst;
        actctx *c = ctx_new();
        if (!c) return (NTSTATUS)0xC0000017;
        if (!ctx_publish(c)) { ctx_free(c); return (NTSTATUS)0xC0000017; }
        *ActCtx = (HANDLE)c;
        return 0;
    }
    if (hdr < offsetof(ACTCTXW_, lpSource) + sizeof(LPCWSTR) || hdr > sizeof(ACTCTXW_))
        return (NTSTATUS)0xC000000D;
    if (!tt_probe_read_range(Data, hdr, &pst)) return pst;
    DWORD saved = tt_get_last_error();
    HANDLE h = tt_CreateActCtxW((const ACTCTXW_ *)Data);
    DWORD err = tt_get_last_error();
    tt_set_last_error(saved);
    if (h == INVALID_HANDLE_VALUE) return actctx_err_to_nt(err);
    *ActCtx = h;
    return 0;
}

static WINAPI void tt_RtlAddRefActivationContext(void *h) { tt_AddRefActCtx((HANDLE)h); }
static WINAPI void tt_RtlReleaseActivationContext(void *h) { tt_ReleaseActCtx((HANDLE)h); }

static WINAPI NTSTATUS tt_RtlZombifyActivationContext(void *h)
{
    DWORD saved = tt_get_last_error();
    BOOL ok = tt_ZombifyActCtx((HANDLE)h);
    DWORD err = tt_get_last_error();
    tt_set_last_error(saved);
    return ok ? 0 : actctx_err_to_nt(err);
}

static WINAPI NTSTATUS tt_RtlActivateActivationContextEx(ULONG flags, void *teb, void *h, ULONG_PTR *cookie)
{
    (void)flags; (void)teb;
    NTSTATUS pst = 0;
    if (!cookie) return (NTSTATUS)0xC000000D;
    if (!tt_probe_write_range(cookie, sizeof(ULONG_PTR), &pst)) return pst;
    DWORD saved = tt_get_last_error();
    BOOL ok = tt_ActivateActCtx((HANDLE)h, cookie);
    DWORD err = tt_get_last_error();
    tt_set_last_error(saved);
    return ok ? 0 : actctx_err_to_nt(err);
}

static WINAPI NTSTATUS tt_RtlActivateActivationContext(DWORD flags, void *h, ULONG_PTR *cookie)
{
    return tt_RtlActivateActivationContextEx(flags, nullptr, h, cookie);
}

static TT_ACTCTX_FASTCALL TT_NOSP RTL_ACTCTX_FRAME_ *tt_RtlActivateActivationContextUnsafeFast(RTL_CALLER_ACTCTX_FRAME_ *ext, void *h)
{
    NTSTATUS pst = 0;
    if (!ext || !tt_probe_write_range(&ext->Frame, sizeof(ext->Frame), &pst)) return nullptr;
    ULONG_PTR cookie = 0;
    DWORD saved = tt_get_last_error();
    BOOL ok = tt_ActivateActCtx((HANDLE)h, &cookie);
    tt_set_last_error(saved);
    if (!ok) return nullptr;
    /* the caller's frame is the one the TEB's chain shows, flags 0 (not Titania's own with "heap allocated"); only
     * Frame is written: in the basic format the structure ends after it */
    ext->Frame.Previous = act_depth > 1 ? act_stack[act_depth - 2].shown : nullptr;
    ext->Frame.ActivationContext = h;
    ext->Frame.Flags = 0;
    if (act_depth) { act_stack[act_depth - 1].shown = &ext->Frame; act_publish(); }
    return &ext->Frame;
}

static TT_ACTCTX_FASTCALL void tt_RtlDeactivateActivationContextUnsafeFast(RTL_CALLER_ACTCTX_FRAME_ *ext)
{
    NTSTATUS pst = 0;
    if (!ext || !tt_probe_read_range(&ext->Frame, sizeof(ext->Frame), &pst)) return;
    int idx = -1;
    for (int i = act_depth - 1; i >= 0; i--) {
        if (act_stack[i].shown == &ext->Frame) { idx = i; break; }
    }
    if (idx < 0) return;
    while (act_depth > idx) { act_depth--; ctx_release(act_stack[act_depth].ctx); }
    act_publish();
}

static WINAPI void tt_RtlDeactivateActivationContext(DWORD flags, ULONG_PTR cookie)
{
    DWORD saved = tt_get_last_error();
    tt_DeactivateActCtx(flags, cookie);
    tt_set_last_error(saved);
}

static WINAPI void tt_RtlFreeActivationContextStack(ACTCTX_STACK_ *stack)
{
    NTSTATUS pst = 0;
    if (!stack) return;
    if (stack == &act_teb || (tt_thread_has_teb() && stack == (ACTCTX_STACK_ *)TEB_ACT_STACK)) {
        tt_RtlFreeThreadActivationContextStack();
        return;
    }
    if (tt_probe_write_range(stack, sizeof(ACTCTX_STACK_), &pst)) {
        stack->ActiveFrame = nullptr;
    }
}

static WINAPI NTSTATUS tt_RtlGetActiveActivationContext(void **out)
{
    NTSTATUS pst = 0;
    if (!out) return (NTSTATUS)0xC000000D;
    if (!tt_probe_write_range(out, sizeof(void *), &pst)) return pst;
    DWORD saved = tt_get_last_error();
    BOOL ok = tt_GetCurrentActCtx((HANDLE *)out);
    DWORD err = tt_get_last_error();
    tt_set_last_error(saved);
    return ok ? 0 : actctx_err_to_nt(err);
}

static WINAPI BOOLEAN tt_RtlIsActivationContextActive(void *h)
{
    for (int i = act_depth - 1; i >= 0; i--) {
        if ((void *)act_stack[i].ctx == h) return TRUE;
    }
    return FALSE;
}

static WINAPI NTSTATUS tt_RtlQueryInformationActivationContext(ULONG flags, void *h, void *sub, ULONG cls,
    void *buf, SIZE_T size, SIZE_T *retlen)
{
    NTSTATUS pst = 0;
    if (retlen && !tt_probe_write_range(retlen, sizeof(SIZE_T), &pst)) return pst;
    if (buf && size && !tt_probe_write_range(buf, size, &pst)) return pst;
    DWORD saved = tt_get_last_error();
    BOOL ok = tt_QueryActCtxW(flags, (HANDLE)h, sub, cls, buf, size, retlen);
    DWORD err = tt_get_last_error();
    tt_set_last_error(saved);
    return ok ? 0 : actctx_err_to_nt(err);
}

static WINAPI NTSTATUS tt_RtlQueryInformationActiveActivationContext(ULONG cls, void *buf, SIZE_T size, SIZE_T *retlen)
{
    return tt_RtlQueryInformationActivationContext(QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX, nullptr, nullptr, cls, buf, size, retlen);
}

static NTSTATUS rtl_find_actctx_section_string_impl(ULONG flags, const void *ext, ULONG id,
    const UNICODE_STRING *str, void *data, bool probe_str)
{
    if (!str) return (NTSTATUS)0xC000000D;
    std::u16string s;
    if (probe_str) {
        NTSTATUS pst = 0;
        if (!tt_probe_unicode_string(str, s, &pst)) return pst;
    } else {
        if ((str->Length & 1u) != 0 || str->Length > str->MaximumLength) return (NTSTATUS)0xC000000D;
        if (str->Length > 0) {
            if (!str->Buffer) return (NTSTATUS)0xC000000D;
            s.assign(reinterpret_cast<const char16_t *>(str->Buffer), str->Length / 2);
        }
    }
    DWORD saved = tt_get_last_error();
    KEYED_DATA dummy_kd = {};
    dummy_kd.cbSize = sizeof dummy_kd;
    ULONG eff_flags = data ? flags : (flags & ~(ULONG)FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX);
    BOOL ok = tt_FindActCtxSectionStringW(eff_flags, ext, id, (LPCWSTR)s.c_str(), data ? data : &dummy_kd);
    DWORD err = tt_get_last_error();
    tt_set_last_error(saved);
    return ok ? 0 : actctx_err_to_nt(err);
}

static WINAPI NTSTATUS tt_RtlFindActivationContextSectionString(ULONG flags, const void *ext, ULONG id,
    const UNICODE_STRING *str, void *data)
{
    return rtl_find_actctx_section_string_impl(flags, ext, id, str, data, true);
}

NTSTATUS tt_rtl_find_actctx_section_string_internal(ULONG flags, const void *ext_guid, ULONG section_id, const void *str_us, void *out_data)
{
    return rtl_find_actctx_section_string_impl(flags, ext_guid, section_id, (const UNICODE_STRING *)str_us, out_data, false);
}

static WINAPI NTSTATUS tt_RtlFindActivationContextSectionGuid(ULONG flags, const void *ext, ULONG id,
    const void *guid, void *data)
{
    DWORD saved = tt_get_last_error();
    BOOL ok = tt_FindActCtxSectionGuid(flags, ext, id, guid, data);
    DWORD err = tt_get_last_error();
    tt_set_last_error(saved);
    return ok ? 0 : actctx_err_to_nt(err);
}

static WINAPI NTSTATUS tt_RtlQueryActivationContextApplicationSettings(DWORD flags, void *h,
    const WCHAR *ns, const WCHAR *name, WCHAR *buf, SIZE_T size, SIZE_T *retlen)
{
    NTSTATUS pst = 0;
    if (retlen && !tt_probe_write_range(retlen, sizeof(SIZE_T), &pst)) return pst;
    if (size > SIZE_MAX / sizeof(WCHAR)) return (NTSTATUS)0xC000000D;
    if (buf && size && !tt_probe_write_range(buf, size * sizeof(WCHAR), &pst)) return pst;
    std::u16string ns_s, name_s;
    bool oom = false;
    if (ns && !tt_peek_guest_wstr(ns, ns_s, false, &oom))
        return oom ? (NTSTATUS)0xC0000017 : (NTSTATUS)0xC0000005;
    if (name && !tt_peek_guest_wstr(name, name_s, false, &oom))
        return oom ? (NTSTATUS)0xC0000017 : (NTSTATUS)0xC0000005;
    DWORD saved = tt_get_last_error();
    BOOL ok = tt_QueryActCtxSettingsW(flags, (HANDLE)h,
        ns ? (const WCHAR *)ns_s.c_str() : nullptr,
        name ? (const WCHAR *)name_s.c_str() : nullptr, buf, size, retlen);
    DWORD err = tt_get_last_error();
    tt_set_last_error(saved);
    return ok ? 0 : actctx_err_to_nt(err);
}

TT_EXPORTS("kernel32", actctx,
    TT_X(CreateActCtxW), TT_X(CreateActCtxA), TT_X(AddRefActCtx), TT_X(ReleaseActCtx), TT_X(ZombifyActCtx), TT_X(ActivateActCtx),
    TT_X(DeactivateActCtx), TT_X(GetCurrentActCtx), TT_X(QueryActCtxW), TT_X(QueryActCtxSettingsW), TT_X(FindActCtxSectionStringW),
    TT_X(FindActCtxSectionStringA), TT_X(FindActCtxSectionGuid))
TT_EXPORTS("ntdll", actctx_nt,
    TT_X(RtlFreeThreadActivationContextStack), TT_X(RtlFreeActivationContextStack),
    TT_X(RtlCreateActivationContext), TT_X(RtlAddRefActivationContext), TT_X(RtlReleaseActivationContext),
    TT_X(RtlZombifyActivationContext), TT_X(RtlActivateActivationContext), TT_X(RtlActivateActivationContextEx),
    TT_X(RtlActivateActivationContextUnsafeFast), TT_X(RtlDeactivateActivationContext),
    TT_X(RtlDeactivateActivationContextUnsafeFast), TT_X(RtlGetActiveActivationContext),
    TT_X(RtlIsActivationContextActive), TT_X(RtlQueryInformationActivationContext),
    TT_X(RtlQueryInformationActiveActivationContext), TT_X(RtlFindActivationContextSectionString),
    TT_X(RtlFindActivationContextSectionGuid), TT_X(RtlQueryActivationContextApplicationSettings))
