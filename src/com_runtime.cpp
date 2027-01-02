/*
 * COM activation and the object-binding runtime (ole32/combase):
 *
 *  - CoRegisterClassObject / CoRevokeClassObject / CoResumeClassObjects / CoSuspendClassObjects:
 *    class objects a program publishes. Registrations belong to the apartment that made them and
 *    die with it (CoUninitialize), as on Windows.
 *  - CoGetClassObject / CoCreateInstance(Ex): registered class objects first, then Titania's builtin
 *    classes, then in-process servers from the registry (HKCU, then HKLM Software\Classes\CLSID\
 *    {clsid}\InprocServer32, honouring TreatAs), loaded with LoadLibraryExW and asked through
 *    DllGetClassObject. Aggregation is passed through to the server's factory.
 *    CoFreeUnusedLibraries(Ex) unloads servers whose DllCanUnloadNow agrees.
 *  - CoLockObjectExternal, CreateBindCtx (IBindCtx with bound objects, bind options and the object
 *    parameter table) and GetRunningObjectTable (a process-wide running object table).
 *
 * Out-of-process servers (CLSCTX_LOCAL_SERVER): class objects registered for it are published to
 * the other processes of the prefix, and activation of a LocalServer32 class asks the process that
 * published it or starts the server (src/orpc.cpp).
 */
#include "sxs_com.h"
#include "titania.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/box_vec.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include <unordered_map>
#include "util/filetime.h"
#include "util/guid.h"
#include <new>
#include "com.h"
#include "istream.h"
#include "orpc.h"
#include "rpc_server_flag.h"
#include "com_server.h"
#include "com_mta_retire.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/com_slots.h"
#include "util/fd_io.h"
#include "util/open_eintr.h"
#include "util/readdir.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/win_id.h"
#include <memory>
#include "util/memory_fault.h"
#include "util/plain_lock.h"
#include "util/try_alloc.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/ascii.h"
#include "util/guid_hash.h"
#include "util/reg_internal.h"
#include <unordered_set>
#include <pthread.h>

bool tt_pointer_moniker_is_null(void *mk);   /* ole32_moniker.cpp */
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

WINAPI long tt_com_apartment(void);                                                       /* misc.cpp */
bool tt_trace_budget(unsigned *n, const char *what);                               /* process.cpp */
WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
HRESULT tt_com_builtin_create_instance(const GUID &clsid, tt::IUnknown *outer, const GUID &iid, void **out);

#define CO_E_NOTINITIALIZED       ((HRESULT)0x800401F0)
#define CO_E_ERRORINDLL           ((HRESULT)0x800401F9)
#define CO_E_OBJNOTREG            ((HRESULT)0x800401FB)
#define RPC_X_INVALID_BOUND_HR    ((HRESULT)0x800706C6)
#define CO_E_SERVER_EXEC_FAILURE  ((HRESULT)0x80080005)
#define RPC_E_WRONG_THREAD        ((HRESULT)0x8001010E)
#define MK_E_UNAVAILABLE          ((HRESULT)0x800401E3)
#define MK_S_MONIKERALREADYREGISTERED ((HRESULT)0x000401E7)
#define E_UNEXPECTED              ((HRESULT)0x8000FFFF)
enum : DWORD { CLSCTX_INPROC_SERVER = 1, CLSCTX_INPROC_HANDLER = 2, CLSCTX_LOCAL_SERVER = 4, CLSCTX_REMOTE_SERVER = 0x10 };
enum : DWORD { REGCLS_SINGLEUSE = 0, REGCLS_MULTIPLEUSE = 1, REGCLS_MULTI_SEPARATE = 2, REGCLS_SUSPENDED = 4 };
typedef HANDLE HKEY;
static int wcs_cmp(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) { a++; b++; } return (int)*a - (int)*b; }
static HRESULT hresult_from_win32(DWORD e) { return e ? (HRESULT)((e & 0xFFFF) | 0x80070000u) : S_OK; }

namespace {
TT_GUID(IID_IBindCtx, 0x0000000e, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IRunningObjectTable, 0x00000010, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumMoniker, 0x00000102, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMoniker, 0x0000000f, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumString, 0x00000101, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
template <size_t N> struct ApiLit {
    char s[N];
    constexpr ApiLit(const char (&p)[N]) { for (size_t i = 0; i < N; i++) s[i] = p[i]; }
};
template <ApiLit Dll, ApiLit Name> inline void *api_slot_raw()
{
    static void *slot = nullptr;
    return tt_cached_builtin(&slot, Dll.s, Name.s);
}
template <class F, ApiLit Dll, ApiLit Name> inline F api() { return (F)api_slot_raw<Dll, Name>(); }
}

#include "com_moniker.h"
#include "util/fnv1a.h"
using namespace ttcom;

/* ------------------------------------------------------------------ registered class objects */

namespace {
struct reg_class { GUID clsid; tt::IUnknown *obj; DWORD ctx, flags, cookie; long apt; bool used; int in_use = 0; bool revoked = false; };
pthread_rwlock_t classes_lock = PTHREAD_RWLOCK_INITIALIZER;
std::unordered_map<DWORD, reg_class> classes;
std::unordered_map<GUID, std::vector<DWORD>, tt::GuidHash> classes_by_clsid;
int classes_live_count;                                     /* atomic mirror of classes.size() for lock-free empty fast path */
int classes_retired_pending;                                /* revoked reg_class entries waiting for off-TERM_STK drain */
DWORD next_cookie;
bool local_suspended;                                       /* CoSuspendClassObjects */

void classes_erase_locked(std::unordered_map<DWORD, reg_class>::iterator it)
{
    DWORD ck = it->first;
    auto git = classes_by_clsid.find(it->second.clsid);
    if (git != classes_by_clsid.end()) {
        auto &v = git->second;
        for (size_t i = 0; i < v.size(); i++) {
            if (v[i] == ck) { v.erase(v.begin() + (long)i); break; }
        }
        if (v.empty()) classes_by_clsid.erase(git);
    }
    classes.erase(it);
    __atomic_store_n(&classes_live_count, (int)classes.size(), __ATOMIC_RELEASE);
}

static void com_release_thunk(void *arg)
{
    if (!tt_probe_com_slots(arg, { 2 }, false)) return;
    tt::AppCall app;
    static_cast<tt::IUnknown *>(arg)->Release();
}
static void com_disconnect_obj_thunk(void *arg)
{
    typedef HRESULT (WINAPI *disc_t)(tt::IUnknown *, DWORD);
    if (auto disc = api<disc_t, "ole32", "CoDisconnectObject">())
        disc(static_cast<tt::IUnknown *>(arg), 0);
}
struct ComStubVtbl {
    void *qi, *addref, *release, *connect;
    void (WINAPI *disconnect)(void *);
};
struct ComStubObj { const ComStubVtbl *lpVtbl; };
static void com_stub_disconnect_thunk(void *arg)
{
    if (!tt_probe_com_slots(arg, { 4 }, true)) return;
    auto *s = static_cast<ComStubObj *>(arg);
    size_t v = 0, f = 0;
    if (!tt_peek_word((const size_t *)&s->lpVtbl, &v) || !v ||
        !tt_peek_word((const size_t *)&((const ComStubVtbl *)v)->disconnect, &f) || !f ||
        !tt_code_callable((const void *)f))
        return;
    tt::AppCall app;
    ((void (WINAPI *)(void *))f)(s);
}
}
extern "C" void tt_com_safe_release(void *unk)
{
    if (!unk) return;
    DWORD code = 0;
    tt_seh_guard(com_release_thunk, unk, tt::memory_fault, nullptr, &code);
}
extern "C" void tt_com_safe_disconnect(void *stub)
{
    if (!stub) return;
    DWORD code = 0;
    tt_seh_guard(com_stub_disconnect_thunk, stub, tt::memory_fault, nullptr, &code);
}
extern "C" void tt_com_safe_disconnect_object(void *unk)
{
    if (!unk) return;
    DWORD code = 0;
    tt_seh_guard(com_disconnect_obj_thunk, unk, tt::memory_fault, nullptr, &code);
}
extern "C" WINAPI __attribute__((noinline, no_stack_protector)) bool tt_com_qi_begin(const GUID *piid, void **out, GUID *out_iid)
{
    uintptr_t oa = (uintptr_t)out;
    if (!oa || oa + sizeof(void *) - 1 < oa) return false;
    if (!tt_poke(out, (void *)nullptr)) return false;
    uintptr_t ia = (uintptr_t)piid;
    if (!ia || ia + sizeof(GUID) - 1 < ia) return false;
    int64_t lo = 0, hi = 0;
    if (!tt_peek_i64(piid, &lo) || !tt_peek_i64((const char *)piid + 8, &hi)) return false;
    memcpy(out_iid, &lo, 8);
    memcpy((char *)out_iid + 8, &hi, 8);
    return true;
}
extern "C" WINAPI __attribute__((noinline, no_stack_protector)) bool tt_com_qi_publish(void **out, void *iface)
{
    uintptr_t oa = (uintptr_t)out;
    if (!oa || oa + sizeof(void *) - 1 < oa) return false;
    return tt_poke(out, iface);
}
extern "C" WINAPI __attribute__((noinline, no_stack_protector)) HRESULT tt_com_qi_publish_ref(void **out, void *iface, void *rollback)
{
    if (tt_com_qi_publish(out, iface)) return S_OK;
    if (rollback) static_cast<tt::IUnknown *>(rollback)->Release();
    return E_POINTER;
}
extern "C" WINAPI __attribute__((noinline, no_stack_protector)) HRESULT tt_com_qi_check(const GUID *piid, void **out,
                                                                                        const GUID *const *iids, size_t count,
                                                                                        bool allow_iunknown)
{
    GUID g{};
    if (!tt_com_qi_begin(piid, out, &g)) return E_POINTER;
    if (allow_iunknown && g == IID_IUnknown) return S_OK;
    for (size_t i = 0; i < count; i++) {
        if (g == *iids[i]) return S_OK;
    }
    return E_NOINTERFACE;
}
extern "C" WINAPI __attribute__((noinline, no_stack_protector)) HRESULT tt_com_qi_check1(const GUID *piid, void **out,
                                                                                         const GUID *iid0, bool allow_iunknown)
{
    GUID g{};
    if (!tt_com_qi_begin(piid, out, &g)) return E_POINTER;
    if ((allow_iunknown && g == IID_IUnknown) || (iid0 && g == *iid0)) return S_OK;
    return E_NOINTERFACE;
}
extern "C" WINAPI __attribute__((noinline, no_stack_protector)) bool tt_com_outer_slot_ok(const tt::IUnknown *u, size_t slot)
{
    if (!u || !tt_mem_readable(u, sizeof(void *))) return false;
    void *vtbl = nullptr;
    if (!tt_peek_ptr(u, &vtbl) || !vtbl) return false;
    if (!tt_mem_readable(vtbl, (slot + 1) * sizeof(void *))) return false;
    void *fn = nullptr;
    if (!tt_peek_ptr(static_cast<const uint8_t *>(vtbl) + slot * sizeof(void *), &fn)) return false;
    return ::tt_code_callable(fn);
}
extern "C" WINAPI __attribute__((noinline, no_stack_protector)) HRESULT tt_com_outer_qi(tt::IUnknown *o, const GUID *piid, void **out)
{
    if (!tt_com_outer_slot_ok(o, 0)) {
        if (out) tt_com_qi_publish(out, nullptr);
        return E_FAIL;
    }
    tt::AppCall app;
    return o->QueryInterface(*piid, out);
}
namespace {
void disconnect_and_release(tt::IUnknown *o)
{
    /* Windows disconnects the class object (CoDisconnectObject: a custom marshaler gets
     * IMarshal::DisconnectObject) before its registration reference goes */
    tt_com_safe_disconnect_object(o);
    tt_com_safe_release(o);
}
void unpin_class_reap(DWORD cookie)
{
    tt::IUnknown *drop = nullptr;
    {
        tt::SysvScopedWrLock l(classes_lock);
        auto it = classes.find(cookie);
        if (it != classes.end() && it->second.revoked && __atomic_load_n(&it->second.in_use, __ATOMIC_SEQ_CST) == 0) {
            drop = it->second.obj;
            classes_erase_locked(it);
        }
    }
    if (drop) disconnect_and_release(drop);
}
void drain_retired_classes()
{
    if (__builtin_expect(__atomic_load_n(&classes_retired_pending, __ATOMIC_ACQUIRE) == 0, 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    for (;;) {
        tt::IUnknown *drop = nullptr;
        bool more = false;
        {
            tt::SysvScopedWrLock l(classes_lock);
            __atomic_store_n(&classes_retired_pending, 0, __ATOMIC_SEQ_CST);
            for (auto it = classes.begin(); it != classes.end(); ++it) {
                if (!it->second.revoked) continue;
                if (!drop && __atomic_load_n(&it->second.in_use, __ATOMIC_SEQ_CST) == 0) {
                    drop = it->second.obj;
                    classes_erase_locked(it);
                    /* check if any other revoked entries remain */
                    for (auto jt = classes.begin(); jt != classes.end(); ++jt) {
                        if (jt->second.revoked) { more = true; break; }
                    }
                    break;
                }
                more = true;
            }
            if (more)
                __atomic_store_n(&classes_retired_pending, 1, __ATOMIC_RELEASE);
        }
        if (!drop) break;
        disconnect_and_release(drop);
        if (!more) break;
    }
}
void unpin_class_unwind(void *p)
{
    auto *c = static_cast<reg_class *>(p);
    if (!c) return;
    /* at_end=true runs under tt_nosuspend >= 1 even on SEH/longjmp unwind: decrement
     * c->in_use first (never touching c afterward) then flag global classes_retired_pending
     * so any concurrent revoke seeing in_use > 0 runs strictly before our flag update and
     * off-lock callers reap it safely. */
    __atomic_sub_fetch(&c->in_use, 1, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&classes_retired_pending, 1, __ATOMIC_SEQ_CST);
}
/* a registration activations can still get: CoSuspendClassObjects (and CoReleaseServerProcess at 0) hides a local
 * server's class object as REGCLS_SUSPENDED does, also from its own process (Windows 10 1709+); classes_lock held */
bool active_locked(const reg_class &c)
{
    return !c.revoked && !(c.flags & REGCLS_SUSPENDED) && !c.used && !(local_suspended && (c.ctx & CLSCTX_LOCAL_SERVER));
}
/* whether another live local-server registration of clsid remains; classes_lock held */
bool local_registered_locked(const GUID &clsid)
{
    auto git = classes_by_clsid.find(clsid);
    if (git == classes_by_clsid.end()) return false;
    for (DWORD ck : git->second) {
        auto it = classes.find(ck);
        if (it == classes.end()) continue;
        const reg_class &c = it->second;
        if (!c.revoked && (c.ctx & CLSCTX_LOCAL_SERVER) && !(c.flags & REGCLS_SUSPENDED) && !c.used) return true;
    }
    return false;
}
/* the registration an activation from apartment `apt` gets: the newest one that serves `ctx`. While that one is
 * suspended the class counts as not registered, older registrations do not step in (recorded on Windows 11);
 * classes_lock held */
reg_class *pick_locked(const GUID &clsid, DWORD ctx, long apt)
{
    auto git = classes_by_clsid.find(clsid);
    if (git == classes_by_clsid.end()) return nullptr;
    for (auto ck = git->second.rbegin(); ck != git->second.rend(); ++ck) {
        auto it = classes.find(*ck);
        if (it == classes.end()) continue;
        reg_class &c = it->second;
        if (c.revoked || c.used || !(c.ctx & ctx)) continue;
        if (c.apt != apt && !(c.ctx & ctx & CLSCTX_LOCAL_SERVER)) continue;   /* in-process activation stays in the apartment */
        return active_locked(c) ? &c : nullptr;
    }
    return nullptr;
}
bool single_use(const reg_class &c) { return (c.flags & (REGCLS_MULTIPLEUSE | REGCLS_MULTI_SEPARATE)) == REGCLS_SINGLEUSE; }
/* a registered class object visible to apartment `apt` for `ctx`, referenced outside classes_lock */
tt::IUnknown *find_registered(const GUID &clsid, DWORD ctx, long apt, long *reg_apt_out = nullptr)
{
    drain_retired_classes();
    if (__builtin_expect(__atomic_load_n(&classes_live_count, __ATOMIC_ACQUIRE) == 0, 1)) return nullptr;
    reg_class *pinned_c = nullptr;
    tt::IUnknown *obj = nullptr;
    DWORD cookie = 0;
    long found_apt = apt;
    bool unpublish = false;
    bool need_wr = false;
    tt::UnwindUndo pin_u(nullptr, unpin_class_unwind, /*at_end=*/true);
    {
        tt::SysvScopedRdLock l(classes_lock);
        if (reg_class *c = pick_locked(clsid, ctx, apt)) {
            if (single_use(*c)) need_wr = true;
            else {
                __atomic_add_fetch(&c->in_use, 1, __ATOMIC_ACQ_REL);
                pin_u.held(c);
                pinned_c = c;
                obj = c->obj;
                cookie = c->cookie;
                found_apt = c->apt;
            }
        }
    }
    if (need_wr) {
        tt::SysvScopedWrLock l(classes_lock);
        if (reg_class *c = pick_locked(clsid, ctx, apt)) {
            if (single_use(*c)) {
                c->used = true;
                if ((c->ctx & CLSCTX_LOCAL_SERVER) && !local_registered_locked(clsid)) unpublish = true;
            }
            __atomic_add_fetch(&c->in_use, 1, __ATOMIC_ACQ_REL);
            pin_u.held(c);
            pinned_c = c;
            obj = c->obj;
            cookie = c->cookie;
            found_apt = c->apt;
        }
    }
    if (unpublish) orpc::publish_class(clsid, false);
    if (!obj) return nullptr;
    if (reg_apt_out) *reg_apt_out = found_apt;
    bool added = tt::com_addref_safe(obj);
    bool maybe_dead = false;
    {
        tt::SysvScopedRdLock l(classes_lock);
        pin_u.end();
        if (__atomic_sub_fetch(&pinned_c->in_use, 1, __ATOMIC_SEQ_CST) == 0 && pinned_c->revoked) {
            __atomic_add_fetch(&classes_retired_pending, 1, __ATOMIC_RELEASE);
            maybe_dead = true;
        }
    }
    if (maybe_dead) unpin_class_reap(cookie);
    return added ? obj : nullptr;
}
}

/* a class object for another process's CLSCTX_LOCAL_SERVER activation (src/orpc.cpp): the registering
 * apartment in *apt; a REGCLS_SINGLEUSE registration serves once and is unpublished */
tt::IUnknown *tt_com_remote_class(const GUID &clsid, const GUID &iid, long *apt, HRESULT *hr)
{
    (void)iid;
    drain_retired_classes();
    reg_class *pinned_c = nullptr;
    tt::IUnknown *obj = nullptr;
    DWORD cookie = 0;
    bool unpublish = false;
    tt::UnwindUndo pin_u(nullptr, unpin_class_unwind, /*at_end=*/true);
    {
        tt::SysvScopedWrLock l(classes_lock);
        if (reg_class *c = pick_locked(clsid, CLSCTX_LOCAL_SERVER, -1)) {
            if (single_use(*c)) c->used = true;
            __atomic_add_fetch(&c->in_use, 1, __ATOMIC_ACQ_REL);
            pin_u.held(c);
            pinned_c = c; obj = c->obj; cookie = c->cookie; *apt = c->apt;
            unpublish = !local_registered_locked(clsid);
        }
    }
    if (obj) {
        bool added = tt::com_addref_safe(obj);
        bool maybe_dead = false;
        {
            tt::SysvScopedRdLock l(classes_lock);
            pin_u.end();
            if (__atomic_sub_fetch(&pinned_c->in_use, 1, __ATOMIC_SEQ_CST) == 0 && pinned_c->revoked) {
                __atomic_add_fetch(&classes_retired_pending, 1, __ATOMIC_RELEASE);
                maybe_dead = true;
            }
        }
        if (maybe_dead) unpin_class_reap(cookie);
        if (!added) obj = nullptr;
    }
    if (unpublish) orpc::publish_class(clsid, false);
    if (!obj) *hr = REGDB_E_CLASSNOTREG;
    return obj;
}

void tt_winrt_apartment_ended(long apt);   /* src/winrt.cpp */
static void com_unload_all_servers(void);
void tt_com_revoke_apartment(long apt)
{
    drain_retired_classes();
    tt_winrt_apartment_ended(apt);
    struct DropVec {
        std::vector<tt::IUnknown *> v;
        static void drain(void *p)
        {
            auto *d = static_cast<DropVec *>(p);
            if (!d) return;
            if (!tt_unwind_ending && !d->v.empty()) {
                tt::UnwindUndo retry(d, drain, false, true);
                while (!d->v.empty()) {
                    tt::IUnknown *o = d->v.back();
                    d->v.pop_back();
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt_com_safe_release(o);
                }
                retry.end();
            }
            delete d;
        }
    };
    DropVec *drop = nullptr;
    {
        std::vector<GUID> unpublish;
        {
            tt::SysvScopedWrLock l(classes_lock);
            for (auto it = classes.begin(); it != classes.end();) {
                if (!it->second.revoked && it->second.apt == apt) {
                    it->second.revoked = true;
                    GUID g = it->second.clsid;
                    bool local = (it->second.ctx & CLSCTX_LOCAL_SERVER) != 0;
                    if (__atomic_load_n(&it->second.in_use, __ATOMIC_SEQ_CST) == 0 &&
                        (drop || (drop = new (std::nothrow) DropVec())) &&
                        tt::try_vec_grow(drop->v, drop->v.size() + 1u)) {
                        drop->v.push_back(it->second.obj);
                        auto cur = it++;
                        classes_erase_locked(cur);
                    } else {
                        __atomic_store_n(&classes_retired_pending, 1, __ATOMIC_RELEASE);
                        ++it;
                    }
                    if (local && !local_registered_locked(g) && tt::try_vec_grow(unpublish, unpublish.size() + 1u))
                        unpublish.push_back(g);
                } else ++it;
            }
        }
        for (const GUID &g : unpublish) orpc::publish_class(g, false);
    }
    tt::UnwindUndo drop_u(drop, DropVec::drain, false, true);
    orpc::apartment_ended(apt);
    { extern void tt_marshal_revoke_apartment(long apt); tt_marshal_revoke_apartment(apt); }
    { extern void tt_oleclip_apartment_teardown(long apt); tt_oleclip_apartment_teardown(apt); }
    drop_u.end();
    DropVec::drain(drop);                                            /* outside the lock: Release may re-enter COM */
    extern bool tt_com_has_any_apartment(void);
    if (!tt_com_has_any_apartment()) com_unload_all_servers();
}

static WINAPI HRESULT tt_CoRevokeClassObject(DWORD cookie);
static WINAPI HRESULT tt_CoRegisterClassObject(const GUID *clsid, tt::IUnknown *obj, DWORD ctx, DWORD flags, DWORD *cookie)
{
    tt_com_mta_drain_retired_inline();
    drain_retired_classes();
    long apt = tt_com_apartment();
    if (apt < 0) return CO_E_NOTINITIALIZED;   /* before the arguments */
    if ((ctx & ~0x3Fu) || (flags & ~0x1Fu) || ((flags & 3u) == 3u)) return E_INVALIDARG;
    if (!cookie || !obj || !clsid) return E_INVALIDARG;
    GUID local_clsid;
    if (!tt_peek_copy(&local_clsid, clsid, sizeof(local_clsid)) || !tt_mem_writable(cookie, sizeof(DWORD))) return E_INVALIDARG;
    if (!tt_probe_com_iface(obj, 3, true)) return E_INVALIDARG;
    if (!tt::com_poke_u32_ms((uint32_t *)cookie, 0u)) return E_INVALIDARG;
    if (flags & REGCLS_MULTIPLEUSE) ctx |= CLSCTX_INPROC_SERVER;   /* MULTIPLEUSE implies in-process use */
    { tt::AppCall app; obj->AddRef(); }
    DWORD k = 0;
    bool publish = false;
    bool oom = false;
    {
        tt::SysvScopedWrLock l(classes_lock);
        do { k = ++next_cookie; } while (!k || classes.count(k));
        auto git = classes_by_clsid.find(local_clsid);
        bool created_g = false;
        if (git == classes_by_clsid.end()) {
            if (!tt::try_hash_insert_probe(classes_by_clsid)) { oom = true; }
            else {
                git = classes_by_clsid.emplace(local_clsid, std::vector<DWORD>()).first;
                created_g = true;
            }
        }
        if (!oom && !tt::try_vec_grow(git->second, git->second.size() + 1u)) {
            if (created_g) classes_by_clsid.erase(git);
            oom = true;
        }
        if (!oom && !tt::try_hash_insert_probe(classes)) {
            if (created_g) classes_by_clsid.erase(git);
            oom = true;
        }
        if (!oom) {
            classes.emplace(k, reg_class{ local_clsid, obj, ctx, flags, k, apt, false, 0, false });
            git->second.push_back(k);
            __atomic_store_n(&classes_live_count, (int)classes.size(), __ATOMIC_RELEASE);
            publish = (ctx & CLSCTX_LOCAL_SERVER) && !(flags & REGCLS_SUSPENDED) && !local_suspended;
        }
    }
    if (oom) {
        tt_com_safe_release(obj);
        return E_OUTOFMEMORY;
    }
    tt::UnwindUndo reg_undo((void *)(uintptr_t)k, [](void *cookie_id) { tt_CoRevokeClassObject((DWORD)(uintptr_t)cookie_id); });
    if (apt > 0) orpc::prepare_apartment();   /* cross-apartment & cross-process activations run in this STA */
    if (ctx & CLSCTX_LOCAL_SERVER) tt_rpc_server_start();
    if (publish) orpc::publish_class(local_clsid, true);
    reg_undo.end();
    if (!tt::com_poke_u32_ms((uint32_t *)cookie, k)) {
        tt_CoRevokeClassObject(k);
        return E_INVALIDARG;
    }
    return S_OK;
}
static WINAPI HRESULT tt_CoRevokeClassObject(DWORD cookie)
{
    tt_com_mta_drain_retired_inline();
    drain_retired_classes();
    long apt = tt_com_apartment();
    if (apt < 0) return CO_E_NOTINITIALIZED;
    tt::IUnknown *o = nullptr;
    GUID g = {};
    bool unpublish = false;
    {
        tt::SysvScopedWrLock l(classes_lock);
        auto it = classes.find(cookie);
        /* revoked before: S_OK again; a cookie that was never given out: an error */
        if (it == classes.end()) return cookie && cookie <= next_cookie ? S_OK : CO_E_OBJNOTREG;
        /* another apartment gets S_OK too (XP: RPC_E_WRONG_THREAD), but the class object stays registered */
        if (it->second.revoked || it->second.apt != apt) return S_OK;
        it->second.revoked = true;
        g = it->second.clsid;
        bool local = (it->second.ctx & CLSCTX_LOCAL_SERVER) != 0;
        if (__atomic_load_n(&it->second.in_use, __ATOMIC_SEQ_CST) == 0) {
            o = it->second.obj;
            classes_erase_locked(it);
        }
        unpublish = local && !local_registered_locked(g);
    }
    if (unpublish) orpc::publish_class(g, false);
    if (o) disconnect_and_release(o);
    return S_OK;
}
static WINAPI HRESULT tt_CoResumeClassObjects(void)
{
    tt_com_mta_drain_retired_inline();
    drain_retired_classes();
    std::vector<GUID> pub;
    bool pending = false;
    {
        tt::SysvScopedWrLock l(classes_lock);
        /* no local server registered as suspended: Windows' request to the service control manager is empty and fails;
         * in-process registrations stay suspended, what CoSuspendClassObjects hid is back all the same */
        size_t pub_cnt = 0;
        for (auto &kv : classes) {
            const reg_class &c = kv.second;
            if (c.revoked) continue;
            if ((c.ctx & CLSCTX_LOCAL_SERVER) && (c.flags & REGCLS_SUSPENDED)) pending = true;
            if ((c.ctx & CLSCTX_LOCAL_SERVER) && !c.used) pub_cnt++;
        }
        if (pub_cnt && !tt::try_vec_grow(pub, pub_cnt))
            return E_OUTOFMEMORY;
        for (auto &kv : classes) {
            reg_class &c = kv.second;
            if (c.revoked) continue;
            if (pending) c.flags &= ~REGCLS_SUSPENDED;
            if ((c.ctx & CLSCTX_LOCAL_SERVER) && !c.used) pub.push_back(c.clsid);
        }
        local_suspended = false;
    }
    for (const GUID &g : pub) orpc::publish_class(g, true);
    return pending ? S_OK : RPC_X_INVALID_BOUND_HR;
}
/* also what CoReleaseServerProcess does when the count reaches zero: new activations start a new server */
static WINAPI HRESULT tt_CoSuspendClassObjects(void)
{
    tt_com_mta_drain_retired_inline();
    std::vector<GUID> pub;
    {
        tt::SysvScopedWrLock l(classes_lock);
        size_t pub_cnt = 0;
        for (auto &kv : classes)
            if (!kv.second.revoked && (kv.second.ctx & CLSCTX_LOCAL_SERVER)) pub_cnt++;
        if (pub_cnt && !tt::try_vec_grow(pub, pub_cnt))
            return E_OUTOFMEMORY;
        local_suspended = true;
        for (auto &kv : classes) {
            reg_class &c = kv.second;
            if (!c.revoked && (c.ctx & CLSCTX_LOCAL_SERVER)) pub.push_back(c.clsid);
        }
    }
    for (const GUID &g : pub) orpc::publish_class(g, false);
    return S_OK;
}

/* ------------------------------------------------------------------ in-process servers from the registry */

namespace {
enum : uint8_t { SRV_MOD_STA = 1, SRV_MOD_FREE = 2, SRV_MOD_BOTH = 4 };
struct server_dll { HMODULE mod; bool probing = false; bool used = false; uint8_t models = 0; uint64_t ok_since_100ns = 0; };
pthread_mutex_t servers_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<server_dll> servers;

void guid_key(const GUID &g, WCHAR *out, const char *prefix, const char *suffix)
{
    char gbuf[40], b[160];
    tt_guid_format_a(g, gbuf, sizeof gbuf, true, true);
    snprintf(b, sizeof b, "%s%s%s", prefix, gbuf, suffix);
    for (int i = 0;; i++) { out[i] = (WCHAR)(unsigned char)b[i]; if (!b[i]) break; }
}
/* the default value of HKCR\CLSID\{clsid}\<sub>: the merged view, per-user registrations first (src/registry.cpp) */
bool class_value_view(const GUID &clsid, const char *sub, DWORD rrf_view, WCHAR *out, DWORD bytes)
{
    WCHAR key[160];
    guid_key(clsid, key, "CLSID\\", sub);
    DWORD n = bytes;
    return !tt_reg_internal_get_value((HANDLE)(ULONG_PTR)0x80000000 /* HKCR */, (const char16_t *)key, nullptr, 0x2u | rrf_view, nullptr, out, &n) && out[0];
}
bool class_value(const GUID &clsid, const char *sub, WCHAR *out, DWORD bytes)
{
    return class_value_view(clsid, sub, 0, out, bytes);
}
bool class_value_str(const GUID &clsid, const char *sub, std::u16string &out)
{
    out.clear();
    WCHAR key[160];
    guid_key(clsid, key, "CLSID\\", sub);
    DWORD cb = 0;
    if (tt_reg_internal_get_value((HANDLE)(ULONG_PTR)0x80000000 /* HKCR */, (const char16_t *)key, nullptr, 0x2u, nullptr, nullptr, &cb) || cb < sizeof(WCHAR))
        return false;
    size_t nchars = (cb + sizeof(WCHAR) - 1) / sizeof(WCHAR);
    if (!tt::try_str_reset_resize(out, nchars)) return false;
    DWORD cb2 = (DWORD)(nchars * sizeof(WCHAR));
    if (tt_reg_internal_get_value((HANDLE)(ULONG_PTR)0x80000000 /* HKCR */, (const char16_t *)key, nullptr, 0x2u, nullptr, out.data(), &cb2)) {
        out.clear();
        return false;
    }
    size_t got = cb2 / sizeof(WCHAR);
    if (got > out.size()) got = out.size();
    while (got && out[got - 1] == 0) got--;
    out.resize(got);
    return !out.empty();
}
}
static bool wcs_ieq_ascii(const WCHAR *w, const char *a);
namespace {
uint8_t class_threading_model(const GUID &clsid)
{
    WCHAR key[160], tm[32] = {};
    guid_key(clsid, key, "CLSID\\", "\\InprocServer32");
    DWORD n = sizeof tm;
    if (tt_reg_internal_get_value((HANDLE)(ULONG_PTR)0x80000000 /* HKCR */, (const char16_t *)key, u"ThreadingModel", 0x2u, nullptr, tm, &n) || !tm[0])
        return SRV_MOD_STA;
    if (wcs_ieq_ascii(tm, "free")) return SRV_MOD_FREE;
    if (wcs_ieq_ascii(tm, "both") || wcs_ieq_ascii(tm, "neutral")) return SRV_MOD_BOTH;
    return SRV_MOD_STA;
}
}
bool tt_com_class_value(const GUID &clsid, const char *sub, WCHAR *out, DWORD bytes) { return class_value(clsid, sub, out, bytes); }
bool tt_com_class_value_view(const GUID &clsid, const char *sub, DWORD rrf_view, WCHAR *out, DWORD bytes) { return class_value_view(clsid, sub, rrf_view, out, bytes); }
extern HRESULT tt_orpc_local_class_object_ctx(const GUID &clsid, DWORD ctx, const GUID &iid, void **out);
namespace {
bool parse_guid(const WCHAR *s, GUID *g)
{
    typedef HRESULT (WINAPI *clsidfromstring_t)(const WCHAR *, GUID *);
    return !api<clsidfromstring_t, "ole32", "CLSIDFromString">()(s, g);
}
/* follows TreatAs (bounded: a cycle in the registry must not hang activation) */
GUID treat_as(const GUID &clsid)
{
    GUID cur = clsid;
    for (int i = 0; i < 8; i++) {
        WCHAR v[64]; GUID next;
        if (!class_value(cur, "\\TreatAs", v, sizeof v) || !parse_guid(v, &next) || next == cur) break;
        cur = next;
    }
    return cur;
}
HRESULT server_class_object(WCHAR *path, const GUID &clsid, const GUID &iid, void **out, uint8_t model = SRV_MOD_BOTH);
/* classes every Windows registers for its own system DLLs, served by Titania's builtin DLL or the native one that takes
 * its place (DirectDraw: d7vk, src/proton.cpp), so activation goes through the DLL search like Windows' registry path:
 * CLSID_DirectDraw, CLSID_DirectDraw7, CLSID_DirectDrawClipper; the CLR hosting classes of mscoree.dll (CorRuntimeHost,
 * CLRRuntimeHost and its old {...db01}, CorMetaDataDispenser(Runtime)), whose DllGetClassObject is the installed
 * framework's mscoreei.dll (src/mscoree.cpp; without the framework, loading mscoree.dll installs it or fails) */
const char16_t *system_class_server(const GUID &c)
{
    static const GUID dd = { 0xd7b70ee0, 0x4340, 0x11cf, { 0xb0, 0x63, 0x00, 0x20, 0xaf, 0xc2, 0xcd, 0x35 } },
                      dd7 = { 0x3c305196, 0x50db, 0x11d3, { 0x9c, 0xfe, 0x00, 0xc0, 0x4f, 0xd9, 0x30, 0xc5 } },
                      clip = { 0x593817a0, 0x7db3, 0x11cf, { 0xa2, 0xde, 0x00, 0xaa, 0x00, 0xb9, 0x33, 0x56 } },
                      d3drm = { 0x4516ec41, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } },
                      clr[] = { { 0xcb2f6723, 0xab3a, 0x11d2, { 0x9c, 0x40, 0x00, 0xc0, 0x4f, 0xa3, 0x0a, 0x3e } },
                                { 0x90f1a06e, 0x7712, 0x4762, { 0x86, 0xb5, 0x7a, 0x5e, 0xba, 0x6b, 0xdb, 0x02 } },
                                { 0x90f1a06e, 0x7712, 0x4762, { 0x86, 0xb5, 0x7a, 0x5e, 0xba, 0x6b, 0xdb, 0x01 } },
                                { 0xe5cb7a31, 0x7512, 0x11d2, { 0x89, 0xce, 0x00, 0x80, 0xc7, 0x92, 0xe5, 0xd8 } },
                                { 0x1ec2de53, 0x75cc, 0x11d2, { 0x97, 0x75, 0x00, 0xa0, 0xc9, 0xb4, 0xd5, 0x0c } } };
    if (c == dd || c == dd7 || c == clip) return u"C:\\windows\\system32\\ddraw.dll";
    if (c == d3drm) return u"C:\\windows\\system32\\d3drm.dll";
    for (const GUID &g : clr)
        if (c == g) return u"C:\\windows\\system32\\mscoree.dll";
    return nullptr;
}
struct DefaultHandlerFactory final : tt::Com<DefaultHandlerFactory, IClassFactory> {
    GUID clsid_;
    explicit DefaultHandlerFactory(const GUID &c) : clsid_(c) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IClassFactory)
            return tt::com_publish(out, static_cast<IClassFactory *>(this), this);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID local_iid{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &local_iid)) return E_POINTER;
        typedef HRESULT (WINAPI *f_t)(const GUID *, tt::IUnknown *, const GUID *, void **);
        f_t f = api<f_t, "ole32", "OleCreateDefaultHandler">();
        return f ? f(&clsid_, outer, &local_iid, out) : (HRESULT)0x80040111;
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};
static bool is_ole32_dll_path(const WCHAR *p)
{
    if (!p) return false;
    while (*p == '"') p++;
    const WCHAR *base = p;
    for (const WCHAR *q = p; *q && *q != '"'; q++) if (*q == '\\' || *q == '/') base = q + 1;
    static const char k1[] = "ole32.dll", k2[] = "ole32";
    auto eq = [](const WCHAR *w, const char *a) {
        for (; *a; w++, a++) {
            WCHAR c = *w;
            if (c >= 'A' && c <= 'Z') c += 32;
            if (c != (WCHAR)(unsigned char)*a) return false;
        }
        return *w == 0 || *w == '"';
    };
    return eq(base, k1) || eq(base, k2);
}
HRESULT inproc_from_registry(const GUID &clsid, DWORD ctx, const GUID &iid, void **out)
{
    std::u16string path;
    bool from_handler = false;
    bool found = ((ctx & CLSCTX_INPROC_SERVER) && class_value_str(clsid, "\\InprocServer32", path));
    if (!found && (ctx & CLSCTX_INPROC_HANDLER) && class_value_str(clsid, "\\InprocHandler32", path)) {
        found = true;
        from_handler = true;
    }
    if (!found && (ctx & CLSCTX_INPROC_SERVER)) {
        if (const char16_t *sys = system_class_server(clsid)) {
            path = sys;
            found = true;
        }
    }
    if (!found) {
        if (ctx & CLSCTX_LOCAL_SERVER) {
            HRESULT hr = tt_orpc_local_class_object_ctx(clsid, ctx, iid, out);
            if (hr != REGDB_E_CLASSNOTREG) return hr;
        }
        if (tt_debug) {
            static unsigned com_unreg_n;
            if (tt_trace_budget(&com_unreg_n, "COM unregistered class")) {
                char gbuf[40];
                tt_guid_format_a(clsid, gbuf, sizeof gbuf, false, true);
                TT_TRACE("COM: %s is not registered (context %#x)\n", gbuf, (unsigned)ctx);
            }
        }
        return REGDB_E_CLASSNOTREG;
    }
    uint8_t model = from_handler ? (uint8_t)SRV_MOD_STA : class_threading_model(clsid);
    HRESULT hr = server_class_object((WCHAR *)path.data(), clsid, iid, out, model);
    if (hr == (HRESULT)0x80040111 && from_handler && is_ole32_dll_path((const WCHAR *)path.c_str())) {
        DefaultHandlerFactory *f = new (std::nothrow) DefaultHandlerFactory(clsid);
        if (!f) return E_OUTOFMEMORY;
        hr = f->QueryInterface(iid, out);
        f->Release();
    }
    return hr;
}
HRESULT server_class_object(WCHAR *path, const GUID &clsid, const GUID &iid, void **out, uint8_t model)
{
    WCHAR *p = path;                                        /* "quoted path" */
    if (*p == '"') { p++; for (WCHAR *q = p; *q; q++) if (*q == '"') { *q = 0; break; } }
    typedef HMODULE (WINAPI *loadlib_t)(const WCHAR *, HANDLE, DWORD);
    typedef void *(WINAPI *getproc_t)(HMODULE, const char *);
    typedef DWORD (WINAPI *gle_t)(void);
    HMODULE m = api<loadlib_t, "kernel32", "LoadLibraryExW">()(p, nullptr, 0x8 /* LOAD_WITH_ALTERED_SEARCH_PATH */);
    if (!m) { DWORD e = api<gle_t, "kernel32", "GetLastError">()(); return hresult_from_win32(e ? e : 126); }
    typedef HRESULT (WINAPI *dgco_t)(const GUID &, const GUID &, void **);
    dgco_t dgco = (dgco_t)api<getproc_t, "kernel32", "GetProcAddress">()(m, "DllGetClassObject");
    if (!dgco || !tt_code_callable((const void *)dgco)) { api<BOOL (WINAPI *)(HMODULE), "kernel32", "FreeLibrary">()(m); return CO_E_ERRORINDLL; }
    /* Hold our LoadLibraryExW ref across dgco() so a concurrent CoFreeUnusedLibrariesEx cannot
     * unload the DLL mid-call; register/deduplicate in servers only after dgco() returns. */
    tt::UnwindUndo mod_undo((void *)m, [](void *mp) { api<BOOL (WINAPI *)(HMODULE), "kernel32", "FreeLibrary">()((HMODULE)mp); });
    HRESULT hr;
    { tt::AppCall app; hr = dgco(clsid, iid, out); }
    mod_undo.end();
    bool dup = false;
    {
        tt::SysvScopedLock lk(servers_lock);
        for (server_dll &s : servers) if (s.mod == m) { s.used = true; s.models |= model; s.ok_since_100ns = 0; dup = true; break; }
        if (!dup && tt::try_vec_grow(servers, servers.size() + 1)) servers.push_back({ m, false, true, model, 0 });
    }
    if (dup) api<BOOL (WINAPI *)(HMODULE), "kernel32", "FreeLibrary">()(m);   /* one reference per server is enough */
    return hr;
}
}

TT_GUID(CLSID_InProcFreeMarshaler, 0x0000033a, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
/* the class's server in an activation context's manifest; out of line: std::string */
static __attribute__((noinline)) HRESULT sxs_class_object(const GUID &clsid, const GUID &iid, void **out)
{
    tt_sxs_class c;
    if (clsid == CLSID_InProcFreeMarshaler || !tt_sxs_com_class(clsid, &c)) return REGDB_E_CLASSNOTREG;
    char *win = c.file[0] == '/' ? tt_unix_to_win(c.file.c_str()) : nullptr;
    const char *src = win ? win : c.file.c_str();
    int need = tt_utf8_to_utf16(src, -1, nullptr, 0);
    std::u16string path;
    int n = 0;
    if (need > 0 && tt::try_str_reset_resize(path, (size_t)need)) {
        n = tt_utf8_to_utf16(src, -1, (WCHAR *)path.data(), need);
        if (n > 0) path.resize((size_t)n - 1);
    }
    TT_TRACE("COM: the activation context's server: %s\n", src);
    free(win);
    return n > 0 ? server_class_object((WCHAR *)path.data(), c.clsid, iid, out) : REGDB_E_CLASSNOTREG;
}

static bool is_urlmon_builtin_clsid(const GUID &c)
{
    static const GUID k[] = {
        { 0x79eac9e2, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } }, /* HttpProtocol */
        { 0x79eac9e3, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } }, /* FtpProtocol */
        { 0x79eac9e4, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } }, /* GopherProtocol */
        { 0x79eac9e5, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } }, /* HttpsProtocol */
        { 0x79eac9e6, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } }, /* MkProtocol */
        { 0x79eac9e7, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } }, /* FileProtocol */
    };
    for (const GUID &g : k) if (g.d1 == c.d1 && g == c) return true;
    return false;
}
/* The contexts a built-in class answers to. Only what is recorded is refused (sweep183 q1440.front.*, sweep209
 * q1440.classes.*); INPROC_HANDLER was asked for the five rows without HANDLER, no other class was. */
static DWORD builtin_contexts(const GUID &c)
{
    enum : DWORD { IN = CLSCTX_INPROC_SERVER, HANDLER = CLSCTX_INPROC_HANDLER, LOCAL = CLSCTX_LOCAL_SERVER };
    static const struct { GUID clsid; DWORD ctx; } k[] = {
        { { 0x0002df01, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } }, LOCAL | HANDLER },       /* InternetExplorer */
        { { 0xdf4fcc34, 0x067a, 0x4e0a, { 0x83, 0x52, 0x4a, 0x1a, 0x50, 0x95, 0x34, 0x6e } }, LOCAL },                 /* InternetExplorerManager */
        { { 0xc08afd90, 0xf2a1, 0x11d1, { 0x84, 0x55, 0x00, 0xa0, 0xc9, 0x1f, 0x38, 0x80 } }, LOCAL | HANDLER },       /* ShellBrowserWindow */
        { { 0x000c101c, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } }, LOCAL },                 /* MsiServer */
        { { 0x49bd2028, 0x1523, 0x11d1, { 0xad, 0x79, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } }, LOCAL },                 /* UnsecuredApartment */
        { { 0x4991d34b, 0x80a1, 0x4291, { 0x83, 0xb6, 0x33, 0x28, 0x36, 0x6b, 0x90, 0x97 } }, LOCAL | HANDLER },       /* BackgroundCopyManager */
        { { 0xf087771f, 0xd74f, 0x4c1a, { 0xbb, 0x8a, 0xe1, 0x6a, 0xca, 0x91, 0x24, 0xea } }, IN | HANDLER | LOCAL },  /* its 1.5, 2.0, 2.5, 3.0: */
        { { 0x6d18ad12, 0xbde3, 0x4393, { 0xb3, 0x11, 0x09, 0x9c, 0x34, 0x6e, 0x6d, 0xf9 } }, IN | HANDLER | LOCAL },  /* INPROC_SERVER */
        { { 0x03ca98d6, 0xff5d, 0x49b8, { 0xab, 0xc6, 0x03, 0xdd, 0x84, 0x12, 0x70, 0x20 } }, IN | HANDLER | LOCAL },  /* is not recorded */
        { { 0x659cdea7, 0x489e, 0x11d9, { 0xa9, 0xcd, 0x00, 0x0d, 0x56, 0x96, 0x52, 0x51 } }, IN | HANDLER | LOCAL },
        { { 0xb6c292bc, 0x7c88, 0x41ee, { 0x8b, 0x54, 0x8e, 0xc9, 0x26, 0x17, 0xe5, 0x99 } }, LOCAL | HANDLER },       /* WiaDevMgr2 */
        { { 0x3ad05575, 0x8857, 0x4850, { 0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09 } }, IN | HANDLER | LOCAL },  /* FileOperation */
        { { 0x00021401, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } }, IN | HANDLER | LOCAL },  /* ShellLink: always in this process */
        { { 0x45ba127d, 0x10a8, 0x46ea, { 0x8a, 0xb7, 0x56, 0xea, 0x90, 0x78, 0x94, 0x3c } }, IN | HANDLER | LOCAL },  /* ApplicationActivationManager */
        { { 0x3bee4890, 0x4fe9, 0x4a37, { 0x8c, 0x1e, 0x5e, 0x7e, 0x12, 0x79, 0x1c, 0x1f } }, IN },                   /* SpSharedRecognizer */
        { { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } }, IN },                   /* NetworkListManager */
    };
    for (auto &e : k) if (e.clsid.d1 == c.d1 && e.clsid == c) return e.ctx;
    return IN | HANDLER;
}
static HRESULT builtin_or_dll_class_object(const GUID &clsid, const GUID &iid, void **out)
{
    if (is_urlmon_builtin_clsid(clsid)) {
        WCHAR dll[] = { 'u','r','l','m','o','n','.','d','l','l',0 };
        return server_class_object(dll, clsid, iid, out);
    }
    return tt_com_builtin_class_object(clsid, iid, out);
}
static WINAPI HRESULT co_get_class_object_ms(const GUID &clsid_in, DWORD ctx, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (ctx & CLSCTX_INPROC_SERVER) {   /* registration-free COM: the activation context before everything registered */
        HRESULT hr = sxs_class_object(clsid_in, iid, out);
        if (hr != REGDB_E_CLASSNOTREG) return hr;
    }
    if (ctx & 0x400000u /* CLSCTX_APPCONTAINER */) {
        static const GUID CLSID_GlobalOptions_ac = { 0x0000034b, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        static const GUID CLSID_StdGIT_ac        = { 0x00000323, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        if (clsid_in == CLSID_InProcFreeMarshaler || clsid_in == CLSID_GlobalOptions_ac || clsid_in == CLSID_StdGIT_ac)
            return tt_com_builtin_class_object(clsid_in, iid, out);
        return REGDB_E_CLASSNOTREG;
    }
    long apt = tt_com_apartment();
    long reg_apt = apt;
    tt::IUnknown *reg = find_registered(clsid_in, ctx, apt, &reg_apt);
    if (reg) {
        tt::UnwindUndo reg_undo(reg, [](void *p) { tt_com_safe_release(p); });
        HRESULT hr;
        if (reg_apt != apt) {
            hr = tt_marshal_cross_apt(reg, reg_apt, iid, out);
        } else if (!tt_probe_com_slots(reg, { 0 })) {
            hr = E_FAIL;
        } else {
            tt::AppCall app;
            hr = reg->QueryInterface(iid, out);
        }
        reg_undo.end();
        tt_com_safe_release(reg);
        return hr;
    }
    if (ctx & (CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER)) {
        /* a class of a Microsoft redistributable (src/redist.cpp: XAudio2 2.0-2.7, MSXML 4.0; Titania has no builtin of
         * them): its installed server; not registered: the redistributable is installed while the caller waits, then
         * the registry has it */
        if (__builtin_expect(tt_redist_has_clsid(&clsid_in), 0)) {
            char lname[40];
            tt_guid_format_a(clsid_in, lname, sizeof lname, false, true);
            HRESULT hr = inproc_from_registry(clsid_in, ctx, iid, out);
            if (hr >= 0) return hr;
            (void)tt::com_clear(out);
            if (hr == REGDB_E_CLASSNOTREG && tt_redist_class(lname, REDIST_CLASS_MISSING) == 2) {   /* installed now: its server */
                hr = inproc_from_registry(clsid_in, ctx, iid, out);
                if (hr >= 0) return hr;
                (void)tt::com_clear(out);
            }
            /* its registered server did not load: that error, as Windows (review 120 R2: on to the generic path) */
            if (hr != REGDB_E_CLASSNOTREG) {
                if (tt_debug) {
                    static unsigned com_load_n;
                    if (tt_trace_budget(&com_load_n, "COM server load failure"))
                        TT_TRACE("COM: the registered server of %s did not load (%#x)\n", lname, (unsigned)hr);
                }
                return hr;
            }
        } else if (ctx & builtin_contexts(clsid_in) & (CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER)) {   /* every other class: Titania's builtin first */
            HRESULT hr = builtin_or_dll_class_object(clsid_in, iid, out);
            if (hr != REGDB_E_CLASSNOTREG) return hr;
        }
    }
    if (!(ctx & (CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER | CLSCTX_LOCAL_SERVER))) return REGDB_E_CLASSNOTREG;
    GUID clsid = treat_as(clsid_in);
    if (!(clsid == clsid_in)) {                             /* the emulating class may be builtin or registered */
        HRESULT hr = builtin_or_dll_class_object(clsid, iid, out);
        if (hr != REGDB_E_CLASSNOTREG) return hr;
    }
    if (ctx & CLSCTX_LOCAL_SERVER) {
        /* Builtin LocalService classes (BITS, WIA): activate via Titania's builtin class object rather than blocking
         * on out-of-process ORPC marshaling (IWiaDevMgr/IBackgroundCopyManager have no custom ORPC proxy/stub). */
        static const GUID kWiaClsids[] = {
            { 0xa1f4e726, 0x8cf1, 0x11d1, { 0xbf, 0x92, 0x00, 0x60, 0x08, 0x1e, 0xd8, 0x11 } }, /* CLSID_WiaDevMgr */
            { 0xb6c292bc, 0x7c88, 0x41ee, { 0x8b, 0x54, 0x8e, 0xc9, 0x26, 0x17, 0xe5, 0x99 } }, /* CLSID_WiaDevMgr2 */
        };
        for (const GUID &wg : kWiaClsids) {
            if (clsid == wg) {
                extern __thread bool tt_scm_system;
                typedef HANDLE (WINAPI *open_scm_t)(const WCHAR *, const WCHAR *, DWORD);
                typedef HANDLE (WINAPI *open_svc_t)(HANDLE, const WCHAR *, DWORD);
                typedef BOOL (WINAPI *start_svc_t)(HANDLE, DWORD, const WCHAR **);
                typedef BOOL (WINAPI *close_svc_t)(HANDLE);
                HANDLE scm = api<open_scm_t, "advapi32", "OpenSCManagerW">()(nullptr, nullptr, 1 /* SC_MANAGER_CONNECT */);
                if (scm) {
                    bool prev = tt_scm_system;
                    tt_scm_system = true;
                    HANDLE svc = api<open_svc_t, "advapi32", "OpenServiceW">()(scm, (const WCHAR *)u"stisvc", 0x10 /* SERVICE_START */);
                    tt_scm_system = prev;
                    api<close_svc_t, "advapi32", "CloseServiceHandle">()(scm);
                    if (svc) {
                        BOOL started = api<start_svc_t, "advapi32", "StartServiceW">()(svc, 0, nullptr);
                        DWORD err = started ? 0 : tt_get_last_error();
                        api<close_svc_t, "advapi32", "CloseServiceHandle">()(svc);
                        if (!started && err == 1058 /* ERROR_SERVICE_DISABLED */)
                            return hresult_from_win32(err);
                    }
                }
                return tt_com_builtin_class_object(clsid, iid, out);
            }
        }
        HRESULT hr = inproc_from_registry(clsid, ctx, iid, out);
        if (hr == REGDB_E_CLASSNOTREG) {
            /* Windows makes it in Explorer then, and launchers go on only if CoAllowSetForegroundWindow takes the
             * proxy (sweep183 q1440.front.*); in process it is not one (sweep166) */
            static const GUID aam = { 0x45ba127d, 0x10a8, 0x46ea, { 0x8a, 0xb7, 0x56, 0xea, 0x90, 0x78, 0x94, 0x3c } };
            if (builtin_contexts(clsid) & CLSCTX_LOCAL_SERVER)
                return tt_com_builtin_class_object(clsid == aam ? orpc::CLSID_TitaniaServerAam : clsid, iid, out);
        }
        return hr;
    }
    return inproc_from_registry(clsid, ctx, iid, out);
}

static WINAPI __attribute__((noinline, cold)) void note_com_fail(const char *kind, const GUID &clsid, HRESULT hr, const void *caller)
{
    char g[40];
    tt_guid_format_a(clsid, g, sizeof g, false, true);
    tt_diag_note_fail_slow(kind, g, (uint32_t)hr, caller);
}

static WINAPI HRESULT co_get_class_object_checked_ms(const GUID &local_clsid, DWORD ctx, const GUID &local_iid, void **out, const void *caller)
{
    if (tt_com_apartment() < 0) {
        if (__builtin_expect(tt_debug, 0))
            note_com_fail("com", local_clsid, CO_E_NOTINITIALIZED, caller);
        return CO_E_NOTINITIALIZED;
    }
    HRESULT hr = co_get_class_object_ms(local_clsid, ctx, local_iid, out);
    if (__builtin_expect(tt_debug && hr < 0, 0))
        note_com_fail("com", local_clsid, hr, caller);
    return hr;
}
HRESULT tt_co_get_class_object(const GUID &clsid_in, DWORD ctx, const GUID &iid, void **out)
{
    return co_get_class_object_ms(clsid_in, ctx, iid, out);
}
static WINAPI __attribute__((no_stack_protector)) HRESULT tt_CoGetClassObject(const GUID *clsid, DWORD ctx, void *server, const GUID *iid, void **out)
{
    tt_com_mta_drain_retired_inline();
    (void)server;
    if (!tt::com_clear(out)) return E_INVALIDARG;
    GUID local_clsid, local_iid;
    if (!clsid || !iid || !tt_mem_readable(clsid, sizeof(GUID)) || !tt_mem_readable(iid, sizeof(GUID)) ||
        !tt_probe_peek_copy(&local_clsid, clsid, sizeof(GUID)) || !tt_probe_peek_copy(&local_iid, iid, sizeof(GUID)))
        return E_INVALIDARG;
    if (ctx & 0x400000u /* CLSCTX_APPCONTAINER */) return E_INVALIDARG;
    return co_get_class_object_checked_ms(local_clsid, ctx, local_iid, out, __builtin_return_address(0));
}
namespace tt_co {
struct IGlobalOptions : tt::IUnknown {
    virtual HRESULT WINAPI Set(DWORD property, ULONG_PTR value) = 0;
    virtual HRESULT WINAPI Query(DWORD property, ULONG_PTR *value) = 0;
};
}
namespace {
TT_GUID(CLSID_GlobalOptions, 0x0000034b, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IGlobalOptions, 0x0000015b, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
/* process-wide COM settings: COMGLB_EXCEPTION_HANDLING (1) .. COMGLB_PROPERTIES_RESERVED3 (6); kept for the program to
 * read back (Titania passes a callee's exception on like COMGLB_EXCEPTION_HANDLE, whatever was set) */
ULONG_PTR global_options[6];
class GlobalOptions final : public tt::Com<GlobalOptions, tt_co::IGlobalOptions> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IGlobalOptions }); }
    HRESULT WINAPI Set(DWORD p, ULONG_PTR v) override { if (!p || p > 6) return E_INVALIDARG; __atomic_store_n(&global_options[p - 1], v, __ATOMIC_RELAXED); return S_OK; }
    HRESULT WINAPI Query(DWORD p, ULONG_PTR *v) override
    {
        if (!p || p > 6 || !v) return E_INVALIDARG;
        ULONG_PTR val = __atomic_load_n(&global_options[p - 1], __ATOMIC_RELAXED);
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(v), reinterpret_cast<void *>(val)) ? S_OK : E_INVALIDARG;
    }
};
HRESULT create_global_options(const GUID &iid, void **out)
{
    GlobalOptions *o = new (std::nothrow) GlobalOptions;
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}
TT_COM_CLASS(GlobalOptions, CLSID_GlobalOptions, create_global_options)
}
ULONG_PTR tt_com_exception_handling(void) { return __atomic_load_n(&global_options[0], __ATOMIC_RELAXED); }
bool tt_com_seh_filter(const EXCEPTION_RECORD *rec, void *)
{
    if (!rec) return false;
    DWORD code = rec->ExceptionCode;
    ULONG_PTR mode = tt_com_exception_handling();
    if (mode == 2 /* COMGLB_EXCEPTION_DONOT_HANDLE_ANY */) return false;
    if (mode == 1 /* COMGLB_EXCEPTION_DONOT_HANDLE_FATAL */) {
        switch (code) {
        case 0xC0000005u: /* STATUS_ACCESS_VIOLATION */
        case 0xC0000006u: /* STATUS_IN_PAGE_ERROR */
        case 0xC000001Du: /* STATUS_ILLEGAL_INSTRUCTION */
        case 0xC0000025u: /* STATUS_NONCONTINUABLE_EXCEPTION */
        case 0xC00000FDu: /* STATUS_STACK_OVERFLOW */
        case 0xC0000374u: /* STATUS_HEAP_CORRUPTION */
        case 0xC0000409u: /* STATUS_STACK_BUFFER_OVERRUN */
        case 0x80000003u: /* STATUS_BREAKPOINT */
        case 0x80000004u: /* STATUS_SINGLE_STEP */
            return false;
        default:
            return true;
        }
    }
    return code != 0x80000003u && code != 0x80000004u;
}
HRESULT tt_com_seh_hresult(DWORD code)
{
    if (code && (LONG)code >= 0 && code <= 0xFFFFu) return (HRESULT)(0x80070000u | code);
    return (HRESULT)0x80010105u; /* RPC_E_SERVERFAULT */
}
bool tt_com_in_input_sync_call(void)
{
    typedef DWORD (WINAPI *isme_t)(void *);
    isme_t fn_p = api<isme_t, "user32", "InSendMessageEx">();
    return fn_p && (fn_p(nullptr) & 0x9u) == 0x1u /* ISMEX_SEND && !ISMEX_REPLIED */;
}
tt::IUnknown *tt_com_ei_take(void)
{
    typedef HRESULT (WINAPI *gei_t)(ULONG, tt::IUnknown **);
    gei_t fn_p = api<gei_t, "ole32", "GetErrorInfo">();
    tt::IUnknown *ei = nullptr;
    if (fn_p) fn_p(0, &ei);
    return ei;
}
void tt_com_ei_set(tt::IUnknown *ei)
{
    typedef HRESULT (WINAPI *sei_t)(ULONG, tt::IUnknown *);
    sei_t fn_p = api<sei_t, "ole32", "SetErrorInfo">();
    if (fn_p) fn_p(0, ei);
}
/* a builtin DLL's DllGetClassObject: needs no apartment, unlike CoGetClassObject */
WINAPI __attribute__((no_stack_protector)) HRESULT tt_dll_get_class_object(const GUID *clsid, const GUID *iid, void **out)
{
    if (!out || !tt::com_clear(out)) return E_INVALIDARG;
    GUID local_clsid, local_iid;
    if (!clsid || !iid || !tt_mem_readable(clsid, sizeof(GUID)) || !tt_mem_readable(iid, sizeof(GUID)) ||
        !tt_probe_peek_copy(&local_clsid, clsid, sizeof(GUID)) || !tt_probe_peek_copy(&local_iid, iid, sizeof(GUID)))
        return E_INVALIDARG;
    HRESULT hr = co_get_class_object_ms(local_clsid, CLSCTX_INPROC_SERVER, local_iid, out);
    if (hr == (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG */)
        hr = (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */;
    if (__builtin_expect(tt_debug && hr < 0, 0))
        note_com_fail("dgco", local_clsid, hr, __builtin_return_address(0));
    return hr;
}
static bool wcs_ieq_ascii(const WCHAR *w, const char *a)
{
    for (; *a; w++, a++) {
        WCHAR c = *w;
        if (c >= 'A' && c <= 'Z') c += 32;
        if (c != (WCHAR)(unsigned char)*a) return false;
    }
    return *w == 0;
}

static bool is_sta_only_builtin(const GUID &clsid)
{
    /* Windows 11 (26100) builtin in-proc classes registered with ThreadingModel="Apartment":
     * activated in a host STA and returned via a standard-marshaler proxy when called from an MTA. */
    static const GUID k_sta_only[] = {
        { 0x00021400, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } }, /* ShellDesktop */
        { 0x0003000c, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } }, /* packager_PackageAlt */
        { 0x000c1090, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } }, /* msi_MsiInstaller */
        { 0x000c1094, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } }, /* msi_MsiServerX3 */
        { 0x00bb2763, 0x6a77, 0x11d0, { 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62 } }, /* AutoComplete */
        { 0x00bb2765, 0x6a77, 0x11d0, { 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62 } }, /* ACLMulti */
        { 0x03c036f1, 0xa186, 0x11d0, { 0x82, 0x4a, 0x00, 0xaa, 0x00, 0x5b, 0x43, 0x83 } }, /* ACListISF */
        { 0x05f6fe1a, 0xecef, 0x11d0, { 0xaa, 0xe7, 0x00, 0xc0, 0x4f, 0xc9, 0xb3, 0x04 } }, /* mshtml_IntDitherer */
        { 0x06290bd5, 0x48aa, 0x11d2, { 0x84, 0x32, 0x00, 0x60, 0x08, 0xc3, 0xfb, 0xfc } }, /* scrobj_TypeLib */
        { 0x093ff999, 0x1ea0, 0x4079, { 0x95, 0x25, 0x96, 0x14, 0xc3, 0x50, 0x4b, 0x74 } }, /* wshom_WshNetwork */
        { 0x0afaced1, 0xe828, 0x11d1, { 0x91, 0x87, 0xb5, 0x32, 0xf1, 0xe9, 0x57, 0x5d } }, /* FolderShortcut */
        { 0x0e59f1d5, 0x1fbe, 0x11d0, { 0x8f, 0xf2, 0x00, 0xa0, 0xd1, 0x00, 0x38, 0xbc } }, /* msscript_ScriptControl */
        { 0x13709620, 0xc279, 0x11ce, { 0xa4, 0x9e, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } }, /* Shell */
        { 0x172bddf8, 0xceea, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } }, /* WinMGMTS */
        { 0x18845040, 0x0fa5, 0x11d1, { 0xba, 0x19, 0x00, 0xc0, 0x4f, 0xd9, 0x12, 0xd0 } }, /* mshtml_HTMLLoadOptions */
        { 0x1ab4a8c0, 0x6a0b, 0x11d2, { 0xad, 0x49, 0x00, 0xc0, 0x4f, 0xa3, 0x1a, 0x86 } }, /* p4_DisplaySpecifier */
        { 0x2087c2f4, 0x2cef, 0x4953, { 0xa8, 0xab, 0x66, 0x77, 0x9b, 0x67, 0x04, 0x95 } }, /* winhttp_WinHttpRequest */
        { 0x20d04fe0, 0x3aea, 0x1069, { 0xa2, 0xd8, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d } }, /* MyComputer */
        { 0x21ec2020, 0x3aea, 0x1069, { 0xa2, 0xdd, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d } }, /* ControlPanel */
        { 0x2227a280, 0x3aea, 0x1069, { 0xa2, 0xde, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d } }, /* Printers */
        { 0x25336920, 0x03f9, 0x11cf, { 0x8f, 0xd0, 0x00, 0xaa, 0x00, 0x68, 0x6f, 0x13 } }, /* mshtml_HTMLDocument */
        { 0x25336921, 0x03f9, 0x11cf, { 0x8f, 0xd0, 0x00, 0xaa, 0x00, 0x68, 0x6f, 0x13 } }, /* mshtml_HTMLPluginDocument */
        { 0x2d3468c1, 0x36a7, 0x43b6, { 0xac, 0x24, 0xd3, 0xf0, 0x2f, 0xd9, 0x60, 0x7a } }, /* EnumerableObjectCollection */
        { 0x3050f3b2, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_JSProtocol */
        { 0x3050f3b3, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_CImageBrowsePropertyPage */
        { 0x3050f3b4, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_CDocBrowsePropertyPage */
        { 0x3050f3bb, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_CAnchorBrowsePropertyPage */
        { 0x3050f3bc, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_ResProtocol */
        { 0x3050f3d6, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_IImgCtx */
        { 0x3050f3d9, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_MHTMLDocument */
        { 0x3050f3da, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_MailtoProtocol */
        { 0x3050f406, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_AboutProtocol */
        { 0x3050f499, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_CRecalcEngine */
        { 0x3050f4f8, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_CHtmlComponentConstructor */
        { 0x3050f5c8, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_HTADocument */
        { 0x3050f667, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_HTMLPopup */
        { 0x3050f67d, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_HTMLPopupDoc */
        { 0x30590066, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_SVGDocumentClass */
        { 0x30590067, 0x98b5, 0x11cf, { 0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b } }, /* mshtml_XHTMLDocumentClass */
        { 0x32da2b15, 0xcfed, 0x11d1, { 0xb7, 0x47, 0x00, 0xc0, 0x4f, 0xc2, 0xb0, 0x85 } }, /* scrrun_Encoder */
        { 0x33c53a50, 0xf456, 0x4884, { 0xb0, 0x49, 0x85, 0xfd, 0x64, 0x3e, 0xcf, 0xed } }, /* TF_InputProcessorProfiles */
        { 0x3ad05575, 0x8857, 0x4850, { 0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09 } }, /* FileOperation */
        { 0x3ce74de4, 0x53d3, 0x4d74, { 0x8b, 0x83, 0x43, 0x1b, 0x38, 0x28, 0xba, 0x53 } }, /* TF_DisplayAttributeMgr */
        { 0x3e784a01, 0xf3ae, 0x4dc0, { 0x93, 0x54, 0x95, 0x26, 0xb9, 0x37, 0x0e, 0xba } }, /* msxml3_SAXAttributes30 */
        { 0x3f4daca4, 0x160d, 0x11d2, { 0xa8, 0xe9, 0x00, 0x10, 0x4b, 0x36, 0x5c, 0x9f } }, /* vbscript_VBScriptRegExp */
        { 0x41b23c28, 0x488e, 0x4e5c, { 0xac, 0xe2, 0xbb, 0x0b, 0xba, 0xbe, 0x99, 0xe8 } }, /* hhctrl_OldHHCtrl2 */
        { 0x429af92c, 0xa51f, 0x11d2, { 0x86, 0x1e, 0x00, 0xc0, 0x4f, 0xa3, 0x5c, 0x89 } }, /* mshtml_TridentAPI */
        { 0x450d8fba, 0xad25, 0x11d0, { 0x98, 0xa8, 0x08, 0x00, 0x36, 0x1b, 0x11, 0x03 } }, /* MyDocuments */
        { 0x4657278a, 0x411b, 0x11d2, { 0x83, 0x9a, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0xd0 } }, /* DragDropHelper */
        { 0x46763ee0, 0xcab2, 0x11ce, { 0x8c, 0x20, 0x00, 0xaa, 0x00, 0x51, 0xe5, 0xd4 } }, /* oleaut32_OldFont */
        { 0x48123bc4, 0x99d9, 0x11d1, { 0xa6, 0xb3, 0x00, 0xc0, 0x4f, 0xd9, 0x15, 0x55 } }, /* msxml3_XMLView */
        { 0x4dd441ad, 0x526d, 0x4a77, { 0x9f, 0x1b, 0x98, 0x41, 0xed, 0x80, 0x2f, 0xb0 } }, /* msxml3_SAXAttributes */
        { 0x50d5107a, 0xd278, 0x4871, { 0x89, 0x89, 0xf4, 0xce, 0xaa, 0xf5, 0x9c, 0xfc } }, /* CActiveIMMAppEx_Trident */
        { 0x529a9e6b, 0x6587, 0x4f23, { 0xab, 0x9e, 0x9c, 0x7d, 0x68, 0x3e, 0x3c, 0x50 } }, /* TF_ThreadMgr */
        { 0x52a2aaae, 0x085d, 0x4187, { 0x97, 0xea, 0x8c, 0x30, 0xdb, 0x99, 0x04, 0x36 } }, /* hhctrl_HHCtrl */
        { 0x53bd6b4e, 0x3780, 0x4693, { 0xaf, 0xc3, 0x71, 0x61, 0xc2, 0xf3, 0xee, 0x9c } }, /* MruLongList */
        { 0x550dda30, 0x0541, 0x11d2, { 0x9c, 0xa9, 0x00, 0x60, 0xb0, 0xec, 0x3d, 0x39 } }, /* msxml_XMLDSOControl */
        { 0x55136805, 0xb2de, 0x11d1, { 0xb9, 0xf2, 0x00, 0xa0, 0xc9, 0x8b, 0xc5, 0x47 } }, /* ShellNameSpace */
        { 0x56fdf344, 0xfd6d, 0x11d0, { 0x95, 0x8a, 0x00, 0x60, 0x97, 0xc9, 0xa0, 0x90 } }, /* TaskbarList */
        { 0x607fd4e8, 0x0a03, 0x11d1, { 0xab, 0x1d, 0x00, 0xc0, 0x4f, 0xc9, 0xb3, 0x04 } }, /* mshtml_CoBMPFilter */
        { 0x62112aa1, 0xebe4, 0x11cf, { 0xa5, 0xfb, 0x00, 0x20, 0xaf, 0xe7, 0x29, 0x2d } }, /* ShellFolderView */
        { 0x645ff040, 0x5081, 0x101b, { 0x9f, 0x08, 0x00, 0xaa, 0x00, 0x2f, 0x95, 0x4e } }, /* RecycleBin */
        { 0x64ab4bb7, 0x111e, 0x11d1, { 0x8f, 0x79, 0x00, 0xc0, 0x4f, 0xc2, 0xfb, 0xe1 } }, /* ShellUIHelper */
        { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6 } }, /* WindowsMediaPlayer */
        { 0x71f96385, 0xddd6, 0x48d3, { 0xa0, 0xc1, 0xae, 0x06, 0xe8, 0xb0, 0x55, 0xfb } }, /* ExplorerBrowser */
        { 0x72c24dd5, 0xd70a, 0x438b, { 0x8a, 0x42, 0x98, 0x42, 0x4b, 0x88, 0xaf, 0xb8 } }, /* wshom_WshShell */
        { 0x75048700, 0xef1f, 0x11d0, { 0x98, 0x88, 0x00, 0x60, 0x97, 0xde, 0xac, 0xf9 } }, /* ActiveDesktop */
        { 0x76a64158, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } }, /* SWbemLocator */
        { 0x77f10cf0, 0x3db5, 0x4966, { 0xb5, 0x20, 0xb7, 0xc5, 0x4f, 0xd3, 0x5e, 0xd6 } }, /* DestinationList */
        { 0x79eac9d0, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } }, /* hlink_std_hlink */
        { 0x79eac9e2, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } }, /* urlmon_HttpProtocol */
        { 0x79eac9e3, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } }, /* urlmon_FtpProtocol */
        { 0x79eac9e5, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } }, /* urlmon_HttpsProtocol */
        { 0x79eac9e6, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } }, /* urlmon_MkProtocol */
        { 0x79eac9e7, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } }, /* urlmon_FileProtocol */
        { 0x86bec222, 0x30f2, 0x47e0, { 0x9f, 0x25, 0x60, 0xd1, 0x1c, 0xd7, 0x5c, 0x28 } }, /* ApplicationDocumentLists */
        { 0x86c14003, 0x4d6b, 0x4ef3, { 0xa7, 0xb4, 0x05, 0x06, 0x66, 0x3b, 0x2e, 0x68 } }, /* ApplicationDestinations */
        { 0x871c5380, 0x42a0, 0x1069, { 0xa2, 0xea, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d } }, /* ieframe_Internet */
        { 0x8856f961, 0x340a, 0x11d0, { 0xa9, 0x6b, 0x00, 0xc0, 0x4f, 0xd7, 0x05, 0xa2 } }, /* WebBrowser */
        { 0x88d96a0a, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } }, /* msxml_XMLHTTP60 */
        { 0x88d96a0b, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } }, /* msxml_ServerXMLHTTP60 */
        { 0x8c7461ef, 0x2b13, 0x11d2, { 0xbe, 0x35, 0x30, 0x78, 0x30, 0x2c, 0x20, 0x30 } }, /* CompCatCacheDaemon */
        { 0x9aed384e, 0xce8b, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } }, /* SWbemNamedValueSet */
        { 0x9ba05971, 0xf6a8, 0x11cf, { 0xa4, 0x42, 0x00, 0xa0, 0xc9, 0x0a, 0x8f, 0x39 } }, /* ShellFolderViewOC */
        { 0xa07034fd, 0x6caa, 0x4954, { 0xac, 0x3f, 0x97, 0xa2, 0x72, 0x16, 0xf9, 0x8a } }, /* QueryAssociations */
        { 0xa4b544a1, 0x438d, 0x4b41, { 0x93, 0x25, 0x86, 0x95, 0x23, 0xe2, 0xd6, 0xc7 } }, /* TF_CategoryMgr */
        { 0xa65b8071, 0x3bfe, 0x4213, { 0x9a, 0x5b, 0x49, 0x1d, 0xa4, 0x46, 0x1c, 0xa7 } }, /* p4_DxDiagProvider */
        { 0xadb880a6, 0xd8ff, 0x11cf, { 0x93, 0x77, 0x00, 0xaa, 0x00, 0x3b, 0x7a, 0x11 } }, /* hhctrl_OldHHCtrl1 */
        { 0xae054212, 0x3535, 0x4430, { 0x83, 0xed, 0xd5, 0x01, 0xaa, 0x66, 0x80, 0xe6 } }, /* NamespaceTreeControl */
        { 0xae1e00aa, 0x3fd5, 0x403c, { 0x8a, 0x27, 0x2b, 0xbd, 0xc3, 0x0c, 0xd0, 0xe1 } }, /* UPnPNAT */
        { 0xae24fdae, 0x03c6, 0x11d1, { 0x8b, 0x76, 0x00, 0x80, 0xc7, 0x44, 0xf3, 0x89 } }, /* mshtml_Scriptlet */
        { 0xafb40ffd, 0xb609, 0x40a3, { 0x98, 0x28, 0xf8, 0x8b, 0xbe, 0x11, 0xe4, 0xe3 } }, /* msxml_ServerXMLHTTP30 */
        { 0xafba6b42, 0x5692, 0x48ea, { 0x81, 0x41, 0xdc, 0x51, 0x7d, 0xcf, 0x0e, 0xf1 } }, /* msxml_ServerXMLHTTP */
        { 0xb15b8dc0, 0xc7e1, 0x11d0, { 0x86, 0x80, 0x00, 0xaa, 0x00, 0xbd, 0xcb, 0x71 } }, /* urlmon_SoftDistExt */
        { 0xb5f8350b, 0x0548, 0x48b1, { 0xa6, 0xee, 0x88, 0xbd, 0x00, 0xb4, 0xa5, 0xe7 } }, /* CAccPropServices */
        { 0xb9931692, 0xa2b3, 0x4fab, { 0xbf, 0x33, 0x9e, 0xc6, 0xf9, 0xfb, 0x96, 0xac } }, /* TF_LangBarItemMgr */
        { 0xc0b4e2f3, 0xba21, 0x4773, { 0x8d, 0xba, 0x33, 0x5e, 0xc9, 0x46, 0xeb, 0x8b } }, /* FileSaveDialog */
        { 0xc1ee01f2, 0xb3b6, 0x4a6a, { 0x9d, 0xdd, 0xe9, 0x88, 0xc0, 0x88, 0xec, 0x82 } }, /* CActiveIMMAppEx */
        { 0xd6fedb1d, 0xcf21, 0x4bd9, { 0xaf, 0x3b, 0xc5, 0x46, 0x8e, 0x9c, 0x66, 0x84 } }, /* p4_MMCVersionInfo */
        { 0xd969a300, 0xe7ff, 0x11d0, { 0xa9, 0x3b, 0x00, 0xa0, 0xc9, 0x0f, 0x27, 0x19 } }, /* NewMenu */
        { 0xdbc85a2c, 0xc0dc, 0x4961, { 0xb6, 0xe2, 0xd2, 0x8b, 0x62, 0xc1, 0x1a, 0xd4 } }, /* p4_GameStatistics */
        { 0xdc1c5a9c, 0xe88a, 0x4dde, { 0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7 } }, /* FileOpenDialog */
        { 0xeab22ac3, 0x30c1, 0x11cf, { 0xa7, 0xeb, 0x00, 0x00, 0xc0, 0x5b, 0xae, 0x0b } }, /* WebBrowserV1 */
        { 0xebb08c45, 0x6c4a, 0x4fdc, { 0xae, 0x53, 0x4e, 0xb8, 0xc4, 0xc7, 0xdb, 0x8e } }, /* TF_LangBarMgr */
        { 0xed8c108e, 0x4349, 0x11d2, { 0x91, 0xa4, 0x00, 0xc0, 0x4f, 0x79, 0x69, 0xe8 } }, /* msxml_XMLHTTPRequest */
        { 0xee09b103, 0x97e0, 0x11cf, { 0x97, 0x8f, 0x00, 0xa0, 0x24, 0x63, 0xe0, 0x6f } }, /* scrrun_Dictionary */
        { 0xf20da720, 0xc02f, 0x11ce, { 0x92, 0x7b, 0x08, 0x00, 0x09, 0x5a, 0xe3, 0x40 } }, /* packager_Package */
        { 0xf5078f35, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } }, /* msxml_XMLHTTP30 */
        { 0xf6d90f16, 0x9c73, 0x11d3, { 0xb3, 0x2e, 0x00, 0xc0, 0x4f, 0x99, 0x0b, 0xb4 } }, /* msxml_XMLHTTP */
        { 0xf935dc22, 0x1cf0, 0x11d0, { 0xad, 0xb9, 0x00, 0xc0, 0x4f, 0xd5, 0x8a, 0x0b } }, /* wshom_IWshShell_Class */
        { 0xf935dc26, 0x1cf0, 0x11d0, { 0xad, 0xb9, 0x00, 0xc0, 0x4f, 0xd5, 0x8a, 0x0b } }, /* wshom_IWshNetwork_Class */
        { 0xfbf23b40, 0xe3f0, 0x101b, { 0x84, 0x88, 0x00, 0xaa, 0x00, 0x3e, 0x56, 0xf8 } }, /* shdocvw_internet_shortcut */
    };
    for (const GUID &g : k_sta_only)
        if (g.d1 == clsid.d1 && g == clsid) return true;
    return false;
}

static bool is_sta_only_class(const GUID &clsid)
{
    if (is_sta_only_builtin(clsid)) return true;
    if (tt_com_is_builtin(clsid)) return false;
    /* Non-builtin registry inproc server: check InprocServer32\ThreadingModel (missing or "Apartment" => STA-only). */
    WCHAR key[160], tm[32] = {};
    guid_key(clsid, key, "CLSID\\", "\\InprocServer32");
    DWORD pn = 0;
    if (tt_reg_internal_get_value((HANDLE)(ULONG_PTR)0x80000000, (const char16_t *)key, nullptr, 0x2, nullptr, nullptr, &pn) || pn <= sizeof(WCHAR))
        return false;
    DWORD n = sizeof tm;
    LONG rc = tt_reg_internal_get_value((HANDLE)(ULONG_PTR)0x80000000, (const char16_t *)key, u"ThreadingModel", 0x2, nullptr, tm, &n);
    if (rc || !tm[0]) return true;
    return wcs_ieq_ascii(tm, "apartment");
}

/* Register WMPlayer.OCX / WMPlayer.OCX.7 ProgIDs for built-in CLSID_WindowsMediaPlayer (LOGIC-4). */
extern void tt_com_register_progid(const char *progid, const GUID *clsid);
__attribute__((constructor)) static void register_wmp_progids(void)
{
    static const GUID kWmpClsid = { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6 } };
    tt_com_register_progid("WMPlayer.OCX", &kWmpClsid);
    tt_com_register_progid("WMPlayer.OCX.7", &kWmpClsid);
}

static const char *builtin_local_server(const GUID &c)
{
    static const struct { GUID clsid; const char *cmd; } k[] = {
        { { 0x0002df01, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } }, "C:\\Program Files\\Internet Explorer\\iexplore.exe" },
        { { 0xdf4fcc34, 0x067a, 0x4e0a, { 0x83, 0x52, 0x4a, 0x1a, 0x50, 0x95, 0x34, 0x6e } }, "C:\\Program Files\\Internet Explorer\\iexplore.exe" },
        { { 0xc08afd90, 0xf2a1, 0x11d1, { 0x84, 0x55, 0x00, 0xa0, 0xc9, 0x1f, 0x38, 0x80 } }, "C:\\windows\\explorer.exe" },
        { { 0x000c101c, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } }, "C:\\windows\\system32\\msiexec.exe /V" },
        { { 0x49bd2028, 0x1523, 0x11d1, { 0xad, 0x79, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } }, "C:\\windows\\system32\\wbem\\unsecapp.exe" },
        { { 0x4991d34b, 0x80a1, 0x4291, { 0x83, 0xb6, 0x33, 0x28, 0x36, 0x6b, 0x90, 0x97 } }, "C:\\windows\\system32\\svchost.exe -k netsvcs" },
        { { 0xf087771f, 0xd74f, 0x4c1a, { 0xbb, 0x8a, 0xe1, 0x6a, 0xca, 0x91, 0x24, 0xea } }, "C:\\windows\\system32\\svchost.exe -k netsvcs" },
        { { 0x6d18ad12, 0xbde3, 0x4393, { 0xb3, 0x11, 0x09, 0x9c, 0x34, 0x6e, 0x6d, 0xf9 } }, "C:\\windows\\system32\\svchost.exe -k netsvcs" },
        { { 0x03ca98d6, 0xff5d, 0x49b8, { 0xab, 0xc6, 0x03, 0xdd, 0x84, 0x12, 0x70, 0x20 } }, "C:\\windows\\system32\\svchost.exe -k netsvcs" },
        { { 0x659cdea7, 0x489e, 0x11d9, { 0xa9, 0xcd, 0x00, 0x0d, 0x56, 0x96, 0x52, 0x51 } }, "C:\\windows\\system32\\svchost.exe -k netsvcs" },
        { { 0x45ba127d, 0x10a8, 0x46ea, { 0x8a, 0xb7, 0x56, 0xea, 0x90, 0x78, 0x94, 0x3c } }, "C:\\windows\\explorer.exe" },
    };
    for (const auto &e : k) if (e.clsid.d1 == c.d1 && e.clsid == c) return e.cmd;
    return nullptr;
}

static const char *builtin_class_dll(const char *name)
{
    if (!name || !*name) return "ole32.dll";
    auto pfx = [&](const char *p) { return tt_ascii_strncasecmp(name, p, strlen(p)) == 0; };
    if (pfx("msxml6_") || (pfx("msxml_") && strstr(name, "60"))) return "msxml6.dll";
    if (pfx("msxml")) return "msxml3.dll";
    if (pfx("mshtml")) return "mshtml.dll";
    if (pfx("WindowsMediaPlayer")) return "wmp.dll";
    if (pfx("FilterGraph") || pfx("VideoRenderer") || pfx("VideoMixingRenderer") || pfx("SystemClock") ||
        pfx("AsyncReader") || pfx("MemoryAllocator") || pfx("AMAudio") || pfx("AMDirectDraw") || pfx("dshow")) return "quartz.dll";
    if (pfx("SampleGrabber")) return "qedit.dll";
    if (pfx("DirectInput8") || pfx("DirectInputDevice8")) return "dinput8.dll";
    if (pfx("DirectInput")) return "dinput.dll";
    if (pfx("DirectSound") || pfx("DSFX_")) return "dsound.dll";
    if (pfx("DirectMusic")) return "dmusic.dll";
    if (pfx("dpnet_") || pfx("dp_DirectPlay8")) return "dpnet.dll";
    if (pfx("dp_")) return "dplayx.dll";
    if (pfx("wic_")) return "windowscodecs.dll";
    if (pfx("MMDeviceEnumerator")) return "mmdevapi.dll";
    if (pfx("urlmon_")) return "urlmon.dll";
    if (pfx("winhttp_")) return "winhttp.dll";
    if (pfx("ieframe_")) return "ieframe.dll";
    if (pfx("shdocvw_")) return "shdocvw.dll";
    if (pfx("scrrun_")) return "scrrun.dll";
    if (pfx("wshom_")) return "wshom.ocx";
    if (pfx("vbscript_")) return "vbscript.dll";
    if (pfx("jscript_")) return "jscript.dll";
    if (pfx("SWbem") || pfx("WinMGMTS")) return "wbem\\wbemdisp.dll";
    if (pfx("Wbem")) return "wbem\\wbemprox.dll";
    if (pfx("TF_")) return "msctf.dll";
    if (pfx("NetFw") || pfx("UPnPNAT")) return "firewallapi.dll";
    if (pfx("UPnP")) return "upnp.dll";
    if (pfx("TaskScheduler") || pfx("CTaskScheduler")) return "taskschd.dll";
    if (pfx("MF")) return "mf.dll";
    if (pfx("BackgroundCopyManager")) return "qmgr.dll";
    if (pfx("oleaut32_") || pfx("StdFont") || pfx("StdPicture") || pfx("PSOAInterface") || pfx("PSDispatch")) return "oleaut32.dll";
    if (pfx("atl_")) return "atl.dll";
    if (pfx("hhctrl_")) return "hhctrl.ocx";
    if (pfx("msi_")) return "msi.dll";
    if (pfx("FileOpenDialog") || pfx("FileSaveDialog")) return "comdlg32.dll";
    if (pfx("ImageList")) return "comctl32.dll";
    if (pfx("Shell") || pfx("MyComputer") || pfx("MyDocuments") || pfx("RecycleBin") || pfx("TaskbarList") ||
        pfx("FileOperation") || pfx("DragDropHelper") || pfx("AutoComplete") || pfx("VirtualDesktop")) return "shell32.dll";
    if (pfx("QueryAssociations")) return "shlwapi.dll";
    if (pfx("InMemoryPropertyStore") || pfx("PropertySystem")) return "propsys.dll";
    if (pfx("CMultiLanguage") || pfx("CMLang")) return "mlang.dll";
    if (pfx("hlink_")) return "hlink.dll";
    if (pfx("NetworkListManager")) return "netprofm.dll";
    if (pfx("CUIAutomation")) return "uiautomationcore.dll";
    if (pfx("AVIFile") || pfx("WAVFile") || pfx("ICMStream") || pfx("ACMStream")) return "avifil32.dll";
    if (pfx("OpcFactory")) return "opcservices.dll";
    if (pfx("comsvcs_")) return "comsvcs.dll";
    if (pfx("ApplicationActivationManager")) return "twinui.dll";
    return "ole32.dll";
}

extern const tt_com_class *tt_com_classes_head(void);
extern void tt_com_progids_visit(void (*cb)(const char *progid, const GUID *clsid, void *ctx), void *ctx);

void tt_com_builtin_reg_entries(std::vector<tt_com_builtin_reg_class> &classes,
                                std::vector<tt_com_builtin_reg_progid> &progids)
{
    classes.clear();
    progids.clear();
    struct RawProg { const char *progid; const GUID *clsid; };
    std::vector<RawProg> raw_progids;
    tt_com_progids_visit([](const char *p, const GUID *g, void *ctx) {
        if (p && *p && g) static_cast<std::vector<RawProg> *>(ctx)->push_back({ p, g });
    }, &raw_progids);

    /* Deduplicate ProgIDs case-insensitively and group by CLSID to detect CurVer pairs. */
    std::unordered_set<std::string> seen_pid;
    std::unordered_map<GUID, std::vector<const char *>, tt::GuidHash> by_clsid;
    std::vector<RawProg> uniq_progids;
    for (const auto &rp : raw_progids) {
        std::string lp = tt_ascii_lower_str(rp.progid);
        if (!seen_pid.insert(lp).second) continue;
        uniq_progids.push_back(rp);
        by_clsid[*rp.clsid].push_back(rp.progid);
    }

    auto find_curver = [](const char *pid, const std::vector<const char *> &group) -> const char * {
        size_t len = strlen(pid);
        const char *best = nullptr;
        for (const char *cand : group) {
            size_t clen = strlen(cand);
            if (clen > len + 1 && cand[len] == '.' && cand[len + 1] >= '0' && cand[len + 1] <= '9' &&
                tt_ascii_strncasecmp(cand, pid, len) == 0) {
                if (!best || strlen(cand) > strlen(best) || (strlen(cand) == strlen(best) && tt_ascii_strcasecmp(cand, best) > 0))
                    best = cand;
            }
        }
        return best;
    };

    progids.reserve(uniq_progids.size());
    for (const auto &rp : uniq_progids) {
        const char *cv = find_curver(rp.progid, by_clsid[*rp.clsid]);
        tt_com_builtin_reg_progid entry = {};
        entry.progid = rp.progid;
        tt_guid_format_a(*rp.clsid, entry.clsid, sizeof entry.clsid, true, true);
        entry.curver = cv;
        progids.push_back(entry);
    }

    std::unordered_set<GUID, tt::GuidHash> seen_clsid;
    for (const tt_com_class *c = tt_com_classes_head(); c; c = c->next) {
        if (!c->clsid || !seen_clsid.insert(*c->clsid).second) continue;
        DWORD ctx = builtin_contexts(*c->clsid);
        const bool has_inproc = (ctx & CLSCTX_INPROC_SERVER) != 0;
        const bool has_local = (ctx & CLSCTX_LOCAL_SERVER) != 0;
        const char *best_pid = nullptr;
        const char *vi_pid = nullptr;
        auto pit = by_clsid.find(*c->clsid);
        if (pit != by_clsid.end()) {
            for (const char *p : pit->second) {
                if (!best_pid || strlen(p) > strlen(best_pid)) best_pid = p;
                if (!vi_pid && find_curver(p, pit->second)) vi_pid = p;
            }
        }
        tt_com_builtin_reg_class entry = {};
        tt_guid_format_a(*c->clsid, entry.clsid, sizeof entry.clsid, true, true);
        entry.name = c->name;
        entry.dll = has_inproc ? builtin_class_dll(c->name) : nullptr;
        entry.local_server = has_local ? builtin_local_server(*c->clsid) : nullptr;
        entry.threading_model = has_inproc ? (is_sta_only_builtin(*c->clsid) ? "Apartment" : "Both") : nullptr;
        entry.progid = best_pid;
        entry.ver_indep_progid = vi_pid;
        classes.push_back(entry);
    }
}

static bool is_registered_in_mta(const GUID &clsid, DWORD ctx)
{
    if (__builtin_expect(__atomic_load_n(&classes_live_count, __ATOMIC_ACQUIRE) == 0, 1)) return false;
    tt::SysvScopedRdLock l(classes_lock);
    auto git = classes_by_clsid.find(clsid);
    if (git == classes_by_clsid.end()) return false;
    for (DWORD ck : git->second) {
        auto it = classes.find(ck);
        if (it != classes.end() && active_locked(it->second) && it->second.apt == 0 && (it->second.ctx & ctx))
            return true;
    }
    return false;
}

static bool is_sta_proxy_iid(const GUID &iid)
{
    static const GUID IID_IMarshal_c        = { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID IID_IMarshal2_c       = { 0x000001CF, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID IID_IClientSecurity_c = { 0x0000013D, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID IID_IMultiQI_c        = { 0x00000020, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    return iid == IID_IUnknown || iid == IID_IMarshal_c || iid == IID_IMarshal2_c ||
           iid == IID_IClientSecurity_c || iid == IID_IMultiQI_c || iid == IID_IClassFactory;
}

static WINAPI HRESULT create_instance(const GUID &clsid, tt::IUnknown *outer, DWORD ctx, const GUID &iid, void **out)
{
    /* Fast path for builtin inproc classes when no SxS/registered/redist/urlmon override applies:
     * instantiates directly without allocating a transient ClassFactory. */
    if (__builtin_expect((ctx & builtin_contexts(clsid) & (CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER)) && !(ctx & 0x400000u) &&
                         __atomic_load_n(&classes_live_count, __ATOMIC_ACQUIRE) == 0 &&
                         !is_urlmon_builtin_clsid(clsid) && !tt_redist_has_clsid(&clsid), 1)) {
        tt_sxs_class sxs_tmp;
        bool has_sxs = (ctx & CLSCTX_INPROC_SERVER) && !(clsid == CLSID_InProcFreeMarshaler) && tt_sxs_com_class(clsid, &sxs_tmp);
        if (__builtin_expect(!has_sxs, 1)) {
            HRESULT hr = tt_com_builtin_create_instance(clsid, outer, iid, out);
            if (hr != REGDB_E_CLASSNOTREG) return hr;
        }
    }
    IClassFactory *cf = nullptr;
    HRESULT hr = co_get_class_object_ms(clsid, ctx, IID_IClassFactory, (void **)&cf);
    if (hr < 0 || !cf) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_slots(cf, { 3 })) {
        tt_com_safe_release(cf);
        return E_FAIL;
    }
    void *res = nullptr;
    {
        tt::UnwindUndo cf_undo(cf, [](void *p) { tt_com_safe_release(p); });
        GUID giid = iid;
        { tt::AppCall app; hr = cf->CreateInstance(outer, giid, &res); }
        cf_undo.end();
        tt_com_safe_release(cf);
    }
    /* a success code (S_FALSE) with an object is success (bug: the object was dropped unreleased and S_FALSE returned
     * with a NULL pointer; a factory's S_FALSE leaked the factory); a success without one fails instead of crashing */
    if (hr >= 0 && res) {
        if (!tt::com_poke_ptr_ms(out, res)) {
            tt_com_safe_release(res);
            return E_POINTER;
        }
        return S_OK;
    }
    bool ok = tt::com_clear(out);
    if (hr < 0) return hr;
    return ok ? E_NOINTERFACE : E_POINTER;
}
static WINAPI __attribute__((noinline)) HRESULT co_create_instance_checked_ms(const GUID &local_clsid, tt::IUnknown *outer, DWORD ctx, const GUID &local_iid, void **out, const void *caller)
{
    long apt = tt_com_apartment();
    if (apt < 0) {
        if (__builtin_expect(tt_debug, 0))
            note_com_fail("com", local_clsid, CO_E_NOTINITIALIZED, caller);
        return CO_E_NOTINITIALIZED;
    }
    if (local_clsid == CLSID_GlobalOptions && outer) return E_INVALIDARG;
    /* Forward (outer, iid) to IClassFactory::CreateInstance: non-aggregatable classes return
     * CLASS_E_NOAGGREGATION, while aggregatable classes (DirectShow, EVR, DMOs) return E_NOINTERFACE
     * when outer != NULL && iid != IID_IUnknown. */
    if (apt == 0 && !outer && (ctx & (CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER)) &&
        is_sta_proxy_iid(local_iid) && !is_registered_in_mta(local_clsid, ctx) && is_sta_only_class(local_clsid)) {
        tt::IUnknown *raw = nullptr;
        HRESULT hr = create_instance(local_clsid, nullptr, ctx, IID_IUnknown, (void **)&raw);
        if (hr < 0 || !raw) {
            if (__builtin_expect(tt_debug && hr < 0, 0))
                note_com_fail("com", local_clsid, hr, caller);
            return hr;
        }
        tt::UnwindUndo raw_undo(raw, [](void *p) { tt_com_safe_release(p); });
        hr = tt_marshal_wrap_sta_proxy(raw, local_iid, out);
        raw_undo.end();
        tt_com_safe_release(raw);
        if (__builtin_expect(tt_debug && hr < 0, 0))
            note_com_fail("com", local_clsid, hr, caller);
        return hr;
    }
    HRESULT hr = create_instance(local_clsid, outer, ctx, local_iid, out);
    if (__builtin_expect(tt_debug && hr < 0, 0))
        note_com_fail("com", local_clsid, hr, caller);
    return hr;
}
static WINAPI __attribute__((no_stack_protector)) HRESULT tt_CoCreateInstance(const GUID *clsid, tt::IUnknown *outer, DWORD ctx, const GUID *iid, void **out)
{
    tt_com_mta_drain_retired_inline();
    if (!tt::com_clear(out)) return E_INVALIDARG;
    GUID local_clsid, local_iid;
    if (!clsid || !iid || !tt_mem_readable(clsid, sizeof(GUID)) || !tt_mem_readable(iid, sizeof(GUID)) ||
        !tt_probe_peek_copy(&local_clsid, clsid, sizeof(GUID)) || !tt_probe_peek_copy(&local_iid, iid, sizeof(GUID)))
        return E_INVALIDARG;
    return co_create_instance_checked_ms(local_clsid, outer, ctx, local_iid, out, __builtin_return_address(0));
}
/* the runtime's own in-process objects (MFT activation), also on a thread without an apartment */
HRESULT tt_co_create_inproc(const GUID &clsid, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    return create_instance(clsid, nullptr, CLSCTX_INPROC_SERVER, iid, out);
}
struct MULTI_QI { const GUID *iid; void *itf; HRESULT hr; };
static WINAPI HRESULT tt_CoCreateInstanceEx(const GUID *clsid, tt::IUnknown *outer, DWORD ctx, void *server, DWORD n, MULTI_QI *r)
{
    tt_com_mta_drain_retired_inline();
    (void)server;
    GUID local_clsid;
    if (!n || !r || !clsid || !tt_mem_readable(clsid, sizeof(GUID)) ||
        !tt_probe_peek_copy(&local_clsid, clsid, sizeof(GUID)))
        return E_INVALIDARG;
    long apt = tt_com_apartment();
    if (apt < 0) {
        if (__builtin_expect(tt_debug, 0))
            note_com_fail("com", local_clsid, CO_E_NOTINITIALIZED, __builtin_return_address(0));
        return CO_E_NOTINITIALIZED;
    }
    if (!tt_probe_write_array(r, n, sizeof(MULTI_QI))) return E_INVALIDARG;
    if (local_clsid == CLSID_GlobalOptions && outer) return E_INVALIDARG;
    struct MqiSnap { GUID iid; void *itf; HRESULT hr; };
    MqiSnap stack_snaps[16];
    MqiSnap *snaps = stack_snaps;
    tt::CallRefs refs;
    if (n > 16) {
        size_t snaps_bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(MqiSnap), &snaps_bytes)) return E_OUTOFMEMORY;
        snaps = (MqiSnap *)malloc(snaps_bytes);
        if (!snaps) return E_OUTOFMEMORY;
        refs.hold(snaps, free);
    }
    for (DWORD i = 0; i < n; i++) {
        const GUID *piid = nullptr;
        if (!tt_probe_peek_copy(&piid, &r[i].iid, sizeof(piid)) || !piid || !tt_mem_readable(piid, sizeof(GUID)) ||
            !tt_probe_peek_copy(&snaps[i].iid, piid, sizeof(GUID)))
            return E_INVALIDARG;
        snaps[i].itf = nullptr;
        snaps[i].hr = E_NOINTERFACE;
    }
    for (DWORD i = 0; i < n; i++) {
        if (!tt::com_clear(&r[i].itf) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&r[i].hr), (uint32_t)E_NOINTERFACE))
            return E_INVALIDARG;
    }
    if (n == 1 && !outer) {
        tt::IUnknown *obj = nullptr;
        HRESULT hr = create_instance(local_clsid, nullptr, ctx, snaps[0].iid, (void **)&obj);
        if (hr) {
            if (__builtin_expect(tt_debug && hr < 0, 0))
                note_com_fail("com", local_clsid, hr, __builtin_return_address(0));
            (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&r[0].hr), (uint32_t)hr);
            return hr;
        }
        refs.hold(obj, tt_com_safe_release);
        if (apt == 0 && (ctx & (CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER)) &&
            is_sta_proxy_iid(snaps[0].iid) && !is_registered_in_mta(local_clsid, ctx) && is_sta_only_class(local_clsid)) {
            tt::IUnknown *wrapped = nullptr;
            if (tt_marshal_wrap_sta_proxy(obj, snaps[0].iid, (void **)&wrapped) >= 0 && wrapped) {
                refs.hold(wrapped, tt_com_safe_release);
                refs.undo(obj);
                obj = wrapped;
            }
        }
        if (!tt::com_poke_ptr_ms(&r[0].itf, obj) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&r[0].hr), (uint32_t)S_OK)) {
            (void)tt::com_clear(&r[0].itf);
            (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&r[0].hr), (uint32_t)E_NOINTERFACE);
            return E_POINTER;
        }
        refs.give(obj);
        return S_OK;
    }
    tt::IUnknown *obj = nullptr;
    HRESULT hr = create_instance(local_clsid, outer, ctx, IID_IUnknown, (void **)&obj);
    if (hr) {
        if (__builtin_expect(tt_debug && hr < 0, 0))
            note_com_fail("com", local_clsid, hr, __builtin_return_address(0));
        for (DWORD i = 0; i < n; i++) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&r[i].hr), (uint32_t)hr);
        return hr;
    }
    refs.hold(obj, tt_com_safe_release);
    if (apt == 0 && !outer && (ctx & (CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER)) &&
        !is_registered_in_mta(local_clsid, ctx) && is_sta_only_class(local_clsid)) {
        tt::IUnknown *wrapped = nullptr;
        if (tt_marshal_wrap_sta_proxy(obj, IID_IUnknown, (void **)&wrapped) >= 0 && wrapped) {
            refs.hold(wrapped, tt_com_safe_release);
            refs.undo(obj);
            obj = wrapped;
        }
    }
    DWORD got = 0;
    for (DWORD i = 0; i < n; i++) {
        void *itf = nullptr;
        HRESULT qhr;
        if (!tt_probe_com_slots(obj, { 0 })) {
            qhr = E_FAIL;
        } else {
            GUID giid = snaps[i].iid;
            tt::AppCall app;
            qhr = obj->QueryInterface(giid, &itf);
        }
        snaps[i].hr = qhr;
        snaps[i].itf = itf;
        if (qhr >= 0 && itf) refs.hold(itf, tt_com_safe_release);
        if (!qhr) got++;
    }
    for (DWORD i = 0; i < n; i++) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&r[i].hr), (uint32_t)snaps[i].hr) ||
            !tt::com_poke_ptr_ms(&r[i].itf, snaps[i].itf)) {
            for (DWORD j = 0; j <= i; j++) {
                (void)tt::com_clear(&r[j].itf);
                (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&r[j].hr), (uint32_t)E_NOINTERFACE);
            }
            return E_POINTER;
        }
    }
    for (DWORD i = n; i-- > 0;) {
        if (snaps[i].hr >= 0 && snaps[i].itf) refs.give(snaps[i].itf);
    }
    return got == n ? S_OK : got ? (HRESULT)0x00080012 /* CO_S_NOTALLINTERFACES */ : E_NOINTERFACE;
}
static bool try_hmod_set_insert(std::unordered_set<HMODULE> &set, HMODULE m)
{
    if (set.find(m) != set.end()) return true;
    if (set.size() >= set.max_size() || !tt::try_hash_insert_probe(set)) return false;
    set.insert(m);
    return true;
}
static void com_unload_all_servers(void)
{
    std::vector<HMODULE> unload;
    {
        tt::SysvScopedLock lk(servers_lock);
        size_t w = 0;
        for (size_t i = 0; i < servers.size(); i++) {
            if (!servers[i].probing && tt::try_vec_grow(unload, unload.size() + 1)) {
                unload.push_back(servers[i].mod);
            } else {
                if (w != i) servers[w] = servers[i];
                w++;
            }
        }
        servers.resize(w);
    }
    auto fl = api<BOOL (WINAPI *)(HMODULE), "kernel32", "FreeLibrary">();
    for (HMODULE m : unload) fl(m);
}
struct ComProbeCand {
    std::vector<HMODULE> mods;
    std::unordered_set<HMODULE> mod_set;
    ComProbeCand *next_retired = nullptr;
};
static ComProbeCand *retired_probe_cands = nullptr;
static void drain_retired_probe_cands(void);
TT_RETIRE_DRAIN_HOOK(g_com_probe_drain_hook, drain_retired_probe_cands)
static void repush_retired_probe_cands(void *p)
{
    auto *rem = static_cast<ComProbeCand *>(p);
    if (!rem) return;
    ComProbeCand *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    ComProbeCand *h = __atomic_load_n(&retired_probe_cands, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&retired_probe_cands, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_com_probe_drain_hook);
}
static void drain_retired_probe_cands(void)
{
    if (__builtin_expect(__atomic_load_n(&retired_probe_cands, __ATOMIC_ACQUIRE) == nullptr, 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_com_probe_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_probe_cands, /*at_end=*/true);
    ComProbeCand *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&retired_probe_cands, (ComProbeCand *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        ComProbeCand *n = nullptr;
        {
            tt::NoStop ns;
            n = list->next_retired;
            repush.held(n);
            list->next_retired = nullptr;
        }
        delete list;
        list = n;
    }
    repush.end();
}

static WINAPI void tt_CoFreeUnusedLibrariesEx(DWORD delay, DWORD reserved)
{
    tt_com_mta_drain_retired_inline();
    (void)reserved;
    long apt = tt_com_apartment();
    if (apt < 0) return;   /* Windows: no-op on threads where COM is not initialized */
    bool is_sta = apt > 0;
    typedef HRESULT (WINAPI *dcun_t)(void);
    drain_retired_probe_cands();
    auto *cand = new (std::nothrow) ComProbeCand();
    if (!cand) return;
    tt::Box<std::unordered_set<HMODULE>> ok_unload; /* lives across DllCanUnloadNow */
    if (!ok_unload) { delete cand; return; }
    tt::BoxVec<HMODULE> unload;      /* lives across FreeLibrary */
    if (!unload.v) { delete cand; return; }
    tt::UnwindUndo probe_u((void *)nullptr, [](void *p) {
        auto *pc = static_cast<ComProbeCand *>(p);
        if (!pc) return;
        {
            tt::PlainLock lk(servers_lock);
            for (server_dll &s : servers)
                if (pc->mod_set.find(s.mod) != pc->mod_set.end()) s.probing = false;
        }
        ComProbeCand *h = __atomic_load_n(&retired_probe_cands, __ATOMIC_RELAXED);
        do { pc->next_retired = h; }
        while (!__atomic_compare_exchange_n(&retired_probe_cands, &h, pc, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_com_probe_drain_hook);
    }, true);
    /* Snapshot all non-probing servers and mark them probing so no concurrent call frees them while we call
     * DllCanUnloadNow unlocked (Win11 26100 RUN27 JG 5: DllCanUnloadNow is asked on every call even for
     * non-matching ThreadingModel/apartment combinations). */
    {
        tt::SysvScopedLock lk(servers_lock);
        for (server_dll &s : servers) {
            if (s.probing) continue;
            if (!tt::try_vec_grow(cand->mods, cand->mods.size() + 1) || !try_hmod_set_insert(cand->mod_set, s.mod))
                break;
            s.probing = true;
            s.used = false;
            cand->mods.push_back(s.mod);
        }
        if (!cand->mods.empty()) probe_u.held(cand);
    }
    if (cand->mods.empty()) { delete cand; return; }
    auto gpa = api<void *(WINAPI *)(HMODULE, const char *), "kernel32", "GetProcAddress">();
    for (HMODULE m : cand->mods) {
        dcun_t can = (dcun_t)gpa(m, "DllCanUnloadNow");
        if (can && tt_code_callable((const void *)can)) {
            HRESULT hr = S_FALSE;
            { tt::AppCall app; hr = can(); }
            if (hr == S_OK) try_hmod_set_insert(*ok_unload, m);
        }
    }
    uint64_t now_100ns = tt_monotonic_100ns();
    if (!now_100ns) now_100ns = 1;
    uint64_t delay_100ns = (uint64_t)(delay == 0xFFFFFFFFu ? 600000u : delay) * 10000ull;
    {
        tt::SysvScopedLock lk(servers_lock);
        size_t w = 0;
        for (size_t i = 0; i < servers.size(); i++) {
            server_dll &s = servers[i];
            bool drop = false;
            if (cand->mod_set.find(s.mod) != cand->mod_set.end()) {
                bool want = ok_unload->find(s.mod) != ok_unload->end();
                bool eligible = is_sta ? ((s.models & (SRV_MOD_STA | SRV_MOD_BOTH)) != 0)
                                       : ((s.models & (SRV_MOD_FREE | SRV_MOD_BOTH)) != 0);
                if (want && !s.used && eligible) {
                    bool immediate = is_sta && (s.models == SRV_MOD_STA);
                    if (!s.ok_since_100ns) s.ok_since_100ns = now_100ns;
                    uint64_t need = immediate ? 0 : delay_100ns;
                    if ((need == 0 || (now_100ns - s.ok_since_100ns) >= need) &&
                        tt::try_vec_grow(*unload.v, unload.v->size() + 1)) {
                        unload.v->push_back(s.mod);
                        drop = true;
                    } else {
                        s.probing = false;
                    }
                } else {
                    if (!want || s.used) s.ok_since_100ns = 0;
                    s.probing = false;
                }
            }
            if (!drop) {
                if (w != i) servers[w] = s;
                w++;
            }
        }
        servers.resize(w);
        probe_u.end();
    }
    delete cand;
    auto fl = api<BOOL (WINAPI *)(HMODULE), "kernel32", "FreeLibrary">();
    for (HMODULE m : *unload.v) fl(m);
}
static WINAPI void tt_CoFreeUnusedLibraries(void) { tt_CoFreeUnusedLibrariesEx(0xFFFFFFFF, 0); }
static WINAPI void tt_CoFreeAllLibraries(void)
{
    tt_com_mta_drain_retired_inline();
    if (tt_com_apartment() < 0) return;
    com_unload_all_servers();
}
/* external references go through the standard stub manager (marshal.cpp) */
extern WINAPI HRESULT tt_marshal_lock_object_external(tt::IUnknown *obj, BOOL lock, BOOL last_unlock_releases);
static WINAPI __attribute__((no_stack_protector)) HRESULT tt_CoLockObjectExternal(tt::IUnknown *obj, BOOL lock, BOOL last_unlock_releases)
{
    tt_com_mta_drain_retired_inline();
    return tt_marshal_lock_object_external(obj, lock, last_unlock_releases);
}

/* ------------------------------------------------------------------ running object table */

/* The table is machine-wide on Windows (rpcss): here every registration is also published to the other
 * processes of the prefix as com/rot/<hash of the display name>-<pid>-<cookie> holding the display name
 * and an object reference, and lookups that miss locally look there. Entries are compared by moniker
 * (IsEqual) within the process and by display name across processes. RegisterActiveObject /
 * GetActiveObject use the name "!{CLSID}" (Windows' item moniker) without a moniker object. */
namespace {
struct rot_entry {
    DWORD cookie = 0;
    tt::IUnknown *obj = nullptr;
    IMoniker *name = nullptr;
    FILETIME changed = {};
    std::vector<BYTE> comp;
    std::vector<BYTE> raw_obj;
    std::vector<BYTE> raw_mk;
    std::string file;
    orpc::ObjRef ref = {};
    int in_use = 0;
    bool revoked = false;
    bool exported = false;
    bool irot_raw = false;
    DWORD apt_id = 0;
    long reg_apt = 0;
};
pthread_rwlock_t rot_lock = PTHREAD_RWLOCK_INITIALIZER;
pthread_mutex_t rot_file_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<DWORD, rot_entry> rot;
std::unordered_map<uint64_t, std::vector<DWORD>> rot_by_comp;
std::unordered_map<IMoniker *, std::vector<DWORD>> rot_by_moniker;
DWORD rot_next;

static constexpr uint32_t ROT_FILE_MAGIC = 0x54524F32u; /* "TRO2" */
#pragma pack(push, 4)
struct rot_file_hdr {
    uint32_t magic;
    uint32_t flags; /* bit 0: has_orpc_ref */
    orpc::ObjRef ref;
    FILETIME changed;
    uint32_t comp_len;
    uint32_t mk_len;
    uint32_t obj_len;
};
#pragma pack(pop)
static_assert(sizeof(rot_file_hdr) == 60, "rot_file_hdr fixed wire layout");

HRESULT rot_marshal_to_bytes(tt::IUnknown *u, const GUID &iid, DWORD ctx, DWORD flags, std::vector<BYTE> *out, long src_apt = -1)
{
    out->clear();
    if (!u) return E_INVALIDARG;
    IStream_ *st = tt_create_memory_stream();
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_u(st, [](void *p) { static_cast<IStream_ *>(p)->Release(); });
    typedef HRESULT (WINAPI *cmi_t)(IStream_ *, const GUID *, tt::IUnknown *, DWORD, void *, DWORD);
    typedef HRESULT (WINAPI *crmd_t)(IStream_ *);
    HRESULT hr = (src_apt >= 0)
        ? tt_marshal_interface_with_apt(st, iid, u, ctx, flags, src_apt)
        : api<cmi_t, "ole32", "CoMarshalInterface">()(st, &iid, u, ctx, nullptr, flags);
    if (hr >= 0) {
        uint64_t sz = 0;
        if (st->Seek(0, 1, &sz) < 0 || st->Seek(0, 0, nullptr) < 0 || sz > 0x7FFFFFFFull) {
            hr = E_FAIL;
        } else if (sz && !tt::try_vec_grow(*out, (size_t)sz)) {
            hr = E_OUTOFMEMORY;
        } else {
            out->resize((size_t)sz);
            ULONG got = 0;
            if (sz && (st->Read(out->data(), (ULONG)sz, &got) < 0 || got != (ULONG)sz)) {
                out->clear();
                hr = E_FAIL;
            }
        }
        if (hr < 0 && st->Seek(0, 0, nullptr) >= 0) api<crmd_t, "ole32", "CoReleaseMarshalData">()(st);
    }
    st_u.end();
    st->Release();
    return hr;
}
HRESULT rot_unmarshal_from_bytes(const BYTE *data, size_t len, const GUID &iid, void **out)
{
    *out = nullptr;
    if (!data || !len || len > 0x7FFFFFFFu) return E_INVALIDARG;
    IStream_ *st = tt_create_memory_stream();
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_u(st, [](void *p) { static_cast<IStream_ *>(p)->Release(); });
    ULONG put = 0;
    HRESULT hr = (st->Write(data, (ULONG)len, &put) >= 0 && put == (ULONG)len && st->Seek(0, 0, nullptr) >= 0)
        ? api<HRESULT (WINAPI *)(IStream_ *, const GUID *, void **), "ole32", "CoUnmarshalInterface">()(st, &iid, out)
        : E_FAIL;
    st_u.end();
    st->Release();
    return hr;
}
void rot_release_marshal_bytes(const std::vector<BYTE> &data)
{
    if (data.empty() || data.size() > 0x7FFFFFFFu) return;
    IStream_ *st = tt_create_memory_stream();
    if (!st) return;
    tt::UnwindUndo st_u(st, [](void *p) { static_cast<IStream_ *>(p)->Release(); });
    ULONG put = 0;
    if (st->Write(data.data(), (ULONG)data.size(), &put) >= 0 && put == (ULONG)data.size() && st->Seek(0, 0, nullptr) >= 0)
        api<HRESULT (WINAPI *)(IStream_ *), "ole32", "CoReleaseMarshalData">()(st);
    st_u.end();
    st->Release();
}
bool rot_write_file_locked(const std::string &path, bool has_orpc_ref, const orpc::ObjRef &ref, FILETIME changed,
                           const std::vector<BYTE> &comp, const std::vector<BYTE> &mk, const std::vector<BYTE> &obj)
{
    if (comp.size() > 0x7FFFFFFFu || mk.size() > 0x7FFFFFFFu || obj.size() > 0x7FFFFFFFu) return false;
    rot_file_hdr hdr{};
    hdr.magic = ROT_FILE_MAGIC;
    hdr.flags = has_orpc_ref ? 1u : 0u;
    hdr.ref = ref;
    hdr.changed = changed;
    hdr.comp_len = (uint32_t)comp.size();
    hdr.mk_len = (uint32_t)mk.size();
    hdr.obj_len = (uint32_t)obj.size();
    size_t total = sizeof(hdr);
    if (!tt::checked_add(total, comp.size(), &total) ||
        !tt::checked_add(total, mk.size(), &total) ||
        !tt::checked_add(total, obj.size(), &total) ||
        !tt::can_alloc_hw(total))
        return false;
    std::unique_ptr<BYTE[]> buf(new (std::nothrow) BYTE[total]);
    if (!buf) return false;
    size_t off = 0;
    memcpy(buf.get() + off, &hdr, sizeof hdr); off += sizeof hdr;
    if (!comp.empty()) { memcpy(buf.get() + off, comp.data(), comp.size()); off += comp.size(); }
    if (!mk.empty()) { memcpy(buf.get() + off, mk.data(), mk.size()); off += mk.size(); }
    if (!obj.empty()) { memcpy(buf.get() + off, obj.data(), obj.size()); off += obj.size(); }
    return tt_write_file_atomic(path.c_str(), buf.get(), off, 0600, false);
}
bool rot_write_file(const std::string &path, bool has_orpc_ref, const orpc::ObjRef &ref, FILETIME changed,
                    const std::vector<BYTE> &comp, const std::vector<BYTE> &mk, const std::vector<BYTE> &obj)
{
    tt::SysvScopedLock fl(rot_file_lock);
    return rot_write_file_locked(path, has_orpc_ref, ref, changed, comp, mk, obj);
}
bool rot_read_file(const std::string &path, rot_file_hdr *hdr, std::vector<BYTE> *comp,
                   std::vector<BYTE> *mk, std::vector<BYTE> *obj, bool want_mk, bool want_obj)
{
    int fd = tt_open_eintr(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st{};
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= (off_t)sizeof(*hdr) &&
              tt_read_all_fd(fd, hdr, sizeof(*hdr)) && hdr->magic == ROT_FILE_MAGIC;
    if (ok) {
        uint64_t total = (uint64_t)sizeof(*hdr) + hdr->comp_len + hdr->mk_len + hdr->obj_len;
        ok = total <= (uint64_t)st.st_size;
    }
    if (ok && comp) {
        comp->clear();
        if (hdr->comp_len && !tt::try_vec_grow(*comp, hdr->comp_len)) ok = false;
        else {
            comp->resize(hdr->comp_len);
            ok = hdr->comp_len == 0 || tt_read_all_fd(fd, comp->data(), hdr->comp_len);
        }
    } else if (ok && hdr->comp_len) {
        ok = lseek(fd, (off_t)hdr->comp_len, SEEK_CUR) >= 0;
    }
    if (ok && want_mk && mk) {
        mk->clear();
        if (hdr->mk_len && !tt::try_vec_grow(*mk, hdr->mk_len)) ok = false;
        else {
            mk->resize(hdr->mk_len);
            ok = hdr->mk_len == 0 || tt_read_all_fd(fd, mk->data(), hdr->mk_len);
        }
    } else if (ok && hdr->mk_len && want_obj) {
        ok = lseek(fd, (off_t)hdr->mk_len, SEEK_CUR) >= 0;
    }
    if (ok && want_obj && obj) {
        obj->clear();
        if (hdr->obj_len && !tt::try_vec_grow(*obj, hdr->obj_len)) ok = false;
        else {
            obj->resize(hdr->obj_len);
            ok = hdr->obj_len == 0 || tt_read_all_fd(fd, obj->data(), hdr->obj_len);
        }
    }
    close(fd);
    return ok;
}
bool rot_parse_fname_pid_cookie(const char *name, unsigned *pid_out, DWORD *cookie_out)
{
    /* Format: c<16 hex>-<pid>-<cookie> */
    if (!name || name[0] != 'c' || strlen(name) < 20 || name[17] != '-' || strstr(name, ".tmp") || strstr(name, ".tt-tmp.")) return false;
    char *end1 = nullptr, *end2 = nullptr;
    unsigned long pid = strtoul(name + 18, &end1, 10);
    if (!end1 || end1 == name + 18 || *end1 != '-') return false;
    unsigned long ck = strtoul(end1 + 1, &end2, 10);
    if (!end2 || end2 == end1 + 1 || *end2 != '\0') return false;
    if (pid_out) *pid_out = (unsigned)pid;
    if (cookie_out) *cookie_out = (DWORD)ck;
    return true;
}

uint64_t bytes_hash(const BYTE *p, size_t n)
{
    uint64_t h = TT_FNV1A_64_OFFSET;
    for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * TT_FNV1A_64_PRIME;
    return h;
}
/* Unlinks `it` from all secondary indices BEFORE moving out its `comp` vector and erasing from `rot`. */
rot_entry rot_take_and_erase_locked(std::unordered_map<DWORD, rot_entry>::iterator it)
{
    DWORD ck = it->first;
    if (!it->second.comp.empty()) {
        auto cit = rot_by_comp.find(bytes_hash(it->second.comp.data(), it->second.comp.size()));
        if (cit != rot_by_comp.end()) {
            auto &v = cit->second;
            for (size_t i = 0; i < v.size(); i++) if (v[i] == ck) { v[i] = v.back(); v.pop_back(); break; }
            if (v.empty()) rot_by_comp.erase(cit);
        }
    }
    if (it->second.name) {
        auto mit = rot_by_moniker.find(it->second.name);
        if (mit != rot_by_moniker.end()) {
            auto &v = mit->second;
            for (size_t i = 0; i < v.size(); i++) if (v[i] == ck) { v[i] = v.back(); v.pop_back(); break; }
            if (v.empty()) rot_by_moniker.erase(mit);
        }
    }
    rot_entry out = std::move(it->second);
    rot.erase(it);
    return out;
}
int rot_retired_pending = 0;
struct RotPinVec {
    std::vector<rot_entry *> entries;
    RotPinVec *next_retired = nullptr;
};
static RotPinVec *retired_rot_pin_vecs = nullptr;
static void drain_retired_rot_pin_vecs(void);
TT_RETIRE_DRAIN_HOOK(g_rot_pin_vec_drain_hook, drain_retired_rot_pin_vecs)
static void repush_retired_rot_pin_vecs(void *p)
{
    auto *rem = static_cast<RotPinVec *>(p);
    if (!rem) return;
    RotPinVec *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    RotPinVec *h = __atomic_load_n(&retired_rot_pin_vecs, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&retired_rot_pin_vecs, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_rot_pin_vec_drain_hook);
}
static void drain_retired_rot_pin_vecs(void)
{
    if (__builtin_expect(__atomic_load_n(&retired_rot_pin_vecs, __ATOMIC_ACQUIRE) == nullptr, 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_rot_pin_vec_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_rot_pin_vecs, /*at_end=*/true);
    RotPinVec *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&retired_rot_pin_vecs, (RotPinVec *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        RotPinVec *n = nullptr;
        {
            tt::NoStop ns;
            n = list->next_retired;
            repush.held(n);
            list->next_retired = nullptr;
        }
        delete list;
        list = n;
    }
    repush.end();
}
void rot_unpublish(rot_entry &e);
void rot_destroy_unlocked(rot_entry &e)
{
    rot_unpublish(e);
    if (e.obj) tt_com_safe_release(e.obj);
    if (e.name) tt_com_safe_release(e.name);
}
void drain_retired_rot()
{
    drain_retired_rot_pin_vecs();
    if (__builtin_expect(__atomic_load_n(&rot_retired_pending, __ATOMIC_ACQUIRE) == 0, 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    for (;;) {
        rot_entry dead{};
        bool have = false, more = false;
        {
            tt::SysvScopedWrLock l(rot_lock);
            __atomic_store_n(&rot_retired_pending, 0, __ATOMIC_SEQ_CST);
            for (auto it = rot.begin(); it != rot.end(); ++it) {
                if (!it->second.revoked) continue;
                if (!have && __atomic_load_n(&it->second.in_use, __ATOMIC_SEQ_CST) == 0) {
                    dead = rot_take_and_erase_locked(it);
                    have = true;
                    for (auto jt = rot.begin(); jt != rot.end(); ++jt) {
                        if (jt->second.revoked) { more = true; break; }
                    }
                    break;
                }
                more = true;
            }
            if (more)
                __atomic_store_n(&rot_retired_pending, 1, __ATOMIC_RELEASE);
        }
        if (!have) break;
        rot_destroy_unlocked(dead);
        if (!more) break;
    }
}
/* Release in_use pins taken on cookies; destroys any entries that were revoked while pinned, outside rot_lock. */
void rot_unpin(const std::vector<DWORD> &cookies, tt::UnwindUndo *u = nullptr)
{
    if (cookies.empty()) { if (u) u->end(); return; }
    std::vector<DWORD> maybe_dead;
    {
        tt::SysvScopedRdLock l(rot_lock);
        for (DWORD ck : cookies) {
            auto it = rot.find(ck);
            if (it == rot.end()) continue;
            if (__atomic_sub_fetch(&it->second.in_use, 1, __ATOMIC_SEQ_CST) == 0 && it->second.revoked) {
                if (tt::try_vec_grow(maybe_dead, maybe_dead.size() + 1))
                    maybe_dead.push_back(ck);
                else
                    __atomic_add_fetch(&rot_retired_pending, 1, __ATOMIC_SEQ_CST);
            }
        }
        if (u) u->end();
    }
    if (maybe_dead.empty()) return;
    std::vector<rot_entry> dead;
    {
        tt::SysvScopedWrLock l(rot_lock);
        for (DWORD ck : maybe_dead) {
            auto it = rot.find(ck);
            if (it != rot.end() && it->second.revoked && __atomic_load_n(&it->second.in_use, __ATOMIC_SEQ_CST) == 0) {
                if (tt::try_vec_grow(dead, dead.size() + 1))
                    dead.push_back(rot_take_and_erase_locked(it));
                else
                    __atomic_add_fetch(&rot_retired_pending, 1, __ATOMIC_SEQ_CST);
            }
        }
    }
    for (rot_entry &e : dead) rot_destroy_unlocked(e);
}
void rot_unpin_entries(const std::vector<rot_entry *> &entries, tt::UnwindUndo *u = nullptr)
{
    if (entries.empty()) { if (u) u->end(); return; }
    std::vector<DWORD> maybe_dead;
    {
        tt::SysvScopedRdLock l(rot_lock);
        for (rot_entry *e : entries) {
            if (__atomic_sub_fetch(&e->in_use, 1, __ATOMIC_SEQ_CST) == 0 && e->revoked) {
                if (tt::try_vec_grow(maybe_dead, maybe_dead.size() + 1))
                    maybe_dead.push_back(e->cookie);
                else
                    __atomic_add_fetch(&rot_retired_pending, 1, __ATOMIC_SEQ_CST);
            }
        }
        if (u) u->end();
    }
    if (maybe_dead.empty()) return;
    std::vector<rot_entry> dead;
    {
        tt::SysvScopedWrLock l(rot_lock);
        for (DWORD ck : maybe_dead) {
            auto it = rot.find(ck);
            if (it != rot.end() && it->second.revoked && __atomic_load_n(&it->second.in_use, __ATOMIC_SEQ_CST) == 0) {
                if (tt::try_vec_grow(dead, dead.size() + 1))
                    dead.push_back(rot_take_and_erase_locked(it));
                else
                    __atomic_add_fetch(&rot_retired_pending, 1, __ATOMIC_SEQ_CST);
            }
        }
    }
    for (rot_entry &e : dead) rot_destroy_unlocked(e);
}
void unpin_rot_one_unwind(void *p)
{
    auto *e = static_cast<rot_entry *>(p);
    if (!e) return;
    /* at_end=true runs under tt_nosuspend >= 1 even on SEH/longjmp unwind: decrement e->in_use
     * first (never touching e afterward) then flag global rot_retired_pending for off-lock reap. */
    __atomic_sub_fetch(&e->in_use, 1, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&rot_retired_pending, 1, __ATOMIC_SEQ_CST);
}
void unpin_rot_vec_unwind(void *p)
{
    auto *v = static_cast<RotPinVec *>(p);
    if (!v) return;
    /* at_end=true runs under tt_nosuspend >= 1 even on SEH/longjmp unwind: release pins
     * atomically and retire the vector node to the drain hook without locks/free/guest calls. */
    if (!v->entries.empty()) {
        for (rot_entry *e : v->entries)
            __atomic_sub_fetch(&e->in_use, 1, __ATOMIC_SEQ_CST);
        __atomic_add_fetch(&rot_retired_pending, 1, __ATOMIC_SEQ_CST);
    }
    RotPinVec *h = __atomic_load_n(&retired_rot_pin_vecs, __ATOMIC_RELAXED);
    do { v->next_retired = h; }
    while (!__atomic_compare_exchange_n(&retired_rot_pin_vecs, &h, v, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_rot_pin_vec_drain_hook);
}

void now_filetime(FILETIME *t)
{
    tt_ft100_store(tt_now_ft100(), t);
}

void safe_rel_unk(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }

class MonikerEnum final : public tt::Com<MonikerEnum, IEnumMoniker> {
    LONG own_refs_ = 1;
    std::vector<IMoniker *> items_; size_t pos_ = 0;
    explicit MonikerEnum(std::vector<IMoniker *> v, size_t pos) : items_(static_cast<std::vector<IMoniker *> &&>(v)), pos_(pos) {}
public:
    static MonikerEnum *create(const std::vector<IMoniker *> &src, size_t pos = 0)
    {
        tt::BoxVec<IMoniker *> v;
        if (!v.v || (src.size() && !tt::try_vec_grow(*v.v, src.size()))) return nullptr;
        tt::CallRefs refs;
        for (IMoniker *m : src) {
            if (tt_probe_com_iface(m, 3, true)) {
                { tt::AppCall app; m->AddRef(); }
                refs.hold(m, safe_rel_unk);
                v.v->push_back(m);
            }
        }
        MonikerEnum *e = new (std::nothrow) MonikerEnum(std::move(*v.v), pos);
        if (!e) return nullptr;
        for (IMoniker *m : e->items_) refs.give(m);
        return e;
    }
    ~MonikerEnum() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *e = static_cast<MonikerEnum *>(p);
        if (!e) return;
        if (!tt_unwind_ending && !e->items_.empty()) {
            tt::UnwindUndo retry(e, destroy);
            while (!e->items_.empty()) {
                IMoniker *m = e->items_.back();
                e->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(m);
            }
            retry.end();
        }
        delete e;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumMoniker }); }
    HRESULT WINAPI Next(ULONG n, IMoniker **out, ULONG *fetched) override
    {
        if (!out || (n > 1 && !fetched)) return E_INVALIDARG;
        if (fetched && !tt_mem_writable(fetched, sizeof(*fetched))) return E_POINTER;
        if (!tt_probe_write_array(out, n, sizeof(IMoniker *))) return E_POINTER;
        AddRef();
        tt::CallRefs refs;
        refs.hold(static_cast<IEnumMoniker *>(this));
        IMoniker *stack_got[16];
        IMoniker **got = stack_got;
        if (n > 16) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)n, sizeof(IMoniker *), &bytes)) return E_OUTOFMEMORY;
            got = (IMoniker **)malloc(bytes);
            if (!got) return E_OUTOFMEMORY;
            refs.hold(got, free);
        }
        size_t saved_pos = pos_;
        ULONG k = 0;
        while (k < n && pos_ < items_.size()) {
            IMoniker *m = items_[pos_++];
            if (tt_probe_com_iface(m, 3, true)) {
                { tt::AppCall app; m->AddRef(); }
                refs.hold(m, safe_rel_unk);
            }
            got[k++] = m;
        }
        if (fetched && !tt::com_poke_u32_ms((uint32_t *)fetched, k)) { pos_ = saved_pos; return E_POINTER; }
        for (ULONG j = 0; j < k; j++) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(&out[j]), got[j])) {
                for (ULONG z = 0; z < j; z++) (void)tt::com_clear(&out[z]);
                if (fetched) (void)tt::com_poke_u32_ms((uint32_t *)fetched, 0u);
                pos_ = saved_pos;
                return E_POINTER;
            }
        }
        for (ULONG j = 0; j < k; j++) refs.give(got[j]);
        return (k == n) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override { size_t left = items_.size() - pos_; if (n > left) { pos_ = items_.size(); return S_FALSE; } pos_ += n; return S_OK; }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        MonikerEnum *c = MonikerEnum::create(items_, pos_);
        return tt::com_publish_owned(out, static_cast<IEnumMoniker *>(c), c);
    }
};

/* Win11 ROT moniker preparation: Reduce -> (optional GetTimeOfLastChange) -> QI(IROTData)->GetComparisonData,
 * or fallback GetDisplayName + GetClassID. Returns owning reduced moniker ref on success. */
HRESULT rot_prepare_moniker(IMoniker *name, bool for_register, IMoniker **reduced_out, FILETIME *ft_out,
                            std::vector<BYTE> *comp_out)
{
    if (reduced_out) *reduced_out = nullptr;
    comp_out->clear();
    if (!name || !tt_probe_com_iface(name, 23, true)) return E_INVALIDARG;
    typedef HRESULT (WINAPI *cbc_t)(DWORD, IBindCtx **);
    IBindCtx *bc = nullptr;
    HRESULT hr = api<cbc_t, "ole32", "CreateBindCtx">()(0, &bc);
    if (hr < 0 || !bc) return hr < 0 ? hr : E_OUTOFMEMORY;
    tt::CallRefs refs;
    refs.hold(bc);

    IMoniker *reduced = nullptr;
    HRESULT rhr = E_FAIL;
    { tt::AppCall app; rhr = name->Reduce(bc, 0 /* MKRREDUCE_ALL */, nullptr, &reduced); }
    bool use_reduced = (rhr >= 0 && reduced && tt_probe_com_iface(reduced, 23, true));
    IMoniker *use_mk = use_reduced ? reduced : name;
    if (!use_reduced) {
        if (rhr >= 0 && reduced) tt::com_release_safe(reduced);
        reduced = nullptr;
        { tt::AppCall app; name->AddRef(); }
    }
    refs.hold(use_mk, safe_rel_unk);

    if (ft_out) {
        now_filetime(ft_out);
        if (for_register) {
            FILETIME mft = {};
            HRESULT thr = E_FAIL;
            { tt::AppCall app; thr = use_mk->GetTimeOfLastChange(bc, nullptr, &mft); }
            if (thr >= 0) *ft_out = mft;
        }
    }

    IROTData *rd = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    GUID giid = IID_IROTData;
    { tt::AppCall app; qhr = use_mk->QueryInterface(giid, (void **)&rd); }
    if (qhr >= 0 && rd && tt_probe_com_iface(rd, 4, true)) {
        refs.hold(rd, safe_rel_unk);
        BYTE buf[2048];
        ULONG cb = 0;
        HRESULT ghr = E_FAIL;
        { tt::AppCall app; ghr = rd->GetComparisonData(buf, sizeof(buf), &cb); }
        refs.undo(rd);
        refs.undo(bc);
        if (ghr == S_OK && cb <= sizeof(buf)) {
            comp_out->assign(buf, buf + cb);
            if (reduced_out) { refs.give(use_mk); *reduced_out = use_mk; }
            return S_OK;
        }
        /* CompositeMoniker containing a PointerMoniker returns E_NOTIMPL from GetComparisonData,
         * yet Windows ROT::Register still succeeds for (I1, I1, P) (moniker.c:3342). */
        if (ghr == E_NOTIMPL) {
            if (reduced_out) { refs.give(use_mk); *reduced_out = use_mk; }
            return S_OK;
        }
        return ghr < 0 ? ghr : E_FAIL;
    } else if (qhr >= 0 && rd) {
        tt::com_release_safe(rd);
    }

    WCHAR *disp = nullptr;
    HRESULT dhr = E_NOTIMPL;
    { tt::AppCall app; dhr = use_mk->GetDisplayName(bc, nullptr, &disp); }
    if (dhr < 0 || !disp) {
        HRESULT ret = dhr < 0 ? dhr : E_FAIL;
        DWORD sys = 0;
        HRESULT shr = E_FAIL;
        { tt::AppCall app; shr = use_mk->IsSystemMoniker(&sys); }
        if (shr == S_OK && sys == 5 /* MKSYS_POINTERMONIKER */) {
            /* Win11: CreatePointerMoniker(NULL) returns E_INVALIDARG in ROT::Register (unmarshalable NULL),
             * while CreatePointerMoniker(non-NULL) returns E_NOTIMPL. */
            if (for_register && ret == E_NOTIMPL && ::tt_pointer_moniker_is_null(use_mk))
                ret = E_INVALIDARG;
            return ret;
        }
        /* Minimal custom monikers without GetDisplayName/IROTData still match in-process by IsEqual. */
        if (reduced_out) { refs.give(use_mk); *reduced_out = use_mk; }
        return S_OK;
    }
    refs.hold(disp, [](void *p) { tt_CoTaskMemFree(p); });
    GUID clsid = {};
    HRESULT chr = E_FAIL;
    { tt::AppCall app; chr = use_mk->GetClassID(&clsid); }
    refs.undo(bc);
    if (chr < 0) return chr;
    std::u16string snap;
    bool oom = false;
    if (!tt_peek_guest_wstr(disp, snap, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    size_t str_bytes = 0, total = 0;
    if (!tt::checked_mul(snap.size() + 1, sizeof(WCHAR), &str_bytes) ||
        __builtin_add_overflow(sizeof(GUID), str_bytes, &total) ||
        !tt::try_vec_grow(*comp_out, total))
        return E_OUTOFMEMORY;
    comp_out->resize(total);
    memcpy(comp_out->data(), &clsid, sizeof(GUID));
    memcpy(comp_out->data() + sizeof(GUID), snap.c_str(), str_bytes);
    if (reduced_out) { refs.give(use_mk); *reduced_out = use_mk; }
    return S_OK;
}
/* Finds a live registered entry matching comp (or name via IsEqual when comp is empty) without
 * calling guest IMoniker::IsEqual under rot_lock. Returns the entry's cookie (0 if not found). */
DWORD rot_find_cookie(IMoniker *name, const std::vector<BYTE> *comp)
{
    drain_retired_rot();
    if (comp && !comp->empty()) {
        tt::SysvScopedRdLock l(rot_lock);
        auto cit = rot_by_comp.find(bytes_hash(comp->data(), comp->size()));
        if (cit != rot_by_comp.end()) {
            for (DWORD ck : cit->second) {
                auto it = rot.find(ck);
                if (it != rot.end() && !it->second.revoked && it->second.comp == *comp) return ck;
            }
        }
        return 0;
    }
    if (!name) return 0;
    tt::BoxVec<std::pair<DWORD, IMoniker *>> cand;
    if (!cand.v) return 0;
    auto *pinned = new (std::nothrow) RotPinVec();
    if (!pinned) return 0;
    DWORD fast_hit = 0;
    tt::UnwindUndo pin_u((void *)nullptr, unpin_rot_vec_unwind, /*at_end=*/true);
    {
        tt::SysvScopedRdLock l(rot_lock);
        auto mit = rot_by_moniker.find(name);
        if (mit != rot_by_moniker.end()) {
            for (DWORD ck : mit->second) {
                auto it = rot.find(ck);
                if (it != rot.end() && !it->second.revoked) { fast_hit = ck; break; }
            }
        }
        if (!fast_hit) {
            for (auto &kv : rot) {
                rot_entry &e = kv.second;
                if (e.revoked || !e.name || !e.comp.empty()) continue;
                if (!tt::try_vec_grow(*cand.v, cand.v->size() + 1) ||
                    !tt::try_vec_grow(pinned->entries, pinned->entries.size() + 1)) break;
                __atomic_add_fetch(&e.in_use, 1, __ATOMIC_ACQ_REL);
                cand.v->push_back({ e.cookie, e.name });
                pinned->entries.push_back(&e);
            }
            if (!pinned->entries.empty()) pin_u.held(pinned);
        }
    }
    if (fast_hit || pinned->entries.empty()) { delete pinned; return fast_hit; }
    DWORD hit = 0;
    for (auto &[ck, m] : *cand.v) {
        if (tt_probe_com_iface(m, 14, true)) {
            HRESULT eq = S_FALSE;
            { tt::AppCall app; eq = m->IsEqual(name); }
            if (eq == S_OK) { hit = ck; break; }
        }
    }
    rot_unpin_entries(pinned->entries, &pin_u);
    delete pinned;
    return hit;
}
/* Pin and resolve the object of entry matching name/comp outside rot_lock, marshaling across apartments.
 * Returns S_OK on hit, MK_E_UNAVAILABLE when not in local ROT, or marshal error. */
HRESULT rot_lookup_obj(IMoniker *name, const std::vector<BYTE> *comp, tt::IUnknown **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    DWORD ck = rot_find_cookie(name, comp);
    if (!ck) return MK_E_UNAVAILABLE;
    rot_entry *pinned_e = nullptr;
    tt::IUnknown *obj = nullptr;
    long reg_apt = 0;
    bool irot_raw = false;
    tt::BoxVec<BYTE> raw_obj;
    if (!raw_obj.v) return E_OUTOFMEMORY;
    tt::UnwindUndo pin_u((void *)nullptr, unpin_rot_one_unwind, /*at_end=*/true);
    {
        tt::SysvScopedRdLock l(rot_lock);
        auto it = rot.find(ck);
        if (it != rot.end() && !it->second.revoked) {
            __atomic_add_fetch(&it->second.in_use, 1, __ATOMIC_ACQ_REL);
            pinned_e = &it->second;
            pin_u.held(pinned_e);
            obj = it->second.obj;
            reg_apt = it->second.reg_apt;
            irot_raw = it->second.irot_raw;
            if (irot_raw) *raw_obj.v = it->second.raw_obj;
        }
    }
    if (!pinned_e) return MK_E_UNAVAILABLE;
    if (irot_raw) {
        rot_unpin({ ck }, &pin_u);
        if (raw_obj.v->empty()) return MK_E_UNAVAILABLE;
        return rot_unmarshal_from_bytes(raw_obj.v->data(), raw_obj.v->size(), IID_IUnknown, (void **)out);
    }
    if (!obj) {
        rot_unpin({ ck }, &pin_u);
        return MK_E_UNAVAILABLE;
    }
    if (!tt_probe_com_iface(obj, 3, true)) {   /* freed or corrupt: no reference of ours to hand out or release */
        rot_unpin({ ck }, &pin_u);
        return MK_E_UNAVAILABLE;
    }
    { tt::AppCall app; obj->AddRef(); }
    tt::UnwindUndo obj_u(obj, [](void *p) { if (p && !tt_unwind_ending) tt_com_safe_release(p); });
    rot_unpin({ ck }, &pin_u);
    long cur_apt = tt_com_apartment();
    if (reg_apt >= 0 && cur_apt >= 0 && reg_apt != cur_apt) {
        HRESULT hr = tt_marshal_cross_apt(obj, reg_apt, IID_IUnknown, (void **)out);
        obj_u.end();
        tt_com_safe_release(obj);
        return hr;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), obj)) {
        obj_u.end();
        tt_com_safe_release(obj);
        return E_POINTER;
    }
    obj_u.end();
    return S_OK;
}
/* "": out-of-process COM is off (no private directory) */
std::string rot_dir(void)
{
    const char *c = orpc::com_directory();
    if (!c) return std::string();
    std::string d = std::string(c) + "/rot";
    mkdir(d.c_str(), 0700);
    return d;
}
/* publishes entry e for the other processes (and holds strong IExternalConnection when requested) */
void rot_publish(rot_entry &e, bool strong)
{
    if (!e.irot_raw && e.name) {
        static const GUID iid_im = { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        tt::IUnknown *im = nullptr;
        GUID giid = iid_im;
        HRESULT mhr = E_NOINTERFACE;
        if (tt_probe_com_slots(e.name, { 0 })) { tt::AppCall app; mhr = e.name->QueryInterface(giid, (void **)&im); }
        if (mhr >= 0 && im) {
            tt_com_safe_release(im);
            (void)rot_marshal_to_bytes(e.name, IID_IMoniker, 0 /* MSHCTX_LOCAL */, 1 /* MSHLFLAGS_TABLESTRONG */, &e.raw_mk);
        }
    }
    if (!e.irot_raw && !strong && e.comp.empty()) return;
    std::string dir = rot_dir();
    if (dir.empty()) return;
    if (!e.irot_raw) {
        if (orpc::export_itf(e.obj, IID_IUnknown, 0, &e.ref, strong, true) < 0) return;
        e.exported = true;
    }
    if (e.comp.empty()) return; /* keep e.exported = true so strong IExternalConnection stays held until Revoke */
    uint64_t h = bytes_hash(e.comp.data(), e.comp.size());
    char n[96]; snprintf(n, sizeof n, "/c%016llx-%u-%u", (unsigned long long)h, (unsigned)getpid(), (unsigned)e.cookie);
    std::string f = dir + n;
    if (!rot_write_file(f, !e.irot_raw, e.ref, e.changed, e.comp, e.raw_mk, e.irot_raw ? e.raw_obj : std::vector<BYTE>{})) {
        if (e.exported) { orpc::drop_ref(e.ref); e.exported = false; }
        return;
    }
    e.file = f;
}
void rot_unpublish(rot_entry &e)
{
    if (!e.file.empty()) {
        tt::SysvScopedLock fl(rot_file_lock);
        unlink(e.file.c_str());
        e.file.clear();
    }
    if (!e.irot_raw && !e.raw_mk.empty()) {
        rot_release_marshal_bytes(e.raw_mk);
        e.raw_mk.clear();
    }
    if (e.exported) { orpc::drop_ref(e.ref); e.exported = false; }
}
struct rot_remote_hit {
    rot_file_hdr hdr = {};
    DWORD cookie = 0;
    std::vector<BYTE> mk;
    std::vector<BYTE> obj;
};
/* Finds a live remote process's com/rot/ entry matching comp (optionally filtered to target_linux_pid != 0). */
bool rot_remote_find(const BYTE *comp_data, size_t comp_len, pid_t target_linux_pid,
                     bool want_mk, bool want_obj, rot_remote_hit *out)
{
    if (!comp_data || !comp_len) return false;
    char pre[24];
    snprintf(pre, sizeof pre, "c%016llx-", (unsigned long long)bytes_hash(comp_data, comp_len));
    std::string dir = rot_dir();
    if (dir.empty()) return false;
    DIR *d = opendir(dir.c_str());
    if (!d) return false;
    bool hit = false;
    while (struct dirent *de = tt_readdir(d)) {
        if (strncmp(de->d_name, pre, 18)) continue;
        unsigned pid = 0;
        DWORD ck = 0;
        if (!rot_parse_fname_pid_cookie(de->d_name, &pid, &ck)) continue;
        if (pid == (unsigned)getpid()) continue;
        if (target_linux_pid && (pid_t)pid != target_linux_pid) continue;
        std::string f = dir + "/" + de->d_name;
        if (kill((pid_t)pid, 0) && errno == ESRCH) { unlink(f.c_str()); continue; }   /* a dead process's entry */
        rot_file_hdr hdr{};
        std::vector<BYTE> cbuf, mkbuf, objbuf;
        if (!rot_read_file(f, &hdr, &cbuf, &mkbuf, &objbuf, want_mk, want_obj)) continue;
        if (cbuf.size() != comp_len || memcmp(cbuf.data(), comp_data, comp_len) != 0) continue;
        if (out) {
            out->hdr = hdr;
            out->cookie = ck;
            out->mk = std::move(mkbuf);
            out->obj = std::move(objbuf);
        }
        hit = true;
        break;
    }
    closedir(d);
    return hit;
}
/* another process's registration of comp: its object (referenced), or null */
tt::IUnknown *rot_remote(const std::vector<BYTE> *comp, bool probe_only, bool *found)
{
    *found = false;
    if (!comp || comp->empty()) return nullptr;
    rot_remote_hit hit{};
    if (!rot_remote_find(comp->data(), comp->size(), 0, false, !probe_only, &hit)) return nullptr;
    if (probe_only) { *found = true; return nullptr; }
    void *obj = nullptr;
    if (hit.hdr.flags & 1u) {
        if (orpc::import_itf(hit.hdr.ref, IID_IUnknown, &obj) >= 0 && obj) { *found = true; return (tt::IUnknown *)obj; }
    } else if (!hit.obj.empty()) {
        if (rot_unmarshal_from_bytes(hit.obj.data(), hit.obj.size(), IID_IUnknown, &obj) >= 0 && obj) { *found = true; return (tt::IUnknown *)obj; }
    }
    return nullptr;
}
void rot_remote_enum_mks(std::vector<std::vector<BYTE>> *out)
{
    std::string dir = rot_dir();
    if (dir.empty()) return;
    DIR *d = opendir(dir.c_str());
    if (!d) return;
    while (struct dirent *de = tt_readdir(d)) {
        unsigned pid = 0;
        DWORD ck = 0;
        if (!rot_parse_fname_pid_cookie(de->d_name, &pid, &ck)) continue;
        if (pid == (unsigned)getpid()) continue;
        std::string f = dir + "/" + de->d_name;
        if (kill((pid_t)pid, 0) && errno == ESRCH) { unlink(f.c_str()); continue; }
        rot_file_hdr hdr{};
        std::vector<BYTE> mkbuf;
        if (rot_read_file(f, &hdr, nullptr, &mkbuf, nullptr, true, false) && !mkbuf.empty())
            out->push_back(std::move(mkbuf));
    }
    closedir(d);
}
HRESULT rot_note_change_time_impl(DWORD cookie, FILETIME ft)
{
    bool pinned = false;
    {
        /* Lock order: rot_file_lock -> rot_lock so concurrent NoteChangeTime disk writes stay in exact commit order. */
        tt::SysvScopedLock fl(rot_file_lock);
        std::string file;
        bool has_orpc = false;
        orpc::ObjRef ref{};
        std::vector<BYTE> comp, mk, obj;
        {
            tt::SysvScopedWrLock l(rot_lock);
            auto it = rot.find(cookie);
            if (it == rot.end() || it->second.revoked) return E_INVALIDARG;
            it->second.changed = ft;
            if (!it->second.file.empty()) {
                __atomic_add_fetch(&it->second.in_use, 1, __ATOMIC_ACQ_REL);
                pinned = true;
                file = it->second.file;
                has_orpc = !it->second.irot_raw;
                ref = it->second.ref;
                comp = it->second.comp;
                mk = it->second.raw_mk;
                if (it->second.irot_raw) obj = it->second.raw_obj;
            }
        }
        if (pinned) rot_write_file_locked(file, has_orpc, ref, ft, comp, mk, obj);
    }
    if (pinned) rot_unpin({ cookie });
    return S_OK;
}
HRESULT rot_register(DWORD flags, tt::IUnknown *obj, IMoniker *name, std::vector<BYTE> *comp,
                     const FILETIME *changed, DWORD *cookie)
{
    bool dup = rot_find_cookie(name, comp) != 0;
    bool obj_ref = false, name_ref = false;
    if (tt_probe_com_iface(obj, 3, true)) { tt::AppCall app; obj->AddRef(); obj_ref = true; }
    if (name && tt_probe_com_iface(name, 3, true)) { tt::AppCall app; name->AddRef(); name_ref = true; }
    long reg_apt = tt_com_apartment();
    if (reg_apt < 0) reg_apt = 0;
    if (reg_apt > 0) orpc::prepare_apartment();
    auto gtid = api<DWORD (WINAPI *)(void), "kernel32", "GetCurrentThreadId">();
    DWORD cur_apt_id = (reg_apt > 0 && gtid) ? gtid() : 0;
    rot_entry copy;
    if (comp && !comp->empty()) {
        if (!tt::try_vec_grow(copy.comp, comp->size())) {
            if (name_ref) tt_com_safe_release(name);
            if (obj_ref) tt_com_safe_release(obj);
            return E_OUTOFMEMORY;
        }
        copy.comp.assign(comp->begin(), comp->end());
    }
    DWORD k = 0;
    bool oom = false;
    {
        tt::SysvScopedWrLock l(rot_lock);
        do { k = ++rot_next; } while (!k || rot.count(k));
        rot_entry e{};
        e.cookie = k;
        e.obj = obj;
        e.name = name;
        if (changed) e.changed = *changed;
        else now_filetime(&e.changed);
        if (comp) e.comp = std::move(*comp);
        e.in_use = 1; /* pinned during rot_publish */
        e.apt_id = cur_apt_id;
        e.reg_apt = reg_apt;
        copy.cookie = k;
        copy.obj = obj;
        copy.name = name;
        copy.changed = e.changed;
        copy.in_use = 1;
        copy.apt_id = cur_apt_id;
        copy.reg_apt = reg_apt;
        auto cit = rot_by_comp.end();
        bool created_c = false;
        if (!e.comp.empty()) {
            uint64_t ch = bytes_hash(e.comp.data(), e.comp.size());
            cit = rot_by_comp.find(ch);
            if (cit == rot_by_comp.end()) {
                if (!tt::try_hash_insert_probe(rot_by_comp)) oom = true;
                else {
                    cit = rot_by_comp.emplace(ch, std::vector<DWORD>()).first;
                    created_c = true;
                }
            }
            if (!oom && !tt::try_vec_grow(cit->second, cit->second.size() + 1u)) oom = true;
        }
        auto mit = rot_by_moniker.end();
        bool created_m = false;
        if (!oom && name) {
            mit = rot_by_moniker.find(name);
            if (mit == rot_by_moniker.end()) {
                if (!tt::try_hash_insert_probe(rot_by_moniker)) oom = true;
                else {
                    mit = rot_by_moniker.emplace(name, std::vector<DWORD>()).first;
                    created_m = true;
                }
            }
            if (!oom && !tt::try_vec_grow(mit->second, mit->second.size() + 1u)) oom = true;
        }
        if (!oom && !tt::try_hash_insert_probe(rot)) oom = true;
        if (oom) {
            if (created_m) rot_by_moniker.erase(mit);
            if (created_c) rot_by_comp.erase(cit);
        } else {
            if (cit != rot_by_comp.end()) cit->second.push_back(k);
            if (mit != rot_by_moniker.end()) mit->second.push_back(k);
            rot.emplace(k, std::move(e));
        }
    }
    if (oom) {
        if (name_ref) tt_com_safe_release(name);
        if (obj_ref) tt_com_safe_release(obj);
        return E_OUTOFMEMORY;
    }
    if (!dup) {
        bool other = false;
        rot_remote(&copy.comp, true, &other);
        dup = other;
    }
    /* published outside the lock (exporting may start the COM server thread); in_use == 1 keeps copy.obj alive.
     * Both strong and weak registrations are published cross-process; only ROTFLAGS_REGISTRATIONKEEPSALIVE takes IExternalConnection. */
    rot_publish(copy, (flags & 1u /* ROTFLAGS_REGISTRATIONKEEPSALIVE */) != 0);
    bool drop_pub = false;
    rot_entry dead{};
    bool has_dead = false;
    {
        tt::SysvScopedLock fl(rot_file_lock);
        bool rewrite = false;
        FILETIME latest_ft{};
        std::string file_copy;
        std::vector<BYTE> mk_copy;
        bool prep_ok = true;
        if (!copy.file.empty()) {
            if (tt::try_str_reserve(file_copy, copy.file.size())) file_copy = copy.file;
            else prep_ok = false;
        }
        if (prep_ok && !copy.raw_mk.empty()) {
            if (tt::try_vec_grow(mk_copy, copy.raw_mk.size())) mk_copy.assign(copy.raw_mk.begin(), copy.raw_mk.end());
            else prep_ok = false;
        }
        {
            tt::SysvScopedWrLock l(rot_lock);
            auto it = rot.find(k);
            if (it != rot.end()) {
                if (!it->second.revoked && prep_ok) {
                    it->second.file = std::move(file_copy);
                    it->second.ref = copy.ref;
                    it->second.exported = copy.exported;
                    it->second.raw_mk = std::move(mk_copy);
                    if (!copy.file.empty() &&
                        (it->second.changed.dwLowDateTime != copy.changed.dwLowDateTime ||
                         it->second.changed.dwHighDateTime != copy.changed.dwHighDateTime)) {
                        rewrite = true;
                        latest_ft = it->second.changed;
                    }
                } else drop_pub = true;
            }
        }
        if (rewrite) rot_write_file_locked(copy.file, true, copy.ref, latest_ft, copy.comp, copy.raw_mk, {});
    }
    {
        tt::SysvScopedWrLock l(rot_lock);
        auto it = rot.find(k);
        if (it != rot.end() && __atomic_sub_fetch(&it->second.in_use, 1, __ATOMIC_SEQ_CST) == 0 && it->second.revoked) {
            dead = rot_take_and_erase_locked(it);
            has_dead = true;
        }
    }
    if (drop_pub) rot_unpublish(copy);
    if (has_dead) rot_destroy_unlocked(dead);
    if (!tt::com_poke_u32_ms((uint32_t *)cookie, k)) {
        HRESULT rot_revoke(DWORD cookie);
        rot_revoke(k);
        return E_POINTER;
    }
    return dup ? MK_S_MONIKERALREADYREGISTERED : S_OK;
}
HRESULT rot_revoke(DWORD cookie)
{
    drain_retired_rot();
    rot_entry dead;
    bool destroy_now = false;
    {
        tt::SysvScopedWrLock l(rot_lock);
        auto it = rot.find(cookie);
        if (it == rot.end() || it->second.revoked) return E_INVALIDARG;
        it->second.revoked = true;
        if (__atomic_load_n(&it->second.in_use, __ATOMIC_SEQ_CST) == 0) {
            dead = rot_take_and_erase_locked(it);
            destroy_now = true;
        }
    }
    if (destroy_now) rot_destroy_unlocked(dead);
    return S_OK;
}
HRESULT rot_get(IMoniker *name, const std::vector<BYTE> *comp, tt::IUnknown **out)
{
    HRESULT hr = rot_lookup_obj(name, comp, out);
    if (hr != MK_E_UNAVAILABLE) return hr;
    bool found;
    tt::IUnknown *obj = rot_remote(comp, false, &found);
    if (!obj) return MK_E_UNAVAILABLE;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), obj)) { tt_com_safe_release(obj); return E_POINTER; }
    return S_OK;
}

class RunningObjectTable final : public IRunningObjectTable {
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IRunningObjectTable)
            return tt::com_publish(out, this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }            /* process-wide singleton */
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI Register(DWORD flags, tt::IUnknown *obj, IMoniker *name, DWORD *cookie) override
    {
        if (!obj || !name || !cookie || (flags & ~3u /* ROTFLAGS_REGISTRATIONKEEPSALIVE | ALLOWANYCLIENT */)) return E_INVALIDARG;
        if (!tt::com_poke_u32_ms((uint32_t *)cookie, 0u)) return E_POINTER;
        if (!tt_probe_com_iface(obj, 3, true) || !tt_probe_com_iface(name, 23, true)) return E_INVALIDARG;
        IMoniker *reduced = nullptr;
        FILETIME ft = {};
        tt::BoxVec<BYTE> comp;
        if (!comp.v) return E_OUTOFMEMORY;
        HRESULT hr = rot_prepare_moniker(name, true, &reduced, &ft, comp.v);
        if (hr < 0) return hr;
        tt::CallRefs refs;
        if (reduced) refs.hold(reduced, safe_rel_unk);
        /* Windows looks at the moniker first, then at the caller's right to let any client in. */
        return flags & 2u /* ROTFLAGS_ALLOWANYCLIENT */ ? (HRESULT)0x80004015 /* CO_E_WRONG_SERVER_IDENTITY */
                                                        : rot_register(flags, obj, reduced, comp.v, &ft, cookie);
    }
    HRESULT WINAPI Revoke(DWORD cookie) override { return rot_revoke(cookie); }
    HRESULT WINAPI IsRunning(IMoniker *name) override
    {
        if (!name || !tt_probe_com_iface(name, 23, true)) return E_INVALIDARG;
        IMoniker *reduced = nullptr;
        tt::BoxVec<BYTE> comp;
        if (!comp.v) return E_OUTOFMEMORY;
        HRESULT hr = rot_prepare_moniker(name, false, &reduced, nullptr, comp.v);
        if (hr < 0) return S_FALSE;
        tt::CallRefs refs;
        if (reduced) refs.hold(reduced, safe_rel_unk);
        bool found = rot_find_cookie(reduced, comp.v) != 0;
        if (!found) rot_remote(comp.v, true, &found);
        return found ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetObject(IMoniker *name, tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!name || !tt_probe_com_iface(name, 23, true)) return E_INVALIDARG;
        IMoniker *reduced = nullptr;
        tt::BoxVec<BYTE> comp;
        if (!comp.v) return E_OUTOFMEMORY;
        HRESULT hr = rot_prepare_moniker(name, false, &reduced, nullptr, comp.v);
        if (hr < 0) return hr;
        tt::CallRefs refs;
        if (reduced) refs.hold(reduced, safe_rel_unk);
        tt::IUnknown *got = nullptr;
        hr = rot_get(reduced, comp.v, &got);
        if (hr >= 0 && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), got)) {
            if (got) tt::com_release_safe(got);
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI NoteChangeTime(DWORD cookie, FILETIME *t) override
    {
        FILETIME ft{};
        if (!t || !tt_mem_readable(t, sizeof(FILETIME)) || !tt_probe_peek_copy(&ft, t, sizeof(ft))) return E_INVALIDARG;
        return rot_note_change_time_impl(cookie, ft);
    }
    HRESULT WINAPI GetTimeOfLastChange(IMoniker *name, FILETIME *t) override
    {
        if (!name || !t || !tt_mem_writable(t, sizeof(FILETIME))) return E_INVALIDARG;
        if (!tt_probe_com_iface(name, 23, true)) return E_INVALIDARG;
        IMoniker *reduced = nullptr;
        tt::BoxVec<BYTE> comp;
        if (!comp.v) return E_OUTOFMEMORY;
        HRESULT hr = rot_prepare_moniker(name, false, &reduced, nullptr, comp.v);
        if (hr < 0) return MK_E_UNAVAILABLE;
        tt::CallRefs refs;
        if (reduced) refs.hold(reduced, safe_rel_unk);
        DWORD ck = rot_find_cookie(reduced, comp.v);
        if (reduced) refs.undo(reduced);
        bool ok = false;
        FILETIME ft = {};
        if (ck) {
            tt::SysvScopedRdLock l(rot_lock);
            auto it = rot.find(ck);
            if (it != rot.end() && !it->second.revoked) { ft = it->second.changed; ok = true; }
        }
        if (!ok && !comp.v->empty()) {
            rot_remote_hit hit{};
            if (rot_remote_find(comp.v->data(), comp.v->size(), 0, false, false, &hit)) {
                ft = hit.hdr.changed;
                ok = true;
            }
        }
        if (!ok) return MK_E_UNAVAILABLE;
        return tt_probe_poke_copy(t, &ft, sizeof(ft)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI EnumRunning(IEnumMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        drain_retired_rot();
        std::vector<IMoniker *> names;
        std::vector<std::vector<BYTE>> raw_mks;
        auto *pinned = new (std::nothrow) RotPinVec();
        if (!pinned) return E_OUTOFMEMORY;
        bool oom = false;
        tt::UnwindUndo pin_u((void *)nullptr, unpin_rot_vec_unwind, /*at_end=*/true);
        {
            tt::SysvScopedRdLock l(rot_lock);
            for (auto &kv : rot) {
                rot_entry &e = kv.second;
                if (e.revoked) continue;
                if (e.name) {
                    if (!tt::try_vec_grow(names, names.size() + 1) ||
                        !tt::try_vec_grow(pinned->entries, pinned->entries.size() + 1)) { oom = true; break; }
                    __atomic_add_fetch(&e.in_use, 1, __ATOMIC_ACQ_REL);
                    names.push_back(e.name);
                    pinned->entries.push_back(&e);
                } else if (e.irot_raw && !e.raw_mk.empty()) {
                    if (!tt::try_vec_grow(raw_mks, raw_mks.size() + 1)) { oom = true; break; }
                    raw_mks.push_back(e.raw_mk);
                }
            }
            if (!pinned->entries.empty()) pin_u.held(pinned);
        }
        if (oom) {
            rot_unpin_entries(pinned->entries, &pin_u);
            delete pinned;
            return E_OUTOFMEMORY;
        }
        if (pinned->entries.empty()) { delete pinned; pinned = nullptr; }
        rot_remote_enum_mks(&raw_mks);
        tt::CallRefs temp_refs;
        for (const auto &blob : raw_mks) {
            IMoniker *mk = nullptr;
            if (rot_unmarshal_from_bytes(blob.data(), blob.size(), IID_IMoniker, (void **)&mk) >= 0 && mk) {
                temp_refs.hold(mk, safe_rel_unk);
                if (tt::try_vec_grow(names, names.size() + 1)) names.push_back(mk);
            }
        }
        MonikerEnum *en = MonikerEnum::create(names); /* AddRefs each name outside rot_lock while entries are pinned */
        if (en) temp_refs.hold(static_cast<IEnumMoniker *>(en));
        if (pinned) {
            rot_unpin_entries(pinned->entries, &pin_u);
            delete pinned;
        }
        if (!en) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IEnumMoniker *>(en))) return E_POINTER;
        temp_refs.give(static_cast<IEnumMoniker *>(en));
        return S_OK;
    }
};
RunningObjectTable the_rot;

/* "!{CLSID}": ItemMoniker comparison data that RegisterActiveObject registers under */
TT_GUID(CLSID_ItemMoniker_r, 0x00000304, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
std::vector<BYTE> active_comp(const GUID &clsid)
{
    char b[48];
    b[0] = '!';
    int len = 1 + (int)tt_guid_format_a(clsid, b + 1, sizeof b - 1, true, true);
    if (len < 0) len = 0;
    size_t n = (size_t)len + 1;
    std::vector<BYTE> c(sizeof(GUID) + n * sizeof(WCHAR));
    memcpy(c.data(), &CLSID_ItemMoniker_r, sizeof(GUID));
    WCHAR *w = (WCHAR *)(c.data() + sizeof(GUID));
    for (size_t i = 0; i < n; i++) w[i] = (WCHAR)(unsigned char)b[i];
    return c;
}
}

static WINAPI HRESULT tt_GetRunningObjectTable(DWORD reserved, IRunningObjectTable **out)
{
    (void)reserved;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), &the_rot) ? S_OK : E_INVALIDARG;
}

void tt_rot_clean_apartment(DWORD apt_id)
{
    if (!apt_id) return;
    drain_retired_rot();
    std::vector<rot_entry> dead;
    {
        tt::SysvScopedWrLock l(rot_lock);
        for (auto it = rot.begin(); it != rot.end(); ) {
            auto cur = it++;
            if (cur->second.revoked || cur->second.apt_id != apt_id) continue;
            cur->second.revoked = true;
            if (__atomic_load_n(&cur->second.in_use, __ATOMIC_SEQ_CST) == 0 &&
                tt::try_vec_grow(dead, dead.size() + 1u))
                dead.push_back(rot_take_and_erase_locked(cur));
            else
                __atomic_store_n(&rot_retired_pending, 1, __ATOMIC_RELEASE);
        }
    }
    for (rot_entry &d : dead) rot_destroy_unlocked(d);
}

/* ---- Unified InternalIrot* helpers (shared by combase_ext.cpp & combase_internal_ext.cpp) ---- */
namespace {
struct IrotIfaceData_ { ULONG ulCntData; BYTE abData[1]; };

IrotIfaceData_ *irot_alloc_data(const BYTE *p, size_t n)
{
    size_t sz = 0;
    if (!tt::checked_add<size_t>(sizeof(ULONG), n ? n : 1u, &sz)) return nullptr;
    IrotIfaceData_ *d = (IrotIfaceData_ *)tt_CoTaskMemAlloc(sz);
    if (!d) return nullptr;
    d->ulCntData = (ULONG)n;
    if (n) memcpy(d->abData, p, n);
    else d->abData[0] = 0;
    return d;
}
DWORD rot_find_cookie_by_key_locked(const BYTE *key, size_t key_len)
{
    if (key_len > 0) {
        auto cit = rot_by_comp.find(bytes_hash(key, key_len));
        if (cit != rot_by_comp.end()) {
            for (DWORD ck : cit->second) {
                auto it = rot.find(ck);
                if (it != rot.end() && !it->second.revoked &&
                    it->second.comp.size() == key_len && memcmp(it->second.comp.data(), key, key_len) == 0)
                    return ck;
            }
        }
        return 0;
    }
    for (const auto &kv : rot) {
        if (!kv.second.revoked && kv.second.irot_raw && kv.second.comp.empty())
            return kv.first;
    }
    return 0;
}
bool rot_encode_entry_obj(const rot_entry &e, std::vector<BYTE> *out)
{
    out->clear();
    if (e.irot_raw) { *out = e.raw_obj; return true; }
    if (e.exported) {
        BYTE buf[128];
        size_t n = tt_marshal_encode_orpc_objref(&e.ref, e.reg_apt, buf, sizeof buf);
        if (n) { out->assign(buf, buf + n); return true; }
    }
    return e.obj && rot_marshal_to_bytes(e.obj, IID_IUnknown, 3 /* MSHCTX_INPROC */, 2 /* MSHLFLAGS_TABLEWEAK */, out, e.reg_apt) >= 0;
}
} // namespace

HRESULT tt_rot_irot_register(const BYTE *key, size_t key_len, const BYTE *obj, size_t obj_len,
                             const BYTE *mk, size_t mk_len, const tt_irot_filetime *ft, DWORD flags,
                             DWORD *cookie_out)
{
    (void)flags;
    long reg_apt = tt_com_apartment();
    if (reg_apt < 0) return (HRESULT)0x80080003u;
    auto gtid = api<DWORD (WINAPI *)(void), "kernel32", "GetCurrentThreadId">();
    DWORD cur_apt_id = (reg_apt > 0 && gtid) ? gtid() : 0;
    FILETIME ch{};
    if (ft) { ch.dwLowDateTime = ft->dwLowDateTime; ch.dwHighDateTime = ft->dwHighDateTime; }
    else now_filetime(&ch);
    std::vector<BYTE> comp_v, obj_v, mk_v, comp_copy, obj_copy, mk_copy;
    if ((key_len && (!tt::try_vec_grow(comp_v, key_len) || !tt::try_vec_grow(comp_copy, key_len))) ||
        (obj_len && (!tt::try_vec_grow(obj_v, obj_len) || !tt::try_vec_grow(obj_copy, obj_len))) ||
        (mk_len && (!tt::try_vec_grow(mk_v, mk_len) || !tt::try_vec_grow(mk_copy, mk_len))))
        return E_OUTOFMEMORY;
    if (key_len) { comp_v.assign(key, key + key_len); comp_copy.assign(key, key + key_len); }
    if (obj_len) { obj_v.assign(obj, obj + obj_len); obj_copy.assign(obj, obj + obj_len); }
    if (mk_len) { mk_v.assign(mk, mk + mk_len); mk_copy.assign(mk, mk + mk_len); }
    rot_entry copy{};
    bool dup = false;
    DWORD k = 0;
    {
        tt::SysvScopedWrLock l(rot_lock);
        dup = rot_find_cookie_by_key_locked(key, key_len) != 0;
        do { k = ++rot_next; } while (!k || rot.count(k));
        rot_entry e{};
        e.cookie = k;
        e.changed = ch;
        e.comp = std::move(comp_v);
        e.raw_obj = std::move(obj_v);
        e.raw_mk = std::move(mk_v);
        e.in_use = 1;
        e.irot_raw = true;
        e.apt_id = cur_apt_id;
        e.reg_apt = reg_apt;
        copy.cookie = k;
        copy.changed = ch;
        copy.comp = std::move(comp_copy);
        copy.raw_obj = std::move(obj_copy);
        copy.raw_mk = std::move(mk_copy);
        copy.in_use = 1;
        copy.irot_raw = true;
        copy.apt_id = cur_apt_id;
        copy.reg_apt = reg_apt;
        auto cit = rot_by_comp.end();
        bool created_c = false;
        bool oom = false;
        if (!e.comp.empty()) {
            uint64_t ch_h = bytes_hash(e.comp.data(), e.comp.size());
            cit = rot_by_comp.find(ch_h);
            if (cit == rot_by_comp.end()) {
                if (!tt::try_hash_insert_probe(rot_by_comp)) oom = true;
                else {
                    cit = rot_by_comp.emplace(ch_h, std::vector<DWORD>()).first;
                    created_c = true;
                }
            }
            if (!oom && !tt::try_vec_grow(cit->second, cit->second.size() + 1u)) oom = true;
        }
        if (!oom && !tt::try_hash_insert_probe(rot)) oom = true;
        if (oom) {
            if (created_c) rot_by_comp.erase(cit);
            return E_OUTOFMEMORY;
        }
        if (cit != rot_by_comp.end()) cit->second.push_back(k);
        rot.emplace(k, std::move(e));
    }
    if (!dup && !copy.comp.empty()) {
        rot_remote_hit hit{};
        if (rot_remote_find(copy.comp.data(), copy.comp.size(), 0, false, false, &hit)) dup = true;
    }
    rot_publish(copy, false);
    bool drop_pub = false;
    rot_entry dead{};
    bool has_dead = false;
    {
        tt::SysvScopedLock fl(rot_file_lock);
        bool rewrite = false;
        FILETIME latest_ft{};
        std::string file_copy;
        bool prep_ok = true;
        if (!copy.file.empty()) {
            if (tt::try_str_reserve(file_copy, copy.file.size())) file_copy = copy.file;
            else prep_ok = false;
        }
        {
            tt::SysvScopedWrLock l(rot_lock);
            auto it = rot.find(k);
            if (it != rot.end()) {
                if (!it->second.revoked && prep_ok) {
                    it->second.file = std::move(file_copy);
                    if (!copy.file.empty() &&
                        (it->second.changed.dwLowDateTime != copy.changed.dwLowDateTime ||
                         it->second.changed.dwHighDateTime != copy.changed.dwHighDateTime)) {
                        rewrite = true;
                        latest_ft = it->second.changed;
                    }
                } else drop_pub = true;
            }
        }
        if (rewrite) rot_write_file_locked(copy.file, false, {}, latest_ft, copy.comp, copy.raw_mk, copy.raw_obj);
    }
    {
        tt::SysvScopedWrLock l(rot_lock);
        auto it = rot.find(k);
        if (it != rot.end() && __atomic_sub_fetch(&it->second.in_use, 1, __ATOMIC_ACQ_REL) == 0 && it->second.revoked) {
            dead = rot_take_and_erase_locked(it);
            has_dead = true;
        }
    }
    if (drop_pub) rot_unpublish(copy);
    if (has_dead) rot_destroy_unlocked(dead);
    *cookie_out = k;
    return dup ? MK_S_MONIKERALREADYREGISTERED : S_OK;
}

HRESULT tt_rot_irot_revoke(DWORD cookie, BYTE **obj_out, size_t *obj_len, BYTE **mk_out, size_t *mk_len)
{
    if (obj_out) *obj_out = nullptr;
    if (obj_len) *obj_len = 0;
    if (mk_out) *mk_out = nullptr;
    if (mk_len) *mk_len = 0;
    rot_entry dead{};
    bool destroy_now = false;
    std::vector<BYTE> ob, mb;
    bool have_obj = false, snap_exported = false;
    orpc::ObjRef snap_ref{};
    long snap_apt = 0;
    rot_entry *pinned_e = nullptr;
    tt::IUnknown *pinned_obj = nullptr;
    tt::UnwindUndo pin_u((void *)nullptr, unpin_rot_one_unwind, /*at_end=*/true);
    {
        tt::SysvScopedWrLock l(rot_lock);
        auto it = rot.find(cookie);
        if (it == rot.end() || it->second.revoked) return E_INVALIDARG;
        if (obj_out) {
            if (it->second.irot_raw) {
                if (!tt::try_vec_grow(ob, it->second.raw_obj.size())) return E_OUTOFMEMORY;
                ob.assign(it->second.raw_obj.begin(), it->second.raw_obj.end());
                have_obj = true;
            }
            else if (it->second.exported) { snap_exported = true; snap_ref = it->second.ref; snap_apt = it->second.reg_apt; }
        }
        if (mk_out) {
            if (!tt::try_vec_grow(mb, it->second.raw_mk.size())) return E_OUTOFMEMORY;
            mb.assign(it->second.raw_mk.begin(), it->second.raw_mk.end());
        }
        it->second.revoked = true;
        if (__atomic_load_n(&it->second.in_use, __ATOMIC_SEQ_CST) == 0) {
            dead = rot_take_and_erase_locked(it);
            destroy_now = true;
        } else if (obj_out && !have_obj && !snap_exported && it->second.obj) {
            __atomic_add_fetch(&it->second.in_use, 1, __ATOMIC_ACQ_REL);
            pinned_e = &it->second;
            pin_u.held(pinned_e);
            pinned_obj = it->second.obj;
            snap_apt = it->second.reg_apt;
        }
    }
    if (obj_out && !have_obj) {
        if (snap_exported) {
            BYTE buf[128];
            size_t n = tt_marshal_encode_orpc_objref(&snap_ref, snap_apt, buf, sizeof buf);
            if (n) ob.assign(buf, buf + n);
        } else if (pinned_e) {
            (void)rot_marshal_to_bytes(pinned_obj, IID_IUnknown, 3 /* MSHCTX_INPROC */, 2 /* MSHLFLAGS_TABLEWEAK */, &ob, snap_apt);
            rot_unpin({ cookie }, &pin_u);
        } else if (destroy_now) {
            rot_encode_entry_obj(dead, &ob);
        }
    }
    if (destroy_now) rot_destroy_unlocked(dead);
    if (obj_out) {
        IrotIfaceData_ *d = irot_alloc_data(ob.data(), ob.size());
        if (!d) return E_OUTOFMEMORY;
        *obj_out = (BYTE *)d;
        if (obj_len) *obj_len = ob.size();
    }
    if (mk_out) {
        IrotIfaceData_ *d = irot_alloc_data(mb.data(), mb.size());
        if (!d) {
            if (obj_out && *obj_out) { tt_CoTaskMemFree(*obj_out); *obj_out = nullptr; }
            return E_OUTOFMEMORY;
        }
        *mk_out = (BYTE *)d;
        if (mk_len) *mk_len = mb.size();
    }
    return S_OK;
}

HRESULT tt_rot_irot_is_running(DWORD win_pid, const BYTE *key, size_t key_len)
{
    pid_t self_pid = getpid();
    pid_t target_pid = win_pid ? tt_linux_id(win_pid) : 0;
    if (!target_pid || target_pid == self_pid) {
        tt::SysvScopedRdLock l(rot_lock);
        if (rot_find_cookie_by_key_locked(key, key_len) != 0) return S_OK;
    }
    if (!target_pid || target_pid != self_pid) {
        if (rot_remote_find(key, key_len, target_pid, false, false, nullptr)) return S_OK;
    }
    return S_FALSE;
}

HRESULT tt_rot_irot_get_object(DWORD win_pid, const BYTE *key, size_t key_len,
                               BYTE **obj_out, size_t *obj_len, DWORD *cookie_out)
{
    *obj_out = nullptr;
    if (obj_len) *obj_len = 0;
    if (cookie_out) *cookie_out = 0;
    pid_t self_pid = getpid();
    pid_t target_pid = win_pid ? tt_linux_id(win_pid) : 0;
    if (!target_pid || target_pid == self_pid) {
        rot_entry *pinned_e = nullptr;
        DWORD ck = 0;
        bool irot_raw = false, exported = false;
        orpc::ObjRef ref{};
        long reg_apt = 0;
        tt::IUnknown *obj = nullptr;
        std::vector<BYTE> data;
        bool oom = false;
        tt::UnwindUndo pin_u((void *)nullptr, unpin_rot_one_unwind, /*at_end=*/true);
        {
            tt::SysvScopedRdLock l(rot_lock);
            ck = rot_find_cookie_by_key_locked(key, key_len);
            if (ck) {
                auto it = rot.find(ck);
                if (it != rot.end() && !it->second.revoked) {
                    irot_raw = it->second.irot_raw;
                    exported = it->second.exported;
                    ref = it->second.ref;
                    reg_apt = it->second.reg_apt;
                    if (irot_raw) {
                        if (!tt::try_vec_grow(data, it->second.raw_obj.size())) { oom = true; ck = 0; }
                        else data.assign(it->second.raw_obj.begin(), it->second.raw_obj.end());
                    }
                    else if (!exported && it->second.obj) {
                        __atomic_add_fetch(&it->second.in_use, 1, __ATOMIC_ACQ_REL);
                        pinned_e = &it->second;
                        pin_u.held(pinned_e);
                        obj = it->second.obj;
                    }
                } else ck = 0;
            }
        }
        if (oom) return E_OUTOFMEMORY;
        if (ck) {
            bool ok = true;
            if (!irot_raw) {
                if (exported) {
                    BYTE buf[128];
                    size_t n = tt_marshal_encode_orpc_objref(&ref, reg_apt, buf, sizeof buf);
                    if (n) data.assign(buf, buf + n);
                    else ok = false;
                } else if (obj) {
                    ok = rot_marshal_to_bytes(obj, IID_IUnknown, 3 /* MSHCTX_INPROC */, 2 /* MSHLFLAGS_TABLEWEAK */, &data, reg_apt) >= 0;
                } else {
                    ok = false;
                }
            }
            if (pinned_e) rot_unpin({ ck }, &pin_u);
            else pin_u.end();
            if (!ok) return MK_E_UNAVAILABLE;
            IrotIfaceData_ *d = irot_alloc_data(data.data(), data.size());
            if (!d) return E_OUTOFMEMORY;
            *obj_out = (BYTE *)d;
            if (obj_len) *obj_len = data.size();
            if (cookie_out) *cookie_out = ck;
            return S_OK;
        }
    }
    if (!target_pid || target_pid != self_pid) {
        rot_remote_hit hit{};
        if (rot_remote_find(key, key_len, target_pid, false, true, &hit)) {
            std::vector<BYTE> data;
            if (hit.hdr.flags & 1u) {
                BYTE buf[128];
                size_t n = tt_marshal_encode_orpc_objref(&hit.hdr.ref, 0, buf, sizeof buf);
                if (!n) return MK_E_UNAVAILABLE;
                data.assign(buf, buf + n);
            } else {
                data = std::move(hit.obj);
            }
            IrotIfaceData_ *d = irot_alloc_data(data.data(), data.size());
            if (!d) return E_OUTOFMEMORY;
            *obj_out = (BYTE *)d;
            if (obj_len) *obj_len = data.size();
            if (cookie_out) *cookie_out = hit.cookie;
            return S_OK;
        }
    }
    return MK_E_UNAVAILABLE;
}

HRESULT tt_rot_irot_note_change_time(DWORD cookie, const tt_irot_filetime *ft)
{
    FILETIME f{ ft->dwLowDateTime, ft->dwHighDateTime };
    return rot_note_change_time_impl(cookie, f);
}

HRESULT tt_rot_irot_get_time(DWORD win_pid, const BYTE *key, size_t key_len, tt_irot_filetime *ft_out)
{
    pid_t self_pid = getpid();
    pid_t target_pid = win_pid ? tt_linux_id(win_pid) : 0;
    if (!target_pid || target_pid == self_pid) {
        tt::SysvScopedRdLock l(rot_lock);
        DWORD ck = rot_find_cookie_by_key_locked(key, key_len);
        if (ck) {
            auto it = rot.find(ck);
            if (it != rot.end() && !it->second.revoked) {
                ft_out->dwLowDateTime = it->second.changed.dwLowDateTime;
                ft_out->dwHighDateTime = it->second.changed.dwHighDateTime;
                return S_OK;
            }
        }
    }
    if (!target_pid || target_pid != self_pid) {
        rot_remote_hit hit{};
        if (rot_remote_find(key, key_len, target_pid, false, false, &hit)) {
            ft_out->dwLowDateTime = hit.hdr.changed.dwLowDateTime;
            ft_out->dwHighDateTime = hit.hdr.changed.dwHighDateTime;
            return S_OK;
        }
    }
    return MK_E_UNAVAILABLE;
}

HRESULT tt_rot_irot_enum_running(void ***items_out, size_t *count_out)
{
    *items_out = nullptr;
    *count_out = 0;
    std::vector<std::vector<BYTE>> mks;
    bool oom = false;
    {
        tt::SysvScopedRdLock l(rot_lock);
        for (const auto &kv : rot) {
            if (!kv.second.revoked && !kv.second.raw_mk.empty()) {
                std::vector<BYTE> mk_copy;
                if (!tt::try_vec_grow(mk_copy, kv.second.raw_mk.size()) ||
                    !tt::try_vec_grow(mks, mks.size() + 1u)) {
                    oom = true;
                    break;
                }
                mk_copy.assign(kv.second.raw_mk.begin(), kv.second.raw_mk.end());
                mks.push_back(std::move(mk_copy));
            }
        }
    }
    if (oom) return E_OUTOFMEMORY;
    rot_remote_enum_mks(&mks);
    size_t n = mks.size();
    struct IrotList_ { ULONG size; IrotIfaceData_ *interfaces[1]; };
    size_t slots = n ? n : 1;
    if (slots > (SIZE_MAX - offsetof(IrotList_, interfaces)) / sizeof(IrotIfaceData_ *))
        return E_OUTOFMEMORY;
    size_t sz = offsetof(IrotList_, interfaces) + slots * sizeof(IrotIfaceData_ *);
    IrotList_ *lst = (IrotList_ *)tt_CoTaskMemAlloc(sz);
    if (!lst) return E_OUTOFMEMORY;
    memset(lst, 0, sz);
    lst->size = (ULONG)n;
    for (size_t i = 0; i < n; i++) {
        lst->interfaces[i] = irot_alloc_data(mks[i].data(), mks[i].size());
        if (!lst->interfaces[i]) {
            for (size_t j = 0; j < i; j++) tt_CoTaskMemFree(lst->interfaces[j]);
            tt_CoTaskMemFree(lst);
            return E_OUTOFMEMORY;
        }
    }
    void **lst_p = (void **)lst;
    if (!tt_poke_copy(count_out, &n, sizeof(n)) || !tt_poke_copy(items_out, &lst_p, sizeof(lst_p))) {
        size_t zero = 0;
        tt_poke_copy(count_out, &zero, sizeof(zero));
        for (size_t j = 0; j < n; j++) tt_CoTaskMemFree(lst->interfaces[j]);
        tt_CoTaskMemFree(lst);
        return E_POINTER;
    }
    return S_OK;
}

/* oleaut32's active objects: the running object table under "!{CLSID}" (in this file for the table's internals) */
static WINAPI HRESULT tt_RegisterActiveObject(tt::IUnknown *obj, const GUID *clsid, DWORD flags, DWORD *reg)
{
    if (!obj || !clsid || !reg) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED;
    GUID local_clsid;
    if (!tt_peek_copy(&local_clsid, clsid, sizeof(local_clsid)) ||
        !tt::com_poke_u32_ms((uint32_t *)reg, 0u) || !tt_probe_com_iface(obj, 3, true))
        return E_INVALIDARG;
    tt::IUnknown *u = nullptr;   /* the object's identity is registered, as Windows does */
    HRESULT qhr;
    GUID giid = IID_IUnknown;
    { tt::AppCall app; qhr = obj->QueryInterface(giid, (void **)&u); }
    if (qhr < 0 || !u || !tt_probe_com_iface(u, 3, true)) return E_NOINTERFACE;
    tt::UnwindUndo u_undo(u, [](void *p) { if (p) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    tt::BoxVec<BYTE> comp;
    if (!comp.v) {
        u_undo.end();
        tt::com_release_safe(u);
        return E_OUTOFMEMORY;
    }
    *comp.v = active_comp(local_clsid);
    HRESULT hr = rot_register(flags & 1 /* ACTIVEOBJECT_WEAK */ ? 0 : 1, u, nullptr, comp.v, nullptr, reg);
    u_undo.end();
    tt::com_release_safe(u);
    return hr == MK_S_MONIKERALREADYREGISTERED ? S_OK : hr;
}
static WINAPI HRESULT tt_RevokeActiveObject(DWORD reg, void *reserved)
{
    (void)reserved;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED;
    return rot_revoke(reg);
}
static WINAPI HRESULT tt_GetActiveObject(const GUID *clsid, void *reserved, tt::IUnknown **out)
{
    (void)reserved;
    if (!tt::com_clear(out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    GUID g{};
    if (!clsid || !tt_mem_readable(clsid, sizeof(*clsid)) || !tt_probe_peek_copy(&g, clsid, sizeof(g))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED;
    tt::BoxVec<BYTE> c;
    if (!c.v) return E_OUTOFMEMORY;
    *c.v = active_comp(g);
    tt::IUnknown *got = nullptr;
    HRESULT hr = rot_get(nullptr, c.v, &got);
    if (hr >= 0 && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), got)) {
        if (got) tt::com_release_safe(got);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return E_INVALIDARG;
    }
    return hr;
}

/* ------------------------------------------------------------------ bind contexts */

namespace {
class StringEnum final : public tt::Com<StringEnum, IEnumString> {
    LONG own_refs_ = 1;
    std::vector<WCHAR *> items_; size_t pos_ = 0;
    StringEnum(std::vector<WCHAR *> &&items, size_t pos) : items_(std::move(items)), pos_(pos) {}
public:
    static StringEnum *create(const std::vector<WCHAR *> &v, size_t pos)
    {
        std::vector<WCHAR *> duped;
        if (!v.empty() && !tt::try_vec_grow(duped, v.size())) return nullptr;
        for (WCHAR *s : v) {
            WCHAR *d = tt_co_wcsdup_alloc(s);
            if (!d) {
                for (WCHAR *p : duped) tt_CoTaskMemFree(p);
                return nullptr;
            }
            duped.push_back(d);
        }
        StringEnum *e = new (std::nothrow) StringEnum(std::move(duped), pos);
        if (!e) {
            for (WCHAR *p : duped) tt_CoTaskMemFree(p);
            return nullptr;
        }
        return e;
    }
    ~StringEnum() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *e = static_cast<StringEnum *>(p);
        if (!e) return;
        if (!tt_unwind_ending && !e->items_.empty()) {
            tt::UnwindUndo retry(e, destroy);
            while (!e->items_.empty()) {
                WCHAR *s = e->items_.back();
                e->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_CoTaskMemFree(s);
            }
            retry.end();
        }
        delete e;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumString }); }
    HRESULT WINAPI Next(ULONG n, WCHAR **out, ULONG *fetched) override
    {
        if (!out || (n > 1 && !fetched)) return E_INVALIDARG;
        if (fetched && !tt_probe_write_obj(fetched)) return E_POINTER;
        if (n == 0) {
            if (fetched && !tt::com_poke_u32_ms((uint32_t *)fetched, 0u)) return E_POINTER;
            return S_OK;
        }
        if (!tt_probe_write_array(out, n, sizeof(WCHAR *))) return E_POINTER;
        WCHAR *stack_got[16];
        WCHAR **got = stack_got;
        tt::CallRefs refs;
        if (n > 16) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)n, sizeof(WCHAR *), &bytes)) return E_OUTOFMEMORY;
            got = (WCHAR **)malloc(bytes);
            if (!got) return E_OUTOFMEMORY;
            refs.hold(got, free);
        }
        ULONG k = 0;
        size_t start = pos_;
        while (k < n && pos_ < items_.size()) {
            WCHAR *d = tt_co_wcsdup_alloc(items_[pos_]);
            if (!d) {
                for (ULONG j = 0; j < k; j++) tt_CoTaskMemFree(got[j]);
                pos_ = start;
                if (fetched) (void)tt::com_poke_u32_ms((uint32_t *)fetched, 0u);
                return E_OUTOFMEMORY;
            }
            got[k++] = d;
            pos_++;
        }
        if (fetched && !tt::com_poke_u32_ms((uint32_t *)fetched, k)) {
            for (ULONG j = 0; j < k; j++) tt_CoTaskMemFree(got[j]);
            pos_ = start;
            return E_POINTER;
        }
        for (ULONG j = 0; j < k; j++) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(&out[j]), got[j])) {
                for (ULONG z = 0; z < j; z++) (void)tt::com_clear(&out[z]);
                if (fetched) (void)tt::com_poke_u32_ms((uint32_t *)fetched, 0u);
                for (ULONG z = 0; z < k; z++) tt_CoTaskMemFree(got[z]);
                pos_ = start;
                return E_POINTER;
            }
        }
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override { size_t left = items_.size() - pos_; if (n > left) { pos_ = items_.size(); return S_FALSE; } pos_ += n; return S_OK; }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumString **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        IEnumString *e = StringEnum::create(items_, pos_);
        return tt::com_publish_owned(out, e);
    }
};

class BindCtx final : public tt::Com<BindCtx, IBindCtx> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<tt::IUnknown *> bound_;
    struct param { WCHAR *key; tt::IUnknown *obj; uint64_t id; int in_use = 0; bool revoked = false; };
    std::vector<param> params_;
    uint64_t next_param_id_ = 1;
    BIND_OPTS3 opts_ = {};
    long find_param(const WCHAR *k) { for (size_t i = 0; i < params_.size(); i++) if (!params_[i].revoked && !wcs_cmp(params_[i].key, k)) return (long)i; return -1; }
public:
    BindCtx()
    {
        opts_.cbStruct = sizeof opts_;
        opts_.grfMode = 2;                                  /* STGM_READWRITE */
        opts_.dwClassContext = CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER | CLSCTX_REMOTE_SERVER;   /* CLSCTX_SERVER */
        opts_.locale = api<DWORD (WINAPI *)(void), "kernel32", "GetThreadLocale">()();
    }
    ~BindCtx()
    {
        for (param &p : params_) tt_heap_free(p.key);
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *b = static_cast<BindCtx *>(p);
        if (!b) return;
        if (!tt_unwind_ending && (!b->bound_.empty() || !b->params_.empty())) {
            tt::UnwindUndo retry(b, destroy);
            while (!b->bound_.empty()) {
                tt::IUnknown *o = b->bound_.back();
                b->bound_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(o);
            }
            while (!b->params_.empty()) {
                param pr = b->params_.back();
                b->params_.pop_back();
                tt_heap_free(pr.key);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(pr.obj);
            }
            retry.end();
        }
        delete b;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IBindCtx }); }
    HRESULT WINAPI RegisterObjectBound(tt::IUnknown *obj) override
    {
        if (!obj) return S_OK;
        if (!tt_probe_com_iface(obj, 3, true)) return E_INVALIDARG;
        tt::SelfPin<BindCtx> pin(this);
        tt::CallRefs refs;
        { tt::AppCall app; obj->AddRef(); }
        refs.hold(obj, safe_rel_unk);
        {
            tt::SysvScopedLock lk(lock_);
            if (!tt::try_vec_grow(bound_, bound_.size() + 1)) return E_OUTOFMEMORY;
            bound_.push_back(obj);
            refs.give(obj);
        }
        return S_OK;
    }
    HRESULT WINAPI RevokeObjectBound(tt::IUnknown *obj) override
    {
        if (!obj) return E_INVALIDARG;
        bool found = false;
        {
            tt::SysvScopedLock lk(lock_);
            for (size_t i = 0; i < bound_.size(); i++)
                if (bound_[i] == obj) { bound_.erase(bound_.begin() + (long)i); found = true; break; }
        }
        if (found) { tt::com_release_safe(obj); return S_OK; }
        return MK_E_NOTBOUND;
    }
    HRESULT WINAPI ReleaseBoundObjects() override
    {
        struct Batch {
            std::vector<tt::IUnknown *> v;
            size_t next = 0;
            static void cleanup(void *p)
            {
                auto *bp = static_cast<Batch *>(p);
                if (!bp) return;
                if (!tt_unwind_ending && bp->next < bp->v.size()) {
                    tt::UnwindUndo retry(bp, cleanup);
                    while (bp->next < bp->v.size()) {
                        tt::IUnknown *o = bp->v[bp->next++];
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        tt::com_release_safe(o);
                    }
                    retry.end();
                }
                delete bp;
            }
        };
        auto *b = new (std::nothrow) Batch();
        if (!b) {
            tt::SelfPin<BindCtx> pin(this);
            for (;;) {
                tt::IUnknown *o = nullptr;
                {
                    tt::SysvScopedLock lk(lock_);
                    if (!bound_.empty()) { o = bound_.back(); bound_.pop_back(); }
                }
                if (!o) break;
                tt::com_release_safe(o);
            }
            return S_OK;
        }
        {
            tt::SysvScopedLock lk(lock_);
            b->v.swap(bound_);
        }
        if (b->v.empty()) { delete b; return S_OK; }
        tt::UnwindUndo b_u(b, Batch::cleanup);
        while (b->next < b->v.size()) {
            tt::IUnknown *o = b->v[b->next++];
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(o);
        }
        b_u.end();
        delete b;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetBindOptions(BIND_OPTS3 *o) override
    {
        DWORD cb = 0;
        if (!o || !tt_peek_u32(o, &cb)) return E_POINTER;
        if (cb < sizeof(DWORD) || cb > sizeof opts_) return E_INVALIDARG;
        uint8_t buf[sizeof opts_];
        if (!tt_peek_copy(buf, o, cb)) return E_POINTER;
        {
            tt::ScopedLock lk(lock_);
            memcpy(&opts_, buf, cb);
            opts_.cbStruct = sizeof opts_;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetBindOptions(BIND_OPTS3 *o) override
    {
        DWORD cb = 0;
        if (!o || !tt_peek_u32(o, &cb)) return E_POINTER;
        DWORD n = cb < sizeof opts_ ? cb : (DWORD)sizeof opts_;
        if (n < sizeof(DWORD)) return E_INVALIDARG;
        if (!tt_mem_writable(o, n)) return E_POINTER;
        BIND_OPTS3 tmp;
        {
            tt::ScopedLock lk(lock_);
            tmp = opts_;
        }
        tmp.cbStruct = n;
        return tt_poke_copy(o, &tmp, n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetRunningObjectTable(IRunningObjectTable **out) override { return tt_GetRunningObjectTable(0, out); }
    static HRESULT peek_dup_wstr(const WCHAR *key, bool guest_heap, WCHAR **out)
    {
        *out = nullptr;
        std::u16string tmp;
        bool oom = false;
        if (!tt_peek_guest_wstr(key, tmp, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        size_t n1 = 0, bytes = 0;
        if (!tt::checked_add(tmp.size(), (size_t)1, &n1) || !tt::checked_mul(n1, sizeof(WCHAR), &bytes))
            return E_OUTOFMEMORY;
        WCHAR *buf = guest_heap ? (WCHAR *)tt_heap_alloc(bytes, false) : (WCHAR *)malloc(bytes);
        if (!buf) return E_OUTOFMEMORY;
        if (!tmp.empty()) memcpy(buf, tmp.data(), tmp.size() * sizeof(WCHAR));
        buf[tmp.size()] = 0;
        *out = buf;
        return S_OK;
    }
    HRESULT WINAPI RegisterObjectParam(WCHAR *key, tt::IUnknown *obj) override
    {
        if (!key || !obj) return E_INVALIDARG;
        if (!tt_probe_com_iface(obj, 3, true)) return E_INVALIDARG;
        tt::SelfPin<BindCtx> pin(this);
        WCHAR *dup = nullptr;
        HRESULT phr = peek_dup_wstr(key, true, &dup);
        if (phr < 0) return phr;
        tt::UnwindUndo dup_undo(dup, [](void *p) { if (p) tt_heap_free(p); });
        tt::CallRefs refs;
        { tt::AppCall app; obj->AddRef(); }
        refs.hold(obj, safe_rel_unk);
        tt::IUnknown *old = nullptr;
        bool oom = false;
        {
            tt::SysvScopedLock lk(lock_);
            long i = find_param(dup);
            if (i >= 0) {
                if (params_[(size_t)i].in_use == 0) {
                    old = params_[(size_t)i].obj;
                    params_[(size_t)i].obj = obj;
                    refs.give(obj);
                } else if (!tt::try_vec_grow(params_, params_.size() + 1)) {
                    oom = true;
                } else {
                    params_[(size_t)i].revoked = true;
                    params_.push_back({ dup, obj, next_param_id_++, 0, false });
                    dup = nullptr;
                    refs.give(obj);
                }
            } else if (!tt::try_vec_grow(params_, params_.size() + 1)) {
                oom = true;
            } else {
                params_.push_back({ dup, obj, next_param_id_++, 0, false });
                dup = nullptr;
                refs.give(obj);
            }
        }
        dup_undo.end();
        if (dup) tt_heap_free(dup);
        if (oom) return E_OUTOFMEMORY;
        if (old) tt::com_release_safe(old);
        return S_OK;
    }
    void unpin_param(uint64_t id)
    {
        WCHAR *drop_key = nullptr;
        tt::IUnknown *drop_obj = nullptr;
        {
            tt::SysvScopedLock lk(lock_);
            for (size_t j = 0; j < params_.size(); j++) {
                if (params_[j].id != id) continue;
                if (--params_[j].in_use == 0 && params_[j].revoked) {
                    drop_key = params_[j].key;
                    drop_obj = params_[j].obj;
                    params_.erase(params_.begin() + (long)j);
                }
                break;
            }
        }
        if (drop_key) tt_heap_free(drop_key);
        if (drop_obj) tt::com_release_safe(drop_obj);
    }
    HRESULT WINAPI GetObjectParam(WCHAR *key, tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!key) return E_INVALIDARG;
        WCHAR *kraw = nullptr;
        HRESULT phr = peek_dup_wstr(key, false, &kraw);
        if (phr < 0) return phr;
        std::unique_ptr<WCHAR, decltype(&free)> kcopy(kraw, free);
        struct ParamPin { BindCtx *self; uint64_t id; };
        ParamPin *pin = new (std::nothrow) ParamPin{ this, 0 };
        if (!pin) return E_OUTOFMEMORY;
        tt::IUnknown *obj = nullptr;
        uint64_t id = 0;
        {
            tt::SysvScopedLock lk(lock_);
            long i = find_param(kcopy.get());
            if (i < 0) { delete pin; return E_FAIL; }
            obj = params_[(size_t)i].obj;
            id = params_[(size_t)i].id;
            params_[(size_t)i].in_use++;
        }
        kcopy.reset();   /* free before guest AppCall so SEH unwind cannot leak it */
        pin->id = id;
        AddRef();
        tt::CallRefs refs;
        refs.hold(static_cast<IBindCtx *>(this));
        refs.hold(pin, [](void *p) {
            ParamPin *q = static_cast<ParamPin *>(p);
            BindCtx *self = q->self;
            uint64_t pid = q->id;
            delete q;
            self->unpin_param(pid);
        });
        if (!tt::com_addref_safe(obj)) return E_FAIL;
        refs.hold(obj, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        refs.undo(pin);
        refs.undo(static_cast<IBindCtx *>(this));
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), obj)) return E_POINTER;
        refs.give(obj);
        return S_OK;
    }
    HRESULT WINAPI EnumObjectParam(IEnumString **out) override
    {
        /* Win11 26100 parity (wave_904, comrt.c:358): COM's BindCtx::EnumObjectParam always returns E_NOTIMPL. */
        if (!tt::com_clear(out)) return E_POINTER;
        return E_NOTIMPL;
    }
    HRESULT WINAPI RevokeObjectParam(WCHAR *key) override
    {
        if (!key) return E_INVALIDARG;
        WCHAR *kraw = nullptr;
        HRESULT phr = peek_dup_wstr(key, false, &kraw);
        if (phr < 0) return phr;
        std::unique_ptr<WCHAR, decltype(&free)> kcopy(kraw, free);
        WCHAR *drop_key = nullptr;
        tt::IUnknown *drop_obj = nullptr;
        {
            tt::SysvScopedLock lk(lock_);
            long i = find_param(kcopy.get());
            if (i < 0) return E_FAIL;
            params_[(size_t)i].revoked = true;
            if (params_[(size_t)i].in_use == 0) {
                drop_key = params_[(size_t)i].key;
                drop_obj = params_[(size_t)i].obj;
                params_.erase(params_.begin() + i);
            }
        }
        kcopy.reset();
        if (drop_key) tt_heap_free(drop_key);
        if (drop_obj) tt::com_release_safe(drop_obj);
        return S_OK;
    }
private:
    static constexpr HRESULT MK_E_NOTBOUND = (HRESULT)0x800401E9;
};
}

static WINAPI HRESULT tt_CreateBindCtx(DWORD reserved, IBindCtx **out)
{
    if (reserved & ~1u) return E_INVALIDARG;   /* Windows 26100 takes 1 (oracle), not 0xdeadbeef (Wine's moniker tests) */
    if (!tt::com_clear(out)) return E_INVALIDARG;
    IBindCtx *bc = new (std::nothrow) BindCtx();
    if (!bc) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), bc)) {
        bc->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_twinui_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID c{}, i{};
    if (!clsid || !iid || !tt_probe_read_guid(clsid, &c) || !tt_probe_read_guid(iid, &i)) return E_INVALIDARG;
    static const GUID kAam = { 0x45ba127d, 0x10a8, 0x46ea, { 0x8a, 0xb7, 0x56, 0xea, 0x90, 0x78, 0x94, 0x3c } };
    if (c != kAam) return (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */;
    return tt_com_builtin_class_object(c, i, out);
}

static WINAPI HRESULT tt_firewallapi_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID c{}, i{};
    if (!clsid || !iid || !tt_probe_read_guid(clsid, &c) || !tt_probe_read_guid(iid, &i)) return E_INVALIDARG;
    static const GUID kKnown[] = {
        { 0x304ce942, 0x6e39, 0x40d8, { 0x94, 0x3a, 0xb9, 0x13, 0xc4, 0x0c, 0x9c, 0xd4 } }, /* CLSID_NetFwMgr */
        { 0xe2b3c97f, 0x6ae1, 0x41ac, { 0x81, 0x7a, 0xf6, 0xf9, 0x21, 0x66, 0xd7, 0xdd } }, /* CLSID_NetFwPolicy2 */
        { 0x2c5bc43e, 0x3369, 0x4c33, { 0xab, 0x0c, 0xbe, 0x94, 0x69, 0x67, 0x7a, 0xf4 } }, /* CLSID_NetFwRule */
        { 0xec9846b3, 0x2762, 0x4a6b, { 0xa2, 0x14, 0x6a, 0xcb, 0x60, 0x34, 0x62, 0xd2 } }, /* CLSID_NetFwAuthorizedApplication */
        { 0x0ca545c6, 0x37ad, 0x4a6c, { 0xbf, 0x92, 0x9f, 0x76, 0x10, 0x06, 0x7e, 0xf5 } }, /* CLSID_NetFwOpenPort */
        { 0x9d745ed8, 0xc514, 0x4d1d, { 0xbf, 0x42, 0x75, 0x1f, 0xed, 0x2d, 0x5a, 0xc7 } }, /* CLSID_NetFwProduct */
        { 0xcc19079b, 0x8272, 0x4d73, { 0xbb, 0x70, 0xcd, 0xb5, 0x33, 0x52, 0x7b, 0x61 } }, /* CLSID_NetFwProducts */
        { 0xae1e00aa, 0x3fd5, 0x403c, { 0x8a, 0x27, 0x2b, 0xbd, 0xc3, 0x0c, 0xd0, 0xe1 } }, /* CLSID_UPnPNAT */
    };
    for (const GUID &g : kKnown) if (c == g) return tt_com_builtin_class_object(c, i, out);
    return (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */;
}

static WINAPI HRESULT tt_clbcatq_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!clsid || !iid || !tt_mem_readable(clsid, sizeof(GUID)) || !tt_mem_readable(iid, sizeof(GUID))) return E_INVALIDARG;
    return (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */;
}

static WINAPI HRESULT tt_clbcatq_GetCatalogObject(const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    return E_NOINTERFACE;
}

static WINAPI HRESULT tt_com_sat_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_com_sat_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("twinui", twinui_com,
    { "DllGetClassObject", (void *)tt_twinui_DllGetClassObject },
    { "DllCanUnloadNow",   (void *)tt_com_sat_DllCanUnloadNow })
TT_EXPORTS("firewallapi", firewallapi_com,
    { "DllGetClassObject",   (void *)tt_firewallapi_DllGetClassObject },
    { "DllCanUnloadNow",     (void *)tt_com_sat_DllCanUnloadNow },
    { "DllRegisterServer",   (void *)tt_com_sat_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_com_sat_DllRegisterServer })
TT_EXPORTS("clbcatq", clbcatq_com,
    { "DllGetClassObject",   (void *)tt_clbcatq_DllGetClassObject },
    { "DllCanUnloadNow",     (void *)tt_com_sat_DllCanUnloadNow },
    { "DllRegisterServer",   (void *)tt_com_sat_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_com_sat_DllRegisterServer },
    { "GetCatalogObject",    (void *)tt_clbcatq_GetCatalogObject },
    { "GetCatalogObject2",   (void *)tt_clbcatq_GetCatalogObject })

TT_EXPORTS("oleaut32", com_active, TT_X(RegisterActiveObject), TT_X(RevokeActiveObject), TT_X(GetActiveObject))
TT_EXPORTS("ole32", com_runtime,
    TT_X(CoRegisterClassObject), TT_X(CoRevokeClassObject), TT_X(CoResumeClassObjects), TT_X(CoSuspendClassObjects),
    TT_X(CoGetClassObject), TT_X(CoCreateInstance), TT_X(CoCreateInstanceEx), TT_X(CoFreeUnusedLibraries),
    TT_X(CoFreeUnusedLibrariesEx), TT_X(CoFreeAllLibraries), TT_X(CoLockObjectExternal), TT_X(GetRunningObjectTable),
    TT_X(CreateBindCtx))
