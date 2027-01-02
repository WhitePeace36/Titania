/*
 * winmm installable drivers (OpenDriver, SendDriverMessage, CloseDriver, DefDriverProc, DriverCallback,
 * GetDriverModuleHandle and the Drv* aliases) and the mmTask helpers drivers use.
 *
 * OpenDriver loads a DLL exporting DriverProc: the name is a file name or a value of the registry
 * section (HKLM\Software\Microsoft\Windows NT\CurrentVersion\<section>, default Drivers32) or of
 * system.ini's [<section>]. With no section the name is tried as a file first, as on Windows. The first
 * instance of a module gets DRV_LOAD and DRV_ENABLE, every instance DRV_OPEN (its return value is the
 * driver ID passed back on each message; 0 fails the open); the last close sends DRV_DISABLE and
 * DRV_FREE and unloads the module. Handles are checked against the open list before use, never
 * dereferenced; driver procedures run without the list lock. Opens and closes are serialised (one recursive
 * lock), messages are not; a close while messages are in flight finishes when the last one returns.
 */
#include "titania.h"
#include "com.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <atomic>
#include <vector>

namespace {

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
#define K32(T, n) api<T, "kernel32", n>()

enum : UINT {
    DRV_LOAD = 1, DRV_ENABLE = 2, DRV_OPEN = 3, DRV_CLOSE = 4, DRV_DISABLE = 5, DRV_FREE = 6, DRV_INSTALL = 9, DRV_REMOVE = 10,
    DCB_NULL = 0, DCB_WINDOW = 1, DCB_TASK = 2, DCB_FUNCTION = 3, DCB_EVENT = 5, DCB_TYPEMASK = 7,
    WM_USER_ = 0x400, TASKERR_OUTOFMEMORY = 2,
};
constexpr DWORD GDF_EXIST = 0x80000000;   /* GetDriverFlags: a live driver (the only flag of 32-bit drivers) */

typedef LRESULT (WINAPI *DRIVERPROC)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
struct Driver {
    HANDLE h;                 /* a counter, not the address: a closed handle never names a later driver */
    HMODULE mod;
    DRIVERPROC proc;
    DWORD_PTR id = 0;
    bool ready = false;       /* DRV_OPEN succeeded */
    bool closing = false;     /* CloseDriver called: no new messages, torn down when the last one returns */
    bool finish_on_unwind = false;   /* deferred teardown armed by at_end=true inflight_unwind for outer at_end=false */
    int inflight = 0;         /* SendDriverMessage calls inside proc */
    LPARAM close_lp1 = 0, close_lp2 = 0;
    Driver *next_retired = nullptr;
};

pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;              /* the list and the fields above; never held while a driver runs */
tt::CallMutex seq;                                             /* open and close sequences (fiber-keyed recursive: a DriverProc may open or close drivers) */
std::vector<Driver *> drivers;   /* includes instances being opened or closed: they hold the module */
Driver *retired_drivers = nullptr;
ULONG_PTR next_handle = 0x1000;

struct TaskStart {
    void (CDECL *cb)(DWORD_PTR);   /* TASKCALLBACK is cdecl (mmddk.h) */
    DWORD_PTR inst;
    HANDLE ready = nullptr;
    tt_object *ready_obj = nullptr;
    HANDLE th = nullptr;
    tt_object *th_obj = nullptr;
    TaskStart *next_retired = nullptr;
    std::atomic<int> refs{1};
};
TaskStart *retired_tasks = nullptr;

void reap_retired_drivers();
TT_RETIRE_DRAIN_HOOK(winmm_drv_retire_hook, reap_retired_drivers)
void task_start_retire(void *p)
{
    auto *s = static_cast<TaskStart *>(p);
    if (!s) return;
    if (s->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        TaskStart *h = __atomic_load_n(&retired_tasks, __ATOMIC_RELAXED);
        do { s->next_retired = h; }
        while (!__atomic_compare_exchange_n(&retired_tasks, &h, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&winmm_drv_retire_hook);
    }
}
void repush_retired_tasks(void *p)
{
    auto *list = static_cast<TaskStart *>(p);
    if (!list) return;
    TaskStart *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    TaskStart *h = __atomic_load_n(&retired_tasks, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&retired_tasks, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&winmm_drv_retire_hook);
}
void repush_retired_drivers(void *p)
{
    auto *rem = static_cast<Driver *>(p);
    if (!rem) return;
    Driver *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(lock);
        tail->next_retired = retired_drivers;
        __atomic_store_n(&retired_drivers, rem, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&winmm_drv_retire_hook);
}

void reap_retired_drivers()
{
    bool have_drv = __atomic_load_n(&retired_drivers, __ATOMIC_ACQUIRE) != nullptr;
    bool have_tsk = __atomic_load_n(&retired_tasks, __ATOMIC_ACQUIRE) != nullptr;
    if (__builtin_expect(!have_drv && !have_tsk, 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&winmm_drv_retire_hook);
        return;
    }
    if (have_drv) {
        tt::UnwindUndo repush(nullptr, repush_retired_drivers, /*at_end=*/true);
        Driver *list = nullptr;
        {
            tt::SysvScopedLock l(lock);
            list = retired_drivers;
            __atomic_store_n(&retired_drivers, (Driver *)nullptr, __ATOMIC_RELEASE);
            repush.held(list);
        }
        while (list) {
            Driver *next = nullptr;
            {
                tt::NoStop ns;
                next = list->next_retired;
                repush.held(next);
                list->next_retired = nullptr;
            }
            delete list;
            list = next;
        }
        repush.end();
    }
    if (have_tsk) {
        tt::UnwindUndo repush(nullptr, repush_retired_tasks, /*at_end=*/true);
        TaskStart *list = nullptr;
        {
            tt::NoStop ns;
            list = __atomic_exchange_n(&retired_tasks, (TaskStart *)nullptr, __ATOMIC_ACQ_REL);
            repush.held(list);
        }
        while (list) {
            TaskStart *cur = list;
            if (HANDLE th = cur->th) {
                tt_object *th_obj = cur->th_obj;
                cur->th = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_handle_close_if(th, th_obj);
            }
            if (tt_object *th_obj = cur->th_obj) {
                cur->th_obj = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_object_release(th_obj);
            }
            if (HANDLE ready = cur->ready) {
                tt_object *ready_obj = cur->ready_obj;
                cur->ready = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_handle_close_if(ready, ready_obj);
            }
            if (tt_object *ready_obj = cur->ready_obj) {
                cur->ready_obj = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_object_release(ready_obj);
            }
            {
                tt::NoStop ns;
                list = cur->next_retired;
                cur->next_retired = nullptr;
                repush.held(list);
            }
            delete cur;
        }
        repush.end();
    }
}

Driver *find(HANDLE h) { for (auto *d : drivers) if (d->h == h && d->ready && !d->closing) return d; return nullptr; }
bool module_in_use(HMODULE m, const Driver *except)
{
    for (auto *d : drivers) if (d != except && d->mod == m) return true;
    return false;
}
/* Unwind cleanup for teardown/try_open: host-only at_end=true unlists/retires d; outer at_end=false frees mod off tt_nosuspend. */
void free_mod_unwind(void *p)
{
    if (p) K32(BOOL (WINAPI *)(HMODULE), "FreeLibrary")((HMODULE)p);
}
void teardown_host_unwind(void *p)
{
    Driver *d = (Driver *)p;
    if (!d) return;
    tt::PlainLock l(lock);
    auto it = std::find(drivers.begin(), drivers.end(), d);
    if (it != drivers.end()) drivers.erase(it);
    d->next_retired = retired_drivers;
    __atomic_store_n(&retired_drivers, d, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&winmm_drv_retire_hook);
}

/* the DLL a driver name stands for in a section: registry first, then system.ini (32-bit processes read
 * the registry's WOW64 view, as RegGetValueW gives it) */
bool lib_name(const WCHAR *name, const WCHAR *section, WCHAR *out, DWORD n)
{
    const char *prefix = "Software\\Microsoft\\Windows NT\\CurrentVersion\\";
    WCHAR key[160];
    size_t k = 0, i = 0;
    while (prefix[k]) { key[k] = (WCHAR)prefix[k]; k++; }
    for (; section[i]; i++) { if (k + 1 >= sizeof key / sizeof *key) return false; key[k++] = section[i]; }   /* too long: no such key */
    key[k] = 0;
    DWORD sz = n * sizeof(WCHAR);
    if (!api<LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *), "advapi32", "RegGetValueW">()(
            (HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, key, name, 2 /* RRF_RT_REG_SZ */, nullptr, out, &sz) && out[0]) return true;
    return K32(DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, const WCHAR *), "GetPrivateProfileStringW")(
               section, name, (const WCHAR *)u"", out, n, (const WCHAR *)u"system.ini") > 0;
}

LRESULT call_driver(DRIVERPROC proc, DWORD_PTR id, HANDLE h, UINT msg, LPARAM lp1, LPARAM lp2)
{
    if (!proc || !tt_code_callable((const void *)proc)) return 0;
    tt::AppCall app;
    return proc(id, h, msg, lp1, lp2);
}

/* DRV_CLOSE, and DRV_DISABLE + DRV_FREE for the module's last instance, then its reference; under seq */
void teardown(Driver *d, tt::UnwindUndo *handoff_td = nullptr)
{
    HMODULE mod = d->mod;
    {
        tt::UnwindUndo on_mod(mod, free_mod_unwind);
        tt::UnwindUndo on_td(nullptr, teardown_host_unwind, true);
        {
            tt::NoStop ns;
            on_td.held(d);
            if (handoff_td) handoff_td->end();
        }
        tt::UnwindLock s(seq);
        call_driver(d->proc, d->id, d->h, DRV_CLOSE, d->close_lp1, d->close_lp2);
        bool last;
        { tt::SysvScopedLock l(lock); last = !module_in_use(mod, d); }
        if (last) { call_driver(d->proc, d->id, d->h, DRV_DISABLE, 0, 0); call_driver(d->proc, d->id, d->h, DRV_FREE, 0, 0); }
        {
            tt::SysvScopedLock l(lock);
            auto it = std::find(drivers.begin(), drivers.end(), d);
            if (it != drivers.end()) drivers.erase(it);
            on_td.end();
            on_mod.end();
        }
        delete d;
    }
    K32(BOOL (WINAPI *)(HMODULE), "FreeLibrary")(mod);
}

/* "file.dll args": the arguments after the blanks reach DRV_OPEN as lParam1 (none: NULL) */
HANDLE try_open(const WCHAR *spec, LPARAM lp2)
{
    WCHAR file[MAX_PATH];
    size_t i = 0;
    while (spec[i] && spec[i] != ' ' && i + 1 < MAX_PATH) { file[i] = spec[i]; i++; }
    file[i] = 0;
    while (spec[i] == ' ') i++;
    const WCHAR *args = spec[i] ? spec + i : nullptr;
    if (!file[0]) return nullptr;
    HMODULE m = K32(HMODULE (WINAPI *)(const WCHAR *), "LoadLibraryW")(file);
    if (!m) return nullptr;
    DRIVERPROC proc = (DRIVERPROC)K32(void *(WINAPI *)(HMODULE, const char *), "GetProcAddress")(m, "DriverProc");
    if (!proc || !tt_code_callable((const void *)proc)) { K32(BOOL (WINAPI *)(HMODULE), "FreeLibrary")(m); return nullptr; }
    /* one sequence at a time: a failed DRV_LOAD fails openers that waited for it, and no DRV_LOAD runs
     * between another instance's DRV_DISABLE and DRV_FREE */
    {
        tt::UnwindUndo on_mod(m, free_mod_unwind);
        tt::UnwindUndo on_open(nullptr, teardown_host_unwind, true);
        Driver *d = new (std::nothrow) Driver{ nullptr, m, proc };
        if (d) { tt::NoStop ns; on_open.held(d); }
        if (!d) { on_mod.end(); K32(BOOL (WINAPI *)(HMODULE), "FreeLibrary")(m); return nullptr; }
        tt::UnwindLock s(seq);
        bool first = false, oom = false;
        {
            tt::SysvScopedLock l(lock);
            if (!tt::try_vec_grow(drivers, drivers.size() + 1u)) {
                oom = true;
            } else {
                first = !module_in_use(m, nullptr);
                d->h = (HANDLE)(next_handle += 4);
                drivers.push_back(d);
            }
        }
        if (oom) {
            {
                tt::NoStop ns;
                on_open.end();
                on_mod.end();
            }
            delete d;
        } else {
            bool ok = !first || (call_driver(proc, 0, d->h, DRV_LOAD, 0, 0) && (call_driver(proc, 0, d->h, DRV_ENABLE, 0, 0), true));
            DWORD_PTR id = ok ? (DWORD_PTR)call_driver(proc, 0, d->h, DRV_OPEN, (LPARAM)args, lp2) : 0;
            if (id) {
                HANDLE h;
                {
                    tt::SysvScopedLock l(lock);
                    d->id = id; d->ready = true;
                    h = d->h;
                    on_open.end();
                    on_mod.end();
                }
                return h;
            }
            if (ok && first) { call_driver(proc, 0, d->h, DRV_DISABLE, 0, 0); call_driver(proc, 0, d->h, DRV_FREE, 0, 0); }
            {
                tt::SysvScopedLock l(lock);
                auto it = std::find(drivers.begin(), drivers.end(), d);
                if (it != drivers.end()) drivers.erase(it);
                on_open.end();
                on_mod.end();
            }
            delete d;
        }
    }
    K32(BOOL (WINAPI *)(HMODULE), "FreeLibrary")(m);
    return nullptr;
}

void finish_unwind(void *p)
{
    HANDLE h = (HANDLE)p;
    if (!h) return;
    Driver *d = nullptr;
    tt::UnwindUndo on_td((void *)nullptr, teardown_host_unwind, true);
    {
        tt::SysvScopedLock l(lock);
        for (auto *x : drivers)
            if (x->h == h && x->finish_on_unwind) { x->finish_on_unwind = false; d = x; on_td.held(d); break; }
    }
    if (d) teardown(d, &on_td);
}
void inflight_unwind(void *p)
{
    Driver *d = (Driver *)p;
    if (!d) return;
    tt::PlainLock l(lock);
    if (!--d->inflight && d->closing) {
        if (tt_unwind_ending) {
            auto it = std::find(drivers.begin(), drivers.end(), d);
            if (it != drivers.end()) drivers.erase(it);
            d->next_retired = retired_drivers;
            __atomic_store_n(&retired_drivers, d, __ATOMIC_RELEASE);
            tt_retire_drain_mark(&winmm_drv_retire_hook);
        } else {
            d->finish_on_unwind = true;
        }
    }
}

} // namespace

static WINAPI HANDLE tt_OpenDriver(const WCHAR *name, const WCHAR *section, LPARAM lp2)
{
    reap_retired_drivers();
    if (!name || !name[0]) { tt_set_last_error(0); return nullptr; }
    HANDLE h = nullptr;
    if (!section) {
        if ((h = try_open(name, lp2))) return h;
        section = (const WCHAR *)u"Drivers32";
    }
    WCHAR lib[MAX_PATH];
    h = lib_name(name, section, lib, MAX_PATH) ? try_open(lib, lp2) : nullptr;
    if (!h) tt_set_last_error(0);
    return h;
}
static WINAPI HANDLE tt_OpenDriverA(const char *name, const char *section, LPARAM lp2)
{
    auto mb = K32(int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int), "MultiByteToWideChar");
    WCHAR wn[MAX_PATH], ws[MAX_PATH];
    if (!name || !mb(0, 0, name, -1, wn, MAX_PATH)) return nullptr;
    if (section && !mb(0, 0, section, -1, ws, MAX_PATH)) return nullptr;
    return tt_OpenDriver(wn, section ? ws : nullptr, lp2);
}
/* the call counts as in flight: a CloseDriver meanwhile (another thread, or the driver itself) is
 * finished by the last call to return, so the module stays loaded while its code runs */
static WINAPI LRESULT tt_SendDriverMessage(HANDLE h, UINT msg, LPARAM lp1, LPARAM lp2)
{
    reap_retired_drivers();
    Driver *d;
    tt::UnwindUndo on_fin((void *)nullptr, finish_unwind);
    tt::UnwindUndo on_inf((void *)nullptr, inflight_unwind, true);
    {
        tt::SysvScopedLock l(lock);
        d = find(h);
        if (!d) return 0;
        d->inflight++;
        on_fin.held((void *)d->h);
        on_inf.held(d);
    }
    LRESULT r = call_driver(d->proc, d->id, h, msg, lp1, lp2);
    on_inf.back();
    bool finish;
    tt::UnwindUndo on_td((void *)nullptr, teardown_host_unwind, true);
    {
        tt::SysvScopedLock l(lock);
        on_inf.end();
        on_fin.end();
        finish = !--d->inflight && d->closing;
        if (finish) on_td.held(d);
    }
    if (finish) teardown(d, &on_td);
    return r;
}
static WINAPI LRESULT tt_CloseDriver(HANDLE h, LPARAM lp1, LPARAM lp2)
{
    reap_retired_drivers();
    Driver *d;
    bool now;
    tt::UnwindUndo on_td((void *)nullptr, teardown_host_unwind, true);
    {
        tt::SysvScopedLock l(lock);
        d = find(h);
        if (!d) { if (!h) tt_set_last_error(0); return FALSE; }
        d->closing = true; d->close_lp1 = lp1; d->close_lp2 = lp2;
        now = !d->inflight;
        if (now) on_td.held(d);
    }
    if (now) teardown(d, &on_td);
    return TRUE;
}
static WINAPI HMODULE tt_GetDriverModuleHandle(HANDLE h)
{
    tt::ScopedLock l(lock);
    Driver *d = find(h);
    return d ? d->mod : nullptr;
}
static WINAPI DWORD tt_GetDriverFlags(HANDLE h)
{
    tt::ScopedLock l(lock);
    return find(h) ? GDF_EXIST : 0;
}
/* what a driver answers for messages it does not handle */
static WINAPI LRESULT tt_DefDriverProc(DWORD_PTR, HANDLE, UINT msg, LPARAM, LPARAM)
{
    switch (msg) {
    case DRV_LOAD: case DRV_FREE: case DRV_ENABLE: case DRV_DISABLE: return 1;
    case DRV_INSTALL: case DRV_REMOVE: return 1;   /* DRV_OK */
    default: return 0;
    }
}
/* a driver notifies its client: window and task get (msg, device, param1), a function all five values */
static WINAPI BOOL tt_DriverCallback(DWORD_PTR cb, DWORD flags, HANDLE dev, DWORD msg, DWORD_PTR user, DWORD_PTR p1, DWORD_PTR p2)
{
    switch (flags & DCB_TYPEMASK) {
    case DCB_NULL: return TRUE;
    case DCB_WINDOW:
        return api<BOOL (WINAPI *)(HANDLE, UINT, UINT_PTR, LONG_PTR), "user32", "PostMessageW">()((HANDLE)cb, msg, (UINT_PTR)dev, (LONG_PTR)p1);
    case DCB_TASK:
        return api<BOOL (WINAPI *)(DWORD, UINT, UINT_PTR, LONG_PTR), "user32", "PostThreadMessageW">()((DWORD)cb, msg, (UINT_PTR)dev, (LONG_PTR)p1);
    case DCB_FUNCTION:
        if (!cb) return TRUE;   /* nothing to call */
        if (!tt_code_callable((const void *)cb)) return FALSE;
        {
            tt::AppCall app;
            ((void (WINAPI *)(HANDLE, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR))cb)(dev, msg, user, p1, p2);
        }
        return TRUE;
    case DCB_EVENT: return K32(BOOL (WINAPI *)(HANDLE), "SetEvent")((HANDLE)cb);
    default: return FALSE;
    }
}

/* mmTask: a driver's worker thread that sleeps in mmTaskBlock until mmTaskSignal (a WM_USER thread message) */
static WINAPI DWORD task_main(void *p)
{
    auto *s = static_cast<TaskStart *>(p);
    tt::UnwindUndo s_undo(s, task_start_retire, /*at_end=*/true);
    void (CDECL *cb)(DWORD_PTR) = s->cb;
    DWORD_PTR inst = s->inst;
    HANDLE ready = s->ready;
    char msg[48];
    /* the message queue exists before mmTaskCreate returns: a signal sent right after is not lost */
    api<BOOL (WINAPI *)(void *, HANDLE, UINT, UINT, UINT), "user32", "PeekMessageW">()(msg, nullptr, 0, 0, 0 /* PM_NOREMOVE */);
    K32(BOOL (WINAPI *)(HANDLE), "SetEvent")(ready);
    {
        tt::NoStop ns;
        s_undo.end();
        task_start_retire(s);
    }
    reap_retired_drivers();
    if (!tt_code_executable((const void *)cb)) return 0;
    struct CallArg { void (CDECL *cb)(DWORD_PTR); DWORD_PTR inst; } arg{ cb, inst };
    DWORD code = 0;
    tt_seh_guard([](void *a) { auto *ca = (CallArg *)a; ca->cb(ca->inst); }, &arg, nullptr, nullptr, &code);
    return 0;
}
static WINAPI UINT tt_mmTaskCreate(void (CDECL *cb)(DWORD_PTR), HANDLE *out, DWORD_PTR inst)
{
    if (!cb || !tt_mem_readable((const void *)cb, 1)) return TASKERR_OUTOFMEMORY;
    if (out && !tt_mem_writable(out, sizeof(*out))) return TASKERR_OUTOFMEMORY;
    reap_retired_drivers();
    auto *s = new (std::nothrow) TaskStart{ cb, inst };
    if (!s) return TASKERR_OUTOFMEMORY;
    tt::UnwindUndo s_undo(nullptr, task_start_retire, /*at_end=*/true);
    { tt::NoStop ns; s_undo.held(s); }
    HANDLE ev = K32(HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *), "CreateEventW")(nullptr, TRUE, FALSE, nullptr);
    if (!ev) {
        { tt::NoStop ns; s_undo.end(); task_start_retire(s); }
        reap_retired_drivers();
        return TASKERR_OUTOFMEMORY;
    }
    tt_object *ev_obj = tt_handle_get(ev, 0);
    {
        tt::NoStop ns;
        s->ready = ev;
        s->ready_obj = ev_obj;
        s->refs.fetch_add(1, std::memory_order_acq_rel);
    }
    HANDLE t = K32(HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *), "CreateThread")(nullptr, 0, task_main, s, 0, nullptr);
    if (!t) {
        {
            tt::NoStop ns;
            s_undo.end();
            s->refs.fetch_sub(1, std::memory_order_acq_rel);
            task_start_retire(s);
        }
        reap_retired_drivers();
        return TASKERR_OUTOFMEMORY;
    }
    tt_object *t_obj = tt_handle_get(t, 0);
    {
        tt::NoStop ns;
        s->th = t;
        s->th_obj = t_obj;
    }
    HANDLE both[2] = { ev, t };   /* the thread ending early (process exit) must not hang us */
    K32(DWORD (WINAPI *)(DWORD, const HANDLE *, BOOL, DWORD), "WaitForMultipleObjects")(2, both, FALSE, 0xFFFFFFFF);
    bool ok = !out || tt_poke(out, t);
    {
        tt::NoStop ns;
        if (out && ok) s->th = nullptr;
        s_undo.end();
        task_start_retire(s);
    }
    reap_retired_drivers();
    return ok ? 0u : (UINT)TASKERR_OUTOFMEMORY;
}
static WINAPI void tt_mmTaskBlock(DWORD tid)
{
    (void)tid;   /* Windows blocks the calling task, whatever the ID */
    struct Msg_ { HANDLE hwnd; UINT message; WPARAM w; LPARAM l; DWORD time; LONG x, y; };   /* MSG */
    tt::GuestScratch<Msg_> m;
    if (!m) return;
    tt::UnwindUndo m_undo(m.heap ? (void *)m.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    auto get = api<BOOL (WINAPI *)(void *, HANDLE, UINT, UINT), "user32", "GetMessageW">();
    auto dispatch = api<LRESULT (WINAPI *)(const void *), "user32", "DispatchMessageW">();
    while (get(m.get(), nullptr, 0, 0) > 0 && m->message != WM_USER_) dispatch(m.get());   /* only mmTaskSignal's WM_USER ends it */
}
static WINAPI BOOL tt_mmTaskSignal(DWORD tid)
{
    return api<BOOL (WINAPI *)(DWORD, UINT, UINT_PTR, LONG_PTR), "user32", "PostThreadMessageW">()(tid, WM_USER_, 0, 0);
}
static WINAPI void tt_mmTaskYield(void) {}   /* preemptive threads: nothing to yield to (Windows does nothing either) */
static WINAPI DWORD tt_mmGetCurrentTask(void) { return K32(DWORD (WINAPI *)(void), "GetCurrentThreadId")(); }

static WINAPI BOOL tt_WOWAppExit(HANDLE hTask)
{
    (void)hTask;
    return TRUE;
}

/* Windows SDK mmiscapi.h: UINT APIENTRY mmDrvInstall(HDRVR, LPCWSTR, DRIVERMSGPROC, UINT) */
static WINAPI UINT tt_mmDrvInstall(HANDLE hDriver, const WCHAR *wszDrvEntry, void *drvMessage, UINT wFlags)
{
    (void)hDriver; (void)wFlags;
    if (!wszDrvEntry || !drvMessage) return 11 /* MMSYSERR_INVALPARAM */;
    size_t len = 0;
    if (!tt_safe_wcsnlen(wszDrvEntry, 260, &len) || len == 0)
        return 11 /* MMSYSERR_INVALPARAM */;
    return 8 /* MMSYSERR_NOTSUPPORTED */;
}

TT_EXPORTS("winmm", winmm_driver,
    TT_X(OpenDriver), TT_X(OpenDriverA), TT_X(SendDriverMessage), TT_X(CloseDriver), TT_X(GetDriverModuleHandle), TT_X(GetDriverFlags),
    TT_X(DefDriverProc), TT_X(DriverCallback), { "DrvOpen", (void *)tt_OpenDriver }, { "DrvOpenA", (void *)tt_OpenDriverA },
    { "DrvSendMessage", (void *)tt_SendDriverMessage }, { "DrvClose", (void *)tt_CloseDriver },
    { "DrvGetModuleHandle", (void *)tt_GetDriverModuleHandle }, { "DrvDefDriverProc", (void *)tt_DefDriverProc },
    TT_X(mmTaskCreate), TT_X(mmTaskBlock), TT_X(mmTaskSignal), TT_X(mmTaskYield), TT_X(mmGetCurrentTask),
    TT_X(WOWAppExit), TT_X(mmDrvInstall))
