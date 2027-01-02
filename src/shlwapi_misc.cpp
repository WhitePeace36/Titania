/*
 * shlwapi system helpers: shared memory between processes (SHAllocShared & co.), global counters,
 * SHInterlockedCompareExchange, SHCreateThread, SHQueueUserWorkItem, the Windows directory and
 * environment expansion wrappers, GetAcceptLanguages and IsInternetESCEnabled.
 */
#include "shlwapi_int.h"
#include "nls.h"
#include "util/stdcall_takes.h"
#include "util/k32_alloc.h"
#include "util/com_slots.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/call_refs.h"
#include "util/env_expand.h"
#include "util/guest_copy.h"
#include "util/io_threads.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/plain_lock.h"
#include "util/sysv_lock.h"

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include <climits>
#include <new>
#include <unordered_set>
#include <vector>

using namespace shl;
using tt::IUnknown;

namespace {
#define K32(name, ret, ...) SHL_API("kernel32", name, ret, __VA_ARGS__)
constexpr DWORD DUPLICATE_CLOSE_SOURCE_ = 1, DUPLICATE_SAME_ACCESS_ = 2, PROCESS_DUP_HANDLE_ = 0x40, FILE_MAP_ALL_ACCESS_ = 0xF001F,
                PAGE_READWRITE_ = 4, SYNCHRONIZE_ = 0x100000, SEMAPHORE_MODIFY_STATE_ = 2;
DWORD cur_pid() { return K32(GetCurrentProcessId, DWORD, void)(); }
HANDLE cur_process() { return (HANDLE)(LONG_PTR)-1; }
/* a handle of process 'from' as a handle of process 'to' (either may be this one) */
HANDLE map_handle(HANDLE h, DWORD from, DWORD to, DWORD access, DWORD options)
{
    HANDLE src = from == cur_pid() ? cur_process() : K32(OpenProcess, HANDLE, DWORD, BOOL, DWORD)(PROCESS_DUP_HANDLE_, FALSE, from);
    HANDLE dst = to == cur_pid() ? cur_process() : K32(OpenProcess, HANDLE, DWORD, BOOL, DWORD)(PROCESS_DUP_HANDLE_, FALSE, to);
    HANDLE out = nullptr;
    if (src && dst)
        tt_duplicate_handle_internal(src, h, dst, &out, access, FALSE, options);
    if (src && src != cur_process()) K32(CloseHandle, BOOL, HANDLE)(src);
    if (dst && dst != cur_process()) K32(CloseHandle, BOOL, HANDLE)(dst);
    return out;
}
/* shared blocks start with their size */
struct SharedHeader { DWORD size; DWORD pad; };
pthread_mutex_t g_sh_views_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<void *> g_sh_locked_views;

/* the thread reference (SHSetThreadRef) of each thread and the process reference (SetProcessReference) */
__thread IUnknown *thread_ref;
pthread_mutex_t g_pref_mu = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t g_pref_cv = PTHREAD_COND_INITIALIZER;
IUnknown *g_process_ref;
uint32_t g_pref_readers;
uint32_t g_pref_waiters;
constexpr DWORD CTF_INSIST_ = 0x1, CTF_THREAD_REF_ = 0x2, CTF_PROCESS_REF_ = 0x4, CTF_COINIT_STA_ = 0x8,
                CTF_FREELIBANDEXIT_ = 0x10, CTF_OLEINITIALIZE_ = 0x800, CTF_COINIT_MTA_ = 0x1000, CTF_NOADDREFLIB_ = 0x2000;

HRESULT get_thread_ref(IUnknown **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    IUnknown *p = thread_ref;
    if (!p || !tt::com_addref_safe(p)) return E_NOINTERFACE;
    return tt::com_publish_guest_owned(out, p);
}
HRESULT get_process_ref(IUnknown **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    tt::UnwindUndo pin_undo(nullptr, [](void *arg) {
        if (!arg) return;
        tt::PlainLock l(g_pref_mu);
        tt_pin_drop(&g_process_ref);
        --g_pref_readers;
        if (g_pref_waiters) pthread_cond_broadcast(&g_pref_cv);
    }, /*at_end=*/true);
    IUnknown *p = nullptr;
    {
        tt::SysvScopedLock l(g_pref_mu);
        p = g_process_ref;
        if (!p) return E_FAIL;
        if (!tt_pin_add(&g_process_ref)) return E_OUTOFMEMORY;
        ++g_pref_readers;
        pin_undo.held(&g_process_ref);
    }
    bool ok = tt::com_addref_safe(p);
    {
        tt::SysvScopedLock l(g_pref_mu);
        tt_pin_drop(&g_process_ref);
        --g_pref_readers;
        if (g_pref_waiters) pthread_cond_broadcast(&g_pref_cv);
        pin_undo.end();
    }
    if (!ok) return E_FAIL;
    return tt::com_publish_guest_owned(out, p);
}

struct ThreadStart { DWORD (WINAPI *proc)(void *); DWORD (WINAPI *sync)(void *); void *data; HANDLE ready; DWORD flags; IUnknown *tref, *pref; HMODULE free_mod; };
DWORD WINAPI thread_main(void *p)
{
    ThreadStart t = *(ThreadStart *)p;
    /* Win11 26100: every SHCreateThread worker thread is initialized as a GUI thread. */
    if (auto is_gui = SHL_API("user32", IsGUIThread, BOOL, BOOL)) is_gui(TRUE);
    DWORD r = 0;
    HMODULE free_mod = t.free_mod;
    {
        tt::CallRefs refs;
        if (free_mod) refs.hold(free_mod, [](void *m) { K32(FreeLibrary, BOOL, HMODULE)((HMODULE)m); });
        if (t.flags & CTF_OLEINITIALIZE_) {
            auto oleinit = SHL_API("ole32", OleInitialize, HRESULT, void *);
            if (oleinit && oleinit(nullptr) >= 0)
                refs.hold((void *)1, [](void *) { SHL_API("ole32", OleUninitialize, void, void)(); });
        } else if (t.flags & (CTF_COINIT_STA_ | CTF_COINIT_MTA_)) {
            auto coinit = SHL_API("ole32", CoInitializeEx, HRESULT, void *, DWORD);
            if (coinit) {
                DWORD cf = (t.flags & CTF_COINIT_MTA_) ? (0u /* COINIT_MULTITHREADED */ | 4u /* COINIT_DISABLE_OLE1DDE */)
                                                       : (2u /* COINIT_APARTMENTTHREADED */ | 4u /* COINIT_DISABLE_OLE1DDE */);
                HRESULT co = coinit(nullptr, cf);
                if (co < 0 && !(t.flags & CTF_COINIT_MTA_)) co = coinit(nullptr, 4u);
                if (co >= 0) refs.hold((void *)1, [](void *) { SHL_API("ole32", CoUninitialize, void, void)(); });
            }
        }
        if (t.pref) refs.hold(t.pref, [](void *x) { tt::com_release_safe(static_cast<IUnknown *>(x)); });
        if (t.tref) refs.hold(t.tref, [](void *x) { tt::com_release_safe(static_cast<IUnknown *>(x)); });
        if (t.ready) refs.hold(t.ready, [](void *x) { K32(SetEvent, BOOL, HANDLE)((HANDLE)x); });
        if (t.sync) { tt::AppCall app; t.sync(t.data); }
        if (t.ready) refs.undo(t.ready);   /* p is gone after this */
        if (t.proc) { tt::AppCall app; r = t.proc(t.data); }
        if (free_mod) refs.give(free_mod);
    }
    if (free_mod) {
        if (auto flae = K32(FreeLibraryAndExitThread, void, HMODULE, DWORD)) flae(free_mod, r);
        K32(FreeLibrary, BOOL, HMODULE)(free_mod);
    }
    return r;
}
} // namespace

/* SHAllocShared: a block of memory (optionally initialised) another process can map with SHLockShared */
static WINAPI HANDLE tt_SHAllocShared(const void *data, DWORD size, DWORD pid)
{
    if (data && size && !tt_mem_readable(data, size)) return nullptr;
    uint64_t total = (uint64_t)size + (uint64_t)sizeof(SharedHeader);
    HANDLE m = K32(CreateFileMappingW, HANDLE, HANDLE, void *, DWORD, DWORD, DWORD, const WCHAR *)(
        INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE_, (DWORD)(total >> 32), (DWORD)(total & 0xFFFFFFFFu), nullptr);
    if (!m) return nullptr;
    SharedHeader *h = (SharedHeader *)K32(MapViewOfFile, void *, HANDLE, DWORD, DWORD, DWORD, size_t)(m, FILE_MAP_ALL_ACCESS_, 0, 0, 0);
    if (!h) { K32(CloseHandle, BOOL, HANDLE)(m); return nullptr; }
    h->size = size;
    h->pad = 0;
    if (data && size && !tt_peek_copy(h + 1, data, size)) {
        K32(UnmapViewOfFile, BOOL, const void *)(h);
        K32(CloseHandle, BOOL, HANDLE)(m);
        return nullptr;
    }
    K32(UnmapViewOfFile, BOOL, const void *)(h);
    HANDLE r = map_handle(m, cur_pid(), pid, FILE_MAP_ALL_ACCESS_, DUPLICATE_SAME_ACCESS_);
    K32(CloseHandle, BOOL, HANDLE)(m);   /* bug: closed only through DUPLICATE_CLOSE_SOURCE, so a bad pid leaked it */
    return r;
}
static WINAPI void *tt_SHLockShared(HANDLE m, DWORD pid)
{
    if (!m || pid != cur_pid()) return nullptr;   /* another process's memory: refused since Windows 8 (Win11 26100), last error kept */
    HANDLE local = map_handle(m, pid, pid, FILE_MAP_ALL_ACCESS_, DUPLICATE_SAME_ACCESS_);
    if (!local) return nullptr;
    SharedHeader *h = (SharedHeader *)K32(MapViewOfFile, void *, HANDLE, DWORD, DWORD, DWORD, size_t)(local, FILE_MAP_ALL_ACCESS_, 0, 0, 0);
    K32(CloseHandle, BOOL, HANDLE)(local);
    if (!h) return nullptr;
    void *user_ptr = (void *)(h + 1);
    bool tracked = false;
    {
        tt::SysvScopedLock l(g_sh_views_lock);
        if (g_sh_locked_views.find(user_ptr) != g_sh_locked_views.end() ||
            tt::try_hash_insert_probe(g_sh_locked_views)) {
            g_sh_locked_views.insert(user_ptr);
            tracked = true;
        }
    }
    if (!tracked) {
        K32(UnmapViewOfFile, BOOL, const void *)(h);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return user_ptr;
}
static WINAPI BOOL tt_SHUnlockShared(void *p)
{
    if (!p) return FALSE;
    bool tracked = false;
    {
        tt::ScopedLock l(g_sh_views_lock);
        tracked = g_sh_locked_views.erase(p) > 0;
    }
    if (!tracked) return FALSE;
    return K32(UnmapViewOfFile, BOOL, const void *)((SharedHeader *)p - 1);
}
static WINAPI BOOL tt_SHFreeShared(HANDLE m, DWORD pid)
{
    if (!m) return TRUE;
    HANDLE local = map_handle(m, pid, cur_pid(), FILE_MAP_ALL_ACCESS_, DUPLICATE_SAME_ACCESS_ | DUPLICATE_CLOSE_SOURCE_);
    return local ? K32(CloseHandle, BOOL, HANDLE)(local) : FALSE;
}
static WINAPI HANDLE tt_SHMapHandle(HANDLE h, DWORD from, DWORD to, DWORD access, DWORD options)
{
    if (!h) return nullptr;   /* the last error stays */
    if (!access) options |= DUPLICATE_SAME_ACCESS_;
    return map_handle(h, from, to, access, options);
}

/* FDSA: a small array of fixed-size blocks in caller memory that moves to its own (LocalAlloc)
 * buffer when it has to grow (flags bit 0) */
struct FDSA_info_ { DWORD num_items; void *mem; DWORD blocks_alloced; BYTE inc, block_size, flags; };
static WINAPI TT_NOSP BOOL tt_FDSA_Initialize(DWORD block_size, DWORD inc, FDSA_info_ *info, void *mem, DWORD init_blocks)
{
    if (!info || !tt_mem_writable(info, sizeof(*info))) return FALSE;
    FDSA_info_ init;
    memset(&init, 0, sizeof init);
    init.num_items = 0;
    init.mem = mem;
    init.blocks_alloced = init_blocks;
    init.inc = (BYTE)(inc ? inc : 1);
    init.block_size = (BYTE)block_size;
    init.flags = 0;
    return tt_poke_copy(info, &init, sizeof init) ? TRUE : FALSE;
}
static WINAPI TT_NOSP BOOL tt_FDSA_Destroy(FDSA_info_ *info)
{
    FDSA_info_ snap;
    if (!info || !tt_peek_copy(&snap, info, sizeof snap) || !(snap.flags & 1)) return TRUE;
    tt_LocalFree(snap.mem);
    return FALSE;
}
static WINAPI DWORD tt_FDSA_InsertItem(FDSA_info_ *info, DWORD where, const void *block)
{
    if (!info || !block) return (DWORD)-1;
    FDSA_info_ snap;
    memset(&snap, 0, sizeof snap);
    if (!tt_mem_writable(info, sizeof(*info)) || !tt_peek_copy(&snap, info, sizeof snap)) return (DWORD)-1;
    size_t bs = snap.block_size;
    BYTE blk_snap[256];
    if (bs && !tt_peek_copy(blk_snap, block, bs)) return (DWORD)-1;
    DWORD new_count = 0;
    if (!tt::checked_add(snap.num_items, (DWORD)1, &new_count)) return (DWORD)-1;
    if (where > snap.num_items) where = snap.num_items;
    void *old_owned = nullptr;
    BYTE *new_mem = nullptr;
    if (snap.num_items >= snap.blocks_alloced) {
        DWORD step = snap.inc ? snap.inc : 1;
        DWORD blocks = 0;
        if (!tt::checked_add(snap.blocks_alloced, step, &blocks) || blocks < new_count) blocks = new_count;
        size_t alloc_bytes = 0, alloc_total = 0, copy_bytes = 0;
        if (!tt::checked_mul((size_t)blocks, bs, &alloc_bytes) ||
            !tt::checked_add(alloc_bytes, (size_t)1, &alloc_total) ||
            !tt::checked_mul((size_t)snap.num_items, bs, &copy_bytes))
            return (DWORD)-1;
        if (copy_bytes && (!snap.mem || !tt_mem_readable(snap.mem, copy_bytes))) return (DWORD)-1;
        new_mem = (BYTE *)tt_local_alloc(alloc_total, true);
        if (!new_mem) return (DWORD)-1;
        if (copy_bytes && !tt_peek_copy(new_mem, snap.mem, copy_bytes)) {
            tt_LocalFree(new_mem);
            return (DWORD)-1;
        }
        if (snap.flags & 1) old_owned = snap.mem;
        snap.mem = new_mem;
        snap.blocks_alloced = blocks;
        snap.flags |= 1;
    }
    size_t need_bytes = 0;
    if (!tt::checked_mul((size_t)new_count, bs, &need_bytes)) {
        if (new_mem) tt_LocalFree(new_mem);
        return (DWORD)-1;
    }
    if (!new_mem && need_bytes && (!snap.mem || !tt_mem_writable(snap.mem, need_bytes))) return (DWORD)-1;
    BYTE *m = (BYTE *)snap.mem;
    if (bs) {
        size_t tail = (size_t)(snap.num_items - where) * bs;
        if (new_mem) {
            if (tail) memmove(m + (size_t)(where + 1) * bs, m + (size_t)where * bs, tail);
            memcpy(m + (size_t)where * bs, blk_snap, bs);
        } else {
            if (tail && !tt_copy_guest(m + (size_t)(where + 1) * bs, m + (size_t)where * bs, tail)) return (DWORD)-1;
            if (!tt_poke_copy(m + (size_t)where * bs, blk_snap, bs)) return (DWORD)-1;
        }
    }
    snap.num_items = new_count;
    if (!tt_poke_copy(info, &snap, sizeof snap)) {
        if (new_mem) tt_LocalFree(new_mem);
        return (DWORD)-1;
    }
    if (old_owned) tt_LocalFree(old_owned);
    return where;
}
static WINAPI TT_NOSP BOOL tt_FDSA_DeleteItem(FDSA_info_ *info, DWORD where)
{
    if (!info) return FALSE;
    FDSA_info_ snap;
    memset(&snap, 0, sizeof snap);
    if (!tt_mem_writable(info, sizeof(*info)) || !tt_peek_copy(&snap, info, sizeof snap)) return FALSE;
    if (where >= snap.num_items) return FALSE;
    size_t bs = snap.block_size;
    size_t total_bytes = 0;
    if (!tt::checked_mul((size_t)snap.num_items, bs, &total_bytes)) return FALSE;
    if (total_bytes && (!snap.mem || !tt_mem_writable(snap.mem, total_bytes))) return FALSE;
    BYTE *m = (BYTE *)snap.mem;
    if (bs) {
        size_t tail = (size_t)(snap.num_items - where - 1) * bs;
        if (tail && !tt_copy_guest(m + (size_t)where * bs, m + (size_t)(where + 1) * bs, tail)) return FALSE;
    }
    return tt::com_poke_u32_ms(&info->num_items, snap.num_items - 1) ? TRUE : FALSE;
}

static WINAPI void *tt_SHInterlockedCompareExchange(void **dest, void *xchg, void *compare)
{
    void *expected = compare;
    __atomic_compare_exchange_n(dest, &expected, xchg, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}

/* global counters: semaphores named "shell.<name>"; the count is the value */
static WINAPI HANDLE tt_SHGlobalCounterCreateNamedW(const WCHAR *name, DWORD initial)
{
    wstr n = (const WCHAR *)u"shell.";
    if (name) {
        std::u16string tmp;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, tmp, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
            return nullptr;
        }
        if (!tt::try_str_reserve(n, n.size() + tmp.size())) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        n.append(reinterpret_cast<const WCHAR *>(tmp.data()), tmp.size());
    }
    HANDLE h = K32(CreateSemaphoreW, HANDLE, void *, LONG, LONG, const WCHAR *)(nullptr, (LONG)initial, 0x7FFFFFFF, name ? n.c_str() : nullptr);
    return h;
}
static WINAPI HANDLE tt_SHGlobalCounterCreateNamedA(const char *name, DWORD initial)
{
    wstr w;
    if (name) {
        std::string tmp;
        bool oom = false;
        if (!tt_peek_guest_astr(name, tmp, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
            return nullptr;
        }
        w = to_w(tmp.c_str());
    }
    return tt_SHGlobalCounterCreateNamedW(name ? w.c_str() : nullptr, initial);
}
static WINAPI HANDLE tt_SHGlobalCounterCreate(const GUID *g)
{
    GUID snap{};
    if (!tt_probe_read_guid(g, &snap)) return nullptr;
    char s[40];
    snprintf(s, sizeof s, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", (unsigned)snap.d1, snap.d2, snap.d3, snap.d4[0], snap.d4[1],
             snap.d4[2], snap.d4[3], snap.d4[4], snap.d4[5], snap.d4[6], snap.d4[7]);
    wstr w = to_w(s);
    return tt_SHGlobalCounterCreateNamedW(w.c_str(), 0);
}
static WINAPI LONG tt_SHGlobalCounterGetValue(HANDLE h)
{
    LONG prev = 0;
    if (!K32(ReleaseSemaphore, BOOL, HANDLE, LONG, LONG *)(h, 1, &prev)) return 0;
    K32(WaitForSingleObject, DWORD, HANDLE, DWORD)(h, 0);
    return prev;
}
static WINAPI LONG tt_SHGlobalCounterIncrement(HANDLE h)
{
    LONG prev = 0;
    if (!K32(ReleaseSemaphore, BOOL, HANDLE, LONG, LONG *)(h, 1, &prev)) return 0;
    return prev + 1;
}
static WINAPI LONG tt_SHGlobalCounterDecrement(HANDLE h)
{
    K32(WaitForSingleObject, DWORD, HANDLE, DWORD)(h, 0);
    return tt_SHGlobalCounterGetValue(h);
}

/* SHCreateThread: the optional sync callback runs on the new thread before this returns. With
 * CTF_THREAD_REF / CTF_PROCESS_REF the thread holds the caller's thread reference (SHSetThreadRef)
 * and the process reference (SetProcessReference) until the procedure returns; CTF_COINIT
 * initialises COM on the thread. With CTF_INSIST the callback and the procedure run synchronously
 * when no thread can be created. */
static WINAPI BOOL tt_SHCreateThread(DWORD (WINAPI *proc)(void *), void *data, DWORD flags, DWORD (WINAPI *sync)(void *))
{
    if (!proc || !tt_code_callable((const void *)proc)) return FALSE;
    if (sync && !tt_code_callable((const void *)sync)) return FALSE;
    ThreadStart t = { proc, sync, data, K32(CreateEventW, HANDLE, void *, BOOL, BOOL, const WCHAR *)(nullptr, TRUE, FALSE, nullptr), flags, nullptr, nullptr, nullptr };
    tt::CallRefs refs;
    if (t.ready) refs.hold(t.ready, [](void *x) { K32(CloseHandle, BOOL, HANDLE)((HANDLE)x); });
    if ((flags & CTF_THREAD_REF_) && get_thread_ref(&t.tref) >= 0 && t.tref)
        refs.hold(t.tref, [](void *x) { tt::com_release_safe(static_cast<IUnknown *>(x)); });
    if ((flags & CTF_PROCESS_REF_) && get_process_ref(&t.pref) >= 0 && t.pref)
        refs.hold(t.pref, [](void *x) { tt::com_release_safe(static_cast<IUnknown *>(x)); });
    bool own_mod_ref = false;
    if (flags & CTF_FREELIBANDEXIT_) {
        DWORD gmh_flags = 4u /* GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS */
                        | ((flags & CTF_NOADDREFLIB_) ? 2u /* UNCHANGED_REFCOUNT */ : 0u);
        if (K32(GetModuleHandleExW, BOOL, DWORD, const WCHAR *, HMODULE *)(
                gmh_flags, (const WCHAR *)(const void *)proc, &t.free_mod) && t.free_mod) {
            own_mod_ref = !(flags & CTF_NOADDREFLIB_);
            if (own_mod_ref) refs.hold(t.free_mod, [](void *m) { K32(FreeLibrary, BOOL, HMODULE)((HMODULE)m); });
        }
    }
    HANDLE th = t.ready ? K32(CreateThread, HANDLE, void *, size_t, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)(nullptr, 0, thread_main, &t, 0, nullptr) : nullptr;
    if (th) {
        if (own_mod_ref) refs.give(t.free_mod);
        if (t.pref) refs.give(t.pref);
        if (t.tref) refs.give(t.tref);
        HANDLE hs[2] = { t.ready, th };
        K32(WaitForMultipleObjects, DWORD, DWORD, const HANDLE *, BOOL, DWORD)(2, hs, FALSE, 0xFFFFFFFF);
        K32(CloseHandle, BOOL, HANDLE)(th);
        refs.undo(t.ready);
        tt_set_last_error(0);
        return TRUE;
    }
    /* no thread: the references are not needed (the synchronous fallback runs on the caller's thread) */
    if (own_mod_ref) refs.undo(t.free_mod);
    if (t.pref) refs.undo(t.pref);
    if (t.tref) refs.undo(t.tref);
    if (t.ready) refs.undo(t.ready);
    if (!(flags & CTF_INSIST_)) return FALSE;
    if (sync) { tt::AppCall app; sync(data); }
    { tt::AppCall app; proc(data); }
    return TRUE;
}
/* thread references: an object whose reference count lives in the caller's LONG */
namespace {
struct ThreadRef final : IUnknown {
    LONG *count;
    explicit ThreadRef(LONG *c) : count(c) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IUnknown *>(this), static_cast<IUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(count, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(count, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
};
} // namespace
static WINAPI TT_NOSP HRESULT tt_SHCreateThreadRef(LONG *count, IUnknown **out)
{
    if (!count || !out) return E_INVALIDARG;
    if (!tt_mem_writable(count, sizeof(*count)) || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    LONG prev_count = 0;
    bool have_prev = tt_peek_copy(&prev_count, count, sizeof prev_count);
    ThreadRef *r = new (std::nothrow) ThreadRef(count);
    if (!r) return E_OUTOFMEMORY;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(count), 1u)) {
        delete r;
        return E_POINTER;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IUnknown *>(r))) {
        if (have_prev) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(count), static_cast<uint32_t>(prev_count));
        delete r;
        return E_POINTER;
    }
    return S_OK;
}
/* SHGetThreadRef: the calling thread's reference, AddRef'd */
static WINAPI TT_NOSP HRESULT tt_SHGetThreadRef(IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    HRESULT hr = get_thread_ref(out);
    if (hr == E_NOINTERFACE) tt_set_last_error(0);
    return hr;
}
/* SHSetThreadRef: stored without AddRef (Windows; Wine's thread.c), NULL clears it */
static WINAPI HRESULT tt_SHSetThreadRef(IUnknown *obj)
{
    thread_ref = obj;
    return S_OK;
}
/* SHReleaseThreadRef: let go of the thread reference before the thread procedure returns */
static WINAPI HRESULT tt_SHReleaseThreadRef(void)
{
    IUnknown *r = thread_ref;
    thread_ref = nullptr;
    tt_set_last_error(0);
    if (!r) return S_FALSE;
    tt::com_release_safe(r);
    return S_OK;
}
/* the process reference (shell32's SHSetInstanceExplorer/SHGetInstanceExplorer, shcore's
 * Set/GetProcessReference): stored without AddRef, handed out AddRef'd; E_FAIL when there is none */
static WINAPI void tt_SetProcessReference(IUnknown *obj)
{
    tt_undo_left();
    tt::UnwindUndo wait_undo(nullptr, [](void *arg) {
        if (!arg) return;
        tt::PlainLock l(g_pref_mu);
        if (g_pref_waiters) g_pref_waiters--;
    }, /*at_end=*/true);
    tt::SysvScopedLock l(g_pref_mu);
    IUnknown *prev = g_process_ref;
    g_process_ref = obj;
    if (!prev || prev == obj) return;
    uint32_t own = tt_pin_count(&g_process_ref);
    if (g_pref_readers > own && !tt_process_only_exiter()) {
        g_pref_waiters++;
        wait_undo.held(&g_pref_waiters);
        while (g_pref_readers > own && !tt_process_only_exiter())
            tt_cond_wait_look(&g_pref_cv, &g_pref_mu);
        g_pref_waiters--;
        wait_undo.end();
    }
}
static WINAPI HRESULT tt_GetProcessReference(IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    return get_process_ref(out);
}
static WINAPI BOOL tt_SHQueueUserWorkItem(DWORD (WINAPI *proc)(void *), void *ctx, LONG prio, DWORD_PTR tag, DWORD_PTR *id, const char *module, DWORD flags)
{
    (void)prio; (void)tag; (void)module;
    if (id) {
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(id), nullptr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    /* TPS_EXECUTEIO 0x20 -> WT_EXECUTEINIOTHREAD 0x1, TPS_LONGEXECTIME 0x8 -> WT_EXECUTELONGFUNCTION 0x10 */
    ULONG wt = (flags & 0x20 ? 0x1u : 0) | (flags & 0x8 ? 0x10u : 0);
    return K32(QueueUserWorkItem, BOOL, DWORD (WINAPI *)(void *), void *, ULONG)(proc, ctx, wt);
}

static WINAPI UINT tt_SHGetSystemWindowsDirectoryW(WCHAR *buf, UINT n) { return K32(GetSystemWindowsDirectoryW, UINT, WCHAR *, UINT)(buf, n); }
static WINAPI UINT tt_SHGetSystemWindowsDirectoryA(char *buf, UINT n) { return K32(GetSystemWindowsDirectoryA, UINT, char *, UINT)(buf, n); }
static WINAPI DWORD tt_SHExpandEnvironmentStringsW(const WCHAR *s, WCHAR *d, DWORD n) { return K32(ExpandEnvironmentStringsW, DWORD, const WCHAR *, WCHAR *, DWORD)(s, d, n); }
static WINAPI DWORD tt_SHExpandEnvironmentStringsA(const char *s, char *d, DWORD n) { return K32(ExpandEnvironmentStringsA, DWORD, const char *, char *, DWORD)(s, d, n); }
/* ...ForUser: expands %VAR% against userenv!CreateEnvironmentBlock(token, FALSE) when token != NULL,
 * returning the required character count (including NUL) matching ExpandEnvironmentStringsW/A. */
static int sh_snapshot_str(const void *src, size_t unit, tt::TryBuf &out)   /* 0=ok, 1=fault, 2=oom */
{
    constexpr size_t CHUNK_UNITS = 32768u;
    void *tmp = malloc(CHUNK_UNITS * unit);
    if (!tmp) return 2;
    size_t off = 0;
    int rc = 0;
    for (;;) {
        size_t n = 0;
        if (!tt_safe_strnlen((const char *)src + off * unit, unit, CHUNK_UNITS, &n)) { rc = 1; break; }
        bool ended = n < CHUNK_UNITS;
        if (n) {
            if (!tt_peek_copy(tmp, (const char *)src + off * unit, n * unit)) { rc = 1; break; }
            if (unit == 1) {
                if (const void *z = memchr(tmp, 0, n)) { n = (size_t)((const char *)z - (const char *)tmp); ended = true; }
            } else {
                const WCHAR *w = (const WCHAR *)tmp;
                for (size_t i = 0; i < n; i++) if (!w[i]) { n = i; ended = true; break; }
            }
            if (n && !out.append(tmp, n * unit)) { rc = 2; break; }
        }
        if (ended) break;
        off += n;
    }
    free(tmp);
    return rc;
}
static WINAPI DWORD tt_SHExpandEnvironmentStringsForUserW(HANDLE token, const WCHAR *s, WCHAR *d, DWORD n)
{
    if (!token) return tt_SHExpandEnvironmentStringsW(s, d, n);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    auto create_env = SHL_API("userenv", CreateEnvironmentBlock, BOOL, void **, HANDLE, BOOL);
    auto destroy_env = SHL_API("userenv", DestroyEnvironmentBlock, BOOL, void *);
    if (!create_env || !destroy_env) { tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */); return 0; }
    DWORD saved_gle = tt_get_last_error();
    void *env = nullptr;
    if (!create_env(&env, token, FALSE)) return 0;
    tt::TryBuf in_buf, out_buf;
    int rc = sh_snapshot_str(s, sizeof(WCHAR), in_buf);
    if (rc) {
        destroy_env(env);
        tt_set_last_error(rc == 1 ? 998 /* ERROR_NOACCESS */ : 8 /* ERROR_NOT_ENOUGH_MEMORY */);
        return 0;
    }
    bool ok = tt_expand_env_block_w((const WCHAR *)env, (const WCHAR *)in_buf.data(), in_buf.size() / sizeof(WCHAR), out_buf);
    destroy_env(env);
    if (!ok) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return 0; }
    size_t need = out_buf.size() / sizeof(WCHAR);
    if (need > UINT32_MAX) { tt_set_last_error(8); return 0; }
    if (d && n >= need) {
        if (!tt_poke_copy(d, out_buf.data(), out_buf.size())) { tt_set_last_error(998); return 0; }
    }
    tt_set_last_error(saved_gle);
    return (DWORD)need;
}
static WINAPI DWORD tt_SHExpandEnvironmentStringsForUserA(HANDLE token, const char *s, char *d, DWORD n)
{
    if (!token) return tt_SHExpandEnvironmentStringsA(s, d, n);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    auto create_env = SHL_API("userenv", CreateEnvironmentBlock, BOOL, void **, HANDLE, BOOL);
    auto destroy_env = SHL_API("userenv", DestroyEnvironmentBlock, BOOL, void *);
    if (!create_env || !destroy_env) { tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */); return 0; }
    DWORD saved_gle = tt_get_last_error();
    void *env = nullptr;
    if (!create_env(&env, token, FALSE)) return 0;
    tt::TryBuf in_buf, out_buf;
    int rc = sh_snapshot_str(s, 1, in_buf);
    if (rc) {
        destroy_env(env);
        tt_set_last_error(rc == 1 ? 998 : 8);
        return 0;
    }
    static const char nul = 0;
    if (in_buf.size() > (size_t)INT_MAX || !in_buf.append(&nul, 1)) {
        destroy_env(env);
        tt_set_last_error(8);
        return 0;
    }
    WCHAR *wsrc = tt_acp2w(in_buf.data(), (int)(in_buf.size() - 1));
    if (!wsrc) { destroy_env(env); tt_set_last_error(8); return 0; }
    bool ok = tt_expand_env_block_w((const WCHAR *)env, wsrc, tt_wcslen(wsrc), out_buf);
    free(wsrc);
    destroy_env(env);
    if (!ok) { tt_set_last_error(8); return 0; }
    size_t wchars = out_buf.size() / sizeof(WCHAR) - 1;
    if (wchars > (size_t)INT_MAX) { tt_set_last_error(8); return 0; }
    char *aout = tt_w2acp((const WCHAR *)out_buf.data(), (int)wchars);
    if (!aout) { tt_set_last_error(8); return 0; }
    size_t need = strlen(aout) + 1;
    if (need > UINT32_MAX) { free(aout); tt_set_last_error(8); return 0; }
    if (d && n >= need) {
        if (!tt_poke_copy(d, aout, need)) { free(aout); tt_set_last_error(998); return 0; }
    }
    free(aout);
    tt_set_last_error(saved_gle);
    return (DWORD)need;
}

/* GetAcceptLanguages: Internet Explorer's AcceptLanguage setting, else the user's locale name
 * ('from_reg' says which). Windows 8 and later (Wine's ordinal.c): a NULL buffer asks for the
 * size (S_OK, the length with its NUL); a buffer too small for the registry value is
 * ERROR_MORE_DATA with the length untouched, too small for the locale name ERROR_CANNOT_COPY
 * with a length of 0. */
static HRESULT accept_languages(wstr &out, bool &from_reg)
{
    auto rgv = SHL_API("advapi32", RegGetValueW, LONG, HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    std::vector<WCHAR> v;
    size_t cap = 256;
    for (;;) {
        if (!tt::try_vec_grow(v, cap)) return E_OUTOFMEMORY;
        v.assign(cap, 0);
        DWORD n = (DWORD)((cap - 1) * sizeof(WCHAR));
        LONG rc = rgv((HANDLE)(ULONG_PTR)0x80000001, (const WCHAR *)u"Software\\Microsoft\\Internet Explorer\\International",
                      (const WCHAR *)u"AcceptLanguage", 2 /* RRF_RT_REG_SZ */, nullptr, v.data(), &n);
        if (rc == 0) { from_reg = true; out = v.data(); return S_OK; }
        if (rc != 234 /* ERROR_MORE_DATA */) break;
        size_t need = (size_t)(n / sizeof(WCHAR)) + 2u;
        if (need <= cap) need = cap * 2u;
        cap = need;
    }
    from_reg = false;
    WCHAR loc[85] = {};
    if (K32(GetLocaleInfoW, int, DWORD, DWORD, WCHAR *, int)(0x400, 0x5C /* LOCALE_SNAME */, loc, 85) <= 1) return E_FAIL;
    out = loc;
    return S_OK;
}
template <class C> static HRESULT put_accept_languages(const std::basic_string<C> &l, bool from_reg, C *buf, DWORD cap, DWORD *len)
{
    if (!buf) return tt::com_poke_u32_ms(len, (DWORD)l.size() + 1) ? S_OK : E_POINTER;
    size_t write_chars = std::min<size_t>(l.size() + 1, (size_t)cap);
    if (!tt_mem_writable(buf, write_chars * sizeof(C)) || !tt_mem_writable(len, sizeof *len)) return E_INVALIDARG;
    size_t copy_n = l.size() < (size_t)cap ? l.size() : (size_t)cap - 1;
    auto poke_str = [&]() -> bool {
        if (copy_n == l.size()) return tt_poke_copy(buf, l.c_str(), (copy_n + 1) * sizeof(C));
        C nul = 0;
        return (!copy_n || tt_poke_copy(buf, l.data(), copy_n * sizeof(C))) && tt_poke_copy(buf + copy_n, &nul, sizeof nul);
    };
    if (l.size() >= cap) {
        if (!poke_str()) return E_POINTER;
        if (from_reg) return (HRESULT)0x800700EA;   /* HRESULT_FROM_WIN32(ERROR_MORE_DATA) */
        if (!tt::com_poke_u32_ms(len, 0u)) return E_POINTER;
        return (HRESULT)0x8007010A;                 /* HRESULT_FROM_WIN32(ERROR_CANNOT_COPY) */
    }
    if (!poke_str()) return E_POINTER;
    return tt::com_poke_u32_ms(len, (DWORD)l.size()) ? S_OK : E_POINTER;
}
static WINAPI HRESULT tt_GetAcceptLanguagesW(WCHAR *buf, DWORD *len)
{
    DWORD cap = 0;
    if (!len || !tt_peek_copy(&cap, len, sizeof cap) || !tt_mem_writable(len, sizeof(*len))) return E_INVALIDARG;
    if (buf && cap > 0x7FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    wstr l; bool reg;
    if (accept_languages(l, reg)) return E_FAIL;
    if (buf && !cap) {
        if (reg) return E_INVALIDARG;
        tt_set_last_error(0x10A);
        return (HRESULT)0x8007010A;
    }
    HRESULT hr = put_accept_languages(l, reg, buf, cap, len);
    if (hr == (HRESULT)0x8007010A) tt_set_last_error(0x10A);
    return hr;
}
static WINAPI HRESULT tt_GetAcceptLanguagesA(char *buf, DWORD *len)
{
    DWORD cap = 0;
    if (!len || !tt_peek_copy(&cap, len, sizeof cap) || !tt_mem_writable(len, sizeof(*len))) return E_INVALIDARG;
    if (buf && cap > 0x7FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    wstr l; bool reg;
    if (accept_languages(l, reg)) return E_FAIL;
    if (buf && !cap) {
        if (reg) return E_INVALIDARG;
        tt_set_last_error(0x10A);
        return (HRESULT)0x8007010A;
    }
    HRESULT hr = put_accept_languages(to_a(l.c_str()), reg, buf, cap, len);
    if (hr == (HRESULT)0x8007010A) tt_set_last_error(0x10A);
    return hr;
}
/* SHSetWindowBits: replace the 'mask' bits of a window long with those of 'flags'; the old value */
static WINAPI LONG tt_SHSetWindowBits(HWND h, int index, DWORD mask, DWORD flags)
{
    LONG old = SHL_API("user32", GetWindowLongW, LONG, HWND, int)(h, index);
    LONG v = (LONG)(((DWORD)old & ~mask) | (flags & mask));
    if (v != old) SHL_API("user32", SetWindowLongW, LONG, HWND, int, LONG)(h, index, v);
    return old;
}
/* Internet Explorer Enhanced Security Configuration: there is no Internet Explorer */
static WINAPI BOOL tt_IsInternetESCEnabled(void) { return FALSE; }

static WINAPI HRESULT tt_shlwapi_ord_stub(void) { return E_NOTIMPL; }
static WINAPI HRESULT tt_shlwapi_ord_stub1(ULONG_PTR) { return E_NOTIMPL; }
static WINAPI HRESULT tt_shlwapi_ord_stub2(ULONG_PTR, ULONG_PTR) { return E_NOTIMPL; }
static WINAPI HRESULT tt_shlwapi_ord_stub3(ULONG_PTR, ULONG_PTR, ULONG_PTR) { return E_NOTIMPL; }
static WINAPI HRESULT tt_shlwapi_ord_stub4(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) { return E_NOTIMPL; }
static WINAPI HRESULT tt_shlwapi_ord_stub6(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) { return E_NOTIMPL; }
static WINAPI HRESULT tt_shlwapi_ord_stub7(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) { return E_NOTIMPL; }
static WINAPI ULONG_PTR tt_shlwapi_ord_zero1(ULONG_PTR) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
static WINAPI ULONG_PTR tt_shlwapi_ord_zero4(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
static WINAPI ULONG_PTR tt_shlwapi_ord_zero5(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
static WINAPI ULONG_PTR tt_shlwapi_ord_zero8(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }

struct IShellFolder_ord404 {
    virtual HRESULT WINAPI QueryInterface(const GUID &, void **) = 0;
    virtual ULONG WINAPI AddRef() = 0;
    virtual ULONG WINAPI Release() = 0;
    virtual HRESULT WINAPI ParseDisplayName(HWND, void *, WCHAR *, ULONG *, void **, ULONG *) = 0;
    virtual HRESULT WINAPI EnumObjects(HWND, DWORD, void **) = 0;
};
static WINAPI HRESULT tt_IShellFolder_EnumObjects(IShellFolder_ord404 *psf, HWND hwnd, DWORD flags, void **ppenum)
{
    if (!tt_probe_com_slots(psf, {4}, false)) return E_INVALIDARG;
    if (!tt::com_clear(ppenum)) return E_POINTER;
    tt::GuestScratch<void *> out_tmp;
    if (!out_tmp) return E_OUTOFMEMORY;
    *out_tmp.get() = nullptr;
    tt::UnwindUndo tmp_u(out_tmp.heap ? (void *)out_tmp.get() : nullptr,
                         [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
    HRESULT hr;
    { tt::AppCall app; hr = psf->EnumObjects(hwnd, flags, out_tmp.get()); }
    void *res = *out_tmp.get();
    tmp_u.end();
    if (hr < 0) return hr;
    HRESULT phr = tt::com_publish_guest_owned(ppenum, res);
    return phr < 0 ? phr : hr;
}
struct SHELL_USER_SID_ { BYTE auth[6]; DWORD group_id, user_id; };
struct SHELL_USER_PERMISSION_ {
    SHELL_USER_SID_ sid;
    DWORD access_type;
    BOOL inherit;
    DWORD access_mask, inherit_mask, inherit_access_mask;
};
static WINAPI void *tt_GetShellSecurityDescriptor(const SHELL_USER_PERMISSION_ *const *rgsup, int count)
{
    size_t rgsup_bytes = 0;
    if (!rgsup || count <= 0 || !tt::checked_mul((size_t)count, sizeof(void *), &rgsup_bytes) ||
        !tt_mem_readable(rgsup, rgsup_bytes)) return nullptr;
    auto alloc_sid = SHL_API("advapi32", AllocateAndInitializeSid, BOOL, const void *, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, void **);
    auto free_sid = SHL_API("advapi32", FreeSid, void *, void *);
    auto len_sid = SHL_API("advapi32", GetLengthSid, DWORD, void *);
    auto copy_sid = SHL_API("advapi32", CopySid, BOOL, DWORD, void *, void *);
    auto open_tt = SHL_API("advapi32", OpenThreadToken, BOOL, HANDLE, DWORD, BOOL, HANDLE *);
    auto open_pt = SHL_API("advapi32", OpenProcessToken, BOOL, HANDLE, DWORD, HANDLE *);
    auto get_ti = SHL_API("advapi32", GetTokenInformation, BOOL, HANDLE, DWORD, void *, DWORD, DWORD *);
    auto close_h = SHL_API("kernel32", CloseHandle, BOOL, HANDLE);
    auto init_acl = SHL_API("advapi32", InitializeAcl, BOOL, void *, DWORD, DWORD);
    auto add_allow = SHL_API("advapi32", AddAccessAllowedAceEx, BOOL, void *, DWORD, DWORD, DWORD, void *);
    auto add_deny = SHL_API("advapi32", AddAccessDeniedAceEx, BOOL, void *, DWORD, DWORD, DWORD, void *);
    auto init_sd = SHL_API("advapi32", InitializeSecurityDescriptor, BOOL, void *, DWORD);
    auto set_dacl = SHL_API("advapi32", SetSecurityDescriptorDacl, BOOL, void *, BOOL, void *, BOOL);
    auto get_ace = SHL_API("advapi32", GetAce, BOOL, void *, DWORD, void **);
    if (!alloc_sid || !free_sid || !len_sid || !init_acl || !add_allow || !add_deny || !init_sd || !set_dacl || !get_ace)
        return nullptr;
    struct sup_item { SHELL_USER_PERMISSION_ sp; void *sid; BYTE owned_malloc; };
    sup_item *items = nullptr;
    size_t nitems = 0, cap = 0;
    DWORD acl_sz = 8; /* sizeof(ACL) */
    bool ok = true;
    for (int i = 0; i < count; i++) {
        if (nitems == cap) {
            size_t next = cap ? cap * 2u : 16u;
            size_t bytes = 0;
            if (!tt::checked_mul(next, sizeof(sup_item), &bytes)) { ok = false; break; }
            sup_item *ni = (sup_item *)realloc(items, bytes);
            if (!ni) { ok = false; break; }
            items = ni;
            cap = next;
        }
        sup_item cur = {};
        const SHELL_USER_PERMISSION_ *p = nullptr;
        if (!tt_peek_copy(&p, &rgsup[i], sizeof(p)) || !p || !tt_peek_copy(&cur.sp, p, sizeof(SHELL_USER_PERMISSION_))) {
            ok = false; break;
        }
        const SHELL_USER_PERMISSION_ &sp = cur.sp;
        bool zero_auth = true;
        for (int b = 0; b < 6; b++) if (sp.sid.auth[b]) { zero_auth = false; break; }
        if (zero_auth && sp.sid.group_id == 0 && sp.sid.user_id == 0) {
            /* susCurrentUser: resolve the current thread/process token's TokenUser SID */
            HANDLE tok = nullptr;
            if ((!open_tt || !open_tt((HANDLE)(intptr_t)-2, 0x0008 /* TOKEN_QUERY */, TRUE, &tok)) &&
                (!open_pt || !open_pt((HANDLE)(intptr_t)-1, 0x0008 /* TOKEN_QUERY */, &tok))) {
                ok = false; break;
            }
            DWORD need = 0;
            if (get_ti) get_ti(tok, 1 /* TokenUser */, nullptr, 0, &need);
            void *tbuf = need >= sizeof(void *) ? malloc(need) : nullptr;
            void *tsid = nullptr;
            if (tbuf && get_ti && get_ti(tok, 1 /* TokenUser */, tbuf, need, &need))
                tsid = *(void **)tbuf;
            if (close_h) close_h(tok);
            DWORD slen = tsid ? len_sid(tsid) : 0;
            void *dup = (slen >= 8 && copy_sid) ? malloc(slen) : nullptr;
            if (!dup || !copy_sid(slen, dup, tsid)) { free(dup); free(tbuf); ok = false; break; }
            free(tbuf);
            cur.sid = dup;
            cur.owned_malloc = 1;
        } else {
            BYTE nsub = sp.sid.user_id ? 2 : 1;
            if (!alloc_sid(sp.sid.auth, nsub, sp.sid.group_id, sp.sid.user_id, 0, 0, 0, 0, 0, 0, &cur.sid)) { ok = false; break; }
        }
        items[nitems++] = cur;
        DWORD ace_sz = 8 + len_sid(cur.sid); /* ACE_HEADER + ACCESS_MASK + SID */
        acl_sz += ace_sz * (sp.inherit ? 2u : 1u);
        if (acl_sz > 0xFFFFu) { ok = false; break; }
    }
    const size_t sd_sz = sizeof(void *) * 5; /* sizeof(SECURITY_DESCRIPTOR) = 40 (x64) / 20 (x86) */
    void *buf = ok ? tt_LocalAlloc(0x0040 /* LPTR */, sd_sz + acl_sz) : nullptr;
    if (buf) {
        void *acl = (BYTE *)buf + sd_sz;
        ok = init_sd(buf, 1 /* SECURITY_DESCRIPTOR_REVISION */) && init_acl(acl, acl_sz, 2 /* ACL_REVISION */);
        DWORD aces = 0;
        for (size_t i = 0; ok && i < nitems; i++) {
            const SHELL_USER_PERMISSION_ &sp = items[i].sp;
            auto add = (sp.access_type == 1 /* ACCESS_DENIED_ACE_TYPE */) ? add_deny : add_allow;
            ok = add(acl, 2, 0, sp.access_mask, items[i].sid) != 0;
            aces++;
            if (ok && sp.inherit) {
                /* Windows stores the caller's low byte as the AceFlags as is; AddAccess*AceEx refuses flags beyond 0x1F */
                void *ace = nullptr;
                ok = add(acl, 2, sp.inherit_mask & 0x1Fu, sp.inherit_access_mask, items[i].sid) && get_ace(acl, aces++, &ace);
                if (ok) ((BYTE *)ace)[1] = (BYTE)sp.inherit_mask;   /* ACE_HEADER.AceFlags */
            }
        }
        if (ok) ok = set_dacl(buf, TRUE, acl, FALSE) != 0;
        if (!ok) { tt_LocalFree(buf); buf = nullptr; }
    }
    for (size_t i = 0; i < nitems; i++) if (items[i].sid) { if (items[i].owned_malloc) free(items[i].sid); else free_sid(items[i].sid); }
    free(items);
    return buf;
}

/* -noname #35/#159/#480: Windows' shlwapi forwards them (GetStringType3ExW is GetStringTypeW's CT_CTYPE3 query) */
static WINAPI BOOL tt_GetStringType3ExW(const WCHAR *src, int count, WORD *types)
{
    auto fn = SHL_API("kernel32", GetStringTypeW, BOOL, DWORD, const WCHAR *, int, WORD *);
    return fn ? fn(4 /* CT_CTYPE3 */, src, count, types) : FALSE;
}
static WINAPI int tt_CompareStringAltW(DWORD lcid, DWORD flags, const WCHAR *s1, int n1, const WCHAR *s2, int n2)
{
    auto fn = SHL_API("kernel32", CompareStringW, int, DWORD, DWORD, const WCHAR *, int, const WCHAR *, int);
    return fn ? fn(lcid, flags, s1, n1, s2, n2) : 0;
}
static WINAPI BOOL tt_UrlCrackW(const WCHAR *url, DWORD len, DWORD flags, void *components)
{
    auto fn = SHL_API("wininet", InternetCrackUrlW, BOOL, const WCHAR *, DWORD, DWORD, void *);
    return fn ? fn(url, len, flags, components) : FALSE;
}

TT_EXPORTS("shlwapi", shlwapi_misc,
    TT_X(SHAllocShared), TT_X(SHLockShared), TT_X(SHUnlockShared), TT_X(SHFreeShared), TT_X(SHMapHandle), TT_X(SHInterlockedCompareExchange),
    TT_X(SHGlobalCounterCreate), TT_X(SHGlobalCounterCreateNamedA), TT_X(SHGlobalCounterCreateNamedW), TT_X(SHGlobalCounterGetValue),
    TT_X(SHGlobalCounterIncrement), TT_X(SHGlobalCounterDecrement), TT_X(SHCreateThread), TT_X(SHQueueUserWorkItem),
    TT_X(SHGetSystemWindowsDirectoryA), TT_X(SHGetSystemWindowsDirectoryW), TT_X(SHExpandEnvironmentStringsA), TT_X(SHExpandEnvironmentStringsW),
    TT_X(SHExpandEnvironmentStringsForUserA), TT_X(SHExpandEnvironmentStringsForUserW), TT_X(GetAcceptLanguagesA), TT_X(GetAcceptLanguagesW),
    TT_X(IsInternetESCEnabled), TT_X(FDSA_Initialize), TT_X(FDSA_Destroy), TT_X(FDSA_InsertItem), TT_X(FDSA_DeleteItem), TT_X(SHSetWindowBits),
    TT_X(SHCreateThreadRef), TT_X(SHGetThreadRef), TT_X(SHSetThreadRef), TT_X(SHReleaseThreadRef),
    { "_SHGetInstanceExplorer", (void *)tt_GetProcessReference },
    { "#13", (void *)tt_shlwapi_ord_stub2 }, TT_X(GetStringType3ExW), { "#35", (void *)tt_GetStringType3ExW },
    TT_X(CompareStringAltW), { "#159", (void *)tt_CompareStringAltW },
    { "#196", (void *)tt_shlwapi_ord_zero4 }, { "#200", (void *)tt_shlwapi_ord_stub6 },
    { "#201", (void *)tt_shlwapi_ord_stub7 }, { "#202", (void *)tt_shlwapi_ord_stub3 }, { "#207", (void *)tt_shlwapi_ord_stub },
    { "#226", (void *)tt_shlwapi_ord_stub }, { "#227", (void *)tt_shlwapi_ord_stub }, { "#228", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) },
    { "#229", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) }, { "#230", (void *)TT_TAKES(tt_shlwapi_ord_stub, 8) }, { "#231", (void *)tt_shlwapi_ord_zero8 },
    { "#232", (void *)TT_TAKES(tt_shlwapi_ord_stub, 9) }, { "#233", (void *)TT_TAKES(tt_shlwapi_ord_stub, 9) }, { "#234", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) },
    { "#235", (void *)TT_TAKES(tt_shlwapi_ord_stub, 7) }, { "#245", (void *)tt_shlwapi_ord_stub4 }, { "#246", (void *)tt_shlwapi_ord_stub },
    { "#247", (void *)tt_shlwapi_ord_stub1 }, { "#248", (void *)tt_shlwapi_ord_stub }, { "#249", (void *)tt_shlwapi_ord_stub3 },
    { "#251", (void *)tt_shlwapi_ord_stub }, { "#252", (void *)tt_shlwapi_ord_zero1 }, { "#253", (void *)tt_shlwapi_ord_stub },
    { "#254", (void *)tt_shlwapi_ord_stub }, { "#255", (void *)tt_shlwapi_ord_stub },
    { "#272", (void *)tt_shlwapi_ord_stub },
    { "#273", (void *)tt_shlwapi_ord_stub }, { "#274", (void *)tt_shlwapi_ord_stub }, { "#275", (void *)tt_shlwapi_ord_stub },
    { "#277", (void *)tt_shlwapi_ord_stub }, { "#288", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) },
    { "#290", (void *)tt_shlwapi_ord_stub },
    { "#293", (void *)tt_shlwapi_ord_stub }, { "#296", (void *)tt_shlwapi_ord_stub }, { "#297", (void *)tt_shlwapi_ord_stub },
    { "#316", (void *)TT_TAKES(tt_shlwapi_ord_stub, 5) }, { "#317", (void *)TT_TAKES(tt_shlwapi_ord_stub, 7) }, { "#348", (void *)TT_TAKES(tt_shlwapi_ord_stub, 5) },
    { "#349", (void *)TT_TAKES(tt_shlwapi_ord_stub, 5) }, { "#374", (void *)tt_shlwapi_ord_stub },
    { "#375", (void *)tt_shlwapi_ord_stub }, { "#381", (void *)TT_TAKES(tt_shlwapi_ord_stub, 2) }, { "#383", (void *)TT_TAKES(tt_shlwapi_ord_stub, 2) },
    { "#384", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) }, { "#385", (void *)tt_shlwapi_ord_stub }, { "#386", (void *)tt_shlwapi_ord_stub },
    { "#387", (void *)tt_shlwapi_ord_stub }, { "#395", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) }, { "#396", (void *)tt_shlwapi_ord_stub },
    { "#397", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) }, { "#398", (void *)tt_shlwapi_ord_stub }, { "#404", (void *)tt_IShellFolder_EnumObjects },
    { "#407", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) }, { "#408", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) }, { "#409", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) },
    { "#410", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) }, { "#411", (void *)tt_shlwapi_ord_stub }, { "#412", (void *)tt_shlwapi_ord_stub },
    { "#414", (void *)tt_shlwapi_ord_stub }, { "#415", (void *)tt_shlwapi_ord_stub }, { "#416", (void *)tt_shlwapi_ord_zero5 },
    { "#417", (void *)tt_shlwapi_ord_zero5 },
    { "#420", (void *)tt_shlwapi_ord_stub }, { "#421", (void *)tt_shlwapi_ord_stub }, { "#438", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) },
    { "#447", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) }, { "#449", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) }, { "#450", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) },
    { "#451", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) }, { "#452", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) }, { "#453", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) },
    { "#454", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) }, { "#465", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) }, { "#466", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) },
    { "#468", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) }, { "#469", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) }, { "#470", (void *)tt_shlwapi_ord_stub },
    { "#472", (void *)TT_TAKES(tt_shlwapi_ord_stub, 5) }, { "#473", (void *)tt_shlwapi_ord_stub }, { "#474", (void *)tt_shlwapi_ord_stub },
    { "#475", (void *)tt_GetShellSecurityDescriptor }, TT_X(UrlCrackW), { "#480", (void *)tt_UrlCrackW }, { "#482", (void *)tt_shlwapi_ord_stub },
    { "#483", (void *)tt_shlwapi_ord_stub }, { "#485", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) }, { "#486", (void *)TT_TAKES(tt_shlwapi_ord_stub, 5) },
    { "#488", (void *)tt_shlwapi_ord_stub }, { "#492", (void *)tt_shlwapi_ord_stub },
    { "#510", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) }, { "#511", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) },
    { "#533", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) },
    { "#536", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) }, { "#537", (void *)TT_TAKES(tt_shlwapi_ord_stub, 2) }, { "#539", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) },
    { "#540", (void *)TT_TAKES(tt_shlwapi_ord_stub, 5) }, { "#541", (void *)TT_TAKES(tt_shlwapi_ord_stub, 6) }, { "#544", (void *)TT_TAKES(tt_shlwapi_ord_stub, 5) },
    { "#545", (void *)TT_TAKES(tt_shlwapi_ord_stub, 6) }, { "#546", (void *)TT_TAKES(tt_shlwapi_ord_stub, 5) }, { "#547", (void *)tt_shlwapi_ord_stub },
    { "#548", (void *)TT_TAKES(tt_shlwapi_ord_stub, 2) }, { "#550", (void *)tt_shlwapi_ord_stub }, { "#551", (void *)tt_shlwapi_ord_stub },
    { "#552", (void *)tt_shlwapi_ord_stub }, { "#554", (void *)tt_shlwapi_ord_stub }, { "#555", (void *)tt_shlwapi_ord_stub },
    { "#556", (void *)tt_shlwapi_ord_stub }, { "#557", (void *)tt_shlwapi_ord_stub }, { "#558", (void *)tt_shlwapi_ord_stub },
    { "#559", (void *)tt_shlwapi_ord_stub }, { "#560", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) }, { "#561", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) },
    { "#562", (void *)tt_shlwapi_ord_stub }, { "#563", (void *)tt_shlwapi_ord_stub }, { "#564", (void *)tt_shlwapi_ord_stub },
    { "#565", (void *)tt_shlwapi_ord_stub }, { "#566", (void *)tt_shlwapi_ord_stub }, { "#571", (void *)TT_TAKES(tt_shlwapi_ord_stub, 7) },
    { "#572", (void *)TT_TAKES(tt_shlwapi_ord_stub, 2) }, { "#573", (void *)tt_shlwapi_ord_stub }, { "#574", (void *)tt_shlwapi_ord_stub },
    { "#575", (void *)TT_TAKES(tt_shlwapi_ord_stub, 6) }, { "#576", (void *)TT_TAKES(tt_shlwapi_ord_stub, 6) }, { "#577", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) },
    { "#578", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) }, { "#580", (void *)TT_TAKES(tt_shlwapi_ord_stub, 8) }, { "#581", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) },
    { "#582", (void *)TT_TAKES(tt_shlwapi_ord_stub, 12) }, { "#583", (void *)TT_TAKES(tt_shlwapi_ord_stub, 7) }, { "#598", (void *)tt_shlwapi_ord_stub },
    { "#599", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) }, { "#600", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) }, { "#601", (void *)tt_shlwapi_ord_stub },
    { "#602", (void *)tt_shlwapi_ord_stub }, { "#603", (void *)tt_shlwapi_ord_stub }, { "#604", (void *)tt_shlwapi_ord_stub },
    { "#605", (void *)tt_shlwapi_ord_stub }, { "#606", (void *)tt_shlwapi_ord_stub }, { "#611", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) },
    { "#613", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) }, { "#614", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) }, { "#616", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) },
    { "#617", (void *)TT_TAKES(tt_shlwapi_ord_stub, 2) }, { "#618", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) }, { "#619", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) },
    { "#621", (void *)TT_TAKES(tt_shlwapi_ord_stub, 5) }, { "#626", (void *)TT_TAKES(tt_shlwapi_ord_stub, 5) }, { "#627", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) },
    { "#628", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) }, { "#631", (void *)TT_TAKES(tt_shlwapi_ord_stub, 7) }, { "#632", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) },
    { "#633", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) }, { "#634", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) }, { "#635", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) },
    { "#636", (void *)TT_TAKES(tt_shlwapi_ord_stub, 4) }, { "#637", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) }, { "#638", (void *)TT_TAKES(tt_shlwapi_ord_stub, 2) },
    { "#639", (void *)TT_TAKES(tt_shlwapi_ord_stub, 7) }, { "#640", (void *)TT_TAKES(tt_shlwapi_ord_stub, 8) }, { "#641", (void *)TT_TAKES(tt_shlwapi_ord_stub, 1) },
    { "#642", (void *)tt_shlwapi_ord_stub }, { "#643", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) }, { "#644", (void *)TT_TAKES(tt_shlwapi_ord_stub, 2) },
    { "#645", (void *)TT_TAKES(tt_shlwapi_ord_stub, 2) }, { "#646", (void *)TT_TAKES(tt_shlwapi_ord_stub, 7) }, { "#647", (void *)TT_TAKES(tt_shlwapi_ord_stub, 7) },
    { "#648", (void *)TT_TAKES(tt_shlwapi_ord_stub, 3) })
#if TT_64
TT_EXPORTS("shlwapi", shlwapi_ord64,
    { "#500", (void *)tt_shlwapi_ord_stub }, { "#501", (void *)tt_shlwapi_ord_stub }, { "#502", (void *)tt_shlwapi_ord_stub },
    { "#503", (void *)tt_shlwapi_ord_stub }, { "#504", (void *)tt_shlwapi_ord_stub })
#endif
TT_EXPORTS("shcore", shcore_refs, TT_X(GetProcessReference), TT_X(SetProcessReference),
    { "#130", (void *)tt_SHGlobalCounterGetValue }, { "#131", (void *)tt_SHGlobalCounterIncrement },
    { "#132", (void *)tt_SHGlobalCounterDecrement }, { "#162", (void *)tt_SHQueueUserWorkItem },
    { "#181", (void *)tt_SHMapHandle }, { "#182", (void *)tt_SHAllocShared },
    { "#184", (void *)tt_SHLockShared }, { "#186", (void *)tt_SHUnlockShared },
    { "#187", (void *)tt_SHFreeShared })
TT_EXPORTS("shell32", shell32_refs, { "SHGetInstanceExplorer", (void *)tt_GetProcessReference }, { "SHSetInstanceExplorer", (void *)tt_SetProcessReference })
