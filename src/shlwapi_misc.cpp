/*
 * shlwapi system helpers: shared memory between processes (SHAllocShared & co.), global counters,
 * SHInterlockedCompareExchange, SHCreateThread, SHQueueUserWorkItem, the Windows directory and
 * environment expansion wrappers, GetAcceptLanguages and IsInternetESCEnabled.
 */
#include "shlwapi_int.h"
#include <new>
#include <unordered_set>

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
IUnknown *process_ref;
constexpr DWORD CTF_INSIST_ = 0x1, CTF_THREAD_REF_ = 0x2, CTF_PROCESS_REF_ = 0x4, CTF_COINIT_ = 0x8;

HRESULT get_thread_ref(IUnknown **out)
{
    *out = thread_ref;
    if (!*out) return E_NOINTERFACE;
    (*out)->AddRef();
    return S_OK;
}
HRESULT get_process_ref(IUnknown **out)
{
    *out = __atomic_load_n(&process_ref, __ATOMIC_ACQUIRE);
    if (!*out) return E_FAIL;
    (*out)->AddRef();
    return S_OK;
}

struct ThreadStart { DWORD (WINAPI *proc)(void *); DWORD (WINAPI *sync)(void *); void *data; HANDLE ready; DWORD flags; IUnknown *tref, *pref; };
DWORD WINAPI thread_main(void *p)
{
    ThreadStart t = *(ThreadStart *)p;
    /* CTF_COINIT: an STA (MTA when that fails) for the callback and the procedure, left afterwards */
    HRESULT co = E_FAIL;
    if (t.flags & CTF_COINIT_) {
        auto coinit = SHL_API("ole32", CoInitializeEx, HRESULT, void *, DWORD);
        co = coinit(nullptr, 2 /* COINIT_APARTMENTTHREADED */ | 4 /* COINIT_DISABLE_OLE1DDE */);
        if (co < 0) co = coinit(nullptr, 4 /* COINIT_MULTITHREADED | COINIT_DISABLE_OLE1DDE */);
    }
    if (t.sync) t.sync(t.data);
    K32(SetEvent, BOOL, HANDLE)(t.ready);   /* p is gone after this */
    DWORD r = t.proc ? t.proc(t.data) : 0;
    /* the references are held for the duration of the procedure */
    if (t.tref) t.tref->Release();
    if (t.pref) t.pref->Release();
    if (co >= 0) SHL_API("ole32", CoUninitialize, void, void)();
    return r;
}
} // namespace

/* SHAllocShared: a block of memory (optionally initialised) another process can map with SHLockShared */
static WINAPI HANDLE tt_SHAllocShared(const void *data, DWORD size, DWORD pid)
{
    if (size > (256u << 20)) return nullptr;
    if (data && size && !tt_mem_readable(data, size)) return nullptr;
    HANDLE m = K32(CreateFileMappingW, HANDLE, HANDLE, void *, DWORD, DWORD, DWORD, const WCHAR *)(
        INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE_, 0, size + (DWORD)sizeof(SharedHeader), nullptr);
    if (!m) return nullptr;
    SharedHeader *h = (SharedHeader *)K32(MapViewOfFile, void *, HANDLE, DWORD, DWORD, DWORD, size_t)(m, FILE_MAP_ALL_ACCESS_, 0, 0, 0);
    if (!h) { K32(CloseHandle, BOOL, HANDLE)(m); return nullptr; }
    h->size = size;
    if (data && size) memcpy(h + 1, data, size);
    K32(UnmapViewOfFile, BOOL, const void *)(h);
    HANDLE r = map_handle(m, cur_pid(), pid, FILE_MAP_ALL_ACCESS_, DUPLICATE_SAME_ACCESS_);
    K32(CloseHandle, BOOL, HANDLE)(m);   /* bug: closed only through DUPLICATE_CLOSE_SOURCE, so a bad pid leaked it */
    return r;
}
static WINAPI void *tt_SHLockShared(HANDLE m, DWORD pid)
{
    if (!m) return nullptr;
    DWORD saved = tt_get_last_error();
    HANDLE local = map_handle(m, pid, cur_pid(), FILE_MAP_ALL_ACCESS_, DUPLICATE_SAME_ACCESS_);
    if (!local) {
        if (pid != cur_pid() && tt_get_last_error() == ERROR_INVALID_PARAMETER) tt_set_last_error(saved);
        return nullptr;
    }
    SharedHeader *h = (SharedHeader *)K32(MapViewOfFile, void *, HANDLE, DWORD, DWORD, DWORD, size_t)(local, FILE_MAP_ALL_ACCESS_, 0, 0, 0);
    K32(CloseHandle, BOOL, HANDLE)(local);
    if (!h) return nullptr;
    void *user_ptr = (void *)(h + 1);
    pthread_mutex_lock(&g_sh_views_lock);
    g_sh_locked_views.insert(user_ptr);
    pthread_mutex_unlock(&g_sh_views_lock);
    return user_ptr;
}
static WINAPI BOOL tt_SHUnlockShared(void *p)
{
    if (!p) return FALSE;
    pthread_mutex_lock(&g_sh_views_lock);
    bool tracked = g_sh_locked_views.erase(p) > 0;
    pthread_mutex_unlock(&g_sh_views_lock);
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
static WINAPI BOOL tt_FDSA_Initialize(DWORD block_size, DWORD inc, FDSA_info_ *info, void *mem, DWORD init_blocks)
{
    if (!info) return FALSE;
    info->num_items = 0;
    info->mem = mem;
    info->blocks_alloced = init_blocks;
    info->inc = (BYTE)(inc ? inc : 1);
    info->block_size = (BYTE)block_size;
    info->flags = 0;
    return TRUE;
}
static WINAPI BOOL tt_FDSA_Destroy(FDSA_info_ *info)
{
    if (!info || !(info->flags & 1)) return TRUE;
    SHL_API("kernel32", LocalFree, void *, void *)(info->mem);
    return FALSE;
}
static WINAPI DWORD tt_FDSA_InsertItem(FDSA_info_ *info, DWORD where, const void *block)
{
    if (!info || !block) return (DWORD)-1;
    if (where > info->num_items) where = info->num_items;
    size_t bs = info->block_size;
    if (info->num_items >= info->blocks_alloced) {
        DWORD blocks = info->blocks_alloced + info->inc;
        BYTE *mem = (BYTE *)tt_local_alloc(blocks * bs + 1, true);
        if (!mem) return (DWORD)-1;
        if (info->num_items) memcpy(mem, info->mem, info->num_items * bs);
        if (info->flags & 1) SHL_API("kernel32", LocalFree, void *, void *)(info->mem);
        info->mem = mem;
        info->blocks_alloced = blocks;
        info->flags |= 1;
    }
    BYTE *m = (BYTE *)info->mem;
    memmove(m + (where + 1) * bs, m + where * bs, (info->num_items - where) * bs);
    memcpy(m + where * bs, block, bs);
    info->num_items++;
    return where;
}
static WINAPI BOOL tt_FDSA_DeleteItem(FDSA_info_ *info, DWORD where)
{
    if (!info || where >= info->num_items) return FALSE;
    size_t bs = info->block_size;
    BYTE *m = (BYTE *)info->mem;
    memmove(m + where * bs, m + (where + 1) * bs, (info->num_items - where - 1) * bs);
    info->num_items--;
    return TRUE;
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
    if (name) n += name;
    HANDLE h = K32(CreateSemaphoreW, HANDLE, void *, LONG, LONG, const WCHAR *)(nullptr, (LONG)initial, 0x7FFFFFFF, name ? n.c_str() : nullptr);
    return h;
}
static WINAPI HANDLE tt_SHGlobalCounterCreateNamedA(const char *name, DWORD initial)
{
    wstr w = to_w(name);
    return tt_SHGlobalCounterCreateNamedW(name ? w.c_str() : nullptr, initial);
}
static WINAPI HANDLE tt_SHGlobalCounterCreate(const GUID *g)
{
    if (!g) return nullptr;
    char s[40];
    snprintf(s, sizeof s, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", (unsigned)g->d1, g->d2, g->d3, g->d4[0], g->d4[1],
             g->d4[2], g->d4[3], g->d4[4], g->d4[5], g->d4[6], g->d4[7]);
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
    ThreadStart t = { proc, sync, data, K32(CreateEventW, HANDLE, void *, BOOL, BOOL, const WCHAR *)(nullptr, TRUE, FALSE, nullptr), flags, nullptr, nullptr };
    if (flags & CTF_THREAD_REF_) get_thread_ref(&t.tref);
    if (flags & CTF_PROCESS_REF_) get_process_ref(&t.pref);
    HANDLE th = t.ready ? K32(CreateThread, HANDLE, void *, size_t, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)(nullptr, 0, thread_main, &t, 0, nullptr) : nullptr;
    if (th) {
        K32(WaitForSingleObject, DWORD, HANDLE, DWORD)(t.ready, 0xFFFFFFFF);
        K32(CloseHandle, BOOL, HANDLE)(th);
        K32(CloseHandle, BOOL, HANDLE)(t.ready);
        return TRUE;
    }
    if (t.ready) K32(CloseHandle, BOOL, HANDLE)(t.ready);
    /* no thread: the references are not needed (the synchronous fallback runs on the caller's thread) */
    if (t.tref) t.tref->Release();
    if (t.pref) t.pref->Release();
    if (!(flags & CTF_INSIST_) || !proc) return FALSE;
    if (sync) sync(data);
    proc(data);
    return TRUE;
}
/* thread references: an object whose reference count lives in the caller's LONG */
namespace {
struct ThreadRef final : IUnknown {
    LONG *count;
    explicit ThreadRef(LONG *c) : count(c) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown) { AddRef(); *out = this; return S_OK; }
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
static WINAPI HRESULT tt_SHCreateThreadRef(LONG *count, IUnknown **out)
{
    if (!count || !out) return E_INVALIDARG;
    *out = nullptr;
    ThreadRef *r = new (std::nothrow) ThreadRef(count);
    if (!r) return E_OUTOFMEMORY;
    *count = 1;
    *out = r;
    return S_OK;
}
/* SHGetThreadRef: the calling thread's reference, AddRef'd */
static WINAPI HRESULT tt_SHGetThreadRef(IUnknown **out)
{
    if (!out) return E_INVALIDARG;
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
    r->Release();
    return S_OK;
}
/* the process reference (shell32's SHSetInstanceExplorer/SHGetInstanceExplorer, shcore's
 * Set/GetProcessReference): stored without AddRef, handed out AddRef'd; E_FAIL when there is none */
static WINAPI void tt_SetProcessReference(IUnknown *obj) { __atomic_store_n(&process_ref, obj, __ATOMIC_RELEASE); }
static WINAPI HRESULT tt_GetProcessReference(IUnknown **out)
{
    if (!out) return E_INVALIDARG;
    return get_process_ref(out);
}
static WINAPI BOOL tt_SHQueueUserWorkItem(DWORD (WINAPI *proc)(void *), void *ctx, LONG prio, DWORD_PTR tag, DWORD_PTR *id, const char *module, DWORD flags)
{
    (void)prio; (void)tag; (void)module;
    if (id) *id = 0;
    /* TPS_EXECUTEIO 0x20 -> WT_EXECUTEINIOTHREAD 0x1, TPS_LONGEXECTIME 0x8 -> WT_EXECUTELONGFUNCTION 0x10 */
    ULONG wt = (flags & 0x20 ? 0x1u : 0) | (flags & 0x8 ? 0x10u : 0);
    return K32(QueueUserWorkItem, BOOL, DWORD (WINAPI *)(void *), void *, ULONG)(proc, ctx, wt);
}

static WINAPI UINT tt_SHGetSystemWindowsDirectoryW(WCHAR *buf, UINT n) { return K32(GetSystemWindowsDirectoryW, UINT, WCHAR *, UINT)(buf, n); }
static WINAPI UINT tt_SHGetSystemWindowsDirectoryA(char *buf, UINT n) { return K32(GetSystemWindowsDirectoryA, UINT, char *, UINT)(buf, n); }
static WINAPI DWORD tt_SHExpandEnvironmentStringsW(const WCHAR *s, WCHAR *d, DWORD n) { return K32(ExpandEnvironmentStringsW, DWORD, const WCHAR *, WCHAR *, DWORD)(s, d, n); }
static WINAPI DWORD tt_SHExpandEnvironmentStringsA(const char *s, char *d, DWORD n) { return K32(ExpandEnvironmentStringsA, DWORD, const char *, char *, DWORD)(s, d, n); }
/* ...ForUser: the calling user's environment (a token of another user is not supported: FALSE) */
static WINAPI DWORD tt_SHExpandEnvironmentStringsForUserW(HANDLE token, const WCHAR *s, WCHAR *d, DWORD n)
{
    if (token) { tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */); return 0; }
    return tt_SHExpandEnvironmentStringsW(s, d, n);
}
static WINAPI DWORD tt_SHExpandEnvironmentStringsForUserA(HANDLE token, const char *s, char *d, DWORD n)
{
    if (token) { tt_set_last_error(50); return 0; }
    return tt_SHExpandEnvironmentStringsA(s, d, n);
}

/* GetAcceptLanguages: Internet Explorer's AcceptLanguage setting, else the user's locale name
 * ('from_reg' says which). Windows 8 and later (Wine's ordinal.c): a NULL buffer asks for the
 * size (S_OK, the length with its NUL); a buffer too small for the registry value is
 * ERROR_MORE_DATA with the length untouched, too small for the locale name ERROR_CANNOT_COPY
 * with a length of 0. */
static HRESULT accept_languages(wstr &out, bool &from_reg)
{
    WCHAR v[256]; DWORD n = sizeof v - 2;
    from_reg = true;
    if (!SHL_API("advapi32", RegGetValueW, LONG, HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *)(
            (HANDLE)(ULONG_PTR)0x80000001, (const WCHAR *)u"Software\\Microsoft\\Internet Explorer\\International", (const WCHAR *)u"AcceptLanguage",
            2 /* RRF_RT_REG_SZ */, nullptr, v, &n)) { out = v; return S_OK; }
    from_reg = false;
    if (K32(GetLocaleInfoW, int, DWORD, DWORD, WCHAR *, int)(0x400, 0x5C /* LOCALE_SNAME */, v, 85) <= 1) return E_FAIL;
    out = v;
    return S_OK;
}
template <class C> static HRESULT put_accept_languages(const std::basic_string<C> &l, bool from_reg, C *buf, DWORD *len)
{
    if (!buf) { *len = (DWORD)l.size() + 1; return S_OK; }
    if (l.size() >= *len) {
        put(buf, l.c_str(), l.size(), *len);
        if (from_reg) return (HRESULT)0x800700EA;   /* HRESULT_FROM_WIN32(ERROR_MORE_DATA) */
        *len = 0;
        return (HRESULT)0x8007010A;                 /* HRESULT_FROM_WIN32(ERROR_CANNOT_COPY) */
    }
    put(buf, l.c_str(), l.size(), *len);
    *len = (DWORD)l.size();
    return S_OK;
}
static WINAPI HRESULT tt_GetAcceptLanguagesW(WCHAR *buf, DWORD *len)
{
    if (!len) return E_INVALIDARG;
    if (buf && *len > 0x7FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    wstr l; bool reg;
    if (accept_languages(l, reg)) return E_FAIL;
    if (buf && !*len) {
        if (reg) return E_INVALIDARG;
        tt_set_last_error(0x10A);
        return (HRESULT)0x8007010A;
    }
    HRESULT hr = put_accept_languages(l, reg, buf, len);
    if (hr == (HRESULT)0x8007010A) tt_set_last_error(0x10A);
    return hr;
}
static WINAPI HRESULT tt_GetAcceptLanguagesA(char *buf, DWORD *len)
{
    if (!len) return E_INVALIDARG;
    if (buf && *len > 0x7FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    wstr l; bool reg;
    if (accept_languages(l, reg)) return E_FAIL;
    if (buf && !*len) {
        if (reg) return E_INVALIDARG;
        tt_set_last_error(0x10A);
        return (HRESULT)0x8007010A;
    }
    HRESULT hr = put_accept_languages(to_a(l.c_str()), reg, buf, len);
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
static WINAPI HRESULT tt_shlwapi_ord_stub5(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) { return E_NOTIMPL; }
static WINAPI HRESULT tt_shlwapi_ord_stub6(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) { return E_NOTIMPL; }
static WINAPI HRESULT tt_shlwapi_ord_stub7(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) { return E_NOTIMPL; }
static WINAPI ULONG_PTR tt_shlwapi_ord_zero1(ULONG_PTR) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
static WINAPI ULONG_PTR tt_shlwapi_ord_zero4(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
static WINAPI ULONG_PTR tt_shlwapi_ord_zero5(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
static WINAPI ULONG_PTR tt_shlwapi_ord_zero7(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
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
    if (!psf || !tt_mem_readable(psf, sizeof(void *))) return E_INVALIDARG;
    void *const *vt = *(void *const *const *)psf;
    if (!vt || !tt_mem_readable(vt, 5 * sizeof(void *)) || !vt[4]) return E_INVALIDARG;
    return psf->EnumObjects(hwnd, flags, ppenum);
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
    if (!rgsup || count <= 0 || count > 4096 || !tt_mem_readable(rgsup, (size_t)count * sizeof(void *))) return nullptr;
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
    auto lalloc = SHL_API("kernel32", LocalAlloc, void *, UINT, size_t);
    auto lfree = SHL_API("kernel32", LocalFree, void *, void *);
    if (!alloc_sid || !free_sid || !len_sid || !init_acl || !add_allow || !add_deny || !init_sd || !set_dacl || !lalloc || !lfree)
        return nullptr;
    void **sids = (void **)calloc((size_t)count, sizeof(void *));
    BYTE *owned_malloc = (BYTE *)calloc((size_t)count, 1);
    if (!sids || !owned_malloc) { free(sids); free(owned_malloc); return nullptr; }
    DWORD acl_sz = 8; /* sizeof(ACL) */
    bool ok = true;
    for (int i = 0; i < count; i++) {
        const SHELL_USER_PERMISSION_ *p = rgsup[i];
        if (!p || !tt_mem_readable(p, sizeof(*p))) { ok = false; break; }
        bool zero_auth = true;
        for (int b = 0; b < 6; b++) if (p->sid.auth[b]) { zero_auth = false; break; }
        if (zero_auth && p->sid.group_id == 0 && p->sid.user_id == 0) {
            /* susCurrentUser: resolve the current thread/process token's TokenUser SID */
            HANDLE tok = nullptr;
            if ((!open_tt || !open_tt((HANDLE)(intptr_t)-2, 0x0008 /* TOKEN_QUERY */, TRUE, &tok)) &&
                (!open_pt || !open_pt((HANDLE)(intptr_t)-1, 0x0008 /* TOKEN_QUERY */, &tok))) {
                ok = false; break;
            }
            DWORD need = 0;
            if (get_ti) get_ti(tok, 1 /* TokenUser */, nullptr, 0, &need);
            void *tbuf = (need >= sizeof(void *) && need <= 65536) ? malloc(need) : nullptr;
            void *tsid = nullptr;
            if (tbuf && get_ti && get_ti(tok, 1 /* TokenUser */, tbuf, need, &need))
                tsid = *(void **)tbuf;
            if (close_h) close_h(tok);
            DWORD slen = tsid ? len_sid(tsid) : 0;
            void *dup = (slen >= 8 && copy_sid) ? malloc(slen) : nullptr;
            if (!dup || !copy_sid(slen, dup, tsid)) { free(dup); free(tbuf); ok = false; break; }
            free(tbuf);
            sids[i] = dup;
            owned_malloc[i] = 1;
        } else {
            BYTE nsub = p->sid.user_id ? 2 : 1;
            if (!alloc_sid(p->sid.auth, nsub, p->sid.group_id, p->sid.user_id, 0, 0, 0, 0, 0, 0, &sids[i])) { ok = false; break; }
        }
        DWORD ace_sz = 8 + len_sid(sids[i]); /* ACE_HEADER + ACCESS_MASK + SID */
        acl_sz += ace_sz * (p->inherit ? 2u : 1u);
        if (acl_sz > 0xFFFFu) { ok = false; break; }
    }
    const size_t sd_sz = sizeof(void *) * 5; /* sizeof(SECURITY_DESCRIPTOR) = 40 (x64) / 20 (x86) */
    void *buf = ok ? lalloc(0x0040 /* LPTR */, sd_sz + acl_sz) : nullptr;
    if (buf) {
        void *acl = (BYTE *)buf + sd_sz;
        ok = init_sd(buf, 1 /* SECURITY_DESCRIPTOR_REVISION */) && init_acl(acl, acl_sz, 2 /* ACL_REVISION */);
        for (int i = 0; ok && i < count; i++) {
            const SHELL_USER_PERMISSION_ *p = rgsup[i];
            auto add = (p->access_type == 1 /* ACCESS_DENIED_ACE_TYPE */) ? add_deny : add_allow;
            ok = add(acl, 2, 0, p->access_mask, sids[i]) != 0;
            if (ok && p->inherit)
                ok = add(acl, 2, p->inherit_mask & 0xFFu, p->inherit_access_mask, sids[i]) != 0;
        }
        if (ok) ok = set_dacl(buf, TRUE, acl, FALSE) != 0;
        if (!ok) { lfree(buf); buf = nullptr; }
    }
    for (int i = 0; i < count; i++) if (sids[i]) { if (owned_malloc[i]) free(sids[i]); else free_sid(sids[i]); }
    free(owned_malloc);
    free(sids);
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
    TT_X(CompareStringAltW), { "#159", (void *)tt_CompareStringAltW }, { "#186", (void *)tt_shlwapi_ord_zero5 }, { "#190", (void *)tt_shlwapi_ord_stub5 },
    { "#195", (void *)tt_shlwapi_ord_stub2 }, { "#196", (void *)tt_shlwapi_ord_zero4 }, { "#200", (void *)tt_shlwapi_ord_stub6 },
    { "#201", (void *)tt_shlwapi_ord_stub7 }, { "#202", (void *)tt_shlwapi_ord_stub3 }, { "#207", (void *)tt_shlwapi_ord_stub },
    { "#226", (void *)tt_shlwapi_ord_stub }, { "#227", (void *)tt_shlwapi_ord_stub }, { "#228", (void *)tt_shlwapi_ord_stub },
    { "#229", (void *)tt_shlwapi_ord_stub }, { "#230", (void *)tt_shlwapi_ord_stub }, { "#231", (void *)tt_shlwapi_ord_zero8 },
    { "#232", (void *)tt_shlwapi_ord_stub }, { "#233", (void *)tt_shlwapi_ord_stub }, { "#234", (void *)tt_shlwapi_ord_stub },
    { "#235", (void *)tt_shlwapi_ord_stub }, { "#245", (void *)tt_shlwapi_ord_stub4 }, { "#246", (void *)tt_shlwapi_ord_stub },
    { "#247", (void *)tt_shlwapi_ord_stub1 }, { "#248", (void *)tt_shlwapi_ord_stub }, { "#249", (void *)tt_shlwapi_ord_stub3 },
    { "#251", (void *)tt_shlwapi_ord_stub }, { "#252", (void *)tt_shlwapi_ord_zero1 }, { "#253", (void *)tt_shlwapi_ord_stub },
    { "#254", (void *)tt_shlwapi_ord_stub }, { "#255", (void *)tt_shlwapi_ord_stub }, { "#258", (void *)tt_shlwapi_ord_stub },
    { "#259", (void *)tt_shlwapi_ord_stub }, { "#261", (void *)tt_shlwapi_ord_stub }, { "#262", (void *)tt_shlwapi_ord_stub },
    { "#264", (void *)tt_shlwapi_ord_stub }, { "#265", (void *)tt_shlwapi_ord_stub }, { "#272", (void *)tt_shlwapi_ord_stub },
    { "#273", (void *)tt_shlwapi_ord_stub }, { "#274", (void *)tt_shlwapi_ord_stub }, { "#275", (void *)tt_shlwapi_ord_stub },
    { "#277", (void *)tt_shlwapi_ord_stub }, { "#279", (void *)tt_shlwapi_ord_stub3 }, { "#288", (void *)tt_shlwapi_ord_stub },
    { "#290", (void *)tt_shlwapi_ord_stub }, { "#291", (void *)tt_shlwapi_ord_zero7 }, { "#292", (void *)tt_shlwapi_ord_zero7 },
    { "#293", (void *)tt_shlwapi_ord_stub }, { "#296", (void *)tt_shlwapi_ord_stub }, { "#297", (void *)tt_shlwapi_ord_stub },
    { "#316", (void *)tt_shlwapi_ord_stub }, { "#317", (void *)tt_shlwapi_ord_stub }, { "#348", (void *)tt_shlwapi_ord_stub },
    { "#349", (void *)tt_shlwapi_ord_stub }, { "#363", (void *)tt_shlwapi_ord_stub4 }, { "#374", (void *)tt_shlwapi_ord_stub },
    { "#375", (void *)tt_shlwapi_ord_stub }, { "#381", (void *)tt_shlwapi_ord_stub }, { "#383", (void *)tt_shlwapi_ord_stub },
    { "#384", (void *)tt_shlwapi_ord_stub }, { "#385", (void *)tt_shlwapi_ord_stub }, { "#386", (void *)tt_shlwapi_ord_stub },
    { "#387", (void *)tt_shlwapi_ord_stub }, { "#395", (void *)tt_shlwapi_ord_stub }, { "#396", (void *)tt_shlwapi_ord_stub },
    { "#397", (void *)tt_shlwapi_ord_stub }, { "#398", (void *)tt_shlwapi_ord_stub }, { "#404", (void *)tt_IShellFolder_EnumObjects },
    { "#407", (void *)tt_shlwapi_ord_stub }, { "#408", (void *)tt_shlwapi_ord_stub }, { "#409", (void *)tt_shlwapi_ord_stub },
    { "#410", (void *)tt_shlwapi_ord_stub }, { "#411", (void *)tt_shlwapi_ord_stub }, { "#412", (void *)tt_shlwapi_ord_stub },
    { "#414", (void *)tt_shlwapi_ord_stub }, { "#415", (void *)tt_shlwapi_ord_stub }, { "#416", (void *)tt_shlwapi_ord_zero5 },
    { "#417", (void *)tt_shlwapi_ord_zero5 },
    { "#420", (void *)tt_shlwapi_ord_stub }, { "#421", (void *)tt_shlwapi_ord_stub }, { "#438", (void *)tt_shlwapi_ord_stub },
    { "#447", (void *)tt_shlwapi_ord_stub }, { "#449", (void *)tt_shlwapi_ord_stub }, { "#450", (void *)tt_shlwapi_ord_stub },
    { "#451", (void *)tt_shlwapi_ord_stub }, { "#452", (void *)tt_shlwapi_ord_stub }, { "#453", (void *)tt_shlwapi_ord_stub },
    { "#454", (void *)tt_shlwapi_ord_stub }, { "#465", (void *)tt_shlwapi_ord_stub }, { "#466", (void *)tt_shlwapi_ord_stub },
    { "#468", (void *)tt_shlwapi_ord_stub }, { "#469", (void *)tt_shlwapi_ord_stub }, { "#470", (void *)tt_shlwapi_ord_stub },
    { "#472", (void *)tt_shlwapi_ord_stub }, { "#473", (void *)tt_shlwapi_ord_stub }, { "#474", (void *)tt_shlwapi_ord_stub },
    { "#475", (void *)tt_GetShellSecurityDescriptor }, TT_X(UrlCrackW), { "#480", (void *)tt_UrlCrackW }, { "#482", (void *)tt_shlwapi_ord_stub },
    { "#483", (void *)tt_shlwapi_ord_stub }, { "#485", (void *)tt_shlwapi_ord_stub }, { "#486", (void *)tt_shlwapi_ord_stub },
    { "#488", (void *)tt_shlwapi_ord_stub }, { "#492", (void *)tt_shlwapi_ord_stub }, { "#493", (void *)tt_shlwapi_ord_stub },
    { "#494", (void *)tt_shlwapi_ord_stub }, { "#495", (void *)tt_shlwapi_ord_stub }, { "#497", (void *)tt_shlwapi_ord_stub },
    { "#498", (void *)tt_shlwapi_ord_stub }, { "#499", (void *)tt_shlwapi_ord_stub }, { "#505", (void *)tt_shlwapi_ord_stub },
    { "#506", (void *)tt_shlwapi_ord_stub }, { "#507", (void *)tt_shlwapi_ord_stub }, { "#508", (void *)tt_shlwapi_ord_stub },
    { "#510", (void *)tt_shlwapi_ord_stub }, { "#511", (void *)tt_shlwapi_ord_stub }, { "#520", (void *)tt_shlwapi_ord_stub },
    { "#521", (void *)tt_shlwapi_ord_stub }, { "#522", (void *)tt_shlwapi_ord_stub }, { "#523", (void *)tt_shlwapi_ord_stub },
    { "#524", (void *)tt_shlwapi_ord_stub }, { "#525", (void *)tt_shlwapi_ord_stub }, { "#526", (void *)tt_shlwapi_ord_stub },
    { "#527", (void *)tt_shlwapi_ord_stub }, { "#528", (void *)tt_shlwapi_ord_stub }, { "#529", (void *)tt_shlwapi_ord_stub },
    { "#530", (void *)tt_shlwapi_ord_stub }, { "#531", (void *)tt_shlwapi_ord_stub }, { "#532", (void *)tt_shlwapi_ord_stub },
    { "#533", (void *)tt_shlwapi_ord_stub }, { "#534", (void *)tt_shlwapi_ord_stub }, { "#535", (void *)tt_shlwapi_ord_stub },
    { "#536", (void *)tt_shlwapi_ord_stub }, { "#537", (void *)tt_shlwapi_ord_stub }, { "#539", (void *)tt_shlwapi_ord_stub },
    { "#540", (void *)tt_shlwapi_ord_stub }, { "#541", (void *)tt_shlwapi_ord_stub }, { "#544", (void *)tt_shlwapi_ord_stub },
    { "#545", (void *)tt_shlwapi_ord_stub }, { "#546", (void *)tt_shlwapi_ord_stub }, { "#547", (void *)tt_shlwapi_ord_stub },
    { "#548", (void *)tt_shlwapi_ord_stub }, { "#550", (void *)tt_shlwapi_ord_stub }, { "#551", (void *)tt_shlwapi_ord_stub },
    { "#552", (void *)tt_shlwapi_ord_stub }, { "#554", (void *)tt_shlwapi_ord_stub }, { "#555", (void *)tt_shlwapi_ord_stub },
    { "#556", (void *)tt_shlwapi_ord_stub }, { "#557", (void *)tt_shlwapi_ord_stub }, { "#558", (void *)tt_shlwapi_ord_stub },
    { "#559", (void *)tt_shlwapi_ord_stub }, { "#560", (void *)tt_shlwapi_ord_stub }, { "#561", (void *)tt_shlwapi_ord_stub },
    { "#562", (void *)tt_shlwapi_ord_stub }, { "#563", (void *)tt_shlwapi_ord_stub }, { "#564", (void *)tt_shlwapi_ord_stub },
    { "#565", (void *)tt_shlwapi_ord_stub }, { "#566", (void *)tt_shlwapi_ord_stub }, { "#571", (void *)tt_shlwapi_ord_stub },
    { "#572", (void *)tt_shlwapi_ord_stub }, { "#573", (void *)tt_shlwapi_ord_stub }, { "#574", (void *)tt_shlwapi_ord_stub },
    { "#575", (void *)tt_shlwapi_ord_stub }, { "#576", (void *)tt_shlwapi_ord_stub }, { "#577", (void *)tt_shlwapi_ord_stub },
    { "#578", (void *)tt_shlwapi_ord_stub }, { "#580", (void *)tt_shlwapi_ord_stub }, { "#581", (void *)tt_shlwapi_ord_stub },
    { "#582", (void *)tt_shlwapi_ord_stub }, { "#583", (void *)tt_shlwapi_ord_stub }, { "#598", (void *)tt_shlwapi_ord_stub },
    { "#599", (void *)tt_shlwapi_ord_stub }, { "#600", (void *)tt_shlwapi_ord_stub }, { "#601", (void *)tt_shlwapi_ord_stub },
    { "#602", (void *)tt_shlwapi_ord_stub }, { "#603", (void *)tt_shlwapi_ord_stub }, { "#604", (void *)tt_shlwapi_ord_stub },
    { "#605", (void *)tt_shlwapi_ord_stub }, { "#606", (void *)tt_shlwapi_ord_stub }, { "#611", (void *)tt_shlwapi_ord_stub },
    { "#613", (void *)tt_shlwapi_ord_stub }, { "#614", (void *)tt_shlwapi_ord_stub }, { "#616", (void *)tt_shlwapi_ord_stub },
    { "#617", (void *)tt_shlwapi_ord_stub }, { "#618", (void *)tt_shlwapi_ord_stub }, { "#619", (void *)tt_shlwapi_ord_stub },
    { "#621", (void *)tt_shlwapi_ord_stub }, { "#626", (void *)tt_shlwapi_ord_stub }, { "#627", (void *)tt_shlwapi_ord_stub },
    { "#628", (void *)tt_shlwapi_ord_stub }, { "#631", (void *)tt_shlwapi_ord_stub }, { "#632", (void *)tt_shlwapi_ord_stub },
    { "#633", (void *)tt_shlwapi_ord_stub }, { "#634", (void *)tt_shlwapi_ord_stub }, { "#635", (void *)tt_shlwapi_ord_stub },
    { "#636", (void *)tt_shlwapi_ord_stub }, { "#637", (void *)tt_shlwapi_ord_stub }, { "#638", (void *)tt_shlwapi_ord_stub },
    { "#639", (void *)tt_shlwapi_ord_stub }, { "#640", (void *)tt_shlwapi_ord_stub }, { "#641", (void *)tt_shlwapi_ord_stub },
    { "#642", (void *)tt_shlwapi_ord_stub }, { "#643", (void *)tt_shlwapi_ord_stub }, { "#644", (void *)tt_shlwapi_ord_stub },
    { "#645", (void *)tt_shlwapi_ord_stub }, { "#646", (void *)tt_shlwapi_ord_stub }, { "#647", (void *)tt_shlwapi_ord_stub },
    { "#648", (void *)tt_shlwapi_ord_stub })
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
