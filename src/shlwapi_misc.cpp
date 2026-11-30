/*
 * shlwapi system helpers: shared memory between processes (SHAllocShared & co.), global counters,
 * SHInterlockedCompareExchange, SHCreateThread, SHQueueUserWorkItem, the Windows directory and
 * environment expansion wrappers, GetAcceptLanguages and IsInternetESCEnabled.
 */
#include "shlwapi_int.h"

using namespace shl;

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
        K32(DuplicateHandle, BOOL, HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD)(src, h, dst, &out, access, FALSE, options);
    if (src && src != cur_process()) K32(CloseHandle, BOOL, HANDLE)(src);
    if (dst && dst != cur_process()) K32(CloseHandle, BOOL, HANDLE)(dst);
    return out;
}
/* shared blocks start with their size */
struct SharedHeader { DWORD size; DWORD pad; };

struct ThreadStart { DWORD (WINAPI *proc)(void *); DWORD (WINAPI *sync)(void *); void *data; HANDLE ready; };
DWORD WINAPI thread_main(void *p)
{
    ThreadStart t = *(ThreadStart *)p;
    if (t.sync) t.sync(t.data);
    K32(SetEvent, BOOL, HANDLE)(t.ready);   /* p is gone after this */
    return t.proc ? t.proc(t.data) : 0;
}
} // namespace

/* SHAllocShared: a block of memory (optionally initialised) another process can map with SHLockShared */
static WINAPI HANDLE tt_SHAllocShared(const void *data, DWORD size, DWORD pid)
{
    if (size > 0xFFFFFFFFu - sizeof(SharedHeader)) return nullptr;
    HANDLE m = K32(CreateFileMappingW, HANDLE, HANDLE, void *, DWORD, DWORD, DWORD, const WCHAR *)(
        INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE_, 0, size + (DWORD)sizeof(SharedHeader), nullptr);
    if (!m) return nullptr;
    SharedHeader *h = (SharedHeader *)K32(MapViewOfFile, void *, HANDLE, DWORD, DWORD, DWORD, size_t)(m, FILE_MAP_ALL_ACCESS_, 0, 0, 0);
    if (!h) { K32(CloseHandle, BOOL, HANDLE)(m); return nullptr; }
    h->size = size;
    if (data) memcpy(h + 1, data, size);
    K32(UnmapViewOfFile, BOOL, const void *)(h);
    HANDLE r = map_handle(m, cur_pid(), pid, FILE_MAP_ALL_ACCESS_, DUPLICATE_SAME_ACCESS_);
    K32(CloseHandle, BOOL, HANDLE)(m);   /* bug: closed only through DUPLICATE_CLOSE_SOURCE, so a bad pid leaked it */
    return r;
}
static WINAPI void *tt_SHLockShared(HANDLE m, DWORD pid)
{
    if (!m) return nullptr;
    HANDLE local = map_handle(m, pid, cur_pid(), FILE_MAP_ALL_ACCESS_, DUPLICATE_SAME_ACCESS_);
    if (!local) return nullptr;
    SharedHeader *h = (SharedHeader *)K32(MapViewOfFile, void *, HANDLE, DWORD, DWORD, DWORD, size_t)(local, FILE_MAP_ALL_ACCESS_, 0, 0, 0);
    K32(CloseHandle, BOOL, HANDLE)(local);
    return h ? (void *)(h + 1) : nullptr;
}
static WINAPI BOOL tt_SHUnlockShared(void *p)
{
    if (!p) return FALSE;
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

/* SHCreateThread: the optional sync callback runs on the new thread before this returns; with
 * CTF_INSIST (1) the procedure runs synchronously when no thread can be created */
static WINAPI BOOL tt_SHCreateThread(DWORD (WINAPI *proc)(void *), void *data, DWORD flags, DWORD (WINAPI *sync)(void *))
{
    ThreadStart t = { proc, sync, data, K32(CreateEventW, HANDLE, void *, BOOL, BOOL, const WCHAR *)(nullptr, TRUE, FALSE, nullptr) };
    HANDLE th = t.ready ? K32(CreateThread, HANDLE, void *, size_t, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)(nullptr, 0, thread_main, &t, 0, nullptr) : nullptr;
    if (th) {
        K32(WaitForSingleObject, DWORD, HANDLE, DWORD)(t.ready, 0xFFFFFFFF);
        K32(CloseHandle, BOOL, HANDLE)(th);
        K32(CloseHandle, BOOL, HANDLE)(t.ready);
        return TRUE;
    }
    if (t.ready) K32(CloseHandle, BOOL, HANDLE)(t.ready);
    if (!(flags & 1 /* CTF_INSIST */) || !proc) return FALSE;
    if (sync) sync(data);
    proc(data);
    return TRUE;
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

/* GetAcceptLanguages: Internet Explorer's AcceptLanguage setting, else the user's locale name */
static HRESULT accept_languages(wstr &out)
{
    WCHAR v[256]; DWORD n = sizeof v - 2;
    if (!SHL_API("advapi32", RegGetValueW, LONG, HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *)(
            (HANDLE)(ULONG_PTR)0x80000001, (const WCHAR *)u"Software\\Microsoft\\Internet Explorer\\International", (const WCHAR *)u"AcceptLanguage",
            2 /* RRF_RT_REG_SZ */, nullptr, v, &n)) { out = v; return S_OK; }
    if (K32(GetLocaleInfoW, int, DWORD, DWORD, WCHAR *, int)(0x400, 0x5C /* LOCALE_SNAME */, v, 85) <= 1) return E_FAIL;
    out = v;
    return S_OK;
}
static WINAPI HRESULT tt_GetAcceptLanguagesW(WCHAR *buf, DWORD *len)
{
    if (!len) return E_INVALIDARG;
    if (!buf || !*len) { *len = 0; return E_INVALIDARG; }
    wstr l;
    if (accept_languages(l)) return E_FAIL;
    put(buf, l.c_str(), l.size(), *len);
    if (l.size() >= *len) return (HRESULT)0x800700EA;   /* HRESULT_FROM_WIN32(ERROR_MORE_DATA) */
    *len = (DWORD)l.size();
    return S_OK;
}
static WINAPI HRESULT tt_GetAcceptLanguagesA(char *buf, DWORD *len)
{
    if (!len) return E_INVALIDARG;
    if (!buf || !*len) { *len = 0; return E_INVALIDARG; }
    wstr l;
    if (accept_languages(l)) return E_FAIL;
    std::string a = to_a(l.c_str());
    put(buf, a.c_str(), a.size(), *len);
    if (a.size() >= *len) return (HRESULT)0x800700EA;
    *len = (DWORD)a.size();
    return S_OK;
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

TT_EXPORTS("shlwapi", shlwapi_misc,
    TT_X(SHAllocShared), TT_X(SHLockShared), TT_X(SHUnlockShared), TT_X(SHFreeShared), TT_X(SHMapHandle), TT_X(SHInterlockedCompareExchange),
    TT_X(SHGlobalCounterCreate), TT_X(SHGlobalCounterCreateNamedA), TT_X(SHGlobalCounterCreateNamedW), TT_X(SHGlobalCounterGetValue),
    TT_X(SHGlobalCounterIncrement), TT_X(SHGlobalCounterDecrement), TT_X(SHCreateThread), TT_X(SHQueueUserWorkItem),
    TT_X(SHGetSystemWindowsDirectoryA), TT_X(SHGetSystemWindowsDirectoryW), TT_X(SHExpandEnvironmentStringsA), TT_X(SHExpandEnvironmentStringsW),
    TT_X(SHExpandEnvironmentStringsForUserA), TT_X(SHExpandEnvironmentStringsForUserW), TT_X(GetAcceptLanguagesA), TT_X(GetAcceptLanguagesW),
    TT_X(IsInternetESCEnabled), TT_X(FDSA_Initialize), TT_X(FDSA_Destroy), TT_X(FDSA_InsertItem), TT_X(FDSA_DeleteItem), TT_X(SHSetWindowBits))
