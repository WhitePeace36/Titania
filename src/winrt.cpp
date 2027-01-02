/*
 * Windows Runtime activation for builtin runtime classes (include/winrt.h): RoGetActivationFactory and
 * RoActivateInstance find the class by name in a registry filled by TT_WINRT_CLASS. Unknown classes
 * fail with REGDB_E_CLASSNOTREG, as on a Windows without them.
 */
#include "winrt.h"
#include "com_mta_retire.h"
#include "orpc.h"
#include "sxs_com.h"
#include "util/box_vec.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/oleaut_decl.h"
#include "util/reg_internal.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <atomic>
#include <memory>
#include <string>
#include <vector>
#include <new>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
extern "C" void tt_com_safe_release(void *);
bool tt_trace_budget(unsigned *n, const char *what);   /* process.cpp */

namespace {
tt_winrt_class *classes;
#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
#define REGDB_E_CLASSNOTREG_ ((HRESULT)0x80040154)
}
#define FAILED_(hr) ((HRESULT)(hr) < 0)
#define SUCCEEDED_(hr) ((HRESULT)(hr) >= 0)
typedef WCHAR *BSTR_;
namespace {
}

void tt_winrt_register(tt_winrt_class *c) { c->next = classes; classes = c; }

struct tt_hstr_hdr_ {
    uint32_t flags;
    uint32_t len;
    uint32_t reserved[2];
    const WCHAR *buf;
};
static_assert(offsetof(tt_hstr_hdr_, buf) == 16 && sizeof(tt_hstr_hdr_) == (TT_64 ? 24 : 20), "HSTRING header layout");

__attribute__((always_inline)) static inline bool winrt_poke_u64(void *dst, uint64_t v) noexcept
{
    uintptr_t a = reinterpret_cast<uintptr_t>(dst);
    return a != 0u && a + sizeof(v) - 1u >= a && tt_probe_poke_u64(dst, v);
}

HRESULT WINAPI tt_hstring_create(const char16_t *s, HSTRING *out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    size_t n = 0;
    while (s[n]) n++;
    return ((HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *))TT_CACHED_FN("combase", "WindowsCreateString"))((const WCHAR *)s, (uint32_t)n, out);
}
static const WCHAR *WINAPI __attribute__((noinline, noipa, no_stack_protector)) hstring_buffer_nonnull(HSTRING h, uint32_t *len)
{
    static const WCHAR empty_w[1] = { 0 };
    tt_hstr_hdr_ hdr;
    if (!tt_mem_readable(h, sizeof hdr) || !tt_probe_peek_copy(&hdr, h, sizeof hdr)) {
        if (len) *len = 0;
        return nullptr;
    }
    if (hdr.len == 0) {
        if (len) *len = 0;
        return empty_w;
    }
    if (hdr.len > 0x7FFFFFF0u / sizeof(WCHAR) || !hdr.buf ||
        !tt_mem_readable(hdr.buf, ((size_t)hdr.len + 1) * sizeof(WCHAR))) {
        if (len) *len = 0;
        return nullptr;
    }
    WCHAR nul = 1;
    if (!tt_probe_peek_copy(&nul, hdr.buf + hdr.len, sizeof(WCHAR)) || nul != 0) {
        if (len) *len = 0;
        return nullptr;
    }
    if (len) *len = hdr.len;
    return hdr.buf;
}
const WCHAR *WINAPI __attribute__((no_stack_protector)) tt_hstring_buffer(HSTRING h, uint32_t *len)
{
    static const WCHAR empty_w[1] = { 0 };
    if (len && !tt_mem_writable(len, sizeof *len)) return nullptr;
    if (!h) {
        if (len) *len = 0;
        return empty_w;
    }
    return hstring_buffer_nonnull(h, len);
}
void WINAPI tt_hstring_delete(HSTRING h) { if (h) ((HRESULT (WINAPI *)(HSTRING))TT_CACHED_FN("combase", "WindowsDeleteString"))(h); }

HRESULT WINAPI TT_NOSP tt_winrt_iids_n(ULONG *count, GUID **out, const GUID *const *iids, size_t n)
{
    if (!count || !out || !tt_mem_writable(count, sizeof *count) || !tt_mem_writable(out, sizeof *out))
        return E_POINTER;
    ULONG zc = 0;
    GUID *zp = nullptr;
    if (!tt_poke_copy(count, &zc, sizeof zc) || !tt_poke_copy(out, &zp, sizeof zp))
        return E_POINTER;
    GUID *g = (GUID *)tt_CoTaskMemAlloc(sizeof(GUID) * (n ? n : 1));
    if (!g) return E_OUTOFMEMORY;
    for (size_t i = 0; i < n; i++) g[i] = *iids[i];
    ULONG cn = (ULONG)n;
    if (!tt_poke_copy(count, &cn, sizeof cn)) { tt_CoTaskMemFree(g); return E_POINTER; }
    if (!tt_poke_copy(out, &g, sizeof g)) {
        (void)tt_poke_copy(count, &zc, sizeof zc);
        tt_CoTaskMemFree(g);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI TT_NOSP tt_winrt_iid1(ULONG *count, GUID **out, const GUID *iid) { return tt_winrt_iids_n(count, out, &iid, 1); }

struct WinrtClassHT {
    struct Slot { uint64_t hash; uint32_t len; tt_winrt_class *c; };
    tt_winrt_class *head = nullptr;
    size_t mask = 0;
    Slot *slots = nullptr;
};
static std::atomic<WinrtClassHT *> g_winrt_class_ht{nullptr};
static pthread_mutex_t g_winrt_ht_mu = PTHREAD_MUTEX_INITIALIZER;

static inline uint64_t winrt_u16_hash(const char16_t *s, uint32_t len)
{
    return tt_fnv1a_64(s, (size_t)len * sizeof(char16_t));
}

static WinrtClassHT *winrt_class_ht_get()
{
    tt_winrt_class *head = __atomic_load_n(&classes, __ATOMIC_ACQUIRE);
    WinrtClassHT *ht = g_winrt_class_ht.load(std::memory_order_acquire);
    if (ht && ht->head == head) return ht;
    tt::SysvScopedLock l(g_winrt_ht_mu);
    head = __atomic_load_n(&classes, __ATOMIC_ACQUIRE);
    ht = g_winrt_class_ht.load(std::memory_order_relaxed);
    if (ht && ht->head == head) return ht;
    size_t count = 0;
    for (tt_winrt_class *c = head; c; c = c->next) count++;
    size_t cap = 16;
    while (cap < count * 2 + 1) cap <<= 1;
    auto *nht = new (std::nothrow) WinrtClassHT();
    if (!nht) return nullptr;
    nht->slots = new (std::nothrow) WinrtClassHT::Slot[cap]();
    if (!nht->slots) { delete nht; return nullptr; }
    nht->head = head;
    nht->mask = cap - 1;
    for (tt_winrt_class *c = head; c; c = c->next) {
        uint32_t len = 0;
        while (c->name[len]) len++;
        uint64_t h = winrt_u16_hash(c->name, len);
        size_t pos = (size_t)h & nht->mask;
        while (nht->slots[pos].c) {
            if (nht->slots[pos].hash == h && nht->slots[pos].len == len &&
                memcmp(nht->slots[pos].c->name, c->name, (size_t)len * sizeof(char16_t)) == 0)
                break;
            pos = (pos + 1) & nht->mask;
        }
        if (!nht->slots[pos].c) nht->slots[pos] = { h, len, c };
    }
    g_winrt_class_ht.store(nht, std::memory_order_release);
    return nht;
}

static tt_winrt_class *find_class_u16(const char16_t *s, uint32_t len)
{
    if (WinrtClassHT *ht = winrt_class_ht_get()) {
        uint64_t h = winrt_u16_hash(s, len);
        size_t pos = (size_t)h & ht->mask;
        for (;;) {
            const auto &sl = ht->slots[pos];
            if (!sl.c) return nullptr;
            if (sl.hash == h && sl.len == len &&
                (!len || memcmp(sl.c->name, s, (size_t)len * sizeof(char16_t)) == 0))
                return sl.c;
            pos = (pos + 1) & ht->mask;
        }
    }
    for (tt_winrt_class *c = classes; c; c = c->next) {
        uint32_t i = 0;
        while (c->name[i] && i < len && c->name[i] == s[i]) i++;
        if (i == len && !c->name[i]) return c;
    }
    return nullptr;
}

HRESULT tt_winrt_get_class_factory(const char16_t *name, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!name) return E_INVALIDARG;
    uint32_t len = 0;
    while (name[len]) len++;
    tt_winrt_class *c = find_class_u16(name, len);
    return c ? c->get(iid, out) : (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */;
}

/* RoRegisterActivationFactories: factories a program serves itself; RoGetActivationFactory asks them
 * before the builtin classes */
typedef HRESULT (WINAPI *get_factory_t)(HSTRING, tt::IActivationFactory **);
struct reg_factory { std::u16string name; get_factory_t get; void *cookie; long apt; };
static pthread_mutex_t reg_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<reg_factory> *registered;
static std::atomic<size_t> reg_count{0};
WINAPI long tt_com_apartment(void);   /* src/misc.cpp: STA thread id, 0 for the MTA, -1 outside COM */
extern "C" bool tt_com_ro_ensure_mta(void);

namespace tt_winrt_com {
struct IWinrtEventDelegate_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(void *sender, void *args) = 0;
};
struct IWinrtAsyncDelegate_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(void *asyncInfo, int32_t status) = 0;
};
} // namespace tt_winrt_com

int32_t tt_winrt_delegate_apt(tt::IUnknown *handler)
{
    int32_t apt = (int32_t)tt_com_apartment();
    if (apt <= 0 || !handler || !tt_probe_com_iface(handler, 1, true)) return 0;
    void *agile = nullptr;
    GUID giid = IID_IAgileObject;
    HRESULT qhr = E_NOINTERFACE;
    { tt::AppCall app; qhr = handler->QueryInterface(giid, &agile); }
    if (qhr == S_OK) {
        if (agile) tt_com_safe_release(agile);
        return 0;
    }
    orpc::prepare_apartment();
    return apt;
}

void WINAPI tt_winrt_release_on_apt(int32_t apt, tt::IUnknown *handler)
{
    if (!handler || tt_unwind_ending) return;
    if (apt > 0 && apt != (int32_t)tt_com_apartment()) {
        if (orpc::apartment_run_async(apt, [](void *p) { tt_com_safe_release(p); }, handler))
            return;
    }
    tt_com_safe_release(handler);
}

namespace {
struct WinrtEventJob {
    int32_t apt;
    tt::IUnknown *handler;
    void *box;
    void (*box_release)(void *);
    tt::IUnknown *sender;
    tt::IUnknown *args;
};
void drop_winrt_event_job(void *p)
{
    auto *j = static_cast<WinrtEventJob *>(p);
    if (!j) return;
    tt::UnwindUndo undo(j, drop_winrt_event_job);
    if (tt::IUnknown *s = j->sender) { j->sender = nullptr; tt_com_safe_release(s); }
    if (tt::IUnknown *a = j->args) { j->args = nullptr; tt_com_safe_release(a); }
    if (void *b = j->box) {
        void (*brel)(void *) = j->box_release;
        j->box = nullptr;
        j->box_release = nullptr;
        if (brel) brel(b);
    }
    undo.end();
    delete j;
}
void run_winrt_event_job(void *p)
{
    auto *j = static_cast<WinrtEventJob *>(p);
    if (!j) return;
    tt::UnwindUndo undo(j, drop_winrt_event_job);
    if (tt_com_apartment() == j->apt && j->handler && tt_probe_com_iface(j->handler, 4, true)) {
        tt::AppCall app;
        reinterpret_cast<tt_winrt_com::IWinrtEventDelegate_ *>(j->handler)->Invoke(j->sender, j->args);
    }
    undo.end();
    drop_winrt_event_job(j);
}

struct WinrtAsyncJob {
    int32_t apt;
    tt::IUnknown *handler;
    void *box;
    void (*box_release)(void *);
    tt::IUnknown *info;
    int32_t status;
};
void drop_winrt_async_job(void *p)
{
    auto *j = static_cast<WinrtAsyncJob *>(p);
    if (!j) return;
    tt::UnwindUndo undo(j, drop_winrt_async_job);
    if (tt::IUnknown *info = j->info) { j->info = nullptr; tt_com_safe_release(info); }
    if (void *b = j->box) {
        void (*brel)(void *) = j->box_release;
        j->box = nullptr;
        j->box_release = nullptr;
        if (brel) brel(b);
    }
    undo.end();
    delete j;
}
void run_winrt_async_job(void *p)
{
    auto *j = static_cast<WinrtAsyncJob *>(p);
    if (!j) return;
    tt::UnwindUndo undo(j, drop_winrt_async_job);
    if (tt_com_apartment() == j->apt && j->handler && tt_probe_com_iface(j->handler, 4, true)) {
        tt::AppCall app;
        reinterpret_cast<tt_winrt_com::IWinrtAsyncDelegate_ *>(j->handler)->Invoke(j->info, j->status);
    }
    undo.end();
    drop_winrt_async_job(j);
}
} // namespace

void tt_winrt_invoke_event(int32_t apt, tt::IUnknown *handler,
                           void *box, void (*box_retain)(void *), void (*box_release)(void *),
                           tt::IUnknown *sender, tt::IUnknown *args)
{
    if (!handler) return;
    if (apt <= 0 || apt == (int32_t)tt_com_apartment()) {
        if (tt_probe_com_iface(handler, 4, true)) {
            tt::AppCall app;
            reinterpret_cast<tt_winrt_com::IWinrtEventDelegate_ *>(handler)->Invoke(sender, args);
        }
        return;
    }
    auto *j = new (std::nothrow) WinrtEventJob{ apt, handler, box, box_release, sender, args };
    if (!j) return;
    if (box && box_retain) box_retain(box);
    if (sender) sender->AddRef();
    if (args) args->AddRef();
    if (!orpc::apartment_run_async(apt, run_winrt_event_job, j, drop_winrt_event_job))
        drop_winrt_event_job(j);
}

void tt_winrt_invoke_async(int32_t apt, tt::IUnknown *handler,
                           void *box, void (*box_retain)(void *), void (*box_release)(void *),
                           tt::IUnknown *async_info, int32_t status)
{
    if (!handler) return;
    if (apt <= 0 || apt == (int32_t)tt_com_apartment()) {
        if (tt_probe_com_iface(handler, 4, true)) {
            tt::AppCall app;
            reinterpret_cast<tt_winrt_com::IWinrtAsyncDelegate_ *>(handler)->Invoke(async_info, status);
        }
        return;
    }
    auto *j = new (std::nothrow) WinrtAsyncJob{ apt, handler, box, box_release, async_info, status };
    if (!j) return;
    if (box && box_retain) box_retain(box);
    if (async_info) async_info->AddRef();
    if (!orpc::apartment_run_async(apt, run_winrt_async_job, j, drop_winrt_async_job))
        drop_winrt_async_job(j);
}

/* SxS / registry out-of-builtin WinRT activation (W11IMP-CM-2) */
static pthread_mutex_t winrt_srv_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<HMODULE> *winrt_servers;

static HRESULT winrt_hresult_from_win32(DWORD e)
{
    return e ? (HRESULT)(0x80070000u | (e & 0xFFFFu)) : E_FAIL;
}

static HRESULT winrt_activate_from_dll(const char16_t *dll_path, size_t dll_len,
                                       HSTRING cls, const GUID &giid, void **out)
{
    while (dll_len && dll_path[0] == u' ') { dll_path++; dll_len--; }
    if (dll_len && dll_path[0] == u'"') {
        dll_path++; dll_len--;
        for (size_t i = 0; i < dll_len; i++) {
            if (dll_path[i] == u'"') { dll_len = i; break; }
        }
    }
    while (dll_len && dll_path[dll_len - 1] == u' ') dll_len--;
    if (!dll_len) return REGDB_E_CLASSNOTREG_;

    size_t wbytes = 0;
    if (!tt::checked_add(dll_len, (size_t)1u, &wbytes) || !tt::checked_mul(wbytes, sizeof(WCHAR), &wbytes))
        return E_OUTOFMEMORY;
    auto *wpath = (WCHAR *)tt_heap_alloc(wbytes, false);
    if (!wpath) return E_OUTOFMEMORY;
    memcpy(wpath, dll_path, dll_len * sizeof(WCHAR));
    wpath[dll_len] = 0;

    bool has_sep = false;
    for (size_t i = 0; i < dll_len; i++) {
        if (wpath[i] == u'\\' || wpath[i] == u'/') { has_sep = true; break; }
    }
    typedef HMODULE (WINAPI *loadlib_t)(const WCHAR *, HANDLE, DWORD);
    typedef BOOL (WINAPI *freelib_t)(HMODULE);
    typedef void *(WINAPI *getproc_t)(HMODULE, const char *);
    typedef DWORD (WINAPI *gle_t)(void);
    HMODULE m = nullptr;
    {
        tt::UnwindUndo path_undo(wpath, tt_heap_free);
        m = ((loadlib_t)TT_CACHED_FN("kernel32", "LoadLibraryExW"))(
            wpath, nullptr, has_sep ? 0x8u /* LOAD_WITH_ALTERED_SEARCH_PATH */ : 0u);
        path_undo.end();
    }
    tt_heap_free(wpath);
    if (!m) {
        DWORD e = ((gle_t)TT_CACHED_FN("kernel32", "GetLastError"))();
        return winrt_hresult_from_win32(e ? e : 126u /* ERROR_MOD_NOT_FOUND */);
    }
    auto free_mod = [](void *mp) {
        ((freelib_t)TT_CACHED_FN("kernel32", "FreeLibrary"))((HMODULE)mp);
    };
    tt::UnwindUndo mod_undo((void *)m, free_mod);

    get_factory_t dgaf = (get_factory_t)((getproc_t)TT_CACHED_FN("kernel32", "GetProcAddress"))(m, "DllGetActivationFactory");
    if (!dgaf || !tt_code_callable((const void *)dgaf)) {
        mod_undo.end();
        free_mod((void *)m);
        return (HRESULT)0x800401F9; /* CO_E_ERRORINDLL */
    }
    tt::IActivationFactory *f = nullptr;
    HRESULT hr = S_OK;
    { tt::AppCall app; hr = dgaf(cls, &f); }
    if (!FAILED_(hr)) {
        if (!f) {
            hr = E_NOINTERFACE;
        } else if (!tt_probe_com_iface(f, 3, true)) {
            hr = E_NOINTERFACE;
        } else {
            tt::UnwindUndo f_undo(f, tt_com_safe_release);
            { tt::AppCall app; hr = f->QueryInterface(giid, out); }
            f_undo.end();
            tt_com_safe_release(f);
        }
    }
    mod_undo.end();
    if (!FAILED_(hr)) {
        bool dup = false;
        {
            tt::SysvScopedLock l(winrt_srv_lock);
            if (!winrt_servers) winrt_servers = new (std::nothrow) std::vector<HMODULE>();
            if (winrt_servers) {
                for (HMODULE s : *winrt_servers) {
                    if (s == m) { dup = true; break; }
                }
                if (!dup && tt::try_vec_grow(*winrt_servers, winrt_servers->size() + 1))
                    winrt_servers->push_back(m);
            }
        }
        if (dup) free_mod((void *)m); /* one pinned ref per loaded WinRT server DLL */
    } else {
        free_mod((void *)m);
    }
    return hr;
}

static bool winrt_registry_dll_path(const WCHAR *cls_buf, uint32_t cls_len, std::u16string &out_path)
{
    for (uint32_t i = 0; i < cls_len; i++) {
        WCHAR ch = cls_buf[i];
        if (!ch || ch == u'\\' || ch == u'/') return false;
    }
    static const char16_t kPrefix[] = u"SOFTWARE\\Microsoft\\WindowsRuntime\\ActivatableClassId\\";
    constexpr size_t kPrefixLen = (sizeof(kPrefix) / sizeof(kPrefix[0])) - 1;
    std::u16string subkey;
    if (!tt::try_str_reserve(subkey, kPrefixLen + cls_len)) return false;
    subkey.assign(kPrefix, kPrefixLen);
    subkey.append((const char16_t *)cls_buf, cls_len);

    HANDLE hklm = (HANDLE)(ULONG_PTR)0x80000002u; /* HKEY_LOCAL_MACHINE */
    DWORD act_type = 0, act_cb = sizeof(act_type);
    if (tt_reg_internal_get_value(hklm, subkey.c_str(), u"ActivationType", 0x10u /* RRF_RT_REG_DWORD */,
                                  nullptr, &act_type, &act_cb) == ERROR_SUCCESS &&
        act_cb == sizeof(act_type) && act_type != 0)
        return false;

    DWORD cb = 0;
    if (tt_reg_internal_get_value(hklm, subkey.c_str(), u"DllPath", 0x2u /* RRF_RT_REG_SZ (expands REG_EXPAND_SZ) */,
                                  nullptr, nullptr, &cb) != ERROR_SUCCESS || cb < sizeof(WCHAR))
        return false;
    size_t nchars = (cb + sizeof(WCHAR) - 1) / sizeof(WCHAR);
    out_path.clear();
    if (!tt::try_str_reserve(out_path, nchars)) return false;
    out_path.resize(nchars, 0);
    DWORD cb2 = (DWORD)(nchars * sizeof(WCHAR));
    if (tt_reg_internal_get_value(hklm, subkey.c_str(), u"DllPath", 0x2u, nullptr, out_path.data(), &cb2) != ERROR_SUCCESS) {
        out_path.clear();
        return false;
    }
    size_t got = cb2 / sizeof(WCHAR);
    if (got > out_path.size()) got = out_path.size();
    while (got && out_path[got - 1] == 0) got--;
    out_path.resize(got);
    return !out_path.empty();
}

static WINAPI HRESULT ro_get_activation_factory(HSTRING cls, const GUID *iid, void **out, const void *caller)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID giid{};
    if (!cls || !tt_probe_read_guid(iid, &giid)) return E_INVALIDARG;
    uint32_t cls_len = 0;
    const WCHAR *cls_buf = tt_hstring_buffer(cls, &cls_len);
    if (!cls_buf || !cls_len) return E_INVALIDARG;
    if (!tt_com_ro_ensure_mta()) return (HRESULT)0x800401F0; /* CO_E_NOTINITIALIZED */
    get_factory_t own = nullptr;
    if (reg_count.load(std::memory_order_acquire) != 0) {
        std::u16string n;
        if (!tt::try_str_reserve(n, cls_len)) return E_OUTOFMEMORY;
        n.assign((const char16_t *)cls_buf, cls_len);
        tt::SysvScopedLock l(reg_lock);
        if (registered) for (auto &r : *registered) if (r.name == n) { own = r.get; break; }
    }
    HRESULT hr = S_OK;
    if (own) {
        tt::IActivationFactory *f = nullptr;
        { tt::AppCall app; hr = own(cls, &f); }
        if (!FAILED_(hr)) {
            if (!f) hr = E_NOINTERFACE;
            else if (!tt_probe_com_iface(f, 3, true)) hr = E_NOINTERFACE;
            else {
                tt::UnwindUndo f_undo(f, tt_com_safe_release);
                { tt::AppCall app; hr = f->QueryInterface(giid, out); }
                f_undo.end();
                tt_com_safe_release(f);
            }
        }
    } else {
        char16_t *dll_buf = nullptr;
        size_t dll_len = 0;
        bool use_dll = false;
        tt_winrt_class *builtin_cls = nullptr;
        HRESULT resolve_hr = S_OK;
        {
            tt_sxs_activatable sxs_ac;
            bool sxs_hit = false;
            bool has_embedded_nul = false;
            for (uint32_t i = 0; i < cls_len; i++) {
                if (!cls_buf[i]) { has_embedded_nul = true; break; }
            }
            if (!has_embedded_nul) {
                tt::U8 cls_u8(cls_buf, (int)cls_len);
                if (!cls_u8.c_str()) return E_OUTOFMEMORY;
                if (cls_u8.c_str()[0] && tt_sxs_winrt_class(cls_u8.c_str(), &sxs_ac) && !sxs_ac.file.empty())
                    sxs_hit = true;
            }
            if (sxs_hit) {
                char *win = (sxs_ac.file[0] == '/') ? tt_unix_to_win(sxs_ac.file.c_str()) : nullptr;
                const char *src_path = win ? win : sxs_ac.file.c_str();
                int wn = tt_utf8_to_utf16(src_path, -1, nullptr, 0);
                if (wn <= 1) {
                    free(win);
                    resolve_hr = REGDB_E_CLASSNOTREG_;
                } else {
                    size_t bytes = 0;
                    if (!tt::checked_mul((size_t)wn, sizeof(char16_t), &bytes)) {
                        free(win);
                        return E_OUTOFMEMORY;
                    }
                    dll_buf = (char16_t *)tt_heap_alloc(bytes, false);
                    if (!dll_buf) { free(win); return E_OUTOFMEMORY; }
                    tt_utf8_to_utf16(src_path, -1, (WCHAR *)dll_buf, wn);
                    free(win);
                    dll_len = (size_t)(wn - 1);
                    use_dll = true;
                }
            } else if ((builtin_cls = find_class_u16((const char16_t *)cls_buf, cls_len))) {
                /* handled below with zero live STL containers */
            } else {
                std::u16string reg_dll;
                if (winrt_registry_dll_path(cls_buf, cls_len, reg_dll)) {
                    size_t bytes = 0;
                    if (!tt::checked_add(reg_dll.size(), (size_t)1u, &bytes) ||
                        !tt::checked_mul(bytes, sizeof(char16_t), &bytes))
                        return E_OUTOFMEMORY;
                    dll_buf = (char16_t *)tt_heap_alloc(bytes, false);
                    if (!dll_buf) return E_OUTOFMEMORY;
                    memcpy(dll_buf, reg_dll.data(), reg_dll.size() * sizeof(char16_t));
                    dll_buf[reg_dll.size()] = 0;
                    dll_len = reg_dll.size();
                    use_dll = true;
                } else {
                    if (tt_debug) {
                        static unsigned winrt_unreg_n;
                        tt::U8 n(cls_buf);
                        if (tt_trace_budget(&winrt_unreg_n, "RoGetActivationFactory"))
                            tt_log("RoGetActivationFactory(%s): not a builtin runtime class\n", n.c_str());
                        tt_diag_note_fail_slow("winrt", n.c_str(), (uint32_t)REGDB_E_CLASSNOTREG_, caller);
                    }
                    return REGDB_E_CLASSNOTREG_;
                }
            }
        }
        if (use_dll) {
            tt::UnwindUndo dll_undo(dll_buf, tt_heap_free);
            hr = winrt_activate_from_dll(dll_buf, dll_len, cls, giid, out);
            dll_undo.end();
            tt_heap_free(dll_buf);
        } else if (builtin_cls) {
            hr = builtin_cls->get(giid, out);
        } else {
            hr = resolve_hr;
        }
    }
    if (__builtin_expect(tt_debug && FAILED_(hr), 0)) {
        tt::U8 n(cls_buf);
        tt_diag_note_fail_slow("winrt", n.c_str(), (uint32_t)hr, caller);
    }
    return hr;
}

static WINAPI __attribute__((no_stack_protector)) HRESULT tt_RoGetActivationFactory(HSTRING cls, const GUID *iid, void **out)
{
    tt_com_mta_drain_retired_inline();
    tt_winrt_classes_ext_drain_retired_inline();
    return ro_get_activation_factory(cls, iid, out, __builtin_return_address(0));
}

static WINAPI HRESULT tt_RoActivateInstance(HSTRING cls, tt::IInspectable **out)
{
    tt_com_mta_drain_retired_inline();
    tt_winrt_classes_ext_drain_retired_inline();
    if (!tt::com_clear(out)) return E_POINTER;
    const void *caller = __builtin_return_address(0);
    tt::IActivationFactory *f = nullptr;
    HRESULT hr = ro_get_activation_factory(cls, &IID_IActivationFactory, (void **)&f, caller);
    if (hr != S_OK) return hr;
    if (!f || !tt_probe_com_iface(f, 7, true)) {
        if (f && tt_probe_com_iface(f, 3, true)) { tt::AppCall app; f->Release(); }
        return E_NOINTERFACE;
    }
    {
        tt::UnwindUndo f_undo(f, tt_com_safe_release);
        { tt::AppCall app; hr = f->ActivateInstance(out); }
        f_undo.end();
        tt_com_safe_release(f);
    }
    if (__builtin_expect(tt_debug && FAILED_(hr), 0)) {
        tt::U8 n(tt_hstring_buffer(cls, nullptr));
        tt_diag_note_fail_slow("winrt", n.c_str(), (uint32_t)hr, caller);
    }
    return hr;
}

/* registration cookies: a counter, never reused (bug: freed malloc(1) addresses came back for new
 * registrations, so a stale cookie revoked someone else's) */
static void *new_cookie(void)
{
    static uintptr_t next = 0x10000;   /* away from small integers a program may test for */
    return (void *)__atomic_add_fetch(&next, 16, __ATOMIC_RELAXED);
}
static WINAPI HRESULT tt_RoRegisterActivationFactories(HSTRING *ids, get_factory_t *fns, uint32_t n, void **cookie)
{
    if (!tt::com_clear(cookie)) return E_POINTER;
    if (!n || !ids || !fns) return E_INVALIDARG;
    size_t id_bytes = 0, fn_bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(HSTRING), &id_bytes) ||
        !tt::checked_mul((size_t)n, sizeof(get_factory_t), &fn_bytes) ||
        !tt_mem_readable(ids, id_bytes) || !tt_mem_readable(fns, fn_bytes))
        return E_INVALIDARG;
    std::unique_ptr<std::u16string[]> names(new (std::nothrow) std::u16string[n]);
    std::unique_ptr<get_factory_t[]> fn_copy(new (std::nothrow) get_factory_t[n]);
    std::unique_ptr<uint32_t[]> order(new (std::nothrow) uint32_t[n]);
    if (!names || !fn_copy || !order) return E_OUTOFMEMORY;
    for (uint32_t i = 0; i < n; i++) {
        HSTRING h = nullptr;
        get_factory_t f = nullptr;
        if (!tt_peek_copy(&h, &ids[i], sizeof(h)) || !tt_peek_copy(&f, &fns[i], sizeof(f)) ||
            !h || !f || !tt_code_callable((const void *)f))
            return E_INVALIDARG;
        uint32_t slen = 0;
        const WCHAR *sbuf = tt_hstring_buffer(h, &slen);
        if (!sbuf || !slen) return E_INVALIDARG;
        names[i].assign((const char16_t *)sbuf, slen);
        fn_copy[i] = f;
        order[i] = i;
    }
    std::sort(order.get(), order.get() + n, [&](uint32_t a, uint32_t b) { return names[a] < names[b]; });
    for (uint32_t i = 1; i < n; i++) {
        if (names[order[i - 1]] == names[order[i]]) return (HRESULT)0x800401FC; /* CO_E_OBJISREG */
    }
    long apt = tt_com_apartment();
    if (apt < 0) return (HRESULT)0x800401F0;   /* CO_E_NOTINITIALIZED */
    void *c = nullptr;
    {
        tt::SysvScopedLock l(reg_lock);
        if (!registered) {
            registered = new (std::nothrow) std::vector<reg_factory>;
            if (!registered) return E_OUTOFMEMORY;
        }
        for (const auto &r : *registered) {
            uint32_t *it = std::lower_bound(order.get(), order.get() + n, r.name,
                                            [&](uint32_t idx, const std::u16string &val) { return names[idx] < val; });
            if (it != order.get() + n && names[*it] == r.name) return (HRESULT)0x800401FC;   /* CO_E_OBJISREG: already registered */
        }
        size_t need = 0;
        if (__builtin_add_overflow(registered->size(), (size_t)n, &need) || !tt::try_vec_grow(*registered, need))
            return E_OUTOFMEMORY;
        c = new_cookie();
        for (uint32_t i = 0; i < n; i++) registered->push_back({ std::move(names[i]), fn_copy[i], c, apt });
        reg_count.store(registered->size(), std::memory_order_release);
    }
    if (!tt::com_poke_ptr_ms(cookie, c)) {
        tt::SysvScopedLock l(reg_lock);
        if (registered) {
            std::erase_if(*registered, [&](const reg_factory &r) { return r.cookie == c; });
            reg_count.store(registered->size(), std::memory_order_release);
        }
        return E_POINTER;
    }
    return S_OK;
}
static WINAPI void tt_RoRevokeActivationFactories(void *cookie)
{
    if (!cookie || reg_count.load(std::memory_order_acquire) == 0) return;
    {
        tt::SysvScopedLock l(reg_lock);
        if (registered) {
            std::erase_if(*registered, [&](const reg_factory &r) { return r.cookie == cookie; });
            reg_count.store(registered->size(), std::memory_order_release);
        }
    }
}

/* ---- restricted error info (IRestrictedErrorInfo): RoOriginateError & co. ---- */
TT_GUID(IID_IRestrictedErrorInfo_, 0x82BA7092, 0x4C88, 0x427D, 0xA7, 0xBC, 0x16, 0xDD, 0x93, 0xFE, 0xB6, 0x7E);
struct IRestrictedErrorInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetErrorDetails(BSTR_ *desc, HRESULT *err, BSTR_ *restricted, BSTR_ *sid) = 0;
    virtual HRESULT WINAPI GetReference(BSTR_ *ref) = 0;
};
namespace tt_winrt_com {
struct IErrorInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetGUID(GUID *g) = 0;
    virtual HRESULT WINAPI GetSource(BSTR_ *s) = 0;
    virtual HRESULT WINAPI GetDescription(BSTR_ *d) = 0;
    virtual HRESULT WINAPI GetHelpFile(BSTR_ *f) = 0;
    virtual HRESULT WINAPI GetHelpContext(DWORD *c) = 0;
};
} // namespace tt_winrt_com
namespace {
using tt_winrt_com::IErrorInfo_;
BSTR_ bstr(const std::u16string &s)
{
    return tt_alloc_bstr(s);
}
/* the system text for an HRESULT (FormatMessage), as Windows puts in the description (keeps trailing CRLF) */
std::u16string system_text(HRESULT hr)
{
    WCHAR buf[512];
    DWORD n = ((DWORD (WINAPI *)(DWORD, const void *, DWORD, DWORD, WCHAR *, DWORD, void *))TT_CACHED_FN("kernel32", "FormatMessageW"))(
        0x1000 | 0x200 /* FROM_SYSTEM | IGNORE_INSERTS */, nullptr, (DWORD)hr, 0, buf, 512, nullptr);
    return std::u16string((const char16_t *)buf, n);
}
TT_GUID(IID_IErrorInfo_, 0x1CF2B120, 0x547D, 0x101B, 0x8E, 0x65, 0x08, 0x00, 0x2B, 0x2B, 0xD1, 0x19);
/* The thread's error slot (SetErrorInfo) is read as IErrorInfo by every classic consumer (_com_error, ATL,
 * interop): the originated error is an IErrorInfo first, IRestrictedErrorInfo is a tear-off, QueryInterface
 * goes both ways (bug: it was only an IRestrictedErrorInfo, so GetErrorInfo()->GetDescription() called
 * through the wrong vtable and crashed). The same object wraps an IRestrictedErrorInfo the program hands to
 * SetRestrictedErrorInfo when that one is no IErrorInfo itself. */
struct RestrictedError;
struct RestrictedTearOff final : IRestrictedErrorInfo_ {
    RestrictedError *outer;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI TT_NOSP AddRef() override;
    ULONG WINAPI TT_NOSP Release() override;
    HRESULT WINAPI GetErrorDetails(BSTR_ *d, HRESULT *e, BSTR_ *r, BSTR_ *sid) override;
    HRESULT WINAPI GetReference(BSTR_ *ref) override;
};
struct RestrictedError final : IErrorInfo_ {
    LONG refs = 1;
    HRESULT hr = 0;
    std::u16string desc, restricted, source, help_file, ref_token;
    tt::IUnknown *language = nullptr;         /* RoOriginateLanguageException's exception object */
    IRestrictedErrorInfo_ *app = nullptr;     /* SetRestrictedErrorInfo: the program's object */
    RestrictedTearOff tear;
    RestrictedError() { tear.outer = this; }
    [[gnu::noinline, gnu::cold]] static WINAPI HRESULT qi_app_ms(RestrictedError *self, void **out)
    {
        tt::SelfPin<RestrictedError> self_pin(self);
        IRestrictedErrorInfo_ *a = self->app;
        HRESULT hr = E_NOINTERFACE;
        if (tt_probe_com_iface(a, 3, true)) {
            { tt::AppCall call; a->AddRef(); }
            if (tt_com_qi_publish(out, static_cast<void *>(a))) hr = S_OK;
            else { tt_com_safe_release(a); hr = E_POINTER; }
        }
        return hr;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IErrorInfo_ || g == IID_IAgileObject) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IErrorInfo_ *>(this), static_cast<IErrorInfo_ *>(this));
        }
        if (g == IID_IRestrictedErrorInfo_) {
            if (app) return qi_app_ms(this, out);
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IRestrictedErrorInfo_ *>(&tear), static_cast<IErrorInfo_ *>(this));
        }
        return E_NOINTERFACE;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(RestrictedError *self)
    {
        if (!self) return;
        if (!tt_unwind_ending && (self->language || self->app)) {
            tt::UnwindUndo retry(self, [](void *p) { destroy_ms(static_cast<RestrictedError *>(p)); });
            if (tt::IUnknown *l = self->language) { self->language = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_com_safe_release(l); }
            if (IRestrictedErrorInfo_ *a = self->app) { self->app = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_com_safe_release(a); }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI GetGUID(GUID *g) override { return (g && tt_poke_zero(g, sizeof *g)) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetSource(BSTR_ *s) override
    {
        if (!tt::com_clear(s)) return E_INVALIDARG;
        if (source.empty()) return S_OK;
        BSTR_ b = bstr(source);
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(s), b)) { tt_SysFreeString(b); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI GetDescription(BSTR_ *d) override
    {
        if (!tt::com_clear(d)) return E_INVALIDARG;
        if (app) {   /* the program's restricted error: its own description */
            tt::SelfPin<RestrictedError> self_pin(this);
            IRestrictedErrorInfo_ *a = app;
            HRESULT ret = E_FAIL;
            if (!tt_probe_com_iface(a, 5, true)) {
                (void)tt::com_clear(d);
            } else {
                BSTR_ x = nullptr, r = nullptr, sid = nullptr; HRESULT e = 0;
                HRESULT h;
                { tt::AppCall call; h = a->GetErrorDetails(&x, &e, &r, &sid); }
                if (h != S_OK) {
                    (void)tt::com_clear(d);
                    ret = h;
                } else {
                    BSTR_ res = nullptr;
                    if (r && tt_mem_readable(r, sizeof(WCHAR)) && *(const WCHAR *)r) { tt_SysFreeString(x); res = r; }
                    else { tt_SysFreeString(r); res = x; }
                    tt_SysFreeString(sid);
                    if (tt::com_poke_ptr_ms(reinterpret_cast<void **>(d), res)) ret = S_OK;
                    else { tt_SysFreeString(res); ret = E_POINTER; }
                }
            }
            return ret;
        }
        BSTR_ b = bstr(restricted.empty() ? desc : restricted);
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(d), b)) { tt_SysFreeString(b); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI GetHelpFile(BSTR_ *f) override
    {
        if (!tt::com_clear(f)) return E_INVALIDARG;
        if (help_file.empty()) return S_OK;
        BSTR_ b = bstr(help_file);
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(f), b)) { tt_SysFreeString(b); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI GetHelpContext(DWORD *c) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(c), 0u) ? S_OK : E_INVALIDARG; }
};
HRESULT WINAPI TT_NOSP RestrictedTearOff::QueryInterface(const GUID &iid, void **out) { return outer->QueryInterface(iid, out); }
ULONG WINAPI TT_NOSP RestrictedTearOff::AddRef() { return outer->AddRef(); }
ULONG WINAPI TT_NOSP RestrictedTearOff::Release() { return outer->Release(); }
HRESULT WINAPI RestrictedTearOff::GetErrorDetails(BSTR_ *d, HRESULT *e, BSTR_ *r, BSTR_ *sid)
{
    if (!d || !e || !r || !sid ||
        !tt_mem_writable(d, sizeof *d) || !tt_mem_writable(e, sizeof *e) ||
        !tt_mem_writable(r, sizeof *r) || !tt_mem_writable(sid, sizeof *sid))
        return E_POINTER;
    BSTR_ bd = bstr(outer->desc);
    if (!bd) return E_OUTOFMEMORY;
    BSTR_ br = bstr(outer->restricted);
    if (!br) { tt_SysFreeString(bd); return E_OUTOFMEMORY; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(d), bd)) {
        tt_SysFreeString(bd);
        tt_SysFreeString(br);
        return E_POINTER;
    }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(e), (uint32_t)outer->hr)) {
        (void)tt::com_clear(d);
        tt_SysFreeString(bd);
        tt_SysFreeString(br);
        return E_POINTER;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(r), br)) {
        (void)tt::com_clear(d);
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(e), 0u);
        tt_SysFreeString(bd);
        tt_SysFreeString(br);
        return E_POINTER;
    }
    if (!tt::com_clear(sid)) {
        (void)tt::com_clear(d);
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(e), 0u);
        (void)tt::com_clear(r);
        tt_SysFreeString(bd);
        tt_SysFreeString(br);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI RestrictedTearOff::GetReference(BSTR_ *ref)
{
    if (!tt::com_clear(ref)) return E_POINTER;
    if (outer->ref_token.empty()) return S_OK;
    BSTR_ b = bstr(outer->ref_token);
    if (!b) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ref), b)) { tt_SysFreeString(b); return E_POINTER; }
    return S_OK;
}

void set_error_slot(tt::IUnknown *u) { ((HRESULT (WINAPI *)(ULONG, tt::IUnknown *))TT_CACHED_FN("ole32", "SetErrorInfo"))(0, u); }
void winrt_rel_restricted(void *p) { if (p) static_cast<RestrictedError *>(p)->Release(); }
/* the message is cut at 512 characters (Windows' limit) */
BOOL originate(HRESULT hr, const WCHAR *msg, uint32_t len, tt::IUnknown *language = nullptr)
{
    if (SUCCEEDED_(hr)) return FALSE;
    uint32_t flags = 0x4u; /* RO_ERROR_REPORTING_USESETERRORINFO */
    if (auto get_flags = (HRESULT (WINAPI *)(uint32_t *))TT_CACHED_FN("combase", "RoGetErrorReportingFlags"))
        get_flags(&flags);
    if ((flags & 0x8u /* SUPPRESSSETERRORINFO */) || !(flags & 0x4u /* USESETERRORINFO */))
        return TRUE;   /* reported, but not kept */
    RestrictedError *e = new (std::nothrow) RestrictedError();
    if (!e) return FALSE;
    tt::UnwindUndo e_undo(e, winrt_rel_restricted);
    e->hr = hr;
    e->desc = system_text(hr);
    if (msg && len) e->restricted.assign((const char16_t *)msg, len > 512 ? 512 : len);
    else e->restricted = e->desc;
    if (language && tt_probe_com_iface(language, 3, true)) { { tt::AppCall call; language->AddRef(); } e->language = language; }
    /* logged before the reference is dropped (bug: it read the object after its Release) */
    if (tt_debug) {
        static unsigned winrt_orig_n;
        if (tt_trace_budget(&winrt_orig_n, "RoOriginateError")) {
            tt::U8 m((const WCHAR *)e->restricted.c_str());
            tt_log("RoOriginateError(%#x): %s\n", (unsigned)hr, m.c_str());
        }
    }
    set_error_slot(static_cast<IErrorInfo_ *>(e));
    e_undo.end();
    e->Release();
    return TRUE;
}
}
static WINAPI BOOL tt_RoOriginateError(HRESULT hr, HSTRING msg)
{
    uint32_t len = 0;
    const WCHAR *s = msg ? tt_hstring_buffer(msg, &len) : nullptr;
    return originate(hr, s, len);
}
/* RoOriginateErrorW: cch 0 means the message is NUL-terminated */
static WINAPI BOOL tt_RoOriginateErrorW(HRESULT hr, uint32_t cch, const WCHAR *msg)
{
    if (SUCCEEDED_(hr)) return FALSE;
    size_t len = 0;
    if (msg) {
        size_t lim = (cch && cch < 512u) ? (size_t)cch : 512u;
        if (!tt_safe_wcsnlen(msg, lim, &len)) return FALSE;
    }
    return originate(hr, msg, (uint32_t)len);
}
/* RoTransformError: a new error replaces the old one; nothing happens when they are the same or both
 * succeed */
static WINAPI BOOL tt_RoTransformError(HRESULT old_err, HRESULT new_err, HSTRING msg)
{
    if (old_err == new_err || (SUCCEEDED_(old_err) && SUCCEEDED_(new_err))) return FALSE;
    if (SUCCEEDED_(new_err)) { ((HRESULT (WINAPI *)(ULONG, tt::IUnknown *))TT_CACHED_FN("ole32", "SetErrorInfo"))(0, nullptr); return TRUE; }
    return tt_RoOriginateError(new_err, msg);
}
static WINAPI BOOL tt_RoTransformErrorW(HRESULT old_err, HRESULT new_err, uint32_t cch, const WCHAR *msg)
{
    if (old_err == new_err || (SUCCEEDED_(old_err) && SUCCEEDED_(new_err))) return FALSE;
    if (SUCCEEDED_(new_err)) { ((HRESULT (WINAPI *)(ULONG, tt::IUnknown *))TT_CACHED_FN("ole32", "SetErrorInfo"))(0, nullptr); return TRUE; }
    return tt_RoOriginateErrorW(new_err, cch, msg);
}
/* the thread's error object, shared with SetErrorInfo/GetErrorInfo as in combase. An object that is no
 * IErrorInfo goes into the slot wrapped (classic readers call IErrorInfo methods on whatever is there). */
static WINAPI HRESULT tt_SetRestrictedErrorInfo(IRestrictedErrorInfo_ *e)
{
    if (!e) { set_error_slot(nullptr); return S_OK; }
    if (!tt_probe_com_iface(e, 5, true)) return E_INVALIDARG;
    void *ei = nullptr;
    GUID giid = IID_IErrorInfo_;
    HRESULT qh;
    { tt::AppCall call; qh = e->QueryInterface(giid, &ei); }
    if (qh == S_OK && ei) {
        tt::UnwindUndo ei_undo(ei, tt_com_safe_release);
        set_error_slot((tt::IUnknown *)ei);
        ei_undo.end();
        tt_com_safe_release(ei);
        return S_OK;
    }
    RestrictedError *w = new (std::nothrow) RestrictedError();
    if (!w) return E_OUTOFMEMORY;
    tt::UnwindUndo w_undo(w, winrt_rel_restricted);
    { tt::AppCall call; e->AddRef(); }
    w->app = e;
    set_error_slot(static_cast<IErrorInfo_ *>(w));
    w_undo.end();
    w->Release();
    return S_OK;
}
/* ownership moves to the caller and the slot is cleared; S_FALSE with NULL when there is none. A plain
 * IErrorInfo (no IRestrictedErrorInfo) stays in the slot for GetErrorInfo (bug: it was taken and dropped). */
static WINAPI HRESULT tt_GetRestrictedErrorInfo(IRestrictedErrorInfo_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    tt::IUnknown *u = nullptr;
    if (((HRESULT (WINAPI *)(ULONG, tt::IUnknown **))TT_CACHED_FN("ole32", "GetErrorInfo"))(0, &u) != S_OK || !u) return S_FALSE;
    if (!tt_probe_com_iface(u, 3, true)) return S_FALSE;
    HRESULT hr;
    IRestrictedErrorInfo_ *ri = nullptr;
    tt::UnwindUndo u_undo(u, tt_com_safe_release);
    GUID giid = IID_IRestrictedErrorInfo_;
    { tt::AppCall call; hr = u->QueryInterface(giid, (void **)&ri); }
    if (hr != S_OK || !ri) {
        (void)tt::com_clear(out);
        set_error_slot(u);
        u_undo.end();
        tt_com_safe_release(u);
        return S_FALSE;
    }
    tt::UnwindUndo ri_undo(ri, tt_com_safe_release);
    u_undo.end();
    tt_com_safe_release(u);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), ri)) {
        ri_undo.end();
        tt_com_safe_release(ri);
        return E_POINTER;
    }
    ri_undo.end();
    return S_OK;
}
/* RoOriginateLanguageException: originates the error as RoOriginateError does and keeps the language
 * exception object with it; TRUE when the error was originated (a failure HRESULT) */
static WINAPI BOOL tt_RoOriginateLanguageException(HRESULT hr, HSTRING msg, tt::IUnknown *err)
{
    uint32_t len = 0;
    const WCHAR *s = msg ? tt_hstring_buffer(msg, &len) : nullptr;
    return originate(hr, s, len, err);
}

/* WindowsStringHasEmbeddedNull: a NUL before the end of the string */
static WINAPI __attribute__((no_stack_protector)) HRESULT tt_WindowsStringHasEmbeddedNull(HSTRING h, BOOL *out)
{
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), 0u)) return E_INVALIDARG;
    if (!h) return S_OK;
    uint32_t len = 0;
    const WCHAR *s = hstring_buffer_nonnull(h, &len);
    if (!s) return E_INVALIDARG;
    for (uint32_t i = 0; i < len; i++) {
        uint16_t ch = 0;
        if (!tt_peek_u16(&s[i], &ch)) return E_INVALIDARG;
        if (!ch) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), 1u) ? S_OK : E_INVALIDARG;
    }
    return S_OK;
}

/* ---- apartments: identifiers and shutdown notifications ---- */
TT_GUID(IID_IApartmentShutdown_, 0xA2F05A09, 0x27A2, 0x42B5, 0xBC, 0x0E, 0xAC, 0x16, 0x3E, 0xF4, 0x9D, 0x9B);
struct IApartmentShutdown_ : tt::IUnknown { virtual void WINAPI OnUninitialize(uint64_t id) = 0; };
struct shutdown_reg { IApartmentShutdown_ *cb; long apt; void *cookie; };
static std::vector<shutdown_reg> *shutdowns;
static uint64_t apartment_id(long apt) { return apt == 0 ? 0x100000000ull : (uint64_t)apt; }   /* the MTA, or the STA's thread */
static WINAPI HRESULT tt_RoGetApartmentIdentifier(uint64_t *id)
{
    if (!id || !tt_mem_writable(id, sizeof *id)) return E_POINTER;
    long apt = tt_com_apartment();
    if (apt < 0) return winrt_poke_u64(id, 0u) ? (HRESULT)0x800401F0 : E_POINTER;   /* CO_E_NOTINITIALIZED */
    return winrt_poke_u64(id, apartment_id(apt)) ? S_OK : E_POINTER;
}
static WINAPI HRESULT tt_RoRegisterForApartmentShutdown(IApartmentShutdown_ *cb, uint64_t *id, void **cookie)
{
    if (!cb || !id || !cookie) return E_INVALIDARG;
    if (!tt_mem_writable(id, sizeof *id) || !tt_mem_writable(cookie, sizeof *cookie)) return E_POINTER;
    if (!winrt_poke_u64(id, 0u) || !tt::com_clear(cookie)) return E_POINTER;
    if (!tt_probe_com_iface(cb, 4, true)) return E_INVALIDARG;
    long apt = tt_com_apartment();
    if (apt < 0) return (HRESULT)0x800401F0;
    void *c = new_cookie();
    { tt::AppCall call; cb->AddRef(); }
    bool ok = false;
    {
        tt::SysvScopedLock l(reg_lock);
        if (!shutdowns) shutdowns = new (std::nothrow) std::vector<shutdown_reg>;
        if (shutdowns && tt::try_vec_grow(*shutdowns, shutdowns->size() + 1u)) {
            shutdowns->push_back({ cb, apt, c });
            ok = true;
        }
    }
    if (!ok) {
        tt_com_safe_release(cb);
        return E_OUTOFMEMORY;
    }
    uint64_t aid = apartment_id(apt);
    if (!winrt_poke_u64(id, aid) || !tt::com_poke_ptr_ms(cookie, c)) {
        (void)winrt_poke_u64(id, 0u);
        IApartmentShutdown_ *drop = nullptr;
        {
            tt::SysvScopedLock l(reg_lock);
            if (shutdowns)
                for (size_t i = 0; i < shutdowns->size(); i++)
                    if ((*shutdowns)[i].cookie == c) { drop = (*shutdowns)[i].cb; shutdowns->erase(shutdowns->begin() + (long)i); break; }
        }
        if (drop) tt_com_safe_release(drop);
        return E_POINTER;
    }
    return S_OK;
}
static WINAPI HRESULT tt_RoUnregisterForApartmentShutdown(void *cookie)
{
    if (!cookie) return E_INVALIDARG;
    IApartmentShutdown_ *cb = nullptr;
    {
        tt::SysvScopedLock l(reg_lock);
        if (shutdowns)
            for (size_t i = 0; i < shutdowns->size(); i++)
                if ((*shutdowns)[i].cookie == cookie) { cb = (*shutdowns)[i].cb; shutdowns->erase(shutdowns->begin() + (long)i); break; }
    }
    if (!cb) return E_INVALIDARG;
    tt_com_safe_release(cb);
    return S_OK;
}
/* src/com_runtime.cpp: the apartment ends (its last CoUninitialize): its shutdown callbacks run, its
 * activation factory registrations go */
void tt_winrt_apartment_ended(long apt)
{
    tt::BoxVec<shutdown_reg> box;   /* lives across OnUninitialize */
    bool did_reg = false;
    for (;;) {
        shutdown_reg sbo[8];
        size_t n_sbo = 0;
        if (box.v) box.v->clear();
        bool more = false;
        {
            tt::SysvScopedLock l(reg_lock);
            if (shutdowns) {
                for (size_t i = 0; i < shutdowns->size(); ) {
                    if ((*shutdowns)[i].apt == apt) {
                        if (n_sbo < 8u) {
                            sbo[n_sbo++] = (*shutdowns)[i];
                            shutdowns->erase(shutdowns->begin() + (long)i);
                        } else if (box.v && tt::try_vec_grow(*box.v, box.v->size() + 1u)) {
                            box.v->push_back((*shutdowns)[i]);
                            shutdowns->erase(shutdowns->begin() + (long)i);
                        } else {
                            more = true;
                            break;
                        }
                    } else i++;
                }
            }
            if (!did_reg) {
                did_reg = true;
                if (registered) {
                    for (size_t i = 0; i < registered->size(); )
                        { if ((*registered)[i].apt == apt) registered->erase(registered->begin() + (long)i); else i++; }
                    reg_count.store(registered->size(), std::memory_order_release);
                }
            }
        }
        if (!n_sbo && (!box.v || box.v->empty())) break;
        tt::CallRefs refs;
        for (size_t i = 0; i < n_sbo; i++) refs.hold(sbo[i].cb, tt_com_safe_release);
        if (box.v) for (auto &r : *box.v) refs.hold(r.cb, tt_com_safe_release);
        for (size_t i = 0; i < n_sbo; i++) {
            if (tt_probe_com_iface(sbo[i].cb, 4, true)) { tt::AppCall call; sbo[i].cb->OnUninitialize(apartment_id(apt)); }
            refs.undo(sbo[i].cb);
        }
        if (box.v) {
            for (auto &r : *box.v) {
                if (tt_probe_com_iface(r.cb, 4, true)) { tt::AppCall call; r.cb->OnUninitialize(apartment_id(apt)); }
                refs.undo(r.cb);
            }
        }
        if (!more) break;
    }
}

/* ---- RoGetParameterizedTypeInstanceIID: the IID of an instance of a parameterized interface or delegate
 * (IVector<Int32>), as Windows computes it: the instance's type signature (pinterface({piid};arg;...),
 * the arguments' signatures from the caller's metadata locator, the fundamental types built in), hashed
 * with SHA-1 under the namespace GUID {11f47ad5-7b73-42c0-abae-878b1e16adee} into a version 5 UUID.
 * The .NET Framework's clr.dll imports it (delay-loaded): without it a .NET program started with a
 * "MSCOREE.DLL: The specified procedure could not be found" message box. */
#include <openssl/evp.h>
#define E_UNEXPECTED ((HRESULT)0x8000FFFF)
namespace {
struct RoBuilder;
/* IRoSimpleMetaDataBuilder and IRoMetaDataLocator (roparameterizediid.h): vtables without IUnknown */
struct RoBuilderVtbl {
    HRESULT (WINAPI *SetWinRtInterface)(RoBuilder *, GUID);
    HRESULT (WINAPI *SetDelegate)(RoBuilder *, GUID);
    HRESULT (WINAPI *SetInterfaceGroupSimpleDefault)(RoBuilder *, const WCHAR *, const WCHAR *, const GUID *);
    HRESULT (WINAPI *SetInterfaceGroupParameterizedDefault)(RoBuilder *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetRuntimeClassSimpleDefault)(RoBuilder *, const WCHAR *, const WCHAR *, const GUID *);
    HRESULT (WINAPI *SetRuntimeClassParameterizedDefault)(RoBuilder *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetStruct)(RoBuilder *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetEnum)(RoBuilder *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *SetParameterizedInterface)(RoBuilder *, GUID, UINT32);
    HRESULT (WINAPI *SetParameterizedDelegate)(RoBuilder *, GUID, UINT32);
};
struct RoLocator { struct { HRESULT (WINAPI *Locate)(const RoLocator *, const WCHAR *, RoBuilder *); } *vt; };
struct RoBuilder {
    const RoBuilderVtbl *vt;
};
struct RoBuilderState {
    RoBuilder *builder = nullptr;
    std::string sig;      /* what the builder was told, as a signature (or the start of one) */
    UINT32 args = 0;      /* a parameterized type: the arguments that follow in the name elements */
    std::vector<std::u16string> fields;   /* a struct: its fields' type names */
    bool set = false;
    std::string kind, name;               /* parameterized defaults: resolved afterwards */
    std::vector<std::u16string> el;
};
std::string guid_sig(const GUID &g)
{
    return tt_guid_format_a(g, false, true);
}
std::string u8(const WCHAR *w) { tt::U8 s(w ? w : (const WCHAR *)u""); return s.c_str() ? std::string(s.c_str()) : std::string(); }
struct SigCtx {
    const RoLocator *loc;
    const WCHAR *const *el_ptrs;
    const std::u16string *el_u16;
    UINT32 n, at;
};
HRESULT type_sig(SigCtx &c, std::string &out);
HRESULT elements_sig_ptrs(const RoLocator *loc, UINT32 n, const WCHAR *const *el, std::string &out)
{
    SigCtx c = { loc, el, nullptr, n, 0 };
    HRESULT hr = type_sig(c, out);
    return SUCCEEDED_(hr) && c.at != n ? E_INVALIDARG : hr;
}
HRESULT elements_sig_u16(const RoLocator *loc, UINT32 n, const std::u16string *el, std::string &out)
{
    SigCtx c = { loc, nullptr, el, n, 0 };
    HRESULT hr = type_sig(c, out);
    return SUCCEEDED_(hr) && c.at != n ? E_INVALIDARG : hr;
}
static HRESULT read_ro_wstr(const WCHAR *p, std::u16string &out)
{
    switch (tt_peek_cstr_u16(p, out, SIZE_MAX, false)) {
    case TT_PROBE_STR_OK:  return out.empty() ? E_INVALIDARG : S_OK;
    case TT_PROBE_STR_OOM: return E_OUTOFMEMORY;
    default:               return E_INVALIDARG;
    }
}
static tt::FiberVal<RoBuilderState *> pending;
/* the builder's methods: validate self + args first, commit + set only on success */
#define RB(self) RoBuilderState *b = pending.get(); if (!b || !(self) || (self) != b->builder) return E_INVALIDARG; if (b->set) return E_UNEXPECTED
WINAPI HRESULT rb_iface(RoBuilder *self, GUID g) { RB(self); b->sig = guid_sig(g); b->set = true; return S_OK; }
WINAPI HRESULT rb_delegate(RoBuilder *self, GUID g) { RB(self); b->sig = "delegate(" + guid_sig(g) + ")"; b->set = true; return S_OK; }
WINAPI HRESULT rb_ig_simple(RoBuilder *self, const WCHAR *name, const WCHAR *dname, const GUID *diid)
{
    (void)dname;
    RB(self);
    std::u16string nm;
    GUID g{};
    if (HRESULT hr = read_ro_wstr(name, nm); FAILED_(hr)) return hr;
    if (!tt_probe_read_guid(diid, &g)) return E_INVALIDARG;
    b->sig = "ig(" + u8((const WCHAR *)nm.c_str()) + ";" + guid_sig(g) + ")";
    b->set = true;
    return S_OK;
}
WINAPI HRESULT rb_rc_simple(RoBuilder *self, const WCHAR *name, const WCHAR *dname, const GUID *diid)
{
    (void)dname;
    RB(self);
    std::u16string nm;
    GUID g{};
    if (HRESULT hr = read_ro_wstr(name, nm); FAILED_(hr)) return hr;
    if (!tt_probe_read_guid(diid, &g)) return E_INVALIDARG;
    b->sig = "rc(" + u8((const WCHAR *)nm.c_str()) + ";" + guid_sig(g) + ")";
    b->set = true;
    return S_OK;
}
WINAPI HRESULT rb_pdefault(RoBuilder *self, const char *kind, const WCHAR *name, UINT32 n, const WCHAR **el)
{
    RB(self);
    std::u16string nm;
    if (HRESULT hr = read_ro_wstr(name, nm); FAILED_(hr)) return hr;
    if (!n || !el || !tt_probe_read_array(el, n, sizeof(const WCHAR *)))
        return E_INVALIDARG;
    size_t elem_bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(std::u16string), &elem_bytes) || !tt::try_alloc_probe(elem_bytes))
        return E_OUTOFMEMORY;
    std::vector<std::u16string> elems;
    elems.reserve(n);
    for (UINT32 i = 0; i < n; i++) {
        const WCHAR *ep = nullptr;
        if (!tt_peek_copy(&ep, el + i, sizeof(ep))) return E_INVALIDARG;
        std::u16string elem;
        if (HRESULT hr = read_ro_wstr(ep, elem); FAILED_(hr)) return hr;
        elems.push_back(std::move(elem));
    }
    b->kind = kind;
    b->name = u8((const WCHAR *)nm.c_str());
    b->el = std::move(elems);
    b->sig = "\x01";   /* resolved by the caller */
    b->set = true;
    return S_OK;
}
WINAPI HRESULT rb_ig_param(RoBuilder *self, const WCHAR *name, UINT32 n, const WCHAR **el) { return rb_pdefault(self, "ig", name, n, el); }
WINAPI HRESULT rb_rc_param(RoBuilder *self, const WCHAR *name, UINT32 n, const WCHAR **el) { return rb_pdefault(self, "rc", name, n, el); }
WINAPI HRESULT rb_struct(RoBuilder *self, const WCHAR *name, UINT32 n, const WCHAR **fields)
{
    RB(self);
    std::u16string nm;
    if (HRESULT hr = read_ro_wstr(name, nm); FAILED_(hr)) return hr;
    if (n && !tt_probe_read_array(fields, n, sizeof(const WCHAR *)))
        return E_INVALIDARG;
    std::vector<std::u16string> flds;
    if (n) {
        size_t fld_bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(std::u16string), &fld_bytes) || !tt::try_alloc_probe(fld_bytes))
            return E_OUTOFMEMORY;
        flds.reserve(n);
    }
    for (UINT32 i = 0; i < n; i++) {
        const WCHAR *fp = nullptr;
        if (!tt_peek_copy(&fp, fields + i, sizeof(fp))) return E_INVALIDARG;
        std::u16string fld;
        if (HRESULT hr = read_ro_wstr(fp, fld); FAILED_(hr)) return hr;
        flds.push_back(std::move(fld));
    }
    b->sig = "struct(" + u8((const WCHAR *)nm.c_str());   /* the fields' types are resolved by the caller */
    b->fields = std::move(flds);
    b->set = true;
    return S_OK;
}
WINAPI HRESULT rb_enum(RoBuilder *self, const WCHAR *name, const WCHAR *base)
{
    RB(self);
    std::u16string nm, bstr_u16;
    if (HRESULT hr = read_ro_wstr(name, nm); FAILED_(hr)) return hr;
    if (HRESULT hr = read_ro_wstr(base, bstr_u16); FAILED_(hr)) return hr;
    std::string bt = u8((const WCHAR *)bstr_u16.c_str());
    if (bt != "Int32" && bt != "UInt32") return E_INVALIDARG;
    b->sig = "enum(" + u8((const WCHAR *)nm.c_str()) + ";" + (bt == "Int32" ? "i4" : "u4") + ")";
    b->set = true;
    return S_OK;
}
WINAPI HRESULT rb_piface(RoBuilder *self, GUID g, UINT32 n) { RB(self); if (!n) return E_INVALIDARG; b->sig = "pinterface(" + guid_sig(g); b->args = n; b->set = true; return S_OK; }
WINAPI HRESULT rb_pdelegate(RoBuilder *self, GUID g, UINT32 n) { RB(self); if (!n) return E_INVALIDARG; b->sig = "pinterface(" + guid_sig(g); b->args = n; b->set = true; return S_OK; }
const RoBuilderVtbl rb_vtbl = { rb_iface, rb_delegate, rb_ig_simple, rb_ig_param, rb_rc_simple, rb_rc_param, rb_struct, rb_enum, rb_piface, rb_pdelegate };

const RoBuilderVtbl *guest_rb_vtbl()
{
    static std::atomic<const RoBuilderVtbl *> cached{nullptr};
    if (const RoBuilderVtbl *p = cached.load(std::memory_order_acquire)) return p;
    auto *v = static_cast<RoBuilderVtbl *>(tt_heap_alloc(sizeof(RoBuilderVtbl), false));
    if (!v) return nullptr;
    *v = rb_vtbl;
    const RoBuilderVtbl *expected = nullptr;
    if (!cached.compare_exchange_strong(expected, v, std::memory_order_acq_rel, std::memory_order_acquire)) {
        tt_heap_free(v);
        return expected;
    }
    return v;
}

const struct { const char *name, *sig; } fundamentals[] = {
    { "UInt8", "u1" }, { "Int16", "i2" }, { "UInt16", "u2" }, { "Int32", "i4" }, { "UInt32", "u4" }, { "Int64", "i8" }, { "UInt64", "u8" },
    { "Single", "f4" }, { "Double", "f8" }, { "Boolean", "b1" }, { "Char16", "c2" }, { "String", "string" }, { "Guid", "g16" },
    { "Object", "cinterface(IInspectable)" } };

struct RoGuestCallBuf {
    RoBuilder b;
    WCHAR name[1];
};
struct RoTypeFrame {
    RoBuilderState b;
    std::string sub;
    RoGuestCallBuf *gbuf = nullptr;
    ~RoTypeFrame() { if (gbuf) tt_heap_free(gbuf); }
};
struct RoTopState {
    std::vector<const WCHAR *> el;
    std::string sig;
};

HRESULT type_sig(SigCtx &c, std::string &out)
{
    if (c.at >= c.n || tt_stack_ends(65536)) return E_INVALIDARG;
    decltype(c.loc->vt) vt = nullptr;
    decltype(vt->Locate) locate_fn = nullptr;
    RoGuestCallBuf *gbuf = nullptr;
    {
        std::u16string wname;
        if (c.el_u16) {
            wname = c.el_u16[c.at++];
            if (wname.empty()) return E_INVALIDARG;
        } else {
            const WCHAR *p = c.el_ptrs[c.at++];
            if (HRESULT hr_r = read_ro_wstr(p, wname); FAILED_(hr_r)) return hr_r;
        }
        std::string name = u8((const WCHAR *)wname.c_str());
        for (auto &f : fundamentals) if (name == f.name) { out = f.sig; return S_OK; }
        if (!c.loc || !tt_peek_copy(&vt, &c.loc->vt, sizeof(vt)) || !vt) return E_INVALIDARG;
        if (!tt_peek_copy(&locate_fn, &vt->Locate, sizeof(locate_fn)) || !locate_fn ||
            !tt_code_callable((const void *)locate_fn))
            return E_INVALIDARG;
        const RoBuilderVtbl *gvt = guest_rb_vtbl();
        if (!gvt) return E_OUTOFMEMORY;
        size_t name_units = 0, name_bytes = 0, total_bytes = 0;
        if (!tt::checked_add(wname.size(), (size_t)1, &name_units) ||
            !tt::checked_mul(name_units, sizeof(WCHAR), &name_bytes) ||
            !tt::checked_add(offsetof(RoGuestCallBuf, name), name_bytes, &total_bytes))
            return E_OUTOFMEMORY;
        gbuf = static_cast<RoGuestCallBuf *>(tt_heap_alloc(total_bytes, false));
        if (!gbuf) return E_OUTOFMEMORY;
        gbuf->b.vt = gvt;
        memcpy(gbuf->name, wname.data(), wname.size() * sizeof(WCHAR));
        gbuf->name[wname.size()] = 0;
    }
    auto *fr = new (std::nothrow) RoTypeFrame();
    if (!fr) { tt_heap_free(gbuf); return E_OUTOFMEMORY; }
    fr->gbuf = gbuf;
    fr->b.builder = &gbuf->b;

    HRESULT hr = S_OK;
    {
        tt::UnwindUndo fr_undo(fr, [](void *p) { delete static_cast<RoTypeFrame *>(p); });
        RoBuilderState *saved = nullptr;
        {
            tt::UnwindUndo on_unwind([&] { return (void *)(saved = pending.get()); }, [](void *p) { pending.set((RoBuilderState *)p); });
            if (!pending.set(&fr->b)) {
                on_unwind.end();
                hr = E_OUTOFMEMORY;
            } else {
                { tt::AppCall call; hr = locate_fn(c.loc, gbuf->name, &gbuf->b); }
                on_unwind.back();
                pending.set(saved);
                on_unwind.end();
            }
        }
        tt_heap_free(fr->gbuf);
        fr->gbuf = nullptr;
        if (SUCCEEDED_(hr)) {
            if (!fr->b.set) {
                hr = E_UNEXPECTED;   /* the locator found nothing for it */
            } else if (fr->b.sig == "\x01") {   /* rc/ig with a parameterized default interface */
                fr->sub.clear();
                hr = elements_sig_u16(c.loc, (UINT32)fr->b.el.size(), fr->b.el.data(), fr->sub);
                if (SUCCEEDED_(hr)) out = fr->b.kind + "(" + fr->b.name + ";" + fr->sub + ")";
            } else if (!fr->b.sig.compare(0, 7, "struct(")) {
                out = fr->b.sig;
                for (size_t i = 0; i < fr->b.fields.size(); i++) {
                    fr->sub.clear();
                    hr = elements_sig_u16(c.loc, 1, &fr->b.fields[i], fr->sub);
                    if (FAILED_(hr)) break;
                    out += ";" + fr->sub;
                }
                if (SUCCEEDED_(hr)) out += ")";
            } else {
                out = fr->b.sig;
                if (fr->b.args) {   /* pinterface({piid};args...) */
                    for (UINT32 i = 0; i < fr->b.args; i++) {
                        fr->sub.clear();
                        hr = type_sig(c, fr->sub);
                        if (FAILED_(hr)) break;
                        out += ";" + fr->sub;
                    }
                    if (SUCCEEDED_(hr)) out += ")";
                }
            }
        }
        fr_undo.end();
    }
    delete fr;
    return hr;
}
}

static WINAPI HRESULT tt_RoGetParameterizedTypeInstanceIID(UINT32 n, const WCHAR **el, const RoLocator *loc, GUID *iid, HANDLE *extra)
{
    if (!iid) return E_INVALIDARG;
    if (!tt_mem_writable(iid, sizeof *iid)) return E_POINTER;
    if (extra && !tt_mem_writable(extra, sizeof *extra)) return E_POINTER;
    if (!n || !el || !loc || !tt_probe_read_array(el, n, sizeof(const WCHAR *))) return E_INVALIDARG;
    if (!tt_poke_zero(iid, sizeof *iid)) return E_POINTER;   /* bad arguments leave both outputs alone */
    if (extra && !tt_poke(extra, (HANDLE)nullptr)) return E_POINTER;
    auto *top = new (std::nothrow) RoTopState();
    if (!top) return E_OUTOFMEMORY;
    if (!tt::try_vec_grow(top->el, (size_t)n)) {
        delete top;
        return E_OUTOFMEMORY;
    }
    top->el.resize(n);
    if (!tt_peek_copy(top->el.data(), el, (size_t)n * sizeof(const WCHAR *))) {
        delete top;
        return E_INVALIDARG;
    }
    HRESULT hr;
    {
        tt::UnwindUndo top_undo(top, [](void *p) { delete static_cast<RoTopState *>(p); });
        hr = elements_sig_ptrs(loc, n, top->el.data(), top->sig);
        top_undo.end();
    }
    if (FAILED_(hr)) { delete top; return hr; }
    if (top->sig.compare(0, 11, "pinterface(")) { delete top; return E_INVALIDARG; }   /* only instances of parameterized types have such an IID */
    static const unsigned char ns[16] = { 0x11, 0xf4, 0x7a, 0xd5, 0x7b, 0x73, 0x42, 0xc0, 0xab, 0xae, 0x87, 0x8b, 0x1e, 0x16, 0xad, 0xee };
    unsigned char h[EVP_MAX_MD_SIZE];
    std::string data((const char *)ns, sizeof ns);
    data += top->sig;
    if (!EVP_Digest(data.data(), data.size(), h, nullptr, EVP_sha1(), nullptr)) { delete top; return E_OUTOFMEMORY; }
    char *ex = nullptr;
    if (extra) {
        ex = static_cast<char *>(tt_heap_alloc(top->sig.size() + 1, false));
        if (!ex) { delete top; return E_OUTOFMEMORY; }
        memcpy(ex, top->sig.c_str(), top->sig.size() + 1);
    }
    delete top;
    GUID res = {};
    res.d1 = (DWORD)h[0] << 24 | (DWORD)h[1] << 16 | (DWORD)h[2] << 8 | h[3];
    res.d2 = (WORD)(h[4] << 8 | h[5]);
    res.d3 = (WORD)(((h[6] << 8 | h[7]) & 0x0FFF) | 0x5000);
    memcpy(res.d4, h + 8, 8);
    res.d4[0] = (unsigned char)((res.d4[0] & 0x3F) | 0x80);
    if (extra) {
        HANDLE hex = (HANDLE)ex;
        if (!tt_poke(extra, hex)) {
            tt_heap_free(ex);
            return E_POINTER;
        }
    }
    if (!tt_poke_copy(iid, &res, sizeof res)) {
        if (extra) {
            HANDLE nul = nullptr;
            tt_poke(extra, nul);
            tt_heap_free(ex);
        }
        return E_POINTER;
    }
    return S_OK;
}
static WINAPI void tt_RoFreeParameterizedTypeExtra(HANDLE extra) { if (extra) tt_heap_free(extra); }
static WINAPI const char *tt_RoParameterizedTypeExtraGetTypeSignature(HANDLE extra) { return (const char *)extra; }

TT_EXPORTS("kernel32", winrt, TT_X(RoGetActivationFactory), TT_X(RoActivateInstance), TT_X(RoOriginateLanguageException),
    TT_X(RoRegisterActivationFactories), TT_X(RoRevokeActivationFactories), TT_X(RoOriginateError), TT_X(RoOriginateErrorW),
    TT_X(RoTransformError), TT_X(RoTransformErrorW), TT_X(SetRestrictedErrorInfo), TT_X(GetRestrictedErrorInfo),
    TT_X(WindowsStringHasEmbeddedNull), TT_X(RoGetApartmentIdentifier), TT_X(RoRegisterForApartmentShutdown),
    TT_X(RoUnregisterForApartmentShutdown), TT_X(RoGetParameterizedTypeInstanceIID), TT_X(RoFreeParameterizedTypeExtra),
    TT_X(RoParameterizedTypeExtraGetTypeSignature))
