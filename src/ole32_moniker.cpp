/*
 * ole32 monikers: file, item, anti and generic composite monikers (CreateFileMoniker,
 * CreateItemMoniker, CreateAntiMoniker, CreateGenericComposite), MkParseDisplayName for file paths
 * with "!item" parts, BindMoniker, GetClassFile.
 *
 * Binding a file moniker asks the running object table first, then makes the file's class
 * (GetClassFile: the compound file's CLSID, else the extension's ProgID) and loads the file through
 * IPersistFile. An item moniker binds through the IOleItemContainer its left part binds to; a
 * composite binds its last part with the rest as the left. Persistent forms follow [MS-OLEDS] 2.3
 * (file: anti count, ANSI path, 0xDEAD, Unicode extension; item: ANSI delimiter and item, Unicode
 * when needed); the classes are builtin COM classes so OleLoadFromStream finds them.
 */
#include "com_moniker.h"
#include "ole32_storage.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/win_path.h"
#include "util/com_cold.h"
#include <climits>
#include <pthread.h>
#include <string.h>
#include <string>
#include <unordered_map>
#include <vector>

using namespace ttcom;
using tt_stg::IStream;
using tt_stg::IStorage;
typedef std::u16string ustr;

#define api_raw(dll, n) ({ static void *tt_api_slot_; tt_cached_builtin(&tt_api_slot_, "" dll, "" n); })
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {

TT_GUID(CLSID_FileMoniker, 0x00000303, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ItemMoniker, 0x00000304, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_AntiMoniker, 0x00000305, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_PointerMoniker, 0x00000306, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_CompositeMoniker, 0x00000309, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMoniker, 0x0000000f, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStream, 0x00000109, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFile, 0x0000010b, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleItemContainer, 0x0000011c, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumMoniker_, 0x00000102, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMarshal_m, 0x00000003, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_NULL_, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
/* private: answered only by Titania's monikers, so their fields are read only from our own objects */

constexpr HRESULT MK_E_CONNECTMANUALLY = (HRESULT)0x800401E0, MK_E_EXCEEDEDDEADLINE = (HRESULT)0x800401E1,
    MK_S_REDUCED_TO_SELF = (HRESULT)0x000401E2, MK_E_UNAVAILABLE = (HRESULT)0x800401E3, MK_E_SYNTAX = (HRESULT)0x800401E4,
    MK_E_NOOBJECT = (HRESULT)0x800401E5, MK_E_INVALIDEXTENSION = (HRESULT)0x800401E6, MK_E_NOTBINDABLE = (HRESULT)0x800401E8,
    MK_E_CANTOPENFILE = (HRESULT)0x800401EA, MK_E_NOINVERSE = (HRESULT)0x800401EC, MK_E_NOSTORAGE = (HRESULT)0x800401ED,
    MK_E_NOPREFIX = (HRESULT)0x800401EE, MK_E_NEEDGENERIC = (HRESULT)0x800401E2, MK_S_HIM = (HRESULT)0x000401E5,
    MK_S_US = (HRESULT)0x000401E6, MK_S_ME = (HRESULT)0x000401E4, STG_E_READFAULT_ = (HRESULT)0x8003001E,
    E_UNEXPECTED_ = (HRESULT)0x8000FFFF;
enum { MKSYS_NONE = 0, MKSYS_GENERICCOMPOSITE = 1, MKSYS_FILEMONIKER = 2, MKSYS_ANTIMONIKER = 3, MKSYS_ITEMMONIKER = 4, MKSYS_POINTERMONIKER = 5 };

/* interfaces of program objects this file calls */
}
namespace ttcom {
struct IPersistFile : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(const WCHAR *name, DWORD mode) = 0;
    virtual HRESULT WINAPI Save(const WCHAR *name, BOOL remember) = 0;
    virtual HRESULT WINAPI SaveCompleted(const WCHAR *name) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **name) = 0;
};
struct IOleItemContainer : tt::IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(IBindCtx *, WCHAR *, ULONG *, IMoniker **) = 0;
    virtual HRESULT WINAPI EnumObjects(DWORD, void **) = 0;
    virtual HRESULT WINAPI LockContainer(BOOL) = 0;
    virtual HRESULT WINAPI GetObject(WCHAR *item, DWORD speed, IBindCtx *, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI GetObjectStorage(WCHAR *item, IBindCtx *, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI IsRunning(WCHAR *item) = 0;
};
struct IMarshal_m : tt::IUnknown {
    virtual HRESULT WINAPI GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *cid) = 0;
    virtual HRESULT WINAPI GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *sz) = 0;
    virtual HRESULT WINAPI MarshalInterface(void *pstm, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) = 0;
    virtual HRESULT WINAPI UnmarshalInterface(void *pstm, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI ReleaseMarshalData(void *pstm) = 0;
    virtual HRESULT WINAPI DisconnectObject(DWORD reserved) = 0;
};
}
namespace tt_moniker {

/* COMDAT-safe 0-spill ms_abi peek/poke wrappers (keep tt_peek_table relocs out of COMDAT sections
 * and pass pointers/u32 by value so callers avoid address-taken stack locals / stack canaries). */
template <class T>
static inline __attribute__((always_inline)) bool mk_poke(T **dst, T *v)
{
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(const_cast<void *>(static_cast<const void *>(dst))),
                               const_cast<void *>(static_cast<const void *>(v)));
}
static inline __attribute__((always_inline)) bool mk_poke(uint32_t *dst, uint32_t v)
{
    return tt::com_poke_u32_ms(dst, v);
}
template <class T>
static inline __attribute__((always_inline)) bool mk_poke(T *dst, T v)
{
    return tt_poke_copy_ms(dst, &v, sizeof(v), nullptr);
}
static inline __attribute__((always_inline)) bool mk_poke_u64(ULONGLONG *dst, ULONGLONG v)
{
    if (!dst || !tt_mem_writable(dst, sizeof(*dst))) return false;
    uint32_t *p = reinterpret_cast<uint32_t *>(dst);
    return mk_poke(p, (uint32_t)v) && mk_poke(p + 1, (uint32_t)(v >> 32));
}
static inline __attribute__((always_inline)) bool mk_poke_copy(void *dst, const void *src, size_t n)
{
    return tt_poke_copy_ms(dst, src, n, nullptr);
}
static inline __attribute__((always_inline)) bool zero_out(void *dst, size_t n)
{
    return tt_poke_zero_ms(dst, n, nullptr);
}
static inline __attribute__((always_inline)) bool mk_peek_copy(void *dst, const void *src, size_t n)
{
    return tt_peek_copy_ms(dst, src, n, nullptr);
}

WCHAR *co_wstr(const ustr &s)
{
    WCHAR *r = (WCHAR *)tt_CoTaskMemAlloc((s.size() + 1) * 2);
    if (!r) return nullptr;
    memcpy(r, s.data(), s.size() * 2);
    r[s.size()] = 0;
    return r;
}
char16_t up(char16_t c) { typedef WCHAR (WINAPI *f_t)(WCHAR); const f_t f = (f_t)api_raw("ntdll", "RtlUpcaseUnicodeChar"); return f ? (char16_t)f(c) : c; }
bool ieq(const ustr &a, const ustr &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) if (up(a[i]) != up(b[i])) return false;
    return true;
}
DWORD hash_of(const ustr &s) { DWORD h = 0; for (char16_t c : s) h = h * 3 ^ up(c); return h; }   /* case-insensitive */
std::string to_ansi(const ustr &s, bool *lossy)
{
    typedef int (WINAPI *f_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    const f_t f = (f_t)api_raw("kernel32", "WideCharToMultiByte");
    BOOL def = FALSE;
    std::string r;
    if (!s.empty()) {
        int n = f(0, 0x00000400 /* WC_NO_BEST_FIT_CHARS */, (const WCHAR *)s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
        if (n > 0) { r.resize((size_t)n); f(0, 0x00000400 /* WC_NO_BEST_FIT_CHARS */, (const WCHAR *)s.data(), (int)s.size(), r.data(), n, nullptr, &def); }
    }
    if (lossy) *lossy = def != FALSE;
    return r;
}
bool try_from_ansi(const char *s, size_t n, ustr &out)
{
    typedef int (WINAPI *f_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    const f_t f = (f_t)api_raw("kernel32", "MultiByteToWideChar");
    out.clear();
    if (!n) return true;
    if (n > (size_t)INT_MAX) return false;
    int k = f(0, 0, s, (int)n, nullptr, 0);
    if (k <= 0) return true;
    if (!tt::try_str_reset_resize(out, (size_t)k)) return false;
    f(0, 0, s, (int)n, (WCHAR *)out.data(), k);
    return true;
}

/* stream helpers for Load/Save (guest-staged <2 GiB chunks + partial-transfer loops) */
HRESULT put(IStream *s, const void *d, ULONG n)
{
    if (!tt_probe_com_iface(s, 5, true)) return E_INVALIDARG;
    return tt_istream_write_exact(s, d, n, nullptr, STG_E_READFAULT_);
}
HRESULT get(IStream *s, void *d, ULONG n)
{
    if (!tt_probe_com_iface(s, 5, true)) return E_INVALIDARG;
    if (!n) return S_OK;
    return tt_istream_read_exact(s, d, n, nullptr, STG_E_READFAULT_);
}
/* Stream-read n bytes into a fallible TryBuf (never pre-allocates n bytes before reading). */
HRESULT read_stream_buf(IStream *s, ULONG n, tt::TryBuf &out)
{
    if (!tt_probe_com_iface(s, 5, true)) return E_INVALIDARG;
    if (!n) return S_OK;
    size_t base = out.size();
    HRESULT hr = tt_istream_read_all(s, out, n, true);
    if (hr < 0) return hr;
    return (out.size() - base == n) ? S_OK : STG_E_READFAULT_;
}
HRESULT put32(IStream *s, DWORD v) { return put(s, &v, 4); }
HRESULT get32(IStream *s, DWORD *v) { return get(s, v, 4); }
/* a counted ANSI string (count includes the NUL); streams into fallible TryBuf */
HRESULT get_astr(IStream *s, tt::TryBuf &out, size_t *out_len)
{
    DWORD n = 0;
    HRESULT hr = get32(s, &n);
    if (hr < 0) return hr;
    if (n && (hr = read_stream_buf(s, n, out)) < 0) return hr;
    size_t len = out.size();
    while (len > 0 && out.data()[len - 1] == 0) len--;
    *out_len = len;
    return S_OK;
}
/* Read an unbounded guest UTF-16 string fault-safely without artificial cap or TOCTOU. */
HRESULT peek_guest_ustr(const WCHAR *s, ustr &out)
{
    switch (tt_peek_cstr_u16(s, out, SIZE_MAX, false)) {
    case TT_PROBE_STR_OK:
    case TT_PROBE_STR_NULL: return S_OK;
    case TT_PROBE_STR_OOM:  return E_OUTOFMEMORY;
    default:                return E_POINTER;
    }
}

IRunningObjectTable *rot()
{
    IRunningObjectTable *r = nullptr;
    ((HRESULT (WINAPI *)(DWORD, IRunningObjectTable **))api_raw("ole32", "GetRunningObjectTable"))(0, &r);
    return r;
}
DWORD bind_mode(IBindCtx *bc)
{
    BIND_OPTS3 o = {};
    o.cbStruct = sizeof(BIND_OPTS3);
    if (bc && tt_probe_com_iface(bc, 8, true)) {
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = bc->GetBindOptions(&o); }
        if (hr >= 0) return o.grfMode;
    }
    return 2;
}

HRESULT make_composite(IMoniker *a, IMoniker *b, IMoniker **out);
class AntiMoniker;
DWORD anti_count(IMoniker *m);

template <class M>
struct MonikerLiveMap {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<const void *, M *> map;
    static inline MonikerLiveMap *s_inst_ = nullptr;
    static WINAPI __attribute__((noinline, cold)) MonikerLiveMap *init_slow()
    {
        alignas(MonikerLiveMap) static unsigned char buf[sizeof(MonikerLiveMap)];
        static auto *m = new (buf) MonikerLiveMap();
        __atomic_store_n(&s_inst_, m, __ATOMIC_RELEASE);
        return m;
    }
    static MonikerLiveMap &instance()
    {
        MonikerLiveMap *p = __atomic_load_n(&s_inst_, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *init_slow();
    }
    bool add(const void *k, M *o)
    {
        tt::SysvScopedLock l(mu);
        if (map.find(k) == map.end() && !tt::try_hash_insert_probe(map)) return false;
        map[k] = o;
        return true;
    }
    void remove(const void *k) { tt::SysvScopedLock l(mu); map.erase(k); }
    M *acquire(const void *k)
    {
        if (!k) return nullptr;
        tt::SysvScopedLock l(mu);
        auto it = map.find(k);
        if (it == map.end()) return nullptr;
        return it->second->try_addref() ? it->second : nullptr;
    }
    /* Keep 0-spill WINAPI fast paths (e.g. IsEqual) free of SysV lock spills. */
    M *acquire_ms(const void *k)
    {
        if (!k) return nullptr;
        tt::ScopedLock l(mu);
        auto it = map.find(k);
        if (it == map.end()) return nullptr;
        return it->second->try_addref() ? it->second : nullptr;
    }
};

/* m as our moniker class M (owning ref via live-set + atomic CAS), or null */
template <class M> tt::ComPtr<M> ours(IMoniker *m)
{
    return tt::ComPtr<M>(MonikerLiveMap<M>::instance().acquire(m));
}
template <class M> tt::ComPtr<M> ours_ms(IMoniker *m)
{
    return tt::ComPtr<M>(MonikerLiveMap<M>::instance().acquire_ms(m));
}
HRESULT anti_create(DWORD n, IMoniker **out);
DWORD sys_of(IMoniker *m)
{
    DWORD k = MKSYS_NONE;
    if (!m || !tt_probe_com_iface(m, 23, true)) return MKSYS_NONE;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = m->IsSystemMoniker(&k); }
    return hr < 0 ? (DWORD)MKSYS_NONE : k;
}

static WCHAR *stage_guest_wstr(tt::CallRefs &refs, const ustr &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *g = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
    if (!g) return nullptr;
    if (!s.empty()) memcpy(g, s.data(), s.size() * sizeof(WCHAR));
    g[s.size()] = 0;
    refs.hold(g, tt_heap_free);
    return g;
}

/* Non-composite (atomic) monikers return S_OK with *out = NULL per MSDN IMoniker::Enum. */
static HRESULT enum_atomic_moniker_m(IEnumMoniker **out, HRESULT null_hr)
{
    if (!out) return null_hr;
    if (!tt::com_clear(out)) return E_POINTER;
    return S_OK;
}
static HRESULT return_him(IMoniker *other, IMoniker **out)
{
    { tt::AppCall app; other->AddRef(); }
    if (!mk_poke(out, other)) { tt::com_release_safe(other); return E_POINTER; }
    return MK_S_HIM;
}

/* the shared parts of our monikers (IMoniker = IPersistStream) */
static tt::FiberVal<int> moniker_cp_depth;

template <class D> class MonikerBase : public IMoniker {
    LONG refs_ = 1;
    struct ROTData final : IROTData {
        MonikerBase *owner;
        explicit ROTData(MonikerBase *o) : owner(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI TT_NOSP GetComparisonData(BYTE *data, ULONG max, ULONG *got) override
        {
            return static_cast<D *>(owner)->get_comparison_data(data, max, got);
        }
    };
    struct Marshal final : IMarshal_m {
        MonikerBase *owner;
        explicit Marshal(MonikerBase *o) : owner(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI GetUnmarshalClass(const GUID &, void *, DWORD, void *, DWORD, GUID *cid) override { return owner->GetClassID(cid); }
        HRESULT WINAPI GetMarshalSizeMax(const GUID &, void *, DWORD ctx, void *pvctx, DWORD flags, DWORD *sz) override { return static_cast<D *>(owner)->marshal_size_max(ctx, pvctx, flags, sz); }
        HRESULT WINAPI MarshalInterface(void *pstm, const GUID &, void *, DWORD ctx, void *pvctx, DWORD flags) override { return static_cast<D *>(owner)->marshal_interface(pstm, ctx, pvctx, flags); }
        HRESULT WINAPI TT_NOSP UnmarshalInterface(void *pstm, const GUID &iid, void **out) override { return static_cast<D *>(owner)->unmarshal_interface(pstm, iid, out); }
        HRESULT WINAPI ReleaseMarshalData(void *pstm) override { return static_cast<D *>(owner)->release_marshal_data(pstm); }
        HRESULT WINAPI DisconnectObject(DWORD) override { return S_OK; }
    };
    ROTData rot_{ this };
    Marshal marshal_{ this };
public:
    MonikerBase() = default;
    bool publish()
    {
        auto &lm = MonikerLiveMap<D>::instance();
        D *self = static_cast<D *>(this);
        if (!lm.add(static_cast<IMoniker *>(this), self) ||
            !lm.add(static_cast<IROTData *>(&rot_), self) ||
            !lm.add(static_cast<IMarshal_m *>(&marshal_), self)) {
            unpublish();
            return false;
        }
        return true;
    }
    void unpublish()
    {
        auto &lm = MonikerLiveMap<D>::instance();
        lm.remove(static_cast<IMoniker *>(this));
        lm.remove(static_cast<IROTData *>(&rot_));
        lm.remove(static_cast<IMarshal_m *>(&marshal_));
    }
    ~MonikerBase()
    {
        unpublish();
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    void destroy_self() { delete static_cast<D *>(this); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(unpublish(); static_cast<D *>(this)->destroy_self());
        return (ULONG)r;
    }
    HRESULT marshal_size_max(DWORD, void *, DWORD, DWORD *sz)
    {
        if (!sz) return E_INVALIDARG;
        if (!tt_mem_writable(sz, sizeof(*sz))) return E_POINTER;
        ULONGLONG s = 0;
        HRESULT hr = this->GetSizeMax(&s);
        if (hr >= 0 && !mk_poke(sz, (DWORD)s)) return E_POINTER;
        return hr;
    }
    HRESULT marshal_interface(void *pstm, DWORD, void *, DWORD) { return this->Save(pstm, FALSE); }
    HRESULT release_marshal_data(void *pstm) { return pstm ? this->Load(pstm) : S_OK; }
    HRESULT TT_NOSP unmarshal_interface(void *pstm, const GUID &iid, void **out)
    {
        if (!out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) return E_INVALIDARG;
        GUID giid{};
        if (!tt_probe_read_guid(piid, &giid)) return E_POINTER;
        HRESULT hr = this->Load(pstm);
        if (hr < 0) return hr;
        return this->QueryInterface(giid, out);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!zero_out(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) return E_INVALIDARG;
        GUID giid{};
        if (!tt_probe_read_guid(piid, &giid)) return E_POINTER;
        void *res = nullptr;
        if (giid == IID_IUnknown || giid == IID_IMoniker || giid == IID_IPersistStream || giid == D::cls())
            res = static_cast<IMoniker *>(this);   /* its own CLSID: how Windows' monikers know each other */
        else if (giid == IID_IROTData)
            res = static_cast<IROTData *>(&rot_);
        else if (giid == IID_IMarshal_m)
            res = static_cast<IMarshal_m *>(&marshal_);
        else
            return E_NOINTERFACE;
        this->AddRef();
        if (!mk_poke(out, res)) { this->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Enum(BOOL, IEnumMoniker **out) override { return enum_atomic_moniker_m(out, E_INVALIDARG); }
    HRESULT WINAPI Reduce(IBindCtx *bc, DWORD, IMoniker **left, IMoniker **out) override
    {
        (void)bc; (void)left;
        if (!out) return E_INVALIDARG;
        this->AddRef();
        if (!mk_poke(out, static_cast<IMoniker *>(this))) { this->Release(); return E_POINTER; }
        return MK_S_REDUCED_TO_SELF;
    }
    HRESULT WINAPI ComposeWith(IMoniker *right, BOOL only_not_generic, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        if (!right) return E_INVALIDARG;
        if (sys_of(right) == MKSYS_ANTIMONIKER) {   /* a program's anti moniker counts one */
            /* one anti moniker cancels this one; more leave the rest */
            DWORD n = anti_count(right);
            if (n <= 1) return S_OK;
            return anti_create(n - 1, out);
        }
        if (only_not_generic) return MK_E_NEEDGENERIC;
        return make_composite(static_cast<IMoniker *>(this), right, out);
    }
    HRESULT WINAPI Inverse(IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        IMoniker *null_p = nullptr;
        if (!tt_mem_writable(out, sizeof(*out)) || !mk_poke_copy(out, &null_p, sizeof(null_p))) return E_POINTER;
        return anti_create(1, out);
    }
    HRESULT WINAPI CommonPrefixWith(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        if (!other) return E_INVALIDARG;
        if (this->IsEqual(other) == S_OK) {
            this->AddRef();
            if (!mk_poke(out, static_cast<IMoniker *>(this))) { this->Release(); return E_POINTER; }
            return MK_S_US;
        }
        if (sys_of(other) == MKSYS_GENERICCOMPOSITE && moniker_cp_depth.get() < 32 && tt_probe_com_iface(other, 19, true)) {
            bool bumped = moniker_cp_depth.inc();
            tt::UnwindUndo cp_u(bumped ? (void *)1 : nullptr, [](void *p) { if (p) moniker_cp_depth.dec(); }, false);
            IMoniker *res = nullptr;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = other->CommonPrefixWith(static_cast<IMoniker *>(this), &res); }
            cp_u.end();
            if (bumped) moniker_cp_depth.dec();
            if (hr >= 0 && !mk_poke(out, res)) {
                if (res) tt::com_release_safe(res);
                return E_POINTER;
            }
            if (hr == MK_S_ME) return MK_S_HIM;
            if (hr == MK_S_HIM) return MK_S_ME;
            return hr;
        }
        return MK_E_NOPREFIX;
    }
    HRESULT WINAPI RelativePathTo(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        if (!other || !tt_probe_com_iface(other, 3, true)) return E_INVALIDARG;
        return return_him(other, out);
    }
    HRESULT WINAPI GetTimeOfLastChange(IBindCtx *bc, IMoniker *left, void *t) override
    {
        (void)left;
        if (!bc || !t) return E_INVALIDARG;
        if (!tt_mem_writable(t, sizeof(FILETIME))) return E_POINTER;
        IRunningObjectTable *r = rot();
        HRESULT hr = MK_E_UNAVAILABLE;
        FILETIME ft{};
        if (r && tt_probe_com_iface(r, 9, true)) {
            tt::AppCall app;
            hr = r->GetTimeOfLastChange(static_cast<IMoniker *>(this), &ft);
        }
        if (hr < 0) return MK_E_UNAVAILABLE;
        return mk_poke_copy(t, &ft, sizeof(ft)) ? hr : E_POINTER;
    }
    HRESULT WINAPI IsRunning(IBindCtx *bc, IMoniker *left, IMoniker *newly) override
    {
        (void)left;
        if (!bc) return E_INVALIDARG;
        if (newly && this->IsEqual(newly) == S_OK) return S_OK;
        IRunningObjectTable *r = rot();
        if (!r || !tt_probe_com_iface(r, 6, true)) return S_FALSE;
        HRESULT hr = S_FALSE;
        { tt::AppCall app; hr = r->IsRunning(static_cast<IMoniker *>(this)); }
        return hr;
    }
    HRESULT WINAPI GetSizeMax(ULONGLONG *n) override
    {
        return mk_poke_u64(n, 0x10000) ? S_OK : E_POINTER;
    }
};

/* ------------------------------------------------------------------ file moniker */

class FileMoniker final : public MonikerBase<FileMoniker> {
public:
    static const GUID &cls() { return CLSID_FileMoniker; }
    ustr path;
    WORD anti = 0;   /* leading ".." components carried as a count */
    DWORD ansi_len = 0;   /* cached ANSI byte length incl. NUL once serialized (Win11 CFileMoniker::GetSizeMax) */
    HRESULT WINAPI GetClassID(GUID *c) override { if (!c || !tt_mem_writable(c, sizeof(*c)) || !mk_poke_copy(c, &CLSID_FileMoniker, sizeof(*c))) return E_POINTER; return S_OK; }
    HRESULT WINAPI GetSizeMax(ULONGLONG *n) override
    {
        if (!n) return E_POINTER;
        ULONGLONG cch = path.size();
        ULONGLONG cb_ansi = ansi_len ? (ULONGLONG)ansi_len : cch * 2;
        return mk_poke_u64(n, 56 + cb_ansi + cch * 2) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Reduce(IBindCtx *bc, DWORD how, IMoniker **left, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        if (!bc) return E_INVALIDARG;
        return MonikerBase<FileMoniker>::Reduce(bc, how, left, out);
    }
    HRESULT WINAPI Load(void *stm) override
    {
        IStream *s = (IStream *)stm;
        if (!s) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        struct LoadState { tt::TryBuf ansi, uni; };
        LoadState *ls = new (std::nothrow) LoadState();
        if (!ls) return E_OUTOFMEMORY;
        refs.hold(ls, [](void *p) { delete static_cast<LoadState *>(p); });
        WORD cAnti = 0;
        size_t alen = 0;
        HRESULT hr = get(s, &cAnti, 2);
        if (hr >= 0) hr = get_astr(s, ls->ansi, &alen);
        WORD end_server = 0, version = 0;
        if (hr >= 0) hr = get(s, &end_server, 2);
        if (hr >= 0) hr = get(s, &version, 2);
        uint8_t reserved[20];
        if (hr >= 0) hr = get(s, reserved, 20);
        DWORD ext = 0;
        if (hr >= 0) hr = get32(s, &ext);
        if (hr < 0) return hr;
        bool has_uni = false;
        if (ext) {
            /* the Unicode path: its byte count, a key (3), the characters */
            DWORD cb = 0; WORD key = 0;
            if ((hr = get32(s, &cb)) < 0 || (hr = get(s, &key, 2)) < 0) return hr;
            if ((cb & 1) || ext < 6 || cb != ext - 6) return E_FAIL;
            if (cb && (hr = read_stream_buf(s, cb, ls->uni)) < 0) return hr;
            has_uni = true;
        }
        /* All guest IStream AppCalls finished; safe to assign C++ members */
        ustr p;
        if (has_uni) {
            size_t wlen = ls->uni.size() / 2;
            if (wlen) {
                if (!tt::try_str_reset_resize(p, wlen)) return E_OUTOFMEMORY;
                memcpy(p.data(), ls->uni.data(), wlen * 2);
            }
        } else if (!try_from_ansi(ls->ansi.data(), alen, p)) {
            return E_OUTOFMEMORY;
        }
        path = std::move(p); anti = cAnti; ansi_len = (DWORD)alen + 1;
        return S_OK;
    }
    HRESULT WINAPI Save(void *stm, BOOL) override
    {
        IStream *s = (IStream *)stm;
        if (!s) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        bool lossy = false;
        std::string *a = new (std::nothrow) std::string(to_ansi(path, &lossy));
        if (!a) return E_OUTOFMEMORY;
        refs.hold(a, [](void *p) { delete static_cast<std::string *>(p); });
        ansi_len = (DWORD)a->size() + 1;
        WORD end_server = 0xFFFF, version = 0xDEAD;
        uint8_t reserved[20] = {};
        HRESULT hr = put(s, &anti, 2);
        if (hr >= 0) hr = put32(s, (DWORD)a->size() + 1);
        if (hr >= 0) hr = put(s, a->c_str(), (ULONG)a->size() + 1);
        if (hr >= 0) hr = put(s, &end_server, 2);
        if (hr >= 0) hr = put(s, &version, 2);
        if (hr >= 0) hr = put(s, reserved, 20);
        if (hr < 0) return hr;
        /* Win11 CFileMoniker::Save writes the Unicode extent for lossy paths and drive/UNC paths (e.g. "c:\\"). */
        bool has_drive_or_unc = path.size() >= 2 &&
            ((path[1] == u':' && ((path[0] >= u'A' && path[0] <= u'Z') || (path[0] >= u'a' && path[0] <= u'z'))) ||
             (path[0] == u'\\' && path[1] == u'\\'));
        if (!lossy && !has_drive_or_unc) return put32(s, 0);
        DWORD cb = (DWORD)path.size() * 2;
        WORD key = 3;
        if ((hr = put32(s, cb + 6)) >= 0 && (hr = put32(s, cb)) >= 0 && (hr = put(s, &key, 2)) >= 0) hr = put(s, path.data(), cb);
        return hr;
    }
    HRESULT WINAPI TT_NOSP BindToObject(IBindCtx *bc, IMoniker *left, const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!bc || !tt_probe_com_iface(bc, 9, true)) return E_INVALIDARG;
        if (left) return E_NOTIMPL;   /* a file moniker is the leftmost part */
        return bind_to_object_body(bc, iid, out);
    }
    HRESULT WINAPI __attribute__((noinline)) bind_to_object_body(IBindCtx *bc, const GUID &iid, void **out)
    {
        GUID giid{};
        if (!tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
        /* running? */
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        IRunningObjectTable *r = nullptr;
        HRESULT rhr = E_FAIL;
        { tt::AppCall app; rhr = bc->GetRunningObjectTable(&r); }
        if (rhr >= 0 && r) {
            refs.hold(r, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            if (tt_probe_com_iface(r, 7, true)) {
                tt::IUnknown *o = nullptr;
                HRESULT hr = E_FAIL;
                { tt::AppCall app; hr = r->GetObject(this, &o); }
                refs.undo(r);
                if (hr >= 0 && o) {
                    refs.hold(o, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                    if (!tt_probe_com_iface(o, 3, true)) return E_UNEXPECTED_;
                    { tt::AppCall app; hr = o->QueryInterface(giid, out); }
                    return hr;
                }
            } else {
                refs.undo(r);
            }
        }
        GUID clsid;
        HRESULT hr = ((HRESULT (WINAPI *)(const WCHAR *, GUID *))api_raw("ole32", "GetClassFile"))((const WCHAR *)path.c_str(), &clsid);
        if (hr < 0) return hr;
        BIND_OPTS3 o = {};
        o.cbStruct = sizeof o;
        { tt::AppCall app; bc->GetBindOptions(&o); }
        IPersistFile *pf = nullptr;
        hr = ((HRESULT (WINAPI *)(const GUID *, void *, DWORD, const GUID *, void **))api_raw("ole32", "CoCreateInstance"))(
            &clsid, nullptr, o.dwClassContext ? o.dwClassContext : 0x15, &IID_IPersistFile, (void **)&pf);
        if (hr < 0) return hr;
        if (pf) refs.hold(pf, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        if (!pf || !tt_probe_com_iface(pf, 6, true)) return E_UNEXPECTED_;
        WCHAR *gpath = stage_guest_wstr(refs, path);
        if (!gpath) return E_OUTOFMEMORY;
        { tt::AppCall app; hr = pf->Load(gpath, o.grfMode); }
        if (hr >= 0) { tt::AppCall app; hr = pf->QueryInterface(giid, out); }
        if (hr >= 0) {
            tt::IUnknown *bound = nullptr;
            if (mk_peek_copy(&bound, out, sizeof bound) && bound) { tt::AppCall app; bc->RegisterObjectBound(bound); }
        }
        return hr;
    }
    HRESULT WINAPI BindToStorage(IBindCtx *bc, IMoniker *left, const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof(*out)) || !mk_poke(out, (void *)nullptr)) return E_POINTER;
        if (!bc) return E_INVALIDARG;
        if (left) return E_NOTIMPL;
        GUID giid{};
        if (!tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        if (giid == tt_stg::IID_IStorage) {
            DWORD m = bind_mode(bc);
            return ((HRESULT (WINAPI *)(const WCHAR *, void *, DWORD, void *, DWORD, void **))api_raw("ole32", "StgOpenStorage"))(
                (const WCHAR *)path.c_str(), nullptr, m, nullptr, 0, out);
        }
        if (giid == tt_stg::IID_IStream || giid == tt_stg::IID_ILockBytes) return E_FAIL;
        return BindToObject(bc, nullptr, giid, out);
    }
    HRESULT WINAPI IsEqual(IMoniker *other) override
    {
        if (!other || !tt_probe_com_iface(other, 4, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        GUID c;
        HRESULT chr = E_FAIL;
        { tt::AppCall app; chr = other->GetClassID(&c); }
        if (chr < 0 || !(c == CLSID_FileMoniker)) return S_FALSE;
        if (!tt_probe_com_iface(other, 21, true)) return E_INVALIDARG;
        WCHAR *n = nullptr;
        IBindCtx *bc = nullptr;
        ((HRESULT (WINAPI *)(DWORD, IBindCtx **))api_raw("ole32", "CreateBindCtx"))(0, &bc);
        if (bc) refs.hold(bc);
        HRESULT dhr = E_FAIL;
        if (bc) { tt::AppCall app; dhr = other->GetDisplayName(bc, nullptr, &n); }
        size_t nlen = 0;
        bool eq = bc && dhr >= 0 && n && tt_safe_cwcsnlen(n, 32768, &nlen) && ieq(ustr((const char16_t *)n, nlen), display());
        if (dhr >= 0 && n) tt_CoTaskMemFree(n);
        return eq ? S_OK : S_FALSE;
    }
    /* the longest common run of path components ("C:", "\", "dir", ...), compared case-insensitively;
     * any other kind of moniker goes through the generic MonikerCommonPrefixWith */
    HRESULT WINAPI CommonPrefixWith(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        if (!other) return E_INVALIDARG;
        auto o = ours<FileMoniker>(other);
        if (!o) return ((HRESULT (WINAPI *)(IMoniker *, IMoniker *, IMoniker **))api_raw("ole32", "MonikerCommonPrefixWith"))(static_cast<IMoniker *>(this), other, out);
        if (IsEqual(other) == S_OK) {
            AddRef();
            if (!mk_poke(out, static_cast<IMoniker *>(this))) { Release(); return E_POINTER; }
            return MK_S_US;
        }
        auto split = [](const ustr &p) {
            std::vector<ustr> v;
            for (size_t i = 0; i < p.size();) {
                if (p[i] == u'\\') { v.push_back(u"\\"); i++; continue; }
                size_t j = p.find(u'\\', i);
                if (j == ustr::npos) j = p.size();
                v.push_back(p.substr(i, j - i));
                i = j;
            }
            return v;
        };
        std::vector<ustr> a = split(display()), b = split(o->display());
        size_t k = 0;
        while (k < a.size() && k < b.size() && ieq(a[k], b[k])) k++;
        if (!k) return MK_E_NOPREFIX;
        if (k == a.size()) {
            AddRef();
            if (!mk_poke(out, static_cast<IMoniker *>(this))) { Release(); return E_POINTER; }
            return MK_S_ME;
        }
        if (k == b.size()) return return_him(other, out);
        ustr common;
        for (size_t i = 0; i < k; i++) common += a[i];
        bool all_bs = !common.empty();
        for (char16_t ch : common) if (ch != u'\\') { all_bs = false; break; }
        if (all_bs && common.size() >= 2) return MK_E_NOPREFIX;
        /* Win11 26100 (S136-RP-01): when mismatching leaf segments share >= 1 leading char,
         * char-by-char backtracking omits the trailing '\' except on a root (C:\, \, \\srv\sh\). */
        if (common.size() > 1 && common.back() == u'\\' &&
            !a[k].empty() && !b[k].empty() && up(a[k][0]) == up(b[k][0]) &&
            tt_win_path_root_len(common.c_str(), common.size()) != (ptrdiff_t)common.size())
            common.pop_back();
        return ((HRESULT (WINAPI *)(const WCHAR *, IMoniker **))api_raw("ole32", "CreateFileMoniker"))((const WCHAR *)common.c_str(), out);
    }
    HRESULT WINAPI RelativePathTo(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        if (!other || !tt_probe_com_iface(other, 3, true)) return E_INVALIDARG;
        auto o = ours<FileMoniker>(other);
        if (!o) return return_him(other, out);
        auto split_segs = [](const ustr &p, bool &is_unc, bool &rooted) {
            std::vector<ustr> v;
            size_t i = 0;
            is_unc = (p.size() >= 2 && (p[0] == u'\\' || p[0] == u'/') && (p[1] == u'\\' || p[1] == u'/'));
            rooted = !is_unc && !p.empty() && (p[0] == u'\\' || p[0] == u'/');
            while (i < p.size()) {
                while (i < p.size() && (p[i] == u'\\' || p[i] == u'/')) i++;
                if (i >= p.size()) break;
                size_t j = i;
                while (j < p.size() && p[j] != u'\\' && p[j] != u'/') j++;
                v.push_back(p.substr(i, j - i));
                i = j;
            }
            return v;
        };
        auto is_drive_path = [](const ustr &p) {
            return p.size() >= 2 && ((p[0] >= u'A' && p[0] <= u'Z') || (p[0] >= u'a' && p[0] <= u'z')) && p[1] == u':';
        };
        bool unc_a = false, unc_b = false, rooted_a = false, rooted_b = false;
        std::vector<ustr> a = split_segs(path, unc_a, rooted_a), b = split_segs(o->path, unc_b, rooted_b);
        bool abs_a = (anti == 0) && (unc_a || rooted_a || is_drive_path(path));
        bool abs_b = (o->anti == 0) && (unc_b || rooted_b || is_drive_path(o->path));
        if (abs_a != abs_b || unc_a != unc_b || rooted_a != rooted_b) return return_him(other, out);
        size_t total_anti = 0, start_b = 0;
        if (anti != o->anti) {
            /* Relative monikers with differing leading ".." counts: ascending further from `this`
             * requires a shared leading ".." prefix (anti > 0 && anti < o->anti); when anti == 0
             * (e.g. "a\b" vs "..\c") there is no common prefix -> MK_S_HIM (Win11 26100).
             * `this` is a file path unless trailing-slash, so exclude the leaf segment. */
            if (anti == 0 || anti > o->anti) return return_him(other, out);
            bool dir_a = !path.empty() && (path.back() == u'\\' || path.back() == u'/');
            size_t dirs_a = a.empty() ? 0 : (dir_a ? a.size() : a.size() - 1);
            total_anti = dirs_a + (size_t)(o->anti - anti);
            start_b = 0;
        } else {
            size_t k = 0;
            while (k < a.size() && k < b.size() && ieq(a[k], b[k])) k++;
            size_t min_prefix = anti ? 0 : unc_a ? 2 : 1;   /* the shared leading ".." are a common prefix */
            if (k < min_prefix) return return_him(other, out);
            total_anti = a.size() - k;
            start_b = k;
        }
        if (total_anti > 0xFFFFu) return return_him(other, out);
        FileMoniker *m = new (std::nothrow) FileMoniker();
        if (!m) return E_OUTOFMEMORY;
        m->anti = (WORD)total_anti;
        for (size_t i = start_b; i < b.size(); i++) {
            if (!m->path.empty()) m->path += u'\\';
            m->path += b[i];
        }
        if (!m->publish()) { m->Release(); return E_OUTOFMEMORY; }
        IMoniker *res = m;
        if (!tt_probe_poke_copy(out, &res, sizeof res)) { m->Release(); return E_POINTER; }
        return S_OK;
    }
    ustr display() const
    {
        ustr d;
        for (WORD i = 0; i < anti; i++) d += u"..\\";
        return d + path;
    }
    /* the path's hash plus the ".." count (Win11 26100: ..\up\file hashes as up\file + 1) */
    HRESULT WINAPI Hash(DWORD *h) override
    {
        if (!h) return E_POINTER;
        DWORD hv = hash_of(path) + anti;
        return tt_probe_poke_copy(h, &hv, sizeof hv) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetTimeOfLastChange(IBindCtx *bc, IMoniker *left, void *t) override
    {
        if (!bc || !t) return E_INVALIDARG;
        if (!tt_mem_writable(t, sizeof(FILETIME))) return E_POINTER;
        if (MonikerBase<FileMoniker>::GetTimeOfLastChange(bc, left, t) >= 0) return S_OK;
        /* not running: the file's time */
        struct WFAD { DWORD attr; FILETIME c, a, w; DWORD hi, lo; } d;
        if (!((BOOL (WINAPI *)(const WCHAR *, int, WFAD *))api_raw("kernel32", "GetFileAttributesExW"))((const WCHAR *)path.c_str(), 0, &d))
            return MK_E_NOOBJECT;
        return tt_probe_poke_copy(t, &d.w, sizeof d.w) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI ComposeWith(IMoniker *right, BOOL only_not_generic, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        if (!right) return E_INVALIDARG;
        if (auto r = ours<FileMoniker>(right)) {
            /* Windows CFileMoniker::ComposeWith rejects an absolute right-hand path with MK_E_SYNTAX. */
            if (r->anti == 0 && ((!r->path.empty() && (r->path[0] == u'\\' || r->path[0] == u'/')) ||
                                 (r->path.size() > 1 && r->path[1] == u':')))
                return MK_E_SYNTAX;
            /* file + file: the paths join; ".." of the right one eat our trailing components,
             * and for relative left monikers any leftover ".." accumulate into m->anti. */
            bool left_abs = (anti == 0) &&
                ((!path.empty() && (path[0] == u'\\' || path[0] == u'/')) ||
                 (path.size() >= 2 && ((path[0] >= u'A' && path[0] <= u'Z') || (path[0] >= u'a' && path[0] <= u'z')) && path[1] == u':'));
            ustr base = path;
            WORD out_anti = anti;
            for (WORD i = 0; i < r->anti; i++) {
                if (!base.empty() && base.back() == u'\\') base.pop_back();   /* a trailing separator is no component */
                if (base.empty()) {
                    if (!left_abs && out_anti < 0xFFFFu) out_anti++;
                    else break;
                    continue;
                }
                size_t k = base.find_last_of(u'\\');
                if (k == ustr::npos) base.clear();
                else base.resize(k);
            }
            FileMoniker *m = new (std::nothrow) FileMoniker();
            if (!m) return E_OUTOFMEMORY;
            m->anti = out_anti;
            /* C:\dir\ + a: one separator; an empty right path adds none (Win11 26100: ..\rel\a.txt + "" is ..\rel\a.txt) */
            m->path = base.empty() || r->path.empty() ? base + r->path : base.back() == u'\\' ? base + r->path : base + u"\\" + r->path;
            if (!m->publish()) { m->Release(); return E_OUTOFMEMORY; }
            IMoniker *res = m;
            if (!tt_probe_poke_copy(out, &res, sizeof res)) { m->Release(); return E_POINTER; }
            return S_OK;
        }
        return MonikerBase<FileMoniker>::ComposeWith(right, only_not_generic, out);
    }
    HRESULT WINAPI GetDisplayName(IBindCtx *bc, IMoniker *left, WCHAR **out) override
    {
        (void)left;
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        if (!bc) return E_INVALIDARG;
        WCHAR *s = co_wstr(display());
        if (!s) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(out, &s, sizeof s)) { tt_CoTaskMemFree(s); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI ParseDisplayName(IBindCtx *bc, IMoniker *left, WCHAR *name, ULONG *eaten, IMoniker **out) override;
    HRESULT get_comparison_data(BYTE *data, ULONG max, ULONG *got)
    {
        if (!data || !got) return E_POINTER;
        ustr d = display();
        size_t wbytes = 0, total = 0;
        if (!tt::checked_mul(d.size() + 1, sizeof(WCHAR), &wbytes) ||
            !tt::checked_add(sizeof(GUID), wbytes, &total) || total > UINT32_MAX)
            return E_OUTOFMEMORY;
        ULONG need = (ULONG)total;
        if (!tt_mem_writable(got, sizeof(*got)) || (max >= need && !tt_mem_writable(data, need)))
            return E_POINTER;
        if (!mk_poke(got, need)) return E_POINTER;
        if (max < need) return E_OUTOFMEMORY;
        for (size_t i = 0; i < d.size(); i++) d[i] = up(d[i]);
        return (mk_poke_copy(data, &CLSID_FileMoniker, sizeof(GUID)) &&
                mk_poke_copy(data + sizeof(GUID), d.c_str(), wbytes))
                   ? S_OK
                   : E_POINTER;
    }
    HRESULT WINAPI IsSystemMoniker(DWORD *k) override { return (k && mk_poke(k, (DWORD)MKSYS_FILEMONIKER)) ? S_OK : E_POINTER; }
};

/* ------------------------------------------------------------------ item moniker */

class ItemMoniker final : public MonikerBase<ItemMoniker> {
public:
    static const GUID &cls() { return CLSID_ItemMoniker; }
    ustr delim, item;
    bool has_delim = true, has_item = true;
    HRESULT WINAPI GetClassID(GUID *c) override { if (!c || !tt_mem_writable(c, sizeof(*c)) || !mk_poke_copy(c, &CLSID_ItemMoniker, sizeof(*c))) return E_POINTER; return S_OK; }
    HRESULT WINAPI Load(void *stm) override
    {
        IStream *s = (IStream *)stm;
        if (!s) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        struct LoadState { tt::TryBuf raw[2]; };
        LoadState *ls = new (std::nothrow) LoadState();
        if (!ls) return E_OUTOFMEMORY;
        refs.hold(ls, [](void *p) { delete static_cast<LoadState *>(p); });
        /* the delimiter: ANSI, then Unicode if the count says there is more; the item likewise */
        bool present[2] = { false, false };
        for (int k = 0; k < 2; k++) {
            DWORD n = 0;
            HRESULT hr = get32(s, &n);
            if (hr < 0) return hr;
            present[k] = (n != 0);
            if (n && (hr = read_stream_buf(s, n, ls->raw[k])) < 0) return hr;
        }
        /* All guest IStream AppCalls finished; decode into C++ strings safely */
        ustr parts[2];
        for (int k = 0; k < 2; k++) {
            const char *bd = ls->raw[k].data();
            size_t n = ls->raw[k].size();
            if (!n) continue;
            size_t alen = strnlen(bd, n);
            if (alen + 1 < n) {
                /* Unicode follows the ANSI string inside the counted bytes */
                size_t w = (n - alen - 1) / 2;
                if (!tt::try_str_reset_resize(parts[k], w)) return E_OUTOFMEMORY;
                if (w) memcpy(parts[k].data(), bd + alen + 1, w * 2);
                while (!parts[k].empty() && !parts[k].back()) parts[k].pop_back();
            } else {
                if (!try_from_ansi(bd, alen, parts[k])) return E_OUTOFMEMORY;
            }
        }
        delim = std::move(parts[0]); item = std::move(parts[1]);
        has_delim = present[0]; has_item = present[1];
        return S_OK;
    }
    HRESULT WINAPI Save(void *stm, BOOL) override
    {
        IStream *s = (IStream *)stm;
        if (!s) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        tt::TryBuf *b = new (std::nothrow) tt::TryBuf();
        if (!b) return E_OUTOFMEMORY;
        refs.hold(b, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        const ustr *ps[2] = { &delim, &item };
        bool pres[2] = { has_delim || !delim.empty(), has_item || !item.empty() };
        for (int k = 0; k < 2; k++) {
            if (!pres[k]) {
                HRESULT hr = put32(s, 0);
                if (hr < 0) return hr;
                continue;
            }
            {
                bool lossy = false;
                std::string a = to_ansi(*ps[k], &lossy);
                *b = tt::TryBuf();
                char nul = 0;
                if (!b->append(a.data(), a.size()) || !b->append(&nul, 1)) return E_OUTOFMEMORY;
                if (lossy && !b->append(ps[k]->data(), ps[k]->size() * 2)) return E_OUTOFMEMORY;
            }
            HRESULT hr = put32(s, (DWORD)b->size());
            if (hr >= 0) hr = put(s, b->data(), (ULONG)b->size());
            if (hr < 0) return hr;
        }
        return S_OK;
    }
    HRESULT WINAPI GetSizeMax(ULONGLONG *n) override
    {
        if (!n) return E_POINTER;
        ULONGLONG sz = sizeof(GUID) + 2 * sizeof(DWORD) + 2;
        if (has_delim || !delim.empty()) sz += (delim.size() + 1) * 4;
        if (has_item || !item.empty()) sz += (item.size() + 1) * 4;
        return mk_poke_u64(n, sz) ? S_OK : E_POINTER;
    }
    HRESULT container(IBindCtx *bc, IMoniker *left, IOleItemContainer **c)
    {
        *c = nullptr;
        if (!left || !tt_probe_com_iface(left, 9, true)) return E_INVALIDARG;
        GUID giid = IID_IOleItemContainer;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = left->BindToObject(bc, nullptr, giid, (void **)c); }
        return hr;
    }
    static DWORD item_bind_speed(IBindCtx *bc)
    {
        BIND_OPTS3 o = {};
        o.cbStruct = sizeof o;
        if (!bc || !tt_probe_com_iface(bc, 8, true)) return 1 /* BINDSPEED_INDEFINITE */;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = bc->GetBindOptions(&o); }
        if (hr < 0 || o.dwTickCountDeadline == 0)
            return 1 /* BINDSPEED_INDEFINITE */;
        return o.dwTickCountDeadline < 2500 ? 3 /* BINDSPEED_IMMEDIATE */ : 2 /* BINDSPEED_MODERATE */;
    }
    HRESULT WINAPI BindToObject(IBindCtx *bc, IMoniker *left, const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        if (!bc) return E_INVALIDARG;
        GUID giid{};
        if (!tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        IOleItemContainer *c = nullptr;
        HRESULT hr = container(bc, left, &c);
        if (hr < 0) return hr;
        if (c) refs.hold(c, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        if (!c || !tt_probe_com_iface(c, 7, true)) return E_UNEXPECTED_;
        DWORD spd = item_bind_speed(bc);
        WCHAR *gitem = stage_guest_wstr(refs, item);
        if (!gitem) return E_OUTOFMEMORY;
        { tt::AppCall app; hr = c->GetObject(gitem, spd, bc, giid, out); }
        return hr;
    }
    HRESULT WINAPI BindToStorage(IBindCtx *bc, IMoniker *left, const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof(*out)) || !mk_poke(out, (void *)nullptr)) return E_POINTER;
        if (!bc) return E_INVALIDARG;
        GUID giid{};
        if (!tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        IOleItemContainer *c = nullptr;
        HRESULT hr = container(bc, left, &c);
        if (hr < 0) return hr;
        if (c) refs.hold(c, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        if (!c || !tt_probe_com_iface(c, 8, true)) return E_UNEXPECTED_;
        WCHAR *gitem = stage_guest_wstr(refs, item);
        if (!gitem) return E_OUTOFMEMORY;
        { tt::AppCall app; hr = c->GetObjectStorage(gitem, bc, giid, out); }
        return hr;
    }
    HRESULT WINAPI GetTimeOfLastChange(IBindCtx *bc, IMoniker *left, void *t) override
    {
        if (!bc || !t) return E_INVALIDARG;
        if (!tt_mem_writable(t, 8)) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        if (left) {
            if (!tt_probe_com_iface(left, 17, true)) return E_INVALIDARG;
            IMoniker *full = nullptr;
            HRESULT chr = E_FAIL;
            { tt::AppCall app; chr = left->ComposeWith(this, FALSE, &full); }
            if (chr >= 0 && full) {
                refs.hold(full, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                IRunningObjectTable *r = rot();
                HRESULT hr = MK_E_UNAVAILABLE;
                if (r && tt_probe_com_iface(r, 9, true)) { tt::AppCall app; hr = r->GetTimeOfLastChange(full, (FILETIME *)t); }
                refs.undo(full);
                if (hr >= 0) return hr;
            }
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = left->GetTimeOfLastChange(bc, nullptr, t); }
            return hr;
        }
        IRunningObjectTable *r = rot();
        if (r && tt_probe_com_iface(r, 9, true)) {
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = r->GetTimeOfLastChange(static_cast<IMoniker *>(this), (FILETIME *)t); }
            if (hr >= 0) return S_OK;
        }
        return MK_E_NOTBINDABLE;
    }
    HRESULT WINAPI IsRunning(IBindCtx *bc, IMoniker *left, IMoniker *newly) override
    {
        if (!bc) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        if (!left) {
            if (newly) return IsEqual(newly) == S_OK ? S_OK : S_FALSE;
            IRunningObjectTable *r = rot();
            if (!r || !tt_probe_com_iface(r, 6, true)) return S_FALSE;
            HRESULT hr = S_FALSE;
            { tt::AppCall app; hr = r->IsRunning(static_cast<IMoniker *>(this)); }
            return hr;
        }
        if (!tt_probe_com_iface(left, 16, true)) return E_INVALIDARG;
        /* the container must be running itself before its item is asked (Windows: its S_FALSE or error as is) */
        HRESULT hr = S_FALSE;
        { tt::AppCall app; hr = left->IsRunning(bc, nullptr, nullptr); }
        if (hr != S_OK) return hr;
        IOleItemContainer *c = nullptr;
        GUID giid = IID_IOleItemContainer;
        { tt::AppCall app; hr = left->BindToObject(bc, nullptr, giid, (void **)&c); }
        if (hr < 0 || !c) return hr == E_NOINTERFACE ? S_FALSE : (hr < 0 ? hr : S_FALSE);
        refs.hold(c, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        if (!tt_probe_com_iface(c, 9, true)) return E_UNEXPECTED_;
        WCHAR *gitem = stage_guest_wstr(refs, item);
        if (!gitem) return E_OUTOFMEMORY;
        { tt::AppCall app; hr = c->IsRunning(gitem); }
        return hr;
    }
    HRESULT WINAPI RelativePathTo(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        if (!other) return E_INVALIDARG;
        return MK_E_NOTBINDABLE;
    }
    HRESULT WINAPI IsEqual(IMoniker *other) override
    {
        if (!other) return E_INVALIDARG;
        auto o = ours<ItemMoniker>(other);
        return o && ieq(o->item, item) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Hash(DWORD *h) override { return (h && mk_poke(h, hash_of(item))) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetDisplayName(IBindCtx *bc, IMoniker *left, WCHAR **out) override
    {
        (void)left;
        if (!out || !zero_out(out, sizeof(*out))) return E_POINTER;
        if (!bc) return E_INVALIDARG;
        WCHAR *s = co_wstr(delim + item);
        if (!s) return E_OUTOFMEMORY;
        if (!mk_poke(out, s)) { tt_CoTaskMemFree(s); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI ParseDisplayName(IBindCtx *bc, IMoniker *left, WCHAR *name, ULONG *eaten, IMoniker **out) override
    {
        if (!out || !eaten) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof(*out)) || !tt_mem_writable(eaten, sizeof(*eaten))) return E_POINTER;
        if (!mk_poke(out, (IMoniker *)nullptr) || !mk_poke(eaten, (ULONG)0)) return E_POINTER;
        if (!left || !name) return MK_E_SYNTAX;
        if (!tt_mem_readable(name, sizeof(WCHAR))) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        IOleItemContainer *c = nullptr;
        HRESULT hr = container(bc, left, &c);
        if (hr < 0) return hr;
        if (c) refs.hold(c, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        if (!c || !tt_probe_com_iface(c, 7, true)) return E_UNEXPECTED_;
        IParseDisplayName *pdn = nullptr;
        DWORD spd = item_bind_speed(bc);
        WCHAR *gitem = stage_guest_wstr(refs, item);
        if (!gitem) return E_OUTOFMEMORY;
        GUID giid = IID_IParseDisplayName;
        { tt::AppCall app; hr = c->GetObject(gitem, spd, bc, giid, (void **)&pdn); }
        if (hr >= 0 && pdn) refs.hold(pdn, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        refs.undo(c);
        if (hr < 0 || !pdn) return hr;
        if (!tt_probe_com_iface(pdn, 4, true)) return E_UNEXPECTED_;
        { tt::AppCall app; hr = pdn->ParseDisplayName(bc, name, eaten, out); }
        return hr;
    }
    HRESULT TT_NOSP get_comparison_data(BYTE *data, ULONG max, ULONG *got)
    {
        if (!data || !got) return E_POINTER;
        size_t chars = 0, wbytes = 0, total = 0;
        if (!tt::checked_add(delim.size(), item.size(), &chars) ||
            !tt::checked_add(chars, (size_t)1, &chars) ||
            !tt::checked_mul(chars, sizeof(WCHAR), &wbytes) ||
            !tt::checked_add(sizeof(GUID), wbytes, &total) || total > UINT32_MAX)
            return E_OUTOFMEMORY;
        ULONG need = (ULONG)total;
        /* Probe got (and data pages when writing) via WINAPI helpers so ROTData::GetComparisonData stays 0-spill. */
        uint32_t saved_got = 0;
        if (!mk_peek_copy(&saved_got, got, sizeof(saved_got)) || !mk_poke(got, saved_got))
            return E_POINTER;
        if (max < need) return mk_poke(got, need) ? E_OUTOFMEMORY : E_POINTER;
        if ((uintptr_t)data + need < (uintptr_t)data) return E_POINTER;
        for (size_t p = 0; p < need; ) {
            uint8_t b = 0;
            if (!mk_peek_copy(&b, data + p, 1) || !mk_poke_copy(data + p, &b, 1)) return E_POINTER;
            size_t rem = need - 1u - p;
            if (!rem) break;
            p += rem < 4096u ? rem : 4096u;
        }
        if (!mk_poke_copy(data, &CLSID_ItemMoniker, sizeof(GUID))) return E_POINTER;
        WCHAR chunk[64];
        size_t off = sizeof(GUID);
        const char16_t *dp = delim.data(), *ip = item.data();
        size_t dlen = delim.size(), ilen = item.size();
        for (size_t i = 0; i < chars; ) {
            size_t k = 0;
            while (k < 64 && i < chars) {
                char16_t ch = (i < dlen) ? dp[i] : (i < dlen + ilen ? ip[i - dlen] : 0);
                chunk[k++] = ch ? (WCHAR)up(ch) : 0;
                i++;
            }
            if (!mk_poke_copy(data + off, chunk, k * sizeof(WCHAR))) return E_POINTER;
            off += k * sizeof(WCHAR);
        }
        return mk_poke(got, need) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsSystemMoniker(DWORD *k) override { return (k && mk_poke(k, (DWORD)MKSYS_ITEMMONIKER)) ? S_OK : E_POINTER; }
};

/* ------------------------------------------------------------------ anti moniker */

class AntiMoniker final : public MonikerBase<AntiMoniker> {
public:
    static const GUID &cls() { return CLSID_AntiMoniker; }
    DWORD count = 1;
    HRESULT WINAPI GetClassID(GUID *c) override { if (!c || !tt_mem_writable(c, sizeof(*c)) || !mk_poke_copy(c, &CLSID_AntiMoniker, sizeof(*c))) return E_POINTER; return S_OK; }
    HRESULT WINAPI Load(void *stm) override
    {
        DWORD n;
        HRESULT hr = get32((IStream *)stm, &n);
        if (hr < 0) return hr;
        count = n;
        return S_OK;
    }
    HRESULT WINAPI Save(void *stm, BOOL) override { return put32((IStream *)stm, count); }
    HRESULT WINAPI GetSizeMax(ULONGLONG *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        uint32_t *p = reinterpret_cast<uint32_t *>(n);
        return (mk_poke(p, (uint32_t)20u) && mk_poke(p + 1, (uint32_t)0u)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI BindToObject(IBindCtx *, IMoniker *, const GUID &, void **out) override { if (out && !mk_poke(out, (void *)nullptr)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI BindToStorage(IBindCtx *, IMoniker *, const GUID &, void **out) override { if (out && !mk_poke(out, (void *)nullptr)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI ComposeWith(IMoniker *right, BOOL only_not_generic, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        if (!right) return E_INVALIDARG;
        if (only_not_generic) return MK_E_NEEDGENERIC;
        return make_composite(static_cast<IMoniker *>(this), right, out);
    }
    HRESULT WINAPI CommonPrefixWith(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!mk_poke(out, (IMoniker *)nullptr)) return E_POINTER;
        if (!other) return E_INVALIDARG;
        auto o = ours<AntiMoniker>(other);
        if (!o) return MK_E_NOPREFIX;
        if (count <= o->count) {
            AddRef();
            if (!mk_poke(out, static_cast<IMoniker *>(this))) { Release(); return E_POINTER; }
            return count == o->count ? MK_S_US : MK_S_ME;
        }
        return return_him(other, out);
    }
    HRESULT WINAPI RelativePathTo(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        if (!other || !tt_probe_com_iface(other, 3, true)) return E_INVALIDARG;
        return return_him(other, out);
    }
    HRESULT WINAPI GetTimeOfLastChange(IBindCtx *, IMoniker *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI IsEqual(IMoniker *other) override
    {
        if (!other) return E_INVALIDARG;
        auto o = ours_ms<AntiMoniker>(other);
        return o && o->count == count ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Hash(DWORD *h) override { if (!h) return E_POINTER; return mk_poke(h, 0x80000000u | count) ? S_OK : E_POINTER; }
    HRESULT WINAPI Inverse(IMoniker **out) override { if (out && !mk_poke(out, (IMoniker *)nullptr)) return E_POINTER; return MK_E_NOINVERSE; }
    HRESULT WINAPI GetDisplayName(IBindCtx *bc, IMoniker *, WCHAR **out) override
    {
        if (!out || !zero_out(out, sizeof(*out))) return E_POINTER;
        if (!bc) return E_INVALIDARG;
        size_t chars = 0, n1 = 0, bytes = 0;
        if (!tt::checked_mul((size_t)count, (size_t)3u, &chars) ||
            !tt::checked_add(chars, (size_t)1u, &n1) ||
            !tt::checked_mul(n1, sizeof(WCHAR), &bytes))
            return E_OUTOFMEMORY;
        ustr d;
        if (chars && !tt::try_str_reserve(d, chars)) return E_OUTOFMEMORY;
        for (DWORD i = 0; i < count; i++) d += u"\\..";
        WCHAR *res = co_wstr(d);
        if (!res) return E_OUTOFMEMORY;
        if (!mk_poke(out, res)) { tt_CoTaskMemFree(res); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI ParseDisplayName(IBindCtx *, IMoniker *, WCHAR *, ULONG *eaten, IMoniker **out) override
    {
        if ((out && !tt_mem_writable(out, sizeof(*out))) ||
            (eaten && !tt_mem_writable(eaten, sizeof(*eaten))))
            return E_POINTER;
        if (out && !mk_poke(out, (IMoniker *)nullptr)) return E_POINTER;
        if (eaten && !mk_poke(eaten, (ULONG)0)) return E_POINTER;
        return E_NOTIMPL;
    }
    HRESULT get_comparison_data(BYTE *data, ULONG max, ULONG *got)
    {
        if (!data || !got) return E_POINTER;
        ULONG need = (ULONG)(sizeof(GUID) + sizeof(DWORD));
        if (!tt_mem_writable(got, sizeof(*got)) || (max >= need && !tt_mem_writable(data, need)))
            return E_POINTER;
        if (!mk_poke(got, need)) return E_POINTER;
        if (max < need) return E_OUTOFMEMORY;
        return (mk_poke_copy(data, &CLSID_AntiMoniker, sizeof(GUID)) &&
                mk_poke(reinterpret_cast<uint32_t *>(data + sizeof(GUID)), (uint32_t)count))
                   ? S_OK
                   : E_POINTER;
    }
    HRESULT WINAPI IsSystemMoniker(DWORD *k) override { if (!k) return E_POINTER; return mk_poke(k, (DWORD)MKSYS_ANTIMONIKER) ? S_OK : E_POINTER; }
};

DWORD anti_count(IMoniker *m) { auto a = ours<AntiMoniker>(m); return a ? a->count : 1; }
HRESULT anti_create(DWORD n, IMoniker **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    AntiMoniker *a = new (std::nothrow) AntiMoniker();
    if (!a) return E_OUTOFMEMORY;
    a->count = n;
    if (!a->publish()) { a->Release(); return E_OUTOFMEMORY; }
    IMoniker *res = a;
    if (!mk_poke_copy(out, &res, sizeof(res))) { a->Release(); return E_POINTER; }
    return S_OK;
}

/* ------------------------------------------------------------------ generic composite */

void rel_moniker_safe(void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }

class MonikerEnum final : public IEnumMoniker {
    LONG refs_ = 1;
public:
    std::vector<IMoniker *> list;
    size_t at = 0;
    ~MonikerEnum() = default;
    static void destroy(void *p)
    {
        auto *self = static_cast<MonikerEnum *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo rearm(self, destroy);
            while (!self->list.empty()) {
                IMoniker *cur = self->list.back();
                self->list.pop_back();
                if (cur) tt::com_release_safe(cur);
            }
            rearm.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = tt_com_qi_check1(piid, out, &IID_IEnumMoniker_, true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<IEnumMoniker *>(this), static_cast<IEnumMoniker *>(this));
    }
    HRESULT WINAPI Next(ULONG n, IMoniker **out, ULONG *fetched) override
    {
        if (!out) return E_INVALIDARG;
        if (fetched && !tt_probe_write_obj(fetched)) return E_POINTER;
        if (n == 0) {
            if (!tt_probe_write_obj(out)) return E_POINTER;
            if (!mk_poke(out, (IMoniker *)nullptr)) return E_POINTER;
            if (fetched && !mk_poke(fetched, (ULONG)0)) return E_POINTER;
            return S_OK;
        }
        if (!tt_probe_write_array(out, n, sizeof(IMoniker *))) return E_POINTER;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        tt::CallRefs item_refs;
        size_t start_at = at;
        ULONG k = 0;
        for (; k < n && at < list.size(); k++, at++) {
            IMoniker *item = list[at];
            if (tt_probe_com_iface(item, 3, true)) {
                { tt::AppCall app; item->AddRef(); }
                item_refs.hold(item, rel_moniker_safe);
            }
            if (!mk_poke(out + k, item)) {
                at = start_at;
                for (ULONG j = 0; j < k; j++) mk_poke(out + j, (IMoniker *)nullptr);
                if (fetched) mk_poke(fetched, (ULONG)0);
                return E_POINTER;
            }
        }
        if (fetched && !mk_poke(fetched, k)) {
            at = start_at;
            for (ULONG j = 0; j < k; j++) mk_poke(out + j, (IMoniker *)nullptr);
            return E_POINTER;
        }
        for (ULONG j = 0; j < k; j++) item_refs.give(list[start_at + j]);
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override { size_t left = list.size() - at; if (n > left) { at = list.size(); return S_FALSE; } at += n; return S_OK; }
    HRESULT WINAPI Reset() override { at = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumMoniker **out) override
    {
        /* Win11 26100 parity (wave_904, ole32:moniker): CompositeMoniker's IEnumMoniker::Clone returns E_NOTIMPL. */
        if (!out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        return E_NOTIMPL;
    }
};

static tt::FiberVal<int> comp_load_depth;
static tt::FiberVal<int> comp_unm_depth;

class CompositeMoniker final : public MonikerBase<CompositeMoniker> {
public:
    static const GUID &cls() { return CLSID_CompositeMoniker; }
    std::vector<IMoniker *> parts;   /* two or more, none a composite */
    ~CompositeMoniker() = default;
    static void destroy(void *p)
    {
        auto *self = static_cast<CompositeMoniker *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo rearm(self, destroy);
            while (!self->parts.empty()) {
                IMoniker *cur = self->parts.back();
                self->parts.pop_back();
                if (cur) tt::com_release_safe(cur);
            }
            rearm.end();
        }
        delete self;
    }
    void destroy_self() { destroy(this); }
    HRESULT WINAPI GetClassID(GUID *c) override { if (!c || !tt_mem_writable(c, sizeof(*c)) || !mk_poke_copy(c, &CLSID_CompositeMoniker, sizeof(*c))) return E_POINTER; return S_OK; }
    static void drain_moniker_vec(void *p)
    {
        auto *v = static_cast<std::vector<IMoniker *> *>(p);
        if (!v) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo rearm(v, drain_moniker_vec);
            while (!v->empty()) {
                IMoniker *cur = v->back();
                v->pop_back();
                if (cur) tt::com_release_safe(cur);
            }
            rearm.end();
        }
        delete v;
    }
    static void drain_moniker_trybuf(void *p)
    {
        auto *tb = static_cast<tt::TryBuf *>(p);
        if (!tb) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo rearm(tb, drain_moniker_trybuf);
            while (tb->size() >= sizeof(IMoniker *)) {
                const size_t nsz = tb->size() - sizeof(IMoniker *);
                IMoniker *cur = nullptr;
                memcpy(&cur, tb->data() + nsz, sizeof cur);
                tb->resize(nsz);
                if (cur) rel_moniker_safe(cur);
            }
            rearm.end();
        }
        delete tb;
    }
    HRESULT WINAPI Load(void *stm) override
    {
        IStream *s = (IStream *)stm;
        if (!s) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        DWORD n = 0;
        HRESULT hr = get32(s, &n);
        if (hr < 0) return hr;
        if (n < 2) return E_INVALIDARG;   /* a composite has two parts or more */
        typedef HRESULT (WINAPI *lfs_t)(IStream *, const GUID *, void **);
        const lfs_t lfs = (lfs_t)api_raw("ole32", "OleLoadFromStream");
        auto *old_parts = new (std::nothrow) std::vector<IMoniker *>();
        if (!old_parts) return E_OUTOFMEMORY;
        old_parts->swap(parts);
        refs.hold(old_parts, drain_moniker_vec);
        refs.undo(old_parts);
        /* nested composites in a hostile stream: bounded depth */
        if (comp_load_depth.get() >= 32) return E_INVALIDARG;
        bool bumped = comp_load_depth.inc();
        tt::UnwindUndo depth_u(bumped ? (void *)1 : nullptr, [](void *p) { if (p) comp_load_depth.dec(); }, false);
        auto *loaded = new (std::nothrow) tt::TryBuf();
        if (!loaded) { depth_u.end(); if (bumped) comp_load_depth.dec(); return E_OUTOFMEMORY; }
        refs.hold(loaded, drain_moniker_trybuf);
        for (DWORD i = 0; i < n && hr >= 0; i++) {
            IMoniker *m = nullptr;
            if ((hr = lfs(s, &IID_IMoniker, (void **)&m)) >= 0 && m) {
                if (!loaded->append(&m, sizeof m)) {
                    rel_moniker_safe(m);
                    hr = E_OUTOFMEMORY;
                    break;
                }
            }
        }
        depth_u.end();
        if (bumped) comp_load_depth.dec();
        if (hr < 0) return hr;
        const size_t cnt = loaded->size() / sizeof(IMoniker *);
        parts.clear();
        if (cnt) {
            IMoniker *const *arr = reinterpret_cast<IMoniker *const *>(loaded->data());
            parts.assign(arr, arr + cnt);
        }
        *loaded = tt::TryBuf();
        return S_OK;
    }
    HRESULT WINAPI Save(void *stm, BOOL clear) override
    {
        if (parts.size() < 2) return E_OUTOFMEMORY;
        if (!stm) return E_INVALIDARG;
        IStream *s = (IStream *)stm;
        HRESULT hr = put32(s, (DWORD)parts.size());
        typedef HRESULT (WINAPI *ost_t)(tt::IUnknown *, IStream *);
        const ost_t ost = (ost_t)api_raw("ole32", "OleSaveToStream");
        (void)clear;
        for (IMoniker *m : parts) if (hr >= 0) hr = ost(m, s);
        return hr;
    }
    HRESULT WINAPI GetSizeMax(ULONGLONG *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        if (parts.size() < 2) return E_OUTOFMEMORY;
        tt::CallRefs self;
        AddRef();
        self.hold(static_cast<IMoniker *>(this));
        ULONGLONG total = sizeof(GUID) + sizeof(DWORD);
        for (IMoniker *m : parts) {
            if (!tt_probe_com_iface(m, 8, true)) return E_UNEXPECTED_;
            ULONGLONG s = 0;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = m->GetSizeMax(&s); }
            if (hr < 0) return hr;
            total += sizeof(GUID) + s;
        }
        return mk_poke_copy(n, &total, sizeof total) ? S_OK : E_POINTER;
    }
    HRESULT marshal_size_max(DWORD ctx, void *pvctx, DWORD flags, DWORD *sz)
    {
        if (!sz) return E_INVALIDARG;
        if (!tt_mem_writable(sz, sizeof(*sz))) return E_POINTER;
        if (parts.size() < 2) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        typedef HRESULT (WINAPI *cgmsm_t)(ULONG *, const GUID *, tt::IUnknown *, DWORD, void *, DWORD);
        cgmsm_t cgmsm = (cgmsm_t)api_raw("ole32", "CoGetMarshalSizeMax");
        IMoniker *left = rest();
        if (!left) return E_OUTOFMEMORY;
        refs.hold(left, rel_moniker_safe);
        ULONG s1 = 0, s2 = 0;
        HRESULT hr = cgmsm(&s1, &IID_IMoniker, left, ctx, pvctx, flags);
        refs.undo(left);
        if (hr >= 0) hr = cgmsm(&s2, &IID_IMoniker, parts.back(), ctx, pvctx, flags);
        if (hr >= 0) {
            uint64_t total = (uint64_t)s1 + (uint64_t)s2 + 16ull;
            if (total > 0xFFFFFFFFull) return E_OUTOFMEMORY;
            if (!mk_poke(sz, (DWORD)total)) return E_POINTER;
        }
        return hr;
    }
    HRESULT marshal_interface(void *pstm, DWORD ctx, void *pvctx, DWORD flags)
    {
        if (!pstm || parts.size() < 2) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        typedef HRESULT (WINAPI *cmi_t)(void *, const GUID *, tt::IUnknown *, DWORD, void *, DWORD);
        cmi_t cmi = (cmi_t)api_raw("ole32", "CoMarshalInterface");
        IMoniker *left = rest();
        if (!left) return E_OUTOFMEMORY;
        refs.hold(left, rel_moniker_safe);
        HRESULT hr = cmi(pstm, &IID_IMoniker, left, ctx, pvctx, flags);
        refs.undo(left);
        if (hr >= 0) hr = cmi(pstm, &IID_IMoniker, parts.back(), ctx, pvctx, flags);
        return hr;
    }
    HRESULT release_marshal_data(void *pstm)
    {
        if (!pstm) return E_INVALIDARG;
        if (comp_unm_depth.get() >= 32) return E_INVALIDARG;
        bool bumped = comp_unm_depth.inc();
        tt::UnwindUndo depth_u(bumped ? (void *)1 : nullptr, [](void *p) { if (p) comp_unm_depth.dec(); }, false);
        typedef HRESULT (WINAPI *crmd_t)(void *);
        crmd_t crmd = (crmd_t)api_raw("ole32", "CoReleaseMarshalData");
        HRESULT hr1 = crmd(pstm);
        HRESULT hr2 = (hr1 >= 0) ? crmd(pstm) : hr1;
        depth_u.end();
        if (bumped) comp_unm_depth.dec();
        return hr1 < 0 ? hr1 : hr2;
    }
    HRESULT unmarshal_interface(void *pstm, const GUID &iid, void **out)
    {
        if (!pstm || !out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) return E_INVALIDARG;
        GUID giid{};
        if (!tt_probe_read_guid(piid, &giid)) return E_POINTER;
        if (comp_unm_depth.get() >= 32) return E_INVALIDARG;
        bool bumped = comp_unm_depth.inc();
        tt::UnwindUndo depth_u(bumped ? (void *)1 : nullptr, [](void *p) { if (p) comp_unm_depth.dec(); }, false);
        tt::CallRefs refs;
        typedef HRESULT (WINAPI *cui_t)(void *, const GUID *, void **);
        cui_t cui = (cui_t)api_raw("ole32", "CoUnmarshalInterface");
        IMoniker *m1 = nullptr, *m2 = nullptr;
        HRESULT hr = cui(pstm, &IID_IMoniker, (void **)&m1);
        if (hr < 0 || !m1) { depth_u.end(); if (bumped) comp_unm_depth.dec(); return hr < 0 ? hr : E_FAIL; }
        refs.hold(m1, rel_moniker_safe);
        hr = cui(pstm, &IID_IMoniker, (void **)&m2);
        depth_u.end();
        if (bumped) comp_unm_depth.dec();
        if (hr < 0 || !m2) return hr < 0 ? hr : E_FAIL;
        refs.hold(m2, rel_moniker_safe);
        IMoniker *comp = nullptr;
        hr = make_composite(m1, m2, &comp);
        refs.undo(m2);
        refs.undo(m1);
        if (hr < 0 || !comp) return hr < 0 ? hr : E_FAIL;
        refs.hold(comp, rel_moniker_safe);
        if (tt_probe_com_iface(comp, 3, true)) { tt::AppCall app; hr = comp->QueryInterface(giid, out); }
        else hr = E_UNEXPECTED_;
        return hr;
    }
    /* the composite of all but the last part (null for one part) */
    IMoniker *rest()
    {
        if (parts.size() < 2) return nullptr;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        if (parts.size() == 2) {
            IMoniker *p0 = parts[0];
            if (tt_probe_com_iface(p0, 3, true)) { tt::AppCall app; p0->AddRef(); }
            return p0;
        }
        tt::BoxVec<IMoniker *> kept;
        if (!kept.v || !tt::try_vec_grow(*kept.v, parts.size() - 1)) return nullptr;
        for (size_t i = 0; i + 1 < parts.size(); i++) {
            if (tt_probe_com_iface(parts[i], 3, true)) {
                { tt::AppCall app; parts[i]->AddRef(); }
                refs.hold(parts[i], rel_moniker_safe);
            }
            kept.v->push_back(parts[i]);
        }
        CompositeMoniker *c = new (std::nothrow) CompositeMoniker();
        if (!c) return nullptr;
        for (IMoniker *m : *kept.v) refs.give(m);
        c->parts = std::move(*kept.v);
        if (!c->publish()) { c->Release(); return nullptr; }
        return c;
    }
    HRESULT WINAPI Reduce(IBindCtx *bc, DWORD how, IMoniker **left, IMoniker **out) override
    {
        if (!bc || !out) return E_INVALIDARG;
        return MonikerBase<CompositeMoniker>::Reduce(bc, how, left, out);
    }
    HRESULT WINAPI BindToObject(IBindCtx *bc, IMoniker *left, const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof(*out)) || !mk_poke(out, (void *)nullptr)) return E_POINTER;
        if (!bc || !tt_probe_com_iface(bc, 9, true)) return E_INVALIDARG;
        GUID giid{};
        if (!tt_probe_guid_ref(iid, &giid)) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        if (!left) {
            IRunningObjectTable *r = nullptr;
            HRESULT rhr = E_FAIL;
            { tt::AppCall app; rhr = bc->GetRunningObjectTable(&r); }
            if (rhr >= 0 && r) {
                refs.hold(r, rel_moniker_safe);
                if (tt_probe_com_iface(r, 7, true)) {
                    tt::IUnknown *o = nullptr;
                    HRESULT hr = E_FAIL;
                    { tt::AppCall app; hr = r->GetObject(this, &o); }
                    refs.undo(r);
                    if (hr >= 0 && o) {
                        refs.hold(o, rel_moniker_safe);
                        if (!tt_probe_com_iface(o, 3, true)) return E_UNEXPECTED_;
                        { tt::AppCall app; hr = o->QueryInterface(giid, out); }
                        return hr;
                    }
                } else {
                    refs.undo(r);
                }
            }
        }
        if (parts.size() < 2) return E_UNEXPECTED_;
        if (!tt_probe_com_iface(parts.back(), 9, true)) return E_UNEXPECTED_;
        IMoniker *l = rest();
        if (!l) return E_OUTOFMEMORY;
        refs.hold(l, rel_moniker_safe);
        IMoniker *full = l;
        if (left) {
            if (!tt_probe_com_iface(left, 12, true)) return E_INVALIDARG;
            HRESULT chr = E_FAIL;
            full = nullptr;
            { tt::AppCall app; chr = left->ComposeWith(l, FALSE, &full); }
            refs.undo(l);
            if (chr < 0 || !full) return E_FAIL;
            refs.hold(full, rel_moniker_safe);
        }
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = parts.back()->BindToObject(bc, full, giid, out); }
        return hr;
    }
    HRESULT WINAPI BindToStorage(IBindCtx *bc, IMoniker *left, const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof(*out)) || !mk_poke(out, (void *)nullptr)) return E_POINTER;
        if (!bc) return E_INVALIDARG;
        GUID giid{};
        if (!tt_probe_guid_ref(iid, &giid)) return E_POINTER;
        if (parts.size() < 2) return E_UNEXPECTED_;
        if (!tt_probe_com_iface(parts.back(), 10, true)) return E_UNEXPECTED_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        IMoniker *l = rest();
        if (!l) return E_OUTOFMEMORY;
        refs.hold(l, rel_moniker_safe);
        IMoniker *full = l;
        if (left) {
            if (!tt_probe_com_iface(left, 12, true)) return E_INVALIDARG;
            HRESULT chr = E_FAIL;
            full = nullptr;
            { tt::AppCall app; chr = left->ComposeWith(l, FALSE, &full); }
            refs.undo(l);
            if (chr < 0 || !full) return E_FAIL;
            refs.hold(full, rel_moniker_safe);
        }
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = parts.back()->BindToStorage(bc, full, giid, out); }
        return hr;
    }
    HRESULT WINAPI Enum(BOOL forward, IEnumMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        tt::BoxVec<IMoniker *> kept_b;
        if (!kept_b.v || (!parts.empty() && !tt::try_vec_grow(*kept_b.v, parts.size()))) return E_OUTOFMEMORY;
        auto &kept = *kept_b.v;
        for (size_t i = 0; i < parts.size(); i++) {
            IMoniker *m = parts[forward ? i : parts.size() - 1 - i];
            if (tt_probe_com_iface(m, 3, true)) {
                { tt::AppCall app; m->AddRef(); }
                refs.hold(m, rel_moniker_safe);
            }
            kept.push_back(m);
        }
        MonikerEnum *e = new (std::nothrow) MonikerEnum();
        if (!e) return E_OUTOFMEMORY;
        for (IMoniker *m : kept) refs.give(m);
        e->list = std::move(kept);
        if (!mk_poke(out, static_cast<IEnumMoniker *>(e))) { e->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI IsEqual(IMoniker *other) override
    {
        if (!other) return E_INVALIDARG;
        tt::CallRefs self;
        CompositeMoniker *op = nullptr;
        {
            auto o = ours<CompositeMoniker>(other);
            if (!o || o->parts.size() != parts.size()) return S_FALSE;
            op = o.get();
            op->AddRef();
            self.hold(static_cast<IMoniker *>(op));
        }
        AddRef();
        self.hold(static_cast<IMoniker *>(this));
        for (size_t i = 0; i < parts.size(); i++) {
            if (!tt_probe_com_iface(parts[i], 14, true)) return S_FALSE;
            HRESULT eq = S_FALSE;
            { tt::AppCall app; eq = parts[i]->IsEqual(op->parts[i]); }
            if (eq != S_OK) return S_FALSE;
        }
        return S_OK;
    }
    HRESULT WINAPI Hash(DWORD *h) override
    {
        if (!h || !tt_mem_writable(h, sizeof(*h))) return E_POINTER;
        if (parts.size() < 2) return E_UNEXPECTED_;
        tt::CallRefs self;
        AddRef();
        self.hold(static_cast<IMoniker *>(this));
        DWORD v = 0;
        for (IMoniker *m : parts) {
            if (!tt_probe_com_iface(m, 15, true)) return E_UNEXPECTED_;
            DWORD x = 0;
            { tt::AppCall app; m->Hash(&x); }
            v ^= x;
        }
        return mk_poke_copy(h, &v, sizeof v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI ComposeWith(IMoniker *right, BOOL only_not_generic, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof(*out)) || !mk_poke(out, (IMoniker *)nullptr)) return E_POINTER;
        if (!right) {
            if (only_not_generic) return MK_E_NEEDGENERIC;
            AddRef();
            if (!mk_poke(out, static_cast<IMoniker *>(this))) { Release(); return E_POINTER; }
            return S_OK;
        }
        if (only_not_generic && sys_of(right) != MKSYS_ANTIMONIKER) return MK_E_NEEDGENERIC;
        return make_composite(static_cast<IMoniker *>(this), right, out);
    }
    HRESULT WINAPI CommonPrefixWith(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        if (!other || !tt_probe_com_iface(other, 3, true)) return E_INVALIDARG;
        if (parts.size() < 2) return E_UNEXPECTED_;
        if (moniker_cp_depth.get() >= 32) return MK_E_NOPREFIX;
        tt::CallRefs cp_refs;
        AddRef();
        cp_refs.hold(static_cast<IMoniker *>(this));
        tt::BoxVec<IMoniker *> b_box, prefix_box;
        if (!b_box.v || !prefix_box.v) return E_OUTOFMEMORY;
        auto &b = *b_box.v;
        auto &prefix = *prefix_box.v;
        bool matched_ours = false;
        {
            tt::ComPtr<CompositeMoniker> oc = ours<CompositeMoniker>(other);
            if (oc) {
                matched_ours = true;
                CompositeMoniker *oc_p = oc.get();
                oc_p->AddRef();
                cp_refs.hold(static_cast<IMoniker *>(oc_p));
                if (!oc_p->parts.empty() && !tt::try_vec_grow(b, oc_p->parts.size())) return E_OUTOFMEMORY;
                b = oc_p->parts;
            }
        }
        if (matched_ours) {
        } else if (sys_of(other) == MKSYS_GENERICCOMPOSITE) {
            IEnumMoniker *em = nullptr;
            HRESULT ehr = E_FAIL;
            if (tt_probe_com_iface(other, 13, true)) { tt::AppCall app; ehr = other->Enum(TRUE, &em); }
            if (ehr >= 0 && em) {
                cp_refs.hold(em, rel_moniker_safe);
                if (tt_probe_com_iface(em, 4, true)) {
                    IMoniker *item = nullptr;
                    ULONG got = 0;
                    for (;;) {
                        HRESULT nhr = S_FALSE;
                        { tt::AppCall app; nhr = em->Next(1, &item, &got); }
                        if (nhr != S_OK || got != 1 || !item) break;
                        cp_refs.hold(item, rel_moniker_safe);
                        if (!tt::try_vec_grow(b, b.size() + 1)) return E_OUTOFMEMORY;
                        b.push_back(item);
                        item = nullptr;
                    }
                }
                cp_refs.undo(em);
            }
            if (b.empty()) {
                if (!tt::try_vec_grow(b, 1)) return E_OUTOFMEMORY;
                b.push_back(other);
            }
        } else {
            if (!tt::try_vec_grow(b, 1)) return E_OUTOFMEMORY;
            b.push_back(other);
        }
        bool all_a = true, all_b = true;
        size_t i = 0;
        bool bumped = moniker_cp_depth.inc();
        tt::UnwindUndo cp_u(bumped ? (void *)1 : nullptr, [](void *p) { if (p) moniker_cp_depth.dec(); }, false);
        for (; i < parts.size() && i < b.size(); i++) {
            if (!tt_probe_com_iface(parts[i], 19, true)) { all_a = false; all_b = false; break; }
            IMoniker *cp = nullptr;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = parts[i]->CommonPrefixWith(b[i], &cp); }
            if (hr < 0 || !cp) { all_a = false; all_b = false; break; }
            cp_refs.hold(cp, rel_moniker_safe);
            if (!tt::try_vec_grow(prefix, prefix.size() + 1)) { cp_u.end(); if (bumped) moniker_cp_depth.dec(); return E_OUTOFMEMORY; }
            prefix.push_back(cp);
            if (hr == MK_S_US) continue;
            if (hr == MK_S_ME) { all_a = (i + 1 == parts.size()); all_b = false; break; }
            if (hr == MK_S_HIM) { all_a = false; all_b = (i + 1 == b.size()); break; }
            all_a = false; all_b = false; break;
        }
        cp_u.end();
        if (bumped) moniker_cp_depth.dec();
        if (i == parts.size() || i == b.size()) {
            if (i < parts.size()) all_a = false;
            if (i < b.size()) all_b = false;
        }
        if (prefix.empty()) return MK_E_NOPREFIX;
        if (prefix.size() == 1) {
            if (!mk_poke(out, prefix[0])) return E_POINTER;
            cp_refs.give(prefix[0]);
        } else {
            CompositeMoniker *cm = new (std::nothrow) CompositeMoniker();
            if (!cm) return E_OUTOFMEMORY;
            for (IMoniker *m : prefix) cp_refs.give(m);
            cm->parts = std::move(prefix);
            if (!cm->publish()) { cm->Release(); return E_OUTOFMEMORY; }
            if (!mk_poke(out, static_cast<IMoniker *>(cm))) { cm->Release(); return E_POINTER; }
        }
        if (all_a && all_b) return MK_S_US;
        if (all_a) return MK_S_ME;
        if (all_b) return MK_S_HIM;
        return S_OK;
    }
    HRESULT WINAPI GetTimeOfLastChange(IBindCtx *bc, IMoniker *left, void *t) override
    {
        if (!bc || !t) return E_INVALIDARG;
        if (!tt_mem_writable(t, 8)) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        if (left) {
            if (!tt_probe_com_iface(left, 12, true)) return E_INVALIDARG;
            IMoniker *full = nullptr;
            HRESULT chr = E_FAIL;
            { tt::AppCall app; chr = left->ComposeWith(this, FALSE, &full); }
            if (chr < 0 || !full) return MK_E_NOTBINDABLE;
            refs.hold(full, rel_moniker_safe);
            if (!tt_probe_com_iface(full, 17, true)) return MK_E_NOTBINDABLE;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = full->GetTimeOfLastChange(bc, nullptr, t); }
            return hr;
        }
        IRunningObjectTable *r = rot();
        if (r && tt_probe_com_iface(r, 9, true)) {
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = r->GetTimeOfLastChange(this, (FILETIME *)t); }
            if (hr >= 0) return S_OK;
        }
        if (parts.size() < 2) return E_UNEXPECTED_;
        if (!tt_probe_com_iface(parts.back(), 17, true)) return E_UNEXPECTED_;
        IMoniker *l = rest();
        if (!l) return E_OUTOFMEMORY;
        refs.hold(l, rel_moniker_safe);
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = parts.back()->GetTimeOfLastChange(bc, l, t); }
        return hr;
    }
    HRESULT WINAPI IsRunning(IBindCtx *bc, IMoniker *left, IMoniker *newly) override
    {
        if (!bc) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        if (left) {
            if (!tt_probe_com_iface(left, 12, true)) return E_INVALIDARG;
            IMoniker *full = nullptr;
            HRESULT chr = E_FAIL;
            { tt::AppCall app; chr = left->ComposeWith(this, FALSE, &full); }
            if (chr < 0 || !full) return S_FALSE;
            refs.hold(full, rel_moniker_safe);
            if (!tt_probe_com_iface(full, 16, true)) return S_FALSE;
            HRESULT hr = S_FALSE;
            { tt::AppCall app; hr = full->IsRunning(bc, nullptr, newly); }
            return hr;
        }
        if (newly && IsEqual(newly) == S_OK) return S_OK;
        IRunningObjectTable *r = rot();
        if (r && tt_probe_com_iface(r, 6, true)) {
            HRESULT hr = S_FALSE;
            { tt::AppCall app; hr = r->IsRunning(this); }
            if (hr == S_OK) return S_OK;
        }
        if (parts.size() < 2) return E_UNEXPECTED_;
        if (!tt_probe_com_iface(parts.back(), 16, true)) return E_UNEXPECTED_;
        IMoniker *l = rest();
        if (!l) return E_OUTOFMEMORY;
        refs.hold(l, rel_moniker_safe);
        HRESULT hr = S_FALSE;
        { tt::AppCall app; hr = parts.back()->IsRunning(bc, l, newly); }
        return hr;
    }
    HRESULT WINAPI Inverse(IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        if (parts.size() < 2) return E_UNEXPECTED_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        IMoniker *acc = nullptr;
        for (IMoniker *m : parts) {
            if (!tt_probe_com_iface(m, 18, true)) return E_UNEXPECTED_;
            IMoniker *inv = nullptr;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = m->Inverse(&inv); }
            if (hr < 0) return hr;
            if (inv) refs.hold(inv, rel_moniker_safe);
            if (!acc) acc = inv;
            else {
                IMoniker *n = nullptr;
                HRESULT chr = make_composite(inv, acc, &n);
                if (inv) refs.undo(inv);
                refs.undo(acc);
                acc = nullptr;
                if (chr < 0 || !n) return chr < 0 ? chr : E_OUTOFMEMORY;
                refs.hold(n, rel_moniker_safe);
                acc = n;
            }
        }
        if (!mk_poke(out, acc)) return E_POINTER;
        if (acc) refs.give(acc);
        return S_OK;
    }
    HRESULT WINAPI RelativePathTo(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        if (!other || !tt_probe_com_iface(other, 3, true)) return E_INVALIDARG;
        if (parts.empty() || !tt_probe_com_iface(parts[0], 20, true)) return E_UNEXPECTED_;
        /* Windows passes on the first piece's failure (item: MK_E_NOTBINDABLE, pointer: E_NOTIMPL).
         * shortcut: a first piece that relates is still MK_E_NOTBINDABLE; upgrade with oracle data */
        IMoniker *rel = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = parts[0]->RelativePathTo(other, &rel); }
        if (hr >= 0 && rel) tt::com_release_safe(rel);
        return hr < 0 ? hr : MK_E_NOTBINDABLE;
    }
    HRESULT WINAPI GetDisplayName(IBindCtx *bc, IMoniker *left, WCHAR **out) override
    {
        (void)left;
        if (!out) return E_INVALIDARG;
        if (!zero_out(out, sizeof(*out))) return E_POINTER;
        if (!bc || parts.size() < 2) return E_INVALIDARG;
        tt::CallRefs self;
        AddRef();
        self.hold(static_cast<IMoniker *>(this));
        tt::BoxVec<WCHAR> d_b;
        if (!d_b.v) return E_OUTOFMEMORY;
        auto &d = *d_b.v;
        for (IMoniker *m : parts) {
            if (!tt_probe_com_iface(m, 21, true)) return E_INVALIDARG;
            WCHAR *n = nullptr;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = m->GetDisplayName(bc, nullptr, &n); }
            if (hr < 0) return hr;
            if (n) {
                size_t nlen = 0;
                if (!tt_safe_cwcsnlen(n, 32768, &nlen)) { tt_CoTaskMemFree(n); return E_POINTER; }
                size_t new_len = 0;
                if (!tt::checked_add(d.size(), nlen, &new_len) || !tt::try_vec_grow(d, new_len)) {
                    tt_CoTaskMemFree(n);
                    return E_OUTOFMEMORY;
                }
                d.insert(d.end(), n, n + nlen);
                tt_CoTaskMemFree(n);
            }
        }
        size_t bytes = 0;
        if (!tt::checked_add(d.size(), (size_t)1, &bytes) || !tt::checked_mul(bytes, sizeof(WCHAR), &bytes))
            return E_OUTOFMEMORY;
        WCHAR *res = (WCHAR *)tt_CoTaskMemAlloc(bytes);
        if (!res) return E_OUTOFMEMORY;
        if (!d.empty()) memcpy(res, d.data(), d.size() * sizeof(WCHAR));
        res[d.size()] = 0;
        if (!mk_poke(out, res)) { tt_CoTaskMemFree(res); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI ParseDisplayName(IBindCtx *bc, IMoniker *left, WCHAR *name, ULONG *eaten, IMoniker **out) override
    {
        if (!out || !eaten) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof(*out)) || !tt_mem_writable(eaten, sizeof(*eaten))) return E_POINTER;
        if (!mk_poke(out, (IMoniker *)nullptr) || !mk_poke(eaten, (ULONG)0)) return E_POINTER;
        if (!bc) return E_INVALIDARG;
        if (parts.size() < 2) return E_UNEXPECTED_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        IMoniker *l = rest();
        if (!l) return E_OUTOFMEMORY;
        refs.hold(l, rel_moniker_safe);
        IMoniker *full = l;
        if (left) {
            if (!tt_probe_com_iface(left, 12, true)) return E_INVALIDARG;
            HRESULT chr = E_FAIL;
            full = nullptr;
            { tt::AppCall app; chr = left->ComposeWith(l, FALSE, &full); }
            refs.undo(l);
            if (chr < 0 || !full) return E_FAIL;
            refs.hold(full, rel_moniker_safe);
        }
        if (!tt_probe_com_iface(parts.back(), 22, true)) return E_INVALIDARG;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = parts.back()->ParseDisplayName(bc, full, name, eaten, out); }
        return hr;
    }
    HRESULT get_comparison_data(BYTE *data, ULONG max, ULONG *got)
    {
        if (!got) return E_POINTER;
        if (!data) return E_INVALIDARG;
        if (!tt_mem_writable(got, sizeof(*got)) || (max >= sizeof(GUID) && !tt_mem_writable(data, sizeof(GUID))))
            return E_POINTER;
        if (!mk_poke(got, (ULONG)0)) return E_POINTER;
        if (parts.size() < 2) return E_UNEXPECTED_;
        if (max < sizeof(GUID)) {
            return mk_poke(got, (ULONG)sizeof(GUID)) ? E_OUTOFMEMORY : E_POINTER;
        }
        if (!mk_poke_copy(data, &CLSID_CompositeMoniker, sizeof(GUID))) return E_POINTER;
        ULONG pos = sizeof(GUID);
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMoniker *>(this));
        for (IMoniker *m : parts) {
            if (!tt_probe_com_iface(m, 3, true)) { mk_poke(got, (ULONG)0); return E_INVALIDARG; }
            IROTData *rd = nullptr;
            HRESULT qhr = E_NOINTERFACE;
            GUID giid = IID_IROTData;
            { tt::AppCall app; qhr = m->QueryInterface(giid, (void **)&rd); }
            if (qhr < 0 || !rd) { mk_poke(got, (ULONG)0); return E_NOTIMPL; }
            refs.hold(rd, rel_moniker_safe);
            if (!tt_probe_com_iface(rd, 4, true)) { mk_poke(got, (ULONG)0); return E_INVALIDARG; }
            ULONG n = 0;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = rd->GetComparisonData(data + pos, max - pos, &n); }
            refs.undo(rd);
            if (hr < 0) { mk_poke(got, hr == E_OUTOFMEMORY ? pos + n : (ULONG)0); return hr; }
            if (n > max - pos) { mk_poke(got, (ULONG)0); return E_OUTOFMEMORY; }
            pos += n;
        }
        return mk_poke(got, pos) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsSystemMoniker(DWORD *k) override { return (k && mk_poke(k, (DWORD)MKSYS_GENERICCOMPOSITE)) ? S_OK : E_POINTER; }
};

/* a ∘ b, flattened; an anti moniker at the start of b cancels the end of a */
HRESULT make_composite(IMoniker *a, IMoniker *b, IMoniker **out)
{
    if (!tt_probe_com_iface(a, 12, true) || !tt_probe_com_iface(b, 3, true)) return E_INVALIDARG;
    tt::CallRefs refs;
    tt::BoxVec<IMoniker *> lb_vec, rb_vec;
    if (!lb_vec.v || !rb_vec.v) return E_OUTOFMEMORY;
    auto &l = *lb_vec.v;
    auto &r = *rb_vec.v;
    auto flatten = [&](IMoniker *m, std::vector<IMoniker *> &v) -> HRESULT {
        if (auto *cm = MonikerLiveMap<CompositeMoniker>::instance().acquire(m)) {
            refs.hold(cm, rel_moniker_safe);
            if (!tt::try_vec_grow(v, v.size() + cm->parts.size())) { refs.undo(cm); return E_OUTOFMEMORY; }
            for (IMoniker *p : cm->parts) {
                if (!tt_probe_com_iface(p, 3, true)) { refs.undo(cm); return E_INVALIDARG; }
                { tt::AppCall app; p->AddRef(); }
                refs.hold(p, rel_moniker_safe);
                v.push_back(p);
            }
            refs.undo(cm);
        } else {
            if (!tt::try_vec_grow(v, v.size() + 1)) return E_OUTOFMEMORY;
            if (!tt_probe_com_iface(m, 3, true)) return E_INVALIDARG;
            { tt::AppCall app; m->AddRef(); }
            refs.hold(m, rel_moniker_safe);
            v.push_back(m);
        }
        return S_OK;
    };
    HRESULT fhr = flatten(a, l);
    if (fhr < 0) return fhr;
    fhr = flatten(b, r);
    if (fhr < 0) return fhr;
    /* r is reversed so its logical front is r.back() — O(1) pop_back / push_back */
    std::reverse(r.begin(), r.end());
    /* pairwise: the last of l with the first of r while they combine to something not generic */
    while (!l.empty() && !r.empty()) {
        IMoniker *c = nullptr;
        HRESULT hr = E_INVALIDARG;
        if (tt_probe_com_iface(l.back(), 12, true)) { tt::AppCall app; hr = l.back()->ComposeWith(r.back(), TRUE, &c); }
        if (hr == MK_E_NEEDGENERIC) break;
        if (hr < 0) {   /* Windows fails the whole composition (file + absolute file: MK_E_SYNTAX) */
            mk_poke(out, (IMoniker *)nullptr);
            return hr;
        }
        if (c) refs.hold(c, rel_moniker_safe);
        IMoniker *lb = l.back(); l.pop_back();
        IMoniker *rf = r.back(); r.pop_back();
        refs.undo(lb);
        refs.undo(rf);
        if (c) {
            if (sys_of(c) == MKSYS_ANTIMONIKER) {
                if (!tt::try_vec_grow(r, r.size() + 1)) return E_OUTOFMEMORY;
                r.push_back(c);
            } else {
                if (!tt::try_vec_grow(l, l.size() + 1)) return E_OUTOFMEMORY;
                l.push_back(c);
            }
        }
    }
    size_t total = 0;
    if (!tt::checked_add(l.size(), r.size(), &total) || !tt::try_vec_grow(l, total)) return E_OUTOFMEMORY;
    l.insert(l.end(), r.rbegin(), r.rend());
    if (l.empty()) return mk_poke(out, (IMoniker *)nullptr) ? S_OK : E_POINTER;
    if (l.size() == 1) {
        if (!mk_poke(out, l[0])) return E_POINTER;
        refs.give(l[0]);
        return S_OK;
    }
    CompositeMoniker *m = new (std::nothrow) CompositeMoniker();
    if (!m) return E_OUTOFMEMORY;
    for (IMoniker *p : l) refs.give(p);
    m->parts = std::move(l);
    if (!m->publish()) { m->Release(); return E_OUTOFMEMORY; }
    if (!mk_poke(out, static_cast<IMoniker *>(m))) { m->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT FileMoniker::ParseDisplayName(IBindCtx *bc, IMoniker *left, WCHAR *name, ULONG *eaten, IMoniker **out)
{
    (void)left;
    if (!out || !eaten) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_mem_writable(eaten, sizeof(*eaten))) return E_POINTER;
    if (!mk_poke(out, (IMoniker *)nullptr) || !mk_poke(eaten, (ULONG)0)) return E_POINTER;
    if (!bc || !name) return E_INVALIDARG;
    ustr full;
    HRESULT phr = peek_guest_ustr(name, full);
    if (phr < 0) return phr;
    /* "!item" after a file: the item names an object inside it */
    if (!full.empty() && full[0] == u'!') {
        ustr s = full.substr(1);
        size_t k = s.find(u'!');
        ItemMoniker *m = new (std::nothrow) ItemMoniker();
        if (!m) return E_OUTOFMEMORY;
        m->delim = u"!"; m->item = s.substr(0, k);
        if (!m->publish()) { m->Release(); return E_OUTOFMEMORY; }
        ULONG eat = (ULONG)(1 + m->item.size());
        if (!mk_poke(eaten, eat) || !mk_poke(out, static_cast<IMoniker *>(m))) {
            mk_poke(eaten, (ULONG)0);
            m->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    return MK_E_SYNTAX;
}

/* ------------------------------------------------------------------ class objects */

template <class M> HRESULT make_moniker(const GUID &iid, void **out)
{
    M *m = new (std::nothrow) M();
    if (!m) return E_OUTOFMEMORY;
    if (!m->publish()) { m->Release(); return E_OUTOFMEMORY; }
    HRESULT hr = m->QueryInterface(iid, out);
    m->Release();
    return hr;
}
TT_COM_CLASS(file_moniker, CLSID_FileMoniker, make_moniker<FileMoniker>)
TT_COM_CLASS(item_moniker, CLSID_ItemMoniker, make_moniker<ItemMoniker>)
TT_COM_CLASS(anti_moniker, CLSID_AntiMoniker, make_moniker<AntiMoniker>)
TT_COM_CLASS(composite_moniker, CLSID_CompositeMoniker, make_moniker<CompositeMoniker>)

} // namespace tt_moniker
using namespace tt_moniker;

extern void tt_com_register_progid(const char *progid, const GUID *clsid);
__attribute__((constructor)) static void register_moniker_progids(void)
{
    tt_com_register_progid("file", &CLSID_FileMoniker);
}

/* ------------------------------------------------------------------ exports */

/* "name\..\" inside a path cancels out, as Windows stores it ("C:\a\dir\..\f" -> "C:\a\f"); a drive, an empty
 * segment or another ".." stays */
static ustr collapse_dotdot(const ustr &p)
{
    if (p.find(u"..") == ustr::npos) return p;
    std::vector<ustr> segs;
    for (size_t i = 0;;) {
        size_t j = p.find(u'\\', i);
        ustr seg = p.substr(i, j == ustr::npos ? ustr::npos : j - i);
        if (seg == u".." && !segs.empty() && !segs.back().empty() && segs.back() != u".." && segs.back().back() != u':') segs.pop_back();
        else segs.push_back(seg);
        if (j == ustr::npos) break;
        i = j + 1;
    }
    ustr r;
    for (size_t i = 0; i < segs.size(); i++) { if (i) r += u'\\'; r += segs[i]; }
    return r;
}

static WINAPI HRESULT tt_CreateFileMoniker(const WCHAR *path, IMoniker **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    if (!path) return MK_E_SYNTAX;
    ustr p;
    HRESULT phr = peek_guest_ustr(path, p);
    if (phr < 0) return phr;
    FileMoniker *m = new (std::nothrow) FileMoniker();
    if (!m) return E_OUTOFMEMORY;
    /* leading "..\" become the anti count */
    size_t off = 0;
    while (p.size() - off >= 3 && p[off] == u'.' && p[off + 1] == u'.' && (p[off + 2] == u'\\' || p[off + 2] == u'/')) {
        m->anti++;
        off += 3;
    }
    if (off) p.erase(0, off);
    m->path = collapse_dotdot(p);
    if (!m->publish()) { m->Release(); return E_OUTOFMEMORY; }
    IMoniker *res = m;
    if (!tt_probe_poke_copy(out, &res, sizeof res)) { m->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_CreateItemMoniker(const WCHAR *delim, const WCHAR *item, IMoniker **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    ustr it, dl;
    HRESULT phr = S_OK;
    if (item && (phr = peek_guest_ustr(item, it)) < 0) return phr;
    if (delim && (phr = peek_guest_ustr(delim, dl)) < 0) return phr;
    ItemMoniker *m = new (std::nothrow) ItemMoniker();
    if (!m) return E_OUTOFMEMORY;
    m->delim = std::move(dl); m->item = std::move(it);
    m->has_delim = (delim != nullptr); m->has_item = (item != nullptr);
    if (!m->publish()) { m->Release(); return E_OUTOFMEMORY; }
    IMoniker *res = m;
    if (!tt_probe_poke_copy(out, &res, sizeof res)) { m->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_CreateAntiMoniker(IMoniker **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    return anti_create(1, out);
}

template <typename T> static inline bool pm_poke(T *p, T v) { return tt_probe_poke_copy(p, &v, sizeof(v)); }
template <class T> static inline bool zero_out(T **out) { return out && pm_poke(out, static_cast<T *>(nullptr)); }

class PointerMoniker final : public IMoniker {
    LONG refs_ = 1;
    struct Marshal final : IMarshal_m {
        PointerMoniker *owner;
        explicit Marshal(PointerMoniker *o) : owner(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI GetUnmarshalClass(const GUID &, void *, DWORD, void *, DWORD, GUID *cid) override
        {
            if (!cid || !tt_probe_poke_copy(cid, &CLSID_PointerMoniker, sizeof(*cid))) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI GetMarshalSizeMax(const GUID &, void *, DWORD ctx, void *pvctx, DWORD flags, DWORD *sz) override
        {
            if (!sz) return E_INVALIDARG;
            if (!tt_mem_writable(sz, sizeof(*sz))) return E_POINTER;
            if (!owner->obj_) return pm_poke(sz, (DWORD)64) ? S_OK : E_POINTER;
            tt::CallRefs self;
            owner->AddRef();
            self.hold(static_cast<IMoniker *>(owner));
            typedef HRESULT (WINAPI *f_t)(ULONG *, const GUID *, tt::IUnknown *, DWORD, void *, DWORD);
            ULONG s = 64;
            HRESULT hr = ((f_t)api_raw("ole32", "CoGetMarshalSizeMax"))(&s, &IID_IUnknown, owner->obj_, ctx, pvctx, flags);
            if (!pm_poke(sz, (DWORD)s)) return E_POINTER;
            return hr;
        }
        HRESULT WINAPI MarshalInterface(void *pstm, const GUID &, void *, DWORD ctx, void *pvctx, DWORD flags) override
        {
            if (!pstm || !owner->obj_) return E_INVALIDARG;
            typedef HRESULT (WINAPI *f_t)(void *, const GUID *, tt::IUnknown *, DWORD, void *, DWORD);
            return ((f_t)api_raw("ole32", "CoMarshalInterface"))(pstm, &IID_IUnknown, owner->obj_, ctx, pvctx, flags);
        }
        HRESULT WINAPI UnmarshalInterface(void *pstm, const GUID &iid, void **out) override
        {
            if (!pstm || !out) return E_INVALIDARG;
            if (!zero_out(out)) return E_POINTER;
            const GUID *piid = tt_refiid_ptr(iid);
            GUID giid;
            if (!piid || !tt_probe_peek_copy(&giid, piid, sizeof(GUID))) return E_POINTER;
            tt::CallRefs self;
            owner->AddRef();
            self.hold(static_cast<IMoniker *>(owner));
            typedef HRESULT (WINAPI *f_t)(void *, const GUID *, void **);
            tt::IUnknown *u = nullptr;
            HRESULT hr = ((f_t)api_raw("ole32", "CoUnmarshalInterface"))(pstm, &IID_IUnknown, (void **)&u);
            if (hr < 0) return hr;
            tt::IUnknown *old = owner->obj_;
            owner->obj_ = (u && tt_probe_com_iface(u, 3, true)) ? u : nullptr;
            if (old) tt::com_release_safe(old);
            void *res = nullptr;
            hr = owner->QueryInterface(giid, &res);
            if (hr < 0) return hr;
            if (!pm_poke(out, res)) { tt::com_release_safe(static_cast<tt::IUnknown *>(res)); return E_POINTER; }
            return hr;
        }
        HRESULT WINAPI ReleaseMarshalData(void *pstm) override
        {
            typedef HRESULT (WINAPI *f_t)(void *);
            return pstm ? ((f_t)api_raw("ole32", "CoReleaseMarshalData"))(pstm) : S_OK;
        }
        HRESULT WINAPI DisconnectObject(DWORD) override { return S_OK; }
    };
    tt::IUnknown *obj_ = nullptr;
    Marshal marshal_{ this };
public:
    /* Takes pre-retained ownership of o (no guest AddRef inside new ctor). */
    explicit PointerMoniker(tt::IUnknown *o = nullptr) : obj_(o) {}
    bool publish()
    {
        auto &lm = MonikerLiveMap<PointerMoniker>::instance();
        if (!lm.add(static_cast<IMoniker *>(this), this) ||
            !lm.add(static_cast<IMarshal_m *>(&marshal_), this)) {
            lm.remove(static_cast<IMoniker *>(this));
            lm.remove(static_cast<IMarshal_m *>(&marshal_));
            return false;
        }
        return true;
    }
    ~PointerMoniker()
    {
        auto &lm = MonikerLiveMap<PointerMoniker>::instance();
        lm.remove(static_cast<IMoniker *>(this));
        lm.remove(static_cast<IMarshal_m *>(&marshal_));
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<PointerMoniker *>(p);
        if (!self || tt_unwind_ending) return;
        auto &lm = MonikerLiveMap<PointerMoniker>::instance();
        lm.remove(static_cast<IMoniker *>(self));
        lm.remove(static_cast<IMarshal_m *>(&self->marshal_));
        if (tt::IUnknown *u = self->obj_) {
            tt::UnwindUndo retry(self, destroy);
            self->obj_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(u);
            retry.end();
        }
        delete self;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) return E_INVALIDARG;
        GUID giid;
        if (!tt_probe_peek_copy(&giid, piid, sizeof(GUID))) return E_POINTER;
        void *res = nullptr;
        if (giid == IID_IUnknown || giid == IID_IMoniker || giid == IID_IPersistStream || giid == CLSID_PointerMoniker)
            res = static_cast<IMoniker *>(this);
        else if (giid == IID_IMarshal_m)
            res = static_cast<IMarshal_m *>(&marshal_);
        else
            return E_NOINTERFACE;
        AddRef();
        if (!pm_poke(out, res)) { Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetClassID(GUID *id) override
    {
        if (!id || !tt_probe_poke_copy(id, &CLSID_PointerMoniker, sizeof(*id))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI Save(void *, BOOL) override { return E_NOTIMPL; }
    HRESULT WINAPI GetSizeMax(ULONGLONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI BindToObject(IBindCtx *, IMoniker *, const GUID &iid, void **out) override
    {
        if (!out || !zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID giid;
        if (!piid || !tt_probe_peek_copy(&giid, piid, sizeof(GUID))) return E_POINTER;
        tt::IUnknown *o = obj_;
        if (!o) return (HRESULT)0x8000FFFF;   /* E_UNEXPECTED */
        if (!tt_probe_com_iface(o, 3, true)) return E_POINTER;
        tt::SelfPin<IMoniker> self_pin(this);
        void *res = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = o->QueryInterface(giid, &res); }
        if (hr >= 0 && !pm_poke(out, res)) {
            if (res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
            hr = E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI BindToStorage(IBindCtx *bc, IMoniker *left, const GUID &iid, void **out) override { return BindToObject(bc, left, iid, out); }
    HRESULT WINAPI TT_NOSP Reduce(IBindCtx *, DWORD, IMoniker **, IMoniker **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        AddRef();
        if (!pm_poke(out, static_cast<IMoniker *>(this))) { Release(); return E_POINTER; }
        return MK_S_REDUCED_TO_SELF;
    }
    HRESULT WINAPI TT_NOSP ComposeWith(IMoniker *right, BOOL only_if_not_generic, IMoniker **out) override
    {
        if (!out || !zero_out(out)) return E_POINTER;
        if (!right) return E_INVALIDARG;
        if (!tt_probe_com_iface(right, 3, true)) return E_POINTER;
        if (sys_of(right) == MKSYS_ANTIMONIKER) {
            DWORD n = anti_count(right);
            if (n <= 1) return S_OK;
            return anti_create(n - 1, out);
        }
        if (only_if_not_generic) return MK_E_NEEDGENERIC;
        return make_composite(this, right, out);
    }
    HRESULT WINAPI TT_NOSP Enum(BOOL, IEnumMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!zero_out(out)) return E_POINTER;
        return E_NOTIMPL;
    }
    HRESULT WINAPI IsEqual(IMoniker *other) override
    {
        if (!other) return E_INVALIDARG;
        if (other == this) return S_OK;
        auto p = ours_ms<PointerMoniker>(other);
        return p && p->obj_ == obj_ ? S_OK : S_FALSE;
    }
    HRESULT WINAPI TT_NOSP Hash(DWORD *out) override
    {
        if (!out || !pm_poke(out, (DWORD)(uintptr_t)obj_)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI IsRunning(IBindCtx *, IMoniker *, IMoniker *) override { return S_OK; }
    HRESULT WINAPI GetTimeOfLastChange(IBindCtx *, IMoniker *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI Inverse(IMoniker **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        return anti_create(1, out);
    }
    HRESULT WINAPI TT_NOSP CommonPrefixWith(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!zero_out(out)) return E_POINTER;
        if (!other) return E_INVALIDARG;
        if (IsEqual(other) == S_OK) {
            AddRef();
            if (!pm_poke(out, static_cast<IMoniker *>(this))) { Release(); return E_POINTER; }
            return MK_S_US;
        }
        return MK_E_NOPREFIX;
    }
    HRESULT WINAPI TT_NOSP RelativePathTo(IMoniker *other, IMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!zero_out(out)) return E_POINTER;
        if (!other) return E_INVALIDARG;
        return E_NOTIMPL;
    }
    HRESULT WINAPI TT_NOSP GetDisplayName(IBindCtx *bc, IMoniker *, WCHAR **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!zero_out(out)) return E_POINTER;
        if (!bc) return E_INVALIDARG;
        return E_NOTIMPL;
    }
    HRESULT WINAPI ParseDisplayName(IBindCtx *bc, IMoniker *, WCHAR *name, ULONG *eaten, IMoniker **out) override
    {
        if (!out || !eaten || !tt_mem_writable(out, sizeof(*out)) || !tt_mem_writable(eaten, sizeof(*eaten)))
            return E_POINTER;
        if (!zero_out(out) || !pm_poke(eaten, (ULONG)0))
            return E_POINTER;
        tt::SelfPin<IMoniker> self_pin(this);
        tt::IUnknown *o = obj_;
        HRESULT hr = (HRESULT)0x8000FFFF;
        if (o) {
            if (!tt_probe_com_iface(o, 3, true)) {
                hr = E_POINTER;
            } else {
                IParseDisplayName *pdn = nullptr;
                hr = E_NOINTERFACE;
                GUID giid = IID_IParseDisplayName;
                { tt::AppCall app; hr = o->QueryInterface(giid, (void **)&pdn); }
                if (hr >= 0 && pdn) {
                    if (!tt_probe_com_iface(pdn, 4, true)) {
                        if (tt_probe_com_iface(pdn, 3, true)) { tt::AppCall app; pdn->Release(); }
                        hr = E_INVALIDARG;
                    } else {
                        tt::CallRefs refs;
                        refs.hold(pdn, [](void *p) { tt::com_release_safe(static_cast<IParseDisplayName *>(p)); });
                        { tt::AppCall app; hr = pdn->ParseDisplayName(bc, name, eaten, out); }
                    }
                } else if (hr >= 0) {
                    hr = E_NOINTERFACE;
                }
            }
        }
        return hr;
    }
    HRESULT WINAPI TT_NOSP IsSystemMoniker(DWORD *out) override
    {
        if (!out || !pm_poke(out, (DWORD)MKSYS_POINTERMONIKER)) return E_POINTER;
        return S_OK;
    }
    bool is_null() const { return obj_ == nullptr; }
};

bool tt_pointer_moniker_is_null(void *mk)
{
    auto p = ours<PointerMoniker>(static_cast<IMoniker *>(mk));
    return p && p->is_null();
}

static WINAPI HRESULT tt_CreatePointerMoniker(tt::IUnknown *obj, IMoniker **out)
{
    if (!out) return E_INVALIDARG;
    if (!zero_out(out)) return E_POINTER;
    if (obj && !tt_probe_com_iface(obj, 3, true)) return E_POINTER;
    if (obj) { tt::AppCall app; obj->AddRef(); }
    PointerMoniker *m = new (std::nothrow) PointerMoniker(obj);
    if (!m) {
        if (obj) { tt::AppCall app; obj->Release(); }
        return E_OUTOFMEMORY;
    }
    if (!m->publish()) { m->Release(); return E_OUTOFMEMORY; }
    if (!tt_poke(out, static_cast<IMoniker *>(m))) {
        m->Release();
        return E_POINTER;
    }
    return S_OK;
}
static HRESULT make_pointer_moniker(const GUID &iid, void **out)
{
    PointerMoniker *m = new (std::nothrow) PointerMoniker(nullptr);
    if (!m) return E_OUTOFMEMORY;
    if (!m->publish()) { m->Release(); return E_OUTOFMEMORY; }
    HRESULT hr = m->QueryInterface(iid, out);
    m->Release();
    return hr;
}
TT_COM_CLASS(pointer_moniker, CLSID_PointerMoniker, make_pointer_moniker)

static WINAPI HRESULT tt_CreateGenericComposite(IMoniker *first, IMoniker *rest, IMoniker **out)
{
    if (!out) return E_INVALIDARG;
    if (!zero_out(out, sizeof(*out))) return E_POINTER;
    if (first && !tt_probe_com_iface(first, 12, true)) return E_POINTER;
    if (rest && !tt_probe_com_iface(rest, 3, true)) return E_POINTER;
    if (!first && !rest) return S_OK;
    if (!first || !rest) {
        IMoniker *m = first ? first : rest;
        { tt::AppCall app; m->AddRef(); }
        if (!mk_poke(out, m)) { tt::com_release_safe(m); return E_POINTER; }
        return S_OK;
    }
    return make_composite(first, rest, out);
}

static WINAPI HRESULT tt_BindMoniker(IMoniker *mk, DWORD opt, const GUID *iid, void **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!mk || !iid || opt) return E_INVALIDARG;
    GUID want = {};
    if (!tt_probe_com_iface(mk, 9, true) || !tt_probe_read_guid(iid, &want)) return E_POINTER;
    IBindCtx *bc = nullptr;
    HRESULT hr = ((HRESULT (WINAPI *)(DWORD, IBindCtx **))api_raw("ole32", "CreateBindCtx"))(0, &bc);
    if (hr < 0) return hr;
    tt::CallRefs refs;
    refs.hold(bc);
    { tt::AppCall app; hr = mk->BindToObject(bc, nullptr, want, out); }
    return hr;
}

/* GetClassFile: the CLSID a compound file carries, else the class of its extension (HKCR\.ext -> ProgID -> CLSID) */
static WINAPI HRESULT tt_GetClassFile(const WCHAR *path, GUID *clsid)
{
    if (!clsid) return E_INVALIDARG;
    if (!tt_poke_copy(clsid, &CLSID_NULL_, sizeof(CLSID_NULL_))) return E_POINTER;
    if (!path) return E_INVALIDARG;
    tt::Box<ustr> pbox;
    if (!pbox) return E_OUTOFMEMORY;
    HRESULT phr = peek_guest_ustr(path, *pbox);
    if (phr < 0) return phr;
    const WCHAR *pw = reinterpret_cast<const WCHAR *>(pbox->c_str());
    typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
    if (((gfa_t)api_raw("kernel32", "GetFileAttributesW"))(pw) == 0xFFFFFFFFu) return MK_E_CANTOPENFILE;
    typedef HRESULT (WINAPI *isf_t)(const WCHAR *);
    if (((isf_t)api_raw("ole32", "StgIsStorageFile"))(pw) == S_OK) {
        IStorage *s = nullptr;
        typedef HRESULT (WINAPI *oss_t)(const WCHAR *, void *, DWORD, void *, DWORD, IStorage **);
        /* priority mode reads past any share mode of other opens */
        HRESULT hr = ((oss_t)api_raw("ole32", "StgOpenStorage"))(pw, nullptr, 0x40000 /* STGM_PRIORITY */, nullptr, 0, &s);
        if (hr >= 0 && s) {
            tt::CallRefs srefs;
            srefs.hold(s, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            if (tt_probe_com_iface(s, 18, true)) {
                auto *st = static_cast<tt_stg::STATSTG *>(tt_heap_alloc(sizeof(tt_stg::STATSTG), true));
                if (st) {
                    srefs.hold(st, tt_heap_free);
                    { tt::AppCall app; hr = s->Stat(st, tt_stg::STATFLAG_NONAME); }
                    GUID g = st->clsid;
                    WCHAR *pwcs = hr >= 0 ? st->pwcsName : nullptr;
                    srefs.undo(st);
                    if (pwcs) tt_CoTaskMemFree(pwcs);
                    srefs.undo(s);
                    if (hr >= 0 && !(g == CLSID_NULL_))
                        return tt_poke_copy(clsid, &g, sizeof(g)) ? S_OK : E_POINTER;
                }
            }
        }
    }
    const ustr &p = *pbox;
    size_t dot = p.find_last_of(u'.'), slash = p.find_last_of(u"\\/");
    if (dot == ustr::npos || (slash != ustr::npos && dot < slash)) return MK_E_INVALIDEXTENSION;
    const WCHAR *ext_w = reinterpret_cast<const WCHAR *>(p.c_str() + dot);
    typedef LONG (WINAPI *rqv_t)(void *, const WCHAR *, WCHAR *, LONG *);
    const rqv_t rqv = (rqv_t)api_raw("advapi32", "RegQueryValueW");
    void *HKCR = (void *)(intptr_t)(int)0x80000000;
    auto query_reg_u16 = [&](const WCHAR *sub, ustr &out, HRESULT &oom_hr) -> bool {
        oom_hr = S_OK;
        LONG n = 0;
        LONG rc = rqv(HKCR, sub, nullptr, &n);
        if (rc != 0 || n <= 0) return false;
        for (int tries = 0; tries < 4; tries++) {
            size_t chars = ((size_t)n + sizeof(WCHAR) - 1) / sizeof(WCHAR);
            size_t bytes = 0;
            if (!chars || !tt::checked_mul(chars, sizeof(WCHAR), &bytes) || bytes > (size_t)LONG_MAX) {
                oom_hr = E_OUTOFMEMORY;
                return false;
            }
            if (!tt::try_str_reset_resize(out, chars)) { oom_hr = E_OUTOFMEMORY; return false; }
            LONG got = (LONG)bytes;
            rc = rqv(HKCR, sub, reinterpret_cast<WCHAR *>(&out[0]), &got);
            if (rc == 0) {
                size_t len = 0;
                while (len < out.size() && out[len] != 0) len++;
                out.resize(len);
                return !out.empty();
            }
            if (rc == 234 /* ERROR_MORE_DATA */ && got > 0) { n = got; continue; }
            return false;
        }
        return false;
    };
    ustr progid;
    HRESULT oom_hr = S_OK;
    if (!query_reg_u16(ext_w, progid, oom_hr))
        return oom_hr < 0 ? oom_hr : MK_E_INVALIDEXTENSION;
    size_t key_len = 0;
    if (!tt::checked_add(progid.size(), (size_t)6u, &key_len) || !tt::try_str_reserve(progid, key_len))
        return E_OUTOFMEMORY;
    progid.append(u"\\CLSID", 6u);
    ustr cls;
    if (!query_reg_u16(reinterpret_cast<const WCHAR *>(progid.c_str()), cls, oom_hr))
        return oom_hr < 0 ? oom_hr : MK_E_INVALIDEXTENSION;
    typedef HRESULT (WINAPI *cfs_t)(const WCHAR *, GUID *);
    GUID g = CLSID_NULL_;
    if (((cfs_t)api_raw("ole32", "CLSIDFromString"))(reinterpret_cast<const WCHAR *>(cls.c_str()), &g) < 0)
        return MK_E_INVALIDEXTENSION;
    return tt_poke_copy(clsid, &g, sizeof(g)) ? S_OK : E_POINTER;
}

HRESULT tt_class_moniker_parse(const std::u16string &name, ULONG *eaten, IMoniker **out);   /* ole32_ext.cpp */
/* MkParseDisplayName: class monikers ("clsid:..."), ProgID-prefixed monikers ("winmgmts:...", etc.) via CLSIDFromProgID + IParseDisplayName,
 * otherwise a file path with optional "!item" parts. */
static WINAPI HRESULT tt_MkParseDisplayName(IBindCtx *bc, const WCHAR *name, ULONG *eaten, IMoniker **out)
{
    if (!bc || !name || !eaten || !out) return E_INVALIDARG;   /* the outputs stay as they are */
    if (!tt_mem_readable(bc, sizeof(void *)) || !tt_mem_writable(eaten, sizeof(*eaten)) || !tt_mem_writable(out, sizeof(*out)))
        return E_POINTER;
    struct MkBufs { ustr s, prefix, path; };
    tt::Box<MkBufs> mb;
    if (!mb) return E_OUTOFMEMORY;
    ustr &s = mb->s;
    HRESULT phr = peek_guest_ustr(name, s);
    if (phr < 0) return phr;
    if (s.empty()) return E_INVALIDARG;
    if (!mk_poke(out, (IMoniker *)nullptr) || !mk_poke(eaten, (ULONG)0)) return E_POINTER;
    if (s.size() > 6 && s[5] == u':' && (s[0] | 32) == u'c' && (s[1] | 32) == u'l' && (s[2] | 32) == u's' && (s[3] | 32) == u'i' && (s[4] | 32) == u'd')
        return tt_class_moniker_parse(s, eaten, out);
    /* ProgID prefix: "@ProgID[:...]" or "ProgID:..." (ProgID >= 2 chars of [A-Za-z0-9._-], excludes drive letters like "C:\...") */
    bool has_at = (!s.empty() && s[0] == u'@');
    size_t pstart = has_at ? 1 : 0;
    size_t colon = s.find(u':', pstart);
    size_t pend = (colon != ustr::npos) ? colon : (has_at ? s.size() : ustr::npos);
    if (pend != ustr::npos && pend - pstart >= 2) {
        bool progid_ok = true;
        for (size_t i = pstart; i < pend; i++) {
            char16_t c = s[i];
            if (!((c >= u'a' && c <= u'z') || (c >= u'A' && c <= u'Z') || (c >= u'0' && c <= u'9') || c == u'.' || c == u'_' || c == u'-')) {
                progid_ok = false; break;
            }
        }
        if (progid_ok) {
            mb->prefix = s.substr(pstart, pend - pstart);
            GUID clsid = {};
            typedef HRESULT (WINAPI *cfp_t)(const WCHAR *, GUID *);
            if (((cfp_t)api_raw("ole32", "CLSIDFromProgID"))((const WCHAR *)mb->prefix.c_str(), &clsid) == S_OK) {
                IParseDisplayName *pdn = nullptr;
                typedef HRESULT (WINAPI *cgco_t)(const GUID *, DWORD, void *, const GUID *, void **);
                typedef HRESULT (WINAPI *cci_t)(const GUID *, void *, DWORD, const GUID *, void **);
                HRESULT hr = ((cgco_t)api_raw("ole32", "CoGetClassObject"))(&clsid, 0x17, nullptr, &IID_IParseDisplayName, (void **)&pdn);
                if (hr < 0 || !pdn)
                    hr = ((cci_t)api_raw("ole32", "CoCreateInstance"))(&clsid, nullptr, 0x17, &IID_IParseDisplayName, (void **)&pdn);
                if (hr >= 0 && pdn) {
                    tt::CallRefs refs;
                    refs.hold(pdn, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                    if (!tt_probe_com_iface(pdn, 4, true)) return E_INVALIDARG;
                    { tt::AppCall app; hr = pdn->ParseDisplayName(bc, (WCHAR *)name, eaten, out); }
                    return hr;
                }
            }
        }
    }
    if (has_at) return (HRESULT)0x800401F3;   /* CO_E_CLASSSTRING: "@" names a class, never a file */
    size_t k = s.find(u'!');
    mb->path = s.substr(0, k);
    ustr &path = mb->path;
    if (path.empty()) return MK_E_SYNTAX;
    IMoniker *m = nullptr;
    HRESULT hr = tt_CreateFileMoniker((const WCHAR *)path.c_str(), &m);
    if (hr < 0) return hr;
    tt::CallRefs mk_refs;
    mk_refs.hold(m);
    /* Win11 MkParseDisplayName (FindFileMoniker) requires the target to be running in the ROT or exist on disk:
     * a missing path cannot be opened, a name that is no path is a syntax error. */
    bool exists = false;
    IRunningObjectTable *r = nullptr;
    if (tt_probe_com_iface(bc, 9, true)) {
        HRESULT rhr = E_FAIL;
        { tt::AppCall app; rhr = bc->GetRunningObjectTable(&r); }
        if (rhr >= 0 && r) {
            mk_refs.hold(r, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            if (tt_probe_com_iface(r, 6, true)) {
                HRESULT isr = S_FALSE;
                { tt::AppCall app; isr = r->IsRunning(m); }
                if (isr == S_OK) exists = true;
            }
            mk_refs.undo(r);
        }
    }
    if (!exists) {
        typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
        auto gfa = (gfa_t)api_raw("kernel32", "GetFileAttributesW");
        if (gfa && gfa((const WCHAR *)path.c_str()) != 0xFFFFFFFFu /* INVALID_FILE_ATTRIBUTES */) exists = true;
    }
    if (!exists) return path.find(u'\\') != ustr::npos ? (HRESULT)0x800401EA /* MK_E_CANTOPENFILE */ : MK_E_SYNTAX;
    size_t at = path.size();
    if (at == s.size()) {
        ULONG ue = (ULONG)at;
        if (!mk_poke(eaten, ue) || !mk_poke(out, m)) {
            mk_poke(eaten, (ULONG)0);
            return E_POINTER;
        }
        mk_refs.give(m);
        return S_OK;
    }
    /* each "!item" is an item moniker; one composite of all parts (linear in the string) */
    CompositeMoniker *comp = new (std::nothrow) CompositeMoniker();
    if (!comp) return E_OUTOFMEMORY;
    mk_refs.give(m);
    comp->parts.push_back(m);
    while (at < s.size()) {
        size_t e = s.find(u'!', at + 1);
        if (e == ustr::npos) e = s.size();
        ItemMoniker *it = new (std::nothrow) ItemMoniker();
        if (!it) { comp->Release(); return E_OUTOFMEMORY; }
        it->delim = u"!"; it->item = s.substr(at + 1, e - at - 1);
        if (!it->publish()) { it->Release(); comp->Release(); return E_OUTOFMEMORY; }
        if (!tt::try_vec_grow(comp->parts, comp->parts.size() + 1)) { it->Release(); comp->Release(); return E_OUTOFMEMORY; }
        comp->parts.push_back(it);
        at = e;
    }
    if (!comp->publish()) { comp->Release(); return E_OUTOFMEMORY; }
    ULONG ue = (ULONG)at;
    if (!mk_poke(eaten, ue) || !mk_poke(out, static_cast<IMoniker *>(comp))) {
        mk_poke(eaten, (ULONG)0);
        comp->Release();
        return E_POINTER;
    }
    return S_OK;
}

extern "C" DWORD tt_moniker_anti_count(void *m) { return anti_count(static_cast<IMoniker *>(m)); }
extern "C" HRESULT tt_moniker_anti_create(DWORD n, void **out) { return anti_create(n, reinterpret_cast<IMoniker **>(out)); }

TT_EXPORTS("ole32", ole32_moniker, TT_X(CreateFileMoniker), TT_X(CreateItemMoniker), TT_X(CreateAntiMoniker),
           TT_X(CreatePointerMoniker), TT_X(CreateGenericComposite), TT_X(BindMoniker), TT_X(GetClassFile), TT_X(MkParseDisplayName))
