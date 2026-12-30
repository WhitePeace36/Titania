/*
 * COM support for builtin servers (MMDevAPI/WASAPI today; XAudio2, DirectInput, MF later).
 *
 * Interfaces are plain C++ abstract classes whose virtual methods use the Windows calling
 * convention (WINAPI == ms_abi). With single inheritance, no virtual destructor and no RTTI
 * the Itanium vtable has exactly the COM layout: the object's first word points at an array
 * of function pointers in declaration order. Objects that expose several interfaces use
 * tear-off helper objects instead of multiple inheritance, so no this-adjusting thunks are
 * ever generated across the ABI boundary.
 */
#pragma once
#include "titania.h"
#include "../src/util/unwind_undo.h"

extern __thread bool tt_unwind_ending;

WINAPI bool tt_code_callable(const void *p);   /* loader.cpp */

typedef LONG HRESULT;
typedef LONGLONG REFERENCE_TIME;

struct GUID { DWORD d1; WORD d2, d3; BYTE d4[8]; };
static_assert(sizeof(GUID) == 16);
inline bool operator==(const GUID &a, const GUID &b) { return !memcmp(&a, &b, sizeof a); }
/* Hide &iid from GCC's nonnull-reference optimization so COM QueryInterface
 * implementations can safely reject C callers passing a NULL REFIID. */
inline const GUID *tt_refiid_ptr(const GUID &iid)
{
    const GUID *p = &iid;
    __asm__("" : "+r"(p));
    return p;
}
#define TT_GUID(name, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    inline constexpr GUID name = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

#define S_OK ((HRESULT)0)
#define S_FALSE ((HRESULT)1)
#define E_NOTIMPL ((HRESULT)0x80004001)
#define E_NOINTERFACE ((HRESULT)0x80004002)
#define E_POINTER ((HRESULT)0x80004003)
#define E_FAIL ((HRESULT)0x80004005)
#define E_OUTOFMEMORY ((HRESULT)0x8007000E)
#define E_INVALIDARG ((HRESULT)0x80070057)
#define E_NOTFOUND ((HRESULT)0x80070490)
#define CLASS_E_NOAGGREGATION ((HRESULT)0x80040110)
#define REGDB_E_CLASSNOTREG ((HRESULT)0x80040154)

TT_GUID(IID_IUnknown, 0x00000000, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IClassFactory, 0x00000001, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

/* PROPVARIANT (24 bytes on x64) and PROPERTYKEY */
/* VARTYPE values (wtypes.h), shared with VARIANT in oleauto.h */
enum : unsigned short {
    VT_EMPTY = 0, VT_NULL = 1, VT_I2 = 2, VT_I4 = 3, VT_R4 = 4, VT_R8 = 5, VT_CY = 6, VT_DATE = 7, VT_BSTR = 8,
    VT_DISPATCH = 9, VT_ERROR = 10, VT_BOOL = 11, VT_VARIANT = 12, VT_UNKNOWN = 13, VT_DECIMAL = 14, VT_I1 = 16,
    VT_UI1 = 17, VT_UI2 = 18, VT_UI4 = 19, VT_I8 = 20, VT_UI8 = 21, VT_INT = 22, VT_UINT = 23, VT_VOID = 24,
    VT_HRESULT = 25, VT_PTR = 26, VT_SAFEARRAY = 27, VT_CARRAY = 28, VT_USERDEFINED = 29, VT_LPSTR = 30,
    VT_LPWSTR = 31, VT_RECORD = 36, VT_INT_PTR = 37, VT_UINT_PTR = 38, VT_BLOB = 65, VT_CLSID = 72,
    VT_VECTOR = 0x1000, VT_ARRAY = 0x2000, VT_BYREF = 0x4000, VT_RESERVED = 0x8000, VT_TYPEMASK = 0x0fff,
};
struct PROPVARIANT {
    USHORT vt, r1, r2, r3;
    union {
        ULONG ulVal; LONG lVal; ULONGLONG uhVal; LONGLONG hVal; WCHAR *pwszVal; GUID *puuid;
        double dblVal; float fltVal; short boolVal; void *punkVal;   /* punkVal: an IUnknown */
        struct { ULONG cbSize; BYTE *pBlobData; } blob;               /* also VT_VECTOR | VT_UI1 (caub) */
    };
};
static_assert(sizeof(PROPVARIANT) == (TT_64 ? 24 : 16));
struct PROPERTYKEY { GUID fmtid; DWORD pid; };
inline bool operator==(const PROPERTYKEY &a, const PROPERTYKEY &b) { return a.fmtid == b.fmtid && a.pid == b.pid; }

/* CoTaskMemAlloc'd UTF-16 copy (callers free it with CoTaskMemFree; IMallocSpy-aware) */
extern "C" {
WINAPI void *tt_CoTaskMemAlloc(SIZE_T n);
}
inline WCHAR *tt_co_wcsdup(const WCHAR *s)
{
    size_t len = tt_wcslen(s);
    if (len >= SIZE_MAX / sizeof(WCHAR)) return nullptr;
    size_t n = (len + 1) * sizeof(WCHAR);
    WCHAR *r = (WCHAR *)tt_CoTaskMemAlloc(n);
    if (!r) return nullptr;
    memcpy(r, s, n);
    return r;
}

namespace tt { struct IUnknown; }

/* Fault-safe out-of-line COM QueryInterface helpers (src/com_runtime.cpp).
 * Declared WINAPI + noinline so x86_64 COM QueryInterface callers incur 0 XMM6-15 spills
 * and 0 stack canaries, and kept non-COMDAT so tt_peek_table relocations never enter template COMDATs. */
extern "C" {
WINAPI bool tt_com_qi_begin(const GUID *piid, void **out, GUID *out_iid);
WINAPI bool tt_com_qi_publish(void **out, void *iface);
WINAPI HRESULT tt_com_qi_publish_ref(void **out, void *iface, void *rollback);
WINAPI HRESULT tt_com_qi_check(const GUID *piid, void **out,
                               const GUID *const *iids, size_t count,
                               bool allow_iunknown);
WINAPI HRESULT tt_com_qi_check1(const GUID *piid, void **out,
                                const GUID *iid0, bool allow_iunknown);
WINAPI bool tt_com_outer_slot_ok(const tt::IUnknown *u, size_t slot);
WINAPI HRESULT tt_com_outer_qi(tt::IUnknown *o, const GUID *piid, void **out);
WINAPI void *tt_com_outer_slot_fn(const void *u, size_t slot);
}

namespace tt {

struct IUnknown {
    virtual HRESULT WINAPI QueryInterface(const GUID &iid, void **out) = 0;
    virtual ULONG WINAPI AddRef() = 0;
    virtual ULONG WINAPI Release() = 0;
};

/* reference counting for a concrete class implementing interface I */
template <class Derived, class I> class Com : public I {
    LONG refs_ = 1;
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector, visibility("hidden"))) destroy_cold(uintptr_t self, uintptr_t)
    {
        delete static_cast<Derived *>(reinterpret_cast<Com *>(self));
        return 0;
    }
public:
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(destroy_cold, this, 0);
        return (ULONG)r;
    }
protected:
    /* QueryInterface helper: answers IUnknown and the listed IIDs with `this` */
    HRESULT qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = iids.size() <= 1
            ? tt_com_qi_check1(piid, out, iids.size() ? *iids.begin() : nullptr, true)
            : tt_com_qi_check(piid, out, iids.begin(), iids.size(), true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<I *>(this), static_cast<I *>(this));
    }
};

/* Validate a possibly guest-provided controlling IUnknown and its vtable slot before calling under tt::AppCall. */
inline bool com_outer_slot_ok(const tt::IUnknown *u, size_t slot)
{
    return tt_com_outer_slot_ok(u, slot);
}

/* Out-of-line cold forwarding helpers for aggregated AddRef/Release so non-aggregated AggCom::AddRef/Release
 * stay 0-spill, 0-realign, and 0-canary on x64+i386 while sharing one COMDAT across AggCom instantiations. */
template <class = void> struct com_agg_cold {
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector, visibility("hidden"))) addref(uintptr_t o_raw, uintptr_t)
    {
        auto *o = reinterpret_cast<tt::IUnknown *>(o_raw);
        if (!com_outer_slot_ok(o, 1)) return 0;
        tt::AppCall app;
        return o->AddRef();
    }
    static ULONG WINAPI __attribute__((noinline, cold, no_stack_protector, visibility("hidden"))) release(tt::IUnknown *o)
    {
        if (!com_outer_slot_ok(o, 2)) return 0;
        tt::AppCall app;
        return o->Release();
    }
};

/* Aggregatable COM base (CRTP — zero extra vtable slots, identical COM vtable layout to Com<Derived, I>).
 * Derived defines `HRESULT inner_qi(const GUID &iid, void **out)`. When aggregated (`outer_ != nullptr`),
 * the primary interface and any tear-offs delegating to it forward QI/AddRef/Release to `outer_`, while
 * `inner_unknown()` exposes the non-delegating IUnknown with its own refcount. */
template <class Derived, class I> class AggCom : public I {
    struct InnerUnk final : tt::IUnknown {
        AggCom *self_;
        explicit InnerUnk(AggCom *s) : self_(s) {}
        HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override
        {
            GUID g{};
            if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
            if (g == IID_IUnknown) {
                self_->inner_addref();
                return tt_com_qi_publish_ref(out, static_cast<tt::IUnknown *>(this), static_cast<tt::IUnknown *>(this));
            }
            return static_cast<Derived *>(self_)->inner_qi(g, out);
        }
        ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return self_->inner_addref(); }
        ULONG WINAPI __attribute__((no_stack_protector)) Release() override { return self_->inner_release(); }
    };
    LONG refs_ = 1;
    tt::IUnknown *outer_ = nullptr;
    InnerUnk inner_{ this };
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector, visibility("hidden"))) release_cold(uintptr_t self, uintptr_t o_raw)
    {
        if (auto *o = reinterpret_cast<tt::IUnknown *>(o_raw))
            return com_agg_cold<>::release(o);
        delete static_cast<Derived *>(reinterpret_cast<AggCom *>(self));
        return 0;
    }
public:
    void set_outer(tt::IUnknown *outer) { outer_ = outer; }
    tt::IUnknown *outer() const { return outer_; }
    tt::IUnknown *controlling_unknown() { return outer_ ? outer_ : static_cast<I *>(this); }
    tt::IUnknown *inner_unknown() { return &inner_; }
    ULONG __attribute__((always_inline)) inner_addref() { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG __attribute__((always_inline)) inner_release()
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(release_cold, this, 0);
        return (ULONG)r;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override
    {
        if (tt::IUnknown *o = outer_) return tt_com_outer_qi(o, tt_refiid_ptr(iid), out);
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        return static_cast<Derived *>(this)->inner_qi(g, out);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override
    {
        if (tt::IUnknown *o = outer_; __builtin_expect(o != nullptr, 0))
            return (ULONG)TT_COLD_CALL(com_agg_cold<>::addref, o, 0);
        return inner_addref();
    }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        tt::IUnknown *o = outer_;
        if (__builtin_expect(o == nullptr, 1)) {
            LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
            if (__builtin_expect(r != 0, 1)) return (ULONG)r;
        }
        return (ULONG)TT_COLD_CALL(release_cold, this, o);
    }
protected:
    HRESULT qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = iids.size() <= 1
            ? tt_com_qi_check1(piid, out, iids.size() ? *iids.begin() : nullptr, !outer_)
            : tt_com_qi_check(piid, out, iids.begin(), iids.size(), !outer_);
        if (hr != S_OK) return hr;
        if (outer_ && !com_outer_slot_ok(outer_, 1)) return E_FAIL;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<I *>(this), static_cast<I *>(this));
    }
};

/* Finish creating an aggregatable COM object (adopts `obj` whose initial inner refcount is 1). */
template <class T>
inline HRESULT finish_agg(T *obj, tt::IUnknown *outer, const GUID &iid, void **out)
{
    GUID g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) {
        if (obj) obj->inner_release();
        return E_POINTER;
    }
    if (!obj) return E_OUTOFMEMORY;
    if (outer) {
        if (!(g == IID_IUnknown)) {
            obj->inner_release();
            return E_NOINTERFACE;
        }
        obj->set_outer(outer);
        return tt_com_qi_publish_ref(out, obj->inner_unknown(), obj->inner_unknown());
    }
    HRESULT hr = obj->QueryInterface(g, out);
    obj->Release();
    return hr;
}

/* owning pointer to a COM object (Release on destruction) */
template <class T> class ComPtr {
    T *p_ = nullptr;
public:
    ComPtr() = default;
    explicit ComPtr(T *p) : p_(p) {}            /* adopts the reference */
    ComPtr(const ComPtr &o) : p_(o.p_) { if (p_) p_->AddRef(); }
    ComPtr &operator=(const ComPtr &o)
    {
        if (o.p_) o.p_->AddRef();
        T *old = p_;
        p_ = o.p_;
        if (old) old->Release();
        return *this;
    }
    ~ComPtr()
    {
        T *old = p_;
        p_ = nullptr;
        if (old) old->Release();
    }
    T *operator->() const { return p_; }
    T *get() const { return p_; }
    explicit operator bool() const { return p_ != nullptr; }
};

/* Guest-accessible copy of a GUID for passing REFIID/REFCLSID into guest COM methods
 * (H48-UNI-04): uses the caller's stack when in guest user space (< 2 GiB on non-LAA i386,
 * off x64 host/syscall stacks), otherwise tt_heap_alloc with an unwind-safe cleanup guard.
 * On OOM in the heap-fallback path, ptr() returns nullptr (never falls back to >= 2 GiB). */
struct StackGuid {
    GuestScratch<GUID> scratch_;
    UnwindUndo undo_;
    static void unwind_free(void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); }
    __attribute__((always_inline)) explicit StackGuid(const GUID &src)
        : scratch_(), undo_(scratch_.heap ? (void *)scratch_.get() : nullptr, unwind_free)
    {
        if (scratch_.ptr) {
            *scratch_.ptr = src;
            __asm__ volatile("" : "+m"(*scratch_.ptr));
        }
    }
    __attribute__((always_inline)) ~StackGuid() = default;
    StackGuid(const StackGuid &) = delete;
    StackGuid &operator=(const StackGuid &) = delete;
    __attribute__((always_inline)) explicit operator bool() const noexcept { return scratch_.ptr != nullptr; }
    __attribute__((always_inline)) const GUID *ptr() const noexcept { return scratch_.ptr; }
    __attribute__((always_inline)) operator const GUID &() const noexcept { return *scratch_.ptr; }
};

/* Fault-safe, < 2 GiB-safe, unwind-safe QueryInterface call on a possibly guest-implemented
 * COM object (H51-UNI-08). Validates `unk`, vtable slot 0 (`QueryInterface`), and code
 * callability before entering `tt::AppCall`; stages both the IID and out-pointer in
 * guest-accessible memory with zero >= 2 GiB fallback on OOM and `!tt_unwind_ending` cleanup. */
inline HRESULT com_qi_guest(IUnknown *unk, const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    void *fn = unk ? tt_com_outer_slot_fn(unk, 0) : nullptr;
    if (!fn) return E_NOINTERFACE;
    struct QiStage { GUID iid; void *res; };
    GuestScratch<QiStage> st;
    if (!st) return E_OUTOFMEMORY;
    st->iid = iid;
    st->res = nullptr;
    __asm__ volatile("" : "+m"(*st.get()));
    UnwindUndo st_undo(st.heap ? (void *)st.get() : nullptr,
                       [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
    HRESULT hr;
    {
        AppCall app;
        hr = reinterpret_cast<HRESULT (WINAPI *)(IUnknown *, const GUID &, void **)>(fn)(unk, st->iid, &st->res);
    }
    if (hr >= 0 && st->res) *out = st->res;
    return hr;
}

} // namespace tt

/* builtin COM class registry (CoCreateInstance / CoGetClassObject in ole32) */
typedef HRESULT (*tt_com_factory)(const GUID &iid, void **out);
typedef HRESULT (*tt_com_agg_factory)(tt::IUnknown *outer, const GUID &iid, void **out);
struct tt_com_class {
    const GUID *clsid;
    tt_com_factory create;
    const char *name;
    tt_com_class *next;
    tt_com_agg_factory create_agg = nullptr;
};
void tt_com_register(tt_com_class *c);
HRESULT tt_com_create(const GUID &clsid, const GUID &iid, void **out);
#define TT_COM_CLASS(tag, clsid, factory)                                                 \
    static tt_com_class tt_cc_##tag = { &clsid, factory, #tag, nullptr, nullptr };        \
    __attribute__((constructor)) static void tt_ccreg_##tag(void) { tt_com_register(&tt_cc_##tag); }
#define TT_COM_CLASS_AGG(tag, clsid, factory)                                             \
    static tt_com_class tt_cc_##tag = { &clsid, nullptr, #tag, nullptr, factory };        \
    __attribute__((constructor)) static void tt_ccreg_##tag(void) { tt_com_register(&tt_cc_##tag); }
