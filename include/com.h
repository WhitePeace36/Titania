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

typedef LONG HRESULT;
typedef LONGLONG REFERENCE_TIME;

struct GUID { DWORD d1; WORD d2, d3; BYTE d4[8]; };
static_assert(sizeof(GUID) == 16);
inline bool operator==(const GUID &a, const GUID &b) { return !memcmp(&a, &b, sizeof a); }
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
enum { VT_EMPTY = 0, VT_I4 = 3, VT_BOOL = 11, VT_UI4 = 19, VT_LPWSTR = 31, VT_CLSID = 72, VT_BLOB = 65 };
struct PROPVARIANT {
    USHORT vt, r1, r2, r3;
    union {
        ULONG ulVal; LONG lVal; ULONGLONG uhVal; WCHAR *pwszVal; GUID *puuid;
        struct { ULONG cbSize; BYTE *pBlobData; } blob;
    };
};
static_assert(sizeof(PROPVARIANT) == 24);
struct PROPERTYKEY { GUID fmtid; DWORD pid; };
inline bool operator==(const PROPERTYKEY &a, const PROPERTYKEY &b) { return a.fmtid == b.fmtid && a.pid == b.pid; }

/* CoTaskMemAlloc'd UTF-16 copy (callers free with CoTaskMemFree, which is free()) */
inline WCHAR *tt_co_wcsdup(const WCHAR *s)
{
    size_t n = (tt_wcslen(s) + 1) * sizeof(WCHAR);
    WCHAR *r = (WCHAR *)malloc(n);
    memcpy(r, s, n);
    return r;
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
public:
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete static_cast<Derived *>(this);
        return (ULONG)r;
    }
protected:
    /* QueryInterface helper: answers IUnknown and the listed IIDs with `this` */
    HRESULT qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        if (!out) return E_POINTER;
        bool match = iid == IID_IUnknown;
        for (const GUID *g : iids) match = match || iid == *g;
        if (!match) { *out = nullptr; return E_NOINTERFACE; }
        AddRef();
        *out = static_cast<I *>(this);
        return S_OK;
    }
};

/* owning pointer to a COM object (Release on destruction) */
template <class T> class ComPtr {
    T *p_ = nullptr;
public:
    ComPtr() = default;
    explicit ComPtr(T *p) : p_(p) {}            /* adopts the reference */
    ComPtr(const ComPtr &o) : p_(o.p_) { if (p_) p_->AddRef(); }
    ComPtr &operator=(const ComPtr &o) { if (o.p_) o.p_->AddRef(); if (p_) p_->Release(); p_ = o.p_; return *this; }
    ~ComPtr() { if (p_) p_->Release(); }
    T *operator->() const { return p_; }
    T *get() const { return p_; }
    explicit operator bool() const { return p_ != nullptr; }
};

} // namespace tt

/* builtin COM class registry (CoCreateInstance / CoGetClassObject in ole32) */
typedef HRESULT (*tt_com_factory)(const GUID &iid, void **out);
struct tt_com_class { const GUID *clsid; tt_com_factory create; const char *name; tt_com_class *next; };
void tt_com_register(tt_com_class *c);
HRESULT tt_com_create(const GUID &clsid, const GUID &iid, void **out);
#define TT_COM_CLASS(tag, clsid, factory)                                                 \
    static tt_com_class tt_cc_##tag = { &clsid, factory, #tag, nullptr };                 \
    __attribute__((constructor)) static void tt_ccreg_##tag(void) { tt_com_register(&tt_cc_##tag); }
