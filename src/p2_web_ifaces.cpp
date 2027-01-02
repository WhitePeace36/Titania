/*
 * p2_web_ifaces.cpp: Real Windows-parity COM interface implementations for P2-2 web/XML:
 *   - URL Monikers (16 interfaces):
 *       IBindHost, ISoftDistExt, IInternetHostSecurityManager, IBindStatusCallbackEx,
 *       IWinInetInfo, IWinInetHttpInfo, IUriBuilderFactory, IAuthenticateEx,
 *       IHttpNegotiate2, IWinInetHttpTimeouts, IWindowForBindingUI, IHttpSecurity,
 *       IMonikerProp, IBindProtocol, IGetBindHandle, IBindCallbackRedirect
 *   - MSXML SAX2 / VBSAX2 / Filters / Namespace / XHR2-3 (22 interfaces):
 *       ISAXXMLReader, IVBSAXXMLReader, ISAXXMLFilter, IVBSAXXMLFilter, IMXXMLFilter,
 *       IVBSAXAttributes, IVBSAXContentHandler, ISAXLexicalHandler, IVBSAXLexicalHandler,
 *       ISAXDeclHandler, IVBSAXDeclHandler, ISAXDTDHandler, IVBSAXDTDHandler,
 *       ISAXLocator, IVBSAXLocator, IVBSAXErrorHandler, ISAXEntityResolver,
 *       IVBSAXEntityResolver, IMXNamespacePrefixes, IMXSchemaDeclHandler,
 *       IXMLHTTPRequest2Callback, IXMLHTTPRequest3Callback
 *   - MSXML SOM (14 interfaces) + ParseErrorCollection + IDSOControl:
 *       ISchema, ISchemaItem, ISchemaItemCollection, ISchemaStringCollection,
 *       ISchemaType, ISchemaComplexType, ISchemaElement, ISchemaAttribute,
 *       ISchemaAttributeGroup, ISchemaParticle, ISchemaModelGroup, ISchemaAny,
 *       ISchemaNotation, ISchemaIdentityConstraint,
 *       IXMLDOMParseErrorCollection, IDSOControl
 *   (IXMLDOMParseError2, IXMLDOMEntity, IXMLDOMNotation, IXTLRuntime are wired directly
 *    into src/msxml.cpp alongside ParseError and NodeImpl.)
 *
 * All COM interfaces and classes live inside `namespace tt_p2_web_ifaces` (never anonymous
 * namespace), have no virtual destructors, use 32-bit LONG/int32_t/DWORD matching Windows
 * ABI on both x86_64 and i386, probe all guest pointers and guest COM vtables, and never
 * invoke guest callbacks or AddRef/Release while holding any mutex.
 */
#include "p2_web_ifaces.h"
#include "titania.h"
#include "util/c_locale.h"

#define P2WEB_BUILTIN(dll, name) ({ \
    static void *tt_cached_slot_ = nullptr; \
    tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); \
})
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/com_publish.h"
#include "util/sysv_lock.h"
#include <type_traits>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
/* Non-COMDAT fault-safe COM out-pointer helpers (H32-AV-05 / H84-AV-12). */
template <typename T>
static inline __attribute__((always_inline)) bool p2w_poke_ptr(T **out, T *val)
{
    return tt::com_poke_ptr_ms(static_cast<void **>(static_cast<void *>(out)),
                               const_cast<void *>(static_cast<const void *>(val)));
}
template <typename T>
static inline __attribute__((always_inline)) bool p2w_poke(T *dst, T val)
{
    if constexpr (std::is_pointer_v<T>) {
        return tt::com_poke_ptr_ms(static_cast<void **>(static_cast<void *>(dst)),
                                   const_cast<void *>(static_cast<const void *>(val)));
    } else if constexpr (sizeof(T) == 4 && std::is_integral_v<T>) {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dst), static_cast<uint32_t>(val));
    } else if constexpr (sizeof(T) == 2 && std::is_integral_v<T>) {
        uintptr_t a = reinterpret_cast<uintptr_t>(dst);
        if (__builtin_expect(!a || a + 1u < a, 0)) return false;
        return tt_probe_poke_u16(dst, static_cast<uint16_t>(val));
    } else {
        return dst && tt_probe_poke_copy(dst, &val, sizeof(val));
    }
}
template <typename T>
static inline __attribute__((always_inline)) bool p2w_peek(T *dst, const T *src) { return dst && src && tt_probe_peek_copy(dst, src, sizeof(T)); }
template <typename T>
static inline __attribute__((always_inline)) bool zero_out(T **out) { return out && tt::com_clear(out); }
template <typename T, typename O>
static inline __attribute__((always_inline)) HRESULT p2w_publish(T **out, O *o)
{
    return tt::com_publish_owned(out, static_cast<T *>(o), o);
}
template <typename T, typename O>
static inline __attribute__((always_inline)) HRESULT p2w_publish_ref(T **out, O *o)
{
    return tt::com_publish(out, static_cast<T *>(o), o);
}
#include "util/stack_room.h"
#include "util/com_slots.h"
#include <locale.h>
#include "util/com_box.h"
#include "util/box_vec.h"
#include "util/com_cold.h"
#include "util/call_refs.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/str_conv.h"
#include "util/url_pct.h"
#include "com.h"
#include "com_moniker.h"
#include "util/com_alloc.h"
#include "oaidl.h"
#include "oleauto.h"
#include "util/oleaut_decl.h"
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/hash.h>
#include <pthread.h>
#include <ctype.h>
#include <math.h>
#include <new>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <algorithm>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

extern void tt_com_register_progid(const char *progid, const GUID *clsid);

namespace {
using tt::StackGuid;
template <class Fn>
static inline HRESULT with_sg(const GUID &src, Fn &&fn)
{
    StackGuid sg(src);
    if (!sg) return E_OUTOFMEMORY;
    return fn(static_cast<const GUID &>(sg));
}

static inline double c_strtod(const char *s, char **end) noexcept
{
    locale_t loc = tt_c_numeric_locale();
    return loc ? strtod_l(s, end, loc) : strtod(s, end);
}
}
extern WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
extern HRESULT tt_msxml_read_stream(tt::IUnknown *u, std::string *out);

namespace tt_p2_web_ifaces {

using tt::IUnknown;

/* ================================================================== Constants & Helpers */

static constexpr HRESULT E_NOTIMPL_        = (HRESULT)0x80004001;
static constexpr HRESULT E_NOINTERFACE_    = (HRESULT)0x80004002;
static constexpr HRESULT E_POINTER_        = (HRESULT)0x80004003;
static constexpr HRESULT E_FAIL_           = (HRESULT)0x80004005;
static constexpr HRESULT E_OUTOFMEMORY_    = (HRESULT)0x8007000E;
static constexpr HRESULT E_INVALIDARG_     = (HRESULT)0x80070057;
static constexpr HRESULT E_INSUFF_BUF_     = (HRESULT)0x8007007A;
static constexpr HRESULT E_NOT_FOUND_      = (HRESULT)0x80070490;
static constexpr HRESULT DISP_E_UNKNOWN_   = (HRESULT)0x80020006;
static constexpr HRESULT DISP_E_MEMBER_    = (HRESULT)0x80020003;

static const GUID IID_IUnknown_  = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IDispatch_ = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IEnumVARIANT_ = { 0x00020404, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IMoniker_  = { 0x0000000F, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IBinding_  = { 0x79EAC9C0, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID IID_IUri_      = { 0xA39EE748, 0x6A27, 0x4817, { 0xA6,0xF2,0x13,0x91,0x4B,0xEF,0x58,0x90 } };
static const GUID IID_IUriBuilder_ = { 0x4221B2E1, 0x8955, 0x46C0, { 0xBD,0x5B,0xDE,0x98,0x97,0x56,0x5D,0xE7 } };
static const GUID IID_IXMLDOMDocument_ = { 0x2933BF81, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
static const GUID CLSID_DOMDocument60_ = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };

static inline __attribute__((always_inline)) bool probe_qi(const GUID *iid_ptr, void **out, GUID *gid, HRESULT *err)
{
    if (!zero_out(out)) { *err = E_POINTER_; return false; }
    if (!tt_probe_read_guid(iid_ptr, gid)) { *err = E_POINTER_; return false; }
    return true;
}

static bool probe_vtable(const void *obj, size_t min_slots)
{
    return tt_probe_com_iface(obj, min_slots, true);
}

[[gnu::noinline]] static bool safe_read_wstr(const WCHAR *p, std::u16string *out, bool allow_null = true)
{
    if (!out) return false;
    out->clear();
    if (!p) return allow_null;
    size_t len = 0;
    if (!tt_peek_len(p, &len)) return false;
    if (!len) return true;
    size_t bytes = 0;
    if (!tt::checked_mul(len, sizeof(WCHAR), &bytes)) return false;
    if (!tt::try_str_reset_resize(*out, len)) return false;
    if (!tt_peek_copy(&(*out)[0], p, bytes)) { out->clear(); return false; }
    return true;
}

[[gnu::noinline]] static bool safe_read_wstr_len(const WCHAR *p, int32_t n, std::u16string *out)
{
    if (n == -1) return safe_read_wstr(p, out, true);
    if (n < 0 || !out) return false;
    out->clear();
    if (!n) return true;
    const size_t len = (size_t)n;
    size_t bytes = 0;
    if (!p || !tt::checked_mul(len, sizeof(WCHAR), &bytes) || !tt_mem_readable(p, bytes)) return false;
    if (!tt::try_str_reset_resize(*out, len)) return false;
    if (!tt_peek_copy(&(*out)[0], p, bytes)) { out->clear(); return false; }
    return true;
}

static bool safe_read_bstr_ptr(BSTR *pb, std::u16string *out)
{
    BSTR b = nullptr;
    if (!p2w_peek(&b, pb)) return false;
    return safe_read_wstr(b, out, true);
}

static std::u16string utf8_to_u16(const char *s, int len = -1)
{
    if (!s) return {};
    return len < 0 ? tt_utf8_to_u16(s) : tt_utf8_to_u16(s, (size_t)len);
}
static std::string u16_to_utf8(const std::u16string &s) { return tt_u16_to_utf8(s); }

static BSTR alloc_bstr(const std::u16string &s) { return tt_alloc_bstr(s); }

static BSTR alloc_bstr_utf8(const std::string &s) { return tt_alloc_bstr_utf8_len(s.data(), s.size()); }

static WCHAR *alloc_cotask_wstr(const std::u16string &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *p = static_cast<WCHAR *>(tt_CoTaskMemAlloc(bytes));
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

static WINAPI HRESULT out_bstr(BSTR *out, const std::u16string &s)
{
    if (!zero_out(out)) return E_POINTER_;
    BSTR b = alloc_bstr(s);
    if (!b) return E_OUTOFMEMORY_;
    if (!p2w_poke_ptr(out, b)) { tt_SysFreeString(b); return E_POINTER_; }
    return S_OK;
}

static WINAPI HRESULT out_bstr_utf8(BSTR *out, const std::string &s)
{
    if (!zero_out(out)) return E_POINTER_;
    BSTR b = alloc_bstr_utf8(s);
    if (!b) return E_OUTOFMEMORY_;
    if (!p2w_poke_ptr(out, b)) { tt_SysFreeString(b); return E_POINTER_; }
    return S_OK;
}

static WINAPI HRESULT out_bstr_optional(BSTR *out, const std::string &s, bool present)
{
    if (!zero_out(out)) return E_POINTER_;
    if (!present) return S_OK;
    BSTR b = alloc_bstr_utf8(s);
    if (!b) return E_OUTOFMEMORY_;
    if (!p2w_poke_ptr(out, b)) { tt_SysFreeString(b); return E_POINTER_; }
    return S_OK;
}

template <class T>
struct WebPreallocAlloc {
    using value_type = T;
    void *mem;
    explicit WebPreallocAlloc(void *m) noexcept : mem(m) {}
    template <class U> WebPreallocAlloc(const WebPreallocAlloc<U> &o) noexcept : mem(o.mem) {}
    T *allocate(size_t) noexcept
    {
        static_assert(sizeof(T) <= 64 && alignof(T) <= alignof(max_align_t), "control block exceeds 64B");
        void *p = mem;
        mem = nullptr;
        return static_cast<T *>(p);
    }
    void deallocate(T *p, size_t) noexcept { free(p); }
    template <class U> bool operator==(const WebPreallocAlloc<U> &) const noexcept { return true; }
    template <class U> bool operator!=(const WebPreallocAlloc<U> &) const noexcept { return false; }
};

template <class T, class... Args>
static std::shared_ptr<T> web_make_shared_nothrow(Args &&...args)
{
    void *cb = malloc(64);
    if (!cb) return {};
    T *raw = new (std::nothrow) T(std::forward<Args>(args)...);
    if (!raw) { free(cb); return {}; }
    return std::shared_ptr<T>(raw, std::default_delete<T>(), WebPreallocAlloc<char>(cb));
}

static void release_com_box_node(void *p)
{
    if (p) static_cast<tt::ComBoxNode<IUnknown> *>(p)->release();
}

/* Stack-only SEH-safe COM reference guard (stores raw COM pointer in UnwindUndo, never a stack address). */
template <class T>
class ScopedCom {
    T *p_ = nullptr;
    tt::UnwindUndo undo_;
    static void drop(void *q) { tt::com_release_safe(static_cast<T *>(q)); }
public:
    __attribute__((always_inline)) explicit ScopedCom(T *ptr = nullptr) : p_(ptr), undo_(ptr, drop) {}
    __attribute__((always_inline)) ~ScopedCom()
    {
        undo_.end();
        tt::com_release_safe(p_);
    }
    void reset(T *np = nullptr)
    {
        T *old = p_;
        p_ = np;
        undo_.held(np);
        if (old) tt::com_release_safe(old);
    }
    T *detach()
    {
        T *r = p_;
        p_ = nullptr;
        undo_.held(nullptr);
        return r;
    }
    T *get() const { return p_; }
    T *operator->() const { return p_; }
    explicit operator bool() const { return p_ != nullptr; }
    ScopedCom(const ScopedCom &) = delete;
    ScopedCom &operator=(const ScopedCom &) = delete;
};

static void free_guest_heap_i(void *p)
{
    if (p) tt_heap_free(p);
}

static WCHAR *stage_guest_wstr_i(tt::CallRefs &refs, const std::u16string &s)
{
    size_t bytes = (s.size() + 1) * sizeof(WCHAR);
    WCHAR *p = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    refs.hold(p, free_guest_heap_i);
    return p;
}

struct GuestWStrI {
    WCHAR *ptr = nullptr;
    int32_t len = 0;
    GuestWStrI() = default;
    ~GuestWStrI() { if (ptr) tt_heap_free(ptr); }
    GuestWStrI(const GuestWStrI &) = delete;
    GuestWStrI &operator=(const GuestWStrI &) = delete;
    GuestWStrI(GuestWStrI &&o) noexcept : ptr(o.ptr), len(o.len) { o.ptr = nullptr; o.len = 0; }
    GuestWStrI &operator=(GuestWStrI &&o) noexcept
    {
        if (this != &o) {
            if (ptr) tt_heap_free(ptr);
            ptr = o.ptr; len = o.len;
            o.ptr = nullptr; o.len = 0;
        }
        return *this;
    }
    bool assign(const std::u16string &s)
    {
        size_t bytes = (s.size() + 1) * sizeof(WCHAR);
        WCHAR *np = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
        if (!np) return false;
        if (!s.empty()) memcpy(np, s.data(), s.size() * sizeof(WCHAR));
        np[s.size()] = 0;
        if (ptr) tt_heap_free(ptr);
        ptr = np;
        len = (int32_t)s.size();
        return true;
    }
    bool empty() const { return len == 0; }
    const WCHAR *c_str() const { return ptr; }
    bool eq(const std::u16string &s) const
    {
        return (size_t)len == s.size() && (len == 0 || (ptr && memcmp(ptr, s.data(), (size_t)len * sizeof(WCHAR)) == 0));
    }
};

template <class T>
struct ComRef {
    T *p = nullptr;
    ComRef() = default;
    explicit ComRef(T *ptr, bool addref = false) : p(ptr) { if (p && addref) tt::com_addref_safe(p); }
    ComRef(const ComRef &o) : p(o.p) { if (p) tt::com_addref_safe(p); }
    ComRef(ComRef &&o) noexcept : p(o.p) { o.p = nullptr; }
    ComRef &operator=(const ComRef &o)
    {
        if (this != &o) {
            T *old = p;
            p = o.p;
            if (p) tt::com_addref_safe(p);
            if (old && !tt_unwind_ending) tt::com_release_safe(old);
        }
        return *this;
    }
    ComRef &operator=(ComRef &&o) noexcept
    {
        if (this != &o) {
            T *old = p;
            p = o.p;
            o.p = nullptr;
            if (old && !tt_unwind_ending) tt::com_release_safe(old);
        }
        return *this;
    }
    ~ComRef() { T *old = p; p = nullptr; if (old && !tt_unwind_ending) tt::com_release_safe(old); }
    void reset(T *np = nullptr, bool addref = false)
    {
        T *old = p;
        p = np;
        if (p && addref) tt::com_addref_safe(p);
        if (old && !tt_unwind_ending) tt::com_release_safe(old);
    }
    T *detach() { T *r = p; p = nullptr; return r; }
    void swap(ComRef &o) noexcept { std::swap(p, o.p); }
    explicit operator bool() const { return p != nullptr; }
    T *operator->() const { return p; }
    T *get() const { return p; }
};

static HRESULT std_get_tic(UINT *n)
{
    return p2w_poke(n, (UINT)0) ? S_OK : E_POINTER_;
}

static inline __attribute__((always_inline)) HRESULT std_get_ti(ITypeInfo **ti)
{
    if (!zero_out(ti)) return E_POINTER_;
    return E_NOTIMPL_;
}

/* Simple IEnumVARIANT for string / COM collections */
struct IEnumVARIANT_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) = 0;
};

class StringVariantEnum final : public IEnumVARIANT_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::u16string> items_;
    size_t pos_ = 0;
    ~StringVariantEnum() { pthread_mutex_destroy(&mu_); }
public:
    explicit StringVariantEnum(std::vector<std::u16string> items, size_t pos = 0)
        : items_(std::move(items)), pos_(pos) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IEnumVARIANT_) return p2w_publish_ref(out, static_cast<IEnumVARIANT_ *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) override
    {
        if (celt > 1 && !pCeltFetched) return E_INVALIDARG_;
        if (pCeltFetched && !tt_mem_writable(pCeltFetched, sizeof(ULONG))) return E_POINTER_;
        if (celt > 0) {
            size_t bytes = 0;
            if (!rgVar || !tt::checked_mul((size_t)celt, sizeof(VARIANT), &bytes) || !tt_mem_writable(rgVar, bytes))
                return E_POINTER_;
        }
        if (pCeltFetched && !p2w_poke(pCeltFetched, (ULONG)0)) return E_POINTER_;
        std::vector<std::u16string> batch;
        pthread_mutex_lock(&mu_);
        size_t orig_pos = pos_;
        size_t avail = pos_ < items_.size() ? (items_.size() - pos_) : 0;
        size_t take = std::min<size_t>(celt, avail);
        if (take > 0 && !tt::try_vec_grow(batch, take)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY_;
        }
        for (size_t i = 0; i < take; i++) {
            std::u16string s;
            if (!tt::try_str_reserve(s, items_[pos_ + i].size())) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY_;
            }
            s = items_[pos_ + i];
            batch.push_back(std::move(s));
        }
        pos_ += take;
        pthread_mutex_unlock(&mu_);
        auto restore_pos = [&]() {
            pthread_mutex_lock(&mu_);
            if (pos_ == orig_pos + take) pos_ = orig_pos;
            pthread_mutex_unlock(&mu_);
        };
        std::vector<BSTR> bstrs;
        if (!batch.empty() && !tt::try_vec_grow(bstrs, batch.size())) {
            restore_pos();
            return E_OUTOFMEMORY_;
        }
        auto rollback = [&](size_t written) {
            VARIANT empty_v;
            tt_VariantInit(&empty_v);
            for (size_t j = 0; j < written; j++) (void)tt_probe_poke_copy(&rgVar[j], &empty_v, sizeof(empty_v));
            for (BSTR b : bstrs) tt_SysFreeString(b);
            if (pCeltFetched) (void)p2w_poke(pCeltFetched, (ULONG)0);
            restore_pos();
        };
        for (size_t i = 0; i < batch.size(); i++) {
            BSTR b = alloc_bstr(batch[i]);
            if (!b) {
                rollback(i);
                return E_OUTOFMEMORY_;
            }
            bstrs.push_back(b);
            VARIANT v;
            tt_VariantInit(&v);
            v.vt = VT_BSTR;
            v.bstrVal = b;
            if (!tt_probe_poke_copy(&rgVar[i], &v, sizeof(v))) {
                rollback(i);
                return E_POINTER_;
            }
        }
        if (pCeltFetched && !p2w_poke(pCeltFetched, (ULONG)batch.size())) {
            rollback(batch.size());
            return E_POINTER_;
        }
        return batch.size() == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        pthread_mutex_lock(&mu_);
        size_t rem = items_.size() - pos_;
        size_t adv = std::min<size_t>(rem, celt);
        pos_ += adv;
        pthread_mutex_unlock(&mu_);
        return adv == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override
    {
        pthread_mutex_lock(&mu_); pos_ = 0; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) override
    {
        if (!zero_out(ppEnum)) return E_POINTER_;
        std::vector<std::u16string> items;
        size_t pos = 0;
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(items, items_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY_;
        }
        for (const auto &it : items_) {
            std::u16string s;
            if (!tt::try_str_reserve(s, it.size())) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY_;
            }
            s = it;
            items.push_back(std::move(s));
        }
        pos = pos_;
        pthread_mutex_unlock(&mu_);
        return p2w_publish(ppEnum, new (std::nothrow) StringVariantEnum(std::move(items), pos));
    }
};

class DispatchVariantEnum final : public IEnumVARIANT_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<ComRef<IDispatch>> items_;
    size_t pos_ = 0;
    ~DispatchVariantEnum() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DispatchVariantEnum *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->items_.empty()) {
                IDispatch *d = self->items_.back().detach();
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (d) tt::com_release_safe(d);
            }
            retry.end();
        }
        delete self;
    }
    struct PosUndo {
        DispatchVariantEnum *self;
        size_t orig_pos;
        size_t expected_pos;
    };
    static void release_disp(void *p) { tt::com_release_safe(static_cast<IDispatch *>(p)); }
    static void undo_pos(void *p)
    {
        auto *u = static_cast<PosUndo *>(p);
        if (!u) return;
        if (!tt_unwind_ending) {
            pthread_mutex_lock(&u->self->mu_);
            if (u->self->pos_ == u->expected_pos) u->self->pos_ = u->orig_pos;
            pthread_mutex_unlock(&u->self->mu_);
        }
        delete u;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(DispatchVariantEnum *self) { destroy(self); }
    [[gnu::noinline]] HRESULT clone_impl(IEnumVARIANT_ **ppEnum)
    {
        tt::SelfPin<DispatchVariantEnum> self_pin(this);
        tt::BoxVec<IDispatch *> raw;
        if (!raw.v) return E_OUTOFMEMORY_;
        tt::CallRefs refs;
        size_t pos = 0;
        pthread_mutex_lock(&mu_);
        pos = pos_;
        if (!items_.empty() && !tt::try_vec_grow(*raw.v, items_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY_;
        }
        for (auto &it : items_) raw.v->push_back(it.get());
        pthread_mutex_unlock(&mu_);
        for (IDispatch *d : *raw.v) {
            if (!d) continue;
            if (!tt::com_addref_safe(d)) return E_FAIL_;
            refs.hold(d, release_disp);
        }
        return p2w_publish(ppEnum, create_adopted(refs, *raw.v, pos));
    }
public:
    explicit DispatchVariantEnum(std::vector<ComRef<IDispatch>> items, size_t pos = 0)
        : items_(std::move(items)), pos_(pos) {}
    static DispatchVariantEnum *create_adopted(tt::CallRefs &refs, const std::vector<IDispatch *> &raw, size_t pos = 0)
    {
        auto *e = new (std::nothrow) DispatchVariantEnum({}, pos);
        if (!e) return nullptr;
        if (!raw.empty() && !tt::try_vec_grow(e->items_, raw.size())) {
            delete e;
            return nullptr;
        }
        for (size_t i = raw.size(); i--;)
            if (raw[i]) refs.give(raw[i]);
        for (IDispatch *d : raw) e->items_.emplace_back(d, false);
        return e;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IEnumVARIANT_) return p2w_publish_ref(out, static_cast<IEnumVARIANT_ *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) destroy_ms(this); return (ULONG)r; }

    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) override
    {
        if (celt > 1 && !pCeltFetched) return E_INVALIDARG_;
        if (pCeltFetched && !tt_mem_writable(pCeltFetched, sizeof(ULONG))) return E_POINTER_;
        if (celt > 0) {
            size_t bytes = 0;
            if (!rgVar || !tt::checked_mul((size_t)celt, sizeof(VARIANT), &bytes) || !tt_mem_writable(rgVar, bytes))
                return E_POINTER_;
        }
        if (pCeltFetched && !p2w_poke(pCeltFetched, (ULONG)0)) return E_POINTER_;
        if (celt == 0) return S_OK;
        tt::SelfPin<DispatchVariantEnum> self_pin(this);
        tt::BoxVec<IDispatch *> raw;
        if (!raw.v) return E_OUTOFMEMORY_;
        tt::CallRefs refs;
        auto *pu = new (std::nothrow) PosUndo{ this, 0, 0 };
        if (!pu) return E_OUTOFMEMORY_;
        pthread_mutex_lock(&mu_);
        size_t orig_pos = pos_;
        size_t avail = pos_ < items_.size() ? (items_.size() - pos_) : 0;
        size_t take = std::min<size_t>(celt, avail);
        if (take > 0 && !tt::try_vec_grow(*raw.v, take)) {
            pthread_mutex_unlock(&mu_);
            delete pu;
            return E_OUTOFMEMORY_;
        }
        for (size_t i = 0; i < take; i++) raw.v->push_back(items_[pos_++].get());
        pthread_mutex_unlock(&mu_);
        if (take == 0) {
            delete pu;
            return S_FALSE;
        }
        pu->orig_pos = orig_pos;
        pu->expected_pos = orig_pos + take;
        refs.hold(pu, undo_pos);
        for (IDispatch *d : *raw.v) {
            if (!d) continue;
            if (!tt::com_addref_safe(d)) return E_FAIL_;
            refs.hold(d, release_disp);
        }
        auto clear_rg = [&](size_t written) {
            VARIANT empty_v;
            tt_VariantInit(&empty_v);
            for (size_t j = 0; j < written; j++) (void)tt_probe_poke_copy(&rgVar[j], &empty_v, sizeof(empty_v));
            if (pCeltFetched) (void)p2w_poke(pCeltFetched, (ULONG)0);
        };
        for (size_t i = 0; i < take; i++) {
            VARIANT v;
            tt_VariantInit(&v);
            v.vt = VT_DISPATCH;
            v.pdispVal = (*raw.v)[i];
            if (!tt_probe_poke_copy(&rgVar[i], &v, sizeof(v))) {
                clear_rg(i);
                return E_POINTER_;
            }
        }
        if (pCeltFetched && !p2w_poke(pCeltFetched, (ULONG)take)) {
            clear_rg(take);
            return E_POINTER_;
        }
        for (size_t i = take; i--;)
            if ((*raw.v)[i]) refs.give((*raw.v)[i]);
        refs.give(pu);
        delete pu;
        return take == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        pthread_mutex_lock(&mu_);
        size_t rem = items_.size() - pos_;
        size_t adv = std::min<size_t>(rem, celt);
        pos_ += adv;
        pthread_mutex_unlock(&mu_);
        return adv == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override
    {
        pthread_mutex_lock(&mu_); pos_ = 0; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) override
    {
        if (!zero_out(ppEnum)) return E_POINTER_;
        return clone_impl(ppEnum);
    }
};

/* ================================================================== PART 1: URL MONIKERS (16 INTERFACES) */

/* Official Windows IIDs & CLSIDs */
static const GUID IID_IBindHost                    = { 0xFC4801A1, 0x2BA9, 0x11CF, { 0xA2,0x29,0x00,0xAA,0x00,0x3D,0x73,0x52 } };
static const GUID IID_ISoftDistExt                 = { 0xB15B8DC1, 0xC7E1, 0x11D0, { 0x86,0x80,0x00,0xAA,0x00,0xBD,0xCB,0x71 } };
static const GUID CLSID_SoftDistExt                = { 0xB15B8DC0, 0xC7E1, 0x11D0, { 0x86,0x80,0x00,0xAA,0x00,0xBD,0xCB,0x71 } };
static const GUID IID_IInternetHostSecurityManager = { 0x3AF280B6, 0xCB3F, 0x11D0, { 0x89,0x1E,0x00,0xC0,0x4F,0xB6,0xBF,0xC4 } };
static const GUID IID_IBindStatusCallback          = { 0x79EAC9C1, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID IID_IBindStatusCallbackEx        = { 0xAAA74EF9, 0x8EE7, 0x4659, { 0x88,0xD9,0xF8,0xC5,0x04,0xDA,0x73,0xCC } };
static const GUID IID_IWinInetInfo                 = { 0x79EAC9D6, 0xBAFA, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID IID_IWinInetHttpInfo             = { 0x79EAC9D8, 0xBAFA, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID IID_IUriBuilderFactory           = { 0xE982CE48, 0x0B96, 0x440C, { 0xBC,0x37,0x0C,0x86,0x9B,0x27,0xA2,0x9E } };
static const GUID IID_IAuthenticate                = { 0x79EAC9D0, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID IID_IAuthenticateEx              = { 0x2AD1EDAF, 0xD83D, 0x48B5, { 0x9A,0xDF,0x03,0xDB,0xE1,0x9F,0x53,0xBD } };
static const GUID IID_IHttpNegotiate               = { 0x79EAC9D2, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID IID_IHttpNegotiate2              = { 0x4F9F9FCB, 0xE0F4, 0x48EB, { 0xB7,0xAB,0xFA,0x2E,0xA9,0x36,0x5C,0xB4 } };
static const GUID IID_IWinInetHttpTimeouts         = { 0xF286FA56, 0xC1FD, 0x4270, { 0x8E,0x67,0xB3,0xEB,0x79,0x0A,0x81,0xE8 } };
static const GUID IID_IWindowForBindingUI          = { 0x79EAC9D5, 0xBAFA, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID IID_IHttpSecurity                = { 0x79EAC9D7, 0xBAFA, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID IID_IMonikerProp                 = { 0xA5CA5F7F, 0x1847, 0x4D87, { 0x9C,0x5B,0x91,0x85,0x09,0xF7,0x51,0x1D } };
static const GUID IID_IBindProtocol                = { 0x79EAC9CD, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID IID_IGetBindHandle               = { 0xAF0FF408, 0x129D, 0x4B20, { 0x91,0xF0,0x02,0xBD,0x23,0xD8,0x83,0x52 } };
static const GUID IID_IBindCallbackRedirect        = { 0x11C81BC2, 0x121E, 0x4ED5, { 0xB9,0xC4,0xB4,0x30,0xBD,0x54,0xF2,0xC0 } };

struct SOFTDISTINFO_ABI {
    ULONG  cbSize;
    DWORD  dwFlags;
    DWORD  dwAdState;
    WCHAR *szTitle;
    WCHAR *szAbstract;
    WCHAR *szHREF;
    DWORD  dwInstalledVersionMS;
    DWORD  dwInstalledVersionLS;
    DWORD  dwUpdateVersionMS;
    DWORD  dwUpdateVersionLS;
    DWORD  dwAdvertisedVersionMS;
    DWORD  dwAdvertisedVersionLS;
    DWORD  dwReserved;
};
static_assert(sizeof(SOFTDISTINFO_ABI) == (TT_64 ? 72 : 52));

struct CODEBASEHOLD_ABI {
    DWORD  cbSize;
    WCHAR *szDistUnit;
    WCHAR *szCodeBase;
    DWORD  dwVersionMS;
    DWORD  dwVersionLS;
    DWORD  dwStyle;
};
static_assert(sizeof(CODEBASEHOLD_ABI) == (TT_64 ? 40 : 24));

struct AUTHENTICATEINFO_ABI {
    DWORD dwFlags;
    DWORD dwReserved;
};
static_assert(sizeof(AUTHENTICATEINFO_ABI) == 8);

struct IBindHost : IUnknown {
    virtual HRESULT WINAPI CreateMoniker(WCHAR *szName, ttcom::IBindCtx *pBC, ttcom::IMoniker **ppmk, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI MonikerBindToStorage(ttcom::IMoniker *pMk, ttcom::IBindCtx *pBC, IUnknown *pBSC, const GUID &riid, void **ppvObj) = 0;
    virtual HRESULT WINAPI MonikerBindToObject(ttcom::IMoniker *pMk, ttcom::IBindCtx *pBC, IUnknown *pBSC, const GUID &riid, void **ppvObj) = 0;
};

struct ISoftDistExt : IUnknown {
    virtual HRESULT WINAPI ProcessSoftDist(const WCHAR *szCDFURL, IUnknown *pSoftDistElement, SOFTDISTINFO_ABI *lpsdi) = 0;
    virtual HRESULT WINAPI GetFirstCodeBase(WCHAR **szCodeBase, DWORD *dwMaxSize) = 0;
    virtual HRESULT WINAPI GetNextCodeBase(WCHAR **szCodeBase, DWORD *dwMaxSize) = 0;
    virtual HRESULT WINAPI AsyncInstallDistributionUnit(ttcom::IBindCtx *pbc, void *lpReserved, DWORD flags, const CODEBASEHOLD_ABI *lpcbh) = 0;
};

struct IInternetHostSecurityManager : IUnknown {
    virtual HRESULT WINAPI GetSecurityId(BYTE *pbSecurityId, DWORD *pcbSecurityId, ULONG_PTR dwReserved) = 0;
    virtual HRESULT WINAPI ProcessUrlAction(DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy, BYTE *pContext, DWORD cbContext, DWORD dwFlags, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI QueryCustomPolicy(const GUID &guidKey, BYTE **ppPolicy, DWORD *pcbPolicy, BYTE *pContext, DWORD cbContext, DWORD dwReserved) = 0;
};

struct IBindStatusCallback : IUnknown {
    virtual HRESULT WINAPI OnStartBinding(DWORD dwReserved, IUnknown *pib) = 0;
    virtual HRESULT WINAPI GetPriority(LONG *pnPriority) = 0;
    virtual HRESULT WINAPI OnLowResource(DWORD reserved) = 0;
    virtual HRESULT WINAPI OnProgress(ULONG ulProgress, ULONG ulProgressMax, ULONG ulStatusCode, const WCHAR *szStatusText) = 0;
    virtual HRESULT WINAPI OnStopBinding(HRESULT hresult, const WCHAR *szError) = 0;
    virtual HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, void *pbindinfo) = 0;
    virtual HRESULT WINAPI OnDataAvailable(DWORD grfBSCF, DWORD dwSize, void *pformatetc, void *pstgmed) = 0;
    virtual HRESULT WINAPI OnObjectAvailable(const GUID &riid, IUnknown *punk) = 0;
};

struct IBindStatusCallbackEx : IBindStatusCallback {
    virtual HRESULT WINAPI GetBindInfoEx(DWORD *grfBINDF, void *pbindinfo, DWORD *grfBINDF2, DWORD *pdwReserved) = 0;
};

struct IWinInetInfo : IUnknown {
    virtual HRESULT WINAPI QueryOption(DWORD dwOption, void *pBuffer, DWORD *pcbBuf) = 0;
};

struct IWinInetHttpInfo : IWinInetInfo {
    virtual HRESULT WINAPI QueryInfo(DWORD dwOption, void *pBuffer, DWORD *pcbBuf, DWORD *pdwFlags, DWORD *pdwReserved) = 0;
};

struct IUriBuilderFactory : IUnknown {
    virtual HRESULT WINAPI CreateIUriBuilder(DWORD dwFlags, ULONG_PTR dwReserved, IUnknown **ppIUriBuilder) = 0;
    virtual HRESULT WINAPI CreateInitializedIUriBuilder(DWORD dwFlags, ULONG_PTR dwReserved, IUnknown **ppIUriBuilder) = 0;
};

struct IAuthenticate : IUnknown {
    virtual HRESULT WINAPI Authenticate(HWND *phwnd, WCHAR **pszUsername, WCHAR **pszPassword) = 0;
};

struct IAuthenticateEx : IAuthenticate {
    virtual HRESULT WINAPI AuthenticateEx(HWND *phwnd, WCHAR **pszUsername, WCHAR **pszPassword, AUTHENTICATEINFO_ABI *pauthinfo) = 0;
};

struct IHttpNegotiate : IUnknown {
    virtual HRESULT WINAPI BeginningTransaction(const WCHAR *szURL, const WCHAR *szHeaders, DWORD dwReserved, WCHAR **pszAdditionalHeaders) = 0;
    virtual HRESULT WINAPI OnResponse(DWORD dwResponseCode, const WCHAR *szResponseHeaders, const WCHAR *szRequestHeaders, WCHAR **pszAdditionalRequestHeaders) = 0;
};

struct IHttpNegotiate2 : IHttpNegotiate {
    virtual HRESULT WINAPI GetRootSecurityId(BYTE *pbSecurityId, DWORD *pcbSecurityId, ULONG_PTR dwReserved) = 0;
};

struct IWinInetHttpTimeouts : IUnknown {
    virtual HRESULT WINAPI GetRequestTimeouts(DWORD *connect_timeout, DWORD *send_timeout, DWORD *receive_timeout) = 0;
};

struct IWindowForBindingUI : IUnknown {
    virtual HRESULT WINAPI GetWindow(const GUID &rguidReason, HWND *phwnd) = 0;
};

struct IHttpSecurity : IWindowForBindingUI {
    virtual HRESULT WINAPI OnSecurityProblem(DWORD dwProblem) = 0;
};

struct IMonikerProp : IUnknown {
    virtual HRESULT WINAPI PutProperty(int32_t mkp, const WCHAR *val) = 0;
};

struct IBinding_um : IUnknown {
    virtual HRESULT WINAPI Abort() = 0;
    virtual HRESULT WINAPI Suspend() = 0;
    virtual HRESULT WINAPI Resume() = 0;
    virtual HRESULT WINAPI SetPriority(LONG nPriority) = 0;
    virtual HRESULT WINAPI GetPriority(LONG *pnPriority) = 0;
    virtual HRESULT WINAPI GetBindResult(GUID *pclsidProtocol, DWORD *pdwResult, WCHAR **pszResult, DWORD *pdwReserved) = 0;
};

struct IBindProtocol : IUnknown {
    virtual HRESULT WINAPI CreateBinding(const WCHAR *szUrl, ttcom::IBindCtx *pbc, IUnknown **ppb) = 0;
};

struct IGetBindHandle : IUnknown {
    virtual HRESULT WINAPI GetBindHandle(int32_t enumRequestedHandle, HANDLE *pRetHandle) = 0;
};

struct IBindCallbackRedirect : IUnknown {
    virtual HRESULT WINAPI Redirect(const WCHAR *lpcUrl, VARIANT_BOOL *vbCancel) = 0;
};

/* Helper: build a Windows URL security ID ("scheme:host" + 4-byte zone) */
static std::vector<BYTE> build_security_id(const std::u16string &url_u16)
{
    std::string url = u16_to_utf8(url_u16);
    std::string scheme = "about";
    std::string host = "blank";
    DWORD zone = 3; /* URLZONE_INTERNET */
    size_t sep = url.find("://");
    if (sep != std::string::npos) {
        scheme = url.substr(0, sep);
        for (char &c : scheme) c = (char)tolower((unsigned char)c);
        size_t hstart = sep + 3;
        size_t hend = url.find_first_of("/:?#", hstart);
        host = (hend == std::string::npos) ? url.substr(hstart) : url.substr(hstart, hend - hstart);
        for (char &c : host) c = (char)tolower((unsigned char)c);
        if (scheme == "file") zone = 0; /* URLZONE_LOCAL_MACHINE */
        else if (host == "localhost" || host == "127.0.0.1") zone = 1; /* URLZONE_INTRANET */
    } else {
        size_t col = url.find(':');
        if (col != std::string::npos) {
            scheme = url.substr(0, col);
            host = url.substr(col + 1);
            for (char &c : scheme) c = (char)tolower((unsigned char)c);
        }
    }
    std::string id = scheme + ":" + host;
    std::vector<BYTE> out(id.begin(), id.end());
    BYTE zb[4];
    memcpy(zb, &zone, 4);
    out.insert(out.end(), zb, zb + 4);
    return out;
}

static HRESULT write_security_id(const std::u16string &url, BYTE *pbSecurityId, DWORD *pcbSecurityId)
{
    DWORD cap = 0;
    if (!pcbSecurityId || !p2w_peek(&cap, pcbSecurityId) || !tt_mem_writable(pcbSecurityId, sizeof(DWORD))) return E_POINTER_;
    std::vector<BYTE> sid = build_security_id(url);
    DWORD need = (DWORD)sid.size();
    if (!pbSecurityId || cap < need) {
        if (!p2w_poke(pcbSecurityId, need)) return E_POINTER_;
        return E_INSUFF_BUF_;
    }
    if (!tt_probe_poke_copy(pbSecurityId, sid.data(), need)) return E_POINTER_;
    if (!p2w_poke(pcbSecurityId, need)) return E_POINTER_;
    return S_OK;
}

/* --- 1. IUriBuilderFactory tear-off --- */
class UriBuilderFactoryObj final : public IUriBuilderFactory {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    void *iuri_;
    ~UriBuilderFactoryObj() = default;
public:
    UriBuilderFactoryObj(IUnknown *owner, void *iuri) : owner_(owner, true), iuri_(iuri) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUriBuilderFactory) return p2w_publish_ref(out, static_cast<IUriBuilderFactory *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IUriBuilderFactory *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI CreateIUriBuilder(DWORD dwFlags, ULONG_PTR dwReserved, IUnknown **ppIUriBuilder) override
    {
        if (!zero_out(ppIUriBuilder)) return E_POINTER_;
        auto fn = reinterpret_cast<HRESULT (WINAPI *)(void *, DWORD, ULONG_PTR, IUnknown **)>(
            P2WEB_BUILTIN("urlmon", "CreateIUriBuilder"));
        if (!fn) return E_NOTIMPL_;
        return fn(nullptr, dwFlags, dwReserved, ppIUriBuilder);
    }
    HRESULT WINAPI CreateInitializedIUriBuilder(DWORD dwFlags, ULONG_PTR dwReserved, IUnknown **ppIUriBuilder) override
    {
        if (!zero_out(ppIUriBuilder)) return E_POINTER_;
        auto fn = reinterpret_cast<HRESULT (WINAPI *)(void *, DWORD, ULONG_PTR, IUnknown **)>(
            P2WEB_BUILTIN("urlmon", "CreateIUriBuilder"));
        if (!fn) return E_NOTIMPL_;
        void *uri_ptr = iuri_;
        ScopedCom<IUnknown> queried;
        if (!uri_ptr && owner_) {
            IUnknown *u = nullptr;
            if (owner_->QueryInterface(IID_IUri_, (void **)&u) >= 0 && u) {
                queried.reset(u);
                uri_ptr = u;
            }
        }
        return fn(uri_ptr, dwFlags, dwReserved, ppIUriBuilder);
    }
};

/* --- 2. IInternetHostSecurityManager tear-off --- */
class HostSecurityManagerObj final : public IInternetHostSecurityManager {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    std::u16string origin_;
    ~HostSecurityManagerObj() = default;
public:
    HostSecurityManagerObj(IUnknown *owner, const WCHAR *origin_url) : owner_(owner, true)
    {
        if (origin_url) safe_read_wstr(origin_url, &origin_, true);
        if (origin_.empty()) origin_ = u"about:blank";
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IInternetHostSecurityManager) return p2w_publish_ref(out, static_cast<IInternetHostSecurityManager *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IInternetHostSecurityManager *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI GetSecurityId(BYTE *pbSecurityId, DWORD *pcbSecurityId, ULONG_PTR dwReserved) override
    {
        (void)dwReserved;
        return write_security_id(origin_, pbSecurityId, pcbSecurityId);
    }
    HRESULT WINAPI ProcessUrlAction(DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy,
                                    BYTE *pContext, DWORD cbContext, DWORD dwFlags, DWORD dwReserved) override
    {
        (void)dwAction; (void)dwFlags; (void)dwReserved;
        if (cbContext > 0 && (!pContext || !tt_mem_readable(pContext, cbContext))) return E_POINTER_;
        if (!pPolicy || cbPolicy < sizeof(DWORD)) return E_INVALIDARG_;
        if (!tt_mem_writable(pPolicy, cbPolicy)) return E_POINTER_;
        if (!p2w_poke(reinterpret_cast<DWORD *>(pPolicy), (DWORD)0 /* URLPOLICY_ALLOW */)) return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI QueryCustomPolicy(const GUID &guidKey, BYTE **ppPolicy, DWORD *pcbPolicy,
                                     BYTE *pContext, DWORD cbContext, DWORD dwReserved) override
    {
        (void)dwReserved;
        if (!tt_probe_guid_ref(guidKey)) return E_POINTER_;
        if (cbContext > 0 && (!pContext || !tt_mem_readable(pContext, cbContext))) return E_POINTER_;
        if (!ppPolicy || !tt_mem_writable(ppPolicy, sizeof(BYTE *))) return E_POINTER_;
        if (!pcbPolicy || !tt_mem_writable(pcbPolicy, sizeof(DWORD))) return E_POINTER_;
        if (!zero_out(ppPolicy) || !p2w_poke(pcbPolicy, (DWORD)0)) return E_POINTER_;
        return E_NOT_FOUND_;
    }
};

/* --- 3. IWinInetInfo + IWinInetHttpInfo --- */
class WinInetHttpInfoObj final : public IWinInetHttpInfo {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    std::u16string url_;
    DWORD status_code_;
    std::u16string content_type_;
    std::u16string raw_headers_;
    ~WinInetHttpInfoObj() = default;

    static HRESULT write_query_bytes(const void *src, DWORD len, void *buf, DWORD *pcbBuf)
    {
        DWORD cap = 0;
        if (!pcbBuf || !p2w_peek(&cap, pcbBuf) || !tt_mem_writable(pcbBuf, sizeof(DWORD))) return E_POINTER_;
        if (!buf || cap < len) {
            if (!p2w_poke(pcbBuf, len)) return E_POINTER_;
            return S_FALSE;
        }
        if (len > 0 && !tt_probe_poke_copy(buf, src, len)) return E_POINTER_;
        if (!p2w_poke(pcbBuf, len)) return E_POINTER_;
        return S_OK;
    }
    static HRESULT write_query_str(const std::u16string &s, bool wide, void *buf, DWORD *pcbBuf)
    {
        if (wide) {
            size_t total = 0;
            if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &total) || total > UINT32_MAX) return E_OUTOFMEMORY_;
            return write_query_bytes(s.c_str(), (DWORD)total, buf, pcbBuf);
        }
        std::string a = u16_to_utf8(s);
        if (a.size() + 1 > UINT32_MAX) return E_OUTOFMEMORY_;
        DWORD bytes = (DWORD)(a.size() + 1);
        return write_query_bytes(a.c_str(), bytes, buf, pcbBuf);
    }

public:
    WinInetHttpInfoObj(IUnknown *owner, const WCHAR *url, DWORD status_code,
                       const WCHAR *content_type, const WCHAR *raw_headers)
        : owner_(owner, true), status_code_(status_code)
    {
        if (url) safe_read_wstr(url, &url_, true);
        if (content_type) safe_read_wstr(content_type, &content_type_, true);
        if (content_type_.empty()) content_type_ = u"application/octet-stream";
        if (raw_headers) safe_read_wstr(raw_headers, &raw_headers_, true);
        if (raw_headers_.empty()) {
            raw_headers_ = u"HTTP/1.1 200 OK\r\nContent-Type: " + content_type_ + u"\r\n\r\n";
        }
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IWinInetInfo || giid == IID_IWinInetHttpInfo) return p2w_publish_ref(out, static_cast<IWinInetHttpInfo *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IWinInetHttpInfo *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI QueryOption(DWORD dwOption, void *pBuffer, DWORD *pcbBuf) override
    {
        if (!pcbBuf || !tt_mem_writable(pcbBuf, sizeof(DWORD))) return E_POINTER_;
        switch (dwOption) {
        case 34: /* INTERNET_OPTION_URL */
            return write_query_str(url_, false, pBuffer, pcbBuf);
        case 9: /* INTERNET_OPTION_HANDLE_TYPE */
        {
            DWORD v = 13; /* INTERNET_HANDLE_TYPE_HTTP_REQUEST */
            return write_query_bytes(&v, sizeof(v), pBuffer, pcbBuf);
        }
        case 23: /* INTERNET_OPTION_REQUEST_FLAGS */
        {
            DWORD v = 0;
            return write_query_bytes(&v, sizeof(v), pBuffer, pcbBuf);
        }
        case 31: /* INTERNET_OPTION_SECURITY_FLAGS */
        {
            DWORD v = (!url_.compare(0, 8, u"https://")) ? 0x00000001u : 0u;
            return write_query_bytes(&v, sizeof(v), pBuffer, pcbBuf);
        }
        case 33: /* INTERNET_OPTION_DATAFILE_NAME */
            return write_query_str(u"", false, pBuffer, pcbBuf);
        case 59: /* INTERNET_OPTION_HTTP_VERSION */
        {
            struct { DWORD major, minor; } ver = { 1, 1 };
            return write_query_bytes(&ver, sizeof(ver), pBuffer, pcbBuf);
        }
        default:
            return S_FALSE;
        }
    }

    HRESULT WINAPI QueryInfo(DWORD dwOption, void *pBuffer, DWORD *pcbBuf,
                             DWORD *pdwFlags, DWORD *pdwReserved) override
    {
        (void)pdwFlags; (void)pdwReserved;
        if (!pcbBuf || !tt_mem_writable(pcbBuf, sizeof(DWORD))) return E_POINTER_;
        bool as_number = (dwOption & 0x20000000u) != 0; /* HTTP_QUERY_FLAG_NUMBER */
        DWORD base = dwOption & 0x0000FFFFu;
        switch (base) {
        case 19: /* HTTP_QUERY_STATUS_CODE */
            if (as_number) return write_query_bytes(&status_code_, sizeof(status_code_), pBuffer, pcbBuf);
            return write_query_str(utf8_to_u16(std::to_string(status_code_).c_str()), false, pBuffer, pcbBuf);
        case 20: /* HTTP_QUERY_STATUS_TEXT */
            return write_query_str(status_code_ == 200 ? u"OK" : u"Status", false, pBuffer, pcbBuf);
        case 1:  /* HTTP_QUERY_CONTENT_TYPE */
            return write_query_str(content_type_, false, pBuffer, pcbBuf);
        case 5:  /* HTTP_QUERY_CONTENT_LENGTH */
            if (as_number) { DWORD zero = 0; return write_query_bytes(&zero, sizeof(zero), pBuffer, pcbBuf); }
            return write_query_str(u"0", false, pBuffer, pcbBuf);
        case 21: /* HTTP_QUERY_RAW_HEADERS */
        case 22: /* HTTP_QUERY_RAW_HEADERS_CRLF */
            return write_query_str(raw_headers_, false, pBuffer, pcbBuf);
        default:
            return S_FALSE;
        }
    }
};

/* --- 4. IWinInetHttpTimeouts --- */
class WinInetHttpTimeoutsObj final : public IWinInetHttpTimeouts {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    ~WinInetHttpTimeoutsObj() = default;
public:
    explicit WinInetHttpTimeoutsObj(IUnknown *owner) : owner_(owner, true) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IWinInetHttpTimeouts) return p2w_publish_ref(out, static_cast<IWinInetHttpTimeouts *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IWinInetHttpTimeouts *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI GetRequestTimeouts(DWORD *connect_timeout, DWORD *send_timeout, DWORD *receive_timeout) override
    {
        if (connect_timeout && !tt_mem_writable(connect_timeout, sizeof(DWORD))) return E_POINTER_;
        if (send_timeout && !tt_mem_writable(send_timeout, sizeof(DWORD))) return E_POINTER_;
        if (receive_timeout && !tt_mem_writable(receive_timeout, sizeof(DWORD))) return E_POINTER_;
        if (connect_timeout && !p2w_poke(connect_timeout, (DWORD)60000)) return E_POINTER_;
        if (send_timeout && !p2w_poke(send_timeout, (DWORD)30000)) return E_POINTER_;
        if (receive_timeout && !p2w_poke(receive_timeout, (DWORD)30000)) return E_POINTER_;
        return S_OK;
    }
};

/* --- 5. IGetBindHandle --- */
class GetBindHandleObj final : public IGetBindHandle {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    ~GetBindHandleObj() = default;
public:
    explicit GetBindHandleObj(IUnknown *owner) : owner_(owner, true) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IGetBindHandle) return p2w_publish_ref(out, static_cast<IGetBindHandle *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IGetBindHandle *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI GetBindHandle(int32_t enumRequestedHandle, HANDLE *pRetHandle) override
    {
        if (!zero_out(pRetHandle)) return E_POINTER_;
        if (enumRequestedHandle < 0 || enumRequestedHandle >= 2) return E_INVALIDARG_;
        return S_FALSE;
    }
};

/* --- 6. IMonikerProp --- */
class MonikerPropObj final : public IMonikerProp {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<int32_t, std::u16string> props_;
    ~MonikerPropObj() { pthread_mutex_destroy(&mu_); }
public:
    explicit MonikerPropObj(IUnknown *owner) : owner_(owner, true) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IMonikerProp) return p2w_publish_ref(out, static_cast<IMonikerProp *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IMonikerProp *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI PutProperty(int32_t mkp, const WCHAR *val) override
    {
        if (mkp < 0 || mkp > 4) return E_INVALIDARG_;
        std::u16string v;
        if (!safe_read_wstr(val, &v, true)) return E_INVALIDARG_;
        pthread_mutex_lock(&mu_);
        auto it = props_.find(mkp);
        if (it != props_.end()) {
            it->second = std::move(v);
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(props_)::value_type) + sizeof(void *) * 4u + 64u)) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY_;
            }
            props_.emplace(mkp, std::move(v));
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

/* --- 7. Binding object created by IBindProtocol::CreateBinding --- */
class ProtocolBindingObj final : public IBinding_um {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string url_;
    LONG prio_ = 0;
    bool aborted_ = false;
    bool suspended_ = false;
    ~ProtocolBindingObj() { pthread_mutex_destroy(&mu_); }
public:
    explicit ProtocolBindingObj(std::u16string url) : url_(std::move(url)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IBinding_) return p2w_publish_ref(out, static_cast<IBinding_um *>(this));
        std::u16string u;
        pthread_mutex_lock(&mu_);
        if (!tt::try_str_reserve(u, url_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY_;
        }
        u = url_;
        pthread_mutex_unlock(&mu_);
        return tt_p2_web_binding_qi(this, reinterpret_cast<const WCHAR *>(u.c_str()), 200, nullptr, nullptr, giid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI Abort() override { pthread_mutex_lock(&mu_); aborted_ = true; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI Suspend() override { pthread_mutex_lock(&mu_); suspended_ = true; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI Resume() override { pthread_mutex_lock(&mu_); suspended_ = false; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI SetPriority(LONG nPriority) override { pthread_mutex_lock(&mu_); prio_ = nPriority; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI GetPriority(LONG *pnPriority) override
    {
        if (!pnPriority || !tt_mem_writable(pnPriority, sizeof(LONG))) return E_POINTER_;
        pthread_mutex_lock(&mu_); LONG p = prio_; pthread_mutex_unlock(&mu_);
        return p2w_poke(pnPriority, p) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI GetBindResult(GUID *pclsidProtocol, DWORD *pdwResult, WCHAR **pszResult, DWORD *pdwReserved) override
    {
        if (pclsidProtocol && !tt_mem_writable(pclsidProtocol, sizeof(GUID))) return E_POINTER_;
        if (pdwResult && !tt_mem_writable(pdwResult, sizeof(DWORD))) return E_POINTER_;
        if (pdwReserved && !tt_mem_writable(pdwReserved, sizeof(DWORD))) return E_POINTER_;
        if (pszResult && !zero_out(pszResult)) return E_POINTER_;
        bool ab = false;
        if (pdwResult) {
            pthread_mutex_lock(&mu_);
            ab = aborted_;
            pthread_mutex_unlock(&mu_);
        }
        if (pclsidProtocol && !tt_poke_zero(pclsidProtocol, sizeof(GUID))) return E_POINTER_;
        if (pdwResult && !p2w_poke(pdwResult, ab ? (DWORD)0x80004004u : 0u)) return E_POINTER_;
        if (pdwReserved && !p2w_poke(pdwReserved, (DWORD)0)) return E_POINTER_;
        return S_OK;
    }
};

/* --- 8. IBindProtocol --- */
class BindProtocolObj final : public IBindProtocol {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    ~BindProtocolObj() = default;
public:
    explicit BindProtocolObj(IUnknown *owner) : owner_(owner, true) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IBindProtocol) return p2w_publish_ref(out, static_cast<IBindProtocol *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IBindProtocol *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI CreateBinding(const WCHAR *szUrl, ttcom::IBindCtx *pbc, IUnknown **ppb) override
    {
        (void)pbc;
        if (!zero_out(ppb)) return E_POINTER_;
        std::u16string u;
        if (!safe_read_wstr(szUrl, &u, false) || u.empty()) return E_INVALIDARG_;
        return p2w_publish(ppb, new (std::nothrow) ProtocolBindingObj(std::move(u)));
    }
};

/* --- 9. IBindHost --- */
class BindHostObj final : public IBindHost {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    ~BindHostObj() = default;
public:
    explicit BindHostObj(IUnknown *owner) : owner_(owner, true) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IBindHost) return p2w_publish_ref(out, static_cast<IBindHost *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IBindHost *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI CreateMoniker(WCHAR *szName, ttcom::IBindCtx *pBC, ttcom::IMoniker **ppmk, DWORD dwReserved) override
    {
        (void)pBC; (void)dwReserved;
        if (!zero_out(ppmk)) return E_POINTER_;
        std::u16string name;
        if (!safe_read_wstr(szName, &name, false) || name.empty()) return E_INVALIDARG_;
        auto fn = reinterpret_cast<HRESULT (WINAPI *)(ttcom::IMoniker *, const WCHAR *, ttcom::IMoniker **)>(
            P2WEB_BUILTIN("urlmon", "CreateURLMoniker"));
        if (!fn) return E_NOTIMPL_;
        return fn(nullptr, reinterpret_cast<const WCHAR *>(name.c_str()), ppmk);
    }

    static HRESULT prepare_bind_ctx(ttcom::IBindCtx *pBC, IUnknown *pBSC, ScopedCom<ttcom::IBindCtx> &bc)
    {
        if (pBC) {
            if (!tt::com_addref_safe(pBC)) return E_INVALIDARG_;
            bc.reset(pBC);
            if (pBSC) {
                auto reg = reinterpret_cast<HRESULT (WINAPI *)(ttcom::IBindCtx *, IUnknown *, IUnknown **, DWORD)>(
                    P2WEB_BUILTIN("urlmon", "RegisterBindStatusCallback"));
                if (reg) reg(bc.get(), pBSC, nullptr, 0);
            }
            return S_OK;
        }
        ttcom::IBindCtx *nbc = nullptr;
        if (pBSC) {
            auto create_bc = reinterpret_cast<HRESULT (WINAPI *)(DWORD, IUnknown *, IUnknown *, ttcom::IBindCtx **)>(
                P2WEB_BUILTIN("urlmon", "CreateAsyncBindCtx"));
            if (!create_bc || create_bc(0, pBSC, nullptr, &nbc) < 0 || !nbc) return E_FAIL_;
        } else {
            auto create_bc = reinterpret_cast<HRESULT (WINAPI *)(DWORD, ttcom::IBindCtx **)>(
                P2WEB_BUILTIN("ole32", "CreateBindCtx"));
            if (!create_bc || create_bc(0, &nbc) < 0 || !nbc) return E_FAIL_;
        }
        bc.reset(nbc);
        return S_OK;
    }

    HRESULT WINAPI MonikerBindToStorage(ttcom::IMoniker *pMk, ttcom::IBindCtx *pBC,
                                        IUnknown *pBSC, const GUID &riid, void **ppvObj) override
    {
        if (!zero_out(ppvObj)) return E_POINTER_;
        GUID giid{};
        if (!tt_probe_read_guid(tt_refiid_ptr(riid), &giid)) return E_POINTER_;
        if (!tt_probe_com_slots(pMk, {9}, false)) return E_INVALIDARG_;
        if (pBC && !tt_probe_com_slots(pBC, {9, 10})) return E_INVALIDARG_;
        if (pBSC && !tt_probe_com_slots(pBSC, {})) return E_INVALIDARG_;

        ScopedCom<ttcom::IBindCtx> bc;
        HRESULT bhr = prepare_bind_ctx(pBC, pBSC, bc);
        if (bhr < 0) return bhr;
        HRESULT hr;
        { tt::AppCall app; hr = pMk->BindToStorage(bc.get(), nullptr, giid, ppvObj); }
        return hr;
    }

    HRESULT WINAPI MonikerBindToObject(ttcom::IMoniker *pMk, ttcom::IBindCtx *pBC,
                                       IUnknown *pBSC, const GUID &riid, void **ppvObj) override
    {
        if (!zero_out(ppvObj)) return E_POINTER_;
        GUID giid{};
        if (!tt_probe_read_guid(tt_refiid_ptr(riid), &giid)) return E_POINTER_;
        if (!tt_probe_com_slots(pMk, {8}, false)) return E_INVALIDARG_;
        if (pBC && !tt_probe_com_slots(pBC, {9, 10})) return E_INVALIDARG_;
        if (pBSC && !tt_probe_com_slots(pBSC, {})) return E_INVALIDARG_;

        ScopedCom<ttcom::IBindCtx> bc;
        HRESULT bhr = prepare_bind_ctx(pBC, pBSC, bc);
        if (bhr < 0) return bhr;
        HRESULT hr;
        { tt::AppCall app; hr = pMk->BindToObject(bc.get(), nullptr, giid, ppvObj); }
        return hr;
    }
};

/* --- 10. ISoftDistExt (registered COM class CLSID_SoftDistExt + tear-off) --- */
class SoftDistExtObj final : public ISoftDistExt {
    struct CodeBase { std::u16string url; DWORD max_size; };
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<CodeBase> codebases_;
    size_t cb_idx_ = 0;
    std::u16string cdf_url_;
    ~SoftDistExtObj() { pthread_mutex_destroy(&mu_); }
public:
    explicit SoftDistExtObj(IUnknown *owner = nullptr) : owner_(owner, owner != nullptr) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_ISoftDistExt) return p2w_publish_ref(out, static_cast<ISoftDistExt *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<ISoftDistExt *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI ProcessSoftDist(const WCHAR *szCDFURL, IUnknown *pSoftDistElement, SOFTDISTINFO_ABI *lpsdi) override
    {
        (void)pSoftDistElement;
        std::u16string cdf;
        if (!safe_read_wstr(szCDFURL, &cdf, true)) return E_INVALIDARG_;
        SOFTDISTINFO_ABI sdi{};
        if (lpsdi) {
            ULONG sz = 0;
            if (!p2w_peek(&sz, &lpsdi->cbSize)) return E_POINTER_;
            if (sz < sizeof(SOFTDISTINFO_ABI) || !tt_mem_writable(lpsdi, sz)) return E_INVALIDARG_;
            if (!p2w_peek(&sdi, lpsdi)) return E_POINTER_;
            sdi.dwFlags = 0;
            sdi.dwAdState = 0;
            sdi.dwInstalledVersionMS = 0;
            sdi.dwInstalledVersionLS = 0;
            sdi.dwUpdateVersionMS = 0;
            sdi.dwUpdateVersionLS = 0;
            sdi.dwAdvertisedVersionMS = 0;
            sdi.dwAdvertisedVersionLS = 0;
        }
        std::u16string cdf_cb;
        if (!cdf.empty()) {
            if (!tt::try_str_reserve(cdf_cb, cdf.size())) return E_OUTOFMEMORY_;
            cdf_cb = cdf;
        }
        if (lpsdi && !tt_probe_poke_copy(lpsdi, &sdi, sizeof(sdi))) return E_POINTER_;
        pthread_mutex_lock(&mu_);
        if (!cdf.empty() && !tt::try_vec_grow(codebases_, 1)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY_;
        }
        cdf_url_ = std::move(cdf);
        codebases_.clear();
        if (!cdf_cb.empty()) codebases_.push_back({ std::move(cdf_cb), 0 });
        cb_idx_ = 0;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }

    HRESULT WINAPI GetFirstCodeBase(WCHAR **szCodeBase, DWORD *dwMaxSize) override
    {
        if (!dwMaxSize || !tt_mem_writable(dwMaxSize, sizeof(DWORD))) return E_POINTER_;
        if (!zero_out(szCodeBase) || !p2w_poke(dwMaxSize, (DWORD)0)) return E_POINTER_;
        std::u16string url;
        DWORD max_sz = 0;
        pthread_mutex_lock(&mu_);
        if (codebases_.empty()) { cb_idx_ = 0; pthread_mutex_unlock(&mu_); return S_FALSE; }
        if (!tt::try_str_reserve(url, codebases_[0].url.size())) { pthread_mutex_unlock(&mu_); return E_OUTOFMEMORY_; }
        url = codebases_[0].url;
        max_sz = codebases_[0].max_size;
        cb_idx_ = 1;
        pthread_mutex_unlock(&mu_);
        WCHAR *copy = alloc_cotask_wstr(url);
        if (!copy) return E_OUTOFMEMORY_;
        if (!p2w_poke_ptr(szCodeBase, copy)) { tt_CoTaskMemFree(copy); return E_POINTER_; }
        if (!p2w_poke(dwMaxSize, max_sz)) { (void)zero_out(szCodeBase); tt_CoTaskMemFree(copy); return E_POINTER_; }
        return S_OK;
    }

    HRESULT WINAPI GetNextCodeBase(WCHAR **szCodeBase, DWORD *dwMaxSize) override
    {
        if (!dwMaxSize || !tt_mem_writable(dwMaxSize, sizeof(DWORD))) return E_POINTER_;
        if (!zero_out(szCodeBase) || !p2w_poke(dwMaxSize, (DWORD)0)) return E_POINTER_;
        std::u16string url;
        DWORD max_sz = 0;
        pthread_mutex_lock(&mu_);
        if (cb_idx_ >= codebases_.size()) { pthread_mutex_unlock(&mu_); return S_FALSE; }
        if (!tt::try_str_reserve(url, codebases_[cb_idx_].url.size())) { pthread_mutex_unlock(&mu_); return E_OUTOFMEMORY_; }
        url = codebases_[cb_idx_].url;
        max_sz = codebases_[cb_idx_].max_size;
        cb_idx_++;
        pthread_mutex_unlock(&mu_);
        WCHAR *copy = alloc_cotask_wstr(url);
        if (!copy) return E_OUTOFMEMORY_;
        if (!p2w_poke_ptr(szCodeBase, copy)) { tt_CoTaskMemFree(copy); return E_POINTER_; }
        if (!p2w_poke(dwMaxSize, max_sz)) { (void)zero_out(szCodeBase); tt_CoTaskMemFree(copy); return E_POINTER_; }
        return S_OK;
    }

    HRESULT WINAPI AsyncInstallDistributionUnit(ttcom::IBindCtx *pbc, void *lpReserved,
                                                DWORD flags, const CODEBASEHOLD_ABI *lpcbh) override
    {
        (void)pbc; (void)lpReserved; (void)flags;
        CODEBASEHOLD_ABI cbh{};
        if (!lpcbh || !p2w_peek(&cbh, lpcbh)) return E_INVALIDARG_;
        if (cbh.cbSize < sizeof(CODEBASEHOLD_ABI)) return E_INVALIDARG_;
        std::u16string du, cb;
        if (!safe_read_wstr(cbh.szDistUnit, &du, true) || !safe_read_wstr(cbh.szCodeBase, &cb, true))
            return E_INVALIDARG_;
        return S_OK;
    }
};

/* --- 11. IBindStatusCallbackEx --- */
class BindStatusCallbackExObj final : public IBindStatusCallbackEx {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    DWORD bindf_;
    ~BindStatusCallbackExObj() = default;
public:
    BindStatusCallbackExObj(IUnknown *owner, DWORD bindf) : owner_(owner, true), bindf_(bindf) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IBindStatusCallback || giid == IID_IBindStatusCallbackEx) return p2w_publish_ref(out, static_cast<IBindStatusCallbackEx *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IBindStatusCallbackEx *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI OnStartBinding(DWORD, IUnknown *) override { return S_OK; }
    HRESULT WINAPI GetPriority(LONG *pnPriority) override
    {
        return p2w_poke(pnPriority, (LONG)0) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI OnLowResource(DWORD) override { return S_OK; }
    HRESULT WINAPI OnProgress(ULONG, ULONG, ULONG, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI OnStopBinding(HRESULT, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, void *pbindinfo) override
    {
        if (grfBINDF && !tt_mem_writable(grfBINDF, sizeof(DWORD))) return E_POINTER_;
        ULONG sz = 0;
        bool zero_bi = false;
        if (pbindinfo) {
            if (!p2w_peek(&sz, static_cast<const ULONG *>(pbindinfo))) return E_POINTER_;
            if (sz >= sizeof(ULONG) && sz <= 1024) {
                if (!tt_mem_writable(pbindinfo, sz)) return E_POINTER_;
                zero_bi = true;
            }
        }
        if (grfBINDF && !p2w_poke(grfBINDF, bindf_)) return E_POINTER_;
        if (zero_bi) {
            if (!tt_poke_zero(pbindinfo, sz) || !p2w_poke(static_cast<ULONG *>(pbindinfo), sz))
                return E_POINTER_;
        }
        return S_OK;
    }
    HRESULT WINAPI OnDataAvailable(DWORD, DWORD, void *, void *) override { return S_OK; }
    HRESULT WINAPI OnObjectAvailable(const GUID &, IUnknown *) override { return S_OK; }
    HRESULT WINAPI GetBindInfoEx(DWORD *grfBINDF, void *pbindinfo, DWORD *grfBINDF2, DWORD *pdwReserved) override
    {
        if (grfBINDF2 && !tt_mem_writable(grfBINDF2, sizeof(DWORD))) return E_POINTER_;
        if (pdwReserved && !tt_mem_writable(pdwReserved, sizeof(DWORD))) return E_POINTER_;
        HRESULT hr = GetBindInfo(grfBINDF, pbindinfo);
        if (hr < 0) return hr;
        if (grfBINDF2 && !p2w_poke(grfBINDF2, (DWORD)0)) return E_POINTER_;
        if (pdwReserved && !p2w_poke(pdwReserved, (DWORD)0)) return E_POINTER_;
        return S_OK;
    }
};

/* --- 12. IAuthenticateEx (: IAuthenticate) --- */
class AuthenticateExObj final : public IAuthenticateEx {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    ~AuthenticateExObj() = default;
public:
    explicit AuthenticateExObj(IUnknown *owner) : owner_(owner, true) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IAuthenticate || giid == IID_IAuthenticateEx) return p2w_publish_ref(out, static_cast<IAuthenticateEx *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IAuthenticateEx *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI Authenticate(HWND *phwnd, WCHAR **pszUsername, WCHAR **pszPassword) override
    {
        if (!phwnd || !tt_mem_writable(phwnd, sizeof(HWND))) return E_POINTER_;
        if (!pszUsername || !tt_mem_writable(pszUsername, sizeof(WCHAR *))) return E_POINTER_;
        if (!pszPassword || !tt_mem_writable(pszPassword, sizeof(WCHAR *))) return E_POINTER_;
        if (!zero_out(phwnd) || !zero_out(pszUsername) || !zero_out(pszPassword)) return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI AuthenticateEx(HWND *phwnd, WCHAR **pszUsername, WCHAR **pszPassword, AUTHENTICATEINFO_ABI *pauthinfo) override
    {
        if (pauthinfo && !tt_mem_readable(pauthinfo, sizeof(AUTHENTICATEINFO_ABI))) return E_POINTER_;
        return Authenticate(phwnd, pszUsername, pszPassword);
    }
};

/* --- 13. IHttpNegotiate2 (: IHttpNegotiate) --- */
class HttpNegotiate2Obj final : public IHttpNegotiate2 {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    std::u16string url_;
    ~HttpNegotiate2Obj() = default;
public:
    HttpNegotiate2Obj(IUnknown *owner, const WCHAR *url) : owner_(owner, true)
    {
        if (url) safe_read_wstr(url, &url_, true);
        if (url_.empty()) url_ = u"about:blank";
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IHttpNegotiate || giid == IID_IHttpNegotiate2) return p2w_publish_ref(out, static_cast<IHttpNegotiate2 *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IHttpNegotiate2 *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI BeginningTransaction(const WCHAR *szURL, const WCHAR *szHeaders,
                                        DWORD dwReserved, WCHAR **pszAdditionalHeaders) override
    {
        (void)dwReserved;
        std::u16string u, h;
        if (!safe_read_wstr(szURL, &u, true) || !safe_read_wstr(szHeaders, &h, true)) return E_INVALIDARG_;
        if (pszAdditionalHeaders && !zero_out(pszAdditionalHeaders)) return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI OnResponse(DWORD dwResponseCode, const WCHAR *szResponseHeaders,
                              const WCHAR *szRequestHeaders, WCHAR **pszAdditionalRequestHeaders) override
    {
        (void)dwResponseCode;
        std::u16string rh, qh;
        if (!safe_read_wstr(szResponseHeaders, &rh, true) || !safe_read_wstr(szRequestHeaders, &qh, true))
            return E_INVALIDARG_;
        if (pszAdditionalRequestHeaders && !zero_out(pszAdditionalRequestHeaders)) return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetRootSecurityId(BYTE *pbSecurityId, DWORD *pcbSecurityId, ULONG_PTR dwReserved) override
    {
        (void)dwReserved;
        return write_security_id(url_, pbSecurityId, pcbSecurityId);
    }
};

/* --- 14-15. IWindowForBindingUI + IHttpSecurity --- */
class HttpSecurityObj final : public IHttpSecurity {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    ~HttpSecurityObj() = default;
public:
    explicit HttpSecurityObj(IUnknown *owner) : owner_(owner, true) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IWindowForBindingUI || giid == IID_IHttpSecurity) return p2w_publish_ref(out, static_cast<IHttpSecurity *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IHttpSecurity *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI GetWindow(const GUID &rguidReason, HWND *phwnd) override
    {
        if (!tt_probe_guid_ref(rguidReason)) return E_POINTER_;
        if (!zero_out(phwnd)) return E_POINTER_;
        return S_FALSE;
    }
    HRESULT WINAPI OnSecurityProblem(DWORD dwProblem) override
    {
        (void)dwProblem;
        return S_FALSE;
    }
};

/* --- 16. IBindCallbackRedirect --- */
class BindCallbackRedirectObj final : public IBindCallbackRedirect {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    ~BindCallbackRedirectObj() = default;
public:
    explicit BindCallbackRedirectObj(IUnknown *owner) : owner_(owner, true) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IBindCallbackRedirect) return p2w_publish_ref(out, static_cast<IBindCallbackRedirect *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IBindCallbackRedirect *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI Redirect(const WCHAR *lpcUrl, VARIANT_BOOL *vbCancel) override
    {
        if (!vbCancel || !tt_mem_writable(vbCancel, sizeof(VARIANT_BOOL))) return E_POINTER_;
        std::u16string u;
        if (!safe_read_wstr(lpcUrl, &u, false) || u.empty()) return E_INVALIDARG_;
        return p2w_poke(vbCancel, (VARIANT_BOOL)VARIANT_FALSE) ? S_OK : E_POINTER_;
    }
};

static HRESULT create_softdist_ext(const GUID &iid, void **out)
{
    if (!zero_out(out)) return E_POINTER_;
    auto *obj = new (std::nothrow) SoftDistExtObj(nullptr);
    if (!obj) return E_OUTOFMEMORY_;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

/* ================================================================== PART 2: MSXML SAX2 / VBSAX2 / FILTERS / XHR2-3 (22 INTERFACES) */

static const GUID IID_ISAXAttributes          = { 0xF078ABE1, 0x45D2, 0x4832, { 0x91,0xEA,0x44,0x66,0xCE,0x2F,0x25,0xC9 } };
static const GUID IID_IVBSAXAttributes        = { 0x10DC0586, 0x132B, 0x4CAC, { 0x8B,0xB3,0xDB,0x00,0xAC,0x8B,0x7E,0xE0 } };
static const GUID IID_ISAXContentHandler      = { 0x1545CDFA, 0x9E4E, 0x4497, { 0xA8,0xA4,0x2B,0xF7,0xD0,0x11,0x2C,0x44 } };
static const GUID IID_IVBSAXContentHandler    = { 0x2ED7290A, 0x4DD5, 0x4B46, { 0xBB,0x26,0x4E,0x41,0x55,0xE7,0x7F,0xAA } };
static const GUID IID_ISAXLexicalHandler      = { 0x7F85D5F5, 0x47A8, 0x4497, { 0xBD,0xA5,0x84,0xBA,0x04,0x81,0x9E,0xA6 } };
static const GUID IID_IVBSAXLexicalHandler    = { 0x032AAC35, 0x8C0E, 0x4D9D, { 0x97,0x9F,0xE3,0xB7,0x02,0x93,0x55,0x76 } };
static const GUID IID_ISAXDeclHandler         = { 0x862629AC, 0x771A, 0x47B2, { 0x83,0x37,0x4E,0x68,0x43,0xC1,0xBE,0x90 } };
static const GUID IID_IVBSAXDeclHandler       = { 0xE8917260, 0x7579, 0x4BE1, { 0xB5,0xDD,0x7A,0xFB,0xFA,0x6F,0x07,0x7B } };
static const GUID IID_ISAXDTDHandler          = { 0xE15C1BAF, 0xAFB3, 0x4D60, { 0x8C,0x36,0x19,0xA8,0xC4,0x5D,0xEF,0xED } };
static const GUID IID_IVBSAXDTDHandler        = { 0x24FB3297, 0x302D, 0x4620, { 0xBA,0x39,0x3A,0x73,0x2D,0x85,0x05,0x58 } };
static const GUID IID_ISAXLocator             = { 0x9B7E472A, 0x0DE4, 0x4640, { 0xBF,0xF3,0x84,0xD3,0x8A,0x05,0x1C,0x31 } };
static const GUID IID_IVBSAXLocator           = { 0x796E7AC5, 0x5AA2, 0x4EFF, { 0xAC,0xAD,0x3F,0xAA,0xF0,0x1A,0x32,0x88 } };
static const GUID IID_ISAXErrorHandler        = { 0xA60511C4, 0xCCF5, 0x479E, { 0x98,0xA3,0xDC,0x8D,0xC5,0x45,0xB7,0xD0 } };
static const GUID IID_IVBSAXErrorHandler      = { 0xD963D3FE, 0x173C, 0x4862, { 0x90,0x95,0xB9,0x2F,0x66,0x99,0x5F,0x52 } };
static const GUID IID_ISAXEntityResolver      = { 0x99BCA7BD, 0xE8C4, 0x4D5F, { 0xA0,0xCF,0x6D,0x90,0x79,0x01,0xFF,0x07 } };
static const GUID IID_IVBSAXEntityResolver    = { 0x0C05D096, 0xF45B, 0x4ACA, { 0xAD,0x1A,0xAA,0x0B,0xC2,0x55,0x18,0xDC } };
static const GUID IID_ISAXXMLReader           = { 0xA4F96ED0, 0xF829, 0x476E, { 0x81,0xC0,0xCD,0xC7,0xBD,0x2A,0x08,0x02 } };
static const GUID IID_IVBSAXXMLReader         = { 0x8C033CAA, 0x6CD6, 0x4F73, { 0xB7,0x28,0x45,0x31,0xAF,0x74,0x94,0x5F } };
static const GUID IID_ISAXXMLFilter           = { 0x70409222, 0xCA09, 0x4475, { 0xAC,0xB8,0x40,0x31,0x2F,0xE8,0xD1,0x45 } };
static const GUID IID_IVBSAXXMLFilter         = { 0x1299EB1B, 0x5B88, 0x433E, { 0x82,0xDE,0x82,0xCA,0x75,0xAD,0x4E,0x04 } };
static const GUID IID_IMXXMLFilter            = { 0xC90352F7, 0x643C, 0x4FBC, { 0xBB,0x23,0xE9,0x96,0xEB,0x2D,0x51,0xFD } };
static const GUID IID_IMXNamespacePrefixes    = { 0xC90352F4, 0x643C, 0x4FBC, { 0xBB,0x23,0xE9,0x96,0xEB,0x2D,0x51,0xFD } };
static const GUID IID_IMXSchemaDeclHandler    = { 0xFA4BB38C, 0xFAF9, 0x4CCA, { 0x93,0x02,0xD1,0xDD,0x0F,0xE5,0x20,0xDB } };
static const GUID IID_IXMLHTTPRequest2Callback = { 0xA44A9299, 0xE321, 0x40DE, { 0x88,0x66,0x34,0x1B,0x41,0x66,0x91,0x62 } };
static const GUID IID_IXMLHTTPRequest3Callback = { 0xB9E57830, 0x8C6C, 0x4A6F, { 0x9C,0x13,0x47,0x77,0x2B,0xB0,0x47,0xBB } };

struct ISAXLocator : IUnknown {
    virtual HRESULT WINAPI getColumnNumber(int32_t *nColumn) = 0;
    virtual HRESULT WINAPI getLineNumber(int32_t *nLine) = 0;
    virtual HRESULT WINAPI getPublicId(const WCHAR **publicId) = 0;
    virtual HRESULT WINAPI getSystemId(const WCHAR **systemId) = 0;
};

struct IVBSAXLocator : IDispatch {
    virtual HRESULT WINAPI get_columnNumber(int32_t *column) = 0;
    virtual HRESULT WINAPI get_lineNumber(int32_t *line) = 0;
    virtual HRESULT WINAPI get_publicId(BSTR *publicId) = 0;
    virtual HRESULT WINAPI get_systemId(BSTR *systemId) = 0;
};

struct ISAXAttributes : IUnknown {
    virtual HRESULT WINAPI getLength(int32_t *length) = 0;
    virtual HRESULT WINAPI getURI(int32_t nIndex, const WCHAR **pUrl, int32_t *pUriSize) = 0;
    virtual HRESULT WINAPI getLocalName(int32_t nIndex, const WCHAR **pLocalName, int32_t *pLocalNameLength) = 0;
    virtual HRESULT WINAPI getQName(int32_t nIndex, const WCHAR **pQName, int32_t *pQNameLength) = 0;
    virtual HRESULT WINAPI getName(int32_t nIndex, const WCHAR **pUri, int32_t *pUriLength,
                                   const WCHAR **pLocalName, int32_t *pLocalNameSize,
                                   const WCHAR **pQName, int32_t *pQNameLength) = 0;
    virtual HRESULT WINAPI getIndexFromName(const WCHAR *pUri, int32_t cUriLength,
                                            const WCHAR *pLocalName, int32_t cLocalNameLength, int32_t *index) = 0;
    virtual HRESULT WINAPI getIndexFromQName(const WCHAR *pQName, int32_t nQNameLength, int32_t *index) = 0;
    virtual HRESULT WINAPI getType(int32_t nIndex, const WCHAR **pType, int32_t *pTypeLength) = 0;
    virtual HRESULT WINAPI getTypeFromName(const WCHAR *pUri, int32_t nUri, const WCHAR *pLocalName, int32_t nLocalName,
                                           const WCHAR **pType, int32_t *nType) = 0;
    virtual HRESULT WINAPI getTypeFromQName(const WCHAR *pQName, int32_t nQName, const WCHAR **pType, int32_t *nType) = 0;
    virtual HRESULT WINAPI getValue(int32_t nIndex, const WCHAR **pValue, int32_t *nValue) = 0;
    virtual HRESULT WINAPI getValueFromName(const WCHAR *pUri, int32_t nUri, const WCHAR *pLocalName, int32_t nLocalName,
                                            const WCHAR **pValue, int32_t *nValue) = 0;
    virtual HRESULT WINAPI getValueFromQName(const WCHAR *pQName, int32_t nQName, const WCHAR **pValue, int32_t *nValue) = 0;
};

struct IVBSAXAttributes : IDispatch {
    virtual HRESULT WINAPI get_length(int32_t *nLength) = 0;
    virtual HRESULT WINAPI getURI(int32_t nIndex, BSTR *uri) = 0;
    virtual HRESULT WINAPI getLocalName(int32_t nIndex, BSTR *localName) = 0;
    virtual HRESULT WINAPI getQName(int32_t nIndex, BSTR *QName) = 0;
    virtual HRESULT WINAPI getIndexFromName(BSTR uri, BSTR localName, int32_t *nIndex) = 0;
    virtual HRESULT WINAPI getIndexFromQName(BSTR QName, int32_t *nIndex) = 0;
    virtual HRESULT WINAPI getType(int32_t nIndex, BSTR *type) = 0;
    virtual HRESULT WINAPI getTypeFromName(BSTR uri, BSTR localName, BSTR *type) = 0;
    virtual HRESULT WINAPI getTypeFromQName(BSTR QName, BSTR *type) = 0;
    virtual HRESULT WINAPI getValue(int32_t nIndex, BSTR *value) = 0;
    virtual HRESULT WINAPI getValueFromName(BSTR uri, BSTR localName, BSTR *value) = 0;
    virtual HRESULT WINAPI getValueFromQName(BSTR QName, BSTR *value) = 0;
};

struct ISAXContentHandler : IUnknown {
    virtual HRESULT WINAPI putDocumentLocator(ISAXLocator *pLocator) = 0;
    virtual HRESULT WINAPI startDocument() = 0;
    virtual HRESULT WINAPI endDocument() = 0;
    virtual HRESULT WINAPI startPrefixMapping(const WCHAR *pPrefix, int32_t nPrefix, const WCHAR *pUri, int32_t nUri) = 0;
    virtual HRESULT WINAPI endPrefixMapping(const WCHAR *pPrefix, int32_t nPrefix) = 0;
    virtual HRESULT WINAPI startElement(const WCHAR *pNamespaceUri, int32_t nNamespaceUri,
                                        const WCHAR *pLocalName, int32_t nLocalName,
                                        const WCHAR *pQName, int32_t nQName, ISAXAttributes *pAttr) = 0;
    virtual HRESULT WINAPI endElement(const WCHAR *pNamespaceUri, int32_t nNamespaceUri,
                                      const WCHAR *pLocalName, int32_t nLocalName,
                                      const WCHAR *pQName, int32_t nQName) = 0;
    virtual HRESULT WINAPI characters(const WCHAR *pChars, int32_t nChars) = 0;
    virtual HRESULT WINAPI ignorableWhitespace(const WCHAR *pChars, int32_t nChars) = 0;
    virtual HRESULT WINAPI processingInstruction(const WCHAR *pTarget, int32_t nTarget, const WCHAR *pData, int32_t nData) = 0;
    virtual HRESULT WINAPI skippedEntity(const WCHAR *pName, int32_t nName) = 0;
};

struct IVBSAXContentHandler : IDispatch {
    virtual HRESULT WINAPI putref_documentLocator(IVBSAXLocator *oLocator) = 0;
    virtual HRESULT WINAPI startDocument() = 0;
    virtual HRESULT WINAPI endDocument() = 0;
    virtual HRESULT WINAPI startPrefixMapping(BSTR *prefix, BSTR *uri) = 0;
    virtual HRESULT WINAPI endPrefixMapping(BSTR *prefix) = 0;
    virtual HRESULT WINAPI startElement(BSTR *namespaceURI, BSTR *localName, BSTR *QName, IVBSAXAttributes *oAttributes) = 0;
    virtual HRESULT WINAPI endElement(BSTR *namespaceURI, BSTR *localName, BSTR *strQName) = 0;
    virtual HRESULT WINAPI characters(BSTR *chars) = 0;
    virtual HRESULT WINAPI ignorableWhitespace(BSTR *chars) = 0;
    virtual HRESULT WINAPI processingInstruction(BSTR *target, BSTR *data) = 0;
    virtual HRESULT WINAPI skippedEntity(BSTR *name) = 0;
};

struct ISAXLexicalHandler : IUnknown {
    virtual HRESULT WINAPI startDTD(const WCHAR *pName, int32_t nName, const WCHAR *pPublicId, int32_t nPublicId,
                                    const WCHAR *pSystemId, int32_t nSystemId) = 0;
    virtual HRESULT WINAPI endDTD() = 0;
    virtual HRESULT WINAPI startEntity(const WCHAR *pName, int32_t nName) = 0;
    virtual HRESULT WINAPI endEntity(const WCHAR *pName, int32_t nName) = 0;
    virtual HRESULT WINAPI startCDATA() = 0;
    virtual HRESULT WINAPI endCDATA() = 0;
    virtual HRESULT WINAPI comment(const WCHAR *pChars, int32_t nChars) = 0;
};

struct IVBSAXLexicalHandler : IDispatch {
    virtual HRESULT WINAPI startDTD(BSTR *name, BSTR *publicId, BSTR *systemId) = 0;
    virtual HRESULT WINAPI endDTD() = 0;
    virtual HRESULT WINAPI startEntity(BSTR *name) = 0;
    virtual HRESULT WINAPI endEntity(BSTR *name) = 0;
    virtual HRESULT WINAPI startCDATA() = 0;
    virtual HRESULT WINAPI endCDATA() = 0;
    virtual HRESULT WINAPI comment(BSTR *chars) = 0;
};

struct ISAXDeclHandler : IUnknown {
    virtual HRESULT WINAPI elementDecl(const WCHAR *pName, int32_t nName, const WCHAR *pModel, int32_t nModel) = 0;
    virtual HRESULT WINAPI attributeDecl(const WCHAR *pElementName, int32_t nElementName,
                                         const WCHAR *pAttributeName, int32_t nAttributeName,
                                         const WCHAR *pType, int32_t nType,
                                         const WCHAR *pValueDefault, int32_t nValueDefault,
                                         const WCHAR *pValue, int32_t nValue) = 0;
    virtual HRESULT WINAPI internalEntityDecl(const WCHAR *pName, int32_t nName, const WCHAR *pValue, int32_t nValue) = 0;
    virtual HRESULT WINAPI externalEntityDecl(const WCHAR *pName, int32_t nName,
                                              const WCHAR *pPublicId, int32_t nPublicId,
                                              const WCHAR *pSystemId, int32_t nSystemId) = 0;
};

struct IVBSAXDeclHandler : IDispatch {
    virtual HRESULT WINAPI elementDecl(BSTR *name, BSTR *model) = 0;
    virtual HRESULT WINAPI attributeDecl(BSTR *elementName, BSTR *attributeName, BSTR *type,
                                         BSTR *valueDefault, BSTR *value) = 0;
    virtual HRESULT WINAPI internalEntityDecl(BSTR *name, BSTR *value) = 0;
    virtual HRESULT WINAPI externalEntityDecl(BSTR *name, BSTR *publicId, BSTR *systemId) = 0;
};

struct ISAXDTDHandler : IUnknown {
    virtual HRESULT WINAPI notationDecl(const WCHAR *pName, int32_t nName,
                                        const WCHAR *pPublicId, int32_t nPublicId,
                                        const WCHAR *pSystemId, int32_t nSystemId) = 0;
    virtual HRESULT WINAPI unparsedEntityDecl(const WCHAR *pName, int32_t nName,
                                              const WCHAR *pPublicId, int32_t nPublicId,
                                              const WCHAR *pSystemId, int32_t nSystemId,
                                              const WCHAR *pNotationName, int32_t nNotationName) = 0;
};

struct IVBSAXDTDHandler : IDispatch {
    virtual HRESULT WINAPI notationDecl(BSTR *name, BSTR *publicId, BSTR *systemId) = 0;
    virtual HRESULT WINAPI unparsedEntityDecl(BSTR *name, BSTR *publicId, BSTR *systemId, BSTR *notationName) = 0;
};

struct ISAXErrorHandler : IUnknown {
    virtual HRESULT WINAPI error(ISAXLocator *pLocator, const WCHAR *pErrorMessage, HRESULT hrErrorCode) = 0;
    virtual HRESULT WINAPI fatalError(ISAXLocator *pLocator, const WCHAR *pErrorMessage, HRESULT hrErrorCode) = 0;
    virtual HRESULT WINAPI ignorableWarning(ISAXLocator *pLocator, const WCHAR *pErrorMessage, HRESULT hrErrorCode) = 0;
};

struct IVBSAXErrorHandler : IDispatch {
    virtual HRESULT WINAPI error(IVBSAXLocator *locator, BSTR *errorMessage, LONG errorCode) = 0;
    virtual HRESULT WINAPI fatalError(IVBSAXLocator *locator, BSTR *errorMessage, LONG errorCode) = 0;
    virtual HRESULT WINAPI ignorableWarning(IVBSAXLocator *locator, BSTR *errorMessage, LONG errorCode) = 0;
};

struct ISAXEntityResolver : IUnknown {
    virtual HRESULT WINAPI resolveEntity(const WCHAR *pPublicId, const WCHAR *pSystemId, VARIANT *ret) = 0;
};

struct IVBSAXEntityResolver : IDispatch {
    virtual HRESULT WINAPI resolveEntity(BSTR *publicId, BSTR *systemId, VARIANT *ret) = 0;
};

struct ISAXXMLReader : IUnknown {
    virtual HRESULT WINAPI getFeature(const WCHAR *pFeature, VARIANT_BOOL *pValue) = 0;
    virtual HRESULT WINAPI putFeature(const WCHAR *pFeature, VARIANT_BOOL vfValue) = 0;
    virtual HRESULT WINAPI getProperty(const WCHAR *pProp, VARIANT *pValue) = 0;
    virtual HRESULT WINAPI putProperty(const WCHAR *pProp, VARIANT value) = 0;
    virtual HRESULT WINAPI getEntityResolver(ISAXEntityResolver **ppEntityResolver) = 0;
    virtual HRESULT WINAPI putEntityResolver(ISAXEntityResolver *pEntityResolver) = 0;
    virtual HRESULT WINAPI getContentHandler(ISAXContentHandler **pContentHandler) = 0;
    virtual HRESULT WINAPI putContentHandler(ISAXContentHandler *contentHandler) = 0;
    virtual HRESULT WINAPI getDTDHandler(ISAXDTDHandler **pDTDHandler) = 0;
    virtual HRESULT WINAPI putDTDHandler(ISAXDTDHandler *pDTDHandler) = 0;
    virtual HRESULT WINAPI getErrorHandler(ISAXErrorHandler **pErrorHandler) = 0;
    virtual HRESULT WINAPI putErrorHandler(ISAXErrorHandler *errorHandler) = 0;
    virtual HRESULT WINAPI getBaseURL(const WCHAR **pBaseUrl) = 0;
    virtual HRESULT WINAPI putBaseURL(const WCHAR *pBaseUrl) = 0;
    virtual HRESULT WINAPI getSecureBaseURL(const WCHAR **pSecureBaseUrl) = 0;
    virtual HRESULT WINAPI putSecureBaseURL(const WCHAR *secureBaseUrl) = 0;
    virtual HRESULT WINAPI parse(VARIANT varInput) = 0;
    virtual HRESULT WINAPI parseURL(const WCHAR *url) = 0;
};

struct IVBSAXXMLReader : IDispatch {
    virtual HRESULT WINAPI getFeature(BSTR pFeature, VARIANT_BOOL *pValue) = 0;
    virtual HRESULT WINAPI putFeature(BSTR pFeature, VARIANT_BOOL vfValue) = 0;
    virtual HRESULT WINAPI getProperty(BSTR pProp, VARIANT *pValue) = 0;
    virtual HRESULT WINAPI putProperty(BSTR pProp, VARIANT value) = 0;
    virtual HRESULT WINAPI get_entityResolver(IVBSAXEntityResolver **ppEntityResolver) = 0;
    virtual HRESULT WINAPI putref_entityResolver(IVBSAXEntityResolver *pEntityResolver) = 0;
    virtual HRESULT WINAPI get_contentHandler(IVBSAXContentHandler **pContentHandler) = 0;
    virtual HRESULT WINAPI putref_contentHandler(IVBSAXContentHandler *contentHandler) = 0;
    virtual HRESULT WINAPI get_dtdHandler(IVBSAXDTDHandler **pDTDHandler) = 0;
    virtual HRESULT WINAPI putref_dtdHandler(IVBSAXDTDHandler *pDTDHandler) = 0;
    virtual HRESULT WINAPI get_errorHandler(IVBSAXErrorHandler **pErrorHandler) = 0;
    virtual HRESULT WINAPI putref_errorHandler(IVBSAXErrorHandler *errorHandler) = 0;
    virtual HRESULT WINAPI get_baseURL(BSTR *pBaseUrl) = 0;
    virtual HRESULT WINAPI put_baseURL(BSTR pBaseUrl) = 0;
    virtual HRESULT WINAPI get_secureBaseURL(BSTR *pSecureBaseUrl) = 0;
    virtual HRESULT WINAPI put_secureBaseURL(BSTR secureBaseUrl) = 0;
    virtual HRESULT WINAPI parse(VARIANT varInput) = 0;
    virtual HRESULT WINAPI parseURL(BSTR url) = 0;
};

struct ISAXXMLFilter : ISAXXMLReader {
    virtual HRESULT WINAPI getParent(ISAXXMLReader **pReader) = 0;
    virtual HRESULT WINAPI putParent(ISAXXMLReader *reader) = 0;
};

struct IVBSAXXMLFilter : IDispatch {
    virtual HRESULT WINAPI get_parent(IVBSAXXMLReader **reader) = 0;
    virtual HRESULT WINAPI putref_parent(IVBSAXXMLReader *reader) = 0;
};

struct IMXXMLFilter : IDispatch {
    virtual HRESULT WINAPI getFeature(BSTR strName, VARIANT_BOOL *fValue) = 0;
    virtual HRESULT WINAPI putFeature(BSTR strName, VARIANT_BOOL fValue) = 0;
    virtual HRESULT WINAPI getProperty(BSTR strName, VARIANT *varValue) = 0;
    virtual HRESULT WINAPI putProperty(BSTR strName, VARIANT varValue) = 0;
    virtual HRESULT WINAPI get_entityResolver(IUnknown **oResolver) = 0;
    virtual HRESULT WINAPI putref_entityResolver(IUnknown *oResolver) = 0;
    virtual HRESULT WINAPI get_contentHandler(IUnknown **oHandler) = 0;
    virtual HRESULT WINAPI putref_contentHandler(IUnknown *oHandler) = 0;
    virtual HRESULT WINAPI get_dtdHandler(IUnknown **oHandler) = 0;
    virtual HRESULT WINAPI putref_dtdHandler(IUnknown *oHandler) = 0;
    virtual HRESULT WINAPI get_errorHandler(IUnknown **oHandler) = 0;
    virtual HRESULT WINAPI putref_errorHandler(IUnknown *oHandler) = 0;
};

struct IMXNamespacePrefixes : IDispatch {
    virtual HRESULT WINAPI get_item(LONG index, BSTR *prefix) = 0;
    virtual HRESULT WINAPI get_length(LONG *length) = 0;
    virtual HRESULT WINAPI get__newEnum(IUnknown **ppUnk) = 0;
};

struct IMXSchemaDeclHandler : IDispatch {
    virtual HRESULT WINAPI schemaElementDecl(IUnknown *oSchemaElement) = 0;
};

struct XHR_CERT_ABI {
    DWORD cbCert;
    BYTE *pbCert;
};
static_assert(sizeof(XHR_CERT_ABI) == (TT_64 ? 16 : 8));

struct IXMLHTTPRequest2Callback : IUnknown {
    virtual HRESULT WINAPI OnRedirect(IUnknown *xhr, const WCHAR *url) = 0;
    virtual HRESULT WINAPI OnHeadersAvailable(IUnknown *xhr, DWORD status, const WCHAR *msg) = 0;
    virtual HRESULT WINAPI OnDataAvailable(IUnknown *xhr, IUnknown *stream) = 0;
    virtual HRESULT WINAPI OnResponseReceived(IUnknown *xhr, IUnknown *stream) = 0;
    virtual HRESULT WINAPI OnError(IUnknown *xhr, HRESULT error) = 0;
};

struct IXMLHTTPRequest3Callback : IXMLHTTPRequest2Callback {
    virtual HRESULT WINAPI OnServerCertificateReceived(IUnknown *xhr, DWORD errors, DWORD count, const XHR_CERT_ABI *certificates) = 0;
    virtual HRESULT WINAPI OnClientCertificateRequested(IUnknown *xhr, DWORD count, const WCHAR **list) = 0;
};

/* --- SAXLocatorObj (ISAXLocator + tear-off IVBSAXLocator) --- */
class SAXLocatorObj final : public ISAXLocator {
    class VbTearOff final : public IVBSAXLocator {
        SAXLocatorObj *p_;
    public:
        explicit VbTearOff(SAXLocatorObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_tic(n); }
        HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_ti(ti); }
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWN_; }
        HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBER_; }
        HRESULT WINAPI get_columnNumber(int32_t *col) override { return p_->getColumnNumber(col); }
        HRESULT WINAPI get_lineNumber(int32_t *line) override { return p_->getLineNumber(line); }
        HRESULT WINAPI get_publicId(BSTR *pubId) override
        {
            if (!pubId || !tt_mem_writable(pubId, sizeof(BSTR))) return E_POINTER_;
            pthread_mutex_lock(&p_->mu_);
            std::u16string s = p_->pub_id_;
            pthread_mutex_unlock(&p_->mu_);
            return out_bstr(pubId, s);
        }
        HRESULT WINAPI get_systemId(BSTR *sysId) override
        {
            if (!sysId || !tt_mem_writable(sysId, sizeof(BSTR))) return E_POINTER_;
            pthread_mutex_lock(&p_->mu_);
            std::u16string s = p_->sys_id_;
            pthread_mutex_unlock(&p_->mu_);
            return out_bstr(sysId, s);
        }
    };

    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    int32_t line_ = 1;
    int32_t col_ = 1;
    std::u16string pub_id_;
    std::u16string sys_id_;
    GuestWStrI pub_id_guest_;
    GuestWStrI sys_id_guest_;
    bool vb_mode_ = false;
    VbTearOff vb_{ this };

    ~SAXLocatorObj() { pthread_mutex_destroy(&mu_); }
public:
    SAXLocatorObj(IUnknown *owner, int32_t line, int32_t col, const WCHAR *pub_id, const WCHAR *sys_id, bool vb_mode = false)
        : owner_(owner, owner != nullptr), line_(line), col_(col), vb_mode_(vb_mode)
    {
        if (pub_id) safe_read_wstr(pub_id, &pub_id_, true);
        if (sys_id) safe_read_wstr(sys_id, &sys_id_, true);
        if (!pub_id_.empty()) pub_id_guest_.assign(pub_id_);
        if (!sys_id_.empty()) sys_id_guest_.assign(sys_id_);
    }

    void set_pos(int32_t line, int32_t col)
    {
        pthread_mutex_lock(&mu_);
        line_ = line;
        col_ = col;
        pthread_mutex_unlock(&mu_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (vb_mode_) {
            if (giid == IID_IVBSAXLocator) return p2w_publish_ref(out, static_cast<IVBSAXLocator *>(&vb_));
            if (giid == IID_IDispatch_) return p2w_publish_ref(out, static_cast<IVBSAXLocator *>(&vb_));
            if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IVBSAXLocator *>(&vb_));
            if (owner_) return owner_->QueryInterface(giid, out);
            return E_NOINTERFACE_;
        }
        if (giid == IID_ISAXLocator) return p2w_publish_ref(out, static_cast<ISAXLocator *>(this));
        if (giid == IID_IVBSAXLocator) return E_NOINTERFACE_;
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<ISAXLocator *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI getColumnNumber(int32_t *nColumn) override
    {
        if (!nColumn || !tt_mem_writable(nColumn, sizeof(int32_t))) return E_POINTER_;
        pthread_mutex_lock(&mu_); int32_t c = col_; pthread_mutex_unlock(&mu_);
        return p2w_poke(nColumn, c) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI getLineNumber(int32_t *nLine) override
    {
        if (!nLine || !tt_mem_writable(nLine, sizeof(int32_t))) return E_POINTER_;
        pthread_mutex_lock(&mu_); int32_t l = line_; pthread_mutex_unlock(&mu_);
        return p2w_poke(nLine, l) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI getPublicId(const WCHAR **publicId) override
    {
        if (!publicId || !tt_mem_writable(publicId, sizeof(void *))) return E_POINTER_;
        pthread_mutex_lock(&mu_);
        const WCHAR *p = pub_id_guest_.empty() ? nullptr : pub_id_guest_.c_str();
        pthread_mutex_unlock(&mu_);
        return p2w_poke_ptr(publicId, p) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI getSystemId(const WCHAR **systemId) override
    {
        if (!systemId || !tt_mem_writable(systemId, sizeof(void *))) return E_POINTER_;
        pthread_mutex_lock(&mu_);
        const WCHAR *p = sys_id_guest_.empty() ? nullptr : sys_id_guest_.c_str();
        pthread_mutex_unlock(&mu_);
        return p2w_poke_ptr(systemId, p) ? S_OK : E_POINTER_;
    }
};

/* --- SAXEntityResolverObj (ISAXEntityResolver + IVBSAXEntityResolver) --- */
class SAXEntityResolverObj final : public ISAXEntityResolver {
    class VbTearOff final : public IVBSAXEntityResolver {
        SAXEntityResolverObj *p_;
    public:
        explicit VbTearOff(SAXEntityResolverObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_tic(n); }
        HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_ti(ti); }
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWN_; }
        HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBER_; }
        HRESULT WINAPI resolveEntity(BSTR *publicId, BSTR *systemId, VARIANT *ret) override
        {
            if (!ret || !tt_mem_writable(ret, sizeof(VARIANT))) return E_POINTER_;
            std::u16string pub, sys;
            if (publicId && !safe_read_bstr_ptr(publicId, &pub)) return E_INVALIDARG_;
            if (systemId && !safe_read_bstr_ptr(systemId, &sys)) return E_INVALIDARG_;
            return p_->resolveEntity(reinterpret_cast<const WCHAR *>(pub.c_str()),
                                     reinterpret_cast<const WCHAR *>(sys.c_str()), ret);
        }
    };

    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    VbTearOff vb_{ this };
    ~SAXEntityResolverObj() = default;
public:
    explicit SAXEntityResolverObj(IUnknown *owner = nullptr) : owner_(owner, owner != nullptr) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_ISAXEntityResolver) return p2w_publish_ref(out, static_cast<ISAXEntityResolver *>(this));
        if (giid == IID_IVBSAXEntityResolver) return p2w_publish_ref(out, static_cast<IVBSAXEntityResolver *>(&vb_));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<ISAXEntityResolver *>(this));
        if (giid == IID_IDispatch_) return p2w_publish_ref(out, static_cast<IVBSAXEntityResolver *>(&vb_));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI resolveEntity(const WCHAR *pPublicId, const WCHAR *pSystemId, VARIANT *ret) override
    {
        if (!ret || !tt_mem_writable(ret, sizeof(VARIANT))) return E_POINTER_;
        std::u16string pub, sys;
        if (!safe_read_wstr(pPublicId, &pub, true) || !safe_read_wstr(pSystemId, &sys, true)) return E_INVALIDARG_;
        VARIANT v;
        tt_VariantInit(&v);
        return tt_probe_poke_copy(ret, &v, sizeof(v)) ? S_OK : E_POINTER_;
    }
};

/* --- VBSAXAttributesWrapper (IVBSAXAttributes delegating to an ISAXAttributes owner) --- */
class VBSAXAttributesWrapper final : public IVBSAXAttributes {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    ComRef<ISAXAttributes> sax_;
    ~VBSAXAttributesWrapper() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<VBSAXAttributesWrapper *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->sax_ || self->owner_) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (auto *s = self->sax_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(s); }
            if (auto *o = self->owner_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(o); }
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(VBSAXAttributesWrapper *self) { destroy(self); }

    static HRESULT bstr_from_sax_slice(const WCHAR *ptr, int32_t len, BSTR *out)
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_POINTER_;
        std::u16string s;
        if (!safe_read_wstr_len(ptr, len, &s)) return E_FAIL_;
        return out_bstr(out, s);
    }

public:
    VBSAXAttributesWrapper(IUnknown *owner, ISAXAttributes *sax)
        : owner_(owner, true), sax_(sax, true) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IVBSAXAttributes) return p2w_publish_ref(out, static_cast<IVBSAXAttributes *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_) return p2w_publish_ref(out, static_cast<IVBSAXAttributes *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) destroy_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_tic(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_ti(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWN_; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBER_; }

    HRESULT WINAPI get_length(int32_t *nLength) override { return sax_->getLength(nLength); }
    HRESULT WINAPI getURI(int32_t nIndex, BSTR *uri) override
    {
        if (!zero_out(uri)) return E_POINTER_;
        const WCHAR *p = nullptr; int32_t n = 0;
        HRESULT hr = sax_->getURI(nIndex, &p, &n);
        if (hr < 0) return hr;
        return bstr_from_sax_slice(p, n, uri);
    }
    HRESULT WINAPI getLocalName(int32_t nIndex, BSTR *localName) override
    {
        if (!zero_out(localName)) return E_POINTER_;
        const WCHAR *p = nullptr; int32_t n = 0;
        HRESULT hr = sax_->getLocalName(nIndex, &p, &n);
        if (hr < 0) return hr;
        return bstr_from_sax_slice(p, n, localName);
    }
    HRESULT WINAPI getQName(int32_t nIndex, BSTR *QName) override
    {
        if (!zero_out(QName)) return E_POINTER_;
        const WCHAR *p = nullptr; int32_t n = 0;
        HRESULT hr = sax_->getQName(nIndex, &p, &n);
        if (hr < 0) return hr;
        return bstr_from_sax_slice(p, n, QName);
    }
    HRESULT WINAPI getIndexFromName(BSTR uri, BSTR localName, int32_t *nIndex) override
    {
        std::u16string u, l;
        if (!safe_read_wstr(uri, &u, true) || !safe_read_wstr(localName, &l, true)) return E_INVALIDARG_;
        return sax_->getIndexFromName(reinterpret_cast<const WCHAR *>(u.c_str()), (int32_t)u.size(),
                                      reinterpret_cast<const WCHAR *>(l.c_str()), (int32_t)l.size(), nIndex);
    }
    HRESULT WINAPI getIndexFromQName(BSTR QName, int32_t *nIndex) override
    {
        std::u16string q;
        if (!safe_read_wstr(QName, &q, true)) return E_INVALIDARG_;
        return sax_->getIndexFromQName(reinterpret_cast<const WCHAR *>(q.c_str()), (int32_t)q.size(), nIndex);
    }
    HRESULT WINAPI getType(int32_t nIndex, BSTR *type) override
    {
        if (!zero_out(type)) return E_POINTER_;
        const WCHAR *p = nullptr; int32_t n = 0;
        HRESULT hr = sax_->getType(nIndex, &p, &n);
        if (hr < 0) return hr;
        return bstr_from_sax_slice(p, n, type);
    }
    HRESULT WINAPI getTypeFromName(BSTR uri, BSTR localName, BSTR *type) override
    {
        if (!zero_out(type)) return E_POINTER_;
        std::u16string u, l;
        if (!safe_read_wstr(uri, &u, true) || !safe_read_wstr(localName, &l, true)) return E_INVALIDARG_;
        const WCHAR *p = nullptr; int32_t n = 0;
        HRESULT hr = sax_->getTypeFromName(reinterpret_cast<const WCHAR *>(u.c_str()), (int32_t)u.size(),
                                           reinterpret_cast<const WCHAR *>(l.c_str()), (int32_t)l.size(), &p, &n);
        if (hr < 0) return hr;
        return bstr_from_sax_slice(p, n, type);
    }
    HRESULT WINAPI getTypeFromQName(BSTR QName, BSTR *type) override
    {
        if (!zero_out(type)) return E_POINTER_;
        std::u16string q;
        if (!safe_read_wstr(QName, &q, true)) return E_INVALIDARG_;
        const WCHAR *p = nullptr; int32_t n = 0;
        HRESULT hr = sax_->getTypeFromQName(reinterpret_cast<const WCHAR *>(q.c_str()), (int32_t)q.size(), &p, &n);
        if (hr < 0) return hr;
        return bstr_from_sax_slice(p, n, type);
    }
    HRESULT WINAPI getValue(int32_t nIndex, BSTR *value) override
    {
        if (!zero_out(value)) return E_POINTER_;
        const WCHAR *p = nullptr; int32_t n = 0;
        HRESULT hr = sax_->getValue(nIndex, &p, &n);
        if (hr < 0) return hr;
        return bstr_from_sax_slice(p, n, value);
    }
    HRESULT WINAPI getValueFromName(BSTR uri, BSTR localName, BSTR *value) override
    {
        if (!zero_out(value)) return E_POINTER_;
        std::u16string u, l;
        if (!safe_read_wstr(uri, &u, true) || !safe_read_wstr(localName, &l, true)) return E_INVALIDARG_;
        const WCHAR *p = nullptr; int32_t n = 0;
        HRESULT hr = sax_->getValueFromName(reinterpret_cast<const WCHAR *>(u.c_str()), (int32_t)u.size(),
                                            reinterpret_cast<const WCHAR *>(l.c_str()), (int32_t)l.size(), &p, &n);
        if (hr < 0) return hr;
        return bstr_from_sax_slice(p, n, value);
    }
    HRESULT WINAPI getValueFromQName(BSTR QName, BSTR *value) override
    {
        if (!zero_out(value)) return E_POINTER_;
        std::u16string q;
        if (!safe_read_wstr(QName, &q, true)) return E_INVALIDARG_;
        const WCHAR *p = nullptr; int32_t n = 0;
        HRESULT hr = sax_->getValueFromQName(reinterpret_cast<const WCHAR *>(q.c_str()), (int32_t)q.size(), &p, &n);
        if (hr < 0) return hr;
        return bstr_from_sax_slice(p, n, value);
    }
};

/* Standalone attribute bag implementing both ISAXAttributes and IVBSAXAttributes (for VBSAX/SOM) */
class StandaloneSAXAttributes final : public ISAXAttributes {
    struct Entry { GuestWStrI uri, local, qname, type, value; };
    LONG refs_ = 1;
    std::vector<Entry> items_;
    ~StandaloneSAXAttributes() = default;

    static HRESULT ret_slice(const GuestWStrI &s, const WCHAR **pp, int32_t *pn)
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER_;
        if (!pn || !tt_mem_writable(pn, sizeof(int32_t))) return E_POINTER_;
        if (!p2w_poke_ptr(pp, s.c_str()) || !p2w_poke(pn, s.len)) return E_POINTER_;
        return S_OK;
    }

public:
    void push(std::u16string uri, std::u16string local, std::u16string qname,
              std::u16string type, std::u16string value)
    {
        Entry e;
        if (e.uri.assign(uri) && e.local.assign(local) && e.qname.assign(qname) &&
            e.type.assign(type) && e.value.assign(value))
            items_.push_back(std::move(e));
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_ISAXAttributes) return p2w_publish_ref(out, static_cast<ISAXAttributes *>(this));
        if (giid == IID_IDispatch_ || giid == IID_IVBSAXAttributes)
            return p2w_publish(out, new (std::nothrow) VBSAXAttributesWrapper(this, this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI getLength(int32_t *length) override
    {
        return p2w_poke(length, (int32_t)items_.size()) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI getURI(int32_t i, const WCHAR **p, int32_t *n) override
    {
        if (i < 0 || (size_t)i >= items_.size()) return E_INVALIDARG_;
        return ret_slice(items_[(size_t)i].uri, p, n);
    }
    HRESULT WINAPI getLocalName(int32_t i, const WCHAR **p, int32_t *n) override
    {
        if (i < 0 || (size_t)i >= items_.size()) return E_INVALIDARG_;
        return ret_slice(items_[(size_t)i].local, p, n);
    }
    HRESULT WINAPI getQName(int32_t i, const WCHAR **p, int32_t *n) override
    {
        if (i < 0 || (size_t)i >= items_.size()) return E_INVALIDARG_;
        return ret_slice(items_[(size_t)i].qname, p, n);
    }
    HRESULT WINAPI TT_NOSP getName(int32_t i, const WCHAR **pu, int32_t *nu, const WCHAR **pl, int32_t *nl,
                                   const WCHAR **pq, int32_t *nq) override
    {
        if (i < 0 || (size_t)i >= items_.size()) return E_INVALIDARG_;
        if (!pu || !tt_mem_writable(pu, sizeof(void *)) || !nu || !tt_mem_writable(nu, sizeof(int32_t)) ||
            !pl || !tt_mem_writable(pl, sizeof(void *)) || !nl || !tt_mem_writable(nl, sizeof(int32_t)) ||
            !pq || !tt_mem_writable(pq, sizeof(void *)) || !nq || !tt_mem_writable(nq, sizeof(int32_t)))
            return E_POINTER_;
        const auto &e = items_.data()[(size_t)i];
        HRESULT hr = ret_slice(e.uri, pu, nu);
        if (hr < 0) return hr;
        hr = ret_slice(e.local, pl, nl);
        if (hr < 0) return hr;
        return ret_slice(e.qname, pq, nq);
    }
    HRESULT WINAPI getIndexFromName(const WCHAR *pu, int32_t nu, const WCHAR *pl, int32_t nl, int32_t *idx) override
    {
        if (!idx || !tt_mem_writable(idx, sizeof(int32_t))) return E_POINTER_;
        std::u16string u, l;
        if (!safe_read_wstr_len(pu, nu, &u) || !safe_read_wstr_len(pl, nl, &l)) return E_INVALIDARG_;
        for (size_t i = 0; i < items_.size(); i++) {
            if (items_[i].uri.eq(u) && items_[i].local.eq(l)) return p2w_poke(idx, (int32_t)i) ? S_OK : E_POINTER_;
        }
        return E_INVALIDARG_;
    }
    HRESULT WINAPI getIndexFromQName(const WCHAR *pq, int32_t nq, int32_t *idx) override
    {
        if (!idx || !tt_mem_writable(idx, sizeof(int32_t))) return E_POINTER_;
        std::u16string q;
        if (!safe_read_wstr_len(pq, nq, &q)) return E_INVALIDARG_;
        for (size_t i = 0; i < items_.size(); i++) {
            if (items_[i].qname.eq(q)) return p2w_poke(idx, (int32_t)i) ? S_OK : E_POINTER_;
        }
        return E_INVALIDARG_;
    }
    HRESULT WINAPI getType(int32_t i, const WCHAR **p, int32_t *n) override
    {
        if (i < 0 || (size_t)i >= items_.size()) return E_INVALIDARG_;
        return ret_slice(items_[(size_t)i].type, p, n);
    }
    HRESULT WINAPI getTypeFromName(const WCHAR *pu, int32_t nu, const WCHAR *pl, int32_t nl, const WCHAR **p, int32_t *n) override
    {
        int32_t idx = -1;
        HRESULT hr = getIndexFromName(pu, nu, pl, nl, &idx);
        return hr < 0 ? hr : getType(idx, p, n);
    }
    HRESULT WINAPI getTypeFromQName(const WCHAR *pq, int32_t nq, const WCHAR **p, int32_t *n) override
    {
        int32_t idx = -1;
        HRESULT hr = getIndexFromQName(pq, nq, &idx);
        return hr < 0 ? hr : getType(idx, p, n);
    }
    HRESULT WINAPI getValue(int32_t i, const WCHAR **p, int32_t *n) override
    {
        if (i < 0 || (size_t)i >= items_.size()) return E_INVALIDARG_;
        return ret_slice(items_[(size_t)i].value, p, n);
    }
    HRESULT WINAPI getValueFromName(const WCHAR *pu, int32_t nu, const WCHAR *pl, int32_t nl, const WCHAR **p, int32_t *n) override
    {
        int32_t idx = -1;
        HRESULT hr = getIndexFromName(pu, nu, pl, nl, &idx);
        return hr < 0 ? hr : getValue(idx, p, n);
    }
    HRESULT WINAPI getValueFromQName(const WCHAR *pq, int32_t nq, const WCHAR **p, int32_t *n) override
    {
        int32_t idx = -1;
        HRESULT hr = getIndexFromQName(pq, nq, &idx);
        return hr < 0 ? hr : getValue(idx, p, n);
    }
};

/* --- IMXNamespacePrefixes --- */
class MXNamespacePrefixesObj final : public IMXNamespacePrefixes {
    LONG refs_ = 1;
    std::vector<std::u16string> items_;
    ~MXNamespacePrefixesObj() = default;
public:
    explicit MXNamespacePrefixesObj(std::vector<std::u16string> items) : items_(std::move(items)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_ || giid == IID_IMXNamespacePrefixes) return p2w_publish_ref(out, static_cast<IMXNamespacePrefixes *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_tic(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_ti(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWN_; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBER_; }

    HRESULT WINAPI get_item(LONG index, BSTR *prefix) override
    {
        if (!prefix || !tt_mem_writable(prefix, sizeof(BSTR))) return E_POINTER_;
        if (index < 0 || (size_t)index >= items_.size()) return E_INVALIDARG_;
        return out_bstr(prefix, items_[(size_t)index]);
    }
    HRESULT WINAPI get_length(LONG *length) override
    {
        return p2w_poke(length, (LONG)items_.size()) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI get__newEnum(IUnknown **ppUnk) override
    {
        if (!zero_out(ppUnk)) return E_POINTER_;
        return p2w_publish(ppUnk, new (std::nothrow) StringVariantEnum(items_));
    }
};

/* --- MXWriter tear-offs: ISAXErrorHandler, IVBSAXErrorHandler, IMXXMLFilter, IMXSchemaDeclHandler --- */

class MXWriterErrorObj final : public ISAXErrorHandler {
    class VbTearOff final : public IVBSAXErrorHandler {
        MXWriterErrorObj *p_;
    public:
        explicit VbTearOff(MXWriterErrorObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_tic(n); }
        HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_ti(ti); }
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWN_; }
        HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBER_; }
        HRESULT WINAPI error(IVBSAXLocator *, BSTR *, LONG) override { return S_OK; }
        HRESULT WINAPI fatalError(IVBSAXLocator *, BSTR *, LONG) override { return S_OK; }
        HRESULT WINAPI ignorableWarning(IVBSAXLocator *, BSTR *, LONG) override { return S_OK; }
    };

    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    VbTearOff vb_{ this };
    ~MXWriterErrorObj() = default;
public:
    explicit MXWriterErrorObj(IUnknown *owner) : owner_(owner, true) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_ISAXErrorHandler) return p2w_publish_ref(out, static_cast<ISAXErrorHandler *>(this));
        if (giid == IID_IVBSAXErrorHandler) return p2w_publish_ref(out, static_cast<IVBSAXErrorHandler *>(&vb_));
        return owner_->QueryInterface(giid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI error(ISAXLocator *, const WCHAR *, HRESULT) override { return S_OK; }
    HRESULT WINAPI fatalError(ISAXLocator *, const WCHAR *, HRESULT) override { return S_OK; }
    HRESULT WINAPI ignorableWarning(ISAXLocator *, const WCHAR *, HRESULT) override { return S_OK; }
};

class MXSchemaDeclHandlerObj final : public IMXSchemaDeclHandler {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    ~MXSchemaDeclHandlerObj() = default;
public:
    explicit MXSchemaDeclHandlerObj(IUnknown *owner) : owner_(owner, true) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IMXSchemaDeclHandler) return p2w_publish_ref(out, static_cast<IMXSchemaDeclHandler *>(this));
        return owner_->QueryInterface(giid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_tic(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_ti(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWN_; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBER_; }
    HRESULT WINAPI schemaElementDecl(IUnknown *oSchemaElement) override
    {
        if (oSchemaElement && !probe_vtable(oSchemaElement, 3)) return E_INVALIDARG_;
        return S_OK;
    }
};

/* --- MXXMLFilterObj (IMXXMLFilter) — works on both SAXXMLReader and MXXMLWriter --- */
class MXXMLFilterObj final : public IMXXMLFilter {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<std::u16string, bool> feats_;
    tt::ComBoxNode<IUnknown> *resolver_ = nullptr, *content_ = nullptr, *dtd_ = nullptr, *error_ = nullptr;
    ~MXXMLFilterObj()
    {
        tt::ComBoxNode<IUnknown> *r = resolver_, *c = content_, *d = dtd_, *e = error_;
        resolver_ = content_ = dtd_ = error_ = nullptr;
        pthread_mutex_destroy(&mu_);
        if (r) r->release();
        if (c) c->release();
        if (d) d->release();
        if (e) e->release();
    }

    HRESULT get_handler_slot(tt::ComBoxNode<IUnknown> *&slot, IUnknown **o)
    {
        tt::SelfPin<MXXMLFilterObj> self_pin(this);
        tt::ComBoxNode<IUnknown> *keep = nullptr;
        pthread_mutex_lock(&mu_); keep = slot; if (keep) keep->pin(); pthread_mutex_unlock(&mu_);
        tt::UnwindUndo keep_u(keep, release_com_box_node);
        if (keep) {
            if (!tt::com_addref_safe(keep->ptr)) { keep_u.end(); keep->release(); p2w_poke(o, (IUnknown *)nullptr); return E_FAIL_; }
            if (!p2w_poke(o, keep->ptr)) {
                tt::com_release_safe(keep->ptr);
                keep_u.end();
                keep->release();
                return E_POINTER_;
            }
        } else {
            if (!p2w_poke(o, (IUnknown *)nullptr)) return E_POINTER_;
        }
        keep_u.end();
        if (keep) keep->release();
        return S_OK;
    }

    HRESULT put_handler_slot(tt::ComBoxNode<IUnknown> *&slot, IUnknown *o)
    {
        tt::ComBoxNode<IUnknown> *next = o ? tt::ComBoxNode<IUnknown>::retain(o) : nullptr;
        if (o && !next) return E_OUTOFMEMORY_;
        tt::ComBoxNode<IUnknown> *old = nullptr;
        pthread_mutex_lock(&mu_); old = slot; slot = next; pthread_mutex_unlock(&mu_);
        if (old) old->release();
        return S_OK;
    }

    ISAXXMLReader *owner_reader()
    {
        ISAXXMLReader *r = nullptr;
        if (owner_ && owner_->QueryInterface(IID_ISAXXMLReader, (void **)&r) >= 0 && r) return r;
        return nullptr;
    }

public:
    explicit MXXMLFilterObj(IUnknown *owner) : owner_(owner, true) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IMXXMLFilter) return p2w_publish_ref(out, static_cast<IMXXMLFilter *>(this));
        return owner_->QueryInterface(giid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) {
            tt::CallRefs drop;
            if (resolver_) { drop.hold(resolver_, release_com_box_node); resolver_ = nullptr; }
            if (content_)  { drop.hold(content_, release_com_box_node);  content_ = nullptr; }
            if (dtd_)      { drop.hold(dtd_, release_com_box_node);      dtd_ = nullptr; }
            if (error_)    { drop.hold(error_, release_com_box_node);    error_ = nullptr; }
            if (IUnknown *ow = owner_.detach()) drop.hold(ow, [](void *p) { tt::com_release_safe(static_cast<IUnknown *>(p)); });
            delete this;
        }
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_tic(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_ti(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWN_; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBER_; }

    HRESULT WINAPI getFeature(BSTR strName, VARIANT_BOOL *fValue) override
    {
        if (!fValue || !tt_mem_writable(fValue, sizeof(VARIANT_BOOL))) return E_POINTER_;
        std::u16string n;
        if (!safe_read_wstr(strName, &n, false) || n.empty()) return E_INVALIDARG_;
        tt::SelfPin<MXXMLFilterObj> self_pin(this);
        if (ScopedCom<ISAXXMLReader> r(owner_reader()); r) {
            return r->getFeature(reinterpret_cast<const WCHAR *>(n.c_str()), fValue);
        }
        pthread_mutex_lock(&mu_);
        auto it = feats_.find(n);
        VARIANT_BOOL fv = (it != feats_.end() && it->second) ? VARIANT_TRUE : VARIANT_FALSE;
        pthread_mutex_unlock(&mu_);
        if (!tt_probe_poke_copy(fValue, &fv, sizeof(fv))) return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI putFeature(BSTR strName, VARIANT_BOOL fValue) override
    {
        std::u16string n;
        if (!safe_read_wstr(strName, &n, false) || n.empty()) return E_INVALIDARG_;
        tt::SelfPin<MXXMLFilterObj> self_pin(this);
        if (ScopedCom<ISAXXMLReader> r(owner_reader()); r) {
            return r->putFeature(reinterpret_cast<const WCHAR *>(n.c_str()), fValue);
        }
        pthread_mutex_lock(&mu_);
        auto it = feats_.find(n);
        if (it != feats_.end()) {
            it->second = (fValue != VARIANT_FALSE);
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(feats_)::value_type) + sizeof(void *) * 4u + 64u)) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY_;
            }
            feats_.emplace(std::move(n), fValue != VARIANT_FALSE);
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI getProperty(BSTR strName, VARIANT *varValue) override
    {
        if (!varValue || !tt_mem_writable(varValue, sizeof(VARIANT))) return E_POINTER_;
        std::u16string n;
        if (!safe_read_wstr(strName, &n, false) || n.empty()) return E_INVALIDARG_;
        tt::SelfPin<MXXMLFilterObj> self_pin(this);
        if (ScopedCom<ISAXXMLReader> r(owner_reader()); r) {
            return r->getProperty(reinterpret_cast<const WCHAR *>(n.c_str()), varValue);
        }
        VARIANT empty_v;
        tt_VariantInit(&empty_v);
        if (!tt_probe_poke_copy(varValue, &empty_v, sizeof(empty_v))) return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI putProperty(BSTR strName, VARIANT varValue) override
    {
        std::u16string n;
        if (!safe_read_wstr(strName, &n, false) || n.empty()) return E_INVALIDARG_;
        tt::SelfPin<MXXMLFilterObj> self_pin(this);
        if (ScopedCom<ISAXXMLReader> r(owner_reader()); r) {
            return r->putProperty(reinterpret_cast<const WCHAR *>(n.c_str()), varValue);
        }
        return S_OK;
    }
    HRESULT WINAPI get_entityResolver(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER_;
        tt::SelfPin<MXXMLFilterObj> self_pin(this);
        if (ScopedCom<ISAXXMLReader> r(owner_reader()); r) {
            ISAXEntityResolver *er = nullptr;
            HRESULT hr = r->getEntityResolver(&er);
            if (!p2w_poke(o, static_cast<IUnknown *>(er))) {
                if (er) tt::com_release_safe(er);
                return E_POINTER_;
            }
            return hr;
        }
        return get_handler_slot(resolver_, o);
    }
    HRESULT WINAPI putref_entityResolver(IUnknown *o) override
    {
        if (o && !probe_vtable(o, 3)) return E_INVALIDARG_;
        tt::SelfPin<MXXMLFilterObj> self_pin(this);
        if (ScopedCom<ISAXXMLReader> r(owner_reader()); r) {
            if (!o) {
                r->putEntityResolver(nullptr);
                VARIANT v; tt_VariantInit(&v);
                r->putProperty(reinterpret_cast<const WCHAR *>(u"__vb_entity_resolver"), v);
                return S_OK;
            }
            ISAXEntityResolver *ser = nullptr;
            HRESULT qhr = with_sg(IID_ISAXEntityResolver, [&](const GUID &g) { tt::AppCall app; return o->QueryInterface(g, reinterpret_cast<void **>(&ser)); });
            if (qhr >= 0 && ser) {
                ScopedCom<ISAXEntityResolver> ser_g(ser);
                if (!probe_vtable(ser, 4)) return E_INVALIDARG_;
                return r->putEntityResolver(ser);
            }
            IVBSAXEntityResolver *vber = nullptr;
            qhr = with_sg(IID_IVBSAXEntityResolver, [&](const GUID &g) { tt::AppCall app; return o->QueryInterface(g, reinterpret_cast<void **>(&vber)); });
            if (qhr >= 0 && vber) {
                ScopedCom<IVBSAXEntityResolver> vber_g(vber);
                if (!probe_vtable(vber, 8)) return E_INVALIDARG_;
                VARIANT v; tt_VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = vber;
                return r->putProperty(reinterpret_cast<const WCHAR *>(u"__vb_entity_resolver"), v);
            }
            return E_NOINTERFACE_;
        }
        return put_handler_slot(resolver_, o);
    }
    HRESULT WINAPI get_contentHandler(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER_;
        tt::SelfPin<MXXMLFilterObj> self_pin(this);
        if (ScopedCom<ISAXXMLReader> r(owner_reader()); r) {
            ISAXContentHandler *ch = nullptr;
            HRESULT hr = r->getContentHandler(&ch);
            if (!p2w_poke(o, static_cast<IUnknown *>(ch))) {
                if (ch) tt::com_release_safe(ch);
                return E_POINTER_;
            }
            return hr;
        }
        return get_handler_slot(content_, o);
    }
    HRESULT WINAPI putref_contentHandler(IUnknown *o) override
    {
        if (o && !probe_vtable(o, 3)) return E_INVALIDARG_;
        tt::SelfPin<MXXMLFilterObj> self_pin(this);
        if (ScopedCom<ISAXXMLReader> r(owner_reader()); r) {
            if (!o) {
                r->putContentHandler(nullptr);
                VARIANT v; tt_VariantInit(&v);
                r->putProperty(reinterpret_cast<const WCHAR *>(u"__vb_content_handler"), v);
                return S_OK;
            }
            ISAXContentHandler *sch = nullptr;
            HRESULT qhr = with_sg(IID_ISAXContentHandler, [&](const GUID &g) { tt::AppCall app; return o->QueryInterface(g, reinterpret_cast<void **>(&sch)); });
            if (qhr >= 0 && sch) {
                ScopedCom<ISAXContentHandler> sch_g(sch);
                if (!probe_vtable(sch, 14)) return E_INVALIDARG_;
                return r->putContentHandler(sch);
            }
            IVBSAXContentHandler *vbch = nullptr;
            qhr = with_sg(IID_IVBSAXContentHandler, [&](const GUID &g) { tt::AppCall app; return o->QueryInterface(g, reinterpret_cast<void **>(&vbch)); });
            if (qhr >= 0 && vbch) {
                ScopedCom<IVBSAXContentHandler> vbch_g(vbch);
                if (!probe_vtable(vbch, 18)) return E_INVALIDARG_;
                VARIANT v; tt_VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = vbch;
                return r->putProperty(reinterpret_cast<const WCHAR *>(u"__vb_content_handler"), v);
            }
            return E_NOINTERFACE_;
        }
        return put_handler_slot(content_, o);
    }
    HRESULT WINAPI get_dtdHandler(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER_;
        tt::SelfPin<MXXMLFilterObj> self_pin(this);
        if (ScopedCom<ISAXXMLReader> r(owner_reader()); r) {
            ISAXDTDHandler *dh = nullptr;
            HRESULT hr = r->getDTDHandler(&dh);
            if (!p2w_poke(o, static_cast<IUnknown *>(dh))) {
                if (dh) tt::com_release_safe(dh);
                return E_POINTER_;
            }
            return hr;
        }
        return get_handler_slot(dtd_, o);
    }
    HRESULT WINAPI putref_dtdHandler(IUnknown *o) override
    {
        if (o && !probe_vtable(o, 3)) return E_INVALIDARG_;
        tt::SelfPin<MXXMLFilterObj> self_pin(this);
        if (ScopedCom<ISAXXMLReader> r(owner_reader()); r) {
            if (!o) {
                r->putDTDHandler(nullptr);
                VARIANT v; tt_VariantInit(&v);
                r->putProperty(reinterpret_cast<const WCHAR *>(u"__vb_dtd_handler"), v);
                return S_OK;
            }
            ISAXDTDHandler *sdh = nullptr;
            HRESULT qhr = with_sg(IID_ISAXDTDHandler, [&](const GUID &g) { tt::AppCall app; return o->QueryInterface(g, reinterpret_cast<void **>(&sdh)); });
            if (qhr >= 0 && sdh) {
                ScopedCom<ISAXDTDHandler> sdh_g(sdh);
                if (!probe_vtable(sdh, 5)) return E_INVALIDARG_;
                return r->putDTDHandler(sdh);
            }
            IVBSAXDTDHandler *vbdh = nullptr;
            qhr = with_sg(IID_IVBSAXDTDHandler, [&](const GUID &g) { tt::AppCall app; return o->QueryInterface(g, reinterpret_cast<void **>(&vbdh)); });
            if (qhr >= 0 && vbdh) {
                ScopedCom<IVBSAXDTDHandler> vbdh_g(vbdh);
                if (!probe_vtable(vbdh, 9)) return E_INVALIDARG_;
                VARIANT v; tt_VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = vbdh;
                return r->putProperty(reinterpret_cast<const WCHAR *>(u"__vb_dtd_handler"), v);
            }
            return E_NOINTERFACE_;
        }
        return put_handler_slot(dtd_, o);
    }
    HRESULT WINAPI get_errorHandler(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER_;
        tt::SelfPin<MXXMLFilterObj> self_pin(this);
        if (ScopedCom<ISAXXMLReader> r(owner_reader()); r) {
            ISAXErrorHandler *eh = nullptr;
            HRESULT hr = r->getErrorHandler(&eh);
            if (!p2w_poke(o, static_cast<IUnknown *>(eh))) {
                if (eh) tt::com_release_safe(eh);
                return E_POINTER_;
            }
            return hr;
        }
        return get_handler_slot(error_, o);
    }
    HRESULT WINAPI putref_errorHandler(IUnknown *o) override
    {
        if (o && !probe_vtable(o, 3)) return E_INVALIDARG_;
        tt::SelfPin<MXXMLFilterObj> self_pin(this);
        if (ScopedCom<ISAXXMLReader> r(owner_reader()); r) {
            if (!o) {
                r->putErrorHandler(nullptr);
                VARIANT v; tt_VariantInit(&v);
                r->putProperty(reinterpret_cast<const WCHAR *>(u"__vb_error_handler"), v);
                return S_OK;
            }
            ISAXErrorHandler *seh = nullptr;
            HRESULT qhr = with_sg(IID_ISAXErrorHandler, [&](const GUID &g) { tt::AppCall app; return o->QueryInterface(g, reinterpret_cast<void **>(&seh)); });
            if (qhr >= 0 && seh) {
                ScopedCom<ISAXErrorHandler> seh_g(seh);
                if (!probe_vtable(seh, 6)) return E_INVALIDARG_;
                return r->putErrorHandler(seh);
            }
            IVBSAXErrorHandler *vbeh = nullptr;
            qhr = with_sg(IID_IVBSAXErrorHandler, [&](const GUID &g) { tt::AppCall app; return o->QueryInterface(g, reinterpret_cast<void **>(&vbeh)); });
            if (qhr >= 0 && vbeh) {
                ScopedCom<IVBSAXErrorHandler> vbeh_g(vbeh);
                if (!probe_vtable(vbeh, 10)) return E_INVALIDARG_;
                VARIANT v; tt_VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = vbeh;
                return r->putProperty(reinterpret_cast<const WCHAR *>(u"__vb_error_handler"), v);
            }
            return E_NOINTERFACE_;
        }
        return put_handler_slot(error_, o);
    }
};

/* --- SAXXMLReader secondary interfaces: IVBSAXXMLReader, ISAXXMLFilter, IVBSAXXMLFilter --- */
static HRESULT prop_put_unk(ISAXXMLReader *sax, const char16_t *name, IUnknown *u)
{
    VARIANT v;
    tt_VariantInit(&v);
    if (u) { v.vt = VT_UNKNOWN; v.punkVal = u; }
    else { v.vt = VT_EMPTY; }
    return sax->putProperty(reinterpret_cast<const WCHAR *>(name), v);
}

template <class T>
static HRESULT prop_get_iface(ISAXXMLReader *sax, const char16_t *name, T **out)
{
    if (!zero_out(out)) return E_POINTER_;
    VARIANT v;
    tt_VariantInit(&v);
    if (sax->getProperty(reinterpret_cast<const WCHAR *>(name), &v) >= 0 &&
        (v.vt == VT_UNKNOWN || v.vt == VT_DISPATCH) && v.punkVal) {
        if (!p2w_poke(out, reinterpret_cast<T *>(v.punkVal))) {
            tt::com_release_safe(v.punkVal);
            return E_POINTER_;
        }
    }
    return S_OK;
}

struct SaxDispMember {
    MEMBERID id;
    const char16_t *name;
    int invkind;
    SHORT cParams;
    SHORT cParamsOpt;
    VARTYPE ret_vt;
};
static constexpr SaxDispMember kVbSaxReaderMembers[] = {
    { 0x502, u"getFeature",     1 /* INVOKE_FUNC */,           1, 0, VT_BOOL     },
    { 0x503, u"putFeature",     1 /* INVOKE_FUNC */,           2, 0, VT_EMPTY    },
    { 0x504, u"getProperty",    1 /* INVOKE_FUNC */,           1, 0, VT_VARIANT  },
    { 0x505, u"putProperty",    1 /* INVOKE_FUNC */,           2, 0, VT_EMPTY    },
    { 0x506, u"entityResolver", 2 /* INVOKE_PROPERTYGET */,    0, 0, VT_DISPATCH },
    { 0x506, u"entityResolver", 8 /* INVOKE_PROPERTYPUTREF */, 1, 0, VT_EMPTY    },
    { 0x507, u"contentHandler", 2 /* INVOKE_PROPERTYGET */,    0, 0, VT_DISPATCH },
    { 0x507, u"contentHandler", 8 /* INVOKE_PROPERTYPUTREF */, 1, 0, VT_EMPTY    },
    { 0x508, u"dtdHandler",     2 /* INVOKE_PROPERTYGET */,    0, 0, VT_DISPATCH },
    { 0x508, u"dtdHandler",     8 /* INVOKE_PROPERTYPUTREF */, 1, 0, VT_EMPTY    },
    { 0x509, u"errorHandler",   2 /* INVOKE_PROPERTYGET */,    0, 0, VT_DISPATCH },
    { 0x509, u"errorHandler",   8 /* INVOKE_PROPERTYPUTREF */, 1, 0, VT_EMPTY    },
    { 0x50A, u"baseURL",        2 /* INVOKE_PROPERTYGET */,    0, 0, VT_BSTR     },
    { 0x50A, u"baseURL",        4 /* INVOKE_PROPERTYPUT */,    1, 0, VT_EMPTY    },
    { 0x50B, u"secureBaseURL",  2 /* INVOKE_PROPERTYGET */,    0, 0, VT_BSTR     },
    { 0x50B, u"secureBaseURL",  4 /* INVOKE_PROPERTYPUT */,    1, 0, VT_EMPTY    },
    { 0x50C, u"parse",          1 /* INVOKE_FUNC */,           1, 1, VT_EMPTY    },
    { 0x50D, u"parseURL",       1 /* INVOKE_FUNC */,           1, 0, VT_EMPTY    },
};
static constexpr UINT kVbSaxReaderMemberCount = (UINT)(sizeof(kVbSaxReaderMembers) / sizeof(kVbSaxReaderMembers[0]));
static constexpr HRESULT TYPE_E_ELEMENTNOTFOUND_ = (HRESULT)0x8002802B;
static constexpr HRESULT TYPE_E_BADMODULEKIND_   = (HRESULT)0x800288BD;

static bool sax_ieq_u16(const char16_t *a, const char16_t *b)
{
    while (*a && *b) {
        char16_t ca = (*a >= u'A' && *a <= u'Z') ? (char16_t)(*a + (u'a' - u'A')) : *a;
        char16_t cb = (*b >= u'A' && *b <= u'Z') ? (char16_t)(*b + (u'a' - u'A')) : *b;
        if (ca != cb) return false;
        ++a; ++b;
    }
    return *a == 0 && *b == 0;
}

class SimpleSaxTypeInfo;

class SimpleSaxTypeComp final : public ::ITypeComp {
    LONG refs_ = 1;
    SimpleSaxTypeInfo *ti_;
    ~SimpleSaxTypeComp();
public:
    explicit SimpleSaxTypeComp(SimpleSaxTypeInfo *ti);
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        static const GUID kIID_ITypeComp = { 0x00020403, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown || giid == kIID_ITypeComp) return p2w_publish_ref(out, static_cast<::ITypeComp *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI Bind(WCHAR *szName, ULONG lHashVal, WORD wFlags, ::ITypeInfo **ppTInfo, int *pDescKind, BINDPTR *pBindPtr) override;
    HRESULT WINAPI BindType(WCHAR *szName, ULONG lHashVal, ::ITypeInfo **ppTInfo, ::ITypeComp **ppTComp) override;
};

class SimpleSaxTypeLib final : public ::ITypeLib {
    LONG refs_ = 1;
    GUID iid_;
    ~SimpleSaxTypeLib() = default;
public:
    explicit SimpleSaxTypeLib(const GUID &iid) : iid_(iid) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        static const GUID kIID_ITypeLib = { 0x00020402, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown || giid == kIID_ITypeLib) return p2w_publish_ref(out, static_cast<::ITypeLib *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    UINT WINAPI GetTypeInfoCount() override { return 1; }
    HRESULT WINAPI GetTypeInfo(UINT idx, ::ITypeInfo **ppTInfo) override;
    HRESULT WINAPI GetTypeInfoType(UINT idx, int *pTKind) override
    {
        if (!p2w_poke(pTKind, (int)0)) return E_POINTER_;
        if (idx != 0) return TYPE_E_ELEMENTNOTFOUND_;
        if (!p2w_poke(pTKind, 4 /* TKIND_DISPATCH */)) return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfoOfGuid(const GUID &guid, ::ITypeInfo **ppTInfo) override
    {
        if (!p2w_poke(ppTInfo, (::ITypeInfo *)nullptr)) return E_POINTER_;
        GUID g{};
        if (!tt_probe_guid_ref(guid, &g)) return E_POINTER_;
        if (g != iid_) return TYPE_E_ELEMENTNOTFOUND_;
        return GetTypeInfo(0, ppTInfo);
    }
    HRESULT WINAPI GetLibAttr(TLIBATTR **ppTLibAttr) override
    {
        static const GUID kLIBID_MSXML2 = { 0xF5078F18, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };
        if (!p2w_poke(ppTLibAttr, (TLIBATTR *)nullptr)) return E_POINTER_;
        auto *la = (TLIBATTR *)tt_heap_alloc(sizeof(TLIBATTR), true);
        if (!la) return E_OUTOFMEMORY_;
        la->guid = kLIBID_MSXML2;
        la->syskind = TT_64 ? 3 /* SYS_WIN64 */ : 1 /* SYS_WIN32 */;
        la->wMajorVerNum = 6;
        la->wMinorVerNum = 0;
        if (!p2w_poke(ppTLibAttr, la)) { tt_heap_free(la); return E_POINTER_; }
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(::ITypeComp **ppTComp) override;
    HRESULT WINAPI GetDocumentation(INT index, BSTR *pBstrName, BSTR *pBstrDoc, DWORD *pdwHelp, BSTR *pBstrHelp) override
    {
        if (pBstrName && !tt_mem_writable(pBstrName, sizeof(BSTR))) return E_POINTER_;
        if (pBstrDoc && !tt_mem_writable(pBstrDoc, sizeof(BSTR))) return E_POINTER_;
        if (pdwHelp && !tt_mem_writable(pdwHelp, sizeof(DWORD))) return E_POINTER_;
        if (pBstrHelp && !tt_mem_writable(pBstrHelp, sizeof(BSTR))) return E_POINTER_;
        if (pBstrName && !p2w_poke(pBstrName, (BSTR)nullptr)) return E_POINTER_;
        if (pBstrDoc && !p2w_poke(pBstrDoc, (BSTR)nullptr)) return E_POINTER_;
        if (pdwHelp && !p2w_poke(pdwHelp, (DWORD)0)) return E_POINTER_;
        if (pBstrHelp && !p2w_poke(pBstrHelp, (BSTR)nullptr)) return E_POINTER_;
        if (index != -1 && index != 0) return TYPE_E_ELEMENTNOTFOUND_;
        if (pBstrName) {
            BSTR b = tt_SysAllocString(reinterpret_cast<const WCHAR *>(index == -1 ? u"MSXML2" : u"IVBSAXXMLReader"));
            if (!b) return E_OUTOFMEMORY_;
            if (!p2w_poke(pBstrName, b)) { tt_SysFreeString(b); return E_POINTER_; }
        }
        return S_OK;
    }
    HRESULT WINAPI IsName(WCHAR *szNameBuf, ULONG, BOOL *pfName) override
    {
        if (!p2w_poke(pfName, (BOOL)FALSE)) return E_POINTER_;
        std::u16string nm;
        if (!safe_read_wstr(szNameBuf, &nm, false) || nm.empty()) return E_INVALIDARG_;
        if (sax_ieq_u16(nm.c_str(), u"IVBSAXXMLReader") || sax_ieq_u16(nm.c_str(), u"MSXML2")) {
            return p2w_poke(pfName, (BOOL)TRUE) ? S_OK : E_POINTER_;
        }
        for (UINT i = 0; i < kVbSaxReaderMemberCount; i++) {
            if (sax_ieq_u16(nm.c_str(), kVbSaxReaderMembers[i].name))
                return p2w_poke(pfName, (BOOL)TRUE) ? S_OK : E_POINTER_;
        }
        return S_OK;
    }
    HRESULT WINAPI FindName(WCHAR *szNameBuf, ULONG, ::ITypeInfo **ppTInfo, MEMBERID *rgMemId, USHORT *pcFound) override
    {
        USHORT cap = 0;
        if (!p2w_peek(&cap, pcFound) || !tt_mem_writable(pcFound, sizeof(USHORT))) return E_POINTER_;
        if (cap && (!ppTInfo || !tt_mem_writable(ppTInfo, sizeof(void *)) || !rgMemId || !tt_mem_writable(rgMemId, sizeof(MEMBERID))))
            return E_POINTER_;
        if (!p2w_poke(pcFound, (USHORT)0)) return E_POINTER_;
        std::u16string nm;
        if (!safe_read_wstr(szNameBuf, &nm, false) || nm.empty()) return E_INVALIDARG_;
        if (!cap) return S_OK;
        MEMBERID found = -1;
        bool matched = false;
        if (sax_ieq_u16(nm.c_str(), u"IVBSAXXMLReader")) { found = -1; matched = true; }
        else {
            for (UINT i = 0; i < kVbSaxReaderMemberCount; i++) {
                if (sax_ieq_u16(nm.c_str(), kVbSaxReaderMembers[i].name)) { found = kVbSaxReaderMembers[i].id; matched = true; break; }
            }
        }
        if (!matched) return S_OK;
        ::ITypeInfo *ti = nullptr;
        HRESULT hr = GetTypeInfo(0, &ti);
        if (hr < 0) return hr;
        if (!p2w_poke(&ppTInfo[0], ti)) { ti->Release(); return E_POINTER_; }
        if (!p2w_poke(&rgMemId[0], found) || !p2w_poke(pcFound, (USHORT)1)) {
            p2w_poke(&ppTInfo[0], (::ITypeInfo *)nullptr);
            ti->Release();
            return E_POINTER_;
        }
        return S_OK;
    }
    void WINAPI ReleaseTLibAttr(TLIBATTR *p) override { if (p) tt_heap_free(p); }
};

class SimpleSaxTypeInfo final : public ::ITypeInfo {
    LONG refs_ = 1;
    GUID iid_;
public:
    ~SimpleSaxTypeInfo() = default;
    explicit SimpleSaxTypeInfo(const GUID &iid) : iid_(iid) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        static const GUID kIID_ITypeInfo = { 0x00020401, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown || giid == kIID_ITypeInfo) return p2w_publish_ref(out, static_cast<::ITypeInfo *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeAttr(TYPEATTR **pp) override
    {
        if (!p2w_poke(pp, (TYPEATTR *)nullptr)) return E_POINTER_;
        auto *ta = (TYPEATTR *)tt_heap_alloc(sizeof(TYPEATTR), true);
        if (!ta) return E_OUTOFMEMORY_;
        ta->guid = iid_;
        ta->typekind = 4; /* TKIND_DISPATCH */
        ta->cFuncs = (WORD)kVbSaxReaderMemberCount;
        ta->cVars = 0;
        ta->cImplTypes = 0;
        ta->cbSizeVft = (WORD)(sizeof(void *) * (7 + kVbSaxReaderMemberCount));
        ta->cbAlignment = (WORD)sizeof(void *);
        ta->wTypeFlags = 0x1040u; /* TYPEFLAG_FDUAL | TYPEFLAG_FDISPATCHABLE */
        ta->memidConstructor = -1;
        ta->memidDestructor = -1;
        if (!p2w_poke(pp, ta)) { tt_heap_free(ta); return E_POINTER_; }
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **p) override
    {
        if (!p2w_poke(p, (ITypeComp *)nullptr)) return E_POINTER_;
        auto *tc = new (std::nothrow) SimpleSaxTypeComp(this);
        if (!tc) return E_OUTOFMEMORY_;
        if (!p2w_poke(p, static_cast<ITypeComp *>(tc))) { tc->Release(); return E_POINTER_; }
        return S_OK;
    }
    HRESULT WINAPI GetFuncDesc(UINT index, FUNCDESC **p) override
    {
        if (!p2w_poke(p, (FUNCDESC *)nullptr)) return E_POINTER_;
        if (index >= kVbSaxReaderMemberCount) return TYPE_E_ELEMENTNOTFOUND_;
        const SaxDispMember &m = kVbSaxReaderMembers[index];
        size_t off = (sizeof(FUNCDESC) + 15u) & ~(size_t)15u;
        size_t total = off + (m.cParams > 0 ? sizeof(ELEMDESC) * (size_t)m.cParams : 0u);
        auto *raw = (uint8_t *)tt_heap_alloc(total, true);
        if (!raw) return E_OUTOFMEMORY_;
        auto *fd = (FUNCDESC *)raw;
        fd->memid = m.id;
        fd->funckind = 1 /* FUNC_PUREVIRTUAL */;
        fd->invkind = m.invkind;
        fd->callconv = 4 /* CC_STDCALL */;
        fd->cParams = m.cParams;
        fd->cParamsOpt = m.cParamsOpt;
        fd->oVft = (SHORT)(sizeof(void *) * (7 + index));
        fd->elemdescFunc.tdesc.vt = m.ret_vt;
        if (m.cParams > 0) {
            fd->lprgelemdescParam = (ELEMDESC *)(raw + off);
            for (SHORT i = 0; i < m.cParams; i++) {
                fd->lprgelemdescParam[i].tdesc.vt = VT_VARIANT;
                fd->lprgelemdescParam[i].paramdesc.wParamFlags = 1 /* PARAMFLAG_FIN */;
            }
        }
        if (!p2w_poke(p, fd)) { tt_heap_free(fd); return E_POINTER_; }
        return S_OK;
    }
    HRESULT WINAPI GetVarDesc(UINT, VARDESC **p) override
    {
        if (!p2w_poke(p, (VARDESC *)nullptr)) return E_POINTER_;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetNames(MEMBERID memid, BSTR *rgBstrNames, UINT cMaxNames, UINT *pcNames) override
    {
        if (!pcNames || !tt_mem_writable(pcNames, sizeof(UINT))) return E_POINTER_;
        if (cMaxNames && (!rgBstrNames || !tt_probe_write_array(rgBstrNames, cMaxNames, sizeof(BSTR)))) return E_POINTER_;
        if (!p2w_poke(pcNames, (UINT)0)) return E_POINTER_;
        for (UINT i = 0; i < kVbSaxReaderMemberCount; i++) {
            if (kVbSaxReaderMembers[i].id == memid) {
                if (cMaxNames > 0) {
                    BSTR b = tt_SysAllocString(reinterpret_cast<const WCHAR *>(kVbSaxReaderMembers[i].name));
                    if (!b) return E_OUTOFMEMORY_;
                    if (!p2w_poke(&rgBstrNames[0], b)) { tt_SysFreeString(b); return E_POINTER_; }
                    if (!p2w_poke(pcNames, (UINT)1)) { p2w_poke(&rgBstrNames[0], (BSTR)nullptr); tt_SysFreeString(b); return E_POINTER_; }
                }
                return S_OK;
            }
        }
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, HREFTYPE *pRef) override
    {
        if (!p2w_poke(pRef, (HREFTYPE)0)) return E_POINTER_;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetImplTypeFlags(UINT, INT *pFlags) override
    {
        if (!p2w_poke(pFlags, (INT)0)) return E_POINTER_;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetIDsOfNames(WCHAR **rgszNames, UINT cNames, MEMBERID *pMemId) override
    {
        if (cNames == 0) return S_OK;
        size_t nb = 0, ib = 0;
        if (!tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &nb) ||
            !tt::checked_mul((size_t)cNames, sizeof(MEMBERID), &ib))
            return E_INVALIDARG_;
        if (!rgszNames || !tt_mem_readable(rgszNames, nb) || !pMemId || !tt_mem_writable(pMemId, ib)) return E_POINTER_;
        for (UINT i = 0; i < cNames; i++) if (!p2w_poke(&pMemId[i], (MEMBERID)-1)) return E_POINTER_;
        WCHAR *n0 = nullptr;
        if (!p2w_peek(&n0, &rgszNames[0])) return E_POINTER_;
        std::u16string nm;
        if (!safe_read_wstr(n0, &nm, false) || nm.empty()) return DISP_E_UNKNOWN_;
        for (UINT i = 0; i < kVbSaxReaderMemberCount; i++) {
            if (sax_ieq_u16(nm.c_str(), kVbSaxReaderMembers[i].name)) {
                if (!p2w_poke(&pMemId[0], kVbSaxReaderMembers[i].id)) return E_POINTER_;
                return cNames == 1 ? S_OK : DISP_E_UNKNOWN_;
            }
        }
        return DISP_E_UNKNOWN_;
    }
    HRESULT WINAPI Invoke(void *pvInstance, MEMBERID memid, WORD wFlags, DISPPARAMS *pDispParams, VARIANT *pVarResult, EXCEPINFO *pExcepInfo, UINT *puArgErr) override
    {
        if (!pvInstance || !probe_vtable(pvInstance, 7)) return E_INVALIDARG_;
        auto *disp = static_cast<IDispatch *>(pvInstance);
        static const GUID kNullGuid = {};
        return with_sg(kNullGuid, [&](const GUID &g) { tt::AppCall app; return disp->Invoke(memid, g, 0, wFlags, pDispParams, pVarResult, pExcepInfo, puArgErr); });
    }
    HRESULT WINAPI GetDocumentation(MEMBERID memid, BSTR *pBstrName, BSTR *pBstrDoc, DWORD *pdwHelp, BSTR *pBstrHelp) override
    {
        if (pBstrName && !tt_mem_writable(pBstrName, sizeof(BSTR))) return E_POINTER_;
        if (pBstrDoc && !tt_mem_writable(pBstrDoc, sizeof(BSTR))) return E_POINTER_;
        if (pdwHelp && !tt_mem_writable(pdwHelp, sizeof(DWORD))) return E_POINTER_;
        if (pBstrHelp && !tt_mem_writable(pBstrHelp, sizeof(BSTR))) return E_POINTER_;
        if (pBstrName && !p2w_poke(pBstrName, (BSTR)nullptr)) return E_POINTER_;
        if (pBstrDoc && !p2w_poke(pBstrDoc, (BSTR)nullptr)) return E_POINTER_;
        if (pdwHelp && !p2w_poke(pdwHelp, (DWORD)0)) return E_POINTER_;
        if (pBstrHelp && !p2w_poke(pBstrHelp, (BSTR)nullptr)) return E_POINTER_;
        const char16_t *found = nullptr;
        if (memid == -1) found = u"IVBSAXXMLReader";
        else {
            for (UINT i = 0; i < kVbSaxReaderMemberCount; i++) {
                if (kVbSaxReaderMembers[i].id == memid) { found = kVbSaxReaderMembers[i].name; break; }
            }
        }
        if (!found) return TYPE_E_ELEMENTNOTFOUND_;
        if (pBstrName) {
            BSTR b = tt_SysAllocString(reinterpret_cast<const WCHAR *>(found));
            if (!b) return E_OUTOFMEMORY_;
            if (!p2w_poke(pBstrName, b)) { tt_SysFreeString(b); return E_POINTER_; }
        }
        return S_OK;
    }
    HRESULT WINAPI GetDllEntry(MEMBERID, int, BSTR *pDll, BSTR *pName, WORD *pOrd) override
    {
        if (pDll && !tt_mem_writable(pDll, sizeof(BSTR))) return E_POINTER_;
        if (pName && !tt_mem_writable(pName, sizeof(BSTR))) return E_POINTER_;
        if (pOrd && !tt_mem_writable(pOrd, sizeof(WORD))) return E_POINTER_;
        if (pDll && !p2w_poke(pDll, (BSTR)nullptr)) return E_POINTER_;
        if (pName && !p2w_poke(pName, (BSTR)nullptr)) return E_POINTER_;
        if (pOrd && !p2w_poke(pOrd, (WORD)0)) return E_POINTER_;
        return TYPE_E_BADMODULEKIND_;
    }
    HRESULT WINAPI GetRefTypeInfo(HREFTYPE, ::ITypeInfo **p) override
    {
        if (!p2w_poke(p, (::ITypeInfo *)nullptr)) return E_POINTER_;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **p) override
    {
        if (!p2w_poke(p, (void *)nullptr)) return E_POINTER_;
        return TYPE_E_BADMODULEKIND_;
    }
    HRESULT WINAPI CreateInstance(IUnknown *, const GUID &, void **p) override
    {
        if (!p2w_poke(p, (void *)nullptr)) return E_POINTER_;
        return TYPE_E_BADMODULEKIND_;
    }
    HRESULT WINAPI GetMops(MEMBERID memid, BSTR *p) override
    {
        if (!p2w_poke(p, (BSTR)nullptr)) return E_POINTER_;
        if (memid != -1) {
            bool found = false;
            for (UINT i = 0; i < kVbSaxReaderMemberCount; i++) {
                if (kVbSaxReaderMembers[i].id == memid) { found = true; break; }
            }
            if (!found) return TYPE_E_ELEMENTNOTFOUND_;
        }
        return S_OK;
    }
    HRESULT WINAPI GetContainingTypeLib(ITypeLib **p, UINT *i) override
    {
        if (i && !tt_mem_writable(i, sizeof(UINT))) return E_POINTER_;
        if (!zero_out(p)) return E_POINTER_;
        if (i && !p2w_poke(i, (UINT)0)) return E_POINTER_;
        auto *tl = new (std::nothrow) SimpleSaxTypeLib(iid_);
        if (!tl) return E_OUTOFMEMORY_;
        if (!p2w_poke(p, static_cast<ITypeLib *>(tl))) { tl->Release(); return E_POINTER_; }
        return S_OK;
    }
    void WINAPI ReleaseTypeAttr(TYPEATTR *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseFuncDesc(FUNCDESC *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseVarDesc(VARDESC *p) override { if (p) tt_heap_free(p); }
};

SimpleSaxTypeComp::SimpleSaxTypeComp(SimpleSaxTypeInfo *ti) : ti_(ti) { if (ti_) ti_->AddRef(); }
SimpleSaxTypeComp::~SimpleSaxTypeComp() { if (ti_) ti_->Release(); }
HRESULT WINAPI SimpleSaxTypeComp::Bind(WCHAR *szName, ULONG, WORD wFlags, ::ITypeInfo **ppTInfo, int *pDescKind, BINDPTR *pBindPtr)
{
    if (!ppTInfo || !tt_mem_writable(ppTInfo, sizeof(void *)) ||
        !pDescKind || !tt_mem_writable(pDescKind, sizeof(int)) ||
        !pBindPtr || !tt_mem_writable(pBindPtr, sizeof(BINDPTR)))
        return E_POINTER_;
    BINDPTR zbp{};
    if (!p2w_poke(ppTInfo, (::ITypeInfo *)nullptr) ||
        !p2w_poke(pDescKind, 0 /* DESCKIND_NONE */) ||
        !p2w_poke(pBindPtr, zbp))
        return E_POINTER_;
    std::u16string nm;
    if (!safe_read_wstr(szName, &nm, false) || nm.empty()) return E_INVALIDARG_;
    for (UINT i = 0; i < kVbSaxReaderMemberCount; i++) {
        if (sax_ieq_u16(nm.c_str(), kVbSaxReaderMembers[i].name) &&
            (!wFlags || (wFlags & kVbSaxReaderMembers[i].invkind))) {
            FUNCDESC *fd = nullptr;
            HRESULT hr = ti_->GetFuncDesc(i, &fd);
            if (hr < 0) return hr;
            BINDPTR bp{};
            bp.lpfuncdesc = fd;
            ti_->AddRef();
            if (!p2w_poke(ppTInfo, static_cast<::ITypeInfo *>(ti_)) ||
                !p2w_poke(pDescKind, 1 /* DESCKIND_FUNCDESC */) ||
                !p2w_poke(pBindPtr, bp)) {
                p2w_poke(ppTInfo, (::ITypeInfo *)nullptr);
                p2w_poke(pDescKind, 0);
                p2w_poke(pBindPtr, zbp);
                ti_->ReleaseFuncDesc(fd);
                ti_->Release();
                return E_POINTER_;
            }
            return S_OK;
        }
    }
    return S_OK;
}
HRESULT WINAPI SimpleSaxTypeComp::BindType(WCHAR *szName, ULONG, ::ITypeInfo **ppTInfo, ::ITypeComp **ppTComp)
{
    if (!ppTInfo || !tt_mem_writable(ppTInfo, sizeof(void *)) ||
        !ppTComp || !tt_mem_writable(ppTComp, sizeof(void *)))
        return E_POINTER_;
    if (!p2w_poke(ppTInfo, (::ITypeInfo *)nullptr) || !p2w_poke(ppTComp, (::ITypeComp *)nullptr))
        return E_POINTER_;
    std::u16string nm;
    if (!safe_read_wstr(szName, &nm, false) || nm.empty()) return E_INVALIDARG_;
    if (sax_ieq_u16(nm.c_str(), u"IVBSAXXMLReader")) {
        ti_->AddRef();
        AddRef();
        if (!p2w_poke(ppTInfo, static_cast<::ITypeInfo *>(ti_)) ||
            !p2w_poke(ppTComp, static_cast<::ITypeComp *>(this))) {
            p2w_poke(ppTInfo, (::ITypeInfo *)nullptr);
            p2w_poke(ppTComp, (::ITypeComp *)nullptr);
            ti_->Release();
            Release();
            return E_POINTER_;
        }
    }
    return S_OK;
}
HRESULT WINAPI SimpleSaxTypeLib::GetTypeInfo(UINT idx, ::ITypeInfo **ppTInfo)
{
    if (!p2w_poke(ppTInfo, (::ITypeInfo *)nullptr)) return E_POINTER_;
    if (idx != 0) return TYPE_E_ELEMENTNOTFOUND_;
    auto *ti = new (std::nothrow) SimpleSaxTypeInfo(iid_);
    if (!ti) return E_OUTOFMEMORY_;
    if (!p2w_poke(ppTInfo, static_cast<::ITypeInfo *>(ti))) { ti->Release(); return E_POINTER_; }
    return S_OK;
}
HRESULT WINAPI SimpleSaxTypeLib::GetTypeComp(::ITypeComp **ppTComp)
{
    if (!p2w_poke(ppTComp, (::ITypeComp *)nullptr)) return E_POINTER_;
    auto *ti = new (std::nothrow) SimpleSaxTypeInfo(iid_);
    if (!ti) return E_OUTOFMEMORY_;
    HRESULT hr = ti->GetTypeComp(ppTComp);
    ti->Release();
    return hr;
}

class VBSAXXMLReaderObj final : public IVBSAXXMLReader {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    ComRef<ISAXXMLReader> sax_;
    ~VBSAXXMLReaderObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<VBSAXXMLReaderObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->sax_ || self->owner_) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (auto *s = self->sax_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(s); }
            if (auto *o = self->owner_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(o); }
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(VBSAXXMLReaderObj *self) { destroy(self); }

public:
    VBSAXXMLReaderObj(IUnknown *owner, ISAXXMLReader *sax)
        : owner_(owner, true), sax_(sax, true) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IVBSAXXMLReader) return p2w_publish_ref(out, static_cast<IVBSAXXMLReader *>(this));
        return owner_->QueryInterface(giid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) destroy_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        return p2w_poke(n, (UINT)1) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI GetTypeInfo(UINT idx, LCID, ITypeInfo **ti) override
    {
        if (!zero_out(ti)) return E_POINTER_;
        if (idx != 0) return (HRESULT)0x8002000B /* DISP_E_BADINDEX */;
        return p2w_publish(ti, new (std::nothrow) SimpleSaxTypeInfo(IID_IVBSAXXMLReader));
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &riid, WCHAR **rgszNames, UINT cNames, LCID, DISPID *rgDispId) override
    {
        GUID g{};
        static const GUID kNullGuid = {};
        if (!tt_probe_guid_ref(riid, &g)) return E_POINTER_;
        if (g != kNullGuid) return (HRESULT)0x80020001 /* DISP_E_UNKNOWNINTERFACE */;
        SimpleSaxTypeInfo ti(IID_IVBSAXXMLReader);
        return ti.GetIDsOfNames(rgszNames, cNames, rgDispId);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) {
            VARIANT z;
            tt_VariantInit(&z);
            if (!tt_probe_poke_copy(res, &z, sizeof(z))) return E_POINTER_;
        }
        tt::SelfPin<VBSAXXMLReaderObj> self_pin(this);
        bool is_put = (flags & (4u /* DISPATCH_PROPERTYPUT */ | 8u /* DISPATCH_PROPERTYPUTREF */)) != 0;
        bool is_get = (flags & 2u /* DISPATCH_PROPERTYGET */) != 0;
        auto get_arg_unk = [&](IUnknown **out_u) -> HRESULT {
            *out_u = nullptr;
            DISPPARAMS dsnap{};
            if (!dp || !tt_probe_peek_copy(&dsnap, dp, sizeof(dsnap)) || dsnap.cArgs < 1 || !dsnap.rgvarg)
                return (HRESULT)0x8002000E /* DISP_E_BADPARAMCOUNT */;
            VARIANT a{};
            if (!tt_probe_peek_copy(&a, dsnap.rgvarg, sizeof(a)))
                return (HRESULT)0x8002000E /* DISP_E_BADPARAMCOUNT */;
            if (a.vt == (VT_VARIANT | VT_BYREF)) {
                if (!a.pvarVal || !tt_probe_peek_copy(&a, a.pvarVal, sizeof(a))) return E_INVALIDARG_;
                if (a.vt == (VT_VARIANT | VT_BYREF)) return E_INVALIDARG_;
            }
            if (a.vt == VT_EMPTY || a.vt == VT_NULL) return S_OK;
            if (a.vt == VT_DISPATCH) { *out_u = a.pdispVal; return S_OK; }
            if (a.vt == VT_UNKNOWN) { *out_u = a.punkVal; return S_OK; }
            if (a.vt == (VT_BYREF | VT_DISPATCH) || a.vt == (VT_BYREF | VT_UNKNOWN)) {
                if (!a.byref || !tt_probe_peek_copy(out_u, a.byref, sizeof(IUnknown *))) return E_INVALIDARG_;
                return S_OK;
            }
            return (HRESULT)0x80020005 /* DISP_E_TYPEMISMATCH */;
        };
        auto finish_get = [&](IDispatch *h, HRESULT hr) -> HRESULT {
            if (hr >= 0) {
                if (res) {
                    VARIANT outv;
                    tt_VariantInit(&outv);
                    outv.vt = VT_DISPATCH;
                    outv.pdispVal = h;
                    if (!tt_probe_poke_copy(res, &outv, sizeof(outv))) {
                        if (h) tt::com_release_safe(h);
                        return E_POINTER_;
                    }
                } else if (h) tt::com_release_safe(h);
            }
            return hr;
        };
        if (id == 0x507 /* DISPID_SAX_XMLREADER_CONTENTHANDLER */) {
            if (is_put) { IUnknown *u = nullptr; HRESULT hr = get_arg_unk(&u); return hr < 0 ? hr : putref_contentHandler(reinterpret_cast<IVBSAXContentHandler *>(u)); }
            if (is_get) { IVBSAXContentHandler *h = nullptr; HRESULT hr = get_contentHandler(&h); return finish_get(h, hr); }
        } else if (id == 0x506 /* DISPID_SAX_XMLREADER_ENTITYRESOLVER */) {
            if (is_put) { IUnknown *u = nullptr; HRESULT hr = get_arg_unk(&u); return hr < 0 ? hr : putref_entityResolver(reinterpret_cast<IVBSAXEntityResolver *>(u)); }
            if (is_get) { IVBSAXEntityResolver *h = nullptr; HRESULT hr = get_entityResolver(&h); return finish_get(h, hr); }
        } else if (id == 0x508 /* DISPID_SAX_XMLREADER_DTDHANDLER */) {
            if (is_put) { IUnknown *u = nullptr; HRESULT hr = get_arg_unk(&u); return hr < 0 ? hr : putref_dtdHandler(reinterpret_cast<IVBSAXDTDHandler *>(u)); }
            if (is_get) { IVBSAXDTDHandler *h = nullptr; HRESULT hr = get_dtdHandler(&h); return finish_get(h, hr); }
        } else if (id == 0x509 /* DISPID_SAX_XMLREADER_ERRORHANDLER */) {
            if (is_put) { IUnknown *u = nullptr; HRESULT hr = get_arg_unk(&u); return hr < 0 ? hr : putref_errorHandler(reinterpret_cast<IVBSAXErrorHandler *>(u)); }
            if (is_get) { IVBSAXErrorHandler *h = nullptr; HRESULT hr = get_errorHandler(&h); return finish_get(h, hr); }
        }
        return DISP_E_MEMBER_;
    }

    HRESULT WINAPI getFeature(BSTR pFeature, VARIANT_BOOL *pValue) override
    {
        std::u16string f;
        if (!safe_read_wstr(pFeature, &f, false) || f.empty()) return E_INVALIDARG_;
        return sax_->getFeature(reinterpret_cast<const WCHAR *>(f.c_str()), pValue);
    }
    HRESULT WINAPI putFeature(BSTR pFeature, VARIANT_BOOL vfValue) override
    {
        std::u16string f;
        if (!safe_read_wstr(pFeature, &f, false) || f.empty()) return E_INVALIDARG_;
        return sax_->putFeature(reinterpret_cast<const WCHAR *>(f.c_str()), vfValue);
    }
    HRESULT WINAPI getProperty(BSTR pProp, VARIANT *pValue) override
    {
        if (!pValue || !tt_mem_writable(pValue, sizeof(VARIANT))) return E_POINTER_;
        std::u16string p;
        if (!safe_read_wstr(pProp, &p, false) || p.empty()) return E_INVALIDARG_;
        VARIANT z;
        tt_VariantInit(&z);
        if (!tt_probe_poke_copy(pValue, &z, sizeof(z))) return E_POINTER_;
        tt::SelfPin<VBSAXXMLReaderObj> self_pin(this);
        VARIANT v;
        tt_VariantInit(&v);
        HRESULT hr = sax_->getProperty(reinterpret_cast<const WCHAR *>(p.c_str()), &v);
        auto ieq_ascii = [](const std::u16string &s, const char *lit) -> bool {
            size_t i = 0;
            for (; lit[i]; i++) {
                if (i >= s.size()) return false;
                char16_t a = s[i];
                if (a >= 'A' && a <= 'Z') a = (char16_t)(a + ('a' - 'A'));
                unsigned char b = (unsigned char)lit[i];
                if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + ('a' - 'A'));
                if (a != (char16_t)b) return false;
            }
            return i == s.size();
        };
        if (hr >= 0 && v.vt == VT_UNKNOWN &&
            (ieq_ascii(p, "http://xml.org/sax/properties/lexical-handler") ||
             ieq_ascii(p, "http://xml.org/sax/properties/declaration-handler"))) {
            if (!v.punkVal) {
                v.vt = VT_DISPATCH;
                v.pdispVal = nullptr;
            } else if (probe_vtable(v.punkVal, 3)) {
                ScopedCom<IUnknown> orig_g(v.punkVal);
                v.vt = VT_EMPTY;
                v.punkVal = nullptr;
                IDispatch *disp = nullptr;
                HRESULT qhr = with_sg(IID_IDispatch_, [&](const GUID &g) { tt::AppCall app; return orig_g->QueryInterface(g, reinterpret_cast<void **>(&disp)); });
                if (qhr >= 0 && disp) {
                    ScopedCom<IDispatch> disp_g(disp);
                    orig_g.reset();
                    v.vt = VT_DISPATCH;
                    v.pdispVal = disp_g.detach();
                } else {
                    v.vt = VT_UNKNOWN;
                    v.punkVal = orig_g.detach();
                }
            }
        }
        if (hr >= 0) {
            if (!tt_probe_poke_copy(pValue, &v, sizeof(v))) {
                tt_VariantClear(&v);
                return E_POINTER_;
            }
        }
        return hr;
    }
    HRESULT WINAPI putProperty(BSTR pProp, VARIANT value) override
    {
        std::u16string p;
        if (!safe_read_wstr(pProp, &p, false) || p.empty()) return E_INVALIDARG_;
        return sax_->putProperty(reinterpret_cast<const WCHAR *>(p.c_str()), value);
    }
    HRESULT WINAPI get_entityResolver(IVBSAXEntityResolver **pp) override { return prop_get_iface(sax_.get(), u"__vb_entity_resolver", pp); }
    HRESULT WINAPI putref_entityResolver(IVBSAXEntityResolver *p) override
    {
        if (p && !probe_vtable(p, 8)) return E_INVALIDARG_;
        return prop_put_unk(sax_.get(), u"__vb_entity_resolver", p);
    }
    HRESULT WINAPI get_contentHandler(IVBSAXContentHandler **pp) override { return prop_get_iface(sax_.get(), u"__vb_content_handler", pp); }
    HRESULT WINAPI putref_contentHandler(IVBSAXContentHandler *p) override
    {
        if (p && !probe_vtable(p, 18)) return E_INVALIDARG_;
        return prop_put_unk(sax_.get(), u"__vb_content_handler", p);
    }
    HRESULT WINAPI get_dtdHandler(IVBSAXDTDHandler **pp) override { return prop_get_iface(sax_.get(), u"__vb_dtd_handler", pp); }
    HRESULT WINAPI putref_dtdHandler(IVBSAXDTDHandler *p) override
    {
        if (p && !probe_vtable(p, 9)) return E_INVALIDARG_;
        return prop_put_unk(sax_.get(), u"__vb_dtd_handler", p);
    }
    HRESULT WINAPI get_errorHandler(IVBSAXErrorHandler **pp) override { return prop_get_iface(sax_.get(), u"__vb_error_handler", pp); }
    HRESULT WINAPI putref_errorHandler(IVBSAXErrorHandler *p) override
    {
        if (p && !probe_vtable(p, 10)) return E_INVALIDARG_;
        return prop_put_unk(sax_.get(), u"__vb_error_handler", p);
    }
    HRESULT WINAPI get_baseURL(BSTR *pBaseUrl) override
    {
        if (!zero_out(pBaseUrl)) return E_POINTER_;
        const WCHAR *s = nullptr;
        HRESULT hr = sax_->getBaseURL(&s);
        if (hr < 0) return hr;
        std::u16string u;
        safe_read_wstr(s, &u, true);
        return out_bstr(pBaseUrl, u);
    }
    HRESULT WINAPI put_baseURL(BSTR pBaseUrl) override
    {
        std::u16string u;
        if (!safe_read_wstr(pBaseUrl, &u, true)) return E_INVALIDARG_;
        return sax_->putBaseURL(reinterpret_cast<const WCHAR *>(u.c_str()));
    }
    HRESULT WINAPI get_secureBaseURL(BSTR *pSecureBaseUrl) override
    {
        if (!zero_out(pSecureBaseUrl)) return E_POINTER_;
        const WCHAR *s = nullptr;
        HRESULT hr = sax_->getSecureBaseURL(&s);
        if (hr < 0) return hr;
        std::u16string u;
        safe_read_wstr(s, &u, true);
        return out_bstr(pSecureBaseUrl, u);
    }
    HRESULT WINAPI put_secureBaseURL(BSTR secureBaseUrl) override
    {
        std::u16string u;
        if (!safe_read_wstr(secureBaseUrl, &u, true)) return E_INVALIDARG_;
        return sax_->putSecureBaseURL(reinterpret_cast<const WCHAR *>(u.c_str()));
    }
    HRESULT WINAPI parse(VARIANT varInput) override { return sax_->parse(varInput); }
    HRESULT WINAPI parseURL(BSTR url) override
    {
        std::u16string u;
        if (!safe_read_wstr(url, &u, false) || u.empty()) return E_INVALIDARG_;
        return sax_->parseURL(reinterpret_cast<const WCHAR *>(u.c_str()));
    }
};

class SAXXMLFilterObj final : public ISAXXMLFilter {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    ComRef<ISAXXMLReader> sax_;
    ~SAXXMLFilterObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SAXXMLFilterObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->sax_ || self->owner_) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (auto *s = self->sax_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(s); }
            if (auto *o = self->owner_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(o); }
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(SAXXMLFilterObj *self) { destroy(self); }
public:
    SAXXMLFilterObj(IUnknown *owner, ISAXXMLReader *sax)
        : owner_(owner, true), sax_(sax, true) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_ISAXXMLFilter) return p2w_publish_ref(out, static_cast<ISAXXMLFilter *>(this));
        return owner_->QueryInterface(giid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) destroy_ms(this); return (ULONG)r; }

    HRESULT WINAPI getFeature(const WCHAR *f, VARIANT_BOOL *v) override { return sax_->getFeature(f, v); }
    HRESULT WINAPI putFeature(const WCHAR *f, VARIANT_BOOL v) override { return sax_->putFeature(f, v); }
    HRESULT WINAPI getProperty(const WCHAR *p, VARIANT *v) override { return sax_->getProperty(p, v); }
    HRESULT WINAPI putProperty(const WCHAR *p, VARIANT v) override { return sax_->putProperty(p, v); }
    HRESULT WINAPI getEntityResolver(ISAXEntityResolver **r) override { return sax_->getEntityResolver(r); }
    HRESULT WINAPI putEntityResolver(ISAXEntityResolver *r) override { return sax_->putEntityResolver(r); }
    HRESULT WINAPI getContentHandler(ISAXContentHandler **h) override { return sax_->getContentHandler(h); }
    HRESULT WINAPI putContentHandler(ISAXContentHandler *h) override { return sax_->putContentHandler(h); }
    HRESULT WINAPI getDTDHandler(ISAXDTDHandler **h) override { return sax_->getDTDHandler(h); }
    HRESULT WINAPI putDTDHandler(ISAXDTDHandler *h) override { return sax_->putDTDHandler(h); }
    HRESULT WINAPI getErrorHandler(ISAXErrorHandler **h) override { return sax_->getErrorHandler(h); }
    HRESULT WINAPI putErrorHandler(ISAXErrorHandler *h) override { return sax_->putErrorHandler(h); }
    HRESULT WINAPI getBaseURL(const WCHAR **u) override { return sax_->getBaseURL(u); }
    HRESULT WINAPI putBaseURL(const WCHAR *u) override { return sax_->putBaseURL(u); }
    HRESULT WINAPI getSecureBaseURL(const WCHAR **u) override { return sax_->getSecureBaseURL(u); }
    HRESULT WINAPI putSecureBaseURL(const WCHAR *u) override { return sax_->putSecureBaseURL(u); }
    HRESULT WINAPI parse(VARIANT v) override { return sax_->parse(v); }
    HRESULT WINAPI parseURL(const WCHAR *u) override { return sax_->parseURL(u); }

    HRESULT WINAPI getParent(ISAXXMLReader **pReader) override { return prop_get_iface(sax_.get(), u"__sax_filter_parent", pReader); }
    HRESULT WINAPI putParent(ISAXXMLReader *reader) override
    {
        if (reader && !probe_vtable(reader, 21)) return E_INVALIDARG_;
        return prop_put_unk(sax_.get(), u"__sax_filter_parent", reader);
    }
};

class VBSAXXMLFilterObj final : public IVBSAXXMLFilter {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    ComRef<ISAXXMLReader> sax_;
    ~VBSAXXMLFilterObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<VBSAXXMLFilterObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->sax_ || self->owner_) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (auto *s = self->sax_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(s); }
            if (auto *o = self->owner_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(o); }
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(VBSAXXMLFilterObj *self) { destroy(self); }
public:
    VBSAXXMLFilterObj(IUnknown *owner, ISAXXMLReader *sax) : owner_(owner, true), sax_(sax, true) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IVBSAXXMLFilter) return p2w_publish_ref(out, static_cast<IVBSAXXMLFilter *>(this));
        return owner_->QueryInterface(giid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) destroy_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_tic(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_ti(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWN_; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBER_; }

    HRESULT WINAPI get_parent(IVBSAXXMLReader **reader) override { return prop_get_iface(sax_.get(), u"__vb_filter_parent", reader); }
    HRESULT WINAPI putref_parent(IVBSAXXMLReader *reader) override
    {
        if (reader && !probe_vtable(reader, 25)) return E_INVALIDARG_;
        return prop_put_unk(sax_.get(), u"__vb_filter_parent", reader);
    }
};

/* --- Default IXMLHTTPRequest2Callback / IXMLHTTPRequest3Callback --- */
class XMLHTTPRequest3CallbackObj final : public IXMLHTTPRequest3Callback {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD last_status_ = 0;
    HRESULT last_err_ = S_OK;
    std::u16string last_redirect_;
    ~XMLHTTPRequest3CallbackObj() { pthread_mutex_destroy(&mu_); }
public:
    explicit XMLHTTPRequest3CallbackObj(IUnknown *owner = nullptr) : owner_(owner, owner != nullptr) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IXMLHTTPRequest2Callback || giid == IID_IXMLHTTPRequest3Callback) return p2w_publish_ref(out, static_cast<IXMLHTTPRequest3Callback *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_) return p2w_publish_ref(out, static_cast<IXMLHTTPRequest3Callback *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI OnRedirect(IUnknown *, const WCHAR *url) override
    {
        std::u16string u;
        if (!safe_read_wstr(url, &u, true)) return E_INVALIDARG_;
        pthread_mutex_lock(&mu_); last_redirect_ = std::move(u); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI OnHeadersAvailable(IUnknown *, DWORD status, const WCHAR *msg) override
    {
        std::u16string m;
        if (!safe_read_wstr(msg, &m, true)) return E_INVALIDARG_;
        pthread_mutex_lock(&mu_); last_status_ = status; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI OnDataAvailable(IUnknown *, IUnknown *) override { return S_OK; }
    HRESULT WINAPI OnResponseReceived(IUnknown *, IUnknown *) override { return S_OK; }
    HRESULT WINAPI OnError(IUnknown *, HRESULT error) override
    {
        pthread_mutex_lock(&mu_); last_err_ = error; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI OnServerCertificateReceived(IUnknown *, DWORD, DWORD count, const XHR_CERT_ABI *certs) override
    {
        if (count > 0) {
            size_t bytes = 0;
            if (!certs || !tt::checked_mul((size_t)count, sizeof(XHR_CERT_ABI), &bytes) || !tt_mem_readable(certs, bytes))
                return E_INVALIDARG_;
        }
        return S_OK;
    }
    HRESULT WINAPI OnClientCertificateRequested(IUnknown *, DWORD count, const WCHAR **list) override
    {
        if (count > 0) {
            size_t bytes = 0;
            if (!list || !tt::checked_mul((size_t)count, sizeof(WCHAR *), &bytes) || !tt_mem_readable(list, bytes))
                return E_INVALIDARG_;
        }
        return S_OK;
    }
};

/* --- VBSAX / Lexical / Decl / DTD tree walker (called outside any mutex) --- */
struct BstrGuard {
    BSTR b = nullptr;
    tt::UnwindUndo undo_;
    static void free_bstr(void *p) { if (p) tt_SysFreeString(static_cast<BSTR>(p)); }
    __attribute__((always_inline)) explicit BstrGuard(const std::u16string &s) : b(alloc_bstr(s)), undo_(b, free_bstr) {}
    __attribute__((always_inline)) ~BstrGuard()
    {
        undo_.end();
        if (b) tt_SysFreeString(b);
    }
    BstrGuard(const BstrGuard &) = delete;
    BstrGuard &operator=(const BstrGuard &) = delete;
};

static HRESULT walk_vb_sax_node(xmlNodePtr node,
                                IVBSAXContentHandler *vb_ch,
                                ISAXLexicalHandler *sax_lex,
                                IVBSAXLexicalHandler *vb_lex,
                                SAXLocatorObj *loc,
                                bool use_ns, bool ns_prefixes,
                                volatile LONG *aborted_flag,
                                int depth)
{
    (void)depth;
    if (tt_stack_ends(65536)) return E_FAIL_;
    for (xmlNodePtr cur = node; cur; cur = cur->next) {
        if (aborted_flag && __atomic_load_n(aborted_flag, __ATOMIC_ACQUIRE)) return E_FAIL_;
        if (loc && cur->line > 0) loc->set_pos((int32_t)cur->line, 1);

        if (cur->type == XML_ELEMENT_NODE) {
            if (vb_ch && use_ns) {
                for (xmlNsPtr ns = cur->nsDef; ns; ns = ns->next) {
                    BstrGuard bp(ns->prefix ? utf8_to_u16(reinterpret_cast<const char *>(ns->prefix)) : std::u16string());
                    BstrGuard bu(ns->href ? utf8_to_u16(reinterpret_cast<const char *>(ns->href)) : std::u16string());
                    HRESULT hr = E_FAIL_;
                    { tt::AppCall app; hr = vb_ch->startPrefixMapping(&bp.b, &bu.b); }
                    if (hr < 0) return hr;
                }
            }
            auto elem_uri = [&]() -> std::u16string {
                return (use_ns && cur->ns && cur->ns->href) ? utf8_to_u16(reinterpret_cast<const char *>(cur->ns->href)) : std::u16string();
            };
            auto elem_local = [&]() -> std::u16string {
                return cur->name ? utf8_to_u16(reinterpret_cast<const char *>(cur->name)) : std::u16string();
            };
            auto elem_qname = [&]() -> std::u16string {
                std::u16string l = elem_local();
                return (cur->ns && cur->ns->prefix) ? (utf8_to_u16(reinterpret_cast<const char *>(cur->ns->prefix)) + u":" + l) : l;
            };
            if (vb_ch) {
                auto *bag_raw = new (std::nothrow) StandaloneSAXAttributes();
                if (!bag_raw) return E_OUTOFMEMORY_;
                ScopedCom<StandaloneSAXAttributes> bag(bag_raw);
                if (ns_prefixes) {
                    for (xmlNsPtr ns = cur->nsDef; ns; ns = ns->next) {
                        std::u16string aq = ns->prefix ? (u"xmlns:" + utf8_to_u16(reinterpret_cast<const char *>(ns->prefix))) : u"xmlns";
                        std::u16string av = ns->href ? utf8_to_u16(reinterpret_cast<const char *>(ns->href)) : std::u16string();
                        bag->push(std::u16string(), std::u16string(), std::move(aq), u"CDATA", std::move(av));
                    }
                }
                for (xmlAttrPtr a = cur->properties; a; a = a->next) {
                    std::u16string au = (use_ns && a->ns && a->ns->href) ? utf8_to_u16(reinterpret_cast<const char *>(a->ns->href)) : std::u16string();
                    std::u16string al = a->name ? utf8_to_u16(reinterpret_cast<const char *>(a->name)) : std::u16string();
                    std::u16string aq = (a->ns && a->ns->prefix) ? (utf8_to_u16(reinterpret_cast<const char *>(a->ns->prefix)) + u":" + al) : al;
                    xmlChar *vc = xmlNodeListGetString(cur->doc, a->children, 1);
                    std::u16string av = vc ? utf8_to_u16(reinterpret_cast<const char *>(vc)) : std::u16string();
                    if (vc) xmlFree(vc);
                    bag->push(std::move(au), std::move(al), std::move(aq), u"CDATA", std::move(av));
                }
                IVBSAXAttributes *vb_atts = nullptr;
                bag->QueryInterface(IID_IVBSAXAttributes, (void **)&vb_atts);
                ScopedCom<IVBSAXAttributes> vb_atts_g(vb_atts);
                BstrGuard bu(elem_uri()), bl(elem_local()), bq(elem_qname());
                HRESULT hr = E_FAIL_;
                { tt::AppCall app; hr = vb_ch->startElement(&bu.b, &bl.b, &bq.b, vb_atts); }
                if (hr < 0) return hr;
            }
            if (cur->children) {
                HRESULT hr = walk_vb_sax_node(cur->children, vb_ch, sax_lex, vb_lex, loc, use_ns, ns_prefixes, aborted_flag, depth + 1);
                if (hr < 0) return hr;
            }
            if (vb_ch) {
                BstrGuard bu(elem_uri()), bl(elem_local()), bq(elem_qname());
                HRESULT hr = E_FAIL_;
                { tt::AppCall app; hr = vb_ch->endElement(&bu.b, &bl.b, &bq.b); }
                if (hr < 0) return hr;
                if (use_ns) {
                    for (xmlNsPtr ns = cur->nsDef; ns; ns = ns->next) {
                        BstrGuard bp(ns->prefix ? utf8_to_u16(reinterpret_cast<const char *>(ns->prefix)) : std::u16string());
                        { tt::AppCall app; hr = vb_ch->endPrefixMapping(&bp.b); }
                        if (hr < 0) return hr;
                    }
                }
            }
        } else if (cur->type == XML_TEXT_NODE) {
            if (vb_ch && cur->content) {
                BstrGuard bc(utf8_to_u16(reinterpret_cast<const char *>(cur->content)));
                HRESULT hr = E_FAIL_;
                { tt::AppCall app; hr = vb_ch->characters(&bc.b); }
                if (hr < 0) return hr;
            }
        } else if (cur->type == XML_CDATA_SECTION_NODE) {
            if (sax_lex) { HRESULT hr; { tt::AppCall app; hr = sax_lex->startCDATA(); } if (hr < 0) return hr; }
            if (vb_lex)  { HRESULT hr; { tt::AppCall app; hr = vb_lex->startCDATA();  } if (hr < 0) return hr; }
            if (vb_ch && cur->content) {
                BstrGuard bc(utf8_to_u16(reinterpret_cast<const char *>(cur->content)));
                HRESULT hr = E_FAIL_;
                { tt::AppCall app; hr = vb_ch->characters(&bc.b); }
                if (hr < 0) return hr;
            }
            if (sax_lex) { HRESULT hr; { tt::AppCall app; hr = sax_lex->endCDATA(); } if (hr < 0) return hr; }
            if (vb_lex)  { HRESULT hr; { tt::AppCall app; hr = vb_lex->endCDATA();  } if (hr < 0) return hr; }
        } else if (cur->type == XML_COMMENT_NODE) {
            if (sax_lex) {
                tt::CallRefs crefs;
                WCHAR *gc = nullptr;
                int32_t clen = 0;
                {
                    std::u16string c = cur->content ? utf8_to_u16(reinterpret_cast<const char *>(cur->content)) : std::u16string();
                    clen = (int32_t)c.size();
                    gc = stage_guest_wstr_i(crefs, c);
                }
                if (!gc) return E_OUTOFMEMORY_;
                HRESULT hr = E_FAIL_;
                { tt::AppCall app; hr = sax_lex->comment(gc, clen); }
                if (hr < 0) return hr;
            }
            if (vb_lex) {
                BstrGuard bc(cur->content ? utf8_to_u16(reinterpret_cast<const char *>(cur->content)) : std::u16string());
                HRESULT hr = E_FAIL_;
                { tt::AppCall app; hr = vb_lex->comment(&bc.b); }
                if (hr < 0) return hr;
            }
        } else if (cur->type == XML_PI_NODE) {
            if (vb_ch) {
                BstrGuard bt(cur->name ? utf8_to_u16(reinterpret_cast<const char *>(cur->name)) : std::u16string());
                BstrGuard bd(cur->content ? utf8_to_u16(reinterpret_cast<const char *>(cur->content)) : std::u16string());
                HRESULT hr = E_FAIL_;
                { tt::AppCall app; hr = vb_ch->processingInstruction(&bt.b, &bd.b); }
                if (hr < 0) return hr;
            }
        }
    }
    return S_OK;
}

/* ================================================================== PART 3: MSXML SOM (14 INTERFACES) + ParseErrorCollection + IDSOControl */

static const GUID IID_ISchemaStringCollection    = { 0x50EA08B1, 0xDD1B, 0x4664, { 0x9A,0x50,0xC2,0xF4,0x0F,0x4B,0xD7,0x9A } };
static const GUID IID_ISchemaItemCollection      = { 0x50EA08B2, 0xDD1B, 0x4664, { 0x9A,0x50,0xC2,0xF4,0x0F,0x4B,0xD7,0x9A } };
static const GUID IID_ISchemaItem                = { 0x50EA08B3, 0xDD1B, 0x4664, { 0x9A,0x50,0xC2,0xF4,0x0F,0x4B,0xD7,0x9A } };
static const GUID IID_ISchema                    = { 0x50EA08B4, 0xDD1B, 0x4664, { 0x9A,0x50,0xC2,0xF4,0x0F,0x4B,0xD7,0x9A } };
static const GUID IID_ISchemaParticle            = { 0x50EA08B5, 0xDD1B, 0x4664, { 0x9A,0x50,0xC2,0xF4,0x0F,0x4B,0xD7,0x9A } };
static const GUID IID_ISchemaAttribute           = { 0x50EA08B6, 0xDD1B, 0x4664, { 0x9A,0x50,0xC2,0xF4,0x0F,0x4B,0xD7,0x9A } };
static const GUID IID_ISchemaElement             = { 0x50EA08B7, 0xDD1B, 0x4664, { 0x9A,0x50,0xC2,0xF4,0x0F,0x4B,0xD7,0x9A } };
static const GUID IID_ISchemaType                = { 0x50EA08B8, 0xDD1B, 0x4664, { 0x9A,0x50,0xC2,0xF4,0x0F,0x4B,0xD7,0x9A } };
static const GUID IID_ISchemaComplexType         = { 0x50EA08B9, 0xDD1B, 0x4664, { 0x9A,0x50,0xC2,0xF4,0x0F,0x4B,0xD7,0x9A } };
static const GUID IID_ISchemaAttributeGroup      = { 0x50EA08BA, 0xDD1B, 0x4664, { 0x9A,0x50,0xC2,0xF4,0x0F,0x4B,0xD7,0x9A } };
static const GUID IID_ISchemaModelGroup          = { 0x50EA08BB, 0xDD1B, 0x4664, { 0x9A,0x50,0xC2,0xF4,0x0F,0x4B,0xD7,0x9A } };
static const GUID IID_ISchemaAny                 = { 0x50EA08BC, 0xDD1B, 0x4664, { 0x9A,0x50,0xC2,0xF4,0x0F,0x4B,0xD7,0x9A } };
static const GUID IID_ISchemaIdentityConstraint  = { 0x50EA08BD, 0xDD1B, 0x4664, { 0x9A,0x50,0xC2,0xF4,0x0F,0x4B,0xD7,0x9A } };
static const GUID IID_ISchemaNotation            = { 0x50EA08BE, 0xDD1B, 0x4664, { 0x9A,0x50,0xC2,0xF4,0x0F,0x4B,0xD7,0x9A } };
static const GUID IID_IXMLDOMParseErrorCollection = { 0x3EFAA429, 0x272F, 0x11D2, { 0x83,0x6F,0x00,0x00,0xF8,0x7A,0x77,0x82 } };
static const GUID IID_IDSOControl                = { 0x310AFA62, 0x0575, 0x11D2, { 0x9C,0xA9,0x00,0x60,0xB0,0xEC,0x3D,0x39 } };
static const GUID CLSID_XMLDSOControl            = { 0x550DDA30, 0x0541, 0x11D2, { 0x9C,0xA9,0x00,0x60,0xB0,0xEC,0x3D,0x39 } };

/* SOM enum constants matching msxml6.idl */
static constexpr int32_t kSomSchema             = 0x1000;
static constexpr int32_t kSomAttribute          = 0x1001;
static constexpr int32_t kSomAttributeGroup     = 0x1002;
static constexpr int32_t kSomNotation           = 0x1003;
static constexpr int32_t kSomKey                = 0x1101;
static constexpr int32_t kSomKeyref             = 0x1102;
static constexpr int32_t kSomUnique             = 0x1103;
static constexpr int32_t kSomAnyType            = 0x2000;
static constexpr int32_t kSomDatatypeAnyType    = 0x2101;
static constexpr int32_t kSomDatatypeAnyURI     = 0x2102;
static constexpr int32_t kSomDatatypeBoolean    = 0x2104;
static constexpr int32_t kSomDatatypeDecimal    = 0x2109;
static constexpr int32_t kSomDatatypeDouble     = 0x210A;
static constexpr int32_t kSomDatatypeFloat      = 0x210E;
static constexpr int32_t kSomDatatypeInt        = 0x2113;
static constexpr int32_t kSomDatatypeInteger    = 0x2114;
static constexpr int32_t kSomDatatypeLong       = 0x2116;
static constexpr int32_t kSomDatatypeString     = 0x2125;
static constexpr int32_t kSomSimpleType         = 0x2200;
static constexpr int32_t kSomComplexType        = 0x2400;
static constexpr int32_t kSomAny                = 0x4001;
static constexpr int32_t kSomAnyAttribute       = 0x4002;
static constexpr int32_t kSomElement            = 0x4003;
static constexpr int32_t kSomAll                = 0x4101;
static constexpr int32_t kSomChoice             = 0x4102;
static constexpr int32_t kSomSequence           = 0x4103;

struct ISchema;
struct ISchemaItem;
struct ISchemaItemCollection;
struct ISchemaStringCollection;
struct ISchemaType;
struct ISchemaComplexType;
struct ISchemaParticle;
struct ISchemaElement;
struct ISchemaAttribute;
struct ISchemaAttributeGroup;
struct ISchemaModelGroup;
struct ISchemaAny;
struct ISchemaNotation;
struct ISchemaIdentityConstraint;

struct ISchemaStringCollection : IDispatch {
    virtual HRESULT WINAPI get_item(LONG index, BSTR *bstr) = 0;
    virtual HRESULT WINAPI get_length(LONG *length) = 0;
    virtual HRESULT WINAPI get__newEnum(IUnknown **ppunk) = 0;
};

struct ISchemaItemCollection : IDispatch {
    virtual HRESULT WINAPI get_item(LONG index, ISchemaItem **item) = 0;
    virtual HRESULT WINAPI itemByName(BSTR name, ISchemaItem **item) = 0;
    virtual HRESULT WINAPI itemByQName(BSTR name, BSTR namespaceURI, ISchemaItem **item) = 0;
    virtual HRESULT WINAPI get_length(LONG *length) = 0;
    virtual HRESULT WINAPI get__newEnum(IUnknown **ppunk) = 0;
};

struct ISchemaItem : IDispatch {
    virtual HRESULT WINAPI get_name(BSTR *name) = 0;
    virtual HRESULT WINAPI get_namespaceURI(BSTR *namespaceURI) = 0;
    virtual HRESULT WINAPI get_schema(ISchema **schema) = 0;
    virtual HRESULT WINAPI get_id(BSTR *id) = 0;
    virtual HRESULT WINAPI get_itemType(int32_t *itemType) = 0;
    virtual HRESULT WINAPI get_unhandledAttributes(IVBSAXAttributes **attributes) = 0;
    virtual HRESULT WINAPI writeAnnotation(IUnknown *annotationSink, VARIANT_BOOL *isWritten) = 0;
};

struct ISchema : ISchemaItem {
    virtual HRESULT WINAPI get_targetNamespace(BSTR *targetNamespace) = 0;
    virtual HRESULT WINAPI get_version(BSTR *version) = 0;
    virtual HRESULT WINAPI get_types(ISchemaItemCollection **types) = 0;
    virtual HRESULT WINAPI get_elements(ISchemaItemCollection **elements) = 0;
    virtual HRESULT WINAPI get_attributes(ISchemaItemCollection **attributes) = 0;
    virtual HRESULT WINAPI get_attributeGroups(ISchemaItemCollection **attributeGroups) = 0;
    virtual HRESULT WINAPI get_modelGroups(ISchemaItemCollection **modelGroups) = 0;
    virtual HRESULT WINAPI get_notations(ISchemaItemCollection **notations) = 0;
    virtual HRESULT WINAPI get_schemaLocations(ISchemaStringCollection **schemaLocations) = 0;
};

struct ISchemaParticle : ISchemaItem {
    virtual HRESULT WINAPI get_minOccurs(VARIANT *minOccurs) = 0;
    virtual HRESULT WINAPI get_maxOccurs(VARIANT *maxOccurs) = 0;
};

struct ISchemaAttribute : ISchemaItem {
    virtual HRESULT WINAPI get_type(ISchemaType **type) = 0;
    virtual HRESULT WINAPI get_scope(ISchemaComplexType **scope) = 0;
    virtual HRESULT WINAPI get_defaultValue(BSTR *defaultValue) = 0;
    virtual HRESULT WINAPI get_fixedValue(BSTR *fixedValue) = 0;
    virtual HRESULT WINAPI get_use(int32_t *use) = 0;
    virtual HRESULT WINAPI get_isReference(VARIANT_BOOL *reference) = 0;
};

struct ISchemaElement : ISchemaParticle {
    virtual HRESULT WINAPI get_type(ISchemaType **type) = 0;
    virtual HRESULT WINAPI get_scope(ISchemaComplexType **scope) = 0;
    virtual HRESULT WINAPI get_defaultValue(BSTR *defaultValue) = 0;
    virtual HRESULT WINAPI get_fixedValue(BSTR *fixedValue) = 0;
    virtual HRESULT WINAPI get_isNillable(VARIANT_BOOL *nillable) = 0;
    virtual HRESULT WINAPI get_identityConstraints(ISchemaItemCollection **constraints) = 0;
    virtual HRESULT WINAPI get_substitutionGroup(ISchemaElement **element) = 0;
    virtual HRESULT WINAPI get_substitutionGroupExclusions(int32_t *exclusions) = 0;
    virtual HRESULT WINAPI get_disallowedSubstitutions(int32_t *disallowed) = 0;
    virtual HRESULT WINAPI get_isAbstract(VARIANT_BOOL *abstract) = 0;
    virtual HRESULT WINAPI get_isReference(VARIANT_BOOL *reference) = 0;
};

struct ISchemaType : ISchemaItem {
    virtual HRESULT WINAPI get_baseTypes(ISchemaItemCollection **baseTypes) = 0;
    virtual HRESULT WINAPI get_final(int32_t *final) = 0;
    virtual HRESULT WINAPI get_variety(int32_t *variety) = 0;
    virtual HRESULT WINAPI get_derivedBy(int32_t *derivedBy) = 0;
    virtual HRESULT WINAPI isValid(BSTR data, VARIANT_BOOL *valid) = 0;
    virtual HRESULT WINAPI get_minExclusive(BSTR *minExclusive) = 0;
    virtual HRESULT WINAPI get_minInclusive(BSTR *minInclusive) = 0;
    virtual HRESULT WINAPI get_maxExclusive(BSTR *maxExclusive) = 0;
    virtual HRESULT WINAPI get_maxInclusive(BSTR *maxInclusive) = 0;
    virtual HRESULT WINAPI get_totalDigits(VARIANT *totalDigits) = 0;
    virtual HRESULT WINAPI get_fractionDigits(VARIANT *fractionDigits) = 0;
    virtual HRESULT WINAPI get_length(VARIANT *length) = 0;
    virtual HRESULT WINAPI get_minLength(VARIANT *minLength) = 0;
    virtual HRESULT WINAPI get_maxLength(VARIANT *maxLength) = 0;
    virtual HRESULT WINAPI get_enumeration(ISchemaStringCollection **enumeration) = 0;
    virtual HRESULT WINAPI get_whitespace(int32_t *whitespace) = 0;
    virtual HRESULT WINAPI get_patterns(ISchemaStringCollection **patterns) = 0;
};

struct ISchemaComplexType : ISchemaType {
    virtual HRESULT WINAPI get_isAbstract(VARIANT_BOOL *abstract) = 0;
    virtual HRESULT WINAPI get_anyAttribute(ISchemaAny **anyAttribute) = 0;
    virtual HRESULT WINAPI get_attributes(ISchemaItemCollection **attributes) = 0;
    virtual HRESULT WINAPI get_contentType(int32_t *contentType) = 0;
    virtual HRESULT WINAPI get_contentModel(ISchemaModelGroup **contentModel) = 0;
    virtual HRESULT WINAPI get_prohibitedSubstitutions(int32_t *prohibited) = 0;
};

struct ISchemaAttributeGroup : ISchemaItem {
    virtual HRESULT WINAPI get_anyAttribute(ISchemaAny **anyAttribute) = 0;
    virtual HRESULT WINAPI get_attributes(ISchemaItemCollection **attributes) = 0;
};

struct ISchemaModelGroup : ISchemaParticle {
    virtual HRESULT WINAPI get_particles(ISchemaItemCollection **particles) = 0;
};

struct ISchemaAny : ISchemaParticle {
    virtual HRESULT WINAPI get_namespaces(ISchemaStringCollection **namespaces) = 0;
    virtual HRESULT WINAPI get_processContents(int32_t *processContents) = 0;
};

struct ISchemaNotation : ISchemaItem {
    virtual HRESULT WINAPI get_systemIdentifier(BSTR *uri) = 0;
    virtual HRESULT WINAPI get_publicIdentifier(BSTR *uri) = 0;
};

struct ISchemaIdentityConstraint : ISchemaItem {
    virtual HRESULT WINAPI get_selector(BSTR *selector) = 0;
    virtual HRESULT WINAPI get_fields(ISchemaStringCollection **fields) = 0;
    virtual HRESULT WINAPI get_referencedKey(ISchemaIdentityConstraint **key) = 0;
};

/* --- Immutable SOM data model (cycle-free; shared_ptr owned by every COM wrapper) --- */
struct SomModel;
struct SomTypeData;
struct SomAttrData;
struct SomElementData;
struct SomModelGroupData;
struct SomAnyData;
struct SomAttrGroupData;
struct SomNotationData;
struct SomIdConstraintData;

struct SomBaseData {
    std::string name;
    std::string ns_uri;
    std::string id;
    int32_t item_type = 0;
    std::string annotation_xml;
};

struct SomAnyData : SomBaseData {
    int32_t min_occurs = 1;
    int32_t max_occurs = 1; /* -1 = unbounded */
    std::vector<std::string> namespaces;
    int32_t process_contents = 3; /* SCHEMAPROCESSCONTENTS_STRICT */
};

struct SomIdConstraintData : SomBaseData {
    std::string selector;
    std::vector<std::string> fields;
    std::string refer_name;
    std::weak_ptr<SomIdConstraintData> ref_key;
};

struct SomNotationData : SomBaseData {
    std::string sys_id;
    std::string pub_id;
};

struct SomAttrData : SomBaseData {
    std::string type_name;
    std::shared_ptr<SomTypeData> type;
    std::weak_ptr<SomTypeData> scope;
    std::string default_val; bool has_default = false;
    std::string fixed_val;   bool has_fixed = false;
    int32_t use = 0; /* SCHEMAUSE_OPTIONAL */
    bool is_ref = false;
};

struct SomAttrGroupData : SomBaseData {
    std::shared_ptr<SomAnyData> any_attr;
    std::vector<std::shared_ptr<SomAttrData>> attrs;
};

struct SomParticleRef {
    enum Kind { Elem, Group, Any } kind;
    std::shared_ptr<SomElementData> elem;
    std::shared_ptr<SomModelGroupData> group;
    std::shared_ptr<SomAnyData> any;
};

struct SomModelGroupData : SomBaseData {
    int32_t min_occurs = 1;
    int32_t max_occurs = 1;
    std::vector<SomParticleRef> particles;
};

struct SomTypeData : SomBaseData {
    bool is_complex = false;
    std::string base_type_name;
    std::vector<std::shared_ptr<SomTypeData>> base_types;
    int32_t final_flags = 0;
    int32_t variety = 0; /* SCHEMATYPEVARIETY_ATOMIC */
    int32_t derived_by = 0;
    std::string min_excl; bool has_min_excl = false;
    std::string min_incl; bool has_min_incl = false;
    std::string max_excl; bool has_max_excl = false;
    std::string max_incl; bool has_max_incl = false;
    int32_t total_digits = -1;
    int32_t fraction_digits = -1;
    int32_t length = -1;
    int32_t min_length = -1;
    int32_t max_length = -1;
    std::vector<std::string> enumerations;
    int32_t whitespace = -1; /* SCHEMAWHITESPACE_NONE */
    std::vector<std::string> patterns;
    /* ComplexType fields */
    bool is_abstract = false;
    std::shared_ptr<SomAnyData> any_attr;
    std::vector<std::shared_ptr<SomAttrData>> attrs;
    int32_t content_type = 0; /* SCHEMACONTENTTYPE_EMPTY */
    std::shared_ptr<SomModelGroupData> content_model;
    int32_t prohibited_subs = 0;
};

struct SomElementData : SomBaseData {
    int32_t min_occurs = 1;
    int32_t max_occurs = 1;
    std::weak_ptr<SomTypeData> scope;
    std::string type_name;
    std::shared_ptr<SomTypeData> type;
    std::string default_val; bool has_default = false;
    std::string fixed_val;   bool has_fixed = false;
    bool is_nillable = false;
    std::vector<std::shared_ptr<SomIdConstraintData>> id_constraints;
    std::string subst_group_name;
    std::weak_ptr<SomElementData> subst_group;
    int32_t subst_exclusions = 0;
    int32_t disallowed_subs = 0;
    bool is_abstract = false;
    bool is_ref = false;
};

struct SomModel {
    std::string target_ns;
    std::string version;
    std::string id;
    std::string annotation_xml;
    std::vector<std::shared_ptr<SomTypeData>> types;
    std::unordered_map<std::string, std::shared_ptr<SomTypeData>> types_by_name;
    std::vector<std::shared_ptr<SomElementData>> elements;
    std::vector<std::shared_ptr<SomAttrData>> attributes;
    std::vector<std::shared_ptr<SomAttrGroupData>> attr_groups;
    std::vector<std::shared_ptr<SomModelGroupData>> model_groups;
    std::vector<std::shared_ptr<SomNotationData>> notations;
    std::vector<std::string> schema_locations;
    std::map<std::string, std::shared_ptr<SomTypeData>> builtin_types;
};

static ISchema *wrap_schema(const std::shared_ptr<SomModel> &m);
static ISchemaItem *wrap_type(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomTypeData> &d);
static ISchemaItem *wrap_element(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomElementData> &d);
static ISchemaItem *wrap_attr(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomAttrData> &d);
static ISchemaItem *wrap_attr_group(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomAttrGroupData> &d);
static ISchemaItem *wrap_model_group(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomModelGroupData> &d);
static ISchemaItem *wrap_any(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomAnyData> &d);
static ISchemaItem *wrap_notation(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomNotationData> &d);
static ISchemaItem *wrap_id_constraint(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomIdConstraintData> &d);

/* --- ISchemaStringCollection --- */
class SchemaStringCollectionObj final : public ISchemaStringCollection {
    LONG refs_ = 1;
    std::vector<std::u16string> items_;
    ~SchemaStringCollectionObj() = default;
public:
    explicit SchemaStringCollectionObj(const std::vector<std::string> &v)
    {
        items_.reserve(v.size());
        for (const auto &s : v) items_.push_back(utf8_to_u16(s.c_str(), (int)s.size()));
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_ || giid == IID_ISchemaStringCollection) return p2w_publish_ref(out, static_cast<ISchemaStringCollection *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_tic(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_ti(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWN_; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBER_; }

    HRESULT WINAPI get_item(LONG index, BSTR *bstr) override
    {
        if (!bstr || !tt_mem_writable(bstr, sizeof(BSTR))) return E_POINTER_;
        if (index < 0 || (size_t)index >= items_.size()) return E_INVALIDARG_;
        return out_bstr(bstr, items_[(size_t)index]);
    }
    HRESULT WINAPI get_length(LONG *length) override
    {
        return p2w_poke(length, (LONG)items_.size()) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI get__newEnum(IUnknown **ppunk) override
    {
        if (!zero_out(ppunk)) return E_POINTER_;
        return p2w_publish(ppunk, new (std::nothrow) StringVariantEnum(items_));
    }
};

/* --- ISchemaItemCollection --- */
class SchemaItemCollectionObj final : public ISchemaItemCollection {
    struct Entry { std::string name; std::string ns; ComRef<ISchemaItem> item; };
    LONG refs_ = 1;
    std::vector<Entry> items_;
    ~SchemaItemCollectionObj() = default;
public:
    void add(std::string name, std::string ns, ISchemaItem *item)
    {
        if (item) items_.push_back({ std::move(name), std::move(ns), ComRef<ISchemaItem>(item, false) });
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_ || giid == IID_ISchemaItemCollection) return p2w_publish_ref(out, static_cast<ISchemaItemCollection *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_tic(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_ti(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWN_; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBER_; }

    HRESULT WINAPI get_item(LONG index, ISchemaItem **item) override
    {
        if (!zero_out(item)) return E_POINTER_;
        if (index < 0 || (size_t)index >= items_.size()) return E_INVALIDARG_;
        return p2w_publish_ref(item, items_[(size_t)index].item.get());
    }
    HRESULT WINAPI itemByName(BSTR name, ISchemaItem **item) override
    {
        if (!zero_out(item)) return E_POINTER_;
        std::u16string n16;
        if (!safe_read_wstr(name, &n16, false)) return E_INVALIDARG_;
        std::string n = u16_to_utf8(n16);
        for (auto &e : items_) {
            if (e.name == n) return p2w_publish_ref(item, e.item.get());
        }
        return E_INVALIDARG_;
    }
    HRESULT WINAPI itemByQName(BSTR name, BSTR namespaceURI, ISchemaItem **item) override
    {
        if (!zero_out(item)) return E_POINTER_;
        std::u16string n16, u16;
        if (!safe_read_wstr(name, &n16, false) || !safe_read_wstr(namespaceURI, &u16, true)) return E_INVALIDARG_;
        std::string n = u16_to_utf8(n16), u = u16_to_utf8(u16);
        for (auto &e : items_) {
            if (e.name == n && e.ns == u) return p2w_publish_ref(item, e.item.get());
        }
        return E_INVALIDARG_;
    }
    HRESULT WINAPI get_length(LONG *length) override
    {
        return p2w_poke(length, (LONG)items_.size()) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI get__newEnum(IUnknown **ppunk) override
    {
        if (!zero_out(ppunk)) return E_POINTER_;
        std::vector<ComRef<IDispatch>> disp;
        if (!items_.empty() && !tt::try_vec_grow(disp, items_.size())) return E_OUTOFMEMORY_;
        for (auto &e : items_) disp.emplace_back(static_cast<IDispatch *>(e.item.get()), true);
        return p2w_publish(ppunk, new (std::nothrow) DispatchVariantEnum(std::move(disp)));
    }
};

/* Common CRTP helper for SOM items inheriting ISchemaItem */
template <class Iface>
class SomItemBase : public Iface {
protected:
    LONG refs_ = 1;
    std::shared_ptr<SomModel> model_;
    SomBaseData base_;
    SomItemBase(std::shared_ptr<SomModel> m, SomBaseData b) : model_(std::move(m)), base_(std::move(b)) {}
    ~SomItemBase() = default;
public:
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_tic(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_ti(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWN_; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBER_; }

    HRESULT WINAPI get_name(BSTR *name) override { return out_bstr_utf8(name, base_.name); }
    HRESULT WINAPI get_namespaceURI(BSTR *ns) override { return out_bstr_utf8(ns, base_.ns_uri); }
    HRESULT WINAPI get_schema(ISchema **schema) override
    {
        if (!zero_out(schema)) return E_POINTER_;
        return p2w_publish(schema, wrap_schema(model_));
    }
    HRESULT WINAPI get_id(BSTR *id) override { return out_bstr_optional(id, base_.id, !base_.id.empty()); }
    HRESULT WINAPI get_itemType(int32_t *itemType) override
    {
        return p2w_poke(itemType, base_.item_type) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI get_unhandledAttributes(IVBSAXAttributes **attributes) override
    {
        if (!zero_out(attributes)) return E_POINTER_;
        auto *sa = new (std::nothrow) StandaloneSAXAttributes();
        if (!sa) return E_OUTOFMEMORY_;
        ComRef<StandaloneSAXAttributes> bag(sa, false);
        return bag->QueryInterface(IID_IVBSAXAttributes, reinterpret_cast<void **>(attributes));
    }
    HRESULT WINAPI writeAnnotation(IUnknown *annotationSink, VARIANT_BOOL *isWritten) override
    {
        if (!isWritten || !tt_mem_writable(isWritten, sizeof(VARIANT_BOOL))) return E_POINTER_;
        if (annotationSink && !probe_vtable(annotationSink, 3)) return E_INVALIDARG_;
        return p2w_poke(isWritten, (VARIANT_BOOL)((!base_.annotation_xml.empty() && annotationSink) ? VARIANT_TRUE : VARIANT_FALSE)) ? S_OK : E_POINTER_;
    }
};

static HRESULT out_occurs(int32_t val, VARIANT *out)
{
    if (!out || !tt_mem_writable(out, sizeof(VARIANT))) return E_POINTER_;
    VARIANT v;
    tt_VariantInit(&v);
    v.vt = VT_I4;
    v.lVal = (LONG)val;
    return tt_probe_poke_copy(out, &v, sizeof(v)) ? S_OK : E_POINTER_;
}

static HRESULT out_opt_i4(int32_t val, VARIANT *out)
{
    if (!out || !tt_mem_writable(out, sizeof(VARIANT))) return E_POINTER_;
    VARIANT v;
    tt_VariantInit(&v);
    if (val >= 0) {
        v.vt = VT_I4;
        v.lVal = (LONG)val;
    }
    return tt_probe_poke_copy(out, &v, sizeof(v)) ? S_OK : E_POINTER_;
}

/* --- Concrete SOM COM classes --- */
class SchemaObj final : public SomItemBase<ISchema> {
    ~SchemaObj() = default;
public:
    explicit SchemaObj(std::shared_ptr<SomModel> m)
        : SomItemBase<ISchema>(m, SomBaseData{ "", m->target_ns, m->id, kSomSchema, m->annotation_xml }) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_ || giid == IID_ISchemaItem || giid == IID_ISchema) return p2w_publish_ref(out, static_cast<ISchema *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI get_targetNamespace(BSTR *ns) override { return out_bstr_utf8(ns, model_->target_ns); }
    HRESULT WINAPI get_version(BSTR *v) override { return out_bstr_utf8(v, model_->version); }
    HRESULT WINAPI get_types(ISchemaItemCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaItemCollectionObj();
        if (!col) return E_OUTOFMEMORY_;
        for (auto &t : model_->types) col->add(t->name, t->ns_uri, wrap_type(model_, t));
        return p2w_publish(out, col);
    }
    HRESULT WINAPI get_elements(ISchemaItemCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaItemCollectionObj();
        if (!col) return E_OUTOFMEMORY_;
        for (auto &e : model_->elements) col->add(e->name, e->ns_uri, wrap_element(model_, e));
        return p2w_publish(out, col);
    }
    HRESULT WINAPI get_attributes(ISchemaItemCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaItemCollectionObj();
        if (!col) return E_OUTOFMEMORY_;
        for (auto &a : model_->attributes) col->add(a->name, a->ns_uri, wrap_attr(model_, a));
        return p2w_publish(out, col);
    }
    HRESULT WINAPI get_attributeGroups(ISchemaItemCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaItemCollectionObj();
        if (!col) return E_OUTOFMEMORY_;
        for (auto &g : model_->attr_groups) col->add(g->name, g->ns_uri, wrap_attr_group(model_, g));
        return p2w_publish(out, col);
    }
    HRESULT WINAPI get_modelGroups(ISchemaItemCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaItemCollectionObj();
        if (!col) return E_OUTOFMEMORY_;
        for (auto &g : model_->model_groups) col->add(g->name, g->ns_uri, wrap_model_group(model_, g));
        return p2w_publish(out, col);
    }
    HRESULT WINAPI get_notations(ISchemaItemCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaItemCollectionObj();
        if (!col) return E_OUTOFMEMORY_;
        for (auto &n : model_->notations) col->add(n->name, n->ns_uri, wrap_notation(model_, n));
        return p2w_publish(out, col);
    }
    HRESULT WINAPI get_schemaLocations(ISchemaStringCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaStringCollectionObj(model_->schema_locations);
        if (!col) return E_OUTOFMEMORY_;
        return p2w_publish(out, col);
    }
};

static bool som_validate_value(const SomTypeData &t, const std::string &s)
{
    if (!t.enumerations.empty()) {
        if (std::find(t.enumerations.begin(), t.enumerations.end(), s) == t.enumerations.end())
            return false;
    }
    if (t.length >= 0 && (int32_t)s.size() != t.length) return false;
    if (t.min_length >= 0 && (int32_t)s.size() < t.min_length) return false;
    if (t.max_length >= 0 && (int32_t)s.size() > t.max_length) return false;

    int32_t ty = t.item_type;
    if (ty == kSomSimpleType && !t.base_types.empty()) ty = t.base_types[0]->item_type;

    if (ty == kSomDatatypeBoolean) {
        return s == "true" || s == "false" || s == "1" || s == "0";
    }
    if (ty == kSomDatatypeInt || ty == kSomDatatypeInteger || ty == kSomDatatypeLong) {
        if (s.empty()) return false;
        char *end = nullptr;
        long long v = strtoll(s.c_str(), &end, 10);
        if (!end || *end != '\0') return false;
        if (t.has_min_incl && v < strtoll(t.min_incl.c_str(), nullptr, 10)) return false;
        if (t.has_max_incl && v > strtoll(t.max_incl.c_str(), nullptr, 10)) return false;
        if (t.has_min_excl && v <= strtoll(t.min_excl.c_str(), nullptr, 10)) return false;
        if (t.has_max_excl && v >= strtoll(t.max_excl.c_str(), nullptr, 10)) return false;
        return true;
    }
    if (ty == kSomDatatypeDecimal || ty == kSomDatatypeDouble || ty == kSomDatatypeFloat) {
        if (s.empty()) return false;
        char *end = nullptr;
        double v = c_strtod(s.c_str(), &end);
        if (!end || *end != '\0' || isnan(v)) return false;
        if (t.has_min_incl && v < c_strtod(t.min_incl.c_str(), nullptr)) return false;
        if (t.has_max_incl && v > c_strtod(t.max_incl.c_str(), nullptr)) return false;
        if (t.has_min_excl && v <= c_strtod(t.min_excl.c_str(), nullptr)) return false;
        if (t.has_max_excl && v >= c_strtod(t.max_excl.c_str(), nullptr)) return false;
        return true;
    }
    return true;
}

class SchemaComplexTypeObj final : public SomItemBase<ISchemaComplexType> {
    std::shared_ptr<SomTypeData> d_;
    ~SchemaComplexTypeObj() = default;
public:
    SchemaComplexTypeObj(std::shared_ptr<SomModel> m, std::shared_ptr<SomTypeData> d)
        : SomItemBase<ISchemaComplexType>(std::move(m), *d), d_(std::move(d)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_ || giid == IID_ISchemaItem || giid == IID_ISchemaType) return p2w_publish_ref(out, static_cast<ISchemaType *>(this));
        if (d_->is_complex && giid == IID_ISchemaComplexType) return p2w_publish_ref(out, static_cast<ISchemaComplexType *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    /* ISchemaType */
    HRESULT WINAPI get_baseTypes(ISchemaItemCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaItemCollectionObj();
        if (!col) return E_OUTOFMEMORY_;
        for (auto &bt : d_->base_types) col->add(bt->name, bt->ns_uri, wrap_type(model_, bt));
        return p2w_publish(out, col);
    }
    HRESULT WINAPI get_final(int32_t *v) override { return p2w_poke(v, d_->final_flags) ? S_OK : E_POINTER_; }
    HRESULT WINAPI get_variety(int32_t *v) override { return p2w_poke(v, d_->variety) ? S_OK : E_POINTER_; }
    HRESULT WINAPI get_derivedBy(int32_t *v) override { return p2w_poke(v, d_->derived_by) ? S_OK : E_POINTER_; }
    HRESULT WINAPI isValid(BSTR data, VARIANT_BOOL *valid) override
    {
        if (!valid || !tt_mem_writable(valid, sizeof(VARIANT_BOOL))) return E_POINTER_;
        std::u16string s;
        if (!safe_read_wstr(data, &s, true)) return E_INVALIDARG_;
        return p2w_poke(valid, (VARIANT_BOOL)(som_validate_value(*d_, u16_to_utf8(s)) ? VARIANT_TRUE : VARIANT_FALSE)) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI get_minExclusive(BSTR *v) override { return out_bstr_optional(v, d_->min_excl, d_->has_min_excl); }
    HRESULT WINAPI get_minInclusive(BSTR *v) override { return out_bstr_optional(v, d_->min_incl, d_->has_min_incl); }
    HRESULT WINAPI get_maxExclusive(BSTR *v) override { return out_bstr_optional(v, d_->max_excl, d_->has_max_excl); }
    HRESULT WINAPI get_maxInclusive(BSTR *v) override { return out_bstr_optional(v, d_->max_incl, d_->has_max_incl); }
    HRESULT WINAPI TT_NOSP get_totalDigits(VARIANT *v) override { return out_opt_i4(d_->total_digits, v); }
    HRESULT WINAPI TT_NOSP get_fractionDigits(VARIANT *v) override { return out_opt_i4(d_->fraction_digits, v); }
    HRESULT WINAPI TT_NOSP get_length(VARIANT *v) override { return out_opt_i4(d_->length, v); }
    HRESULT WINAPI TT_NOSP get_minLength(VARIANT *v) override { return out_opt_i4(d_->min_length, v); }
    HRESULT WINAPI TT_NOSP get_maxLength(VARIANT *v) override { return out_opt_i4(d_->max_length, v); }
    HRESULT WINAPI get_enumeration(ISchemaStringCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaStringCollectionObj(d_->enumerations);
        if (!col) return E_OUTOFMEMORY_;
        return p2w_publish(out, col);
    }
    HRESULT WINAPI get_whitespace(int32_t *v) override { return p2w_poke(v, d_->whitespace) ? S_OK : E_POINTER_; }
    HRESULT WINAPI get_patterns(ISchemaStringCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaStringCollectionObj(d_->patterns);
        if (!col) return E_OUTOFMEMORY_;
        return p2w_publish(out, col);
    }

    /* ISchemaComplexType */
    HRESULT WINAPI get_isAbstract(VARIANT_BOOL *v) override
    {
        return p2w_poke(v, (VARIANT_BOOL)(d_->is_abstract ? VARIANT_TRUE : VARIANT_FALSE)) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI get_anyAttribute(ISchemaAny **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        if (!d_->any_attr) return S_OK;
        return p2w_publish(out, static_cast<ISchemaAny *>(wrap_any(model_, d_->any_attr)));
    }
    HRESULT WINAPI get_attributes(ISchemaItemCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaItemCollectionObj();
        if (!col) return E_OUTOFMEMORY_;
        for (auto &a : d_->attrs) col->add(a->name, a->ns_uri, wrap_attr(model_, a));
        return p2w_publish(out, col);
    }
    HRESULT WINAPI get_contentType(int32_t *v) override { return p2w_poke(v, d_->content_type) ? S_OK : E_POINTER_; }
    HRESULT WINAPI get_contentModel(ISchemaModelGroup **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        if (!d_->content_model) return S_OK;
        return p2w_publish(out, static_cast<ISchemaModelGroup *>(wrap_model_group(model_, d_->content_model)));
    }
    HRESULT WINAPI get_prohibitedSubstitutions(int32_t *v) override { return p2w_poke(v, d_->prohibited_subs) ? S_OK : E_POINTER_; }
};

class SchemaElementObj final : public SomItemBase<ISchemaElement> {
    std::shared_ptr<SomElementData> d_;
    ~SchemaElementObj() = default;
public:
    SchemaElementObj(std::shared_ptr<SomModel> m, std::shared_ptr<SomElementData> d)
        : SomItemBase<ISchemaElement>(std::move(m), *d), d_(std::move(d)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_ || giid == IID_ISchemaItem ||
            giid == IID_ISchemaParticle || giid == IID_ISchemaElement) return p2w_publish_ref(out, static_cast<ISchemaElement *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI TT_NOSP get_minOccurs(VARIANT *v) override { return out_occurs(d_->min_occurs, v); }
    HRESULT WINAPI TT_NOSP get_maxOccurs(VARIANT *v) override { return out_occurs(d_->max_occurs, v); }
    HRESULT WINAPI get_type(ISchemaType **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        if (!d_->type) return S_OK;
        return p2w_publish(out, static_cast<ISchemaType *>(wrap_type(model_, d_->type)));
    }
    HRESULT WINAPI get_scope(ISchemaComplexType **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto sc = d_->scope.lock();
        if (!sc) return S_OK;
        return p2w_publish(out, static_cast<ISchemaComplexType *>(wrap_type(model_, sc)));
    }
    HRESULT WINAPI get_defaultValue(BSTR *v) override { return out_bstr_optional(v, d_->default_val, d_->has_default); }
    HRESULT WINAPI get_fixedValue(BSTR *v) override { return out_bstr_optional(v, d_->fixed_val, d_->has_fixed); }
    HRESULT WINAPI get_isNillable(VARIANT_BOOL *v) override { return p2w_poke(v, (VARIANT_BOOL)(d_->is_nillable ? VARIANT_TRUE : VARIANT_FALSE)) ? S_OK : E_POINTER_; }
    HRESULT WINAPI get_identityConstraints(ISchemaItemCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaItemCollectionObj();
        if (!col) return E_OUTOFMEMORY_;
        for (auto &ic : d_->id_constraints) col->add(ic->name, ic->ns_uri, wrap_id_constraint(model_, ic));
        return p2w_publish(out, col);
    }
    HRESULT WINAPI get_substitutionGroup(ISchemaElement **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto sg = d_->subst_group.lock();
        if (!sg) return S_OK;
        return p2w_publish(out, static_cast<ISchemaElement *>(wrap_element(model_, sg)));
    }
    HRESULT WINAPI get_substitutionGroupExclusions(int32_t *v) override { return p2w_poke(v, d_->subst_exclusions) ? S_OK : E_POINTER_; }
    HRESULT WINAPI get_disallowedSubstitutions(int32_t *v) override { return p2w_poke(v, d_->disallowed_subs) ? S_OK : E_POINTER_; }
    HRESULT WINAPI get_isAbstract(VARIANT_BOOL *v) override { return p2w_poke(v, (VARIANT_BOOL)(d_->is_abstract ? VARIANT_TRUE : VARIANT_FALSE)) ? S_OK : E_POINTER_; }
    HRESULT WINAPI get_isReference(VARIANT_BOOL *v) override { return p2w_poke(v, (VARIANT_BOOL)(d_->is_ref ? VARIANT_TRUE : VARIANT_FALSE)) ? S_OK : E_POINTER_; }
};

class SchemaAttributeObj final : public SomItemBase<ISchemaAttribute> {
    std::shared_ptr<SomAttrData> d_;
    ~SchemaAttributeObj() = default;
public:
    SchemaAttributeObj(std::shared_ptr<SomModel> m, std::shared_ptr<SomAttrData> d)
        : SomItemBase<ISchemaAttribute>(std::move(m), *d), d_(std::move(d)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_ || giid == IID_ISchemaItem || giid == IID_ISchemaAttribute) return p2w_publish_ref(out, static_cast<ISchemaAttribute *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI get_type(ISchemaType **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        if (!d_->type) return S_OK;
        return p2w_publish(out, static_cast<ISchemaType *>(wrap_type(model_, d_->type)));
    }
    HRESULT WINAPI get_scope(ISchemaComplexType **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto sc = d_->scope.lock();
        if (!sc) return S_OK;
        return p2w_publish(out, static_cast<ISchemaComplexType *>(wrap_type(model_, sc)));
    }
    HRESULT WINAPI get_defaultValue(BSTR *v) override { return out_bstr_optional(v, d_->default_val, d_->has_default); }
    HRESULT WINAPI get_fixedValue(BSTR *v) override { return out_bstr_optional(v, d_->fixed_val, d_->has_fixed); }
    HRESULT WINAPI get_use(int32_t *v) override { return p2w_poke(v, d_->use) ? S_OK : E_POINTER_; }
    HRESULT WINAPI get_isReference(VARIANT_BOOL *v) override { return p2w_poke(v, (VARIANT_BOOL)(d_->is_ref ? VARIANT_TRUE : VARIANT_FALSE)) ? S_OK : E_POINTER_; }
};

class SchemaAttributeGroupObj final : public SomItemBase<ISchemaAttributeGroup> {
    std::shared_ptr<SomAttrGroupData> d_;
    ~SchemaAttributeGroupObj() = default;
public:
    SchemaAttributeGroupObj(std::shared_ptr<SomModel> m, std::shared_ptr<SomAttrGroupData> d)
        : SomItemBase<ISchemaAttributeGroup>(std::move(m), *d), d_(std::move(d)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_ || giid == IID_ISchemaItem || giid == IID_ISchemaAttributeGroup) return p2w_publish_ref(out, static_cast<ISchemaAttributeGroup *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI get_anyAttribute(ISchemaAny **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        if (!d_->any_attr) return S_OK;
        return p2w_publish(out, static_cast<ISchemaAny *>(wrap_any(model_, d_->any_attr)));
    }
    HRESULT WINAPI get_attributes(ISchemaItemCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaItemCollectionObj();
        if (!col) return E_OUTOFMEMORY_;
        for (auto &a : d_->attrs) col->add(a->name, a->ns_uri, wrap_attr(model_, a));
        return p2w_publish(out, col);
    }
};

class SchemaModelGroupObj final : public SomItemBase<ISchemaModelGroup> {
    std::shared_ptr<SomModelGroupData> d_;
    ~SchemaModelGroupObj() = default;
public:
    SchemaModelGroupObj(std::shared_ptr<SomModel> m, std::shared_ptr<SomModelGroupData> d)
        : SomItemBase<ISchemaModelGroup>(std::move(m), *d), d_(std::move(d)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_ || giid == IID_ISchemaItem ||
            giid == IID_ISchemaParticle || giid == IID_ISchemaModelGroup) return p2w_publish_ref(out, static_cast<ISchemaModelGroup *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI TT_NOSP get_minOccurs(VARIANT *v) override { return out_occurs(d_->min_occurs, v); }
    HRESULT WINAPI TT_NOSP get_maxOccurs(VARIANT *v) override { return out_occurs(d_->max_occurs, v); }
    HRESULT WINAPI get_particles(ISchemaItemCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaItemCollectionObj();
        if (!col) return E_OUTOFMEMORY_;
        for (auto &p : d_->particles) {
            if (p.kind == SomParticleRef::Elem && p.elem) col->add(p.elem->name, p.elem->ns_uri, wrap_element(model_, p.elem));
            else if (p.kind == SomParticleRef::Group && p.group) col->add(p.group->name, p.group->ns_uri, wrap_model_group(model_, p.group));
            else if (p.kind == SomParticleRef::Any && p.any) col->add(p.any->name, p.any->ns_uri, wrap_any(model_, p.any));
        }
        return p2w_publish(out, col);
    }
};

class SchemaAnyObj final : public SomItemBase<ISchemaAny> {
    std::shared_ptr<SomAnyData> d_;
    ~SchemaAnyObj() = default;
public:
    SchemaAnyObj(std::shared_ptr<SomModel> m, std::shared_ptr<SomAnyData> d)
        : SomItemBase<ISchemaAny>(std::move(m), *d), d_(std::move(d)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_ || giid == IID_ISchemaItem ||
            giid == IID_ISchemaParticle || giid == IID_ISchemaAny) return p2w_publish_ref(out, static_cast<ISchemaAny *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI TT_NOSP get_minOccurs(VARIANT *v) override { return out_occurs(d_->min_occurs, v); }
    HRESULT WINAPI TT_NOSP get_maxOccurs(VARIANT *v) override { return out_occurs(d_->max_occurs, v); }
    HRESULT WINAPI get_namespaces(ISchemaStringCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaStringCollectionObj(d_->namespaces);
        if (!col) return E_OUTOFMEMORY_;
        return p2w_publish(out, col);
    }
    HRESULT WINAPI get_processContents(int32_t *v) override { return p2w_poke(v, d_->process_contents) ? S_OK : E_POINTER_; }
};

class SchemaNotationObj final : public SomItemBase<ISchemaNotation> {
    std::shared_ptr<SomNotationData> d_;
    ~SchemaNotationObj() = default;
public:
    SchemaNotationObj(std::shared_ptr<SomModel> m, std::shared_ptr<SomNotationData> d)
        : SomItemBase<ISchemaNotation>(std::move(m), *d), d_(std::move(d)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_ || giid == IID_ISchemaItem || giid == IID_ISchemaNotation) return p2w_publish_ref(out, static_cast<ISchemaNotation *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI get_systemIdentifier(BSTR *v) override { return out_bstr_optional(v, d_->sys_id, !d_->sys_id.empty()); }
    HRESULT WINAPI get_publicIdentifier(BSTR *v) override { return out_bstr_optional(v, d_->pub_id, !d_->pub_id.empty()); }
};

class SchemaIdentityConstraintObj final : public SomItemBase<ISchemaIdentityConstraint> {
    std::shared_ptr<SomIdConstraintData> d_;
    ~SchemaIdentityConstraintObj() = default;
public:
    SchemaIdentityConstraintObj(std::shared_ptr<SomModel> m, std::shared_ptr<SomIdConstraintData> d)
        : SomItemBase<ISchemaIdentityConstraint>(std::move(m), *d), d_(std::move(d)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_ || giid == IID_ISchemaItem || giid == IID_ISchemaIdentityConstraint) return p2w_publish_ref(out, static_cast<ISchemaIdentityConstraint *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI get_selector(BSTR *v) override { return out_bstr_utf8(v, d_->selector); }
    HRESULT WINAPI get_fields(ISchemaStringCollection **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto *col = new (std::nothrow) SchemaStringCollectionObj(d_->fields);
        if (!col) return E_OUTOFMEMORY_;
        return p2w_publish(out, col);
    }
    HRESULT WINAPI get_referencedKey(ISchemaIdentityConstraint **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        auto rk = d_->ref_key.lock();
        if (!rk) return S_OK;
        return p2w_publish(out, static_cast<ISchemaIdentityConstraint *>(wrap_id_constraint(model_, rk)));
    }
};

static ISchema *wrap_schema(const std::shared_ptr<SomModel> &m) { return new (std::nothrow) SchemaObj(m); }
static ISchemaItem *wrap_type(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomTypeData> &d) { return new (std::nothrow) SchemaComplexTypeObj(m, d); }
static ISchemaItem *wrap_element(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomElementData> &d) { return new (std::nothrow) SchemaElementObj(m, d); }
static ISchemaItem *wrap_attr(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomAttrData> &d) { return new (std::nothrow) SchemaAttributeObj(m, d); }
static ISchemaItem *wrap_attr_group(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomAttrGroupData> &d) { return new (std::nothrow) SchemaAttributeGroupObj(m, d); }
static ISchemaItem *wrap_model_group(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomModelGroupData> &d) { return new (std::nothrow) SchemaModelGroupObj(m, d); }
static ISchemaItem *wrap_any(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomAnyData> &d) { return new (std::nothrow) SchemaAnyObj(m, d); }
static ISchemaItem *wrap_notation(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomNotationData> &d) { return new (std::nothrow) SchemaNotationObj(m, d); }
static ISchemaItem *wrap_id_constraint(const std::shared_ptr<SomModel> &m, const std::shared_ptr<SomIdConstraintData> &d) { return new (std::nothrow) SchemaIdentityConstraintObj(m, d); }

/* --- XSD libxml2 -> SomModel builder --- */
static std::string xsd_attr(xmlNodePtr n, const char *name, bool *present = nullptr)
{
    xmlChar *v = xmlGetNoNsProp(n, reinterpret_cast<const xmlChar *>(name));
    if (!v) { if (present) *present = false; return {}; }
    if (present) *present = true;
    std::string s(reinterpret_cast<const char *>(v));
    xmlFree(v);
    return s;
}

static bool is_xsd_elem(xmlNodePtr n, const char *local)
{
    return n && n->type == XML_ELEMENT_NODE && n->name && !strcmp(reinterpret_cast<const char *>(n->name), local);
}

static std::string strip_prefix(const std::string &qn)
{
    size_t c = qn.find(':');
    return (c == std::string::npos) ? qn : qn.substr(c + 1);
}

static int32_t parse_occurs(const std::string &s, int32_t def)
{
    if (s.empty()) return def;
    if (s == "unbounded") return -1;
    return (int32_t)strtol(s.c_str(), nullptr, 10);
}

static int32_t parse_process_contents(const std::string &s)
{
    if (s == "skip") return 1;
    if (s == "lax") return 2;
    return 3; /* strict */
}

static std::shared_ptr<SomTypeData> get_or_make_builtin_type(SomModel &m, const std::string &local)
{
    auto it = m.builtin_types.find(local);
    if (it != m.builtin_types.end()) return it->second;
    auto t = web_make_shared_nothrow<SomTypeData>();
    if (!t) return nullptr;
    t->name = local;
    t->ns_uri = "http://www.w3.org/2001/XMLSchema";
    t->is_complex = false;
    t->variety = 0; /* atomic */
    if (local == "string") t->item_type = kSomDatatypeString;
    else if (local == "int") t->item_type = kSomDatatypeInt;
    else if (local == "integer") t->item_type = kSomDatatypeInteger;
    else if (local == "long") t->item_type = kSomDatatypeLong;
    else if (local == "boolean") t->item_type = kSomDatatypeBoolean;
    else if (local == "decimal") t->item_type = kSomDatatypeDecimal;
    else if (local == "double") t->item_type = kSomDatatypeDouble;
    else if (local == "float") t->item_type = kSomDatatypeFloat;
    else if (local == "anyURI") t->item_type = kSomDatatypeAnyURI;
    else t->item_type = kSomDatatypeAnyType;
    m.builtin_types[local] = t;
    return t;
}

static std::shared_ptr<SomTypeData> resolve_type_ref(SomModel &m, const std::string &qname)
{
    if (qname.empty()) return get_or_make_builtin_type(m, "anyType");
    std::string local = strip_prefix(qname);
    auto it = m.types_by_name.find(local);
    if (it != m.types_by_name.end()) return it->second;
    return get_or_make_builtin_type(m, local);
}

static std::shared_ptr<SomAnyData> parse_xsd_any(xmlNodePtr n, const std::string &ns, bool is_attr)
{
    auto a = web_make_shared_nothrow<SomAnyData>();
    if (!a) return nullptr;
    a->ns_uri = ns;
    a->id = xsd_attr(n, "id");
    a->item_type = is_attr ? kSomAnyAttribute : kSomAny;
    a->min_occurs = parse_occurs(xsd_attr(n, "minOccurs"), 1);
    a->max_occurs = parse_occurs(xsd_attr(n, "maxOccurs"), 1);
    a->process_contents = parse_process_contents(xsd_attr(n, "processContents"));
    std::string nss = xsd_attr(n, "namespace");
    if (nss.empty()) a->namespaces.push_back("##any");
    else {
        size_t p = 0;
        while (p < nss.size()) {
            while (p < nss.size() && isspace((unsigned char)nss[p])) p++;
            size_t q = p;
            while (q < nss.size() && !isspace((unsigned char)nss[q])) q++;
            if (q > p) a->namespaces.push_back(nss.substr(p, q - p));
            p = q;
        }
    }
    return a;
}

static std::shared_ptr<SomTypeData> parse_xsd_type(SomModel &m, xmlNodePtr n, const std::string &ns, int depth);
static std::shared_ptr<SomModelGroupData> parse_xsd_model_group(SomModel &m, xmlNodePtr n, const std::string &ns, int depth);
static std::shared_ptr<SomElementData> parse_xsd_element(SomModel &m, xmlNodePtr n, const std::string &ns, int depth);

static std::shared_ptr<SomAttrData> parse_xsd_attr(SomModel &m, xmlNodePtr n, const std::string &ns, int depth)
{
    auto a = web_make_shared_nothrow<SomAttrData>();
    if (!a) return nullptr;
    a->ns_uri = ns;
    a->id = xsd_attr(n, "id");
    a->item_type = kSomAttribute;
    std::string ref = xsd_attr(n, "ref");
    if (!ref.empty()) {
        a->name = strip_prefix(ref);
        a->is_ref = true;
    } else {
        a->name = xsd_attr(n, "name");
    }
    a->default_val = xsd_attr(n, "default", &a->has_default);
    a->fixed_val = xsd_attr(n, "fixed", &a->has_fixed);
    std::string use = xsd_attr(n, "use");
    if (use == "required") a->use = 2;
    else if (use == "prohibited") a->use = 1;
    else a->use = 0;
    a->type_name = xsd_attr(n, "type");
    (void)depth;
    if (!tt_stack_ends(65536)) {
        for (xmlNodePtr c = n->children; c; c = c->next) {
            if (is_xsd_elem(c, "simpleType")) a->type = parse_xsd_type(m, c, ns, depth + 1);
        }
    }
    if (!a->type) a->type = resolve_type_ref(m, a->type_name.empty() ? "string" : a->type_name);
    return a;
}

static std::shared_ptr<SomIdConstraintData> parse_xsd_id_constraint(xmlNodePtr n, const std::string &ns, int32_t kind)
{
    auto ic = web_make_shared_nothrow<SomIdConstraintData>();
    if (!ic) return nullptr;
    ic->name = xsd_attr(n, "name");
    ic->ns_uri = ns;
    ic->id = xsd_attr(n, "id");
    ic->item_type = kind;
    ic->refer_name = strip_prefix(xsd_attr(n, "refer"));
    for (xmlNodePtr c = n->children; c; c = c->next) {
        if (is_xsd_elem(c, "selector")) ic->selector = xsd_attr(c, "xpath");
        else if (is_xsd_elem(c, "field")) ic->fields.push_back(xsd_attr(c, "xpath"));
    }
    return ic;
}

static std::shared_ptr<SomModelGroupData> parse_xsd_model_group(SomModel &m, xmlNodePtr n, const std::string &ns, int depth)
{
    auto g = web_make_shared_nothrow<SomModelGroupData>();
    if (!g) return nullptr;
    g->name = xsd_attr(n, "name");
    g->ns_uri = ns;
    g->id = xsd_attr(n, "id");
    g->min_occurs = parse_occurs(xsd_attr(n, "minOccurs"), 1);
    g->max_occurs = parse_occurs(xsd_attr(n, "maxOccurs"), 1);
    if (is_xsd_elem(n, "choice")) g->item_type = kSomChoice;
    else if (is_xsd_elem(n, "all")) g->item_type = kSomAll;
    else g->item_type = kSomSequence;

    (void)depth;
    if (!tt_stack_ends(65536)) {
        for (xmlNodePtr c = n->children; c; c = c->next) {
            if (is_xsd_elem(c, "element")) {
                if (auto el = parse_xsd_element(m, c, ns, depth + 1))
                    g->particles.push_back({ SomParticleRef::Elem, std::move(el), nullptr, nullptr });
            } else if (is_xsd_elem(c, "sequence") || is_xsd_elem(c, "choice") || is_xsd_elem(c, "all")) {
                if (auto mg = parse_xsd_model_group(m, c, ns, depth + 1))
                    g->particles.push_back({ SomParticleRef::Group, nullptr, std::move(mg), nullptr });
            } else if (is_xsd_elem(c, "any")) {
                if (auto ay = parse_xsd_any(c, ns, false))
                    g->particles.push_back({ SomParticleRef::Any, nullptr, nullptr, std::move(ay) });
            }
        }
    }
    return g;
}

static std::shared_ptr<SomTypeData> parse_xsd_type(SomModel &m, xmlNodePtr n, const std::string &ns, int depth)
{
    auto t = web_make_shared_nothrow<SomTypeData>();
    if (!t) return nullptr;
    t->name = xsd_attr(n, "name");
    t->ns_uri = ns;
    t->id = xsd_attr(n, "id");
    bool is_cx = is_xsd_elem(n, "complexType");
    t->is_complex = is_cx;
    t->item_type = is_cx ? kSomComplexType : kSomSimpleType;
    t->is_abstract = (xsd_attr(n, "abstract") == "true" || xsd_attr(n, "abstract") == "1");
    bool mixed = (xsd_attr(n, "mixed") == "true" || xsd_attr(n, "mixed") == "1");
    if (is_cx) t->variety = -1; /* SCHEMATYPEVARIETY_NONE */

    auto parse_facets = [&](xmlNodePtr rest) {
        t->base_type_name = xsd_attr(rest, "base");
        t->derived_by = 4; /* RESTRICTION */
        for (xmlNodePtr f = rest->children; f; f = f->next) {
            std::string v = xsd_attr(f, "value");
            if (is_xsd_elem(f, "enumeration")) t->enumerations.push_back(v);
            else if (is_xsd_elem(f, "pattern")) t->patterns.push_back(v);
            else if (is_xsd_elem(f, "minInclusive")) { t->min_incl = v; t->has_min_incl = true; }
            else if (is_xsd_elem(f, "maxInclusive")) { t->max_incl = v; t->has_max_incl = true; }
            else if (is_xsd_elem(f, "minExclusive")) { t->min_excl = v; t->has_min_excl = true; }
            else if (is_xsd_elem(f, "maxExclusive")) { t->max_excl = v; t->has_max_excl = true; }
            else if (is_xsd_elem(f, "length")) t->length = (int32_t)strtol(v.c_str(), nullptr, 10);
            else if (is_xsd_elem(f, "minLength")) t->min_length = (int32_t)strtol(v.c_str(), nullptr, 10);
            else if (is_xsd_elem(f, "maxLength")) t->max_length = (int32_t)strtol(v.c_str(), nullptr, 10);
            else if (is_xsd_elem(f, "totalDigits")) t->total_digits = (int32_t)strtol(v.c_str(), nullptr, 10);
            else if (is_xsd_elem(f, "fractionDigits")) t->fraction_digits = (int32_t)strtol(v.c_str(), nullptr, 10);
            else if (is_xsd_elem(f, "whiteSpace")) {
                if (v == "preserve") t->whitespace = 0;
                else if (v == "replace") t->whitespace = 1;
                else if (v == "collapse") t->whitespace = 2;
            }
        }
    };

    (void)depth;
    if (!tt_stack_ends(65536)) {
        for (xmlNodePtr c = n->children; c; c = c->next) {
            if (is_xsd_elem(c, "restriction")) {
                parse_facets(c);
            } else if (is_xsd_elem(c, "list")) {
                t->variety = 1; /* LIST */
                t->derived_by = 8;
            } else if (is_xsd_elem(c, "union")) {
                t->variety = 2; /* UNION */
                t->derived_by = 16;
            } else if (is_xsd_elem(c, "sequence") || is_xsd_elem(c, "choice") || is_xsd_elem(c, "all")) {
                t->content_model = parse_xsd_model_group(m, c, ns, depth + 1);
                t->content_type = mixed ? 3 : 2; /* MIXED or ELEMENTONLY */
            } else if (is_xsd_elem(c, "attribute")) {
                if (auto at = parse_xsd_attr(m, c, ns, depth + 1)) t->attrs.push_back(std::move(at));
            } else if (is_xsd_elem(c, "anyAttribute")) {
                t->any_attr = parse_xsd_any(c, ns, true);
            } else if (is_xsd_elem(c, "simpleContent") || is_xsd_elem(c, "complexContent")) {
                bool is_sc = is_xsd_elem(c, "simpleContent");
                if (is_sc) t->content_type = 1; /* TEXTONLY */
                for (xmlNodePtr cc = c->children; cc; cc = cc->next) {
                    if (is_xsd_elem(cc, "extension") || is_xsd_elem(cc, "restriction")) {
                        t->base_type_name = xsd_attr(cc, "base");
                        t->derived_by = is_xsd_elem(cc, "extension") ? 2 : 4;
                        for (xmlNodePtr g = cc->children; g; g = g->next) {
                            if (is_xsd_elem(g, "attribute")) {
                                if (auto at = parse_xsd_attr(m, g, ns, depth + 1)) t->attrs.push_back(std::move(at));
                            } else if (is_xsd_elem(g, "anyAttribute")) t->any_attr = parse_xsd_any(g, ns, true);
                            else if (is_xsd_elem(g, "sequence") || is_xsd_elem(g, "choice") || is_xsd_elem(g, "all")) {
                                t->content_model = parse_xsd_model_group(m, g, ns, depth + 1);
                                t->content_type = mixed ? 3 : 2;
                            }
                        }
                    }
                }
            }
        }
    }
    if (!t->base_type_name.empty()) {
        if (auto bt = resolve_type_ref(m, t->base_type_name)) t->base_types.push_back(std::move(bt));
    }
    if (t->is_complex) {
        for (auto &a : t->attrs) if (a) a->scope = t;
        auto mark_scope = [&](auto &&self, const std::shared_ptr<SomModelGroupData> &mg) -> void {
            if (!mg) return;
            for (auto &p : mg->particles) {
                if (p.kind == SomParticleRef::Elem && p.elem) p.elem->scope = t;
                else if (p.kind == SomParticleRef::Group && p.group) self(self, p.group);
            }
        };
        mark_scope(mark_scope, t->content_model);
    }
    return t;
}

static std::shared_ptr<SomElementData> parse_xsd_element(SomModel &m, xmlNodePtr n, const std::string &ns, int depth)
{
    auto e = web_make_shared_nothrow<SomElementData>();
    if (!e) return nullptr;
    e->ns_uri = ns;
    e->id = xsd_attr(n, "id");
    e->item_type = kSomElement;
    std::string ref = xsd_attr(n, "ref");
    if (!ref.empty()) { e->name = strip_prefix(ref); e->is_ref = true; }
    else e->name = xsd_attr(n, "name");
    e->min_occurs = parse_occurs(xsd_attr(n, "minOccurs"), 1);
    e->max_occurs = parse_occurs(xsd_attr(n, "maxOccurs"), 1);
    e->default_val = xsd_attr(n, "default", &e->has_default);
    e->fixed_val = xsd_attr(n, "fixed", &e->has_fixed);
    e->is_nillable = (xsd_attr(n, "nillable") == "true" || xsd_attr(n, "nillable") == "1");
    e->is_abstract = (xsd_attr(n, "abstract") == "true" || xsd_attr(n, "abstract") == "1");
    e->type_name = xsd_attr(n, "type");
    e->subst_group_name = strip_prefix(xsd_attr(n, "substitutionGroup"));

    (void)depth;
    if (!tt_stack_ends(65536)) {
        for (xmlNodePtr c = n->children; c; c = c->next) {
            if (is_xsd_elem(c, "complexType") || is_xsd_elem(c, "simpleType")) {
                e->type = parse_xsd_type(m, c, ns, depth + 1);
            } else if (is_xsd_elem(c, "key")) {
                if (auto ic = parse_xsd_id_constraint(c, ns, kSomKey)) e->id_constraints.push_back(std::move(ic));
            } else if (is_xsd_elem(c, "keyref")) {
                if (auto ic = parse_xsd_id_constraint(c, ns, kSomKeyref)) e->id_constraints.push_back(std::move(ic));
            } else if (is_xsd_elem(c, "unique")) {
                if (auto ic = parse_xsd_id_constraint(c, ns, kSomUnique)) e->id_constraints.push_back(std::move(ic));
            }
        }
    }
    /* Resolve keyref -> key in O(K) via name index (weak_ptr prevents cyclic refcount leaks) */
    bool has_keyref = false;
    for (auto &ic : e->id_constraints) {
        if (ic && ic->item_type == kSomKeyref && !ic->refer_name.empty()) { has_keyref = true; break; }
    }
    if (has_keyref) {
        std::unordered_map<std::string, std::shared_ptr<SomIdConstraintData>> keys_by_name;
        for (auto &k : e->id_constraints) {
            if (k && k->item_type != kSomKeyref && keys_by_name.find(k->name) == keys_by_name.end()) {
                if (!tt::try_hash_insert_probe(keys_by_name, k->name.size())) return nullptr;
                keys_by_name.emplace(k->name, k);
            }
        }
        for (auto &ic : e->id_constraints) {
            if (ic && ic->item_type == kSomKeyref && !ic->refer_name.empty()) {
                auto it = keys_by_name.find(ic->refer_name);
                if (it != keys_by_name.end()) ic->ref_key = it->second;
            }
        }
    }
    if (!e->type) e->type = resolve_type_ref(m, e->type_name);
    return e;
}

static std::shared_ptr<SomModel> build_som_model(xmlDocPtr doc, const char *target_ns)
{
    auto m = web_make_shared_nothrow<SomModel>();
    if (!m) return nullptr;
    xmlNodePtr root = doc ? xmlDocGetRootElement(doc) : nullptr;
    m->target_ns = target_ns ? target_ns : "";
    if (!root) return m;
    if (m->target_ns.empty()) m->target_ns = xsd_attr(root, "targetNamespace");
    m->version = xsd_attr(root, "version");
    m->id = xsd_attr(root, "id");

    /* First pass: collect named types so element/attr refs resolve cleanly in O(1) */
    for (xmlNodePtr c = root->children; c; c = c->next) {
        if (is_xsd_elem(c, "simpleType") || is_xsd_elem(c, "complexType")) {
            if (auto t = parse_xsd_type(*m, c, m->target_ns, 0)) {
                if (!tt::try_vec_grow(m->types, m->types.size() + 1)) return nullptr;
                if (m->types_by_name.find(t->name) == m->types_by_name.end()) {
                    if (!tt::try_hash_insert_probe(m->types_by_name, t->name.size())) return nullptr;
                    m->types_by_name.emplace(t->name, t);
                }
                m->types.push_back(std::move(t));
            }
        }
    }
    /* Second pass: elements, attributes, attributeGroups, groups, notations, imports/includes */
    for (xmlNodePtr c = root->children; c; c = c->next) {
        if (is_xsd_elem(c, "element")) {
            if (auto e = parse_xsd_element(*m, c, m->target_ns, 0)) m->elements.push_back(std::move(e));
        } else if (is_xsd_elem(c, "attribute")) {
            if (auto a = parse_xsd_attr(*m, c, m->target_ns, 0)) m->attributes.push_back(std::move(a));
        } else if (is_xsd_elem(c, "attributeGroup")) {
            auto ag = web_make_shared_nothrow<SomAttrGroupData>();
            if (!ag) continue;
            ag->name = xsd_attr(c, "name");
            ag->ns_uri = m->target_ns;
            ag->id = xsd_attr(c, "id");
            ag->item_type = kSomAttributeGroup;
            for (xmlNodePtr gc = c->children; gc; gc = gc->next) {
                if (is_xsd_elem(gc, "attribute")) {
                    if (auto at = parse_xsd_attr(*m, gc, m->target_ns, 1)) ag->attrs.push_back(std::move(at));
                } else if (is_xsd_elem(gc, "anyAttribute")) ag->any_attr = parse_xsd_any(gc, m->target_ns, true);
            }
            m->attr_groups.push_back(std::move(ag));
        } else if (is_xsd_elem(c, "group")) {
            std::string gname = xsd_attr(c, "name");
            std::shared_ptr<SomModelGroupData> mg;
            for (xmlNodePtr gc = c->children; gc; gc = gc->next) {
                if (is_xsd_elem(gc, "sequence") || is_xsd_elem(gc, "choice") || is_xsd_elem(gc, "all")) {
                    mg = parse_xsd_model_group(*m, gc, m->target_ns, 1);
                    break;
                }
            }
            if (!mg) {
                mg = web_make_shared_nothrow<SomModelGroupData>();
                if (!mg) continue;
                mg->item_type = kSomSequence;
                mg->ns_uri = m->target_ns;
            }
            mg->name = gname;
            m->model_groups.push_back(std::move(mg));
        } else if (is_xsd_elem(c, "notation")) {
            auto nt = web_make_shared_nothrow<SomNotationData>();
            if (!nt) continue;
            nt->name = xsd_attr(c, "name");
            nt->ns_uri = m->target_ns;
            nt->id = xsd_attr(c, "id");
            nt->item_type = kSomNotation;
            nt->pub_id = xsd_attr(c, "public");
            nt->sys_id = xsd_attr(c, "system");
            m->notations.push_back(std::move(nt));
        } else if (is_xsd_elem(c, "import") || is_xsd_elem(c, "include")) {
            std::string loc = xsd_attr(c, "schemaLocation");
            if (!loc.empty()) m->schema_locations.push_back(loc);
        }
    }
    /* Resolve element substitution groups in O(E) (weak_ptr prevents cyclic refcount leaks) */
    bool has_subst = false;
    for (auto &e : m->elements) {
        if (e && !e->subst_group_name.empty()) { has_subst = true; break; }
    }
    if (has_subst) {
        struct ElemSlot { std::shared_ptr<SomElementData> first, second; };
        std::unordered_map<std::string, ElemSlot> elems_by_name;
        for (auto &e : m->elements) {
            if (!e) continue;
            auto it = elems_by_name.find(e->name);
            if (it == elems_by_name.end()) {
                if (!tt::try_hash_insert_probe(elems_by_name, e->name.size())) return nullptr;
                elems_by_name.emplace(e->name, ElemSlot{ e, {} });
            } else if (!it->second.second) {
                it->second.second = e;
            }
        }
        for (auto &e : m->elements) {
            if (e && !e->subst_group_name.empty()) {
                auto it = elems_by_name.find(e->subst_group_name);
                if (it != elems_by_name.end()) {
                    const auto &cand = (it->second.first != e) ? it->second.first : it->second.second;
                    if (cand) e->subst_group = cand;
                }
            }
        }
    }
    return m;
}

/* --- IXMLDOMParseErrorCollection --- */
struct IXMLDOMParseErrorCollection : IDispatch {
    virtual HRESULT WINAPI get_item(LONG index, IUnknown **error) = 0;
    virtual HRESULT WINAPI get_length(LONG *length) = 0;
    virtual HRESULT WINAPI get_next(IUnknown **error) = 0;
    virtual HRESULT WINAPI reset() = 0;
    virtual HRESULT WINAPI get__newEnum(IUnknown **ppunk) = 0;
};

class ParseErrorCollectionObj final : public IXMLDOMParseErrorCollection {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<ComRef<IUnknown>> items_;
    size_t pos_ = 0;
    ~ParseErrorCollectionObj()
    {
        for (auto &it : items_) (void)it.detach();
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ParseErrorCollectionObj *>(p);
        if (!self) return;
        if (!tt_unwind_ending && !self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->items_.empty()) {
                IUnknown *u = self->items_.back().detach();
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (u) tt::com_release_safe(u);
            }
            retry.end();
        } else {
            for (auto &it : self->items_) (void)it.detach();
        }
        delete self;
    }
public:
    explicit ParseErrorCollectionObj(IUnknown *single_err)
    {
        if (single_err) items_.emplace_back(single_err, true);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_ || giid == IID_IXMLDOMParseErrorCollection) return p2w_publish_ref(out, static_cast<IXMLDOMParseErrorCollection *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_tic(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_ti(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWN_; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBER_; }

    HRESULT WINAPI get_item(LONG index, IUnknown **error) override
    {
        if (!error || !p2w_poke(error, static_cast<IUnknown *>(nullptr))) return E_POINTER_;
        tt::CallRefs out_ref;
        IUnknown *raw = nullptr;
        {
            tt::SelfPin<ParseErrorCollectionObj> self_pin(this);
            {
                tt::SysvScopedLock lk(mu_);
                if (index >= 0 && (size_t)index < items_.size()) raw = items_[(size_t)index].get();
            }
            if (!raw) return S_FALSE;
            if (!tt::com_addref_safe(raw)) return E_FAIL_;
            out_ref.hold(raw, [](void *p) { tt::com_release_safe(static_cast<IUnknown *>(p)); });
        }
        if (!p2w_poke(error, raw)) return E_POINTER_;
        out_ref.give(raw);
        return S_OK;
    }
    HRESULT WINAPI get_length(LONG *length) override
    {
        if (!length || !tt_mem_writable(length, sizeof(LONG))) return E_POINTER_;
        pthread_mutex_lock(&mu_); LONG n = (LONG)items_.size(); pthread_mutex_unlock(&mu_);
        return p2w_poke(length, n) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI get_next(IUnknown **error) override
    {
        if (!error || !p2w_poke(error, static_cast<IUnknown *>(nullptr))) return E_POINTER_;
        tt::CallRefs out_ref;
        IUnknown *raw = nullptr;
        {
            tt::SelfPin<ParseErrorCollectionObj> self_pin(this);
            {
                tt::SysvScopedLock lk(mu_);
                if (pos_ < items_.size()) raw = items_[pos_++].get();
            }
            if (!raw) return S_FALSE;
            if (!tt::com_addref_safe(raw)) return E_FAIL_;
            out_ref.hold(raw, [](void *p) { tt::com_release_safe(static_cast<IUnknown *>(p)); });
        }
        if (!p2w_poke(error, raw)) return E_POINTER_;
        out_ref.give(raw);
        return S_OK;
    }
    HRESULT WINAPI reset() override
    {
        pthread_mutex_lock(&mu_); pos_ = 0; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get__newEnum(IUnknown **ppunk) override
    {
        if (!zero_out(ppunk)) return E_POINTER_;
        tt::SelfPin<ParseErrorCollectionObj> self_pin(this);
        tt::CallRefs refs;
        auto *raw = new (std::nothrow) std::vector<IUnknown *>();
        auto *raw_disp = new (std::nothrow) std::vector<IDispatch *>();
        if (!raw || !raw_disp) { delete raw; delete raw_disp; return E_OUTOFMEMORY_; }
        refs.hold(raw, [](void *p) { delete static_cast<std::vector<IUnknown *> *>(p); });
        refs.hold(raw_disp, [](void *p) { delete static_cast<std::vector<IDispatch *> *>(p); });
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(*raw, items_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY_;
        }
        for (auto &it : items_) raw->push_back(it.get());
        pthread_mutex_unlock(&mu_);
        if (!raw->empty() && !tt::try_vec_grow(*raw_disp, raw->size())) return E_OUTOFMEMORY_;
        for (auto *u : *raw) {
            IDispatch *d = nullptr;
            if (u && probe_vtable(u, 3)) {
                HRESULT qhr = with_sg(IID_IDispatch_, [&](const GUID &g) { tt::AppCall app; return u->QueryInterface(g, (void **)&d); });
                if (qhr >= 0 && d) {
                    refs.hold(d, [](void *p) { tt::com_release_safe(static_cast<IDispatch *>(p)); });
                    raw_disp->push_back(d);
                }
            }
        }
        return p2w_publish(ppunk, DispatchVariantEnum::create_adopted(refs, *raw_disp));
    }
};

/* --- IDSOControl (CLSID_XMLDSOControl + tear-off on DOMDocument) --- */
struct IDSOControl : IDispatch {
    virtual HRESULT WINAPI get_XMLDocument(IUnknown **ppDoc) = 0;
    virtual HRESULT WINAPI put_XMLDocument(IUnknown *ppDoc) = 0;
    virtual HRESULT WINAPI get_JavaDSOCompatible(BOOL *fJavaDSOCompatible) = 0;
    virtual HRESULT WINAPI put_JavaDSOCompatible(BOOL fJavaDSOCompatible) = 0;
    virtual HRESULT WINAPI get_readyState(LONG *state) = 0;
};

class DSOControlObj final : public IDSOControl {
    LONG refs_ = 1;
    ComRef<IUnknown> owner_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBoxNode<IUnknown> *doc_ = nullptr;
    BOOL java_compat_ = FALSE;
    ~DSOControlObj()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DSOControlObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        if (auto *d = self->doc_) {
            self->doc_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            d->release();
        }
        if (IUnknown *o = self->owner_.p) {
            self->owner_.p = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(o);
        }
        retry.end();
        delete self;
    }
public:
    explicit DSOControlObj(IUnknown *doc_owner = nullptr)
        : owner_(doc_owner, doc_owner != nullptr),
          doc_(doc_owner ? tt::ComBoxNode<IUnknown>::retain(doc_owner) : nullptr) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
        if (giid == IID_IDSOControl) return p2w_publish_ref(out, static_cast<IDSOControl *>(this));
        if (owner_) return owner_->QueryInterface(giid, out);
        if (giid == IID_IUnknown_ || giid == IID_IDispatch_) return p2w_publish_ref(out, static_cast<IDSOControl *>(this));
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_tic(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_ti(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWN_; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBER_; }

    HRESULT WINAPI get_XMLDocument(IUnknown **ppDoc) override
    {
        if (!zero_out(ppDoc)) return E_POINTER_;
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);
        tt::ComBoxNode<IUnknown> *keep = nullptr;
        pthread_mutex_lock(&mu_); keep = doc_; if (keep) keep->pin(); pthread_mutex_unlock(&mu_);
        if (keep) {
            tt::UnwindUndo keep_u(keep, release_com_box_node);
            IUnknown *res = nullptr;
            HRESULT hr = with_sg(IID_IXMLDOMDocument_, [&](const GUID &g) { tt::AppCall app; return keep->ptr->QueryInterface(g, reinterpret_cast<void **>(&res)); });
            if (hr >= 0 && res)
                self_ref.hold(res, [](void *p) { tt::com_release_safe(static_cast<IUnknown *>(p)); });
            keep_u.end();
            keep->release();
            if (hr >= 0) {
                if (!p2w_poke(ppDoc, res)) return E_POINTER_;
                if (res) self_ref.give(res);
            }
            return hr;
        }
        auto cci = reinterpret_cast<HRESULT (WINAPI *)(const GUID *, IUnknown *, DWORD, const GUID *, void **)>(
            P2WEB_BUILTIN("ole32", "CoCreateInstance"));
        if (!cci) return E_FAIL_;
        IUnknown *created = nullptr;
        HRESULT hr = cci(&CLSID_DOMDocument60_, nullptr, 1, &IID_IXMLDOMDocument_, reinterpret_cast<void **>(&created));
        if (hr < 0 || !created) return hr < 0 ? hr : E_FAIL_;
        tt::ComBoxNode<IUnknown> *next = tt::ComBoxNode<IUnknown>::adopt(created);
        if (!next) return E_OUTOFMEMORY_;
        tt::ComBoxNode<IUnknown> *old = nullptr;
        pthread_mutex_lock(&mu_);
        if (!doc_) { doc_ = next; keep = doc_; keep->pin(); }
        else { old = next; keep = doc_; keep->pin(); }
        pthread_mutex_unlock(&mu_);
        tt::UnwindUndo keep_u(keep, release_com_box_node);
        if (old) old->release();
        IUnknown *res = nullptr;
        hr = with_sg(IID_IXMLDOMDocument_, [&](const GUID &g) { tt::AppCall app; return keep->ptr->QueryInterface(g, reinterpret_cast<void **>(&res)); });
        if (hr >= 0 && res)
            self_ref.hold(res, [](void *p) { tt::com_release_safe(static_cast<IUnknown *>(p)); });
        keep_u.end();
        keep->release();
        if (hr >= 0) {
            if (!p2w_poke(ppDoc, res)) return E_POINTER_;
            if (res) self_ref.give(res);
        }
        return hr;
    }
    HRESULT WINAPI put_XMLDocument(IUnknown *ppDoc) override
    {
        if (ppDoc && !probe_vtable(ppDoc, 3)) return E_INVALIDARG_;
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);
        tt::ComBoxNode<IUnknown> *next = nullptr, *old = nullptr;
        if (ppDoc) {
            IUnknown *dom = nullptr;
            HRESULT qhr = with_sg(IID_IXMLDOMDocument_, [&](const GUID &g) { tt::AppCall app; return ppDoc->QueryInterface(g, reinterpret_cast<void **>(&dom)); });
            if (qhr < 0 || !dom)
                return E_INVALIDARG_;
            if (!probe_vtable(dom, 3)) return E_INVALIDARG_;
            next = tt::ComBoxNode<IUnknown>::adopt(dom);
            if (!next) return E_OUTOFMEMORY_;
        }
        pthread_mutex_lock(&mu_);
        old = doc_;
        doc_ = next;
        pthread_mutex_unlock(&mu_);
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI get_JavaDSOCompatible(BOOL *f) override
    {
        if (!f || !tt_mem_writable(f, sizeof(BOOL))) return E_POINTER_;
        pthread_mutex_lock(&mu_); BOOL jc = java_compat_; pthread_mutex_unlock(&mu_);
        return p2w_poke(f, jc) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI put_JavaDSOCompatible(BOOL f) override
    {
        pthread_mutex_lock(&mu_); java_compat_ = f ? TRUE : FALSE; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_readyState(LONG *state) override
    {
        return p2w_poke(state, (LONG)4 /* READYSTATE_COMPLETE */) ? S_OK : E_POINTER_;
    }
};

static HRESULT create_dso_control(const GUID &iid, void **out)
{
    if (!zero_out(out)) return E_POINTER_;
    auto *obj = new (std::nothrow) DSOControlObj(nullptr);
    if (!obj) return E_OUTOFMEMORY_;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

template <class Iface, class Impl, class... Args>
static inline __attribute__((always_inline)) HRESULT qi_make(void **out, Args &&...args)
{
    auto *o = new (std::nothrow) Impl(std::forward<Args>(args)...);
    if (!o) return E_OUTOFMEMORY_;
    return p2w_publish(out, static_cast<Iface *>(o));
}

} // namespace tt_p2_web_ifaces

/* ================================================================== COM Class Registrations */

TT_COM_CLASS(urlmon_SoftDistExt,   tt_p2_web_ifaces::CLSID_SoftDistExt,   tt_p2_web_ifaces::create_softdist_ext)
TT_COM_CLASS(msxml_XMLDSOControl,  tt_p2_web_ifaces::CLSID_XMLDSOControl, tt_p2_web_ifaces::create_dso_control)

__attribute__((constructor)) static void tt_p2_web_ifaces_reg_progids(void)
{
    tt_com_register_progid("Microsoft.XMLDSO",   &tt_p2_web_ifaces::CLSID_XMLDSOControl);
    tt_com_register_progid("Microsoft.XMLDSO.1", &tt_p2_web_ifaces::CLSID_XMLDSOControl);
    tt_com_register_progid("Msxml2.DSOControl",  &tt_p2_web_ifaces::CLSID_XMLDSOControl);
}

/* ================================================================== Cross-TU Hook Implementations */

using namespace tt_p2_web_ifaces;

HRESULT tt_p2_web_uri_qi(tt::IUnknown *owner, void *iuri_or_null, const GUID &iid, void **out)
{
    HRESULT hr = S_OK;
    GUID giid{};
    if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
    if (giid == IID_IUriBuilderFactory) return qi_make<IUriBuilderFactory, UriBuilderFactoryObj>(out, owner, iuri_or_null);
    return E_NOINTERFACE_;
}

HRESULT tt_p2_web_secmgr_qi(tt::IUnknown *owner, const WCHAR *origin_url, const GUID &iid, void **out)
{
    HRESULT hr = S_OK;
    GUID giid{};
    if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
    if (giid == IID_IInternetHostSecurityManager) return qi_make<IInternetHostSecurityManager, HostSecurityManagerObj>(out, owner, origin_url);
    if (giid == IID_IWindowForBindingUI || giid == IID_IHttpSecurity) return qi_make<IHttpSecurity, HttpSecurityObj>(out, owner);
    if (giid == IID_IBindHost) return qi_make<IBindHost, BindHostObj>(out, owner);
    return E_NOINTERFACE_;
}

HRESULT tt_p2_web_moniker_proto_qi(tt::IUnknown *owner, const WCHAR *url, DWORD status_code,
                                   const WCHAR *content_type, const WCHAR *raw_headers,
                                   const GUID &iid, void **out)
{
    HRESULT hr = S_OK;
    GUID giid{};
    if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
    if (giid == IID_IBindHost) return qi_make<IBindHost, BindHostObj>(out, owner);
    if (giid == IID_IMonikerProp) return qi_make<IMonikerProp, MonikerPropObj>(out, owner);
    if (giid == IID_IBindProtocol) return qi_make<IBindProtocol, BindProtocolObj>(out, owner);
    if (giid == IID_ISoftDistExt) return qi_make<ISoftDistExt, SoftDistExtObj>(out, owner);
    return tt_p2_web_binding_qi(owner, url, status_code, content_type, raw_headers, giid, out);
}

HRESULT tt_p2_web_binding_qi(tt::IUnknown *owner, const WCHAR *url, DWORD status_code,
                             const WCHAR *content_type, const WCHAR *raw_headers,
                             const GUID &iid, void **out)
{
    HRESULT hr = S_OK;
    GUID giid{};
    if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
    if (giid == IID_IWinInetInfo || giid == IID_IWinInetHttpInfo) return qi_make<IWinInetHttpInfo, WinInetHttpInfoObj>(out, owner, url, status_code, content_type, raw_headers);
    if (giid == IID_IWinInetHttpTimeouts) return qi_make<IWinInetHttpTimeouts, WinInetHttpTimeoutsObj>(out, owner);
    if (giid == IID_IGetBindHandle) return qi_make<IGetBindHandle, GetBindHandleObj>(out, owner);
    if (giid == IID_IBindHost) return qi_make<IBindHost, BindHostObj>(out, owner);
    return E_NOINTERFACE_;
}

HRESULT tt_p2_web_bsc_qi(tt::IUnknown *owner, DWORD bindf, const WCHAR *url,
                         const GUID &iid, void **out)
{
    HRESULT hr = S_OK;
    GUID giid{};
    if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
    if (giid == IID_IBindStatusCallbackEx) return qi_make<IBindStatusCallbackEx, BindStatusCallbackExObj>(out, owner, bindf);
    if (giid == IID_IAuthenticate || giid == IID_IAuthenticateEx) return qi_make<IAuthenticateEx, AuthenticateExObj>(out, owner);
    if (giid == IID_IHttpNegotiate || giid == IID_IHttpNegotiate2) return qi_make<IHttpNegotiate2, HttpNegotiate2Obj>(out, owner, url);
    if (giid == IID_IWindowForBindingUI || giid == IID_IHttpSecurity) return qi_make<IHttpSecurity, HttpSecurityObj>(out, owner);
    if (giid == IID_IBindCallbackRedirect) return qi_make<IBindCallbackRedirect, BindCallbackRedirectObj>(out, owner);
    if (giid == IID_IWinInetHttpTimeouts) return qi_make<IWinInetHttpTimeouts, WinInetHttpTimeoutsObj>(out, owner);
    return E_NOINTERFACE_;
}

HRESULT tt_p2_web_create_ns_prefixes(const std::vector<std::u16string> &prefixes, IDispatch **out)
{
    if (!zero_out(out)) return E_POINTER_;
    return p2w_publish(out, new (std::nothrow) MXNamespacePrefixesObj(prefixes));
}

HRESULT tt_p2_web_create_vbsax_attributes(tt::IUnknown *owner, const GUID &iid, void **out)
{
    HRESULT hr = S_OK;
    GUID giid{};
    if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
    if (giid != IID_IVBSAXAttributes) return E_NOINTERFACE_;
    ISAXAttributes *sax = nullptr;
    if (!owner || owner->QueryInterface(IID_ISAXAttributes, reinterpret_cast<void **>(&sax)) < 0 || !sax)
        return E_NOINTERFACE_;
    auto *w = new (std::nothrow) VBSAXAttributesWrapper(owner, sax);
    sax->Release();
    return p2w_publish(out, static_cast<IVBSAXAttributes *>(w));
}

HRESULT tt_p2_web_create_sax_locator(int32_t line, int32_t col, const WCHAR *pub_id,
                                     const WCHAR *sys_id, const GUID &iid, void **out)
{
    HRESULT hr = S_OK;
    GUID giid{};
    if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
    auto *loc = new (std::nothrow) SAXLocatorObj(nullptr, line, col, pub_id, sys_id, giid == IID_IVBSAXLocator);
    if (!loc) return E_OUTOFMEMORY_;
    hr = loc->QueryInterface(giid, out);
    loc->Release();
    return hr;
}

HRESULT tt_p2_web_sax_reader_qi(tt::IUnknown *owner, const GUID &iid, void **out)
{
    HRESULT hr = S_OK;
    GUID giid{};
    if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
    if (giid == IID_IVBSAXXMLReader || giid == IID_IDispatch_) {
        ISAXXMLReader *sax = nullptr;
        if (owner->QueryInterface(IID_ISAXXMLReader, reinterpret_cast<void **>(&sax)) < 0 || !sax)
            return E_NOINTERFACE_;
        auto *vb = new (std::nothrow) VBSAXXMLReaderObj(owner, sax);
        sax->Release();
        return p2w_publish(out, static_cast<IVBSAXXMLReader *>(vb));
    }
    if (giid == IID_ISAXXMLFilter) {
        ISAXXMLReader *sax = nullptr;
        if (owner->QueryInterface(IID_ISAXXMLReader, reinterpret_cast<void **>(&sax)) < 0 || !sax)
            return E_NOINTERFACE_;
        auto *flt = new (std::nothrow) SAXXMLFilterObj(owner, sax);
        sax->Release();
        return p2w_publish(out, static_cast<ISAXXMLFilter *>(flt));
    }
    if (giid == IID_IVBSAXXMLFilter) {
        ISAXXMLReader *sax = nullptr;
        if (owner->QueryInterface(IID_ISAXXMLReader, reinterpret_cast<void **>(&sax)) < 0 || !sax)
            return E_NOINTERFACE_;
        auto *flt = new (std::nothrow) VBSAXXMLFilterObj(owner, sax);
        sax->Release();
        return p2w_publish(out, static_cast<IVBSAXXMLFilter *>(flt));
    }
    if (giid == IID_IMXXMLFilter) return qi_make<IMXXMLFilter, MXXMLFilterObj>(out, owner);
    if (giid == IID_ISAXLocator || giid == IID_IVBSAXLocator) {
        return E_NOINTERFACE_;
    }
    if (giid == IID_ISAXEntityResolver || giid == IID_IVBSAXEntityResolver) {
        auto *er = new (std::nothrow) SAXEntityResolverObj(owner);
        if (!er) return E_OUTOFMEMORY_;
        HRESULT qhr = er->QueryInterface(giid, out);
        er->Release();
        return qhr;
    }
    return E_NOINTERFACE_;
}

HRESULT tt_p2_web_sax_dispatch_vb(tt::IUnknown *vb_content_handler,
                                  tt::IUnknown *sax_lexical_handler,
                                  tt::IUnknown *vb_lexical_handler,
                                  tt::IUnknown *sax_decl_handler,
                                  tt::IUnknown *vb_decl_handler,
                                  tt::IUnknown *sax_dtd_handler,
                                  tt::IUnknown *vb_dtd_handler,
                                  xmlDocPtr doc, const WCHAR *sys_id,
                                  bool use_ns, bool ns_prefixes,
                                  volatile LONG *aborted_flag)
{
    if (!doc) return E_INVALIDARG_;
    IVBSAXContentHandler *vb_ch = nullptr;
    ISAXLexicalHandler *sax_lex = nullptr;
    IVBSAXLexicalHandler *vb_lex = nullptr;
    ISAXDeclHandler *sax_decl = nullptr;
    IVBSAXDeclHandler *vb_decl = nullptr;
    ISAXDTDHandler *sax_dtd = nullptr;
    IVBSAXDTDHandler *vb_dtd = nullptr;

    if (vb_content_handler && probe_vtable(vb_content_handler, 18))
        vb_ch = reinterpret_cast<IVBSAXContentHandler *>(vb_content_handler);
    if (sax_lexical_handler && probe_vtable(sax_lexical_handler, 10))
        sax_lex = reinterpret_cast<ISAXLexicalHandler *>(sax_lexical_handler);
    if (vb_lexical_handler && probe_vtable(vb_lexical_handler, 14))
        vb_lex = reinterpret_cast<IVBSAXLexicalHandler *>(vb_lexical_handler);
    if (sax_decl_handler && probe_vtable(sax_decl_handler, 7))
        sax_decl = reinterpret_cast<ISAXDeclHandler *>(sax_decl_handler);
    if (vb_decl_handler && probe_vtable(vb_decl_handler, 11))
        vb_decl = reinterpret_cast<IVBSAXDeclHandler *>(vb_decl_handler);
    if (sax_dtd_handler && probe_vtable(sax_dtd_handler, 5))
        sax_dtd = reinterpret_cast<ISAXDTDHandler *>(sax_dtd_handler);
    if (vb_dtd_handler && probe_vtable(vb_dtd_handler, 9))
        vb_dtd = reinterpret_cast<IVBSAXDTDHandler *>(vb_dtd_handler);

    if (!vb_ch && !sax_lex && !vb_lex && !sax_decl && !vb_decl && !sax_dtd && !vb_dtd)
        return S_OK;

    auto *loc_raw = new (std::nothrow) SAXLocatorObj(nullptr, 0, 0, nullptr, sys_id, true);
    if (!loc_raw) return E_OUTOFMEMORY_;
    ScopedCom<SAXLocatorObj> loc(loc_raw);
    if (vb_ch) {
        IVBSAXLocator *vb_loc = nullptr;
        if (loc->QueryInterface(IID_IVBSAXLocator, reinterpret_cast<void **>(&vb_loc)) >= 0 && vb_loc) {
            ScopedCom<IVBSAXLocator> vb_loc_g(vb_loc);
            tt::AppCall app;
            vb_ch->putref_documentLocator(vb_loc);
        }
        HRESULT hr = E_FAIL_;
        { tt::AppCall app; hr = vb_ch->startDocument(); }
        if (hr < 0) return hr;
    }

    /* DTD declarations (startDTD / notationDecl / entityDecl / endDTD) */
    xmlDtdPtr dtd = xmlGetIntSubset(doc);
    if (dtd && (sax_lex || vb_lex || sax_decl || vb_decl || sax_dtd || vb_dtd)) {
        auto u16_xml = [](const xmlChar *s) -> std::u16string {
            return s ? utf8_to_u16(reinterpret_cast<const char *>(s)) : std::u16string();
        };
        auto stage_xml = [&](tt::CallRefs &r, const xmlChar *s, int32_t &len) -> WCHAR * {
            std::u16string tmp = u16_xml(s);
            len = (int32_t)tmp.size();
            return stage_guest_wstr_i(r, tmp);
        };
        if (sax_lex) {
            tt::CallRefs srefs;
            int32_t ln = 0, lp = 0, ls = 0;
            WCHAR *gn = stage_xml(srefs, dtd->name, ln);
            WCHAR *gp = stage_xml(srefs, dtd->ExternalID, lp);
            WCHAR *gs = stage_xml(srefs, dtd->SystemID, ls);
            if (!gn || !gp || !gs) return E_OUTOFMEMORY_;
            HRESULT hr = E_FAIL_;
            { tt::AppCall app; hr = sax_lex->startDTD(gn, ln, gp, lp, gs, ls); }
            if (hr < 0) return hr;
        }
        if (vb_lex) {
            BstrGuard bn(u16_xml(dtd->name)), bp(u16_xml(dtd->ExternalID)), bs(u16_xml(dtd->SystemID));
            HRESULT hr = E_FAIL_;
            { tt::AppCall app; hr = vb_lex->startDTD(&bn.b, &bp.b, &bs.b); }
            if (hr < 0) return hr;
        }
        for (xmlNodePtr dc = dtd->children; dc; dc = dc->next) {
            if (dc->type == XML_ENTITY_DECL) {
                xmlEntityPtr ent = reinterpret_cast<xmlEntityPtr>(dc);
                if (ent->etype == XML_INTERNAL_GENERAL_ENTITY || ent->etype == XML_INTERNAL_PARAMETER_ENTITY) {
                    if (sax_decl) {
                        tt::CallRefs srefs;
                        int32_t ln = 0, lv = 0;
                        WCHAR *gn = stage_xml(srefs, ent->name, ln);
                        WCHAR *gv = stage_xml(srefs, ent->content, lv);
                        if (!gn || !gv) return E_OUTOFMEMORY_;
                        HRESULT hr = E_FAIL_;
                        { tt::AppCall app; hr = sax_decl->internalEntityDecl(gn, ln, gv, lv); }
                        if (hr < 0) return hr;
                    }
                    if (vb_decl) {
                        BstrGuard bn(u16_xml(ent->name)), bv(u16_xml(ent->content));
                        HRESULT hr = E_FAIL_;
                        { tt::AppCall app; hr = vb_decl->internalEntityDecl(&bn.b, &bv.b); }
                        if (hr < 0) return hr;
                    }
                } else {
                    if (ent->etype == XML_EXTERNAL_GENERAL_UNPARSED_ENTITY) {
                        if (sax_dtd) {
                            tt::CallRefs srefs;
                            int32_t ln = 0, lp = 0, ls = 0, lnt = 0;
                            WCHAR *gn = stage_xml(srefs, ent->name, ln);
                            WCHAR *gp = stage_xml(srefs, ent->ExternalID, lp);
                            WCHAR *gs = stage_xml(srefs, ent->SystemID, ls);
                            WCHAR *gnt = stage_xml(srefs, ent->content, lnt);
                            if (!gn || !gp || !gs || !gnt) return E_OUTOFMEMORY_;
                            HRESULT hr = E_FAIL_;
                            { tt::AppCall app; hr = sax_dtd->unparsedEntityDecl(gn, ln, gp, lp, gs, ls, gnt, lnt); }
                            if (hr < 0) return hr;
                        }
                        if (vb_dtd) {
                            BstrGuard bn(u16_xml(ent->name)), bp(u16_xml(ent->ExternalID)), bs(u16_xml(ent->SystemID)), bnt(u16_xml(ent->content));
                            HRESULT hr = E_FAIL_;
                            { tt::AppCall app; hr = vb_dtd->unparsedEntityDecl(&bn.b, &bp.b, &bs.b, &bnt.b); }
                            if (hr < 0) return hr;
                        }
                    } else {
                        if (sax_decl) {
                            tt::CallRefs srefs;
                            int32_t ln = 0, lp = 0, ls = 0;
                            WCHAR *gn = stage_xml(srefs, ent->name, ln);
                            WCHAR *gp = stage_xml(srefs, ent->ExternalID, lp);
                            WCHAR *gs = stage_xml(srefs, ent->SystemID, ls);
                            if (!gn || !gp || !gs) return E_OUTOFMEMORY_;
                            HRESULT hr = E_FAIL_;
                            { tt::AppCall app; hr = sax_decl->externalEntityDecl(gn, ln, gp, lp, gs, ls); }
                            if (hr < 0) return hr;
                        }
                        if (vb_decl) {
                            BstrGuard bn(u16_xml(ent->name)), bp(u16_xml(ent->ExternalID)), bs(u16_xml(ent->SystemID));
                            HRESULT hr = E_FAIL_;
                            { tt::AppCall app; hr = vb_decl->externalEntityDecl(&bn.b, &bp.b, &bs.b); }
                            if (hr < 0) return hr;
                        }
                    }
                }
            } else if (dc->type == XML_ELEMENT_DECL) {
                if (sax_decl) {
                    tt::CallRefs srefs;
                    int32_t ln = 0;
                    WCHAR *gn = stage_xml(srefs, dc->name, ln);
                    WCHAR *gm = stage_guest_wstr_i(srefs, u"ANY");
                    if (!gn || !gm) return E_OUTOFMEMORY_;
                    HRESULT hr = E_FAIL_;
                    { tt::AppCall app; hr = sax_decl->elementDecl(gn, ln, gm, 3); }
                    if (hr < 0) return hr;
                }
                if (vb_decl) {
                    BstrGuard bn(u16_xml(dc->name)), bm(std::u16string(u"ANY"));
                    HRESULT hr = E_FAIL_;
                    { tt::AppCall app; hr = vb_decl->elementDecl(&bn.b, &bm.b); }
                    if (hr < 0) return hr;
                }
            }
        }
        if (dtd->notations && (sax_dtd || vb_dtd)) {
            struct NotItem { std::u16string name, pub, sys; };
            tt::CallRefs not_refs;
            auto *notations = new (std::nothrow) std::vector<NotItem>();
            if (!notations) return E_OUTOFMEMORY_;
            not_refs.hold(notations, [](void *p) { delete static_cast<std::vector<NotItem> *>(p); });
            xmlHashScan(reinterpret_cast<xmlHashTablePtr>(dtd->notations), [](void *payload, void *data, const xmlChar *) {
                auto *out = static_cast<std::vector<NotItem> *>(data);
                xmlNotationPtr nt = static_cast<xmlNotationPtr>(payload);
                if (!nt || !nt->name) return;
                out->push_back({
                    utf8_to_u16(reinterpret_cast<const char *>(nt->name)),
                    nt->PublicID ? utf8_to_u16(reinterpret_cast<const char *>(nt->PublicID)) : std::u16string(),
                    nt->SystemID ? utf8_to_u16(reinterpret_cast<const char *>(nt->SystemID)) : std::u16string()
                });
            }, notations);
            for (const auto &nt : *notations) {
                if (sax_dtd) {
                    tt::CallRefs nrefs;
                    WCHAR *gn = stage_guest_wstr_i(nrefs, nt.name);
                    WCHAR *gp = stage_guest_wstr_i(nrefs, nt.pub);
                    WCHAR *gs = stage_guest_wstr_i(nrefs, nt.sys);
                    if (!gn || !gp || !gs) return E_OUTOFMEMORY_;
                    HRESULT hr = E_FAIL_;
                    { tt::AppCall app; hr = sax_dtd->notationDecl(gn, (int32_t)nt.name.size(), gp, (int32_t)nt.pub.size(), gs, (int32_t)nt.sys.size()); }
                    if (hr < 0) return hr;
                }
                if (vb_dtd) {
                    BstrGuard bn(nt.name), bp(nt.pub), bs(nt.sys);
                    HRESULT hr = E_FAIL_;
                    { tt::AppCall app; hr = vb_dtd->notationDecl(&bn.b, &bp.b, &bs.b); }
                    if (hr < 0) return hr;
                }
            }
        }
        if (sax_lex) { HRESULT hr; { tt::AppCall app; hr = sax_lex->endDTD(); } if (hr < 0) return hr; }
        if (vb_lex)  { HRESULT hr; { tt::AppCall app; hr = vb_lex->endDTD();  } if (hr < 0) return hr; }
    }

    HRESULT hr = walk_vb_sax_node(doc->children, vb_ch, sax_lex, vb_lex, loc.get(), use_ns, ns_prefixes, aborted_flag, 0);
    if (hr < 0) return hr;
    if (vb_ch) { tt::AppCall app; hr = vb_ch->endDocument(); }
    return hr;
}

void tt_p2_web_sax_report_vb_error(tt::IUnknown *vb_err_handler, int32_t line, int32_t col,
                                   const WCHAR *sys_id, const WCHAR *msg, HRESULT code)
{
    if (!vb_err_handler || !probe_vtable(vb_err_handler, 10)) return;
    auto *eh = reinterpret_cast<IVBSAXErrorHandler *>(vb_err_handler);
    tt::CallRefs refs;
    auto *loc_raw = new (std::nothrow) SAXLocatorObj(nullptr, line, col, nullptr, sys_id, true);
    if (!loc_raw) return;
    refs.hold(loc_raw);
    IVBSAXLocator *vb_loc = nullptr;
    if (loc_raw->QueryInterface(IID_IVBSAXLocator, reinterpret_cast<void **>(&vb_loc)) < 0 || !vb_loc) return;
    refs.hold(vb_loc);
    BSTR *bm = static_cast<BSTR *>(tt_heap_alloc(sizeof(BSTR), true));
    if (!bm) return;
    {
        std::u16string m;
        safe_read_wstr(msg, &m, true);
        *bm = alloc_bstr(m);
    }
    refs.hold(bm, [](void *p) {
        auto *s = static_cast<BSTR *>(p);
        if (!s) return;
        BSTR b = *s;
        *s = nullptr;
        tt_heap_free(s);
        if (!tt_unwind_ending && b) tt_SysFreeString(b);
    });
    { tt::AppCall app; eh->fatalError(vb_loc, bm, (LONG)code); }
}

HRESULT tt_p2_web_mx_writer_qi(tt::IUnknown *owner, const GUID &iid, void **out)
{
    HRESULT hr = S_OK;
    GUID giid{};
    if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
    if (giid == IID_ISAXErrorHandler || giid == IID_IVBSAXErrorHandler) {
        auto *o = new (std::nothrow) MXWriterErrorObj(owner);
        if (!o) return E_OUTOFMEMORY_;
        HRESULT qhr = o->QueryInterface(giid, out);
        o->Release();
        return qhr;
    }
    if (giid == IID_IMXXMLFilter) return qi_make<IMXXMLFilter, MXXMLFilterObj>(out, owner);
    if (giid == IID_IMXSchemaDeclHandler) return qi_make<IMXSchemaDeclHandler, MXSchemaDeclHandlerObj>(out, owner);
    if (giid == IID_ISAXEntityResolver || giid == IID_IVBSAXEntityResolver) {
        auto *o = new (std::nothrow) SAXEntityResolverObj(owner);
        if (!o) return E_OUTOFMEMORY_;
        HRESULT qhr = o->QueryInterface(giid, out);
        o->Release();
        return qhr;
    }
    return E_NOINTERFACE_;
}

HRESULT tt_p2_web_xhr_callback_qi(tt::IUnknown *owner, const GUID &iid, void **out)
{
    HRESULT hr = S_OK;
    GUID giid{};
    if (!probe_qi(tt_refiid_ptr(iid), out, &giid, &hr)) return hr;
    if (giid == IID_IXMLHTTPRequest2Callback || giid == IID_IXMLHTTPRequest3Callback)
        return qi_make<IXMLHTTPRequest3Callback, XMLHTTPRequest3CallbackObj>(out, owner);
    return E_NOINTERFACE_;
}

HRESULT tt_p2_web_xhr_notify_callback(tt::IUnknown *guest_cb, tt::IUnknown *xhr,
                                      DWORD status, const WCHAR *status_text,
                                      tt::IUnknown *resp_stream, HRESULT err_hr)
{
    if (!guest_cb || !tt_probe_com_slots(guest_cb, {})) return S_OK;
    IXMLHTTPRequest2Callback *cb2 = nullptr;
    HRESULT qhr = with_sg(IID_IXMLHTTPRequest2Callback, [&](const GUID &g) { tt::AppCall app; return guest_cb->QueryInterface(g, reinterpret_cast<void **>(&cb2)); });
    if (qhr < 0 || !cb2)
        return S_OK;
    bool ok = (err_hr < 0) ? tt_probe_com_slots(cb2, {7}) : tt_probe_com_slots(cb2, {4, 6});
    if (!ok) {
        tt::com_release_safe(cb2);
        return S_OK;
    }
    ScopedCom<IXMLHTTPRequest2Callback> guard(cb2);
    if (err_hr < 0) {
        HRESULT hr;
        { tt::AppCall app; hr = cb2->OnError(xhr, err_hr); }
        return hr;
    }
    tt::CallRefs cb_refs;
    WCHAR *gst = nullptr;
    {
        std::u16string st_u16 = u"OK";
        if (status_text) safe_read_wstr(status_text, &st_u16, true);
        gst = stage_guest_wstr_i(cb_refs, st_u16);
    }
    if (!gst) return E_OUTOFMEMORY_;
    HRESULT hr;
    { tt::AppCall app; hr = cb2->OnHeadersAvailable(xhr, status, gst); }
    if (hr < 0) return hr;
    { tt::AppCall app; hr = cb2->OnResponseReceived(xhr, resp_stream); }
    return hr;
}

HRESULT tt_p2_web_build_schema_som(xmlDocPtr xsd_doc, const char *target_ns,
                                   const GUID &iid, void **out)
{
    if (!zero_out(out)) return E_POINTER_;
    if (!xsd_doc) return E_INVALIDARG_;
    auto model = build_som_model(xsd_doc, target_ns);
    if (!model) return E_OUTOFMEMORY_;
    ISchema *sc = wrap_schema(model);
    if (!sc) return E_OUTOFMEMORY_;
    HRESULT hr = sc->QueryInterface(iid, out);
    sc->Release();
    return hr;
}

HRESULT tt_p2_web_find_schema_decl(xmlDocPtr xsd_doc, const char *target_ns,
                                   const char *local_name, bool is_attr,
                                   const GUID &iid, void **out)
{
    if (!zero_out(out)) return E_POINTER_;
    if (!xsd_doc || !local_name) return E_INVALIDARG_;
    auto model = build_som_model(xsd_doc, target_ns);
    if (!model) return E_OUTOFMEMORY_;
    if (is_attr) {
        for (auto &a : model->attributes) {
            if (a->name == local_name) {
                ISchemaItem *it = wrap_attr(model, a);
                if (!it) return E_OUTOFMEMORY_;
                HRESULT hr = it->QueryInterface(iid, out);
                it->Release();
                return hr;
            }
        }
        for (auto &t : model->types) {
            for (auto &a : t->attrs) {
                if (a->name == local_name) {
                    ISchemaItem *it = wrap_attr(model, a);
                    if (!it) return E_OUTOFMEMORY_;
                    HRESULT hr = it->QueryInterface(iid, out);
                    it->Release();
                    return hr;
                }
            }
        }
    } else {
        for (auto &e : model->elements) {
            if (e->name == local_name) {
                ISchemaItem *it = wrap_element(model, e);
                if (!it) return E_OUTOFMEMORY_;
                HRESULT hr = it->QueryInterface(iid, out);
                it->Release();
                return hr;
            }
        }
    }
    return E_FAIL_;
}

HRESULT tt_p2_web_create_parse_error_collection(tt::IUnknown *err_item_or_null,
                                                const GUID &iid, void **out)
{
    if (!zero_out(out)) return E_POINTER_;
    auto *col = new (std::nothrow) ParseErrorCollectionObj(err_item_or_null);
    if (!col) return E_OUTOFMEMORY_;
    HRESULT hr = col->QueryInterface(iid, out);
    col->Release();
    return hr;
}

HRESULT tt_p2_web_create_dso_control_for_doc(tt::IUnknown *doc_owner, const GUID &iid, void **out)
{
    if (!zero_out(out)) return E_POINTER_;
    auto *dso = new (std::nothrow) DSOControlObj(doc_owner);
    if (!dso) return E_OUTOFMEMORY_;
    HRESULT hr = dso->QueryInterface(iid, out);
    dso->Release();
    return hr;
}

namespace tt_p2_web_ifaces {

static bool fu_is_alpha(char16_t c) { return (c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z'); }
static bool fu_ieq_ascii(const std::u16string &s, size_t off, size_t len, const char *lit)
{
    if (s.size() < off + len || strlen(lit) != len) return false;
    for (size_t i = 0; i < len; i++) {
        char16_t c = s[off + i];
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
        if (c != (char16_t)(unsigned char)lit[i]) return false;
    }
    return true;
}
static bool fu_has_scheme(const std::u16string &s, size_t *colon_pos)
{
    if (s.size() < 3 || !fu_is_alpha(s[0])) return false;
    size_t i = 1;
    while (i < s.size()) {
        char16_t c = s[i];
        if (fu_is_alpha(c) || (c >= u'0' && c <= u'9') || c == u'+' || c == u'-' || c == u'.') i++;
        else break;
    }
    if (i >= 2 && i < s.size() && s[i] == u':') { *colon_pos = i; return true; }
    return false;
}
static bool fu_drive_at(const std::u16string &s, size_t off)
{
    return s.size() >= off + 2 && fu_is_alpha(s[off]) && (s[off + 1] == u':' || s[off + 1] == u'|');
}
static std::u16string fu_percent_decode(const std::u16string &s)
{
    return tt_pct_decode_utf8_u16(s.data(), s.size(), true /* skip_nul */);
}

} /* namespace tt_p2_web_ifaces */

bool tt_file_url_to_win_path(const std::u16string &url, std::u16string *decoded_out,
                             std::u16string *raw_out, bool *is_file_url_out)
{
    using namespace tt_p2_web_ifaces;
    if (decoded_out) decoded_out->clear();
    if (raw_out) raw_out->clear();
    if (is_file_url_out) *is_file_url_out = false;
    if (url.empty()) return false;

    size_t colon = 0;
    bool is_file = false;
    if (fu_has_scheme(url, &colon)) {
        if (colon == 4 && fu_ieq_ascii(url, 0, 4, "file")) is_file = true;
        else return false;
    }
    if (is_file_url_out) *is_file_url_out = is_file;

    std::u16string raw;
    if (!is_file) {
        raw = url;
        for (char16_t &c : raw) if (c == u'/') c = u'\\';
    } else {
        std::u16string r = url.substr(5);
        size_t n = 0;
        while (n < r.size() && (r[n] == u'/' || r[n] == u'\\')) n++;
        size_t q_start = (n >= 4 && r.size() > n + 1 && r[n] == u'?' && (r[n + 1] == u'/' || r[n + 1] == u'\\')) ? (n + 2) : 0;
        size_t qf = r.find_first_of(u"#?", q_start);
        if (qf != std::u16string::npos) r.resize(qf);
        if (n > r.size()) n = r.size();
        std::u16string prefix, body;
        bool fix_pipe = false;
        if (n == 0) {
            body = r;
            fix_pipe = fu_drive_at(body, 0);
        } else if (n == 1) {
            body = r.substr(1);
            if (fu_drive_at(body, 0)) fix_pipe = true;
            else prefix = u"\\";
        } else if (n == 2) {
            if (fu_drive_at(r, n)) {
                body = r.substr(n);
                fix_pipe = true;
            } else {
                size_t e = n;
                while (e < r.size() && r[e] != u'/' && r[e] != u'\\') e++;
                if (fu_ieq_ascii(r, n, e - n, "localhost")) {
                    if (e < r.size()) e++;
                    body = r.substr(e);
                    if (fu_drive_at(body, 0)) fix_pipe = true;
                    else prefix = u"\\";
                } else {
                    prefix = u"\\\\";
                    body = r.substr(n);
                }
            }
        } else if (n == 3) {
            body = r.substr(n);
            if (fu_drive_at(body, 0)) fix_pipe = true;
            else prefix = u"\\";
        } else if (n == 4) {
            body = r.substr(n);
            if (fu_drive_at(body, 0)) fix_pipe = true;
            else prefix = u"\\\\";
        } else {
            body = r.substr(n);
            prefix = u"\\\\";
        }
        if (fix_pipe && body.size() >= 2 && body[1] == u'|') body[1] = u':';
        raw = prefix + body;
        for (char16_t &c : raw) if (c == u'/') c = u'\\';
    }

    std::u16string dec = (raw.find(u'%') != std::u16string::npos) ? fu_percent_decode(raw) : raw;
    if (is_file) {
        for (char16_t &c : dec) if (c == u'/') c = u'\\';
        if (dec.size() >= 2 && fu_is_alpha(dec[0]) && dec[1] == u'|') dec[1] = u':';
    }
    if (raw_out) *raw_out = std::move(raw);
    if (decoded_out) *decoded_out = std::move(dec);
    return true;
}

bool tt_file_url_to_win_path_u8(const std::string &url, std::string *decoded_out,
                                std::string *raw_out, bool *is_file_url_out)
{
    std::u16string w = tt_p2_web_ifaces::utf8_to_u16(url.data(), (int)url.size());
    std::u16string wdec, wraw;
    if (!tt_file_url_to_win_path(w, &wdec, &wraw, is_file_url_out)) {
        if (decoded_out) decoded_out->clear();
        if (raw_out) raw_out->clear();
        return false;
    }
    if (decoded_out) *decoded_out = tt_p2_web_ifaces::u16_to_utf8(wdec);
    if (raw_out) *raw_out = tt_p2_web_ifaces::u16_to_utf8(wraw);
    return true;
}

HANDLE tt_open_local_url_file(const std::u16string &url, bool require_file_scheme,
                              std::u16string *opened_path)
{
    if (opened_path) opened_path->clear();
    std::u16string dec, raw;
    bool is_file = false;
    if (!tt_file_url_to_win_path(url, &dec, &raw, &is_file)) return (HANDLE)(LONG_PTR)-1;
    if (require_file_scheme && !is_file) return (HANDLE)(LONG_PTR)-1;
    auto cf = reinterpret_cast<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>(
        P2WEB_BUILTIN("kernel32", "CreateFileW"));
    if (!cf) return (HANDLE)(LONG_PTR)-1;
    const std::u16string &first = is_file ? dec : raw;
    const std::u16string &second = is_file ? raw : dec;
    HANDLE h = (HANDLE)(LONG_PTR)-1;
    if (!first.empty()) {
        h = cf(reinterpret_cast<const WCHAR *>(first.c_str()),
               0x80000000u /* GENERIC_READ */, 3u /* FILE_SHARE_READ | FILE_SHARE_WRITE */,
               nullptr, 3u /* OPEN_EXISTING */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
        if (h && h != (HANDLE)(LONG_PTR)-1) {
            if (opened_path) *opened_path = first;
            return h;
        }
    }
    if (!second.empty() && second != first) {
        h = cf(reinterpret_cast<const WCHAR *>(second.c_str()),
               0x80000000u /* GENERIC_READ */, 3u /* FILE_SHARE_READ | FILE_SHARE_WRITE */,
               nullptr, 3u /* OPEN_EXISTING */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
        if (h && h != (HANDLE)(LONG_PTR)-1) {
            if (opened_path) *opened_path = second;
            return h;
        }
    }
    return (HANDLE)(LONG_PTR)-1;
}
