/*
 * activeds.dll: the Active Directory Service Interfaces' helper functions (an OS component, no redistributable).
 *
 * Programs and installer custom actions import it for ADsGetObject/ADsOpenObject (WiX's util custom action DLL, which
 * the .NET 10 runtime packages run: without the DLL their custom action cannot load and the install fails, review N3).
 * The path's provider ("LDAP:", "WinNT:") is looked up under HKLM\Software\Microsoft\ADs\Providers\<name> (default
 * value: the namespace's ProgID) and opened through its IADsOpenDSObject, as Windows does; no provider is registered
 * in a Titania prefix (there is no directory service), so a path names an unknown provider: E_ADS_BAD_PATHNAME. The
 * memory, string, error, variant-array and enumerator helpers are complete.
 */
#include "titania.h"
#include "com.h"
#include "security_internal.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/unwind_undo.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/wipe.h"
#include "util/sid.h"
#include "util/try_alloc.h"
#include "util/k32_alloc.h"
#include "util/oleaut_decl.h"
#include "util/sysv_lock.h"
#include <atomic>
#include <limits.h>
#include <memory>
#include <new>
#include <string>
#include <unordered_set>
#include <vector>

namespace tt_activeds {

TT_GUID(IID_IDispatch_ads_,            0x00020400, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IADsSecurityDescriptor_,   0xb8c787ca, 0x9bdd, 0x11d0, 0x85, 0x2c, 0x00, 0xc0, 0x4f, 0xd8, 0xd5, 0x03);

struct IDispatch_ads : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeInfoCount(UINT *pctinfo) = 0;
    virtual HRESULT WINAPI GetTypeInfo(UINT iTInfo, DWORD lcid, void **ppTInfo) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(const GUID &riid, WCHAR **rgszNames, UINT cNames, DWORD lcid, LONG *rgDispId) = 0;
    virtual HRESULT WINAPI Invoke(LONG dispIdMember, const GUID &riid, DWORD lcid, WORD wFlags,
                                  void *pDispParams, void *pVarResult, void *pExcepInfo, UINT *puArgErr) = 0;
};

struct IADsSecurityDescriptor_ : IDispatch_ads {
    virtual HRESULT WINAPI get_Revision(LONG *retval) = 0;
    virtual HRESULT WINAPI put_Revision(LONG lnRevision) = 0;
    virtual HRESULT WINAPI get_Control(LONG *retval) = 0;
    virtual HRESULT WINAPI put_Control(LONG lnControl) = 0;
    virtual HRESULT WINAPI get_Owner(WCHAR **retval) = 0;
    virtual HRESULT WINAPI put_Owner(WCHAR *bstrOwner) = 0;
    virtual HRESULT WINAPI get_OwnerDefaulted(SHORT *retval) = 0;
    virtual HRESULT WINAPI put_OwnerDefaulted(SHORT fOwnerDefaulted) = 0;
    virtual HRESULT WINAPI get_Group(WCHAR **retval) = 0;
    virtual HRESULT WINAPI put_Group(WCHAR *bstrGroup) = 0;
    virtual HRESULT WINAPI get_GroupDefaulted(SHORT *retval) = 0;
    virtual HRESULT WINAPI put_GroupDefaulted(SHORT fGroupDefaulted) = 0;
    virtual HRESULT WINAPI get_DiscretionaryAcl(IDispatch_ads **retval) = 0;
    virtual HRESULT WINAPI put_DiscretionaryAcl(IDispatch_ads *pDiscretionaryAcl) = 0;
    virtual HRESULT WINAPI get_DaclDefaulted(SHORT *retval) = 0;
    virtual HRESULT WINAPI put_DaclDefaulted(SHORT fDaclDefaulted) = 0;
    virtual HRESULT WINAPI get_SystemAcl(IDispatch_ads **retval) = 0;
    virtual HRESULT WINAPI put_SystemAcl(IDispatch_ads *pSystemAcl) = 0;
    virtual HRESULT WINAPI get_SaclDefaulted(SHORT *retval) = 0;
    virtual HRESULT WINAPI put_SaclDefaulted(SHORT fSaclDefaulted) = 0;
    virtual HRESULT WINAPI CopySecurityDescriptor(IDispatch_ads **ppSecurityDescriptor) = 0;
};

static pthread_mutex_t g_ads_sd_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<void *> g_ads_sd_live;

static bool ads_read_bstr(const WCHAR *s, std::u16string &out)
{
    return tt_peek_guest_wstr(s, out, true);
}

static void *ads_probe_com_slot(void *o, size_t slot)
{
    void *vt = nullptr;
    if (!o || !tt_mem_readable(o, sizeof(void *)) || !tt_probe_peek_copy(&vt, o, sizeof(vt)) || !vt)
        return nullptr;
    size_t vbytes = 0;
    if (slot >= SIZE_MAX / sizeof(void *) || !tt::checked_mul(slot + 1, sizeof(void *), &vbytes) ||
        !tt_mem_readable(vt, vbytes))
        return nullptr;
    void *fn = nullptr;
    if (!tt_probe_peek_copy(&fn, static_cast<const uint8_t *>(vt) + slot * sizeof(void *), sizeof(fn)))
        return nullptr;
    return tt_code_callable(fn) ? fn : nullptr;
}

static bool probe_com_vtable(void *p)
{
    return tt_probe_com_iface(p, 3, true);
}

struct ADsSecurityDescriptorObj final : IADsSecurityDescriptor_ {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    LONG revision_ = 1;
    LONG control_ = 0x8000; /* SE_SELF_RELATIVE */
    std::u16string owner_;
    std::u16string group_;
    std::vector<BYTE> raw_sd_;
    tt::ComBoxNode<IDispatch_ads> *dacl_ = nullptr;
    tt::ComBoxNode<IDispatch_ads> *sacl_ = nullptr;
    static void release_acl_node(void *x) { if (x && !tt_unwind_ending) static_cast<tt::ComBoxNode<IDispatch_ads> *>(x)->release(); }

    ADsSecurityDescriptorObj() = default;
    bool publish() {
        tt::SysvScopedLock lk(g_ads_sd_mu);
        if (!tt::try_hash_insert_probe(g_ads_sd_live)) return false;
        g_ads_sd_live.insert(static_cast<IADsSecurityDescriptor_ *>(this));
        return true;
    }
    void unpublish() {
        tt::SysvScopedLock lk(g_ads_sd_mu);
        g_ads_sd_live.erase(static_cast<IADsSecurityDescriptor_ *>(this));
    }
    ~ADsSecurityDescriptorObj() {
        unpublish();
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p) {
        auto *self = static_cast<ADsSecurityDescriptorObj *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        tt::UnwindUndo retry(self, destroy);
        tt::ComBoxNode<IDispatch_ads> *d = nullptr;
        { tt::SysvScopedLock lk(self->mu_); d = self->dacl_; self->dacl_ = nullptr; }
        if (d) d->release();
        tt::ComBoxNode<IDispatch_ads> *s = nullptr;
        { tt::SysvScopedLock lk(self->mu_); s = self->sacl_; self->sacl_ = nullptr; }
        if (s) s->release();
        retry.end();
        delete self;
    }

    bool init_from_sd(const BYTE *sd, DWORD sd_len) {
        sd_view v{};
        if (!tt_sec::view_sd((const SD_ *)sd, sd_len, v)) return false;
        std::vector<BYTE> norm = tt_sec::build_sd(v, 0xFu);
        if (norm.empty()) return false;
        revision_ = sd[0];
        control_ = (LONG)(v.ctrl | 0x8000u);
        owner_ = v.part[0] ? tt_sid_format_u16(v.part[0], tt_sid_byte_len(v.part[0])) : std::u16string{};
        group_ = v.part[1] ? tt_sid_format_u16(v.part[1], tt_sid_byte_len(v.part[1])) : std::u16string{};
        raw_sd_ = std::move(norm);
        return true;
    }

    std::vector<BYTE> export_sd(DWORD info) {
        std::vector<BYTE> raw;
        LONG ctrl = 0;
        std::u16string ow, gr;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_vec_grow(raw, raw_sd_.size()) ||
                !tt::try_str_reserve(ow, owner_.size()) ||
                !tt::try_str_reserve(gr, group_.size()))
                return {};
            raw = raw_sd_;
            ctrl = control_;
            ow = owner_;
            gr = group_;
        }
        sd_view v{};
        if (!raw.empty()) tt_sec::view_sd((const SD_ *)raw.data(), raw.size(), v);
        v.ctrl = (WORD)(ctrl | 0x8000u);
        tt_sec::sid_buf ow_buf{}, gr_buf{};
        if (!ow.empty()) {
            std::string a;
            if (!tt::try_str_reserve(a, ow.size())) return {};
            for (char16_t c : ow) a.push_back(c < 0x80 ? (char)c : '?');
            const char *p = a.c_str();
            if (tt_sec::sddl_sid(p, &ow_buf)) v.part[0] = ow_buf.b;
        }
        if (!gr.empty()) {
            std::string a;
            if (!tt::try_str_reserve(a, gr.size())) return {};
            for (char16_t c : gr) a.push_back(c < 0x80 ? (char)c : '?');
            const char *p = a.c_str();
            if (tt_sec::sddl_sid(p, &gr_buf)) v.part[1] = gr_buf.b;
        }
        DWORD what = info ? (info & 0xFu) : 0xFu;
        return tt_sec::build_sd(v, what);
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt_com_qi_publish(ppv, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(riid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IDispatch_ads_ || g == IID_IADsSecurityDescriptor_) {
            AddRef();
            return tt_com_qi_publish_ref(ppv, static_cast<IADsSecurityDescriptor_ *>(this), static_cast<IADsSecurityDescriptor_ *>(this));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (!r) TT_COM_COLD(destroy(this));
        return r;
    }

    HRESULT WINAPI GetTypeInfoCount(UINT *pctinfo) override {
        if (!pctinfo || !tt_mem_writable(pctinfo, sizeof(UINT))) return E_POINTER;
        *pctinfo = 0;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT, DWORD, void **ppTInfo) override {
        if (ppTInfo && tt_mem_writable(ppTInfo, sizeof(void *))) *ppTInfo = nullptr;
        return (HRESULT)0x8002000B; /* DISP_E_BADINDEX */
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT cNames, DWORD, LONG *rgDispId) override {
        size_t bytes = 0;
        if (rgDispId && cNames && tt::checked_mul((size_t)cNames, sizeof(LONG), &bytes) &&
            tt_mem_writable(rgDispId, bytes))
            for (UINT i = 0; i < cNames; i++) rgDispId[i] = -1;
        return (HRESULT)0x80020006; /* DISP_E_UNKNOWNNAME */
    }
    HRESULT WINAPI Invoke(LONG, const GUID &, DWORD, WORD, void *, void *, void *, UINT *) override {
        return (HRESULT)0x80020003; /* DISP_E_MEMBERNOTFOUND */
    }

    HRESULT WINAPI get_Revision(LONG *retval) override {
        if (!retval || !tt_mem_writable(retval, sizeof(LONG))) return E_POINTER;
        LONG v = 0;
        { tt::ScopedLock lk(mu_); v = revision_; }
        *retval = v;
        return S_OK;
    }
    HRESULT WINAPI put_Revision(LONG lnRevision) override {
        tt::ScopedLock lk(mu_);
        revision_ = lnRevision;
        return S_OK;
    }
    HRESULT WINAPI get_Control(LONG *retval) override {
        if (!retval || !tt_mem_writable(retval, sizeof(LONG))) return E_POINTER;
        LONG v = 0;
        { tt::ScopedLock lk(mu_); v = control_; }
        *retval = v;
        return S_OK;
    }
    HRESULT WINAPI put_Control(LONG lnControl) override {
        tt::ScopedLock lk(mu_);
        control_ = lnControl;
        return S_OK;
    }
    HRESULT WINAPI get_Owner(WCHAR **retval) override {
        if (!retval || !tt_mem_writable(retval, sizeof(WCHAR *))) return E_POINTER;
        *retval = nullptr;
        std::u16string s;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_str_reserve(s, owner_.size())) return E_OUTOFMEMORY;
            s = owner_;
        }
        WCHAR *b = tt_alloc_bstr(s);
        if (!b) return E_OUTOFMEMORY;
        *retval = b;
        return S_OK;
    }
    HRESULT WINAPI put_Owner(WCHAR *bstrOwner) override {
        std::u16string s;
        if (!ads_read_bstr(bstrOwner, s)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        owner_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI get_OwnerDefaulted(SHORT *retval) override {
        if (!retval || !tt_mem_writable(retval, sizeof(SHORT))) return E_POINTER;
        LONG c = 0;
        { tt::ScopedLock lk(mu_); c = control_; }
        *retval = (c & 0x0001) ? -1 : 0;
        return S_OK;
    }
    HRESULT WINAPI put_OwnerDefaulted(SHORT f) override {
        tt::ScopedLock lk(mu_);
        if (f) control_ |= 0x0001; else control_ &= ~0x0001;
        return S_OK;
    }
    HRESULT WINAPI get_Group(WCHAR **retval) override {
        if (!retval || !tt_mem_writable(retval, sizeof(WCHAR *))) return E_POINTER;
        *retval = nullptr;
        std::u16string s;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_str_reserve(s, group_.size())) return E_OUTOFMEMORY;
            s = group_;
        }
        WCHAR *b = tt_alloc_bstr(s);
        if (!b) return E_OUTOFMEMORY;
        *retval = b;
        return S_OK;
    }
    HRESULT WINAPI put_Group(WCHAR *bstrGroup) override {
        std::u16string s;
        if (!ads_read_bstr(bstrGroup, s)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        group_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI get_GroupDefaulted(SHORT *retval) override {
        if (!retval || !tt_mem_writable(retval, sizeof(SHORT))) return E_POINTER;
        LONG c = 0;
        { tt::ScopedLock lk(mu_); c = control_; }
        *retval = (c & 0x0002) ? -1 : 0;
        return S_OK;
    }
    HRESULT WINAPI put_GroupDefaulted(SHORT f) override {
        tt::ScopedLock lk(mu_);
        if (f) control_ |= 0x0002; else control_ &= ~0x0002;
        return S_OK;
    }
    HRESULT WINAPI get_DiscretionaryAcl(IDispatch_ads **retval) override {
        if (!retval || !tt_mem_writable(retval, sizeof(void *))) return E_POINTER;
        *retval = nullptr;
        tt::ComBoxNode<IDispatch_ads> *ref = nullptr;
        { tt::SysvScopedLock lk(mu_); ref = dacl_; if (ref) ref->pin(); }
        if (!ref) return S_OK;
        tt::UnwindUndo undo(ref, release_acl_node);
        IDispatch_ads *p = ref->ptr;
        HRESULT hr = S_OK;
        if (p) {
            { tt::AppCall app; p->AddRef(); }
            if (!tt_probe_poke_copy(retval, &p, sizeof(p))) {
                tt::com_release_safe(p);
                hr = E_POINTER;
            }
        }
        undo.end();
        ref->release();
        return hr;
    }
    HRESULT WINAPI put_DiscretionaryAcl(IDispatch_ads *p) override {
        tt::SelfPin<ADsSecurityDescriptorObj> self_pin(this);
        tt::ComBoxNode<IDispatch_ads> *next = nullptr;
        if (p) {
            if (!probe_com_vtable(p)) return E_INVALIDARG;
            { tt::AppCall app; p->AddRef(); }
            next = tt::ComBoxNode<IDispatch_ads>::adopt(p);
            if (!next) { tt::com_release_safe(p); return E_OUTOFMEMORY; }
        }
        tt::ComBoxNode<IDispatch_ads> *old = nullptr;
        { tt::SysvScopedLock lk(mu_); old = dacl_; dacl_ = next; }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI get_DaclDefaulted(SHORT *retval) override {
        if (!retval || !tt_mem_writable(retval, sizeof(SHORT))) return E_POINTER;
        LONG c = 0;
        { tt::ScopedLock lk(mu_); c = control_; }
        *retval = (c & 0x0008) ? -1 : 0;
        return S_OK;
    }
    HRESULT WINAPI put_DaclDefaulted(SHORT f) override {
        tt::ScopedLock lk(mu_);
        if (f) control_ |= 0x0008; else control_ &= ~0x0008;
        return S_OK;
    }
    HRESULT WINAPI get_SystemAcl(IDispatch_ads **retval) override {
        if (!retval || !tt_mem_writable(retval, sizeof(void *))) return E_POINTER;
        *retval = nullptr;
        tt::ComBoxNode<IDispatch_ads> *ref = nullptr;
        { tt::SysvScopedLock lk(mu_); ref = sacl_; if (ref) ref->pin(); }
        if (!ref) return S_OK;
        tt::UnwindUndo undo(ref, release_acl_node);
        IDispatch_ads *p = ref->ptr;
        HRESULT hr = S_OK;
        if (p) {
            { tt::AppCall app; p->AddRef(); }
            if (!tt_probe_poke_copy(retval, &p, sizeof(p))) {
                tt::com_release_safe(p);
                hr = E_POINTER;
            }
        }
        undo.end();
        ref->release();
        return hr;
    }
    HRESULT WINAPI put_SystemAcl(IDispatch_ads *p) override {
        tt::SelfPin<ADsSecurityDescriptorObj> self_pin(this);
        tt::ComBoxNode<IDispatch_ads> *next = nullptr;
        if (p) {
            if (!probe_com_vtable(p)) return E_INVALIDARG;
            { tt::AppCall app; p->AddRef(); }
            next = tt::ComBoxNode<IDispatch_ads>::adopt(p);
            if (!next) { tt::com_release_safe(p); return E_OUTOFMEMORY; }
        }
        tt::ComBoxNode<IDispatch_ads> *old = nullptr;
        { tt::SysvScopedLock lk(mu_); old = sacl_; sacl_ = next; }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI get_SaclDefaulted(SHORT *retval) override {
        if (!retval || !tt_mem_writable(retval, sizeof(SHORT))) return E_POINTER;
        LONG c = 0;
        { tt::ScopedLock lk(mu_); c = control_; }
        *retval = (c & 0x0020) ? -1 : 0;
        return S_OK;
    }
    HRESULT WINAPI put_SaclDefaulted(SHORT f) override {
        tt::ScopedLock lk(mu_);
        if (f) control_ |= 0x0020; else control_ &= ~0x0020;
        return S_OK;
    }
    HRESULT WINAPI CopySecurityDescriptor(IDispatch_ads **pp) override {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        auto *c = new (std::nothrow) ADsSecurityDescriptorObj();
        if (!c) return E_OUTOFMEMORY;
        tt::ComBoxNode<IDispatch_ads> *d = nullptr, *s = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            c->revision_ = revision_;
            c->control_ = control_;
            c->owner_ = owner_;
            c->group_ = group_;
            c->raw_sd_ = raw_sd_;
            d = dacl_; if (d) d->pin();
            s = sacl_; if (s) s->pin();
        }
        c->dacl_ = d;
        c->sacl_ = s;
        if (!c->publish()) {
            c->Release();
            return E_OUTOFMEMORY;
        }
        IDispatch_ads *out_p = static_cast<IDispatch_ads *>(c);
        if (!tt_probe_poke_copy(pp, &out_p, sizeof(out_p))) {
            c->Release();
            return E_POINTER;
        }
        return S_OK;
    }
};

static ADsSecurityDescriptorObj *pin_tracked_ads_sd(void *p)
{
    if (!p) return nullptr;
    tt::SysvScopedLock lk(g_ads_sd_mu);
    if (!g_ads_sd_live.count(p)) return nullptr;
    auto *obj = static_cast<ADsSecurityDescriptorObj *>(static_cast<IADsSecurityDescriptor_ *>(p));
    ULONG cur = obj->ref_.load(std::memory_order_relaxed);
    while (cur > 0) {
        if (obj->ref_.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_relaxed))
            return obj;
    }
    return nullptr;
}

} /* namespace tt_activeds */

namespace {

constexpr HRESULT E_ADS_BAD_PATHNAME = (HRESULT)0x80005000;
constexpr HRESULT E_ADS_BAD_PARAMETER = (HRESULT)0x80005008;
constexpr DWORD ADS_SECURE_AUTHENTICATION = 1;

#define TT_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

typedef WCHAR *BSTR_;
struct VARIANT_ { USHORT vt, r1, r2, r3; union { LONG lVal; ULONG ulVal; SHORT iVal; USHORT uiVal; BYTE bVal; SHORT boolVal; double dblVal; int64_t llVal; uint64_t ullVal; BSTR_ bstrVal; void *parray; void *byref; struct { void *a, *b; } rec; }; };
static_assert(sizeof(VARIANT_) == (TT_64 ? 24 : 16));

/* ADSVALUE / ADSTYPE layout matching Windows iads.h on both x64 and i386 (24 bytes, union at offset 8) */
constexpr DWORD ADSTYPE_INVALID_ = 0;
constexpr DWORD ADSTYPE_DN_STRING_ = 1;
constexpr DWORD ADSTYPE_CASE_EXACT_STRING_ = 2;
constexpr DWORD ADSTYPE_CASE_IGNORE_STRING_ = 3;
constexpr DWORD ADSTYPE_PRINTABLE_STRING_ = 4;
constexpr DWORD ADSTYPE_NUMERIC_STRING_ = 5;
constexpr DWORD ADSTYPE_BOOLEAN_ = 6;
constexpr DWORD ADSTYPE_INTEGER_ = 7;
constexpr DWORD ADSTYPE_OCTET_STRING_ = 8;
constexpr DWORD ADSTYPE_UTC_TIME_ = 9;
constexpr DWORD ADSTYPE_LARGE_INTEGER_ = 10;
constexpr DWORD ADSTYPE_PROV_SPECIFIC_ = 11;
constexpr DWORD ADSTYPE_OBJECT_CLASS_ = 12;
constexpr DWORD ADSTYPE_NT_SECURITY_DESCRIPTOR_ = 25;

struct SYSTEMTIME_ { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };
struct ADS_OCTET_STRING_ { DWORD dwLength; BYTE *lpValue; };
struct ADSVALUE_ {
    DWORD dwType;
    DWORD _pad;
    union {
        WCHAR *strVal;
        DWORD Boolean;
        LONG Integer;
        ADS_OCTET_STRING_ OctetString;
        SYSTEMTIME_ UTCTime;
        int64_t LargeInteger;
        BYTE raw[16];
    };
};
static_assert(sizeof(ADSVALUE_) == 24);
static_assert(__builtin_offsetof(ADSVALUE_, Integer) == 8);

TT_GUID(IID_IEnumVARIANT, 0x00020404, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IADsOpenDSObject, 0xddf2891e, 0x0f9c, 0x11d0, 0x8a, 0xd4, 0x00, 0xc0, 0x4f, 0xd8, 0xd5, 0x03);

/* the interfaces' slots this file calls (IUnknown 0-2, IDispatch 3-6) */
typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
typedef ULONG (WINAPI *rel_t)(void *);
HRESULT com_qi(void *o, const GUID &iid, void **out)
{
    void *fn = tt_activeds::ads_probe_com_slot(o, 0);
    if (!fn) return E_INVALIDARG;
    struct QiStage { GUID iid; void *out; };
    auto *st = static_cast<QiStage *>(tt_heap_alloc(sizeof(QiStage), true));
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_undo(st, tt_heap_free);
    st->iid = iid;
    st->out = nullptr;
    HRESULT hr;
    {
        tt::AppCall app;
        hr = ((qi_t)fn)(o, &st->iid, &st->out);
    }
    *out = st->out;
    st_undo.end();
    tt_heap_free(st);
    return hr;
}
ULONG com_release(void *o)
{
    void *fn = tt_activeds::ads_probe_com_slot(o, 2);
    if (!fn) return 0;
    tt::AppCall app;
    return ((rel_t)fn)(o);
}

/* the last ADSI error of this thread (ADsSetLastError / ADsGetLastError): allocated on demand and freed at thread exit */
struct LastError { DWORD err = 0; std::u16string text, provider; };
pthread_key_t last_error_key;
pthread_once_t last_error_once = PTHREAD_ONCE_INIT;
bool last_error_key_ok = false;
void last_error_dtor(void *p) { delete static_cast<LastError *>(p); }
void last_error_key_init() { last_error_key_ok = (pthread_key_create(&last_error_key, last_error_dtor) == 0); }
LastError *last_error_get(bool create)
{
    pthread_once(&last_error_once, last_error_key_init);
    if (!last_error_key_ok) return nullptr;
    auto *p = static_cast<LastError *>(pthread_getspecific(last_error_key));
    if (!p && create) {
        p = new (std::nothrow) LastError();
        if (!p) return nullptr;
        if (pthread_setspecific(last_error_key, p) != 0) { delete p; return nullptr; }
    }
    return p;
}

void copy_trunc(WCHAR *dst, size_t n, const WCHAR *src)
{
    size_t i = 0;
    for (; src && src[i] && i + 1 < n; i++) dst[i] = src[i];
    if (n) dst[i] = 0;
}

} // namespace

/* AllocADsMem: zeroed LocalAlloc memory (FreeADsMem, or LocalFree) */
static WINAPI void *tt_AllocADsMem(DWORD cb)
{
    return tt_local_alloc(cb, true);
}
static WINAPI BOOL tt_FreeADsMem(void *p)
{
    return !tt_LocalFree(p);
}
/* ReallocADsMem: a new block of cbNew bytes with the first min(cbOld, cbNew) of the old one; the old block is freed
 * on success only */
static WINAPI void *tt_ReallocADsMem(void *old, DWORD cb_old, DWORD cb_new)
{
    DWORD copy_n = cb_old < cb_new ? cb_old : cb_new;
    if (old && copy_n && !tt_mem_readable(old, copy_n)) return nullptr;
    void *n = tt_AllocADsMem(cb_new);
    if (!n) return nullptr;
    if (old) { if (copy_n) memcpy(n, old, copy_n); tt_FreeADsMem(old); }
    return n;
}
static WINAPI WCHAR *tt_AllocADsStr(const WCHAR *s)
{
    if (!s) return nullptr;
    size_t slen = 0, chars = 0, n = 0;
    if (!tt_safe_cwcsnlen(s, (size_t)(UINT32_MAX / sizeof(WCHAR)), &slen)) return nullptr;
    if (!tt::checked_add(slen, (size_t)1, &chars) || !tt::checked_mul(chars, sizeof(WCHAR), &n) || n > UINT32_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    WCHAR *r = (WCHAR *)tt_AllocADsMem((DWORD)n);
    if (!r) return nullptr;
    if (slen && !tt_peek_copy(r, s, slen * sizeof(WCHAR))) {
        tt_FreeADsMem(r);
        return nullptr;
    }
    r[slen] = 0;
    return r;
}
static WINAPI BOOL tt_FreeADsStr(WCHAR *s) { return s ? tt_FreeADsMem(s) : FALSE; }
/* *pp becomes a copy of s (NULL: none), the old string is freed; FALSE (nothing changed) when the copy fails */
static WINAPI BOOL tt_ReallocADsStr(WCHAR **pp, const WCHAR *s)
{
    if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return FALSE;
    WCHAR *old = nullptr;
    memcpy(&old, pp, sizeof(old));
    WCHAR *n = tt_AllocADsStr(s);
    if (s && !n) return FALSE;
    if (old) tt_FreeADsStr(old);
    memcpy(pp, &n, sizeof(n));
    return TRUE;
}

static WINAPI void tt_ADsSetLastError(DWORD err, const WCHAR *text, const WCHAR *provider)
{
    LastError *le = last_error_get(true);
    if (!le) return;
    le->err = err;
    if (!tt_peek_guest_wstr(text, le->text, true)) le->text.clear();
    if (!tt_peek_guest_wstr(provider, le->provider, true)) le->provider.clear();
}
static WINAPI HRESULT tt_ADsGetLastError(DWORD *err, WCHAR *text, DWORD text_len, WCHAR *provider, DWORD provider_len)
{
    if (!err && !text && !provider) return E_POINTER;
    if (!err || (text_len && !text) || (provider_len && !provider)) return E_ADS_BAD_PARAMETER;
    if (!tt_mem_writable(err, sizeof(*err))) return E_POINTER;
    if (text && text_len && !tt_probe_write_array(text, text_len, sizeof(WCHAR))) return E_POINTER;
    if (provider && provider_len && !tt_probe_write_array(provider, provider_len, sizeof(WCHAR))) return E_POINTER;
    static const WCHAR none[1] = { 0 };
    LastError *le = last_error_get(false);
    DWORD e = le ? le->err : 0;
    memcpy(err, &e, sizeof(e));
    if (text && text_len) copy_trunc(text, text_len, le ? (const WCHAR *)le->text.c_str() : none);
    if (provider && provider_len) copy_trunc(provider, provider_len, le ? (const WCHAR *)le->provider.c_str() : none);
    return S_OK;
}

/* RFC 2254 LDAP filter escaping: printable ASCII literal, control/special/non-ASCII as "\XX" uppercase hex; FreeADsMem frees it */
static WINAPI HRESULT tt_ADsEncodeBinaryData(const BYTE *src, DWORD len, WCHAR **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || (len && (!src || !tt_mem_readable(src, len)))) return E_ADS_BAD_PARAMETER;
    size_t chars = 0, bytes = 0;
    if (!tt::checked_mul((size_t)len, (size_t)3, &chars) ||
        !tt::checked_add(chars, (size_t)1, &chars) ||
        !tt::checked_mul(chars, sizeof(WCHAR), &bytes) ||
        bytes > UINT32_MAX)
        return E_OUTOFMEMORY;
    WCHAR *r = (WCHAR *)tt_AllocADsMem((DWORD)bytes);
    if (!r) return E_OUTOFMEMORY;
    static const char hex[] = "0123456789ABCDEF";
    size_t pos = 0;
    for (size_t i = 0; i < (size_t)len; i++) {
        BYTE b = src[i];
        if (b < 0x20 || b >= 0x7F || b == '\\' || b == '*' || b == '(' || b == ')') {
            r[pos++] = '\\';
            r[pos++] = (WCHAR)hex[b >> 4];
            r[pos++] = (WCHAR)hex[b & 15];
        } else {
            r[pos++] = (WCHAR)b;
        }
    }
    r[pos] = 0;
    *out = r;
    return S_OK;
}

static int hex_nibble_or_zero(WCHAR c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
}

static WINAPI HRESULT tt_ADsDecodeBinaryData(const WCHAR *src, BYTE **out, ULONG *out_len)
{
    if (!out || !out_len || !tt_mem_writable(out, sizeof(*out)) || !tt_mem_writable(out_len, sizeof(*out_len)))
        return E_ADS_BAD_PARAMETER;
    *out = nullptr;
    *out_len = 0;
    if (!src) return E_ADS_BAD_PARAMETER;
    size_t slen = 0;
    if (!tt_safe_cwcsnlen(src, SIZE_MAX / sizeof(WCHAR), &slen)) return E_ADS_BAD_PARAMETER;
    tt::Malloc<WCHAR> snap(slen ? (WCHAR *)malloc(slen * sizeof(WCHAR)) : nullptr);
    if (slen && !snap) return E_OUTOFMEMORY;
    if (slen && !tt_peek_copy(snap.get(), src, slen * sizeof(WCHAR))) return E_ADS_BAD_PARAMETER;
    tt::TryBuf decoded;
    for (size_t i = 0; i < slen; i++) {
        WCHAR c = snap[i];
        BYTE b = 0;
        if (c == '\\') {
            /* Win11 decodes non-hex nibbles as 0; stay strictly within slen (never overread past NUL). */
            int hi = (i + 1 < slen) ? hex_nibble_or_zero(snap[i + 1]) : 0;
            int lo = (i + 2 < slen) ? hex_nibble_or_zero(snap[i + 2]) : 0;
            b = (BYTE)((hi << 4) | lo);
            if (!decoded.append(&b, 1)) return E_OUTOFMEMORY;
            if (i + 2 >= slen) break;
            i += 2;
        } else {
            b = (BYTE)(c & 0xFFu);
            if (!decoded.append(&b, 1)) return E_OUTOFMEMORY;
        }
    }
    if (decoded.size() > UINT32_MAX) return E_OUTOFMEMORY;
    DWORD alloc_sz = (DWORD)(decoded.size() == 0 ? 1 : decoded.size());
    BYTE *buf = (BYTE *)tt_AllocADsMem(alloc_sz);
    if (!buf) return E_OUTOFMEMORY;
    if (decoded.size()) memcpy(buf, decoded.data(), decoded.size());
    *out = buf;
    *out_len = (ULONG)decoded.size();
    return S_OK;
}

static bool ads_is_string_type(DWORD t)
{
    return t == ADSTYPE_DN_STRING_ || t == ADSTYPE_CASE_EXACT_STRING_ ||
           t == ADSTYPE_CASE_IGNORE_STRING_ || t == ADSTYPE_PRINTABLE_STRING_ ||
           t == ADSTYPE_NUMERIC_STRING_ || t == ADSTYPE_OBJECT_CLASS_;
}

static bool ads_is_octet_type(DWORD t)
{
    return t == ADSTYPE_OCTET_STRING_ || t == ADSTYPE_PROV_SPECIFIC_ ||
           t == ADSTYPE_NT_SECURITY_DESCRIPTOR_;
}

static WINAPI void tt_AdsFreeAdsValues(ADSVALUE_ *vals, DWORD count)
{
    if (!vals || !count) return;
    if ((uint64_t)count > (uint64_t)SIZE_MAX / sizeof(ADSVALUE_) || !tt_mem_writable(vals, (size_t)count * sizeof(ADSVALUE_)))
        return;
    for (DWORD i = 0; i < count; i++) {
        if (ads_is_string_type(vals[i].dwType) && vals[i].strVal) {
            tt_FreeADsStr(vals[i].strVal);
            vals[i].strVal = nullptr;
        } else if (ads_is_octet_type(vals[i].dwType) && vals[i].OctetString.lpValue) {
            tt_FreeADsMem(vals[i].OctetString.lpValue);
            vals[i].OctetString.lpValue = nullptr;
            vals[i].OctetString.dwLength = 0;
        }
        vals[i].dwType = ADSTYPE_INVALID_;
    }
}

static HRESULT single_ads_to_variant(const ADSVALUE_ &av, VARIANT_ &v)
{
    memset(&v, 0, sizeof v);
    switch (av.dwType) {
    case ADSTYPE_DN_STRING_:
    case ADSTYPE_CASE_EXACT_STRING_:
    case ADSTYPE_CASE_IGNORE_STRING_:
    case ADSTYPE_PRINTABLE_STRING_:
    case ADSTYPE_NUMERIC_STRING_:
    case ADSTYPE_OBJECT_CLASS_: {
        size_t slen = 0;
        if (av.strVal && !tt_safe_cwcsnlen(av.strVal, (size_t)(UINT32_MAX / sizeof(WCHAR)), &slen)) return E_ADS_BAD_PARAMETER;
        v.vt = VT_BSTR;
        v.bstrVal = av.strVal ? tt_SysAllocString(av.strVal) : tt_SysAllocString((const WCHAR *)u"");
        return v.bstrVal ? S_OK : E_OUTOFMEMORY;
    }
    case ADSTYPE_BOOLEAN_:
        v.vt = VT_BOOL;
        v.boolVal = av.Boolean ? (SHORT)-1 : (SHORT)0;
        return S_OK;
    case ADSTYPE_INTEGER_:
        v.vt = VT_I4;
        v.lVal = av.Integer;
        return S_OK;
    case ADSTYPE_LARGE_INTEGER_:
        v.vt = VT_I8;
        v.llVal = av.LargeInteger;
        return S_OK;
    case ADSTYPE_UTC_TIME_: {
        auto st2vt = TT_API("oleaut32", "SystemTimeToVariantTime", INT (WINAPI *)(const SYSTEMTIME_ *, double *));
        double dt = 0.0;
        if (st2vt && st2vt(&av.UTCTime, &dt)) {
            v.vt = VT_DATE;
            v.dblVal = dt;
            return S_OK;
        }
        v.vt = VT_DATE;
        v.dblVal = 0.0;
        return S_OK;
    }
    case ADSTYPE_OCTET_STRING_:
    case ADSTYPE_PROV_SPECIFIC_:
    case ADSTYPE_NT_SECURITY_DESCRIPTOR_: {
        auto create = TT_API("oleaut32", "SafeArrayCreateVector", void *(WINAPI *)(USHORT, LONG, ULONG));
        auto access = TT_API("oleaut32", "SafeArrayAccessData", HRESULT (WINAPI *)(void *, void **));
        auto unaccess = TT_API("oleaut32", "SafeArrayUnaccessData", HRESULT (WINAPI *)(void *));
        auto destroy = TT_API("oleaut32", "SafeArrayDestroy", HRESULT (WINAPI *)(void *));
        if (!create || !access || !unaccess || !destroy) return E_FAIL;
        DWORD n = av.OctetString.dwLength;
        if (n && (!av.OctetString.lpValue || !tt_mem_readable(av.OctetString.lpValue, n))) return E_ADS_BAD_PARAMETER;
        void *sa = create(VT_UI1, 0, n);
        if (!sa) return E_OUTOFMEMORY;
        if (n) {
            void *data = nullptr;
            HRESULT hr = access(sa, &data);
            if (hr != S_OK) { destroy(sa); return hr; }
            memcpy(data, av.OctetString.lpValue, n);
            unaccess(sa);
        }
        v.vt = VT_ARRAY | VT_UI1;
        v.parray = sa;
        return S_OK;
    }
    default:
        return E_ADS_BAD_PARAMETER;
    }
}

static WINAPI HRESULT tt_PropVariantToAdsType(VARIANT_ *vars, DWORD count, ADSVALUE_ **out_vals, DWORD *out_count)
{
    if (!out_vals || !out_count || !tt_mem_writable(out_vals, sizeof(*out_vals)) || !tt_mem_writable(out_count, sizeof(*out_count)))
        return E_ADS_BAD_PARAMETER;
    *out_vals = nullptr;
    *out_count = 0;
    if (!count) return S_OK;
    if (!vars || (uint64_t)count > (uint64_t)SIZE_MAX / sizeof(VARIANT_) || !tt_mem_readable(vars, (size_t)count * sizeof(VARIANT_)))
        return E_ADS_BAD_PARAMETER;
    size_t arr_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(ADSVALUE_), &arr_bytes) || arr_bytes > UINT32_MAX)
        return E_OUTOFMEMORY;

    ADSVALUE_ *arr = (ADSVALUE_ *)tt_AllocADsMem((DWORD)arr_bytes);
    if (!arr) return E_OUTOFMEMORY;

    for (DWORD i = 0; i < count; i++) {
        const VARIANT_ &v = vars[i];
        switch (v.vt) {
        case VT_BSTR: {
            size_t blen = 0;
            if (v.bstrVal && !tt_safe_cwcsnlen(v.bstrVal, (size_t)(UINT32_MAX / sizeof(WCHAR)), &blen)) {
                tt_AdsFreeAdsValues(arr, i); tt_FreeADsMem(arr); return E_ADS_BAD_PARAMETER;
            }
            arr[i].dwType = ADSTYPE_CASE_IGNORE_STRING_;
            arr[i].strVal = tt_AllocADsStr(v.bstrVal ? v.bstrVal : (const WCHAR *)u"");
            if (!arr[i].strVal) { tt_AdsFreeAdsValues(arr, i); tt_FreeADsMem(arr); return E_OUTOFMEMORY; }
            break;
        }
        case VT_BOOL:
            arr[i].dwType = ADSTYPE_BOOLEAN_;
            arr[i].Boolean = v.boolVal ? 1u : 0u;
            break;
        case VT_I4:
        case VT_UI4:
            arr[i].dwType = ADSTYPE_INTEGER_;
            arr[i].Integer = v.lVal;
            break;
        case VT_I2:
            arr[i].dwType = ADSTYPE_INTEGER_;
            arr[i].Integer = (LONG)v.iVal;
            break;
        case VT_UI1:
            arr[i].dwType = ADSTYPE_INTEGER_;
            arr[i].Integer = (LONG)v.bVal;
            break;
        case VT_I8:
        case VT_UI8:
            arr[i].dwType = ADSTYPE_LARGE_INTEGER_;
            arr[i].LargeInteger = v.llVal;
            break;
        case VT_DATE: {
            arr[i].dwType = ADSTYPE_UTC_TIME_;
            auto vt2st = TT_API("oleaut32", "VariantTimeToSystemTime", INT (WINAPI *)(double, SYSTEMTIME_ *));
            if (vt2st) vt2st(v.dblVal, &arr[i].UTCTime);
            break;
        }
        case (VT_ARRAY | VT_UI1): {
            if (!v.parray) { tt_AdsFreeAdsValues(arr, i); tt_FreeADsMem(arr); return E_ADS_BAD_PARAMETER; }
            auto lbound = TT_API("oleaut32", "SafeArrayGetLBound", HRESULT (WINAPI *)(void *, UINT, LONG *));
            auto ubound = TT_API("oleaut32", "SafeArrayGetUBound", HRESULT (WINAPI *)(void *, UINT, LONG *));
            auto access = TT_API("oleaut32", "SafeArrayAccessData", HRESULT (WINAPI *)(void *, void **));
            auto unaccess = TT_API("oleaut32", "SafeArrayUnaccessData", HRESULT (WINAPI *)(void *));
            if (!lbound || !ubound || !access || !unaccess) { tt_AdsFreeAdsValues(arr, i); tt_FreeADsMem(arr); return E_FAIL; }
            LONG lb = 0, ub = -1;
            if (lbound(v.parray, 1, &lb) != S_OK || ubound(v.parray, 1, &ub) != S_OK) {
                tt_AdsFreeAdsValues(arr, i); tt_FreeADsMem(arr); return E_ADS_BAD_PARAMETER;
            }
            int64_t diff = (int64_t)ub - (int64_t)lb + 1;
            if (diff < 0 || (uint64_t)diff > (uint64_t)UINT32_MAX) {
                tt_AdsFreeAdsValues(arr, i); tt_FreeADsMem(arr); return E_ADS_BAD_PARAMETER;
            }
            DWORD n = (DWORD)diff;
            BYTE *dst = n ? (BYTE *)tt_AllocADsMem(n) : nullptr;
            if (n && !dst) { tt_AdsFreeAdsValues(arr, i); tt_FreeADsMem(arr); return E_OUTOFMEMORY; }
            if (n) {
                void *src = nullptr;
                if (access(v.parray, &src) != S_OK) { tt_FreeADsMem(dst); tt_AdsFreeAdsValues(arr, i); tt_FreeADsMem(arr); return E_FAIL; }
                memcpy(dst, src, n);
                unaccess(v.parray);
            }
            arr[i].dwType = ADSTYPE_OCTET_STRING_;
            arr[i].OctetString.dwLength = n;
            arr[i].OctetString.lpValue = dst;
            break;
        }
        default:
            tt_AdsFreeAdsValues(arr, i);
            tt_FreeADsMem(arr);
            return E_ADS_BAD_PARAMETER;
        }
    }
    *out_vals = arr;
    *out_count = count;
    return S_OK;
}

static WINAPI HRESULT tt_PropVariantToAdsType2(VARIANT_ *vars, DWORD count, ADSVALUE_ **out_vals, DWORD *out_count,
    const WCHAR *server, void *creds, DWORD flags, void *reserved)
{
    (void)server; (void)creds; (void)flags; (void)reserved;
    return tt_PropVariantToAdsType(vars, count, out_vals, out_count);
}

static WINAPI HRESULT tt_AdsTypeToPropVariant(ADSVALUE_ *vals, DWORD count, VARIANT_ *out_var)
{
    if (!out_var || !tt_mem_writable(out_var, sizeof(*out_var))) return E_ADS_BAD_PARAMETER;
    if (!count) {
        memset(out_var, 0, sizeof(*out_var));
        out_var->vt = VT_EMPTY;
        return S_OK;
    }
    if (!vals || (uint64_t)count > (uint64_t)SIZE_MAX / sizeof(ADSVALUE_) || !tt_mem_readable(vals, (size_t)count * sizeof(ADSVALUE_)))
        return E_ADS_BAD_PARAMETER;
    if (count == 1) return single_ads_to_variant(vals[0], *out_var);

    auto create = TT_API("oleaut32", "SafeArrayCreateVector", void *(WINAPI *)(USHORT, LONG, ULONG));
    auto put = TT_API("oleaut32", "SafeArrayPutElement", HRESULT (WINAPI *)(void *, LONG *, void *));
    auto destroy = TT_API("oleaut32", "SafeArrayDestroy", HRESULT (WINAPI *)(void *));
    if (!create || !put || !destroy) return E_FAIL;
    void *sa = create(VT_VARIANT, 0, count);
    if (!sa) return E_OUTOFMEMORY;
    for (LONG i = 0; i < (LONG)count; i++) {
        VARIANT_ v = {};
        HRESULT hr = single_ads_to_variant(vals[i], v);
        if (hr == S_OK) hr = put(sa, &i, &v);
        tt_VariantClear((VARIANT *)&v);
        if (hr != S_OK) { destroy(sa); return hr; }
    }
    memset(out_var, 0, sizeof(*out_var));
    out_var->vt = VT_ARRAY | VT_VARIANT;
    out_var->parray = sa;
    return S_OK;
}

static WINAPI HRESULT tt_AdsTypeToPropVariant2(ADSVALUE_ *vals, DWORD count, VARIANT_ *out_var,
    const WCHAR *server, void *creds, DWORD flags, void *reserved)
{
    (void)server; (void)creds; (void)flags; (void)reserved;
    return tt_AdsTypeToPropVariant(vals, count, out_var);
}

static WINAPI HRESULT tt_ConvertSecDescriptorToVariant(const WCHAR *server, void *creds, DWORD flags,
    BYTE *sd, DWORD sd_len, VARIANT_ *out_var)
{
    (void)server; (void)creds; (void)flags;
    VARIANT_ zero_var{};
    if (!out_var || !tt_mem_writable(out_var, sizeof(*out_var)) ||
        !tt_probe_poke_copy(out_var, &zero_var, sizeof(zero_var)))
        return E_ADS_BAD_PARAMETER;
    if (!sd || sd_len < 20 || !tt_mem_readable(sd, sd_len)) return E_ADS_BAD_PARAMETER;
    tt::TryBuf copy;
    if (!copy.resize(sd_len)) return E_OUTOFMEMORY;
    if (!tt_probe_peek_copy(copy.data(), sd, sd_len)) return E_ADS_BAD_PARAMETER;
    auto *obj = new (std::nothrow) tt_activeds::ADsSecurityDescriptorObj();
    if (!obj) return E_OUTOFMEMORY;
    if (!obj->init_from_sd((const BYTE *)copy.data(), (DWORD)copy.size())) {
        obj->Release();
        return E_ADS_BAD_PARAMETER;
    }
    if (!obj->publish()) {
        obj->Release();
        return E_OUTOFMEMORY;
    }
    VARIANT_ res{};
    res.vt = 9 /* VT_DISPATCH */;
    res.byref = static_cast<tt_activeds::IDispatch_ads *>(obj);
    if (!tt_probe_poke_copy(out_var, &res, sizeof(res))) {
        obj->Release();
        return E_ADS_BAD_PARAMETER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_ConvertSecurityDescriptorToSecDes(const WCHAR *server, void *creds, DWORD flags,
    void *secdes_obj, BYTE **out_sd, DWORD *out_len, DWORD info)
{
    (void)server; (void)creds; (void)flags;
    if (!out_sd || !out_len || !tt_mem_writable(out_sd, sizeof(*out_sd)) || !tt_mem_writable(out_len, sizeof(*out_len)))
        return E_ADS_BAD_PARAMETER;
    *out_sd = nullptr;
    *out_len = 0;
    if (!secdes_obj) return E_ADS_BAD_PARAMETER;

    void *qi_obj = nullptr;
    tt_activeds::ADsSecurityDescriptorObj *sd_impl = tt_activeds::pin_tracked_ads_sd(secdes_obj);
    if (!sd_impl && tt_probe_com_iface(secdes_obj, 3, true)) {
        HRESULT qhr = com_qi(secdes_obj, tt_activeds::IID_IADsSecurityDescriptor_, &qi_obj);
        if (qhr == S_OK && qi_obj) {
            sd_impl = tt_activeds::pin_tracked_ads_sd(qi_obj);
        }
    }
    if (!sd_impl) {
        if (qi_obj && tt_activeds::probe_com_vtable(qi_obj))
            com_release(qi_obj);
        return E_ADS_BAD_PARAMETER;
    }

    std::vector<BYTE> bytes = sd_impl->export_sd(info);
    sd_impl->Release();
    if (qi_obj && tt_activeds::probe_com_vtable(qi_obj))
        com_release(qi_obj);
    if (bytes.empty()) return E_FAIL;
    BYTE *mem = (BYTE *)tt_AllocADsMem((DWORD)bytes.size());
    if (!mem) return E_OUTOFMEMORY;
    memcpy(mem, bytes.data(), bytes.size());
    if (!tt_poke(out_sd, mem) || !tt_poke(out_len, (DWORD)bytes.size())) {
        (void)tt_poke(out_sd, (BYTE *)nullptr);
        tt_FreeADsMem(mem);
        return E_POINTER;
    }
    return S_OK;
}

/* a VT_ARRAY | VT_VARIANT of `count` items made by `item` */
template <class F> static HRESULT var_array(DWORD count, VARIANT_ *var, F item)
{
    if (!var || !tt_mem_writable(var, sizeof(*var))) return E_ADS_BAD_PARAMETER;
    memset(var, 0, sizeof *var);
    auto create = TT_API("oleaut32", "SafeArrayCreateVector", void *(WINAPI *)(USHORT, LONG, ULONG));
    auto put = TT_API("oleaut32", "SafeArrayPutElement", HRESULT (WINAPI *)(void *, LONG *, void *));
    auto destroy = TT_API("oleaut32", "SafeArrayDestroy", HRESULT (WINAPI *)(void *));
    void *sa = create(VT_VARIANT, 0, count);
    if (!sa) { tt_set_last_error(ERROR_SUCCESS); return E_FAIL; }
    for (LONG i = 0; i < (LONG)count; i++) {
        VARIANT_ v = {};
        HRESULT hr = item(i, v);
        if (hr == S_OK) hr = put(sa, &i, &v);   /* a copy */
        tt_VariantClear((VARIANT *)&v);
        if (hr != S_OK) { destroy(sa); tt_set_last_error(ERROR_SUCCESS); return hr; }
    }
    var->vt = VT_ARRAY | VT_VARIANT;
    var->parray = sa;
    tt_set_last_error(ERROR_SUCCESS);
    return S_OK;
}
static WINAPI HRESULT tt_ADsBuildVarArrayStr(WCHAR **strs, DWORD count, VARIANT_ *var)
{
    if (count && !strs) return E_ADS_BAD_PARAMETER;
    return var_array(count, var, [&](LONG i, VARIANT_ &v) {
        if (!tt_mem_readable(&strs[i], sizeof(WCHAR *))) return E_ADS_BAD_PARAMETER;
        WCHAR *s = strs[i];
        size_t slen = 0;
        if (s && !tt_safe_cwcsnlen(s, (size_t)(UINT32_MAX / sizeof(WCHAR)), &slen)) return E_ADS_BAD_PARAMETER;
        v.vt = VT_BSTR;
        v.bstrVal = tt_SysAllocString(s);
        return v.bstrVal || !s ? S_OK : E_OUTOFMEMORY;
    });
}
static WINAPI HRESULT tt_ADsBuildVarArrayInt(DWORD *vals, DWORD count, VARIANT_ *var)
{
    if (count && !vals) return E_ADS_BAD_PARAMETER;
    return var_array(count, var, [&](LONG i, VARIANT_ &v) {
        if (!tt_mem_readable(&vals[i], sizeof(DWORD))) return E_ADS_BAD_PARAMETER;
        v.vt = VT_I4;
        v.ulVal = vals[i];
        return S_OK;
    });
}

/* IADsContainer::get__NewEnum (slot 8) and its IEnumVARIANT */
static WINAPI HRESULT tt_ADsBuildEnumerator(void *container, void **out)
{
    if (!container || !out || !tt::com_clear(out)) return E_ADS_BAD_PARAMETER;
    void *fn8 = tt_activeds::ads_probe_com_slot(container, 8);
    if (!fn8) return E_ADS_BAD_PARAMETER;
    void *unk = nullptr;
    HRESULT hr;
    {
        auto *unk_p = static_cast<void **>(tt_heap_alloc(sizeof(void *), true));
        if (!unk_p) return E_OUTOFMEMORY;
        tt::UnwindUndo unk_undo(unk_p, tt_heap_free);
        *unk_p = nullptr;
        {
            tt::AppCall app;
            hr = ((HRESULT (WINAPI *)(void *, void **))fn8)(container, unk_p);
        }
        unk = *unk_p;
        unk_undo.end();
        tt_heap_free(unk_p);
    }
    if (hr != S_OK) return hr;
    if (!unk) return E_FAIL;
    tt::CallRefs refs;
    refs.hold(unk, [](void *p) { com_release(p); });
    void *res = nullptr;
    hr = com_qi(unk, IID_IEnumVARIANT, &res);
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(out, res)) {
        if (res) com_release(res);
        return E_POINTER;
    }
    return hr;
}
static WINAPI HRESULT tt_ADsFreeEnumerator(void *e)
{
    if (!e || !tt_activeds::ads_probe_com_slot(e, 2)) return E_ADS_BAD_PARAMETER;
    com_release(e);
    return S_OK;
}
/* IEnumVARIANT::Next (slot 3) */
static WINAPI HRESULT tt_ADsEnumerateNext(void *e, ULONG n, VARIANT_ *vars, ULONG *fetched)
{
    if (!e || (n && (!vars || !tt_probe_write_array(vars, n, sizeof(VARIANT_)))) ||
        (fetched && !tt_mem_writable(fetched, sizeof(*fetched))))
        return E_ADS_BAD_PARAMETER;
    void *fn3 = tt_activeds::ads_probe_com_slot(e, 3);
    if (!fn3) return E_ADS_BAD_PARAMETER;
    tt::AppCall app;
    return ((HRESULT (WINAPI *)(void *, ULONG, VARIANT_ *, ULONG *))fn3)(e, n, vars, fetched);
}

/* the provider of `path` ("LDAP://..." -> HKLM\Software\Microsoft\ADs\Providers\LDAP) opens it */
static WINAPI HRESULT tt_ADsOpenObject(const WCHAR *path, const WCHAR *user, const WCHAR *password, DWORD flags, const GUID *iid, void **obj)
{
    if (!path && !iid && !obj) return E_FAIL;
    GUID req_iid{};
    if (!iid || !obj || !tt_mem_writable(obj, sizeof(*obj)) || !tt_probe_read_guid(iid, &req_iid) ||
        !tt_probe_out_ptr(obj))
        return E_INVALIDARG;
    if (!path) return E_FAIL;
    void *disp = nullptr;
    HRESULT hr = S_OK;
    {
        tt::CallRefs open_refs;
        GUID clsid;
        BSTR_ bp = nullptr, bu = nullptr, bw = nullptr;
        {
            std::u16string wpath, wuser, wpass;
            tt_wipe_on_exit w_pass_guard{ wpass };
            bool oom = false;
            if (!tt_peek_guest_wstr(path, wpath, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            if (user && !tt_peek_guest_wstr(user, wuser, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            if (password && !tt_peek_guest_wstr(password, wpass, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            if (wpath.empty()) return E_FAIL;
            size_t colon = wpath.find(u':');
            if (colon == std::u16string::npos || !colon) return E_FAIL;
            const char16_t kAdsPre[] = u"Software\\Microsoft\\ADs\\Providers\\";
            std::u16string key;
            if (!tt::try_str_reserve(key, (sizeof(kAdsPre) / sizeof(char16_t) - 1u) + colon)) return E_OUTOFMEMORY;
            key.append(kAdsPre);
            key.append(wpath.data(), colon);
            auto open = TT_API("advapi32", "RegOpenKeyExW", LONG (WINAPI *)(void *, const WCHAR *, DWORD, DWORD, void **));
            auto query = TT_API("advapi32", "RegQueryValueExW", LONG (WINAPI *)(void *, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *));
            auto close = TT_API("advapi32", "RegCloseKey", LONG (WINAPI *)(void *));
            std::vector<WCHAR> progid_buf;
            WCHAR progid_sbo[128] = {};
            const WCHAR *progid = progid_sbo;
            void *k = nullptr;
            if (open((void *)(LONG_PTR)(LONG)0x80000002 /* HKEY_LOCAL_MACHINE */, (const WCHAR *)key.c_str(), 0, 0x20019 /* KEY_READ */, &k) == 0) {
                DWORD type = 0, sz = sizeof(progid_sbo) - sizeof(WCHAR);
                WCHAR *dst = progid_sbo;
                LONG r = query(k, nullptr, nullptr, &type, (BYTE *)dst, &sz);
                while (r == 234 /* ERROR_MORE_DATA */ && sz > 0) {
                    uint64_t want_wchars = ((uint64_t)sz + sizeof(WCHAR) - 1u) / sizeof(WCHAR) + 1u;
                    if (want_wchars > (uint64_t)UINT32_MAX / sizeof(WCHAR) || want_wchars > (uint64_t)SIZE_MAX / sizeof(WCHAR) ||
                        !tt::try_vec_grow(progid_buf, (size_t)want_wchars)) {
                        close(k);
                        return E_OUTOFMEMORY;
                    }
                    progid_buf.assign((size_t)want_wchars, 0);
                    dst = progid_buf.data();
                    sz = (DWORD)((want_wchars - 1u) * sizeof(WCHAR));
                    r = query(k, nullptr, nullptr, &type, (BYTE *)dst, &sz);
                }
                close(k);
                if (r || type != 1 /* REG_SZ */) return E_FAIL;
                dst[sz / sizeof(WCHAR)] = 0;
                progid = dst;
            } else if (colon == 4 &&
                       (wpath[0] == 'L' || wpath[0] == 'l') && (wpath[1] == 'D' || wpath[1] == 'd') &&
                       (wpath[2] == 'A' || wpath[2] == 'a') && (wpath[3] == 'P' || wpath[3] == 'p')) {
                progid = (const WCHAR *)u"LDAPNamespace";
            } else {
                return E_FAIL;
            }
            /* a provider whose ProgID is not registered: E_FAIL, as Wine (Windows documents no value for it; review 135 F10/R3) */
            if (TT_API("ole32", "CLSIDFromProgID", HRESULT (WINAPI *)(const WCHAR *, GUID *))(progid, &clsid) != S_OK) return E_FAIL;
            bp = tt_alloc_bstr(wpath);
            if (bp) open_refs.hold(bp, [](void *p) { tt_SysFreeString((BSTR_)p); });
            bu = user ? tt_alloc_bstr(wuser) : nullptr;
            if (bu) open_refs.hold(bu, [](void *p) { tt_SysFreeString((BSTR_)p); });
            bw = password ? tt_alloc_bstr(wpass) : nullptr;
            if (bw) open_refs.hold(bw, [](void *p) {
                UINT n = *(const DWORD *)((const uint8_t *)p - 4);
                if (n) explicit_bzero(p, n);
                tt_SysFreeString((BSTR_)p);
            });
            if (!bp || (user && !bu) || (password && !bw)) return E_OUTOFMEMORY;
        }
        struct OpenStage { GUID clsid; GUID iid; void *opener; void *disp; };
        auto *st = static_cast<OpenStage *>(tt_heap_alloc(sizeof(OpenStage), true));
        if (!st) return E_OUTOFMEMORY;
        tt::UnwindUndo st_undo(st, tt_heap_free);
        st->clsid = clsid;
        st->iid = IID_IADsOpenDSObject;
        st->opener = nullptr;
        st->disp = nullptr;
        hr = TT_API("ole32", "CoCreateInstance", HRESULT (WINAPI *)(const GUID *, void *, DWORD, const GUID *, void **))(
            &st->clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &st->iid, &st->opener);
        void *opener = st->opener;
        if (hr != S_OK) {
            st_undo.end();
            tt_heap_free(st);
            return hr;
        }
        open_refs.hold(opener, [](void *p) { com_release(p); });
        void *fn7 = tt_activeds::ads_probe_com_slot(opener, 7);
        if (!fn7) {
            st_undo.end();
            tt_heap_free(st);
            return E_FAIL;
        }
        /* IADsOpenDSObject::OpenDSObject (slot 7, after IDispatch) */
        {
            tt::AppCall app;
            hr = ((HRESULT (WINAPI *)(void *, BSTR_, BSTR_, BSTR_, LONG, void **))fn7)(opener, bp, bu, bw, (LONG)flags, &st->disp);
        }
        disp = st->disp;
        st_undo.end();
        tt_heap_free(st);
    }
    if (hr != S_OK) return hr;
    if (!disp) return E_FAIL;
    tt::CallRefs disp_refs;
    disp_refs.hold(disp, [](void *p) { com_release(p); });
    void *res = nullptr;
    hr = com_qi(disp, req_iid, &res);
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(obj, res)) {
        if (res) com_release(res);
        return E_POINTER;
    }
    return hr;
}
/* the default credentials, with secure authentication first */
static WINAPI HRESULT tt_ADsGetObject(const WCHAR *path, const GUID *iid, void **obj)
{
    if (!path && !iid && !obj) return E_FAIL;
    GUID req_iid{};
    if (!iid || !obj || !tt_mem_writable(obj, sizeof(*obj)) || !tt_probe_read_guid(iid, &req_iid) ||
        !tt_probe_out_ptr(obj))
        return E_INVALIDARG;
    if (!path) return E_FAIL;
    tt::Box<std::u16string> wpath;
    if (!wpath) return E_OUTOFMEMORY;
    bool oom = false;
    if (!tt_peek_guest_wstr(path, *wpath, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (wpath->empty()) return E_FAIL;
    size_t colon = wpath->find(u':');
    if (colon == std::u16string::npos || !colon || colon > 64) return E_FAIL;
    if (colon + 1 < wpath->size() && (*wpath)[colon + 1] == u'\\')
        return E_FAIL;
    HRESULT hr = tt_ADsOpenObject((const WCHAR *)wpath->c_str(), nullptr, nullptr, ADS_SECURE_AUTHENTICATION, &req_iid, obj);
    if (hr != S_OK && hr != E_ADS_BAD_PATHNAME && hr != E_INVALIDARG && hr != E_POINTER && hr != E_FAIL)
        hr = tt_ADsOpenObject((const WCHAR *)wpath->c_str(), nullptr, nullptr, 0, &req_iid, obj);
    return hr;
}

TT_EXPORTS("activeds", activeds,
    TT_X(ADsGetObject), TT_X(ADsBuildEnumerator), TT_X(ADsFreeEnumerator), TT_X(ADsEnumerateNext), TT_X(ADsBuildVarArrayStr),
    TT_X(ADsBuildVarArrayInt), TT_X(ADsOpenObject), TT_X(ADsSetLastError), TT_X(ADsGetLastError), TT_X(AllocADsMem), TT_X(FreeADsMem),
    TT_X(ReallocADsMem), TT_X(AllocADsStr), TT_X(FreeADsStr), TT_X(ReallocADsStr), TT_X(ADsEncodeBinaryData),
    TT_X(ADsDecodeBinaryData), TT_X(AdsFreeAdsValues), TT_X(PropVariantToAdsType), TT_X(AdsTypeToPropVariant),
    TT_X(AdsTypeToPropVariant2), TT_X(PropVariantToAdsType2), TT_X(ConvertSecDescriptorToVariant), TT_X(ConvertSecurityDescriptorToSecDes))
