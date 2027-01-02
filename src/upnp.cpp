/*
 * UPnP Control Point API (upnp.dll):
 *   CLSID_UPnPDeviceFinder, IUPnPDeviceFinder, IUPnPDevices, IUPnPDevice,
 *   IUPnPServices, IUPnPService backed by SSDP M-SEARCH + UPnP XML & SOAP.
 */
#include "titania.h"
#include "com.h"
#include "oleauto.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/try_alloc.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/io_threads.h"
#include "util/oleaut_decl.h"
#include "util/ssdp_upnp.h"
#include "util/str_conv.h"
#include "util/retire_drain.h"
#include "util/retire_obj.h"
#include "util/fiber_tls.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <atomic>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

extern bool tt_process_in_exit_process(void);
extern void tt_com_mta_usage(int d);
extern void tt_com_mta_retire_drop(bool drain_now);
extern void tt_com_mta_drain_retired(void);
HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);

#define CLASS_E_CLASSNOTAVAILABLE_ ((HRESULT)0x80040111)

/* Non-anonymous namespace: IUPnPDeviceFinderCallback is called on guest COM objects (no GCC IPA devirtualization). */
namespace tt_upnp {

static void upnp_mta_defer_drop(void *p)
{
    if (p) tt_com_mta_retire_drop(false);
}

static __attribute__((noinline)) bool poke_ptr(void **dst, void *v) { return tt_poke(dst, v); }

using tt::IUnknown;

using tt::StackGuid;

TT_GUID(CLSID_UPnPDeviceFinder_,      0xe2085f28, 0xfeb7, 0x404a, 0xb8, 0xe7, 0xe6, 0x59, 0xbd, 0xea, 0xaa, 0x02);
TT_GUID(IID_IDispatch_,               0x00020400, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumVARIANT_,            0x00020404, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IUPnPDeviceFinder_,       0xadda3d55, 0x6f72, 0x4319, 0xbf, 0xf9, 0x18, 0x60, 0x0a, 0x53, 0x9b, 0x10);
TT_GUID(IID_IUPnPDeviceFinderCallback_, 0x415a984a, 0x88b3, 0x49f3, 0x92, 0xaf, 0x05, 0x08, 0xbe, 0xdf, 0x0d, 0x6c);
TT_GUID(IID_IUPnPDevices_,            0xfdbc0c73, 0xbda3, 0x4c66, 0xac, 0x4f, 0xf2, 0xd9, 0x6f, 0xda, 0xd6, 0x8c);
TT_GUID(IID_IUPnPDevice_,             0x3d44d0d1, 0x98c9, 0x4889, 0xac, 0xd1, 0xf9, 0xd6, 0x74, 0xbf, 0x22, 0x21);
TT_GUID(IID_IUPnPServices_,           0x3f8c8e9e, 0x9a7a, 0x4dc8, 0xbc, 0x41, 0xff, 0x31, 0xfa, 0x37, 0x49, 0x56);
TT_GUID(IID_IUPnPService_,            0xa295019c, 0xdc65, 0x47dd, 0x90, 0xdc, 0x7f, 0xe9, 0x18, 0xa1, 0xab, 0x44);

struct IDispatch_ : IUnknown {
    virtual HRESULT WINAPI GetTypeInfoCount(UINT *pctinfo) = 0;
    virtual HRESULT WINAPI GetTypeInfo(UINT iTInfo, LCID lcid, void **ppTInfo) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(const GUID &riid, WCHAR **rgszNames, UINT cNames, LCID lcid, DISPID *rgDispId) = 0;
    virtual HRESULT WINAPI Invoke(DISPID dispIdMember, const GUID &riid, LCID lcid, WORD wFlags,
                                  void *pDispParams, VARIANT *pVarResult, void *pExcepInfo, UINT *puArgErr) = 0;
};

struct IEnumVARIANT_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) = 0;
};

struct IUPnPService_ : IDispatch_ {
    virtual HRESULT WINAPI QueryStateVariable(BSTR bstrVariableName, VARIANT *pValue) = 0;
    virtual HRESULT WINAPI InvokeAction(BSTR bstrActionName, VARIANT vInActionArgs, VARIANT *pvOutActionArgs, VARIANT *pvRetVal) = 0;
    virtual HRESULT WINAPI get_ServiceTypeIdentifier(BSTR *pVal) = 0;
    virtual HRESULT WINAPI AddCallback(IUnknown *pUnkCallback) = 0;
    virtual HRESULT WINAPI get_Id(BSTR *pbstrId) = 0;
    virtual HRESULT WINAPI get_LastTransportStatus(LONG *plValue) = 0;
};

struct IUPnPServices_ : IDispatch_ {
    virtual HRESULT WINAPI get_Count(LONG *plCount) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **ppunk) = 0;
    virtual HRESULT WINAPI get_Item(BSTR bstrServiceId, IUPnPService_ **ppService) = 0;
};

struct IUPnPDevices_;

struct IUPnPDevice_ : IDispatch_ {
    virtual HRESULT WINAPI get_IsRootDevice(VARIANT_BOOL *pvarb) = 0;
    virtual HRESULT WINAPI get_RootDevice(IUPnPDevice_ **ppudRootDevice) = 0;
    virtual HRESULT WINAPI get_ParentDevice(IUPnPDevice_ **ppudDeviceParent) = 0;
    virtual HRESULT WINAPI get_HasChildren(VARIANT_BOOL *pvarb) = 0;
    virtual HRESULT WINAPI get_Children(IUPnPDevices_ **ppudChildren) = 0;
    virtual HRESULT WINAPI get_UniqueDeviceName(BSTR *pbstr) = 0;
    virtual HRESULT WINAPI get_FriendlyName(BSTR *pbstr) = 0;
    virtual HRESULT WINAPI get_Type(BSTR *pbstr) = 0;
    virtual HRESULT WINAPI get_PresentationURL(BSTR *pbstr) = 0;
    virtual HRESULT WINAPI get_ManufacturerName(BSTR *pbstr) = 0;
    virtual HRESULT WINAPI get_ManufacturerURL(BSTR *pbstr) = 0;
    virtual HRESULT WINAPI get_ModelName(BSTR *pbstr) = 0;
    virtual HRESULT WINAPI get_ModelNumber(BSTR *pbstr) = 0;
    virtual HRESULT WINAPI get_Description(BSTR *pbstr) = 0;
    virtual HRESULT WINAPI get_ModelURL(BSTR *pbstr) = 0;
    virtual HRESULT WINAPI get_UPC(BSTR *pbstr) = 0;
    virtual HRESULT WINAPI get_SerialNumber(BSTR *pbstr) = 0;
    virtual HRESULT WINAPI IconURL(BSTR bstrEncodingFormat, LONG lSizeX, LONG lSizeY, LONG lBitDepth, BSTR *pbstrIconURL) = 0;
    virtual HRESULT WINAPI get_Services(IUPnPServices_ **ppusServices) = 0;
};

struct IUPnPDevices_ : IDispatch_ {
    virtual HRESULT WINAPI get_Count(LONG *plCount) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **ppunk) = 0;
    virtual HRESULT WINAPI get_Item(BSTR bstrUDN, IUPnPDevice_ **ppDevice) = 0;
};

struct IUPnPDeviceFinderCallback_ : IUnknown {
    virtual HRESULT WINAPI DeviceAdded(LONG lFindData, IUPnPDevice_ *pDevice) = 0;
    virtual HRESULT WINAPI DeviceRemoved(LONG lFindData, BSTR bstrUDN) = 0;
    virtual HRESULT WINAPI SearchComplete(LONG lFindData) = 0;
};

struct IUPnPDeviceFinder_ : IDispatch_ {
    virtual HRESULT WINAPI FindByType(BSTR bstrTypeURI, DWORD dwFlags, IUPnPDevices_ **pDevices) = 0;
    virtual HRESULT WINAPI CreateAsyncFind(BSTR bstrTypeURI, DWORD dwFlags, IUnknown *punkDeviceFinderCallback, LONG *plFindData) = 0;
    virtual HRESULT WINAPI StartAsyncFind(LONG lFindData) = 0;
    virtual HRESULT WINAPI CancelAsyncFind(LONG lFindData) = 0;
    virtual HRESULT WINAPI FindByUDN(BSTR bstrUDN, IUPnPDevice_ **pDevice) = 0;
};

#define UPNP_DISPATCH_IMPL \
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!tt_probe_write_obj(n)) return E_POINTER; *n = 0; return S_OK; } \
    HRESULT WINAPI GetTypeInfo(UINT, LCID, void **p) override { if (tt_probe_out_ptr(p)) *p = nullptr; return E_NOTIMPL; } \
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT c, LCID, DISPID *ids) override { \
        if (ids && tt_probe_write_array(ids, c, sizeof(DISPID))) for (UINT i = 0; i < c; i++) ids[i] = -1; \
        return (HRESULT)0x80020006 /* DISP_E_UNKNOWNNAME */; \
    } \
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, void *, VARIANT *, void *, UINT *) override { return (HRESULT)0x80020003 /* DISP_E_MEMBERNOTFOUND */; }

static HRESULT bstr_out_u8(const std::string &s, BSTR *out)
{
    if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
    std::u16string u16 = tt_utf8_to_u16(s);
    BSTR b = tt_alloc_bstr(u16);
    if (!b) return E_OUTOFMEMORY;
    *out = b;
    return S_OK;
}

static bool read_bstr_u8(BSTR b, std::string &out)
{
    out.clear();
    if (!b) return true;
    std::u16string u16;
    if (!tt_probe_copy_wstr((const WCHAR *)b, u16, SIZE_MAX)) return false;
    return tt_u16_to_utf8(u16, out);
}

class UpnpVariantEnum final : public tt::Com<UpnpVariantEnum, IEnumVARIANT_> {
    std::vector<IDispatch_ *> items_;
    size_t pos_ = 0;
public:
    explicit UpnpVariantEnum(std::vector<IDispatch_ *> items) : items_(std::move(items)) {}
    ~UpnpVariantEnum() { for (auto *p : items_) p->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumVARIANT_ }); }
    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *fetched) override
    {
        if (celt > 1 && !fetched) return E_INVALIDARG;
        if (fetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), 0)) return E_POINTER;
        if (celt > 0 && (!rgVar || !tt_probe_write_array(rgVar, celt, sizeof(VARIANT)))) return E_POINTER;
        size_t avail = pos_ < items_.size() ? items_.size() - pos_ : 0;
        ULONG n = (ULONG)(avail < (size_t)celt ? avail : (size_t)celt);
        if (!n) return celt == 0 ? S_OK : S_FALSE;
        std::vector<VARIANT> staged;
        if (!tt::try_vec_grow(staged, n)) return E_OUTOFMEMORY;
        for (ULONG i = 0; i < n; i++) {
            VARIANT v{};
            tt_VariantInit(&v);
            v.vt = VT_DISPATCH;
            v.pdispVal = (IDispatch *)items_[pos_ + i];
            items_[pos_ + i]->AddRef();
            staged.push_back(v);
        }
        if (fetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), n)) {
            for (ULONG i = 0; i < n; i++) items_[pos_ + i]->Release();
            return E_POINTER;
        }
        size_t done = 0;
        if (!tt_poke_copy(rgVar, staged.data(), (size_t)n * sizeof(VARIANT), &done)) {
            if (done) {
                size_t wiped = 0;
                tt_poke_zero(rgVar, done, &wiped);
            }
            if (fetched) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), 0);
            for (ULONG i = 0; i < n; i++) items_[pos_ + i]->Release();
            return E_POINTER;
        }
        pos_ += n;
        return n == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t rem = items_.size() - pos_;
        if (celt > rem) { pos_ = items_.size(); return S_FALSE; }
        pos_ += celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) override
    {
        if (!tt::com_clear(ppEnum)) return E_POINTER;
        std::vector<IDispatch_ *> copy;
        if (!tt::try_vec_grow(copy, items_.size())) return E_OUTOFMEMORY;
        for (auto *p : items_) { p->AddRef(); copy.push_back(p); }
        auto *e = new (std::nothrow) UpnpVariantEnum(std::move(copy));
        if (!e) { for (auto *p : copy) p->Release(); return E_OUTOFMEMORY; }
        e->pos_ = pos_;
        return tt::com_publish_owned(ppEnum, e);
    }
};

class UPnPServiceImpl final : public tt::Com<UPnPServiceImpl, IUPnPService_> {
    tt_upnp_service_desc desc_;
    std::atomic<LONG> last_status_{ 200 };
public:
    explicit UPnPServiceImpl(const tt_upnp_service_desc &d) : desc_(d) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IUPnPService_ }); }
    UPNP_DISPATCH_IMPL

    HRESULT WINAPI QueryStateVariable(BSTR var_name, VARIANT *val) override
    {
        if (!tt_probe_write_obj(val)) return E_POINTER;
        tt_VariantInit(val);
        std::string vname;
        if (!var_name || !read_bstr_u8(var_name, vname) || !tt_ssdp_is_safe_token(vname, 128))
            return E_INVALIDARG;
        tt_upnp_url cu;
        if (desc_.control_url.empty() || !tt_upnp_parse_http_url(desc_.control_url, cu)) return E_FAIL;
        std::string args = "<u:varName>" + tt_upnp_xml_escape(vname) + "</u:varName>";
        int status = 0;
        std::string resp;
        if (!tt_upnp_soap_action(cu, "urn:schemas-upnp-org:control-1-0", "QueryStateVariable", args, status, resp)) {
            last_status_.store(0, std::memory_order_relaxed);
            return E_FAIL;
        }
        last_status_.store(status, std::memory_order_relaxed);
        if (status < 200 || status >= 300) return E_FAIL;
        std::string ret;
        if (tt_upnp_xml_find_tag(resp, "return", 0, ret)) {
            BSTR b = nullptr;
            if (bstr_out_u8(ret, &b) >= 0) { val->vt = VT_BSTR; val->bstrVal = b; }
        }
        return S_OK;
    }
    HRESULT WINAPI InvokeAction(BSTR action_name, VARIANT, VARIANT *out_args, VARIANT *ret_val) override
    {
        if (out_args && !tt_probe_write_obj(out_args)) return E_POINTER;
        if (ret_val && !tt_probe_write_obj(ret_val)) return E_POINTER;
        if (out_args) tt_VariantInit(out_args);
        if (ret_val) tt_VariantInit(ret_val);
        std::string act;
        if (!action_name || !read_bstr_u8(action_name, act) || !tt_upnp_is_xml_ncname(act))
            return E_INVALIDARG;
        tt_upnp_url cu;
        if (desc_.control_url.empty() || !tt_upnp_parse_http_url(desc_.control_url, cu)) return E_FAIL;
        int status = 0;
        std::string resp;
        if (!tt_upnp_soap_action(cu, desc_.service_type, act, "", status, resp)) {
            last_status_.store(0, std::memory_order_relaxed);
            return E_FAIL;
        }
        last_status_.store(status, std::memory_order_relaxed);
        return (status >= 200 && status < 300) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI get_ServiceTypeIdentifier(BSTR *v) override { return bstr_out_u8(desc_.service_type, v); }
    HRESULT WINAPI AddCallback(IUnknown *cb) override
    {
        if (!cb || !tt_probe_com_iface(cb, 3, true)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI get_Id(BSTR *v) override { return bstr_out_u8(desc_.service_id, v); }
    HRESULT WINAPI get_LastTransportStatus(LONG *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = last_status_.load(std::memory_order_relaxed);
        return S_OK;
    }
};

class UPnPServicesImpl final : public tt::Com<UPnPServicesImpl, IUPnPServices_> {
    std::vector<tt_upnp_service_desc> svcs_;
public:
    explicit UPnPServicesImpl(std::vector<tt_upnp_service_desc> svcs) : svcs_(std::move(svcs)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IUPnPServices_ }); }
    UPNP_DISPATCH_IMPL

    HRESULT WINAPI get_Count(LONG *c) override { if (!tt_probe_write_obj(c)) return E_POINTER; *c = (LONG)svcs_.size(); return S_OK; }
    HRESULT WINAPI get__NewEnum(IUnknown **ppunk) override
    {
        if (!tt_probe_out_ptr((void **)ppunk)) return E_POINTER;
        std::vector<IDispatch_ *> items;
        for (const auto &s : svcs_) {
            auto *o = new (std::nothrow) UPnPServiceImpl(s);
            if (!o) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
            items.push_back(o);
        }
        IUnknown *obj = new (std::nothrow) UpnpVariantEnum(std::move(items));
        if (!obj) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
        if (!poke_ptr((void **)ppunk, obj)) { obj->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_Item(BSTR id, IUPnPService_ **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        *out = nullptr;
        std::string want;
        if (!id || !read_bstr_u8(id, want) || want.empty()) return E_INVALIDARG;
        for (const auto &s : svcs_) {
            if (tt_ascii_ieq(s.service_id, want) || tt_ascii_ieq(s.service_type, want)) {
                auto *obj = new (std::nothrow) UPnPServiceImpl(s);
                if (!obj) return E_OUTOFMEMORY;
                if (!poke_ptr((void **)out, obj)) { obj->Release(); return E_POINTER; }
                return S_OK;
            }
        }
        return E_INVALIDARG;
    }
};

class UPnPDevicesImpl;

class UPnPDeviceImpl final : public tt::Com<UPnPDeviceImpl, IUPnPDevice_> {
    tt_upnp_device_desc desc_;
public:
    UPnPDeviceImpl *next_retired = nullptr;
    explicit UPnPDeviceImpl(const tt_upnp_device_desc &d) : desc_(d) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IUPnPDevice_ }); }
    UPNP_DISPATCH_IMPL

    HRESULT WINAPI get_IsRootDevice(VARIANT_BOOL *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = VARIANT_TRUE; return S_OK; }
    HRESULT WINAPI get_RootDevice(IUPnPDevice_ **out) override { if (!tt_probe_out_ptr((void **)out)) return E_POINTER; AddRef(); *out = this; return S_OK; }
    HRESULT WINAPI get_ParentDevice(IUPnPDevice_ **out) override { if (!tt_probe_out_ptr((void **)out)) return E_POINTER; *out = nullptr; return S_OK; }
    HRESULT WINAPI get_HasChildren(VARIANT_BOOL *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_Children(IUPnPDevices_ **out) override;
    HRESULT WINAPI get_UniqueDeviceName(BSTR *v) override { return bstr_out_u8(desc_.udn, v); }
    HRESULT WINAPI get_FriendlyName(BSTR *v) override { return bstr_out_u8(desc_.friendly_name, v); }
    HRESULT WINAPI get_Type(BSTR *v) override { return bstr_out_u8(desc_.device_type, v); }
    HRESULT WINAPI get_PresentationURL(BSTR *v) override { return bstr_out_u8(desc_.presentation_url, v); }
    HRESULT WINAPI get_ManufacturerName(BSTR *v) override { return bstr_out_u8(desc_.manufacturer, v); }
    HRESULT WINAPI get_ManufacturerURL(BSTR *v) override { return bstr_out_u8(desc_.manufacturer_url, v); }
    HRESULT WINAPI get_ModelName(BSTR *v) override { return bstr_out_u8(desc_.model_name, v); }
    HRESULT WINAPI get_ModelNumber(BSTR *v) override { return bstr_out_u8(desc_.model_number, v); }
    HRESULT WINAPI get_Description(BSTR *v) override { return bstr_out_u8(desc_.model_desc, v); }
    HRESULT WINAPI get_ModelURL(BSTR *v) override { return bstr_out_u8(desc_.model_url, v); }
    HRESULT WINAPI get_UPC(BSTR *v) override { return bstr_out_u8(desc_.upc, v); }
    HRESULT WINAPI get_SerialNumber(BSTR *v) override { return bstr_out_u8(desc_.serial_number, v); }
    HRESULT WINAPI IconURL(BSTR, LONG, LONG, LONG, BSTR *v) override { return bstr_out_u8("", v); }
    HRESULT WINAPI get_Services(IUPnPServices_ **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        auto *obj = new (std::nothrow) UPnPServicesImpl(desc_.services);
        if (!obj) return E_OUTOFMEMORY;
        if (!poke_ptr((void **)out, obj)) { obj->Release(); return E_POINTER; }
        return S_OK;
    }
};

class UPnPDevicesImpl final : public tt::Com<UPnPDevicesImpl, IUPnPDevices_> {
    std::vector<tt_upnp_device_desc> devs_;
public:
    explicit UPnPDevicesImpl(std::vector<tt_upnp_device_desc> devs) : devs_(std::move(devs)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IUPnPDevices_ }); }
    UPNP_DISPATCH_IMPL

    HRESULT WINAPI get_Count(LONG *c) override { if (!tt_probe_write_obj(c)) return E_POINTER; *c = (LONG)devs_.size(); return S_OK; }
    HRESULT WINAPI get__NewEnum(IUnknown **ppunk) override
    {
        if (!tt_probe_out_ptr((void **)ppunk)) return E_POINTER;
        std::vector<IDispatch_ *> items;
        for (const auto &d : devs_) {
            auto *o = new (std::nothrow) UPnPDeviceImpl(d);
            if (!o) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
            items.push_back(o);
        }
        IUnknown *obj = new (std::nothrow) UpnpVariantEnum(std::move(items));
        if (!obj) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
        if (!poke_ptr((void **)ppunk, obj)) { obj->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_Item(BSTR udn, IUPnPDevice_ **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        *out = nullptr;
        std::string want;
        if (!udn || !read_bstr_u8(udn, want) || want.empty()) return E_INVALIDARG;
        for (const auto &d : devs_) {
            if (tt_ascii_ieq(d.udn, want)) {
                auto *obj = new (std::nothrow) UPnPDeviceImpl(d);
                if (!obj) return E_OUTOFMEMORY;
                if (!poke_ptr((void **)out, obj)) { obj->Release(); return E_POINTER; }
                return S_OK;
            }
        }
        return E_INVALIDARG;
    }
};

HRESULT WINAPI UPnPDeviceImpl::get_Children(IUPnPDevices_ **out)
{
    if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
    auto *obj = new (std::nothrow) UPnPDevicesImpl({});
    if (!obj) return E_OUTOFMEMORY;
    if (!poke_ptr((void **)out, obj)) { obj->Release(); return E_POINTER; }
    return S_OK;
}

static std::vector<tt_upnp_device_desc> discover_devices_for_type(const std::string &type_uri)
{
    std::vector<tt_ssdp_hit> hits;
    tt_ssdp_msearch({ type_uri }, 250, false, hits);
    std::vector<tt_upnp_device_desc> devs;
    for (const auto &h : hits) {
        tt_upnp_device_desc d;
        if (tt_upnp_fetch_device_desc(h.location, d)) {
            if (d.udn.empty() && !h.usn.empty()) {
                size_t sep = h.usn.find("::");
                d.udn = (sep == std::string::npos) ? h.usn : h.usn.substr(0, sep);
            }
            if (d.device_type.empty()) d.device_type = h.st;
            devs.push_back(std::move(d));
        }
    }
    return devs;
}

class UPnPDeviceFinderImpl final : public IUPnPDeviceFinder_ {
    struct AsyncFindJob {
        LONG id = 0;
        std::string type_uri;
        std::vector<tt_upnp_device_desc> discovered_devs;
        IUPnPDeviceFinderCallback_ *cb = nullptr;
        std::atomic<bool> cancelled{ false };
        std::atomic<uint64_t> worker_fid{ 0 };
        HANDLE thread_handle = nullptr;
        AsyncFindJob *next_drop = nullptr;
        AsyncFindJob *next_retired = nullptr;
        uint64_t drop_wf = 0;
        HANDLE drop_th = nullptr;
        pthread_mutex_t start_mu = PTHREAD_MUTEX_INITIALIZER;
        pthread_cond_t start_cv = PTHREAD_COND_INITIALIZER;
        bool ready = false;
        bool done = false;
        bool started = false;
        LONG refs = 1;
        ~AsyncFindJob()
        {
            pthread_cond_destroy(&start_cv);
            pthread_mutex_destroy(&start_mu);
        }
        void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        void mark_done_plain()
        {
            tt_mutex_lock_plain(&start_mu);
            done = true;
            pthread_cond_broadcast(&start_cv);
            tt_mutex_unlock_plain(&start_mu);
        }
        void release()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                IUPnPDeviceFinderCallback_ *c = cb;
                cb = nullptr;
                delete this;
                tt::com_release_safe(c);
            }
        }
        void release_plain()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0)
                retire_job(this);
        }
    };

    inline static AsyncFindJob *g_retired_jobs = nullptr;
    inline static UPnPDeviceImpl *g_retired_devs = nullptr;
    static void retire_job(AsyncFindJob *j)
    {
        AsyncFindJob *h = __atomic_load_n(&g_retired_jobs, __ATOMIC_RELAXED);
        do { j->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_retired_jobs, &h, j, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }
    static void retire_dev(UPnPDeviceImpl *d)
    {
        if (!d) return;
        UPnPDeviceImpl *h = __atomic_load_n(&g_retired_devs, __ATOMIC_RELAXED);
        do { d->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_retired_devs, &h, d, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }
    static void retire_dev_unwind(void *p) { retire_dev(static_cast<UPnPDeviceImpl *>(p)); }
    static WINAPI __attribute__((noinline, cold)) void drain_retired_jobs_slow()
    {
        if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
        tt::UnwindUndo repush_dev(nullptr, [](void *p) {
            auto *rem = static_cast<UPnPDeviceImpl *>(p);
            if (!rem) return;
            UPnPDeviceImpl *tail = rem;
            while (tail->next_retired) tail = tail->next_retired;
            UPnPDeviceImpl *h = __atomic_load_n(&g_retired_devs, __ATOMIC_RELAXED);
            do { tail->next_retired = h; }
            while (!__atomic_compare_exchange_n(&g_retired_devs, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        }, /*at_end=*/true);
        UPnPDeviceImpl *dlist = nullptr;
        {
            tt::NoStop ns;
            dlist = __atomic_exchange_n(&g_retired_devs, (UPnPDeviceImpl *)nullptr, __ATOMIC_ACQ_REL);
            repush_dev.held(dlist);
        }
        while (dlist) {
            UPnPDeviceImpl *cur = dlist;
            {
                tt::NoStop ns;
                dlist = cur->next_retired;
                repush_dev.held(dlist);
                cur->next_retired = nullptr;
            }
            cur->Release();
        }
        repush_dev.end();
        tt::UnwindUndo repush(nullptr, [](void *p) {
            auto *rem = static_cast<AsyncFindJob *>(p);
            if (!rem) return;
            AsyncFindJob *tail = rem;
            while (tail->next_retired) tail = tail->next_retired;
            AsyncFindJob *h = __atomic_load_n(&g_retired_jobs, __ATOMIC_RELAXED);
            do { tail->next_retired = h; }
            while (!__atomic_compare_exchange_n(&g_retired_jobs, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        }, /*at_end=*/true);
        AsyncFindJob *list = nullptr;
        {
            tt::NoStop ns;
            list = __atomic_exchange_n(&g_retired_jobs, (AsyncFindJob *)nullptr, __ATOMIC_ACQ_REL);
            repush.held(list);
        }
        while (list) {
            AsyncFindJob *cur = list;
            {
                tt::NoStop ns;
                list = cur->next_retired;
                repush.held(list);
                cur->next_retired = nullptr;
            }
            IUPnPDeviceFinderCallback_ *c = cur->cb;
            cur->cb = nullptr;
            delete cur;
            tt::com_release_safe(c);
        }
        repush.end();
    }
    static inline void drain_retired_jobs()
    {
        if (__builtin_expect(__atomic_load_n(&g_retired_jobs, __ATOMIC_ACQUIRE) != nullptr ||
                             __atomic_load_n(&g_retired_devs, __ATOMIC_ACQUIRE) != nullptr, 0))
            drain_retired_jobs_slow();
    }

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    LONG next_id_ = 1;
    std::unordered_map<LONG, AsyncFindJob *> jobs_;

    static void drain_job_off_lock(AsyncFindJob *job, uint64_t wf, HANDLE th)
    {
        if (!th) return;
        tt::RetireObjPin pin;
        {
            tt::NoStop ns;
            if (tt::Ref r = tt::handle(th, TT_OBJ_THREAD)) pin.adopt_under_nostop(r, th);
        }
        const uint64_t self = tt_fiber_id();
        if ((wf == 0 || wf != self) && !tt_process_in_exit_process()) {
            if (job) {
                tt::SysvScopedLock sl(job->start_mu);
                while (!job->done && !tt_process_in_exit_process()) {
                    uint64_t cur_wf = job->worker_fid.load(std::memory_order_acquire);
                    if (cur_wf && cur_wf == self) break;
                    if (!cur_wf && pin && pin->u.thread.t &&
                        __atomic_load_n(&pin->u.thread.t->finished, __ATOMIC_ACQUIRE))
                        break;
                    tt_cond_wait_look(&job->start_cv, &job->start_mu);
                }
            } else {
                using wait_t = DWORD (WINAPI *)(HANDLE, DWORD);
                static void *wfso_slot;
                auto wfso = (wait_t)tt_cached_builtin(&wfso_slot, "kernel32", "WaitForSingleObject");
                if (wfso) wfso(th, 0xFFFFFFFFu /* INFINITE */);
            }
        }
        if (!pin) {
            using close_h_t = BOOL (WINAPI *)(HANDLE);
            static void *ch_slot;
            auto ch = (close_h_t)tt_cached_builtin(&ch_slot, "kernel32", "CloseHandle");
            if (ch) ch(th);
        }
    }

    static WINAPI DWORD async_find_worker(void *arg)
    {
        auto *job = (AsyncFindJob *)arg;
        tt::UnwindUndo job_undo(job, [](void *p) {
            auto *j = static_cast<AsyncFindJob *>(p);
            j->mark_done_plain();
            j->release_plain();
        }, /*at_end=*/true);
        job->worker_fid.store(tt_fiber_id(), std::memory_order_release);
        bool is_ready = false;
        {
            tt::SysvScopedLock sl(job->start_mu);
            while (!job->ready && !tt_process_only_exiter()) tt_cond_wait_look(&job->start_cv, &job->start_mu);
            is_ready = job->ready;
        }
        tt::UnwindUndo mta_undo(nullptr, upnp_mta_defer_drop, /*at_end=*/true);
        {
            tt::NoStop ns;
            tt_com_mta_usage(1);
            mta_undo.held((void *)1);
        }
        if (is_ready && !job->cancelled.load(std::memory_order_acquire) && !tt_process_only_exiter()) {
            job->discovered_devs = discover_devices_for_type(job->type_uri);
            for (const auto &d : job->discovered_devs) {
                if (job->cancelled.load(std::memory_order_acquire)) break;
                tt::UnwindUndo dev_undo(nullptr, retire_dev_unwind, /*at_end=*/true);
                UPnPDeviceImpl *dev = nullptr;
                {
                    tt::NoStop ns;
                    dev = new (std::nothrow) UPnPDeviceImpl(d);
                    if (dev) dev_undo.held(dev);
                }
                if (!dev) continue;
                if (tt_probe_com_slots(job->cb, { 3 }, true)) {
                    tt::AppCall app;
                    job->cb->DeviceAdded(job->id, dev);
                }
                {
                    tt::NoStop ns;
                    dev_undo.end();
                    retire_dev(dev);
                }
                drain_retired_jobs();
            }
            job->discovered_devs.clear();
            if (!job->cancelled.load(std::memory_order_acquire) && tt_probe_com_slots(job->cb, { 5 }, true)) {
                tt::AppCall app;
                job->cb->SearchComplete(job->id);
            }
        }
        {
            tt::NoStop ns;
            mta_undo.end();
            tt_com_mta_retire_drop(false);
        }
        tt_com_mta_drain_retired();
        {
            tt::NoStop ns;
            job_undo.end();
            job->mark_done_plain();
            job->release_plain();
        }
        drain_retired_jobs();
        return 0;
    }

    static void drain_drop_list(void *p)
    {
        AsyncFindJob *head = static_cast<AsyncFindJob *>(p);
        if (!head || tt_unwind_ending) return;
        while (head) {
            AsyncFindJob *cur = head;
            head = cur->next_drop;
            cur->next_drop = nullptr;
            uint64_t wf = cur->drop_wf;
            HANDLE th = cur->drop_th;
            cur->drop_th = nullptr;
            tt::UnwindUndo retry(head, drain_drop_list, false);
            drain_job_off_lock(cur, wf, th);
            cur->release();
            retry.back();
            retry.end();
        }
    }

    AsyncFindJob *detach_all_jobs()
    {
        AsyncFindJob *head = nullptr;
        tt::SysvScopedLock l(mu_);
        for (auto &kv : jobs_) {
            AsyncFindJob *j = kv.second;
            j->cancelled.store(true, std::memory_order_release);
            j->drop_wf = j->worker_fid.load(std::memory_order_acquire);
            j->drop_th = j->thread_handle;
            j->thread_handle = nullptr;
            j->next_drop = head;
            head = j;
        }
        jobs_.clear();
        return head;
    }

public:
    ~UPnPDeviceFinderImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IDispatch_ || g == IID_IUPnPDeviceFinder_) {
            AddRef();
            *out = static_cast<IUPnPDeviceFinder_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) {
            AsyncFindJob *drop_head = detach_all_jobs();
            delete this;
            drain_drop_list(drop_head);
            drain_retired_jobs();
        }
        return (ULONG)r;
    }
    UPNP_DISPATCH_IMPL

    HRESULT WINAPI FindByType(BSTR bstrTypeURI, DWORD dwFlags, IUPnPDevices_ **pDevices) override
    {
        if (!tt_probe_out_ptr((void **)pDevices)) return E_POINTER;
        *pDevices = nullptr;
        if (dwFlags != 0) return E_INVALIDARG;
        std::string uri;
        if (!bstrTypeURI || !read_bstr_u8(bstrTypeURI, uri) || !tt_ssdp_is_safe_token(uri, 256))
            return E_INVALIDARG;
        std::vector<tt_upnp_device_desc> devs = discover_devices_for_type(uri);
        auto *obj = new (std::nothrow) UPnPDevicesImpl(std::move(devs));
        if (!obj) return E_OUTOFMEMORY;
        if (!poke_ptr((void **)pDevices, obj)) { obj->Release(); return E_POINTER; }
        return S_OK;
    }

    HRESULT WINAPI CreateAsyncFind(BSTR bstrTypeURI, DWORD dwFlags, IUnknown *punkCb, LONG *plFindData) override
    {
        drain_retired_jobs();
        if (!tt_probe_write_obj(plFindData)) return E_POINTER;
        *plFindData = 0;
        if (dwFlags != 0) return E_INVALIDARG;
        char uri_buf[257];
        size_t uri_len = 0;
        {
            std::string uri;
            if (!bstrTypeURI || !read_bstr_u8(bstrTypeURI, uri) || !tt_ssdp_is_safe_token(uri, 256))
                return E_INVALIDARG;
            uri_len = uri.size();
            memcpy(uri_buf, uri.data(), uri_len);
            uri_buf[uri_len] = '\0';
        }
        if (!punkCb || !tt_probe_com_iface(punkCb, 3, true)) return E_INVALIDARG;

        tt::SelfPin<UPnPDeviceFinderImpl> self_pin(this);

        IUPnPDeviceFinderCallback_ *cb = nullptr;
        HRESULT hr = E_OUTOFMEMORY;
        if (StackGuid sg(IID_IUPnPDeviceFinderCallback_); sg) { tt::AppCall app; hr = punkCb->QueryInterface(sg, (void **)&cb); }
        if (hr < 0 || !cb) return E_NOINTERFACE;
        if (!tt_probe_com_iface(cb, 6, true)) {
            tt::com_release_safe(cb);
            return E_INVALIDARG;
        }

        auto *job = new (std::nothrow) AsyncFindJob;
        if (!job) {
            tt::com_release_safe(cb);
            return E_OUTOFMEMORY;
        }
        if (!tt::try_str_reserve(job->type_uri, uri_len)) {
            delete job;
            tt::com_release_safe(cb);
            return E_OUTOFMEMORY;
        }
        job->type_uri.assign(uri_buf, uri_len);
        job->cb = cb;
        LONG id = 0;
        bool inserted = false;
        {
            tt::SysvScopedLock l(mu_);
            if (tt::try_hash_insert_probe(jobs_)) {
                id = next_id_++;
                job->id = id;
                jobs_[id] = job;
                inserted = true;
            }
        }
        if (!inserted) {
            job->release();
            return E_OUTOFMEMORY;
        }
        if (!tt_probe_poke_copy(plFindData, &id, sizeof id)) {
            AsyncFindJob *drop = nullptr;
            {
                tt::SysvScopedLock l(mu_);
                auto it = jobs_.find(id);
                if (it != jobs_.end() && it->second == job) {
                    drop = it->second;
                    jobs_.erase(it);
                }
            }
            if (drop) drop->release();
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI StartAsyncFind(LONG lFindData) override
    {
        drain_retired_jobs();
        AsyncFindJob *job = nullptr;
        /* H33-DLK-04: wake async_find_worker if caller terminates before job->ready is signaled. */
        tt::UnwindUndo start_undo(nullptr, [](void *p) {
            if (!p) return;
            auto *j = static_cast<AsyncFindJob *>(p);
            j->cancelled.store(true, std::memory_order_release);
            tt_mutex_lock_plain(&j->start_mu);
            j->ready = true;
            pthread_cond_broadcast(&j->start_cv);
            tt_mutex_unlock_plain(&j->start_mu);
        }, /*at_end=*/true);
        {
            tt::SysvScopedLock l(mu_);
            auto it = jobs_.find(lFindData);
            if (it == jobs_.end() || it->second->started) return E_INVALIDARG;
            job = it->second;
            job->started = true;
            job->addref();
            start_undo.held(job);
        }
        DWORD err = 0;
        HANDLE t = tt_thread_create_native((void *)async_find_worker, job, &err);
        if (!t) {
            start_undo.end();
            {
                tt::SysvScopedLock l(mu_);
                auto it = jobs_.find(lFindData);
                if (it != jobs_.end() && it->second == job) job->started = false;
            }
            job->release();
            return E_OUTOFMEMORY;
        }
        bool keep = false;
        {
            tt::SysvScopedLock l(mu_);
            auto it = jobs_.find(lFindData);
            if (it != jobs_.end() && it->second == job && !job->cancelled.load(std::memory_order_acquire)) {
                job->thread_handle = t;
                keep = true;
            } else {
                job->cancelled.store(true, std::memory_order_release);
            }
        }
        {
            tt::SysvScopedLock sl(job->start_mu);
            job->ready = true;
            pthread_cond_broadcast(&job->start_cv);
            start_undo.held(nullptr);
        }
        start_undo.end();
        if (!keep) drain_job_off_lock(nullptr, 0, t);
        return S_OK;
    }

    HRESULT WINAPI CancelAsyncFind(LONG lFindData) override
    {
        drain_retired_jobs();
        AsyncFindJob *job = nullptr;
        uint64_t wf = 0;
        HANDLE th = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            auto it = jobs_.find(lFindData);
            if (it == jobs_.end()) return E_INVALIDARG;
            job = it->second;
            jobs_.erase(it);
            job->cancelled.store(true, std::memory_order_release);
            wf = job->worker_fid.load(std::memory_order_acquire);
            th = job->thread_handle;
            job->thread_handle = nullptr;
        }
        drain_job_off_lock(job, wf, th);
        job->release();
        return S_OK;
    }

    HRESULT WINAPI FindByUDN(BSTR bstrUDN, IUPnPDevice_ **pDevice) override
    {
        if (!tt_probe_out_ptr((void **)pDevice)) return E_POINTER;
        *pDevice = nullptr;
        std::string udn;
        if (!bstrUDN || !read_bstr_u8(bstrUDN, udn) || !tt_ssdp_is_safe_token(udn, 256))
            return E_INVALIDARG;
        std::vector<tt_upnp_device_desc> devs = discover_devices_for_type(udn);
        for (const auto &d : devs) {
            if (tt_ascii_ieq(d.udn, udn)) {
                auto *obj = new (std::nothrow) UPnPDeviceImpl(d);
                if (!obj) return E_OUTOFMEMORY;
                if (!poke_ptr((void **)pDevice, obj)) { obj->Release(); return E_POINTER; }
                return S_OK;
            }
        }
        return S_OK;
    }
};

static HRESULT create_finder(const GUID &iid, void **out)
{
    auto *o = new (std::nothrow) UPnPDeviceFinderImpl();
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

} // namespace tt_upnp

TT_COM_CLASS(UPnPDeviceFinder, tt_upnp::CLSID_UPnPDeviceFinder_, tt_upnp::create_finder)

extern void tt_com_register_progid(const char *progid, const GUID *clsid);
__attribute__((constructor)) static void upnp_progids(void)
{
    tt_com_register_progid("UPnP.UPnPDeviceFinder", &tt_upnp::CLSID_UPnPDeviceFinder_);
    tt_com_register_progid("UPnP.UPnPDeviceFinder.1", &tt_upnp::CLSID_UPnPDeviceFinder_);
}

WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
static WINAPI HRESULT tt_upnp_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    GUID c{}, i{};
    if (!clsid || !iid || !tt_probe_read_guid(clsid, &c) || !tt_probe_read_guid(iid, &i))
        return E_INVALIDARG;
    if (!(c == tt_upnp::CLSID_UPnPDeviceFinder_)) return CLASS_E_CLASSNOTAVAILABLE_;
    return tt_com_builtin_class_object(c, i, out);
}
static WINAPI HRESULT tt_upnp_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_upnp_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("upnp", upnp_api,
    { "DllGetClassObject",   (void *)tt_upnp_DllGetClassObject },
    { "DllCanUnloadNow",     (void *)tt_upnp_DllCanUnloadNow },
    { "DllRegisterServer",   (void *)tt_upnp_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_upnp_DllRegisterServer })
