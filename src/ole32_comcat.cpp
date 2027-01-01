/*
 * ole32's own classes that only wrap something of the system:
 *  - CLSID_StdComponentCategoriesMgr (ICatRegister, ICatInformation): component categories, kept in the registry as
 *    HKCR\Component Categories\{CATID} (a description per locale) and, per class, HKCR\CLSID\{CLSID}\Implemented
 *    Categories and \Required Categories. DllRegisterServer of ActiveX controls and filters calls it.
 *  - CLSID_ManualResetEvent (ISynchronize, ISynchronizeHandle).
 */
#include "titania.h"
#include "com.h"
#include "snap_enum.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/guest_probe.h"
#include "util/reg_list.h"
#include "util/unwind_undo.h"
#include <string>
#include <vector>
#include <new>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace tt_comcat {
struct CATEGORYINFO { GUID catid; DWORD lcid; WCHAR desc[128]; };
struct ICatRegister : tt::IUnknown {
    virtual HRESULT WINAPI RegisterCategories(ULONG n, CATEGORYINFO *ci) = 0;
    virtual HRESULT WINAPI UnRegisterCategories(ULONG n, GUID *ids) = 0;
    virtual HRESULT WINAPI RegisterClassImplCategories(const GUID &clsid, ULONG n, GUID *ids) = 0;
    virtual HRESULT WINAPI UnRegisterClassImplCategories(const GUID &clsid, ULONG n, GUID *ids) = 0;
    virtual HRESULT WINAPI RegisterClassReqCategories(const GUID &clsid, ULONG n, GUID *ids) = 0;
    virtual HRESULT WINAPI UnRegisterClassReqCategories(const GUID &clsid, ULONG n, GUID *ids) = 0;
};
struct ICatInformation : tt::IUnknown {
    virtual HRESULT WINAPI EnumCategories(DWORD lcid, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI GetCategoryDesc(const GUID &id, DWORD lcid, WCHAR **desc) = 0;
    virtual HRESULT WINAPI EnumClassesOfCategories(ULONG nimpl, const GUID *impl, ULONG nreq, const GUID *req, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI IsClassOfCategories(const GUID &clsid, ULONG nimpl, const GUID *impl, ULONG nreq, const GUID *req) = 0;
    virtual HRESULT WINAPI EnumImplCategoriesOfClass(const GUID &clsid, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI EnumReqCategoriesOfClass(const GUID &clsid, tt::IUnknown **out) = 0;
};
struct ISynchronizeHandle : tt::IUnknown { virtual HRESULT WINAPI GetHandle(HANDLE *h) = 0; };
struct ISynchronize : tt::IUnknown {
    virtual HRESULT WINAPI Wait(DWORD flags, DWORD ms) = 0;
    virtual HRESULT WINAPI Signal() = 0;
    virtual HRESULT WINAPI Reset() = 0;
};
}
namespace {
using namespace tt_comcat;
static inline bool probe_out_ptr(void **p) { return tt_probe_out_ptr(p); }
TT_GUID(CLSID_StdComponentCategoriesMgr, 0x0002E005, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ManualResetEvent, 0x0000032C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumGUID, 0x0002E000, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumCATEGORYINFO, 0x0002E011, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ICatRegister, 0x0002E012, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ICatInformation, 0x0002E013, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ISynchronize, 0x00000030, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ISynchronizeHandle, 0x00000031, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
constexpr HRESULT CAT_E_CATIDNOEXIST = (HRESULT)0x80040160, CAT_E_NODESCRIPTION = (HRESULT)0x80040161;
typedef std::u16string ustr;

template <class F> F adv(const char *name) { return (F)tt_builtin_lookup("advapi32", name); }
#define TT_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#define TT_ADV(name, ...) TT_API("advapi32", name, __VA_ARGS__)
/* a registry key under HKEY_CLASSES_ROOT, closed on destruction */
struct Key {
    HANDLE k = nullptr;
    LONG err;
    Key(const ustr &path, bool create)
    {
        HANDLE hkcr = (HANDLE)(LONG_PTR)(int)0x80000000;
        if (create) err = TT_ADV("RegCreateKeyExW", LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *))(hkcr, (const WCHAR *)path.c_str(), 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &k, nullptr);
        else err = TT_ADV("RegOpenKeyExW", LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *))(hkcr, (const WCHAR *)path.c_str(), 0, 0x20019 /* KEY_READ */, &k);
    }
    ~Key() { if (k) TT_ADV("RegCloseKey", LONG (WINAPI *)(HANDLE))(k); }
    Key(const Key &) = delete;
    /* the subkeys whose name is a GUID; none of a key that may not be read (Win11 26100 for Component Categories; for the
     * others, also Required Categories, not recorded) */
    std::vector<GUID> guids() const
    {
        std::vector<GUID> v;
        std::vector<ustr> names;
        if (k) tt_reg_list_keys(k, names);
        auto parse = TT_API("ole32", "IIDFromString", HRESULT (WINAPI *)(const WCHAR *, GUID *));
        GUID g;
        for (const ustr &n : names) if (n.size() == 38 && parse((const WCHAR *)n.c_str(), &g) >= 0) v.push_back(g);
        return v;
    }
};
LONG delete_tree(const ustr &path) { return tt_reg_delete_tree((HANDLE)(LONG_PTR)(int)0x80000000, path); }
ustr str(const GUID &g)
{
    WCHAR b[40] = {};
    TT_API("ole32", "StringFromGUID2", int (WINAPI *)(const GUID *, WCHAR *, int))(&g, b, 40);
    return (const char16_t *)b;
}
ustr category_path(const GUID &id) { return u"Component Categories\\" + str(id); }
ustr class_path(const GUID &clsid, const char16_t *type) { return u"CLSID\\" + str(clsid) + u"\\" + type; }
constexpr const char16_t IMPLEMENTED[] = u"Implemented Categories", REQUIRED[] = u"Required Categories";
HRESULT hr_of(LONG e) { return e ? (HRESULT)(0x80070000u | (DWORD)e) : S_OK; }
bool among(const GUID &g, const GUID *list, ULONG n)
{
    for (ULONG i = 0; i < n; i++) {
        GUID x{};
        if (tt_probe_peek_copy(&x, list + i, sizeof(x)) && memcmp(&x, &g, sizeof(GUID)) == 0) return true;
    }
    return false;
}

/* the description for lcid, else for its language (default or neutral sublanguage) */
HRESULT description(const Key &k, DWORD lcid, WCHAR *buf, DWORD bytes)
{
    auto query = TT_ADV("RegQueryValueExW", LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, void *, DWORD *));
    const DWORD tries[] = { lcid, (lcid & 0x3FF) | 0x400, lcid & 0x3FF };
    for (DWORD t : tries) {
        char name[12];
        WCHAR wname[12];
        snprintf(name, sizeof name, "%X", (unsigned)t);
        for (int i = 0; i < 12; i++) wname[i] = (WCHAR)(unsigned char)name[i];
        DWORD type = 0, n = bytes - sizeof(WCHAR);
        memset(buf, 0, bytes);
        if (!query(k.k, wname, nullptr, &type, buf, &n) && type == 1 /* REG_SZ */) return S_OK;
    }
    return CAT_E_NODESCRIPTION;
}
bool class_matches(const GUID &clsid, ULONG nimpl, const GUID *impl, ULONG nreq, const GUID *req)
{
    if (nimpl != (ULONG)-1) {
        bool any = false;
        for (const GUID &g : Key(class_path(clsid, IMPLEMENTED), false).guids()) any = any || among(g, impl, nimpl);
        if (!any) return false;
    }
    /* what the class requires must be among what the caller offers; -1: whatever it requires */
    if (nreq != (ULONG)-1) for (const GUID &g : Key(class_path(clsid, REQUIRED), false).guids()) if (!among(g, req, nreq)) return false;
    return true;
}

class CategoryMgr final : public ICatRegister, public ICatInformation {
    LONG refs_ = 1;
    static HRESULT class_categories(const GUID &clsid, const char16_t *type, ULONG n, const GUID *ids, bool add)
    {
        GUID c;
        if (!tt_probe_guid_ref(clsid, &c)) return E_POINTER;
        if (n && !ids) return E_INVALIDARG;
        if (n && !tt_probe_read_array(ids, n, sizeof(GUID))) return E_POINTER;
        for (ULONG i = 0; i < n; i++) {
            GUID g;
            if (!tt_probe_peek_copy(&g, ids + i, sizeof(g))) return E_POINTER;
            ustr path = class_path(c, type) + u"\\" + str(g);
            LONG e = add ? Key(path, true).err : delete_tree(path);
            if (e && (add || e != 2 /* ERROR_FILE_NOT_FOUND */)) return hr_of(e);
        }
        return S_OK;
    }
    static HRESULT enum_guids(const std::vector<GUID> &v, tt::IUnknown **out)
    {
        tt::IUnknown *en = new (std::nothrow) tt_snap::SnapEnum<GUID>(v, &IID_IEnumGUID);
        if (!en) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(out, &en, sizeof(en))) { en->Release(); return E_POINTER; }
        return S_OK;
    }
    static HRESULT enum_class(const GUID &clsid, const char16_t *type, tt::IUnknown **out)
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        GUID c;
        if (!tt_probe_guid_ref(clsid, &c)) return E_POINTER;
        if (Key(u"CLSID\\" + str(c), false).err) return (HRESULT)0x80040154; /* REGDB_E_CLASSNOTREG */
        return enum_guids(Key(class_path(c, type), false).guids(), out);
    }
public:
    HRESULT WINAPI [[gnu::noinline]] TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_ICatRegister) iface = static_cast<ICatRegister *>(this);
        else if (g == IID_ICatInformation) iface = static_cast<ICatInformation *>(this);
        else return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, iface, static_cast<ICatRegister *>(this));
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI RegisterCategories(ULONG n, CATEGORYINFO *ci) override
    {
        if (n && !ci) return E_INVALIDARG;
        if (n && !tt_probe_read_array(ci, n, sizeof(CATEGORYINFO))) return E_POINTER;
        for (ULONG i = 0; i < n; i++) {
            CATEGORYINFO item;
            if (!tt_probe_peek_copy(&item, ci + i, sizeof(item))) return E_POINTER;
            Key k(category_path(item.catid), true);
            if (k.err) return hr_of(k.err);
            char name[12];
            WCHAR wname[12];
            snprintf(name, sizeof name, "%X", (unsigned)item.lcid);
            for (int c = 0; c < 12; c++) wname[c] = (WCHAR)(unsigned char)name[c];
            DWORD len = 0;
            while (len < 127 && item.desc[len]) len++;
            ustr text((const char16_t *)item.desc, len);
            LONG e = adv<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, const void *, DWORD)>("RegSetValueExW")(k.k, wname, 0, 1 /* REG_SZ */, text.c_str(), (len + 1) * (DWORD)sizeof(WCHAR));
            if (e) return hr_of(e);
        }
        return S_OK;
    }
    HRESULT WINAPI UnRegisterCategories(ULONG n, GUID *ids) override
    {
        if (n && !ids) return E_INVALIDARG;
        if (n && !tt_probe_read_array(ids, n, sizeof(GUID))) return E_POINTER;
        for (ULONG i = 0; i < n; i++) {
            GUID g;
            if (!tt_probe_peek_copy(&g, ids + i, sizeof(g))) return E_POINTER;
            delete_tree(category_path(g));
        }
        return S_OK;
    }
    HRESULT WINAPI RegisterClassImplCategories(const GUID &c, ULONG n, GUID *ids) override { return class_categories(c, IMPLEMENTED, n, ids, true); }
    HRESULT WINAPI UnRegisterClassImplCategories(const GUID &c, ULONG n, GUID *ids) override { return class_categories(c, IMPLEMENTED, n, ids, false); }
    HRESULT WINAPI RegisterClassReqCategories(const GUID &c, ULONG n, GUID *ids) override { return class_categories(c, REQUIRED, n, ids, true); }
    HRESULT WINAPI UnRegisterClassReqCategories(const GUID &c, ULONG n, GUID *ids) override { return class_categories(c, REQUIRED, n, ids, false); }
    HRESULT WINAPI EnumCategories(DWORD lcid, tt::IUnknown **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        std::vector<CATEGORYINFO> v;
        for (const GUID &g : Key(u"Component Categories", false).guids()) {
            CATEGORYINFO ci = { g, lcid, {} };
            if (description(Key(category_path(g), false), lcid, ci.desc, sizeof ci.desc) < 0) memset(ci.desc, 0, sizeof ci.desc);
            v.push_back(ci);
        }
        tt::IUnknown *en = new (std::nothrow) tt_snap::SnapEnum<CATEGORYINFO>(v, &IID_IEnumCATEGORYINFO);
        if (!en) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(out, &en, sizeof(en))) { en->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetCategoryDesc(const GUID &id, DWORD lcid, WCHAR **desc) override
    {
        if (!desc) return E_INVALIDARG;
        if (!probe_out_ptr((void **)desc)) return E_POINTER;
        GUID g;
        if (!tt_probe_guid_ref(id, &g)) return E_POINTER;
        Key k(category_path(g), false);
        if (k.err) return CAT_E_CATIDNOEXIST;
        WCHAR buf[128];
        if (HRESULT hr = description(k, lcid, buf, sizeof buf)) return hr;
        size_t n = (tt_wcslen(buf) + 1) * sizeof(WCHAR);
        WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc(n);
        if (!p) return E_OUTOFMEMORY;
        memcpy(p, buf, n);
        if (!tt_probe_poke_copy(desc, &p, sizeof(p))) { tt_CoTaskMemFree(p); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI EnumClassesOfCategories(ULONG nimpl, const GUID *impl, ULONG nreq, const GUID *req, tt::IUnknown **out) override
    {
        if (!nimpl || !out || (nimpl != (ULONG)-1 && !impl) || (nreq && nreq != (ULONG)-1 && !req)) return E_INVALIDARG;
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        if (nimpl != (ULONG)-1 && !tt_probe_read_array(impl, nimpl, sizeof(GUID))) return E_POINTER;
        if (nreq && nreq != (ULONG)-1 && !tt_probe_read_array(req, nreq, sizeof(GUID))) return E_POINTER;
        std::vector<GUID> v;
        for (const GUID &g : Key(u"CLSID", false).guids()) if (class_matches(g, nimpl, impl, nreq, req)) v.push_back(g);
        return enum_guids(v, out);
    }
    HRESULT WINAPI IsClassOfCategories(const GUID &clsid, ULONG nimpl, const GUID *impl, ULONG nreq, const GUID *req) override
    {
        if (!nimpl) return E_INVALIDARG;
        if ((nimpl != (ULONG)-1 && !impl) || (nreq && nreq != (ULONG)-1 && !req)) return E_POINTER;
        GUID c;
        if (!tt_probe_guid_ref(clsid, &c)) return E_POINTER;
        if (nimpl != (ULONG)-1 && !tt_probe_read_array(impl, nimpl, sizeof(GUID))) return E_POINTER;
        if (nreq && nreq != (ULONG)-1 && !tt_probe_read_array(req, nreq, sizeof(GUID))) return E_POINTER;
        return class_matches(c, nimpl, impl, nreq, req) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI EnumImplCategoriesOfClass(const GUID &clsid, tt::IUnknown **out) override { return enum_class(clsid, IMPLEMENTED, out); }
    HRESULT WINAPI EnumReqCategoriesOfClass(const GUID &clsid, tt::IUnknown **out) override { return enum_class(clsid, REQUIRED, out); }
};
HRESULT create_category_mgr(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    auto *m = new (std::nothrow) CategoryMgr;
    if (!m) return E_OUTOFMEMORY;
    HRESULT hr = static_cast<ICatRegister *>(m)->QueryInterface(iid, out);
    static_cast<ICatRegister *>(m)->Release();
    return hr;
}

class ResetEvent final : public ISynchronize, public ISynchronizeHandle {
    LONG refs_ = 1;
    HANDLE h_;
public:
    ResetEvent() : h_(TT_API("kernel32", "CreateEventW", HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))(nullptr, TRUE, FALSE, nullptr)) {}
    ~ResetEvent() { if (h_) TT_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(h_); }
    bool valid() const { return h_ != nullptr; }
    HRESULT WINAPI [[gnu::noinline]] TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_ISynchronize) iface = static_cast<ISynchronize *>(this);
        else if (g == IID_ISynchronizeHandle) iface = static_cast<ISynchronizeHandle *>(this);
        else return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, iface, static_cast<ISynchronize *>(this));
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI Wait(DWORD flags, DWORD ms) override
    {
        tt::SelfPin<ISynchronize> self_pin(this);
        HANDLE h = h_;
        DWORD index;
        return TT_API("ole32", "CoWaitForMultipleHandles", HRESULT (WINAPI *)(DWORD, DWORD, ULONG, const HANDLE *, DWORD *))(flags, ms, 1, &h, &index);
    }
    HRESULT WINAPI Signal() override { return TT_API("kernel32", "SetEvent", BOOL (WINAPI *)(HANDLE))(h_) ? S_OK : E_FAIL; }
    HRESULT WINAPI Reset() override { return TT_API("kernel32", "ResetEvent", BOOL (WINAPI *)(HANDLE))(h_) ? S_OK : E_FAIL; }
    HRESULT WINAPI [[gnu::noinline]] TT_NOSP GetHandle(HANDLE *h) override { if (!h) return E_POINTER; HANDLE hv = h_; return tt_probe_poke_copy(h, &hv, sizeof hv) ? S_OK : E_POINTER; }
};
HRESULT create_reset_event(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    auto *e = new (std::nothrow) ResetEvent;
    if (!e) return E_OUTOFMEMORY;
    if (!e->valid()) {
        DWORD err = tt_get_last_error();
        static_cast<ISynchronize *>(e)->Release();
        return err ? hr_of(err) : E_OUTOFMEMORY;
    }
    HRESULT hr = static_cast<ISynchronize *>(e)->QueryInterface(iid, out);
    static_cast<ISynchronize *>(e)->Release();
    return hr;
}
}
TT_COM_CLASS(StdComponentCategoriesMgr, CLSID_StdComponentCategoriesMgr, create_category_mgr)
TT_COM_CLASS(ManualResetEvent, CLSID_ManualResetEvent, create_reset_event)

WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);

static WINAPI HRESULT tt_comcat_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_comcat_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_comcat_DllUnregisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_comcat_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID c{}, i{};
    if (!rclsid || !riid || !tt_probe_peek_copy(&c, rclsid, sizeof c) || !tt_probe_peek_copy(&i, riid, sizeof i))
        return E_INVALIDARG;
    if (c == CLSID_StdComponentCategoriesMgr)
        return tt_com_builtin_class_object(c, i, ppv);
    return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
}

TT_EXPORTS("comcat", comcat,
    { "DllCanUnloadNow",     (void *)tt_comcat_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_comcat_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_comcat_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_comcat_DllUnregisterServer })
