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
#include "util/reg_list.h"
#include <string>
#include <vector>
#include <new>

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
/* a registry key under HKEY_CLASSES_ROOT, closed on destruction */
struct Key {
    HANDLE k = nullptr;
    LONG err;
    Key(const ustr &path, bool create)
    {
        HANDLE hkcr = (HANDLE)(LONG_PTR)(int)0x80000000;
        if (create) err = adv<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *)>("RegCreateKeyExW")(hkcr, (const WCHAR *)path.c_str(), 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &k, nullptr);
        else err = adv<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)>("RegOpenKeyExW")(hkcr, (const WCHAR *)path.c_str(), 0, 0x20019 /* KEY_READ */, &k);
    }
    ~Key() { if (k) adv<LONG (WINAPI *)(HANDLE)>("RegCloseKey")(k); }
    Key(const Key &) = delete;
    /* the subkeys whose name is a GUID; a key that is there but cannot be read: err */
    std::vector<GUID> guids()
    {
        std::vector<GUID> v;
        std::vector<ustr> names;
        if (!err) err = tt_reg_list_keys(k, names);
        if (tt_reg_gone(err)) err = 0;
        auto parse = (HRESULT (WINAPI *)(const WCHAR *, GUID *))tt_builtin_lookup("ole32", "IIDFromString");
        GUID g;
        for (const ustr &n : names) if (n.size() == 38 && parse((const WCHAR *)n.c_str(), &g) >= 0) v.push_back(g);
        return v;
    }
};
LONG delete_tree(const ustr &path) { return adv<LONG (WINAPI *)(HANDLE, const WCHAR *)>("RegDeleteTreeW")((HANDLE)(LONG_PTR)(int)0x80000000, (const WCHAR *)path.c_str()); }
ustr str(const GUID &g)
{
    WCHAR b[40] = {};
    ((int (WINAPI *)(const GUID *, WCHAR *, int))tt_builtin_lookup("ole32", "StringFromGUID2"))(&g, b, 40);
    return (const char16_t *)b;
}
ustr category_path(const GUID &id) { return u"Component Categories\\" + str(id); }
ustr class_path(const GUID &clsid, const char16_t *type) { return u"CLSID\\" + str(clsid) + u"\\" + type; }
constexpr const char16_t IMPLEMENTED[] = u"Implemented Categories", REQUIRED[] = u"Required Categories";
HRESULT hr_of(LONG e) { return e ? (HRESULT)(0x80070000u | (DWORD)e) : S_OK; }
bool among(const GUID &g, const GUID *list, ULONG n) { for (ULONG i = 0; i < n; i++) if (list[i] == g) return true; return false; }

/* the description for lcid, else for its language (default or neutral sublanguage) */
HRESULT description(const Key &k, DWORD lcid, WCHAR *buf, DWORD bytes)
{
    auto query = adv<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, void *, DWORD *)>("RegQueryValueExW");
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
    if (nreq != (ULONG)-1) {
        Key required(class_path(clsid, REQUIRED), false);
        for (const GUID &g : required.guids()) if (!among(g, req, nreq)) return false;
        if (required.err) return false;   /* nobody knows what it requires */
    }
    return true;
}

class CategoryMgr final : public ICatRegister, public ICatInformation {
    LONG refs_ = 1;
    static HRESULT class_categories(const GUID &clsid, const char16_t *type, ULONG n, const GUID *ids, bool add)
    {
        if (n && !ids) return E_INVALIDARG;
        for (ULONG i = 0; i < n; i++) {
            ustr path = class_path(clsid, type) + u"\\" + str(ids[i]);
            LONG e = add ? Key(path, true).err : delete_tree(path);
            if (e && (add || e != 2 /* ERROR_FILE_NOT_FOUND */)) return hr_of(e);
        }
        return S_OK;
    }
    static HRESULT enum_guids(const std::vector<GUID> &v, tt::IUnknown **out)
    {
        *out = new tt_snap::SnapEnum<GUID>(v, &IID_IEnumGUID);
        return S_OK;
    }
    static HRESULT enum_class(const GUID &clsid, const char16_t *type, tt::IUnknown **out)
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (Key(u"CLSID\\" + str(clsid), false).err) return (HRESULT)0x80040154; /* REGDB_E_CLASSNOTREG */
        Key k(class_path(clsid, type), false);
        std::vector<GUID> v = k.guids();
        return k.err ? hr_of(k.err) : enum_guids(v, out);
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IUnknown || *piid == IID_ICatRegister) *out = static_cast<ICatRegister *>(this);
        else if (*piid == IID_ICatInformation) *out = static_cast<ICatInformation *>(this);
        else { *out = nullptr; return E_NOINTERFACE; }
        AddRef();
        return S_OK;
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
        for (ULONG i = 0; i < n; i++) {
            Key k(category_path(ci[i].catid), true);
            if (k.err) return hr_of(k.err);
            char name[12];
            WCHAR wname[12];
            snprintf(name, sizeof name, "%X", (unsigned)ci[i].lcid);
            for (int c = 0; c < 12; c++) wname[c] = (WCHAR)(unsigned char)name[c];
            DWORD len = 0;
            while (len < 127 && ci[i].desc[len]) len++;
            ustr text((const char16_t *)ci[i].desc, len);
            LONG e = adv<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, const void *, DWORD)>("RegSetValueExW")(k.k, wname, 0, 1 /* REG_SZ */, text.c_str(), (len + 1) * (DWORD)sizeof(WCHAR));
            if (e) return hr_of(e);
        }
        return S_OK;
    }
    HRESULT WINAPI UnRegisterCategories(ULONG n, GUID *ids) override
    {
        if (n && !ids) return E_INVALIDARG;
        for (ULONG i = 0; i < n; i++) delete_tree(category_path(ids[i]));
        return S_OK;
    }
    HRESULT WINAPI RegisterClassImplCategories(const GUID &c, ULONG n, GUID *ids) override { return class_categories(c, IMPLEMENTED, n, ids, true); }
    HRESULT WINAPI UnRegisterClassImplCategories(const GUID &c, ULONG n, GUID *ids) override { return class_categories(c, IMPLEMENTED, n, ids, false); }
    HRESULT WINAPI RegisterClassReqCategories(const GUID &c, ULONG n, GUID *ids) override { return class_categories(c, REQUIRED, n, ids, true); }
    HRESULT WINAPI UnRegisterClassReqCategories(const GUID &c, ULONG n, GUID *ids) override { return class_categories(c, REQUIRED, n, ids, false); }
    HRESULT WINAPI EnumCategories(DWORD lcid, tt::IUnknown **out) override
    {
        if (!out) return E_POINTER;
        std::vector<CATEGORYINFO> v;
        Key all(u"Component Categories", false);
        const std::vector<GUID> ids = all.guids();
        if (all.err) { *out = nullptr; return hr_of(all.err); }
        for (const GUID &g : ids) {
            CATEGORYINFO ci = { g, lcid, {} };
            if (description(Key(category_path(g), false), lcid, ci.desc, sizeof ci.desc) < 0) memset(ci.desc, 0, sizeof ci.desc);
            v.push_back(ci);
        }
        *out = new (std::nothrow) tt_snap::SnapEnum<CATEGORYINFO>(v, &IID_IEnumCATEGORYINFO);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetCategoryDesc(const GUID &id, DWORD lcid, WCHAR **desc) override
    {
        if (!desc) return E_INVALIDARG;
        *desc = nullptr;
        Key k(category_path(id), false);
        if (k.err) return CAT_E_CATIDNOEXIST;
        WCHAR buf[128];
        if (HRESULT hr = description(k, lcid, buf, sizeof buf)) return hr;
        size_t n = (tt_wcslen(buf) + 1) * sizeof(WCHAR);
        *desc = (WCHAR *)tt_CoTaskMemAlloc(n);
        if (!*desc) return E_OUTOFMEMORY;
        memcpy(*desc, buf, n);
        return S_OK;
    }
    HRESULT WINAPI EnumClassesOfCategories(ULONG nimpl, const GUID *impl, ULONG nreq, const GUID *req, tt::IUnknown **out) override
    {
        if (!nimpl || !out || (nimpl != (ULONG)-1 && !impl) || (nreq && nreq != (ULONG)-1 && !req)) return E_INVALIDARG;
        std::vector<GUID> v;
        Key all(u"CLSID", false);
        const std::vector<GUID> ids = all.guids();
        if (all.err) { *out = nullptr; return hr_of(all.err); }
        for (const GUID &g : ids) if (class_matches(g, nimpl, impl, nreq, req)) v.push_back(g);
        return enum_guids(v, out);
    }
    HRESULT WINAPI IsClassOfCategories(const GUID &clsid, ULONG nimpl, const GUID *impl, ULONG nreq, const GUID *req) override
    {
        if (!nimpl) return E_INVALIDARG;
        if ((nimpl != (ULONG)-1 && !impl) || (nreq && nreq != (ULONG)-1 && !req)) return E_POINTER;
        return class_matches(clsid, nimpl, impl, nreq, req) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI EnumImplCategoriesOfClass(const GUID &clsid, tt::IUnknown **out) override { return enum_class(clsid, IMPLEMENTED, out); }
    HRESULT WINAPI EnumReqCategoriesOfClass(const GUID &clsid, tt::IUnknown **out) override { return enum_class(clsid, REQUIRED, out); }
};
HRESULT create_category_mgr(const GUID &iid, void **out)
{
    auto *m = new CategoryMgr;
    HRESULT hr = static_cast<ICatRegister *>(m)->QueryInterface(iid, out);
    static_cast<ICatRegister *>(m)->Release();
    return hr;
}

class ResetEvent final : public ISynchronize, public ISynchronizeHandle {
    LONG refs_ = 1;
    HANDLE h_;
    BOOL call(const char *fn) { return ((BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", fn))(h_); }
public:
    ResetEvent() : h_(((HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))tt_builtin_lookup("kernel32", "CreateEventW"))(nullptr, TRUE, FALSE, nullptr)) {}
    ~ResetEvent() { if (h_) call("CloseHandle"); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IUnknown || *piid == IID_ISynchronize) *out = static_cast<ISynchronize *>(this);
        else if (*piid == IID_ISynchronizeHandle) *out = static_cast<ISynchronizeHandle *>(this);
        else { *out = nullptr; return E_NOINTERFACE; }
        AddRef();
        return S_OK;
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
        DWORD index;
        return ((HRESULT (WINAPI *)(DWORD, DWORD, ULONG, const HANDLE *, DWORD *))tt_builtin_lookup("ole32", "CoWaitForMultipleHandles"))(flags, ms, 1, &h_, &index);
    }
    HRESULT WINAPI Signal() override { return call("SetEvent") ? S_OK : E_FAIL; }
    HRESULT WINAPI Reset() override { return call("ResetEvent") ? S_OK : E_FAIL; }
    HRESULT WINAPI GetHandle(HANDLE *h) override { if (!h) return E_POINTER; *h = h_; return S_OK; }
};
HRESULT create_reset_event(const GUID &iid, void **out)
{
    auto *e = new ResetEvent;
    HRESULT hr = static_cast<ISynchronize *>(e)->QueryInterface(iid, out);
    static_cast<ISynchronize *>(e)->Release();
    return hr;
}
}
TT_COM_CLASS(StdComponentCategoriesMgr, CLSID_StdComponentCategoriesMgr, create_category_mgr)
TT_COM_CLASS(ManualResetEvent, CLSID_ManualResetEvent, create_reset_event)

HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);

static WINAPI HRESULT tt_comcat_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_comcat_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_comcat_DllUnregisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_comcat_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    if (*rclsid == CLSID_StdComponentCategoriesMgr)
        return tt_com_builtin_class_object(*rclsid, *riid, ppv);
    return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
}

TT_EXPORTS("comcat", comcat,
    { "DllCanUnloadNow",     (void *)tt_comcat_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_comcat_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_comcat_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_comcat_DllUnregisterServer })
