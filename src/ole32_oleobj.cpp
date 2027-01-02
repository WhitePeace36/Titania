/*
 * ole32 embedding helpers on IStorage (MFC's COleClientItem / COleDocument use them):
 *
 *  - OleSave: WriteClassStg, then IPersistStorage::Save.
 *  - OleLoad: the class the storage names (ReadClassStg), created and loaded through
 *    IPersistStorage::Load, with the client site set first when the class asks for it
 *    (OLEMISC_SETCLIENTSITEFIRST) and after the load otherwise.
 *  - OleCreate: a new object of the class, IPersistStorage::InitNew on the container's storage,
 *    the client site, and the cache for the requested rendering (IOleCache, when the object has one).
 *  - OleCreateFromFile: a compound file with a class is copied into the storage and loaded
 *    (OleLoad); any other file's class (GetClassFile, by extension) is created, initialised on the
 *    storage and loaded from the file (IPersistFile::Load).
 * Objects come from CoCreateInstance (registered class objects, builtin classes, servers).
 */
#include "ole32_storage.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/peek_len.h"
#include <string.h>

using namespace tt_stg;

#define OO_API(dll, name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })

namespace ttole {
struct IPersistStorage : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI InitNew(IStorage *) = 0;
    virtual HRESULT WINAPI Load(IStorage *) = 0;
    virtual HRESULT WINAPI Save(IStorage *, BOOL same) = 0;
    virtual HRESULT WINAPI SaveCompleted(IStorage *) = 0;
    virtual HRESULT WINAPI HandsOffStorage() = 0;
};
struct IPersistFile : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(const WCHAR *name, DWORD mode) = 0;
    virtual HRESULT WINAPI Save(const WCHAR *name, BOOL remember) = 0;
    virtual HRESULT WINAPI SaveCompleted(const WCHAR *name) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **name) = 0;
};
struct IOleObject : tt::IUnknown {
    virtual HRESULT WINAPI SetClientSite(tt::IUnknown *site) = 0;
    virtual HRESULT WINAPI GetClientSite(tt::IUnknown **site) = 0;
    virtual HRESULT WINAPI SetHostNames(const WCHAR *, const WCHAR *) = 0;
    virtual HRESULT WINAPI Close(DWORD) = 0;
    virtual HRESULT WINAPI SetMoniker(DWORD, void *) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD, DWORD, void **) = 0;
    virtual HRESULT WINAPI InitFromData(void *, BOOL, DWORD) = 0;
    virtual HRESULT WINAPI GetClipboardData(DWORD, void **) = 0;
    virtual HRESULT WINAPI DoVerb(LONG, void *, void *, LONG, HWND, const void *) = 0;
    virtual HRESULT WINAPI EnumVerbs(void **) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI IsUpToDate() = 0;
    virtual HRESULT WINAPI GetUserClassID(GUID *) = 0;
    virtual HRESULT WINAPI GetUserType(DWORD, WCHAR **) = 0;
    virtual HRESULT WINAPI SetExtent(DWORD, void *) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD, void *) = 0;
    virtual HRESULT WINAPI Advise(void *, DWORD *) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **) = 0;
    virtual HRESULT WINAPI GetMiscStatus(DWORD aspect, DWORD *status) = 0;
    virtual HRESULT WINAPI SetColorScheme(void *) = 0;
};
struct FORMATETC_ { WORD cfFormat; void *ptd; DWORD dwAspect; LONG lindex; DWORD tymed; };
struct IOleCache : tt::IUnknown {
    virtual HRESULT WINAPI Cache(FORMATETC_ *fmt, DWORD advf, DWORD *conn) = 0;
};
}
using namespace ttole;

namespace {
TT_GUID(IID_IPersistStorage, 0x0000010a, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFile, 0x0000010b, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleObject, 0x00000112, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleCache, 0x0000011e, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_NULL_, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
constexpr DWORD OLEMISC_SETCLIENTSITEFIRST = 0x20000;
enum { OLERENDER_NONE = 0, OLERENDER_DRAW = 1, OLERENDER_FORMAT = 2, OLERENDER_ASIS = 3 };
constexpr DWORD CLSCTX_INPROC_SERVER_ = 1, CLSCTX_INPROC_HANDLER_ = 2;

HRESULT create(const GUID &clsid, const GUID &iid, void **out)
{
    typedef HRESULT (WINAPI *cci_t)(const GUID *, void *, DWORD, const GUID *, void **);
    const cci_t cci = (cci_t)OO_API("ole32", "CoCreateInstance");
    /* in-process only, as Windows: a local server starts when the object runs (OleRun, DoVerb), not
     * because a document names its class */
    return cci(&clsid, nullptr, CLSCTX_INPROC_SERVER_ | CLSCTX_INPROC_HANDLER_, &iid, out);
}
void safe_rel(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
DWORD misc_status(tt::IUnknown *obj, IOleObject **ole)
{
    *ole = nullptr;
    if (!tt_probe_com_slots(obj, {0}, false)) return 0;
    DWORD st = 0;
    GUID giid = IID_IOleObject;
    HRESULT hr;
    { tt::AppCall app; hr = obj->QueryInterface(giid, (void **)ole); }
    if (hr < 0 || !*ole) { *ole = nullptr; return 0; }
    tt::CallRefs refs;
    refs.hold(*ole, safe_rel);
    if (!tt_probe_com_slots(*ole, {22}, false)) { *ole = nullptr; return 0; }
    { tt::AppCall app; (*ole)->GetMiscStatus(1 /* DVASPECT_CONTENT */, &st); }
    refs.give(*ole);
    return st;
}
/* OleCreate's rendering option: the object runs and its picture is cached */
HRESULT setup_cache(tt::IUnknown *obj, DWORD render, FORMATETC_ *fmt)
{
    if (render == OLERENDER_NONE || render == OLERENDER_ASIS) return S_OK;
    if (render != OLERENDER_DRAW && render != OLERENDER_FORMAT) return E_INVALIDARG;
    if (render == OLERENDER_FORMAT && !fmt) return E_INVALIDARG;
    FORMATETC_ f = { 0, nullptr, 1, -1, 0 };
    if (render == OLERENDER_FORMAT && !tt_peek_copy(&f, fmt, sizeof(f))) return E_POINTER;
    if (!tt_probe_com_slots(obj, {0}, false)) return E_POINTER;
    HRESULT hr = ((HRESULT (WINAPI *)(tt::IUnknown *))OO_API("ole32", "OleRun"))(obj);
    if (hr < 0) return hr;
    IOleCache *c = nullptr;
    GUID giid = IID_IOleCache;
    HRESULT qhr;
    { tt::AppCall app; qhr = obj->QueryInterface(giid, (void **)&c); }
    if (qhr < 0 || !c) return S_OK;   /* an object without a cache draws itself */
    tt::CallRefs refs;
    refs.hold(c, safe_rel);
    if (!tt_probe_com_slots(c, {3}, false)) return E_POINTER;
    DWORD conn = 0;
    { tt::AppCall app; hr = c->Cache(&f, 2 /* ADVF_PRIMEFIRST */, &conn); }
    return hr;
}

/* a new object initialised on `stg` (InitNew) or loaded from it (Load), with the site set in the right order */
HRESULT make_object(const GUID &clsid, bool load, IStorage *stg, tt::IUnknown *site, tt::IUnknown **obj_out)
{
    *obj_out = nullptr;
    tt::IUnknown *obj = nullptr;
    GUID gunk = IID_IUnknown;
    HRESULT hr = create(clsid, gunk, (void **)&obj);
    /* a stored object whose class is not here: the default handler shows its cached picture; without any class: an error */
    if (hr < 0 && load && !(clsid == GUID{})) hr = ((HRESULT (WINAPI *)(const GUID *, void *, const GUID *, void **))OO_API("ole32", "OleCreateDefaultHandler"))(&clsid, nullptr, &gunk, (void **)&obj);
    if (hr < 0) return hr;
    if (!obj) return (HRESULT)0x8000FFFF;
    tt::CallRefs refs;
    refs.hold(obj, safe_rel);
    if (!tt_probe_com_slots(obj, {0, 2}, false)) return E_POINTER;
    if (site && !tt_probe_com_iface(site, 3, false)) return E_POINTER;
    if (!load) {
        if (!tt_probe_com_slots(stg, {15}, false)) return E_POINTER;
        GUID gclsid = clsid;
        { tt::AppCall app; stg->SetClass(gclsid); }   /* what OleLoad goes by */
    }
    IOleObject *ole = nullptr;
    DWORD misc = site ? misc_status(obj, &ole) : 0;
    if (ole) refs.hold(ole, safe_rel);
    bool site_first = ole && (misc & OLEMISC_SETCLIENTSITEFIRST);
    if (site_first && tt_probe_com_slots(ole, {3}, false)) { tt::AppCall app; ole->SetClientSite(site); }
    IPersistStorage *ps = nullptr;
    GUID giid_ps = IID_IPersistStorage;
    { tt::AppCall app; hr = obj->QueryInterface(giid_ps, (void **)&ps); }
    if (hr >= 0) {
        if (!ps) {
            hr = E_NOINTERFACE;
        } else {
            refs.hold(ps, safe_rel);
            if (!tt_probe_com_slots(ps, { load ? 6u : 5u }, false)) {
                hr = E_POINTER;
            } else {
                tt::AppCall app;
                hr = load ? ps->Load(stg) : ps->InitNew(stg);
            }
            refs.undo(ps);
        }
    }
    if (hr >= 0 && site && ole && !site_first && tt_probe_com_slots(ole, {3}, false)) { tt::AppCall app; ole->SetClientSite(site); }
    if (ole) refs.undo(ole);
    if (hr < 0) return hr;
    refs.give(obj);
    *obj_out = obj;
    return S_OK;
}
static HRESULT qi_publish_out(tt::IUnknown *obj, const GUID &req_iid, void **out)
{
    void *res = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = obj->QueryInterface(req_iid, &res); }
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(out, res)) {
        if (res) safe_rel(res);
        return E_POINTER;
    }
    return hr;
}
}

static WINAPI HRESULT tt_OleSave(IPersistStorage *ps, IStorage *stg, BOOL same)
{
    if (!ps || !stg) return E_INVALIDARG;
    if (!tt_probe_com_slots(ps, {3, 7}, false) || !tt_probe_com_slots(stg, {15}, false)) return E_POINTER;
    GUID clsid;
    HRESULT hr;
    { tt::AppCall app; hr = ps->GetClassID(&clsid); }
    if (hr < 0) return hr;
    { tt::AppCall app; hr = stg->SetClass(clsid); }
    if (hr < 0) return hr;
    { tt::AppCall app; return ps->Save(stg, same); }
}

static WINAPI HRESULT tt_OleLoad(IStorage *stg, const GUID *iid, tt::IUnknown *site, void **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!stg || !iid) return E_INVALIDARG;
    GUID req_iid{};
    if (!tt_probe_read_guid(iid, &req_iid)) return E_POINTER;
    void *stat_fn_ptr = nullptr;
    if (!tt_peek_com_slot(stg, 17, &stat_fn_ptr, false)) return E_POINTER;
    auto *st_g = static_cast<STATSTG *>(tt_heap_alloc(sizeof(STATSTG), true));
    if (!st_g) return E_OUTOFMEMORY;
    tt::UnwindUndo st_undo(st_g, [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); }, false);
    using stat_fn_t = HRESULT (WINAPI *)(IStorage *, STATSTG *, DWORD);
    HRESULT hr;
    { tt::AppCall app; hr = reinterpret_cast<stat_fn_t>(stat_fn_ptr)(stg, st_g, STATFLAG_NONAME); }
    GUID stg_clsid = st_g->clsid;
    st_undo.end();
    tt_heap_free(st_g);
    if (hr < 0) return hr;
    tt::IUnknown *obj;
    if ((hr = make_object(stg_clsid, true, stg, site, &obj)) < 0) return hr;
    tt::CallRefs refs;
    refs.hold(obj, safe_rel);
    return qi_publish_out(obj, req_iid, out);
}

static WINAPI HRESULT tt_OleCreate(const GUID *clsid, const GUID *iid, DWORD render, FORMATETC_ *fmt, tt::IUnknown *site, IStorage *stg, void **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!clsid || !iid || !stg) return E_INVALIDARG;
    if (render > OLERENDER_ASIS) return E_INVALIDARG;
    GUID cid{}, req_iid{};
    if (!tt_probe_read_guid(clsid, &cid) || !tt_probe_read_guid(iid, &req_iid)) return E_POINTER;
    if (!tt_probe_com_slots(stg, {15}, false)) return E_POINTER;
    tt::IUnknown *obj;
    HRESULT hr = make_object(cid, false, stg, site, &obj);
    if (hr < 0) return hr;
    tt::CallRefs refs;
    refs.hold(obj, safe_rel);
    if ((hr = setup_cache(obj, render, fmt)) >= 0) hr = qi_publish_out(obj, req_iid, out);
    return hr;
}

static WINAPI HRESULT tt_OleCreateFromFile(const GUID *clsid, const WCHAR *file, const GUID *iid, DWORD render, FORMATETC_ *fmt,
                                           tt::IUnknown *site, IStorage *stg, void **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!file || !iid || !stg) return E_INVALIDARG;
    GUID cid = CLSID_NULL_, req_iid{};
    if (clsid && !tt_probe_read_guid(clsid, &cid)) return E_POINTER;
    if (clsid && !(cid == CLSID_NULL_)) return E_INVALIDARG;   /* reserved: CLSID_NULL */
    if (render > OLERENDER_ASIS) return E_INVALIDARG;
    if (!tt_probe_read_guid(iid, &req_iid)) return E_POINTER;
    size_t flen = 0;
    if (!tt_peek_len(file, &flen)) return E_POINTER;
    if (!tt_probe_com_slots(stg, {15}, false)) return E_POINTER;
    typedef HRESULT (WINAPI *gcf_t)(const WCHAR *, GUID *);
    GUID c;
    HRESULT hr = ((gcf_t)OO_API("ole32", "GetClassFile"))(file, &c);
    if (hr < 0) return hr;
    typedef HRESULT (WINAPI *isf_t)(const WCHAR *);
    if (((isf_t)OO_API("ole32", "StgIsStorageFile"))(file) == S_OK) {
        /* a compound document: its contents become the embedding */
        IStorage *src = nullptr;
        typedef HRESULT (WINAPI *oss_t)(const WCHAR *, void *, DWORD, void *, DWORD, IStorage **);
        if ((hr = ((oss_t)OO_API("ole32", "StgOpenStorage"))(file, nullptr, 0x10000 | 0x40 /* TRANSACTED | SHARE_DENY_NONE */, nullptr, 0, &src)) < 0) return hr;
        tt::CallRefs refs;
        if (src) refs.hold(src, safe_rel);
        void *copy_fn_ptr = nullptr;
        if (!src || !tt_peek_com_slot(src, 7, &copy_fn_ptr, false)) return E_POINTER;
        using copy_fn_t = HRESULT (WINAPI *)(IStorage *, DWORD, const GUID *, void *, IStorage *);
        { tt::AppCall app; hr = reinterpret_cast<copy_fn_t>(copy_fn_ptr)(src, 0, nullptr, nullptr, stg); }
        refs.undo(src);
        if (hr < 0) return hr;
        tt::IUnknown *obj;
        if ((hr = make_object(c, true, stg, site, &obj)) < 0) return hr;
        refs.hold(obj, safe_rel);
        if ((hr = setup_cache(obj, render, fmt)) >= 0) hr = qi_publish_out(obj, req_iid, out);
        return hr;
    }
    tt::IUnknown *obj;
    if ((hr = make_object(c, false, stg, site, &obj)) < 0) return hr;
    tt::CallRefs refs;
    refs.hold(obj, safe_rel);
    IPersistFile *pf = nullptr;
    GUID giid_pf = IID_IPersistFile;
    { tt::AppCall app; hr = obj->QueryInterface(giid_pf, (void **)&pf); }
    if (hr >= 0) {
        if (!pf) {
            hr = E_NOINTERFACE;
        } else {
            refs.hold(pf, safe_rel);
            if (!tt_probe_com_slots(pf, {5}, false)) {
                hr = E_POINTER;
            } else {
                tt::AppCall app;
                hr = pf->Load(file, 0 /* STGM_READ */);
            }
            refs.undo(pf);
        }
    }
    if (hr >= 0) hr = setup_cache(obj, render, fmt);
    if (hr >= 0) hr = qi_publish_out(obj, req_iid, out);
    return hr;
}

TT_EXPORTS("ole32", ole32_oleobj, TT_X(OleSave), TT_X(OleLoad), TT_X(OleCreate), TT_X(OleCreateFromFile))
