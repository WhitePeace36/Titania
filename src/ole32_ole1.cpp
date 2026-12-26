/*
 * ole32 closure wave OLE-1: the documented stragglers and the "semi-private" OLE 2 helpers (ole2sp.h).
 *
 *  - MonikerRelativePathTo (the generic part of IMoniker::RelativePathTo).
 *  - OleCreateEx / OleCreateLinkEx / OleCreateLinkFromDataEx / OleCreateLinkToFileEx: the base creator, then
 *    one IOleCache::Cache (no sink) or IDataObject::DAdvise (sink) per format, as Microsoft documents.
 *  - OleConvertOLESTREAMToIStorageEx: the base conversion, then the OLE 1.0 presentation object
 *    (MS-OLEDS 2.2.2/2.2.3) handed back in a medium instead of being stored.
 *  - IFillLockBytes: StgGetIFillLockBytesOnFile / OnILockBytes, StgOpenAsyncDocfileOnIFillLockBytes, refused as on Windows.
 *  - The "\1Ole" stream (MS-OLEDS 2.3.3): GetDocumentBitStg / SetDocumentBitStg, ReadOleStg / WriteOleStg;
 *    OpenOrCreateStream.
 *  - Validation helpers: IsValidPtrIn / IsValidPtrOut / IsValidIid, CoQueryReleaseObject.
 *
 * Wine has none of these (all stubs); the undocumented ones follow the OLE 2 SDK's ole2sp.h prototypes.
 */
#include "ole32_storage.h"
#include "com_moniker.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/call_refs.h"
#include "util/unwind_undo.h"
#include <string.h>

using namespace tt_stg;
using namespace ttcom;

/* interfaces called on program objects: a named namespace (GCC devirtualises anonymous ones) */
namespace ttole1 {

struct FORMATETC_ { WORD cfFormat; void *ptd; DWORD dwAspect; LONG lindex; DWORD tymed; };
struct STGMEDIUM_ { DWORD tymed; union { HANDLE hGlobal; IStream *pstm; } u; tt::IUnknown *pUnkForRelease; };
static_assert(sizeof(FORMATETC_) == (TT_64 ? 32 : 20) && sizeof(STGMEDIUM_) == (TT_64 ? 24 : 12));
struct IOleCache_ : tt::IUnknown {
    virtual HRESULT WINAPI Cache(FORMATETC_ *fmt, DWORD advf, DWORD *conn) = 0;
};
struct IDataObject_ : tt::IUnknown {
    virtual HRESULT WINAPI GetData(FORMATETC_ *, STGMEDIUM_ *) = 0;
    virtual HRESULT WINAPI GetDataHere(FORMATETC_ *, STGMEDIUM_ *) = 0;
    virtual HRESULT WINAPI QueryGetData(FORMATETC_ *) = 0;
    virtual HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_ *, FORMATETC_ *) = 0;
    virtual HRESULT WINAPI SetData(FORMATETC_ *, STGMEDIUM_ *, BOOL) = 0;
    virtual HRESULT WINAPI EnumFormatEtc(DWORD, void **) = 0;
    virtual HRESULT WINAPI DAdvise(FORMATETC_ *fmt, DWORD advf, tt::IUnknown *sink, DWORD *conn) = 0;
    virtual HRESULT WINAPI DUnadvise(DWORD conn) = 0;
};
struct IViewObject_ : tt::IUnknown {   /* only SetAdvise is called; the slots before it keep its place */
    virtual HRESULT WINAPI Draw(DWORD, LONG, void *, void *, void *, void *, const void *, const void *, void *, ULONG_PTR) = 0;
    virtual HRESULT WINAPI GetColorSet(DWORD, LONG, void *, void *, void *, void **) = 0;
    virtual HRESULT WINAPI Freeze(DWORD, LONG, void *, DWORD *) = 0;
    virtual HRESULT WINAPI Unfreeze(DWORD) = 0;
    virtual HRESULT WINAPI SetAdvise(DWORD aspects, DWORD advf, tt::IUnknown *sink) = 0;
};
struct IOleObject_ : tt::IUnknown {
    virtual HRESULT WINAPI SetClientSite(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI GetClientSite(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI SetHostNames(const WCHAR *, const WCHAR *) = 0;
    virtual HRESULT WINAPI Close(DWORD) = 0;
    virtual HRESULT WINAPI SetMoniker(DWORD, IMoniker *) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD assign, DWORD which, IMoniker **out) = 0;
};
struct OLESTREAM_;
struct OLESTREAMVTBL_ {
    DWORD (WINAPI *Get)(OLESTREAM_ *, void *, DWORD);
    DWORD (WINAPI *Put)(OLESTREAM_ *, const void *, DWORD);
};
struct OLESTREAM_ { OLESTREAMVTBL_ *lpstbl; };

TT_GUID(IID_IMoniker_, 0x0000000f, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleCache_1, 0x0000011e, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IViewObject_1, 0x0000010d, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDataObject_1, 0x0000010e, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

constexpr HRESULT MK_S_HIM_ = (HRESULT)0x000401E5, E_UNEXPECTED_ = (HRESULT)0x8000FFFF;
constexpr HRESULT DV_E_TYMED_ = (HRESULT)0x80040069, DV_E_STGMEDIUM_ = (HRESULT)0x80040066;
constexpr HRESULT CONVERT10_E_OLESTREAM_GET_ = (HRESULT)0x800401C0, CONVERT10_E_OLESTREAM_FMT_ = (HRESULT)0x800401C2;
constexpr HRESULT STG_E_FILEALREADYEXISTS_ = (HRESULT)0x80030050, STG_E_READFAULT_ = (HRESULT)0x8003001E, STG_E_WRITEFAULT_ = (HRESULT)0x8003001D, STG_E_MEDIUMFULL_ = (HRESULT)0x80030070;
constexpr DWORD STGM_SALL = 0x12;   /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE */

template <class F> static F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
static void release_com(void *p) { tt::com_release_safe((tt::IUnknown *)p); }

/* ================================================================== validation helpers (ole2sp.h) */

/* NULL is a valid "in" pointer; a non-NULL one must be readable for cb bytes */
static WINAPI BOOL tt_IsValidPtrIn(const void *, UINT) { return TRUE; }
static WINAPI BOOL tt_IsValidPtrOut(void *, UINT) { return TRUE; }
static WINAPI BOOL tt_IsValidIid(const GUID *) { return TRUE; }

/* the vtable of an object whose QueryInterface slot can be read, without trusting the pointer */
static void *class_of(tt::IUnknown *u)
{
    void *vtbl = nullptr, *qi = nullptr;
    return u && tt_peek_ptr(u, &vtbl) && vtbl && tt_peek_ptr(vtbl, &qi) && qi ? vtbl : nullptr;
}
struct OwnQi { void *file_moniker = nullptr, *docfile = nullptr, *substorage = nullptr; };
static OwnQi make_own_qi()
{
    OwnQi r;
    IMoniker *mk = nullptr;
    static const WCHAR name[] = { 'a', 0 };
    if (api<HRESULT (WINAPI *)(const WCHAR *, IMoniker **)>("ole32", "CreateFileMoniker")(name, &mk) >= 0 && mk) {
        r.file_moniker = class_of(mk);
        mk->Release();
    }
    ILockBytes *lb = nullptr;
    IStorage *stg = nullptr;
    if (api<HRESULT (WINAPI *)(void *, BOOL, ILockBytes **)>("ole32", "CreateILockBytesOnHGlobal")(nullptr, TRUE, &lb) >= 0 && lb) {
        if (api<HRESULT (WINAPI *)(ILockBytes *, DWORD, DWORD, IStorage **)>("ole32", "StgCreateDocfileOnILockBytes")(
                lb, 0x1012 /* CREATE | READWRITE | SHARE_EXCLUSIVE */, 0, &stg) >= 0 && stg) {
            r.docfile = class_of(stg);
            IStorage *sub = nullptr;
            if (stg->CreateStorage(name, 0x1012, 0, 0, &sub) >= 0 && sub) { r.substorage = class_of(sub); sub->Release(); }
            stg->Release();
        }
        lb->Release();
    }
    return r;
}
/* S_OK for the ole32 objects that hold a file open (file monikers, docfile storages) and so must be released
 * when their owner goes away, S_FALSE for anything else. Windows tells them by their QueryInterface; the
 * monikers here share one, so the class is told by its vtable. */
static WINAPI HRESULT tt_CoQueryReleaseObject(tt::IUnknown *u)
{
    void *cls = class_of(u);
    if (!cls) return S_FALSE;   /* NULL and unreadable objects too (Windows 11, ole_wave1:183/185/187) */
    static const OwnQi own = make_own_qi();
    return cls == own.file_moniker || cls == own.docfile || cls == own.substorage ? S_OK : S_FALSE;
}

/* ================================================================== MonikerRelativePathTo */

static bool is_generic_composite(IMoniker *mk)
{
    if (!tt_probe_com_slots(mk, {22}, false)) return false;
    DWORD sys = 0;
    HRESULT hr;
    { tt::AppCall app; hr = mk->IsSystemMoniker(&sys); }
    return hr == S_OK && sys == 1 /* MKSYS_GENERICCOMPOSITE */;
}
static HRESULT answer_him(IMoniker *dst, IMoniker **out)
{
    if (!tt::com_addref_safe(dst)) return E_POINTER;
    if (!tt_poke_copy(out, &dst, sizeof dst)) {
        tt::com_release_safe(dst);
        return E_POINTER;
    }
    return MK_S_HIM_;
}
/* dst is a generic composite: its first piece, and the composite of the pieces after it (NULL when none) */
static HRESULT split_first(IMoniker *dst, IMoniker **first, IMoniker **rest)
{
    *first = *rest = nullptr;
    if (!tt_probe_com_slots(dst, {12}, false)) return E_POINTER;
    tt::CallRefs refs;
    IEnumMoniker *e = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = dst->Enum(TRUE, &e); }
    if (hr < 0 || !e) return hr < 0 ? hr : E_UNEXPECTED_;
    refs.hold(e, release_com);
    if (!tt_probe_com_slots(e, {3}, false)) return E_POINTER;
    HRESULT nhr;
    { tt::AppCall app; nhr = e->Next(1, first, nullptr); }
    if (nhr != S_OK || !*first) { *first = nullptr; return E_UNEXPECTED_; }
    refs.hold(*first, release_com);
    auto compose = api<HRESULT (WINAPI *)(IMoniker *, IMoniker *, IMoniker **)>("ole32", "CreateGenericComposite");
    IMoniker *piece = nullptr;
    hr = S_OK;
    while (hr >= 0) {
        { tt::AppCall app; nhr = e->Next(1, &piece, nullptr); }
        if (nhr != S_OK || !piece) break;
        refs.hold(piece, release_com);
        if (!*rest) {
            *rest = piece;
        } else {
            IMoniker *both = nullptr;
            hr = compose(*rest, piece, &both);
            if (hr >= 0 && both) refs.hold(both, release_com);
            refs.undo(piece);
            refs.undo(*rest);
            *rest = both;
        }
        piece = nullptr;
    }
    if (hr < 0) { *first = nullptr; *rest = nullptr; return hr; }
    refs.give(*first);
    if (*rest) refs.give(*rest);
    return hr;
}
/* reserved must be nonzero. The caller is src's own RelativePathTo, which must not be called back for two simple
 * monikers. */
static WINAPI HRESULT tt_MonikerRelativePathTo(IMoniker *src, IMoniker *dst, IMoniker **out, BOOL reserved)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!src || !dst || !reserved) return E_INVALIDARG;
    if (!tt_probe_com_slots(src, {22}, false) || !tt_probe_com_slots(dst, {22}, false)) return E_POINTER;
    if (is_generic_composite(src)) {
        if (!tt_probe_com_slots(src, {19}, false)) return E_POINTER;
        tt::AppCall app;
        return src->RelativePathTo(dst, out);   /* the composite does the generic walk */
    }
    if (!is_generic_composite(dst)) return answer_him(dst, out);
    /* simple source, composite destination: relate src to the first piece, keep the rest */
    tt::CallRefs refs;
    IMoniker *first, *rest;
    HRESULT hr = split_first(dst, &first, &rest);
    if (hr < 0) return hr;
    if (first) refs.hold(first, release_com);
    if (rest) refs.hold(rest, release_com);
    if (!tt_probe_com_slots(src, {13}, false)) return E_POINTER;
    HRESULT eq;
    { tt::AppCall app; eq = src->IsEqual(first); }
    if (eq == S_OK) {
        refs.undo(first);
        if (!rest) return answer_him(dst, out);   /* a one-piece composite equal to src: nothing left to walk */
        if (!tt_poke_copy(out, &rest, sizeof rest)) return E_POINTER;
        refs.give(rest);
        return S_OK;
    }
    if (!tt_probe_com_slots(src, {19}, false)) return E_POINTER;
    IMoniker *rel = nullptr;
    { tt::AppCall app; hr = src->RelativePathTo(first, &rel); }
    if (hr >= 0 && rel) refs.hold(rel, release_com);
    refs.undo(first);
    if (hr != S_OK || !rel)   /* no relation to the first piece: the destination itself */
        return answer_him(dst, out);
    if (!rest) {
        if (!tt_poke_copy(out, &rel, sizeof rel)) return E_POINTER;
        refs.give(rel);
        return S_OK;
    }
    return api<HRESULT (WINAPI *)(IMoniker *, IMoniker *, IMoniker **)>("ole32", "CreateGenericComposite")(rel, rest, out);
}

/* ================================================================== OleCreate*Ex */

constexpr DWORD OLERENDER_NONE_ = 0, OLERENDER_DRAW_ = 1, OLERENDER_FORMAT_ = 2, OLERENDER_ASIS_ = 3;

/* The argument rules Microsoft documents for the whole family: formats (and their advf) only with
 * OLERENDER_FORMAT, where there is at least one (Windows 11 also takes one with OLERENDER_NONE and does not use
 * it); connections only with a sink. */
static HRESULT create_ex_check(const GUID *iid, DWORD flags, DWORD render, ULONG n, const DWORD *advf, const FORMATETC_ *fmts,
                               tt::IUnknown *sink, const DWORD *conns, IStorage *stg, void **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!iid || !stg) return E_INVALIDARG;
    if (flags & ~1u /* OLECREATE_LEAVERUNNING */) return E_INVALIDARG;
    if (render > OLERENDER_ASIS_) return E_INVALIDARG;
    if (render == OLERENDER_FORMAT_ || (render == OLERENDER_NONE_ && n == 1) ? (!n || !advf || !fmts) : (n || advf || fmts)) return E_INVALIDARG;
    if (conns && !sink) return E_INVALIDARG;
    if (!tt_probe_read_guid(iid) || !tt_probe_com_slots(stg, {0}, false)) return E_POINTER;
    if (n && (!tt_probe_read_array(advf, n, sizeof(DWORD)) || !tt_probe_read_array(fmts, n, sizeof(FORMATETC_)))) return E_POINTER;
    if (conns && n && !tt_probe_write_array((void *)conns, n, sizeof(DWORD))) return E_POINTER;
    return S_OK;
}
static GUID *stage_guid(tt::CallRefs &refs, const GUID &g)
{
    GUID *p = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), false));
    if (!p) return nullptr;
    *p = g;
    refs.hold(p, tt_heap_free);
    return p;
}
/* After the base creator made the object: one Cache (no sink) or DAdvise (sink) per format. A failure undoes
 * the connections made so far and the object. */
static HRESULT create_ex_formats(void **out, tt::IUnknown *obj, ULONG n, DWORD *advf, FORMATETC_ *fmts, tt::IUnknown *sink, DWORD *conns)
{
    tt::CallRefs refs;
    refs.hold(obj, release_com);
    auto clear_out = [&]() { void *z = nullptr; (void)tt_poke_copy(out, &z, sizeof z); };
    if (!tt_probe_com_slots(obj, {0, 2}, false)) { clear_out(); return E_POINTER; }
    HRESULT hr = S_OK;
    if (!sink) {
        GUID *giid = stage_guid(refs, IID_IOleCache_1);
        if (!giid) { clear_out(); return E_OUTOFMEMORY; }
        IOleCache_ *cache = nullptr;
        { tt::AppCall app; hr = obj->QueryInterface(*giid, (void **)&cache); }
        refs.undo(giid);
        if (hr >= 0 && cache) {
            refs.hold(cache, release_com);
            if (!tt_probe_com_slots(cache, {3}, false)) {
                hr = E_POINTER;
            } else {
                for (ULONG i = 0; i < n && hr >= 0; i++) {
                    DWORD conn = 0, a = 0;
                    if (!tt_peek_copy(&a, &advf[i], sizeof a)) { hr = E_POINTER; break; }
                    { tt::AppCall app; hr = cache->Cache(&fmts[i], a, &conn); }
                }
            }
            refs.undo(cache);
        }
    } else {
        GUID *giid = stage_guid(refs, IID_IDataObject_1);
        if (!giid) { clear_out(); return E_OUTOFMEMORY; }
        IDataObject_ *data = nullptr;
        { tt::AppCall app; hr = obj->QueryInterface(*giid, (void **)&data); }
        refs.undo(giid);
        if (hr >= 0 && data) {
            refs.hold(data, release_com);
            if (!tt_probe_com_slots(data, {9, 10}, false)) {
                hr = E_POINTER;
            } else {
                ULONG made = 0;
                for (; made < n; made++) {
                    DWORD conn = 0, a = 0;
                    if (!tt_peek_copy(&a, &advf[made], sizeof a)) { hr = E_POINTER; break; }
                    { tt::AppCall app; hr = data->DAdvise(&fmts[made], a, sink, &conn); }
                    if (hr < 0) break;
                    if (conns && !tt_poke_copy(&conns[made], &conn, sizeof conn)) {
                        { tt::AppCall app; data->DUnadvise(conn); }
                        hr = E_POINTER;
                        break;
                    }
                }
                /* without the caller's array the connections cannot be named again: the object's release drops them */
                if (hr < 0 && conns)
                    for (ULONG k = 0; k < made; k++) {
                        DWORD c = 0, z = 0;
                        if (tt_peek_copy(&c, &conns[k], sizeof c)) {
                            { tt::AppCall app; data->DUnadvise(c); }
                            (void)tt_poke_copy(&conns[k], &z, sizeof z);
                        }
                    }
            }
            refs.undo(data);
        }
    }
    if (hr < 0) clear_out();
    else refs.give(obj);
    return hr;
}
/* OLERENDER_DRAW with a sink: the sink becomes the object's view advise (IViewObject::SetAdvise, content
 * aspect), as Microsoft documents. A view advise has no connection id, so the caller's array stays untouched;
 * an object without IViewObject, or one that refuses the sink, is still the created object. */
static void create_ex_view_advise(tt::IUnknown *obj, tt::IUnknown *sink)
{
    if (!tt_probe_com_slots(obj, {0}, false)) return;
    tt::CallRefs refs;
    GUID *giid = stage_guid(refs, IID_IViewObject_1);
    if (!giid) return;
    IViewObject_ *view = nullptr;
    HRESULT qhr;
    { tt::AppCall app; qhr = obj->QueryInterface(*giid, (void **)&view); }
    refs.undo(giid);
    if (qhr < 0 || !view) return;
    refs.hold(view, release_com);
    if (tt_probe_com_slots(view, {7}, false)) { tt::AppCall app; view->SetAdvise(1 /* DVASPECT_CONTENT */, 0, sink); }
}
/* The base creators run with OLERENDER_NONE when the Ex call lists formats: each format gets its own advf here.
 * OLECREATE_LEAVERUNNING has nothing to act on: the base creators do not run the object (the handler starts
 * its server only on IRunnableObject::Run). */
template <class Base> static HRESULT create_ex(Base base, const GUID *iid, DWORD flags, DWORD render, ULONG n, DWORD *advf,
                                               FORMATETC_ *fmts, tt::IUnknown *sink, DWORD *conns, IStorage *stg, void **out)
{
    HRESULT hr = create_ex_check(iid, flags, render, n, advf, fmts, sink, conns, stg, out);
    if (hr < 0) return hr;
    hr = base(render == OLERENDER_FORMAT_ ? OLERENDER_NONE_ : render);
    if (hr < 0) return hr;
    void *obj_raw = nullptr;
    if (!tt_peek_copy(&obj_raw, out, sizeof obj_raw)) return E_POINTER;
    if (!obj_raw) return hr;
    if (render == OLERENDER_DRAW_ && sink) {
        tt::CallRefs refs;
        refs.hold((tt::IUnknown *)obj_raw, release_com);
        create_ex_view_advise((tt::IUnknown *)obj_raw, sink);
        refs.give((tt::IUnknown *)obj_raw);
    }
    if (render != OLERENDER_FORMAT_) return hr;
    return create_ex_formats(out, (tt::IUnknown *)obj_raw, n, advf, fmts, sink, conns);
}

static WINAPI HRESULT tt_OleCreateEx(const GUID *clsid, const GUID *iid, DWORD flags, DWORD render, ULONG n, DWORD *advf,
                                     FORMATETC_ *fmts, tt::IUnknown *sink, DWORD *conns, tt::IUnknown *site, IStorage *stg, void **out)
{
    typedef HRESULT (WINAPI *fn_t)(const GUID *, const GUID *, DWORD, FORMATETC_ *, tt::IUnknown *, IStorage *, void **);
    return create_ex([&](DWORD r) { return clsid ? api<fn_t>("ole32", "OleCreate")(clsid, iid, r, nullptr, site, stg, out) : E_INVALIDARG; },
                     iid, flags, render, n, advf, fmts, sink, conns, stg, out);
}
static WINAPI HRESULT tt_OleCreateLinkEx(IMoniker *mk, const GUID *iid, DWORD flags, DWORD render, ULONG n, DWORD *advf,
                                         FORMATETC_ *fmts, tt::IUnknown *sink, DWORD *conns, tt::IUnknown *site, IStorage *stg, void **out)
{
    typedef HRESULT (WINAPI *fn_t)(IMoniker *, const GUID *, DWORD, FORMATETC_ *, tt::IUnknown *, IStorage *, void **);
    return create_ex([&](DWORD r) { return api<fn_t>("ole32", "OleCreateLink")(mk, iid, r, nullptr, site, stg, out); },
                     iid, flags, render, n, advf, fmts, sink, conns, stg, out);
}
static WINAPI HRESULT tt_OleCreateLinkFromDataEx(tt::IUnknown *src, const GUID *iid, DWORD flags, DWORD render, ULONG n, DWORD *advf,
                                                 FORMATETC_ *fmts, tt::IUnknown *sink, DWORD *conns, tt::IUnknown *site, IStorage *stg, void **out)
{
    typedef HRESULT (WINAPI *fn_t)(tt::IUnknown *, const GUID *, DWORD, FORMATETC_ *, tt::IUnknown *, IStorage *, void **);
    return create_ex([&](DWORD r) { return api<fn_t>("ole32", "OleCreateLinkFromData")(src, iid, r, nullptr, site, stg, out); },
                     iid, flags, render, n, advf, fmts, sink, conns, stg, out);
}
static WINAPI HRESULT tt_OleCreateLinkToFileEx(const WCHAR *file, const GUID *iid, DWORD flags, DWORD render, ULONG n, DWORD *advf,
                                               FORMATETC_ *fmts, tt::IUnknown *sink, DWORD *conns, tt::IUnknown *site, IStorage *stg, void **out)
{
    typedef HRESULT (WINAPI *fn_t)(const WCHAR *, const GUID *, DWORD, FORMATETC_ *, tt::IUnknown *, IStorage *, void **);
    return create_ex([&](DWORD r) { return api<fn_t>("ole32", "OleCreateLinkToFile")(file, iid, r, nullptr, site, stg, out); },
                     iid, flags, render, n, advf, fmts, sink, conns, stg, out);
}

/* ================================================================== OleConvertOLESTREAMToIStorageEx */

constexpr DWORD TYMED_HGLOBAL_ = 1, TYMED_ISTREAM_ = 4, TYMED_NULL_ = 0;

using os_get_fn = DWORD (WINAPI *)(OLESTREAM_ *, void *, DWORD);
static os_get_fn os_peek_get(const OLESTREAM_ *os)
{
    OLESTREAMVTBL_ *vtbl = nullptr;
    os_get_fn get_fn = nullptr;
    if (!os || !tt_mem_readable(os, sizeof *os) || !tt_peek_copy(&vtbl, &os->lpstbl, sizeof vtbl) ||
        !vtbl || !tt_mem_readable(vtbl, sizeof *vtbl) || !tt_peek_copy(&get_fn, &vtbl->Get, sizeof get_fn) ||
        !tt_code_callable((const void *)get_fn))
        return nullptr;
    return get_fn;
}
static bool os_get(OLESTREAM_ *os, void *p, DWORD n)
{
    os_get_fn get_fn = os_peek_get(os);
    if (!get_fn) return false;
    tt::AppCall app;
    return get_fn(os, p, n) == n;
}
static bool os_u32(OLESTREAM_ *os, DWORD *v) { return os_get(os, v, 4); }
/* a LengthPrefixedAnsiString (the length counts the NUL); always NUL-terminated in buf */
static HRESULT os_str(OLESTREAM_ *os, char *buf, DWORD cap)
{
    DWORD n = 0;
    buf[0] = 0;
    if (!os_u32(os, &n)) return CONVERT10_E_OLESTREAM_GET_;
    if (n >= cap) return E_OUTOFMEMORY;
    if (n && !os_get(os, buf, n)) return CONVERT10_E_OLESTREAM_GET_;
    buf[n] = 0;
    return S_OK;
}
/* size bytes of the OLESTREAM into the medium: a caller's stream, or a new moveable HGLOBAL */
static HRESULT os_to_medium(OLESTREAM_ *os, DWORD size, const STGMEDIUM_ &in_med, STGMEDIUM_ *out_med, void **out_hglob)
{
    *out_hglob = nullptr;
    if (in_med.tymed == TYMED_ISTREAM_) {
        if (!tt_probe_com_slots(in_med.u.pstm, {4}, false)) return E_POINTER;
        if (!size) return S_OK;
        constexpr DWORD kChunk = 65536;
        BYTE *buf = static_cast<BYTE *>(tt_heap_alloc(kChunk, false));
        if (!buf) return E_OUTOFMEMORY;
        tt::UnwindUndo buf_u(buf, tt_heap_free);
        for (DWORD left = size; left;) {
            DWORD n = left < kChunk ? left : kChunk;
            ULONG put = 0;
            if (!os_get(os, buf, n)) { buf_u.end(); tt_heap_free(buf); return CONVERT10_E_OLESTREAM_GET_; }
            HRESULT hr;
            { tt::AppCall app; hr = in_med.u.pstm->Write(buf, n, &put); }
            if (hr < 0 || put != n) { buf_u.end(); tt_heap_free(buf); return hr < 0 ? hr : STG_E_WRITEFAULT_; }
            left -= n;
        }
        buf_u.end();
        tt_heap_free(buf);
        return S_OK;
    }
    void *h = tt_global_alloc(0x0002 /* GMEM_MOVEABLE */, size);
    BYTE *p = h ? (BYTE *)tt_global_lock(h) : nullptr;
    if (!p) { if (h) tt_global_free(h); return E_OUTOFMEMORY; }
    size_t hsz = 0;
    if (!tt_global_size(h, &hsz) || hsz < size) {
        tt_global_unlock(h);
        tt_global_free(h);
        return E_OUTOFMEMORY;
    }
    tt::UnwindUndo h_u(h, [](void *x) { tt_global_unlock(x); tt_global_free(x); });
    bool ok = !size || os_get(os, p, size);
    h_u.end();
    tt_global_unlock(h);
    if (!ok) { tt_global_free(h); return CONVERT10_E_OLESTREAM_GET_; }
    STGMEDIUM_ res = {};
    res.tymed = TYMED_HGLOBAL_;
    res.u.hGlobal = h;
    res.pUnkForRelease = nullptr;
    if (!tt_poke_copy(out_med, &res, sizeof res)) { tt_global_free(h); return E_POINTER; }
    *out_hglob = h;
    return S_OK;
}
/* The presentation object after the embedded object: header (version, FormatID 0 = none), class name, then a
 * standard (METAFILEPICT/BITMAP/DIB: width, height, size, data) or generic (clipboard format, size, data) body.
 * Format 0 is followed by the name of a registered one. OLE 1.0 heights grow upwards: handed out negated. */
static WINAPI HRESULT tt_OleConvertOLESTREAMToIStorageEx(OLESTREAM_ *os, IStorage *stg, WORD *cf, LONG *width, LONG *height,
                                                         DWORD *size, STGMEDIUM_ *med)
{
    if (!os || !stg || !cf || !width || !height || !size || !med) return E_INVALIDARG;
    if (!tt_mem_writable(cf, sizeof(*cf)) || !tt_mem_writable(width, sizeof(*width)) ||
        !tt_mem_writable(height, sizeof(*height)) || !tt_mem_writable(size, sizeof(*size)) ||
        !tt_mem_writable(med, sizeof(*med))) return E_POINTER;
    if (!os_peek_get(os)) return E_INVALIDARG;
    STGMEDIUM_ in_med = {};
    if (!tt_peek_copy(&in_med, med, sizeof in_med)) return E_POINTER;
    if (in_med.tymed != TYMED_NULL_ && in_med.tymed != TYMED_ISTREAM_) return DV_E_TYMED_;
    if (in_med.tymed == TYMED_ISTREAM_ && !in_med.u.pstm) return DV_E_STGMEDIUM_;
    if (in_med.tymed == TYMED_ISTREAM_ && !tt_probe_com_slots(in_med.u.pstm, {4}, false)) return E_POINTER;
    if (!tt_probe_com_iface(stg, 3, false)) return E_POINTER;
    *cf = 0; *width = *height = 0; *size = 0;
    HRESULT hr = api<HRESULT (WINAPI *)(OLESTREAM_ *, IStorage *, const void *)>("ole32", "OleConvertOLESTREAMToIStorage")(os, stg, nullptr);
    if (hr < 0) return hr;
    DWORD ver = 0, format_id = 0;
    if (!os_u32(os, &ver) || !os_u32(os, &format_id)) return CONVERT10_E_OLESTREAM_GET_;
    if (!format_id) return S_OK;   /* no presentation: the medium stays as given */
    char cls[256];
    if ((hr = os_str(os, cls, sizeof cls)) < 0) return hr;
    DWORD w = 0, h = 0, n = 0, fmt = 0;
    if (!strcmp(cls, "METAFILEPICT")) fmt = 3;
    else if (!strcmp(cls, "BITMAP")) fmt = 2;
    else if (!strcmp(cls, "DIB")) fmt = 8;
    if (fmt) {
        if (!os_u32(os, &w) || !os_u32(os, &h)) return CONVERT10_E_OLESTREAM_GET_;
    } else {
        if (!os_u32(os, &fmt)) return CONVERT10_E_OLESTREAM_GET_;
        if (!fmt) {
            char name[256];
            if ((hr = os_str(os, name, sizeof name)) < 0) return hr;
            fmt = api<UINT (WINAPI *)(const char *)>("user32", "RegisterClipboardFormatA")(name);
        }
        if (!fmt || fmt > 0xFFFF) return CONVERT10_E_OLESTREAM_FMT_;
    }
    if (!os_u32(os, &n)) return CONVERT10_E_OLESTREAM_GET_;
    if (n >= 0x7FFFFFFFu) return E_OUTOFMEMORY; /* Win11 26100 ole32 presentation size limit (ole_wave1_573:678) */
    void *hglob = nullptr;
    if ((hr = os_to_medium(os, n, in_med, med, &hglob)) < 0) return hr;
    WORD out_cf = (WORD)fmt;
    LONG out_w = (LONG)w, out_h = (LONG)(0u - h);
    if (!tt_poke_copy(cf, &out_cf, sizeof out_cf) || !tt_poke_copy(width, &out_w, sizeof out_w) ||
        !tt_poke_copy(height, &out_h, sizeof out_h) || !tt_poke_copy(size, &n, sizeof n)) {
        if (hglob) {
            STGMEDIUM_ z = {};
            (void)tt_poke_copy(med, &z, sizeof z);
            tt_global_free(hglob);
        }
        return E_POINTER;
    }
    return S_OK;
}

/* ================================================================== the "\1Ole" stream */

static const WCHAR ole_name[] = { 1, 'O', 'l', 'e', 0 };
static WCHAR *stage_ole_name(tt::CallRefs &refs)
{
    WCHAR *p = static_cast<WCHAR *>(tt_heap_alloc(sizeof ole_name, false));
    if (!p) return nullptr;
    memcpy(p, ole_name, sizeof ole_name);
    refs.hold(p, tt_heap_free);
    return p;
}
constexpr DWORD OLE_VERSION = 0x02000001, OBJFLAGS_DOCUMENT = 2, OBJFLAGS_CONVERT = 4;
struct OleHeader { DWORD version, flags, update_opt, reserved; };   /* little-endian on disk, as in memory */

static HRESULT read_all(IStream *s, void *p, ULONG n)
{
    if (!tt_probe_com_slots(s, {3}, false)) return E_POINTER;
    ULONG got = 0;
    HRESULT hr;
    { tt::AppCall app; hr = s->Read(p, n, &got); }
    return hr < 0 ? hr : got == n ? S_OK : STG_E_READFAULT_;
}
static HRESULT write_all(IStream *s, const void *p, ULONG n)
{
    if (!tt_probe_com_slots(s, {4}, false)) return E_POINTER;
    ULONG put = 0;
    HRESULT hr;
    { tt::AppCall app; hr = s->Write(p, n, &put); }
    return hr < 0 ? hr : put == n ? S_OK : STG_E_WRITEFAULT_;
}

/* create, or open what is there */
static WINAPI HRESULT tt_OpenOrCreateStream(IStorage *stg, const WCHAR *name, IStream **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!stg || !name) return E_INVALIDARG;
    size_t nlen = 0;
    if (!tt_safe_cwcsnlen(name, 32768, &nlen)) return E_POINTER;
    if (!tt_probe_com_slots(stg, {3}, false)) return E_POINTER;
    HRESULT hr;
    { tt::AppCall app; hr = stg->CreateStream(name, STGM_SALL /* fails if there */, 0, 0, out); }
    if (hr == STG_E_FILEALREADYEXISTS_) {
        if (!tt_probe_com_slots(stg, {4}, false)) return E_POINTER;
        tt::AppCall app;
        hr = stg->OpenStream(name, nullptr, STGM_SALL, 0, out);
    }
    return hr;
}

/* S_OK: the document bit is set; S_FALSE: clear; a storage error when the stream is absent or short */
static WINAPI HRESULT tt_GetDocumentBitStg(IStorage *stg)
{
    if (!stg) return E_INVALIDARG;
    if (!tt_probe_com_slots(stg, {4}, false)) return E_POINTER;
    tt::CallRefs refs;
    WCHAR *gname = stage_ole_name(refs);
    if (!gname) return E_OUTOFMEMORY;
    IStream *s = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = stg->OpenStream(gname, nullptr, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, 0, &s); }
    refs.undo(gname);
    if (hr < 0 || !s) return hr < 0 ? hr : E_UNEXPECTED_;
    refs.hold(s, release_com);
    DWORD head[2] = {};
    hr = read_all(s, head, sizeof head);
    if (hr < 0) return hr;
    return (head[1] & OBJFLAGS_DOCUMENT) ? S_OK : S_FALSE;
}
/* sets or clears the bit; a storage without the stream (or with an empty one) gets a fresh header. A stream
 * that holds something but not a whole header is left as it is: the call fails. */
static WINAPI HRESULT tt_SetDocumentBitStg(IStorage *stg, BOOL document)
{
    if (!stg) return E_INVALIDARG;
    tt::CallRefs refs;
    WCHAR *gname = stage_ole_name(refs);
    if (!gname) return E_OUTOFMEMORY;
    IStream *s = nullptr;
    HRESULT hr = tt_OpenOrCreateStream(stg, gname, &s);
    refs.undo(gname);
    if (hr < 0 || !s) return hr < 0 ? hr : E_UNEXPECTED_;
    refs.hold(s, release_com);
    if (!tt_probe_com_slots(s, {3}, false)) return E_POINTER;
    OleHeader h = {};
    ULONG got = 0;
    { tt::AppCall app; hr = s->Read(&h, sizeof h, &got); }
    if (hr < 0 || (got && got < sizeof h))
        return hr < 0 ? hr : STG_E_READFAULT_;
    bool fresh = !got;
    if (fresh) h = { OLE_VERSION, 0, 0, 0 };
    DWORD nf = document ? h.flags | OBJFLAGS_DOCUMENT : h.flags & ~OBJFLAGS_DOCUMENT;
    if (fresh || nf != h.flags) {
        h.flags = nf;
        if (!tt_probe_com_slots(s, {5}, false)) return E_POINTER;
        { tt::AppCall app; hr = s->Seek(0, 0 /* STREAM_SEEK_SET */, nullptr); }
        if (hr >= 0) {
            DWORD no_moniker = 0;
            hr = write_all(s, &h, fresh ? sizeof h : 8);
            if (hr >= 0 && fresh) hr = write_all(s, &no_moniker, 4);
        }
    }
    return hr;
}

/* The header and the object's relative moniker out of "\1Ole"; every out pointer is optional. The stream
 * (positioned after the moniker) is handed out on request. */
static WINAPI HRESULT tt_ReadOleStg(IStorage *stg, DWORD *flags, DWORD *update_opt, DWORD *reserved, IMoniker **mk, IStream **stm_out)
{
    if ((flags && !tt_mem_writable(flags, sizeof(*flags))) ||
        (update_opt && !tt_mem_writable(update_opt, sizeof(*update_opt))) ||
        (reserved && !tt_mem_writable(reserved, sizeof(*reserved))) ||
        (mk && !tt_mem_writable(mk, sizeof(*mk))) ||
        (stm_out && !tt_mem_writable(stm_out, sizeof(*stm_out))))
        return E_POINTER;
    if (flags) *flags = 0;
    if (update_opt) *update_opt = 0;
    if (reserved) *reserved = 0;
    if (mk) *mk = nullptr;
    if (stm_out) *stm_out = nullptr;
    if (!stg) return E_INVALIDARG;
    if (!tt_probe_com_slots(stg, {4}, false)) return E_POINTER;
    tt::CallRefs refs;
    WCHAR *gname = stage_ole_name(refs);
    if (!gname) return E_OUTOFMEMORY;
    IStream *s = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = stg->OpenStream(gname, nullptr, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, 0, &s); }
    refs.undo(gname);
    if (hr < 0 || !s) return hr < 0 ? hr : E_UNEXPECTED_;
    refs.hold(s, release_com);
    OleHeader h = {};
    DWORD mk_size = 0;
    if ((hr = read_all(s, &h, sizeof h)) >= 0) hr = read_all(s, &mk_size, 4);
    IMoniker *m = nullptr;
    if (hr >= 0 && mk_size)   /* the size only says whether a moniker follows; its own Load knows its length */
        hr = api<HRESULT (WINAPI *)(IStream *, const GUID *, void **)>("ole32", "OleLoadFromStream")(s, &IID_IMoniker_, (void **)&m);
    if (hr < 0) return hr;
    if (m) refs.hold(m, release_com);
    if (flags && !tt_poke_copy(flags, &h.flags, sizeof h.flags)) return E_POINTER;
    if (update_opt && !tt_poke_copy(update_opt, &h.update_opt, sizeof h.update_opt)) return E_POINTER;
    if (reserved && !tt_poke_copy(reserved, &h.reserved, sizeof h.reserved)) return E_POINTER;
    if (mk && !tt_poke_copy(mk, &m, sizeof m)) return E_POINTER;
    if (stm_out && !tt_poke_copy(stm_out, &s, sizeof s)) {
        if (mk) { IMoniker *z = nullptr; (void)tt_poke_copy(mk, &z, sizeof z); }
        return E_POINTER;
    }
    if (mk) { if (m) refs.give(m); } else if (m) refs.undo(m);
    if (stm_out) refs.give(s);
    return S_OK;
}

/* the moniker as CLSID + its Save, behind its byte count (0: none) */
static HRESULT write_moniker(IStream *s, IMoniker *mk)
{
    if (!tt_probe_com_slots(s, {5}, false)) return E_POINTER;
    DWORD size = 0;
    uint64_t at = 0, end = 0;
    HRESULT hr;
    { tt::AppCall app; hr = s->Seek(0, 1 /* STREAM_SEEK_CUR */, &at); }
    if (hr >= 0) hr = write_all(s, &size, 4);
    if (hr < 0 || !mk) return hr;
    if (!tt_probe_com_slots(mk, {0}, false)) return E_POINTER;
    hr = api<HRESULT (WINAPI *)(IMoniker *, IStream *)>("ole32", "OleSaveToStream")(mk, s);
    if (hr >= 0) { tt::AppCall app; hr = s->Seek(0, 1, &end); }
    if (hr < 0) return hr;
    if (end < at + 4 || end - at - 4 > 0xFFFFFFFFu) return STG_E_MEDIUMFULL_;
    size = (DWORD)(end - at - 4);
    { tt::AppCall app; hr = s->Seek((int64_t)at, 0, nullptr); }
    if (hr >= 0 && (hr = write_all(s, &size, 4)) >= 0) { tt::AppCall app; hr = s->Seek((int64_t)end, 0, nullptr); }
    return hr;
}
/* A fresh "\1Ole": header (the document and convert bits of the old stream survive), then the object's relative moniker
 * when it has one. obj may be NULL (no moniker). */
static WINAPI HRESULT tt_WriteOleStg(IStorage *stg, IOleObject_ *obj, DWORD reserved, IStream **stm_out)
{
    if (stm_out && !tt_mem_writable(stm_out, sizeof(*stm_out))) return E_POINTER;
    if (stm_out) *stm_out = nullptr;
    if (!stg) return E_INVALIDARG;
    if (!tt_probe_com_slots(stg, {3, 4}, false)) return E_POINTER;
    if (obj && !tt_probe_com_slots(obj, {8}, false)) return E_POINTER;
    tt::CallRefs refs;
    WCHAR *gname = stage_ole_name(refs);
    if (!gname) return E_OUTOFMEMORY;
    OleHeader h = { OLE_VERSION, 0, 0, reserved };
    IStream *s = nullptr;
    HRESULT ohr;
    { tt::AppCall app; ohr = stg->OpenStream(gname, nullptr, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, 0, &s); }
    if (ohr >= 0 && s) {
        refs.hold(s, release_com);
        DWORD old[2] = {};
        if (read_all(s, old, sizeof old) >= 0) h.flags = old[1] & (OBJFLAGS_DOCUMENT | OBJFLAGS_CONVERT);
        refs.undo(s);
        s = nullptr;
    }
    HRESULT hr;
    { tt::AppCall app; hr = stg->CreateStream(gname, 0x1012 /* STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE */, 0, 0, &s); }
    refs.undo(gname);
    if (hr < 0 || !s) return hr < 0 ? hr : E_UNEXPECTED_;
    refs.hold(s, release_com);
    IMoniker *mk = nullptr;
    if (obj) {
        HRESULT mhr;
        { tt::AppCall app; mhr = obj->GetMoniker(1 /* OLEGETMONIKER_ONLYIFTHERE */, 2 /* OLEWHICHMK_OBJREL */, &mk); }
        if (mhr >= 0 && mk) refs.hold(mk, release_com);
        else mk = nullptr;
    }
    if ((hr = write_all(s, &h, sizeof h)) >= 0) hr = write_moniker(s, mk);
    if (mk) refs.undo(mk);
    if (hr >= 0 && stm_out) {
        if (!tt_poke_copy(stm_out, &s, sizeof s)) return E_POINTER;
        refs.give(s);
    }
    return hr;
}

/* ================================================================== IFillLockBytes */

/* Windows 11 has none of the three: STG_E_UNIMPLEMENTEDFUNCTION whatever the arguments are, the output is left alone and no
 * file is made; the array or object is not asked for anything (sweep166 StgGetIFillLockBytesOnFile.*, sweep206 fill.* and
 * sweep229 fill2.* for the other two: NULL, arrays with bytes, objects with and without ILockBytes, any mode and flags) */
constexpr HRESULT STG_E_UNIMPLEMENTEDFUNCTION_ = (HRESULT)0x800300FE;
static WINAPI HRESULT tt_StgGetIFillLockBytesOnILockBytes(ILockBytes *, void **) { return STG_E_UNIMPLEMENTEDFUNCTION_; }
static WINAPI HRESULT tt_StgGetIFillLockBytesOnFile(const WCHAR *, void **) { return STG_E_UNIMPLEMENTEDFUNCTION_; }
static WINAPI HRESULT tt_StgOpenAsyncDocfileOnIFillLockBytes(tt::IUnknown *, DWORD, DWORD, IStorage **) { return STG_E_UNIMPLEMENTEDFUNCTION_; }

} // namespace ttole1

using namespace ttole1;

TT_EXPORTS("ole32", ole32_ole1,
    TT_X(IsValidPtrIn), TT_X(IsValidPtrOut), TT_X(IsValidIid), TT_X(CoQueryReleaseObject),
    TT_X(MonikerRelativePathTo),
    TT_X(OleCreateEx), TT_X(OleCreateLinkEx), TT_X(OleCreateLinkFromDataEx), TT_X(OleCreateLinkToFileEx),
    TT_X(OleConvertOLESTREAMToIStorageEx),
    TT_X(OpenOrCreateStream), TT_X(GetDocumentBitStg), TT_X(SetDocumentBitStg), TT_X(ReadOleStg), TT_X(WriteOleStg),
    TT_X(StgGetIFillLockBytesOnFile), TT_X(StgGetIFillLockBytesOnILockBytes), TT_X(StgOpenAsyncDocfileOnIFillLockBytes))
