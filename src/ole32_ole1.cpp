/*
 * ole32 closure wave OLE-1: the documented stragglers and the "semi-private" OLE 2 helpers (ole2sp.h).
 *
 *  - MonikerRelativePathTo (the generic part of IMoniker::RelativePathTo).
 *  - OleCreateEx / OleCreateLinkEx / OleCreateLinkFromDataEx / OleCreateLinkToFileEx: the base creator, then
 *    one IOleCache::Cache (no sink) or IDataObject::DAdvise (sink) per format, as Microsoft documents.
 *  - OleConvertOLESTREAMToIStorageEx: the base conversion, then the OLE 1.0 presentation object
 *    (MS-OLEDS 2.2.2/2.2.3) handed back in a medium instead of being stored.
 *  - IFillLockBytes: StgGetIFillLockBytesOnFile / OnILockBytes, StgOpenAsyncDocfileOnIFillLockBytes
 *    (reads past the filled part answer E_PENDING until Terminate).
 *  - The "\1Ole" stream (MS-OLEDS 2.3.3): GetDocumentBitStg / SetDocumentBitStg, ReadOleStg / WriteOleStg;
 *    OpenOrCreateStream.
 *  - Validation helpers: IsValidPtrIn / IsValidPtrOut / IsValidIid, CoQueryReleaseObject.
 *
 * Wine has none of these (all stubs); the undocumented ones follow the OLE 2 SDK's ole2sp.h prototypes.
 */
#include "ole32_storage.h"
#include "com_moniker.h"
#include "util/unwind_lock.h"
#include <pthread.h>
#include <string.h>
#include <new>
#include <unordered_map>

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
struct IFillLockBytes_ : tt::IUnknown {
    virtual HRESULT WINAPI FillAppend(const void *pv, ULONG cb, ULONG *written) = 0;
    virtual HRESULT WINAPI FillAt(uint64_t off, const void *pv, ULONG cb, ULONG *written) = 0;
    virtual HRESULT WINAPI SetFillSize(uint64_t size) = 0;
    virtual HRESULT WINAPI Terminate(BOOL canceled) = 0;
};

TT_GUID(IID_IMoniker_, 0x0000000f, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleCache_1, 0x0000011e, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IViewObject_1, 0x0000010d, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDataObject_1, 0x0000010e, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IFillLockBytes_, 0x99caf010, 0x415e, 0x11cf, 0x88, 0x14, 0x00, 0xaa, 0x00, 0xb5, 0x69, 0xf5);

constexpr HRESULT MK_S_HIM_ = (HRESULT)0x000401E5, E_UNEXPECTED_ = (HRESULT)0x8000FFFF;
constexpr HRESULT DV_E_TYMED_ = (HRESULT)0x80040069, DV_E_STGMEDIUM_ = (HRESULT)0x80040066;
constexpr HRESULT CONVERT10_E_OLESTREAM_GET_ = (HRESULT)0x800401C0, CONVERT10_E_OLESTREAM_FMT_ = (HRESULT)0x800401C2;
constexpr HRESULT STG_E_INVALIDPOINTER_ = (HRESULT)0x80030009, STG_E_INVALIDNAME_ = (HRESULT)0x800300FC,
                  STG_E_FILEALREADYEXISTS_ = (HRESULT)0x80030050, STG_E_READFAULT_ = (HRESULT)0x8003001E,
                  STG_E_WRITEFAULT_ = (HRESULT)0x8003001D, STG_E_MEDIUMFULL_ = (HRESULT)0x80030070,
                  STG_E_INVALIDFUNCTION_ = (HRESULT)0x80030001, STG_E_INCOMPLETE_ = (HRESULT)0x80030201,
                  STG_E_TERMINATED_ = (HRESULT)0x80030202, STG_E_INVALIDHEADER_ = (HRESULT)0x800300FB,
                  STG_E_DOCFILECORRUPT_ = (HRESULT)0x80030109, E_PENDING_ = (HRESULT)0x8000000A;
constexpr DWORD STGM_SALL = 0x12;   /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE */

template <class F> static F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

/* ================================================================== validation helpers (ole2sp.h) */

/* NULL is a valid "in" pointer; a non-NULL one must be readable for cb bytes */
static WINAPI BOOL tt_IsValidPtrIn(const void *p, UINT cb) { return !p || !cb || tt_mem_readable(p, cb); }
/* !IsBadWritePtr(p, cb): nothing to write is valid for any pointer, NULL too */
static WINAPI BOOL tt_IsValidPtrOut(void *p, UINT cb) { return !cb || (p && tt_mem_writable(p, cb)); }
static WINAPI BOOL tt_IsValidIid(const GUID *iid) { return iid && tt_mem_readable(iid, sizeof(GUID)); }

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
    if (!cls) return E_INVALIDARG;
    static const OwnQi own = make_own_qi();
    return cls == own.file_moniker || cls == own.docfile || cls == own.substorage ? S_OK : S_FALSE;
}

/* ================================================================== MonikerRelativePathTo */

static bool is_generic_composite(IMoniker *mk)
{
    DWORD sys = 0;
    HRESULT hr;
    { tt::AppCall app; hr = mk->IsSystemMoniker(&sys); }
    return hr == S_OK && sys == 1 /* MKSYS_GENERICCOMPOSITE */;
}
static HRESULT answer_him(IMoniker *dst, IMoniker **out)
{
    { tt::AppCall app; dst->AddRef(); }
    *out = dst;
    return MK_S_HIM_;
}
/* dst is a generic composite: its first piece, and the composite of the pieces after it (NULL when none) */
static HRESULT split_first(IMoniker *dst, IMoniker **first, IMoniker **rest)
{
    *first = *rest = nullptr;
    IEnumMoniker *e = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = dst->Enum(TRUE, &e); }
    if (hr < 0 || !e) return hr < 0 ? hr : E_UNEXPECTED_;
    HRESULT nhr;
    { tt::AppCall app; nhr = e->Next(1, first, nullptr); }
    if (nhr != S_OK || !*first) { { tt::AppCall app; e->Release(); } *first = nullptr; return E_UNEXPECTED_; }
    auto compose = api<HRESULT (WINAPI *)(IMoniker *, IMoniker *, IMoniker **)>("ole32", "CreateGenericComposite");
    IMoniker *piece = nullptr;
    hr = S_OK;
    while (hr >= 0) {
        { tt::AppCall app; nhr = e->Next(1, &piece, nullptr); }
        if (nhr != S_OK || !piece) break;
        if (!*rest) *rest = piece;
        else {
            IMoniker *both = nullptr;
            hr = compose(*rest, piece, &both);
            { tt::AppCall app; piece->Release(); (*rest)->Release(); }
            *rest = both;
        }
        piece = nullptr;
    }
    { tt::AppCall app; e->Release(); }
    if (hr < 0) { { tt::AppCall app; (*first)->Release(); } *first = nullptr; if (*rest) { tt::AppCall app; (*rest)->Release(); } *rest = nullptr; }
    return hr;
}
/* from_method ("dwReserved", documented as nonzero): the caller is src's own RelativePathTo, which must not be
 * called back for two simple monikers. */
static WINAPI HRESULT tt_MonikerRelativePathTo(IMoniker *src, IMoniker *dst, IMoniker **out, BOOL from_method)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!src || !dst) return E_INVALIDARG;
    if (is_generic_composite(src)) { tt::AppCall app; return src->RelativePathTo(dst, out); }   /* the composite does the generic walk */
    if (!is_generic_composite(dst)) {
        if (from_method) return answer_him(dst, out);
        tt::AppCall app; return src->RelativePathTo(dst, out);
    }
    /* simple source, composite destination: relate src to the first piece, keep the rest */
    IMoniker *first, *rest;
    HRESULT hr = split_first(dst, &first, &rest);
    if (hr < 0) return hr;
    HRESULT eq;
    { tt::AppCall app; eq = src->IsEqual(first); }
    if (eq == S_OK) {
        { tt::AppCall app; first->Release(); }
        if (!rest) return answer_him(dst, out);   /* a one-piece composite equal to src: nothing left to walk */
        *out = rest;
        return S_OK;
    }
    IMoniker *rel = nullptr;
    { tt::AppCall app; hr = src->RelativePathTo(first, &rel); }
    { tt::AppCall app; first->Release(); }
    if (hr != S_OK || !rel) {   /* no relation to the first piece: the destination itself */
        if (rel) { tt::AppCall app; rel->Release(); }
        if (rest) { tt::AppCall app; rest->Release(); }
        return answer_him(dst, out);
    }
    if (!rest) { *out = rel; return S_OK; }
    hr = api<HRESULT (WINAPI *)(IMoniker *, IMoniker *, IMoniker **)>("ole32", "CreateGenericComposite")(rel, rest, out);
    { tt::AppCall app; rel->Release(); rest->Release(); }
    return hr;
}

/* ================================================================== OleCreate*Ex */

constexpr DWORD OLERENDER_NONE_ = 0, OLERENDER_DRAW_ = 1, OLERENDER_FORMAT_ = 2, OLERENDER_ASIS_ = 3;

/* The argument rules Microsoft documents for the whole family: formats (and their advf) only with
 * OLERENDER_FORMAT, where there is at least one; connections only with a sink. */
static HRESULT create_ex_check(const GUID *iid, DWORD flags, DWORD render, ULONG n, const DWORD *advf, const FORMATETC_ *fmts,
                               tt::IUnknown *sink, const DWORD *conns, IStorage *stg, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!iid || !stg) return E_INVALIDARG;
    if (flags & ~1u /* OLECREATE_LEAVERUNNING */) return E_INVALIDARG;
    if (render > OLERENDER_ASIS_) return E_INVALIDARG;
    if (render == OLERENDER_FORMAT_ ? (!n || !advf || !fmts) : (n || advf || fmts)) return E_INVALIDARG;
    if (conns && !sink) return E_INVALIDARG;
    return S_OK;
}
/* After the base creator made the object: one Cache (no sink) or DAdvise (sink) per format. A failure undoes
 * the connections made so far and the object. */
static HRESULT create_ex_formats(void **out, ULONG n, DWORD *advf, FORMATETC_ *fmts, tt::IUnknown *sink, DWORD *conns)
{
    tt::IUnknown *obj = (tt::IUnknown *)*out;
    HRESULT hr = S_OK;
    if (!sink) {
        IOleCache_ *cache = nullptr;
        { tt::AppCall app; hr = obj->QueryInterface(IID_IOleCache_1, (void **)&cache); }
        if (hr >= 0 && cache) {
            for (ULONG i = 0; i < n && hr >= 0; i++) {
                DWORD conn = 0;
                { tt::AppCall app; hr = cache->Cache(&fmts[i], advf[i], &conn); }
            }
            { tt::AppCall app; cache->Release(); }
        }
    } else {
        IDataObject_ *data = nullptr;
        { tt::AppCall app; hr = obj->QueryInterface(IID_IDataObject_1, (void **)&data); }
        if (hr >= 0 && data) {
            ULONG made = 0;
            for (; made < n; made++) {
                DWORD conn = 0;
                { tt::AppCall app; hr = data->DAdvise(&fmts[made], advf[made], sink, &conn); }
                if (hr < 0) break;
                if (conns) conns[made] = conn;
            }
            /* without the caller's array the connections cannot be named again: the object's release drops them */
            if (hr < 0 && conns)
                for (ULONG k = 0; k < made; k++) { { tt::AppCall app; data->DUnadvise(conns[k]); } conns[k] = 0; }
            { tt::AppCall app; data->Release(); }
        }
    }
    if (hr < 0) { { tt::AppCall app; obj->Release(); } *out = nullptr; }
    return hr;
}
/* OLERENDER_DRAW with a sink: the sink becomes the object's view advise (IViewObject::SetAdvise, content
 * aspect), as Microsoft documents. A view advise has no connection id, so the caller's array stays untouched;
 * an object without IViewObject, or one that refuses the sink, is still the created object. */
static void create_ex_view_advise(tt::IUnknown *obj, tt::IUnknown *sink)
{
    IViewObject_ *view = nullptr;
    HRESULT qhr;
    { tt::AppCall app; qhr = obj->QueryInterface(IID_IViewObject_1, (void **)&view); }
    if (qhr < 0 || !view) return;
    { tt::AppCall app; view->SetAdvise(1 /* DVASPECT_CONTENT */, 0, sink); view->Release(); }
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
    if (hr < 0 || !*out) return hr;
    if (render == OLERENDER_DRAW_ && sink) create_ex_view_advise((tt::IUnknown *)*out, sink);
    if (!n) return hr;
    return create_ex_formats(out, n, advf, fmts, sink, conns);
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
constexpr DWORD PRES_MAX = 64u << 20;   /* the cap the base conversion puts on a native-data block */

static bool os_get(OLESTREAM_ *os, void *p, DWORD n)
{
    if (!os || !tt_mem_readable(os, sizeof *os) || !os->lpstbl ||
        !tt_mem_readable(os->lpstbl, sizeof *os->lpstbl) || !os->lpstbl->Get ||
        !tt_mem_readable((const void *)os->lpstbl->Get, 1))
        return false;
    tt::AppCall app;
    return os->lpstbl->Get(os, p, n) == n;
}
static bool os_u32(OLESTREAM_ *os, DWORD *v) { return os_get(os, v, 4); }
/* a LengthPrefixedAnsiString (the length counts the NUL); always NUL-terminated in buf */
static bool os_str(OLESTREAM_ *os, char *buf, DWORD cap)
{
    DWORD n = 0;
    buf[0] = 0;
    if (!os_u32(os, &n) || n >= cap) return false;
    if (n && !os_get(os, buf, n)) return false;
    buf[n] = 0;
    return true;
}
/* size bytes of the OLESTREAM into the medium: a caller's stream, or a new moveable HGLOBAL */
static HRESULT os_to_medium(OLESTREAM_ *os, DWORD size, STGMEDIUM_ *med)
{
    if (med->tymed == TYMED_ISTREAM_) {
        BYTE buf[4096];
        for (DWORD left = size; left;) {
            DWORD n = left < sizeof buf ? left : (DWORD)sizeof buf;
            ULONG put = 0;
            if (!os_get(os, buf, n)) return CONVERT10_E_OLESTREAM_GET_;
            HRESULT hr = med->u.pstm->Write(buf, n, &put);
            if (hr < 0 || put != n) return hr < 0 ? hr : STG_E_WRITEFAULT_;
            left -= n;
        }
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
    bool ok = !size || os_get(os, p, size);
    tt_global_unlock(h);
    if (!ok) { tt_global_free(h); return CONVERT10_E_OLESTREAM_GET_; }
    med->tymed = TYMED_HGLOBAL_;
    med->u.hGlobal = h;
    med->pUnkForRelease = nullptr;
    return S_OK;
}
/* The presentation object after the embedded object: header (version, FormatID 0 = none), class name, then a
 * standard (METAFILEPICT/BITMAP/DIB: width, height, size, data) or generic (clipboard format, size, data) body.
 * A generic body whose format is a registered name is CONVERT10_E_OLESTREAM_FMT (the storage is converted). */
static WINAPI HRESULT tt_OleConvertOLESTREAMToIStorageEx(OLESTREAM_ *os, IStorage *stg, WORD *cf, LONG *width, LONG *height,
                                                         DWORD *size, STGMEDIUM_ *med)
{
    if (!os || !stg || !cf || !width || !height || !size || !med) return E_INVALIDARG;
    if (!tt_mem_readable(os, sizeof *os) || !os->lpstbl ||
        !tt_mem_readable(os->lpstbl, sizeof *os->lpstbl) || !os->lpstbl->Get ||
        !tt_mem_readable((const void *)os->lpstbl->Get, 1)) return E_INVALIDARG;
    if (med->tymed != TYMED_NULL_ && med->tymed != TYMED_ISTREAM_) return DV_E_TYMED_;
    if (med->tymed == TYMED_ISTREAM_ && !med->u.pstm) return DV_E_STGMEDIUM_;
    *cf = 0; *width = *height = 0; *size = 0;
    HRESULT hr = api<HRESULT (WINAPI *)(OLESTREAM_ *, IStorage *, const void *)>("ole32", "OleConvertOLESTREAMToIStorage")(os, stg, nullptr);
    if (hr < 0) return hr;
    DWORD ver = 0, format_id = 0;
    if (!os_u32(os, &ver) || !os_u32(os, &format_id)) return CONVERT10_E_OLESTREAM_GET_;
    if (!format_id) return S_OK;   /* no presentation: the medium stays as given */
    char cls[64];
    if (!os_str(os, cls, sizeof cls)) return CONVERT10_E_OLESTREAM_GET_;
    DWORD w = 0, h = 0, n = 0, fmt = 0;
    if (!strcmp(cls, "METAFILEPICT")) fmt = 3;
    else if (!strcmp(cls, "BITMAP")) fmt = 2;
    else if (!strcmp(cls, "DIB")) fmt = 8;
    if (fmt) {
        if (!os_u32(os, &w) || !os_u32(os, &h)) return CONVERT10_E_OLESTREAM_GET_;
    } else {
        if (!os_u32(os, &fmt)) return CONVERT10_E_OLESTREAM_GET_;
        /* 0: a registered format given by name. Its layout is not known for certain here, and a wrong guess
         * would hand out garbage as presentation data: refused. */
        if (!fmt || fmt > 0xFFFF) return CONVERT10_E_OLESTREAM_FMT_;
    }
    if (!os_u32(os, &n)) return CONVERT10_E_OLESTREAM_GET_;
    if (n > PRES_MAX) return CONVERT10_E_OLESTREAM_FMT_;
    if ((hr = os_to_medium(os, n, med)) < 0) return hr;
    *cf = (WORD)fmt; *width = (LONG)w; *height = (LONG)h; *size = n;
    return S_OK;
}

/* ================================================================== the "\1Ole" stream */

static const WCHAR ole_name[] = { 1, 'O', 'l', 'e', 0 };
constexpr DWORD OLE_VERSION = 0x02000001, OBJFLAGS_DOCUMENT = 2, OBJFLAGS_CONVERT = 4;
struct OleHeader { DWORD version, flags, update_opt, reserved; };   /* little-endian on disk, as in memory */

static HRESULT read_all(IStream *s, void *p, ULONG n)
{
    ULONG got = 0;
    HRESULT hr;
    { tt::AppCall app; hr = s->Read(p, n, &got); }
    return hr < 0 ? hr : got == n ? S_OK : STG_E_READFAULT_;
}
static HRESULT write_all(IStream *s, const void *p, ULONG n)
{
    ULONG put = 0;
    HRESULT hr;
    { tt::AppCall app; hr = s->Write(p, n, &put); }
    return hr < 0 ? hr : put == n ? S_OK : STG_E_WRITEFAULT_;
}

/* create, or open what is there */
static WINAPI HRESULT tt_OpenOrCreateStream(IStorage *stg, const WCHAR *name, IStream **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!stg || !name) return E_INVALIDARG;
    HRESULT hr;
    { tt::AppCall app; hr = stg->CreateStream(name, STGM_SALL /* fails if there */, 0, 0, out); }
    if (hr == STG_E_FILEALREADYEXISTS_) { tt::AppCall app; hr = stg->OpenStream(name, nullptr, STGM_SALL, 0, out); }
    return hr;
}

/* S_OK: the document bit is set; S_FALSE: clear; a storage error when the stream is absent or short */
static WINAPI HRESULT tt_GetDocumentBitStg(IStorage *stg)
{
    if (!stg) return E_INVALIDARG;
    IStream *s = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = stg->OpenStream(ole_name, nullptr, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, 0, &s); }
    if (hr < 0 || !s) return hr < 0 ? hr : E_UNEXPECTED_;
    DWORD head[2] = {};
    hr = read_all(s, head, sizeof head);
    { tt::AppCall app; s->Release(); }
    if (hr < 0) return hr;
    return (head[1] & OBJFLAGS_DOCUMENT) ? S_OK : S_FALSE;
}
/* sets or clears the bit; a storage without the stream (or with an empty one) gets a fresh header. A stream
 * that holds something but not a whole header is left as it is: the call fails. */
static WINAPI HRESULT tt_SetDocumentBitStg(IStorage *stg, BOOL document)
{
    if (!stg) return E_INVALIDARG;
    IStream *s = nullptr;
    HRESULT hr = tt_OpenOrCreateStream(stg, ole_name, &s);
    if (hr < 0 || !s) return hr < 0 ? hr : E_UNEXPECTED_;
    OleHeader h = {};
    ULONG got = 0;
    { tt::AppCall app; hr = s->Read(&h, sizeof h, &got); }
    if (hr < 0 || (got && got < sizeof h)) {
        { tt::AppCall app; s->Release(); }
        return hr < 0 ? hr : STG_E_READFAULT_;
    }
    bool fresh = !got;
    if (fresh) h = { OLE_VERSION, 0, 0, 0 };
    DWORD nf = document ? h.flags | OBJFLAGS_DOCUMENT : h.flags & ~OBJFLAGS_DOCUMENT;
    if (fresh || nf != h.flags) {
        h.flags = nf;
        { tt::AppCall app; hr = s->Seek(0, 0 /* STREAM_SEEK_SET */, nullptr); }
        if (hr >= 0) {
            DWORD no_moniker = 0;
            hr = write_all(s, &h, fresh ? sizeof h : 8);
            if (hr >= 0 && fresh) hr = write_all(s, &no_moniker, 4);
        }
    }
    { tt::AppCall app; s->Release(); }
    return hr;
}

/* The header and the object's relative moniker out of "\1Ole"; every out pointer is optional. The stream
 * (positioned after the moniker) is handed out on request. */
static WINAPI HRESULT tt_ReadOleStg(IStorage *stg, DWORD *flags, DWORD *update_opt, DWORD *reserved, IMoniker **mk, IStream **stm_out)
{
    if (flags) *flags = 0;
    if (update_opt) *update_opt = 0;
    if (reserved) *reserved = 0;
    if (mk) *mk = nullptr;
    if (stm_out) *stm_out = nullptr;
    if (!stg) return E_INVALIDARG;
    IStream *s = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = stg->OpenStream(ole_name, nullptr, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, 0, &s); }
    if (hr < 0 || !s) return hr < 0 ? hr : E_UNEXPECTED_;
    OleHeader h = {};
    DWORD mk_size = 0;
    if ((hr = read_all(s, &h, sizeof h)) >= 0) hr = read_all(s, &mk_size, 4);
    IMoniker *m = nullptr;
    if (hr >= 0 && mk_size)   /* the size only says whether a moniker follows; its own Load knows its length */
        hr = api<HRESULT (WINAPI *)(IStream *, const GUID *, void **)>("ole32", "OleLoadFromStream")(s, &IID_IMoniker_, (void **)&m);
    if (hr < 0) { { tt::AppCall app; s->Release(); } return hr; }
    if (flags) *flags = h.flags;
    if (update_opt) *update_opt = h.update_opt;
    if (reserved) *reserved = h.reserved;
    if (mk) *mk = m; else if (m) { tt::AppCall app; m->Release(); }
    if (stm_out) *stm_out = s; else { tt::AppCall app; s->Release(); }
    return S_OK;
}

/* the moniker as CLSID + its Save, behind its byte count (0: none) */
static HRESULT write_moniker(IStream *s, IMoniker *mk)
{
    DWORD size = 0;
    uint64_t at = 0, end = 0;
    HRESULT hr;
    { tt::AppCall app; hr = s->Seek(0, 1 /* STREAM_SEEK_CUR */, &at); }
    if (hr >= 0) hr = write_all(s, &size, 4);
    if (hr < 0 || !mk) return hr;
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
    if (stm_out) *stm_out = nullptr;
    if (!stg) return E_INVALIDARG;
    OleHeader h = { OLE_VERSION, 0, 0, reserved };
    IStream *s = nullptr;
    HRESULT ohr;
    { tt::AppCall app; ohr = stg->OpenStream(ole_name, nullptr, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, 0, &s); }
    if (ohr >= 0 && s) {
        DWORD old[2] = {};
        if (read_all(s, old, sizeof old) >= 0) h.flags = old[1] & (OBJFLAGS_DOCUMENT | OBJFLAGS_CONVERT);
        { tt::AppCall app; s->Release(); }
        s = nullptr;
    }
    HRESULT hr;
    { tt::AppCall app; hr = stg->CreateStream(ole_name, 0x1012 /* STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE */, 0, 0, &s); }
    if (hr < 0 || !s) return hr < 0 ? hr : E_UNEXPECTED_;
    IMoniker *mk = nullptr;
    if (obj) {
        HRESULT mhr;
        { tt::AppCall app; mhr = obj->GetMoniker(1 /* OLEGETMONIKER_ONLYIFTHERE */, 2 /* OLEWHICHMK_OBJREL */, &mk); }
        if (mhr < 0) mk = nullptr;
    }
    if ((hr = write_all(s, &h, sizeof h)) >= 0) hr = write_moniker(s, mk);
    if (mk) { tt::AppCall app; mk->Release(); }
    if (hr >= 0 && stm_out) *stm_out = s; else { tt::AppCall app; s->Release(); }
    return hr;
}

/* ================================================================== IFillLockBytes */

/* A byte array on a file, for StgGetIFillLockBytesOnFile. One lock: the file pointer is shared state. */
struct FileLockBytes final : tt::Com<FileLockBytes, ILockBytes> {
    HANDLE file;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    explicit FileLockBytes(HANDLE f) : file(f) {}
    ~FileLockBytes()
    {
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(file);
        pthread_mutex_destroy(&lock);
    }
    static HRESULT last_error()
    {
        DWORD e = api<DWORD (WINAPI *)()>("kernel32", "GetLastError")();
        if (!e) return STG_E_INVALIDFUNCTION_;
        return (HRESULT)((e < 0x100 ? 0x80030000u : 0x80070000u) | (e & 0xFFFF));   /* STG_E_* are the DOS codes */
    }
    bool seek(uint64_t off)
    {
        return off <= (uint64_t)INT64_MAX &&
               api<BOOL (WINAPI *)(HANDLE, int64_t, int64_t *, DWORD)>("kernel32", "SetFilePointerEx")(file, (int64_t)off, nullptr, 0);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ILockBytes }); }
    HRESULT WINAPI ReadAt(uint64_t off, void *buf, ULONG n, ULONG *got) override
    {
        if (got) *got = 0;
        if (!buf) return STG_E_INVALIDPOINTER_;
        DWORD r = 0;
        {
            tt::ScopedLock l(lock);
            if (!seek(off) || !api<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *)>("kernel32", "ReadFile")(file, buf, n, &r, nullptr))
                return last_error();
        }
        if (got) *got = r;
        return S_OK;
    }
    HRESULT WINAPI WriteAt(uint64_t off, const void *buf, ULONG n, ULONG *put) override
    {
        if (put) *put = 0;
        if (!buf) return STG_E_INVALIDPOINTER_;
        if (!n) return S_OK;
        DWORD w = 0;
        {
            tt::ScopedLock l(lock);
            if (!seek(off) || !api<BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *)>("kernel32", "WriteFile")(file, buf, n, &w, nullptr))
                return last_error();
        }
        if (put) *put = w;
        return S_OK;
    }
    HRESULT WINAPI Flush() override
    {
        return api<BOOL (WINAPI *)(HANDLE)>("kernel32", "FlushFileBuffers")(file) ? S_OK : last_error();
    }
    HRESULT WINAPI SetSize(uint64_t n) override
    {
        tt::ScopedLock l(lock);
        return seek(n) && api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEndOfFile")(file) ? S_OK : last_error();
    }
    HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return STG_E_INVALIDFUNCTION_; }
    HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return STG_E_INVALIDFUNCTION_; }
    HRESULT WINAPI Stat(STATSTG *st, DWORD flags) override
    {
        if (!st) return STG_E_INVALIDPOINTER_;
        (void)flags;   /* no name either way */
        memset(st, 0, sizeof *st);
        st->type = 3;   /* STGTY_LOCKBYTES */
        int64_t size = 0;
        if (!api<BOOL (WINAPI *)(HANDLE, int64_t *)>("kernel32", "GetFileSizeEx")(file, &size)) return last_error();
        st->cbSize = (uint64_t)size;
        return S_OK;
    }
};

struct FillLockBytes;
static pthread_mutex_t flb_live_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const void *, FillLockBytes *> live_flbs;

/* The filling side and the reading side of a download: bytes below the high-water mark read normally; above it
 * a read answers E_PENDING while the fill runs, the array's own answer after a normal Terminate, and
 * STG_E_INCOMPLETE after a cancelled one. */
struct FillLockBytes final : IFillLockBytes_, ILockBytes {
    LONG refs = 1;
    ILockBytes *lb;
    alignas(8) uint64_t high;   /* bytes filled so far, from offset 0 */
    enum { FILLING, DONE, CANCELED } state = FILLING;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    /* filled: bytes the array holds already and that count as arrived (FillAppend goes behind them) */
    explicit FillLockBytes(ILockBytes *l, uint64_t filled = 0) : lb(l), high(filled)
    {
        { tt::AppCall app; lb->AddRef(); }
        tt::ScopedLock lk(flb_live_lock);
        live_flbs[static_cast<IFillLockBytes_ *>(this)] = this;
        live_flbs[static_cast<ILockBytes *>(this)] = this;
    }
    void unreg()
    {
        tt::ScopedLock lk(flb_live_lock);
        live_flbs.erase(static_cast<IFillLockBytes_ *>(this));
        live_flbs.erase(static_cast<ILockBytes *>(this));
    }
    ~FillLockBytes()
    {
        unreg();
        if (lb) { tt::AppCall app; lb->Release(); }
        pthread_mutex_destroy(&append_lock);
        pthread_mutex_destroy(&lock);
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IFillLockBytes_) *out = static_cast<IFillLockBytes_ *>(this);
        else if (*piid == IID_ILockBytes) *out = static_cast<ILockBytes *>(this);
        else return E_NOINTERFACE;
        AddRef();
        return S_OK;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) {
            unreg();
            ILockBytes *p = lb;
            lb = nullptr;
            delete this;
            if (p) { tt::AppCall app; p->Release(); }
        }
        return (ULONG)r;
    }
    /* The array is a program's object and may call back into this one from WriteAt: it is written without the
     * lock. Appends are serialised by a recursive lock so re-entrant WriteAt -> FillAppend never self-deadlocks. */
    pthread_mutex_t append_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    HRESULT WINAPI FillAppend(const void *pv, ULONG cb, ULONG *written) override
    {
        if (written) *written = 0;
        if (!pv && cb) return STG_E_INVALIDPOINTER_;
        ULONG put = 0;
        {
            tt::UnwindLock serial(append_lock);
            uint64_t off, end;
            {
                tt::ScopedLock l(lock);
                if (state != FILLING) return STG_E_TERMINATED_;
                off = high;
            }
            if (__builtin_add_overflow(off, (uint64_t)cb, &end)) return STG_E_MEDIUMFULL_;
            HRESULT hr = S_OK;
            if (cb) { tt::AppCall app; hr = lb->WriteAt(off, pv, cb, &put); }
            if (hr < 0) return hr;
            if (put > cb) put = cb;   /* a foreign array's count is not trusted */
            {
                tt::ScopedLock l(lock);
                if (off + put > high) high = off + put;
            }
        }
        if (written) *written = put;
        return S_OK;
    }
    /* Windows does not implement it either (documented: E_NOTIMPL) */
    HRESULT WINAPI FillAt(uint64_t, const void *, ULONG, ULONG *written) override
    {
        if (written) *written = 0;
        return E_NOTIMPL;
    }
    HRESULT WINAPI SetFillSize(uint64_t size) override { tt::AppCall app; return lb->SetSize(size); }
    HRESULT WINAPI Terminate(BOOL canceled) override
    {
        tt::ScopedLock l(lock);
        state = canceled ? CANCELED : DONE;
        return S_OK;
    }
    bool filling()
    {
        tt::ScopedLock l(lock);
        return state == FILLING;
    }
    HRESULT WINAPI ReadAt(uint64_t off, void *buf, ULONG n, ULONG *got) override
    {
        if (got) *got = 0;
        {
            tt::ScopedLock l(lock);
            if (state == CANCELED) return STG_E_INCOMPLETE_;
            uint64_t end;
            if (state == FILLING && (__builtin_add_overflow(off, (uint64_t)n, &end) || end > high)) return E_PENDING_;
        }
        { tt::AppCall app; return lb->ReadAt(off, buf, n, got); }
    }
    HRESULT WINAPI WriteAt(uint64_t off, const void *buf, ULONG n, ULONG *put) override { tt::AppCall app; return lb->WriteAt(off, buf, n, put); }
    HRESULT WINAPI Flush() override { tt::AppCall app; return lb->Flush(); }
    HRESULT WINAPI SetSize(uint64_t n) override { tt::AppCall app; return lb->SetSize(n); }
    HRESULT WINAPI LockRegion(uint64_t off, uint64_t n, DWORD type) override { tt::AppCall app; return lb->LockRegion(off, n, type); }
    HRESULT WINAPI UnlockRegion(uint64_t off, uint64_t n, DWORD type) override { tt::AppCall app; return lb->UnlockRegion(off, n, type); }
    HRESULT WINAPI Stat(STATSTG *st, DWORD flags) override { tt::AppCall app; return lb->Stat(st, flags); }
};

static WINAPI HRESULT tt_StgGetIFillLockBytesOnILockBytes(ILockBytes *lb, IFillLockBytes_ **out)
{
    if (!out) return STG_E_INVALIDPOINTER_;
    *out = nullptr;
    if (!lb) return STG_E_INVALIDPOINTER_;
    *out = new (std::nothrow) FillLockBytes(lb);
    return *out ? S_OK : (HRESULT)0x80030008 /* STG_E_INSUFFICIENTMEMORY */;
}
/* The file is created when missing. An existing one is never truncated: what it holds is the filled part, and
 * FillAppend continues behind it (Windows' handling of an existing file is not known; this one loses no data). */
static WINAPI HRESULT tt_StgGetIFillLockBytesOnFile(const WCHAR *name, IFillLockBytes_ **out)
{
    if (!out) return STG_E_INVALIDPOINTER_;
    *out = nullptr;
    if (!name) return STG_E_INVALIDPOINTER_;
    if (!name[0]) return STG_E_INVALIDNAME_;
    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    HANDLE f = api<cf_t>("kernel32", "CreateFileW")(name, 0xC0000000 /* GENERIC_READ | GENERIC_WRITE */, 3 /* share read+write */,
                                                    nullptr, 4 /* OPEN_ALWAYS */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (f == (HANDLE)(intptr_t)-1) return FileLockBytes::last_error();
    FileLockBytes *file = new (std::nothrow) FileLockBytes(f);
    if (!file) { api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(f); return (HRESULT)0x80030008 /* STG_E_INSUFFICIENTMEMORY */; }
    STATSTG st = {};
    *out = new (std::nothrow) FillLockBytes(file, file->Stat(&st, 1 /* STATFLAG_NONAME */) >= 0 ? st.cbSize : 0);
    file->Release();
    return *out ? S_OK : (HRESULT)0x80030008 /* STG_E_INSUFFICIENTMEMORY */;
}
/* the storage opens over the reading side; a header that is not filled in yet is E_PENDING, as any later read */
static WINAPI HRESULT tt_StgOpenAsyncDocfileOnIFillLockBytes(tt::IUnknown *flb, DWORD mode, DWORD async_flags, IStorage **out)
{
    (void)async_flags;   /* ASYNC_MODE_*: compatibility hints for the sector layout, nothing to act on */
    if (!out) return STG_E_INVALIDPOINTER_;
    *out = nullptr;
    if (!flb) return STG_E_INVALIDPOINTER_;
    ILockBytes *lb = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = flb->QueryInterface(IID_ILockBytes, (void **)&lb); }
    if (hr < 0 || !lb) return hr < 0 ? hr : E_NOINTERFACE;
    typedef HRESULT (WINAPI *open_t)(ILockBytes *, IStorage *, DWORD, SNB, DWORD, IStorage **);
    hr = api<open_t>("ole32", "StgOpenStorageOnILockBytes")(lb, nullptr, mode, nullptr, 0, out);
    { tt::AppCall app; lb->Release(); }
    /* While the fill still runs, the errors a missing or half-arrived header gives (the opener sees a short
     * array, not the pending read) mean: try again later. Any other error, and any after Terminate, stands.
     * Validate flb against the live FillLockBytes set with CAS addref (never downcast a foreign object). */
    bool short_header = hr == STG_E_FILEALREADYEXISTS_ || hr == STG_E_INVALIDHEADER_ || hr == STG_E_READFAULT_ ||
                        hr == STG_E_DOCFILECORRUPT_;
    if (short_header) {
        FillLockBytes *self = nullptr;
        {
            tt::ScopedLock lk(flb_live_lock);
            auto it = live_flbs.find(flb);
            if (it != live_flbs.end() && it->second->try_addref()) self = it->second;
        }
        if (self) {
            if (self->filling()) hr = E_PENDING_;
            self->Release();
        }
    }
    return hr;
}

} // namespace ttole1

using namespace ttole1;

TT_EXPORTS("ole32", ole32_ole1,
    TT_X(IsValidPtrIn), TT_X(IsValidPtrOut), TT_X(IsValidIid), TT_X(CoQueryReleaseObject),
    TT_X(MonikerRelativePathTo),
    TT_X(OleCreateEx), TT_X(OleCreateLinkEx), TT_X(OleCreateLinkFromDataEx), TT_X(OleCreateLinkToFileEx),
    TT_X(OleConvertOLESTREAMToIStorageEx),
    TT_X(OpenOrCreateStream), TT_X(GetDocumentBitStg), TT_X(SetDocumentBitStg), TT_X(ReadOleStg), TT_X(WriteOleStg),
    TT_X(StgGetIFillLockBytesOnFile), TT_X(StgGetIFillLockBytesOnILockBytes), TT_X(StgOpenAsyncDocfileOnIFillLockBytes))
