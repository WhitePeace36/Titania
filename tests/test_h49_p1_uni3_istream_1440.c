/*
 * Regression test for Bug Hunt 48/49 Guest IStream Unification (H48-UNI-03 / H49-UNI-03)
 * and co-located comctl32 H49-UNI-08 lifted caps.
 *
 * Exercises a custom guest IStream ("TrickleStream") that:
 *  - Returns 1-3 byte partial chunks per Read/Write call (S_OK while making progress).
 *  - On i386 (non-LAA), verifies every buffer/scalar pointer passed to Read/Write/Seek/Stat
 *    lies below 2 GiB (< 0x80000000u).
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <commctrl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Custom guest TrickleStream (1-3 byte partial chunks + <2 GiB pointer check on i386) ---- */
typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    BYTE *data;
    size_t len;
    size_t cap;
    size_t pos;
    ULONG read_calls;
    ULONG write_calls;
    ULONG hi_ptr_violations;
    BOOL fail_seek;
} TrickleStream;

static void check_guest_ptr(TrickleStream *s, const void *p)
{
#if !defined(_WIN64)
    if (p && (uintptr_t)p >= 0x80000000u) s->hi_ptr_violations++;
#else
    (void)s; (void)p;
#endif
}

static HRESULT WINAPI ts_qi(IStream *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) ||
        IsEqualIID(riid, &IID_IStream)) {
        InterlockedIncrement(&((TrickleStream *)iface)->refs);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IStream *iface) { return (ULONG)InterlockedIncrement(&((TrickleStream *)iface)->refs); }
static ULONG WINAPI ts_release(IStream *iface)
{
    TrickleStream *s = (TrickleStream *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (!r) { free(s->data); free(s); }
    return r;
}
static HRESULT WINAPI ts_read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    TrickleStream *s = (TrickleStream *)iface;
    check_guest_ptr(s, pv);
    check_guest_ptr(s, pcbRead);
    if (pcbRead) *pcbRead = 0;
    if (cb == 0) return S_OK;
    if (s->pos >= s->len) return S_FALSE;
    ULONG step = 1u + (s->read_calls++ % 3u);
    size_t avail = s->len - s->pos;
    if (step > cb) step = cb;
    if (step > avail) step = (ULONG)avail;
    memcpy(pv, s->data + s->pos, step);
    s->pos += step;
    if (pcbRead) *pcbRead = step;
    return S_OK;
}
static HRESULT WINAPI ts_write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    TrickleStream *s = (TrickleStream *)iface;
    check_guest_ptr(s, pv);
    check_guest_ptr(s, pcbWritten);
    if (pcbWritten) *pcbWritten = 0;
    if (cb == 0) return S_OK;
    ULONG step = 1u + (s->write_calls++ % 3u);
    if (step > cb) step = cb;
    if (s->pos + step > s->cap) {
        size_t nc = s->cap ? s->cap * 2u : 256u;
        while (nc < s->pos + step) nc *= 2u;
        BYTE *nb = (BYTE *)realloc(s->data, nc);
        if (!nb) return E_OUTOFMEMORY;
        s->data = nb;
        s->cap = nc;
    }
    memcpy(s->data + s->pos, pv, step);
    s->pos += step;
    if (s->pos > s->len) s->len = s->pos;
    if (pcbWritten) *pcbWritten = step;
    return S_OK;
}
static HRESULT WINAPI ts_seek(IStream *iface, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    TrickleStream *s = (TrickleStream *)iface;
    check_guest_ptr(s, newpos);
    if (s->fail_seek) return E_NOTIMPL;
    int64_t base = 0;
    if (origin == STREAM_SEEK_SET) base = 0;
    else if (origin == STREAM_SEEK_CUR) base = (int64_t)s->pos;
    else if (origin == STREAM_SEEK_END) base = (int64_t)s->len;
    else return STG_E_INVALIDFUNCTION;
    int64_t np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (size_t)np;
    if (newpos) newpos->QuadPart = (ULONGLONG)s->pos;
    return S_OK;
}
static HRESULT WINAPI ts_setsize(IStream *iface, ULARGE_INTEGER sz) { (void)iface; (void)sz; return S_OK; }
static HRESULT WINAPI ts_copyto(IStream *iface, IStream *dst, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)iface; (void)dst; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ts_commit(IStream *iface, DWORD fl) { (void)iface; (void)fl; return S_OK; }
static HRESULT WINAPI ts_revert(IStream *iface) { (void)iface; return E_NOTIMPL; }
static HRESULT WINAPI ts_lock(IStream *iface, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t)
{ (void)iface; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ts_unlock(IStream *iface, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t)
{ (void)iface; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ts_stat(IStream *iface, STATSTG *st, DWORD flags)
{
    TrickleStream *s = (TrickleStream *)iface;
    check_guest_ptr(s, st);
    (void)flags;
    if (!st) return STG_E_INVALIDPOINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = (ULONGLONG)s->len;
    return S_OK;
}
static HRESULT WINAPI ts_clone(IStream *iface, IStream **out) { (void)iface; if (out) *out = NULL; return E_NOTIMPL; }

static const IStreamVtbl g_ts_vtbl = {
    ts_qi, ts_addref, ts_release, ts_read, ts_write, ts_seek, ts_setsize,
    ts_copyto, ts_commit, ts_revert, ts_lock, ts_unlock, ts_stat, ts_clone
};

static TrickleStream *ts_new(const void *init, size_t n)
{
    TrickleStream *s = (TrickleStream *)calloc(1, sizeof(*s));
    s->lpVtbl = &g_ts_vtbl;
    s->refs = 1;
    if (init && n) {
        s->data = (BYTE *)malloc(n);
        memcpy(s->data, init, n);
        s->len = s->cap = n;
    }
    return s;
}

/* ---- Minimal guest ILockBytes (1-3 byte partial ReadAt + <2 GiB check) ---- */
typedef struct {
    const ILockBytesVtbl *lpVtbl;
    LONG refs;
    BYTE sig[8];
    ULONG calls;
    ULONG hi_ptr_violations;
} TrickleLockBytes;

static HRESULT WINAPI tlb_qi(ILockBytes *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ILockBytes)) {
        InterlockedIncrement(&((TrickleLockBytes *)i)->refs);
        *o = i;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tlb_ar(ILockBytes *i) { return (ULONG)InterlockedIncrement(&((TrickleLockBytes *)i)->refs); }
static ULONG WINAPI tlb_rl(ILockBytes *i) { ULONG r = (ULONG)InterlockedDecrement(&((TrickleLockBytes *)i)->refs); if (!r) free(i); return r; }
static HRESULT WINAPI tlb_readat(ILockBytes *i, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    TrickleLockBytes *lb = (TrickleLockBytes *)i;
#if !defined(_WIN64)
    if (pv && (uintptr_t)pv >= 0x80000000u) lb->hi_ptr_violations++;
    if (pcbRead && (uintptr_t)pcbRead >= 0x80000000u) lb->hi_ptr_violations++;
#endif
    if (pcbRead) *pcbRead = 0;
    if (off.QuadPart >= 8) return S_OK;
    ULONG step = 1u + (lb->calls++ % 3u);
    ULONG avail = (ULONG)(8 - off.QuadPart);
    if (step > cb) step = cb;
    if (step > avail) step = avail;
    memcpy(pv, lb->sig + off.QuadPart, step);
    if (pcbRead) *pcbRead = step;
    return S_OK;
}
static HRESULT WINAPI tlb_writeat(ILockBytes *i, ULARGE_INTEGER o, const void *p, ULONG c, ULONG *w)
{ (void)i; (void)o; (void)p; (void)c; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI tlb_flush(ILockBytes *i) { (void)i; return S_OK; }
static HRESULT WINAPI tlb_setsize(ILockBytes *i, ULARGE_INTEGER s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI tlb_lock(ILockBytes *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t)
{ (void)i; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI tlb_unlock(ILockBytes *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t)
{ (void)i; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI tlb_stat(ILockBytes *i, STATSTG *st, DWORD fl)
{
    TrickleLockBytes *lb = (TrickleLockBytes *)i;
#if !defined(_WIN64)
    if (st && (uintptr_t)st >= 0x80000000u) lb->hi_ptr_violations++;
#endif
    (void)fl;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_LOCKBYTES;
    st->cbSize.QuadPart = 8;
    return S_OK;
}
static const ILockBytesVtbl g_tlb_vtbl = {
    tlb_qi, tlb_ar, tlb_rl, tlb_readat, tlb_writeat, tlb_flush, tlb_setsize, tlb_lock, tlb_unlock, tlb_stat
};

/* ---- Minimal XmlLite vtables ---- */
static const GUID IID_IXmlReader_t = { 0x7279FC81, 0x709D, 0x4095, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };
static const GUID IID_IXmlWriter_t = { 0x7279FC88, 0x709D, 0x4095, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };

typedef struct IXmlReader_t IXmlReader_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlReader_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IXmlReader_t *);
    ULONG (WINAPI *Release)(IXmlReader_t *);
    HRESULT (WINAPI *SetInput)(IXmlReader_t *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(IXmlReader_t *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(IXmlReader_t *, UINT, LONG_PTR);
    HRESULT (WINAPI *Read)(IXmlReader_t *, int *);
    HRESULT (WINAPI *GetNodeType)(IXmlReader_t *, int *);
    HRESULT (WINAPI *MoveToFirstAttribute)(IXmlReader_t *);
    HRESULT (WINAPI *MoveToNextAttribute)(IXmlReader_t *);
    HRESULT (WINAPI *MoveToAttributeByName)(IXmlReader_t *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *MoveToElement)(IXmlReader_t *);
    HRESULT (WINAPI *GetQualifiedName)(IXmlReader_t *, LPCWSTR *, UINT *);
    HRESULT (WINAPI *GetNamespaceUri)(IXmlReader_t *, LPCWSTR *, UINT *);
    HRESULT (WINAPI *GetLocalName)(IXmlReader_t *, LPCWSTR *, UINT *);
    HRESULT (WINAPI *GetPrefix)(IXmlReader_t *, LPCWSTR *, UINT *);
    HRESULT (WINAPI *GetValue)(IXmlReader_t *, LPCWSTR *, UINT *);
} IXmlReaderVtbl_t;
struct IXmlReader_t { const IXmlReaderVtbl_t *lpVtbl; };

typedef struct IXmlWriter_t IXmlWriter_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlWriter_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IXmlWriter_t *);
    ULONG (WINAPI *Release)(IXmlWriter_t *);
    HRESULT (WINAPI *SetOutput)(IXmlWriter_t *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(IXmlWriter_t *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(IXmlWriter_t *, UINT, LONG_PTR);
    HRESULT (WINAPI *WriteAttributes)(IXmlWriter_t *, IXmlReader_t *, BOOL);
    HRESULT (WINAPI *WriteAttributeString)(IXmlWriter_t *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteCData)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *WriteCharEntity)(IXmlWriter_t *, WCHAR);
    HRESULT (WINAPI *WriteChars)(IXmlWriter_t *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteComment)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *WriteDocType)(IXmlWriter_t *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteElementString)(IXmlWriter_t *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteEndDocument)(IXmlWriter_t *);
    HRESULT (WINAPI *WriteEndElement)(IXmlWriter_t *);
    HRESULT (WINAPI *WriteEntityRef)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *WriteFullEndElement)(IXmlWriter_t *);
    HRESULT (WINAPI *WriteName)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *WriteNmToken)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *WriteNode)(IXmlWriter_t *, IXmlReader_t *, BOOL);
    HRESULT (WINAPI *WriteNodeShallow)(IXmlWriter_t *, IXmlReader_t *, BOOL);
    HRESULT (WINAPI *WriteProcessingInstruction)(IXmlWriter_t *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteQualifiedName)(IXmlWriter_t *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteRaw)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *WriteRawChars)(IXmlWriter_t *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteStartDocument)(IXmlWriter_t *, int);
    HRESULT (WINAPI *WriteStartElement)(IXmlWriter_t *, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteString)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *WriteSurrogateCharEntity)(IXmlWriter_t *, WCHAR, WCHAR);
    HRESULT (WINAPI *WriteWhitespace)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *Flush)(IXmlWriter_t *);
} IXmlWriterVtbl_t;
struct IXmlWriter_t { const IXmlWriterVtbl_t *lpVtbl; };

/* 1. xmllite: IXmlWriter + IXmlReader over TrickleStream */
static void test_xmllite(void)
{
    HMODULE h = LoadLibraryA("xmllite.dll");
    CHECK(h != NULL, "LoadLibrary xmllite.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *cxw_t)(REFIID, void **, IMalloc *);
    typedef HRESULT (WINAPI *cxr_t)(REFIID, void **, IMalloc *);
    cxw_t pCreateWriter = (cxw_t)GetProcAddress(h, "CreateXmlWriter");
    cxr_t pCreateReader = (cxr_t)GetProcAddress(h, "CreateXmlReader");
    CHECK(pCreateWriter && pCreateReader, "xmllite exports");
    if (!pCreateWriter || !pCreateReader) return;

    TrickleStream *ts = ts_new(NULL, 0);
    IXmlWriter_t *w = NULL;
    HRESULT hr = pCreateWriter(&IID_IXmlWriter_t, (void **)&w, NULL);
    CHECK(hr == S_OK && w != NULL, "CreateXmlWriter hr=0x%lx", (unsigned long)hr);
    if (w) {
        hr = w->lpVtbl->SetOutput(w, (IUnknown *)ts);
        CHECK(hr == S_OK, "IXmlWriter::SetOutput hr=0x%lx", (unsigned long)hr);
        w->lpVtbl->WriteStartDocument(w, 0);
        w->lpVtbl->WriteStartElement(w, NULL, L"root", NULL);
        w->lpVtbl->WriteElementString(w, NULL, L"item", NULL, L"trickle-payload-1234567890");
        w->lpVtbl->WriteEndElement(w);
        w->lpVtbl->WriteEndDocument(w);
        hr = w->lpVtbl->Flush(w);
        CHECK(hr == S_OK, "IXmlWriter::Flush hr=0x%lx", (unsigned long)hr);
        w->lpVtbl->Release(w);
    }
    CHECK(ts->len > 20 && ts->write_calls > 5, "xmllite partial writes len=%zu calls=%lu", ts->len, (unsigned long)ts->write_calls);
    CHECK(ts->hi_ptr_violations == 0, "xmllite writer hi_ptr_violations=%lu", (unsigned long)ts->hi_ptr_violations);

    ts->pos = 0;
    IXmlReader_t *r = NULL;
    hr = pCreateReader(&IID_IXmlReader_t, (void **)&r, NULL);
    CHECK(hr == S_OK && r != NULL, "CreateXmlReader hr=0x%lx", (unsigned long)hr);
    BOOL saw_text = FALSE;
    if (r) {
        hr = r->lpVtbl->SetInput(r, (IUnknown *)ts);
        CHECK(hr == S_OK, "IXmlReader::SetInput hr=0x%lx", (unsigned long)hr);
        int nt = 0;
        while (r->lpVtbl->Read(r, &nt) == S_OK) {
            if (nt == 3 /* XmlNodeType_Text */) {
                LPCWSTR val = NULL;
                if (r->lpVtbl->GetValue(r, &val, NULL) == S_OK && val &&
                    wcscmp(val, L"trickle-payload-1234567890") == 0)
                    saw_text = TRUE;
            }
        }
        r->lpVtbl->Release(r);
    }
    CHECK(saw_text && ts->read_calls > 5, "xmllite reader saw_text=%d calls=%lu", saw_text, (unsigned long)ts->read_calls);
    CHECK(ts->hi_ptr_violations == 0, "xmllite reader hi_ptr_violations=%lu", (unsigned long)ts->hi_ptr_violations);
    IStream_Release((IStream *)ts);
    FreeLibrary(h);
}

/* 2. msxml: IXMLDOMDocument::load (Seek+Read and Stat+Read) & save over TrickleStream */
static const GUID CLSID_DOMDoc60_t = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const GUID IID_IXMLDOMDoc_t = { 0x2933BF81, 0x7B36, 0x11D2, { 0xB2, 0x0E, 0x00, 0xC0, 0x4F, 0x98, 0x3E, 0x60 } };

typedef struct IXMLDOMDoc_t IXMLDOMDoc_t;
typedef struct {
    void *slots[60];
} IXMLDOMDocVtbl_t;
struct IXMLDOMDoc_t { const IXMLDOMDocVtbl_t *lpVtbl; };

static void test_msxml(void)
{
    IXMLDOMDoc_t *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDoc60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDoc_t, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance DOMDocument60 hr=0x%lx", (unsigned long)hr);
    if (!doc) return;

    typedef ULONG (WINAPI *rel_t)(void *);
    typedef HRESULT (WINAPI *load_t)(void *, VARIANT, VARIANT_BOOL *);
    typedef HRESULT (WINAPI *save_t)(void *, VARIANT);
    typedef HRESULT (WINAPI *get_xml_t)(void *, BSTR *);
    /* IXMLDOMNode: get_xml is slot 34; IXMLDOMDocument: load is slot 58, save is slot 64 — use IDispatch::Invoke to avoid slot guessing */
    IDispatch *disp = NULL;
    hr = ((HRESULT (WINAPI *)(void *, REFIID, void **))doc->lpVtbl->slots[0])(doc, &IID_IDispatch, (void **)&disp);
    CHECK(hr == S_OK && disp != NULL, "DOMDocument QI IDispatch hr=0x%lx", (unsigned long)hr);
    if (disp) {
        const char xml[] = "<doc><msg>hello-msxml-trickle-stream</msg></doc>";
        for (int mode = 0; mode < 2; mode++) {
            TrickleStream *ts = ts_new(xml, sizeof(xml) - 1);
            ts->fail_seek = (mode == 1); /* mode 0: Seek+Read, mode 1: Stat+Read */
            LPOLESTR nm_load = (LPOLESTR)L"load";
            DISPID id_load = 0;
            hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, &nm_load, 1, 0, &id_load);
            CHECK(hr == S_OK, "msxml GetIDsOfNames(load)");
            VARIANT arg; VariantInit(&arg);
            arg.vt = VT_UNKNOWN;
            arg.punkVal = (IUnknown *)ts;
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            VARIANT res; VariantInit(&res);
            hr = IDispatch_Invoke(disp, id_load, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == S_OK && res.vt == VT_BOOL && res.boolVal == VARIANT_TRUE,
                  "msxml load mode=%d hr=0x%lx vt=%u val=%d", mode, (unsigned long)hr, res.vt, res.boolVal);
            CHECK(ts->read_calls > 5, "msxml mode=%d partial reads=%lu", mode, (unsigned long)ts->read_calls);
            CHECK(ts->hi_ptr_violations == 0, "msxml mode=%d hi_ptr_violations=%lu", mode, (unsigned long)ts->hi_ptr_violations);
            VariantClear(&res);
            IStream_Release((IStream *)ts);
        }
        /* save to TrickleStream */
        TrickleStream *out = ts_new(NULL, 0);
        LPOLESTR nm_save = (LPOLESTR)L"save";
        DISPID id_save = 0;
        hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, &nm_save, 1, 0, &id_save);
        if (hr == S_OK) {
            VARIANT arg; VariantInit(&arg);
            arg.vt = VT_UNKNOWN;
            arg.punkVal = (IUnknown *)out;
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            VARIANT res; VariantInit(&res);
            hr = IDispatch_Invoke(disp, id_save, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == S_OK, "msxml save hr=0x%lx", (unsigned long)hr);
            CHECK(out->len > 20 && out->write_calls > 5, "msxml save len=%zu calls=%lu", out->len, (unsigned long)out->write_calls);
            CHECK(out->hi_ptr_violations == 0, "msxml save hi_ptr_violations=%lu", (unsigned long)out->hi_ptr_violations);
            VariantClear(&res);
        }
        IStream_Release((IStream *)out);
        IDispatch_Release(disp);
    }
    ((rel_t)doc->lpVtbl->slots[2])(doc);
    (void)(load_t)0; (void)(save_t)0; (void)(get_xml_t)0;
}

/* 3. ole32_moniker: FileMoniker & ItemMoniker Save/Load over TrickleStream */
static void test_ole32_moniker(void)
{
    IMoniker *fm = NULL, *fm2 = NULL;
    HRESULT hr = CreateFileMoniker(L"C:\\Temp\\trickle_moniker_test.txt", &fm);
    CHECK(hr == S_OK && fm != NULL, "CreateFileMoniker hr=0x%lx", (unsigned long)hr);
    if (!fm) return;
    TrickleStream *ts = ts_new(NULL, 0);
    hr = IMoniker_Save(fm, (IStream *)ts, TRUE);
    CHECK(hr == S_OK && ts->len > 20 && ts->write_calls > 5,
          "FileMoniker::Save hr=0x%lx len=%zu calls=%lu", (unsigned long)hr, ts->len, (unsigned long)ts->write_calls);
    CHECK(ts->hi_ptr_violations == 0, "FileMoniker::Save hi_ptr=%lu", (unsigned long)ts->hi_ptr_violations);

    ts->pos = 0;
    hr = CreateFileMoniker(L"", &fm2);
    CHECK(hr == S_OK && fm2 != NULL, "CreateFileMoniker empty hr=0x%lx", (unsigned long)hr);
    if (fm2) {
        hr = IMoniker_Load(fm2, (IStream *)ts);
        CHECK(hr == S_OK, "FileMoniker::Load hr=0x%lx", (unsigned long)hr);
        CHECK(IMoniker_IsEqual(fm, fm2) == S_OK, "FileMoniker round-trip IsEqual");
        CHECK(ts->read_calls > 5, "FileMoniker::Load partial reads=%lu", (unsigned long)ts->read_calls);
        CHECK(ts->hi_ptr_violations == 0, "FileMoniker::Load hi_ptr=%lu", (unsigned long)ts->hi_ptr_violations);
        IMoniker_Release(fm2);
    }
    IStream_Release((IStream *)ts);
    IMoniker_Release(fm);
}

/* 4. ole32_storage: IStream::CopyTo -> TrickleStream + StgIsStorageILockBytes */
static void test_ole32_storage(void)
{
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=0x%lx", (unsigned long)hr);
    if (stg) {
        IStream *stm = NULL;
        hr = IStorage_CreateStream(stg, L"Payload", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        CHECK(hr == S_OK && stm != NULL, "CreateStream hr=0x%lx", (unsigned long)hr);
        if (stm) {
            const char msg[] = "storage-copyto-trickle-payload-0123456789abcdef";
            ULONG wr = 0;
            IStream_Write(stm, msg, sizeof(msg) - 1, &wr);
            LARGE_INTEGER z = { { 0, 0 } };
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            TrickleStream *dst = ts_new(NULL, 0);
            ULARGE_INTEGER cb, rd, wout;
            cb.QuadPart = sizeof(msg) - 1;
            rd.QuadPart = wout.QuadPart = 0;
            hr = IStream_CopyTo(stm, (IStream *)dst, cb, &rd, &wout);
            CHECK(hr == S_OK && rd.QuadPart == sizeof(msg) - 1 && wout.QuadPart == sizeof(msg) - 1,
                  "CopyTo hr=0x%lx rd=%llu wr=%llu", (unsigned long)hr, (unsigned long long)rd.QuadPart, (unsigned long long)wout.QuadPart);
            CHECK(dst->len == sizeof(msg) - 1 && memcmp(dst->data, msg, sizeof(msg) - 1) == 0, "CopyTo payload match");
            CHECK(dst->write_calls > 10, "CopyTo partial writes=%lu", (unsigned long)dst->write_calls);
            CHECK(dst->hi_ptr_violations == 0, "CopyTo hi_ptr=%lu", (unsigned long)dst->hi_ptr_violations);
            IStream_Release((IStream *)dst);
            IStream_Release(stm);
        }
        IStorage_Release(stg);
    }

    /* StgIsStorageILockBytes with partial-read <2 GiB checking ILockBytes */
    TrickleLockBytes *lb = (TrickleLockBytes *)calloc(1, sizeof(*lb));
    static const BYTE kDocSig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    lb->lpVtbl = &g_tlb_vtbl;
    lb->refs = 1;
    memcpy(lb->sig, kDocSig, 8);
    hr = StgIsStorageILockBytes((ILockBytes *)lb);
    CHECK(hr == S_OK, "StgIsStorageILockBytes partial ReadAt hr=0x%lx", (unsigned long)hr);
    CHECK(lb->calls >= 3 && lb->hi_ptr_violations == 0,
          "StgIsStorageILockBytes calls=%lu hi_ptr=%lu", (unsigned long)lb->calls, (unsigned long)lb->hi_ptr_violations);
    ILockBytes_Release((ILockBytes *)lb);
}

/* 5. comctl32: ImageList_Write/Read over TrickleStream + H49-UNI-08 lifted caps */
static void test_comctl32(void)
{
    HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 2, 2);
    CHECK(il != NULL, "ImageList_Create 16x16");
    if (il) {
        HBITMAP bm = CreateBitmap(16, 16, 1, 32, NULL);
        ImageList_Add(il, bm, NULL);
        DeleteObject(bm);
        TrickleStream *ts = ts_new(NULL, 0);
        BOOL wok = ImageList_Write(il, (IStream *)ts);
        CHECK(wok && ts->len > 32 && ts->write_calls > 10,
              "ImageList_Write wok=%d len=%zu calls=%lu", wok, ts->len, (unsigned long)ts->write_calls);
        CHECK(ts->hi_ptr_violations == 0, "ImageList_Write hi_ptr=%lu", (unsigned long)ts->hi_ptr_violations);

        ts->pos = 0;
        HIMAGELIST il2 = ImageList_Read((IStream *)ts);
        CHECK(il2 != NULL, "ImageList_Read from TrickleStream");
        if (il2) {
            int cx = 0, cy = 0;
            CHECK(ImageList_GetIconSize(il2, &cx, &cy) && cx == 16 && cy == 16, "ImageList_Read size %dx%d", cx, cy);
            CHECK(ImageList_GetImageCount(il2) == 1, "ImageList_Read count=%d", ImageList_GetImageCount(il2));
            ImageList_Destroy(il2);
        }
        CHECK(ts->read_calls > 10 && ts->hi_ptr_violations == 0,
              "ImageList_Read calls=%lu hi_ptr=%lu", (unsigned long)ts->read_calls, (unsigned long)ts->hi_ptr_violations);
        IStream_Release((IStream *)ts);
        ImageList_Destroy(il);
    }

    /* H49-UNI-08: lifted >32768 dim & >65534 initial caps + safe overflow/OOM rejection */
    HIMAGELIST big_dim = ImageList_Create(40000, 16, ILC_COLOR32, 0, 1);
    CHECK(big_dim != NULL, "H49-UNI-08 ImageList_Create(40000, 16) must succeed");
    if (big_dim) {
        int cx = 0, cy = 0;
        CHECK(ImageList_GetIconSize(big_dim, &cx, &cy) && cx == 40000 && cy == 16, "big_dim size %dx%d", cx, cy);
        ImageList_Destroy(big_dim);
    }
    HIMAGELIST big_init = ImageList_Create(16, 16, ILC_COLOR32, 70000, 1);
    CHECK(big_init != NULL, "H49-UNI-08 ImageList_Create(initial=70000) must succeed");
    if (big_init) ImageList_Destroy(big_init);

    CHECK(ImageList_Create(0x40000000, 0x40000000, ILC_COLOR32, 0, 1) == NULL, "ImageList_Create dim overflow rejected");
    CHECK(ImageList_Create(16, 16, ILC_COLOR32, 0x70000000, 1) == NULL, "ImageList_Create huge initial OOM rejected safely");

    HIMAGELIST h1 = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 1, 1);
    HIMAGELIST h2 = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 1, 1);
    if (h1 && h2) {
        HBITMAP b1 = CreateBitmap(16, 16, 1, 32, NULL);
        HBITMAP b2 = CreateBitmap(16, 16, 1, 32, NULL);
        ImageList_Add(h1, b1, NULL);
        ImageList_Add(h2, b2, NULL);
        HIMAGELIST hm = ImageList_Merge(h1, 0, h2, 0, 32768, 0);
        CHECK(hm != NULL, "H49-UNI-08 ImageList_Merge width 32784 (>32768) must succeed");
        if (hm) {
            int cx = 0, cy = 0;
            CHECK(ImageList_GetIconSize(hm, &cx, &cy) && cx == 32784 && cy == 16, "Merge >32768 got %dx%d", cx, cy);
            ImageList_Destroy(hm);
        }
        DeleteObject(b1);
        DeleteObject(b2);
    }
    if (h1) ImageList_Destroy(h1);
    if (h2) ImageList_Destroy(h2);
}

/* 6. inetcomm (p4_tail_w4): MimeOleConvertEnrichedToHTML over TrickleStreams */
static void test_inetcomm(void)
{
    HMODULE h = LoadLibraryA("inetcomm.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *conv_t)(UINT, IStream *, IStream *);
    conv_t fn = (conv_t)GetProcAddress(h, "MimeOleConvertEnrichedToHTML");
    CHECK(fn != NULL, "MimeOleConvertEnrichedToHTML export");
    if (fn) {
        const char src[] = "<bold>hello-enriched</bold>";
        TrickleStream *in = ts_new(src, sizeof(src) - 1);
        TrickleStream *out = ts_new(NULL, 0);
        HRESULT hr = fn(1252, (IStream *)in, (IStream *)out);
        CHECK(hr == S_OK, "MimeOleConvertEnrichedToHTML hr=0x%lx", (unsigned long)hr);
        const char exp[] = "<html><body><b>hello-enriched</b></body></html>";
        CHECK(out->len == sizeof(exp) - 1 && memcmp(out->data, exp, sizeof(exp) - 1) == 0,
              "MimeOleConvertEnrichedToHTML output mismatch len=%zu", out->len);
        CHECK(in->hi_ptr_violations == 0 && out->hi_ptr_violations == 0,
              "inetcomm hi_ptr in=%lu out=%lu", (unsigned long)in->hi_ptr_violations, (unsigned long)out->hi_ptr_violations);
        IStream_Release((IStream *)in);
        IStream_Release((IStream *)out);
    }
    FreeLibrary(h);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_xmllite();
    test_msxml();
    test_ole32_moniker();
    test_ole32_storage();
    test_comctl32();
    test_inetcomm();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H49_P1_UNI3_ISTREAM_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H49_P1_UNI3_ISTREAM_1440 OK\n");
    return 0;
}
