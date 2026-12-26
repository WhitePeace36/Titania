/* Hunt-10 Wave 3G regression test:
 *  - H10G-15: WIC metadata & IMILBitmapScaler guest COM probes, tt::AppCall SEH safety,
 *             and GetCount() loop / recursion caps (wic_meta.cpp, wic_codecs.cpp, wic.cpp)
 *  - H10U-17: WshShell::RegRead fallible allocation & direct SAFEARRAY population for
 *             REG_BINARY / REG_MULTI_SZ / REG_SZ / REG_EXPAND_SZ (p2_web_script_classes.cpp)
 */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>
#include <windows.h>
#include <oleauto.h>
#include <wincodec.h>
#include <initguid.h>
#include <wincodecsdk.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKHR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

static BYTE *g_noaccess;
static volatile int g_veh_armed;
static jmp_buf g_veh_jb;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_veh_armed = 0;
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void trigger_guest_av(void)
{
    volatile BYTE *p = (volatile BYTE *)g_noaccess;
    (void)*p;
}

/* ---- IMILBitmapSource / IMILBitmapScaler ---- */
DEFINE_GUID(MY_IID_IMILBitmapSource, 0x7543696a,0xbc8d,0x46b0,0x5f,0x81,0x8d,0x95,0x72,0x89,0x72,0xbe);
DEFINE_GUID(MY_IID_IMILBitmapScaler, 0xa767b0f0,0x1c8c,0x4aef,0x56,0x8f,0xad,0xf9,0x6d,0xcf,0xd5,0xcb);

typedef struct IMILBitmapSource_t IMILBitmapSource_t;
typedef struct IMILBitmapSource_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMILBitmapSource_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IMILBitmapSource_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IMILBitmapSource_t *);
    HRESULT (STDMETHODCALLTYPE *GetSize)(IMILBitmapSource_t *, UINT *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetPixelFormat)(IMILBitmapSource_t *, int *);
    HRESULT (STDMETHODCALLTYPE *GetResolution)(IMILBitmapSource_t *, double *, double *);
    HRESULT (STDMETHODCALLTYPE *CopyPalette)(IMILBitmapSource_t *, IWICPalette *);
    HRESULT (STDMETHODCALLTYPE *CopyPixels)(IMILBitmapSource_t *, const WICRect *, UINT, UINT, BYTE *);
} IMILBitmapSource_tVtbl;
struct IMILBitmapSource_t { const IMILBitmapSource_tVtbl *lpVtbl; };

typedef struct IMILBitmapScaler_t IMILBitmapScaler_t;
typedef struct IMILBitmapScaler_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMILBitmapScaler_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IMILBitmapScaler_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IMILBitmapScaler_t *);
    HRESULT (STDMETHODCALLTYPE *GetSize)(IMILBitmapScaler_t *, UINT *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetPixelFormat)(IMILBitmapScaler_t *, int *);
    HRESULT (STDMETHODCALLTYPE *GetResolution)(IMILBitmapScaler_t *, double *, double *);
    HRESULT (STDMETHODCALLTYPE *CopyPalette)(IMILBitmapScaler_t *, IWICPalette *);
    HRESULT (STDMETHODCALLTYPE *CopyPixels)(IMILBitmapScaler_t *, const WICRect *, UINT, UINT, BYTE *);
    HRESULT (STDMETHODCALLTYPE *unknown1)(IMILBitmapScaler_t *, void **);
    HRESULT (STDMETHODCALLTYPE *Initialize)(IMILBitmapScaler_t *, IMILBitmapSource_t *, UINT, UINT, WICBitmapInterpolationMode);
} IMILBitmapScaler_tVtbl;
struct IMILBitmapScaler_t { const IMILBitmapScaler_tVtbl *lpVtbl; };

typedef struct MockMilSrc {
    IMILBitmapSource_t iface;
    LONG refs;
    int mode; /* 0=return bogus ws, 1=AV in QI */
} MockMilSrc;

static HRESULT STDMETHODCALLTYPE mil_qi(IMILBitmapSource_t *s, REFIID riid, void **out)
{
    MockMilSrc *m = (MockMilSrc *)s;
    (void)riid;
    if (m->mode == 1) trigger_guest_av();
    if (out) *out = (void *)g_noaccess;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE mil_ar(IMILBitmapSource_t *s) { return (ULONG)InterlockedIncrement(&((MockMilSrc *)s)->refs); }
static ULONG STDMETHODCALLTYPE mil_rel(IMILBitmapSource_t *s) { return (ULONG)InterlockedDecrement(&((MockMilSrc *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mil_stub_u(IMILBitmapSource_t *s, UINT *a, UINT *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mil_stub_i(IMILBitmapSource_t *s, int *a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mil_stub_d(IMILBitmapSource_t *s, double *a, double *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mil_stub_p(IMILBitmapSource_t *s, IWICPalette *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mil_stub_c(IMILBitmapSource_t *s, const WICRect *r, UINT a, UINT b, BYTE *c) { (void)s; (void)r; (void)a; (void)b; (void)c; return E_NOTIMPL; }

static const IMILBitmapSource_tVtbl g_mil_vtbl = {
    mil_qi, mil_ar, mil_rel, mil_stub_u, mil_stub_i, mil_stub_d, mil_stub_p, mil_stub_c
};

/* ---- Guest IStream mock ---- */
typedef struct MockStream {
    IStream iface;
    LONG refs;
    const BYTE *data;
    ULONG len;
    ULONG pos;
    int fault_on_read;
} MockStream;

static HRESULT STDMETHODCALLTYPE ms_qi(IStream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        IStream_AddRef(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ms_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((MockStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE ms_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((MockStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE ms_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockStream *m = (MockStream *)s;
    if (m->fault_on_read) trigger_guest_av();
    ULONG rem = m->pos < m->len ? m->len - m->pos : 0;
    ULONG take = cb < rem ? cb : rem;
    if (take) memcpy(pv, m->data + m->pos, take);
    m->pos += take;
    if (pcbRead) *pcbRead = take;
    return take < cb ? S_FALSE : S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)s; (void)pv; (void)cb; (void)pcbWritten;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE ms_seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    MockStream *m = (MockStream *)s;
    int64_t base = origin == STREAM_SEEK_SET ? 0 : origin == STREAM_SEEK_CUR ? (int64_t)m->pos : (int64_t)m->len;
    int64_t np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    m->pos = (ULONG)np;
    if (newpos) newpos->QuadPart = m->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_copyto(IStream *s, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)s; (void)o; (void)n; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)s; (void)o; (void)n; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_clone(IStream *s, IStream **o) { (void)s; (void)o; return E_NOTIMPL; }

static IStreamVtbl g_ms_vtbl = {
    ms_qi, ms_ar, ms_rel, ms_read, ms_write, ms_seek,
    ms_setsize, ms_copyto, ms_commit, ms_revert, ms_lock, ms_unlock, ms_stat, ms_clone
};

/* ---- Guest IWICMetadataReader / IWICMetadataWriter mock ---- */
typedef struct MockMetaWriter {
    IWICMetadataWriter iface;
    LONG refs;
    GUID fmt;
    UINT fake_count;
    int recursive;
    int bogus_sp;
    int fault_on_fmt;
    UINT val_calls;
    int fault_on_addref;
    int fault_on_release;
} MockMetaWriter;

static HRESULT STDMETHODCALLTYPE mmw_qi(IWICMetadataWriter *s, REFIID iid, void **out)
{
    MockMetaWriter *m = (MockMetaWriter *)s;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICMetadataReader) || IsEqualIID(iid, &IID_IWICMetadataWriter)) {
        IWICMetadataWriter_AddRef(s); *out = s; return S_OK;
    }
    if (m->bogus_sp && IsEqualIID(iid, &IID_IWICStreamProvider)) {
        *out = (void *)g_noaccess;
        return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mmw_ar(IWICMetadataWriter *s)
{
    MockMetaWriter *m = (MockMetaWriter *)s;
    if (m->fault_on_addref) trigger_guest_av();
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG STDMETHODCALLTYPE mmw_rel(IWICMetadataWriter *s)
{
    MockMetaWriter *m = (MockMetaWriter *)s;
    if (m->fault_on_release) trigger_guest_av();
    return (ULONG)InterlockedDecrement(&m->refs);
}
static HRESULT STDMETHODCALLTYPE mmw_fmt(IWICMetadataWriter *s, GUID *g)
{
    MockMetaWriter *m = (MockMetaWriter *)s;
    if (m->fault_on_fmt) trigger_guest_av();
    if (!g) return E_INVALIDARG;
    *g = m->fmt;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmw_info(IWICMetadataWriter *s, IWICMetadataHandlerInfo **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mmw_cnt(IWICMetadataWriter *s, UINT *n) { if (!n) return E_INVALIDARG; *n = ((MockMetaWriter *)s)->fake_count; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmw_byidx(IWICMetadataWriter *s, UINT i, PROPVARIANT *sc, PROPVARIANT *id, PROPVARIANT *val)
{
    MockMetaWriter *m = (MockMetaWriter *)s;
    m->val_calls++;
    if (sc) PropVariantInit(sc);
    if (id) { PropVariantInit(id); id->vt = VT_UI2; id->uiVal = (USHORT)(i & 0xffffu); }
    if (val) {
        PropVariantInit(val);
        if (m->recursive) {
            val->vt = VT_UNKNOWN;
            IWICMetadataWriter_AddRef(s);
            val->punkVal = (IUnknown *)s;
        } else {
            val->vt = VT_UI4;
            val->ulVal = 100u + i;
        }
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmw_val(IWICMetadataWriter *s, const PROPVARIANT *sc, const PROPVARIANT *id, PROPVARIANT *val)
{
    (void)s; (void)sc; (void)id; (void)val;
    return WINCODEC_ERR_PROPERTYNOTFOUND;
}
static HRESULT STDMETHODCALLTYPE mmw_enum(IWICMetadataWriter *s, IWICEnumMetadataItem **e) { (void)s; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mmw_setv(IWICMetadataWriter *s, const PROPVARIANT *sc, const PROPVARIANT *id, const PROPVARIANT *val) { (void)s; (void)sc; (void)id; (void)val; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmw_setvi(IWICMetadataWriter *s, UINT i, const PROPVARIANT *sc, const PROPVARIANT *id, const PROPVARIANT *val) { (void)s; (void)i; (void)sc; (void)id; (void)val; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmw_remv(IWICMetadataWriter *s, const PROPVARIANT *sc, const PROPVARIANT *id) { (void)s; (void)sc; (void)id; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmw_remvi(IWICMetadataWriter *s, UINT i) { (void)s; (void)i; return S_OK; }

static IWICMetadataWriterVtbl g_mmw_vtbl = {
    mmw_qi, mmw_ar, mmw_rel, mmw_fmt, mmw_info, mmw_cnt, mmw_byidx, mmw_val, mmw_enum,
    mmw_setv, mmw_setvi, mmw_remv, mmw_remvi
};

/* ---- Guest IWICMetadataBlockWriter mock ---- */
typedef struct MockBlockWriter {
    IWICMetadataBlockWriter iface;
    LONG refs;
    UINT fake_count;
    int fault_on_count;
    UINT get_calls;
    IWICMetadataReader *ret_reader;
} MockBlockWriter;

static HRESULT STDMETHODCALLTYPE mbw_qi(IWICMetadataBlockWriter *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICMetadataBlockReader) || IsEqualIID(iid, &IID_IWICMetadataBlockWriter)) {
        IWICMetadataBlockWriter_AddRef(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mbw_ar(IWICMetadataBlockWriter *s) { return (ULONG)InterlockedIncrement(&((MockBlockWriter *)s)->refs); }
static ULONG STDMETHODCALLTYPE mbw_rel(IWICMetadataBlockWriter *s) { return (ULONG)InterlockedDecrement(&((MockBlockWriter *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mbw_cfmt(IWICMetadataBlockWriter *s, GUID *g) { (void)s; if (!g) return E_INVALIDARG; *g = GUID_ContainerFormatPng; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbw_cnt(IWICMetadataBlockWriter *s, UINT *n)
{
    MockBlockWriter *m = (MockBlockWriter *)s;
    if (m->fault_on_count) trigger_guest_av();
    if (!n) return E_INVALIDARG;
    *n = m->fake_count;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbw_getr(IWICMetadataBlockWriter *s, UINT i, IWICMetadataReader **r)
{
    MockBlockWriter *m = (MockBlockWriter *)s;
    (void)i;
    m->get_calls++;
    if (!r) return E_INVALIDARG;
    if (m->ret_reader) {
        IWICMetadataReader_AddRef(m->ret_reader);
        *r = m->ret_reader;
        return S_OK;
    }
    *r = NULL;
    return E_FAIL;
}
static HRESULT STDMETHODCALLTYPE mbw_enum(IWICMetadataBlockWriter *s, IEnumUnknown **e) { (void)s; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbw_init(IWICMetadataBlockWriter *s, IWICMetadataBlockReader *r) { (void)s; (void)r; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbw_getw(IWICMetadataBlockWriter *s, UINT i, IWICMetadataWriter **w)
{
    (void)i;
    ((MockBlockWriter *)s)->get_calls++;
    if (w) *w = NULL;
    return E_FAIL;
}
static HRESULT STDMETHODCALLTYPE mbw_addw(IWICMetadataBlockWriter *s, IWICMetadataWriter *w) { (void)s; (void)w; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbw_setw(IWICMetadataBlockWriter *s, UINT i, IWICMetadataWriter *w) { (void)s; (void)i; (void)w; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbw_remw(IWICMetadataBlockWriter *s, UINT i) { (void)s; (void)i; return S_OK; }

static IWICMetadataBlockWriterVtbl g_mbw_vtbl = {
    mbw_qi, mbw_ar, mbw_rel, mbw_cfmt, mbw_cnt, mbw_getr, mbw_enum,
    mbw_init, mbw_getw, mbw_addw, mbw_setw, mbw_remw
};

static void test_h10g15_wic_meta(void)
{
    IWICComponentFactory *cf = NULL;
    CHECKHR(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICComponentFactory, (void **)&cf), S_OK);
    if (!cf) return;

    struct { void *lpVtbl; } null_vtbl = { NULL };

    /* 1. IMILBitmapScaler::Initialize (wic.cpp) */
    {
        IWICBitmapScaler *scaler = NULL;
        IMILBitmapScaler_t *mscaler = NULL;
        CHECKHR(IWICImagingFactory_CreateBitmapScaler((IWICImagingFactory *)cf, &scaler), S_OK);
        CHECKHR(IWICBitmapScaler_QueryInterface(scaler, &MY_IID_IMILBitmapScaler, (void **)&mscaler), S_OK);
        if (mscaler) {
            CHECKHR(mscaler->lpVtbl->Initialize(mscaler, (IMILBitmapSource_t *)g_noaccess, 4, 4, WICBitmapInterpolationModeNearestNeighbor), E_INVALIDARG);
            CHECKHR(mscaler->lpVtbl->Initialize(mscaler, (IMILBitmapSource_t *)&null_vtbl, 4, 4, WICBitmapInterpolationModeNearestNeighbor), E_INVALIDARG);

            /* QI returns S_OK with bogus unmapped IWICBitmapSource*: must fail E_INVALIDARG without crashing in ws->Release() */
            MockMilSrc ms = { { &g_mil_vtbl }, 1, 0 };
            CHECKHR(mscaler->lpVtbl->Initialize(mscaler, &ms.iface, 4, 4, WICBitmapInterpolationModeNearestNeighbor), E_INVALIDARG);

            /* AV inside guest IMILBitmapSource::QI must unwind cleanly under tt::AppCall */
            ms.mode = 1;
            g_veh_armed = 1;
            if (setjmp(g_veh_jb) == 0) {
                (void)mscaler->lpVtbl->Initialize(mscaler, &ms.iface, 4, 4, WICBitmapInterpolationModeNearestNeighbor);
                g_veh_armed = 0;
                CHECK(0 && "expected guest AV from IMILBitmapSource::QI");
            }

            /* Valid real IMILBitmapSource still succeeds */
            IWICBitmap *bmp = NULL;
            IMILBitmapSource_t *real_mil = NULL;
            CHECKHR(IWICImagingFactory_CreateBitmap((IWICImagingFactory *)cf, 4, 4, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bmp), S_OK);
            CHECKHR(IWICBitmap_QueryInterface(bmp, &MY_IID_IMILBitmapSource, (void **)&real_mil), S_OK);
            CHECKHR(mscaler->lpVtbl->Initialize(mscaler, real_mil, 2, 2, WICBitmapInterpolationModeNearestNeighbor), S_OK);
            real_mil->lpVtbl->Release(real_mil);
            IWICBitmap_Release(bmp);
            mscaler->lpVtbl->Release(mscaler);
        }
        if (scaler) IWICBitmapScaler_Release(scaler);
    }

    /* 2. MatchesPattern, CreateMetadataReaderFromContainer, IWICPersistStream::LoadEx (wic_meta.cpp) */
    {
        IWICComponentInfo *ci = NULL;
        IWICMetadataReaderInfo *mri = NULL;
        CHECKHR(IWICImagingFactory_CreateComponentInfo((IWICImagingFactory *)cf, &CLSID_WICPngTextMetadataReader, &ci), S_OK);
        CHECKHR(IWICComponentInfo_QueryInterface(ci, &IID_IWICMetadataReaderInfo, (void **)&mri), S_OK);
        BOOL matched = TRUE;
        CHECKHR(IWICMetadataReaderInfo_MatchesPattern(mri, &GUID_ContainerFormatPng, (IStream *)g_noaccess, &matched), E_INVALIDARG);
        CHECKHR(IWICMetadataReaderInfo_MatchesPattern(mri, &GUID_ContainerFormatPng, (IStream *)&null_vtbl, &matched), E_INVALIDARG);

        /* Valid PNG tEXt chunk stream */
        static const BYTE text_chunk[] = { 0, 0, 0, 7, 't', 'E', 'X', 't', 'K', 'e', 'y', 0, 'V', 'a', 'l', 0, 0, 0, 0 };
        MockStream valid_stm = { { &g_ms_vtbl }, 1, text_chunk, sizeof(text_chunk), 0, 0 };
        matched = FALSE;
        CHECKHR(IWICMetadataReaderInfo_MatchesPattern(mri, &GUID_ContainerFormatPng, &valid_stm.iface, &matched), S_OK);
        CHECK(matched == TRUE);

        /* AV inside guest IStream::Read during MatchesPattern unwinds cleanly */
        MockStream fault_stm = { { &g_ms_vtbl }, 1, text_chunk, sizeof(text_chunk), 0, 1 };
        g_veh_armed = 1;
        if (setjmp(g_veh_jb) == 0) {
            (void)IWICMetadataReaderInfo_MatchesPattern(mri, &GUID_ContainerFormatPng, &fault_stm.iface, &matched);
            g_veh_armed = 0;
            CHECK(0 && "expected guest AV from MatchesPattern IStream::Read");
        }

        /* CreateMetadataReaderFromContainer & LoadEx with bogus IStream* */
        IWICMetadataReader *mr = NULL;
        CHECKHR(IWICComponentFactory_CreateMetadataReaderFromContainer(cf, &GUID_ContainerFormatPng, NULL, 0, (IStream *)g_noaccess, &mr), E_INVALIDARG);
        CHECKHR(IWICComponentFactory_CreateMetadataReaderFromContainer(cf, &GUID_ContainerFormatPng, NULL, 0, (IStream *)&null_vtbl, &mr), E_INVALIDARG);
        valid_stm.pos = 0;
        CHECKHR(IWICComponentFactory_CreateMetadataReaderFromContainer(cf, &GUID_ContainerFormatPng, NULL, 0, &valid_stm.iface, &mr), S_OK);
        if (mr) {
            IWICPersistStream *ps = NULL;
            CHECKHR(IWICMetadataReader_QueryInterface(mr, &IID_IWICPersistStream, (void **)&ps), S_OK);
            if (ps) {
                CHECKHR(IWICPersistStream_LoadEx(ps, (IStream *)g_noaccess, NULL, 0), E_INVALIDARG);
                CHECKHR(IWICPersistStream_LoadEx(ps, (IStream *)&null_vtbl, NULL, 0), E_INVALIDARG);
                /* AV in guest IStream::Read during LoadEx */
                g_veh_armed = 1;
                if (setjmp(g_veh_jb) == 0) {
                    (void)IWICPersistStream_LoadEx(ps, &fault_stm.iface, NULL, 0);
                    g_veh_armed = 0;
                    CHECK(0 && "expected guest AV from LoadEx IStream::Read");
                }
                IWICPersistStream_Release(ps);
            }
            IWICMetadataReader_Release(mr);
        }
        IWICMetadataReaderInfo_Release(mri);
        IWICComponentInfo_Release(ci);
    }

    /* 3. CreateMetadataWriterFromReader: unprobed reader, huge GetCount(), recursive budget, bogus StreamProvider, AV */
    {
        IWICMetadataWriter *mw = NULL;
        CHECKHR(IWICComponentFactory_CreateMetadataWriterFromReader(cf, (IWICMetadataReader *)g_noaccess, NULL, &mw), E_INVALIDARG);
        CHECKHR(IWICComponentFactory_CreateMetadataWriterFromReader(cf, (IWICMetadataReader *)&null_vtbl, NULL, &mw), E_INVALIDARG);

        /* Huge GetCount == 0xFFFFFFFFu must reject quickly via overflow/OOM check without iterating 4B times */
        MockMetaWriter huge_r = { { &g_mmw_vtbl }, 1, GUID_MetadataFormatIfd, 0xFFFFFFFFu, 0, 0, 0, 0 };
        CHECKHR(IWICComponentFactory_CreateMetadataWriterFromReader(cf, (IWICMetadataReader *)&huge_r.iface, NULL, &mw), E_OUTOFMEMORY);
        CHECK(mw == NULL && huge_r.val_calls == 0);

        /* Uncapped valid reader past old 65536 cap (70000 items): must process all 70000 items cleanly */
        MockMetaWriter big_ok = { { &g_mmw_vtbl }, 1, GUID_MetadataFormatIfd, 70000u, 0, 0, 0, 0 };
        CHECKHR(IWICComponentFactory_CreateMetadataWriterFromReader(cf, (IWICMetadataReader *)&big_ok.iface, NULL, &mw), S_OK);
        if (mw) {
            UINT got_big = 0;
            CHECKHR(IWICMetadataWriter_GetCount(mw, &got_big), S_OK);
            CHECK(got_big == 65536u && big_ok.val_calls == 70000u);
            IWICMetadataWriter_Release(mw);
            mw = NULL;
        }

        /* Self-recursive reader returning itself as child: ancestor cycle check rejects cleanly without leaking */
        MockMetaWriter rec_r = { { &g_mmw_vtbl }, 1, GUID_MetadataFormatIfd, 256u, 1, 0, 0, 0 };
        CHECKHR(IWICComponentFactory_CreateMetadataWriterFromReader(cf, (IWICMetadataReader *)&rec_r.iface, NULL, &mw), E_OUTOFMEMORY);
        CHECK(mw == NULL && rec_r.val_calls <= 65536u && rec_r.refs == 1);

        /* Bogus IWICStreamProvider from QI + valid 2 items -> skips bogus stream provider, copies 2 items */
        MockMetaWriter sp_r = { { &g_mmw_vtbl }, 1, GUID_MetadataFormatIfd, 2u, 0, 1, 0, 0 };
        CHECKHR(IWICComponentFactory_CreateMetadataWriterFromReader(cf, (IWICMetadataReader *)&sp_r.iface, NULL, &mw), S_OK);
        if (mw) {
            UINT got_cnt = 0;
            CHECKHR(IWICMetadataWriter_GetCount(mw, &got_cnt), S_OK);
            CHECK(got_cnt == 2u);
            IWICMetadataWriter_Release(mw);
        }

        /* AV inside guest GetMetadataFormat unwinds cleanly */
        MockMetaWriter av_r = { { &g_mmw_vtbl }, 1, GUID_MetadataFormatIfd, 0u, 0, 0, 1, 0 };
        g_veh_armed = 1;
        if (setjmp(g_veh_jb) == 0) {
            (void)IWICComponentFactory_CreateMetadataWriterFromReader(cf, (IWICMetadataReader *)&av_r.iface, NULL, &mw);
            g_veh_armed = 0;
            CHECK(0 && "expected guest AV from GetMetadataFormat");
        }
    }

    /* 4. FrameEncodeBlockWriter: InitializeFromBlockReader / AddWriter / SetWriterByIndex / GetEnumerator (wic_codecs.cpp) */
    {
        IWICStream *ws = NULL;
        BYTE mem[4096] = { 0 };
        CHECKHR(IWICImagingFactory_CreateStream((IWICImagingFactory *)cf, &ws), S_OK);
        CHECKHR(IWICStream_InitializeFromMemory(ws, mem, sizeof(mem)), S_OK);
        IWICBitmapEncoder *enc = NULL;
        IWICBitmapFrameEncode *fe = NULL;
        CHECKHR(IWICImagingFactory_CreateEncoder((IWICImagingFactory *)cf, &GUID_ContainerFormatPng, NULL, &enc), S_OK);
        CHECKHR(IWICBitmapEncoder_Initialize(enc, (IStream *)ws, WICBitmapEncoderNoCache), S_OK);
        CHECKHR(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL), S_OK);
        CHECKHR(IWICBitmapFrameEncode_Initialize(fe, NULL), S_OK);

        IWICMetadataBlockWriter *bw = NULL;
        CHECKHR(IWICBitmapFrameEncode_QueryInterface(fe, &IID_IWICMetadataBlockWriter, (void **)&bw), S_OK);
        if (bw) {
            CHECKHR(IWICMetadataBlockWriter_InitializeFromBlockReader(bw, (IWICMetadataBlockReader *)g_noaccess), E_INVALIDARG);
            CHECKHR(IWICMetadataBlockWriter_InitializeFromBlockReader(bw, (IWICMetadataBlockReader *)&null_vtbl), E_INVALIDARG);
            CHECKHR(IWICMetadataBlockWriter_AddWriter(bw, (IWICMetadataWriter *)g_noaccess), E_INVALIDARG);
            CHECKHR(IWICMetadataBlockWriter_AddWriter(bw, (IWICMetadataWriter *)&null_vtbl), E_INVALIDARG);

            /* Huge GetCount == 0xFFFFFFFFu must fail fast with E_OUTOFMEMORY and 0 GetReaderByIndex calls */
            MockBlockWriter huge_br = { { &g_mbw_vtbl }, 1, 0xFFFFFFFFu, 0, 0 };
            CHECKHR(IWICMetadataBlockWriter_InitializeFromBlockReader(bw, (IWICMetadataBlockReader *)&huge_br.iface), E_OUTOFMEMORY);
            CHECK(huge_br.get_calls == 0);

            /* AV inside guest GetCount unwinds cleanly */
            MockBlockWriter av_br = { { &g_mbw_vtbl }, 1, 0u, 1, 0 };
            g_veh_armed = 1;
            if (setjmp(g_veh_jb) == 0) {
                (void)IWICMetadataBlockWriter_InitializeFromBlockReader(bw, (IWICMetadataBlockReader *)&av_br.iface);
                g_veh_armed = 0;
                CHECK(0 && "expected guest AV from BlockReader::GetCount");
            }

            /* Valid guest IWICMetadataWriter AddWriter / SetWriterByIndex / GetEnumerator / Release */
            MockMetaWriter g1 = { { &g_mmw_vtbl }, 1, GUID_MetadataFormatIfd, 0, 0, 0, 0, 0, 0, 0 };
            MockMetaWriter g2 = { { &g_mmw_vtbl }, 1, GUID_MetadataFormatIfd, 0, 0, 0, 0, 0, 0, 0 };
            CHECKHR(IWICMetadataBlockWriter_AddWriter(bw, &g1.iface), S_OK);
            CHECK(g1.refs == 2);
            CHECKHR(IWICMetadataBlockWriter_SetWriterByIndex(bw, 0, (IWICMetadataWriter *)g_noaccess), E_INVALIDARG);
            CHECKHR(IWICMetadataBlockWriter_SetWriterByIndex(bw, 0, &g2.iface), S_OK);
            CHECK(g1.refs == 1 && g2.refs == 2);

            /* Shared budget across blocks: 100 blocks x 1000 items = 100,000 > 65536 -> E_OUTOFMEMORY,
             * val_calls <= 65536, and existing meta_writers (g2) preserved without clobbering */
            {
                MockMetaWriter big_blk = { { &g_mmw_vtbl }, 1, GUID_MetadataFormatIfd, 1000u, 0, 0, 0, 0, 0, 0 };
                MockBlockWriter amp_br = { { &g_mbw_vtbl }, 1, 100u, 0, 0, (IWICMetadataReader *)&big_blk.iface };
                CHECKHR(IWICMetadataBlockWriter_InitializeFromBlockReader(bw, (IWICMetadataBlockReader *)&amp_br.iface), E_OUTOFMEMORY);
                CHECK(big_blk.val_calls <= 65536u && big_blk.refs == 1);
                UINT kept_cnt = 0;
                CHECKHR(IWICMetadataBlockWriter_GetCount(bw, &kept_cnt), S_OK);
                CHECK(kept_cnt == 1u && g2.refs == 2);

                /* Recursive child reader inside BlockReader: must also return E_OUTOFMEMORY and preserve g2 */
                MockMetaWriter rec_blk = { { &g_mmw_vtbl }, 1, GUID_MetadataFormatIfd, 256u, 1, 0, 0, 0, 0, 0 };
                MockBlockWriter rec_br = { { &g_mbw_vtbl }, 1, 2u, 0, 0, (IWICMetadataReader *)&rec_blk.iface };
                CHECKHR(IWICMetadataBlockWriter_InitializeFromBlockReader(bw, (IWICMetadataBlockReader *)&rec_br.iface), E_OUTOFMEMORY);
                CHECK(rec_blk.val_calls <= 65536u && rec_blk.refs == 1);
                kept_cnt = 0;
                CHECKHR(IWICMetadataBlockWriter_GetCount(bw, &kept_cnt), S_OK);
                CHECK(kept_cnt == 1u && g2.refs == 2);
            }
            IEnumUnknown *en = NULL;
            CHECKHR(IWICMetadataBlockWriter_GetEnumerator(bw, &en), S_OK);
            if (en) {
                IUnknown *u = NULL; ULONG got = 0;
                CHECKHR(IEnumUnknown_Next(en, 1, &u, &got), S_OK);
                CHECK(got == 1 && u == (IUnknown *)&g2.iface && g2.refs == 4);
                if (u) IUnknown_Release(u);
                IEnumUnknown_Release(en);
            }
            CHECKHR(IWICMetadataBlockWriter_RemoveWriterByIndex(bw, 0), S_OK);
            CHECK(g2.refs == 1);
            IWICMetadataBlockWriter_Release(bw);
        }
        IWICBitmapFrameEncode_Release(fe);
        IWICBitmapEncoder_Release(enc);
        IWICStream_Release(ws);
    }

    /* 5. CreateQueryReaderFromBlockReader / CreateQueryWriterFromBlockWriter siblings (wic_meta.cpp) */
    {
        IWICMetadataQueryReader *qr = NULL;
        IWICMetadataQueryWriter *qw = NULL;
        CHECKHR(IWICComponentFactory_CreateQueryReaderFromBlockReader(cf, (IWICMetadataBlockReader *)g_noaccess, &qr), E_INVALIDARG);
        CHECKHR(IWICComponentFactory_CreateQueryWriterFromBlockWriter(cf, (IWICMetadataBlockWriter *)g_noaccess, &qw), E_INVALIDARG);

        MockBlockWriter huge_bw = { { &g_mbw_vtbl }, 1, 0xFFFFFFFFu, 0, 0 };
        CHECKHR(IWICComponentFactory_CreateQueryReaderFromBlockReader(cf, (IWICMetadataBlockReader *)&huge_bw.iface, &qr), S_OK);
        if (qr) {
            PROPVARIANT v; PropVariantInit(&v);
            CHECKHR(IWICMetadataQueryReader_GetMetadataByName(qr, L"/tEXt/Key", &v), WINCODEC_ERR_PROPERTYNOTFOUND);
            CHECK(huge_bw.get_calls == 0);
            IWICMetadataQueryReader_Release(qr);
        }
        CHECKHR(IWICComponentFactory_CreateQueryWriterFromBlockWriter(cf, &huge_bw.iface, &qw), S_OK);
        if (qw) {
            CHECKHR(IWICMetadataQueryWriter_RemoveMetadataByName(qw, L"/tEXt/Key"), WINCODEC_ERR_PROPERTYNOTFOUND);
            CHECK(huge_bw.get_calls == 0);
            IWICMetadataQueryWriter_Release(qw);
        }

        /* Nested QueryReader over guest IWICMetadataReader: CreateQueryWriterFromReader must wrap
         * src_reader AddRef/Release in tt::AppCall so guest AV unwinds cleanly to VEH */
        {
            MockMetaWriter nest_r = { { &g_mmw_vtbl }, 1, GUID_MetadataFormatIfd, 0, 0, 0, 0, 0, 0, 0 };
            MockBlockWriter nest_br = { { &g_mbw_vtbl }, 1, 1u, 0, 0, (IWICMetadataReader *)&nest_r.iface };
            IWICMetadataQueryReader *root_qr = NULL;
            CHECKHR(IWICComponentFactory_CreateQueryReaderFromBlockReader(cf, (IWICMetadataBlockReader *)&nest_br.iface, &root_qr), S_OK);
            if (root_qr) {
                PROPVARIANT v; PropVariantInit(&v);
                CHECKHR(IWICMetadataQueryReader_GetMetadataByName(root_qr, L"/ifd", &v), S_OK);
                CHECK(v.vt == VT_UNKNOWN && v.punkVal != NULL);
                if (v.vt == VT_UNKNOWN && v.punkVal) {
                    IWICMetadataQueryReader *nqr = NULL;
                    CHECKHR(IUnknown_QueryInterface(v.punkVal, &IID_IWICMetadataQueryReader, (void **)&nqr), S_OK);
                    if (nqr) {
                        IWICMetadataQueryWriter *nqw = NULL;
                        nest_r.fault_on_addref = 1;
                        g_veh_armed = 1;
                        if (setjmp(g_veh_jb) == 0) {
                            (void)IWICImagingFactory_CreateQueryWriterFromReader((IWICImagingFactory *)cf, nqr, NULL, &nqw);
                            g_veh_armed = 0;
                            CHECK(0 && "expected guest AV from nested QueryReader src_reader->AddRef");
                        }
                        nest_r.fault_on_addref = 0;

                        nest_r.fault_on_release = 1;
                        g_veh_armed = 1;
                        if (setjmp(g_veh_jb) == 0) {
                            (void)IWICImagingFactory_CreateQueryWriterFromReader((IWICImagingFactory *)cf, nqr, NULL, &nqw);
                            g_veh_armed = 0;
                            CHECK(0 && "expected guest AV from nested QueryReader src_reader->Release");
                        }
                        nest_r.fault_on_release = 0;

                        /* Normal path succeeds cleanly */
                        nqw = NULL;
                        CHECKHR(IWICImagingFactory_CreateQueryWriterFromReader((IWICImagingFactory *)cf, nqr, NULL, &nqw), S_OK);
                        if (nqw) IWICMetadataQueryWriter_Release(nqw);
                        IWICMetadataQueryReader_Release(nqr);
                    }
                }
                PropVariantClear(&v);
                IWICMetadataQueryReader_Release(root_qr);
            }
        }
    }

    IWICComponentFactory_Release(cf);
}

/* ===================================================================== H10U-17: WSH RegRead */
DEFINE_GUID(CLSID_WshShell_t, 0x72c24dd5,0xd70a,0x438b,0x8a,0x42,0x98,0x42,0x4b,0x88,0xaf,0xb8);
DEFINE_GUID(IID_IWshShell3_t, 0x41904400,0xbe18,0x11d3,0xa2,0x8b,0x00,0x10,0x4b,0xd3,0x50,0x90);

typedef struct IWshShell3_t IWshShell3_t;
typedef struct IWshShell3_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IWshShell3_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IWshShell3_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IWshShell3_t *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfoCount)(IWshShell3_t *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfo)(IWshShell3_t *, UINT, LCID, ITypeInfo **);
    HRESULT (STDMETHODCALLTYPE *GetIDsOfNames)(IWshShell3_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(IWshShell3_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (STDMETHODCALLTYPE *get_SpecialFolders)(IWshShell3_t *, IDispatch **);
    HRESULT (STDMETHODCALLTYPE *get_Environment)(IWshShell3_t *, VARIANT *, IDispatch **);
    HRESULT (STDMETHODCALLTYPE *Run)(IWshShell3_t *, BSTR, VARIANT *, VARIANT *, int *);
    HRESULT (STDMETHODCALLTYPE *Popup)(IWshShell3_t *, BSTR, VARIANT *, VARIANT *, VARIANT *, int *);
    HRESULT (STDMETHODCALLTYPE *CreateShortcut)(IWshShell3_t *, BSTR, IDispatch **);
    HRESULT (STDMETHODCALLTYPE *ExpandEnvironmentStrings)(IWshShell3_t *, BSTR, BSTR *);
    HRESULT (STDMETHODCALLTYPE *RegRead)(IWshShell3_t *, BSTR, VARIANT *);
    HRESULT (STDMETHODCALLTYPE *RegWrite)(IWshShell3_t *, BSTR, VARIANT *, VARIANT *);
    HRESULT (STDMETHODCALLTYPE *RegDelete)(IWshShell3_t *, BSTR);
} IWshShell3_tVtbl;
struct IWshShell3_t { const IWshShell3_tVtbl *lpVtbl; };

static void test_h10u17_wsh_regread(void)
{
    IWshShell3_t *sh = NULL;
    CHECKHR(CoCreateInstance(&CLSID_WshShell_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWshShell3_t, (void **)&sh), S_OK);
    if (!sh) return;

    HKEY hk = NULL;
    LONG err = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest\\H10W3G_1440", 0, NULL,
                               REG_OPTION_VOLATILE, KEY_READ | KEY_WRITE, NULL, &hk, NULL);
    CHECK(err == ERROR_SUCCESS && hk != NULL);
    if (!hk) { sh->lpVtbl->Release(sh); return; }

    /* 1. REG_BINARY: 0-byte, 5-byte, and 64 KiB */
    {
        CHECK(RegSetValueExW(hk, L"bin0", 0, REG_BINARY, (const BYTE *)"", 0) == ERROR_SUCCESS);
        BSTR p0 = SysAllocString(L"HKCU\\Software\\TitaniaTest\\H10W3G_1440\\bin0");
        VARIANT v; VariantInit(&v);
        CHECKHR(sh->lpVtbl->RegRead(sh, p0, &v), S_OK);
        CHECK(V_VT(&v) == (VT_ARRAY | VT_VARIANT) && V_ARRAY(&v) != NULL);
        if (V_VT(&v) == (VT_ARRAY | VT_VARIANT) && V_ARRAY(&v)) {
            LONG lb = -1, ub = 0;
            SafeArrayGetLBound(V_ARRAY(&v), 1, &lb);
            SafeArrayGetUBound(V_ARRAY(&v), 1, &ub);
            CHECK(lb == 0 && ub == -1);
        }
        VariantClear(&v);
        SysFreeString(p0);

        static const BYTE b5[5] = { 0x00, 0x7f, 0x80, 0xaa, 0xff };
        CHECK(RegSetValueExW(hk, L"bin5", 0, REG_BINARY, b5, 5) == ERROR_SUCCESS);
        BSTR p5 = SysAllocString(L"HKCU\\Software\\TitaniaTest\\H10W3G_1440\\bin5");
        VariantInit(&v);
        CHECKHR(sh->lpVtbl->RegRead(sh, p5, &v), S_OK);
        CHECK(V_VT(&v) == (VT_ARRAY | VT_VARIANT) && V_ARRAY(&v) != NULL);
        if (V_VT(&v) == (VT_ARRAY | VT_VARIANT) && V_ARRAY(&v)) {
            VARIANT *elems = NULL;
            CHECKHR(SafeArrayAccessData(V_ARRAY(&v), (void **)&elems), S_OK);
            for (int i = 0; i < 5; i++) CHECK(V_VT(&elems[i]) == VT_UI1 && V_UI1(&elems[i]) == b5[i]);
            SafeArrayUnaccessData(V_ARRAY(&v));
        }
        VariantClear(&v);
        SysFreeString(p5);

        const DWORD big_sz = 65536u;
        BYTE *big = (BYTE *)malloc(big_sz);
        CHECK(big != NULL);
        for (DWORD i = 0; i < big_sz; i++) big[i] = (BYTE)((i * 31u + 7u) & 0xffu);
        CHECK(RegSetValueExW(hk, L"bin64k", 0, REG_BINARY, big, big_sz) == ERROR_SUCCESS);
        BSTR pb = SysAllocString(L"HKCU\\Software\\TitaniaTest\\H10W3G_1440\\bin64k");
        VariantInit(&v);
        CHECKHR(sh->lpVtbl->RegRead(sh, pb, &v), S_OK);
        CHECK(V_VT(&v) == (VT_ARRAY | VT_VARIANT) && V_ARRAY(&v) != NULL);
        if (V_VT(&v) == (VT_ARRAY | VT_VARIANT) && V_ARRAY(&v)) {
            LONG lb = -1, ub = -1;
            SafeArrayGetLBound(V_ARRAY(&v), 1, &lb);
            SafeArrayGetUBound(V_ARRAY(&v), 1, &ub);
            CHECK(lb == 0 && ub == (LONG)(big_sz - 1));
            VARIANT *elems = NULL;
            CHECKHR(SafeArrayAccessData(V_ARRAY(&v), (void **)&elems), S_OK);
            int mismatch = 0;
            for (DWORD i = 0; i < big_sz; i++)
                if (V_VT(&elems[i]) != VT_UI1 || V_UI1(&elems[i]) != big[i]) mismatch++;
            CHECK(mismatch == 0);
            SafeArrayUnaccessData(V_ARRAY(&v));
        }
        VariantClear(&v);
        SysFreeString(pb);
        free(big);
    }

    /* 2. REG_MULTI_SZ (empty + 3 strings), REG_EXPAND_SZ, REG_DWORD */
    {
        static const WCHAR msz[] = L"alpha\0beta\0gamma\0";
        CHECK(RegSetValueExW(hk, L"msz", 0, REG_MULTI_SZ, (const BYTE *)msz, sizeof(msz)) == ERROR_SUCCESS);
        BSTR pm = SysAllocString(L"HKCU\\Software\\TitaniaTest\\H10W3G_1440\\msz");
        VARIANT v; VariantInit(&v);
        CHECKHR(sh->lpVtbl->RegRead(sh, pm, &v), S_OK);
        CHECK(V_VT(&v) == (VT_ARRAY | VT_VARIANT) && V_ARRAY(&v) != NULL);
        if (V_VT(&v) == (VT_ARRAY | VT_VARIANT) && V_ARRAY(&v)) {
            LONG lb = -1, ub = -1;
            SafeArrayGetLBound(V_ARRAY(&v), 1, &lb);
            SafeArrayGetUBound(V_ARRAY(&v), 1, &ub);
            CHECK(lb == 0 && ub == 2);
            VARIANT *elems = NULL;
            CHECKHR(SafeArrayAccessData(V_ARRAY(&v), (void **)&elems), S_OK);
            CHECK(V_VT(&elems[0]) == VT_BSTR && wcscmp(V_BSTR(&elems[0]), L"alpha") == 0);
            CHECK(V_VT(&elems[1]) == VT_BSTR && wcscmp(V_BSTR(&elems[1]), L"beta") == 0);
            CHECK(V_VT(&elems[2]) == VT_BSTR && wcscmp(V_BSTR(&elems[2]), L"gamma") == 0);
            SafeArrayUnaccessData(V_ARRAY(&v));
        }
        VariantClear(&v);
        SysFreeString(pm);

        SetEnvironmentVariableW(L"TITANIA_H10U17_VAR", L"ExpandedOK");
        static const WCHAR exsz[] = L"pre_%TITANIA_H10U17_VAR%_post";
        CHECK(RegSetValueExW(hk, L"exsz", 0, REG_EXPAND_SZ, (const BYTE *)exsz, sizeof(exsz)) == ERROR_SUCCESS);
        BSTR pe = SysAllocString(L"HKCU\\Software\\TitaniaTest\\H10W3G_1440\\exsz");
        VariantInit(&v);
        CHECKHR(sh->lpVtbl->RegRead(sh, pe, &v), S_OK);
        CHECK(V_VT(&v) == VT_BSTR && V_BSTR(&v) && wcscmp(V_BSTR(&v), L"pre_ExpandedOK_post") == 0);
        VariantClear(&v);
        SysFreeString(pe);
    }

#ifndef __x86_64__
    /* 3. i386 VA-pressure OOM check: 4 MiB REG_BINARY -> 64 MiB VARIANT SAFEARRAY.
     * Under -fno-exceptions, std::vector<VARIANT>::reserve(4 MiB) aborts (SIGABRT);
     * direct fallible SafeArrayCreateVector(VT_VARIANT, 0, cb) returns E_OUTOFMEMORY cleanly. */
    {
        const DWORD mb4 = 4u << 20;
        BYTE *buf = (BYTE *)calloc(1, mb4);
        CHECK(buf != NULL);
        if (buf) {
            buf[0] = 0x5a; buf[mb4 - 1] = 0xa5;
            CHECK(RegSetValueExW(hk, L"bin4m", 0, REG_BINARY, buf, mb4) == ERROR_SUCCESS);
            free(buf);

            /* Reserve 32-bit VA chunks so no 64 MiB contiguous block remains, while keeping ~24 MiB headroom */
            void *held[512];
            int nheld = 0;
            SIZE_T sizes[] = { 64u << 20, 32u << 20, 16u << 20 };
            for (int si = 0; si < 3 && nheld < 512; si++) {
                while (nheld < 512) {
                    void *p = VirtualAlloc(NULL, sizes[si], MEM_RESERVE, PAGE_NOACCESS);
                    if (!p) break;
                    held[nheld++] = p;
                }
            }
            /* Release one 16 MiB chunk so the 4 MiB raw value read succeeds and hits the 64 MiB VARIANT array */
            if (nheld > 0) VirtualFree(held[--nheld], 0, MEM_RELEASE);

            BSTR p4 = SysAllocString(L"HKCU\\Software\\TitaniaTest\\H10W3G_1440\\bin4m");
            VARIANT v; VariantInit(&v);
            HRESULT hr = sh->lpVtbl->RegRead(sh, p4, &v);
            for (int i = 0; i < nheld; i++) VirtualFree(held[i], 0, MEM_RELEASE);
            CHECKHR(hr, E_OUTOFMEMORY);
            if (SUCCEEDED(hr)) VariantClear(&v);
            SysFreeString(p4);
        }
    }
#endif

    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest\\H10W3G_1440");
    sh->lpVtbl->Release(sh);
}

int main(int argc, char **argv)
{
    g_noaccess = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL);
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(veh != NULL);
    CHECKHR(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED), S_OK);

    if (argc > 1 && strcmp(argv[1], "wsh") == 0) {
        test_h10u17_wsh_regread();
    } else {
        test_h10g15_wic_meta();
        test_h10u17_wsh_regread();
    }

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (fails) { printf("TEST_H10_W3G_WIC_SCR_1440 FAIL (%d)\n", fails); return 1; }
    printf("TEST_H10_W3G_WIC_SCR_1440 OK\n");
    return 0;
}
