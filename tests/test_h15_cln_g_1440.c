/*
 * Regression test for Hunt-15 Sibling Cleanup Worker G (w1440-h15-cln-g):
 *   1. dwrite_fontset.cpp (SIB-H15P6-14): FontFaceReference::GetFileTime,
 *      FontSet::FindFontFaceReference, CreateFontFaceReference post-AppCall
 *      guest output writes & refcount cleanup when callback protects out-page.
 *   2. xps.cpp (SIB-H15P6-13): SeekableBufferStream::CopyTo,
 *      CreateContainerConsumer, CreateStreamSenderOnIStream post-AppCall
 *      guest output writes & refcount cleanup.
 *   3. dmusic.cpp (SIB-H15P6-13): Performance::GetTime, Performance::PChannelInfo,
 *      Performance::DownloadInstrument, Composer::AutoTransition post-AppCall
 *      guest output writes & CallRefs refcount rollback.
 *   4. d3drm.cpp (SIB-H15P6-14): D3DRMShadow::GetVisual / GetLight post-AppCall
 *      guest output writes & refcount rollback.
 *   5. mf_ext.cpp (SIB-H15P6-13 + SIB-H15-14-MF-EXT-QUEUE):
 *      HandleByteStream::EndRead/EndWrite, TwoDOnOneDBuffer::Lock/Lock2D/Lock2DSize/
 *      ContiguousCopyTo/ContiguousCopyFrom + inner Unlock balance,
 *      MFCreate2DMediaBufferOn1DMediaBuffer, MFCreateReusableByteStream,
 *      MFCreateDeviceSourceActivate, AggregateSource::GetCharacteristics & Shutdown.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void *alloc_out_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc failed");
    return p;
}

static void arm_ro(void *page)
{
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READONLY, &old);
}

static void arm_rw(void *page)
{
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
}

/* ================================================================== 1. dwrite_fontset.cpp */

static const GUID MY_IID_IDWriteFactory3 =
    { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };
static const GUID MY_IID_IDWriteFontFile =
    { 0x739d886a, 0xcef5, 0x47dc, { 0x87, 0x69, 0x1a, 0x8b, 0x41, 0xbe, 0xbb, 0xb0 } };
static const GUID MY_IID_IDWriteFontFileLoader =
    { 0x727cad4e, 0xd6af, 0x4c9e, { 0x8a, 0x08, 0xd6, 0x95, 0xb1, 0x1c, 0xaa, 0x49 } };
static const GUID MY_IID_IDWriteFontFileStream =
    { 0x6d4865fe, 0x0ab8, 0x4d91, { 0x8f, 0x62, 0x5d, 0xd6, 0xbe, 0x34, 0xa3, 0xe0 } };
static const GUID MY_IID_IDWriteFontFaceReference =
    { 0x5e7fa7ca, 0xdde3, 0x424c, { 0x89, 0xf0, 0x9f, 0xcd, 0x6f, 0xed, 0x58, 0xcd } };
static const GUID MY_IID_IDWriteFontSet1 =
    { 0x7e9fda85, 0x6c92, 0x4053, { 0xbc, 0x47, 0x7a, 0xe3, 0x53, 0x0d, 0xb4, 0xd3 } };

typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(DWORD, REFIID, IUnknown **);

typedef struct EvilDwStream {
    void **vtbl;
    LONG refs;
    void *ro_page;
} EvilDwStream;

static HRESULT WINAPI dw_stm_qi(void *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &MY_IID_IDWriteFontFileStream)) {
        InterlockedIncrement(&((EvilDwStream *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dw_stm_addref(void *self) { return (ULONG)InterlockedIncrement(&((EvilDwStream *)self)->refs); }
static ULONG WINAPI dw_stm_release(void *self) { return (ULONG)InterlockedDecrement(&((EvilDwStream *)self)->refs); }
static HRESULT WINAPI dw_stm_read(void *self, const void **s, UINT64 o, UINT64 sz, void **c) { (void)self; (void)s; (void)o; (void)sz; (void)c; return E_NOTIMPL; }
static void WINAPI dw_stm_relfrag(void *self, void *c) { (void)self; (void)c; }
static HRESULT WINAPI dw_stm_size(void *self, UINT64 *sz) { (void)self; if (sz) *sz = 128; return S_OK; }
static HRESULT WINAPI dw_stm_time(void *self, UINT64 *t)
{
    EvilDwStream *s = (EvilDwStream *)self;
    if (s->ro_page) arm_ro(s->ro_page);
    if (t) *t = 0x01D8000012345678ULL;
    return S_OK;
}
static void *g_dw_stm_vtbl[7] = {
    dw_stm_qi, dw_stm_addref, dw_stm_release,
    dw_stm_read, dw_stm_relfrag, dw_stm_size, dw_stm_time
};

typedef struct EvilDwLoader {
    void **vtbl;
    LONG refs;
    EvilDwStream *stm;
} EvilDwLoader;

static HRESULT WINAPI dw_ldr_qi(void *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &MY_IID_IDWriteFontFileLoader)) {
        InterlockedIncrement(&((EvilDwLoader *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dw_ldr_addref(void *self) { return (ULONG)InterlockedIncrement(&((EvilDwLoader *)self)->refs); }
static ULONG WINAPI dw_ldr_release(void *self) { return (ULONG)InterlockedDecrement(&((EvilDwLoader *)self)->refs); }
static HRESULT WINAPI dw_ldr_create_stm(void *self, const void *k, UINT32 ks, void **out)
{
    EvilDwLoader *l = (EvilDwLoader *)self;
    (void)k; (void)ks;
    if (!out) return E_POINTER;
    InterlockedIncrement(&l->stm->refs);
    *out = l->stm;
    return S_OK;
}
static void *g_dw_ldr_vtbl[4] = { dw_ldr_qi, dw_ldr_addref, dw_ldr_release, dw_ldr_create_stm };

typedef struct EvilDwFile {
    void **vtbl;
    LONG refs;
    EvilDwLoader *ldr;
    void *ro_on_addref;
    void *ro_on_loader;
} EvilDwFile;

static HRESULT WINAPI dw_file_qi(void *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &MY_IID_IDWriteFontFile)) {
        InterlockedIncrement(&((EvilDwFile *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dw_file_addref(void *self)
{
    EvilDwFile *f = (EvilDwFile *)self;
    if (f->ro_on_addref) arm_ro(f->ro_on_addref);
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG WINAPI dw_file_release(void *self) { return (ULONG)InterlockedDecrement(&((EvilDwFile *)self)->refs); }
static HRESULT WINAPI dw_file_key(void *self, const void **k, UINT32 *ks)
{
    static const DWORD key_val = 0x12345678u;
    (void)self;
    if (k) *k = &key_val;
    if (ks) *ks = sizeof(key_val);
    return S_OK;
}
static HRESULT WINAPI dw_file_loader(void *self, void **out)
{
    EvilDwFile *f = (EvilDwFile *)self;
    if (f->ro_on_loader) arm_ro(f->ro_on_loader);
    if (!out) return E_POINTER;
    InterlockedIncrement(&f->ldr->refs);
    *out = f->ldr;
    return S_OK;
}
static HRESULT WINAPI dw_file_analyze(void *self, BOOL *sup, int *ft, int *facet, UINT32 *n)
{
    (void)self;
    if (sup) *sup = FALSE; if (ft) *ft = 0; if (facet) *facet = 0; if (n) *n = 0;
    return S_OK;
}
static void *g_dw_file_vtbl[6] = {
    dw_file_qi, dw_file_addref, dw_file_release,
    dw_file_key, dw_file_loader, dw_file_analyze
};

static void test_dwrite(void)
{
    HMODULE mod = LoadLibraryA("dwrite.dll");
    CHECK(mod != NULL, "LoadLibraryA(dwrite.dll) failed");
    if (!mod) return;
    pfn_DWriteCreateFactory create_f = (pfn_DWriteCreateFactory)GetProcAddress(mod, "DWriteCreateFactory");
    CHECK(create_f != NULL, "DWriteCreateFactory missing");
    if (!create_f) return;

    void *fac3 = NULL;
    HRESULT hr = create_f(0 /* DWRITE_FACTORY_TYPE_SHARED */, &MY_IID_IDWriteFactory3, (IUnknown **)&fac3);
    CHECK(SUCCEEDED(hr) && fac3 != NULL, "DWriteCreateFactory(IDWriteFactory3) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fac3) return;

    void *page = alloc_out_page();
    EvilDwStream stm = { g_dw_stm_vtbl, 1, page };
    EvilDwLoader ldr = { g_dw_ldr_vtbl, 1, &stm };
    EvilDwFile file = { g_dw_file_vtbl, 1, &ldr, NULL, NULL };

    /* IDWriteFactory3 slot 33: CreateFontFaceReference(IDWriteFontFile*, UINT32, int, IDWriteFontFaceReference**) */
    typedef HRESULT (WINAPI *pfn_CreateFFR)(void *, void *, UINT32, int, void **);
    void **fvtbl = *(void ***)fac3;
    void *ffr = NULL;
    hr = ((pfn_CreateFFR)fvtbl[33])(fac3, &file, 0, 0, &ffr);
    CHECK(SUCCEEDED(hr) && ffr != NULL, "CreateFontFaceReference hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ffr) {
        /* IDWriteFontFaceReference slot 11: GetFileTime(FILETIME*) */
        typedef HRESULT (WINAPI *pfn_GetFileTime)(void *, FILETIME *);
        void **rvtbl = *(void ***)ffr;
        arm_rw(page);
        hr = ((pfn_GetFileTime)rvtbl[11])(ffr, (FILETIME *)page);
        CHECK(hr == E_INVALIDARG, "GetFileTime on RO page expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);
        CHECK(ldr.refs == 1, "GetFileTime leaked loader ref: %ld", (long)ldr.refs);
        CHECK(stm.refs == 1, "GetFileTime leaked stream ref: %ld", (long)stm.refs);

        /* Also verify CreateFontFaceReference when file->AddRef protects out-ptr RO */
        arm_rw(page);
        file.ro_on_addref = page;
        LONG refs_before = file.refs;
        hr = ((pfn_CreateFFR)fvtbl[33])(fac3, &file, 0, 0, (void **)page);
        file.ro_on_addref = NULL;
        CHECK(hr == E_INVALIDARG, "CreateFontFaceReference on RO out expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);
        CHECK(file.refs == refs_before, "CreateFontFaceReference leaked file ref: %ld vs %ld", (long)file.refs, (long)refs_before);

        /* R1 #3: FontSet::GetFirstFontResources post-AppCall RO out */
        void *builder = NULL;
        hr = ((HRESULT (WINAPI *)(void *, void **))fvtbl[36])(fac3, &builder);
        CHECK(SUCCEEDED(hr) && builder != NULL, "CreateFontSetBuilder hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && builder) {
            void **bvtbl = *(void ***)builder;
            typedef struct { int id; const WCHAR *val; const WCHAR *loc; } DwpProp;
            DwpProp prop = { 1 /* FAMILY_NAME */, L"TestFam", L"en-us" };
            /* IDWriteFontSetBuilder slot 3: AddFontFaceReference(ref, props, count), slot 6: CreateFontSet */
            hr = ((HRESULT (WINAPI *)(void *, void *, const void *, UINT32))bvtbl[3])(builder, ffr, &prop, 1);
            CHECK(SUCCEEDED(hr), "FontSetBuilder::AddFontFaceReference hr=0x%08lx", (unsigned long)hr);
            void *fs = NULL;
            hr = ((HRESULT (WINAPI *)(void *, void **))bvtbl[6])(builder, &fs);
            CHECK(SUCCEEDED(hr) && fs != NULL, "FontSetBuilder::CreateFontSet hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && fs) {
                void *fs1 = NULL;
                hr = ((HRESULT (WINAPI *)(void *, REFIID, void **))(*(void ***)fs)[0])(fs, &MY_IID_IDWriteFontSet1, &fs1);
                CHECK(SUCCEEDED(hr) && fs1 != NULL, "QI IDWriteFontSet1 hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && fs1) {
                    arm_rw(page);
                    file.ro_on_loader = page;
                    /* IDWriteFontSet1 slot 14: GetFirstFontResources */
                    hr = ((HRESULT (WINAPI *)(void *, void **))(*(void ***)fs1)[14])(fs1, (void **)page);
                    file.ro_on_loader = NULL;
                    CHECK(hr == E_INVALIDARG, "GetFirstFontResources RO out expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);
                    ((ULONG (WINAPI *)(void *))(*(void ***)fs1)[2])(fs1);
                }
                ((ULONG (WINAPI *)(void *))(*(void ***)fs)[2])(fs);
            }
            ((ULONG (WINAPI *)(void *))bvtbl[2])(builder);
        }

        ((ULONG (WINAPI *)(void *))rvtbl[2])(ffr);
    }
    CHECK(file.refs == 1, "EvilDwFile final refs=%ld", (long)file.refs);

    VirtualFree(page, 0, MEM_RELEASE);
    ((ULONG (WINAPI *)(void *))fvtbl[2])(fac3);
}

/* ================================================================== 2. xps.cpp */

typedef struct EvilXpsStream {
    void **vtbl;
    LONG refs;
    void *ro_on_write;
    void *ro_on_addref;
    void *ro_on_qi;
} EvilXpsStream;

static HRESULT WINAPI xps_qi(void *self, REFIID iid, void **out)
{
    EvilXpsStream *s = (EvilXpsStream *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (s->ro_on_qi) arm_ro(s->ro_on_qi);
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        InterlockedIncrement(&s->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI xps_addref(void *self)
{
    EvilXpsStream *s = (EvilXpsStream *)self;
    if (s->ro_on_addref) arm_ro(s->ro_on_addref);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI xps_release(void *self) { return (ULONG)InterlockedDecrement(&((EvilXpsStream *)self)->refs); }
static HRESULT WINAPI xps_read(void *self, void *pv, ULONG cb, ULONG *rd)
{
    (void)self; (void)pv; (void)cb;
    if (rd) *rd = 0;
    return S_OK;
}
static HRESULT WINAPI xps_write(void *self, const void *pv, ULONG cb, ULONG *wr)
{
    EvilXpsStream *s = (EvilXpsStream *)self;
    (void)pv;
    if (s->ro_on_write) arm_ro(s->ro_on_write);
    if (wr) *wr = cb;
    return S_OK;
}
static void *g_xps_vtbl[5] = { xps_qi, xps_addref, xps_release, xps_read, xps_write };

static void test_xps(void)
{
    HMODULE mod = LoadLibraryA("xpssvcs.dll");
    CHECK(mod != NULL, "LoadLibraryA(xpssvcs.dll) failed");
    if (!mod) return;

    typedef HRESULT (WINAPI *pfn_CreateSeekableBuffer)(IUnknown *, void **);
    typedef HRESULT (WINAPI *pfn_CreateContainerConsumer)(IUnknown *, void **);
    typedef HRESULT (WINAPI *pfn_CreateStreamSenderOnIStream)(IUnknown *, void **);
    pfn_CreateSeekableBuffer create_buf = (pfn_CreateSeekableBuffer)GetProcAddress(mod, "CreateSeekableBuffer");
    pfn_CreateContainerConsumer create_cons = (pfn_CreateContainerConsumer)GetProcAddress(mod, "CreateContainerConsumer");
    pfn_CreateStreamSenderOnIStream create_send = (pfn_CreateStreamSenderOnIStream)GetProcAddress(mod, "CreateStreamSenderOnIStream");
    CHECK(create_buf && create_cons && create_send, "xpssvcs exports missing");
    if (!create_buf || !create_cons || !create_send) return;

    void *page = alloc_out_page();
    IStream *buf = NULL;
    HRESULT hr = create_buf(NULL, (void **)&buf);
    CHECK(SUCCEEDED(hr) && buf != NULL, "CreateSeekableBuffer hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && buf) {
        const char data[16] = "0123456789abcdef";
        ULONG wr = 0;
        hr = IStream_Write(buf, data, sizeof(data), &wr);
        CHECK(SUCCEEDED(hr) && wr == 16, "SeekableBuffer Write hr=0x%08lx wr=%lu", (unsigned long)hr, (unsigned long)wr);
        LARGE_INTEGER zero = {0};
        IStream_Seek(buf, zero, STREAM_SEEK_SET, NULL);

        EvilXpsStream dst = { g_xps_vtbl, 1, page, NULL, NULL };
        ULARGE_INTEGER cb = {0};
        cb.QuadPart = 16;
        arm_rw(page);
        hr = IStream_CopyTo(buf, (IStream *)&dst, cb, (ULARGE_INTEGER *)page, (ULARGE_INTEGER *)((char *)page + 16));
        CHECK(hr == STG_E_INVALIDPOINTER, "SeekableBuffer CopyTo on RO page expected STG_E_INVALIDPOINTER got 0x%08lx", (unsigned long)hr);
        IStream_Release(buf);
    }

    /* CreateContainerConsumer post-AddRef RO out */
    {
        EvilXpsStream unk = { g_xps_vtbl, 1, NULL, page, NULL };
        arm_rw(page);
        hr = create_cons((IUnknown *)&unk, (void **)page);
        unk.ro_on_addref = NULL;
        CHECK(hr == E_POINTER, "CreateContainerConsumer on RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);
        CHECK(unk.refs == 1, "CreateContainerConsumer leaked ref: %ld", (long)unk.refs);
    }

    /* CreateStreamSenderOnIStream post-QI RO out */
    {
        EvilXpsStream stm = { g_xps_vtbl, 1, NULL, NULL, page };
        arm_rw(page);
        hr = create_send((IUnknown *)&stm, (void **)page);
        stm.ro_on_qi = NULL;
        CHECK(hr == E_POINTER, "CreateStreamSenderOnIStream on RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);
        CHECK(stm.refs == 1, "CreateStreamSenderOnIStream leaked ref: %ld", (long)stm.refs);
    }

    VirtualFree(page, 0, MEM_RELEASE);
}

/* ================================================================== 3. dmusic.cpp */

static const GUID MY_CLSID_DirectMusic =
    { 0x636b9f10, 0x0c7d, 0x11d1, { 0x95, 0xb2, 0x00, 0x20, 0xaf, 0xdc, 0x74, 0x21 } };
static const GUID MY_IID_IDirectMusic8 =
    { 0x2d3629f7, 0x813d, 0x4939, { 0x85, 0x08, 0xf0, 0x5c, 0x6b, 0x75, 0xfd, 0x97 } };
static const GUID MY_CLSID_DMPerf =
    { 0xd2ac2881, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID MY_IID_DMPerf8 =
    { 0x679c4137, 0xc62e, 0x4147, { 0xb2, 0xb4, 0x9d, 0x56, 0x9a, 0xcb, 0x25, 0x4c } };
static const GUID MY_CLSID_DMComp =
    { 0xd2ac2890, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID MY_IID_DMComp =
    { 0xd2ac28bf, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };

typedef struct EvilDmClock {
    void **vtbl;
    LONG refs;
    void *ro_page;
    void *ro_on_addref;
} EvilDmClock;

static HRESULT WINAPI dmc_qi(void *s, REFIID i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dmc_add(void *s)
{
    EvilDmClock *c = (EvilDmClock *)s;
    if (c->ro_on_addref) arm_ro(c->ro_on_addref);
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI dmc_rel(void *s) { return (ULONG)InterlockedDecrement(&((EvilDmClock *)s)->refs); }
static HRESULT WINAPI dmc_gettime(void *s, int64_t *t)
{
    EvilDmClock *c = (EvilDmClock *)s;
    if (c->ro_page) arm_ro(c->ro_page);
    if (t) *t = 10000000LL;
    return S_OK;
}
static void *g_dmc_vtbl[4] = { dmc_qi, dmc_add, dmc_rel, dmc_gettime };

typedef struct EvilDm8 {
    void **vtbl;
    LONG refs;
    EvilDmClock *clk;
} EvilDm8;

static HRESULT WINAPI dm8_qi(void *s, REFIID i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dm8_add(void *s) { return (ULONG)InterlockedIncrement(&((EvilDm8 *)s)->refs); }
static ULONG WINAPI dm8_rel(void *s) { return (ULONG)InterlockedDecrement(&((EvilDm8 *)s)->refs); }
static HRESULT WINAPI dm8_stub(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI dm8_get_mclk(void *s, GUID *g, void **out)
{
    EvilDm8 *d = (EvilDm8 *)s;
    (void)g;
    if (out) { InterlockedIncrement(&d->clk->refs); *out = d->clk; }
    return S_OK;
}
static HRESULT WINAPI dm8_set_ds(void *s, void *ds, HWND hw) { (void)s; (void)ds; (void)hw; return S_OK; }
static void *g_dm8_vtbl[13] = {
    dm8_qi, dm8_add, dm8_rel,
    dm8_stub, dm8_stub, dm8_stub, dm8_stub,
    dm8_get_mclk, dm8_stub, dm8_stub, dm8_stub, dm8_set_ds, dm8_stub
};

typedef struct EvilDmPort {
    void **vtbl;
    LONG refs;
    void *ro_on_dl;
    void *ro_on_addref;
} EvilDmPort;

static HRESULT WINAPI dmp_qi(void *s, REFIID i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dmp_add(void *s)
{
    EvilDmPort *p = (EvilDmPort *)s;
    if (p->ro_on_addref) arm_ro(p->ro_on_addref);
    return (ULONG)InterlockedIncrement(&p->refs);
}
static ULONG WINAPI dmp_rel(void *s) { return (ULONG)InterlockedDecrement(&((EvilDmPort *)s)->refs); }
static HRESULT WINAPI dmp_stub(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI dmp_dl(void *s, void *inst, void **down, void *nr, DWORD nnr)
{
    EvilDmPort *p = (EvilDmPort *)s;
    (void)inst; (void)nr; (void)nnr;
    if (down) *down = NULL;
    if (p->ro_on_dl) arm_ro(p->ro_on_dl);
    return S_OK;
}
static void *g_dmp_vtbl[8] = { dmp_qi, dmp_add, dmp_rel, dmp_stub, dmp_stub, dmp_stub, dmp_dl, dmp_stub };

typedef struct EvilDmPerf {
    void **vtbl;
    LONG refs;
    void *ro_page;
} EvilDmPerf;

static HRESULT WINAPI dmperf_qi(void *s, REFIID i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dmperf_add(void *s) { return (ULONG)InterlockedIncrement(&((EvilDmPerf *)s)->refs); }
static ULONG WINAPI dmperf_rel(void *s) { return (ULONG)InterlockedDecrement(&((EvilDmPerf *)s)->refs); }
static HRESULT WINAPI dmperf_init(void *s, void **a, void *b, HWND c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI dmperf_play(void *s, void *seg, DWORD fl, int64_t st, void **out_st)
{
    EvilDmPerf *p = (EvilDmPerf *)s;
    (void)seg; (void)fl; (void)st;
    if (out_st) *out_st = NULL;
    if (p->ro_page) arm_ro(p->ro_page);
    return S_OK;
}
static void *g_dmperf_vtbl[5] = { dmperf_qi, dmperf_add, dmperf_rel, dmperf_init, dmperf_play };

static HRESULT dm_create_via_dll(const char *dll, REFCLSID clsid, REFIID iid, void **out)
{
    *out = NULL;
    HMODULE mod = LoadLibraryA(dll);
    if (!mod) return E_FAIL;
    typedef HRESULT (WINAPI *pfn_DGCO)(REFCLSID, REFIID, void **);
    pfn_DGCO dgco = (pfn_DGCO)GetProcAddress(mod, "DllGetClassObject");
    if (!dgco) return E_FAIL;
    IClassFactory *cf = NULL;
    HRESULT hr = dgco(clsid, &IID_IClassFactory, (void **)&cf);
    if (FAILED(hr) || !cf) return hr;
    hr = IClassFactory_CreateInstance(cf, NULL, iid, out);
    IClassFactory_Release(cf);
    return hr;
}

static void test_dmusic(void)
{
    /* R1 #5 (both x64 & i386): DirectMusicObj::GetMasterClock post-AddRef RO out + no ref leak */
    {
        void *dm = NULL;
        HRESULT hr = dm_create_via_dll("dmusic.dll", &MY_CLSID_DirectMusic, &MY_IID_IDirectMusic8, &dm);
        CHECK(SUCCEEDED(hr) && dm != NULL, "Create(DirectMusic8) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && dm) {
            void *page = alloc_out_page();
            EvilDmClock mclk = { g_dmc_vtbl, 1, NULL, NULL };
            void **dvtbl = *(void ***)dm;
            /* IDirectMusic8 slot 12: SetExternalMasterClock, slot 7: GetMasterClock */
            hr = ((HRESULT (WINAPI *)(void *, void *))dvtbl[12])(dm, &mclk);
            CHECK(SUCCEEDED(hr), "DirectMusic8::SetExternalMasterClock hr=0x%08lx", (unsigned long)hr);
            LONG rbefore = mclk.refs;
            arm_rw(page);
            mclk.ro_on_addref = page;
            hr = ((HRESULT (WINAPI *)(void *, GUID *, void **))dvtbl[7])(dm, NULL, (void **)page);
            mclk.ro_on_addref = NULL;
            CHECK(hr == E_POINTER, "DirectMusic8::GetMasterClock RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);
            CHECK(mclk.refs == rbefore, "DirectMusic8::GetMasterClock leaked clock ref: %ld vs %ld", (long)mclk.refs, (long)rbefore);
            ((ULONG (WINAPI *)(void *))dvtbl[2])(dm);
            CHECK(mclk.refs == 1, "DirectMusic8 final clock refs=%ld", (long)mclk.refs);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }

#ifndef _WIN64
    void *perf = NULL;
    HRESULT hr = dm_create_via_dll("dmime.dll", &MY_CLSID_DMPerf, &MY_IID_DMPerf8, &perf);
    CHECK(SUCCEEDED(hr) && perf != NULL, "Create(DMPerf8) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !perf) return;

    void *page = alloc_out_page();
    EvilDmClock clk = { g_dmc_vtbl, 1, NULL, NULL };
    EvilDm8 dm8 = { g_dm8_vtbl, 1, &clk };
    void **pvtbl = *(void ***)perf;

    /* Init with custom dm8 so perf->clock_ is our EvilDmClock */
    typedef HRESULT (WINAPI *pfn_PerfInit)(void *, void **, void *, HWND);
    void *dm_inout = &dm8;
    hr = ((pfn_PerfInit)pvtbl[3])(perf, &dm_inout, NULL, NULL);
    CHECK(SUCCEEDED(hr), "Perf::Init hr=0x%08lx", (unsigned long)hr);

    /* 3a: Performance::GetTime post-AppCall RO out */
    typedef HRESULT (WINAPI *pfn_GetTime)(void *, int64_t *, LONG *);
    arm_rw(page);
    clk.ro_page = page;
    hr = ((pfn_GetTime)pvtbl[15])(perf, (int64_t *)page, (LONG *)((char *)page + 16));
    clk.ro_page = NULL;
    CHECK(hr == E_POINTER, "Perf::GetTime on RO page expected E_POINTER got 0x%08lx", (unsigned long)hr);

    /* 3b: Performance::DownloadInstrument post-AppCall RO ppPort + no ref leak */
    EvilDmPort port = { g_dmp_vtbl, 1, NULL, NULL };
    typedef HRESULT (WINAPI *pfn_AssignPC)(void *, DWORD, void *, DWORD, DWORD);
    hr = ((pfn_AssignPC)pvtbl[27])(perf, 0, &port, 0, 0);
    CHECK(SUCCEEDED(hr), "Perf::AssignPChannel hr=0x%08lx", (unsigned long)hr);

    typedef HRESULT (WINAPI *pfn_DLInst)(void *, void *, DWORD, void **, void *, DWORD, void **, DWORD *, DWORD *);
    void *dummy_inst = &port;
    void *down_out = NULL;
    LONG port_refs_before = port.refs;
    arm_rw(page);
    port.ro_on_dl = page;
    hr = ((pfn_DLInst)pvtbl[29])(perf, dummy_inst, 0, &down_out, NULL, 0, (void **)page, NULL, NULL);
    port.ro_on_dl = NULL;
    CHECK(hr == E_POINTER, "Perf::DownloadInstrument on RO ppPort expected E_POINTER got 0x%08lx", (unsigned long)hr);
    CHECK(port.refs == port_refs_before, "Perf::DownloadInstrument leaked port ref: %ld vs %ld", (long)port.refs, (long)port_refs_before);

    /* 3c: Performance::PChannelInfo post-AddRef RO ppPort + no ref leak */
    typedef HRESULT (WINAPI *pfn_PChannelInfo)(void *, DWORD, void **, DWORD *, DWORD *);
    port_refs_before = port.refs;
    arm_rw(page);
    port.ro_on_addref = page;
    hr = ((pfn_PChannelInfo)pvtbl[28])(perf, 0, (void **)page, NULL, NULL);
    port.ro_on_addref = NULL;
    CHECK(hr == E_POINTER, "Perf::PChannelInfo on RO ppPort expected E_POINTER got 0x%08lx", (unsigned long)hr);
    CHECK(port.refs == port_refs_before, "Perf::PChannelInfo leaked port ref: %ld vs %ld", (long)port.refs, (long)port_refs_before);

    /* CloseDown & release perf */
    ((HRESULT (WINAPI *)(void *))pvtbl[38])(perf);
    ((ULONG (WINAPI *)(void *))pvtbl[2])(perf);

    /* 3d: Composer::AutoTransition post-PlaySegment RO ppTransSeg */
    void *comp = NULL;
    hr = dm_create_via_dll("dmcompos.dll", &MY_CLSID_DMComp, &MY_IID_DMComp, &comp);
    CHECK(SUCCEEDED(hr) && comp != NULL, "Create(DMComposer) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && comp) {
        EvilDmPerf eperf = { g_dmperf_vtbl, 1, page };
        void *trans_state = NULL;
        typedef HRESULT (WINAPI *pfn_AutoTrans)(void *, void *, void *, WORD, DWORD, void *, void **, void **, void **);
        void **cvtbl = *(void ***)comp;
        arm_rw(page);
        hr = ((pfn_AutoTrans)cvtbl[6])(comp, &eperf, NULL, 0, 0, NULL, (void **)page, NULL, &trans_state);
        CHECK(hr == E_POINTER, "Composer::AutoTransition on RO ppTransSeg expected E_POINTER got 0x%08lx", (unsigned long)hr);
        ((ULONG (WINAPI *)(void *))cvtbl[2])(comp);
    }

    VirtualFree(page, 0, MEM_RELEASE);
#endif
}

/* ================================================================== 4. d3drm.cpp */

typedef struct EvilD3drmObj {
    void **vtbl;
    LONG refs;
    void *ro_on_addref;
} EvilD3drmObj;

static HRESULT WINAPI d3d_qi(void *s, REFIID i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI d3d_add(void *s)
{
    EvilD3drmObj *x = (EvilD3drmObj *)s;
    if (x->ro_on_addref) arm_ro(x->ro_on_addref);
    return (ULONG)InterlockedIncrement(&x->refs);
}
static ULONG WINAPI d3d_rel(void *s) { return (ULONG)InterlockedDecrement(&((EvilD3drmObj *)s)->refs); }
static void *g_d3d_vtbl[3] = { d3d_qi, d3d_add, d3d_rel };

static void test_d3drm(void)
{
    HMODULE mod = LoadLibraryA("d3drm.dll");
    CHECK(mod != NULL, "LoadLibraryA(d3drm.dll) failed");
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_Direct3DRMCreate)(void **);
    pfn_Direct3DRMCreate create_rm = (pfn_Direct3DRMCreate)GetProcAddress(mod, "Direct3DRMCreate");
    CHECK(create_rm != NULL, "Direct3DRMCreate missing");
    if (!create_rm) return;

    void *rm = NULL;
    HRESULT hr = create_rm(&rm);
    CHECK(SUCCEEDED(hr) && rm != NULL, "Direct3DRMCreate hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !rm) return;

    void *page = alloc_out_page();
    EvilD3drmObj vis = { g_d3d_vtbl, 1, NULL };
    EvilD3drmObj lgt = { g_d3d_vtbl, 1, NULL };

    /* ID3DRM1 slot 19: CreateShadow */
    typedef HRESULT (WINAPI *pfn_CreateShadow)(void *, void *, void *, float, float, float, float, float, float, void **);
    void **rvtbl = *(void ***)rm;
    void *sh = NULL;
    hr = ((pfn_CreateShadow)rvtbl[19])(rm, &vis, &lgt, 0.f, 0.f, 0.f, 0.f, 1.f, 0.f, &sh);
    CHECK(SUCCEEDED(hr) && sh != NULL, "CreateShadow hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && sh) {
        void **svtbl = *(void ***)sh;
        typedef HRESULT (WINAPI *pfn_GetPtr)(void *, void **);

        /* ID3DRMShadow2 slot 12: GetVisual */
        LONG vrefs = vis.refs;
        arm_rw(page);
        vis.ro_on_addref = page;
        hr = ((pfn_GetPtr)svtbl[12])(sh, (void **)page);
        vis.ro_on_addref = NULL;
        CHECK(hr == E_POINTER, "D3DRMShadow::GetVisual on RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);
        CHECK(vis.refs == vrefs, "D3DRMShadow::GetVisual leaked ref: %ld vs %ld", (long)vis.refs, (long)vrefs);

        /* ID3DRMShadow2 slot 14: GetLight */
        LONG lrefs = lgt.refs;
        arm_rw(page);
        lgt.ro_on_addref = page;
        hr = ((pfn_GetPtr)svtbl[14])(sh, (void **)page);
        lgt.ro_on_addref = NULL;
        CHECK(hr == E_POINTER, "D3DRMShadow::GetLight on RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);
        CHECK(lgt.refs == lrefs, "D3DRMShadow::GetLight leaked ref: %ld vs %ld", (long)lgt.refs, (long)lrefs);

        ((ULONG (WINAPI *)(void *))svtbl[2])(sh);
    }
    CHECK(vis.refs == 1 && lgt.refs == 1, "D3DRMShadow final refs vis=%ld lgt=%ld", (long)vis.refs, (long)lgt.refs);

    VirtualFree(page, 0, MEM_RELEASE);
    ((ULONG (WINAPI *)(void *))rvtbl[2])(rm);
}

/* ================================================================== 5. mf_ext.cpp */

static const GUID MY_IID_IMF2DBuffer2 =
    { 0x33ae5ea6, 0x4316, 0x436f, { 0x8d, 0xdd, 0xd7, 0x3d, 0x22, 0xf8, 0x29, 0xec } };
static const GUID MY_IID_IMFMediaSource =
    { 0x279a808d, 0xaec7, 0x40c8, { 0x9c, 0x6b, 0xa6, 0xb4, 0x92, 0xc7, 0x8a, 0x66 } };

/* 5a: HandleByteStream::EndRead with custom IMFAsyncResult wrapping real IoResultObj */
typedef struct CaptureCb {
    void **vtbl;
    LONG refs;
    HANDLE ev;
    void *real_ar;
} CaptureCb;

static HRESULT WINAPI cap_qi(void *s, REFIID i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI cap_add(void *s) { return (ULONG)InterlockedIncrement(&((CaptureCb *)s)->refs); }
static ULONG WINAPI cap_rel(void *s) { return (ULONG)InterlockedDecrement(&((CaptureCb *)s)->refs); }
static HRESULT WINAPI cap_params(void *s, DWORD *f, DWORD *q) { (void)s; if (f) *f = 0; if (q) *q = 0; return S_OK; }
static HRESULT WINAPI cap_invoke(void *s, void *ar)
{
    CaptureCb *c = (CaptureCb *)s;
    if (ar) {
        ((ULONG (WINAPI *)(void *))(*(void ***)ar)[1])(ar);
        c->real_ar = ar;
    }
    SetEvent(c->ev);
    return S_OK;
}
static void *g_cap_vtbl[5] = { cap_qi, cap_add, cap_rel, cap_params, cap_invoke };

typedef struct EvilAsyncResult {
    void **vtbl;
    LONG refs;
    void *real_ar;
    void *ro_page;
} EvilAsyncResult;

static HRESULT WINAPI ear_qi(void *s, REFIID i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ear_add(void *s) { return (ULONG)InterlockedIncrement(&((EvilAsyncResult *)s)->refs); }
static ULONG WINAPI ear_rel(void *s) { return (ULONG)InterlockedDecrement(&((EvilAsyncResult *)s)->refs); }
static HRESULT WINAPI ear_get_state(void *s, IUnknown **st) { (void)s; if (st) *st = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ear_get_status(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI ear_set_status(void *s, HRESULT hr) { (void)s; (void)hr; return S_OK; }
static HRESULT WINAPI ear_get_object(void *s, IUnknown **obj)
{
    EvilAsyncResult *e = (EvilAsyncResult *)s;
    if (e->ro_page) arm_ro(e->ro_page);
    /* IMFAsyncResult slot 6: GetObject */
    return ((HRESULT (WINAPI *)(void *, IUnknown **))(*(void ***)e->real_ar)[6])(e->real_ar, obj);
}
static IUnknown *WINAPI ear_get_state_noaddref(void *s) { (void)s; return NULL; }
static void *g_ear_vtbl[8] = {
    ear_qi, ear_add, ear_rel,
    ear_get_state, ear_get_status, ear_set_status, ear_get_object, ear_get_state_noaddref
};

/* 5b: Evil 1D IMFMediaBuffer for TwoDOnOneDBuffer */
typedef struct Evil1DBuf {
    void **vtbl;
    LONG refs;
    BYTE data[256];
    LONG lock_bal;
    void *ro_on_lock;
    void *ro_on_addref;
} Evil1DBuf;

static HRESULT WINAPI e1d_qi(void *s, REFIID i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI e1d_add(void *s)
{
    Evil1DBuf *b = (Evil1DBuf *)s;
    if (b->ro_on_addref) arm_ro(b->ro_on_addref);
    return (ULONG)InterlockedIncrement(&b->refs);
}
static ULONG WINAPI e1d_rel(void *s) { return (ULONG)InterlockedDecrement(&((Evil1DBuf *)s)->refs); }
static HRESULT WINAPI e1d_lock(void *s, BYTE **ptr, DWORD *maxl, DWORD *curl)
{
    Evil1DBuf *b = (Evil1DBuf *)s;
    InterlockedIncrement(&b->lock_bal);
    if (b->ro_on_lock) arm_ro(b->ro_on_lock);
    if (ptr) *ptr = b->data;
    if (maxl) *maxl = sizeof(b->data);
    if (curl) *curl = sizeof(b->data);
    return S_OK;
}
static HRESULT WINAPI e1d_unlock(void *s)
{
    InterlockedDecrement(&((Evil1DBuf *)s)->lock_bal);
    return S_OK;
}
static HRESULT WINAPI e1d_getcur(void *s, DWORD *l) { (void)s; if (l) *l = 256; return S_OK; }
static HRESULT WINAPI e1d_setcur(void *s, DWORD l) { (void)s; (void)l; return S_OK; }
static HRESULT WINAPI e1d_getmax(void *s, DWORD *l) { (void)s; if (l) *l = 256; return S_OK; }
static void *g_e1d_vtbl[8] = {
    e1d_qi, e1d_add, e1d_rel, e1d_lock, e1d_unlock, e1d_getcur, e1d_setcur, e1d_getmax
};

/* 5c: Evil IMFAttributes for MFCreateDeviceSourceActivate */
typedef struct EvilAttrs {
    void **vtbl;
    LONG refs;
    void *ro_page;
} EvilAttrs;

static HRESULT WINAPI ea_qi(void *s, REFIID i, void **o)
{
    EvilAttrs *a = (EvilAttrs *)s;
    (void)i;
    if (o) *o = NULL;
    if (a->ro_page) arm_ro(a->ro_page);
    return E_NOINTERFACE;
}
static ULONG WINAPI ea_add(void *s) { return (ULONG)InterlockedIncrement(&((EvilAttrs *)s)->refs); }
static ULONG WINAPI ea_rel(void *s) { return (ULONG)InterlockedDecrement(&((EvilAttrs *)s)->refs); }
static HRESULT WINAPI ea_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ea_get_count(void *s, UINT32 *cnt)
{
    EvilAttrs *a = (EvilAttrs *)s;
    if (a->ro_page) arm_ro(a->ro_page);
    if (cnt) *cnt = 0;
    return S_OK;
}
static HRESULT WINAPI ea_copy_all(void *s, void *dst)
{
    EvilAttrs *a = (EvilAttrs *)s;
    (void)dst;
    if (a->ro_page) arm_ro(a->ro_page);
    return S_OK;
}
static HRESULT WINAPI ea_ev_type(void *s, DWORD *t) { (void)s; if (t) *t = 1; return S_OK; }
static HRESULT WINAPI ea_ev_ext(void *s, GUID *g) { (void)s; if (g) memset(g, 0, sizeof(*g)); return S_OK; }
static HRESULT WINAPI ea_ev_stat(void *s, HRESULT *h) { (void)s; if (h) *h = S_OK; return S_OK; }
static HRESULT WINAPI ea_ev_val(void *s, void *pv) { (void)s; if (pv) memset(pv, 0, 24); return S_OK; }
static void *g_ea_vtbl[37];

/* 5d: Minimal custom IMFMediaSource + IMFCollection for AggregateSource */
typedef struct EvilMfSrc {
    void **vtbl;
    LONG refs;
    void *pd;
    void *ro_on_caps;
    void *ro_on_pd;
} EvilMfSrc;

static HRESULT WINAPI ems_qi(void *s, REFIID i, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &MY_IID_IMFMediaSource)) {
        InterlockedIncrement(&((EvilMfSrc *)s)->refs);
        *o = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ems_add(void *s) { return (ULONG)InterlockedIncrement(&((EvilMfSrc *)s)->refs); }
static ULONG WINAPI ems_rel(void *s) { return (ULONG)InterlockedDecrement(&((EvilMfSrc *)s)->refs); }
static HRESULT WINAPI ems_get_ev(void *s, DWORD f, void **e) { (void)s; (void)f; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ems_beg_ev(void *s, void *cb, void *st) { (void)s; (void)cb; (void)st; return S_OK; }
static HRESULT WINAPI ems_end_ev(void *s, void *r, void **e) { (void)s; (void)r; if (e) *e = NULL; return E_FAIL; }
static HRESULT WINAPI ems_q_ev(void *s, DWORD t, REFGUID g, HRESULT hr, void *v) { (void)s; (void)t; (void)g; (void)hr; (void)v; return S_OK; }
static HRESULT WINAPI ems_get_caps(void *s, DWORD *caps)
{
    EvilMfSrc *m = (EvilMfSrc *)s;
    if (m->ro_on_caps) arm_ro(m->ro_on_caps);
    if (caps) *caps = 0x2u;
    return S_OK;
}
static HRESULT WINAPI ems_create_pd(void *s, void **out)
{
    EvilMfSrc *m = (EvilMfSrc *)s;
    if (m->ro_on_pd) arm_ro(m->ro_on_pd);
    if (!out || !m->pd) return E_FAIL;
    ((ULONG (WINAPI *)(void *))(*(void ***)m->pd)[1])(m->pd);
    *out = m->pd;
    return S_OK;
}
static HRESULT WINAPI ems_start(void *s, void *pd, const GUID *f, void *pos) { (void)s; (void)pd; (void)f; (void)pos; return S_OK; }
static HRESULT WINAPI ems_stop(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI ems_pause(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI ems_shutdown(void *s) { (void)s; return S_OK; }
static void *g_ems_vtbl[13] = {
    ems_qi, ems_add, ems_rel,
    ems_get_ev, ems_beg_ev, ems_end_ev, ems_q_ev,
    ems_get_caps, ems_create_pd, ems_start, ems_stop, ems_pause, ems_shutdown
};

static void test_mf_ext(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    HMODULE mf = LoadLibraryA("mf.dll");
    CHECK(mfplat && mf, "LoadLibrary mfplat/mf failed");
    if (!mfplat || !mf) return;

    typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
    pfn_MFStartup mf_start = (pfn_MFStartup)GetProcAddress(mfplat, "MFStartup");
    pfn_MFShutdown mf_shut = (pfn_MFShutdown)GetProcAddress(mfplat, "MFShutdown");
    if (mf_start) mf_start(0x00020070u, 0);

    void *page = alloc_out_page();

    /* 5a: HandleByteStream::EndRead post-AppCall RO *got */
    {
        typedef HRESULT (WINAPI *pfn_CreateFileFromHandle)(DWORD, DWORD, DWORD, HANDLE, void *, void **);
        pfn_CreateFileFromHandle create_fh = (pfn_CreateFileFromHandle)GetProcAddress(mfplat, "MFCreateFileFromHandle");
        CHECK(create_fh != NULL, "MFCreateFileFromHandle missing");
        if (create_fh) {
            char tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
            GetTempPathA(MAX_PATH, tmp_dir);
            GetTempFileNameA(tmp_dir, "mfx", 0, tmp_file);
            HANDLE hf = CreateFileA(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA temp failed");
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD bw = 0;
                WriteFile(hf, "hello_mf_ext_123", 16, &bw, NULL);
                SetFilePointer(hf, 0, NULL, FILE_BEGIN);
                void *bs = NULL;
                HRESULT hr = create_fh(3 /* READWRITE */, 0, 0, hf, NULL, &bs);
                CHECK(SUCCEEDED(hr) && bs != NULL, "MFCreateFileFromHandle hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && bs) {
                    void **bvtbl = *(void ***)bs;
                    CaptureCb cb = { g_cap_vtbl, 1, CreateEventA(NULL, TRUE, FALSE, NULL), NULL };
                    BYTE rbuf[16] = {0};
                    /* IMFByteStream slot 10: BeginRead, slot 11: EndRead */
                    typedef HRESULT (WINAPI *pfn_BeginRead)(void *, BYTE *, ULONG, void *, void *);
                    typedef HRESULT (WINAPI *pfn_EndRead)(void *, void *, ULONG *);
                    hr = ((pfn_BeginRead)bvtbl[10])(bs, rbuf, 16, &cb, NULL);
                    CHECK(SUCCEEDED(hr), "HandleByteStream::BeginRead hr=0x%08lx", (unsigned long)hr);
                    if (SUCCEEDED(hr)) {
                        WaitForSingleObject(cb.ev, 3000);
                        CHECK(cb.real_ar != NULL, "BeginRead did not invoke callback");
                        if (cb.real_ar) {
                            EvilAsyncResult ear = { g_ear_vtbl, 1, cb.real_ar, page };
                            arm_rw(page);
                            hr = ((pfn_EndRead)bvtbl[11])(bs, &ear, (ULONG *)page);
                            CHECK(hr == E_POINTER, "HandleByteStream::EndRead on RO *got expected E_POINTER got 0x%08lx", (unsigned long)hr);
                            ((ULONG (WINAPI *)(void *))(*(void ***)cb.real_ar)[2])(cb.real_ar);
                        }
                    }
                    CloseHandle(cb.ev);
                    ((ULONG (WINAPI *)(void *))bvtbl[2])(bs);
                }
                CloseHandle(hf);
                DeleteFileA(tmp_file);
            }
        }
    }

    /* 5b: TwoDOnOneDBuffer Lock/Lock2D/Lock2DSize/ContiguousCopyTo/From + MFCreate2DMediaBufferOn1DMediaBuffer */
    {
        typedef HRESULT (WINAPI *pfn_Create2DOn1D)(void *, DWORD, DWORD, DWORD, DWORD, BOOL, void **);
        pfn_Create2DOn1D create_2d = (pfn_Create2DOn1D)GetProcAddress(mfplat, "MFCreate2DMediaBufferOn1DMediaBuffer");
        CHECK(create_2d != NULL, "MFCreate2DMediaBufferOn1DMediaBuffer missing");
        if (create_2d) {
            Evil1DBuf b1d;
            memset(&b1d, 0, sizeof(b1d));
            b1d.vtbl = g_e1d_vtbl;
            b1d.refs = 1;
            memset(b1d.data, 0x5A, sizeof(b1d.data));

            /* Factory post-AddRef RO out */
            arm_rw(page);
            b1d.ro_on_addref = page;
            HRESULT hr = create_2d(&b1d, 0, 4, 4, 21 /* D3DFMT_A8R8G8B8 */, FALSE, (void **)page);
            b1d.ro_on_addref = NULL;
            CHECK(hr == E_POINTER, "MFCreate2DMediaBufferOn1DMediaBuffer RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);
            CHECK(b1d.refs == 1, "MFCreate2DMediaBufferOn1DMediaBuffer leaked ref: %ld", (long)b1d.refs);

            /* Normal create -> test Lock, Lock2D, Lock2DSize, ContiguousCopyTo */
            void *b2d = NULL;
            hr = create_2d(&b1d, 0, 4, 4, 21 /* D3DFMT_A8R8G8B8 = 64 bytes */, FALSE, &b2d);
            CHECK(SUCCEEDED(hr) && b2d != NULL, "Create2DOn1D hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && b2d) {
                void **v1 = *(void ***)b2d;
                typedef HRESULT (WINAPI *pfn_Lock)(void *, BYTE **, DWORD *, DWORD *);
                arm_rw(page);
                b1d.ro_on_lock = page;
                hr = ((pfn_Lock)v1[3])(b2d, (BYTE **)page, (DWORD *)((char *)page + 16), (DWORD *)((char *)page + 24));
                b1d.ro_on_lock = NULL;
                CHECK(hr == E_POINTER, "TwoDOnOneDBuffer::Lock RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);
                CHECK(b1d.lock_bal == 0, "TwoDOnOneDBuffer::Lock left inner buffer locked: %ld", (long)b1d.lock_bal);

                void *i2d = NULL;
                hr = ((HRESULT (WINAPI *)(void *, REFIID, void **))v1[0])(b2d, &MY_IID_IMF2DBuffer2, &i2d);
                CHECK(SUCCEEDED(hr) && i2d != NULL, "QI IMF2DBuffer2 hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && i2d) {
                    void **v2 = *(void ***)i2d;
                    typedef HRESULT (WINAPI *pfn_Lock2D)(void *, BYTE **, LONG *);
                    typedef HRESULT (WINAPI *pfn_CopyTo)(void *, BYTE *, DWORD);
                    typedef HRESULT (WINAPI *pfn_Lock2DSize)(void *, DWORD, BYTE **, LONG *, BYTE **, DWORD *);

                    arm_rw(page);
                    b1d.ro_on_lock = page;
                    hr = ((pfn_Lock2D)v2[3])(i2d, (BYTE **)page, (LONG *)((char *)page + 16));
                    b1d.ro_on_lock = NULL;
                    CHECK(hr == E_POINTER, "TwoD::Lock2D RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);
                    CHECK(b1d.lock_bal == 0, "TwoD::Lock2D left inner locked: %ld", (long)b1d.lock_bal);

                    arm_rw(page);
                    b1d.ro_on_lock = page;
                    hr = ((pfn_CopyTo)v2[8])(i2d, (BYTE *)page, 64);
                    b1d.ro_on_lock = NULL;
                    CHECK(hr == E_POINTER, "TwoD::ContiguousCopyTo RO dst expected E_POINTER got 0x%08lx", (unsigned long)hr);
                    CHECK(b1d.lock_bal == 0, "TwoD::ContiguousCopyTo left inner locked: %ld", (long)b1d.lock_bal);

                    arm_rw(page);
                    b1d.ro_on_lock = page;
                    hr = ((pfn_Lock2DSize)v2[10])(i2d, 1, (BYTE **)page, (LONG *)((char *)page + 16),
                                                  (BYTE **)((char *)page + 24), (DWORD *)((char *)page + 32));
                    b1d.ro_on_lock = NULL;
                    CHECK(hr == E_POINTER, "TwoD::Lock2DSize RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);
                    CHECK(b1d.lock_bal == 0, "TwoD::Lock2DSize left inner locked: %ld", (long)b1d.lock_bal);

                    /* R1 #2: Split-page partial-write rollback (scanline0 on RW page, start on RO page) */
                    void *page_rw = alloc_out_page();
                    *(BYTE **)page_rw = (BYTE *)(uintptr_t)0x1234;
                    LONG pitch_rw = 0;
                    DWORD len_rw = 0;
                    arm_rw(page);
                    b1d.ro_on_lock = page;
                    hr = ((pfn_Lock2DSize)v2[10])(i2d, 1, (BYTE **)page_rw, &pitch_rw, (BYTE **)page, &len_rw);
                    b1d.ro_on_lock = NULL;
                    CHECK(hr == E_POINTER, "TwoD::Lock2DSize split-page expected E_POINTER got 0x%08lx", (unsigned long)hr);
                    CHECK(b1d.lock_bal == 0, "TwoD::Lock2DSize split-page left inner locked: %ld", (long)b1d.lock_bal);
                    CHECK(*(BYTE **)page_rw == NULL, "TwoD::Lock2DSize split-page left dangling scanline0=%p", *(BYTE **)page_rw);

                    /* Split-page rollback on TwoDOnOneDBuffer::Lock (data on RW page, cur on RO page) */
                    *(BYTE **)page_rw = NULL;
                    arm_rw(page);
                    b1d.ro_on_lock = page;
                    hr = ((pfn_Lock)v1[3])(b2d, (BYTE **)page_rw, NULL, (DWORD *)page);
                    b1d.ro_on_lock = NULL;
                    CHECK(hr == E_POINTER, "TwoDOnOneDBuffer::Lock split-page expected E_POINTER got 0x%08lx", (unsigned long)hr);
                    CHECK(b1d.lock_bal == 0, "TwoDOnOneDBuffer::Lock split-page left inner locked: %ld", (long)b1d.lock_bal);
                    CHECK(*(BYTE **)page_rw == NULL, "TwoDOnOneDBuffer::Lock split-page left dangling data=%p", *(BYTE **)page_rw);
                    VirtualFree(page_rw, 0, MEM_RELEASE);

                    ((ULONG (WINAPI *)(void *))v2[2])(i2d);
                }
                ((ULONG (WINAPI *)(void *))v1[2])(b2d);
            }
            CHECK(b1d.refs == 1, "Evil1DBuf final refs=%ld", (long)b1d.refs);
        }
    }

    /* 5c: MFCreateDeviceSourceActivate + R1 #4 (MFSerializeEvent, MFCreateMediaTypeFromProperties, MFCreatePropertiesFromMediaType) */
    {
        for (int i = 0; i < 37; i++) g_ea_vtbl[i] = ea_stub;
        g_ea_vtbl[0] = ea_qi; g_ea_vtbl[1] = ea_add; g_ea_vtbl[2] = ea_rel;
        g_ea_vtbl[30] = ea_get_count; g_ea_vtbl[32] = ea_copy_all;
        g_ea_vtbl[33] = ea_ev_type; g_ea_vtbl[34] = ea_ev_ext; g_ea_vtbl[35] = ea_ev_stat; g_ea_vtbl[36] = ea_ev_val;
        typedef HRESULT (WINAPI *pfn_CreateDevAct)(void *, void **);
        pfn_CreateDevAct create_da = (pfn_CreateDevAct)GetProcAddress(mf, "MFCreateDeviceSourceActivate");
        CHECK(create_da != NULL, "MFCreateDeviceSourceActivate missing");
        if (create_da) {
            EvilAttrs ea = { g_ea_vtbl, 1, page };
            arm_rw(page);
            HRESULT hr = create_da(&ea, (void **)page);
            CHECK(hr == E_POINTER, "MFCreateDeviceSourceActivate RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);
        }

        typedef HRESULT (WINAPI *pfn_SerEv)(void *, DWORD *, BYTE **);
        typedef HRESULT (WINAPI *pfn_MTFromProps)(void *, void **);
        typedef HRESULT (WINAPI *pfn_PropsFromMT)(void *, REFIID, void **);
        pfn_SerEv ser_ev = (pfn_SerEv)GetProcAddress(mfplat, "MFSerializeEvent");
        pfn_MTFromProps mt_from_p = (pfn_MTFromProps)GetProcAddress(mfplat, "MFCreateMediaTypeFromProperties");
        pfn_PropsFromMT p_from_mt = (pfn_PropsFromMT)GetProcAddress(mfplat, "MFCreatePropertiesFromMediaType");
        if (ser_ev) {
            EvilAttrs ea = { g_ea_vtbl, 1, page };
            DWORD cb_rw = 999;
            arm_rw(page);
            HRESULT hr = ser_ev(&ea, &cb_rw, (BYTE **)page);
            CHECK(hr == E_POINTER, "MFSerializeEvent RO data expected E_POINTER got 0x%08lx", (unsigned long)hr);
            CHECK(cb_rw == 0, "MFSerializeEvent did not roll back *cb on RO data: %lu", (unsigned long)cb_rw);
        }
        if (mt_from_p) {
            EvilAttrs ea = { g_ea_vtbl, 1, page };
            arm_rw(page);
            HRESULT hr = mt_from_p(&ea, (void **)page);
            CHECK(hr == E_POINTER, "MFCreateMediaTypeFromProperties RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);
        }
        if (p_from_mt) {
            EvilAttrs ea = { g_ea_vtbl, 1, page };
            arm_rw(page);
            memcpy(page, &IID_IUnknown, sizeof(GUID));
            HRESULT hr = p_from_mt(&ea, (REFIID)page, (void **)((char *)page + 32));
            CHECK(hr == E_POINTER, "MFCreatePropertiesFromMediaType RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);
        }
    }

    /* 5d: AggregateSource::GetCharacteristics + MFCreateAggregateSource RO out + Shutdown */
    {
        typedef HRESULT (WINAPI *pfn_CreateMT)(void **);
        typedef HRESULT (WINAPI *pfn_CreateSD)(DWORD, DWORD, void **, void **);
        typedef HRESULT (WINAPI *pfn_CreatePD)(DWORD, void **, void **);
        typedef HRESULT (WINAPI *pfn_CreateColl)(void **);
        typedef HRESULT (WINAPI *pfn_CreateAgg)(void *, void **);
        pfn_CreateMT create_mt = (pfn_CreateMT)GetProcAddress(mfplat, "MFCreateMediaType");
        pfn_CreateSD create_sd = (pfn_CreateSD)GetProcAddress(mfplat, "MFCreateStreamDescriptor");
        pfn_CreatePD create_pd = (pfn_CreatePD)GetProcAddress(mfplat, "MFCreatePresentationDescriptor");
        pfn_CreateColl create_coll = (pfn_CreateColl)GetProcAddress(mfplat, "MFCreateCollection");
        pfn_CreateAgg create_agg = (pfn_CreateAgg)GetProcAddress(mf, "MFCreateAggregateSource");
        CHECK(create_mt && create_sd && create_pd && create_coll && create_agg, "MF aggregate helpers missing");
        if (create_mt && create_sd && create_pd && create_coll && create_agg) {
            void *mt = NULL, *sd = NULL, *pd = NULL, *coll = NULL;
            HRESULT hr = create_mt(&mt);
            if (SUCCEEDED(hr) && mt) hr = create_sd(0, 1, &mt, &sd);
            if (SUCCEEDED(hr) && sd) hr = create_pd(1, &sd, &pd);
            CHECK(SUCCEEDED(hr) && pd != NULL, "MFCreatePresentationDescriptor(1) hr=0x%08lx", (unsigned long)hr);
            hr = create_coll(&coll);
            CHECK(SUCCEEDED(hr) && coll != NULL, "MFCreateCollection hr=0x%08lx", (unsigned long)hr);
            if (pd && coll) {
                EvilMfSrc src = { g_ems_vtbl, 1, pd, NULL, NULL };
                /* IMFCollection slot 5: AddElement */
                ((HRESULT (WINAPI *)(void *, void *))(*(void ***)coll)[5])(coll, &src);

                /* MFCreateAggregateSource RO out */
                arm_rw(page);
                src.ro_on_pd = page;
                hr = create_agg(coll, (void **)page);
                src.ro_on_pd = NULL;
                CHECK(hr == E_POINTER, "MFCreateAggregateSource RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);

                void *agg = NULL;
                hr = create_agg(coll, &agg);
                CHECK(SUCCEEDED(hr) && agg != NULL, "MFCreateAggregateSource hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && agg) {
                    void **avtbl = *(void ***)agg;
                    /* IMFMediaSource slot 7: GetCharacteristics, slot 12: Shutdown */
                    arm_rw(page);
                    src.ro_on_caps = page;
                    hr = ((HRESULT (WINAPI *)(void *, DWORD *))avtbl[7])(agg, (DWORD *)page);
                    src.ro_on_caps = NULL;
                    CHECK(hr == E_POINTER, "AggregateSource::GetCharacteristics RO caps expected E_POINTER got 0x%08lx", (unsigned long)hr);

                    hr = ((HRESULT (WINAPI *)(void *))avtbl[12])(agg);
                    CHECK(SUCCEEDED(hr), "AggregateSource::Shutdown hr=0x%08lx", (unsigned long)hr);
                    ((ULONG (WINAPI *)(void *))avtbl[2])(agg);
                }
                ((ULONG (WINAPI *)(void *))(*(void ***)coll)[2])(coll);
                ((ULONG (WINAPI *)(void *))(*(void ***)pd)[2])(pd);
            }
            if (sd) ((ULONG (WINAPI *)(void *))(*(void ***)sd)[2])(sd);
            if (mt) ((ULONG (WINAPI *)(void *))(*(void ***)mt)[2])(mt);
        }
    }

    VirtualFree(page, 0, MEM_RELEASE);
    if (mf_shut) mf_shut();
}

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    int only = (argc > 1) ? atoi(argv[1]) : 0;
    if (only == 0 || only == 1) test_dwrite();
    if (only == 0 || only == 2) test_xps();
    if (only == 0 || only == 3) test_dmusic();
    if (only == 0 || only == 4) test_d3drm();
    if (only == 0 || only == 5) test_mf_ext();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H15_CLN_G_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H15_CLN_G_1440 OK\n");
    return 0;
}
