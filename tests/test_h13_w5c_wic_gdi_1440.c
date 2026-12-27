/* Hunt-13 Wave 5C regression test:
 *  - H13U-12: wic_stream_bytes fallible TryBuf + size cap (src/wic.cpp);
 *             FrameEncode::WriteSource GetPixelFormat HRESULT check, rc probe,
 *             fallible converter/palette creation, and UnwindUndo across
 *             Converter::Initialize / wic_read_source (src/wic_codecs.cpp, src/wic.cpp)
 *  - H13U-13: tt_GetDIBits & tt_SetDIBits fallible gdi_buf<T> + avoid 512 MiB
 *             line allocation when lines == 0 or same-format / narrow bitmap (src/gdi.cpp)
 */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>
#include <windows.h>
#include <wincodec.h>
#include <initguid.h>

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

/* ===================================================================== H13U-12a: IStream mocks */
typedef struct HugeStream {
    IStream iface;
    LONG refs;
    uint64_t total_read;
    uint64_t limit;
    int claim_size;       /* 0: Seek/Stat fail; 1: normal; 2: Stat claims 3 GiB */
    const BYTE *buf;
    ULONG buf_len;
    ULONG pos;
} HugeStream;

static HRESULT STDMETHODCALLTYPE hs_qi(IStream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        IStream_AddRef(s);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE hs_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((HugeStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE hs_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((HugeStream *)s)->refs); }

static HRESULT STDMETHODCALLTYPE hs_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    HugeStream *h = (HugeStream *)s;
    if (pcbRead) *pcbRead = 0;
    if (!pv) return E_POINTER;
    if (h->buf) {
        ULONG rem = h->pos < h->buf_len ? h->buf_len - h->pos : 0;
        ULONG n = cb < rem ? cb : rem;
        if (n) memcpy(pv, h->buf + h->pos, n);
        h->pos += n;
        h->total_read += n;
        if (pcbRead) *pcbRead = n;
        return n == cb ? S_OK : S_FALSE;
    }
    if (h->total_read >= h->limit) {
        if (pcbRead) *pcbRead = 0;
        return S_FALSE;
    }
    ULONG n = cb;
    if (h->limit - h->total_read < n) n = (ULONG)(h->limit - h->total_read);
    memset(pv, 0, n);
    if (h->total_read == 0 && n >= 8) {
        static const BYTE png_sig[8] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a };
        memcpy(pv, png_sig, 8);
    }
    h->total_read += n;
    if (pcbRead) *pcbRead = n;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE hs_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)s; (void)pv; (void)cb; if (pcbWritten) *pcbWritten = 0; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE hs_seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    HugeStream *h = (HugeStream *)s;
    if (h->claim_size == 0) return E_NOTIMPL;
    if (h->claim_size == 2) {
        if (origin == STREAM_SEEK_SET && move.QuadPart == 0) {
            h->pos = 0;
            if (newpos) newpos->QuadPart = 0;
            return S_OK;
        }
        return E_NOTIMPL;
    }
    int64_t base = origin == STREAM_SEEK_SET ? 0 : origin == STREAM_SEEK_CUR ? (int64_t)h->pos : (int64_t)h->buf_len;
    int64_t np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    if ((uint64_t)np > h->buf_len) np = h->buf_len;
    h->pos = (ULONG)np;
    if (newpos) newpos->QuadPart = h->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE hs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hs_copyto(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hs_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE hs_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hs_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hs_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hs_stat(IStream *s, STATSTG *st, DWORD f)
{
    HugeStream *h = (HugeStream *)s;
    (void)f;
    if (h->claim_size == 0) return E_NOTIMPL;
    if (!st) return E_POINTER;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = (h->claim_size == 2) ? (3ULL << 30) : h->buf_len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE hs_clone(IStream *s, IStream **o) { (void)s; (void)o; return E_NOTIMPL; }

static IStreamVtbl g_hs_vtbl = {
    hs_qi, hs_ar, hs_rel, hs_read, hs_write, hs_seek, hs_setsize, hs_copyto,
    hs_commit, hs_revert, hs_lock, hs_unlock, hs_stat, hs_clone
};

/* Minimal valid 1x1 32bpp BMP (58 bytes), single pixel BGRA = (0x11, 0x22, 0x33, 0xFF) */
static const BYTE g_bmp_1x1[58] = {
    'B','M', 58,0,0,0, 0,0, 0,0, 54,0,0,0,
    40,0,0,0, 1,0,0,0, 1,0,0,0, 1,0, 32,0, 0,0,0,0, 4,0,0,0,
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0x11, 0x22, 0x33, 0xFF
};

/* ===================================================================== H13U-12b/c: IWICBitmapSource mock */
typedef struct MockBitmapSrc {
    IWICBitmapSource iface;
    LONG refs;
    GUID fmt;
    int fail_get_fmt;
    int av_in_copy_pixels;
    int av_in_copy_palette;
} MockBitmapSrc;

static HRESULT STDMETHODCALLTYPE mbs_qi(IWICBitmapSource *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICBitmapSource)) {
        IWICBitmapSource_AddRef(s);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mbs_ar(IWICBitmapSource *s) { return (ULONG)InterlockedIncrement(&((MockBitmapSrc *)s)->refs); }
static ULONG STDMETHODCALLTYPE mbs_rel(IWICBitmapSource *s) { return (ULONG)InterlockedDecrement(&((MockBitmapSrc *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mbs_size(IWICBitmapSource *s, UINT *w, UINT *h)
{
    (void)s;
    *w = 2; *h = 2;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_fmt(IWICBitmapSource *s, WICPixelFormatGUID *g)
{
    MockBitmapSrc *m = (MockBitmapSrc *)s;
    if (m->fail_get_fmt) return E_ACCESSDENIED; /* intentionally leave *g untouched */
    *g = m->fmt;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_res(IWICBitmapSource *s, double *x, double *y)
{
    (void)s; *x = 96.0; *y = 96.0; return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_pal(IWICBitmapSource *s, IWICPalette *p)
{
    MockBitmapSrc *m = (MockBitmapSrc *)s;
    if (m->av_in_copy_palette) trigger_guest_av();
    static const WICColor cols[2] = { 0xFF000000u, 0xFFFFFFFFu };
    return IWICPalette_InitializeCustom(p, (WICColor *)cols, 2);
}
static HRESULT STDMETHODCALLTYPE mbs_pixels(IWICBitmapSource *s, const WICRect *rc, UINT stride, UINT size, BYTE *buf)
{
    MockBitmapSrc *m = (MockBitmapSrc *)s;
    (void)rc;
    if (m->av_in_copy_pixels) trigger_guest_av();
    if (size >= stride * 2) {
        memset(buf, 0x5A, stride * 2);
        return S_OK;
    }
    return WINCODEC_ERR_INSUFFICIENTBUFFER;
}

static IWICBitmapSourceVtbl g_mbs_vtbl = {
    mbs_qi, mbs_ar, mbs_rel, mbs_size, mbs_fmt, mbs_res, mbs_pal, mbs_pixels
};

static HRESULT make_png_frame(IWICImagingFactory *fac, const GUID *pf, IWICBitmapEncoder **out_enc,
                              IWICBitmapFrameEncode **out_frame, IStream **out_stm)
{
    IStream *stm = NULL;
    IWICBitmapEncoder *enc = NULL;
    IWICBitmapFrameEncode *frame = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    if (FAILED(hr)) return hr;
    hr = IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &enc);
    if (SUCCEEDED(hr)) hr = IWICBitmapEncoder_Initialize(enc, stm, WICBitmapEncoderNoCache);
    if (SUCCEEDED(hr)) hr = IWICBitmapEncoder_CreateNewFrame(enc, &frame, NULL);
    if (SUCCEEDED(hr)) hr = IWICBitmapFrameEncode_Initialize(frame, NULL);
    if (SUCCEEDED(hr) && pf) {
        GUID g = *pf;
        hr = IWICBitmapFrameEncode_SetPixelFormat(frame, &g);
    }
    if (FAILED(hr)) {
        if (frame) IWICBitmapFrameEncode_Release(frame);
        if (enc) IWICBitmapEncoder_Release(enc);
        if (stm) IStream_Release(stm);
        return hr;
    }
    *out_enc = enc;
    *out_frame = frame;
    *out_stm = stm;
    return S_OK;
}

static void test_wic_h13u12(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICImagingFactory, (void **)&fac);
    CHECKHR(hr, S_OK);
    if (!fac) return;

    /* 12a: no artificial stream cap (587e2dec0); invalid all-zero stream returns WINCODEC_ERR_UNKNOWNIMAGEFORMAT */
    const uint64_t invalid_len = 4ULL << 20;
    HugeStream huge = { { &g_hs_vtbl }, 1, 0, invalid_len, 0, NULL, 0, 0 };
    IWICBitmapDecoder *dec = NULL;
    CHECKHR(IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatPng, NULL, &dec), S_OK);
    if (dec) {
        hr = IWICBitmapDecoder_Initialize(dec, &huge.iface, WICDecodeMetadataCacheOnLoad);
        CHECKHR(hr, (HRESULT)0x88982f07 /* WINCODEC_ERR_UNKNOWNIMAGEFORMAT */);
        CHECK(huge.total_read == invalid_len);
        IWICBitmapFrameDecode *bad_f = NULL;
        CHECK(FAILED(IWICBitmapDecoder_GetFrame(dec, 0, &bad_f)) && !bad_f);
        IWICBitmapDecoder_Release(dec);
    }
    CHECK(huge.refs == 1);

    /* 12a sanity: normal small BMP via Seek/Stat, unknown-size (Seek/Stat fail), and bogus 3 GiB Stat */
    for (int mode = 0; mode < 3; mode++) {
        HugeStream s = { { &g_hs_vtbl }, 1, 0, 0, mode, g_bmp_1x1, sizeof(g_bmp_1x1), 0 };
        IWICBitmapDecoder *bdec = NULL;
        CHECKHR(IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatBmp, NULL, &bdec), S_OK);
        if (bdec) {
            CHECKHR(IWICBitmapDecoder_Initialize(bdec, &s.iface, WICDecodeMetadataCacheOnLoad), S_OK);
            IWICBitmapFrameDecode *bf = NULL;
            CHECKHR(IWICBitmapDecoder_GetFrame(bdec, 0, &bf), S_OK);
            if (bf) {
                BYTE px[4] = { 0 };
                CHECKHR(IWICBitmapFrameDecode_CopyPixels(bf, NULL, 4, 4, px), S_OK);
                CHECK(px[0] == 0x11 && px[1] == 0x22 && px[2] == 0x33 && px[3] == 0xFF);
                IWICBitmapFrameDecode_Release(bf);
            }
            IWICBitmapDecoder_Release(bdec);
        }
        CHECK(s.refs == 1);
    }

    /* 12b: FrameEncode::WriteSource must check GetPixelFormat HRESULT (not read stack garbage) */
    {
        IWICBitmapEncoder *enc = NULL;
        IWICBitmapFrameEncode *frame = NULL;
        IStream *stm = NULL;
        CHECKHR(make_png_frame(fac, &GUID_WICPixelFormat32bppBGRA, &enc, &frame, &stm), S_OK);
        if (frame) {
            MockBitmapSrc bad_fmt = { { &g_mbs_vtbl }, 1, GUID_WICPixelFormat32bppBGRA, 1, 0, 0 };
            CHECKHR(IWICBitmapFrameEncode_WriteSource(frame, &bad_fmt.iface, NULL), E_ACCESSDENIED);
            CHECK(bad_fmt.refs == 1);

            IWICBitmapFrameEncode_Release(frame);
            IWICBitmapEncoder_Release(enc);
            IStream_Release(stm);
        }
    }

    /* 12c-1: SEH unwind in CopyPixels during format-converting WriteSource must release converter + source */
    {
        IWICBitmapEncoder *enc = NULL;
        IWICBitmapFrameEncode *frame = NULL;
        IStream *stm = NULL;
        CHECKHR(make_png_frame(fac, &GUID_WICPixelFormat24bppBGR, &enc, &frame, &stm), S_OK);
        if (frame) {
            MockBitmapSrc av_px = { { &g_mbs_vtbl }, 1, GUID_WICPixelFormat32bppBGRA, 0, 1, 0 };
            int unwound = 0;
            if (setjmp(g_veh_jb) == 0) {
                g_veh_armed = 1;
                (void)IWICBitmapFrameEncode_WriteSource(frame, &av_px.iface, NULL);
                g_veh_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(unwound == 1);
            CHECK(av_px.refs == 1);
            IWICBitmapFrameEncode_Release(frame);
            IWICBitmapEncoder_Release(enc);
            IStream_Release(stm);
        }
    }

    /* 12c-2: SEH unwind in CopyPalette inside Converter::Initialize with indexed frame palette */
    {
        IWICBitmapEncoder *enc = NULL;
        IWICBitmapFrameEncode *frame = NULL;
        IStream *stm = NULL;
        CHECKHR(make_png_frame(fac, &GUID_WICPixelFormat8bppIndexed, &enc, &frame, &stm), S_OK);
        if (frame) {
            IWICPalette *pal = NULL;
            CHECKHR(IWICImagingFactory_CreatePalette(fac, &pal), S_OK);
            if (pal) {
                WICColor cols[2] = { 0xFF000000u, 0xFFFFFFFFu };
                CHECKHR(IWICPalette_InitializeCustom(pal, cols, 2), S_OK);
                CHECKHR(IWICBitmapFrameEncode_SetPalette(frame, pal), S_OK);
                IWICPalette_Release(pal);
            }
            MockBitmapSrc av_pal = { { &g_mbs_vtbl }, 1, GUID_WICPixelFormat4bppIndexed, 0, 0, 1 };
            int unwound = 0;
            if (setjmp(g_veh_jb) == 0) {
                g_veh_armed = 1;
                (void)IWICBitmapFrameEncode_WriteSource(frame, &av_pal.iface, NULL);
                g_veh_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(unwound == 1);
            CHECK(av_pal.refs == 1);
            IWICBitmapFrameEncode_Release(frame);
            IWICBitmapEncoder_Release(enc);
            IStream_Release(stm);
        }
    }

    /* 12c-3: Normal WriteSource format conversions (32->24 and 32->8bppIndexed) still work & release refs */
    {
        IWICBitmapEncoder *enc = NULL;
        IWICBitmapFrameEncode *frame = NULL;
        IStream *stm = NULL;
        CHECKHR(make_png_frame(fac, &GUID_WICPixelFormat24bppBGR, &enc, &frame, &stm), S_OK);
        if (frame) {
            MockBitmapSrc ok = { { &g_mbs_vtbl }, 1, GUID_WICPixelFormat32bppBGRA, 0, 0, 0 };
            CHECKHR(IWICBitmapFrameEncode_WriteSource(frame, &ok.iface, NULL), S_OK);
            CHECK(ok.refs == 1);
            CHECKHR(IWICBitmapFrameEncode_Commit(frame), S_OK);
            CHECKHR(IWICBitmapEncoder_Commit(enc), S_OK);
            IWICBitmapFrameEncode_Release(frame);
            IWICBitmapEncoder_Release(enc);
            IStream_Release(stm);
        }
    }
    {
        IWICBitmapEncoder *enc = NULL;
        IWICBitmapFrameEncode *frame = NULL;
        IStream *stm = NULL;
        CHECKHR(make_png_frame(fac, &GUID_WICPixelFormat8bppIndexed, &enc, &frame, &stm), S_OK);
        if (frame) {
            IWICPalette *pal = NULL;
            CHECKHR(IWICImagingFactory_CreatePalette(fac, &pal), S_OK);
            if (pal) {
                WICColor cols[2] = { 0xFF000000u, 0xFFFFFFFFu };
                CHECKHR(IWICPalette_InitializeCustom(pal, cols, 2), S_OK);
                CHECKHR(IWICBitmapFrameEncode_SetPalette(frame, pal), S_OK);
                IWICPalette_Release(pal);
            }
            MockBitmapSrc ok = { { &g_mbs_vtbl }, 1, GUID_WICPixelFormat32bppBGRA, 0, 0, 0 };
            CHECKHR(IWICBitmapFrameEncode_WriteSource(frame, &ok.iface, NULL), S_OK);
            CHECK(ok.refs == 1);
            CHECKHR(IWICBitmapFrameEncode_Commit(frame), S_OK);
            CHECKHR(IWICBitmapEncoder_Commit(enc), S_OK);
            IWICBitmapFrameEncode_Release(frame);
            IWICBitmapEncoder_Release(enc);
            IStream_Release(stm);
        }
    }

    /* 12b-2: unreadable rc pointer must fail with E_INVALIDARG rather than faulting */
    {
        IWICBitmapEncoder *enc = NULL;
        IWICBitmapFrameEncode *frame = NULL;
        IStream *stm = NULL;
        CHECKHR(make_png_frame(fac, &GUID_WICPixelFormat32bppBGRA, &enc, &frame, &stm), S_OK);
        if (frame) {
            MockBitmapSrc ok_src = { { &g_mbs_vtbl }, 1, GUID_WICPixelFormat32bppBGRA, 0, 0, 0 };
            CHECKHR(IWICBitmapFrameEncode_WriteSource(frame, &ok_src.iface, (WICRect *)g_noaccess), E_INVALIDARG);
            CHECK(ok_src.refs == 1);
            IWICBitmapFrameEncode_Release(frame);
            IWICBitmapEncoder_Release(enc);
            IStream_Release(stm);
        }
    }

    IWICImagingFactory_Release(fac);
}

/* ===================================================================== H13U-13: GDI GetDIBits / SetDIBits */
static void test_gdi_h13u13(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL);
    if (!hdc) return;

    /* Create a 5x2 32bpp DIB section with known pixels */
    BITMAPINFO bi32;
    memset(&bi32, 0, sizeof bi32);
    bi32.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi32.bmiHeader.biWidth = 5;
    bi32.bmiHeader.biHeight = -2; /* top-down */
    bi32.bmiHeader.biPlanes = 1;
    bi32.bmiHeader.biBitCount = 32;
    bi32.bmiHeader.biCompression = BI_RGB;
    uint32_t *dib_px = NULL;
    HBITMAP hbm = CreateDIBSection(hdc, &bi32, DIB_RGB_COLORS, (void **)&dib_px, NULL, 0);
    CHECK(hbm != NULL && dib_px != NULL);
    if (!hbm || !dib_px) { DeleteDC(hdc); return; }

    for (int y = 0; y < 2; y++)
        for (int x = 0; x < 5; x++)
            dib_px[y * 5 + x] = (0x80u << 24) | ((uint32_t)(x * 40 + 10) << 16) | ((uint32_t)(y * 100 + 20) << 8) | (uint32_t)(x * 20 + 30);

    /* 13a: huge stride (128 MiB on i386 with fragmented VA) must NOT abort in std::vector<uint8_t> line(stride) */
    {
#if !defined(_WIN64)
        const LONG huge_w = 0x02000000; /* 128 MiB stride at 32bpp */
        const SIZE_T stride_sz = (SIZE_T)huge_w * 4u;
        BYTE *huge_bits = (BYTE *)VirtualAlloc(NULL, stride_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(huge_bits != NULL);
        if (huge_bits) {
            /* Fragment remaining i386 VA so no second 128 MiB contiguous block exists */
            void *resv[128];
            int nresv = 0;
            while (nresv < 128) {
                void *p = VirtualAlloc(NULL, 64u << 20, MEM_RESERVE, PAGE_NOACCESS);
                if (!p) break;
                resv[nresv++] = p;
            }
            BITMAPINFO huge_bi;
            memset(&huge_bi, 0, sizeof huge_bi);
            huge_bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            huge_bi.bmiHeader.biWidth = huge_w;
            huge_bi.bmiHeader.biHeight = -1;
            huge_bi.bmiHeader.biPlanes = 1;
            huge_bi.bmiHeader.biBitCount = 32;
            huge_bi.bmiHeader.biCompression = BI_RGB;
            int r = GetDIBits(hdc, hbm, 0, 1, huge_bits, &huge_bi, DIB_RGB_COLORS);
            CHECK(r == 1);
            CHECK(memcmp(huge_bits, dib_px, 5 * 4) == 0);
            CHECK(((uint32_t *)huge_bits)[5] == 0);
            for (int i = 0; i < nresv; i++) VirtualFree(resv[i], 0, MEM_RELEASE);
            VirtualFree(huge_bits, 0, MEM_RELEASE);
        }
#else
        /* On x64 verify 512 MiB stride header query succeeds cleanly */
        BITMAPINFO huge_bi;
        memset(&huge_bi, 0, sizeof huge_bi);
        huge_bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        huge_bi.bmiHeader.biWidth = 0x07FFFFFF;
        huge_bi.bmiHeader.biHeight = 1;
        huge_bi.bmiHeader.biPlanes = 1;
        huge_bi.bmiHeader.biBitCount = 32;
        huge_bi.bmiHeader.biCompression = BI_RGB;
        BYTE dummy[16] = { 0 };
        CHECK(GetDIBits(hdc, hbm, 0, 0, dummy, &huge_bi, DIB_RGB_COLORS) == 1);
        CHECK(huge_bi.bmiHeader.biSizeImage == 0x1FFFFFFCu);
#endif
    }

    /* 13b: 32bpp same-width (fast path, alpha preserved) & wider (tail zeroed) */
    {
        uint32_t out_same[10];
        memset(out_same, 0xCC, sizeof out_same);
        BITMAPINFO bi = bi32;
        CHECK(GetDIBits(hdc, hbm, 0, 2, out_same, &bi, DIB_RGB_COLORS) == 2);
        CHECK(memcmp(out_same, dib_px, sizeof out_same) == 0);

        uint32_t out_wide[16];
        memset(out_wide, 0xCC, sizeof out_wide);
        bi.bmiHeader.biWidth = 8;
        bi.bmiHeader.biHeight = -2;
        CHECK(GetDIBits(hdc, hbm, 0, 2, out_wide, &bi, DIB_RGB_COLORS) == 2);
        for (int y = 0; y < 2; y++) {
            CHECK(memcmp(&out_wide[y * 8], &dib_px[y * 5], 5 * 4) == 0);
            for (int x = 5; x < 8; x++) CHECK(out_wide[y * 8 + x] == 0);
        }
    }

    /* 13c: 24bpp, 16bpp, 4bpp, 1bpp conversion with cw == w and cw < w (tail + padding bits zeroed) */
    {
        /* 24bpp: w = 5 -> stride = 16 (15 bytes pixels + 1 pad byte); w = 9 -> stride = 28 */
        BYTE buf24[28 * 2];
        memset(buf24, 0xCC, sizeof buf24);
        BITMAPINFO bi = bi32;
        bi.bmiHeader.biWidth = 5;
        bi.bmiHeader.biHeight = -2;
        bi.bmiHeader.biBitCount = 24;
        CHECK(GetDIBits(hdc, hbm, 0, 2, buf24, &bi, DIB_RGB_COLORS) == 2);
        CHECK(buf24[0] == (BYTE)(dib_px[0] & 0xFF) && buf24[1] == (BYTE)((dib_px[0] >> 8) & 0xFF) && buf24[2] == (BYTE)((dib_px[0] >> 16) & 0xFF));
        CHECK(buf24[15] == 0); /* DWORD padding byte zeroed */

        memset(buf24, 0xCC, sizeof buf24);
        bi.bmiHeader.biWidth = 9;
        CHECK(GetDIBits(hdc, hbm, 0, 2, buf24, &bi, DIB_RGB_COLORS) == 2);
        CHECK(buf24[0] == (BYTE)(dib_px[0] & 0xFF));
        for (int i = 15; i < 28; i++) CHECK(buf24[i] == 0);

        /* 1bpp: w = 40 -> stride = 8; bitmap width = 5 -> bits 7..3 of byte 0 used, bits 2..0 + bytes 1..7 zeroed */
        struct { BITMAPINFOHEADER h; RGBQUAD pal[2]; } bi1;
        memset(&bi1, 0, sizeof bi1);
        bi1.h.biSize = sizeof(BITMAPINFOHEADER);
        bi1.h.biWidth = 40;
        bi1.h.biHeight = -1;
        bi1.h.biPlanes = 1;
        bi1.h.biBitCount = 1;
        BYTE buf1[8];
        memset(buf1, 0xFF, sizeof buf1);
        CHECK(GetDIBits(hdc, hbm, 0, 1, buf1, (BITMAPINFO *)&bi1, DIB_RGB_COLORS) == 1);
        CHECK((buf1[0] & 0x07) == 0);
        for (int i = 1; i < 8; i++) CHECK(buf1[i] == 0);

        /* 4bpp: w = 10 -> stride = 8; bitmap width = 5 -> byte 2 low nibble + bytes 3..7 zeroed */
        struct { BITMAPINFOHEADER h; RGBQUAD pal[16]; } bi4;
        memset(&bi4, 0, sizeof bi4);
        bi4.h.biSize = sizeof(BITMAPINFOHEADER);
        bi4.h.biWidth = 10;
        bi4.h.biHeight = -1;
        bi4.h.biPlanes = 1;
        bi4.h.biBitCount = 4;
        BYTE buf4[8];
        memset(buf4, 0xFF, sizeof buf4);
        CHECK(GetDIBits(hdc, hbm, 0, 1, buf4, (BITMAPINFO *)&bi4, DIB_RGB_COLORS) == 1);
        CHECK((buf4[2] & 0x0F) == 0);
        for (int i = 3; i < 8; i++) CHECK(buf4[i] == 0);
    }

    /* 13d: SetDIBits 32bpp (fast path), 24bpp, and RLE8 */
    {
        uint32_t src32[5] = { 0xFF112233u, 0xFF445566u, 0xFF778899u, 0xFFAABBCCu, 0xFFDDEEFFu };
        BITMAPINFO bi = bi32;
        bi.bmiHeader.biWidth = 5;
        bi.bmiHeader.biHeight = -1;
        CHECK(SetDIBits(hdc, hbm, 0, 1, src32, &bi, DIB_RGB_COLORS) == 1);
        CHECK(memcmp(dib_px, src32, sizeof src32) == 0);

        BYTE src24[16] = { 0x01, 0x02, 0x03,  0x04, 0x05, 0x06,  0x07, 0x08, 0x09,  0x0A, 0x0B, 0x0C,  0x0D, 0x0E, 0x0F,  0 };
        bi.bmiHeader.biBitCount = 24;
        CHECK(SetDIBits(hdc, hbm, 0, 1, src24, &bi, DIB_RGB_COLORS) == 1);
        CHECK((dib_px[0] & 0xFFFFFFu) == 0x030201u);
        CHECK((dib_px[4] & 0xFFFFFFu) == 0x0F0E0Du);

        /* RLE8: 5 pixels of palette index 1 (0x00123456), end-of-bitmap */
        struct { BITMAPINFOHEADER h; RGBQUAD pal[2]; } birle;
        memset(&birle, 0, sizeof birle);
        birle.h.biSize = sizeof(BITMAPINFOHEADER);
        birle.h.biWidth = 5;
        birle.h.biHeight = 1;
        birle.h.biPlanes = 1;
        birle.h.biBitCount = 8;
        birle.h.biCompression = BI_RLE8;
        birle.h.biSizeImage = 4;
        birle.h.biClrUsed = 2;
        birle.pal[1].rgbBlue = 0x56; birle.pal[1].rgbGreen = 0x34; birle.pal[1].rgbRed = 0x12;
        BYTE rle_bits[4] = { 5, 1, 0, 1 };
        CHECK(SetDIBits(hdc, hbm, 0, 1, rle_bits, (BITMAPINFO *)&birle, DIB_RGB_COLORS) == 1);
        for (int x = 0; x < 5; x++) CHECK((dib_px[x] & 0xFFFFFFu) == 0x123456u);
    }

    DeleteObject(hbm);
    DeleteDC(hdc);
}

int main(void)
{
    g_noaccess = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL);
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(veh != NULL);

    CHECKHR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);
    test_gdi_h13u13();
    test_wic_h13u12();
    CoUninitialize();

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (fails) {
        printf("TEST_H13_W5C_WIC_GDI_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H13_W5C_WIC_GDI_1440 OK\n");
    return 0;
}
