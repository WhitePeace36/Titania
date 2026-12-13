/*
 * Wave 899: Combined windowscodecs Wine conformance Win11 10.0.26100 regression test.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <stdio.h>
#include <string.h>

static int g_fail;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static IStream *mem_stream(const void *data, ULONG size)
{
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, size ? size : 1);
    if (!hg) return NULL;
    if (size) {
        void *p = GlobalLock(hg);
        memcpy(p, data, size);
        GlobalUnlock(hg);
    }
    IStream *s = NULL;
    if (FAILED(CreateStreamOnHGlobal(hg, TRUE, &s))) {
        GlobalFree(hg);
        return NULL;
    }
    if (!size) {
        ULARGE_INTEGER z = {{0, 0}};
        IStream_SetSize(s, z);
    }
    return s;
}

static void test_cold_and_warm_meta_handler_info(void)
{
    IWICMetadataReader *r = NULL;
    IWICMetadataHandlerInfo *info = NULL;
    IWICImagingFactory *fac = NULL;
    HRESULT hr;

    hr = CoCreateInstance(&CLSID_WICUnknownMetadataReader, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IWICMetadataReader, (void **)&r);
    CHECK(hr == S_OK && r != NULL, "CoCreate UnknownMetadataReader hr=0x%lx", (unsigned long)hr);
    if (!r) return;

    /* Before any IWICImagingFactory is created, GetMetadataHandlerInfo returns COMPONENTNOTFOUND on Win11. */
    hr = IWICMetadataReader_GetMetadataHandlerInfo(r, &info);
    CHECK(hr == WINCODEC_ERR_COMPONENTNOTFOUND, "cold GetMetadataHandlerInfo hr=0x%lx", (unsigned long)hr);
    if (info) { IWICMetadataHandlerInfo_Release(info); info = NULL; }

    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreate WICImagingFactory hr=0x%lx", (unsigned long)hr);

    hr = IWICMetadataReader_GetMetadataHandlerInfo(r, &info);
    CHECK(hr == S_OK && info != NULL, "warm GetMetadataHandlerInfo hr=0x%lx", (unsigned long)hr);
    if (info) IWICMetadataHandlerInfo_Release(info);
    if (fac) IWICImagingFactory_Release(fac);
    IWICMetadataReader_Release(r);
}

static void test_map_helpers(void)
{
    WCHAR buf[16];
    UINT len;
    HRESULT hr;

    buf[0] = 0;
    hr = WICMapGuidToShortName(&GUID_MetadataFormatUnknown, 8, buf, NULL);
    CHECK(hr == S_OK && wcscmp(buf, L"unknown") == 0, "MapGuid NULL actual hr=0x%lx", (unsigned long)hr);

    len = 0xdeadbeef;
    hr = WICMapGuidToShortName(&GUID_MetadataFormatUnknown, 8, NULL, &len);
    CHECK(hr == S_OK && len == 8, "MapGuid NULL name cch>0 hr=0x%lx len=%u", (unsigned long)hr, len);

    buf[0] = 0; len = 0xdeadbeef;
    hr = WICMapGuidToShortName(&GUID_MetadataFormatUnknown, 4, buf, &len);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && len == 0xdeadbeef && wcscmp(buf, L"unk") == 0,
          "MapGuid trunc hr=0x%lx len=0x%x", (unsigned long)hr, len);

    len = 0xdeadbeef;
    hr = WICMapGuidToShortName(&GUID_MetadataFormatUnknown, 0, buf, &len);
    CHECK(hr == E_INVALIDARG && len == 0xdeadbeef, "MapGuid cch=0 hr=0x%lx", (unsigned long)hr);

    len = 0xdeadbeef;
    hr = WICMapSchemaToName(&GUID_MetadataFormatXMPStruct, L"http://www.w3.org/1999/02/22-rdf-syntax-ns#", 4, NULL, &len);
    CHECK(hr == S_OK && len == 4, "MapSchema XMPStruct rdf hr=0x%lx len=%u", (unsigned long)hr, len);

    buf[0] = 0; len = 0xdeadbeef;
    hr = WICMapSchemaToName(&GUID_MetadataFormatXMP, L"http://ns.adobe.com/xap/1.0/", 3, buf, &len);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && len == 0xdeadbeef && wcscmp(buf, L"xm") == 0,
          "MapSchema trunc hr=0x%lx len=0x%x", (unsigned long)hr, len);
}

static void test_stream_region(IWICImagingFactory *fac)
{
    static const BYTE data[16] = { 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 };
    IStream *base = mem_stream(data, sizeof(data));
    IWICStream *ws = NULL;
    HRESULT hr = IWICImagingFactory_CreateStream(fac, &ws);
    CHECK(hr == S_OK && ws, "CreateStream hr=0x%lx", (unsigned long)hr);
    if (!ws || !base) return;

    ULARGE_INTEGER off = {{4, 0}}, maxsz = {{6, 0}};
    hr = IWICStream_InitializeFromIStreamRegion(ws, base, off, maxsz);
    CHECK(hr == S_OK, "InitRegion hr=0x%lx", (unsigned long)hr);

    /* Move underlying stream to 2 and verify region Read preserves cursor at 2. */
    LARGE_INTEGER pos = {{2, 0}};
    ULARGE_INTEGER cur = {{0, 0}};
    IStream_Seek(base, pos, STREAM_SEEK_SET, &cur);

    BYTE tmp[10] = {0};
    ULONG got = 0;
    hr = IWICStream_Read(ws, tmp, 10, &got);
    CHECK(hr == S_OK && got == 6 && tmp[0] == 4 && tmp[5] == 9, "Region Read hr=0x%lx got=%lu", (unsigned long)hr, (unsigned long)got);

    pos.QuadPart = 0;
    IStream_Seek(base, pos, STREAM_SEEK_CUR, &cur);
    CHECK(cur.QuadPart == 2, "Region Read altered base cursor=%llu", (unsigned long long)cur.QuadPart);

    hr = IWICStream_Commit(ws, STGC_DEFAULT);
    CHECK(hr == S_OK, "Region Commit hr=0x%lx", (unsigned long)hr);

    pos.QuadPart = 100;
    hr = IWICStream_Seek(ws, pos, STREAM_SEEK_SET, &cur);
    CHECK(hr == WINCODEC_ERR_VALUEOUTOFRANGE, "Region Seek OOB hr=0x%lx", (unsigned long)hr);

    IWICStream_Release(ws);
    IStream_Release(base);
}

static void test_info_bitmap_scaler_flip_converter(IWICImagingFactory *fac)
{
    IWICComponentInfo *ci = NULL;
    IWICPixelFormatInfo *pfi = NULL;
    HRESULT hr;

    /* PixelFormatInfo: GetVersion/GetSpecVersion return 0, indexed SupportsTransparency == FALSE */
    hr = IWICImagingFactory_CreateComponentInfo(fac, &GUID_WICPixelFormat8bppIndexed, &ci);
    CHECK(hr == S_OK && ci, "CreateComponentInfo 8bppIndexed hr=0x%lx", (unsigned long)hr);
    if (ci) {
        hr = IWICComponentInfo_QueryInterface(ci, &IID_IWICPixelFormatInfo, (void **)&pfi);
        CHECK(hr == S_OK && pfi, "QI PixelFormatInfo hr=0x%lx", (unsigned long)hr);
        if (pfi) {
            UINT len = 99;
            hr = IWICPixelFormatInfo_GetVersion(pfi, 0, NULL, &len);
            CHECK(hr == S_OK && len == 0, "PFI GetVersion hr=0x%lx len=%u", (unsigned long)hr, len);
            len = 99;
            hr = IWICPixelFormatInfo_GetSpecVersion(pfi, 0, NULL, &len);
            CHECK(hr == S_OK && len == 0, "PFI GetSpecVersion hr=0x%lx len=%u", (unsigned long)hr, len);
            IWICPixelFormatInfo2 *pfi2 = NULL;
            if (SUCCEEDED(IWICPixelFormatInfo_QueryInterface(pfi, &IID_IWICPixelFormatInfo2, (void **)&pfi2))) {
                BOOL tr = TRUE;
                hr = IWICPixelFormatInfo2_SupportsTransparency(pfi2, &tr);
                CHECK(hr == S_OK && tr == FALSE, "8bppIndexed SupportsTransparency=%d", tr);
                IWICPixelFormatInfo2_Release(pfi2);
            }
            IWICPixelFormatInfo_Release(pfi);
        }
        IWICComponentInfo_Release(ci);
    }

    /* BitmapScaler pre-init behavior */
    IWICBitmapScaler *sc = NULL;
    hr = IWICImagingFactory_CreateBitmapScaler(fac, &sc);
    CHECK(hr == S_OK && sc, "CreateBitmapScaler hr=0x%lx", (unsigned long)hr);
    if (sc) {
        hr = IWICBitmapScaler_GetSize(sc, NULL, NULL);
        CHECK(hr == WINCODEC_ERR_NOTINITIALIZED, "Scaler pre-init GetSize hr=0x%lx", (unsigned long)hr);
        GUID pf = GUID_WICPixelFormat32bppBGRA;
        hr = IWICBitmapScaler_GetPixelFormat(sc, &pf);
        CHECK(hr == S_OK && IsEqualGUID(&pf, &GUID_WICPixelFormatDontCare), "Scaler pre-init GetPixelFormat hr=0x%lx", (unsigned long)hr);
        hr = IWICBitmapScaler_CopyPalette(sc, NULL);
        CHECK(hr == E_INVALIDARG, "Scaler pre-init CopyPalette(NULL) hr=0x%lx", (unsigned long)hr);
        IWICPalette *pal = NULL;
        if (SUCCEEDED(IWICImagingFactory_CreatePalette(fac, &pal)) && pal) {
            hr = IWICBitmapScaler_CopyPalette(sc, pal);
            CHECK(hr == WINCODEC_ERR_PALETTEUNAVAILABLE, "Scaler pre-init CopyPalette(pal) hr=0x%lx", (unsigned long)hr);
            IWICPalette_Release(pal);
        }
        IWICBitmapScaler_Release(sc);
    }

    /* HBITMAP/HICON null error codes + WICBitmapNoCache + FlipRotator order */
    IWICBitmap *bmp = NULL, *bmp2 = NULL;
    hr = IWICImagingFactory_CreateBitmapFromHBITMAP(fac, NULL, NULL, WICBitmapUseAlpha, &bmp);
    CHECK(hr == (HRESULT)0x88982f94u, "CreateBitmapFromHBITMAP(NULL) hr=0x%lx", (unsigned long)hr);
    hr = IWICImagingFactory_CreateBitmapFromHICON(fac, NULL, &bmp);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_INVALID_CURSOR_HANDLE), "CreateBitmapFromHICON(NULL) hr=0x%lx", (unsigned long)hr);

    BYTE px[4 * 4] = {
        1,0,0,255,  2,0,0,255,
        3,0,0,255,  4,0,0,255
    };
    hr = IWICImagingFactory_CreateBitmapFromMemory(fac, 2, 2, &GUID_WICPixelFormat32bppBGRA, 8, sizeof(px), px, &bmp);
    CHECK(hr == S_OK && bmp, "CreateBitmapFromMemory hr=0x%lx", (unsigned long)hr);
    if (bmp) {
        hr = IWICImagingFactory_CreateBitmapFromSource(fac, (IWICBitmapSource *)bmp, WICBitmapNoCache, &bmp2);
        CHECK(hr == S_OK && bmp2 == bmp, "CreateBitmapFromSource(NoCache) hr=0x%lx same=%d", (unsigned long)hr, bmp2 == bmp);
        if (bmp2) IWICBitmap_Release(bmp2);

        /* FlipH then Rotate90 on [[1,2],[3,4]] -> FlipH: [[2,1],[4,3]] -> Rot90CW: [[4,2],[3,1]] */
        IWICBitmapFlipRotator *fr = NULL;
        hr = IWICImagingFactory_CreateBitmapFlipRotator(fac, &fr);
        if (SUCCEEDED(hr) && fr) {
            hr = IWICBitmapFlipRotator_Initialize(fr, (IWICBitmapSource *)bmp,
                    WICBitmapTransformFlipHorizontal | WICBitmapTransformRotate90);
            BYTE out[16] = {0};
            if (SUCCEEDED(hr)) hr = IWICBitmapFlipRotator_CopyPixels(fr, NULL, 8, sizeof(out), out);
            CHECK(hr == S_OK && out[0] == 4 && out[4] == 2 && out[8] == 3 && out[12] == 1,
                  "FlipH+Rot90 got [%u,%u,%u,%u]", out[0], out[4], out[8], out[12]);
            IWICBitmapFlipRotator_Release(fr);
        }
        IWICBitmap_Release(bmp);
    }
}

static void test_dds_and_metadata(IWICImagingFactory *fac)
{
    /* DDS pre-init state & uncompressed rejection */
    IWICBitmapDecoder *dec = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICDdsDecoder, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICBitmapDecoder, (void **)&dec);
    CHECK(hr == S_OK && dec, "CoCreate WICDdsDecoder hr=0x%lx", (unsigned long)hr);
    if (dec) {
        UINT cnt = 0;
        hr = IWICBitmapDecoder_GetFrameCount(dec, &cnt);
        CHECK(hr == WINCODEC_ERR_WRONGSTATE, "DDS pre-init GetFrameCount hr=0x%lx", (unsigned long)hr);
        hr = IWICBitmapDecoder_CopyPalette(dec, NULL);
        CHECK(hr == WINCODEC_ERR_PALETTEUNAVAILABLE, "DDS CopyPalette(NULL) hr=0x%lx", (unsigned long)hr);

        BYTE raw_dds[128 + 16];
        memset(raw_dds, 0, sizeof(raw_dds));
        memcpy(raw_dds, "DDS ", 4);
        *(DWORD *)(raw_dds + 4) = 124;
        *(DWORD *)(raw_dds + 8) = 0x1007;
        *(DWORD *)(raw_dds + 12) = 2;
        *(DWORD *)(raw_dds + 16) = 2;
        *(DWORD *)(raw_dds + 76) = 32;
        *(DWORD *)(raw_dds + 80) = 0x41; /* DDPF_RGB | DDPF_ALPHAPIXELS */
        *(DWORD *)(raw_dds + 88) = 32;
        IStream *ds = mem_stream(raw_dds, sizeof(raw_dds));
        hr = IWICBitmapDecoder_Initialize(dec, ds, WICDecodeMetadataCacheOnLoad);
        CHECK(hr == WINCODEC_ERR_BADHEADER, "DDS uncompressed hr=0x%lx", (unsigned long)hr);
        IStream_Release(ds);
        IWICBitmapDecoder_Release(dec);
    }

    /* ComponentFactory metadata tests */
    IWICComponentFactory *cf = NULL;
    hr = IWICImagingFactory_QueryInterface(fac, &IID_IWICComponentFactory, (void **)&cf);
    CHECK(hr == S_OK && cf, "QI ComponentFactory hr=0x%lx", (unsigned long)hr);
    if (!cf) return;

    /* CreateMetadataWriter rejects persist opts without clobbering *out */
    IWICMetadataWriter *mw = (IWICMetadataWriter *)(ULONG_PTR)0xdeadbeef;
    hr = IWICComponentFactory_CreateMetadataWriter(cf, &GUID_MetadataFormatIfd, NULL,
                                                   WICPersistOptionBigEndian, &mw);
    CHECK(hr == E_INVALIDARG && mw == (IWICMetadataWriter *)(ULONG_PTR)0xdeadbeef,
          "CreateMetadataWriter persist opts hr=0x%lx", (unsigned long)hr);

    /* WICPersistOptionNoCacheStream (0x4) + GetStream does not clobber *out */
    static const BYTE gama[4] = { 0, 0, 0x82, 0x35 }; /* 33333 */
    IStream *gs = mem_stream(gama, sizeof(gama));
    IWICMetadataReader *mr = NULL;
    hr = IWICComponentFactory_CreateMetadataReader(cf, &GUID_MetadataFormatChunkgAMA, NULL,
                                                   WICPersistOptionNoCacheStream, gs, &mr);
    CHECK(hr == S_OK && mr, "CreateMetadataReader gAMA NoCache hr=0x%lx", (unsigned long)hr);
    if (mr) {
        IWICStreamProvider *sp = NULL;
        if (SUCCEEDED(IWICMetadataReader_QueryInterface(mr, &IID_IWICStreamProvider, (void **)&sp))) {
            IStream *s2 = (IStream *)(ULONG_PTR)0xdeadbeef;
            hr = IWICStreamProvider_GetStream(sp, &s2);
            CHECK(hr == WINCODEC_ERR_STREAMNOTAVAILABLE && s2 == (IStream *)(ULONG_PTR)0xdeadbeef,
                  "NoCache GetStream hr=0x%lx s2=%p", (unsigned long)hr, (void *)s2);
            IWICStreamProvider_Release(sp);
        }
        IWICMetadataReader_Release(mr);
    }
    IStream_Release(gs);

    /* CreateQueryWriter(Unknown): location L"/unknown", GetMetadataByName(L"/") -> VT_BLOB */
    IWICMetadataQueryWriter *qw = NULL;
    hr = IWICImagingFactory_CreateQueryWriter(fac, &GUID_MetadataFormatUnknown, NULL, &qw);
    CHECK(hr == S_OK && qw, "CreateQueryWriter Unknown hr=0x%lx", (unsigned long)hr);
    if (qw) {
        WCHAR loc[32] = {0};
        UINT len = 0;
        hr = IWICMetadataQueryWriter_GetLocation(qw, 32, loc, &len);
        CHECK(hr == S_OK && wcscmp(loc, L"/unknown") == 0, "QW Unknown loc hr=0x%lx", (unsigned long)hr);
        PROPVARIANT v;
        PropVariantInit(&v);
        hr = IWICMetadataQueryWriter_GetMetadataByName(qw, L"/", &v);
        CHECK(hr == S_OK && v.vt == VT_BLOB && v.blob.cbSize == 0 && v.blob.pBlobData == NULL,
              "QW Unknown '/' hr=0x%lx vt=%u", (unsigned long)hr, v.vt);
        PropVariantClear(&v);
        IWICMetadataQueryWriter_Release(qw);
    }

    /* App1 bad header -> WINCODEC_ERR_BADMETADATAHEADER */
    static const BYTE junk[8] = { 'B','A','D','!','1','2','3','4' };
    IStream *js = mem_stream(junk, sizeof(junk));
    mr = NULL;
    hr = IWICComponentFactory_CreateMetadataReader(cf, &GUID_MetadataFormatApp1, NULL, 0, js, &mr);
    CHECK(hr == WINCODEC_ERR_BADMETADATAHEADER, "App1 bad header hr=0x%lx", (unsigned long)hr);
    if (mr) IWICMetadataReader_Release(mr);
    IStream_Release(js);

    IWICComponentFactory_Release(cf);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_cold_and_warm_meta_handler_info();
    test_map_helpers();

    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreate WICImagingFactory hr=0x%lx", (unsigned long)hr);
    if (fac) {
        test_stream_region(fac);
        test_info_bitmap_scaler_flip_converter(fac);
        test_dds_and_metadata(fac);
        IWICImagingFactory_Release(fac);
    }

    CoUninitialize();
    if (g_fail) {
        printf("WAVE_899 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_899 OK\n");
    return 0;
}
