/*
 * Wave 955: Win11 10.0.26100 Sweep Pack 12 parity regression test
 * Covers DirectWrite, WIC, and Media Foundation fixes from sweep12_oracle.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <math.h>
#include <windows.h>
#include <dwrite.h>
#include <wincodec.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKHR(expr, exp) do { HRESULT _hr = (expr); if (_hr != (exp)) { printf("FAIL line %d: %s -> 0x%08lx (expected 0x%08lx)\n", __LINE__, #expr, (unsigned long)_hr, (unsigned long)(exp)); fails++; } } while (0)

static const GUID GUID_BOGUS = { 0xdeadbeef, 0x1234, 0x5678, { 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44 } };

static void test_dwrite(void)
{
    IDWriteFactory *fac = NULL;
    CHECKHR(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac), S_OK);
    if (!fac) return;

    /* 1. GetFontFamily OOB returns E_FAIL on Win11 */
    IDWriteFontCollection *fc = NULL;
    CHECKHR(IDWriteFactory_GetSystemFontCollection(fac, &fc, FALSE), S_OK);
    if (fc) {
        IDWriteFontFamily *fam = (IDWriteFontFamily *)(uintptr_t)0x1;
        CHECKHR(IDWriteFontCollection_GetFontFamily(fc, 999999u, &fam), E_FAIL);
        CHECK(fam == NULL);
        IDWriteFontCollection_Release(fc);
    }

    /* 2. CreateTextFormat lowercases locale name (en-US -> en-us) */
    IDWriteTextFormat *tf = NULL;
    CHECKHR(IDWriteFactory_CreateTextFormat(fac, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL,
        DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-US", &tf), S_OK);
    if (tf) {
        WCHAR loc[32] = {0};
        CHECK(IDWriteTextFormat_GetLocaleNameLength(tf) == 5);
        CHECKHR(IDWriteTextFormat_GetLocaleName(tf, loc, 32), S_OK);
        CHECK(wcscmp(loc, L"en-us") == 0);

        /* 3. SetLineSpacing rejects NaN spacing and NaN baseline */
        union { uint32_t u; float f; } fnan = { 0x7fc00000u };
        CHECKHR(IDWriteTextFormat_SetLineSpacing(tf, DWRITE_LINE_SPACING_METHOD_UNIFORM, fnan.f, 10.0f), E_INVALIDARG);
        CHECKHR(IDWriteTextFormat_SetLineSpacing(tf, DWRITE_LINE_SPACING_METHOD_UNIFORM, 20.0f, fnan.f), E_INVALIDARG);
        CHECKHR(IDWriteTextFormat_SetLineSpacing(tf, DWRITE_LINE_SPACING_METHOD_UNIFORM, 20.0f, 16.0f), S_OK);

        /* 4. CreateTextLayout(NULL, 0, ...) returns E_INVALIDARG */
        IDWriteTextLayout *tl = (IDWriteTextLayout *)(uintptr_t)0x1;
        CHECKHR(IDWriteFactory_CreateTextLayout(fac, NULL, 0, tf, 100.0f, 100.0f, &tl), E_INVALIDARG);
        CHECK(tl == NULL);

        /* SetLocaleName also lowercases */
        CHECKHR(IDWriteFactory_CreateTextLayout(fac, L"Test", 4, tf, 100.0f, 100.0f, &tl), S_OK);
        if (tl) {
            DWRITE_TEXT_RANGE rng = { 0, 4 };
            CHECKHR(IDWriteTextLayout_SetLocaleName(tl, L"De-DE", rng), S_OK);
            memset(loc, 0, sizeof(loc));
            CHECKHR(IDWriteTextLayout_GetLocaleName(tl, 0, loc, 32, NULL), S_OK);
            CHECK(wcscmp(loc, L"de-de") == 0);
            IDWriteTextLayout_Release(tl);
        }
        IDWriteTextFormat_Release(tf);
    }

    IDWriteFactory_Release(fac);
}

static void test_wic(void)
{
    IWICImagingFactory *fac = NULL;
    CHECKHR(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac), S_OK);
    if (!fac) return;

    /* 5-8. CreateBitmap cache option & DontCare validation */
    IWICBitmap *bmp = NULL;
    CHECKHR(IWICImagingFactory_CreateBitmap(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA, WICBitmapNoCache, &bmp), E_INVALIDARG);
    CHECK(bmp == NULL);
    CHECKHR(IWICImagingFactory_CreateBitmap(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA, (WICBitmapCreateCacheOption)3, &bmp), E_OUTOFMEMORY);
    CHECK(bmp == NULL);
    CHECKHR(IWICImagingFactory_CreateBitmap(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA, (WICBitmapCreateCacheOption)99, &bmp), E_OUTOFMEMORY);
    CHECK(bmp == NULL);
    CHECKHR(IWICImagingFactory_CreateBitmap(fac, 4, 4, &GUID_WICPixelFormatDontCare, WICBitmapCacheOnLoad, &bmp), WINCODEC_ERR_COMPONENTNOTFOUND);
    CHECK(bmp == NULL);
    CHECKHR(IWICImagingFactory_CreateBitmap(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bmp), S_OK);

    if (bmp) {
        /* 9-11. Lock & CopyPixels negative rect -> INTSAFE_E_ARITHMETIC_OVERFLOW (0x80070216); Lock ignores high flag bits */
        WICRect r_neg = { -1, 0, 2, 2 };
        WICRect r_full = { 0, 0, 4, 4 };
        IWICBitmapLock *lck = NULL;
        BYTE cp[64] = {0};

        CHECKHR(IWICBitmap_Lock(bmp, &r_neg, WICBitmapLockRead, &lck), (HRESULT)0x80070216u);
        CHECK(lck == NULL);
        CHECKHR(IWICBitmap_Lock(bmp, &r_full, 0xFFu, &lck), S_OK);
        CHECK(lck != NULL);
        if (lck) IWICBitmapLock_Release(lck);
        CHECKHR(IWICBitmap_CopyPixels(bmp, &r_neg, 16, 64, cp), (HRESULT)0x80070216u);

        /* 12-16. Factory FormatConverter CanConvert vs CLSID_WICDefaultFormatConverter & Initialize state lock */
        IWICFormatConverter *fc = NULL;
        CHECKHR(IWICImagingFactory_CreateFormatConverter(fac, &fc), S_OK);
        if (fc) {
            BOOL can = -1;
            CHECKHR(IWICFormatConverter_CanConvert(fc, &GUID_WICPixelFormat32bppBGRA, &GUID_BOGUS, &can), S_OK);
            CHECK(can == FALSE);
            can = -1;
            CHECKHR(IWICFormatConverter_CanConvert(fc, &GUID_BOGUS, &GUID_WICPixelFormat32bppBGRA, &can), S_OK);
            CHECK(can == FALSE);

            /* NULL src does not poison converter; bogus dst returns COMPONENTNOTFOUND and poisons state */
            CHECKHR(IWICFormatConverter_Initialize(fc, NULL, &GUID_WICPixelFormat32bppRGBA, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom), E_INVALIDARG);
            CHECKHR(IWICFormatConverter_Initialize(fc, (IWICBitmapSource *)bmp, &GUID_BOGUS, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom), WINCODEC_ERR_COMPONENTNOTFOUND);
            CHECKHR(IWICFormatConverter_Initialize(fc, (IWICBitmapSource *)bmp, &GUID_WICPixelFormat32bppRGBA, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom), WINCODEC_ERR_WRONGSTATE);
            CHECKHR(IWICFormatConverter_CopyPixels(fc, NULL, 16, 64, cp), WINCODEC_ERR_WRONGSTATE);
            IWICFormatConverter_Release(fc);
        }

        /* Default format converter via CoCreateInstance still returns UNSUPPORTEDPIXELFORMAT on unsupported formats */
        IWICFormatConverter *dfc = NULL;
        CHECKHR(CoCreateInstance(&CLSID_WICDefaultFormatConverter, NULL, CLSCTX_INPROC_SERVER, &IID_IWICFormatConverter, (void **)&dfc), S_OK);
        if (dfc) {
            BOOL can = -1;
            CHECKHR(IWICFormatConverter_CanConvert(dfc, &GUID_WICPixelFormat32bppBGRA, &GUID_WICPixelFormat24bpp3Channels, &can), WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT);
            CHECK(can == FALSE);
            IWICFormatConverter_Release(dfc);
        }

        IWICBitmap_Release(bmp);
    }

    /* 17. Truncated PNG returns WINCODEC_ERR_UNKNOWNIMAGEFORMAT */
    static const BYTE trunc_png[16] = {
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
        0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52
    };
    IWICStream *stm = NULL;
    CHECKHR(IWICImagingFactory_CreateStream(fac, &stm), S_OK);
    if (stm) {
        BYTE buf[16];
        memcpy(buf, trunc_png, sizeof(buf));
        CHECKHR(IWICStream_InitializeFromMemory(stm, buf, sizeof(buf)), S_OK);
        IWICBitmapDecoder *dec = NULL;
        CHECKHR(IWICImagingFactory_CreateDecoderFromStream(fac, (IStream *)stm, NULL, WICDecodeMetadataCacheOnLoad, &dec), WINCODEC_ERR_UNKNOWNIMAGEFORMAT);
        CHECK(dec == NULL);
        IWICStream_Release(stm);
    }

    IWICImagingFactory_Release(fac);
}

static void test_mf(void)
{
    CHECKHR(MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET), S_OK);

    /* 18. IMFMediaType::IsEqual diffsub excludes FORMAT_DATA when both subtypes are present and differ */
    IMFMediaType *mt1 = NULL, *mt2 = NULL;
    CHECKHR(MFCreateMediaType(&mt1), S_OK);
    CHECKHR(MFCreateMediaType(&mt2), S_OK);
    if (mt1 && mt2) {
        DWORD flags = 0;
        CHECKHR(IMFMediaType_SetGUID(mt1, &MF_MT_MAJOR_TYPE, &MFMediaType_Video), S_OK);
        CHECKHR(IMFMediaType_SetGUID(mt2, &MF_MT_MAJOR_TYPE, &MFMediaType_Video), S_OK);
        CHECKHR(IMFMediaType_SetGUID(mt1, &MF_MT_SUBTYPE, &MFVideoFormat_NV12), S_OK);
        /* One has subtype, other lacks subtype -> FORMAT_DATA still matches (0xd) */
        CHECKHR(IMFMediaType_IsEqual(mt1, mt2, &flags), S_FALSE);
        CHECK(flags == (MF_MEDIATYPE_EQUAL_MAJOR_TYPES | MF_MEDIATYPE_EQUAL_FORMAT_DATA | MF_MEDIATYPE_EQUAL_FORMAT_USER_DATA));
        /* Both have differing subtypes -> FORMAT_DATA does NOT match (0x9) */
        CHECKHR(IMFMediaType_SetGUID(mt2, &MF_MT_SUBTYPE, &MFVideoFormat_H264), S_OK);
        flags = 0;
        CHECKHR(IMFMediaType_IsEqual(mt1, mt2, &flags), S_FALSE);
        CHECK(flags == (MF_MEDIATYPE_EQUAL_MAJOR_TYPES | MF_MEDIATYPE_EQUAL_FORMAT_USER_DATA));
    }
    if (mt2) IMFMediaType_Release(mt2);
    if (mt1) IMFMediaType_Release(mt1);

    /* 19-20. IMFMediaBuffer GetMaxLength/GetCurrentLength(NULL) -> E_POINTER (memory + 2D sibling) */
    IMFMediaBuffer *buf = NULL;
    CHECKHR(MFCreateMemoryBuffer(64, &buf), S_OK);
    if (buf) {
        CHECKHR(IMFMediaBuffer_GetMaxLength(buf, NULL), E_POINTER);
        CHECKHR(IMFMediaBuffer_GetCurrentLength(buf, NULL), E_POINTER);
        IMFMediaBuffer_Release(buf);
    }
    IMFMediaBuffer *buf2d = NULL;
    CHECKHR(MFCreate2DMediaBuffer(4, 4, 0x3231564eu /* NV12 */, FALSE, &buf2d), S_OK);
    if (buf2d) {
        CHECKHR(IMFMediaBuffer_GetMaxLength(buf2d, NULL), E_POINTER);
        CHECKHR(IMFMediaBuffer_GetCurrentLength(buf2d, NULL), E_POINTER);
        IMFMediaBuffer_Release(buf2d);
    }

    /* 21-22. IMFSample GetSampleTime/GetSampleDuration(NULL) -> E_INVALIDARG */
    IMFSample *smp = NULL;
    CHECKHR(MFCreateSample(&smp), S_OK);
    if (smp) {
        CHECKHR(IMFSample_SetSampleTime(smp, 12345), S_OK);
        CHECKHR(IMFSample_SetSampleDuration(smp, 67890), S_OK);
        CHECKHR(IMFSample_GetSampleTime(smp, NULL), E_INVALIDARG);
        CHECKHR(IMFSample_GetSampleDuration(smp, NULL), E_INVALIDARG);
        IMFSample_Release(smp);
    }

    CHECKHR(MFShutdown(), S_OK);
}

int main(void)
{
    CHECKHR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);
    test_dwrite();
    test_wic();
    test_mf();
    CoUninitialize();
    if (fails) {
        printf("WAVE_955 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_955 OK\n");
    return 0;
}
