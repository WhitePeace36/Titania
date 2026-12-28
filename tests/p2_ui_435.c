/*
 * Topic 435 regression tests:
 *  1. windowscodecs.dll: all 100+ IWIC*_Proxy / IPropertyBag2_Write_Proxy / WICCreateColorContext_Proxy
 *     / IEnumString_*_WIC_Proxy exports, full WIC proxy pipeline + double-arg ABI + NULL/bad-ptr safety.
 *  2. windowscodecsext.dll: WICCreateColorTransform_Proxy, IWICColorTransform_Initialize_Proxy, DllGetClassObject.
 *  3. shdocvw.dll: all 7 REAL-Wine exports + COM CLSID_InternetShortcut + DllGetVersion/DllCanUnloadNow.
 *  4. All 7 burned-down P2-1 stubs: dcomp!DCompositionCreateSurfaceHandle + CreateSurfaceFromHandle,
 *     dwmapi!DwmEnableMMCSS, and msctf!TF_{CheckThreadInputIdle,IsInMarshaling,ClearLangBarAddIns,CUASAppFix,InatExtractIcon}.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ===================================================================== 1. windowscodecs proxies */

static const char *const kWicProxyExports[] = {
    "IEnumString_Next_WIC_Proxy",
    "IEnumString_Reset_WIC_Proxy",
    "IPropertyBag2_Write_Proxy",
    "IWICBitmapClipper_Initialize_Proxy",
    "IWICBitmapCodecInfo_DoesSupportAnimation_Proxy",
    "IWICBitmapCodecInfo_DoesSupportLossless_Proxy",
    "IWICBitmapCodecInfo_DoesSupportMultiframe_Proxy",
    "IWICBitmapCodecInfo_GetContainerFormat_Proxy",
    "IWICBitmapCodecInfo_GetDeviceManufacturer_Proxy",
    "IWICBitmapCodecInfo_GetDeviceModels_Proxy",
    "IWICBitmapCodecInfo_GetFileExtensions_Proxy",
    "IWICBitmapCodecInfo_GetMimeTypes_Proxy",
    "IWICBitmapDecoder_CopyPalette_Proxy",
    "IWICBitmapDecoder_GetColorContexts_Proxy",
    "IWICBitmapDecoder_GetDecoderInfo_Proxy",
    "IWICBitmapDecoder_GetFrameCount_Proxy",
    "IWICBitmapDecoder_GetFrame_Proxy",
    "IWICBitmapDecoder_GetMetadataQueryReader_Proxy",
    "IWICBitmapDecoder_GetPreview_Proxy",
    "IWICBitmapDecoder_GetThumbnail_Proxy",
    "IWICBitmapEncoder_Commit_Proxy",
    "IWICBitmapEncoder_CreateNewFrame_Proxy",
    "IWICBitmapEncoder_GetEncoderInfo_Proxy",
    "IWICBitmapEncoder_GetMetadataQueryWriter_Proxy",
    "IWICBitmapEncoder_Initialize_Proxy",
    "IWICBitmapEncoder_SetPalette_Proxy",
    "IWICBitmapEncoder_SetThumbnail_Proxy",
    "IWICBitmapFlipRotator_Initialize_Proxy",
    "IWICBitmapFrameDecode_GetColorContexts_Proxy",
    "IWICBitmapFrameDecode_GetMetadataQueryReader_Proxy",
    "IWICBitmapFrameDecode_GetThumbnail_Proxy",
    "IWICBitmapFrameEncode_Commit_Proxy",
    "IWICBitmapFrameEncode_GetMetadataQueryWriter_Proxy",
    "IWICBitmapFrameEncode_Initialize_Proxy",
    "IWICBitmapFrameEncode_SetColorContexts_Proxy",
    "IWICBitmapFrameEncode_SetResolution_Proxy",
    "IWICBitmapFrameEncode_SetSize_Proxy",
    "IWICBitmapFrameEncode_SetThumbnail_Proxy",
    "IWICBitmapFrameEncode_WriteSource_Proxy",
    "IWICBitmapLock_GetDataPointer_STA_Proxy",
    "IWICBitmapLock_GetStride_Proxy",
    "IWICBitmapScaler_Initialize_Proxy",
    "IWICBitmapSource_CopyPalette_Proxy",
    "IWICBitmapSource_CopyPixels_Proxy",
    "IWICBitmapSource_GetPixelFormat_Proxy",
    "IWICBitmapSource_GetResolution_Proxy",
    "IWICBitmapSource_GetSize_Proxy",
    "IWICBitmap_Lock_Proxy",
    "IWICBitmap_SetPalette_Proxy",
    "IWICBitmap_SetResolution_Proxy",
    "IWICColorContext_InitializeFromMemory_Proxy",
    "IWICComponentFactory_CreateMetadataWriterFromReader_Proxy",
    "IWICComponentFactory_CreateQueryWriterFromBlockWriter_Proxy",
    "IWICComponentInfo_GetAuthor_Proxy",
    "IWICComponentInfo_GetCLSID_Proxy",
    "IWICComponentInfo_GetFriendlyName_Proxy",
    "IWICComponentInfo_GetSpecVersion_Proxy",
    "IWICComponentInfo_GetVersion_Proxy",
    "IWICFastMetadataEncoder_Commit_Proxy",
    "IWICFastMetadataEncoder_GetMetadataQueryWriter_Proxy",
    "IWICFormatConverter_Initialize_Proxy",
    "IWICImagingFactory_CreateBitmapClipper_Proxy",
    "IWICImagingFactory_CreateBitmapFlipRotator_Proxy",
    "IWICImagingFactory_CreateBitmapFromHBITMAP_Proxy",
    "IWICImagingFactory_CreateBitmapFromHICON_Proxy",
    "IWICImagingFactory_CreateBitmapFromMemory_Proxy",
    "IWICImagingFactory_CreateBitmapFromSource_Proxy",
    "IWICImagingFactory_CreateBitmapScaler_Proxy",
    "IWICImagingFactory_CreateBitmap_Proxy",
    "IWICImagingFactory_CreateComponentInfo_Proxy",
    "IWICImagingFactory_CreateDecoderFromFileHandle_Proxy",
    "IWICImagingFactory_CreateDecoderFromFilename_Proxy",
    "IWICImagingFactory_CreateDecoderFromStream_Proxy",
    "IWICImagingFactory_CreateEncoder_Proxy",
    "IWICImagingFactory_CreateFastMetadataEncoderFromDecoder_Proxy",
    "IWICImagingFactory_CreateFastMetadataEncoderFromFrameDecode_Proxy",
    "IWICImagingFactory_CreateFormatConverter_Proxy",
    "IWICImagingFactory_CreatePalette_Proxy",
    "IWICImagingFactory_CreateQueryWriterFromReader_Proxy",
    "IWICImagingFactory_CreateQueryWriter_Proxy",
    "IWICImagingFactory_CreateStream_Proxy",
    "IWICMetadataBlockReader_GetCount_Proxy",
    "IWICMetadataBlockReader_GetReaderByIndex_Proxy",
    "IWICMetadataQueryReader_GetContainerFormat_Proxy",
    "IWICMetadataQueryReader_GetEnumerator_Proxy",
    "IWICMetadataQueryReader_GetLocation_Proxy",
    "IWICMetadataQueryReader_GetMetadataByName_Proxy",
    "IWICMetadataQueryWriter_RemoveMetadataByName_Proxy",
    "IWICMetadataQueryWriter_SetMetadataByName_Proxy",
    "IWICPalette_GetColorCount_Proxy",
    "IWICPalette_GetColors_Proxy",
    "IWICPalette_GetType_Proxy",
    "IWICPalette_HasAlpha_Proxy",
    "IWICPalette_InitializeCustom_Proxy",
    "IWICPalette_InitializeFromBitmap_Proxy",
    "IWICPalette_InitializeFromPalette_Proxy",
    "IWICPalette_InitializePredefined_Proxy",
    "IWICPixelFormatInfo_GetBitsPerPixel_Proxy",
    "IWICPixelFormatInfo_GetChannelCount_Proxy",
    "IWICPixelFormatInfo_GetChannelMask_Proxy",
    "IWICStream_InitializeFromIStream_Proxy",
    "IWICStream_InitializeFromMemory_Proxy",
    "WICCreateColorContext_Proxy",
    "WICCreateImagingFactory_Proxy",
};

#define GET_FN(mod, name, sig) __typeof__((sig)0) p_##name = (sig)GetProcAddress(mod, #name); CHECK(p_##name != NULL, "missing export %s", #name)

static void test_wic_proxies(void)
{
    HMODULE hWic = LoadLibraryA("windowscodecs.dll");
    CHECK(hWic != NULL, "LoadLibrary(windowscodecs.dll) failed (%lu)", GetLastError());
    if (!hWic) return;

    for (size_t i = 0; i < sizeof(kWicProxyExports) / sizeof(kWicProxyExports[0]); i++) {
        FARPROC fp = GetProcAddress(hWic, kWicProxyExports[i]);
        CHECK(fp != NULL, "windowscodecs missing %s", kWicProxyExports[i]);
    }

    GET_FN(hWic, WICCreateImagingFactory_Proxy, HRESULT (WINAPI *)(UINT, IWICImagingFactory **));
    GET_FN(hWic, IWICImagingFactory_CreateBitmap_Proxy, HRESULT (WINAPI *)(IWICImagingFactory *, UINT, UINT, REFWICPixelFormatGUID, WICBitmapCreateCacheOption, IWICBitmap **));
    GET_FN(hWic, IWICBitmap_SetResolution_Proxy, HRESULT (WINAPI *)(IWICBitmap *, double, double));
    GET_FN(hWic, IWICBitmapSource_GetResolution_Proxy, HRESULT (WINAPI *)(IWICBitmapSource *, double *, double *));
    GET_FN(hWic, IWICBitmapSource_GetSize_Proxy, HRESULT (WINAPI *)(IWICBitmapSource *, UINT *, UINT *));
    GET_FN(hWic, IWICBitmapSource_GetPixelFormat_Proxy, HRESULT (WINAPI *)(IWICBitmapSource *, WICPixelFormatGUID *));
    GET_FN(hWic, IWICBitmap_Lock_Proxy, HRESULT (WINAPI *)(IWICBitmap *, const WICRect *, DWORD, IWICBitmapLock **));
    GET_FN(hWic, IWICBitmapLock_GetStride_Proxy, HRESULT (WINAPI *)(IWICBitmapLock *, UINT *));
    GET_FN(hWic, IWICBitmapLock_GetDataPointer_STA_Proxy, HRESULT (WINAPI *)(IWICBitmapLock *, UINT *, BYTE **));
    GET_FN(hWic, IWICBitmapSource_CopyPixels_Proxy, HRESULT (WINAPI *)(IWICBitmapSource *, const WICRect *, UINT, UINT, BYTE *));
    GET_FN(hWic, IWICImagingFactory_CreateFormatConverter_Proxy, HRESULT (WINAPI *)(IWICImagingFactory *, IWICFormatConverter **));
    GET_FN(hWic, IWICFormatConverter_Initialize_Proxy, HRESULT (WINAPI *)(IWICFormatConverter *, IWICBitmapSource *, REFWICPixelFormatGUID, WICBitmapDitherType, IWICPalette *, double, WICBitmapPaletteType));
    GET_FN(hWic, IWICImagingFactory_CreatePalette_Proxy, HRESULT (WINAPI *)(IWICImagingFactory *, IWICPalette **));
    GET_FN(hWic, IWICPalette_InitializeCustom_Proxy, HRESULT (WINAPI *)(IWICPalette *, WICColor *, UINT));
    GET_FN(hWic, IWICPalette_GetColorCount_Proxy, HRESULT (WINAPI *)(IWICPalette *, UINT *));
    GET_FN(hWic, IWICPalette_GetColors_Proxy, HRESULT (WINAPI *)(IWICPalette *, UINT, WICColor *, UINT *));
    GET_FN(hWic, IWICPalette_GetType_Proxy, HRESULT (WINAPI *)(IWICPalette *, WICBitmapPaletteType *));
    GET_FN(hWic, IWICPalette_HasAlpha_Proxy, HRESULT (WINAPI *)(IWICPalette *, BOOL *));
    GET_FN(hWic, IWICImagingFactory_CreateBitmapScaler_Proxy, HRESULT (WINAPI *)(IWICImagingFactory *, IWICBitmapScaler **));
    GET_FN(hWic, IWICBitmapScaler_Initialize_Proxy, HRESULT (WINAPI *)(IWICBitmapScaler *, IWICBitmapSource *, UINT, UINT, WICBitmapInterpolationMode));
    GET_FN(hWic, IWICImagingFactory_CreateBitmapClipper_Proxy, HRESULT (WINAPI *)(IWICImagingFactory *, IWICBitmapClipper **));
    GET_FN(hWic, IWICBitmapClipper_Initialize_Proxy, HRESULT (WINAPI *)(IWICBitmapClipper *, IWICBitmapSource *, const WICRect *));
    GET_FN(hWic, IWICImagingFactory_CreateBitmapFlipRotator_Proxy, HRESULT (WINAPI *)(IWICImagingFactory *, IWICBitmapFlipRotator **));
    GET_FN(hWic, IWICBitmapFlipRotator_Initialize_Proxy, HRESULT (WINAPI *)(IWICBitmapFlipRotator *, IWICBitmapSource *, WICBitmapTransformOptions));
    GET_FN(hWic, IWICImagingFactory_CreateStream_Proxy, HRESULT (WINAPI *)(IWICImagingFactory *, IWICStream **));
    GET_FN(hWic, IWICStream_InitializeFromMemory_Proxy, HRESULT (WINAPI *)(IWICStream *, BYTE *, DWORD));
    GET_FN(hWic, WICCreateColorContext_Proxy, HRESULT (WINAPI *)(IWICImagingFactory *, IWICColorContext **));
    GET_FN(hWic, IWICColorContext_InitializeFromMemory_Proxy, HRESULT (WINAPI *)(IWICColorContext *, const BYTE *, UINT));
    GET_FN(hWic, IWICImagingFactory_CreateComponentInfo_Proxy, HRESULT (WINAPI *)(IWICImagingFactory *, REFCLSID, IWICComponentInfo **));
    GET_FN(hWic, IWICComponentInfo_GetCLSID_Proxy, HRESULT (WINAPI *)(IWICComponentInfo *, CLSID *));
    GET_FN(hWic, IWICComponentInfo_GetFriendlyName_Proxy, HRESULT (WINAPI *)(IWICComponentInfo *, UINT, WCHAR *, UINT *));
    GET_FN(hWic, IWICPixelFormatInfo_GetBitsPerPixel_Proxy, HRESULT (WINAPI *)(IWICPixelFormatInfo *, UINT *));
    GET_FN(hWic, IWICPixelFormatInfo_GetChannelCount_Proxy, HRESULT (WINAPI *)(IWICPixelFormatInfo *, UINT *));
    GET_FN(hWic, IWICPixelFormatInfo_GetChannelMask_Proxy, HRESULT (WINAPI *)(IWICPixelFormatInfo *, UINT, UINT, BYTE *, UINT *));
    GET_FN(hWic, IWICImagingFactory_CreateEncoder_Proxy, HRESULT (WINAPI *)(IWICImagingFactory *, REFGUID, const GUID *, IWICBitmapEncoder **));
    GET_FN(hWic, IWICBitmapEncoder_Initialize_Proxy, HRESULT (WINAPI *)(IWICBitmapEncoder *, IStream *, WICBitmapEncoderCacheOption));
    GET_FN(hWic, IWICBitmapEncoder_CreateNewFrame_Proxy, HRESULT (WINAPI *)(IWICBitmapEncoder *, IWICBitmapFrameEncode **, IPropertyBag2 **));
    GET_FN(hWic, IWICBitmapEncoder_Commit_Proxy, HRESULT (WINAPI *)(IWICBitmapEncoder *));
    GET_FN(hWic, IWICBitmapEncoder_GetEncoderInfo_Proxy, HRESULT (WINAPI *)(IWICBitmapEncoder *, IWICBitmapEncoderInfo **));
    GET_FN(hWic, IWICBitmapCodecInfo_DoesSupportLossless_Proxy, HRESULT (WINAPI *)(IWICBitmapCodecInfo *, BOOL *));
    GET_FN(hWic, IWICBitmapCodecInfo_GetContainerFormat_Proxy, HRESULT (WINAPI *)(IWICBitmapCodecInfo *, GUID *));
    GET_FN(hWic, IWICBitmapFrameEncode_Initialize_Proxy, HRESULT (WINAPI *)(IWICBitmapFrameEncode *, IPropertyBag2 *));
    GET_FN(hWic, IWICBitmapFrameEncode_SetSize_Proxy, HRESULT (WINAPI *)(IWICBitmapFrameEncode *, UINT, UINT));
    GET_FN(hWic, IWICBitmapFrameEncode_SetResolution_Proxy, HRESULT (WINAPI *)(IWICBitmapFrameEncode *, double, double));
    GET_FN(hWic, IWICBitmapFrameEncode_WriteSource_Proxy, HRESULT (WINAPI *)(IWICBitmapFrameEncode *, IWICBitmapSource *, WICRect *));
    GET_FN(hWic, IWICBitmapFrameEncode_Commit_Proxy, HRESULT (WINAPI *)(IWICBitmapFrameEncode *));
    GET_FN(hWic, IWICImagingFactory_CreateDecoderFromStream_Proxy, HRESULT (WINAPI *)(IWICImagingFactory *, IStream *, const GUID *, WICDecodeOptions, IWICBitmapDecoder **));
    GET_FN(hWic, IWICBitmapDecoder_GetFrameCount_Proxy, HRESULT (WINAPI *)(IWICBitmapDecoder *, UINT *));
    GET_FN(hWic, IWICBitmapDecoder_GetFrame_Proxy, HRESULT (WINAPI *)(IWICBitmapDecoder *, UINT, IWICBitmapFrameDecode **));
    GET_FN(hWic, IWICImagingFactory_CreateQueryWriter_Proxy, HRESULT (WINAPI *)(IWICImagingFactory *, REFGUID, const GUID *, IWICMetadataQueryWriter **));
    GET_FN(hWic, IWICMetadataQueryWriter_SetMetadataByName_Proxy, HRESULT (WINAPI *)(IWICMetadataQueryWriter *, LPCWSTR, const PROPVARIANT *));
    GET_FN(hWic, IWICMetadataQueryReader_GetMetadataByName_Proxy, HRESULT (WINAPI *)(IWICMetadataQueryReader *, LPCWSTR, PROPVARIANT *));
    GET_FN(hWic, IWICMetadataQueryReader_GetEnumerator_Proxy, HRESULT (WINAPI *)(IWICMetadataQueryReader *, IEnumString **));
    GET_FN(hWic, IWICMetadataQueryWriter_RemoveMetadataByName_Proxy, HRESULT (WINAPI *)(IWICMetadataQueryWriter *, LPCWSTR));
    GET_FN(hWic, IEnumString_Next_WIC_Proxy, HRESULT (WINAPI *)(IEnumString *, ULONG, LPOLESTR *, ULONG *));
    GET_FN(hWic, IEnumString_Reset_WIC_Proxy, HRESULT (WINAPI *)(IEnumString *));

    /* Safety checks: NULL iface & NULL out must fail cleanly without crashing */
    CHECK(p_WICCreateImagingFactory_Proxy(WINCODEC_SDK_VERSION, NULL) == E_INVALIDARG, "null out factory");
    CHECK(p_IWICBitmapSource_GetSize_Proxy(NULL, NULL, NULL) == E_INVALIDARG, "null iface GetSize");
    CHECK(p_IWICBitmap_SetResolution_Proxy(NULL, 72.0, 72.0) == E_INVALIDARG, "null iface SetResolution");
    CHECK(p_IWICFormatConverter_Initialize_Proxy(NULL, NULL, &GUID_WICPixelFormat32bppBGRA, 0, NULL, 0.0, 0) == E_INVALIDARG, "null iface FormatConverter");

    IWICImagingFactory *fac = NULL;
    HRESULT hr = p_WICCreateImagingFactory_Proxy(WINCODEC_SDK_VERSION, &fac);
    CHECK(hr == S_OK && fac != NULL, "WICCreateImagingFactory_Proxy hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    /* Bitmap + resolution (double ABI!) + lock + copy */
    IWICBitmap *bmp = NULL;
    hr = p_IWICImagingFactory_CreateBitmap_Proxy(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bmp);
    CHECK(hr == S_OK && bmp != NULL, "CreateBitmap_Proxy hr=0x%lx", (unsigned long)hr);

    hr = p_IWICBitmap_SetResolution_Proxy(bmp, 144.5, 288.25);
    CHECK(hr == S_OK, "SetResolution_Proxy hr=0x%lx", (unsigned long)hr);
    double dx = 0.0, dy = 0.0;
    hr = p_IWICBitmapSource_GetResolution_Proxy((IWICBitmapSource *)bmp, &dx, &dy);
    CHECK(hr == S_OK && dx == 144.5 && dy == 288.25, "GetResolution_Proxy hr=0x%lx dx=%f dy=%f", (unsigned long)hr, dx, dy);

    UINT w = 0, h = 0;
    hr = p_IWICBitmapSource_GetSize_Proxy((IWICBitmapSource *)bmp, &w, &h);
    CHECK(hr == S_OK && w == 4 && h == 4, "GetSize_Proxy hr=0x%lx %ux%u", (unsigned long)hr, w, h);

    IWICBitmapLock *lock = NULL;
    hr = p_IWICBitmap_Lock_Proxy(bmp, NULL, WICBitmapLockWrite, &lock);
    CHECK(hr == S_OK && lock != NULL, "Bitmap_Lock_Proxy hr=0x%lx", (unsigned long)hr);
    if (lock) {
        UINT stride = 0, cb = 0;
        BYTE *ptr = NULL;
        CHECK(p_IWICBitmapLock_GetStride_Proxy(lock, &stride) == S_OK && stride == 16, "GetStride_Proxy stride=%u", stride);
        CHECK(p_IWICBitmapLock_GetDataPointer_STA_Proxy(lock, &cb, &ptr) == S_OK && cb >= 64 && ptr != NULL, "GetDataPointer_STA_Proxy cb=%u", cb);
        if (ptr && cb >= 64) {
            for (UINT i = 0; i < 64; i += 4) {
                ptr[i + 0] = 0x10; ptr[i + 1] = 0x20; ptr[i + 2] = 0x30; ptr[i + 3] = 0xFF;
            }
        }
        IWICBitmapLock_Release(lock);
    }

    BYTE px[64] = {0};
    hr = p_IWICBitmapSource_CopyPixels_Proxy((IWICBitmapSource *)bmp, NULL, 16, sizeof(px), px);
    CHECK(hr == S_OK && px[0] == 0x10 && px[1] == 0x20 && px[2] == 0x30 && px[3] == 0xFF, "CopyPixels_Proxy hr=0x%lx", (unsigned long)hr);

    /* FormatConverter (double alphaThresholdPercent ABI test!) */
    IWICFormatConverter *conv = NULL;
    CHECK(p_IWICImagingFactory_CreateFormatConverter_Proxy(fac, &conv) == S_OK && conv != NULL, "CreateFormatConverter_Proxy");
    if (conv) {
        hr = p_IWICFormatConverter_Initialize_Proxy(conv, (IWICBitmapSource *)bmp, &GUID_WICPixelFormat24bppBGR,
                                                    WICBitmapDitherTypeNone, NULL, 0.5, WICBitmapPaletteTypeCustom);
        CHECK(hr == S_OK, "FormatConverter_Initialize_Proxy hr=0x%lx", (unsigned long)hr);
        GUID fmt;
        CHECK(p_IWICBitmapSource_GetPixelFormat_Proxy((IWICBitmapSource *)conv, &fmt) == S_OK &&
              IsEqualGUID(&fmt, &GUID_WICPixelFormat24bppBGR), "converted format mismatch");
        IWICFormatConverter_Release(conv);
    }

    /* Palette proxies */
    IWICPalette *pal = NULL;
    CHECK(p_IWICImagingFactory_CreatePalette_Proxy(fac, &pal) == S_OK && pal != NULL, "CreatePalette_Proxy");
    if (pal) {
        WICColor cols[2] = { 0x80112233u, 0xFF445566u };
        CHECK(p_IWICPalette_InitializeCustom_Proxy(pal, cols, 2) == S_OK, "Palette_InitializeCustom_Proxy");
        UINT cnt = 0, got = 0;
        WICColor out_cols[2] = {0};
        WICBitmapPaletteType ptype = 99;
        BOOL has_alpha = FALSE;
        CHECK(p_IWICPalette_GetColorCount_Proxy(pal, &cnt) == S_OK && cnt == 2, "GetColorCount_Proxy=%u", cnt);
        CHECK(p_IWICPalette_GetColors_Proxy(pal, 2, out_cols, &got) == S_OK && got == 2 && out_cols[1] == 0xFF445566u, "GetColors_Proxy");
        CHECK(p_IWICPalette_GetType_Proxy(pal, &ptype) == S_OK && ptype == WICBitmapPaletteTypeCustom, "GetType_Proxy");
        CHECK(p_IWICPalette_HasAlpha_Proxy(pal, &has_alpha) == S_OK && has_alpha == TRUE, "HasAlpha_Proxy");
        IWICPalette_Release(pal);
    }

    /* Scaler, Clipper, FlipRotator proxies */
    IWICBitmapScaler *scaler = NULL;
    CHECK(p_IWICImagingFactory_CreateBitmapScaler_Proxy(fac, &scaler) == S_OK && scaler != NULL, "CreateBitmapScaler_Proxy");
    if (scaler) {
        CHECK(p_IWICBitmapScaler_Initialize_Proxy(scaler, (IWICBitmapSource *)bmp, 2, 2, WICBitmapInterpolationModeNearestNeighbor) == S_OK, "Scaler_Initialize_Proxy");
        UINT sw = 0, sh = 0;
        CHECK(p_IWICBitmapSource_GetSize_Proxy((IWICBitmapSource *)scaler, &sw, &sh) == S_OK && sw == 2 && sh == 2, "scaled size");
        IWICBitmapScaler_Release(scaler);
    }
    IWICBitmapClipper *clipper = NULL;
    CHECK(p_IWICImagingFactory_CreateBitmapClipper_Proxy(fac, &clipper) == S_OK && clipper != NULL, "CreateBitmapClipper_Proxy");
    if (clipper) {
        WICRect rc = { 1, 1, 2, 2 };
        CHECK(p_IWICBitmapClipper_Initialize_Proxy(clipper, (IWICBitmapSource *)bmp, &rc) == S_OK, "Clipper_Initialize_Proxy");
        IWICBitmapClipper_Release(clipper);
    }
    IWICBitmapFlipRotator *rot = NULL;
    CHECK(p_IWICImagingFactory_CreateBitmapFlipRotator_Proxy(fac, &rot) == S_OK && rot != NULL, "CreateBitmapFlipRotator_Proxy");
    if (rot) {
        CHECK(p_IWICBitmapFlipRotator_Initialize_Proxy(rot, (IWICBitmapSource *)bmp, WICBitmapTransformRotate90) == S_OK, "FlipRotator_Initialize_Proxy");
        IWICBitmapFlipRotator_Release(rot);
    }

    /* PixelFormatInfo + ComponentInfo proxies */
    IWICComponentInfo *cinfo = NULL;
    CHECK(p_IWICImagingFactory_CreateComponentInfo_Proxy(fac, &GUID_WICPixelFormat32bppBGRA, &cinfo) == S_OK && cinfo != NULL, "CreateComponentInfo_Proxy");
    if (cinfo) {
        CLSID clsid;
        UINT actual = 0;
        WCHAR fname[128] = {0};
        CHECK(p_IWICComponentInfo_GetCLSID_Proxy(cinfo, &clsid) == S_OK && IsEqualGUID(&clsid, &GUID_WICPixelFormat32bppBGRA), "GetCLSID_Proxy");
        CHECK(p_IWICComponentInfo_GetFriendlyName_Proxy(cinfo, 128, fname, &actual) == S_OK && actual > 1, "GetFriendlyName_Proxy");
        IWICPixelFormatInfo *pfi = NULL;
        if (SUCCEEDED(IWICComponentInfo_QueryInterface(cinfo, &IID_IWICPixelFormatInfo, (void **)&pfi)) && pfi) {
            UINT bpp = 0, ch = 0, mask_cb = 0;
            BYTE mask[4] = {0};
            CHECK(p_IWICPixelFormatInfo_GetBitsPerPixel_Proxy(pfi, &bpp) == S_OK && bpp == 32, "GetBitsPerPixel_Proxy=%u", bpp);
            CHECK(p_IWICPixelFormatInfo_GetChannelCount_Proxy(pfi, &ch) == S_OK && ch == 4, "GetChannelCount_Proxy=%u", ch);
            CHECK(p_IWICPixelFormatInfo_GetChannelMask_Proxy(pfi, 0, 4, mask, &mask_cb) == S_OK && mask_cb == 4, "GetChannelMask_Proxy");
            IWICPixelFormatInfo_Release(pfi);
        }
        IWICComponentInfo_Release(cinfo);
    }

    /* PNG Encode -> Decode round-trip via proxies (including WriteSource_Proxy zero-rect coercion!) */
    IStream *memstm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &memstm);
    CHECK(hr == S_OK && memstm != NULL, "CreateStreamOnHGlobal hr=0x%lx", (unsigned long)hr);
    if (memstm) {
        IWICBitmapEncoder *enc = NULL;
        CHECK(p_IWICImagingFactory_CreateEncoder_Proxy(fac, &GUID_ContainerFormatPng, NULL, &enc) == S_OK && enc != NULL, "CreateEncoder_Proxy");
        if (enc) {
            IWICBitmapEncoderInfo *einfo = NULL;
            if (SUCCEEDED(p_IWICBitmapEncoder_GetEncoderInfo_Proxy(enc, &einfo)) && einfo) {
                BOOL lossless = FALSE;
                GUID cfmt;
                CHECK(p_IWICBitmapCodecInfo_DoesSupportLossless_Proxy((IWICBitmapCodecInfo *)einfo, &lossless) == S_OK && lossless == TRUE, "PNG lossless");
                CHECK(p_IWICBitmapCodecInfo_GetContainerFormat_Proxy((IWICBitmapCodecInfo *)einfo, &cfmt) == S_OK &&
                      IsEqualGUID(&cfmt, &GUID_ContainerFormatPng), "PNG container format");
                IWICBitmapEncoderInfo_Release(einfo);
            }
            CHECK(p_IWICBitmapEncoder_Initialize_Proxy(enc, memstm, WICBitmapEncoderNoCache) == S_OK, "Encoder_Initialize_Proxy");
            IWICBitmapFrameEncode *fe = NULL;
            IPropertyBag2 *bag = NULL;
            CHECK(p_IWICBitmapEncoder_CreateNewFrame_Proxy(enc, &fe, &bag) == S_OK && fe != NULL, "CreateNewFrame_Proxy");
            if (fe) {
                CHECK(p_IWICBitmapFrameEncode_Initialize_Proxy(fe, bag) == S_OK, "FrameEncode_Initialize_Proxy");
                CHECK(p_IWICBitmapFrameEncode_SetSize_Proxy(fe, 4, 4) == S_OK, "FrameEncode_SetSize_Proxy");
                CHECK(p_IWICBitmapFrameEncode_SetResolution_Proxy(fe, 96.0, 96.0) == S_OK, "FrameEncode_SetResolution_Proxy");
                /* Zero-sized rect must be coerced to NULL by WriteSource_Proxy, matching Windows! */
                WICRect empty_rc = { 0, 0, 0, 0 };
                hr = p_IWICBitmapFrameEncode_WriteSource_Proxy(fe, (IWICBitmapSource *)bmp, &empty_rc);
                CHECK(hr == S_OK, "WriteSource_Proxy(0x0 rect) hr=0x%lx", (unsigned long)hr);
                CHECK(p_IWICBitmapFrameEncode_Commit_Proxy(fe) == S_OK, "FrameEncode_Commit_Proxy");
                IWICBitmapFrameEncode_Release(fe);
            }
            if (bag) IPropertyBag2_Release(bag);
            CHECK(p_IWICBitmapEncoder_Commit_Proxy(enc) == S_OK, "Encoder_Commit_Proxy");
            IWICBitmapEncoder_Release(enc);

            LARGE_INTEGER zero = {0};
            IStream_Seek(memstm, zero, STREAM_SEEK_SET, NULL);
            IWICBitmapDecoder *dec = NULL;
            hr = p_IWICImagingFactory_CreateDecoderFromStream_Proxy(fac, memstm, NULL, WICDecodeMetadataCacheOnDemand, &dec);
            CHECK(hr == S_OK && dec != NULL, "CreateDecoderFromStream_Proxy hr=0x%lx", (unsigned long)hr);
            if (dec) {
                UINT fcnt = 0;
                CHECK(p_IWICBitmapDecoder_GetFrameCount_Proxy(dec, &fcnt) == S_OK && fcnt == 1, "GetFrameCount_Proxy=%u", fcnt);
                IWICBitmapFrameDecode *fd = NULL;
                CHECK(p_IWICBitmapDecoder_GetFrame_Proxy(dec, 0, &fd) == S_OK && fd != NULL, "GetFrame_Proxy");
                if (fd) {
                    UINT dw = 0, dh = 0;
                    CHECK(p_IWICBitmapSource_GetSize_Proxy((IWICBitmapSource *)fd, &dw, &dh) == S_OK && dw == 4 && dh == 4, "decoded size %ux%u", dw, dh);
                    IWICBitmapFrameDecode_Release(fd);
                }
                IWICBitmapDecoder_Release(dec);
            }
        }
        IStream_Release(memstm);
    }

    /* Metadata query writer/reader + IEnumString WIC proxies. A metadata format, not a container: for
     * GUID_ContainerFormatPng Windows makes the Unknown handler, which takes only a blob at "/" (E_INVALIDARG
     * for a named value, WINCODEC_ERR_UNSUPPORTEDOPERATION for a removal). An IFD takes tags by id. */
    IWICMetadataQueryWriter *qw = NULL;
    hr = p_IWICImagingFactory_CreateQueryWriter_Proxy(fac, &GUID_MetadataFormatIfd, NULL, &qw);
    CHECK(hr == S_OK && qw != NULL, "CreateQueryWriter_Proxy hr=0x%lx", (unsigned long)hr);
    if (qw) {
        PROPVARIANT pv, out_pv;
        memset(&pv, 0, sizeof(pv));
        memset(&out_pv, 0, sizeof(out_pv));
        pv.vt = VT_UI4;
        pv.ulVal = 0x12345678u;
        CHECK(p_IWICMetadataQueryWriter_SetMetadataByName_Proxy(qw, L"/{ushort=4660}", &pv) == S_OK, "SetMetadataByName_Proxy");
        CHECK(p_IWICMetadataQueryReader_GetMetadataByName_Proxy((IWICMetadataQueryReader *)qw, L"/{ushort=4660}", &out_pv) == S_OK &&
              out_pv.vt == VT_UI4 && out_pv.ulVal == 0x12345678u, "GetMetadataByName_Proxy");
        IEnumString *es = NULL;
        CHECK(p_IWICMetadataQueryReader_GetEnumerator_Proxy((IWICMetadataQueryReader *)qw, &es) == S_OK && es != NULL, "GetEnumerator_Proxy");
        if (es) {
            LPOLESTR s = NULL;
            ULONG fetched = 0;
            CHECK(p_IEnumString_Next_WIC_Proxy(es, 1, &s, &fetched) == S_OK && fetched == 1 && s != NULL, "IEnumString_Next_WIC_Proxy");
            if (s) CoTaskMemFree(s);
            CHECK(p_IEnumString_Reset_WIC_Proxy(es) == S_OK, "IEnumString_Reset_WIC_Proxy");
            IEnumString_Release(es);
        }
        CHECK(p_IWICMetadataQueryWriter_RemoveMetadataByName_Proxy(qw, L"/{ushort=4660}") == S_OK, "RemoveMetadataByName_Proxy");
        IWICMetadataQueryWriter_Release(qw);
    }

    /* Stream & ColorContext proxies */
    IWICStream *wstm = NULL;
    BYTE rawbuf[16] = { 1, 2, 3, 4 };
    CHECK(p_IWICImagingFactory_CreateStream_Proxy(fac, &wstm) == S_OK && wstm != NULL, "CreateStream_Proxy");
    if (wstm) {
        CHECK(p_IWICStream_InitializeFromMemory_Proxy(wstm, rawbuf, sizeof(rawbuf)) == S_OK, "Stream_InitializeFromMemory_Proxy");
        IWICStream_Release(wstm);
    }
    IWICColorContext *cctx = NULL;
    CHECK(p_WICCreateColorContext_Proxy(fac, &cctx) == S_OK && cctx != NULL, "WICCreateColorContext_Proxy");
    if (cctx) {
        BYTE icc[16] = { 0, 0, 0, 16 };
        CHECK(p_IWICColorContext_InitializeFromMemory_Proxy(cctx, icc, sizeof(icc)) == S_OK, "ColorContext_InitializeFromMemory_Proxy");
        IWICColorContext_Release(cctx);
    }

    IWICBitmap_Release(bmp);
    IWICImagingFactory_Release(fac);
}

/* ===================================================================== 2. windowscodecsext.dll */

static void test_windowscodecsext(void)
{
    HMODULE hExt = LoadLibraryA("windowscodecsext.dll");
    CHECK(hExt != NULL, "LoadLibrary(windowscodecsext.dll) failed (%lu)", GetLastError());
    if (!hExt) return;

    GET_FN(hExt, WICCreateColorTransform_Proxy, HRESULT (WINAPI *)(IWICColorTransform **));
    GET_FN(hExt, IWICColorTransform_Initialize_Proxy, HRESULT (WINAPI *)(IWICColorTransform *, IWICBitmapSource *, IWICColorContext *, IWICColorContext *, REFWICPixelFormatGUID));
    GET_FN(hExt, DllGetClassObject, HRESULT (WINAPI *)(REFCLSID, REFIID, void **));

    CHECK(p_WICCreateColorTransform_Proxy(NULL) == E_INVALIDARG, "WICCreateColorTransform_Proxy(NULL)");
    CHECK(p_IWICColorTransform_Initialize_Proxy(NULL, NULL, NULL, NULL, &GUID_WICPixelFormat24bppBGR) == E_INVALIDARG, "ColorTransform_Initialize(NULL)");

    /* Must work even before CoInitializeEx! */
    IWICColorTransform *ct = NULL;
    HRESULT hr = p_WICCreateColorTransform_Proxy(&ct);
    CHECK(hr == S_OK && ct != NULL, "WICCreateColorTransform_Proxy hr=0x%lx", (unsigned long)hr);
    if (ct) {
        HMODULE hWic = GetModuleHandleA("windowscodecs.dll");
        HRESULT (WINAPI *pCreateFac)(UINT, IWICImagingFactory **) =
            (HRESULT (WINAPI *)(UINT, IWICImagingFactory **))GetProcAddress(hWic, "WICCreateImagingFactory_Proxy");
        IWICImagingFactory *fac = NULL;
        if (pCreateFac && SUCCEEDED(pCreateFac(WINCODEC_SDK_VERSION, &fac)) && fac) {
            IWICBitmap *bmp = NULL;
            IWICColorContext *c1 = NULL, *c2 = NULL;
            IWICImagingFactory_CreateBitmap(fac, 2, 2, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bmp);
            IWICImagingFactory_CreateColorContext(fac, &c1);
            IWICImagingFactory_CreateColorContext(fac, &c2);
            hr = p_IWICColorTransform_Initialize_Proxy(ct, (IWICBitmapSource *)bmp, c1, c2, &GUID_WICPixelFormat24bppBGR);
            CHECK(hr == S_OK, "IWICColorTransform_Initialize_Proxy hr=0x%lx", (unsigned long)hr);
            GUID fmt;
            CHECK(IWICColorTransform_GetPixelFormat(ct, &fmt) == S_OK && IsEqualGUID(&fmt, &GUID_WICPixelFormat24bppBGR), "CT format");
            if (c1) IWICColorContext_Release(c1);
            if (c2) IWICColorContext_Release(c2);
            if (bmp) IWICBitmap_Release(bmp);
            IWICImagingFactory_Release(fac);
        }
        IWICColorTransform_Release(ct);
    }

    /* Win11 26100: CLSID_WICImagingFactory is hosted by windowscodecs.dll, not windowscodecsext.dll (#7003). */
    IClassFactory *cf = NULL;
    CHECK(p_DllGetClassObject(&CLSID_WICImagingFactory, &IID_IClassFactory, (void **)&cf) == CLASS_E_CLASSNOTAVAILABLE && cf == NULL, "wcext DllGetClassObject rejects WICImagingFactory");
    {
        HMODULE hWic = GetModuleHandleA("windowscodecs.dll");
        HRESULT (WINAPI *pWicGco)(REFCLSID, REFIID, void **) = hWic ?
            (HRESULT (WINAPI *)(REFCLSID, REFIID, void **))GetProcAddress(hWic, "DllGetClassObject") : NULL;
        CHECK(pWicGco && pWicGco(&CLSID_WICImagingFactory, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL, "wic DllGetClassObject serves WICImagingFactory");
        if (cf) { IClassFactory_Release(cf); cf = NULL; }
    }
    const GUID zero_guid = {0};
    CHECK(p_DllGetClassObject(&zero_guid, &IID_IClassFactory, (void **)&cf) == CLASS_E_CLASSNOTAVAILABLE, "wcext unknown CLSID");
}

/* ===================================================================== 3. shdocvw.dll */

DEFINE_GUID(TEST_CLSID_InternetShortcut, 0xfbf23b40, 0xe3f0, 0x101b, 0x84, 0x88, 0x00, 0xaa, 0x00, 0x3e, 0x56, 0xf8);
DEFINE_GUID(TEST_IID_IUniformResourceLocatorW, 0xcabb0da0, 0xda57, 0x11cf, 0x99, 0x74, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x62);

typedef struct IUrlW IUrlW;
typedef struct IUrlWVtbl {
    HRESULT (WINAPI *QueryInterface)(IUrlW *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IUrlW *);
    ULONG (WINAPI *Release)(IUrlW *);
    HRESULT (WINAPI *SetURL)(IUrlW *, LPCWSTR, DWORD);
    HRESULT (WINAPI *GetURL)(IUrlW *, LPWSTR *);
    HRESULT (WINAPI *InvokeCommand)(IUrlW *, void *);
} IUrlWVtbl;
struct IUrlW { const IUrlWVtbl *lpVtbl; };

static void test_shdocvw(void)
{
    HMODULE hSh = LoadLibraryA("shdocvw.dll");
    CHECK(hSh != NULL, "LoadLibrary(shdocvw.dll) failed (%lu)", GetLastError());
    if (!hSh) return;

    GET_FN(hSh, DllCanUnloadNow, HRESULT (WINAPI *)(void));
    GET_FN(hSh, DllGetClassObject, HRESULT (WINAPI *)(REFCLSID, REFIID, void **));
    GET_FN(hSh, DllGetVersion, HRESULT (WINAPI *)(DLLVERSIONINFO *));
    GET_FN(hSh, DllInstall, HRESULT (WINAPI *)(BOOL, LPCWSTR));
    GET_FN(hSh, DllRegisterServer, HRESULT (WINAPI *)(void));
    GET_FN(hSh, DllUnregisterServer, HRESULT (WINAPI *)(void));
    GET_FN(hSh, DoFileDownload, BOOL (WINAPI *)(LPWSTR));
    GET_FN(hSh, DoOrganizeFavDlg, BOOL (WINAPI *)(HWND, LPCSTR));
    GET_FN(hSh, DoOrganizeFavDlgW, BOOL (WINAPI *)(HWND, LPCWSTR));
    GET_FN(hSh, ImportPrivacySettings, BOOL (WINAPI *)(LPCWSTR, BOOL *, BOOL *));
    GET_FN(hSh, InstallReg_RunDLL, void (WINAPI *)(HWND, HINSTANCE, LPCSTR, INT));
    GET_FN(hSh, OpenURL, void (WINAPI *)(HWND, HINSTANCE, LPCSTR, int));
    GET_FN(hSh, SetQueryNetSessionCount, DWORD (WINAPI *)(DWORD));

    /* DllGetVersion */
    DLLVERSIONINFO dvi = { sizeof(dvi) };
    CHECK(p_DllGetVersion(&dvi) == S_OK && dvi.dwMajorVersion == 6 && dvi.dwPlatformID == 2, "DllGetVersion");
    DLLVERSIONINFO bad_dvi = { 4 };
    CHECK(p_DllGetVersion(&bad_dvi) == E_INVALIDARG, "DllGetVersion bad cbSize");
    CHECK(p_DllRegisterServer() == S_OK && p_DllUnregisterServer() == S_OK && p_DllInstall(TRUE, L"") == S_OK, "DllReg/Install");
    CHECK(p_DllCanUnloadNow() == S_OK, "DllCanUnloadNow idle");

    /* SetQueryNetSessionCount: query / increment / decrement / no underflow */
    CHECK(p_SetQueryNetSessionCount(0) == 0, "net session initial");
    CHECK(p_SetQueryNetSessionCount(1) == 1, "net session inc 1");
    CHECK(p_SetQueryNetSessionCount(1) == 2, "net session inc 2");
    CHECK(p_SetQueryNetSessionCount(0) == 2, "net session query 2");
    CHECK(p_SetQueryNetSessionCount(2) == 1, "net session dec 1");
    CHECK(p_SetQueryNetSessionCount(2) == 0, "net session dec 0");
    CHECK(p_SetQueryNetSessionCount(2) == 0, "net session no underflow");

    /* ImportPrivacySettings: missing file, valid XML, non-XML */
    BOOL g = TRUE, s = TRUE;
    CHECK(!p_ImportPrivacySettings(NULL, &g, &s) && !g && !s, "ImportPrivacySettings(NULL)");
    g = TRUE; s = TRUE;
    CHECK(!p_ImportPrivacySettings(L"C:\\nonexistent_privacy_435.xml", &g, &s) && !g && !s, "ImportPrivacySettings missing");

    WCHAR tmp_dir[MAX_PATH], xml_path[MAX_PATH], bad_path[MAX_PATH], url_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(xml_path, L"%sp2_435_priv.xml", tmp_dir);
    wsprintfW(bad_path, L"%sp2_435_bad.txt", tmp_dir);
    wsprintfW(url_path, L"%sp2_435_test.url", tmp_dir);

    HANDLE hf = CreateFileW(xml_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        const char *xml = "<MSIEPrivacySettings><alwaysAllowSessionCookies>yes</alwaysAllowSessionCookies><site domain=\"example.com\"/></MSIEPrivacySettings>";
        DWORD wr = 0;
        WriteFile(hf, xml, (DWORD)strlen(xml), &wr, NULL);
        CloseHandle(hf);
    }
    g = TRUE; s = TRUE;
    CHECK(p_ImportPrivacySettings(xml_path, &g, &s) == TRUE && g == TRUE && s == TRUE, "ImportPrivacySettings valid XML");

    hf = CreateFileW(bad_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        const char *txt = "not xml at all";
        DWORD wr = 0;
        WriteFile(hf, txt, (DWORD)strlen(txt), &wr, NULL);
        CloseHandle(hf);
    }
    g = TRUE; s = TRUE;
    CHECK(p_ImportPrivacySettings(bad_path, &g, &s) == FALSE && g == FALSE && s == FALSE, "ImportPrivacySettings non-XML");

    /* Win11 26100 (sweep102 fuzz.s102_com_proxy_misc.061): CLSID_InternetShortcut is hosted in ieframe.dll
     * and shdocvw!DllGetClassObject returns 0x80070002 (ERROR_FILE_NOT_FOUND); CoCreateInstance succeeds. */
    IClassFactory *cf = NULL;
    HRESULT hr = p_DllGetClassObject(&TEST_CLSID_InternetShortcut, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && cf == NULL, "shdocvw DllGetClassObject(InternetShortcut) hr=0x%lx", (unsigned long)hr);
    {
        HRESULT hr_co = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        IUrlW *u = NULL;
        hr = CoCreateInstance(&TEST_CLSID_InternetShortcut, NULL, CLSCTX_INPROC_SERVER, &TEST_IID_IUniformResourceLocatorW, (void **)&u);
        CHECK(hr == S_OK && u != NULL, "CoCreateInstance(IUniformResourceLocatorW) hr=0x%lx", (unsigned long)hr);
        if (u) {
            CHECK(p_DllCanUnloadNow() == S_FALSE, "DllCanUnloadNow active");
            CHECK(u->lpVtbl->SetURL(u, L"https://example.org/titania", 0) == S_OK, "SetURL");
            LPWSTR got_url = NULL;
            CHECK(u->lpVtbl->GetURL(u, &got_url) == S_OK && got_url && wcscmp(got_url, L"https://example.org/titania") == 0, "GetURL");
            if (got_url) CoTaskMemFree(got_url);

            IPersistFile *pf = NULL;
            CHECK(u->lpVtbl->QueryInterface(u, &IID_IPersistFile, (void **)&pf) == S_OK && pf != NULL, "QI IPersistFile");
            if (pf) {
                CHECK(IPersistFile_Save(pf, url_path, TRUE) == S_OK, "IPersistFile::Save");
                IPersistFile_Release(pf);
            }
            u->lpVtbl->Release(u);

            /* Reload into a fresh shortcut instance */
            IUrlW *u2 = NULL;
            if (SUCCEEDED(CoCreateInstance(&TEST_CLSID_InternetShortcut, NULL, CLSCTX_INPROC_SERVER, &TEST_IID_IUniformResourceLocatorW, (void **)&u2)) && u2) {
                IPersistFile *pf2 = NULL;
                if (SUCCEEDED(u2->lpVtbl->QueryInterface(u2, &IID_IPersistFile, (void **)&pf2)) && pf2) {
                    CHECK(IPersistFile_Load(pf2, url_path, 0) == S_OK, "IPersistFile::Load");
                    LPWSTR loaded_url = NULL;
                    CHECK(u2->lpVtbl->GetURL(u2, &loaded_url) == S_OK && loaded_url &&
                          wcscmp(loaded_url, L"https://example.org/titania") == 0, "loaded URL match");
                    if (loaded_url) CoTaskMemFree(loaded_url);
                    IPersistFile_Release(pf2);
                }
                u2->lpVtbl->Release(u2);
            }
        }
        if (SUCCEEDED(hr_co)) CoUninitialize();
    }
    CHECK(p_DllCanUnloadNow() == S_OK, "DllCanUnloadNow after release");
    /* Server isolation: unrelated CLSID must return CLASS_E_CLASSNOTAVAILABLE */
    cf = NULL;
    CHECK(p_DllGetClassObject(&CLSID_WICImagingFactory, &IID_IClassFactory, (void **)&cf) == CLASS_E_CLASSNOTAVAILABLE && cf == NULL,
          "shdocvw DllGetClassObject isolation");

    /* DoFileDownload / DoOrganizeFavDlg(W) / InstallReg_RunDLL / OpenURL safety & errors */
    SetLastError(0);
    CHECK(!p_DoFileDownload(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "DoFileDownload(NULL)");
    SetLastError(0);
    CHECK(!p_DoFileDownload(L"not-a-url") && GetLastError() == ERROR_INVALID_NAME, "DoFileDownload invalid");
    SetLastError(0);
    CHECK(!p_DoFileDownload(L"file:///C:/definitely_missing_435.bin") && GetLastError() == ERROR_FILE_NOT_FOUND, "DoFileDownload missing file://");
    SetLastError(0);
    CHECK(!p_DoOrganizeFavDlgW((HWND)(uintptr_t)0x123456, tmp_dir) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "DoOrganizeFavDlgW bad hwnd");
    SetLastError(0);
    CHECK(!p_DoOrganizeFavDlgW(NULL, L"C:\\nonexistent_fav_dir_435") && GetLastError() == ERROR_PATH_NOT_FOUND, "DoOrganizeFavDlgW missing dir");
    CHECK(!p_DoOrganizeFavDlg(NULL, "C:\\nonexistent_fav_dir_435"), "DoOrganizeFavDlg missing dir");
    p_InstallReg_RunDLL(NULL, NULL, "/u", 0);
    p_InstallReg_RunDLL(NULL, NULL, "", 0);
    p_OpenURL(NULL, NULL, NULL, 0);
    p_OpenURL(NULL, NULL, "C:\\nonexistent_435.url", 0);

    DeleteFileW(xml_path);
    DeleteFileW(bad_path);
    DeleteFileW(url_path);
}

/* ===================================================================== 4. All 7 P2-1 burned-down stubs */

DEFINE_GUID(TEST_IID_IDCompositionDevice, 0xc37ea93a, 0xe7aa, 0x450d, 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3);
DEFINE_GUID(TEST_CLSID_LangBarItemMgr, 0xb9931692, 0xa2b3, 0x4fab, 0xbf, 0x33, 0x9e, 0xc6, 0xf9, 0xfb, 0x96, 0xac);
DEFINE_GUID(TEST_CLSID_SvcA, 0x11111111, 0x2222, 0x3333, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb);
DEFINE_GUID(TEST_CLSID_SvcB, 0x22222222, 0x3333, 0x4444, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc);
DEFINE_GUID(TEST_GUID_ItemA, 0xaaaaaaaa, 0x1111, 0x2222, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00);
DEFINE_GUID(TEST_GUID_ItemB, 0xbbbbbbbb, 0x1111, 0x2222, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x01);

typedef struct TestDCompDev TestDCompDev;
typedef struct TestDCompDevVtbl {
    HRESULT (WINAPI *QueryInterface)(TestDCompDev *, REFIID, void **);
    ULONG (WINAPI *AddRef)(TestDCompDev *);
    ULONG (WINAPI *Release)(TestDCompDev *);
    HRESULT (WINAPI *Commit)(TestDCompDev *);
    HRESULT (WINAPI *WaitForCommitCompletion)(TestDCompDev *);
    HRESULT (WINAPI *GetFrameStatistics)(TestDCompDev *, void *);
    HRESULT (WINAPI *CreateTargetForHwnd)(TestDCompDev *, HWND, BOOL, void **);
    HRESULT (WINAPI *CreateVisual)(TestDCompDev *, void **);
    HRESULT (WINAPI *CreateSurface)(TestDCompDev *, UINT, UINT, UINT, UINT, void **);
    HRESULT (WINAPI *CreateVirtualSurface)(TestDCompDev *, UINT, UINT, UINT, UINT, void **);
    HRESULT (WINAPI *CreateSurfaceFromHandle)(TestDCompDev *, HANDLE, IUnknown **);
} TestDCompDevVtbl;
struct TestDCompDev { const TestDCompDevVtbl *lpVtbl; };

typedef struct TestLangBarInfo {
    CLSID clsidService;
    GUID guidItem;
    DWORD dwStyle;
    ULONG ulSort;
    WCHAR szDescription[32];
} TestLangBarInfo;

typedef struct MockLangBarItem MockLangBarItem;
typedef struct MockLangBarItemVtbl {
    HRESULT (WINAPI *QueryInterface)(MockLangBarItem *, REFIID, void **);
    ULONG (WINAPI *AddRef)(MockLangBarItem *);
    ULONG (WINAPI *Release)(MockLangBarItem *);
    HRESULT (WINAPI *GetInfo)(MockLangBarItem *, TestLangBarInfo *);
    HRESULT (WINAPI *GetStatus)(MockLangBarItem *, DWORD *);
    HRESULT (WINAPI *Show)(MockLangBarItem *, BOOL);
    HRESULT (WINAPI *GetTooltipString)(MockLangBarItem *, BSTR *);
} MockLangBarItemVtbl;
struct MockLangBarItem {
    const MockLangBarItemVtbl *lpVtbl;
    LONG refs;
    CLSID svc;
    GUID item;
};

static HRESULT WINAPI mock_lbi_qi(MockLangBarItem *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown)) { *out = self; self->refs++; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mock_lbi_addref(MockLangBarItem *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mock_lbi_release(MockLangBarItem *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI mock_lbi_getinfo(MockLangBarItem *self, TestLangBarInfo *info)
{
    if (!info) return E_INVALIDARG;
    memset(info, 0, sizeof(*info));
    info->clsidService = self->svc;
    info->guidItem = self->item;
    return S_OK;
}
static HRESULT WINAPI mock_lbi_getstatus(MockLangBarItem *self, DWORD *st) { (void)self; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI mock_lbi_show(MockLangBarItem *self, BOOL f) { (void)self; (void)f; return S_OK; }
static HRESULT WINAPI mock_lbi_tip(MockLangBarItem *self, BSTR *s) { (void)self; if (s) *s = NULL; return E_NOTIMPL; }
static const MockLangBarItemVtbl kMockLbiVtbl = {
    mock_lbi_qi, mock_lbi_addref, mock_lbi_release, mock_lbi_getinfo, mock_lbi_getstatus, mock_lbi_show, mock_lbi_tip
};

typedef struct TestLangBarMgr TestLangBarMgr;
typedef struct TestLangBarMgrVtbl {
    HRESULT (WINAPI *QueryInterface)(TestLangBarMgr *, REFIID, void **);
    ULONG (WINAPI *AddRef)(TestLangBarMgr *);
    ULONG (WINAPI *Release)(TestLangBarMgr *);
    HRESULT (WINAPI *EnumItems)(TestLangBarMgr *, void **);
    HRESULT (WINAPI *GetItem)(TestLangBarMgr *, REFGUID, void **);
    HRESULT (WINAPI *AddItem)(TestLangBarMgr *, void *);
    HRESULT (WINAPI *RemoveItem)(TestLangBarMgr *, void *);
    HRESULT (WINAPI *AdviseItemSink)(TestLangBarMgr *, void *, DWORD *, REFGUID);
    HRESULT (WINAPI *UnadviseItemSink)(TestLangBarMgr *, DWORD);
    HRESULT (WINAPI *GetItemFloatingRect)(TestLangBarMgr *, DWORD, REFGUID, RECT *);
    HRESULT (WINAPI *GetItemsStatus)(TestLangBarMgr *, ULONG, const GUID *, DWORD *);
    HRESULT (WINAPI *GetItemNum)(TestLangBarMgr *, ULONG *);
} TestLangBarMgrVtbl;
struct TestLangBarMgr { const TestLangBarMgrVtbl *lpVtbl; };

static void test_dcomp_dwm_msctf_stubs(void)
{
    /* dcomp!DCompositionCreateSurfaceHandle + CreateSurfaceFromHandle */
    HMODULE hDcomp = LoadLibraryA("dcomp.dll");
    CHECK(hDcomp != NULL, "LoadLibrary(dcomp.dll) failed");
    if (hDcomp) {
        GET_FN(hDcomp, DCompositionCreateSurfaceHandle, HRESULT (WINAPI *)(DWORD, SECURITY_ATTRIBUTES *, HANDLE *));
        GET_FN(hDcomp, DCompositionCreateDevice, HRESULT (WINAPI *)(IUnknown *, REFIID, void **));

        HANDLE sh = NULL;
        CHECK(p_DCompositionCreateSurfaceHandle(3, NULL, NULL) == E_INVALIDARG, "DComp null out");
        CHECK(p_DCompositionCreateSurfaceHandle(0, NULL, &sh) == E_INVALIDARG, "DComp zero access");
        CHECK(p_DCompositionCreateSurfaceHandle(0x100, NULL, &sh) == E_INVALIDARG, "DComp bad access");
        SECURITY_ATTRIBUTES bad_sa = { 4, NULL, FALSE };
        CHECK(p_DCompositionCreateSurfaceHandle(3, &bad_sa, &sh) == E_INVALIDARG, "DComp bad sa.nLength");

        SECURITY_ATTRIBUTES good_sa = { sizeof(good_sa), NULL, TRUE };
        HRESULT hr = p_DCompositionCreateSurfaceHandle(3 /* COMPOSITIONOBJECT_ALL_ACCESS */, &good_sa, &sh);
        CHECK(hr == S_OK && sh != NULL && sh != INVALID_HANDLE_VALUE, "DCompositionCreateSurfaceHandle hr=0x%lx", (unsigned long)hr);
        if (sh) {
            HANDLE dup = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), sh, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) == TRUE && dup != NULL, "DuplicateHandle surface handle");
            if (dup) CHECK(CloseHandle(dup) == TRUE, "CloseHandle dup");

            TestDCompDev *dev = NULL;
            hr = p_DCompositionCreateDevice(NULL, &TEST_IID_IDCompositionDevice, (void **)&dev);
            CHECK(hr == S_OK && dev != NULL, "DCompositionCreateDevice(NULL) hr=0x%lx", (unsigned long)hr);
            if (dev) {
                IUnknown *surf = NULL;
                hr = dev->lpVtbl->CreateSurfaceFromHandle(dev, sh, &surf);
                CHECK(hr == S_OK && surf != NULL, "CreateSurfaceFromHandle hr=0x%lx", (unsigned long)hr);
                if (surf) IUnknown_Release(surf);
                hr = dev->lpVtbl->CreateSurfaceFromHandle(dev, NULL, &surf);
                CHECK(hr == E_HANDLE, "CreateSurfaceFromHandle(NULL) hr=0x%lx", (unsigned long)hr);
                dev->lpVtbl->Release(dev);
            }
            CHECK(CloseHandle(sh) == TRUE, "CloseHandle surface handle");
        }
    }

    /* dwmapi!DwmEnableMMCSS */
    HMODULE hDwm = LoadLibraryA("dwmapi.dll");
    CHECK(hDwm != NULL, "LoadLibrary(dwmapi.dll) failed");
    if (hDwm) {
        GET_FN(hDwm, DwmEnableMMCSS, HRESULT (WINAPI *)(BOOL));
        CHECK(p_DwmEnableMMCSS(TRUE) == S_OK, "DwmEnableMMCSS(TRUE)");
        CHECK(p_DwmEnableMMCSS(FALSE) == S_OK, "DwmEnableMMCSS(FALSE)");
        CHECK(p_DwmEnableMMCSS(TRUE) == S_OK, "DwmEnableMMCSS(TRUE) again");
    }

    /* msctf 5 burned-down stubs */
    HMODULE hCtf = LoadLibraryA("msctf.dll");
    CHECK(hCtf != NULL, "LoadLibrary(msctf.dll) failed");
    if (hCtf) {
        GET_FN(hCtf, TF_CheckThreadInputIdle, DWORD (WINAPI *)(DWORD, DWORD));
        GET_FN(hCtf, TF_IsInMarshaling, BOOL (WINAPI *)(DWORD));
        GET_FN(hCtf, TF_ClearLangBarAddIns, HRESULT (WINAPI *)(const GUID *));
        GET_FN(hCtf, TF_CUASAppFix, BOOL (WINAPI *)(LPCSTR));
        GET_FN(hCtf, TF_InatExtractIcon, HICON (WINAPI *)(HKL));
        GET_FN(hCtf, TF_CreateLangBarItemMgr, HRESULT (WINAPI *)(void **));

        /* TF_CheckThreadInputIdle */
        CHECK(p_TF_CheckThreadInputIdle(0, 0) == 0, "TF_CheckThreadInputIdle(0, 0)");
        CHECK(p_TF_CheckThreadInputIdle(GetCurrentThreadId(), 0) == 0, "TF_CheckThreadInputIdle(self, 0)");
        CHECK(p_TF_CheckThreadInputIdle(0x7FFFFFFEu, 0) == WAIT_FAILED, "TF_CheckThreadInputIdle(invalid tid)");

        /* TF_IsInMarshaling */
        CHECK(p_TF_IsInMarshaling(0) == FALSE, "TF_IsInMarshaling(0)");
        CHECK(p_TF_IsInMarshaling(GetCurrentThreadId()) == FALSE, "TF_IsInMarshaling(self)");

        /* TF_ClearLangBarAddIns */
        CHECK(p_TF_ClearLangBarAddIns(NULL) == E_INVALIDARG, "TF_ClearLangBarAddIns(NULL)");
        TestLangBarMgr *lbm = NULL;
        HRESULT hr = p_TF_CreateLangBarItemMgr((void **)&lbm);
        CHECK(hr == S_OK && lbm != NULL, "TF_CreateLangBarItemMgr hr=0x%lx", (unsigned long)hr);
        if (lbm) {
            MockLangBarItem itemA = { &kMockLbiVtbl, 1, TEST_CLSID_SvcA, TEST_GUID_ItemA };
            MockLangBarItem itemB = { &kMockLbiVtbl, 1, TEST_CLSID_SvcB, TEST_GUID_ItemB };
            CHECK(lbm->lpVtbl->AddItem(lbm, &itemA) == S_OK, "AddItem A");
            CHECK(lbm->lpVtbl->AddItem(lbm, &itemB) == S_OK, "AddItem B");
            ULONG num = 0;
            CHECK(lbm->lpVtbl->GetItemNum(lbm, &num) == S_OK && num == 2, "GetItemNum==2 got %lu", (unsigned long)num);
            CHECK(p_TF_ClearLangBarAddIns(&TEST_CLSID_SvcA) == S_OK, "TF_ClearLangBarAddIns(SvcA)");
            CHECK(lbm->lpVtbl->GetItemNum(lbm, &num) == S_OK && num == 1, "GetItemNum==1 after clear got %lu", (unsigned long)num);
            CHECK(itemA.refs == 1 && itemB.refs == 2, "itemA released (%ld), itemB kept (%ld)", itemA.refs, itemB.refs);
            lbm->lpVtbl->Release(lbm);
            CHECK(itemB.refs == 1, "itemB released with mgr (%ld)", itemB.refs);
        }

        /* TF_CUASAppFix */
        CHECK(p_TF_CUASAppFix(NULL) == FALSE, "TF_CUASAppFix(NULL)");
        CHECK(p_TF_CUASAppFix("") == FALSE, "TF_CUASAppFix(empty)");
        CHECK(p_TF_CUASAppFix("unknown_app_435.exe") == FALSE, "TF_CUASAppFix(unknown)");
        CHECK(p_TF_CUASAppFix("DisableCicero") == TRUE, "TF_CUASAppFix(DisableCicero)");
        CHECK(p_TF_CUASAppFix("EnableCicero") == TRUE, "TF_CUASAppFix(EnableCicero)");

        /* TF_InatExtractIcon */
        CHECK(p_TF_InatExtractIcon(NULL) == NULL, "TF_InatExtractIcon(NULL)");
        CHECK(p_TF_InatExtractIcon((HKL)(uintptr_t)-1) == NULL, "TF_InatExtractIcon(-1)");
        CHECK(p_TF_InatExtractIcon((HKL)(uintptr_t)0x00010000u) == NULL, "TF_InatExtractIcon(langid=0)");
        HICON ico = p_TF_InatExtractIcon((HKL)(uintptr_t)0x04090409u);
        CHECK(ico != NULL, "TF_InatExtractIcon(0x04090409)");
        if (ico) {
            ICONINFO ii;
            memset(&ii, 0, sizeof(ii));
            CHECK(GetIconInfo(ico, &ii) == TRUE && ii.fIcon == TRUE, "GetIconInfo on extracted icon");
            if (ii.hbmMask) {
                BITMAP bm;
                memset(&bm, 0, sizeof(bm));
                CHECK(GetObjectW(ii.hbmMask, sizeof(bm), &bm) > 0 && bm.bmWidth == 16, "icon mask width=%ld", bm.bmWidth);
                DeleteObject(ii.hbmMask);
            }
            if (ii.hbmColor) DeleteObject(ii.hbmColor);
            CHECK(DestroyIcon(ico) == TRUE, "DestroyIcon");
        }
    }
}

int main(void)
{
    test_wic_proxies();
    test_windowscodecsext();
    test_shdocvw();
    test_dcomp_dwm_msctf_stubs();

    if (g_fails) {
        fprintf(stderr, "P2_UI_435 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("P2_UI_435 OK\n");
    return 0;
}
