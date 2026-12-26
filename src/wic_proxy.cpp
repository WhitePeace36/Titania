/*
 * windowscodecs.dll IWIC*_Proxy / IPropertyBag2_Write_Proxy / WICCreateColorContext_Proxy /
 * IEnumString_*_WIC_Proxy convenience proxies, plus windowscodecsext.dll.
 *
 * Each proxy validates the guest COM interface pointer, its vtable up to the target slot,
 * and caller-supplied input/output pointers before dispatching through the real COM vtable.
 */
#include "wic.h"
#include "com_server.h"
#include "util/com_slots.h"
#include <new>

namespace {

inline bool wic_iface_valid(const void *iface, size_t slot)
{
    return tt_probe_com_slots(iface, { slot }, false);
}

inline bool wic_probe_out(void *p, size_t sz)
{
    return p && tt_mem_writable(p, sz);
}

inline bool wic_probe_opt_out(void *p, size_t sz)
{
    return !p || tt_mem_writable(p, sz);
}

inline bool wic_probe_arr_r(const void *p, size_t count, size_t elem)
{
    if (!count) return true;
    size_t bytes = 0;
    if (!p || __builtin_mul_overflow(count, elem, &bytes)) return false;
    return tt_mem_readable(p, bytes);
}

inline bool wic_probe_opt_arr_w(void *p, size_t count, size_t elem)
{
    if (!count || !p) return true;
    size_t bytes = 0;
    if (__builtin_mul_overflow(count, elem, &bytes)) return false;
    return tt_mem_writable(p, bytes);
}

inline bool wic_probe_guid_r(const GUID *g)
{
    return g && tt_mem_readable(g, sizeof(GUID));
}

inline bool wic_probe_opt_guid_r(const GUID *g)
{
    return !g || tt_mem_readable(g, sizeof(GUID));
}

inline bool wic_probe_opt_wstr(const WCHAR *s)
{
    if (!s) return true;
    size_t len = 0;
    return tt_safe_cwcsnlen(s, 32768, &len);
}

} // namespace

/* ===================================================================== IEnumString / IPropertyBag2 */

static WINAPI HRESULT tt_IEnumString_Next_WIC_Proxy(IEnumString_ *iface, ULONG celt, WCHAR **rgelt, ULONG *pceltFetched)
{
    if (!wic_iface_valid(iface, 3)) return E_INVALIDARG;
    if (!wic_probe_opt_arr_w(rgelt, celt, sizeof(WCHAR *))) return E_INVALIDARG;
    if (!wic_probe_opt_out(pceltFetched, sizeof(ULONG))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->Next(celt, rgelt, pceltFetched);
}

static WINAPI HRESULT tt_IEnumString_Reset_WIC_Proxy(IEnumString_ *iface)
{
    if (!wic_iface_valid(iface, 5)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->Reset();
}

static WINAPI HRESULT tt_IPropertyBag2_Write_Proxy(IPropertyBag2_ *iface, ULONG cProperties, PROPBAG2_ *ppropbag, VARIANT_ *pvarValue)
{
    if (!wic_iface_valid(iface, 4)) return E_INVALIDARG;
    if (!wic_probe_arr_r(ppropbag, cProperties, sizeof(PROPBAG2_))) return E_INVALIDARG;
    if (!wic_probe_arr_r(pvarValue, cProperties, sizeof(VARIANT_))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->Write(cProperties, ppropbag, pvarValue);
}

/* ===================================================================== IWICBitmapClipper */

static WINAPI HRESULT tt_IWICBitmapClipper_Initialize_Proxy(IWICBitmapClipper_ *iface, IWICBitmapSource_ *pISource, const WICRect *prc)
{
    if (!wic_iface_valid(iface, 8)) return E_INVALIDARG;
    if (prc && !tt_mem_readable(prc, sizeof(WICRect))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->Initialize(pISource, prc);
}

/* ===================================================================== IWICBitmapCodecInfo */

static WINAPI HRESULT tt_IWICBitmapCodecInfo_GetContainerFormat_Proxy(IWICBitmapCodecInfo_ *iface, GUID *pguidContainerFormat)
{
    if (!wic_iface_valid(iface, 11) || !wic_probe_out(pguidContainerFormat, sizeof(GUID))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetContainerFormat(pguidContainerFormat);
}

static WINAPI HRESULT tt_IWICBitmapCodecInfo_GetDeviceManufacturer_Proxy(IWICBitmapCodecInfo_ *iface, UINT cchDeviceManufacturer,
                                                                         WCHAR *wzDeviceManufacturer, UINT *pcchActual)
{
    if (!wic_iface_valid(iface, 14) || !wic_probe_opt_arr_w(wzDeviceManufacturer, cchDeviceManufacturer, sizeof(WCHAR)) ||
        !wic_probe_opt_out(pcchActual, sizeof(UINT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetDeviceManufacturer(cchDeviceManufacturer, wzDeviceManufacturer, pcchActual);
}

static WINAPI HRESULT tt_IWICBitmapCodecInfo_GetDeviceModels_Proxy(IWICBitmapCodecInfo_ *iface, UINT cchDeviceModels,
                                                                   WCHAR *wzDeviceModels, UINT *pcchActual)
{
    if (!wic_iface_valid(iface, 15) || !wic_probe_opt_arr_w(wzDeviceModels, cchDeviceModels, sizeof(WCHAR)) ||
        !wic_probe_opt_out(pcchActual, sizeof(UINT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetDeviceModels(cchDeviceModels, wzDeviceModels, pcchActual);
}

static WINAPI HRESULT tt_IWICBitmapCodecInfo_GetMimeTypes_Proxy(IWICBitmapCodecInfo_ *iface, UINT cchMimeTypes,
                                                                WCHAR *wzMimeTypes, UINT *pcchActual)
{
    if (!wic_iface_valid(iface, 16) || !wic_probe_opt_arr_w(wzMimeTypes, cchMimeTypes, sizeof(WCHAR)) ||
        !wic_probe_opt_out(pcchActual, sizeof(UINT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetMimeTypes(cchMimeTypes, wzMimeTypes, pcchActual);
}

static WINAPI HRESULT tt_IWICBitmapCodecInfo_GetFileExtensions_Proxy(IWICBitmapCodecInfo_ *iface, UINT cchFileExtensions,
                                                                     WCHAR *wzFileExtensions, UINT *pcchActual)
{
    if (!wic_iface_valid(iface, 17) || !wic_probe_opt_arr_w(wzFileExtensions, cchFileExtensions, sizeof(WCHAR)) ||
        !wic_probe_opt_out(pcchActual, sizeof(UINT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetFileExtensions(cchFileExtensions, wzFileExtensions, pcchActual);
}

static WINAPI HRESULT tt_IWICBitmapCodecInfo_DoesSupportAnimation_Proxy(IWICBitmapCodecInfo_ *iface, BOOL *pfSupportAnimation)
{
    if (!wic_iface_valid(iface, 18) || !wic_probe_out(pfSupportAnimation, sizeof(BOOL))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->DoesSupportAnimation(pfSupportAnimation);
}

static WINAPI HRESULT tt_IWICBitmapCodecInfo_DoesSupportLossless_Proxy(IWICBitmapCodecInfo_ *iface, BOOL *pfSupportLossless)
{
    if (!wic_iface_valid(iface, 20) || !wic_probe_out(pfSupportLossless, sizeof(BOOL))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->DoesSupportLossless(pfSupportLossless);
}

static WINAPI HRESULT tt_IWICBitmapCodecInfo_DoesSupportMultiframe_Proxy(IWICBitmapCodecInfo_ *iface, BOOL *pfSupportMultiframe)
{
    if (!wic_iface_valid(iface, 21) || !wic_probe_out(pfSupportMultiframe, sizeof(BOOL))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->DoesSupportMultiframe(pfSupportMultiframe);
}

/* ===================================================================== IWICBitmapDecoder */

static WINAPI HRESULT tt_IWICBitmapDecoder_GetDecoderInfo_Proxy(IWICBitmapDecoder_ *iface, IWICBitmapDecoderInfo_ **ppIDecoderInfo)
{
    if (!wic_iface_valid(iface, 6) || !wic_probe_out(ppIDecoderInfo, sizeof(*ppIDecoderInfo))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetDecoderInfo(ppIDecoderInfo);
}

static WINAPI HRESULT tt_IWICBitmapDecoder_CopyPalette_Proxy(IWICBitmapDecoder_ *iface, IWICPalette_ *pIPalette)
{
    if (!wic_iface_valid(iface, 7)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->CopyPalette(pIPalette);
}

static WINAPI HRESULT tt_IWICBitmapDecoder_GetMetadataQueryReader_Proxy(IWICBitmapDecoder_ *iface,
                                                                        IWICMetadataQueryReader_ **ppIMetadataQueryReader)
{
    if (!wic_iface_valid(iface, 8) || !wic_probe_out(ppIMetadataQueryReader, sizeof(*ppIMetadataQueryReader))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetMetadataQueryReader(ppIMetadataQueryReader);
}

static WINAPI HRESULT tt_IWICBitmapDecoder_GetPreview_Proxy(IWICBitmapDecoder_ *iface, IWICBitmapSource_ **ppIBitmapSource)
{
    if (!wic_iface_valid(iface, 9) || !wic_probe_out(ppIBitmapSource, sizeof(*ppIBitmapSource))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetPreview(ppIBitmapSource);
}

static WINAPI HRESULT tt_IWICBitmapDecoder_GetColorContexts_Proxy(IWICBitmapDecoder_ *iface, UINT cCount,
                                                                  IWICColorContext_ **ppIColorContexts, UINT *pcActualCount)
{
    if (!wic_iface_valid(iface, 10) || !wic_probe_opt_arr_w(ppIColorContexts, cCount, sizeof(IWICColorContext_ *)) ||
        !wic_probe_opt_out(pcActualCount, sizeof(UINT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetColorContexts(cCount, ppIColorContexts, pcActualCount);
}

static WINAPI HRESULT tt_IWICBitmapDecoder_GetThumbnail_Proxy(IWICBitmapDecoder_ *iface, IWICBitmapSource_ **ppIThumbnail)
{
    if (!wic_iface_valid(iface, 11) || !wic_probe_out(ppIThumbnail, sizeof(*ppIThumbnail))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetThumbnail(ppIThumbnail);
}

static WINAPI HRESULT tt_IWICBitmapDecoder_GetFrameCount_Proxy(IWICBitmapDecoder_ *iface, UINT *pCount)
{
    if (!wic_iface_valid(iface, 12) || !wic_probe_out(pCount, sizeof(UINT))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetFrameCount(pCount);
}

static WINAPI HRESULT tt_IWICBitmapDecoder_GetFrame_Proxy(IWICBitmapDecoder_ *iface, UINT index, IWICBitmapFrameDecode_ **ppIBitmapFrame)
{
    if (!wic_iface_valid(iface, 13) || !wic_probe_out(ppIBitmapFrame, sizeof(*ppIBitmapFrame))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetFrame(index, ppIBitmapFrame);
}

/* ===================================================================== IWICBitmapEncoder */

static WINAPI HRESULT tt_IWICBitmapEncoder_Initialize_Proxy(IWICBitmapEncoder_ *iface, IStream_ *pIStream, DWORD cacheOption)
{
    if (!wic_iface_valid(iface, 3)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->Initialize(pIStream, cacheOption);
}

static WINAPI HRESULT tt_IWICBitmapEncoder_GetEncoderInfo_Proxy(IWICBitmapEncoder_ *iface, IWICBitmapEncoderInfo_ **ppIEncoderInfo)
{
    if (!wic_iface_valid(iface, 5) || !wic_probe_out(ppIEncoderInfo, sizeof(*ppIEncoderInfo))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetEncoderInfo(ppIEncoderInfo);
}

static WINAPI HRESULT tt_IWICBitmapEncoder_SetPalette_Proxy(IWICBitmapEncoder_ *iface, IWICPalette_ *pIPalette)
{
    if (!wic_iface_valid(iface, 7)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->SetPalette(pIPalette);
}

static WINAPI HRESULT tt_IWICBitmapEncoder_SetThumbnail_Proxy(IWICBitmapEncoder_ *iface, IWICBitmapSource_ *pIThumbnail)
{
    if (!wic_iface_valid(iface, 8)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->SetThumbnail(pIThumbnail);
}

static WINAPI HRESULT tt_IWICBitmapEncoder_CreateNewFrame_Proxy(IWICBitmapEncoder_ *iface, IWICBitmapFrameEncode_ **ppIFrameEncode,
                                                                IPropertyBag2_ **ppIEncoderOptions)
{
    if (!wic_iface_valid(iface, 10) || !wic_probe_out(ppIFrameEncode, sizeof(*ppIFrameEncode)) ||
        !wic_probe_opt_out(ppIEncoderOptions, sizeof(*ppIEncoderOptions)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->CreateNewFrame(ppIFrameEncode, ppIEncoderOptions);
}

static WINAPI HRESULT tt_IWICBitmapEncoder_Commit_Proxy(IWICBitmapEncoder_ *iface)
{
    if (!wic_iface_valid(iface, 11)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->Commit();
}

static WINAPI HRESULT tt_IWICBitmapEncoder_GetMetadataQueryWriter_Proxy(IWICBitmapEncoder_ *iface,
                                                                        IWICMetadataQueryWriter_ **ppIMetadataQueryWriter)
{
    if (!wic_iface_valid(iface, 12) || !wic_probe_out(ppIMetadataQueryWriter, sizeof(*ppIMetadataQueryWriter))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetMetadataQueryWriter(ppIMetadataQueryWriter);
}

/* ===================================================================== IWICBitmapFlipRotator */

static WINAPI HRESULT tt_IWICBitmapFlipRotator_Initialize_Proxy(IWICBitmapFlipRotator_ *iface, IWICBitmapSource_ *pISource, DWORD options)
{
    if (!wic_iface_valid(iface, 8)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->Initialize(pISource, options);
}

/* ===================================================================== IWICBitmapFrameDecode */

static WINAPI HRESULT tt_IWICBitmapFrameDecode_GetMetadataQueryReader_Proxy(IWICBitmapFrameDecode_ *iface,
                                                                            IWICMetadataQueryReader_ **ppIMetadataQueryReader)
{
    if (!wic_iface_valid(iface, 8) || !wic_probe_out(ppIMetadataQueryReader, sizeof(*ppIMetadataQueryReader))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetMetadataQueryReader(ppIMetadataQueryReader);
}

static WINAPI HRESULT tt_IWICBitmapFrameDecode_GetColorContexts_Proxy(IWICBitmapFrameDecode_ *iface, UINT cCount,
                                                                      IWICColorContext_ **ppIColorContexts, UINT *pcActualCount)
{
    if (!wic_iface_valid(iface, 9) || !wic_probe_opt_arr_w(ppIColorContexts, cCount, sizeof(IWICColorContext_ *)) ||
        !wic_probe_opt_out(pcActualCount, sizeof(UINT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetColorContexts(cCount, ppIColorContexts, pcActualCount);
}

static WINAPI HRESULT tt_IWICBitmapFrameDecode_GetThumbnail_Proxy(IWICBitmapFrameDecode_ *iface, IWICBitmapSource_ **ppIThumbnail)
{
    if (!wic_iface_valid(iface, 10) || !wic_probe_out(ppIThumbnail, sizeof(*ppIThumbnail))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetThumbnail(ppIThumbnail);
}

/* ===================================================================== IWICBitmapFrameEncode */

static WINAPI HRESULT tt_IWICBitmapFrameEncode_Initialize_Proxy(IWICBitmapFrameEncode_ *iface, IPropertyBag2_ *pIEncoderOptions)
{
    if (!wic_iface_valid(iface, 3)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->Initialize(pIEncoderOptions);
}

static WINAPI HRESULT tt_IWICBitmapFrameEncode_SetSize_Proxy(IWICBitmapFrameEncode_ *iface, UINT uiWidth, UINT uiHeight)
{
    if (!wic_iface_valid(iface, 4)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->SetSize(uiWidth, uiHeight);
}

static WINAPI HRESULT tt_IWICBitmapFrameEncode_SetResolution_Proxy(IWICBitmapFrameEncode_ *iface, double dpiX, double dpiY)
{
    if (!wic_iface_valid(iface, 5)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->SetResolution(dpiX, dpiY);
}

static WINAPI HRESULT tt_IWICBitmapFrameEncode_SetColorContexts_Proxy(IWICBitmapFrameEncode_ *iface, UINT cCount,
                                                                      IWICColorContext_ **ppIColorContext)
{
    if (!wic_iface_valid(iface, 7) || !wic_probe_arr_r(ppIColorContext, cCount, sizeof(IWICColorContext_ *))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->SetColorContexts(cCount, ppIColorContext);
}

static WINAPI HRESULT tt_IWICBitmapFrameEncode_SetThumbnail_Proxy(IWICBitmapFrameEncode_ *iface, IWICBitmapSource_ *pIThumbnail)
{
    if (!wic_iface_valid(iface, 9)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->SetThumbnail(pIThumbnail);
}

extern HRESULT wic_frame_encode_write_source_proxy(IWICBitmapFrameEncode_ *iface, IWICBitmapSource_ *pIBitmapSource, WICRect *prc);

static WINAPI HRESULT tt_IWICBitmapFrameEncode_WriteSource_Proxy(IWICBitmapFrameEncode_ *iface, IWICBitmapSource_ *pIBitmapSource,
                                                                 WICRect *prc)
{
    if (!wic_iface_valid(iface, 11)) return E_INVALIDARG;
    if (prc && !tt_mem_readable(prc, sizeof(WICRect))) return E_INVALIDARG;
    return wic_frame_encode_write_source_proxy(iface, pIBitmapSource, prc);
}

static WINAPI HRESULT tt_IWICBitmapFrameEncode_Commit_Proxy(IWICBitmapFrameEncode_ *iface)
{
    if (!wic_iface_valid(iface, 12)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->Commit();
}

static WINAPI HRESULT tt_IWICBitmapFrameEncode_GetMetadataQueryWriter_Proxy(IWICBitmapFrameEncode_ *iface,
                                                                            IWICMetadataQueryWriter_ **ppIMetadataQueryWriter)
{
    if (!wic_iface_valid(iface, 13) || !wic_probe_out(ppIMetadataQueryWriter, sizeof(*ppIMetadataQueryWriter))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetMetadataQueryWriter(ppIMetadataQueryWriter);
}

/* ===================================================================== IWICBitmapLock */

static WINAPI HRESULT tt_IWICBitmapLock_GetStride_Proxy(IWICBitmapLock_ *iface, UINT *pcbStride)
{
    if (!wic_iface_valid(iface, 4) || !wic_probe_out(pcbStride, sizeof(UINT))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetStride(pcbStride);
}

static WINAPI HRESULT tt_IWICBitmapLock_GetDataPointer_STA_Proxy(IWICBitmapLock_ *iface, UINT *pcbBufferSize, BYTE **ppbData)
{
    if (!wic_iface_valid(iface, 5) || !wic_probe_out(pcbBufferSize, sizeof(UINT)) || !wic_probe_out(ppbData, sizeof(*ppbData)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetDataPointer(pcbBufferSize, ppbData);
}

/* ===================================================================== IWICBitmapScaler */

static WINAPI HRESULT tt_IWICBitmapScaler_Initialize_Proxy(IWICBitmapScaler_ *iface, IWICBitmapSource_ *pISource,
                                                           UINT uiWidth, UINT uiHeight, DWORD mode)
{
    if (!wic_iface_valid(iface, 8)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->Initialize(pISource, uiWidth, uiHeight, mode);
}

/* ===================================================================== IWICBitmapSource */

static WINAPI HRESULT tt_IWICBitmapSource_GetSize_Proxy(IWICBitmapSource_ *iface, UINT *puiWidth, UINT *puiHeight)
{
    if (!wic_iface_valid(iface, 3) || !wic_probe_out(puiWidth, sizeof(UINT)) || !wic_probe_out(puiHeight, sizeof(UINT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetSize(puiWidth, puiHeight);
}

static WINAPI HRESULT tt_IWICBitmapSource_GetPixelFormat_Proxy(IWICBitmapSource_ *iface, GUID *pPixelFormat)
{
    if (!wic_iface_valid(iface, 4) || !wic_probe_out(pPixelFormat, sizeof(GUID))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetPixelFormat(pPixelFormat);
}

static WINAPI HRESULT tt_IWICBitmapSource_GetResolution_Proxy(IWICBitmapSource_ *iface, double *pDpiX, double *pDpiY)
{
    if (!wic_iface_valid(iface, 5) || !wic_probe_out(pDpiX, sizeof(double)) || !wic_probe_out(pDpiY, sizeof(double)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetResolution(pDpiX, pDpiY);
}

static WINAPI HRESULT tt_IWICBitmapSource_CopyPalette_Proxy(IWICBitmapSource_ *iface, IWICPalette_ *pIPalette)
{
    if (!wic_iface_valid(iface, 6)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->CopyPalette(pIPalette);
}

static WINAPI HRESULT tt_IWICBitmapSource_CopyPixels_Proxy(IWICBitmapSource_ *iface, const WICRect *prc, UINT cbStride,
                                                           UINT cbBufferSize, BYTE *pbBuffer)
{
    if (!wic_iface_valid(iface, 7)) return E_INVALIDARG;
    if (prc && !tt_mem_readable(prc, sizeof(WICRect))) return E_INVALIDARG;
    if (cbBufferSize && (!pbBuffer || !tt_mem_writable(pbBuffer, cbBufferSize))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->CopyPixels(prc, cbStride, cbBufferSize, pbBuffer);
}

/* ===================================================================== IWICBitmap */

static WINAPI HRESULT tt_IWICBitmap_Lock_Proxy(IWICBitmap_ *iface, const WICRect *prcLock, DWORD flags, IWICBitmapLock_ **ppILock)
{
    if (!wic_iface_valid(iface, 8) || !wic_probe_out(ppILock, sizeof(*ppILock))) return E_INVALIDARG;
    if (prcLock && !tt_mem_readable(prcLock, sizeof(WICRect))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->Lock(prcLock, flags, ppILock);
}

static WINAPI HRESULT tt_IWICBitmap_SetPalette_Proxy(IWICBitmap_ *iface, IWICPalette_ *pIPalette)
{
    if (!wic_iface_valid(iface, 9)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->SetPalette(pIPalette);
}

static WINAPI HRESULT tt_IWICBitmap_SetResolution_Proxy(IWICBitmap_ *iface, double dpiX, double dpiY)
{
    if (!wic_iface_valid(iface, 10)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->SetResolution(dpiX, dpiY);
}

/* ===================================================================== IWICColorContext */

static WINAPI HRESULT tt_IWICColorContext_InitializeFromMemory_Proxy(IWICColorContext_ *iface, const BYTE *pbBuffer, UINT cbBufferSize)
{
    if (!wic_iface_valid(iface, 4) || !wic_probe_arr_r(pbBuffer, cbBufferSize, 1)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->InitializeFromMemory(pbBuffer, cbBufferSize);
}

/* ===================================================================== IWICComponentFactory */

static WINAPI HRESULT tt_IWICComponentFactory_CreateMetadataWriterFromReader_Proxy(IWICComponentFactory_ *iface,
                                                                                   IWICMetadataReader_ *pIReader,
                                                                                   const GUID *pguidVendor,
                                                                                   IWICMetadataWriter_ **ppIWriter)
{
    if (!wic_iface_valid(iface, 31) || !wic_probe_opt_guid_r(pguidVendor) || !wic_probe_out(ppIWriter, sizeof(*ppIWriter)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->CreateMetadataWriterFromReader(pIReader, pguidVendor, ppIWriter);
}

static WINAPI HRESULT tt_IWICComponentFactory_CreateQueryWriterFromBlockWriter_Proxy(IWICComponentFactory_ *iface,
                                                                                     IWICMetadataBlockWriter_ *pIBlockWriter,
                                                                                     IWICMetadataQueryWriter_ **ppIQueryWriter)
{
    if (!wic_iface_valid(iface, 33) || !wic_probe_out(ppIQueryWriter, sizeof(*ppIQueryWriter))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->CreateQueryWriterFromBlockWriter(pIBlockWriter, ppIQueryWriter);
}

/* ===================================================================== IWICComponentInfo */

static WINAPI HRESULT tt_IWICComponentInfo_GetCLSID_Proxy(IWICComponentInfo_ *iface, GUID *pclsid)
{
    if (!wic_iface_valid(iface, 4) || !wic_probe_out(pclsid, sizeof(GUID))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetCLSID(pclsid);
}

static WINAPI HRESULT tt_IWICComponentInfo_GetAuthor_Proxy(IWICComponentInfo_ *iface, UINT cchAuthor, WCHAR *wzAuthor, UINT *pcchActual)
{
    if (!wic_iface_valid(iface, 6) || !wic_probe_opt_arr_w(wzAuthor, cchAuthor, sizeof(WCHAR)) ||
        !wic_probe_opt_out(pcchActual, sizeof(UINT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetAuthor(cchAuthor, wzAuthor, pcchActual);
}

static WINAPI HRESULT tt_IWICComponentInfo_GetVersion_Proxy(IWICComponentInfo_ *iface, UINT cchVersion, WCHAR *wzVersion, UINT *pcchActual)
{
    if (!wic_iface_valid(iface, 8) || !wic_probe_opt_arr_w(wzVersion, cchVersion, sizeof(WCHAR)) ||
        !wic_probe_opt_out(pcchActual, sizeof(UINT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetVersion(cchVersion, wzVersion, pcchActual);
}

static WINAPI HRESULT tt_IWICComponentInfo_GetSpecVersion_Proxy(IWICComponentInfo_ *iface, UINT cchSpecVersion,
                                                                WCHAR *wzSpecVersion, UINT *pcchActual)
{
    if (!wic_iface_valid(iface, 9) || !wic_probe_opt_arr_w(wzSpecVersion, cchSpecVersion, sizeof(WCHAR)) ||
        !wic_probe_opt_out(pcchActual, sizeof(UINT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetSpecVersion(cchSpecVersion, wzSpecVersion, pcchActual);
}

static WINAPI HRESULT tt_IWICComponentInfo_GetFriendlyName_Proxy(IWICComponentInfo_ *iface, UINT cchFriendlyName,
                                                                 WCHAR *wzFriendlyName, UINT *pcchActual)
{
    if (!wic_iface_valid(iface, 10) || !wic_probe_opt_arr_w(wzFriendlyName, cchFriendlyName, sizeof(WCHAR)) ||
        !wic_probe_opt_out(pcchActual, sizeof(UINT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetFriendlyName(cchFriendlyName, wzFriendlyName, pcchActual);
}

/* ===================================================================== IWICFastMetadataEncoder */

static WINAPI HRESULT tt_IWICFastMetadataEncoder_Commit_Proxy(IWICFastMetadataEncoder_ *iface)
{
    if (!wic_iface_valid(iface, 3)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->Commit();
}

static WINAPI HRESULT tt_IWICFastMetadataEncoder_GetMetadataQueryWriter_Proxy(IWICFastMetadataEncoder_ *iface,
                                                                              IWICMetadataQueryWriter_ **ppIMetadataQueryWriter)
{
    if (!wic_iface_valid(iface, 4) || !wic_probe_out(ppIMetadataQueryWriter, sizeof(*ppIMetadataQueryWriter))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetMetadataQueryWriter(ppIMetadataQueryWriter);
}

/* ===================================================================== IWICFormatConverter */

static WINAPI HRESULT tt_IWICFormatConverter_Initialize_Proxy(IWICFormatConverter_ *iface, IWICBitmapSource_ *pISource,
                                                              const GUID *dstFormat, DWORD dither, IWICPalette_ *pIPalette,
                                                              double alphaThresholdPercent, DWORD paletteTranslate)
{
    if (!wic_iface_valid(iface, 8) || !wic_probe_guid_r(dstFormat)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->Initialize(pISource, dstFormat, dither, pIPalette, alphaThresholdPercent, paletteTranslate);
}

/* ===================================================================== IWICImagingFactory */

static WINAPI HRESULT tt_IWICImagingFactory_CreateDecoderFromFilename_Proxy(IWICImagingFactory_ *pFactory, LPCWSTR wzFilename,
                                                                            const GUID *pguidVendor, DWORD dwDesiredAccess,
                                                                            DWORD metadataOptions, IWICBitmapDecoder_ **ppIDecoder)
{
    if (!wic_iface_valid(pFactory, 3) || !wic_probe_opt_wstr(wzFilename) || !wic_probe_opt_guid_r(pguidVendor) ||
        !wic_probe_out(ppIDecoder, sizeof(*ppIDecoder)))
        return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateDecoderFromFilename(wzFilename, pguidVendor, dwDesiredAccess, metadataOptions, ppIDecoder);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateDecoderFromStream_Proxy(IWICImagingFactory_ *pFactory, IStream_ *pIStream,
                                                                          const GUID *pguidVendor, DWORD metadataOptions,
                                                                          IWICBitmapDecoder_ **ppIDecoder)
{
    if (!wic_iface_valid(pFactory, 4) || !wic_probe_opt_guid_r(pguidVendor) || !wic_probe_out(ppIDecoder, sizeof(*ppIDecoder)))
        return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateDecoderFromStream(pIStream, pguidVendor, metadataOptions, ppIDecoder);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateDecoderFromFileHandle_Proxy(IWICImagingFactory_ *pFactory, ULONG_PTR hFile,
                                                                              const GUID *pguidVendor, DWORD metadataOptions,
                                                                              IWICBitmapDecoder_ **ppIDecoder)
{
    if (!wic_iface_valid(pFactory, 5) || !wic_probe_opt_guid_r(pguidVendor) || !wic_probe_out(ppIDecoder, sizeof(*ppIDecoder)))
        return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateDecoderFromFileHandle(hFile, pguidVendor, metadataOptions, ppIDecoder);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateComponentInfo_Proxy(IWICImagingFactory_ *pFactory, const GUID *clsidComponent,
                                                                      IWICComponentInfo_ **ppIInfo)
{
    if (!wic_iface_valid(pFactory, 6) || !wic_probe_guid_r(clsidComponent) || !wic_probe_out(ppIInfo, sizeof(*ppIInfo)))
        return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateComponentInfo(clsidComponent, ppIInfo);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateEncoder_Proxy(IWICImagingFactory_ *pFactory, const GUID *guidContainerFormat,
                                                                const GUID *pguidVendor, IWICBitmapEncoder_ **ppIEncoder)
{
    if (!wic_iface_valid(pFactory, 8) || !wic_probe_guid_r(guidContainerFormat) || !wic_probe_opt_guid_r(pguidVendor) ||
        !wic_probe_out(ppIEncoder, sizeof(*ppIEncoder)))
        return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateEncoder(guidContainerFormat, pguidVendor, ppIEncoder);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreatePalette_Proxy(IWICImagingFactory_ *pFactory, IWICPalette_ **ppIPalette)
{
    if (!wic_iface_valid(pFactory, 9) || !wic_probe_out(ppIPalette, sizeof(*ppIPalette))) return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreatePalette(ppIPalette);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateFormatConverter_Proxy(IWICImagingFactory_ *pFactory,
                                                                        IWICFormatConverter_ **ppIFormatConverter)
{
    if (!wic_iface_valid(pFactory, 10) || !wic_probe_out(ppIFormatConverter, sizeof(*ppIFormatConverter))) return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateFormatConverter(ppIFormatConverter);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateBitmapScaler_Proxy(IWICImagingFactory_ *pFactory, IWICBitmapScaler_ **ppIBitmapScaler)
{
    if (!wic_iface_valid(pFactory, 11) || !wic_probe_out(ppIBitmapScaler, sizeof(*ppIBitmapScaler))) return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateBitmapScaler(ppIBitmapScaler);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateBitmapClipper_Proxy(IWICImagingFactory_ *pFactory, IWICBitmapClipper_ **ppIBitmapClipper)
{
    if (!wic_iface_valid(pFactory, 12) || !wic_probe_out(ppIBitmapClipper, sizeof(*ppIBitmapClipper))) return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateBitmapClipper(ppIBitmapClipper);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateBitmapFlipRotator_Proxy(IWICImagingFactory_ *pFactory,
                                                                          IWICBitmapFlipRotator_ **ppIBitmapFlipRotator)
{
    if (!wic_iface_valid(pFactory, 13) || !wic_probe_out(ppIBitmapFlipRotator, sizeof(*ppIBitmapFlipRotator))) return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateBitmapFlipRotator(ppIBitmapFlipRotator);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateStream_Proxy(IWICImagingFactory_ *pFactory, IWICStream_ **ppIWICStream)
{
    if (!wic_iface_valid(pFactory, 14) || !wic_probe_out(ppIWICStream, sizeof(*ppIWICStream))) return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateStream(ppIWICStream);
}

static WINAPI HRESULT tt_WICCreateColorContext_Proxy(IWICImagingFactory_ *iface, IWICColorContext_ **ppIWICColorContext)
{
    if (!wic_iface_valid(iface, 15) || !wic_probe_out(ppIWICColorContext, sizeof(*ppIWICColorContext))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->CreateColorContext(ppIWICColorContext);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateBitmap_Proxy(IWICImagingFactory_ *pFactory, UINT uiWidth, UINT uiHeight,
                                                               const GUID *pixelFormat, DWORD option, IWICBitmap_ **ppIBitmap)
{
    if (!wic_iface_valid(pFactory, 17) || !wic_probe_guid_r(pixelFormat) || !wic_probe_out(ppIBitmap, sizeof(*ppIBitmap)))
        return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateBitmap(uiWidth, uiHeight, pixelFormat, option, ppIBitmap);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateBitmapFromSource_Proxy(IWICImagingFactory_ *pFactory, IWICBitmapSource_ *piBitmapSource,
                                                                         DWORD option, IWICBitmap_ **ppIBitmap)
{
    if (!wic_iface_valid(pFactory, 18) || !wic_probe_out(ppIBitmap, sizeof(*ppIBitmap))) return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateBitmapFromSource(piBitmapSource, option, ppIBitmap);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateBitmapFromMemory_Proxy(IWICImagingFactory_ *pFactory, UINT uiWidth, UINT uiHeight,
                                                                         const GUID *pixelFormat, UINT cbStride, UINT cbBufferSize,
                                                                         BYTE *pbBuffer, IWICBitmap_ **ppIBitmap)
{
    if (!wic_iface_valid(pFactory, 20) || !wic_probe_guid_r(pixelFormat) || !wic_probe_out(ppIBitmap, sizeof(*ppIBitmap)))
        return E_INVALIDARG;
    if (cbBufferSize && (!pbBuffer || !tt_mem_readable(pbBuffer, cbBufferSize))) return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateBitmapFromMemory(uiWidth, uiHeight, pixelFormat, cbStride, cbBufferSize, pbBuffer, ppIBitmap);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateBitmapFromHBITMAP_Proxy(IWICImagingFactory_ *pFactory, HANDLE hBitmap, HANDLE hPalette,
                                                                          DWORD options, IWICBitmap_ **ppIBitmap)
{
    if (!wic_iface_valid(pFactory, 21) || !wic_probe_out(ppIBitmap, sizeof(*ppIBitmap))) return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateBitmapFromHBITMAP(hBitmap, hPalette, options, ppIBitmap);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateBitmapFromHICON_Proxy(IWICImagingFactory_ *pFactory, HICON hIcon, IWICBitmap_ **ppIBitmap)
{
    if (!wic_iface_valid(pFactory, 22) || !wic_probe_out(ppIBitmap, sizeof(*ppIBitmap))) return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateBitmapFromHICON(hIcon, ppIBitmap);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateFastMetadataEncoderFromDecoder_Proxy(IWICImagingFactory_ *pFactory,
                                                                                       IWICBitmapDecoder_ *pIDecoder,
                                                                                       IWICFastMetadataEncoder_ **ppIFastEncoder)
{
    if (!wic_iface_valid(pFactory, 24) || !wic_probe_out(ppIFastEncoder, sizeof(*ppIFastEncoder))) return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateFastMetadataEncoderFromDecoder(pIDecoder, ppIFastEncoder);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateFastMetadataEncoderFromFrameDecode_Proxy(IWICImagingFactory_ *pFactory,
                                                                                           IWICBitmapFrameDecode_ *pIFrameDecoder,
                                                                                           IWICFastMetadataEncoder_ **ppIFastEncoder)
{
    if (!wic_iface_valid(pFactory, 25) || !wic_probe_out(ppIFastEncoder, sizeof(*ppIFastEncoder))) return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateFastMetadataEncoderFromFrameDecode(pIFrameDecoder, ppIFastEncoder);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateQueryWriter_Proxy(IWICImagingFactory_ *pFactory, const GUID *guidMetadataFormat,
                                                                    const GUID *pguidVendor, IWICMetadataQueryWriter_ **ppIQueryWriter)
{
    if (!wic_iface_valid(pFactory, 26) || !wic_probe_guid_r(guidMetadataFormat) || !wic_probe_opt_guid_r(pguidVendor) ||
        !wic_probe_out(ppIQueryWriter, sizeof(*ppIQueryWriter)))
        return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateQueryWriter(guidMetadataFormat, pguidVendor, ppIQueryWriter);
}

static WINAPI HRESULT tt_IWICImagingFactory_CreateQueryWriterFromReader_Proxy(IWICImagingFactory_ *pFactory,
                                                                              IWICMetadataQueryReader_ *pIQueryReader,
                                                                              const GUID *pguidVendor,
                                                                              IWICMetadataQueryWriter_ **ppIQueryWriter)
{
    if (!wic_iface_valid(pFactory, 27) || !wic_probe_opt_guid_r(pguidVendor) ||
        !wic_probe_out(ppIQueryWriter, sizeof(*ppIQueryWriter)))
        return E_INVALIDARG;
    tt::AppCall app;
    return pFactory->CreateQueryWriterFromReader(pIQueryReader, pguidVendor, ppIQueryWriter);
}

/* ===================================================================== IWICMetadataBlockReader */

static WINAPI HRESULT tt_IWICMetadataBlockReader_GetCount_Proxy(IWICMetadataBlockReader_ *iface, UINT *pcCount)
{
    if (!wic_iface_valid(iface, 4) || !wic_probe_out(pcCount, sizeof(UINT))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetCount(pcCount);
}

static WINAPI HRESULT tt_IWICMetadataBlockReader_GetReaderByIndex_Proxy(IWICMetadataBlockReader_ *iface, UINT nIndex,
                                                                        IWICMetadataReader_ **ppIMetadataReader)
{
    if (!wic_iface_valid(iface, 5) || !wic_probe_out(ppIMetadataReader, sizeof(*ppIMetadataReader))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetReaderByIndex(nIndex, ppIMetadataReader);
}

/* ===================================================================== IWICMetadataQueryReader / Writer */

static WINAPI HRESULT tt_IWICMetadataQueryReader_GetContainerFormat_Proxy(IWICMetadataQueryReader_ *iface, GUID *pguidContainerFormat)
{
    if (!wic_iface_valid(iface, 3) || !wic_probe_out(pguidContainerFormat, sizeof(GUID))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetContainerFormat(pguidContainerFormat);
}

static WINAPI HRESULT tt_IWICMetadataQueryReader_GetLocation_Proxy(IWICMetadataQueryReader_ *iface, UINT cchMaxLength,
                                                                   WCHAR *wzNamespace, UINT *pcchActualLength)
{
    if (!wic_iface_valid(iface, 4) || !wic_probe_opt_arr_w(wzNamespace, cchMaxLength, sizeof(WCHAR)) ||
        !wic_probe_opt_out(pcchActualLength, sizeof(UINT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetLocation(cchMaxLength, wzNamespace, pcchActualLength);
}

static WINAPI HRESULT tt_IWICMetadataQueryReader_GetMetadataByName_Proxy(IWICMetadataQueryReader_ *iface, LPCWSTR wzName,
                                                                         PROPVARIANT *pvarValue)
{
    if (!wic_iface_valid(iface, 5) || !wic_probe_opt_wstr(wzName) || !wic_probe_opt_out(pvarValue, sizeof(PROPVARIANT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetMetadataByName(wzName, pvarValue);
}

static WINAPI HRESULT tt_IWICMetadataQueryReader_GetEnumerator_Proxy(IWICMetadataQueryReader_ *iface, IEnumString_ **ppIEnumString)
{
    if (!wic_iface_valid(iface, 6) || !wic_probe_out(ppIEnumString, sizeof(*ppIEnumString))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetEnumerator(ppIEnumString);
}

static WINAPI HRESULT tt_IWICMetadataQueryWriter_SetMetadataByName_Proxy(IWICMetadataQueryWriter_ *iface, LPCWSTR wzName,
                                                                         const PROPVARIANT *pvarValue)
{
    if (!wic_iface_valid(iface, 7) || !wic_probe_opt_wstr(wzName) || !pvarValue || !tt_mem_readable(pvarValue, sizeof(PROPVARIANT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->SetMetadataByName(wzName, pvarValue);
}

static WINAPI HRESULT tt_IWICMetadataQueryWriter_RemoveMetadataByName_Proxy(IWICMetadataQueryWriter_ *iface, LPCWSTR wzName)
{
    if (!wic_iface_valid(iface, 8) || !wic_probe_opt_wstr(wzName)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->RemoveMetadataByName(wzName);
}

/* ===================================================================== IWICPalette */

static WINAPI HRESULT tt_IWICPalette_InitializePredefined_Proxy(IWICPalette_ *iface, DWORD ePaletteType, BOOL fAddTransparentColor)
{
    if (!wic_iface_valid(iface, 3)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->InitializePredefined(ePaletteType, fAddTransparentColor);
}

static WINAPI HRESULT tt_IWICPalette_InitializeCustom_Proxy(IWICPalette_ *iface, WICColor *pColors, UINT colorCount)
{
    if (!wic_iface_valid(iface, 4) || !wic_probe_arr_r(pColors, colorCount, sizeof(WICColor))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->InitializeCustom(pColors, colorCount);
}

static WINAPI HRESULT tt_IWICPalette_InitializeFromBitmap_Proxy(IWICPalette_ *iface, IWICBitmapSource_ *pISurface,
                                                                UINT colorCount, BOOL fAddTransparentColor)
{
    if (!wic_iface_valid(iface, 5)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->InitializeFromBitmap(pISurface, colorCount, fAddTransparentColor);
}

static WINAPI HRESULT tt_IWICPalette_InitializeFromPalette_Proxy(IWICPalette_ *iface, IWICPalette_ *pIPalette)
{
    if (!wic_iface_valid(iface, 6)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->InitializeFromPalette(pIPalette);
}

static WINAPI HRESULT tt_IWICPalette_GetType_Proxy(IWICPalette_ *iface, DWORD *pePaletteType)
{
    if (!wic_iface_valid(iface, 7) || !wic_probe_out(pePaletteType, sizeof(DWORD))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetType(pePaletteType);
}

static WINAPI HRESULT tt_IWICPalette_GetColorCount_Proxy(IWICPalette_ *iface, UINT *pcCount)
{
    if (!wic_iface_valid(iface, 8) || !wic_probe_out(pcCount, sizeof(UINT))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetColorCount(pcCount);
}

static WINAPI HRESULT tt_IWICPalette_GetColors_Proxy(IWICPalette_ *iface, UINT colorCount, WICColor *pColors, UINT *pcActualColors)
{
    if (!wic_iface_valid(iface, 9) || !wic_probe_opt_arr_w(pColors, colorCount, sizeof(WICColor)) ||
        !wic_probe_opt_out(pcActualColors, sizeof(UINT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetColors(colorCount, pColors, pcActualColors);
}

static WINAPI HRESULT tt_IWICPalette_HasAlpha_Proxy(IWICPalette_ *iface, BOOL *pfHasAlpha)
{
    if (!wic_iface_valid(iface, 12) || !wic_probe_out(pfHasAlpha, sizeof(BOOL))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->HasAlpha(pfHasAlpha);
}

/* ===================================================================== IWICPixelFormatInfo */

static WINAPI HRESULT tt_IWICPixelFormatInfo_GetBitsPerPixel_Proxy(IWICPixelFormatInfo2_ *iface, UINT *bpp)
{
    if (!wic_iface_valid(iface, 13) || !wic_probe_out(bpp, sizeof(UINT))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetBitsPerPixel(bpp);
}

static WINAPI HRESULT tt_IWICPixelFormatInfo_GetChannelCount_Proxy(IWICPixelFormatInfo2_ *iface, UINT *count)
{
    if (!wic_iface_valid(iface, 14) || !wic_probe_out(count, sizeof(UINT))) return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetChannelCount(count);
}

static WINAPI HRESULT tt_IWICPixelFormatInfo_GetChannelMask_Proxy(IWICPixelFormatInfo2_ *iface, UINT channel, UINT buffer_size,
                                                                  BYTE *buffer, UINT *actual)
{
    if (!wic_iface_valid(iface, 15) || !wic_probe_opt_arr_w(buffer, buffer_size, 1) || !wic_probe_opt_out(actual, sizeof(UINT)))
        return E_INVALIDARG;
    tt::AppCall app;
    return iface->GetChannelMask(channel, buffer_size, buffer, actual);
}

/* ===================================================================== IWICStream */

static WINAPI HRESULT tt_IWICStream_InitializeFromIStream_Proxy(IWICStream_ *iface, IStream_ *pIStream)
{
    if (!wic_iface_valid(iface, 14)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->InitializeFromIStream(pIStream);
}

static WINAPI HRESULT tt_IWICStream_InitializeFromMemory_Proxy(IWICStream_ *iface, BYTE *pbBuffer, DWORD cbBufferSize)
{
    if (!wic_iface_valid(iface, 16) || !wic_probe_arr_r(pbBuffer, cbBufferSize, 1)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->InitializeFromMemory(pbBuffer, cbBufferSize);
}

TT_EXPORTS("windowscodecs", windowscodecs_proxy,
    TT_X(IEnumString_Next_WIC_Proxy),
    TT_X(IEnumString_Reset_WIC_Proxy),
    TT_X(IPropertyBag2_Write_Proxy),
    TT_X(IWICBitmapClipper_Initialize_Proxy),
    TT_X(IWICBitmapCodecInfo_DoesSupportAnimation_Proxy),
    TT_X(IWICBitmapCodecInfo_DoesSupportLossless_Proxy),
    TT_X(IWICBitmapCodecInfo_DoesSupportMultiframe_Proxy),
    TT_X(IWICBitmapCodecInfo_GetContainerFormat_Proxy),
    TT_X(IWICBitmapCodecInfo_GetDeviceManufacturer_Proxy),
    TT_X(IWICBitmapCodecInfo_GetDeviceModels_Proxy),
    TT_X(IWICBitmapCodecInfo_GetFileExtensions_Proxy),
    TT_X(IWICBitmapCodecInfo_GetMimeTypes_Proxy),
    TT_X(IWICBitmapDecoder_CopyPalette_Proxy),
    TT_X(IWICBitmapDecoder_GetColorContexts_Proxy),
    TT_X(IWICBitmapDecoder_GetDecoderInfo_Proxy),
    TT_X(IWICBitmapDecoder_GetFrameCount_Proxy),
    TT_X(IWICBitmapDecoder_GetFrame_Proxy),
    TT_X(IWICBitmapDecoder_GetMetadataQueryReader_Proxy),
    TT_X(IWICBitmapDecoder_GetPreview_Proxy),
    TT_X(IWICBitmapDecoder_GetThumbnail_Proxy),
    TT_X(IWICBitmapEncoder_Commit_Proxy),
    TT_X(IWICBitmapEncoder_CreateNewFrame_Proxy),
    TT_X(IWICBitmapEncoder_GetEncoderInfo_Proxy),
    TT_X(IWICBitmapEncoder_GetMetadataQueryWriter_Proxy),
    TT_X(IWICBitmapEncoder_Initialize_Proxy),
    TT_X(IWICBitmapEncoder_SetPalette_Proxy),
    TT_X(IWICBitmapEncoder_SetThumbnail_Proxy),
    TT_X(IWICBitmapFlipRotator_Initialize_Proxy),
    TT_X(IWICBitmapFrameDecode_GetColorContexts_Proxy),
    TT_X(IWICBitmapFrameDecode_GetMetadataQueryReader_Proxy),
    TT_X(IWICBitmapFrameDecode_GetThumbnail_Proxy),
    TT_X(IWICBitmapFrameEncode_Commit_Proxy),
    TT_X(IWICBitmapFrameEncode_GetMetadataQueryWriter_Proxy),
    TT_X(IWICBitmapFrameEncode_Initialize_Proxy),
    TT_X(IWICBitmapFrameEncode_SetColorContexts_Proxy),
    TT_X(IWICBitmapFrameEncode_SetResolution_Proxy),
    TT_X(IWICBitmapFrameEncode_SetSize_Proxy),
    TT_X(IWICBitmapFrameEncode_SetThumbnail_Proxy),
    TT_X(IWICBitmapFrameEncode_WriteSource_Proxy),
    TT_X(IWICBitmapLock_GetDataPointer_STA_Proxy),
    TT_X(IWICBitmapLock_GetStride_Proxy),
    TT_X(IWICBitmapScaler_Initialize_Proxy),
    TT_X(IWICBitmapSource_CopyPalette_Proxy),
    TT_X(IWICBitmapSource_CopyPixels_Proxy),
    TT_X(IWICBitmapSource_GetPixelFormat_Proxy),
    TT_X(IWICBitmapSource_GetResolution_Proxy),
    TT_X(IWICBitmapSource_GetSize_Proxy),
    TT_X(IWICBitmap_Lock_Proxy),
    TT_X(IWICBitmap_SetPalette_Proxy),
    TT_X(IWICBitmap_SetResolution_Proxy),
    TT_X(IWICColorContext_InitializeFromMemory_Proxy),
    TT_X(IWICComponentFactory_CreateMetadataWriterFromReader_Proxy),
    TT_X(IWICComponentFactory_CreateQueryWriterFromBlockWriter_Proxy),
    TT_X(IWICComponentInfo_GetAuthor_Proxy),
    TT_X(IWICComponentInfo_GetCLSID_Proxy),
    TT_X(IWICComponentInfo_GetFriendlyName_Proxy),
    TT_X(IWICComponentInfo_GetSpecVersion_Proxy),
    TT_X(IWICComponentInfo_GetVersion_Proxy),
    TT_X(IWICFastMetadataEncoder_Commit_Proxy),
    TT_X(IWICFastMetadataEncoder_GetMetadataQueryWriter_Proxy),
    TT_X(IWICFormatConverter_Initialize_Proxy),
    TT_X(IWICImagingFactory_CreateBitmapClipper_Proxy),
    TT_X(IWICImagingFactory_CreateBitmapFlipRotator_Proxy),
    TT_X(IWICImagingFactory_CreateBitmapFromHBITMAP_Proxy),
    TT_X(IWICImagingFactory_CreateBitmapFromHICON_Proxy),
    TT_X(IWICImagingFactory_CreateBitmapFromMemory_Proxy),
    TT_X(IWICImagingFactory_CreateBitmapFromSource_Proxy),
    TT_X(IWICImagingFactory_CreateBitmapScaler_Proxy),
    TT_X(IWICImagingFactory_CreateBitmap_Proxy),
    TT_X(IWICImagingFactory_CreateComponentInfo_Proxy),
    TT_X(IWICImagingFactory_CreateDecoderFromFileHandle_Proxy),
    TT_X(IWICImagingFactory_CreateDecoderFromFilename_Proxy),
    TT_X(IWICImagingFactory_CreateDecoderFromStream_Proxy),
    TT_X(IWICImagingFactory_CreateEncoder_Proxy),
    TT_X(IWICImagingFactory_CreateFastMetadataEncoderFromDecoder_Proxy),
    TT_X(IWICImagingFactory_CreateFastMetadataEncoderFromFrameDecode_Proxy),
    TT_X(IWICImagingFactory_CreateFormatConverter_Proxy),
    TT_X(IWICImagingFactory_CreatePalette_Proxy),
    TT_X(IWICImagingFactory_CreateQueryWriterFromReader_Proxy),
    TT_X(IWICImagingFactory_CreateQueryWriter_Proxy),
    TT_X(IWICImagingFactory_CreateStream_Proxy),
    TT_X(IWICMetadataBlockReader_GetCount_Proxy),
    TT_X(IWICMetadataBlockReader_GetReaderByIndex_Proxy),
    TT_X(IWICMetadataQueryReader_GetContainerFormat_Proxy),
    TT_X(IWICMetadataQueryReader_GetEnumerator_Proxy),
    TT_X(IWICMetadataQueryReader_GetLocation_Proxy),
    TT_X(IWICMetadataQueryReader_GetMetadataByName_Proxy),
    TT_X(IWICMetadataQueryWriter_RemoveMetadataByName_Proxy),
    TT_X(IWICMetadataQueryWriter_SetMetadataByName_Proxy),
    TT_X(IWICPalette_GetColorCount_Proxy),
    TT_X(IWICPalette_GetColors_Proxy),
    TT_X(IWICPalette_GetType_Proxy),
    TT_X(IWICPalette_HasAlpha_Proxy),
    TT_X(IWICPalette_InitializeCustom_Proxy),
    TT_X(IWICPalette_InitializeFromBitmap_Proxy),
    TT_X(IWICPalette_InitializeFromPalette_Proxy),
    TT_X(IWICPalette_InitializePredefined_Proxy),
    TT_X(IWICPixelFormatInfo_GetBitsPerPixel_Proxy),
    TT_X(IWICPixelFormatInfo_GetChannelCount_Proxy),
    TT_X(IWICPixelFormatInfo_GetChannelMask_Proxy),
    TT_X(IWICStream_InitializeFromIStream_Proxy),
    TT_X(IWICStream_InitializeFromMemory_Proxy),
    TT_X(WICCreateColorContext_Proxy))

/* ===================================================================== windowscodecsext.dll */

#ifndef CLASS_E_CLASSNOTAVAILABLE
#define CLASS_E_CLASSNOTAVAILABLE ((HRESULT)0x80040111)
#endif

static WINAPI HRESULT tt_WICCreateColorTransform_Proxy(IWICColorTransform_ **ppIWICColorTransform)
{
    return wic_create_color_transformer(ppIWICColorTransform);
}

static WINAPI HRESULT tt_IWICColorTransform_Initialize_Proxy(IWICColorTransform_ *iface, IWICBitmapSource_ *pIBitmapSource,
                                                             IWICColorContext_ *pIContextSource, IWICColorContext_ *pIContextDest,
                                                             const GUID *pixelFmtDest)
{
    if (!wic_iface_valid(iface, 8) || !wic_probe_guid_r(pixelFmtDest)) return E_INVALIDARG;
    tt::AppCall app;
    return iface->Initialize(pIBitmapSource, pIContextSource, pIContextDest, pixelFmtDest);
}

static WINAPI HRESULT tt_wcext_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!wic_probe_guid_r(rclsid) || !wic_probe_guid_r(riid) || !wic_probe_out(ppv, sizeof(*ppv)))
        return E_INVALIDARG;
    *ppv = nullptr;
    if (*rclsid == CLSID_WICImagingFactory || *rclsid == CLSID_WICImagingFactory2) {
        return tt_dll_get_class_object(rclsid, riid, ppv);
    }
    return CLASS_E_CLASSNOTAVAILABLE;
}

TT_EXPORTS("windowscodecsext", windowscodecsext,
    { "DllGetClassObject", (void *)tt_wcext_DllGetClassObject },
    TT_X(IWICColorTransform_Initialize_Proxy),
    TT_X(WICCreateColorTransform_Proxy))
