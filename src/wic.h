/*
 * Windows Imaging Component (windowscodecs.dll), shared between src/wic*.cpp.
 *
 * Interfaces have external linkage on purpose: the runtime calls methods of application objects
 * (a bitmap source handed to a converter, an IStream handed to a decoder), and an interface with
 * internal linkage and one implementation in its file gets devirtualised (CLAUDE.md gotchas).
 */
#pragma once
#include "titania.h"
#include "com.h"
#include "istream.h"
#include "wic_guids.h"
#include "util/dib.h"
#include <memory>
#include <vector>
#include <string>

#ifndef SUCCEEDED
#define SUCCEEDED(hr) ((HRESULT)(hr) >= 0)
#define FAILED(hr) ((HRESULT)(hr) < 0)
#endif

typedef uint32_t WICColor;
struct WICRect { INT X, Y, Width, Height; };

#define WINCODEC_ERR_WRONGSTATE ((HRESULT)0x88982f04)
#define WINCODEC_ERR_VALUEOUTOFRANGE ((HRESULT)0x88982f05)
#define WINCODEC_ERR_UNKNOWNIMAGEFORMAT ((HRESULT)0x88982f07)
#define WINCODEC_ERR_UNSUPPORTEDVERSION ((HRESULT)0x88982f0b)
#define WINCODEC_ERR_NOTINITIALIZED ((HRESULT)0x88982f0c)
#define WINCODEC_ERR_ALREADYLOCKED ((HRESULT)0x88982f0d)
#define WINCODEC_ERR_PROPERTYNOTFOUND ((HRESULT)0x88982f40)
#define WINCODEC_ERR_PROPERTYNOTSUPPORTED ((HRESULT)0x88982f41)
#define WINCODEC_ERR_CODECNOTHUMBNAIL ((HRESULT)0x88982f44)
#define WINCODEC_ERR_PALETTEUNAVAILABLE ((HRESULT)0x88982f45)
#define WINCODEC_ERR_CODECTOOMANYSCANLINES ((HRESULT)0x88982f46)
#define WINCODEC_ERR_COMPONENTNOTFOUND ((HRESULT)0x88982f50)
#define WINCODEC_ERR_IMAGESIZEOUTOFRANGE ((HRESULT)0x88982f51)
#define WINCODEC_ERR_BADIMAGE ((HRESULT)0x88982f60)
#define WINCODEC_ERR_BADHEADER ((HRESULT)0x88982f61)
#define WINCODEC_ERR_FRAMEMISSING ((HRESULT)0x88982f62)
#define WINCODEC_ERR_BADSTREAMDATA ((HRESULT)0x88982f70)
#define WINCODEC_ERR_STREAMWRITE ((HRESULT)0x88982f71)
#define WINCODEC_ERR_STREAMREAD ((HRESULT)0x88982f72)
#define WINCODEC_ERR_STREAMNOTAVAILABLE ((HRESULT)0x88982f73)
#define WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT ((HRESULT)0x88982f80)
#define WINCODEC_ERR_UNSUPPORTEDOPERATION ((HRESULT)0x88982f81)
#define WINCODEC_ERR_INSUFFICIENTBUFFER ((HRESULT)0x88982f8c)
#define WINCODEC_ERR_PROPERTYUNEXPECTEDTYPE ((HRESULT)0x88982f8e)
#define WINCODEC_ERR_INVALIDQUERYREQUEST ((HRESULT)0x88982f90)
#define WINCODEC_ERR_UNEXPECTEDMETADATATYPE ((HRESULT)0x88982f91)
#define WINCODEC_ERR_REQUESTONLYVALIDATMETADATAROOT ((HRESULT)0x88982f92)
#define WINCODEC_ERR_INVALIDQUERYCHARACTER ((HRESULT)0x88982f93)
enum { WICMetadataCreationFailUnknown = 0x10000 };
#define WIC_HR_WIN32(e) ((HRESULT)(0x80070000u | ((e) & 0xffff)))
#define STG_E_MEDIUMFULL_ ((HRESULT)0x80030070)
#define E_ACCESSDENIED_ ((HRESULT)0x80070005)
#define WIC_E_OVERFLOW ((HRESULT)0x80070216)   /* INTSAFE_E_ARITHMETIC_OVERFLOW */

enum { WICDecodeMetadataCacheOnDemand = 0, WICDecodeMetadataCacheOnLoad = 1 };
enum { WICBitmapNoCache = 0, WICBitmapCacheOnDemand = 1, WICBitmapCacheOnLoad = 2 };
enum { WICBitmapLockRead = 1, WICBitmapLockWrite = 2 };
enum { WICDecoder = 1, WICEncoder = 2, WICPixelFormatConverter = 4, WICMetadataReader = 8, WICMetadataWriter = 0x10,
       WICPixelFormat = 0x20, WICAllComponents = 0x3f };
enum { WICBitmapPaletteTypeCustom = 0, WICBitmapPaletteTypeMedianCut = 1, WICBitmapPaletteTypeFixedBW = 2,
       WICBitmapPaletteTypeFixedHalftone8 = 3, WICBitmapPaletteTypeFixedHalftone27 = 4, WICBitmapPaletteTypeFixedHalftone64 = 5,
       WICBitmapPaletteTypeFixedHalftone125 = 6, WICBitmapPaletteTypeFixedHalftone216 = 7, WICBitmapPaletteTypeFixedHalftone252 = 8,
       WICBitmapPaletteTypeFixedHalftone256 = 9, WICBitmapPaletteTypeFixedGray4 = 10, WICBitmapPaletteTypeFixedGray16 = 11,
       WICBitmapPaletteTypeFixedGray256 = 12 };
enum { WICBitmapInterpolationModeNearestNeighbor = 0, WICBitmapInterpolationModeLinear = 1, WICBitmapInterpolationModeCubic = 2,
       WICBitmapInterpolationModeFant = 3, WICBitmapInterpolationModeHighQualityCubic = 4 };

struct IWICPalette_;
struct IWICBitmapLock_;
struct IWICMetadataQueryReader_;
struct IWICMetadataQueryWriter_;
struct IWICColorContext_;
struct IWICBitmapDecoderInfo_;
struct IWICBitmapEncoderInfo_;
struct IWICMetadataReader_;
struct IWICMetadataWriter_;
struct IWICMetadataBlockReader_;
struct IWICMetadataBlockWriter_;
struct IWICFastMetadataEncoder_;
struct IEnumUnknown_;
struct IEnumString_;
struct IPropertyBag2_;
typedef PROPVARIANT VARIANT_;   /* the same layout for the scalar types the property bags carry */

struct IWICBitmapSource_ : tt::IUnknown {
    virtual HRESULT WINAPI GetSize(UINT *w, UINT *h) = 0;
    virtual HRESULT WINAPI GetPixelFormat(GUID *fmt) = 0;
    virtual HRESULT WINAPI GetResolution(double *x, double *y) = 0;
    virtual HRESULT WINAPI CopyPalette(IWICPalette_ *pal) = 0;
    virtual HRESULT WINAPI CopyPixels(const WICRect *rc, UINT stride, UINT size, BYTE *buf) = 0;
};
struct IWICBitmapLock_ : tt::IUnknown {
    virtual HRESULT WINAPI GetSize(UINT *w, UINT *h) = 0;
    virtual HRESULT WINAPI GetStride(UINT *stride) = 0;
    virtual HRESULT WINAPI GetDataPointer(UINT *size, BYTE **data) = 0;
    virtual HRESULT WINAPI GetPixelFormat(GUID *fmt) = 0;
};
struct IWICBitmap_ : IWICBitmapSource_ {
    virtual HRESULT WINAPI Lock(const WICRect *rc, DWORD flags, IWICBitmapLock_ **lock) = 0;
    virtual HRESULT WINAPI SetPalette(IWICPalette_ *pal) = 0;
    virtual HRESULT WINAPI SetResolution(double x, double y) = 0;
};
struct IMILBitmapSource_ : tt::IUnknown {
    virtual HRESULT WINAPI GetSize(UINT *w, UINT *h) = 0;
    virtual HRESULT WINAPI GetPixelFormat(int *fmt) = 0;
    virtual HRESULT WINAPI GetResolution(double *x, double *y) = 0;
    virtual HRESULT WINAPI CopyPalette(IWICPalette_ *pal) = 0;
    virtual HRESULT WINAPI CopyPixels(const WICRect *rc, UINT stride, UINT size, BYTE *buf) = 0;
};
struct IMILBitmapLock_ : tt::IUnknown {
    virtual HRESULT WINAPI GetSize(UINT *w, UINT *h) = 0;
    virtual HRESULT WINAPI GetStride(UINT *stride) = 0;
    virtual HRESULT WINAPI GetDataPointer(UINT *size, BYTE **data) = 0;
    virtual HRESULT WINAPI GetPixelFormat(int *fmt) = 0;
};
struct IMILBitmap_ : IMILBitmapSource_ {
    virtual HRESULT WINAPI unknown1(void **out) = 0;
    virtual HRESULT WINAPI Lock(const WICRect *rc, DWORD flags, IMILBitmapLock_ **lock) = 0;
    virtual HRESULT WINAPI Unlock(IMILBitmapLock_ *lock) = 0;
    virtual HRESULT WINAPI SetPalette(IWICPalette_ *pal) = 0;
    virtual HRESULT WINAPI SetResolution(double x, double y) = 0;
    virtual HRESULT WINAPI AddDirtyRect(const WICRect *rc) = 0;
};
struct IMILBitmapScaler_ : IMILBitmapSource_ {
    virtual HRESULT WINAPI unknown1(void **out) = 0;
    virtual HRESULT WINAPI Initialize(IMILBitmapSource_ *src, UINT w, UINT h, DWORD mode) = 0;
};
struct IWICPalette_ : tt::IUnknown {
    virtual HRESULT WINAPI InitializePredefined(DWORD type, BOOL transparent) = 0;
    virtual HRESULT WINAPI InitializeCustom(const WICColor *colors, UINT count) = 0;
    virtual HRESULT WINAPI InitializeFromBitmap(IWICBitmapSource_ *src, UINT count, BOOL transparent) = 0;
    virtual HRESULT WINAPI InitializeFromPalette(IWICPalette_ *pal) = 0;
    virtual HRESULT WINAPI GetType(DWORD *type) = 0;
    virtual HRESULT WINAPI GetColorCount(UINT *count) = 0;
    virtual HRESULT WINAPI GetColors(UINT count, WICColor *colors, UINT *actual) = 0;
    virtual HRESULT WINAPI IsBlackWhite(BOOL *r) = 0;
    virtual HRESULT WINAPI IsGrayscale(BOOL *r) = 0;
    virtual HRESULT WINAPI HasAlpha(BOOL *r) = 0;
};
struct IWICFormatConverter_ : IWICBitmapSource_ {
    virtual HRESULT WINAPI Initialize(IWICBitmapSource_ *src, const GUID *dst, DWORD dither, IWICPalette_ *pal, double alpha_threshold, DWORD pal_type) = 0;
    virtual HRESULT WINAPI CanConvert(const GUID *src, const GUID *dst, BOOL *can) = 0;
};
struct IWICBitmapScaler_ : IWICBitmapSource_ {
    virtual HRESULT WINAPI Initialize(IWICBitmapSource_ *src, UINT w, UINT h, DWORD mode) = 0;
};
struct IWICBitmapClipper_ : IWICBitmapSource_ {
    virtual HRESULT WINAPI Initialize(IWICBitmapSource_ *src, const WICRect *rc) = 0;
};
struct IWICBitmapFlipRotator_ : IWICBitmapSource_ {
    virtual HRESULT WINAPI Initialize(IWICBitmapSource_ *src, DWORD options) = 0;
};
struct IWICColorTransform_ : IWICBitmapSource_ {
    virtual HRESULT WINAPI Initialize(IWICBitmapSource_ *src, IWICColorContext_ *from, IWICColorContext_ *to, const GUID *fmt) = 0;
};
struct IWICColorContext_ : tt::IUnknown {
    virtual HRESULT WINAPI InitializeFromFilename(const WCHAR *name) = 0;
    virtual HRESULT WINAPI InitializeFromMemory(const BYTE *data, UINT size) = 0;
    virtual HRESULT WINAPI InitializeFromExifColorSpace(UINT value) = 0;
    virtual HRESULT WINAPI GetType(DWORD *type) = 0;
    virtual HRESULT WINAPI GetProfileBytes(UINT size, BYTE *buf, UINT *actual) = 0;
    virtual HRESULT WINAPI GetExifColorSpace(UINT *value) = 0;
};
struct IWICBitmapFrameDecode_ : IWICBitmapSource_ {
    virtual HRESULT WINAPI GetMetadataQueryReader(IWICMetadataQueryReader_ **r) = 0;
    virtual HRESULT WINAPI GetColorContexts(UINT count, IWICColorContext_ **ctx, UINT *actual) = 0;
    virtual HRESULT WINAPI GetThumbnail(IWICBitmapSource_ **thumb) = 0;
};
struct IWICBitmapDecoder_ : tt::IUnknown {
    virtual HRESULT WINAPI QueryCapability(IStream_ *s, DWORD *caps) = 0;
    virtual HRESULT WINAPI Initialize(IStream_ *s, DWORD options) = 0;
    virtual HRESULT WINAPI GetContainerFormat(GUID *fmt) = 0;
    virtual HRESULT WINAPI GetDecoderInfo(IWICBitmapDecoderInfo_ **info) = 0;
    virtual HRESULT WINAPI CopyPalette(IWICPalette_ *pal) = 0;
    virtual HRESULT WINAPI GetMetadataQueryReader(IWICMetadataQueryReader_ **r) = 0;
    virtual HRESULT WINAPI GetPreview(IWICBitmapSource_ **s) = 0;
    virtual HRESULT WINAPI GetColorContexts(UINT count, IWICColorContext_ **ctx, UINT *actual) = 0;
    virtual HRESULT WINAPI GetThumbnail(IWICBitmapSource_ **s) = 0;
    virtual HRESULT WINAPI GetFrameCount(UINT *n) = 0;
    virtual HRESULT WINAPI GetFrame(UINT i, IWICBitmapFrameDecode_ **f) = 0;
};
struct IWICBitmapFrameEncode_ : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(IPropertyBag2_ *opts) = 0;
    virtual HRESULT WINAPI SetSize(UINT w, UINT h) = 0;
    virtual HRESULT WINAPI SetResolution(double x, double y) = 0;
    virtual HRESULT WINAPI SetPixelFormat(GUID *fmt) = 0;
    virtual HRESULT WINAPI SetColorContexts(UINT count, IWICColorContext_ **ctx) = 0;
    virtual HRESULT WINAPI SetPalette(IWICPalette_ *pal) = 0;
    virtual HRESULT WINAPI SetThumbnail(IWICBitmapSource_ *s) = 0;
    virtual HRESULT WINAPI WritePixels(UINT lines, UINT stride, UINT size, BYTE *px) = 0;
    virtual HRESULT WINAPI WriteSource(IWICBitmapSource_ *s, WICRect *rc) = 0;
    virtual HRESULT WINAPI Commit() = 0;
    virtual HRESULT WINAPI GetMetadataQueryWriter(IWICMetadataQueryWriter_ **w) = 0;
};
struct IWICBitmapEncoder_ : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(IStream_ *s, DWORD cache) = 0;
    virtual HRESULT WINAPI GetContainerFormat(GUID *fmt) = 0;
    virtual HRESULT WINAPI GetEncoderInfo(IWICBitmapEncoderInfo_ **info) = 0;
    virtual HRESULT WINAPI SetColorContexts(UINT count, IWICColorContext_ **ctx) = 0;
    virtual HRESULT WINAPI SetPalette(IWICPalette_ *pal) = 0;
    virtual HRESULT WINAPI SetThumbnail(IWICBitmapSource_ *s) = 0;
    virtual HRESULT WINAPI SetPreview(IWICBitmapSource_ *s) = 0;
    virtual HRESULT WINAPI CreateNewFrame(IWICBitmapFrameEncode_ **f, IPropertyBag2_ **opts) = 0;
    virtual HRESULT WINAPI Commit() = 0;
    virtual HRESULT WINAPI GetMetadataQueryWriter(IWICMetadataQueryWriter_ **w) = 0;
};
struct IWICStream_ : IStream_ {
    virtual HRESULT WINAPI InitializeFromIStream(IStream_ *s) = 0;
    virtual HRESULT WINAPI InitializeFromFilename(const WCHAR *name, DWORD access) = 0;
    virtual HRESULT WINAPI InitializeFromMemory(BYTE *buf, DWORD size) = 0;
    virtual HRESULT WINAPI InitializeFromIStreamRegion(IStream_ *s, uint64_t offset, uint64_t max) = 0;
};
struct IWICComponentInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetComponentType(DWORD *t) = 0;
    virtual HRESULT WINAPI GetCLSID(GUID *clsid) = 0;
    virtual HRESULT WINAPI GetSigningStatus(DWORD *s) = 0;
    virtual HRESULT WINAPI GetAuthor(UINT cch, WCHAR *s, UINT *actual) = 0;
    virtual HRESULT WINAPI GetVendorGUID(GUID *g) = 0;
    virtual HRESULT WINAPI GetVersion(UINT cch, WCHAR *s, UINT *actual) = 0;
    virtual HRESULT WINAPI GetSpecVersion(UINT cch, WCHAR *s, UINT *actual) = 0;
    virtual HRESULT WINAPI GetFriendlyName(UINT cch, WCHAR *s, UINT *actual) = 0;
};
struct IWICPixelFormatInfo2_ : IWICComponentInfo_ {
    virtual HRESULT WINAPI GetFormatGUID(GUID *g) = 0;
    virtual HRESULT WINAPI GetColorContext(IWICColorContext_ **c) = 0;
    virtual HRESULT WINAPI GetBitsPerPixel(UINT *bpp) = 0;
    virtual HRESULT WINAPI GetChannelCount(UINT *n) = 0;
    virtual HRESULT WINAPI GetChannelMask(UINT ch, UINT cb, BYTE *mask, UINT *actual) = 0;
    virtual HRESULT WINAPI SupportsTransparency(BOOL *r) = 0;
    virtual HRESULT WINAPI GetNumericRepresentation(DWORD *r) = 0;
};
struct WICBitmapPattern { alignas(8) uint64_t Position; ULONG Length; BYTE *Pattern; BYTE *Mask; BOOL EndOfStream; };
struct WICMetadataPattern { alignas(8) uint64_t Position; ULONG Length; BYTE *Pattern; BYTE *Mask; alignas(8) uint64_t DataOffset; };
struct WICMetadataHeader { alignas(8) uint64_t Position; ULONG Length; BYTE *Header; alignas(8) uint64_t DataOffset; };
#ifdef __x86_64__
static_assert(sizeof(WICBitmapPattern) == 40, "WICBitmapPattern x64 ABI");
static_assert(sizeof(WICMetadataPattern) == 40, "WICMetadataPattern x64 ABI");
static_assert(sizeof(WICMetadataHeader) == 32, "WICMetadataHeader x64 ABI");
#else
static_assert(sizeof(WICBitmapPattern) == 24, "WICBitmapPattern i386 ABI");
static_assert(sizeof(WICMetadataPattern) == 32 && offsetof(WICMetadataPattern, DataOffset) == 24, "WICMetadataPattern i386 ABI");
static_assert(sizeof(WICMetadataHeader) == 24 && offsetof(WICMetadataHeader, DataOffset) == 16, "WICMetadataHeader i386 ABI");
#endif
struct IWICMetadataHandlerInfo_ : IWICComponentInfo_ {
    virtual HRESULT WINAPI GetMetadataFormat(GUID *g) = 0;
    virtual HRESULT WINAPI GetContainerFormats(UINT count, GUID *fmts, UINT *actual) = 0;
    virtual HRESULT WINAPI GetDeviceManufacturer(UINT cch, WCHAR *s, UINT *actual) = 0;
    virtual HRESULT WINAPI GetDeviceModels(UINT cch, WCHAR *s, UINT *actual) = 0;
    virtual HRESULT WINAPI DoesRequireFullStream(BOOL *r) = 0;
    virtual HRESULT WINAPI DoesSupportPadding(BOOL *r) = 0;
    virtual HRESULT WINAPI DoesRequireFixedSize(BOOL *r) = 0;
};
struct IWICMetadataReaderInfo_ : IWICMetadataHandlerInfo_ {
    virtual HRESULT WINAPI GetPatterns(const GUID *container, UINT size, WICMetadataPattern *p, UINT *count, UINT *actual) = 0;
    virtual HRESULT WINAPI MatchesPattern(const GUID *container, IStream_ *s, BOOL *r) = 0;
    virtual HRESULT WINAPI CreateInstance(IWICMetadataReader_ **r) = 0;
};
struct IWICMetadataWriterInfo_ : IWICMetadataHandlerInfo_ {
    virtual HRESULT WINAPI GetHeader(const GUID *container, UINT size, WICMetadataHeader *h, UINT *actual) = 0;
    virtual HRESULT WINAPI CreateInstance(IWICMetadataWriter_ **w) = 0;
};
struct IWICPersistStream_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *clsid) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IStream_ *s) = 0;
    virtual HRESULT WINAPI Save(IStream_ *s, BOOL clear_dirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *size) = 0;
    virtual HRESULT WINAPI LoadEx(IStream_ *s, const GUID *vendor, DWORD opts) = 0;
    virtual HRESULT WINAPI SaveEx(IStream_ *s, DWORD opts, BOOL clear_dirty) = 0;
};
struct IWICStreamProvider_ : tt::IUnknown {
    virtual HRESULT WINAPI GetStream(IStream_ **s) = 0;
    virtual HRESULT WINAPI GetPersistOptions(DWORD *opts) = 0;
    virtual HRESULT WINAPI GetPreferredVendorGUID(GUID *vendor) = 0;
    virtual HRESULT WINAPI RefreshStream() = 0;
};
struct IWICBitmapCodecInfo_ : IWICComponentInfo_ {
    virtual HRESULT WINAPI GetContainerFormat(GUID *g) = 0;
    virtual HRESULT WINAPI GetPixelFormats(UINT count, GUID *fmts, UINT *actual) = 0;
    virtual HRESULT WINAPI GetColorManagementVersion(UINT cch, WCHAR *s, UINT *actual) = 0;
    virtual HRESULT WINAPI GetDeviceManufacturer(UINT cch, WCHAR *s, UINT *actual) = 0;
    virtual HRESULT WINAPI GetDeviceModels(UINT cch, WCHAR *s, UINT *actual) = 0;
    virtual HRESULT WINAPI GetMimeTypes(UINT cch, WCHAR *s, UINT *actual) = 0;
    virtual HRESULT WINAPI GetFileExtensions(UINT cch, WCHAR *s, UINT *actual) = 0;
    virtual HRESULT WINAPI DoesSupportAnimation(BOOL *r) = 0;
    virtual HRESULT WINAPI DoesSupportChromaKey(BOOL *r) = 0;
    virtual HRESULT WINAPI DoesSupportLossless(BOOL *r) = 0;
    virtual HRESULT WINAPI DoesSupportMultiframe(BOOL *r) = 0;
    virtual HRESULT WINAPI MatchesMimeType(const WCHAR *mime, BOOL *r) = 0;
};
/* decoder info: + GetPatterns, MatchesPattern, CreateInstance; encoder info: + CreateInstance */
struct IWICBitmapDecoderInfo_ : IWICBitmapCodecInfo_ {
    virtual HRESULT WINAPI GetPatterns(UINT size, WICBitmapPattern *p, UINT *count, UINT *actual) = 0;
    virtual HRESULT WINAPI MatchesPattern(IStream_ *s, BOOL *r) = 0;
    virtual HRESULT WINAPI CreateInstance(IWICBitmapDecoder_ **d) = 0;
};
struct IWICBitmapEncoderInfo_ : IWICBitmapCodecInfo_ {
    virtual HRESULT WINAPI CreateInstance(IWICBitmapEncoder_ **e) = 0;
};
struct IWICFormatConverterInfo_ : IWICComponentInfo_ {
    virtual HRESULT WINAPI GetPixelFormats(UINT count, GUID *fmts, UINT *actual) = 0;
    virtual HRESULT WINAPI CreateInstance(IWICFormatConverter_ **c) = 0;
};
struct IWICMetadataQueryReader_ : tt::IUnknown {
    virtual HRESULT WINAPI GetContainerFormat(GUID *g) = 0;
    virtual HRESULT WINAPI GetLocation(UINT cch, WCHAR *s, UINT *actual) = 0;
    virtual HRESULT WINAPI GetMetadataByName(const WCHAR *name, PROPVARIANT *v) = 0;
    virtual HRESULT WINAPI GetEnumerator(IEnumString_ **e) = 0;
};
struct IWICMetadataQueryWriter_ : IWICMetadataQueryReader_ {
    virtual HRESULT WINAPI SetMetadataByName(const WCHAR *name, const PROPVARIANT *v) = 0;
    virtual HRESULT WINAPI RemoveMetadataByName(const WCHAR *name) = 0;
};
struct IWICEnumMetadataItem_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, PROPVARIANT *schema, PROPVARIANT *id, PROPVARIANT *val, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IWICEnumMetadataItem_ **e) = 0;
};
struct IWICMetadataReader_ : tt::IUnknown {
    virtual HRESULT WINAPI GetMetadataFormat(GUID *g) = 0;
    virtual HRESULT WINAPI GetMetadataHandlerInfo(void **info) = 0;
    virtual HRESULT WINAPI GetCount(UINT *n) = 0;
    virtual HRESULT WINAPI GetValueByIndex(UINT i, PROPVARIANT *schema, PROPVARIANT *id, PROPVARIANT *val) = 0;
    virtual HRESULT WINAPI GetValue(const PROPVARIANT *schema, const PROPVARIANT *id, PROPVARIANT *val) = 0;
    virtual HRESULT WINAPI GetEnumerator(IWICEnumMetadataItem_ **e) = 0;
};
struct IWICMetadataWriter_ : IWICMetadataReader_ {
    virtual HRESULT WINAPI SetValue(const PROPVARIANT *schema, const PROPVARIANT *id, const PROPVARIANT *val) = 0;
    virtual HRESULT WINAPI SetValueByIndex(UINT i, const PROPVARIANT *schema, const PROPVARIANT *id, const PROPVARIANT *val) = 0;
    virtual HRESULT WINAPI RemoveValue(const PROPVARIANT *schema, const PROPVARIANT *id) = 0;
    virtual HRESULT WINAPI RemoveValueByIndex(UINT i) = 0;
};
struct IWICMetadataBlockReader_ : tt::IUnknown {
    virtual HRESULT WINAPI GetContainerFormat(GUID *g) = 0;
    virtual HRESULT WINAPI GetCount(UINT *n) = 0;
    virtual HRESULT WINAPI GetReaderByIndex(UINT i, IWICMetadataReader_ **r) = 0;
    virtual HRESULT WINAPI GetEnumerator(IEnumUnknown_ **e) = 0;
};
struct IWICMetadataBlockWriter_ : IWICMetadataBlockReader_ {
    virtual HRESULT WINAPI InitializeFromBlockReader(IWICMetadataBlockReader_ *r) = 0;
    virtual HRESULT WINAPI GetWriterByIndex(UINT i, IWICMetadataWriter_ **w) = 0;
    virtual HRESULT WINAPI AddWriter(IWICMetadataWriter_ *w) = 0;
    virtual HRESULT WINAPI SetWriterByIndex(UINT i, IWICMetadataWriter_ *w) = 0;
    virtual HRESULT WINAPI RemoveWriterByIndex(UINT i) = 0;
};
struct IWICFastMetadataEncoder_ : tt::IUnknown {
    virtual HRESULT WINAPI Commit() = 0;
    virtual HRESULT WINAPI GetMetadataQueryWriter(IWICMetadataQueryWriter_ **w) = 0;
};
struct IEnumUnknown_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, tt::IUnknown **out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumUnknown_ **e) = 0;
};
struct IEnumString_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, WCHAR **out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumString_ **e) = 0;
};
struct PROPBAG2_ { DWORD dwType; USHORT vt; USHORT cfType; DWORD dwHint; WCHAR *pstrName; GUID clsid; };
struct IPropertyBag2_ : tt::IUnknown {
    virtual HRESULT WINAPI Read(ULONG n, PROPBAG2_ *props, void *log, VARIANT_ *vals, HRESULT *errs) = 0;
    virtual HRESULT WINAPI Write(ULONG n, PROPBAG2_ *props, VARIANT_ *vals) = 0;
    virtual HRESULT WINAPI CountProperties(ULONG *n) = 0;
    virtual HRESULT WINAPI GetPropertyInfo(ULONG first, ULONG n, PROPBAG2_ *props, ULONG *got) = 0;
    virtual HRESULT WINAPI LoadObject(const WCHAR *name, DWORD hint, tt::IUnknown *obj, void *log) = 0;
};
/* DDS (Windows 8.1+) */
struct WICDdsParameters { UINT Width, Height, Depth, MipLevels, ArraySize; DWORD DxgiFormat; DWORD Dimension; DWORD AlphaMode; };
struct WICDdsFormatInfo { DWORD DxgiFormat; UINT BytesPerBlock, BlockWidth, BlockHeight; };
struct IWICDdsDecoder_ : tt::IUnknown {
    virtual HRESULT WINAPI GetParameters(WICDdsParameters *p) = 0;
    virtual HRESULT WINAPI GetFrame(UINT array, UINT mip, UINT slice, IWICBitmapFrameDecode_ **f) = 0;
};
struct IWICDdsFrameDecode_ : tt::IUnknown {
    virtual HRESULT WINAPI GetSizeInBlocks(UINT *w, UINT *h) = 0;
    virtual HRESULT WINAPI GetFormatInfo(WICDdsFormatInfo *i) = 0;
    virtual HRESULT WINAPI CopyBlocks(const WICRect *rc, UINT stride, UINT size, BYTE *buf) = 0;
};
struct IWICDdsEncoder_ : tt::IUnknown {
    virtual HRESULT WINAPI SetParameters(WICDdsParameters *p) = 0;
    virtual HRESULT WINAPI GetParameters(WICDdsParameters *p) = 0;
    virtual HRESULT WINAPI CreateNewFrame(IWICBitmapFrameEncode_ **out, UINT *array_index, UINT *mip_level, UINT *slice_index) = 0;
};
TT_GUID(IID_IPropertyBag2_, 0x22f55882, 0x280b, 0x11d0, 0xa8, 0xa9, 0x00, 0xa0, 0xc9, 0x0c, 0x20, 0x04);
TT_GUID(IID_IEnumUnknown_, 0x00000100, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumString_, 0x00000101, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ISequentialStream_, 0x0c733a30, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);

/* ---- pixel formats ---- */
enum : uint16_t {
    PF_INDEXED = 1, PF_ALPHA = 2, PF_PREMUL = 4, PF_LINEAR = 8, PF_GRAY = 0x10, PF_CONVERT = 0x20,  /* the converter reads and writes it */
    PF_CMYK = 0x40,
};
enum { NUM_UNSPEC = 0, NUM_INDEXED = 1, NUM_UINT = 2, NUM_SINT = 3, NUM_FIXED = 4, NUM_FLOAT = 5 };
struct wic_pf {
    const GUID *guid;
    const char *name;
    uint16_t bpp;
    uint8_t channels;
    uint8_t num;          /* WICPixelFormatNumericRepresentation */
    uint16_t flags;
    uint8_t id;           /* PFI_* below (0: a format WIC knows but Titania does not convert) */
};
enum {
    PFI_NONE, PFI_I1, PFI_I2, PFI_I4, PFI_I8, PFI_BW, PFI_G2, PFI_G4, PFI_G8, PFI_G16, PFI_A8, PFI_555, PFI_565, PFI_5551,
    PFI_BGR24, PFI_RGB24, PFI_BGR32, PFI_BGRA, PFI_PBGRA, PFI_RGB32, PFI_RGBA, PFI_PRGBA, PFI_GF32, PFI_RGB48, PFI_BGR48,
    PFI_RGB64, PFI_RGBA64, PFI_BGRA64, PFI_PRGBA64, PFI_PBGRA64, PFI_G16FIX, PFI_BGR101010, PFI_RGB48FIX, PFI_BGR48FIX,
    PFI_RGB96FIX, PFI_RGB96F, PFI_RGBA128F, PFI_PRGBA128F, PFI_RGB128F, PFI_CMYK32, PFI_RGBA64FIX, PFI_BGRA64FIX, PFI_RGB64FIX,
    PFI_RGBA128FIX, PFI_RGB128FIX, PFI_RGBA64H, PFI_PRGBA64H, PFI_RGB64H, PFI_RGB48H, PFI_RGBE, PFI_G16H, PFI_G32FIX,
    PFI_RGBA1010102, PFI_RGBA1010102XR, PFI_R10G10B10A2, PFI_CMYK64, PFI_COUNT
};
WINAPI const wic_pf *wic_pf_find(const GUID &g);
const wic_pf *wic_pf_by_id(int id);
const wic_pf *wic_pf_list(size_t *n);
static inline uint64_t wic_row_bytes(UINT bpp, UINT w) { return ((uint64_t)bpp * (uint64_t)w + 7u) / 8u; }
static inline uint64_t wic_default_stride(UINT bpp, UINT w)
{
    uint64_t s = 0;
    return tt_dib_stride((uint64_t)w, (uint32_t)bpp, &s) ? s : 0u;
}
/* Buffers sized by an image's header (review R2). With -fno-exceptions a std::vector that cannot allocate
 * ends the process, and a size computed in a 32-bit size_t wraps to a small buffer that the decode then
 * overruns. wic_alloc_size: a * b * c bytes, false when the product overflows or exceeds WIC_ALLOC_MAX (the
 * most a UINT buffer size can describe). Such buffers come from malloc (wic_buf), whose failure is
 * E_OUTOFMEMORY instead of std::terminate. */
constexpr uint64_t WIC_ALLOC_MAX = 0xFFFFFFFFull;
static inline bool wic_alloc_size(uint64_t a, uint64_t b, uint64_t c, size_t *out)
{
    uint64_t r;
    if (__builtin_mul_overflow(a, b, &r) || __builtin_mul_overflow(r, c, &r) || r > WIC_ALLOC_MAX || r > SIZE_MAX) return false;
    *out = (size_t)r;
    return true;
}
struct wic_buf {
    BYTE *p = nullptr;
    size_t n = 0;   /* the size alloc() was asked for */
    wic_buf() = default;
    wic_buf(const wic_buf &) = delete;
    wic_buf &operator=(const wic_buf &) = delete;
    ~wic_buf() { free(p); }
    bool alloc(size_t size) { free(p); p = (BYTE *)calloc(1, size ? size : 1); n = p ? size : 0; return p != nullptr; }   /* zeroed */
};

/* conversion (src/wic_convert.cpp) */
bool wic_can_convert(const wic_pf *src, const wic_pf *dst);
bool wic_default_can_convert(const wic_pf *src, const wic_pf *dst);
/* converts h rows of w pixels; palettes are needed for indexed sources and destinations */
void wic_convert(const wic_pf *src, const BYTE *s, size_t sstride, const wic_pf *dst, BYTE *d, size_t dstride, UINT w, UINT h,
                 const WICColor *spal, UINT nspal, const WICColor *dpal, UINT ndpal, double alpha_threshold);
/* the median-cut palette of a BGRA image */
std::vector<WICColor> wic_median_cut(const BYTE *bgra, size_t stride, UINT w, UINT h, UINT count, bool transparent);

/* ---- helpers (src/wic.cpp) ---- */
/* copies rc (NULL: everything) out of an image with Windows' CopyPixels argument checks */
HRESULT wic_copy_rect(const BYTE *src, UINT sstride, UINT w, UINT h, UINT bpp, const WICRect *rc, UINT stride, UINT size, BYTE *dst);
/* checks rc against w x h and fills a full rect for NULL */
HRESULT wic_check_rect(const WICRect *rc, UINT w, UINT h, UINT bpp, UINT stride, UINT size, const BYTE *buf, WICRect *out);
HRESULT wic_create_palette(IWICPalette_ **out);
HRESULT wic_palette_set(IWICPalette_ *p, const WICColor *c, UINT n, DWORD type);
std::vector<WICColor> wic_palette_get(IWICPalette_ *p, DWORD *type = nullptr);
std::vector<WICColor> wic_predefined_palette(DWORD type, bool transparent, bool *ok);
/* a whole source in a pixel format (converting if needed); E_OUTOFMEMORY when a copy cannot be allocated */
HRESULT wic_read_source(IWICBitmapSource_ *src, const wic_pf *want, wic_buf &out, UINT &w, UINT &h, UINT &stride,
                        std::vector<WICColor> *pal = nullptr, const WICRect *rc = nullptr);
HRESULT wic_create_converter(IWICFormatConverter_ **out);
HRESULT wic_create_bitmap_mem(UINT w, UINT h, const GUID &fmt, UINT stride, const BYTE *data, size_t size, IWICBitmap_ **out);
HRESULT wic_create_color_context(IWICColorContext_ **out);
HRESULT wic_create_color_transformer(IWICColorTransform_ **out);
HRESULT wic_copy_string(const WCHAR *s, UINT cch, WCHAR *out, UINT *actual);
HRESULT wic_create_enum_unknown(std::vector<tt::IUnknown *> items, IEnumUnknown_ **out);   /* adopts the references */

/* a stream's whole content, kept alive with its owner (Titania's own memory/file streams are not copied) */
struct wic_bytes {
    const BYTE *p = nullptr;
    size_t n = 0;
    std::vector<BYTE> own;
    tt::IUnknown *keep = nullptr;
    ~wic_bytes() { if (keep) keep->Release(); }
};
HRESULT wic_stream_bytes(IStream_ *s, std::shared_ptr<wic_bytes> &out, bool exact_size = false);
HRESULT wic_stream_head(IStream_ *s, BYTE *head, ULONG max, ULONG *got);
HRESULT wic_stream_write(IStream_ *s, const void *p, size_t n);
HRESULT wic_create_stream(IWICStream_ **out);

/* the imaging factory (gdiplus and others use it directly, without COM) */
struct IWICImagingFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateDecoderFromFilename(const WCHAR *name, const GUID *vendor, DWORD access, DWORD opt, IWICBitmapDecoder_ **d) = 0;
    virtual HRESULT WINAPI CreateDecoderFromStream(IStream_ *s, const GUID *vendor, DWORD opt, IWICBitmapDecoder_ **d) = 0;
    virtual HRESULT WINAPI CreateDecoderFromFileHandle(ULONG_PTR h, const GUID *vendor, DWORD opt, IWICBitmapDecoder_ **d) = 0;
    virtual HRESULT WINAPI CreateComponentInfo(const GUID *clsid, IWICComponentInfo_ **info) = 0;
    virtual HRESULT WINAPI CreateDecoder(const GUID *container, const GUID *vendor, IWICBitmapDecoder_ **d) = 0;
    virtual HRESULT WINAPI CreateEncoder(const GUID *container, const GUID *vendor, IWICBitmapEncoder_ **e) = 0;
    virtual HRESULT WINAPI CreatePalette(IWICPalette_ **p) = 0;
    virtual HRESULT WINAPI CreateFormatConverter(IWICFormatConverter_ **c) = 0;
    virtual HRESULT WINAPI CreateBitmapScaler(IWICBitmapScaler_ **s) = 0;
    virtual HRESULT WINAPI CreateBitmapClipper(IWICBitmapClipper_ **c) = 0;
    virtual HRESULT WINAPI CreateBitmapFlipRotator(IWICBitmapFlipRotator_ **f) = 0;
    virtual HRESULT WINAPI CreateStream(IWICStream_ **s) = 0;
    virtual HRESULT WINAPI CreateColorContext(IWICColorContext_ **c) = 0;
    virtual HRESULT WINAPI CreateColorTransformer(IWICColorTransform_ **t) = 0;
    virtual HRESULT WINAPI CreateBitmap(UINT w, UINT h, const GUID *fmt, DWORD opt, IWICBitmap_ **b) = 0;
    virtual HRESULT WINAPI CreateBitmapFromSource(IWICBitmapSource_ *s, DWORD opt, IWICBitmap_ **b) = 0;
    virtual HRESULT WINAPI CreateBitmapFromSourceRect(IWICBitmapSource_ *s, UINT x, UINT y, UINT w, UINT h, IWICBitmap_ **b) = 0;
    virtual HRESULT WINAPI CreateBitmapFromMemory(UINT w, UINT h, const GUID *fmt, UINT stride, UINT size, BYTE *buf, IWICBitmap_ **b) = 0;
    virtual HRESULT WINAPI CreateBitmapFromHBITMAP(HANDLE hbm, HANDLE hpal, DWORD opt, IWICBitmap_ **b) = 0;
    virtual HRESULT WINAPI CreateBitmapFromHICON(HICON icon, IWICBitmap_ **b) = 0;
    virtual HRESULT WINAPI CreateComponentEnumerator(DWORD types, DWORD opt, IEnumUnknown_ **e) = 0;
    virtual HRESULT WINAPI CreateFastMetadataEncoderFromDecoder(IWICBitmapDecoder_ *d, IWICFastMetadataEncoder_ **e) = 0;
    virtual HRESULT WINAPI CreateFastMetadataEncoderFromFrameDecode(IWICBitmapFrameDecode_ *f, IWICFastMetadataEncoder_ **e) = 0;
    virtual HRESULT WINAPI CreateQueryWriter(const GUID *fmt, const GUID *vendor, IWICMetadataQueryWriter_ **w) = 0;
    virtual HRESULT WINAPI CreateQueryWriterFromReader(IWICMetadataQueryReader_ *r, const GUID *vendor, IWICMetadataQueryWriter_ **w) = 0;
};
struct IWICImagingFactory2_ : IWICImagingFactory_ {
    virtual HRESULT WINAPI CreateImageEncoder(tt::IUnknown *device, tt::IUnknown **e) = 0;
};
struct IWICComponentFactory_ : IWICImagingFactory_ {
    virtual HRESULT WINAPI CreateMetadataReader(const GUID *fmt, const GUID *vendor, DWORD opts, IStream_ *s, IWICMetadataReader_ **r) = 0;
    virtual HRESULT WINAPI CreateMetadataReaderFromContainer(const GUID *fmt, const GUID *vendor, DWORD opts, IStream_ *s, IWICMetadataReader_ **r) = 0;
    virtual HRESULT WINAPI CreateMetadataWriter(const GUID *fmt, const GUID *vendor, DWORD opts, IWICMetadataWriter_ **w) = 0;
    virtual HRESULT WINAPI CreateMetadataWriterFromReader(IWICMetadataReader_ *r, const GUID *vendor, IWICMetadataWriter_ **w) = 0;
    virtual HRESULT WINAPI CreateQueryReaderFromBlockReader(IWICMetadataBlockReader_ *br, IWICMetadataQueryReader_ **qr) = 0;
    virtual HRESULT WINAPI CreateQueryWriterFromBlockWriter(IWICMetadataBlockWriter_ *bw, IWICMetadataQueryWriter_ **qw) = 0;
    virtual HRESULT WINAPI CreateEncoderPropertyBag(PROPBAG2_ *opts, UINT count, IPropertyBag2_ **bag) = 0;
};
HRESULT wic_create_factory(IWICImagingFactory2_ **out);

/* ---- metadata (src/wic_meta.cpp) ---- */
struct wic_item { PROPVARIANT schema, id, value; };
/* PROPVARIANT helpers: values the metadata readers own (freed with wic_pv_clear) */
void wic_pv_clear(PROPVARIANT *v);
HRESULT wic_pv_copy(PROPVARIANT *dst, const PROPVARIANT *src);   /* CoTaskMem copies, as the API hands out */
PROPVARIANT wic_pv_ui(USHORT vt, uint64_t v);
PROPVARIANT wic_pv_str(const char *s, size_t n = (size_t)-1);    /* VT_LPSTR */
PROPVARIANT wic_pv_wstr(const WCHAR *s);                          /* VT_LPWSTR */
PROPVARIANT wic_pv_blob(USHORT vt, const void *p, size_t n);      /* VT_BLOB or VT_VECTOR|VT_UI1 */
PROPVARIANT wic_pv_unknown(tt::IUnknown *u);                      /* adopts the reference */
bool wic_pv_equal(const PROPVARIANT &a, const PROPVARIANT &b);
/* an in-memory reader (and writer) of a metadata format; adopts the item values */
IWICMetadataReader_ *wic_meta_reader(const GUID &fmt, std::vector<wic_item> items);
/* a query reader over a list of block readers (adopts the references); location "/" or a sub-path */
IWICMetadataQueryReader_ *wic_query_reader(const GUID &container, std::vector<IWICMetadataReader_ *> blocks);
/* a block reader over blocks (adopts) for tear-offs from decoders and frames; the owner is kept alive */
IWICMetadataBlockReader_ *wic_block_reader(tt::IUnknown *owner, const GUID &container, std::vector<IWICMetadataReader_ *> blocks);
/* an in-memory query writer; the encoders read back what was set */
IWICMetadataQueryWriter_ *wic_query_writer(const GUID &container);
bool wic_query_writer_items(IWICMetadataQueryWriter_ *w, std::vector<std::pair<std::u16string, PROPVARIANT>> &out);
/* TIFF/EXIF IFD parsing into nested readers */
IWICMetadataReader_ *wic_parse_ifd(const BYTE *tiff, size_t n, size_t ifd_off, bool le, const GUID &fmt);
HRESULT wic_guid_to_short_name(const GUID &g, UINT cch, WCHAR *name, UINT *actual);
bool wic_short_name_to_guid(const WCHAR *name, size_t len, GUID *out);
HRESULT wic_create_metadata_handler_info(const GUID &clsid, IWICComponentInfo_ **out);
void wic_enum_metadata_handlers(DWORD types, std::vector<tt::IUnknown *> &items);
HRESULT wic_create_metadata_reader(const GUID *fmt, const GUID *vendor, DWORD opts, IStream_ *s, IWICMetadataReader_ **out);
HRESULT wic_create_metadata_reader_from_container(const GUID *container, const GUID *vendor, DWORD opts, IStream_ *s, IWICMetadataReader_ **out);
HRESULT wic_create_metadata_writer(const GUID *fmt, const GUID *vendor, DWORD opts, IWICMetadataWriter_ **out);
HRESULT wic_create_metadata_writer_from_reader(IWICMetadataReader_ *r, const GUID *vendor, IWICMetadataWriter_ **out);
HRESULT wic_query_reader_from_block_reader(IWICMetadataBlockReader_ *br, IWICMetadataQueryReader_ **out);
HRESULT wic_query_writer_from_block_writer(IWICMetadataBlockWriter_ *bw, IWICMetadataQueryWriter_ **out);

/* ---- codecs (src/wic_codecs.cpp) ---- */
struct wic_pattern { const BYTE *bytes; UINT len; };   /* at offset 0, mask all ones */
struct wic_codec {
    const GUID *clsid, *container;
    const char *name;            /* "PNG Decoder" */
    const char *mime, *exts;     /* "image/png", ".png" */
    const GUID *const *formats;  /* NULL-terminated */
    bool encoder, animation, lossless, multiframe;
    const struct wic_pattern *patterns;
    UINT npatterns;
    HRESULT (*create)(void **out);   /* IWICBitmapDecoder_ / IWICBitmapEncoder_ */
    bool (*available)(void);     /* NULL: always */
};
const wic_codec *wic_codecs(size_t *n);
const wic_codec *wic_find_codec(const GUID &clsid_or_container, bool encoder);
bool wic_codec_matches(const wic_codec *c, const BYTE *head, size_t n);
HRESULT wic_create_component_info(const GUID &clsid, IWICComponentInfo_ **out);
bool wic_component_cache_warm();
void wic_mark_cache_warm();
struct wic_bag_prop { const char *name; USHORT vt; double def; bool init_empty = false; };
HRESULT wic_create_property_bag(const wic_bag_prop *props, UINT n, IPropertyBag2_ **out);
HRESULT wic_create_property_bag_from_pb2(const PROPBAG2_ *opts, UINT n, IPropertyBag2_ **out);
bool wic_property_bag_get(IPropertyBag2_ *bag, const char *name, PROPVARIANT *v);

/* ---- decoder/encoder backends (src/wic_codecs.cpp, src/wic_formats.cpp) ---- */
struct wic_frame_info {
    UINT w = 0, h = 0;
    const GUID *fmt = nullptr;
    double dx = 96, dy = 96;
    std::vector<WICColor> pal;
    bool has_pal = false;
    size_t off = 0, len = 0;   /* codec-specific */
    UINT aux[8] = {};
};
class wic_decoder_backend {
public:
    virtual ~wic_decoder_backend() {}
    std::shared_ptr<wic_bytes> data;
    std::vector<wic_frame_info> frames;
    UINT active_frame = 0;
    virtual HRESULT parse() = 0;                                   /* fills frames */
    virtual HRESULT decode(UINT i, BYTE *dst, UINT stride) = 0;    /* the whole frame in its format */
    /* rows y0 .. y0 + rows - 1 of a frame (row y0 at dst), for a sub-rectangle of a frame too big to
     * cache whole; E_NOTIMPL: the codec can only decode whole frames */
    virtual HRESULT decode_rows(UINT, UINT, UINT, BYTE *, UINT) { return E_NOTIMPL; }
    virtual bool frame_meta(UINT, std::vector<IWICMetadataReader_ *> &) { return false; }   /* false: no metadata support */
    virtual bool decoder_meta(std::vector<IWICMetadataReader_ *> &) { return false; }
    virtual bool global_palette(std::vector<WICColor> &) { return false; }
    virtual bool icc_profile(UINT, std::vector<BYTE> &) { return false; }
    virtual bool frame_thumbnail_is_self() { return false; }
    virtual DWORD caps() { return 2; }   /* WICBitmapDecoderCapabilityCanDecodeAllImages */
    /* DDS */
    virtual bool is_dds() { return false; }
    virtual HRESULT dds_params(WICDdsParameters *) { return E_NOTIMPL; }
    virtual HRESULT dds_index(UINT, UINT, UINT, UINT *) { return E_NOTIMPL; }
    virtual HRESULT dds_format(UINT, WICDdsFormatInfo *, UINT *, UINT *) { return E_NOTIMPL; }
    virtual HRESULT dds_blocks(UINT, const WICRect *, UINT, UINT, BYTE *) { return E_NOTIMPL; }
};
wic_decoder_backend *wic_new_gif_backend();
wic_decoder_backend *wic_new_ico_backend();
wic_decoder_backend *wic_new_tiff_backend();
wic_decoder_backend *wic_new_dds_backend();
wic_decoder_backend *wic_new_dib_backend();   /* BMP without its file header (ICO entries) */
/* the encoded bytes of one of Titania's initialised decoders (NULL: not one of them) */
std::shared_ptr<wic_bytes> wic_decoder_bytes(IWICBitmapDecoder_ *d);
/* the PNG decoder's output as 32bppBGRA (ICO frames) */
HRESULT wic_png_to_bgra(const BYTE *p, size_t n, wic_buf &out, UINT &w, UINT &h);
