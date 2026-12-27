/* Wave 1097: Win11 26100 parity for Sweep Pack 87 (tools/win_probe/sweep87_oracle.c):
 *   crypt32 (CryptStringToBinaryW size queries zero *pcb, CRYPT_STRING_ANY short buffer ERROR_INVALID_USER_BUFFER,
 *   CryptBinaryToStringW BINARY/HEXASCII/HEXASCIIADDR short buffers leave *pcch), CNG (an unknown ChainingMode is
 *   STATUS_INVALID_PARAMETER), D2D1 (Flush outside BeginDraw, pops without a push are unbalanced), WIC (indexed
 *   bitmap palette, empty palette is gray, nearest-neighbour scaling through PBGRA, BGRA->BGR keeps alpha, frame
 *   encode states, short GIF and empty ICO headers, BMP 8bppGray -> 8bppIndexed), Media Foundation
 *   (MFInitMediaTypeFromWaveFormatEx sizes and omitted zero attributes, plain WAVEFORMATEX round trip, IsEqual
 *   without a major type, QueueEvent(NULL), DisconnectOutput past the outputs, empty presentation descriptor) and
 *   DirectWrite (narrow boxes break per cluster unless trimming, table tag 0, GDI glyph metrics at em 0).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <wincodec.h>
#include <d2d1.h>
#include <dwrite.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mmreg.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

#ifndef ERROR_INVALID_USER_BUFFER
#define ERROR_INVALID_USER_BUFFER 1784
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)
#endif

/* ------------------------------------------------------------------ crypt32 / CNG */
static void test_crypt(void)
{
    BYTE bin[64];
    DWORD cb;
    /* a string the type cannot parse: the size query fails with *pcb 0 */
    cb = 0xDEAD; SetLastError(0);
    CHECK(!CryptStringToBinaryW(L"AQID\r\nBAUG BwgJ", 15, CRYPT_STRING_HEX_ANY, NULL, &cb, NULL, NULL) && cb == 0 &&
          GetLastError() == ERROR_INVALID_DATA, "hex_any query cb %lu gle %lu", cb, GetLastError());
    cb = 0xDEAD;
    CHECK(!CryptStringToBinaryW(L"01 02 0a ff", 11, CRYPT_STRING_BASE64HEADER, NULL, &cb, NULL, NULL) && cb == 0, "b64header query cb %lu", cb);
    cb = 0xDEAD;
    CHECK(!CryptStringToBinaryW(L"!!!", 3, CRYPT_STRING_HEX_ANY, NULL, &cb, NULL, NULL) && cb == 0, "garbage query cb %lu", cb);
    /* CRYPT_STRING_ANY, one byte short: the W form refuses the user buffer */
    cb = 0;
    CHECK(CryptStringToBinaryW(L"AQIDBAUGBwg=", 0, CRYPT_STRING_ANY, NULL, &cb, NULL, NULL) && cb == 8, "any query %lu", cb);
    cb = 7; SetLastError(0);
    CHECK(!CryptStringToBinaryW(L"AQIDBAUGBwg=", 0, CRYPT_STRING_ANY, bin, &cb, NULL, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER,
          "any short gle %lu", GetLastError());
    cb = 7; SetLastError(0);
    CHECK(!CryptStringToBinaryW(L"AQIDBAUGBwg=", 0, CRYPT_STRING_BASE64, bin, &cb, NULL, NULL) && GetLastError() == ERROR_INVALID_DATA,
          "base64 short gle %lu", GetLastError());
    cb = 8;
    CHECK(CryptStringToBinaryW(L"AQIDBAUGBwg=", 0, CRYPT_STRING_ANY, bin, &cb, NULL, NULL) && cb == 8 && bin[7] == 8, "any ok");

    /* CryptBinaryToStringW one short: BINARY and the hex forms leave *pcch */
    static const DWORD kFl[3] = { CRYPT_STRING_BINARY, CRYPT_STRING_HEXASCII, CRYPT_STRING_HEXASCIIADDR };
    static WCHAR out[512];
    for (int i = 0; i < 3; i++) {
        DWORD cch = 0;
        CHECK(CryptBinaryToStringW(bin, 8, kFl[i], NULL, &cch) && cch > 1, "b2s %lx query", kFl[i]);
        DWORD want = cch, give = cch - 1;
        SetLastError(0);
        CHECK(!CryptBinaryToStringW(bin, 8, kFl[i], out, &give) && give == want - 1 && GetLastError() == ERROR_MORE_DATA,
              "b2s %lx short cch %lu want %lu gle %lu", kFl[i], give, want, GetLastError());
        give = want;
        CHECK(CryptBinaryToStringW(bin, 8, kFl[i], out, &give), "b2s %lx full", kFl[i]);
    }

    /* BCryptSetProperty(ChainingMode) with a name that is no mode at all: invalid parameter */
    BCRYPT_ALG_HANDLE aes = NULL, sha = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&aes, BCRYPT_AES_ALGORITHM, NULL, 0) == 0 && aes, "open AES");
    if (aes) {
        CHECK(BCryptSetProperty(aes, BCRYPT_CHAINING_MODE, (PUCHAR)L"ChainingModeNope", sizeof(L"ChainingModeNope"), 0) == STATUS_INVALID_PARAMETER,
              "bogus mode");
        CHECK(BCryptSetProperty(aes, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0) == 0, "GCM");
        WCHAR mode[32] = { 0 };
        ULONG got = 0;
        CHECK(BCryptGetProperty(aes, BCRYPT_CHAINING_MODE, (PUCHAR)mode, sizeof(mode), &got, 0) == 0 && !wcscmp(mode, BCRYPT_CHAIN_MODE_GCM),
              "mode kept after the bogus set");
        BCryptCloseAlgorithmProvider(aes, 0);
    }
    if (BCryptOpenAlgorithmProvider(&sha, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0 && sha) {   /* Win11 26100 S127-OPEN-7 (7f86dd424): hash handles reject BCryptSetProperty with STATUS_INVALID_HANDLE */
        CHECK(BCryptSetProperty(sha, BCRYPT_CHAINING_MODE, (PUCHAR)L"ChainingModeNope", sizeof(L"ChainingModeNope"), 0) == STATUS_INVALID_HANDLE,
              "hash chaining mode");
        BCryptCloseAlgorithmProvider(sha, 0);
    }
}

/* ------------------------------------------------------------------ WIC */
static IWICImagingFactory *g_wic;

static HRESULT decode_mem(const BYTE *p, ULONG n)
{
    IWICStream *st = NULL;
    IWICBitmapDecoder *dec = NULL;
    HRESULT hr = IWICImagingFactory_CreateStream(g_wic, &st);
    if (SUCCEEDED(hr)) hr = IWICStream_InitializeFromMemory(st, (BYTE *)p, n);
    if (SUCCEEDED(hr)) hr = IWICImagingFactory_CreateDecoderFromStream(g_wic, (IStream *)st, NULL, WICDecodeMetadataCacheOnDemand, &dec);
    if (dec) IWICBitmapDecoder_Release(dec);
    if (st) IWICStream_Release(st);
    return hr;
}

static void test_wic_codecs(void)
{
    /* GIF: a signature without the screen descriptor cannot be read */
    static const BYTE gif[10] = { 'G', 'I', 'F', '8', '9', 'a', 8, 0, 6 };
    CHECK(decode_mem(gif, sizeof gif) == WINCODEC_ERR_STREAMREAD, "short gif %08lx", decode_mem(gif, sizeof gif));
    /* ICO with no images: not an icon; a count past the data: bad image */
    BYTE ico[22] = { 0, 0, 1, 0, 0, 0 };
    CHECK(decode_mem(ico, sizeof ico) == WINCODEC_ERR_UNKNOWNIMAGEFORMAT, "empty ico %08lx", decode_mem(ico, sizeof ico));
    ico[4] = 4;
    CHECK(decode_mem(ico, sizeof ico) == WINCODEC_ERR_BADIMAGE, "ico count past data %08lx", decode_mem(ico, sizeof ico));

    /* BMP encoder: frame states and 8bppGray negotiation */
    IWICBitmapEncoder *enc = NULL;
    IWICStream *st = NULL;
    IWICBitmapFrameEncode *fr = NULL;
    BYTE px[256] = { 0 };
    IWICImagingFactory_CreateStream(g_wic, &st);
    if (st) IWICStream_InitializeFromMemory(st, (BYTE *)HeapAlloc(GetProcessHeap(), 0, 1 << 16), 1 << 16);
    CHECK(IWICImagingFactory_CreateEncoder(g_wic, &GUID_ContainerFormatBmp, NULL, &enc) == S_OK && enc, "bmp encoder");
    if (enc && st) {
        CHECK(IWICBitmapEncoder_Initialize(enc, (IStream *)st, WICBitmapEncoderNoCache) == S_OK, "enc init");
        CHECK(IWICBitmapEncoder_CreateNewFrame(enc, &fr, NULL) == S_OK && fr, "new frame");
        if (fr) {
            CHECK(IWICBitmapFrameEncode_Initialize(fr, NULL) == S_OK, "frame init");
            CHECK(IWICBitmapFrameEncode_WritePixels(fr, 1, 32, 32, px) == WINCODEC_ERR_NOTINITIALIZED, "WritePixels before SetSize");
            /* a frame not committed: the encoder is in the wrong state */
            CHECK(IWICBitmapEncoder_Commit(enc) == WINCODEC_ERR_WRONGSTATE, "encoder commit, frame open");
            /* nothing sized or written: the frame commits */
            CHECK(IWICBitmapFrameEncode_Commit(fr) == S_OK, "empty frame commit");
            CHECK(IWICBitmapFrameEncode_Commit(fr) == WINCODEC_ERR_WRONGSTATE, "second commit");
            CHECK(IWICBitmapFrameEncode_WritePixels(fr, 1, 32, 32, px) == WINCODEC_ERR_WRONGSTATE, "WritePixels after commit");
            /* a committed frame takes no more changes (an empty one would otherwise be encoded without pixels) */
            CHECK(IWICBitmapFrameEncode_SetSize(fr, 4, 4) == WINCODEC_ERR_WRONGSTATE, "SetSize after commit");
            {
                WICPixelFormatGUID pf = GUID_WICPixelFormat24bppBGR;
                CHECK(IWICBitmapFrameEncode_SetPixelFormat(fr, &pf) == WINCODEC_ERR_WRONGSTATE, "SetPixelFormat after commit");
            }
            CHECK(IWICBitmapFrameEncode_SetResolution(fr, 72.0, 72.0) == WINCODEC_ERR_WRONGSTATE, "SetResolution after commit");
            /* a committed frame with no size has nothing to write */
            CHECK(IWICBitmapEncoder_Commit(enc) == WINCODEC_ERR_WRONGSTATE, "encoder commit, empty frame");
            IWICBitmapFrameEncode_Release(fr);
            fr = NULL;
        }
        IWICBitmapEncoder_Release(enc);
        enc = NULL;
    }
    CHECK(IWICImagingFactory_CreateEncoder(g_wic, &GUID_ContainerFormatBmp, NULL, &enc) == S_OK && enc, "bmp encoder 2");
    if (enc && st) {
        LARGE_INTEGER z = { { 0 } };
        IWICStream_Seek(st, z, STREAM_SEEK_SET, NULL);
        IWICBitmapEncoder_Initialize(enc, (IStream *)st, WICBitmapEncoderNoCache);
        if (IWICBitmapEncoder_CreateNewFrame(enc, &fr, NULL) == S_OK && fr) {
            IWICBitmapFrameEncode_Initialize(fr, NULL);
            CHECK(IWICBitmapFrameEncode_SetSize(fr, 4, 2) == S_OK, "SetSize");
            WICPixelFormatGUID g = GUID_WICPixelFormat8bppGray;
            CHECK(IWICBitmapFrameEncode_SetPixelFormat(fr, &g) == S_OK && IsEqualGUID(&g, &GUID_WICPixelFormat8bppIndexed), "8bppGray -> 8bppIndexed");
            IWICBitmapFrameEncode_Release(fr);
        }
        IWICBitmapEncoder_Release(enc);
    }
    if (st) IWICStream_Release(st);
}

static void test_wic_bitmaps(void)
{
    IWICBitmap *bm = NULL;
    IWICPalette *pal = NULL;
    UINT n = 99;
    BOOL gray = FALSE;
    CHECK(IWICImagingFactory_CreatePalette(g_wic, &pal) == S_OK && pal, "palette");
    if (!pal) return;
    /* a new (empty) palette counts as gray; one with colours does not */
    CHECK(IWICPalette_IsGrayscale(pal, &gray) == S_OK && gray, "empty palette gray");
    /* an indexed bitmap has a palette even before one is set: empty */
    CHECK(IWICImagingFactory_CreateBitmap(g_wic, 4, 4, &GUID_WICPixelFormat8bppIndexed, WICBitmapCacheOnLoad, &bm) == S_OK && bm, "8bpp bitmap");
    if (bm) {
        CHECK(IWICBitmap_CopyPalette(bm, pal) == S_OK && IWICPalette_GetColorCount(pal, &n) == S_OK && n == 0, "indexed CopyPalette n %u", n);
        CHECK(IWICBitmap_CopyPalette(bm, NULL) == E_INVALIDARG, "CopyPalette(NULL)");
        IWICBitmap_Release(bm);
        bm = NULL;
    }
    WICColor c[2] = { 0xff102030, 0xff405060 };
    CHECK(IWICPalette_InitializeCustom(pal, c, 2) == S_OK && IWICPalette_IsGrayscale(pal, &gray) == S_OK && !gray, "colour palette not gray");
    /* a true-colour bitmap still has none */
    CHECK(IWICImagingFactory_CreateBitmap(g_wic, 4, 4, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bm) == S_OK && bm, "bgra bitmap");
    if (bm) {
        CHECK(IWICBitmap_CopyPalette(bm, pal) == WINCODEC_ERR_PALETTEUNAVAILABLE, "bgra CopyPalette");
        IWICBitmap_Release(bm);
        bm = NULL;
    }
    IWICPalette_Release(pal);

    /* straight-alpha BGRA: nearest-neighbour scaling goes through PBGRA, converting to 32bppBGR keeps the alpha byte */
    UINT src[4] = { 0xff102030, 0x80a0b0c0, 0x80a0b0c0, 0x00ffffff };
    CHECK(IWICImagingFactory_CreateBitmapFromMemory(g_wic, 2, 2, &GUID_WICPixelFormat32bppBGRA, 8, sizeof src, (BYTE *)src, &bm) == S_OK && bm, "mem bitmap");
    if (!bm) return;
    IWICBitmapScaler *sc = NULL;
    UINT big[16] = { 0 };
    CHECK(IWICImagingFactory_CreateBitmapScaler(g_wic, &sc) == S_OK && sc, "scaler");
    if (sc) {
        CHECK(IWICBitmapScaler_Initialize(sc, (IWICBitmapSource *)bm, 4, 4, WICBitmapInterpolationModeNearestNeighbor) == S_OK, "scaler init");
        CHECK(IWICBitmapScaler_CopyPixels(sc, NULL, 16, sizeof big, (BYTE *)big) == S_OK, "scale");
        CHECK(big[0] == 0xff102030 && big[2] == 0x809fafbf && big[15] == 0, "NN via PBGRA %08x %08x %08x", big[0], big[2], big[15]);
        IWICBitmapScaler_Release(sc);
    }
    IWICFormatConverter *cv = NULL;
    UINT out[4] = { 0 };
    CHECK(IWICImagingFactory_CreateFormatConverter(g_wic, &cv) == S_OK && cv, "converter");
    if (cv) {
        CHECK(IWICFormatConverter_Initialize(cv, (IWICBitmapSource *)bm, &GUID_WICPixelFormat32bppBGR, WICBitmapDitherTypeNone, NULL, 0,
                                             WICBitmapPaletteTypeCustom) == S_OK, "converter init");
        CHECK(IWICFormatConverter_CopyPixels(cv, NULL, 8, sizeof out, (BYTE *)out) == S_OK && out[1] == 0x80a0b0c0 && out[0] == 0xff102030,
              "BGRA -> BGR %08x", out[1]);
        IWICFormatConverter_Release(cv);
    }
    IWICBitmap_Release(bm);
}

/* ------------------------------------------------------------------ D2D1 */
static void test_d2d(void)
{
    ID2D1Factory *f = NULL;
    IWICBitmap *wb = NULL;
    ID2D1RenderTarget *rt = NULL;
    if (D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&f) != S_OK || !f) { CHECK(0, "d2d factory"); return; }
    IWICImagingFactory_CreateBitmap(g_wic, 16, 16, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb);
    D2D1_RENDER_TARGET_PROPERTIES p = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 0, 0, 0, 0 };
    HRESULT hr = wb ? ID2D1Factory_CreateWicBitmapRenderTarget(f, wb, &p, &rt) : E_FAIL;
    if (hr == D2DERR_NO_HARDWARE_DEVICE) printf("skip d2d: no DXVK d3d11.dll on TITANIA_DLL_PATH\n");   /* Titania's D2D1 runs on D3D11 */
    else CHECK(rt != NULL, "wic render target %08lx", (unsigned long)hr);
    if (rt) {
        D2D1_TAG t1 = 5, t2 = 5;
        /* Flush outside BeginDraw: wrong state, tags zero */
        CHECK(ID2D1RenderTarget_Flush(rt, &t1, &t2) == D2DERR_WRONG_STATE && t1 == 0 && t2 == 0, "Flush outside draw");
        CHECK(ID2D1RenderTarget_Flush(rt, NULL, NULL) == D2DERR_WRONG_STATE, "Flush outside draw, no tags");
        ID2D1RenderTarget_BeginDraw(rt);
        CHECK(ID2D1RenderTarget_Flush(rt, NULL, NULL) == S_OK, "Flush inside draw");
        ID2D1RenderTarget_PopLayer(rt);   /* nothing pushed */
        CHECK(ID2D1RenderTarget_EndDraw(rt, NULL, NULL) == D2DERR_PUSH_POP_UNBALANCED, "PopLayer without push");
        ID2D1RenderTarget_BeginDraw(rt);
        ID2D1RenderTarget_PopAxisAlignedClip(rt);
        CHECK(ID2D1RenderTarget_EndDraw(rt, NULL, NULL) == D2DERR_PUSH_POP_UNBALANCED, "PopAxisAlignedClip without push");
        D2D1_RECT_F all = { 0, 0, 16, 16 };
        ID2D1RenderTarget_BeginDraw(rt);
        ID2D1RenderTarget_PushAxisAlignedClip(rt, &all, D2D1_ANTIALIAS_MODE_ALIASED);
        ID2D1RenderTarget_PopLayer(rt);   /* the wrong pop for a clip */
        CHECK(ID2D1RenderTarget_EndDraw(rt, NULL, NULL) == D2DERR_POP_CALL_DID_NOT_MATCH_PUSH, "PopLayer over a clip");
        ID2D1RenderTarget_Release(rt);
    }
    if (wb) IWICBitmap_Release(wb);
    ID2D1Factory_Release(f);
}

/* ------------------------------------------------------------------ Media Foundation */
static void test_mf_wfx(void)
{
    IMFMediaType *mt = NULL;
    UINT32 v = 0;
    if (MFCreateMediaType(&mt) != S_OK || !mt) { CHECK(0, "media type"); return; }
    WAVEFORMATEX w = { WAVE_FORMAT_PCM, 2, 48000, 0, 0, 16, 0 };
    /* a 16-byte PCMWAVEFORMAT or a cbSize past the block: invalid */
    CHECK(MFInitMediaTypeFromWaveFormatEx(mt, &w, 16) == E_INVALIDARG, "size 16");
    w.cbSize = 4;
    CHECK(MFInitMediaTypeFromWaveFormatEx(mt, &w, sizeof w) == E_INVALIDARG, "cbSize past size");
    CHECK(MFInitMediaTypeFromWaveFormatEx(mt, NULL, sizeof w) == E_INVALIDARG, "NULL format");
    w.cbSize = 0;
    /* zero rate and alignment are left out */
    CHECK(MFInitMediaTypeFromWaveFormatEx(mt, &w, sizeof w) == S_OK, "init");
    CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, &v) == MF_E_ATTRIBUTENOTFOUND, "no avg bytes");
    CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, &v) == MF_E_ATTRIBUTENOTFOUND, "no block align");
    CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, &v) == S_OK && v == 2, "channels");
    {
        /* absent alignment and byte rate come back as 0, not derived */
        WAVEFORMATEX *back = NULL;
        UINT32 sz = 0;
        CHECK(MFCreateWaveFormatExFromMFMediaType(mt, &back, &sz, 0) == S_OK && back && back->nBlockAlign == 0 && back->nAvgBytesPerSec == 0,
              "omitted align %u bytes %lu", back ? back->nBlockAlign : 0, back ? (unsigned long)back->nAvgBytesPerSec : 0ul);
        if (back) CoTaskMemFree(back);
    }

    /* WAVEFORMATEXTENSIBLE stereo PCM with the plain mask and full valid bits: comes back as a WAVEFORMATEX */
    WAVEFORMATEXTENSIBLE x;
    memset(&x, 0, sizeof x);
    x.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE; x.Format.nChannels = 2; x.Format.nSamplesPerSec = 48000;
    x.Format.wBitsPerSample = 16; x.Format.nBlockAlign = 4; x.Format.nAvgBytesPerSec = 192000;
    x.Format.cbSize = sizeof x - sizeof x.Format;
    x.Samples.wValidBitsPerSample = 16; x.dwChannelMask = 3; x.SubFormat = MFAudioFormat_PCM;   /* = KSDATAFORMAT_SUBTYPE_PCM */
    CHECK(MFInitMediaTypeFromWaveFormatEx(mt, &x.Format, sizeof x) == S_OK, "init extensible");
    CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_VALID_BITS_PER_SAMPLE, &v) == MF_E_ATTRIBUTENOTFOUND, "valid bits = sample size left out");
    WAVEFORMATEX *back = NULL;
    UINT32 sz = 0;
    CHECK(MFCreateWaveFormatExFromMFMediaType(mt, &back, &sz, 0) == S_OK && back && back->wFormatTag == WAVE_FORMAT_PCM && sz == sizeof(WAVEFORMATEX),
          "plain round trip tag %x size %u", back ? back->wFormatTag : 0, sz);
    if (back) CoTaskMemFree(back);
    back = NULL;
    CHECK(MFCreateWaveFormatExFromMFMediaType(mt, &back, &sz, MFWaveFormatExConvertFlag_ForceExtensible) == S_OK && back &&
          back->wFormatTag == WAVE_FORMAT_EXTENSIBLE, "forced extensible");
    if (back) CoTaskMemFree(back);
    back = NULL;
    /* valid bits other than the sample size still need the extensible form */
    x.Format.wBitsPerSample = 32; x.Format.nBlockAlign = 8; x.Format.nAvgBytesPerSec = 384000; x.Samples.wValidBitsPerSample = 24;
    CHECK(MFInitMediaTypeFromWaveFormatEx(mt, &x.Format, sizeof x) == S_OK, "init 24-in-32");
    CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_VALID_BITS_PER_SAMPLE, &v) == S_OK && v == 24, "valid bits kept");
    CHECK(MFCreateWaveFormatExFromMFMediaType(mt, &back, &sz, 0) == S_OK && back && back->wFormatTag == WAVE_FORMAT_EXTENSIBLE, "24-in-32 extensible");
    if (back) CoTaskMemFree(back);
    IMFMediaType_Release(mt);
}

static void test_mf_objects(void)
{
    /* IsEqual on a type without a major type */
    IMFMediaType *a = NULL, *b = NULL;
    MFCreateMediaType(&a);
    MFCreateMediaType(&b);
    if (a && b) {
        DWORD fl = 0xDEAD;
        IMFMediaType_SetGUID(a, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetGUID(b, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        CHECK(IMFMediaType_IsEqual(a, b, &fl) == E_INVALIDARG && fl == 0, "no major: E_INVALIDARG flags %lx", fl);
        CHECK(IMFMediaType_IsEqual(a, NULL, &fl) == E_INVALIDARG && fl == 0, "no major, NULL other: flags %lx", fl);
        fl = 0xDEAD;
        CHECK(IMFMediaType_IsEqual(b, a, &fl) == E_INVALIDARG && fl == 0, "other without major %lx", fl);
        CHECK(IMFMediaType_IsEqual(b, b, &fl) == S_OK && fl == 15, "same %lx", fl);
        CHECK(IMFMediaType_IsEqual(b, NULL, &fl) == E_POINTER, "major, NULL other");
        CHECK(IMFMediaType_IsEqual(a, b, NULL) == E_POINTER, "NULL flags");
    }

    /* a NULL event is queued and handed back */
    IMFMediaEventQueue *q = NULL;
    CHECK(MFCreateEventQueue(&q) == S_OK && q, "event queue");
    if (q) {
        IMFMediaEvent *e = (IMFMediaEvent *)(ULONG_PTR)1;
        CHECK(IMFMediaEventQueue_QueueEvent(q, NULL) == S_OK, "QueueEvent(NULL)");
        CHECK(IMFMediaEventQueue_GetEvent(q, MF_EVENT_FLAG_NO_WAIT, &e) == S_OK && e == NULL, "NULL event back");
        CHECK(IMFMediaEventQueue_GetEvent(q, MF_EVENT_FLAG_NO_WAIT, &e) == MF_E_NO_EVENTS_AVAILABLE, "then empty");
        CHECK(IMFMediaEventQueue_QueueEvent(q, NULL) == S_OK, "QueueEvent(NULL) kept at shutdown");
        CHECK(IMFMediaEventQueue_Shutdown(q) == S_OK, "shutdown");
        CHECK(IMFMediaEventQueue_QueueEvent(q, NULL) == MF_E_SHUTDOWN, "QueueEvent after shutdown");
        IMFMediaEventQueue_Release(q);
    }

    /* DisconnectOutput: past the outputs is invalid, an unconnected one is not found */
    IMFTopologyNode *n1 = NULL, *n2 = NULL;
    MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &n1);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &n2);
    if (n1 && n2) {
        CHECK(IMFTopologyNode_DisconnectOutput(n1, 0) == E_INVALIDARG, "no outputs");
        CHECK(IMFTopologyNode_ConnectOutput(n1, 1, n2, 0) == S_OK, "connect output 1");
        CHECK(IMFTopologyNode_DisconnectOutput(n1, 2) == E_INVALIDARG, "past the outputs");
        CHECK(IMFTopologyNode_DisconnectOutput(n1, 0) == MF_E_NOT_FOUND, "unconnected output");
        CHECK(IMFTopologyNode_DisconnectOutput(n1, 1) == S_OK, "disconnect");
        CHECK(IMFTopologyNode_DisconnectOutput(n1, 1) == MF_E_NOT_FOUND, "disconnect twice");
    }
    if (n1) IMFTopologyNode_Release(n1);
    if (n2) IMFTopologyNode_Release(n2);

    /* a presentation descriptor without streams */
    IMFPresentationDescriptor *pd = NULL;
    DWORD cnt = 99;
    CHECK(MFCreatePresentationDescriptor(0, NULL, &pd) == S_OK && pd, "empty PD");
    if (pd) {
        CHECK(IMFPresentationDescriptor_GetStreamDescriptorCount(pd, &cnt) == S_OK && cnt == 0, "count %lu", cnt);
        IMFPresentationDescriptor_Release(pd);
    }
    CHECK(MFCreatePresentationDescriptor(0, NULL, NULL) == E_INVALIDARG, "no out");
    pd = NULL;
    IMFStreamDescriptor *none = NULL;
    CHECK(MFCreatePresentationDescriptor(1, &none, &pd) == E_INVALIDARG && !pd, "NULL stream");
    if (a) IMFMediaType_Release(a);
    if (b) IMFMediaType_Release(b);
}

/* ------------------------------------------------------------------ DirectWrite */
static UINT32 dw_lines(IDWriteFactory *f, IDWriteTextFormat *fmt, const WCHAR *s, float w, BOOL trim)
{
    IDWriteTextLayout *l = NULL;
    DWRITE_LINE_METRICS lm[16];
    UINT32 n = 0;
    if (IDWriteFactory_CreateTextLayout(f, s, (UINT32)wcslen(s), fmt, w, 1000.0f, &l) != S_OK || !l) return 0;
    if (trim) { DWRITE_TRIMMING t = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 }; IDWriteTextLayout_SetTrimming(l, &t, NULL); }
    if (FAILED(IDWriteTextLayout_GetLineMetrics(l, lm, 16, &n))) n = 0;
    IDWriteTextLayout_Release(l);
    return n;
}

static void test_dwrite(void)
{
    IDWriteFactory *f = NULL;
    IDWriteTextFormat *fmt = NULL;
    if (DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory, (IUnknown **)&f) != S_OK || !f) { CHECK(0, "dwrite factory"); return; }
    if (IDWriteFactory_CreateTextFormat(f, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                        16.0f, L"en-us", &fmt) == S_OK) {
        /* WRAP in a box narrower than any cluster: one cluster per line, the space hangs */
        UINT32 n = dw_lines(f, fmt, L"abc def", 0.0f, FALSE);
        CHECK(n == 6, "width 0 lines %u", n);
        n = dw_lines(f, fmt, L"Hello\nWorld", 0.0f, FALSE);
        CHECK(n == 10, "width 0 newline lines %u", n);
        /* with trimming the words stay whole */
        n = dw_lines(f, fmt, L"abc def", 0.0f, TRUE);
        CHECK(n == 2, "trimmed width 0 lines %u", n);
        /* WHOLE_WORD never breaks inside a word */
        IDWriteTextFormat_SetWordWrapping(fmt, DWRITE_WORD_WRAPPING_WHOLE_WORD);
        n = dw_lines(f, fmt, L"abc def", 0.0f, FALSE);
        CHECK(n == 2, "whole word lines %u", n);
        IDWriteTextFormat_Release(fmt);
    }

    IDWriteFontCollection *coll = NULL;
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    if (IDWriteFactory_GetSystemFontCollection(f, &coll, FALSE) == S_OK && coll && IDWriteFontCollection_GetFontFamily(coll, 0, &fam) == S_OK &&
        IDWriteFontFamily_GetFont(fam, 0, &font) == S_OK)
        IDWriteFont_CreateFontFace(font, &face);
    CHECK(face != NULL, "font face");
    if (face) {
        const void *data = (const void *)1;
        UINT32 size = 7;
        void *ctx = (void *)1;
        BOOL ex = TRUE;
        /* tag 0 is no table (not the whole file) */
        CHECK(IDWriteFontFace_TryGetFontTable(face, 0, &data, &size, &ctx, &ex) == S_OK && !ex && !data && !size && !ctx, "tag 0 ex %d size %u", ex, size);
        CHECK(IDWriteFontFace_TryGetFontTable(face, DWRITE_MAKE_OPENTYPE_TAG('h', 'e', 'a', 'd'), &data, &size, &ctx, &ex) == S_OK && ex && size >= 54,
              "head");
        if (ex) IDWriteFontFace_ReleaseFontTable(face, ctx);
        UINT16 g = 0;
        UINT32 cp = 'A';
        DWRITE_GLYPH_METRICS gm;
        IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &g);
        memset(&gm, 0, sizeof gm);
        /* em 0: invalid for the glyph metrics */
        CHECK(IDWriteFontFace_GetGdiCompatibleGlyphMetrics(face, 0.0f, 1.0f, NULL, FALSE, &g, 1, &gm, FALSE) == E_INVALIDARG && !gm.advanceWidth,
              "em 0 glyph metrics");
        CHECK(IDWriteFontFace_GetGdiCompatibleGlyphMetrics(face, 12.0f, 1.0f, NULL, FALSE, &g, 1, &gm, FALSE) == S_OK && gm.advanceWidth,
              "em 12 glyph metrics");
        IDWriteFontFace_Release(face);
    }
    if (font) IDWriteFont_Release(font);
    if (fam) IDWriteFontFamily_Release(fam);
    if (coll) IDWriteFontCollection_Release(coll);
    IDWriteFactory_Release(f);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_crypt();
    if (CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&g_wic) == S_OK && g_wic) {
        test_wic_codecs();
        test_wic_bitmaps();
        test_d2d();
        IWICImagingFactory_Release(g_wic);
    } else CHECK(0, "WIC factory");
    if (MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK) {
        test_mf_wfx();
        test_mf_objects();
        MFShutdown();
    } else CHECK(0, "MFStartup");
    test_dwrite();
    if (g_fail) { printf("WAVE_1097 FAIL (%d)\n", g_fail); return 1; }
    printf("WAVE_1097 OK\n");
    return 0;
}
