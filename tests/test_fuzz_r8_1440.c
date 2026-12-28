/*
 * Pass-2 Wave R8 Win11 26100 Parity Regression Test (dual-arch x64 & i386):
 *   1. mfplat / mfreader / xaudio2_hrtf: NULL-param E_POINTER vs E_INVALIDARG + happy paths
 *   2. mf_ext_asf: IMFASFContentInfo::GetHeaderSize >16 MiB (no artificial cap) + overflow/roundtrip
 *   3. msvfw32 & vfw_codecs: MRLE 24bpp query rejection + truncated RLE8 graceful stop +
 *      I420->I420 ICCompress passthrough + iyuv_32 ICM_DECOMPRESS_BEGIN gating ((DWORD)-100) +
 *      iccvid lowercase 'cvid' exact-case query
 *   4. winmm_joy / winmm_timer: joyGetThreshold -> MMSYSERR_INVALPARAM (11),
 *      timeGetSystemTime(NULL) -> TIMERR_STRUCT (129)
 *   5. dxva2: SW VideoProc GetProcAmpRange -> D3DERR_INVALIDCALL (0x8876086C),
 *      GetNumberOfPhysicalMonitorsFromHMONITOR / GetPhysicalMonitorsFromHMONITOR -> 1461
 *   6. prntvpt: strict XML 1.0 well-formedness & Print Schema namespace validation on
 *      PTMergeAndValidatePrintTicket & PTConvertPrintTicketToDevMode
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mmsystem.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <wmcontainer.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <physicalmonitorenumerationapi.h>
#include <vfw.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static IStream *make_mem_stream(const void *data, ULONG len)
{
    IStream *stm = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) || !stm) return NULL;
    if (data && len > 0) {
        ULONG wr = 0;
        if (FAILED(IStream_Write(stm, data, len, &wr)) || wr != len) {
            IStream_Release(stm);
            return NULL;
        }
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    }
    return stm;
}

/* ============================================================================
 * 1. mfplat + mfreader + xaudio2_hrtf
 * ============================================================================ */

static const GUID kIID_IXAPOHrtfParameters_r8 = {
    0x15b3cd66, 0xe9de, 0x4464, { 0xb6, 0xe6, 0x2b, 0xc3, 0xcf, 0x63, 0xd4, 0x55 }
};

typedef struct { float x, y, z; } R8HrtfPos;
typedef struct { float element[9]; } R8HrtfOrient;
typedef struct { const void *directivity; const void *distanceDecay; } R8HrtfInit;
typedef struct R8IHrtfParams R8IHrtfParams;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(R8IHrtfParams *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(R8IHrtfParams *);
    ULONG   (WINAPI *Release)(R8IHrtfParams *);
    HRESULT (WINAPI *SetSourcePosition)(R8IHrtfParams *, const R8HrtfPos *);
    HRESULT (WINAPI *SetSourceOrientation)(R8IHrtfParams *, const R8HrtfOrient *);
    HRESULT (WINAPI *SetSourceGain)(R8IHrtfParams *, float);
    HRESULT (WINAPI *SetEnvironment)(R8IHrtfParams *, int);
} R8IHrtfParamsVtbl;
struct R8IHrtfParams { const R8IHrtfParamsVtbl *lpVtbl; };

static const uint8_t kWavPcm[44 + 160] = {
    'R','I','F','F', 196,0,0,0, 'W','A','V','E',
    'f','m','t',' ', 16,0,0,0,
    1,0, 1,0, 0x40,0x1F,0,0, 0x80,0x3E,0,0, 2,0, 16,0,
    'd','a','t','a', 160,0,0,0,
    0x00,0x10,0x00,0x20,0x00,0x30,0x00,0x20,0x00,0x10,0x00,0x00,0x00,0xF0,0x00,0xE0
};

static void test_mf_and_hrtf(void)
{
    HMODULE hmfp = LoadLibraryA("mfplat.dll");
    HMODULE hmfrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(hmfp && hmfrw, "load mfplat/mfreadwrite");
    if (hmfp && hmfrw) {
        HRESULT (WINAPI *pStartup)(ULONG, DWORD) = (void *)GetProcAddress(hmfp, "MFStartup");
        HRESULT (WINAPI *pShutdown)(void) = (void *)GetProcAddress(hmfp, "MFShutdown");
        HRESULT (WINAPI *pCreateMT)(IMFMediaType **) = (void *)GetProcAddress(hmfp, "MFCreateMediaType");
        HRESULT (WINAPI *pInitWfx)(IMFMediaType *, const WAVEFORMATEX *, UINT32) =
            (void *)GetProcAddress(hmfp, "MFInitMediaTypeFromWaveFormatEx");
        HRESULT (WINAPI *pCreateWfx)(IMFMediaType *, WAVEFORMATEX **, UINT32 *, UINT32) =
            (void *)GetProcAddress(hmfp, "MFCreateWaveFormatExFromMFMediaType");
        HRESULT (WINAPI *pCreateBS)(IStream *, IMFByteStream **) =
            (void *)GetProcAddress(hmfp, "MFCreateMFByteStreamOnStream");
        HRESULT (WINAPI *pSrBS)(IMFByteStream *, IMFAttributes *, IMFSourceReader **) =
            (void *)GetProcAddress(hmfrw, "MFCreateSourceReaderFromByteStream");
        HRESULT (WINAPI *pSrUrl)(LPCWSTR, IMFAttributes *, IMFSourceReader **) =
            (void *)GetProcAddress(hmfrw, "MFCreateSourceReaderFromURL");

        CHECK(pStartup && pShutdown && pCreateMT && pInitWfx && pCreateWfx && pCreateBS && pSrBS && pSrUrl,
              "resolve MF exports");
        if (pStartup && SUCCEEDED(pStartup(MF_VERSION, MFSTARTUP_NOSOCKET))) {
            IMFMediaType *mt = NULL;
            CHECK(pCreateMT(&mt) == S_OK && mt, "MFCreateMediaType");
            if (mt) {
                WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
                CHECK(pInitWfx(mt, NULL, 0) == E_POINTER, "MFInitMediaTypeFromWaveFormatEx(mt, NULL, 0) -> E_POINTER");
                CHECK(pInitWfx(NULL, &wfx, sizeof(wfx)) == E_POINTER, "MFInitMediaTypeFromWaveFormatEx(NULL, wfx) -> E_POINTER");
                CHECK(pInitWfx(mt, &wfx, 8) == E_INVALIDARG, "MFInitMediaTypeFromWaveFormatEx short size -> E_INVALIDARG");
                CHECK(pInitWfx(mt, &wfx, sizeof(wfx)) == S_OK, "MFInitMediaTypeFromWaveFormatEx valid PCM");
                WAVEFORMATEX *out = NULL; UINT32 osz = 0;
                CHECK(pCreateWfx(mt, &out, &osz, 0) == S_OK && out && osz == sizeof(WAVEFORMATEX) &&
                      out->wFormatTag == WAVE_FORMAT_PCM && out->nChannels == 2 && out->nSamplesPerSec == 44100,
                      "MFCreateWaveFormatExFromMFMediaType roundtrip");
                if (out) CoTaskMemFree(out);
                IMFMediaType_Release(mt);
            }

            IMFSourceReader *sr = (IMFSourceReader *)(uintptr_t)0x1234;
            CHECK(pSrBS(NULL, NULL, &sr) == E_INVALIDARG && sr == NULL,
                  "MFCreateSourceReaderFromByteStream(NULL, NULL, &sr) -> E_INVALIDARG");
            sr = (IMFSourceReader *)(uintptr_t)0x1234;
            CHECK(pSrUrl(NULL, NULL, &sr) == E_INVALIDARG && sr == NULL,
                  "MFCreateSourceReaderFromURL(NULL, NULL, &sr) -> E_INVALIDARG");

            IStream *wstm = make_mem_stream(kWavPcm, (ULONG)sizeof(kWavPcm));
            IMFByteStream *bs = NULL;
            if (wstm && SUCCEEDED(pCreateBS(wstm, &bs)) && bs) {
                CHECK(pSrBS(bs, NULL, NULL) == E_POINTER,
                      "MFCreateSourceReaderFromByteStream(bs, NULL, NULL) -> E_POINTER");
                HRESULT hsr = pSrBS(bs, NULL, &sr);
                /* Open succeeds when FFmpeg is available, or returns a clean HRESULT otherwise */
                if (SUCCEEDED(hsr) && sr) {
                    IMFMediaType *nat = NULL;
                    CHECK(IMFSourceReader_GetNativeMediaType(sr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &nat) == S_OK && nat,
                          "SourceReader GetNativeMediaType WAV");
                    if (nat) IMFMediaType_Release(nat);
                    IMFSourceReader_Release(sr);
                }
                IMFByteStream_Release(bs);
            }
            if (wstm) IStream_Release(wstm);
            pShutdown();
        }
    }

    HMODULE hhrtf = LoadLibraryA("hrtfapo.dll");
    CHECK(hhrtf != NULL, "load hrtfapo.dll");
    if (hhrtf) {
        HRESULT (WINAPI *pCreate)(const R8HrtfInit *, IUnknown **) = (void *)GetProcAddress(hhrtf, "CreateHrtfApo");
        HRESULT (WINAPI *pCreateDS)(const R8HrtfInit *, UINT32, IUnknown **) =
            (void *)GetProcAddress(hhrtf, "CreateHrtfApoWithDatasetType");
        CHECK(pCreate && pCreateDS, "resolve hrtfapo exports");
        if (pCreate && pCreateDS) {
            CHECK(pCreate(NULL, NULL) == E_INVALIDARG, "CreateHrtfApo(NULL, NULL) -> E_INVALIDARG");
            CHECK(pCreateDS(NULL, 0, NULL) == E_INVALIDARG, "CreateHrtfApoWithDatasetType(NULL, 0, NULL) -> E_INVALIDARG");
            IUnknown *apo = NULL;
            CHECK(pCreate(NULL, &apo) == S_OK && apo != NULL, "CreateHrtfApo(NULL, &apo) -> S_OK");
            if (apo) {
                R8IHrtfParams *hp = NULL;
                CHECK(IUnknown_QueryInterface(apo, &kIID_IXAPOHrtfParameters_r8, (void **)&hp) == S_OK && hp,
                      "HrtfApo QI IXAPOHrtfParameters");
                if (hp) {
                    R8HrtfPos pos = { 1.0f, 0.0f, -1.0f };
                    CHECK(hp->lpVtbl->SetSourcePosition(hp, &pos) == S_OK, "HrtfApo SetSourcePosition");
                    CHECK(hp->lpVtbl->SetEnvironment(hp, 1) == S_OK, "HrtfApo SetEnvironment valid");
                    CHECK(hp->lpVtbl->SetEnvironment(hp, 99) == E_INVALIDARG, "HrtfApo SetEnvironment invalid");
                    hp->lpVtbl->Release(hp);
                }
                IUnknown_Release(apo);
            }
            IUnknown *apo2 = NULL;
            CHECK(pCreateDS(NULL, 1, &apo2) == S_OK && apo2 != NULL, "CreateHrtfApoWithDatasetType valid");
            if (apo2) IUnknown_Release(apo2);
        }
    }
}

/* ============================================================================
 * 2. mf_ext_asf (IMFASFContentInfo::GetHeaderSize + ParseHeader roundtrip)
 * ============================================================================ */

static const uint8_t kAsfHeaderGuid[16] = {
    0x30,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C
};

static void test_asf_header_size(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE hmfp = LoadLibraryA("mfplat.dll");
    CHECK(hmf && hmfp, "load mf.dll / mfplat.dll");
    if (!hmf || !hmfp) return;

    HRESULT (WINAPI *pCreateCI)(IMFASFContentInfo **) = (void *)GetProcAddress(hmf, "MFCreateASFContentInfo");
    HRESULT (WINAPI *pCreateProf)(IMFASFProfile **) = (void *)GetProcAddress(hmf, "MFCreateASFProfile");
    HRESULT (WINAPI *pCreateMB)(DWORD, IMFMediaBuffer **) = (void *)GetProcAddress(hmfp, "MFCreateMemoryBuffer");
    HRESULT (WINAPI *pCreateMT)(IMFMediaType **) = (void *)GetProcAddress(hmfp, "MFCreateMediaType");
    HRESULT (WINAPI *pInitWfx)(IMFMediaType *, const WAVEFORMATEX *, UINT32) =
        (void *)GetProcAddress(hmfp, "MFInitMediaTypeFromWaveFormatEx");
    CHECK(pCreateCI && pCreateProf && pCreateMB && pCreateMT && pInitWfx, "resolve ASF exports");
    if (!pCreateCI || !pCreateProf || !pCreateMB || !pCreateMT || !pInitWfx) return;

    IMFASFContentInfo *ci = NULL;
    IMFMediaBuffer *mb = NULL;
    CHECK(pCreateCI(&ci) == S_OK && ci, "MFCreateASFContentInfo");
    CHECK(pCreateMB(64, &mb) == S_OK && mb, "MFCreateMemoryBuffer(64)");
    if (ci && mb) {
        BYTE *p = NULL;
        CHECK(IMFMediaBuffer_Lock(mb, &p, NULL, NULL) == S_OK && p, "Lock ASF buf");
        if (p) {
            memset(p, 0, 64);
            memcpy(p, kAsfHeaderGuid, 16);
            /* Win11 26100 p8r8 seed=8: hsize = 0x100000000086 (>16 MiB) -> GetHeaderSize returns S_OK */
            uint64_t big = 0x0000100000000086ULL;
            memcpy(p + 16, &big, 8);
            p[24] = 1; p[28] = 1; p[29] = 2;
            IMFMediaBuffer_Unlock(mb);
            IMFMediaBuffer_SetCurrentLength(mb, 64);

            QWORD hsz = 0;
            CHECK(IMFASFContentInfo_GetHeaderSize(ci, mb, &hsz) == S_OK && hsz == big + 50ULL,
                  "GetHeaderSize(>16 MiB) expected S_OK and %llu, got %llu",
                  (unsigned long long)(big + 50ULL), (unsigned long long)hsz);
            CHECK(IMFASFContentInfo_ParseHeader(ci, mb, 0) == MF_E_ASF_PARSINGINCOMPLETE,
                  "ParseHeader(>16 MiB truncated) -> MF_E_ASF_PARSINGINCOMPLETE");

            /* 64-bit addition overflow in hsize + 50 -> MF_E_ASF_INVALIDDATA */
            IMFMediaBuffer_Lock(mb, &p, NULL, NULL);
            uint64_t ovf = UINT64_MAX - 10ULL;
            memcpy(p + 16, &ovf, 8);
            IMFMediaBuffer_Unlock(mb);
            CHECK(IMFASFContentInfo_GetHeaderSize(ci, mb, &hsz) == MF_E_ASF_INVALIDDATA,
                  "GetHeaderSize(overflow) -> MF_E_ASF_INVALIDDATA");

            /* hsize < 30 -> MF_E_ASF_INVALIDDATA */
            IMFMediaBuffer_Lock(mb, &p, NULL, NULL);
            uint64_t tiny = 29ULL;
            memcpy(p + 16, &tiny, 8);
            IMFMediaBuffer_Unlock(mb);
            CHECK(IMFASFContentInfo_GetHeaderSize(ci, mb, &hsz) == MF_E_ASF_INVALIDDATA,
                  "GetHeaderSize(<30) -> MF_E_ASF_INVALIDDATA");
        }
    }
    if (mb) IMFMediaBuffer_Release(mb);
    if (ci) IMFASFContentInfo_Release(ci);

    /* End-to-end ASF GenerateHeader -> GetHeaderSize -> ParseHeader roundtrip */
    IMFASFProfile *prof = NULL;
    IMFASFStreamConfig *sc = NULL;
    IMFMediaType *mt = NULL;
    IMFASFContentInfo *ci_gen = NULL, *ci_parse = NULL;
    WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 1, 8000, 16000, 2, 16, 0 };
    if (SUCCEEDED(pCreateProf(&prof)) && SUCCEEDED(pCreateMT(&mt)) &&
        SUCCEEDED(pInitWfx(mt, &wfx, sizeof(wfx))) &&
        SUCCEEDED(IMFASFProfile_CreateStream(prof, mt, &sc)) &&
        SUCCEEDED(IMFASFStreamConfig_SetStreamNumber(sc, 1)) &&
        SUCCEEDED(IMFASFProfile_SetStream(prof, sc)) &&
        SUCCEEDED(pCreateCI(&ci_gen)) && SUCCEEDED(IMFASFContentInfo_SetProfile(ci_gen, prof))) {
        DWORD need = 0;
        CHECK(IMFASFContentInfo_GenerateHeader(ci_gen, NULL, &need) == S_OK && need > 80,
              "ASF GenerateHeader size query");
        IMFMediaBuffer *hb = NULL;
        if (need > 0 && SUCCEEDED(pCreateMB(need, &hb)) && hb) {
            DWORD got = need;
            CHECK(IMFASFContentInfo_GenerateHeader(ci_gen, hb, &got) == S_OK && got == need,
                  "ASF GenerateHeader fill");
            QWORD qsz = 0;
            CHECK(pCreateCI(&ci_parse) == S_OK && ci_parse, "ASF ContentInfo parser");
            if (ci_parse) {
                CHECK(IMFASFContentInfo_GetHeaderSize(ci_parse, hb, &qsz) == S_OK && qsz == need,
                      "ASF roundtrip GetHeaderSize");
                CHECK(IMFASFContentInfo_ParseHeader(ci_parse, hb, 0) == S_OK,
                      "ASF roundtrip ParseHeader");
                IMFASFProfile *prof2 = NULL;
                DWORD nstreams = 0;
                CHECK(IMFASFContentInfo_GetProfile(ci_parse, &prof2) == S_OK && prof2 &&
                      IMFASFProfile_GetStreamCount(prof2, &nstreams) == S_OK && nstreams == 1,
                      "ASF roundtrip GetProfile stream count == 1");
                if (prof2) IMFASFProfile_Release(prof2);
                IMFASFContentInfo_Release(ci_parse);
            }
            IMFMediaBuffer_Release(hb);
        }
    }
    if (ci_gen) IMFASFContentInfo_Release(ci_gen);
    if (sc) IMFASFStreamConfig_Release(sc);
    if (mt) IMFMediaType_Release(mt);
    if (prof) IMFASFProfile_Release(prof);
}

/* ============================================================================
 * 3. msvfw32 + vfw_codecs (MRLE, I420/IYUV, CVID)
 * ============================================================================ */

static void test_vfw_codecs(void)
{
    HMODULE hvfw = LoadLibraryA("msvfw32.dll");
    HMODULE hwinmm = LoadLibraryA("winmm.dll");
    CHECK(hvfw && hwinmm, "load msvfw32/winmm");
    if (!hvfw || !hwinmm) return;

    HIC (WINAPI *pICOpen)(DWORD, DWORD, UINT) = (void *)GetProcAddress(hvfw, "ICOpen");
    LRESULT (WINAPI *pICClose)(HIC) = (void *)GetProcAddress(hvfw, "ICClose");
    LRESULT (WINAPI *pICSend)(HIC, UINT, DWORD_PTR, DWORD_PTR) = (void *)GetProcAddress(hvfw, "ICSendMessage");
    DWORD (__cdecl *pICCompress)(HIC, DWORD, BITMAPINFOHEADER *, void *, BITMAPINFOHEADER *, void *,
                                 DWORD *, DWORD *, LONG, DWORD, DWORD, BITMAPINFOHEADER *, void *) =
        (void *)GetProcAddress(hvfw, "ICCompress");
    HDRVR (WINAPI *pOpenDrv)(LPCWSTR, LPCWSTR, LPARAM) = (void *)GetProcAddress(hwinmm, "OpenDriver");
    LRESULT (WINAPI *pSendDrv)(HDRVR, UINT, LPARAM, LPARAM) = (void *)GetProcAddress(hwinmm, "SendDriverMessage");
    LRESULT (WINAPI *pCloseDrv)(HDRVR, LPARAM, LPARAM) = (void *)GetProcAddress(hwinmm, "CloseDriver");
    CHECK(pICOpen && pICClose && pICSend && pICCompress && pOpenDrv && pSendDrv && pCloseDrv, "resolve VfW exports");
    if (!pICOpen || !pICClose || !pICSend || !pICCompress || !pOpenDrv || !pSendDrv || !pCloseDrv) return;

    /* 3a. MRLE via msvfw32: BI_RLE8 -> 24bpp must fail ICERR_BADFORMAT (-2); 8bpp succeeds */
    {
        HIC hmrle = pICOpen(ICTYPE_VIDEO, MAKEFOURCC('M','R','L','E'), ICMODE_DECOMPRESS);
        CHECK(hmrle != NULL, "ICOpen MRLE");
        if (hmrle) {
            BITMAPINFOHEADER biIn = { sizeof(biIn), 16, 16, 1, 8, BI_RLE8, 0, 0, 0, 0, 0 };
            BITMAPINFOHEADER biOut24 = { sizeof(biOut24), 16, 16, 1, 24, BI_RGB, 0, 0, 0, 0, 0 };
            BITMAPINFOHEADER biOut8  = { sizeof(biOut8),  16, 16, 1, 8,  BI_RGB, 0, 0, 0, 0, 0 };
            CHECK(pICSend(hmrle, ICM_DECOMPRESS_QUERY, (DWORD_PTR)&biIn, (DWORD_PTR)&biOut24) == ICERR_BADFORMAT,
                  "MRLE BI_RLE8 -> 24bpp must return ICERR_BADFORMAT");
            CHECK(pICSend(hmrle, ICM_DECOMPRESS_QUERY, (DWORD_PTR)&biIn, (DWORD_PTR)&biOut8) == ICERR_OK,
                  "MRLE BI_RLE8 -> 8bpp must return ICERR_OK");
            struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } fmt_out;
            memset(&fmt_out, 0, sizeof(fmt_out));
            LRESULT fsz = pICSend(hmrle, ICM_DECOMPRESS_GET_FORMAT, (DWORD_PTR)&biIn, 0);
            CHECK(fsz == (LRESULT)(sizeof(BITMAPINFOHEADER) + 256 * sizeof(RGBQUAD)),
                  "MRLE GET_FORMAT size = %ld", (long)fsz);
            CHECK(pICSend(hmrle, ICM_DECOMPRESS_GET_FORMAT, (DWORD_PTR)&biIn, (DWORD_PTR)&fmt_out) == ICERR_OK &&
                  fmt_out.h.biBitCount == 8 && fmt_out.h.biCompression == BI_RGB,
                  "MRLE GET_FORMAT returns 8bpp BI_RGB");
            pICClose(hmrle);
        }
    }

    /* 3b. msrle32.dll direct DriverProc: truncated absolute RLE8 stops cleanly (ICERR_OK) + lossless roundtrip */
    {
        ICOPEN ico = { sizeof(ico), ICTYPE_VIDEO, MAKEFOURCC('M','R','L','E'), ICMODE_DECOMPRESS, 0 };
        HDRVR d = pOpenDrv(L"msrle32.dll", NULL, (LPARAM)&ico);
        CHECK(d != NULL, "OpenDriver msrle32.dll");
        if (d) {
            static const uint8_t trunc_rle[7] = { 16, 0x2A, 0, 0, 0, 16, 0x77 };
            BITMAPINFOHEADER biIn  = { sizeof(biIn),  16, 16, 1, 8, BI_RLE8, sizeof(trunc_rle), 0, 0, 0, 0 };
            BITMAPINFOHEADER biOut = { sizeof(biOut), 16, 16, 1, 8, BI_RGB, 256, 0, 0, 0, 0 };
            uint8_t out[256];
            memset(out, 0, sizeof(out));
            ICDECOMPRESS icd = { 0, &biIn, (void *)trunc_rle, &biOut, out, 0 };
            CHECK(pSendDrv(d, ICM_DECOMPRESS, (LPARAM)&icd, sizeof(icd)) == ICERR_OK,
                  "msrle32 truncated absolute RLE8 -> ICERR_OK");
            CHECK(out[0] == 0x2A && out[15] == 0x2A && out[16] == 0x77,
                  "msrle32 decoded in-bounds prefix bytes before stopping");

            /* Full encode -> decode lossless roundtrip */
            uint8_t raw_in[64], cmp[256], dec[64];
            for (int i = 0; i < 64; i++) raw_in[i] = (uint8_t)((i / 8) * 17 + 3);
            BITMAPINFOHEADER biRaw = { sizeof(biRaw), 8, 8, 1, 8, BI_RGB, 64, 0, 0, 256, 0 };
            BITMAPINFOHEADER biCmp = { sizeof(biCmp), 8, 8, 1, 8, BI_RLE8, sizeof(cmp), 0, 0, 256, 0 };
            ICCOMPRESS icc;
            memset(&icc, 0, sizeof(icc));
            icc.lpbiInput = &biRaw; icc.lpInput = raw_in;
            icc.lpbiOutput = &biCmp; icc.lpOutput = cmp;
            CHECK(pSendDrv(d, ICM_COMPRESS, (LPARAM)&icc, sizeof(icc)) == ICERR_OK && biCmp.biSizeImage > 0,
                  "msrle32 roundtrip compress");
            BITMAPINFOHEADER biDec = biRaw;
            ICDECOMPRESS icd2 = { 0, &biCmp, cmp, &biDec, dec, 0 };
            CHECK(pSendDrv(d, ICM_DECOMPRESS, (LPARAM)&icd2, sizeof(icd2)) == ICERR_OK &&
                  memcmp(raw_in, dec, 64) == 0, "msrle32 lossless roundtrip");
            pCloseDrv(d, 0, 0);
        }
    }

    /* 3c. I420 ICCompress passthrough via msvfw32 */
    {
        HIC hi420 = pICOpen(ICTYPE_VIDEO, MAKEFOURCC('I','4','2','0'), ICMODE_COMPRESS);
        CHECK(hi420 != NULL, "ICOpen I420 compress");
        if (hi420) {
            BITMAPINFOHEADER biIn = { sizeof(biIn), 16, 16, 1, 12, MAKEFOURCC('I','4','2','0'), 384, 0, 0, 0, 0 };
            BITMAPINFOHEADER biOut = biIn;
            uint8_t src[384], dst[384];
            for (int i = 0; i < 384; i++) src[i] = (uint8_t)(i * 7 + 13);
            memset(dst, 0, sizeof(dst));
            DWORD ckid = 0, flg = 0;
            DWORD r = pICCompress(hi420, 0, &biOut, dst, &biIn, src, &ckid, &flg, 0, 384, 7500, NULL, NULL);
            CHECK(r == ICERR_OK && biOut.biSizeImage == 384 && memcmp(src, dst, 384) == 0,
                  "I420->I420 ICCompress passthrough r=%lu sz=%lu", (unsigned long)r, (unsigned long)biOut.biSizeImage);
            pICClose(hi420);
        }
    }

    /* 3d. iyuv_32.dll DriverProc: requires ICM_DECOMPRESS_BEGIN before ICM_DECOMPRESS (returns (DWORD)-100) */
    {
        ICOPEN ico = { sizeof(ico), ICTYPE_VIDEO, MAKEFOURCC('I','Y','U','V'), ICMODE_DECOMPRESS, 0 };
        HDRVR d = pOpenDrv(L"iyuv_32.dll", NULL, (LPARAM)&ico);
        CHECK(d != NULL, "OpenDriver iyuv_32.dll");
        if (d) {
            BITMAPINFOHEADER biIn  = { sizeof(biIn),  8, 8, 1, 12, MAKEFOURCC('I','Y','U','V'), 96, 0, 0, 0, 0 };
            BITMAPINFOHEADER biOut = { sizeof(biOut), 8, 8, 1, 24, BI_RGB, 192, 0, 0, 0, 0 };
            uint8_t yuv[96], rgb[192];
            memset(yuv, 0x80, sizeof(yuv));
            memset(rgb, 0, sizeof(rgb));
            ICDECOMPRESS icd = { 0, &biIn, yuv, &biOut, rgb, 0 };
            LRESULT r_uninit = pSendDrv(d, ICM_DECOMPRESS, (LPARAM)&icd, sizeof(icd));
            CHECK(r_uninit == (LRESULT)(DWORD)ICERR_ERROR,
                  "iyuv_32 ICM_DECOMPRESS before BEGIN expected %lld, got %lld",
                  (long long)(LRESULT)(DWORD)ICERR_ERROR, (long long)r_uninit);
            CHECK(pSendDrv(d, ICM_DECOMPRESS_BEGIN, (LPARAM)&biIn, (LPARAM)&biOut) == ICERR_OK,
                  "iyuv_32 ICM_DECOMPRESS_BEGIN");
            CHECK(pSendDrv(d, ICM_DECOMPRESS, (LPARAM)&icd, sizeof(icd)) == ICERR_OK,
                  "iyuv_32 ICM_DECOMPRESS after BEGIN");
            CHECK(pSendDrv(d, ICM_DECOMPRESS_END, 0, 0) == ICERR_OK, "iyuv_32 ICM_DECOMPRESS_END");
            LRESULT r_after = pSendDrv(d, ICM_DECOMPRESS, (LPARAM)&icd, sizeof(icd));
            CHECK(r_after == (LRESULT)(DWORD)ICERR_ERROR,
                  "iyuv_32 ICM_DECOMPRESS after END expected %lld, got %lld",
                  (long long)(LRESULT)(DWORD)ICERR_ERROR, (long long)r_after);

            /* YV12 -> IYUV compress must swap U and V planes (both non-overlapping & in-place) */
            BITMAPINFOHEADER biYv12 = biIn;
            biYv12.biCompression = MAKEFOURCC('Y','V','1','2');
            uint8_t yv12_in[96], iyuv_out[96];
            memset(yv12_in, 0x11, 64);      /* Y */
            memset(yv12_in + 64, 0x22, 16); /* V */
            memset(yv12_in + 80, 0x33, 16); /* U */
            memset(iyuv_out, 0, sizeof(iyuv_out));
            ICCOMPRESS icc;
            memset(&icc, 0, sizeof(icc));
            icc.lpbiInput = &biYv12; icc.lpInput = yv12_in;
            icc.lpbiOutput = &biIn;  icc.lpOutput = iyuv_out;
            CHECK(pSendDrv(d, ICM_COMPRESS, (LPARAM)&icc, sizeof(icc)) == ICERR_OK &&
                  iyuv_out[0] == 0x11 && iyuv_out[64] == 0x33 && iyuv_out[80] == 0x22,
                  "iyuv_32 YV12->IYUV swaps U/V planes (U=0x%02x V=0x%02x)", iyuv_out[64], iyuv_out[80]);
            /* In-place overlap swap */
            icc.lpInput = yv12_in; icc.lpOutput = yv12_in;
            CHECK(pSendDrv(d, ICM_COMPRESS, (LPARAM)&icc, sizeof(icc)) == ICERR_OK &&
                  yv12_in[0] == 0x11 && yv12_in[64] == 0x33 && yv12_in[80] == 0x22,
                  "iyuv_32 in-place YV12->IYUV swaps U/V cleanly");
            pCloseDrv(d, 0, 0);
        }
    }

    /* 3e. iccvid.dll DriverProc: exact lowercase 'cvid' required (uppercase 'CVID' -> ICERR_BADFORMAT) */
    {
        ICOPEN ico = { sizeof(ico), ICTYPE_VIDEO, MAKEFOURCC('C','V','I','D'), ICMODE_DECOMPRESS, 0 };
        HDRVR d = pOpenDrv(L"iccvid.dll", NULL, (LPARAM)&ico);
        if (d) {
            BITMAPINFOHEADER biUpper = { sizeof(biUpper), 16, 16, 1, 24, MAKEFOURCC('C','V','I','D'), 0, 0, 0, 0, 0 };
            BITMAPINFOHEADER biLower = { sizeof(biLower), 16, 16, 1, 24, MAKEFOURCC('c','v','i','d'), 0, 0, 0, 0, 0 };
            BITMAPINFOHEADER biOut   = { sizeof(biOut),   16, 16, 1, 24, BI_RGB, 0, 0, 0, 0, 0 };
            CHECK(pSendDrv(d, ICM_DECOMPRESS_QUERY, (LPARAM)&biUpper, (LPARAM)&biOut) == ICERR_BADFORMAT,
                  "iccvid uppercase 'CVID' -> ICERR_BADFORMAT");
            CHECK(pSendDrv(d, ICM_DECOMPRESS_QUERY, (LPARAM)&biLower, (LPARAM)&biOut) == ICERR_OK,
                  "iccvid lowercase 'cvid' -> ICERR_OK");
            pCloseDrv(d, 0, 0);
        }
    }
}

/* ============================================================================
 * 4. winmm_joy + winmm_timer
 * ============================================================================ */

static void test_winmm_joy_and_timer(void)
{
    UINT thr = 0xDEAD;
    CHECK(joyGetThreshold(0xFFFFu, &thr) == MMSYSERR_INVALPARAM && thr == 0xDEAD,
          "joyGetThreshold(0xFFFF) -> MMSYSERR_INVALPARAM (11)");
    CHECK(joyGetThreshold(16u, &thr) == MMSYSERR_INVALPARAM,
          "joyGetThreshold(16) -> MMSYSERR_INVALPARAM (11)");
    CHECK(joyGetThreshold(0u, NULL) == MMSYSERR_INVALPARAM,
          "joyGetThreshold(0, NULL) -> MMSYSERR_INVALPARAM (11)");
    CHECK(joySetThreshold(0xFFFFu, 10) == MMSYSERR_INVALPARAM,
          "joySetThreshold(0xFFFF) -> MMSYSERR_INVALPARAM (11)");

    MMTIME mmt;
    memset(&mmt, 0xCC, sizeof(mmt));
    CHECK(timeGetSystemTime(NULL, sizeof(mmt)) == TIMERR_STRUCT,
          "timeGetSystemTime(NULL, sizeof) -> TIMERR_STRUCT (129)");
    CHECK(timeGetSystemTime(&mmt, 4) == TIMERR_NOERROR && mmt.wType == 0xCCCCCCCCu,
          "timeGetSystemTime short size untouched");
    DWORD t0 = timeGetTime();
    CHECK(timeGetSystemTime(&mmt, sizeof(mmt)) == TIMERR_NOERROR && mmt.wType == TIME_MS &&
          abs((int32_t)(mmt.u.ms - t0)) < 500,
          "timeGetSystemTime valid TIME_MS matches timeGetTime");
}

/* ============================================================================
 * 5. dxva2 (SW VideoProcessor GetProcAmpRange + PhysicalMonitors GLE=1461)
 * ============================================================================ */

typedef struct { void **vtbl; LONG refs; } MiniD3D;
static void *g_d3d_vtbl[120];
static HRESULT WINAPI mini_qi(MiniD3D *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDirect3DDevice9)) {
        InterlockedIncrement(&o->refs); *out = o; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mini_addref(MiniD3D *o) { return InterlockedIncrement(&o->refs); }
static ULONG WINAPI mini_release(MiniD3D *o) { return InterlockedDecrement(&o->refs); }

static void test_dxva2(void)
{
    HMODULE hdx = LoadLibraryA("dxva2.dll");
    CHECK(hdx != NULL, "load dxva2.dll");
    if (!hdx) return;

    HRESULT (WINAPI *pCreateVS)(IDirect3DDevice9 *, REFIID, void **) =
        (void *)GetProcAddress(hdx, "DXVA2CreateVideoService");
    BOOL (WINAPI *pGetNMon)(HMONITOR, DWORD *) =
        (void *)GetProcAddress(hdx, "GetNumberOfPhysicalMonitorsFromHMONITOR");
    BOOL (WINAPI *pGetPMon)(HMONITOR, DWORD, PHYSICAL_MONITOR *) =
        (void *)GetProcAddress(hdx, "GetPhysicalMonitorsFromHMONITOR");
    BOOL (WINAPI *pDestroyMon)(HANDLE) =
        (void *)GetProcAddress(hdx, "DestroyPhysicalMonitor");
    CHECK(pCreateVS && pGetNMon && pGetPMon && pDestroyMon, "resolve dxva2 exports");
    if (!pCreateVS || !pGetNMon || !pGetPMon || !pDestroyMon) return;

    /* Invalid HMONITOR -> ERROR_INVALID_MONITOR_HANDLE (1461) */
    DWORD nmon = 99;
    SetLastError(0);
    CHECK(!pGetNMon(NULL, &nmon) && GetLastError() == ERROR_INVALID_MONITOR_HANDLE,
          "GetNumberOfPhysicalMonitorsFromHMONITOR(NULL) GLE=%lu", (unsigned long)GetLastError());
    PHYSICAL_MONITOR pm;
    memset(&pm, 0, sizeof(pm));
    SetLastError(0);
    CHECK(!pGetPMon(NULL, 1, &pm) && GetLastError() == ERROR_INVALID_MONITOR_HANDLE,
          "GetPhysicalMonitorsFromHMONITOR(NULL) GLE=%lu", (unsigned long)GetLastError());

    /* Valid primary monitor lifecycle */
    POINT pt = { 0, 0 };
    HMONITOR prim = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    CHECK(prim != NULL && pGetNMon(prim, &nmon) && nmon == 1, "primary monitor count == 1");
    if (prim) {
        CHECK(pGetPMon(prim, 1, &pm) && pm.hPhysicalMonitor != NULL, "GetPhysicalMonitorsFromHMONITOR valid");
        if (pm.hPhysicalMonitor) CHECK(pDestroyMon(pm.hPhysicalMonitor), "DestroyPhysicalMonitor valid");
    }

    /* Software VideoProcessorService + VideoProcessor: ProcAmpControlCaps == 0 -> D3DERR_INVALIDCALL */
    g_d3d_vtbl[0] = mini_qi; g_d3d_vtbl[1] = mini_addref; g_d3d_vtbl[2] = mini_release;
    MiniD3D dev = { g_d3d_vtbl, 1 };
    IDirectXVideoProcessorService *vps = NULL;
    CHECK(pCreateVS((IDirect3DDevice9 *)&dev, &IID_IDirectXVideoProcessorService, (void **)&vps) == S_OK && vps,
          "DXVA2CreateVideoService ProcessorService");
    if (vps) {
        DXVA2_VideoDesc vd;
        memset(&vd, 0, sizeof(vd));
        vd.SampleWidth = 640; vd.SampleHeight = 480; vd.Format = D3DFMT_X8R8G8B8;
        UINT gcnt = 0; GUID *guids = NULL;
        CHECK(IDirectXVideoProcessorService_GetVideoProcessorDeviceGuids(vps, &vd, &gcnt, &guids) == S_OK && gcnt >= 1,
              "GetVideoProcessorDeviceGuids");
        if (guids) CoTaskMemFree(guids);
        DXVA2_VideoProcessorCaps caps;
        memset(&caps, 0, sizeof(caps));
        CHECK(IDirectXVideoProcessorService_GetVideoProcessorCaps(vps, &DXVA2_VideoProcSoftwareDevice, &vd, D3DFMT_X8R8G8B8, &caps) == S_OK &&
              caps.DeviceCaps == DXVA2_VPDev_SoftwareDevice && caps.ProcAmpControlCaps == 0,
              "GetVideoProcessorCaps SW device");
        DXVA2_ValueRange vr;
        memset(&vr, 0, sizeof(vr));
        CHECK(IDirectXVideoProcessorService_GetProcAmpRange(vps, &DXVA2_VideoProcSoftwareDevice, &vd, D3DFMT_X8R8G8B8,
                                                            DXVA2_ProcAmp_Brightness, &vr) == D3DERR_INVALIDCALL,
              "ProcessorService::GetProcAmpRange(Brightness) -> D3DERR_INVALIDCALL");
        CHECK(IDirectXVideoProcessorService_GetProcAmpRange(vps, &DXVA2_VideoProcSoftwareDevice, &vd, D3DFMT_X8R8G8B8,
                                                            0x999, &vr) == E_INVALIDARG,
              "ProcessorService::GetProcAmpRange(0x999) -> E_INVALIDARG");
        IDirectXVideoProcessor *vp = NULL;
        CHECK(IDirectXVideoProcessorService_CreateVideoProcessor(vps, &DXVA2_VideoProcSoftwareDevice, &vd, D3DFMT_X8R8G8B8, 0, &vp) == S_OK && vp,
              "CreateVideoProcessor SW");
        if (vp) {
            CHECK(IDirectXVideoProcessor_GetProcAmpRange(vp, DXVA2_ProcAmp_Contrast, &vr) == D3DERR_INVALIDCALL,
                  "VideoProcessor::GetProcAmpRange(Contrast) -> D3DERR_INVALIDCALL");
            CHECK(IDirectXVideoProcessor_GetProcAmpRange(vp, 0x999, &vr) == E_INVALIDARG,
                  "VideoProcessor::GetProcAmpRange(0x999) -> E_INVALIDARG");
            IDirectXVideoProcessor_Release(vp);
        }
        IDirectXVideoProcessorService_Release(vps);
    }
    CHECK(dev.refs == 1, "MiniD3D refcount balanced (%ld)", (long)dev.refs);
}

/* ============================================================================
 * 6. prntvpt (strict PrintTicket XML well-formedness & schema namespace checks)
 * ============================================================================ */

static void test_prntvpt_xml(void)
{
    HMODULE hpt = LoadLibraryA("prntvpt.dll");
    CHECK(hpt != NULL, "load prntvpt.dll");
    if (!hpt) return;

    HRESULT (WINAPI *pOpen)(PCWSTR, DWORD, HANDLE *) = (void *)GetProcAddress(hpt, "PTOpenProvider");
    HRESULT (WINAPI *pClose)(HANDLE) = (void *)GetProcAddress(hpt, "PTCloseProvider");
    HRESULT (WINAPI *pRel)(PVOID) = (void *)GetProcAddress(hpt, "PTReleaseMemory");
    HRESULT (WINAPI *pMerge)(HANDLE, IStream *, IStream *, DWORD, IStream *, BSTR *) =
        (void *)GetProcAddress(hpt, "PTMergeAndValidatePrintTicket");
    HRESULT (WINAPI *pToDm)(HANDLE, IStream *, DWORD, DWORD, ULONG *, DEVMODEW **, BSTR *) =
        (void *)GetProcAddress(hpt, "PTConvertPrintTicketToDevMode");
    CHECK(pOpen && pClose && pRel && pMerge && pToDm, "resolve prntvpt exports");
    if (!pOpen || !pClose || !pRel || !pMerge || !pToDm) return;

    HANDLE prov = NULL;
    CHECK(pOpen(L"Microsoft Print to PDF", 1, &prov) == S_OK && prov, "PTOpenProvider PDF");
    if (!prov) return;

    /* Valid PrintTicket XML: merge + convert roundtrip */
    static const char kValidPt[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<psf:PrintTicket xmlns:psf=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemaframework\" "
        "xmlns:psk=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemakeywords\" "
        "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" "
        "xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" version=\"1\">"
        "<psf:Feature name=\"psk:PageOrientation\"><psf:Option name=\"psk:Landscape\"/></psf:Feature>"
        "<psf:Feature name=\"psk:PageMediaSize\"><psf:Option name=\"psk:NorthAmericaLetter\"/></psf:Feature>"
        "<psf:ParameterInit name=\"psk:JobCopiesAllDocuments\"><psf:Value xsi:type=\"xsd:integer\">1</psf:Value></psf:ParameterInit>"
        "</psf:PrintTicket>";
    {
        IStream *in = make_mem_stream(kValidPt, (ULONG)(sizeof(kValidPt) - 1));
        IStream *res = make_mem_stream(NULL, 0);
        BSTR err = NULL;
        CHECK(pMerge(prov, in, NULL, 2, res, &err) == (HRESULT)0x00040001 /* S_PT_NO_CONFLICT */,
              "PTMergeAndValidatePrintTicket valid XML");
        if (err) { SysFreeString(err); err = NULL; }
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(res, z, STREAM_SEEK_SET, NULL);
        ULONG cbdm = 0; DEVMODEW *dm = NULL;
        CHECK(pToDm(prov, res, 0, 2, &cbdm, &dm, &err) == S_OK && dm &&
              dm->dmOrientation == DMORIENT_LANDSCAPE && dm->dmPaperSize == DMPAPER_LETTER,
              "PTConvertPrintTicketToDevMode valid merged XML");
        if (dm) pRel(dm);
        if (err) SysFreeString(err);
        IStream_Release(res);
        IStream_Release(in);
    }

    /* Vendor extension attribute ihv:type on non-Value element must NOT be falsely rejected */
    static const char kVendorAttrPt[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<psf:PrintTicket xmlns:psf=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemaframework\" "
        "xmlns:psk=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemakeywords\" "
        "xmlns:ihv=\"http://vendor.example/print\" version=\"1\">"
        "<psf:Feature name=\"psk:PageOrientation\" ihv:type=\"custom\"><psf:Option name=\"psk:Portrait\"/></psf:Feature>"
        "</psf:PrintTicket>";
    {
        IStream *in = make_mem_stream(kVendorAttrPt, (ULONG)(sizeof(kVendorAttrPt) - 1));
        IStream *res = make_mem_stream(NULL, 0);
        BSTR err = NULL;
        CHECK(pMerge(prov, in, NULL, 2, res, &err) == (HRESULT)0x00040001,
              "PTMergeAndValidate accepts vendor ihv:type on non-Value element");
        if (err) SysFreeString(err);
        IStream_Release(res);
        IStream_Release(in);
    }

    /* Malformed XML cases mirroring p8r8 Win11 26100 rejections */
    static const struct { const char *name; const char *xml; size_t len; } kBadCases[] = {
        { "trailing_garbage",
          "<?xml version=\"1.0\"?><psf:PrintTicket xmlns:psf=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemaframework\"/>JUNK", 132 },
        { "leading_ws_xml_decl",
          " <?xml version=\"1.0\"?><psf:PrintTicket/>", 40 },
        { "mixed_case_xml_decl",
          "<?xMl version=\"1.0\"?><psf:PrintTicket/>", 39 },
        { "embedded_nul",
          "<psf:PrintTicket>\0</psf:PrintTicket>", 36 },
        { "ctrl_char_0x01",
          "<psf:PrintTicket><psf:Feature name=\"psk:Page\x01Orientation\"/></psf:PrintTicket>", 77 },
        { "invalid_utf8",
          "<psf:PrintTicket><psf:Feature name=\"psk:\xFF\xFE\"/></psf:PrintTicket>", 64 },
        { "bad_xml_decl",
          "<?xml ve\x7fsion=\"1.0\"?><psf:PrintTicket/>", 40 },
        { "unclosed_tag",
          "<psf:PrintTicket><psf:Feature name=\"psk:PageOrientation\">", 57 },
        { "mismatched_tag",
          "<psf:PrintTicket><psf:Feature></psf:Option></psf:PrintTicket>", 61 },
        { "bad_xsi_ns",
          "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
          "<psf:PrintTicket xmlns:psf=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemaframework\" "
          "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instalce\" xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" version=\"1\">"
          "<psf:ParameterInit name=\"psk:JobCopiesAllDocuments\"><psf:Value xsi:type=\"xsd:integer\">1</psf:Value></psf:ParameterInit>"
          "</psf:PrintTicket>", 394 },
        { "bad_psf_ns",
          "<psf:PrintTicket xmlns:psf=\"http://example.invalid/wrong\"/>", 59 },
    };
    for (size_t i = 0; i < sizeof(kBadCases) / sizeof(kBadCases[0]); i++) {
        IStream *in1 = make_mem_stream(kBadCases[i].xml, (ULONG)kBadCases[i].len);
        IStream *res = make_mem_stream(NULL, 0);
        BSTR err = NULL;
        HRESULT hm = pMerge(prov, in1, NULL, 2, res, &err);
        CHECK(hm == (HRESULT)0x80040003 /* E_PRINTTICKET_FORMAT */,
              "PTMergeAndValidate(%s) expected 0x80040003, got 0x%08lx", kBadCases[i].name, (unsigned long)hm);
        if (err) { SysFreeString(err); err = NULL; }
        IStream_Release(res);
        IStream_Release(in1);

        IStream *in2 = make_mem_stream(kBadCases[i].xml, (ULONG)kBadCases[i].len);
        ULONG cbdm = 0; DEVMODEW *dm = NULL;
        HRESULT hd = pToDm(prov, in2, 0, 2, &cbdm, &dm, &err);
        CHECK(hd == (HRESULT)0x80040003 && dm == NULL,
              "PTConvertToDevMode(%s) expected 0x80040003, got 0x%08lx", kBadCases[i].name, (unsigned long)hd);
        if (dm) pRel(dm);
        if (err) SysFreeString(err);
        IStream_Release(in2);
    }

    CHECK(pClose(prov) == S_OK, "PTCloseProvider");
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_mf_and_hrtf();
    test_asf_header_size();
    test_vfw_codecs();
    test_winmm_joy_and_timer();
    test_dxva2();
    test_prntvpt_xml();
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_FUZZ_R8_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_R8_1440 OK\n");
    return 0;
}
