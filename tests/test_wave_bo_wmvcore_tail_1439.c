/*
 * Wave BO regression test:
 * 1. Unified ASF packet-overhead video bitrate estimation (src/util/asf_bitrate.h) shared by
 *    qasf WMAsfReader (src/dshow_classes.cpp) and wmvcore WMCreateSyncReader (src/wmvcore.cpp),
 *    covering both file-path Open and IStream OpenStream (including zero-duration headers)
 *    as well as explicit Stream Bitrate Properties preservation.
 * 2. CLSID_WICDdsEncoder + IWICDdsEncoder (src/wic_codecs.cpp): cache-option state machine,
 *    parameter defaults/validation, sequential subresource frame gating, pixel format negotiation
 *    (32bppBGRA vs 32bppPBGRA), and real BC1/BC2/BC3 multi-mip encode -> CLSID_WICDdsDecoder round-trip.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <dshow.h>
#include <dvdmedia.h>
#include <wmsdk.h>
#include <wincodec.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const GUID kCLSID_WMAsfReader = { 0x187463a0, 0x5bb7, 0x11d3, { 0xac, 0xbe, 0x00, 0x80, 0xc7, 0x5e, 0x24, 0x6e } };
static const GUID kCLSID_FilterGraph = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IBaseFilter   = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFileSource   = { 0x56a868a6, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFilterGraph  = { 0x56a8689f, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IWMProfile    = { 0x96406bdb, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID kIID_IWMMediaProps = { 0x96406bce, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID kMEDIATYPE_Video   = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kFORMAT_VideoInfo  = { 0x05589f80, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID kFORMAT_VideoInfo2 = { 0xf72a76a0, 0xeb0a, 0x11d0, { 0xac, 0xe4, 0x00, 0x00, 0xc0, 0xcc, 0x16, 0xba } };

static const GUID kAsfHeader     = { 0x75b22630, 0x668e, 0x11cf, { 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c } };
static const GUID kAsfFileProps  = { 0x8cabdca1, 0xa947, 0x11cf, { 0x8e, 0xe4, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 } };
static const GUID kAsfStreamProp = { 0xb7dc0791, 0xa9b7, 0x11cf, { 0x8e, 0xe6, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 } };
static const GUID kAsfBitrateProp= { 0x7bf875ce, 0x468d, 0x11d1, { 0x8d, 0x82, 0x00, 0x60, 0x97, 0xc9, 0xa2, 0xb2 } };
static const GUID kAsfVideoMedia = { 0xbc19efc0, 0x5b4d, 0x11cf, { 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b } };
static const GUID kAsfAudioMedia = { 0xf8699e40, 0x5b4d, 0x11cf, { 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b } };
static const GUID kAsfNoEc       = { 0x20fb5700, 0x5b55, 0x11cf, { 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b } };
static const GUID kAsfData       = { 0x75b22636, 0x668e, 0x11cf, { 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c } };

static const GUID kCLSID_WICImagingFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID kIID_IWICImagingFactory  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID kCLSID_WICDdsEncoder     = { 0xa61dde94, 0x66ce, 0x4ac1, { 0x88, 0x1b, 0x71, 0x68, 0x05, 0x88, 0x89, 0x5e } };
static const GUID kCLSID_WICDdsDecoder     = { 0x9053699f, 0xa341, 0x429d, { 0x9e, 0x90, 0xee, 0x43, 0x7c, 0xf8, 0x0c, 0x73 } };
static const GUID kIID_IWICBitmapEncoder   = { 0x00000103, 0xa8f2, 0x4877, { 0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94 } };
static const GUID kIID_IWICBitmapDecoder   = { 0x9edde9e7, 0x8dee, 0x47ea, { 0x99, 0xdf, 0xe6, 0xfa, 0xf2, 0xed, 0x44, 0xbf } };
static const GUID kIID_IWICDdsEncoder      = { 0x5cacdb4c, 0x407e, 0x41b3, { 0xb9, 0x36, 0xd0, 0xf0, 0x10, 0xcd, 0x67, 0x32 } };
static const GUID kIID_IWICDdsDecoder      = { 0x409cd537, 0x8532, 0x40cb, { 0x97, 0x74, 0xe2, 0xfe, 0xb2, 0xdf, 0x4e, 0x9c } };
static const GUID kGUID_ContainerFormatDds = { 0x9967cb95, 0x2e85, 0x4ac8, { 0x8c, 0xa2, 0x83, 0xd7, 0xcc, 0xd4, 0x25, 0xc9 } };
static const GUID kPF_32bppBGRA            = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };
static const GUID kPF_32bppPBGRA           = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10 } };
static const GUID kPF_24bppBGR             = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0c } };
static const GUID kPF_8bppGray             = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x08 } };

static void put_u16(BYTE *p, uint16_t v) { memcpy(p, &v, 2); }
static void put_u32(BYTE *p, uint32_t v) { memcpy(p, &v, 4); }
static void put_u64(BYTE *p, uint64_t v) { memcpy(p, &v, 8); }

static size_t build_synthetic_asf(BYTE *buf, size_t cap, DWORD max_br, DWORD pkt_sz,
                                  DWORD aud_avg_bps, WORD aud_blk, DWORD explicit_vid_br,
                                  uint64_t play_dur, BOOL dup_streams)
{
    memset(buf, 0, cap);
    size_t pos = 30;
    DWORD obj_cnt = 0;

    /* File Properties Object (104 bytes) */
    memcpy(buf + pos, &kAsfFileProps, 16);
    put_u64(buf + pos + 16, 104);
    put_u64(buf + pos + 64, play_dur);
    put_u64(buf + pos + 80, play_dur ? 3100ULL : 0ULL);
    put_u32(buf + pos + 88, 2);
    put_u32(buf + pos + 92, pkt_sz);
    put_u32(buf + pos + 96, pkt_sz);
    put_u32(buf + pos + 100, max_br);
    pos += 104;
    obj_cnt++;

    if (explicit_vid_br) {
        size_t sz = 26 + 2 * 6;
        memcpy(buf + pos, &kAsfBitrateProp, 16);
        put_u64(buf + pos + 16, sz);
        put_u16(buf + pos + 24, 2);
        put_u16(buf + pos + 26, 1);
        put_u32(buf + pos + 28, explicit_vid_br);
        put_u16(buf + pos + 32, 2);
        put_u32(buf + pos + 34, aud_avg_bps * 8u);
        pos += sz;
        obj_cnt++;
    }

    /* Stream 1: WMV1 video 64x48 (duplicated when dup_streams is set) */
    for (int rep = 0; rep < (dup_streams ? 2 : 1); rep++) {
        DWORD tlen = 11 + sizeof(BITMAPINFOHEADER);
        size_t sz = 78 + tlen;
        memcpy(buf + pos, &kAsfStreamProp, 16);
        put_u64(buf + pos + 16, sz);
        memcpy(buf + pos + 24, &kAsfVideoMedia, 16);
        memcpy(buf + pos + 40, &kAsfNoEc, 16);
        put_u32(buf + pos + 64, tlen);
        put_u16(buf + pos + 72, 1);
        BYTE *td = buf + pos + 78;
        put_u32(td + 0, 64);
        put_u32(td + 4, 48);
        td[8] = 2;
        put_u16(td + 9, sizeof(BITMAPINFOHEADER));
        BITMAPINFOHEADER bih;
        memset(&bih, 0, sizeof(bih));
        bih.biSize = sizeof(BITMAPINFOHEADER);
        bih.biWidth = 64;
        bih.biHeight = 48;
        bih.biPlanes = 1;
        bih.biBitCount = 24;
        bih.biCompression = MAKEFOURCC('W','M','V','1');
        bih.biSizeImage = 64 * 48 * 3;
        memcpy(td + 11, &bih, sizeof(bih));
        pos += sz;
        obj_cnt++;
    }

    /* Stream 2: WMAV1 audio (duplicated when dup_streams is set) */
    for (int rep = 0; rep < (dup_streams ? 2 : 1); rep++) {
        DWORD tlen = sizeof(WAVEFORMATEX) + 4;
        size_t sz = 78 + tlen;
        memcpy(buf + pos, &kAsfStreamProp, 16);
        put_u64(buf + pos + 16, sz);
        memcpy(buf + pos + 24, &kAsfAudioMedia, 16);
        memcpy(buf + pos + 40, &kAsfNoEc, 16);
        put_u32(buf + pos + 64, tlen);
        put_u16(buf + pos + 72, 2);
        WAVEFORMATEX wf;
        memset(&wf, 0, sizeof(wf));
        wf.wFormatTag = 0x160;
        wf.nChannels = 1;
        wf.nSamplesPerSec = 44100;
        wf.nAvgBytesPerSec = aud_avg_bps;
        wf.nBlockAlign = aud_blk;
        wf.wBitsPerSample = 16;
        wf.cbSize = 4;
        memcpy(buf + pos + 78, &wf, sizeof(wf));
        put_u16(buf + pos + 78 + sizeof(wf) + 2, 1);
        pos += sz;
        obj_cnt++;
    }

    /* Header Object */
    memcpy(buf, &kAsfHeader, 16);
    put_u64(buf + 16, pos);
    put_u32(buf + 24, obj_cnt);
    buf[28] = 1;
    buf[29] = 2;

    /* Empty Data Object (50 bytes) */
    memcpy(buf + pos, &kAsfData, 16);
    put_u64(buf + pos + 16, 50);
    buf[pos + 48] = 1;
    buf[pos + 49] = 1;
    pos += 50;
    put_u64(buf + 30 + 40, pos);
    return pos;
}

static void check_wmasfreader_bitrate(const WCHAR *path, DWORD want_br)
{
    IBaseFilter *flt = NULL;
    IFileSourceFilter *fsf = NULL;
    IFilterGraph *fg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WMAsfReader, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt, "CoCreateInstance(WMAsfReader) hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !flt) return;
    hr = IBaseFilter_QueryInterface(flt, &kIID_IFileSource, (void **)&fsf);
    CHECK(hr == S_OK && fsf, "QI(IFileSourceFilter) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && fsf) {
        hr = IFileSourceFilter_Load(fsf, path, NULL);
        CHECK(hr == S_OK, "WMAsfReader::Load hr=0x%lx", (unsigned long)hr);
        HRESULT ghr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph, (void **)&fg);
        CHECK(ghr == S_OK && fg, "CoCreateInstance(FilterGraph) hr=0x%lx", (unsigned long)ghr);
        if (SUCCEEDED(ghr) && fg) {
            ghr = IFilterGraph_AddFilter(fg, flt, L"asf");
            CHECK(ghr == S_OK, "AddFilter hr=0x%lx", (unsigned long)ghr);
        }
        IEnumPins *ep = NULL;
        if (SUCCEEDED(hr) && IBaseFilter_EnumPins(flt, &ep) == S_OK && ep) {
            IPin *pin = NULL;
            int found_v1 = 0, found_v2 = 0;
            while (IEnumPins_Next(ep, 1, &pin, NULL) == S_OK) {
                IEnumMediaTypes *emt = NULL;
                if (IPin_EnumMediaTypes(pin, &emt) == S_OK && emt) {
                    AM_MEDIA_TYPE *mt = NULL;
                    while (IEnumMediaTypes_Next(emt, 1, &mt, NULL) == S_OK) {
                        if (IsEqualGUID(&mt->majortype, &kMEDIATYPE_Video)) {
                            if (IsEqualGUID(&mt->formattype, &kFORMAT_VideoInfo) && mt->cbFormat >= sizeof(VIDEOINFOHEADER)) {
                                VIDEOINFOHEADER *v = (VIDEOINFOHEADER *)mt->pbFormat;
                                CHECK(v->dwBitRate == want_br, "WMAsfReader VIH dwBitRate=%lu want %lu",
                                      (unsigned long)v->dwBitRate, (unsigned long)want_br);
                                found_v1 = 1;
                            } else if (IsEqualGUID(&mt->formattype, &kFORMAT_VideoInfo2) && mt->cbFormat >= sizeof(VIDEOINFOHEADER2)) {
                                VIDEOINFOHEADER2 *v2 = (VIDEOINFOHEADER2 *)mt->pbFormat;
                                CHECK(v2->dwBitRate == want_br, "WMAsfReader VIH2 dwBitRate=%lu want %lu",
                                      (unsigned long)v2->dwBitRate, (unsigned long)want_br);
                                found_v2 = 1;
                            }
                        }
                        if (mt->pbFormat) CoTaskMemFree(mt->pbFormat);
                        CoTaskMemFree(mt);
                    }
                    IEnumMediaTypes_Release(emt);
                }
                IPin_Release(pin);
            }
            IEnumPins_Release(ep);
            CHECK(found_v1 && found_v2, "WMAsfReader missing video types v1=%d v2=%d", found_v1, found_v2);
        }
        if (fg) IFilterGraph_Release(fg);
        IFileSourceFilter_Release(fsf);
    }
    IBaseFilter_Release(flt);
}

static void check_wmvcore_reader_bitrate(IWMSyncReader *reader, DWORD want_br, const char *label)
{
    IWMProfile *prof = NULL;
    HRESULT hr = IWMSyncReader_QueryInterface(reader, &kIID_IWMProfile, (void **)&prof);
    CHECK(hr == S_OK && prof, "%s QI(IWMProfile) hr=0x%lx", label, (unsigned long)hr);
    if (FAILED(hr) || !prof) return;
    IWMStreamConfig *sc = NULL;
    hr = IWMProfile_GetStreamByNumber(prof, 1, &sc);
    CHECK(hr == S_OK && sc, "%s GetStreamByNumber(1) hr=0x%lx", label, (unsigned long)hr);
    if (SUCCEEDED(hr) && sc) {
        DWORD br = 0;
        hr = IWMStreamConfig_GetBitrate(sc, &br);
        CHECK(hr == S_OK && br == want_br, "%s GetBitrate hr=0x%lx br=%lu want %lu",
              label, (unsigned long)hr, (unsigned long)br, (unsigned long)want_br);
        IWMMediaProps *mp = NULL;
        hr = IWMStreamConfig_QueryInterface(sc, &kIID_IWMMediaProps, (void **)&mp);
        CHECK(hr == S_OK && mp, "%s QI(IWMMediaProps) hr=0x%lx", label, (unsigned long)hr);
        if (SUCCEEDED(hr) && mp) {
            BYTE mtbuf[512];
            DWORD sz = sizeof(mtbuf);
            hr = IWMMediaProps_GetMediaType(mp, (WM_MEDIA_TYPE *)mtbuf, &sz);
            CHECK(hr == S_OK, "%s GetMediaType hr=0x%lx", label, (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                WM_MEDIA_TYPE *mt = (WM_MEDIA_TYPE *)mtbuf;
                VIDEOINFOHEADER *v = (VIDEOINFOHEADER *)mt->pbFormat;
                CHECK(v && v->dwBitRate == want_br, "%s VIH dwBitRate=%lu want %lu",
                      label, v ? (unsigned long)v->dwBitRate : 0UL, (unsigned long)want_br);
            }
            IWMMediaProps_Release(mp);
        }
        IWMStreamConfig_Release(sc);
    }
    IWMProfile_Release(prof);
}

static void test_asf_bitrate_unification(void)
{
    BYTE asf_est[1024], asf_exp[1024], asf_nodur[1024], asf_dup[1024];
    size_t sz_est = build_synthetic_asf(asf_est, sizeof(asf_est), 328000, 3200, 16000, 743, 0, 51460000ULL, FALSE);
    size_t sz_exp = build_synthetic_asf(asf_exp, sizeof(asf_exp), 328000, 3200, 16000, 743, 250000, 51460000ULL, FALSE);
    size_t sz_nodur = build_synthetic_asf(asf_nodur, sizeof(asf_nodur), 328000, 3200, 16000, 743, 0, 0ULL, FALSE);
    size_t sz_dup = build_synthetic_asf(asf_dup, sizeof(asf_dup), 328000, 3200, 16000, 743, 0, 51460000ULL, TRUE);

    WCHAR tdir[MAX_PATH], p_est[MAX_PATH], p_exp[MAX_PATH], p_dup[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    _snwprintf(p_est, MAX_PATH, L"%ls\\wave_bo_est.wmv", tdir);
    _snwprintf(p_exp, MAX_PATH, L"%ls\\wave_bo_exp.wmv", tdir);
    _snwprintf(p_dup, MAX_PATH, L"%ls\\wave_bo_dup.wmv", tdir);

    HANDLE hf = CreateFileW(p_est, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(est) err=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, asf_est, (DWORD)sz_est, &wr, NULL); CloseHandle(hf); }
    hf = CreateFileW(p_exp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(exp) err=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, asf_exp, (DWORD)sz_exp, &wr, NULL); CloseHandle(hf); }
    hf = CreateFileW(p_dup, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(dup) err=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, asf_dup, (DWORD)sz_dup, &wr, NULL); CloseHandle(hf); }

    /* Both WMAsfReader and wmvcore must agree on 0x0002e418 (189464) with packet-overhead estimation
     * (including deduplicating malformed duplicate Stream Properties) and 250000 when explicit. */
    check_wmasfreader_bitrate(p_est, 0x0002e418u);
    check_wmasfreader_bitrate(p_exp, 250000u);
    check_wmasfreader_bitrate(p_dup, 0x0002e418u);

    HMODULE mod = LoadLibraryA("wmvcore.dll");
    CHECK(mod != NULL, "LoadLibrary(wmvcore.dll) err=%lu", GetLastError());
    if (mod) {
        HRESULT (WINAPI *pWMCreateSyncReader)(IUnknown *, DWORD, IWMSyncReader **) =
            (HRESULT (WINAPI *)(IUnknown *, DWORD, IWMSyncReader **))(void *)GetProcAddress(mod, "WMCreateSyncReader");
        CHECK(pWMCreateSyncReader != NULL, "GetProcAddress(WMCreateSyncReader)");
        if (pWMCreateSyncReader) {
            IWMSyncReader *r = NULL;
            HRESULT hr = pWMCreateSyncReader(NULL, 0, &r);
            CHECK(hr == S_OK && r, "WMCreateSyncReader hr=0x%lx", (unsigned long)hr);
            if (r) {
                hr = IWMSyncReader_Open(r, p_est);
#ifdef _WIN64
                CHECK(hr == S_OK, "wmvcore Open(est) hr=0x%lx", (unsigned long)hr);
                if (hr == S_OK) {
                    check_wmvcore_reader_bitrate(r, 0x0002e418u, "wmvcore Open(est)");
                    IWMSyncReader_Close(r);
                }
                hr = IWMSyncReader_Open(r, p_exp);
                CHECK(hr == S_OK, "wmvcore Open(exp) hr=0x%lx", (unsigned long)hr);
                if (hr == S_OK) {
                    check_wmvcore_reader_bitrate(r, 250000u, "wmvcore Open(exp)");
                    IWMSyncReader_Close(r);
                }
                /* OpenStream with play_dur==0 must still parse ASF header rates via !asf_rates.valid */
                HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sz_nodur);
                if (hg) {
                    void *p = GlobalLock(hg);
                    memcpy(p, asf_nodur, sz_nodur);
                    GlobalUnlock(hg);
                    IStream *stm = NULL;
                    if (CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK && stm) {
                        hr = IWMSyncReader_OpenStream(r, stm);
                        CHECK(hr == S_OK, "wmvcore OpenStream(nodur) hr=0x%lx", (unsigned long)hr);
                        if (hr == S_OK) {
                            check_wmvcore_reader_bitrate(r, 0x0002e418u, "wmvcore OpenStream(nodur)");
                            IWMSyncReader_Close(r);
                        }
                        IStream_Release(stm);
                    }
                }
#else
                /* 32-bit Titania has no FFmpeg: Open returns NS_E_UNRECOGNIZED_STREAM_TYPE (0xC00D0026) */
                CHECK(hr == (HRESULT)0xC00D0026 || hr == S_OK, "wmvcore i386 Open hr=0x%lx", (unsigned long)hr);
                if (hr == S_OK) {
                    check_wmvcore_reader_bitrate(r, 0x0002e418u, "wmvcore i386 Open(est)");
                    IWMSyncReader_Close(r);
                }
#endif
                IWMSyncReader_Release(r);
            }
        }
        FreeLibrary(mod);
    }

    DeleteFileW(p_est);
    DeleteFileW(p_exp);
    DeleteFileW(p_dup);
}

static void check_dds_roundtrip_dim(IWICImagingFactory *fac, UINT base_w, UINT base_h,
                                    DWORD dxgi_fmt, DWORD alpha_mode,
                                    const BYTE px0[4], const BYTE px1[4], const char *label)
{
    BYTE mem[4096];
    memset(mem, 0, sizeof(mem));
    IWICStream *wstm = NULL;
    HRESULT hr = IWICImagingFactory_CreateStream(fac, &wstm);
    CHECK(hr == S_OK && wstm, "%s CreateStream hr=0x%lx", label, (unsigned long)hr);
    if (FAILED(hr) || !wstm) return;
    hr = IWICStream_InitializeFromMemory(wstm, mem, sizeof(mem));
    CHECK(hr == S_OK, "%s InitFromMemory hr=0x%lx", label, (unsigned long)hr);

    IWICBitmapEncoder *enc = NULL;
    hr = CoCreateInstance(&kCLSID_WICDdsEncoder, NULL, CLSCTX_INPROC_SERVER, &kIID_IWICBitmapEncoder, (void **)&enc);
    CHECK(hr == S_OK && enc, "%s CoCreateInstance(DdsEncoder) hr=0x%lx", label, (unsigned long)hr);
    if (FAILED(hr) || !enc) { IWICStream_Release(wstm); return; }

    hr = IWICBitmapEncoder_Initialize(enc, (IStream *)wstm, WICBitmapEncoderNoCache);
    CHECK(hr == S_OK, "%s enc Init hr=0x%lx", label, (unsigned long)hr);

    IWICDdsEncoder *dds_enc = NULL;
    hr = IWICBitmapEncoder_QueryInterface(enc, &kIID_IWICDdsEncoder, (void **)&dds_enc);
    CHECK(hr == S_OK && dds_enc, "%s QI(IWICDdsEncoder) hr=0x%lx", label, (unsigned long)hr);

    WICDdsParameters wp = { base_w, base_h, 1, 2, 1, (DXGI_FORMAT)dxgi_fmt, WICDdsTexture2D, (WICDdsAlphaMode)alpha_mode };
    hr = IWICDdsEncoder_SetParameters(dds_enc, &wp);
    CHECK(hr == S_OK, "%s SetParameters hr=0x%lx", label, (unsigned long)hr);

    /* Encode 2 mips: mip 0 (base_w x base_h) and mip 1 (max(1, base_w>>1) x max(1, base_h>>1)) */
    for (UINT mip = 0; mip < 2; mip++) {
        UINT ai = 99, ml = 99, si = 99;
        IWICBitmapFrameEncode *fe = NULL;
        hr = IWICDdsEncoder_CreateNewFrame(dds_enc, &fe, &ai, &ml, &si);
        CHECK(hr == S_OK && fe && ai == 0 && ml == mip && si == 0,
              "%s CreateNewFrame(%u) hr=0x%lx ai=%u ml=%u si=%u", label, mip, (unsigned long)hr, ai, ml, si);
        if (FAILED(hr) || !fe) break;
        hr = IWICBitmapFrameEncode_Initialize(fe, NULL);
        CHECK(hr == S_OK, "%s fe Init(%u) hr=0x%lx", label, mip, (unsigned long)hr);
        UINT mw = (base_w >> mip) ? (base_w >> mip) : 1u;
        UINT mh = (base_h >> mip) ? (base_h >> mip) : 1u;
        hr = IWICBitmapFrameEncode_SetSize(fe, mw, mh);
        CHECK(hr == S_OK, "%s fe SetSize(%u) hr=0x%lx", label, mip, (unsigned long)hr);
        GUID pf = kPF_24bppBGR;
        hr = IWICBitmapFrameEncode_SetPixelFormat(fe, &pf);
        const GUID *want_pf = (alpha_mode == WICDdsAlphaModePremultiplied) ? &kPF_32bppPBGRA : &kPF_32bppBGRA;
        CHECK(hr == S_OK && IsEqualGUID(&pf, want_pf), "%s fe SetPixelFormat(%u) hr=0x%lx", label, mip, (unsigned long)hr);
        BYTE img[4 * 4 * 4];
        const BYTE *src = mip == 0 ? px0 : px1;
        for (UINT i = 0; i < mw * mh; i++) memcpy(img + i * 4, src, 4);
        hr = IWICBitmapFrameEncode_WritePixels(fe, mh, mw * 4, mw * mh * 4, img);
        CHECK(hr == S_OK, "%s fe WritePixels(%u) hr=0x%lx", label, mip, (unsigned long)hr);
        hr = IWICBitmapFrameEncode_Commit(fe);
        CHECK(hr == S_OK, "%s fe Commit(%u) hr=0x%lx", label, mip, (unsigned long)hr);
        IWICBitmapFrameEncode_Release(fe);
    }

    /* Extra CreateNewFrame beyond MipLevels*ArraySize must fail */
    {
        IWICBitmapFrameEncode *extra = NULL;
        hr = IWICDdsEncoder_CreateNewFrame(dds_enc, &extra, NULL, NULL, NULL);
        CHECK(hr == WINCODEC_ERR_WRONGSTATE && !extra, "%s extra CreateNewFrame hr=0x%lx", label, (unsigned long)hr);
    }

    hr = IWICBitmapEncoder_Commit(enc);
    CHECK(hr == S_OK, "%s enc Commit hr=0x%lx", label, (unsigned long)hr);
    IWICDdsEncoder_Release(dds_enc);
    IWICBitmapEncoder_Release(enc);
    IWICStream_Release(wstm);

    /* Decode back with CLSID_WICDdsDecoder */
    IWICStream *rstm = NULL;
    hr = IWICImagingFactory_CreateStream(fac, &rstm);
    CHECK(hr == S_OK && rstm, "%s CreateStream(r) hr=0x%lx", label, (unsigned long)hr);
    hr = IWICStream_InitializeFromMemory(rstm, mem, sizeof(mem));
    CHECK(hr == S_OK, "%s InitFromMemory(r) hr=0x%lx", label, (unsigned long)hr);

    IWICBitmapDecoder *dec = NULL;
    hr = CoCreateInstance(&kCLSID_WICDdsDecoder, NULL, CLSCTX_INPROC_SERVER, &kIID_IWICBitmapDecoder, (void **)&dec);
    CHECK(hr == S_OK && dec, "%s CoCreateInstance(DdsDecoder) hr=0x%lx", label, (unsigned long)hr);
    if (SUCCEEDED(hr) && dec) {
        hr = IWICBitmapDecoder_Initialize(dec, (IStream *)rstm, WICDecodeMetadataCacheOnLoad);
        CHECK(hr == S_OK, "%s dec Init hr=0x%lx", label, (unsigned long)hr);
        UINT cnt = 0;
        hr = IWICBitmapDecoder_GetFrameCount(dec, &cnt);
        CHECK(hr == S_OK && cnt == 2, "%s GetFrameCount hr=0x%lx cnt=%u", label, (unsigned long)hr, cnt);
        IWICDdsDecoder *dds_dec = NULL;
        hr = IWICBitmapDecoder_QueryInterface(dec, &kIID_IWICDdsDecoder, (void **)&dds_dec);
        CHECK(hr == S_OK && dds_dec, "%s QI(IWICDdsDecoder) hr=0x%lx", label, (unsigned long)hr);
        if (SUCCEEDED(hr) && dds_dec) {
            WICDdsParameters dp;
            memset(&dp, 0, sizeof(dp));
            hr = IWICDdsDecoder_GetParameters(dds_dec, &dp);
            CHECK(hr == S_OK && dp.Width == base_w && dp.Height == base_h && dp.Depth == 1 && dp.MipLevels == 2 &&
                  dp.ArraySize == 1 && (DWORD)dp.DxgiFormat == dxgi_fmt && dp.Dimension == WICDdsTexture2D &&
                  (DWORD)dp.AlphaMode == alpha_mode,
                  "%s dec params mismatch w=%u h=%u m=%u fmt=%u dim=%u a=%u",
                  label, dp.Width, dp.Height, dp.MipLevels, (unsigned)dp.DxgiFormat, (unsigned)dp.Dimension, (unsigned)dp.AlphaMode);
            IWICDdsDecoder_Release(dds_dec);
        }
        for (UINT mip = 0; mip < 2; mip++) {
            IWICBitmapFrameDecode *fd = NULL;
            hr = IWICBitmapDecoder_GetFrame(dec, mip, &fd);
            CHECK(hr == S_OK && fd, "%s GetFrame(%u) hr=0x%lx", label, mip, (unsigned long)hr);
            if (SUCCEEDED(hr) && fd) {
                UINT w = 0, h = 0;
                IWICBitmapFrameDecode_GetSize(fd, &w, &h);
                UINT want_w = (base_w >> mip) ? (base_w >> mip) : 1u;
                UINT want_h = (base_h >> mip) ? (base_h >> mip) : 1u;
                CHECK(w == want_w && h == want_h, "%s frame(%u) size=%ux%u want %ux%u", label, mip, w, h, want_w, want_h);
                BYTE out[4 * 4 * 4];
                memset(out, 0, sizeof(out));
                hr = IWICBitmapFrameDecode_CopyPixels(fd, NULL, want_w * 4, want_w * want_h * 4, out);
                CHECK(hr == S_OK, "%s CopyPixels(%u) hr=0x%lx", label, mip, (unsigned long)hr);
                const BYTE *exp = mip == 0 ? px0 : px1;
                /* Solid color RGB565 quantization stays within +/-8 per channel */
                for (int c = 0; c < 4; c++) {
                    int diff = abs((int)out[c] - (int)exp[c]);
                    CHECK(diff <= 9, "%s frame(%u) ch%d got=%u exp=%u", label, mip, c, out[c], exp[c]);
                }
                IWICBitmapFrameDecode_Release(fd);
            }
        }
        IWICBitmapDecoder_Release(dec);
    }
    IWICStream_Release(rstm);
}

static void check_dds_roundtrip(IWICImagingFactory *fac, DWORD dxgi_fmt, DWORD alpha_mode,
                                const BYTE px0[4], const BYTE px1[4], const char *label)
{
    check_dds_roundtrip_dim(fac, 4, 4, dxgi_fmt, alpha_mode, px0, px1, label);
}

static void test_wic_dds_encoder(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac, "CoCreateInstance(WICImagingFactory) hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    /* 1. Initialize cache option & state transitions */
    {
        BYTE buf[64];
        IWICStream *stm = NULL;
        IWICImagingFactory_CreateStream(fac, &stm);
        IWICStream_InitializeFromMemory(stm, buf, sizeof(buf));

        IWICBitmapEncoder *enc = NULL;
        hr = CoCreateInstance(&kCLSID_WICDdsEncoder, NULL, CLSCTX_INPROC_SERVER, &kIID_IWICBitmapEncoder, (void **)&enc);
        CHECK(hr == S_OK && enc, "CoCreateInstance(WICDdsEncoder) hr=0x%lx", (unsigned long)hr);
        if (enc) {
            GUID cf;
            memset(&cf, 0, sizeof(cf));
            hr = IWICBitmapEncoder_GetContainerFormat(enc, &cf);
            CHECK(hr == S_OK && IsEqualGUID(&cf, &kGUID_ContainerFormatDds), "GetContainerFormat hr=0x%lx", (unsigned long)hr);
            hr = IWICBitmapEncoder_Initialize(enc, (IStream *)stm, (WICBitmapEncoderCacheOption)0xdeadbeef);
            CHECK(hr == WINCODEC_ERR_UNSUPPORTEDOPERATION, "Init(0xdeadbeef) hr=0x%lx", (unsigned long)hr);
            hr = IWICBitmapEncoder_Initialize(enc, (IStream *)stm, WICBitmapEncoderNoCache);
            CHECK(hr == E_INVALIDARG, "Init after bad cache hr=0x%lx", (unsigned long)hr);
            IWICBitmapEncoder_Release(enc);
        }

        enc = NULL;
        CoCreateInstance(&kCLSID_WICDdsEncoder, NULL, CLSCTX_INPROC_SERVER, &kIID_IWICBitmapEncoder, (void **)&enc);
        if (enc) {
            hr = IWICBitmapEncoder_Initialize(enc, NULL, WICBitmapEncoderNoCache);
            CHECK(hr == E_INVALIDARG, "Init(NULL) hr=0x%lx", (unsigned long)hr);
            hr = IWICBitmapEncoder_Initialize(enc, (IStream *)stm, WICBitmapEncoderNoCache);
            CHECK(hr == S_OK, "Init after NULL hr=0x%lx", (unsigned long)hr);
            hr = IWICBitmapEncoder_Initialize(enc, (IStream *)stm, WICBitmapEncoderNoCache);
            CHECK(hr == WINCODEC_ERR_WRONGSTATE, "Double Init hr=0x%lx", (unsigned long)hr);

            IWICDdsEncoder *dds = NULL;
            hr = IWICBitmapEncoder_QueryInterface(enc, &kIID_IWICDdsEncoder, (void **)&dds);
            CHECK(hr == S_OK && dds, "QI(IWICDdsEncoder) hr=0x%lx", (unsigned long)hr);
            if (dds) {
                CHECK(IWICDdsEncoder_GetParameters(dds, NULL) == E_INVALIDARG, "GetParameters(NULL)");
                CHECK(IWICDdsEncoder_SetParameters(dds, NULL) == E_INVALIDARG, "SetParameters(NULL)");
                WICDdsParameters p;
                hr = IWICDdsEncoder_GetParameters(dds, &p);
                CHECK(hr == S_OK && p.Width == 1 && p.Height == 1 && p.Depth == 1 && p.MipLevels == 1 &&
                      p.ArraySize == 1 && p.DxgiFormat == DXGI_FORMAT_BC3_UNORM && p.Dimension == WICDdsTexture2D &&
                      p.AlphaMode == WICDdsAlphaModeUnknown, "Default params mismatch");

                /* Reject uncompressed, cubemap, and huge/overflowing dimensions */
                WICDdsParameters bad_uncomp = { 4, 4, 1, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, WICDdsTexture2D, WICDdsAlphaModeUnknown };
                CHECK(IWICDdsEncoder_SetParameters(dds, &bad_uncomp) == WINCODEC_ERR_BADHEADER, "Reject uncompressed");
                WICDdsParameters bad_cube = { 4, 4, 1, 1, 1, DXGI_FORMAT_BC1_UNORM, WICDdsTextureCube, WICDdsAlphaModeUnknown };
                CHECK(IWICDdsEncoder_SetParameters(dds, &bad_cube) == WINCODEC_ERR_BADHEADER, "Reject cubemap");
                WICDdsParameters bad_huge_w = { 65537, 4, 1, 1, 1, DXGI_FORMAT_BC3_UNORM, WICDdsTexture2D, WICDdsAlphaModeUnknown };
                CHECK(IWICDdsEncoder_SetParameters(dds, &bad_huge_w) == WINCODEC_ERR_BADHEADER, "Reject width > 65536");
                WICDdsParameters bad_huge_3d = { 4, 4, 4096, 1, 1, DXGI_FORMAT_BC3_UNORM, WICDdsTexture3D, WICDdsAlphaModeUnknown };
                CHECK(IWICDdsEncoder_SetParameters(dds, &bad_huge_3d) == WINCODEC_ERR_BADHEADER, "Reject depth > 2048");
                WICDdsParameters bad_huge_arr = { 4, 4, 1, 1, 4096, DXGI_FORMAT_BC3_UNORM, WICDdsTexture2D, WICDdsAlphaModeUnknown };
                CHECK(IWICDdsEncoder_SetParameters(dds, &bad_huge_arr) == WINCODEC_ERR_BADHEADER, "Reject array > 2048");
                WICDdsParameters bad_ovf_bytes = { 65536, 65536, 1, 1, 1, DXGI_FORMAT_BC3_UNORM, WICDdsTexture2D, WICDdsAlphaModeUnknown };
                CHECK(IWICDdsEncoder_SetParameters(dds, &bad_ovf_bytes) == WINCODEC_ERR_BADHEADER, "Reject >2GiB DDS");

                /* Invalid non-NULL guest pointer probing must fail cleanly without corrupting state */
                void *bad_ptr = (void *)(uintptr_t)1;
                void *dummy_out = (void *)(uintptr_t)0xdeadbeef;
                CHECK(IWICBitmapEncoder_QueryInterface(enc, (const GUID *)bad_ptr, &dummy_out) == E_POINTER && dummy_out == NULL,
                      "Encoder::QI bad riid");
                CHECK(IWICBitmapEncoder_QueryInterface(enc, &kIID_IWICDdsEncoder, (void **)bad_ptr) == E_POINTER,
                      "Encoder::QI bad ppv");
                dummy_out = (void *)(uintptr_t)0xdeadbeef;
                CHECK(IWICDdsEncoder_QueryInterface(dds, (const GUID *)bad_ptr, &dummy_out) == E_POINTER && dummy_out == NULL,
                      "DdsEncoder::QI bad riid");
                CHECK(IWICDdsEncoder_QueryInterface(dds, &kIID_IWICDdsEncoder, (void **)bad_ptr) == E_POINTER,
                      "DdsEncoder::QI bad ppv");
                CHECK(IWICDdsEncoder_SetParameters(dds, (WICDdsParameters *)bad_ptr) == E_INVALIDARG,
                      "SetParameters bad ptr");
                CHECK(IWICDdsEncoder_GetParameters(dds, (WICDdsParameters *)bad_ptr) == E_INVALIDARG,
                      "GetParameters bad ptr");
                CHECK(IWICBitmapEncoder_CreateNewFrame(enc, (IWICBitmapFrameEncode **)bad_ptr, NULL) == E_INVALIDARG,
                      "Encoder::CreateNewFrame bad out");
                IWICBitmapFrameEncode *tmp_fe = NULL;
                CHECK(IWICBitmapEncoder_CreateNewFrame(enc, &tmp_fe, (IPropertyBag2 **)bad_ptr) == E_INVALIDARG && !tmp_fe,
                      "Encoder::CreateNewFrame bad opts");
                CHECK(IWICDdsEncoder_CreateNewFrame(dds, &tmp_fe, (UINT *)bad_ptr, NULL, NULL) == E_INVALIDARG && !tmp_fe,
                      "DdsEncoder::CreateNewFrame bad arrayIndex");
                CHECK(IWICDdsEncoder_CreateNewFrame(dds, &tmp_fe, NULL, (UINT *)bad_ptr, NULL) == E_INVALIDARG && !tmp_fe,
                      "DdsEncoder::CreateNewFrame bad mipLevel");
                CHECK(IWICDdsEncoder_CreateNewFrame(dds, &tmp_fe, NULL, NULL, (UINT *)bad_ptr) == E_INVALIDARG && !tmp_fe,
                      "DdsEncoder::CreateNewFrame bad sliceIndex");

                /* Frame gating & SetPixelFormat before Initialize / with bad ptr (state still clean!) */
                IWICBitmapFrameEncode *f0 = NULL, *f1 = NULL;
                hr = IWICBitmapEncoder_CreateNewFrame(enc, &f0, NULL);
                CHECK(hr == S_OK && f0, "CreateNewFrame(f0) hr=0x%lx", (unsigned long)hr);
                CHECK(IWICBitmapFrameEncode_SetPixelFormat(f0, (GUID *)bad_ptr) == E_INVALIDARG,
                      "SetPixelFormat bad ptr");
                GUID pf = kPF_8bppGray;
                CHECK(IWICBitmapFrameEncode_SetPixelFormat(f0, &pf) == WINCODEC_ERR_NOTINITIALIZED,
                      "SetPixelFormat before Init");
                hr = IWICBitmapEncoder_CreateNewFrame(enc, &f1, NULL);
                CHECK(hr == WINCODEC_ERR_WRONGSTATE && !f1, "CreateNewFrame while uncommitted");
                IWICBitmapFrameEncode_Release(f0);
                hr = IWICBitmapEncoder_CreateNewFrame(enc, &f1, NULL);
                CHECK(hr == WINCODEC_ERR_WRONGSTATE && !f1, "CreateNewFrame after releasing uncommitted");
                IWICDdsEncoder_Release(dds);
            }
            IWICBitmapEncoder_Release(enc);
        }
        IWICStream_Release(stm);
    }

    /* 2. Real BC1, BC2, BC3 multi-mip round-trips + non-4x4-aligned 3x3->1x1 mip tail */
    const BYTE red_opaque[4]   = { 0, 0, 255, 255 };
    const BYTE green_opaque[4] = { 0, 255, 0, 255 };
    const BYTE blue_semi[4]    = { 248, 0, 0, 136 };
    const BYTE cyan_alpha[4]   = { 248, 252, 0, 200 };
    const BYTE trans_zero[4]   = { 0, 0, 0, 0 };

    check_dds_roundtrip(fac, DXGI_FORMAT_BC1_UNORM, WICDdsAlphaModeUnknown, red_opaque, trans_zero, "BC1");
    check_dds_roundtrip(fac, DXGI_FORMAT_BC2_UNORM, WICDdsAlphaModeUnknown, blue_semi, green_opaque, "BC2");
    check_dds_roundtrip(fac, DXGI_FORMAT_BC3_UNORM, WICDdsAlphaModePremultiplied, cyan_alpha, red_opaque, "BC3-premul");
    check_dds_roundtrip_dim(fac, 3, 3, DXGI_FORMAT_BC1_UNORM, WICDdsAlphaModeUnknown, green_opaque, red_opaque, "BC1-3x3");
    check_dds_roundtrip_dim(fac, 3, 3, DXGI_FORMAT_BC3_UNORM, WICDdsAlphaModeUnknown, blue_semi, cyan_alpha, "BC3-3x3");

    /* 3. Tiny stream Commit() error propagation (64B buffer < 148B header + 16B BC3 block) */
    {
        BYTE tiny[64];
        memset(tiny, 0, sizeof(tiny));
        IWICStream *tstm = NULL;
        IWICImagingFactory_CreateStream(fac, &tstm);
        IWICStream_InitializeFromMemory(tstm, tiny, sizeof(tiny));
        IWICBitmapEncoder *enc = NULL;
        CoCreateInstance(&kCLSID_WICDdsEncoder, NULL, CLSCTX_INPROC_SERVER, &kIID_IWICBitmapEncoder, (void **)&enc);
        if (enc && tstm) {
            CHECK(IWICBitmapEncoder_Initialize(enc, (IStream *)tstm, WICBitmapEncoderNoCache) == S_OK, "tiny enc Init");
            IWICBitmapFrameEncode *fe = NULL;
            CHECK(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL) == S_OK && fe, "tiny CreateNewFrame");
            if (fe) {
                GUID pf = kPF_32bppBGRA;
                BYTE px[4] = { 10, 20, 30, 255 };
                CHECK(IWICBitmapFrameEncode_Initialize(fe, NULL) == S_OK, "tiny fe Init");
                CHECK(IWICBitmapFrameEncode_SetSize(fe, 1, 1) == S_OK, "tiny fe SetSize");
                CHECK(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf) == S_OK, "tiny fe SetPixelFormat");
                CHECK(IWICBitmapFrameEncode_WritePixels(fe, 1, 4, 4, px) == S_OK, "tiny fe WritePixels");
                CHECK(IWICBitmapFrameEncode_Commit(fe) == S_OK, "tiny fe Commit");
                IWICBitmapFrameEncode_Release(fe);
            }
            hr = IWICBitmapEncoder_Commit(enc);
            CHECK(FAILED(hr), "tiny stream Commit must fail, got hr=0x%lx", (unsigned long)hr);
            /* Must not be marked committed on write failure */
            HRESULT hr2 = IWICBitmapEncoder_Commit(enc);
            CHECK(FAILED(hr2) && hr2 != WINCODEC_ERR_WRONGSTATE, "tiny stream second Commit hr=0x%lx", (unsigned long)hr2);
            IWICBitmapEncoder_Release(enc);
        }
        if (tstm) IWICStream_Release(tstm);
    }

    IWICImagingFactory_Release(fac);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);
    test_asf_bitrate_unification();
    test_wic_dds_encoder();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_BO_WMVCORE_TAIL_1439 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_BO_WMVCORE_TAIL_1439 OK\n");
    return 0;
}
