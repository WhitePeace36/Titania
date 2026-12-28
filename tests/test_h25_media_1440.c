/*
 * Bug Hunt 25 — Media & Input P0/P1/P2 Regression Tests
 *
 * Covers:
 *  1. H25-RD-02 (`src/winmm_wave.cpp`): PlaySoundW TerminateThread while active
 *     (heap-owned WAVEHDR_ inside player + orphan reclaim; no stack UAF / leak).
 *  2. P2-8 (`src/winmm_wave.cpp`): >64 concurrent waveOutOpen handles (dynamic
 *     WaveChunk growth instead of fixed 64-slot cap) + P1-3 WAVE_SLOT_CLOSING
 *     rollback + P2-5 WOM_OPEN SEH unwind without heap leak.
 *  3. P1-3 + P2-5 (`src/winmm_midi.cpp`, `src/msacm.cpp`): midiOutOpen MOM_OPEN
 *     SEH unwind + clean close, acmStreamOpen/Close cycle.
 *  4. P1-1 & P2-7 (`src/mftransform.cpp`):
 *     - VideoProcessorMFT 1D IMFMediaBuffer with padded positive & negative
 *       MF_MT_DEFAULT_STRIDE (no row shear / canary bleed).
 *     - WMV Decoder DMO >4096px (5120x2880) SetInputType accepted (no 4096 cap).
 *  5. P2-1 (`src/hid.cpp`): HidP_GetUsages(UsagePage == 0) wildcards all usage
 *     pages instead of returning HIDP_STATUS_USAGE_NOT_FOUND.
 *  6. P2-8 (`src/mfbuffer.cpp`): IMFVideoSampleAllocatorEx accepts >64 buffers
 *     per sample (no artificial 64 cap).
 *  7. P1-5 (`src/dplay.cpp`): IDirectPlay4 guaranteed TCP loopback >64 KiB
 *     (80 KiB payload, previously dropped & disconnected at 65536 byte cap).
 *  8. P0-3 (`src/audio.cpp`): IMMDeviceEnumerator notification thread lifecycle
 *     without UnlockGuard nested inside ScopedLock.
 *  9. P1-2 (`src/avicap32.cpp`): WM_CAP_SET_VIDEOFORMAT resolution change +
 *     frame callback SEH unwind safety (TITANIA_TEST_AVICAP_MOCK=1).
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <objbase.h>
#include <mmdeviceapi.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <hidsdi.h>
#include <hidpi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* ---- Deadlock watchdog ---- */
static volatile LONG g_wd_done = 0;
static const char * volatile g_wd_stage = "init";
static HANDLE g_wd_ev = NULL;

static DWORD WINAPI watchdog_thread(void *arg)
{
    DWORD ms = (DWORD)(uintptr_t)arg;
    if (WaitForSingleObject(g_wd_ev, ms) == WAIT_TIMEOUT && !InterlockedCompareExchange(&g_wd_done, 0, 0)) {
        printf("FAIL: watchdog expired (%lu ms) at '%s'\n", (unsigned long)ms, g_wd_stage);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 2);
    }
    return 0;
}

/* ---- VEH + setjmp for intentional SEH unwind ---- */
#define TEST_SEH_CODE 0xE0002540u
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_seh_armed, 0, 0) &&
        ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE) {
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_SEH(stmt) ({ \
    int caught_ = 0; \
    if (setjmp(g_seh_jb) == 0) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
        InterlockedExchange(&g_seh_armed, 0); \
    } else { \
        caught_ = 1; \
    } \
    caught_; \
})

/* ================================================================== 1. PlaySoundW TerminateThread (H25-RD-02) */

static BYTE *make_pcm_wav(DWORD pcm_bytes, DWORD *out_len)
{
    DWORD total = 44u + pcm_bytes;
    BYTE *b = (BYTE *)calloc(1, total);
    if (!b) return NULL;
    memcpy(b + 0, "RIFF", 4);
    DWORD riff_sz = total - 8u;
    memcpy(b + 4, &riff_sz, 4);
    memcpy(b + 8, "WAVEfmt ", 8);
    DWORD fmt_sz = 16u;
    WORD tag = 1, ch = 2, align = 4, bits = 16;
    DWORD rate = 44100u, avg = 44100u * 4u;
    memcpy(b + 16, &fmt_sz, 4);
    memcpy(b + 20, &tag, 2);
    memcpy(b + 22, &ch, 2);
    memcpy(b + 24, &rate, 4);
    memcpy(b + 28, &avg, 4);
    memcpy(b + 32, &align, 2);
    memcpy(b + 34, &bits, 2);
    memcpy(b + 36, "data", 4);
    memcpy(b + 40, &pcm_bytes, 4);
    *out_len = total;
    return b;
}

static BYTE *g_ps_wav_long = NULL;
static HANDLE g_ps_started_ev = NULL;

static DWORD WINAPI playsound_victim_thread(void *arg)
{
    (void)arg;
    SetEvent(g_ps_started_ev);
    PlaySoundW((LPCWSTR)g_ps_wav_long, NULL, SND_MEMORY | SND_SYNC);
    return 0;
}

static void test_playsound_terminate_uaf(void)
{
    g_wd_stage = "playsound_term_uaf";
    DWORD long_len = 0, short_len = 0;
    /* ~400 ms of 44100Hz 16-bit stereo silence */
    g_ps_wav_long = make_pcm_wav(44100u * 4u * 2u / 5u, &long_len);
    BYTE *wav_short = make_pcm_wav(44100u * 4u / 100u, &short_len);
    CHECK(g_ps_wav_long != NULL && wav_short != NULL, "alloc wav buffers");
    if (!g_ps_wav_long || !wav_short) { free(g_ps_wav_long); free(wav_short); return; }

    g_ps_started_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int iter = 0; iter < 3; iter++) {
        ResetEvent(g_ps_started_ev);
        HANDLE th = CreateThread(NULL, 0, playsound_victim_thread, NULL, 0, NULL);
        CHECK(th != NULL, "PlaySound victim thread #%d", iter);
        if (th) {
            WaitForSingleObject(g_ps_started_ev, 1000);
            Sleep(25);
            BOOL ok = TerminateThread(th, 1);
            CHECK(ok, "TerminateThread PlaySound #%d", iter);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
        /* Reclaim orphan + verify waveOutReset/Close doesn't UAF dead stack WAVEHDR_ */
        BOOL purge_ok = PlaySoundW(NULL, NULL, SND_PURGE);
        CHECK(purge_ok, "PlaySoundW(SND_PURGE) after TerminateThread #%d", iter);
    }
    /* Subsequent sync playback must succeed cleanly */
    BOOL after_ok = PlaySoundW((LPCWSTR)wav_short, NULL, SND_MEMORY | SND_SYNC);
    CHECK(after_ok, "PlaySoundW(short) succeeds after orphan reclaim");
    CloseHandle(g_ps_started_ev);
    free(g_ps_wav_long);
    free(wav_short);
    g_ps_wav_long = NULL;
}

/* ================================================================== 2. waveOut >64 handles + SEH + closing rollback */

static volatile LONG g_wom_open_count = 0;

static void CALLBACK wave_seh_cb(HWAVEOUT hwo, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)hwo; (void)inst; (void)p1; (void)p2;
    if (msg == WOM_OPEN) {
        InterlockedIncrement(&g_wom_open_count);
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
}

static void test_waveout_over_64_and_seh(void)
{
    g_wd_stage = "waveout_over_64";
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 44100 * 4;

    /* Open 70 concurrent waveOut handles (> old 64-slot cap) */
    enum { N_HANDLES = 70 };
    HWAVEOUT hs[N_HANDLES];
    memset(hs, 0, sizeof(hs));
    int opened = 0;
    for (int i = 0; i < N_HANDLES; i++) {
        MMRESULT r = waveOutOpen(&hs[i], WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL);
        if (r == MMSYSERR_NOERROR && hs[i]) opened++;
        else break;
    }
    CHECK(opened == N_HANDLES, "waveOutOpen opened %d/%d concurrent handles (>64)", opened, N_HANDLES);

    if (opened == N_HANDLES) {
        MMTIME mt0, mt69;
        memset(&mt0, 0, sizeof(mt0)); mt0.wType = TIME_BYTES;
        memset(&mt69, 0, sizeof(mt69)); mt69.wType = TIME_BYTES;
        CHECK(waveOutGetPosition(hs[0], &mt0, sizeof(mt0)) == MMSYSERR_NOERROR, "waveOutGetPosition handle #0");
        CHECK(waveOutGetPosition(hs[N_HANDLES - 1], &mt69, sizeof(mt69)) == MMSYSERR_NOERROR, "waveOutGetPosition handle #69");
    }
    for (int i = 0; i < opened; i++) {
        CHECK(waveOutClose(hs[i]) == MMSYSERR_NOERROR, "waveOutClose #%d", i);
    }

    /* WOM_OPEN SEH unwind (fmt_buf released before callback) + handle still closeable */
    HWAVEOUT h_seh = NULL;
    g_wom_open_count = 0;
    int unwound = CATCH_SEH(waveOutOpen(&h_seh, WAVE_MAPPER, &wfx, (DWORD_PTR)wave_seh_cb, 0, CALLBACK_FUNCTION));
    CHECK(unwound == 1 && g_wom_open_count == 1 && h_seh != NULL, "WOM_OPEN SEH unwound cleanly");
    if (h_seh) {
        /* Test busy close rollback (WAVE_SLOT_CLOSING UnwindUndo disarm) */
        BYTE pcm[16384];
        memset(pcm, 0, sizeof(pcm));
        WAVEHDR wh;
        memset(&wh, 0, sizeof(wh));
        wh.lpData = (LPSTR)pcm;
        wh.dwBufferLength = sizeof(pcm);
        CHECK(waveOutPrepareHeader(h_seh, &wh, sizeof(wh)) == MMSYSERR_NOERROR, "waveOutPrepareHeader");
        CHECK(waveOutWrite(h_seh, &wh, sizeof(wh)) == MMSYSERR_NOERROR, "waveOutWrite");
        MMRESULT cr = waveOutClose(h_seh);
        CHECK(cr == WAVERR_STILLPLAYING || cr == MMSYSERR_NOERROR, "waveOutClose while playing r=%u", cr);
        if (cr == WAVERR_STILLPLAYING) {
            waveOutReset(h_seh);
            waveOutUnprepareHeader(h_seh, &wh, sizeof(wh));
            CHECK(waveOutClose(h_seh) == MMSYSERR_NOERROR, "waveOutClose after reset succeeds");
        }
    }
}

/* ================================================================== 3. MIDI MOM_OPEN SEH + ACM stream close */

static volatile LONG g_mom_open_count = 0;

static void CALLBACK midi_seh_cb(HMIDIOUT hmo, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)hmo; (void)inst; (void)p1; (void)p2;
    if (msg == MOM_OPEN) {
        InterlockedIncrement(&g_mom_open_count);
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
}

static void test_midi_and_acm(void)
{
    g_wd_stage = "midi_and_acm";
    if (midiOutGetNumDevs() > 0) {
        HMIDIOUT hmo = NULL;
        g_mom_open_count = 0;
        int unwound = CATCH_SEH(midiOutOpen(&hmo, MIDI_MAPPER, (DWORD_PTR)midi_seh_cb, 0, CALLBACK_FUNCTION));
        CHECK(unwound == 1 && g_mom_open_count == 1 && hmo != NULL, "MOM_OPEN SEH unwound cleanly");
        if (hmo) CHECK(midiOutClose(hmo) == MMSYSERR_NOERROR, "midiOutClose after MOM_OPEN SEH");
    }

    WAVEFORMATEX src, dst;
    memset(&src, 0, sizeof(src));
    src.wFormatTag = WAVE_FORMAT_PCM;
    src.nChannels = 1;
    src.nSamplesPerSec = 22050;
    src.wBitsPerSample = 16;
    src.nBlockAlign = 2;
    src.nAvgBytesPerSec = 44100;
    dst = src;
    dst.nChannels = 2;
    dst.nBlockAlign = 4;
    dst.nAvgBytesPerSec = 88200;
    HACMSTREAM has = NULL;
    MMRESULT ar = acmStreamOpen(&has, NULL, &src, &dst, NULL, 0, 0, 0);
    CHECK(ar == MMSYSERR_NOERROR && has != NULL, "acmStreamOpen ar=%u", ar);
    if (has) {
        CHECK(acmStreamClose(has, 0) == MMSYSERR_NOERROR, "acmStreamClose");
    }
}

/* ================================================================== 4. MF VideoProcessor padded stride + WMV >4096px */

static const GUID k_CLSID_VideoProcessorMFT = { 0x88753b26, 0x5b24, 0x49bd, { 0xb2,0xe7,0x0c,0x44,0x5c,0x78,0xc9,0x82 } };
static const GUID k_CLSID_CWMVDecMediaObject = { 0x82d353df, 0x90bd, 0x4382, { 0x8b,0xc2,0x3f,0x61,0x92,0xb7,0x6e,0x34 } };
static const GUID k_IID_IMediaObject = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97,0xc5,0xec,0x79,0x8e,0x59,0xbc,0xf4 } };
static const GUID k_MEDIASUBTYPE_WMV3 = { 0x33564d57, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID k_FORMAT_VideoInfo = { 0x05589f80, 0xc356, 0x11ce, { 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a } };

typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} TEST_DMO_MEDIA_TYPE;

typedef struct {
    RECT rcSource;
    RECT rcTarget;
    DWORD dwBitRate;
    DWORD dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} TEST_VIDEOINFOHEADER;

static void check_videoproc_padded_stride(LONG stride_val, int bottom_up)
{
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&k_CLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreateInstance(VideoProcessorMFT) hr=0x%08lx", (unsigned long)hr);
    if (!mft) return;

    const UINT32 W = 6, H = 4;
    const UINT32 ABS_STRIDE = 24; /* tight RGB24 row is 6*3 = 18; padded is 24 (+6 padding bytes) */
    IMFMediaType *in_mt = NULL, *out_mt = NULL;
    MFCreateMediaType(&in_mt);
    MFCreateMediaType(&out_mt);
    IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB24);
    IMFMediaType_SetUINT64(in_mt, &MF_MT_FRAME_SIZE, ((UINT64)W << 32) | H);
    IMFMediaType_SetUINT32(in_mt, &MF_MT_DEFAULT_STRIDE, (UINT32)stride_val);

    IMFMediaType_SetGUID(out_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(out_mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    IMFMediaType_SetUINT64(out_mt, &MF_MT_FRAME_SIZE, ((UINT64)W << 32) | H);
    IMFMediaType_SetUINT32(out_mt, &MF_MT_DEFAULT_STRIDE, W * 4u);

    hr = IMFTransform_SetInputType(mft, 0, in_mt, 0);
    CHECK(hr == S_OK, "VP SetInputType(stride=%ld) hr=0x%08lx", (long)stride_val, (unsigned long)hr);
    hr = IMFTransform_SetOutputType(mft, 0, out_mt, 0);
    CHECK(hr == S_OK, "VP SetOutputType(stride=%ld) hr=0x%08lx", (long)stride_val, (unsigned long)hr);

    /* Fill 1D IMFMediaBuffer (MFCreateMemoryBuffer has NO IMF2DBuffer) with distinct BGR per row + 0xAA padding */
    IMFMediaBuffer *in_buf = NULL, *out_buf = NULL;
    IMFSample *in_smp = NULL, *out_smp = NULL;
    MFCreateMemoryBuffer(ABS_STRIDE * H, &in_buf);
    MFCreateMemoryBuffer(W * 4u * H, &out_buf);
    MFCreateSample(&in_smp);
    MFCreateSample(&out_smp);
    BYTE *p = NULL;
    IMFMediaBuffer_Lock(in_buf, &p, NULL, NULL);
    memset(p, 0xAA, ABS_STRIDE * H);
    const BYTE row_bgr[4][3] = {
        { 0x10, 0x20, 0x30 },
        { 0x40, 0x50, 0x60 },
        { 0x70, 0x80, 0x90 },
        { 0xA0, 0xB0, 0xC0 },
    };
    for (UINT32 y = 0; y < H; y++) {
        BYTE *r = p + y * ABS_STRIDE;
        for (UINT32 x = 0; x < W; x++) {
            r[x * 3 + 0] = row_bgr[y][0];
            r[x * 3 + 1] = row_bgr[y][1];
            r[x * 3 + 2] = row_bgr[y][2];
        }
    }
    IMFMediaBuffer_Unlock(in_buf);
    IMFMediaBuffer_SetCurrentLength(in_buf, ABS_STRIDE * H);
    IMFSample_AddBuffer(in_smp, in_buf);
    IMFSample_SetSampleTime(in_smp, 0);
    IMFSample_SetSampleDuration(in_smp, 333333);
    IMFSample_AddBuffer(out_smp, out_buf);

    hr = IMFTransform_ProcessInput(mft, 0, in_smp, 0);
    CHECK(hr == S_OK, "VP ProcessInput(stride=%ld) hr=0x%08lx", (long)stride_val, (unsigned long)hr);
    MFT_OUTPUT_DATA_BUFFER odb;
    memset(&odb, 0, sizeof(odb));
    odb.pSample = out_smp;
    DWORD st = 0;
    hr = IMFTransform_ProcessOutput(mft, 0, 1, &odb, &st);
    CHECK(hr == S_OK, "VP ProcessOutput(stride=%ld) hr=0x%08lx", (long)stride_val, (unsigned long)hr);

    BYTE *op = NULL; DWORD olen = 0;
    if (hr == S_OK && IMFMediaBuffer_Lock(out_buf, &op, NULL, &olen) == S_OK && op) {
        int all_ok = 1;
        for (UINT32 y = 0; y < H; y++) {
            UINT32 sy = bottom_up ? (H - 1u - y) : y;
            for (UINT32 x = 0; x < W; x++) {
                const BYTE *px = op + (y * W + x) * 4u;
                if (px[0] != row_bgr[sy][0] || px[1] != row_bgr[sy][1] || px[2] != row_bgr[sy][2]) {
                    all_ok = 0;
                }
            }
        }
        CHECK(all_ok, "VP padded stride=%ld pixel match (row0=%02x,%02x,%02x row1=%02x,%02x,%02x)",
              (long)stride_val, op[0], op[1], op[2], op[W * 4], op[W * 4 + 1], op[W * 4 + 2]);
        IMFMediaBuffer_Unlock(out_buf);
    }

    IMFSample_Release(out_smp);
    IMFSample_Release(in_smp);
    IMFMediaBuffer_Release(out_buf);
    IMFMediaBuffer_Release(in_buf);
    IMFMediaType_Release(out_mt);
    IMFMediaType_Release(in_mt);
    IMFTransform_Release(mft);
}

static void test_mftransform_stride_and_wmv_5k(void)
{
    g_wd_stage = "mftransform";
    check_videoproc_padded_stride(24, 0);
    check_videoproc_padded_stride(-24, 1);

    /* WMV Decoder DMO >4096px (5120x2880) SetInputType(TEST_ONLY) */
    void *dmo = NULL;
    HRESULT hr = CoCreateInstance(&k_CLSID_CWMVDecMediaObject, NULL, CLSCTX_INPROC_SERVER, &k_IID_IMediaObject, &dmo);
    CHECK(hr == S_OK && dmo != NULL, "CoCreateInstance(CWMVDecMediaObject) hr=0x%08lx", (unsigned long)hr);
    if (dmo) {
        void **vt = *(void ***)dmo;
        typedef HRESULT (WINAPI *PFN_SetInputType)(void *, DWORD, const TEST_DMO_MEDIA_TYPE *, DWORD);
        typedef ULONG (WINAPI *PFN_Rel)(void *);
        TEST_VIDEOINFOHEADER vih;
        memset(&vih, 0, sizeof(vih));
        vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        vih.bmiHeader.biWidth = 5120;
        vih.bmiHeader.biHeight = 2880;
        vih.bmiHeader.biPlanes = 1;
        vih.bmiHeader.biBitCount = 24;
        vih.bmiHeader.biCompression = 0x33564d57u; /* WMV3 */

        TEST_DMO_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = MFMediaType_Video;
        mt.subtype = k_MEDIASUBTYPE_WMV3;
        mt.formattype = k_FORMAT_VideoInfo;
        mt.cbFormat = sizeof(vih);
        mt.pbFormat = (BYTE *)&vih;

        /* IMediaObject::SetInputType is slot 7 (QI=0, AddRef=1, Rel=2, GetStreamCount=3, GetInputStreamInfo=4, GetOutputStreamInfo=5, GetInputType=6, GetOutputType=7, SetInputType=8) */
        hr = ((PFN_SetInputType)vt[8])(dmo, 0, &mt, 1u /* DMO_SET_TYPEF_TEST_ONLY */);
        CHECK(hr == S_OK, "WMV DMO SetInputType(5120x2880, TEST_ONLY) hr=0x%08lx (no 4096 cap)", (unsigned long)hr);
        ((PFN_Rel)vt[2])(dmo);
    }
}

/* ================================================================== 5. HID HidP_GetUsages(UsagePage == 0) */

#pragma pack(push, 1)
typedef struct {
    USHORT usage_page;
    UCHAR  report_id;
    UCHAR  start_bit;
    USHORT bit_size, report_count, start_byte, total_bits;
    ULONG  bit_field;
    USHORT end_byte, link_collection;
    USAGE  link_usage_page, link_usage;
    ULONG  flags;
    ULONG  unknown_tokens[8];
    USAGE  usage_min, usage_max;
    USHORT string_min, string_max, designator_min, designator_max, data_index_min, data_index_max;
    USHORT null_value, unknown;
    LONG   logical_min, logical_max;
    LONG   physical_min, physical_max;
    LONG   units, units_exp;
} RawValueCaps;

typedef struct {
    USAGE  usage, usage_page;
    USHORT parent, number_of_children, next_sibling, first_child;
    ULONG  collection_type;
} RawCollNode;

typedef struct {
    char   magic[8];
    USAGE  usage, usage_page;
    USHORT unknown[2];
    struct { USHORT start, count, end, byte_length; } r[3];
    USHORT caps_size;
    USHORT number_link_collection_nodes;
    RawValueCaps caps[2];
    RawCollNode  nodes[1];
} RawMultiPagePreparsed;
#pragma pack(pop)

static void test_hid_get_usages_wildcard_page(void)
{
    g_wd_stage = "hid_wildcard_page";
    RawMultiPagePreparsed pp;
    memset(&pp, 0, sizeof(pp));
    memcpy(pp.magic, "HidP KDR", 8);
    pp.usage_page = 0x01;
    pp.usage = 0x05;
    pp.r[0].start = 0;
    pp.r[0].count = 2;
    pp.r[0].end = 2;
    pp.r[0].byte_length = 3;
    pp.caps_size = sizeof(pp.caps);
    pp.number_link_collection_nodes = 1;

    /* Cap 0: UsagePage 0x09 (Button), Usages 1..4 */
    pp.caps[0].usage_page = 0x09;
    pp.caps[0].report_id = 0;
    pp.caps[0].start_byte = 1;
    pp.caps[0].start_bit = 0;
    pp.caps[0].bit_size = 1;
    pp.caps[0].report_count = 4;
    pp.caps[0].total_bits = 4;
    pp.caps[0].bit_field = 2;
    pp.caps[0].end_byte = 2;
    pp.caps[0].flags = 0x04 | 0x08 | 0x10; /* CAPS_BUTTON | CAPS_ABSOLUTE | CAPS_RANGE */
    pp.caps[0].usage_min = 1;
    pp.caps[0].usage_max = 4;
    pp.caps[0].data_index_min = 0;
    pp.caps[0].data_index_max = 3;

    /* Cap 1: UsagePage 0x0C (Consumer), Usages 0xE9..0xEA */
    pp.caps[1].usage_page = 0x0C;
    pp.caps[1].report_id = 0;
    pp.caps[1].start_byte = 2;
    pp.caps[1].start_bit = 0;
    pp.caps[1].bit_size = 1;
    pp.caps[1].report_count = 2;
    pp.caps[1].total_bits = 2;
    pp.caps[1].bit_field = 2;
    pp.caps[1].end_byte = 3;
    pp.caps[1].flags = 0x04 | 0x08 | 0x10;
    pp.caps[1].usage_min = 0xE9;
    pp.caps[1].usage_max = 0xEA;
    pp.caps[1].data_index_min = 4;
    pp.caps[1].data_index_max = 5;

    pp.nodes[0].usage_page = 0x01;
    pp.nodes[0].usage = 0x05;
    pp.nodes[0].collection_type = 1;

    PHIDP_PREPARSED_DATA pd = (PHIDP_PREPARSED_DATA)&pp;
    /* Button 1 (0x01) + Button 3 (0x04) on page 0x09, Consumer 0xE9 (0x01) on page 0x0C */
    char rep[3] = { 0, 0x05, 0x01 };
    USAGE u[8];
    memset(u, 0, sizeof(u));
    ULONG n = 8;
    NTSTATUS st = HidP_GetUsages(HidP_Input, 0, 0, u, &n, pd, rep, sizeof(rep));
    CHECK(st == HIDP_STATUS_SUCCESS && n == 3,
          "HidP_GetUsages(UsagePage=0) st=0x%08lx n=%lu (want 3)", (unsigned long)st, (unsigned long)n);
    if (st == HIDP_STATUS_SUCCESS && n == 3) {
        CHECK(u[0] == 1 && u[1] == 3 && u[2] == 0xE9,
              "HidP_GetUsages(UsagePage=0) got {0x%x, 0x%x, 0x%x}", u[0], u[1], u[2]);
    }
}

/* ================================================================== 6. MF VideoSampleAllocatorEx buffers > 64 */

static void test_mfbuffer_uncapped_buffers(void)
{
    g_wd_stage = "mfbuffer_uncapped";
    IMFVideoSampleAllocatorEx *vsa = NULL;
    HRESULT hr = MFCreateVideoSampleAllocatorEx(&IID_IMFVideoSampleAllocatorEx, (void **)&vsa);
    CHECK(hr == S_OK && vsa != NULL, "MFCreateVideoSampleAllocatorEx hr=0x%08lx", (unsigned long)hr);
    if (!vsa) return;

    IMFMediaType *mt = NULL;
    IMFAttributes *attrs = NULL;
    MFCreateMediaType(&mt);
    MFCreateAttributes(&attrs, 2);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)16u << 32) | 16u);
    IMFAttributes_SetUINT32(attrs, &MF_SA_BUFFERS_PER_SAMPLE, 70u);

    hr = IMFVideoSampleAllocatorEx_InitializeSampleAllocatorEx(vsa, 1, 1, attrs, mt);
    CHECK(hr == S_OK, "InitializeSampleAllocatorEx(buffers=70 > 64) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK) {
        IMFSample *s = NULL;
        hr = IMFVideoSampleAllocatorEx_AllocateSample(vsa, &s);
        CHECK(hr == S_OK && s != NULL, "AllocateSample hr=0x%08lx", (unsigned long)hr);
        if (s) {
            DWORD cnt = 0;
            IMFSample_GetBufferCount(s, &cnt);
            CHECK(cnt == 70u, "Sample has %lu buffers (want 70)", (unsigned long)cnt);
            IMFSample_Release(s);
        }
        IMFVideoSampleAllocatorEx_UninitializeSampleAllocator(vsa);
    }
    IMFAttributes_Release(attrs);
    IMFMediaType_Release(mt);
    IMFVideoSampleAllocatorEx_Release(vsa);
}

/* ================================================================== 7. DirectPlay4 >64 KiB guaranteed TCP loopback */

static const GUID k_DPSPGUID_TCPIP = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
static const GUID k_IID_IDirectPlay4A = { 0x0ab1c531, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID k_TEST_DP_APP = { 0x25251440, 0x4832, 0x4d45, { 0x88,0x01,0x25,0x25,0x14,0x40,0x00,0x01 } };

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    GUID  guidInstance;
    GUID  guidApplication;
    DWORD dwMaxPlayers;
    DWORD dwCurrentPlayers;
    char *lpszSessionNameA;
    char *lpszPasswordA;
    DWORD dwReserved1;
    DWORD dwReserved2;
    DWORD dwUser1;
    DWORD dwUser2;
    DWORD dwUser3;
    DWORD dwUser4;
} TEST_DPSESSIONDESC2A;

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    char *lpszShortNameA;
    char *lpszLongNameA;
} TEST_DPNAMEA;

#pragma pack(push, 1)
typedef struct {
    uint32_t mixed;
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
} DP_SpHdr_t;
typedef struct {
    uint32_t magic;
    uint16_t command;
    uint16_t version;
} DP_MsgHdr_t;
typedef struct {
    DP_MsgHdr_t hdr;
    TEST_DPSESSIONDESC2A dpsd;
    uint32_t nameOffset;
} DP_EnumRep_t;
typedef struct {
    DP_MsgHdr_t hdr;
    uint32_t id;
    DWORD sec_size, sec_flags;
    void *sspi_p, *capi_p;
    DWORD capi_type, enc_alg;
    uint32_t sspi_off, capi_off;
    HRESULT result;
} DP_ReqIdRep_t;
#pragma pack(pop)

static TEST_DPSESSIONDESC2A g_dp_found_sd;
static int g_dp_found = 0;

static BOOL CALLBACK dp_enum_sessions_cb(const TEST_DPSESSIONDESC2A *sd, DWORD *timeout, DWORD flags, void *ctx)
{
    (void)timeout; (void)ctx;
    if (flags & 1u /* DPESC_TIMEDOUT */) return FALSE;
    if (sd && memcmp(&sd->guidApplication, &k_TEST_DP_APP, sizeof(GUID)) == 0) {
        g_dp_found_sd = *sd;
        g_dp_found_sd.lpszSessionNameA = NULL;
        g_dp_found_sd.lpszPasswordA = NULL;
        g_dp_found = 1;
        return FALSE;
    }
    return TRUE;
}

typedef struct {
    HANDLE ready_ev;
    volatile LONG stop;
    int udp_bound;
    BYTE *payload;
    DWORD payload_sz;
} DpMockServer;

static int send_all_s(SOCKET s, const void *buf, int len)
{
    const char *p = (const char *)buf;
    int off = 0;
    while (off < len) {
        int n = send(s, p + off, len - off, 0);
        if (n <= 0) return 0;
        off += n;
    }
    return 1;
}

static int recv_framed_s(SOCKET s, BYTE *buf, int cap, int *out_len)
{
    int got = 0;
    while (got < 20) {
        int n = recv(s, (char *)buf + got, 20 - got, 0);
        if (n <= 0) return 0;
        got += n;
    }
    uint32_t mixed = 0;
    memcpy(&mixed, buf, 4);
    int total = (int)(mixed & 0xFFFFFu);
    if (total < 20 || total > cap) return 0;
    while (got < total) {
        int n = recv(s, (char *)buf + got, total - got, 0);
        if (n <= 0) return 0;
        got += n;
    }
    *out_len = total;
    return 1;
}

static DWORD WINAPI dp_mock_server_thread(void *arg)
{
    DpMockServer *srv = (DpMockServer *)arg;
    SOCKET us = socket(AF_INET, SOCK_DGRAM, 0);
    SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
    if (us == INVALID_SOCKET || ls == INVALID_SOCKET) {
        if (us != INVALID_SOCKET) closesocket(us);
        if (ls != INVALID_SOCKET) closesocket(ls);
        SetEvent(srv->ready_ev);
        return 0;
    }
    int one = 1;
    setsockopt(us, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    struct sockaddr_in ua;
    memset(&ua, 0, sizeof(ua));
    ua.sin_family = AF_INET;
    ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ua.sin_port = htons(47624);
    struct sockaddr_in la;
    memset(&la, 0, sizeof(la));
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    la.sin_port = 0;
    int la_len = (int)sizeof(la);
    if (bind(us, (struct sockaddr *)&ua, sizeof(ua)) != 0 ||
        bind(ls, (struct sockaddr *)&la, sizeof(la)) != 0 ||
        listen(ls, 4) != 0 ||
        getsockname(ls, (struct sockaddr *)&la, &la_len) != 0) {
        closesocket(us);
        closesocket(ls);
        SetEvent(srv->ready_ev);
        return 0;
    }
    srv->udp_bound = 1;
    SetEvent(srv->ready_ev);

    /* Wait for UDP enum query on 47624 */
    DWORD rto = 2000;
    setsockopt(us, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof(rto));
    BYTE ubuf[512];
    int un = recv(us, (char *)ubuf, sizeof(ubuf), 0);
    if (un >= (int)sizeof(DP_SpHdr_t)) {
        DP_SpHdr_t sp;
        memcpy(&sp, ubuf, sizeof(sp));
        /* Connect to client's TCP enum listener and send DP_EnumReply_ (cmd 3) */
        SOCKET es = socket(AF_INET, SOCK_STREAM, 0);
        if (es != INVALID_SOCKET) {
            struct sockaddr_in dst;
            memset(&dst, 0, sizeof(dst));
            dst.sin_family = AF_INET;
            dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            dst.sin_port = sp.sin_port;
            if (connect(es, (struct sockaddr *)&dst, sizeof(dst)) == 0) {
                BYTE rbuf[sizeof(DP_SpHdr_t) + sizeof(DP_EnumRep_t) + 16];
                memset(rbuf, 0, sizeof(rbuf));
                DP_SpHdr_t rsp;
                memset(&rsp, 0, sizeof(rsp));
                rsp.mixed = 0xfab00000u | (uint32_t)sizeof(rbuf);
                rsp.sin_family = AF_INET;
                rsp.sin_port = la.sin_port;
                DP_EnumRep_t er;
                memset(&er, 0, sizeof(er));
                er.hdr.magic = 0x79616c70u;
                er.hdr.command = 1;
                er.hdr.version = 14;
                er.dpsd.dwSize = sizeof(TEST_DPSESSIONDESC2A);
                er.dpsd.guidInstance = k_TEST_DP_APP;
                er.dpsd.guidApplication = k_TEST_DP_APP;
                er.dpsd.dwMaxPlayers = 4;
                er.nameOffset = (uint32_t)sizeof(DP_EnumRep_t);
                memcpy(rbuf, &rsp, sizeof(rsp));
                memcpy(rbuf + sizeof(rsp), &er, sizeof(er));
                WCHAR sname[] = L"H25";
                memcpy(rbuf + sizeof(rsp) + sizeof(er), sname, sizeof(sname));
                send_all_s(es, rbuf, (int)sizeof(rbuf));
            }
            closesocket(es);
        }
    }

    /* Accept client's join TCP socket */
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(ls, &rfds);
    struct timeval tv = { 2, 0 };
    if (select(0, &rfds, NULL, NULL, &tv) > 0) {
        SOCKET cs = accept(ls, NULL, NULL);
        if (cs != INVALID_SOCKET) {
            setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof(rto));
            BYTE fbuf[4096];
            int flen = 0;
            SOCKET peer = INVALID_SOCKET;
            /* Step 1: REQUESTPLAYERID (cmd 5) for sysplayer */
            if (recv_framed_s(cs, fbuf, sizeof(fbuf), &flen)) {
                DP_SpHdr_t sp;
                memcpy(&sp, fbuf, sizeof(sp));
                peer = socket(AF_INET, SOCK_STREAM, 0);
                if (peer != INVALID_SOCKET) {
                    struct sockaddr_in dst;
                    memset(&dst, 0, sizeof(dst));
                    dst.sin_family = AF_INET;
                    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    dst.sin_port = sp.sin_port;
                    if (connect(peer, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
                        closesocket(peer);
                        peer = INVALID_SOCKET;
                    }
                }
                if (peer != INVALID_SOCKET) {
                    struct { DP_SpHdr_t sp; DP_ReqIdRep_t rep; } r1;
                    memset(&r1, 0, sizeof(r1));
                    r1.sp.mixed = 0xfab00000u | (uint32_t)sizeof(r1);
                    r1.sp.sin_family = AF_INET;
                    r1.sp.sin_port = la.sin_port;
                    r1.rep.hdr.magic = 0x79616c70u;
                    r1.rep.hdr.command = 7;
                    r1.rep.hdr.version = 14;
                    r1.rep.id = 100;
                    r1.rep.result = S_OK;
                    send_all_s(peer, &r1, (int)sizeof(r1));

                    /* Step 2: ADDFORWARDREQUEST (cmd 19) -> reply cmd 41 (SUPERENUMPLAYERSREPLY) */
                    if (recv_framed_s(cs, fbuf, sizeof(fbuf), &flen)) {
                        struct { DP_SpHdr_t sp; DP_MsgHdr_t mh; uint32_t pad[8]; } r2;
                        memset(&r2, 0, sizeof(r2));
                        r2.sp.mixed = 0xfab00000u | (uint32_t)sizeof(r2);
                        r2.sp.sin_family = AF_INET;
                        r2.sp.sin_port = la.sin_port;
                        r2.mh.magic = 0x79616c70u;
                        r2.mh.command = 41;
                        r2.mh.version = 14;
                        send_all_s(peer, &r2, (int)sizeof(r2));

                        /* Step 3: client CreatePlayer REQUESTPLAYERID (cmd 5) -> reply id=200 */
                        if (recv_framed_s(cs, fbuf, sizeof(fbuf), &flen)) {
                            r1.rep.id = 200;
                            send_all_s(peer, &r1, (int)sizeof(r1));
                            /* Read CREATEPLAYER (cmd 8), then push 80 KiB framed TCP message to dp4_recv_worker! */
                            if (recv_framed_s(cs, fbuf, sizeof(fbuf), &flen)) {
                                DWORD total = (DWORD)sizeof(DP_SpHdr_t) + 8u + srv->payload_sz;
                                BYTE *big = (BYTE *)malloc(total);
                                if (big) {
                                    DP_SpHdr_t bsp;
                                    memset(&bsp, 0, sizeof(bsp));
                                    bsp.mixed = 0xfab00000u | total;
                                    bsp.sin_family = AF_INET;
                                    bsp.sin_port = la.sin_port;
                                    uint32_t from_id = 42u, to_id = 200u;
                                    memcpy(big, &bsp, sizeof(bsp));
                                    memcpy(big + sizeof(bsp), &from_id, 4);
                                    memcpy(big + sizeof(bsp) + 4, &to_id, 4);
                                    memcpy(big + sizeof(bsp) + 8, srv->payload, srv->payload_sz);
                                    send_all_s(peer, big, (int)total);
                                    free(big);
                                }
                                /* Keep peer open until client finishes Receive() */
                                for (int w = 0; w < 200 && !InterlockedCompareExchange(&srv->stop, 0, 0); w++) Sleep(10);
                            }
                        }
                    }
                    closesocket(peer);
                }
            }
            closesocket(cs);
        }
    }
    closesocket(us);
    closesocket(ls);
    return 0;
}

static void test_dplay_large_tcp_frame(void)
{
    g_wd_stage = "dplay_large_tcp";
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return;
    HMODULE hm = LoadLibraryA("dplayx.dll");
    CHECK(hm != NULL, "LoadLibrary(dplayx.dll)");
    if (!hm) { WSACleanup(); return; }

    typedef HRESULT (WINAPI *PFN_DPC)(const GUID *, void **, void *);
    PFN_DPC pCreate = (PFN_DPC)GetProcAddress(hm, "DirectPlayCreate");
    if (!pCreate) { FreeLibrary(hm); WSACleanup(); return; }

    const DWORD PAYLOAD_SZ = 81920u; /* 80 KiB > old 65536 cap */
    BYTE *tx = (BYTE *)malloc(PAYLOAD_SZ);
    BYTE *rx = (BYTE *)malloc(PAYLOAD_SZ + 64u);
    CHECK(tx && rx, "alloc 80KiB DP4 payload");
    if (!tx || !rx) { free(tx); free(rx); FreeLibrary(hm); WSACleanup(); return; }
    for (DWORD i = 0; i < PAYLOAD_SZ; i++) tx[i] = (BYTE)((i * 37u + 13u) & 0xFFu);

    DpMockServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    srv.payload = tx;
    srv.payload_sz = PAYLOAD_SZ;
    HANDLE sth = CreateThread(NULL, 0, dp_mock_server_thread, &srv, 0, NULL);
    WaitForSingleObject(srv.ready_ev, 2000);

    void *c1 = NULL, *cli = NULL;
    typedef HRESULT (WINAPI *PFN_QI)(void *, const GUID *, void **);
    typedef ULONG   (WINAPI *PFN_Rel)(void *);
    typedef HRESULT (WINAPI *PFN_Close)(void *);
    typedef HRESULT (WINAPI *PFN_CreatePlayer)(void *, DWORD *, void *, HANDLE, void *, DWORD, DWORD);
    typedef HRESULT (WINAPI *PFN_EnumSessions)(void *, void *, DWORD, void *, void *, DWORD);
    typedef HRESULT (WINAPI *PFN_Open)(void *, void *, DWORD);
    typedef HRESULT (WINAPI *PFN_Receive)(void *, DWORD *, DWORD *, DWORD, void *, DWORD *);

    if (pCreate(&k_DPSPGUID_TCPIP, &c1, NULL) == S_OK && c1) {
        ((PFN_QI)(*(void ***)c1)[0])(c1, &k_IID_IDirectPlay4A, &cli);
        ((PFN_Rel)(*(void ***)c1)[2])(c1);
    }
    CHECK(cli != NULL, "create client IDirectPlay4A");

    if (cli && srv.udp_bound) {
        void **vc = *(void ***)cli;
        TEST_DPSESSIONDESC2A q;
        memset(&q, 0, sizeof(q));
        q.dwSize = sizeof(q);
        q.guidApplication = k_TEST_DP_APP;
        g_dp_found = 0;
        HRESULT hr = ((PFN_EnumSessions)vc[13])(cli, &q, 500, (void *)dp_enum_sessions_cb, NULL, 0);
        CHECK(hr == S_OK && g_dp_found == 1, "DP4 client EnumSessions hr=0x%08lx found=%d", (unsigned long)hr, g_dp_found);

        if (g_dp_found) {
            hr = ((PFN_Open)vc[24])(cli, &g_dp_found_sd, 1u /* DPOPEN_JOIN */);
            CHECK(hr == S_OK, "DP4 client Open(JOIN) hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) {
                DWORD cli_pid = 0;
                TEST_DPNAMEA cn = { sizeof(cn), 0, (char *)"Cli", (char *)"Cli" };
                hr = ((PFN_CreatePlayer)vc[6])(cli, &cli_pid, &cn, NULL, NULL, 0, 0);
                CHECK(hr == S_OK && cli_pid == 200u, "DP4 client CreatePlayer hr=0x%08lx id=%lu", (unsigned long)hr, (unsigned long)cli_pid);

                if (hr == S_OK) {
                    int got_payload = 0;
                    for (int tries = 0; tries < 100 && !got_payload; tries++) {
                        DWORD from = 0, to = 0, sz = PAYLOAD_SZ + 64u;
                        HRESULT rhr = ((PFN_Receive)vc[25])(cli, &from, &to, 1u /* DPRECEIVE_ALL */, rx, &sz);
                        if (rhr == S_OK && from == 42u && to == 200u && sz == PAYLOAD_SZ && memcmp(rx, tx, PAYLOAD_SZ) == 0) {
                            got_payload = 1;
                        } else if (rhr != S_OK) {
                            Sleep(10);
                        }
                    }
                    CHECK(got_payload == 1, "DP4 dp4_recv_framed received intact 80 KiB TCP frame (>64 KiB cap)");
                }
            }
        }
        ((PFN_Close)vc[4])(cli);
        ((PFN_Rel)vc[2])(cli);
    } else if (cli) {
        ((PFN_Rel)(*(void ***)cli)[2])(cli);
    }

    InterlockedExchange(&srv.stop, 1);
    if (sth) { WaitForSingleObject(sth, 2000); CloseHandle(sth); }
    CloseHandle(srv.ready_ev);
    free(tx);
    free(rx);
    FreeLibrary(hm);
    WSACleanup();
}

/* ================================================================== 8. audio IMMDeviceEnumerator notify_main */

static HRESULT WINAPI dummy_nc_qi(IMMNotificationClient *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMMNotificationClient)) {
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_nc_addref(IMMNotificationClient *self) { (void)self; return 2; }
static ULONG WINAPI dummy_nc_rel(IMMNotificationClient *self) { (void)self; return 1; }
static HRESULT WINAPI dummy_nc_state(IMMNotificationClient *s, LPCWSTR id, DWORD st) { (void)s; (void)id; (void)st; return S_OK; }
static HRESULT WINAPI dummy_nc_added(IMMNotificationClient *s, LPCWSTR id) { (void)s; (void)id; return S_OK; }
static HRESULT WINAPI dummy_nc_removed(IMMNotificationClient *s, LPCWSTR id) { (void)s; (void)id; return S_OK; }
static HRESULT WINAPI dummy_nc_def(IMMNotificationClient *s, EDataFlow f, ERole r, LPCWSTR id) { (void)s; (void)f; (void)r; (void)id; return S_OK; }
static HRESULT WINAPI dummy_nc_prop(IMMNotificationClient *s, LPCWSTR id, const PROPERTYKEY k) { (void)s; (void)id; (void)k; return S_OK; }

static IMMNotificationClientVtbl g_dummy_nc_vtbl = {
    dummy_nc_qi, dummy_nc_addref, dummy_nc_rel,
    dummy_nc_state, dummy_nc_added, dummy_nc_removed, dummy_nc_def, dummy_nc_prop
};

static void test_audio_notify_main(void)
{
    g_wd_stage = "audio_notify";
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator) hr=0x%08lx", (unsigned long)hr);
    if (!en) return;
    IMMNotificationClient nc = { &g_dummy_nc_vtbl };
    hr = IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, &nc);
    CHECK(hr == S_OK, "RegisterEndpointNotificationCallback hr=0x%08lx", (unsigned long)hr);
    Sleep(15);
    hr = IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &nc);
    CHECK(hr == S_OK, "UnregisterEndpointNotificationCallback hr=0x%08lx", (unsigned long)hr);
    IMMDeviceEnumerator_Release(en);
}

/* ================================================================== 9. avicap32 resolution change + SEH unwind */

typedef struct {
    BYTE     *lpData;
    DWORD     dwBufferLength;
    DWORD     dwBytesUsed;
    DWORD     dwTimeCaptured;
    DWORD_PTR dwUser;
    DWORD     dwFlags;
    DWORD_PTR dwReserved[4];
} CAP_VIDEOHDR_T;

static DWORD g_cap_len = 0;
static volatile LONG g_cap_throw = 0;

static LRESULT CALLBACK cap_cb(HWND hwnd, CAP_VIDEOHDR_T *vh)
{
    (void)hwnd;
    if (vh) g_cap_len = vh->dwBufferLength;
    if (InterlockedExchange(&g_cap_throw, 0)) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return TRUE;
}

static void test_avicap32_res_and_seh(void)
{
    g_wd_stage = "avicap32";
    HMODULE hm = LoadLibraryA("avicap32.dll");
    CHECK(hm != NULL, "LoadLibrary(avicap32.dll)");
    if (!hm) return;
    typedef HWND (WINAPI *capCreateW_t)(LPCWSTR, DWORD, int, int, int, int, HWND, int);
    capCreateW_t pCreate = (capCreateW_t)GetProcAddress(hm, "capCreateCaptureWindowW");
    if (!pCreate) { FreeLibrary(hm); return; }

    HWND hw = pCreate(L"CapH25", WS_POPUP, 0, 0, 64, 64, NULL, 0);
    CHECK(hw != NULL, "capCreateCaptureWindowW");
    if (hw) {
        const UINT WM_CAP_SET_CALLBACK_FRAME = WM_USER + 5;
        const UINT WM_CAP_DRIVER_CONNECT     = WM_USER + 10;
        const UINT WM_CAP_DRIVER_DISCONNECT  = WM_USER + 11;
        const UINT WM_CAP_SET_VIDEOFORMAT    = WM_USER + 45;
        const UINT WM_CAP_GRAB_FRAME         = WM_USER + 60;

        if (SendMessageW(hw, WM_CAP_DRIVER_CONNECT, 0, 0) == TRUE) {
            SendMessageW(hw, WM_CAP_SET_CALLBACK_FRAME, 0, (LPARAM)cap_cb);

            /* Odd width (17x10) RGB24 DIB: 4-byte-aligned stride = ((17*3+3)&~3) = 52 -> 520 bytes */
            BITMAPINFOHEADER bih;
            memset(&bih, 0, sizeof(bih));
            bih.biSize = sizeof(bih);
            bih.biWidth = 17;
            bih.biHeight = 10;
            bih.biPlanes = 1;
            bih.biBitCount = 24;
            bih.biCompression = BI_RGB;
            bih.biSizeImage = 0;
            CHECK(SendMessageW(hw, WM_CAP_SET_VIDEOFORMAT, sizeof(bih), (LPARAM)&bih) == TRUE, "set 17x10 RGB24");
            g_cap_len = 0;
            CHECK(SendMessageW(hw, WM_CAP_GRAB_FRAME, 0, 0) == TRUE && g_cap_len == 520u,
                  "17x10 RGB24 DIB size=%lu (want 520)", (unsigned long)g_cap_len);

            /* Change resolution to 33x12 RGB24: stride = ((33*3+3)&~3) = 100 -> 1200 bytes */
            bih.biWidth = 33;
            bih.biHeight = 12;
            CHECK(SendMessageW(hw, WM_CAP_SET_VIDEOFORMAT, sizeof(bih), (LPARAM)&bih) == TRUE, "set 33x12 RGB24");
            g_cap_len = 0;
            CHECK(SendMessageW(hw, WM_CAP_GRAB_FRAME, 0, 0) == TRUE && g_cap_len == 1200u,
                  "33x12 RGB24 DIB size=%lu (want 1200)", (unsigned long)g_cap_len);

            /* SEH unwind out of frame callback must not leak/deadlock */
            InterlockedExchange(&g_cap_throw, 1);
            int unwound = CATCH_SEH(SendMessageW(hw, WM_CAP_GRAB_FRAME, 0, 0));
            CHECK(unwound == 1, "avicap32 frame_cb SEH unwound cleanly");
            g_cap_len = 0;
            CHECK(SendMessageW(hw, WM_CAP_GRAB_FRAME, 0, 0) == TRUE && g_cap_len == 1200u,
                  "avicap32 grab works after SEH unwind");

            SendMessageW(hw, WM_CAP_DRIVER_DISCONNECT, 0, 0);
        }
        DestroyWindow(hw);
    }
    FreeLibrary(hm);
}

int main(void)
{
    g_wd_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, watchdog_thread, (void *)(uintptr_t)20000, 0, NULL);
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);

    test_playsound_terminate_uaf();
    test_waveout_over_64_and_seh();
    test_midi_and_acm();
    test_mftransform_stride_and_wmv_5k();
    test_hid_get_usages_wildcard_page();
    test_mfbuffer_uncapped_buffers();
    test_dplay_large_tcp_frame();
    test_audio_notify_main();
    test_avicap32_res_and_seh();

    MFShutdown();
    CoUninitialize();

    if (veh) RemoveVectoredExceptionHandler(veh);
    InterlockedExchange(&g_wd_done, 1);
    SetEvent(g_wd_ev);
    if (wd) { WaitForSingleObject(wd, 1000); CloseHandle(wd); }
    CloseHandle(g_wd_ev);

    printf("test_h25_media_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H25_MEDIA_1440 OK\n");
    fflush(stdout);
    return g_fail ? 1 : 0;
}
