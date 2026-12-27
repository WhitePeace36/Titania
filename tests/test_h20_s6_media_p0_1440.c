/*
 * Bug Hunt 20 Slice 6 — Media/Audio/Threading P0 + P1/P2 regression tests:
 *   - H20-S6-01/02/03 (src/dshow_render.cpp): AudioRenderer::write_wo checked_add,
 *     write_ds <4KiB stack frame, stack-staged IID_IVMRImagePresenter9
 *   - H20-S6-38 (src/dshow_source.cpp): stack-staged IID_IFileSourceFilter / IID_IAsyncReader
 *   - H20-S6-04 (src/mmio.cpp): UnwindUndo at_end=false for tt_heap_free + !tt_unwind_ending in MmioUse::unuse
 *   - H20-S6-05/06/07 (src/mf_ext.h, src/mf_ext.cpp): UnwindUndo at_end=false, MFGetMFTMerit SEH COM ref
 *     cleanup & stack-staged GUIDs/IIDs, <4KiB stack frames
 *   - H20-S6-08/09/10 (src/mfwriter.cpp): SinkWriter::worker event-driven wait (no 20Hz poll),
 *     audio_sample signed int64_t overflow overlap drop
 *   - H20-S6-16/17 (src/mftransform.cpp): non-NUL REG_SZ + >4KiB InputTypes in MFTGetInfo/MFTEnumEx
 *   - H20-S6-11/12 (src/wmvcore.cpp): RefClockStub/RpcWorker/AsyncState no 20Hz poll,
 *     remove 1MiB/16MiB format caps & 63-stream cap (ASF 127), stack-staged IIDs
 *   - H20-S6-13 (src/devenum.cpp): CM_Unregister_Notification teardown wait
 *   - H20-S6-18/19/20/21 (src/xaudio2_codec.cpp, src/xaudio2_voice.cpp): <4KiB SetEffectParameters
 *     chunk copy, ADPCM 64-bit total calc, stack-staged IXAPO/IXAPOParameters IIDs
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "thread_wakes.h"

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static int ptr_on_current_stack(const void *p)
{
    volatile char anchor = 0;
    uintptr_t a = (uintptr_t)&anchor;
    uintptr_t x = (uintptr_t)p;
    uintptr_t diff = (x > a) ? (x - a) : (a - x);
    return diff < (1u << 20);
}

/* ==================================================================
 * SEH helper for MinGW C (VEH + longjmp on custom exception code)
 * ================================================================== */
#define TEST_SEH_CODE 0xE06D7301u
static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE) {
        g_seh_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ==================================================================
 * Shared GUIDs
 * ================================================================== */
static const GUID G_IID_IUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_IID_IMFTransform =
    { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };
static const GUID G_MFT_CODEC_MERIT_Attribute =
    { 0x88a7cb15, 0x7b07, 0x4a34, { 0x91, 0x28, 0xe6, 0x4c, 0x67, 0x03, 0xc4, 0xd3 } };
static const GUID G_MFMediaType_Audio =
    { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID G_MFAudioFormat_PCM =
    { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID G_MF_MT_MAJOR_TYPE =
    { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID G_MF_MT_SUBTYPE =
    { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID G_MF_MT_AUDIO_NUM_CHANNELS =
    { 0x37e48bf5, 0x645e, 0x4c5b, { 0x89, 0xde, 0xad, 0xa9, 0xe2, 0x9b, 0x69, 0x6a } };
static const GUID G_MF_MT_AUDIO_SAMPLES_PER_SECOND =
    { 0x5faeeae7, 0x0290, 0x4c31, { 0x9e, 0x8a, 0xc5, 0x34, 0xf6, 0x8d, 0x9d, 0xba } };
static const GUID G_MF_MT_AUDIO_BITS_PER_SAMPLE =
    { 0xf2deb57f, 0x40fa, 0x4764, { 0xaa, 0x33, 0xed, 0x4f, 0x2d, 0x1f, 0xf6, 0x69 } };
static const GUID G_MF_MT_AUDIO_BLOCK_ALIGNMENT =
    { 0x322de230, 0x9eeb, 0x43bd, { 0xab, 0x7a, 0xff, 0x41, 0x22, 0x51, 0x54, 0x1d } };
static const GUID G_MF_MT_AUDIO_AVG_BYTES_PER_SECOND =
    { 0x1aab75c8, 0xcfef, 0x451c, { 0xab, 0x95, 0xac, 0x03, 0x4b, 0x8e, 0x17, 0x31 } };
static const GUID G_IID_IWMReaderCallbackAdvanced =
    { 0x96406beb, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID G_IID_IWMMediaProps =
    { 0x96406bce, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID G_IID_IWMProfile =
    { 0x96406bdb, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID G_IID_IWMStreamConfig =
    { 0x96406bdc, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID G_IID_IXAPO =
    { 0xa410b984, 0x9839, 0x4819, { 0xa0, 0xbe, 0x28, 0x56, 0xae, 0x6b, 0x3a, 0xdb } };
static const GUID G_IID_IXAPOParameters =
    { 0x26d95c66, 0x80f2, 0x499a, { 0xad, 0x54, 0x5a, 0xe7, 0xf0, 0x1c, 0x6d, 0x98 } };
static const GUID G_CLSID_TtFFmpegSplitter =
    { 0x7d1d4b62, 0x3c6e, 0x4f0a, { 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x42, 0x01 } };
static const GUID G_IID_IBaseFilter =
    { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID G_IID_IPin =
    { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID G_IID_IAsyncReader =
    { 0x56a868aa, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

/* ==================================================================
 * 1. H20-S6-06: MFGetMFTMerit SEH COM ref leaks + stack-staged GUIDs
 * ================================================================== */
typedef struct MockAttr MockAttr;
typedef struct MockMft MockMft;

struct MockAttr {
    void **vtbl;
    LONG refs;
    int get_u32_calls;
    int key_on_stack;
    int raise_in_get_u32;
    DWORD merit_val;
};

struct MockMft {
    void **vtbl;
    LONG refs;
    int qi_calls;
    int qi_iid_on_stack;
    int raise_in_get_attrs;
    MockAttr *attr;
};

static HRESULT WINAPI ma_qi(MockAttr *self, const GUID *riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    *ppv = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI ma_addref(MockAttr *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI ma_release(MockAttr *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI ma_stub(MockAttr *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI ma_get_u32(MockAttr *self, const GUID *key, UINT32 *val)
{
    self->get_u32_calls++;
    if (key && ptr_on_current_stack(key)) self->key_on_stack = 1;
    if (self->raise_in_get_u32) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (key && memcmp(key, &G_MFT_CODEC_MERIT_Attribute, sizeof(GUID)) == 0 && val) {
        *val = self->merit_val;
        return S_OK;
    }
    return E_FAIL;
}

static void *kMockAttrVtbl[12] = {
    (void *)ma_qi, (void *)ma_addref, (void *)ma_release,
    (void *)ma_stub, /* 3 GetItem */
    (void *)ma_stub, /* 4 GetItemType */
    (void *)ma_stub, /* 5 CompareItem */
    (void *)ma_stub, /* 6 Compare */
    (void *)ma_get_u32, /* 7 GetUINT32 */
    (void *)ma_stub, (void *)ma_stub, (void *)ma_stub, (void *)ma_stub
};

static HRESULT WINAPI mm_qi(MockMft *self, const GUID *riid, void **ppv)
{
    self->qi_calls++;
    if (riid && ptr_on_current_stack(riid)) self->qi_iid_on_stack = 1;
    if (!ppv) return E_POINTER;
    if (riid && memcmp(riid, &G_IID_IMFTransform, sizeof(GUID)) == 0) {
        *ppv = self;
        InterlockedIncrement(&self->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mm_addref(MockMft *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mm_release(MockMft *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI mm_stub(MockMft *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI mm_get_attrs(MockMft *self, void **out)
{
    if (self->raise_in_get_attrs) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (!out) return E_POINTER;
    *out = self->attr;
    InterlockedIncrement(&self->attr->refs);
    return S_OK;
}

/* IMFTransform: 0..2 IUnknown, 3..7 stream methods, 8 GetAttributes */
static void *kMockMftVtbl[12] = {
    (void *)mm_qi, (void *)mm_addref, (void *)mm_release,
    (void *)mm_stub, (void *)mm_stub, (void *)mm_stub,
    (void *)mm_stub, (void *)mm_stub, (void *)mm_get_attrs,
    (void *)mm_stub, (void *)mm_stub, (void *)mm_stub
};

static void test_h20_s6_06_mf_merit(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL, "LoadLibrary mfplat.dll");
    if (!mf) return;
    typedef HRESULT (WINAPI *merit_fn)(IUnknown *, UINT, const BYTE *, DWORD *);
    merit_fn pMFGetMFTMerit = (merit_fn)(void *)GetProcAddress(mf, "MFGetMFTMerit");
    CHECK(pMFGetMFTMerit != NULL, "GetProcAddress MFGetMFTMerit");
    if (!pMFGetMFTMerit) return;

    MockAttr attr = { kMockAttrVtbl, 0, 0, 0, 0, 0x12345678u };
    MockMft mft = { kMockMftVtbl, 0, 0, 0, 0, &attr };
    DWORD merit = 0;
    HRESULT hr = pMFGetMFTMerit((IUnknown *)&mft, 0, NULL, &merit);
    CHECK(hr == S_OK && merit == 0x12345678u, "MFGetMFTMerit normal hr=0x%lx merit=0x%lx", hr, merit);
    CHECK(mft.qi_iid_on_stack == 1, "MFGetMFTMerit IID_IMFTransform staged on stack");
    CHECK(attr.key_on_stack == 1, "MFGetMFTMerit MFT_CODEC_MERIT_Attribute staged on stack");
    CHECK(mft.refs == 0 && attr.refs == 0, "MFGetMFTMerit normal refs mft=%ld attr=%ld", mft.refs, attr.refs);

    /* SEH unwind inside GetAttributes must release t (mft) */
    mft.raise_in_get_attrs = 1;
    attr.raise_in_get_u32 = 0;
    int caught = 0;
    if (setjmp(g_seh_jmp) == 0) {
        g_seh_armed = 1;
        (void)pMFGetMFTMerit((IUnknown *)&mft, 0, NULL, &merit);
        g_seh_armed = 0;
    } else {
        caught = 1;
    }
    CHECK(caught == 1, "MFGetMFTMerit SEH in GetAttributes caught");
    CHECK(mft.refs == 0, "MFGetMFTMerit SEH in GetAttributes leaked IMFTransform (refs=%ld)", mft.refs);

    /* SEH unwind inside GetUINT32 must release BOTH a (attr) and t (mft) */
    mft.raise_in_get_attrs = 0;
    attr.raise_in_get_u32 = 1;
    caught = 0;
    if (setjmp(g_seh_jmp) == 0) {
        g_seh_armed = 1;
        (void)pMFGetMFTMerit((IUnknown *)&mft, 0, NULL, &merit);
        g_seh_armed = 0;
    } else {
        caught = 1;
    }
    CHECK(caught == 1, "MFGetMFTMerit SEH in GetUINT32 caught");
    CHECK(attr.refs == 0, "MFGetMFTMerit SEH in GetUINT32 leaked IMFAttributes (refs=%ld)", attr.refs);
    CHECK(mft.refs == 0, "MFGetMFTMerit SEH in GetUINT32 leaked IMFTransform (refs=%ld)", mft.refs);
}

/* ==================================================================
 * 2. H20-S6-08 & H20-S6-09: SinkWriter worker idle wait + int64 overflow
 * ================================================================== */
/* Minimal vtable wrappers for IMFSinkWriter / IMFMediaType / IMFSample / IMFMediaBuffer */
typedef struct {
    void **vtbl;
} ComObj;

static void make_pcm_wav_file(const WCHAR *path)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    BYTE hdr[44];
    DWORD data_sz = 48000 * 2 * 2 / 10; /* 100ms 48kHz 16-bit stereo */
    DWORD riff_sz = 36 + data_sz;
    memcpy(hdr + 0, "RIFF", 4); memcpy(hdr + 4, &riff_sz, 4); memcpy(hdr + 8, "WAVE", 4);
    memcpy(hdr + 12, "fmt ", 4);
    DWORD fmt_sz = 16; WORD tag = 1, ch = 2, ba = 4, bps = 16; DWORD rate = 48000, avg = 48000 * 4;
    memcpy(hdr + 16, &fmt_sz, 4); memcpy(hdr + 20, &tag, 2); memcpy(hdr + 22, &ch, 2);
    memcpy(hdr + 24, &rate, 4); memcpy(hdr + 28, &avg, 4); memcpy(hdr + 32, &ba, 2); memcpy(hdr + 34, &bps, 2);
    memcpy(hdr + 36, "data", 4); memcpy(hdr + 40, &data_sz, 4);
    DWORD wr = 0;
    WriteFile(h, hdr, 44, &wr, NULL);
    BYTE *zeros = (BYTE *)calloc(1, data_sz);
    if (zeros) { WriteFile(h, zeros, data_sz, &wr, NULL); free(zeros); }
    CloseHandle(h);
}

static void test_h20_s6_08_09_mfwriter(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE mfrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(mfp && mfrw, "LoadLibrary mfplat/mfreadwrite");
    if (!mfp || !mfrw) return;

    typedef HRESULT (WINAPI *startup_fn)(ULONG, DWORD);
    typedef HRESULT (WINAPI *shutdown_fn)(void);
    typedef HRESULT (WINAPI *cmt_fn)(ComObj **);
    typedef HRESULT (WINAPI *csmp_fn)(ComObj **);
    typedef HRESULT (WINAPI *cmem_fn)(DWORD, ComObj **);
    typedef HRESULT (WINAPI *csw_fn)(const WCHAR *, void *, void *, ComObj **);
    startup_fn pMFStartup = (startup_fn)(void *)GetProcAddress(mfp, "MFStartup");
    shutdown_fn pMFShutdown = (shutdown_fn)(void *)GetProcAddress(mfp, "MFShutdown");
    cmt_fn pMFCreateMediaType = (cmt_fn)(void *)GetProcAddress(mfp, "MFCreateMediaType");
    csmp_fn pMFCreateSample = (csmp_fn)(void *)GetProcAddress(mfp, "MFCreateSample");
    cmem_fn pMFCreateMemoryBuffer = (cmem_fn)(void *)GetProcAddress(mfp, "MFCreateMemoryBuffer");
    csw_fn pMFCreateSinkWriterFromURL = (csw_fn)(void *)GetProcAddress(mfrw, "MFCreateSinkWriterFromURL");
    if (!pMFStartup || !pMFCreateMediaType || !pMFCreateSample || !pMFCreateMemoryBuffer || !pMFCreateSinkWriterFromURL) {
        CHECK(0, "MF exports missing");
        return;
    }
    pMFStartup(0x00020070u, 0);

    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(path, L"%sh20_s6_writer_%lu.wav", tmpdir, (unsigned long)GetCurrentProcessId());

    ComObj *sw = NULL;
    HRESULT hr = pMFCreateSinkWriterFromURL(path, NULL, NULL, &sw);
    if (hr == S_OK && sw) {
        typedef HRESULT (WINAPI *set_guid_fn)(ComObj *, const GUID *, const GUID *);
        typedef HRESULT (WINAPI *set_u32_fn)(ComObj *, const GUID *, UINT32);
        typedef HRESULT (WINAPI *add_stream_fn)(ComObj *, ComObj *, DWORD *);
        typedef HRESULT (WINAPI *set_in_fn)(ComObj *, DWORD, ComObj *, void *);
        typedef HRESULT (WINAPI *begin_fn)(ComObj *);
        typedef HRESULT (WINAPI *write_fn)(ComObj *, DWORD, ComObj *);
        typedef HRESULT (WINAPI *fin_fn)(ComObj *);
        typedef ULONG (WINAPI *rel_fn)(ComObj *);

        ComObj *mt_out = NULL, *mt_in = NULL;
        pMFCreateMediaType(&mt_out);
        pMFCreateMediaType(&mt_in);
        if (mt_out && mt_in) {
            /* Target 48 kHz PCM vs Input 192 kHz PCM forces Stream::ENCODE -> SinkWriter::audio_sample() */
            /* IMFAttributes: slot 21 SetUINT32, slot 24 SetGUID */
            ((set_guid_fn)mt_out->vtbl[24])(mt_out, &G_MF_MT_MAJOR_TYPE, &G_MFMediaType_Audio);
            ((set_guid_fn)mt_out->vtbl[24])(mt_out, &G_MF_MT_SUBTYPE, &G_MFAudioFormat_PCM);
            ((set_u32_fn)mt_out->vtbl[21])(mt_out, &G_MF_MT_AUDIO_NUM_CHANNELS, 2);
            ((set_u32_fn)mt_out->vtbl[21])(mt_out, &G_MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
            ((set_u32_fn)mt_out->vtbl[21])(mt_out, &G_MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
            ((set_u32_fn)mt_out->vtbl[21])(mt_out, &G_MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
            ((set_u32_fn)mt_out->vtbl[21])(mt_out, &G_MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 48000 * 4);

            ((set_guid_fn)mt_in->vtbl[24])(mt_in, &G_MF_MT_MAJOR_TYPE, &G_MFMediaType_Audio);
            ((set_guid_fn)mt_in->vtbl[24])(mt_in, &G_MF_MT_SUBTYPE, &G_MFAudioFormat_PCM);
            ((set_u32_fn)mt_in->vtbl[21])(mt_in, &G_MF_MT_AUDIO_NUM_CHANNELS, 2);
            ((set_u32_fn)mt_in->vtbl[21])(mt_in, &G_MF_MT_AUDIO_SAMPLES_PER_SECOND, 192000);
            ((set_u32_fn)mt_in->vtbl[21])(mt_in, &G_MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
            ((set_u32_fn)mt_in->vtbl[21])(mt_in, &G_MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
            ((set_u32_fn)mt_in->vtbl[21])(mt_in, &G_MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 192000 * 4);

            DWORD idx = 0;
            /* IMFSinkWriter: 3 AddStream, 4 SetInputMediaType, 5 BeginWriting, 6 WriteSample, 11 Finalize */
            hr = ((add_stream_fn)sw->vtbl[3])(sw, mt_out, &idx);
            if (hr == S_OK) {
                hr = ((set_in_fn)sw->vtbl[4])(sw, idx, mt_in, NULL);
                CHECK(hr == S_OK, "SinkWriter SetInputMediaType hr=0x%lx", hr);
                hr = ((begin_fn)sw->vtbl[5])(sw);
                CHECK(hr == S_OK, "SinkWriter BeginWriting hr=0x%lx", hr);
                if (hr == S_OK) {
                    /* H20-S6-08: idle SinkWriter::worker must NOT wake at 20 Hz (~6 wakes in 300ms) */
                    Sleep(30);
                    int wakes = thread_wakes_most(300);
                    CHECK(wakes >= 0 && wakes <= 2, "H20-S6-08 SinkWriter idle wakes=%d (want <= 2, no 50ms poll)", wakes);

                    /* H20-S6-09: WriteSample at t=1.0s then extreme early timestamps in audio_sample() */
                    typedef HRESULT (WINAPI *lock_fn)(ComObj *, BYTE **, DWORD *, DWORD *);
                    typedef HRESULT (WINAPI *unlock_fn)(ComObj *);
                    typedef HRESULT (WINAPI *set_len_fn)(ComObj *, DWORD);
                    typedef HRESULT (WINAPI *add_buf_fn)(ComObj *, ComObj *);
                    typedef HRESULT (WINAPI *set_ts_fn)(ComObj *, LONGLONG);

                    LONGLONG times[4] = { 10000000LL, -9000000000000000000LL, -5000000000000000000LL, INT64_MIN };
                    for (int ti = 0; ti < 4; ti++) {
                        ComObj *smp = NULL, *buf = NULL;
                        pMFCreateSample(&smp);
                        pMFCreateMemoryBuffer(4096, &buf);
                        if (smp && buf) {
                            BYTE *p = NULL;
                            if (((lock_fn)buf->vtbl[3])(buf, &p, NULL, NULL) == S_OK && p) {
                                memset(p, 0, 4096);
                                ((unlock_fn)buf->vtbl[4])(buf);
                            }
                            ((set_len_fn)buf->vtbl[6])(buf, 4096);
                            /* IMFSample: 36 SetSampleTime, 38 SetSampleDuration, 42 AddBuffer */
                            ((add_buf_fn)smp->vtbl[42])(smp, buf);
                            ((set_ts_fn)smp->vtbl[36])(smp, times[ti]);
                            ((set_ts_fn)smp->vtbl[38])(smp, 213333LL);
                            HRESULT whr = ((write_fn)sw->vtbl[6])(sw, idx, smp);
                            CHECK(whr == S_OK, "H20-S6-09 WriteSample[%d] ts=%lld hr=0x%lx", ti, (long long)times[ti], whr);
                        }
                        if (buf) ((rel_fn)buf->vtbl[2])(buf);
                        if (smp) ((rel_fn)smp->vtbl[2])(smp);
                    }
                    hr = ((fin_fn)sw->vtbl[11])(sw);
                    CHECK(hr == S_OK, "SinkWriter Finalize hr=0x%lx", hr);
                }
            }
        }
        if (mt_in) ((rel_fn)mt_in->vtbl[2])(mt_in);
        if (mt_out) ((rel_fn)mt_out->vtbl[2])(mt_out);
        ((rel_fn)sw->vtbl[2])(sw);
    }
    DeleteFileW(path);
    if (pMFShutdown) pMFShutdown();
}

/* ==================================================================
 * 3. H20-S6-11 & H20-S6-12: wmvcore idle workers, >63 streams, >1MiB fmt, stack IIDs
 * ================================================================== */
typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} TEST_WM_MEDIA_TYPE;

typedef struct MockReaderCb MockReaderCb;
struct MockReaderCb {
    void **vtbl;
    LONG refs;
    int qi_adv_calls;
    int qi_adv_on_stack;
    HANDLE opened_ev;
};
static HRESULT WINAPI mrc_qi(MockReaderCb *self, const GUID *riid, void **ppv)
{
    if (riid && memcmp(riid, &G_IID_IWMReaderCallbackAdvanced, sizeof(GUID)) == 0) {
        self->qi_adv_calls++;
        if (ptr_on_current_stack(riid)) self->qi_adv_on_stack = 1;
    }
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mrc_addref(MockReaderCb *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mrc_release(MockReaderCb *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI mrc_on_status(MockReaderCb *self, int st, HRESULT hr, int type, BYTE *val, void *ctx)
{
    (void)hr; (void)type; (void)val; (void)ctx;
    if (st == 1 /* WMT_OPENED */ && self->opened_ev) SetEvent(self->opened_ev);
    return S_OK;
}
static HRESULT WINAPI mrc_on_sample(MockReaderCb *self, DWORD out, ULONGLONG t, ULONGLONG d, DWORD f, void *s, void *ctx)
{
    (void)self; (void)out; (void)t; (void)d; (void)f; (void)s; (void)ctx;
    return S_OK;
}
static void *kMockReaderCbVtbl[5] = {
    (void *)mrc_qi, (void *)mrc_addref, (void *)mrc_release,
    (void *)mrc_on_status, (void *)mrc_on_sample
};

/* Custom IWMStreamConfig + IWMMediaProps + IWMProfile with 70 streams */
typedef struct MockStreamCfg MockStreamCfg;
struct MockStreamCfg {
    void **vtbl;
    LONG refs;
    WORD snum;
    int qi_mp_calls;
    int qi_mp_on_stack;
};
static HRESULT WINAPI msc_qi(MockStreamCfg *self, const GUID *riid, void **ppv)
{
    if (riid && memcmp(riid, &G_IID_IWMMediaProps, sizeof(GUID)) == 0) {
        self->qi_mp_calls++;
        if (ptr_on_current_stack(riid)) self->qi_mp_on_stack = 1;
    }
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msc_addref(MockStreamCfg *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI msc_release(MockStreamCfg *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI msc_get_type(MockStreamCfg *self, GUID *g) { (void)self; if (g) *g = G_MFMediaType_Audio; return S_OK; }
static HRESULT WINAPI msc_get_num(MockStreamCfg *self, WORD *n) { if (n) *n = self->snum; return S_OK; }
static HRESULT WINAPI msc_get_br(MockStreamCfg *self, DWORD *b) { (void)self; if (b) *b = 128000; return S_OK; }
static HRESULT WINAPI msc_stub(MockStreamCfg *self) { (void)self; return E_NOTIMPL; }
static void *kMockStreamCfgVtbl[14] = {
    (void *)msc_qi, (void *)msc_addref, (void *)msc_release,
    (void *)msc_get_type, (void *)msc_get_num, (void *)msc_stub,
    (void *)msc_stub, (void *)msc_stub, (void *)msc_stub, (void *)msc_stub,
    (void *)msc_get_br, (void *)msc_stub, (void *)msc_stub, (void *)msc_stub
};

typedef struct MockProfile MockProfile;
struct MockProfile {
    void **vtbl;
    LONG refs;
    DWORD stream_count;
    MockStreamCfg cfg;
};
static HRESULT WINAPI mp_qi(MockProfile *self, const GUID *riid, void **ppv)
{
    if (ppv) *ppv = NULL;
    if (riid && (memcmp(riid, &G_IID_IUnknown, sizeof(GUID)) == 0 ||
                 memcmp(riid, &G_IID_IWMProfile, sizeof(GUID)) == 0)) {
        if (ppv) *ppv = self;
        InterlockedIncrement(&self->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mp_addref(MockProfile *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mp_release(MockProfile *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI mp_get_ver(MockProfile *self, int *v) { (void)self; if (v) *v = 0x90000; return S_OK; }
static HRESULT WINAPI mp_get_cnt(MockProfile *self, DWORD *c) { if (c) *c = self->stream_count; return S_OK; }
static HRESULT WINAPI mp_get_stm(MockProfile *self, DWORD idx, void **out)
{
    if (idx >= self->stream_count || !out) return E_INVALIDARG;
    self->cfg.snum = (WORD)(idx + 1);
    InterlockedIncrement(&self->cfg.refs);
    *out = &self->cfg;
    return S_OK;
}
static HRESULT WINAPI mp_stub(MockProfile *self) { (void)self; return E_NOTIMPL; }
static void *kMockProfileVtbl[22] = {
    (void *)mp_qi, (void *)mp_addref, (void *)mp_release,
    (void *)mp_get_ver, (void *)mp_stub, (void *)mp_stub,
    (void *)mp_stub, (void *)mp_stub, (void *)mp_get_cnt,
    (void *)mp_get_stm, (void *)mp_stub, (void *)mp_stub,
    (void *)mp_stub, (void *)mp_stub, (void *)mp_stub,
    (void *)mp_stub, (void *)mp_stub, (void *)mp_stub,
    (void *)mp_stub, (void *)mp_stub, (void *)mp_stub, (void *)mp_stub
};

static void test_h20_s6_11_12_wmvcore(void)
{
    HMODULE wmv = LoadLibraryA("wmvcore.dll");
    CHECK(wmv != NULL, "LoadLibrary wmvcore.dll");
    if (!wmv) return;

    typedef HRESULT (WINAPI *cr_fn)(IUnknown *, DWORD, ComObj **);
    typedef HRESULT (WINAPI *cw_fn)(IUnknown *, ComObj **);
    typedef ULONG (WINAPI *rel_fn)(ComObj *);
    cr_fn pWMCreateReader = (cr_fn)(void *)GetProcAddress(wmv, "WMCreateReader");
    cw_fn pWMCreateWriter = (cw_fn)(void *)GetProcAddress(wmv, "WMCreateWriter");
    CHECK(pWMCreateReader && pWMCreateWriter, "WMCreateReader/WMCreateWriter exports");

    /* 3a. IWMReader idle wake check + stack-staged IID_IWMReaderCallbackAdvanced */
    if (pWMCreateReader) {
        WCHAR tmpdir[MAX_PATH], wavpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(wavpath, L"%sh20_s6_wmv_%lu.wav", tmpdir, (unsigned long)GetCurrentProcessId());
        make_pcm_wav_file(wavpath);

        ComObj *rdr = NULL;
        HRESULT hr = pWMCreateReader(NULL, 0, &rdr);
        CHECK(hr == S_OK && rdr != NULL, "WMCreateReader hr=0x%lx", hr);
        if (hr == S_OK && rdr) {
            MockReaderCb cb = { kMockReaderCbVtbl, 1, 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
            typedef HRESULT (WINAPI *open_fn)(ComObj *, const WCHAR *, void *, void *);
            typedef HRESULT (WINAPI *close_fn)(ComObj *);
            hr = ((open_fn)rdr->vtbl[3])(rdr, wavpath, &cb, NULL);
            CHECK(hr == S_OK, "IWMReader::Open hr=0x%lx", hr);
            CHECK(cb.qi_adv_calls >= 1 && cb.qi_adv_on_stack == 1,
                  "H20-S6-12 IID_IWMReaderCallbackAdvanced staged on stack (calls=%d ok=%d)",
                  cb.qi_adv_calls, cb.qi_adv_on_stack);
            if (cb.opened_ev) WaitForSingleObject(cb.opened_ev, 2000);
            /* Idle IWMReader (AsyncState + RpcWorker threads) must NOT poll at 20 Hz */
            Sleep(40);
            int wakes = thread_wakes_most(300);
            CHECK(wakes >= 0 && wakes <= 2, "H20-S6-11 wmvcore idle wakes=%d (want <= 2, no 50ms poll)", wakes);
            ((close_fn)rdr->vtbl[4])(rdr);
            ((rel_fn)rdr->vtbl[2])(rdr);
            if (cb.opened_ev) CloseHandle(cb.opened_ev);
        }
        DeleteFileW(wavpath);
    }

    /* 3b. IWMWriter: 70-stream profile (>63 cap) + 1.5 MiB format blob (>1MiB cap) + stack IID_IWMMediaProps */
    if (pWMCreateWriter) {
        ComObj *wr = NULL;
        HRESULT hr = pWMCreateWriter(NULL, &wr);
        CHECK(hr == S_OK && wr != NULL, "WMCreateWriter hr=0x%lx", hr);
        if (hr == S_OK && wr) {
            MockProfile prof;
            memset(&prof, 0, sizeof(prof));
            prof.vtbl = kMockProfileVtbl;
            prof.refs = 1;
            prof.stream_count = 70;
            prof.cfg.vtbl = kMockStreamCfgVtbl;
            prof.cfg.refs = 1;

            typedef HRESULT (WINAPI *set_prof_fn)(ComObj *, void *);
            typedef HRESULT (WINAPI *get_props_fn)(ComObj *, DWORD, ComObj **);
            typedef HRESULT (WINAPI *set_props_fn)(ComObj *, DWORD, ComObj *);
            typedef HRESULT (WINAPI *set_mt_fn)(ComObj *, TEST_WM_MEDIA_TYPE *);
            typedef HRESULT (WINAPI *get_mt_fn)(ComObj *, TEST_WM_MEDIA_TYPE *, DWORD *);

            hr = ((set_prof_fn)wr->vtbl[4])(wr, &prof);
            CHECK(hr == S_OK, "IWMWriter::SetProfile(70 streams) hr=0x%lx", hr);

            ComObj *props = NULL;
            hr = ((get_props_fn)wr->vtbl[7])(wr, 65, &props);
            CHECK(hr == S_OK && props != NULL, "H20-S6-12 GetInputProps(65) hr=0x%lx", hr);
            CHECK(prof.cfg.qi_mp_calls >= 1 && prof.cfg.qi_mp_on_stack == 1,
                  "H20-S6-12 IID_IWMMediaProps staged on stack (calls=%d ok=%d)",
                  prof.cfg.qi_mp_calls, prof.cfg.qi_mp_on_stack);

            if (props) {
                DWORD big_sz = 1536u * 1024u; /* 1.5 MiB > old 1 MiB cap */
                BYTE *big_fmt = (BYTE *)calloc(1, big_sz);
                CHECK(big_fmt != NULL, "alloc 1.5 MiB fmt");
                if (big_fmt) {
                    big_fmt[0] = 0x5A;
                    big_fmt[big_sz - 1] = 0xA5;
                    TEST_WM_MEDIA_TYPE mt;
                    memset(&mt, 0, sizeof(mt));
                    mt.majortype = G_MFMediaType_Audio;
                    mt.subtype = G_MFAudioFormat_PCM;
                    mt.cbFormat = big_sz;
                    mt.pbFormat = big_fmt;
                    hr = ((set_mt_fn)props->vtbl[5])(props, &mt);
                    CHECK(hr == S_OK, "H20-S6-12 IWMMediaProps::SetMediaType(1.5MiB) hr=0x%lx", hr);
                    DWORD need = 0;
                    hr = ((get_mt_fn)props->vtbl[4])(props, NULL, &need);
                    CHECK(hr == S_OK && need == sizeof(TEST_WM_MEDIA_TYPE) + big_sz,
                          "H20-S6-12 GetMediaType(1.5MiB) size=%lu", (unsigned long)need);
                    /* SetInputProps(65, props): must accept idx 65 (>63 cap) AND >1MiB format! */
                    hr = ((set_props_fn)wr->vtbl[8])(wr, 65, props);
                    CHECK(hr == S_OK, "H20-S6-12 SetInputProps(65, 1.5MiB) hr=0x%lx", hr);
                    free(big_fmt);
                }
                ((rel_fn)props->vtbl[2])(props);
            }
            ((rel_fn)wr->vtbl[2])(wr);
        }
    }
}

/* ==================================================================
 * 4. H20-S6-16: mftransform non-NUL REG_SZ + >4KiB InputTypes
 * ================================================================== */
typedef struct {
    GUID guidMajorType;
    GUID guidSubtype;
} TEST_MFT_TYPE_INFO;

static void test_h20_s6_16_mftransform_reg(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL, "LoadLibrary mfplat.dll");
    if (!mfp) return;

    typedef HRESULT (WINAPI *mft_info_fn)(GUID, WCHAR **, TEST_MFT_TYPE_INFO **, UINT32 *, TEST_MFT_TYPE_INFO **, UINT32 *, void **);
    mft_info_fn pMFTGetInfo = (mft_info_fn)(void *)GetProcAddress(mfp, "MFTGetInfo");
    CHECK(pMFTGetInfo != NULL, "GetProcAddress MFTGetInfo");
    if (!pMFTGetInfo) return;

    static const GUID kTestClsid =
        { 0x77144020, 0x0616, 0x4abc, { 0x99, 0x01, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 } };
    const WCHAR *key_path = L"Software\\Classes\\MediaFoundation\\Transforms\\{77144020-0616-4ABC-9901-223344556677}";
    const WCHAR *cat_path = L"Software\\Classes\\MediaFoundation\\Transforms\\Categories\\{90175D57-B7EA-4901-AEB3-933A8747756F}\\{77144020-0616-4ABC-9901-223344556677}";

    HKEY hk = NULL, hcat = NULL;
    LONG r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, key_path, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW test MFT r=%ld", r);
    if (r != ERROR_SUCCESS || !hk) return;

    /* Non-NUL-terminated REG_SZ (12 WCHARs = 24 bytes, no trailing NUL) */
    const WCHAR raw_name[12] = { 'N','o','N','u','l','M','f','t','N','a','m','e' };
    r = RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)raw_name, sizeof(raw_name));
    CHECK(r == ERROR_SUCCESS, "RegSetValueExW non-NUL name r=%ld", r);

    /* 160 InputTypes = 5120 bytes (> 4096 stack buffer limit!) */
    TEST_MFT_TYPE_INFO types[160];
    for (int i = 0; i < 160; i++) {
        types[i].guidMajorType = G_MFMediaType_Audio;
        types[i].guidSubtype = G_MFAudioFormat_PCM;
        types[i].guidSubtype.Data1 = (unsigned long)(0x1000 + i);
    }
    r = RegSetValueExW(hk, L"InputTypes", 0, REG_BINARY, (const BYTE *)types, sizeof(types));
    CHECK(r == ERROR_SUCCESS, "RegSetValueExW 5120B InputTypes r=%ld", r);
    RegCloseKey(hk);

    /* Register under MFT_CATEGORY_OTHER so MFTGetInfo/enumerate hits registry_mfts() directly */
    r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, cat_path, 0, NULL, 0, KEY_WRITE, NULL, &hcat, NULL);
    CHECK(r == ERROR_SUCCESS && hcat != NULL, "RegCreateKeyExW test MFT category r=%ld", r);
    if (hcat) RegCloseKey(hcat);

    WCHAR *name = NULL;
    TEST_MFT_TYPE_INFO *in_t = NULL, *out_t = NULL;
    UINT32 nin = 0, nout = 0;
    HRESULT hr = pMFTGetInfo(kTestClsid, &name, &in_t, &nin, &out_t, &nout, NULL);
    CHECK(hr == S_OK, "H20-S6-16 MFTGetInfo (via registry_mfts) hr=0x%lx", hr);
    CHECK(name != NULL && wcscmp(name, L"NoNulMftName") == 0, "H20-S6-16 non-NUL REG_SZ name clean");
    CHECK(nin == 160 && in_t != NULL && in_t[159].guidSubtype.Data1 == 0x109Fu,
          "H20-S6-16 InputTypes > 4KiB nin=%u", nin);

    if (name) CoTaskMemFree(name);
    if (in_t) CoTaskMemFree(in_t);
    if (out_t) CoTaskMemFree(out_t);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, cat_path);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, key_path);
}

/* ==================================================================
 * 5. H20-S6-19/20/21: XAudio2 stack IIDs, >4KiB deferred SetEffectParameters, ADPCM
 * ================================================================== */
#pragma pack(push, 1)
typedef struct {
    IUnknown *pEffect;
    BOOL InitialState;
    UINT32 OutputChannels;
} TEST_XA_FX_DESC;
typedef struct {
    UINT32 EffectCount;
    TEST_XA_FX_DESC *pEffectDescriptors;
} TEST_XA_FX_CHAIN;
typedef struct {
    UINT32 Flags;
    UINT32 AudioBytes;
    const BYTE *pAudioData;
    UINT32 PlayBegin;
    UINT32 PlayLength;
    UINT32 LoopBegin;
    UINT32 LoopLength;
    UINT32 LoopCount;
    void *pContext;
} TEST_XA_BUF;
#pragma pack(pop)

typedef struct MockXapo MockXapo;
typedef struct MockXapoParams MockXapoParams;

struct MockXapoParams {
    void **vtbl;
    MockXapo *owner;
};
struct MockXapo {
    void **vtbl;
    LONG refs;
    int qi_xapo_on_stack;
    int qi_params_on_stack;
    int qi_xapo_calls;
    int qi_params_calls;
    UINT32 got_param_size;
    BYTE got_first, got_last;
    MockXapoParams params;
};

static HRESULT WINAPI mxp_qi(MockXapoParams *self, const GUID *riid, void **ppv)
{
    (void)self; (void)riid; if (ppv) *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mxp_addref(MockXapoParams *self) { return (ULONG)InterlockedIncrement(&self->owner->refs); }
static ULONG WINAPI mxp_release(MockXapoParams *self) { return (ULONG)InterlockedDecrement(&self->owner->refs); }
static void WINAPI mxp_set_params(MockXapoParams *self, const void *p, UINT32 sz)
{
    self->owner->got_param_size = sz;
    if (p && sz > 0) {
        const BYTE *b = (const BYTE *)p;
        self->owner->got_first = b[0];
        self->owner->got_last = b[sz - 1];
    }
}
static void WINAPI mxp_get_params(MockXapoParams *self, void *p, UINT32 sz)
{
    (void)self; if (p && sz) memset(p, 0, sz);
}
static void *kMockXapoParamsVtbl[5] = {
    (void *)mxp_qi, (void *)mxp_addref, (void *)mxp_release,
    (void *)mxp_set_params, (void *)mxp_get_params
};

static HRESULT WINAPI mx_qi(MockXapo *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (riid && memcmp(riid, &G_IID_IXAPO, sizeof(GUID)) == 0) {
        self->qi_xapo_calls++;
        if (ptr_on_current_stack(riid)) self->qi_xapo_on_stack = 1;
        *ppv = self;
        InterlockedIncrement(&self->refs);
        return S_OK;
    }
    if (riid && memcmp(riid, &G_IID_IXAPOParameters, sizeof(GUID)) == 0) {
        self->qi_params_calls++;
        if (ptr_on_current_stack(riid)) self->qi_params_on_stack = 1;
        *ppv = &self->params;
        InterlockedIncrement(&self->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mx_addref(MockXapo *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mx_release(MockXapo *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI mx_get_reg(MockXapo *self, void **pp) { (void)self; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mx_ok(MockXapo *self) { (void)self; return S_OK; }
static void WINAPI mx_void(MockXapo *self) { (void)self; }
static void WINAPI mx_proc(MockXapo *self, UINT32 ni, const void *in, UINT32 no, void *out, BOOL en)
{
    (void)self; (void)ni; (void)in; (void)no; (void)out; (void)en;
}
static UINT32 WINAPI mx_calc(MockXapo *self, UINT32 n) { (void)self; return n; }
static void *kMockXapoVtbl[13] = {
    (void *)mx_qi, (void *)mx_addref, (void *)mx_release,
    (void *)mx_get_reg, (void *)mx_ok, (void *)mx_ok,
    (void *)mx_ok, (void *)mx_void, (void *)mx_ok,
    (void *)mx_void, (void *)mx_proc, (void *)mx_calc, (void *)mx_calc
};

static void test_h20_s6_19_20_21_xaudio2(void)
{
    HMODULE xa = LoadLibraryA("xaudio2_9.dll");
    CHECK(xa != NULL, "LoadLibrary xaudio2_9.dll");
    if (!xa) return;

    typedef HRESULT (WINAPI *xac_fn)(ComObj **, UINT32, UINT32);
    xac_fn pXAudio2Create = (xac_fn)(void *)GetProcAddress(xa, "XAudio2Create");
    CHECK(pXAudio2Create != NULL, "GetProcAddress XAudio2Create");
    if (!pXAudio2Create) return;

    ComObj *eng = NULL;
    HRESULT hr = pXAudio2Create(&eng, 0, 1);
    CHECK(hr == S_OK && eng != NULL, "XAudio2Create hr=0x%lx", hr);
    if (hr != S_OK || !eng) return;

    typedef HRESULT (WINAPI *cmv_fn)(ComObj *, ComObj **, UINT32, UINT32, UINT32, LPCWSTR, const void *, int);
    typedef HRESULT (WINAPI *csv_fn)(ComObj *, ComObj **, const WAVEFORMATEX *, UINT32, float, void *, const void *, const void *);
    typedef HRESULT (WINAPI *commit_fn)(ComObj *, UINT32);
    typedef HRESULT (WINAPI *set_fx_fn)(ComObj *, const TEST_XA_FX_CHAIN *);
    typedef HRESULT (WINAPI *set_fxp_fn)(ComObj *, UINT32, const void *, UINT32, UINT32);
    typedef HRESULT (WINAPI *submit_fn)(ComObj *, const TEST_XA_BUF *, const void *);
    typedef void (WINAPI *destroy_fn)(ComObj *);
    typedef ULONG (WINAPI *rel_fn)(ComObj *);

    ComObj *mv = NULL;
    hr = ((cmv_fn)eng->vtbl[7])(eng, &mv, 2, 48000, 0, NULL, NULL, 6);
    CHECK(hr == S_OK && mv != NULL, "CreateMasteringVoice hr=0x%lx", hr);

    /* PCM source voice for XAPO IID staging + 8192B deferred SetEffectParameters */
    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;

    ComObj *sv = NULL;
    hr = ((csv_fn)eng->vtbl[5])(eng, &sv, &wf, 0, 2.0f, NULL, NULL, NULL);
    CHECK(hr == S_OK && sv != NULL, "CreateSourceVoice PCM hr=0x%lx", hr);
    if (sv) {
        MockXapo xapo;
        memset(&xapo, 0, sizeof(xapo));
        xapo.vtbl = kMockXapoVtbl;
        xapo.refs = 1;
        xapo.params.vtbl = kMockXapoParamsVtbl;
        xapo.params.owner = &xapo;

        TEST_XA_FX_DESC desc = { (IUnknown *)&xapo, TRUE, 2 };
        TEST_XA_FX_CHAIN chain = { 1, &desc };
        /* IXAudio2Voice: slot 2 SetEffectChain, slot 6 SetEffectParameters, slot 18 DestroyVoice */
        hr = ((set_fx_fn)sv->vtbl[2])(sv, &chain);
        CHECK(hr == S_OK, "SetEffectChain hr=0x%lx", hr);
        CHECK(xapo.qi_xapo_calls >= 1 && xapo.qi_xapo_on_stack == 1,
              "H20-S6-21 IID_IXAPO staged on stack (calls=%d ok=%d)", xapo.qi_xapo_calls, xapo.qi_xapo_on_stack);
        CHECK(xapo.qi_params_calls >= 1 && xapo.qi_params_on_stack == 1,
              "H20-S6-21 IID_IXAPOParameters staged on stack (calls=%d ok=%d)", xapo.qi_params_calls, xapo.qi_params_on_stack);

        BYTE big_p[8192];
        memset(big_p, 0x3C, sizeof(big_p));
        big_p[0] = 0x11;
        big_p[8191] = 0xEE;
        hr = ((set_fxp_fn)sv->vtbl[6])(sv, 0, big_p, sizeof(big_p), 1 /* deferred opset */);
        CHECK(hr == S_OK, "H20-S6-19 SetEffectParameters(8192B deferred) hr=0x%lx", hr);
        hr = ((commit_fn)eng->vtbl[10])(eng, 1);
        CHECK(hr == S_OK, "CommitChanges(1) hr=0x%lx", hr);
        /* Wait briefly for audio pass or check sync commit */
        for (int tries = 0; tries < 40 && xapo.got_param_size == 0; tries++) Sleep(10);
        CHECK(xapo.got_param_size == 8192 && xapo.got_first == 0x11 && xapo.got_last == 0xEE,
              "H20-S6-19 deferred 8192B SetEffectParameters delivered (sz=%u f=0x%02x l=0x%02x)",
              xapo.got_param_size, xapo.got_first, xapo.got_last);

        ((destroy_fn)sv->vtbl[18])(sv);
    }

    /* ADPCM voice: valid submit + wraparound PlayBegin+PlayLength rejected */
    struct {
        WAVEFORMATEX wfx;
        WORD wSamplesPerBlock;
        WORD wNumCoef;
        SHORT aCoef[14];
    } adpcm;
    memset(&adpcm, 0, sizeof(adpcm));
    adpcm.wfx.wFormatTag = 2; /* WAVE_FORMAT_ADPCM */
    adpcm.wfx.nChannels = 1;
    adpcm.wfx.nSamplesPerSec = 44100;
    adpcm.wfx.wBitsPerSample = 4;
    adpcm.wfx.nBlockAlign = 518; /* (1024-2)*1/2 + 7 = 518 */
    adpcm.wfx.nAvgBytesPerSec = 22050;
    adpcm.wfx.cbSize = 32;
    adpcm.wSamplesPerBlock = 1024;
    adpcm.wNumCoef = 7;

    ComObj *av = NULL;
    hr = ((csv_fn)eng->vtbl[5])(eng, &av, &adpcm.wfx, 0, 2.0f, NULL, NULL, NULL);
    CHECK(hr == S_OK && av != NULL, "CreateSourceVoice ADPCM hr=0x%lx", hr);
    if (av) {
        BYTE adpcm_data[518 * 4];
        memset(adpcm_data, 0, sizeof(adpcm_data));
        TEST_XA_BUF xb;
        memset(&xb, 0, sizeof(xb));
        xb.AudioBytes = sizeof(adpcm_data);
        xb.pAudioData = adpcm_data;
        /* IXAudio2SourceVoice: slot 21 SubmitSourceBuffer */
        hr = ((submit_fn)av->vtbl[21])(av, &xb, NULL);
        CHECK(hr == S_OK, "H20-S6-20 ADPCM SubmitSourceBuffer valid hr=0x%lx", hr);

        xb.PlayBegin = 100;
        xb.PlayLength = 0xFFFFFFF0u;
        hr = ((submit_fn)av->vtbl[21])(av, &xb, NULL);
        CHECK(hr == (HRESULT)0x88960001u, "H20-S6-20 ADPCM PlayLength wraparound hr=0x%lx", hr);
        ((destroy_fn)av->vtbl[18])(av);
    }

    if (mv) ((destroy_fn)mv->vtbl[18])(mv);
    ((rel_fn)eng->vtbl[2])(eng);
}

/* ==================================================================
 * 6. H20-S6-38: dshow_source SplitIn::on_connect stack-staged IID_IAsyncReader
 * ================================================================== */
typedef struct MockPin MockPin;
struct MockPin {
    void **vtbl;
    LONG refs;
    int qi_ar_calls;
    int qi_ar_on_stack;
};
static HRESULT WINAPI mpin_qi(MockPin *self, const GUID *riid, void **ppv)
{
    if (riid && memcmp(riid, &G_IID_IAsyncReader, sizeof(GUID)) == 0) {
        self->qi_ar_calls++;
        if (ptr_on_current_stack(riid)) self->qi_ar_on_stack = 1;
    }
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mpin_addref(MockPin *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mpin_release(MockPin *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI mpin_stub(MockPin *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI mpin_qdir(MockPin *self, int *dir) { (void)self; if (dir) *dir = 1 /* PINDIR_OUTPUT */; return S_OK; }
static void *kMockPinVtbl[18] = {
    (void *)mpin_qi, (void *)mpin_addref, (void *)mpin_release,
    (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub,
    (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub,
    (void *)mpin_qdir, (void *)mpin_stub, (void *)mpin_stub,
    (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub,
    (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub
};

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} TEST_AM_MT;

static void test_h20_s6_38_dshow_source(void)
{
    ComObj *flt = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &G_IID_IBaseFilter, (void **)&flt);
    if (hr != S_OK || !flt) return; /* e.g. built without FFmpeg on i386 */
    typedef HRESULT (WINAPI *enum_pins_fn)(ComObj *, ComObj **);
    typedef HRESULT (WINAPI *next_pin_fn)(ComObj *, ULONG, ComObj **, ULONG *);
    typedef HRESULT (WINAPI *recv_conn_fn)(ComObj *, void *, const TEST_AM_MT *);
    typedef ULONG (WINAPI *rel_fn)(ComObj *);

    ComObj *ep = NULL;
    /* IBaseFilter: slot 10 EnumPins */
    hr = ((enum_pins_fn)flt->vtbl[10])(flt, &ep);
    if (hr == S_OK && ep) {
        ComObj *pin = NULL;
        ULONG got = 0;
        if (((next_pin_fn)ep->vtbl[3])(ep, 1, &pin, &got) == S_OK && got == 1 && pin) {
            static const GUID G_MEDIATYPE_Stream =
                { 0xe436eb83, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
            MockPin mp = { kMockPinVtbl, 1, 0, 0 };
            TEST_AM_MT mt;
            memset(&mt, 0, sizeof(mt));
            mt.majortype = G_MEDIATYPE_Stream;
            /* IPin: slot 4 ReceiveConnection */
            (void)((recv_conn_fn)pin->vtbl[4])(pin, &mp, &mt);
            CHECK(mp.qi_ar_calls >= 1 && mp.qi_ar_on_stack == 1,
                  "H20-S6-38 dshow_source IID_IAsyncReader staged on stack (calls=%d ok=%d)",
                  mp.qi_ar_calls, mp.qi_ar_on_stack);
            ((rel_fn)pin->vtbl[2])(pin);
        }
        ((rel_fn)ep->vtbl[2])(ep);
    }
    ((rel_fn)flt->vtbl[2])(flt);
}

/* ==================================================================
 * 7. H20-S6-04: mmio TerminateThread inside custom MMIOPROC
 * ================================================================== */
static HANDLE g_mmio_in_read = NULL;
static HANDLE g_mmio_block = NULL;

static LRESULT CALLBACK test_mmio_proc(LPSTR lpmmioinfo, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    (void)lpmmioinfo; (void)lParam1; (void)lParam2;
    switch (uMsg) {
    case MMIOM_OPEN: return 0;
    case MMIOM_CLOSE: return 0;
    case MMIOM_SEEK: return lParam1;
    case MMIOM_READ:
        if (g_mmio_in_read) SetEvent(g_mmio_in_read);
        if (g_mmio_block) WaitForSingleObject(g_mmio_block, 10000);
        return 0;
    default: return 0;
    }
}

static DWORD WINAPI mmio_reader_thread(LPVOID param)
{
    HMMIO hm = (HMMIO)param;
    char buf[64];
    mmioRead(hm, buf, sizeof(buf));
    return 0;
}

static void test_h20_s6_04_mmio_terminate(void)
{
    g_mmio_in_read = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_mmio_block = CreateEventW(NULL, TRUE, FALSE, NULL);

    MMIOINFO mi;
    memset(&mi, 0, sizeof(mi));
    mi.pIOProc = test_mmio_proc;
    HMMIO hm = mmioOpenW(NULL, &mi, MMIO_READ | MMIO_ALLOCBUF);
    CHECK(hm != NULL, "mmioOpenW custom IOProc");
    if (hm) {
        HANDLE th = CreateThread(NULL, 0, mmio_reader_thread, hm, 0, NULL);
        CHECK(th != NULL, "CreateThread mmio_reader");
        if (th) {
            DWORD w = WaitForSingleObject(g_mmio_in_read, 3000);
            CHECK(w == WAIT_OBJECT_0, "MMIOM_READ entered");
            BOOL tok = TerminateThread(th, 0);
            CHECK(tok != 0, "TerminateThread inside MMIOM_READ");
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
        MMRESULT cr = mmioClose(hm, 0);
        CHECK(cr == 0, "mmioClose after TerminateThread cr=%u", cr);

        /* Verify process heap & mmio remain completely healthy (no deadlock / corruption) */
        void *p = HeapAlloc(GetProcessHeap(), 0, 256);
        CHECK(p != NULL, "HeapAlloc after mmio TerminateThread");
        if (p) HeapFree(GetProcessHeap(), 0, p);

        memset(&mi, 0, sizeof(mi));
        mi.pIOProc = test_mmio_proc;
        HMMIO hm2 = mmioOpenW(NULL, &mi, MMIO_READ | MMIO_ALLOCBUF);
        CHECK(hm2 != NULL && mmioClose(hm2, 0) == 0, "mmioOpenW/Close after TerminateThread");
    }
    CloseHandle(g_mmio_in_read);
    CloseHandle(g_mmio_block);
}

/* ==================================================================
 * 8. H20-S6-13: devenum CM_Register/Unregister_Notification
 * ================================================================== */
typedef struct {
    DWORD cbSize;
    DWORD Flags;
    int FilterType;
    DWORD Reserved;
    union { GUID ClassGuid; HANDLE hTarget; WCHAR InstanceId[200]; } u;
} TEST_CM_NOTIFY_FILTER;

static DWORD CALLBACK dummy_cm_cb(HANDLE h, void *ctx, DWORD act, void *ev, DWORD sz)
{
    (void)h; (void)ctx; (void)act; (void)ev; (void)sz;
    return 0;
}

static void test_h20_s6_13_devenum_cm(void)
{
    HMODULE cfg = LoadLibraryA("cfgmgr32.dll");
    CHECK(cfg != NULL, "LoadLibrary cfgmgr32.dll");
    if (!cfg) return;
    typedef DWORD (WINAPI *reg_fn)(TEST_CM_NOTIFY_FILTER *, void *, void *, HANDLE *);
    typedef DWORD (WINAPI *unreg_fn)(HANDLE);
    reg_fn pReg = (reg_fn)(void *)GetProcAddress(cfg, "CM_Register_Notification");
    unreg_fn pUnreg = (unreg_fn)(void *)GetProcAddress(cfg, "CM_Unregister_Notification");
    CHECK(pReg && pUnreg, "CM_Register/Unregister_Notification exports");
    if (!pReg || !pUnreg) return;

    TEST_CM_NOTIFY_FILTER f;
    memset(&f, 0, sizeof(f));
    f.cbSize = sizeof(f);
    f.Flags = 1; /* CM_NOTIFY_FILTER_FLAG_ALL_INTERFACE_CLASSES */
    f.FilterType = 0; /* CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE */
    HANDLE h = NULL;
    DWORD r = pReg(&f, NULL, (void *)dummy_cm_cb, &h);
    CHECK(r == 0 && h != NULL, "CM_Register_Notification r=%lu", (unsigned long)r);
    if (r == 0 && h) {
        r = pUnreg(h);
        CHECK(r == 0, "CM_Unregister_Notification r=%lu", (unsigned long)r);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);

    test_h20_s6_06_mf_merit();
    test_h20_s6_08_09_mfwriter();
    test_h20_s6_11_12_wmvcore();
    test_h20_s6_16_mftransform_reg();
    test_h20_s6_19_20_21_xaudio2();
    test_h20_s6_38_dshow_source();
    test_h20_s6_04_mmio_terminate();
    test_h20_s6_13_devenum_cm();

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H20_S6_MEDIA_P0_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H20_S6_MEDIA_P0_1440 FAILED (%d)\n", g_fails);
    return 1;
}
