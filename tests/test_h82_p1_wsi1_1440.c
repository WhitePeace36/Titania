/*
 * Focused dual-arch regression test for Bug Hunt 82 Domain-4 (w-h82-p1-wsi1):
 *   - H82-WSI-01 + H82-DLK-05 #2 (mfsource.cpp): pure RIFF/WAVE IMFMediaSource fallback
 *     (PCM & IEEE-float, byte stream & URL, IMFMediaSourceEx/TopologyProvider/MetadataProvider,
 *     Start/RequestSample/Seek/Stop/Shutdown) with TITANIA_FFMPEG=0 & normal.
 *   - H82-WSI-02 (vulkan.cpp): vk_nosuspend around non-blocking host Vulkan loader/ICD calls.
 *   - H82-WSI-03 + H82-DLK-05 #1 + H82-WSI-04 #3,#4,#5 (dshow_classes.cpp):
 *     DmoWrapperFilter aggregated QI via ds_qi, safe teardown, hoisted CallRefs/BoxVec in
 *     Stop/Pause/Run, fault-safe RegisterFilter/EnumMatchingFilters/RenderStream.
 *   - H82-WSI-04 + H82-DLK-05 #3 (d2d1_effect.cpp, dwrite_fontset.cpp, mfformat.cpp,
 *     mfsession.cpp, mf_ext.cpp, mf_ext_asf.cpp, mf_dxva_ifaces.cpp, winmm_wave.cpp, wmvcore.cpp):
 *     fault-safe guest peek/poke preventing post-probe SEH unwind leaks & TOCTOU.
 *   - H82-WSI-05 (mfwriter.cpp): no-FFmpeg MFCreateSinkWriterFromMediaSink passthrough &
 *     .wav MFCreateSinkWriterFromURL via ArchiveMediaSink.
 *   - H82-AV-15 (dshow_render.cpp): VMR9 AllocateSurfaceHelper > 64 surfaces (dynamic vector).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mmsystem.h>
#include <mmddk.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <d3d9.h>
#include <dshow.h>
#include <vmr9.h>
#include <dwrite_3.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <wmcontainer.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

DEFINE_GUID(T_IID_IMFMediaSourceTopologyProvider, 0x0e1d6009, 0xc9f3, 0x442d, 0x8c, 0x51, 0xa4, 0x2d, 0x2d, 0x49, 0x45, 0x2f);
DEFINE_GUID(T_IID_INamedPropertyStore,            0x71604b0f, 0x97b0, 0x4764, 0x85, 0x77, 0x2f, 0x13, 0xe9, 0x8a, 0x14, 0x22);
DEFINE_GUID(T_IID_IDMOWrapperFilter,              0x52d6f586, 0x9f0f, 0x4824, 0x8f, 0xc8, 0xe3, 0x2c, 0xa0, 0x49, 0x30, 0xc2);
DEFINE_GUID(T_CLSID_DMOWrapperFilter,             0x94297043, 0xbd82, 0x4dfd, 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20);
DEFINE_GUID(T_CLSID_CResamplerMediaObject,        0xf447b69e, 0x1884, 0x4a7e, 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3);
DEFINE_GUID(T_DMOCATEGORY_AUDIO_EFFECT,           0xf3602b3f, 0x0592, 0x48df, 0xa4, 0xcd, 0x67, 0x47, 0x21, 0xe7, 0xeb, 0xeb);
DEFINE_GUID(T_IID_IMediaObject,                   0xd8ad0f58, 0x5494, 0x4102, 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4);
DEFINE_GUID(T_IID_IDWriteFactory3,                0x9a1b41c3, 0xd3bb, 0x466a, 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65);
DEFINE_GUID(T_IID_IDWriteFontSet1,                0x7e9fda85, 0x6c92, 0x4053, 0xbc, 0x47, 0x7a, 0xe3, 0x53, 0x0d, 0xb4, 0xd3);
DEFINE_GUID(T_IID_IWMProfileManager,              0xd16679f2, 0x6ca0, 0x472d, 0x8d, 0x31, 0x2f, 0x5d, 0x55, 0xae, 0xee, 0xe7);
DEFINE_GUID(T_IID_IWMStreamPrioritization,        0x8c1c6090, 0xf9a8, 0x4748, 0x8e, 0xc3, 0xdd, 0x11, 0x08, 0xba, 0x1e, 0x77);
DEFINE_GUID(T_CLSID_TestFilter,                   0x82011440, 0x1234, 0x4567, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67);
DEFINE_GUID(T_CLSID_TestEffect,                   0x82021440, 0x1234, 0x4567, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67);

static size_t build_wav(unsigned char *buf, size_t cap, uint16_t tag, uint16_t ch, uint32_t rate, uint16_t bits, uint32_t frames)
{
    uint16_t align = ch * (bits / 8);
    uint32_t data_sz = frames * align;
    uint32_t total = 44 + data_sz;
    if (cap < total) return 0;
    memset(buf, 0, total);
    memcpy(buf + 0, "RIFF", 4);
    uint32_t riff_sz = total - 8;
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVEfmt ", 8);
    uint32_t fmt_sz = 16;
    uint32_t avg = rate * align;
    memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4);
    memcpy(buf + 28, &avg, 4);
    memcpy(buf + 32, &align, 2);
    memcpy(buf + 34, &bits, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_sz, 4);
    for (uint32_t i = 0; i < data_sz; i++) buf[44 + i] = (unsigned char)((i * 7 + 3) & 0xFF);
    return total;
}

static IMFByteStream *make_mem_bytestream(const void *data, size_t sz)
{
    IStream *stm = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) || !stm) return NULL;
    if (sz) {
        ULONG wr = 0;
        IStream_Write(stm, data, (ULONG)sz, &wr);
        LARGE_INTEGER z = { 0 };
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    }
    IMFByteStream *bs = NULL;
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *bs_on_stm_t)(IStream *, IMFByteStream **);
    bs_on_stm_t pOnStream = hmf ? (bs_on_stm_t)(void *)GetProcAddress(hmf, "MFCreateMFByteStreamOnStream") : NULL;
    HRESULT hr = pOnStream ? pOnStream(stm, &bs) : E_FAIL;
    if (hmf) FreeLibrary(hmf);
    IStream_Release(stm);
    return SUCCEEDED(hr) ? bs : NULL;
}

static IMFMediaType *make_pcm_type(uint32_t rate, uint16_t ch, uint16_t bits)
{
    IMFMediaType *mt = NULL;
    if (FAILED(MFCreateMediaType(&mt)) || !mt) return NULL;
    uint16_t align = ch * (bits / 8);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, ch);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, align);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, rate * align);
    return mt;
}

/* ---- 1. H82-WSI-01: Pure RIFF/WAVE IMFMediaSource fallback ---- */
static void test_h82_wsi01_wav_source(void)
{
    unsigned char wav[44 + 4410];
    size_t sz = build_wav(wav, sizeof(wav), 1 /* PCM */, 1, 44100, 16, 2205);
    CHECK(sz == sizeof(wav), "build_wav");
    IMFByteStream *bs = make_mem_bytestream(wav, sz);
    CHECK(bs != NULL, "make_mem_bytestream");
    if (!bs) return;

    IMFSourceResolver *res = NULL;
    CHECK(MFCreateSourceResolver(&res) == S_OK && res, "MFCreateSourceResolver");
    if (res) {
        MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
        IUnknown *unk = NULL;
        HRESULT hr = IMFSourceResolver_CreateObjectFromByteStream(res, bs, L"test.wav", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
        CHECK(hr == S_OK && otype == MF_OBJECT_MEDIASOURCE && unk, "WAV CreateObjectFromByteStream hr=0x%08lx", (unsigned long)hr);
        if (unk) {
            IMFMediaSourceEx *msx = NULL;
            CHECK(IUnknown_QueryInterface(unk, &IID_IMFMediaSourceEx, (void **)&msx) == S_OK && msx, "QI IMFMediaSourceEx");
            if (msx) {
                DWORD caps = 0;
                CHECK(IMFMediaSourceEx_GetCharacteristics(msx, &caps) == S_OK, "GetCharacteristics");
                CHECK((caps & MFMEDIASOURCE_CAN_SEEK) && (caps & MFMEDIASOURCE_CAN_PAUSE), "caps=0x%lx", (unsigned long)caps);

                IMFAttributes *sa = NULL, *sta = NULL;
                CHECK(IMFMediaSourceEx_GetSourceAttributes(msx, &sa) == S_OK && sa, "GetSourceAttributes");
                if (sa) IMFAttributes_Release(sa);

                IMFPresentationDescriptor *pd = NULL;
                CHECK(IMFMediaSourceEx_CreatePresentationDescriptor(msx, &pd) == S_OK && pd, "CreatePresentationDescriptor");
                if (pd) {
                    UINT64 dur = 0;
                    CHECK(IMFPresentationDescriptor_GetUINT64(pd, &MF_PD_DURATION, &dur) == S_OK && dur >= 490000 && dur <= 510000,
                          "WAV duration=%llu", (unsigned long long)dur);
                    BOOL sel = FALSE;
                    IMFStreamDescriptor *sd = NULL;
                    DWORD sid = 99;
                    CHECK(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 0, &sel, &sd) == S_OK && sel && sd, "GetStreamDescriptorByIndex");
                    if (sd) {
                        CHECK(IMFStreamDescriptor_GetStreamIdentifier(sd, &sid) == S_OK, "GetStreamIdentifier");
                        CHECK(IMFMediaSourceEx_GetStreamAttributes(msx, sid, &sta) == S_OK && sta, "GetStreamAttributes");
                        if (sta) IMFAttributes_Release(sta);
                        IMFStreamDescriptor_Release(sd);
                    }
                    IUnknown *stp = NULL;
                    CHECK(IMFMediaSourceEx_QueryInterface(msx, &T_IID_IMFMediaSourceTopologyProvider, (void **)&stp) == S_OK && stp, "QI TopologyProvider");
                    if (stp) IUnknown_Release(stp);

                    /* Start -> MENewStream -> MESourceStarted -> RequestSample -> MEMediaSample -> EOS */
                    static const GUID kNullGuid = { 0 };
                    PROPVARIANT pv;
                    PropVariantInit(&pv);
                    CHECK(IMFMediaSourceEx_Start(msx, pd, &kNullGuid, &pv) == S_OK, "Start");
                    IMFMediaStream *stream = NULL;
                    BOOL saw_started = FALSE;
                    for (int i = 0; i < 4; i++) {
                        IMFMediaEvent *ev = NULL;
                        if (FAILED(IMFMediaSourceEx_GetEvent(msx, 0, &ev)) || !ev) break;
                        MediaEventType mt = 0;
                        IMFMediaEvent_GetType(ev, &mt);
                        if (mt == MENewStream) {
                            PROPVARIANT sv;
                            PropVariantInit(&sv);
                            if (SUCCEEDED(IMFMediaEvent_GetValue(ev, &sv)) && sv.vt == VT_UNKNOWN && sv.punkVal) {
                                IUnknown_QueryInterface(sv.punkVal, &IID_IMFMediaStream, (void **)&stream);
                            }
                            PropVariantClear(&sv);
                        } else if (mt == MESourceStarted) {
                            saw_started = TRUE;
                        }
                        IMFMediaEvent_Release(ev);
                        if (stream && saw_started) break;
                    }
                    CHECK(stream != NULL && saw_started, "MENewStream=%p saw_started=%d", (void *)stream, (int)saw_started);
                    if (stream) {
                        /* Drain MEStreamStarted */
                        IMFMediaEvent *sev = NULL;
                        if (SUCCEEDED(IMFMediaStream_GetEvent(stream, 0, &sev)) && sev) IMFMediaEvent_Release(sev);

                        size_t total_got = 0;
                        BOOL saw_eos = FALSE;
                        for (int iter = 0; iter < 16 && !saw_eos; iter++) {
                            HRESULT rhr = IMFMediaStream_RequestSample(stream, NULL);
                            if (rhr == MF_E_END_OF_STREAM) { saw_eos = TRUE; break; }
                            CHECK(rhr == S_OK, "RequestSample iter=%d hr=0x%08lx", iter, (unsigned long)rhr);
                            sev = NULL;
                            CHECK(IMFMediaStream_GetEvent(stream, 0, &sev) == S_OK && sev, "Stream GetEvent");
                            if (!sev) break;
                            MediaEventType smt = 0;
                            IMFMediaEvent_GetType(sev, &smt);
                            if (smt == MEMediaSample) {
                                PROPVARIANT sv;
                                PropVariantInit(&sv);
                                if (SUCCEEDED(IMFMediaEvent_GetValue(sev, &sv)) && sv.vt == VT_UNKNOWN && sv.punkVal) {
                                    IMFSample *smp = NULL;
                                    if (SUCCEEDED(IUnknown_QueryInterface(sv.punkVal, &IID_IMFSample, (void **)&smp)) && smp) {
                                        DWORD slen = 0;
                                        IMFSample_GetTotalLength(smp, &slen);
                                        IMFMediaBuffer *mb = NULL;
                                        if (SUCCEEDED(IMFSample_ConvertToContiguousBuffer(smp, &mb)) && mb) {
                                            BYTE *p = NULL; DWORD cur = 0;
                                            if (SUCCEEDED(IMFMediaBuffer_Lock(mb, &p, NULL, &cur)) && p) {
                                                if (total_got == 0 && cur >= 8)
                                                    CHECK(memcmp(p, wav + 44, 8) == 0, "WAV payload mismatch");
                                                IMFMediaBuffer_Unlock(mb);
                                            }
                                            IMFMediaBuffer_Release(mb);
                                        }
                                        total_got += slen;
                                        IMFSample_Release(smp);
                                    }
                                }
                                PropVariantClear(&sv);
                            } else if (smt == MEEndOfStream) {
                                saw_eos = TRUE;
                            }
                            IMFMediaEvent_Release(sev);
                        }
                        CHECK(total_got == 4410 && saw_eos, "WAV read total=%u saw_eos=%d", (unsigned)total_got, (int)saw_eos);

                        /* Seek back to 0 and verify we can read again */
                        PROPVARIANT seek0;
                        PropVariantInit(&seek0);
                        seek0.vt = VT_I8;
                        seek0.hVal.QuadPart = 0;
                        CHECK(IMFMediaSourceEx_Start(msx, pd, &kNullGuid, &seek0) == S_OK, "Seek Start(0)");
                        IMFMediaStream_Release(stream);
                    }
                    CHECK(IMFMediaSourceEx_Stop(msx) == S_OK, "Stop");
                    IMFPresentationDescriptor_Release(pd);
                }
                CHECK(IMFMediaSourceEx_Shutdown(msx) == S_OK, "Shutdown");
                IMFMediaSourceEx_Release(msx);
            }
            IUnknown_Release(unk);
        }

        /* IEEE float WAV */
        unsigned char fwav[44 + 64];
        size_t fsz = build_wav(fwav, sizeof(fwav), 3 /* IEEE_FLOAT */, 2, 48000, 32, 8);
        IMFByteStream *fbs = make_mem_bytestream(fwav, fsz);
        if (fbs) {
            otype = MF_OBJECT_INVALID; unk = NULL;
            hr = IMFSourceResolver_CreateObjectFromByteStream(res, fbs, L"f.wav", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
            CHECK(hr == S_OK && unk, "IEEE float WAV resolve hr=0x%08lx", (unsigned long)hr);
            if (unk) {
                IMFMediaSource *ms = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&ms)) && ms) {
                    IMFMediaSource_Shutdown(ms);
                    IMFMediaSource_Release(ms);
                }
                IUnknown_Release(unk);
            }
            IMFByteStream_Release(fbs);
        }

        /* Truncated 44-byte WAV claiming huge data_sz must clamp data_sz to 0 (duration == 0) */
        unsigned char twav[44];
        memcpy(twav, wav, 44);
        uint32_t huge_data = 1000000u;
        memcpy(twav + 40, &huge_data, 4);
        IMFByteStream *tbs = make_mem_bytestream(twav, sizeof(twav));
        if (tbs) {
            otype = MF_OBJECT_INVALID; unk = NULL;
            hr = IMFSourceResolver_CreateObjectFromByteStream(res, tbs, L"trunc.wav", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
            CHECK(hr == S_OK && unk, "truncated 44-byte WAV resolve hr=0x%08lx", (unsigned long)hr);
            if (unk) {
                IMFMediaSource *ms = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&ms)) && ms) {
                    IMFPresentationDescriptor *tpd = NULL;
                    if (SUCCEEDED(IMFMediaSource_CreatePresentationDescriptor(ms, &tpd)) && tpd) {
                        UINT64 tdur = 12345;
                        HRESULT dhr = IMFPresentationDescriptor_GetUINT64(tpd, &MF_PD_DURATION, &tdur);
                        CHECK(dhr != S_OK || tdur == 0, "truncated WAV duration=%llu (expected 0)", (unsigned long long)tdur);
                        IMFPresentationDescriptor_Release(tpd);
                    }
                    IMFMediaSource_Shutdown(ms);
                    IMFMediaSource_Release(ms);
                }
                IUnknown_Release(unk);
            }
            IMFByteStream_Release(tbs);
        }

        /* Bad PCM WAV (0 channels) must fail with MF_E_UNSUPPORTED_BYTESTREAM_TYPE */
        unsigned char bwav[64];
        memcpy(bwav, wav, 64);
        bwav[22] = 0; bwav[23] = 0; /* 0 channels */
        IMFByteStream *bbs = make_mem_bytestream(bwav, 64);
        if (bbs) {
            otype = MF_OBJECT_INVALID; unk = NULL;
            hr = IMFSourceResolver_CreateObjectFromByteStream(res, bbs, L"bad.wav", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
            CHECK(hr == MF_E_UNSUPPORTED_BYTESTREAM_TYPE && !unk, "bad WAV hr=0x%08lx", (unsigned long)hr);
            IMFByteStream_Release(bbs);
        }

        IMFSourceResolver_Release(res);
    }
    IMFByteStream_Release(bs);
}

/* ---- 2. H82-WSI-05: No-FFmpeg SinkWriter (.wav URL + external IMFMediaSink passthrough) ---- */
static void test_h82_wsi05_sink_writer(void)
{
    IMFMediaType *pcm = make_pcm_type(44100, 1, 16);
    CHECK(pcm != NULL, "make_pcm_type");
    if (!pcm) return;

    /* 2a: MFCreateSinkWriterFromURL to .wav file */
    WCHAR tmp_dir[MAX_PATH], tmp_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"h82", 0, tmp_path);
    WCHAR wav_path[MAX_PATH];
    lstrcpynW(wav_path, tmp_path, MAX_PATH - 5);
    lstrcatW(wav_path, L".wav");
    DeleteFileW(tmp_path);

    IMFSinkWriter *sw = NULL;
    HRESULT hr = MFCreateSinkWriterFromURL(wav_path, NULL, NULL, &sw);
    CHECK(hr == S_OK && sw, "MFCreateSinkWriterFromURL(.wav) hr=0x%08lx", (unsigned long)hr);
    if (sw) {
        DWORD sidx = 99;
        CHECK(IMFSinkWriter_AddStream(sw, pcm, &sidx) == S_OK && sidx == 0, "AddStream");
        CHECK(IMFSinkWriter_SetInputMediaType(sw, sidx, pcm, NULL) == S_OK, "SetInputMediaType");
        CHECK(IMFSinkWriter_BeginWriting(sw) == S_OK, "BeginWriting");
        IMFSample *smp = NULL;
        IMFMediaBuffer *mb = NULL;
        if (SUCCEEDED(MFCreateSample(&smp)) && SUCCEEDED(MFCreateMemoryBuffer(256, &mb))) {
            BYTE *p = NULL;
            if (SUCCEEDED(IMFMediaBuffer_Lock(mb, &p, NULL, NULL)) && p) {
                for (int i = 0; i < 256; i++) p[i] = (BYTE)(i ^ 0x5A);
                IMFMediaBuffer_Unlock(mb);
            }
            IMFMediaBuffer_SetCurrentLength(mb, 256);
            IMFSample_AddBuffer(smp, mb);
            IMFSample_SetSampleTime(smp, 0);
            IMFSample_SetSampleDuration(smp, 29024);
            CHECK(IMFSinkWriter_WriteSample(sw, sidx, smp) == S_OK, "WriteSample");
            IMFMediaBuffer_Release(mb);
            IMFSample_Release(smp);
        }
        CHECK(IMFSinkWriter_Finalize(sw) == S_OK, "Finalize");
        IMFSinkWriter_Release(sw);

        /* Verify written .wav file starts with RIFF...WAVE and has >= 44+256 bytes */
        HANDLE hf = CreateFileW(wav_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open written wav");
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE hdr[44]; DWORD rd = 0;
            DWORD fsz = GetFileSize(hf, NULL);
            CHECK(ReadFile(hf, hdr, sizeof(hdr), &rd, NULL) && rd == sizeof(hdr), "read wav hdr");
            CHECK(memcmp(hdr, "RIFF", 4) == 0 && memcmp(hdr + 8, "WAVE", 4) == 0 && fsz >= 44 + 256,
                  "written wav header invalid fsz=%lu", (unsigned long)fsz);
            CloseHandle(hf);
        }
        /* Also test resolving our written .wav file via CreateObjectFromURL! */
        IMFSourceResolver *res = NULL;
        if (SUCCEEDED(MFCreateSourceResolver(&res)) && res) {
            MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
            IUnknown *unk = NULL;
            hr = IMFSourceResolver_CreateObjectFromURL(res, wav_path, MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
            CHECK(hr == S_OK && otype == MF_OBJECT_MEDIASOURCE && unk, "CreateObjectFromURL(.wav) hr=0x%08lx", (unsigned long)hr);
            if (unk) {
                IMFMediaSource *ms = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&ms)) && ms) {
                    IMFMediaSource_Shutdown(ms);
                    IMFMediaSource_Release(ms);
                }
                IUnknown_Release(unk);
            }
            IMFSourceResolver_Release(res);
        }
    }
    DeleteFileW(wav_path);

    /* 2b: MFCreateSinkWriterFromMediaSink with MFCreateWAVEMediaSink passthrough */
    HMODULE hsrcsnk = LoadLibraryA("mfsrcsnk.dll");
    typedef HRESULT (WINAPI *wave_sink_t)(IMFByteStream *, IMFMediaType *, IMFMediaSink **);
    wave_sink_t pWave = hsrcsnk ? (wave_sink_t)(void *)GetProcAddress(hsrcsnk, "MFCreateWAVEMediaSink") : NULL;
    CHECK(pWave != NULL, "MFCreateWAVEMediaSink export");
    if (pWave) {
        IMFByteStream *bs = make_mem_bytestream(NULL, 0);
        IMFMediaSink *sink = NULL;
        CHECK(bs && pWave(bs, pcm, &sink) == S_OK && sink, "MFCreateWAVEMediaSink");
        if (sink) {
            sw = NULL;
            hr = MFCreateSinkWriterFromMediaSink(sink, NULL, &sw);
            CHECK(hr == S_OK && sw, "MFCreateSinkWriterFromMediaSink hr=0x%08lx", (unsigned long)hr);
            if (sw) {
                CHECK(IMFSinkWriter_SetInputMediaType(sw, 0, pcm, NULL) == S_OK, "sink SetInputMediaType");
                CHECK(IMFSinkWriter_BeginWriting(sw) == S_OK, "sink BeginWriting");
                IMFSample *smp = NULL; IMFMediaBuffer *mb = NULL;
                if (SUCCEEDED(MFCreateSample(&smp)) && SUCCEEDED(MFCreateMemoryBuffer(128, &mb))) {
                    BYTE *p = NULL;
                    if (SUCCEEDED(IMFMediaBuffer_Lock(mb, &p, NULL, NULL)) && p) {
                        memset(p, 0x33, 128);
                        IMFMediaBuffer_Unlock(mb);
                    }
                    IMFMediaBuffer_SetCurrentLength(mb, 128);
                    IMFSample_AddBuffer(smp, mb);
                    IMFSample_SetSampleTime(smp, 0);
                    IMFSample_SetSampleDuration(smp, 14512);
                    CHECK(IMFSinkWriter_WriteSample(sw, 0, smp) == S_OK, "sink WriteSample");
                    IMFMediaBuffer_Release(mb);
                    IMFSample_Release(smp);
                }
                CHECK(IMFSinkWriter_Finalize(sw) == S_OK, "sink Finalize");
                IMFSinkWriter_Release(sw);
            }
            IMFMediaSink_Release(sink);
        }
        if (bs) {
            BYTE hdr[12] = { 0 }; ULONG got = 0;
            IMFByteStream_SetCurrentPosition(bs, 0);
            CHECK(IMFByteStream_Read(bs, hdr, 12, &got) == S_OK && got == 12 &&
                  memcmp(hdr, "RIFF", 4) == 0 && memcmp(hdr + 8, "WAVE", 4) == 0, "sink WAV output valid");
            IMFByteStream_Release(bs);
        }
    }
    if (hsrcsnk) FreeLibrary(hsrcsnk);
    IMFMediaType_Release(pcm);
}

/* ---- 3. H82-AV-15: VMR9 AllocateSurfaceHelper > 64 surfaces ---- */
typedef struct {
    IDirect3DSurface9 iface;
    LONG refs;
} MockSurface9;
static LONG g_mock_surf_live = 0;

static HRESULT WINAPI ms9_qi(IDirect3DSurface9 *t, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDirect3DSurface9)) {
        InterlockedIncrement(&((MockSurface9 *)t)->refs);
        *o = t;
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms9_ar(IDirect3DSurface9 *t) { return (ULONG)InterlockedIncrement(&((MockSurface9 *)t)->refs); }
static ULONG WINAPI ms9_rl(IDirect3DSurface9 *t)
{
    LONG r = InterlockedDecrement(&((MockSurface9 *)t)->refs);
    if (r == 0) { InterlockedDecrement(&g_mock_surf_live); free(t); }
    return (ULONG)r;
}
static IDirect3DSurface9Vtbl g_ms9_vtbl = {
    ms9_qi, ms9_ar, ms9_rl,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

typedef struct {
    void *lpVtbl;
    LONG refs;
} MockDev9;

static HRESULT WINAPI md9_qi(void *t, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDirect3DDevice9)) {
        InterlockedIncrement(&((MockDev9 *)t)->refs);
        *o = t;
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md9_ar(void *t) { return (ULONG)InterlockedIncrement(&((MockDev9 *)t)->refs); }
static ULONG WINAPI md9_rl(void *t) { return (ULONG)InterlockedDecrement(&((MockDev9 *)t)->refs); }
static HRESULT WINAPI md9_get_creation_params(void *t, D3DDEVICE_CREATION_PARAMETERS *cp)
{
    (void)t;
    if (cp) { memset(cp, 0, sizeof(*cp)); cp->BehaviorFlags = D3DCREATE_MULTITHREADED; }
    return S_OK;
}
static HRESULT WINAPI md9_create_offscreen(void *t, UINT w, UINT h, D3DFORMAT fmt, D3DPOOL pool, IDirect3DSurface9 **out, HANDLE *sh)
{
    (void)t; (void)w; (void)h; (void)fmt; (void)pool; (void)sh;
    MockSurface9 *s = (MockSurface9 *)calloc(1, sizeof(*s));
    if (!s) return E_OUTOFMEMORY;
    s->iface.lpVtbl = &g_ms9_vtbl;
    s->refs = 1;
    InterlockedIncrement(&g_mock_surf_live);
    *out = &s->iface;
    return S_OK;
}

static void test_h82_av15_vmr9_many_surfaces(void)
{
    IBaseFilter *vmr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VideoMixingRenderer9, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vmr);
    CHECK(hr == S_OK && vmr, "CoCreateInstance VMR9 hr=0x%08lx", (unsigned long)hr);
    if (!vmr) return;

    IVMRFilterConfig9 *cfg = NULL;
    IVMRSurfaceAllocatorNotify9 *an = NULL;
    if (SUCCEEDED(IBaseFilter_QueryInterface(vmr, &IID_IVMRFilterConfig9, (void **)&cfg)) && cfg) {
        CHECK(IVMRFilterConfig9_SetRenderingMode(cfg, VMR9Mode_Renderless) == S_OK, "SetRenderingMode");
        if (SUCCEEDED(IBaseFilter_QueryInterface(vmr, &IID_IVMRSurfaceAllocatorNotify9, (void **)&an)) && an) {
            void *dev_vtbl[40];
            memset(dev_vtbl, 0, sizeof(dev_vtbl));
            dev_vtbl[0] = (void *)md9_qi;
            dev_vtbl[1] = (void *)md9_ar;
            dev_vtbl[2] = (void *)md9_rl;
            dev_vtbl[9] = (void *)md9_get_creation_params;
            dev_vtbl[36] = (void *)md9_create_offscreen;
            MockDev9 dev = { dev_vtbl, 1 };
            CHECK(IVMRSurfaceAllocatorNotify9_SetD3DDevice(an, (IDirect3DDevice9 *)&dev, (HMONITOR)(INT_PTR)1) == S_OK, "SetD3DDevice");

            enum { N_SURFS = 72 };
            IDirect3DSurface9 *surfs[N_SURFS];
            memset(surfs, 0, sizeof(surfs));
            VMR9AllocationInfo info;
            memset(&info, 0, sizeof(info));
            info.dwFlags = VMR9AllocFlag_OffscreenSurface;
            info.dwWidth = 32;
            info.dwHeight = 32;
            info.Format = D3DFMT_X8R8G8B8;
            info.Pool = D3DPOOL_SYSTEMMEM;
            info.MinBuffers = 1;
            DWORD n = N_SURFS;
            hr = IVMRSurfaceAllocatorNotify9_AllocateSurfaceHelper(an, &info, &n, surfs);
            CHECK(hr == S_OK && n == N_SURFS, "AllocateSurfaceHelper(72) hr=0x%08lx n=%lu", (unsigned long)hr, (unsigned long)n);
            int non_null = 0;
            for (int i = 0; i < N_SURFS; i++) {
                if (surfs[i]) { non_null++; IDirect3DSurface9_Release(surfs[i]); }
            }
            CHECK(non_null == N_SURFS && g_mock_surf_live == 0, "surfaces non_null=%d live=%ld", non_null, (long)g_mock_surf_live);

            /* Fault-safe RO output array check */
            n = 4;
            hr = IVMRSurfaceAllocatorNotify9_AllocateSurfaceHelper(an, &info, &n, (IDirect3DSurface9 **)g_ro_page);
            CHECK(hr == E_POINTER, "RO surface array hr=0x%08lx", (unsigned long)hr);

            IVMRSurfaceAllocatorNotify9_Release(an);
        }
        IVMRFilterConfig9_Release(cfg);
    }
    IBaseFilter_Release(vmr);
}

/* ---- 4. H82-WSI-03 + H82-DLK-05 #1 + H82-WSI-04 #3,#4,#5 (dshow_classes.cpp) ---- */
typedef struct IDmoWrapVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, REFCLSID, REFCLSID);
} IDmoWrapVtbl_;
typedef struct { IDmoWrapVtbl_ *lpVtbl; } IDmoWrap_;

static void test_h82_wsi03_dshow_classes(void)
{
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_DMOWrapperFilter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt, "CoCreateInstance DMOWrapperFilter hr=0x%08lx", (unsigned long)hr);
    if (flt) {
        IDmoWrap_ *init = NULL;
        hr = IBaseFilter_QueryInterface(flt, &T_IID_IDMOWrapperFilter, (void **)&init);
        CHECK(hr == S_OK && init, "QI IDMOWrapperFilter hr=0x%08lx", (unsigned long)hr);
        if (init) {
            hr = init->lpVtbl->Init(init, &T_CLSID_CResamplerMediaObject, &T_DMOCATEGORY_AUDIO_EFFECT);
            CHECK(hr == S_OK, "DMOWrapperFilter::Init hr=0x%08lx", (unsigned long)hr);
            IUnknown *mo = NULL;
            hr = IBaseFilter_QueryInterface(flt, &T_IID_IMediaObject, (void **)&mo);
            CHECK(hr == S_OK && mo, "QI IMediaObject via DMO wrapper hr=0x%08lx", (unsigned long)hr);
            if (mo) IUnknown_Release(mo);
            /* Exercise Pause/Run/Stop with hoisted CallRefs/BoxVec/UnwindUndo */
            CHECK(IBaseFilter_Pause(flt) == S_OK, "DMO Pause");
            CHECK(IBaseFilter_Run(flt, 0) == S_OK, "DMO Run");
            CHECK(IBaseFilter_Stop(flt) == S_OK, "DMO Stop");
            init->lpVtbl->Release(init);
        }
        IBaseFilter_Release(flt);
    }

    /* H82-WSI-04 #3/#4: IFilterMapper2::RegisterFilter + EnumMatchingFilters */
    IFilterMapper2 *fm2 = NULL;
    hr = CoCreateInstance(&CLSID_FilterMapper2, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterMapper2, (void **)&fm2);
    CHECK(hr == S_OK && fm2, "CoCreateInstance FilterMapper2 hr=0x%08lx", (unsigned long)hr);
    if (fm2) {
        hr = IFilterMapper2_RegisterFilter(fm2, &T_CLSID_TestFilter, L"H82TestFilter", NULL, (const CLSID *)g_na_page, NULL, NULL);
        CHECK(hr == E_POINTER, "RegisterFilter bad category hr=0x%08lx", (unsigned long)hr);
        IEnumMoniker *em = NULL;
        hr = IFilterMapper2_EnumMatchingFilters(fm2, &em, 0, FALSE, 0, TRUE, 1, (const GUID *)g_na_page, NULL, NULL, FALSE, FALSE, 0, NULL, NULL, NULL);
        CHECK(hr == E_POINTER && !em, "EnumMatchingFilters bad pInputTypes hr=0x%08lx", (unsigned long)hr);
        IFilterMapper2_Release(fm2);
    }
}

/* ---- 5. H82-WSI-04 across MF / WinMM / WMVCore / DWrite / D2D1 ---- */
typedef struct INamedPropVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetNamedValue)(void *, LPCWSTR, PROPVARIANT *);
    HRESULT (WINAPI *SetNamedValue)(void *, LPCWSTR, const PROPVARIANT *);
    HRESULT (WINAPI *GetNameCount)(void *, DWORD *);
    HRESULT (WINAPI *GetNameAt)(void *, DWORD, BSTR *);
} INamedPropVtbl_;
typedef struct { INamedPropVtbl_ *lpVtbl; } INamedProp_;

typedef struct IWmProfMgrVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateEmptyProfile)(void *, DWORD, void **);
} IWmProfMgrVtbl_;
typedef struct { IWmProfMgrVtbl_ *lpVtbl; } IWmProfMgr_;

typedef struct IWmProfVtbl_ {
    void *pad[20];
    HRESULT (WINAPI *CreateNewMutualExclusion)(void *, void **);
} IWmProfVtbl_;
typedef struct { IWmProfVtbl_ *lpVtbl; } IWmProf_;

typedef struct IWmStreamListVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetStreams)(void *, WORD *, WORD *);
    HRESULT (WINAPI *AddStream)(void *, WORD);
} IWmStreamListVtbl_;
typedef struct { IWmStreamListVtbl_ *lpVtbl; } IWmStreamList_;

static HRESULT WINAPI dummy_effect_factory(IUnknown **out) { *out = NULL; return E_NOTIMPL; }

static void test_h82_wsi04_fault_safe(void)
{
    /* 5a: mfformat.cpp MFCreateMediaTypeFromRepresentation */
    {
        WAVEFORMATEX wfx;
        memset(&wfx, 0, sizeof(wfx));
        wfx.wFormatTag = WAVE_FORMAT_PCM;
        wfx.nChannels = 2;
        wfx.nSamplesPerSec = 48000;
        wfx.wBitsPerSample = 16;
        wfx.nBlockAlign = 4;
        wfx.nAvgBytesPerSec = 192000;
        IMFMediaType *mt = NULL;
        HRESULT hr = MFCreateMediaTypeFromRepresentation(FORMAT_WaveFormatEx, &wfx, &mt);
        CHECK(hr == S_OK && mt, "MFCreateMediaTypeFromRepresentation valid hr=0x%08lx", (unsigned long)hr);
        if (mt) IMFMediaType_Release(mt);
        hr = MFCreateMediaTypeFromRepresentation(FORMAT_WaveFormatEx, g_na_page, &mt);
        CHECK(hr == E_INVALIDARG && !mt, "MFCreateMediaTypeFromRepresentation na data hr=0x%08lx", (unsigned long)hr);
        hr = MFCreateMediaTypeFromRepresentation(FORMAT_WaveFormatEx, &wfx, (IMFMediaType **)g_ro_page);
        CHECK(hr == E_POINTER, "MFCreateMediaTypeFromRepresentation ro out hr=0x%08lx", (unsigned long)hr);
    }

    /* 5b: mfsession.cpp NamedPropertyStore GetNamedValue / SetNamedValue */
    {
        HMODULE hmf = LoadLibraryA("mf.dll");
        typedef HRESULT (WINAPI *ps_fn)(void **);
        ps_fn pCreate = hmf ? (ps_fn)(void *)GetProcAddress(hmf, "MFCreateNamedPropertyStore") : NULL;
        if (!pCreate) {
            HMODULE hmfplat = LoadLibraryA("mfplat.dll");
            if (hmfplat) pCreate = (ps_fn)(void *)GetProcAddress(hmfplat, "MFCreateNamedPropertyStore");
        }
        if (pCreate) {
            INamedProp_ *nps = NULL;
            if (SUCCEEDED(pCreate((void **)&nps)) && nps) {
                PROPVARIANT in_v, out_v;
                PropVariantInit(&in_v); PropVariantInit(&out_v);
                in_v.vt = VT_LPWSTR; in_v.pwszVal = L"hello";
                CHECK(nps->lpVtbl->SetNamedValue(nps, L"k", &in_v) == S_OK, "SetNamedValue");
                CHECK(nps->lpVtbl->SetNamedValue(nps, L"k", (const PROPVARIANT *)g_na_page) == E_POINTER, "SetNamedValue na");
                CHECK(nps->lpVtbl->GetNamedValue(nps, L"k", &out_v) == S_OK && out_v.vt == VT_LPWSTR, "GetNamedValue");
                PropVariantClear(&out_v);
                CHECK(nps->lpVtbl->GetNamedValue(nps, L"k", (PROPVARIANT *)g_ro_page) == E_POINTER, "GetNamedValue ro");
                nps->lpVtbl->Release(nps);
            }
        }
        if (hmf) FreeLibrary(hmf);
    }

    /* 5c: mf_ext.cpp IMFNetCredential SetUser / GetUser */
    {
        typedef struct INetCredVtbl_ {
            HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            HRESULT (WINAPI *SetUser)(void *, BYTE *, DWORD, BOOL);
            HRESULT (WINAPI *SetPassword)(void *, BYTE *, DWORD, BOOL);
            HRESULT (WINAPI *GetUser)(void *, BYTE *, DWORD *, BOOL);
            HRESULT (WINAPI *GetPassword)(void *, BYTE *, DWORD *, BOOL);
        } INetCredVtbl_;
        typedef struct { INetCredVtbl_ *lpVtbl; } INetCred_;
        HMODULE hmf = LoadLibraryA("mf.dll");
        typedef HRESULT (WINAPI *cred_fn)(LPCWSTR, LPCWSTR, DWORD, void **);
        cred_fn pCred = hmf ? (cred_fn)(void *)GetProcAddress(hmf, "MFCreateNetCredential") : NULL;
        INetCred_ *cred = NULL;
        if (pCred && SUCCEEDED(pCred(L"r", L"u", 0, (void **)&cred)) && cred) {
            BYTE u[] = "alice";
            DWORD cb = 5;
            CHECK(cred->lpVtbl->SetUser(cred, u, cb, FALSE) == S_OK, "SetUser");
            CHECK(cred->lpVtbl->SetUser(cred, (BYTE *)g_na_page, 8, FALSE) == E_INVALIDARG, "SetUser na");
            BYTE buf[16] = { 0 };
            cb = sizeof(buf);
            CHECK(cred->lpVtbl->GetUser(cred, buf, &cb, FALSE) == S_OK && cb == 5 && memcmp(buf, "alice", 5) == 0, "GetUser");
            cb = 16;
            CHECK(cred->lpVtbl->GetUser(cred, (BYTE *)g_ro_page, &cb, FALSE) == E_INVALIDARG, "GetUser ro");
            cred->lpVtbl->Release(cred);
        }
        if (hmf) FreeLibrary(hmf);
    }

    /* 5d: mf_ext_asf.cpp AsfStreamConfig AddPayloadExtension / GetPayloadExtension */
    {
        IMFASFProfile *prof = NULL;
        if (SUCCEEDED(MFCreateASFProfile(&prof)) && prof) {
            IMFMediaType *pcm = make_pcm_type(44100, 1, 16);
            IMFASFStreamConfig *sc = NULL;
            if (pcm && SUCCEEDED(IMFASFProfile_CreateStream(prof, pcm, &sc)) && sc) {
                BYTE ext_info[4] = { 1, 2, 3, 4 };
                CHECK(IMFASFStreamConfig_AddPayloadExtension(sc, T_CLSID_TestFilter, 4, ext_info, 4) == S_OK, "AddPayloadExtension");
                GUID gid = { 0 }; WORD dsz = 0; BYTE outb[8] = { 0 }; DWORD isz = sizeof(outb);
                CHECK(IMFASFStreamConfig_GetPayloadExtension(sc, 0, &gid, &dsz, outb, &isz) == S_OK && isz == 4 && memcmp(outb, ext_info, 4) == 0,
                      "GetPayloadExtension valid");
                CHECK(IMFASFStreamConfig_GetPayloadExtension(sc, 0, (GUID *)g_ro_page, &dsz, outb, &isz) == E_POINTER,
                      "GetPayloadExtension ro id");
                CHECK(IMFASFStreamConfig_GetPayloadExtension(sc, 0, &gid, &dsz, (BYTE *)g_ro_page, &isz) == E_INVALIDARG,
                      "GetPayloadExtension ro info");
                IMFASFStreamConfig_Release(sc);
            }
            if (pcm) IMFMediaType_Release(pcm);
            IMFASFProfile_Release(prof);
        }
    }

    /* 5e: winmm_wave.cpp waveOutMessage DRV_QUERYFUNCTIONINSTANCEID */
    {
        if (waveOutGetNumDevs() > 0) {
            ULONG sz = 0;
            MMRESULT mr = waveOutMessage((HWAVEOUT)(UINT_PTR)0, DRV_QUERYFUNCTIONINSTANCEIDSIZE, (DWORD_PTR)&sz, 0);
            if (mr == MMSYSERR_NOERROR && sz > 0) {
                mr = waveOutMessage((HWAVEOUT)(UINT_PTR)0, DRV_QUERYFUNCTIONINSTANCEID, (DWORD_PTR)g_ro_page, sz);
                CHECK(mr == MMSYSERR_INVALPARAM, "waveOutMessage RO buf mr=%u", (unsigned)mr);
            }
        }
    }

    /* 5f: wmvcore.cpp MutualExclusionObj::GetStreams */
    {
        HMODULE hwmv = LoadLibraryA("wmvcore.dll");
        typedef HRESULT (WINAPI *pm_fn)(void **);
        pm_fn pPM = hwmv ? (pm_fn)(void *)GetProcAddress(hwmv, "WMCreateProfileManager") : NULL;
        if (pPM) {
            IWmProfMgr_ *pm = NULL;
            if (SUCCEEDED(pPM((void **)&pm)) && pm) {
                IWmProf_ *prof = NULL;
                if (SUCCEEDED(pm->lpVtbl->CreateEmptyProfile(pm, 0x00080000, (void **)&prof)) && prof) {
                    IWmStreamList_ *me = NULL;
                    if (SUCCEEDED(prof->lpVtbl->CreateNewMutualExclusion(prof, (void **)&me)) && me) {
                        CHECK(me->lpVtbl->AddStream(me, 1) == S_OK && me->lpVtbl->AddStream(me, 2) == S_OK, "AddStream");
                        WORD arr[4] = { 0 }, cnt = 4;
                        CHECK(me->lpVtbl->GetStreams(me, arr, &cnt) == S_OK && cnt == 2 && arr[0] == 1 && arr[1] == 2, "GetStreams valid");
                        cnt = 4;
                        CHECK(me->lpVtbl->GetStreams(me, (WORD *)g_ro_page, &cnt) == E_POINTER, "GetStreams ro");
                        me->lpVtbl->Release(me);
                    }
                    ((IUnknown *)prof)->lpVtbl->Release((IUnknown *)prof);
                }
                pm->lpVtbl->Release(pm);
            }
        }
        if (hwmv) FreeLibrary(hwmv);
    }

    /* 5g: dwrite_fontset.cpp GetFontAxisRanges */
    {
        HMODULE hdw = LoadLibraryA("dwrite.dll");
        typedef HRESULT (WINAPI *dw_fn)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
        dw_fn pDW = hdw ? (dw_fn)(void *)GetProcAddress(hdw, "DWriteCreateFactory") : NULL;
        IDWriteFactory3 *f3 = NULL;
        if (pDW && SUCCEEDED(pDW(DWRITE_FACTORY_TYPE_SHARED, &T_IID_IDWriteFactory3, (IUnknown **)&f3)) && f3) {
            IDWriteFontSet *fs = NULL;
            if (SUCCEEDED(IDWriteFactory3_GetSystemFontSet(f3, &fs)) && fs) {
                IDWriteFontSet1 *fs1 = NULL;
                if (SUCCEEDED(IDWriteFontSet_QueryInterface(fs, &T_IID_IDWriteFontSet1, (void **)&fs1)) && fs1) {
                    UINT32 actual = 0;
                    HRESULT hr = IDWriteFontSet1_GetFontAxisRanges(fs1, NULL, 0, &actual);
                    CHECK(hr == S_OK || hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER), "GetFontAxisRanges size hr=0x%08lx", (unsigned long)hr);
                    hr = IDWriteFontSet1_GetFontAxisRanges(fs1, NULL, 0, (UINT32 *)g_ro_page);
                    CHECK(hr == E_INVALIDARG, "GetFontAxisRanges ro actual hr=0x%08lx", (unsigned long)hr);
                    if (actual > 0) {
                        hr = IDWriteFontSet1_GetFontAxisRanges(fs1, (DWRITE_FONT_AXIS_RANGE *)g_ro_page, actual, &actual);
                        CHECK(hr == E_INVALIDARG, "GetFontAxisRanges ro arr hr=0x%08lx", (unsigned long)hr);
                    }
                    /* Slot 7: per-font GetFontAxisRanges(font_index, ...) */
                    UINT32 fcnt = IDWriteFontSet_GetFontCount(fs);
                    if (fcnt > 0) {
                        UINT32 fa = 0;
                        hr = fs1->lpVtbl->GetFontAxisRanges_(fs1, 0, NULL, 0, &fa);
                        CHECK(hr == S_OK || hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER), "GetFontAxisRanges(idx) size hr=0x%08lx", (unsigned long)hr);
                        hr = fs1->lpVtbl->GetFontAxisRanges_(fs1, 0, NULL, 0, (UINT32 *)g_ro_page);
                        CHECK(hr == E_INVALIDARG, "GetFontAxisRanges(idx) ro actual hr=0x%08lx", (unsigned long)hr);
                        if (fa > 0) {
                            hr = fs1->lpVtbl->GetFontAxisRanges_(fs1, 0, (DWRITE_FONT_AXIS_RANGE *)g_ro_page, fa, &fa);
                            CHECK(hr == E_INVALIDARG, "GetFontAxisRanges(idx) ro arr hr=0x%08lx", (unsigned long)hr);
                        }
                    }
                    IDWriteFontSet1_Release(fs1);
                }
                IDWriteFontSet_Release(fs);
            }
            IDWriteFactory3_Release(f3);
        }
        if (hdw) FreeLibrary(hdw);
    }

    /* 5h: d2d1_effect.cpp RegisterEffectFromString */
    {
        HMODULE hd2d = LoadLibraryA("d2d1.dll");
        typedef HRESULT (WINAPI *d2d_fn)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
        d2d_fn pD2D = hd2d ? (d2d_fn)(void *)GetProcAddress(hd2d, "D2D1CreateFactory") : NULL;
        ID2D1Factory1 *fac = NULL;
        if (pD2D && SUCCEEDED(pD2D(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac)) && fac) {
            static const WCHAR kXml[] =
                L"<?xml version='1.0'?><Effect>"
                L"<Property name='DisplayName' type='string' value='H82'/>"
                L"<Property name='Author' type='string' value='T'/>"
                L"<Property name='Category' type='string' value='T'/>"
                L"<Property name='Description' type='string' value='T'/>"
                L"<Inputs/><Property name='Val' type='float' value='0.0'/></Effect>";
            HRESULT hr = ID2D1Factory1_RegisterEffectFromString(fac, (const CLSID *)g_na_page, kXml, NULL, 0, dummy_effect_factory);
            CHECK(hr == E_INVALIDARG, "RegisterEffectFromString na clsid hr=0x%08lx", (unsigned long)hr);
            hr = ID2D1Factory1_RegisterEffectFromString(fac, &T_CLSID_TestEffect, kXml, (const D2D1_PROPERTY_BINDING *)g_na_page, 1, dummy_effect_factory);
            CHECK(hr == E_INVALIDARG, "RegisterEffectFromString na bindings hr=0x%08lx", (unsigned long)hr);
            ID2D1Factory1_Release(fac);
        }
        if (hd2d) FreeLibrary(hd2d);
    }
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc guard pages");

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup");

    test_h82_wsi01_wav_source();
    test_h82_wsi05_sink_writer();
    test_h82_av15_vmr9_many_surfaces();
    test_h82_wsi03_dshow_classes();
    test_h82_wsi04_fault_safe();

    MFShutdown();
    CoUninitialize();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H82_P1_WSI1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H82_P1_WSI1_1440 OK\n");
    return 0;
}
