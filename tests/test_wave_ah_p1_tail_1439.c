/*
 * Wave AH (Phase 1 tail) regression test:
 *   CWMADecMediaObject (WMAv2 decoder MFT) superframe trailing-frame parity:
 *   1. Single zero-padded WMAv2 superframe packet emits all nb_frames complete frames
 *      immediately (4 samples: 3x 8192B with MFT_OUTPUT_DATA_BUFFER_INCOMPLETE + 1x 4096B
 *      without INCOMPLETE, exact 100ns timestamps/durations) matching Win11 26100.
 *   2. Multi-packet continuity: feeding pkt1 after draining pkt0 skips the already-emitted
 *      4096B trailing frame cleanly (no duplicate frames, exact continuous timestamps).
 *   3. MFT_MESSAGE_COMMAND_FLUSH mid-stream resets peek/skip state so re-feeding pkt0 emits
 *      all 4 samples cleanly from ts=0; MFT_MESSAGE_COMMAND_DRAIN emits 0 duplicate frames.
 *   4. Short/oversized packets and non-zero-padded packets (potential bit-reservoir spill)
 *      are handled safely without triggering the zero-padded tail peek or corrupting state.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <mfapi.h>
#include <mftransform.h>
#include <mferror.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do {                                                   \
    if (!(cond)) {                                                                   \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++;                                                                    \
    }                                                                                \
} while (0)

static const GUID kCLSID_CWMADecMediaObject = { 0x2eeb4adf, 0x4578, 0x4d10, { 0xbc, 0xa7, 0xbb, 0x95, 0x5f, 0x56, 0x32, 0x0a } };

static IMFSample *make_sample(const BYTE *data, DWORD len, DWORD cap)
{
    IMFSample *s = NULL;
    IMFMediaBuffer *b = NULL;
    if (FAILED(MFCreateSample(&s)) || !s) return NULL;
    if (FAILED(MFCreateMemoryBuffer(cap, &b)) || !b) { IMFSample_Release(s); return NULL; }
    if (data && len) {
        BYTE *ptr = NULL;
        if (SUCCEEDED(IMFMediaBuffer_Lock(b, &ptr, NULL, NULL)) && ptr) {
            memcpy(ptr, data, len);
            IMFMediaBuffer_Unlock(b);
            IMFMediaBuffer_SetCurrentLength(b, len);
        }
    }
    IMFSample_AddBuffer(s, b);
    IMFMediaBuffer_Release(b);
    return s;
}

static HRESULT set_out_pcm_or_float(IMFTransform *mft, BOOL is_float)
{
    IMFMediaType *out_mt = NULL;
    HRESULT hr = MFCreateMediaType(&out_mt);
    if (FAILED(hr) || !out_mt) return hr;
    UINT32 bits = is_float ? 32u : 16u;
    UINT32 align = 2u * (bits / 8u);
    IMFMediaType_SetGUID(out_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(out_mt, &MF_MT_SUBTYPE, is_float ? &MFAudioFormat_Float : &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 22050);
    IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 22050u * align);
    IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, align);
    IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
    hr = IMFTransform_SetOutputType(mft, 0, out_mt, 0);
    IMFMediaType_Release(out_mt);
    return hr;
}

static HRESULT setup_wmadec(IMFTransform **out_mft, DWORD block_align)
{
    static const BYTE wma_ext[10] = { 0x00, 0x44, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x00, 0x00 };
    IMFTransform *mft = NULL;
    IMFMediaType *in_mt = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CWMADecMediaObject, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    if (FAILED(hr) || !mft) return hr;

    hr = MFCreateMediaType(&in_mt);
    if (FAILED(hr)) { IMFTransform_Release(mft); return hr; }
    IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFAudioFormat_WMAudioV8);
    IMFMediaType_SetBlob(in_mt, &MF_MT_USER_DATA, wma_ext, sizeof(wma_ext));
    IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 22050);
    IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 4000);
    IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, block_align);
    IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);

    hr = IMFTransform_SetInputType(mft, 0, in_mt, 0);
    IMFMediaType_Release(in_mt);
    if (FAILED(hr)) { IMFTransform_Release(mft); return hr; }

    hr = set_out_pcm_or_float(mft, FALSE);
    if (FAILED(hr)) { IMFTransform_Release(mft); return hr; }

    *out_mft = mft;
    return S_OK;
}

typedef struct DrainResult {
    int count;
    DWORD lens[16];
    DWORD statuses[16];
    LONGLONG times[16];
    LONGLONG durs[16];
    DWORD total_bytes;
    HRESULT end_hr;
    DWORD end_status;
} DrainResult;

static void pull_all(IMFTransform *mft, DrainResult *dr)
{
    memset(dr, 0, sizeof(*dr));
    for (;;) {
        IMFSample *os = make_sample(NULL, 0, 0x2000u);
        MFT_OUTPUT_DATA_BUFFER ob = { 0, os, 0, NULL };
        DWORD st = 0;
        HRESULT hr = IMFTransform_ProcessOutput(mft, 0, 1, &ob, &st);
        if (FAILED(hr)) {
            dr->end_hr = hr;
            dr->end_status = ob.dwStatus;
            IMFSample_Release(os);
            break;
        }
        if (dr->count < 16) {
            DWORD len = 0;
            LONGLONG t = -1, d = -1;
            IMFSample_GetTotalLength(os, &len);
            IMFSample_GetSampleTime(os, &t);
            IMFSample_GetSampleDuration(os, &d);
            dr->lens[dr->count] = len;
            dr->statuses[dr->count] = ob.dwStatus;
            dr->times[dr->count] = t;
            dr->durs[dr->count] = d;
            dr->total_bytes += len;
        }
        dr->count++;
        IMFSample_Release(os);
        if (dr->count >= 16) break;
    }
}

static void test_wmadec_superframe_tail(void)
{
    const DWORD BA = 64;
    BYTE pkt0[64], pkt1[64], pkt_unpadded[64], pkt_over[65];
    memset(pkt0, 0, sizeof(pkt0)); pkt0[0] = 0x09; /* seq=0, nb_frames=9 (zero-padded silent WMAv2 superframe) */
    memset(pkt1, 0, sizeof(pkt1)); pkt1[0] = 0x18; /* seq=1, nb_frames=8 */
    memcpy(pkt_unpadded, pkt0, sizeof(pkt0));
    pkt_unpadded[62] = 0x55; pkt_unpadded[63] = 0xAA; /* non-zero tail: must NOT trigger zero-padded tail peek */
    memset(pkt_over, 0, sizeof(pkt_over)); pkt_over[0] = 0x09;

    IMFTransform *mft = NULL;
    HRESULT hr = setup_wmadec(&mft, BA);
    CHECK(hr == S_OK && mft != NULL, "setup_wmadec failed hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !mft) return;

    /* Subtest 1: Short and oversized packets are ignored cleanly, then pkt0 emits 4 samples (28672B) */
    IMFSample *s_short = make_sample(pkt0, BA / 2, BA / 2);
    IMFSample *s_over  = make_sample(pkt_over, BA + 1, BA + 1);
    IMFSample *s_p0    = make_sample(pkt0, BA, BA);
    CHECK(IMFTransform_ProcessInput(mft, 0, s_short, 0) == S_OK, "short pkt ProcessInput");
    CHECK(IMFTransform_ProcessInput(mft, 0, s_over, 0) == S_OK, "oversized pkt ProcessInput");
    CHECK(IMFTransform_ProcessInput(mft, 0, s_p0, 0) == S_OK, "pkt0 ProcessInput");
    IMFSample_Release(s_short);
    IMFSample_Release(s_over);
    IMFSample_Release(s_p0);

    DrainResult dr0;
    pull_all(mft, &dr0);
    CHECK(dr0.end_hr == MF_E_TRANSFORM_NEED_MORE_INPUT, "pkt0 end_hr=%#lx", (unsigned long)dr0.end_hr);
    CHECK(dr0.end_status == 0, "pkt0 end_status=%#lx", (unsigned long)dr0.end_status);
    CHECK(dr0.count == 4, "pkt0 sample count=%d expected 4", dr0.count);
    CHECK(dr0.total_bytes == 28672u, "pkt0 total_bytes=%lu expected 28672", (unsigned long)dr0.total_bytes);
    if (dr0.count == 4) {
        CHECK(dr0.lens[0] == 8192u && dr0.lens[1] == 8192u && dr0.lens[2] == 8192u && dr0.lens[3] == 4096u,
              "pkt0 lens=%lu,%lu,%lu,%lu", (unsigned long)dr0.lens[0], (unsigned long)dr0.lens[1],
              (unsigned long)dr0.lens[2], (unsigned long)dr0.lens[3]);
        CHECK(dr0.statuses[0] == MFT_OUTPUT_DATA_BUFFER_INCOMPLETE &&
              dr0.statuses[1] == MFT_OUTPUT_DATA_BUFFER_INCOMPLETE &&
              dr0.statuses[2] == MFT_OUTPUT_DATA_BUFFER_INCOMPLETE &&
              dr0.statuses[3] == 0u,
              "pkt0 statuses=%#lx,%#lx,%#lx,%#lx", (unsigned long)dr0.statuses[0], (unsigned long)dr0.statuses[1],
              (unsigned long)dr0.statuses[2], (unsigned long)dr0.statuses[3]);
        CHECK(dr0.times[0] == 0 && dr0.durs[0] == 928798 &&
              dr0.times[1] == 928798 && dr0.durs[1] == 928798 &&
              dr0.times[2] == 1857596 && dr0.durs[2] == 928798 &&
              dr0.times[3] == 2786394 && dr0.durs[3] == 464399,
              "pkt0 ts/dur mismatch: (%lld,%lld) (%lld,%lld) (%lld,%lld) (%lld,%lld)",
              (long long)dr0.times[0], (long long)dr0.durs[0], (long long)dr0.times[1], (long long)dr0.durs[1],
              (long long)dr0.times[2], (long long)dr0.durs[2], (long long)dr0.times[3], (long long)dr0.durs[3]);
    }

    /* Subtest 2: Multi-packet continuity — pkt1 skips already-emitted 4096B tail (no dup frames, exact ts) */
    IMFSample *s_p1 = make_sample(pkt1, BA, BA);
    CHECK(IMFTransform_ProcessInput(mft, 0, s_p1, 0) == S_OK, "pkt1 ProcessInput");
    IMFSample_Release(s_p1);

    DrainResult dr1;
    pull_all(mft, &dr1);
    CHECK(dr1.end_hr == MF_E_TRANSFORM_NEED_MORE_INPUT, "pkt1 end_hr=%#lx", (unsigned long)dr1.end_hr);
    CHECK(dr1.count == 4, "pkt1 sample count=%d expected 4 (not 5 dup)", dr1.count);
    CHECK(dr1.total_bytes == 28672u, "pkt1 total_bytes=%lu expected 28672", (unsigned long)dr1.total_bytes);
    if (dr1.count == 4) {
        CHECK(dr1.times[0] == 3250793, "pkt1 ts[0]=%lld expected 3250793", (long long)dr1.times[0]);
        CHECK(dr1.statuses[2] == MFT_OUTPUT_DATA_BUFFER_INCOMPLETE && dr1.statuses[3] == 0u,
              "pkt1 statuses[2..3]=%#lx,%#lx", (unsigned long)dr1.statuses[2], (unsigned long)dr1.statuses[3]);
    }

    /* Subtest 3: Mid-stream FLUSH resets peek/skip state, then pkt0 + DRAIN emits 0 duplicate drain frames */
    CHECK(IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_FLUSH, 0) == S_OK, "FLUSH");
    s_p0 = make_sample(pkt0, BA, BA);
    CHECK(IMFTransform_ProcessInput(mft, 0, s_p0, 0) == S_OK, "pkt0 after flush");
    IMFSample_Release(s_p0);

    {
        IMFSample *os = make_sample(NULL, 0, 0x2000u);
        MFT_OUTPUT_DATA_BUFFER ob = { 0, os, 0, NULL };
        DWORD st = 0;
        CHECK(IMFTransform_ProcessOutput(mft, 0, 1, &ob, &st) == S_OK, "mid-stream pull");
        IMFSample_Release(os);
    }
    CHECK(IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_FLUSH, 0) == S_OK, "mid-stream FLUSH");

    s_p0 = make_sample(pkt0, BA, BA);
    CHECK(IMFTransform_ProcessInput(mft, 0, s_p0, 0) == S_OK, "pkt0 after mid-stream flush");
    IMFSample_Release(s_p0);

    DrainResult dr_fl;
    pull_all(mft, &dr_fl);
    CHECK(dr_fl.count == 4 && dr_fl.total_bytes == 28672u && dr_fl.times[0] == 0,
          "post-flush count=%d bytes=%lu ts0=%lld", dr_fl.count, (unsigned long)dr_fl.total_bytes, (long long)dr_fl.times[0]);

    CHECK(IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_DRAIN, 0) == S_OK, "DRAIN");
    DrainResult dr_drain;
    pull_all(mft, &dr_drain);
    CHECK(dr_drain.count == 0 && dr_drain.end_hr == MF_E_TRANSFORM_NEED_MORE_INPUT,
          "drain after pkt0 should emit 0 dup samples, got count=%d hr=%#lx",
          dr_drain.count, (unsigned long)dr_drain.end_hr);

    /* Subtest 4 (Finding 1): Fresh pkt0 directly after DRAIN without FLUSH emits all 4 samples / 28672B from ts=0 */
    s_p0 = make_sample(pkt0, BA, BA);
    CHECK(IMFTransform_ProcessInput(mft, 0, s_p0, 0) == S_OK, "pkt0 after DRAIN without FLUSH");
    IMFSample_Release(s_p0);

    DrainResult dr_after_drain;
    pull_all(mft, &dr_after_drain);
    CHECK(dr_after_drain.count == 4 && dr_after_drain.total_bytes == 28672u && dr_after_drain.times[0] == 0,
          "post-DRAIN without FLUSH count=%d bytes=%lu ts0=%lld (expect 4 / 28672 / 0)",
          dr_after_drain.count, (unsigned long)dr_after_drain.total_bytes, (long long)dr_after_drain.times[0]);

    /* Subtest 5 (Finding 2): Mid-stream SetOutputType PCM16 -> Float32 between pkt0 and pkt1 */
    CHECK(set_out_pcm_or_float(mft, TRUE) == S_OK, "SetOutputType PCM16->Float32");
    s_p1 = make_sample(pkt1, BA, BA);
    CHECK(IMFTransform_ProcessInput(mft, 0, s_p1, 0) == S_OK, "pkt1 after PCM16->Float32");
    IMFSample_Release(s_p1);

    DrainResult dr_p2f;
    pull_all(mft, &dr_p2f);
    CHECK(dr_p2f.count == 7 && dr_p2f.total_bytes == 57344u && dr_p2f.times[0] == 0,
          "PCM16->Float32 pkt1 count=%d bytes=%lu ts0=%lld (expect 7 / 57344 / 0)",
          dr_p2f.count, (unsigned long)dr_p2f.total_bytes, (long long)dr_p2f.times[0]);

    /* Subtest 6 (Finding 2): Mid-stream SetOutputType Float32 -> PCM16 between pkt0 and pkt1 */
    CHECK(IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_FLUSH, 0) == S_OK, "FLUSH before Float32->PCM16");
    s_p0 = make_sample(pkt0, BA, BA);
    CHECK(IMFTransform_ProcessInput(mft, 0, s_p0, 0) == S_OK, "pkt0 in Float32");
    IMFSample_Release(s_p0);

    DrainResult dr_f0;
    pull_all(mft, &dr_f0);
    CHECK(dr_f0.count == 7 && dr_f0.total_bytes == 57344u,
          "Float32 pkt0 count=%d bytes=%lu (expect 7 / 57344)", dr_f0.count, (unsigned long)dr_f0.total_bytes);

    CHECK(set_out_pcm_or_float(mft, FALSE) == S_OK, "SetOutputType Float32->PCM16");
    s_p1 = make_sample(pkt1, BA, BA);
    CHECK(IMFTransform_ProcessInput(mft, 0, s_p1, 0) == S_OK, "pkt1 after Float32->PCM16");
    IMFSample_Release(s_p1);

    DrainResult dr_f2p;
    pull_all(mft, &dr_f2p);
    CHECK(dr_f2p.count == 4 && dr_f2p.total_bytes == 28672u && dr_f2p.times[0] == 0,
          "Float32->PCM16 pkt1 count=%d bytes=%lu ts0=%lld (expect 4 / 28672 / 0)",
          dr_f2p.count, (unsigned long)dr_f2p.total_bytes, (long long)dr_f2p.times[0]);

    /* Subtest 7 (Finding 3): Explicit non-contiguous SampleTime (50000000) on pkt1 preserved on output */
    CHECK(IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_FLUSH, 0) == S_OK, "FLUSH before explicit ts");
    s_p0 = make_sample(pkt0, BA, BA);
    CHECK(IMFTransform_ProcessInput(mft, 0, s_p0, 0) == S_OK, "pkt0 before explicit ts pkt1");
    IMFSample_Release(s_p0);
    pull_all(mft, &dr0);
    CHECK(dr0.count == 4 && dr0.total_bytes == 28672u, "pkt0 before explicit ts");

    s_p1 = make_sample(pkt1, BA, BA);
    IMFSample_SetSampleTime(s_p1, 50000000LL);
    CHECK(IMFTransform_ProcessInput(mft, 0, s_p1, 0) == S_OK, "pkt1 with explicit SampleTime");
    IMFSample_Release(s_p1);

    DrainResult dr_ts;
    pull_all(mft, &dr_ts);
    CHECK(dr_ts.count == 4 && dr_ts.total_bytes == 28672u,
          "explicit-ts pkt1 count=%d bytes=%lu (expect 4 / 28672)", dr_ts.count, (unsigned long)dr_ts.total_bytes);
    if (dr_ts.count == 4) {
        CHECK(dr_ts.times[0] == 50000000LL && dr_ts.times[1] == 50000000LL + 928798LL &&
              dr_ts.times[2] == 50000000LL + 1857596LL && dr_ts.times[3] == 50000000LL + 2786394LL,
              "explicit-ts pkt1 times=%lld,%lld,%lld,%lld",
              (long long)dr_ts.times[0], (long long)dr_ts.times[1],
              (long long)dr_ts.times[2], (long long)dr_ts.times[3]);
    }

    /* Subtest 8: Non-zero-padded tail does NOT trigger zero-padded tail peek (emits 3 samples = 24576B) */
    CHECK(IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_FLUSH, 0) == S_OK, "FLUSH before unpadded");
    IMFSample *s_unp = make_sample(pkt_unpadded, BA, BA);
    CHECK(IMFTransform_ProcessInput(mft, 0, s_unp, 0) == S_OK, "unpadded pkt0 ProcessInput");
    IMFSample_Release(s_unp);

    DrainResult dr_unp;
    pull_all(mft, &dr_unp);
    CHECK(dr_unp.count == 3 && dr_unp.total_bytes == 24576u,
          "unpadded pkt0 count=%d bytes=%lu expected 3 / 24576",
          dr_unp.count, (unsigned long)dr_unp.total_bytes);

    IMFTransform_Release(mft);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup");

    test_wmadec_superframe_tail();

    MFShutdown();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_AH_P1_TAIL_1439 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_AH_P1_TAIL_1439 OK\n");
    return 0;
}
