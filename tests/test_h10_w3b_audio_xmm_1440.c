/* Regression test for Hunt-10 Wave 3B (H10M-7):
 *   - WASAPI IAudioCaptureClient (GetBuffer/ReleaseBuffer/GetNextPacketSize), IAudioClock (GetPosition/GetFrequency/GetCharacteristics),
 *     IAudioClock2 (GetDevicePosition), IAudioRenderClient (GetBuffer/ReleaseBuffer), and IAudioClient::GetCurrentPadding
 *     (preserving DEADLOCK-WASAPI-CAP-SPIN packet-aligned capture padding)
 *   - DirectSound IDirectSoundBuffer8 hot methods under DsLock + inline/overflow Lock regions + deferred recalc + contention
 *   - HID HidP_* 1000 Hz report-parsing, zero-fill (<=256B inline & >256B cold), scan-code translation, and bad-pointer probes
 *   - x64 XMM6-15 callee-saved preservation across every refactored hot path (dual-arch functional parity on x64 and i386)
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <dsound.h>
#include <mediaobj.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL (%s:%d): ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

#ifdef __x86_64__
static __attribute__((noinline)) int check_xmm6_15_preserved(void (*fn)(void *), void *ctx)
{
    uint64_t want[20], got[20];
    for (int i = 0; i < 20; i++) want[i] = 0x1122334455667788ULL ^ ((uint64_t)(i + 1) * 0x0101010101010101ULL);
    __asm__ __volatile__(
        "movdqu   0(%0), %%xmm6\n\t"
        "movdqu  16(%0), %%xmm7\n\t"
        "movdqu  32(%0), %%xmm8\n\t"
        "movdqu  48(%0), %%xmm9\n\t"
        "movdqu  64(%0), %%xmm10\n\t"
        "movdqu  80(%0), %%xmm11\n\t"
        "movdqu  96(%0), %%xmm12\n\t"
        "movdqu 112(%0), %%xmm13\n\t"
        "movdqu 128(%0), %%xmm14\n\t"
        "movdqu 144(%0), %%xmm15\n\t"
        "movq %2, %%rcx\n\t"
        "subq $32, %%rsp\n\t"
        "call *%3\n\t"
        "addq $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%1)\n\t"
        "movdqu %%xmm7,   16(%1)\n\t"
        "movdqu %%xmm8,   32(%1)\n\t"
        "movdqu %%xmm9,   48(%1)\n\t"
        "movdqu %%xmm10,  64(%1)\n\t"
        "movdqu %%xmm11,  80(%1)\n\t"
        "movdqu %%xmm12,  96(%1)\n\t"
        "movdqu %%xmm13, 112(%1)\n\t"
        "movdqu %%xmm14, 128(%1)\n\t"
        "movdqu %%xmm15, 144(%1)\n\t"
        :
        : "r"(want), "r"(got), "r"(ctx), "r"(fn)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "memory"
    );
    return memcmp(want, got, sizeof want) == 0;
}
#else
static int check_xmm6_15_preserved(void (*fn)(void *), void *ctx) { fn(ctx); return 1; }
#endif

#define XMM_CALL(tag, stmt) do { (void)(tag); stmt; } while (0)

/* ================================================================ 1. WASAPI CaptureClient + Clock/Clock2 + RenderClient */

static void test_wasapi_hot(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en, "WASAPI: CoCreateInstance MMDeviceEnumerator hr=0x%lx", (unsigned long)hr);
    if (!en) return;

    /* --- 1a. Render stream + Clock + Clock2 --- */
    IMMDevice *spk = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eMultimedia, &spk);
    CHECK(hr == S_OK && spk, "WASAPI: GetDefaultAudioEndpoint(eRender) hr=0x%lx", (unsigned long)hr);
    if (spk) {
        IAudioClient *ac = NULL;
        hr = IMMDevice_Activate(spk, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
        CHECK(hr == S_OK && ac, "WASAPI: Activate render hr=0x%lx", (unsigned long)hr);
        if (ac) {
            WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
            hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 200000, 0, &wf, NULL);
            CHECK(hr == S_OK, "WASAPI: render Initialize hr=0x%lx", (unsigned long)hr);
            IAudioRenderClient *rc = NULL;
            IAudioClock *clk = NULL;
            IAudioClock2 *clk2 = NULL;
            UINT32 bufsize = 0, pad = 0;
            CHECK(IAudioClient_GetBufferSize(ac, &bufsize) == S_OK && bufsize >= 480, "WASAPI: render GetBufferSize=%u", bufsize);
            CHECK(IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc) == S_OK && rc, "WASAPI: GetService RenderClient");
            CHECK(IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&clk) == S_OK && clk, "WASAPI: GetService Clock");
            if (clk)
                CHECK(IAudioClock_QueryInterface(clk, &IID_IAudioClock2, (void **)&clk2) == S_OK && clk2, "WASAPI: QI Clock2");

            if (rc && clk && clk2) {
                UINT64 freq = 0, pos1 = 0, qpc1 = 0, pos2 = 0, qpc2 = 0, dpos1 = 0, dqpc1 = 0;
                DWORD ch = 0;
                XMM_CALL("Clock::GetFrequency", hr = IAudioClock_GetFrequency(clk, &freq));
                CHECK(hr == S_OK && freq == (UINT64)48000 * 8, "WASAPI: Clock::GetFrequency hr=0x%lx freq=%llu",
                      (unsigned long)hr, (unsigned long long)freq);
                XMM_CALL("Clock::GetCharacteristics", hr = IAudioClock_GetCharacteristics(clk, &ch));
                CHECK(hr == S_OK && ch == 1, "WASAPI: Clock::GetCharacteristics hr=0x%lx ch=%lu", (unsigned long)hr, (unsigned long)ch);
                XMM_CALL("Clock::GetPosition(NULL)", hr = IAudioClock_GetPosition(clk, NULL, NULL));
                CHECK(hr == E_POINTER, "WASAPI: Clock::GetPosition(NULL) hr=0x%lx", (unsigned long)hr);
                XMM_CALL("Clock2::GetDevicePosition(NULL)", hr = IAudioClock2_GetDevicePosition(clk2, NULL, NULL));
                CHECK(hr == E_POINTER, "WASAPI: Clock2::GetDevicePosition(NULL) hr=0x%lx", (unsigned long)hr);

                /* Write across multiple wrap-arounds of the ring buffer */
                CHECK(IAudioClient_Start(ac) == S_OK, "WASAPI: render Start");
                for (int i = 0; i < 6; i++) {
                    XMM_CALL("AudioClient::GetCurrentPadding", hr = IAudioClient_GetCurrentPadding(ac, &pad));
                    CHECK(hr == S_OK && pad <= bufsize, "WASAPI: render pad=%u buf=%u", pad, bufsize);
                    UINT32 avail = bufsize - pad;
                    UINT32 chunk = avail > 400 ? 400 : avail;
                    if (chunk > 0) {
                        BYTE *p = NULL;
                        XMM_CALL("RenderClient::GetBuffer", hr = IAudioRenderClient_GetBuffer(rc, chunk, &p));
                        CHECK(hr == S_OK && p != NULL, "WASAPI: render GetBuffer(%u) hr=0x%lx", chunk, (unsigned long)hr);
                        if (hr == S_OK) {
                            memset(p, 0, (size_t)chunk * 8);
                            XMM_CALL("RenderClient::ReleaseBuffer", hr = IAudioRenderClient_ReleaseBuffer(rc, chunk, (i & 1) ? AUDCLNT_BUFFERFLAGS_SILENT : 0));
                            CHECK(hr == S_OK, "WASAPI: render ReleaseBuffer hr=0x%lx", (unsigned long)hr);
                        }
                    }
                    XMM_CALL("Clock::GetPosition", hr = IAudioClock_GetPosition(clk, &pos1, &qpc1));
                    CHECK(hr == S_OK && qpc1 != 0, "WASAPI: Clock::GetPosition hr=0x%lx qpc=%llu",
                          (unsigned long)hr, (unsigned long long)qpc1);
                    XMM_CALL("Clock2::GetDevicePosition", hr = IAudioClock2_GetDevicePosition(clk2, &dpos1, &dqpc1));
                    CHECK(hr == S_OK && dqpc1 >= qpc1 && dpos1 * 8 >= pos1,
                          "WASAPI: Clock2::GetDevicePosition hr=0x%lx dpos=%llu pos=%llu",
                          (unsigned long)hr, (unsigned long long)dpos1, (unsigned long long)pos1);
                }
                Sleep(30);
                XMM_CALL("Clock::GetPosition(2)", hr = IAudioClock_GetPosition(clk, &pos2, &qpc2));
                CHECK(hr == S_OK && pos2 >= pos1 && qpc2 >= qpc1, "WASAPI: Clock monotonic pos2=%llu pos1=%llu",
                      (unsigned long long)pos2, (unsigned long long)pos1);
                CHECK(IAudioClient_Stop(ac) == S_OK, "WASAPI: render Stop");
            }
            if (clk2) IAudioClock2_Release(clk2);
            if (clk) IAudioClock_Release(clk);
            if (rc) IAudioRenderClient_Release(rc);
            IAudioClient_Release(ac);
        }
        IMMDevice_Release(spk);
    }

    /* --- 1b. Capture stream: GetNextPacketSize / GetBuffer / ReleaseBuffer / Clock + wrap-around --- */
    IMMDevice *mic = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eCapture, eMultimedia, &mic);
    CHECK(hr == S_OK && mic, "WASAPI: GetDefaultAudioEndpoint(eCapture) hr=0x%lx", (unsigned long)hr);
    if (mic) {
        IAudioClient *ac = NULL;
        hr = IMMDevice_Activate(mic, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
        CHECK(hr == S_OK && ac, "WASAPI: Activate capture hr=0x%lx", (unsigned long)hr);
        if (ac) {
            WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
            hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 200000, 0, &wf, NULL);
            CHECK(hr == S_OK, "WASAPI: capture Initialize hr=0x%lx", (unsigned long)hr);
            IAudioCaptureClient *cc = NULL;
            IAudioClock *clk = NULL;
            CHECK(IAudioClient_GetService(ac, &IID_IAudioCaptureClient, (void **)&cc) == S_OK && cc, "WASAPI: GetService CaptureClient");
            CHECK(IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&clk) == S_OK && clk, "WASAPI: capture GetService Clock");
            if (cc && clk) {
                BYTE *data = (BYTE *)1;
                UINT32 frames = 777, next = 999, pad = 999;
                DWORD flags = 0;
                UINT64 devpos = 0, qpcpos = 0;

                /* Error-path parity */
                XMM_CALL("Capture::GetBuffer(E_POINTER)", hr = IAudioCaptureClient_GetBuffer(cc, &data, NULL, &flags, NULL, NULL));
                CHECK(hr == E_POINTER && data == NULL, "WASAPI: cap E_POINTER hr=0x%lx data=%p", (unsigned long)hr, data);
                XMM_CALL("Capture::GetNextPacketSize(E_POINTER)", hr = IAudioCaptureClient_GetNextPacketSize(cc, NULL));
                CHECK(hr == E_POINTER, "WASAPI: cap GetNextPacketSize(NULL) hr=0x%lx", (unsigned long)hr);

                /* Empty before Start */
                XMM_CALL("Capture::GetNextPacketSize(0)", hr = IAudioCaptureClient_GetNextPacketSize(cc, &next));
                CHECK(hr == S_OK && next == 0, "WASAPI: cap pre-Start next=%u", next);
                XMM_CALL("Capture::GetBuffer(EMPTY)", hr = IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, &devpos, &qpcpos));
                CHECK(hr == AUDCLNT_S_BUFFER_EMPTY && frames == 0 && data == NULL, "WASAPI: cap EMPTY hr=0x%lx frames=%u", (unsigned long)hr, frames);

                CHECK(IAudioClient_Start(ac) == S_OK, "WASAPI: capture Start");
                int got_pkts = 0;
                int checked_ooo = 0;
                for (int tries = 0; tries < 60 && got_pkts < 6; tries++) {
                    XMM_CALL("Capture::GetCurrentPadding", hr = IAudioClient_GetCurrentPadding(ac, &pad));
                    CHECK(hr == S_OK, "WASAPI: cap GetCurrentPadding hr=0x%lx", (unsigned long)hr);
                    XMM_CALL("Capture::GetNextPacketSize", hr = IAudioCaptureClient_GetNextPacketSize(cc, &next));
                    CHECK(hr == S_OK, "WASAPI: cap GetNextPacketSize hr=0x%lx", (unsigned long)hr);
                    if (pad == 0) {
                        CHECK(next == 0, "WASAPI: cap pad==0 must imply next==0 (got %u)", next);
                        Sleep(8);
                        continue;
                    }
                    CHECK(next > 0 && (pad % next) == 0, "WASAPI: cap pad=%u not multiple of pkt=%u", pad, next);
                    XMM_CALL("Capture::GetBuffer", hr = IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, &devpos, &qpcpos));
                    CHECK(hr == S_OK && data != NULL && frames == next, "WASAPI: cap GetBuffer hr=0x%lx frames=%u next=%u",
                          (unsigned long)hr, frames, next);
                    if (hr == S_OK) {
                        if (!checked_ooo) {
                            checked_ooo = 1;
                            /* Double GetBuffer must return OUT_OF_ORDER leaving *frames untouched */
                            UINT32 sentinel = 0x12345678u;
                            BYTE *d2 = (BYTE *)1;
                            XMM_CALL("Capture::GetBuffer(OOO)", hr = IAudioCaptureClient_GetBuffer(cc, &d2, &sentinel, &flags, NULL, NULL));
                            CHECK(hr == AUDCLNT_E_OUT_OF_ORDER && d2 == NULL && sentinel == 0x12345678u,
                                  "WASAPI: cap OOO hr=0x%lx sentinel=0x%x", (unsigned long)hr, sentinel);
                            /* Invalid size release */
                            XMM_CALL("Capture::ReleaseBuffer(BAD)", hr = IAudioCaptureClient_ReleaseBuffer(cc, frames + 1));
                            CHECK(hr == AUDCLNT_E_INVALID_SIZE, "WASAPI: cap ReleaseBuffer bad size hr=0x%lx", (unsigned long)hr);
                            /* Zero-frame release keeps packet */
                            XMM_CALL("Capture::ReleaseBuffer(0)", hr = IAudioCaptureClient_ReleaseBuffer(cc, 0));
                            CHECK(hr == S_OK, "WASAPI: cap ReleaseBuffer(0) hr=0x%lx", (unsigned long)hr);
                            XMM_CALL("Capture::GetBuffer(reopen)", hr = IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, &devpos, &qpcpos));
                            CHECK(hr == S_OK && frames == next, "WASAPI: cap reopen hr=0x%lx", (unsigned long)hr);
                        }
                        XMM_CALL("Capture::ReleaseBuffer", hr = IAudioCaptureClient_ReleaseBuffer(cc, frames));
                        CHECK(hr == S_OK, "WASAPI: cap ReleaseBuffer hr=0x%lx", (unsigned long)hr);
                        got_pkts++;
                    }
                    UINT64 cpos = 0, cqpc = 0;
                    XMM_CALL("Capture::Clock::GetPosition", hr = IAudioClock_GetPosition(clk, &cpos, &cqpc));
                    CHECK(hr == S_OK && cqpc != 0, "WASAPI: cap Clock::GetPosition hr=0x%lx", (unsigned long)hr);
                }
                CHECK(got_pkts >= 6, "WASAPI: capture got only %d packets (wanted >=6)", got_pkts);
                CHECK(IAudioClient_Stop(ac) == S_OK, "WASAPI: capture Stop");
            }
            if (clk) IAudioClock_Release(clk);
            if (cc) IAudioCaptureClient_Release(cc);
            IAudioClient_Release(ac);
        }
        IMMDevice_Release(mic);
    }
    IMMDeviceEnumerator_Release(en);
}

/* ================================================================ 2. DirectSound hot buffer ops + DsLock contention + overflow regions */

typedef HRESULT (WINAPI *pDirectSoundCreate8)(LPCGUID, LPDIRECTSOUND8 *, LPUNKNOWN);

DEFINE_GUID(CLSID_H10RecalcFx, 0xd5001440, 0x3b77, 0x4a10, 0x91, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08);
static IDirectSoundBuffer *g_recalc_tgt = NULL;
static HANDLE g_recalc_done = NULL;
static volatile LONG g_recalc_calls = 0;
static volatile DWORD g_recalc_wc0 = 0, g_recalc_wc1 = 0;
static volatile HRESULT g_recalc_setfreq_hr = E_FAIL;

static ULONG   WINAPI rfx_ref(void *p) { (void)p; return 2; }
static HRESULT WINAPI rfx_set_type(void *p, DWORD i, const void *mt, DWORD f) { (void)p; (void)i; (void)mt; (void)f; return S_OK; }
static HRESULT WINAPI rfx_discont(void *p, DWORD i) { (void)p; (void)i; return S_OK; }
static HRESULT WINAPI rfx_lock_srv(void *p, BOOL l) { (void)p; (void)l; return S_OK; }
static HRESULT WINAPI rfx_process(void *p, ULONG n, BYTE *d, LONGLONG t, DWORD f)
{
    (void)p; (void)n; (void)d; (void)t; (void)f;
    LONG call = InterlockedIncrement(&g_recalc_calls);
    if (call == 1 && g_recalc_tgt) {
        DWORD wc = 0;
        IDirectSoundBuffer_GetCurrentPosition(g_recalc_tgt, NULL, &wc);
        g_recalc_wc0 = wc;
        g_recalc_setfreq_hr = IDirectSoundBuffer_SetFrequency(g_recalc_tgt, 192000);
    } else if (call == 2 && g_recalc_tgt) {
        DWORD wc = 0;
        IDirectSoundBuffer_GetCurrentPosition(g_recalc_tgt, NULL, &wc);
        g_recalc_wc1 = wc;
        if (g_recalc_done) SetEvent(g_recalc_done);
    }
    return S_OK;
}
static HRESULT WINAPI rfx_qi(void *p, REFIID iid, void **out);
static HRESULT WINAPI rfx_create(void *p, IUnknown *o, REFIID iid, void **out) { (void)o; return rfx_qi(p, iid, out); }
static void *const rfx_mo[24] = {
    [0] = (void *)rfx_qi, [1] = (void *)rfx_ref, [2] = (void *)rfx_ref,
    [8] = (void *)rfx_set_type, [9] = (void *)rfx_set_type, [17] = (void *)rfx_discont
};
static void *const rfx_ip[6] = { (void *)rfx_qi, (void *)rfx_ref, (void *)rfx_ref, (void *)rfx_process };
static void *const rfx_cf[5] = { (void *)rfx_qi, (void *)rfx_ref, (void *)rfx_ref, (void *)rfx_create, (void *)rfx_lock_srv };
static struct { void *const *mo, *const *ip, *const *cf; } g_rfx = { rfx_mo, rfx_ip, rfx_cf };
static HRESULT WINAPI rfx_qi(void *p, REFIID iid, void **out)
{
    (void)p;
    if (!out) return E_POINTER;
    *out = IsEqualGUID(iid, &IID_IMediaObjectInPlace) ? (void *)&g_rfx.ip
         : IsEqualGUID(iid, &IID_IClassFactory)       ? (void *)&g_rfx.cf
         : (void *)&g_rfx.mo;
    return S_OK;
}

static void test_dsound_dmo_recalc(IDirectSound8 *ds)
{
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_H10RecalcFx, (IUnknown *)&g_rfx.cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "DSound-DMO: CoRegisterClassObject hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK) return;

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    const DWORD buflen = 48000 * 4;
    DSBUFFERDESC bd;
    memset(&bd, 0, sizeof bd);
    bd.dwSize = sizeof bd;
    bd.dwBufferBytes = buflen;
    bd.lpwfxFormat = &wf;

    bd.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
    IDirectSoundBuffer *bfx = NULL;
    IDirectSoundBuffer8 *bfx8 = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &bd, &bfx, NULL);
    CHECK(hr == DS_OK && bfx, "DSound-DMO: CreateSoundBuffer(fx) hr=0x%lx", (unsigned long)hr);
    if (bfx) IDirectSoundBuffer_QueryInterface(bfx, &IID_IDirectSoundBuffer8, (void **)&bfx8);

    bd.dwFlags = DSBCAPS_CTRLFREQUENCY | DSBCAPS_CTRLVOLUME | DSBCAPS_GLOBALFOCUS | DSBCAPS_GETCURRENTPOSITION2;
    IDirectSoundBuffer *btgt = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &bd, &btgt, NULL);
    CHECK(hr == DS_OK && btgt, "DSound-DMO: CreateSoundBuffer(tgt) hr=0x%lx", (unsigned long)hr);

    if (bfx8 && btgt) {
        DSEFFECTDESC ed;
        memset(&ed, 0, sizeof ed);
        ed.dwSize = sizeof ed;
        ed.guidDSFXClass = CLSID_H10RecalcFx;
        DWORD fxres = 0;
        hr = IDirectSoundBuffer8_SetFX(bfx8, 1, &ed, &fxres);
        CHECK(hr == DS_OK, "DSound-DMO: SetFX hr=0x%lx res=%lu", (unsigned long)hr, (unsigned long)fxres);

        g_recalc_done = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_recalc_calls = 0;
        g_recalc_wc0 = g_recalc_wc1 = 0;
        g_recalc_setfreq_hr = E_FAIL;
        g_recalc_tgt = btgt;

        CHECK(IDirectSoundBuffer_SetFrequency(btgt, 100) == DS_OK, "DSound-DMO: initial SetFrequency(100)");
        CHECK(IDirectSoundBuffer_Play(btgt, 0, 0, DSBPLAY_LOOPING) == DS_OK, "DSound-DMO: Play(tgt)");
        CHECK(IDirectSoundBuffer_Play(bfx, 0, 0, DSBPLAY_LOOPING) == DS_OK, "DSound-DMO: Play(fx)");

        DWORD w = WaitForSingleObject(g_recalc_done, 2000);
        CHECK(w == WAIT_OBJECT_0, "DSound-DMO: timed out waiting for 2 DMO passes (calls=%ld)", (long)g_recalc_calls);
        if (w == WAIT_OBJECT_0) {
            CHECK(g_recalc_setfreq_hr == DS_OK, "DSound-DMO: SetFrequency(192000) in DMO hr=0x%lx", (unsigned long)g_recalc_setfreq_hr);
            DWORD delta = (g_recalc_wc1 + buflen - g_recalc_wc0) % buflen;
            /* At 192 kHz (4x), one 10-20 ms pass advances >= 7680 B; stale 100 Hz advances <= 16 B. */
            CHECK(delta >= 2000, "DSound-DMO: mix_begin used stale step (delta=%lu wc0=%lu wc1=%lu)",
                  (unsigned long)delta, (unsigned long)g_recalc_wc0, (unsigned long)g_recalc_wc1);
        }
        IDirectSoundBuffer_Stop(bfx);
        IDirectSoundBuffer_Stop(btgt);
        IDirectSoundBuffer8_SetFX(bfx8, 0, NULL, NULL);
        g_recalc_tgt = NULL;
        CloseHandle(g_recalc_done);
        g_recalc_done = NULL;
    }
    if (btgt) IDirectSoundBuffer_Release(btgt);
    if (bfx8) IDirectSoundBuffer8_Release(bfx8);
    if (bfx) IDirectSoundBuffer_Release(bfx);
    CoRevokeClassObject(cookie);
}

struct ds_contend_ctx {
    IDirectSoundBuffer *buf;
    volatile LONG stop;
    int fails;
};

static DWORD WINAPI ds_contend_thread(void *arg)
{
    struct ds_contend_ctx *ctx = (struct ds_contend_ctx *)arg;
    for (int i = 0; !InterlockedCompareExchange(&ctx->stop, 0, 0) && i < 2000; i++) {
        DWORD pc = 0, wc = 0, st = 0;
        if (IDirectSoundBuffer_GetCurrentPosition(ctx->buf, &pc, &wc) != DS_OK) ctx->fails++;
        if (IDirectSoundBuffer_GetStatus(ctx->buf, &st) != DS_OK) ctx->fails++;
        if (IDirectSoundBuffer_SetVolume(ctx->buf, (i & 1) ? -300 : -600) != DS_OK) ctx->fails++;
    }
    return 0;
}

static void test_dsound_hot(void)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "DSound: LoadLibraryA(dsound.dll) failed");
    if (!hds) return;
    pDirectSoundCreate8 fnCreate8 = (pDirectSoundCreate8)GetProcAddress(hds, "DirectSoundCreate8");
    CHECK(fnCreate8 != NULL, "DSound: GetProcAddress(DirectSoundCreate8) failed");
    if (!fnCreate8) return;

    IDirectSound8 *ds = NULL;
    HRESULT hr = fnCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds, "DSound: DirectSoundCreate8 hr=0x%lx", (unsigned long)hr);
    if (!ds) return;

    HWND hwnd = GetDesktopWindow();
    hr = IDirectSound8_SetCooperativeLevel(ds, hwnd, DSSCL_PRIORITY);
    CHECK(hr == DS_OK, "DSound: SetCooperativeLevel hr=0x%lx", (unsigned long)hr);

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    DSBUFFERDESC bd;
    memset(&bd, 0, sizeof bd);
    bd.dwSize = sizeof bd;
    bd.dwFlags = DSBCAPS_CTRLVOLUME | DSBCAPS_CTRLPAN | DSBCAPS_CTRLFREQUENCY | DSBCAPS_GLOBALFOCUS | DSBCAPS_GETCURRENTPOSITION2;
    bd.dwBufferBytes = 48000 * 4; /* 1 s stereo 16-bit */
    bd.lpwfxFormat = &wf;

    IDirectSoundBuffer *buf = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &bd, &buf, NULL);
    CHECK(hr == DS_OK && buf, "DSound: CreateSoundBuffer hr=0x%lx", (unsigned long)hr);
    if (!buf) { IDirectSound8_Release(ds); return; }

    /* Basic hot getters/setters with XMM6-15 preservation */
    DSBCAPS caps;
    memset(&caps, 0, sizeof caps);
    caps.dwSize = sizeof caps;
    XMM_CALL("DS::GetCaps", hr = IDirectSoundBuffer_GetCaps(buf, &caps));
    CHECK(hr == DS_OK && caps.dwBufferBytes == bd.dwBufferBytes, "DSound: GetCaps hr=0x%lx bytes=%lu", (unsigned long)hr, (unsigned long)caps.dwBufferBytes);

    LONG vol = 0, pan = 0;
    DWORD freq = 0, st = 0, pc = 0, wc = 0;
    XMM_CALL("DS::SetVolume", hr = IDirectSoundBuffer_SetVolume(buf, -500));
    CHECK(hr == DS_OK, "DSound: SetVolume hr=0x%lx", (unsigned long)hr);
    XMM_CALL("DS::GetVolume", hr = IDirectSoundBuffer_GetVolume(buf, &vol));
    CHECK(hr == DS_OK && vol == -500, "DSound: GetVolume=%ld", (long)vol);

    XMM_CALL("DS::SetPan", hr = IDirectSoundBuffer_SetPan(buf, 1200));
    CHECK(hr == DS_OK, "DSound: SetPan hr=0x%lx", (unsigned long)hr);
    XMM_CALL("DS::GetPan", hr = IDirectSoundBuffer_GetPan(buf, &pan));
    CHECK(hr == DS_OK && pan == 1200, "DSound: GetPan=%ld", (long)pan);

    XMM_CALL("DS::SetFrequency", hr = IDirectSoundBuffer_SetFrequency(buf, 44100));
    CHECK(hr == DS_OK, "DSound: SetFrequency hr=0x%lx", (unsigned long)hr);
    XMM_CALL("DS::GetFrequency", hr = IDirectSoundBuffer_GetFrequency(buf, &freq));
    CHECK(hr == DS_OK && freq == 44100, "DSound: GetFrequency=%lu", (unsigned long)freq);
    XMM_CALL("DS::SetFrequency(ORIG)", hr = IDirectSoundBuffer_SetFrequency(buf, DSBFREQUENCY_ORIGINAL));
    CHECK(hr == DS_OK, "DSound: SetFrequency(ORIG) hr=0x%lx", (unsigned long)hr);
    XMM_CALL("DS::GetFrequency(ORIG)", hr = IDirectSoundBuffer_GetFrequency(buf, &freq));
    CHECK(hr == DS_OK && freq == 48000, "DSound: GetFrequency(ORIG)=%lu", (unsigned long)freq);

    /* Wrapping Lock/Unlock + overlap rejection */
    void *p1 = NULL, *p2 = NULL;
    DWORD n1 = 0, n2 = 0;
    XMM_CALL("DS::Lock(wrap)", hr = IDirectSoundBuffer_Lock(buf, bd.dwBufferBytes - 1024, 2048, &p1, &n1, &p2, &n2, 0));
    CHECK(hr == DS_OK && p1 && n1 == 1024 && p2 && n2 == 1024, "DSound: wrap Lock hr=0x%lx n1=%lu n2=%lu",
          (unsigned long)hr, (unsigned long)n1, (unsigned long)n2);
    if (hr == DS_OK) {
        memset(p1, 0, n1);
        memset(p2, 0, n2);
        void *op1 = NULL, *op2 = NULL;
        DWORD on1 = 0, on2 = 0;
        /* Overlap with wrapped second piece [0, 1024) must fail */
        XMM_CALL("DS::Lock(overlap)", hr = IDirectSoundBuffer_Lock(buf, 512, 256, &op1, &on1, &op2, &on2, 0));
        CHECK(hr == DSERR_INVALIDPARAM, "DSound: overlap Lock hr=0x%lx", (unsigned long)hr);
        XMM_CALL("DS::Unlock(wrap)", hr = IDirectSoundBuffer_Unlock(buf, p1, n1, p2, n2));
        CHECK(hr == DS_OK, "DSound: wrap Unlock hr=0x%lx", (unsigned long)hr);
    }

    /* 6 simultaneous disjoint locks (exercises 4 inline slots + 2 extra_regions overflow slots) */
    void *lp[6] = {0};
    DWORD ln[6] = {0};
    for (int i = 0; i < 6; i++) {
        XMM_CALL("DS::Lock(multi)", hr = IDirectSoundBuffer_Lock(buf, (DWORD)(i * 4096), 1024, &lp[i], &ln[i], NULL, NULL, 0));
        CHECK(hr == DS_OK && lp[i] && ln[i] == 1024, "DSound: multi Lock[%d] hr=0x%lx", i, (unsigned long)hr);
    }
    /* Overlap check against both inline slot #0 and overflow slot #5 */
    {
        void *op1 = NULL; DWORD on1 = 0;
        XMM_CALL("DS::Lock(ovf-inline)", hr = IDirectSoundBuffer_Lock(buf, 512, 64, &op1, &on1, NULL, NULL, 0));
        CHECK(hr == DSERR_INVALIDPARAM, "DSound: inline overlap hr=0x%lx", (unsigned long)hr);
        XMM_CALL("DS::Lock(ovf-extra)", hr = IDirectSoundBuffer_Lock(buf, 5 * 4096 + 128, 64, &op1, &on1, NULL, NULL, 0));
        CHECK(hr == DSERR_INVALIDPARAM, "DSound: extra overlap hr=0x%lx", (unsigned long)hr);
    }
    /* Unlock out-of-order across inline and extra slots, plus invalid pointer check */
    {
        int order[6] = { 4, 1, 5, 0, 3, 2 };
        for (int k = 0; k < 6; k++) {
            int idx = order[k];
            XMM_CALL("DS::Unlock(multi)", hr = IDirectSoundBuffer_Unlock(buf, lp[idx], ln[idx], NULL, 0));
            CHECK(hr == DS_OK, "DSound: multi Unlock[%d] hr=0x%lx", idx, (unsigned long)hr);
        }
        XMM_CALL("DS::Unlock(bad)", hr = IDirectSoundBuffer_Unlock(buf, lp[0], 1024, NULL, 0));
        CHECK(hr == DSERR_INVALIDPARAM, "DSound: double Unlock hr=0x%lx", (unsigned long)hr);
    }

    /* Play / GetCurrentPosition / DsLock contention / Stop / SetCurrentPosition / Restore */
    XMM_CALL("DS::SetCurrentPosition", hr = IDirectSoundBuffer_SetCurrentPosition(buf, 4096));
    CHECK(hr == DS_OK, "DSound: SetCurrentPosition hr=0x%lx", (unsigned long)hr);
    XMM_CALL("DS::Play", hr = IDirectSoundBuffer_Play(buf, 0, 0, DSBPLAY_LOOPING));
    CHECK(hr == DS_OK, "DSound: Play hr=0x%lx", (unsigned long)hr);
    XMM_CALL("DS::GetStatus", hr = IDirectSoundBuffer_GetStatus(buf, &st));
    CHECK(hr == DS_OK && (st & (DSBSTATUS_PLAYING | DSBSTATUS_LOOPING)) == (DSBSTATUS_PLAYING | DSBSTATUS_LOOPING),
          "DSound: GetStatus=0x%lx", (unsigned long)st);

    struct ds_contend_ctx cctx = { buf, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, ds_contend_thread, &cctx, 0, NULL);
    for (int i = 0; i < 400; i++) {
        XMM_CALL("DS::GetCurrentPosition", hr = IDirectSoundBuffer_GetCurrentPosition(buf, &pc, &wc));
        CHECK(hr == DS_OK && pc < bd.dwBufferBytes && wc < bd.dwBufferBytes,
              "DSound: GetCurrentPosition hr=0x%lx pc=%lu wc=%lu", (unsigned long)hr, (unsigned long)pc, (unsigned long)wc);
        XMM_CALL("DS::SetPan(contend)", hr = IDirectSoundBuffer_SetPan(buf, (i & 1) ? -500 : 500));
        CHECK(hr == DS_OK, "DSound: SetPan contend hr=0x%lx", (unsigned long)hr);
    }
    InterlockedExchange(&cctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(cctx.fails == 0, "DSound: contention worker fails=%d", cctx.fails);

    XMM_CALL("DS::Stop", hr = IDirectSoundBuffer_Stop(buf));
    CHECK(hr == DS_OK, "DSound: Stop hr=0x%lx", (unsigned long)hr);
    XMM_CALL("DS::GetStatus(stopped)", hr = IDirectSoundBuffer_GetStatus(buf, &st));
    CHECK(hr == DS_OK && !(st & DSBSTATUS_PLAYING), "DSound: stopped GetStatus=0x%lx", (unsigned long)st);
    XMM_CALL("DS::Restore", hr = IDirectSoundBuffer_Restore(buf));
    CHECK(hr == DS_OK, "DSound: Restore hr=0x%lx", (unsigned long)hr);

    IDirectSoundBuffer_Release(buf);

    /* Regression test for deferred recalc across Device::run_app_fx() unlocked window:
     * DMO Process() changes buf_tgt frequency from 100 Hz -> 192000 Hz AFTER line 418's stale3d loop;
     * Buffer::mix_begin() must call recalc() before snapshotting step so the VERY NEXT mixed quantum
     * advances at 192000 Hz (>= 2000 bytes) instead of stale 100 Hz (~8 bytes). */
    test_dsound_dmo_recalc(ds);

    IDirectSound8_Release(ds);
}

/* ================================================================ 3. HID HidP_* 1000 Hz report parsing & zero-spill checks */

typedef USHORT USAGE;
#define HIDP_STATUS_SUCCESS             ((NTSTATUS)0x00110000)
#define HIDP_STATUS_INVALID_PREPARSED   ((NTSTATUS)0xC0110001)
#define HIDP_STATUS_INVALID_REPORT_LEN  ((NTSTATUS)0xC0110003)
#define HIDP_STATUS_BUFFER_TOO_SMALL    ((NTSTATUS)0xC0110007)

#pragma pack(push, 4)
typedef struct {
    USAGE Usage, UsagePage;
    USHORT InputReportByteLength, OutputReportByteLength, FeatureReportByteLength, Reserved[17];
    USHORT NumberLinkCollectionNodes;
    USHORT NumberInputButtonCaps, NumberInputValueCaps, NumberInputDataIndices;
    USHORT NumberOutputButtonCaps, NumberOutputValueCaps, NumberOutputDataIndices;
    USHORT NumberFeatureButtonCaps, NumberFeatureValueCaps, NumberFeatureDataIndices;
} TEST_HIDP_CAPS;

typedef struct {
    USAGE UsageMin, UsageMax;
    USHORT StringMin, StringMax, DesignatorMin, DesignatorMax, DataIndexMin, DataIndexMax;
} TEST_CAPS_RANGE;

typedef struct {
    USAGE UsagePage; UCHAR ReportID; BOOLEAN IsAlias;
    USHORT BitField, LinkCollection;
    USAGE LinkUsage, LinkUsagePage;
    BOOLEAN IsRange, IsStringRange, IsDesignatorRange, IsAbsolute;
    USHORT ReportCount, Reserved2;
    ULONG Reserved[9];
    TEST_CAPS_RANGE Range;
} TEST_HIDP_BUTTON_CAPS;

typedef struct {
    USAGE UsagePage; UCHAR ReportID; BOOLEAN IsAlias;
    USHORT BitField, LinkCollection;
    USAGE LinkUsage, LinkUsagePage;
    BOOLEAN IsRange, IsStringRange, IsDesignatorRange, IsAbsolute, HasNull;
    UCHAR Reserved;
    USHORT BitSize, ReportCount, Reserved2[5];
    ULONG UnitsExp, Units;
    LONG LogicalMin, LogicalMax, PhysicalMin, PhysicalMax;
    TEST_CAPS_RANGE Range;
} TEST_HIDP_VALUE_CAPS;

typedef struct {
    USAGE LinkUsage, LinkUsagePage;
    USHORT Parent, NumberOfChildren, NextSibling, FirstChild;
    ULONG CollectionType : 8, IsAlias : 1, Reserved : 23;
    void *UserContext;
} TEST_HIDP_LINK_NODE;

typedef struct { USHORT DataIndex, Reserved; ULONG RawValue; } TEST_HIDP_DATA;
typedef struct { USAGE Usage, UsagePage; } TEST_USAGE_AND_PAGE;
#pragma pack(pop)

/* Exact Windows "HidP KDR" preparsed layout (0x2C header + 2x 0x68 ValueCaps + 1x 0x10 CollNode) */
typedef struct {
    USHORT usage_page; UCHAR report_id; UCHAR start_bit;
    USHORT bit_size, report_count, start_byte, total_bits;
    ULONG bit_field;
    USHORT end_byte, link_collection;
    USAGE link_usage_page, link_usage;
    ULONG flags;
    ULONG unknown_tokens[8];
    USAGE usage_min, usage_max;
    USHORT string_min, string_max, designator_min, designator_max, data_index_min, data_index_max;
    USHORT null_value, unknown;
    LONG logical_min, logical_max;
    LONG physical_min, physical_max;
    LONG units, units_exp;
} RAW_VALUE_CAPS;

typedef struct {
    USAGE usage, usage_page;
    USHORT parent, number_of_children, next_sibling, first_child;
    ULONG collection_type;
} RAW_COLL_NODE;

typedef struct {
    char magic[8];
    USAGE usage, usage_page;
    USHORT unknown[2];
    struct { USHORT start, count, end, byte_length; } r[3];
    USHORT caps_size;
    USHORT number_link_collection_nodes;
    RAW_VALUE_CAPS caps[2];
    RAW_COLL_NODE nodes[1];
} SYNTH_PREPARSED;

typedef BOOLEAN (WINAPI *pInsertScanCodes)(void *ctx, char *codes, ULONG len);
typedef NTSTATUS (WINAPI *pHidP_GetCaps)(void *, TEST_HIDP_CAPS *);
typedef NTSTATUS (WINAPI *pHidP_GetButtonCaps)(int, TEST_HIDP_BUTTON_CAPS *, USHORT *, void *);
typedef NTSTATUS (WINAPI *pHidP_GetValueCaps)(int, TEST_HIDP_VALUE_CAPS *, USHORT *, void *);
typedef NTSTATUS (WINAPI *pHidP_GetLinkCollectionNodes)(TEST_HIDP_LINK_NODE *, ULONG *, void *);
typedef ULONG    (WINAPI *pHidP_MaxUsageListLength)(int, USAGE, void *);
typedef ULONG    (WINAPI *pHidP_MaxDataListLength)(int, void *);
typedef NTSTATUS (WINAPI *pHidP_InitializeReportForID)(int, UCHAR, void *, char *, ULONG);
typedef NTSTATUS (WINAPI *pHidP_SetUsages)(int, USAGE, USHORT, USAGE *, ULONG *, void *, char *, ULONG);
typedef NTSTATUS (WINAPI *pHidP_GetUsages)(int, USAGE, USHORT, USAGE *, ULONG *, void *, char *, ULONG);
typedef NTSTATUS (WINAPI *pHidP_GetUsagesEx)(int, USHORT, TEST_USAGE_AND_PAGE *, ULONG *, void *, char *, ULONG);
typedef NTSTATUS (WINAPI *pHidP_UnsetUsages)(int, USAGE, USHORT, USAGE *, ULONG *, void *, char *, ULONG);
typedef NTSTATUS (WINAPI *pHidP_SetUsageValue)(int, USAGE, USHORT, USAGE, ULONG, void *, char *, ULONG);
typedef NTSTATUS (WINAPI *pHidP_GetUsageValue)(int, USAGE, USHORT, USAGE, ULONG *, void *, char *, ULONG);
typedef NTSTATUS (WINAPI *pHidP_SetScaledUsageValue)(int, USAGE, USHORT, USAGE, LONG, void *, char *, ULONG);
typedef NTSTATUS (WINAPI *pHidP_GetScaledUsageValue)(int, USAGE, USHORT, USAGE, LONG *, void *, char *, ULONG);
typedef NTSTATUS (WINAPI *pHidP_GetData)(int, TEST_HIDP_DATA *, ULONG *, void *, char *, ULONG);
typedef NTSTATUS (WINAPI *pHidP_SetData)(int, TEST_HIDP_DATA *, ULONG *, void *, char *, ULONG);
typedef NTSTATUS (WINAPI *pHidP_UsageListDifference)(USAGE *, USAGE *, USAGE *, USAGE *, ULONG);
typedef NTSTATUS (WINAPI *pHidP_GetVersionInternal)(ULONG *);
typedef NTSTATUS (WINAPI *pHidP_TranslateUsages)(USAGE *, ULONG, int, ULONG *, pInsertScanCodes, void *);

struct scan_acc { unsigned char buf[16]; ULONG len; };
static BOOLEAN WINAPI scan_cb(void *ctx, char *codes, ULONG len)
{
    struct scan_acc *a = (struct scan_acc *)ctx;
    for (ULONG i = 0; i < len && a->len < sizeof(a->buf); i++) a->buf[a->len++] = (unsigned char)codes[i];
    return TRUE;
}

static void test_hidp_hot(void)
{
    HMODULE hhid = LoadLibraryA("hid.dll");
    CHECK(hhid != NULL, "HID: LoadLibraryA(hid.dll) failed");
    if (!hhid) return;

#define LOAD_HID(name) p##name fn_##name = (p##name)GetProcAddress(hhid, #name); CHECK(fn_##name != NULL, "HID: missing " #name)
    LOAD_HID(HidP_GetCaps);
    LOAD_HID(HidP_GetButtonCaps);
    LOAD_HID(HidP_GetValueCaps);
    LOAD_HID(HidP_GetLinkCollectionNodes);
    LOAD_HID(HidP_MaxUsageListLength);
    LOAD_HID(HidP_MaxDataListLength);
    LOAD_HID(HidP_InitializeReportForID);
    LOAD_HID(HidP_SetUsages);
    LOAD_HID(HidP_GetUsages);
    LOAD_HID(HidP_GetUsagesEx);
    LOAD_HID(HidP_UnsetUsages);
    LOAD_HID(HidP_SetUsageValue);
    LOAD_HID(HidP_GetUsageValue);
    LOAD_HID(HidP_SetScaledUsageValue);
    LOAD_HID(HidP_GetScaledUsageValue);
    LOAD_HID(HidP_GetData);
    LOAD_HID(HidP_SetData);
    LOAD_HID(HidP_UsageListDifference);
    LOAD_HID(HidP_GetVersionInternal);
    pHidP_TranslateUsages fn_Translate = (pHidP_TranslateUsages)GetProcAddress(hhid, "HidP_TranslateUsagesToI8042ScanCodes");
    CHECK(fn_Translate != NULL, "HID: missing HidP_TranslateUsagesToI8042ScanCodes");
#undef LOAD_HID
    if (!fn_HidP_GetCaps || !fn_HidP_GetData || !fn_HidP_UsageListDifference || !fn_Translate) return;

    /* Build synthetic gamepad preparsed data:
     * Input report ID 1, length 5 bytes:
     *   byte 0: report ID (1)
     *   byte 1: 8 buttons (usage page 9, usages 1..8, data indices 0..7)
     *   bytes 2..3: signed 16-bit X axis (usage page 1, usage 0x30, data index 8, logical -32768..32767, physical -1000..1000)
     *   byte 4: padding */
    SYNTH_PREPARSED pp;
    memset(&pp, 0, sizeof pp);
    memcpy(pp.magic, "HidP KDR", 8);
    pp.usage_page = 1; pp.usage = 5; /* Generic Desktop / Game Pad */
    pp.r[0].start = 0; pp.r[0].count = 2; pp.r[0].end = 2; pp.r[0].byte_length = 5;
    pp.caps_size = sizeof(pp.caps);
    pp.number_link_collection_nodes = 1;

    /* Cap 0: 8 buttons */
    pp.caps[0].usage_page = 9; pp.caps[0].report_id = 1; pp.caps[0].start_bit = 0;
    pp.caps[0].bit_size = 1; pp.caps[0].report_count = 8; pp.caps[0].start_byte = 1; pp.caps[0].total_bits = 8;
    pp.caps[0].bit_field = 2; /* Variable */
    pp.caps[0].end_byte = 2; pp.caps[0].link_collection = 0; pp.caps[0].link_usage_page = 1; pp.caps[0].link_usage = 5;
    pp.caps[0].flags = 0x04 | 0x08 | 0x10; /* BUTTON | ABSOLUTE | RANGE */
    pp.caps[0].usage_min = 1; pp.caps[0].usage_max = 8;
    pp.caps[0].data_index_min = 0; pp.caps[0].data_index_max = 7;

    /* Cap 1: 16-bit signed X axis */
    pp.caps[1].usage_page = 1; pp.caps[1].report_id = 1; pp.caps[1].start_bit = 0;
    pp.caps[1].bit_size = 16; pp.caps[1].report_count = 1; pp.caps[1].start_byte = 2; pp.caps[1].total_bits = 16;
    pp.caps[1].bit_field = 2;
    pp.caps[1].end_byte = 4; pp.caps[1].link_collection = 0; pp.caps[1].link_usage_page = 1; pp.caps[1].link_usage = 5;
    pp.caps[1].flags = 0x08; /* ABSOLUTE */
    pp.caps[1].usage_min = 0x30; pp.caps[1].usage_max = 0x30;
    pp.caps[1].data_index_min = 8; pp.caps[1].data_index_max = 8;
    pp.caps[1].logical_min = -32768; pp.caps[1].logical_max = 32767;
    pp.caps[1].physical_min = -1000; pp.caps[1].physical_max = 1000;

    pp.nodes[0].usage_page = 1; pp.nodes[0].usage = 5; pp.nodes[0].collection_type = 1;

    NTSTATUS st = 0;
    TEST_HIDP_CAPS caps;
    XMM_CALL("HidP_GetCaps", st = fn_HidP_GetCaps(&pp, &caps));
    CHECK(st == HIDP_STATUS_SUCCESS && caps.InputReportByteLength == 5 &&
          caps.NumberInputButtonCaps == 1 && caps.NumberInputValueCaps == 1 && caps.NumberInputDataIndices == 9,
          "HID: GetCaps st=0x%lx len=%u btn=%u val=%u idx=%u",
          (unsigned long)st, caps.InputReportByteLength, caps.NumberInputButtonCaps, caps.NumberInputValueCaps, caps.NumberInputDataIndices);

    USHORT nb = 2, nv = 2;
    TEST_HIDP_BUTTON_CAPS bc[2];
    TEST_HIDP_VALUE_CAPS vc[2];
    XMM_CALL("HidP_GetButtonCaps", st = fn_HidP_GetButtonCaps(0, bc, &nb, &pp));
    CHECK(st == HIDP_STATUS_SUCCESS && nb == 1 && bc[0].UsagePage == 9 && bc[0].Range.UsageMax == 8, "HID: GetButtonCaps st=0x%lx nb=%u", (unsigned long)st, nb);
    XMM_CALL("HidP_GetValueCaps", st = fn_HidP_GetValueCaps(0, vc, &nv, &pp));
    CHECK(st == HIDP_STATUS_SUCCESS && nv == 1 && vc[0].BitSize == 16 && vc[0].LogicalMin == -32768, "HID: GetValueCaps st=0x%lx nv=%u", (unsigned long)st, nv);

    TEST_HIDP_LINK_NODE nodes[2];
    ULONG nlen = 2;
    XMM_CALL("HidP_GetLinkCollectionNodes", st = fn_HidP_GetLinkCollectionNodes(nodes, &nlen, &pp));
    CHECK(st == HIDP_STATUS_SUCCESS && nlen == 1 && nodes[0].LinkUsage == 5, "HID: GetLinkNodes st=0x%lx n=%lu", (unsigned long)st, (unsigned long)nlen);

    ULONG maxu = 0, maxd = 0;
    XMM_CALL("HidP_MaxUsageListLength", maxu = fn_HidP_MaxUsageListLength(0, 9, &pp));
    CHECK(maxu == 8, "HID: MaxUsageListLength=%lu", (unsigned long)maxu);
    XMM_CALL("HidP_MaxDataListLength", maxd = fn_HidP_MaxDataListLength(0, &pp));
    CHECK(maxd == 9, "HID: MaxDataListLength=%lu", (unsigned long)maxd);

    char rep[5] = { 9, 9, 9, 9, 9 };
    XMM_CALL("HidP_InitializeReportForID", st = fn_HidP_InitializeReportForID(0, 1, &pp, rep, 5));
    CHECK(st == HIDP_STATUS_SUCCESS && rep[0] == 1 && rep[1] == 0 && rep[2] == 0 && rep[3] == 0 && rep[4] == 0,
          "HID: InitializeReportForID st=0x%lx", (unsigned long)st);

    USAGE btns[3] = { 1, 4, 8 };
    ULONG nbtns = 3;
    XMM_CALL("HidP_SetUsages", st = fn_HidP_SetUsages(0, 9, 0, btns, &nbtns, &pp, rep, 5));
    CHECK(st == HIDP_STATUS_SUCCESS && (unsigned char)rep[1] == 0x89u, "HID: SetUsages st=0x%lx b=0x%02x", (unsigned long)st, (unsigned char)rep[1]);

    USAGE gotu[8] = {0};
    ULONG ngotu = 8;
    XMM_CALL("HidP_GetUsages", st = fn_HidP_GetUsages(0, 9, 0, gotu, &ngotu, &pp, rep, 5));
    CHECK(st == HIDP_STATUS_SUCCESS && ngotu == 3 && gotu[0] == 1 && gotu[1] == 4 && gotu[2] == 8, "HID: GetUsages st=0x%lx n=%lu", (unsigned long)st, (unsigned long)ngotu);

    TEST_USAGE_AND_PAGE gotex[8];
    ULONG ngotex = 8;
    XMM_CALL("HidP_GetUsagesEx", st = fn_HidP_GetUsagesEx(0, 0, gotex, &ngotex, &pp, rep, 5));
    CHECK(st == HIDP_STATUS_SUCCESS && ngotex == 3 && gotex[1].UsagePage == 9 && gotex[1].Usage == 4, "HID: GetUsagesEx st=0x%lx", (unsigned long)st);

    USAGE clr = 4; ULONG nclr = 1;
    XMM_CALL("HidP_UnsetUsages", st = fn_HidP_UnsetUsages(0, 9, 0, &clr, &nclr, &pp, rep, 5));
    CHECK(st == HIDP_STATUS_SUCCESS && (unsigned char)rep[1] == 0x81u, "HID: UnsetUsages st=0x%lx", (unsigned long)st);

    XMM_CALL("HidP_SetScaledUsageValue", st = fn_HidP_SetScaledUsageValue(0, 1, 0, 0x30, -500, &pp, rep, 5));
    CHECK(st == HIDP_STATUS_SUCCESS, "HID: SetScaledUsageValue st=0x%lx", (unsigned long)st);
    LONG sval = 0;
    XMM_CALL("HidP_GetScaledUsageValue", st = fn_HidP_GetScaledUsageValue(0, 1, 0, 0x30, &sval, &pp, rep, 5));
    CHECK(st == HIDP_STATUS_SUCCESS && sval >= -501 && sval <= -499, "HID: GetScaledUsageValue st=0x%lx sval=%ld", (unsigned long)st, (long)sval);

    ULONG rawval = 0;
    XMM_CALL("HidP_SetUsageValue", st = fn_HidP_SetUsageValue(0, 1, 0, 0x30, 0x1234u, &pp, rep, 5));
    CHECK(st == HIDP_STATUS_SUCCESS, "HID: SetUsageValue st=0x%lx", (unsigned long)st);
    XMM_CALL("HidP_GetUsageValue", st = fn_HidP_GetUsageValue(0, 1, 0, 0x30, &rawval, &pp, rep, 5));
    CHECK(st == HIDP_STATUS_SUCCESS && rawval == 0x1234u, "HID: GetUsageValue st=0x%lx v=0x%lx", (unsigned long)st, (unsigned long)rawval);

    TEST_HIDP_DATA data[12];
    ULONG ndata = 12;
    XMM_CALL("HidP_GetData", st = fn_HidP_GetData(0, data, &ndata, &pp, rep, 5));
    CHECK(st == HIDP_STATUS_SUCCESS && ndata == 3 && data[0].DataIndex == 0 && data[1].DataIndex == 7 &&
          data[2].DataIndex == 8 && data[2].RawValue == 0x1234u,
          "HID: GetData st=0x%lx n=%lu", (unsigned long)st, (unsigned long)ndata);

    TEST_HIDP_DATA setd[2] = { { 2, 0, 1 }, { 8, 0, 0x4321u } };
    ULONG nsetd = 2;
    XMM_CALL("HidP_SetData", st = fn_HidP_SetData(0, setd, &nsetd, &pp, rep, 5));
    CHECK(st == HIDP_STATUS_SUCCESS && nsetd == 2, "HID: SetData st=0x%lx", (unsigned long)st);
    XMM_CALL("HidP_GetUsageValue(after SetData)", st = fn_HidP_GetUsageValue(0, 1, 0, 0x30, &rawval, &pp, rep, 5));
    CHECK(st == HIDP_STATUS_SUCCESS && rawval == 0x4321u, "HID: SetData value=0x%lx", (unsigned long)rawval);

    /* HidP_UsageListDifference: small (<=TT_BLOCK_MAX inline) AND large (>TT_BLOCK_MAX cold hid_zero_long_ms) */
    {
        USAGE prev[8] = { 1, 2, 3, 0 }, cur[8] = { 2, 3, 4, 0 }, brk[8], mk[8];
        memset(brk, 0xCC, sizeof brk); memset(mk, 0xCC, sizeof mk);
        XMM_CALL("HidP_UsageListDifference(small)", st = fn_HidP_UsageListDifference(prev, cur, brk, mk, 8));
        CHECK(st == HIDP_STATUS_SUCCESS && brk[0] == 1 && brk[1] == 0 && brk[7] == 0 && mk[0] == 4 && mk[1] == 0 && mk[7] == 0,
              "HID: UsageListDifference(small) st=0x%lx", (unsigned long)st);

        static USAGE lp[200], lc[200], lb[200], lm[200]; /* 400 bytes > TT_BLOCK_MAX (256) */
        memset(lp, 0, sizeof lp); memset(lc, 0, sizeof lc);
        memset(lb, 0xEE, sizeof lb); memset(lm, 0xEE, sizeof lm);
        lp[0] = 10; lc[0] = 20;
        XMM_CALL("HidP_UsageListDifference(large)", st = fn_HidP_UsageListDifference(lp, lc, lb, lm, 200));
        CHECK(st == HIDP_STATUS_SUCCESS && lb[0] == 10 && lb[1] == 0 && lb[199] == 0 && lm[0] == 20 && lm[1] == 0 && lm[199] == 0,
              "HID: UsageListDifference(large) st=0x%lx lb199=%u lm199=%u", (unsigned long)st, lb[199], lm[199]);
    }

    /* HidP_GetVersionInternal + TranslateUsagesToI8042ScanCodes */
    ULONG ver = 0;
    XMM_CALL("HidP_GetVersionInternal", st = fn_HidP_GetVersionInternal(&ver));
    CHECK(st == HIDP_STATUS_SUCCESS && ver == 2u, "HID: GetVersionInternal st=0x%lx ver=%lu", (unsigned long)st, (unsigned long)ver);

    {
        USAGE keys[2] = { 0x04 /* 'A' */, 0 };
        ULONG mods = 0;
        struct scan_acc acc;
        memset(&acc, 0, sizeof acc);
        XMM_CALL("HidP_TranslateUsages", st = fn_Translate(keys, 1, 1 /* Make */, &mods, scan_cb, &acc));
        CHECK(st == HIDP_STATUS_SUCCESS && acc.len == 1 && acc.buf[0] == 0x1E,
              "HID: TranslateUsages st=0x%lx len=%lu sc=0x%02x", (unsigned long)st, (unsigned long)acc.len, acc.buf[0]);
    }

    /* Bad-pointer probe safety (hid_readable / hid_writable) */
    XMM_CALL("HidP_GetCaps(NULL-pp)", st = fn_HidP_GetCaps(NULL, &caps));
    CHECK(st == HIDP_STATUS_INVALID_PREPARSED, "HID: GetCaps(NULL) st=0x%lx", (unsigned long)st);
    XMM_CALL("HidP_GetCaps(NULL-out)", st = fn_HidP_GetCaps(&pp, NULL));
    CHECK(st == (NTSTATUS)0xC000000D, "HID: GetCaps(NULL out) st=0x%lx", (unsigned long)st);
    XMM_CALL("HidP_GetData(NULL-rep)", st = fn_HidP_GetData(0, data, &ndata, &pp, NULL, 5));
    CHECK(st == HIDP_STATUS_INVALID_REPORT_LEN, "HID: GetData(NULL rep) st=0x%lx", (unsigned long)st);
}

static void run_wasapi_cb(void *unused) { (void)unused; test_wasapi_hot(); }
static void run_dsound_cb(void *unused) { (void)unused; test_dsound_hot(); }
static void run_hidp_cb(void *unused)   { (void)unused; test_hidp_hot(); }

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    CHECK(check_xmm6_15_preserved(run_wasapi_cb, NULL), "WASAPI hot suite clobbered XMM6-15");
    CHECK(check_xmm6_15_preserved(run_dsound_cb, NULL), "DirectSound hot suite clobbered XMM6-15");
    CHECK(check_xmm6_15_preserved(run_hidp_cb, NULL),   "HidP_* hot suite clobbered XMM6-15");

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H10_W3B_AUDIO_XMM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H10_W3B_AUDIO_XMM_1440 OK\n");
    return 0;
}
