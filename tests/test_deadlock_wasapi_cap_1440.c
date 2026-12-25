/* Regression test for DEADLOCK-WASAPI-CAP-SPIN:
 * IAudioClient::GetCurrentPadding on capture streams (shared, exclusive, and loopback) must report
 * packet-aligned readable frames so GetCurrentPadding(), GetNextPacketSize(), and GetBuffer()
 * always agree when PipeWire quanta are not multiples of the WASAPI period (e.g. q=1024, p=480).
 * Without packet alignment, SDL3 WASAPI_WaitCaptureDevice sees padding == 64 > 0, skips waiting
 * on the event, calls GetBuffer() -> AUDCLNT_S_BUFFER_EMPTY, and tight-loops at 100% CPU. */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <stdio.h>
#include <string.h>

static int ok = 1;
#define CHECK(c, ...) do { if (!(c)) { ok = 0; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

static LONGLONG (WINAPI *vhook)(int);
static LONGLONG vnow(void) { return vhook(17); }
static DWORD vwait(HANDLE ev, DWORD ms)
{
    LONGLONG end = vnow() + (LONGLONG)ms * 1000000LL;
    for (LONGLONG us = 0;;) {
        if (vhook(0x40000 | (int)us) != 0) { CHECK(0, "stream thread did not settle"); return WAIT_FAILED; }
        if (ev && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0) return WAIT_OBJECT_0;
        us = (end - vnow() + 999) / 1000;
        if (us <= 0) return WAIT_TIMEOUT;
        if (us > 0xFFFF) us = 0xFFFF;
    }
}

static void check_shared_cap_q1024_p480(IMMDevice *mic)
{
    CHECK(vhook(0x10000 | 1024) == 0, "shared1024: set quantum 1024");
    CHECK(vhook(0x20000 | 0) == 0, "shared1024: set early_first_ms 0");

    WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    IAudioClient *ac = NULL;
    IAudioCaptureClient *cc = NULL;
    CHECK(IMMDevice_Activate(mic, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac, "shared1024: Activate");
    if (!ac) return;
    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, &wf, NULL) == S_OK, "shared1024: Initialize");
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(IAudioClient_SetEventHandle(ac, ev) == S_OK, "shared1024: SetEventHandle");
    CHECK(IAudioClient_GetService(ac, &IID_IAudioCaptureClient, (void **)&cc) == S_OK && cc, "shared1024: GetService");
    if (!cc) { CloseHandle(ev); IAudioClient_Release(ac); return; }

    UINT32 pad = 999, next = 999, frames = 999;
    BYTE *data = NULL;
    DWORD flags = 0;
    CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 0, "shared1024: pre-Start pad=%u", pad);
    CHECK(IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next == 0, "shared1024: pre-Start next=%u", next);
    CHECK(IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, NULL, NULL) == AUDCLNT_S_BUFFER_EMPTY && frames == 0, "shared1024: pre-Start GetBuffer");

    CHECK(IAudioClient_Start(ac) == S_OK, "shared1024: Start");
    /* Wait for first 1024-frame quantum: held_ == 1024 = 2*480 + 64 */
    CHECK(vwait(ev, 200) == WAIT_OBJECT_0, "shared1024: first quantum event");
    CHECK(vhook(13) == 1, "shared1024: rt_quanta=%lld", (long long)vhook(13));
    CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 960, "shared1024: q1 pad=%u want 960", pad);
    CHECK(IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next == 480, "shared1024: q1 next=%u want 480", next);

    /* Open packet 1: GetCurrentPadding must stay 960 while packet is open and after ReleaseBuffer(0) */
    CHECK(IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, NULL, NULL) == S_OK && frames == 480 && data, "shared1024: pkt1 GetBuffer");
    CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 960, "shared1024: open pkt1 pad=%u want 960", pad);
    CHECK(IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next == 480, "shared1024: open pkt1 next=%u want 480", next);
    CHECK(IAudioCaptureClient_ReleaseBuffer(cc, 0) == S_OK, "shared1024: pkt1 ReleaseBuffer(0)");
    CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 960, "shared1024: kept pkt1 pad=%u want 960", pad);
    CHECK(IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, NULL, NULL) == S_OK && frames == 480, "shared1024: pkt1 re-GetBuffer");
    CHECK(IAudioCaptureClient_ReleaseBuffer(cc, 480) == S_OK, "shared1024: pkt1 ReleaseBuffer(480)");

    /* After packet 1: held_ == 544 -> 1 packet (480) */
    CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 480, "shared1024: after pkt1 pad=%u want 480", pad);
    CHECK(IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next == 480, "shared1024: after pkt1 next=%u want 480", next);

    /* Read and release packet 2: held_ == 64 (< 480) -> MUST report pad == 0! */
    CHECK(IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, NULL, NULL) == S_OK && frames == 480, "shared1024: pkt2 GetBuffer");
    CHECK(IAudioCaptureClient_ReleaseBuffer(cc, 480) == S_OK, "shared1024: pkt2 ReleaseBuffer(480)");
    CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 0, "shared1024: remainder64 pad=%u want 0", pad);
    CHECK(IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next == 0, "shared1024: remainder64 next=%u want 0", next);
    CHECK(IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, NULL, NULL) == AUDCLNT_S_BUFFER_EMPTY && frames == 0, "shared1024: remainder64 GetBuffer EMPTY");

    /* Exact SDL3 WASAPI_WaitCaptureDevice + RecordDevice loop across full lcm(1024,480)=15360 cycle */
    int packets = 0, waits = 0, empty_spins = 0;
    while (packets < 40) {
        pad = 0;
        CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK, "sdl3: GetCurrentPadding");
        if (pad == 0) {
            if (vwait(ev, 200) != WAIT_OBJECT_0) { CHECK(0, "sdl3: event timeout at pkt=%d", packets); break; }
            waits++;
            continue;
        }
        CHECK((pad % 480) == 0, "sdl3: unaligned pad=%u at pkt=%d", pad, packets);
        next = 0;
        CHECK(IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next == 480, "sdl3: next=%u when pad=%u", next, pad);
        HRESULT hr = IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, NULL, NULL);
        if (hr == AUDCLNT_S_BUFFER_EMPTY) {
            empty_spins++;
            break;
        }
        CHECK(hr == S_OK && frames == 480, "sdl3: GetBuffer hr=%lx frames=%u", hr, frames);
        CHECK(IAudioCaptureClient_ReleaseBuffer(cc, frames) == S_OK, "sdl3: ReleaseBuffer");
        packets++;
    }
    CHECK(empty_spins == 0, "sdl3: spun on AUDCLNT_S_BUFFER_EMPTY after GetCurrentPadding > 0 (%d times)", empty_spins);
    CHECK(packets == 40, "sdl3: read %d/40 packets", packets);
    CHECK(waits >= 15, "sdl3: expected event sleeps >= 15, got %d", waits);

    CHECK(IAudioClient_Stop(ac) == S_OK, "shared1024: Stop");
    CHECK(IAudioClient_Reset(ac) == S_OK, "shared1024: Reset");
    CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 0, "shared1024: post-Reset pad=%u", pad);
    CHECK(IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next == 0, "shared1024: post-Reset next=%u", next);

    CloseHandle(ev);
    IAudioCaptureClient_Release(cc);
    IAudioClient_Release(ac);
}

static void check_subperiod_q256_p480(IMMDevice *mic, int exclusive)
{
    const char *tag = exclusive ? "excl256" : "sub256";
    CHECK(vhook(0x10000 | 256) == 0, "%s: set quantum 256", tag);
    CHECK(vhook(0x20000 | 0) == 0, "%s: set early_first_ms 0", tag);

    WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    IAudioClient *ac = NULL;
    IAudioCaptureClient *cc = NULL;
    CHECK(IMMDevice_Activate(mic, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac, "%s: Activate", tag);
    if (!ac) return;
    HRESULT hr = exclusive
        ? IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_EXCLUSIVE, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 100000, 100000, &wf, NULL)
        : IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, &wf, NULL);
    CHECK(hr == S_OK, "%s: Initialize hr=%lx", tag, hr);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(IAudioClient_SetEventHandle(ac, ev) == S_OK, "%s: SetEventHandle", tag);
    CHECK(IAudioClient_GetService(ac, &IID_IAudioCaptureClient, (void **)&cc) == S_OK && cc, "%s: GetService", tag);
    if (!cc) { CloseHandle(ev); IAudioClient_Release(ac); return; }

    CHECK(IAudioClient_Start(ac) == S_OK, "%s: Start", tag);
    /* Quantum 1 at 5.333 ms delivers 256 < 480 frames: event must NOT fire, pad/next must stay 0 */
    CHECK(vwait(ev, 7) == WAIT_TIMEOUT, "%s: spurious event on 256-frame sub-period quantum", tag);
    CHECK(vhook(13) == 1, "%s: expected 1 quantum after 7 ms, got %lld", tag, (long long)vhook(13));
    UINT32 pad = 999, next = 999, frames = 999;
    BYTE *data = NULL;
    DWORD flags = 0;
    CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 0, "%s: q1(256) pad=%u want 0", tag, pad);
    CHECK(IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next == 0, "%s: q1(256) next=%u want 0", tag, next);
    CHECK(IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, NULL, NULL) == AUDCLNT_S_BUFFER_EMPTY && frames == 0, "%s: q1(256) GetBuffer EMPTY", tag);

    /* Quantum 2 at 10.667 ms brings buffered frames >= 480: event fires, pad == 480, next == 480 */
    CHECK(vwait(ev, 20) == WAIT_OBJECT_0, "%s: q2 event", tag);
    CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 480, "%s: q2 pad=%u want 480", tag, pad);
    CHECK(IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next == 480, "%s: q2 next=%u want 480", tag, next);
    CHECK(IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, NULL, NULL) == S_OK && frames == 480, "%s: q2 GetBuffer", tag);
    CHECK(IAudioCaptureClient_ReleaseBuffer(cc, 480) == S_OK, "%s: q2 ReleaseBuffer", tag);
    CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 0, "%s: post-read pad=%u want 0", tag, pad);
    CHECK(IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next == 0, "%s: post-read next=%u want 0", tag, next);
    CHECK(IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, NULL, NULL) == AUDCLNT_S_BUFFER_EMPTY && frames == 0, "%s: post-read GetBuffer EMPTY", tag);

    CHECK(IAudioClient_Stop(ac) == S_OK, "%s: Stop", tag);
    CloseHandle(ev);
    IAudioCaptureClient_Release(cc);
    IAudioClient_Release(ac);
}

static void check_loopback_q1024_p480(IMMDevice *render)
{
    CHECK(vhook(0x10000 | 1024) == 0, "loopback: set quantum 1024");
    CHECK(vhook(0x20000 | 0) == 0, "loopback: set early_first_ms 0");

    WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    IAudioClient *ac = NULL;
    IAudioCaptureClient *cc = NULL;
    CHECK(IMMDevice_Activate(render, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac, "loopback: Activate");
    if (!ac) return;
    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK | AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, &wf, NULL) == S_OK, "loopback: Initialize");
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(IAudioClient_SetEventHandle(ac, ev) == S_OK, "loopback: SetEventHandle");
    CHECK(IAudioClient_GetService(ac, &IID_IAudioCaptureClient, (void **)&cc) == S_OK && cc, "loopback: GetService");
    if (!cc) { CloseHandle(ev); IAudioClient_Release(ac); return; }

    CHECK(IAudioClient_Start(ac) == S_OK, "loopback: Start");
    CHECK(vwait(ev, 200) == WAIT_OBJECT_0, "loopback: q1 event");
    UINT32 pad = 999, next = 999, frames = 999;
    BYTE *data = NULL;
    DWORD flags = 0;
    CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 960, "loopback: q1 pad=%u want 960", pad);
    for (int i = 0; i < 2; i++) {
        CHECK(IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, NULL, NULL) == S_OK && frames == 480, "loopback: pkt%d GetBuffer", i);
        CHECK(IAudioCaptureClient_ReleaseBuffer(cc, 480) == S_OK, "loopback: pkt%d ReleaseBuffer", i);
    }
    CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 0, "loopback: remainder64 pad=%u want 0", pad);
    CHECK(IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next == 0, "loopback: remainder64 next=%u want 0", next);
    CHECK(IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, NULL, NULL) == AUDCLNT_S_BUFFER_EMPTY && frames == 0, "loopback: remainder64 GetBuffer EMPTY");

    CHECK(IAudioClient_Stop(ac) == S_OK, "loopback: Stop");
    CloseHandle(ev);
    IAudioCaptureClient_Release(cc);
    IAudioClient_Release(ac);
}

static void check_render_padding_unquantized(IMMDevice *render)
{
    CHECK(vhook(0x10000 | 1024) == 0, "render: set quantum 1024");
    WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    IAudioClient *ac = NULL;
    IAudioRenderClient *rc = NULL;
    CHECK(IMMDevice_Activate(render, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac, "render: Activate");
    if (!ac) return;
    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 0, 0, &wf, NULL) == S_OK, "render: Initialize");
    CHECK(IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc) == S_OK && rc, "render: GetService");
    if (rc) {
        BYTE *p = NULL;
        UINT32 pad = 0;
        CHECK(IAudioRenderClient_GetBuffer(rc, 100, &p) == S_OK && p, "render: GetBuffer(100)");
        if (p) { memset(p, 0, 100 * 8); CHECK(IAudioRenderClient_ReleaseBuffer(rc, 100, 0) == S_OK, "render: ReleaseBuffer(100)"); }
        CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad == 100, "render: unquantized pad=%u want 100", pad);
        IAudioRenderClient_Release(rc);
    }
    IAudioClient_Release(ac);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *mic = NULL, *render = NULL;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en, "MMDeviceEnumerator");
    if (!en) { printf("TEST_DEADLOCK_WASAPI_CAP_1440 FAIL\n"); return 1; }
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eCapture, eConsole, &mic) == S_OK && mic, "default capture endpoint");
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &render) == S_OK && render, "default render endpoint");

    HMODULE mm = GetModuleHandleA("mmdevapi.dll");
    if (!mm) mm = LoadLibraryA("mmdevapi.dll");
    vhook = mm ? (void *)GetProcAddress(mm, "TitaniaAudioTest") : NULL;
    CHECK(vhook != NULL, "TitaniaAudioTest hook");
    if (mic && render && vhook) {
        CHECK(vhook(0x30001) == 0, "enable virtual clock");
        check_shared_cap_q1024_p480(mic);
        check_subperiod_q256_p480(mic, 0);
        check_subperiod_q256_p480(mic, 1);
        check_loopback_q1024_p480(render);
        check_render_padding_unquantized(render);
    }
    if (mic) IMMDevice_Release(mic);
    if (render) IMMDevice_Release(render);
    IMMDeviceEnumerator_Release(en);
    CoUninitialize();
    printf("%s\n", ok ? "TEST_DEADLOCK_WASAPI_CAP_1440 OK" : "TEST_DEADLOCK_WASAPI_CAP_1440 FAIL");
    return !ok;
}
