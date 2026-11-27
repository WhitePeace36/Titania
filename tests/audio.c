/* WASAPI: enumerate endpoints, read properties, play a 440 Hz tone event-driven and timer-driven,
 * check clock and padding behaviour and the main error codes. */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <functiondiscoverykeys_devpkey.h>
#include <avrt.h>
#include <math.h>
#include <stdio.h>

static const GUID SUBTYPE_FLOAT = { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static int ok = 1;
#define CHECK(c, ...) do { if (!(c)) { ok = 0; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)
static double phase;

static void fill(BYTE *p, UINT32 frames, const WAVEFORMATEX *wf, int is_float) {
    for (UINT32 i = 0; i < frames; i++) {
        double s = 0.4 * sin(phase); phase += 2 * M_PI * 440.0 / wf->nSamplesPerSec;
        for (int c = 0; c < wf->nChannels; c++) {
            if (is_float) ((float *)p)[i * wf->nChannels + c] = (float)s;
            else ((short *)p)[i * wf->nChannels + c] = (short)(s * 32767);
        }
    }
}

int main(int argc, char **argv) {
    double secs = argc > 1 ? atof(argv[1]) : 1.0;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en, "CoCreateInstance(MMDeviceEnumerator) hr=%lx", hr);
    if (!en) { printf("AUDIO FAIL\n"); return 1; }

    IMMDeviceCollection *col; UINT n = 0;
    IMMDeviceEnumerator_EnumAudioEndpoints(en, eRender, DEVICE_STATE_ACTIVE, &col);
    IMMDeviceCollection_GetCount(col, &n); IMMDeviceCollection_Release(col);
    CHECK(n >= 1, "render endpoints %u", n);
    IMMDeviceEnumerator_EnumAudioEndpoints(en, eCapture, DEVICE_STATE_ACTIVE, &col);
    UINT nc = 9; IMMDeviceCollection_GetCount(col, &nc); IMMDeviceCollection_Release(col);

    IMMDevice *dev = NULL;
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK, "default endpoint");
    LPWSTR id; IMMDevice_GetId(dev, &id);
    IMMDevice *dev2 = NULL;
    CHECK(IMMDeviceEnumerator_GetDevice(en, id, &dev2) == S_OK, "GetDevice(id)");
    if (dev2) IMMDevice_Release(dev2);
    IMMEndpoint *ep; EDataFlow flow = 9;
    CHECK(IMMDevice_QueryInterface(dev, &IID_IMMEndpoint, (void **)&ep) == S_OK && IMMEndpoint_GetDataFlow(ep, &flow) == S_OK && flow == eRender, "IMMEndpoint");
    IMMEndpoint_Release(ep);
    IPropertyStore *ps; PROPVARIANT pv; PropVariantInit(&pv);
    IMMDevice_OpenPropertyStore(dev, STGM_READ, &ps);
    IPropertyStore_GetValue(ps, &PKEY_Device_FriendlyName, &pv);
    CHECK(pv.vt == VT_LPWSTR, "FriendlyName vt=%d", pv.vt);
    printf("endpoint: %ls  id=%ls  (%u render, %u capture)\n", pv.vt == VT_LPWSTR ? pv.pwszVal : L"?", id, n, nc);
    PropVariantClear(&pv); CoTaskMemFree(id);
    IPropertyStore_GetValue(ps, &PKEY_AudioEngine_DeviceFormat, &pv);
    CHECK(pv.vt == VT_BLOB && pv.blob.cbSize >= sizeof(WAVEFORMATEX), "DeviceFormat blob");
    PropVariantClear(&pv); IPropertyStore_Release(ps);
    IMMDevice *cap = (void *)1;
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eCapture, eConsole, &cap) == E_NOTFOUND && !cap, "no capture endpoint -> E_NOTFOUND");

    /* ---- event-driven float stream in the mix format */
    IAudioClient *ac = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK, "Activate IAudioClient");
    IAudioClient3 *ac3 = NULL;
    CHECK(IAudioClient_QueryInterface(ac, &IID_IAudioClient3, (void **)&ac3) == S_OK, "QI IAudioClient3");
    if (ac3) IAudioClient3_Release(ac3);
    WAVEFORMATEX *mix = NULL;
    IAudioClient_GetMixFormat(ac, &mix);
    WAVEFORMATEXTENSIBLE *mx = (WAVEFORMATEXTENSIBLE *)mix;
    CHECK(mix->wFormatTag == WAVE_FORMAT_EXTENSIBLE && IsEqualGUID(&mx->SubFormat, &SUBTYPE_FLOAT), "mix format is float");
    printf("mix: %lu Hz, %u ch, mask %#lx\n", mix->nSamplesPerSec, mix->nChannels, mx->dwChannelMask);
    REFERENCE_TIME defp, minp; IAudioClient_GetDevicePeriod(ac, &defp, &minp);
    UINT32 tmp;
    CHECK(IAudioClient_GetBufferSize(ac, &tmp) == AUDCLNT_E_NOT_INITIALIZED, "GetBufferSize before Initialize");
    hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, mix, NULL);
    CHECK(hr == S_OK, "Initialize(event) hr=%lx", hr);
    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 0, 0, mix, NULL) == AUDCLNT_E_ALREADY_INITIALIZED, "double Initialize");
    CHECK(IAudioClient_Start(ac) == AUDCLNT_E_EVENTHANDLE_NOT_SET, "Start without event");
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    IAudioClient_SetEventHandle(ac, ev);
    UINT32 bufsize = 0; IAudioClient_GetBufferSize(ac, &bufsize);
    IAudioRenderClient *rc = NULL; IAudioClock *clk = NULL; ISimpleAudioVolume *vol = NULL;
    CHECK(IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc) == S_OK, "GetService render");
    CHECK(IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&clk) == S_OK, "GetService clock");
    CHECK(IAudioClient_GetService(ac, &IID_ISimpleAudioVolume, (void **)&vol) == S_OK, "GetService volume");
    BYTE *buf;
    CHECK(IAudioRenderClient_GetBuffer(rc, bufsize + 1, &buf) == AUDCLNT_E_BUFFER_TOO_LARGE, "GetBuffer too large");
    IAudioRenderClient_GetBuffer(rc, bufsize, &buf); fill(buf, bufsize, mix, 1); IAudioRenderClient_ReleaseBuffer(rc, bufsize, 0);
    ISimpleAudioVolume_SetMasterVolume(vol, 0.8f, NULL);
    DWORD task = 0; HANDLE av = AvSetMmThreadCharacteristicsW(L"Pro Audio", &task);
    CHECK(av != NULL, "AvSetMmThreadCharacteristics");
    UINT64 freq; IAudioClock_GetFrequency(clk, &freq);
    CHECK(IAudioClient_Start(ac) == S_OK, "Start");
    REFERENCE_TIME lat = 0; IAudioClient_GetStreamLatency(ac, &lat);
    DWORD warm = (DWORD)(lat / 10000) + 150, t0 = GetTickCount(), tw = 0; int events = 0, timeouts = 0; UINT64 written = bufsize, pos, qpc, pw = 0, taken_w = 0;
    while (GetTickCount() - t0 < (DWORD)(secs * 1000) + warm) {
        if (!tw && GetTickCount() - t0 >= warm) {
            tw = GetTickCount(); IAudioClock_GetPosition(clk, &pw, &qpc);
            UINT32 p0; IAudioClient_GetCurrentPadding(ac, &p0); taken_w = written - p0;
        }
        if (WaitForSingleObject(ev, 500) != WAIT_OBJECT_0) { timeouts++; continue; }
        events++;
        UINT32 pad; IAudioClient_GetCurrentPadding(ac, &pad);
        UINT32 room = bufsize - pad;
        if (room && IAudioRenderClient_GetBuffer(rc, room, &buf) == S_OK) { fill(buf, room, mix, 1); IAudioRenderClient_ReleaseBuffer(rc, room, 0); written += room; }
    }
    DWORD t1 = GetTickCount();
    double el = (t1 - t0) / 1000.0, elw = (t1 - tw) / 1000.0;
    UINT32 padn; IAudioClient_GetCurrentPadding(ac, &padn);
    IAudioClock_GetPosition(clk, &pos, &qpc);
    double rate = ((double)(pos - pw) / freq) / elw, taken = (double)(written - padn) / mix->nSamplesPerSec;
    double crate = ((double)(written - padn - taken_w) / mix->nSamplesPerSec) / elw;
    printf("event mode: buffer %u frames, period %.1f ms, latency %.0f ms, %d events in %.2fs, consume rate %.3f, clock rate %.3f\n",
           bufsize, defp / 10000.0, lat / 10000.0, events, el, crate, rate);
    CHECK(timeouts == 0, "event timeouts %d", timeouts);
    CHECK(events > el * 80 && events < el * 120, "event rate %d in %.2fs", events, el);
    CHECK(crate > 0.95 && crate < 1.05, "consume rate %.3f", crate);
    CHECK(rate > 0.9 && rate < 1.1, "clock rate %.3f", rate);
    CHECK((double)pos / freq <= taken + 0.001, "clock ahead of consumed data");
    CHECK(IAudioClient_Reset(ac) == AUDCLNT_E_NOT_STOPPED, "Reset while running");
    IAudioClient_Stop(ac);
    CHECK(IAudioClient_Reset(ac) == S_OK, "Reset");
    UINT32 pad = 1; IAudioClient_GetCurrentPadding(ac, &pad);
    CHECK(pad == 0, "padding after reset %u", pad);
    AvRevertMmThreadCharacteristics(av);
    ISimpleAudioVolume_Release(vol); IAudioClock_Release(clk); IAudioRenderClient_Release(rc); IAudioClient_Release(ac);
    CoTaskMemFree(mix);

    /* ---- timer-driven 16-bit 48 kHz stereo stream (server converts) */
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
    WAVEFORMATEX *closest = (void *)1;
    CHECK(IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, &wf, &closest) == S_OK && !closest, "IsFormatSupported PCM16");
    WAVEFORMATEX bad = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 3, 3, 12, 0 };
    CHECK(IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, &bad, &closest) == AUDCLNT_E_UNSUPPORTED_FORMAT, "12-bit rejected");
    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, &wf, NULL) == S_OK, "Initialize PCM16 200ms");
    IAudioClient_GetBufferSize(ac, &bufsize);
    CHECK(bufsize == 9600, "200 ms buffer = %u frames", bufsize);
    IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc);
    IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&clk);
    IAudioClock_GetFrequency(clk, &freq);
    CHECK(IAudioRenderClient_ReleaseBuffer(rc, 10, 0) == AUDCLNT_E_OUT_OF_ORDER, "ReleaseBuffer without GetBuffer");
    IAudioRenderClient_GetBuffer(rc, bufsize / 2, &buf); fill(buf, bufsize / 2, &wf, 0); IAudioRenderClient_ReleaseBuffer(rc, bufsize / 2, 0);
    IAudioClient_Start(ac);
    IAudioClient_GetStreamLatency(ac, &lat); warm = (DWORD)(lat / 10000) + 150;
    t0 = GetTickCount(); tw = 0; int underruns = 0;
    while (GetTickCount() - t0 < (DWORD)(secs * 1000) + warm) {
        if (!tw && GetTickCount() - t0 >= warm) { tw = GetTickCount(); IAudioClock_GetPosition(clk, &pw, NULL); }
        Sleep(20);
        IAudioClient_GetCurrentPadding(ac, &pad);
        if (pad == 0) underruns++;
        UINT32 room = bufsize - pad;
        if (room > bufsize / 2) room = bufsize / 2;   /* keep ~100 ms queued, wrap-around exercised */
        if (pad < bufsize / 2 && IAudioRenderClient_GetBuffer(rc, bufsize / 2 - pad, &buf) == S_OK) {
            fill(buf, bufsize / 2 - pad, &wf, 0);
            IAudioRenderClient_ReleaseBuffer(rc, bufsize / 2 - pad, 0);
        }
    }
    t1 = GetTickCount(); elw = (t1 - tw) / 1000.0;
    IAudioClock_GetPosition(clk, &pos, NULL);
    rate = ((double)(pos - pw) / freq) / elw;
    printf("timer mode: PCM16 48 kHz, clock rate %.3f, underruns %d\n", rate, underruns);
    CHECK(freq == 48000 * 4, "shared-mode clock frequency is bytes/s (%llu)", (unsigned long long)freq);
    CHECK(underruns == 0, "underruns %d", underruns);
    CHECK(rate > 0.9 && rate < 1.1, "timer-mode clock rate %.3f", rate);
    IAudioClient_Stop(ac);
    IAudioClock_Release(clk); IAudioRenderClient_Release(rc); IAudioClient_Release(ac);

    IMMDevice_Release(dev); IMMDeviceEnumerator_Release(en);
    CoUninitialize();
    printf("%s\n", ok ? "AUDIO OK" : "AUDIO FAIL");
    return !ok;
}
