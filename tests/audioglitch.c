/* Audio glitch benchmark (not part of make check; docs/BENCHMARKS.md has the method).
 *
 *   audioglitch.exe SECONDS [mmcss|plain] [WORK_US]
 *
 * A game-style WASAPI client: shared mode, event driven, the default 10 ms period (30 ms buffer). Its
 * audio thread waits for the event, burns WORK_US of CPU (decoding/mixing, default 1000) and refills
 * the buffer with silence. With "mmcss" the thread first calls AvSetMmThreadCharacteristics("Pro Audio")
 * as games and middleware do. Reported:
 *   underruns  wakes that found the buffer empty: the engine had nothing left to play (audible gap)
 *   late       wakes more than one period after the previous one (the thread missed a period)
 *   p99/max    wake-to-wake interval beyond the period, in microseconds
 * Run it under CPU load (e.g. stress-ng --cpu 2*nproc) against a real sound server; the engine's own
 * period thread is Titania's, so it is measured too (an engine that starves shows up as underruns). */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <initguid.h>
#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <avrt.h>

static int cmp(const void *a, const void *b) { LONGLONG x = *(const LONGLONG *)a, y = *(const LONGLONG *)b; return x < y ? -1 : x > y; }

int main(int argc, char **argv)
{
    int seconds = argc > 1 ? atoi(argv[1]) : 10;
    int mmcss = argc > 2 ? !strcmp(argv[2], "mmcss") : 1;
    int work_us = argc > 3 ? atoi(argv[3]) : 1000;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    IAudioClient *ac = NULL;
    IAudioRenderClient *rc = NULL;
    WAVEFORMATEX *wf = NULL;
    if (FAILED(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en))
        || FAILED(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev))
        || FAILED(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac))
        || FAILED(IAudioClient_GetMixFormat(ac, &wf))
        || FAILED(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0, 0, wf, NULL))) {
        printf("no audio device\n");
        return 1;
    }
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    UINT32 size = 0;
    IAudioClient_SetEventHandle(ac, ev);
    IAudioClient_GetBufferSize(ac, &size);
    IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc);
    REFERENCE_TIME def = 0, min = 0;
    IAudioClient_GetDevicePeriod(ac, &def, &min);
    HANDLE av = NULL;
    DWORD idx = 0;
    if (mmcss) av = AvSetMmThreadCharacteristicsW(L"Pro Audio", &idx);
    BYTE *p;
    if (SUCCEEDED(IAudioRenderClient_GetBuffer(rc, size, &p))) IAudioRenderClient_ReleaseBuffer(rc, size, AUDCLNT_BUFFERFLAGS_SILENT);
    LARGE_INTEGER f, t0, prev, now;
    QueryPerformanceFrequency(&f);
    LONGLONG period_us = def / 10;
    int cap = seconds * 2000 + 100, n = 0, underruns = 0, late = 0;
    LONGLONG *gaps = malloc(sizeof *gaps * cap);
    IAudioClient_Start(ac);
    QueryPerformanceCounter(&t0);
    prev = t0;
    for (;;) {
        WaitForSingleObject(ev, 1000);
        QueryPerformanceCounter(&now);
        if ((now.QuadPart - t0.QuadPart) / f.QuadPart >= seconds) break;
        LONGLONG gap = (now.QuadPart - prev.QuadPart) * 1000000 / f.QuadPart;
        prev = now;
        UINT32 pad = 0;
        IAudioClient_GetCurrentPadding(ac, &pad);
        if (n > 5) {   /* past the start */
            if (pad == 0) underruns++;
            if (gap > 2 * period_us) late++;
            if (n < cap) gaps[n] = gap > period_us ? gap - period_us : 0;
        } else if (n < cap) gaps[n] = 0;
        n++;
        LARGE_INTEGER w;   /* the thread's own work: decoding, mixing */
        do QueryPerformanceCounter(&w); while ((w.QuadPart - now.QuadPart) * 1000000 / f.QuadPart < work_us);
        UINT32 room = size - pad;
        if (room && SUCCEEDED(IAudioRenderClient_GetBuffer(rc, room, &p))) IAudioRenderClient_ReleaseBuffer(rc, room, AUDCLNT_BUFFERFLAGS_SILENT);
    }
    IAudioClient_Stop(ac);
    if (n > cap) n = cap;
    qsort(gaps, n, sizeof *gaps, cmp);
    printf("audioglitch: %s, %d s, period %lld us, buffer %u frames, work %d us: wakes %d underruns %d late %d p99 %lld us max %lld us\n",
           mmcss ? "mmcss" : "plain", seconds, period_us, size, work_us, n, underruns, late, n ? gaps[n * 99 / 100] : 0, n ? gaps[n - 1] : 0);
    if (av) AvRevertMmThreadCharacteristics(av);
    return 0;
}
