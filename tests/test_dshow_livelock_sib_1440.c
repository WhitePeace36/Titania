/* Regression test for DirectShow AudioRenderer::write_ds small-buffer livelock
 * (size_ == 16 * nBlockAlign with safe > 0) and DirectSound small-buffer write loops
 * (size_ == 16 * nBlockAlign, 4 * nBlockAlign, 1 * nBlockAlign). */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <mmreg.h>
#include <dshow.h>
#include <dsound.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

static HRESULT WINAPI mock_qi(IPin *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { *out = t; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_ref(IPin *t) { (void)t; return 1; }
static HRESULT WINAPI mock_enot(IPin *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI mock_dir(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_OUTPUT; return S_OK; }

static IPinVtbl mock_pin_vtbl = {
    .QueryInterface = mock_qi,
    .AddRef = mock_ref,
    .Release = mock_ref,
    .Connect = (void *)mock_enot,
    .ReceiveConnection = (void *)mock_enot,
    .Disconnect = (void *)mock_enot,
    .ConnectedTo = (void *)mock_enot,
    .ConnectionMediaType = (void *)mock_enot,
    .QueryPinInfo = (void *)mock_enot,
    .QueryDirection = mock_dir,
    .QueryId = (void *)mock_enot,
    .QueryAccept = (void *)mock_enot,
    .EnumMediaTypes = (void *)mock_enot,
    .QueryInternalConnections = (void *)mock_enot,
    .EndOfStream = (void *)mock_enot,
    .BeginFlush = (void *)mock_enot,
    .EndFlush = (void *)mock_enot,
    .NewSegment = (void *)mock_enot,
};

static IPin *find_input_pin(IBaseFilter *f)
{
    IEnumPins *e = NULL;
    IPin *p = NULL, *found = NULL;
    if (IBaseFilter_EnumPins(f, &e) != S_OK || !e) return NULL;
    while (IEnumPins_Next(e, 1, &p, NULL) == S_OK) {
        PIN_DIRECTION d = PINDIR_OUTPUT;
        IPin_QueryDirection(p, &d);
        if (d == PINDIR_INPUT) { found = p; break; }
        IPin_Release(p);
    }
    IEnumPins_Release(e);
    return found;
}

static void test_dshow_write_ds_livelock(void)
{
    IPin mock_out = { &mock_pin_vtbl };
    /* 8 Hz 16-bit stereo (size_ == 64 == 16 * 4) is the exact dshow.exe livelock repro;
     * also cover 16 Hz (64), 17 Hz (68), 1 Hz (64), and 8 Hz 8-bit mono (size_ == 16 == 16 * 1). */
    static const struct { DWORD rate; WORD ch; WORD bits; int iters; } cases[] = {
        { 8,  2, 16, 20 },
        { 16, 2, 16, 4 },
        { 17, 2, 16, 4 },
        { 1,  2, 16, 4 },
        { 8,  1, 8,  4 },
    };

    for (unsigned c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        WORD blk = (WORD)(cases[c].ch * (cases[c].bits / 8));
        for (int it = 0; it < cases[c].iters; it++) {
            IBaseFilter *ar = NULL;
            CHECK_HR(CoCreateInstance(&CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&ar), S_OK);
            if (!ar) continue;
            IPin *in = find_input_pin(ar);
            IMemInputPin *mi = NULL;
            CHECK(in != NULL);
            if (in) CHECK_HR(IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mi), S_OK);

            WAVEFORMATEX wf;
            memset(&wf, 0, sizeof wf);
            wf.wFormatTag = WAVE_FORMAT_PCM;
            wf.nChannels = cases[c].ch;
            wf.nSamplesPerSec = cases[c].rate;
            wf.wBitsPerSample = cases[c].bits;
            wf.nBlockAlign = blk;
            wf.nAvgBytesPerSec = wf.nSamplesPerSec * wf.nBlockAlign;

            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof mt);
            mt.majortype = MEDIATYPE_Audio;
            mt.subtype = MEDIASUBTYPE_PCM;
            mt.formattype = FORMAT_WaveFormatEx;
            mt.bFixedSizeSamples = TRUE;
            mt.lSampleSize = blk;
            mt.cbFormat = sizeof wf;
            mt.pbFormat = (BYTE *)&wf;

            CHECK_HR(IPin_ReceiveConnection(in, &mock_out, &mt), S_OK);

            IMemAllocator *alloc = NULL;
            ALLOCATOR_PROPERTIES req = { 2, 1024, blk, 0 }, act;
            CHECK_HR(CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc), S_OK);
            if (alloc && mi) {
                CHECK_HR(IMemAllocator_SetProperties(alloc, &req, &act), S_OK);
                CHECK_HR(IMemAllocator_Commit(alloc), S_OK);
                CHECK_HR(IBaseFilter_Run(ar, 0), S_OK);
                /* Let DirectSound mixer advance write cursor ahead of play cursor (safe > 0). */
                if ((it & 1) == 0) Sleep(25);

                IMediaSample *smp = NULL;
                CHECK_HR(IMemAllocator_GetBuffer(alloc, &smp, NULL, NULL, 0), S_OK);
                if (smp) {
                    BYTE *p = NULL;
                    IMediaSample_GetPointer(smp, &p);
                    DWORD len = (DWORD)blk * 8;
                    memset(p, cases[c].bits == 8 ? 0x80 : 0, len);
                    IMediaSample_SetActualDataLength(smp, (LONG)len);
                    DWORD t0 = GetTickCount();
                    CHECK_HR(IMemInputPin_Receive(mi, smp), S_OK);
                    DWORD dt = GetTickCount() - t0;
                    CHECK(dt < 2000);
                    /* On first 8 Hz stereo iteration, also fill past size_ (64B) to exercise wait + drain resume. */
                    if (c == 0 && it == 0) {
                        DWORD over = (DWORD)blk * 12;
                        memset(p, 0, over);
                        IMediaSample_SetActualDataLength(smp, (LONG)over);
                        t0 = GetTickCount();
                        CHECK_HR(IMemInputPin_Receive(mi, smp), S_OK);
                        dt = GetTickCount() - t0;
                        CHECK(dt < 4000);
                    }
                    IMediaSample_Release(smp);
                }
                CHECK_HR(IBaseFilter_Stop(ar), S_OK);
                IMemAllocator_Decommit(alloc);
                IMemAllocator_Release(alloc);
            }
            if (in) {
                IPin_Disconnect(in);
                IPin_Release(in);
            }
            if (mi) IMemInputPin_Release(mi);
            CHECK(IBaseFilter_Release(ar) == 0);
        }
    }
}

static void test_dsound_small_buffers(void)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL);
    if (!hds) return;
    typedef HRESULT (WINAPI *dsc_fn)(const GUID *, IDirectSound **, IUnknown *);
    dsc_fn pDSC = (dsc_fn)(void *)GetProcAddress(hds, "DirectSoundCreate");
    CHECK(pDSC != NULL);
    if (!pDSC) { FreeLibrary(hds); return; }

    IDirectSound *ds = NULL;
    CHECK_HR(pDSC(NULL, &ds, NULL), DS_OK);
    if (!ds) { FreeLibrary(hds); return; }
    CHECK_HR(IDirectSound_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_NORMAL), DS_OK);

    /* Exercise size_ == 16 * nBlockAlign (64), 4 * nBlockAlign (16), and 1 * nBlockAlign (4), 20x each. */
    static const DWORD sizes[3] = { 64, 16, 4 };
    for (int s = 0; s < 3; s++) {
        DWORD sz = sizes[s];
        WAVEFORMATEX wf;
        memset(&wf, 0, sizeof wf);
        wf.wFormatTag = WAVE_FORMAT_PCM;
        wf.nChannels = 2;
        wf.nSamplesPerSec = 8;
        wf.wBitsPerSample = 16;
        wf.nBlockAlign = 4;
        wf.nAvgBytesPerSec = 32;

        DSBUFFERDESC desc;
        memset(&desc, 0, sizeof desc);
        desc.dwSize = sizeof desc;
        desc.dwFlags = DSBCAPS_GETCURRENTPOSITION2 | DSBCAPS_GLOBALFOCUS;
        desc.dwBufferBytes = sz;
        desc.lpwfxFormat = &wf;

        IDirectSoundBuffer *buf = NULL;
        CHECK_HR(IDirectSound_CreateSoundBuffer(ds, &desc, &buf, NULL), DS_OK);
        if (!buf) continue;
        CHECK_HR(IDirectSoundBuffer_Play(buf, 0, 0, DSBPLAY_LOOPING), DS_OK);

        for (int it = 0; it < 20; it++) {
            if (it == 0 || it == 10) Sleep(15);
            DWORD play = 0, wr = 0;
            CHECK_HR(IDirectSoundBuffer_GetCurrentPosition(buf, &play, &wr), DS_OK);
            CHECK(play < sz && wr < sz && (play % 4) == 0 && (wr % 4) == 0);
            DWORD safe = (wr + sz - play) % sz;
            DWORD max_space = sz - safe;
            CHECK(max_space >= 4);
            DWORD chunk = max_space < 16 ? max_space : 16;
            void *p1 = NULL, *p2 = NULL;
            DWORD n1 = 0, n2 = 0;
            CHECK_HR(IDirectSoundBuffer_Lock(buf, wr, chunk, &p1, &n1, &p2, &n2, 0), DS_OK);
            if (p1 && n1) memset(p1, 0, n1);
            if (p2 && n2) memset(p2, 0, n2);
            CHECK_HR(IDirectSoundBuffer_Unlock(buf, p1, n1, p2, n2), DS_OK);
        }

        CHECK_HR(IDirectSoundBuffer_Stop(buf), DS_OK);
        CHECK(IDirectSoundBuffer_Release(buf) == 0);
    }

    CHECK(IDirectSound_Release(ds) == 0);
    FreeLibrary(hds);
}

int main(void)
{
    CHECK_HR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);
    test_dshow_write_ds_livelock();
    test_dsound_small_buffers();
    CoUninitialize();
    if (fails) {
        printf("TEST_DSHOW_LIVELOCK_SIB_1440 FAIL (%d)\n", fails);
        return 1;
    }
    printf("TEST_DSHOW_LIVELOCK_SIB_1440 OK\n");
    return 0;
}
