/* wave_1064_audit38_audio_media: Deep Code Audit #38 (audio & media) regressions
 *   - mixer handles: mixerGetDevCaps / mixerGetID / mixerMessage on a handle another thread is closing read the
 *     mixer only under the handle lock (src/winmm_wave.cpp read m->id after the lock, racing mixerClose's delete)
 *   - MFCreateMFByteStreamOnStream: concurrent IMFByteStream::Read calls each get their own bytes; the IStream's
 *     Seek + Read and the position update are one step (src/mfsource.cpp let two readers read the same bytes)
 *   - the CoTaskMemAlloc results now checked (E_OUTOFMEMORY): XAPO GetRegistrationProperties, MFTEnum keep their
 *     success and E_POINTER contracts */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <mmsystem.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <xapo.h>
#include <stdio.h>
#include <string.h>

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

/* ---- mixer handles closed while other threads use them */
static volatile HMIXER cur_mixer;
static volatile LONG mixer_stop, mixer_bad;

static DWORD WINAPI mixer_user(void *arg)
{
    (void)arg;
    while (!mixer_stop) {
        HMIXER h = cur_mixer;
        MIXERCAPSW caps;
        UINT id = 0xdead;
        MMRESULT r = mixerGetDevCapsW((UINT_PTR)h, &caps, sizeof caps);
        if (r != MMSYSERR_NOERROR && r != MMSYSERR_BADDEVICEID) InterlockedIncrement(&mixer_bad);
        r = mixerGetID((HMIXEROBJ)h, &id, MIXER_OBJECTF_HMIXER);
        if (r != MMSYSERR_NOERROR && r != MMSYSERR_INVALHANDLE) InterlockedIncrement(&mixer_bad);
        if (r == MMSYSERR_NOERROR && id >= mixerGetNumDevs()) InterlockedIncrement(&mixer_bad);
        r = (MMRESULT)mixerMessage(h, 0x4000 /* DRV_USER */, 0, 0);
        if (r != MMSYSERR_NOTSUPPORTED && r != MMSYSERR_INVALHANDLE) InterlockedIncrement(&mixer_bad);
    }
    return 0;
}

static void test_mixer_close_race(void)
{
    UINT n = mixerGetNumDevs();
    HMIXER h = NULL;
    UINT id = 0;
    /* misuse first: no handle, a closed handle */
    ok(mixerGetID((HMIXEROBJ)(UINT_PTR)0x7ff0, &id, MIXER_OBJECTF_HMIXER) == MMSYSERR_INVALHANDLE, "mixerGetID bogus handle");
    ok(mixerMessage((HMIXER)(UINT_PTR)0x7ff0, 0x4000, 0, 0) == MMSYSERR_INVALHANDLE, "mixerMessage bogus handle");
    if (!n) { printf("no mixer devices: race part skipped\n"); return; }
    ok(mixerOpen(&h, 0, 0, 0, 0) == MMSYSERR_NOERROR && h, "mixerOpen");
    if (!h) return;
    ok(mixerGetID((HMIXEROBJ)h, &id, MIXER_OBJECTF_HMIXER) == MMSYSERR_NOERROR && id == 0, "mixerGetID open handle: %u", id);
    MIXERCAPSW caps;
    ok(mixerGetDevCapsW((UINT_PTR)h, &caps, sizeof caps) == MMSYSERR_NOERROR, "mixerGetDevCaps by handle");
    ok(mixerMessage(h, 0x4000, 0, 0) == MMSYSERR_NOTSUPPORTED, "mixerMessage open handle");
    ok(mixerClose(h) == MMSYSERR_NOERROR, "mixerClose");
    ok(mixerGetID((HMIXEROBJ)h, &id, MIXER_OBJECTF_HMIXER) == MMSYSERR_INVALHANDLE, "mixerGetID closed handle");
    ok(mixerClose(h) == MMSYSERR_INVALHANDLE, "mixerClose twice");

    HANDLE t[3];
    for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, mixer_user, NULL, 0, NULL);
    for (int i = 0; i < 3000; i++) {
        HMIXER m = NULL;
        if (mixerOpen(&m, i % n, 0, 0, 0) != MMSYSERR_NOERROR) { InterlockedIncrement(&mixer_bad); continue; }
        cur_mixer = m;
        mixerClose(m);   /* deleted while the users may still be looking it up */
    }
    mixer_stop = 1;
    ok(WaitForMultipleObjects(3, t, TRUE, 10000) == WAIT_OBJECT_0, "mixer users finish");
    for (int i = 0; i < 3; i++) CloseHandle(t[i]);
    ok(mixer_bad == 0, "mixer race: %ld unexpected results", mixer_bad);
}

/* ---- IMFByteStream over an IStream, read by several threads at once */
#define BS_DWORDS (64 * 1024)
#define BS_CHUNK 16   /* DWORDs per Read */
static IMFByteStream *shared_bs;
static volatile LONG chunk_seen[BS_DWORDS / BS_CHUNK], bs_bad, bs_bytes;

static DWORD WINAPI bs_reader(void *arg)
{
    (void)arg;
    DWORD buf[BS_CHUNK];
    for (;;) {
        ULONG got = 0;
        if (FAILED(IMFByteStream_Read(shared_bs, (BYTE *)buf, sizeof buf, &got))) { InterlockedIncrement(&bs_bad); break; }
        if (!got) break;
        InterlockedExchangeAdd(&bs_bytes, (LONG)got);
        /* every read starts at a chunk boundary and is contiguous: the stream gives each reader its own bytes */
        if (got != sizeof buf || buf[0] % BS_CHUNK) { InterlockedIncrement(&bs_bad); continue; }
        for (int i = 1; i < BS_CHUNK; i++) if (buf[i] != buf[0] + i) { InterlockedIncrement(&bs_bad); break; }
        if (buf[0] < BS_DWORDS && InterlockedIncrement(&chunk_seen[buf[0] / BS_CHUNK]) != 1) InterlockedIncrement(&bs_bad);
    }
    return 0;
}

static void test_bytestream_concurrent_read(void)
{
    typedef HRESULT (WINAPI *onstream_t)(IStream *, IMFByteStream **);
    onstream_t onstream = (onstream_t)(void *)GetProcAddress(GetModuleHandleA("mfplat.dll"), "MFCreateMFByteStreamOnStream");
    ok(onstream != NULL, "MFCreateMFByteStreamOnStream export");
    if (!onstream) return;
    IStream *stm = NULL;
    ok(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
    if (!stm) return;
    static DWORD data[BS_DWORDS];
    for (DWORD i = 0; i < BS_DWORDS; i++) data[i] = i;
    ULONG n = 0;
    ok(IStream_Write(stm, data, sizeof data, &n) == S_OK && n == sizeof data, "IStream_Write");
    ok(onstream(NULL, &shared_bs) == E_POINTER, "MFCreateMFByteStreamOnStream(NULL)");
    ok(onstream(stm, &shared_bs) == S_OK && shared_bs, "MFCreateMFByteStreamOnStream");
    IStream_Release(stm);
    if (!shared_bs) return;

    HANDLE t[4];
    for (int i = 0; i < 4; i++) t[i] = CreateThread(NULL, 0, bs_reader, NULL, 0, NULL);
    ok(WaitForMultipleObjects(4, t, TRUE, 30000) == WAIT_OBJECT_0, "readers finish");
    for (int i = 0; i < 4; i++) CloseHandle(t[i]);
    ok(bs_bad == 0, "concurrent reads: %ld duplicated, torn or failed reads", bs_bad);
    ok(bs_bytes == (LONG)sizeof data, "concurrent reads: %ld bytes of %u", bs_bytes, (unsigned)sizeof data);
    LONG missing = 0;
    for (int i = 0; i < BS_DWORDS / BS_CHUNK; i++) missing += chunk_seen[i] != 1;
    ok(missing == 0, "concurrent reads: %ld chunks not read exactly once", missing);
    QWORD pos = 0;
    ok(IMFByteStream_GetCurrentPosition(shared_bs, &pos) == S_OK && pos == sizeof data, "position after reads: %llu", (unsigned long long)pos);
    IMFByteStream_Release(shared_bs);
}

/* ---- the allocation sites now checked: their success and misuse contracts */
static void test_alloc_sites(void)
{
    GUID *clsids = (GUID *)1;
    UINT32 count = 7;
    ok(MFTEnum(MFT_CATEGORY_AUDIO_DECODER, 0, NULL, NULL, NULL, NULL, &count) == E_POINTER, "MFTEnum(NULL clsids)");
    clsids = NULL; count = 0;
    ok(MFTEnum(MFT_CATEGORY_AUDIO_DECODER, 0, NULL, NULL, NULL, &clsids, &count) == S_OK && count && clsids, "MFTEnum: %u", count);
    CoTaskMemFree(clsids);

    HMODULE xa = LoadLibraryA("xaudio2_9.dll");
    typedef HRESULT (WINAPI *fx_t)(IUnknown **);
    fx_t meter = xa ? (fx_t)(void *)GetProcAddress(xa, "CreateAudioVolumeMeter") : NULL;
    ok(meter != NULL, "CreateAudioVolumeMeter export");
    IUnknown *unk = NULL;
    IXAPO *x = NULL;
    if (meter && meter(&unk) == S_OK && unk) IUnknown_QueryInterface(unk, &IID_IXAPO, (void **)&x);
    ok(x != NULL, "volume meter IXAPO");
    if (x) {
        XAPO_REGISTRATION_PROPERTIES *rp = NULL;
        ok(IXAPO_GetRegistrationProperties(x, NULL) == E_POINTER, "GetRegistrationProperties(NULL)");
        ok(IXAPO_GetRegistrationProperties(x, &rp) == S_OK && rp && rp->MaxInputBufferCount == 1, "GetRegistrationProperties");
        CoTaskMemFree(rp);
        IXAPO_Release(x);
    }
    if (unk) IUnknown_Release(unk);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    ok(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup");
    test_mixer_close_race();
    test_bytestream_concurrent_read();
    test_alloc_sites();
    MFShutdown();
    CoUninitialize();
    printf("%d checks, %d failures\n", checks, failures);
    if (failures) return 1;
    printf("WAVE_1064 OK\n");
    return 0;
}
