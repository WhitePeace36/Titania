/* Regression test for H8-C-4-SIB-AUDIOKEEP:
 * AudioStandIn::open_again (src/util/audio_keep.h) must spawn via tt_thread_create_native
 * (TEB_STF_SKIP_THREAD_ATTACH) so it never blocks on tt_loader_lock in DLL_THREAD_ATTACH/DETACH
 * when device invalidation or teardown happens while the loader lock is held. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { g_fail++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

enum { UNPLUG = 1, PLUG = 2, QUANTA = 13, WRITTEN = 14, LOSE_ALL = 18 };
static LONGLONG (WINAPI *g_hook)(int);
static LONGLONG g_quanta;
static int g_new;

static void tick(void)
{
    Sleep(5);
    LONGLONG q = g_hook(QUANTA);
    if (q < g_quanta) g_new = 1;
    g_quanta = q;
}

typedef LONG (WINAPI *pfn_LdrLockLoaderLock)(ULONG, ULONG *, ULONG_PTR *);
typedef LONG (WINAPI *pfn_LdrUnlockLoaderLock)(ULONG, ULONG_PTR);

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pfn_LdrLockLoaderLock pLock = (pfn_LdrLockLoaderLock)(void *)GetProcAddress(ntdll, "LdrLockLoaderLock");
    pfn_LdrUnlockLoaderLock pUnlock = (pfn_LdrUnlockLoaderLock)(void *)GetProcAddress(ntdll, "LdrUnlockLoaderLock");
    CHECK(pLock && pUnlock, "LdrLockLoaderLock/Unlock missing");

    HMODULE mm = LoadLibraryA("mmdevapi.dll");
    g_hook = (LONGLONG (WINAPI *)(int))(void *)GetProcAddress(mm, "TitaniaAudioTest");
    CHECK(mm && g_hook, "mmdevapi!TitaniaAudioTest missing (run with TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=512)");
    if (g_fail) return 1;

    static const WAVEFORMATEX fmt = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    static BYTE pcm[48000 * 4 / 20]; /* 50 ms of silence */
    WAVEHDR hdrs[40];
    HWAVEOUT hwo = NULL;
    MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &fmt, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && hwo, "waveOutOpen=%u", mr);
    if (g_fail) return 1;

    memset(hdrs, 0, sizeof hdrs);
    for (int i = 0; i < 40; i++) {
        hdrs[i].lpData = (LPSTR)pcm;
        hdrs[i].dwBufferLength = sizeof pcm;
        CHECK(waveOutPrepareHeader(hwo, &hdrs[i], sizeof hdrs[i]) == MMSYSERR_NOERROR, "prep %d", i);
        CHECK(waveOutWrite(hwo, &hdrs[i], sizeof hdrs[i]) == MMSYSERR_NOERROR, "write %d", i);
    }

    /* Wait for active playback on the mock device before acquiring the loader lock. */
    ULONGLONG t0 = GetTickCount64();
    while (GetTickCount64() - t0 < 1500 && g_hook(QUANTA) < 2) tick();
    CHECK(g_hook(QUANTA) >= 2, "initial stream did not start (quanta=%lld)", g_hook(QUANTA));

    /* Hold tt_loader_lock (as DllMain(DLL_PROCESS_DETACH) does), then invalidate the stream.
     * AudioStandIn::open_again must NOT block on tt_loader_lock in DLL_THREAD_ATTACH. */
    ULONG_PTR cookie = 0;
    LONG st = pLock(0, NULL, &cookie);
    CHECK(st == 0, "LdrLockLoaderLock=%#lx", (unsigned long)st);

    tick();
    g_new = 0;
    CHECK(!g_hook(LOSE_ALL), "LOSE_ALL");

    LONGLONG w = 0;
    t0 = GetTickCount64();
    while (GetTickCount64() - t0 < 1500 && !(g_new && (w = g_hook(WRITTEN)) >= 1)) tick();
    CHECK(g_new && w >= 1, "AudioKeep::open_again blocked on loader lock (new=%d quanta=%lld written=%lld)",
          g_new, g_quanta, w);

    st = pUnlock(0, cookie);
    CHECK(st == 0, "LdrUnlockLoaderLock=%#lx", (unsigned long)st);

    waveOutReset(hwo);
    for (int i = 0; i < 40; i++) waveOutUnprepareHeader(hwo, &hdrs[i], sizeof hdrs[i]);
    waveOutClose(hwo);
    FreeLibrary(mm);

    if (!g_fail) printf("TEST_H8_W4D_AUDIOKEEP_1440 OK\n");
    fflush(stdout);
    return g_fail != 0;
}
