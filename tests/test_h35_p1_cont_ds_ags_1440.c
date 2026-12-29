/*
 * Regression test for Bug Hunt 35 P1 H35-CONT-03 (DirectSound DsLock + AMD AGS ags_lock_word):
 *   - Migrates DsLock (src/dsound_internal.h) and ags_lock_word (src/amd_ags.cpp) from
 *     thundering-herd FUTEX_WAKE(INT_MAX) to wake-1 with tt_blocked_futex + SIB-SIGFENCE
 *     ordering (SUSP-FUTEX-1 safe).
 *   - Exercises heavy multi-threaded contention combined with SuspendThread/ResumeThread
 *     and TerminateThread on both locks to verify zero stranded wake-1 deadlocks.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <dsound.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN64
#define AGS_DLL_NAME "amd_ags_x64.dll"
#else
#define AGS_DLL_NAME "amd_ags_x86.dll"
#endif

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(" (err=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

static int wait_advance(volatile LONG *counter, LONG before, DWORD ms)
{
    DWORD t0 = GetTickCount();
    while (InterlockedCompareExchange(counter, 0, 0) == before) {
        if ((DWORD)(GetTickCount() - t0) >= ms) return 0;
        Sleep(1);
    }
    return 1;
}

/* ============================================================================
 * 1. DirectSound DsLock (dev->lock) contention + Suspend/Resume + TerminateThread
 * ============================================================================ */
typedef HRESULT (WINAPI *pDirectSoundCreate8)(LPCGUID, LPDIRECTSOUND8 *, LPUNKNOWN);

#define N_WORKERS 6

typedef struct {
    IDirectSoundBuffer *buf;
    volatile LONG *stop;
    volatile LONG iters;
    int id;
} DsWorkerCtx;

static DWORD WINAPI ds_worker(LPVOID arg)
{
    DsWorkerCtx *c = (DsWorkerCtx *)arg;
    DWORD play_pos = 0, write_pos = 0, status = 0;
    LONG vol = 0;
    while (!InterlockedCompareExchange(c->stop, 0, 0)) {
        IDirectSoundBuffer_GetCurrentPosition(c->buf, &play_pos, &write_pos);
        IDirectSoundBuffer_SetVolume(c->buf, (c->id & 1) ? -100 : -200);
        IDirectSoundBuffer_GetVolume(c->buf, &vol);
        IDirectSoundBuffer_GetStatus(c->buf, &status);
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void test_dsound_dslock(void)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "LoadLibraryA(dsound.dll)");
    if (!hds) return;
    pDirectSoundCreate8 create8 = (pDirectSoundCreate8)GetProcAddress(hds, "DirectSoundCreate8");
    CHECK(create8 != NULL, "GetProcAddress(DirectSoundCreate8)");
    if (!create8) { FreeLibrary(hds); return; }

    IDirectSound8 *ds = NULL;
    HRESULT hr = create8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    if (hr != DS_OK || !ds) { FreeLibrary(hds); return; }

    hr = IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_NORMAL);
    CHECK(hr == DS_OK, "SetCooperativeLevel hr=0x%08lx", (unsigned long)hr);

    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof wfx);
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 44100 * 4;

    DSBUFFERDESC desc;
    memset(&desc, 0, sizeof desc);
    desc.dwSize = sizeof desc;
    desc.dwFlags = DSBCAPS_CTRLVOLUME | DSBCAPS_CTRLFREQUENCY | DSBCAPS_GETCURRENTPOSITION2 | DSBCAPS_GLOBALFOCUS;
    desc.dwBufferBytes = 44100 * 4 / 10;
    desc.lpwfxFormat = &wfx;

    IDirectSoundBuffer *buf = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &desc, &buf, NULL);
    CHECK(hr == DS_OK && buf != NULL, "CreateSoundBuffer hr=0x%08lx", (unsigned long)hr);
    if (hr != DS_OK || !buf) {
        IDirectSound8_Release(ds);
        FreeLibrary(hds);
        return;
    }

    /* 1a: SuspendThread/ResumeThread storm under 6-thread DsLock contention */
    {
        volatile LONG stop = 0;
        DsWorkerCtx ctx[N_WORKERS];
        HANDLE th[N_WORKERS];
        int created = 0;
        for (int i = 0; i < N_WORKERS; i++) {
            ctx[i].buf = buf;
            ctx[i].stop = &stop;
            ctx[i].iters = 0;
            ctx[i].id = i;
            th[i] = CreateThread(NULL, 0, ds_worker, &ctx[i], 0, NULL);
            CHECK(th[i] != NULL, "ds suspend worker %d", i);
            if (th[i]) created++;
        }
        if (created == N_WORKERS) {
            for (int i = 0; i < N_WORKERS; i++)
                CHECK(wait_advance(&ctx[i].iters, 0, 3000), "ds worker %d warmup", i);

            for (int r = 0; r < 30; r++) {
                int vic = r % N_WORKERS;
                int peer = (vic + 1) % N_WORKERS;
                DWORD sc = SuspendThread(th[vic]);
                CHECK(sc != (DWORD)-1, "ds SuspendThread round %d", r);
                LONG p0 = InterlockedCompareExchange(&ctx[peer].iters, 0, 0);
                CHECK(wait_advance(&ctx[peer].iters, p0, 2000),
                      "ds peer %d stalled while worker %d suspended (round %d)", peer, vic, r);
                DWORD rc = ResumeThread(th[vic]);
                CHECK(rc != (DWORD)-1, "ds ResumeThread round %d", r);
                LONG v0 = InterlockedCompareExchange(&ctx[vic].iters, 0, 0);
                CHECK(wait_advance(&ctx[vic].iters, v0, 2000),
                      "ds worker %d failed to resume (round %d)", vic, r);
            }
        }
        InterlockedExchange(&stop, 1);
        for (int i = 0; i < N_WORKERS; i++) {
            if (th[i]) {
                CHECK(WaitForSingleObject(th[i], 5000) == WAIT_OBJECT_0, "ds join worker %d", i);
                CloseHandle(th[i]);
            }
        }
    }

    /* 1b: TerminateThread under 6-thread DsLock contention (wake-1 relay check) */
    {
        volatile LONG stop = 0;
        DsWorkerCtx ctx[N_WORKERS];
        HANDLE th[N_WORKERS];
        int created = 0;
        for (int i = 0; i < N_WORKERS; i++) {
            ctx[i].buf = buf;
            ctx[i].stop = &stop;
            ctx[i].iters = 0;
            ctx[i].id = i;
            th[i] = CreateThread(NULL, 0, ds_worker, &ctx[i], 0, NULL);
            CHECK(th[i] != NULL, "ds term worker %d", i);
            if (th[i]) created++;
        }
        if (created == N_WORKERS) {
            for (int i = 0; i < N_WORKERS; i++)
                CHECK(wait_advance(&ctx[i].iters, 0, 3000), "ds term worker %d warmup", i);

            for (int k = 0; k < 2; k++) {
                CHECK(TerminateThread(th[k], 0x55), "ds TerminateThread %d", k);
                CHECK(WaitForSingleObject(th[k], 5000) == WAIT_OBJECT_0, "ds wait terminated %d", k);
                CloseHandle(th[k]);
                th[k] = NULL;
                for (int j = k + 1; j < N_WORKERS; j++) {
                    LONG before = InterlockedCompareExchange(&ctx[j].iters, 0, 0);
                    CHECK(wait_advance(&ctx[j].iters, before, 3000),
                          "ds survivor %d stranded after terminating worker %d", j, k);
                }
            }
        }
        InterlockedExchange(&stop, 1);
        for (int i = 0; i < N_WORKERS; i++) {
            if (th[i]) {
                CHECK(WaitForSingleObject(th[i], 5000) == WAIT_OBJECT_0, "ds term join worker %d", i);
                CloseHandle(th[i]);
            }
        }
    }

    IDirectSoundBuffer_Release(buf);
    IDirectSound8_Release(ds);
    FreeLibrary(hds);
}

/* ============================================================================
 * 2. AMD AGS ags_lock_word contention + Suspend/Resume + TerminateThread
 * ============================================================================ */
typedef int (__cdecl *pAgsDeInit)(void *);
typedef int (__cdecl *pAgsDx11DeInit)(void *);

typedef struct {
    pAgsDx11DeInit dx11_deinit;
    pAgsDeInit deinit;
    volatile LONG *stop;
    volatile LONG iters;
} AgsWorkerCtx;

static DWORD WINAPI ags_worker(LPVOID arg)
{
    AgsWorkerCtx *c = (AgsWorkerCtx *)arg;
    void *bogus = (void *)(uintptr_t)0x1234;
    while (!InterlockedCompareExchange(c->stop, 0, 0)) {
        (void)c->dx11_deinit(bogus);
        (void)c->deinit(bogus);
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void test_amd_ags_lock(void)
{
    HMODULE hags = LoadLibraryA(AGS_DLL_NAME);
    CHECK(hags != NULL, "LoadLibraryA(%s)", AGS_DLL_NAME);
    if (!hags) return;

    pAgsDx11DeInit dx11_deinit = (pAgsDx11DeInit)GetProcAddress(hags, "agsDriverExtensionsDX11_DeInit");
    pAgsDeInit deinit = (pAgsDeInit)GetProcAddress(hags, "agsDeInit");
    CHECK(dx11_deinit != NULL && deinit != NULL, "GetProcAddress AGS exports");
    if (!dx11_deinit || !deinit) { FreeLibrary(hags); return; }

    /* Non-NULL bogus context exercises AgsLock -> ags_lock_fast/slow without needing an AMD GPU */
    int rc0 = dx11_deinit((void *)(uintptr_t)0x1234);
    CHECK(rc0 != 0, "agsDriverExtensionsDX11_DeInit(bogus) should fail, got %d", rc0);

    /* 2a: SuspendThread/ResumeThread storm under 6-thread ags_lock_word contention */
    {
        volatile LONG stop = 0;
        AgsWorkerCtx ctx[N_WORKERS];
        HANDLE th[N_WORKERS];
        int created = 0;
        for (int i = 0; i < N_WORKERS; i++) {
            ctx[i].dx11_deinit = dx11_deinit;
            ctx[i].deinit = deinit;
            ctx[i].stop = &stop;
            ctx[i].iters = 0;
            th[i] = CreateThread(NULL, 0, ags_worker, &ctx[i], 0, NULL);
            CHECK(th[i] != NULL, "ags suspend worker %d", i);
            if (th[i]) created++;
        }
        if (created == N_WORKERS) {
            for (int i = 0; i < N_WORKERS; i++)
                CHECK(wait_advance(&ctx[i].iters, 0, 3000), "ags worker %d warmup", i);

            for (int r = 0; r < 30; r++) {
                int vic = r % N_WORKERS;
                int peer = (vic + 1) % N_WORKERS;
                DWORD sc = SuspendThread(th[vic]);
                CHECK(sc != (DWORD)-1, "ags SuspendThread round %d", r);
                LONG p0 = InterlockedCompareExchange(&ctx[peer].iters, 0, 0);
                CHECK(wait_advance(&ctx[peer].iters, p0, 2000),
                      "ags peer %d stalled while worker %d suspended (round %d)", peer, vic, r);
                DWORD rc = ResumeThread(th[vic]);
                CHECK(rc != (DWORD)-1, "ags ResumeThread round %d", r);
                LONG v0 = InterlockedCompareExchange(&ctx[vic].iters, 0, 0);
                CHECK(wait_advance(&ctx[vic].iters, v0, 2000),
                      "ags worker %d failed to resume (round %d)", vic, r);
            }
        }
        InterlockedExchange(&stop, 1);
        for (int i = 0; i < N_WORKERS; i++) {
            if (th[i]) {
                CHECK(WaitForSingleObject(th[i], 5000) == WAIT_OBJECT_0, "ags join worker %d", i);
                CloseHandle(th[i]);
            }
        }
    }

    /* 2b: TerminateThread under 6-thread ags_lock_word contention (wake-1 relay check) */
    {
        volatile LONG stop = 0;
        AgsWorkerCtx ctx[N_WORKERS];
        HANDLE th[N_WORKERS];
        int created = 0;
        for (int i = 0; i < N_WORKERS; i++) {
            ctx[i].dx11_deinit = dx11_deinit;
            ctx[i].deinit = deinit;
            ctx[i].stop = &stop;
            ctx[i].iters = 0;
            th[i] = CreateThread(NULL, 0, ags_worker, &ctx[i], 0, NULL);
            CHECK(th[i] != NULL, "ags term worker %d", i);
            if (th[i]) created++;
        }
        if (created == N_WORKERS) {
            for (int i = 0; i < N_WORKERS; i++)
                CHECK(wait_advance(&ctx[i].iters, 0, 3000), "ags term worker %d warmup", i);

            for (int k = 0; k < 2; k++) {
                CHECK(TerminateThread(th[k], 0x56), "ags TerminateThread %d", k);
                CHECK(WaitForSingleObject(th[k], 5000) == WAIT_OBJECT_0, "ags wait terminated %d", k);
                CloseHandle(th[k]);
                th[k] = NULL;
                for (int j = k + 1; j < N_WORKERS; j++) {
                    LONG before = InterlockedCompareExchange(&ctx[j].iters, 0, 0);
                    CHECK(wait_advance(&ctx[j].iters, before, 3000),
                          "ags survivor %d stranded after terminating worker %d", j, k);
                }
            }
        }
        InterlockedExchange(&stop, 1);
        for (int i = 0; i < N_WORKERS; i++) {
            if (th[i]) {
                CHECK(WaitForSingleObject(th[i], 5000) == WAIT_OBJECT_0, "ags term join worker %d", i);
                CloseHandle(th[i]);
            }
        }
    }

    FreeLibrary(hags);
}

int main(void)
{
    test_dsound_dslock();
    test_amd_ags_lock();
    if (g_fails) {
        printf("TEST_H35_P1_CONT_DS_AGS_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H35_P1_CONT_DS_AGS_1440 OK\n");
    return 0;
}
