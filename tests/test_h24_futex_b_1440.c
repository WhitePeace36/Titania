/*
 * Regression tests for Wave B SUSP-FUTEX-1 stranded-FUTEX_WAKE(1) fixes:
 *   1. CRITICAL_SECTION (cs_enter_slow + RtlpWaitForCriticalSection): deterministic waiter Suspend/Terminate + stress
 *   2. SRWLOCK (srw_acquire_excl_slow): deterministic writer+writer & writer+reader Suspend/Terminate + stress
 *   3. AudioClient ClientLock (src/audio.cpp): region-lock contended Suspend/Resume & TerminateThread
 *   4. CallMutex (src/process_suspend.cpp): deterministic waiter Suspend/Terminate + contended Terminate/Suspend stress
 *   5. Waiter-count locks (count_lock_out / tt_count_lock_stop): region-lock event olock & keyed_bucket_lock Suspend/Terminate
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static void brief_hold(void)
{
    for (volatile int i = 0; i < 400; i++) {}
}

/* ============================================================================
 * 1. CRITICAL_SECTION (cs_enter_slow + RtlpWaitForCriticalSection)
 * ============================================================================ */
typedef struct {
    CRITICAL_SECTION *cs;
    volatile LONG entered;
    volatile LONG done;
} CsDetCtx;

static DWORD WINAPI cs_det_waiter(LPVOID arg)
{
    CsDetCtx *c = (CsDetCtx *)arg;
    InterlockedExchange(&c->entered, 1);
    EnterCriticalSection(c->cs);
    InterlockedIncrement(&c->done);
    LeaveCriticalSection(c->cs);
    return 0;
}

typedef struct {
    CRITICAL_SECTION *cs;
    volatile LONG stop;
    volatile LONG iters;
} CsStressCtx;

static DWORD WINAPI cs_stress_worker(LPVOID arg)
{
    CsStressCtx *c = (CsStressCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        EnterCriticalSection(c->cs);
        brief_hold();
        LeaveCriticalSection(c->cs);
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

typedef LONG (WINAPI *pRtlpWaitCS)(CRITICAL_SECTION *);
typedef LONG (WINAPI *pRtlpUnWaitCS)(CRITICAL_SECTION *);

typedef struct {
    pRtlpWaitCS wait_fn;
    CRITICAL_SECTION *cs;
    volatile LONG entered;
    volatile LONG done;
} RtlpCsCtx;

static DWORD WINAPI rtlp_cs_waiter(LPVOID arg)
{
    RtlpCsCtx *c = (RtlpCsCtx *)arg;
    InterlockedExchange(&c->entered, 1);
    c->wait_fn(c->cs);
    InterlockedIncrement(&c->done);
    return 0;
}

static void test_cs(void)
{
    CRITICAL_SECTION cs;
    CHECK(InitializeCriticalSectionAndSpinCount(&cs, 0), "InitCS");

    /* 1a: Deterministic SuspendThread / TerminateThread on W1 while W2 also sleeps in cs_enter_slow */
    for (int term = 0; term < 2; term++) {
        for (int r = 0; r < 6; r++) {
            EnterCriticalSection(&cs);
            CsDetCtx c1 = { &cs, 0, 0 }, c2 = { &cs, 0, 0 };
            HANDLE t1 = CreateThread(NULL, 0, cs_det_waiter, &c1, 0, NULL);
            HANDLE t2 = CreateThread(NULL, 0, cs_det_waiter, &c2, 0, NULL);
            CHECK(t1 && t2, "cs det threads");
            if (!t1 || !t2) { LeaveCriticalSection(&cs); break; }
            wait_advance(&c1.entered, 0, 1000);
            wait_advance(&c2.entered, 0, 1000);
            Sleep(5);
            if (term) {
                CHECK(TerminateThread(t1, 1), "cs TerminateThread W1");
                CHECK(WaitForSingleObject(t1, 1000) == WAIT_OBJECT_0, "cs W1 term wait");
            } else {
                CHECK(SuspendThread(t1) != (DWORD)-1, "cs SuspendThread W1");
            }
            LeaveCriticalSection(&cs);
            CHECK(WaitForSingleObject(t2, 1000) == WAIT_OBJECT_0 && c2.done == 1,
                  "cs W2 stranded (term=%d round=%d)", term, r);
            if (!term) {
                ResumeThread(t1);
                CHECK(WaitForSingleObject(t1, 1000) == WAIT_OBJECT_0 && c1.done == 1,
                      "cs W1 resume round=%d", r);
            }
            CloseHandle(t1);
            CloseHandle(t2);
        }
    }

    /* 1b: Contended 4-thread stress with rapid Suspend/Resume cycles (never strands any waiter) */
    CsStressCtx ca = { &cs, 0, 0 }, cb = { &cs, 0, 0 }, cc = { &cs, 0, 0 }, cd = { &cs, 0, 0 };
    HANDLE ta = CreateThread(NULL, 0, cs_stress_worker, &ca, 0, NULL);
    HANDLE tb = CreateThread(NULL, 0, cs_stress_worker, &cb, 0, NULL);
    HANDLE tc = CreateThread(NULL, 0, cs_stress_worker, &cc, 0, NULL);
    HANDLE td = CreateThread(NULL, 0, cs_stress_worker, &cd, 0, NULL);
    CHECK(ta && tb && tc && td, "cs stress threads");
    if (ta && tb && tc && td) {
        CHECK(wait_advance(&ca.iters, 0, 1000) && wait_advance(&cb.iters, 0, 1000) &&
              wait_advance(&cc.iters, 0, 1000) && wait_advance(&cd.iters, 0, 1000), "cs warmup");
        int stalled = 0;
        for (int r = 0; r < 30; r++) {
            CHECK(SuspendThread(tb) != (DWORD)-1, "cs stress suspend r=%d", r);
            Sleep(1);
            ResumeThread(tb);
            LONG c0 = InterlockedCompareExchange(&cc.iters, 0, 0);
            LONG d0 = InterlockedCompareExchange(&cd.iters, 0, 0);
            if (!wait_advance(&cc.iters, c0, 500) || !wait_advance(&cd.iters, d0, 500)) {
                CHECK(0, "cs stress C/D stranded after suspend/resume r=%d", r);
                stalled = 1;
                break;
            }
        }
        InterlockedExchange(&ca.stop, 1);
        InterlockedExchange(&cb.stop, 1);
        InterlockedExchange(&cc.stop, 1);
        InterlockedExchange(&cd.stop, 1);
        if (!stalled) {
            CHECK(WaitForSingleObject(ta, 1000) == WAIT_OBJECT_0, "cs ta join");
            CHECK(WaitForSingleObject(tb, 1000) == WAIT_OBJECT_0, "cs tb join");
            CHECK(WaitForSingleObject(tc, 1000) == WAIT_OBJECT_0, "cs tc join");
            CHECK(WaitForSingleObject(td, 1000) == WAIT_OBJECT_0, "cs td join");
        } else {
            TerminateThread(ta, 0); TerminateThread(tb, 0); TerminateThread(tc, 0); TerminateThread(td, 0);
            WaitForSingleObject(ta, 500); WaitForSingleObject(tb, 500); WaitForSingleObject(tc, 500); WaitForSingleObject(td, 500);
        }
        CloseHandle(ta); CloseHandle(tb); CloseHandle(tc); CloseHandle(td);
    }

    /* 1c: RtlpWaitForCriticalSection / RtlpUnWaitCriticalSection suspend relay */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pRtlpWaitCS pWait = nt ? (pRtlpWaitCS)(void *)GetProcAddress(nt, "RtlpWaitForCriticalSection") : NULL;
    pRtlpUnWaitCS pUnWait = nt ? (pRtlpUnWaitCS)(void *)GetProcAddress(nt, "RtlpUnWaitCriticalSection") : NULL;
    if (pWait && pUnWait) {
        CRITICAL_SECTION cs2;
        InitializeCriticalSection(&cs2);
        RtlpCsCtx w1 = { pWait, &cs2, 0, 0 }, w2 = { pWait, &cs2, 0, 0 };
        HANDLE t1 = CreateThread(NULL, 0, rtlp_cs_waiter, &w1, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, rtlp_cs_waiter, &w2, 0, NULL);
        CHECK(t1 && t2, "rtlp cs threads");
        if (t1 && t2) {
            wait_advance(&w1.entered, 0, 1000);
            wait_advance(&w2.entered, 0, 1000);
            Sleep(5);
            CHECK(SuspendThread(t1) != (DWORD)-1, "rtlp suspend t1");
            pUnWait(&cs2);
            CHECK(WaitForSingleObject(t2, 1000) == WAIT_OBJECT_0 && w2.done == 1, "rtlp W2 stranded");
            pUnWait(&cs2);
            ResumeThread(t1);
            CHECK(WaitForSingleObject(t1, 1000) == WAIT_OBJECT_0 && w1.done == 1, "rtlp W1 resume");
            CloseHandle(t1); CloseHandle(t2);
        }
        DeleteCriticalSection(&cs2);
    }

    DeleteCriticalSection(&cs);
}

/* ============================================================================
 * 2. SRWLOCK (srw_acquire_excl_slow: writer+writer and writer+reader)
 * ============================================================================ */
typedef struct {
    SRWLOCK *srw;
    int shared;
    volatile LONG entered;
    volatile LONG done;
} SrwDetCtx;

static DWORD WINAPI srw_det_waiter(LPVOID arg)
{
    SrwDetCtx *c = (SrwDetCtx *)arg;
    InterlockedExchange(&c->entered, 1);
    if (c->shared) {
        AcquireSRWLockShared(c->srw);
        InterlockedIncrement(&c->done);
        ReleaseSRWLockShared(c->srw);
    } else {
        AcquireSRWLockExclusive(c->srw);
        InterlockedIncrement(&c->done);
        ReleaseSRWLockExclusive(c->srw);
    }
    return 0;
}

typedef struct {
    SRWLOCK *srw;
    int shared;
    volatile LONG stop;
    volatile LONG iters;
} SrwStressCtx;

static DWORD WINAPI srw_stress_worker(LPVOID arg)
{
    SrwStressCtx *c = (SrwStressCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (c->shared) {
            AcquireSRWLockShared(c->srw);
            brief_hold();
            ReleaseSRWLockShared(c->srw);
        } else {
            AcquireSRWLockExclusive(c->srw);
            brief_hold();
            ReleaseSRWLockExclusive(c->srw);
        }
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void test_srw(void)
{
    /* 2a: Deterministic Writer 1 + Writer 2 (Suspend & Terminate) */
    for (int term = 0; term < 2; term++) {
        for (int r = 0; r < 6; r++) {
            SRWLOCK srw = SRWLOCK_INIT;
            AcquireSRWLockExclusive(&srw);
            SrwDetCtx c1 = { &srw, 0, 0, 0 }, c2 = { &srw, 0, 0, 0 };
            HANDLE t1 = CreateThread(NULL, 0, srw_det_waiter, &c1, 0, NULL);
            HANDLE t2 = CreateThread(NULL, 0, srw_det_waiter, &c2, 0, NULL);
            CHECK(t1 && t2, "srw ww threads");
            if (!t1 || !t2) { ReleaseSRWLockExclusive(&srw); break; }
            wait_advance(&c1.entered, 0, 1000);
            wait_advance(&c2.entered, 0, 1000);
            Sleep(5);
            if (term) {
                CHECK(TerminateThread(t1, 1), "srw ww terminate W1");
                CHECK(WaitForSingleObject(t1, 1000) == WAIT_OBJECT_0, "srw ww W1 term join");
            } else {
                CHECK(SuspendThread(t1) != (DWORD)-1, "srw ww suspend W1");
            }
            ReleaseSRWLockExclusive(&srw);
            CHECK(WaitForSingleObject(t2, 1000) == WAIT_OBJECT_0 && c2.done == 1,
                  "srw W2 stranded (term=%d round=%d)", term, r);
            if (!term) {
                ResumeThread(t1);
                CHECK(WaitForSingleObject(t1, 1000) == WAIT_OBJECT_0 && c1.done == 1,
                      "srw W1 resume round=%d", r);
            }
            CloseHandle(t1); CloseHandle(t2);
        }
    }

    /* 2b: Deterministic Writer 1 + Reader 1 (SRW_BIT_SHARED fallback when no other writer) */
    for (int term = 0; term < 2; term++) {
        for (int r = 0; r < 4; r++) {
            SRWLOCK srw = SRWLOCK_INIT;
            AcquireSRWLockExclusive(&srw);
            SrwDetCtx cw = { &srw, 0, 0, 0 }, cr = { &srw, 1, 0, 0 };
            HANDLE tw = CreateThread(NULL, 0, srw_det_waiter, &cw, 0, NULL);
            wait_advance(&cw.entered, 0, 1000);
            Sleep(3);
            HANDLE tr = CreateThread(NULL, 0, srw_det_waiter, &cr, 0, NULL);
            CHECK(tw && tr, "srw wr threads");
            if (!tw || !tr) { ReleaseSRWLockExclusive(&srw); break; }
            wait_advance(&cr.entered, 0, 1000);
            Sleep(4);
            if (term) {
                CHECK(TerminateThread(tw, 1), "srw wr terminate W1");
                CHECK(WaitForSingleObject(tw, 1000) == WAIT_OBJECT_0, "srw wr W1 term join");
            } else {
                CHECK(SuspendThread(tw) != (DWORD)-1, "srw wr suspend W1");
            }
            ReleaseSRWLockExclusive(&srw);
            CHECK(WaitForSingleObject(tr, 1000) == WAIT_OBJECT_0 && cr.done == 1,
                  "srw R1 stranded while W1 stopped (term=%d round=%d)", term, r);
            if (!term) {
                ResumeThread(tw);
                CHECK(WaitForSingleObject(tw, 1000) == WAIT_OBJECT_0 && cw.done == 1,
                      "srw wr W1 resume round=%d", r);
            }
            CloseHandle(tw); CloseHandle(tr);
        }
    }

    /* 2b2: Shared-held SRWLOCK + queued writer W1 + 2 queued readers R1/R2:
     * suspend/terminate W1 while H still holds shared, then ReleaseSRWLockShared -> R1 & R2 must both complete */
    for (int term = 0; term < 2; term++) {
        for (int r = 0; r < 4; r++) {
            SRWLOCK srw = SRWLOCK_INIT;
            AcquireSRWLockShared(&srw);
            SrwDetCtx cw = { &srw, 0, 0, 0 }, cr1 = { &srw, 1, 0, 0 }, cr2 = { &srw, 1, 0, 0 };
            HANDLE tw = CreateThread(NULL, 0, srw_det_waiter, &cw, 0, NULL);
            wait_advance(&cw.entered, 0, 1000);
            Sleep(3);
            HANDLE tr1 = CreateThread(NULL, 0, srw_det_waiter, &cr1, 0, NULL);
            HANDLE tr2 = CreateThread(NULL, 0, srw_det_waiter, &cr2, 0, NULL);
            CHECK(tw && tr1 && tr2, "srw sh-wr threads");
            if (!tw || !tr1 || !tr2) { ReleaseSRWLockShared(&srw); break; }
            wait_advance(&cr1.entered, 0, 1000);
            wait_advance(&cr2.entered, 0, 1000);
            Sleep(4);
            if (term) {
                CHECK(TerminateThread(tw, 1), "srw sh-wr terminate W1");
                CHECK(WaitForSingleObject(tw, 1000) == WAIT_OBJECT_0, "srw sh-wr W1 term join");
            } else {
                CHECK(SuspendThread(tw) != (DWORD)-1, "srw sh-wr suspend W1");
            }
            /* Give W1's suspend_handler wake time to settle before H releases shared */
            Sleep(2);
            ReleaseSRWLockShared(&srw);
            CHECK(WaitForSingleObject(tr1, 1000) == WAIT_OBJECT_0 && cr1.done == 1,
                  "srw sh-wr R1 stranded after shared release (term=%d round=%d)", term, r);
            CHECK(WaitForSingleObject(tr2, 1000) == WAIT_OBJECT_0 && cr2.done == 1,
                  "srw sh-wr R2 stranded after shared release (term=%d round=%d)", term, r);
            if (!term) {
                ResumeThread(tw);
                CHECK(WaitForSingleObject(tw, 1000) == WAIT_OBJECT_0 && cw.done == 1,
                      "srw sh-wr W1 resume round=%d", r);
            }
            CloseHandle(tw); CloseHandle(tr1); CloseHandle(tr2);
        }
    }

    /* 2c: Contended stress: exclusive writers + shared reader under rapid Suspend/Resume */
    SRWLOCK srw = SRWLOCK_INIT;
    SrwStressCtx ca = { &srw, 0, 0, 0 }, cb = { &srw, 0, 0, 0 }, cc = { &srw, 0, 0, 0 }, cr = { &srw, 1, 0, 0 };
    HANDLE ta = CreateThread(NULL, 0, srw_stress_worker, &ca, 0, NULL);
    HANDLE tb = CreateThread(NULL, 0, srw_stress_worker, &cb, 0, NULL);
    HANDLE tc = CreateThread(NULL, 0, srw_stress_worker, &cc, 0, NULL);
    HANDLE tr = CreateThread(NULL, 0, srw_stress_worker, &cr, 0, NULL);
    CHECK(ta && tb && tc && tr, "srw stress threads");
    if (ta && tb && tc && tr) {
        CHECK(wait_advance(&ca.iters, 0, 1000) && wait_advance(&cb.iters, 0, 1000) &&
              wait_advance(&cc.iters, 0, 1000) && wait_advance(&cr.iters, 0, 1000), "srw warmup");
        int stalled = 0;
        for (int r = 0; r < 30; r++) {
            CHECK(SuspendThread(tb) != (DWORD)-1, "srw stress suspend r=%d", r);
            Sleep(1);
            ResumeThread(tb);
            LONG c0 = InterlockedCompareExchange(&cc.iters, 0, 0);
            LONG r0 = InterlockedCompareExchange(&cr.iters, 0, 0);
            if (!wait_advance(&cc.iters, c0, 500) || !wait_advance(&cr.iters, r0, 500)) {
                CHECK(0, "srw stress C/R stranded after suspend/resume r=%d", r);
                stalled = 1;
                break;
            }
        }
        InterlockedExchange(&ca.stop, 1);
        InterlockedExchange(&cb.stop, 1);
        InterlockedExchange(&cc.stop, 1);
        InterlockedExchange(&cr.stop, 1);
        if (!stalled) {
            CHECK(WaitForSingleObject(ta, 1000) == WAIT_OBJECT_0, "srw ta join");
            CHECK(WaitForSingleObject(tb, 1000) == WAIT_OBJECT_0, "srw tb join");
            CHECK(WaitForSingleObject(tc, 1000) == WAIT_OBJECT_0, "srw tc join");
            CHECK(WaitForSingleObject(tr, 1000) == WAIT_OBJECT_0, "srw tr join");
        } else {
            TerminateThread(ta, 0); TerminateThread(tb, 0); TerminateThread(tc, 0); TerminateThread(tr, 0);
            WaitForSingleObject(ta, 500); WaitForSingleObject(tb, 500); WaitForSingleObject(tc, 500); WaitForSingleObject(tr, 500);
        }
        CloseHandle(ta); CloseHandle(tb); CloseHandle(tc); CloseHandle(tr);
    }
}

/* ============================================================================
 * 3. ClientLock (src/audio.cpp IAudioClient::lock_, region lock)
 * ============================================================================ */
typedef struct {
    IAudioClient *client;
    volatile LONG stop;
    volatile LONG iters;
} AudioStressCtx;

static DWORD WINAPI audio_stress_worker(LPVOID arg)
{
    AudioStressCtx *c = (AudioStressCtx *)arg;
    UINT32 pad = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        IAudioClient_GetCurrentPadding(c->client, &pad);
        IAudioClient_Reset(c->client);
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void test_client_lock(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    IAudioClient *client = NULL;
    WAVEFORMATEX *wf = NULL;

    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(SUCCEEDED(hr) && en != NULL, "MMDeviceEnumerator hr=0x%lx", (unsigned long)hr);
    if (!en) return;

    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "GetDefaultAudioEndpoint hr=0x%lx", (unsigned long)hr);
    if (dev) {
        hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&client);
        CHECK(SUCCEEDED(hr) && client != NULL, "Activate IAudioClient hr=0x%lx", (unsigned long)hr);
    }
    if (client) {
        hr = IAudioClient_GetMixFormat(client, &wf);
        CHECK(SUCCEEDED(hr) && wf != NULL, "GetMixFormat hr=0x%lx", (unsigned long)hr);
        if (wf) {
            hr = IAudioClient_Initialize(client, AUDCLNT_SHAREMODE_SHARED, 0, 1000000, 0, wf, NULL);
            CHECK(SUCCEEDED(hr), "IAudioClient::Initialize hr=0x%lx", (unsigned long)hr);
            CoTaskMemFree(wf);
        }
        AudioStressCtx ca = { client, 0, 0 }, cb = { client, 0, 0 }, cc = { client, 0, 0 };
        HANDLE ta = CreateThread(NULL, 0, audio_stress_worker, &ca, 0, NULL);
        HANDLE tb = CreateThread(NULL, 0, audio_stress_worker, &cb, 0, NULL);
        HANDLE tc = CreateThread(NULL, 0, audio_stress_worker, &cc, 0, NULL);
        CHECK(ta && tb && tc, "audio stress threads");
        if (ta && tb && tc) {
            CHECK(wait_advance(&ca.iters, 0, 1000) && wait_advance(&cb.iters, 0, 1000) &&
                  wait_advance(&cc.iters, 0, 1000), "audio warmup");
            int stalled = 0;
            for (int r = 0; r < 25; r++) {
                CHECK(SuspendThread(tb) != (DWORD)-1, "audio suspend r=%d", r);
                LONG c0 = InterlockedCompareExchange(&cc.iters, 0, 0);
                if (!wait_advance(&cc.iters, c0, 500)) {
                    CHECK(0, "ClientLock C stranded while B suspended r=%d", r);
                    stalled = 1;
                    ResumeThread(tb);
                    break;
                }
                ResumeThread(tb);
                Sleep(1);
            }
            InterlockedExchange(&cb.stop, 1);
            WaitForSingleObject(tb, 1000);
            CloseHandle(tb);

            for (int r = 0; !stalled && r < 15; r++) {
                cb.stop = 0; cb.iters = 0;
                HANDLE tk = CreateThread(NULL, 0, audio_stress_worker, &cb, 0, NULL);
                CHECK(tk != NULL, "audio kill thread r=%d", r);
                if (!tk) break;
                wait_advance(&cb.iters, 0, 200);
                TerminateThread(tk, 1);
                WaitForSingleObject(tk, 1000);
                CloseHandle(tk);
                LONG c0 = InterlockedCompareExchange(&cc.iters, 0, 0);
                if (!wait_advance(&cc.iters, c0, 500)) {
                    CHECK(0, "ClientLock C stranded after TerminateThread r=%d", r);
                    stalled = 1;
                    break;
                }
            }
            InterlockedExchange(&ca.stop, 1);
            InterlockedExchange(&cc.stop, 1);
            if (!stalled) {
                CHECK(WaitForSingleObject(ta, 1000) == WAIT_OBJECT_0, "audio ta join");
                CHECK(WaitForSingleObject(tc, 1000) == WAIT_OBJECT_0, "audio tc join");
            } else {
                TerminateThread(ta, 0); TerminateThread(tc, 0);
                WaitForSingleObject(ta, 500); WaitForSingleObject(tc, 500);
            }
            CloseHandle(ta); CloseHandle(tc);
        }
        IAudioClient_Release(client);
    }
    if (dev) IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
    CoUninitialize();
}

/* ============================================================================
 * 4. CallMutex (src/process_suspend.cpp via BCryptHashData)
 * ============================================================================ */
typedef struct {
    BCRYPT_HASH_HANDLE hash;
    UCHAR *buf;
    ULONG len;
    volatile LONG entered;
    volatile LONG done;
} CallMutexDetCtx;

static DWORD WINAPI call_mutex_det_worker(LPVOID arg)
{
    CallMutexDetCtx *c = (CallMutexDetCtx *)arg;
    InterlockedExchange(&c->entered, 1);
    BCryptHashData(c->hash, c->buf, c->len, 0);
    InterlockedIncrement(&c->done);
    return 0;
}

typedef struct {
    BCRYPT_HASH_HANDLE hash;
    volatile LONG stop;
    volatile LONG iters;
} CallMutexCtx;

static DWORD WINAPI call_mutex_worker(LPVOID arg)
{
    CallMutexCtx *c = (CallMutexCtx *)arg;
    UCHAR buf[16384];
    memset(buf, 0x5A, sizeof buf);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        BCryptHashData(c->hash, buf, sizeof buf, 0);
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void test_call_mutex(void)
{
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA512_ALGORITHM, NULL, 0);
    CHECK(st == 0 && alg != NULL, "BCryptOpenAlgorithmProvider st=0x%lx", (unsigned long)st);
    if (st != 0 || !alg) return;

    st = BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0);
    CHECK(st == 0 && hash != NULL, "BCryptCreateHash st=0x%lx", (unsigned long)st);
    if (st == 0 && hash) {
        /* 4a: Deterministic waiter test: A holds CallMutex hashing 16 MiB SHA-512 while B & C queue in CallMutex::wait() */
        ULONG big_len = 16 * 1024 * 1024;
        UCHAR *big = (UCHAR *)malloc(big_len);
        UCHAR small_buf[64];
        memset(small_buf, 0x33, sizeof small_buf);
        if (big) {
            memset(big, 0xA5, big_len);
            for (int r = 0; r < 3; r++) {
                CallMutexDetCtx ca = { hash, big, big_len, 0, 0 };
                CallMutexDetCtx cb = { hash, small_buf, sizeof small_buf, 0, 0 };
                CallMutexDetCtx cc = { hash, small_buf, sizeof small_buf, 0, 0 };
                HANDLE ta = CreateThread(NULL, 0, call_mutex_det_worker, &ca, 0, NULL);
                wait_advance(&ca.entered, 0, 1000);
                Sleep(2);
                HANDLE tb = CreateThread(NULL, 0, call_mutex_det_worker, &cb, 0, NULL);
                HANDLE tc = CreateThread(NULL, 0, call_mutex_det_worker, &cc, 0, NULL);
                CHECK(ta && tb && tc, "call_mutex det threads");
                if (ta && tb && tc) {
                    wait_advance(&cb.entered, 0, 1000);
                    wait_advance(&cc.entered, 0, 1000);
                    Sleep(2);
                    CHECK(SuspendThread(tb) != (DWORD)-1, "call_mutex det suspend B r=%d", r);
                    CHECK(WaitForSingleObject(ta, 3000) == WAIT_OBJECT_0, "call_mutex det A join r=%d", r);
                    CHECK(WaitForSingleObject(tc, 1000) == WAIT_OBJECT_0 && cc.done == 1,
                          "call_mutex det C stranded while B suspended r=%d", r);
                    ResumeThread(tb);
                    CHECK(WaitForSingleObject(tb, 1000) == WAIT_OBJECT_0 && cb.done == 1,
                          "call_mutex det B resume r=%d", r);
                }
                if (ta) CloseHandle(ta);
                if (tb) CloseHandle(tb);
                if (tc) CloseHandle(tc);
            }
            free(big);
        }

        /* 4b: Contended stress: CallEntry finishes on TerminateThread & never strands on Suspend/Resume */
        CallMutexCtx ca = { hash, 0, 0 }, cb = { hash, 0, 0 }, cc = { hash, 0, 0 };
        HANDLE ta = CreateThread(NULL, 0, call_mutex_worker, &ca, 0, NULL);
        HANDLE tb = CreateThread(NULL, 0, call_mutex_worker, &cb, 0, NULL);
        HANDLE tc = CreateThread(NULL, 0, call_mutex_worker, &cc, 0, NULL);
        CHECK(ta && tb && tc, "call_mutex threads");
        if (ta && tb && tc) {
            CHECK(wait_advance(&ca.iters, 0, 1000) && wait_advance(&cb.iters, 0, 1000) &&
                  wait_advance(&cc.iters, 0, 1000), "call_mutex warmup");
            int stalled = 0;
            for (int r = 0; r < 25; r++) {
                CHECK(SuspendThread(tb) != (DWORD)-1, "call_mutex suspend r=%d", r);
                Sleep(1);
                ResumeThread(tb);
                LONG c0 = InterlockedCompareExchange(&cc.iters, 0, 0);
                if (!wait_advance(&cc.iters, c0, 500)) {
                    CHECK(0, "CallMutex C stranded after suspend/resume r=%d", r);
                    stalled = 1;
                    break;
                }
            }
            InterlockedExchange(&cb.stop, 1);
            WaitForSingleObject(tb, 1000);
            CloseHandle(tb);

            for (int r = 0; !stalled && r < 15; r++) {
                cb.stop = 0; cb.iters = 0;
                HANDLE tk = CreateThread(NULL, 0, call_mutex_worker, &cb, 0, NULL);
                CHECK(tk != NULL, "call_mutex kill thread r=%d", r);
                if (!tk) break;
                wait_advance(&cb.iters, 0, 200);
                TerminateThread(tk, 1);
                WaitForSingleObject(tk, 1000);
                CloseHandle(tk);
                LONG c0 = InterlockedCompareExchange(&cc.iters, 0, 0);
                if (!wait_advance(&cc.iters, c0, 500)) {
                    CHECK(0, "CallMutex C stranded after TerminateThread r=%d", r);
                    stalled = 1;
                    break;
                }
            }
            InterlockedExchange(&ca.stop, 1);
            InterlockedExchange(&cc.stop, 1);
            if (!stalled) {
                CHECK(WaitForSingleObject(ta, 1000) == WAIT_OBJECT_0, "call_mutex ta join");
                CHECK(WaitForSingleObject(tc, 1000) == WAIT_OBJECT_0, "call_mutex tc join");
            } else {
                TerminateThread(ta, 0); TerminateThread(tc, 0);
                WaitForSingleObject(ta, 500); WaitForSingleObject(tc, 500);
            }
            CloseHandle(ta); CloseHandle(tc);
        }
        BCryptDestroyHash(hash);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
}

/* ============================================================================
 * 5. Waiter-count locks (region locks: olock + keyed_bucket_lock)
 * ============================================================================ */
typedef LONG (WINAPI *pNtWaitForKeyedEvent)(HANDLE, PVOID, BOOLEAN, PLARGE_INTEGER);

typedef struct {
    HANDLE ev;
    pNtWaitForKeyedEvent keyed_wait;
    int mode; /* 0 = Event olock, 1 = KeyedEvent bucket lock */
    volatile LONG stop;
    volatile LONG iters;
} CountLockCtx;

static DWORD WINAPI count_lock_worker(LPVOID arg)
{
    CountLockCtx *c = (CountLockCtx *)arg;
    static int key_dummy;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (c->mode == 0) {
            SetEvent(c->ev);
            ResetEvent(c->ev);
            WaitForSingleObject(c->ev, 0);
        } else {
            LARGE_INTEGER zero;
            zero.QuadPart = 0;
            c->keyed_wait(NULL, &key_dummy, FALSE, &zero);
        }
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void run_count_lock_mode(HANDLE ev, pNtWaitForKeyedEvent kw, int mode, const char *name)
{
    CountLockCtx ca = { ev, kw, mode, 0, 0 }, cb = { ev, kw, mode, 0, 0 }, cc = { ev, kw, mode, 0, 0 };
    HANDLE ta = CreateThread(NULL, 0, count_lock_worker, &ca, 0, NULL);
    HANDLE tb = CreateThread(NULL, 0, count_lock_worker, &cb, 0, NULL);
    HANDLE tc = CreateThread(NULL, 0, count_lock_worker, &cc, 0, NULL);
    CHECK(ta && tb && tc, "%s threads", name);
    if (!ta || !tb || !tc) return;

    /* Ensure all 3 threads have exited DLL_THREAD_ATTACH (loader lock) before suspending B */
    CHECK(wait_advance(&ca.iters, 0, 1000) && wait_advance(&cb.iters, 0, 1000) &&
          wait_advance(&cc.iters, 0, 1000), "%s warmup", name);

    int stalled = 0;
    for (int r = 0; r < 25; r++) {
        CHECK(SuspendThread(tb) != (DWORD)-1, "%s suspend r=%d", name, r);
        LONG c0 = InterlockedCompareExchange(&cc.iters, 0, 0);
        if (!wait_advance(&cc.iters, c0, 500)) {
            CHECK(0, "%s C stranded while B suspended r=%d", name, r);
            stalled = 1;
            ResumeThread(tb);
            break;
        }
        ResumeThread(tb);
        Sleep(1);
    }
    InterlockedExchange(&cb.stop, 1);
    WaitForSingleObject(tb, 1000);
    CloseHandle(tb);

    for (int r = 0; !stalled && r < 15; r++) {
        cb.stop = 0; cb.iters = 0;
        HANDLE tk = CreateThread(NULL, 0, count_lock_worker, &cb, 0, NULL);
        CHECK(tk != NULL, "%s kill thread r=%d", name, r);
        if (!tk) break;
        wait_advance(&cb.iters, 0, 200);
        TerminateThread(tk, 1);
        WaitForSingleObject(tk, 1000);
        CloseHandle(tk);
        LONG c0 = InterlockedCompareExchange(&cc.iters, 0, 0);
        if (!wait_advance(&cc.iters, c0, 500)) {
            CHECK(0, "%s C stranded after TerminateThread r=%d", name, r);
            stalled = 1;
            break;
        }
    }
    InterlockedExchange(&ca.stop, 1);
    InterlockedExchange(&cc.stop, 1);
    if (!stalled) {
        CHECK(WaitForSingleObject(ta, 1000) == WAIT_OBJECT_0, "%s ta join", name);
        CHECK(WaitForSingleObject(tc, 1000) == WAIT_OBJECT_0, "%s tc join", name);
    } else {
        TerminateThread(ta, 0); TerminateThread(tc, 0);
        WaitForSingleObject(ta, 500); WaitForSingleObject(tc, 500);
    }
    CloseHandle(ta); CloseHandle(tc);
}

static void test_count_lock(void)
{
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEvent");
    if (ev) {
        run_count_lock_mode(ev, NULL, 0, "count_lock_olock");
        CloseHandle(ev);
    }
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtWaitForKeyedEvent kw = nt ? (pNtWaitForKeyedEvent)(void *)GetProcAddress(nt, "NtWaitForKeyedEvent") : NULL;
    if (kw)
        run_count_lock_mode(NULL, kw, 1, "count_lock_keyed");
}

int main(void)
{
    test_cs();
    test_srw();
    test_client_lock();
    test_call_mutex();
    test_count_lock();
    if (g_fails) {
        printf("TEST_H24_FUTEX_B_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H24_FUTEX_B_1440 OK\n");
    return 0;
}
