/*
 * Dual-arch regression test for PerfHunt 1 Audio/MCI/MIDI/XAudio2 P0-P2 fixes:
 *   PH1-AUD-01 (P0): winmm_mci stop_player() drops global cmd_lock during join (concurrent MCI calls never stall/deadlock)
 *   PH1-AUD-02 (P0): winmm_midi stream player & winmm_mci midi_play drop ScopedLock cleanly before callbacks (tt_nosuspend == 0 -> SuspendThread succeeds)
 *   PH1-AUD-05 (P1): XAudio2 SubmitSourceBuffer does not fault interior pages of pAudioData (PAGE_GUARD preserved) + incremental RT read guard
 *   PH1-AUD-06/07 (P1): XAudio2 pre-sized voice/send fstate, FlushSourceBuffers in-place reset, pre-reserved snapshot_sends
 *   PH1-AUD-08 (P1): winmm_midi ring_push drops g.lock on full ring + >64 KiB EV_SYSEX_BIG deferred retire off RT thread
 *   PH1-AUD-10 (P2): XAudio2 O(1) voice find, O(1) opset commit, stage-ordered submixes
 *   PH1-AUD-11 (P2): DirectSound cached listener basis (0 XMM6-15 spills), off-lock 3D recalc, >64 notifications off-lock
 *   PH1-AUD-12 (P2): WASAPI tick_resampled at 0.25x ratio (no period-thread resize) + fast null-endpoint AudioClient teardown (<100 ms on 250 ms buffer)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmsystem.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <dsound.h>
#include <xaudio2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL line %d: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); } \
} while (0)

#ifndef AUDCLNT_STREAMFLAGS_RATEADJUST
#define AUDCLNT_STREAMFLAGS_RATEADJUST 0x00100000
#endif

static uint64_t now_ms(void)
{
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (uint64_t)(c.QuadPart * 1000ULL / (uint64_t)f.QuadPart);
}

/* ---- 1. PH1-AUD-01: WinMM MCI concurrent stop/pause/seek/play/status ---- */
static void write_temp_wav(char *out_path, size_t cap, DWORD ms)
{
    char dir[MAX_PATH];
    GetTempPathA(sizeof(dir), dir);
    snprintf(out_path, cap, "%sph1_aud_mci_%lu.wav", dir, (unsigned long)GetCurrentProcessId());
    const DWORD rate = 22050, ch = 1, bits = 16, block = 2;
    const DWORD frames = rate * ms / 1000;
    const DWORD data_bytes = frames * block;
    const DWORD riff_size = 36 + data_bytes;
    HANDLE hf = CreateFileA(out_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return;
    unsigned char hdr[44] = {
        'R','I','F','F', 0,0,0,0, 'W','A','V','E',
        'f','m','t',' ', 16,0,0,0, 1,0, (unsigned char)ch,0,
        0,0,0,0, 0,0,0,0, (unsigned char)block,0, (unsigned char)bits,0,
        'd','a','t','a', 0,0,0,0
    };
    memcpy(hdr + 4, &riff_size, 4);
    memcpy(hdr + 24, &rate, 4);
    DWORD avg = rate * block;
    memcpy(hdr + 28, &avg, 4);
    memcpy(hdr + 40, &data_bytes, 4);
    DWORD wr = 0;
    WriteFile(hf, hdr, 44, &wr, NULL);
    int16_t *pcm = (int16_t *)calloc(frames, sizeof(int16_t));
    if (pcm) {
        for (DWORD i = 0; i < frames; i++) pcm[i] = (int16_t)((i % 64) * 100 - 3200);
        WriteFile(hf, pcm, data_bytes, &wr, NULL);
        free(pcm);
    }
    CloseHandle(hf);
}

static volatile LONG g_mci_stop_flag = 0;
static volatile LONG g_mci_status_ok = 0;
static MCIDEVICEID g_mci_dev2 = 0;

static DWORD WINAPI mci_stop_once(LPVOID arg)
{
    MCIDEVICEID id = (MCIDEVICEID)(uintptr_t)arg;
    mciSendCommandA(id, MCI_STOP, 0, 0);
    return 0;
}

static DWORD WINAPI mci_status_hammer(LPVOID arg)
{
    MCIDEVICEID id1 = (MCIDEVICEID)(uintptr_t)arg;
    while (!InterlockedCompareExchange(&g_mci_stop_flag, 0, 0)) {
        MCI_STATUS_PARMS sp;
        memset(&sp, 0, sizeof(sp));
        sp.dwItem = MCI_STATUS_MODE;
        if (mciSendCommandA(g_mci_dev2, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&sp) == 0)
            InterlockedIncrement(&g_mci_status_ok);
        mciSendCommandA(id1, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&sp);
        Sleep(1);
    }
    return 0;
}

static void test_ph1_aud_01_mci_stop_unlock(void)
{
    char path[MAX_PATH];
    write_temp_wav(path, sizeof(path), 600);
    MCI_OPEN_PARMSA op1, op2;
    memset(&op1, 0, sizeof(op1));
    op1.lpstrDeviceType = "waveaudio";
    op1.lpstrElementName = path;
    op1.lpstrAlias = "ph1dev1";
    MCIERROR err1 = mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE | MCI_OPEN_ELEMENT | MCI_OPEN_ALIAS, (DWORD_PTR)&op1);
    CHECK(err1 == 0, "MCI open dev1 failed: %lu", (unsigned long)err1);
    memset(&op2, 0, sizeof(op2));
    op2.lpstrDeviceType = "waveaudio";
    op2.lpstrElementName = path;
    op2.lpstrAlias = "ph1dev2";
    MCIERROR err2 = mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE | MCI_OPEN_ELEMENT | MCI_OPEN_ALIAS, (DWORD_PTR)&op2);
    CHECK(err2 == 0, "MCI open dev2 failed: %lu", (unsigned long)err2);
    if (err1 != 0 || err2 != 0) {
        if (err1 == 0) mciSendCommandA(op1.wDeviceID, MCI_CLOSE, 0, 0);
        if (err2 == 0) mciSendCommandA(op2.wDeviceID, MCI_CLOSE, 0, 0);
        DeleteFileA(path);
        return;
    }
    g_mci_dev2 = op2.wDeviceID;
    g_mci_stop_flag = 0;
    g_mci_status_ok = 0;
    HANDLE th = CreateThread(NULL, 0, mci_status_hammer, (LPVOID)(uintptr_t)op1.wDeviceID, 0, NULL);
    CHECK(th != NULL, "CreateThread mci_status_hammer failed");

    for (int iter = 0; iter < 5; iter++) {
        MCI_PLAY_PARMS pp;
        memset(&pp, 0, sizeof(pp));
        pp.dwFrom = 0;
        CHECK(mciSendCommandA(op1.wDeviceID, MCI_PLAY, MCI_FROM, (DWORD_PTR)&pp) == 0, "MCI_PLAY iter %d", iter);
        Sleep(15);
        CHECK(mciSendCommandA(op1.wDeviceID, MCI_PAUSE, 0, 0) == 0, "MCI_PAUSE iter %d", iter);
        CHECK(mciSendCommandA(op1.wDeviceID, MCI_RESUME, 0, 0) == 0, "MCI_RESUME iter %d", iter);
        Sleep(10);
        MCI_SEEK_PARMS sk;
        memset(&sk, 0, sizeof(sk));
        sk.dwTo = 100;
        CHECK(mciSendCommandA(op1.wDeviceID, MCI_SEEK, MCI_TO, (DWORD_PTR)&sk) == 0, "MCI_SEEK iter %d", iter);
        CHECK(mciSendCommandA(op1.wDeviceID, MCI_STOP, 0, 0) == 0, "MCI_STOP iter %d", iter);
    }

    InterlockedExchange(&g_mci_stop_flag, 1);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "mci_status_hammer timed out");
    CloseHandle(th);
    CHECK(g_mci_status_ok > 0, "concurrent MCI_STATUS completed %ld times", (long)g_mci_status_ok);
    CHECK(mciSendCommandA(op1.wDeviceID, MCI_CLOSE, 0, 0) == 0, "MCI_CLOSE dev1");
    CHECK(mciSendCommandA(op2.wDeviceID, MCI_CLOSE, 0, 0) == 0, "MCI_CLOSE dev2");

    /* Review #1 & #2: TerminateThread during MCI_STOP must not strand d->stopping or UAF d,
     * and concurrent MCI_PLAY|MCI_NOTIFY + MCI_STOP/MCI_SEEK must not start overlapping players. */
    MCI_OPEN_PARMSA op3;
    memset(&op3, 0, sizeof(op3));
    op3.lpstrDeviceType = "waveaudio";
    op3.lpstrElementName = path;
    op3.lpstrAlias = "ph1dev3";
    if (mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE | MCI_OPEN_ELEMENT | MCI_OPEN_ALIAS, (DWORD_PTR)&op3) == 0) {
        HWND nw = CreateWindowA("STATIC", "mci_notify", 0, 0, 0, 1, 1, NULL, NULL, GetModuleHandleA(NULL), NULL);
        for (int iter = 0; iter < 4; iter++) {
            MCI_PLAY_PARMS pp;
            memset(&pp, 0, sizeof(pp));
            pp.dwCallback = (DWORD_PTR)nw;
            pp.dwFrom = 0;
            CHECK(mciSendCommandA(op3.wDeviceID, MCI_PLAY, MCI_FROM | (nw ? MCI_NOTIFY : 0), (DWORD_PTR)&pp) == 0,
                  "MCI_PLAY notify iter %d", iter);
            Sleep(5);
            /* Spawn a thread to call MCI_STOP and terminate it mid-flight on odd iterations */
            struct { MCIDEVICEID id; } sarg = { op3.wDeviceID };
            HANDLE sth = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)mci_stop_once, (LPVOID)(uintptr_t)sarg.id, 0, NULL);
            if (sth) {
                if (iter & 1) TerminateThread(sth, 1);
                WaitForSingleObject(sth, 2000);
                CloseHandle(sth);
            }
            /* Subsequent MCI_STOP must NEVER hang even if prior stopper was terminated */
            uint64_t st0 = now_ms();
            CHECK(mciSendCommandA(op3.wDeviceID, MCI_STOP, 0, 0) == 0, "post-terminate MCI_STOP iter %d", iter);
            CHECK(now_ms() - st0 < 2000, "post-terminate MCI_STOP hung (%llu ms)", (unsigned long long)(now_ms() - st0));
        }
        CHECK(mciSendCommandA(op3.wDeviceID, MCI_CLOSE, 0, 0) == 0, "MCI_CLOSE dev3 after terminate");
        if (nw) DestroyWindow(nw);
    }
    DeleteFileA(path);
}

/* ---- 2. PH1-AUD-02: MIDI stream CALLBACK_FUNCTION runs with tt_nosuspend == 0 ---- */
static HANDLE g_cb_entered = NULL;
static HANDLE g_cb_release = NULL;
static volatile DWORD g_cb_tid = 0;
static volatile LONG g_cb_pos_hits = 0;
static volatile LONG g_cb_done_hits = 0;

static void CALLBACK midi_stream_cb(HMIDIOUT hmo, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)hmo; (void)inst; (void)p1; (void)p2;
    if (msg == MOM_POSITIONCB) {
        g_cb_tid = GetCurrentThreadId();
        InterlockedIncrement(&g_cb_pos_hits);
        SetEvent(g_cb_entered);
        WaitForSingleObject(g_cb_release, 5000);
    } else if (msg == MOM_DONE) {
        InterlockedIncrement(&g_cb_done_hits);
    }
}

static void test_ph1_aud_02_midi_callback_suspend(void)
{
    g_cb_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_cb_release = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_cb_tid = 0;
    g_cb_pos_hits = 0;
    g_cb_done_hits = 0;

    HMIDISTRM hms = NULL;
    UINT dev = 0;
    MMRESULT mr = midiStreamOpen(&hms, &dev, 1, (DWORD_PTR)midi_stream_cb, 0, CALLBACK_FUNCTION);
    CHECK(mr == MMSYSERR_NOERROR && hms != NULL, "midiStreamOpen failed: %u", (unsigned)mr);
    if (mr != MMSYSERR_NOERROR || !hms) {
        CloseHandle(g_cb_entered);
        CloseHandle(g_cb_release);
        return;
    }

    DWORD ev_buf[6] = {
        0, 0, (DWORD)(MEVT_F_CALLBACK | ((DWORD)MEVT_SHORTMSG << 24) | 0x00403C90u),
        1, 0, (DWORD)(((DWORD)MEVT_SHORTMSG << 24) | 0x00003C80u),
    };
    MIDIHDR hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.lpData = (LPSTR)ev_buf;
    hdr.dwBufferLength = sizeof(ev_buf);
    hdr.dwBytesRecorded = sizeof(ev_buf);
    CHECK(midiOutPrepareHeader((HMIDIOUT)hms, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiOutPrepareHeader");
    CHECK(midiStreamOut(hms, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiStreamOut");
    CHECK(midiStreamRestart(hms) == MMSYSERR_NOERROR, "midiStreamRestart");

    DWORD wr = WaitForSingleObject(g_cb_entered, 5000);
    CHECK(wr == WAIT_OBJECT_0 && g_cb_tid != 0, "MOM_POSITIONCB did not fire (wr=%lu)", (unsigned long)wr);
    if (wr == WAIT_OBJECT_0 && g_cb_tid != 0) {
        /* If player() ran CALLBACK_FUNCTION with tt_nosuspend == 1, SuspendThread would deadlock/hang! */
        HANDLE cb_th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, g_cb_tid);
        CHECK(cb_th != NULL, "OpenThread(midi stream player) failed");
        if (cb_th) {
            uint64_t t0 = now_ms();
            DWORD prev = SuspendThread(cb_th);
            uint64_t dt = now_ms() - t0;
            CHECK(prev == 0 && dt < 2000, "SuspendThread on MIDI callback thread failed/stalled (prev=%lu dt=%llu ms)",
                  (unsigned long)prev, (unsigned long long)dt);
            if (prev != (DWORD)-1) {
                DWORD rc = ResumeThread(cb_th);
                CHECK(rc == 1, "ResumeThread returned %lu", (unsigned long)rc);
            }
            CloseHandle(cb_th);
        }
    }
    SetEvent(g_cb_release);
    for (int i = 0; i < 200 && InterlockedCompareExchange(&g_cb_done_hits, 0, 0) == 0; i++) Sleep(5);
    CHECK(g_cb_pos_hits == 1 && g_cb_done_hits >= 1, "callbacks pos=%ld done=%ld", (long)g_cb_pos_hits, (long)g_cb_done_hits);
    CHECK(midiStreamStop(hms) == MMSYSERR_NOERROR, "midiStreamStop");
    CHECK(midiOutUnprepareHeader((HMIDIOUT)hms, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiOutUnprepareHeader");
    CHECK(midiStreamClose(hms) == MMSYSERR_NOERROR, "midiStreamClose");
    CloseHandle(g_cb_entered);
    CloseHandle(g_cb_release);
}

/* ---- 3. PH1-AUD-08: WinMM MIDI ring backpressure off g.lock + EV_SYSEX_BIG deferred retire ---- */
static volatile LONG g_midi_vol_done = 0;
static volatile LONG g_midi_vol_calls = 0;
static DWORD WINAPI midi_vol_thread(LPVOID arg)
{
    HMIDIOUT hmo = (HMIDIOUT)arg;
    while (!InterlockedCompareExchange(&g_midi_vol_done, 0, 0)) {
        DWORD vol = 0;
        if (midiOutGetVolume(hmo, &vol) == MMSYSERR_NOERROR)
            InterlockedIncrement(&g_midi_vol_calls);
        Sleep(1);
    }
    return 0;
}

static void test_ph1_aud_08_midi_ring_and_big_sysex(void)
{
    HMIDIOUT hmo = NULL;
    MMRESULT mr = midiOutOpen(&hmo, 0, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && hmo != NULL, "midiOutOpen failed: %u", (unsigned)mr);
    if (mr != MMSYSERR_NOERROR || !hmo) return;

    g_midi_vol_done = 0;
    g_midi_vol_calls = 0;
    HANDLE vth = CreateThread(NULL, 0, midi_vol_thread, hmo, 0, NULL);

    /* Inline SysEx (4 KiB) + large EV_SYSEX_BIG (>64 KiB, triggers lock-free retire off RT thread) */
    const DWORD small_len = 4096, big_len = 80 * 1024;
    unsigned char *small_sx = (unsigned char *)calloc(1, small_len);
    unsigned char *big_sx = (unsigned char *)calloc(1, big_len);
    if (small_sx && big_sx) {
        small_sx[0] = 0xF0; small_sx[1] = 0x7D; small_sx[small_len - 1] = 0xF7;
        big_sx[0] = 0xF0; big_sx[1] = 0x7D; big_sx[big_len - 1] = 0xF7;
        MIDIHDR h1, h2;
        memset(&h1, 0, sizeof(h1)); h1.lpData = (LPSTR)small_sx; h1.dwBufferLength = small_len;
        memset(&h2, 0, sizeof(h2)); h2.lpData = (LPSTR)big_sx; h2.dwBufferLength = big_len;
        CHECK(midiOutPrepareHeader(hmo, &h1, sizeof(h1)) == MMSYSERR_NOERROR, "prep small sysex");
        CHECK(midiOutLongMsg(hmo, &h1, sizeof(h1)) == MMSYSERR_NOERROR, "send small sysex");
        CHECK(midiOutUnprepareHeader(hmo, &h1, sizeof(h1)) == MMSYSERR_NOERROR, "unprep small sysex");

        CHECK(midiOutPrepareHeader(hmo, &h2, sizeof(h2)) == MMSYSERR_NOERROR, "prep big sysex");
        for (int i = 0; i < 4; i++) {
            MMRESULT r = midiOutLongMsg(hmo, &h2, sizeof(h2));
            CHECK(r == MMSYSERR_NOERROR, "send big sysex %d failed: %u", i, (unsigned)r);
        }
        CHECK(midiOutUnprepareHeader(hmo, &h2, sizeof(h2)) == MMSYSERR_NOERROR, "unprep big sysex");
    }
    free(small_sx);
    free(big_sx);

    /* Burst of short messages */
    for (int i = 0; i < 4000; i++)
        midiOutShortMsg(hmo, 0x00403C90u | (DWORD)(i & 15));
    Sleep(40);
    InterlockedExchange(&g_midi_vol_done, 1);
    if (vth) { WaitForSingleObject(vth, 5000); CloseHandle(vth); }
    CHECK(g_midi_vol_calls > 0, "concurrent midiOutGetVolume succeeded %ld times", (long)g_midi_vol_calls);
    CHECK(midiOutReset(hmo) == MMSYSERR_NOERROR, "midiOutReset");
    CHECK(midiOutClose(hmo) == MMSYSERR_NOERROR, "midiOutClose");
}

/* ---- Minimal in-place passthrough IXAPO to observe live filter state across SetEffectChain (Review #5) ---- */
typedef struct ProbeXapo ProbeXapo;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ProbeXapo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ProbeXapo *);
    ULONG   (WINAPI *Release)(ProbeXapo *);
    HRESULT (WINAPI *GetRegistrationProperties)(ProbeXapo *, void **);
    HRESULT (WINAPI *IsInputFormatSupported)(ProbeXapo *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *IsOutputFormatSupported)(ProbeXapo *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *Initialize)(ProbeXapo *, const void *, UINT32);
    void    (WINAPI *Reset)(ProbeXapo *);
    HRESULT (WINAPI *LockForProcess)(ProbeXapo *, UINT32, const void *, UINT32, const void *);
    void    (WINAPI *UnlockForProcess)(ProbeXapo *);
    void    (WINAPI *Process)(ProbeXapo *, UINT32, const void *, UINT32, void *, BOOL);
    UINT32  (WINAPI *CalcInputFrames)(ProbeXapo *, UINT32);
    UINT32  (WINAPI *CalcOutputFrames)(ProbeXapo *, UINT32);
} ProbeXapoVtbl;

struct ProbeXapo {
    const ProbeXapoVtbl *vtbl;
    LONG ref;
    volatile LONG seen;
    volatile float first_sample;
};

#pragma pack(push, 1)
typedef struct { void *pBuffer; UINT32 BufferFlags; UINT32 ValidFrameCount; } ProbeXapoBuf;
typedef struct {
    GUID clsid;
    WCHAR FriendlyName[256];
    WCHAR CopyrightInfo[256];
    UINT32 MajorVersion, MinorVersion, Flags, MinInputBufferCount, MaxInputBufferCount, MinOutputBufferCount, MaxOutputBufferCount;
} ProbeXapoRegProps;
#pragma pack(pop)

static HRESULT WINAPI px_qi(ProbeXapo *s, REFIID riid, void **out) { (void)riid; if (!out) return E_POINTER; *out = s; InterlockedIncrement(&s->ref); return S_OK; }
static ULONG WINAPI px_addref(ProbeXapo *s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI px_release(ProbeXapo *s) { return (ULONG)InterlockedDecrement(&s->ref); }
static HRESULT WINAPI px_getprops(ProbeXapo *s, void **pp) {
    (void)s;
    ProbeXapoRegProps *rp = (ProbeXapoRegProps *)CoTaskMemAlloc(sizeof(*rp));
    if (!rp) return E_OUTOFMEMORY;
    memset(rp, 0, sizeof(*rp));
    rp->Flags = 0x1F; /* INPLACE_SUPPORTED | CHANNELS_MUST_MATCH | FRAMERATE_MUST_MATCH | BITSPERSAMPLE_MUST_MATCH | BUFFERCOUNT_MUST_MATCH */
    rp->MinInputBufferCount = rp->MaxInputBufferCount = 1;
    rp->MinOutputBufferCount = rp->MaxOutputBufferCount = 1;
    *pp = rp;
    return S_OK;
}
static HRESULT WINAPI px_sup(ProbeXapo *s, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c) { (void)s; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI px_init(ProbeXapo *s, const void *d, UINT32 sz) { (void)s; (void)d; (void)sz; return S_OK; }
static void WINAPI px_reset(ProbeXapo *s) { (void)s; }
static HRESULT WINAPI px_lock(ProbeXapo *s, UINT32 a, const void *b, UINT32 c, const void *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static void WINAPI px_unlock(ProbeXapo *s) { (void)s; }
static void WINAPI px_process(ProbeXapo *s, UINT32 ic, const void *ip, UINT32 oc, void *op, BOOL en) {
    (void)oc; (void)op; (void)en;
    if (ic >= 1 && ip) {
        const ProbeXapoBuf *ib = (const ProbeXapoBuf *)ip;
        if (ib->pBuffer && ib->ValidFrameCount > 0 && !InterlockedCompareExchange(&s->seen, 1, 0))
            s->first_sample = ((const float *)ib->pBuffer)[0];
    }
}
static UINT32 WINAPI px_calc(ProbeXapo *s, UINT32 n) { (void)s; return n; }

static const ProbeXapoVtbl g_probe_xapo_vtbl = {
    px_qi, px_addref, px_release, px_getprops, px_sup, px_sup, px_init, px_reset, px_lock, px_unlock, px_process, px_calc, px_calc
};
static void probe_xapo_init(ProbeXapo *s) { s->vtbl = &g_probe_xapo_vtbl; s->ref = 1; s->seen = 0; s->first_sample = 0.0f; }

/* ---- 4. PH1-AUD-05, 06, 07, 10: XAudio2 no-fault submit, RT filter/send presize, O(1) opsets & sorted submixes ---- */
static void test_ph1_aud_05_07_10_xaudio2(void)
{
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    if (!hxa) hxa = LoadLibraryA("xaudio2_8.dll");
    CHECK(hxa != NULL, "LoadLibrary xaudio2_9/8 failed");
    if (!hxa) return;
    typedef HRESULT (WINAPI *PFN_XAudio2Create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
    PFN_XAudio2Create pCreate = (PFN_XAudio2Create)GetProcAddress(hxa, "XAudio2Create");
    CHECK(pCreate != NULL, "GetProcAddress XAudio2Create failed");
    if (!pCreate) { FreeLibrary(hxa); return; }

    IXAudio2 *xa = NULL;
    HRESULT hr = pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(SUCCEEDED(hr) && xa != NULL, "XAudio2Create failed: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !xa) { FreeLibrary(hxa); return; }

    IXAudio2MasteringVoice *master = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    CHECK(SUCCEEDED(hr) && master != NULL, "CreateMasteringVoice failed: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !master) { IXAudio2_Release(xa); FreeLibrary(hxa); return; }

    /* PH1-AUD-05: 16 MiB VirtualAlloc with PAGE_GUARD on interior page must NOT fault during SubmitSourceBuffer */
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 48000;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 48000 * 4;

    IXAudio2SourceVoice *v_guard = NULL;
    hr = IXAudio2_CreateSourceVoice(xa, &v_guard, &wfx, XAUDIO2_VOICE_USEFILTER, 2.0f, NULL, NULL, NULL);
    CHECK(SUCCEEDED(hr) && v_guard != NULL, "CreateSourceVoice(guard) failed: 0x%08lx", (unsigned long)hr);
    if (v_guard) {
        const SIZE_T big_sz = 16 * 1024 * 1024;
        BYTE *mem = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(mem != NULL, "VirtualAlloc 16 MiB failed");
        if (mem) {
            BYTE *interior = mem + 512 * 1024;
            DWORD oldp = 0;
            CHECK(VirtualProtect(interior, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD");
            XAUDIO2_BUFFER xb;
            memset(&xb, 0, sizeof(xb));
            xb.AudioBytes = (UINT32)big_sz;
            xb.pAudioData = mem;
            xb.Flags = XAUDIO2_END_OF_STREAM;
            hr = IXAudio2SourceVoice_SubmitSourceBuffer(v_guard, &xb, NULL);
            CHECK(hr == S_OK, "SubmitSourceBuffer(16 MiB w/ interior PAGE_GUARD) failed: 0x%08lx", (unsigned long)hr);
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            CHECK(VirtualQuery(interior, &mbi, sizeof(mbi)) == sizeof(mbi), "VirtualQuery interior");
            CHECK((mbi.Protect & PAGE_GUARD) != 0, "PH1-AUD-05 regression: SubmitSourceBuffer faulted interior PAGE_GUARD! (protect=0x%lx)", (unsigned long)mbi.Protect);
            CHECK(IXAudio2SourceVoice_FlushSourceBuffers(v_guard) == S_OK, "FlushSourceBuffers after guard test");

            /* Bad last page MUST still be rejected by probe_r_bounds */
            CHECK(VirtualProtect(mem + big_sz - 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect tail PAGE_NOACCESS");
            hr = IXAudio2SourceVoice_SubmitSourceBuffer(v_guard, &xb, NULL);
            CHECK(hr == XAUDIO2_E_INVALID_CALL, "SubmitSourceBuffer with NOACCESS tail should fail: 0x%08lx", (unsigned long)hr);
            VirtualProtect(interior, 4096, PAGE_READWRITE, &oldp);
            VirtualProtect(mem + big_sz - 4096, 4096, PAGE_READWRITE, &oldp);
            VirtualFree(mem, 0, MEM_RELEASE);
        }
        IXAudio2SourceVoice_DestroyVoice(v_guard);
    }

    /* PH1-AUD-07 + PH1-AUD-10: submixes created in reverse stage order, filtered sends, FlushSourceBuffers, 64 voices & opsets */
    IXAudio2SubmixVoice *subs[4] = { NULL, NULL, NULL, NULL };
    UINT32 stages[4] = { 3, 1, 2, 0 };
    for (int i = 0; i < 4; i++) {
        hr = IXAudio2_CreateSubmixVoice(xa, &subs[i], 2, 48000, XAUDIO2_VOICE_USEFILTER, stages[i], NULL, NULL);
        CHECK(SUCCEEDED(hr) && subs[i] != NULL, "CreateSubmixVoice %d failed: 0x%08lx", i, (unsigned long)hr);
    }
    /* Chain stage 0 -> stage 1 -> stage 2 -> stage 3 -> master */
    if (subs[0] && subs[1] && subs[2] && subs[3]) {
        XAUDIO2_SEND_DESCRIPTOR d3 = { XAUDIO2_SEND_USEFILTER, (IXAudio2Voice *)subs[0] };
        XAUDIO2_VOICE_SENDS s3 = { 1, &d3 };
        CHECK(IXAudio2SubmixVoice_SetOutputVoices(subs[2], &s3) == S_OK, "sub2->sub0");
        XAUDIO2_SEND_DESCRIPTOR d2 = { XAUDIO2_SEND_USEFILTER, (IXAudio2Voice *)subs[2] };
        XAUDIO2_VOICE_SENDS s2 = { 1, &d2 };
        CHECK(IXAudio2SubmixVoice_SetOutputVoices(subs[1], &s2) == S_OK, "sub1->sub2");
        XAUDIO2_SEND_DESCRIPTOR d1 = { XAUDIO2_SEND_USEFILTER, (IXAudio2Voice *)subs[1] };
        XAUDIO2_VOICE_SENDS s1 = { 1, &d1 };
        CHECK(IXAudio2SubmixVoice_SetOutputVoices(subs[3], &s1) == S_OK, "sub3->sub1");
    }

    static int16_t pcm_short[480 * 2 * 4];
    for (int i = 0; i < 480 * 2 * 4; i++) pcm_short[i] = (int16_t)((i % 32) * 200);

    enum { NVOICES = 64 };
    IXAudio2SourceVoice *srcs[NVOICES];
    memset(srcs, 0, sizeof(srcs));
    XAUDIO2_SEND_DESCRIPTOR multi_sd[2] = {
        { XAUDIO2_SEND_USEFILTER, (IXAudio2Voice *)subs[3] },
        { XAUDIO2_SEND_USEFILTER, (IXAudio2Voice *)subs[0] },
    };
    XAUDIO2_VOICE_SENDS multi_sends = { 2, multi_sd };
    XAUDIO2_FILTER_PARAMETERS fp = { LowPassFilter, 0.5f, 1.0f };
    for (int i = 0; i < NVOICES; i++) {
        hr = IXAudio2_CreateSourceVoice(xa, &srcs[i], &wfx, XAUDIO2_VOICE_USEFILTER, 2.0f, NULL,
                                        (subs[0] && subs[3]) ? &multi_sends : NULL, NULL);
        CHECK(SUCCEEDED(hr) && srcs[i] != NULL, "CreateSourceVoice %d failed", i);
        if (srcs[i]) {
            CHECK(IXAudio2SourceVoice_SetFilterParameters(srcs[i], &fp, XAUDIO2_COMMIT_NOW) == S_OK, "SetFilterParameters %d", i);
            if (subs[0])
                CHECK(IXAudio2SourceVoice_SetOutputFilterParameters(srcs[i], (IXAudio2Voice *)subs[0], &fp, XAUDIO2_COMMIT_NOW) == S_OK, "SetOutputFilterParameters %d", i);
            /* Queue deferred ops across distinct opsets (PH1-AUD-10) */
            UINT32 opset = (UINT32)(100 + (i % 16));
            CHECK(IXAudio2SourceVoice_SetVolume(srcs[i], 0.25f + 0.01f * (i % 10), opset) == S_OK, "SetVolume deferred %d", i);
            XAUDIO2_BUFFER b;
            memset(&b, 0, sizeof(b));
            b.AudioBytes = sizeof(pcm_short);
            b.pAudioData = (const BYTE *)pcm_short;
            b.Flags = XAUDIO2_END_OF_STREAM;
            CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(srcs[i], &b, NULL) == S_OK, "SubmitSourceBuffer %d", i);
            CHECK(IXAudio2SourceVoice_Start(srcs[i], 0, opset) == S_OK, "Start deferred %d", i);
        }
    }
    /* Commit single opset 105, then commit all remaining */
    CHECK(IXAudio2_CommitChanges(xa, 105) == S_OK, "CommitChanges(105)");
    if (srcs[5]) {
        float vol = 0.0f;
        IXAudio2SourceVoice_GetVolume(srcs[5], &vol);
        CHECK(vol > 0.29f && vol < 0.31f, "opset 105 volume expected ~0.30, got %.3f", vol);
    }
    if (srcs[6]) {
        float vol = 0.0f;
        IXAudio2SourceVoice_GetVolume(srcs[6], &vol);
        CHECK(vol > 0.99f, "uncommitted opset 106 volume expected 1.0, got %.3f", vol);
    }
    CHECK(IXAudio2_CommitChanges(xa, XAUDIO2_COMMIT_ALL) == S_OK, "CommitChanges(ALL)");
    Sleep(45);
    /* Exercise FlushSourceBuffers in-place fstate zeroing + re-submit */
    for (int i = 0; i < 8 && srcs[i]; i++) {
        CHECK(IXAudio2SourceVoice_Stop(srcs[i], 0, XAUDIO2_COMMIT_NOW) == S_OK, "Stop %d", i);
        CHECK(IXAudio2SourceVoice_FlushSourceBuffers(srcs[i]) == S_OK, "Flush %d", i);
        XAUDIO2_BUFFER b;
        memset(&b, 0, sizeof(b));
        b.AudioBytes = sizeof(pcm_short);
        b.pAudioData = (const BYTE *)pcm_short;
        b.Flags = XAUDIO2_END_OF_STREAM;
        CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(srcs[i], &b, NULL) == S_OK, "Re-submit %d", i);
        CHECK(IXAudio2SourceVoice_Start(srcs[i], 0, XAUDIO2_COMMIT_NOW) == S_OK, "Re-start %d", i);
    }
    Sleep(25);
    /* Review #5: SetEffectChain on an active filtered voice must preserve live fstate (no reset click). */
    {
        IXAudio2SourceVoice *vf = NULL;
        hr = IXAudio2_CreateSourceVoice(xa, &vf, &wfx, XAUDIO2_VOICE_USEFILTER, 2.0f, NULL, NULL, NULL);
        CHECK(SUCCEEDED(hr) && vf != NULL, "CreateSourceVoice(fstate_keep) failed");
        if (vf) {
            /* Constant +0.8f DC signal (int16 26214) through a slow LowPassOnePoleFilter (freq = 0.05) */
            static int16_t dc_pcm[480 * 2 * 2];
            for (int i = 0; i < 480 * 2 * 2; i++) dc_pcm[i] = 26214;
            XAUDIO2_FILTER_PARAMETERS lpf = { (XAUDIO2_FILTER_TYPE)4 /* LowPassOnePoleFilter */, 0.05f, 1.0f };
            CHECK(IXAudio2SourceVoice_SetFilterParameters(vf, &lpf, XAUDIO2_COMMIT_NOW) == S_OK, "SetFilterParameters(one-pole)");
            XAUDIO2_BUFFER b;
            memset(&b, 0, sizeof(b));
            b.AudioBytes = sizeof(dc_pcm);
            b.pAudioData = (const BYTE *)dc_pcm;
            b.LoopCount = XAUDIO2_LOOP_INFINITE;
            CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(vf, &b, NULL) == S_OK, "Submit DC buf");
            CHECK(IXAudio2SourceVoice_Start(vf, 0, XAUDIO2_COMMIT_NOW) == S_OK, "Start DC voice");
            Sleep(60); /* > 2800 samples at freq=0.05: filter state charges to ~0.8f */

            ProbeXapo xapo;
            probe_xapo_init(&xapo);
            XAUDIO2_EFFECT_DESCRIPTOR ed = { (IUnknown *)&xapo.vtbl, TRUE, 2 };
            XAUDIO2_EFFECT_CHAIN ec = { 1, &ed };
            CHECK(IXAudio2SourceVoice_SetEffectChain(vf, &ec) == S_OK, "SetEffectChain on active filtered voice");
            for (int w = 0; w < 100 && !xapo.seen; w++) Sleep(5);
            CHECK(xapo.seen != 0, "ProbeXapo::Process did not run");
            /* If presize_dsp() wiped fstate to 0, first_sample would drop to 0.05 * 0.8 = 0.04f;
             * preserving fstate keeps first_sample near ~0.8f (> 0.5f). */
            CHECK(xapo.first_sample > 0.5f, "Review #5 regression: SetEffectChain wiped live filter state (first_sample=%.4f, expected >0.5)", xapo.first_sample);
            IXAudio2SourceVoice_Stop(vf, 0, XAUDIO2_COMMIT_NOW);
            IXAudio2SourceVoice_DestroyVoice(vf);
        }
    }

    for (int i = 0; i < NVOICES; i++) if (srcs[i]) IXAudio2SourceVoice_DestroyVoice(srcs[i]);
    for (int i = 0; i < 4; i++) if (subs[i]) IXAudio2SubmixVoice_DestroyVoice(subs[i]);
    IXAudio2MasteringVoice_DestroyVoice(master);
    IXAudio2_Release(xa);
    FreeLibrary(hxa);
}

/* ---- 5. PH1-AUD-11: DirectSound 3D basis + off-lock recalc + >64 notifications ---- */
static void test_ph1_aud_11_dsound_3d_and_notifies(void)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "LoadLibrary dsound.dll failed");
    if (!hds) return;
    typedef HRESULT (WINAPI *PFN_DSCreate8)(LPCGUID, LPDIRECTSOUND8 *, LPUNKNOWN);
    PFN_DSCreate8 pDSCreate8 = (PFN_DSCreate8)GetProcAddress(hds, "DirectSoundCreate8");
    CHECK(pDSCreate8 != NULL, "GetProcAddress DirectSoundCreate8 failed");
    if (!pDSCreate8) { FreeLibrary(hds); return; }

    IDirectSound8 *ds = NULL;
    HRESULT hr = pDSCreate8(NULL, &ds, NULL);
    CHECK(SUCCEEDED(hr) && ds != NULL, "DirectSoundCreate8 failed: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !ds) { FreeLibrary(hds); return; }

    CHECK(IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY) == DS_OK, "SetCooperativeLevel");
    DSBUFFERDESC pdesc;
    memset(&pdesc, 0, sizeof(pdesc));
    pdesc.dwSize = sizeof(pdesc);
    pdesc.dwFlags = DSBCAPS_PRIMARYBUFFER | DSBCAPS_CTRL3D;
    IDirectSoundBuffer *prim = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &pdesc, &prim, NULL);
    CHECK(SUCCEEDED(hr) && prim != NULL, "CreateSoundBuffer(primary 3D) failed: 0x%08lx", (unsigned long)hr);
    IDirectSound3DListener *lis = NULL;
    if (prim) {
        hr = IDirectSoundBuffer_QueryInterface(prim, &IID_IDirectSound3DListener, (void **)&lis);
        CHECK(SUCCEEDED(hr) && lis != NULL, "QI IDirectSound3DListener failed: 0x%08lx", (unsigned long)hr);
    }

    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 1;
    wfx.nSamplesPerSec = 48000;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 2;
    wfx.nAvgBytesPerSec = 48000 * 2;

    enum { NBUF = 8, NNOT = 72 };
    IDirectSoundBuffer *bufs[NBUF];
    IDirectSound3DBuffer *b3d[NBUF];
    memset(bufs, 0, sizeof(bufs));
    memset(b3d, 0, sizeof(b3d));
    HANDLE evs[NNOT];
    for (int i = 0; i < NNOT; i++) evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);

    DSBUFFERDESC sdesc;
    memset(&sdesc, 0, sizeof(sdesc));
    sdesc.dwSize = sizeof(sdesc);
    sdesc.dwFlags = DSBCAPS_CTRL3D | DSBCAPS_CTRLPOSITIONNOTIFY | DSBCAPS_GLOBALFOCUS;
    sdesc.dwBufferBytes = 48000 * 2 / 20; /* 50 ms */
    sdesc.lpwfxFormat = &wfx;

    for (int i = 0; i < NBUF; i++) {
        hr = IDirectSound8_CreateSoundBuffer(ds, &sdesc, &bufs[i], NULL);
        CHECK(SUCCEEDED(hr) && bufs[i] != NULL, "CreateSoundBuffer %d failed", i);
        if (bufs[i]) {
            void *p1 = NULL; DWORD l1 = 0;
            if (IDirectSoundBuffer_Lock(bufs[i], 0, sdesc.dwBufferBytes, &p1, &l1, NULL, NULL, 0) == DS_OK) {
                memset(p1, 0, l1);
                IDirectSoundBuffer_Unlock(bufs[i], p1, l1, NULL, 0);
            }
            IDirectSoundBuffer_QueryInterface(bufs[i], &IID_IDirectSound3DBuffer, (void **)&b3d[i]);
            if (b3d[i]) IDirectSound3DBuffer_SetPosition(b3d[i], (float)(i - 4), 0.0f, 2.0f, DS3D_IMMEDIATE);
            if (i == 0) {
                /* Attach 72 (>64!) notifications on buffer 0 so a single pass triggers >64 SetEvents */
                IDirectSoundNotify *noti = NULL;
                if (SUCCEEDED(IDirectSoundBuffer_QueryInterface(bufs[i], &IID_IDirectSoundNotify, (void **)&noti)) && noti) {
                    DSBPOSITIONNOTIFY pos[NNOT];
                    for (int k = 0; k < NNOT; k++) {
                        pos[k].dwOffset = (DWORD)((k * (sdesc.dwBufferBytes - 4)) / NNOT) & ~1u;
                        pos[k].hEventNotify = evs[k];
                    }
                    hr = IDirectSoundNotify_SetNotificationPositions(noti, NNOT, pos);
                    CHECK(hr == DS_OK, "SetNotificationPositions(72) failed: 0x%08lx", (unsigned long)hr);
                    IDirectSoundNotify_Release(noti);
                }
            }
            CHECK(IDirectSoundBuffer_Play(bufs[i], 0, 0, DSBPLAY_LOOPING) == DS_OK, "Play %d", i);
        }
    }

    /* Repeatedly move listener position + orientation while 8 3D buffers mix (triggers off-lock recalc + cached basis) */
    if (lis) {
        for (int k = 0; k < 20; k++) {
            float a = (float)k * 0.25f;
            CHECK(IDirectSound3DListener_SetPosition(lis, a, 0.0f, -a, DS3D_DEFERRED) == DS_OK, "SetPosition");
            CHECK(IDirectSound3DListener_SetOrientation(lis, 0.0f, 0.0f, 1.0f, 0.0f, 1.0f, 0.0f, DS3D_DEFERRED) == DS_OK, "SetOrientation");
            CHECK(IDirectSound3DListener_CommitDeferredSettings(lis) == DS_OK, "CommitDeferredSettings");
            Sleep(5);
        }
    }
    Sleep(80);
    int fired = 0;
    for (int k = 0; k < NNOT; k++)
        if (WaitForSingleObject(evs[k], 0) == WAIT_OBJECT_0) fired++;
    CHECK(fired == NNOT, "PH1-AUD-11 >64 notifications fired %d/%d", fired, NNOT);

    for (int i = 0; i < NBUF; i++) {
        if (bufs[i]) { IDirectSoundBuffer_Stop(bufs[i]); IDirectSoundBuffer_Release(bufs[i]); }
        if (b3d[i]) IDirectSound3DBuffer_Release(b3d[i]);
    }
    for (int k = 0; k < NNOT; k++) CloseHandle(evs[k]);
    if (lis) IDirectSound3DListener_Release(lis);
    if (prim) IDirectSoundBuffer_Release(prim);
    IDirectSound8_Release(ds);
    FreeLibrary(hds);
}

/* ---- 6. PH1-AUD-12: WASAPI 0.25x SetSampleRate + fast null-endpoint teardown ---- */
static void test_ph1_aud_12_wasapi_resample_and_teardown(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx: 0x%08lx", (unsigned long)hr);
    IMMDeviceEnumerator *en = NULL;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(SUCCEEDED(hr) && en != NULL, "CoCreateInstance MMDeviceEnumerator: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !en) { CoUninitialize(); return; }

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "GetDefaultAudioEndpoint: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !dev) { IMMDeviceEnumerator_Release(en); CoUninitialize(); return; }

    IAudioClient *ac = NULL;
    hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
    CHECK(SUCCEEDED(hr) && ac != NULL, "Activate IAudioClient: 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ac) {
        WAVEFORMATEX *mix = NULL;
        hr = IAudioClient_GetMixFormat(ac, &mix);
        CHECK(SUCCEEDED(hr) && mix != NULL, "GetMixFormat: 0x%08lx", (unsigned long)hr);
        if (mix) {
            /* Use 250 ms buffer duration (2,500,000 hns) with RATEADJUST + EVENTCALLBACK on null endpoint */
            const REFERENCE_TIME dur = 2500000;
            hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED,
                                         AUDCLNT_STREAMFLAGS_RATEADJUST | AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                                         dur, 0, mix, NULL);
            CHECK(SUCCEEDED(hr), "IAudioClient::Initialize(RATEADJUST): 0x%08lx", (unsigned long)hr);
            HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
            CHECK(IAudioClient_SetEventHandle(ac, ev) == S_OK, "SetEventHandle");

            IAudioClockAdjustment *adj = NULL;
            hr = IAudioClient_GetService(ac, &IID_IAudioClockAdjustment, (void **)&adj);
            CHECK(SUCCEEDED(hr) && adj != NULL, "GetService IAudioClockAdjustment: 0x%08lx", (unsigned long)hr);
            if (adj) {
                hr = IAudioClockAdjustment_SetSampleRate(adj, (float)mix->nSamplesPerSec * 0.25f);
                CHECK(hr == S_OK, "SetSampleRate(0.25x): 0x%08lx", (unsigned long)hr);
                IAudioClockAdjustment_Release(adj);
            }

            IAudioRenderClient *rc = NULL;
            hr = IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc);
            CHECK(SUCCEEDED(hr) && rc != NULL, "GetService IAudioRenderClient: 0x%08lx", (unsigned long)hr);
            UINT32 bsz = 0;
            IAudioClient_GetBufferSize(ac, &bsz);
            if (rc && bsz > 0) {
                BYTE *p = NULL;
                if (IAudioRenderClient_GetBuffer(rc, bsz, &p) == S_OK) {
                    memset(p, 0, (size_t)bsz * mix->nBlockAlign);
                    IAudioRenderClient_ReleaseBuffer(rc, bsz, 0);
                }
            }
            CHECK(IAudioClient_Start(ac) == S_OK, "IAudioClient::Start");
            WaitForSingleObject(ev, 100);
            if (rc) IAudioRenderClient_Release(rc);

            /* Now Release IAudioClient immediately: with FUTEX_WAIT_BITSET_PRIVATE wakeup on null endpoint,
             * ~AudioClient() must finish well below one full period (even if period is long)! */
            uint64_t t0 = now_ms();
            IAudioClient_Release(ac);
            uint64_t dt = now_ms() - t0;
            CHECK(dt < 100, "PH1-AUD-12 null-endpoint ~AudioClient stalled %llu ms (expected <100 ms)", (unsigned long long)dt);
            CloseHandle(ev);
            CoTaskMemFree(mix);
        } else {
            IAudioClient_Release(ac);
        }
    }
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
    CoUninitialize();
}

int main(void)
{
    test_ph1_aud_01_mci_stop_unlock();
    test_ph1_aud_02_midi_callback_suspend();
    test_ph1_aud_08_midi_ring_and_big_sysex();
    test_ph1_aud_05_07_10_xaudio2();
    test_ph1_aud_11_dsound_3d_and_notifies();
    test_ph1_aud_12_wasapi_resample_and_teardown();

    if (g_fail) {
        fprintf(stderr, "TEST_PH1_AUD_MCI_MIDI_XA2_1440 FAILED: %d passed, %d failed\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_PH1_AUD_MCI_MIDI_XA2_1440 OK (%d checks)\n", g_pass);
    return 0;
}
