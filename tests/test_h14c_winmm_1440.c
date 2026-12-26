/*
 * Hunt-14 Priority #2A (winmm_* slice) Regression Test:
 *   - H14C-1  : waveInReset vs in_worker active GetBuffer race (ctrl_lock + !w->started guard)
 *   - H14C-2  : winmm_mci.cpp CmdUnlock (UnwindLock entry cleared while cmd_lock is dropped across
 *               MCI_PLAY|MCI_WAIT, TerminateThread, SuspendThread, and WNDPROC SEH unwind)
 *   - H14C-8  : winmm_wave / winmm_driver / winmm_mci tt_code_callable + tt::AppCall on
 *               CALLBACK_FUNCTION / DCB_FUNCTION / mciDriverYield (NX page must not crash;
 *               faulting executable callback caught by SEH/VEH)
 *   - H14C-14 : winmm_midi midiOutClose preserves g_midi_conns on MIDIERR_STILLPLAYING;
 *               concurrent midiInAddBuffer does not clear MHDR_INQUEUE on live queued header
 *   - H14C-16 : winmm_wave dev_message probes output pointers (returns MMSYSERR_INVALPARAM on RO);
 *               winmm_midi midiStreamOpen rejects invalid flags with MMSYSERR_INVALFLAG
 *   - H14C-20 : winmm_mci wave_play bounds chunk allocation on huge nAvgBytesPerSec;
 *               parse_int rejects >= 2^32 and ERANGE with MCIERR_BAD_INTEGER instead of truncating
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <digitalv.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_jb;
static volatile LONG g_veh_armed = 0;
static DWORD g_veh_tid = 0;
static DWORD g_veh_code = 0;

static LONG CALLBACK h14c_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed || GetCurrentThreadId() != g_veh_tid)
        return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_ACCESS_VIOLATION || code == 0xE00014C2u) {
        g_veh_code = code;
        g_veh_armed = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}
static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static int write_file_all(const char *path, const void *buf, size_t len)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = WriteFile(h, buf, (DWORD)len, &w, NULL) && w == (DWORD)len;
    CloseHandle(h);
    return ok ? 1 : 0;
}

static void make_temp_path(char *out, size_t cap, const char *name)
{
    char dir[MAX_PATH];
    DWORD n = GetTempPathA(sizeof dir, dir);
    if (!n || n >= sizeof dir) strcpy(dir, ".\\");
    snprintf(out, cap, "%sh14c_%lu_%s", dir, (unsigned long)GetCurrentProcessId(), name);
}

static int write_pcm_wav(const char *path, DWORD sample_rate, DWORD avg_bytes_per_sec, DWORD data_bytes)
{
    size_t total = 44 + (size_t)data_bytes;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) return 0;
    memcpy(buf + 0, "RIFF", 4);
    wr_le32(buf + 4, (uint32_t)(total - 8));
    memcpy(buf + 8, "WAVE", 4);
    memcpy(buf + 12, "fmt ", 4);
    wr_le32(buf + 16, 16);
    wr_le16(buf + 20, WAVE_FORMAT_PCM);
    wr_le16(buf + 22, 2);
    wr_le32(buf + 24, sample_rate);
    wr_le32(buf + 28, avg_bytes_per_sec);
    wr_le16(buf + 32, 4);
    wr_le16(buf + 34, 16);
    memcpy(buf + 36, "data", 4);
    wr_le32(buf + 40, data_bytes);
    int ok = write_file_all(path, buf, total);
    free(buf);
    return ok;
}

/* =========================================================================
 * 1. H14C-1: waveInReset vs in_worker GetBuffer race
 * ========================================================================= */
static volatile LONG g_wi_done = 0;
static void CALLBACK h14c1_wi_cb(HWAVEIN h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p1; (void)p2;
    if (msg == WIM_DATA) InterlockedIncrement(&g_wi_done);
}

static void test_h14c1_wavein_reset_race(void)
{
    if (waveInGetNumDevs() == 0) {
        CHECK(0, "H14C-1: expected mock capture device (TITANIA_TEST_AUDIO_MOCK_MIC=1)");
        return;
    }
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 16000, 32000, 2, 16, 0 };
    HWAVEIN h = NULL;
    MMRESULT mr = waveInOpen(&h, WAVE_MAPPER, &wf, (DWORD_PTR)h14c1_wi_cb, 0, CALLBACK_FUNCTION);
    CHECK(mr == MMSYSERR_NOERROR && h != NULL, "H14C-1 waveInOpen mr=%u", mr);
    if (mr != MMSYSERR_NOERROR || !h) return;

    static char bufs[4][320]; /* 10 ms each */
    WAVEHDR hdr[4];
    memset(hdr, 0, sizeof hdr);
    for (int i = 0; i < 4; i++) {
        hdr[i].lpData = bufs[i];
        hdr[i].dwBufferLength = sizeof bufs[i];
        CHECK(waveInPrepareHeader(h, &hdr[i], sizeof hdr[i]) == MMSYSERR_NOERROR, "H14C-1 prep %d", i);
    }

    for (int round = 0; round < 20; round++) {
        InterlockedExchange(&g_wi_done, 0);
        for (int i = 0; i < 4; i++) {
            mr = waveInAddBuffer(h, &hdr[i], sizeof hdr[i]);
            CHECK(mr == MMSYSERR_NOERROR, "H14C-1 add r=%d i=%d mr=%u", round, i, mr);
        }
        CHECK(waveInStart(h) == MMSYSERR_NOERROR, "H14C-1 start r=%d", round);
        Sleep(12);
        CHECK(waveInReset(h) == MMSYSERR_NOERROR, "H14C-1 reset r=%d", round);
        for (int i = 0; i < 4; i++) {
            CHECK((hdr[i].dwFlags & WHDR_DONE) && !(hdr[i].dwFlags & WHDR_INQUEUE),
                  "H14C-1 post-reset flags r=%d i=%d flags=0x%lx", round, i, (unsigned long)hdr[i].dwFlags);
        }
        MMTIME mt = { TIME_BYTES, { 0 } };
        CHECK(waveInGetPosition(h, &mt, sizeof mt) == MMSYSERR_NOERROR && mt.u.cb == 0,
              "H14C-1 post-reset pos r=%d cb=%lu", round, (unsigned long)mt.u.cb);
    }

    /* After reset (stopped), adding a buffer must NOT receive stale pre-reset packets */
    InterlockedExchange(&g_wi_done, 0);
    hdr[0].dwBytesRecorded = 0;
    CHECK(waveInAddBuffer(h, &hdr[0], sizeof hdr[0]) == MMSYSERR_NOERROR, "H14C-1 add stopped");
    Sleep(35);
    CHECK(g_wi_done == 0 && hdr[0].dwBytesRecorded == 0,
          "H14C-1 stale packets while stopped: done=%ld rec=%lu",
          (long)g_wi_done, (unsigned long)hdr[0].dwBytesRecorded);
    CHECK(waveInReset(h) == MMSYSERR_NOERROR, "H14C-1 final reset");
    for (int i = 0; i < 4; i++)
        CHECK(waveInUnprepareHeader(h, &hdr[i], sizeof hdr[i]) == MMSYSERR_NOERROR, "H14C-1 unprep %d", i);
    CHECK(waveInClose(h) == MMSYSERR_NOERROR, "H14C-1 close");
}

/* =========================================================================
 * 2. H14C-2: winmm_mci CmdUnlock across MCI_PLAY|MCI_WAIT & WNDPROC SEH
 * ========================================================================= */
typedef struct {
    MCIDEVICEID id;
    HANDLE started_ev;
    int use_string;
    char alias[32];
} MciPlayCtx;

static DWORD WINAPI mci_play_wait_thread(void *arg)
{
    MciPlayCtx *c = (MciPlayCtx *)arg;
    SetEvent(c->started_ev);
    if (c->use_string) {
        char cmd[64];
        snprintf(cmd, sizeof cmd, "play %s wait", c->alias);
        mciSendStringA(cmd, NULL, 0, NULL);
    } else {
        MCI_PLAY_PARMS pp;
        memset(&pp, 0, sizeof pp);
        mciSendCommandA(c->id, MCI_PLAY, MCI_WAIT, (DWORD_PTR)&pp);
    }
    return 0;
}

static DWORD WINAPI mci_status_hammer_thread(void *arg)
{
    volatile LONG *stop = (volatile LONG *)arg;
    while (!InterlockedCompareExchange(stop, 0, 0)) {
        char buf[32] = { 0 };
        mciSendStringA("sysinfo all quantity open", buf, sizeof buf, NULL);
        Sleep(1);
    }
    return 0;
}

static void test_h14c2_mci_cmd_unlock(void)
{
    char wav_path[MAX_PATH];
    make_temp_path(wav_path, sizeof wav_path, "h14c2.wav");
    /* 1.5s of 16kHz 16-bit stereo PCM (96000 bytes) */
    CHECK(write_pcm_wav(wav_path, 16000, 64000, 96000), "H14C-2 write wav");

    /* 2a: TerminateThread during mciSendCommandA(MCI_PLAY | MCI_WAIT) while another thread uses cmd_lock */
    MCI_OPEN_PARMSA op;
    memset(&op, 0, sizeof op);
    op.lpstrDeviceType = "waveaudio";
    op.lpstrElementName = wav_path;
    MCIERROR e = mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE | MCI_OPEN_ELEMENT, (DWORD_PTR)&op);
    CHECK(e == 0 && op.wDeviceID != 0, "H14C-2 MCI_OPEN e=%u", (unsigned)e);
    if (e == 0 && op.wDeviceID) {
        volatile LONG stop_hammer = 0;
        HANDLE hammer = CreateThread(NULL, 0, mci_status_hammer_thread, (void *)&stop_hammer, 0, NULL);
        MciPlayCtx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.id = op.wDeviceID;
        ctx.started_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx.use_string = 0;
        HANDLE th = CreateThread(NULL, 0, mci_play_wait_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "H14C-2 CreateThread play_wait");
        if (th) {
            WaitForSingleObject(ctx.started_ev, 2000);
            /* Wait until device actually enters MCI_MODE_PLAY */
            for (int k = 0; k < 100; k++) {
                MCI_STATUS_PARMS sp;
                memset(&sp, 0, sizeof sp);
                sp.dwItem = MCI_STATUS_MODE;
                if (mciSendCommandA(op.wDeviceID, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&sp) == 0 &&
                    sp.dwReturn == MCI_MODE_PLAY)
                    break;
                Sleep(5);
            }
            /* Kill waiter while cmd_lock is dropped: UnwindLock must NOT unlock cmd_lock! */
            CHECK(TerminateThread(th, 0x14C2) != 0, "H14C-2 TerminateThread");
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H14C-2 wait terminated");
            CloseHandle(th);
        }
        CloseHandle(ctx.started_ev);
        InterlockedExchange(&stop_hammer, 1);
        if (hammer) {
            CHECK(WaitForSingleObject(hammer, 2000) == WAIT_OBJECT_0, "H14C-2 hammer exit");
            CloseHandle(hammer);
        }
        /* Subsequent MCI commands on cmd_lock must still work without corruption/deadlock */
        MCI_STATUS_PARMS sp2;
        memset(&sp2, 0, sizeof sp2);
        sp2.dwItem = MCI_STATUS_READY;
        CHECK(mciSendCommandA(op.wDeviceID, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&sp2) == 0 && sp2.dwReturn == 1,
              "H14C-2 post-terminate status");
        CHECK(mciSendCommandA(op.wDeviceID, MCI_CLOSE, 0, 0) == 0, "H14C-2 MCI_CLOSE");
    }

    /* 2b: SuspendThread/ResumeThread during mciSendStringA("play ... wait") */
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof cmd, "open \"%s\" type waveaudio alias h14c2s", wav_path);
    e = mciSendStringA(cmd, NULL, 0, NULL);
    CHECK(e == 0, "H14C-2b open e=%u", (unsigned)e);
    if (e == 0) {
        MciPlayCtx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.started_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx.use_string = 1;
        strcpy(ctx.alias, "h14c2s");
        HANDLE th = CreateThread(NULL, 0, mci_play_wait_thread, &ctx, 0, NULL);
        if (th) {
            WaitForSingleObject(ctx.started_ev, 2000);
            for (int k = 0; k < 100; k++) {
                char mode[32] = { 0 };
                if (mciSendStringA("status h14c2s mode", mode, sizeof mode, NULL) == 0 &&
                    strcmp(mode, "playing") == 0)
                    break;
                Sleep(5);
            }
            DWORD sc = SuspendThread(th);
            CHECK(sc != (DWORD)-1, "H14C-2b SuspendThread sc=%lu", (unsigned long)sc);
            CHECK(ResumeThread(th) != (DWORD)-1, "H14C-2b ResumeThread");
            CHECK(mciSendStringA("stop h14c2s", NULL, 0, NULL) == 0, "H14C-2b stop");
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H14C-2b waiter exited");
            CloseHandle(th);
        }
        CloseHandle(ctx.started_ev);
        CHECK(mciSendStringA("close h14c2s", NULL, 0, NULL) == 0, "H14C-2b close");
    }

    DeleteFileA(wav_path);
}

/* =========================================================================
 * 3. H14C-8: tt_code_callable + tt::AppCall on wave/driver/mci callbacks
 * ========================================================================= */
typedef BOOL (WINAPI *PFN_DriverCallback)(DWORD_PTR, DWORD, HDRVR, DWORD, DWORD_PTR, DWORD_PTR, DWORD_PTR);

static volatile LONG g_dcb_hits = 0;
static void CALLBACK h14c8_good_cb(HANDLE h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)msg; (void)inst; (void)p1; (void)p2;
    InterlockedIncrement(&g_dcb_hits);
}
static void CALLBACK h14c8_fault_cb(HANDLE h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p1; (void)p2;
    if (msg == WOM_OPEN || msg == 0x1234u) *(volatile int *)0 = 1;
}
static UINT CALLBACK h14c8_good_yield(MCIDEVICEID id, DWORD data)
{
    (void)id;
    return data == 0x55 ? 7u : 0u;
}
static UINT CALLBACK h14c8_fault_yield(MCIDEVICEID id, DWORD data)
{
    (void)id; (void)data;
    *(volatile int *)0 = 1;
    return 0;
}

static void test_h14c8_nx_and_appcall(void)
{
    unsigned char *nx = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "H14C-8 VirtualAlloc NX");
    if (!nx) return;
    nx[0] = 0xC3; /* ret - must NEVER be executed on PAGE_READWRITE */

    /* 8a: waveOutOpen/Close + waveInOpen/Close with NX CALLBACK_FUNCTION */
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
    HWAVEOUT hwo = NULL;
    MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wf, (DWORD_PTR)nx, 0, CALLBACK_FUNCTION);
    CHECK(mr == MMSYSERR_NOERROR && hwo != NULL, "H14C-8 waveOutOpen NX mr=%u", mr);
    if (hwo) CHECK(waveOutClose(hwo) == MMSYSERR_NOERROR, "H14C-8 waveOutClose NX");

    if (waveInGetNumDevs() > 0) {
        HWAVEIN hwi = NULL;
        mr = waveInOpen(&hwi, WAVE_MAPPER, &wf, (DWORD_PTR)nx, 0, CALLBACK_FUNCTION);
        CHECK(mr == MMSYSERR_NOERROR && hwi != NULL, "H14C-8 waveInOpen NX mr=%u", mr);
        if (hwi) CHECK(waveInClose(hwi) == MMSYSERR_NOERROR, "H14C-8 waveInClose NX");
    }

    /* 8a-fault: faulting executable CALLBACK_FUNCTION caught by VEH (AppCall framing) */
    g_veh_tid = GetCurrentThreadId();
    g_veh_code = 0;
    HWAVEOUT hwo_f = NULL;
    if (!setjmp(g_jb)) {
        g_veh_armed = 1;
        waveOutOpen(&hwo_f, WAVE_MAPPER, &wf, (DWORD_PTR)h14c8_fault_cb, 0, CALLBACK_FUNCTION);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "H14C-8 waveOutOpen fault caught code=0x%lx", (unsigned long)g_veh_code);
    if (hwo_f) waveOutClose(hwo_f);

    /* 8b: DriverCallback DCB_FUNCTION with NX, good, and faulting callback */
#define DCB_FUNCTION_ 3u
    HMODULE wm = LoadLibraryA("winmm.dll");
    PFN_DriverCallback pDC = wm ? (PFN_DriverCallback)GetProcAddress(wm, "DriverCallback") : NULL;
    CHECK(pDC != NULL, "H14C-8 DriverCallback export");
    if (pDC) {
        BOOL ok_nx = pDC((DWORD_PTR)nx, DCB_FUNCTION_, NULL, 0x1234u, 0, 0, 0);
        CHECK(!ok_nx, "H14C-8 DriverCallback NX must return FALSE (got %d)", ok_nx);

        InterlockedExchange(&g_dcb_hits, 0);
        BOOL ok_good = pDC((DWORD_PTR)h14c8_good_cb, DCB_FUNCTION_, NULL, 0x1234u, 0, 0, 0);
        CHECK(ok_good && g_dcb_hits == 1, "H14C-8 DriverCallback good ok=%d hits=%ld", ok_good, (long)g_dcb_hits);

        g_veh_code = 0;
        if (!setjmp(g_jb)) {
            g_veh_armed = 1;
            pDC((DWORD_PTR)h14c8_fault_cb, DCB_FUNCTION_, NULL, 0x1234u, 0, 0, 0);
            g_veh_armed = 0;
        }
        CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "H14C-8 DriverCallback fault caught code=0x%lx", (unsigned long)g_veh_code);
    }

    /* 8c: mciDriverYield with NX, good, and faulting yield proc */
    MCIERROR me = mciSendStringA("open new type waveaudio alias h14c8y", NULL, 0, NULL);
    CHECK(me == 0, "H14C-8 mci open e=%u", (unsigned)me);
    MCIDEVICEID yid = mciGetDeviceIDA("h14c8y");
    CHECK(yid != 0, "H14C-8 mciGetDeviceIDA");
    if (yid) {
        CHECK(mciSetYieldProc(yid, (YIELDPROC)nx, 0x42) != 0, "H14C-8 mciSetYieldProc NX");
        CHECK(mciDriverYield(yid) == 0, "H14C-8 mciDriverYield NX must return 0");

        CHECK(mciSetYieldProc(yid, h14c8_good_yield, 0x55) != 0, "H14C-8 mciSetYieldProc good");
        CHECK(mciDriverYield(yid) == 7u, "H14C-8 mciDriverYield good == 7");

        CHECK(mciSetYieldProc(yid, h14c8_fault_yield, 0) != 0, "H14C-8 mciSetYieldProc fault");
        g_veh_code = 0;
        if (!setjmp(g_jb)) {
            g_veh_armed = 1;
            mciDriverYield(yid);
            g_veh_armed = 0;
        }
        CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "H14C-8 mciDriverYield fault caught code=0x%lx", (unsigned long)g_veh_code);

        mciSetYieldProc(yid, NULL, 0);
        mciSendStringA("close h14c8y", NULL, 0, NULL);
    }

    VirtualFree(nx, 0, MEM_RELEASE);
}

/* =========================================================================
 * 4. H14C-14: midiOutClose preserves g_midi_conns; midiInAddBuffer race
 * ========================================================================= */
typedef struct {
    HMIDIIN hmi;
    MIDIHDR *hdr;
    HANDLE go_ev;
    HANDLE done_ev;
    volatile LONG stop;
    MMRESULT res;
} MidiAddRaceCtx;

static DWORD WINAPI midi_in_add_racer(void *arg)
{
    MidiAddRaceCtx *c = (MidiAddRaceCtx *)arg;
    while (WaitForSingleObject(c->go_ev, 5000) == WAIT_OBJECT_0) {
        if (InterlockedCompareExchange(&c->stop, 0, 0)) break;
        c->res = midiInAddBuffer(c->hmi, c->hdr, sizeof(*c->hdr));
        SetEvent(c->done_ev);
        /* Wait until main resets go_ev before next round */
        while (WaitForSingleObject(c->go_ev, 0) == WAIT_OBJECT_0 &&
               !InterlockedCompareExchange(&c->stop, 0, 0))
            SwitchToThread();
    }
    return 0;
}

static void test_h14c14_midi_conn_and_addbuf(void)
{
    if (midiInGetNumDevs() == 0) {
        printf("INFO: H14C-14 skipped midiIn subtests (no MIDI in devices)\n");
        return;
    }

    /* 14a: midiOutClose on busy stream must preserve g_midi_conns */
    UINT dev = MIDI_MAPPER;
    HMIDISTRM hms = NULL;
    HMIDIIN hmi = NULL;
    CHECK(midiStreamOpen(&hms, &dev, 1, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && hms != NULL, "H14C-14 midiStreamOpen");
    CHECK(midiInOpen(&hmi, 0, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && hmi != NULL, "H14C-14 midiInOpen");
    if (hms && hmi) {
        CHECK(midiConnect((HMIDI)hmi, (HMIDIOUT)hms, NULL) == MMSYSERR_NOERROR, "H14C-14 midiConnect");

        /* Stream is paused initially, so midiStreamOut stays queued */
        DWORD ev_data[3] = { 0, 0, 0x00403C90u };
        MIDIHDR sh;
        memset(&sh, 0, sizeof sh);
        sh.lpData = (LPSTR)ev_data;
        sh.dwBufferLength = sizeof ev_data;
        sh.dwBytesRecorded = sizeof ev_data;
        CHECK(midiOutPrepareHeader((HMIDIOUT)hms, &sh, sizeof sh) == MMSYSERR_NOERROR, "H14C-14 prep stream");
        CHECK(midiStreamOut(hms, &sh, sizeof sh) == MMSYSERR_NOERROR, "H14C-14 midiStreamOut");

        MMRESULT cr = midiOutClose((HMIDIOUT)hms);
        CHECK(cr == MIDIERR_STILLPLAYING, "H14C-14 midiOutClose busy=%u", cr);
        /* Connection must still exist! */
        CHECK(midiDisconnect((HMIDI)hmi, (HMIDIOUT)hms, NULL) == MMSYSERR_NOERROR,
              "H14C-14 midiDisconnect after MIDIERR_STILLPLAYING");

        CHECK(midiStreamStop(hms) == MMSYSERR_NOERROR, "H14C-14 midiStreamStop");
        CHECK(midiOutUnprepareHeader((HMIDIOUT)hms, &sh, sizeof sh) == MMSYSERR_NOERROR, "H14C-14 unprep stream");
        CHECK(midiStreamClose(hms) == MMSYSERR_NOERROR, "H14C-14 midiStreamClose");

        /* 14b: concurrent midiInAddBuffer on the same MIDIHDR must never clear MHDR_INQUEUE */
        static char sysex[64];
        MIDIHDR ih;
        memset(&ih, 0, sizeof ih);
        ih.lpData = sysex;
        ih.dwBufferLength = sizeof sysex;
        CHECK(midiInPrepareHeader(hmi, &ih, sizeof ih) == MMSYSERR_NOERROR, "H14C-14 midiInPrepareHeader");

        MidiAddRaceCtx rc;
        memset(&rc, 0, sizeof rc);
        rc.hmi = hmi;
        rc.hdr = &ih;
        rc.go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        rc.done_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, midi_in_add_racer, &rc, 0, NULL);
        int lost_inqueue = 0;
        if (th) {
            for (int r = 0; r < 150; r++) {
                SetEvent(rc.go_ev);
                MMRESULT r1 = midiInAddBuffer(hmi, &ih, sizeof ih);
                WaitForSingleObject(rc.done_ev, 2000);
                ResetEvent(rc.go_ev);
                MMRESULT r2 = rc.res;
                int ok_cnt = (r1 == MMSYSERR_NOERROR) + (r2 == MMSYSERR_NOERROR);
                int busy_cnt = (r1 == MIDIERR_STILLPLAYING) + (r2 == MIDIERR_STILLPLAYING);
                if (ok_cnt != 1 || busy_cnt != 1) {
                    CHECK(0, "H14C-14b r=%d r1=%u r2=%u", r, r1, r2);
                    break;
                }
                if (!(ih.dwFlags & MHDR_INQUEUE)) {
                    lost_inqueue++;
                }
                if (midiInUnprepareHeader(hmi, &ih, sizeof ih) != MIDIERR_STILLPLAYING) {
                    lost_inqueue++;
                }
                CHECK(midiInReset(hmi) == MMSYSERR_NOERROR, "H14C-14b reset r=%d", r);
            }
            InterlockedExchange(&rc.stop, 1);
            SetEvent(rc.go_ev);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
        CloseHandle(rc.go_ev);
        CloseHandle(rc.done_ev);
        CHECK(lost_inqueue == 0, "H14C-14b MHDR_INQUEUE cleared by losing racer %d times", lost_inqueue);
        CHECK(midiInUnprepareHeader(hmi, &ih, sizeof ih) == MMSYSERR_NOERROR, "H14C-14b unprep");
        CHECK(midiInClose(hmi) == MMSYSERR_NOERROR, "H14C-14b close");
    }
}

/* =========================================================================
 * 5. H14C-16: wave*Message unprobed outputs + midiStreamOpen flags
 * ========================================================================= */
#define DRV_QUERYDEVICEINTERFACE_       0x080Cu
#define DRV_QUERYDEVICEINTERFACESIZE_   0x080Du
#define DRV_QUERYFUNCTIONINSTANCEID_    0x0811u
#define DRV_QUERYFUNCTIONINSTANCEIDSIZE_ 0x0812u
#define DRVM_MAPPER_PREFERRED_GET_      0x2015u

static void test_h14c16_probes_and_flags(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "H14C-16 VirtualAlloc RO");
    if (ro) {
        DWORD tmp = 0;
        CHECK(waveOutMessage((HWAVEOUT)(ULONG_PTR)WAVE_MAPPER, DRVM_MAPPER_PREFERRED_GET_, (DWORD_PTR)ro, (DWORD_PTR)&tmp) == MMSYSERR_INVALPARAM,
              "H14C-16 waveOutMessage PREFERRED_GET ro a");
        CHECK(waveOutMessage((HWAVEOUT)(ULONG_PTR)WAVE_MAPPER, DRVM_MAPPER_PREFERRED_GET_, (DWORD_PTR)&tmp, (DWORD_PTR)ro) == MMSYSERR_INVALPARAM,
              "H14C-16 waveOutMessage PREFERRED_GET ro b");
        CHECK(waveOutMessage((HWAVEOUT)(ULONG_PTR)WAVE_MAPPER, DRV_QUERYDEVICEINTERFACESIZE_, (DWORD_PTR)ro, 0) == MMSYSERR_INVALPARAM,
              "H14C-16 waveOutMessage INTERFACESIZE ro");
        CHECK(waveOutMessage((HWAVEOUT)(ULONG_PTR)WAVE_MAPPER, DRV_QUERYFUNCTIONINSTANCEIDSIZE_, (DWORD_PTR)ro, 0) == MMSYSERR_INVALPARAM,
              "H14C-16 waveOutMessage FUNCINSTIDSIZE ro");
        ULONG sz = 0;
        MMRESULT mr = waveOutMessage((HWAVEOUT)(ULONG_PTR)WAVE_MAPPER, DRV_QUERYDEVICEINTERFACESIZE_, (DWORD_PTR)&sz, 0);
        if (mr == MMSYSERR_NOERROR && sz > 0 && sz <= 4096) {
            CHECK(waveOutMessage((HWAVEOUT)(ULONG_PTR)WAVE_MAPPER, DRV_QUERYDEVICEINTERFACE_, (DWORD_PTR)ro, sz) == MMSYSERR_INVALPARAM,
                  "H14C-16 waveOutMessage INTERFACE ro");
        }
        sz = 0;
        mr = waveOutMessage((HWAVEOUT)(ULONG_PTR)WAVE_MAPPER, DRV_QUERYFUNCTIONINSTANCEIDSIZE_, (DWORD_PTR)&sz, 0);
        if (mr == MMSYSERR_NOERROR && sz > 0 && sz <= 4096) {
            CHECK(waveOutMessage((HWAVEOUT)(ULONG_PTR)WAVE_MAPPER, DRV_QUERYFUNCTIONINSTANCEID_, (DWORD_PTR)ro, sz) == MMSYSERR_INVALPARAM,
                  "H14C-16 waveOutMessage FUNCINSTID ro");
        }
        if (waveInGetNumDevs() > 0) {
            CHECK(waveInMessage((HWAVEIN)(ULONG_PTR)WAVE_MAPPER, DRVM_MAPPER_PREFERRED_GET_, (DWORD_PTR)ro, (DWORD_PTR)&tmp) == MMSYSERR_INVALPARAM,
                  "H14C-16 waveInMessage PREFERRED_GET ro");
            CHECK(waveInMessage((HWAVEIN)(ULONG_PTR)WAVE_MAPPER, DRV_QUERYDEVICEINTERFACESIZE_, (DWORD_PTR)ro, 0) == MMSYSERR_INVALPARAM,
                  "H14C-16 waveInMessage INTERFACESIZE ro");
        }
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* midiStreamOpen invalid flags must return MMSYSERR_INVALFLAG */
    UINT dev = MIDI_MAPPER;
    HMIDISTRM hs = (HMIDISTRM)(ULONG_PTR)0x1234;
    CHECK(midiStreamOpen(&hs, &dev, 1, 0, 0, 0x00000001u) == MMSYSERR_INVALFLAG && hs == NULL,
          "H14C-16 midiStreamOpen extra bit");
    CHECK(midiStreamOpen(&hs, &dev, 1, 0, 0, 0x00040000u) == MMSYSERR_INVALFLAG && hs == NULL,
          "H14C-16 midiStreamOpen cb type 4");
    CHECK(midiStreamOpen(&hs, &dev, 1, 0, 0, 0x00060000u) == MMSYSERR_INVALFLAG && hs == NULL,
          "H14C-16 midiStreamOpen cb type 6");
    CHECK(midiStreamOpen(&hs, &dev, 1, 0, 0, 0x00070000u) == MMSYSERR_INVALFLAG && hs == NULL,
          "H14C-16 midiStreamOpen cb type 7");
    CHECK(midiStreamOpen(&hs, &dev, 1, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && hs != NULL,
          "H14C-16 midiStreamOpen valid CALLBACK_NULL");
    if (hs) CHECK(midiStreamClose(hs) == MMSYSERR_NOERROR, "H14C-16 midiStreamClose");
}

/* =========================================================================
 * 6. H14C-20: MCI parse_int 64-bit overflow & wave_play chunk cap
 * ========================================================================= */
static void test_h14c20_mci_parse_and_chunk(void)
{
    char wav_path[MAX_PATH];
    make_temp_path(wav_path, sizeof wav_path, "h14c20.wav");
    /* Valid 100 ms WAV for parse_int test */
    CHECK(write_pcm_wav(wav_path, 44100, 176400, 17640), "H14C-20 write wav");

    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof cmd, "open \"%s\" type waveaudio alias h14c20", wav_path);
    MCIERROR e = mciSendStringA(cmd, NULL, 0, NULL);
    CHECK(e == 0, "H14C-20 open e=%u", (unsigned)e);
    if (e == 0) {
        CHECK(mciSendStringA("seek h14c20 to 4294967296", NULL, 0, NULL) == MCIERR_BAD_INTEGER,
              "H14C-20 seek 2^32 must be MCIERR_BAD_INTEGER");
        CHECK(mciSendStringA("seek h14c20 to 4294967297", NULL, 0, NULL) == MCIERR_BAD_INTEGER,
              "H14C-20 seek 2^32+1 must be MCIERR_BAD_INTEGER");
        CHECK(mciSendStringA("seek h14c20 to 99999999999999999999999", NULL, 0, NULL) == MCIERR_BAD_INTEGER,
              "H14C-20 seek ERANGE must be MCIERR_BAD_INTEGER");
        CHECK(mciSendStringA("seek h14c20 to 1:256", NULL, 0, NULL) == MCIERR_BAD_INTEGER,
              "H14C-20 seek 1:256 must be MCIERR_BAD_INTEGER");
        CHECK(mciSendStringA("seek h14c20 to 10", NULL, 0, NULL) == 0,
              "H14C-20 seek 10 valid");
        CHECK(mciSendStringA("close h14c20", NULL, 0, NULL) == 0, "H14C-20 close");
    }
    DeleteFileA(wav_path);

    /* Crafted WAV with nAvgBytesPerSec = 0xFFFFFFFF (would try ~1.2 GiB malloc uncapped) */
    make_temp_path(wav_path, sizeof wav_path, "h14c20_big.wav");
    CHECK(write_pcm_wav(wav_path, 44100, 0xFFFFFFFFu, 1764), "H14C-20 write crafted wav");
    snprintf(cmd, sizeof cmd, "open \"%s\" type waveaudio alias h14c20b", wav_path);
    e = mciSendStringA(cmd, NULL, 0, NULL);
    CHECK(e == 0, "H14C-20b open e=%u", (unsigned)e);
    if (e == 0) {
        e = mciSendStringA("play h14c20b wait", NULL, 0, NULL);
        CHECK(e == 0, "H14C-20b play crafted wav e=%u", (unsigned)e);
        CHECK(mciSendStringA("close h14c20b", NULL, 0, NULL) == 0, "H14C-20b close");
    }
    DeleteFileA(wav_path);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, h14c_veh);
    test_h14c1_wavein_reset_race();
    test_h14c2_mci_cmd_unlock();
    test_h14c8_nx_and_appcall();
    test_h14c14_midi_conn_and_addbuf();
    test_h14c16_probes_and_flags();
    test_h14c20_mci_parse_and_chunk();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        printf("TEST_H14C_WINMM_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H14C_WINMM_1440 OK\n");
    return 0;
}
