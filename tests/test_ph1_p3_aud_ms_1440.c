/*
 * Regression test for PerfHunt 1 P3 items:
 *   - PH1-AUD-16 (avrt.cpp): per-group lock & condvar (no cross-group thundering herd,
 *     concurrent multi-group ordering, Delete/Leave wakeup, TerminateThread unwind + GUID reuse)
 *   - PH1-AUD-17 (winmm_wave.cpp): ACM codec pre-sizing + guarded decode in pump(),
 *     MixerEvents off-lock PostMessageW without deadlock
 *   - PH1-SYN-13 (kernel32_p3_ext.cpp): mailslot targeted FUTEX_WAKE(1), non-consuming
 *     BUFFER_TOO_SMALL relay, SuspendThread/TerminateThread tt_blocked_futex safety,
 *     cached mailslot_shm_path()
 *   - PH1-GFX-13 (opengl.cpp): hidden compat SwapBuffers skips gl_exchange_front_back when
 *     no GL_FRONT/pixel-read touched the surface, and preserves PFD_SWAP_EXCHANGE when used
 */
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <mmsystem.h>
#include <GL/gl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* =========================================================================
 * 1. PH1-AUD-16: avrt.cpp per-group lock & condvar
 * ========================================================================= */
typedef BOOL (WINAPI *pfn_AvRtCreateThreadOrderingGroup)(PHANDLE, PLARGE_INTEGER, GUID *, PLARGE_INTEGER);
typedef BOOL (WINAPI *pfn_AvRtJoinThreadOrderingGroup)(PHANDLE, GUID *, BOOL);
typedef BOOL (WINAPI *pfn_AvRtWaitOnThreadOrderingGroup)(HANDLE);
typedef BOOL (WINAPI *pfn_AvRtLeaveThreadOrderingGroup)(HANDLE);
typedef BOOL (WINAPI *pfn_AvRtDeleteThreadOrderingGroup)(HANDLE);

static pfn_AvRtCreateThreadOrderingGroup pAvCreate;
static pfn_AvRtJoinThreadOrderingGroup pAvJoin;
static pfn_AvRtWaitOnThreadOrderingGroup pAvWait;
static pfn_AvRtLeaveThreadOrderingGroup pAvLeave;
static pfn_AvRtDeleteThreadOrderingGroup pAvDelete;

struct avrt_group_ctx {
    GUID id;
    int cycles;
    volatile LONG phase_err;
    volatile LONG cur_step; /* 0 -> pred sets 1 -> parent sets 2 -> succ sets 0 */
    HANDLE ready_pred;
    HANDLE ready_succ;
    HANDLE go_ev;
};

static DWORD WINAPI avrt_pred_thread(LPVOID arg)
{
    struct avrt_group_ctx *g = (struct avrt_group_ctx *)arg;
    HANDLE h = NULL;
    if (!pAvJoin(&h, &g->id, TRUE)) { InterlockedIncrement(&g->phase_err); SetEvent(g->ready_pred); return 1; }
    SetEvent(g->ready_pred);
    WaitForSingleObject(g->go_ev, 5000);
    for (int i = 0; i < g->cycles; i++) {
        if (!pAvWait(h)) { InterlockedIncrement(&g->phase_err); break; }
        InterlockedExchange(&g->cur_step, 1);
    }
    pAvLeave(h);
    return 0;
}

static DWORD WINAPI avrt_succ_thread(LPVOID arg)
{
    struct avrt_group_ctx *g = (struct avrt_group_ctx *)arg;
    HANDLE h = NULL;
    if (!pAvJoin(&h, &g->id, FALSE)) { InterlockedIncrement(&g->phase_err); SetEvent(g->ready_succ); return 1; }
    SetEvent(g->ready_succ);
    WaitForSingleObject(g->go_ev, 5000);
    for (int i = 0; i < g->cycles; i++) {
        if (!pAvWait(h)) { InterlockedIncrement(&g->phase_err); break; }
        if (InterlockedCompareExchange(&g->cur_step, 0, 2) != 2)
            InterlockedIncrement(&g->phase_err);
    }
    pAvLeave(h);
    return 0;
}

struct avrt_kill_ctx {
    GUID id;
    HANDLE joined_ev;
};

static DWORD WINAPI avrt_term_waiter(LPVOID arg)
{
    struct avrt_kill_ctx *k = (struct avrt_kill_ctx *)arg;
    HANDLE h = NULL;
    if (!pAvJoin(&h, &k->id, FALSE)) { SetEvent(k->joined_ev); return 1; }
    SetEvent(k->joined_ev);
    /* Block in Wait until parent terminates this thread */
    pAvWait(h);
    return 0;
}

static void test_avrt_per_group(void)
{
    HMODULE mod = LoadLibraryA("avrt.dll");
    CHECK(mod != NULL, "LoadLibraryA(avrt.dll) failed (%lu)", GetLastError());
    if (!mod) return;
    pAvCreate = (pfn_AvRtCreateThreadOrderingGroup)GetProcAddress(mod, "AvRtCreateThreadOrderingGroup");
    pAvJoin   = (pfn_AvRtJoinThreadOrderingGroup)GetProcAddress(mod, "AvRtJoinThreadOrderingGroup");
    pAvWait   = (pfn_AvRtWaitOnThreadOrderingGroup)GetProcAddress(mod, "AvRtWaitOnThreadOrderingGroup");
    pAvLeave  = (pfn_AvRtLeaveThreadOrderingGroup)GetProcAddress(mod, "AvRtLeaveThreadOrderingGroup");
    pAvDelete = (pfn_AvRtDeleteThreadOrderingGroup)GetProcAddress(mod, "AvRtDeleteThreadOrderingGroup");
    CHECK(pAvCreate && pAvJoin && pAvWait && pAvLeave && pAvDelete, "missing AvRt* exports");
    if (!pAvCreate || !pAvJoin || !pAvWait || !pAvLeave || !pAvDelete) return;

    /* Create 3 slow background groups (200 ms period) + 1 fast foreground group (1 ms period) */
    HANDLE slow_h[3] = { NULL, NULL, NULL };
    GUID slow_id[3];
    memset(slow_id, 0, sizeof slow_id);
    LARGE_INTEGER slow_period, slow_to;
    slow_period.QuadPart = 2000000LL; /* 200 ms */
    slow_to.QuadPart = 10000000LL;    /* 1 s */
    for (int i = 0; i < 3; i++) {
        CHECK(pAvCreate(&slow_h[i], &slow_period, &slow_id[i], &slow_to), "create slow group %d failed (%lu)", i, GetLastError());
    }

    struct avrt_group_ctx fg;
    memset(&fg, 0, sizeof fg);
    fg.cycles = 12;
    fg.ready_pred = CreateEventA(NULL, TRUE, FALSE, NULL);
    fg.ready_succ = CreateEventA(NULL, TRUE, FALSE, NULL);
    fg.go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    LARGE_INTEGER fg_period, fg_to;
    fg_period.QuadPart = 10000LL;  /* 1 ms */
    fg_to.QuadPart = 5000000LL;    /* 500 ms */
    HANDLE fg_h = NULL;
    CHECK(pAvCreate(&fg_h, &fg_period, &fg.id, &fg_to), "create fast group failed (%lu)", GetLastError());

    HANDLE t_pred = CreateThread(NULL, 0, avrt_pred_thread, &fg, 0, NULL);
    HANDLE t_succ = CreateThread(NULL, 0, avrt_succ_thread, &fg, 0, NULL);
    CHECK(WaitForSingleObject(fg.ready_pred, 5000) == WAIT_OBJECT_0, "pred join timeout");
    CHECK(WaitForSingleObject(fg.ready_succ, 5000) == WAIT_OBJECT_0, "succ join timeout");
    SetEvent(fg.go_ev);

    for (int i = 0; i < fg.cycles; i++) {
        CHECK(pAvWait(fg_h), "parent wait cycle %d failed (%lu)", i, GetLastError());
        if (InterlockedCompareExchange(&fg.cur_step, 2, 1) != 1)
            InterlockedIncrement(&fg.phase_err);
    }
    /* One extra Wait completes the parent's final turn so successor can run its final cycle before Delete */
    CHECK(pAvWait(fg_h), "parent final-release wait failed (%lu)", GetLastError());
    CHECK(WaitForSingleObject(t_pred, 5000) == WAIT_OBJECT_0, "pred exit timeout");
    CHECK(WaitForSingleObject(t_succ, 5000) == WAIT_OBJECT_0, "succ exit timeout");
    CHECK(pAvDelete(fg_h), "delete fast group failed (%lu)", GetLastError());
    CHECK(fg.phase_err == 0, "ordering phase errors: %ld", fg.phase_err);
    CloseHandle(t_pred); CloseHandle(t_succ);
    CloseHandle(fg.ready_pred); CloseHandle(fg.ready_succ); CloseHandle(fg.go_ev);

    for (int i = 0; i < 3; i++) {
        if (slow_h[i]) CHECK(pAvDelete(slow_h[i]), "delete slow group %d failed (%lu)", i, GetLastError());
    }

    /* TerminateThread while blocked in AvRtWaitOnThreadOrderingGroup + delete + GUID reuse */
    GUID reuse_id = { 0x14401601, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99 } };
    HANDLE kh = NULL;
    LARGE_INTEGER kp, kto;
    kp.QuadPart = 500000LL;   /* 50 ms */
    kto.QuadPart = 5000000LL; /* 500 ms */
    CHECK(pAvCreate(&kh, &kp, &reuse_id, &kto), "create kill-test group failed (%lu)", GetLastError());
    struct avrt_kill_ctx kc = { reuse_id, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE kt = CreateThread(NULL, 0, avrt_term_waiter, &kc, 0, NULL);
    CHECK(WaitForSingleObject(kc.joined_ev, 5000) == WAIT_OBJECT_0, "kill waiter join timeout");
    Sleep(20);
    CHECK(TerminateThread(kt, 0xDEAD), "TerminateThread on AvRtWait failed (%lu)", GetLastError());
    CHECK(WaitForSingleObject(kt, 5000) == WAIT_OBJECT_0, "terminated AvRtWait thread did not exit");
    CloseHandle(kt);
    CloseHandle(kc.joined_ev);
    CHECK(pAvDelete(kh), "delete after TerminateThread failed (%lu)", GetLastError());

    /* GUID must be immediately reusable after delete + retired reap */
    HANDLE kh2 = NULL;
    CHECK(pAvCreate(&kh2, &kp, &reuse_id, &kto), "GUID reuse after TerminateThread+Delete failed (%lu)", GetLastError());
    if (kh2) CHECK(pAvDelete(kh2), "delete reused group failed (%lu)", GetLastError());
}

/* =========================================================================
 * 2. PH1-AUD-17: winmm_wave.cpp ACM codec pre-sizing + MixerEvents off-lock
 * ========================================================================= */
static volatile LONG g_mixer_msgs = 0;
static LRESULT CALLBACK mixer_wnd_proc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == MM_MIXM_CONTROL_CHANGE) {
        InterlockedIncrement(&g_mixer_msgs);
        return 0;
    }
    return DefWindowProcA(hw, msg, wp, lp);
}

static void test_winmm_wave_and_mixer(void)
{
    /* Part A: G.711 u-law + A-law waveOutOpen (exercises pre-sized w->dec/w->raw & guarded pump()) */
    WORD codec_tags[2] = { 7 /* WAVE_FORMAT_MULAW */, 6 /* WAVE_FORMAT_ALAW */ };
    for (int t = 0; t < 2; t++) {
        WAVEFORMATEX wf;
        memset(&wf, 0, sizeof wf);
        wf.wFormatTag = codec_tags[t];
        wf.nChannels = 1;
        wf.nSamplesPerSec = 8000;
        wf.nAvgBytesPerSec = 8000;
        wf.nBlockAlign = 1;
        wf.wBitsPerSample = 8;
        wf.cbSize = 0;
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        HWAVEOUT hwo = NULL;
        MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wf, (DWORD_PTR)ev, 0, CALLBACK_EVENT);
        CHECK(mr == MMSYSERR_NOERROR && hwo != NULL, "waveOutOpen codec tag %u failed (%u)", codec_tags[t], mr);
        if (mr == MMSYSERR_NOERROR && hwo) {
            BYTE buf[2048];
            memset(buf, codec_tags[t] == 7 ? 0xFF : 0xD5, sizeof buf);
            WAVEHDR hdr;
            memset(&hdr, 0, sizeof hdr);
            hdr.lpData = (LPSTR)buf;
            hdr.dwBufferLength = sizeof buf;
            CHECK(waveOutPrepareHeader(hwo, &hdr, sizeof hdr) == MMSYSERR_NOERROR, "waveOutPrepareHeader failed");
            ResetEvent(ev);
            CHECK(waveOutWrite(hwo, &hdr, sizeof hdr) == MMSYSERR_NOERROR, "waveOutWrite codec failed");
            DWORD wr = WaitForSingleObject(ev, 5000);
            CHECK(wr == WAIT_OBJECT_0, "codec waveOutWrite WOM_DONE timeout (%lu)", wr);
            CHECK((hdr.dwFlags & WHDR_DONE) != 0, "codec hdr missing WHDR_DONE");
            CHECK(waveOutUnprepareHeader(hwo, &hdr, sizeof hdr) == MMSYSERR_NOERROR, "waveOutUnprepareHeader failed");
            CHECK(waveOutClose(hwo) == MMSYSERR_NOERROR, "waveOutClose failed");
        }
        CloseHandle(ev);
    }

    /* Part B: MixerEvents with CALLBACK_WINDOW — volume/mute changes post off-lock cleanly */
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = mixer_wnd_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "TitaniaPH1Mixer1440";
    RegisterClassA(&wc);
    HWND hw = CreateWindowExA(0, wc.lpszClassName, "mx", WS_POPUP, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExA mixer hwnd failed");
    if (hw && mixerGetNumDevs() > 0) {
        HMIXER hmx = NULL;
        MMRESULT mr = mixerOpen(&hmx, 0, (DWORD_PTR)hw, 0, CALLBACK_WINDOW | MIXER_OBJECTF_MIXER);
        CHECK(mr == MMSYSERR_NOERROR && hmx != NULL, "mixerOpen CALLBACK_WINDOW failed (%u)", mr);
        if (mr == MMSYSERR_NOERROR && hmx) {
            MIXERCONTROLDETAILS_UNSIGNED vol = { 32768 };
            MIXERCONTROLDETAILS d;
            memset(&d, 0, sizeof d);
            d.cbStruct = sizeof d;
            d.dwControlID = 0;
            d.cChannels = 1;
            d.cbDetails = sizeof vol;
            d.paDetails = &vol;
            mixerSetControlDetails((HMIXEROBJ)hmx, &d, MIXER_SETCONTROLDETAILSF_VALUE | MIXER_OBJECTF_HMIXER);
            vol.dwValue = 49152;
            mixerSetControlDetails((HMIXEROBJ)hmx, &d, MIXER_SETCONTROLDETAILSF_VALUE | MIXER_OBJECTF_HMIXER);
            MSG msg;
            for (int i = 0; i < 20; i++) {
                while (PeekMessageA(&msg, hw, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
                Sleep(5);
            }
            CHECK(mixerClose(hmx) == MMSYSERR_NOERROR, "mixerClose failed");
        }
    }
    if (hw) DestroyWindow(hw);
}

/* =========================================================================
 * 3. PH1-SYN-13: mailslot targeted FUTEX_WAKE(1), relay, suspend/term, cache
 * ========================================================================= */
struct ms_reader_arg {
    HANDLE srv;
    DWORD buf_sz;
    HANDLE started_ev;
    DWORD got_len;
    DWORD err;
    char data[64];
};

static DWORD WINAPI ms_reader_thread(LPVOID p)
{
    struct ms_reader_arg *a = (struct ms_reader_arg *)p;
    SetEvent(a->started_ev);
    DWORD n = 0;
    if (!ReadFile(a->srv, a->data, a->buf_sz, &n, NULL)) {
        a->err = GetLastError();
        a->got_len = 0;
        return 1;
    }
    a->err = 0;
    a->got_len = n;
    return 0;
}

static void test_mailslot_targeted_wake_and_cache(void)
{
    DWORD pid = GetCurrentProcessId();
    char name[128];

    /* A. Cached mailslot_shm_path(): rapid create/open/close across 64 distinct mailslots */
    for (int i = 0; i < 64; i++) {
        snprintf(name, sizeof name, "\\\\.\\mailslot\\ph1_cache_%lu_%d", (unsigned long)pid, i);
        HANDLE s = CreateMailslotA(name, 0, 0, NULL);
        CHECK(s != INVALID_HANDLE_VALUE, "CreateMailslotA cache iter %d failed (%lu)", i, GetLastError());
        if (s != INVALID_HANDLE_VALUE) {
            HANDLE c = CreateFileA(name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(c != INVALID_HANDLE_VALUE, "CreateFileA mailslot cache iter %d failed (%lu)", i, GetLastError());
            if (c != INVALID_HANDLE_VALUE) CloseHandle(c);
            CloseHandle(s);
        }
    }

    /* B. Multi-reader targeted FUTEX_WAKE(1): 4 blocked readers, 4 messages -> all 4 delivered */
    snprintf(name, sizeof name, "\\\\.\\mailslot\\ph1_multi_%lu", (unsigned long)pid);
    HANDLE srv = CreateMailslotA(name, 0, MAILSLOT_WAIT_FOREVER, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateMailslotA multi failed (%lu)", GetLastError());
    HANDLE cli = CreateFileA(name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA multi failed (%lu)", GetLastError());

    struct ms_reader_arg args[4];
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        memset(&args[i], 0, sizeof args[i]);
        args[i].srv = srv;
        args[i].buf_sz = 64;
        args[i].started_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        th[i] = CreateThread(NULL, 0, ms_reader_thread, &args[i], 0, NULL);
        WaitForSingleObject(args[i].started_ev, 5000);
    }
    Sleep(30); /* ensure all 4 readers are parked in FUTEX_WAIT_BITSET */
    for (int i = 0; i < 4; i++) {
        char msg[16];
        int len = snprintf(msg, sizeof msg, "MSG-%d", i);
        DWORD wr = 0;
        CHECK(WriteFile(cli, msg, (DWORD)len, &wr, NULL) && wr == (DWORD)len, "WriteFile multi %d failed", i);
    }
    DWORD w = WaitForMultipleObjects(4, th, TRUE, 5000);
    CHECK(w == WAIT_OBJECT_0, "4 targeted-wake mailslot readers timed out (%lu)", w);
    int seen_mask = 0;
    for (int i = 0; i < 4; i++) {
        CHECK(args[i].err == 0 && args[i].got_len == 5 && memcmp(args[i].data, "MSG-", 4) == 0,
              "reader %d bad msg err=%lu len=%lu", i, args[i].err, args[i].got_len);
        if (args[i].got_len == 5 && args[i].data[4] >= '0' && args[i].data[4] <= '3')
            seen_mask |= 1 << (args[i].data[4] - '0');
        CloseHandle(th[i]);
        CloseHandle(args[i].started_ev);
    }
    CHECK(seen_mask == 0xF, "expected all 4 distinct msgs, mask=%#x", seen_mask);

    /* C. Non-consuming BUFFER_TOO_SMALL relay: tiny reader + normal reader both blocked,
     * 16-byte message written -> tiny gets ERROR_INSUFFICIENT_BUFFER, normal STILL wakes & reads it */
    struct ms_reader_arg small_a, big_a;
    memset(&small_a, 0, sizeof small_a);
    memset(&big_a, 0, sizeof big_a);
    small_a.srv = srv; small_a.buf_sz = 2; small_a.started_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    big_a.srv = srv; big_a.buf_sz = 64; big_a.started_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ts = CreateThread(NULL, 0, ms_reader_thread, &small_a, 0, NULL);
    WaitForSingleObject(small_a.started_ev, 5000);
    Sleep(20);
    HANDLE tb = CreateThread(NULL, 0, ms_reader_thread, &big_a, 0, NULL);
    WaitForSingleObject(big_a.started_ev, 5000);
    Sleep(20);
    const char *payload16 = "0123456789ABCDEF";
    DWORD wr = 0;
    CHECK(WriteFile(cli, payload16, 16, &wr, NULL) && wr == 16, "WriteFile relay failed");
    CHECK(WaitForSingleObject(tb, 5000) == WAIT_OBJECT_0, "big reader stranded after BUFFER_TOO_SMALL!");
    CHECK(big_a.err == 0 && big_a.got_len == 16 && memcmp(big_a.data, payload16, 16) == 0,
          "big reader payload mismatch err=%lu len=%lu", big_a.err, big_a.got_len);
    /* tiny reader might have woken first (ERROR_INSUFFICIENT_BUFFER) or stayed parked if big woke first */
    if (WaitForSingleObject(ts, 100) == WAIT_TIMEOUT) {
        /* Wake tiny reader with a second message so it exits cleanly */
        WriteFile(cli, "X", 1, &wr, NULL);
        CHECK(WaitForSingleObject(ts, 5000) == WAIT_OBJECT_0, "small reader cleanup timeout");
    } else {
        CHECK(small_a.err == ERROR_INSUFFICIENT_BUFFER, "small reader expected 122, got %lu", small_a.err);
    }
    CloseHandle(ts); CloseHandle(tb);
    CloseHandle(small_a.started_ev); CloseHandle(big_a.started_ev);

    /* D. SuspendThread + TerminateThread tt_blocked_futex safety:
     * 2 readers blocked -> suspend reader 1 -> write 1 msg -> reader 2 MUST wake & receive! */
    struct ms_reader_arg sa, sb;
    memset(&sa, 0, sizeof sa); memset(&sb, 0, sizeof sb);
    sa.srv = srv; sa.buf_sz = 64; sa.started_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    sb.srv = srv; sb.buf_sz = 64; sb.started_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE tsa = CreateThread(NULL, 0, ms_reader_thread, &sa, 0, NULL);
    WaitForSingleObject(sa.started_ev, 5000);
    Sleep(20);
    HANDLE tsb = CreateThread(NULL, 0, ms_reader_thread, &sb, 0, NULL);
    WaitForSingleObject(sb.started_ev, 5000);
    Sleep(20);
    CHECK(SuspendThread(tsa) != (DWORD)-1, "SuspendThread on blocked mailslot reader failed (%lu)", GetLastError());
    CHECK(WriteFile(cli, "WAKE2", 5, &wr, NULL) && wr == 5, "WriteFile suspend-relay failed");
    CHECK(WaitForSingleObject(tsb, 5000) == WAIT_OBJECT_0, "reader 2 stranded while reader 1 suspended!");
    CHECK(sb.err == 0 && sb.got_len == 5 && memcmp(sb.data, "WAKE2", 5) == 0,
          "reader 2 got bad msg err=%lu len=%lu", sb.err, sb.got_len);
    CHECK(ResumeThread(tsa) != (DWORD)-1, "ResumeThread failed");
    /* TerminateThread on still-blocked reader 1, then ensure close doesn't hang */
    Sleep(10);
    CHECK(TerminateThread(tsa, 0xCAFE), "TerminateThread on blocked mailslot reader failed");
    CHECK(WaitForSingleObject(tsa, 5000) == WAIT_OBJECT_0, "terminated mailslot reader did not exit");
    CloseHandle(tsa); CloseHandle(tsb);
    CloseHandle(sa.started_ev); CloseHandle(sb.started_ev);

    CloseHandle(cli);
    CloseHandle(srv);
}

/* =========================================================================
 * 4. PH1-GFX-13: OpenGL hidden compat SwapBuffers exchange gating
 * ========================================================================= */
static HWND make_hidden_gl_win(const char *cls, HDC *out_dc, HGLRC *out_rc)
{
    HWND hw = CreateWindowExA(0, cls, "gl_ph1", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
    if (!hw) return NULL;
    HDC dc = GetDC(hw);
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof pfd);
    pfd.nSize = sizeof pfd;
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    int fmt = ChoosePixelFormat(dc, &pfd);
    if (fmt <= 0 || !SetPixelFormat(dc, fmt, &pfd)) { ReleaseDC(hw, dc); DestroyWindow(hw); return NULL; }
    HGLRC rc = wglCreateContext(dc);
    if (!rc || !wglMakeCurrent(dc, rc)) {
        if (rc) wglDeleteContext(rc);
        ReleaseDC(hw, dc); DestroyWindow(hw); return NULL;
    }
    *out_dc = dc;
    *out_rc = rc;
    return hw;
}

static void test_opengl_hidden_exchange_gate(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "TitaniaPH1GL1440";
    RegisterClassA(&wc);

    /* Case 1: Hidden double-buffered compat window that NEVER touches GL_FRONT / CopyPixels / ReadPixels
     * before SwapBuffers -> gl_exchange_front_back is skipped (back buffer stays Green, not swapped to Red). */
    HDC dc1 = NULL; HGLRC rc1 = NULL;
    HWND hw1 = make_hidden_gl_win(wc.lpszClassName, &dc1, &rc1);
    CHECK(hw1 != NULL, "hidden GL win 1 creation failed");
    if (hw1) {
        glClearColor(1.0f, 0.0f, 0.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        CHECK(SwapBuffers(dc1), "win1 SwapBuffers #1 failed");
        glClearColor(0.0f, 1.0f, 0.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        for (int i = 0; i < 20; i++) CHECK(SwapBuffers(dc1), "win1 SwapBuffers #%d failed", i + 2);
        unsigned char px[4] = { 0, 0, 0, 0 };
        glReadPixels(8, 8, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
        CHECK(glGetError() == GL_NO_ERROR, "win1 GL error after skipped hidden swaps");
        CHECK(px[0] < 16 && px[1] > 240 && px[2] < 16,
              "PH1-GFX-13: expected hidden unread back buffer to remain Green (skipping exchange), got (%u,%u,%u)",
              px[0], px[1], px[2]);
        wglMakeCurrent(NULL, NULL);
        wglDeleteContext(rc1);
        ReleaseDC(hw1, dc1);
        DestroyWindow(hw1);
    }

    /* Case 2: Hidden double-buffered compat window that selects GL_FRONT (glReadBuffer(GL_FRONT))
     * -> front_exch_needed is armed -> PFD_SWAP_EXCHANGE preserves Frame N-1 (Red) in GL_BACK! */
    HDC dc2 = NULL; HGLRC rc2 = NULL;
    HWND hw2 = make_hidden_gl_win(wc.lpszClassName, &dc2, &rc2);
    CHECK(hw2 != NULL, "hidden GL win 2 creation failed");
    if (hw2) {
        glReadBuffer(GL_FRONT);
        glReadBuffer(GL_BACK);
        glClearColor(1.0f, 0.0f, 0.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        CHECK(SwapBuffers(dc2), "win2 SwapBuffers #1 failed");
        glClearColor(0.0f, 1.0f, 0.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        CHECK(SwapBuffers(dc2), "win2 SwapBuffers #2 failed");
        unsigned char px[4] = { 0, 0, 0, 0 };
        glReadPixels(8, 8, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
        CHECK(glGetError() == GL_NO_ERROR, "win2 GL error after PFD_SWAP_EXCHANGE swaps");
        CHECK(px[0] > 240 && px[1] < 16 && px[2] < 16,
              "PH1-GFX-13: expected PFD_SWAP_EXCHANGE back buffer to hold Red (Frame 1), got (%u,%u,%u)",
              px[0], px[1], px[2]);
        wglMakeCurrent(NULL, NULL);
        wglDeleteContext(rc2);
        ReleaseDC(hw2, dc2);
        DestroyWindow(hw2);
    }

    /* Case 3: glCopyPixels also arms front_exch_needed cleanly */
    HDC dc3 = NULL; HGLRC rc3 = NULL;
    HWND hw3 = make_hidden_gl_win(wc.lpszClassName, &dc3, &rc3);
    CHECK(hw3 != NULL, "hidden GL win 3 creation failed");
    if (hw3) {
        glCopyPixels(0, 0, 1, 1, GL_COLOR);
        glClearColor(0.0f, 0.0f, 1.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        CHECK(SwapBuffers(dc3), "win3 SwapBuffers #1 failed");
        glClearColor(1.0f, 1.0f, 0.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        CHECK(SwapBuffers(dc3), "win3 SwapBuffers #2 failed");
        unsigned char px[4] = { 0, 0, 0, 0 };
        glReadPixels(8, 8, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
        CHECK(glGetError() == GL_NO_ERROR, "win3 GL error after glCopyPixels+SwapBuffers");
        CHECK(px[0] < 16 && px[1] < 16 && px[2] > 240,
              "PH1-GFX-13: expected Blue (Frame 1) after glCopyPixels armed exchange, got (%u,%u,%u)",
              px[0], px[1], px[2]);
        wglMakeCurrent(NULL, NULL);
        wglDeleteContext(rc3);
        ReleaseDC(hw3, dc3);
        DestroyWindow(hw3);
    }
}

int main(void)
{
    test_avrt_per_group();
    test_winmm_wave_and_mixer();
    test_mailslot_targeted_wake_and_cache();
    test_opengl_hidden_exchange_gate();
    if (g_fail) {
        fprintf(stderr, "TEST_PH1_P3_AUD_MS_1440 FAILED (%d checks)\n", g_fail);
        return 1;
    }
    printf("TEST_PH1_P3_AUD_MS_1440 OK\n");
    return 0;
}
