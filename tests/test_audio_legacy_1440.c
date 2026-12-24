/* Regression tests for B23-AUDIO-LEGACY-MCI-DMUSIC:
 *   xau1:  XAU1-1 — waveOut/PlaySound looping on empty or sub-frame buffers must not hang/spin
 *   mm1b:  MM-1b  — Win11 mmioSeek (deferred unbuffered custom proc), mmioFlush (MMIOM_WRITEFLUSH),
 *                   and mmioClose returning 262 while keeping the handle open after a failed flush
 *   sndt5: SNDT-5 — Win11 C0000005 parity for MCI null/bad blocks, mciSendString(NULL),
 *                   waveOutOpen bad handle/format, waveOutPrepareHeader bad header
 *   sdr2:  SDR-2  — mciSendString video window commands: open parent/style, put, where, window,
 *                   status window handle / nominal frame rate
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0, g_checks = 0;
#define CHECK(c, ...) do { g_checks++; if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

/* ------------------------------------------------------------------ SEH AV trap */
static jmp_buf g_jb;
static volatile LONG g_armed = 0;
static DWORD g_main_tid = 0;
static DWORD g_last_exc = 0;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() != g_main_tid || !g_armed) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    g_last_exc = ep->ExceptionRecord->ExceptionCode;
    g_armed = 0;
    longjmp(g_jb, 1);
}

#define EXPECT_AV(call, ...) do { \
    int av_ = 0; g_last_exc = 0; \
    if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } else { av_ = 1; } \
    g_armed = 0; \
    CHECK(av_ && g_last_exc == EXCEPTION_ACCESS_VIOLATION, __VA_ARGS__); \
} while (0)

/* ------------------------------------------------------------------ file builders */
static void put_u16(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void put_u32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static int write_all(const char *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = WriteFile(h, data, len, &w, NULL) && w == len;
    CloseHandle(h);
    return ok;
}

static int make_midi(const char *path)
{
    static const BYTE mid[] = {
        'M','T','h','d', 0,0,0,6, 0,0, 0,1, 0,96,
        'M','T','r','k', 0,0,0,19,
        0x00, 0xFF, 0x51, 0x03, 0x07, 0xA1, 0x20, /* 500000 us/quarter */
        0x00, 0x90, 0x3C, 0x40,
        0x60, 0x80, 0x3C, 0x00,
        0x00, 0xFF, 0x2F, 0x00
    };
    return write_all(path, mid, sizeof mid);
}

static int make_avi(const char *path)
{
    /* Minimal valid uncompressed 16x16 10fps RGB24 AVI (5 frames = 500 ms) */
    enum { W = 16, H = 16, FRAMES = 5, FSIZE = W * H * 3 };
    BYTE buf[8192];
    DWORD pos = 0;
    memset(buf, 0, sizeof buf);

    /* RIFF AVI header (size patched at end) */
    memcpy(buf + pos, "RIFF", 4); pos += 4;
    DWORD riff_sz_off = pos; pos += 4;
    memcpy(buf + pos, "AVI ", 4); pos += 4;

    /* LIST hdrl */
    memcpy(buf + pos, "LIST", 4); pos += 4;
    DWORD hdrl_sz_off = pos; pos += 4;
    DWORD hdrl_start = pos;
    memcpy(buf + pos, "hdrl", 4); pos += 4;

    /* avih (56 bytes) */
    memcpy(buf + pos, "avih", 4); pos += 4;
    put_u32(buf + pos, 56); pos += 4;
    put_u32(buf + pos + 0, 100000);         /* dwMicroSecPerFrame = 10 fps */
    put_u32(buf + pos + 4, FSIZE * 10);     /* dwMaxBytesPerSec */
    put_u32(buf + pos + 12, 0x10);          /* AVIF_HASINDEX */
    put_u32(buf + pos + 16, FRAMES);        /* dwTotalFrames */
    put_u32(buf + pos + 24, 1);             /* dwStreams */
    put_u32(buf + pos + 28, FSIZE);         /* dwSuggestedBufferSize */
    put_u32(buf + pos + 32, W);             /* dwWidth */
    put_u32(buf + pos + 36, H);             /* dwHeight */
    pos += 56;

    /* LIST strl */
    memcpy(buf + pos, "LIST", 4); pos += 4;
    DWORD strl_sz_off = pos; pos += 4;
    DWORD strl_start = pos;
    memcpy(buf + pos, "strl", 4); pos += 4;

    /* strh (56 bytes) */
    memcpy(buf + pos, "strh", 4); pos += 4;
    put_u32(buf + pos, 56); pos += 4;
    memcpy(buf + pos + 0, "vids", 4);
    memcpy(buf + pos + 4, "DIB ", 4);
    put_u32(buf + pos + 20, 1);             /* dwScale */
    put_u32(buf + pos + 24, 10);            /* dwRate = 10 fps */
    put_u32(buf + pos + 32, FRAMES);        /* dwLength */
    put_u32(buf + pos + 36, FSIZE);         /* dwSuggestedBufferSize */
    put_u16(buf + pos + 52, W);             /* rcFrame.right */
    put_u16(buf + pos + 54, H);             /* rcFrame.bottom */
    pos += 56;

    /* strf (40 bytes BITMAPINFOHEADER) */
    memcpy(buf + pos, "strf", 4); pos += 4;
    put_u32(buf + pos, 40); pos += 4;
    put_u32(buf + pos + 0, 40);             /* biSize */
    put_u32(buf + pos + 4, W);              /* biWidth */
    put_u32(buf + pos + 8, H);              /* biHeight */
    put_u16(buf + pos + 12, 1);             /* biPlanes */
    put_u16(buf + pos + 14, 24);            /* biBitCount */
    put_u32(buf + pos + 20, FSIZE);         /* biSizeImage */
    pos += 40;

    put_u32(buf + strl_sz_off, pos - strl_start);
    put_u32(buf + hdrl_sz_off, pos - hdrl_start);

    /* LIST movi */
    memcpy(buf + pos, "LIST", 4); pos += 4;
    DWORD movi_sz_off = pos; pos += 4;
    DWORD movi_start = pos;
    memcpy(buf + pos, "movi", 4); pos += 4;

    DWORD frame_offs[FRAMES];
    for (int i = 0; i < FRAMES; i++) {
        frame_offs[i] = pos - movi_start;
        memcpy(buf + pos, "00db", 4); pos += 4;
        put_u32(buf + pos, FSIZE); pos += 4;
        memset(buf + pos, (BYTE)(0x20 + i * 0x20), FSIZE);
        pos += FSIZE;
    }
    put_u32(buf + movi_sz_off, pos - movi_start);

    /* idx1 */
    memcpy(buf + pos, "idx1", 4); pos += 4;
    put_u32(buf + pos, FRAMES * 16); pos += 4;
    for (int i = 0; i < FRAMES; i++) {
        memcpy(buf + pos, "00db", 4); pos += 4;
        put_u32(buf + pos, 0x10); pos += 4; /* AVIIF_KEYFRAME */
        put_u32(buf + pos, frame_offs[i]); pos += 4;
        put_u32(buf + pos, FSIZE); pos += 4;
    }

    put_u32(buf + riff_sz_off, pos - 8);
    return write_all(path, buf, pos);
}

/* ================================================================== XAU1-1 */
static volatile LONG g_xau1_done = 0;
static DWORD WINAPI xau1_watchdog(void *arg)
{
    (void)arg;
    for (int i = 0; i < 30; i++) {
        if (InterlockedCompareExchange(&g_xau1_done, 0, 0)) return 0;
        Sleep(100);
    }
    if (!InterlockedCompareExchange(&g_xau1_done, 0, 0)) {
        printf("FAIL: XAU1-1 hung (>3s) in waveOut/PlaySound empty loop\n");
        fflush(stdout);
        ExitProcess(1);
    }
    return 0;
}

static void test_xau1(void)
{
    HANDLE wd = CreateThread(NULL, 0, xau1_watchdog, NULL, 0, NULL);
    WAVEFORMATEX pcm = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    HWAVEOUT hwo = NULL;
    MMRESULT r = waveOutOpen(&hwo, WAVE_MAPPER, &pcm, (DWORD_PTR)ev, 0, CALLBACK_EVENT);
    CHECK(r == MMSYSERR_NOERROR && hwo != NULL, "waveOutOpen: %u", r);
    if (r == MMSYSERR_NOERROR) {
        /* 1a: 0-byte buffer with BEGINLOOP|ENDLOOP and dwLoops=0xFFFFFFFF */
        char data[4] = { 0 };
        WAVEHDR h0;
        memset(&h0, 0, sizeof h0);
        h0.lpData = data; h0.dwBufferLength = 0;
        h0.dwFlags = WHDR_BEGINLOOP | WHDR_ENDLOOP; h0.dwLoops = 0xFFFFFFFFu;
        CHECK(waveOutPrepareHeader(hwo, &h0, sizeof h0) == 0, "prep 0-byte");
        DWORD t0 = GetTickCount();
        CHECK(waveOutWrite(hwo, &h0, sizeof h0) == 0, "write 0-byte loop");
        while (!(h0.dwFlags & WHDR_DONE) && GetTickCount() - t0 < 1500) WaitForSingleObject(ev, 50);
        CHECK((h0.dwFlags & WHDR_DONE) != 0, "0-byte loop did not finish in %lums", GetTickCount() - t0);
        CHECK(waveOutUnprepareHeader(hwo, &h0, sizeof h0) == 0, "unprep 0-byte");

        /* 1b: sub-frame buffer (2 bytes < nBlockAlign=4) with BEGINLOOP|ENDLOOP, dwLoops=0xFFFFFFFF */
        WAVEHDR h1;
        memset(&h1, 0, sizeof h1);
        h1.lpData = data; h1.dwBufferLength = 2;
        h1.dwFlags = WHDR_BEGINLOOP | WHDR_ENDLOOP; h1.dwLoops = 0xFFFFFFFFu;
        CHECK(waveOutPrepareHeader(hwo, &h1, sizeof h1) == 0, "prep 2-byte");
        t0 = GetTickCount();
        CHECK(waveOutWrite(hwo, &h1, sizeof h1) == 0, "write 2-byte loop");
        while (!(h1.dwFlags & WHDR_DONE) && GetTickCount() - t0 < 1500) WaitForSingleObject(ev, 50);
        CHECK((h1.dwFlags & WHDR_DONE) != 0, "sub-frame loop did not finish in %lums", GetTickCount() - t0);
        CHECK(waveOutUnprepareHeader(hwo, &h1, sizeof h1) == 0, "unprep 2-byte");

        /* 1c: multi-header empty/sub-frame loop */
        WAVEHDR m[3];
        memset(m, 0, sizeof m);
        m[0].lpData = data; m[0].dwBufferLength = 0; m[0].dwFlags = WHDR_BEGINLOOP; m[0].dwLoops = 0xFFFFFFFFu;
        m[1].lpData = data; m[1].dwBufferLength = 2; m[1].dwFlags = 0;
        m[2].lpData = data; m[2].dwBufferLength = 0; m[2].dwFlags = WHDR_ENDLOOP;
        for (int i = 0; i < 3; i++) CHECK(waveOutPrepareHeader(hwo, &m[i], sizeof m[i]) == 0, "prep multi %d", i);
        t0 = GetTickCount();
        for (int i = 0; i < 3; i++) CHECK(waveOutWrite(hwo, &m[i], sizeof m[i]) == 0, "write multi %d", i);
        while ((!(m[0].dwFlags & WHDR_DONE) || !(m[1].dwFlags & WHDR_DONE) || !(m[2].dwFlags & WHDR_DONE)) && GetTickCount() - t0 < 1500)
            WaitForSingleObject(ev, 50);
        CHECK((m[0].dwFlags & WHDR_DONE) && (m[1].dwFlags & WHDR_DONE) && (m[2].dwFlags & WHDR_DONE), "multi empty loop did not finish");
        for (int i = 0; i < 3; i++) CHECK(waveOutUnprepareHeader(hwo, &m[i], sizeof m[i]) == 0, "unprep multi %d", i);

        /* 1d: control — real multi-header loop where only ENDLOOP header is empty must still loop */
        BYTE tone[4410 * 4]; /* 100 ms of 44100 Hz stereo 16-bit */
        memset(tone, 0, sizeof tone);
        WAVEHDR c[2];
        memset(c, 0, sizeof c);
        c[0].lpData = (LPSTR)tone; c[0].dwBufferLength = sizeof tone; c[0].dwFlags = WHDR_BEGINLOOP; c[0].dwLoops = 2;
        c[1].lpData = data; c[1].dwBufferLength = 0; c[1].dwFlags = WHDR_ENDLOOP;
        CHECK(waveOutPrepareHeader(hwo, &c[0], sizeof c[0]) == 0 && waveOutPrepareHeader(hwo, &c[1], sizeof c[1]) == 0, "prep ctrl");
        t0 = GetTickCount();
        CHECK(waveOutWrite(hwo, &c[0], sizeof c[0]) == 0 && waveOutWrite(hwo, &c[1], sizeof c[1]) == 0, "write ctrl");
        while ((!(c[0].dwFlags & WHDR_DONE) || !(c[1].dwFlags & WHDR_DONE)) && GetTickCount() - t0 < 1500)
            WaitForSingleObject(ev, 50);
        DWORD elapsed = GetTickCount() - t0;
        CHECK((c[0].dwFlags & WHDR_DONE) && (c[1].dwFlags & WHDR_DONE) && elapsed >= 150, "control 2x100ms loop elapsed=%lums", elapsed);
        CHECK(waveOutUnprepareHeader(hwo, &c[0], sizeof c[0]) == 0 && waveOutUnprepareHeader(hwo, &c[1], sizeof c[1]) == 0, "unprep ctrl");

        CHECK(waveOutReset(hwo) == 0, "waveOutReset");
        CHECK(waveOutClose(hwo) == 0, "waveOutClose");
    }
    CloseHandle(ev);

    /* 1e: PlaySound with SND_LOOP on a valid empty (0-byte data) WAV */
    BYTE empty_wav[44];
    memcpy(empty_wav, "RIFF", 4); put_u32(empty_wav + 4, 36); memcpy(empty_wav + 8, "WAVE", 4);
    memcpy(empty_wav + 12, "fmt ", 4); put_u32(empty_wav + 16, 16);
    put_u16(empty_wav + 20, 1); put_u16(empty_wav + 22, 2);
    put_u32(empty_wav + 24, 44100); put_u32(empty_wav + 28, 44100 * 4);
    put_u16(empty_wav + 32, 4); put_u16(empty_wav + 34, 16);
    memcpy(empty_wav + 36, "data", 4); put_u32(empty_wav + 40, 0);
    DWORD t0 = GetTickCount();
    CHECK(PlaySoundA((LPCSTR)empty_wav, NULL, SND_MEMORY | SND_ASYNC | SND_LOOP), "PlaySound empty SND_LOOP");
    CHECK(PlaySoundA(NULL, NULL, 0), "PlaySound stop after empty SND_LOOP");
    CHECK(GetTickCount() - t0 < 1500, "PlaySound empty loop took %lums", GetTickCount() - t0);

    InterlockedExchange(&g_xau1_done, 1);
    WaitForSingleObject(wd, 1000);
    CloseHandle(wd);
}

/* ================================================================== MM-1b */
static LONG g_mm_read, g_mm_write, g_mm_seek, g_mm_flush, g_mm_close;
static LONG g_mm_last_seek_pos;
static volatile LONG g_mm_flush_ok;
static int g_mm_flush_mode; /* 0: normal, 1: re-entrant mmioFlush, 2: re-dirty mid-flush, 3: re-entrant mmioClose */
static LONG g_mm_flush_reentry_ret;
static LONG g_mm_open_offset;

static LRESULT CALLBACK mm1b_proc(LPSTR lpmmioinfo, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    MMIOINFO *mi = (MMIOINFO *)lpmmioinfo;
    switch (uMsg) {
    case MMIOM_OPEN: mi->lDiskOffset = g_mm_open_offset; return 0;
    case MMIOM_CLOSE: InterlockedIncrement(&g_mm_close); return 0;
    case MMIOM_READ: InterlockedIncrement(&g_mm_read); mi->lDiskOffset += (LONG)lParam2; return lParam2;
    case MMIOM_WRITE: InterlockedIncrement(&g_mm_write); mi->lDiskOffset += (LONG)lParam2; return lParam2;
    case MMIOM_WRITEFLUSH: {
        LONG d = InterlockedIncrement(&g_mm_flush);
        if (g_mm_flush_mode == 1 && d == 1) {
            g_mm_flush_reentry_ret = (LONG)mmioFlush(mi->hmmio, 0);
            return lParam2;
        }
        if (g_mm_flush_mode == 2 && d == 1) {
            MMIOINFO cur;
            if (mmioGetInfo(mi->hmmio, &cur, 0) == 0) {
                cur.dwFlags |= MMIO_DIRTY;
                mmioSetInfo(mi->hmmio, &cur, 0);
            }
            return lParam2;
        }
        if (g_mm_flush_mode == 3 && d == 1) {
            g_mm_flush_reentry_ret = (LONG)mmioClose(mi->hmmio, 0);
            return lParam2;
        }
        return g_mm_flush_ok ? lParam2 : 0; /* 0 != lParam2 -> MMIOERR_CANNOTWRITE (262) */
    }
    case MMIOM_SEEK:
        InterlockedIncrement(&g_mm_seek);
        g_mm_last_seek_pos = (LONG)lParam1;
        return lParam1;
    default: return 0;
    }
}

static void mm_reset_counts(void)
{
    g_mm_read = g_mm_write = g_mm_seek = g_mm_flush = g_mm_close = 0;
    g_mm_last_seek_pos = -1;
    g_mm_flush_mode = 0;
    g_mm_flush_reentry_ret = -99;
    g_mm_open_offset = 0;
}

typedef struct { HMMIO h; LONG ret; int op; } MmThreadArg;
static DWORD WINAPI mm_thread_fn(void *p)
{
    MmThreadArg *a = (MmThreadArg *)p;
    char buf[8];
    if (a->op == 0) a->ret = (LONG)mmioClose(a->h, 0);
    else a->ret = mmioRead(a->h, buf, 8);
    return 0;
}
static LONG run_on_thread(HMMIO h, int op)
{
    MmThreadArg a = { h, -99, op };
    HANDLE t = CreateThread(NULL, 0, mm_thread_fn, &a, 0, NULL);
    WaitForSingleObject(t, 2000);
    CloseHandle(t);
    return a.ret;
}

static void test_mm1b(void)
{
    MMIOINFO mi;
    char buf[16];

    /* 2a: Unbuffered custom MMIOPROC — mmioSeek(4, SEEK_SET) defers MMIOM_SEEK until next read/write */
    memset(&mi, 0, sizeof mi); mi.pIOProc = mm1b_proc;
    mm_reset_counts();
    HMMIO h = mmioOpenW(NULL, &mi, MMIO_READWRITE);
    CHECK(h != NULL, "mmioOpen unbuffered");
    if (h) {
        CHECK(mmioSeek(h, 4, SEEK_SET) == 4, "mmioSeek(4, SEEK_SET)");
        CHECK(g_mm_seek == 0 && g_mm_read == 0 && g_mm_close == 0, "unbuffered mmioSeek called proc: SEEK=%ld", g_mm_seek);
        CHECK(mmioSeek(h, 0, SEEK_CUR) == 4 && g_mm_seek == 0, "mmioSeek(0, SEEK_CUR) after deferred seek");
        MMIOINFO info;
        CHECK(mmioGetInfo(h, &info, 0) == 0 && g_mm_seek == 0, "mmioGetInfo after seek");
        CHECK(mmioClose(h, 0) == 0 && g_mm_close == 1 && g_mm_seek == 0, "mmioClose after seek: CLOSE=%ld SEEK=%ld", g_mm_close, g_mm_seek);
        CHECK(mmioClose(h, 0) == MMSYSERR_INVALHANDLE && g_mm_close == 1, "mmioClose twice after seek");
    }

    /* 2b: Unbuffered seek followed by mmioRead (same thread & other thread) triggers SEEK(4) + READ */
    for (int other = 0; other < 2; other++) {
        memset(&mi, 0, sizeof mi); mi.pIOProc = mm1b_proc;
        mm_reset_counts();
        h = mmioOpenW(NULL, &mi, MMIO_READWRITE);
        CHECK(h != NULL, "mmioOpen seek+read %d", other);
        if (!h) continue;
        CHECK(mmioSeek(h, 4, SEEK_SET) == 4 && g_mm_seek == 0, "seek(4) deferred %d", other);
        LONG got = other ? run_on_thread(h, 1) : mmioRead(h, buf, 8);
        CHECK(got == 8 && g_mm_seek == 1 && g_mm_last_seek_pos == 4 && g_mm_read == 1,
              "read after seek (other=%d): got=%ld SEEK=%ld pos=%ld READ=%ld", other, got, g_mm_seek, g_mm_last_seek_pos, g_mm_read);
        CHECK(mmioClose(h, 0) == 0 && g_mm_close == 1, "close after seek+read");
    }

    /* 2c: Buffered mmioFlush sends MMIOM_WRITEFLUSH; failed flush returns 262 and keeps file open across mmioClose */
    memset(&mi, 0, sizeof mi); mi.pIOProc = mm1b_proc;
    mm_reset_counts();
    g_mm_flush_ok = 0;
    h = mmioOpenW(NULL, &mi, MMIO_READWRITE | MMIO_ALLOCBUF);
    CHECK(h != NULL, "mmioOpen buffered");
    if (h) {
        MMIOINFO info;
        CHECK(mmioGetInfo(h, &info, 0) == 0 && info.pchBuffer != NULL, "mmioGetInfo buffered");
        memcpy(info.pchNext, "abcd", 4);
        info.pchNext += 4;
        info.dwFlags |= MMIO_DIRTY;
        CHECK(mmioSetInfo(h, &info, 0) == 0, "mmioSetInfo dirty");

        CHECK(mmioFlush(h, 0) == MMIOERR_CANNOTWRITE, "mmioFlush must fail with 262");
        CHECK(g_mm_flush == 1 && g_mm_write == 0 && g_mm_close == 0,
              "mmioFlush msgs: FLUSH=%ld WRITE=%ld CLOSE=%ld", g_mm_flush, g_mm_write, g_mm_close);

        CHECK(mmioGetInfo(h, &info, 0) == 0 && g_mm_flush == 1, "mmioGetInfo after failed flush");
        CHECK(mmioRead(h, buf, 8) == -1 && g_mm_flush == 2 && g_mm_read == 0,
              "mmioRead after failed flush: FLUSH=%ld READ=%ld", g_mm_flush, g_mm_read);
        CHECK(run_on_thread(h, 1) == -1 && g_mm_flush == 3 && g_mm_read == 0,
              "mmioRead other thread after failed flush: FLUSH=%ld READ=%ld", g_mm_flush, g_mm_read);

        /* mmioClose must return 262, send MMIOM_WRITEFLUSH (NOT MMIOM_CLOSE), and KEEP file open! */
        CHECK(mmioClose(h, 0) == MMIOERR_CANNOTWRITE && g_mm_flush == 4 && g_mm_close == 0,
              "mmioClose #1 after failed flush: FLUSH=%ld CLOSE=%ld", g_mm_flush, g_mm_close);
        CHECK(mmioClose(h, 0) == MMIOERR_CANNOTWRITE && g_mm_flush == 5 && g_mm_close == 0,
              "mmioClose #2 after failed flush: FLUSH=%ld CLOSE=%ld", g_mm_flush, g_mm_close);
        CHECK(run_on_thread(h, 0) == MMIOERR_CANNOTWRITE && g_mm_flush == 6 && g_mm_close == 0,
              "mmioClose other thread after failed flush: FLUSH=%ld CLOSE=%ld", g_mm_flush, g_mm_close);

        /* Once flush succeeds, mmioClose closes the file cleanly and second close is INVALHANDLE (5) */
        g_mm_flush_ok = 1;
        CHECK(mmioClose(h, 0) == 0 && g_mm_flush == 7 && g_mm_close == 1,
              "mmioClose once flush succeeds: FLUSH=%ld CLOSE=%ld", g_mm_flush, g_mm_close);
        CHECK(mmioClose(h, 0) == MMSYSERR_INVALHANDLE && g_mm_close == 1, "mmioClose after real close");
    }

    /* 2d (review #1a): re-entrant mmioFlush inside MMIOM_WRITEFLUSH must not recurse */
    memset(&mi, 0, sizeof mi); mi.pIOProc = mm1b_proc;
    mm_reset_counts(); g_mm_flush_ok = 1; g_mm_flush_mode = 1;
    h = mmioOpenW(NULL, &mi, MMIO_READWRITE | MMIO_ALLOCBUF);
    CHECK(h != NULL, "mmioOpen reentrant flush");
    if (h) {
        MMIOINFO info;
        CHECK(mmioGetInfo(h, &info, 0) == 0, "getinfo 2d");
        memcpy(info.pchNext, "abcd", 4); info.pchNext += 4; info.dwFlags |= MMIO_DIRTY;
        CHECK(mmioSetInfo(h, &info, 0) == 0, "setinfo 2d");
        CHECK(mmioFlush(h, 0) == 0 && g_mm_flush == 1 && g_mm_flush_reentry_ret == 0,
              "reentrant mmioFlush: FLUSH=%ld inner=%ld", g_mm_flush, g_mm_flush_reentry_ret);
        CHECK(mmioClose(h, 0) == 0, "close 2d");
    }

    /* 2e (review #1b): MMIO_DIRTY set by another call during MMIOM_WRITEFLUSH must survive */
    memset(&mi, 0, sizeof mi); mi.pIOProc = mm1b_proc;
    mm_reset_counts(); g_mm_flush_ok = 1; g_mm_flush_mode = 2;
    h = mmioOpenW(NULL, &mi, MMIO_READWRITE | MMIO_ALLOCBUF);
    CHECK(h != NULL, "mmioOpen redirty");
    if (h) {
        MMIOINFO info;
        CHECK(mmioGetInfo(h, &info, 0) == 0, "getinfo 2e");
        memcpy(info.pchNext, "abcd", 4); info.pchNext += 4; info.dwFlags |= MMIO_DIRTY;
        CHECK(mmioSetInfo(h, &info, 0) == 0, "setinfo 2e");
        CHECK(mmioFlush(h, 0) == 0 && g_mm_flush == 1, "mmioFlush redirty");
        CHECK(mmioGetInfo(h, &info, 0) == 0 && (info.dwFlags & MMIO_DIRTY) != 0,
              "MMIO_DIRTY set during flush was lost: flags=0x%lx", (unsigned long)info.dwFlags);
        CHECK(mmioClose(h, 0) == 0 && g_mm_flush == 2, "close flushes re-dirtied buffer: FLUSH=%ld", g_mm_flush);
    }

    /* 2f (review #2): re-entrant mmioClose inside MMIOM_WRITEFLUSH makes outer mmioClose return INVALHANDLE (5) */
    memset(&mi, 0, sizeof mi); mi.pIOProc = mm1b_proc;
    mm_reset_counts(); g_mm_flush_ok = 1; g_mm_flush_mode = 3;
    h = mmioOpenW(NULL, &mi, MMIO_READWRITE | MMIO_ALLOCBUF);
    CHECK(h != NULL, "mmioOpen reentrant close");
    if (h) {
        MMIOINFO info;
        CHECK(mmioGetInfo(h, &info, 0) == 0, "getinfo 2f");
        memcpy(info.pchNext, "abcd", 4); info.pchNext += 4; info.dwFlags |= MMIO_DIRTY;
        CHECK(mmioSetInfo(h, &info, 0) == 0, "setinfo 2f");
        UINT rc = mmioClose(h, 0);
        CHECK(rc == MMSYSERR_INVALHANDLE && g_mm_flush_reentry_ret == 0 && g_mm_close == 1,
              "outer mmioClose after inner close: rc=%u inner=%ld CLOSE=%ld", rc, g_mm_flush_reentry_ret, g_mm_close);
    }

    /* 2g (review #3): unbuffered MMIOM_OPEN setting non-zero lDiskOffset (archive subfile) must not spuriously seek to 0 */
    memset(&mi, 0, sizeof mi); mi.pIOProc = mm1b_proc;
    mm_reset_counts(); g_mm_open_offset = 128;
    h = mmioOpenW(NULL, &mi, MMIO_READWRITE);
    CHECK(h != NULL, "mmioOpen non-zero lDiskOffset");
    if (h) {
        CHECK(mmioSeek(h, 0, SEEK_CUR) == 128 && g_mm_seek == 0,
              "cur pos after MMIOM_OPEN(lDiskOffset=128): pos=%ld SEEK=%ld", mmioSeek(h, 0, SEEK_CUR), g_mm_seek);
        CHECK(mmioRead(h, buf, 8) == 8 && g_mm_seek == 0 && g_mm_read == 1,
              "first read on archive subfile must not seek to 0: SEEK=%ld READ=%ld", g_mm_seek, g_mm_read);
        CHECK(mmioSeek(h, 0, SEEK_CUR) == 136 && g_mm_seek == 0, "pos after read 8 from 128");
        CHECK(mmioClose(h, 0) == 0, "close 2g");
    }
}

/* ================================================================== SNDT-5 */
static void test_sndt5(const char *mid_path, const char *avi_path)
{
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char info_buf[128];
    DWORD oldp = 0;
    CHECK(noacc && ro, "VirtualAlloc");
    if (!noacc || !ro) return;

    /* Prepare read-only page containing valid MCI parameter blocks (at different offsets) */
    MCI_STATUS_PARMS *ro_st = (MCI_STATUS_PARMS *)(ro + 0);
    ro_st->dwItem = MCI_STATUS_LENGTH;
    MCI_GETDEVCAPS_PARMS *ro_gc = (MCI_GETDEVCAPS_PARMS *)(ro + 64);
    ro_gc->dwItem = MCI_GETDEVCAPS_DEVICE_TYPE;
    MCI_INFO_PARMSA *ro_inf = (MCI_INFO_PARMSA *)(ro + 128);
    ro_inf->lpstrReturn = info_buf;
    ro_inf->dwRetSize = sizeof info_buf;
    MCI_SEEK_PARMS *ro_sk = (MCI_SEEK_PARMS *)(ro + 192);
    ro_sk->dwTo = 0;
    MCI_SET_PARMS *ro_set = (MCI_SET_PARMS *)(ro + 256);
    ro_set->dwTimeFormat = MCI_FORMAT_MILLISECONDS;
    MCI_PLAY_PARMS *ro_pl = (MCI_PLAY_PARMS *)(ro + 320);
    ro_pl->dwFrom = 0;
    MCI_OPEN_PARMSA *ro_op = (MCI_OPEN_PARMSA *)(ro + 384);
    ro_op->lpstrDeviceType = "cdaudio";
    ro_op->lpstrAlias = "cd_ro_test";
    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);

    char cmd[512], ret[128];

    /* 3a: sequencer (run7 sweep123 q1440.mci.sequencer.*) */
    snprintf(cmd, sizeof cmd, "open \"%s\" type sequencer alias sq_sndt5", mid_path);
    CHECK(mciSendStringA(cmd, ret, sizeof ret, NULL) == 0, "open sequencer");
    MCIDEVICEID sq = mciGetDeviceIDA("sq_sndt5");
    CHECK(sq != 0, "sq id");
    if (sq) {
        EXPECT_AV(mciSendCommandA(sq, MCI_STATUS, MCI_STATUS_ITEM, 0), "sq MCI_STATUS null");
        EXPECT_AV(mciSendCommandA(sq, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)noacc), "sq MCI_STATUS noaccess");
        EXPECT_AV(mciSendCommandA(sq, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)ro_st), "sq MCI_STATUS readonly");

        EXPECT_AV(mciSendCommandA(sq, MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM, 0), "sq MCI_GETDEVCAPS null");
        EXPECT_AV(mciSendCommandA(sq, MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM, (DWORD_PTR)noacc), "sq MCI_GETDEVCAPS noaccess");
        EXPECT_AV(mciSendCommandA(sq, MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM, (DWORD_PTR)ro_gc), "sq MCI_GETDEVCAPS readonly");

        EXPECT_AV(mciSendCommandA(sq, MCI_INFO, MCI_INFO_PRODUCT, 0), "sq MCI_INFO null");
        EXPECT_AV(mciSendCommandA(sq, MCI_INFO, MCI_INFO_PRODUCT, (DWORD_PTR)noacc), "sq MCI_INFO noaccess");
        EXPECT_AV(mciSendCommandA(sq, MCI_INFO, MCI_INFO_PRODUCT, (DWORD_PTR)ro_inf), "sq MCI_INFO readonly");

        EXPECT_AV(mciSendCommandA(sq, MCI_SEEK, MCI_TO, 0), "sq MCI_SEEK to null");
        EXPECT_AV(mciSendCommandA(sq, MCI_SEEK, MCI_TO, (DWORD_PTR)noacc), "sq MCI_SEEK to noaccess");
        CHECK(mciSendCommandA(sq, MCI_SEEK, MCI_TO, (DWORD_PTR)ro_sk) == 0, "sq MCI_SEEK to readonly");

        EXPECT_AV(mciSendCommandA(sq, MCI_SET, MCI_SET_TIME_FORMAT, 0), "sq MCI_SET time_format null");
        EXPECT_AV(mciSendCommandA(sq, MCI_SET, MCI_SET_TIME_FORMAT, (DWORD_PTR)noacc), "sq MCI_SET time_format noaccess");
        CHECK(mciSendCommandA(sq, MCI_SET, MCI_SET_TIME_FORMAT, (DWORD_PTR)ro_set) == 0, "sq MCI_SET time_format readonly");

        CHECK(mciSendCommandA(sq, MCI_STOP, 0, 0) == 0, "sq MCI_STOP null");
        CHECK(mciSendCommandA(sq, MCI_STOP, 0, (DWORD_PTR)noacc) == 0, "sq MCI_STOP noaccess");
        CHECK(mciSendStringA("status sq_sndt5 mode", ret, sizeof ret, NULL) == 0 && !strcmp(ret, "stopped"), "sq still responsive: %s", ret);
        CHECK(mciSendCommandA(sq, MCI_CLOSE, 0, 0) == 0, "sq close");
    }

    /* 3b: avivideo (run7 sweep123 q1440.mci.avivideo.*) */
    snprintf(cmd, sizeof cmd, "open \"%s\" type avivideo alias av_sndt5", avi_path);
    CHECK(mciSendStringA(cmd, ret, sizeof ret, NULL) == 0, "open avivideo");
    MCIDEVICEID av = mciGetDeviceIDA("av_sndt5");
    CHECK(av != 0, "av id");
    if (av) {
        EXPECT_AV(mciSendCommandA(av, MCI_STATUS, MCI_STATUS_ITEM, 0), "av MCI_STATUS null");
        EXPECT_AV(mciSendCommandA(av, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)noacc), "av MCI_STATUS noaccess");
        EXPECT_AV(mciSendCommandA(av, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)ro_st), "av MCI_STATUS readonly");

        EXPECT_AV(mciSendCommandA(av, MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM, 0), "av MCI_GETDEVCAPS null");
        EXPECT_AV(mciSendCommandA(av, MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM, (DWORD_PTR)noacc), "av MCI_GETDEVCAPS noaccess");
        EXPECT_AV(mciSendCommandA(av, MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM, (DWORD_PTR)ro_gc), "av MCI_GETDEVCAPS readonly");

        EXPECT_AV(mciSendCommandA(av, MCI_INFO, MCI_INFO_PRODUCT, 0), "av MCI_INFO null");
        EXPECT_AV(mciSendCommandA(av, MCI_INFO, MCI_INFO_PRODUCT, (DWORD_PTR)noacc), "av MCI_INFO noaccess");
        CHECK(mciSendCommandA(av, MCI_INFO, MCI_INFO_PRODUCT, (DWORD_PTR)ro_inf) == 0, "av MCI_INFO readonly must succeed");

        EXPECT_AV(mciSendCommandA(av, MCI_SEEK, MCI_TO, 0), "av MCI_SEEK to null");
        EXPECT_AV(mciSendCommandA(av, MCI_SEEK, MCI_TO, (DWORD_PTR)noacc), "av MCI_SEEK to noaccess");
        CHECK(mciSendCommandA(av, MCI_SEEK, MCI_TO, (DWORD_PTR)ro_sk) == 0, "av MCI_SEEK to readonly");

        EXPECT_AV(mciSendCommandA(av, MCI_SET, MCI_SET_TIME_FORMAT, 0), "av MCI_SET time_format null");
        EXPECT_AV(mciSendCommandA(av, MCI_SET, MCI_SET_TIME_FORMAT, (DWORD_PTR)noacc), "av MCI_SET time_format noaccess");
        CHECK(mciSendCommandA(av, MCI_SET, MCI_SET_TIME_FORMAT, (DWORD_PTR)ro_set) == 0, "av MCI_SET time_format readonly");

        EXPECT_AV(mciSendCommandA(av, MCI_PLAY, MCI_FROM, 0), "av MCI_PLAY from null");
        EXPECT_AV(mciSendCommandA(av, MCI_PLAY, MCI_FROM, (DWORD_PTR)noacc), "av MCI_PLAY from noaccess");
        CHECK(mciSendStringA("status av_sndt5 mode", ret, sizeof ret, NULL) == 0 && !strcmp(ret, "stopped"), "av still stopped: %s", ret);

        CHECK(mciSendCommandA(av, MCI_STOP, 0, 0) == 0, "av MCI_STOP null");
        CHECK(mciSendCommandA(av, MCI_STOP, 0, (DWORD_PTR)noacc) == 0, "av MCI_STOP noaccess");
        CHECK(mciSendCommandA(av, MCI_CLOSE, 0, 0) == 0, "av close");
    }

    /* 3c: MCI_OPEN cdaudio readonly -> C0000005, null -> 297, good -> 266 (run6 sweep121) */
    CHECK(mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE, 0) == MCIERR_NULL_PARAMETER_BLOCK, "MCI_OPEN null -> 297");
    EXPECT_AV(mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE | MCI_OPEN_ALIAS, (DWORD_PTR)ro_op), "MCI_OPEN cdaudio readonly");
    MCI_OPEN_PARMSA good_cd = { 0 };
    good_cd.lpstrDeviceType = "cdaudio";
    CHECK(mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE, (DWORD_PTR)&good_cd) == MCIERR_CANNOT_LOAD_DRIVER, "MCI_OPEN cdaudio good -> 266");

    /* 3d: mciSendString(NULL) -> C0000005 (run6 sweep121) */
    EXPECT_AV(mciSendStringA(NULL, ret, sizeof ret, NULL), "mciSendStringA(NULL)");
    WCHAR wret[64];
    EXPECT_AV(mciSendStringW(NULL, wret, 64, NULL), "mciSendStringW(NULL)");

    /* 3e: waveOutOpen & waveOutPrepareHeader (run6 sweep121) */
    WAVEFORMATEX pcm = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
    HWAVEOUT hwo = NULL;
    CHECK(waveOutOpen(NULL, WAVE_MAPPER, &pcm, 0, 0, CALLBACK_NULL) == MMSYSERR_INVALPARAM, "waveOutOpen null handle -> 11");
    EXPECT_AV(waveOutOpen((LPHWAVEOUT)noacc, WAVE_MAPPER, &pcm, 0, 0, CALLBACK_NULL), "waveOutOpen noaccess handle");
    CHECK(waveOutOpen(&hwo, WAVE_MAPPER, NULL, 0, 0, WAVE_FORMAT_QUERY) == MMSYSERR_INVALPARAM, "waveOutOpen null format -> 11");
    EXPECT_AV(waveOutOpen(&hwo, WAVE_MAPPER, (LPCWAVEFORMATEX)noacc, 0, 0, WAVE_FORMAT_QUERY), "waveOutOpen noaccess format");

    WAVEHDR good_hdr;
    memset(&good_hdr, 0, sizeof good_hdr);
    CHECK(waveOutPrepareHeader(NULL, &good_hdr, sizeof good_hdr) == MMSYSERR_INVALHANDLE, "waveOutPrepareHeader(NULL, good) -> 5");
    CHECK(waveOutPrepareHeader(NULL, NULL, sizeof good_hdr) == MMSYSERR_INVALPARAM, "waveOutPrepareHeader(NULL, NULL) -> 11");
    EXPECT_AV(waveOutPrepareHeader(NULL, (LPWAVEHDR)noacc, sizeof good_hdr), "waveOutPrepareHeader(NULL, noaccess)");

    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ================================================================== SDR-2 */
static void test_sdr2(const char *avi_path)
{
    HWND host1 = CreateWindowExA(0, "STATIC", "host1", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 320, 240, NULL, NULL, NULL, NULL);
    HWND host2 = CreateWindowExA(0, "STATIC", "host2", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 320, 240, NULL, NULL, NULL, NULL);
    CHECK(host1 && host2, "CreateWindowExA hosts");
    if (!host1 || !host2) return;

    char cmd[512], ret[128];
    snprintf(cmd, sizeof cmd, "open \"%s\" type avivideo alias mv parent %llu style child",
             avi_path, (unsigned long long)(uintptr_t)host1);
    MCIERROR e = mciSendStringA(cmd, ret, sizeof ret, NULL);
    CHECK(e == 0, "open parent style child: %lu", (unsigned long)e);
    if (e == 0) {
        /* status window handle + parent/style verification */
        e = mciSendStringA("status mv window handle", ret, sizeof ret, NULL);
        CHECK(e == 0, "status window handle: %lu", (unsigned long)e);
        HWND vh = (HWND)(uintptr_t)strtoull(ret, NULL, 10);
        CHECK(vh != NULL && IsWindow(vh), "vh=%p valid", (void *)vh);
        CHECK(GetParent(vh) == host1, "GetParent(vh)=%p want %p", (void *)GetParent(vh), (void *)host1);
        CHECK((GetWindowLongA(vh, GWL_STYLE) & WS_CHILD) != 0, "WS_CHILD style=0x%lx", (unsigned long)GetWindowLongA(vh, GWL_STYLE));

        /* status nominal frame rate (10 fps -> 10000) */
        e = mciSendStringA("status mv nominal frame rate", ret, sizeof ret, NULL);
        CHECK(e == 0 && !strcmp(ret, "10000"), "status nominal frame rate: err=%lu '%s'", (unsigned long)e, ret);
        e = mciSendStringA("status mv frame rate", ret, sizeof ret, NULL);
        CHECK(e == 0 && !strcmp(ret, "10000"), "status frame rate: err=%lu '%s'", (unsigned long)e, ret);

        /* where source / destination */
        e = mciSendStringA("where mv source", ret, sizeof ret, NULL);
        CHECK(e == 0 && !strcmp(ret, "0 0 16 16"), "where source: err=%lu '%s'", (unsigned long)e, ret);
        e = mciSendStringA("where mv destination", ret, sizeof ret, NULL);
        CHECK(e == 0 && !strcmp(ret, "0 0 16 16"), "where destination: err=%lu '%s'", (unsigned long)e, ret);

        /* put destination & source */
        e = mciSendStringA("put mv destination at 5 6 80 60", ret, sizeof ret, NULL);
        CHECK(e == 0, "put destination: %lu", (unsigned long)e);
        e = mciSendStringA("where mv destination", ret, sizeof ret, NULL);
        CHECK(e == 0 && !strcmp(ret, "5 6 80 60"), "where destination after put: err=%lu '%s'", (unsigned long)e, ret);

        e = mciSendStringA("put mv source at 1 2 10 12", ret, sizeof ret, NULL);
        CHECK(e == 0, "put source: %lu", (unsigned long)e);
        e = mciSendStringA("where mv source", ret, sizeof ret, NULL);
        CHECK(e == 0 && !strcmp(ret, "1 2 10 12"), "where source after put: err=%lu '%s'", (unsigned long)e, ret);

        /* put window + where window */
        e = mciSendStringA("put mv window at 10 20 100 80", ret, sizeof ret, NULL);
        CHECK(e == 0, "put window: %lu", (unsigned long)e);
        RECT rc = { 0 };
        GetWindowRect(vh, &rc);
        CHECK(rc.right - rc.left == 100 && rc.bottom - rc.top == 80, "window size %ldx%ld", rc.right - rc.left, rc.bottom - rc.top);
        e = mciSendStringA("where mv window", ret, sizeof ret, NULL);
        int wx = -1, wy = -1, ww = -1, wh = -1;
        CHECK(e == 0 && sscanf(ret, "%d %d %d %d", &wx, &wy, &ww, &wh) == 4 && ww == 100 && wh == 80,
              "where window: err=%lu '%s'", (unsigned long)e, ret);

        /* window text & state */
        e = mciSendStringA("window mv text \"Cutscene Title\"", ret, sizeof ret, NULL);
        CHECK(e == 0, "window text: %lu", (unsigned long)e);
        char wtxt[64] = "";
        GetWindowTextA(vh, wtxt, sizeof wtxt);
        CHECK(!strcmp(wtxt, "Cutscene Title"), "GetWindowTextA='%s'", wtxt);

        e = mciSendStringA("window mv state show", ret, sizeof ret, NULL);
        CHECK(e == 0 && IsWindowVisible(vh), "window state show: err=%lu vis=%d", (unsigned long)e, (int)IsWindowVisible(vh));
        e = mciSendStringA("window mv state hide", ret, sizeof ret, NULL);
        CHECK(e == 0 && !IsWindowVisible(vh), "window state hide: err=%lu vis=%d", (unsigned long)e, (int)IsWindowVisible(vh));

        /* window handle H (including zero-padded decimal — review #4) & window handle default */
        snprintf(cmd, sizeof cmd, "window mv handle 000%llu", (unsigned long long)(uintptr_t)host2);
        e = mciSendStringA(cmd, ret, sizeof ret, NULL);
        CHECK(e == 0, "window handle zero-padded host2: %lu", (unsigned long)e);
        e = mciSendStringA("status mv window handle", ret, sizeof ret, NULL);
        HWND vh2 = (HWND)(uintptr_t)strtoull(ret, NULL, 10);
        CHECK(e == 0 && vh2 == host2, "status window handle after zero-padded reparent: err=%lu got=%p want=%p", (unsigned long)e, (void *)vh2, (void *)host2);

        /* review #4: reject leading-space/negative handle and overflowing signed coordinates */
        CHECK(mciSendStringA("window mv handle \" -1\"", ret, sizeof ret, NULL) == MCIERR_BAD_INTEGER,
              "window handle \" -1\" must be MCIERR_BAD_INTEGER");
        CHECK(mciSendStringA("put mv destination at 99999999999999 0 10 10", ret, sizeof ret, NULL) == MCIERR_BAD_INTEGER,
              "put destination overflow must be MCIERR_BAD_INTEGER");
        CHECK(mciSendStringA("put mv destination at \" 10\" 0 10 10", ret, sizeof ret, NULL) == MCIERR_BAD_INTEGER,
              "put destination leading space must be MCIERR_BAD_INTEGER");

        e = mciSendStringA("window mv handle default", ret, sizeof ret, NULL);
        CHECK(e == 0, "window handle default: %lu", (unsigned long)e);
        e = mciSendStringA("status mv window handle", ret, sizeof ret, NULL);
        HWND vh3 = (HWND)(uintptr_t)strtoull(ret, NULL, 10);
        CHECK(e == 0 && vh3 == vh, "status window handle after default: err=%lu got=%p want=%p", (unsigned long)e, (void *)vh3, (void *)vh);

        CHECK(mciSendStringA("close mv", ret, sizeof ret, NULL) == 0, "close mv");
    }

    /* review #5: digitalvideo-only status keywords must not collide with waveaudio items (0x4001 = FORMATTAG) */
    CHECK(mciSendStringA("open new type waveaudio alias wv_sdr2", ret, sizeof ret, NULL) == 0, "open waveaudio");
    e = mciSendStringA("status wv_sdr2 window handle", ret, sizeof ret, NULL);
    CHECK(e == MCIERR_BAD_CONSTANT, "waveaudio status window handle must fail 290, got %lu '%s'", (unsigned long)e, ret);
    e = mciSendStringA("status wv_sdr2 frame rate", ret, sizeof ret, NULL);
    CHECK(e == MCIERR_BAD_CONSTANT, "waveaudio status frame rate must fail 290, got %lu '%s'", (unsigned long)e, ret);
    CHECK(mciSendStringA("close wv_sdr2", ret, sizeof ret, NULL) == 0, "close waveaudio");

    DestroyWindow(host1);
    DestroyWindow(host2);
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "all";
    setvbuf(stdout, NULL, _IONBF, 0);
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);

    char tmp[MAX_PATH], mid_path[MAX_PATH], avi_path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(mid_path, sizeof mid_path, "%stitania_al1440_%lu.mid", tmp, (unsigned long)GetCurrentProcessId());
    snprintf(avi_path, sizeof avi_path, "%stitania_al1440_%lu.avi", tmp, (unsigned long)GetCurrentProcessId());

    int need_files = !strcmp(part, "all") || !strcmp(part, "sndt5") || !strcmp(part, "sdr2");
    if (need_files) {
        CHECK(make_midi(mid_path), "make_midi");
        CHECK(make_avi(avi_path), "make_avi");
    }

    if (!strcmp(part, "all") || !strcmp(part, "xau1")) test_xau1();
    if (!strcmp(part, "all") || !strcmp(part, "mm1b")) test_mm1b();
    if (!strcmp(part, "all") || !strcmp(part, "sndt5")) test_sndt5(mid_path, avi_path);
    if (!strcmp(part, "all") || !strcmp(part, "sdr2")) test_sdr2(avi_path);

    if (need_files) {
        DeleteFileA(mid_path);
        DeleteFileA(avi_path);
    }
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (!g_fails) printf("TEST_AUDIO_LEGACY_1440 %s OK (%d checks)\n", part, g_checks);
    else printf("TEST_AUDIO_LEGACY_1440 %s FAILED (%d/%d)\n", part, g_fails, g_checks);
    return g_fails != 0;
}
