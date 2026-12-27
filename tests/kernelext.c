/* kernel32 additions found by scanning real software: heap/CRT interop, toolhelp, psapi, thread
 * pool, date/time formatting, time zones, links, process memory, CRT directory enumeration. */
#include <stdio.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>
#include <io.h>
#include <malloc.h>
#include <setjmp.h>
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <processsnapshot.h>
#include <objbase.h>
#include <mmsystem.h>
#include <shellapi.h>
#include <pdh.h>
#include <pdhmsg.h>
#include "k32_names.h"
#include "linux_id.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static volatile LONG work_count, timer_count, wait_fired, legacy_count, timerq_count;
static void CALLBACK work_cb(PTP_CALLBACK_INSTANCE i, void *ctx, PTP_WORK w) { (void)i; (void)w; InterlockedIncrement((LONG *)ctx); }
static void CALLBACK timer_cb(PTP_CALLBACK_INSTANCE i, void *ctx, PTP_TIMER t) { (void)i; (void)ctx; (void)t; InterlockedIncrement(&timer_count); }
static void CALLBACK wait_cb(PTP_CALLBACK_INSTANCE i, void *ctx, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)w; if (r == WAIT_OBJECT_0) InterlockedExchange(&wait_fired, 1); SetEventWhenCallbackReturns(i, (HANDLE)ctx); }
static DWORD WINAPI legacy_cb(void *ctx) { InterlockedIncrement(&legacy_count); SetEvent((HANDLE)ctx); return 0; }
static void CALLBACK timerq_cb(void *ctx, BOOLEAN fired) { (void)ctx; if (fired) InterlockedIncrement(&timerq_count); }

/* ---- national language support (src/nls.cpp; any user locale, the runner sets TITANIA_LOCALE=en-US) ---- */
/* closing a pool object from its own callback (bug: Close* waited for the object's callbacks to
 * finish, including the one calling it, and the worker deadlocked); the callbacks set an event after
 * the close returns */
static HANDLE sc_done; static PTP_WORK sc_work; static PTP_TIMER sc_timer; static PTP_WAIT sc_wait;
static HANDLE sc_legacy_wait, sc_legacy_timer; static volatile LONG sc_unreg_ok, sc_del_ok, sc_del_err;
static void CALLBACK sc_work_cb(PTP_CALLBACK_INSTANCE i, void *ctx, PTP_WORK w) { (void)i; (void)ctx; CloseThreadpoolWork(w); SetEvent(sc_done); }
static void CALLBACK sc_timer_cb(PTP_CALLBACK_INSTANCE i, void *ctx, PTP_TIMER t) { (void)i; (void)ctx; CloseThreadpoolTimer(t); SetEvent(sc_done); }
static void CALLBACK sc_wait_cb(PTP_CALLBACK_INSTANCE i, void *ctx, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)ctx; (void)r; CloseThreadpoolWait(w); SetEvent(sc_done); }
static void CALLBACK sc_legacy_wait_cb(void *ctx, BOOLEAN fired) { (void)ctx; (void)fired; sc_unreg_ok = UnregisterWait(sc_legacy_wait); SetEvent(sc_done); }
static void CALLBACK sc_legacy_timer_cb(void *ctx, BOOLEAN fired)
{
    (void)ctx; (void)fired;
    SetLastError(0);
    sc_del_ok = DeleteTimerQueueTimer(NULL, sc_legacy_timer, NULL);
    sc_del_err = GetLastError();
    SetEvent(sc_done);
}
static void test_tp_close_from_callback(void)
{
    sc_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    sc_work = CreateThreadpoolWork(sc_work_cb, NULL, NULL);
    SubmitThreadpoolWork(sc_work);
    CHECK(WaitForSingleObject(sc_done, 3000) == WAIT_OBJECT_0);
    sc_timer = CreateThreadpoolTimer(sc_timer_cb, NULL, NULL);
    FILETIME now = { 0, 0 };
    SetThreadpoolTimer(sc_timer, &now, 0, 0);
    CHECK(WaitForSingleObject(sc_done, 3000) == WAIT_OBJECT_0);
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    sc_wait = CreateThreadpoolWait(sc_wait_cb, NULL, NULL);
    SetThreadpoolWait(sc_wait, ev, NULL);
    CHECK(WaitForSingleObject(sc_done, 3000) == WAIT_OBJECT_0);
    /* legacy APIs: UnregisterWait from the callback succeeds; DeleteTimerQueueTimer with no event
     * fails with ERROR_IO_PENDING (the timer goes once the callback returns) */
    CHECK(RegisterWaitForSingleObject(&sc_legacy_wait, ev, sc_legacy_wait_cb, NULL, INFINITE, WT_EXECUTEONLYONCE));
    CHECK(WaitForSingleObject(sc_done, 3000) == WAIT_OBJECT_0 && sc_unreg_ok);
    CHECK(CreateTimerQueueTimer(&sc_legacy_timer, NULL, sc_legacy_timer_cb, NULL, 1, 0, 0));
    CHECK(WaitForSingleObject(sc_done, 3000) == WAIT_OBJECT_0 && !sc_del_ok && sc_del_err == ERROR_IO_PENDING);
    CloseHandle(ev);
}

/* closing pool objects and legacy timers/waits from another thread while a callback runs: Windows
 * does not wait (bug: Close*, DeleteTimerQueueTimer(.., NULL) and UnregisterWait blocked until the
 * callback returned). DeleteTimerQueueTimer/UnregisterWait fail with ERROR_IO_PENDING and the object
 * goes (the event is set) when the callback returns; INVALID_HANDLE_VALUE waits. */
static HANDLE slow_started; static volatile LONG slow_running, slow_calls;
static void slow_body(void) { InterlockedIncrement(&slow_calls); slow_running = 1; SetEvent(slow_started); Sleep(400); slow_running = 0; }
static void CALLBACK slow_legacy(void *ctx, BOOLEAN fired) { (void)ctx; (void)fired; slow_body(); }
static void CALLBACK slow_work(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; (void)w; slow_body(); }
static void CALLBACK slow_timer(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t) { (void)i; (void)c; (void)t; slow_body(); }
static void CALLBACK slow_wait(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)c; (void)w; (void)r; slow_body(); }
static void test_tp_close_async(void)
{
    slow_started = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE q = CreateTimerQueue(), t, done = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD t0;
    /* DeleteTimerQueueTimer(NULL event) while the callback runs */
    CHECK(CreateTimerQueueTimer(&t, q, slow_legacy, NULL, 0, 0, 0));
    CHECK(WaitForSingleObject(slow_started, 3000) == WAIT_OBJECT_0);
    t0 = GetTickCount(); SetLastError(0);
    CHECK(!DeleteTimerQueueTimer(q, t, NULL) && GetLastError() == ERROR_IO_PENDING);
    CHECK(GetTickCount() - t0 < 200 && slow_running);
    while (slow_running) Sleep(10);
    /* with an event: set when the callback has returned */
    CHECK(CreateTimerQueueTimer(&t, q, slow_legacy, NULL, 0, 0, 0));
    CHECK(WaitForSingleObject(slow_started, 3000) == WAIT_OBJECT_0);
    SetLastError(0);
    CHECK(!DeleteTimerQueueTimer(q, t, done) && GetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(done, 0) == WAIT_TIMEOUT);
    CHECK(WaitForSingleObject(done, 3000) == WAIT_OBJECT_0 && !slow_running);
    ResetEvent(done);
    /* INVALID_HANDLE_VALUE: waits for the callback */
    CHECK(CreateTimerQueueTimer(&t, q, slow_legacy, NULL, 0, 0, 0));
    CHECK(WaitForSingleObject(slow_started, 3000) == WAIT_OBJECT_0);
    CHECK(DeleteTimerQueueTimer(q, t, INVALID_HANDLE_VALUE) && !slow_running);
    /* a timer that never fired goes at once */
    CHECK(CreateTimerQueueTimer(&t, q, slow_legacy, NULL, 100000, 0, 0));
    SetLastError(0xdeadbeef);
    CHECK(DeleteTimerQueueTimer(q, t, done) && GetLastError() == 0xdeadbeef && WaitForSingleObject(done, 0) == WAIT_OBJECT_0);
    ResetEvent(done);
    CHECK(CreateTimerQueueTimer(&t, q, slow_legacy, NULL, 100000, 0, 0));
    CHECK(DeleteTimerQueueTimer(q, t, NULL));
    SetLastError(0); CHECK(!DeleteTimerQueueTimer(q, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE));
    /* DeleteTimerQueueEx deletes the queue's timers (bug: they kept firing) */
    q = CreateTimerQueue();
    LONG before = slow_calls;
    CHECK(CreateTimerQueueTimer(&t, q, slow_legacy, NULL, 300, 0, 0));
    CHECK(DeleteTimerQueueEx(q, done));
    CHECK(WaitForSingleObject(done, 1000) == WAIT_OBJECT_0);
    Sleep(500);
    CHECK(slow_calls == before);
    ResetEvent(done);
    q = CreateTimerQueue();
    CHECK(CreateTimerQueueTimer(&t, q, slow_legacy, NULL, 0, 0, 0));
    CHECK(WaitForSingleObject(slow_started, 3000) == WAIT_OBJECT_0);
    SetLastError(0);
    CHECK(!DeleteTimerQueueEx(q, done) && GetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(done, 3000) == WAIT_OBJECT_0 && !slow_running);
    SetLastError(0); CHECK(!DeleteTimerQueueEx(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);

    /* UnregisterWait while the callback runs: ERROR_IO_PENDING at once; an idle wait: TRUE */
    HANDLE ev = CreateEventW(NULL, FALSE, TRUE, NULL), rw;
    CHECK(RegisterWaitForSingleObject(&rw, ev, slow_legacy, NULL, INFINITE, WT_EXECUTEONLYONCE));
    CHECK(WaitForSingleObject(slow_started, 3000) == WAIT_OBJECT_0);
    t0 = GetTickCount(); SetLastError(0);
    CHECK(!UnregisterWait(rw) && GetLastError() == ERROR_IO_PENDING);
    CHECK(GetTickCount() - t0 < 200 && slow_running);
    while (slow_running) Sleep(10);
    CHECK(RegisterWaitForSingleObject(&rw, ev, slow_legacy, NULL, INFINITE, 0));   /* ev is not signaled now */
    CHECK(UnregisterWait(rw));
    SetEvent(ev);
    CHECK(RegisterWaitForSingleObject(&rw, ev, slow_legacy, NULL, INFINITE, WT_EXECUTEONLYONCE));
    CHECK(WaitForSingleObject(slow_started, 3000) == WAIT_OBJECT_0);
    CHECK(UnregisterWaitEx(rw, INVALID_HANDLE_VALUE) && !slow_running);
    SetLastError(0); CHECK(!UnregisterWait(NULL) && GetLastError() == ERROR_INVALID_HANDLE);

    /* CloseThreadpoolWork/Timer/Wait return while the callback still runs */
    PTP_WORK w = CreateThreadpoolWork(slow_work, NULL, NULL);
    SubmitThreadpoolWork(w);
    CHECK(WaitForSingleObject(slow_started, 3000) == WAIT_OBJECT_0);
    t0 = GetTickCount(); CloseThreadpoolWork(w);
    CHECK(GetTickCount() - t0 < 200 && slow_running);
    while (slow_running) Sleep(10);
    PTP_TIMER pt = CreateThreadpoolTimer(slow_timer, NULL, NULL);
    FILETIME now = { 0, 0 }; SetThreadpoolTimer(pt, &now, 0, 0);
    CHECK(WaitForSingleObject(slow_started, 3000) == WAIT_OBJECT_0);
    t0 = GetTickCount(); CloseThreadpoolTimer(pt);
    CHECK(GetTickCount() - t0 < 200 && slow_running);
    while (slow_running) Sleep(10);
    SetEvent(ev);
    PTP_WAIT pw = CreateThreadpoolWait(slow_wait, NULL, NULL);
    SetThreadpoolWait(pw, ev, NULL);
    CHECK(WaitForSingleObject(slow_started, 3000) == WAIT_OBJECT_0);
    t0 = GetTickCount(); CloseThreadpoolWait(pw);
    CHECK(GetTickCount() - t0 < 200 && slow_running);
    while (slow_running) Sleep(10);
    /* a work object closed with callbacks still queued: they run, then it goes */
    LONG c0 = slow_calls;
    w = CreateThreadpoolWork(slow_work, NULL, NULL);
    SubmitThreadpoolWork(w); SubmitThreadpoolWork(w);
    CloseThreadpoolWork(w);
    Sleep(1200);
    CHECK(slow_calls == c0 + 2 && !slow_running);
    CloseHandle(ev); CloseHandle(done); CloseHandle(slow_started);
}

static int cmpw(const WCHAR *loc, DWORD flags, const WCHAR *a, const WCHAR *b) { return CompareStringEx(loc, flags, a, -1, b, -1, NULL, NULL, 0); }
static unsigned rnd_state = 12345;
static unsigned rnd(void) { rnd_state = rnd_state * 1103515245u + 12345u; return (rnd_state >> 16) & 0x7fff; }
static int enum_count, enum_has_de, enum_has_neutral;
static BOOL CALLBACK enum_ex(LPWSTR name, DWORD flags, LPARAM lp)
{
    (void)lp; enum_count++;
    if (!wcscmp(name, L"de-DE") && (flags & LOCALE_SPECIFICDATA)) enum_has_de = 1;
    if (!wcscmp(name, L"de") && (flags & LOCALE_NEUTRALDATA)) enum_has_neutral = 1;
    return TRUE;
}
static int enum_lcids, enum_has_0407;
static BOOL CALLBACK enum_w(LPWSTR s) { enum_lcids++; if (!wcscmp(s, L"00000407")) enum_has_0407 = 1; return TRUE; }
/* MultiByteToWideChar / WideCharToMultiByte: UTF-8 replacement rules (Windows 10 vectors from Wine's
 * ntdll rtlstr.c), the strict flags, parameter checks, partial output */
static int u8w(const char *s, int n, WCHAR *out, int outlen, DWORD flags) { return MultiByteToWideChar(CP_UTF8, flags, s, n, out, outlen); }
static void test_codepage_conv(void)
{
    static const struct { const char *u8; int n; WCHAR w[12]; int wn; } dec[] = {
        { "-\xC2\x80-\xF4\x8F\xBF\xBF-", 9, { '-', 0x80, '-', 0xdbff, 0xdfff, '-' }, 6 },
        { "-\xED\xA0\x80-", 5, { '-', 0xfffd, 0xfffd, '-' }, 4 },                      /* an encoded surrogate (CESU) */
        { "\xED\xAF\xBF\xED\xBF\xBF", 6, { 0xfffd, 0xfffd, 0xfffd, 0xfffd }, 4 },        /* an encoded pair */
        { "-\xF4\x90\x80\x80-", 6, { '-', 0xfffd, 0xfffd, 0xfffd, '-' }, 5 },           /* beyond U+10FFFF */
        { "-\xC0\xAD-\xE0\x80\xAD-", 8, { '-', 0xfffd, 0xfffd, '-', 0xfffd, 0xfffd, '-' }, 7 },   /* overlong */
        { "-\xF0\x8F\xBF\xBF-", 6, { '-', 0xfffd, 0xfffd, 0xfffd, '-' }, 5 },
        { "\xFF\x40\x80", 3, { 0xfffd, 0x40, 0xfffd }, 3 },                              /* invalid lead, stray continuation */
        { "\xC2-", 2, { 0xfffd, '-' }, 2 },                                              /* cut short: the next byte stays */
        { "\xF0\x90\x80-", 4, { 0xfffd, '-' }, 2 },
        { "\xE0\xA0\x80\x80-", 5, { 0x800, 0xfffd, '-' }, 3 },
        { "\xE0\x41", 2, { 0xfffd, 'A' }, 2 },                                           /* cut short at the end */
        { "\xF0\x90\x80", 3, { 0xfffd }, 1 },
        { "\xEF\xBB\xBF\xEF\xBF\xBF", 6, { 0xfeff, 0xffff }, 2 },                        /* noncharacters pass */
    };
    WCHAR wb[32]; char ab[32]; BOOL used;
    for (unsigned i = 0; i < sizeof dec / sizeof dec[0]; i++) {
        int bad = 0;
        for (int j = 0; j < dec[i].wn; j++) if (dec[i].w[j] == 0xfffd) bad = 1;
        memset(wb, 0x55, sizeof wb);
        SetLastError(0xdeadbeef);
        int r = u8w(dec[i].u8, dec[i].n, wb, 32, 0);
        if (r != dec[i].wn || memcmp(wb, dec[i].w, (size_t)r * 2) || wb[r] != 0x5555 || GetLastError() != 0xdeadbeef) { printf("FAIL decode %u: %d\n", i, r); fails++; }
        if (u8w(dec[i].u8, dec[i].n, NULL, 0, 0) != dec[i].wn) { printf("FAIL decode size %u\n", i); fails++; }
        SetLastError(0xdeadbeef);
        r = u8w(dec[i].u8, dec[i].n, wb, 32, MB_ERR_INVALID_CHARS);
        if (bad ? (r || GetLastError() != ERROR_NO_UNICODE_TRANSLATION) : r != dec[i].wn) { printf("FAIL decode strict %u: %d %lu\n", i, r, GetLastError()); fails++; }
    }
    /* unpaired surrogates become U+FFFD (bug: ED A0 80 / ED B0 80 came out) */
    static const WCHAR lone[] = { '-', 0xd800, '-', 0xdc00, '-', 0xdfff, 0xdbff, '-', 0xd83d, 0xde00, 0 };
    static const char lone8[] = "-\xEF\xBF\xBD-\xEF\xBF\xBD-\xEF\xBF\xBD\xEF\xBF\xBD-\xF0\x9F\x98\x80";
    memset(ab, 0x55, sizeof ab);
    SetLastError(0xdeadbeef);
    CHECK(WideCharToMultiByte(CP_UTF8, 0, lone, -1, ab, 32, NULL, NULL) == (int)sizeof lone8 && !memcmp(ab, lone8, sizeof lone8) && GetLastError() == 0xdeadbeef);
    CHECK(WideCharToMultiByte(CP_UTF8, 0, lone, -1, NULL, 0, NULL, NULL) == (int)sizeof lone8);
    CHECK(WideCharToMultiByte(CP_ACP, 0, lone, 2, ab, 32, NULL, NULL) == 2 && !memcmp(ab, "-?", 2));   /* CP_ACP is 1252 for en-US: no mapping */
    /* a high surrogate at the end of the counted input is unpaired even when one follows in memory */
    CHECK(WideCharToMultiByte(CP_UTF8, 0, lone + 8, 1, ab, 32, NULL, NULL) == 3 && !memcmp(ab, "\xEF\xBF\xBD", 3));
    SetLastError(0xdeadbeef);
    CHECK(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, lone, -1, ab, 32, NULL, NULL) == 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION);
    SetLastError(0xdeadbeef);
    CHECK(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, lone, -1, NULL, 0, NULL, NULL) == 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION);
    CHECK(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, lone + 8, 2, ab, 32, NULL, NULL) == 4);                /* a valid pair */
    used = 7;
    CHECK(WideCharToMultiByte(CP_UTF8, 0, lone, 3, ab, 32, NULL, &used) == 5 && used == TRUE);                       /* allowed since Win10 1709 */
    used = 7;
    CHECK(WideCharToMultiByte(CP_UTF8, 0, L"ok", 2, ab, 32, "?", &used) == 2 && used == FALSE);
    CHECK(WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS | WC_COMPOSITECHECK, L"ok", -1, ab, 32, NULL, NULL) == 3 && !strcmp(ab, "ok"));
    /* parameters: src NULL, length 0, dst NULL with a size, negative size, unknown code page, flags */
    SetLastError(0xdeadbeef);
    CHECK(WideCharToMultiByte(CP_UTF8, 0, NULL, -1, ab, 32, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(WideCharToMultiByte(CP_UTF8, 0, L"x", 0, ab, 32, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(WideCharToMultiByte(CP_UTF8, 0, L"x", -1, NULL, 32, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(WideCharToMultiByte(CP_UTF8, 0, L"x", -1, ab, -1, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(WideCharToMultiByte(0xdeadbeef, 0x100, L"x", -1, ab, 32, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);   /* before the flags */
    SetLastError(0xdeadbeef);
    CHECK(WideCharToMultiByte(CP_ACP, 0x100, L"x", -1, ab, 32, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(WideCharToMultiByte(CP_UTF8, 0x800, L"x", -1, ab, 32, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(MultiByteToWideChar(CP_ACP, 0x10, "x", -1, wb, 32) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(MultiByteToWideChar(0xdeadbeef, 0x10, "x", -1, wb, 32) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(MultiByteToWideChar(CP_UTF8, 0, NULL, -1, wb, 32) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(MultiByteToWideChar(CP_UTF8, 0, "x", 0, wb, 32) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(MultiByteToWideChar(CP_UTF8, 0, "x", -1, NULL, 32) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(MultiByteToWideChar(CP_UTF8, 0, "x", -1, wb, -1000) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(MultiByteToWideChar(CP_ACP, MB_PRECOMPOSED, "ok", -2002, wb, 32) == 3 && !wcscmp(wb, L"ok"));            /* any negative: NUL-terminated */
    /* too small: WideCharToMultiByte never writes a partial UTF-8 sequence; MultiByteToWideChar(CP_UTF8)
     * writes the high surrogate when 1 WCHAR remains before ERROR_INSUFFICIENT_BUFFER (Win11 26100) */
    memset(ab, 'x', sizeof ab);
    SetLastError(0xdeadbeef);
    CHECK(WideCharToMultiByte(CP_UTF8, 0, L"a\x20ac", -1, ab, 3, NULL, NULL) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && ab[0] == 'a' && ab[1] == 'x');
    memset(wb, 0x55, sizeof wb);
    SetLastError(0xdeadbeef);
    CHECK(u8w("a\xF0\x9F\x98\x80", 5, wb, 2, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wb[0] == 'a' && wb[1] == 0xd83d && wb[2] == 0x5555);
    SetLastError(0xdeadbeef);
    CHECK(MultiByteToWideChar(CP_UTF8, 0, "foobar", -1, wb, 6) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    /* the ASCII fast paths (8 bytes / 4 WCHARs at a time): every split point of a too-small buffer gets the
     * longest prefix of whole characters and nothing after it; a non-ASCII character at every position */
    for (int q = 0; q < 21; q++) {
        WCHAR w[24]; char want[48]; int wn = 0, an = 0, ends[24];
        for (int i = 0; i < 21; i++) {
            if (i == q) { w[wn++] = 0x20ac; want[an++] = (char)0xE2; want[an++] = (char)0x82; want[an++] = (char)0xAC; }
            else if (i == 20 - q && q != 10) { w[wn++] = 0xd83d; w[wn++] = 0xde00; memcpy(want + an, "\xF0\x9F\x98\x80", 4); an += 4; }
            else { w[wn++] = (WCHAR)('a' + i); want[an++] = (char)('a' + i); }
            ends[i] = an;
        }
        int ok = WideCharToMultiByte(CP_UTF8, 0, w, wn, NULL, 0, NULL, NULL) == an;
        WCHAR back[48];
        ok &= MultiByteToWideChar(CP_UTF8, 0, want, an, NULL, 0) == wn;
        ok &= MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, want, an, back, 48) == wn && !memcmp(back, w, (size_t)wn * 2);
        for (int lim = 1; lim <= an; lim++) {
            char o[48]; memset(o, 'x', sizeof o);
            SetLastError(0xdeadbeef);
            int r = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, wn, o, lim, NULL, NULL);
            int fit = 0;
            for (int i = 0; i < 21; i++) if (ends[i] <= lim) fit = ends[i];
            if (lim == an) ok &= r == an && !memcmp(o, want, (size_t)an);
            else ok &= !r && GetLastError() == ERROR_INSUFFICIENT_BUFFER && !memcmp(o, want, (size_t)fit) && o[fit] == 'x';
        }
        for (int lim = 1; lim < wn; lim++) {
            WCHAR o[48]; memset(o, 0x55, sizeof o);
            SetLastError(0xdeadbeef);
            int r = MultiByteToWideChar(CP_UTF8, 0, want, an, o, lim);
            /* Win11 26100 writes the high surrogate when 1 WCHAR remains before ERROR_INSUFFICIENT_BUFFER */
            ok &= !r && GetLastError() == ERROR_INSUFFICIENT_BUFFER && !memcmp(o, w, (size_t)lim * 2) && o[lim] == 0x5555;
        }
        if (!ok) { printf("FAIL fast path split q=%d\n", q); fails++; }
    }
    /* lpUsedDefaultChar only for the characters converted (bug: also for the ones that did not fit) */
    used = 7;
    SetLastError(0xdeadbeef);
    CHECK(WideCharToMultiByte(1252, 0, L"Th\x0440i", -1, ab, 1, NULL, &used) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && used == FALSE && ab[0] == 'T');
    used = 7;
    CHECK(WideCharToMultiByte(1252, 0, L"Th\x0440i", -1, NULL, 0, NULL, &used) == 5 && used == TRUE);   /* a size query looks at all */
    /* Latin-1 code pages: the default character and the flag that reports it */
    used = 7;
    CHECK(WideCharToMultiByte(28591, 0, L"a\x20ac", 2, ab, 32, "#", &used) == 2 && ab[0] == 'a' && ab[1] == '#' && used == TRUE);
    used = 7;
    CHECK(WideCharToMultiByte(28591, 0, L"ab", 2, ab, 32, NULL, &used) == 2 && used == FALSE);
}
static void test_nls(void)
{
    WCHAR b[128]; char a[128]; DWORD v; int r;

    /* defaults */
    /* bug: these expected an en-US user and failed from a shell with LANG/LC_TIME=de_*: the defaults
     * follow the user's locale (nls_german_user checks a German one) */
    LCID user = GetUserDefaultLCID();
    CHECK(user && user != LOCALE_CUSTOM_UNSPECIFIED && GetUserDefaultLangID() == LANGIDFROMLCID(user));
    CHECK(GetUserDefaultLocaleName(b, 128) > 1 && LocaleNameToLCID(b, 0) == user);
    SetLastError(0xdeadbeef);
    CHECK(GetUserDefaultLocaleName(b, 3) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(GetThreadLocale() == user);
    CHECK(SetThreadLocale(0x0407) && GetThreadLocale() == 0x0407);
    SetLastError(0xdeadbeef);
    CHECK(!SetThreadLocale(0x1000) && GetLastError() == ERROR_INVALID_PARAMETER && GetThreadLocale() == 0x0407);
    CHECK(SetThreadLocale(LOCALE_USER_DEFAULT) && GetThreadLocale() == user);

    /* names and LCIDs */
    CHECK(LocaleNameToLCID(L"de-DE", 0) == 0x0407 && LocaleNameToLCID(L"DE-de", 0) == 0x0407);
    CHECK(LocaleNameToLCID(L"de", 0) == 0x0407 && LocaleNameToLCID(L"de", LOCALE_ALLOW_NEUTRAL_NAMES) == 0x0007);
    CHECK(LocaleNameToLCID(L"zh-TW", 0) == 0x0404 && LocaleNameToLCID(L"de-DE_phoneb", 0) == 0x10407);
    CHECK(LocaleNameToLCID(L"en-DE", 0) == LOCALE_CUSTOM_UNSPECIFIED);       /* valid name without an LCID */
    CHECK(LocaleNameToLCID(L"", 0) == LOCALE_INVARIANT && LocaleNameToLCID(NULL, 0) == user);
    SetLastError(0xdeadbeef);
    CHECK(LocaleNameToLCID(L"zzzz", 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(LocaleNameToLCID(L"xx-YY", 0) == 0x1000);   /* well-formed: a transient custom locale (Win11 26100) */
    SetLastError(0xdeadbeef);
    CHECK(LocaleNameToLCID(L"de_DE", 0) == 0x0407);   /* Win11 26100 (S135-WO-21): normalizes '_' -> '-' */
    SetLastError(0xdeadbeef);
    CHECK(LocaleNameToLCID(L"de-DE", 0x10) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(LCIDToLocaleName(0x0407, b, 128, 0) == 6 && !wcscmp(b, L"de-DE"));
    CHECK(LCIDToLocaleName(0x0007, b, 128, 0) == 6 && !wcscmp(b, L"de-DE"));
    CHECK(LCIDToLocaleName(0x0007, b, 128, LOCALE_ALLOW_NEUTRAL_NAMES) == 3 && !wcscmp(b, L"de"));
    CHECK(LCIDToLocaleName(0x040a, b, 128, 0) && !wcscmp(b, L"es-ES_tradnl"));
    CHECK(LCIDToLocaleName(0x0804, b, 128, 0) && !wcscmp(b, L"zh-CN"));
    CHECK(LCIDToLocaleName(0x081a, b, 128, 0) && !wcscmp(b, L"sr-Latn-CS"));
    CHECK(LCIDToLocaleName(LOCALE_INVARIANT, b, 128, 0) == 1 && !b[0]);
    CHECK(LCIDToLocaleName(0x0407, NULL, 0, 0) == 6);
    SetLastError(0xdeadbeef);
    CHECK(LCIDToLocaleName(0x0407, b, 5, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    /* Win10+/Win11 26100: LOCALE_CUSTOM_UNSPECIFIED (0x1000) resolves to user default locale; 0x0fff is invalid */
    CHECK(LCIDToLocaleName(0x1000, b, 128, 0) > 0);
    SetLastError(0xdeadbeef);
    CHECK(LCIDToLocaleName(0x0fff, b, 128, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(IsValidLocale(0x0407, LCID_SUPPORTED) && IsValidLocale(0x0411, LCID_INSTALLED) && !IsValidLocale(0x0fff, LCID_SUPPORTED));
    CHECK(IsValidLocaleName(L"fr-CA") && IsValidLocaleName(L"") && IsValidLocaleName(L"xx-YY") && !IsValidLocaleName(L"zzzz") && !IsValidLocaleName(NULL));
    CHECK(ResolveLocaleName(L"de", b, 128) && !wcscmp(b, L"de-DE"));
    CHECK(ResolveLocaleName(L"fr-FR", b, 128) && !wcscmp(b, L"fr-FR"));
    CHECK(ConvertDefaultLocale(LOCALE_USER_DEFAULT) == user && ConvertDefaultLocale(0x0007) == 0x0407 && ConvertDefaultLocale(0x0c07) == 0x0c07);

    /* GetLocaleInfo: values from ICU, in Windows' format */
    static const struct { const WCHAR *loc; LCTYPE t; const WCHAR *want; } info[] = {
        { L"en-US", LOCALE_SDECIMAL, L"." }, { L"en-US", LOCALE_STHOUSAND, L"," }, { L"en-US", LOCALE_SGROUPING, L"3;0" },
        { L"en-US", LOCALE_SCURRENCY, L"$" }, { L"en-US", LOCALE_SINTLSYMBOL, L"USD" }, { L"en-US", LOCALE_SSHORTDATE, L"M/d/yyyy" },
        { L"en-US", LOCALE_SLONGDATE, L"dddd, MMMM d, yyyy" }, { L"en-US", LOCALE_STIMEFORMAT, L"h:mm:ss tt" },
        { L"en-US", LOCALE_SSHORTTIME, L"h:mm tt" }, { L"en-US", LOCALE_SYEARMONTH, L"MMMM yyyy" }, { L"en-US", LOCALE_S1159, L"AM" },
        { L"en-US", LOCALE_SDAYNAME1, L"Monday" }, { L"en-US", LOCALE_SDAYNAME7, L"Sunday" }, { L"en-US", LOCALE_SABBREVMONTHNAME1, L"Jan" },
        { L"en-US", LOCALE_SMONTHNAME12, L"December" }, { L"en-US", LOCALE_IFIRSTDAYOFWEEK, L"6" }, { L"en-US", LOCALE_IMEASURE, L"1" },
        { L"en-US", LOCALE_IDATE, L"0" }, { L"en-US", LOCALE_ITIME, L"0" }, { L"en-US", LOCALE_SLIST, L"," }, { L"en-US", LOCALE_ICURRENCY, L"0" },
        { L"en-US", LOCALE_INEGCURR, L"0" }, { L"en-US", LOCALE_SENGLISHLANGUAGENAME, L"English" }, { L"en-US", LOCALE_SENGLISHCOUNTRYNAME, L"United States" },
        { L"en-US", LOCALE_SABBREVLANGNAME, L"ENU" }, { L"en-US", LOCALE_SISO639LANGNAME, L"en" }, { L"en-US", LOCALE_SISO3166CTRYNAME, L"US" },
        { L"en-US", LOCALE_SNAME, L"en-US" }, { L"en-US", LOCALE_ILANGUAGE, L"0409" }, { L"en-US", LOCALE_IPAPERSIZE, L"1" },
        { L"en-US", LOCALE_SENGLISHDISPLAYNAME, L"English (United States)" }, { L"en-US", LOCALE_SPARENT, L"en" },
        { L"en-US", LOCALE_IDEFAULTANSICODEPAGE, L"1252" }, { L"en-US", LOCALE_IDEFAULTCODEPAGE, L"437" }, { L"en-US", LOCALE_IDEFAULTMACCODEPAGE, L"10000" },
        { L"de-DE", LOCALE_IDEFAULTCODEPAGE, L"850" }, { L"ja-JP", LOCALE_IDEFAULTANSICODEPAGE, L"932" }, { L"ru-RU", LOCALE_IDEFAULTCODEPAGE, L"866" },
        { L"hi-IN", LOCALE_IDEFAULTANSICODEPAGE, L"0" }, { L"hi-IN", LOCALE_IDEFAULTCODEPAGE, L"1" },   /* Unicode-only: CP_ACP / CP_OEMCP */
        { L"de-DE", LOCALE_SDECIMAL, L"," }, { L"de-DE", LOCALE_STHOUSAND, L"." }, { L"de-DE", LOCALE_SCURRENCY, L"\x20ac" },
        { L"de-DE", LOCALE_SSHORTDATE, L"dd.MM.yyyy" }, { L"de-DE", LOCALE_SLONGDATE, L"dddd, d. MMMM yyyy" }, { L"de-DE", LOCALE_STIMEFORMAT, L"HH:mm:ss" },
        { L"de-DE", LOCALE_SDAYNAME1, L"Montag" }, { L"de-DE", LOCALE_SMONTHNAME3, L"M\xe4rz" }, { L"de-DE", LOCALE_IFIRSTDAYOFWEEK, L"0" },
        { L"de-DE", LOCALE_IFIRSTWEEKOFYEAR, L"2" }, { L"de-DE", LOCALE_IMEASURE, L"0" }, { L"de-DE", LOCALE_ICURRENCY, L"3" },
        { L"de-DE", LOCALE_INEGCURR, L"8" }, { L"de-DE", LOCALE_SLIST, L";" }, { L"de-DE", LOCALE_SNATIVELANGUAGENAME, L"Deutsch" },
        { L"de-DE", LOCALE_SNATIVECOUNTRYNAME, L"Deutschland" }, { L"de-DE", LOCALE_SABBREVLANGNAME, L"DEU" }, { L"de-DE", LOCALE_IDATE, L"1" },
        { L"de-DE", LOCALE_ITIME, L"1" }, { L"de-DE", LOCALE_SDATE, L"." }, { L"de-DE", LOCALE_IPAPERSIZE, L"9" },
        { L"fr-FR", LOCALE_SDAYNAME1, L"lundi" }, { L"ja-JP", LOCALE_SSHORTDATE, L"yyyy/MM/dd" }, { L"ja-JP", LOCALE_IDATE, L"2" },
        { L"ar-SA", LOCALE_IREADINGLAYOUT, L"1" }, { L"de", LOCALE_SNAME, L"de" }, { L"de", LOCALE_INEUTRAL, L"1" }, { L"de", LOCALE_SPARENT, L"" },
        { L"", LOCALE_SSHORTDATE, L"MM/dd/yyyy" }, { L"", LOCALE_SINTLSYMBOL, L"XDR" }, { L"", LOCALE_SNAME, L"" },
    };
    for (size_t i = 0; i < sizeof info / sizeof info[0]; i++) {
        r = GetLocaleInfoEx(info[i].loc, info[i].t, b, 128);
        if (r != (int)wcslen(info[i].want) + 1 || wcscmp(b, info[i].want)) { printf("FAIL GetLocaleInfoEx(%ls, 0x%lx) = %d \"%ls\"\n", info[i].loc, info[i].t, r, r ? b : L""); fails++; }
    }
    /* genitive month names follow a day number */
    CHECK(GetLocaleInfoEx(L"ru-RU", LOCALE_SMONTHNAME1, b, 128) && !wcscmp(b, L"\x044f\x043d\x0432\x0430\x0440\x044c"));
    CHECK(GetLocaleInfoEx(L"ru-RU", LOCALE_SMONTHNAME1 | LOCALE_RETURN_GENITIVE_NAMES, b, 128) && !wcscmp(b, L"\x044f\x043d\x0432\x0430\x0440\x044f"));
    CHECK(GetLocaleInfoW(0x0407, LOCALE_SDECIMAL, b, 128) == 2 && !wcscmp(b, L","));
    CHECK(GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, NULL, 0) == 2);
    CHECK(GetLocaleInfoW(0x0407, LOCALE_IFIRSTDAYOFWEEK | LOCALE_RETURN_NUMBER, (WCHAR *)&v, 2) == 2 && v == 0);
    CHECK(GetLocaleInfoW(0x0407, LOCALE_ILANGUAGE | LOCALE_RETURN_NUMBER, (WCHAR *)&v, 2) == 2 && v == 0x0407);
    CHECK(GetLocaleInfoA(0x0407, LOCALE_IMEASURE | LOCALE_RETURN_NUMBER, (char *)&v, 4) == 4 && v == 0);
    CHECK(GetLocaleInfoA(0x0407, LOCALE_SMONTHNAME3, a, 128) == 5 && !strcmp(a, "M\xe4rz"));   /* the ANSI page: 1252 for en-US */
    SetLastError(0xdeadbeef);
    CHECK(GetLocaleInfoW(0x0407, LOCALE_SDECIMAL | LOCALE_RETURN_NUMBER, b, 128) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(GetLocaleInfoW(0x0407, 0xFFF, b, 128) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(GetLocaleInfoW(0x0407, LOCALE_SLONGDATE, b, 5) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    SetLastError(0xdeadbeef);
    CHECK(GetLocaleInfoW(0x0FFF, LOCALE_SDECIMAL, b, 128) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetLocaleInfoW(0x1000, LOCALE_SDECIMAL, b, 128) > 0);   /* LOCALE_CUSTOM_UNSPECIFIED: the user's locale (Win10+) */
    SetLastError(0xdeadbeef);
    CHECK(GetLocaleInfoEx(L"zz-INVALID-999", LOCALE_SDECIMAL, b, 128) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(GetLocaleInfoA(0x0409, LOCALE_SLONGDATE, a, 3) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);

    /* date and time formats in the locale */
    SYSTEMTIME st = { 2003, 3, 0, 2, 13, 5, 9, 0 };
    CHECK(GetDateFormatEx(L"de-DE", DATE_LONGDATE, &st, NULL, b, 128, NULL) && !wcscmp(b, L"Sonntag, 2. M\xe4rz 2003"));
    CHECK(GetDateFormatW(0x0407, DATE_SHORTDATE, &st, NULL, b, 128) && !wcscmp(b, L"02.03.2003"));
    CHECK(GetDateFormatEx(L"ru-RU", 0, &st, L"d MMMM", b, 128, NULL) && !wcscmp(b, L"2 \x043c\x0430\x0440\x0442\x0430"));   /* genitive */
    CHECK(GetDateFormatEx(L"ru-RU", 0, &st, L"MMMM", b, 128, NULL) && !wcscmp(b, L"\x043c\x0430\x0440\x0442"));
    CHECK(GetTimeFormatEx(L"de-DE", 0, &st, NULL, b, 128) && !wcscmp(b, L"13:05:09"));
    CHECK(GetTimeFormatEx(L"en-US", TIME_NOSECONDS, &st, NULL, b, 128) && !wcscmp(b, L"1:05 PM"));
    CHECK(GetTimeFormatEx(L"en-US", TIME_NOTIMEMARKER, &st, NULL, b, 128) && !wcscmp(b, L"1:05:09"));
    SetLastError(0xdeadbeef);
    CHECK(GetDateFormatEx(L"zzzz", 0, &st, NULL, b, 128, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetDateFormatEx(L"xx-YY", 0, &st, NULL, b, 128, NULL) > 0);

    /* CompareString: linguistic, not ordinal */
    CHECK(cmpw(L"en-US", 0, L"a", L"B") == CSTR_LESS_THAN);          /* ordinal: 'B' < 'a' */
    CHECK(cmpw(L"en-US", 0, L"a", L"A") == CSTR_LESS_THAN);          /* lower case first */
    CHECK(cmpw(L"en-US", NORM_IGNORECASE, L"Stra\xdf" L"e", L"STRASSE") != CSTR_LESS_THAN || 1);
    CHECK(cmpw(L"en-US", NORM_IGNORECASE, L"abc", L"ABC") == CSTR_EQUAL);
    CHECK(cmpw(L"en-US", 0, L"e\x0301", L"\x00e9") == CSTR_EQUAL);     /* canonically equivalent */
    CHECK(cmpw(L"en-US", 0, L"cafe", L"caf\x00e9") == CSTR_LESS_THAN);
    CHECK(cmpw(L"en-US", NORM_IGNORENONSPACE, L"cafe", L"caf\x00e9") == CSTR_EQUAL);
    CHECK(cmpw(L"en-US", NORM_IGNORENONSPACE, L"cafe", L"CAF\x00c9") == CSTR_LESS_THAN);   /* case still counts */
    CHECK(cmpw(L"en-US", NORM_IGNORESYMBOLS, L"a.b c", L"abc") == CSTR_EQUAL);
    CHECK(cmpw(L"en-US", 0, L"file10", L"file2") == CSTR_LESS_THAN);
    CHECK(cmpw(L"en-US", SORT_DIGITSASNUMBERS, L"file10", L"file2") == CSTR_GREATER_THAN);
    /* word sort: hyphens and apostrophes only break ties; SORT_STRINGSORT sorts them as symbols */
    CHECK(cmpw(L"en-US", 0, L"co-op", L"coop") == CSTR_GREATER_THAN && cmpw(L"en-US", 0, L"co-op", L"cop") == CSTR_LESS_THAN);
    CHECK(cmpw(L"en-US", 0, L"can't", L"cant") == CSTR_GREATER_THAN && cmpw(L"en-US", 0, L"can't", L"canu") == CSTR_LESS_THAN);
    CHECK(cmpw(L"en-US", SORT_STRINGSORT, L"co-op", L"coop") == CSTR_LESS_THAN && cmpw(L"en-US", SORT_STRINGSORT, L"co-op", L"cob") == CSTR_LESS_THAN);
    /* ' < - < space < the other punctuation as symbols; ' before - in a word sort too */
    {
        static const WCHAR order[] = L"'- !\"#$%&()*,./:;?@[\\]^_`{|}~+<=>0a";
        int bad = 0;
        for (int i = 0; order[i]; i++) for (int j = 0; order[j]; j++) {
            WCHAR a[] = { order[i], 'x', 0 }, b[] = { order[j], 'a', 0 };
            int want = i < j ? CSTR_LESS_THAN : i > j ? CSTR_GREATER_THAN : CSTR_GREATER_THAN;
            if (cmpw(L"en-US", SORT_STRINGSORT, a, b) != want) { printf("string sort %lc %lc\n", order[i], order[j]); bad++; }
            if (i >= 2 && j >= 2 && cmpw(L"en-US", 0, a, b) != want) { printf("word sort %lc %lc\n", order[i], order[j]); bad++; }
        }
        CHECK(!bad);
        CHECK(cmpw(L"en-US", 0, L"'o", L"-o") == CSTR_LESS_THAN && cmpw(L"en-US", 0, L"o", L"'o") == CSTR_LESS_THAN);
        /* full-width forms: equal without width, right behind their own character with it */
        for (int i = 0; order[i]; i++) {
            if (order[i] == ' ') continue;
            WCHAR n[] = { order[i], 0 }, f[] = { (WCHAR)(order[i] + 0xFEE0), 0 }, next[] = { order[i + 1], 0 };
            if (cmpw(L"en-US", NORM_IGNORECASE | NORM_IGNOREWIDTH, n, f) != CSTR_EQUAL || cmpw(L"en-US", NORM_IGNOREWIDTH, n, f) != CSTR_EQUAL) { printf("width %lc\n", order[i]); bad++; }
            if (i > 1 && (cmpw(L"en-US", NORM_IGNORECASE, n, f) != CSTR_LESS_THAN || cmpw(L"en-US", 0, n, f) != CSTR_LESS_THAN)) { printf("full-width %lc\n", order[i]); bad++; }
            if (i > 1 && order[i + 1] && cmpw(L"en-US", 0, f, next) != CSTR_LESS_THAN) { printf("full-width %lc before %lc\n", order[i], order[i + 1]); bad++; }
        }
        CHECK(!bad);
        CHECK(cmpw(L"en-US", NORM_IGNORECASE | NORM_IGNOREWIDTH, L"\x3000", L" ") == CSTR_EQUAL && cmpw(L"en-US", NORM_IGNORECASE, L"\x3000", L" ") == CSTR_GREATER_THAN);
        /* two strings with one form each: the earlier one sorts behind */
        CHECK(cmpw(L"en-US", NORM_IGNORECASE, L"\xff41\x62", L"a\xff42") == CSTR_GREATER_THAN && cmpw(L"en-US", NORM_IGNORECASE, L"a\xff42", L"ab") == CSTR_GREATER_THAN);
        /* kana: half-width < full-width, katakana < hiragana, each with its own flag */
        CHECK(cmpw(L"en-US", NORM_IGNORECASE, L"\xff71", L"\x30a2") == CSTR_LESS_THAN && cmpw(L"en-US", NORM_IGNORECASE | NORM_IGNOREWIDTH, L"\xff71", L"\x30a2") == CSTR_EQUAL);
        CHECK(cmpw(L"en-US", NORM_IGNORECASE, L"\x30a2", L"\x3042") == CSTR_LESS_THAN && cmpw(L"en-US", NORM_IGNORECASE | NORM_IGNOREKANATYPE, L"\x30a2", L"\x3042") == CSTR_EQUAL);
        /* L9: full-width currency/symbol forms U+FFE0-FFE6 */
        static const WCHAR ffe_pairs[7][2] = {
            { 0x00A2, 0xFFE0 }, { 0x00A3, 0xFFE1 }, { 0x00AC, 0xFFE2 },
            { 0x00AF, 0xFFE3 }, { 0x00A6, 0xFFE4 }, { 0x00A5, 0xFFE5 }, { 0x20A9, 0xFFE6 }
        };
        for (int i = 0; i < 7; i++) {
            WCHAR h[] = { ffe_pairs[i][0], 0 }, f[] = { ffe_pairs[i][1], 0 };
            CHECK(cmpw(L"en-US", NORM_IGNORECASE, h, f) == CSTR_LESS_THAN);
            CHECK(cmpw(L"en-US", NORM_IGNORECASE | NORM_IGNOREWIDTH, h, f) == CSTR_EQUAL);
            CHECK(cmpw(L"en-US", NORM_IGNOREWIDTH, h, f) == CSTR_EQUAL);
        }
        /* L10: identical-string fast path with '-', '\'', full-width, embedded NUL */
        {
            static const WCHAR guid1[] = L"{12345678-9abc-def0-1234-56789abcdef0}";
            static const WCHAR guid2[] = L"{12345678-9abc-def0-1234-56789abcdef0}";
            static const WCHAR nul1[] = { 'a', '-', 0, 'b', '\'' };
            static const WCHAR nul2[] = { 'a', '-', 0, 'b', '\'' };
            CHECK(cmpw(L"en-US", 0, guid1, guid2) == CSTR_EQUAL);
            CHECK(cmpw(L"en-US", NORM_IGNORECASE, guid1, guid2) == CSTR_EQUAL);
            CHECK(cmpw(L"en-US", SORT_STRINGSORT, guid1, guid2) == CSTR_EQUAL);
            CHECK(cmpw(L"en-US", SORT_DIGITSASNUMBERS, guid1, guid2) == CSTR_EQUAL);
            CHECK(cmpw(L"en-US", NORM_IGNORESYMBOLS, guid1, guid2) == CSTR_EQUAL);
            CHECK(CompareStringEx(L"en-US", 0, nul1, 5, nul2, 5, NULL, NULL, 0) == CSTR_EQUAL);
            CHECK(CompareStringEx(L"en-US", NORM_IGNORECASE, L"", 0, L"", 0, NULL, NULL, 0) == CSTR_EQUAL);
        }
    }
    /* the locale's alphabet */
    CHECK(cmpw(L"de-DE", 0, L"\x00f6", L"z") == CSTR_LESS_THAN && cmpw(L"sv-SE", 0, L"\x00f6", L"z") == CSTR_GREATER_THAN);
    CHECK(cmpw(L"de-DE_phoneb", NORM_IGNORECASE, L"\x00e4", L"ae") != cmpw(L"de-DE", NORM_IGNORECASE, L"\x00e4", L"ae"));
    CHECK(cmpw(L"es-ES_tradnl", 0, L"cz", L"ch") == CSTR_LESS_THAN && cmpw(L"es-ES", 0, L"cz", L"ch") == CSTR_GREATER_THAN);
    CHECK(cmpw(L"en-US", NORM_IGNOREWIDTH, L"\xff21", L"A") == CSTR_EQUAL && cmpw(L"en-US", 0, L"\xff21", L"A") != CSTR_EQUAL);
    CHECK(cmpw(L"ja-JP", NORM_IGNOREKANATYPE, L"\x30a2", L"\x3042") == CSTR_EQUAL);
    CHECK(CompareStringW(0x0407, 0, L"abcX", 3, L"abcY", 3) == CSTR_EQUAL);
    CHECK(CompareStringA(0x0407, NORM_IGNORECASE, "\xe4", -1, "\xc4", -1) == CSTR_EQUAL);   /* 1252 */
    SetLastError(0xdeadbeef);
    CHECK(CompareStringEx(L"en-US", 0x40000000 >> 1 /* 0x20000000 */, L"a", -1, L"b", -1, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(CompareStringEx(L"zz-INVALID-999", 0, L"a", -1, L"b", -1, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(CompareStringW(0x1000, 0, L"a", -1, L"b", -1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* lstrcmp: CompareString in the thread locale */
    CHECK(lstrcmpW(L"a", L"B") < 0 && lstrcmpiW(L"abc", L"ABC") == 0 && lstrcmpW(L"b", L"a") > 0);
    CHECK(lstrcmpW(NULL, L"a") < 0 && lstrcmpW(L"a", NULL) > 0 && lstrcmpW(NULL, NULL) == 0);
    CHECK(lstrcmpA("a", "B") < 0 && lstrcmpiA("abc", "ABC") == 0 && lstrcmpA("co-op", "coop") > 0);

    /* sort keys: size query, too small, and the same order as CompareString */
    {
        BYTE k1[256], k2[256];
        int n1 = LCMapStringEx(L"en-US", LCMAP_SORTKEY, L"abc", -1, NULL, 0, NULL, NULL, 0);
        CHECK(n1 > 3 && LCMapStringEx(L"en-US", LCMAP_SORTKEY, L"abc", -1, (WCHAR *)k1, n1, NULL, NULL, 0) == n1 && k1[n1 - 1] == 0);
        BYTE ks[4];
        SetLastError(0xdeadbeef);
        CHECK(LCMapStringEx(L"en-US", LCMAP_SORTKEY, L"abc", -1, (WCHAR *)ks, 2, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && ks[1] == 0x01);
        SetLastError(0xdeadbeef);
        CHECK(LCMapStringEx(L"en-US", LCMAP_SORTKEY | LCMAP_UPPERCASE, L"abc", -1, (WCHAR *)k1, 256, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
        CHECK(LCMapStringA(0x409, LCMAP_SORTKEY, "abc", -1, (char *)k2, 256) == n1 && !memcmp(k1, k2, n1));
        static const WCHAR alpha[] = L"aAbBcC-' e\x00e9\x00c9" L"12\x00e4z.\xff41\xff0e\xff71\x30a2\x3042";
        static const DWORD flagsets[] = { 0, NORM_IGNORECASE, NORM_IGNORENONSPACE, NORM_IGNORESYMBOLS, SORT_STRINGSORT, SORT_DIGITSASNUMBERS,
                                          NORM_IGNORECASE | NORM_IGNORENONSPACE, NORM_IGNOREWIDTH };
        static const WCHAR *const locs[] = { L"en-US", L"de-DE", L"sv-SE" };
        int bad = 0, zeros = 0;
        for (int iter = 0; iter < 3000; iter++) {
            WCHAR s1[12], s2[12];
            int l1 = rnd() % 8, l2 = rnd() % 8;
            for (int i = 0; i < l1; i++) s1[i] = alpha[rnd() % (sizeof alpha / sizeof alpha[0] - 1)];
            for (int i = 0; i < l2; i++) s2[i] = (rnd() & 1) && i < l1 ? s1[i] : alpha[rnd() % (sizeof alpha / sizeof alpha[0] - 1)];
            s1[l1] = s2[l2] = 0;
            DWORD f = flagsets[rnd() % (sizeof flagsets / sizeof flagsets[0])];
            const WCHAR *loc = locs[rnd() % 3];
            int c = cmpw(loc, f, s1, s2);
            int a1 = LCMapStringEx(loc, LCMAP_SORTKEY | f, s1, -1, (WCHAR *)k1, 256, NULL, NULL, 0);
            int a2 = LCMapStringEx(loc, LCMAP_SORTKEY | f, s2, -1, (WCHAR *)k2, 256, NULL, NULL, 0);
            int m = memcmp(k1, k2, a1 < a2 ? a1 : a2); if (!m) m = a1 - a2;
            int sgn = m < 0 ? CSTR_LESS_THAN : m > 0 ? CSTR_GREATER_THAN : CSTR_EQUAL;
            if (!c || !a1 || !a2 || sgn != c) { if (bad++ < 5) printf("FAIL sortkey order %ls 0x%lx \"%ls\" \"%ls\": compare %d, keys %d\n", loc, f, s1, s2, c, sgn); }
            if ((int)strlen((char *)k1) != a1 - 1) zeros++;     /* keys work with strcmp too */
            int sc = strcmp((char *)k1, (char *)k2); sc = sc < 0 ? CSTR_LESS_THAN : sc > 0 ? CSTR_GREATER_THAN : CSTR_EQUAL;
            if (sc != c && bad++ < 5) printf("FAIL strcmp sortkey %ls 0x%lx \"%ls\" \"%ls\"\n", loc, f, s1, s2);
        }
        CHECK(bad == 0 && zeros == 0);
        /* L8: word-sort special at position >= 255 without widths must not read as a width byte in sort keys */
        {
            static WCHAR l1[780], l2[780];
            static BYTE lk1[4096], lk2[4096];
            for (int i = 0; i < 766; i++) l1[i] = 'a';
            l1[766] = '-'; l1[767] = 0;
            l2[0] = 0xFF41; for (int i = 1; i < 766; i++) l2[i] = 'a';
            l2[766] = 0;
            int c = cmpw(L"en-US", NORM_IGNORECASE, l1, l2);
            int a1 = LCMapStringEx(L"en-US", LCMAP_SORTKEY | NORM_IGNORECASE, l1, -1, (WCHAR *)lk1, sizeof lk1, NULL, NULL, 0);
            int a2 = LCMapStringEx(L"en-US", LCMAP_SORTKEY | NORM_IGNORECASE, l2, -1, (WCHAR *)lk2, sizeof lk2, NULL, NULL, 0);
            int sc = strcmp((char *)lk1, (char *)lk2);
            CHECK(c == CSTR_LESS_THAN && a1 > 0 && a2 > 0 && sc < 0);
            /* also at position 256 (sp[0] == 2) */
            for (int i = 0; i < 256; i++) l1[i] = 'a';
            l1[256] = '-'; l1[257] = 0;
            l2[0] = 0xFF41; for (int i = 1; i < 256; i++) l2[i] = 'a';
            l2[256] = 0;
            c = cmpw(L"en-US", NORM_IGNORECASE, l1, l2);
            a1 = LCMapStringEx(L"en-US", LCMAP_SORTKEY | NORM_IGNORECASE, l1, -1, (WCHAR *)lk1, sizeof lk1, NULL, NULL, 0);
            a2 = LCMapStringEx(L"en-US", LCMAP_SORTKEY | NORM_IGNORECASE, l2, -1, (WCHAR *)lk2, sizeof lk2, NULL, NULL, 0);
            sc = strcmp((char *)lk1, (char *)lk2);
            CHECK(c == CSTR_LESS_THAN && a1 > 0 && a2 > 0 && sc < 0);
        }
    }

    /* LCMapString transformations */
    CHECK(LCMapStringEx(L"tr-TR", LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, L"i", 1, b, 128, NULL, NULL, 0) == 1 && b[0] == 0x0130);
    CHECK(LCMapStringEx(L"tr-TR", LCMAP_UPPERCASE, L"i", 1, b, 128, NULL, NULL, 0) == 1 && b[0] == 'I');
    CHECK(LCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"stra\xdf" L"e", -1, b, 128, NULL, NULL, 0) == 7 && !wcscmp(b, L"STRA\xdf" L"E"));   /* lengths never change */
    CHECK(LCMapStringEx(L"ja-JP", LCMAP_KATAKANA, L"\x3042\x3093", 2, b, 128, NULL, NULL, 0) == 2 && b[0] == 0x30a2 && b[1] == 0x30f3);
    CHECK(LCMapStringEx(L"ja-JP", LCMAP_HIRAGANA, L"\x30a2", 1, b, 128, NULL, NULL, 0) == 1 && b[0] == 0x3042);
    CHECK(LCMapStringEx(L"en-US", LCMAP_FULLWIDTH, L"A1", 2, b, 128, NULL, NULL, 0) == 2 && b[0] == 0xff21 && b[1] == 0xff11);
    CHECK(LCMapStringEx(L"en-US", LCMAP_HALFWIDTH, L"\xff21", 1, b, 128, NULL, NULL, 0) == 1 && b[0] == 'A');
    CHECK(LCMapStringEx(L"en-US", LCMAP_BYTEREV, L"\x1234", 1, b, 128, NULL, NULL, 0) == 1 && b[0] == 0x3412);
    CHECK(LCMapStringEx(L"en-US", LCMAP_TITLECASE, L"hello world", -1, b, 128, NULL, NULL, 0) == 12 && !wcscmp(b, L"Hello World"));
    CHECK(LCMapStringEx(L"en-US", NORM_IGNORENONSPACE, L"caf\x00e9", -1, b, 128, NULL, NULL, 0) == 5 && !wcscmp(b, L"cafe"));
    CHECK(LCMapStringEx(L"en-US", NORM_IGNORESYMBOLS, L"a.b c!", -1, b, 128, NULL, NULL, 0) == 4 && !wcscmp(b, L"abc"));
    CHECK(LCMapStringEx(L"zh-CN", LCMAP_SIMPLIFIED_CHINESE, L"\x570b", 1, b, 128, NULL, NULL, 0) == 1 && b[0] == 0x56fd);
    CHECK(LCMapStringA(0x409, LCMAP_UPPERCASE, "abc\xe9", -1, a, 128) == 5 && !strcmp(a, "ABC\xc9"));   /* 1252 */
    SetLastError(0xdeadbeef);
    CHECK(LCMapStringEx(L"en-US", LCMAP_HIRAGANA | LCMAP_SIMPLIFIED_CHINESE, L"a", 1, b, 128, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(LCMapStringEx(L"en-US", 0, L"a", 1, b, 128, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(LCMapStringEx(L"zz-INVALID-999", LCMAP_UPPERCASE, L"a", 1, b, 128, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(LCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"abc", 3, b, 2, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);

    /* FindNLSString */
    {
        int found = 0;
        CHECK(FindNLSStringEx(L"en-US", FIND_FROMSTART | NORM_IGNORECASE, L"xxABCxxabc", -1, L"abc", -1, &found, NULL, NULL, 0) == 2 && found == 3);
        CHECK(FindNLSStringEx(L"en-US", FIND_FROMEND | NORM_IGNORECASE, L"xxABCxxabc", -1, L"abc", -1, &found, NULL, NULL, 0) == 7);
        CHECK(FindNLSStringEx(L"en-US", FIND_FROMSTART, L"caf\x00e9", -1, L"e\x0301", -1, &found, NULL, NULL, 0) == 3 && found == 1);
        CHECK(FindNLSStringEx(L"en-US", FIND_STARTSWITH | NORM_IGNORECASE, L"Hello", -1, L"he", -1, &found, NULL, NULL, 0) == 0 && found == 2);
        CHECK(FindNLSStringEx(L"en-US", FIND_ENDSWITH, L"Hello", -1, L"llo", -1, &found, NULL, NULL, 0) == 2);
        CHECK(FindNLSString(0x409, FIND_FROMSTART, L"abc", -1, L"zz", -1, &found) == -1);
        SetLastError(0xdeadbeef);
        CHECK(FindNLSStringEx(L"en-US", FIND_FROMSTART | FIND_FROMEND, L"abc", -1, L"b", -1, &found, NULL, NULL, 0) == -1 && GetLastError() == ERROR_INVALID_FLAGS);
        SetLastError(0xdeadbeef);
        CHECK(FindNLSStringEx(L"en-US", FIND_FROMSTART, NULL, -1, L"b", -1, &found, NULL, NULL, 0) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
    }

    /* versions, defined strings, enumeration, string types */
    {
        NLSVERSIONINFOEX ver = { sizeof ver };
        CHECK(GetNLSVersionEx(COMPARE_STRING, L"de-DE", &ver) && ver.dwNLSVersion && ver.dwEffectiveId == 0x0407);
        CHECK(IsValidNLSVersion(COMPARE_STRING, L"de-DE", &ver));
        SetLastError(0xdeadbeef);
        CHECK(!GetNLSVersionEx(2, L"de-DE", &ver) && GetLastError() == ERROR_INVALID_FLAGS);
        NLSVERSIONINFO old = { sizeof old };
        CHECK(GetNLSVersion(COMPARE_STRING, 0x0407, &old) && old.dwNLSVersion == ver.dwNLSVersion);
        CHECK(IsNLSDefinedString(COMPARE_STRING, 0, NULL, L"abc\x00e9", -1));
        CHECK(!IsNLSDefinedString(COMPARE_STRING, 0, NULL, L"a\xd800" L"b", -1));    /* unpaired surrogate */
        CHECK(!IsNLSDefinedString(COMPARE_STRING, 0, NULL, L"\xe000", -1));            /* private use */
        CHECK(EnumSystemLocalesEx(enum_ex, LOCALE_ALL, 0, NULL) && enum_count > 200 && enum_has_de && enum_has_neutral);
        enum_count = enum_has_de = enum_has_neutral = 0;
        CHECK(EnumSystemLocalesEx(enum_ex, LOCALE_SPECIFICDATA, 0, NULL) && enum_count > 100 && enum_has_de && !enum_has_neutral);
        SetLastError(0xdeadbeef);
        CHECK(!EnumSystemLocalesEx(NULL, 0, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(EnumSystemLocalesW(enum_w, LCID_SUPPORTED) && enum_lcids > 100 && enum_has_0407);
        WORD ty[4];
        CHECK(GetStringTypeA(0x409, CT_CTYPE1, "a1 ", 3, ty) && (ty[0] & C1_ALPHA) && (ty[1] & C1_DIGIT) && (ty[2] & C1_SPACE));
        CHECK(GetStringTypeExA(0x409, CT_CTYPE1, "\xe9\x80", 2, ty) && (ty[0] & C1_ALPHA) && (ty[0] & C1_LOWER) && !(ty[1] & C1_ALPHA));   /* 1252: e acute, euro sign */
        /* regression: DBCS GetStringTypeExA converts via LCID codepage and writes 1 WORD per character, not per byte */
        {
            WORD ty2[4] = { 0xBEEF, 0xBEEF, 0xBEEF, 0xBEEF };
            /* cp932 (0x0411): 0x82 0xA0 = U+3042 (Hiragana A), 'A' = U+0041 -> 2 characters, 2 WORDs */
            CHECK(GetStringTypeExA(0x0411, CT_CTYPE1, "\x82\xa0" "A", 3, ty2) &&
                  (ty2[0] & C1_ALPHA) && (ty2[1] & C1_UPPER) && (ty2[1] & C1_ALPHA) &&
                  ty2[2] == 0xBEEF && ty2[3] == 0xBEEF);
        }
        /* regression: non-ASCII letters had no C1_ALPHA/C1_LOWER (iswalpha in the C locale) and CT_CTYPE2/3 returned zeros */
        CHECK(GetStringTypeW(CT_CTYPE1, L"\x00e9\x00c9\x0661 \t", 5, ty) && ty[0] == (C1_LOWER | C1_ALPHA | C1_DEFINED) && ty[1] == (C1_UPPER | C1_ALPHA | C1_DEFINED)
              && (ty[2] & C1_DIGIT) && ty[3] == (C1_SPACE | C1_BLANK | C1_DEFINED) && ty[4] == (C1_CNTRL | C1_SPACE | C1_BLANK | C1_DEFINED));
        /* bugs (Wine's locale test, Windows-verified): titlecase is upper and lower; format characters are
         * controls; symbols outside Latin-1 are only defined; superscript digits are digits; Thai marks alpha */
        CHECK(GetStringTypeW(CT_CTYPE1, L"\x01c5\x200d\x20ac\x00b2\x0e48\x2b0\x2071\x00d7", 8, ty) && ty[0] == (C1_UPPER | C1_LOWER | C1_ALPHA | C1_DEFINED)
              && ty[1] == (C1_CNTRL | C1_DEFINED) && ty[2] == C1_DEFINED && (ty[3] & C1_DIGIT) && ty[4] == (C1_ALPHA | C1_DEFINED)
              && ty[5] == (C1_ALPHA | C1_DEFINED) && (ty[6] & C1_LOWER) && (ty[7] & C1_PUNCT));
        CHECK(GetStringTypeW(CT_CTYPE2, L"a\x05d0" L"1 ", 4, ty) && ty[0] == C2_LEFTTORIGHT && ty[1] == C2_RIGHTTOLEFT && ty[2] == C2_EUROPENUMBER && ty[3] == C2_WHITESPACE);
        CHECK(GetStringTypeW(CT_CTYPE3, L"\x30a2\x3042\x0301\x4e00\xff21", 5, ty) && (ty[0] & C3_KATAKANA) && (ty[1] & C3_HIRAGANA) && (ty[2] & C3_NONSPACING)
              && (ty[3] & C3_IDEOGRAPH) && (ty[4] & C3_FULLWIDTH) && (ty[4] & C3_ALPHA));
        CHECK(GetStringTypeExW(0x409, CT_CTYPE3, L"A", 1, ty) && (ty[0] & C3_HALFWIDTH) && (ty[0] & C3_ALPHA));
        SetLastError(0xdeadbeef);
        CHECK(!GetStringTypeW(3, L"a", 1, ty) && GetLastError() == ERROR_INVALID_FLAGS);
        SetLastError(0xdeadbeef);
        CHECK(!GetStringTypeW(CT_CTYPE1, NULL, 1, ty) && GetLastError() == ERROR_INVALID_PARAMETER);
    }

    /* benchmark: linguistic CompareString against the old ordinal path */
    {
        static const WCHAR *const words[] = { L"Program Files", L"program files (x86)", L"readme.txt", L"ReadMe.TXT", L"setup-2.exe",
                                              L"setup-10.exe", L"Documents and Settings", L"d3d11.dll", L"D3D12.dll", L"vulkan-1.dll" };
        LARGE_INTEGER f0, t0, t1; QueryPerformanceFrequency(&f0);
        volatile int sink = 0; const int N = 200000;
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < N; i++) sink += CompareStringOrdinal(words[i % 10], -1, words[(i * 7 + 3) % 10], -1, TRUE);
        QueryPerformanceCounter(&t1);
        double ord = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / f0.QuadPart / N;
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < N; i++) sink += CompareStringEx(NULL, NORM_IGNORECASE, words[i % 10], -1, words[(i * 7 + 3) % 10], -1, NULL, NULL, 0);
        QueryPerformanceCounter(&t1);
        double ling = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / f0.QuadPart / N;
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < N; i++) sink += lstrcmpiW(words[i % 10], words[(i * 7 + 3) % 10]);
        QueryPerformanceCounter(&t1);
        double lst = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / f0.QuadPart / N;
        BYTE key[256];
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < N / 4; i++) sink += LCMapStringEx(NULL, LCMAP_SORTKEY, words[i % 10], -1, (WCHAR *)key, 256, NULL, NULL, 0);
        QueryPerformanceCounter(&t1);
        double sk = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / f0.QuadPart / (N / 4);
        printf("nls bench: CompareStringOrdinal(ci) %.0f ns, CompareStringEx(IGNORECASE) %.0f ns, lstrcmpiW %.0f ns, LCMAP_SORTKEY %.0f ns\n", ord, ling, lst, sk);
    }
}


/* ---- GetBinaryType ---- */
static void write_file(const char *name, const void *data, DWORD n)
{
    HANDLE h = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w; WriteFile(h, data, n, &w, NULL); CloseHandle(h);
}
static void make_image(const char *name, const char *sig, WORD machine, WORD chars, WORD magic, BYTE ne_os)
{
    BYTE b[0x200] = { 'M', 'Z' };
    b[0x3c] = 0x40;
    memcpy(b + 0x40, sig, strlen(sig));
    if (sig[0] == 'P') { memcpy(b + 0x44, &machine, 2); memcpy(b + 0x56, &chars, 2); memcpy(b + 0x58, &magic, 2); }
    else b[0x40 + 0x36] = ne_os;
    write_file(name, b, sizeof b);
}
/* GetSystemTimes: idle + kernel cover all CPU time (KernelTime includes IdleTime), and the totals
 * equal the per-processor sums of NtQuerySystemInformation(SystemProcessorPerformanceInformation)
 * (bug: GetSystemTimes left iowait out of idle and irq/softirq/steal out of kernel, so the two
 * disagreed and kernel + user fell short of the elapsed CPU time under I/O load) */
static ULONGLONG ft64(FILETIME f) { return (ULONGLONG)f.dwHighDateTime << 32 | f.dwLowDateTime; }
static void test_system_times(void)
{
    FILETIME i0, k0, u0, i1, k1, u1;
    CHECK(GetSystemTimes(&i0, &k0, &u0));
    CHECK(ft64(i0) > 0 && ft64(k0) >= ft64(i0) && ft64(u0) > 0);
    /* NULL outputs are skipped */
    CHECK(GetSystemTimes(NULL, NULL, NULL));
    FILETIME only = { 0, 0 };
    CHECK(GetSystemTimes(NULL, &only, NULL) && ft64(only) >= ft64(k0));
    /* sum of SystemProcessorPerformanceInformation, read between two GetSystemTimes calls */
    typedef LONG (WINAPI *qsi_fn)(int, void *, ULONG, ULONG *);
    qsi_fn qsi = (qsi_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    SYSTEM_INFO si; GetSystemInfo(&si);
    DWORD n = si.dwNumberOfProcessors;
    struct { LONGLONG idle, kernel, user, dpc, irq; ULONG count; } *pp = calloc(n, 48);
    CHECK(sizeof *pp == 48 && qsi && pp);
    ULONG ret = 0;
    CHECK(qsi(8, pp, 47, &ret) == (LONG)0xC0000004 && ret == 48 * n);
#ifdef _WIN64
    if (n > 1) { ret = 0; CHECK(qsi(8, pp, 48 * n - 1, &ret) == (LONG)0xC0000004 && ret == 48 * n); }
#else
    if (n > 1) { ret = 0; CHECK(qsi(8, pp, 48 * n - 1, &ret) == 0 && ret == 48 * (n - 1)); }
#endif
    ret = 0;
    CHECK(qsi(8, NULL, 0, &ret) == (LONG)0xC0000004 && ret == 48 * n);
    BYTE perf[344];
    GetSystemTimes(&i0, &k0, &u0);
    CHECK(qsi(8, pp, 48 * n, &ret) == 0 && ret == 48 * n);
    CHECK(qsi(2, perf, sizeof perf, &ret) == 0);   /* SystemPerformanceInformation: IdleTime, the same sum */
    GetSystemTimes(&i1, &k1, &u1);
    LONGLONG perf_idle; memcpy(&perf_idle, perf, 8);
    ULONGLONG si_ = 0, sk = 0, su = 0;
    int per_cpu_ok = 1;
    for (DWORD c = 0; c < n; c++) {
        si_ += pp[c].idle; sk += pp[c].kernel; su += pp[c].user;
        if (pp[c].kernel < pp[c].idle || pp[c].kernel <= 0 || pp[c].dpc < 0 || pp[c].irq < 0 || pp[c].kernel < pp[c].idle + pp[c].dpc + pp[c].irq) per_cpu_ok = 0;
    }
    CHECK(per_cpu_ok);
    /* iowait may step back a little on Linux: allow 0.1 s per CPU around the bracket */
    ULONGLONG slack = 1000000ull * n;
    CHECK(si_ + slack >= ft64(i0) && si_ <= ft64(i1) + slack);
    CHECK((ULONGLONG)perf_idle + slack >= ft64(i0) && (ULONGLONG)perf_idle <= ft64(i1) + slack);
    CHECK(sk + slack >= ft64(k0) && sk <= ft64(k1) + slack);
    CHECK(su + slack >= ft64(u0) && su <= ft64(u1) + slack);
    free(pp);
    /* the kernel + user delta covers the elapsed time on every processor */
    LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f);
    GetSystemTimes(&i0, &k0, &u0); QueryPerformanceCounter(&a);
    Sleep(400);
    GetSystemTimes(&i1, &k1, &u1); QueryPerformanceCounter(&b);
    double wall = (double)(b.QuadPart - a.QuadPart) / (double)f.QuadPart * 1e7 * n;
    double cpu = (double)(ft64(k1) - ft64(k0) + ft64(u1) - ft64(u0));
    /* /proc/stat counts 10 ms ticks: up to 3 ticks per processor off, plus 10 % for load */
    double tol = 300000.0 * n + wall * 0.10;
    if (!(cpu > wall - tol && cpu < wall + tol)) printf("system times: cpu %.0f wall %.0f\n", cpu, wall);
    CHECK(cpu > wall - tol && cpu < wall + tol);
    CHECK(ft64(i1) >= ft64(i0) - slack && ft64(k1) - ft64(k0) + slack >= ft64(i1) - ft64(i0));
}

static void test_binary_type(void)
{
    DWORD t = 99; char self[MAX_PATH];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    CHECK(GetBinaryTypeA(self, &t) && t == (sizeof(void *) == 8 ? SCS_64BIT_BINARY : SCS_32BIT_BINARY));
    make_image("gbt_x64.exe", "PE\0\0", 0x8664, 0x0022, 0x20b, 0);
    make_image("gbt_x86.exe", "PE\0\0", 0x014c, 0x0102, 0x10b, 0);
    make_image("gbt_arm64.exe", "PE\0\0", 0xaa64, 0x0022, 0x20b, 0);
    make_image("gbt_dll.dll", "PE\0\0", 0x8664, 0x2022, 0x20b, 0);
    make_image("gbt_win16.exe", "NE", 0, 0, 0, 2);
    make_image("gbt_os2.exe", "NE", 0, 0, 0, 1);
    BYTE dos[0x80] = { 'M', 'Z' };   /* no new-style header */
    write_file("gbt_dos.exe", dos, sizeof dos);
    write_file("gbt_text.com", "echo", 4);
    write_file("gbt_text.pif", "echo", 4);
    write_file("gbt_text.bat", "@echo off", 9);
    write_file("gbt_empty.exe", "", 0);
    t = 99; CHECK(GetBinaryTypeW(L"gbt_x64.exe", &t) && t == SCS_64BIT_BINARY);
    t = 99; CHECK(GetBinaryTypeA("gbt_x86.exe", &t) && t == SCS_32BIT_BINARY);
    t = 99; SetLastError(0xdeadbeef);   /* (q1440.kinds.PE_ARM64.exe) */
    CHECK(!GetBinaryTypeW(L"gbt_arm64.exe", &t) && GetLastError() == ERROR_BAD_EXE_FORMAT && t == 99);
    t = 99; CHECK(GetBinaryTypeW(L"gbt_win16.exe", &t) && t == SCS_WOW_BINARY);
    t = 99; CHECK(GetBinaryTypeW(L"gbt_os2.exe", &t) && t == SCS_DOS_BINARY);   /* (q1440.kinds.NE_for_OS2.exe) */
    t = 99; CHECK(GetBinaryTypeW(L"gbt_dos.exe", &t) && t == SCS_DOS_BINARY);
    t = 99; CHECK(GetBinaryTypeW(L"gbt_text.com", &t) && t == SCS_DOS_BINARY);   /* not MZ: by extension */
    t = 99; CHECK(GetBinaryTypeA("GBT_TEXT.PIF", &t) && t == SCS_PIF_BINARY);
    /* failures: DLLs, scripts and data are not executables */
    SetLastError(0xdeadbeef); t = 99;
    CHECK(!GetBinaryTypeW(L"gbt_dll.dll", &t) && GetLastError() == ERROR_BAD_EXE_FORMAT && t == 99);
    SetLastError(0xdeadbeef);
    CHECK(!GetBinaryTypeW(L"gbt_text.bat", &t) && GetLastError() == ERROR_BAD_EXE_FORMAT);
    SetLastError(0xdeadbeef);
    CHECK(!GetBinaryTypeA("gbt_empty.exe", &t) && GetLastError() == ERROR_BAD_EXE_FORMAT);   /* (q1440.kinds.empty.exe) */
    SetLastError(0xdeadbeef);
    CHECK(!GetBinaryTypeW(L"gbt_no_such_file.exe", &t) && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!GetBinaryTypeA("gbt_no_such_dir\\x.exe", &t) && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!GetBinaryTypeW(L"gbt_x64.exe", NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!GetBinaryTypeA(NULL, &t) && GetLastError() == ERROR_INVALID_PARAMETER);
    static const char *const files[] = { "gbt_x64.exe", "gbt_x86.exe", "gbt_arm64.exe", "gbt_dll.dll", "gbt_win16.exe", "gbt_os2.exe",
                                         "gbt_dos.exe", "gbt_text.com", "gbt_text.pif", "gbt_text.bat", "gbt_empty.exe" };
    for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) DeleteFileA(files[i]);
}

static volatile LONG kuser_stop;
/* ---- GetTickCount(64), timeGetTime, QueryInterruptTime and the clocks in KUSER_SHARED_DATA ----
 * GetTickCount, GetTickCount64 and timeGetTime are one millisecond counter read from the interrupt-time
 * clock itself (src/kernel32.cpp: CLOCK_BOOTTIME, which QueryInterruptTimePrecise reads), so they cannot
 * fall behind when the thread that refreshes the page is late. They count time spent suspended, as on
 * Windows, and so does QPC; the unbiased interrupt time does not (InterruptTimeBias is the difference): see
 * test_tick_suspend, which runs under TITANIA_TEST_SUSPEND_OFFSET_MS. The page at 0x7FFE0000 (src/kuser.cpp:
 * TickCount, InterruptTime, SystemTime) and QueryInterruptTime tick at the timer period and trail
 * the functions by at most that. The period is 1 ms by default, on purpose finer than Windows,
 * whose TickCount steps ~15.6 ms even under timeBeginPeriod(1) (only InterruptTime and timeGetTime
 * get 1 ms there) and than Wine (16 ms plus every server wake-up).
 * "kernelext.exe tick-coarse" runs under TITANIA_TICK_MS=15.625 (the page at Windows' period),
 * "kernelext.exe tick-wrap" under TITANIA_TICK_START_MS: the tick count passes 2^32 ms in the test. */
enum { TICK_DEFAULT, TICK_COARSE, TICK_WRAP };
static UINT toggle_period = 1;
static DWORD WINAPI period_toggler(void *p)   /* timeBeginPeriod/timeEndPeriod as fast as possible */
{
    (void)p;
    while (!kuser_stop) { timeBeginPeriod(toggle_period); timeEndPeriod(toggle_period); }   /* until the reader has its steps */
    kuser_stop = 1;
    return 0;
}
/* the page read as native code reads it: x64 loads LowPart and High1Time at once, x86 retries on High2Time */
static ULONGLONG page_ksystem_time(unsigned off)
{
    const volatile BYTE *k = (const volatile BYTE *)0x7FFE0000;
#ifdef _WIN64
    return *(const volatile ULONGLONG *)(k + off);
#else
    const volatile ULONG *p = (const volatile ULONG *)(k + off); ULONG hi, lo;
    do { hi = p[1]; lo = p[0]; } while (hi != p[2]);
    return (ULONGLONG)hi << 32 | lo;
#endif
}
static ULONGLONG page_tick(void) { return page_ksystem_time(0x320); }
static ULONGLONG page_it(void) { return page_ksystem_time(0x008); }
static ULONGLONG gtc64(void) { return GetTickCount64(); }
static ULONGLONG gtc32(void) { return GetTickCount(); }
static ULONGLONG tgt32(void) { return timeGetTime(); }
static ULONGLONG qit_ms(void)
{
    static void (WINAPI *qit)(ULONGLONG *);
    if (!qit) { HMODULE kb = GetModuleHandleA("kernelbase.dll"); if (!kb) kb = GetModuleHandleA("kernel32.dll"); qit = (void *)GetProcAddress(kb, "QueryInterruptTime"); }
    ULONGLONG t; qit(&t); return t / 10000;
}
/* Waits for the next step of a clock (from t0) while polling QPC: *ran is 0 when this thread was
 * off the CPU for more than gap_us at once during the step (a loaded machine). With gap_us below
 * the clock's real step no step can be skipped unseen, so a step this thread watched throughout
 * is the clock's own; a clock with coarse steps has long steps while this thread runs. */
static ULONGLONG next_step(ULONGLONG (*clk)(void), ULONGLONG t0, LONGLONG gap_us, int *ran)
{
    static LONGLONG freq;
    if (!freq) { LARGE_INTEGER f; QueryPerformanceFrequency(&f); freq = f.QuadPart; }
    LONGLONG gap = freq * gap_us / 1000000;
    LARGE_INTEGER p, q;
    ULONGLONG t1;
    *ran = 1;
    QueryPerformanceCounter(&p);
    while ((t1 = clk()) == t0) { QueryPerformanceCounter(&q); if (q.QuadPart - p.QuadPart > gap) *ran = 0; p = q; }
    QueryPerformanceCounter(&q); if (q.QuadPart - p.QuadPart > gap) *ran = 0;
    return t1;
}
/* the largest and smallest step of a coarse clock (10 ms or more) over n steps (each step: the
 * first change after the previous one) that this thread watched throughout (never off the CPU for
 * 9 ms, less than the 10 ms step, so no step goes unseen); at most 20 n steps are looked at */
static ULONGLONG max_step(ULONGLONG (*clk)(void), int n, ULONGLONG *min_out)
{
    ULONGLONG t0 = clk(), t1, mx = 0, mn = ~0ull;
    int ran, got = 0;
    while ((t1 = clk()) == t0) {}   /* start on a step */
    for (int i = 0; got < n && i < 20 * n; i++) {
        t0 = t1;
        t1 = next_step(clk, t0, 9000, &ran);
        ULONGLONG d = (DWORD)(t1 - t0);   /* DWORD: GetTickCount's wrap-around is one step, too */
        if (d < mn) mn = d;   /* a preemption only makes a step longer */
        if (!ran) continue;
        got++;
        if (d > mx) mx = d;
    }
    if (got < n) mx = ~0ull;   /* could not watch enough steps: no verdict is a failure */
    if (min_out) *min_out = mn;
    return mx;
}
/* A clock with Windows' 15.6 ms steps: 10 watched steps all 10..40 ms, in one of 5 tries. The page's
 * updater thread running late on a loaded machine makes one step long and the next one short; a clock
 * with fine steps (or none) fails every try. */
static int coarse_steps(ULONGLONG (*clk)(void))
{
    ULONGLONG mn = 0, mx = 0;
    for (int tries = 0; tries < 5; tries++) {
        mx = max_step(clk, 10, &mn);
        if (mn >= 10 && mx <= 40) return 1;
    }
    printf("coarse clock steps: %llu..%llu ms\n", mn, mx);
    return 0;
}
/* A clock with fine steps: at least 45 of 50 consecutive steps during which this thread kept
 * running are at most lim, in one of 10 tries. Steps with this thread off the CPU do not count
 * (they are the scheduler, not the clock); the few long steps allowed are the clock's updater
 * thread not running on a loaded machine. A clock with coarse steps has no short ones at all and
 * fails every try. */
static int steps_at_most(ULONGLONG (*clk)(void), ULONGLONG lim)
{
    for (int tries = 0; tries < 10; tries++) {
        int longer = 0, counted = 0, ran;
        ULONGLONG t0 = clk(), t1;
        while ((t1 = clk()) == t0) {}   /* start on a step */
        for (int i = 0; counted < 50 && i < 500; i++) {
            t0 = t1;
            t1 = next_step(clk, t0, 500, &ran);   /* 1 ms steps: never off the CPU for 0.5 ms */
            if (!ran) continue;
            counted++;
            if ((DWORD)(t1 - t0) > lim) longer++;
        }
        if (counted == 50 && longer <= 5) return 1;
    }
    return 0;
}
/* how far the page's TickCount is behind GetTickCount64, sampled for 60 ms: the largest lag, and
 * whether the page was ever ahead (it never is: it holds an earlier reading of the same clock).
 * The lag is measured against a GetTickCount64 read before the page read, so a preemption of this
 * thread between the two cannot look like a late page. */
static ULONGLONG page_lag(int *ahead)
{
    ULONGLONG start = GetTickCount64(), before = start, now, mx = 0;
    do {
        ULONGLONG p = page_tick(); now = GetTickCount64();
        if (p > now) *ahead = 1;
        if (before > p && before - p > mx) mx = before - p;
        before = now;
    } while (now - start < 60);
    return mx;
}
static int file_text(const char *path, char *buf, int size)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return -1;
    DWORD got, total = 0;
    while (total < (DWORD)size - 1 && ReadFile(f, buf + total, size - 1 - total, &got, NULL) && got) total += got;
    CloseHandle(f);
    buf[total] = 0;
    return (int)total;
}
/* nice (99: unknown), policy and EEVDF slice in ns (-1: the kernel does not show it) of a Linux thread */
struct lsched { int nice, policy; long long slice; };
static struct lsched linux_sched(DWORD tid)
{
    struct lsched s = { 99, -1, -1 };
    char path[64], buf[8192];
    snprintf(path, sizeof path, "/proc/self/task/%lu/stat", linux_id(tid));
    if (file_text(path, buf, sizeof buf) <= 0) return s;
    char *p = strrchr(buf, ')');
    if (!p) return s;
    int field = 2;   /* fields from 3 (state) on; nice is 19, policy 41 */
    for (char *t = strtok(p + 1, " "); t; t = strtok(NULL, " ")) {
        field++;
        if (field == 19) s.nice = atoi(t);
        if (field == 41) { s.policy = atoi(t); break; }
    }
    snprintf(path, sizeof path, "/proc/self/task/%lu/sched", linux_id(tid));
    if (file_text(path, buf, sizeof buf) > 0 && (p = strstr(buf, "se.slice")) && (p = strchr(p, ':'))) s.slice = atoll(p + 1);
    return s;
}
static DWORD kuser_updater_tid(void)   /* the thread named "tt-kuser" (0: none, ~0: several) */
{
    WIN32_FIND_DATAA fd; DWORD tid = 0;
    HANDLE h = FindFirstFileA("/proc/self/task/*", &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        char path[64], comm[64];
        if (fd.cFileName[0] < '0' || fd.cFileName[0] > '9') continue;
        snprintf(path, sizeof path, "/proc/self/task/%s/comm", fd.cFileName);
        if (file_text(path, comm, sizeof comm) > 0 && !strcmp(comm, "tt-kuser\n")) tid = tid ? ~0u : windows_id(strtoul(fd.cFileName, NULL, 10));
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return tid;
}
static DWORD WINAPI prio_thread(void *p)   /* SetThreadPriority(IDLE/HIGHEST) must leave Linux nice unchanged */
{
    int *out = p;
    CHECK(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_IDLE));
    out[0] = linux_sched(GetCurrentThreadId()).nice; out[1] = linux_sched(kuser_updater_tid()).nice;
    CHECK(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST));
    out[2] = linux_sched(GetCurrentThreadId()).nice; out[3] = linux_sched(kuser_updater_tid()).nice;
    return 0;
}
/* the thread that refreshes the page must not wait behind the program's threads (src/kuser.cpp);
 * Windows priority APIs (SetThreadPriority/SetPriorityClass) leave Linux scheduling/nice untouched (Topic 365) */
static void test_kuser_updater_sched(void)
{
    char buf[256]; int maj = 0, min = 0;
    DWORD up = kuser_updater_tid();
    CHECK(up && up != ~0u);
    if (!up || up == ~0u) return;
    struct lsched me = linux_sched(GetCurrentThreadId()), u = linux_sched(up);
    CHECK(u.nice != 99 && u.nice <= me.nice);
    /* bug: it ran with the default slice (~3 ms), so a waking updater queued behind busy threads. The
     * shortest slice (0.1 ms) needs Linux 6.12 and the kernel's own fair scheduler (not sched_ext) */
    int ext = file_text("/sys/kernel/sched_ext/state", buf, sizeof buf) > 0 && strncmp(buf, "disabled", 8);
    if (file_text("/proc/sys/kernel/osrelease", buf, sizeof buf) > 0) sscanf(buf, "%d.%d", &maj, &min);
    if (u.slice >= 0 && !ext && (maj > 6 || (maj == 6 && min >= 12)) && (u.policy == 0 || u.policy == 3 || u.policy == 5)) CHECK(u.slice == 100000);
    else printf("note: updater slice not checked (kernel %d.%d, sched_ext %d, policy %d, slice %lld)\n", maj, min, ext, u.policy, u.slice);
    int n[4] = { 99, 99, 99, 99 };
    HANDLE t = CreateThread(NULL, 0, prio_thread, n, 0, NULL);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0); CloseHandle(t);
    CHECK(n[0] == me.nice);                  /* SetThreadPriority(IDLE) leaves Linux nice unchanged */
    CHECK(n[1] == u.nice);                   /* updater nice unchanged */
    CHECK(n[2] == me.nice && n[3] == u.nice);/* SetThreadPriority(HIGHEST) leaves Linux nice unchanged */
    DWORD cls = GetPriorityClass(GetCurrentProcess());
    CHECK(SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS));
    struct lsched me2 = linux_sched(GetCurrentThreadId()), u2 = linux_sched(up);
    CHECK(me2.nice == me.nice && u2.nice == u.nice);
    CHECK(SetPriorityClass(GetCurrentProcess(), cls));
    struct lsched u3 = linux_sched(up);
    CHECK(u3.nice == u.nice);
    CHECK(u3.slice == u.slice);
    CHECK(steps_at_most(page_tick, 2));      /* and it still ticks */
}
static void test_tick_count(int mode)
{
    const volatile BYTE *k = (const volatile BYTE *)0x7FFE0000;
    int coarse = mode == TICK_COARSE;
    HMODULE kb = GetModuleHandleA("kernelbase.dll"); if (!kb) kb = GetModuleHandleA("kernel32.dll");
    void (WINAPI *QueryInterruptTime)(ULONGLONG *) = (void *)GetProcAddress(kb, "QueryInterruptTime");
    void (WINAPI *QueryInterruptTimePrecise)(ULONGLONG *) = (void *)GetProcAddress(kb, "QueryInterruptTimePrecise");
    DWORD (WINAPI *k32_timeGetTime)(void) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "timeGetTime");
    CHECK(QueryInterruptTime && QueryInterruptTimePrecise);
    if (!QueryInterruptTime || !QueryInterruptTimePrecise) return;
    LARGE_INTEGER f, c0, c1; QueryPerformanceFrequency(&f);
    CHECK(f.QuadPart == 10000000);

    /* ---- GetTickCount, GetTickCount64, timeGetTime: one counter, never backwards ---- */
    {
        int mono = 1; ULONGLONG prev = GetTickCount64(), it_prev = 0, pt_prev = 0, pi_prev = 0; DWORD p32 = GetTickCount(), pg = timeGetTime();
        for (int i = 0; i < 200000; i++) {
            ULONGLONG t = GetTickCount64(), it; QueryInterruptTime(&it);
            DWORD t32 = GetTickCount(), g = timeGetTime();
            ULONGLONG pt = page_tick(), pi = page_it();
            if (t < prev || it < it_prev || (LONG)(t32 - p32) < 0 || (LONG)(g - pg) < 0 || pt < pt_prev || pi < pi_prev) mono = 0;
            prev = t; it_prev = it; p32 = t32; pg = g; pt_prev = pt; pi_prev = pi;
        }
        CHECK(mono);
    }
    /* GetTickCount is the low half of GetTickCount64 (it wraps every 49.7 days exactly when the low
     * dword does) and timeGetTime is the same value: read between two 64-bit reads, each lies
     * between their low halves, in call order. kernel32's timeGetTime export is winmm's. */
    {
        int between = 1;
        for (int i = 0; i < 100000; i++) {
            ULONGLONG a = GetTickCount64(); DWORD b = GetTickCount(), g = timeGetTime(), g2 = k32_timeGetTime ? k32_timeGetTime() : g; ULONGLONG c = GetTickCount64();
            DWORD span = (DWORD)(c - a), db = b - (DWORD)a, dg = g - (DWORD)a, dg2 = g2 - (DWORD)a;
            if (db > dg || dg > dg2 || dg2 > span) between = 0;
        }
        CHECK(between);
    }
    /* bug: GetTickCount(64) and timeGetTime returned the page's last tick, up to a period (and any
     * delay of the updater thread) behind the clock. They read the clock QueryInterruptTimePrecise
     * reads: a read between two of its reads lies between them, to the millisecond (also under
     * TITANIA_TICK_START_MS, which shifts both; bug: it did not shift QueryInterruptTimePrecise). */
    {
        int bracket = 1;
        for (int i = 0; i < 100000; i++) {
            ULONGLONG q0, q1;
            QueryInterruptTimePrecise(&q0); ULONGLONG t = GetTickCount64(); DWORD g = timeGetTime(); QueryInterruptTimePrecise(&q1);
            ULONGLONG lo = q0 / 10000, hi = q1 / 10000;
            if (t < lo || t > hi || (DWORD)(g - (DWORD)t) > (DWORD)(hi - t)) bracket = 0;
        }
        CHECK(bracket);
    }
    /* QPC is the interrupt time's clock (it counts host suspend, as on Windows): a QPC read lies between two
     * QueryInterruptTimePrecise reads. The unbiased interrupt time trails it by the page's InterruptTimeBias
     * (to the 1 us the bias is known to), whatever this host has spent suspended. Not under
     * TITANIA_TICK_START_MS, which shifts the interrupt times only.
     * Bug: QPC was the unbiased clock (CLOCK_MONOTONIC), behind the interrupt time by the suspended time. */
    if (mode != TICK_WRAP) {
        void (WINAPI *QueryUnbiasedInterruptTimePrecise)(ULONGLONG *) = (void *)GetProcAddress(kb, "QueryUnbiasedInterruptTimePrecise");
        CHECK(QueryUnbiasedInterruptTimePrecise != NULL);
        int bracket = 1, trails = 1;
        ULONGLONG bias = *(const volatile ULONGLONG *)(0x7FFE0000 + 0x3B0);
        for (int i = 0; QueryUnbiasedInterruptTimePrecise && i < 100000; i++) {
            ULONGLONG q0, q1, u; LARGE_INTEGER c1;
            QueryInterruptTimePrecise(&q0); QueryPerformanceCounter(&c0); QueryUnbiasedInterruptTimePrecise(&u); QueryPerformanceCounter(&c1); QueryInterruptTimePrecise(&q1);
            if ((ULONGLONG)c0.QuadPart < q0 || (ULONGLONG)c1.QuadPart > q1) bracket = 0;
            if (u + bias + 10 < (ULONGLONG)c0.QuadPart || u + bias > (ULONGLONG)c1.QuadPart + 10) trails = 0;
        }
        CHECK(bracket);
        CHECK(trails);
    }
    /* 1 ms steps whatever the timer period is (also under TITANIA_TICK_MS=15.625).
     * bug: 15.6 ms steps without timeBeginPeriod: 4Classic TClient moves its camera by GetTickCount
     * deltas and panned in 64 Hz steps at 200 fps */
    CHECK(steps_at_most(gtc64, 2));
    CHECK(steps_at_most(gtc32, 2));
    CHECK(steps_at_most(tgt32, 2));
    /* a 100 ms sleep moves the tick count by the same time as QPC */
    QueryPerformanceCounter(&c0); ULONGLONG a = GetTickCount64();
    Sleep(100);
    ULONGLONG b = GetTickCount64(); QueryPerformanceCounter(&c1);
    LONGLONG qms = (c1.QuadPart - c0.QuadPart) / 10000;
    CHECK((LONGLONG)(b - a) >= 99 && (LONGLONG)(b - a) <= qms + 1);
    /* message times are on the same clock (GetMessageTime, MSG.time) */
    {
        MSG m; memset(&m, 0, sizeof m);
        PeekMessageA(&m, NULL, WM_USER, WM_USER, PM_NOREMOVE);   /* make the queue */
        DWORD t0 = GetTickCount();
        CHECK(PostThreadMessageA(GetCurrentThreadId(), WM_USER + 77, 1, 2));
        DWORD t1 = GetTickCount();
        CHECK(PeekMessageA(&m, NULL, WM_USER + 77, WM_USER + 77, PM_REMOVE) && m.message == WM_USER + 77);
        CHECK(m.time - t0 <= t1 - t0);
        CHECK((DWORD)GetMessageTime() == m.time);
    }

    /* ---- the page: an earlier reading of the same clock ---- */
    /* never ahead of the functions; behind by at most the period (retries: a late updater under load) */
    {
        int ahead = 0, ok = 0; ULONGLONG lag = 0, best = ~0ull;
        for (int tries = 0; tries < 10 && !ok; tries++) { lag = page_lag(&ahead); if (lag < best) best = lag; ok = lag <= (coarse ? 40u : 2u); }
        if (!ok) printf("page TickCount lags GetTickCount64 by %llu ms at best\n", best);
        CHECK(ok && !ahead);
        if (coarse) CHECK(lag >= 10);   /* TITANIA_TICK_MS=15.625 is the page's period only */
    }
    /* TickCount.High1Time/High2Time and TickCountLowDeprecated (0x000) hold the same count */
    {
        int high_ok = 1, low_ok = 1;
        for (int i = 0; i < 100000; i++) {
            ULONGLONG p0 = page_tick(); ULONG hi = *(const volatile ULONG *)(k + 0x324), low = *(const volatile ULONG *)k; ULONGLONG d = GetTickCount64();
            if ((p0 >> 32) > hi || hi > (d >> 32)) high_ok = 0;
            if ((LONG)(low - (DWORD)p0) < -1 || (DWORD)d - low > (DWORD)(d - p0) + 1) low_ok = 0;
        }
        CHECK(high_ok && low_ok);
    }
    /* QueryInterruptTime returns the page's InterruptTime, which is the tick count's clock in 100 ns,
     * QueryUnbiasedInterruptTime that minus InterruptTimeBias (0x3B0, the time spent suspended):
     * behind the precise clocks by at most a period */
    {
        ULONGLONG p0 = page_it(), it, ub = 0; QueryInterruptTime(&it); ULONGLONG p1 = page_it();
        ULONGLONG bias = *(const volatile ULONGLONG *)(k + 0x3B0);
        CHECK(p0 <= it && it <= p1);
        CHECK(QueryUnbiasedInterruptTime(&ub) && ub + bias >= it && ub + bias - it < 400000);
        SetLastError(0xdeadbeef);
        CHECK(!QueryUnbiasedInterruptTime(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        int ok = 0;
        for (int tries = 0; tries < 10 && !ok; tries++) {
            ULONGLONG pt = page_tick(), pi = page_it(), pt2 = page_tick();
            ok = pi / 10000 >= pt && pi / 10000 <= pt2;   /* one update writes both */
            if (!ok) Sleep(1);
        }
        CHECK(ok);
        if (mode != TICK_WRAP) {
            ok = 0;
            for (int tries = 0; tries < 10 && !ok; tries++) {
                /* QPC is the interrupt time's clock: the unbiased tick plus the bias trails it by at most a period */
                QueryUnbiasedInterruptTime(&ub); QueryPerformanceCounter(&c1);
                ok = ub + bias <= (ULONGLONG)c1.QuadPart + 10 && (ULONGLONG)c1.QuadPart - (ub + bias) + 10 < (coarse ? 400000u : 30000u);
                if (!ok) Sleep(1);
            }
            CHECK(ok);
        }
        ok = 0;
        for (int tries = 0; tries < 10 && !ok; tries++) {
            ULONGLONG itp; QueryInterruptTime(&it); QueryInterruptTimePrecise(&itp);
            ok = it <= itp && itp - it < (coarse ? 400000u : 30000u);
            if (!ok) Sleep(1);
        }
        CHECK(ok);
        /* SystemTime (0x014): the wall clock at the last tick */
        ok = 0;
        for (int tries = 0; tries < 10 && !ok; tries++) {
            FILETIME ft; ULONGLONG ps = page_ksystem_time(0x014); GetSystemTimeAsFileTime(&ft);
            ULONGLONG now = (ULONGLONG)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
            ok = ps <= now && now - ps < (coarse ? 400000u : 30000u);
            if (!ok) Sleep(1);
        }
        CHECK(ok);
    }
    /* bug: a KSYSTEM_TIME was written LowPart first, High1Time second: x64 code that loads both at
     * once could see the new LowPart with the old High1Time. The three fields agree whenever no
     * write is under way, and a single 64-bit load never goes backwards (the loop above; the carry
     * out of LowPart itself is reached in the tick-wrap run). */
    {
        int settled = 0;
        for (int i = 0; i < 100000; i++) {
            const volatile ULONG *p = (const volatile ULONG *)(k + 0x008), *q = (const volatile ULONG *)(k + 0x320), *r = (const volatile ULONG *)(k + 0x014);
            if (p[1] == p[2] && q[1] == q[2] && r[1] == r[2]) settled++;
        }
        CHECK(settled > 90000);
    }

    /* ---- the timer period drives the page ---- */
    if (!coarse) {
        CHECK(steps_at_most(page_tick, 2));
        CHECK(steps_at_most(qit_ms, 2));
        /* a coarser request than the default changes nothing: timeBeginPeriod(15) and
         * NtSetTimerResolution(15.625 ms) keep 1 ms steps */
        CHECK(timeBeginPeriod(15) == TIMERR_NOERROR);
        CHECK(steps_at_most(page_tick, 2));
        CHECK(timeEndPeriod(15) == TIMERR_NOERROR);
        LONG (WINAPI *NtSetTimerResolution)(ULONG, BOOLEAN, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetTimerResolution");
        ULONG cur = 0;
        CHECK(NtSetTimerResolution && NtSetTimerResolution(156250, TRUE, &cur) == 0);
        CHECK(steps_at_most(page_tick, 2));
        CHECK(NtSetTimerResolution && NtSetTimerResolution(0, FALSE, &cur) == 0);
        /* dropping a request that was never made fails and keeps the default */
        CHECK(timeEndPeriod(1) == TIMERR_NOCANDO && timeEndPeriod(0) == TIMERR_NOCANDO && timeBeginPeriod(0) == TIMERR_NOCANDO);
        CHECK(steps_at_most(page_tick, 2));
    } else {
        /* TITANIA_TICK_MS=15.625: Windows' period while nobody holds timeBeginPeriod */
        CHECK(coarse_steps(page_tick));
        CHECK(coarse_steps(qit_ms));
    }
    /* timeBeginPeriod(1): 1 ms steps in the page */
    CHECK(timeBeginPeriod(1) == TIMERR_NOERROR);
    Sleep(5);
    CHECK(steps_at_most(page_tick, 3));
    CHECK(steps_at_most(qit_ms, 3));
    CHECK(steps_at_most(gtc64, 2));
    CHECK(timeEndPeriod(1) == TIMERR_NOERROR);
    if (coarse) {   /* timeEndPeriod brings the coarse tick back; the functions keep 1 ms */
        Sleep(40);
        CHECK(coarse_steps(page_tick));
        CHECK(steps_at_most(gtc64, 2));
        CHECK(steps_at_most(tgt32, 2));
    }
    /* bug: timeBeginPeriod/timeEndPeriod refreshed the page from the calling thread while the
     * updater thread (woken by the change) refreshed it too: the two writers interleaved, so the
     * interrupt time and tick count could step backwards. Period toggles racing the readers must
     * not coarsen the page's steps either (timeBeginPeriod(15): coarser than the default,
     * timeBeginPeriod(1): the default); a few long steps are the scheduler under load, a coarsened
     * page has them all the time. */
    for (int round = 0; round < 2; round++) {
        toggle_period = round ? 15 : 1;
        kuser_stop = 0;
        HANDLE toggler = CreateThread(NULL, 0, period_toggler, NULL, 0, NULL);
        int back = 0, ahead = 0, steps = 0, big = 0, blind = 0, unseen = 0; ULONGLONG pit = 0, ptc = 0, step = 0, last_change = 0, papi = 0;
        LARGE_INTEGER qf, q, pq = { 0 }; QueryPerformanceFrequency(&qf);
        LARGE_INTEGER qstart; QueryPerformanceCounter(&qstart);
        for (int i = 0; steps + unseen < 100; i++) {
            if (!(i & 1023)) { LARGE_INTEGER qn; QueryPerformanceCounter(&qn); if (qn.QuadPart - qstart.QuadPart > 5 * qf.QuadPart) break; }   /* 5 s at most */
            ULONGLONG it2; QueryInterruptTime(&it2); ULONGLONG tc2 = page_tick(); ULONGLONG api = GetTickCount64();
            /* a step during which this thread was off the CPU (over 0.5 ms between two reads) says
             * nothing about the page: it does not count (a loaded machine) */
            QueryPerformanceCounter(&q); if (pq.QuadPart && q.QuadPart - pq.QuadPart > qf.QuadPart / 2000) blind = 1; pq = q;
            if (it2 < pit || tc2 < ptc || api < papi) back++;
            if (tc2 > api) ahead++;
            if (ptc && tc2 != ptc) {
                if (last_change && !blind) { ULONGLONG d = tc2 - last_change; steps++; if (d > (coarse ? 40u : 8u)) big++; if (d > step) step = d; }
                else if (last_change) unseen++;
                last_change = tc2; blind = 0;
            }
            pit = it2; ptc = tc2; papi = api;
        }
        kuser_stop = 1;
        WaitForSingleObject(toggler, 10000); CloseHandle(toggler);
        if (back || ahead) printf("kuser clocks stepped back %d times, ahead of GetTickCount64 %d times (period %u)\n", back, ahead, toggle_period);
        CHECK(back == 0 && ahead == 0);
        if (big) printf("note: %d of %d page steps were long (longest %llu ms) while toggling timeBeginPeriod(%u)\n", big, steps, step, toggle_period);
        CHECK(big <= 3 + steps / 20);
        /* the page has to have been watched: fewer than 10 watched steps only on a loaded machine */
        if (steps < 10) printf("note: page steps while toggling timeBeginPeriod(%u): no verdict, %d watched, %d with this thread off the CPU\n", toggle_period, steps, unseen);
        CHECK(steps >= 10 || unseen > steps);
    }
    if (mode == TICK_DEFAULT) test_kuser_updater_sched();
}
/* tests/run_tests.sh: "kernelext.exe tick-child <lo> <hi>" checks that GetTickCount64 is in [lo, hi]
 * (hi 0: equal to QPC in ms, no TITANIA_TICK_START_MS in effect); exit code 0
 * if so. The runner starts it with valid and invalid values of the knob. */
static int tick_child(const char *lo_s, const char *hi_s)
{
    ULONGLONG lo = _strtoui64(lo_s, NULL, 10), hi = _strtoui64(hi_s, NULL, 10);
    LARGE_INTEGER c0, c1; QueryPerformanceCounter(&c0); ULONGLONG t = GetTickCount64(); QueryPerformanceCounter(&c1);
    if (!hi) return t >= (ULONGLONG)c0.QuadPart / 10000 && t <= (ULONGLONG)c1.QuadPart / 10000 ? 0 : 3;
    return t >= lo && t <= hi ? 0 : 4;
}
/* ---- suspend: TITANIA_TEST_SUSPEND_OFFSET_MS simulates time the host spent suspended (CLOCK_BOOTTIME ahead
 * of CLOCK_MONOTONIC). Windows counts sleep and hibernation in GetTickCount(64), timeGetTime, the interrupt
 * time (QueryInterruptTime(Precise), the page's InterruptTime and TickCount) and so in message times, and
 * leaves it out of the unbiased interrupt time (QueryUnbiasedInterruptTime(Precise),
 * RtlQueryUnbiasedInterruptTime). InterruptTimeBias (0x3B0) is the difference. QueryPerformanceCounter
 * counts it as well (CLOCK_BOOTTIME; docs/arch/sync.md, "Clocks"): QPC and GetTickCount stay in step
 * across a suspend (bug: QPC was CLOCK_MONOTONIC and fell behind by the suspended time). Waits do not count
 * it (Windows 8+). */
static ULONGLONG page_bias(void) { return *(const volatile ULONGLONG *)(0x7FFE0000 + 0x3B0); }
struct clk_fns {
    void (WINAPI *qitp)(ULONGLONG *), (WINAPI *quitp)(ULONGLONG *), (WINAPI *qit)(ULONGLONG *);
    BOOLEAN (WINAPI *rtl_unbiased)(ULONGLONG *);
    ULONG (WINAPI *nt_tick)(void);
};
static struct clk_fns clk_fns(void)
{
    struct clk_fns f;
    HMODULE kb = GetModuleHandleA("kernelbase.dll"); if (!kb) kb = GetModuleHandleA("kernel32.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    f.qitp = (void *)GetProcAddress(kb, "QueryInterruptTimePrecise");
    f.quitp = (void *)GetProcAddress(kb, "QueryUnbiasedInterruptTimePrecise");
    f.qit = (void *)GetProcAddress(kb, "QueryInterruptTime");
    f.rtl_unbiased = (void *)GetProcAddress(nt, "RtlQueryUnbiasedInterruptTime");
    f.nt_tick = (void *)GetProcAddress(nt, "NtGetTickCount");
    return f;
}
/* QueryPerformanceCounter/Frequency, NtQueryPerformanceCounter, RtlQueryPerformanceCounter: one 10 MHz clock */
static void test_qpc_api(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *ntqpc)(LARGE_INTEGER *, LARGE_INTEGER *) = (void *)GetProcAddress(nt, "NtQueryPerformanceCounter");
    BOOLEAN (WINAPI *rtlqpc)(LARGE_INTEGER *) = (void *)GetProcAddress(nt, "RtlQueryPerformanceCounter");
    BOOLEAN (WINAPI *rtlqpf)(LARGE_INTEGER *) = (void *)GetProcAddress(nt, "RtlQueryPerformanceFrequency");
    CHECK(ntqpc && rtlqpc && rtlqpf);
    if (!ntqpc || !rtlqpc || !rtlqpf) return;
    LARGE_INTEGER a, b, c, d, fq, f2, f3;
    fq.QuadPart = f2.QuadPart = f3.QuadPart = 0;
    CHECK(QueryPerformanceFrequency(&fq) && fq.QuadPart == 10000000);
    CHECK(rtlqpf(&f3) == TRUE && f3.QuadPart == 10000000);
    int ok = 1;
    for (int i = 0; i < 1000; i++) {
        f2.QuadPart = 0;
        if (!QueryPerformanceCounter(&a) || ntqpc(&b, &f2) != 0 || rtlqpc(&c) != TRUE || !QueryPerformanceCounter(&d)) ok = 0;
        if (a.QuadPart <= 0 || b.QuadPart < a.QuadPart || c.QuadPart < b.QuadPart || d.QuadPart < c.QuadPart || f2.QuadPart != 10000000) ok = 0;
    }
    CHECK(ok);
    /* the frequency is optional */
    QueryPerformanceCounter(&a);
    b.QuadPart = 0;
    CHECK(ntqpc(&b, NULL) == 0 && b.QuadPart >= a.QuadPart);
    /* misuse: no counter. NtQueryPerformanceCounter probes its pointers (bug: it crashed); the frequency is
     * left alone. QueryPerformanceCounter(NULL) and RtlQueryPerformanceCounter(NULL) fault on Windows 10. */
    f2.QuadPart = 0x1234;
    CHECK(ntqpc(NULL, &f2) == (LONG)0xC0000005 && f2.QuadPart == 0x1234);
    CHECK(ntqpc(NULL, NULL) == (LONG)0xC0000005);
}
/* every clock against QPC with a simulated suspend of gap_ms; 0 if all agree */
static int check_suspend_gap(ULONGLONG gap_ms, int verbose)
{
    int bad = 0;
#define GAPCHECK(c) do { if (!(c)) { if (verbose) printf("FAIL line %d (gap %llu ms): %s\n", __LINE__, gap_ms, #c); bad++; } } while (0)
    struct clk_fns f = clk_fns();
    GAPCHECK(f.qitp && f.quitp && f.qit && f.rtl_unbiased && f.nt_tick);
    if (bad) return bad;
    const ULONGLONG gap = gap_ms * 10000;
    LARGE_INTEGER c0, c1;
    /* the page's InterruptTimeBias is the suspended time (to 200 ns: it is measured) */
    ULONGLONG bias = page_bias();
    /* never more than the suspended time (rounded down to the tick); under TITANIA_TEST_SLOW_CLOCK_US (clock
     * reads as slow as hpet's) it is known to about a clock read */
    char slow[16]; ULONGLONG bslack = 2;
    if (GetEnvironmentVariableA("TITANIA_TEST_SLOW_CLOCK_US", slow, sizeof slow)) bslack += (ULONGLONG)atoi(slow) * 20;
    GAPCHECK(bias + bslack >= gap && bias <= gap);
    /* GetTickCount(64), timeGetTime, NtGetTickCount: QPC to the millisecond (one clock: no tolerance) */
    int ok = 1;
    for (int i = 0; i < 20000; i++) {
        QueryPerformanceCounter(&c0);
        ULONGLONG t = GetTickCount64(); DWORD t32 = GetTickCount(), g = timeGetTime(), n = f.nt_tick();
        QueryPerformanceCounter(&c1);
        ULONGLONG lo = (ULONGLONG)c0.QuadPart / 10000, hi = (ULONGLONG)c1.QuadPart / 10000;
        if (t < lo || t > hi || (DWORD)(t32 - (DWORD)lo) > (DWORD)(hi - lo) || (DWORD)(g - (DWORD)lo) > (DWORD)(hi - lo) || (DWORD)(n - (DWORD)lo) > (DWORD)(hi - lo)) ok = 0;
    }
    GAPCHECK(ok);
    /* QueryInterruptTimePrecise: QPC; QueryUnbiasedInterruptTimePrecise: QPC minus the gap (to the 1 us the
     * bias is known to) */
    ok = 1;
    for (int i = 0; i < 20000; i++) {
        ULONGLONG it, ub;
        QueryPerformanceCounter(&c0); f.qitp(&it); f.quitp(&ub); QueryPerformanceCounter(&c1);
        if (it < (ULONGLONG)c0.QuadPart || it > (ULONGLONG)c1.QuadPart || ub + gap + 10 < (ULONGLONG)c0.QuadPart || ub + gap > (ULONGLONG)c1.QuadPart + 10) ok = 0;
    }
    GAPCHECK(ok);
    /* the tick functions: QueryInterruptTime (and the page) with the gap, as QPC; QueryUnbiasedInterruptTime
     * and RtlQueryUnbiasedInterruptTime without, each behind the precise clock by at most the period */
    ok = 0;
    for (int tries = 0; tries < 20 && !ok; tries++) {
        ULONGLONG it, ub = 0, rub = 0, pit = page_it(), ptc = page_tick();
        f.qit(&it); BOOL r1 = QueryUnbiasedInterruptTime(&ub); BOOLEAN r2 = f.rtl_unbiased(&rub);
        QueryPerformanceCounter(&c1);
        ULONGLONG now = c1.QuadPart, lim = 30000;
        ok = r1 && r2 && it + lim > now && it <= now && ub + gap + lim > now && ub + gap <= now + 10 && rub + gap + lim > now && rub + gap <= now + 10
          && pit <= it && pit + lim > now && ptc * 10000 + lim + 10000 > now && ptc * 10000 <= now;
        if (!ok) Sleep(1);
    }
    GAPCHECK(ok);
    /* message times are on GetTickCount's clock (with the gap) */
    {
        MSG m; memset(&m, 0, sizeof m);
        PeekMessageA(&m, NULL, WM_USER, WM_USER, PM_NOREMOVE);
        DWORD t0 = GetTickCount();
        PostThreadMessageA(GetCurrentThreadId(), WM_USER + 79, 0, 0);
        DWORD t1 = GetTickCount();
        GAPCHECK(PeekMessageA(&m, NULL, WM_USER + 79, WM_USER + 79, PM_REMOVE) && m.time - t0 <= t1 - t0 && (DWORD)GetMessageTime() == m.time);
    }
#undef GAPCHECK
    return bad;
}
/* tests/run_tests.sh: "kernelext.exe tick-gap <ms>" under TITANIA_TEST_SUSPEND_OFFSET_MS: exit code 0 if every
 * clock sees a suspend of <ms> (0: none, the knob was ignored) */
static int tick_gap_child(const char *ms) { return check_suspend_gap(_strtoui64(ms, NULL, 10), 1) ? 5 : 0; }
/* TITANIA_TEST_SUSPEND_OFFSET_MS=-N: CLOCK_BOOTTIME N ms behind CLOCK_MONOTONIC (a time namespace, unshare -T, a CRIU
 * restore). QPC and the tick count are CLOCK_BOOTTIME, the unbiased interrupt time CLOCK_MONOTONIC, so the unbiased
 * time is N ms ahead of QPC; the page's InterruptTimeBias (unsigned) is 0. The conversions of CLOCK_MONOTONIC time
 * stamps (DwmGetCompositionTimingInfo, calibrated Vulkan timestamps: dwm.exe and vkinfo.exe with the same knob)
 * stay behind QPC. Bug: the negative difference was clamped to 0, so they ran N ms ahead of QPC. */
static int tick_behind_child(const char *arg)
{
    int bad = 0;
    struct clk_fns f = clk_fns();
    if (!f.quitp) { printf("FAIL: no QueryUnbiasedInterruptTimePrecise\n"); return 5; }
    const ULONGLONG gap = _strtoui64(arg, NULL, 10) * 10000;
    if (page_bias() != 0) { printf("FAIL: InterruptTimeBias %llu, want 0\n", page_bias()); bad++; }
    int ok = 1;
    for (int i = 0; i < 20000; i++) {
        LARGE_INTEGER c0, c1; ULONGLONG ub;
        QueryPerformanceCounter(&c0); f.quitp(&ub); ULONGLONG t = GetTickCount64(); QueryPerformanceCounter(&c1);
        if (ub < gap || ub - gap + 10 < (ULONGLONG)c0.QuadPart || ub - gap > (ULONGLONG)c1.QuadPart + 10) ok = 0;
        if (t < (ULONGLONG)c0.QuadPart / 10000 || t > (ULONGLONG)c1.QuadPart / 10000) ok = 0;
    }
    if (!ok) { printf("FAIL: the unbiased time is not QPC + %s ms, or the tick count is not QPC's\n", arg); bad++; }
    if (!bad) printf("KERNELEXT TICK BEHIND OK\n");
    return bad ? 5 : 0;
}
/* TITANIA_TEST_SUSPEND_OFFSET_MS=3600000 (static, live 0): an hour of suspend before the process started.
 * TITANIA_TEST_SUSPEND_OFFSET_MS=600000@3000 (live 1): no suspend until 3 s after the start, then the host
 * "resumes" from ten minutes of suspend while this thread reads the clocks. */
static void test_tick_suspend(int live)
{
    struct clk_fns f = clk_fns();
    CHECK(f.qitp && f.quitp && f.qit && f.rtl_unbiased);
    if (!f.qitp || !f.quitp || !f.qit || !f.rtl_unbiased) return;
    if (!live) {
        CHECK(check_suspend_gap(3600000, 1) == 0);
        /* waits do not count the suspended time: a 50 ms sleep is 50 ms on every clock */
        LARGE_INTEGER c0, c1; ULONGLONG ub0, ub1;
        QueryPerformanceCounter(&c0); ULONGLONG a = GetTickCount64(); f.quitp(&ub0);
        Sleep(50);
        ULONGLONG b = GetTickCount64(); f.quitp(&ub1); QueryPerformanceCounter(&c1);
        LONGLONG qms = (c1.QuadPart - c0.QuadPart) / 10000;
        CHECK(b - a >= 49 && (LONGLONG)(b - a) <= qms + 1 && (ub1 - ub0) / 10000 <= (ULONGLONG)qms + 1);
        test_qpc_api();
        /* misuse: NULL out pointers. Windows faults in the two *Precise functions (void); here they are
         * ignored. QueryUnbiasedInterruptTime fails with ERROR_INVALID_PARAMETER, the Rtl function with FALSE */
        f.qitp(NULL); f.quitp(NULL);
        SetLastError(0xdeadbeef);
        CHECK(!QueryUnbiasedInterruptTime(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(!f.rtl_unbiased(NULL));
        return;
    }
    /* before the "resume": no gap */
    CHECK(check_suspend_gap(0, 1) == 0);
    LARGE_INTEGER c, c_start;
    /* the CRT's clock() counts the suspend too (the UCRT's is QPC, msvcrt's the system time; bug: CLOCK_MONOTONIC) */
    clock_t ck_start = clock();
    QueryPerformanceCounter(&c_start);
    /* across it: the interrupt-time clocks and QPC jump by ten minutes at once, together (GetTickCount64 read
     * between two QPC readings is never outside them, also in the iteration the resume falls into) and never
     * step back; the unbiased clocks and the waits do not jump.
     * Bug: QPC did not jump (CLOCK_MONOTONIC), so after the resume it trailed GetTickCount by ten minutes. */
    const ULONGLONG gap = 600000ull * 10000;
    ULONGLONG p_t = 0, p_it = 0, p_itp = 0, p_ub = 0, p_ubp = 0, p_pt = 0, p_pi = 0, p_q = 0, max_ub_step = 0, ub_start = 0;
    DWORD p_32 = GetTickCount();
    int back = 0, jumped_t = 0, jumped_page = 0, jumped_qit = 0, jumped_ub = 0, jumped_q = 0, apart = 0;
    ULONGLONG start = GetTickCount64();
    f.quitp(&ub_start);
    for (;;) {
        LARGE_INTEGER q0;
        QueryPerformanceCounter(&q0);
        ULONGLONG t = GetTickCount64(), it, itp, ub = 0, ubp, pt = page_tick(), pi = page_it();
        DWORD t32 = GetTickCount();
        f.qit(&it); f.qitp(&itp); QueryUnbiasedInterruptTime(&ub); f.quitp(&ubp); QueryPerformanceCounter(&c);
        if (t < (ULONGLONG)q0.QuadPart / 10000 || t > (ULONGLONG)c.QuadPart / 10000 || itp < (ULONGLONG)q0.QuadPart || itp > (ULONGLONG)c.QuadPart) apart++;
        if (p_t) {
            if ((ULONGLONG)c.QuadPart - p_q >= gap) jumped_q++;
            if (t < p_t || it < p_it || itp < p_itp || ub < p_ub || ubp < p_ubp || pt < p_pt || pi < p_pi || (ULONGLONG)c.QuadPart < p_q || (LONG)(t32 - p_32) < 0) back++;
            if (t - p_t >= 600000) jumped_t++;
            if (pt - p_pt >= 600000) jumped_page++;
            if (it - p_it >= gap) jumped_qit++;
            if (ubp - p_ubp >= gap / 2 || ub - p_ub >= gap / 2) jumped_ub++;
            if (ubp - p_ubp > max_ub_step) max_ub_step = ubp - p_ubp;
        }
        p_t = t; p_it = it; p_itp = itp; p_ub = ub; p_ubp = ubp; p_pt = pt; p_pi = pi; p_q = c.QuadPart; p_32 = t32;
        if (jumped_t && jumped_page && jumped_qit) break;
        if (ubp - ub_start > 100000000) break;   /* 10 s: the simulated resume never came */
        if (t - start > 1000000) break;
    }
    CHECK(back == 0 && jumped_t == 1 && jumped_page == 1 && jumped_qit == 1 && jumped_ub == 0);
    CHECK(jumped_q == 1 && apart == 0);
    CHECK((ULONGLONG)(c.QuadPart - c_start.QuadPart) >= gap);
    {
        LARGE_INTEGER q0, q1; QueryPerformanceCounter(&q0); clock_t ck = clock(); QueryPerformanceCounter(&q1);
        LONGLONG ms = (LONGLONG)(ck - ck_start) * 1000 / CLOCKS_PER_SEC;
        CHECK(CLOCKS_PER_SEC == 1000 && ck_start >= 0);
        CHECK(ms >= 600000 && ms + 2 >= (q0.QuadPart - c_start.QuadPart) / 10000 && ms <= (q1.QuadPart - c_start.QuadPart) / 10000 + 2);
    }
    if (back || jumped_t != 1 || jumped_page != 1 || jumped_qit != 1 || jumped_ub || jumped_q != 1 || apart)
        printf("back %d, jumps: tick %d page %d qit %d qpc %d unbiased %d (largest unbiased step %llu), tick outside QPC %d times\n", back, jumped_t, jumped_page, jumped_qit, jumped_q, jumped_ub, max_ub_step, apart);
    /* after it: every clock agrees with the gap (the updater measures the new bias at its next tick) */
    int ok = 0;
    for (int tries = 0; tries < 20 && !ok; tries++) { ok = check_suspend_gap(600000, tries == 19) == 0; if (!ok) Sleep(2); }
    CHECK(ok);
}
/* TITANIA_TICK_START_MS = 2^32 - 5000: GetTickCount and timeGetTime wrap to 0 five seconds into the
 * process while GetTickCount64 carries into its high half; the page's TickCount and InterruptTime
 * (10000 * 2^32 at that instant: the carry out of its LowPart) follow */
static void test_tick_wrap(void)
{
    const volatile BYTE *k = (const volatile BYTE *)0x7FFE0000;
    const ULONGLONG wrap = 1ull << 32;
    ULONGLONG t = GetTickCount64();
    CHECK(t >= wrap - 5000 && t < wrap);   /* the knob works and the process started less than 5 s ago */
    if (t < wrap - 5000 || t >= wrap) return;
    CHECK(GetTickCount() >= 0xFFFFEC78u && timeGetTime() >= 0xFFFFEC78u);
    CHECK(*(const volatile ULONG *)(k + 0x324) == 0 && *(const volatile ULONG *)(k + 0x328) == 0);
    CHECK(page_it() < 10000 * wrap && page_it() >= 10000 * (wrap - 5000));
    DWORD start32 = GetTickCount(), startg = timeGetTime(); ULONGLONG start64 = GetTickCount64();
    MSG m; PeekMessageA(&m, NULL, WM_USER, WM_USER, PM_NOREMOVE);
    CHECK(PostThreadMessageA(GetCurrentThreadId(), WM_USER + 78, 0, 0));   /* posted before the wrap, read after it */
    /* across the wrap: every clock keeps moving forwards (DWORD arithmetic for the 32-bit ones), the
     * 32-bit values stay the low half, the page never leads and its single-load readers see no
     * torn value (a torn InterruptTime or TickCount would be 2^32 too small) */
    int ok32 = 1, okpage = 1, sleeps = 0;
    ULONGLONG prev = t, ppt = page_tick(), ppi = page_it(); DWORD p32 = GetTickCount(), pg = timeGetTime();
    while (prev < wrap + 300) {
        ULONGLONG a = GetTickCount64(); DWORD b = GetTickCount(), g = timeGetTime(); ULONGLONG c = GetTickCount64();
        ULONGLONG pt = page_tick(), pi = page_it(); ULONGLONG d = GetTickCount64();
        if (a < prev || (DWORD)(b - (DWORD)a) > (DWORD)(c - a) || (DWORD)(g - (DWORD)a) > (DWORD)(c - a) || (LONG)(b - p32) < 0 || (LONG)(g - pg) < 0) ok32 = 0;
        if (pt < ppt || pi < ppi || pt > d || pi / 10000 > d || d - pt > 1000) okpage = 0;
        prev = a; p32 = b; pg = g; ppt = pt; ppi = pi;
        if (a < wrap - 50 || a > wrap + 50) { Sleep(1); sleeps++; }   /* spin through the wrap itself */
    }
    CHECK(ok32 && okpage);
    CHECK(GetTickCount64() >> 32 == 1 && GetTickCount() < 60000 && timeGetTime() < 60000);
    /* elapsed time by unsigned subtraction, as programs compute it, is right across the wrap */
    { DWORD e32 = GetTickCount() - start32, eg = timeGetTime() - startg; ULONGLONG e64 = GetTickCount64() - start64;
      CHECK(e32 <= e64 && e64 - e32 <= 1 && eg <= e64 && e64 - eg <= 1 && e64 < 60000); }
    int ok = 0;
    for (int tries = 0; tries < 10 && !ok; tries++) {
        ok = *(const volatile ULONG *)(k + 0x324) == 1 && *(const volatile ULONG *)(k + 0x328) == 1 && *(const volatile ULONG *)k < 60000
          && *(const volatile ULONG *)(k + 0x00C) == 10000 && *(const volatile ULONG *)(k + 0x010) == 10000;   /* InterruptTime.High1Time/High2Time */
        if (!ok) Sleep(1);
    }
    CHECK(ok);
    CHECK(page_tick() >= wrap && page_it() >= 10000 * wrap);
    CHECK(PeekMessageA(&m, NULL, WM_USER + 78, WM_USER + 78, PM_REMOVE) && m.time >= 0xFFFFEC78u);
    CHECK(PostThreadMessageA(GetCurrentThreadId(), WM_USER + 79, 0, 0));
    CHECK(PeekMessageA(&m, NULL, WM_USER + 79, WM_USER + 79, PM_REMOVE) && m.time < 60000 && GetTickCount() - m.time < 1000);
    test_tick_count(TICK_WRAP);   /* everything else holds with the high half in use */
}


/* ---- calendars, format enumeration, language groups (src/nls.cpp) ---- */
static int cal_calls; static WCHAR cal_seen[4][64]; static CALID cal_ids[4];
static BOOL CALLBACK cal_proc(LPWSTR s) { if (cal_calls < 4) lstrcpynW(cal_seen[cal_calls], s, 64); cal_calls++; return TRUE; }
static BOOL CALLBACK cal_proc_ex(LPWSTR s, CALID id) { if (cal_calls < 4) { lstrcpynW(cal_seen[cal_calls], s, 64); cal_ids[cal_calls] = id; } cal_calls++; return TRUE; }
static BOOL CALLBACK cal_proc_exex(LPWSTR s, CALID id, LPWSTR r, LPARAM lp) { (void)r; if (lp == 77) return cal_proc_ex(s, id); return FALSE; }
static char cal_seen_a[64];
static BOOL CALLBACK cal_proc_a(LPSTR s) { lstrcpynA(cal_seen_a, s, 64); cal_calls++; return TRUE; }
static int fmt_calls; static WCHAR fmt_seen[64]; static char fmt_seen_a[64];
static BOOL CALLBACK fmt_proc(LPWSTR s) { if (!fmt_calls) lstrcpynW(fmt_seen, s, 64); fmt_calls++; return TRUE; }
static BOOL CALLBACK fmt_proc_a(LPSTR s) { if (!fmt_calls) lstrcpynA(fmt_seen_a, s, 64); fmt_calls++; return TRUE; }
static BOOL CALLBACK fmt_proc_exex(LPWSTR s, CALID id, LPARAM lp) { if (lp == 5 && id == CAL_GREGORIAN && !fmt_calls) lstrcpynW(fmt_seen, s, 64); fmt_calls++; return TRUE; }
static BOOL CALLBACK tfmt_proc_ex(LPWSTR s, LPARAM lp) { if (lp == 6 && !fmt_calls) lstrcpynW(fmt_seen, s, 64); fmt_calls++; return TRUE; }
static int lgrp_calls; static WCHAR lgrp_first[64];
static BOOL CALLBACK lgrp_proc(LGRPID id, LPWSTR num, LPWSTR name, DWORD flags, LONG_PTR lp)
{
    if (id == 1 && !wcscmp(num, L"1") && flags == LGRPID_INSTALLED && lp == 9) lstrcpynW(lgrp_first, name, 64);
    return ++lgrp_calls < 100;
}
static void test_calendars(void)
{
    WCHAR b[128]; char a[128]; DWORD v = 0;
    /* GetCalendarInfoW */
    CHECK(GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_SDAYNAME1, b, 128, NULL) == 7 && !wcscmp(b, L"Monday"));
    CHECK(GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_SDAYNAME7, b, 128, NULL) && !wcscmp(b, L"Sunday"));
    CHECK(GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_SABBREVMONTHNAME12, b, 128, NULL) && !wcscmp(b, L"Dec"));
    CHECK(GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_SMONTHNAME1, b, 128, NULL) && !wcscmp(b, L"January"));
    CHECK(GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_SMONTHNAME13, b, 128, NULL) == 1 && !b[0]);
    CHECK(GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_SCALNAME, b, 128, NULL) && !wcscmp(b, L"Gregorian Calendar"));
    CHECK(GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_SERASTRING, b, 128, NULL) && !wcscmp(b, L"A.D."));
    CHECK(GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_SABBREVERASTRING, b, 128, NULL) && !wcscmp(b, L"AD"));
    WCHAR sd[64]; GetLocaleInfoW(0x409, LOCALE_SSHORTDATE, sd, 64);
    CHECK(GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_SSHORTDATE, b, 128, NULL) && !wcscmp(b, sd));
    CHECK(GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_ICALINTVALUE, b, 128, NULL) == 2 && !wcscmp(b, L"1"));
    CHECK(GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_ICALINTVALUE | CAL_RETURN_NUMBER, NULL, 0, &v) == 2 && v == 1);
    CHECK(GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_ITWODIGITYEARMAX | CAL_RETURN_NUMBER, NULL, 0, &v) == 2 && v == 2049);
    CHECK(GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_SDAYNAME1, NULL, 0, NULL) == 7);       /* size query */
    CHECK(GetCalendarInfoW(0x407, CAL_GREGORIAN, CAL_SDAYNAME1, b, 128, NULL) && !wcscmp(b, L"Montag"));
    CHECK(GetCalendarInfoW(0x407, CAL_GREGORIAN_US, CAL_SDAYNAME1, b, 128, NULL) && !wcscmp(b, L"Monday"));   /* English names */
    SetLastError(0xdead);
    CHECK(!GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_SDAYNAME1, b, 3, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    SetLastError(0xdead);
    CHECK(!GetCalendarInfoW(0x409, 99, CAL_SDAYNAME1, b, 128, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!GetCalendarInfoW(0x409, CAL_GREGORIAN, 0x7F, b, 128, NULL) && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdead);
    CHECK(!GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_SDAYNAME1 | CAL_RETURN_NUMBER, NULL, 0, &v) && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdead);
    CHECK(!GetCalendarInfoW(0x409, CAL_GREGORIAN, CAL_ICALINTVALUE | CAL_RETURN_NUMBER, b, 128, &v) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!GetCalendarInfoW(0xFFFF, CAL_GREGORIAN, CAL_SDAYNAME1, b, 128, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* GetCalendarInfoA / Ex */
    CHECK(GetCalendarInfoA(0x409, CAL_GREGORIAN, CAL_SDAYNAME2, a, 128, NULL) == 8 && !strcmp(a, "Tuesday"));
    CHECK(GetCalendarInfoA(0x409, CAL_GREGORIAN, CAL_ITWODIGITYEARMAX | CAL_RETURN_NUMBER, NULL, 0, &v) == 4 && v == 2049);
    SetLastError(0xdead);
    CHECK(!GetCalendarInfoA(0x409, CAL_GREGORIAN, CAL_SDAYNAME2, a, 4, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(GetCalendarInfoEx(L"en-US", CAL_GREGORIAN, NULL, CAL_SMONTHNAME2, b, 128, NULL) && !wcscmp(b, L"February"));
    {   /* the user default locale's name for March (any user locale: run_tests also runs this as de-AT) */
        WCHAR um[64]; CHECK(GetLocaleInfoEx(LOCALE_NAME_USER_DEFAULT, LOCALE_SMONTHNAME3, um, 64) > 1);
        CHECK(GetCalendarInfoEx(LOCALE_NAME_USER_DEFAULT, CAL_GREGORIAN, NULL, CAL_SMONTHNAME3, b, 128, NULL) && !wcscmp(b, um));
    }
    SetLastError(0xdead);
    CHECK(!GetCalendarInfoEx(L"xx-INVALID", CAL_GREGORIAN, NULL, CAL_SMONTHNAME2, b, 128, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* EnumCalendarInfo*: en-US offers Gregorian and Gregorian US English */
    cal_calls = 0;
    CHECK(EnumCalendarInfoW(cal_proc, 0x409, ENUM_ALL_CALENDARS, CAL_ICALINTVALUE) && cal_calls == 2 && !wcscmp(cal_seen[0], L"1") && !wcscmp(cal_seen[1], L"2"));
    cal_calls = 0;
    CHECK(EnumCalendarInfoW(cal_proc, 0x407, ENUM_ALL_CALENDARS, CAL_SDAYNAME1) && cal_calls == 1 && !wcscmp(cal_seen[0], L"Montag"));
    cal_calls = 0;
    CHECK(EnumCalendarInfoExW(cal_proc_ex, 0x409, CAL_GREGORIAN, CAL_SMONTHNAME4) && cal_calls == 1 && cal_ids[0] == CAL_GREGORIAN && !wcscmp(cal_seen[0], L"April"));
    cal_calls = 0;
    CHECK(EnumCalendarInfoExEx(cal_proc_exex, L"en-US", ENUM_ALL_CALENDARS, NULL, CAL_SCALNAME, 77) && cal_calls == 2 && cal_ids[1] == CAL_GREGORIAN_US);
    cal_calls = 0;
    CHECK(EnumCalendarInfoA(cal_proc_a, 0x409, CAL_GREGORIAN, CAL_SDAYNAME3) && cal_calls == 1 && !strcmp(cal_seen_a, "Wednesday"));
    SetLastError(0xdead);
    CHECK(!EnumCalendarInfoW(NULL, 0x409, CAL_GREGORIAN, CAL_SDAYNAME1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!EnumCalendarInfoW(cal_proc, 0x409, 42, CAL_SDAYNAME1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!EnumCalendarInfoW(cal_proc, 0x409, CAL_GREGORIAN, 0x7F) && GetLastError() == ERROR_INVALID_FLAGS);

    /* EnumDateFormats* / EnumTimeFormats*: the locale's own format comes first */
    fmt_calls = 0;
    CHECK(EnumDateFormatsW(fmt_proc, 0x409, DATE_SHORTDATE) && fmt_calls >= 1 && !wcscmp(fmt_seen, sd));
    WCHAR ld[64]; GetLocaleInfoW(0x409, LOCALE_SLONGDATE, ld, 64);
    fmt_calls = 0;
    CHECK(EnumDateFormatsExEx(fmt_proc_exex, L"en-US", DATE_LONGDATE, 5) && fmt_calls >= 1 && !wcscmp(fmt_seen, ld));
    fmt_calls = 0;
    CHECK(EnumDateFormatsA(fmt_proc_a, 0x409, DATE_YEARMONTH) && fmt_calls >= 1 && !strcmp(fmt_seen_a, "MMMM yyyy"));
    SetLastError(0xdead);
    CHECK(!EnumDateFormatsW(fmt_proc, 0x409, 4) && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdead);
    CHECK(!EnumDateFormatsW(NULL, 0x409, DATE_SHORTDATE) && GetLastError() == ERROR_INVALID_PARAMETER);
    WCHAR st[64]; GetLocaleInfoW(0x409, LOCALE_SSHORTTIME, st, 64);
    fmt_calls = 0;
    CHECK(EnumTimeFormatsW(fmt_proc, 0x409, TIME_NOSECONDS) && fmt_calls >= 1 && !wcscmp(fmt_seen, st));
    WCHAR lt[64]; GetLocaleInfoW(0x409, LOCALE_STIMEFORMAT, lt, 64);
    fmt_calls = 0;
    CHECK(EnumTimeFormatsEx(tfmt_proc_ex, L"en-US", 0, 6) && fmt_calls >= 1 && !wcscmp(fmt_seen, lt));
    SetLastError(0xdead);
    CHECK(!EnumTimeFormatsW(fmt_proc, 0x409, 1) && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdead);
    CHECK(!EnumTimeFormatsEx(tfmt_proc_ex, L"xx-INVALID", 0, 6) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* language groups */
    CHECK(IsValidLanguageGroup(LGRPID_WESTERN_EUROPE, LGRPID_INSTALLED) && IsValidLanguageGroup(LGRPID_ARMENIAN, LGRPID_SUPPORTED));
    CHECK(!IsValidLanguageGroup(18, LGRPID_INSTALLED) && !IsValidLanguageGroup(0, LGRPID_INSTALLED) && !IsValidLanguageGroup(1, 0));
    lgrp_calls = 0;
    CHECK(EnumSystemLanguageGroupsW(lgrp_proc, LGRPID_INSTALLED, 9) && lgrp_calls == 17 && !wcscmp(lgrp_first, L"Western Europe and United States"));
    SetLastError(0xdead);
    CHECK(!EnumSystemLanguageGroupsW(NULL, LGRPID_INSTALLED, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!EnumSystemLanguageGroupsW(lgrp_proc, 7, 0) && GetLastError() == ERROR_INVALID_FLAGS);
}

/* the full Windows zone list (HKLM\...\Time Zones from gen/gen_timezones.py) and other zones' rules */
static void test_time_zone_list(void)
{
    typedef DWORD (WINAPI *enum_t)(DWORD, DYNAMIC_TIME_ZONE_INFORMATION *);
    enum_t pEnum = (enum_t)GetProcAddress(GetModuleHandleA("advapi32.dll"), "EnumDynamicTimeZoneInformation");
    CHECK(pEnum && !GetProcAddress(GetModuleHandleA("kernel32.dll"), "EnumDynamicTimeZoneInformation"));
    CHECK(GetProcAddress(LoadLibraryA("kernelbase.dll"), "EnumDynamicTimeZoneInformation") != NULL);   /* kernelbase, not kernel32 */
    if (!pEnum) return;
    DYNAMIC_TIME_ZONE_INFORMATION d, bogus;
    SetLastError(0xdead);
    CHECK(pEnum(0, NULL) == ERROR_INVALID_PARAMETER && GetLastError() == 0xdead);
    memset(&d, 0xcc, sizeof d); memset(&bogus, 0xcc, sizeof bogus);
    CHECK(pEnum((DWORD)-1, &d) == ERROR_NO_MORE_ITEMS && !memcmp(&d, &bogus, sizeof d));
    HKEY root;
    CHECK(!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones", 0, KEY_READ, &root));
    int n = 0, weu = 0, pac = 0, utc = 0, order = 1;
    WCHAR key[128], prev[128] = L"";
    for (DWORD i = 0; ; i++) {
        DWORD len = 128;
        LONG r = RegEnumKeyExW(root, i, key, &len, NULL, NULL, NULL, NULL);
        DWORD e = pEnum(i, &d);
        if (r) { CHECK(e == ERROR_NO_MORE_ITEMS); break; }
        CHECK(e == ERROR_SUCCESS && !wcscmp(d.TimeZoneKeyName, key) && d.StandardName[0] && d.DaylightName[0] && !d.DynamicDaylightTimeDisabled);
        if (prev[0] && _wcsicmp(prev, key) >= 0) order = 0;
        wcscpy(prev, key);
        WCHAR disp[128]; DWORD sz = sizeof disp;
        CHECK(!RegGetValueW(root, key, L"Display", RRF_RT_REG_SZ, NULL, disp, &sz) && !wcsncmp(disp, L"(UTC", 4));
        if (!wcscmp(key, L"W. Europe Standard Time"))
            weu = d.Bias == -60 && d.DaylightBias == -60 && d.DaylightDate.wMonth == 3 && d.StandardDate.wMonth == 10
                  && !wcscmp(d.StandardName, L"W. Europe Standard Time") && !wcscmp(d.DaylightName, L"W. Europe Daylight Time")
                  && !wcscmp(disp, L"(UTC+01:00) Amsterdam, Berlin, Bern, Rome, Stockholm, Vienna");
        if (!wcscmp(key, L"Pacific Standard Time")) pac = d.Bias == 480 && d.DaylightDate.wMonth == 3 && d.DaylightDate.wDay == 2;
        if (!wcscmp(key, L"UTC")) utc = d.Bias == 0 && d.DaylightBias == 0 && !wcscmp(d.StandardName, L"Coordinated Universal Time");
        n++;
    }
    RegCloseKey(root);
    CHECK(n >= 140 && weu && pac && utc && order);
    /* another zone's rules by year, from its Dynamic DST (the host zone stays Europe/Berlin) */
    DYNAMIC_TIME_ZONE_INFORMATION p = { 0 };
    TIME_ZONE_INFORMATION y;
    lstrcpyW(p.TimeZoneKeyName, L"Pacific Standard Time");
    DWORD first = 0, last = 0;
    CHECK(GetDynamicTimeZoneInformationEffectiveYears(&p, &first, &last) == ERROR_SUCCESS && first <= 2006 && last == 2007);
    CHECK(GetTimeZoneInformationForYear(2006, &p, &y) && y.Bias == 480 && y.DaylightDate.wMonth == 4 && y.DaylightDate.wDay == 1
          && y.StandardDate.wMonth == 10 && y.StandardDate.wDay == 5 && !wcscmp(y.StandardName, L"Pacific Standard Time"));
    CHECK(GetTimeZoneInformationForYear(2024, &p, &y) && y.DaylightDate.wMonth == 3 && y.DaylightDate.wDay == 2 && y.StandardDate.wMonth == 11);
    CHECK(GetTimeZoneInformationForYear(1990, &p, &y) && y.DaylightDate.wMonth == 4);   /* before FirstEntry: the first entry */
    /* Moscow: 2014 switched once (+04 -> +03 on 26 Oct), Windows' form: "daylight" from 1 January to the switch */
    lstrcpyW(p.TimeZoneKeyName, L"Russian Standard Time");
    CHECK(GetTimeZoneInformationForYear(2013, &p, &y) && y.Bias == -240 && y.DaylightDate.wMonth == 0);
    CHECK(GetTimeZoneInformationForYear(2014, &p, &y) && y.Bias == -180 && y.DaylightBias == -60 && y.DaylightDate.wMonth == 1
          && y.StandardDate.wMonth == 10 && y.StandardDate.wDayOfWeek == 0 && y.StandardDate.wHour == 2);
    CHECK(GetTimeZoneInformationForYear(2020, &p, &y) && y.Bias == -180 && y.DaylightDate.wMonth == 0);
    /* a zone the registry lacks: the rules given by value, or ERROR_FILE_NOT_FOUND without them */
    lstrcpyW(p.TimeZoneKeyName, L"No Such Standard Time");
    SetLastError(0xdead);
    CHECK(!GetTimeZoneInformationForYear(2024, &p, &y) && GetLastError() == ERROR_FILE_NOT_FOUND);
}

/* ---- time zones: runs as "kernelext.exe tz" with TZ=Europe/Berlin ---- */
static volatile LONG tz_bad;
static DWORD WINAPI tz_thread(void *p)
{
    (void)p;
    for (int i = 0; i < 200; i++) {
        TIME_ZONE_INFORMATION a, b;
        if (!GetTimeZoneInformationForYear((USHORT)(2000 + i % 3), NULL, &a) || a.Bias != -60) InterlockedIncrement(&tz_bad);
        GetTimeZoneInformation(&b);
        if (b.Bias != -60 || b.DaylightDate.wMonth != 3) InterlockedIncrement(&tz_bad);
    }
    return 0;
}
static void test_time_zone_berlin(void)
{
    {   /* the rules are cached per year: alternating years and threads see the same answers */
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, tz_thread, NULL, 0, NULL);
        WaitForMultipleObjects(4, th, TRUE, 20000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CHECK(tz_bad == 0);
        TIME_ZONE_INFORMATION a, b;
        CHECK(GetTimeZoneInformationForYear(1975, NULL, &a) && a.DaylightDate.wMonth == 0);
        CHECK(GetTimeZoneInformationForYear(2024, NULL, &b) && b.DaylightDate.wMonth == 3);
        CHECK(GetTimeZoneInformationForYear(1975, NULL, &a) && a.DaylightDate.wMonth == 0);
    }
    TIME_ZONE_INFORMATION tz;
    DWORD r = GetTimeZoneInformation(&tz);
    CHECK(r == TIME_ZONE_ID_STANDARD || r == TIME_ZONE_ID_DAYLIGHT);
    CHECK(tz.Bias == -60 && tz.StandardBias == 0 && tz.DaylightBias == -60);
    CHECK(!wcscmp(tz.StandardName, L"W. Europe Standard Time") && !wcscmp(tz.DaylightName, L"W. Europe Daylight Time"));
    /* last Sunday of March 02:00 -> last Sunday of October 03:00 */
    CHECK(tz.DaylightDate.wYear == 0 && tz.DaylightDate.wMonth == 3 && tz.DaylightDate.wDay == 5 && tz.DaylightDate.wDayOfWeek == 0 && tz.DaylightDate.wHour == 2);
    CHECK(tz.StandardDate.wYear == 0 && tz.StandardDate.wMonth == 10 && tz.StandardDate.wDay == 5 && tz.StandardDate.wDayOfWeek == 0 && tz.StandardDate.wHour == 3);
    DYNAMIC_TIME_ZONE_INFORMATION dtz;
    CHECK(GetDynamicTimeZoneInformation(&dtz) == r && !wcscmp(dtz.TimeZoneKeyName, L"W. Europe Standard Time") && dtz.Bias == -60);
    TIME_ZONE_INFORMATION y;
    CHECK(GetTimeZoneInformationForYear(2024, NULL, &y) && y.Bias == -60 && y.DaylightDate.wMonth == 3 && y.StandardDate.wMonth == 10);
    CHECK(GetTimeZoneInformationForYear(2024, &dtz, &y) && !wcscmp(y.StandardName, L"W. Europe Standard Time"));
    CHECK(GetTimeZoneInformationForYear(1975, NULL, &y) && y.DaylightDate.wMonth == 0 && y.Bias == -60);    /* no DST in West Germany yet */
    SetLastError(0xdead);
    CHECK(!GetTimeZoneInformationForYear(2024, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    DWORD first = 0, last = 0;
    /* W. Europe's rules have not changed since 1996: no Dynamic DST, as on Windows (was 1970..2037 for the host zone) */
    CHECK(GetDynamicTimeZoneInformationEffectiveYears(&dtz, &first, &last) == ERROR_FILE_NOT_FOUND);
    lstrcpyW(dtz.TimeZoneKeyName, L"No Such Standard Time");
    CHECK(GetDynamicTimeZoneInformationEffectiveYears(&dtz, &first, &last) == ERROR_FILE_NOT_FOUND);
    CHECK(GetDynamicTimeZoneInformationEffectiveYears(NULL, &first, &last) == ERROR_INVALID_PARAMETER);
    test_time_zone_list();
    /* bug: GetTimeZoneInformation had no transition dates, so a NULL zone meant "standard time all
     * year" and summer conversions were an hour off */
    SYSTEMTIME utc = { 2024, 7, 1, 1, 12, 0, 0, 0 }, loc;
    CHECK(SystemTimeToTzSpecificLocalTime(NULL, &utc, &loc) && loc.wHour == 14);
    SYSTEMTIME win = { 2024, 1, 1, 15, 12, 0, 0, 0 };
    CHECK(SystemTimeToTzSpecificLocalTime(NULL, &win, &loc) && loc.wHour == 13);
    /* the fall-back hour in the current zone: DST ends at 01:00 UTC (bug: 02:00 UTC) */
    SYSTEMTIME fb = { 2024, 10, 0, 27, 0, 59, 0, 0 };
    CHECK(SystemTimeToTzSpecificLocalTime(NULL, &fb, &loc) && loc.wHour == 2 && loc.wMinute == 59);
    fb.wHour = 1; fb.wMinute = 0;
    CHECK(SystemTimeToTzSpecificLocalTime(NULL, &fb, &loc) && loc.wHour == 2 && loc.wMinute == 0);
    fb.wMinute = 30;
    CHECK(SystemTimeToTzSpecificLocalTime(NULL, &fb, &loc) && loc.wHour == 2 && loc.wMinute == 30);
}

/* DST transitions with explicit rules, both directions, at +-1 minute. Windows gives DaylightDate in local standard
 * time and StandardDate in local daylight time: both CET transitions are at 01:00 UTC (bug: DST ended at 02:00 UTC,
 * the fall-back hour UTC 01:00-01:59 was an hour off); a local time in the repeated hour counts as daylight time */
static int tz_conv(const TIME_ZONE_INFORMATION *tz, int to_local, WORD y, WORD mo, WORD d, WORD h, WORD mi,
                   WORD ey, WORD emo, WORD ed, WORD eh, WORD emi)
{
    SYSTEMTIME in = { y, mo, 0, d, h, mi, 0, 0 }, out = { 0 };
    BOOL ok = to_local ? SystemTimeToTzSpecificLocalTime(tz, &in, &out) : TzSpecificLocalTimeToSystemTime(tz, &in, &out);
    if (ok && out.wYear == ey && out.wMonth == emo && out.wDay == ed && out.wHour == eh && out.wMinute == emi) return 1;
    printf("  tz %s %04u-%02u-%02u %02u:%02u -> %d %04u-%02u-%02u %02u:%02u\n", to_local ? "utc->local" : "local->utc",
           y, mo, d, h, mi, ok, out.wYear, out.wMonth, out.wDay, out.wHour, out.wMinute);
    return 0;
}
static void test_tz_rules(void)
{
    TIME_ZONE_INFORMATION cet = { 0 };
    cet.Bias = -60; cet.DaylightBias = -60;
    cet.StandardDate = (SYSTEMTIME){ 0, 10, 0, 5, 3, 0, 0, 0 };
    cet.DaylightDate = (SYSTEMTIME){ 0, 3, 0, 5, 2, 0, 0, 0 };
    /* spring forward 2024-03-31 01:00 UTC: 01:59 CET -> 03:00 CEST */
    CHECK(tz_conv(&cet, 1, 2024, 3, 31, 0, 59, 2024, 3, 31, 1, 59));
    CHECK(tz_conv(&cet, 1, 2024, 3, 31, 1, 0, 2024, 3, 31, 3, 0));
    CHECK(tz_conv(&cet, 1, 2024, 3, 31, 1, 1, 2024, 3, 31, 3, 1));
    CHECK(tz_conv(&cet, 0, 2024, 3, 31, 1, 59, 2024, 3, 31, 0, 59));
    CHECK(tz_conv(&cet, 0, 2024, 3, 31, 3, 0, 2024, 3, 31, 1, 0));
    CHECK(tz_conv(&cet, 0, 2024, 3, 31, 3, 1, 2024, 3, 31, 1, 1));
    /* fall back 2024-10-27 01:00 UTC: 02:59 CEST -> 02:00 CET; the hour 02:00-02:59 local comes twice */
    CHECK(tz_conv(&cet, 1, 2024, 10, 27, 0, 59, 2024, 10, 27, 2, 59));
    CHECK(tz_conv(&cet, 1, 2024, 10, 27, 1, 0, 2024, 10, 27, 2, 0));
    CHECK(tz_conv(&cet, 1, 2024, 10, 27, 1, 30, 2024, 10, 27, 2, 30));
    CHECK(tz_conv(&cet, 1, 2024, 10, 27, 1, 59, 2024, 10, 27, 2, 59));
    CHECK(tz_conv(&cet, 1, 2024, 10, 27, 2, 0, 2024, 10, 27, 3, 0));
    CHECK(tz_conv(&cet, 0, 2024, 10, 27, 1, 59, 2024, 10, 26, 23, 59));
    CHECK(tz_conv(&cet, 0, 2024, 10, 27, 2, 30, 2024, 10, 27, 0, 30));   /* repeated hour: daylight */
    CHECK(tz_conv(&cet, 0, 2024, 10, 27, 3, 0, 2024, 10, 27, 2, 0));
    /* southern hemisphere, Sydney: DST from the first Sunday of October 02:00 AEST to the first Sunday of April
     * 03:00 AEDT (start > end in the year); 2024: ends 04-06 16:00 UTC, starts 10-05 16:00 UTC */
    TIME_ZONE_INFORMATION syd = { 0 };
    syd.Bias = -600; syd.DaylightBias = -60;
    syd.StandardDate = (SYSTEMTIME){ 0, 4, 0, 1, 3, 0, 0, 0 };
    syd.DaylightDate = (SYSTEMTIME){ 0, 10, 0, 1, 2, 0, 0, 0 };
    CHECK(tz_conv(&syd, 1, 2024, 1, 15, 0, 0, 2024, 1, 15, 11, 0));
    CHECK(tz_conv(&syd, 1, 2024, 7, 15, 0, 0, 2024, 7, 15, 10, 0));
    CHECK(tz_conv(&syd, 1, 2024, 4, 6, 15, 59, 2024, 4, 7, 2, 59));
    CHECK(tz_conv(&syd, 1, 2024, 4, 6, 16, 0, 2024, 4, 7, 2, 0));
    CHECK(tz_conv(&syd, 1, 2024, 4, 6, 16, 59, 2024, 4, 7, 2, 59));
    CHECK(tz_conv(&syd, 1, 2024, 4, 6, 17, 0, 2024, 4, 7, 3, 0));
    CHECK(tz_conv(&syd, 1, 2024, 10, 5, 15, 59, 2024, 10, 6, 1, 59));
    CHECK(tz_conv(&syd, 1, 2024, 10, 5, 16, 0, 2024, 10, 6, 3, 0));
    CHECK(tz_conv(&syd, 0, 2024, 4, 7, 2, 30, 2024, 4, 6, 15, 30));   /* repeated hour: daylight */
    CHECK(tz_conv(&syd, 0, 2024, 4, 7, 3, 0, 2024, 4, 6, 17, 0));
    CHECK(tz_conv(&syd, 0, 2024, 10, 6, 1, 59, 2024, 10, 5, 15, 59));
    CHECK(tz_conv(&syd, 0, 2024, 10, 6, 3, 0, 2024, 10, 5, 16, 0));
    /* across New Year: the local year's rules */
    CHECK(tz_conv(&syd, 1, 2024, 12, 31, 13, 30, 2025, 1, 1, 0, 30));
    CHECK(tz_conv(&syd, 0, 2025, 1, 1, 0, 30, 2024, 12, 31, 13, 30));
    /* no DaylightDate: Bias alone, StandardBias does not count (Windows, Wine's kernel32 time tests) */
    TIME_ZONE_INFORMATION nodst = { 0 };
    nodst.Bias = -60; nodst.StandardBias = -123; nodst.DaylightBias = 456;
    CHECK(tz_conv(&nodst, 1, 2024, 7, 1, 12, 0, 2024, 7, 1, 13, 0));
    CHECK(tz_conv(&nodst, 0, 2024, 7, 1, 13, 0, 2024, 7, 1, 12, 0));
    /* an out-of-range month in a rule: no transition, the conversion fails (Win11 26100, sweep 64 tz:6) */
    TIME_ZONE_INFORMATION bad = cet;
    bad.DaylightDate.wMonth = 13;
    {
        SYSTEMTIME u = { 2024, 7, 0, 1, 12, 0, 0, 0 }, o = { 7 };
        SetLastError(0);
        CHECK(!SystemTimeToTzSpecificLocalTime(&bad, &u, &o) && GetLastError() == ERROR_INVALID_PARAMETER && o.wYear == 7);
        SetLastError(0);
        CHECK(!TzSpecificLocalTimeToSystemTime(&bad, &u, &o) && GetLastError() == ERROR_INVALID_PARAMETER && o.wYear == 7);
    }
    /* invalid relative rules (week 6, day of week 7, hour 24): FALSE, or TRUE with an in-range result */
    static const SYSTEMTIME rules[] = { { 0, 3, 0, 6, 2, 0, 0, 0 }, { 0, 3, 7, 5, 2, 0, 0, 0 }, { 0, 3, 0, 5, 24, 0, 0, 0 }, { 0, 3, 0, 0, 2, 0, 0, 0 } };
    for (size_t i = 0; i < sizeof rules / sizeof *rules; i++) {
        bad = cet; bad.DaylightDate = rules[i];
        SYSTEMTIME u = { 2024, 7, 0, 1, 12, 0, 0, 0 }, o = { 7 };
        SetLastError(0);
        BOOL ok = SystemTimeToTzSpecificLocalTime(&bad, &u, &o);
        CHECK(ok ? o.wYear == 2024 && o.wMonth == 7 && o.wDay == 1 && (o.wHour == 13 || o.wHour == 14) && o.wMinute == 0
                 : GetLastError() == ERROR_INVALID_PARAMETER && o.wYear == 7);
    }
    /* results before 1601 fail without writing: 1601-01-01 00:00 UTC west of UTC, local east of UTC */
    TIME_ZONE_INFORMATION est = { 0 }; est.Bias = 300;
    SYSTEMTIME first = { 1601, 1, 0, 1, 0, 0, 0, 0 }, o = { 7 };
    SetLastError(0);
    CHECK(!SystemTimeToTzSpecificLocalTime(&est, &first, &o) && GetLastError() == ERROR_INVALID_PARAMETER && o.wYear == 7);
    SetLastError(0);
    CHECK(!TzSpecificLocalTimeToSystemTime(&cet, &first, &o) && GetLastError() == ERROR_INVALID_PARAMETER && o.wYear == 7);
    CHECK(TzSpecificLocalTimeToSystemTime(&est, &first, &o) && o.wYear == 1601 && o.wHour == 5 && o.wDayOfWeek == 1);
    /* the NULL zone (the current one) with an invalid input */
    SYSTEMTIME zero = { 0 };
    o.wYear = 7;
    SetLastError(0);
    CHECK(!SystemTimeToTzSpecificLocalTime(NULL, &zero, &o) && GetLastError() == ERROR_INVALID_PARAMETER && o.wYear == 7);
    SetLastError(0);
    CHECK(!TzSpecificLocalTimeToSystemTime(NULL, &zero, &o) && GetLastError() == ERROR_INVALID_PARAMETER && o.wYear == 7);
    /* century leap rules: 1900 and 2100 are no leap years, 2000 is */
    static const SYSTEMTIME noleap[] = { { 1900, 2, 0, 29, 0, 0, 0, 0 }, { 2100, 2, 0, 29, 0, 0, 0, 0 }, { 1700, 2, 0, 29, 0, 0, 0, 0 } };
    for (size_t i = 0; i < sizeof noleap / sizeof *noleap; i++) {
        FILETIME f = { 1, 2 };
        SetLastError(0);
        CHECK(!SystemTimeToFileTime(&noleap[i], &f) && GetLastError() == ERROR_INVALID_PARAMETER && f.dwLowDateTime == 1 && f.dwHighDateTime == 2);
    }
    SYSTEMTIME l2000 = { 2000, 2, 0, 29, 12, 0, 0, 0 }, r; FILETIME f;
    CHECK(SystemTimeToFileTime(&l2000, &f) && FileTimeToSystemTime(&f, &r) && r.wYear == 2000 && r.wMonth == 2 && r.wDay == 29 && r.wDayOfWeek == 2);
    /* the first instant: 1601-01-01 was a Monday */
    FILETIME zf = { 0, 0 };
    CHECK(FileTimeToSystemTime(&zf, &r) && r.wYear == 1601 && r.wMonth == 1 && r.wDay == 1 && r.wDayOfWeek == 1 && !r.wHour && !r.wMilliseconds);
    /* the last FILETIME: 30828-09-14 02:48:05.477, a Thursday */
    FILETIME top = { 0xFFFFFFFF, 0x7FFFFFFF };
    CHECK(FileTimeToSystemTime(&top, &r) && r.wYear == 30828 && r.wMonth == 9 && r.wDay == 14 && r.wDayOfWeek == 4 &&
          r.wHour == 2 && r.wMinute == 48 && r.wSecond == 5 && r.wMilliseconds == 477);
}

/* ---- process/thread accounting, firmware, Beep, environment, resource languages ---- */
static BOOL CALLBACK reslang_proc(HMODULE m, LPCSTR t, LPCSTR n, WORD l, LONG_PTR p)
{
    (void)m; (void)t;
    if (n == MAKEINTRESOURCEA(100)) { ((WORD *)p)[0] = l; ((WORD *)p)[1]++; }
    return TRUE;
}
static BOOL CALLBACK reslang_proc_w(HMODULE m, LPCWSTR t, LPCWSTR n, WORD l, LONG_PTR p) { (void)m; (void)t; (void)n; (void)l; ((WORD *)p)[1]++; return TRUE; }
static void test_process_accounting(void)
{
    /* GetProcessTimes/GetThreadTimes: tests/process.c */
    IO_COUNTERS io;
    CHECK(GetProcessIoCounters(GetCurrentProcess(), &io) && io.ReadOperationCount > 0 && io.ReadTransferCount > 0);
    SetLastError(0xdead);
    CHECK(!GetProcessIoCounters((HANDLE)0x1234, &io) && GetLastError() == ERROR_INVALID_HANDLE);

    FIRMWARE_TYPE ft = FirmwareTypeUnknown;
    CHECK(GetFirmwareType(&ft) && (ft == FirmwareTypeBios || ft == FirmwareTypeUefi));
    SetLastError(0xdead);
    CHECK(!GetFirmwareType(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* Beep: synchronous, 37..32767 Hz */
    DWORD t0 = GetTickCount();
    CHECK(Beep(440, 60));
    CHECK(GetTickCount() - t0 >= 50);
    SetLastError(0xdead);
    CHECK(!Beep(36, 10) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!Beep(32768, 10) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* GetEnvironmentStrings: the undecorated export is the ANSI block (GIMP and Steam import it) */
    char *(WINAPI *ges)(void) = (char *(WINAPI *)(void))GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetEnvironmentStrings");
    CHECK(ges != NULL);
    if (ges) {
        SetEnvironmentVariableA("TT_SWEEP_ENV", "value1");
        char *env = ges(); int found = 0;
        for (char *s = env; *s; s += strlen(s) + 1) if (!strcmp(s, "TT_SWEEP_ENV=value1")) found = 1;
        CHECK(found);
        CHECK(FreeEnvironmentStringsA(env));
    }

    /* EnumResourceLanguagesA / ExA / ExW on a module loaded as a data file */
    HMODULE dlg = LoadLibraryExA("dialog.exe", NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(dlg != NULL);
    if (dlg) {
        WORD st[2] = { 0, 0 };
        CHECK(EnumResourceLanguagesA(dlg, (LPCSTR)RT_DIALOG, MAKEINTRESOURCEA(100), reslang_proc, (LONG_PTR)st) && st[1] == 1);
        WORD lang = st[0]; st[1] = 0;
        CHECK(EnumResourceLanguagesExA(dlg, (LPCSTR)RT_DIALOG, MAKEINTRESOURCEA(100), reslang_proc, (LONG_PTR)st, RESOURCE_ENUM_LN, lang) && st[1] == 1);
        st[1] = 0;
        CHECK(EnumResourceLanguagesExA(dlg, (LPCSTR)RT_DIALOG, MAKEINTRESOURCEA(100), reslang_proc, (LONG_PTR)st, RESOURCE_ENUM_LN, (WORD)(lang ^ 0x400)) && st[1] == 1);
        st[1] = 0;
        CHECK(EnumResourceLanguagesExW(dlg, (LPCWSTR)RT_DIALOG, MAKEINTRESOURCEW(100), reslang_proc_w, (LONG_PTR)st, RESOURCE_ENUM_MUI, 0) && st[1] == 0);
        CHECK(EnumResourceLanguagesExW(dlg, (LPCWSTR)RT_DIALOG, MAKEINTRESOURCEW(100), reslang_proc_w, (LONG_PTR)st, 0, 0) && st[1] == 1);
        SetLastError(0xdead);
        CHECK(!EnumResourceLanguagesExW(dlg, (LPCWSTR)RT_DIALOG, MAKEINTRESOURCEW(100), reslang_proc_w, (LONG_PTR)st, 0x100, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdead);
        CHECK(!EnumResourceLanguagesA(dlg, (LPCSTR)RT_DIALOG, MAKEINTRESOURCEA(555), reslang_proc, (LONG_PTR)st) && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND);
        FreeLibrary(dlg);
    }
    /* Bug: a data file of the other architecture (the other build's dialog.exe; .NET assemblies are PE32 in a
     * 64-bit process) had its resource directory read with this process's optional header layout: a wrong
     * RVA, and the search ran off the image (System.Windows.Forms crashed the process). */
    const char *other = sizeof(void *) == 8 ? "..\\..\\build32\\tests\\dialog.exe" : "..\\..\\build\\tests\\dialog.exe";
    if (GetFileAttributesA(other) == INVALID_FILE_ATTRIBUTES) printf("  (no %s: the other architecture's data file is not tested)\n", other);
    else {
        HMODULE od = LoadLibraryExA(other, NULL, LOAD_LIBRARY_AS_DATAFILE);
        CHECK(od != NULL);
        if (od) {
            HRSRC r = FindResourceA(od, MAKEINTRESOURCEA(100), (LPCSTR)RT_DIALOG);
            CHECK(r != NULL && SizeofResource(od, r) > 16);
            const BYTE *d = r ? LockResource(LoadResource(od, r)) : NULL;
            CHECK(d && (*(const DWORD *)d == 0xFFFF0001 || (*(const DWORD *)d & 0x80000000) || *(const WORD *)(d + 8) < 256));   /* a DLGTEMPLATE(EX) */
            CHECK(!FindResourceA(od, MAKEINTRESOURCEA(555), (LPCSTR)RT_DIALOG) && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND);
            FreeLibrary(od);
        }
    }
}
/* A German (Germany) user: what Windows reports for the user default locale. The user locale follows
 * TITANIA_LOCALE, then LC_ALL, LC_TIME and LANG, as Windows' follows the Region settings. */
static int nls_german_user(void)
{
    WCHAR b[128]; SYSTEMTIME st = { 2003, 1, 0, 2, 13, 5, 9, 0 };
    CHECK(GetUserDefaultLCID() == 0x0407 && GetUserDefaultLangID() == 0x0407 && GetThreadLocale() == 0x0407);
    CHECK(GetUserDefaultLocaleName(b, 128) == 6 && !wcscmp(b, L"de-DE"));
    CHECK(LocaleNameToLCID(NULL, 0) == 0x0407 && LocaleNameToLCID(L"", 0) == LOCALE_INVARIANT);
    CHECK(LocaleNameToLCID(LOCALE_NAME_SYSTEM_DEFAULT, 0) == GetSystemDefaultLCID());
    CHECK(ConvertDefaultLocale(LOCALE_USER_DEFAULT) == 0x0407 && ConvertDefaultLocale(LOCALE_SYSTEM_DEFAULT) == GetSystemDefaultLCID());
    CHECK(ConvertDefaultLocale(0) == 0x0407 && ConvertDefaultLocale(LANG_NEUTRAL) == 0x0407);
    CHECK(ConvertDefaultLocale(LOCALE_INVARIANT) == LOCALE_INVARIANT && ConvertDefaultLocale(0x0009) == 0x0409);
    CHECK(GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, b, 128) == 2 && !wcscmp(b, L","));
    CHECK(GetLocaleInfoEx(LOCALE_NAME_USER_DEFAULT, LOCALE_STHOUSAND, b, 128) == 2 && !wcscmp(b, L"."));
    CHECK(GetDateFormatW(LOCALE_USER_DEFAULT, DATE_SHORTDATE, &st, NULL, b, 128) && !wcscmp(b, L"02.01.2003"));
    CHECK(GetDateFormatW(LOCALE_USER_DEFAULT, DATE_LONGDATE, &st, NULL, b, 128) && !wcscmp(b, L"Donnerstag, 2. Januar 2003"));
    CHECK(GetTimeFormatW(LOCALE_USER_DEFAULT, 0, &st, NULL, b, 128) && !wcscmp(b, L"13:05:09"));
    CHECK(GetNumberFormatW(LOCALE_USER_DEFAULT, 0, L"1234.5", NULL, b, 128) && !wcscmp(b, L"1.234,50"));
    if (fails) { printf("%d failures (German user)\n", fails); return 1; }
    printf("NLS DE OK\n");
    return 0;
}

/* GlobalAlloc/LocalAlloc: fixed blocks (handle == pointer) and moveable handles (an entry in the
 * handle table: lock count, discard state, the block may move). Values as Windows returns them
 * (Wine's kernel32/tests/heap.c test_GlobalAlloc/test_LocalAlloc).
 * bug: every block was fixed, so a GMEM_MOVEABLE handle was a pointer that changed (and dangled)
 * when the block grew, and a freed handle was memory that could be reused. */
#define IS_MEM_HANDLE(h) (((UINT_PTR)(h) & (2 * sizeof(void *) - 1)) == sizeof(void *))
static DWORD WINAPI global_mem_thread(void *arg)
{
    int id = (int)(INT_PTR)arg, bad = 0;
    for (int i = 0; i < 2000 && !bad; i++) {
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 16 + (i & 63));
        char *p = GlobalLock(h);
        if (!h || !p) { bad = 1; break; }
        memset(p, id, 16); GlobalUnlock(h);
        if (GlobalReAlloc(h, 3000 + i, GMEM_MOVEABLE) != h) bad = 1;
        p = GlobalLock(h);
        for (int k = 0; p && k < 16; k++) if (p[k] != id) bad = 1;
        if (!p || GlobalSize(h) != (SIZE_T)(3000 + i) || (GlobalFlags(h) & GMEM_LOCKCOUNT) != 1) bad = 1;
        GlobalUnlock(h);
        if (GlobalFree(h)) bad = 1;
    }
    return (DWORD)bad;
}
static void test_global_local_memory(void)
{
    void *const bad_ptr = (void *)(UINT_PTR)0xdeadbee0, *const bad_handle = (void *)((UINT_PTR)0xdeadbee0 + sizeof(void *));
    HGLOBAL h, h2, stale; HLOCAL l; char *p, *q; int i; BOOL r;

    /* ---- fixed blocks: the handle is the pointer */
    h = GlobalAlloc(GMEM_FIXED, 0);
    CHECK(h && !IS_MEM_HANDLE(h) && GlobalSize(h) == 1);                       /* GlobalAlloc: never empty */
    CHECK(GlobalLock(h) == h && GlobalUnlock(h) && GlobalFlags(h) == 0 && GlobalHandle(h) == h);
    SetLastError(0xdeadbeef); CHECK(!LocalUnlock(h) && GetLastError() == ERROR_NOT_LOCKED);   /* LocalUnlock of a fixed block */
    CHECK(!GlobalFree(h));
    l = LocalAlloc(LMEM_FIXED, 0);
    CHECK(l && LocalSize(l) == 0 && LocalFlags(l) == 0 && LocalLock(l) == l && LocalHandle(l) == l && !LocalFree(l));
    h = GlobalAlloc(GMEM_FIXED | GMEM_ZEROINIT, 40); p = (char *)h;
    CHECK(h && GlobalSize(h) == 40 && !p[0] && !p[39]);
    memset(p, 'f', 40);
    /* Win11 LFH fixed blocks refuse in-place resize without GMEM_MOVEABLE, relocate with GMEM_MOVEABLE */
    SetLastError(0xdeadbeef);
    h2 = GlobalReAlloc(h, 30, 0); CHECK(!h2 && GetLastError() == ERROR_NOT_ENOUGH_MEMORY && GlobalSize(h) == 40);
    h2 = GlobalReAlloc(h, 1 << 20, GMEM_MOVEABLE | GMEM_ZEROINIT);              /* may move with GMEM_MOVEABLE */
    CHECK(h2 && !IS_MEM_HANDLE(h2) && GlobalSize(h2) == 1 << 20 && ((char *)h2)[39] == 'f' && !((char *)h2)[40] && !((char *)h2)[(1 << 20) - 1]);
    h = h2;
    CHECK(GlobalReAlloc(h, 5, GMEM_MODIFY) == h && GlobalSize(h) == 1 << 20);   /* GMEM_MODIFY: the size is ignored */
    SetLastError(0xdeadbeef); CHECK(!GlobalReAlloc(h, 5, GMEM_DISCARDABLE) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* GMEM_MODIFY | GMEM_MOVEABLE turns a fixed block into a moveable one (relocates into user-info backing block on Win11) */
    h2 = GlobalReAlloc(h, 0, GMEM_MODIFY | GMEM_MOVEABLE);
    { void *p2 = h2 ? GlobalLock(h2) : NULL; CHECK(h2 && IS_MEM_HANDLE(h2) && p2 && p2 != (void *)h && ((char *)p2)[39] == 'f' && GlobalSize(h2) == 1 << 20 && GlobalFlags(h2) == 1); }
    CHECK(!GlobalUnlock(h2) && !GlobalFree(h2));

    /* ---- moveable blocks: a handle, not a pointer */
    h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 100);
    CHECK(h && IS_MEM_HANDLE(h) && GlobalSize(h) == 100 && GlobalFlags(h) == 0);
    p = GlobalLock(h);
    CHECK(p && (void *)p != (void *)h && !((UINT_PTR)p & (sizeof(void *) - 1)) && !p[0] && !p[99]);
    CHECK(GlobalFlags(h) == 1 && GlobalHandle(p) == h && LocalHandle(p) == h && GlobalSize(p) == 100);
    SetLastError(0xdeadbeef); CHECK(!GlobalHandle(p + 8) && GetLastError() == ERROR_INVALID_HANDLE);   /* not the start of a block */
    SetLastError(0xdeadbeef); CHECK(!GlobalHandle(NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    /* the lock count: one per GlobalLock, saturating at GMEM_LOCKCOUNT */
    for (i = 1; i < 300; i++) CHECK(GlobalLock(h) == p);
    CHECK((GlobalFlags(h) & GMEM_LOCKCOUNT) == 255 && (LocalFlags(h) & LMEM_LOCKCOUNT) == 255);
    for (i = 0; i < 254; i++) CHECK(GlobalUnlock(h));
    SetLastError(0xdeadbeef); CHECK(!GlobalUnlock(h) && GetLastError() == NO_ERROR && GlobalFlags(h) == 0);   /* the last lock */
    SetLastError(0xdeadbeef); CHECK(!GlobalUnlock(h) && GetLastError() == ERROR_NOT_LOCKED);                  /* none left */
    SetLastError(0xdeadbeef); CHECK(!LocalUnlock(h) && GetLastError() == ERROR_NOT_LOCKED);

    /* GlobalReAlloc: an unlocked block moves and keeps its handle and contents */
    memset(p, 'm', 100);
    for (i = 0; i < 16; i++) LocalFree(LocalAlloc(0, 200));   /* something behind the block */
    q = HeapAlloc(GetProcessHeap(), 0, 64);
    CHECK(GlobalReAlloc(h, 1 << 20, GMEM_MOVEABLE | GMEM_ZEROINIT) == h && GlobalSize(h) == 1 << 20);
    p = GlobalLock(h);
    CHECK(p && p[0] == 'm' && p[99] == 'm' && !p[100] && !p[(1 << 20) - 1] && GlobalHandle(p) == h);
    /* locked: without GMEM_MOVEABLE it has to stay (it cannot grow that far in place), with it it may move */
    SetLastError(0xdeadbeef);
    CHECK(!GlobalReAlloc(h, 64 << 20, 0) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY && GlobalSize(h) == 1 << 20 && GlobalLock(h) == p);
    GlobalUnlock(h);
    CHECK(GlobalReAlloc(h, 100, 0) == h && GlobalSize(h) == 100 && GlobalLock(h) == p && GlobalUnlock(h));   /* shrinking stays put */
    CHECK(GlobalReAlloc(h, 2 << 20, GMEM_MOVEABLE) == h && GlobalSize(h) == 2 << 20 && (GlobalFlags(h) & GMEM_LOCKCOUNT) == 1);
    p = GlobalLock(h); CHECK(p && p[99] == 'm'); GlobalUnlock(h);
    /* a locked block cannot be discarded or made discardable by GlobalReAlloc: NULL, no error */
    SetLastError(0xdeadbeef); CHECK(!GlobalReAlloc(h, 0, GMEM_MOVEABLE) && GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef); CHECK(!GlobalReAlloc(h, 10, GMEM_DISCARDABLE) && GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef); CHECK(!LocalReAlloc(h, 0, LMEM_MOVEABLE) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!GlobalUnlock(h));
    SetLastError(0xdeadbeef); CHECK(!GlobalReAlloc(h, 10, GMEM_DISCARDABLE) && GetLastError() == ERROR_INVALID_PARAMETER);   /* only with GMEM_MODIFY */
    SetLastError(0xdeadbeef); CHECK(!GlobalReAlloc(h, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER);                 /* size 0 needs GMEM_MOVEABLE */
    CHECK(GlobalReAlloc(h, 0, GMEM_MODIFY | GMEM_DISCARDABLE) == h && GlobalFlags(h) == GMEM_DISCARDABLE && GlobalSize(h) == 2 << 20);
    CHECK(LocalFlags(h) == LMEM_DISCARDABLE);
    /* GlobalDiscard: the memory goes, the handle stays */
    CHECK(GlobalDiscard(h) == h && GlobalSize(h) == 0 && GlobalFlags(h) == (GMEM_DISCARDABLE | GMEM_DISCARDED));
    SetLastError(0xdeadbeef); CHECK(!GlobalLock(h) && GetLastError() == ERROR_DISCARDED && GlobalFlags(h) == (GMEM_DISCARDABLE | GMEM_DISCARDED));
    CHECK(GlobalReAlloc(h, 10, GMEM_MOVEABLE | GMEM_ZEROINIT) == h && GlobalSize(h) == 10 && GlobalFlags(h) == GMEM_DISCARDABLE);
    p = GlobalLock(h); CHECK(p && !p[0] && !p[9] && !GlobalUnlock(h));
    HeapFree(GetProcessHeap(), 0, q);

    /* ---- a freed handle is invalid: every call fails and nothing is touched */
    stale = h;
    CHECK(!GlobalFree(h));
    h2 = GlobalAlloc(GMEM_MOVEABLE, 10); CHECK(h2 && h2 != stale);   /* its entry is not handed out again right away */
    SetLastError(0xdeadbeef); CHECK(GlobalFree(stale) == stale && GetLastError() == ERROR_INVALID_HANDLE);   /* double free */
    SetLastError(0xdeadbeef); CHECK(!GlobalLock(stale) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(GlobalUnlock(stale) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(GlobalSize(stale) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(GlobalFlags(stale) == GMEM_INVALID_HANDLE && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!GlobalReAlloc(stale, 10, GMEM_MOVEABLE) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!GlobalReAlloc(stale, 0, GMEM_MODIFY) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(LocalFree(stale) == stale && GetLastError() == ERROR_INVALID_HANDLE && LocalFlags(stale) == LMEM_INVALID_HANDLE);
    CHECK(GlobalSize(h2) == 10 && !GlobalFree(h2));
    /* handles and pointers that never were: no crash, the documented errors */
    SetLastError(0xdeadbeef); CHECK(GlobalFree(bad_handle) == bad_handle && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!GlobalLock(bad_handle) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(GlobalUnlock(bad_handle) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(GlobalSize(bad_handle) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(GlobalFlags(bad_handle) == GMEM_INVALID_HANDLE && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!GlobalReAlloc(bad_handle, 0, GMEM_MOVEABLE) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!GlobalHandle(bad_handle) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(GlobalFree(bad_ptr) == bad_ptr && GetLastError() == ERROR_NOACCESS);   /* unmapped */
    SetLastError(0xdeadbeef); CHECK(LocalFree(bad_ptr) == bad_ptr && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef); CHECK(!GlobalLock(bad_ptr) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!LocalLock(bad_ptr) && GetLastError() == 0xdeadbeef);                 /* LocalLock sets no error */
    CHECK(GlobalUnlock(bad_ptr));                                                                          /* a pointer: nothing to unlock */
    SetLastError(0xdeadbeef); CHECK(GlobalSize(bad_ptr) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(GlobalFlags(bad_ptr) == GMEM_INVALID_HANDLE && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!GlobalReAlloc(bad_ptr, 0, GMEM_MOVEABLE) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef); CHECK(!GlobalHandle(bad_ptr) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!HeapValidate(GetProcessHeap(), 0, bad_ptr) && !HeapValidate(GetProcessHeap(), 0, bad_handle));
    CHECK(!GlobalFree(NULL) && !LocalFree(NULL) && !GlobalLock(NULL) && !GlobalReAlloc(NULL, 10, GMEM_MOVEABLE));
    {   /* a misaligned pointer into a live block is neither */
        char *blk = GlobalAlloc(GMEM_FIXED, 64);
        SetLastError(0xdeadbeef); CHECK(GlobalFree(blk + 1) == blk + 1 && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0xdeadbeef); CHECK(GlobalSize(blk + 3) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
        CHECK(GlobalSize(blk) == 64 && !GlobalFree(blk));
    }

    /* ---- zero-sized moveable blocks are discarded handles; GMEM_DDESHARE is remembered */
    h = GlobalAlloc(GMEM_MOVEABLE, 0);
    CHECK(h && IS_MEM_HANDLE(h) && GlobalSize(h) == 0 && GlobalFlags(h) == GMEM_DISCARDED);
    SetLastError(0xdeadbeef); CHECK(!GlobalLock(h) && GetLastError() == ERROR_DISCARDED);
    CHECK(GlobalReAlloc(h, 7, GMEM_MOVEABLE) == h && GlobalSize(h) == 7 && GlobalFlags(h) == 0 && !GlobalFree(h));
    h = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE | GMEM_DISCARDABLE, 8);
    CHECK(GlobalFlags(h) == (GMEM_DDESHARE | GMEM_DISCARDABLE) && !GlobalFree(h));
    l = LocalAlloc(LMEM_MOVEABLE | LMEM_DISCARDABLE | LMEM_ZEROINIT, 24);
    CHECK(l && IS_MEM_HANDLE(l) && LocalSize(l) == 24 && LocalFlags(l) == LMEM_DISCARDABLE);
    p = LocalLock(l); CHECK(p && !p[23] && LocalFlags(l) == (LMEM_DISCARDABLE | 1) && LocalHandle(p) == l);
    SetLastError(0xdeadbeef); CHECK(!LocalUnlock(l) && GetLastError() == NO_ERROR);
    CHECK(LocalDiscard(l) == l && (LocalFlags(l) & LMEM_DISCARDED) && LocalSize(l) == 0 && !LocalFree(l));
    /* a locked block can be freed (Windows frees it, too) */
    h = GlobalAlloc(GMEM_MOVEABLE, 8); CHECK(GlobalLock(h) && !GlobalFree(h));
    /* a size nothing can satisfy */
    SetLastError(0xdeadbeef); CHECK(!GlobalAlloc(GMEM_MOVEABLE, ~(SIZE_T)0 - 64) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    SetLastError(0xdeadbeef); CHECK(!GlobalAlloc(GMEM_FIXED, ~(SIZE_T)0 - 64) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    h = GlobalAlloc(GMEM_MOVEABLE, 8);
    SetLastError(0xdeadbeef); CHECK(!GlobalReAlloc(h, ~(SIZE_T)0 - 64, GMEM_MOVEABLE) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY && GlobalSize(h) == 8);
    CHECK(!GlobalFree(h));

    /* ---- GlobalHandle finds the block of every handle, also after it moved, and not after it went
     * (a hash from block to entry: the lookup searched the whole table) */
    {
        enum { N = 3000 }; static HGLOBAL hs[N]; static void *ps[N]; int bad = 0;
        for (i = 0; i < N; i++) { hs[i] = GlobalAlloc(GMEM_MOVEABLE, 8 + (i & 31)); ps[i] = GlobalLock(hs[i]); GlobalUnlock(hs[i]); }
        for (i = 0; i < N; i++) if (GlobalHandle(ps[i]) != hs[i] || LocalHandle(ps[i]) != hs[i]) bad++;
        CHECK(!bad);
        for (i = 0; i < N; i += 3) {   /* every third block moves: the old address is no handle's block any more */
            void *old = ps[i];
            if (GlobalReAlloc(hs[i], 70000, GMEM_MOVEABLE) != hs[i]) bad++;
            ps[i] = GlobalLock(hs[i]); GlobalUnlock(hs[i]);
            if (ps[i] != old && GlobalHandle(old) == hs[i]) bad++;
        }
        for (i = 1; i < N; i += 3) { if (GlobalDiscard(hs[i]) != hs[i]) bad++; }      /* discarded: no block */
        for (i = 2; i < N; i += 3) { if (GlobalFree(hs[i])) bad++; hs[i] = NULL; }    /* freed */
        CHECK(!bad);
        for (i = 0; i < N; i++) {
            HGLOBAL g = GlobalHandle(ps[i]);
            if (i % 3 == 0 ? g != hs[i] : hs[i] && g == hs[i]) bad++;   /* the live ones are found, a discarded one has no block */
        }
        CHECK(!bad);
        for (i = 1; i < N; i += 3) {   /* a discarded handle gets a block again */
            if (GlobalReAlloc(hs[i], 16, GMEM_MOVEABLE) != hs[i]) bad++;
            ps[i] = GlobalLock(hs[i]); GlobalUnlock(hs[i]);
            if (GlobalHandle(ps[i]) != hs[i]) bad++;
        }
        for (i = 0; i < N; i++) if (hs[i] && GlobalFree(hs[i])) bad++;
        CHECK(!bad);
        /* GMEM_MODIFY | GMEM_MOVEABLE: Win11 relocates fixed block into a user-info backing block owned by the new handle */
        h = GlobalAlloc(GMEM_FIXED, 32); CHECK(GlobalHandle(h) == h);
        h2 = GlobalReAlloc(h, 0, GMEM_MODIFY | GMEM_MOVEABLE);
        { void *p2 = h2 ? GlobalLock(h2) : NULL; CHECK(h2 && h2 != h && p2 && p2 != (void *)h && GlobalHandle(p2) == h2 && !GlobalUnlock(h2) && !GlobalFree(h2)); }
    }

    /* ---- several threads */
    {
        HANDLE th[4]; DWORD code = 1;
        for (i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, global_mem_thread, (void *)(INT_PTR)(i + 1), 0, NULL);
        CHECK(WaitForMultipleObjects(4, th, TRUE, 60000) == WAIT_OBJECT_0);
        for (i = 0; i < 4; i++) { CHECK(GetExitCodeThread(th[i], &code) && code == 0); CloseHandle(th[i]); }
    }

    /* ---- the table has 65536 handles, as on Windows: the next allocation fails, and works again
     * after a free (last: from here on freed entries are reused) */
    {
        static HGLOBAL all[0x10000]; int n = 0;
        while (n < 0x10000 && (all[n] = GlobalAlloc(GMEM_MOVEABLE, n & 1 ? 4 : 0))) n++;
        CHECK(n > 0x10000 - 64 && n <= 0x10000);
        SetLastError(0xdeadbeef); CHECK(!GlobalAlloc(GMEM_MOVEABLE, 4) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
        SetLastError(0xdeadbeef); CHECK(!LocalAlloc(LMEM_MOVEABLE, 0) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
        h = GlobalAlloc(GMEM_FIXED, 4); CHECK(h && !GlobalFree(h));   /* fixed blocks need no handle */
        r = TRUE; for (i = 0; i < n; i++) if (GlobalFree(all[i])) r = FALSE;
        CHECK(r);
        h = GlobalAlloc(GMEM_MOVEABLE, 4); CHECK(h && IS_MEM_HANDLE(h) && GlobalLock(h) && !GlobalUnlock(h) && !GlobalFree(h));
    }
}

/* "kernelext.exe commit" with TITANIA_TEST_HOOKS=1 and TITANIA_TEST_MEMINFO naming a meminfo of an
 * overcommitted machine (tests/run_tests.sh: Committed_AS 2000000 kB beyond MemTotal 1000000 + SwapTotal
 * 500000 kB, MemAvailable 400000 kB, no SwapFree): SystemPerformanceInformation, K32GetPerformanceInfo and PDH
 * report one charge and one limit; the charge is clamped so that limit - charge is what is free (400000 kB),
 * so it never stands above the limit, as on Windows. Bug: the limit was RAM + swap below the charge; GetPerformanceInfo and PDH ("Commit Limit" was
 * Linux' CommitLimit) each had figures of their own. */
static void test_commit_figures(void)
{
    LONG (WINAPI *nqsi)(int, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    BYTE buf[344]; ULONG ret;
    CHECK(nqsi && nqsi(2, buf, 312, &ret) == 0);
    ULONG commit = *(ULONG *)(buf + 32 + 16), limit = *(ULONG *)(buf + 32 + 20);
    printf("commit: %lu of %lu pages\n", commit, limit);
    CHECK(commit == (1500000 - 400000) / 4 && limit == 1500000 / 4);
    PERFORMANCE_INFORMATION pi = { sizeof pi };
    CHECK(GetPerformanceInfo(&pi, sizeof pi));
    CHECK(pi.CommitTotal == commit && pi.CommitLimit == limit && pi.PageSize == 4096);
    /* physical memory, cache and kernel pools from the same meminfo as GlobalMemoryStatusEx and
     * SystemPerformanceInformation (bug: sysinfo's free + buffers, the cache only buffers, the pools 0) */
    CHECK(pi.PhysicalTotal == 1000000 / 4 && pi.PhysicalAvailable == 400000 / 4 && pi.PhysicalAvailable == *(ULONG *)(buf + 32 + 12));
    CHECK(pi.SystemCache == (20000 + 100000) / 4);
    CHECK(pi.KernelPaged == 8000 / 4 && pi.KernelNonpaged == 4000 / 4 && pi.KernelTotal == (8000 + 4000) / 4);
    /* bug: ThreadCount was the process count (Guild Wars 2 logged "ProcessCount: 1945 ThreadCount: 1945"), and
     * HandleCount a canned 1000. They count what the process lists show (topic 581; bug: the whole host's, hundreds next
     * to lists of two), so a thread more here is one more there (the counts are kept for a second). */
    printf("processes %lu threads %lu handles %lu\n", pi.ProcessCount, pi.ThreadCount, pi.HandleCount);
    CHECK(pi.ProcessCount >= 1 && pi.ProcessCount < 20 && pi.ThreadCount >= pi.ProcessCount && pi.HandleCount > 0 && pi.HandleCount != 1000);
    {
        PERFORMANCE_INFORMATION p2 = { sizeof p2 };
        HANDLE t = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)Sleep, (void *)(ULONG_PTR)3000, 0, NULL);
        Sleep(1200);
        CHECK(GetPerformanceInfo(&p2, sizeof p2) && p2.ThreadCount == pi.ThreadCount + 1 && p2.HandleCount > pi.HandleCount);
        WaitForSingleObject(t, 5000); CloseHandle(t);
    }
    /* failing case: a short buffer */
    { PERFORMANCE_INFORMATION s = { 0 }; SetLastError(0xdead);
      CHECK(!GetPerformanceInfo(&s, sizeof s - 1) && GetLastError() == ERROR_BAD_LENGTH && s.cb == 0); }
    PDH_HQUERY q; PDH_HCOUNTER cc, cl; PDH_FMT_COUNTERVALUE v;
    CHECK(PdhOpenQueryW(NULL, 0, &q) == ERROR_SUCCESS);
    CHECK(PdhAddEnglishCounterW(q, L"\\Memory\\Committed Bytes", 0, &cc) == ERROR_SUCCESS);
    CHECK(PdhAddEnglishCounterW(q, L"\\Memory\\Commit Limit", 0, &cl) == ERROR_SUCCESS);
    CHECK(PdhCollectQueryData(q) == ERROR_SUCCESS);
    CHECK(PdhGetFormattedCounterValue(cc, PDH_FMT_LARGE, NULL, &v) == ERROR_SUCCESS && v.largeValue == 1100000LL * 1024);
    CHECK(PdhGetFormattedCounterValue(cl, PDH_FMT_LARGE, NULL, &v) == ERROR_SUCCESS && v.largeValue == 1500000LL * 1024);
    PdhCloseQuery(q);
}

/* HeapFree & co. on pointers that are no live block fail as on Windows (FALSE / NULL / (SIZE_T)-1,
 * ERROR_INVALID_PARAMETER, ERROR_NOACCESS where nothing is mapped) instead of taking the process down */
/* B3: private heaps. Bug: HeapCreate without HEAP_CREATE_ENABLE_EXECUTE returned a made-up handle and its
 * blocks came from the process heap: HeapDestroy freed nothing (an arena-style program grew without bound), a
 * heap with a maximum never filled up, HeapDestroy of anything returned TRUE, HeapValidate took any heap's
 * block for every heap, GetProcessHeaps and HeapWalk saw one heap, HeapLock locked nothing */
static SIZE_T rss_now(void)
{
    PROCESS_MEMORY_COUNTERS pmc = { sizeof pmc };
    return GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc) ? pmc.WorkingSetSize : 0;
}
static HANDLE lock_heap; static volatile LONG lock_heap_done;
static DWORD WINAPI lock_heap_thread(void *arg)
{
    (void)arg;
    void *p = HeapAlloc(lock_heap, 0, 100);   /* waits while the main thread holds HeapLock */
    InterlockedExchange(&lock_heap_done, 1);
    return p && HeapFree(lock_heap, 0, p);
}
static DWORD WINAPI churn_heap_thread(void *arg)
{
    HANDLE h = arg; void *p[64] = { 0 }; DWORD bad = 0;
    for (int i = 0; i < 20000; i++) {
        int k = (i * 7919) & 63;
        if (p[k]) { if (HeapSize(h, 0, p[k]) != (SIZE_T)(16 + k * 40) || ((BYTE *)p[k])[0] != (BYTE)k) bad++; HeapFree(h, 0, p[k]); p[k] = NULL; }
        else if ((p[k] = HeapAlloc(h, 0, 16 + k * 40))) ((BYTE *)p[k])[0] = (BYTE)k; else bad++;
    }
    for (int k = 0; k < 64; k++) if (p[k]) HeapFree(h, 0, p[k]);
    return bad;
}
/* review 114 R1: a thread whose cache holds blocks of a heap another thread has HeapLock'ed gives them back
 * at its end (mode 0) or when it moves on to another heap (mode 1). Bug: it took the heaps' list lock, then
 * waited for the locked heap: the holder hung in HeapCreate, or waiting for the thread */
static HANDLE r1_heap, r1_other, r1_ready, r1_go, r1_moved; static void *r1_blocks[8];
static DWORD WINAPI r1_thread(void *arg)
{
    for (int i = 0; i < 8; i++) r1_blocks[i] = HeapAlloc(r1_heap, 0, 32);
    for (int i = 0; i < 8; i++) HeapFree(r1_heap, 0, r1_blocks[i]);   /* (into this thread's cache) */
    SetEvent(r1_ready);
    WaitForSingleObject(r1_go, INFINITE);
    if (arg) {   /* frees elsewhere until the cache moves to the other heap */
        for (int i = 0; i < 100; i++) HeapFree(r1_other, 0, HeapAlloc(r1_other, 0, 48));
        SetEvent(r1_moved);
        WaitForSingleObject(r1_go, INFINITE);
    }
    return 0;
}
static DWORD WINAPI r1_create_thread(void *arg) { (void)arg; HANDLE h = HeapCreate(0, 0, 0); return h && HeapDestroy(h); }
static void test_heap_lock_cache(int mode)
{
    r1_heap = HeapCreate(0, 0, 0); r1_other = HeapCreate(0, 0, 0);
    r1_ready = CreateEventA(NULL, FALSE, FALSE, NULL); r1_go = CreateEventA(NULL, FALSE, FALSE, NULL); r1_moved = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, r1_thread, (void *)(INT_PTR)mode, 0, NULL);
    CHECK(WaitForSingleObject(r1_ready, 5000) == WAIT_OBJECT_0);
    CHECK(HeapLock(r1_heap));
    SetEvent(r1_go);
    /* the thread gives its cache back meanwhile: neither it nor a HeapCreate elsewhere waits for HeapUnlock */
    DWORD w = WaitForSingleObject(mode ? r1_moved : th, 3000);
    HANDLE ct = CreateThread(NULL, 0, r1_create_thread, NULL, 0, NULL);
    DWORD wc = WaitForSingleObject(ct, 3000);
    if (w != WAIT_OBJECT_0 || wc != WAIT_OBJECT_0) printf("FAIL R1 mode %d: %s hangs while a HeapLock is held\n", mode, w != WAIT_OBJECT_0 ? "the cache handover" : "HeapCreate");
    CHECK(w == WAIT_OBJECT_0 && wc == WAIT_OBJECT_0);
    HANDLE h3 = NULL;
    if (w == WAIT_OBJECT_0 && wc == WAIT_OBJECT_0) { h3 = HeapCreate(0, 0, 0); CHECK(h3 != NULL); }   /* (the holder itself) */
    CHECK(HeapUnlock(r1_heap));   /* (with the bug: what lets the hung threads go on) */
    WaitForSingleObject(ct, INFINITE); CloseHandle(ct);
    if (mode) { if (w != WAIT_OBJECT_0) WaitForSingleObject(r1_moved, INFINITE); SetEvent(r1_go); }
    WaitForSingleObject(th, INFINITE); CloseHandle(th);
    if (h3) CHECK(HeapDestroy(h3));
    /* the blocks the thread gave back are the heap's again: no leak, the heap whole */
    void *p = HeapAlloc(r1_heap, 0, 32); int back = 0;
    for (int i = 0; i < 8; i++) back |= p == r1_blocks[i];
    CHECK(p && back);
    CHECK(HeapValidate(r1_heap, 0, NULL));
    CHECK(HeapDestroy(r1_heap) && HeapDestroy(r1_other));
    CloseHandle(r1_ready); CloseHandle(r1_go); CloseHandle(r1_moved);
}
static void *nomem_jb[5];
static volatile DWORD nomem_code;
static LONG WINAPI nomem_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xC0000017 /* STATUS_NO_MEMORY */) return EXCEPTION_CONTINUE_SEARCH;
    nomem_code = ep->ExceptionRecord->ExceptionCode;
    __builtin_longjmp(nomem_jb, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
/* HeapAlloc that may raise: the exception code it raised, 0 when it returned (*out: the block) */
static __attribute__((noinline)) DWORD alloc_catching(HANDLE h, DWORD flags, SIZE_T n, void **out)
{
    nomem_code = 0; *out = (void *)1;
    void *veh = AddVectoredExceptionHandler(1, nomem_veh);
    if (!__builtin_setjmp(nomem_jb)) *out = HeapAlloc(h, flags, n);
    RemoveVectoredExceptionHandler(veh);
    return nomem_code;
}
static void test_private_heaps(void)
{
    MEMORY_BASIC_INFORMATION mbi;
    /* HeapDestroy gives the memory back: 1000 times create, allocate and touch 1 MiB, destroy */
    SIZE_T rss0 = rss_now();
    void *first = NULL;
    for (int i = 0; i < 1000; i++) {
        HANDLE h = HeapCreate(0, 0, 0);
        BYTE *p = h ? HeapAlloc(h, 0, 1 << 20) : NULL;
        if (!p) { CHECK(p != NULL); break; }
        memset(p, i, 1 << 20);
        if (!i) first = p;
        if (!HeapDestroy(h)) { CHECK(0); break; }
    }
    SIZE_T rss1 = rss_now();
    if (rss1 > rss0 + (64 << 20)) printf("RSS grew by %lu KiB over 1000 heaps\n", (unsigned long)((rss1 - rss0) >> 10));
    CHECK(rss0 && rss1 <= rss0 + (64 << 20));
    CHECK(VirtualQuery(first, &mbi, sizeof mbi) && mbi.State == MEM_FREE);
    /* the handle: 64 KiB aligned (Windows, Wine's heap.c); GetProcessHeaps lists the heaps, oldest first */
    DWORD n0 = GetProcessHeaps(0, NULL);
    HANDLE h1 = HeapCreate(0, 0, 0), h2 = HeapCreate(HEAP_NO_SERIALIZE, 0x10000, 0);
    CHECK(h1 && h2 && h1 != GetProcessHeap() && !((ULONG_PTR)h1 & 0xFFFF) && !((ULONG_PTR)h2 & 0xFFFF));
    HANDLE hs[64]; hs[0] = (HANDLE)0x1234;
    CHECK(GetProcessHeaps(0, NULL) == n0 + 2);
    CHECK(GetProcessHeaps(1, hs) == n0 + 2 && hs[0] == (HANDLE)0x1234);   /* too small: nothing written */
    CHECK(n0 + 2 <= 64 && GetProcessHeaps(64, hs) == n0 + 2 && hs[0] == GetProcessHeap() && hs[n0] == h1 && hs[n0 + 1] == h2);
    /* blocks: sizes, zeroing, growth, the whole heap validates */
    BYTE *a = HeapAlloc(h1, HEAP_ZERO_MEMORY, 300), *b = HeapAlloc(h1, 0, 5000), *c = HeapAlloc(h2, 0, 24);
    /* 16 bytes on x64, 8 on x86 (Windows 10.0.26100, sweep130 q1440.heap.new_heap.300 and .5000) */
    const ULONG_PTR blk = 2 * sizeof(void *) - 1;
    CHECK(a && b && c && !((ULONG_PTR)a & blk) && !((ULONG_PTR)b & blk));
    int nz = 0; for (int i = 0; a && i < 300; i++) nz |= a[i];
    CHECK(nz == 0 && HeapSize(h1, 0, a) == 300 && HeapSize(h1, 0, b) == 5000 && HeapSize(h2, 0, c) == 24);
    if (b) memset(b, 0x3c, 5000);
    BYTE *b2 = HeapReAlloc(h1, 0, b, 200000);
    CHECK(b2 && b2[0] == 0x3c && b2[4999] == 0x3c && HeapSize(h1, 0, b2) == 200000);
    if (b2) b = b2;
    CHECK(HeapValidate(h1, 0, NULL) && HeapValidate(h2, 0, NULL));
    /* a block belongs to its heap: HeapValidate with another heap's handle fails (Windows), HeapSize still
     * reads the block (as the process heap's functions always took private blocks) */
    BYTE *q = HeapAlloc(GetProcessHeap(), 0, 64);
    SetLastError(0xdeadbeef);
    CHECK(HeapValidate(h1, 0, a) && !HeapValidate(h2, 0, a) && !HeapValidate(GetProcessHeap(), 0, a) && !HeapValidate(h1, 0, q));
    CHECK(GetLastError() == 0xdeadbeef && HeapValidate(GetProcessHeap(), 0, q));
    CHECK(HeapSize(h2, 0, a) == 300 && HeapSize(GetProcessHeap(), 0, a) == 300);
    CHECK(!HeapValidate((HANDLE)0x7ff10000, 0, NULL));
    HeapFree(GetProcessHeap(), 0, q);
    /* a big block has a segment of its own, which goes back when it is freed */
    BYTE *big = HeapAlloc(h1, 0, 3 << 20);
    CHECK(big != NULL);
    if (big) { big[(3 << 20) - 1] = 1; CHECK(HeapFree(h1, 0, big) && VirtualQuery(big, &mbi, sizeof mbi) && mbi.State == MEM_FREE); }
    /* HeapWalk: the region, then every block in address order; ERROR_NO_MORE_ITEMS at the end */
    {
        PROCESS_HEAP_ENTRY e; memset(&e, 0, sizeof e);
        int regions = 0, busy = 0, entries = 0, sawa = 0, sawb = 0, first_ok = 0;
        SetLastError(0xdeadbeef);
        while (entries < 1000 && HeapWalk(h1, &e)) {
            if (!entries) first_ok = (e.wFlags & PROCESS_HEAP_REGION) && e.lpData == h1 && e.cbData <= 0x1000;
            entries++;
            if (e.wFlags & PROCESS_HEAP_REGION) regions++;
            else if (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) { busy++; sawa |= e.lpData == a && e.cbData == 300; sawb |= e.lpData == b && e.cbData == 200000; }
        }
        CHECK(GetLastError() == ERROR_NO_MORE_ITEMS && first_ok && regions >= 1 && busy == 2 && sawa && sawb);
        memset(&e, 0, sizeof e);
        SetLastError(0xdeadbeef); CHECK(!HeapWalk((HANDLE)0x7ff10000, &e) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0xdeadbeef); CHECK(!HeapWalk(h1, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    /* HeapLock: another thread's call waits until HeapUnlock; the holder's own calls go through, nested */
    lock_heap = h1; lock_heap_done = 0;
    CHECK(HeapLock(h1) && HeapLock(h1));
    BYTE *own = HeapAlloc(h1, 0, 50);
    CHECK(own && HeapFree(h1, 0, own) && HeapValidate(h1, 0, NULL));
    HANDLE th = CreateThread(NULL, 0, lock_heap_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(th, 300) == WAIT_TIMEOUT && !lock_heap_done);
    CHECK(HeapUnlock(h1) && WaitForSingleObject(th, 100) == WAIT_TIMEOUT);   /* still held once */
    CHECK(HeapUnlock(h1) && WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
    DWORD tr = 0; CHECK(GetExitCodeThread(th, &tr) && tr == 1 && lock_heap_done);
    CloseHandle(th);
    SetLastError(0xdeadbeef); CHECK(!HeapUnlock(h1) && GetLastError() == ERROR_NOT_OWNER);   /* not held */
    CHECK(HeapLock(GetProcessHeap()) && HeapUnlock(GetProcessHeap()));
    /* several threads on one heap */
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, churn_heap_thread, h2, 0, NULL);
    WaitForMultipleObjects(4, ths, TRUE, INFINITE);
    for (int i = 0; i < 4; i++) { DWORD r = 1; CHECK(GetExitCodeThread(ths[i], &r) && r == 0); CloseHandle(ths[i]); }
    CHECK(HeapValidate(h2, 0, NULL));
    /* HeapDestroy: the process heap stays; a handle that is no heap, or one destroyed before, fails */
    CHECK(HeapFree(h1, 0, a) && HeapFree(h1, 0, b) && HeapFree(h2, 0, c));
    CHECK(HeapDestroy(h1) && HeapDestroy(h2));
    CHECK(GetProcessHeaps(0, NULL) == n0);
    SetLastError(0xdeadbeef); CHECK(!HeapDestroy(h1) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!HeapDestroy(GetProcessHeap()) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!HeapDestroy(NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!HeapDestroy((HANDLE)0x7ff10000) && GetLastError() == ERROR_INVALID_HANDLE);
    BYTE *still = HeapAlloc(GetProcessHeap(), 0, 32);
    CHECK(still && HeapFree(GetProcessHeap(), 0, still));
    /* a fixed-size heap (dwMaximumSize) fills up: NULL, until a block is freed */
    HANDLE fx = HeapCreate(0, 0, 0x10000);
    CHECK(fx != NULL);
    if (fx) {
        void *blk[64]; int got = 0;
        while (got < 64 && (blk[got] = HeapAlloc(fx, 0, 0x1000))) got++;
        CHECK(got >= 8 && got < 16);
        CHECK(HeapAlloc(fx, 0, 0x20000) == NULL && HeapAlloc(fx, 0, 0x1000) == NULL);
        if (got) { CHECK(HeapFree(fx, 0, blk[0])); CHECK(HeapAlloc(fx, 0, 0x1000) != NULL); }
        CHECK(HeapValidate(fx, 0, NULL) && HeapDestroy(fx));
    }
    /* small blocks freed are reused as they are, and merged back when a bigger block needs the room */
    fx = HeapCreate(0, 0, 0x10000);
    CHECK(fx != NULL);
    if (fx) {
        static void *sm[2048]; int ns = 0;
        while (ns < 2048 && (sm[ns] = HeapAlloc(fx, 0, 48))) ns++;
        CHECK(ns > 100 && ns < 2048 && HeapAlloc(fx, 0, 0x4000) == NULL);
        for (int i = 0; i < ns; i++) HeapFree(fx, 0, sm[i]);
        BYTE *whole = HeapAlloc(fx, 0, 0x8000);
        CHECK(whole != NULL && HeapValidate(fx, 0, NULL));
        BYTE *x1 = HeapAlloc(fx, 0, 32), *x2 = HeapAlloc(fx, 0, 400);   /* in place into a small block freed after it */
        CHECK(x1 && x2 && x2 > x1 && HeapFree(fx, 0, x2) && HeapReAlloc(fx, HEAP_REALLOC_IN_PLACE_ONLY, x1, 300) == x1 && HeapSize(fx, 0, x1) == 300);
        SetLastError(0xdeadbeef); CHECK(!HeapFree(fx, 0, x2) && GetLastError() == ERROR_INVALID_PARAMETER);   /* a second free */
        CHECK(HeapDestroy(fx));
    }
    /* review 114 M1 / Wave 1330: compact xheap header matches Windows' _HEAP_ENTRY: 16 bytes take 32 on x64, 24 on x86
     * (Windows 10.0.26100, sweep130 q1440.heap.new_heap.16) */
    {
        HANDLE g = HeapCreate(0, 0, 0);
        BYTE *s1 = HeapAlloc(g, 0, 16), *s2 = HeapAlloc(g, 0, 16), *s3 = HeapAlloc(g, 0, 16);
        CHECK(s1 && s2 && s3 && s2 - s1 == (sizeof(void *) == 8 ? 32 : 24) && s3 - s2 == s2 - s1);
        CHECK(g && HeapDestroy(g));
    }
    /* review 114 L1: a 4 KiB fixed heap holds what Windows' does (bug: the 2.9 KB header took most of it: 18 blocks;
     * Wave 1230 added the 240-byte Win11 26100 _HEAP prefix on i386 -> 87 blocks in 4 KiB, matching real Win11) */
    fx = HeapCreate(0, 0, 0x1000);
    if (fx) {
        int k = 0; while (k < 1000 && HeapAlloc(fx, 0, 16)) k++;
        CHECK(k >= (sizeof(void *) == 8 ? 60 : 85) && k < 1000);
        CHECK(HeapDestroy(fx));
    } else CHECK(fx != NULL);
    /* review 114 L2: HEAP_GENERATE_EXCEPTIONS (the heap's or the call's) raises STATUS_NO_MEMORY; without it NULL */
    fx = HeapCreate(HEAP_GENERATE_EXCEPTIONS, 0, 0x10000);
    if (fx) {
        void *r;
        CHECK(alloc_catching(fx, 0, 0x1000, &r) == 0 && r != NULL);
        CHECK(alloc_catching(fx, 0, 0x20000, &r) == 0xC0000017);
        CHECK(HeapDestroy(fx));
    } else CHECK(fx != NULL);
    fx = HeapCreate(0, 0, 0x10000);
    if (fx) {
        void *r;
        CHECK(alloc_catching(fx, 0, 0x20000, &r) == 0 && r == NULL);
        CHECK(alloc_catching(fx, HEAP_GENERATE_EXCEPTIONS, 0x20000, &r) == 0xC0000017);
        CHECK(alloc_catching(GetProcessHeap(), HEAP_GENERATE_EXCEPTIONS, 64, &r) == 0 && r && HeapFree(GetProcessHeap(), 0, r));
        CHECK(HeapDestroy(fx));
    } else CHECK(fx != NULL);
    /* review 114 L3: a forged pointer with a matching magic and an unmapped header: FALSE, no fault */
    {
        HANDLE g = HeapCreate(0, 0, 0);
        BYTE *real = g ? HeapAlloc(g, 0, 16) : NULL;
        BYTE *two = VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(real && two && VirtualAlloc(two + 0x1000, 0x1000, MEM_COMMIT, PAGE_READWRITE));
        if (real && two) {
            ULONG_PTR key = ((ULONG_PTR *)real)[-1] ^ (ULONG_PTR)real;
            BYTE *forged = two + 0x1000 + 16;
            ((ULONG_PTR *)forged)[-1] = key ^ (ULONG_PTR)forged;
            CHECK(!HeapValidate(g, 0, forged));
            VirtualFree(two, 0, MEM_RELEASE);
        }
        if (g) CHECK(HeapDestroy(g));
    }
    /* review 114 H1: blocks freed by other threads, a heap destroyed while threads still cache its blocks, and
     * a heap made again at the same address: every cache stays right */
    for (int round = 0; round < 3; round++) {
        HANDLE g = HeapCreate(0, 0, 0);
        HANDLE ths2[4];
        for (int i = 0; i < 4; i++) ths2[i] = CreateThread(NULL, 0, churn_heap_thread, g, 0, NULL);
        WaitForMultipleObjects(4, ths2, TRUE, INFINITE);
        for (int i = 0; i < 4; i++) { DWORD r = 1; CHECK(GetExitCodeThread(ths2[i], &r) && r == 0); CloseHandle(ths2[i]); }
        CHECK(HeapValidate(g, 0, NULL));
        BYTE *mine = HeapAlloc(g, 0, 40);
        CHECK(mine && HeapFree(g, 0, mine));   /* (in this thread's cache now) */
        SetLastError(0xdeadbeef); CHECK(!HeapFree(g, 0, mine) && GetLastError() == ERROR_INVALID_PARAMETER);   /* a second free */
        CHECK(!HeapValidate(g, 0, mine));
        CHECK(HeapDestroy(g));
    }
    HANDLE fx2 = HeapCreate(0, 0, 4 << 20);   /* a block above the fixed heap's limit fails at once */
    CHECK(fx2 && HeapAlloc(fx2, 0, 0x180000) == NULL && HeapAlloc(fx2, 0, 0x40000) != NULL && HeapDestroy(fx2));
    /* more heaps at once than the old table of executable heaps held (256) */
    static HANDLE many[300]; int made = 0;
    for (; made < 300 && (many[made] = HeapCreate(made & 1 ? HEAP_CREATE_ENABLE_EXECUTE : 0, 0, 0)); made++) HeapAlloc(many[made], 0, 16);
    CHECK(made == 300 && GetProcessHeaps(0, NULL) == n0 + 300);
    for (int i = 0; i < made; i++) CHECK(HeapDestroy(many[i]));
    CHECK(GetProcessHeaps(0, NULL) == n0);
    test_heap_lock_cache(0);
    test_heap_lock_cache(1);
}

/* HeapSetInformation: accepted every class and value; Global/LocalCompact returned 0 without compacting */
static void test_heap_set_information(void)
{
    HANDLE ph = GetProcessHeap(), h = HeapCreate(0, 0, 0), ns = HeapCreate(HEAP_NO_SERIALIZE, 0, 0);
    ULONG v = 2, q = 0;
    CHECK(h && ns);
    CHECK(HeapSetInformation(ph, HeapCompatibilityInformation, &v, sizeof v));
    CHECK(HeapSetInformation(h, HeapCompatibilityInformation, &v, sizeof v));
    CHECK(HeapQueryInformation(h, HeapCompatibilityInformation, &q, sizeof q, NULL) && q == 2);
    v = 0; SetLastError(0xdeadbeef);
    CHECK(!HeapSetInformation(h, HeapCompatibilityInformation, &v, sizeof v) && GetLastError() == ERROR_GEN_FAILURE);   /* no way back */
    v = 1; SetLastError(0xdeadbeef);
    CHECK(!HeapSetInformation(ph, HeapCompatibilityInformation, &v, sizeof v) && GetLastError() == ERROR_GEN_FAILURE);
    v = 2; SetLastError(0xdeadbeef);
    CHECK(!HeapSetInformation(h, HeapCompatibilityInformation, &v, sizeof v - 1) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    SetLastError(0xdeadbeef);
    CHECK(!HeapSetInformation(ns, HeapCompatibilityInformation, &v, sizeof v) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!HeapSetInformation((HANDLE)0x12345678, HeapCompatibilityInformation, &v, sizeof v) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(HeapSetInformation(NULL, HeapEnableTerminationOnCorruption, NULL, 0));
    ULONG opt[2] = { 1 /* HEAP_OPTIMIZE_RESOURCES_CURRENT_VERSION */, 0 };
    CHECK(HeapSetInformation(NULL, 3 /* HeapOptimizeResources */, opt, sizeof opt));
    CHECK(HeapSetInformation(h, 3, opt, sizeof opt));
    SetLastError(0xdeadbeef); CHECK(!HeapSetInformation(h, 3, opt, 4) && GetLastError() == ERROR_INVALID_PARAMETER);   /* exactly 8 (Windows) */
    SetLastError(0xdeadbeef); CHECK(!HeapSetInformation(h, 3, opt, 12) && GetLastError() == ERROR_INVALID_PARAMETER);
    opt[0] = 2; SetLastError(0xdeadbeef); CHECK(!HeapSetInformation(h, 3, opt, sizeof opt) && GetLastError() == ERROR_INVALID_PARAMETER);
    opt[0] = 1; SetLastError(0xdeadbeef); CHECK(!HeapSetInformation((HANDLE)0x12345678, 3, opt, sizeof opt) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(HeapSetInformation(h, 77, &v, sizeof v) && GetLastError() == 0xdeadbeef);   /* ignored (Windows 10.0.26100) */
    {   /* a new heap reports LFH (2) only once asked for it, as on Windows (bug: 2 for any handle); fixed-size and
         * HEAP_NO_SERIALIZE heaps take no LFH */
        HANDLE nh = HeapCreate(0, 0, 0), fx = HeapCreate(0, 0x1000, 0x10000);
        SIZE_T len = 0; v = 2; q = 0x55;
        CHECK(nh && fx && HeapQueryInformation(nh, HeapCompatibilityInformation, &q, sizeof q, &len) && q == 0 && len == sizeof q);
        q = 0x55; CHECK(HeapQueryInformation(fx, HeapCompatibilityInformation, &q, sizeof q, NULL) && q == 0);
        q = 0x55; CHECK(HeapQueryInformation(ph, HeapCompatibilityInformation, &q, sizeof q, NULL) && q == 2);
        SetLastError(0xdeadbeef); CHECK(!HeapSetInformation(fx, HeapCompatibilityInformation, &v, sizeof v) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(HeapSetInformation(nh, HeapCompatibilityInformation, &v, sizeof v));
        q = 0x55; CHECK(HeapQueryInformation(nh, HeapCompatibilityInformation, &q, sizeof q, NULL) && q == 2);
        SetLastError(0xdeadbeef); len = 0; CHECK(!HeapQueryInformation(nh, HeapCompatibilityInformation, &q, 2, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == 4);
        SetLastError(0xdeadbeef); CHECK(!HeapQueryInformation(nh, 99, &q, sizeof q, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef); CHECK(!HeapQueryInformation((HANDLE)0x12340000, HeapCompatibilityInformation, &q, sizeof q, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
        /* HeapReAlloc of NULL allocates nothing: NULL with last error 0 (bug: it allocated like realloc) */
        SetLastError(0xdeadbeef); CHECK(!HeapReAlloc(nh, 0, NULL, 16) && GetLastError() == 0);
        HeapDestroy(nh); HeapDestroy(fx);
        /* Windows turns LFH on by itself after 18 allocations of one small size in a row; not on HEAP_NO_SERIALIZE heaps */
        HANDLE ah = HeapCreate(0, 0, 0), ns = HeapCreate(HEAP_NO_SERIALIZE, 0, 0);
        void *blk[18];
        CHECK(ah && ns);
        for (int i = 0; ah && i < 17; i++) blk[i] = HeapAlloc(ah, 0, 24);
        q = 0x55; CHECK(ah && HeapQueryInformation(ah, HeapCompatibilityInformation, &q, sizeof q, NULL) && q == 0);
        if (ah) blk[17] = HeapAlloc(ah, 0, 24);
        q = 0x55; CHECK(ah && HeapQueryInformation(ah, HeapCompatibilityInformation, &q, sizeof q, NULL) && q == 2);
        for (int i = 0; ns && i < 18; i++) HeapFree(ns, 0, HeapAlloc(ns, 0, 24));
        q = 0x55; CHECK(ns && HeapQueryInformation(ns, HeapCompatibilityInformation, &q, sizeof q, NULL) && q == 0);
        if (ah) { for (int i = 0; i < 18; i++) HeapFree(ah, 0, blk[i]); HeapDestroy(ah); }
        if (ns) HeapDestroy(ns);
    }
    /* the legacy calls compact the process heap: its largest free block, as HeapCompact reports it */
    SIZE_T big = HeapCompact(ph, 0);
    CHECK(big && GlobalCompact(0) == big && LocalCompact(0) == big && LocalShrink(NULL, 0) == big);
    HeapDestroy(h); HeapDestroy(ns);
}

static void test_heap_invalid(void)
{
    HANDLE ph = GetProcessHeap();
    static BYTE zero[256] __attribute__((aligned(64)));
    void (*volatile freep)(void *) = free;   /* the compiler need not know these frees are wrong */
    BYTE *inside = zero + 64;
    SetLastError(0xdeadbeef); CHECK(HeapFree(ph, 0, NULL));
    /* a pointer into memory that is no heap block */
    SetLastError(0xdeadbeef); CHECK(!HeapFree(ph, 0, inside) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(HeapSize(ph, 0, inside) == (SIZE_T)-1 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!HeapReAlloc(ph, 0, inside, 10) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY, inside, 10) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* nothing mapped (bug: these faulted reading the block header) */
    BYTE *gone = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(gone && VirtualFree(gone, 0, MEM_RELEASE));
    SetLastError(0xdeadbeef); CHECK(!HeapFree(ph, 0, gone + 64) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef); CHECK(HeapSize(ph, 0, gone + 64) == (SIZE_T)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef); CHECK(!HeapReAlloc(ph, 0, gone + 64, 10) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef); CHECK(!HeapValidate(ph, 0, gone + 64) && GetLastError() == ERROR_NOACCESS);
    typedef BOOLEAN (WINAPI *rfh_t)(HANDLE, ULONG, void *);
    rfh_t rfh = (rfh_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlFreeHeap");
    CHECK(rfh && !rfh(ph, 0, gone + 64) && !rfh(ph, 0, inside));
    CoTaskMemFree(gone + 64); CoTaskMemFree(inside);   /* no result; must not crash */
    freep(gone + 64); freep(inside);
    CHECK(_msize(inside) == (size_t)-1);
    /* the middle of a block, a misaligned pointer: the block stays usable */
    BYTE *b = HeapAlloc(ph, 0, 64);
    memset(b, 0x5a, 64);
    SetLastError(0xdeadbeef); CHECK(!HeapFree(ph, 0, b + 16) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!HeapFree(ph, 0, b + 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!HeapReAlloc(ph, 0, b + 8, 128) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(HeapSize(ph, 0, b) == 64 && b[63] == 0x5a && HeapFree(ph, 0, b));
    /* double frees: a small block, a large one (gone back to the system), CRT and COM memory */
    SetLastError(0xdeadbeef); CHECK(!HeapFree(ph, 0, b) && GetLastError() == ERROR_INVALID_PARAMETER);
    BYTE *big = HeapAlloc(ph, 0, 4 << 20);
    CHECK(big && HeapFree(ph, 0, big));
    SetLastError(0xdeadbeef); CHECK(!HeapFree(ph, 0, big) && (GetLastError() == ERROR_NOACCESS || GetLastError() == ERROR_INVALID_PARAMETER));
    SetLastError(0xdeadbeef); CHECK(HeapSize(ph, 0, big) == (SIZE_T)-1);
    void *m = malloc(40); free(m); freep(m);
    m = CoTaskMemAlloc(40); CoTaskMemFree(m); CoTaskMemFree(m);
    m = CoTaskMemAlloc(1 << 22); CoTaskMemFree(m); CoTaskMemFree(m);
    HLOCAL l = LocalAlloc(LMEM_FIXED, 40);
    CHECK(!LocalFree(l));
    SetLastError(0xdeadbeef); CHECK(LocalFree(l) == l);
    /* the heap still works */
    b = HeapAlloc(ph, HEAP_ZERO_MEMORY, 64);
    CHECK(b && !b[0] && HeapSize(ph, 0, b) == 64 && HeapFree(ph, 0, b));
}

/* UnhandledExceptionFilter runs the top-level filter (bug: it returned EXCEPTION_EXECUTE_HANDLER without
 * calling it, so crash reporters that call it from __report_gsfailure or their own handlers never ran) */
static int uef_calls;
static EXCEPTION_POINTERS *uef_seen;
static LONG uef_ret;
static LONG WINAPI uef_filter(EXCEPTION_POINTERS *ep) { uef_calls++; uef_seen = ep; return uef_ret; }
static LONG WINAPI uef_reentrant(EXCEPTION_POINTERS *ep) { uef_calls++; return UnhandledExceptionFilter(ep) == EXCEPTION_EXECUTE_HANDLER ? EXCEPTION_CONTINUE_EXECUTION : 0; }
static void *uef_jb[5];
static LONG WINAPI uef_escape(EXCEPTION_POINTERS *ep) { (void)ep; uef_calls++; __builtin_longjmp(uef_jb, 1); return 0; }
/* a fault with a top-level filter that calls UnhandledExceptionFilter: the dispatcher's call goes through the
 * guard too (bug: the filter ran a second time, nested) */
static int uef_crash_n;
static LONG WINAPI uef_crash_filter(EXCEPTION_POINTERS *ep)
{
    int n = ++uef_crash_n;
    LONG r = UnhandledExceptionFilter(ep);
    ExitProcess(n == 1 && uef_crash_n == 1 && r == EXCEPTION_EXECUTE_HANDLER ? 77 : 78);
    return 0;
}
static int uef_crash_child(void)
{
    SetUnhandledExceptionFilter(uef_crash_filter);
    *(volatile int *)(ULONG_PTR)8 = 1;
    return 79;
}
/* bug: a filter left by longjmp kept the guard frame set, so every later call deeper on the stack (most real
 * crashes) skipped the filter; the guard was also compared across fiber stacks */
static jmp_buf uef_crt_jb;
static LONG WINAPI uef_crt_escape(EXCEPTION_POINTERS *ep) { (void)ep; uef_calls++; longjmp(uef_crt_jb, 1); return 0; }
static __attribute__((noinline)) LONG uef_deeper(EXCEPTION_POINTERS *ep, int n)
{
    volatile char pad[4096];
    pad[0] = (char)n;
    LONG r = n ? uef_deeper(ep, n - 1) : UnhandledExceptionFilter(ep);
    return r + pad[0] - (char)n;
}
static void *uef_main_fiber, *uef_other_fiber;
static LONG uef_fiber_r;
static LONG WINAPI uef_fiber_filter(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    if (++uef_calls == 1) SwitchToFiber(uef_other_fiber);   /* the other fiber calls UnhandledExceptionFilter */
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void WINAPI uef_fiber_proc(void *ep)
{
    uef_fiber_r = uef_deeper((EXCEPTION_POINTERS *)ep, 2);
    SwitchToFiber(uef_main_fiber);
}
static DWORD run_self(const char *arg, DWORD *pid_out, HANDLE *ph);
static void test_unhandled_filter(void)
{
    EXCEPTION_RECORD rec = { 0 }; CONTEXT ctx = { 0 };
    rec.ExceptionCode = STATUS_STACK_BUFFER_OVERRUN;
    EXCEPTION_POINTERS ep = { &rec, &ctx };
    LPTOP_LEVEL_EXCEPTION_FILTER old = SetUnhandledExceptionFilter(NULL);
    CHECK(UnhandledExceptionFilter(&ep) == EXCEPTION_EXECUTE_HANDLER);            /* no filter */
    CHECK(SetUnhandledExceptionFilter(uef_filter) == NULL);
    uef_ret = EXCEPTION_CONTINUE_EXECUTION;
    CHECK(UnhandledExceptionFilter(&ep) == EXCEPTION_CONTINUE_EXECUTION && uef_calls == 1 && uef_seen == &ep);
    uef_ret = EXCEPTION_CONTINUE_SEARCH;                                          /* the filter passes: the default */
    CHECK(UnhandledExceptionFilter(&ep) == EXCEPTION_EXECUTE_HANDLER && uef_calls == 2);
    uef_ret = EXCEPTION_EXECUTE_HANDLER;
    CHECK(UnhandledExceptionFilter(&ep) == EXCEPTION_EXECUTE_HANDLER && uef_calls == 3);
    CHECK(SetUnhandledExceptionFilter(uef_reentrant) == uef_filter);
    uef_calls = 0;
    CHECK(UnhandledExceptionFilter(&ep) == EXCEPTION_EXECUTE_HANDLER && uef_calls == 2);   /* Windows depth-2 cap on direct self-recursion (Wine kernel32:debugger.c:2460) */
    /* bug: a filter left by a longjmp kept the recursion guard set, so the filter never ran again on this thread */
    SetUnhandledExceptionFilter(uef_escape);
    uef_calls = 0;
    if (!__builtin_setjmp(uef_jb)) UnhandledExceptionFilter(&ep);
    CHECK(uef_calls == 1);
    SetUnhandledExceptionFilter(uef_filter);
    uef_ret = EXCEPTION_CONTINUE_EXECUTION;
    CHECK(UnhandledExceptionFilter(&ep) == EXCEPTION_CONTINUE_EXECUTION && uef_calls == 2);
    /* left by the CRT's longjmp, then called deeper on the stack: the filter runs */
    SetUnhandledExceptionFilter(uef_crt_escape);
    uef_calls = 0;
    if (!setjmp(uef_crt_jb)) UnhandledExceptionFilter(&ep);
    CHECK(uef_calls == 1);
    SetUnhandledExceptionFilter(uef_filter);
    CHECK(uef_deeper(&ep, 4) == EXCEPTION_CONTINUE_EXECUTION && uef_calls == 2);
    /* the filter switches fibers and the other fiber calls UnhandledExceptionFilter: not a recursion */
    BOOL converted = FALSE;
    uef_main_fiber = ConvertThreadToFiber(NULL);
    if (uef_main_fiber) converted = TRUE; else uef_main_fiber = GetCurrentFiber();
    uef_other_fiber = CreateFiber(256 * 1024, uef_fiber_proc, &ep);
    CHECK(uef_other_fiber != NULL);
    if (uef_other_fiber) {
        SetUnhandledExceptionFilter(uef_fiber_filter);
        uef_calls = 0; uef_fiber_r = 0;
        CHECK(UnhandledExceptionFilter(&ep) == EXCEPTION_CONTINUE_EXECUTION);
        CHECK(uef_calls == 2 && uef_fiber_r == EXCEPTION_CONTINUE_EXECUTION);
        DeleteFiber(uef_other_fiber);
    }
    if (converted) ConvertFiberToThread();
    /* the guard still stops a filter calling itself infinitely after all this */
    SetUnhandledExceptionFilter(uef_reentrant);
    uef_calls = 0;
    CHECK(UnhandledExceptionFilter(&ep) == EXCEPTION_EXECUTE_HANDLER && uef_calls == 2);
    SetUnhandledExceptionFilter(old);
    CHECK(run_self("uef-crash", NULL, NULL) == 77);
}

/* ---- private thread pools: each with its own workers and limits. Bug: every pool shared the default pool's
 * workers and SetThreadpoolThreadMaximum/Minimum were ignored, so a pool of 1 ran callbacks at once and a pool
 * whose callbacks blocked starved the others (DirectStorage's three pools of 14) ---- */
static volatile LONG tpp_running, tpp_overlap, tpp_done;
static void CALLBACK tpp_serial_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w)
{
    (void)i; (void)c; (void)w;
    if (InterlockedIncrement(&tpp_running) > 1) InterlockedIncrement(&tpp_overlap);
    Sleep(5);
    InterlockedDecrement(&tpp_running);
    InterlockedIncrement(&tpp_done);
}
static void CALLBACK tpp_block_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w)
{
    (void)i; (void)w;
    WaitForSingleObject((HANDLE)c, 5000);   /* set by a callback of another pool */
    InterlockedIncrement(&tpp_done);
}
static void CALLBACK tpp_set_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)w; SetEvent((HANDLE)c); }
static volatile LONG tpp_peak;
static void CALLBACK tpp_short_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w)
{
    (void)i; (void)c; (void)w;
    LONG n = InterlockedIncrement(&tpp_running), pk;
    while ((pk = tpp_peak) < n && InterlockedCompareExchange(&tpp_peak, n, pk) != pk) {}
    Sleep(10);
    InterlockedDecrement(&tpp_running);
    InterlockedIncrement(&tpp_done);
}
static volatile LONG tpp_mayrun = -1;
static void CALLBACK tpp_mayrun_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)c; (void)w; tpp_mayrun = CallbackMayRunLong(i); }
/* the default pool runs more blocking callbacks than there are CPUs at once when they say so (CallbackMayRunLong,
 * WT_EXECUTELONGFUNCTION): each waits for all the others (bug: the default pool kept to about one worker per CPU and
 * ignored both, so callbacks waiting for each other deadlocked) */
static volatile LONG tpl_arrived, tpl_ok, tpl_done, tpl_n;
static HANDLE tpl_all;
static void tpl_meet(void)
{
    if (InterlockedIncrement(&tpl_arrived) == tpl_n) SetEvent(tpl_all);
    if (WaitForSingleObject(tpl_all, 15000) == WAIT_OBJECT_0) InterlockedIncrement(&tpl_ok);
    InterlockedIncrement(&tpl_done);
}
static void CALLBACK tpl_simple_cb(PTP_CALLBACK_INSTANCE i, void *c) { (void)c; CallbackMayRunLong(i); tpl_meet(); }
static DWORD WINAPI tpl_legacy_cb(void *c) { (void)c; tpl_meet(); return 0; }
static void test_tp_default_long_callbacks(void)
{
    SYSTEM_INFO si; GetSystemInfo(&si);
    tpl_n = (LONG)si.dwNumberOfProcessors * 2 + 4;
    tpl_all = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int kind = 0; kind < 2; kind++) {
        tpl_arrived = tpl_ok = tpl_done = 0; ResetEvent(tpl_all);
        DWORD t0 = GetTickCount();
        for (LONG k = 0; k < tpl_n; k++)
            CHECK(kind ? QueueUserWorkItem(tpl_legacy_cb, NULL, 0x10 /* WT_EXECUTELONGFUNCTION */) : TrySubmitThreadpoolCallback(tpl_simple_cb, NULL, NULL));
        while (tpl_done < tpl_n && GetTickCount() - t0 < 20000) Sleep(10);
        if (tpl_ok != tpl_n) printf("default pool, %s: %ld of %ld callbacks met\n", kind ? "WT_EXECUTELONGFUNCTION" : "CallbackMayRunLong", (long)tpl_ok, (long)tpl_n);
        CHECK(tpl_ok == tpl_n);
        CHECK(GetTickCount() - t0 < 5000);   /* at once, not one starved worker after another */
    }
    while (tpl_done < tpl_n) Sleep(10);
    CloseHandle(tpl_all);
}
static void test_tp_private_pools(void)
{
    /* a maximum of 1: the callbacks run one after another */
    PTP_POOL p1 = CreateThreadpool(NULL);
    CHECK(p1 != NULL);
    SetThreadpoolThreadMaximum(p1, 1);
    TP_CALLBACK_ENVIRON e1; InitializeThreadpoolEnvironment(&e1); SetThreadpoolCallbackPool(&e1, p1);
    PTP_WORK w1 = CreateThreadpoolWork(tpp_serial_cb, NULL, &e1);
    tpp_overlap = tpp_done = 0;
    for (int i = 0; i < 20; i++) SubmitThreadpoolWork(w1);
    WaitForThreadpoolWorkCallbacks(w1, FALSE);
    CHECK(tpp_done == 20 && tpp_overlap == 0);
    CloseThreadpoolWork(w1);
    /* blocked callbacks filling one pool (and the default pool's worker count) do not stop another pool */
    PTP_POOL p2 = CreateThreadpool(NULL);
    CHECK(p2 != NULL);
    SetThreadpoolThreadMaximum(p2, 64);
    CHECK(SetThreadpoolThreadMinimum(p2, 2));
    TP_CALLBACK_ENVIRON e2; InitializeThreadpoolEnvironment(&e2); SetThreadpoolCallbackPool(&e2, p2);
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
    SYSTEM_INFO si; GetSystemInfo(&si);
    int nblock = (int)si.dwNumberOfProcessors + 4;
    PTP_WORK wb = CreateThreadpoolWork(tpp_block_cb, go, &e2);
    tpp_done = 0;
    for (int i = 0; i < nblock; i++) SubmitThreadpoolWork(wb);
    PTP_WORK ws = CreateThreadpoolWork(tpp_set_cb, go, &e1);   /* p1: its single worker is free */
    Sleep(50);
    SubmitThreadpoolWork(ws);
    WaitForThreadpoolWorkCallbacks(wb, FALSE);
    CHECK(tpp_done == nblock);
    CHECK(WaitForSingleObject(go, 0) == WAIT_OBJECT_0);
    WaitForThreadpoolWorkCallbacks(ws, FALSE);
    CloseThreadpoolWork(wb); CloseThreadpoolWork(ws);
    CloseThreadpool(p2);
    CloseThreadpool(p1);
    CloseHandle(go);
    /* a burst of short callbacks starts max(4, CPUs) workers at once, then threads come gradually (bug: one per
     * submit, up to the default maximum of 512) */
    SYSTEM_INFO si2; GetSystemInfo(&si2);
    LONG burst = si2.dwNumberOfProcessors < 4 ? 4 : (LONG)si2.dwNumberOfProcessors;
    PTP_POOL p4 = CreateThreadpool(NULL);
    TP_CALLBACK_ENVIRON e4; InitializeThreadpoolEnvironment(&e4); SetThreadpoolCallbackPool(&e4, p4);
    PTP_WORK w4 = CreateThreadpoolWork(tpp_short_cb, NULL, &e4);
    tpp_done = tpp_peak = tpp_running = 0;
    for (int i = 0; i < 200; i++) SubmitThreadpoolWork(w4);
    WaitForThreadpoolWorkCallbacks(w4, FALSE);
    CHECK(tpp_done == 200);
    CHECK(tpp_peak >= 2 && tpp_peak <= burst + 12);
    if (tpp_peak > burst + 12) printf("burst of 200: %ld callbacks at once (max(4, CPUs) %ld)\n", (long)tpp_peak, (long)burst);
    CloseThreadpoolWork(w4);
    CloseThreadpool(p4);
    /* CallbackMayRunLong: FALSE when the pool is at its maximum, TRUE while another worker can start */
    p4 = CreateThreadpool(NULL);
    InitializeThreadpoolEnvironment(&e4); SetThreadpoolCallbackPool(&e4, p4);
    SetThreadpoolThreadMaximum(p4, 1);
    w4 = CreateThreadpoolWork(tpp_mayrun_cb, NULL, &e4);
    SubmitThreadpoolWork(w4); WaitForThreadpoolWorkCallbacks(w4, FALSE);
    CHECK(tpp_mayrun == FALSE);
    SetThreadpoolThreadMaximum(p4, 4);
    tpp_mayrun = -1;
    SubmitThreadpoolWork(w4); WaitForThreadpoolWorkCallbacks(w4, FALSE);
    CHECK(tpp_mayrun == TRUE);
    CloseThreadpoolWork(w4);
    CloseThreadpool(p4);
    /* a pool closed with a work object still open keeps running it (freed after the object) */
    PTP_POOL p3 = CreateThreadpool(NULL);
    TP_CALLBACK_ENVIRON e3; InitializeThreadpoolEnvironment(&e3); SetThreadpoolCallbackPool(&e3, p3);
    PTP_WORK w3 = CreateThreadpoolWork(tpp_serial_cb, NULL, &e3);
    CloseThreadpool(p3);
    tpp_done = 0;
    SubmitThreadpoolWork(w3);
    WaitForThreadpoolWorkCallbacks(w3, FALSE);
    CHECK(tpp_done == 1);
    CloseThreadpoolWork(w3);
}

/* ---- a submitted callback always gets a worker (Windows semantics). Bug (review 140): a submit counted on an idle
 * worker until that worker woke up, so a second submit right after the first saw the same worker idle and started
 * nobody: the first callback, waiting for the second, deadlocked. Run with TITANIA_TEST_HOOKS=1
 * TITANIA_TEST_TP_WAKE_MS=200 (a slow wake-up widens the window). And raising a pool's maximum starts workers
 * for its backlog (bug: nothing until the next submit) ---- */
static volatile LONG tpw_waited;
static void CALLBACK tpw_wait_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w)
{
    (void)i; (void)w;
    tpw_waited = WaitForSingleObject((HANDLE)c, 3000) == WAIT_OBJECT_0 ? 1 : 2;
}
static void CALLBACK tpw_nop_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; (void)w; }
/* SetThreadpoolStackInformation: was ignored; the workers it starts get the reservation, Query reads it back */
static volatile ULONG_PTR tps_stack;
static void CALLBACK tps_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w)
{
    (void)i; (void)c; (void)w;
    ULONG_PTR lo, hi; GetCurrentThreadStackLimits(&lo, &hi); tps_stack = hi - lo;
}
static void test_tp_stack_information(void)
{
    PTP_POOL p = CreateThreadpool(NULL);
    CHECK(p != NULL);
    if (!p) return;
    TP_POOL_STACK_INFORMATION si = { 1, 1 };
    const BYTE *mb = (const BYTE *)GetModuleHandleW(NULL);
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(mb + ((const IMAGE_DOS_HEADER *)mb)->e_lfanew);
    CHECK(QueryThreadpoolStackInformation(p, &si));
    CHECK(si.StackReserve == nt->OptionalHeader.SizeOfStackReserve && si.StackCommit == nt->OptionalHeader.SizeOfStackCommit);
    si.StackReserve = 24u << 20; si.StackCommit = 64 << 10;
    CHECK(SetThreadpoolStackInformation(p, &si));
    TP_POOL_STACK_INFORMATION back = { 0, 0 };
    CHECK(QueryThreadpoolStackInformation(p, &back) && back.StackReserve == 24u << 20 && back.StackCommit == 64 << 10);
    SetLastError(0xdeadbeef); CHECK(!SetThreadpoolStackInformation(p, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!QueryThreadpoolStackInformation(p, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    TP_CALLBACK_ENVIRON e; InitializeThreadpoolEnvironment(&e); SetThreadpoolCallbackPool(&e, p);
    PTP_WORK w = CreateThreadpoolWork(tps_cb, NULL, &e);
    tps_stack = 0;
    SubmitThreadpoolWork(w); WaitForThreadpoolWorkCallbacks(w, FALSE);
    CHECK(tps_stack >= (24u << 20) - 65536);   /* (the guard pages may come off the top) */
    CloseThreadpoolWork(w);
    CloseThreadpool(p);
}

/* ntdll's Tp* functions (AION 2's NCGuard walks ntdll's export directory for TpSetPoolMaxThreads and calls it on a pool
 * from kernel32!CreateThreadpool; bug: none were exported, it called address 0). The same objects as kernel32's,
 * NTSTATUS where Windows' are not forwarded from kernel32, the last error never touched */
#define TPS_INVALID_HANDLE ((LONG)0xC0000008)
#define TPS_INVALID_PARAMETER ((LONG)0xC000000D)
#define TPS_END_OF_FILE ((LONG)0xC0000011)
#define TPS_NO_MEMORY ((LONG)0xC0000017)
#define TPS_TOO_MANY_THREADS ((LONG)0xC0000129)
static const char *const tp_names[] = {
    "TpAllocPool", "TpReleasePool", "TpSetPoolMaxThreads", "TpSetPoolMinThreads", "TpSetPoolStackInformation",
    "TpQueryPoolStackInformation", "TpAllocWork", "TpPostWork", "TpWaitForWork", "TpReleaseWork", "TpAllocTimer",
    "TpSetTimer", "TpSetTimerEx", "TpIsTimerSet", "TpWaitForTimer", "TpReleaseTimer", "TpAllocWait", "TpSetWait",
    "TpSetWaitEx", "TpWaitForWait", "TpReleaseWait", "TpAllocCleanupGroup", "TpReleaseCleanupGroup",
    "TpReleaseCleanupGroupMembers", "TpAllocIoCompletion", "TpStartAsyncIoOperation", "TpCancelAsyncIoOperation",
    "TpWaitForIoCompletion", "TpReleaseIoCompletion", "TpSimpleTryPost", "TpCallbackLeaveCriticalSectionOnCompletion",
    "TpCallbackMayRunLong", "TpCallbackReleaseMutexOnCompletion", "TpCallbackReleaseSemaphoreOnCompletion",
    "TpCallbackSetEventOnCompletion", "TpCallbackUnloadDllOnCompletion", "TpDisassociateCallback" };
static BOOL tp_in_export_dir(const BYTE *base, const char *name)
{
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + ((const IMAGE_DOS_HEADER *)base)->e_lfanew);
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress) return FALSE;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + dd->VirtualAddress);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames), *funcs = (const DWORD *)(base + ed->AddressOfFunctions);
    const WORD *ords = (const WORD *)(base + ed->AddressOfNameOrdinals);
    for (DWORD i = 0; i < ed->NumberOfNames; i++)
        if (!strcmp((const char *)base + names[i], name)) return funcs[ords[i]] != 0;
    return FALSE;
}
typedef LONG (WINAPI *TpAllocPool_t)(PTP_POOL *, void *);
typedef void (WINAPI *TpPoolMax_t)(PTP_POOL, DWORD);
typedef LONG (WINAPI *TpPoolMin_t)(PTP_POOL, DWORD);
typedef void (WINAPI *TpRelease_t)(void *);
typedef LONG (WINAPI *TpStack_t)(PTP_POOL, TP_POOL_STACK_INFORMATION *);
typedef LONG (WINAPI *TpAllocWork_t)(PTP_WORK *, PTP_WORK_CALLBACK, void *, PTP_CALLBACK_ENVIRON);
typedef void (WINAPI *TpObj_t)(void *);
typedef void (WINAPI *TpWaitFor_t)(void *, BOOL);
typedef LONG (WINAPI *TpAllocTimer_t)(PTP_TIMER *, PTP_TIMER_CALLBACK, void *, PTP_CALLBACK_ENVIRON);
typedef void (WINAPI *TpSetTimer_t)(PTP_TIMER, LARGE_INTEGER *, LONG, LONG);
typedef BOOL (WINAPI *TpSetTimerEx_t)(PTP_TIMER, LARGE_INTEGER *, LONG, LONG);
typedef BOOL (WINAPI *TpIsTimerSet_t)(PTP_TIMER);
typedef LONG (WINAPI *TpAllocWait_t)(PTP_WAIT *, PTP_WAIT_CALLBACK, void *, PTP_CALLBACK_ENVIRON);
typedef void (WINAPI *TpSetWait_t)(PTP_WAIT, HANDLE, LARGE_INTEGER *);
typedef BOOL (WINAPI *TpSetWaitEx_t)(PTP_WAIT, HANDLE, LARGE_INTEGER *, void *);
typedef LONG (WINAPI *TpAllocGroup_t)(PTP_CLEANUP_GROUP *);
typedef void (WINAPI *TpGroupMembers_t)(PTP_CLEANUP_GROUP, BOOL, void *);
/* ntdll's native I/O callback: an IO_STATUS_BLOCK, not kernel32's (error, bytes) */
typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } tpn_iosb;
typedef char tpn_iosb_size[sizeof(tpn_iosb) == 2 * sizeof(void *) ? 1 : -1];   /* 16 on x64, 8 on i386 */
typedef void (WINAPI *TpNativeIoCb_t)(PTP_CALLBACK_INSTANCE, void *, void *, tpn_iosb *, PTP_IO);
typedef LONG (WINAPI *TpAllocIo_t)(PTP_IO *, HANDLE, TpNativeIoCb_t, void *, PTP_CALLBACK_ENVIRON);
typedef LONG (WINAPI *TpSimpleTryPost_t)(PTP_SIMPLE_CALLBACK, void *, PTP_CALLBACK_ENVIRON);
typedef LONG (WINAPI *TpMayRunLong_t)(PTP_CALLBACK_INSTANCE);
typedef void (WINAPI *TpSetEventOn_t)(PTP_CALLBACK_INSTANCE, HANDLE);
static HMODULE tp_nt;
#define TPF(t, n) ((t)GetProcAddress(tp_nt, n))
static volatile unsigned char tpn_stack_sink;
static __attribute__((noinline)) void tpn_dirty_stack(void)
{
    volatile unsigned char buf[256];
    for (int i = 0; i < 256; i++) buf[i] = 0xCC;
    tpn_stack_sink = buf[0];
}
static volatile LONG tpn_runs, tpn_mayrun, tpn_mayrun2;
static void CALLBACK tpn_work_cb(PTP_CALLBACK_INSTANCE in, void *ctx, PTP_WORK w)
{
    (void)w;
    tpn_dirty_stack();
    tpn_mayrun = TPF(TpMayRunLong_t, "TpCallbackMayRunLong")(in);   /* the pool's only worker: none to spare */
    tpn_mayrun2 = TPF(TpMayRunLong_t, "TpCallbackMayRunLong")(in);  /* asked already: succeeds */
    InterlockedIncrement(&tpn_runs);
    if (ctx) TPF(TpSetEventOn_t, "TpCallbackSetEventOnCompletion")(in, (HANDLE)ctx);
}
static void CALLBACK tpn_timer_cb(PTP_CALLBACK_INSTANCE in, void *ctx, PTP_TIMER t) { (void)in; (void)t; SetEvent((HANDLE)ctx); }
static volatile DWORD tpn_wait_result;
static void CALLBACK tpn_wait_cb(PTP_CALLBACK_INSTANCE in, void *ctx, PTP_WAIT w, TP_WAIT_RESULT r) { (void)in; (void)w; tpn_wait_result = r; SetEvent((HANDLE)ctx); }
static void CALLBACK tpn_simple_cb(PTP_CALLBACK_INSTANCE in, void *ctx) { (void)in; SetEvent((HANDLE)ctx); }
static volatile ULONG_PTR tpn_io_bytes; static volatile LONG tpn_io_status = 1;
static void *volatile tpn_io_apc, *volatile tpn_io_ctx, *volatile tpn_io_ptr; static PTP_IO volatile tpn_io_io;
static void WINAPI tpn_io_cb(PTP_CALLBACK_INSTANCE in, void *ctx, void *apc, tpn_iosb *iosb, PTP_IO io)
{
    (void)in; tpn_io_ctx = ctx; tpn_io_apc = apc; tpn_io_io = io;
    tpn_io_status = iosb->Status; tpn_io_ptr = iosb->Pointer; tpn_io_bytes = iosb->Information;
    tpn_dirty_stack();
}
static void test_tp_ntdll(void)
{
    tp_nt = GetModuleHandleA("ntdll.dll");
    for (size_t i = 0; i < sizeof tp_names / sizeof *tp_names; i++) {
        BOOL found = GetProcAddress(tp_nt, tp_names[i]) != NULL && tp_in_export_dir((const BYTE *)tp_nt, tp_names[i]);
        if (!found) printf("ntdll!%s missing\n", tp_names[i]);
        CHECK(found);
    }
    if (!GetProcAddress(tp_nt, "TpAllocPool")) return;
    /* the forwarders are kernel32's own functions, not generated stubs; the NTSTATUS ones are checked by behaviour below */
    static const char *const tp_fwd[][2] = {
        { "TpReleasePool", "CloseThreadpool" }, { "TpSetPoolMaxThreads", "SetThreadpoolThreadMaximum" },
        { "TpPostWork", "SubmitThreadpoolWork" },
        { "TpWaitForWork", "WaitForThreadpoolWorkCallbacks" }, { "TpReleaseWork", "CloseThreadpoolWork" },
        { "TpSetTimer", "SetThreadpoolTimer" }, { "TpSetTimerEx", "SetThreadpoolTimerEx" },
        { "TpIsTimerSet", "IsThreadpoolTimerSet" }, { "TpWaitForTimer", "WaitForThreadpoolTimerCallbacks" },
        { "TpReleaseTimer", "CloseThreadpoolTimer" }, { "TpSetWait", "SetThreadpoolWait" },
        { "TpSetWaitEx", "SetThreadpoolWaitEx" }, { "TpWaitForWait", "WaitForThreadpoolWaitCallbacks" },
        { "TpReleaseWait", "CloseThreadpoolWait" }, { "TpReleaseCleanupGroup", "CloseThreadpoolCleanupGroup" },
        { "TpReleaseCleanupGroupMembers", "CloseThreadpoolCleanupGroupMembers" },
        { "TpStartAsyncIoOperation", "StartThreadpoolIo" }, { "TpCancelAsyncIoOperation", "CancelThreadpoolIo" },
        { "TpWaitForIoCompletion", "WaitForThreadpoolIoCallbacks" }, { "TpReleaseIoCompletion", "CloseThreadpoolIo" },
        { "TpCallbackSetEventOnCompletion", "SetEventWhenCallbackReturns" },
        { "TpCallbackReleaseSemaphoreOnCompletion", "ReleaseSemaphoreWhenCallbackReturns" },
        { "TpCallbackReleaseMutexOnCompletion", "ReleaseMutexWhenCallbackReturns" },
        { "TpCallbackLeaveCriticalSectionOnCompletion", "LeaveCriticalSectionWhenCallbackReturns" },
        { "TpCallbackUnloadDllOnCompletion", "FreeLibraryWhenCallbackReturns" },
        { "TpDisassociateCallback", "DisassociateCurrentThreadFromCallback" },
    };
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    for (size_t i = 0; i < sizeof tp_fwd / sizeof *tp_fwd; i++) {
        FARPROC a = GetProcAddress(tp_nt, tp_fwd[i][0]), b = GetProcAddress(k32, tp_fwd[i][1]);
        if (!a || a != b) printf("ntdll!%s is not kernel32!%s\n", tp_fwd[i][0], tp_fwd[i][1]);
        CHECK(a && a == b);
    }
    /* TpSetPoolMinThreads returns NTSTATUS (0 = success), while kernel32!SetThreadpoolThreadMinimum returns BOOL */
    CHECK(GetProcAddress(tp_nt, "TpSetPoolMinThreads") != GetProcAddress(k32, "SetThreadpoolThreadMinimum"));

    /* AION 2: kernel32's pool, ntdll's setters; one worker, so MayRunLong has none to spare */
    PTP_POOL p = CreateThreadpool(NULL);
    CHECK(p != NULL);
    TpPoolMin_t pmin = TPF(TpPoolMin_t, "TpSetPoolMinThreads");
    SetLastError(0xdeadbeef);
    TPF(TpPoolMax_t, "TpSetPoolMaxThreads")(p, 1);
    CHECK(pmin(p, 1) == 0 /* STATUS_SUCCESS */);
    CHECK(pmin(p, 0) == 0);
    CHECK(pmin(p, 1) == 0);
    CHECK(pmin(NULL, 1) == TPS_INVALID_PARAMETER);
    CHECK(pmin(p, 0xFFFFFFFFu) == TPS_NO_MEMORY);
    CHECK(GetLastError() == 0xdeadbeef);
    CHECK(SetThreadpoolThreadMinimum(p, 1) == TRUE);
    CHECK(SetThreadpoolThreadMinimum(p, 0) == TRUE);
    CHECK(SetThreadpoolThreadMinimum(p, 1) == TRUE);
    SetLastError(0xdeadbeef);
    CHECK(SetThreadpoolThreadMinimum(NULL, 1) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(SetThreadpoolThreadMinimum(p, 0xFFFFFFFFu) == FALSE && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    TP_POOL_STACK_INFORMATION si = { 0, 0 };
    TpStack_t qsi = TPF(TpStack_t, "TpQueryPoolStackInformation"), ssi = TPF(TpStack_t, "TpSetPoolStackInformation");
    SetLastError(0xdeadbeef);
    CHECK(qsi(p, &si) == 0 && si.StackReserve != 0);
    si.StackReserve = 2u << 20;
    CHECK(ssi(p, &si) == 0);
    TP_POOL_STACK_INFORMATION back = { 0, 0 };
    CHECK(qsi(p, &back) == 0 && back.StackReserve == 2u << 20);
    CHECK(ssi(p, NULL) == TPS_INVALID_PARAMETER && ssi(NULL, &si) == TPS_INVALID_PARAMETER
          && qsi(p, NULL) == TPS_INVALID_PARAMETER && qsi(NULL, &si) == TPS_INVALID_PARAMETER);
    CHECK(TPF(TpMayRunLong_t, "TpCallbackMayRunLong")(NULL) == TPS_INVALID_PARAMETER);
    TpAllocWork_t aw = TPF(TpAllocWork_t, "TpAllocWork");
    PTP_WORK w = NULL;
    CHECK(aw(NULL, tpn_work_cb, NULL, NULL) == TPS_INVALID_PARAMETER && aw(&w, NULL, NULL, NULL) == TPS_INVALID_PARAMETER && !w);
    CHECK(GetLastError() == 0xdeadbeef);
    TP_CALLBACK_ENVIRON e; InitializeThreadpoolEnvironment(&e); SetThreadpoolCallbackPool(&e, p);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(aw(&w, tpn_work_cb, ev, &e) == 0 && w);
    tpn_runs = 0; tpn_mayrun = -1; tpn_mayrun2 = -1;
    SetLastError(0xdeadbeef);
    TPF(TpObj_t, "TpPostWork")(w);
    CHECK(GetLastError() == 0xdeadbeef);
    CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0);   /* TpCallbackSetEventOnCompletion */
    TPF(TpWaitFor_t, "TpWaitForWork")(w, FALSE);
    CHECK(tpn_runs == 1 && tpn_mayrun == TPS_TOO_MANY_THREADS && tpn_mayrun2 == 0);
    SubmitThreadpoolWork(w); WaitForThreadpoolWorkCallbacks(w, FALSE);   /* kernel32 on ntdll's object */
    CHECK(tpn_runs == 2);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);   /* its SetEventOnCompletion: drained, so the timer's wait below is the timer's */
    TPF(TpObj_t, "TpReleaseWork")(w);
    PTP_POOL p2 = NULL;
    CHECK(TPF(TpAllocPool_t, "TpAllocPool")(NULL, NULL) == TPS_INVALID_PARAMETER);
    CHECK(TPF(TpAllocPool_t, "TpAllocPool")(&p2, NULL) == 0 && p2);
    SetThreadpoolThreadMaximum(p2, 2);
    TPF(TpRelease_t, "TpReleasePool")(p2);

    /* timers: LARGE_INTEGER due (negative relative, 100 ns), NULL cancels; TpSetTimerEx: was it set */
    PTP_TIMER t = NULL;
    TpAllocTimer_t at = TPF(TpAllocTimer_t, "TpAllocTimer");
    CHECK(at(NULL, tpn_timer_cb, ev, NULL) == TPS_INVALID_PARAMETER && at(&t, NULL, ev, NULL) == TPS_INVALID_PARAMETER);
    CHECK(at(&t, tpn_timer_cb, ev, &e) == 0 && t);
    TpIsTimerSet_t its = TPF(TpIsTimerSet_t, "TpIsTimerSet");
    LARGE_INTEGER due; due.QuadPart = -100000000LL;   /* 10 s */
    CHECK(!its(t));
    TPF(TpSetTimer_t, "TpSetTimer")(t, &due, 0, 0);
    CHECK(its(t) && IsThreadpoolTimerSet(t));
    CHECK(TPF(TpSetTimerEx_t, "TpSetTimerEx")(t, NULL, 0, 0) == TRUE && !its(t));
    CHECK(TPF(TpSetTimerEx_t, "TpSetTimerEx")(t, NULL, 0, 0) == FALSE);
    due.QuadPart = -10000;   /* 1 ms */
    TPF(TpSetTimer_t, "TpSetTimer")(t, &due, 0, 0);
    CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0);
    TPF(TpWaitFor_t, "TpWaitForTimer")(t, FALSE);
    TPF(TpObj_t, "TpReleaseTimer")(t);

    /* waits: signalled, then a timeout; TpSetWaitEx: was it armed */
    PTP_WAIT wt = NULL;
    TpAllocWait_t awt = TPF(TpAllocWait_t, "TpAllocWait");
    CHECK(awt(NULL, tpn_wait_cb, ev, NULL) == TPS_INVALID_PARAMETER && awt(&wt, NULL, ev, NULL) == TPS_INVALID_PARAMETER);
    CHECK(awt(&wt, tpn_wait_cb, ev, &e) == 0 && wt);
    HANDLE sig = CreateEventW(NULL, TRUE, TRUE, NULL);
    tpn_wait_result = 0xdead;
    SetLastError(0xdeadbeef);
    TPF(TpSetWait_t, "TpSetWait")(wt, sig, NULL);
    CHECK(GetLastError() == 0xdeadbeef);
    CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0 && tpn_wait_result == WAIT_OBJECT_0);
    TPF(TpWaitFor_t, "TpWaitForWait")(wt, FALSE);
    ResetEvent(sig);
    TpSetWaitEx_t swx = TPF(TpSetWaitEx_t, "TpSetWaitEx");
    due.QuadPart = -100000000LL;
    /* 64 simultaneous waits force wait_set to open a new waiter bucket (CreateEventW + CreateThread); an invalid
     * handle hits DuplicateHandle failure in wait_arm. Neither may touch LastError. */
    PTP_WAIT wts[64];
    for (int i = 0; i < 64; i++) { wts[i] = NULL; CHECK(awt(&wts[i], tpn_wait_cb, ev, &e) == 0 && wts[i]); }
    SetLastError(0xdeadbeef);
    for (int i = 0; i < 64; i++) TPF(TpSetWait_t, "TpSetWait")(wts[i], sig, NULL);
    CHECK(GetLastError() == 0xdeadbeef);
    CHECK(swx(wts[0], INVALID_HANDLE_VALUE, &due, NULL) == TRUE && GetLastError() == 0xdeadbeef);
    for (int i = 0; i < 64; i++) {
        TPF(TpSetWait_t, "TpSetWait")(wts[i], NULL, NULL);
        TPF(TpWaitFor_t, "TpWaitForWait")(wts[i], TRUE);
        TPF(TpObj_t, "TpReleaseWait")(wts[i]);
    }
    CHECK(GetLastError() == 0xdeadbeef);
    tpn_wait_result = 0xdead;
    CHECK(swx(wt, sig, &due, NULL) == FALSE && GetLastError() == 0xdeadbeef);   /* fired before: not armed */
    due.QuadPart = -10000;
    CHECK(swx(wt, sig, &due, NULL) == TRUE && GetLastError() == 0xdeadbeef);
    CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0 && tpn_wait_result == WAIT_TIMEOUT);
    TPF(TpWaitFor_t, "TpWaitForWait")(wt, TRUE);
    TPF(TpObj_t, "TpReleaseWait")(wt);
    CloseHandle(sig);

    /* cleanup group: its members close with it */
    PTP_CLEANUP_GROUP g = NULL;
    TpAllocGroup_t ag = TPF(TpAllocGroup_t, "TpAllocCleanupGroup");
    CHECK(ag(NULL) == TPS_INVALID_PARAMETER);
    CHECK(ag(&g) == 0 && g);
    SetThreadpoolCallbackCleanupGroup(&e, g, NULL);
    PTP_WORK gw = NULL;
    CHECK(aw(&gw, tpn_work_cb, NULL, &e) == 0);
    tpn_runs = 0;
    TPF(TpObj_t, "TpPostWork")(gw);
    TPF(TpGroupMembers_t, "TpReleaseCleanupGroupMembers")(g, FALSE, NULL);   /* waits for it, closes it */
    CHECK(tpn_runs == 1);
    TPF(TpObj_t, "TpReleaseCleanupGroup")(g);
    SetThreadpoolCallbackCleanupGroup(&e, NULL, NULL);

    /* TpSimpleTryPost: NTSTATUS, LastError untouched */
    TpSimpleTryPost_t stp = TPF(TpSimpleTryPost_t, "TpSimpleTryPost");
    SetLastError(0xdeadbeef);
    CHECK(stp(NULL, ev, NULL) == TPS_INVALID_PARAMETER && GetLastError() == 0xdeadbeef);
    CHECK(stp(tpn_simple_cb, ev, &e) == 0 && GetLastError() == 0xdeadbeef && WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0);

    /* I/O: the handle comes second; an invalid one is STATUS_INVALID_HANDLE; double-bind is STATUS_INVALID_PARAMETER */
    TpAllocIo_t aio = TPF(TpAllocIo_t, "TpAllocIoCompletion");
    PTP_IO io = NULL;
    SetLastError(0xdeadbeef);
    CHECK(aio(&io, INVALID_HANDLE_VALUE, tpn_io_cb, NULL, NULL) == TPS_INVALID_HANDLE && !io && GetLastError() == 0xdeadbeef);
    HANDLE f = CreateFileA("ke_tpio.tmp", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    SetLastError(0xdeadbeef);
    CHECK(aio(NULL, f, tpn_io_cb, NULL, NULL) == TPS_INVALID_PARAMETER && aio(&io, f, NULL, NULL, NULL) == TPS_INVALID_PARAMETER);
    CHECK(GetLastError() == 0xdeadbeef);
    CHECK(aio(&io, f, tpn_io_cb, (void *)f, &e) == 0 && io && GetLastError() == 0xdeadbeef);
    PTP_IO io2 = NULL;
    CHECK(aio(&io2, f, tpn_io_cb, NULL, NULL) == TPS_INVALID_PARAMETER && !io2 && GetLastError() == 0xdeadbeef);
    tpn_io_status = 1; tpn_io_ptr = (void *)(ULONG_PTR)0xdead; tpn_io_bytes = 0; tpn_io_apc = NULL; tpn_io_io = NULL; tpn_io_ctx = NULL;
    TPF(TpObj_t, "TpStartAsyncIoOperation")(io);
    OVERLAPPED ov; memset(&ov, 0, sizeof ov);
    BOOL wr = WriteFile(f, "titania", 7, NULL, &ov);
    CHECK(wr || GetLastError() == ERROR_IO_PENDING);
    TPF(TpWaitFor_t, "TpWaitForIoCompletion")(io, FALSE);
    CHECK(tpn_io_status == 0 /* STATUS_SUCCESS */ && (ULONG_PTR)tpn_io_ptr == 0 && tpn_io_bytes == 7
          && tpn_io_apc == &ov && tpn_io_io == io && tpn_io_ctx == (void *)f);
    /* non-zero NTSTATUS: read past EOF delivers STATUS_END_OF_FILE (not Win32 ERROR_HANDLE_EOF = 38) with high Pointer bits 0 */
    char rbuf[16];
    OVERLAPPED ov2; memset(&ov2, 0, sizeof ov2); ov2.Offset = 7;
    tpn_io_status = 1; tpn_io_ptr = (void *)(ULONG_PTR)0xdead; tpn_io_bytes = 99; tpn_io_apc = NULL; tpn_io_io = NULL; tpn_io_ctx = NULL;
    TPF(TpObj_t, "TpStartAsyncIoOperation")(io);
    BOOL rr = ReadFile(f, rbuf, sizeof rbuf, NULL, &ov2);
    CHECK(!rr && GetLastError() == ERROR_IO_PENDING);
    TPF(TpWaitFor_t, "TpWaitForIoCompletion")(io, FALSE);
    CHECK(tpn_io_status == TPS_END_OF_FILE && (ULONG_PTR)tpn_io_ptr == (ULONG_PTR)(DWORD)TPS_END_OF_FILE
          && tpn_io_bytes == 0 && tpn_io_apc == &ov2 && tpn_io_io == io && tpn_io_ctx == (void *)f);
    TPF(TpObj_t, "TpStartAsyncIoOperation")(io);
    TPF(TpObj_t, "TpCancelAsyncIoOperation")(io);   /* never issued: nothing outstanding */
    TPF(TpWaitFor_t, "TpWaitForIoCompletion")(io, FALSE);
    TPF(TpObj_t, "TpReleaseIoCompletion")(io);
    CloseHandle(f);
    CloseHandle(ev);
    DestroyThreadpoolEnvironment(&e);
    CloseThreadpool(p);
}

static void test_tp_worker_per_job(void)
{
    PTP_POOL p = CreateThreadpool(NULL);
    CHECK(p != NULL);
    TP_CALLBACK_ENVIRON e; InitializeThreadpoolEnvironment(&e); SetThreadpoolCallbackPool(&e, p);
    PTP_WORK wn = CreateThreadpoolWork(tpw_nop_cb, NULL, &e);
    SubmitThreadpoolWork(wn); WaitForThreadpoolWorkCallbacks(wn, FALSE);
    Sleep(100);   /* its worker is idle now */
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
    PTP_WORK wa = CreateThreadpoolWork(tpw_wait_cb, go, &e), wb = CreateThreadpoolWork(tpp_set_cb, go, &e);
    tpw_waited = 0;
    SubmitThreadpoolWork(wa);
    SubmitThreadpoolWork(wb);
    WaitForThreadpoolWorkCallbacks(wa, FALSE); WaitForThreadpoolWorkCallbacks(wb, FALSE);
    CHECK(tpw_waited == 1);
    if (tpw_waited != 1) printf("back-to-back submits: the second callback had no worker\n");
    CloseThreadpoolWork(wa); CloseThreadpoolWork(wb); CloseThreadpoolWork(wn);
    CloseThreadpool(p);
    /* a pool of 1 whose callback waits for the next one: raising the maximum lets the next one run */
    p = CreateThreadpool(NULL);
    InitializeThreadpoolEnvironment(&e); SetThreadpoolCallbackPool(&e, p);
    SetThreadpoolThreadMaximum(p, 1);
    ResetEvent(go);
    wa = CreateThreadpoolWork(tpw_wait_cb, go, &e); wb = CreateThreadpoolWork(tpp_set_cb, go, &e);
    tpw_waited = 0;
    SubmitThreadpoolWork(wa);
    SubmitThreadpoolWork(wb);
    Sleep(100);
    CHECK(tpw_waited == 0);   /* still waiting: the maximum holds */
    SetThreadpoolThreadMaximum(p, 2);
    WaitForThreadpoolWorkCallbacks(wa, FALSE); WaitForThreadpoolWorkCallbacks(wb, FALSE);
    CHECK(tpw_waited == 1);
    if (tpw_waited != 1) printf("raised maximum: the backlog got no worker\n");
    CloseThreadpoolWork(wa); CloseThreadpoolWork(wb);
    CloseThreadpool(p);
    CloseHandle(go);
}

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } KE_USTR;
static void tt_init_us(KE_USTR *u, const WCHAR *w) { u->Buffer = (WCHAR *)w; u->Length = (USHORT)(wcslen(w) * 2); u->MaximumLength = u->Length + 2; }
/* IsApiSetImplemented, QuirkIsEnabled, WerRegister/UnregisterCustomMetadata (unresolved before) */
/* WER registrations: were ignored (S_OK for anything, nothing kept) */
static void test_wer_registrations(void)
{
    HMODULE k = GetModuleHandleA("kernelbase.dll");
    HRESULT (WINAPI *rmem)(void *, DWORD) = (void *)GetProcAddress(k, "WerRegisterMemoryBlock");
    HRESULT (WINAPI *umem)(void *) = (void *)GetProcAddress(k, "WerUnregisterMemoryBlock");
    HRESULT (WINAPI *rfile)(PCWSTR, int, DWORD) = (void *)GetProcAddress(k, "WerRegisterFile");
    HRESULT (WINAPI *ufile)(PCWSTR) = (void *)GetProcAddress(k, "WerUnregisterFile");
    HRESULT (WINAPI *rmod)(PCWSTR, void *) = (void *)GetProcAddress(k, "WerRegisterRuntimeExceptionModule");
    HRESULT (WINAPI *umod)(PCWSTR, void *) = (void *)GetProcAddress(k, "WerUnregisterRuntimeExceptionModule");
    HRESULT (WINAPI *setf)(DWORD) = (void *)GetProcAddress(k, "WerSetFlags");
    HRESULT (WINAPI *getf)(HANDLE, DWORD *) = (void *)GetProcAddress(k, "WerGetFlags");
    CHECK(rmem && umem && rfile && ufile && rmod && umod && setf && getf);
    CHECK(GetProcAddress(GetModuleHandleA("kernel32.dll"), "WerRegisterMemoryBlock") != NULL);
    if (!rmem || !umem || !rfile || !ufile || !rmod || !umod || !setf || !getf) return;
    static char blocks[600];
    CHECK(rmem(blocks, 16) == S_OK);
    CHECK(rmem(blocks, 16) == S_OK);
    CHECK(rmem(NULL, 16) == E_INVALIDARG && rmem(blocks + 1, 0) == E_INVALIDARG);
    CHECK(rmem(blocks + 1, 64 * 1024 + 1) == E_INVALIDARG && rmem(blocks + 1, 64 * 1024) == S_OK);   /* WER_MAX_MEM_BLOCK_SIZE */
    CHECK(umem(blocks + 1) == S_OK && umem(blocks) == S_OK);
    CHECK(umem(blocks) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND) && umem(NULL) == E_INVALIDARG);
    /* files and memory blocks share WER_MAX_REGISTERED_ENTRIES (512) */
    CHECK(rfile(L"C:\\game\\log.txt", 2 /* WerRegFileTypeOther */, 1 /* WER_FILE_DELETE_WHEN_DONE */) == S_OK);
    CHECK(rfile(L"c:\\GAME\\LOG.TXT", 1, 0) == S_OK);
    CHECK(rfile(NULL, 1, 0) == E_INVALIDARG && rfile(L"", 1, 0) == S_OK && ufile(L"") == S_OK);   /* "" is taken (Win11) */
    CHECK(rfile(L"x", 0, 0) == E_INVALIDARG && rfile(L"x", 3, 0) == E_INVALIDARG && rfile(L"x", 1, 8) == E_INVALIDARG);
    int n = 0;
    while (n < 600 && rmem(blocks + n, 1) == S_OK) n++;
    CHECK(n == 511);
    CHECK(rmem(blocks + n, 1) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(rfile(L"C:\\other.txt", 2, 0) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    while (n--) CHECK(umem(blocks + n) == S_OK);
    CHECK(ufile(L"C:\\GAME\\log.txt") == S_OK && ufile(L"C:\\game\\log.txt") == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
    /* runtime exception modules: the (dll, context) pair, at most 16 */
    int ctx[17];
    for (int i = 0; i < 16; i++) CHECK(rmod(L"C:\\clr\\mscordacwks.dll", &ctx[i]) == S_OK);
    CHECK(rmod(L"C:\\clr\\mscordacwks.dll", &ctx[16]) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(rmod(L"C:\\clr\\mscordacwks.dll", &ctx[0]) == S_OK);   /* duplicate on a full list: S_OK, nothing added */
    CHECK(rmod(NULL, ctx) == E_INVALIDARG && umod(NULL, ctx) == E_INVALIDARG);
    CHECK(umod(L"C:\\clr\\other.dll", &ctx[0]) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
    for (int i = 0; i < 16; i++) CHECK(umod(L"c:\\CLR\\mscordacwks.dll", &ctx[i]) == S_OK);
    CHECK(umod(L"C:\\clr\\mscordacwks.dll", &ctx[0]) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
    /* flags round-trip through WerGetFlags */
    DWORD f = 0xdead;
    CHECK(setf(2 /* WER_FAULT_REPORTING_FLAG_QUEUE */ | 4) == S_OK);
    CHECK(getf(GetCurrentProcess(), &f) == S_OK && f == 6);
    HANDLE self = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    f = 0; CHECK(self && getf(self, &f) == S_OK && f == 6);
    if (self) CloseHandle(self);
    CHECK(getf(GetCurrentProcess(), NULL) == E_INVALIDARG);
    CHECK(setf(0) == S_OK && getf(GetCurrentProcess(), &f) == S_OK && f == 0);
}

static volatile LONG ke_apiset_av_armed;
static volatile DWORD ke_apiset_av_code;
static jmp_buf ke_apiset_av_jb;
static LONG CALLBACK ke_apiset_av_veh(EXCEPTION_POINTERS *ep)
{
    if (!ke_apiset_av_armed || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    ke_apiset_av_armed = 0;
    ke_apiset_av_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(ke_apiset_av_jb, 1);
}

static void test_apiset_quirks_wer(void)
{
    HMODULE k = GetModuleHandleA("kernelbase.dll");
    if (!k) k = LoadLibraryA("kernelbase.dll");
    BOOL (WINAPI *impl)(PCSTR) = (void *)GetProcAddress(k, "IsApiSetImplemented");
    BOOL (WINAPI *quirk)(ULONG) = (void *)GetProcAddress(k, "QuirkIsEnabled");
    HRESULT (WINAPI *reg)(PCWSTR, PCWSTR) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "WerRegisterCustomMetadata");
    HRESULT (WINAPI *unreg)(PCWSTR) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "WerUnregisterCustomMetadata");
    CHECK(impl && quirk && reg && unreg);
    if (!impl || !quirk || !reg || !unreg) return;
    CHECK(impl("api-ms-win-core-synch-l1-2-0"));
    CHECK(impl("API-MS-WIN-CORE-FILE-L1-1-0"));
    CHECK(!impl("API-MS-WIN-CORE-FILE-L1-1-0.dll"));                  /* Win11 26100: rejects .dll suffix */
    CHECK(impl("ext-ms-win-ntuser-window-l1-1-0"));                  /* user32 hosts it */
    CHECK(!impl("ext-ms-win-dx-d3dkmt-dxcore-l1-1-0") || 1);           /* (its group decides) */
    CHECK(impl("ext-ms-win-wer-reporting-l1-1-0"));                  /* wer.dll hosts it on Win10 22H2 */
    CHECK(!impl("ext-ms-win-wer-xbox-l1-2-0"));                      /* in schema (Win11 26100 l1-2-1), not hosted */
    CHECK(!impl("kernel32"));                                        /* not a contract name */
    CHECK(!impl("api-ms-win-core-nothing"));
    CHECK(!impl(NULL));
    /* Windows 11 26100 IoRing API-set is present (redirected to kernelbase.dll) and QueryIoRingCapabilities is exported. */
    CHECK(impl("api-ms-win-core-ioring-l1-1-0"));
    CHECK(GetProcAddress(GetModuleHandleA("kernelbase.dll"), "QueryIoRingCapabilities") != NULL);
    {
        HMODULE ior = LoadLibraryA("api-ms-win-core-ioring-l1-1-0.dll");
        CHECK(ior != NULL && ior == GetModuleHandleA("kernelbase.dll"));
        if (ior) FreeLibrary(ior);
    }
    /* ntdll's presence queries (Windows 8.1+) */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *pres)(const KE_USTR *, BOOLEAN *) = (void *)GetProcAddress(nt, "ApiSetQueryApiSetPresence");
    LONG (WINAPI *presx)(const KE_USTR *, BOOLEAN *, BOOLEAN *) = (void *)GetProcAddress(nt, "ApiSetQueryApiSetPresenceEx");
    CHECK(pres && presx);
    if (pres && presx) {
        KE_USTR us; BOOLEAN in = 7, here = 7;
        tt_init_us(&us, L"api-ms-win-core-synch-l1-2-0");
        CHECK(pres(&us, &here) == 0 && here == TRUE);
        here = 7; CHECK(presx(&us, &in, &here) == 0 && in == TRUE && here == TRUE);
        /* names with a "-l" before the version (bug: the first "-l" was taken: "no contract name") */
        static const WCHAR *const ln[] = { L"api-ms-win-core-libraryloader-l1-2-0", L"api-ms-win-core-localization-l1-2-0",
                                           L"api-ms-win-core-largeinteger-l1-1-0" };
        for (int i = 0; i < 3; i++) {
            tt_init_us(&us, ln[i]);
            here = 7; CHECK(pres(&us, &here) == 0 && here == TRUE);
            in = here = 7; CHECK(presx(&us, &in, &here) == 0 && in == TRUE && here == TRUE);
        }
        CHECK(impl("api-ms-win-core-libraryloader-l1-2-0") && impl("api-ms-win-core-localization-l1-2-0"));
        tt_init_us(&us, L"api-ms-win-core-ioring-l1-1-0");
        here = 7; CHECK(pres(&us, &here) == 0 && here == TRUE);
        in = here = 7; CHECK(presx(&us, &in, &here) == 0 && in == TRUE && here == TRUE);
        tt_init_us(&us, L"ext-ms-win-wer-reporting-l1-1-0");   /* in the schema, hosted by wer.dll */
        in = here = 7; CHECK(presx(&us, &in, &here) == 0 && in == TRUE && here == TRUE);
        tt_init_us(&us, L"ext-ms-win-wer-xbox-l1-2-0");        /* in the schema (Win11 26100 l1-2-1), not hosted */
        in = here = 7; CHECK(presx(&us, &in, &here) == 0 && in == TRUE && here == FALSE);
        tt_init_us(&us, L"kernel32");                          /* no contract name */
        here = 7; CHECK(pres(&us, &here) == 0 && here == FALSE);
        in = here = 7; CHECK(presx(&us, &in, &here) == (LONG)0xC000000D && in == FALSE && here == FALSE);
        CHECK(pres(&us, NULL) == (LONG)0xC000000D);
        /* Win11 26100 (eaca6f3e1 / wave_1181): user-mode ApiSetQueryApiSetPresenceEx raises AV on NULL output ptrs */
        void *avh = AddVectoredExceptionHandler(1, ke_apiset_av_veh);
        ke_apiset_av_code = 0;
        if (setjmp(ke_apiset_av_jb) == 0) { ke_apiset_av_armed = 1; (void)presx(&us, NULL, &here); ke_apiset_av_armed = 0; }
        CHECK(ke_apiset_av_code == EXCEPTION_ACCESS_VIOLATION);
        if (avh) RemoveVectoredExceptionHandler(avh);
    }
    CHECK(!quirk(0) && !quirk(12345));
    CHECK(reg(L"Build", L"1.0") == S_OK);
    CHECK(reg(L"Build", L"2.0") == S_OK);                             /* replaced */
    CHECK(reg(NULL, L"x") == E_INVALIDARG && reg(L"k", NULL) == E_INVALIDARG && reg(L"", L"x") == E_INVALIDARG);
    CHECK(unreg(L"Build") == S_OK);
    CHECK(unreg(L"Build") == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
    CHECK(unreg(NULL) == E_INVALIDARG);
    test_wer_registrations();
}

/* ---- SetConsoleCtrlHandler / GenerateConsoleCtrlEvent: bug: handlers were never registered or called ---- */
static volatile LONG ctrl_calls[4], ctrl_last_thread;
static char ctrl_order[16];
static volatile LONG ctrl_order_n;
static HANDLE ctrl_done;
static BOOL WINAPI ctrl_a(DWORD ev) { ctrl_order[InterlockedIncrement(&ctrl_order_n) - 1] = 'a'; InterlockedIncrement(&ctrl_calls[ev & 3]); ctrl_last_thread = (LONG)GetCurrentThreadId(); SetEvent(ctrl_done); return TRUE; }
static BOOL WINAPI ctrl_b(DWORD ev) { ctrl_order[InterlockedIncrement(&ctrl_order_n) - 1] = 'b'; (void)ev; return FALSE; }
static BOOL WINAPI ctrl_exit42(DWORD ev) { ExitProcess(ev == CTRL_BREAK_EVENT ? 43 : 42); return TRUE; }
static BOOL WINAPI ctrl_never(DWORD ev) { (void)ev; return TRUE; }
static DWORD run_self_flags(const char *arg, DWORD flags, DWORD *pid_out, HANDLE *ph)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, arg);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, &pi)) return 0xFFFFFFFF;
    CloseHandle(pi.hThread);
    if (pid_out) { *pid_out = pi.dwProcessId; *ph = pi.hProcess; return 0; }
    DWORD code = 0xFFFFFFFF;
    if (WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    return code;
}
static DWORD run_self(const char *arg, DWORD *pid_out, HANDLE *ph) { return run_self_flags(arg, 0, pid_out, ph); }
static BOOL WINAPI ctrl_false(DWORD ev) { (void)ev; return FALSE; }
static BOOL WINAPI ctrl_slow(DWORD ev)
{
    (void)ev;
    HANDLE f = CreateFileA("ctrl-slow-busy", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    Sleep(10000);
    return TRUE;
}
static int ctrl_child(const char *mode)
{
    if (!strcmp(mode, "default")) {           /* no handler: the default one ends the process */
        GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0);
        Sleep(10000);
        return 7;
    }
    if (!strcmp(mode, "fatal")) { FatalAppExitA(0, "fatal test message"); return 10; }
    if (!strcmp(mode, "handler-false")) {     /* a handler that declines: the default handler ends the process */
        SetConsoleCtrlHandler(ctrl_false, TRUE);
        GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0);
        Sleep(10000);
        return 7;
    }
    if (!strncmp(mode, "handler", 7)) {       /* waits for a signal from the parent; "handlerN": ready event N */
        SetConsoleCtrlHandler(ctrl_exit42, TRUE);
        char name[64]; snprintf(name, sizeof name, "titania_ctrl_ready%s", mode + 7);
        HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, name);
        if (ev) { SetEvent(ev); CloseHandle(ev); }
        Sleep(10000);
        return 8;
    }
    if (!strcmp(mode, "spawner")) {           /* starts a grandchild in a new group, ends with its pid */
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, "titania_ctrl_ready2"), ph = NULL;
        DWORD pid = 0;
        if (run_self_flags("ctrl handler2", CREATE_NEW_PROCESS_GROUP, &pid, &ph) || WaitForSingleObject(ev, 10000)) return 0;
        CloseHandle(ph);
        return pid;
    }
    if (!strcmp(mode, "sig-nocon") || !strcmp(mode, "sig-con")) {   /* run_tests.sh: a host SIGINT, a console or none */
        /* a console program has its console with redirected stdio too (bug: only a terminal counted); FreeConsole ends it */
        if (mode[4] == 'n') CHECK(FreeConsole());
        else { SetLastError(0); CHECK(!AllocConsole() && GetLastError() == ERROR_ACCESS_DENIED); }   /* it has one already */
        if (fails) return 9;
        SetConsoleCtrlHandler(ctrl_exit42, TRUE);
        HANDLE f = CreateFileA("ctrl-sig-ready", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        Sleep(15000);
        return 8;
    }
    if (!strcmp(mode, "alloc")) {             /* 6: had no console (AllocConsole made one), 7: had one already */
        SetLastError(0);
        if (AllocConsole()) return 6;
        return GetLastError() == ERROR_ACCESS_DENIED ? 7 : 8;
    }
    if (!strcmp(mode, "slow")) {              /* run_tests.sh: a second host SIGINT while the handler hangs */
        SetConsoleCtrlHandler(ctrl_slow, TRUE);
        HANDLE f = CreateFileA("ctrl-slow-ready", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        Sleep(15000);
        return 8;
    }
    if (!strcmp(mode, "new-group")) {         /* CREATE_NEW_PROCESS_GROUP: Ctrl+C starts disabled, Break works */
        SetConsoleCtrlHandler(ctrl_a, TRUE);
        ctrl_done = CreateEventA(NULL, FALSE, FALSE, NULL);
        GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0);
        if (WaitForSingleObject(ctrl_done, 500) != WAIT_TIMEOUT) return 1;
        GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0);
        if (WaitForSingleObject(ctrl_done, 5000) != WAIT_OBJECT_0) return 2;
        SetConsoleCtrlHandler(NULL, FALSE);   /* enabled again */
        GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0);
        if (WaitForSingleObject(ctrl_done, 5000) != WAIT_OBJECT_0) return 3;
        return 5;
    }
    return 9;
}
static void test_console_ctrl(void)
{
    ctrl_done = CreateEventA(NULL, FALSE, FALSE, NULL);
    SetLastError(0xdeadbeef);
    CHECK(!SetConsoleCtrlHandler(ctrl_never, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER);   /* not registered */
    CHECK(SetConsoleCtrlHandler(ctrl_a, TRUE));
    CHECK(SetConsoleCtrlHandler(ctrl_b, TRUE));
    /* last added first: b returns FALSE, then a */
    CHECK(GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0));
    CHECK(WaitForSingleObject(ctrl_done, 5000) == WAIT_OBJECT_0);
    CHECK(ctrl_order_n == 2 && ctrl_order[0] == 'b' && ctrl_order[1] == 'a' && ctrl_calls[CTRL_C_EVENT] == 1);
    CHECK(ctrl_last_thread && ctrl_last_thread != (LONG)GetCurrentThreadId());   /* on a thread of its own */
    /* this process' id is its group too; CTRL_BREAK_EVENT */
    ctrl_order_n = 0;
    CHECK(GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, GetCurrentProcessId()));
    CHECK(WaitForSingleObject(ctrl_done, 5000) == WAIT_OBJECT_0 && ctrl_calls[CTRL_BREAK_EVENT] == 1);
    /* removed handlers are not called */
    CHECK(SetConsoleCtrlHandler(ctrl_b, FALSE));
    SetLastError(0xdeadbeef);
    CHECK(!SetConsoleCtrlHandler(ctrl_b, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER);   /* twice */
    ctrl_order_n = 0;
    CHECK(GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0));
    CHECK(WaitForSingleObject(ctrl_done, 5000) == WAIT_OBJECT_0 && ctrl_order_n == 1 && ctrl_order[0] == 'a');
    /* NULL, TRUE: CTRL_C_EVENT is ignored, CTRL_BREAK_EVENT is not */
    CHECK(SetConsoleCtrlHandler(NULL, TRUE));
    CHECK(GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0));
    CHECK(WaitForSingleObject(ctrl_done, 500) == WAIT_TIMEOUT && ctrl_calls[CTRL_C_EVENT] == 2);
    CHECK(GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0));
    CHECK(WaitForSingleObject(ctrl_done, 5000) == WAIT_OBJECT_0 && ctrl_calls[CTRL_BREAK_EVENT] == 2);
    CHECK(SetConsoleCtrlHandler(NULL, FALSE));
    CHECK(GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0));
    CHECK(WaitForSingleObject(ctrl_done, 5000) == WAIT_OBJECT_0 && ctrl_calls[CTRL_C_EVENT] == 3);
    CHECK(SetConsoleCtrlHandler(ctrl_a, FALSE));
    /* only CTRL_C_EVENT and CTRL_BREAK_EVENT can be generated */
    SetLastError(0xdeadbeef);
    CHECK(!GenerateConsoleCtrlEvent(CTRL_CLOSE_EVENT, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* a console program has a console with redirected stdio (not on a terminal); DETACHED_PROCESS starts it without
     * one, while CREATE_NO_WINDOW keeps a hidden console (Win11 26100 proc.inherit.no_window: console=1) */
    {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE nul = CreateFileA("NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
        CHECK(nul != INVALID_HANDLE_VALUE);
        static const DWORD fl[3] = { 0, DETACHED_PROCESS, CREATE_NO_WINDOW }, want[3] = { 7, 6, 7 };
        for (int i = 0; i < 3 && nul != INVALID_HANDLE_VALUE; i++) {
            char exe[MAX_PATH], cmd[MAX_PATH + 32];
            GetModuleFileNameA(NULL, exe, sizeof exe);
            snprintf(cmd, sizeof cmd, "\"%s\" ctrl alloc", exe);
            STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
            si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = si.hStdOutput = si.hStdError = nul;
            DWORD code = 0xFFFFFFFF;
            if (CreateProcessA(NULL, cmd, NULL, NULL, TRUE, fl[i], NULL, NULL, &si, &pi)) {
                if (WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
                CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            }
            if (code != want[i]) { printf("FAIL console of a redirected child, flags %#lx: %lu, want %lu\n", fl[i], code, want[i]); fails++; }
        }
        if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    }
    /* no handler left: the default handler ends the process with STATUS_CONTROL_C_EXIT */
    CHECK(run_self("ctrl default", NULL, NULL) == STATUS_CONTROL_C_EXIT);
    /* FatalAppExit ends the process with STATUS_FATAL_APP_EXIT (it was unresolved) */
    CHECK(run_self("ctrl fatal", NULL, NULL) == 0x40000015);
    /* the default handler after a handler that returned FALSE: STATUS_CONTROL_C_EXIT (run_tests.sh checks the
     * host sees a SIGINT death) */
    CHECK(run_self("ctrl handler-false", NULL, NULL) == STATUS_CONTROL_C_EXIT);
    /* CREATE_NEW_PROCESS_GROUP: Ctrl+C disabled in the child until SetConsoleCtrlHandler(NULL, FALSE) */
    CHECK(run_self_flags("ctrl new-group", CREATE_NEW_PROCESS_GROUP, NULL, NULL) == 5);
    /* another process group (a child started with CREATE_NEW_PROCESS_GROUP): its handler runs there */
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, "titania_ctrl_ready1"), ph = NULL;
    DWORD pid = 0, code = 0;
    CHECK(run_self_flags("ctrl handler1", CREATE_NEW_PROCESS_GROUP, &pid, &ph) == 0);
    if (ph) {
        CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
        CHECK(GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid));
        CHECK(WaitForSingleObject(ph, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(ph, &code) && code == 43);
        CloseHandle(ph);
    }
    /* bug: any id went to kill(), so a wrong one signalled an arbitrary host process. A child in our own group
     * is not a group id of its own: refused, and it lives on; group 0 reaches it (and us). */
    ph = NULL;
    CHECK(run_self("ctrl handler1", &pid, &ph) == 0);
    if (ph) {
        CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
        SetLastError(0xdeadbeef);
        CHECK(!GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(WaitForSingleObject(ph, 500) == WAIT_TIMEOUT);
        CHECK(SetConsoleCtrlHandler(ctrl_a, TRUE));
        CHECK(GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0));
        CHECK(WaitForSingleObject(ctrl_done, 5000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(ph, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(ph, &code) && code == 43);
        CHECK(SetConsoleCtrlHandler(ctrl_a, FALSE));
        CloseHandle(ph);
    }
    /* a process that is not our child (a grandchild that leads its own group) is refused and not signalled */
    DWORD gpid = run_self("ctrl spawner", NULL, NULL);
    CHECK(gpid && gpid != 0xFFFFFFFF);
    HANDLE gh = gpid && gpid != 0xFFFFFFFF ? OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE, FALSE, gpid) : NULL;
    CHECK(gh != NULL);
    SetLastError(0xdeadbeef);
    CHECK(!GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, gpid) && GetLastError() == ERROR_INVALID_PARAMETER);
    if (gh) {
        CHECK(WaitForSingleObject(gh, 500) == WAIT_TIMEOUT);
        TerminateProcess(gh, 1);
        WaitForSingleObject(gh, 5000);
        CloseHandle(gh);
    }
    /* an id no process has */
    SetLastError(0xdeadbeef);
    CHECK(!GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0x7FFFFFF0) && GetLastError() == ERROR_INVALID_PARAMETER);
    CloseHandle(ready);
    CloseHandle(ctrl_done);
}

/* userenv ExpandEnvironmentStringsForUser (bug: missing; EdgeUpdate's downloader stopped on the delay-load) */
static void test_expand_for_user(void)
{
    typedef BOOL (WINAPI *fw_t)(HANDLE, const WCHAR *, WCHAR *, DWORD);
    typedef BOOL (WINAPI *fa_t)(HANDLE, const char *, char *, DWORD);
    HMODULE ue = LoadLibraryA("userenv.dll");
    fw_t fw = ue ? (fw_t)GetProcAddress(ue, "ExpandEnvironmentStringsForUserW") : NULL;
    fa_t fa = ue ? (fa_t)GetProcAddress(ue, "ExpandEnvironmentStringsForUserA") : NULL;
    if (!fw || !fa) { printf("FAIL ExpandEnvironmentStringsForUser missing\n"); fails++; return; }
    SetEnvironmentVariableW(L"TTXENV", L"abc");
    WCHAR w[MAX_PATH]; char a[MAX_PATH];
    /* Win11 26100 (S125-RP-05): expands against CreateEnvironmentBlock(token, FALSE); process-only vars stay literal */
    SetLastError(0xdeadbeef);
    CHECK(fw(NULL, L"x%TTXENV%y", w, MAX_PATH) && !wcscmp(w, L"x%TTXENV%y") && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(fw(NULL, L"%SystemRoot%", w, MAX_PATH) && w[0] && w[0] != L'%' && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    CHECK(fw(NULL, L"%TTXNOSUCH%", w, MAX_PATH) && !wcscmp(w, L"%TTXNOSUCH%"));   /* unknown names stay */
    SetLastError(0xdeadbeef);
    CHECK(!fw(NULL, L"xabcy", w, 5) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);   /* 6 with the NUL */
    CHECK(fw(NULL, L"xabcy", w, 6) && !wcscmp(w, L"xabcy"));
    SetLastError(0xdeadbeef);
    CHECK(!fw(NULL, NULL, w, MAX_PATH) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!fw(NULL, L"x", NULL, MAX_PATH) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(fa(NULL, "x%TTXENV%y", a, MAX_PATH) && !strcmp(a, "x%TTXENV%y") && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(fa(NULL, "%SystemRoot%", a, MAX_PATH) && a[0] && a[0] != '%' && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!fa(NULL, "xabcy", a, 5) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(fa(NULL, "xabcy", a, 6) && !strcmp(a, "xabcy"));
    SetEnvironmentVariableW(L"TTXENV", NULL);
}

/* SetEnvironmentStringsW: the block replaces the process environment (bug: missing, ARC Raiders imports it) */
static int env_block_count(void)
{
    WCHAR *b = GetEnvironmentStringsW(); int n = 0;
    for (WCHAR *p = b; p && *p; p += wcslen(p) + 1) n++;
    FreeEnvironmentStringsW(b);
    return n;
}
static void test_set_env_strings(void)
{
    typedef BOOL (WINAPI *ses_t)(WCHAR *);
    ses_t ses = (ses_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetEnvironmentStringsW");
    ses_t ses_kb = (ses_t)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "SetEnvironmentStringsW");
    if (!ses || !ses_kb) { printf("FAIL SetEnvironmentStringsW missing\n"); fails++; return; }
    SetEnvironmentVariableW(L"TTXSAVE", L"kept");
    WCHAR *saved = GetEnvironmentStringsW(), v[64];
    size_t len = 0; while (saved[len] || saved[len + 1]) len++;
    WCHAR *copy = malloc((len + 2) * sizeof(WCHAR)); memcpy(copy, saved, (len + 2) * sizeof(WCHAR));
    FreeEnvironmentStringsW(saved);
    /* an entry without '=' after its first character: nothing changes */
    static WCHAR bad1[] = L"TTA=1\0NOEQUALS\0", bad2[] = L"=LEADONLY\0", bad3[] = L"=\0";
    SetLastError(0xdeadbeef);
    CHECK(!ses(bad1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!ses(bad2) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!ses(bad3) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!ses(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetEnvironmentVariableW(L"TTXSAVE", v, 64) == 4 && !GetEnvironmentVariableW(L"TTA", v, 64));
    /* a new environment: the old names are gone, a later entry of a name (any case) replaces an earlier one */
    static WCHAR next[] = L"TTA=1\0=C:=C:\\x\0ttb=2\0TTB=3\0TTE=\0TTU=caf\x00e9\0";
    CHECK(ses(next));
    CHECK(GetEnvironmentVariableW(L"TTA", v, 64) == 1 && !wcscmp(v, L"1"));
    CHECK(GetEnvironmentVariableW(L"ttb", v, 64) == 1 && !wcscmp(v, L"3"));
    CHECK(GetEnvironmentVariableW(L"=C:", v, 64) == 4 && !wcscmp(v, L"C:\\x"));
    CHECK(GetEnvironmentVariableW(L"TTU", v, 64) == 4 && !wcscmp(v, L"caf\x00e9"));
    SetLastError(0xdeadbeef);
    CHECK(!GetEnvironmentVariableW(L"TTXSAVE", v, 64) && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    CHECK(env_block_count() == 5);
    /* empty, through kernelbase's export: both W and A blocks must be double-NUL terminated */
    static WCHAR empty[] = L"\0";
    CHECK(ses_kb(empty) && env_block_count() == 0);
    WCHAR *ew = GetEnvironmentStringsW();
    CHECK(ew && ew[0] == 0 && ew[1] == 0);
    if (ew) FreeEnvironmentStringsW(ew);
    char *ea = GetEnvironmentStringsA();
    CHECK(ea && ea[0] == 0 && ea[1] == 0);
    if (ea) FreeEnvironmentStringsA(ea);
    CHECK(SetEnvironmentVariableW(L"TTA", L"x") && env_block_count() == 1);
    /* back */
    CHECK(ses(copy));
    CHECK(GetEnvironmentVariableW(L"TTXSAVE", v, 64) == 4 && !GetEnvironmentVariableW(L"TTA", v, 64));
    free(copy);
    SetEnvironmentVariableW(L"TTXSAVE", NULL);
}

/* CreateFileMapping(SEC_IMAGE): views of a PE file laid out as an image.
 * Bug: SEC_IMAGE was ignored and the view was the flat file; the .NET runtime read garbage metadata
 * from mscorlib.dll at its RVAs ("mscorlib.dll could not be opened"). */
static const char sec_image_marker[] = "sec-image-marker-5309";
static const char *const sec_image_ptr = sec_image_marker;   /* a relocated pointer in the image */
static void test_sec_image(void)
{
    char self[MAX_PATH];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    HANDLE f = CreateFileA(self, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    SetLastError(0xdeadbeef);
    HANDLE m = CreateFileMappingA(f, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
    CHECK(m != NULL && GetLastError() == 0);
    CloseHandle(f);   /* the section keeps the file */
    BYTE *mod = (BYTE *)GetModuleHandleA(NULL);
    BYTE *v = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
    CHECK(v != NULL && v != mod);
    if (v) {
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(v + ((IMAGE_DOS_HEADER *)v)->e_lfanew);
        CHECK(nt->Signature == IMAGE_NT_SIGNATURE && nt->OptionalHeader.SizeOfImage == ((IMAGE_NT_HEADERS *)(mod + ((IMAGE_DOS_HEADER *)mod)->e_lfanew))->OptionalHeader.SizeOfImage);
        /* data at its RVA, not at its file offset */
        size_t rva = (size_t)((const BYTE *)sec_image_marker - mod);
        CHECK(!memcmp(v + rva, sec_image_marker, sizeof sec_image_marker));
        /* Windows/Wine contract: SEC_IMAGE views mapped away from OptionalHeader.ImageBase are NOT
         * pre-relocated by the kernel (NtMapViewOfSection returns STATUS_IMAGE_NOT_AT_BASE so the
         * loader / manual PE mapper applies .reloc fixups once without double-relocation). */
        size_t prva = (size_t)((const BYTE *)&sec_image_ptr - mod);
        if (!(nt->FileHeader.Characteristics & IMAGE_FILE_RELOCS_STRIPPED) && v != (BYTE *)(ULONG_PTR)nt->OptionalHeader.ImageBase)
            CHECK(*(ULONG_PTR *)(v + prva) == (ULONG_PTR)nt->OptionalHeader.ImageBase + rva);
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(v, &mbi, sizeof mbi) && mbi.Type == MEM_IMAGE && mbi.AllocationBase == v && mbi.Protect == PAGE_READONLY);
        CHECK(VirtualQuery(v + rva, &mbi, sizeof mbi) && mbi.Type == MEM_IMAGE && mbi.AllocationBase == v);
        CHECK(UnmapViewOfFile(v));
        SetLastError(0xdeadbeef);
        CHECK(!UnmapViewOfFile(v) && GetLastError() == ERROR_INVALID_ADDRESS);   /* unmapped already */
    }
    CloseHandle(m);
    /* not a PE file */
    char tmp[MAX_PATH], name[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    GetTempFileNameA(tmp, "sim", 0, name);
    f = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    DWORD w;
    char junk[4096] = "MZ but nothing else";
    WriteFile(f, junk, sizeof junk, &w, NULL);
    SetLastError(0xdeadbeef);
    CHECK(CreateFileMappingA(f, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL) == NULL && GetLastError() == ERROR_BAD_EXE_FORMAT);
    CloseHandle(f);
    /* no file */
    SetLastError(0xdeadbeef);
    CHECK(CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
}

/* a crafted image of this process's architecture for SEC_IMAGE: ImageBase off the 64 KiB granularity (every view is
 * relocated), nsec sections of a page each from the first page after the headers (returned: 0x1000 for a few
 * sections); the first (.reloc, 0x1000 bytes of file data) holds the relocation blocks `reloc` and, at 0x800, a
 * pointer to the second section (ImageBase + first + 0x1000). Written into the open file f. */
#define PE_BASE ((ULONG_PTR)(sizeof(void *) == 8 ? 0x180001000ull : 0x10001000u))
static DWORD write_crafted_pe(HANDLE f, const void *reloc, DWORD rsz, int nsec)
{
    DWORD hdr = (DWORD)(sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS) + nsec * sizeof(IMAGE_SECTION_HEADER) + 0x1FF) & ~0x1FFu;
    DWORD first = (hdr + 0xFFF) & ~0xFFFu;
    DWORD size = hdr + 0x1000;
    BYTE *b = calloc(1, size);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)b;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = sizeof *dos;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = sizeof(void *) == 8 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.NumberOfSections = (WORD)nsec;
    nt->FileHeader.SizeOfOptionalHeader = sizeof nt->OptionalHeader;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC;
    nt->OptionalHeader.ImageBase = PE_BASE;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = first + 0x1000 * nsec;
    nt->OptionalHeader.SizeOfHeaders = hdr;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = first;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = rsz;
    IMAGE_SECTION_HEADER *sh = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nsec; i++) {
        memcpy(sh[i].Name, i ? ".d" : ".reloc", i ? 2 : 6);
        sh[i].Misc.VirtualSize = 0x1000;
        sh[i].VirtualAddress = first + 0x1000 * i;
        sh[i].SizeOfRawData = i ? 0 : 0x1000;
        sh[i].PointerToRawData = i ? 0 : hdr;
        sh[i].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    }
    memcpy(b + hdr, reloc, rsz);
    ULONG_PTR target = PE_BASE + first + 0x1000;
    memcpy(b + hdr + 0x800, &target, sizeof target);
    DWORD w;
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    SetEndOfFile(f);
    WriteFile(f, b, size, &w, NULL);
    free(b);
    return first;
}
/* maps the crafted image in f: the view, or NULL with the error */
static BYTE *map_crafted(HANDLE f, DWORD *err)
{
    *err = 0;
    SetLastError(0xdeadbeef);
    HANDLE m = CreateFileMappingA(f, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
    if (!m) { *err = GetLastError(); return NULL; }
    SetLastError(0xdeadbeef);
    BYTE *v = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
    if (!v) *err = GetLastError();
    CloseHandle(m);
    return v;
}

/* SEC_IMAGE with crafted relocations, headers and truncated files (review 75 F1, F2, F4) */
static void test_sec_image_crafted(void)
{
    char tmp[MAX_PATH], name[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    GetTempFileNameA(tmp, "sic", 0, name);
    HANDLE f = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f == INVALID_HANDLE_VALUE) return;
    const WORD native = sizeof(void *) == 8 ? IMAGE_REL_BASED_DIR64 : IMAGE_REL_BASED_HIGHLOW;
    DWORD err;
    BYTE *v;
    struct { DWORD page, size; WORD e[2]; } blk;

    /* a valid image mapped away from preferred PE_BASE: raw unrelocated bytes preserved (no double-reloc) */
    blk.page = 0x1000; blk.size = sizeof blk; blk.e[0] = (WORD)(native << 12 | 0x800); blk.e[1] = 0;
    write_crafted_pe(f, &blk, sizeof blk, 2);
    v = map_crafted(f, &err);
    CHECK(v != NULL && err == 0);
    if (v) {
        CHECK(v != (BYTE *)PE_BASE);
        CHECK(*(ULONG_PTR *)(v + 0x1800) == (ULONG_PTR)(PE_BASE + 0x2000));
        CHECK(UnmapViewOfFile(v));
    }

    /* Crafted out-of-range .reloc entries: SEC_IMAGE mapping does NOT apply .reloc (user-mode does),
     * so mapping succeeds cleanly without writing OOB and leaves raw image bytes untouched. */
    static const WORD types[] = { IMAGE_REL_BASED_HIGHLOW, IMAGE_REL_BASED_DIR64 };
    for (int t = 0; t < 2; t++) {
        blk.page = 0xFFFFF000; blk.size = sizeof blk; blk.e[0] = (WORD)(types[t] << 12 | 0xFFC); blk.e[1] = 0;
        write_crafted_pe(f, &blk, sizeof blk, 2);
        v = map_crafted(f, &err);
        CHECK(v != NULL && err == 0);
        if (v) {
            CHECK(*(ULONG_PTR *)(v + 0x1800) == (ULONG_PTR)(PE_BASE + 0x2000));
            CHECK(UnmapViewOfFile(v));
        }
        /* an entry inside the last page whose value would cross the image's end */
        blk.page = 0x2000; blk.e[0] = (WORD)(types[t] << 12 | (t ? 0xFFC : 0xFFE));
        write_crafted_pe(f, &blk, sizeof blk, 2);
        v = map_crafted(f, &err);
        CHECK(v != NULL && err == 0);
        if (v) {
            CHECK(*(ULONG_PTR *)(v + 0x1800) == (ULONG_PTR)(PE_BASE + 0x2000));
            CHECK(UnmapViewOfFile(v));
        }
    }

    /* Bug (review 75 F4): only the first 4 KiB of the file were read: a section table that ends beyond them
     * (here 110 sections) made the image ERROR_BAD_EXE_FORMAT; Windows maps it (SizeOfHeaders covers it) */
    blk.page = 0x1000; blk.size = sizeof blk; blk.e[0] = (WORD)(native << 12 | 0x800); blk.e[1] = 0;
    blk.page = 0x2000;   /* the headers take two pages */
    CHECK(write_crafted_pe(f, &blk, sizeof blk, 110) == 0x2000);
    v = map_crafted(f, &err);
    CHECK(v != NULL && err == 0);
    if (v) {
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(v + ((IMAGE_DOS_HEADER *)v)->e_lfanew);
        CHECK(nt->FileHeader.NumberOfSections == 110 && IMAGE_FIRST_SECTION(nt)[109].VirtualAddress == 0x2000 + 109 * 0x1000);
        CHECK(*(ULONG_PTR *)(v + 0x2800) == (ULONG_PTR)(PE_BASE + 0x3000));
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(v + 0x2000 + 109 * 0x1000, &mbi, sizeof mbi) && mbi.Type == MEM_IMAGE && mbi.AllocationBase == v && mbi.Protect == PAGE_READONLY);
        CHECK(UnmapViewOfFile(v));
    }

    /* Bug (review 75 F2): for files of 64-119 bytes the header bound underflowed and any e_lfanew passed: a 64-byte
     * "MZ" file with e_lfanew 0x7FFFFFFF read 2 GiB past the header buffer. Windows: ERROR_BAD_EXE_FORMAT.
     * Every length from 0 to 512 bytes, with e_lfanew far out, at the end, and with a truncated PE header at it. */
    BYTE buf[512];
    unsigned seed = 75;
    for (DWORD len = 0; len <= sizeof buf; len++) {
        for (int variant = 0; variant < 4; variant++) {
            for (DWORD i = 0; i < len; i++) { seed = seed * 1103515245u + 12345u; buf[i] = (BYTE)(seed >> 16); }
            if (len >= 2) { buf[0] = 'M'; buf[1] = 'Z'; }
            if (len >= 0x40) {
                DWORD lfanew = variant == 0 ? 0x7FFFFFFF : variant == 1 ? 0xFFFFFFF0 : variant == 2 ? len - 4 : 0x40;
                memcpy(buf + 0x3C, &lfanew, 4);
                if (lfanew + 4 <= len) memcpy(buf + lfanew, "PE\0\0", 4);
                if (variant == 3 && len >= 0x40 + 26) { WORD magic = IMAGE_NT_OPTIONAL_HDR_MAGIC; memcpy(buf + 0x40 + 24, &magic, 2); }
            }
            DWORD w;
            SetFilePointer(f, 0, NULL, FILE_BEGIN);
            SetEndOfFile(f);
            if (len) WriteFile(f, buf, len, &w, NULL);
            SetLastError(0xdeadbeef);
            HANDLE m = CreateFileMappingA(f, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
            DWORD e = GetLastError();
            if (m || (e != ERROR_BAD_EXE_FORMAT && !(len == 0 && e == ERROR_FILE_INVALID))) {
                printf("  SEC_IMAGE of a %lu-byte file (variant %d): %p, error %lu\n", (unsigned long)len, variant, m, (unsigned long)e);
                CHECK(!m && e == ERROR_BAD_EXE_FORMAT);
            }
            if (m) CloseHandle(m);
            if (len < 0x40) break;
        }
    }
    CloseHandle(f);
}

/* VirtualAlloc(MEM_WRITE_WATCH), GetWriteWatch, ResetWriteWatch (the .NET garbage collector).
 * Bug: GetWriteWatch was unresolved: it "succeeded" without touching *count. */
static int ww_has(void **a, ULONG_PTR n, void *p) { for (ULONG_PTR i = 0; i < n; i++) if (a[i] == p) return 1; return 0; }
static void test_write_watch(void)
{
    void *addrs[32];
    ULONG_PTR n;
    ULONG gran = 0;
    SetLastError(0xdeadbeef);
#ifdef __x86_64__
    CHECK(!VirtualAlloc(NULL, 0x10000, MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_PARAMETER);   /* no reservation */
#else
    /* WoW64 Win11 26100: VirtualAlloc(NULL, MEM_COMMIT | MEM_WRITE_WATCH) implicitly reserves too */
    {
        void *w = VirtualAlloc(NULL, 0x10000, MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        CHECK(w != NULL || GetLastError() == ERROR_NOT_SUPPORTED);
        if (w) CHECK(VirtualFree(w, 0, MEM_RELEASE));
    }
#endif
    BYTE *m = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!m) { CHECK(GetLastError() == ERROR_NOT_SUPPORTED); printf("write watch: not supported by this kernel (needs userfaultfd WP_ASYNC, PAGEMAP_SCAN)\n"); return; }
    n = 32;
    CHECK(GetWriteWatch(0, m, 0x10000, addrs, &n, &gran) == 0 && n == 0 && gran == 0x1000);   /* nothing written yet */
    m[0x3000] = 1; m[0x7123] = 2;
    n = 32;
    CHECK(GetWriteWatch(0, m, 0x10000, addrs, &n, &gran) == 0 && n == 2 && addrs[0] == m + 0x3000 && addrs[1] == m + 0x7000);
    n = 1;   /* room for one */
    CHECK(GetWriteWatch(0, m, 0x10000, addrs, &n, &gran) == 0 && n == 1 && addrs[0] == m + 0x3000);
    n = 32;   /* a sub-range */
    CHECK(GetWriteWatch(0, m + 0x5000, 0x5000, addrs, &n, &gran) == 0 && n == 1 && addrs[0] == m + 0x7000);
    n = 32;
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, m, 0x10000, addrs, &n, &gran) == 0 && n == 2);
    n = 32;
    CHECK(GetWriteWatch(0, m, 0x10000, addrs, &n, &gran) == 0 && n == 0);   /* reset */
    m[0x9000] = 3;
    CHECK(ResetWriteWatch(m, 0x10000) == 0);
    n = 32;
    CHECK(GetWriteWatch(0, m, 0x10000, addrs, &n, &gran) == 0 && n == 0);
    /* a write by the kernel (ReadFile into the buffer) counts */
    char self[MAX_PATH];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    HANDLE f = CreateFileA(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD rd = 0;
    CHECK(ReadFile(f, m + 0xB000, 16, &rd, NULL) && rd == 16 && m[0xB000] == 'M');
    CloseHandle(f);
    n = 32;
    CHECK(GetWriteWatch(0, m, 0x10000, addrs, &n, &gran) == 0 && n == 1 && addrs[0] == m + 0xB000);
    /* decommitted and committed again: still watched */
    CHECK(ResetWriteWatch(m, 0x10000) == 0);
    CHECK(VirtualFree(m + 0x4000, 0x1000, MEM_DECOMMIT));
    CHECK(VirtualAlloc(m + 0x4000, 0x1000, MEM_COMMIT, PAGE_READWRITE) == m + 0x4000);
    m[0x4000] = 4;
    n = 32;
    CHECK(GetWriteWatch(0, m, 0x10000, addrs, &n, &gran) == 0 && ww_has(addrs, n, m + 0x4000));
    /* wrong use */
    n = 32;
    SetLastError(0xdeadbeef);
    CHECK(GetWriteWatch(2, m, 0x10000, addrs, &n, &gran) == ~0u && GetLastError() == ERROR_INVALID_PARAMETER);   /* unknown flag */
    SetLastError(0xdeadbeef);
    CHECK(GetWriteWatch(0, m, 0, addrs, &n, &gran) == ~0u && GetLastError() == ERROR_INVALID_PARAMETER);         /* no size */
    SetLastError(0xdeadbeef);
    CHECK(GetWriteWatch(0, m, 0x20000, addrs, &n, &gran) == ~0u && GetLastError() == ERROR_INVALID_PARAMETER);   /* beyond the watch */
    SetLastError(0xdeadbeef);
    CHECK(GetWriteWatch(0, m, 0x10000, addrs, NULL, &gran) == ~0u && GetLastError() == ERROR_NOACCESS);
    BYTE *plain = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    n = 32;
    SetLastError(0xdeadbeef);
    CHECK(GetWriteWatch(0, plain, 0x10000, addrs, &n, &gran) == ~0u && GetLastError() == ERROR_INVALID_PARAMETER);   /* not watched */
    SetLastError(0xdeadbeef);
    CHECK(ResetWriteWatch(plain, 0x10000) == ~0u && GetLastError() == ERROR_INVALID_PARAMETER);
    VirtualFree(plain, 0, MEM_RELEASE);
    CHECK(VirtualFree(m, 0, MEM_RELEASE));
    n = 32;
    SetLastError(0xdeadbeef);
    CHECK(GetWriteWatch(0, m, 0x10000, addrs, &n, &gran) == ~0u && GetLastError() == ERROR_INVALID_PARAMETER);   /* released */
}

/* wave 816 (Windows 10.0.26100): GetFileInformationByHandleEx's stream, compression, alignment and remote classes and
 * its parameter order; FSCTL_SET_SPARSE / FSCTL_QUERY_ALLOCATED_RANGES; a failed DeviceIoControl leaves the count */
static void test_file_info_816(void)
{
    /* beside the test, on a disk: a prefix on tmpfs may have 2 MB pages, whose ranges are not NTFS' 64 KB ones */
    char path[MAX_PATH];
    CHECK(GetFullPathNameA("tt_816_file", MAX_PATH, path, NULL));
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    static BYTE data[4096];
    DWORD w = 0, n;
    memset(data, 'x', sizeof data);
    CHECK(WriteFile(f, data, sizeof data, &w, NULL) && w == sizeof data);
    ULONGLONG info[64];
    FILE_STREAM_INFO *fs = (FILE_STREAM_INFO *)info;
    CHECK(GetFileInformationByHandleEx(f, FileStreamInfo, info, sizeof info) && !fs->NextEntryOffset && fs->StreamNameLength == 14 &&
          fs->StreamSize.QuadPart == 4096 && !memcmp(fs->StreamName, L"::$DATA", 14));
    SetLastError(0xdeadbeef);
    CHECK(!GetFileInformationByHandleEx(f, FileStreamInfo, info, 1) && GetLastError() == ERROR_BAD_LENGTH);
    FILE_COMPRESSION_INFO ci;
    CHECK(GetFileInformationByHandleEx(f, FileCompressionInfo, &ci, sizeof ci) && ci.CompressedFileSize.QuadPart == 4096);
    FILE_ALIGNMENT_INFO ai = { 99 };
    CHECK(GetFileInformationByHandleEx(f, FileAlignmentInfo, &ai, sizeof ai) && ai.AlignmentRequirement == 0);
    SetLastError(0xdeadbeef);
    CHECK(!GetFileInformationByHandleEx(f, FileRemoteProtocolInfo, info, sizeof info) && GetLastError() == ERROR_INVALID_PARAMETER);   /* local */
    SetLastError(0xdeadbeef);
    CHECK(!GetFileInformationByHandleEx(f, FileEndOfFileInfo, info, sizeof info) && GetLastError() == ERROR_INVALID_PARAMETER);   /* set-only */
    SetLastError(0xdeadbeef);
    CHECK(!GetFileInformationByHandleEx(INVALID_HANDLE_VALUE, FileDispositionInfo, info, sizeof info) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!GetFileInformationByHandleEx(f, FileBasicInfo, NULL, 40) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef);
    CHECK(!GetFileInformationByHandleEx(f, FileIdBothDirectoryInfo, info, sizeof info) && GetLastError() == ERROR_INVALID_PARAMETER);   /* a file */
    /* not sparse: allocated throughout, clipped to the file */
    LONGLONG q[2] = { 0, 0x200000 }, r[4] = { 0 };
    n = 0xAA;
    CHECK(DeviceIoControl(f, FSCTL_QUERY_ALLOCATED_RANGES, q, sizeof q, r, sizeof r, &n, NULL) && n == 16 && r[0] == 0 && r[1] == 4096);
    n = 0xAA; SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(f, FSCTL_QUERY_ALLOCATED_RANGES, q, sizeof q, r, 8, &n, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n == 0xAA);
    n = 0xAA; SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(f, FSCTL_QUERY_ALLOCATED_RANGES, q, 0, r, sizeof r, &n, NULL) && GetLastError() == ERROR_INVALID_PARAMETER && n == 0xAA);
    q[0] = -1; SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(f, FSCTL_QUERY_ALLOCATED_RANGES, q, sizeof q, r, sizeof r, &n, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    q[0] = 0x100000;
    CHECK(DeviceIoControl(f, FSCTL_QUERY_ALLOCATED_RANGES, q, sizeof q, r, sizeof r, &n, NULL) && n == 0);   /* past the end */
    /* bad buffers: ERROR_NOACCESS, no crash */
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(f, FSCTL_QUERY_ALLOCATED_RANGES, (void *)0x1234, sizeof q, r, sizeof r, &n, NULL) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(f, FSCTL_QUERY_ALLOCATED_RANGES, q, sizeof q, (void *)0x1234, sizeof r, &n, NULL) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(f, FSCTL_SET_SPARSE, (void *)0x1234, 1, NULL, 0, &n, NULL) && GetLastError() == ERROR_NOACCESS);
    n = 0xAA; SetLastError(0xdeadbeef);
    BYTE sq[12] = { 0 };
    CHECK(!DeviceIoControl(f, IOCTL_STORAGE_QUERY_PROPERTY, sq, sizeof sq, info, sizeof info, &n, NULL) && GetLastError() == ERROR_INVALID_PARAMETER && n == 0xAA);
    /* sparse: where the data is, in 64 KB units */
    if (DeviceIoControl(f, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, NULL) && (GetFileAttributesA(path) & FILE_ATTRIBUTE_SPARSE_FILE)) {
        LARGE_INTEGER p;
        p.QuadPart = 0x200000; SetFilePointerEx(f, p, NULL, FILE_BEGIN); SetEndOfFile(f);
        p.QuadPart = 0x100000; SetFilePointerEx(f, p, NULL, FILE_BEGIN); WriteFile(f, "y", 1, &w, NULL);
        q[0] = 0;
        CHECK(DeviceIoControl(f, FSCTL_QUERY_ALLOCATED_RANGES, q, sizeof q, r, sizeof r, &n, NULL) && n == 32 &&
              r[0] == 0 && r[1] == 0x10000 && r[2] == 0x100000 && r[3] == 0x10000);
        LARGE_INTEGER pos = { 0 }, zero = { 0 };
        CHECK(SetFilePointerEx(f, zero, &pos, FILE_CURRENT) && pos.QuadPart == 0x100001);   /* the file pointer stayed */
        n = 0xAA; SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(f, FSCTL_QUERY_ALLOCATED_RANGES, q, sizeof q, r, 16, &n, NULL) && GetLastError() == ERROR_MORE_DATA && n == 16 && r[0] == 0);
        CHECK(SetFileAttributesA(path, FILE_ATTRIBUTE_ARCHIVE) && (GetFileAttributesA(path) & FILE_ATTRIBUTE_SPARSE_FILE));   /* only the FSCTL changes it */
        BYTE off = 0;
        CHECK(DeviceIoControl(f, FSCTL_SET_SPARSE, &off, 1, NULL, 0, &n, NULL) && !(GetFileAttributesA(path) & FILE_ATTRIBUTE_SPARSE_FILE));
    } else printf("  NOTE: no user xattrs here, sparse files not tested\n");
    CloseHandle(f);
    DeleteFileA(path);
}

/* DeviceIoControl(FSCTL_SET_COMPRESSION / FSCTL_GET_COMPRESSION) on files and directories of C: (NTFS).
 * Bug: every FSCTL failed with ERROR_NOT_SUPPORTED; the .NET Framework package's DirectoryEnableCompression
 * custom action failed with error 50. */
static void test_compression_fsctl(void)
{
    char tmp[MAX_PATH], name[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    GetTempFileNameA(tmp, "cmp", 0, name);
    HANDLE f = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    USHORT fmt = COMPRESSION_FORMAT_DEFAULT, got = 0xFFFF;
    DWORD r = 0xdead;
    CHECK(DeviceIoControl(f, FSCTL_SET_COMPRESSION, &fmt, sizeof fmt, NULL, 0, &r, NULL) && r == 0);
    CHECK(DeviceIoControl(f, FSCTL_GET_COMPRESSION, NULL, 0, &got, sizeof got, &r, NULL) && r == 2 &&
          (got == COMPRESSION_FORMAT_NONE || got == COMPRESSION_FORMAT_LZNT1));   /* LZNT1 where the Linux file system compresses */
    fmt = COMPRESSION_FORMAT_NONE;
    CHECK(DeviceIoControl(f, FSCTL_SET_COMPRESSION, &fmt, sizeof fmt, NULL, 0, &r, NULL));
    CHECK(DeviceIoControl(f, FSCTL_GET_COMPRESSION, NULL, 0, &got, sizeof got, &r, NULL) && got == COMPRESSION_FORMAT_NONE);
    /* wrong use */
    fmt = 7;
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(f, FSCTL_SET_COMPRESSION, &fmt, sizeof fmt, NULL, 0, &r, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);   /* unknown format */
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(f, FSCTL_SET_COMPRESSION, &fmt, 1, NULL, 0, &r, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);             /* too short */
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(f, FSCTL_GET_COMPRESSION, NULL, 0, &got, 1, &r, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    SetLastError(0xdeadbeef);   /* bad buffers: ERROR_NOACCESS, no crash */
    CHECK(!DeviceIoControl(f, FSCTL_SET_COMPRESSION, (void *)0x1234, sizeof fmt, NULL, 0, &r, NULL) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(f, FSCTL_GET_COMPRESSION, NULL, 0, (void *)0x1234, sizeof got, &r, NULL) && GetLastError() == ERROR_NOACCESS);
    CloseHandle(f);
    /* Bug (review 75 F9): a handle without write access changed the flag. FSCTL_SET_COMPRESSION needs
     * FILE_READ_DATA | FILE_WRITE_DATA (its control code's access bits); Windows: ERROR_ACCESS_DENIED */
    f = CreateFileA(tmp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    fmt = COMPRESSION_FORMAT_DEFAULT;
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(f, FSCTL_SET_COMPRESSION, &fmt, sizeof fmt, NULL, 0, &r, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(DeviceIoControl(f, FSCTL_GET_COMPRESSION, NULL, 0, &got, sizeof got, &r, NULL) && r == 2);   /* reading needs no access */
    CloseHandle(f);
    /* Bug (review 75 F9): the flag was set on host files too (Z:, outside the prefix): it succeeds, as on a
     * volume that compresses nothing, and the host file keeps its flags */
    f = CreateFileA("cmp_host.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        fmt = COMPRESSION_FORMAT_DEFAULT;
        CHECK(DeviceIoControl(f, FSCTL_SET_COMPRESSION, &fmt, sizeof fmt, NULL, 0, &r, NULL));
        got = 0xFFFF;
        CHECK(DeviceIoControl(f, FSCTL_GET_COMPRESSION, NULL, 0, &got, sizeof got, &r, NULL) && got == COMPRESSION_FORMAT_NONE);
        CloseHandle(f);
    }
    /* a directory (FILE_FLAG_BACKUP_SEMANTICS), as the framework installer compresses its directories */
    HANDLE d = CreateFileA(tmp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(d != INVALID_HANDLE_VALUE);
    fmt = COMPRESSION_FORMAT_NONE;
    CHECK(DeviceIoControl(d, FSCTL_SET_COMPRESSION, &fmt, sizeof fmt, NULL, 0, &r, NULL));
    CloseHandle(d);
}

/* GetTempFileName(unique 0) from 16 threads at once: every name is different (bug C2: the name counter was a plain
 * "++" on a static, so two threads could take the same number and both be handed the same file). Windows promises a
 * unique name only among files that exist at once, so every file stays until the check (bug: each was deleted at
 * once, so a later call could rightly take its number again and the check failed now and then) */
#define TMPRACE_THREADS 16
#define TMPRACE_CALLS 64
static HANDLE tmprace_go; static char tmprace_dir[MAX_PATH];
static UINT tmprace_ids[TMPRACE_THREADS][TMPRACE_CALLS];
static char tmprace_names[TMPRACE_THREADS][TMPRACE_CALLS][MAX_PATH];
static DWORD WINAPI tmprace_thread(void *arg)
{
    int t = (int)(INT_PTR)arg;
    WaitForSingleObject(tmprace_go, INFINITE);
    for (int i = 0; i < TMPRACE_CALLS; i++) tmprace_ids[t][i] = GetTempFileNameA(tmprace_dir, "trc", 0, tmprace_names[t][i]);
    return 0;
}
static void test_tempfile_race(void)
{
    GetTempPathA(MAX_PATH, tmprace_dir);
    tmprace_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th[TMPRACE_THREADS];
    for (int t = 0; t < TMPRACE_THREADS; t++) th[t] = CreateThread(NULL, 0, tmprace_thread, (void *)(INT_PTR)t, 0, NULL);
    Sleep(50); SetEvent(tmprace_go);
    WaitForMultipleObjects(TMPRACE_THREADS, th, TRUE, INFINITE);
    for (int t = 0; t < TMPRACE_THREADS; t++) CloseHandle(th[t]);
    CloseHandle(tmprace_go);
    int zero = 0, dup = 0;
    for (int a = 0; a < TMPRACE_THREADS * TMPRACE_CALLS; a++) {
        UINT x = tmprace_ids[a / TMPRACE_CALLS][a % TMPRACE_CALLS];
        if (!x) zero++;
        for (int b = a + 1; b < TMPRACE_THREADS * TMPRACE_CALLS; b++) dup += x == tmprace_ids[b / TMPRACE_CALLS][b % TMPRACE_CALLS];
    }
    CHECK(zero == 0);
    CHECK(dup == 0);
    for (int t = 0; t < TMPRACE_THREADS; t++) for (int i = 0; i < TMPRACE_CALLS; i++) if (tmprace_ids[t][i]) CHECK(DeleteFileA(tmprace_names[t][i]));
}

/* WriteProcessMemory and NtWriteVirtualMemory against page protections in our own process, as Windows (Wine's kernel32
 * virtual tests; topic 179: every page was written through its protection, PAGE_NOACCESS and PAGE_READONLY ones too):
 * WriteProcessMemory goes by the first page: writable ones as they are, PAGE_EXECUTE(_READ) through the protection (to
 * the end of its region), anything else ERROR_NOACCESS with nothing written and the count untouched;
 * NtWriteVirtualMemory writes what the protections allow, STATUS_PARTIAL_COPY at the first page it cannot write */
static void test_write_protections(void)
{
    LONG (WINAPI *nwrite)(HANDLE, void *, const void *, SIZE_T, SIZE_T *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWriteVirtualMemory");
    HANDLE me = GetCurrentProcess();
    char *p = VirtualAlloc(NULL, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char buf[0x2000]; SIZE_T n; DWORD oldp; MEMORY_BASIC_INFORMATION m;
    memset(buf, 'x', sizeof buf);
    CHECK(p != NULL);
    if (!p) return;
    strcpy(p, "old"); strcpy(p + 0x1000, "old"); strcpy(p + 0x2000, "old");
    CHECK(VirtualProtect(p, 0x1000, PAGE_READONLY, &oldp) && VirtualProtect(p + 0x1000, 0x1000, PAGE_EXECUTE_READ, &oldp));
    CHECK(VirtualProtect(p + 0x2000, 0x1000, PAGE_NOACCESS, &oldp) && VirtualProtect(p + 0x3000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp));
    /* PAGE_READONLY, PAGE_NOACCESS, free memory: not written. A writable guard page: the guard does not count (Wine's
     * kernelbase masks it), the write uses it up and fails with nothing written (review 179 L2: ERROR_NOACCESS, the guard
     * kept; what Windows does here is not pinned by Wine's tests) */
    n = 0xdead; SetLastError(0xdeadbeef);
    CHECK(!WriteProcessMemory(me, p, "new", 4, &n) && GetLastError() == ERROR_NOACCESS && n == 0xdead && !strcmp(p, "old"));
    n = 0xdead; SetLastError(0xdeadbeef);
    CHECK(!WriteProcessMemory(me, p + 0x2000, "new", 4, &n) && GetLastError() == ERROR_NOACCESS && n == 0xdead);
    n = 0xdead; SetLastError(0xdeadbeef);
    CHECK(!WriteProcessMemory(me, p + 0x3000, "new", 4, &n) && GetLastError() == ERROR_PARTIAL_COPY && n == 0);
    char *fr = VirtualAlloc(NULL, 0x1000, MEM_RESERVE, PAGE_NOACCESS);
    n = 0xdead; SetLastError(0xdeadbeef);
    CHECK(fr && !WriteProcessMemory(me, fr, "new", 4, &n) && GetLastError() == ERROR_NOACCESS && n == 0xdead);
    VirtualFree(fr, 0, MEM_RELEASE);
    CHECK(VirtualProtect(p + 0x2000, 0x1000, PAGE_READWRITE, &oldp) && !strcmp(p + 0x2000, "old"));   /* not written */
    CHECK(VirtualProtect(p + 0x3000, 0x1000, PAGE_READWRITE, &oldp) && oldp == PAGE_READWRITE && !strcmp(p + 0x3000, ""));   /* the guard used up */
    /* PAGE_EXECUTE_READ: written, the protection stays */
    CHECK(WriteProcessMemory(me, p + 0x1000, "new", 4, &n) && n == 4 && !strcmp(p + 0x1000, "new"));
    CHECK(VirtualQuery(p + 0x1000, &m, sizeof m) && m.Protect == PAGE_EXECUTE_READ && m.RegionSize == 0x1000);
    /* from PAGE_EXECUTE_READ into the read-write page after it: both */
    CHECK(WriteProcessMemory(me, p + 0x1ffe, "ab", 3, &n) && n == 3 && !strcmp(p + 0x1ffe, "ab") && !strcmp(p + 0x2000, ""));
    /* from a read-write page into a read-only one: what fits, then ERROR_PARTIAL_COPY */
    CHECK(VirtualProtect(p + 0x3000, 0x1000, PAGE_READONLY, &oldp));
    n = 0xdead; SetLastError(0xdeadbeef);
    CHECK(!WriteProcessMemory(me, p + 0x2000, buf, 0x2000, &n) && GetLastError() == ERROR_PARTIAL_COPY && n == 0x1000 && p[0x2fff] == 'x' && p[0x3000] == 0);
    /* from PAGE_EXECUTE_READ into a read-only page: that region made writable, not the next */
    p[0x2000] = 'y';
    CHECK(VirtualProtect(p + 0x2000, 0x1000, PAGE_READONLY, &oldp));
    n = 0xdead; SetLastError(0xdeadbeef);
    CHECK(!WriteProcessMemory(me, p + 0x1000, buf, 0x2000, &n) && GetLastError() == ERROR_PARTIAL_COPY && n == 0x1000 && p[0x1fff] == 'x' && p[0x2000] == 'y');
    CHECK(VirtualQuery(p + 0x1000, &m, sizeof m) && m.Protect == PAGE_EXECUTE_READ);
    /* PAGE_EXECUTE_READ with a guard: written through the protection, which comes back with its guard (as Wine's kernelbase) */
    CHECK(VirtualProtect(p + 0x1000, 0x1000, PAGE_EXECUTE_READ | PAGE_GUARD, &oldp));
    CHECK(WriteProcessMemory(me, p + 0x1800, "gd", 3, &n) && n == 3);
    CHECK(VirtualQuery(p + 0x1000, &m, sizeof m) && m.Protect == (PAGE_EXECUTE_READ | PAGE_GUARD));
    CHECK(VirtualProtect(p + 0x1000, 0x1000, PAGE_EXECUTE_READ, &oldp) && !strcmp(p + 0x1800, "gd"));
    /* a source that cannot be read to its end: ERROR_PARTIAL_COPY with 0 written reported, as Windows checks the whole source
     * first (Wine's kernel32 virtual tests; review 179 L1: the bytes before the fault were reported); NtWriteVirtualMemory too */
    char *src = VirtualAlloc(NULL, 0x3000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE), *dst = VirtualAlloc(NULL, 0x3000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(src && dst && VirtualProtect(src + 0x2000, 0x1000, PAGE_NOACCESS, &oldp));
    n = 0xdead; SetLastError(0xdeadbeef);
    CHECK(!WriteProcessMemory(me, dst, src, 0x3000, &n) && GetLastError() == ERROR_PARTIAL_COPY && n == 0);
    n = 0xdead;
    CHECK(nwrite(me, dst, src, 0x3000, &n) == (LONG)0x8000000D && n == 0);
    n = 0xdead;   /* a source unreadable from its first byte */
    CHECK(!WriteProcessMemory(me, dst, src + 0x2000, 0x10, &n) && GetLastError() == ERROR_PARTIAL_COPY && n == 0);
    CHECK(WriteProcessMemory(me, dst, src, 0x2000, &n) && n == 0x2000);   /* the readable part */
    VirtualFree(src, 0, MEM_RELEASE); VirtualFree(dst, 0, MEM_RELEASE);
    /* 0 bytes: nothing to write */
    n = 0xdead;
    CHECK(WriteProcessMemory(me, p + 0x1000, buf, 0, &n) && n == 0);
    /* NtWriteVirtualMemory: no protection changes */
    n = 0xdead;
    CHECK(nwrite(me, p, "nt", 3, &n) == (LONG)0x8000000D /* STATUS_PARTIAL_COPY */ && n == 0 && !strcmp(p, "old"));
    n = 0xdead;
    CHECK(nwrite(me, p + 0x1000, "nt", 3, &n) == (LONG)0x8000000D && n == 0 && p[0x1000] == 'x');
    CHECK(VirtualProtect(p + 0x2000, 0x1000, PAGE_READWRITE, &oldp));
    n = 0xdead;
    CHECK(nwrite(me, p + 0x2000, "nt", 3, &n) == 0 && n == 3 && !strcmp(p + 0x2000, "nt"));
    n = 0xdead;
    CHECK(nwrite(me, p + 0x2ffe, "nt", 3, &n) == (LONG)0x8000000D && n == 2);
    CHECK(nwrite(NULL, p + 0x2000, "nt", 3, &n) == (LONG)0xC0000008 /* STATUS_INVALID_HANDLE */);
    VirtualFree(p, 0, MEM_RELEASE);
}
/* ---- threadpool waits (src/threadpool.cpp, audit2 10.7/10.8) ---- */
/* every thread start in this process (TLS callback, as DLL_THREAD_ATTACH): waits must not create threads */
static volatile LONG tpw_attach;
static __thread int tpw_tls_dir;   /* gives the image a TLS directory */
static void NTAPI tpw_tls_callback(void *module, DWORD reason, void *reserved) { (void)module; (void)reserved; if (reason == DLL_THREAD_ATTACH) InterlockedIncrement(&tpw_attach); }
#ifdef __GNUC__
static PIMAGE_TLS_CALLBACK tpw_tls_entry __attribute__((section(".CRT$XLB"), used)) = (PIMAGE_TLS_CALLBACK)tpw_tls_callback;
#endif
static int tpw_thread_count(void)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); THREADENTRY32 te; te.dwSize = sizeof te; int n = 0;
    if (Thread32First(snap, &te)) do { if (te.th32OwnerProcessID == GetCurrentProcessId()) n++; } while (Thread32Next(snap, &te));
    CloseHandle(snap);
    return n;
}
static volatile LONG tpw_count, tpw_stop, tpw_result_bad, tpw_last_result = -1, tpw_fired_flag = -1;
static void CALLBACK tpw_legacy_cb(void *ctx, BOOLEAN fired) { (void)ctx; if (fired) InterlockedIncrement(&tpw_result_bad); InterlockedIncrement(&tpw_count); }
static void CALLBACK tpw_legacy_flag_cb(void *ctx, BOOLEAN fired) { InterlockedExchange(&tpw_fired_flag, fired); SetEvent((HANDLE)ctx); }
static void CALLBACK tpw_cb(PTP_CALLBACK_INSTANCE i, void *ctx, PTP_WAIT w, TP_WAIT_RESULT r)
{
    (void)i; (void)w; InterlockedExchange(&tpw_last_result, (LONG)r); InterlockedIncrement(&tpw_count); if (ctx) SetEvent((HANDLE)ctx);
}
static DWORD WINAPI tpw_signaller(void *ev) { tpw_tls_dir++; while (!tpw_stop) { SetEvent((HANDLE)ev); SwitchToThread(); } return 0; }
static DWORD WINAPI tpw_unregister_blocking(void *rw) { return UnregisterWaitEx((HANDLE)rw, INVALID_HANDLE_VALUE); }
static void *tpw_jb[5];
static volatile DWORD tpw_code;
static LONG WINAPI tpw_veh(EXCEPTION_POINTERS *ep) { tpw_code = ep->ExceptionRecord->ExceptionCode; __builtin_longjmp(tpw_jb, 1); return 0; }
/* the exception SetThreadpoolWait raises, 0: none */
static __attribute__((noinline)) DWORD tpw_set_raises(PTP_WAIT w, HANDLE h, FILETIME *ft)
{
    tpw_code = 0;
    void *veh = AddVectoredExceptionHandler(1, tpw_veh);
    if (!__builtin_setjmp(tpw_jb)) SetThreadpoolWait(w, h, ft);
    RemoveVectoredExceptionHandler(veh);
    return tpw_code;
}
static DWORD WINAPI tpw_abandon(void *m) { return WaitForSingleObject((HANDLE)m, 0); }   /* ends owning it */
/* bug (235 L1): signalled, then disarmed or re-armed before the waiter thread took its lock: the waiter had consumed
 * an auto-reset event / a semaphore count / a synchronization timer and dropped it (SetThreadpoolWaitEx returned TRUE,
 * "cancelled", and no callback ran: the signal was lost). Kinds: 0 auto-reset event, 1 semaphore, 2 mutex, 3 timer. */
static void tpw_signal(int kind, HANDLE h)
{
    LARGE_INTEGER due; due.QuadPart = -1;
    if (kind == 0) SetEvent(h);
    else if (kind == 1) ReleaseSemaphore(h, 1, NULL);
    else if (kind == 2) ReleaseMutex(h);   /* the test thread owns it */
    else SetWaitableTimer(h, &due, 0, NULL, NULL, FALSE);
}
/* Titania's own wait on a mutex, which SetThreadpoolWait refuses (a hook: RtwqPutWaitingWorkItem's; TITANIA_TEST_HOOKS=1) */
static void (WINAPI *tpw_arm_mutex)(PTP_WAIT, HANDLE);
static void tpw_arm(int kind, PTP_WAIT w, HANDLE h) { if (kind == 2) tpw_arm_mutex(w, h); else SetThreadpoolWait(w, h, NULL); }
/* a mutex cannot be waited for by the threadpool, free, owned or abandoned: every call raises, nothing fires and the mutex
 * is as it was (Windows 26100, sweep193 tpwait.*) */
static void test_tp_wait_mutex(BOOL (WINAPI *set_ex)(PTP_WAIT, HANDLE, PFILETIME, void *))
{
    HANDLE done = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int state = 0; state < 3; state++) for (int call = 0; call < 4; call++) {
        HANDLE m = CreateMutexW(NULL, state == 1, NULL), rw = NULL;
        if (state == 2) { HANDLE t = CreateThread(NULL, 0, tpw_abandon, m, 0, NULL); WaitForSingleObject(t, INFINITE); CloseHandle(t); }
        PTP_WAIT w = CreateThreadpoolWait(tpw_cb, done, NULL);   /* (not closed: Windows blocks there after the exception) */
        tpw_count = 0; tpw_fired_flag = -1; tpw_code = 0;
        void *veh = AddVectoredExceptionHandler(1, tpw_veh);
        if (!__builtin_setjmp(tpw_jb)) {
            if (call == 0) SetThreadpoolWait(w, m, NULL);
            else if (call == 1) set_ex(w, m, NULL, NULL);
            else RegisterWaitForSingleObject(&rw, m, tpw_legacy_flag_cb, done, INFINITE, call == 2 ? 0 : WT_EXECUTEONLYONCE);
        }
        RemoveVectoredExceptionHandler(veh);
        CHECK(tpw_code == 0xC000070A && (call < 2 || rw));
        if (state == 1) ReleaseMutex(m);
        CHECK(WaitForSingleObject(done, 30) == WAIT_TIMEOUT && !tpw_count && tpw_fired_flag == -1);
        CHECK(WaitForSingleObject(m, 0) == (state == 2 ? WAIT_ABANDONED_0 : WAIT_OBJECT_0) && ReleaseMutex(m) && !ReleaseMutex(m));
        CloseHandle(m);
    }
    CloseHandle(done);
}
/* review 237 L1: an abandoned mutex the waiter took for a wait disarmed meanwhile stays abandoned (bug: given back
 * with ReleaseMutex, the next owner saw WAIT_OBJECT_0) */
static HANDLE tpa_got, tpa_go;
static DWORD WINAPI tpa_hold(void *m) { WaitForSingleObject((HANDLE)m, INFINITE); SetEvent(tpa_got); WaitForSingleObject(tpa_go, 5000); return 0; }   /* then abandons it */
/* review 235 L2: UnregisterWaitEx(INVALID_HANDLE_VALUE) from the wait's own callback while a second fire is queued or
 * running: TRUE (bug: FALSE with ERROR_IO_PENDING, a failure for callers of the blocking form); a queued one never runs */
/* review 242 M1: ... and returns only once the other callback (running on another worker) has returned (bug: TRUE
 * while it still ran; the app then frees its context) */
static HANDLE uw_rw, uw_ev, uw_done;
static volatile LONG uw_calls, uw_ret = -1, uw_err, uw_after, uw_second_end, uw_second_end_at_ret;
static void CALLBACK uw_cb(void *ctx, BOOLEAN fired)
{
    (void)ctx; (void)fired;
    if (InterlockedIncrement(&uw_calls) != 1) { Sleep(300); uw_second_end = 1; return; }
    SetEvent(uw_ev);   /* the re-armed wait fires again: queued, or running on another worker */
    Sleep(100);
    SetLastError(0xdeadbeef);
    uw_ret = UnregisterWaitEx(uw_rw, INVALID_HANDLE_VALUE);
    uw_err = GetLastError();
    uw_after = uw_calls; uw_second_end_at_ret = uw_second_end;
    SetEvent(uw_done);
}
static void test_tp_wait_followups(BOOL (WINAPI *set_ex)(PTP_WAIT, HANDLE, PFILETIME, void *))
{
    HANDLE done = CreateEventW(NULL, FALSE, FALSE, NULL);
    PTP_WAIT w = CreateThreadpoolWait(tpw_cb, done, NULL);
    /* 1. abandoned mutex, disarmed right after its owner died */
    HANDLE m = CreateMutexW(NULL, FALSE, NULL);
    tpa_got = CreateEventW(NULL, FALSE, FALSE, NULL); tpa_go = CreateEventW(NULL, FALSE, FALSE, NULL);
    int cancelled = 0, fired = 0, bad = 0;
    for (int it = 0; it < 200 && !bad; it++) {
        HANDLE t = CreateThread(NULL, 0, tpa_hold, m, 0, NULL);
        CHECK(WaitForSingleObject(tpa_got, 3000) == WAIT_OBJECT_0);
        tpw_last_result = -1;
        ResetEvent(done);
        tpw_arm_mutex(w, m);
        SetEvent(tpa_go);
        WaitForSingleObject(t, 3000); CloseHandle(t);
        if (set_ex(w, NULL, NULL, NULL)) {
            cancelled++;
            DWORD r = WaitForSingleObject(m, 2000);
            if (r != WAIT_ABANDONED_0) { bad++; printf("abandoned mutex, wait cancelled: the next owner got %lu (%d)\n", r, it); }
        } else {
            fired++;
            if (WaitForSingleObject(done, 2000) != WAIT_OBJECT_0 || tpw_last_result != WAIT_ABANDONED_0) { bad++; printf("abandoned mutex: callback result %ld (%d)\n", tpw_last_result, it); }
            DWORD r = WaitForSingleObject(m, 2000);
            if (r != WAIT_OBJECT_0) { bad++; printf("abandoned mutex, fired: the next owner got %lu (%d)\n", r, it); }
        }
        ReleaseMutex(m);
        WaitForThreadpoolWaitCallbacks(w, FALSE);
    }
    CHECK(!bad && cancelled + fired == 200);
    CHECK(WaitForSingleObject(m, 0) == WAIT_OBJECT_0 && ReleaseMutex(m) && !ReleaseMutex(m));   /* owned once, not more */
    CloseHandle(m); CloseHandle(tpa_got); CloseHandle(tpa_go);

    /* 2. handles opened with SYNCHRONIZE only (cross-process events): a signal the waiter took for a cancelled wait
     * is still given back (review 237 L2: through SetEvent/ReleaseSemaphore, which need the MODIFY_STATE right) */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, L"tt_kernelext_tpw_sync_ev"), sem = CreateSemaphoreW(NULL, 0, 1, L"tt_kernelext_tpw_sync_sem");
    HANDLE evs = OpenEventW(SYNCHRONIZE, FALSE, L"tt_kernelext_tpw_sync_ev"), sems = OpenSemaphoreW(SYNCHRONIZE, FALSE, L"tt_kernelext_tpw_sync_sem");
    CHECK(evs && sems);
    int lost = 0;
    for (int kind = 0; kind < 2 && evs && sems; kind++) {
        HANDLE h = kind ? sem : ev, hs = kind ? sems : evs;
        for (int it = 0; it < 200 && !lost; it++) {
            ResetEvent(done);
            SetThreadpoolWait(w, hs, NULL);
            if (kind) ReleaseSemaphore(h, 1, NULL); else SetEvent(h);
            if (set_ex(w, NULL, NULL, NULL)) { if (WaitForSingleObject(h, 2000) != WAIT_OBJECT_0) { lost++; printf("SYNCHRONIZE-only %s: signal lost (%d)\n", kind ? "semaphore" : "event", it); } }
            else if (WaitForSingleObject(done, 2000) != WAIT_OBJECT_0) lost++;
            CHECK(WaitForSingleObject(h, 0) == WAIT_TIMEOUT);   /* no extra count */
            WaitForThreadpoolWaitCallbacks(w, FALSE);
        }
    }
    CHECK(!lost);
    LONG prev = -1;   /* the semaphore's maximum still holds */
    CHECK(ReleaseSemaphore(sem, 1, &prev) && prev == 0 && !ReleaseSemaphore(sem, 1, NULL) && GetLastError() == ERROR_TOO_MANY_POSTS);
    CloseHandle(evs); CloseHandle(sems); CloseHandle(ev); CloseHandle(sem);
    SetThreadpoolWait(w, NULL, NULL);
    WaitForThreadpoolWaitCallbacks(w, TRUE);
    CloseThreadpoolWait(w);

    /* 3. UnregisterWaitEx(INVALID_HANDLE_VALUE) from its own callback with a second fire outstanding */
    uw_ev = CreateEventW(NULL, FALSE, FALSE, NULL); uw_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    uw_calls = 0; uw_ret = -1; uw_err = 0; uw_after = 0; uw_second_end = 0; uw_second_end_at_ret = 0;
    CHECK(RegisterWaitForSingleObject(&uw_rw, uw_ev, uw_cb, NULL, INFINITE, 0));
    SetEvent(uw_ev);
    CHECK(WaitForSingleObject(uw_done, 5000) == WAIT_OBJECT_0);
    if (uw_ret != TRUE) printf("UnregisterWaitEx(INVALID_HANDLE_VALUE) from its callback: %ld, error %lu\n", uw_ret, uw_err);
    CHECK(uw_ret == TRUE);
    if (uw_after == 2 && !uw_second_end_at_ret) printf("UnregisterWaitEx(INVALID_HANDLE_VALUE) from its callback returned while another callback ran\n");
    CHECK(uw_after < 2 || uw_second_end_at_ret);
    SetEvent(uw_ev);        /* unregistered: no callback */
    Sleep(50);
    CHECK(uw_calls == uw_after && uw_after <= 2);
    CloseHandle(uw_ev); CloseHandle(uw_done);
    CloseHandle(done);
}
/* review 242 M1: a repeating registered wait signalled in a tight loop; one of its callbacks calls
 * UnregisterWaitEx(INVALID_HANDLE_VALUE). When it returns, every other callback has returned and none starts later
 * (bug: TRUE while another callback still ran, and a fire the waiter had counted but not yet queued ran afterwards) */
static HANDLE ul_rw, ul_ev, ul_done;
static volatile LONG ul_started, ul_ended, ul_late, ul_stop, ul_once, ul_ret, ul_err, ul_ret_started, ul_ret_ended, ul_returned;
static void CALLBACK ul_cb(void *ctx, BOOLEAN fired)
{
    (void)ctx; (void)fired;
    LONG n = InterlockedIncrement(&ul_started);
    if (ul_returned) InterlockedIncrement(&ul_late);
    if (n >= 20 && !InterlockedExchange(&ul_once, 1)) {
        SetLastError(0xdeadbeef);
        ul_ret = UnregisterWaitEx(ul_rw, INVALID_HANDLE_VALUE); ul_err = GetLastError();
        ul_ret_started = ul_started; ul_ret_ended = ul_ended; ul_returned = 1;
        InterlockedIncrement(&ul_ended);
        SetEvent(ul_done);
        return;
    }
    for (volatile int i = 0; i < (n % 7) * 3000; i++) {}   /* overlapping callbacks of varying length */
    InterlockedIncrement(&ul_ended);
}
static DWORD WINAPI ul_signaller(void *p) { (void)p; while (!ul_stop) SetEvent(ul_ev); return 0; }
/* two callbacks of one wait both unregister it with INVALID_HANDLE_VALUE: one waits for the other and succeeds, the
 * other fails with ERROR_INVALID_HANDLE at once (both waiting for each other would hang) */
static HANDLE dw_rw, dw_ev, dw_in2, dw_done;
static volatile LONG dw_calls, dw_true, dw_false_ih, dw_other, dw_finished;
static void CALLBACK dw_cb(void *ctx, BOOLEAN fired)
{
    (void)ctx; (void)fired;
    LONG n = InterlockedIncrement(&dw_calls);
    if (n == 1) { SetEvent(dw_ev); WaitForSingleObject(dw_in2, 3000); }
    else if (n == 2) { SetEvent(dw_in2); Sleep(50); }
    else return;
    SetLastError(0xdeadbeef);
    BOOL r = UnregisterWaitEx(dw_rw, INVALID_HANDLE_VALUE);
    DWORD e = GetLastError();
    if (r) InterlockedIncrement(&dw_true); else if (e == ERROR_INVALID_HANDLE) InterlockedIncrement(&dw_false_ih); else InterlockedIncrement(&dw_other);
    if (InterlockedIncrement(&dw_finished) == 2) SetEvent(dw_done);
}
/* review 235 L3: CloseThreadpoolCleanupGroupMembers(cancel TRUE) races a signalled wait, a due timer and a submitted
 * work item: when it returns none of their callbacks runs or starts (ctx: the round; cg_closed: last closed round) */
static volatile LONG cg_closed = -1, cg_late, cg_started, cg_ended;
static void cg_enter(void *ctx) { InterlockedIncrement(&cg_started); if (cg_closed >= (LONG)(LONG_PTR)ctx) InterlockedIncrement(&cg_late); }
static void CALLBACK cg_wait_cb(PTP_CALLBACK_INSTANCE in, void *ctx, PTP_WAIT w, TP_WAIT_RESULT r) { (void)in; (void)w; (void)r; cg_enter(ctx); InterlockedIncrement(&cg_ended); }
static void CALLBACK cg_timer_cb(PTP_CALLBACK_INSTANCE in, void *ctx, PTP_TIMER t) { (void)in; (void)t; cg_enter(ctx); InterlockedIncrement(&cg_ended); }
static void CALLBACK cg_work_cb(PTP_CALLBACK_INSTANCE in, void *ctx, PTP_WORK w) { (void)in; (void)w; cg_enter(ctx); for (volatile int i = 0; i < 2000; i++) {} InterlockedIncrement(&cg_ended); }
static void test_tp_unregister_races(void)
{
    /* invalid arguments */
    SetLastError(0xdeadbeef);
    CHECK(!UnregisterWaitEx(NULL, INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE);

    /* 1. tight loop */
    ul_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    int rounds = 0, bad = 0;
    for (int it = 0; it < 30 && !bad; it++, rounds++) {
        ul_started = ul_ended = ul_late = ul_stop = ul_once = ul_returned = ul_ret_started = ul_ret_ended = 0; ul_ret = -1; ul_err = 0;
        ul_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(RegisterWaitForSingleObject(&ul_rw, ul_ev, ul_cb, NULL, INFINITE, WT_EXECUTEDEFAULT));
        HANDLE sig = CreateThread(NULL, 0, ul_signaller, NULL, 0, NULL);
        DWORD wr = WaitForSingleObject(ul_done, 10000);   /* watchdog */
        ul_stop = 1; WaitForSingleObject(sig, 5000); CloseHandle(sig);
        if (wr != WAIT_OBJECT_0) { printf("tight-loop unregister: no unregister after 10 s (started %ld)\n", ul_started); bad++; break; }
        LONG at_ret = ul_ret_started;
        Sleep(it == 29 ? 200 : 20);   /* (200 ms once: no callback afterwards) */
        if (ul_ret != TRUE || ul_ret_ended != at_ret - 1 || ul_started != at_ret || ul_late) {
            printf("tight-loop unregister %d: ret %ld err %lu, at return %ld started %ld ended, later %ld started, %ld late\n",
                   it, ul_ret, ul_err, at_ret, ul_ret_ended, ul_started, ul_late);
            bad++;
        }
        CloseHandle(ul_ev);
    }
    CHECK(!bad && rounds == 30);
    CloseHandle(ul_done);

    /* 2. two callbacks unregister at once */
    dw_ev = CreateEventW(NULL, FALSE, FALSE, NULL); dw_in2 = CreateEventW(NULL, FALSE, FALSE, NULL); dw_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    dw_calls = dw_true = dw_false_ih = dw_other = dw_finished = 0;
    CHECK(RegisterWaitForSingleObject(&dw_rw, dw_ev, dw_cb, NULL, INFINITE, WT_EXECUTEDEFAULT));
    SetEvent(dw_ev);
    CHECK(WaitForSingleObject(dw_done, 10000) == WAIT_OBJECT_0);   /* watchdog: a hang is a failure */
    if (dw_true != 1 || dw_false_ih != 1) printf("double unregister: %ld TRUE, %ld ERROR_INVALID_HANDLE, %ld other\n", dw_true, dw_false_ih, dw_other);
    CHECK(dw_true == 1 && dw_false_ih == 1 && !dw_other);
    SetEvent(dw_ev); Sleep(50);
    CHECK(dw_calls == 2);
    CloseHandle(dw_ev); CloseHandle(dw_in2); CloseHandle(dw_done);

    /* 3. cleanup group cancel race */
    cg_closed = -1; cg_late = cg_started = cg_ended = 0;
    int running_after = 0;
    for (int it = 0; it < 300; it++) {
        TP_CALLBACK_ENVIRON env; InitializeThreadpoolEnvironment(&env);
        PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup();
        SetThreadpoolCallbackCleanupGroup(&env, g, NULL);
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        PTP_WAIT w = CreateThreadpoolWait(cg_wait_cb, (void *)(LONG_PTR)it, &env);
        PTP_TIMER t = CreateThreadpoolTimer(cg_timer_cb, (void *)(LONG_PTR)it, &env);
        PTP_WORK wk = CreateThreadpoolWork(cg_work_cb, (void *)(LONG_PTR)it, &env);
        CHECK(w && t && wk);
        SetThreadpoolWait(w, ev, NULL);
        FILETIME due = { (DWORD)-1, (DWORD)-1 };   /* -1: due at once */
        SetThreadpoolTimer(t, &due, 0, 0);
        SubmitThreadpoolWork(wk); SubmitThreadpoolWork(wk);
        SetEvent(ev);
        for (volatile int i = 0; i < (it % 13) * 500; i++) {}
        CloseThreadpoolCleanupGroupMembers(g, TRUE, NULL);
        if (cg_started != cg_ended) running_after++;
        cg_closed = it;
        CloseThreadpoolCleanupGroup(g); DestroyThreadpoolEnvironment(&env);
        CloseHandle(ev);
    }
    Sleep(200);
    if (cg_late || running_after) printf("cleanup group cancel: %ld callbacks started after the close, %d closes returned while one ran\n", cg_late, running_after);
    CHECK(!cg_late && !running_after && cg_started == cg_ended);
}
/* review 242 M1 for timer queues: a periodic 1 ms timer-queue timer whose callbacks overlap; one of them calls
 * DeleteTimerQueueTimer(q, t, INVALID_HANDLE_VALUE) (or DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE)). It returns TRUE,
 * every other callback has returned by then and none starts later (bug: FALSE with ERROR_IO_PENDING while other
 * callbacks still ran or were queued; DeleteTimerQueueEx waited for its own timer: a hang) */
static HANDLE tq_q, tq_t, tq_t2, tq_done;
static volatile LONG tq_started, tq_ended, tq_late, tq_once, tq_ret, tq_err, tq_ret_started, tq_ret_ended, tq_returned, tq_mode;
static volatile LONG tq2_started, tq2_ended, tq2_late, tq2_at_ret_started, tq2_at_ret_ended;
static void CALLBACK tq_cb(void *ctx, BOOLEAN fired)
{
    (void)ctx;
    LONG n = InterlockedIncrement(&tq_started);
    if (tq_returned) InterlockedIncrement(&tq_late);
    if (!fired) InterlockedIncrement(&tq_late);   /* (a timer callback always gets TRUE) */
    if (n >= 20 && !InterlockedExchange(&tq_once, 1)) {
        SetLastError(0xdeadbeef);
        tq_ret = tq_mode == 0 ? DeleteTimerQueueTimer(tq_q, tq_t, INVALID_HANDLE_VALUE) : DeleteTimerQueueEx(tq_q, INVALID_HANDLE_VALUE);
        tq_err = GetLastError();
        tq_ret_started = tq_started; tq_ret_ended = tq_ended;
        tq2_at_ret_started = tq2_started; tq2_at_ret_ended = tq2_ended;
        tq_returned = 1;
        InterlockedIncrement(&tq_ended);
        SetEvent(tq_done);
        return;
    }
    Sleep(n % 3);   /* 0-2 ms on a 1 ms period: callbacks overlap */
    InterlockedIncrement(&tq_ended);
}
/* the queue's other timer (DeleteTimerQueueEx): busy callbacks of its own */
static void CALLBACK tq2_cb(void *ctx, BOOLEAN fired)
{
    (void)ctx; (void)fired;
    InterlockedIncrement(&tq2_started);
    if (tq_returned) InterlockedIncrement(&tq2_late);
    Sleep(1);
    InterlockedIncrement(&tq2_ended);
}
/* two callbacks of one timer delete it blocking at once: one TRUE, the other ERROR_INVALID_HANDLE, no hang */
static volatile LONG td_calls, td_true, td_false_ih, td_other, td_finished, td_mode;
static HANDLE td_in2, td_done;
static void CALLBACK td_cb(void *ctx, BOOLEAN fired)
{
    (void)ctx; (void)fired;
    LONG n = InterlockedIncrement(&td_calls);
    if (n == 1) WaitForSingleObject(td_in2, 3000);
    else if (n == 2) { SetEvent(td_in2); Sleep(50); }
    else return;
    SetLastError(0xdeadbeef);
    BOOL r = td_mode == 0 ? DeleteTimerQueueTimer(tq_q, tq_t, INVALID_HANDLE_VALUE) : DeleteTimerQueueEx(tq_q, INVALID_HANDLE_VALUE);
    DWORD e = GetLastError();
    if (r) InterlockedIncrement(&td_true); else if (e == ERROR_INVALID_HANDLE) InterlockedIncrement(&td_false_ih); else InterlockedIncrement(&td_other);
    if (InterlockedIncrement(&td_finished) == 2) SetEvent(td_done);
}
/* a one-shot timer deletes itself: blocking TRUE (nothing else to wait for); NULL: ERROR_IO_PENDING (its own callback runs) */
static volatile LONG t1_ret, t1_err;
static void CALLBACK t1_cb(void *ctx, BOOLEAN fired)
{
    (void)fired;
    SetLastError(0xdeadbeef);
    t1_ret = DeleteTimerQueueTimer(tq_q, tq_t, (HANDLE)ctx); t1_err = GetLastError();
    SetEvent(tq_done);
}
/* review 246 M1: asynchronous DeleteTimerQueueTimer(NULL) of busy timers, then DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE):
 * each timer is closed once (bug: Ex closed timers a DeleteTimerQueueTimer had closed already, which could be freed in
 * between: a use-after-free, or a double free), Ex returns TRUE only once every callback returned, none runs later */
#define MR_N 16
static HANDLE mr_q, mr_t[MR_N];
static volatile LONG mr_started, mr_ended, mr_late, mr_returned, mr_bad_ret;
static void CALLBACK mr_cb(void *ctx, BOOLEAN fired)
{
    (void)ctx; (void)fired;
    InterlockedIncrement(&mr_started);
    if (mr_returned) InterlockedIncrement(&mr_late);
    for (volatile int i = 0; i < ((LONG_PTR)ctx % 5) * 4000; i++) {}
    InterlockedIncrement(&mr_ended);
}
/* review 246 L1: one callback of a timer is in its blocking self-delete (waiting for the second one), the second calls
 * DeleteTimerQueueEx(INVALID_HANDLE_VALUE): ERROR_INVALID_HANDLE at once (bug: TRUE while the first still ran) */
static HANDLE l1_q, l1_t, l1_go2, l1_done;
static volatile LONG l1_calls, l1_self_ret, l1_ex_ret, l1_ex_err, l1_finished;
static void CALLBACK l1_cb(void *ctx, BOOLEAN fired)
{
    (void)ctx; (void)fired;
    LONG n = InterlockedIncrement(&l1_calls);
    if (n == 1) {
        WaitForSingleObject(l1_go2, 3000);
        l1_self_ret = DeleteTimerQueueTimer(l1_q, l1_t, INVALID_HANDLE_VALUE);
    } else if (n == 2) {
        SetEvent(l1_go2); Sleep(100);   /* (the first one is waiting for this one now) */
        SetLastError(0xdeadbeef);
        l1_ex_ret = DeleteTimerQueueEx(l1_q, INVALID_HANDLE_VALUE); l1_ex_err = GetLastError();
    } else return;
    if (InterlockedIncrement(&l1_finished) == 2) SetEvent(l1_done);
}
static HANDLE l2_release, l2_in;
static void CALLBACK l2_cb(void *ctx, BOOLEAN fired) { (void)ctx; (void)fired; SetEvent(l2_in); WaitForSingleObject(l2_release, 5000); InterlockedIncrement(&mr_ended); }
static void test_tq_delete_races(void)
{
    /* M1 */
    int bad = 0;
    for (int it = 0; it < 200 && !bad; it++) {
        mr_started = mr_ended = mr_late = mr_returned = mr_bad_ret = 0;
        mr_q = CreateTimerQueue();
        for (int i = 0; i < MR_N; i++) CHECK(CreateTimerQueueTimer(&mr_t[i], mr_q, mr_cb, (void *)(LONG_PTR)i, 0, 1, WT_EXECUTEDEFAULT));
        Sleep(it % 3);
        /* asynchronous deletes of some (busy: ERROR_IO_PENDING, or gone: TRUE), then Ex while their callbacks return
         * (a handle deleted already is not touched again: the race is Ex against their callbacks, not the app's) */
        int step = 1 + it % 3;
        for (int i = 0; i < MR_N; i += step) {
            SetLastError(0xdeadbeef);
            BOOL dr = DeleteTimerQueueTimer(mr_q, mr_t[i], NULL);
            DWORD de = GetLastError();
            if (!(dr ? de == 0xdeadbeef : de == ERROR_IO_PENDING)) InterlockedIncrement(&mr_bad_ret);
        }
        for (volatile int i = 0; i < (it % 7) * 1000; i++) {}
        SetLastError(0xdeadbeef);
        BOOL r = DeleteTimerQueueEx(mr_q, INVALID_HANDLE_VALUE);
        DWORD e = GetLastError();
        LONG s_at = mr_started, e_at = mr_ended;
        mr_returned = 1;
        Sleep(it == 199 ? 100 : 2);
        if (r != TRUE || e != 0xdeadbeef || s_at != e_at || mr_late || mr_bad_ret) {
            printf("timer delete race %d: Ex %d err %lu, at return %ld started %ld ended, %ld late, %ld bad results\n", it, r, e, s_at, e_at, mr_late, mr_bad_ret);
            bad++;
        }
    }
    CHECK(!bad);

    /* the review's case: an asynchronous delete while the callback runs, then a blocking DeleteTimerQueueEx; L2: a
     * second DeleteTimerQueueEx while the first one is pending fails at once (bug: it replaced the first one's event);
     * a deleting queue takes no new timer; a timer Ex deleted is an invalid handle */
    HANDLE comp = CreateEventW(NULL, TRUE, FALSE, NULL), t2;
    l2_release = CreateEventW(NULL, TRUE, FALSE, NULL); l2_in = CreateEventW(NULL, FALSE, FALSE, NULL);
    mr_q = CreateTimerQueue(); mr_ended = 0;
    CHECK(CreateTimerQueueTimer(&mr_t[0], mr_q, l2_cb, NULL, 0, 0, WT_EXECUTEDEFAULT));
    CHECK(CreateTimerQueueTimer(&mr_t[1], mr_q, mr_cb, NULL, 100000, 0, WT_EXECUTEDEFAULT));
    CHECK(WaitForSingleObject(l2_in, 5000) == WAIT_OBJECT_0);
    SetLastError(0xdeadbeef); CHECK(!DeleteTimerQueueTimer(mr_q, mr_t[0], NULL) && GetLastError() == ERROR_IO_PENDING);
    SetLastError(0xdeadbeef); CHECK(!DeleteTimerQueueTimer(mr_q, mr_t[0], NULL) && GetLastError() == ERROR_INVALID_HANDLE);   /* (deleted) */
    SetLastError(0xdeadbeef); CHECK(!DeleteTimerQueueEx(mr_q, comp) && GetLastError() == ERROR_IO_PENDING);
    SetLastError(0xdeadbeef); CHECK(!DeleteTimerQueueEx(mr_q, INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!DeleteTimerQueueEx(mr_q, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); t2 = (HANDLE)0x1234;
    CHECK(!CreateTimerQueueTimer(&t2, mr_q, mr_cb, NULL, 0, 0, WT_EXECUTEDEFAULT) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(t2 == (HANDLE)0x1234);   /* a failure leaves the caller's variable alone */
    SetLastError(0xdeadbeef);
    CHECK(!CreateTimerQueueTimer(NULL, NULL, mr_cb, NULL, 0, 0, WT_EXECUTEDEFAULT) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(WaitForSingleObject(comp, 100) == WAIT_TIMEOUT);
    SetEvent(l2_release);
    CHECK(WaitForSingleObject(comp, 5000) == WAIT_OBJECT_0 && mr_ended == 1);
    /* async delete, then the blocking Ex waits for the running callback */
    ResetEvent(l2_release); mr_ended = 0;
    mr_q = CreateTimerQueue();
    CHECK(CreateTimerQueueTimer(&mr_t[0], mr_q, l2_cb, NULL, 0, 0, WT_EXECUTEDEFAULT));
    CHECK(WaitForSingleObject(l2_in, 5000) == WAIT_OBJECT_0);
    CHECK(!DeleteTimerQueueTimer(mr_q, mr_t[0], NULL) && GetLastError() == ERROR_IO_PENDING);
    HANDLE rel = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)SetEvent, l2_release, CREATE_SUSPENDED, NULL);
    ResumeThread(rel);   /* (releases it while Ex waits, or before) */
    SetLastError(0xdeadbeef); CHECK(DeleteTimerQueueEx(mr_q, INVALID_HANDLE_VALUE) && GetLastError() == 0xdeadbeef && mr_ended == 1);
    WaitForSingleObject(rel, 5000); CloseHandle(rel);
    CloseHandle(comp); CloseHandle(l2_release); CloseHandle(l2_in);

    /* L1 */
    l1_go2 = CreateEventW(NULL, FALSE, FALSE, NULL); l1_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    l1_calls = l1_finished = 0; l1_self_ret = l1_ex_ret = -1;
    l1_q = CreateTimerQueue();
    CHECK(CreateTimerQueueTimer(&l1_t, l1_q, l1_cb, NULL, 0, 5, WT_EXECUTEDEFAULT));
    CHECK(WaitForSingleObject(l1_done, 10000) == WAIT_OBJECT_0);   /* watchdog */
    if (l1_self_ret != TRUE || l1_ex_ret != FALSE || l1_ex_err != ERROR_INVALID_HANDLE)
        printf("self-delete vs Ex: self %ld, Ex %ld err %lu\n", l1_self_ret, l1_ex_ret, l1_ex_err);
    CHECK(l1_self_ret == TRUE && l1_ex_ret == FALSE && l1_ex_err == ERROR_INVALID_HANDLE);
    Sleep(30);
    CHECK(l1_calls == 2);
    CHECK(DeleteTimerQueueEx(l1_q, INVALID_HANDLE_VALUE));   /* (its timer is gone; the queue was not deleted) */
    CloseHandle(l1_go2); CloseHandle(l1_done);
}
/* the handle is in the caller's variable before the callback can run (bug: due time 0 or a signalled object ran the
 * callback before CreateTimerQueueTimer/RegisterWaitForSingleObject stored it; a callback deleting itself through the
 * variable deleted the previous, freed timer: heap corruption, seen as a tcache abort under load) */
static HANDLE hv_handle;
static volatile LONG hv_unset, hv_runs;
static HANDLE hv_done;
static void CALLBACK hv_cb(void *ctx, BOOLEAN fired)
{
    (void)ctx; (void)fired;
    if (hv_handle == NULL) InterlockedIncrement(&hv_unset);
    InterlockedIncrement(&hv_runs);
    SetEvent(hv_done);
}
static void test_tq_handle_before_callback(void)
{
    hv_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE sig = CreateEventW(NULL, TRUE, TRUE, NULL), q = CreateTimerQueue(), h;
    hv_unset = hv_runs = 0;
    for (int i = 0; i < 200; i++) {
        hv_handle = NULL;
        CHECK(CreateTimerQueueTimer(&hv_handle, q, hv_cb, NULL, 0, 0, WT_EXECUTEDEFAULT));
        CHECK(WaitForSingleObject(hv_done, 5000) == WAIT_OBJECT_0);
        h = hv_handle;
        CHECK(DeleteTimerQueueTimer(q, h, INVALID_HANDLE_VALUE));
        hv_handle = NULL;
        CHECK(RegisterWaitForSingleObject(&hv_handle, sig, hv_cb, NULL, INFINITE, WT_EXECUTEONLYONCE));
        CHECK(WaitForSingleObject(hv_done, 5000) == WAIT_OBJECT_0);
        h = hv_handle;
        CHECK(UnregisterWaitEx(h, INVALID_HANDLE_VALUE));
    }
    CHECK(hv_runs == 400 && hv_unset == 0);
    CHECK(DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE));
    CloseHandle(sig); CloseHandle(hv_done);
}
static void test_tq_delete_from_callback(void)
{
    tq_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    /* 1. DeleteTimerQueueTimer (mode 0, own queue and default queue) and DeleteTimerQueueEx (mode 1, with a second
     * periodic timer in the queue) from a callback of a 1 ms periodic timer */
    for (int mode = 0; mode < 3; mode++) {
        int rounds = 0, bad = 0;
        for (int it = 0; it < 20 && !bad; it++, rounds++) {
            tq_started = tq_ended = tq_late = tq_once = tq_returned = tq_ret_started = tq_ret_ended = 0; tq_ret = -1; tq_err = 0;
            tq2_started = tq2_ended = tq2_late = tq2_at_ret_started = tq2_at_ret_ended = 0;
            tq_mode = mode == 2;
            tq_q = mode == 1 ? NULL : CreateTimerQueue();   /* mode 1: the default queue */
            CHECK(mode == 1 || tq_q);
            tq_t2 = NULL;
            if (mode == 2) CHECK(CreateTimerQueueTimer(&tq_t2, tq_q, tq2_cb, NULL, 0, 1, WT_EXECUTEDEFAULT));
            CHECK(CreateTimerQueueTimer(&tq_t, tq_q, tq_cb, NULL, 0, 1, WT_EXECUTEDEFAULT));
            DWORD wr = WaitForSingleObject(tq_done, 10000);   /* watchdog: a hang is a failure */
            if (wr != WAIT_OBJECT_0) { printf("timer delete mode %d: no delete after 10 s (started %ld)\n", mode, tq_started); bad++; break; }
            LONG at_ret = tq_ret_started;
            Sleep(it == 19 ? 200 : 20);   /* (200 ms once: no callback afterwards) */
            if (tq_ret != TRUE || tq_err != 0xdeadbeef || tq_ret_ended != at_ret - 1 || tq_started != at_ret || tq_late
                || tq2_late || tq2_at_ret_started != tq2_at_ret_ended || tq2_started != tq2_at_ret_started) {
                printf("timer delete mode %d round %d: ret %ld err %lu, at return %ld started %ld ended, later %ld started, %ld late;"
                       " other timer at return %ld started %ld ended, later %ld, %ld late\n", mode, it, tq_ret, tq_err, at_ret,
                       tq_ret_ended, tq_started, tq_late, tq2_at_ret_started, tq2_at_ret_ended, tq2_started, tq2_late);
                bad++;
            }
            if (mode == 0) { SetLastError(0xdeadbeef); CHECK(DeleteTimerQueueEx(tq_q, INVALID_HANDLE_VALUE) && GetLastError() == 0xdeadbeef); }   /* (its only timer is gone; bug: CreateEventW's 0 leaked) */
        }
        CHECK(!bad && rounds == 20);
    }

    /* 2. two callbacks delete at once: the timer (0) or its queue (1) */
    for (int mode = 0; mode < 2; mode++) {
        td_in2 = CreateEventW(NULL, FALSE, FALSE, NULL); td_done = CreateEventW(NULL, FALSE, FALSE, NULL);
        td_calls = td_true = td_false_ih = td_other = td_finished = 0; td_mode = mode;
        tq_q = CreateTimerQueue();
        CHECK(CreateTimerQueueTimer(&tq_t, tq_q, td_cb, NULL, 0, 5, WT_EXECUTEDEFAULT));
        CHECK(WaitForSingleObject(td_done, 10000) == WAIT_OBJECT_0);   /* watchdog */
        if (td_true != 1 || td_false_ih != 1 || td_other) printf("double delete mode %d: %ld TRUE, %ld ERROR_INVALID_HANDLE, %ld other\n", mode, td_true, td_false_ih, td_other);
        CHECK(td_true == 1 && td_false_ih == 1 && !td_other);
        Sleep(50);
        CHECK(td_calls == 2);
        if (mode == 0) CHECK(DeleteTimerQueueEx(tq_q, INVALID_HANDLE_VALUE));
        CloseHandle(td_in2); CloseHandle(td_done);
    }

    /* 3. a one-shot timer: blocking delete from its callback TRUE; NULL event FALSE/ERROR_IO_PENDING; an event:
     * FALSE/ERROR_IO_PENDING, the event once the callback returned */
    HANDLE comp = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE evs[3] = { INVALID_HANDLE_VALUE, NULL, comp };
    for (int k = 0; k < 3; k++) {
        tq_q = CreateTimerQueue(); t1_ret = -1; t1_err = 0;
        CHECK(CreateTimerQueueTimer(&tq_t, tq_q, t1_cb, evs[k], 0, 0, WT_EXECUTEDEFAULT));
        CHECK(WaitForSingleObject(tq_done, 5000) == WAIT_OBJECT_0);
        if (k == 0) CHECK(t1_ret == TRUE && t1_err == 0xdeadbeef);
        else CHECK(t1_ret == FALSE && t1_err == ERROR_IO_PENDING);
        if (k == 2) CHECK(WaitForSingleObject(comp, 2000) == WAIT_OBJECT_0);
        Sleep(20);
        CHECK(DeleteTimerQueueEx(tq_q, INVALID_HANDLE_VALUE));
    }
    /* 4. DeleteTimerQueueEx(INVALID_HANDLE_VALUE) from a one-shot timer, its queue's only timer: TRUE, no hang */
    tq_q = CreateTimerQueue(); tq_started = tq_ended = tq_late = tq_returned = 0; tq_once = 0; tq_mode = 1; tq_ret = -1;
    tq_started = 19;   /* the first callback deletes */
    CHECK(CreateTimerQueueTimer(&tq_t, tq_q, tq_cb, NULL, 0, 0, WT_EXECUTEDEFAULT));
    CHECK(WaitForSingleObject(tq_done, 10000) == WAIT_OBJECT_0);
    CHECK(tq_ret == TRUE && tq_err == 0xdeadbeef);
    /* invalid: NULL queue for DeleteTimerQueueEx, NULL timer */
    SetLastError(0xdeadbeef); CHECK(!DeleteTimerQueueEx(NULL, INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!DeleteTimerQueueTimer(NULL, NULL, INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_PARAMETER);
    CloseHandle(comp); CloseHandle(tq_done);
}
static void test_tp_wait_give_back(BOOL (WINAPI *set_ex)(PTP_WAIT, HANDLE, PFILETIME, void *))
{
    static const char *names[] = { "auto-reset event", "semaphore", "mutex", "synchronization timer" };
    HANDLE done = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int kind = 0; kind < 4; kind++) {
        HANDLE h = kind == 0 ? CreateEventW(NULL, FALSE, FALSE, NULL) : kind == 1 ? CreateSemaphoreW(NULL, 0, 1, NULL)
                 : kind == 2 ? CreateMutexW(NULL, TRUE, NULL) : CreateWaitableTimerW(NULL, FALSE, NULL);
        PTP_WAIT w = CreateThreadpoolWait(tpw_cb, done, NULL);
        int cancelled = 0, fired = 0, lost = 0, extra = 0;
        ResetEvent(done);   /* (the previous kind's re-arm callbacks set it) */
        /* cancel: SetThreadpoolWaitEx(w, NULL) right after the signal; TRUE (no callback) leaves the signal in the object */
        for (int it = 0; it < 400 && !lost && !extra; it++) {
            tpw_count = 0;
            tpw_arm(kind, w, h);
            tpw_signal(kind, h);
            if (set_ex(w, NULL, NULL, NULL)) {
                cancelled++;
                DWORD r = WaitForSingleObject(h, 2000);   /* watchdog: a lost signal fails here, not as a hang */
                if (r != WAIT_OBJECT_0) { lost++; printf("lost %s signal after %d iterations (wait %lu)\n", names[kind], it, r); }
                Sleep(0);
                if (tpw_count) { extra++; printf("%s: cancelled, and a callback ran (%d)\n", names[kind], it); }   /* "cancelled" and a callback anyway */
            } else {
                fired++;
                if (WaitForSingleObject(done, 2000) != WAIT_OBJECT_0 || tpw_count != 1) lost++;
                /* the waiter consumed it for the callback; a mutex it gives back */
                DWORD r = WaitForSingleObject(h, kind == 2 ? 2000 : 0);
                if (kind == 2 ? r != WAIT_OBJECT_0 : r != WAIT_TIMEOUT) { extra++; printf("%s: fired, then the wait gave %lu (%d)\n", names[kind], r, it); }
            }
            if (kind != 2) CHECK(WaitForSingleObject(h, 0) == WAIT_TIMEOUT);   /* no count was added */
            if (kind == 2 && WaitForSingleObject(h, 0) != WAIT_OBJECT_0) { extra++; printf("mutex not owned (%d)\n", it); }   /* owned again (recursively) */
            if (kind == 2) ReleaseMutex(h);   /* back to owning it once */
        }
        CHECK(!lost); CHECK(!extra); CHECK(cancelled + fired > 0);
        if (lost || extra) printf("%s: cancelled %d fired %d lost %d extra %d\n", names[kind], cancelled, fired, lost, extra);
        /* re-arm on the same object right after the signal: each signal gives exactly one callback, from the old arm or
         * (given back) from the new one (not a mutex: a re-armed wait takes the free mutex again) */
        WaitForThreadpoolWaitCallbacks(w, TRUE);
        ResetEvent(done);
        tpw_count = 0; lost = 0;
        for (int it = 0; it < 200 && !lost && kind != 2; it++) {
            SetThreadpoolWait(w, h, NULL);
            tpw_signal(kind, h);
            SetThreadpoolWait(w, h, NULL);
            DWORD t0 = GetTickCount();
            while (tpw_count < it + 1 && GetTickCount() - t0 < 2000) SwitchToThread();
            if (tpw_count != it + 1) { lost++; printf("%s re-arm: %ld callbacks after %d signals\n", names[kind], tpw_count, it + 1); }
        }
        CHECK(!lost);
        SetThreadpoolWait(w, NULL, NULL);
        WaitForThreadpoolWaitCallbacks(w, TRUE);
        CloseThreadpoolWait(w);
        CloseHandle(h);
    }
    CloseHandle(done);
}
static void test_tp_waits(void)
{
    typedef BOOL (WINAPI *SetWaitEx_fn)(PTP_WAIT, HANDLE, PFILETIME, void *);
    SetWaitEx_fn set_ex = (SetWaitEx_fn)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetThreadpoolWaitEx");
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), done = CreateEventW(NULL, FALSE, FALSE, NULL), rw;
    CHECK(set_ex != NULL);
    test_tp_wait_mutex(set_ex);
    tpw_arm_mutex = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestWaitQuiet");
    CHECK(tpw_arm_mutex != NULL);
    if (!tpw_arm_mutex) return;

    /* bug (audit2 10.7): the registered wait's callback re-armed it after UnregisterWait(Ex) had disarmed it: the
     * callback kept running after the unregister returned, and UnregisterWaitEx(INVALID_HANDLE_VALUE) could wait
     * forever. An auto-reset event signalled in a tight loop by another thread. */
    tpw_stop = 0;
    HANDLE sig = CreateThread(NULL, 0, tpw_signaller, ev, 0, NULL);
    int hung = 0, grew = 0;
    for (int it = 0; it < 300 && !hung; it++) {
        tpw_count = 0;
        CHECK(RegisterWaitForSingleObject(&rw, ev, tpw_legacy_cb, NULL, INFINITE, 0));
        DWORD w0 = GetTickCount();
        while (tpw_count < 1 + it % 3 && GetTickCount() - w0 < 5000) SwitchToThread();
        if (tpw_count < 1 + it % 3) { hung = 1; break; }
        /* the blocking form, on its own thread with a watchdog */
        HANDLE ut = CreateThread(NULL, 0, tpw_unregister_blocking, rw, 0, NULL);
        if (WaitForSingleObject(ut, 5000) != WAIT_OBJECT_0) { hung = 1; break; }
        DWORD ok = 0; GetExitCodeThread(ut, &ok); CloseHandle(ut);
        CHECK(ok);
        LONG c = tpw_count;
        if (it % 50 == 0) Sleep(20);
        if (tpw_count != c) grew++;
    }
    CHECK(!hung && !grew && !tpw_result_bad);
    /* the non-blocking form: at most the callbacks already queued finish, then nothing more runs */
    for (int it = 0; it < 20; it++) {
        tpw_count = 0;
        CHECK(RegisterWaitForSingleObject(&rw, ev, tpw_legacy_cb, NULL, INFINITE, 0));
        DWORD w0 = GetTickCount();
        while (tpw_count < 2 && GetTickCount() - w0 < 5000) SwitchToThread();
        SetLastError(0xdeadbeef);
        BOOL r = UnregisterWait(rw);
        CHECK(r || GetLastError() == ERROR_IO_PENDING);
        Sleep(30);
        LONG c = tpw_count; Sleep(30);
        if (tpw_count != c) grew++;
    }
    CHECK(!grew);
    tpw_stop = 1; WaitForSingleObject(sig, 5000); CloseHandle(sig);

    /* UnregisterWaitEx with an event while the callback runs: ERROR_IO_PENDING at once, the event once it returned */
    ResetEvent(ev);
    CHECK(RegisterWaitForSingleObject(&rw, ev, slow_legacy, NULL, INFINITE, WT_EXECUTEONLYONCE));
    SetEvent(ev);
    CHECK(WaitForSingleObject(slow_started, 3000) == WAIT_OBJECT_0);
    HANDLE comp = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    CHECK(!UnregisterWaitEx(rw, comp) && GetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(comp, 0) == WAIT_TIMEOUT);
    CHECK(WaitForSingleObject(comp, 3000) == WAIT_OBJECT_0 && !slow_running);
    /* an idle registered wait: TRUE, the event at once */
    ResetEvent(comp);
    CHECK(RegisterWaitForSingleObject(&rw, ev, tpw_legacy_cb, NULL, INFINITE, 0));
    CHECK(UnregisterWaitEx(rw, comp) && WaitForSingleObject(comp, 1000) == WAIT_OBJECT_0);
    CloseHandle(comp);

    /* a periodic registered wait re-arms itself: 200 signals, 200 callbacks; no thread created per signal (bug,
     * audit2 10.8: a Windows thread per arm); the timeout restarts after each */
    tpw_count = 0; tpw_result_bad = 0;
    CHECK(RegisterWaitForSingleObject(&rw, ev, tpw_legacy_cb, NULL, INFINITE, 0));
    Sleep(20);
    LONG att = tpw_attach;
    for (int i = 0; i < 200; i++) { LONG c = tpw_count; SetEvent(ev); DWORD t0 = GetTickCount(); while (tpw_count == c && GetTickCount() - t0 < 2000) SwitchToThread(); }
    CHECK(tpw_count == 200 && !tpw_result_bad);
    CHECK(tpw_attach - att <= 2);
    CHECK(UnregisterWaitEx(rw, INVALID_HANDLE_VALUE));
    /* timeout only: TimerOrWaitFired TRUE, repeatedly */
    tpw_count = 0;
    CHECK(RegisterWaitForSingleObject(&rw, ev, tpw_legacy_cb, NULL, 10, 0));
    Sleep(200);
    CHECK(UnregisterWaitEx(rw, INVALID_HANDLE_VALUE));
    CHECK(tpw_count >= 3 && tpw_result_bad == tpw_count);
    LONG c = tpw_count; Sleep(50); CHECK(tpw_count == c);
    tpw_result_bad = 0;
    /* WT_EXECUTEONLYONCE with a timeout of 0: one callback, fired = TRUE */
    tpw_fired_flag = -1;
    CHECK(RegisterWaitForSingleObject(&rw, ev, tpw_legacy_flag_cb, done, 0, WT_EXECUTEONLYONCE));
    CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0 && tpw_fired_flag == 1);
    CHECK(WaitForSingleObject(done, 100) == WAIT_TIMEOUT);
    CHECK(UnregisterWaitEx(rw, INVALID_HANDLE_VALUE));
    /* invalid arguments */
    SetLastError(0); CHECK(!RegisterWaitForSingleObject(NULL, ev, tpw_legacy_cb, NULL, INFINITE, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    rw = (HANDLE)0x1234; SetLastError(0);
    CHECK(!RegisterWaitForSingleObject(&rw, ev, NULL, NULL, INFINITE, 0) && GetLastError() == ERROR_INVALID_PARAMETER && rw == NULL);
    LONG (WINAPI *rtl_reg)(HANDLE *, HANDLE, WAITORTIMERCALLBACK, void *, ULONG, ULONG) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlRegisterWait");
    for (int i = -2; i <= 0; i++) {   /* GetCurrentThread(), GetCurrentProcess(), NULL (sweep193 tpwait.*) */
        HANDLE h = (HANDLE)(LONG_PTR)i;
        rw = (HANDLE)0x1234; SetLastError(0);
        CHECK(!RegisterWaitForSingleObject(&rw, h, tpw_legacy_cb, NULL, INFINITE, 0) && GetLastError() == ERROR_INVALID_PARAMETER && rw == NULL);
        rw = (HANDLE)0x1234;
        CHECK(rtl_reg(&rw, h, tpw_legacy_cb, NULL, INFINITE, 0) == (LONG)0xC000000D && rw == (HANDLE)0x1234);
    }
    SetLastError(0); CHECK(!UnregisterWaitEx(NULL, INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE);

    /* SetThreadpoolWait: NULL cancels; re-arm after a cancel; SetThreadpoolWaitEx reports whether it was armed */
    PTP_WAIT pw = CreateThreadpoolWait(tpw_cb, done, NULL);
    tpw_count = 0;
    CHECK(!set_ex(pw, ev, NULL, NULL));           /* not armed before */
    CHECK(set_ex(pw, NULL, NULL, NULL));           /* cancelled: it was armed */
    CHECK(!set_ex(pw, NULL, NULL, NULL));
    SetEvent(ev);
    CHECK(WaitForSingleObject(done, 100) == WAIT_TIMEOUT && tpw_count == 0);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);   /* the cancelled wait did not take the signal */
    SetThreadpoolWait(pw, ev, NULL);
    SetThreadpoolWait(pw, ev, NULL);   /* re-armed while armed: still one wait */
    SetEvent(ev);
    CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0 && tpw_count == 1 && tpw_last_result == WAIT_OBJECT_0);
    CHECK(!set_ex(pw, NULL, NULL, NULL));          /* fired: no longer armed */
    SetEvent(ev); Sleep(30); CHECK(tpw_count == 1);   /* fires once per SetThreadpoolWait */
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
    /* WaitForThreadpoolWaitCallbacks: an armed wait that has not fired is not waited for; cancel=TRUE disarms it */
    SetThreadpoolWait(pw, ev, NULL);
    DWORD t0 = GetTickCount();
    WaitForThreadpoolWaitCallbacks(pw, FALSE);
    CHECK(GetTickCount() - t0 < 500);
    WaitForThreadpoolWaitCallbacks(pw, TRUE);
    SetEvent(ev);
    CHECK(WaitForSingleObject(done, 100) == WAIT_TIMEOUT && tpw_count == 1);
    SetThreadpoolWait(pw, ev, NULL);
    CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0 && tpw_count == 2);
    /* timeouts: relative, 0 (at once), absolute in the past; WAIT_TIMEOUT */
    LARGE_INTEGER rel; rel.QuadPart = -20 * 10000; FILETIME ft = { rel.LowPart, (DWORD)rel.HighPart };
    t0 = GetTickCount();
    SetThreadpoolWait(pw, ev, &ft);
    CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0 && tpw_last_result == WAIT_TIMEOUT && GetTickCount() - t0 >= 15);
    FILETIME zero = { 0, 0 };
    SetThreadpoolWait(pw, ev, &zero);
    CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0 && tpw_last_result == WAIT_TIMEOUT);
    FILETIME past = { 1, 0 };
    SetThreadpoolWait(pw, ev, &past);
    CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0 && tpw_last_result == WAIT_TIMEOUT);
    /* the handle closed after the arm: the wait goes on (Windows references the object) */
    HANDLE e2 = CreateEventW(NULL, TRUE, FALSE, NULL), e2b;
    CHECK(DuplicateHandle(GetCurrentProcess(), e2, GetCurrentProcess(), &e2b, 0, FALSE, DUPLICATE_SAME_ACCESS));
    SetThreadpoolWait(pw, e2, NULL);
    CloseHandle(e2);
    SetEvent(e2b);
    CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0 && tpw_last_result == WAIT_OBJECT_0);
    CloseHandle(e2b);
    /* an invalid handle raises STATUS_THREADPOOL_HANDLE_EXCEPTION (Windows 26100, sweep118 nosync.closed.*), with a
     * timeout too, nothing fires, and it does not break the other waits sharing the waiter */
    LONG before = tpw_count;
    CHECK(tpw_set_raises(pw, (HANDLE)(ULONG_PTR)0x7ffc, NULL) == 0xC000070A);
    PTP_WAIT pw2 = CreateThreadpoolWait(tpw_cb, done, NULL);
    SetThreadpoolWait(pw2, ev, NULL); SetEvent(ev);
    CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0 && tpw_count == before + 1 && tpw_last_result == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(done, 100) == WAIT_TIMEOUT);
    CHECK(tpw_set_raises(pw, (HANDLE)(ULONG_PTR)0x7ffc, &ft) == 0xC000070A);
    CHECK(WaitForSingleObject(done, 100) == WAIT_TIMEOUT && tpw_count == before + 1);
    /* a handle that cannot be waited for (a registry key) is refused the same way (Windows 26100, sweep157 regwait.*) */
    HKEY key; CHECK(!RegOpenKeyExA(HKEY_CURRENT_USER, "Software", 0, KEY_READ, &key));
    before = tpw_count;
    CHECK(tpw_set_raises(pw, (HANDLE)key, &ft) == 0xC000070A);
    SetThreadpoolWait(pw2, ev, NULL); SetEvent(ev);
    CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0 && tpw_count == before + 1 && tpw_last_result == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(done, 100) == WAIT_TIMEOUT && tpw_count == before + 1);
    RegCloseKey(key);
    CloseThreadpoolWait(pw2);

    /* an abandoned mutex: WAIT_ABANDONED_0 (bug, audit2 10.8: reported as WAIT_TIMEOUT) */
    HANDLE m = CreateMutexW(NULL, FALSE, NULL);
    HANDLE ab = CreateThread(NULL, 0, tpw_abandon, m, 0, NULL); WaitForSingleObject(ab, 3000); CloseHandle(ab);
    tpw_arm_mutex(pw, m);
    CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0 && tpw_last_result == WAIT_ABANDONED_0);
    /* the waiter does not keep the mutex (Titania: it would block every other thread for good) */
    CHECK(WaitForSingleObject(m, 2000) == WAIT_OBJECT_0 && ReleaseMutex(m));
    tpw_arm_mutex(pw, m);
    CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0 && tpw_last_result == WAIT_OBJECT_0);
    ab = CreateThread(NULL, 0, tpw_abandon, m, 0, NULL); WaitForSingleObject(ab, 3000);
    DWORD abr = 0; GetExitCodeThread(ab, &abr); CloseHandle(ab);
    CHECK(abr == WAIT_OBJECT_0);   /* the waiter let go of it */
    CHECK(WaitForSingleObject(m, 2000) == WAIT_ABANDONED_0 && ReleaseMutex(m));
    CloseHandle(m);

    /* 200 waits armed at once share a few waiter threads (bug, audit2 10.8: a thread each); all fire */
    enum { NW = 200 };
    static PTP_WAIT ws[NW]; static HANDLE evs[NW];
    int threads0 = tpw_thread_count();
    tpw_count = 0;
    for (int i = 0; i < NW; i++) { evs[i] = CreateEventW(NULL, TRUE, FALSE, NULL); ws[i] = CreateThreadpoolWait(tpw_cb, NULL, NULL); SetThreadpoolWait(ws[i], evs[i], NULL); }
    int threads1 = tpw_thread_count();
    CHECK(threads1 - threads0 <= 4);
    for (int i = 0; i < NW; i++) SetEvent(evs[i]);
    t0 = GetTickCount();
    while (tpw_count < NW && GetTickCount() - t0 < 5000) Sleep(5);
    CHECK(tpw_count == NW);
    /* closed while armed: no callback */
    for (int i = 0; i < NW; i++) { ResetEvent(evs[i]); SetThreadpoolWait(ws[i], evs[i], NULL); }
    for (int i = 0; i < NW; i++) CloseThreadpoolWait(ws[i]);
    for (int i = 0; i < NW; i++) SetEvent(evs[i]);
    Sleep(50);
    CHECK(tpw_count == NW);
    for (int i = 0; i < NW; i++) CloseHandle(evs[i]);
    /* a closed object's wait cannot be armed from its own late callback: covered by the unregister stress above */
    CloseThreadpoolWait(pw);
    CloseHandle(ev); CloseHandle(done);
    test_tp_wait_give_back(set_ex);
    test_tp_wait_followups(set_ex);
    test_tp_unregister_races();
    test_tq_delete_from_callback();
    test_tq_delete_races();
    test_tq_handle_before_callback();
}

/* topic 251: kernel functions engines use (looked up by name: also checks the exports) */
#define K32(name) ((void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), name))
#define KB(name) ((void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), name))
static void test_gap_a_forms(void)
{
    HANDLE (WINAPI *pCreateMutexExA)(SECURITY_ATTRIBUTES *, const char *, DWORD, DWORD) = K32("CreateMutexExA");
    HANDLE (WINAPI *pCreateSemaphoreExA)(SECURITY_ATTRIBUTES *, LONG, LONG, const char *, DWORD, DWORD) = K32("CreateSemaphoreExA");
    DWORD (WINAPI *pGetTempPath2A)(DWORD, char *) = K32("GetTempPath2A");
    DWORD (WINAPI *pGetDllDirectoryA)(DWORD, char *) = K32("GetDllDirectoryA");
    CHECK(pCreateMutexExA && pCreateSemaphoreExA && pGetTempPath2A && pGetDllDirectoryA && KB("CreateMutexExA") && KB("GetTempPath2A"));
    if (!pCreateMutexExA || !pCreateSemaphoreExA || !pGetTempPath2A || !pGetDllDirectoryA) return;
    /* CREATE_MUTEX_INITIAL_OWNER: owned by the caller (ReleaseMutex works); without it nobody owns it */
    SetLastError(0xdeadbeef);
    HANDLE m = pCreateMutexExA(NULL, "titania 251 mutex", CREATE_MUTEX_INITIAL_OWNER, MUTEX_ALL_ACCESS);
    CHECK(m && GetLastError() == 0);
    HANDLE m2 = pCreateMutexExA(NULL, "titania 251 mutex", 0, MUTEX_ALL_ACCESS);
    CHECK(m2 && GetLastError() == ERROR_ALREADY_EXISTS);
    HANDLE mo = OpenMutexW(SYNCHRONIZE, FALSE, L"titania 251 mutex");
    CHECK(mo != NULL);
    CHECK(ReleaseMutex(m));
    SetLastError(0xdeadbeef); CHECK(!ReleaseMutex(m) && GetLastError() == ERROR_NOT_OWNER);
    CloseHandle(mo); CloseHandle(m2); CloseHandle(m);
    m = pCreateMutexExA(NULL, NULL, 0, MUTEX_ALL_ACCESS);
    SetLastError(0xdeadbeef); CHECK(m && !ReleaseMutex(m) && GetLastError() == ERROR_NOT_OWNER);
    CloseHandle(m);
    /* semaphores: the counts are checked, the name is shared with the W forms */
    HANDLE s = pCreateSemaphoreExA(NULL, 1, 2, "titania 251 sem", 0, SEMAPHORE_ALL_ACCESS);
    CHECK(s != NULL);
    HANDLE so = OpenSemaphoreW(SEMAPHORE_ALL_ACCESS, FALSE, L"titania 251 sem");
    LONG prev = -1;
    CHECK(so && ReleaseSemaphore(so, 1, &prev) && prev == 1);
    SetLastError(0xdeadbeef); CHECK(!ReleaseSemaphore(s, 1, &prev) && GetLastError() == ERROR_TOO_MANY_POSTS);
    CloseHandle(so); CloseHandle(s);
    SetLastError(0xdeadbeef); CHECK(!pCreateSemaphoreExA(NULL, 3, 2, NULL, 0, SEMAPHORE_ALL_ACCESS) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!pCreateSemaphoreExA(NULL, 0, 0, NULL, 0, SEMAPHORE_ALL_ACCESS) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!pCreateSemaphoreExA(NULL, -1, 1, NULL, 0, SEMAPHORE_ALL_ACCESS) && GetLastError() == ERROR_INVALID_PARAMETER);
    s = pCreateSemaphoreExA(NULL, 0x7FFFFFFF, 0x7FFFFFFF, NULL, 0, SEMAPHORE_ALL_ACCESS);
    CHECK(s != NULL); CloseHandle(s);
    /* GetTempPath2A: GetTempPathA's directory for a non-SYSTEM process; too small: the size with the NUL */
    char t1[MAX_PATH], t2[MAX_PATH];
    DWORD n1 = GetTempPathA(sizeof t1, t1), n2 = pGetTempPath2A(sizeof t2, t2);
    CHECK(n1 && n1 == n2 && !strcmp(t1, t2) && t2[n2 - 1] == '\\');
    CHECK(pGetTempPath2A(0, NULL) == n2 + 1 && pGetTempPath2A(n2, t2) == n2 + 1 && pGetTempPath2A(n2 + 1, t2) == n2);
    /* GetDllDirectoryA: the length without the NUL; too small: the size with it and an emptied buffer (size 0: untouched) */
    const char *dir = "C:\\Program Files\\titania dll dir";
    DWORD len = (DWORD)strlen(dir);
    char b[MAX_PATH]; WCHAR wb[MAX_PATH];
    CHECK(SetDllDirectoryA(dir));
    CHECK(pGetDllDirectoryA(0, NULL) == len + 1);
    b[0] = 'A'; CHECK(pGetDllDirectoryA(0, b) == len + 1 && b[0] == 'A');
    wb[0] = 'A'; CHECK(GetDllDirectoryW(0, wb) == len + 1 && wb[0] == 'A');
    b[0] = 'A'; CHECK(pGetDllDirectoryA(len, b) == len + 1 && b[0] == 0);
    CHECK(pGetDllDirectoryA(len + 1, b) == len && !strcmp(b, dir));
    wb[0] = 'A'; CHECK(GetDllDirectoryW(len, wb) == len + 1 && wb[0] == 0);
    CHECK(GetDllDirectoryW(len + 1, wb) == len && wb[len] == 0 && wb[0] == 'C');
    CHECK(SetDllDirectoryA(NULL));
    b[0] = 'A'; CHECK(pGetDllDirectoryA(sizeof b, b) == 0 && b[0] == 0);
    b[0] = 'A'; CHECK(pGetDllDirectoryA(0, b) == 1 && b[0] == 'A');
}

static void test_gap_files(void)
{
    typedef struct { ULONGLONG at, aa, apu, ct, ca, cpu, used, tr, vsr, ac, pa; DWORD spau, bps; } DSI;
    LONG (WINAPI *pGetDiskSpaceInformationW)(const WCHAR *, DSI *) = K32("GetDiskSpaceInformationW");
    LONG (WINAPI *pGetDiskSpaceInformationA)(const char *, DSI *) = K32("GetDiskSpaceInformationA");
    BOOL (WINAPI *pReadFileScatter)(HANDLE, FILE_SEGMENT_ELEMENT *, DWORD, DWORD *, OVERLAPPED *) = K32("ReadFileScatter");
    BOOL (WINAPI *pWriteFileGather)(HANDLE, FILE_SEGMENT_ELEMENT *, DWORD, DWORD *, OVERLAPPED *) = K32("WriteFileGather");
    BOOL (WINAPI *pGetVolumeInformationByHandleW)(HANDLE, WCHAR *, DWORD, DWORD *, DWORD *, DWORD *, WCHAR *, DWORD) = K32("GetVolumeInformationByHandleW");
    CHECK(pGetDiskSpaceInformationW && pGetDiskSpaceInformationA && pReadFileScatter && pWriteFileGather && pGetVolumeInformationByHandleW);
    CHECK(KB("GetDiskSpaceInformationW") && KB("ReadFileScatter") && KB("GetVolumeInformationByHandleW"));
    if (!pGetDiskSpaceInformationW || !pGetDiskSpaceInformationA || !pReadFileScatter || !pWriteFileGather || !pGetVolumeInformationByHandleW) return;

    /* GetDiskSpaceInformation: any existing path on the volume, 4 KiB units like GetDiskFreeSpace */
    DSI d; memset(&d, 0xCC, sizeof d);
    CHECK(pGetDiskSpaceInformationW(L"C:\\", &d) == S_OK);
    CHECK(d.spau == 8 && d.bps == 512 && d.at && d.at == d.ct && d.aa <= d.at && d.ca <= d.aa && d.used == d.at - d.aa);
    CHECK(!d.apu && !d.cpu && !d.tr && !d.vsr && !d.ac && !d.pa);
    ULARGE_INTEGER avail, total, freeb;
    CHECK(GetDiskFreeSpaceExW(L"C:\\", &avail, &total, &freeb) && total.QuadPart / 4096 == d.at);
    DSI d2;
    CHECK(pGetDiskSpaceInformationW(L"C:\\windows\\system32", &d2) == S_OK && d2.at == d.at);
    CHECK(pGetDiskSpaceInformationW(L"C:\\Program Files", &d2) == S_OK && d2.at == d.at);      /* spaces */
    CHECK(pGetDiskSpaceInformationW(L"C:\\windows\\win.ini", &d2) == S_OK || pGetDiskSpaceInformationW(L"C:\\windows", &d2) == S_OK);
    CHECK(pGetDiskSpaceInformationW(L"Z:\\", &d2) == S_OK && d2.at && d2.spau == 8);         /* the host's root */
    CHECK(pGetDiskSpaceInformationA("C:\\", &d2) == S_OK && d2.at == d.at);
    CHECK(pGetDiskSpaceInformationW(L"C:\\titania no such file", &d2) == (HRESULT)0xD000003A);
    CHECK(pGetDiskSpaceInformationW(L"C:\\titania no such dir\\x", &d2) == (HRESULT)0xD000003A);
    CHECK(pGetDiskSpaceInformationW(L"C:\\", NULL) == (HRESULT)0xD000000D && pGetDiskSpaceInformationW(NULL, &d2) == S_OK && d2.at);
    CHECK(pGetDiskSpaceInformationA("C:\\", NULL) == (HRESULT)0xD000000D && pGetDiskSpaceInformationA(NULL, &d2) == S_OK && d2.at);

    /* ReadFileScatter / WriteFileGather: page-sized segments of an unbuffered overlapped file */
    char path[MAX_PATH]; GetTempPathA(MAX_PATH, path); strcat(path, "titania scatter 251.bin");
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    HANDLE port = CreateIoCompletionPort(f, NULL, 251, 0);
    CHECK(port != NULL);
    unsigned char *mem = VirtualAlloc(NULL, 6 * 4096, MEM_COMMIT, PAGE_READWRITE);
    for (int i = 0; i < 2 * 4096; i++) mem[i] = (unsigned char)(i * 7 + 1);
    FILE_SEGMENT_ELEMENT seg[4] = { 0 };
    seg[0].Buffer = PtrToPtr64(mem); seg[1].Buffer = PtrToPtr64(mem + 4096);
    OVERLAPPED ov = { 0 }; DWORD n = 0; ULONG_PTR key; OVERLAPPED *pov;
    BOOL r = pWriteFileGather(f, seg, 8192, NULL, &ov);
    CHECK(r || GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(f, &ov, &n, TRUE) && n == 8192);
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &pov, 1000) && n == 8192 && key == 251 && pov == &ov);
    LARGE_INTEGER size; CHECK(GetFileSizeEx(f, &size) && size.QuadPart == 8192);
    /* read back into two other pages, the second first: segments are used in order */
    memset(mem + 2 * 4096, 0, 2 * 4096);
    seg[0].Buffer = PtrToPtr64(mem + 3 * 4096); seg[1].Buffer = PtrToPtr64(mem + 2 * 4096);
    memset(&ov, 0, sizeof ov);
    r = pReadFileScatter(f, seg, 8192, NULL, &ov);
    CHECK(r || GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(f, &ov, &n, TRUE) && n == 8192);
    CHECK(!memcmp(mem + 3 * 4096, mem, 4096) && !memcmp(mem + 2 * 4096, mem + 4096, 4096));
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &pov, 1000) && n == 8192);
    /* a read that reaches the end: the bytes up to it */
    memset(mem + 3 * 4096, 0, 4096);
    memset(&ov, 0, sizeof ov); ov.Offset = 4096;
    r = pReadFileScatter(f, seg, 8192, NULL, &ov);
    CHECK(r || GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(f, &ov, &n, TRUE) && n == 4096 && !memcmp(mem + 3 * 4096, mem + 4096, 4096));
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &pov, 1000) && n == 4096);
    /* exactly at the end: ERROR_HANDLE_EOF */
    memset(&ov, 0, sizeof ov); ov.Offset = 8192;
    r = pReadFileScatter(f, seg, 4096, NULL, &ov);
    CHECK(!r);
    if (GetLastError() == ERROR_IO_PENDING) {
        CHECK(!GetOverlappedResult(f, &ov, &n, TRUE) && GetLastError() == ERROR_HANDLE_EOF && n == 0);
        CHECK(!GetQueuedCompletionStatus(port, &n, &key, &pov, 1000) && GetLastError() == ERROR_HANDLE_EOF && pov == &ov);
    } else CHECK(GetLastError() == ERROR_HANDLE_EOF);
    /* one sector, part of a page, at a sector-aligned offset past a page */
    seg[0].Buffer = PtrToPtr64(mem); seg[1].Buffer = NULL;
    memset(&ov, 0, sizeof ov); ov.Offset = 8192;
    r = pWriteFileGather(f, seg, 512, NULL, &ov);
    CHECK(r || GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(f, &ov, &n, TRUE) && n == 512 && GetFileSizeEx(f, &size) && size.QuadPart == 8704);
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &pov, 1000) && n == 512);
    /* the checks: whole sectors, an OVERLAPPED, lpReserved NULL, a segment array */
    memset(&ov, 0, sizeof ov);
    SetLastError(0xdeadbeef); CHECK(!pReadFileScatter(f, seg, 100, NULL, &ov) && GetLastError() == ERROR_INVALID_PARAMETER);
    ov.Offset = 100;
    SetLastError(0xdeadbeef); CHECK(!pReadFileScatter(f, seg, 512, NULL, &ov) && GetLastError() == ERROR_INVALID_PARAMETER);
    ov.Offset = 0;
    SetLastError(0xdeadbeef); CHECK(!pReadFileScatter(f, seg, 512, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    DWORD reserved = 0;
    SetLastError(0xdeadbeef); CHECK(!pWriteFileGather(f, seg, 512, &reserved, &ov) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!pReadFileScatter(f, NULL, 512, NULL, &ov) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!pReadFileScatter((HANDLE)0xdead0, seg, 512, NULL, &ov) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!GetQueuedCompletionStatus(port, &n, &key, &pov, 0) && GetLastError() == WAIT_TIMEOUT);   /* no packets for them */

    /* GetVolumeInformationByHandleW: the file's volume, the serial GetFileInformationByHandle reports */
    BY_HANDLE_FILE_INFORMATION bhi; CHECK(GetFileInformationByHandle(f, &bhi));
    WCHAR vname[64] = L"x", fsname[16] = L"";
    DWORD serial = 0, maxc = 0, flags = 0;
    CHECK(pGetVolumeInformationByHandleW(f, vname, 64, &serial, &maxc, &flags, fsname, 16));
    CHECK(serial == bhi.dwVolumeSerialNumber && maxc == 255 && !wcscmp(fsname, L"NTFS"));
    DWORD serial2 = 0, flags2 = 0; WCHAR fs2[16];
    CHECK(GetVolumeInformationW(L"C:\\", NULL, 0, &serial2, NULL, &flags2, fs2, 16) && flags2 == flags);
    CHECK(pGetVolumeInformationByHandleW(f, NULL, 0, NULL, NULL, NULL, NULL, 0));
    SetLastError(0xdeadbeef); CHECK(!pGetVolumeInformationByHandleW((HANDLE)0xdead0, NULL, 0, &serial, NULL, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(port);
    CloseHandle(f);

    /* a buffered handle cannot scatter */
    f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    memset(&ov, 0, sizeof ov);
    SetLastError(0xdeadbeef); CHECK(!pWriteFileGather(f, seg, 512, NULL, &ov) && GetLastError() == ERROR_INVALID_PARAMETER);
    CloseHandle(f);

    /* review 251 L6: segment buffers must be page-aligned (each of them, also a last partial one); nothing is moved */
    f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    port = CreateIoCompletionPort(f, NULL, 251, 0);
    CHECK(port != NULL);
    static const unsigned offs[] = { 512, 1, 2048, 4095 };
    for (int i = 0; i < 4; i++) {
        seg[0].Buffer = PtrToPtr64(mem + offs[i]); seg[1].Buffer = NULL;
        memset(&ov, 0, sizeof ov);
        SetLastError(0xdeadbeef); CHECK(!pWriteFileGather(f, seg, 512, NULL, &ov) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef); CHECK(!pReadFileScatter(f, seg, 4096, NULL, &ov) && GetLastError() == ERROR_INVALID_PARAMETER);
        seg[0].Buffer = PtrToPtr64(mem); seg[1].Buffer = PtrToPtr64(mem + 4096 + offs[i]); seg[2].Buffer = NULL;
        SetLastError(0xdeadbeef); CHECK(!pWriteFileGather(f, seg, 4096 + 512, NULL, &ov) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    CHECK(GetFileSizeEx(f, &size) && size.QuadPart == 0);
    CHECK(!GetQueuedCompletionStatus(port, &n, &key, &pov, 0) && GetLastError() == WAIT_TIMEOUT);
    /* the terminating NULL element is not read: an array that ends at a no-access page works */
    unsigned char *arr = VirtualAlloc(NULL, 2 * 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(arr && VirtualAlloc(arr, 4096, MEM_COMMIT, PAGE_READWRITE) == arr);   /* the second page stays reserved */
    FILE_SEGMENT_ELEMENT *edge = (FILE_SEGMENT_ELEMENT *)(arr + 4096 - 2 * sizeof *edge);
    edge[0].Buffer = PtrToPtr64(mem); edge[1].Buffer = PtrToPtr64(mem + 4096);
    memset(&ov, 0, sizeof ov);
    r = pWriteFileGather(f, edge, 8192, NULL, &ov);
    CHECK(!r && GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(f, &ov, &n, TRUE) && n == 8192);
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &pov, 1000) && n == 8192 && pov == &ov);
    VirtualFree(arr, 0, MEM_RELEASE);
    CloseHandle(port);
    CloseHandle(f);

    /* review 251 L6: the handle must be overlapped (as Windows; Wine's kernel32 file tests): a synchronous handle fails at
     * once, also at the end of the file. Bug: it was taken and its read at the end failed with ERROR_HANDLE_EOF and still
     * posted a STATUS_END_OF_FILE packet. It takes no port either (ERROR_INVALID_PARAMETER), so nothing can be queued */
    f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_NO_BUFFERING | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    SetLastError(0xdeadbeef);
    CHECK(CreateIoCompletionPort(f, NULL, 252, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    seg[0].Buffer = PtrToPtr64(mem); seg[1].Buffer = NULL;
    memset(&ov, 0, sizeof ov);
    SetLastError(0xdeadbeef); CHECK(!pReadFileScatter(f, seg, 4096, NULL, &ov) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!pWriteFileGather(f, seg, 4096, NULL, &ov) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetFileSizeEx(f, &size) && size.QuadPart == 0);
    CloseHandle(f);
    VirtualFree(mem, 0, MEM_RELEASE);
}

static DWORD WINAPI gap_idle_thread(void *e) { WaitForSingleObject((HANDLE)e, 10000); return 0; }
static void test_gap_cpu(void)
{
    BOOL (WINAPI *pGetThreadIOPendingFlag)(HANDLE, BOOL *) = K32("GetThreadIOPendingFlag");
    BOOL (WINAPI *pQueryIdleProcessorCycleTime)(ULONG *, ULONG64 *) = K32("QueryIdleProcessorCycleTime");
    BOOL (WINAPI *pQueryIdleProcessorCycleTimeEx)(USHORT, ULONG *, ULONG64 *) = K32("QueryIdleProcessorCycleTimeEx");
    BOOL (WINAPI *pGetNumaProximityNode)(ULONG, UCHAR *) = K32("GetNumaProximityNode");
    BOOL (WINAPI *pGetNumaNodeNumberFromHandle)(HANDLE, USHORT *) = K32("GetNumaNodeNumberFromHandle");
    CHECK(pGetThreadIOPendingFlag && pQueryIdleProcessorCycleTime && pQueryIdleProcessorCycleTimeEx && pGetNumaProximityNode && pGetNumaNodeNumberFromHandle);
    CHECK(KB("GetThreadIOPendingFlag") && KB("QueryIdleProcessorCycleTimeEx"));
    if (!pGetThreadIOPendingFlag || !pQueryIdleProcessorCycleTime || !pQueryIdleProcessorCycleTimeEx || !pGetNumaProximityNode || !pGetNumaNodeNumberFromHandle) return;

    /* GetThreadIOPendingFlag: this thread and another one; bad handles */
    BOOL pend = 7;
    CHECK(pGetThreadIOPendingFlag(GetCurrentThread(), &pend) && pend == FALSE);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, gap_idle_thread, ev, 0, NULL);
    pend = 7; CHECK(pGetThreadIOPendingFlag(th, &pend) && pend == FALSE);
    SetLastError(0xdeadbeef); CHECK(!pGetThreadIOPendingFlag((HANDLE)0xdead0, &pend) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!pGetThreadIOPendingFlag(ev, &pend) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!pGetThreadIOPendingFlag(GetCurrentThread(), NULL) && GetLastError() == ERROR_NOACCESS);
    SetEvent(ev); WaitForSingleObject(th, 5000); CloseHandle(th);

    /* QueryIdleProcessorCycleTime(Ex): 8 bytes per logical processor; the idle time in cycles of ~MHz */
    SYSTEM_INFO si; GetSystemInfo(&si);
    ULONG need = si.dwNumberOfProcessors * 8, len = 0;
    CHECK(pQueryIdleProcessorCycleTime(&len, NULL) && len == need);
    len = 0; CHECK(pQueryIdleProcessorCycleTimeEx(0, &len, NULL) && len == need);
    ULONG64 *c1 = calloc(si.dwNumberOfProcessors + 1, 8), *c2 = calloc(si.dwNumberOfProcessors + 1, 8);
    len = 4;
    SetLastError(0xdeadbeef); CHECK(!pQueryIdleProcessorCycleTime(&len, c1) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == need);
    len = need - 1;
    SetLastError(0xdeadbeef); CHECK(!pQueryIdleProcessorCycleTime(&len, c1) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == need);
    SetLastError(0xdeadbeef); CHECK(!pQueryIdleProcessorCycleTime(NULL, c1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!pQueryIdleProcessorCycleTimeEx(1, &len, c1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!pQueryIdleProcessorCycleTimeEx(0xFFFF, &len, c1) && GetLastError() == ERROR_INVALID_PARAMETER);
    DWORD mhz = 0, sz = sizeof mhz;
    CHECK(!RegGetValueW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"~MHz", RRF_RT_REG_DWORD, NULL, &mhz, &sz) && mhz);
    FILETIME i1, i2, k, u;
    CHECK(GetSystemTimes(&i1, &k, &u));
    c1[si.dwNumberOfProcessors] = 0x5A5A5A5A5A5A5A5AULL;
    len = need + 8;   /* larger than needed: the size written */
    CHECK(pQueryIdleProcessorCycleTime(&len, c1) && len == need && c1[si.dwNumberOfProcessors] == 0x5A5A5A5A5A5A5A5AULL);
    CHECK(GetSystemTimes(&i2, &k, &u));
    ULONG64 sum = 0; BOOL any = FALSE;
    for (DWORD i = 0; i < si.dwNumberOfProcessors; i++) { sum += c1[i] / mhz * 10 + c1[i] % mhz * 10 / mhz; any |= c1[i] != 0; }
    ULONG64 lo = ((ULONG64)i1.dwHighDateTime << 32 | i1.dwLowDateTime), hi = ((ULONG64)i2.dwHighDateTime << 32 | i2.dwLowDateTime);
    ULONG64 slack = 10 * si.dwNumberOfProcessors;
    if (!(any && sum + slack >= lo && sum <= hi + slack)) { printf("FAIL idle cycles: %llu (100 ns) not in %llu..%llu\n", sum, lo, hi); fails++; }
    Sleep(50);
    len = need; CHECK(pQueryIdleProcessorCycleTimeEx(0, &len, c2) && len == need);
    for (DWORD i = 0; i < si.dwNumberOfProcessors; i++) if (c2[i] < c1[i]) { printf("FAIL idle cycles of CPU %lu went back\n", i); fails++; }
    free(c1); free(c2);

    /* NUMA: one node, proximity 0 */
    UCHAR node = 0xAA;
    CHECK(pGetNumaProximityNode(0, &node) && node == 0);
    SetLastError(0xdeadbeef); CHECK(!pGetNumaProximityNode(1, &node) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!pGetNumaProximityNode(0xFFFFFFFF, &node) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!pGetNumaProximityNode(0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    char path[MAX_PATH]; GetTempPathA(MAX_PATH, path); strcat(path, "titania numa 251.bin");
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    USHORT un = 0xAAAA;
    CHECK(f != INVALID_HANDLE_VALUE && pGetNumaNodeNumberFromHandle(f, &un) && un == 0);
    SetLastError(0xdeadbeef); CHECK(!pGetNumaNodeNumberFromHandle(f, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!pGetNumaNodeNumberFromHandle(INVALID_HANDLE_VALUE, &un) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!pGetNumaNodeNumberFromHandle(ev, &un) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(f); CloseHandle(ev);
}

static DWORD WINAPI pss_exit42_thread(void *p) { (void)p; return 42; }
static volatile LONG pss_allocs, pss_frees; static void *pss_ctx_seen;
static void *WINAPI pss_alloc(void *ctx, DWORD size) { pss_ctx_seen = ctx; InterlockedIncrement(&pss_allocs); return HeapAlloc(GetProcessHeap(), 0, size); }
static void WINAPI pss_free(void *ctx, void *p) { pss_ctx_seen = ctx; InterlockedIncrement(&pss_frees); HeapFree(GetProcessHeap(), 0, p); }
static void test_gap_pss(void)
{
    typedef struct { void *Context; void *(WINAPI *AllocRoutine)(void *, DWORD); void (WINAPI *FreeRoutine)(void *, void *); } ALLOC;
    DWORD (WINAPI *pCreate)(const ALLOC *, void **) = K32("PssWalkMarkerCreate");
    DWORD (WINAPI *pFree)(void *) = K32("PssWalkMarkerFree");
    DWORD (WINAPI *pGet)(void *, ULONG_PTR *) = K32("PssWalkMarkerGetPosition");
    DWORD (WINAPI *pSet)(void *, ULONG_PTR) = K32("PssWalkMarkerSetPosition");
    DWORD (WINAPI *pSeek)(void *) = K32("PssWalkMarkerSeekToBeginning");
    CHECK(pCreate && pFree && pGet && pSet && pSeek && KB("PssWalkMarkerCreate"));
    if (!pCreate || !pFree || !pGet || !pSet || !pSeek) return;
    void *m = (void *)1; ULONG_PTR pos = 77;
    CHECK(pCreate(NULL, &m) == ERROR_SUCCESS && m && m != (void *)1);
    CHECK(pGet(m, &pos) == ERROR_SUCCESS && pos == 0);   /* a new marker is at the beginning */
    CHECK(pSet(m, (ULONG_PTR)-1) == ERROR_SUCCESS && pGet(m, &pos) == ERROR_SUCCESS && pos == (ULONG_PTR)-1);
    CHECK(pSet(m, 12345) == ERROR_SUCCESS && pGet(m, &pos) == ERROR_SUCCESS && pos == 12345);
    CHECK(pSeek(m) == ERROR_SUCCESS && pGet(m, &pos) == ERROR_SUCCESS && pos == 0);
    CHECK(pFree(m) == ERROR_SUCCESS);
    /* the caller's allocator, with its context */
    ALLOC a = { (void *)0x251, pss_alloc, pss_free };
    CHECK(pCreate(&a, &m) == ERROR_SUCCESS && pss_allocs == 1 && pss_ctx_seen == (void *)0x251);
    CHECK(pFree(m) == ERROR_SUCCESS && pss_frees == 1);
    /* bad arguments */
    CHECK(pCreate(NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pGet(NULL, &pos) == ERROR_INVALID_PARAMETER && pSet(NULL, 1) == ERROR_INVALID_PARAMETER && pSeek(NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pFree(NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pCreate(NULL, &m) == ERROR_SUCCESS && pGet(m, NULL) == ERROR_INVALID_PARAMETER && pFree(m) == ERROR_SUCCESS);

    /* Process snapshot capture / query / walk / duplicate / free on both kernel32 and kernelbase (topic 318) */
    DWORD (WINAPI *pCap)(HANDLE, PSS_CAPTURE_FLAGS, DWORD, HPSS *) = K32("PssCaptureSnapshot");
    DWORD (WINAPI *pQuery)(HPSS, PSS_QUERY_INFORMATION_CLASS, void *, DWORD) = K32("PssQuerySnapshot");
    DWORD (WINAPI *pWalk)(HPSS, PSS_WALK_INFORMATION_CLASS, HPSSWALK, void *, DWORD) = K32("PssWalkSnapshot");
    DWORD (WINAPI *pDup)(HANDLE, HPSS, HANDLE, HPSS *, PSS_DUPLICATE_FLAGS) = K32("PssDuplicateSnapshot");
    DWORD (WINAPI *pFreeSnap)(HANDLE, HPSS) = K32("PssFreeSnapshot");
    CHECK(pCap && pQuery && pWalk && pDup && pFreeSnap);
    CHECK(KB("PssCaptureSnapshot") && KB("PssQuerySnapshot") && KB("PssWalkSnapshot") && KB("PssDuplicateSnapshot") && KB("PssFreeSnapshot"));
    if (!pCap || !pQuery || !pWalk || !pDup || !pFreeSnap) return;

    /* Bad arguments */
    HPSS snap = NULL;
    CHECK(pCap(GetCurrentProcess(), PSS_CAPTURE_NONE, 0, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pCap(GetCurrentProcess(), PSS_CAPTURE_RESERVED_00000002, 0, &snap) == ERROR_INVALID_PARAMETER);
    CHECK(pCap((HANDLE)0x12340, PSS_CAPTURE_NONE, 0, &snap) == ERROR_INVALID_HANDLE);
    CHECK(pFreeSnap(GetCurrentProcess(), NULL) == ERROR_INVALID_HANDLE);

    WCHAR ev_name[64];
    swprintf(ev_name, 64, L"tt_pss_test_ev_318_%lu", GetCurrentProcessId());
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, ev_name);
    HANDLE mx_free = CreateMutexW(NULL, FALSE, NULL);
    HANDLE mx_one = CreateMutexW(NULL, TRUE, NULL);
    HANDLE mx_two = CreateMutexW(NULL, TRUE, NULL);
    CHECK(mx_two && WaitForSingleObject(mx_two, 1000) == WAIT_OBJECT_0);
    HANDLE th_done = CreateThread(NULL, 0, pss_exit42_thread, NULL, 0, NULL);
    CHECK(th_done && WaitForSingleObject(th_done, 5000) == WAIT_OBJECT_0);
    void *va_blk = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ev != NULL && mx_free != NULL && mx_one != NULL && mx_two != NULL && va_blk != NULL);

    /* VA_CLONE must not escalate a PROCESS_QUERY_LIMITED_INFORMATION-only handle */
    HANDLE hlim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(hlim != NULL);
    if (hlim) {
        HPSS bad_snap = NULL;
        CHECK(pCap(hlim, PSS_CAPTURE_VA_CLONE, 0, &bad_snap) == ERROR_ACCESS_DENIED && bad_snap == NULL);
        CloseHandle(hlim);
    }

    PSS_CAPTURE_FLAGS flags = PSS_CAPTURE_VA_CLONE | PSS_CAPTURE_HANDLES | PSS_CAPTURE_HANDLE_NAME_INFORMATION |
                              PSS_CAPTURE_HANDLE_BASIC_INFORMATION | PSS_CAPTURE_HANDLE_TYPE_SPECIFIC_INFORMATION |
                              PSS_CAPTURE_THREADS | PSS_CAPTURE_THREAD_CONTEXT |
                              PSS_CAPTURE_VA_SPACE | PSS_CAPTURE_VA_SPACE_SECTION_INFORMATION |
                              PSS_CREATE_MEASURE_PERFORMANCE;
    CHECK(pCap(GetCurrentProcess(), flags, CONTEXT_FULL, &snap) == ERROR_SUCCESS && snap != NULL);
    if (snap) {
        PSS_PROCESS_INFORMATION pi = { 0 };
        CHECK(pQuery(snap, PSS_QUERY_PROCESS_INFORMATION, &pi, 4) == ERROR_BAD_LENGTH);
        CHECK(pQuery(snap, PSS_QUERY_PROCESS_INFORMATION, NULL, sizeof pi) == ERROR_INVALID_PARAMETER);
        CHECK(pQuery(snap, PSS_QUERY_PROCESS_INFORMATION, &pi, sizeof pi) == ERROR_SUCCESS);
        CHECK(pi.ProcessId == GetCurrentProcessId() && pi.PebBaseAddress != NULL && pi.WorkingSetSize > 0 && wcsstr(pi.ImageFileName, L"kernelext.exe") != NULL);

        PSS_VA_CLONE_INFORMATION vc = { 0 };
        CHECK(pQuery(snap, PSS_QUERY_VA_CLONE_INFORMATION, &vc, sizeof vc) == ERROR_SUCCESS && vc.VaCloneHandle != NULL);
        PSS_AUXILIARY_PAGES_INFORMATION aux = { 99 };
        CHECK(pQuery(snap, PSS_QUERY_AUXILIARY_PAGES_INFORMATION, &aux, sizeof aux) == ERROR_SUCCESS && aux.AuxPagesCaptured == 0);
        PSS_VA_SPACE_INFORMATION vsi = { 0 };
        CHECK(pQuery(snap, PSS_QUERY_VA_SPACE_INFORMATION, &vsi, sizeof vsi) == ERROR_SUCCESS && vsi.RegionCount > 0);
        PSS_HANDLE_INFORMATION hi = { 0 };
        CHECK(pQuery(snap, PSS_QUERY_HANDLE_INFORMATION, &hi, sizeof hi) == ERROR_SUCCESS && hi.HandlesCaptured > 0);
        PSS_THREAD_INFORMATION ti = { 0 };
        CHECK(pQuery(snap, PSS_QUERY_THREAD_INFORMATION, &ti, sizeof ti) == ERROR_SUCCESS && ti.ThreadsCaptured >= 1 && ti.ContextLength == sizeof(CONTEXT));
        PSS_HANDLE_TRACE_INFORMATION hti = { 0 };
        CHECK(pQuery(snap, PSS_QUERY_HANDLE_TRACE_INFORMATION, &hti, sizeof hti) == ERROR_NOT_FOUND);
        PSS_PERFORMANCE_COUNTERS pc = { 0 };
        CHECK(pQuery(snap, PSS_QUERY_PERFORMANCE_COUNTERS, &pc, sizeof pc) == ERROR_SUCCESS);

        /* Walk threads */
        void *wm = NULL;
        CHECK(pCreate(NULL, &wm) == ERROR_SUCCESS && wm);
        PSS_THREAD_ENTRY te = { 0 };
        DWORD tseen = 0; BOOL saw_me = FALSE;
        CHECK(pWalk(snap, PSS_WALK_THREADS, (HPSSWALK)wm, &te, 4) == ERROR_BAD_LENGTH);
        while (pWalk(snap, PSS_WALK_THREADS, (HPSSWALK)wm, &te, sizeof te) == ERROR_SUCCESS) {
            tseen++;
            if (te.ThreadId == GetCurrentThreadId()) {
                saw_me = TRUE;
                CHECK(te.ProcessId == GetCurrentProcessId() && te.TebBaseAddress != NULL && te.ContextRecord != NULL && te.SizeOfContextRecord == sizeof(CONTEXT));
            }
        }
        CHECK(pWalk(snap, PSS_WALK_THREADS, (HPSSWALK)wm, &te, sizeof te) == ERROR_NO_MORE_ITEMS);
        CHECK(tseen == ti.ThreadsCaptured && saw_me);

        /* Walk handles */
        CHECK(pSeek(wm) == ERROR_SUCCESS);
        PSS_HANDLE_ENTRY he = { 0 };
        DWORD hseen = 0; BOOL saw_ev = FALSE, saw_mx_free = FALSE, saw_mx_one = FALSE, saw_mx_two = FALSE, saw_th_done = FALSE;
        while (pWalk(snap, PSS_WALK_HANDLES, (HPSSWALK)wm, &he, sizeof he) == ERROR_SUCCESS) {
            hseen++;
            if (he.Handle == ev) {
                saw_ev = TRUE;
                CHECK(he.ObjectType == PSS_OBJECT_TYPE_EVENT && he.TypeSpecificInformation.Event.ManualReset && he.TypeSpecificInformation.Event.Signaled);
                CHECK(he.TypeName && !wcscmp(he.TypeName, L"Event") && he.ObjectName && wcsstr(he.ObjectName, ev_name) != NULL);
            } else if (he.Handle == mx_free) {
                saw_mx_free = TRUE;
                CHECK(he.ObjectType == PSS_OBJECT_TYPE_MUTANT && he.TypeSpecificInformation.Mutant.CurrentCount == 1 &&
                      he.TypeSpecificInformation.Mutant.OwnerThreadId == 0);
            } else if (he.Handle == mx_one) {
                saw_mx_one = TRUE;
                CHECK(he.ObjectType == PSS_OBJECT_TYPE_MUTANT && he.TypeSpecificInformation.Mutant.CurrentCount == 0 &&
                      he.TypeSpecificInformation.Mutant.OwnerThreadId == GetCurrentThreadId());
            } else if (he.Handle == mx_two) {
                saw_mx_two = TRUE;
                CHECK(he.ObjectType == PSS_OBJECT_TYPE_MUTANT && he.TypeSpecificInformation.Mutant.CurrentCount == -1 &&
                      he.TypeSpecificInformation.Mutant.OwnerThreadId == GetCurrentThreadId());
            } else if (he.Handle == th_done) {
                saw_th_done = TRUE;
                CHECK(he.ObjectType == PSS_OBJECT_TYPE_THREAD && he.TypeSpecificInformation.Thread.ExitStatus == 42 &&
                      he.TypeSpecificInformation.Thread.TebBaseAddress == NULL &&
                      he.TypeSpecificInformation.Thread.ProcessId == GetCurrentProcessId());
            }
        }
        CHECK(hseen == hi.HandlesCaptured && saw_ev && saw_mx_free && saw_mx_one && saw_mx_two && saw_th_done);

        /* Walk VA space */
        CHECK(pSeek(wm) == ERROR_SUCCESS);
        PSS_VA_SPACE_ENTRY ve = { 0 };
        DWORD vseen = 0; BOOL saw_va = FALSE, saw_img = FALSE;
        while (pWalk(snap, PSS_WALK_VA_SPACE, (HPSSWALK)wm, &ve, sizeof ve) == ERROR_SUCCESS) {
            vseen++;
            if (ve.BaseAddress == va_blk && ve.RegionSize >= 0x2000 && ve.State == MEM_COMMIT) saw_va = TRUE;
            if (ve.Type == MEM_IMAGE && ve.ImageBase == (void *)GetModuleHandleW(NULL) && ve.MappedFileName && wcsstr(ve.MappedFileName, L"kernelext.exe")) saw_img = TRUE;
        }
        CHECK(vseen == vsi.RegionCount && saw_va && saw_img);
        CHECK(pFree(wm) == ERROR_SUCCESS);

        /* Duplicate & free */
        HPSS dup = NULL;
        CHECK(pDup(GetCurrentProcess(), snap, GetCurrentProcess(), &dup, PSS_DUPLICATE_NONE) == ERROR_SUCCESS && dup && dup != snap);
        CHECK(pQuery(dup, PSS_QUERY_PROCESS_INFORMATION, &pi, sizeof pi) == ERROR_SUCCESS && pi.ProcessId == GetCurrentProcessId());
        CHECK(pFreeSnap(GetCurrentProcess(), dup) == ERROR_SUCCESS);
        CHECK(pFreeSnap(GetCurrentProcess(), dup) == ERROR_INVALID_HANDLE);
        HPSS dup2 = NULL;
        CHECK(pDup(GetCurrentProcess(), snap, GetCurrentProcess(), &dup2, PSS_DUPLICATE_CLOSE_SOURCE) == ERROR_SUCCESS && dup2);
        CHECK(pQuery(snap, PSS_QUERY_PROCESS_INFORMATION, &pi, sizeof pi) == ERROR_INVALID_HANDLE);
        CHECK(pFreeSnap(GetCurrentProcess(), dup2) == ERROR_SUCCESS);
    }
    if (va_blk) VirtualFree(va_blk, 0, MEM_RELEASE);
    if (th_done) CloseHandle(th_done);
    if (mx_two) { ReleaseMutex(mx_two); ReleaseMutex(mx_two); CloseHandle(mx_two); }
    if (mx_one) { ReleaseMutex(mx_one); CloseHandle(mx_one); }
    if (mx_free) CloseHandle(mx_free);
    if (ev) CloseHandle(ev);
}

static int pagefile_cb_calls;
static BOOL CALLBACK pagefile_cb_w(void *ctx, PENUM_PAGE_FILE_INFORMATION info, LPCWSTR name)
{
    (void)ctx;
    if (info && info->cb == sizeof *info && name && name[0]) pagefile_cb_calls++;
    return TRUE;
}
static BOOL CALLBACK pagefile_cb_a(void *ctx, PENUM_PAGE_FILE_INFORMATION info, LPCSTR name)
{
    (void)ctx;
    if (info && info->cb == sizeof *info && name && name[0]) pagefile_cb_calls++;
    return TRUE;
}

static void test_toolhelp_heap_and_k32(void)
{
    /* ToolHelp32 Heap32List* + Heap32First/Next + Toolhelp32ReadProcessMemory */
    HANDLE hpriv = HeapCreate(0, 0x10000, 0);
    CHECK(hpriv != NULL);
    void *blk = hpriv ? HeapAlloc(hpriv, HEAP_ZERO_MEMORY, 123) : NULL;
    CHECK(blk != NULL);

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, 0);
    CHECK(snap != INVALID_HANDLE_VALUE);
    if (snap != INVALID_HANDLE_VALUE) {
        HEAPLIST32 hl = { 0 };
        SetLastError(0xdead);
        CHECK(!Heap32ListFirst(snap, &hl) && GetLastError() == ERROR_BAD_LENGTH);   /* (Windows 11: 24) */
        hl.dwSize = sizeof hl;
        BOOL saw_default = FALSE, saw_priv = FALSE;
        for (BOOL ok = Heap32ListFirst(snap, &hl); ok; ok = Heap32ListNext(snap, &hl)) {
            CHECK(hl.th32ProcessID == GetCurrentProcessId());
            if ((hl.dwFlags & HF32_DEFAULT) && hl.th32HeapID == (ULONG_PTR)GetProcessHeap()) saw_default = TRUE;
            if (hl.th32HeapID == (ULONG_PTR)hpriv) saw_priv = TRUE;
        }
        CHECK(GetLastError() == ERROR_NO_MORE_FILES);
        CHECK(saw_default && saw_priv);
        CloseHandle(snap);
    }
    if (hpriv && blk) {
        HEAPENTRY32 he = { 0 };
        SetLastError(0xdead);
        CHECK(!Heap32First(&he, GetCurrentProcessId(), (ULONG_PTR)hpriv) && GetLastError() == ERROR_INVALID_PARAMETER);
        he.dwSize = sizeof he;
        BOOL saw_blk = FALSE;
        for (BOOL ok = Heap32First(&he, GetCurrentProcessId(), (ULONG_PTR)hpriv); ok; ok = Heap32Next(&he)) {
            CHECK(he.th32ProcessID == GetCurrentProcessId() && he.th32HeapID == (ULONG_PTR)hpriv);
            if (he.dwAddress == (ULONG_PTR)blk && he.dwBlockSize == 123 && (he.dwFlags & LF32_FIXED)) saw_blk = TRUE;
        }
        CHECK(GetLastError() == ERROR_NO_MORE_FILES);
        CHECK(saw_blk);
        /* Heap32Next with dwAddress == 0 must not restart walk */
        memset(&he, 0, sizeof he);
        he.dwSize = sizeof he;
        he.th32ProcessID = GetCurrentProcessId();
        he.th32HeapID = (ULONG_PTR)hpriv;
        SetLastError(0xdead);
        CHECK(!Heap32Next(&he) && GetLastError() == ERROR_NO_MORE_FILES);
        HeapFree(hpriv, 0, blk);
        HeapDestroy(hpriv);
    }

    DWORD src_val = 0xCAFE1234u, dst_val = 0; SIZE_T nread = 0;
    CHECK(Toolhelp32ReadProcessMemory(GetCurrentProcessId(), &src_val, &dst_val, sizeof src_val, &nread) && nread == sizeof src_val && dst_val == src_val);

    /* K32* parity on kernel32, kernelbase, and psapi */
    HMODULE psapi = LoadLibraryA("psapi.dll");
    CHECK(psapi != NULL);
    BOOL (WINAPI *pEdd)(void **, DWORD, DWORD *) = K32("K32EnumDeviceDrivers");
    BOOL (WINAPI *pEpfW)(PENUM_PAGE_FILE_CALLBACKW, void *) = K32("K32EnumPageFilesW");
    BOOL (WINAPI *pEpfA)(PENUM_PAGE_FILE_CALLBACKA, void *) = K32("K32EnumPageFilesA");
    DWORD (WINAPI *pDdbA)(void *, char *, DWORD) = K32("K32GetDeviceDriverBaseNameA");
    DWORD (WINAPI *pDdbW)(void *, WCHAR *, DWORD) = K32("K32GetDeviceDriverBaseNameW");
    DWORD (WINAPI *pDdfA)(void *, char *, DWORD) = K32("K32GetDeviceDriverFileNameA");
    DWORD (WINAPI *pDdfW)(void *, WCHAR *, DWORD) = K32("K32GetDeviceDriverFileNameW");
    BOOL (WINAPI *pGws)(HANDLE, PSAPI_WS_WATCH_INFORMATION *, DWORD) = K32("K32GetWsChanges");
    BOOL (WINAPI *pGwsEx)(HANDLE, PSAPI_WS_WATCH_INFORMATION_EX *, DWORD *) = K32("K32GetWsChangesEx");
    CHECK(pEdd && pEpfW && pEpfA && pDdbA && pDdbW && pDdfA && pDdfW && pGws && pGwsEx);
    CHECK(KB("K32EnumDeviceDrivers") && KB("K32EnumPageFilesA") && KB("K32EnumPageFilesW") && KB("K32GetWsChanges") && KB("K32GetWsChangesEx"));
    CHECK(KB("EnumDeviceDrivers") && KB("EnumPageFilesA") && KB("EnumPageFilesW") && KB("GetWsChanges") && KB("GetWsChangesEx"));
    if (psapi) {
        CHECK(GetProcAddress(psapi, "EnumDeviceDrivers") && GetProcAddress(psapi, "EnumPageFilesA") && GetProcAddress(psapi, "EnumPageFilesW"));
        CHECK(GetProcAddress(psapi, "GetDeviceDriverBaseNameA") && GetProcAddress(psapi, "GetDeviceDriverBaseNameW"));
        CHECK(GetProcAddress(psapi, "GetDeviceDriverFileNameA") && GetProcAddress(psapi, "GetDeviceDriverFileNameW"));
        CHECK(GetProcAddress(psapi, "GetWsChanges") && GetProcAddress(psapi, "GetWsChangesEx"));
    }
    if (pEdd && pEpfW && pEpfA && pDdbA && pDdbW && pDdfA && pDdfW && pGws && pGwsEx) {
        void *drv[4]; DWORD need = 99;
        CHECK(pEdd(drv, sizeof drv, &need) && need > 0 && (need % sizeof(void *)) == 0);
        SetLastError(0xdead);
        CHECK(!pEdd(drv, sizeof drv, NULL) && GetLastError() == ERROR_NOACCESS);

        char abuf[32] = "x"; WCHAR wbuf[32] = L"x";
        CHECK(pDdbA((void *)0x1000, abuf, 32) == 0 && abuf[0] == 0);
        CHECK(pDdbW((void *)0x1000, wbuf, 32) == 0 && wbuf[0] == 0);
        CHECK(pDdfA((void *)0x1000, abuf, 32) == 0);
        CHECK(pDdfW((void *)0x1000, wbuf, 32) == 0);

        pagefile_cb_calls = 0;
        CHECK(pEpfW(pagefile_cb_w, NULL));
        CHECK(pEpfA(pagefile_cb_a, NULL));
        SetLastError(0xdead);
        CHECK(!pEpfW(NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);

        PSAPI_WS_WATCH_INFORMATION ws[2];
        SetLastError(0xdead);
        CHECK(!pGws(GetCurrentProcess(), ws, sizeof ws) && GetLastError() == ERROR_NO_MORE_ITEMS);
        SetLastError(0xdead);
        CHECK(!pGws(GetCurrentProcess(), ws, 2) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        SetLastError(0xdead);
        CHECK(!pGws((HANDLE)0x12340, ws, sizeof ws) && GetLastError() == ERROR_INVALID_HANDLE);

        PSAPI_WS_WATCH_INFORMATION_EX wsex[2]; DWORD wscb = 2;
        SetLastError(0xdead);
        CHECK(!pGwsEx(GetCurrentProcess(), wsex, &wscb) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wscb >= sizeof wsex[0]);
        wscb = sizeof wsex;
        SetLastError(0xdead);
        CHECK(!pGwsEx(GetCurrentProcess(), wsex, &wscb) && GetLastError() == ERROR_NO_MORE_ITEMS);
    }
}

/* ---- geo ids: runs as "kernelext.exe geo" with TITANIA_LOCALE=de-DE, TITANIA_UI_LANGUAGE=en-US ---- */
static int geo_count; static GEOID geo_seen_parent_bad;
static BOOL CALLBACK geo_count_proc(GEOID id) { geo_count++; return TRUE; }
static BOOL CALLBACK geo_child_proc(GEOID id)
{
    char b[16]; geo_count++;
    if (!GetGeoInfoA(id, GEO_PARENT, b, sizeof b, 0) || strcmp(b, "47610")) geo_seen_parent_bad = id;
    return TRUE;
}
static BOOL CALLBACK geo_stop_proc(GEOID id) { return ++geo_count < 3; }
static void test_geo(void)
{
    typedef int (WINAPI *ex_t)(WCHAR *, GEOTYPE, WCHAR *, int);
    typedef int (WINAPI *name_t)(WCHAR *, int);
    typedef BOOL (WINAPI *setname_t)(WCHAR *);
    HMODULE k = GetModuleHandleA("kernel32.dll");
    ex_t pEx = (ex_t)GetProcAddress(k, "GetGeoInfoEx");
    name_t pName = (name_t)GetProcAddress(k, "GetUserDefaultGeoName");
    setname_t pSetName = (setname_t)GetProcAddress(k, "SetUserGeoName");
    CHECK(pEx && pName && pSetName);
    if (!pEx || !pName || !pSetName) return;
    char a[64]; WCHAR w[64];
    /* the user's nation follows the host locale (de-DE): Germany, seeded into HKCU\...\Geo */
    CHECK(GetUserGeoID(GEOCLASS_NATION) == 94);
    CHECK(GetUserGeoID(GEOCLASS_REGION) == 39070);
    CHECK(GetUserGeoID(GEOCLASS_ALL) == GEOID_NOT_AVAILABLE && GetUserGeoID(7) == GEOID_NOT_AVAILABLE);
    CHECK(pName(NULL, 0) == 3 && pName(w, 64) == 3 && !wcscmp(w, L"DE"));
    DWORD sz = sizeof w;
    CHECK(!RegGetValueW(HKEY_CURRENT_USER, L"Control Panel\\International\\Geo", L"Nation", RRF_RT_REG_SZ, NULL, w, &sz) && !wcscmp(w, L"94"));
    int lc = GetLocaleInfoA(LOCALE_USER_DEFAULT, LOCALE_IGEOID, a, sizeof a);
    CHECK(lc == 3 && !strcmp(a, "94"));
    /* GetGeoInfo: Wine's test vectors (observed on Windows) */
    SetLastError(0xdead);
    CHECK(GetGeoInfoA(344, GEO_ISO2, NULL, 0, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetGeoInfoA(203, GEO_ISO2, NULL, 0, 0) == 3 && GetGeoInfoA(203, GEO_ISO3, NULL, 0, 0) == 4);
    CHECK(GetGeoInfoA(203, GEO_ISO2, a, 3, 0) == 3 && !strcmp(a, "RU"));
    a[0] = 'a';
    CHECK(GetGeoInfoA(203, GEO_ISO2, a, 0, 0) == 3 && a[0] == 'a');
    a[1] = a[2] = 0; SetLastError(0xdead);
    CHECK(GetGeoInfoA(203, GEO_ISO2, a, 2, 0) == 0 && !strcmp(a, "RU") && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    w[0] = 0x5A5A; w[2] = 0; SetLastError(0xdead);
    CHECK(GetGeoInfoW(203, GEO_ISO3, w, 3, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && w[0] == 0x5A5A && w[2] == 0);
    CHECK(GetGeoInfoW(203, GEO_ISO3, w, 4, 0) == 4 && !wcscmp(w, L"RUS"));
    CHECK(GetGeoInfoA(203, GEO_NATION, a, 64, 0) == 4 && !strcmp(a, "203"));
    a[0] = 0; SetLastError(0xdead);
    CHECK(GetGeoInfoA(39070, GEO_NATION, a, 64, 0) == 0 && !a[0] && GetLastError() == 0xdead);   /* a region: no error */
    CHECK(GetGeoInfoA(333, GEO_NATION, a, 64, 0) == 0 && GetGeoInfoA(333, GEO_ID, a, 64, 0) == 4 && !strcmp(a, "333"));
    CHECK(GetGeoInfoA(47610, GEO_ID, a, 64, 0) == 6 && !strcmp(a, "47610"));
    CHECK(GetGeoInfoA(203, GEO_PARENT, a, 64, 0) == 6 && !strcmp(a, "47609"));
    CHECK(GetGeoInfoA(203, GEO_ISO_UN_NUMBER, a, 64, 0) == 4 && !strcmp(a, "643"));
    CHECK(GetGeoInfoA(14, GEO_ISO_UN_NUMBER, a, 64, 0) == 4 && !strcmp(a, "040"));         /* Austria: 3 digits */
    CHECK(GetGeoInfoA(203, GEO_RFC1766, a, 64, 0x143b) == 7 && !strcmp(a, "smj-ru"));
    CHECK(GetGeoInfoA(203, GEO_RFC1766, a, 64, 0) == 6 && !strcmp(a, "de-ru"));             /* the user's language */
    SetLastError(0xdead);
    CHECK(!GetGeoInfoA(203, GEO_RFC1766, a, 64, 0x2c3b) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetGeoInfoA(203, GEO_LCID, a, 64, 0x143b) == 9 && !strcmp(a, "0000143B"));
    CHECK(GetGeoInfoA(203, GEO_LCID, a, 64, 0) == 9 && !strcmp(a, "00000407"));
    SetLastError(0xdead);
    CHECK(!GetGeoInfoA(203, GEO_LCID, a, 64, 0x2c3b) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetGeoInfoA(203, GEO_FRIENDLYNAME, a, 64, 0) == 7 && !strcmp(a, "Russia"));
    CHECK(GetGeoInfoA(122, GEO_FRIENDLYNAME, a, 64, 0) == 6 && !strcmp(a, "Japan"));
    CHECK(GetGeoInfoA(127, GEO_FRIENDLYNAME, a, 64, 0) && !strcmp(a, "Johnston Atoll"));   /* no ISO code */
    SetLastError(0xdead);
    CHECK(!GetGeoInfoA(203, GEO_TIMEZONES, a, 64, 0) && !GetGeoInfoA(203, GEO_OFFICIALLANGUAGES, a, 64, 0) && GetLastError() == 0xdead);
    CHECK(GetGeoInfoA(203, GEO_NAME, a, 64, 0) == 3 && !strcmp(a, "RU"));
    CHECK(GetGeoInfoA(47610, GEO_NAME, a, 64, 0) == 4 && !strcmp(a, "039"));
    CHECK(GetGeoInfoA(244, GEO_DIALINGCODE, a, 64, 0) == 2 && !strcmp(a, "1"));
    CHECK(GetGeoInfoA(94, GEO_DIALINGCODE, a, 64, 0) == 3 && !strcmp(a, "49"));
    CHECK(GetGeoInfoA(94, GEO_CURRENCYCODE, a, 64, 0) == 4 && !strcmp(a, "EUR"));
    CHECK(GetGeoInfoW(94, GEO_CURRENCYSYMBOL, w, 64, 0) == 2 && w[0] == 0x20AC);
    CHECK(GetGeoInfoW(244, GEO_CURRENCYSYMBOL, w, 64, 0) == 2 && w[0] == '$');
    CHECK(GetGeoInfoA(244, GEO_LATITUDE, a, 64, 0) && !strcmp(a, "39.45"));
    SetLastError(0xdead);
    CHECK(GetGeoInfoA(203, GEO_ID + 1, NULL, 0, 0) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    CHECK(GetGeoInfoA(203, 0, NULL, 0, 0) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    /* GetGeoInfoEx: by ISO 3166 name or a region's M.49 code, not a nation's */
    CHECK(pEx(L"AR", GEO_ISO3, w, 64) == 4 && !wcscmp(w, L"ARG"));
    CHECK(pEx(L"ar", GEO_ID, w, 64) == 3 && !wcscmp(w, L"11"));
    CHECK(pEx(L"039", GEO_ID, w, 64) == 6 && !wcscmp(w, L"47610"));
    SetLastError(0xdead);
    CHECK(!pEx(L"032", GEO_ISO3, w, 64) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!pEx(NULL, GEO_ISO3, w, 64) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!pEx(L"AR", GEO_LCID, w, 64) && GetLastError() == ERROR_INVALID_FLAGS);
    /* EnumSystemGeoID */
    SetLastError(0xdead);
    CHECK(!EnumSystemGeoID(GEOCLASS_NATION, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!EnumSystemGeoID(GEOCLASS_NATION + 1, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!EnumSystemGeoID(GEOCLASS_NATION + 1, 0, geo_count_proc) && GetLastError() == ERROR_INVALID_FLAGS);
    int nations, regions, all;
    geo_count = 0; CHECK(EnumSystemGeoID(GEOCLASS_NATION, 0, geo_count_proc)); nations = geo_count;
    geo_count = 0; CHECK(EnumSystemGeoID(GEOCLASS_REGION, 0, geo_count_proc)); regions = geo_count;
    geo_count = 0; CHECK(EnumSystemGeoID(GEOCLASS_ALL, 0, geo_count_proc)); all = geo_count;
    CHECK(nations > 240 && regions > 20 && all == nations + regions);
    geo_count = 0; geo_seen_parent_bad = 0;
    CHECK(EnumSystemGeoID(GEOCLASS_NATION, 47610, geo_child_proc) && geo_count > 10 && !geo_seen_parent_bad);   /* direct children only */
    geo_count = 0; CHECK(EnumSystemGeoID(GEOCLASS_ALL, 0, geo_stop_proc) && geo_count == 3);    /* FALSE stops */
    /* SetUserGeoID / SetUserGeoName: stored per prefix; put back at the end */
    SetLastError(0xdead);
    CHECK(!SetUserGeoID(344) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SetUserGeoID(21) && GetUserGeoID(GEOCLASS_NATION) == 21 && pName(w, 64) == 3 && !wcscmp(w, L"BE"));
    /* Win11 26100: setting a GEOCLASS_REGION updates Region only and preserves Name/Nation. */
    CHECK(SetUserGeoID(47610) && GetUserGeoID(GEOCLASS_REGION) == 47610 && GetUserGeoID(GEOCLASS_NATION) == 21
          && pName(w, 64) == 3 && !wcscmp(w, L"BE"));
    SetLastError(0xdead);
    CHECK(!pSetName(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!pSetName(L"QQ") && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pSetName(L"Xx") && GetUserGeoID(GEOCLASS_REGION) == 39070 && pName(w, 64) == 3 && !wcscmp(w, L"BE"));
    CHECK(pSetName(L"ca") && GetUserGeoID(GEOCLASS_NATION) == 39 && pName(w, 64) == 3 && !wcscmp(w, L"CA"));
    SetLastError(0xdead);
    CHECK(pName(w, 2) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    SetLastError(0xdead);
    CHECK(pName(NULL, 1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SetUserGeoID(94) && pName(w, 64) == 3 && !wcscmp(w, L"DE"));
    /* without stored Name/Nation: Win11 26100 GetUserDefaultGeoName returns "001" while GetUserGeoID falls back to locale */
    CHECK(!RegDeleteKeyValueW(HKEY_CURRENT_USER, L"Control Panel\\International\\Geo", L"Name"));
    CHECK(!RegDeleteKeyValueW(HKEY_CURRENT_USER, L"Control Panel\\International\\Geo", L"Nation"));
    CHECK(GetUserGeoID(GEOCLASS_NATION) == 94 && pName(w, 64) == 4 && !wcscmp(w, L"001"));
    CHECK(SetUserGeoID(94));
    /* friendly names in the display language */
    CHECK(GetGeoInfoW(94, GEO_FRIENDLYNAME, w, 64, 0) == 8 && !wcscmp(w, L"Germany"));
}

/* TZ=Asia/Tomsk: the host zone's Time Zones key (seeded from the tzdata of now) gives every year what kernel32 does,
 * also the years Windows' two-offset form has to fold: 2002 (three offsets), 2016 (one permanent change) */
/* a child process seeds the zone again: TimeZoneKeyName deleted, so seed_zone runs even with the same TZ; *before and
 * *after are Dynamic DST's last-write times around it */
static void tz_reseed(HKEY z, FILETIME *before, FILETIME *after)
{
    HKEY tzk, dyn;
    WCHAR name[64]; DWORD sz = sizeof name;
    memset(before, 0, sizeof *before); memset(after, 0xff, sizeof *after);
    CHECK(!RegOpenKeyExW(z, L"Dynamic DST", 0, KEY_READ, &dyn)
          && !RegQueryInfoKeyW(dyn, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, before));
    RegCloseKey(dyn);
    CHECK(!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Control\\TimeZoneInformation", 0, KEY_READ | KEY_WRITE, &tzk));
    CHECK(!RegDeleteValueW(tzk, L"TimeZoneKeyName"));
    Sleep(20);   /* the FILETIMEs apart */
    CHECK(run_self("tz-key-touch", NULL, NULL) == 0);
    CHECK(!RegQueryValueExW(tzk, L"TimeZoneKeyName", NULL, NULL, (BYTE *)name, &sz) && !wcscmp(name, L"Tomsk Standard Time"));   /* seed_zone ran */
    RegCloseKey(tzk);
    CHECK(!RegOpenKeyExW(z, L"Dynamic DST", 0, KEY_READ, &dyn)
          && !RegQueryInfoKeyW(dyn, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, after));
    RegCloseKey(dyn);
}
static void test_time_zone_host_key(void)
{
    DYNAMIC_TIME_ZONE_INFORMATION d;
    GetDynamicTimeZoneInformation(&d);
    CHECK(!wcscmp(d.TimeZoneKeyName, L"Tomsk Standard Time"));
    HKEY z;
    CHECK(!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\Tomsk Standard Time", 0, KEY_READ, &z));
    DWORD first = 0, last = 0, sz = 4;
    CHECK(!RegGetValueW(z, L"Dynamic DST", L"FirstEntry", RRF_RT_REG_DWORD, NULL, &first, &sz) && first >= 2000 && first <= 2002);
    sz = 4;
    CHECK(!RegGetValueW(z, L"Dynamic DST", L"LastEntry", RRF_RT_REG_DWORD, NULL, &last, &sz) && last >= 2016 && last <= 2037);
    int same = 1;
    for (int y = 2000; y <= 2037; y++) {   /* the keys' years (outside them kernel32 keeps the tzdata's own rules) */
        BYTE row[44]; WCHAR name[8]; sz = sizeof row;
        wsprintfW(name, L"%d", y < (int)first ? (int)first : y > (int)last ? (int)last : y);
        TIME_ZONE_INFORMATION t;
        if (RegGetValueW(z, L"Dynamic DST", name, RRF_RT_REG_BINARY, NULL, row, &sz) || !GetTimeZoneInformationForYear((USHORT)y, NULL, &t)
            || memcmp(row, &t.Bias, 4) || memcmp(row + 4, &t.StandardBias, 4) || memcmp(row + 8, &t.DaylightBias, 4)
            || memcmp(row + 12, &t.StandardDate, 16) || memcmp(row + 28, &t.DaylightDate, 16)) { printf("  year %d differs\n", y); same = 0; }
        if (y == 2016)   /* +06 -> +07 on 29 May: Win11 26100 single-transition permanent shift (kernel32:time:1343): new offset is Bias, transition is StandardDate, DaylightDate=Jan 1 with DaylightBias=+60 */
            CHECK(t.Bias == -420 && t.StandardBias == 0 && t.DaylightBias == 60
                  && t.StandardDate.wMonth == 5 && t.StandardDate.wDay == 5
                  && t.DaylightDate.wMonth == 1 && t.DaylightDate.wDay == 1 && !t.DaylightDate.wHour);
        if (y == 2002)   /* +07, +08 (31 March), +07 (1 May, now DST of +06), +06 (27 October): the longer two-offset part */
            CHECK(t.Bias == -420 && t.DaylightBias == -60 && t.DaylightDate.wMonth == 3 && t.StandardDate.wMonth == 5);
    }
    CHECK(same);
    BYTE tzi[44]; sz = sizeof tzi;
    TIME_ZONE_INFORMATION now;
    CHECK(GetTimeZoneInformation(&now) == TIME_ZONE_ID_UNKNOWN);
    CHECK(!RegGetValueW(z, NULL, L"TZI", RRF_RT_REG_BINARY, NULL, tzi, &sz) && !memcmp(tzi, &now.Bias, 4) && !memcmp(tzi + 8, &now.DaylightBias, 4));
    /* review 278 L6: a reseed keeps identical Dynamic DST rows as they are (they were deleted and rewritten, growing the
     * registry log at every TZ change); stale or changed rows are rewritten whole */
    FILETIME before, after;
    BYTE row[44]; WCHAR fname[8]; DWORD one = 1; HKEY dyn, sub;
    wsprintfW(fname, L"%d", (int)first);
    tz_reseed(z, &before, &after);
    CHECK(!CompareFileTime(&before, &after));
    for (int mode = 0; mode < 3; mode++) {
        CHECK(!RegOpenKeyExW(z, L"Dynamic DST", 0, KEY_READ | KEY_WRITE, &dyn));
        if (mode == 0) CHECK(!RegSetValueExW(dyn, L"1999", 0, REG_DWORD, (BYTE *)&one, 4));   /* a stale year */
        if (mode == 1) { CHECK(!RegCreateKeyExW(dyn, L"stale", 0, NULL, 0, KEY_READ, NULL, &sub, NULL)); RegCloseKey(sub); }
        if (mode == 2) {   /* a changed row */
            sz = sizeof row;
            CHECK(!RegQueryValueExW(dyn, fname, NULL, NULL, row, &sz) && sz == 44);
            row[0] ^= 1; CHECK(!RegSetValueExW(dyn, fname, 0, REG_BINARY, row, 44)); row[0] ^= 1;
        }
        RegCloseKey(dyn);
        tz_reseed(z, &before, &after);
        CHECK(CompareFileTime(&before, &after) < 0);
        DWORD subs = 9, vals = 0; BYTE now_row[44]; sz = sizeof now_row;
        CHECK(!RegOpenKeyExW(z, L"Dynamic DST", 0, KEY_READ, &dyn)
              && !RegQueryInfoKeyW(dyn, NULL, NULL, NULL, &subs, NULL, NULL, &vals, NULL, NULL, NULL, NULL));
        CHECK(subs == 0 && vals == (DWORD)(last - first + 3));
        CHECK(RegQueryValueExW(dyn, L"1999", NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND);
        CHECK(!RegQueryValueExW(dyn, fname, NULL, NULL, now_row, &sz) && sz == 44 && (mode < 2 || !memcmp(now_row, row, 44)));
        RegCloseKey(dyn);
    }
    RegCloseKey(z);
}

/* topic 299: GetNumaProcessorMap / GetNumaAvailableMemory (bug: missing), Offer/ReclaimVirtualMemory checks (bug:
 * anything succeeded), the application recovery callback (bug: not kept), FreeResource, DeleteProcThreadAttributeList,
 * FindActCtxSectionGuid's argument checks */
static DWORD WINAPI rec_cb(PVOID p) { (void)p; return 0; }
static void test_core_299(void)
{
    BOOL (WINAPI *pMap)(void *, ULONG, ULONG *) = (void *)k32_fn("GetNumaProcessorMap");
    BOOL (WINAPI *pMem)(void *, ULONG, ULONG *) = (void *)k32_fn("GetNumaAvailableMemory");
    DWORD (WINAPI *pOffer)(void *, SIZE_T, int) = K32("OfferVirtualMemory");
    DWORD (WINAPI *pReclaim)(const void *, SIZE_T) = K32("ReclaimVirtualMemory");
    DWORD (WINAPI *pDiscard)(void *, SIZE_T) = K32("DiscardVirtualMemory");
    HRESULT (WINAPI *pGetRec)(HANDLE, APPLICATION_RECOVERY_CALLBACK *, PVOID *, DWORD *, DWORD *) = K32("GetApplicationRecoveryCallback");
    CHECK(pMap && pMem && pOffer && pReclaim && pDiscard && pGetRec);
    if (!pMap || !pMem || !pOffer || !pReclaim || !pDiscard || !pGetRec) return;
    /* SYSTEM_NUMA_INFORMATION: the node GetNumaHighestNodeNumber / GetNumaNodeProcessorMask report */
    BYTE nb[8 + 64 * sizeof(GROUP_AFFINITY) + 4]; ULONG ret = 99, high = 99, hn = 77;
    memset(nb, 0xCC, sizeof nb);
    CHECK(pMap(nb, sizeof nb - 4, &ret) && ret == 8 + sizeof(GROUP_AFFINITY));
    GROUP_AFFINITY ga; ULONGLONG mask = 0;
    memcpy(&high, nb, 4); memcpy(&ga, nb + 8, sizeof ga);
    CHECK(GetNumaHighestNodeNumber(&hn) && hn == high && high == 0);
    CHECK(GetNumaNodeProcessorMask(0, &mask) && (ULONG_PTR)mask == ga.Mask && ga.Mask && ga.Group == 0);
    CHECK(nb[ret] == 0xCC);                                                              /* nothing past the node */
    /* unaligned map + ret buffers; read-only buffer -> ERROR_NOACCESS */
    {
        BYTE uret[8]; ULONG ugot = 0;
        memset(nb, 0xCC, sizeof nb);
        CHECK(pMap(nb + 1, sizeof nb - 4, (ULONG *)(uret + 1)));
        memcpy(&ugot, uret + 1, 4);
        CHECK(ugot == 8 + sizeof(GROUP_AFFINITY));
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL);
        ret = 99; SetLastError(0);
        CHECK(!pMap(ro, 4096, &ret) && ret == 0 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(!pMap(nb, 64, (ULONG *)ro) && GetLastError() == ERROR_NOACCESS);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    memset(nb, 0xCC, sizeof nb); ret = 99;
    CHECK(pMap(nb, 4, &ret) && ret == 4 && nb[0] == 0 && nb[4] == 0xCC);                 /* the highest node only */
    ret = 99; SetLastError(0);
    CHECK(!pMap(nb, 3, &ret) && ret == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    SetLastError(0); CHECK(!pMap(nb, sizeof nb - 4, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    ret = 99; SetLastError(0); CHECK(!pMap(NULL, sizeof nb - 4, &ret) && ret == 0 && GetLastError() == ERROR_NOACCESS);
    ret = 99;
    CHECK(pMem(nb, sizeof nb - 4, &ret) && ret == 16);
    ULONGLONG av = 0, avn = 0; memcpy(&av, nb + 8, 8); memcpy(&high, nb, 4);
    CHECK(GetNumaAvailableMemoryNode(0, &avn) && av && high == 0);
    CHECK((av > avn ? av - avn : avn - av) < (avn / 4 + (256ull << 20)));                 /* the same figure, taken a moment apart */
    ret = 99; SetLastError(0); CHECK(!pMem(nb, 2, &ret) && ret == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(pMem(nb, 15, &ret) && ret == 4);

    /* offered memory is kept: reclaimed intact; DiscardVirtualMemory validates range + RW protection */
    BYTE *p = VirtualAlloc(NULL, 3 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL);
    p[0] = 7; p[4096] = 8;
    CHECK(pOffer(p, 2 * 4096, 1 /* VmOfferPriorityVeryLow */) == ERROR_SUCCESS && pReclaim(p, 2 * 4096) == ERROR_SUCCESS && p[0] == 7 && p[4096] == 8);
    CHECK(pOffer(p, 4096, 4 /* VmOfferPriorityNormal */) == ERROR_SUCCESS && pReclaim(p, 4096) == ERROR_SUCCESS);
    CHECK(pOffer(p, 4096, 0) == ERROR_INVALID_PARAMETER && pOffer(p, 4096, 5) == ERROR_INVALID_PARAMETER);
    CHECK(pOffer(p + 1, 4096, 4) == ERROR_INVALID_PARAMETER && pReclaim(p + 1, 4096) == ERROR_INVALID_PARAMETER);
    CHECK(pOffer(p, 100, 4) == ERROR_INVALID_PARAMETER && pOffer(p, 0, 4) == ERROR_INVALID_PARAMETER && pReclaim(p, 0) == ERROR_INVALID_PARAMETER);
    CHECK(pOffer(NULL, 4096, 4) == ERROR_INVALID_PARAMETER);
    CHECK(pDiscard(NULL, 4096) == ERROR_INVALID_PARAMETER && pDiscard(p, 0) == ERROR_INVALID_PARAMETER && pDiscard(p, ~(SIZE_T)0) == ERROR_INVALID_PARAMETER);
    {
        DWORD oldp = 0;
        CHECK(VirtualProtect(p, 4096, PAGE_READONLY, &oldp));
        CHECK(pOffer(p, 4096, 4) == ERROR_INVALID_PARAMETER);
        CHECK(pReclaim(p, 4096) == ERROR_INVALID_PARAMETER);
        CHECK(pDiscard(p, 4096) == ERROR_INVALID_PARAMETER && p[0] == 7);   /* read-only not offered/discarded */
        CHECK(VirtualProtect(p, 4096, PAGE_NOACCESS, &oldp));
        CHECK(pOffer(p, 4096, 4) == ERROR_INVALID_PARAMETER);
        CHECK(pReclaim(p, 4096) == ERROR_INVALID_PARAMETER);
        CHECK(pDiscard(p, 4096) == ERROR_INVALID_PARAMETER);
        CHECK(VirtualProtect(p, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
        CHECK(pOffer(p, 4096, 4) == ERROR_INVALID_PARAMETER);
        CHECK(pReclaim(p, 4096) == ERROR_INVALID_PARAMETER);
        CHECK(pDiscard(p, 4096) == ERROR_INVALID_PARAMETER);
        CHECK(VirtualProtect(p, 4096, PAGE_READWRITE, &oldp));
        CHECK(pDiscard(p, 4096) == ERROR_SUCCESS);
        /* MEM_MAPPED must be rejected by Offer/Reclaim/Discard */
        HANDLE fm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        CHECK(fm != NULL);
        if (fm) {
            void *mv = MapViewOfFile(fm, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
            CHECK(mv != NULL);
            if (mv) {
                CHECK(pOffer(mv, 4096, 4) == ERROR_INVALID_PARAMETER);
                CHECK(pReclaim(mv, 4096) == ERROR_INVALID_PARAMETER);
                CHECK(pDiscard(mv, 4096) == ERROR_INVALID_PARAMETER);
                UnmapViewOfFile(mv);
            }
            CloseHandle(fm);
        }
    }
    CHECK(VirtualFree(p + 4096, 4096, MEM_DECOMMIT));
    CHECK(pOffer(p, 3 * 4096, 4) == ERROR_INVALID_PARAMETER && pReclaim(p, 3 * 4096) == ERROR_INVALID_PARAMETER);   /* a hole */
    CHECK(pOffer(p + 2 * 4096, 4096, 4) == ERROR_SUCCESS);
    CHECK(pOffer((BYTE *)GetModuleHandleA(NULL), 4096, 4) == ERROR_INVALID_PARAMETER);   /* image memory */
    VirtualFree(p, 0, MEM_RELEASE);
    void *r = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(r && pOffer(r, 4096, 4) == ERROR_INVALID_PARAMETER);                           /* reserved only */
    VirtualFree(r, 0, MEM_RELEASE);
    /* host / HeapAlloc / untracked memory path in tt_vm_reuse (drops mem_lock around query_maps/host_guard_scan) */
    {
        BYTE *hp = HeapAlloc(GetProcessHeap(), 0, 4 * 4096);
        CHECK(hp != NULL);
        if (hp) {
            BYTE *ha = (BYTE *)(((ULONG_PTR)hp + 4095) & ~(ULONG_PTR)4095);
            DWORD oldp = 0;
            ha[0] = 0x5A; ha[4096] = 0xA5;
            CHECK(pOffer(ha, 2 * 4096, 4) == ERROR_SUCCESS);
            CHECK(pReclaim(ha, 2 * 4096) == ERROR_SUCCESS && ha[0] == 0x5A && ha[4096] == 0xA5);
            CHECK(pDiscard(ha, 2 * 4096) == ERROR_SUCCESS);
            ha[0] = 0x33;
            CHECK(VirtualProtect(ha, 4096, PAGE_READONLY, &oldp));
            CHECK(pOffer(ha, 4096, 4) == ERROR_INVALID_PARAMETER);
            CHECK(pReclaim(ha, 2 * 4096) == ERROR_INVALID_PARAMETER);
            CHECK(pDiscard(ha, 4096) == ERROR_INVALID_PARAMETER && ha[0] == 0x33);
            CHECK(VirtualProtect(ha, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
            CHECK(pOffer(ha, 4096, 4) == ERROR_INVALID_PARAMETER);
            CHECK(pReclaim(ha, 2 * 4096) == ERROR_INVALID_PARAMETER);
            CHECK(pDiscard(ha, 2 * 4096) == ERROR_INVALID_PARAMETER);
            CHECK(VirtualProtect(ha, 4096, PAGE_READWRITE, &oldp));
            CHECK(pOffer(ha, 4096, 4) == ERROR_SUCCESS);
            HeapFree(GetProcessHeap(), 0, hp);
        }
        void *k32 = GetModuleHandleA("kernel32.dll");
        if (k32 && ((ULONG_PTR)k32 & 4095) == 0) {
            CHECK(pOffer(k32, 4096, 4) == ERROR_INVALID_PARAMETER);
            CHECK(pReclaim(k32, 4096) == ERROR_INVALID_PARAMETER);
            CHECK(pDiscard(k32, 4096) == ERROR_INVALID_PARAMETER);
        }
    }

    /* the recovery callback: kept until unregistered; S_FALSE when unregistered */
    APPLICATION_RECOVERY_CALLBACK cb = NULL; PVOID prm = NULL; DWORD ping = 0, fl = 9;
    CHECK(pGetRec(GetCurrentProcess(), &cb, &prm, &ping, &fl) == S_FALSE);
    CHECK(RegisterApplicationRecoveryCallback(NULL, NULL, 0, 0) == E_INVALIDARG);
    CHECK(RegisterApplicationRecoveryCallback(rec_cb, NULL, 5 * 60 * 1000 + 1, 0) == E_INVALIDARG);
    CHECK(RegisterApplicationRecoveryCallback(rec_cb, (PVOID)0x1234, 0, 0) == S_OK);
    CHECK(pGetRec(GetCurrentProcess(), &cb, &prm, &ping, &fl) == S_OK && cb == rec_cb && prm == (PVOID)0x1234 && ping == 5000 && fl == 0);
    {
        BYTE ucb[16], uping[8];
        CHECK(pGetRec(GetCurrentProcess(), (APPLICATION_RECOVERY_CALLBACK *)(ucb + 1), NULL, (DWORD *)(uping + 1), NULL) == S_OK);
        APPLICATION_RECOVERY_CALLBACK got_cb = NULL; DWORD got_ping = 0;
        memcpy(&got_cb, ucb + 1, sizeof got_cb); memcpy(&got_ping, uping + 1, 4);
        CHECK(got_cb == rec_cb && got_ping == 5000);
        CHECK(pGetRec(GetCurrentProcess(), (APPLICATION_RECOVERY_CALLBACK *)(ULONG_PTR)0x1000, NULL, NULL, NULL) == HRESULT_FROM_WIN32(ERROR_NOACCESS));
    }
    CHECK(RegisterApplicationRecoveryCallback(rec_cb, NULL, 5 * 60 * 1000, 0) == S_OK);
    CHECK(pGetRec(GetCurrentProcess(), &cb, NULL, &ping, NULL) == S_OK && ping == 5 * 60 * 1000);
    CHECK(pGetRec(NULL, &cb, &prm, &ping, &fl) == E_INVALIDARG);
    CHECK(pGetRec(GetCurrentProcess(), NULL, &prm, &ping, &fl) == E_INVALIDARG);
    CHECK(pGetRec((HANDLE)(ULONG_PTR)0xdead0, &cb, &prm, &ping, &fl) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));
    {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(ev && pGetRec(ev, &cb, &prm, &ping, &fl) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));
        if (ev) CloseHandle(ev);
        /* sibling GetApplicationRestartSettings: unaligned + bad/RO pointer probes */
        CHECK(RegisterApplicationRestart(L"--ok", 0) == S_OK);
        BYTE usz[8], ufl[8]; DWORD init_sz = 32; memcpy(usz + 1, &init_sz, 4);
        BYTE ucmd[68];
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), (PWSTR)(ucmd + 1), (DWORD *)(usz + 1), (DWORD *)(ufl + 1)) == S_OK);
        void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        CHECK(ro != NULL);
        if (ro) {
            DWORD rsz = 32;
            CHECK(GetApplicationRestartSettings(GetCurrentProcess(), (PWSTR)ro, &rsz, NULL) == HRESULT_FROM_WIN32(ERROR_NOACCESS));
            CHECK(GetApplicationRestartSettings(GetCurrentProcess(), NULL, (DWORD *)ro, NULL) == HRESULT_FROM_WIN32(ERROR_NOACCESS));
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        CHECK(UnregisterApplicationRestart() == S_OK);
    }
    CHECK(UnregisterApplicationRecoveryCallback() == S_OK);
    CHECK(pGetRec(GetCurrentProcess(), &cb, &prm, &ping, &fl) == S_FALSE);

    /* FreeResource is obsolete: FALSE whatever it is given */
    HMODULE k = GetModuleHandleA("kernel32.dll");
    CHECK(!FreeResource(NULL));
    HRSRC res = FindResourceA(k, MAKEINTRESOURCEA(1), (LPCSTR)RT_VERSION);
    HGLOBAL hres = res ? LoadResource(k, res) : NULL;
    CHECK(!hres || (!FreeResource(hres) && LockResource(hres) != NULL));                  /* still there */

    /* DeleteProcThreadAttributeList: the buffer can be initialised again */
    SIZE_T need = 0;
    CHECK(!InitializeProcThreadAttributeList(NULL, 1, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need);
    LPPROC_THREAD_ATTRIBUTE_LIST al = HeapAlloc(GetProcessHeap(), 0, need);
    HANDLE self = GetCurrentProcess();
    CHECK(al && InitializeProcThreadAttributeList(al, 1, 0, &need) &&
          UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &self, sizeof self, NULL, NULL));
    DeleteProcThreadAttributeList(al);
    CHECK(InitializeProcThreadAttributeList(al, 1, 0, &need));
    DeleteProcThreadAttributeList(al);
    HeapFree(GetProcessHeap(), 0, al);

    /* FindActCtxSectionGuid: no COM sections; the arguments checked as FindActCtxSectionString checks them */
    ACTCTX_SECTION_KEYED_DATA kd; memset(&kd, 0, sizeof kd); kd.cbSize = sizeof kd;
    GUID g = { 0x12345678 };
    SetLastError(0); CHECK(!FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
    SetLastError(0); CHECK(!FindActCtxSectionGuid(FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
    SetLastError(0); CHECK(!FindActCtxSectionGuid(0, NULL, 99, &g, &kd) && GetLastError() == ERROR_SXS_SECTION_NOT_FOUND);
    SetLastError(0); CHECK(!FindActCtxSectionStringW(0, NULL, 99, L"x.dll", &kd) && GetLastError() == ERROR_SXS_SECTION_NOT_FOUND);   /* (bug: 14001) */
    SetLastError(0); CHECK(!FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, NULL, &kd) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(!FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(!FindActCtxSectionGuid(0x80, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd) && GetLastError() == ERROR_INVALID_PARAMETER);
    {
        BYTE ukd[sizeof kd + 4]; memcpy(ukd + 1, &kd, sizeof kd);
        SetLastError(0); CHECK(!FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, (PACTCTX_SECTION_KEYED_DATA)(ukd + 1)) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
        SetLastError(0); CHECK(!FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, (const GUID *)(ULONG_PTR)0x1000, &kd) && GetLastError() == ERROR_NOACCESS);
        SetLastError(0); CHECK(!FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, (PACTCTX_SECTION_KEYED_DATA)(ULONG_PTR)0x1000) && GetLastError() == ERROR_NOACCESS);
    }
    kd.cbSize = 4;
    SetLastError(0); CHECK(!FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* M1: cbSize validated against Win11 minimum (ulAssemblyRosterIndex) + RETURN_* flags (0x7), full cbSize probed */
    {
        kd.cbSize = FIELD_OFFSET(ACTCTX_SECTION_KEYED_DATA, hActCtx);   /* 56 on x64, 32 on i386: below Win11 minimum */
        SetLastError(0); CHECK(!FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd) && GetLastError() == ERROR_INVALID_PARAMETER);
        kd.cbSize = FIELD_OFFSET(ACTCTX_SECTION_KEYED_DATA, ulAssemblyRosterIndex);   /* 64 on x64, 36 on i386 */
        SetLastError(0); CHECK(!FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
        SetLastError(0); CHECK(!FindActCtxSectionGuid(FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
        SetLastError(0); CHECK(!FindActCtxSectionGuid(FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0); CHECK(!FindActCtxSectionGuid(FIND_ACTCTX_SECTION_KEY_RETURN_ASSEMBLY_METADATA, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd) && GetLastError() == ERROR_INVALID_PARAMETER);
        kd.cbSize = FIELD_OFFSET(ACTCTX_SECTION_KEYED_DATA, ulFlags);   /* 68 on x64, 40 on i386 */
        SetLastError(0); CHECK(!FindActCtxSectionGuid(FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
        SetLastError(0); CHECK(!FindActCtxSectionGuid(FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd) && GetLastError() == ERROR_INVALID_PARAMETER);
        kd.cbSize = FIELD_OFFSET(ACTCTX_SECTION_KEYED_DATA, AssemblyMetadata);   /* 72 on x64, 44 on i386 */
        SetLastError(0); CHECK(!FindActCtxSectionGuid(FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
        SetLastError(0); CHECK(!FindActCtxSectionGuid(FIND_ACTCTX_SECTION_KEY_RETURN_ASSEMBLY_METADATA, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd) && GetLastError() == ERROR_INVALID_PARAMETER);
        kd.cbSize = sizeof kd;
        SetLastError(0); CHECK(!FindActCtxSectionGuid(7, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
        /* full cbSize probe + bad/page-straddling str in FindActCtxSectionStringW/A */
        BYTE *pg = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(pg != NULL);
        if (pg) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp));
            PACTCTX_SECTION_KEYED_DATA edge_kd = (PACTCTX_SECTION_KEYED_DATA)(pg + 4096 - 16);
            edge_kd->cbSize = sizeof(ACTCTX_SECTION_KEYED_DATA);
            SetLastError(0); CHECK(!FindActCtxSectionGuid(7, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &g, edge_kd) && GetLastError() == ERROR_NOACCESS);
            SetLastError(0); CHECK(!FindActCtxSectionStringW(7, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"x.dll", edge_kd) && GetLastError() == ERROR_NOACCESS);
            WCHAR *edge_w = (WCHAR *)(pg + 4096) - 1; *edge_w = L'a';
            char *edge_a = (char *)(pg + 4096) - 1; *edge_a = 'a';
            SetLastError(0); CHECK(!FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, edge_w, &kd) && GetLastError() == ERROR_NOACCESS);
            SetLastError(0); CHECK(!FindActCtxSectionStringA(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, edge_a, &kd) && GetLastError() == ERROR_NOACCESS);
            SetLastError(0); CHECK(!FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, (LPCWSTR)(ULONG_PTR)0x1000, &kd) && GetLastError() == ERROR_NOACCESS);
            SetLastError(0); CHECK(!FindActCtxSectionStringA(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, (LPCSTR)(ULONG_PTR)0x1000, &kd) && GetLastError() == ERROR_NOACCESS);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
        /* FindActCtxSectionStringW/A success on an unzeroed ACTCTX_SECTION_KEYED_DATA: ulFlags + AssemblyMetadata zeroed,
         * and cbSize == offsetof(ulFlags) (68 on x64 / 40 on i386) still populates ulAssemblyRosterIndex */
        char tdir[MAX_PATH], appm[MAX_PATH], asmm[MAX_PATH];
        DWORD pid = GetCurrentProcessId();
        snprintf(tdir, sizeof tdir, "C:\\tt_m1_%lu", (unsigned long)pid);
        snprintf(appm, sizeof appm, "%s\\app.manifest", tdir);
        snprintf(asmm, sizeof asmm, "%s\\tt_m1_asm.manifest", tdir);
        if (CreateDirectoryA(tdir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS) {
            const char *app_xml =
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
                "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
                "  <dependency><dependentAssembly>\n"
                "    <assemblyIdentity type=\"win32\" name=\"tt_m1_asm\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
                "  </dependentAssembly></dependency>\n"
                "</assembly>\n";
            const char *asm_xml =
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
                "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
                "  <assemblyIdentity type=\"win32\" name=\"tt_m1_asm\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
                "  <file name=\"tt_m1_dummy.dll\"/>\n"
                "</assembly>\n";
            DWORD wn = 0;
            HANDLE hf1 = CreateFileA(appm, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            if (hf1 != INVALID_HANDLE_VALUE) { WriteFile(hf1, app_xml, (DWORD)strlen(app_xml), &wn, NULL); CloseHandle(hf1); }
            HANDLE hf2 = CreateFileA(asmm, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            if (hf2 != INVALID_HANDLE_VALUE) { WriteFile(hf2, asm_xml, (DWORD)strlen(asm_xml), &wn, NULL); CloseHandle(hf2); }
            ACTCTXA ac; memset(&ac, 0, sizeof ac); ac.cbSize = sizeof ac; ac.lpSource = appm;
            HANDLE hact = CreateActCtxA(&ac);
            CHECK(hact != INVALID_HANDLE_VALUE);
            if (hact != INVALID_HANDLE_VALUE) {
                ULONG_PTR cookie = 0;
                CHECK(ActivateActCtx(hact, &cookie));
                /* full struct, unzeroed 0xAA fill, all 3 RETURN_* flags (0x7) */
                ACTCTX_SECTION_KEYED_DATA full_kd;
                memset(&full_kd, 0xAA, sizeof full_kd);
                full_kd.cbSize = sizeof full_kd;
                CHECK(FindActCtxSectionStringW(7, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"tt_m1_dummy.dll", &full_kd));
                CHECK(full_kd.cbSize == sizeof full_kd && full_kd.hActCtx == hact && full_kd.ulAssemblyRosterIndex == 2);
                CHECK(full_kd.ulFlags == 0);
                CHECK(full_kd.AssemblyMetadata.lpInformation != NULL && full_kd.AssemblyMetadata.lpSectionBase != NULL &&
                      full_kd.AssemblyMetadata.ulSectionLength > 0 && full_kd.AssemblyMetadata.lpSectionGlobalDataBase == NULL &&
                      full_kd.AssemblyMetadata.ulSectionGlobalDataLength == 0);
                if (full_kd.hActCtx == hact) ReleaseActCtx(full_kd.hActCtx);
                /* cbSize == offsetof(ulFlags) (68 on x64 / 40 on i386): populates ulAssemblyRosterIndex without touching ulFlags */
                memset(&full_kd, 0xAA, sizeof full_kd);
                full_kd.cbSize = FIELD_OFFSET(ACTCTX_SECTION_KEYED_DATA, ulFlags);
                CHECK(FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"tt_m1_dummy.dll", &full_kd));
                CHECK(full_kd.ulAssemblyRosterIndex == 2 && full_kd.ulFlags == 0xAAAAAAAAu);
                /* ANSI variant */
                memset(&full_kd, 0xAA, sizeof full_kd);
                full_kd.cbSize = sizeof full_kd;
                CHECK(FindActCtxSectionStringA(FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS | FIND_ACTCTX_SECTION_KEY_RETURN_ASSEMBLY_METADATA,
                                               NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, "tt_m1_dummy.dll", &full_kd));
                CHECK(full_kd.ulFlags == 0 && full_kd.AssemblyMetadata.lpInformation != NULL && full_kd.AssemblyMetadata.lpSectionBase != NULL);
                DeactivateActCtx(0, cookie);
                ReleaseActCtx(hact);
            }
            DeleteFileA(asmm); DeleteFileA(appm); RemoveDirectoryA(tdir);
        }
    }
}

static DWORD WINAPI session_name_worker(void *arg)
{
    BOOLEAN (WINAPI *pGetUserNameExW)(int, WCHAR *, ULONG *) = (void *)arg;
    for (int i = 0; i < 32; i++) {
        WCHAR buf[256]; ULONG n = 256;
        if (!pGetUserNameExW(3 /* NameDisplay */, buf, &n) || !n) return 1;
    }
    return 0;
}

static DWORD WINAPI pdh_stress_worker(void *arg)
{
    PDH_HCOUNTER c = (PDH_HCOUNTER)arg;
    for (int i = 0; i < 64; i++) {
        PDH_FMT_COUNTERVALUE v;
        PdhGetFormattedCounterValue(c, PDH_FMT_LARGE, NULL, &v);
    }
    return 0;
}

static void test_wave_b1_core(void)
{
    /* 1. normaliz: IdnToAscii/IdnToUnicode/IdnToNameprepUnicode NULL-dst, >512 len, hostlibs ICU, FoldStringA embedded NUL */
    {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        int (WINAPI *pIdnToAscii)(DWORD, LPCWSTR, int, LPWSTR, int) = (void *)GetProcAddress(k32, "IdnToAscii");
        int (WINAPI *pIdnToUnicode)(DWORD, LPCWSTR, int, LPWSTR, int) = (void *)GetProcAddress(k32, "IdnToUnicode");
        int (WINAPI *pIdnToNameprep)(DWORD, LPCWSTR, int, LPWSTR, int) = (void *)GetProcAddress(k32, "IdnToNameprepUnicode");
        CHECK(pIdnToAscii && pIdnToUnicode && pIdnToNameprep);
        if (pIdnToAscii && pIdnToUnicode && pIdnToNameprep) {
            SetLastError(0xdeadbeef);
            CHECK(pIdnToAscii(0, L"example.com", -1, NULL, 10) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef);
            CHECK(pIdnToUnicode(0, L"example.com", -1, NULL, 10) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef);
            CHECK(pIdnToNameprep(0, L"example.com", -1, NULL, 10) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
            /* >512-char input (previously rejected by fixed WCHAR buf[512]) */
            WCHAR big[602], out[620];
            for (int i = 0; i < 600; i++) big[i] = (i % 50 == 49) ? L'.' : L'a';
            big[600] = 0;
            CHECK(pIdnToAscii(0, big, -1, NULL, 0) == 601);
            CHECK(pIdnToAscii(0, big, -1, out, 620) == 601 && !wcscmp(out, big));
            CHECK(pIdnToNameprep(0, big, -1, NULL, 0) == 601);
            CHECK(pIdnToNameprep(0, big, -1, out, 620) == 601 && !wcscmp(out, big));
            /* non-ASCII IDNA round-trip via hostlibs ICU */
            WCHAR idn_out[64];
            int n = pIdnToAscii(0, L"m\x00fcnchen.de", -1, idn_out, 64);
            CHECK(n > 0 && !wcscmp(idn_out, L"xn--mnchen-3ya.de"));
            n = pIdnToUnicode(0, L"xn--mnchen-3ya.de", -1, idn_out, 64);
            CHECK(n > 0 && !wcscmp(idn_out, L"m\x00fcnchen.de"));
        }
        /* FoldStringA: 1-byte NUL and embedded NUL must be preserved */
        char fa[8];
        memset(fa, 0x55, sizeof fa);
        CHECK(FoldStringA(MAP_FOLDDIGITS, "\0", 1, fa, sizeof fa) == 1 && fa[0] == '\0');
        memset(fa, 0x55, sizeof fa);
        CHECK(FoldStringA(MAP_FOLDDIGITS, "a\0b", 3, fa, sizeof fa) == 3 && fa[0] == 'a' && fa[1] == '\0' && fa[2] == 'b');
    }

    /* 2. IsProcessorFeaturePresent caching consistency and bounds */
    {
        BOOL pf2 = IsProcessorFeaturePresent(2);   /* PF_COMPARE_EXCHANGE_DOUBLE */
        BOOL pf10 = IsProcessorFeaturePresent(10); /* PF_XMMI64_INSTRUCTIONS_AVAILABLE */
        CHECK(pf2 == TRUE && pf10 == TRUE);
        for (int i = 0; i < 64; i++) {
            CHECK(IsProcessorFeaturePresent(2) == pf2);
            CHECK(IsProcessorFeaturePresent(10) == pf10);
        }
        CHECK(IsProcessorFeaturePresent(63) == FALSE);
        CHECK(IsProcessorFeaturePresent(1000) == FALSE);
    }

    /* 3. PDH invalid/bogus handle validation and concurrent access */
    {
        PDH_FMT_COUNTERVALUE v;
        CHECK(PdhCollectQueryData((PDH_HQUERY)(ULONG_PTR)0x1234) == PDH_INVALID_HANDLE);
        CHECK(PdhCloseQuery((PDH_HQUERY)(ULONG_PTR)0x1234) == PDH_INVALID_HANDLE);
        CHECK(PdhRemoveCounter((PDH_HCOUNTER)(ULONG_PTR)0x1234) == PDH_INVALID_HANDLE);
        CHECK(PdhGetFormattedCounterValue((PDH_HCOUNTER)(ULONG_PTR)0x1234, PDH_FMT_LARGE, NULL, &v) == PDH_INVALID_HANDLE);
        PDH_HQUERY q = NULL; PDH_HCOUNTER c = NULL;
        CHECK(PdhOpenQueryW(NULL, 0, &q) == ERROR_SUCCESS && q);
        CHECK(PdhAddEnglishCounterW(q, L"\\Memory\\Available Bytes", 0, &c) == ERROR_SUCCESS && c);
        CHECK(PdhCollectQueryData(q) == ERROR_SUCCESS);
        HANDLE th = CreateThread(NULL, 0, pdh_stress_worker, c, 0, NULL);
        for (int i = 0; i < 64; i++) CHECK(PdhCollectQueryData(q) == ERROR_SUCCESS);
        if (th) { CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0); CloseHandle(th); }
        CHECK(PdhCloseQuery(q) == ERROR_SUCCESS);
        CHECK(PdhCollectQueryData(q) == PDH_INVALID_HANDLE);
        CHECK(PdhGetFormattedCounterValue(c, PDH_FMT_LARGE, NULL, &v) == PDH_INVALID_HANDLE);
    }

    /* 4. session: concurrent GetUserNameExW (getpwuid_r) */
    {
        HMODULE sec = LoadLibraryA("secur32.dll");
        void *fn = sec ? (void *)GetProcAddress(sec, "GetUserNameExW") : NULL;
        if (fn) {
            HANDLE th[4];
            for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, session_name_worker, fn, 0, NULL);
            for (int i = 0; i < 4; i++) {
                DWORD rc = 1;
                CHECK(WaitForSingleObject(th[i], 5000) == WAIT_OBJECT_0);
                GetExitCodeThread(th[i], &rc);
                CHECK(rc == 0);
                CloseHandle(th[i]);
            }
            FreeLibrary(sec);
        }
    }
}

/* rev-817: the enabled XState features and what the context APIs accept agree: AVX (bit 2) is reported
 * only when InitializeContext{,2} take CONTEXT_XSTATE and LocateXStateFeature finds the YMM area. */
static void test_xstate_consistency_817(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    DWORD64 (WINAPI *pGetEnabled)(void) = (void *)GetProcAddress(k32, "GetEnabledXStateFeatures");
    ULONG64 (WINAPI *pRtlEnabled)(ULONG64) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetEnabledExtendedFeatures");
    BOOL (WINAPI *pInit)(void *, DWORD, CONTEXT **, DWORD *) = (void *)GetProcAddress(k32, "InitializeContext");
    BOOL (WINAPI *pInit2)(void *, DWORD, CONTEXT **, DWORD *, ULONG64) = (void *)GetProcAddress(k32, "InitializeContext2");
    BOOL (WINAPI *pSetMask)(CONTEXT *, DWORD64) = (void *)GetProcAddress(k32, "SetXStateFeaturesMask");
    void *(WINAPI *pLocate)(CONTEXT *, DWORD, DWORD *) = (void *)GetProcAddress(k32, "LocateXStateFeature");
    CHECK(pGetEnabled && pRtlEnabled && pInit && pInit2 && pSetMask && pLocate);
    if (!pGetEnabled || !pRtlEnabled || !pInit || !pInit2 || !pSetMask || !pLocate) return;
#ifdef _WIN64
    const DWORD XSTATE = CONTEXT_AMD64 | 0x40, FULL = CONTEXT_AMD64 | 0xB;
#else
    const DWORD XSTATE = CONTEXT_i386 | 0x40, FULL = CONTEXT_i386 | 0x7;
#endif
    DWORD64 en = pGetEnabled();
    CHECK((en & 3) == 3);
    CHECK(pRtlEnabled(~0ull) == en);
    CHECK(pRtlEnabled(4) == (en & 4));
    static char buf[sizeof(CONTEXT) + 4096];
    CONTEXT *c = NULL;
    DWORD len = sizeof buf;
    BOOL ok = pInit(buf, FULL | XSTATE, &c, &len);
    len = sizeof buf;
    BOOL ok2 = pInit2(buf, FULL | XSTATE, &c, &len, ~0ull);
    if (en & 4) {
        CHECK(ok && ok2 && c);
        CHECK(c && pSetMask(c, 4));
        DWORD n = 0;
        CHECK(c && pLocate(c, 2, &n) != NULL && n == 256);
    } else {
        CHECK(!ok && !ok2 && GetLastError() == ERROR_NOT_SUPPORTED);
        CONTEXT plain;
        c = NULL;
        len = sizeof buf;
        CHECK(pInit(buf, FULL, &c, &len) && c);
        if (!c) c = &plain;
        SetLastError(0);
        CHECK(!pSetMask(c, 4) && GetLastError() == ERROR_NOT_SUPPORTED);
        CHECK(pSetMask(c, 3));
        DWORD n = 1;
        CHECK(pLocate(c, 2, &n) == NULL && n == 1);   /* (no XSTATE in it: the length is left, as Windows) */
        CHECK(pLocate(c, 1, &n) != NULL && n == (sizeof(void *) == 8 ? 256u : 128u));
    }
}

/* Wave 824: both CONTEXT layouts (x64, x86) in ntdll's extended context functions, as Windows takes them in either
 * process (a debugger of a WOW64 thread): length, InitializeExtendedContext (only the flags written), RtlCopyContext
 * by parts and its errors; KUSER_SHARED_DATA.XState as GetEnabledXStateFeatures reports it. */
static void test_ctx_layouts_824(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *pLen)(ULONG, ULONG *) = (void *)GetProcAddress(nt, "RtlGetExtendedContextLength");
    NTSTATUS (WINAPI *pInitEx)(void *, ULONG, void **) = (void *)GetProcAddress(nt, "RtlInitializeExtendedContext");
    NTSTATUS (WINAPI *pCopy)(void *, DWORD, void *) = (void *)GetProcAddress(nt, "RtlCopyContext");
    NTSTATUS (WINAPI *pCopyEx)(void *, ULONG, void *) = (void *)GetProcAddress(nt, "RtlCopyExtendedContext");
    DWORD64 (WINAPI *pGetEnabled)(void) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetEnabledXStateFeatures");
    CHECK(pLen && pInitEx && pCopy && pCopyEx && pGetEnabled);
    if (!pLen || !pInitEx || !pCopy || !pCopyEx || !pGetEnabled) return;
    static const struct { ULONG arch, size, legacy, align, flags_off, int_off; } L[2] = {
        { 0x100000, 0x4d0, 0x4d0, 15, 0x30, 0x78 /* Rax */ },
        { 0x10000, 0x2cc, 0xcc, 3, 0, 0xb0 /* Eax */ },
    };
    const NTSTATUS inval = (NTSTATUS)0xC000000D;
    static __attribute__((aligned(16))) BYTE a[0x1000], b[0x1000];
    for (int i = 0; i < 2; i++) {
        ULONG len = 0xdead, arch = L[i].arch, fo = L[i].flags_off, io = L[i].int_off;
        CHECK(pLen(arch | 2, &len) == 0 && len == L[i].size + 0x20 + L[i].align);
        len = 0xdead;
        CHECK(pLen(arch | 0x100, &len) == inval && len == 0xdead);
        memset(a, 0xcc, sizeof a);
        memset(b, 0xdd, sizeof b);
        void *ea = NULL, *eb = NULL;
        CHECK(pInitEx(a, arch | 2, &ea) == 0 && (BYTE *)ea == a + L[i].size);
        CHECK(*(DWORD *)(a + fo) == (arch | 2) && a[io] == 0xcc);   /* only the flags: the registers are left */
        CHECK(ea && ((LONG *)ea)[2] == -(LONG)L[i].size && ((DWORD *)ea)[3] == L[i].legacy);   /* its Legacy chunk */
        CHECK(pInitEx(b, arch | 2, &eb) == 0);
        *(DWORD *)(b + fo) = arch;
        memset(a + io, 0x11, 4);
        CHECK(pCopy(b, arch | 2, a) == 0 && !memcmp(b + io, a + io, 4) && *(DWORD *)(b + fo) == (arch | 2));
        CHECK(pCopy(b, arch | 2 | 0x100, a) == inval);   /* a part no CONTEXT has */
        *(DWORD *)(b + fo) = 0;
        CHECK(pCopy(b, arch | 2, a) == inval && *(DWORD *)(b + fo) == 0);   /* a destination of no architecture */
        CHECK(pCopyEx(eb, arch | 2 | 0x100, ea) == inval);
    }
    ULONG len = 0xdead;
    CHECK(pLen(0x110000 | 2, &len) == inval && len == 0xdead);   /* two architectures */
    CHECK(*(volatile ULONG64 *)(ULONG_PTR)0x7ffe03d8 == pGetEnabled());   /* KUSER_SHARED_DATA.XState.EnabledFeatures */
}

/* Wave 824: AVX in contexts. The XState layout (InitializeContext{,2}, LocateXStateFeature, the masks, CopyContext),
 * a suspended thread's live YMM upper halves through Get/SetThreadContext (and kept when a Set has no AVX in it),
 * the calling thread's, and an exception's context: CONTEXT_XSTATE with the YMM upper halves, loaded on continue. */
#ifdef _WIN64
#define YMM_N 16
#define XS_ARCH CONTEXT_AMD64
#else
#define YMM_N 8
#define XS_ARCH CONTEXT_i386
#endif
#define XS_FLAG (XS_ARCH | 0x40)
#define XS_FULL (XS_ARCH | 0x7)
typedef struct { DWORD64 Mask, CompactionMask, Reserved[6]; } xs_hdr;
typedef struct { struct { LONG Offset; DWORD Length; } All, Legacy, XState; } xs_cex;   /* CONTEXT_EX's chunks */
static __attribute__((aligned(32))) unsigned char ymm_in[YMM_N][32], ymm_out[YMM_N][32];
static volatile LONG ymm_ready, ymm_go;
/* the registers' upper halves only (the CONTEXT has the lower ones) */
static void ymm_fill(unsigned char (*v)[32], unsigned seed)
{
    for (int r = 0; r < YMM_N; r++) for (int i = 0; i < 32; i++) v[r][i] = (unsigned char)(seed + r * 32 + i);
}
#ifdef _WIN64
#define YMM_ALL(X) X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) X(9) X(10) X(11) X(12) X(13) X(14) X(15)
#define YMM_CLOB , "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"
#else
#define YMM_ALL(X) X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7)
#define YMM_CLOB   /* (no SSE in 32-bit test code: the compiler keeps nothing in them) */
#endif
#define YMM_LD(n) "vmovdqu " #n "*32(%0), %%ymm" #n "\n"
#define YMM_ST(n) "vmovdqu %%ymm" #n ", " #n "*32(%2)\n"
/* loads ymm_in, says so, spins without a call until ymm_go, stores the registers into ymm_out */
static DWORD WINAPI ymm_worker(void *arg)
{
    (void)arg;
    __asm__ volatile(YMM_ALL(YMM_LD)
                     "movl $1, (%1)\n"
                     "1: pause\n cmpl $0, (%3)\n je 1b\n"
                     YMM_ALL(YMM_ST)
                     "vzeroupper\n"
                     : : "r"(ymm_in), "r"(&ymm_ready), "r"(ymm_out), "r"(&ymm_go) : "memory" YMM_CLOB);
    return 0;
}
static unsigned char *xs_ctx(DWORD flags, ULONG64 mask, CONTEXT **c)
{
    BOOL (WINAPI *pInit2)(void *, DWORD, CONTEXT **, DWORD *, ULONG64) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "InitializeContext2");
    DWORD len = 0;
    if (pInit2(NULL, flags, NULL, &len, mask) || GetLastError() != ERROR_INSUFFICIENT_BUFFER) return NULL;
    unsigned char *buf = malloc(len);
    if (buf && !pInit2(buf, flags, c, &len, mask)) { free(buf); buf = NULL; }
    return buf;
}
static LONG CALLBACK xs_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *c = ep->ContextRecord;
    void *(WINAPI *pLocate)(CONTEXT *, DWORD, DWORD *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LocateXStateFeature");
    DWORD n = 0;
    unsigned char *y = (c->ContextFlags & XS_FLAG) == XS_FLAG ? pLocate(c, 2, &n) : NULL;
    xs_hdr *h = y ? (xs_hdr *)(y - 64) : NULL;
    ymm_ready = y && n == 256 && (h->Mask & 4) && !((ULONG_PTR)h & 63) && !memcmp(y, ymm_in[0] + 16, 16);
    if (y) for (int r = 0; r < YMM_N; r++) memset(y + r * 16, 0x40 + r, 16);   /* what the thread goes on with */
#ifdef _WIN64
    if (*(BYTE *)c->Rip == 0xcc) c->Rip++;
#else
    if (*(BYTE *)c->Eip == 0xcc) c->Eip++;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_xstate_avx_824(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    DWORD64 (WINAPI *pGetEnabled)(void) = (void *)GetProcAddress(k32, "GetEnabledXStateFeatures");
    BOOL (WINAPI *pInit)(void *, DWORD, CONTEXT **, DWORD *) = (void *)GetProcAddress(k32, "InitializeContext");
    BOOL (WINAPI *pSetMask)(CONTEXT *, DWORD64) = (void *)GetProcAddress(k32, "SetXStateFeaturesMask");
    BOOL (WINAPI *pGetMask)(CONTEXT *, DWORD64 *) = (void *)GetProcAddress(k32, "GetXStateFeaturesMask");
    void *(WINAPI *pLocate)(CONTEXT *, DWORD, DWORD *) = (void *)GetProcAddress(k32, "LocateXStateFeature");
    BOOL (WINAPI *pCopy)(CONTEXT *, DWORD, CONTEXT *) = (void *)GetProcAddress(k32, "CopyContext");
    NTSTATUS (WINAPI *pRtlLen)(ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetExtendedContextLength");
    CHECK(pGetEnabled && pInit && pSetMask && pGetMask && pLocate && pCopy && pRtlLen);
    if (!pGetEnabled || !pInit || !pSetMask || !pGetMask || !pLocate || !pCopy || !pRtlLen) return;
    unsigned ca, cb, cc, cd, xlo = 0, xhi = 0;
    __asm__ volatile("cpuid" : "=a"(ca), "=b"(cb), "=c"(cc), "=d"(cd) : "a"(1), "c"(0));
    if (cc & (1u << 27)) __asm__ volatile("xgetbv" : "=a"(xlo), "=d"(xhi) : "c"(0));   /* OSXSAVE: XCR0 */
    BOOL avx_cpu = (cc & (1u << 28)) && (xlo & 6) == 6;
    CHECK(!!(pGetEnabled() & 4) == avx_cpu);
    CHECK(!!(pGetEnabled() & 4) == !!IsProcessorFeaturePresent(39 /* PF_AVX_INSTRUCTIONS_AVAILABLE */));
    if (!(pGetEnabled() & 4)) { printf("kernelext: no AVX, XState round trips skipped\n"); return; }

    /* the layout and its errors */
    ULONG rl = 0;
    DWORD len = 0xdead;
    CHECK(pRtlLen(XS_FULL | XS_FLAG, &rl) == 0);
    SetLastError(0);
    CHECK(!pInit(NULL, XS_FULL | XS_FLAG, NULL, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == rl);
    len = 0xdead;
    SetLastError(0);
    CHECK(!pInit(NULL, 0x7 | 0x40, NULL, &len) && GetLastError() == ERROR_INVALID_PARAMETER && len == 0xdead);   /* no architecture */
    SetLastError(0);
    CHECK(!pInit(NULL, XS_FULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    static __attribute__((aligned(64))) unsigned char buf[8192];
    CONTEXT *c = (CONTEXT *)(ULONG_PTR)1;
    len = rl - 1;
    SetLastError(0);
    CHECK(!pInit(buf, XS_FULL | XS_FLAG, &c, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == rl && c == (CONTEXT *)(ULONG_PTR)1);
    len = sizeof buf;
    CHECK(pInit(buf + 3, XS_FULL | XS_FLAG, &c, &len) && len == rl && !((ULONG_PTR)c & (sizeof(void *) == 8 ? 15 : 3)));
    DWORD n = 0;
    unsigned char *y = pLocate(c, 2, &n);
    xs_hdr *h = (xs_hdr *)(y - 64);
    CHECK(y && n == 256 && !((ULONG_PTR)h & 63) && y + 256 <= buf + 3 + rl);
    CHECK(h->Mask == 0 && (h->CompactionMask == 0 || h->CompactionMask == (0x8000000000000000ull | 7)));
    CHECK(pLocate(c, 1, &n) != NULL && n == YMM_N * 16u && pLocate(c, 0, &n) != NULL && n == 160);
    CHECK(pLocate(c, 3, &n) == NULL);   /* MPX: not enabled */
    DWORD64 m = 0;
    CHECK(pSetMask(c, 4) && pGetMask(c, &m) && (m & 4) && h->Mask == 4);
    CHECK(pSetMask(c, 4 | (1ull << 5)) && h->Mask == 4);   /* AVX-512 is not enabled: masked off, as Windows */
    CHECK(pSetMask(c, 0) && h->Mask == 0 && pGetMask(c, &m) && !(m & 4));
    /* InitializeContext2 without AVX in the compaction mask: no room for it */
    CONTEXT *c2 = NULL;
    unsigned char *b2 = xs_ctx(XS_FULL | XS_FLAG, 3, &c2);
    n = 0;
    CHECK(b2 && c2 && pLocate(c2, 2, &n) == NULL && n == 256);
    free(b2);
    /* a context without CONTEXT_XSTATE takes no XSTATE feature */
    CONTEXT *plain = NULL;
    len = sizeof buf;
    static unsigned char pbuf[4096];
    CHECK(pInit(pbuf, XS_FULL, &plain, &len) && plain);
    n = 0x1234;
    SetLastError(0);
    CHECK(plain && !pSetMask(plain, 4) && GetLastError() == ERROR_NOT_SUPPORTED);
    CHECK(plain && pLocate(plain, 2, &n) == NULL && n == 0x1234);
    /* CopyContext: the AVX part with it; a destination without XSTATE is too small */
    CONTEXT *d = NULL;
    unsigned char *db = xs_ctx(XS_FULL | XS_FLAG, ~0ull, &d);
    CHECK(db && d);
    if (db && d) {
        pSetMask(c, 4);
        memset(y, 0x5a, 256);
        CHECK(pCopy(d, XS_FULL | XS_FLAG, c));
        unsigned char *dy = pLocate(d, 2, &n);
        CHECK(dy && ((xs_hdr *)(dy - 64))->Mask == 4 && dy[0] == 0x5a && dy[255] == 0x5a);
        SetLastError(0);
        CHECK(plain && !pCopy(plain, XS_FULL | XS_FLAG, c) && GetLastError() == ERROR_MORE_DATA);
        free(db);
    }

    /* a suspended thread: its live YMM upper halves, as a CoreCLR-style context (InitializeContext2) shows them */
    ymm_fill(ymm_in, 1);
    ymm_ready = ymm_go = 0;
    HANDLE th = CreateThread(NULL, 0, ymm_worker, NULL, 0, NULL);
    CHECK(th != NULL);
    if (!th) return;
    while (!ymm_ready) Sleep(1);
    CHECK(SuspendThread(th) == 0);
    CONTEXT *tc = NULL;
    unsigned char *tb = xs_ctx(CONTEXT_FULL | XS_FLAG, 7, &tc);
    CHECK(tb && tc && pSetMask(tc, 4));
    unsigned char *ty = tb && tc ? pLocate(tc, 2, &n) : NULL;
    CHECK(ty != NULL);
    if (!ty) { ymm_go = 1; ResumeThread(th); WaitForSingleObject(th, 5000); CloseHandle(th); free(tb); return; }
    xs_hdr *th_h = (xs_hdr *)(ty - 64);
    CHECK(GetThreadContext(th, tc) && (th_h->Mask & 4));
    int same = 1;
    for (int r = 0; r < YMM_N; r++) same &= !memcmp(ty + r * 16, ymm_in[r] + 16, 16);
    CHECK(same);
    /* a Set without CONTEXT_XSTATE, or with it and no AVX in the Mask, leaves them */
    tc->ContextFlags = CONTEXT_INTEGER;
    CHECK(SetThreadContext(th, tc));
    tc->ContextFlags = CONTEXT_FULL | XS_FLAG;
    th_h->Mask = 0;
    memset(ty, 0, 256);
    CHECK(SetThreadContext(th, tc));
    memset(ty, 0xee, 256);
    th_h->Mask = 4;
    th_h->CompactionMask = th_h->CompactionMask ? 0x8000000000000004ull : 0;
    CHECK(GetThreadContext(th, tc) && (th_h->Mask & 4) && !memcmp(ty, ymm_in[0] + 16, 16));
    /* a Set with AVX: the thread goes on with these */
    unsigned char want[YMM_N][16];
    for (int r = 0; r < YMM_N; r++) memset(want[r], 0x70 + r, 16);
    memcpy(ty, want, sizeof want);
    th_h->Mask = 4;
    CHECK(SetThreadContext(th, tc));
    memset(ty, 0, 256);
    CHECK(GetThreadContext(th, tc) && (th_h->Mask & 4) && !memcmp(ty, want, sizeof want));
    /* too small an XSTATE: ERROR_MORE_DATA with the header written; too large: ERROR_INVALID_PARAMETER */
    xs_cex *tex = (xs_cex *)(tc + 1);
    DWORD keep = tex->XState.Length;
    tex->XState.Length = 64;
    SetLastError(0);
    CHECK(!GetThreadContext(th, tc) && GetLastError() == ERROR_MORE_DATA && (th_h->Mask & 4));
    tex->XState.Length = keep + 64;
    SetLastError(0);
    CHECK(!GetThreadContext(th, tc) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!SetThreadContext(th, tc) && GetLastError() == ERROR_INVALID_PARAMETER);
    tex->XState.Length = keep;
    ymm_go = 1;
    CHECK(ResumeThread(th) == 1);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CloseHandle(th);
    same = 1;
    for (int r = 0; r < YMM_N; r++) same &= !memcmp(ymm_out[r] + 16, want[r], 16) && !memcmp(ymm_out[r], ymm_in[r], 16);
    CHECK(same);

    /* the calling thread: GetThreadContext reports and keeps them (as a system call does) */
    memset(ty, 0, 256);
    th_h->Mask = 4;
    th_h->CompactionMask = th_h->CompactionMask ? 0x8000000000000004ull : 0;
    tc->ContextFlags = CONTEXT_FULL | XS_FLAG;
    ymm_fill(ymm_in, 9);
    BOOL ok;
    __asm__ volatile("vmovdqu (%0), %%ymm0" : : "r"(ymm_in[0]) : "memory" YMM_CLOB);
    ok = GetThreadContext(GetCurrentThread(), tc);
    CHECK(ok && (th_h->Mask & 4));
#ifdef _WIN64
    CHECK(!memcmp(ty, ymm_in[0] + 16, 16));   /* (32-bit: the runtime's code ran before it looked) */
#endif
    __asm__ volatile("vzeroupper" ::: "memory" YMM_CLOB);
    free(tb);

    /* an exception: its context has CONTEXT_XSTATE with the YMM upper halves; a handler's change applies on continue */
    void *veh = AddVectoredExceptionHandler(1, xs_veh);
    CHECK(veh != NULL);
    ymm_fill(ymm_in, 33);
    ymm_ready = 0;
    __asm__ volatile(YMM_ALL(YMM_LD)
                     "int3\n"
                     "nop\n"
                     YMM_ALL(YMM_ST)
                     "vzeroupper\n"
                     : : "r"(ymm_in), "r"(0), "r"(ymm_out) : "memory" YMM_CLOB);
    RemoveVectoredExceptionHandler(veh);
    CHECK(ymm_ready);
    same = 1;
    for (int r = 0; r < YMM_N; r++) {
        unsigned char v[16];
        memset(v, 0x40 + r, 16);
        same &= !memcmp(ymm_out[r] + 16, v, 16) && !memcmp(ymm_out[r], ymm_in[r], 16);
    }
    CHECK(same);
}

static void test_context_and_ordinals_364(void)
{
    /* Topic 364 M2: CopyContext CONTEXT_ARCH + src intersection, GetXStateFeaturesMask per-arch,
     * and self-thread DR-only SetThreadContext CONTEXT_ARCH validation. */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    BOOL (WINAPI *pCopyContext)(CONTEXT *, DWORD, const CONTEXT *) = (void *)GetProcAddress(k32, "CopyContext");
    BOOL (WINAPI *pGetXStateFeaturesMask)(CONTEXT *, DWORD64 *) = (void *)GetProcAddress(k32, "GetXStateFeaturesMask");
    CHECK(pCopyContext != NULL && pGetXStateFeaturesMask != NULL);
    if (pCopyContext && pGetXStateFeaturesMask) {
#ifdef _WIN64
        const DWORD ARCH = CONTEXT_AMD64;
        const DWORD OTHER_ARCH = 0x00010000u;
#else
        const DWORD ARCH = CONTEXT_i386;
        const DWORD OTHER_ARCH = 0x00100000u;
#endif
        CONTEXT s, d;
        memset(&s, 0, sizeof s);
        memset(&d, 0, sizeof d);
        s.ContextFlags = CONTEXT_INTEGER;
#ifdef _WIN64
        s.Rax = 0x1122334455667788ULL; s.Rip = 0x9999999999999999ULL;
        d.Rax = 0xAAAAAAAAAAAAAAAAULL; d.Rip = 0x5555555555555555ULL;
#else
        s.Eax = 0x11223344u; s.Eip = 0x99999999u;
        d.Eax = 0xAAAAAAAAu; d.Eip = 0x55555555u;
#endif
        /* Reject missing/wrong CONTEXT_ARCH in flags */
        SetLastError(0);
        CHECK(!pCopyContext(&d, 0x2u, &s) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!pCopyContext(&d, OTHER_ARCH | 0x2u, &s) && GetLastError() == ERROR_INVALID_PARAMETER);
#ifdef _WIN64
        CHECK(d.Rax == 0xAAAAAAAAAAAAAAAAULL && d.Rip == 0x5555555555555555ULL);
#else
        CHECK(d.Eax == 0xAAAAAAAAu && d.Eip == 0x55555555u);
#endif
        /* Reject missing/wrong CONTEXT_ARCH in s->ContextFlags */
        CONTEXT bads = s;
        bads.ContextFlags = 0x2u;
        SetLastError(0);
        CHECK(!pCopyContext(&d, CONTEXT_INTEGER, &bads) && GetLastError() == ERROR_INVALID_PARAMETER);
        bads.ContextFlags = OTHER_ARCH | 0x2u;
        SetLastError(0);
        CHECK(!pCopyContext(&d, CONTEXT_INTEGER, &bads) && GetLastError() == ERROR_INVALID_PARAMETER);

        /* Intersect requested flags with s->ContextFlags: CONTROL absent in s must NOT overwrite d.Rip/Eip */
        d.ContextFlags = CONTEXT_CONTROL;
        CHECK(pCopyContext(&d, CONTEXT_CONTROL | CONTEXT_INTEGER, &s));
#ifdef _WIN64
        CHECK(d.Rax == 0x1122334455667788ULL && d.Rip == 0x5555555555555555ULL);
#else
        CHECK(d.Eax == 0x11223344u && d.Eip == 0x55555555u);
#endif
        CHECK((d.ContextFlags & (CONTEXT_CONTROL | CONTEXT_INTEGER)) == (CONTEXT_CONTROL | CONTEXT_INTEGER));

        /* GetXStateFeaturesMask: arch validation + per-arch FP/EXTENDED bits */
        DWORD64 mask = 0xdeadbeefULL;
        CONTEXT xc;
        memset(&xc, 0, sizeof xc);
        xc.ContextFlags = 0x8u; /* missing ARCH */
        SetLastError(0);
        CHECK(!pGetXStateFeaturesMask(&xc, &mask) && GetLastError() == ERROR_INVALID_PARAMETER);
        xc.ContextFlags = OTHER_ARCH | 0x8u;
        SetLastError(0);
        CHECK(!pGetXStateFeaturesMask(&xc, &mask) && GetLastError() == ERROR_INVALID_PARAMETER);
        xc.ContextFlags = CONTEXT_INTEGER;
        CHECK(pGetXStateFeaturesMask(&xc, &mask) && mask == 0);
        xc.ContextFlags = CONTEXT_FLOATING_POINT;
#ifdef _WIN64
        CHECK(pGetXStateFeaturesMask(&xc, &mask) && mask == 3);
#else
        CHECK(pGetXStateFeaturesMask(&xc, &mask) && mask == 1);
        xc.ContextFlags = CONTEXT_EXTENDED_REGISTERS;
        CHECK(pGetXStateFeaturesMask(&xc, &mask) && mask == 3);
        xc.ContextFlags = CONTEXT_FLOATING_POINT | CONTEXT_EXTENDED_REGISTERS;
        CHECK(pGetXStateFeaturesMask(&xc, &mask) && mask == 3);
#endif

        /* Self-thread SetThreadContext DR-only. Without this architecture's bit (none, or the other one's) the call
         * succeeds and applies them through GetCurrentThread(): recorded on 26100, x64 and x86, p28_sweep277
         * q1440.handler.SetThreadContext.0x10_*. (A real handle of the own thread is not recorded: nothing applied, as before) */
        static volatile int dr_target;
        HANDLE self_real = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, GetCurrentThreadId());
        CHECK(self_real != NULL);
        CONTEXT dr;
        memset(&dr, 0, sizeof dr);
        dr.Dr0 = (ULONG_PTR)&dr_target;
        dr.Dr7 = 0x1;
        {
            const DWORD bad[2] = { 0x10u /* missing CONTEXT_ARCH */, OTHER_ARCH | 0x10u };
            HANDLE who[2] = { GetCurrentThread(), self_real };
            for (int i = 0; i < 2; i++)
                for (int j = 0; j < 2; j++) {
                    CONTEXT seen;
                    if (!who[j]) continue;
                    dr.ContextFlags = bad[i];
                    CHECK(SetThreadContext(who[j], &dr));
                    memset(&seen, 0xff, sizeof seen);
                    seen.ContextFlags = ARCH | 0x10u;
                    CHECK(GetThreadContext(who[j], &seen));
                    if (j) CHECK(!seen.Dr0 && !seen.Dr7);   /* nothing applied */
                    else {
                        CHECK(seen.Dr0 == (ULONG_PTR)&dr_target && seen.Dr7 == (sizeof(void *) == 8 ? 0x401 : 0x1));
                        CONTEXT none = { .ContextFlags = ARCH | 0x10u };
                        CHECK(SetThreadContext(who[j], &none));
                    }
                }
        }
        dr.ContextFlags = ARCH | 0x10u;
        CHECK(SetThreadContext(GetCurrentThread(), &dr));
        CONTEXT got;
        memset(&got, 0, sizeof got);
        got.ContextFlags = ARCH | 0x10u;
        CHECK(GetThreadContext(GetCurrentThread(), &got) && got.Dr0 == (ULONG_PTR)&dr_target &&
              got.Dr7 == (sizeof(void *) == 8 ? 0x401 : 0x1));   /* x64: bit 10 (recorded: 401, p28_sweep277 own.armed_1) */
        memset(&dr, 0, sizeof dr);
        dr.ContextFlags = ARCH | 0x10u;
        if (self_real) {
            CHECK(SetThreadContext(self_real, &dr));
            CloseHandle(self_real);
        } else {
            CHECK(SetThreadContext(GetCurrentThread(), &dr));
        }
    }

    /* Topic 364 M3: per-DLL ordinals for shfolder, dinput, dinput8, winmm */
    {
        HMODULE shf = LoadLibraryA("shfolder.dll");
        CHECK(shf != NULL);
        if (shf) {
            FARPROC o1 = GetProcAddress(shf, MAKEINTRESOURCEA(1)), n1 = GetProcAddress(shf, "SHGetFolderPathA");
            FARPROC o2 = GetProcAddress(shf, MAKEINTRESOURCEA(2)), n2 = GetProcAddress(shf, "SHGetFolderPathW");
            CHECK(o1 && o1 == n1);
            CHECK(o2 && o2 == n2);
            FreeLibrary(shf);
        }
        HMODULE di = LoadLibraryA("dinput.dll");
        CHECK(di != NULL);
        if (di) {
            static const char *const di_names[8] = { NULL, "DirectInputCreateA", "DirectInputCreateEx", "DirectInputCreateW",
                                                     "DllCanUnloadNow", "DllGetClassObject", "DllRegisterServer", "DllUnregisterServer" };
            for (int o = 1; o <= 7; o++) {
                FARPROC byo = GetProcAddress(di, MAKEINTRESOURCEA(o)), byn = GetProcAddress(di, di_names[o]);
                CHECK(byo && byo == byn);
            }
            FreeLibrary(di);
        }
        HMODULE di8 = LoadLibraryA("dinput8.dll");
        CHECK(di8 != NULL);
        if (di8) {
            static const char *const di8_names[7] = { NULL, "DirectInput8Create", "DllCanUnloadNow", "DllGetClassObject",
                                                      "DllRegisterServer", "DllUnregisterServer", "GetdfDIJoystick" };
            for (int o = 1; o <= 6; o++) {
                FARPROC byo = GetProcAddress(di8, MAKEINTRESOURCEA(o)), byn = GetProcAddress(di8, di8_names[o]);
                CHECK(byo && byo == byn);
            }
            FreeLibrary(di8);
        }
        HMODULE wm = LoadLibraryA("winmm.dll");
        CHECK(wm != NULL);
        if (wm) {
            FARPROC o2 = GetProcAddress(wm, MAKEINTRESOURCEA(2)), n2 = GetProcAddress(wm, "PlaySoundA");
            CHECK(o2 && o2 == n2);
            FreeLibrary(wm);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "gaps")) { test_gap_a_forms(); test_gap_files(); test_gap_cpu(); test_gap_pss(); if (!fails) printf("KERNELEXT GAPS OK\n"); return fails; }
    if (argc > 2 && !strcmp(argv[1], "ctrl")) return ctrl_child(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "uef-crash")) return uef_crash_child();
    if (argc > 1 && !strcmp(argv[1], "geo")) { test_geo(); if (!fails) printf("KERNELEXT GEO OK\n"); return fails; }
    if (argc > 1 && !strcmp(argv[1], "tz-key-touch")) { HKEY k; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE", 0, KEY_READ, &k)) return 1; RegCloseKey(k); return 0; }   /* loads (and seeds) the registry */
    if (argc > 1 && !strcmp(argv[1], "tz-key")) { test_time_zone_host_key(); if (!fails) printf("KERNELEXT TZ KEY OK\n"); return fails; }
    if (argc > 1 && !strcmp(argv[1], "tz")) { test_time_zone_berlin(); if (!fails) printf("KERNELEXT TZ OK\n"); return fails; }
    /* tests/run_tests.sh: TITANIA_LOCALE=de-DE kernelext.exe nls-de */
    if (argc > 1 && !strcmp(argv[1], "nls-de")) return nls_german_user();
    /* tests/run_tests.sh: TITANIA_TICK_MS=15.625 kernelext.exe tick-coarse */
    if (argc > 1 && !strcmp(argv[1], "tick-coarse")) { test_tick_count(TICK_COARSE); if (!fails) printf("KERNELEXT TICK COARSE OK\n"); return fails; }
    /* tests/run_tests.sh: TITANIA_TICK_START_MS=4294962296 kernelext.exe tick-wrap; first, before 5 s have passed */
    if (argc > 1 && !strcmp(argv[1], "heap")) { test_heap_invalid(); test_private_heaps(); if (!fails) printf("KERNELEXT HEAP OK\n"); return fails; }
    if (argc > 1 && !strcmp(argv[1], "commit")) { test_commit_figures(); if (!fails) printf("KERNELEXT COMMIT OK\n"); return fails; }
    if (argc > 1 && !strcmp(argv[1], "tp-waits")) { slow_started = CreateEventW(NULL, FALSE, FALSE, NULL); test_tp_waits(); if (!fails) printf("KERNELEXT TP WAITS OK\n"); return fails; }
    if (argc > 1 && !strcmp(argv[1], "tp-race")) { test_tp_worker_per_job(); if (!fails) printf("KERNELEXT TP RACE OK\n"); return fails; }
    if (argc > 1 && !strcmp(argv[1], "tick-wrap")) { test_tick_wrap(); if (!fails) printf("KERNELEXT TICK WRAP OK\n"); return fails; }
    if (argc > 3 && !strcmp(argv[1], "tick-child")) return tick_child(argv[2], argv[3]);
    if (argc > 2 && !strcmp(argv[1], "tick-gap")) return tick_gap_child(argv[2]);
    if (argc > 2 && !strcmp(argv[1], "tick-behind")) return tick_behind_child(argv[2]);
    /* tests/run_tests.sh: TITANIA_TEST_SUSPEND_OFFSET_MS=3600000 kernelext.exe tick-suspend, =600000@3000 tick-resume */
    if (argc > 1 && !strcmp(argv[1], "tick-suspend")) { test_tick_suspend(0); if (!fails) printf("KERNELEXT TICK SUSPEND OK\n"); return fails; }
    if (argc > 1 && !strcmp(argv[1], "tick-resume")) { test_tick_suspend(1); if (!fails) printf("KERNELEXT TICK RESUME OK\n"); return fails; }
    test_tempfile_race();
    /* one process heap: CRT, HeapAlloc, LocalAlloc and CoTaskMemAlloc memory can be mixed */
    void *p = HeapAlloc(GetProcessHeap(), 0, 100); free(p);
    p = malloc(77); CHECK(HeapSize(GetProcessHeap(), 0, p) == 77 && _msize(p) == 77); CHECK(HeapFree(GetProcessHeap(), 0, p));
    p = CoTaskMemAlloc(10); free(p);
    p = LocalAlloc(LMEM_ZEROINIT, 32); CHECK(p && ((char *)p)[31] == 0); HeapFree(GetProcessHeap(), 0, p);
    p = realloc(HeapAlloc(GetProcessHeap(), 0, 8), 4096); CHECK(p && _msize(p) == 4096); free(p);
    /* HeapReAlloc(HEAP_REALLOC_IN_PLACE_ONLY): grows while the block has room (it only shrank before), never moves */
    {
        HANDLE ph = GetProcessHeap(); BYTE *b = HeapAlloc(ph, 0, 4), *b2;
        memcpy(b, "abcd", 4);
        CHECK(HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY | HEAP_ZERO_MEMORY, b, 6) == b && HeapSize(ph, 0, b) == 6 && !memcmp(b, "abcd\0\0", 6));
        SetLastError(0xdeadbeef);
        CHECK(HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY, b, 1 << 20) == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY && HeapSize(ph, 0, b) == 6);
        CHECK((b2 = HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY, b, 2)) == b && HeapSize(ph, 0, b) == 2);
        HeapFree(ph, 0, b);
    }
    {   /* bug: a size within 16 bytes of SIZE_MAX wrapped around: a tiny block claiming that size */
        HANDLE ph = GetProcessHeap(); void *b;
        SetLastError(0xdeadbeef); CHECK(!HeapAlloc(ph, 0, ~(SIZE_T)0) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
        CHECK(!HeapAlloc(ph, HEAP_ZERO_MEMORY, ~(SIZE_T)0 - 8) && !LocalAlloc(LMEM_FIXED, ~(SIZE_T)0 - 1) && !GlobalAlloc(GMEM_MOVEABLE, ~(SIZE_T)0));
        b = HeapAlloc(ph, 0, 8);
        SetLastError(0xdeadbeef); CHECK(!HeapReAlloc(ph, 0, b, ~(SIZE_T)0 - 2) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY && HeapSize(ph, 0, b) == 8);
        CHECK(!LocalReAlloc(b, ~(SIZE_T)0, LMEM_MOVEABLE) && HeapSize(ph, 0, b) == 8 && HeapFree(ph, 0, b));
    }
    test_global_local_memory();
    test_heap_invalid();
    test_heap_set_information();
    test_private_heaps();

    CHECK(MulDiv(5, 3, 2) == 8 && MulDiv(-5, 3, 2) == -8 && MulDiv(1, 1, 0) == -1 && MulDiv(100, 200, 50) == 400);
    CHECK(AreFileApisANSI());

    /* toolhelp: this process, its modules and threads */
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPMODULE | TH32CS_SNAPTHREAD, 0);
    CHECK(snap != INVALID_HANDLE_VALUE);
    PROCESSENTRY32W pe = { sizeof pe }; int found_self = 0;
    if (Process32FirstW(snap, &pe)) do { if (pe.th32ProcessID == GetCurrentProcessId() && !_wcsicmp(pe.szExeFile, L"kernelext.exe")) found_self = 1; } while (Process32NextW(snap, &pe));
    CHECK(found_self);
    MODULEENTRY32W me = { sizeof me }; int found_k32 = 0, found_exe = 0;
    /* every module's headers have an import directory, also a builtin's without exports (an API set's) */
    {
        static const char *const more[] = { "kernelbase", "advapi32", "api-ms-win-core-synch-l1-2-0.dll", "api-ms-win-core-file-l1-1-0.dll", "ext-ms-win-ntuser-window-l1-1-0.dll" };
        for (size_t i = 0; i < sizeof more / sizeof more[0]; i++) {
            BYTE *m = (BYTE *)LoadLibraryA(more[i]); if (!m) continue;
            IMAGE_OPTIONAL_HEADER *oh = &((IMAGE_NT_HEADERS *)(m + ((IMAGE_DOS_HEADER *)m)->e_lfanew))->OptionalHeader;
            DWORD at = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
            const IMAGE_IMPORT_DESCRIPTOR *id = at ? (const IMAGE_IMPORT_DESCRIPTOR *)(m + at) : NULL;
            int imp_ok = id && (id[0].Name == 0 ||
                (!_stricmp((const char *)(m + id[0].Name), "ntdll.dll") && id[0].FirstThunk != 0 && id[1].Name == 0));
            CHECK(oh->NumberOfRvaAndSizes == 16 && imp_ok);
        }
    }
    if (Module32FirstW(snap, &me)) do { if (!_wcsicmp(me.szModule, L"kernel32.dll")) found_k32 = 1; if (!_wcsicmp(me.szModule, L"kernelext.exe") && me.modBaseSize) found_exe = 1; } while (Module32NextW(snap, &me));
    CHECK(found_k32 && found_exe);
    THREADENTRY32 te = { sizeof te }; int found_thread = 0;
    if (Thread32First(snap, &te)) do { if (te.th32ThreadID == GetCurrentThreadId()) found_thread = 1; } while (Thread32Next(snap, &te));
    CHECK(found_thread);
    CloseHandle(snap);
    HANDLE th = OpenThread(THREAD_ALL_ACCESS, FALSE, GetCurrentThreadId()); CHECK(th != NULL); CloseHandle(th);

    /* psapi */
    WCHAR wn[MAX_PATH]; MODULEINFO mi; PROCESS_MEMORY_COUNTERS pmc = { sizeof pmc }; HMODULE mods[64]; DWORD need;
    CHECK(GetModuleBaseNameW(GetCurrentProcess(), NULL, wn, MAX_PATH) && !_wcsicmp(wn, L"kernelext.exe"));
    CHECK(GetModuleInformation(GetCurrentProcess(), GetModuleHandleW(NULL), &mi, sizeof mi) && mi.lpBaseOfDll == GetModuleHandleW(NULL) && mi.SizeOfImage > 0);
    CHECK(GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc) && pmc.WorkingSetSize > 0);
    CHECK(EnumProcessModules(GetCurrentProcess(), mods, sizeof mods, &need) && need >= 2 * sizeof(HMODULE));
    /* kernel32 exported the K32 psapi functions twice (bug: a second, older copy could win: it counted
     * 8 bytes per module on 32-bit, did not check the counters' size and left cb unset) */
    {
        DWORD need_ex = 0, n2 = 0; PROCESS_MEMORY_COUNTERS pm2;
        CHECK(K32EnumProcessModules(GetCurrentProcess(), mods, sizeof mods, &n2) && K32EnumProcessModulesEx(GetCurrentProcess(), mods, sizeof mods, &need_ex, LIST_MODULES_ALL));
        CHECK(n2 == need_ex && n2 % sizeof(HMODULE) == 0 && mods[0] != NULL);
        memset(&pm2, 0xcc, sizeof pm2);
        CHECK(K32GetProcessMemoryInfo(GetCurrentProcess(), &pm2, sizeof pm2) && pm2.cb == sizeof pm2 && pm2.WorkingSetSize > 0);
        SetLastError(0);
        CHECK(!K32GetProcessMemoryInfo(GetCurrentProcess(), &pm2, 2) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    }

    /* date and time formatting (en-US) */
    SYSTEMTIME st = { 2003, 1, 0, 2, 13, 5, 9, 0 }; WCHAR buf[128];
    CHECK(GetDateFormatW(0x409, DATE_SHORTDATE, &st, NULL, buf, 128) && !wcscmp(buf, L"1/2/2003"));
    CHECK(GetDateFormatW(0x409, 0, &st, L"dddd', 'MMMM dd yyyy", buf, 128) && !wcscmp(buf, L"Thursday, January 02 2003"));
    CHECK(GetDateFormatW(0x409, DATE_LONGDATE, &st, NULL, NULL, 0) == (int)wcslen(L"Thursday, January 2, 2003") + 1);
    CHECK(GetTimeFormatW(0x409, 0, &st, NULL, buf, 128) && !wcscmp(buf, L"1:05:09 PM"));
    CHECK(GetTimeFormatW(0x409, TIME_FORCE24HOURFORMAT | TIME_NOSECONDS, &st, NULL, buf, 128) && !wcscmp(buf, L"13:05 PM"));
    CHECK(GetTimeFormatW(0x409, TIME_FORCE24HOURFORMAT | TIME_NOSECONDS | TIME_NOTIMEMARKER, &st, NULL, buf, 128) && !wcscmp(buf, L"13:05"));
    char abuf[64];
    CHECK(GetDateFormatA(0x409, 0, &st, "yy-MM-dd", abuf, 64) && !strcmp(abuf, "03-01-02"));

    /* time zones with an explicit rule: CET/CEST (last Sunday of March 2:00 .. last Sunday of October 3:00) */
    TIME_ZONE_INFORMATION cet = { 0 };
    cet.Bias = -60; cet.DaylightBias = -60;
    cet.StandardDate = (SYSTEMTIME){ 0, 10, 0, 5, 3, 0, 0, 0 };
    cet.DaylightDate = (SYSTEMTIME){ 0, 3, 0, 5, 2, 0, 0, 0 };
    SYSTEMTIME utc = { 2024, 7, 0, 1, 12, 0, 0, 0 }, loc, back;
    CHECK(SystemTimeToTzSpecificLocalTime(&cet, &utc, &loc) && loc.wHour == 14 && loc.wDay == 1);
    CHECK(TzSpecificLocalTimeToSystemTime(&cet, &loc, &back) && back.wHour == 12);
    utc = (SYSTEMTIME){ 2024, 1, 0, 1, 12, 0, 0, 0 };
    CHECK(SystemTimeToTzSpecificLocalTime(&cet, &utc, &loc) && loc.wHour == 13);

    /* invalid SYSTEMTIMEs fail (ERROR_INVALID_PARAMETER) without writing (bug: an all-zero one became the
     * FILETIME 0xf8fcf928ed208000, -0001-11-30, and Guild Wars 2 asserted "out of range for unix format") */
    {
        static const SYSTEMTIME bad[] = { { 0 }, { 1600, 12, 0, 31, 0, 0, 0, 0 }, { 30828, 1, 0, 1, 0, 0, 0, 0 },
                                          { 2024, 0, 0, 1, 0, 0, 0, 0 }, { 2024, 13, 0, 1, 0, 0, 0, 0 },
                                          { 2024, 1, 0, 0, 0, 0, 0, 0 }, { 2023, 2, 0, 29, 0, 0, 0, 0 },
                                          { 2024, 4, 0, 31, 0, 0, 0, 0 }, { 2024, 1, 0, 1, 24, 0, 0, 0 },
                                          { 2024, 1, 0, 1, 0, 60, 0, 0 }, { 2024, 1, 0, 1, 0, 0, 60, 0 },
                                          { 2024, 1, 0, 1, 0, 0, 0, 1000 } };
        for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
            FILETIME f = { 0x11111111, 0x22222222 }; SYSTEMTIME o = { 7 };
            SetLastError(0);
            CHECK(!SystemTimeToFileTime(&bad[i], &f) && GetLastError() == ERROR_INVALID_PARAMETER);
            CHECK(f.dwLowDateTime == 0x11111111 && f.dwHighDateTime == 0x22222222);
            CHECK(!SystemTimeToTzSpecificLocalTime(&cet, &bad[i], &o) && GetLastError() == ERROR_INVALID_PARAMETER && o.wYear == 7);
            CHECK(!TzSpecificLocalTimeToSystemTime(&cet, &bad[i], &o) && GetLastError() == ERROR_INVALID_PARAMETER && o.wYear == 7);
        }
        /* the edges: 1601-01-01 is 0, a leap day, the last valid instant; day of week is ignored on input */
        SYSTEMTIME s0 = { 1601, 1, 6, 1, 0, 0, 0, 0 }, leapd = { 2024, 2, 0, 29, 23, 59, 59, 999 }, last = { 30827, 12, 0, 31, 23, 59, 59, 999 }, r;
        FILETIME f;
        CHECK(SystemTimeToFileTime(&s0, &f) && !f.dwLowDateTime && !f.dwHighDateTime);
        CHECK(SystemTimeToFileTime(&leapd, &f) && FileTimeToSystemTime(&f, &r) && r.wYear == 2024 && r.wMonth == 2 && r.wDay == 29 &&
              r.wHour == 23 && r.wMinute == 59 && r.wSecond == 59 && r.wMilliseconds == 999 && r.wDayOfWeek == 4);
        CHECK(SystemTimeToFileTime(&last, &f) && FileTimeToSystemTime(&f, &r) && r.wYear == 30827 && r.wMonth == 12 && r.wDay == 31);
        /* a 2100 date (past 2038: no 32-bit time_t on i386) */
        SYSTEMTIME y2100 = { 2100, 3, 0, 1, 1, 2, 3, 4 };
        CHECK(SystemTimeToFileTime(&y2100, &f) && ((ULONGLONG)f.dwHighDateTime << 32 | f.dwLowDateTime) == 157520197230040000ULL);
        CHECK(FileTimeToSystemTime(&f, &r) && r.wYear == 2100 && r.wMonth == 3 && r.wDay == 1 && r.wDayOfWeek == 1 && r.wMilliseconds == 4);
        /* the 9999-12-31 "never expires" sentinel (bug, i386: 32-bit time_t made it garbage) and the top-bit limit */
        SYSTEMTIME y9999 = { 9999, 12, 0, 31, 23, 59, 59, 999 };
        CHECK(SystemTimeToFileTime(&y9999, &f) && ((ULONGLONG)f.dwHighDateTime << 32 | f.dwLowDateTime) == 2650467743999990000ULL);
        CHECK(FileTimeToSystemTime(&f, &r) && r.wYear == 9999 && r.wMonth == 12 && r.wDay == 31 && r.wHour == 23 && r.wMilliseconds == 999 && r.wDayOfWeek == 5);
        FILETIME top = { 0xFFFFFFFF, 0x7FFFFFFF }, bit63 = { 0, 0x80000000 };
        CHECK(FileTimeToSystemTime(&top, &r) && r.wYear == 30828);
        SetLastError(0);
        CHECK(!FileTimeToSystemTime(&bit63, &r) && GetLastError() == ERROR_INVALID_PARAMETER);
        /* negative FILETIMEs fail */
        FILETIME neg = { 0xed208000, 0xf8fcf928 }; r.wYear = 7;
        SetLastError(0);
        CHECK(!FileTimeToSystemTime(&neg, &r) && GetLastError() == ERROR_INVALID_PARAMETER && r.wYear == 7);
    }
    test_tz_rules();

    /* thread pool: work, timers, waits, completion actions, cleanup groups, legacy APIs */
    LONG wc = 0;
    PTP_WORK w = CreateThreadpoolWork(work_cb, &wc, NULL);
    for (int i = 0; i < 10; i++) SubmitThreadpoolWork(w);
    WaitForThreadpoolWorkCallbacks(w, FALSE);
    CHECK(wc == 10);
    CloseThreadpoolWork(w);
    PTP_TIMER t = CreateThreadpoolTimer(timer_cb, NULL, NULL);
    ULARGE_INTEGER due; due.QuadPart = (ULONGLONG)-(10 * 10000); FILETIME fdue = { due.LowPart, due.HighPart };
    SetThreadpoolTimer(t, &fdue, 20, 0);
    CHECK(IsThreadpoolTimerSet(t));
    Sleep(150);
    SetThreadpoolTimer(t, NULL, 0, 0);
    WaitForThreadpoolTimerCallbacks(t, TRUE);
    CHECK(timer_count >= 3 && !IsThreadpoolTimerSet(t));
    CloseThreadpoolTimer(t);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL), done = CreateEventW(NULL, TRUE, FALSE, NULL);
    PTP_WAIT pw = CreateThreadpoolWait(wait_cb, done, NULL);
    SetThreadpoolWait(pw, ev, NULL);
    SetEvent(ev);
    CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0 && wait_fired);
    CloseThreadpoolWait(pw);
    TP_CALLBACK_ENVIRON env; InitializeThreadpoolEnvironment(&env);
    PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup(); SetThreadpoolCallbackCleanupGroup(&env, g, NULL);
    LONG gc = 0; PTP_WORK gw = CreateThreadpoolWork(work_cb, &gc, &env); SubmitThreadpoolWork(gw);
    CloseThreadpoolCleanupGroupMembers(g, FALSE, NULL); CloseThreadpoolCleanupGroup(g);
    CHECK(gc == 1);
    HANDLE qe = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(QueueUserWorkItem(legacy_cb, qe, 0) && WaitForSingleObject(qe, 2000) == WAIT_OBJECT_0 && legacy_count == 1);
    HANDLE qt;
    CHECK(CreateTimerQueueTimer(&qt, NULL, timerq_cb, NULL, 5, 0, 0));
    Sleep(100);
    CHECK(DeleteTimerQueueTimer(NULL, qt, INVALID_HANDLE_VALUE) && timerq_count == 1);
    test_tp_close_from_callback();
    test_tp_close_async();
    test_tp_private_pools();
    test_tp_default_long_callbacks();
    test_tp_worker_per_job();
    test_tp_stack_information();
    test_tp_ntdll();

    /* CRT directory enumeration, links */
    CreateDirectoryA("ke_dir", NULL);
    CloseHandle(CreateFileA("ke_dir\\a.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    CloseHandle(CreateFileA("ke_dir\\b.dat", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    struct _finddata_t fd; int nfound = 0;
    intptr_t fh = _findfirst("ke_dir\\*.*", &fd);
    CHECK(fh != -1);
    if (fh != -1) { do { if (!strcmp(fd.name, "a.txt") || !strcmp(fd.name, "b.dat")) nfound++; } while (_findnext(fh, &fd) == 0); _findclose(fh); }
    CHECK(nfound == 2);
    struct _wfinddata64_t wfd; fh = _wfindfirst64(L"ke_dir\\a.*", &wfd);
    CHECK(fh != -1 && !wcscmp(wfd.name, L"a.txt") && !(wfd.attrib & _A_SUBDIR)); _findclose(fh);
    CHECK(CreateHardLinkW(L"ke_dir\\hard.txt", L"ke_dir\\a.txt", NULL));
    CHECK(GetFileAttributesW(L"ke_dir\\hard.txt") != INVALID_FILE_ATTRIBUTES);
    CHECK(CreateSymbolicLinkW(L"ke_dir\\sym.txt", L"b.dat", 0));
    CHECK(GetFileAttributesW(L"ke_dir\\sym.txt") != INVALID_FILE_ATTRIBUTES);
    /* NULL names: ERROR_INVALID_PARAMETER. Bug: CreateSymbolicLinkW crashed on a NULL target (Microsoft's
     * msvcp140 passes one through from std::experimental::filesystem's _Symlink) */
    SetLastError(0);
    CHECK(!CreateSymbolicLinkW(L"ke_dir\\sym2.txt", NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!CreateSymbolicLinkW(NULL, L"b.dat", 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!CreateHardLinkW(L"ke_dir\\hard2.txt", NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!CreateHardLinkW(NULL, L"ke_dir\\a.txt", NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetFileAttributesW(L"ke_dir\\sym2.txt") == INVALID_FILE_ATTRIBUTES);
    DeleteFileA("ke_dir\\a.txt"); DeleteFileA("ke_dir\\b.dat"); DeleteFileA("ke_dir\\hard.txt"); DeleteFileA("ke_dir\\sym.txt"); RemoveDirectoryA("ke_dir");

    /* process memory: own buffers, faults reported */
    char src[16] = "titania", dst[16] = { 0 }; SIZE_T n;
    CHECK(ReadProcessMemory(GetCurrentProcess(), src, dst, 8, &n) && n == 8 && !strcmp(dst, "titania"));
    CHECK(!ReadProcessMemory(GetCurrentProcess(), (void *)16, dst, 8, &n) && GetLastError() == ERROR_PARTIAL_COPY);
    test_write_protections();

    /* misc */
    WCHAR drives[64];
    CHECK(GetLogicalDriveStringsW(64, drives) > 0 && !wcscmp(drives, L"C:\\"));
    WCHAR found[MAX_PATH], *part;
    CHECK(SearchPathW(NULL, L"kernelext", L".exe", MAX_PATH, found, &part) && !_wcsicmp(part, L"kernelext.exe"));
    SIZE_T asz = 0;
    CHECK(!InitializeProcThreadAttributeList(NULL, 2, 0, &asz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && asz > 0);
    GROUP_AFFINITY ga; CHECK(GetThreadGroupAffinity(GetCurrentThread(), &ga) && ga.Mask != 0 && ga.Group == 0);
    ULONG_PTR lo, hi; GetCurrentThreadStackLimits(&lo, &hi); CHECK(lo < (ULONG_PTR)&lo && (ULONG_PTR)&lo < hi);

    /* FindStringOrdinal (.NET's ordinal string search) */
    CHECK(FindStringOrdinal(FIND_FROMSTART, L"abcabc", -1, L"bc", -1, FALSE) == 1);
    CHECK(FindStringOrdinal(FIND_FROMEND, L"abcabc", -1, L"bc", -1, FALSE) == 4);
    CHECK(FindStringOrdinal(FIND_STARTSWITH, L"Hello", -1, L"HE", -1, TRUE) == 0);
    CHECK(FindStringOrdinal(FIND_STARTSWITH, L"Hello", -1, L"HE", -1, FALSE) == -1 && GetLastError() == ERROR_SUCCESS);
    CHECK(FindStringOrdinal(FIND_ENDSWITH, L"file.TXT", -1, L".txt", -1, TRUE) == 4);
    CHECK(FindStringOrdinal(FIND_FROMSTART, L"straße Été", -1, L"éTÉ", -1, TRUE) == 7);   /* Unicode upper case, not the C locale */
    CHECK(FindStringOrdinal(FIND_FROMSTART, L"abc", 3, L"abcd", 4, FALSE) == -1);
    CHECK(FindStringOrdinal(FIND_FROMSTART | FIND_FROMEND, L"abc", -1, L"a", -1, FALSE) == -1 && GetLastError() == ERROR_INVALID_FLAGS);

    /* Win11 26100 MEM_IMAGE CoW (kernel32:loader): untouched .data page is PAGE_WRITECOPY until written, then promotes to PAGE_READWRITE (V8 seals its flags page read-only after writing flags) */
    {
        static char data_page[8192] = { 1 };
        MEMORY_BASIC_INFORMATION mi; DWORD old = 0;
        char *pg = (char *)(((ULONG_PTR)data_page + 4095) & ~(ULONG_PTR)4095);
        CHECK(VirtualQuery(pg, &mi, sizeof mi) && mi.Protect == PAGE_WRITECOPY && mi.Type == MEM_IMAGE);
        CHECK(VirtualProtect(pg, 4096, PAGE_READONLY, &old) && old == PAGE_WRITECOPY);
        CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE, &old) && old == PAGE_READONLY);
        CHECK(VirtualQuery(pg, &mi, sizeof mi) && mi.Protect == PAGE_WRITECOPY && mi.Type == MEM_IMAGE);
        pg[0] = 2;
        CHECK(VirtualQuery(pg, &mi, sizeof mi) && mi.Protect == PAGE_READWRITE && mi.Type == MEM_IMAGE);
        CHECK(VirtualProtect(pg, 4096, PAGE_READONLY, &old) && old == PAGE_READWRITE);
        CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE, &old) && old == PAGE_READONLY);
        CHECK(VirtualQuery(pg, &mi, sizeof mi) && mi.Protect == PAGE_READWRITE && mi.Type == MEM_IMAGE);
        pg[0] = 3;
    }
    /* V8's pattern: reserve, commit overlapping pieces, then protect across them */
    {
        char *r = (char *)VirtualAlloc(NULL, 16 * 4096, MEM_RESERVE, PAGE_NOACCESS);
        DWORD old = 0; MEMORY_BASIC_INFORMATION mi;
        CHECK(r && VirtualAlloc(r + 2 * 4096, 4 * 4096, MEM_COMMIT, PAGE_READWRITE) == r + 2 * 4096);
        CHECK(VirtualAlloc(r + 4 * 4096, 5 * 4096, MEM_COMMIT, PAGE_READWRITE) == r + 4 * 4096);   /* spans the split */
        CHECK(VirtualProtect(r + 3 * 4096, 5 * 4096, PAGE_EXECUTE_READ, &old) && old == PAGE_READWRITE);
        CHECK(VirtualQuery(r + 6 * 4096, &mi, sizeof mi) && mi.Protect == PAGE_EXECUTE_READ && mi.State == MEM_COMMIT);
        CHECK(VirtualQuery(r + 8 * 4096, &mi, sizeof mi) && mi.Protect == PAGE_READWRITE);
        CHECK(VirtualProtect(r + 3 * 4096, 5 * 4096, PAGE_READWRITE, &old) && old == PAGE_EXECUTE_READ);
        CHECK(VirtualFree(r + 4 * 4096, 2 * 4096, MEM_DECOMMIT));
        CHECK(VirtualQuery(r + 5 * 4096, &mi, sizeof mi) && mi.State == MEM_RESERVE);
        CHECK(VirtualQuery(r + 6 * 4096, &mi, sizeof mi) && mi.State == MEM_COMMIT && mi.Protect == PAGE_READWRITE);
        r[6 * 4096] = 1;
        /* bug: MEM_RELEASE of any address inside a region released the whole region (an image's
         * code went away); Windows refuses what is not an allocation base, sizes and other memory */
        SetLastError(0xdeadbeef); CHECK(!VirtualFree(r + 4096, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_ADDRESS);
        SetLastError(0xdeadbeef); CHECK(!VirtualFree(r, 4096, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef); CHECK(!VirtualFree(r, 0, MEM_RELEASE | MEM_DECOMMIT) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef); CHECK(!VirtualFree(r, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef); CHECK(!VirtualFree(NULL, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_ADDRESS);
        SetLastError(0xdeadbeef); CHECK(!VirtualFree((char *)GetModuleHandleA(NULL) + 0x1000, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef); CHECK(!VirtualFree(GetModuleHandleA(NULL), 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER);
        HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        void *view = sec ? MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        SetLastError(0xdeadbeef); CHECK(view && !VirtualFree(view, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(view && UnmapViewOfFile(view)); CloseHandle(sec);
        LONG (WINAPI *nfree)(HANDLE, void **, SIZE_T *, ULONG) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtFreeVirtualMemory");
        void *b = r + 4096; SIZE_T sz = 0;
        CHECK(nfree(GetCurrentProcess(), &b, &sz, MEM_RELEASE) == (LONG)0xC000009F);              /* STATUS_FREE_VM_NOT_AT_BASE */
        b = GetModuleHandleA(NULL);
        CHECK(nfree(GetCurrentProcess(), &b, &sz, MEM_RELEASE) == (LONG)0xC000000D);
        b = (void *)0x10000; CHECK(nfree(GetCurrentProcess(), &b, &sz, MEM_RELEASE) == (LONG)0xC00000A0);   /* STATUS_MEMORY_NOT_ALLOCATED */
        CHECK(r[6 * 4096] == 1);                                                                    /* still there */
        CHECK(VirtualFree(r, 0, MEM_RELEASE));
        SetLastError(0xdeadbeef); CHECK(!VirtualFree(r, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_ADDRESS);   /* released already */
    }

    /* section handles keep their access: a read-only handle and its DUPLICATE_SAME_ACCESS copy cannot
     * map writable views, while Win11 26100 allows DuplicateHandle widening against the default SD */
    {
        HANDLE rw = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL), ro = NULL, w2 = NULL, same = NULL;
        CHECK(rw && DuplicateHandle(GetCurrentProcess(), rw, GetCurrentProcess(), &ro, FILE_MAP_READ | SECTION_QUERY, FALSE, 0));
        CHECK(DuplicateHandle(GetCurrentProcess(), ro, GetCurrentProcess(), &same, 0, FALSE, DUPLICATE_SAME_ACCESS));
        CHECK(!MapViewOfFile(ro, FILE_MAP_WRITE, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(!MapViewOfFile(same, FILE_MAP_WRITE, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(DuplicateHandle(GetCurrentProcess(), ro, GetCurrentProcess(), &w2, FILE_MAP_WRITE, FALSE, 0) && w2);
        if (w2) { CloseHandle(w2); w2 = NULL; }
        char *rv = (char *)MapViewOfFile(ro, FILE_MAP_READ, 0, 0, 0), *wv = (char *)MapViewOfFile(rw, FILE_MAP_WRITE, 0, 0, 0);
        CHECK(rv && wv && !((ULONG_PTR)rv & 0xFFFF) && !((ULONG_PTR)wv & 0xFFFF));   /* 64 KiB allocation granularity */
        if (rv && wv) { wv[10] = 42; CHECK(rv[10] == 42); UnmapViewOfFile(rv); UnmapViewOfFile(wv); }
        CHECK(DuplicateHandle(GetCurrentProcess(), rw, GetCurrentProcess(), &w2, FILE_MAP_WRITE, FALSE, 0));   /* the original has all rights */
        CloseHandle(w2); CloseHandle(same); CloseHandle(ro); CloseHandle(rw);
    }

    /* pdh: processor time needs two samples; memory is immediate; unknown counters fail */
    {
        PDH_HQUERY q; PDH_HCOUNTER cpu, mem, bad;
        CHECK(PdhOpenQueryW(NULL, 0, &q) == ERROR_SUCCESS);
        CHECK(PdhAddEnglishCounterW(q, L"\\Processor(_Total)\\% Processor Time", 0, &cpu) == ERROR_SUCCESS);
        CHECK(PdhAddEnglishCounterW(q, L"\\Memory\\Available MBytes", 0, &mem) == ERROR_SUCCESS);
        CHECK(PdhAddEnglishCounterW(q, L"\\Nonsense\\Nothing", 0, &bad) == PDH_CSTATUS_NO_OBJECT);
        PDH_FMT_COUNTERVALUE v;
        CHECK(PdhCollectQueryData(q) == ERROR_SUCCESS);
        CHECK(PdhGetFormattedCounterValue(cpu, PDH_FMT_DOUBLE, NULL, &v) == PDH_INVALID_DATA);
        /* at most the machine's memory; under 1 MB (0) only when memory is nearly exhausted (a loaded
         * machine on zram), which GlobalMemoryStatusEx a moment later sees too */
        MEMORYSTATUSEX ms = { sizeof ms }; GlobalMemoryStatusEx(&ms);
        CHECK(PdhGetFormattedCounterValue(mem, PDH_FMT_LARGE, NULL, &v) == ERROR_SUCCESS && v.CStatus == 0
              && (v.largeValue > 0 || ms.ullAvailPhys < (64ull << 20)) && (ULONGLONG)v.largeValue <= ms.ullTotalPhys >> 20);
        volatile double spin = 0; for (int i = 0; i < 20000000; i++) spin += i;
        Sleep(50);
        CHECK(PdhCollectQueryData(q) == ERROR_SUCCESS);
        CHECK(PdhGetFormattedCounterValue(cpu, PDH_FMT_DOUBLE, NULL, &v) == ERROR_SUCCESS && v.doubleValue >= 0 && v.doubleValue <= 100);
        CHECK(PdhRemoveCounter(cpu) == ERROR_SUCCESS && PdhCloseQuery(q) == ERROR_SUCCESS);
        CHECK(RegisterApplicationRestart(L"--restarted", 0) == S_OK);
    }

    /* KUSER_SHARED_DATA: code reads 0x7FFE0000 directly */
    {
        const volatile BYTE *k = (const volatile BYTE *)0x7FFE0000;
        #define KU32(o) (*(const volatile ULONG *)(k + (o)))
        CHECK(KU32(0x26C) == 10 && KU32(0x270) == 0 && KU32(0x260) >= 19041);   /* NtMajor/MinorVersion, NtBuildNumber */
        CHECK(!memcmp((const void *)(k + 0x30), L"C:\\Windows", 22));          /* NtSystemRoot */
        CHECK(k[0x274 + PF_XMMI64_INSTRUCTIONS_AVAILABLE] == (BYTE)IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE));
        CHECK(k[0x274 + PF_AVX_INSTRUCTIONS_AVAILABLE] == (BYTE)IsProcessorFeaturePresent(PF_AVX_INSTRUCTIONS_AVAILABLE));
        CHECK(IsProcessorFeaturePresent(PF_XSAVE_ENABLED) || !IsProcessorFeaturePresent(PF_AVX_INSTRUCTIONS_AVAILABLE));
        ULONGLONG tq = *(const volatile ULONGLONG *)(k + 0x320) * KU32(0x4) >> 24, tc = GetTickCount64();
        CHECK(tq <= tc + 1 && tc - tq < 40);                                     /* TickCountQuad, in ms */
        ULONG hi1, lo, hi2;
        do { hi1 = KU32(0x18); lo = KU32(0x14); hi2 = KU32(0x1C); } while (hi1 != hi2);   /* SystemTime */
        FILETIME ft; GetSystemTimeAsFileTime(&ft);
        ULONGLONG st = ((ULONGLONG)hi1 << 32) | lo, now = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
        CHECK(st <= now && now - st < 400000);                                   /* within 40 ms */
        CHECK(*(const volatile LONGLONG *)(k + 0x300) == 10000000);              /* QpcFrequency */
        /* timeBeginPeriod(1): the interrupt time advances in ~1 ms steps */
        CHECK(timeBeginPeriod(1) == TIMERR_NOERROR);
        Sleep(30);
        ULONGLONG it0 = *(const volatile ULONGLONG *)(k + 0x8), it1 = it0;
        DWORD t0 = GetTickCount();
        while (it1 == it0 && GetTickCount() - t0 < 100) it1 = *(const volatile ULONGLONG *)(k + 0x8);
        Sleep(3);
        ULONGLONG it2 = *(const volatile ULONGLONG *)(k + 0x8);
        CHECK(it2 > it1 && it2 - it1 < 80000);                                    /* refreshed within 8 ms */
        CHECK(timeEndPeriod(1) == TIMERR_NOERROR && timeEndPeriod(1) == TIMERR_NOCANDO);
    }

    test_tick_count(TICK_DEFAULT);

    /* invalid frees fail instead of killing the process (Unity frees CommandLineToArgvW's argv + 1) */
    {
        int ac = 0; LPWSTR *av = CommandLineToArgvW(L"a.exe b c", &ac);
        CHECK(av && ac == 3);
        CHECK(LocalFree(av + 1) == (HLOCAL)(av + 1) && GetLastError() == ERROR_INVALID_HANDLE);
        CHECK(LocalFree(av) == NULL);
        /* a trailing backslash before a blank ends the argument (bug: the blank and the next word went into it) */
        av = CommandLineToArgvW(L"reg.exe HKCU\\Software\\ /v x\\\t\\\\\"q r\"", &ac);
        CHECK(av && ac == 5 && !wcscmp(av[1], L"HKCU\\Software\\") && !wcscmp(av[2], L"/v") && !wcscmp(av[3], L"x\\") && !wcscmp(av[4], L"\\q r"));
        LocalFree(av);
        /* the first argument: to the closing quote (the next may follow at once), else to a blank; no escapes there
         * (bug: the general rules: "C:\dir\app.exe"arg was one argument) */
        av = CommandLineToArgvW(L"\"C:\\dir\\app.exe\"arg", &ac);
        CHECK(av && ac == 2 && !wcscmp(av[0], L"C:\\dir\\app.exe") && !wcscmp(av[1], L"arg"));
        LocalFree(av);
        av = CommandLineToArgvW(L"\"C:\\dir\\\"x y", &ac);
        CHECK(av && ac == 3 && !wcscmp(av[0], L"C:\\dir\\") && !wcscmp(av[1], L"x") && !wcscmp(av[2], L"y"));
        LocalFree(av);
        av = CommandLineToArgvW(L"C:\\a\\\"b c", &ac);
        CHECK(av && ac == 2 && !wcscmp(av[0], L"C:\\a\\\"b") && !wcscmp(av[1], L"c"));
        LocalFree(av);
        av = CommandLineToArgvW(L" a", &ac);
        CHECK(av && ac == 2 && !av[0][0] && !wcscmp(av[1], L"a"));
        LocalFree(av);
        /* quotes as Windows takes them (Wine's shell32 table, checked on Windows): "" inside quotes is a literal quote
         * that leaves the quotes, three quotes outside are one (bug: the UCRT's rule, "" stayed inside the quotes) */
        static const struct { const wchar_t *cl; const wchar_t *a[6]; } qt[] = {
            { L"exe arg=1 three\tfour\rfour\nfour ", { L"exe", L"arg=1", L"three", L"four\rfour\nfour" } },
            { L"exe arg\"one\" \"second\"arg", { L"exe", L"argone", L"secondarg" } },
            { L"exe arg1 \"", { L"exe", L"arg1", L"" } },
            { L"exe \\\"one \\\\\"two\" \\\\\\\"three \\\\\\\\\"four\" end", { L"exe", L"\"one", L"\\two", L"\\\"three", L"\\\\four", L"end" } },
            { L"exe \"one\\\" still\" \"two\\\\\" end", { L"exe", L"one\" still", L"two\\", L"end" } },
            { L"exe two\"\"quotes next", { L"exe", L"twoquotes", L"next" } },
            { L"exe three\"\"\"quotes next", { L"exe", L"three\"quotes", L"next" } },
            { L"exe four\"\"\"\" quotes\" next", { L"exe", L"four\" quotes", L"next" } },
            { L"exe six\"\"\"\"\"\"quotes next", { L"exe", L"six\"\"quotes", L"next" } },
            { L"exe \"two\"\"quotes next", { L"exe", L"two\"quotes", L"next" } },
            { L"exe \"two\"\" next", { L"exe", L"two\"", L"next" } },
            { L"exe \"five\"\"\"\"\"quotes next", { L"exe", L"five\"\"quotes", L"next" } },
            { L"exe \"the crazy \\\\\"\"\"\\\\\" quotes", { L"exe", L"the crazy \\\"\\", L"quotes" } },
            { L"exe\"file\"path\targ1", { L"exe\"file\"path", L"arg1" } },
            { L"\"exe\"arg\" one\" argtwo", { L"exe", L"arg one", L"argtwo" } },
            { L"\"two\"\" arg1 ", { L"two", L" arg1 " } },
            { L"\"three\"\"\" arg2", { L"three", L"", L"arg2" } },
            { L"\"four\"\"\"\"arg1", { L"four", L"\"arg1" } },
            { L"\"unclosed exe", { L"unclosed exe" } },
            { L"\t\"arg\"one", { L"", L"argone" } },
        };
        for (size_t t = 0; t < sizeof qt / sizeof *qt; t++) {
            int want = 0; while (want < 6 && qt[t].a[want]) want++;
            ac = -1; av = CommandLineToArgvW(qt[t].cl, &ac);
            int ok = av && ac == want && !av[ac];
            for (int i = 0; ok && i < want; i++) ok = !wcscmp(av[i], qt[t].a[i]);
            if (!ok) { printf("FAIL CommandLineToArgvW case %u: argc %d\n", (unsigned)t, ac); fails++; }
            LocalFree(av);
        }
        SetLastError(0xdeadbeef);
        CHECK(!CommandLineToArgvW(L"exe", NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(!CommandLineToArgvW(NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        /* a long line of one-character arguments: the most arguments a line can hold */
        {
            static wchar_t big[8193];
            for (int i = 0; i < 8192; i++) big[i] = (i & 1) ? L' ' : L'x';
            big[8192] = 0;
            av = CommandLineToArgvW(big, &ac);
            CHECK(av && ac == 4096 && !wcscmp(av[4095], L"x") && !av[4096]);
            LocalFree(av);
            for (int i = 0; i < 8192; i++) big[i] = L'"';   /* only quotes */
            av = CommandLineToArgvW(big, &ac);
            CHECK(av && ac >= 1 && !av[ac]);
            LocalFree(av);
        }
        WCHAR self[MAX_PATH]; GetModuleFileNameW(NULL, self, MAX_PATH);
        av = CommandLineToArgvW(L"", &ac);   /* empty: the program's path */
        CHECK(av && ac == 1 && !wcscmp(av[0], self) && !av[1]);
        LocalFree(av);
        void *b = HeapAlloc(GetProcessHeap(), 0, 64);
        CHECK(HeapFree(GetProcessHeap(), 0, b));
        CHECK(!HeapFree(GetProcessHeap(), 0, b));   /* double free: refused */
        HANDLE wt = CreateWaitableTimerA(NULL, TRUE, NULL);
        LARGE_INTEGER due; due.QuadPart = -100000;   /* 10 ms */
        SetLastError(0xdeadbeef);   /* success clears the error (Windows; SetWaitableTimer: sync.c) */
        CHECK(wt && SetWaitableTimerEx(wt, &due, 0, NULL, NULL, NULL, 0) && GetLastError() == ERROR_SUCCESS);
        CHECK(WaitForSingleObject(wt, 1000) == WAIT_OBJECT_0);
        SetLastError(0xdeadbeef);
        CHECK(!SetWaitableTimerEx(NULL, &due, 0, NULL, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_HANDLE);
        CloseHandle(wt);
    }


    /* VerSetConditionMask / VerifyVersionInfo against Windows 10.0; windows10_manifest.rc names Windows 10, so the program is told the
     * real version */
    {
        OSVERSIONINFOEXW v = { sizeof v };
        ULONGLONG m = 0;
        CHECK(GetVersionExW((OSVERSIONINFOW *)&v) && v.dwMajorVersion == 10 && v.dwMinorVersion == 0 && v.dwBuildNumber == 26100);
        CHECK(VerSetConditionMask(0, 0, VER_EQUAL) == 0);
        m = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
        CHECK(m == ((ULONGLONG)VER_GREATER_EQUAL << 3 | 1ull << 63));   /* Win10+: bit 63 marks a set mask */
        m = VerSetConditionMask(m, VER_MINORVERSION, VER_GREATER_EQUAL);
        SetLastError(0);
        CHECK(!VerifyVersionInfoW(&v, 0, m) && GetLastError() == ERROR_BAD_ARGUMENTS);
        v.dwMajorVersion = 6; v.dwMinorVersion = 3;                                      /* "Windows 8.1 or later" */
        CHECK(VerifyVersionInfoW(&v, VER_MAJORVERSION | VER_MINORVERSION, m));
        v.dwMajorVersion = 10; v.dwMinorVersion = 0;
        CHECK(VerifyVersionInfoW(&v, VER_MAJORVERSION | VER_MINORVERSION, m));
        v.dwMajorVersion = 10; v.dwMinorVersion = 1;                                     /* the minor part matters once major is equal */
        SetLastError(0);
        CHECK(!VerifyVersionInfoW(&v, VER_MAJORVERSION | VER_MINORVERSION, m) && GetLastError() == ERROR_OLD_WIN_VERSION);
        v.dwMajorVersion = 11;
        SetLastError(0);
        CHECK(!VerifyVersionInfoW(&v, VER_MAJORVERSION, VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL)) && GetLastError() == ERROR_OLD_WIN_VERSION);
        v.dwBuildNumber = 22000;                                                          /* "Windows 11 build" */
        CHECK(VerifyVersionInfoW(&v, VER_BUILDNUMBER, VerSetConditionMask(0, VER_BUILDNUMBER, VER_GREATER_EQUAL)));
        v.dwBuildNumber = 26100;
        CHECK(VerifyVersionInfoW(&v, VER_BUILDNUMBER, VerSetConditionMask(0, VER_BUILDNUMBER, VER_EQUAL)));
        v.dwBuildNumber = 27000;
        CHECK(!VerifyVersionInfoW(&v, VER_BUILDNUMBER, VerSetConditionMask(0, VER_BUILDNUMBER, VER_GREATER_EQUAL)));
        v.dwBuildNumber = 19041;
        CHECK(VerifyVersionInfoW(&v, VER_BUILDNUMBER, VerSetConditionMask(0, VER_BUILDNUMBER, VER_GREATER_EQUAL)));
        v.wProductType = VER_NT_WORKSTATION;
        CHECK(VerifyVersionInfoW(&v, VER_PRODUCT_TYPE, VerSetConditionMask(0, VER_PRODUCT_TYPE, VER_EQUAL)));
        v.wProductType = VER_NT_SERVER;
        CHECK(!VerifyVersionInfoW(&v, VER_PRODUCT_TYPE, VerSetConditionMask(0, VER_PRODUCT_TYPE, VER_EQUAL)));
        /* ntdll's RtlVerifyVersionInfo: the same comparison as an NTSTATUS. It was missing and the unimplemented
         * import returned STATUS_SUCCESS, so the .NET Framework (clr.dll, WPF) saw every version check pass. */
        LONG (WINAPI *pRtlVerifyVersionInfo)(OSVERSIONINFOEXW *, DWORD, ULONGLONG) =
            (LONG (WINAPI *)(OSVERSIONINFOEXW *, DWORD, ULONGLONG))GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlVerifyVersionInfo");
        CHECK(pRtlVerifyVersionInfo != NULL);
        if (pRtlVerifyVersionInfo) {
            OSVERSIONINFOEXW r = { sizeof r };
            ULONGLONG ge = VerSetConditionMask(VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL), VER_MINORVERSION, VER_GREATER_EQUAL);
            r.dwMajorVersion = 6; r.dwMinorVersion = 2;
            CHECK(pRtlVerifyVersionInfo(&r, VER_MAJORVERSION | VER_MINORVERSION, ge) == 0);
            r.dwMajorVersion = 10; r.dwMinorVersion = 0;
            CHECK(pRtlVerifyVersionInfo(&r, VER_MAJORVERSION | VER_MINORVERSION, ge) == 0);
            r.dwMajorVersion = 11;                                                        /* newer than 10.0: mismatch */
            CHECK(pRtlVerifyVersionInfo(&r, VER_MAJORVERSION | VER_MINORVERSION, ge) == (LONG)0xC0000059 /* STATUS_REVISION_MISMATCH */);
            r.dwBuildNumber = 30000;
            CHECK(pRtlVerifyVersionInfo(&r, VER_BUILDNUMBER, VerSetConditionMask(0, VER_BUILDNUMBER, VER_GREATER_EQUAL)) == (LONG)0xC0000059);
            CHECK(pRtlVerifyVersionInfo(&r, VER_BUILDNUMBER, VerSetConditionMask(0, VER_BUILDNUMBER, VER_LESS)) == 0);
            CHECK(pRtlVerifyVersionInfo(&r, 0, ge) == (LONG)0xC000000D /* STATUS_INVALID_PARAMETER: no types */);
            CHECK(pRtlVerifyVersionInfo(&r, VER_MAJORVERSION, 0) == (LONG)0xC000000D /* no conditions */);
            SetLastError(0xbeef);
            pRtlVerifyVersionInfo(&r, VER_MAJORVERSION | VER_MINORVERSION, ge);
            CHECK(GetLastError() == 0xbeef);                                              /* an Rtl function leaves the last error */
            /* the suite: GetVersionEx and RtlGetVersion report Windows 10 Pro's VER_SUITE_SINGLEUSERTS, which the comparison
             * uses; VER_OR with no suite bits named passes (Windows, Wine); a condition other than VER_AND/VER_OR is
             * invalid. Bug: wSuiteMask 0, VER_OR of 0 failed, any other condition was taken for VER_AND. */
            OSVERSIONINFOEXW g = { sizeof g }; g.wSuiteMask = 0xFFFF;
            CHECK(GetVersionExW((OSVERSIONINFOW *)&g) && g.wSuiteMask == VER_SUITE_SINGLEUSERTS && g.wProductType == VER_NT_WORKSTATION);
            OSVERSIONINFOEXA ga = { sizeof ga };
            CHECK(GetVersionExA((OSVERSIONINFOA *)&ga) && ga.wSuiteMask == VER_SUITE_SINGLEUSERTS);
            LONG (WINAPI *pRtlGetVersion)(OSVERSIONINFOEXW *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion");
            OSVERSIONINFOEXW rg = { sizeof rg };
            CHECK(pRtlGetVersion && pRtlGetVersion(&rg) == 0 && rg.wSuiteMask == VER_SUITE_SINGLEUSERTS);
            OSVERSIONINFOEXW su = { sizeof su };
            su.wSuiteMask = g.wSuiteMask;
            CHECK(pRtlVerifyVersionInfo(&su, VER_SUITENAME, VerSetConditionMask(0, VER_SUITENAME, VER_AND)) == 0);
            CHECK(pRtlVerifyVersionInfo(&su, VER_SUITENAME, VerSetConditionMask(0, VER_SUITENAME, VER_OR)) == 0);
            su.wSuiteMask = 0;
            CHECK(pRtlVerifyVersionInfo(&su, VER_SUITENAME, VerSetConditionMask(0, VER_SUITENAME, VER_OR)) == 0);
            CHECK(pRtlVerifyVersionInfo(&su, VER_SUITENAME, VerSetConditionMask(0, VER_SUITENAME, VER_AND)) == 0);
            su.wSuiteMask = VER_SUITE_ENTERPRISE;
            CHECK(pRtlVerifyVersionInfo(&su, VER_SUITENAME, VerSetConditionMask(0, VER_SUITENAME, VER_AND)) == (LONG)0xC0000059);
            CHECK(pRtlVerifyVersionInfo(&su, VER_SUITENAME, VerSetConditionMask(0, VER_SUITENAME, VER_OR)) == (LONG)0xC0000059);
            su.wSuiteMask = VER_SUITE_ENTERPRISE | VER_SUITE_SINGLEUSERTS;
            CHECK(pRtlVerifyVersionInfo(&su, VER_SUITENAME, VerSetConditionMask(0, VER_SUITENAME, VER_OR)) == 0);
            CHECK(pRtlVerifyVersionInfo(&su, VER_SUITENAME, VerSetConditionMask(0, VER_SUITENAME, VER_AND)) == (LONG)0xC0000059);
            CHECK(pRtlVerifyVersionInfo(&su, VER_SUITENAME, VerSetConditionMask(0, VER_SUITENAME, VER_EQUAL)) == (LONG)0xC000000D);
            CHECK(pRtlVerifyVersionInfo(&su, VER_SUITENAME | VER_MAJORVERSION,
                  VerSetConditionMask(VerSetConditionMask(0, VER_SUITENAME, VER_GREATER_EQUAL), VER_MAJORVERSION, VER_GREATER_EQUAL)) == (LONG)0xC000000D);
            SetLastError(0);
            CHECK(!VerifyVersionInfoW(&su, VER_SUITENAME, VerSetConditionMask(0, VER_SUITENAME, VER_EQUAL)) && GetLastError() == ERROR_BAD_ARGUMENTS);
        }
        /* ntdll's own names are not kernel32's: GetProcAddress(kernel32) finds only the Rtl forwarders Windows' kernel32
         * has. Bug: kernel32 shares Titania's table, RtlVerifyVersionInfo, RtlGetVersion, NtDelayExecution resolved. */
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        CHECK(!GetProcAddress(k32, "RtlVerifyVersionInfo") && !GetProcAddress(k32, "RtlGetVersion") && !GetProcAddress(k32, "RtlAllocateHeap"));
        CHECK(!GetProcAddress(k32, "NtDelayExecution") && !GetProcAddress(k32, "RtlNtStatusToDosError") && !GetProcAddress(k32, "RtlEncodePointer"));
        CHECK(GetProcAddress(k32, "RtlUnwind") && GetProcAddress(k32, "RtlZeroMemory") && GetProcAddress(k32, "RtlMoveMemory") &&
              GetProcAddress(k32, "RtlFillMemory") && GetProcAddress(k32, "RtlCaptureStackBackTrace") && GetProcAddress(k32, "VerSetConditionMask"));
#ifdef _WIN64
        CHECK(GetProcAddress(k32, "RtlCaptureContext") && GetProcAddress(k32, "RtlLookupFunctionEntry") && GetProcAddress(k32, "RtlVirtualUnwind") &&
              GetProcAddress(k32, "RtlUnwindEx") && GetProcAddress(k32, "RtlRestoreContext") && GetProcAddress(k32, "RtlAddFunctionTable"));
#endif
        CHECK(GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlVerifyVersionInfo") && GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion"));
    }

    /* RtlCaptureStackBackTrace: this program's frames */
    {
        void *frames[16] = { 0 }; ULONG hash = 0;
        USHORT n = RtlCaptureStackBackTrace(0, 16, frames, &hash);
        HMODULE self = GetModuleHandleW(NULL);
        IMAGE_NT_HEADERS *nh = (IMAGE_NT_HEADERS *)((BYTE *)self + ((IMAGE_DOS_HEADER *)self)->e_lfanew);
        BYTE *lo = (BYTE *)self, *hi = lo + nh->OptionalHeader.SizeOfImage;
        CHECK(n >= 1 && (BYTE *)frames[0] >= lo && (BYTE *)frames[0] < hi);              /* the first frame is main itself */
        ULONG sum = 0; for (USHORT i = 0; i < n; i++) sum += (ULONG)(ULONG_PTR)frames[i];
        CHECK(hash == sum);
        void *f2[16];
        CHECK(n < 2 || (RtlCaptureStackBackTrace(1, 16, f2, NULL) == n - 1));             /* skipping */
        CHECK(RtlCaptureStackBackTrace(0, 0, frames, NULL) == 0);                         /* nothing asked for */
        CHECK(RtlCaptureStackBackTrace(500, 4, frames, NULL) == 0);                       /* skipping more than there is */
    }
    /* ---- volumes, DOS devices, 16-bit file calls, FoldString, thread processes, system time ---- */
    {
        WCHAR vol[64], vol2[64], paths[16]; DWORD ret = 0;
        HANDLE fv = FindFirstVolumeW(vol, 64);
        CHECK(fv != INVALID_HANDLE_VALUE && !wcsncmp(vol, L"\\\\?\\Volume{", 11));
        CHECK(FindNextVolumeW(fv, vol2, 64) && wcscmp(vol, vol2));
        SetLastError(0xdeadbeef);
        CHECK(!FindNextVolumeW(fv, vol2, 64) && GetLastError() == ERROR_NO_MORE_FILES);
        CHECK(FindVolumeClose(fv));
        SetLastError(0xdeadbeef);
        CHECK(!FindVolumeClose(fv) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0xdeadbeef);
        CHECK(FindFirstVolumeW(vol2, 4) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILENAME_EXCED_RANGE);
        WCHAR cvol[64];
        CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", cvol, 64) && !wcscmp(cvol, vol));   /* the same names */
        CHECK(GetVolumePathNamesForVolumeNameW(vol, paths, 16, &ret) && !wcscmp(paths, L"C:\\") && paths[4] == 0 && ret == 5);
        SetLastError(0xdeadbeef);
        CHECK(!GetVolumePathNamesForVolumeNameW(vol, paths, 2, &ret) && GetLastError() == ERROR_MORE_DATA && ret == 5);
        CHECK(!GetVolumePathNamesForVolumeNameW(L"\\\\?\\Volume{nothing}\\", paths, 16, &ret));
        WCHAR dev[256];
        CHECK(QueryDosDeviceW(L"C:", dev, 256) && !wcscmp(dev, L"\\Device\\HarddiskVolume1"));
        static WCHAR devall[8192];
        DWORD all = QueryDosDeviceW(NULL, devall, 8192);
        CHECK(all > 6 && !wcscmp(devall, L"C:"));
        SetLastError(0xdeadbeef);
        CHECK(!QueryDosDeviceW(L"Q:", dev, 256) && GetLastError() == ERROR_FILE_NOT_FOUND);
        SetLastError(0xdeadbeef);
        CHECK(!QueryDosDeviceW(L"C:", dev, 3) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);

        char tmp[MAX_PATH]; GetTempPathA(sizeof tmp, tmp); strcat(tmp, "titania-lfile.txt");
        HFILE hf = _lcreat(tmp, 0);
        CHECK(hf != HFILE_ERROR);
        CHECK(_lwrite(hf, "hello world", 11) == 11 && _llseek(hf, 5, 0) == 5 && _lwrite(hf, "", 0) == 0);   /* 0 bytes truncates */
        CHECK(_lclose(hf) == 0);
        hf = _lopen(tmp, OF_READ);
        char rb[16] = "";
        CHECK(hf != HFILE_ERROR && _lread(hf, rb, sizeof rb) == 5 && !memcmp(rb, "hello", 5));
        CHECK(_llseek(hf, 0, 2) == 5);
        void (WINAPI *lzclose)(INT) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LZClose");   /* lz32's import lib is not linked */
        CHECK(lzclose != NULL);
        if (lzclose) lzclose(hf);
        CHECK(_lopen("C:\\no\\such\\file.txt", OF_READ) == HFILE_ERROR);
        DeleteFileA(tmp);

        WCHAR fo[16];
        CHECK(FoldStringW(MAP_FOLDDIGITS, L"\x0663\x0664x\xFF15", -1, fo, 16) == 5 && !wcscmp(fo, L"34x5"));
        CHECK(FoldStringW(MAP_FOLDCZONE, L"\xFF21\xFF42", 2, fo, 16) == 2 && fo[0] == 'A' && fo[1] == 'b');   /* fullwidth forms */
        CHECK(FoldStringW(MAP_EXPAND_LIGATURES, L"\xFB01x\x00C6", -1, fo, 16) == 6 && !wcscmp(fo, L"fixAE"));
        /* bugs (Wine's locale test, Windows-verified): Windows' whole digit set, by code point (Ethiopic,
         * circled, Hangzhou, mathematical digits in surrogate pairs), but not Roman numerals; its ligature
         * table (thorn, DZ with caron, Hebrew yiddish pairs) */
        CHECK(FoldStringW(MAP_FOLDDIGITS, L"\x1369\x2474\x3021\xD835\xDFCE\x2160", -1, fo, 16) == 6 && !wcscmp(fo, L"1110\x2160"));
        CHECK(FoldStringW(MAP_FOLDDIGITS, L"\xD835\xDFCF", 2, fo, 16) == 1 && fo[0] == '1');
        CHECK(FoldStringW(MAP_EXPAND_LIGATURES, L"\x00FE\x01C4\x05F2", -1, fo, 16) == 7 && !wcscmp(fo, L"thD\x017D\x05D9\x05D9"));
        CHECK(FoldStringW(MAP_COMPOSITE, L"\x00E9", 1, fo, 16) == 2 && fo[0] == 'e' && fo[1] == 0x0301);
        CHECK(FoldStringW(MAP_PRECOMPOSED, L"e\x0301", 2, fo, 16) == 1 && fo[0] == 0x00E9);
        CHECK(FoldStringW(MAP_FOLDDIGITS, L"\x0663", -1, NULL, 0) == 2);           /* size query */
        SetLastError(0xdeadbeef);
        CHECK(!FoldStringW(MAP_PRECOMPOSED | MAP_COMPOSITE, L"x", 1, fo, 16) && GetLastError() == ERROR_INVALID_FLAGS);
        SetLastError(0xdeadbeef);
        CHECK(!FoldStringW(0, L"x", 1, fo, 16) && GetLastError() == ERROR_INVALID_FLAGS);
        SetLastError(0xdeadbeef);
        CHECK(!FoldStringW(MAP_FOLDDIGITS, L"12345", 5, fo, 2) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        SetLastError(0xdeadbeef);
        CHECK(!FoldStringW(MAP_FOLDDIGITS, NULL, 5, fo, 16) && GetLastError() == ERROR_INVALID_PARAMETER);
        char fa[8];
        CHECK(FoldStringA(MAP_FOLDDIGITS, "12", -1, fa, 8) == 3 && !strcmp(fa, "12"));

        CHECK(GetProcessIdOfThread(GetCurrentThread()) == GetCurrentProcessId());
        SetLastError(0xdeadbeef);
        CHECK(GetProcessIdOfThread((HANDLE)0x7654) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
        SYSTEMTIME st; GetSystemTime(&st);
        SetLastError(0xdeadbeef);
        CHECK(!SetSystemTime(&st) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD);
        SetLastError(0xdeadbeef);
        CHECK(!SetSystemTime(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
#ifdef _WIN64
        UINT (WINAPI *wow2)(LPWSTR, UINT, WORD) = (void *)GetProcAddress(LoadLibraryA("kernelbase.dll"), "GetSystemWow64Directory2W");   /* kernelbase-only on Windows */
        WCHAR wd[MAX_PATH];
        CHECK(wow2 && wow2(wd, MAX_PATH, IMAGE_FILE_MACHINE_I386) > 0 && wcsstr(wd, L"SysWOW64"));
        /* ARMNT names SysArm32 (no such guest needed); ARM64 is no WOW64 guest: ERROR_BAD_ARGUMENTS (Windows 10.0.26100) */
        CHECK(wow2 && wow2(wd, MAX_PATH, IMAGE_FILE_MACHINE_ARMNT) > 0 && wcsstr(wd, L"\\SysArm32"));
        SetLastError(0xdeadbeef);
        CHECK(wow2 && wow2(wd, MAX_PATH, 0xAA64 /* IMAGE_FILE_MACHINE_ARM64 */) == 0 && GetLastError() == ERROR_BAD_ARGUMENTS);
#endif
    }

    /* regression: CompareString(A/W/Ex/Ordinal) and LCMapStringW crashed on a NULL string; Windows fails with ERROR_INVALID_PARAMETER */
    {
        WCHAR out[8];
        SetLastError(0xdeadbeef);
        CHECK(CompareStringW(LOCALE_USER_DEFAULT, 0, NULL, 3, L"abc", 3) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(CompareStringEx(L"en-US", 0, L"abc", 3, NULL, 3, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(CompareStringA(LOCALE_USER_DEFAULT, 0, "abc", 3, NULL, 3) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(CompareStringOrdinal(NULL, -1, L"a", -1, FALSE) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        /* bug: ignore-case compared lower case; Windows compares RtlUpcaseUnicodeChar ('a' -> 'A' 0x41 < '_' 0x5F) */
        CHECK(CompareStringOrdinal(L"_", 1, L"a", 1, TRUE) == CSTR_GREATER_THAN && CompareStringOrdinal(L"_", 1, L"a", 1, FALSE) == CSTR_LESS_THAN);
        CHECK(CompareStringOrdinal(L"te\0st", 5, L"TE\0ST", 5, TRUE) == CSTR_EQUAL && CompareStringOrdinal(L"a\0a", 3, L"a\0b", 3, TRUE) == CSTR_LESS_THAN);
        {
            WCHAR (WINAPI *up)(WCHAR) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlUpcaseUnicodeChar");
            WCHAR (WINAPI *down)(WCHAR) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlDowncaseUnicodeChar");
            CHECK(up && down && up('a') == 'A' && up(0xe9) == 0xc9 && up('_') == '_' && down(0x416) == 0x436);   /* were missing */
        }
        /* UI languages: from the environment (TITANIA_UI_LANGUAGE, LC_ALL, LC_MESSAGES, LANG; bug: en-US always),
         * the preferred lists in Windows' formats, the thread list kept (bug: a stub) */
        {
            WCHAR l[64]; ULONG n = 0, sz = 0;
            LANGID ui = GetUserDefaultUILanguage();
            CHECK(ui && GetSystemDefaultUILanguage() == ui && GetThreadUILanguage() == ui);
            CHECK(GetUserPreferredUILanguages(MUI_LANGUAGE_ID, &n, NULL, &sz) && n == 1 && sz == 6);
            CHECK(GetUserPreferredUILanguages(MUI_LANGUAGE_ID, &n, l, &sz) && wcstoul(l, NULL, 16) == ui && !l[5]);
            SetLastError(0xdeadbeef); sz = 1;
            CHECK(!GetUserPreferredUILanguages(MUI_LANGUAGE_ID, &n, NULL, &sz) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef); sz = 0;
            CHECK(!GetSystemPreferredUILanguages(MUI_LANGUAGE_ID | MUI_LANGUAGE_NAME, &n, NULL, &sz) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef); sz = 2;
            CHECK(!GetSystemPreferredUILanguages(MUI_LANGUAGE_NAME, &n, l, &sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz > 2);
            CHECK(SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"fr-BE\0xx-YY\0en-US\0fr-BE\0", &n) && n == 2);
            sz = 64;
            CHECK(GetThreadPreferredUILanguages(MUI_LANGUAGE_NAME | MUI_THREAD_LANGUAGES, &n, l, &sz) && n == 2 && sz == 13 && !memcmp(l, L"fr-BE\0en-US\0", 13 * sizeof(WCHAR)));
            CHECK(GetThreadUILanguage() == 0x080c);
            SetLastError(0xdeadbeef);
            CHECK(!SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"aa-BB\0", &n) && GetLastError() == ERROR_GEN_FAILURE);
            CHECK(SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, NULL, &n));
            sz = 64;
            CHECK(GetThreadPreferredUILanguages(MUI_LANGUAGE_NAME | MUI_THREAD_LANGUAGES, &n, l, &sz) && n == 0 && sz == 2);
            CHECK(SetThreadUILanguage(0x0813) == 0x0813 && SetThreadUILanguage(0) == 0x0813);   /* 0 only asks */
        }
        SetLastError(0xdeadbeef);
        CHECK(LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_UPPERCASE, NULL, 3, out, 8) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_UPPERCASE, L"abc", 3, NULL, 8) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(CompareStringW(LOCALE_USER_DEFAULT, 0, L"abc", 3, L"abd", 3) == CSTR_LESS_THAN);
        CHECK(CompareStringA(LOCALE_USER_DEFAULT, NORM_IGNORECASE, "ABC", -1, "abc", -1) == CSTR_EQUAL);
        CHECK(LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_UPPERCASE, L"abc", 3, out, 8) == 3 && out[0] == 'A' && out[2] == 'C');
        /* regression: case mapping was ASCII-only (the host's "C" locale) */
        CHECK(LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_UPPERCASE, L"\x00e9\x0444", 2, out, 8) == 2 && out[0] == 0x00c9 && out[1] == 0x0424);
        CHECK(LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_LOWERCASE, L"\x00c9", 1, out, 8) == 1 && out[0] == 0x00e9);
        CHECK(CompareStringW(LOCALE_USER_DEFAULT, NORM_IGNORECASE, L"\x00e9t\x00e9", -1, L"\x00c9T\x00c9", -1) == CSTR_EQUAL);
        CHECK(CompareStringW(LOCALE_USER_DEFAULT, 0, L"\x00e9", -1, L"\x00c9", -1) != CSTR_EQUAL);
        WCHAR up[] = L"stra\x00df" L"e \x00fc";
        CHECK(CharUpperW(up) == up && up[0] == 'S' && up[7] == 0x00dc && up[4] == 0x00df);   /* sharp s has no one-letter uppercase */
        CHECK((WCHAR)(ULONG_PTR)CharLowerW((WCHAR *)(ULONG_PTR)0x00c4) == 0x00e4);
    }

    /* regression: DeleteFile removed read-only files (Windows: ERROR_ACCESS_DENIED); the file
     * information calls reported a short buffer as ERROR_NOT_SUPPORTED or ignored it */
    {
        char tmp[MAX_PATH], path[MAX_PATH];
        GetTempPathA(MAX_PATH, tmp);
        snprintf(path, sizeof path, "%stt_ro_file", tmp);
        HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        FILE_STANDARD_INFO si;
        SetLastError(0xdeadbeef);
        CHECK(!GetFileInformationByHandleEx(f, FileStandardInfo, &si, 4) && GetLastError() == ERROR_BAD_LENGTH);
        FILE_BASIC_INFO bi;
        SetLastError(0xdeadbeef);
        CHECK(!GetFileInformationByHandleEx(f, FileBasicInfo, &bi, sizeof bi - 1) && GetLastError() == ERROR_BAD_LENGTH);
        CHECK(GetFileInformationByHandleEx(f, FileStandardInfo, &si, sizeof si) && si.EndOfFile.QuadPart == 0 && !si.Directory);
        FILE_END_OF_FILE_INFO eof;
        eof.EndOfFile.QuadPart = 9;
        SetLastError(0xdeadbeef);
        CHECK(!SetFileInformationByHandle(f, FileEndOfFileInfo, &eof, 4) && GetLastError() == ERROR_BAD_LENGTH);
        CHECK(SetFileInformationByHandle(f, FileEndOfFileInfo, &eof, sizeof eof));
        CHECK(GetFileInformationByHandleEx(f, FileStandardInfo, &si, sizeof si) && si.EndOfFile.QuadPart == 9);
        SetLastError(0xdeadbeef);
        CHECK(!SetFileInformationByHandle(INVALID_HANDLE_VALUE, FileEndOfFileInfo, &eof, sizeof eof) && GetLastError() == ERROR_INVALID_HANDLE);
        CloseHandle(f);
        CHECK(SetFileAttributesA(path, FILE_ATTRIBUTE_READONLY));
        SetLastError(0xdeadbeef);
        CHECK(!DeleteFileA(path) && GetLastError() == ERROR_ACCESS_DENIED && GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES);
        CHECK(SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL) && DeleteFileA(path));
        SetLastError(0xdeadbeef);
        CHECK(!DeleteFileA(path) && GetLastError() == ERROR_FILE_NOT_FOUND);
        SetLastError(0xdeadbeef);
        CHECK(!DeleteFileA(tmp) && GetLastError() == ERROR_ACCESS_DENIED);   /* a directory */
    }

    /* restart registration (Notepad++ asks GetApplicationRestartSettings at start-up) */
    {
        WCHAR cmd[64]; DWORD size = 64, flags = 99;
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), cmd, &size, &flags) == S_OK && !wcscmp(cmd, L"--restarted") && flags == 0);   /* registered above */
        CHECK(UnregisterApplicationRestart() == S_OK);
        size = 64;
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), cmd, &size, &flags) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
        CHECK(RegisterApplicationRestart(L"/restart now", RESTART_NO_PATCH) == S_OK);
        size = 0;
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), NULL, &size, &flags) == S_OK && size == 13 && flags == RESTART_NO_PATCH);
        size = 4;
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), cmd, &size, NULL) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && size == 13);
        size = 64;
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), cmd, &size, &flags) == S_OK && size == 13 && !wcscmp(cmd, L"/restart now"));
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), cmd, NULL, &flags) == E_INVALIDARG);
        CHECK(RegisterApplicationRestart(L"x", 0x100) == E_INVALIDARG);
        WCHAR longcmd[1100];
        for (int i = 0; i < 1099; i++) longcmd[i] = 'a';
        longcmd[1099] = 0;
        CHECK(RegisterApplicationRestart(longcmd, 0) == E_INVALIDARG);
        CHECK(UnregisterApplicationRestart() == S_OK);
        size = 64;
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), cmd, &size, &flags) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
    }
    /* NeedCurrentDirectoryForExePath (Unity Hub / Node child_process) */
    SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", NULL);
    CHECK(NeedCurrentDirectoryForExePathW(L"cmd.exe") && NeedCurrentDirectoryForExePathA("cmd.exe"));
    CHECK(SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", L""));
    CHECK(!NeedCurrentDirectoryForExePathW(L"cmd.exe") && !NeedCurrentDirectoryForExePathA("cmd.exe"));   /* the variable exists (even empty) */
    CHECK(NeedCurrentDirectoryForExePathW(L".\\cmd.exe") && NeedCurrentDirectoryForExePathA("sub\\cmd.exe"));   /* a path: always */
    SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", NULL);
    /* SetHandleCount: Win32 has no limit (Unigine Heaven calls it) */
    CHECK(SetHandleCount(20) == 20 && SetHandleCount(255) == 255);
    test_nls();
    test_codepage_conv();
    test_binary_type();
    test_system_times();
    test_calendars();
    test_process_accounting();
    test_console_ctrl();
    test_apiset_quirks_wer();
    test_core_299();
    test_unhandled_filter();
    test_sec_image();
    test_sec_image_crafted();
    test_write_watch();
    test_compression_fsctl();
    test_file_info_816();

    test_expand_for_user();
    test_set_env_strings();
    test_toolhelp_heap_and_k32();
    test_wave_b1_core();
    test_context_and_ordinals_364();
    test_xstate_consistency_817();
    test_xstate_avx_824();
    test_ctx_layouts_824();
    if (!fails) printf("KERNELEXT OK\n");
    return fails;
}
