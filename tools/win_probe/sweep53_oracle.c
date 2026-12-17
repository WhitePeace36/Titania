/*
 * sweep53_oracle.c - Sweep Pack 53: Multi-Step Callback-Timing, Async & Re-entrancy Fuzzer #19
 *
 * 5 domains x 200 steps = 1,000 stateful transitions:
 *   1. fuzz.cb_tp        Threadpool work/timer/wait/io objects, cleanup groups, private pools,
 *                        re-submit and close-from-callback, CreateThreadpoolIo misuse
 *   2. fuzz.cb_http      WinHTTP (+ WinINet) async handle tree + status callback lifecycle,
 *                        options, request headers, Crack/CreateUrl (offline: nothing is sent)
 *   3. fuzz.cb_wnd       User32 re-entrant SendMessage chains, SendMessageTimeout/Callback,
 *                        posted-message pumping, GWLP_WNDPROC subclassing, WH_CALLWNDPROC
 *                        thread hook, destroying self/child inside a WM_USER handler
 *   4. fuzz.cb_apc       QueueUserAPC + alertable SleepEx/WaitFor*Ex/SignalObjectAndWait,
 *                        ReadFileEx/WriteFileEx completion routines, CancelIo/CancelIoEx
 *   5. fuzz.cb_pipe_iocp Overlapped named pipes (byte/message), ERROR_MORE_DATA, Peek/Transact,
 *                        Disconnect/reconnect, IOCP post/dequeue/Ex, close cancelling pending I/O
 *
 * Static imports: ONLY kernel32.dll + CRT (user32/winhttp/wininet via GetProcAddress).
 * Every step draws the same fixed rng values up front, so a divergent API result never shifts
 * the rng stream. Only deterministic fields are logged (no pointers, PIDs, TIDs or timings).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494153ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, unsigned long gle, const char *extra)
{
    printf("%s\t%s\t%lu\t%s\n", key, val, gle, (extra && extra[0]) ? extra : "-");
}

/* via void *: keeps -Wcast-function-type quiet on FARPROC casts */
static void *gpa(HMODULE h, const char *name)
{
    return h ? (void *)GetProcAddress(h, name) : NULL;
}

static void fill_pat(uint8_t *b, size_t n, uint32_t seed)
{
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(seed * 31u + (uint32_t)i * 7u);
}

/* Wait for an overlapped op started with `ok`; a pending op not done within wait_ms is cancelled.
 * Returns the final result; *bytes / *gle get the final values. */
static BOOL ov_finish(HANDLE h, OVERLAPPED *ov, BOOL ok, DWORD wait_ms, DWORD *bytes, DWORD *gle)
{
    DWORD e = ok ? 0 : GetLastError();
    *bytes = 0;
    if (!ok && e != ERROR_IO_PENDING && e != ERROR_MORE_DATA) { *gle = e; return FALSE; }
    if (!ok && e == ERROR_IO_PENDING && WaitForSingleObject(ov->hEvent, wait_ms) != WAIT_OBJECT_0)
        CancelIoEx(h, ov);
    ok = GetOverlappedResult(h, ov, bytes, TRUE);
    *gle = ok ? 0 : GetLastError();
    return ok;
}

static void tmp_path(WCHAR *out, const WCHAR *tag)
{
    WCHAR dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, dir);
    if (!n || n >= MAX_PATH) lstrcpyW(dir, L".\\");
    _snwprintf(out, MAX_PATH, L"%ls%ls_%lu.tmp", dir, tag, (unsigned long)GetCurrentProcessId());
    out[MAX_PATH - 1] = 0;
}

/* =========================================================================
 * DOMAIN 1: Threadpool callbacks (200 steps)
 * ========================================================================= */
static volatile LONG g_tp_cnt, g_tp_re, g_tp_tcnt, g_tp_ttarget, g_tp_wres, g_tp_iores, g_tp_iobytes;
static HANDLE g_tp_evt;

static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK w)
{
    (void)inst; (void)ctx; (void)w;
    InterlockedIncrement(&g_tp_cnt);
}

static VOID CALLBACK tp_simple_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)ctx;
    InterlockedIncrement(&g_tp_cnt);
    SetEventWhenCallbackReturns(inst, g_tp_evt);
}

static VOID CALLBACK tp_resubmit_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK w)
{
    (void)ctx;
    if (InterlockedIncrement(&g_tp_re) == 1) SubmitThreadpoolWork(w);
    else SetEventWhenCallbackReturns(inst, g_tp_evt);
}

static VOID CALLBACK tp_selfclose_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK w)
{
    (void)ctx;
    InterlockedIncrement(&g_tp_re);
    CloseThreadpoolWork(w);
    SetEventWhenCallbackReturns(inst, g_tp_evt);
}

static VOID CALLBACK tp_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER t)
{
    (void)inst; (void)ctx; (void)t;
    if (InterlockedIncrement(&g_tp_tcnt) == g_tp_ttarget) SetEvent(g_tp_evt);
}

static VOID CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT w, TP_WAIT_RESULT r)
{
    (void)ctx; (void)w;
    InterlockedExchange(&g_tp_wres, (LONG)r);
    InterlockedIncrement(&g_tp_cnt);
    SetEventWhenCallbackReturns(inst, g_tp_evt);
}

static VOID CALLBACK tp_io_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PVOID ov, ULONG res, ULONG_PTR bytes, PTP_IO io)
{
    (void)ctx; (void)ov; (void)io;
    InterlockedExchange(&g_tp_iores, (LONG)res);
    InterlockedExchange(&g_tp_iobytes, (LONG)bytes);
    SetEventWhenCallbackReturns(inst, g_tp_evt);
}

static void ft_rel_ms(FILETIME *ft, uint32_t ms)
{
    ULARGE_INTEGER u;
    u.QuadPart = (ULONGLONG)(-(LONGLONG)ms * 10000);
    ft->dwLowDateTime = u.LowPart;
    ft->dwHighDateTime = u.HighPart;
}

static void fuzz_cb_tp(void)
{
    g_rng = 0x43425F5450353301ULL;
    g_tp_evt = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE sig = CreateEventW(NULL, TRUE, FALSE, NULL);
    PTP_WORK works[4] = { NULL, NULL, NULL, NULL };
    PTP_TIMER timer = NULL;
    PTP_WAIT waitobj = NULL;
    PTP_IO tio = NULL;
    WCHAR path[MAX_PATH];
    tmp_path(path, L"s53tpio");
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    static OVERLAPPED ov;
    static uint8_t iobuf[2048];

    for (int step = 0; step < 200; step++) {
        char k[40], val[128], ex[128];
        snprintf(k, sizeof(k), "fuzz.cb_tp.%03d", step);
        uint32_t op = rng_u32(9);
        uint32_t a = rng_u32(1024);
        uint32_t b = rng_u32(1024);
        unsigned long gle = 0;
        ex[0] = 0;
        ResetEvent(g_tp_evt);

        if (op == 0) {
            uint32_t s = a % 4;
            if (!works[s]) {
                SetLastError(0);
                works[s] = CreateThreadpoolWork(tp_work_cb, NULL, NULL);
                gle = works[s] ? 0 : GetLastError();
                snprintf(val, sizeof(val), "wcreate:%u:%d", s, works[s] != NULL);
            } else {
                WaitForThreadpoolWorkCallbacks(works[s], (b & 1) ? TRUE : FALSE);
                CloseThreadpoolWork(works[s]);
                works[s] = NULL;
                snprintf(val, sizeof(val), "wclose:%u:%u", s, b & 1);
            }
        } else if (op == 1) {
            uint32_t s = a % 4, n = 1 + b % 3;
            if (works[s]) {
                LONG c0 = g_tp_cnt;
                for (uint32_t i = 0; i < n; i++) SubmitThreadpoolWork(works[s]);
                WaitForThreadpoolWorkCallbacks(works[s], FALSE);
                snprintf(val, sizeof(val), "wsubmit:%u:%u:%ld", s, n, (long)(g_tp_cnt - c0));
            } else {
                snprintf(val, sizeof(val), "wsubmit:%u:empty", s);
            }
        } else if (op == 2) {
            LONG c0 = g_tp_cnt;
            BOOL ok = TrySubmitThreadpoolCallback(tp_simple_cb, NULL, NULL);
            gle = ok ? 0 : GetLastError();
            DWORD wr = ok ? WaitForSingleObject(g_tp_evt, 3000) : 0xFFu;
            snprintf(val, sizeof(val), "trysubmit:%d:%lu:%ld", ok, (unsigned long)wr, (long)(g_tp_cnt - c0));
        } else if (op == 3) {
            uint32_t mode = a % 4;
            if (!timer) timer = CreateThreadpoolTimer(tp_timer_cb, NULL, NULL);
            if (!timer) {
                snprintf(val, sizeof(val), "timer:create_fail");
                gle = GetLastError();
            } else if (mode == 3) {
                SetThreadpoolTimer(timer, NULL, 0, 0);
                WaitForThreadpoolTimerCallbacks(timer, TRUE);
                CloseThreadpoolTimer(timer);
                timer = NULL;
                snprintf(val, sizeof(val), "timer:close");
            } else {
                FILETIME ft;
                DWORD wr = 0xFFu;
                g_tp_ttarget = g_tp_tcnt + (mode == 2 ? 3 : 1);
                if (mode == 1) ft_rel_ms(&ft, 3600000u);
                else ft_rel_ms(&ft, 1 + b % 5);
                SetThreadpoolTimer(timer, &ft, mode == 2 ? 2 : 0, 0);
                int set1 = mode == 1 ? (int)IsThreadpoolTimerSet(timer) : -1;   /* short timers may fire first */
                if (mode != 1) wr = WaitForSingleObject(g_tp_evt, 3000);
                SetThreadpoolTimer(timer, NULL, 0, 0);
                WaitForThreadpoolTimerCallbacks(timer, TRUE);
                BOOL set2 = IsThreadpoolTimerSet(timer);
                snprintf(val, sizeof(val), "timer:%u:%d:%lu:%d", mode, set1, (unsigned long)wr, set2);
            }
        } else if (op == 4) {
            uint32_t mode = a % 3;
            if (!waitobj) waitobj = CreateThreadpoolWait(tp_wait_cb, NULL, NULL);
            if (!waitobj) {
                snprintf(val, sizeof(val), "wait:create_fail");
                gle = GetLastError();
            } else {
                LONG c0 = g_tp_cnt;
                DWORD wr = 0xFFu;
                FILETIME ft;
                g_tp_wres = -1;
                ResetEvent(sig);
                if (mode == 0) {
                    SetThreadpoolWait(waitobj, sig, NULL);
                    SetEvent(sig);
                    wr = WaitForSingleObject(g_tp_evt, 3000);
                } else if (mode == 1) {
                    ft_rel_ms(&ft, 1 + b % 4);
                    SetThreadpoolWait(waitobj, sig, &ft);
                    wr = WaitForSingleObject(g_tp_evt, 3000);
                } else {
                    SetThreadpoolWait(waitobj, sig, NULL);
                    SetThreadpoolWait(waitobj, NULL, NULL);
                }
                WaitForThreadpoolWaitCallbacks(waitobj, FALSE);
                ResetEvent(sig);
                snprintf(val, sizeof(val), "wait:%u:%lu:%ld:%ld", mode, (unsigned long)wr,
                         (long)g_tp_wres, (long)(g_tp_cnt - c0));
            }
        } else if (op == 5) {
            uint32_t n = 1 + a % 3;
            int submit = (int)(b & 1);
            BOOL cancel = (!submit && (b & 2)) ? TRUE : FALSE;
            PTP_CLEANUP_GROUP grp = CreateThreadpoolCleanupGroup();
            if (!grp) {
                gle = GetLastError();
                snprintf(val, sizeof(val), "cgroup:create_fail");
            } else {
                TP_CALLBACK_ENVIRON env;
                InitializeThreadpoolEnvironment(&env);
                SetThreadpoolCallbackCleanupGroup(&env, grp, NULL);
                LONG c0 = g_tp_cnt;
                uint32_t made = 0;
                for (uint32_t i = 0; i < n; i++) {
                    PTP_WORK w = CreateThreadpoolWork(tp_work_cb, NULL, &env);
                    if (!w) continue;
                    made++;
                    if (submit) SubmitThreadpoolWork(w);
                }
                CloseThreadpoolCleanupGroupMembers(grp, cancel, NULL);
                CloseThreadpoolCleanupGroup(grp);
                DestroyThreadpoolEnvironment(&env);
                snprintf(val, sizeof(val), "cgroup:%u:%u:%d:%d:%ld", n, made, submit, cancel, (long)(g_tp_cnt - c0));
            }
        } else if (op == 6) {
            uint32_t mode = a % 2;
            g_tp_re = 0;
            PTP_WORK w = CreateThreadpoolWork(mode ? tp_selfclose_cb : tp_resubmit_cb, NULL, NULL);
            DWORD wr = 0xFFu;
            if (w) {
                SubmitThreadpoolWork(w);
                wr = WaitForSingleObject(g_tp_evt, 3000);
                if (!mode) {
                    WaitForThreadpoolWorkCallbacks(w, FALSE);
                    CloseThreadpoolWork(w);
                }
            } else {
                gle = GetLastError();
            }
            snprintf(val, sizeof(val), "%s:%d:%lu:%ld", mode ? "selfclose" : "resubmit", w != NULL,
                     (unsigned long)wr, (long)g_tp_re);
        } else if (op == 7) {
            uint32_t mode = a % 4;
            if (mode == 3) {
                SetLastError(0);
                /* hf only while tio holds it: a second binding must fail, a closed one would orphan hf */
                PTP_IO bad = CreateThreadpoolIo(((b & 1) || !tio) ? INVALID_HANDLE_VALUE : hf, tp_io_cb, NULL, NULL);
                gle = bad ? 0 : GetLastError();
                if (bad) CloseThreadpoolIo(bad);
                snprintf(val, sizeof(val), "io_misuse:%d:%d", (b & 1) || !tio, bad != NULL);
            } else if (hf == INVALID_HANDLE_VALUE) {
                snprintf(val, sizeof(val), "io:nofile");
            } else {
                if (!tio) tio = CreateThreadpoolIo(hf, tp_io_cb, NULL, NULL);
                if (!tio) {
                    gle = GetLastError();
                    snprintf(val, sizeof(val), "io:create_fail");
                } else {
                    uint32_t off = (b % 8) * 256, len = 1 + (a * 13u) % 512;
                    memset(&ov, 0, sizeof(ov));
                    ov.Offset = off;
                    g_tp_iores = -1;
                    g_tp_iobytes = -1;
                    fill_pat(iobuf, len, b);
                    StartThreadpoolIo(tio);
                    BOOL ok = (mode == 0) ? WriteFile(hf, iobuf, len, NULL, &ov)
                                          : ReadFile(hf, iobuf, len, NULL, &ov);
                    DWORD e = ok ? 0 : GetLastError();
                    long fin, fbytes = 0;
                    /* NTFS may fail a past-EOF read inline or via the completion: log one final status */
                    if (!ok && e != ERROR_IO_PENDING) {
                        CancelThreadpoolIo(tio);
                        fin = (long)e;
                    } else if (WaitForSingleObject(g_tp_evt, 3000) == WAIT_OBJECT_0) {
                        fin = (long)g_tp_iores;
                        fbytes = (long)g_tp_iobytes;
                    } else {
                        fin = -2;   /* no callback */
                    }
                    WaitForThreadpoolIoCallbacks(tio, FALSE);
                    uint32_t c = (mode != 0 && fin == 0 && fbytes > 0) ? crc32_buf(iobuf, (size_t)fbytes) : 0;
                    snprintf(val, sizeof(val), "io:%s:%u:%u:%ld:%ld", mode == 0 ? "w" : "r", off, len, fin, fbytes);
                    snprintf(ex, sizeof(ex), "crc=%08X", c);
                }
            }
        } else {
            uint32_t mode = a % 3;
            if (mode == 0) {
                PTP_POOL pool = CreateThreadpool(NULL);
                if (!pool) {
                    gle = GetLastError();
                    snprintf(val, sizeof(val), "pool:create_fail");
                } else {
                    DWORD mx = 1 + b % 4;
                    SetThreadpoolThreadMaximum(pool, mx);
                    BOOL mn = SetThreadpoolThreadMinimum(pool, 1);
                    TP_CALLBACK_ENVIRON env;
                    InitializeThreadpoolEnvironment(&env);
                    SetThreadpoolCallbackPool(&env, pool);
                    PTP_WORK w = CreateThreadpoolWork(tp_work_cb, NULL, &env);
                    LONG c0 = g_tp_cnt;
                    if (w) {
                        SubmitThreadpoolWork(w);
                        SubmitThreadpoolWork(w);
                        WaitForThreadpoolWorkCallbacks(w, FALSE);
                        CloseThreadpoolWork(w);
                    }
                    CloseThreadpool(pool);
                    DestroyThreadpoolEnvironment(&env);
                    snprintf(val, sizeof(val), "pool:%lu:%d:%d:%ld", (unsigned long)mx, mn, w != NULL, (long)(g_tp_cnt - c0));
                }
            } else if (mode == 1) {
                PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup();
                if (g) {
                    CloseThreadpoolCleanupGroupMembers(g, (b & 1) ? TRUE : FALSE, NULL);
                    CloseThreadpoolCleanupGroup(g);
                }
                snprintf(val, sizeof(val), "cgroup_empty:%d", g != NULL);
            } else {
                PTP_WORK w = CreateThreadpoolWork(tp_work_cb, NULL, NULL);
                LONG c0 = g_tp_cnt;
                if (w) {
                    /* close with no outstanding callbacks, then a second object reusing the slot */
                    CloseThreadpoolWork(w);
                    w = CreateThreadpoolWork(tp_work_cb, NULL, NULL);
                    if (w) {
                        SubmitThreadpoolWork(w);
                        WaitForThreadpoolWorkCallbacks(w, FALSE);
                        CloseThreadpoolWork(w);
                    }
                }
                snprintf(val, sizeof(val), "wreopen:%d:%ld", w != NULL, (long)(g_tp_cnt - c0));
            }
        }
        emit(k, val, gle, ex);
    }

    for (int i = 0; i < 4; i++)
        if (works[i]) { WaitForThreadpoolWorkCallbacks(works[i], FALSE); CloseThreadpoolWork(works[i]); }
    if (timer) { SetThreadpoolTimer(timer, NULL, 0, 0); WaitForThreadpoolTimerCallbacks(timer, TRUE); CloseThreadpoolTimer(timer); }
    if (waitobj) { SetThreadpoolWait(waitobj, NULL, NULL); WaitForThreadpoolWaitCallbacks(waitobj, TRUE); CloseThreadpoolWait(waitobj); }
    if (tio) { WaitForThreadpoolIoCallbacks(tio, FALSE); CloseThreadpoolIo(tio); }
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    CloseHandle(sig);
    CloseHandle(g_tp_evt);
    g_tp_evt = NULL;
}

/* =========================================================================
 * DOMAIN 2: WinHTTP / WinINet async handle + callback lifecycle (200 steps, offline)
 * ========================================================================= */
#define WH_FLAG_ASYNC           0x10000000u
#define WH_ALL_NOTIFICATIONS    0xFFFFFFFFu
#define WH_STATUS_HANDLE_CLOSE  0x00000800u
#define WH_INVALID_CB           ((void *)(LONG_PTR)-1)
#define WI_STATUS_HANDLE_CLOSE  70u

typedef struct {
    DWORD dwStructSize;
    LPWSTR lpszScheme;   DWORD dwSchemeLength;   int nScheme;
    LPWSTR lpszHostName; DWORD dwHostNameLength; WORD nPort;
    LPWSTR lpszUserName; DWORD dwUserNameLength;
    LPWSTR lpszPassword; DWORD dwPasswordLength;
    LPWSTR lpszUrlPath;  DWORD dwUrlPathLength;
    LPWSTR lpszExtraInfo; DWORD dwExtraInfoLength;
} WH_URLC;

typedef void (CALLBACK *PFN_HttpCb)(void *, DWORD_PTR, DWORD, void *, DWORD);

static volatile LONG g_http_mask, g_http_close, g_http_inline;
static volatile LONG g_wi_codes[8], g_wi_ncodes;
static DWORD g_main_tid;
static HANDLE g_http_evt;

static void atomic_or(volatile LONG *p, LONG v)
{
    LONG o;
    do { o = *p; } while (InterlockedCompareExchange(p, o | v, o) != o);
}

static void CALLBACK wh_cb(void *h, DWORD_PTR ctx, DWORD status, void *info, DWORD len)
{
    (void)h; (void)ctx; (void)info; (void)len;
    atomic_or(&g_http_mask, (LONG)status);
    if (status == WH_STATUS_HANDLE_CLOSE) {
        if (GetCurrentThreadId() == g_main_tid) InterlockedIncrement(&g_http_inline);
        InterlockedIncrement(&g_http_close);
        SetEvent(g_http_evt);
    }
}

static void CALLBACK wi_cb(void *h, DWORD_PTR ctx, DWORD status, void *info, DWORD len)
{
    (void)h; (void)ctx; (void)info; (void)len;
    LONG i = InterlockedIncrement(&g_wi_ncodes) - 1;
    if (i < 8) g_wi_codes[i] = (LONG)status;
    if (status == WI_STATUS_HANDLE_CLOSE) {
        if (GetCurrentThreadId() == g_main_tid) InterlockedIncrement(&g_http_inline);
        SetEvent(g_http_evt);
    }
}

static int cb_kind(void *prev)
{
    if (prev == NULL) return 0;
    if (prev == (void *)wh_cb || prev == (void *)wi_cb) return 1;
    if (prev == WH_INVALID_CB) return 2;
    return 3;
}

typedef BOOL (WINAPI *PFN_WhClose)(void *);

/* Close an extra handle; with a callback, wait for its HANDLE_CLOSING so it cannot leak into a later step. */
static void wh_close_wait(PFN_WhClose pClose, void *h, int cb)
{
    ResetEvent(g_http_evt);
    pClose(h);
    if (cb) WaitForSingleObject(g_http_evt, 2000);
}

static void fuzz_cb_http(void)
{
    g_rng = 0x43425F4854545002ULL;
    HMODULE hw = LoadLibraryA("winhttp.dll");
    HMODULE hi = LoadLibraryA("wininet.dll");

    typedef void *  (WINAPI *PFN_Open)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef BOOL    (WINAPI *PFN_Close)(void *);
    typedef void *  (WINAPI *PFN_SetCb)(void *, PFN_HttpCb, DWORD, DWORD_PTR);
    typedef void *  (WINAPI *PFN_Connect)(void *, LPCWSTR, WORD, DWORD);
    typedef void *  (WINAPI *PFN_OpenReq)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
    typedef BOOL    (WINAPI *PFN_SetOpt)(void *, DWORD, void *, DWORD);
    typedef BOOL    (WINAPI *PFN_QueryOpt)(void *, DWORD, void *, DWORD *);
    typedef BOOL    (WINAPI *PFN_AddHdr)(void *, LPCWSTR, DWORD, DWORD);
    typedef BOOL    (WINAPI *PFN_QueryHdr)(void *, DWORD, LPCWSTR, void *, DWORD *, DWORD *);
    typedef BOOL    (WINAPI *PFN_Crack)(LPCWSTR, DWORD, DWORD, WH_URLC *);
    typedef BOOL    (WINAPI *PFN_Create)(WH_URLC *, DWORD, LPWSTR, DWORD *);
    typedef void *  (WINAPI *PFN_IOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef void *  (WINAPI *PFN_ISetCb)(void *, PFN_HttpCb);
    typedef void *  (WINAPI *PFN_IConnect)(void *, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
    typedef void *  (WINAPI *PFN_IOpenReq)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD, DWORD_PTR);
    typedef BOOL    (WINAPI *PFN_IClose)(void *);

    PFN_Open     pOpen  = (PFN_Open)gpa(hw, "WinHttpOpen");
    PFN_Close    pClose = (PFN_Close)gpa(hw, "WinHttpCloseHandle");
    PFN_SetCb    pSetCb = (PFN_SetCb)gpa(hw, "WinHttpSetStatusCallback");
    PFN_Connect  pConn  = (PFN_Connect)gpa(hw, "WinHttpConnect");
    PFN_OpenReq  pOReq  = (PFN_OpenReq)gpa(hw, "WinHttpOpenRequest");
    PFN_SetOpt   pSOpt  = (PFN_SetOpt)gpa(hw, "WinHttpSetOption");
    PFN_QueryOpt pQOpt  = (PFN_QueryOpt)gpa(hw, "WinHttpQueryOption");
    PFN_AddHdr   pAddH  = (PFN_AddHdr)gpa(hw, "WinHttpAddRequestHeaders");
    PFN_QueryHdr pQHdr  = (PFN_QueryHdr)gpa(hw, "WinHttpQueryHeaders");
    PFN_Crack    pCrack = (PFN_Crack)gpa(hw, "WinHttpCrackUrl");
    PFN_Create   pCUrl  = (PFN_Create)gpa(hw, "WinHttpCreateUrl");
    PFN_IOpen    pIOpen = (PFN_IOpen)gpa(hi, "InternetOpenW");
    PFN_ISetCb   pISetC = (PFN_ISetCb)gpa(hi, "InternetSetStatusCallbackW");
    PFN_IConnect pIConn = (PFN_IConnect)gpa(hi, "InternetConnectW");
    PFN_IOpenReq pIOReq = (PFN_IOpenReq)gpa(hi, "HttpOpenRequestW");
    PFN_IClose   pIClos = (PFN_IClose)gpa(hi, "InternetCloseHandle");
    int have_wh = pOpen && pClose && pSetCb && pConn && pOReq && pSOpt && pQOpt && pAddH && pQHdr && pCrack && pCUrl;
    int have_wi = pIOpen && pISetC && pIConn && pIOReq && pIClos;

    g_main_tid = GetCurrentThreadId();
    g_http_evt = CreateEventW(NULL, FALSE, FALSE, NULL);
    void *h[3] = { NULL, NULL, NULL };      /* session, connect, request */
    int hcb[3] = { 0, 0, 0 };               /* status callback installed (inherited at creation) */
    void *wi[3] = { NULL, NULL, NULL };
    int wh_async = 0, wi_async = 0;   /* inline-close flag is only defined for synchronous trees */

    static const WCHAR *kHdrs[6] = { L"X-A: 1", L"X-A: 2", L"X-B: q\r\nX-C: r", L"Bad Header", L"", L"Host: example.invalid" };
    static const DWORD kHdrFl[5] = { 0x20000000u, 0x80000000u, 0x10000000u, 0x40000000u, 0 };
    static const WCHAR *kUrls[6] = { L"http://u:p@host:81/p?q#f", L"https://x/", L"ftp://x/y", L"notaurl",
                                     L"http://[::1]:8080/a", L"http://a/%41%20b" };
    static const DWORD kOpts[8] = { 3, 5, 6, 45, 73, 88, 31, 9999 };
    static const WORD kPorts[4] = { 80, 443, 8080, 0 };
    static const WCHAR *kVerbs[4] = { L"GET", L"POST", L"HEAD", NULL };
    static const DWORD kReqFl[4] = { 0, 0x00800000u, 0x40u, 0x100u };

    for (int step = 0; step < 200; step++) {
        char k[40], val[160], ex[128];
        snprintf(k, sizeof(k), "fuzz.cb_http.%03d", step);
        uint32_t op = rng_u32(9);
        uint32_t a = rng_u32(1024);
        uint32_t b = rng_u32(1024);
        unsigned long gle = 0;
        ex[0] = 0;

        if ((op <= 7 && !have_wh) || (op == 8 && !have_wi)) {
            emit(k, "skip", 0, "-");
            continue;
        }
        if (op == 0) {
            /* open session, or close the deepest open handle */
            int lvl = h[2] ? 2 : h[1] ? 1 : h[0] ? 0 : -1;
            if (lvl < 0) {
                DWORD fl = (a & 1) ? WH_FLAG_ASYNC : 0;
                SetLastError(0);
                h[0] = pOpen(L"S53Probe/1.0", 1 /* NO_PROXY */, NULL, NULL, fl);
                wh_async = (int)(a & 1);
                gle = h[0] ? 0 : GetLastError();
                hcb[0] = 0;
                snprintf(val, sizeof(val), "open:%u:%d", a & 1, h[0] != NULL);
            } else {
                g_http_mask = 0; g_http_close = 0; g_http_inline = 0;
                ResetEvent(g_http_evt);
                BOOL ok = pClose(h[lvl]);
                gle = ok ? 0 : GetLastError();
                DWORD wr = hcb[lvl] ? WaitForSingleObject(g_http_evt, 2000) : 0xFFu;
                h[lvl] = NULL;
                snprintf(val, sizeof(val), "close:%d:%d:%lu:%08lX:%ld:%ld", lvl, ok, (unsigned long)wr,
                         (unsigned long)g_http_mask, (long)g_http_close, wh_async ? -1L : (long)g_http_inline);
            }
        } else if (op == 1) {
            uint32_t lvl = a % 3;
            int install = (int)(b & 1);
            SetLastError(0);
            void *prev = pSetCb(h[lvl], install ? (PFN_HttpCb)wh_cb : NULL, WH_ALL_NOTIFICATIONS, 0);
            gle = (prev == WH_INVALID_CB) ? GetLastError() : 0;
            if (h[lvl] && prev != WH_INVALID_CB) hcb[lvl] = install;
            snprintf(val, sizeof(val), "setcb:%u:%d:%d:%d", lvl, h[lvl] != NULL, install, cb_kind(prev));
        } else if (op == 2) {
            WORD port = kPorts[a % 4];
            int empty = (b % 5) == 0;
            g_http_mask = 0;
            SetLastError(0);
            void *c = pConn(h[0], empty ? L"" : L"127.0.0.1", port, 0);
            gle = c ? 0 : GetLastError();
            if (c && !h[1]) { h[1] = c; hcb[1] = hcb[0]; }
            else if (c) wh_close_wait(pClose, c, hcb[0]);
            snprintf(val, sizeof(val), "connect:%d:%u:%d:%d:%08lX", h[0] != NULL, (unsigned)port, empty,
                     c != NULL, (unsigned long)(g_http_mask & 0x400));
        } else if (op == 3) {
            const WCHAR *verb = kVerbs[a % 4];
            DWORD fl = kReqFl[b % 4];
            void *parent = h[2] ? h[0] : h[1];   /* with a request open: wrong handle type */
            g_http_mask = 0;
            SetLastError(0);
            void *r = pOReq(parent, verb, L"/a?b=c d", NULL, NULL, NULL, fl);
            gle = r ? 0 : GetLastError();
            if (r && !h[2]) { h[2] = r; hcb[2] = hcb[1]; }
            else if (r) wh_close_wait(pClose, r, h[2] ? hcb[0] : hcb[1]);
            snprintf(val, sizeof(val), "openreq:%d:%u:%lX:%d:%08lX", h[2] != NULL, a % 4, (unsigned long)fl,
                     r != NULL, (unsigned long)(g_http_mask & 0x400));
        } else if (op == 4) {
            uint32_t lvl = a % 3;
            DWORD opt = kOpts[b % 8];
            uint32_t szk = (a / 3) % 3;
            DWORD_PTR v = (opt == 45) ? (DWORD_PTR)(0x5300u + b) : (DWORD_PTR)(1000u + (b % 7) * 1000u);
            DWORD dv = (DWORD)v;
            void *buf = (opt == 45) ? (void *)&v : (void *)&dv;
            DWORD full = (opt == 45) ? (DWORD)sizeof(DWORD_PTR) : (DWORD)sizeof(DWORD);
            DWORD sz = szk == 0 ? full : szk == 1 ? 2 : 0;
            SetLastError(0);
            BOOL sok = pSOpt(h[lvl], opt, buf, sz);
            DWORD sgle = sok ? 0 : GetLastError();
            DWORD_PTR q = 0;
            DWORD qlen = full;
            SetLastError(0);
            BOOL qok = pQOpt(h[lvl], opt, &q, &qlen);
            gle = qok ? 0 : GetLastError();
            snprintf(val, sizeof(val), "opt:%u:%d:%lu:%lu:%d:%lu:%d", lvl, h[lvl] != NULL, (unsigned long)opt,
                     (unsigned long)sz, sok, (unsigned long)sgle, qok);
            snprintf(ex, sizeof(ex), "q=%llu:len=%lu", (unsigned long long)(qok ? q : 0), (unsigned long)qlen);
        } else if (op == 5) {
            const WCHAR *hdr = kHdrs[a % 6];
            DWORD fl = kHdrFl[b % 5];
            DWORD len = (b & 8) ? (DWORD)-1L : (DWORD)lstrlenW(hdr);
            SetLastError(0);
            BOOL ok = pAddH(h[2], hdr, len, fl);
            DWORD agle = ok ? 0 : GetLastError();
            WCHAR out[512];
            DWORD olen = sizeof(out);
            memset(out, 0, sizeof(out));
            SetLastError(0);
            BOOL qok = h[2] ? pQHdr(h[2], 22u | 0x80000000u, NULL, out, &olen, NULL) : FALSE;
            gle = qok ? 0 : GetLastError();
            snprintf(val, sizeof(val), "addhdr:%d:%u:%lX:%d:%lu:%d:%lu", h[2] != NULL, a % 6, (unsigned long)fl,
                     ok, (unsigned long)agle, qok, (unsigned long)(qok ? olen : 0));
            snprintf(ex, sizeof(ex), "crc=%08X", qok ? crc32_buf(out, olen < sizeof(out) ? olen : sizeof(out)) : 0u);
        } else if (op == 6) {
            const WCHAR *url = kUrls[a % 6];
            uint32_t fk = b % 3;
            DWORD fl = fk == 0 ? 0 : fk == 1 ? 0x10000000u : 0x80000000u;
            WH_URLC uc;
            memset(&uc, 0, sizeof(uc));
            uc.dwStructSize = sizeof(uc);
            uc.dwSchemeLength = uc.dwHostNameLength = uc.dwUserNameLength = (DWORD)-1L;
            uc.dwPasswordLength = uc.dwUrlPathLength = uc.dwExtraInfoLength = (DWORD)-1L;
            SetLastError(0);
            BOOL ok = pCrack(url, 0, fl, &uc);
            gle = ok ? 0 : GetLastError();
            snprintf(val, sizeof(val), "crack:%u:%u:%d:%d:%u", a % 6, fk, ok, ok ? uc.nScheme : 0, ok ? (unsigned)uc.nPort : 0u);
            snprintf(ex, sizeof(ex), "len=%lu,%lu,%lu,%lu,%lu,%lu", (unsigned long)uc.dwSchemeLength,
                     (unsigned long)uc.dwHostNameLength, (unsigned long)uc.dwUserNameLength,
                     (unsigned long)uc.dwPasswordLength, (unsigned long)uc.dwUrlPathLength,
                     (unsigned long)uc.dwExtraInfoLength);
        } else if (op == 7) {
            WH_URLC uc;
            WCHAR out[256];
            memset(&uc, 0, sizeof(uc));
            memset(out, 0, sizeof(out));
            uc.dwStructSize = sizeof(uc);
            uc.nScheme = (a & 1) ? 2 : 1;
            uc.lpszHostName = (WCHAR *)L"h.example";
            uc.nPort = (WORD)((b % 3) == 0 ? 0 : (b % 3) == 1 ? 80 : 8443);
            uc.lpszUrlPath = (WCHAR *)((a & 2) ? L"/x y" : L"/p");
            uc.lpszExtraInfo = (a & 4) ? (WCHAR *)L"?q=1" : NULL;
            DWORD fl = (b & 8) ? 0x80000000u : 0;
            DWORD need = 0;
            SetLastError(0);
            BOOL ok0 = pCUrl(&uc, fl, NULL, &need);
            DWORD g0 = ok0 ? 0 : GetLastError();
            DWORD len = 256;
            SetLastError(0);
            BOOL ok1 = pCUrl(&uc, fl, out, &len);
            gle = ok1 ? 0 : GetLastError();
            snprintf(val, sizeof(val), "createurl:%u:%u:%d:%lu:%lu:%d:%lu", a & 7, b % 3, ok0, (unsigned long)g0,
                     (unsigned long)need, ok1, (unsigned long)len);
            snprintf(ex, sizeof(ex), "crc=%08X", ok1 ? crc32_buf(out, (size_t)len * 2) : 0u);
        } else {
            /* WinINet: open+callback -> connect -> request -> close deepest */
            int lvl = wi[2] ? 2 : wi[1] ? 1 : wi[0] ? 0 : -1;
            if ((a % 3) == 0 && lvl >= 0) {
                g_wi_ncodes = 0; g_http_inline = 0;
                ResetEvent(g_http_evt);
                BOOL ok = pIClos(wi[lvl]);
                gle = ok ? 0 : GetLastError();
                DWORD wr = lvl > 0 ? WaitForSingleObject(g_http_evt, 2000) : 0xFFu;
                wi[lvl] = NULL;
                LONG n = g_wi_ncodes;
                snprintf(val, sizeof(val), "wi_close:%d:%d:%lu:%ld:%ld", lvl, ok, (unsigned long)wr, (long)n,
                         wi_async ? -1L : (long)g_http_inline);
                snprintf(ex, sizeof(ex), "codes=%ld,%ld,%ld", (long)(n > 0 ? g_wi_codes[0] : 0),
                         (long)(n > 1 ? g_wi_codes[1] : 0), (long)(n > 2 ? g_wi_codes[2] : 0));
            } else if (!wi[0]) {
                SetLastError(0);
                wi[0] = pIOpen(L"S53Probe/1.0", 1 /* DIRECT */, NULL, NULL, (b & 1) ? 0x10000000u : 0);
                wi_async = (int)(b & 1);
                gle = wi[0] ? 0 : GetLastError();
                void *prev = wi[0] ? pISetC(wi[0], (PFN_HttpCb)wi_cb) : NULL;
                snprintf(val, sizeof(val), "wi_open:%u:%d:%d", b & 1, wi[0] != NULL, cb_kind(prev));
            } else if (!wi[1]) {
                SetLastError(0);
                wi[1] = pIConn(wi[0], L"127.0.0.1", kPorts[b % 4], NULL, NULL, 3 /* HTTP */, 0, 1);
                gle = wi[1] ? 0 : GetLastError();
                snprintf(val, sizeof(val), "wi_connect:%u:%d", (unsigned)kPorts[b % 4], wi[1] != NULL);
            } else if (!wi[2]) {
                SetLastError(0);
                wi[2] = pIOReq(wi[1], kVerbs[b % 4], L"/i", NULL, NULL, NULL, 0, 2);
                gle = wi[2] ? 0 : GetLastError();
                snprintf(val, sizeof(val), "wi_openreq:%u:%d", b % 4, wi[2] != NULL);
            } else {
                SetLastError(0);
                BOOL ok = pIClos(NULL);
                gle = ok ? 0 : GetLastError();
                snprintf(val, sizeof(val), "wi_close_null:%d", ok);
            }
        }
        emit(k, val, gle, ex);
    }

    for (int i = 2; i >= 0; i--) {
        if (h[i]) { pSetCb(h[i], NULL, WH_ALL_NOTIFICATIONS, 0); pClose(h[i]); }
        if (wi[i]) {
            ResetEvent(g_http_evt);
            pIClos(wi[i]);
            if (i > 0) WaitForSingleObject(g_http_evt, 2000);
        }
    }
    CloseHandle(g_http_evt);
    g_http_evt = NULL;
}

/* =========================================================================
 * DOMAIN 3: User32 re-entrant window / message / hook / subclass (200 steps)
 * ========================================================================= */
typedef LRESULT (WINAPI *PFN_SendW)(HWND, UINT, WPARAM, LPARAM);
typedef BOOL    (WINAPI *PFN_DestroyW)(HWND);
typedef LRESULT (WINAPI *PFN_CallWndW)(WNDPROC, HWND, UINT, WPARAM, LPARAM);
typedef LRESULT (WINAPI *PFN_CallNextHk)(HHOOK, int, WPARAM, LPARAM);
static PFN_SendW g_pSend, g_pDefProc;
static PFN_DestroyW g_pDestroy;
static PFN_CallWndW g_pCallWnd;
static PFN_CallNextHk g_pCallNext;
static HWND g_w[4];                 /* 0 = parent, 1..3 = children */
static int g_w_sub[4];
static int g_w_depth, g_w_maxdepth, g_w_ncc, g_w_cr, g_w_des, g_w_ncd, g_w_subhits, g_w_hookhits, g_w_posted, g_w_cbk;
static uint32_t g_w_order;
static LRESULT g_w_cbres;

static void w_order(UINT m, WPARAM x)
{
    uint32_t v[2];
    v[0] = (uint32_t)m;
    v[1] = (uint32_t)x;
    g_w_order = crc32_buf(v, sizeof(v)) ^ (g_w_order * 33u);
}

static LRESULT CALLBACK w_proc(HWND hw, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_NCCREATE: g_w_ncc++; break;
    case WM_CREATE: g_w_cr++; break;
    case WM_DESTROY: g_w_des++; break;
    case WM_NCDESTROY:
        g_w_ncd++;
        for (int i = 0; i < 4; i++) if (g_w[i] == hw) { g_w[i] = NULL; g_w_sub[i] = 0; }
        break;
    case WM_USER + 1: {
        LRESULT r = 0;
        g_w_depth++;
        if (g_w_depth > g_w_maxdepth) g_w_maxdepth = g_w_depth;
        w_order(m, (WPARAM)g_w_depth);
        if (wp) r = g_pSend(hw, WM_USER + 1, wp - 1, lp) + 1;
        g_w_depth--;
        return r;
    }
    case WM_USER + 2: w_order(m, wp); return (LRESULT)(wp + (WPARAM)lp * 3u);
    case WM_USER + 3: w_order(m, wp); g_w_posted++; return 0;
    case WM_USER + 4: w_order(m, 0); g_pDestroy(hw); return 77;
    case WM_USER + 5:
        w_order(m, wp);
        if (wp >= 1 && wp <= 3 && g_w[wp]) return g_pDestroy(g_w[wp]) ? 1 : 2;
        return 0;
    }
    return g_pDefProc(hw, m, wp, lp);
}

static LRESULT CALLBACK w_subproc(HWND hw, UINT m, WPARAM wp, LPARAM lp)
{
    if (m >= WM_USER + 1 && m <= WM_USER + 5) g_w_subhits++;
    return g_pCallWnd(w_proc, hw, m, wp, lp);
}

static LRESULT CALLBACK w_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION) {
        const CWPSTRUCT *c = (const CWPSTRUCT *)lp;
        if (c->message >= WM_USER + 1 && c->message <= WM_USER + 5) g_w_hookhits++;
    }
    return g_pCallNext(NULL, code, wp, lp);
}

static VOID CALLBACK w_sendcb(HWND hw, UINT m, ULONG_PTR data, LRESULT res)
{
    (void)hw; (void)m;
    g_w_cbk++;
    g_w_cbres = res + (LRESULT)data;
}

static void fuzz_cb_wnd(void)
{
    g_rng = 0x43425F574E443303ULL;
    HMODULE hu = LoadLibraryA("user32.dll");
    typedef ATOM  (WINAPI *PFN_RegCls)(const WNDCLASSEXW *);
    typedef BOOL  (WINAPI *PFN_UnregCls)(LPCWSTR, HINSTANCE);
    typedef HWND  (WINAPI *PFN_CreateW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    typedef LRESULT (WINAPI *PFN_SendTO)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, PDWORD_PTR);
    typedef BOOL  (WINAPI *PFN_SendCb)(HWND, UINT, WPARAM, LPARAM, SENDASYNCPROC, ULONG_PTR);
    typedef BOOL  (WINAPI *PFN_PostW)(HWND, UINT, WPARAM, LPARAM);
    typedef BOOL  (WINAPI *PFN_PeekW)(MSG *, HWND, UINT, UINT, UINT);
    typedef LRESULT (WINAPI *PFN_DispW)(const MSG *);
    typedef LONG_PTR (WINAPI *PFN_SetWL)(HWND, int, LONG_PTR);
    typedef HHOOK (WINAPI *PFN_SetHk)(int, HOOKPROC, HINSTANCE, DWORD);
    typedef BOOL  (WINAPI *PFN_Unhk)(HHOOK);
    typedef BOOL  (WINAPI *PFN_IsWin)(HWND);

    PFN_RegCls  pReg   = (PFN_RegCls)gpa(hu, "RegisterClassExW");
    PFN_UnregCls pUnreg = (PFN_UnregCls)gpa(hu, "UnregisterClassW");
    PFN_CreateW pCreate = (PFN_CreateW)gpa(hu, "CreateWindowExW");
    PFN_SendTO  pSendTO = (PFN_SendTO)gpa(hu, "SendMessageTimeoutW");
    PFN_SendCb  pSendCb = (PFN_SendCb)gpa(hu, "SendMessageCallbackW");
    PFN_PostW   pPost  = (PFN_PostW)gpa(hu, "PostMessageW");
    PFN_PeekW   pPeek  = (PFN_PeekW)gpa(hu, "PeekMessageW");
    PFN_DispW   pDisp  = (PFN_DispW)gpa(hu, "DispatchMessageW");
#ifdef _WIN64
    PFN_SetWL   pSetWL = (PFN_SetWL)gpa(hu, "SetWindowLongPtrW");
#else
    PFN_SetWL   pSetWL = (PFN_SetWL)gpa(hu, "SetWindowLongW");
#endif
    PFN_SetHk   pSetHk = (PFN_SetHk)gpa(hu, "SetWindowsHookExW");
    PFN_Unhk    pUnhk  = (PFN_Unhk)gpa(hu, "UnhookWindowsHookEx");
    PFN_IsWin   pIsWin = (PFN_IsWin)gpa(hu, "IsWindow");
    g_pSend    = (PFN_SendW)gpa(hu, "SendMessageW");
    g_pDefProc = (PFN_SendW)gpa(hu, "DefWindowProcW");
    g_pDestroy = (PFN_DestroyW)gpa(hu, "DestroyWindow");
    g_pCallWnd = (PFN_CallWndW)gpa(hu, "CallWindowProcW");
    g_pCallNext = (PFN_CallNextHk)gpa(hu, "CallNextHookEx");

    HINSTANCE inst = GetModuleHandleW(NULL);
    ATOM cls = 0;
    int ready = pReg && pUnreg && pCreate && pSendTO && pSendCb && pPost && pPeek && pDisp && pSetWL &&
                pSetHk && pUnhk && pIsWin && g_pSend && g_pDefProc && g_pDestroy && g_pCallWnd && g_pCallNext;
    if (ready) {
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = w_proc;
        wc.hInstance = inst;
        wc.lpszClassName = L"S53CbWnd";
        cls = pReg(&wc);
        ready = cls != 0;
    }
    HHOOK hook = NULL;
    HWND dead = NULL;

    for (int step = 0; step < 200; step++) {
        char k[40], val[160], ex[128];
        snprintf(k, sizeof(k), "fuzz.cb_wnd.%03d", step);
        uint32_t op = rng_u32(10);
        uint32_t a = rng_u32(1024);
        uint32_t b = rng_u32(1024);
        unsigned long gle = 0;
        ex[0] = 0;
        if (!ready) { emit(k, "skip", 0, "-"); continue; }

        int s = (int)(a % 4);
        HWND tgt = g_w[s];
        g_w_depth = 0; g_w_maxdepth = 0; g_w_order = 0;
        g_w_ncc = g_w_cr = g_w_des = g_w_ncd = g_w_subhits = g_w_hookhits = g_w_posted = g_w_cbk = 0;
        g_w_cbres = 0;

        if (op == 0) {
            if (!g_w[0]) {
                SetLastError(0);
                g_w[0] = pCreate(0, L"S53CbWnd", L"p", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, 0, 0, 160, 120, NULL, NULL, inst, NULL);
                gle = g_w[0] ? 0 : GetLastError();
                snprintf(val, sizeof(val), "create_parent:%d", g_w[0] != NULL);
            } else {
                int c = 1 + (int)(b % 3);
                if (!g_w[c]) {
                    SetLastError(0);
                    g_w[c] = pCreate(0, L"S53CbWnd", L"c", WS_CHILD, c * 10, 0, 10, 10, g_w[0], (HMENU)(INT_PTR)c, inst, NULL);
                    gle = g_w[c] ? 0 : GetLastError();
                    snprintf(val, sizeof(val), "create_child:%d:%d", c, g_w[c] != NULL);
                } else {
                    HWND d = g_w[c];
                    BOOL ok = g_pDestroy(d);
                    dead = d;
                    snprintf(val, sizeof(val), "destroy_child:%d:%d", c, ok);
                }
            }
        } else if (op == 1) {
            WPARAM d = (WPARAM)(b % 6);
            LRESULT r = tgt ? g_pSend(tgt, WM_USER + 1, d, 0) : -1;
            snprintf(val, sizeof(val), "recurse:%d:%u:%ld:%d", s, (unsigned)d, (long)r, g_w_maxdepth);
        } else if (op == 2) {
            static const UINT kFl[4] = { SMTO_NORMAL, SMTO_BLOCK, SMTO_ABORTIFHUNG, 0x20 /* SMTO_ERRORONEXIT */ };
            DWORD_PTR res = 0xABCDu;
            UINT fl = kFl[b % 4];
            UINT to = (b & 4) ? 100u : 0u;
            SetLastError(0);
            LRESULT r = tgt ? pSendTO(tgt, WM_USER + 2, (WPARAM)(a % 50), (LPARAM)(b % 50), fl, to, &res) : 0;
            gle = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "sendto:%d:%u:%u:%ld:%lu", s, fl, to, (long)r, (unsigned long)res);
        } else if (op == 3) {
            SetLastError(0);
            BOOL ok = tgt ? pSendCb(tgt, WM_USER + 2, (WPARAM)(a % 50), (LPARAM)(b % 50), w_sendcb, 1000u) : FALSE;
            gle = ok ? 0 : GetLastError();
            int cb_now = g_w_cbk;
            MSG msg;
            int pumped = 0;
            while (pumped < 16 && pPeek(&msg, NULL, 0, 0, PM_REMOVE)) { pDisp(&msg); pumped++; }
            snprintf(val, sizeof(val), "sendcb:%d:%d:%d:%d:%ld", s, ok, cb_now, g_w_cbk, (long)g_w_cbres);
        } else if (op == 4) {
            int n = 1 + (int)(b % 4), posted = 0, thread_msg = (b & 8) != 0;
            HWND to = tgt ? tgt : dead;
            DWORD pgle = 0;
            for (int i = 0; i < n; i++) {
                SetLastError(0);
                if (pPost(thread_msg ? NULL : to, WM_USER + 3, (WPARAM)i, 0)) posted++;
                else pgle = GetLastError();
            }
            gle = pgle;
            MSG msg;
            int got = 0;
            while (got < 32 && pPeek(&msg, NULL, WM_USER + 3, WM_USER + 3, PM_REMOVE)) { pDisp(&msg); got++; }
            snprintf(val, sizeof(val), "post:%d:%d:%d:%d:%d:%d", s, tgt != NULL, thread_msg, posted, got, g_w_posted);
        } else if (op == 5) {
            if (!tgt) {
                snprintf(val, sizeof(val), "subclass:%d:none", s);
            } else {
                int on = !g_w_sub[s];
                SetLastError(0);
                LONG_PTR old = pSetWL(tgt, GWLP_WNDPROC, on ? (LONG_PTR)w_subproc : (LONG_PTR)w_proc);
                gle = old ? 0 : GetLastError();
                int match = on ? (old == (LONG_PTR)w_proc) : (old == (LONG_PTR)w_subproc);
                if (old) g_w_sub[s] = on;
                LRESULT r = g_pSend(tgt, WM_USER + 2, 2, 3);
                snprintf(val, sizeof(val), "subclass:%d:%d:%d:%d:%ld:%d", s, on, old != 0, match, (long)r, g_w_subhits);
            }
        } else if (op == 6) {
            uint32_t mode = b % 3;
            if (mode == 0) {
                if (!hook) {
                    SetLastError(0);
                    hook = pSetHk(WH_CALLWNDPROC, w_hook, NULL, GetCurrentThreadId());
                    gle = hook ? 0 : GetLastError();
                    snprintf(val, sizeof(val), "hook:on:%d", hook != NULL);
                } else {
                    BOOL ok = pUnhk(hook);
                    hook = NULL;
                    snprintf(val, sizeof(val), "hook:off:%d", ok);
                }
            } else if (mode == 1) {
                SetLastError(0);
                HHOOK g = pSetHk(WH_CALLWNDPROC, w_hook, NULL, 0);
                gle = g ? 0 : GetLastError();
                if (g) pUnhk(g);
                snprintf(val, sizeof(val), "hook:global_nomod:%d", g != NULL);
            } else {
                SetLastError(0);
                BOOL ok = pUnhk(NULL);
                gle = ok ? 0 : GetLastError();
                snprintf(val, sizeof(val), "hook:unhook_null:%d", ok);
            }
            if (g_w[0]) {
                LRESULT r = g_pSend(g_w[0], WM_USER + 1, 2, 0);
                snprintf(ex, sizeof(ex), "r=%ld:hits=%d", (long)r, g_w_hookhits);
            }
        } else if (op == 7) {
            if (!tgt) {
                snprintf(val, sizeof(val), "selfdestroy:%d:none", s);
            } else {
                LRESULT r = g_pSend(tgt, WM_USER + 4, 0, 0);
                dead = tgt;
                snprintf(val, sizeof(val), "selfdestroy:%d:%ld:%d", s, (long)r, pIsWin(tgt));
            }
        } else if (op == 8) {
            WPARAM c = (WPARAM)(1 + b % 3);
            HWND victim = g_w[c];
            LRESULT r = g_w[0] ? g_pSend(g_w[0], WM_USER + 5, c, 0) : -1;
            if (victim && r == 1) dead = victim;
            snprintf(val, sizeof(val), "destroychild:%u:%d:%ld:%d", (unsigned)c, victim != NULL, (long)r,
                     victim ? pIsWin(victim) : -1);
        } else {
            HWND bad = (b & 1) ? dead : NULL;
            DWORD_PTR res = 0;
            SetLastError(0);
            LRESULT r1 = g_pSend(bad, WM_USER + 2, 1, 1);
            DWORD g1 = GetLastError();
            SetLastError(0);
            LRESULT r2 = pSendTO(bad, WM_USER + 2, 1, 1, SMTO_NORMAL, 50, &res);
            gle = GetLastError();
            snprintf(val, sizeof(val), "invalid:%u:%d:%ld:%lu:%ld:%d", b & 1, bad != NULL, (long)r1, (unsigned long)g1,
                     (long)r2, bad ? pIsWin(bad) : 0);
        }
        snprintf(ex + strlen(ex), sizeof(ex) - strlen(ex), "%sncc=%d,cr=%d,des=%d,ncd=%d,sub=%d,hk=%d,ord=%08X",
                 ex[0] ? ";" : "", g_w_ncc, g_w_cr, g_w_des, g_w_ncd, g_w_subhits, g_w_hookhits, g_w_order);
        emit(k, val, gle, ex);
    }

    if (ready) {
        if (hook) pUnhk(hook);
        if (g_w[0]) g_pDestroy(g_w[0]);
        MSG msg;
        int n = 0;
        while (n++ < 64 && pPeek(&msg, NULL, 0, 0, PM_REMOVE)) pDisp(&msg);
        pUnreg(L"S53CbWnd", inst);
    }
}

/* =========================================================================
 * DOMAIN 4: APCs, alertable waits, ReadFileEx/WriteFileEx, CancelIo (200 steps)
 * ========================================================================= */
static char g_apc_seq[64];
static int g_apc_n;
static volatile LONG g_io_n;
static DWORD g_io_err, g_io_bytes;

static VOID CALLBACK apc_fn(ULONG_PTR tag)
{
    size_t l = strlen(g_apc_seq);
    if (l + 1 < sizeof(g_apc_seq)) { g_apc_seq[l] = (char)('0' + (int)(tag % 10)); g_apc_seq[l + 1] = 0; }
    g_apc_n++;
}

static VOID CALLBACK io_done(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    g_io_err = err;
    g_io_bytes = bytes;
    InterlockedIncrement(&g_io_n);
}

/* Alertable sleep until the completion routine has run (bounded). */
static DWORD io_wait(LONG target)
{
    DWORD r = 0;
    for (int i = 0; i < 40 && g_io_n < target; i++) r = SleepEx(100, TRUE);
    return r;
}

static void fuzz_cb_apc(void)
{
    g_rng = 0x43425F4150433304ULL;
    HANDLE ev[2];
    ev[0] = CreateEventW(NULL, TRUE, FALSE, NULL);
    ev[1] = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE mtx = CreateMutexW(NULL, FALSE, NULL);
    WCHAR path[MAX_PATH], pipe[96];
    tmp_path(path, L"s53apc");
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    _snwprintf(pipe, 96, L"\\\\.\\pipe\\s53apc_%lu", (unsigned long)GetCurrentProcessId());
    pipe[95] = 0;
    HANDLE ps = CreateNamedPipeW(pipe, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT,
                                 1, 1024, 1024, 0, NULL);
    HANDLE pc = CreateFileW(pipe, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    static OVERLAPPED ov;
    static uint8_t buf[1024];
    int pend = 0;

    for (int step = 0; step < 200; step++) {
        char k[40], val[160], ex[128];
        snprintf(k, sizeof(k), "fuzz.cb_apc.%03d", step);
        uint32_t op = rng_u32(9);
        uint32_t a = rng_u32(1024);
        uint32_t b = rng_u32(1024);
        unsigned long gle = 0;
        ex[0] = 0;
        g_apc_seq[0] = 0;
        g_apc_n = 0;

        if (op == 0) {
            uint32_t mode = b % 5, n = 1 + a % 4;
            HANDLE th = mode == 3 ? NULL : mode == 4 ? GetCurrentProcess() : GetCurrentThread();
            DWORD q = 0, qg = 0;
            for (uint32_t i = 0; i < n; i++) {
                SetLastError(0);
                if (QueueUserAPC(apc_fn, th, (ULONG_PTR)(a + i))) { q++; pend++; }
                else qg = GetLastError();
            }
            gle = qg;
            snprintf(val, sizeof(val), "queue:%u:%u:%lu:%d", mode, n, (unsigned long)q, pend);
        } else if (op == 1) {
            DWORD r = SleepEx(0, (b & 1) ? TRUE : FALSE);
            if (b & 1) pend = 0;
            snprintf(val, sizeof(val), "sleepex:%u:%lu:%d", b & 1, (unsigned long)r, g_apc_n);
        } else if (op == 2) {
            BOOL alert = (b & 1) ? TRUE : FALSE;
            HANDLE h = (b & 2) ? ev[a & 1] : mtx;
            SetLastError(0);
            DWORD r = WaitForSingleObjectEx(h, 0, alert);
            gle = r == WAIT_FAILED ? GetLastError() : 0;
            if (r == WAIT_IO_COMPLETION) pend = 0;
            if (h == mtx && r == WAIT_OBJECT_0) ReleaseMutex(mtx);
            snprintf(val, sizeof(val), "wfso:%u:%u:%lu:%d", (b & 2) ? (a & 1) : 9u, alert, (unsigned long)r, g_apc_n);
        } else if (op == 3) {
            BOOL all = (a & 1) ? TRUE : FALSE, alert = (b & 1) ? TRUE : FALSE;
            DWORD r = WaitForMultipleObjectsEx(2, ev, all, 0, alert);
            if (r == WAIT_IO_COMPLETION) pend = 0;
            snprintf(val, sizeof(val), "wfmo:%d:%d:%lu:%d", all, alert, (unsigned long)r, g_apc_n);
        } else if (op == 4) {
            uint32_t mode = a % 4;
            BOOL alert = (b & 1) ? TRUE : FALSE;
            HANDLE sigh = mode == 2 ? mtx : mode == 3 ? NULL : ev[0];
            SetLastError(0);
            DWORD r = SignalObjectAndWait(sigh, ev[1], 0, alert);
            gle = r == WAIT_FAILED ? GetLastError() : 0;
            if (r == WAIT_IO_COMPLETION) pend = 0;
            DWORD s0 = WaitForSingleObject(ev[0], 0);
            snprintf(val, sizeof(val), "soaw:%u:%d:%lu:%d:%lu", mode, alert, (unsigned long)r, g_apc_n, (unsigned long)s0);
        } else if (op == 5) {
            if (a & 1) SetEvent(ev[0]); else ResetEvent(ev[0]);
            if (a & 2) SetEvent(ev[1]); else ResetEvent(ev[1]);
            snprintf(val, sizeof(val), "events:%u", a & 3);
        } else if (op == 6 || op == 7) {
            uint32_t off = (b % 12) * 128, len = 1 + (a * 7u) % 300;
            LONG tgt = g_io_n + 1;
            memset(&ov, 0, sizeof(ov));
            ov.Offset = off;
            g_io_err = 0xFFFFu; g_io_bytes = 0xFFFFu;
            if (op == 6) fill_pat(buf, len, a); else memset(buf, 0, len);
            SetLastError(0);
            BOOL ok = hf == INVALID_HANDLE_VALUE ? FALSE
                    : op == 6 ? WriteFileEx(hf, buf, len, &ov, io_done) : ReadFileEx(hf, buf, len, &ov, io_done);
            DWORD e = ok ? 0 : GetLastError();
            /* a past-EOF ReadFileEx may fail inline or complete with EOF: log one final status */
            if (ok) io_wait(tgt);
            else SleepEx(0, TRUE);   /* run pending APCs on both paths */
            pend = 0;
            DWORD fin = ok ? g_io_err : e, fbytes = ok ? g_io_bytes : 0;
            uint32_t c = (op == 7 && fin == 0) ? crc32_buf(buf, fbytes < len ? fbytes : len) : 0;
            snprintf(val, sizeof(val), "%s:%u:%u:%lu:%lu:%d", op == 6 ? "wex" : "rex", off, len, (unsigned long)fin,
                     (unsigned long)fbytes, g_apc_n);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
        } else {
            uint32_t mode = a % 5;
            if (mode == 0) {
                SetLastError(0);
                BOOL ok = CancelIo(hf);
                gle = ok ? 0 : GetLastError();
                snprintf(val, sizeof(val), "cancelio:file:%d", ok);
            } else if (mode == 1) {
                SetLastError(0);
                BOOL ok = CancelIoEx(hf, NULL);
                gle = ok ? 0 : GetLastError();
                snprintf(val, sizeof(val), "cancelioex:file:%d", ok);
            } else if (mode == 2) {
                SetLastError(0);
                BOOL ok = CancelIoEx((b & 1) ? INVALID_HANDLE_VALUE : NULL, NULL);
                gle = ok ? 0 : GetLastError();
                snprintf(val, sizeof(val), "cancelioex:bad:%u:%d", b & 1, ok);
            } else if (ps == INVALID_HANDLE_VALUE || pc == INVALID_HANDLE_VALUE) {
                snprintf(val, sizeof(val), "pipe:none");
            } else {
                /* pending pipe read: cancel it (3) or complete it with client data (4) */
                LONG tgt = g_io_n + 1;
                uint32_t n = 1 + b % 16;
                memset(&ov, 0, sizeof(ov));
                g_io_err = 0xFFFFu; g_io_bytes = 0xFFFFu;
                SetLastError(0);
                BOOL ok = ReadFileEx(ps, buf, 16, &ov, io_done);
                DWORD rg = ok ? 0 : GetLastError();
                BOOL c = FALSE;
                DWORD w = 0;
                if (ok && mode == 3) c = (b & 32) ? CancelIo(ps) : CancelIoEx(ps, &ov);
                else if (ok) { fill_pat(buf + 512, n, b); c = WriteFile(pc, buf + 512, n, &w, NULL); }
                gle = c ? 0 : GetLastError();
                DWORD r = ok ? io_wait(tgt) : 0;
                if (ok) pend = 0;
                snprintf(val, sizeof(val), "pipe:%u:%d:%lu:%d:%lu:%lu:%lu:%d", mode, ok, (unsigned long)rg, c,
                         (unsigned long)r, (unsigned long)g_io_err, (unsigned long)g_io_bytes, g_apc_n);
            }
        }
        snprintf(ex + strlen(ex), sizeof(ex) - strlen(ex), "%sseq=%s", ex[0] ? ";" : "", g_apc_seq[0] ? g_apc_seq : "none");
        emit(k, val, gle, ex);
    }

    SleepEx(0, TRUE);
    if (pc != INVALID_HANDLE_VALUE) CloseHandle(pc);
    if (ps != INVALID_HANDLE_VALUE) CloseHandle(ps);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    CloseHandle(mtx);
    CloseHandle(ev[0]);
    CloseHandle(ev[1]);
}

/* =========================================================================
 * DOMAIN 5: Overlapped named pipes + IOCP (200 steps)
 * ========================================================================= */
typedef struct {
    HANDLE srv, cli, ev;
    int mode;           /* 0 byte, 1 message */
    WCHAR name[96];
} PIPEPAIR;

static HANDLE pp_server(const WCHAR *name, int mode)
{
    DWORD pm = mode ? (PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE) : (PIPE_TYPE_BYTE | PIPE_READMODE_BYTE);
    return CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, pm | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
}

static HANDLE pp_client(const WCHAR *name, int mode)
{
    HANDLE c = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (c != INVALID_HANDLE_VALUE && mode) {
        DWORD rm = PIPE_READMODE_MESSAGE;
        SetNamedPipeHandleState(c, &rm, NULL, NULL);
    }
    return c == INVALID_HANDLE_VALUE ? NULL : c;
}

/* ConnectNamedPipe before (order 0) or after (order 1) the client opens. */
static void pp_connect(HANDLE srv, HANDLE ev, const WCHAR *name, int mode, int order, HANDLE *cli,
                       BOOL *cok, DWORD *cgle)
{
    OVERLAPPED ov;
    DWORD n = 0;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = ev;
    if (order == 1) *cli = pp_client(name, mode);
    BOOL ok = ConnectNamedPipe(srv, &ov);
    DWORD e = ok ? 0 : GetLastError();
    if (order == 0) *cli = pp_client(name, mode);
    if (!ok && e == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ev, 2000) != WAIT_OBJECT_0) CancelIoEx(srv, &ov);
        ok = GetOverlappedResult(srv, &ov, &n, TRUE);
        e = ok ? 0 : GetLastError();
    }
    *cok = ok;
    *cgle = e;
}

static DWORD pp_avail(HANDLE h, BOOL *ok)
{
    DWORD av = 0;
    *ok = h ? PeekNamedPipe(h, NULL, 0, NULL, &av, NULL) : FALSE;
    return *ok ? av : 0;
}

static void pp_close(PIPEPAIR *p)
{
    if (p->cli) CloseHandle(p->cli);
    if (p->srv) CloseHandle(p->srv);
    p->cli = p->srv = NULL;
}

static void fuzz_cb_pipe_iocp(void)
{
    g_rng = 0x43425F5049504505ULL;
    PIPEPAIR p;
    memset(&p, 0, sizeof(p));
    p.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    _snwprintf(p.name, 96, L"\\\\.\\pipe\\s53pipe_%lu", (unsigned long)GetCurrentProcessId());
    p.name[95] = 0;
    WCHAR name2[96];
    _snwprintf(name2, 96, L"\\\\.\\pipe\\s53iocp_%lu", (unsigned long)GetCurrentProcessId());
    name2[95] = 0;
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    static uint8_t wbuf[1024], rbuf[1024];
    static OVERLAPPED ov, ov2, tags[8];

    for (int step = 0; step < 200; step++) {
        char k[40], val[160], ex[128];
        snprintf(k, sizeof(k), "fuzz.cb_pipe_iocp.%03d", step);
        uint32_t op = rng_u32(10);
        uint32_t a = rng_u32(1024);
        uint32_t b = rng_u32(1024);
        unsigned long gle = 0;
        ex[0] = 0;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = p.ev;
        ResetEvent(p.ev);

        if (op == 0) {
            pp_close(&p);
            p.mode = (int)(a & 1);
            SetLastError(0);
            HANDLE s = pp_server(p.name, p.mode);
            gle = s == INVALID_HANDLE_VALUE ? GetLastError() : 0;
            BOOL cok = FALSE;
            DWORD cg = 0;
            if (s != INVALID_HANDLE_VALUE) {
                p.srv = s;
                pp_connect(p.srv, p.ev, p.name, p.mode, (int)(b & 1), &p.cli, &cok, &cg);
            }
            snprintf(val, sizeof(val), "pair:%d:%u:%d:%d:%lu:%d", p.mode, b & 1, p.srv != NULL, cok,
                     (unsigned long)cg, p.cli != NULL);
        } else if (op == 1 || op == 3) {
            /* 1: client -> server write, 3: server -> client write */
            HANDLE w = op == 1 ? p.cli : p.srv, r = op == 1 ? p.srv : p.cli;
            DWORD n = 1 + a % 200, bytes = 0, e = 0;
            BOOL pok;
            DWORD av = pp_avail(r, &pok);
            if (!w) {
                snprintf(val, sizeof(val), "write:%d:nohandle", op);
            } else if (pok && av + n > 2048) {
                snprintf(val, sizeof(val), "write:%d:full:%lu", op, (unsigned long)av);
            } else {
                fill_pat(wbuf, n, b);
                SetLastError(0);
                BOOL ok = WriteFile(w, wbuf, n, NULL, &ov);
                ok = ov_finish(w, &ov, ok, 2000, &bytes, &e);
                gle = e;
                snprintf(val, sizeof(val), "write:%d:%lu:%d:%lu", op, (unsigned long)n, ok, (unsigned long)bytes);
            }
        } else if (op == 2 || op == 4) {
            /* 2: server read, 4: client read; nothing available -> pending read gets cancelled */
            static const DWORD kSz[5] = { 1, 4, 16, 64, 512 };
            HANDLE r = op == 2 ? p.srv : p.cli;
            DWORD sz = kSz[a % 5], bytes = 0, e = 0;
            BOOL pok;
            DWORD av = pp_avail(r, &pok);
            if (!r) {
                snprintf(val, sizeof(val), "read:%d:nohandle", op);
            } else {
                memset(rbuf, 0, sizeof(rbuf));
                SetLastError(0);
                BOOL ok = ReadFile(r, rbuf, sz, NULL, &ov);
                ok = ov_finish(r, &ov, ok, (pok && av) ? 2000 : 0, &bytes, &e);
                gle = e;
                snprintf(val, sizeof(val), "read:%d:%lu:%d:%lu:%d:%lu", op, (unsigned long)sz, pok,
                         (unsigned long)av, ok, (unsigned long)bytes);
                snprintf(ex, sizeof(ex), "crc=%08X", crc32_buf(rbuf, bytes <= sz ? bytes : sz));
            }
        } else if (op == 5) {
            static const DWORD kSz[3] = { 0, 4, 64 };
            HANDLE h = (b & 1) ? p.cli : p.srv;
            DWORD sz = kSz[a % 3], rd = 0, av = 0, left = 0;
            memset(rbuf, 0, 64);
            SetLastError(0);
            BOOL ok = h ? PeekNamedPipe(h, sz ? rbuf : NULL, sz, &rd, &av, &left) : FALSE;
            gle = ok ? 0 : GetLastError();
            snprintf(val, sizeof(val), "peek:%u:%d:%lu:%d:%lu:%lu:%lu", b & 1, h != NULL, (unsigned long)sz, ok,
                     (unsigned long)rd, (unsigned long)av, (unsigned long)(p.mode ? left : 0));
            snprintf(ex, sizeof(ex), "crc=%08X", crc32_buf(rbuf, rd <= 64 ? rd : 64));
        } else if (op == 6) {
            DWORD n = 1 + a % 60, outsz = (b & 1) ? 512 : 8, m = 1 + b % 100, tb = 0, te = 0, sb = 0, se = 0;
            if (!p.cli || !p.srv) {
                snprintf(val, sizeof(val), "transact:nohandle");
            } else {
                fill_pat(wbuf, n, a);
                SetLastError(0);
                BOOL ok = TransactNamedPipe(p.cli, wbuf, n, rbuf, outsz, NULL, &ov);
                DWORD e0 = ok ? 0 : GetLastError();
                BOOL sok = FALSE;
                if (!ok && e0 == ERROR_IO_PENDING) {
                    /* server side: read the request, send the reply */
                    memset(&ov2, 0, sizeof(ov2));
                    ov2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                    BOOL r = ReadFile(p.srv, rbuf + 512, 512, NULL, &ov2);
                    sok = ov_finish(p.srv, &ov2, r, 2000, &sb, &se);
                    fill_pat(wbuf + 512, m, b);
                    ResetEvent(ov2.hEvent);
                    DWORD wb = 0, we = 0;
                    r = WriteFile(p.srv, wbuf + 512, m, NULL, &ov2);
                    ov_finish(p.srv, &ov2, r, 2000, &wb, &we);
                    CloseHandle(ov2.hEvent);
                }
                SetLastError(e0);
                ok = ov_finish(p.cli, &ov, ok, 2000, &tb, &te);
                gle = te;
                snprintf(val, sizeof(val), "transact:%d:%lu:%lu:%lu:%lu:%d:%lu:%lu:%d:%lu", p.mode, (unsigned long)n,
                         (unsigned long)outsz, (unsigned long)m, (unsigned long)e0, sok, (unsigned long)sb,
                         (unsigned long)se, ok, (unsigned long)tb);
                snprintf(ex, sizeof(ex), "crc=%08X", crc32_buf(rbuf, tb <= outsz ? tb : outsz));
            }
        } else if (op == 7) {
            uint32_t mode = a % 3;
            if (!p.srv) {
                snprintf(val, sizeof(val), "disc:noserver");
            } else if (mode == 0) {
                SetLastError(0);
                BOOL ok = DisconnectNamedPipe(p.srv);
                gle = ok ? 0 : GetLastError();
                snprintf(val, sizeof(val), "disc:%d", ok);
            } else if (mode == 1) {
                BOOL ok = p.cli ? CloseHandle(p.cli) : FALSE;
                p.cli = NULL;
                snprintf(val, sizeof(val), "cliclose:%d", ok);
            } else {
                /* reconnect: drop client, disconnect, listen again, new client */
                if (p.cli) CloseHandle(p.cli);
                p.cli = NULL;
                BOOL d = DisconnectNamedPipe(p.srv), cok = FALSE;
                DWORD cg = 0;
                pp_connect(p.srv, p.ev, p.name, p.mode, 0, &p.cli, &cok, &cg);
                gle = cg;
                snprintf(val, sizeof(val), "reconnect:%d:%d:%d", d, cok, p.cli != NULL);
            }
        } else if (op == 8) {
            uint32_t mode = a % 4, n = 1 + b % 6;
            if (!port) {
                snprintf(val, sizeof(val), "iocp:noport");
            } else if (mode <= 1) {
                DWORD posted = 0, got = 0, okeq = 1;
                uint32_t ord = 0;
                for (uint32_t i = 0; i < n; i++)
                    if (PostQueuedCompletionStatus(port, i * 7u, (ULONG_PTR)(i + 1), &tags[i])) posted++;
                if (mode == 0) {
                    for (;;) {
                        DWORD by = 0;
                        ULONG_PTR key = 0;
                        OVERLAPPED *po = NULL;
                        if (!GetQueuedCompletionStatus(port, &by, &key, &po, 0)) { gle = GetLastError(); break; }
                        if (key == 0 || key > 8 || po != &tags[key - 1] || by != (DWORD)(key - 1) * 7u) okeq = 0;
                        ord = ord * 10u + (uint32_t)key;
                        got++;
                    }
                    snprintf(val, sizeof(val), "iocp_gqcs:%u:%lu:%lu:%lu:%u", n, (unsigned long)posted, (unsigned long)got,
                             (unsigned long)okeq, ord);
                } else {
                    OVERLAPPED_ENTRY ent[4];
                    ULONG cap = 1 + a / 4 % 4, rem = 0;
                    char lst[32];
                    lst[0] = 0;
                    for (int it = 0; it < 8; it++) {
                        if (!GetQueuedCompletionStatusEx(port, ent, cap, &rem, 0, FALSE)) { gle = GetLastError(); break; }
                        for (ULONG i = 0; i < rem; i++) {
                            ULONG_PTR key = ent[i].lpCompletionKey;
                            if (key == 0 || key > 8 || ent[i].lpOverlapped != &tags[key - 1]) okeq = 0;
                            ord = ord * 10u + (uint32_t)key;
                        }
                        got += rem;
                        snprintf(lst + strlen(lst), sizeof(lst) - strlen(lst), "%lu", (unsigned long)rem);
                    }
                    snprintf(val, sizeof(val), "iocp_gqcsex:%u:%lu:%lu:%lu:%lu:%u", n, (unsigned long)cap,
                             (unsigned long)posted, (unsigned long)got, (unsigned long)okeq, ord);
                    snprintf(ex, sizeof(ex), "batches=%s", lst[0] ? lst : "none");
                }
            } else if (mode == 2) {
                DWORD by = 77;
                ULONG_PTR key = 77;
                OVERLAPPED *po = &tags[0];
                SetLastError(0);
                BOOL ok = GetQueuedCompletionStatus(port, &by, &key, &po, 0);
                gle = ok ? 0 : GetLastError();
                OVERLAPPED_ENTRY ent[2];
                ULONG rem = 9;
                SetLastError(0);
                BOOL ok2 = GetQueuedCompletionStatusEx(port, ent, 2, &rem, 0, (b & 1) ? TRUE : FALSE);
                DWORD g2 = ok2 ? 0 : GetLastError();
                snprintf(val, sizeof(val), "iocp_empty:%d:%d:%d:%lu:%lu", ok, po == NULL, ok2, (unsigned long)rem, (unsigned long)g2);
            } else {
                SetLastError(0);
                BOOL ok = PostQueuedCompletionStatus((b & 1) ? INVALID_HANDLE_VALUE : NULL, 1, 1, NULL);
                gle = ok ? 0 : GetLastError();
                SetLastError(0);
                HANDLE bad = CreateIoCompletionPort(INVALID_HANDLE_VALUE, port, 1, 0);
                DWORD g2 = bad ? 0 : GetLastError();
                snprintf(val, sizeof(val), "iocp_misuse:%u:%d:%d:%lu", b & 1, ok, bad != NULL, (unsigned long)g2);
            }
        } else {
            /* fresh pipe pair bound to its own port: connect packet, then one I/O outcome via the port */
            uint32_t mode = a % 3;
            int pm = (int)(b & 1);
            HANDLE port2 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
            HANDLE s = pp_server(name2, pm), c = NULL;
            char res[2][48];
            snprintf(res[0], sizeof(res[0]), "-");
            snprintf(res[1], sizeof(res[1]), "-");
            if (!port2 || s == INVALID_HANDLE_VALUE) {
                gle = GetLastError();
                snprintf(val, sizeof(val), "iopipe:setup_fail");
            } else {
                HANDLE as = CreateIoCompletionPort(s, port2, 0x5300u + mode, 0);
                memset(&ov2, 0, sizeof(ov2));
                BOOL ok = ConnectNamedPipe(s, &ov2);
                DWORD e = ok ? 0 : GetLastError();
                c = pp_client(name2, pm);
                for (int pk = 0; pk < 2; pk++) {
                    if (pk == 1) {
                        memset(&ov2, 0, sizeof(ov2));
                        if (mode == 0 && c) {
                            DWORD w = 0;
                            memset(&ov, 0, sizeof(ov));
                            ov.hEvent = p.ev;   /* client is not bound to port2: no packet */
                            fill_pat(wbuf, 40, a);
                            BOOL wok = WriteFile(c, wbuf, 40, NULL, &ov);
                            DWORD we = 0;
                            ov_finish(c, &ov, wok, 2000, &w, &we);
                        }
                        ok = ReadFile(s, rbuf, 16, NULL, &ov2);
                        e = ok ? 0 : GetLastError();
                        if (mode == 1) { CloseHandle(s); s = NULL; }
                        else if (mode == 2 && c) { CloseHandle(c); c = NULL; }
                    }
                    DWORD by = 0;
                    ULONG_PTR key = 0;
                    OVERLAPPED *po = NULL;
                    SetLastError(0);
                    BOOL g = GetQueuedCompletionStatus(port2, &by, &key, &po, 500);
                    DWORD ge = g ? 0 : GetLastError();
                    snprintf(res[pk], sizeof(res[pk]), "%d:%lu:%d:%lu:%lX:%d", ok, (unsigned long)e, g, (unsigned long)ge,
                             (unsigned long)key, po == &ov2);
                    if (pk == 1) gle = ge;
                    (void)by;
                }
                snprintf(val, sizeof(val), "iopipe:%u:%d:%d:%d", mode, pm, as == port2, c != NULL);
            }
            snprintf(ex, sizeof(ex), "conn=%s;io=%s", res[0], res[1]);
            if (c) CloseHandle(c);
            if (s && s != INVALID_HANDLE_VALUE) CloseHandle(s);
            if (port2) CloseHandle(port2);
        }
        emit(k, val, gle, ex);
    }

    pp_close(&p);
    CloseHandle(p.ev);
    if (port) CloseHandle(port);
}

int main(void)
{
    printf("# sweep53_oracle: 5 callback/async/re-entrancy fuzzers x 200 steps = 1000 transitions\n");
    fuzz_cb_tp();
    fuzz_cb_http();
    fuzz_cb_wnd();
    fuzz_cb_apc();
    fuzz_cb_pipe_iocp();
    fflush(stdout);
    return 0;
}
