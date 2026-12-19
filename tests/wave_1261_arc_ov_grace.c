/* Wave 1261:
 *  1. ARC Raiders GetOverlappedResult / WSAGetOverlappedResult post-SetEvent ov->Internal race:
 *     - Reproduces Denuvo's hooked ReadFile sequence (InternalHigh = n; SetEvent(h); delay; Internal = 0)
 *       across 250+ iterations reusing the same OVERLAPPED with hEvent=NULL on an event handle,
 *       with ov.hEvent=ev, and with bit-0 set on ov.hEvent, asserting zero clobbering.
 *     - Tests WSAGetOverlappedResult sibling with the same SetEvent-before-Internal=0 sequence.
 *     - Preserves Win11 / Wine kernel32:file:3924 conformance when ov.Internal stays STATUS_PENDING
 *       permanently on a pre-signaled event (both GetOverlappedResult, WSAGetOverlappedResult,
 *       and GetOverlappedResultEx with a 1 ms timeout cap).
 *  2. AoE3:DE gui-hang helper for duplicate SIGINT/SIGTERM debug stack dump verification.
 */
#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ST_PENDING     0x00000103u
#define ST_EOF         0xC0000011u

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu wsa=%d)\n", __LINE__, #c, (unsigned long)GetLastError(), WSAGetLastError()); fails++; } } while (0)

typedef struct {
    OVERLAPPED *ov;
    HANDLE sig_ev;
    HANDLE req_ev;
    volatile LONG stop;
    volatile DWORD bytes;
    volatile DWORD status;
    volatile DWORD iter;
} race_ctx_t;

static DWORD WINAPI denuvo_worker(void *arg)
{
    race_ctx_t *c = (race_ctx_t *)arg;
    for (;;) {
        if (WaitForSingleObject(c->req_ev, 5000) != WAIT_OBJECT_0) break;
        if (InterlockedCompareExchange(&c->stop, 0, 0)) break;

        DWORD it = (DWORD)InterlockedCompareExchange((volatile LONG *)&c->iter, 0, 0);
        DWORD n = (DWORD)InterlockedCompareExchange((volatile LONG *)&c->bytes, 0, 0);
        DWORD st = (DWORD)InterlockedCompareExchange((volatile LONG *)&c->status, 0, 0);

        /* Exact Denuvo order: write InternalHigh, signal event FIRST, delay, THEN store Internal. */
        c->ov->InternalHigh = (ULONG_PTR)n;
        SetEvent(c->sig_ev);

        /* Vary post-SetEvent delay across pause/yield/sleep grace tiers (always well under 10 ms). */
        if ((it % 25u) == 12u) {
            Sleep(1);
        } else if ((it % 7u) == 3u) {
            SwitchToThread();
            SwitchToThread();
        } else {
            volatile unsigned spin = 0;
            for (unsigned k = 0; k < 200u + (it & 0xFFu) * 8u; k++) spin += k;
            (void)spin;
        }

        __atomic_store_n(&c->ov->Internal, (ULONG_PTR)st, __ATOMIC_RELEASE);
    }
    return 0;
}

static void test_gor_race(HANDLE h_file, int mode)
{
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE req = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL && req != NULL);
    if (!ev || !req) return;

    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    HANDLE h_wait = (mode == 0) ? ev : h_file;
    if (mode == 0) ov.hEvent = NULL;
    else if (mode == 1) ov.hEvent = ev;
    else ov.hEvent = (HANDLE)((ULONG_PTR)ev | (ULONG_PTR)1);

    race_ctx_t ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ov = &ov;
    ctx.sig_ev = ev;
    ctx.req_ev = req;

    HANDLE th = CreateThread(NULL, 0, denuvo_worker, &ctx, 0, NULL);
    CHECK(th != NULL);
    if (!th) { CloseHandle(ev); CloseHandle(req); return; }

    for (DWORD i = 0; i < 250; i++) {
        DWORD expect_n = 4096u + i * 17u;
        DWORD expect_st = (i == 100u) ? ST_EOF : 0u;

        ResetEvent(ev);
        __atomic_store_n(&ov.Internal, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE);
        ov.InternalHigh = 0;

        /* Every 25th iteration, pause briefly before waking the worker to deterministically
         * catch any late ov.Internal store from the previous iteration clobbering ST_PENDING. */
        if (i > 0 && (i % 25u) == 0u) {
            Sleep(1);
            CHECK(__atomic_load_n(&ov.Internal, __ATOMIC_ACQUIRE) == (ULONG_PTR)ST_PENDING);
        }

        InterlockedExchange((volatile LONG *)&ctx.iter, (LONG)i);
        InterlockedExchange((volatile LONG *)&ctx.bytes, (LONG)expect_n);
        InterlockedExchange((volatile LONG *)&ctx.status, (LONG)expect_st);
        SetEvent(req);

        DWORD got = 0;
        SetLastError(0xDEADu);
        BOOL ok = GetOverlappedResult(h_wait, &ov, &got, TRUE);
        DWORD gle = GetLastError();
        ULONG_PTR fin = __atomic_load_n(&ov.Internal, __ATOMIC_ACQUIRE);

        if (expect_st == 0u) {
            CHECK(ok == TRUE);
            CHECK(gle == 0u);
            CHECK(got == expect_n);
            CHECK(fin == 0u);
        } else {
            CHECK(ok == FALSE);
            CHECK(gle == ERROR_HANDLE_EOF);
            CHECK(fin == (ULONG_PTR)ST_EOF);
        }
        if (fails > 8) break;
    }

    InterlockedExchange(&ctx.stop, 1);
    SetEvent(req);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CloseHandle(th);
    CloseHandle(req);
    CloseHandle(ev);
}

static void test_wsa_gor_race(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(s != INVALID_SOCKET);
    if (s == INVALID_SOCKET) { WSACleanup(); return; }

    HANDLE ev = WSACreateEvent();
    HANDLE req = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(ev != WSA_INVALID_EVENT && req != NULL);
    if (ev == WSA_INVALID_EVENT || !req) { closesocket(s); WSACleanup(); return; }

    WSAOVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = ev;

    race_ctx_t ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ov = (OVERLAPPED *)&ov;
    ctx.sig_ev = ev;
    ctx.req_ev = req;

    HANDLE th = CreateThread(NULL, 0, denuvo_worker, &ctx, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        for (DWORD i = 0; i < 150; i++) {
            DWORD expect_n = 1024u + i * 13u;
            ResetEvent(ev);
            __atomic_store_n(&ov.Internal, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE);
            ov.InternalHigh = 0;
            if (i > 0 && (i % 25u) == 0u) {
                Sleep(1);
                CHECK(__atomic_load_n(&ov.Internal, __ATOMIC_ACQUIRE) == (ULONG_PTR)ST_PENDING);
            }
            InterlockedExchange((volatile LONG *)&ctx.iter, (LONG)i);
            InterlockedExchange((volatile LONG *)&ctx.bytes, (LONG)expect_n);
            InterlockedExchange((volatile LONG *)&ctx.status, 0);
            SetEvent(req);

            DWORD got = 0, flags = 0xBADu;
            BOOL ok = WSAGetOverlappedResult(s, &ov, &got, TRUE, &flags);
            CHECK(ok == TRUE);
            CHECK(got == expect_n);
            CHECK(flags == 0u);
            CHECK(__atomic_load_n(&ov.Internal, __ATOMIC_ACQUIRE) == 0u);
            if (fails > 16) break;
        }
        InterlockedExchange(&ctx.stop, 1);
        SetEvent(req);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        CloseHandle(th);
    }

    /* Permanently-pending WSAOVERLAPPED on pre-signaled event must return TRUE + WSA_IO_PENDING cleanly. */
    SetEvent(ev);
    ov.Internal = (ULONG_PTR)ST_PENDING;
    ov.InternalHigh = 0x4321u;
    DWORD got = 0, flags = 0xBADu;
    DWORD t0 = GetTickCount();
    WSASetLastError(0);
    BOOL ok = WSAGetOverlappedResult(s, &ov, &got, TRUE, &flags);
    DWORD dt = GetTickCount() - t0;
    CHECK(ok == TRUE);
    CHECK(got == 0x4321u);
    CHECK(flags == 0u);
    CHECK(ov.Internal == (ULONG_PTR)ST_PENDING);
    CHECK(WSAGetLastError() == WSA_IO_PENDING);
    CHECK(dt < 500u);

    CloseHandle(req);
    WSACloseEvent(ev);
    closesocket(s);
    WSACleanup();
}

static void test_permanent_pending_conformance(HANDLE h_file)
{
    HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL);
    CHECK(ev != NULL);
    if (!ev) return;

    /* 1. Wine kernel32:file:3924: permanently-pending ov.Internal + pre-signaled ov.hEvent */
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.Internal = (ULONG_PTR)ST_PENDING;
    ov.InternalHigh = 0x1234u;
    ov.hEvent = ev;
    DWORD got = 0;
    DWORD t0 = GetTickCount();
    SetLastError(0);
    BOOL ok = GetOverlappedResult(h_file, &ov, &got, TRUE);
    DWORD dt = GetTickCount() - t0;
    CHECK(ok == TRUE);
    CHECK(got == 0x1234u);
    CHECK(ov.Internal == (ULONG_PTR)ST_PENDING);
    CHECK(GetLastError() == ERROR_IO_PENDING);
    CHECK(dt < 500u);

    /* 2. Permanently-pending ov.Internal + pre-signaled event passed as handle (hEvent = NULL) */
    memset(&ov, 0, sizeof ov);
    ov.Internal = (ULONG_PTR)ST_PENDING;
    ov.InternalHigh = 0x2345u;
    got = 0;
    t0 = GetTickCount();
    SetLastError(0);
    ok = GetOverlappedResult(ev, &ov, &got, TRUE);
    dt = GetTickCount() - t0;
    CHECK(ok == TRUE);
    CHECK(got == 0x2345u);
    CHECK(ov.Internal == (ULONG_PTR)ST_PENDING);
    CHECK(GetLastError() == ERROR_IO_PENDING);
    CHECK(dt < 500u);

    /* 3. GetOverlappedResultEx with finite tiny timeout (1 ms) on permanently-pending ov.Internal */
    memset(&ov, 0, sizeof ov);
    ov.Internal = (ULONG_PTR)ST_PENDING;
    ov.InternalHigh = 0x5678u;
    ov.hEvent = ev;
    got = 0;
    t0 = GetTickCount();
    SetLastError(0);
    ok = GetOverlappedResultEx(h_file, &ov, &got, 1, FALSE);
    dt = GetTickCount() - t0;
    CHECK(ok == TRUE);
    CHECK(got == 0x5678u);
    CHECK(ov.Internal == (ULONG_PTR)ST_PENDING);
    CHECK(GetLastError() == ERROR_IO_PENDING);
    CHECK(dt < 100u);

    /* 4. Compat bit-0 handle timing out on unsignaled event returns TRUE + ERROR_IO_PENDING without hanging */
    ResetEvent(ev);
    memset(&ov, 0, sizeof ov);
    ov.Internal = (ULONG_PTR)ST_PENDING;
    ov.InternalHigh = 0x9ABCu;
    got = 0;
    t0 = GetTickCount();
    SetLastError(0);
    ok = GetOverlappedResultEx((HANDLE)((ULONG_PTR)ev | (ULONG_PTR)1), &ov, &got, 2, FALSE);
    dt = GetTickCount() - t0;
    CHECK(ok == TRUE);
    CHECK(got == 0x9ABCu);
    CHECK(ov.Internal == (ULONG_PTR)ST_PENDING);
    CHECK(GetLastError() == ERROR_IO_PENDING);
    CHECK(dt < 100u);

    CloseHandle(ev);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "gui-hang") == 0) {
        FreeConsole();
        FILE *f = fopen(argv[2], "wb");
        if (f) { fputs("ready\n", f); fclose(f); }
        Sleep(10000);
        return 1;
    }

    char path[MAX_PATH];
    snprintf(path, sizeof path, "w1261_%lu.bin", (unsigned long)GetCurrentProcessId());
    HANDLE h_file = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h_file != INVALID_HANDLE_VALUE);
    if (h_file == INVALID_HANDLE_VALUE) return 1;

    test_gor_race(h_file, 0);   /* Denuvo hEvent=NULL on fake-file event handle */
    test_gor_race(h_file, 1);   /* ov.hEvent = ev */
    test_gor_race(h_file, 2);   /* ov.hEvent = ev | 1 */
    test_wsa_gor_race();        /* WSAGetOverlappedResult sibling */
    test_permanent_pending_conformance(h_file);

    CloseHandle(h_file);
    DeleteFileA(path);

    if (fails) { printf("WAVE_1261 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_1261_ARC_OV_GRACE OK\n");
    return 0;
}
