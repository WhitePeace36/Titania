/*
 * usage: test_http_upload_1440 PART...
 * Wave 1440, large uploads through WinHTTP and WinINet and large answers through URL monikers, against servers inside this program on 127.0.0.1:
 *   winhttp   OOM-1: WinHttpWriteData waits for a server that does not read (run21 sweep330 q1440.write.*: Windows takes 300 KB to 1 MB; here
 *             4 MB and what the sockets hold), a second asynchronous write is refused with 12019, the send limit gives 12002, a close ends the wait
 *   wininet   the same for InternetWriteFile; an asynchronous one never waits on the program's thread
 *   answers   a server that answers 413 or 401 before it has read the body
 *   limit     HTTR-2: the limit for sending counts from the last byte the server took
 *   cost      OOM-2: 96 MB in pieces of 64 KB
 *   room      OOM-3: a 96 MB body in a 32-bit program without a free block of that size
 *   monikers  OOM-14: BindToObject and BindToStorage with more than 64 MB
 */
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <wininet.h>
#include <urlmon.h>
#include <stdio.h>
#include <string.h>

/* (winhttp.h and wininet.h do not go together) */
__declspec(dllimport) void *WINAPI WinHttpOpen(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
__declspec(dllimport) void *WINAPI WinHttpConnect(void *, const WCHAR *, WORD, DWORD);
__declspec(dllimport) void *WINAPI WinHttpOpenRequest(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD);
__declspec(dllimport) BOOL WINAPI WinHttpSendRequest(void *, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR);
__declspec(dllimport) BOOL WINAPI WinHttpWriteData(void *, const void *, DWORD, DWORD *);
__declspec(dllimport) BOOL WINAPI WinHttpReadData(void *, void *, DWORD, DWORD *);
__declspec(dllimport) BOOL WINAPI WinHttpReceiveResponse(void *, void *);
__declspec(dllimport) BOOL WINAPI WinHttpQueryHeaders(void *, DWORD, const WCHAR *, void *, DWORD *, DWORD *);
__declspec(dllimport) BOOL WINAPI WinHttpSetTimeouts(void *, int, int, int, int);
__declspec(dllimport) BOOL WINAPI WinHttpCloseHandle(void *);
typedef void(CALLBACK *wh_callback)(void *, DWORD_PTR, DWORD, void *, DWORD);
__declspec(dllimport) wh_callback WINAPI WinHttpSetStatusCallback(void *, wh_callback, DWORD, DWORD_PTR);

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)
enum { MB = 1 << 20, PIECE = 64 << 10, STOPS = 24 * MB };   /* STOPS: a writer that has got rid of so much does not wait for the server */
static char piece[MB];
static DWORD ms_since(ULONGLONG t) { return (DWORD)(GetTickCount64() - t); }

/* ---- the server ---- */
static WORD port;
static ULONGLONG slow_until;              /* 16 KB every 20 ms until then */
static ULONGLONG burst_at;                /* 128 KB then (so little that libcurl does not send yet), the rest 600 ms later */
static HANDLE read_now, answered;          /* the server reads bodies only while read_now is set */
static volatile LONGLONG taken; static volatile LONG wrong, connections, round_;
static void say(SOCKET c, const char *t) { send(c, t, (int)strlen(t), 0); }
static DWORD WINAPI client(void *p)
{
    SOCKET c = (SOCKET)p;
    static __thread char buf[MB];
    char head[4097] = "", *end = NULL;
    int n = 0, r;
    const LONG mine = round_;                /* what an earlier connection still finds in its socket does not count */
    InterlockedIncrement(&connections);
    while (n < 4096 && !end && (r = recv(c, head + n, 1, 0)) > 0) { n += r; head[n] = 0; end = n > 3 ? strstr(head + n - 4, "\r\n\r\n") : NULL; }
    if (!end) { closesocket(c); return 0; }
    char *len = strstr(head, "Content-Length: ");
    LONGLONG want = len ? _atoi64(len + 16) : 0, at = 0;
    if (strstr(head, "/big ")) {
        say(c, "HTTP/1.1 200 OK\r\nContent-Type: application/x-titania-big\r\nContent-Length: 69206016\r\nConnection: close\r\n\r\n");
        for (int i = 0; i < 66; i++) for (int s = 0; s < MB && (r = send(c, piece + s, MB - s, 0)) > 0; s += r) ;
        closesocket(c);
        return 0;
    }
    if (strstr(head, "/full ") || (strstr(head, "/ask ") && !strstr(head, "Authorization"))) {   /* the answer comes, the body is never read */
        say(c, strstr(head, "/full ") ? "HTTP/1.1 413 Too Large\r\nContent-Length: 4\r\n\r\nfull" : "HTTP/1.1 401 No\r\nWWW-Authenticate: Basic realm=\"r\"\r\nContent-Length: 0\r\n\r\n");
        SetEvent(answered);
        if (strstr(head, "/full ")) WaitForSingleObject(read_now, 20000);
        else for (int i = 0; i < 500 && connections < 2; i++) Sleep(10);   /* until the second one is there */
        closesocket(c);
        return 0;
    }
    const BOOL late = strstr(head, "/late ") != NULL;   /* the head of the answer now, its body when the request's body is in */
    if (late) { say(c, "HTTP/1.1 413 Too Large\r\nContent-Length: 4\r\nConnection: close\r\n\r\n"); SetEvent(answered); }
    if (strstr(head, "Expect: 100")) say(c, "HTTP/1.1 100 Continue\r\n\r\n");
    while (at < want) {
        WaitForSingleObject(read_now, INFINITE);
        BOOL slow = GetTickCount64() < slow_until;
        if (slow) Sleep(20);
        if (strstr(head, "/burst ") && at < 256 << 10) {
            const ULONGLONG when = at < 128 << 10 ? burst_at : burst_at + 600;
            while (GetTickCount64() < when) Sleep(5);
        }
        if ((r = recv(c, buf, (int)min(want - at, slow ? 16 << 10 : strstr(head, "/burst ") && at < 128 << 10 ? (128 << 10) - at : MB), 0)) <= 0) break;
        if (mine == round_) for (int i = 0; i < r; i += 1021) if (buf[i] != piece[(at + i) % PIECE]) InterlockedIncrement(&wrong);
        at += r;
        if (mine == round_) InterlockedExchangeAdd64(&taken, r);
    }
    say(c, late ? "full" : "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nin");
    shutdown(c, SD_SEND);
    while (recv(c, buf, sizeof buf, 0) > 0) ;
    closesocket(c);
    return 0;
}
static DWORD WINAPI server(void *p)
{
    SOCKET c;
    while ((c = accept((SOCKET)p, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, client, (void *)c, 0, NULL));
    return 0;
}
static void fresh(BOOL reads) { InterlockedIncrement(&round_); taken = wrong = connections = 0; ResetEvent(answered); if (reads) SetEvent(read_now); else ResetEvent(read_now); }

/* ---- writers of both libraries ---- */
struct up {
    BOOL inet, async;
    void *session, *connect, *req;
    DWORD size, total;                   /* of a piece, of the body */
    volatile LONG done; DWORD err;       /* bytes that the calls took; the error that ended it */
    HANDLE ready, thread;                /* ready: an asynchronous call is over */
    volatile DWORD async_err;
};
static void CALLBACK on_status(void *h, DWORD_PTR ctx, DWORD what, void *info, DWORD n)
{
    struct up *u = (struct up *)ctx;
    (void)h; (void)n;
    if (!u) return;
    if (u->inet ? what == INTERNET_STATUS_REQUEST_COMPLETE : what == 0x200000 /* REQUEST_ERROR */) u->async_err = (DWORD)((DWORD_PTR *)info)[1];
    else if (u->inet || (what != 0x400000 /* SENDREQUEST_COMPLETE */ && what != 0x100000 /* WRITE_COMPLETE */ && what != 0x20000 /* HEADERS_AVAILABLE */)) return;
    else u->async_err = 0;
    SetEvent(u->ready);
}
static DWORD over(struct up *u) { return WaitForSingleObject(u->ready, 10000) ? 0xdead : u->async_err; }
static void open_up(struct up *u, const char *path, int send_ms, const char *user)
{
    WCHAR wpath[32]; DWORD e = 0;
    MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, 32);
    u->ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    u->done = 0; u->err = 0;
    if (u->inet) {
        INTERNET_BUFFERSA b = { sizeof b, .dwBufferTotal = u->total };
        u->session = InternetOpenA("t", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, u->async ? INTERNET_FLAG_ASYNC : 0);
        InternetSetStatusCallbackA(u->session, (INTERNET_STATUS_CALLBACK)on_status);
        u->connect = InternetConnectA(u->session, "127.0.0.1", port, user, user, INTERNET_SERVICE_HTTP, 0, 0);
        u->req = HttpOpenRequestA(u->connect, "POST", path, NULL, NULL, NULL, 0, (DWORD_PTR)u);
        if (send_ms) CHECK(InternetSetOptionA(u->req, INTERNET_OPTION_SEND_TIMEOUT, &send_ms, sizeof send_ms), "the send limit: %lu", GetLastError());
        if (!HttpSendRequestExA(u->req, &b, NULL, 0, 0) && (e = GetLastError()) == ERROR_IO_PENDING) e = over(u);
    } else {
        u->session = WinHttpOpen(L"t", 1, NULL, NULL, u->async ? 0x10000000 : 0);
        u->connect = WinHttpConnect(u->session, L"127.0.0.1", port, 0);
        u->req = WinHttpOpenRequest(u->connect, L"POST", wpath, NULL, NULL, NULL, 0);
        if (u->async) WinHttpSetStatusCallback(u->req, on_status, 0xFFFFFFFF, 0);
        if (send_ms) CHECK(WinHttpSetTimeouts(u->req, 0, 60000, send_ms, 30000), "the send limit: %lu", GetLastError());
        if (!WinHttpSendRequest(u->req, NULL, 0, NULL, 0, u->total, (DWORD_PTR)u)) e = GetLastError();
        else if (u->async) e = over(u);
    }
    CHECK(!e, "%s: the request goes out: %lu", path, e);
}
static void close_up(struct up *u)
{
    if (u->inet) InternetCloseHandle(u->session);
    else { if (u->req) WinHttpCloseHandle(u->req); WinHttpCloseHandle(u->connect); WinHttpCloseHandle(u->session); }
}
/* 0, ERROR_IO_PENDING or the error */
static DWORD start_write(struct up *u, const void *b, DWORD n, DWORD *got)
{
    SetLastError(0);
    BOOL ok = u->inet ? InternetWriteFile(u->req, b, n, got) : WinHttpWriteData(u->req, b, n, u->async ? NULL : got);
    return !ok ? GetLastError() : u->async && !u->inet ? ERROR_IO_PENDING : 0;
}
static DWORD WINAPI writer(void *p)   /* until all is written or a call fails */
{
    struct up *u = p;
    while (!u->err && (DWORD)u->done < u->total) {
        DWORD got = 0;
        u->err = start_write(u, piece, min(u->size, u->total - u->done), &got);
        if (!u->err) { if (got != min(u->size, u->total - u->done)) u->err = 0xbad; InterlockedExchangeAdd(&u->done, got); }
    }
    return 0;
}
static void run_writer(struct up *u) { u->thread = CreateThread(NULL, 0, writer, u, 0, NULL); }
static BOOL ended(struct up *u, DWORD ms) { BOOL e = !WaitForSingleObject(u->thread, ms); if (e) CloseHandle(u->thread); return e; }
/* the bytes that were taken when no more goes in for 250 ms (or it is clear that nothing holds the writer up) */
static LONG stuck(struct up *u)
{
    LONG was = -1;
    ULONGLONG since = GetTickCount64();
    while (u->done < STOPS && ms_since(since) < 250) { if (u->done != was) { was = u->done; since = GetTickCount64(); } Sleep(5); }
    return u->done;
}
static DWORD answer(struct up *u)   /* the status, or 0 with u->err */
{
    DWORD st = 0, n = sizeof st;
    u->err = 0;
    if (u->inet) {
        if (!HttpEndRequestA(u->req, NULL, 0, 0) && (u->err = GetLastError()) == ERROR_IO_PENDING) u->err = over(u);
        if (!u->err) HttpQueryInfoA(u->req, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &st, &n, NULL);
    } else {
        if (!WinHttpReceiveResponse(u->req, NULL)) u->err = GetLastError(); else if (u->async) u->err = over(u);
        if (!u->err) WinHttpQueryHeaders(u->req, 19 | 0x20000000, NULL, &st, &n, NULL);
    }
    return st;
}
static void uploads(BOOL inet)
{
    const char *w = inet ? "InternetWriteFile" : "WinHttpWriteData";
    LONG n; DWORD st, e, got; ULONGLONG t;
    /* it waits while the server does not read, and all arrives */
    struct up u = { .inet = inet, .size = PIECE, .total = 48 * MB };
    fresh(FALSE);
    open_up(&u, "/", 0, NULL); run_writer(&u);
    n = stuck(&u);
    CHECK(n >= 4 * MB && n < STOPS, "%s: %ld KB taken while the server does not read", w, n >> 10);
    SetEvent(read_now);
    CHECK(ended(&u, 10000) && !u.err && u.done == 48 * MB, "%s: %ld KB, error %lu after the server reads", w, u.done >> 10, u.err);
    st = answer(&u);
    CHECK(st == 200 && taken == 48 * MB && !wrong, "%s: status %lu, error %lu, the server got %lld KB, %ld wrong", w, st, u.err, taken >> 10, wrong);
    close_up(&u);
    /* the limit for sending; the request is over then, and no piece can go out twice */
    u.total = 100 * MB; u.size = MB;
    fresh(FALSE);
    open_up(&u, "/", 400, NULL); run_writer(&u);
    CHECK(ended(&u, 10000) && u.err == 12002 && u.done < STOPS, "%s, limit of 400 ms: error %lu after %ld KB", w, u.err, u.done >> 10);
    if (!u.err) SetEvent(read_now);   /* (or the answer would never come) */
    t = GetTickCount64();
    st = answer(&u);
    CHECK(!st && u.err && ms_since(t) < 5000, "%s: status %lu, error %lu after the limit", w, st, u.err);
    SetEvent(read_now);
    close_up(&u);
    /* a server that takes little, but takes it all the time, does not run into the limit */
    u.total = 24 * MB; u.size = PIECE;
    fresh(TRUE); slow_until = GetTickCount64() + 1500;
    open_up(&u, "/", 400, NULL); run_writer(&u);
    CHECK(ended(&u, 10000) && !u.err && u.done == 24 * MB, "%s to a slow server, limit of 400 ms: error %lu after %ld KB", w, u.err, u.done >> 10);
    if (!u.err) { st = answer(&u); CHECK(st == 200 && taken == 24 * MB && !wrong, "%s to a slow server: status %lu, error %lu, %lld KB", w, st, u.err, taken >> 10); }
    close_up(&u);
    u.total = 100 * MB; u.size = MB;
    /* a close from another thread ends the wait */
    fresh(FALSE);
    open_up(&u, "/", 0, NULL); run_writer(&u);
    n = stuck(&u);
    CHECK(n < STOPS, "%s: %ld KB taken", w, n >> 10);
    t = GetTickCount64();
    if (inet) InternetCloseHandle(u.req); else WinHttpCloseHandle(u.req);
    CHECK(ended(&u, 5000) && ms_since(t) < 2000 && u.err == 12017, "%s: error %lu, %lu ms after the close", w, u.err, ms_since(t));
    u.req = NULL;
    SetEvent(read_now);
    close_up(&u);
    /* asynchronous: the call comes back at once, its end is told when there is room again */
    u = (struct up){ .inet = inet, .async = TRUE, .size = MB, .total = 48 * MB };
    fresh(FALSE);
    open_up(&u, "/", 0, NULL);
    DWORD slowest = 0; BOOL held = FALSE; static DWORD late;
    while (u.done < 48 * MB) {
        t = GetTickCount64(); late = 0;
        e = start_write(&u, piece, MB, &late);
        slowest = max(slowest, ms_since(t));
        if (e == ERROR_IO_PENDING && !held && WaitForSingleObject(u.ready, 150)) {   /* it waits */
            held = TRUE;
            CHECK(u.done < STOPS, "%s, asynchronous: %ld KB taken", w, u.done >> 10);
            if (!inet) { SetLastError(0); e = start_write(&u, piece, 1, &got); CHECK(e == 12019, "a second write meanwhile: %lu", e); }
            SetEvent(read_now);
            e = over(&u);
        } else if (e == ERROR_IO_PENDING) e = held ? over(&u) : u.async_err;
        if (inet && !e && late != MB) e = 0xbad;
        if (e) break;
        u.done += MB;
        if (u.done >= STOPS && !held) break;
    }
    CHECK(held && !e && u.done == 48 * MB && slowest < 1000, "%s, asynchronous: waited %d, %ld KB, error %lu, slowest call %lu ms", w, held, u.done >> 10, e, slowest);
    SetEvent(read_now);
    if (u.done == 48 * MB) { st = answer(&u); CHECK(st == 200 && taken == 48 * MB && !wrong, "%s, asynchronous: status %lu, error %lu, the server got %lld KB, %ld wrong", w, st, u.err, taken >> 10, wrong); }
    close_up(&u);
    Sleep(20);   /* (the last callbacks use u) */
}
static void winhttp(void) { uploads(FALSE); }
static void inet(void) { uploads(TRUE); }

static void first_piece(struct up *u)   /* (the head of the request goes out with it) */
{
    DWORD got = 0, e = start_write(u, piece, u->size, &got);
    u->done = got;
    CHECK(!e && got == u->size && !WaitForSingleObject(answered, 5000), "the server answers: %lu", e);
}
struct reader { struct up *u; DWORD n, err; char b[8]; };
static DWORD WINAPI reader(void *p)
{
    struct reader *d = p; DWORD k = 0;
    while (d->n < 4) {
        if (!(d->u->inet ? InternetReadFile(d->u->req, d->b + d->n, 4 - d->n, &k) : WinHttpReadData(d->u->req, d->b + d->n, 4 - d->n, &k))) { d->err = GetLastError(); break; }
        if (!k) break;
        d->n += k;
    }
    return 0;
}
/* the limit for sending counts from the last byte that the server took, also when that was shortly before its end (HTTR-2) */
static void limit(void)
{
    struct up u = { .size = MB, .total = 24 * MB };
    /* what only goes into the socket's own buffer does not count */
    fresh(FALSE);
    open_up(&u, "/", 400, NULL);
    ULONGLONG t; DWORD e, got;
    do { t = GetTickCount64(); e = start_write(&u, piece, MB, &got); u.done += MB; } while (!e && u.done < 24 * MB);
    CHECK(e == 12002 && ms_since(t) >= 390 && ms_since(t) < 800, "limit of 400 ms, the server takes nothing: error %lu after %lu ms in the call", e, ms_since(t));
    SetEvent(read_now);
    close_up(&u);
    fresh(TRUE); burst_at = GetTickCount64() + 1050;
    open_up(&u, "/burst", 1200, NULL); run_writer(&u);
    CHECK(ended(&u, 10000) && !u.err && u.done == 24 * MB, "limit of 1200 ms, the server takes 128 KB after 1050 and all after 1650 ms: error %lu after %ld KB", u.err, u.done >> 10);
    if (!u.err) { DWORD st = answer(&u); CHECK(st == 200 && taken == 24 * MB && !wrong, "status %lu, error %lu, %lld KB", st, u.err, taken >> 10); }
    close_up(&u);
    /* the writer itself stood still beyond the limit, while the server took something */
    fresh(TRUE); burst_at = GetTickCount64() + 700;
    open_up(&u, "/burst", 400, NULL); run_writer(&u);
    Sleep(300); SuspendThread(u.thread);
    Sleep(900); ResumeThread(u.thread);
    CHECK(ended(&u, 10000) && !u.err && u.done == 24 * MB, "a writer that was suspended: error %lu after %ld KB", u.err, u.done >> 10);
    close_up(&u);
}
static void answers(void)
{
    for (int i = 0; i < 2; i++) {
        struct up u = { .inet = i, .size = PIECE, .total = 32 * MB };
        fresh(FALSE);
        open_up(&u, "/full", 0, NULL);
        first_piece(&u);
        run_writer(&u);
        CHECK(ended(&u, 5000) && !u.err && u.done == 32 * MB, "413, %d: %ld KB, error %lu", i, u.done >> 10, u.err);
        DWORD st = answer(&u);
        CHECK(st == 413, "413, %d: status %lu, error %lu", i, st, u.err);
        SetEvent(read_now);
        close_up(&u);
    }
    /* the same answer, but the server still takes in the whole body before it sends the rest of the answer (HTTR-1) */
    for (int i = 0; i < 2; i++) {
        struct up u = { .inet = i, .size = PIECE, .total = 32 * MB };
        fresh(FALSE);
        open_up(&u, "/late", 0, NULL);
        first_piece(&u);
        run_writer(&u);
        CHECK(ended(&u, 5000) && !u.err && u.done == 32 * MB, "413 and the body is read, %d: %ld KB, error %lu", i, u.done >> 10, u.err);
        SetEvent(read_now);
        DWORD st = answer(&u);
        CHECK(st == 413, "413 and the body is read, %d: status %lu, error %lu", i, st, u.err);
        struct reader d = { &u };
        HANDLE t = CreateThread(NULL, 0, reader, &d, 0, NULL);
        BOOL came = !WaitForSingleObject(t, 3000);
        CHECK(came && d.n == 4 && !memcmp(d.b, "full", 4) && taken == 32 * MB && !wrong, "413 and the body is read, %d: the answer %s, %lu bytes, error %lu, the server got %lld KB", i, came ? "came" : "did not come", d.n, d.err, taken >> 10);
        close_up(&u);
        WaitForSingleObject(t, 5000); CloseHandle(t);
    }
    /* name and password are there: the body goes out again on a second connection */
    struct up u = { .inet = TRUE, .size = PIECE, .total = 32 * MB };
    fresh(TRUE);
    open_up(&u, "/ask", 0, "user");
    first_piece(&u);
    run_writer(&u);
    CHECK(ended(&u, 10000) && !u.err && u.done == 32 * MB, "401: %ld KB, error %lu", u.done >> 10, u.err);
    DWORD st = answer(&u);
    CHECK(st == 200 && taken == 32 * MB && !wrong && connections == 2, "401: status %lu, error %lu, the server got %lld KB, %ld wrong, %ld connections", st, u.err, taken >> 10, wrong, connections);
    close_up(&u);
}

static ULONGLONG cpu(void)
{
    FILETIME c, e, k, u;
    GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u);
    return ((((ULONGLONG)k.dwHighDateTime << 32) | k.dwLowDateTime) + (((ULONGLONG)u.dwHighDateTime << 32) | u.dwLowDateTime)) / 10000;
}
static void cost(void)
{
    struct up u = { .size = PIECE, .total = 96 * MB };
    fresh(TRUE);
    open_up(&u, "/", 0, NULL);
    ULONGLONG t = cpu();
    writer(&u);
    DWORD st = answer(&u);
    t = cpu() - t;
    printf("96 MB in pieces: %llu ms of processor time\n", t);
    CHECK(st == 200 && taken == 96 * MB && !wrong && t < 1000, "96 MB in pieces: status %lu, error %lu, %lld KB, %llu ms", st, u.err, taken >> 10, t);
    close_up(&u);
}

static void room(void)
{
    DWORD n = 96 * MB;
    char *body = VirtualAlloc(NULL, n, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    fresh(TRUE);
    void *s = WinHttpOpen(L"t", 1, NULL, NULL, 0), *c = WinHttpConnect(s, L"127.0.0.1", port, 0), *r = WinHttpOpenRequest(c, L"POST", L"/", NULL, NULL, NULL, 0);
    HINTERNET is = InternetOpenA("t", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0), ic = InternetConnectA(is, "127.0.0.1", port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0), ir = HttpOpenRequestA(ic, "POST", "/", NULL, NULL, NULL, 0, 0);
    CHECK(body && r && ir, "%p, %p, %p", body, r, ir);
    static void *held[4096]; int k = 0;
    if (sizeof(void *) == 4)
        for (SIZE_T size = 1024 * MB; size >= 24 * MB; size /= 2) while (k < 4096 && (held[k] = VirtualAlloc(NULL, size, MEM_RESERVE, PAGE_NOACCESS))) k++;
    BOOL full = sizeof(void *) == 4;
    for (int i = 0; i < 2; i++) {
        SetLastError(0);
        BOOL ok = i ? HttpSendRequestA(ir, NULL, 0, body, n) : WinHttpSendRequest(r, NULL, 0, body, n, n, 0);
        DWORD e = GetLastError();
        CHECK(full ? !ok && e == ERROR_NOT_ENOUGH_MEMORY : ok, "%s, %s: %d, error %lu", i ? "HttpSendRequest" : "WinHttpSendRequest", full ? "no room" : "room", ok, e);
    }
    while (k) VirtualFree(held[--k], 0, MEM_RELEASE);
    CHECK(WinHttpSendRequest(r, NULL, 0, body, n, n, 0) && HttpSendRequestA(ir, NULL, 0, body, n), "with room again: %lu", GetLastError());
    WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s); InternetCloseHandle(is);
}

/* ---- monikers: an object that loads itself from a stream, and a protocol ---- */
static const GUID CLSID_big = { 0x51f1a0d4, 0x7f0b, 0x4d5c, { 0x9a, 0x11, 0x14, 0x40, 0, 0, 0, 1 } };
static ULONGLONG got_bytes; static LONG bad_bytes; static HRESULT load_hr;
static void read_all(IStream *st)
{
    static char b[MB]; ULONG n;
    got_bytes = 0; bad_bytes = 0;
    while (SUCCEEDED(IStream_Read(st, b, sizeof b, &n)) && n) {
        for (ULONG i = 0; i < n; i += 1021) bad_bytes += b[i] != piece[(got_bytes + i) % PIECE];
        got_bytes += n;
    }
}
static ULONG WINAPI one(void *t) { (void)t; return 1; }
static HRESULT WINAPI none(void *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI pm_qi(IPersistMoniker *t, REFIID i, void **o)
{
    *o = IsEqualGUID(i, &IID_IUnknown) || IsEqualGUID(i, &IID_IPersistMoniker) ? t : NULL;
    return *o ? S_OK : E_NOINTERFACE;
}
static HRESULT WINAPI pm_class(IPersistMoniker *t, CLSID *c) { (void)t; *c = CLSID_big; return S_OK; }
static HRESULT WINAPI pm_load(IPersistMoniker *t, BOOL f, IMoniker *m, LPBC b, DWORD g)
{
    IStream *st = NULL;
    (void)t; (void)f; (void)g;
    load_hr = IMoniker_BindToStorage(m, b, NULL, &IID_IStream, (void **)&st);
    if (st) { read_all(st); IStream_Release(st); }
    return load_hr;
}
static IPersistMonikerVtbl pm_v = { pm_qi, (void *)one, (void *)one, pm_class, (void *)none, pm_load, (void *)none, (void *)none, (void *)none };
static IPersistMoniker object = { &pm_v };

static IInternetProtocolSink *sink; static LONG given;
static HRESULT WINAPI pr_qi(IInternetProtocol *t, REFIID i, void **o)
{
    *o = IsEqualGUID(i, &IID_IUnknown) || IsEqualGUID(i, &IID_IInternetProtocolRoot) || IsEqualGUID(i, &IID_IInternetProtocol) ? t : NULL;
    return *o ? S_OK : E_NOINTERFACE;
}
static HRESULT WINAPI pr_start(IInternetProtocol *t, LPCWSTR url, IInternetProtocolSink *s, IInternetBindInfo *bi, DWORD f, HANDLE_PTR r)
{
    (void)t; (void)url; (void)bi; (void)f; (void)r;
    given = 0;
    IInternetProtocolSink_AddRef(sink = s);
    IInternetProtocolSink_ReportData(s, BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION | BSCF_DATAFULLYAVAILABLE, 66 * MB, 66 * MB);
    IInternetProtocolSink_ReportResult(s, S_OK, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI pr_continue(IInternetProtocol *t, PROTOCOLDATA *d) { (void)t; (void)d; return S_OK; }
static HRESULT WINAPI pr_abort(IInternetProtocol *t, HRESULT h, DWORD o) { (void)t; (void)h; (void)o; return S_OK; }
static HRESULT WINAPI pr_end(IInternetProtocol *t, DWORD o) { (void)t; (void)o; if (sink) IInternetProtocolSink_Release(sink); sink = NULL; return S_OK; }
static HRESULT WINAPI pr_read(IInternetProtocol *t, void *b, ULONG n, ULONG *got)
{
    (void)t;
    *got = n = min(n, min((ULONG)(66 * MB - given), (ULONG)(PIECE - given % PIECE)));
    memcpy(b, piece + given % PIECE, n);
    given += n;
    return n ? S_OK : S_FALSE;
}
static HRESULT WINAPI pr_seek(IInternetProtocol *t, LARGE_INTEGER a, DWORD o, ULARGE_INTEGER *p) { (void)t; (void)a; (void)o; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI pr_lock(IInternetProtocol *t, DWORD o) { (void)t; (void)o; return S_OK; }
static HRESULT WINAPI pr_ok(IInternetProtocol *t) { (void)t; return S_OK; }
static IInternetProtocolVtbl pr_v = { pr_qi, (void *)one, (void *)one, pr_start, pr_continue, pr_abort, pr_end, pr_ok, pr_ok, pr_read, pr_seek, pr_lock, pr_ok };
static IInternetProtocol protocol = { &pr_v };

struct factory { IClassFactory f; IUnknown *what; };
static HRESULT WINAPI cf_qi(IClassFactory *t, REFIID i, void **o)
{
    *o = IsEqualGUID(i, &IID_IUnknown) || IsEqualGUID(i, &IID_IClassFactory) ? t : NULL;
    return *o ? S_OK : E_NOINTERFACE;
}
static HRESULT WINAPI cf_create(IClassFactory *t, IUnknown *o, REFIID i, void **p) { (void)o; return IUnknown_QueryInterface(((struct factory *)t)->what, i, p); }
static HRESULT WINAPI cf_lock(IClassFactory *t, BOOL l) { (void)t; (void)l; return S_OK; }
static IClassFactoryVtbl cf_v = { cf_qi, (void *)one, (void *)one, cf_create, cf_lock };
static struct factory object_factory = { { &cf_v }, (IUnknown *)&object }, protocol_factory = { { &cf_v }, (IUnknown *)&protocol };

static void monikers(void)
{
    static const char key[] = "Software\\Classes\\MIME\\Database\\Content Type\\application/x-titania-big", id[] = "{51F1A0D4-7F0B-4D5C-9A11-144000000001}";
    HKEY k; DWORD cookie; IInternetSession *s = NULL; WCHAR url[64];
    fresh(TRUE);
    CHECK(!CoInitialize(NULL), "CoInitialize");
    CHECK(!RegCreateKeyExA(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) && !RegSetValueExA(k, "CLSID", 0, REG_SZ, (const BYTE *)id, sizeof id), "the class of the type");
    RegCloseKey(k);
    CHECK(!CoRegisterClassObject(&CLSID_big, (IUnknown *)&object_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie), "CoRegisterClassObject");
    CHECK(!CoInternetGetSession(0, &s, 0) && !IInternetSession_RegisterNameSpace(s, &protocol_factory.f, &CLSID_big, L"q1440big", 0, NULL, 0), "RegisterNameSpace");
    for (int i = 0; i < 2; i++) {
        IMoniker *m = NULL; IBindCtx *b = NULL; IUnknown *o = NULL; IStream *st = NULL;
        if (i) wcscpy(url, L"q1440big:all"); else wsprintfW(url, L"http://127.0.0.1:%u/big", port);
        CHECK(!CreateURLMonikerEx(NULL, url, &m, URL_MK_UNIFORM) && !CreateBindCtx(0, &b), "the moniker");
        got_bytes = 0; load_hr = 1;
        HRESULT hr = i ? IMoniker_BindToStorage(m, b, NULL, &IID_IStream, (void **)&st) : IMoniker_BindToObject(m, b, NULL, &IID_IUnknown, (void **)&o);
        if (st) { read_all(st); IStream_Release(st); }
        CHECK(!hr && got_bytes == 66 * MB && !bad_bytes, "%ls: %#lx, load %#lx, %llu of %u bytes, %ld wrong", url, hr, load_hr, got_bytes, 66 * MB, bad_bytes);
        IBindCtx_Release(b); IMoniker_Release(m);
    }
    IInternetSession_UnregisterNameSpace(s, &protocol_factory.f, L"q1440big"); IInternetSession_Release(s);
    CoRevokeClassObject(cookie);
    RegDeleteKeyA(HKEY_CURRENT_USER, key);
    CoUninitialize();
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } t[] = { { "winhttp", winhttp }, { "wininet", inet }, { "answers", answers }, { "limit", limit }, { "cost", cost }, { "room", room }, { "monikers", monikers } };
    WSADATA wd; struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) }; int al = sizeof a, small_ = 256 << 10;
    WSAStartup(0x202, &wd);
    for (int i = 0; i < MB; i++) piece[i] = (char)((i % PIECE) * 7 + ((i % PIECE) >> 8));
    read_now = CreateEventW(NULL, TRUE, FALSE, NULL); answered = CreateEventW(NULL, TRUE, FALSE, NULL);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (char *)&small_, sizeof small_);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a) && !listen(s, 16) && !getsockname(s, (struct sockaddr *)&a, &al), "listen");
    port = ntohs(a.sin_port);
    CloseHandle(CreateThread(NULL, 0, server, (void *)s, 0, NULL));
    for (int i = 1; i < argc; i++)
        for (size_t j = 0; j < sizeof t / sizeof *t; j++)
            if (!strcmp(argv[i], t[j].name)) { ULONGLONG b = GetTickCount64(); t[j].f(); printf("%s: %lu ms\n", t[j].name, ms_since(b)); fflush(stdout); }
    if (!fails) printf("TEST_HTTP_UPLOAD_1440 OK\n");
    fflush(stdout);
    ExitProcess(fails ? 1 : 0);
}
