/*
 * Regression & performance test for Where Winds Meet P1 bottlenecks (#1390):
 *  1. ws2_32: tt-sockets epoll rel_quiescent self-wakeup ping-pong + nested-epoll
 *     (et_fd / nt_fd) thundering herd.
 *  2. kernel32_heap: LFH lfh_mag_scattered false-trigger on multi-slab active
 *     working sets + lfh_trim cross-class/cross-thread eviction storm, while
 *     preserving scattered-slab RSS reclamation.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Part 1: ws2_32 reactor context switches & churn correctness ---- */

static int read_small_file(const char *path, char *buf, DWORD cap)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD got = 0;
    BOOL ok = ReadFile(f, buf, cap - 1, &got, NULL);
    CloseHandle(f);
    if (!ok) return 0;
    buf[got] = '\0';
    return (int)got;
}

static long long parse_status_field(const char *s, const char *key)
{
    const char *p = strstr(s, key);
    if (!p) return 0;
    p += strlen(key);
    while (*p == ' ' || *p == '\t') p++;
    return _strtoi64(p, NULL, 10);
}

static long long reactor_ctxt_switches(int *out_threads)
{
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\task\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) { if (out_threads) *out_threads = 0; return -1; }
    long long total = 0;
    int count = 0;
    char path[256], buf[4096];
    do {
        if (fd.cFileName[0] < '0' || fd.cFileName[0] > '9') continue;
        snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%s\\comm", fd.cFileName);
        if (!read_small_file(path, buf, sizeof buf)) continue;
        if (strncmp(buf, "tt-sockets", 10) != 0) continue;
        count++;
        snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%s\\status", fd.cFileName);
        if (read_small_file(path, buf, sizeof buf)) {
            total += parse_status_field(buf, "voluntary_ctxt_switches:");
            total += parse_status_field(buf, "nonvoluntary_ctxt_switches:");
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    if (out_threads) *out_threads = count;
    return total;
}

static SOCKET make_bound_udp(struct sockaddr_in *out_addr)
{
    SOCKET s = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0) { closesocket(s); return INVALID_SOCKET; }
    int alen = sizeof a;
    if (getsockname(s, (struct sockaddr *)&a, &alen) != 0) { closesocket(s); return INVALID_SOCKET; }
    if (out_addr) *out_addr = a;
    return s;
}

static long long proc_sigq_cur(void)
{
    char buf[4096];
    if (!read_small_file("Z:\\proc\\self\\status", buf, sizeof buf)) return -1;
    return parse_status_field(buf, "SigQ:");
}

typedef struct {
    volatile LONG stop;
    volatile LONG errors;
    volatile LONG ops;
} udp_busy_t;

static DWORD WINAPI udp_busy_worker(LPVOID arg)
{
    udp_busy_t *u = (udp_busy_t *)arg;
    struct sockaddr_in addr;
    SOCKET s = make_bound_udp(&addr);
    SOCKET peer = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    HANDLE ev = WSACreateEvent();
    if (s == INVALID_SOCKET || peer == INVALID_SOCKET || ev == WSA_INVALID_EVENT) {
        InterlockedIncrement(&u->errors);
        if (s != INVALID_SOCKET) closesocket(s);
        if (peer != INVALID_SOCKET) closesocket(peer);
        if (ev != WSA_INVALID_EVENT) WSACloseEvent(ev);
        return 0;
    }
    char rbuf[8], msg[4] = { 1, 2, 3, 4 };
    while (!InterlockedCompareExchange(&u->stop, 0, 0)) {
        WSABUF wb = { sizeof rbuf, rbuf };
        DWORD recvd = 0, flags = 0;
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        WSAResetEvent(ev);
        ov.hEvent = ev;
        int rc = WSARecv(s, &wb, 1, &recvd, &flags, &ov, NULL);
        if (rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING) {
            sendto(peer, msg, sizeof msg, 0, (struct sockaddr *)&addr, sizeof addr);
            if (WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0 ||
                !WSAGetOverlappedResult(s, &ov, &recvd, FALSE, &flags) || recvd != sizeof msg) {
                InterlockedIncrement(&u->errors);
                break;
            }
            InterlockedIncrement(&u->ops);
        }
    }
    WSACloseEvent(ev);
    closesocket(peer);
    closesocket(s);
    return 0;
}

typedef struct {
    int id;
    HANDLE start_ev;
    volatile LONG errors;
    volatile LONG completed;
} ws2_worker_t;

static DWORD WINAPI ws2_churn_worker(LPVOID arg)
{
    ws2_worker_t *w = (ws2_worker_t *)arg;
    WaitForSingleObject(w->start_ev, INFINITE);
    SOCKET peer = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    HANDLE ev = WSACreateEvent();
    if (peer == INVALID_SOCKET || ev == WSA_INVALID_EVENT) {
        InterlockedIncrement(&w->errors);
        if (peer != INVALID_SOCKET) closesocket(peer);
        if (ev != WSA_INVALID_EVENT) WSACloseEvent(ev);
        return 0;
    }
    for (int i = 0; i < 40; i++) {
        struct sockaddr_in addr;
        SOCKET s = make_bound_udp(&addr);
        if (s == INVALID_SOCKET) { InterlockedIncrement(&w->errors); continue; }
        char rbuf[16];
        WSABUF wb = { sizeof rbuf, rbuf };
        DWORD recvd = 0, flags = 0;
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        WSAResetEvent(ev);
        ov.hEvent = ev;
        int rc = WSARecv(s, &wb, 1, &recvd, &flags, &ov, NULL);
        if (rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING) {
            char msg[4] = { (char)w->id, (char)i, 0x5A, 0x3C };
            if (sendto(peer, msg, sizeof msg, 0, (struct sockaddr *)&addr, sizeof addr) != (int)sizeof msg) {
                InterlockedIncrement(&w->errors);
            } else if (WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0 ||
                       !WSAGetOverlappedResult(s, &ov, &recvd, FALSE, &flags) ||
                       recvd != sizeof msg || rbuf[0] != msg[0] || rbuf[1] != msg[1]) {
                InterlockedIncrement(&w->errors);
            } else {
                InterlockedIncrement(&w->completed);
            }
        } else {
            InterlockedIncrement(&w->errors);
        }
        closesocket(s);
    }
    WSACloseEvent(ev);
    closesocket(peer);
    return 0;
}

static void test_ws2_reactor_churn(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* Arm 8 sockets concurrently AND wake reactor 0 once so armed_total >= 6 spawns all 4 reactors. */
    SOCKET keep[8];
    struct sockaddr_in kaddr[8];
    HANDLE kevs[8];
    WSAOVERLAPPED kovs[8];
    char kbuf[8][8];
    for (int i = 0; i < 8; i++) {
        keep[i] = make_bound_udp(&kaddr[i]);
        kevs[i] = WSACreateEvent();
        memset(&kovs[i], 0, sizeof kovs[i]);
        kovs[i].hEvent = kevs[i];
        WSABUF wb = { sizeof kbuf[i], kbuf[i] };
        DWORD r = 0, f = 0;
        int rc = WSARecv(keep[i], &wb, 1, &r, &f, &kovs[i], NULL);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "arm keep[%d]", i);
    }
    /* Send 1 byte to keep[0] to wake reactor 0 so it sees armed_total >= 6 and starts reactors 1..3. */
    {
        SOCKET kicker = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        char b = 0x7F;
        sendto(kicker, &b, 1, 0, (struct sockaddr *)&kaddr[0], sizeof kaddr[0]);
        CHECK(WaitForSingleObject(kevs[0], 5000) == WAIT_OBJECT_0, "wake reactor 0");
        closesocket(kicker);
    }
    int n_reactors = 0;
    for (int tries = 0; tries < 50; tries++) {
        reactor_ctxt_switches(&n_reactors);
        if (n_reactors >= 4) break;
        Sleep(10);
    }
    CHECK(n_reactors == 4, "expected 4 tt-sockets reactors, got %d", n_reactors);

    /* Sub-test A1: sequential arm+close while all 4 reactors sleep (triggers ep_wake ping-pong). */
    Sleep(30);
    long long sw_rel_before = reactor_ctxt_switches(NULL);
    for (int i = 0; i < 120; i++) {
        struct sockaddr_in a;
        SOCKET s = make_bound_udp(&a);
        CHECK(s != INVALID_SOCKET, "rel sock %d", i);
        HANDLE ev = WSACreateEvent();
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        char buf[8];
        WSABUF wb = { sizeof buf, buf };
        DWORD r = 0, f = 0;
        int rc = WSARecv(s, &wb, 1, &r, &f, &ov, NULL);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "rel arm %d", i);
        closesocket(s);
        WSACloseEvent(ev);
        if ((i & 3) == 3) Sleep(1); /* let reactors settle back into epoll_wait */
    }
    Sleep(30);
    long long sw_rel_delta = reactor_ctxt_switches(NULL) - sw_rel_before;

    /* Sub-test A2: nested et_fd wakeups via WSAEventSelect TCP FD_READ growth. */
    SOCKET lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in la;
    memset(&la, 0, sizeof la);
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(lst, (struct sockaddr *)&la, sizeof la) == 0 && listen(lst, 4) == 0, "tcp listen");
    int lalen = sizeof la;
    getsockname(lst, (struct sockaddr *)&la, &lalen);
    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(cli, (struct sockaddr *)&la, sizeof la) == 0, "tcp connect");
    SOCKET srv = accept(lst, NULL, NULL);
    CHECK(srv != INVALID_SOCKET, "tcp accept");
    int nodelay = 1;
    setsockopt(cli, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof nodelay);
    HANDLE sev = WSACreateEvent();
    CHECK(WSAEventSelect(srv, sev, FD_READ) == 0, "WSAEventSelect");
    /* Send 1st byte and wait -> FD_READ fires, enabled bit cleared, srv registered in et_fd. */
    char b = 1;
    CHECK(send(cli, &b, 1, 0) == 1, "send init");
    CHECK(WaitForSingleObject(sev, 5000) == WAIT_OBJECT_0, "init FD_READ");
    WSANETWORKEVENTS ne;
    CHECK(WSAEnumNetworkEvents(srv, sev, &ne) == 0 && (ne.lNetworkEvents & FD_READ), "enum init FD_READ");
    /* Do NOT recv(): srv stays in et_fd; each extra byte triggers et_fd nested epoll! */
    Sleep(30);
    long long sw_et_before = reactor_ctxt_switches(NULL);
    for (int i = 0; i < 100; i++) {
        b = (char)(i + 2);
        CHECK(send(cli, &b, 1, 0) == 1, "send et %d", i);
        CHECK(WaitForSingleObject(sev, 5000) == WAIT_OBJECT_0, "et FD_READ %d", i);
        CHECK(WSAEnumNetworkEvents(srv, sev, &ne) == 0 && (ne.lNetworkEvents & FD_READ), "enum et %d", i);
    }
    Sleep(30);
    long long sw_et_delta = reactor_ctxt_switches(NULL) - sw_et_before;
    closesocket(srv);
    closesocket(cli);
    closesocket(lst);
    WSACloseEvent(sev);

    /* Sub-test A3: 8-thread concurrent arm + I/O + close churn (zero deadlock, zero missed completions). */
    ws2_worker_t workers[8];
    HANDLE th[8];
    HANDLE start_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    long long sw_mt_before = reactor_ctxt_switches(NULL);
    for (int i = 0; i < 8; i++) {
        memset(&workers[i], 0, sizeof workers[i]);
        workers[i].id = i;
        workers[i].start_ev = start_ev;
        th[i] = CreateThread(NULL, 0, ws2_churn_worker, &workers[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread ws2 %d", i);
    }
    SetEvent(start_ev);
    CHECK(WaitForMultipleObjects(8, th, TRUE, 15000) == WAIT_OBJECT_0, "8 ws2 workers finish");
    long long sw_mt_delta = reactor_ctxt_switches(NULL) - sw_mt_before;
    LONG total_err = 0, total_ok = 0;
    for (int i = 0; i < 8; i++) {
        total_err += workers[i].errors;
        total_ok += workers[i].completed;
        CloseHandle(th[i]);
    }
    CloseHandle(start_ev);
    CHECK(total_err == 0 && total_ok == 8 * 40, "ws2 churn errors=%ld completed=%ld", total_err, total_ok);

    /* Sub-test A4 (review #1412): busy UDP traffic (reactors returning n > 0) concurrent with
     * rapid arm+close churn must NOT accumulate queued RT SIG_SOCKWAKE signals (SigQ) or
     * cause a post-burst EINTR wakeup storm. */
    udp_busy_t busy = { 0, 0, 0 };
    HANDLE bth[2];
    for (int i = 0; i < 2; i++) bth[i] = CreateThread(NULL, 0, udp_busy_worker, &busy, 0, NULL);
    long long sigq_peak = 0;
    for (int i = 0; i < 200; i++) {
        struct sockaddr_in a;
        SOCKET s = make_bound_udp(&a);
        if (s != INVALID_SOCKET) {
            HANDLE ev = WSACreateEvent();
            WSAOVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = ev;
            char buf[8];
            WSABUF wb = { sizeof buf, buf };
            DWORD r = 0, f = 0;
            (void)WSARecv(s, &wb, 1, &r, &f, &ov, NULL);
            closesocket(s);
            WSACloseEvent(ev);
        }
        if ((i & 15) == 15) {
            long long q = proc_sigq_cur();
            if (q > sigq_peak) sigq_peak = q;
        }
    }
    InterlockedExchange(&busy.stop, 1);
    CHECK(WaitForMultipleObjects(2, bth, TRUE, 10000) == WAIT_OBJECT_0, "busy UDP workers stop");
    for (int i = 0; i < 2; i++) CloseHandle(bth[i]);
    CHECK(busy.errors == 0 && busy.ops > 0, "busy UDP errors=%ld ops=%ld", busy.errors, busy.ops);
    long long sw_post_before = reactor_ctxt_switches(NULL);
    Sleep(30);
    long long sw_post_delta = reactor_ctxt_switches(NULL) - sw_post_before;
    long long sigq_after = proc_sigq_cur();

    for (int i = 0; i < 8; i++) {
        closesocket(keep[i]);
        WSACloseEvent(kevs[i]);
    }
    WSACleanup();

    printf("ws2 reactor ctxt_switches: rel_120=%lld et_100=%lld mt_320=%lld post_idle=%lld sigq_peak=%lld sigq_after=%lld\n",
           sw_rel_delta, sw_et_delta, sw_mt_delta, sw_post_delta, sigq_peak, sigq_after);
    /* With EPOLLONESHOT on et_fd, 100 et_fd events wake 1 reactor each (~100 switches)
     * instead of thundering-herding multiple reactors (~200-400+ switches). */
    CHECK(sw_et_delta <= 160, "et_fd thundering herd: %lld switches for 100 events", sw_et_delta);
    /* With targeted tgkill(SIG_SOCKWAKE), 120 deferred releases wake sleeping reactors cleanly
     * without ep_wake ping-pong. */
    CHECK(sw_rel_delta <= 700, "rel_quiescent ping-pong: %lld switches for 120 closes", sw_rel_delta);
    /* Bounded queued RT signals: reactor_kicked only clears on EINTR, capping pending
     * SIG_SOCKWAKE at <= 1 per reactor (no RT signal accumulation or post-burst EINTR storm). */
    CHECK(sigq_peak >= 0 && sigq_peak <= 8 && sigq_after <= 4,
          "RT signal buildup: sigq_peak=%lld sigq_after=%lld", sigq_peak, sigq_after);
    CHECK(sw_post_delta <= 16, "post-burst EINTR storm: %lld idle switches", sw_post_delta);
}

/* ---- Part 2: LFH heap lfh_mag_scattered + lfh_trim thrash ---- */

static LONGLONG (WINAPI *p_heap_test)(HANDLE, int);
static LONGLONG small_locks(HANDLE h) { return p_heap_test ? p_heap_test(h, 0) : -1; }

static HANDLE make_slab_heap(SIZE_T size)
{
    HANDLE h = HeapCreate(0, 0, 0);
    if (!h) return NULL;
    void *p[20];
    for (int i = 0; i < 20; i++) p[i] = HeapAlloc(h, 0, size);
    for (int i = 0; i < 20; i++) if (p[i]) HeapFree(h, 0, p[i]);
    return h;
}

static void shuffle_ptrs(void **p, int n)
{
    unsigned r = 0x12345678u;
    for (int i = n - 1; i > 0; i--) {
        r = r * 1664525u + 1013904223u;
        int j = (int)(((ULONGLONG)r * (unsigned)(i + 1)) >> 32);
        void *tmp = p[i]; p[i] = p[j]; p[j] = tmp;
    }
}

static int heap_regions(HANDLE h)
{
    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof e);
    int n = 0;
    while (HeapWalk(h, &e)) n += (e.wFlags & PROCESS_HEAP_REGION) != 0;
    return n;
}

typedef struct {
    HANDLE h;
    void **ptrs;
    int count;
} free_list_t;

static DWORD WINAPI free_list_thread(LPVOID arg)
{
    free_list_t *f = (free_list_t *)arg;
    for (int i = 0; i < f->count; i++) HeapFree(f->h, 0, f->ptrs[i]);
    return 0;
}

typedef struct {
    HANDLE h;
    int count;
    LONGLONG locks;
} depot_consumer_t;

static DWORD WINAPI depot_consumer_thread(LPVOID arg)
{
    depot_consumer_t *c = (depot_consumer_t *)arg;
    /* Warm up want[3] (64B) to >= 16 so depot magazines are popped whole. */
    void *w[64];
    for (int i = 0; i < 64; i++) w[i] = HeapAlloc(c->h, 0, 64);
    for (int i = 0; i < 64; i++) HeapFree(c->h, 0, w[i]);
    void **p = (void **)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)c->count * sizeof(void *));
    LONGLONG before = small_locks(c->h);
    for (int i = 0; i < c->count; i++) p[i] = HeapAlloc(c->h, 0, 64);
    c->locks = small_locks(c->h) - before;
    for (int i = 0; i < c->count; i++) HeapFree(c->h, 0, p[i]);
    HeapFree(GetProcessHeap(), 0, p);
    return 0;
}

static DWORD WINAPI depot_producer_thread(LPVOID arg)
{
    HANDLE h = (HANDLE)arg;
    enum { N = 2048 };
    void **p = (void **)HeapAlloc(GetProcessHeap(), 0, N * sizeof(void *));
    for (int i = 0; i < N; i++) p[i] = HeapAlloc(h, 0, 64);
    for (int i = 0; i < N; i++) HeapFree(h, 0, p[i]);
    HeapFree(GetProcessHeap(), 0, p);
    return 0;
}

static int cmp_ptr_slab(const void *a, const void *b)
{
    ULONG_PTR pa = *(const ULONG_PTR *)a, pb = *(const ULONG_PTR *)b;
    return pa < pb ? -1 : pa > pb ? 1 : 0;
}

/* Reorder n blocks across distinct 64 KiB slabs in round-robin so every 8 consecutive
 * frees span up to 6 distinct slabs (matching multi-threaded game working sets). */
static void interleave_by_slab(void **p, int n)
{
    static void *tmp[4096];
    qsort(p, (size_t)n, sizeof(void *), cmp_ptr_slab);
    int buckets[16][512], bcnt[16];
    int nb = 0;
    ULONG_PTR cur = 0;
    for (int i = 0; i < n; i++) {
        ULONG_PTR sl = (ULONG_PTR)p[i] >> 16;
        if (nb == 0 || sl != cur) {
            if (nb < 16) { cur = sl; bcnt[nb++] = 0; }
        }
        int b = nb - 1;
        if (bcnt[b] < 512) buckets[b][bcnt[b]++] = i;
    }
    int pos[16] = { 0 }, out = 0;
    while (out < n) {
        int progressed = 0;
        for (int b = 0; b < nb && out < n; b++) {
            if (pos[b] < bcnt[b]) {
                tmp[out++] = p[buckets[b][pos[b]++]];
                progressed = 1;
            }
        }
        if (!progressed) break;
    }
    memcpy(p, tmp, (size_t)out * sizeof(void *));
}

static void test_lfh_scattered_and_trim(void)
{
    CHECK(p_heap_test != NULL, "TitaniaHeapTest missing (need TITANIA_TEST_HOOKS=1)");
    if (!p_heap_test) return;

    /* Sub-test B1: Active multi-slab working set (6 slabs of 128B, 6 slabs of 2048B).
     * Every 8 consecutive frees span 6 slabs (typical multi-threaded game working set). */
    HANDLE h = make_slab_heap(128);
    CHECK(h != NULL, "make_slab_heap B1");
    {
        /* 128B: ~455 slots/slab -> 2400 blocks = ~6 slabs; keep 1 anchor per slab. */
        enum { N128 = 2400 };
        static void *b128[N128];
        for (int i = 0; i < N128; i++) b128[i] = HeapAlloc(h, 0, 128);
        /* Warm up magazine room */
        interleave_by_slab(b128, N128);
        for (int i = 0; i < N128; i++) HeapFree(h, 0, b128[i]);
        for (int i = 0; i < N128; i++) b128[i] = HeapAlloc(h, 0, 128);
        LONGLONG locks_128 = 0;
        for (int r = 0; r < 8; r++) {
            interleave_by_slab(b128, N128);
            LONGLONG before = small_locks(h);
            for (int i = 0; i < N128; i++) HeapFree(h, 0, b128[i]);
            for (int i = 0; i < N128; i++) b128[i] = HeapAlloc(h, 0, 128);
            locks_128 += small_locks(h) - before;
        }
        for (int i = 0; i < N128; i++) HeapFree(h, 0, b128[i]);

        /* 2048B: 31 slots/slab -> 93 blocks = 3 slabs (triggers old slabs>2 && slabs*4>n every 4 frees). */
        enum { N2048 = 93 };
        static void *b2048[N2048];
        for (int i = 0; i < N2048; i++) b2048[i] = HeapAlloc(h, 0, 2048);
        interleave_by_slab(b2048, N2048);
        for (int i = 0; i < N2048; i++) HeapFree(h, 0, b2048[i]);
        for (int i = 0; i < N2048; i++) b2048[i] = HeapAlloc(h, 0, 2048);
        LONGLONG locks_2048 = 0;
        for (int r = 0; r < 32; r++) {
            interleave_by_slab(b2048, N2048);
            LONGLONG before = small_locks(h);
            for (int i = 0; i < N2048; i++) HeapFree(h, 0, b2048[i]);
            for (int i = 0; i < N2048; i++) b2048[i] = HeapAlloc(h, 0, 2048);
            locks_2048 += small_locks(h) - before;
        }
        for (int i = 0; i < N2048; i++) HeapFree(h, 0, b2048[i]);

        printf("lfh B1 active multi-slab locks: 128B(6-slab)=%lld 2048B(3-slab)=%lld\n", locks_128, locks_2048);
        CHECK(locks_128 <= 400, "128B 6-slab scattered thrash: %lld locks", locks_128);
        CHECK(locks_2048 <= 350, "2048B 3-slab scattered thrash: %lld locks", locks_2048);
    }
    CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "B1 cleanup");

    /* Sub-test B2: lfh_trim cross-class eviction storm.
     * Class A (64B) does balanced alloc/free pairs while Class B (128B) frees scattered bursts
     * of 1024 blocks (wraps trim_at%64 twice per burst on unthrottled lfh_trim!). */
    h = make_slab_heap(64);
    {
        enum { BURSTS = 16, PER_BURST = 1024, SCAT = BURSTS * PER_BURST };
        static void *scat[SCAT];
        void *warm[256];
        for (int r = 0; r < 4; r++) {
            for (int i = 0; i < 256; i++) warm[i] = HeapAlloc(h, 0, 64);
            for (int i = 0; i < 256; i++) HeapFree(h, 0, warm[i]);
        }
        for (int i = 0; i < SCAT; i++) scat[i] = HeapAlloc(h, 0, 128);
        shuffle_ptrs(scat, SCAT);

        /* Re-prime 64B right before interleaved bursts */
        for (int i = 0; i < 64; i++) warm[i] = HeapAlloc(h, 0, 64);
        for (int i = 0; i < 64; i++) HeapFree(h, 0, warm[i]);

        LONGLONG victim_locks = 0;
        int pos = 0;
        for (int b = 0; b < BURSTS; b++) {
            for (int i = 0; i < PER_BURST; i++) HeapFree(h, 0, scat[pos++]);
            LONGLONG before = small_locks(h);
            for (int i = 0; i < 32; i++) warm[i] = HeapAlloc(h, 0, 64);
            for (int i = 0; i < 32; i++) HeapFree(h, 0, warm[i]);
            victim_locks += small_locks(h) - before;
        }
        printf("lfh B2 cross-class trim victim locks (16 bursts x 1024 scattered): %lld\n", victim_locks);
        CHECK(victim_locks <= 4, "lfh_trim evicted active 64B class: %lld locks", victim_locks);
    }
    CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "B2 cleanup");

    /* Sub-test B3: Multi-thread lfh_trim depot storm (shared c->trim_mark race).
     * Producer fills 64B depot; 4 workers free scattered 128B blocks concurrently;
     * 64B depot must NOT be wiped out by cross-thread trim_mark races. */
    h = make_slab_heap(64);
    {
        HANDLE prod = CreateThread(NULL, 0, depot_producer_thread, h, 0, NULL);
        CHECK(prod && WaitForSingleObject(prod, 10000) == WAIT_OBJECT_0, "B3 producer");
        if (prod) CloseHandle(prod);

        enum { W = 4, PER_W = 4000, TOT = W * PER_W };
        static void *scat3[TOT];
        for (int i = 0; i < TOT; i++) scat3[i] = HeapAlloc(h, 0, 128);
        shuffle_ptrs(scat3, TOT);

        free_list_t fl[W];
        HANDLE wt[W];
        for (int i = 0; i < W; i++) {
            fl[i].h = h;
            fl[i].ptrs = scat3 + i * PER_W;
            fl[i].count = PER_W;
            wt[i] = CreateThread(NULL, 0, free_list_thread, &fl[i], 0, NULL);
        }
        CHECK(WaitForMultipleObjects(W, wt, TRUE, 10000) == WAIT_OBJECT_0, "B3 workers");
        for (int i = 0; i < W; i++) CloseHandle(wt[i]);

        depot_consumer_t cons = { h, 1024, -1 };
        HANDLE ct = CreateThread(NULL, 0, depot_consumer_thread, &cons, 0, NULL);
        CHECK(ct && WaitForSingleObject(ct, 10000) == WAIT_OBJECT_0, "B3 consumer");
        if (ct) CloseHandle(ct);
        printf("lfh B3 consumer locks after 4-thread scattered storm: %lld\n", cons.locks);
        CHECK(cons.locks >= 0 && cons.locks <= 6, "B3 64B depot wiped by trim storm: %lld locks", cons.locks);
    }
    CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "B3 cleanup");

    /* Sub-test B4: Scattered-slab RSS reclamation still works cleanly across 30 sizes. */
    h = make_slab_heap(48);
    {
        static void *r[100000];
        for (int k = 1; k <= 30; k++) {
            int n = 20 * 65000 / (k * 100 + 16);
            if (n > 100000) n = 100000;
            for (int i = 0; i < n; i++) r[i] = HeapAlloc(h, 0, (SIZE_T)(k * 100));
            shuffle_ptrs(r, n);
            for (int i = 0; i < n; i++) HeapFree(h, 0, r[i]);
        }
        int left = heap_regions(h);
        printf("lfh B4 scattered 30-size regions left: %d\n", left);
        CHECK(left <= 60, "B4 RSS regression: %d regions left", left);
    }
    CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "B4 cleanup");
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    p_heap_test = (LONGLONG (WINAPI *)(HANDLE, int))(void *)GetProcAddress(
        GetModuleHandleA("kernel32"), "TitaniaHeapTest");

    test_ws2_reactor_churn();
    test_lfh_scattered_and_trim();

    if (g_fail) {
        fprintf(stderr, "TEST_WWM_SOCK_LFH_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_WWM_SOCK_LFH_1440 OK\n");
    return 0;
}
