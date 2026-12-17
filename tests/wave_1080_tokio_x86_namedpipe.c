/* Wave 1080: Rust mio/tokio named pipes on i386 (tokio_net_named_pipe, mio_win_named_pipe::write_disconnected)
 *   1. A large-address-aware 32-bit program gets memory bottom-up below 2 GiB, as on Windows (WOW64): mio keeps a
 *      named pipe's token (a tokio heap pointer) in the completion key as token << 1 | 1. Bug: Titania handed out
 *      0xF2xxxxxx, the key lost bit 31 and tokio crashed on the cut-off pointer. (Built --large-address-aware.)
 *   2. CancelIoEx on a pipe end: the cancelled operation's packet is queued when the call returns, as NPFS completes
 *      it there. Bug: it came a moment later; mio closes the handle on that packet, so the instance was still there
 *      and tokio's next CreateNamedPipeW with another access mode failed with ERROR_ACCESS_DENIED.
 *   3. The last CloseHandle of an end disconnects at once: the other end's write fails with ERROR_NO_DATA and its
 *      read with ERROR_BROKEN_PIPE, and the end's pending operations have their packets queued when it returns.
 *      Bug: an operation still completing kept the connection, and the write succeeded.
 *   A second handle (DuplicateHandle) keeps the end connected.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } } while (0)

static HANDLE port;

static void pipe_name(char *buf, size_t n, int i) { snprintf(buf, n, "\\\\.\\pipe\\titania-wave1080-%lu-%d", GetCurrentProcessId(), i); }

/* a connected overlapped pair, server key 1, client key 2 */
static int make_pair(int i, HANDLE *s, HANDLE *c)
{
    char name[96]; pipe_name(name, sizeof name, i);
    *s = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
                          PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, NULL);
    CHECK(*s != INVALID_HANDLE_VALUE, "pair %d: CreateNamedPipe: %lu", i, GetLastError());
    if (*s == INVALID_HANDLE_VALUE) return 0;
    *c = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(*c != INVALID_HANDLE_VALUE, "pair %d: CreateFile: %lu", i, GetLastError());
    if (*c == INVALID_HANDLE_VALUE) { CloseHandle(*s); return 0; }
    OVERLAPPED ov; memset(&ov, 0, sizeof ov);
    CHECK(!ConnectNamedPipe(*s, &ov) && GetLastError() == ERROR_PIPE_CONNECTED, "pair %d: ConnectNamedPipe: %lu", i, GetLastError());
    CHECK(CreateIoCompletionPort(*s, port, 1, 0) == port && CreateIoCompletionPort(*c, port, 2, 0) == port, "pair %d: port", i);
    return 1;
}

/* the packet of ov (up to ms); 0: none came */
static int wait_packet(OVERLAPPED *ov, DWORD ms, DWORD *err)
{
    for (;;) {
        DWORD n; ULONG_PTR key; LPOVERLAPPED got = NULL;
        BOOL ok = GetQueuedCompletionStatus(port, &n, &key, &got, ms);
        if (!got) return 0;
        if (got == ov) { *err = ok ? 0 : GetLastError(); return 1; }
    }
}

/* the server's write right after the client end is gone fails at once (no packet), its read says the pipe broke */
static void check_broken(HANDLE s, int i, const char *what)
{
    OVERLAPPED wo; memset(&wo, 0, sizeof wo);
    BOOL ok = WriteFile(s, "x", 1, NULL, &wo);
    DWORD e = GetLastError(), pe;
    CHECK(!ok && e == ERROR_NO_DATA, "%s %d: write after the client's close: ok=%d err=%lu", what, i, ok, e);
    if (ok || e == ERROR_IO_PENDING) wait_packet(&wo, 5000, &pe);
    char b; OVERLAPPED ro; memset(&ro, 0, sizeof ro);
    ok = ReadFile(s, &b, 1, NULL, &ro);
    e = GetLastError();
    CHECK(!ok && e == ERROR_BROKEN_PIPE, "%s %d: read after the client's close: ok=%d err=%lu", what, i, ok, e);
    if (ok || e == ERROR_IO_PENDING) { CancelIoEx(s, &ro); wait_packet(&ro, 5000, &pe); }
}

/* mio's NamedPipe drop: cancel the pending read, drain the port, close the handle on that packet; the server writes */
static void test_cancel_drain_close(void)
{
    for (int i = 0; i < 100; i++) {
        HANDLE s, c;
        if (!make_pair(i, &s, &c)) return;
        char buf[16]; OVERLAPPED ov; memset(&ov, 0, sizeof ov);
        CHECK(!ReadFile(c, buf, sizeof buf, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "cancel %d: read: %lu", i, GetLastError());
        CHECK(CancelIoEx(c, &ov), "cancel %d: CancelIoEx: %lu", i, GetLastError());
        DWORD n = 1; ULONG_PTR key = 0; LPOVERLAPPED got = NULL;
        BOOL ok = GetQueuedCompletionStatus(port, &n, &key, &got, 0);
        DWORD e = GetLastError();
        CHECK(!ok && got == &ov && key == 2 && n == 0 && e == ERROR_OPERATION_ABORTED,
              "cancel %d: the packet is queued when CancelIoEx returns: ok=%d got=%p key=%lu err=%lu", i, ok, (void *)got, (unsigned long)key, e);
        if (got != &ov) { DWORD pe; CHECK(wait_packet(&ov, 5000, &pe), "cancel %d: no packet", i); }
        /* misuse: the operation is gone */
        CHECK(!CancelIoEx(c, &ov) && GetLastError() == ERROR_NOT_FOUND, "cancel %d: second CancelIoEx: %lu", i, GetLastError());
        CloseHandle(c);
        check_broken(s, i, "cancel");
        CloseHandle(s);
    }
}

/* the client's last CloseHandle with its read still pending */
static void test_close_pending(void)
{
    for (int i = 0; i < 100; i++) {
        HANDLE s, c;
        if (!make_pair(1000 + i, &s, &c)) return;
        char buf[16]; OVERLAPPED ov; memset(&ov, 0, sizeof ov);
        CHECK(!ReadFile(c, buf, sizeof buf, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "close %d: read: %lu", i, GetLastError());
        CloseHandle(c);
        DWORD pe = 0;
        CHECK(wait_packet(&ov, 0, &pe) && pe != 0, "close %d: the pending read's packet is queued when CloseHandle returns (%lu)", i, pe);
        if (!pe) CHECK(wait_packet(&ov, 5000, &pe), "close %d: no packet", i);
        check_broken(s, i, "close");
        CloseHandle(s);
    }
}

/* a second handle keeps the end: closing one of them is not the last close */
static void test_duplicate(void)
{
    HANDLE s, c, d;
    if (!make_pair(2000, &s, &c)) return;
    CHECK(DuplicateHandle(GetCurrentProcess(), c, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS), "dup: %lu", GetLastError());
    CloseHandle(c);
    OVERLAPPED wo; memset(&wo, 0, sizeof wo);
    BOOL ok = WriteFile(s, "x", 1, NULL, &wo);
    DWORD e = GetLastError(), pe;
    CHECK(ok || e == ERROR_IO_PENDING, "dup: write with a handle left: %lu", e);
    CHECK(wait_packet(&wo, 5000, &pe) && pe == 0, "dup: write packet (%lu)", pe);
    char b = 0; DWORD got = 0;
    OVERLAPPED ro; memset(&ro, 0, sizeof ro);
    ok = ReadFile(d, &b, 1, &got, &ro);
    if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(d, &ro, &got, TRUE);
    CHECK(ok && got == 1 && b == 'x', "dup: read through the duplicate: %lu", GetLastError());
    wait_packet(&ro, 5000, &pe);
    CloseHandle(d);
    check_broken(s, 0, "dup");
    CloseHandle(s);
}

/* tokio's test_named_pipe_access: an instance with another access mode only once the old one is closed */
static void test_access_modes(void)
{
    char name[96]; pipe_name(name, sizeof name, 3000);
    HANDLE in = CreateNamedPipeA(name, PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, NULL);
    CHECK(in != INVALID_HANDLE_VALUE, "access: inbound: %lu", GetLastError());
    HANDLE out = CreateNamedPipeA(name, PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, NULL);
    CHECK(out == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "access: outbound beside inbound: %lu", GetLastError());
    if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
    CloseHandle(in);
    out = CreateNamedPipeA(name, PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, NULL);
    CHECK(out != INVALID_HANDLE_VALUE, "access: outbound after the close: %lu", GetLastError());
    if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
}

/* mio's completion key for a pipe's readiness event: a heap pointer << 1 | 1, which must come back whole */
static void test_pointer_key(void)
{
    for (int i = 0; i < 64; i++) {
        void *p = HeapAlloc(GetProcessHeap(), 0, 64 + i * 64);
        ULONG_PTR key = ((ULONG_PTR)p << 1) | 1;
        CHECK(PostQueuedCompletionStatus(port, 4, key, NULL), "key: post: %lu", GetLastError());
        DWORD n = 0; ULONG_PTR k = 0; LPOVERLAPPED got = (LPOVERLAPPED)1;
        CHECK(GetQueuedCompletionStatus(port, &n, &k, &got, 0) && k == key && got == NULL && n == 4, "key: packet");
        CHECK((void *)(k >> 1) == p, "key: %p came back as %p", p, (void *)(k >> 1));
        HeapFree(GetProcessHeap(), 0, p);
    }
}

#ifndef _WIN64
/* bottom-up below 2 GiB in a large-address-aware program (the upper half only when asked: MEM_TOP_DOWN) */
static void test_low_addresses(void)
{
    const BYTE *img = (const BYTE *)GetModuleHandleW(NULL);
    int laa = (*(const WORD *)(img + *(const LONG *)(img + 0x3C) + 4 + 18) & IMAGE_FILE_LARGE_ADDRESS_AWARE) != 0;
    SYSTEM_INFO si; GetSystemInfo(&si);
    CHECK(laa && (ULONG_PTR)si.lpMaximumApplicationAddress == 0xFFFEFFFFu, "laa: built large-address-aware (%d, max %p)", laa, si.lpMaximumApplicationAddress);
    void *v = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(v && (ULONG_PTR)v < 0x80000000u, "laa: VirtualAlloc at %p", v);
    void *r = VirtualAlloc(NULL, 64 << 20, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(r && (ULONG_PTR)r + (64 << 20) <= 0x80000000u, "laa: 64 MiB reservation at %p", r);
    void *h = HeapAlloc(GetProcessHeap(), 0, 64), *big = HeapAlloc(GetProcessHeap(), 0, 1 << 20);
    CHECK(h && (ULONG_PTR)h < 0x80000000u && big && (ULONG_PTR)big < 0x80000000u, "laa: heap blocks at %p, %p", h, big);
    void *t = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_TOP_DOWN, PAGE_NOACCESS);
    CHECK(t && (ULONG_PTR)t <= (ULONG_PTR)si.lpMaximumApplicationAddress, "laa: MEM_TOP_DOWN: %p (%lu)", t, GetLastError());
    /* misuse: nothing to place */
    CHECK(!VirtualAlloc(NULL, 0, MEM_RESERVE, PAGE_NOACCESS) && GetLastError() == ERROR_INVALID_PARAMETER, "laa: size 0: %lu", GetLastError());
    if (v) VirtualFree(v, 0, MEM_RELEASE);
    if (r) VirtualFree(r, 0, MEM_RELEASE);
    if (t) VirtualFree(t, 0, MEM_RELEASE);
    HeapFree(GetProcessHeap(), 0, h); HeapFree(GetProcessHeap(), 0, big);
}

/* The only free room below 2 GiB lies past 600 small mappings (a committed page in each 64 KiB reservation: two host
 * VMAs each). Bugs: the placement scan gave up after 256 VMAs and then sent the next 64 requests above 2 GiB, and a
 * miss stayed in force after memory below 2 GiB was freed. */
static void test_low_many_vmas(void)
{
    enum { NA = 300, NFILL = 4096 };
    static void *a[NA], *fill[NFILL];
    static const SIZE_T tier[] = { 64 << 20, 1 << 20, 0x10000 };
    int nfill = 0, full = 0, ok = 1;
    for (int i = 0; i < NA; i++) {
        a[i] = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
        if (!a[i] || !VirtualAlloc(a[i], 0x1000, MEM_COMMIT, PAGE_READWRITE)) { ok = 0; break; }
    }
    void *hole = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ok && hole && (ULONG_PTR)hole < 0x80000000u, "many vmas: setup (%lu), hole at %p", GetLastError(), hole);
    /* fill the rest below 2 GiB, largest first; full: a 64 KiB request went above */
    for (int t = 0; t < 3 && ok && hole; t++)
        while (nfill < NFILL) {
            void *p = VirtualAlloc(NULL, tier[t], MEM_RESERVE, PAGE_NOACCESS);
            if (!p) break;
            if ((ULONG_PTR)p >= 0x80000000u) { VirtualFree(p, 0, MEM_RELEASE); full = t == 2; break; }
            fill[nfill++] = p;
        }
    if (full) {
        VirtualFree(hole, 0, MEM_RELEASE);
        void *q = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(q && (ULONG_PTR)q < 0x80000000u, "many vmas: 64 KiB placed at %p, hole was %p", q, hole);
        hole = q;
    } else printf("wave_1080: low 2 GiB not filled (%d fillers): many-VMA placement not checked\n", nfill);
    if (hole) VirtualFree(hole, 0, MEM_RELEASE);
    while (nfill) VirtualFree(fill[--nfill], 0, MEM_RELEASE);
    for (int i = 0; i < NA; i++) if (a[i]) VirtualFree(a[i], 0, MEM_RELEASE);
    /* freed below 2 GiB: placed low again */
    void *v = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(v && (ULONG_PTR)v < 0x80000000u, "many vmas: after the frees at %p", v);
    if (v) VirtualFree(v, 0, MEM_RELEASE);
}
#endif

int main(void)
{
    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(port != NULL, "port: %lu", GetLastError());
#ifndef _WIN64
    test_low_addresses();
    test_low_many_vmas();
#endif
    test_pointer_key();
    test_cancel_drain_close();
    test_close_pending();
    test_duplicate();
    test_access_modes();
    CloseHandle(port);
    if (g_fail) { printf("WAVE_1080 FAIL (%d)\n", g_fail); return 1; }
    printf("WAVE_1080 OK\n");
    return 0;
}
