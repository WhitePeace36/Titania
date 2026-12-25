/*
 * wave_1028_audit29_31: regression tests for Deep Audits #29 (VM / heap / sync), #30 (OpenGL / Vulkan) and
 * #31 (DirWatch / Winsock / ADS / registry).
 *   1. VirtualAlloc(Ex) MEM_RESERVE at an unaligned address covers [64 KiB unit, page end of addr + size): the
 *      requested pages are committed (bug: only page_up(size) from the unit's start). An address in the first
 *      64 KiB is refused (bug: it rounded to a NULL hint and was placed anywhere), NtAllocateVirtualMemory too.
 *   2. HeapFree/LocalFree of a pointer whose preceding word looks like a glibc chunk larger than glibc's largest
 *      non-mmapped chunk fails with ERROR_INVALID_PARAMETER (bug: it reached glibc's free() and aborted).
 *   3. A SYNCHRONIZATION_BARRIER at 4 mod 8 straddling a cache line (i386 Windows alignment) works.
 *   4. OpenGL: a thread that exits with a context current releases it (bug: ERROR_BUSY for good); a bad context
 *      makes wglMakeCurrent leave no context current.
 *   5. A synchronous ReadDirectoryChangesW / NtNotifyChangeDirectoryFile ends with ERROR_OPERATION_ABORTED through
 *      CancelIoEx(h, NULL), CancelSynchronousIo and CloseHandle (bug: none reached it).
 *   6. WSARecvMsg / WSASendMsg read the WSAMSG's buffer count once (a racing thread changing it).
 *   7. SIO_ADDRESS_LIST_CHANGE on sockets that are closed: no memory kept per socket.
 *   8. ADS (argv "ads <unix dir>"): DeleteFile("x") removes the stream it made (x:s) but not a host file x:keep.
 *   9. RegLoadKey: another process's write under the loaded hive reaches the file when the loading process exits
 *      without RegUnLoadKey.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); fails++; } } while (0)

/* ------------------------------------------------------------------ 1. VirtualAlloc */

typedef NTSTATUS (WINAPI *ntalloc_t)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);

static void check_unaligned_reserve(int ex)
{
    char *base = VirtualAlloc(NULL, 0x20000, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(base != NULL);
    if (!base) return;
    VirtualFree(base, 0, MEM_RELEASE);
    char *want = base + 0x8800;   /* inside its 64 KiB unit and inside a page: [0x8000, 0xA000) is touched */
    char *p = ex ? VirtualAllocEx(GetCurrentProcess(), want, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)
                 : VirtualAlloc(want, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p == base);
    if (p != base) { if (p) VirtualFree(p, 0, MEM_RELEASE); return; }
    want[0] = 1; want[0xFFF] = 2;   /* the requested range is committed and writable */
    MEMORY_BASIC_INFORMATION m;
    CHECK(VirtualQuery(base, &m, sizeof m) == sizeof m);
    CHECK(m.AllocationBase == base && m.BaseAddress == base && m.RegionSize == 0xA000 && m.State == MEM_COMMIT);
    CHECK(VirtualFree(base, 0, MEM_RELEASE));
}

static void test_virtualalloc(void)
{
    check_unaligned_reserve(0);
    check_unaligned_reserve(1);
    /* the first 64 KiB are never user memory */
    static const ULONG_PTR low[] = { 1, 0x1000, 0x8000, 0xFFFF };
    for (int i = 0; i < 4; i++) {
        SetLastError(0xdeadbeef);
        CHECK(VirtualAlloc((void *)low[i], 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(VirtualAlloc((void *)low[i], 0x1000, MEM_RESERVE, PAGE_READWRITE) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(VirtualAllocEx(GetCurrentProcess(), (void *)low[i], 0x1000, MEM_RESERVE, PAGE_READWRITE) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    ntalloc_t nt = (ntalloc_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtAllocateVirtualMemory");
    CHECK(nt != NULL);
    if (nt) {
        void *b = (void *)0x1000; SIZE_T sz = 0x1000;
        NTSTATUS st = nt(GetCurrentProcess(), &b, 0, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(st == (NTSTATUS)0xC0000018 /* STATUS_CONFLICTING_ADDRESSES (Win11 26100) */);
        CHECK(b == (void *)0x1000);
        b = (void *)0x2345; sz = 0x1000;   /* MEM_COMMIT alone: no new allocation either */
        st = nt(GetCurrentProcess(), &b, 0, &sz, MEM_COMMIT, PAGE_READWRITE);
        CHECK(st < 0 && b == (void *)0x2345);
        /* the NT path covers the touched pages too */
        char *base = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
        if (base) {
            VirtualFree(base, 0, MEM_RELEASE);
            b = base + 0x3010; sz = 0x2000;
            CHECK(nt(GetCurrentProcess(), &b, 0, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == 0);
            CHECK(b == base && sz == 0x6000);
            if (b == base) { base[0x5009] = 1; VirtualFree(base, 0, MEM_RELEASE); }
        }
    }
}

/* ------------------------------------------------------------------ 2. heap free of a glibc-shaped pointer */

static void test_heap_bad_pointer(void)
{
    /* the word before p says "glibc chunk of <cap * 2> bytes", the word where its next chunk's size would be says
     * "previous in use": shaped like a chunk glibc never makes outside mmap */
    const SIZE_T fake = sizeof(void *) == 8 ? (SIZE_T)64 << 20 : (SIZE_T)1 << 20;
    char *r = VirtualAlloc(NULL, fake + 0x20000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(r != NULL);
    if (!r) return;
    char *p = r + 0x10000;
    SIZE_T next = 0x21;
    memcpy(p - sizeof(SIZE_T), &fake, sizeof fake);
    memcpy(p - 2 * sizeof(SIZE_T) + fake + sizeof(SIZE_T), &next, sizeof next);
    SetLastError(0xdeadbeef);
    CHECK(!HeapFree(GetProcessHeap(), 0, p) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(LocalFree(p) == p);
    VirtualFree(r, 0, MEM_RELEASE);
    /* the Unity pattern on a real block: an interior pointer is refused, the block itself still frees */
    char **argv = HeapAlloc(GetProcessHeap(), 0, 64);
    CHECK(argv != NULL);
    if (argv) {
        argv[0] = (char *)argv;   /* (CommandLineToArgvW: the first word points into the block) */
        CHECK(!HeapFree(GetProcessHeap(), 0, argv + 1));
        CHECK(HeapFree(GetProcessHeap(), 0, argv));
    }
}

/* ------------------------------------------------------------------ 3. barrier straddling a cache line */

#define BAR_THREADS 4
#define BAR_ROUNDS 3000
static LONG bar_arrived, bar_bad, bar_last;
static SYNCHRONIZATION_BARRIER *bar;
static DWORD bar_flags;
static DWORD WINAPI bar_thread(void *arg)
{
    (void)arg;
    for (LONG r = 0; r < BAR_ROUNDS; r++) {
        InterlockedIncrement(&bar_arrived);
        if (EnterSynchronizationBarrier(bar, bar_flags)) InterlockedIncrement(&bar_last);
        if (bar_arrived < (r + 1) * BAR_THREADS) InterlockedIncrement(&bar_bad);   /* left before everyone arrived */
        if (EnterSynchronizationBarrier(bar, bar_flags)) InterlockedIncrement(&bar_last);
    }
    return 0;
}
static void test_barrier(void)
{
    static char mem[256] __attribute__((aligned(64)));
    /* i386 Windows aligns the barrier to 4 only: offset 60 puts its first 8 bytes across a cache line */
    bar = (SYNCHRONIZATION_BARRIER *)(mem + (sizeof(void *) == 8 ? 56 : 60));
    for (int pass = 0; pass < 2; pass++) {
        bar_flags = pass ? SYNCHRONIZATION_BARRIER_FLAGS_BLOCK_ONLY : 0;
        bar_arrived = bar_bad = bar_last = 0;
        CHECK(InitializeSynchronizationBarrier(bar, BAR_THREADS, pass ? -1 : 100));
        HANDLE t[BAR_THREADS];
        for (int i = 0; i < BAR_THREADS; i++) t[i] = CreateThread(NULL, 0, bar_thread, NULL, 0, NULL);
        CHECK(WaitForMultipleObjects(BAR_THREADS, t, TRUE, 60000) == WAIT_OBJECT_0);
        for (int i = 0; i < BAR_THREADS; i++) CloseHandle(t[i]);
        CHECK(bar_bad == 0);
        CHECK(bar_last == 2 * BAR_ROUNDS);   /* exactly one TRUE per phase */
        CHECK(DeleteSynchronizationBarrier(bar));
    }
}

/* ------------------------------------------------------------------ 4. OpenGL thread exit, failed MakeCurrent */

static HDC gl_dc;
static HGLRC gl_rc;
static DWORD WINAPI gl_thread(void *arg)
{
    (void)arg;
    return wglMakeCurrent(gl_dc, gl_rc) ? 1 : 0;   /* returns with the context current */
}
static BOOL gl_run_thread(void)
{
    HANDLE t = CreateThread(NULL, 0, gl_thread, NULL, 0, NULL);
    DWORD code = 0;
    BOOL ok = t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 1;
    if (t) CloseHandle(t);
    return ok;
}
static void test_opengl(void)
{
    WNDCLASSA wc = {0}; wc.style = CS_OWNDC; wc.lpfnWndProc = DefWindowProcA; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "W1028GL";
    RegisterClassA(&wc);
    HWND w = CreateWindowExA(0, "W1028GL", "gl", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExA(0, "W1028GL", "gl2", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    gl_dc = w ? GetDC(w) : NULL;
    HDC dc2 = w2 ? GetDC(w2) : NULL;   /* no pixel format */
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    int fmt = gl_dc ? ChoosePixelFormat(gl_dc, &pfd) : 0;
    if (!fmt || !SetPixelFormat(gl_dc, fmt, &pfd) || !(gl_rc = wglCreateContext(gl_dc))) { printf("opengl: no context here, skipped\n"); return; }
    HGLRC rc2 = wglCreateContext(gl_dc);
    CHECK(rc2 != NULL);

    CHECK(gl_run_thread());   /* the thread ended with gl_rc current: released, not ERROR_BUSY */
    CHECK(wglMakeCurrent(gl_dc, gl_rc));
    CHECK(wglGetCurrentContext() == gl_rc);
    CHECK(wglMakeCurrent(NULL, NULL));
    CHECK(gl_run_thread());
    CHECK(wglDeleteContext(gl_rc));   /* (bug: ERROR_BUSY, the context leaked) */
    gl_rc = rc2;

    /* a DC without a pixel format keeps the current context, a bad context leaves none (recorded on Windows 11, sweep112
     * wgl.dc_without_format and wgl.rc_bad) */
    if (dc2 && rc2) {
        CHECK(wglMakeCurrent(gl_dc, rc2) && wglGetCurrentContext() == rc2);
        SetLastError(0xdeadbeef);
        CHECK(!wglMakeCurrent(dc2, rc2) && GetLastError() == ERROR_INVALID_PIXEL_FORMAT);
        CHECK(wglGetCurrentContext() == rc2);
        CHECK(wglMakeCurrent(gl_dc, rc2));
        CHECK(!wglMakeCurrent(gl_dc, (HGLRC)0x1234) && GetLastError() == ERROR_INVALID_HANDLE);
        CHECK(wglGetCurrentContext() == NULL);
        SetLastError(0xdeadbeef);
        CHECK(!wglMakeCurrent(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
        CHECK(wglDeleteContext(rc2));
    }
    if (dc2) ReleaseDC(w2, dc2);
    ReleaseDC(w, gl_dc);
    DestroyWindow(w); DestroyWindow(w2);
}

/* ------------------------------------------------------------------ 5. synchronous directory watches */

typedef NTSTATUS (WINAPI *ntnotify_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, ULONG, BOOLEAN);
static HANDLE dw_h, dw_started;
static volatile LONG dw_nt;
static DWORD WINAPI dw_thread(void *arg)
{
    (void)arg;
    static DWORD buf[1024];
    DWORD n = 0xdeadbeef;
    SetEvent(dw_started);
    if (dw_nt) {
        ntnotify_t f = (ntnotify_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtNotifyChangeDirectoryFile");
        IO_STATUS_BLOCK io; io.Status = 0x1234;
        NTSTATUS st = f(dw_h, NULL, NULL, NULL, &io, buf, sizeof buf, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
        return st == (NTSTATUS)0xC0000120 && io.Status == st ? 995 : 1;
    }
    if (ReadDirectoryChangesW(dw_h, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &n, NULL, NULL)) return 0;
    return GetLastError();
}
static HANDLE dw_open(const char *dir)
{
    return CreateFileA(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                       FILE_FLAG_BACKUP_SEMANTICS, NULL);
}
/* how: 0 CancelIoEx(h, NULL), 1 CancelSynchronousIo(thread), 2 CloseHandle(h) */
static DWORD WINAPI dw_close_thread(void *arg) { return CloseHandle((HANDLE)arg) ? 1 : 0; }
static void dw_cancel_case(const char *dir, int how, int nt)
{
    dw_h = dw_open(dir);
    CHECK(dw_h != INVALID_HANDLE_VALUE);
    if (dw_h == INVALID_HANDLE_VALUE) return;
    dw_nt = nt;
    ResetEvent(dw_started);
    HANDLE t = CreateThread(NULL, 0, dw_thread, NULL, 0, NULL);
    CHECK(t != NULL && WaitForSingleObject(dw_started, 5000) == WAIT_OBJECT_0);
    BOOL done = FALSE;
    if (how == 2) {
        /* Win11 26100 (run4/sweep116:660 q1440.broken.ReadDirectoryChangesW.own_handle_closed, PIP-2):
         * CloseHandle on a synchronous handle waits for the in-flight ReadDirectoryChangesW until cancelled,
         * while CloseHandle on an overlapped handle returns immediately with STATUS_NOTIFY_CLEANUP (0x10B). */
        Sleep(100);
        HANDLE cl = CreateThread(NULL, 0, dw_close_thread, dw_h, 0, NULL);
        CHECK(cl != NULL);
        CHECK(WaitForSingleObject(cl, 150) == WAIT_TIMEOUT);
        CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT);
        CHECK(CancelSynchronousIo(t));
        DWORD cl_code = 0;
        CHECK(WaitForSingleObject(cl, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(cl, &cl_code) && cl_code == 1);
        if (cl) CloseHandle(cl);
        HANDLE ov_h = CreateFileA(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        CHECK(ov_h != INVALID_HANDLE_VALUE);
        if (ov_h != INVALID_HANDLE_VALUE) {
            static DWORD ov_buf[256];
            OVERLAPPED ov = { 0 };
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            CHECK(ReadDirectoryChangesW(ov_h, ov_buf, sizeof ov_buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL));
            CHECK(CloseHandle(ov_h));
            CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0 && ov.Internal == 0x10Bu && ov.InternalHigh == 0);
            CloseHandle(ov.hEvent);
        }
        done = TRUE;
    } else {
        /* nothing pending yet: ERROR_NOT_FOUND until the request is queued */
        for (int i = 0; i < 500 && !done; i++) {
            SetLastError(0xdeadbeef);
            done = how ? CancelSynchronousIo(t) : CancelIoEx(dw_h, NULL);
            if (!done) { CHECK(GetLastError() == ERROR_NOT_FOUND); Sleep(10); }
        }
        CHECK(done);
    }
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);   /* (bug: slept until the directory changed) */
    DWORD code = 0;
    CHECK(GetExitCodeThread(t, &code) && code == ERROR_OPERATION_ABORTED);
    if (code != ERROR_OPERATION_ABORTED) printf("  dirwatch how=%d nt=%d: thread code %lu\n", how, nt, code);
    if (WaitForSingleObject(t, 0) != WAIT_OBJECT_0) TerminateThread(t, 0);
    CloseHandle(t);
    if (how != 2) CloseHandle(dw_h);
}
static DWORD WINAPI idle_thread(void *ev) { return WaitForSingleObject(ev, 10000); }
static void test_dirwatch_sync(void)
{
    char tmp[MAX_PATH], dir[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(dir, sizeof dir, "%sw1028_dw_%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryA(dir, NULL));
    dw_started = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int how = 0; how < 3; how++) dw_cancel_case(dir, how, 0);
    dw_cancel_case(dir, 0, 1);
    dw_cancel_case(dir, 1, 1);
    /* misuse: a thread that is in no I/O */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, idle_thread, ev, 0, NULL);
    Sleep(50);
    SetLastError(0xdeadbeef);
    CHECK(!CancelSynchronousIo(t) && GetLastError() == ERROR_NOT_FOUND);
    SetEvent(ev);
    WaitForSingleObject(t, 5000);
    CloseHandle(t); CloseHandle(ev); CloseHandle(dw_started);
    CHECK(RemoveDirectoryA(dir));
}

/* ------------------------------------------------------------------ 6. WSARecvMsg / WSASendMsg */

static WSAMSG race_msg;
static volatile LONG race_stop;
static DWORD WINAPI race_thread(void *arg)
{
    (void)arg;
    volatile DWORD *c = &race_msg.dwBufferCount;
    while (!race_stop) { *c = 1000; *c = 2; }
    return 0;
}
static void test_wsamsg(void)
{
    SOCKET a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(a != INVALID_SOCKET && b != INVALID_SOCKET);
    struct sockaddr_in sa = {0}; sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int sl = sizeof sa;
    CHECK(bind(b, (struct sockaddr *)&sa, sizeof sa) == 0 && getsockname(b, (struct sockaddr *)&sa, &sl) == 0);
    DWORD tmo = 3000;
    setsockopt(b, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);
    GUID g_recv = WSAID_WSARECVMSG, g_send = WSAID_WSASENDMSG;
    LPFN_WSARECVMSG pRecvMsg = NULL; LPFN_WSASENDMSG pSendMsg = NULL;
    DWORD n = 0;
    CHECK(WSAIoctl(b, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_recv, sizeof g_recv, &pRecvMsg, sizeof pRecvMsg, &n, NULL, NULL) == 0);
    CHECK(WSAIoctl(a, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_send, sizeof g_send, &pSendMsg, sizeof pSendMsg, &n, NULL, NULL) == 0);
    if (!pRecvMsg || !pSendMsg) return;
    /* 1000 WSABUFs: two that carry the data, the rest empty (any count the racer leaves is valid) */
    static WSABUF sbufs[1000], rbufs[1000];
    static char rx1[3], rx2[16];
    sbufs[0].buf = "abc"; sbufs[0].len = 3; sbufs[1].buf = "def"; sbufs[1].len = 3;
    rbufs[0].buf = rx1; rbufs[0].len = 3; rbufs[1].buf = rx2; rbufs[1].len = sizeof rx2;
    WSAMSG sm = {0};
    sm.name = (struct sockaddr *)&sa; sm.namelen = sizeof sa; sm.lpBuffers = sbufs; sm.dwBufferCount = 2;
    DWORD sent = 0, got = 0;
    CHECK(pSendMsg(a, &sm, 0, &sent, NULL, NULL) == 0 && sent == 6);
    WSAMSG rm = {0}; rm.lpBuffers = rbufs; rm.dwBufferCount = 2;
    CHECK(pRecvMsg(b, &rm, &got, NULL, NULL) == 0 && got == 6 && !memcmp(rx1, "abc", 3) && !memcmp(rx2, "def", 3));
    /* the racer flips the count of the message in use; every call sees one count throughout */
    HANDLE t = CreateThread(NULL, 0, race_thread, NULL, 0, NULL);
    int bad = 0;
    for (int i = 0; i < 3000; i++) {
        race_msg = sm;
        sent = 0;
        if (pSendMsg(a, &race_msg, 0, &sent, NULL, NULL) != 0 || sent != 6) { bad++; continue; }
        race_msg.name = NULL; race_msg.namelen = 0; race_msg.lpBuffers = rbufs;
        memset(rx1, 0, sizeof rx1); memset(rx2, 0, sizeof rx2);
        got = 0;
        if (pRecvMsg(b, &race_msg, &got, NULL, NULL) != 0 || got != 6 || memcmp(rx1, "abc", 3) || memcmp(rx2, "def", 3)) bad++;
    }
    race_stop = 1;
    WaitForSingleObject(t, 5000); CloseHandle(t);
    CHECK(bad == 0);
    closesocket(a); closesocket(b);
}

/* ------------------------------------------------------------------ 7. SIO_ADDRESS_LIST_CHANGE on closed sockets */

static SIZE_T private_bytes(void)
{
    PROCESS_MEMORY_COUNTERS_EX pm = { sizeof pm };
    return GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&pm, sizeof pm) ? pm.PrivateUsage : 0;
}
static void addr_change_rounds(int n, int *aborted)
{
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < n; i++) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s == INVALID_SOCKET) continue;
        WSAOVERLAPPED ov = {0}; ov.hEvent = ev;
        DWORD r = 0;
        ResetEvent(ev);
        if (WSAIoctl(s, SIO_ADDRESS_LIST_CHANGE, NULL, 0, NULL, 0, &r, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING) {
            if (i & 1) CancelIoEx((HANDLE)s, (OVERLAPPED *)&ov);
            closesocket(s);   /* ends it cancelled, as CancelIoEx did */
            if (WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0 && (DWORD)ov.Internal == 0xC0000120 /* STATUS_CANCELLED */) (*aborted)++;
        } else closesocket(s);
    }
    CloseHandle(ev);
}
static void test_addr_change_close(void)
{
    int aborted = 0;
    addr_change_rounds(200, &aborted);   /* warm-up: heap and handle table at their working size */
    CHECK(aborted == 200);
    SIZE_T before = private_bytes();
    aborted = 0;
    addr_change_rounds(5000, &aborted);
    SIZE_T after = private_bytes();
    CHECK(aborted == 5000);
    /* (bug: every round kept its socket object until the next address change, kilobytes each) */
    if (before && after) {
        CHECK(after < before + (4u << 20));
        if (after >= before + (4u << 20)) printf("  private bytes %lu -> %lu\n", (unsigned long)before, (unsigned long)after);
    }
}

/* ------------------------------------------------------------------ 8. ADS vs host files named x:* */

static int test_ads(const char *unix_dir)
{
    char dir[MAX_PATH], x[MAX_PATH], xs[MAX_PATH], pat[MAX_PATH];
    snprintf(dir, sizeof dir, "Z:%s", unix_dir);
    for (char *c = dir; *c; c++) if (*c == '/') *c = '\\';
    snprintf(x, sizeof x, "%s\\x", dir);
    snprintf(xs, sizeof xs, "%s\\x:s", dir);
    /* the runner made x and the host file x:keep; this makes the stream x:s */
    HANDLE h = CreateFileA(xs, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    DWORD w = 0;
    if (h != INVALID_HANDLE_VALUE) { CHECK(WriteFile(h, "stream", 6, &w, NULL)); CloseHandle(h); }
    /* FindFirstStreamW: the default stream and x:s, not the host file */
    WCHAR wx[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, x, -1, wx, MAX_PATH);
    WIN32_FIND_STREAM_DATA sd;
    HANDLE f = FindFirstStreamW(wx, FindStreamInfoStandard, &sd, 0);
    int streams = 0, keep = 0, s = 0;
    if (f != INVALID_HANDLE_VALUE) {
        do { streams++; if (!wcscmp(sd.cStreamName, L":s:$DATA")) s++; if (!wcscmp(sd.cStreamName, L":keep:$DATA")) keep++; } while (FindNextStreamW(f, &sd));
        FindClose(f);
    }
    CHECK(streams == 2 && s == 1 && keep == 0);
    CHECK(DeleteFileA(x));
    /* x:s went with x; x:keep is listed as the plain file it is */
    snprintf(pat, sizeof pat, "%s\\*", dir);
    WIN32_FIND_DATAA fd;
    HANDLE ff = FindFirstFileA(pat, &fd);
    int seen_keep = 0, seen_s = 0;
    if (ff != INVALID_HANDLE_VALUE) {
        do { if (!strcmp(fd.cFileName, "x:keep")) seen_keep++; if (!strcmp(fd.cFileName, "x:s")) seen_s++; } while (FindNextFileA(ff, &fd));
        FindClose(ff);
    }
    CHECK(seen_keep == 1 && seen_s == 0);
    printf(fails ? "ADS FAIL\n" : "ADS OK\n");
    return fails ? 1 : 0;
}

/* ------------------------------------------------------------------ 9. RegLoadKey and another process's write */

static void hive_name(char *out, size_t n, DWORD pid) { snprintf(out, n, "W1028Hive%lu", (unsigned long)pid); }
static int child_load(const char *file, const char *name, const char *ready, const char *go)
{
    if (RegLoadKeyA(HKEY_LOCAL_MACHINE, name, file) != 0) return 2;
    HANDLE r = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready), g = OpenEventA(SYNCHRONIZE, FALSE, go);
    if (!r || !g) return 3;
    SetEvent(r);
    WaitForSingleObject(g, 30000);
    ExitProcess(0);   /* without RegUnLoadKey */
}
static int child_write(const char *name)
{
    char path[128]; snprintf(path, sizeof path, "%s\\Sub", name);
    HKEY k;
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) return 2;
    DWORD v = 1028;
    LONG e = RegSetValueExA(k, "FromOther", 0, REG_DWORD, (const BYTE *)&v, sizeof v);
    RegCloseKey(k);
    return e ? 3 : 0;
}
static DWORD run_child(const char *args)
{
    char exe[MAX_PATH], cmd[1024];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return (DWORD)-1;
    CloseHandle(pi.hThread);
    return (DWORD)(ULONG_PTR)pi.hProcess;
}
static void test_regloadkey_other_process(void)
{
    char tmp[MAX_PATH], file[MAX_PATH], name[64], ready[64], go[64], args[1024];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(file, sizeof file, "%sw1028_hive_%lu.dat", tmp, GetCurrentProcessId());
    hive_name(name, sizeof name, GetCurrentProcessId());
    snprintf(ready, sizeof ready, "W1028Ready%lu", GetCurrentProcessId());
    snprintf(go, sizeof go, "W1028Go%lu", GetCurrentProcessId());
    DeleteFileA(file);
    /* a hive file: a saved key */
    HKEY src;
    char sp[64]; snprintf(sp, sizeof sp, "Software\\W1028Src%lu", GetCurrentProcessId());
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, sp, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &src, NULL) == 0);
    DWORD one = 1;
    CHECK(RegSetValueExA(src, "Seed", 0, REG_DWORD, (const BYTE *)&one, sizeof one) == 0);
    CHECK(RegSaveKeyA(src, file, NULL) == 0);
    RegCloseKey(src);
    RegDeleteTreeA(HKEY_CURRENT_USER, sp);

    HANDLE re = CreateEventA(NULL, TRUE, FALSE, ready), ge = CreateEventA(NULL, TRUE, FALSE, go);
    snprintf(args, sizeof args, "regload \"%s\" %s %s %s", file, name, ready, go);
    HANDLE a = (HANDLE)(ULONG_PTR)run_child(args);
    CHECK(a != (HANDLE)(ULONG_PTR)-1);
    if (a == (HANDLE)(ULONG_PTR)-1) return;
    HANDLE ws[2] = { re, a };
    CHECK(WaitForMultipleObjects(2, ws, FALSE, 20000) == WAIT_OBJECT_0);
    snprintf(args, sizeof args, "regwrite %s", name);
    HANDLE b = (HANDLE)(ULONG_PTR)run_child(args);
    DWORD code = 99;
    CHECK(b != (HANDLE)(ULONG_PTR)-1 && WaitForSingleObject(b, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(b, &code) && code == 0);
    SetEvent(ge);
    CHECK(WaitForSingleObject(a, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(a, &code) && code == 0);
    CloseHandle(a); if (b != (HANDLE)(ULONG_PTR)-1) CloseHandle(b);
    CloseHandle(re); CloseHandle(ge);
    /* the file has the other process's value (bug: only the loader's own writes reached it) */
    HKEY app;
    CHECK(RegLoadAppKeyA(file, &app, KEY_READ, 0, 0) == 0);
    DWORD v = 0, sz = sizeof v;
    CHECK(RegGetValueA(app, "Sub", "FromOther", RRF_RT_REG_DWORD, NULL, &v, &sz) == 0 && v == 1028);
    sz = sizeof v;
    CHECK(RegGetValueA(app, NULL, "Seed", RRF_RT_REG_DWORD, NULL, &v, &sz) == 0 && v == 1);
    RegCloseKey(app);
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, name);   /* (the loaded subtree outlives its loader in this prefix) */
    DeleteFileA(file);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 6 && !strcmp(argv[1], "regload")) return child_load(argv[2], argv[3], argv[4], argv[5]);
    if (argc >= 3 && !strcmp(argv[1], "regwrite")) return child_write(argv[2]);
    if (argc >= 3 && !strcmp(argv[1], "ads")) return test_ads(argv[2]);
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);
    test_virtualalloc();
    test_heap_bad_pointer();
    test_barrier();
    test_opengl();
    test_dirwatch_sync();
    test_wsamsg();
    test_addr_change_close();
    test_regloadkey_other_process();
    WSACleanup();
    if (fails) { printf("WAVE_1028 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_1028 OK\n");
    return 0;
}
