/* Microbenchmarks for hot Win32 paths (ns per operation). */
#include <stdio.h>
#include <string.h>
#include <windows.h>
static double now_ns(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return (double)c.QuadPart * 1e9 / f.QuadPart; }
static HANDLE ev_a, ev_b; static volatile LONG stop;
static CRITICAL_SECTION bench_cs; static volatile long bench_cs_n;
static DWORD WINAPI cs_hammer(void *p) { for (int i = 0; i < 2000000 / 4; i++) { EnterCriticalSection(&bench_cs); bench_cs_n++; LeaveCriticalSection(&bench_cs); } return 0; }
static DWORD WINAPI pong(void *p) { for (;;) { WaitForSingleObject(ev_a, INFINITE); if (stop) return 0; SetEvent(ev_b); } }
static SRWLOCK srw; static CONDITION_VARIABLE cv; static volatile int turn;
static DWORD WINAPI cvpong(void *p) { AcquireSRWLockExclusive(&srw); for (;;) { while (turn != 1) SleepConditionVariableSRW(&cv, &srw, INFINITE, 0); if (stop) break; turn = 0; WakeAllConditionVariable(&cv); } ReleaseSRWLockExclusive(&srw); return 0; }
static DWORD WINAPI nop(void *p) { return 0; }
static HANDLE port_a, port_b;
static DWORD WINAPI iocp_pong(void *p) { DWORD b; ULONG_PTR k; OVERLAPPED *o; for (;;) { GetQueuedCompletionStatus(port_a, &b, &k, &o, INFINITE); if (!k) return 0; PostQueuedCompletionStatus(port_b, 0, 1, NULL); } }
static DWORD WINAPI iocp_pong_ex(void *p) { OVERLAPPED_ENTRY e; ULONG n; for (;;) { GetQueuedCompletionStatusEx(port_a, &e, 1, &n, INFINITE, TRUE); if (!e.lpCompletionKey) return 0; PostQueuedCompletionStatus(port_b, 0, 1, NULL); } }
static HANDLE bh_heap; static volatile LONG bh_go;
static DWORD WINAPI bh_thread(void *arg)
{
    (void)arg; void *p[64];
    while (!bh_go) YieldProcessor();
    for (int i = 0; i < 20000; i++) { for (int j = 0; j < 16; j++) p[j] = HeapAlloc(bh_heap, 0, 16 + j * 24); for (int j = 0; j < 16; j++) HeapFree(bh_heap, 0, p[j]); }
    return 0;
}
/* ns per HeapAlloc+HeapFree pair with n threads on one heap at once (wall time / pairs per thread) */
double bench_heap_threads(HANDLE h, int n)
{
    HANDLE th[16]; LARGE_INTEGER f, a, b;
    bh_heap = h; bh_go = 0;
    for (int i = 0; i < n; i++) th[i] = CreateThread(NULL, 0, bh_thread, NULL, 0, NULL);
    QueryPerformanceFrequency(&f); QueryPerformanceCounter(&a);
    bh_go = 1;
    WaitForMultipleObjects(n, th, TRUE, INFINITE);
    QueryPerformanceCounter(&b);
    for (int i = 0; i < n; i++) CloseHandle(th[i]);
    return (double)(b.QuadPart - a.QuadPart) * 1e9 / f.QuadPart / (20000.0 * 16);
}
int main(void) {
    const int N = 2000000; double t;
    CRITICAL_SECTION cs; InitializeCriticalSection(&cs);
    t = now_ns(); for (int i = 0; i < N; i++) { EnterCriticalSection(&cs); LeaveCriticalSection(&cs); } printf("CriticalSection enter+leave   %7.1f ns\n", (now_ns() - t) / N);
    t = now_ns(); for (int i = 0; i < N; i++) { AcquireSRWLockExclusive(&srw); ReleaseSRWLockExclusive(&srw); } printf("SRWLOCK exclusive acq+rel     %7.1f ns\n", (now_ns() - t) / N);
    LARGE_INTEGER q; t = now_ns(); for (int i = 0; i < N; i++) QueryPerformanceCounter(&q); printf("QueryPerformanceCounter       %7.1f ns\n", (now_ns() - t) / N);
    {   /* the lstr functions: fault-safe per page, a vectorised scan inside it */
        static char a16[17], a4k[4097]; static WCHAR w16[17], w4k[4097], wd[4097]; volatile int sink = 0;
        memset(a16, 'x', 16); memset(a4k, 'x', 4096);
        for (int i = 0; i < 4096; i++) { w4k[i] = 'x'; if (i < 16) w16[i] = 'x'; }
        t = now_ns(); for (int i = 0; i < N; i++) sink += lstrlenA(a16); printf("lstrlenA 16                   %7.1f ns\n", (now_ns() - t) / N);
        t = now_ns(); for (int i = 0; i < N / 10; i++) sink += lstrlenA(a4k); printf("lstrlenA 4096                 %7.1f ns\n", (now_ns() - t) / (N / 10));
        t = now_ns(); for (int i = 0; i < N; i++) sink += lstrlenW(w16); printf("lstrlenW 16                   %7.1f ns\n", (now_ns() - t) / N);
        t = now_ns(); for (int i = 0; i < N / 10; i++) sink += lstrlenW(w4k); printf("lstrlenW 4096                 %7.1f ns\n", (now_ns() - t) / (N / 10));
        t = now_ns(); for (int i = 0; i < N; i++) lstrcpyW(wd, w16); printf("lstrcpyW 16                   %7.1f ns\n", (now_ns() - t) / N);
        t = now_ns(); for (int i = 0; i < N / 10; i++) lstrcpyW(wd, w4k); printf("lstrcpyW 4096                 %7.1f ns\n", (now_ns() - t) / (N / 10));
    }
    DWORD k = TlsAlloc(); t = now_ns(); for (int i = 0; i < N; i++) TlsGetValue(k); printf("TlsGetValue                   %7.1f ns\n", (now_ns() - t) / N);
    HANDLE e = CreateEventA(NULL, TRUE, TRUE, NULL); t = now_ns(); for (int i = 0; i < N / 10; i++) WaitForSingleObject(e, 0); printf("WaitForSingleObject(signaled) %7.1f ns\n", (now_ns() - t) / (N / 10));
    {   /* topic 584: results of a completed OVERLAPPED, waits on file and pipe handles, pipe opens, a contended section */
        OVERLAPPED ov = { 0 }, cov; DWORD got; ov.InternalHigh = 7; ov.hEvent = e;
        t = now_ns(); for (int i = 0; i < N; i++) GetOverlappedResult(NULL, &ov, &got, FALSE); printf("GetOverlappedResult complete  %7.1f ns\n", (now_ns() - t) / N);
        t = now_ns(); for (int i = 0; i < N / 10; i++) GetOverlappedResultEx(NULL, &ov, &got, 1, FALSE); printf("GetOverlappedResultEx ev set  %7.1f ns\n", (now_ns() - t) / (N / 10));
        HANDLE f = CreateFileA("bench584.tmp", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        t = now_ns(); for (int i = 0; i < N / 10; i++) WaitForSingleObject(f, 0); printf("WaitForSingleObject(file)     %7.1f ns\n", (now_ns() - t) / (N / 10));
        CloseHandle(f);
        HANDLE ps = CreateNamedPipeA("\\\\.\\pipe\\tt_bench584", PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 4096, 4096, 0, NULL);
        t = now_ns(); for (int i = 0; i < N / 10; i++) WaitForSingleObject(ps, 0); printf("WaitForSingleObject(pipe)     %7.1f ns\n", (now_ns() - t) / (N / 10));
        CloseHandle(ps);
        for (int pend = 0; pend < 2; pend++) {
            int P = 2000; HANDLE pev = CreateEventA(NULL, TRUE, FALSE, NULL);
            t = now_ns();
            for (int i = 0; i < P; i++) {
                ps = CreateNamedPipeA("\\\\.\\pipe\\tt_bench584", PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 4096, 4096, 0, NULL);
                memset(&cov, 0, sizeof cov); cov.hEvent = pev;
                if (pend) ConnectNamedPipe(ps, &cov);
                HANDLE pc = CreateFileA("\\\\.\\pipe\\tt_bench584", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
                CloseHandle(pc); CloseHandle(ps);
            }
            printf("pipe create+open+close %s %7.1f us\n", pend ? "(connect pending)" : "(no connect)     ", (now_ns() - t) / P / 1000);
            CloseHandle(pev);
        }
        InitializeCriticalSection(&bench_cs);
        HANDLE ct[2]; t = now_ns();
        for (int i = 0; i < 2; i++) ct[i] = CreateThread(NULL, 0, cs_hammer, NULL, 0, NULL);
        WaitForMultipleObjects(2, ct, TRUE, INFINITE);
        printf("CriticalSection 2 threads     %7.1f ns (per enter+leave)\n", (now_ns() - t) / (2.0 * (N / 4)));
        CloseHandle(ct[0]); CloseHandle(ct[1]);
    }
    ev_a = CreateEventA(NULL, FALSE, FALSE, NULL); ev_b = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, pong, NULL, 0, NULL); int R = 20000;
    t = now_ns(); for (int i = 0; i < R; i++) { SetEvent(ev_a); WaitForSingleObject(ev_b, INFINITE); } printf("event ping-pong round trip    %7.1f us\n", (now_ns() - t) / R / 1000);
    stop = 1; SetEvent(ev_a); WaitForSingleObject(th, INFINITE); stop = 0;
    /* completion ports: a queued packet (no wait) and a blocking ping-pong between two threads */
    port_a = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0); port_b = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    { DWORD b; ULONG_PTR key; OVERLAPPED *o; OVERLAPPED_ENTRY en; ULONG got;
      t = now_ns(); for (int i = 0; i < N / 10; i++) { PostQueuedCompletionStatus(port_a, 1, 2, NULL); GetQueuedCompletionStatus(port_a, &b, &key, &o, INFINITE); } printf("Post+GetQueuedCompletionStatus %6.1f ns\n", (now_ns() - t) / (N / 10));
      t = now_ns(); for (int i = 0; i < N / 10; i++) { PostQueuedCompletionStatus(port_a, 1, 2, NULL); GetQueuedCompletionStatusEx(port_a, &en, 1, &got, INFINITE, FALSE); } printf("Post+GQCSEx                   %7.1f ns\n", (now_ns() - t) / (N / 10));
      t = now_ns(); for (int i = 0; i < N / 10; i++) { PostQueuedCompletionStatus(port_a, 1, 2, NULL); GetQueuedCompletionStatusEx(port_a, &en, 1, &got, INFINITE, TRUE); } printf("Post+GQCSEx (alertable)       %7.1f ns\n", (now_ns() - t) / (N / 10));
      th = CreateThread(NULL, 0, iocp_pong, NULL, 0, NULL);
      t = now_ns(); for (int i = 0; i < R; i++) { PostQueuedCompletionStatus(port_a, 0, 1, NULL); GetQueuedCompletionStatus(port_b, &b, &key, &o, INFINITE); } printf("IOCP ping-pong round trip     %7.1f us\n", (now_ns() - t) / R / 1000);
      PostQueuedCompletionStatus(port_a, 0, 0, NULL); WaitForSingleObject(th, INFINITE); CloseHandle(th);
      th = CreateThread(NULL, 0, iocp_pong_ex, NULL, 0, NULL);
      t = now_ns(); for (int i = 0; i < R; i++) { PostQueuedCompletionStatus(port_a, 0, 1, NULL); GetQueuedCompletionStatusEx(port_b, &en, 1, &got, INFINITE, TRUE); } printf("IOCP ping-pong (alertable Ex) %7.1f us\n", (now_ns() - t) / R / 1000);
      PostQueuedCompletionStatus(port_a, 0, 0, NULL); WaitForSingleObject(th, INFINITE); CloseHandle(th); }
    th = CreateThread(NULL, 0, cvpong, NULL, 0, NULL);
    t = now_ns(); AcquireSRWLockExclusive(&srw); for (int i = 0; i < R; i++) { turn = 1; WakeAllConditionVariable(&cv); while (turn != 0) SleepConditionVariableSRW(&cv, &srw, INFINITE, 0); } stop = 1; turn = 1; WakeAllConditionVariable(&cv); ReleaseSRWLockExclusive(&srw);
    printf("SRW+CONDVAR ping-pong         %7.1f us\n", (now_ns() - t) / R / 1000);
    WaitForSingleObject(th, INFINITE);
    int C = 2000; t = now_ns(); for (int i = 0; i < C; i++) { HANDLE h = CreateThread(NULL, 0, nop, NULL, 0, NULL); WaitForSingleObject(h, INFINITE); CloseHandle(h); } printf("CreateThread+join             %7.1f us\n", (now_ns() - t) / C / 1000);

    /* paths games hit every frame: heap, CRT malloc, polling the message queue, kernel objects */
    HANDLE heap = GetProcessHeap(); void *ptrs[64];
    t = now_ns(); for (int i = 0; i < N / 64; i++) { for (int j = 0; j < 64; j++) ptrs[j] = HeapAlloc(heap, 0, 64 + j * 16); for (int j = 0; j < 64; j++) HeapFree(heap, 0, ptrs[j]); } printf("HeapAlloc+HeapFree (64-1KB)   %7.1f ns\n", (now_ns() - t) / N);
    { HANDLE ph2 = HeapCreate(0, 0, 0);   /* a private heap (its own arena) */
      t = now_ns(); for (int i = 0; i < N / 64; i++) { for (int j = 0; j < 64; j++) ptrs[j] = HeapAlloc(ph2, 0, 64 + j * 16); for (int j = 0; j < 64; j++) HeapFree(ph2, 0, ptrs[j]); } printf("HeapAlloc+HeapFree private    %7.1f ns\n", (now_ns() - t) / N);
      HeapDestroy(ph2); }
    { /* four threads at once: the process heap, then one private heap (the VS2005-2010 CRT's _crtheap) */
      extern double bench_heap_threads(HANDLE, int);
      printf("HeapAlloc+HeapFree 4 threads   %7.1f ns (process heap)\n", bench_heap_threads(GetProcessHeap(), 4));
      HANDLE ph3 = HeapCreate(0, 4096, 0);
      printf("HeapAlloc+HeapFree 4 threads   %7.1f ns (one private heap)\n", bench_heap_threads(ph3, 4));
      HeapDestroy(ph3); }
    t = now_ns(); for (int i = 0; i < N / 64; i++) { for (int j = 0; j < 64; j++) ptrs[j] = malloc(64 + j * 16); for (int j = 0; j < 64; j++) free(ptrs[j]); } printf("malloc+free (64-1KB)          %7.1f ns\n", (now_ns() - t) / N);
    t = now_ns(); for (int i = 0; i < N / 100; i++) { void *v = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); VirtualFree(v, 0, MEM_RELEASE); } printf("VirtualAlloc+Free 64K         %7.1f ns\n", (now_ns() - t) / (N / 100));
    t = now_ns(); for (int i = 0; i < N; i++) GetTickCount64(); printf("GetTickCount64                %7.1f ns\n", (now_ns() - t) / N);
    t = now_ns(); for (int i = 0; i < N; i++) GetTickCount(); printf("GetTickCount                  %7.1f ns\n", (now_ns() - t) / N);
    t = now_ns(); for (int i = 0; i < N; i++) timeGetTime(); printf("timeGetTime                   %7.1f ns\n", (now_ns() - t) / N);
    MSG msg; t = now_ns(); for (int i = 0; i < N / 10; i++) PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE); printf("PeekMessage (empty queue)     %7.1f ns\n", (now_ns() - t) / (N / 10));
    UINT_PTR tid = SetTimer(NULL, 0, 600000, NULL);   /* a timer that is not due: no lock per call */
    t = now_ns(); for (int i = 0; i < N / 10; i++) PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE); printf("PeekMessage (timer not due)   %7.1f ns\n", (now_ns() - t) / (N / 10));
    KillTimer(NULL, tid);
    /* user32 calls with windows around (a game's window and a launcher's worth of children): the
     * handle lookup and the window walks must not cost per slot of the session's handle table */
    {
        HWND top = CreateWindowExA(0, "STATIC", "bench", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 640, 480, NULL, NULL, NULL, NULL), kid = NULL;
        for (int i = 0; i < 32; i++) kid = CreateWindowExA(0, "STATIC", "", WS_CHILD | WS_VISIBLE, i * 4, i * 4, 16, 16, top, NULL, NULL, NULL);
        HWND stale = CreateWindowExA(0, "STATIC", "", WS_POPUP, 0, 0, 1, 1, NULL, NULL, NULL, NULL); DestroyWindow(stale);
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        volatile LONG_PTR sink = 0;
        t = now_ns(); for (int i = 0; i < N; i++) sink += IsWindow(kid); printf("IsWindow (valid)              %7.1f ns\n", (now_ns() - t) / N);
        t = now_ns(); for (int i = 0; i < N; i++) sink += IsWindow(stale); printf("IsWindow (stale)              %7.1f ns\n", (now_ns() - t) / N);
        t = now_ns(); for (int i = 0; i < N; i++) sink += GetWindowLongPtrA(kid, GWL_STYLE); printf("GetWindowLongPtr              %7.1f ns\n", (now_ns() - t) / N);
        /* the message path: a system class's procedure (Titania's own code), then the same through the pointer a
         * program reads back and calls (subclass chains) */
        t = now_ns(); for (int i = 0; i < N / 10; i++) sink += SendMessageW(kid, WM_NULL, 0, 0); printf("SendMessage (STATIC)          %7.1f ns\n", (now_ns() - t) / (N / 10));
        { WNDPROC sp = (WNDPROC)GetWindowLongPtrW(kid, GWLP_WNDPROC);
          t = now_ns(); for (int i = 0; i < N / 10; i++) sink += CallWindowProcW(sp, kid, WM_NULL, 0, 0); printf("CallWindowProc (STATIC proc)  %7.1f ns\n", (now_ns() - t) / (N / 10));
          t = now_ns(); for (int i = 0; i < N; i++) sink += GetWindowLongPtrW(kid, GWLP_WNDPROC); printf("GetWindowLongPtr (WNDPROC)    %7.1f ns\n", (now_ns() - t) / N); }
        t = now_ns(); for (int i = 0; i < N / 100; i++) sink += (LONG_PTR)GetWindow(kid, GW_HWNDPREV); printf("GetWindow(GW_HWNDPREV)        %7.1f ns\n", (now_ns() - t) / (N / 100));
        t = now_ns(); for (int i = 0; i < N / 100; i++) { SetCursorPos(100 + (i & 63), 100); } printf("SetCursorPos                  %7.1f ns\n", (now_ns() - t) / (N / 100));
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        t = now_ns(); for (int i = 0; i < N / 10; i++) PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE); printf("PeekMessage (empty, windows)  %7.1f ns\n", (now_ns() - t) / (N / 10));
        DestroyWindow(top);
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
    }
    t = now_ns(); for (int i = 0; i < N / 10; i++) { SetEvent(e); ResetEvent(e); } printf("SetEvent+ResetEvent           %7.1f ns\n", (now_ns() - t) / (N / 10));
    HANDLE mtx = CreateMutexA(NULL, FALSE, NULL); t = now_ns(); for (int i = 0; i < N / 10; i++) { WaitForSingleObject(mtx, INFINITE); ReleaseMutex(mtx); } printf("Mutex wait+release            %7.1f ns\n", (now_ns() - t) / (N / 10));

    /* file I/O: open/close and cached 4 KiB reads (asset streaming) */
    char path[MAX_PATH]; GetTempPathA(MAX_PATH, path); lstrcatA(path, "titania_bench.bin");
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); static char blk[4096]; DWORD io;
    for (int i = 0; i < 256; i++) WriteFile(f, blk, sizeof blk, &io, NULL);
    CloseHandle(f);
    int F = 20000; t = now_ns(); for (int i = 0; i < F; i++) { f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); CloseHandle(f); } printf("CreateFile+CloseHandle        %7.1f us\n", (now_ns() - t) / F / 1000);
    f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    t = now_ns(); for (int i = 0; i < N / 10; i++) { if (!(i & 255)) SetFilePointer(f, 0, NULL, FILE_BEGIN); ReadFile(f, blk, sizeof blk, &io, NULL); } printf("ReadFile 4 KiB (cached)       %7.1f ns\n", (now_ns() - t) / (N / 10));
    CloseHandle(f);
    f = CreateFileA(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    t = now_ns(); for (int i = 0; i < N / 10; i++) { if (!(i & 255)) SetFilePointer(f, 0, NULL, FILE_BEGIN); WriteFile(f, blk, sizeof blk, &io, NULL); } printf("WriteFile 4 KiB (cached)      %7.1f ns\n", (now_ns() - t) / (N / 10));
    { BY_HANDLE_FILE_INFORMATION bi; t = now_ns(); for (int i = 0; i < N / 10; i++) GetFileInformationByHandle(f, &bi); printf("GetFileInformationByHandle    %7.1f ns\n", (now_ns() - t) / (N / 10)); }
    t = now_ns(); for (int i = 0; i < N / 10; i++) GetFileAttributesA(path); printf("GetFileAttributes, existing   %7.1f ns\n", (now_ns() - t) / (N / 10));
    CloseHandle(f); DeleteFileA(path);
    /* native string compares (object and file names) and the unbiased interrupt time */
    { typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } BUS;
      LONG (WINAPI *cmp)(const BUS *, const BUS *, BOOLEAN) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlCompareUnicodeString");
      static WCHAR s1[] = L"\\Device\\HarddiskVolume3\\Games\\Some Title\\data.pak", s2[] = L"\\DEVICE\\HARDDISKVOLUME3\\GAMES\\SOME TITLE\\DATA.PAK", s3[] = L"\u00e4\u00f6\u00fc\u00e9\u00e8\u00e0\u00f1\u00e7\u00e4\u00f6\u00fc\u00e9\u00e8\u00e0\u00f1\u00e7", s4[] = L"\u00c4\u00d6\u00dc\u00c9\u00c8\u00c0\u00d1\u00c7\u00c4\u00d6\u00dc\u00c9\u00c8\u00c0\u00d1\u00c7";
      BUS a = { sizeof s1 - 2, sizeof s1, s1 }, b = { sizeof s2 - 2, sizeof s2, s2 }, c = { sizeof s3 - 2, sizeof s3, s3 }, d = { sizeof s4 - 2, sizeof s4, s4 };
      volatile LONG sink = 0; ULONGLONG ut;
      if (cmp) {
          t = now_ns(); for (int i = 0; i < N; i++) sink += cmp(&a, &a, FALSE); printf("RtlCompareUnicodeString cs 44 %7.1f ns\n", (now_ns() - t) / N);
          t = now_ns(); for (int i = 0; i < N; i++) sink += cmp(&a, &b, TRUE); printf("RtlCompareUnicodeString ci 44 %7.1f ns\n", (now_ns() - t) / N);
          t = now_ns(); for (int i = 0; i < N / 10; i++) sink += cmp(&c, &d, TRUE); printf("RtlCompareUnicodeString ci non-ASCII 16 %5.1f ns\n", (now_ns() - t) / (N / 10));
      }
      t = now_ns(); for (int i = 0; i < N; i++) QueryUnbiasedInterruptTime(&ut); printf("QueryUnbiasedInterruptTime    %7.1f ns\n", (now_ns() - t) / N); }

    /* timer resolution as a game loop sees it */
    /* loading: a 2 MiB DLL (the image cache), import-by-ordinal and by-name lookups */
    if (GetFileAttributesA("imgcache_dll.dll") != INVALID_FILE_ATTRIBUTES) {
        int L = 200; t = now_ns();
        for (int i = 0; i < L; i++) { HMODULE m = LoadLibraryA("imgcache_dll.dll"); FreeLibrary(m); }
        printf("LoadLibrary+FreeLibrary 2 MiB %7.1f us\n", (now_ns() - t) / L / 1000);
    }
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    t = now_ns(); for (int i = 0; i < N / 10; i++) GetProcAddress(oa, (LPCSTR)(ULONG_PTR)(2 + (i & 7))); printf("GetProcAddress by ordinal     %7.1f ns\n", (now_ns() - t) / (N / 10));
    t = now_ns(); for (int i = 0; i < N / 10; i++) GetProcAddress(oa, "SysAllocString"); printf("GetProcAddress by name        %7.1f ns\n", (now_ns() - t) / (N / 10));
    /* an overlapped pipe read that pends, then the data arrives (io_uring poll vs a thread per read) */
    {
        HANDLE ps = CreateNamedPipeA("\\\\.\\pipe\\titania_bench", PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 0, 0, 0, NULL);
        HANDLE pc = CreateFileA("\\\\.\\pipe\\titania_bench", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        OVERLAPPED po = { 0 }; po.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        ConnectNamedPipe(ps, &po);
        char pb[8]; DWORD pn; int P = 5000;
        t = now_ns();
        for (int i = 0; i < P; i++) {
            ResetEvent(po.hEvent);
            ReadFile(ps, pb, 1, NULL, &po);
            WriteFile(pc, "x", 1, &pn, NULL);
            GetOverlappedResult(ps, &po, &pn, TRUE);
        }
        printf("overlapped pipe read (pending)%7.1f us\n", (now_ns() - t) / P / 1000);
        CloseHandle(pc); CloseHandle(ps); CloseHandle(po.hEvent);
    }
    timeBeginPeriod(1);
    int S = 200; t = now_ns(); for (int i = 0; i < S; i++) Sleep(1); printf("Sleep(1) actual               %7.1f us\n", (now_ns() - t) / S / 1000);
    timeEndPeriod(1);
    return 0;
}
