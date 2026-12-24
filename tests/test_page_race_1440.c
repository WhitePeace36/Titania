/*
 * Memory whose first touch is a fault inside Titania, touched by several threads in the same moment, 100 rounds each. The
 * program may see no exception where the protection allows the access, and exactly one where it does not.
 *   open     VirtualProtect to PAGE_NOACCESS or PAGE_READONLY and back, then 2 or 4 threads read, write or execute the page (VMEM-1:
 *            whoever came second got an access violation, from the fourth time on that a thread lost at the same address)
 *   closed   the page stays closed: one access violation for each thread, right in code, address and kind, also while another
 *            thread allocates and frees memory without a pause
 *   guard    PAGE_GUARD: one STATUS_GUARD_PAGE_VIOLATION for all threads together, nothing for the others; copy-on-write pages: no
 *            exception; a page of a SEC_RESERVE view that another view committed: no exception
 *   calls    ReadProcessMemory, WriteProcessMemory, NtWriteVirtualMemory and send with such a page
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define ROUNDS 100
#define MOST 4
static int fails;
#define OK(c) do { if (!(c)) { printf("FAIL line %d: %s (%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

enum { READ, WRITE, EXECUTE, RPM, WPM, NTWRITE, SEND, QUIT };
static struct { int what; BYTE *at; BOOL skip; } job;
static LONG go, done;
static struct { DWORD tid; LONG av, guard, other, wrong, refused; BYTE result; } w[MOST];
static SOCKET out = INVALID_SOCKET;
static LONG (NTAPI *nt_write)(HANDLE, void *, const void *, SIZE_T, SIZE_T *);

static void pause_until(LONG volatile *v, LONG want)
{
    for (int i = 0; *v != want; i++) if (i < 20000) YieldProcessor(); else SwitchToThread();
}
/* two-byte instructions with the address in ecx, so that the handler can step over them */
static __declspec(noinline) BYTE do_read(BYTE *p) { BYTE v; __asm__ volatile(".byte 0x8A, 0x01" : "=a"(v) : "c"(p) : "memory"); return v; }
static __declspec(noinline) void do_write(BYTE *p, BYTE v) { __asm__ volatile(".byte 0x88, 0x01" : : "a"(v), "c"(p) : "memory"); }

static LONG CALLBACK handler(EXCEPTION_POINTERS *e)
{
    EXCEPTION_RECORD *r = e->ExceptionRecord; CONTEXT *c = e->ContextRecord;
    int i = 0;
    while (i < MOST && w[i].tid != GetCurrentThreadId()) i++;
    if (i == MOST) return EXCEPTION_CONTINUE_SEARCH;
    static const ULONG_PTR kind[] = { 0, 1, 8 };
    BYTE *at = job.what == WRITE ? job.at + i : job.at;
    if (r->NumberParameters != 2 || job.what > EXECUTE || r->ExceptionInformation[0] != kind[job.what] || r->ExceptionInformation[1] != (ULONG_PTR)at) InterlockedIncrement(&w[i].wrong);
    if (r->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) { InterlockedIncrement(&w[i].guard); return EXCEPTION_CONTINUE_EXECUTION; }
    if (r->ExceptionCode != STATUS_ACCESS_VIOLATION) { InterlockedIncrement(&w[i].other); return EXCEPTION_CONTINUE_SEARCH; }
    if (InterlockedIncrement(&w[i].av) > 1000000) return EXCEPTION_CONTINUE_SEARCH;
    if (!job.skip) return EXCEPTION_CONTINUE_EXECUTION;
#ifdef _WIN64
    if (job.what != EXECUTE) c->Rip += 2; else { c->Rip = *(DWORD64 *)c->Rsp; c->Rsp += 8; }
#else
    if (job.what != EXECUTE) c->Eip += 2; else { c->Eip = *(DWORD *)c->Esp; c->Esp += 4; }
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI worker(void *arg)
{
    int i = (int)(INT_PTR)arg;
    for (LONG turn = 1;; turn++) {
        SIZE_T n = 0; BYTE b = (BYTE)turn;
        pause_until(&go, turn);
        switch (job.what) {
        case READ: w[i].result = do_read(job.at); break;
        case WRITE: do_write(job.at + i, b); w[i].result = b; break;
        case EXECUTE: ((void (*)(void))job.at)(); break;
        case RPM: if (!ReadProcessMemory(GetCurrentProcess(), job.at, &w[i].result, 1, &n) || n != 1) w[i].refused++; break;
        case WPM: if (!WriteProcessMemory(GetCurrentProcess(), job.at + i, &b, 1, &n) || n != 1) w[i].refused++; w[i].result = b; break;
        case NTWRITE: if (nt_write(GetCurrentProcess(), job.at + i, &b, 1, &n) || n != 1) w[i].refused++; w[i].result = b; break;
        case SEND: if (send(out, (char *)job.at, 1, 0) != 1) w[i].refused++; break;
        case QUIT: InterlockedIncrement(&done); return 0;
        }
        InterlockedIncrement(&done);
    }
}
static HANDLE threads[MOST];
static void start(int n)
{
    go = done = 0; memset(w, 0, sizeof w);
    for (int i = 0; i < n; i++) threads[i] = CreateThread(NULL, 0, worker, (void *)(INT_PTR)i, 0, &w[i].tid);
}
static void turn(int n, int what, BYTE *at, BOOL skip)
{
    job.what = what; job.at = at; job.skip = skip; done = 0;
    InterlockedIncrement(&go);
    pause_until(&done, n);
}
static void stop(int n)
{
    turn(n, QUIT, NULL, FALSE);
    WaitForMultipleObjects(n, threads, TRUE, INFINITE);
    for (int i = 0; i < n; i++) CloseHandle(threads[i]);
}
/* what all threads together got since the last call: expected for each thread av, for all of them guard */
static void expect(const char *name, int n, LONG av, LONG guard)
{
    LONG a = 0, g = 0, bad = 0; BOOL each = TRUE;
    for (int i = 0; i < n; i++) { a += w[i].av; g += w[i].guard; bad += w[i].wrong + w[i].other + w[i].refused; each &= w[i].av == av; }
    if (!each || g != guard || bad) {
        printf("FAIL %s, %d threads: %ld access violations (want %ld), %ld guard pages (want %ld), %ld refused or wrong\n", name, n, a, av * n, g, guard, bad);
        fails++;
    }
    for (int i = 0; i < n; i++) w[i].av = w[i].guard = w[i].other = w[i].wrong = w[i].refused = 0;
}
static void protect(BYTE *p, SIZE_T n, DWORD prot) { DWORD old; if (!VirtualProtect(p, n, prot, &old)) { OK(!"VirtualProtect"); } }

static const SIZE_T sizes[] = { 0x1000, 0x10000, 0x20000 };
static void open_again(void)
{
    static const struct { const char *name; DWORD closed, open; int what; } k[] = {
        { "NOACCESS, READWRITE, read", PAGE_NOACCESS, PAGE_READWRITE, READ }, { "NOACCESS, READWRITE, write", PAGE_NOACCESS, PAGE_READWRITE, WRITE },
        { "NOACCESS, READONLY, read", PAGE_NOACCESS, PAGE_READONLY, READ }, { "NOACCESS, EXECUTE_READ, execute", PAGE_NOACCESS, PAGE_EXECUTE_READ, EXECUTE },
        { "READONLY, READWRITE, write", PAGE_READONLY, PAGE_READWRITE, WRITE }, { "READONLY, EXECUTE_READ, execute", PAGE_READONLY, PAGE_EXECUTE_READ, EXECUTE },
    };
    for (int n = 2; n <= MOST; n += 2) {
        start(n);
        for (int s = 0; s < 3; s++) for (int i = 0; i < 6; i++) {
            BYTE *p = VirtualAlloc(NULL, sizes[s], MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            char name[80]; int lost = 0;
            memset(p, 0xC3, sizes[s]);   /* ret */
            for (int r = 0; r < ROUNDS; r++) {
                protect(p, sizes[s], k[i].closed); protect(p, sizes[s], k[i].open);
                turn(n, k[i].what, p + sizes[s] - 0x800, FALSE);
                for (int t = 0; t < n; t++) lost += k[i].what == WRITE ? p[sizes[s] - 0x800 + t] != w[t].result : k[i].what == READ && w[t].result != 0xC3;
            }
            sprintf(name, "%s, %lu KB", k[i].name, (unsigned long)(sizes[s] >> 10));
            expect(name, n, 0, 0); OK(!lost);
            VirtualFree(p, 0, MEM_RELEASE);
        }
        stop(n);
    }
}
static LONG churning;
static DWORD WINAPI churn(void *arg)
{
    (void)arg;
    while (churning) { void *p = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); VirtualFree(p, 0, MEM_RELEASE); }
    return 0;
}
static void closed(void)
{
    static const struct { const char *name; DWORD prot; int what; } k[] = {
        { "closed NOACCESS, read", PAGE_NOACCESS, READ }, { "closed NOACCESS, write", PAGE_NOACCESS, WRITE }, { "closed NOACCESS, execute", PAGE_NOACCESS, EXECUTE },
        { "READONLY, write", PAGE_READONLY, WRITE }, { "READWRITE, execute", PAGE_READWRITE, EXECUTE }, { "READONLY, execute", PAGE_READONLY, EXECUTE },
    };
    for (int busy = 0; busy < 2; busy++) for (int n = 2; n <= MOST; n += 2) {
        HANDLE h = NULL;
        churning = busy; if (busy) h = CreateThread(NULL, 0, churn, NULL, 0, NULL);
        start(n);
        for (int s = 0; s < 2; s++) for (int i = 0; i < 6; i++) {
            BYTE *p = VirtualAlloc(NULL, sizes[s], MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            memset(p, 0xC3, sizes[s]);
            for (int r = 0; r < ROUNDS; r++) {   /* opened before, so that the first of them finds the page taken out */
                protect(p, sizes[s], PAGE_NOACCESS); protect(p, sizes[s], k[i].prot);
                turn(n, k[i].what, p + 0x800, TRUE);
            }
            expect(k[i].name, n, ROUNDS, 0);
            VirtualFree(p, 0, MEM_RELEASE);
        }
        stop(n);
        churning = 0; if (h) { WaitForSingleObject(h, INFINITE); CloseHandle(h); }
    }
    /* another thread closes and opens the page all the time: every access ends, with or without its one exception */
    BYTE *p = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    start(2);
    for (int r = 0; r < ROUNDS; r++) {
        job.what = WRITE; job.at = p; job.skip = TRUE; done = 0;
        protect(p, 0x1000, PAGE_NOACCESS); protect(p, 0x1000, PAGE_READWRITE);
        InterlockedIncrement(&go);
        protect(p, 0x1000, PAGE_NOACCESS); protect(p, 0x1000, PAGE_READWRITE);
        pause_until(&done, 2);
        for (int i = 0; i < 2; i++) { OK(w[i].av <= 1 && !w[i].wrong && !w[i].other); w[i].av = 0; }
    }
    stop(2);
    VirtualFree(p, 0, MEM_RELEASE);
}
static void guards(void)
{
    WCHAR dir[MAX_PATH], file[MAX_PATH]; DWORD got; static BYTE page[0x10000];
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"rac", 0, file);
    HANDLE f = CreateFileW(file, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    OK(WriteFile(f, page, sizeof page, &got, NULL));
    HANDLE m = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 0, NULL); OK(m != NULL);
    for (int n = 2; n <= MOST; n += 2) {
        start(n);
        for (int host = 0; host < 2; host++) {   /* the program's memory, and its heap's */
            BYTE *raw = host ? HeapAlloc(GetProcessHeap(), 0, 0x3000) : VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            BYTE *p = (BYTE *)(((ULONG_PTR)raw + 0xFFF) & ~(ULONG_PTR)0xFFF);
            for (int what = READ; what <= WRITE; what++) {
                for (int r = 0; r < ROUNDS; r++) { protect(p, 0x1000, PAGE_READWRITE | PAGE_GUARD); turn(n, what, p + 0x800, FALSE); }
                expect(host ? "guard page in the heap" : "guard page", n, 0, ROUNDS);
            }
            protect(p, 0x1000, PAGE_READWRITE);
            if (host) HeapFree(GetProcessHeap(), 0, raw); else VirtualFree(raw, 0, MEM_RELEASE);
        }
        BYTE *at = MapViewOfFile(m, FILE_MAP_COPY, 0, 0, 0); int lost = 0;
        for (int r = 0; r < ROUNDS; r++) {
            UnmapViewOfFile(at); OK(MapViewOfFileEx(m, FILE_MAP_COPY, 0, 0, 0, at) == at);
            turn(n, WRITE, at + 0x800, FALSE);
            for (int t = 0; t < n; t++) lost += at[0x800 + t] != w[t].result;
        }
        expect("copy-on-write", n, 0, 0); OK(!lost);
        UnmapViewOfFile(at);
        stop(n);
    }
    CloseHandle(m); CloseHandle(f);
    /* a new section at the same addresses each time: the page is committed through one view, touched through the other */
    BYTE *first = NULL, *view = NULL;
    start(2);
    for (int r = 0; r < ROUNDS; r++) {
        m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x10000, NULL);
        first = MapViewOfFileEx(m, FILE_MAP_WRITE, 0, 0, 0, first); view = MapViewOfFileEx(m, FILE_MAP_WRITE, 0, 0, 0, view); OK(first && view);
        OK(VirtualAlloc(first, 0x1000, MEM_COMMIT, PAGE_READWRITE) == first);
        turn(2, WRITE, view + 0x800, FALSE);
        OK(first[0x800] == w[0].result && first[0x801] == w[1].result);
        UnmapViewOfFile(view); UnmapViewOfFile(first); CloseHandle(m);
    }
    expect("SEC_RESERVE view", 2, 0, 0);
    stop(2);
}
static void calls(void)
{
    static const char *const name[] = { "ReadProcessMemory", "WriteProcessMemory", "NtWriteVirtualMemory", "send" };
    nt_write = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtWriteVirtualMemory");
    WSADATA wd; struct sockaddr_in a = { .sin_family = AF_INET }; int len = sizeof a; u_long on = 1;
    WSAStartup(0x202, &wd);
    SOCKET in = socket(AF_INET, SOCK_DGRAM, 0); out = socket(AF_INET, SOCK_DGRAM, 0);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    OK(!bind(in, (struct sockaddr *)&a, sizeof a) && !getsockname(in, (struct sockaddr *)&a, &len) && !connect(out, (struct sockaddr *)&a, sizeof a) && !ioctlsocket(in, FIONBIO, &on));
    BYTE *p = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    memset(p, 0xC3, 0x10000);
    for (int n = 2; n <= MOST; n += 2) {
        start(n);
        for (int what = RPM; what <= SEND; what++) {
            for (int r = 0; r < 5 * ROUNDS; r++) { protect(p, 0x10000, PAGE_NOACCESS); protect(p, 0x10000, PAGE_READWRITE); turn(n, what, p + 0x800, FALSE); for (char b[4]; what == SEND && recv(in, b, 4, 0) > 0; ) { } }
            expect(name[what - RPM], n, 0, 0);
        }
        stop(n);
    }
    VirtualFree(p, 0, MEM_RELEASE); closesocket(in); closesocket(out);
}
int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } parts[] = { { "open", open_again }, { "closed", closed }, { "guard", guards }, { "calls", calls } };
    AddVectoredExceptionHandler(1, handler);
    for (int i = 0; i < 4; i++) if (argc < 2 || !strcmp(argv[1], parts[i].name)) {
        parts[i].run();
        if (!fails) printf("TEST_PAGE_RACE_1440 %s OK\n", parts[i].name);
    }
    return fails != 0;
}
