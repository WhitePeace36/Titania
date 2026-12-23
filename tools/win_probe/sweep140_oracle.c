/*
 * sweep140_oracle.c - suite "q1440end": the end of processes and threads (questions 130, 132, 127, 105).
 *   order      which of {process, thread} is signalled first; the waiters block before the end begins
 *   poll       what a poller sees at the moment one of the two turns signalled
 *   exiting    a thread that is terminated while it runs its own exit; the codes
 *   times      exit and CPU times of a child's primary thread after another thread ended the process
 *   terminate  CreateThread and TerminateThread 2000 times: are the stacks freed
 *   shared     a thread ends (TerminateThread) while a library object calls the program back; the next user of the object
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <objbase.h>
#include <bcrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "bcrypt.lib")
#endif

/* ==== order, poll: the child is this program: <exe> die WAY ==== */
enum { D_RETURN, D_EXITPROCESS, D_OTHER_THREAD, D_CRASH, D_LAST_THREAD, D_SELF, D_WAIT, DWAYS };
static const char *const dname[] = { "return_from_main", "ExitProcess", "ExitProcess_on_another_thread", "crash", "ExitThread_of_the_last_thread", "TerminateProcess_of_itself", "TerminateProcess_from_outside" };
static DWORD WINAPI die_there(void *p) { (void)p; ExitProcess(7); }
static int die_main(int way)
{
    if (way == D_EXITPROCESS) ExitProcess(7);
    if (way == D_OTHER_THREAD) { CreateThread(NULL, 0, die_there, NULL, 0, NULL); Sleep(INFINITE); }
    if (way == D_CRASH) { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX); { PF(HRESULT, (WINAPI *wer))(DWORD) = GET(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags"); if (wer) wer(0x20); } SetUnhandledExceptionFilter(NULL); { volatile ULONG_PTR a = 0x10; *(volatile int *)a = 1; } }
    if (way == D_LAST_THREAD) ExitThread(7);
    if (way == D_SELF) TerminateProcess(GetCurrentProcess(), 7);
    if (way == D_WAIT) Sleep(INFINITE);
    return 7;
}
static int start(const WCHAR *args, PROCESS_INFORMATION *pi, DWORD flags)
{
    WCHAR cmd[MAX_PATH + 100];
    STARTUPINFOW si;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    _snwprintf(cmd, MAX_PATH + 100, L"\"%ls\" %ls", g_exe[0], args);
    return CreateProcessW(g_exe[0], cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, pi);
}
typedef struct { HANDLE h[2]; DWORD got; volatile LONG in; DWORD other, pcode, tcode; int ok; } Waiter;
static DWORD WINAPI waiter(void *p)      /* which object woke the wait, and the state of the other one at once */
{
    Waiter *w = p;
    InterlockedExchange(&w->in, 1);
    w->got = WaitForMultipleObjects(2, w->h, FALSE, 8000);
    if (w->got < 2) w->other = WaitForSingleObject(w->h[!w->got], 0);
    return 0;
}
static void verdict(char *o, const char *a, int na, const char *b, int nb)
{
    if (na && nb) sprintf(o, "mixed(%s,%s)", a, b);
    else if (na) sprintf(o, "always_%s", a);
    else if (nb) sprintf(o, "always_%s", b);
    else strcpy(o, "none");
}
static void grp_order(int arg)
{
    enum { ROUNDS = 25 };
    int way, r, i;
    (void)arg;
    GetModuleFileNameW(NULL, g_exe[0], MAX_PATH);
    for (way = 0; way < DWAYS; way++) {
        int n = 0, first[2][2] = { { 0, 0 }, { 0, 0 } }, late[2] = { 0, 0 }, rest = 0, c259 = 0, bad = 0;
        char s[4][80];
        DWORD code = 0, tcode = 0;
        if (!CASE("%s", dname[way])) continue;
        for (r = 0; r < ROUNDS; r++) {
            PROCESS_INFORMATION pi;
            Waiter w[2];
            HANDLE t[2];
            WCHAR a[20];
            memset(w, 0, sizeof w);
            _snwprintf(a, 20, L"die %d", way);
            if (!start(a, &pi, CREATE_SUSPENDED)) { bad++; continue; }
            w[0].h[0] = w[1].h[1] = pi.hProcess; w[0].h[1] = w[1].h[0] = pi.hThread;
            for (i = 0; i < 2; i++) { t[i] = CreateThread(NULL, 0, waiter, &w[i], 0, NULL); SetThreadPriority(t[i], THREAD_PRIORITY_HIGHEST); while (!w[i].in) Sleep(0); }
            Sleep(5);
            ResumeThread(pi.hThread);
            if (way == D_WAIT) { Sleep(60); TerminateProcess(pi.hProcess, 7); }
            WaitForMultipleObjects(2, t, TRUE, 9000);
            GetExitCodeThread(pi.hThread, &tcode); if (tcode == 259) c259++;
            for (i = 0; i < 2; i++) {
                if (w[i].got > 1) bad++;
                else { first[i][w[i].h[w[i].got] == pi.hProcess ? 0 : 1]++; if (w[i].other) late[i]++; }
                CloseHandle(t[i]);
            }
            WaitForSingleObject(pi.hProcess, 3000); WaitForSingleObject(pi.hThread, 3000);
            GetExitCodeProcess(pi.hProcess, &code); GetExitCodeThread(pi.hThread, &tcode);
            if (tcode != code) rest++;
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread); n++;
        }
        for (i = 0; i < 2; i++) { verdict(s[i], "process", first[i][0], "thread", first[i][1]); verdict(s[2 + i], "not_yet", late[i], "signalled", n - late[i]); }
        g_ret = n;
        ROW("{process,thread}: first=%s, the other one right after it=%s; {thread,process}: first=%s, the other=%s; exit codes %lX/%lX differ=%s thread_code_259_then=%s failed=%d", s[0], s[2], s[1], s[3], code, tcode, rest ? "yes" : "no", c259 ? "yes" : "no", bad);
        fprintf(stderr, "order.%s n=%d PT process=%d thread=%d other_late=%d TP process=%d thread=%d other_late=%d 259=%d\n", dname[way], n, first[0][0], first[0][1], late[0], first[1][0], first[1][1], late[1], c259); fflush(stderr);
    }
}
static void grp_poll(int arg)
{
    enum { ROUNDS = 25 };
    int way, r;
    (void)arg;
    GetModuleFileNameW(NULL, g_exe[0], MAX_PATH);
    for (way = 0; way < DWAYS; way++) {
        int n = 0, t_later = 0, p_later = 0, both = 0, t259 = 0, p259 = 0, early_p = 0, early_t = 0;
        if (!CASE("%s", dname[way])) continue;
        for (r = 0; r < ROUNDS; r++) {
            PROCESS_INFORMATION pi;
            WCHAR a[20];
            LARGE_INTEGER f, t0, t1;
            DWORD wp, wt, pc, tc;
            _snwprintf(a, 20, L"die %d", way);
            if (!start(a, &pi, way == D_WAIT ? 0 : CREATE_SUSPENDED)) continue;
            if (way == D_WAIT) { Sleep(60); TerminateProcess(pi.hProcess, 7); } else { ResumeThread(pi.hThread); }
            QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0);
            for (;;) {                       /* codes first, then the objects: a code that is there before the signal counts too */
                GetExitCodeProcess(pi.hProcess, &pc); GetExitCodeThread(pi.hThread, &tc);
                if (r & 1) { wt = WaitForSingleObject(pi.hThread, 0); wp = WaitForSingleObject(pi.hProcess, 0); }
                else { wp = WaitForSingleObject(pi.hProcess, 0); wt = WaitForSingleObject(pi.hThread, 0); }
                if (wp && pc != 259) early_p = 1;
                if (wt && tc != 259) early_t = 1;
                if (!wp || !wt) break;
                QueryPerformanceCounter(&t1);
                if (t1.QuadPart - t0.QuadPart > 3 * f.QuadPart) break;
            }
            GetExitCodeThread(pi.hThread, &tc); GetExitCodeProcess(pi.hProcess, &pc);
            if (!wp && !wt) both++; else if (!wp) { t_later++; if (tc == 259) t259++; } else if (!wt) { p_later++; if (pc == 259) p259++; }
            WaitForSingleObject(pi.hProcess, 3000);
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread); n++;
        }
        g_ret = n;
        ROW("seen process signalled, thread not yet=%s (its code 259 then=%s); thread signalled, process not yet=%s (its code 259 then=%s); code readable before the signal: process=%s thread=%s", t_later ? "yes" : "never", t259 ? "yes" : "never", p_later ? "yes" : "never", p259 ? "yes" : "never", early_p ? "yes" : "never", early_t ? "yes" : "never");
        fprintf(stderr, "poll.%s n=%d both=%d process_only=%d (259: %d) thread_only=%d (259: %d)\n", dname[way], n, both, t_later, t259, p_later, p259); fflush(stderr);
    }
}

/* ==== a thread that is terminated during its own exit ==== */
static HANDLE g_in, g_go;
static VOID WINAPI fls_block(void *p) { if (p) { SetEvent(g_in); WaitForSingleObject(g_go, 5000); } }
static DWORD g_fls;
static DWORD WINAPI exiting(void *p) { FlsSetValue(g_fls, (void *)1); if (p) ExitThread(5); return 5; }
static void grp_exiting(int arg)
{
    static const char *const n[] = { "return", "ExitThread" };
    int how, term;
    (void)arg;
    g_in = CreateEventW(NULL, FALSE, FALSE, NULL); g_go = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_fls = FlsAlloc(fls_block);
    for (how = 0; how < 2; how++) for (term = 0; term < 2; term++) {
        HANDLE t;
        DWORD during = 0, after = 0, w;
        BOOL b;
        if (!CASE("%s_5.%s", n[how], term ? "TerminateThread_9_in_the_fls_callback" : "undisturbed")) continue;
        t = CreateThread(NULL, 0, exiting, how ? (void *)1 : NULL, 0, NULL);
        w = WaitForSingleObject(g_in, 3000);
        GetExitCodeThread(t, &during);
        if (term) { CALL(TerminateThread(t, 9)); } else { b = SetEvent(g_go); g_ret = b; g_err = SEED; }
        QUIET(WaitForSingleObject(t, 3000)); 
        GetExitCodeThread(t, &after);
        ROW("callback_entered=%d code_during=%lu code_after=%lu signalled=%d", !w, during, after, WaitForSingleObject(t, 0) == 0);
        CloseHandle(t);
        ResetEvent(g_go); ResetEvent(g_in);
    }
}

/* ==== times: <exe> spin ==== */
static DWORD WINAPI end_later(void *p) { Sleep((DWORD)(ULONG_PTR)p); ExitProcess(3); }
static int spin_main(void)
{
    DWORD t0 = GetTickCount();
    CreateThread(NULL, 0, end_later, (void *)400, 0, NULL);
    while (GetTickCount() - t0 < 200) { }
    Sleep(INFINITE);
    return 0;
}
static ULONGLONG u64(FILETIME f) { return ((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime; }
static const char *rel(ULONGLONG a, ULONGLONG b) { return a < b ? "earlier" : a > b ? "later" : "equal"; }
static void grp_times(int arg)
{
    int r, how;
    (void)arg;
    GetModuleFileNameW(NULL, g_exe[0], MAX_PATH);
    for (how = 0; how < 2; how++) for (r = 0; r < 3; r++) {
        PROCESS_INFORMATION pi;
        FILETIME c[4], p[4], x[4];
        BOOL b1, b2, b3;
        if (!CASE("%s.round_%d", how ? "TerminateProcess" : "ExitProcess_on_another_thread", r)) continue;
        if (!start(how ? L"die 6" : L"spin", &pi, 0)) { SKIPROW("start"); continue; }
        Sleep(50);
        b3 = GetThreadTimes(pi.hThread, &x[0], &x[1], &x[2], &x[3]);
        if (how) TerminateProcess(pi.hProcess, 3);
        WaitForSingleObject(pi.hProcess, 4000); WaitForSingleObject(pi.hThread, 4000);
        b1 = GetThreadTimes(pi.hThread, &c[0], &c[1], &c[2], &c[3]); b2 = GetProcessTimes(pi.hProcess, &p[0], &p[1], &p[2], &p[3]);
        g_ret = b1 && b2; g_err = SEED;
        ROW("while alive: exit_time_%s; after: thread exit_time %s than the process's, difference_below_20ms=%d, creation %s than the process's, user_plus_kernel_time_of_the_thread_%s, not_above_the_process=%d", b3 && u64(x[1]) == 0 ? "zero" : "not_zero",
            rel(u64(c[1]), u64(p[1])), (LONGLONG)(u64(p[1]) - u64(c[1])) < 200000 && (LONGLONG)(u64(c[1]) - u64(p[1])) < 200000, rel(u64(c[0]), u64(p[0])), u64(c[2]) + u64(c[3]) ? "above_zero" : "zero", u64(c[2]) + u64(c[3]) <= u64(p[2]) + u64(p[3]));
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
}

/* ==== 2000 threads that are terminated ==== */
static ULONGLONG avail(void) { MEMORYSTATUSEX m; m.dwLength = sizeof m; GlobalMemoryStatusEx(&m); return m.ullAvailVirtual; }
static volatile void *g_sp;
static DWORD WINAPI tells_stack(void *p) { int x; g_sp = &x; SetEvent(p); Sleep(INFINITE); return 0; }
static void grp_terminate(int arg)
{
    static const char *const n[] = { "never_ran", "sleeping", "in_a_wait_with_64_KiB_stack_reserve", "ExitThread_for_comparison" };
    int k, i;
    (void)arg;
    for (k = 0; k < 4; k++) {
        ULONGLONG a0, a1;
        int made = 0, ended = 0, freed = 0;
        DWORD err = 0;
        HANDLE ev;
        MEMORY_BASIC_INFORMATION m;
        if (!CASE("2000_threads.%s", n[k])) continue;
        ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        a0 = avail();
        for (i = 0; i < 2000; i++) {
            HANDLE t = CreateThread(NULL, k == 2 ? 0x10000 : 0, k == 3 ? (LPTHREAD_START_ROUTINE)(void *)GET(g_k32, "ExitThread") : tells_stack, k == 3 ? NULL : ev, (k == 0 ? CREATE_SUSPENDED : 0) | (k == 2 ? STACK_SIZE_PARAM_IS_A_RESERVATION : 0), NULL);
            if (!t) { err = GetLastError(); break; }
            made++;
            if (k == 1 || k == 2) WaitForSingleObject(ev, 3000);
            if (k != 3) TerminateThread(t, 1);
            if (!WaitForSingleObject(t, 3000)) ended++;
            if ((k == 1 || k == 2) && VirtualQuery((void *)g_sp, &m, sizeof m) && m.State == MEM_FREE) freed++;
            CloseHandle(t);
        }
        a1 = avail();
        g_ret = made;
        g_err = made == 2000 ? SEED : err;
        ROW("ended=%d stack_free_right_after=%s address_space_lost_mib=%s", ended, k == 1 || k == 2 ? (freed == made ? "always" : freed ? "sometimes" : "never") : "-", (LONGLONG)(a0 - a1) < (32 << 20) ? "below_32" : (LONGLONG)(a0 - a1) < (512 << 20) ? "32_to_512" : "above_512");
        fprintf(stderr, "terminate.%s made=%d ended=%d freed=%d lost_kib=%lld\n", n[k], made, ended, freed, (LONGLONG)(a0 - a1) / 1024); fflush(stderr);
        NEXT_PROCESS();
    }
}

/* ==== shared objects whose user is terminated inside a callback of the program ==== */
static volatile LONG g_block;           /* 1: the next callback stops its thread */
static void maybe_block(void) { if (InterlockedExchange(&g_block, 0)) { SetEvent(g_in); Sleep(INFINITE); } }
/* an ILockBytes over memory */
static BYTE g_mem[1 << 20]; static ULONGLONG g_memn;
static HRESULT STDMETHODCALLTYPE l_qi(ILockBytes *t, const IID *i, void **o) { if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_ILockBytes)) { *o = t; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE l_ref(ILockBytes *t) { (void)t; return 2; }
static HRESULT STDMETHODCALLTYPE l_read(ILockBytes *t, ULARGE_INTEGER at, void *p, ULONG n, ULONG *g) { ULONG k = at.QuadPart >= g_memn ? 0 : (ULONG)min((ULONGLONG)n, g_memn - at.QuadPart); (void)t; maybe_block(); memcpy(p, g_mem + at.QuadPart, k); if (g) *g = k; return S_OK; }
static HRESULT STDMETHODCALLTYPE l_write(ILockBytes *t, ULARGE_INTEGER at, const void *p, ULONG n, ULONG *g) { (void)t; maybe_block(); if (at.QuadPart + n > sizeof g_mem) return STG_E_MEDIUMFULL; memcpy(g_mem + at.QuadPart, p, n); if (at.QuadPart + n > g_memn) g_memn = at.QuadPart + n; if (g) *g = n; return S_OK; }
static HRESULT STDMETHODCALLTYPE l_flush(ILockBytes *t) { (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE l_size(ILockBytes *t, ULARGE_INTEGER n) { (void)t; if (n.QuadPart > sizeof g_mem) return STG_E_MEDIUMFULL; g_memn = n.QuadPart; return S_OK; }
static HRESULT STDMETHODCALLTYPE l_lock(ILockBytes *t, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD k) { (void)t; (void)a; (void)b; (void)k; return STG_E_INVALIDFUNCTION; }
static HRESULT STDMETHODCALLTYPE l_stat(ILockBytes *t, STATSTG *s, DWORD f) { (void)t; (void)f; memset(s, 0, sizeof *s); s->type = STGTY_LOCKBYTES; s->cbSize.QuadPart = g_memn; return S_OK; }
static ILockBytesVtbl g_lvt = { l_qi, l_ref, l_ref, l_read, l_write, l_flush, l_size, l_lock, l_lock, l_stat };
static ILockBytes g_lb = { &g_lvt };
static IStorage *g_stg;
static LONG use_storage(void)
{
    IStream *s = NULL;
    static BYTE b[20000];
    HRESULT h = IStorage_CreateStream(g_stg, L"s", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s);
    if (h) return h;
    h = IStream_Write(s, b, sizeof b, NULL);
    IStream_Release(s);
    return h ? h : IStorage_Commit(g_stg, 0);
}
/* DirectWrite: the interfaces by slot, the header is C++ only */
#define VT(o, i) ((*(void ***)(o))[i])
static void *g_layout;
typedef struct { float w, h, base; BOOL side; } InlineMetrics;
static HRESULT STDMETHODCALLTYPE io_qi(void *t, const IID *i, void **o) { (void)i; *o = t; return S_OK; }
static ULONG STDMETHODCALLTYPE io_ref(void *t) { (void)t; return 2; }
static HRESULT STDMETHODCALLTYPE io_draw(void *t, void *c, void *r, float x, float y, BOOL s, BOOL rtl, void *e) { (void)t; (void)c; (void)r; (void)x; (void)y; (void)s; (void)rtl; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE io_metrics(void *t, InlineMetrics *m) { (void)t; maybe_block(); m->w = m->h = m->base = 10; m->side = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE io_over(void *t, float *m) { (void)t; memset(m, 0, 16); return S_OK; }
static HRESULT STDMETHODCALLTYPE io_break(void *t, int *a, int *b) { (void)t; *a = *b = 0; return S_OK; }
static void *g_iovt[] = { (void *)io_qi, (void *)io_ref, (void *)io_ref, (void *)io_draw, (void *)io_metrics, (void *)io_over, (void *)io_break };
static void *g_io = g_iovt;
static LONG use_layout(void)
{
    BYTE m[64];
    HRESULT h = ((HRESULT (STDMETHODCALLTYPE *)(void *, float))VT(g_layout, 28))(g_layout, 100.0f + (float)(GetTickCount() % 100));       /* SetMaxWidth: lay out again */
    return h ? h : ((HRESULT (STDMETHODCALLTYPE *)(void *, void *))VT(g_layout, 60))(g_layout, m);        /* GetMetrics */
}
static int make_layout(void)
{
    static const GUID iid = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
    typedef struct { UINT32 a, n; } Range;
    HMODULE d = LoadLibraryW(L"dwrite.dll");
    PF(HRESULT, (WINAPI *mk))(int, const GUID *, void **) = d ? GET(d, "DWriteCreateFactory") : NULL;
    void *f = NULL, *fmt = NULL;
    Range r = { 2, 1 };
    if (!mk || mk(1, &iid, &f)) return 0;
    if (((HRESULT (STDMETHODCALLTYPE *)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **))VT(f, 15))(f, L"Arial", NULL, 400, 0, 5, 12.0f, L"en-us", &fmt)) return 0;
    if (((HRESULT (STDMETHODCALLTYPE *)(void *, const WCHAR *, UINT32, void *, float, float, void **))VT(f, 18))(f, L"ab cd ef", 8, fmt, 100.0f, 100.0f, &g_layout)) return 0;
    return !((HRESULT (STDMETHODCALLTYPE *)(void *, void *, Range))VT(g_layout, 39))(g_layout, &g_io, r);
}
/* GDI+ */
static void *g_gr, *g_img;
static BOOL CALLBACK gp_abort(void *p) { (void)p; maybe_block(); return FALSE; }
static PF(int, (WINAPI *g_drawimg))(void *, void *, float, float, float, float, float, float, float, float, int, void *, void *, void *);
static PF(int, (WINAPI *g_flushg))(void *, int);
static LONG use_graphics(void) { LONG r = g_drawimg(g_gr, g_img, 0, 0, 200, 200, 0, 0, 100, 100, 2, NULL, (void *)gp_abort, NULL); return r ? r : g_flushg(g_gr, 1); }
static int make_graphics(void)
{
    HMODULE m = LoadLibraryW(L"gdiplus.dll");
    struct { UINT32 v; void *cb; BOOL a, b; } in = { 1, NULL, 0, 0 };
    ULONG_PTR tok;
    static void *target;
    PF(int, (WINAPI *st))(ULONG_PTR *, void *, void *); PF(int, (WINAPI *mk))(int, int, int, int, void *, void **); PF(int, (WINAPI *gc))(void *, void **);
    if (!m) return 0;
    st = GET(m, "GdiplusStartup"); mk = GET(m, "GdipCreateBitmapFromScan0"); gc = GET(m, "GdipGetImageGraphicsContext"); g_drawimg = GET(m, "GdipDrawImageRectRect"); g_flushg = GET(m, "GdipFlush");
    return !st(&tok, &in, NULL) && !mk(400, 400, 0, 0x26200A, NULL, &target) && !mk(200, 200, 0, 0x26200A, NULL, &g_img) && !gc(target, &g_gr);
}
/* CNG */
static BCRYPT_KEY_HANDLE g_ckey;
static BYTE *g_big; static volatile LONG g_done1;
#define BIGN (160u << 20)
static DWORD WINAPI big_encrypt(void *p) { ULONG n; UCHAR iv[16] = { 0 }; (void)p; SetEvent(g_in); BCryptEncrypt(g_ckey, g_big, BIGN, NULL, iv, 16, g_big, BIGN, &n, 0); InterlockedExchange(&g_done1, 1); return 0; }
static DWORD WINAPI small_encrypt(void *p) { ULONG n; UCHAR iv[16] = { 0 }; NTSTATUS s = BCryptEncrypt(g_ckey, p, 65536, NULL, iv, 16, p, 65536, &n, 0); InterlockedExchange(&g_done1, 2); return (DWORD)s; }

static LONG (*g_use)(void);
static volatile LONG g_uret;
static DWORD WINAPI user_thread(void *p) { (void)p; CoInitializeEx(NULL, COINIT_MULTITHREADED); g_uret = g_use(); return 1; }
static void grp_shared(int arg)
{
    static const char *const n[] = { "IStorage_over_ILockBytes", "IDWriteTextLayout.inline_object", "GDI+_Graphics.DrawImageAbort" };
    int i, end;
    (void)arg;
    g_in = CreateEventW(NULL, FALSE, FALSE, NULL);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (i = 0; i < 3; i++) for (end = 0; end < 2; end++) {
        HANDLE t, u;
        int ok, in;
        DWORD w;
        LONG before;
        if (!CASE("%s.%s", n[i], end ? "user_terminated_in_the_callback" : "user_still_in_the_callback")) continue;
        ok = i == 0 ? !StgCreateDocfileOnILockBytes(&g_lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &g_stg) : i == 1 ? make_layout() : make_graphics();
        if (!ok) { SKIPROW("setup"); NEXT_PROCESS(); }
        g_use = i == 0 ? use_storage : i == 1 ? use_layout : use_graphics;
        before = i == 1 ? 1 : g_use();     /* a layout asks its inline object only once */
        ResetEvent(g_in);
        g_block = 1;
        t = CreateThread(NULL, 0, user_thread, NULL, 0, NULL);
        in = !WaitForSingleObject(g_in, 3000);
        if (end) { TerminateThread(t, 1); WaitForSingleObject(t, 2000); }
        g_block = 0;
        g_uret = -1;
        u = CreateThread(NULL, 0, user_thread, NULL, 0, NULL);
        w = WaitForSingleObject(u, 2500);
        g_ret = g_uret;
        g_exc = 0;
        ROWST("before=%08lX first_user_was_in_the_callback=%d; the next user on another thread=%s", before, in, w ? "does_not_come_back_within_2.5_s" : "returns");
        NEXT_PROCESS();
    }
    for (end = 0; end < 3; end++) {
        BCRYPT_ALG_HANDLE a;
        BYTE sec[16] = { 1 }, *own;
        HANDLE t, u;
        LARGE_INTEGER f, t0, t1;
        DWORD w, w2, i2, changed = 0;
        if (!CASE("BCryptEncrypt.same_key.round_%d", end)) continue;
        g_done1 = 0;
        BCryptOpenAlgorithmProvider(&a, L"AES", NULL, 0);
        BCryptGenerateSymmetricKey(a, &g_ckey, NULL, 0, sec, 16, 0);
        g_big = VirtualAlloc(NULL, BIGN, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        own = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!g_big || !own) { SKIPROW("memory"); continue; }
        t = CreateThread(NULL, 0, big_encrypt, NULL, 0, NULL);
        WaitForSingleObject(g_in, 3000); Sleep(15); SuspendThread(t); { CONTEXT c; c.ContextFlags = CONTEXT_CONTROL; GetThreadContext(t, &c); }
        w = (DWORD)g_done1;     /* 1: the big call was over already */
        u = CreateThread(NULL, 0, small_encrypt, own, 0, NULL);
        w2 = WaitForSingleObject(u, 500);
        QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0);
        CALL(TerminateThread(u, 1)); QUIET(WaitForSingleObject(u, 3000));
        QueryPerformanceCounter(&t1);
        memset(own, 0x55, 65536);
        ResumeThread(t); WaitForSingleObject(t, 5000); Sleep(100);
        for (i2 = 0; i2 < 65536; i2++) if (own[i2] != 0x55) changed++;
        ROW("first_call_still_running=%d the_second_call_on_the_same_key=%s ended_within_100ms=%d buffer_changed_afterwards=%d", w != 1, w2 ? "waits" : "returns_at_once", (t1.QuadPart - t0.QuadPart) * 10 < f.QuadPart, changed != 0);
        CloseHandle(t); CloseHandle(u); BCryptDestroyKey(g_ckey); BCryptCloseAlgorithmProvider(a, 0); VirtualFree(g_big, 0, MEM_RELEASE); VirtualFree(own, 0, MEM_RELEASE);
    }
}

static const Group groups[] = {
    { "end_env", grp_env, 0, 0, 5000 },
    { "order", grp_order, 0, 0, 30000 },
    { "poll", grp_poll, 0, 0, 25000 },
    { "exiting", grp_exiting, 0, 0, 8000 },
    { "times", grp_times, 0, 0, 10000 },
    { "terminate", grp_terminate, 0, 0, 16000 },
    { "shared", grp_shared, 0, 0, 25000 },
};
int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "die")) return die_main(atoi(argv[2]));
    if (argc == 2 && !strcmp(argv[1], "spin")) return spin_main();
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440end");
}
