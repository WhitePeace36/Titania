/*
 * The end of a thread pool object that several threads hold (S14-1, src/threadpool.cpp).
 *
 *  - order, run with TITANIA_TEST_HOOKS=1 TITANIA_TEST_TP_REAP=1, which holds the threads at the places that matter:
 *    work, timer, wait, I/O: a callback closes its own object while another thread is on its way into WaitForThreadpool*Callbacks.
 *      Bug: both freed it. The late one hit the next object at the same address: its callback never came.
 *    pool: the same with fCancelPendingCallbacks and the last object of a closed private pool. Bug: the pool was freed while the
 *      waiting thread was about to lock it.
 *    cancel: CancelThreadpoolIo with nothing started, on its way when another thread closes the object. Bug: freed twice.
 *  - storm, without the hook: threads that submit, wait and close at once, every callback has to come.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); InterlockedIncrement(&fails); } } while (0)
static const char *const names[] = { "work", "timer", "wait", "io" };
enum { WORK, TIMER, WAIT, IO, KINDS };

typedef struct { int kind; void *obj; HANDLE called, sig, file; BOOL closes; DWORD wait_ms; OVERLAPPED ov; } item;   /* closes: in its callback */
static void close_obj(item *t, void *obj)
{
    switch (t->kind) {
    case WORK: CloseThreadpoolWork(obj); break;
    case TIMER: CloseThreadpoolTimer(obj); break;
    case WAIT: CloseThreadpoolWait(obj); break;
    default: CloseThreadpoolIo(obj);
    }
}
static void called(item *t, void *obj)
{
    BOOL closes = t->closes;
    DWORD ms = t->wait_ms;
    item own = *t;   /* (the thread goes on after the event) */
    SetEvent(t->called);
    if (!closes) return;
    if (ms) Sleep(ms);
    close_obj(&own, obj);
}
static void CALLBACK on_work(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; called(c, w); }
static void CALLBACK on_timer(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t) { (void)i; called(c, t); }
static void CALLBACK on_wait(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)r; called(c, w); }
static void CALLBACK on_io(PTP_CALLBACK_INSTANCE i, void *c, void *ov, ULONG e, ULONG_PTR n, PTP_IO io) { (void)i; (void)ov; (void)e; (void)n; called(c, io); }
static void create(item *t, int kind)
{
    t->kind = kind;
    if (!t->called) t->called = CreateEventW(NULL, FALSE, FALSE, NULL);
    switch (kind) {
    case WORK: t->obj = CreateThreadpoolWork(on_work, t, NULL); break;
    case TIMER: t->obj = CreateThreadpoolTimer(on_timer, t, NULL); break;
    case WAIT: t->obj = CreateThreadpoolWait(on_wait, t, NULL); if (!t->sig) t->sig = CreateEventW(NULL, FALSE, FALSE, NULL); break;
    default: {
        WCHAR dir[MAX_PATH], name[MAX_PATH];
        GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"tpc", 0, name);
        t->file = CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        t->obj = CreateThreadpoolIo(t->file, on_io, t, NULL);
    } }
    CHECK(t->obj, "%s: %lu", names[kind], GetLastError());
}
static void start(item *t)   /* one callback */
{
    FILETIME now = { 0, 0 };
    switch (t->kind) {
    case WORK: SubmitThreadpoolWork(t->obj); break;
    case TIMER: SetThreadpoolTimer(t->obj, &now, 0, 0); break;
    case WAIT: SetThreadpoolWait(t->obj, t->sig, NULL); SetEvent(t->sig); break;
    default:
        StartThreadpoolIo(t->obj);
        memset(&t->ov, 0, sizeof t->ov);
        CHECK(WriteFile(t->file, "x", 1, NULL, &t->ov) || GetLastError() == ERROR_IO_PENDING, "write: %lu", GetLastError());
    }
}
static void wait_for(int kind, void *obj, BOOL cancel)
{
    switch (kind) {
    case WORK: WaitForThreadpoolWorkCallbacks(obj, cancel); break;
    case TIMER: WaitForThreadpoolTimerCallbacks(obj, cancel); break;
    case WAIT: WaitForThreadpoolWaitCallbacks(obj, cancel); break;
    default: WaitForThreadpoolIoCallbacks(obj, cancel);
    }
}
static void works(item *t, const char *what, void *before)   /* t's callback comes */
{
    start(t);
    CHECK(WaitForSingleObject(t->called, 1000) == WAIT_OBJECT_0, "%s: the callback of the next object never came (object %p, the one before %p)", what, t->obj, before);
    wait_for(t->kind, t->obj, FALSE);
    close_obj(t, t->obj);
}
static void close_against_wait(int kind)
{
    item a = { 0 }, b = { 0 };
    void *first;
    a.closes = TRUE; a.wait_ms = 20;
    create(&a, kind);
    first = a.obj;
    start(&a);
    CHECK(WaitForSingleObject(a.called, 5000) == WAIT_OBJECT_0, "%s: first callback", names[kind]);
    wait_for(kind, first, FALSE);   /* sees the callback running, held for 100 ms; the callback's thread is held for 200 ms once it has decided to free the object */
    create(&b, kind);
    Sleep(200);
    works(&b, names[kind], first);
    if (a.file) CloseHandle(a.file);
    if (b.file) CloseHandle(b.file);
}

static HANDLE entered, go, worker;
static volatile LONG back;
static void CALLBACK closes_late(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w)
{
    (void)i; (void)c;
    worker = OpenThread(SYNCHRONIZE, FALSE, GetCurrentThreadId());
    SetEvent(entered);
    WaitForSingleObject(go, 5000);
    Sleep(20);
    CloseThreadpoolWork(w);
}
static DWORD WINAPI waits_cancelling(void *w)
{
    SetEvent(go);
    WaitForThreadpoolWorkCallbacks(w, TRUE);   /* holds the object; held for 500 ms before it takes the pool's lock */
    InterlockedExchange(&back, 1);
    return 0;
}
static void last_of_a_pool(void)
{
    TP_CALLBACK_ENVIRON env;
    PTP_POOL p = CreateThreadpool(NULL);
    PTP_WORK w;
    HANDLE t;
    entered = CreateEventW(NULL, FALSE, FALSE, NULL); go = CreateEventW(NULL, FALSE, FALSE, NULL);
    InitializeThreadpoolEnvironment(&env); SetThreadpoolCallbackPool(&env, p);
    w = CreateThreadpoolWork(closes_late, NULL, &env);
    SubmitThreadpoolWork(w);
    CHECK(WaitForSingleObject(entered, 5000) == WAIT_OBJECT_0, "callback");
    CloseThreadpool(p);   /* lives on for w */
    t = CreateThread(NULL, 0, waits_cancelling, w, 0, NULL);
    CHECK(WaitForSingleObject(worker, 5000) == WAIT_OBJECT_0, "the pool's thread ends");
    /* (looks at the pool without touching freed memory: a pool that is gone is an invalid parameter) */
    BOOL alive = SetThreadpoolThreadMinimum(p, 0);
    CHECK(!back, "too late: the wait has returned");
    CHECK(alive, "the pool is gone while a thread waits for its object");
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "the wait returns");
    CHECK(!SetThreadpoolThreadMinimum(p, 0), "the pool stays for good");
}

static void *shared;
static DWORD WINAPI cancels_later(void *u) { (void)u; Sleep(100); CancelThreadpoolIo(shared); return 0; }   /* held until 300 ms */
static DWORD WINAPI closes_between(void *u) { (void)u; Sleep(150); CloseThreadpoolIo(shared); return 0; }
static void cancel_against_close(void)
{
    item a = { 0 }, b = { 0 };
    HANDLE t[2];
    create(&a, IO);
    shared = a.obj;
    t[0] = CreateThread(NULL, 0, cancels_later, NULL, 0, NULL);
    t[1] = CreateThread(NULL, 0, closes_between, NULL, 0, NULL);
    CancelThreadpoolIo(shared);   /* held for 200 ms */
    create(&b, IO);
    CHECK(WaitForMultipleObjects(2, t, TRUE, 5000) == WAIT_OBJECT_0, "threads");
    /* bug: b was at the first one's address and freed by the late CancelThreadpoolIo: the next blocks lie in it */
    for (SIZE_T n = 96; n <= 768; n += 8) for (int i = 0; i < 4; i++) {
        BYTE *p = HeapAlloc(GetProcessHeap(), 0, n);
        if (p <= (BYTE *)b.obj && (BYTE *)b.obj < p + n) { CHECK(0, "the open object %p is free memory (the one before: %p)", b.obj, shared); n = 768; break; }
    }
    works(&b, "cancel", shared);
    CloseHandle(a.file); CloseHandle(b.file);
}

static DWORD t_end;
static volatile LONG rounds;
static DWORD WINAPI storm(void *seed)
{
    item t[KINDS] = { 0 };
    unsigned n = (unsigned)(ULONG_PTR)seed;
    while ((LONG)(GetTickCount() - t_end) < 0 && !fails) {
        int kind = n % 7 == 6 ? IO : n % 3;   /* (an I/O object needs a file of its own) */
        item *i = &t[kind];
        i->closes = n++ % 4 != 0;
        create(i, kind);
        void *obj = i->obj;
        start(i);
        if (!i->closes && kind == WORK) { start(i); wait_for(kind, obj, TRUE); wait_for(kind, obj, FALSE); }   /* a cancelled one may come or not */
        else CHECK(WaitForSingleObject(i->called, 5000) == WAIT_OBJECT_0, "round %u: the callback of a %s never came", n, names[kind]);
        wait_for(kind, obj, !i->closes && (n & 1));   /* (closed: the address can be another thread's object by now) */
        if (!i->closes) close_obj(i, obj);
        ResetEvent(i->called);
        if (kind == IO) CloseHandle(i->file);
        InterlockedIncrement(&rounds);
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(what, "order")) {
        for (int k = 0; k < KINDS; k++) close_against_wait(k);
        last_of_a_pool();
        cancel_against_close();
    } else if (!strcmp(what, "storm")) {
        HANDLE h[6];
        t_end = GetTickCount() + 1500;
        for (int i = 0; i < 6; i++) h[i] = CreateThread(NULL, 0, storm, (void *)(ULONG_PTR)(i * 5), 0, NULL);
        CHECK(WaitForMultipleObjects(6, h, TRUE, 10000) == WAIT_OBJECT_0, "a thread hangs");
        CHECK(rounds > 6, "%ld rounds", rounds);
        printf("%ld rounds\n", rounds);
    } else { printf("usage: test_pool_close_1440 order|storm\n"); return 2; }
    if (fails) { printf("TEST_POOL_CLOSE_1440 FAILED (%ld)\n", fails); return 1; }
    printf("TEST_POOL_CLOSE_1440 %s OK\n", what);
    return 0;
}
