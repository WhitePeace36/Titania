/* Fiber local storage, the PEB's module lists, waitable timers' completion routines, waits on handles without
 * SYNCHRONIZE, the locks of the object layer after TerminateThread, the flags of every kind of open, and names with a
 * trailing backslash. The expectations are recorded rows of Windows 10.0.26100 (x64 and x86 alike): sweep114 timer.*,
 * sweep118 nosync.*, sweep130 fls.*, mount.*, pipedir.*, reparse.*. Three parts have none: the module lists ask what
 * GetModuleHandle says, the open flags ask what CreateFile of a plain file shows, the lock part looks at Titania's own
 * counters (TITANIA_TEST_HOOKS=1). No check depends on how long something takes. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <winternl.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        DWORD gle_ = GetLastError(); \
        printf("FAIL %s:%d: " #cond ": " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)gle_); \
        g_fail++; \
    } \
} while (0)
#define SEED 0x1234567u
#define NT(ret, name, args) ret (NTAPI *name) args = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), #name)

/* the exception a call raises, 0: none */
static void *g_jb[5];
static DWORD g_jb_tid;
static volatile DWORD g_exc;
static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() != g_jb_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_exc = ep->ExceptionRecord->ExceptionCode;
    __builtin_longjmp(g_jb, 1);
    return 0;
}
#define RAISES(call) ({ g_exc = 0; g_jb_tid = GetCurrentThreadId(); void *v_ = AddVectoredExceptionHandler(1, veh); \
                        if (!__builtin_setjmp(g_jb)) { call; } RemoveVectoredExceptionHandler(v_); g_exc; })

/* ---- fiber local storage ---- */
static DWORD g_idx, g_fiber_err;
static void *g_fiber_val, *g_main_fiber;
static void CALLBACK fresh_fiber(void *p)
{
    (void)p;
    SetLastError(SEED);
    g_fiber_val = FlsGetValue(g_idx);
    g_fiber_err = GetLastError();
    SwitchToFiber(g_main_fiber);
}
static __attribute__((noinline)) void test_fls(void)
{
    static const DWORD bad[] = { 0, 4080, 4095, 4096, 0xFFFFFFFF }, never[] = { 1234, 2047, 4079 };
    void *(WINAPI *get2)(DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "FlsGetValue2");
    NT(NTSTATUS, RtlFlsSetValue, (ULONG, void *));
    NT(NTSTATUS, RtlFlsGetValue, (ULONG, void **));
    for (int i = 0; i < 5; i++) {
        void *v = &v;
        SetLastError(SEED); CHECK(!FlsGetValue(bad[i]) && GetLastError() == 87, "%lu", bad[i]);
        SetLastError(SEED); CHECK(!FlsSetValue(bad[i], (void *)1) && GetLastError() == 87, "%lu", bad[i]);
        SetLastError(SEED); CHECK(!FlsFree(bad[i]) && GetLastError() == 87, "%lu", bad[i]);
        SetLastError(SEED); if (get2) CHECK(!get2(bad[i]) && GetLastError() == SEED, "%lu", bad[i]);
        CHECK(RtlFlsSetValue(bad[i], (void *)1) == (NTSTATUS)0xC000000D && RtlFlsGetValue(bad[i], &v) == (NTSTATUS)0xC000000D, "%lu", bad[i]);
    }
    DWORD a = FlsAlloc(NULL);   /* this thread has a block; its values, 1234's chunk not yet */
    CHECK(a != FLS_OUT_OF_INDEXES && FlsSetValue(a, (void *)5), "alloc");
    for (int i = 0; i < 3; i++) {
        void *v = NULL;
        SetLastError(SEED); CHECK(!FlsGetValue(never[i]) && GetLastError() == 0, "%lu", never[i]);
        SetLastError(SEED); CHECK(FlsSetValue(never[i], (void *)0x1234) && GetLastError() == SEED, "%lu", never[i]);
        SetLastError(SEED); CHECK(FlsGetValue(never[i]) == (void *)0x1234 && GetLastError() == 0, "%lu", never[i]);
        if (get2) CHECK(get2(never[i]) == (void *)0x1234, "%lu", never[i]);
        CHECK(!RtlFlsGetValue(never[i], &v) && v == (void *)0x1234 && !RtlFlsSetValue(never[i], NULL) && !FlsGetValue(never[i]), "%lu", never[i]);
        SetLastError(SEED); CHECK(!FlsFree(never[i]) && GetLastError() == 87, "%lu", never[i]);
    }
    CHECK(FlsGetValue(a) == (void *)5, "%p", FlsGetValue(a));
    CHECK(FlsFree(a), "free");
    SetLastError(SEED); CHECK(!FlsGetValue(a) && GetLastError() == 0, "freed");
    SetLastError(SEED); CHECK(FlsSetValue(a, (void *)6) && GetLastError() == SEED, "freed");
    SetLastError(SEED); CHECK(!FlsFree(a) && GetLastError() == 87, "freed twice");
    CHECK(FlsAlloc(NULL) == a && FlsGetValue(a) == (void *)6, "allocated again: the value set in between %p", FlsGetValue(a));
    g_idx = a;
    g_main_fiber = ConvertThreadToFiber(NULL);
    void *f = CreateFiber(0, fresh_fiber, NULL);
    SwitchToFiber(f);
    CHECK(!g_fiber_val && g_fiber_err == 87, "a fresh fiber: %p, %lu", g_fiber_val, g_fiber_err);
    DeleteFiber(f);
    ConvertFiberToThread();
    FlsFree(a);
}

/* ---- the PEB's module lists ---- */
typedef struct { ULONG Length; BYTE Initialized; HANDLE SsHandle; LIST_ENTRY list[3]; } LdrData;   /* load, memory, initialization order */
typedef struct { LIST_ENTRY links[3]; void *DllBase, *EntryPoint; ULONG SizeOfImage; UNICODE_STRING Full, Base; ULONG Flags; USHORT LoadCount, Tls; LIST_ENTRY Hash; } LdrEntry;
static LdrData *ldr(void) { return *(LdrData **)((BYTE *)NtCurrentTeb()->ProcessEnvironmentBlock + (sizeof(void *) == 8 ? 0x18 : 0x0C)); }
/* place of base in list k from the end (1: the last), 0: not in it; -1: the list does not close */
static int place(void *base, int k)
{
    LIST_ENTRY *head = &ldr()->list[k], *e = head->Blink;
    for (int n = 1; n < 4096; n++, e = e->Blink) {
        if (e == head) return 0;
        if (((LdrEntry *)(e - k))->DllBase == base) return n;
    }
    return -1;
}
static LdrEntry *entry_of(void *base)
{
    for (LIST_ENTRY *e = ldr()->list[0].Flink; e != &ldr()->list[0]; e = e->Flink) if (((LdrEntry *)e)->DllBase == base) return (LdrEntry *)e;
    return NULL;
}
/* is base in the tree of BaseAddressIndexNode? */
static int in_address_tree(void *base)
{
    typedef struct node { struct node *kid[2]; ULONG_PTR parent; } node;
    const size_t off = sizeof(void *) == 8 ? 0xC8 : 0x68;
    node *n = (node *)((BYTE *)entry_of(GetModuleHandleA("ntdll.dll")) + off);
    while (n->parent & ~(ULONG_PTR)3) n = (node *)(n->parent & ~(ULONG_PTR)3);
    while (n) {
        void *b = ((LdrEntry *)((BYTE *)n - off))->DllBase;
        if (b == base) return 1;
        n = n->kid[(BYTE *)base > (BYTE *)b];
    }
    return 0;
}
static volatile LONG g_stop, g_walks, g_broken;
static DWORD WINAPI walker(void *p)
{
    int k = (int)(INT_PTR)p;
    while (!g_stop) {
        LIST_ENTRY *head = &ldr()->list[k], *e = head->Flink;
        int n = 0;
        while (e != head && e && n < 4096) { if (!((LdrEntry *)(e - k))->DllBase) break; e = e->Flink; n++; }
        if (e != head) { InterlockedIncrement(&g_broken); break; }
        InterlockedIncrement(&g_walks);
    }
    return 0;
}
static int in_snapshots(void *base)
{
    static HMODULE m[1024];
    DWORD n = 0;
    int found = 0;
    if (K32EnumProcessModules(GetCurrentProcess(), m, sizeof m, &n)) for (DWORD i = 0; i < n / sizeof *m; i++) if (m[i] == base) found |= 1;
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
    MODULEENTRY32W me = { sizeof me };
    for (BOOL ok = Module32FirstW(s, &me); ok; ok = Module32NextW(s, &me)) if (me.modBaseAddr == base) found |= 2;
    CloseHandle(s);
    return found;
}
static __attribute__((noinline)) void test_module_lists(void)
{
    static const char *const dlls[] = { "msimg32.dll", "winusb.dll" };
    HMODULE h[2];
    for (int i = 0; i < 2; i++) { CHECK(!GetModuleHandleA(dlls[i]), "%s is loaded", dlls[i]); h[i] = LoadLibraryA(dlls[i]); CHECK(h[i] != NULL, "%s", dlls[i]); }
    if (!h[0] || !h[1]) return;
    LdrEntry *e = entry_of(h[0]), *e1 = entry_of(h[1]);
    CHECK(e && e1, "%p %p", e, e1);
    for (int k = 0; k < 3; k++) CHECK(place(h[0], k) > place(h[1], k) && place(h[1], k) > 0, "list %d: %d, %d", k, place(h[0], k), place(h[1], k));
    CHECK(in_snapshots(h[0]) == 3, "%d", in_snapshots(h[0]));
    CHECK(in_address_tree(h[0]) && in_address_tree(h[1]), "the address index tree");
    LIST_ENTRY *hash = e ? e->Hash.Blink : NULL;
    CHECK(FreeLibrary(h[0]) && !GetModuleHandleA(dlls[0]), "free");
    for (int k = 0; k < 3; k++) CHECK(place(h[0], k) == 0 && place(h[1], k) > 0, "list %d after the free: %d, %d", k, place(h[0], k), place(h[1], k));
    if (hash) for (LIST_ENTRY *x = hash->Flink, *first = hash; x != first; x = x->Flink) CHECK(x != &e->Hash, "still on its hash chain");
    CHECK(in_snapshots(h[0]) == 0, "%d", in_snapshots(h[0]));
    CHECK(!in_address_tree(h[0]) && in_address_tree(h[1]), "the address index tree after the free");
    HMODULE again = LoadLibraryA(dlls[0]);   /* loaded anew: at the end */
    CHECK(again != NULL, "%s again", dlls[0]);
    for (int k = 0; k < 3; k++) CHECK(place(again, k) > 0 && place(again, k) < place(h[1], k), "list %d after the load: %d, %d", k, place(again, k), place(h[1], k));
    if ((e = entry_of(again))) CHECK(e->Hash.Flink->Blink == &e->Hash && e->Hash.Blink->Flink == &e->Hash, "its hash chain");
    CHECK(in_snapshots(again) == 3, "%d", in_snapshots(again));
    CHECK(in_address_tree(again) && in_address_tree(h[1]), "the address index tree after the load");
    /* other threads walk the lists meanwhile */
    HANDLE t[3];
    for (int k = 0; k < 3; k++) t[k] = CreateThread(NULL, 0, walker, (void *)(INT_PTR)k, 0, NULL);
    for (int i = 0; i < 3000 || (g_walks < 100 && !g_broken); i++) { FreeLibrary(again); again = LoadLibraryA(dlls[0]); }
    g_stop = 1;
    WaitForMultipleObjects(3, t, TRUE, INFINITE);
    for (int k = 0; k < 3; k++) CloseHandle(t[k]);
    CHECK(!g_broken, "a walk did not come back to the head");
    for (int k = 0; k < 3; k++) CHECK(place(again, k) > 0, "list %d", k);
    FreeLibrary(again);
    FreeLibrary(h[1]);
}

/* ---- waitable timers' completion routines (sweep114) ---- */
static volatile LONG g_calls, g_args;
static LONGLONG g_when[4];
static VOID CALLBACK timer_apc(void *arg, DWORD lo, DWORD hi)
{
    LONG n = g_calls++;
    if (n < 4) g_when[n] = ((LONGLONG)hi << 32) | lo;
    g_args = g_args * 10 + (LONG)(LONG_PTR)arg;
}
static LONGLONG now_ft(void) { FILETIME f; GetSystemTimePreciseAsFileTime(&f); return ((LONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime; }
static __attribute__((noinline)) void test_timers(void)
{
    NT(NTSTATUS, NtSetTimer, (HANDLE, LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *));
    NT(NTSTATUS, NtCancelTimer, (HANDLE, BOOLEAN *));
    NT(NTSTATUS, NtQueryTimer, (HANDLE, int, void *, ULONG, ULONG *));
    static const char *const cn[] = { "periodic", "due", "cancel", "set again, other argument", "set again, no routine", "close", "cancel, not due", "manual reset", "set again, far", "periodic, cancel", "two timers" };
    for (int nt = 0; nt < 2; nt++) for (int c = 0; c < 11; c++) {
        LARGE_INTEGER due = { .QuadPart = c == 6 ? -36000000000ll : -50000 }, far_ = { .QuadPart = -36000000000ll };
        LONG period = c == 0 || c == 9 ? 5 : 0;
        BOOLEAN prev = 0x55, state = 0x55;
        HANDLE t = CreateWaitableTimerW(NULL, c == 7, NULL), t2 = NULL;
        LONGLONG first_seen = 0;
        g_calls = 0; g_args = 0;
#define SET(h, d, fn, a, p) (nt ? !NtSetTimer(h, d, (void *)(fn), (void *)(a), FALSE, p, &prev) : SetWaitableTimer(h, d, p, fn, (void *)(a), FALSE))
#define DUE(h) do { struct { LARGE_INTEGER left; BOOLEAN on; } q = { 0 }; while (!q.on) { Sleep(5); NtQueryTimer(h, 0, &q, sizeof q, NULL); } } while (0)
        CHECK(SET(t, &due, timer_apc, 1, period) && (!nt || prev == 0), "%s: %d", cn[c], prev);
        if (c == 10) { t2 = CreateWaitableTimerW(NULL, FALSE, NULL); CHECK(SET(t2, &due, timer_apc, 2, 0), "%s", cn[c]); DUE(t2); }
        if (c != 6) DUE(t);   /* expired; not alertable */
        if (period) { WaitForSingleObject(t, INFINITE); first_seen = now_ft(); WaitForSingleObject(t, INFINITE); DUE(t); }   /* at least three times */
        if (c == 2 || c == 6 || c == 9) CHECK(nt ? !NtCancelTimer(t, &state) && state == (c == 2) : CancelWaitableTimer(t), "%d %s: state %d", nt, cn[c], state);
        if (c == 3) CHECK(SET(t, &due, timer_apc, 7, 0) && (!nt || prev == 1), "%s: %d", cn[c], prev);
        if (c == 4) CHECK(SET(t, &far_, (PTIMERAPCROUTINE)NULL, 0, 0) && (!nt || prev == 1), "%s: %d", cn[c], prev);
        if (c == 8) CHECK(SET(t, &far_, timer_apc, 8, 0) && (!nt || prev == 1), "%s: %d", cn[c], prev);
        if (c == 5) { CHECK(CloseHandle(t), "%s", cn[c]); t = NULL; }
        int want = c == 10 ? 2 : c == 0 || c == 1 || c == 5 || c == 7;
        if (c != 3) {   /* (3 can be due again by now) */
            DWORD w = SleepEx(0, TRUE);
            CHECK(g_calls == want && w == (want ? WAIT_IO_COMPLETION : 0), "%d %s: %ld calls, %lx", nt, cn[c], g_calls, w);
        }
        if (c == 0) CHECK(g_when[0] <= first_seen, "%d periodic: the time of the first expiry", nt);
        if (c == 0) CHECK(SleepEx(INFINITE, TRUE) == WAIT_IO_COMPLETION && g_calls == 2 && g_when[1] > g_when[0], "%d periodic: the next one, %ld", nt, g_calls);
        if (c == 3) CHECK(SleepEx(INFINITE, TRUE) == WAIT_IO_COMPLETION && g_calls == 1 && g_args == 7, "%d %s: %ld calls, argument %ld", nt, cn[c], g_calls, g_args);
        if (t) { CancelWaitableTimer(t); CloseHandle(t); }
        if (t2) CloseHandle(t2);
        LONG n = g_calls;
        SleepEx(0, TRUE);
        CHECK(g_calls == n, "%d %s: a routine after the cancel", nt, cn[c]);
    }
}
/* the same from every side at once: a timer's routine runs on one thread while others set, cancel and close the timer */
static HANDLE g_t[8];
static DWORD WINAPI timer_storm(void *p)
{
    unsigned r = (unsigned)(UINT_PTR)p * 7919 + 1;
    for (int i = 0; i < 6000; i++) {
        r = r * 1103515245 + 12345;
        unsigned k = r >> 16 & 7, op = r >> 20 & 7;
        LARGE_INTEGER due = { .QuadPart = -(LONGLONG)(r >> 24 & 63) * 10 };
        HANDLE t = g_t[k];
        if (op < 4) SetWaitableTimer(t, &due, op == 0, op == 3 ? NULL : timer_apc, NULL, FALSE);
        else if (op == 4) CancelWaitableTimer(t);
        else if (op == 5) { if ((t = InterlockedExchangePointer(&g_t[k], CreateWaitableTimerW(NULL, FALSE, NULL)))) CloseHandle(t); }
        else SleepEx(0, TRUE);
    }
    return 0;   /* with routines queued */
}
/* one wait completion packet fired and cancelled from three threads: a cancel sleeps until a firing is over, and must not
 * miss that when the next one starts at once (it would hang here) */
static HANDLE g_wcp, g_wcp_ev, g_wcp_port;
static DWORD WINAPI wcp_storm(void *p)
{
    NT(NTSTATUS, NtAssociateWaitCompletionPacket, (HANDLE, HANDLE, HANDLE, void *, void *, NTSTATUS, ULONG_PTR, BOOLEAN *));
    NT(NTSTATUS, NtCancelWaitCompletionPacket, (HANDLE, BOOLEAN));
    for (int i = 0; i < 20000; i++) {
        BOOLEAN now;
        if (!p) { NtAssociateWaitCompletionPacket(g_wcp, g_wcp_port, g_wcp_ev, NULL, NULL, 0, 0, &now); SetEvent(g_wcp_ev); }
        else NtCancelWaitCompletionPacket(g_wcp, TRUE);
    }
    return 0;
}
static __attribute__((noinline)) void test_storms(void)
{
    NT(NTSTATUS, NtCreateWaitCompletionPacket, (HANDLE *, ACCESS_MASK, void *));
    NT(NTSTATUS, NtCancelWaitCompletionPacket, (HANDLE, BOOLEAN));
    HANDLE t[4];
    for (int k = 0; k < 8; k++) g_t[k] = CreateWaitableTimerW(NULL, FALSE, NULL);
    for (int i = 0; i < 4; i++) t[i] = CreateThread(NULL, 0, timer_storm, (void *)(UINT_PTR)i, 0, NULL);
    WaitForMultipleObjects(4, t, TRUE, INFINITE);
    for (int i = 0; i < 4; i++) CloseHandle(t[i]);
    for (int k = 0; k < 8; k++) CloseHandle(g_t[k]);
    g_wcp_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_wcp_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(!NtCreateWaitCompletionPacket(&g_wcp, 1, NULL), "packet");
    for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, wcp_storm, (void *)(UINT_PTR)i, 0, NULL);
    WaitForMultipleObjects(3, t, TRUE, INFINITE);
    for (int i = 0; i < 3; i++) CloseHandle(t[i]);
    NtCancelWaitCompletionPacket(g_wcp, TRUE);
    CHECK(NtCancelWaitCompletionPacket(g_wcp, TRUE) == (NTSTATUS)0xC0000120, "nothing left to cancel");
    CloseHandle(g_wcp); CloseHandle(g_wcp_port); CloseHandle(g_wcp_ev);
}

/* ---- waits on handles that cannot be waited for (sweep118) ---- */
static volatile LONG g_wait_calls, g_wait_result;
static VOID CALLBACK wait_cb(PTP_CALLBACK_INSTANCE i, PVOID c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)w; g_wait_result = (LONG)r; InterlockedIncrement(&g_wait_calls); SetEvent(c); }
static VOID CALLBACK reg_cb(PVOID c, BOOLEAN timeout) { g_wait_result = timeout; InterlockedIncrement(&g_wait_calls); SetEvent(c); }
static __attribute__((noinline)) void test_nosync(void)
{
    static const char *const hn[] = { "modify only", "process, query only", "file, write only", "closed", "null", "pseudo", "all" };
    HANDLE self = GetCurrentProcess(), ev = CreateEventW(NULL, TRUE, TRUE, NULL), done = CreateEventW(NULL, FALSE, FALSE, NULL);
    BOOL (WINAPI *set_ex)(PTP_WAIT, HANDLE, PFILETIME, PVOID) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetThreadpoolWaitEx");
    for (int h = 0; h < 7; h++) {
        HANDLE x = NULL, f = NULL, reg = NULL;
        FILETIME soon = { (DWORD)-10000, 0xFFFFFFFF };
        if (h == 0) DuplicateHandle(self, ev, self, &x, EVENT_MODIFY_STATE, FALSE, 0);
        if (h == 1) x = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        if (h == 2) {
            f = CreateFileW(L"nosync.bin", GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
            DuplicateHandle(self, f, self, &x, FILE_WRITE_DATA, FALSE, 0);
        }
        if (h == 3) x = (HANDLE)(ULONG_PTR)0x7ffc;
        if (h == 5) x = self;
        if (h == 6) x = ev;
        CHECK(x || h == 4, "%s", hn[h]);
        for (int in = 0; in < 2; in++) {
            BOOL ok = 5;
            g_wait_calls = 0;
            SetLastError(SEED);
            DWORD exc = RAISES(ok = RegisterWaitForSingleObject(&reg, x, reg_cb, done, 10, WT_EXECUTEONLYONCE | (in ? WT_EXECUTEINWAITTHREAD : 0)));
            DWORD e = GetLastError();
            if (h < 4) CHECK(exc == 0xC000070A, "%s: %lx", hn[h], exc);
            else if (h < 6) CHECK(!exc && ok == FALSE && e == 87, "%s: %lx %d %lu", hn[h], exc, ok, e);
            else { CHECK(!exc && ok == TRUE && WaitForSingleObject(done, INFINITE) == 0 && g_wait_result == FALSE, "%s: %lx %d", hn[h], exc, ok); UnregisterWaitEx(reg, INVALID_HANDLE_VALUE); }
            PTP_WAIT w = CreateThreadpoolWait(wait_cb, done, NULL);
            exc = RAISES(in ? (void)(ok = set_ex(w, x, &soon, NULL)) : SetThreadpoolWait(w, x, &soon));
            if (h < 4) { CHECK(exc == 0xC000070A, "%s: %lx", hn[h], exc); continue; }   /* (Windows blocks in WaitForThreadpoolWaitCallbacks then) */
            CHECK(!exc && (!in || !ok), "%s: %lx", hn[h], exc);
            if (h > 4) CHECK(WaitForSingleObject(done, INFINITE) == 0 && (h != 5 || g_wait_result == WAIT_TIMEOUT), "%s: %lx", hn[h], g_wait_result);
            WaitForThreadpoolWaitCallbacks(w, FALSE);
            CloseThreadpoolWait(w);
        }
        CHECK(WaitForSingleObject(done, 0) == WAIT_TIMEOUT, "%s: a callback more", hn[h]);
        if (h < 3) CloseHandle(x);
        if (f) CloseHandle(f);
    }
    CloseHandle(ev);
    CloseHandle(done);
}

/* ---- the counters of sleepers in the object layer's locks ---- */
static HANDLE g_ev, g_port;
static DWORD WINAPI hammer(void *p)
{
    (void)p;
    for (;;) {
        DWORD n; ULONG_PTR k; OVERLAPPED *o; HANDLE d;
        SetEvent(g_ev);
        ResetEvent(g_ev);
        PostQueuedCompletionStatus(g_port, 0, 0, NULL);
        GetQueuedCompletionStatus(g_port, &n, &k, &o, 0);
        if (DuplicateHandle(GetCurrentProcess(), g_ev, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS)) CloseHandle(d);
    }
}
static __attribute__((noinline)) void test_terminated_sleepers(void)
{
    int (WINAPI *sleepers)(HANDLE) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestWaitQueued");
    g_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!sleepers || sleepers(g_ev) < 0) { printf("note: no test hooks, the lock part looks at nothing\n"); CloseHandle(g_ev); return; }
    g_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    for (int round = 0; round < 40; round++) {
        HANDLE t[12];
        for (int i = 0; i < 12; i++) t[i] = CreateThread(NULL, 65536, hammer, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        Sleep(5);
        for (int i = 0; i < 12; i++) TerminateThread(t[i], 0);
        WaitForMultipleObjects(12, t, TRUE, INFINITE);
        for (int i = 0; i < 12; i++) CloseHandle(t[i]);
    }
    CHECK(sleepers(g_ev) == 0, "%d threads that have ended still count as sleeping for the event's locks", sleepers(g_ev));
    CHECK(sleepers(g_port) == 0, "%d for the port's", sleepers(g_port));
    CHECK(SetEvent(g_ev) && WaitForSingleObject(g_ev, 0) == 0 && PostQueuedCompletionStatus(g_port, 0, 0, NULL), "they work");
    CloseHandle(g_ev);
    CloseHandle(g_port);
}

/* ---- the flags of an open, whatever is opened and however ---- */
static ULONG mode_of(HANDLE h)
{
    NT(NTSTATUS, NtQueryInformationFile, (HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int));
    IO_STATUS_BLOCK io;
    ULONG m = 0xDEAD;
    NtQueryInformationFile(h, &io, &m, sizeof m, 16 /* FileModeInformation */);
    return m;
}
static __attribute__((noinline)) void test_open_flags(const char *exe)
{
    static const WCHAR *const names[] = { L"of_file", L"of_dir", L"of_link" };
    static const char *const how[] = { "CreateFile", "OpenFileById", "ReOpenFile" };
    const DWORD all = FILE_FLAG_WRITE_THROUGH | FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN;
    CloseHandle(CreateFileW(names[0], GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL));
    CreateDirectoryW(names[1], NULL);
    CHECK(CreateSymbolicLinkW(names[2], names[0], SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE), "link");
    HANDLE vol = CreateFileW(L".", FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    for (int i = 0; i < 3; i++) for (int w = 0; w < 3; w++) for (int ov = 0; ov < 2; ov++) {
        DWORD base = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, fl = all | (ov ? FILE_FLAG_OVERLAPPED : 0);
        HANDLE h, p = CreateFileW(names[i], GENERIC_READ, 7, NULL, OPEN_EXISTING, base, NULL);
        CHECK(p != INVALID_HANDLE_VALUE && mode_of(p) == 0x20, "%d: %lx", i, mode_of(p));
        if (w == 0) h = CreateFileW(names[i], GENERIC_READ, 7, NULL, OPEN_EXISTING, base | fl, NULL);
        else if (w == 1) {
            FILE_ID_DESCRIPTOR d = { sizeof d, FileIdType, { { 0 } } };
            BY_HANDLE_FILE_INFORMATION fi;
            CHECK(GetFileInformationByHandle(p, &fi), "%d", i);
            d.FileId.LowPart = fi.nFileIndexLow; d.FileId.HighPart = (LONG)fi.nFileIndexHigh;
            h = OpenFileById(vol, &d, GENERIC_READ, 7, NULL, base | fl);
        } else if (i == 0) h = ReOpenFile(p, GENERIC_READ, 7, fl);
        else { CloseHandle(p); continue; }
        CHECK(h != INVALID_HANDLE_VALUE && mode_of(h) == (ov ? 0x0Eu : 0x2Eu), "%s of %d, overlapped %d: mode %lx", how[w], i, ov, mode_of(h));
        HANDLE port = CreateIoCompletionPort(h, NULL, 1, 0);
        CHECK(!port == !ov, "%s of %d, overlapped %d: a completion port", how[w], i, ov);
        if (port) CloseHandle(port);
        if (!w && !ov) {   /* the handle in a child */
            char cmd[MAX_PATH + 40];
            STARTUPINFOA si = { sizeof si };
            PROCESS_INFORMATION pi;
            DWORD code = 0;
            SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
            snprintf(cmd, sizeof cmd, "\"%s\" mode %llu", exe, (unsigned long long)(UINT_PTR)h);
            if (CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
                WaitForSingleObject(pi.hProcess, INFINITE);
                GetExitCodeProcess(pi.hProcess, &code);
                CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            }
            CHECK(code == 0x2E, "%d in a child: mode %lx", i, code);
        }
        CloseHandle(h);
        CloseHandle(p);
    }
    CloseHandle(vol);
    DeleteFileW(names[2]); RemoveDirectoryW(names[1]); DeleteFileW(names[0]);
}

/* ---- names with a trailing backslash, junctions, the pipe device (sweep130) ---- */
static BOOL junction(const WCHAR *link, const WCHAR *prefix, const WCHAR *target)
{
    BYTE b[1200] = { 0 };
    WCHAR *s = (WCHAR *)(b + 16);
    DWORD n;
    if (!CreateDirectoryW(link, NULL)) return FALSE;
    HANDLE h = CreateFileW(link, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    WORD sl = (WORD)(2 * swprintf(s, 256, L"%ls%ls", prefix, target)), pl = (WORD)(2 * swprintf(s + sl / 2 + 1, 256, L"%ls", target)), w[6] = { (WORD)(12 + sl + pl), 0, 0, sl, (WORD)(sl + 2), pl };
    *(DWORD *)b = IO_REPARSE_TAG_MOUNT_POINT;
    memcpy(b + 4, w, sizeof w);
    BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, b, 8 + w[0], NULL, 0, &n, NULL);
    CloseHandle(h);
    return ok;
}
static __attribute__((noinline)) void test_backslash(void)
{
    static const WCHAR *const n[] = { L"bs_dangling", L"bs_flink", L"bs_dlink", L"bs_junc", L"bs_file", L"bs_missing" };
    /* error with and without the backslash; flags: both, BACKUP_SEMANTICS, OPEN_REPARSE_POINT, both with GENERIC_READ */
    static const DWORD want[6][4][2] = {
        { { 0, 267 }, { 2, 267 }, { 0, 267 }, { 0, 267 } }, { { 0, 267 }, { 0, 267 }, { 0, 267 }, { 0, 267 } }, { { 0, 0 }, { 0, 0 }, { 5, 3 }, { 0, 0 } },
        { { 0, 0 }, { 2, 2 }, { 5, 3 }, { 0, 0 } }, { { 0, 267 }, { 0, 267 }, { 0, 267 }, { 0, 267 } }, { { 2, 2 }, { 2, 2 }, { 2, 2 }, { 2, 2 } } };
    static const struct { const WCHAR *prefix; BOOL works; } jt[] = { { L"\\??\\", TRUE }, { L"\\\\?\\", FALSE }, { L"\\\\.\\", FALSE }, { L"", FALSE }, { L"\\DosDevices\\", TRUE } };
    WCHAR cwd[MAX_PATH], p[MAX_PATH + 40];
    GetCurrentDirectoryW(MAX_PATH, cwd);
    CloseHandle(CreateFileW(n[4], GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL));
    CreateDirectoryW(L"bs_dir", NULL);
    CreateSymbolicLinkW(n[0], L"no_such_file", 2); CreateSymbolicLinkW(n[1], n[4], 2); CreateSymbolicLinkW(n[2], L"bs_dir", 3);
    swprintf(p, MAX_PATH + 40, L"%ls\\no_such_dir", cwd);
    CHECK(junction(n[3], L"\\??\\", p), "junction");
    for (int i = 0; i < 6; i++) for (int f = 0; f < 4; f++) for (int s = 0; s < 2; s++) {
        swprintf(p, MAX_PATH + 40, L"%ls%ls", n[i], s ? L"\\" : L"");
        HANDLE h = CreateFileW(p, f == 3 ? GENERIC_READ : 0, 0, NULL, OPEN_EXISTING, (f == 2 ? 0 : FILE_FLAG_BACKUP_SEMANTICS) | (f == 1 ? 0 : FILE_FLAG_OPEN_REPARSE_POINT), NULL);
        DWORD e = GetLastError();
        CHECK((h != INVALID_HANDLE_VALUE) == !want[i][f][s] && e == want[i][f][s], "%ls, flags %d: %lu, not %lu", p, f, e, want[i][f][s]);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    for (int i = 0; i < 5; i++) for (int s = 0; s < 2; s++) {
        WIN32_FIND_DATAW fd;
        CHECK(junction(L"bs_j", jt[i].prefix, s ? L"C:\\Windows" : L"C:\\") && GetFileAttributesW(L"bs_j") == 0x410, "%ls", jt[i].prefix);
        HANDLE h = FindFirstFileW(L"bs_j\\*", &fd);
        CHECK(jt[i].works ? h != INVALID_HANDLE_VALUE : h == INVALID_HANDLE_VALUE && GetLastError() == 123, "%ls, %d: %p", jt[i].prefix, s, h);
        if (h != INVALID_HANDLE_VALUE) FindClose(h);
        CHECK(RemoveDirectoryW(L"bs_j"), "%ls", jt[i].prefix);
    }
    for (int s = 0; s < 2; s++) {   /* the pipe directory and, without the backslash, the device */
        BYTE *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        BY_HANDLE_FILE_INFORMATION fi;
        BOOL ok = 5;
        HANDLE h = CreateFileW(s ? L"\\\\.\\pipe\\" : L"\\\\.\\pipe", GENERIC_READ, 3, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "%d", s);
        SetLastError(SEED);
        ok = GetFileInformationByHandle(h, &fi);
        CHECK(ok == s && GetLastError() == (s ? SEED : 87), "%d: %d", s, ok);
        DWORD exc = RAISES(ok = GetFileInformationByHandle(h, (void *)ro));
        CHECK(s ? exc == 0xC0000005 : !exc && !ok, "%d: %lx", s, exc);
        CloseHandle(h);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    DeleteFileW(n[0]); DeleteFileW(n[1]); RemoveDirectoryW(n[2]); RemoveDirectoryW(n[3]); DeleteFileW(n[4]); RemoveDirectoryW(L"bs_dir");
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "mode")) ExitProcess(mode_of((HANDLE)(UINT_PTR)strtoull(argv[2], NULL, 10)));
    const char *only = argc > 1 ? argv[1] : "";
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    SetCurrentDirectoryW(tmp);
#define PART(n, call) do { if (!*only || !strcmp(only, n)) { int f_ = g_fail; call; printf("%s: %s\n", n, g_fail == f_ ? "ok" : "failed"); fflush(stdout); } } while (0)
    PART("fls", test_fls());
    PART("lists", test_module_lists());
    PART("timers", test_timers());
    PART("storms", test_storms());
    PART("nosync", test_nosync());
    PART("sleepers", test_terminated_sleepers());
    PART("flags", test_open_flags(argv[0]));
    PART("backslash", test_backslash());
    if (g_fail) { printf("TEST_KERNEL_LOADER_1440 FAIL (%d)\n", g_fail); return 1; }
    printf("TEST_KERNEL_LOADER_1440 OK\n");
    return 0;
}
