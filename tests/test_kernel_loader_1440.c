/* Fiber local storage, the PEB's module lists, waitable timers' completion routines, waits on handles without
 * SYNCHRONIZE, the locks of the object layer after TerminateThread, the flags of every kind of open, names with a
 * trailing backslash, and interlocked lists whose entries another thread frees. The expectations are recorded rows of
 * Windows 10.0.26100 (x64 and x86 alike): sweep114 timer.*, sweep118 nosync.*, sweep130 fls.*, mount.*, pipedir.*,
 * reparse.*, sweep157 regwait.*, slist.*, slash.*, links.DeleteVolumeMountPointW.*. Parts without a recording: the module
 * lists ask what GetModuleHandle says, the open flags ask what CreateFile of a plain file shows, the lock parts look at
 * Titania's own counters (TITANIA_TEST_HOOKS=1). No check depends on how long something takes. */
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
#include "test_hooks.h"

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
static LONGLONG g_when[8];
static DWORD g_stays;   /* the first routine takes so long, ms */
static VOID CALLBACK timer_apc(void *arg, DWORD lo, DWORD hi)
{
    LONG n = g_calls++;
    if (n < 8) g_when[n] = ((LONGLONG)hi << 32) | lo;
    if (!n && g_stays) Sleep(g_stays);
    g_args = g_args * 10 + (LONG)(LONG_PTR)arg;
}
static LONGLONG now_ft(void) { FILETIME f; GetSystemTimePreciseAsFileTime(&f); return ((LONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime; }
static __attribute__((noinline)) void test_timers(void)
{
    NT(NTSTATUS, NtSetTimer, (HANDLE, LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *));
    NT(NTSTATUS, NtCancelTimer, (HANDLE, BOOLEAN *));
    NT(NTSTATUS, NtQueryTimer, (HANDLE, int, void *, ULONG, ULONG *));
    static const char *const cn[] = { "periodic", "due", "cancel", "set again, other argument", "set again, no routine", "close", "cancel, not due", "manual reset", "set again, far", "periodic, cancel", "two timers", "periodic, a slow routine" };
    for (int nt = 0; nt < 2; nt++) for (int c = 0; c < 12; c++) {
        LARGE_INTEGER due = { .QuadPart = c == 6 ? -36000000000ll : -50000 }, far_ = { .QuadPart = -36000000000ll };
        LONG period = c == 0 || c == 9 || c == 11 ? 5 : 0;
        BOOLEAN prev = 0x55, state = 0x55;
        HANDLE t = CreateWaitableTimerW(NULL, c == 7, NULL), t2 = NULL;
        LONGLONG first_seen = 0;
        g_calls = 0; g_args = 0; g_stays = c == 11 ? 40 : 0;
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
        int want = c == 10 ? 2 : c == 1 || c == 5 || c == 7;
        if (c == 0 || c == 11) {   /* one routine for all expiries so far. An expiry while it runs is delivered by the same SleepEx (POOL-4) */
            FILETIME s; GetSystemTimeAsFileTime(&s);
            const LONGLONG before = ((LONGLONG)s.dwHighDateTime << 32) | s.dwLowDateTime;
            const DWORD w = SleepEx(0, TRUE);
            const LONG n = g_calls;
            CHECK(n >= 1 && w == WAIT_IO_COMPLETION, "%d %s: %ld calls, %lx", nt, cn[c], n, w);
            for (LONG i = 1; i < n && i < 8; i++) CHECK(g_when[i] >= before && g_when[i] > g_when[i - 1], "%d %s: call %ld of %ld is for an expiry before the wait", nt, cn[c], i, n);
            CHECK(g_when[0] <= first_seen, "%d %s: the time of the first expiry", nt, cn[c]);
            CHECK(SleepEx(INFINITE, TRUE) == WAIT_IO_COMPLETION && g_calls > n && (n > 7 || g_when[n] > g_when[n - 1]), "%d %s: the next one, %ld after %ld", nt, cn[c], g_calls, n);
        } else if (c != 3) {   /* (3 can be due again by now) */
            DWORD w = SleepEx(0, TRUE);
            CHECK(g_calls == want && w == (want ? WAIT_IO_COMPLETION : 0), "%d %s: %ld calls, %lx", nt, cn[c], g_calls, w);
        }
        if (c == 3) CHECK(SleepEx(INFINITE, TRUE) == WAIT_IO_COMPLETION && g_calls == 1 && g_args == 7, "%d %s: %ld calls, argument %ld", nt, cn[c], g_calls, g_args);
        if (t) { CancelWaitableTimer(t); CloseHandle(t); }
        if (t2) CloseHandle(t2);
        LONG n = g_calls;
        SleepEx(0, TRUE);
        CHECK(g_calls == n, "%d %s: a routine after the cancel", nt, cn[c]);
    }
    for (int manual = 0; manual < 2; manual++) {   /* a periodic timer without a routine: the state is reported (sweep157 timer.NtCancelTimer.*.periodic.fired) */
        LARGE_INTEGER due = { .QuadPart = -10000 };
        BOOLEAN state = 0x55;
        HANDLE t = CreateWaitableTimerW(NULL, manual, NULL);
        CHECK(!NtSetTimer(t, &due, NULL, NULL, FALSE, 5, NULL), "set");
        DUE(t);
        CHECK(!NtCancelTimer(t, &state) && state == 1 && WaitForSingleObject(t, 0) == WAIT_OBJECT_0, "periodic, no routine, manual %d: state %d", manual, state);
        CloseHandle(t);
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
    static const char *const hn[] = { "modify only", "process, query only", "file, write only", "closed", "registry key", "null", "pseudo", "all" };
    HKEY key = NULL;
    HANDLE self = GetCurrentProcess(), ev = CreateEventW(NULL, TRUE, TRUE, NULL), done = CreateEventW(NULL, FALSE, FALSE, NULL);
    BOOL (WINAPI *set_ex)(PTP_WAIT, HANDLE, PFILETIME, PVOID) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetThreadpoolWaitEx");
    RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &key);
    for (int h = 0; h < 8; h++) {
        HANDLE x = NULL, f = NULL, reg = NULL;
        FILETIME soon = { (DWORD)-10000, 0xFFFFFFFF };
        if (h == 0) DuplicateHandle(self, ev, self, &x, EVENT_MODIFY_STATE, FALSE, 0);
        if (h == 1) x = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        if (h == 2) {
            f = CreateFileW(L"nosync.bin", GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
            DuplicateHandle(self, f, self, &x, FILE_WRITE_DATA, FALSE, 0);
        }
        if (h == 3) x = (HANDLE)(ULONG_PTR)0x7ffc;
        if (h == 4) x = key;
        if (h == 6) x = self;
        if (h == 7) x = ev;
        CHECK(x || h == 5, "%s", hn[h]);
        for (int in = 0; in < 2; in++) {
            BOOL ok = 5;
            g_wait_calls = 0;
            SetLastError(SEED);
            DWORD exc = RAISES(ok = RegisterWaitForSingleObject(&reg, x, reg_cb, done, 10, WT_EXECUTEONLYONCE | (in ? WT_EXECUTEINWAITTHREAD : 0)));
            DWORD e = GetLastError();
            if (h < 5) CHECK(exc == 0xC000070A && reg, "%s: %lx", hn[h], exc);
            else if (h < 7) CHECK(!exc && ok == FALSE && e == 87, "%s: %lx %d %lu", hn[h], exc, ok, e);
            else { CHECK(!exc && ok == TRUE && WaitForSingleObject(done, INFINITE) == 0 && g_wait_result == FALSE, "%s: %lx %d", hn[h], exc, ok); UnregisterWaitEx(reg, INVALID_HANDLE_VALUE); }
            PTP_WAIT w = CreateThreadpoolWait(wait_cb, done, NULL);
            exc = RAISES(in ? (void)(ok = set_ex(w, x, &soon, NULL)) : SetThreadpoolWait(w, x, &soon));
            if (h < 5) { CHECK(exc == 0xC000070A, "%s: %lx", hn[h], exc); continue; }   /* (Windows blocks in WaitForThreadpoolWaitCallbacks then) */
            CHECK(!exc && (!in || !ok), "%s: %lx", hn[h], exc);
            if (h > 5) CHECK(WaitForSingleObject(done, INFINITE) == 0 && (h != 6 || g_wait_result == WAIT_TIMEOUT), "%s: %lx", hn[h], g_wait_result);
            WaitForThreadpoolWaitCallbacks(w, FALSE);
            CloseThreadpoolWait(w);
        }
        CHECK(WaitForSingleObject(done, 0) == WAIT_TIMEOUT, "%s: a callback more", hn[h]);
        if (h < 3) CloseHandle(x);
        if (f) CloseHandle(f);
    }
    /* a refused handle ends the wait that was set before it */
    for (int i = 0; i < 2; i++) {
        HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL);
        PTP_WAIT w = CreateThreadpoolWait(wait_cb, done, NULL);
        g_wait_calls = 0;
        SetThreadpoolWait(w, e, NULL);
        DWORD exc = RAISES(SetThreadpoolWait(w, i ? (HANDLE)key : (HANDLE)(ULONG_PTR)0x7ffc, NULL));
        SetEvent(e);
        CHECK(exc == 0xC000070A && WaitForSingleObject(done, 60) == WAIT_TIMEOUT && !g_wait_calls, "%d: %lx, %ld calls", i, exc, g_wait_calls);
        CloseHandle(e);
    }
    /* RegisterWaitForSingleObject translates the standard handles, as WaitForSingleObject does */
    static const DWORD std[] = { STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE };
    for (int i = 0; i < 3; i++) for (int wide = 0; wide < 2; wide++) {
        HANDLE was = GetStdHandle(std[i]), reg = NULL, h = wide ? (HANDLE)(LONG_PTR)(LONG)std[i] : (HANDLE)(ULONG_PTR)std[i];
        BOOL ok = FALSE;
        SetStdHandle(std[i], ev);
        CHECK(WaitForSingleObject(h, 0) == WAIT_OBJECT_0, "%d", i);
        DWORD exc = RAISES(ok = RegisterWaitForSingleObject(&reg, h, reg_cb, done, INFINITE, WT_EXECUTEONLYONCE));
        SetStdHandle(std[i], was);
        CHECK(!exc && ok, "standard handle %d, %d: %lx %d", i, wide, exc, ok);
        if (!exc && ok) { CHECK(WaitForSingleObject(done, INFINITE) == 0 && g_wait_result == FALSE, "%d", i); UnregisterWaitEx(reg, INVALID_HANDLE_VALUE); }
    }
    for (int i = 0; i < 9; i++) {   /* a standard handle that is NULL, closed, a registry key */
        HANDLE was = GetStdHandle(std[i % 3]), reg = NULL;
        BOOL ok = 5;
        SetStdHandle(std[i % 3], i < 3 ? NULL : i < 6 ? (HANDLE)(ULONG_PTR)0x7ffc : (HANDLE)key);
        SetLastError(SEED);
        DWORD exc = RAISES(ok = RegisterWaitForSingleObject(&reg, (HANDLE)(LONG_PTR)(LONG)std[i % 3], reg_cb, done, 10, WT_EXECUTEONLYONCE)), e = GetLastError();
        SetStdHandle(std[i % 3], was);
        CHECK(i < 3 ? !exc && ok == FALSE && e == 87 && !reg : exc == 0xC000070A && reg, "standard handle, case %d: %lx %d %lu %p", i, exc, ok, e, reg);
    }
    RegCloseKey(key);
    CloseHandle(ev);
    CloseHandle(done);
}

/* ---- an entry that is popped and freed while another pop is about to read it ---- */
static PSLIST_HEADER g_list;
static volatile LONG g_faults, g_pops, g_pop_stop;
static LONG CALLBACK slist_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode, old;
    if (code != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_faults);
    VirtualProtect((void *)(ep->ExceptionRecord->ExceptionInformation[1] & ~(ULONG_PTR)4095), 4096, PAGE_READWRITE, &old);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI popper(void *p)
{
    (void)p;
    while (!g_pop_stop) {
        PSLIST_ENTRY e = InterlockedPopEntrySList(g_list);
        if (e) InterlockedPushEntrySList(g_list, e);
        g_pops++;
    }
    return 0;
}
static __attribute__((noinline)) void test_slist_pop(void)
{
    BYTE *m = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    PSLIST_ENTRY e[2] = { (PSLIST_ENTRY)m, (PSLIST_ENTRY)(m + 4096) };
    DWORD old;
    int swapped = 0;
    g_list = _aligned_malloc(sizeof *g_list, 16);
    InitializeSListHead(g_list);
    /* an entry that cannot be read: nothing is popped; a guard page is an access violation on x64 and keeps its guard. The
     * second entry is not read */
    for (int i = 0; i < 4; i++) {
        static const DWORD prot[] = { PAGE_READWRITE | PAGE_GUARD, PAGE_NOACCESS, 0, PAGE_READWRITE | PAGE_GUARD };
        BYTE *p = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        PSLIST_ENTRY bad = (PSLIST_ENTRY)p, good = (PSLIST_ENTRY)(p + 4096), pop = NULL;
        MEMORY_BASIC_INFORMATION mi = { 0 };
        InterlockedPushEntrySList(g_list, i == 3 ? bad : good);
        InterlockedPushEntrySList(g_list, i == 3 ? good : bad);
        if (prot[i]) VirtualProtect(p, 4096, prot[i], &old); else VirtualFree(p, 0, MEM_RELEASE);
        DWORD exc = RAISES(pop = InterlockedPopEntrySList(g_list)), guard_exc = sizeof(void *) == 8 ? 0xC0000005 : 0x80000001;
        VirtualQuery(p, &mi, sizeof mi);
        CHECK(exc == (i == 0 ? guard_exc : i == 3 ? 0 : 0xC0000005), "%d: %lx", i, exc);
        CHECK(pop == (i == 3 ? good : NULL) && QueryDepthSList(g_list) == (i == 3 ? 1 : 2), "%d: %p, %d left", i, pop, QueryDepthSList(g_list));
        if (i != 2) CHECK(mi.Protect == (i == 0 && sizeof(void *) == 4 ? PAGE_READWRITE : prot[i]), "%d: %lx", i, mi.Protect);
        InitializeSListHead(g_list);
        if (i != 2) VirtualFree(p, 0, MEM_RELEASE);
    }
    void *v = AddVectoredExceptionHandler(1, slist_veh);
    /* the program's own fault is still one, and the pop goes on when the handler repairs it */
    InterlockedPushEntrySList(g_list, e[0]);
    VirtualProtect(e[0], 4096, PAGE_NOACCESS, &old);
    PSLIST_ENTRY got = InterlockedPopEntrySList(g_list);
    CHECK(got == e[0] && g_faults == 1 && !QueryDepthSList(g_list), "%ld faults", g_faults);
    /* a thread stopped anywhere in its pops; meanwhile the entry is popped and gone, another one is in the list */
    InterlockedPushEntrySList(g_list, e[0]);
    g_faults = 0;
    HANDLE t = CreateThread(NULL, 0, popper, NULL, 0, NULL);
    for (int i = 0; i < 6000; i++) {
        CONTEXT c = { .ContextFlags = CONTEXT_CONTROL };
        SuspendThread(t);
        GetThreadContext(t, &c);   /* (it is stopped now) */
        PSLIST_ENTRY was = InterlockedPopEntrySList(g_list);
        if (was) {
            VirtualProtect(was, 4096, PAGE_NOACCESS, &old);
            InterlockedPushEntrySList(g_list, was == e[0] ? e[1] : e[0]);
            swapped++;
        }
        LONG n = g_pops;
        ResumeThread(t);
        while (g_pops - n < 2) YieldProcessor();
        if (was) VirtualProtect(was, 4096, PAGE_READWRITE, &old);
    }
    g_pop_stop = 1;
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    CHECK(swapped && !g_faults && QueryDepthSList(g_list) == 1, "%d times: %ld access violations of an entry that is no longer in the list", swapped, g_faults);
    RemoveVectoredExceptionHandler(v);
    _aligned_free(g_list);
    VirtualFree(m, 0, MEM_RELEASE);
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
    if (!sleepers || sleepers(g_ev) < 0) { CHECK(!test_hooks_on(), "no TitaniaTestWaitQueued"); printf("note: no test hooks, the lock part looks at nothing\n"); CloseHandle(g_ev); return; }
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

/* a stop between the thread's decision to sleep for a lock and its count as blocked: it stops at once, not when the lock is
 * free, and does not count as a sleeper meanwhile */
static volatile LONG g_lock = 1, g_ready;
static DWORD WINAPI lock_sleeper(void *hook) { return ((BOOL (WINAPI *)(volatile LONG *, volatile LONG *))hook)(&g_lock, &g_ready); }
static __attribute__((noinline)) void test_early_stop(void)
{
    void *hook = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestCountLockSleep");
    DWORD code = 1;
    HANDLE t = hook ? CreateThread(NULL, 0, lock_sleeper, hook, 0, NULL) : NULL;
    while (t && !g_ready && WaitForSingleObject(t, 0) == WAIT_TIMEOUT) Sleep(0);
    if (!g_ready) { CHECK(!test_hooks_on(), "no TitaniaTestCountLockSleep"); printf("note: no test hooks, the early stop is not tested\n"); if (t) CloseHandle(t); return; }
    CHECK(SuspendThread(t) == 0, "suspend");
    CONTEXT c = { .ContextFlags = CONTEXT_CONTROL };
    CHECK(GetThreadContext(t, &c), "context");
    CHECK(g_lock == 1, "the stopped thread counts as sleeping for the lock: %lx", g_lock);
    if (g_lock != 1) return;   /* (it sleeps for a lock nobody gives back) */
    g_lock = 0;
    CHECK(ResumeThread(t) == 1 && WaitForSingleObject(t, INFINITE) == 0 && GetExitCodeThread(t, &code) && code == 1 && g_lock == 1, "it takes the lock: %lx %lu", g_lock, code);
    CloseHandle(t);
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
    static const char *const how[] = { "CreateFile", "OpenFileById", "ReOpenFile", "NtCreateFile by file id" };
    NT(NTSTATUS, NtCreateFile, (HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG));
    const DWORD all = FILE_FLAG_WRITE_THROUGH | FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN;
    CloseHandle(CreateFileW(names[0], GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL));
    CreateDirectoryW(names[1], NULL);
    CHECK(CreateSymbolicLinkW(names[2], names[0], SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE), "link");
    HANDLE vol = CreateFileW(L".", FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    for (int i = 0; i < 3; i++) for (int w = 0; w < 4; w++) for (int ov = 0; ov < 2; ov++) {
        DWORD base = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, fl = all | (ov ? FILE_FLAG_OVERLAPPED : 0);
        HANDLE h, p = CreateFileW(names[i], GENERIC_READ, 7, NULL, OPEN_EXISTING, base, NULL);
        CHECK(p != INVALID_HANDLE_VALUE && mode_of(p) == 0x20, "%d: %lx", i, mode_of(p));
        if (w == 0) h = CreateFileW(names[i], GENERIC_READ, 7, NULL, OPEN_EXISTING, base | fl, NULL);
        else if (w == 1 || w == 3) {
            FILE_ID_DESCRIPTOR d = { sizeof d, FileIdType, { { 0 } } };
            BY_HANDLE_FILE_INFORMATION fi;
            CHECK(GetFileInformationByHandle(p, &fi), "%d", i);
            d.FileId.LowPart = fi.nFileIndexLow; d.FileId.HighPart = (LONG)fi.nFileIndexHigh;
            UNICODE_STRING us = { 8, 8, (WCHAR *)&d.FileId };
            OBJECT_ATTRIBUTES oa = { .Length = sizeof oa, .RootDirectory = vol, .ObjectName = &us };
            IO_STATUS_BLOCK io;
            if (w == 1) h = OpenFileById(vol, &d, GENERIC_READ, 7, NULL, base | fl);
            else if (NtCreateFile(&h, GENERIC_READ | SYNCHRONIZE, &oa, &io, NULL, 0, 7, 1 /* FILE_OPEN */, 0x20200E | (ov ? 0 : 0x20) /* by id, the link itself, the three flags */, NULL, 0)) h = INVALID_HANDLE_VALUE;
        } else if (i == 0) h = ReOpenFile(p, GENERIC_READ, 7, fl);
        else { CloseHandle(p); continue; }
        CHECK(h != INVALID_HANDLE_VALUE && mode_of(h) == (ov ? 0x0Eu : 0x2Eu), "%s of %d, overlapped %d: mode %lx", how[w], i, ov, mode_of(h));
        if (i == 0) {   /* no buffering: whole sectors only */
            BYTE *b = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            OVERLAPPED o = { 0 };
            DWORD n;
            o.Offset = 100;
            SetLastError(SEED);
            CHECK(!ReadFile(h, b, 100, &n, &o) && GetLastError() == 87, "%s, overlapped %d: an unaligned read", how[w], ov);
            VirtualFree(b, 0, MEM_RELEASE);
        }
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
static volatile LONG g_flip = 1;
static DWORD WINAPI flip_length(void *len)
{
    while (g_flip) { *(volatile WORD *)len = 0xFFF0; *(volatile WORD *)len = 4096 - 8; }
    return 0;
}
/* the program changes the buffer during the call: it is read once, nothing behind it is */
static void reparse_length_changes(void)
{
    BYTE *b = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old, n;
    int bad = 0;
    VirtualProtect(b + 4096, 4096, PAGE_NOACCESS, &old);
    CreateDirectoryW(L"bs_flip", NULL);
    HANDLE h = CreateFileW(L"bs_flip", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open");
    *(DWORD *)b = IO_REPARSE_TAG_MOUNT_POINT;
    *(WORD *)(b + 10) = 0xF000;   /* the target's length: more than the buffer */
    HANDLE t = CreateThread(NULL, 0, flip_length, b + 4, 0, NULL);
    for (int i = 0; i < 2000; i++) {
        SetLastError(SEED);
        if (DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, b, 4096, NULL, 0, &n, NULL) || GetLastError() != ERROR_INVALID_REPARSE_DATA) bad++;
    }
    g_flip = 0;
    WaitForSingleObject(t, INFINITE);
    CHECK(!bad, "%d calls", bad);
    CloseHandle(t);
    CloseHandle(h);
    RemoveDirectoryW(L"bs_flip");
    VirtualFree(b, 0, MEM_RELEASE);
}
/* the link of a directory whose target is a file: what replaces a file's contents is refused, the file keeps them (which status: recorded for
 * a junction alone) */
static void link_to_file(const WCHAR *cwd)
{
    static const WCHAR *const names[] = { L"bs_dfile", L"bs_dfile\\", L"bs_jfile", L"bs_jfile\\" };
    NT(NTSTATUS, NtCreateFile, (HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG));
    WCHAR p[MAX_PATH + 40];
    WIN32_FILE_ATTRIBUTE_DATA fa;
    DWORD n;
    swprintf(p, MAX_PATH + 40, L"%ls\\bs_save", cwd);
    CHECK(CreateSymbolicLinkW(L"bs_dfile", L"bs_save", 3) && junction(L"bs_jfile", L"\\??\\", p), "links");
    for (int i = 0; i < 4; i++) for (int c = 0; c < 7; c++) {   /* SUPERSEDE, OVERWRITE, OVERWRITE_IF; CREATE_ALWAYS, TRUNCATE_EXISTING without and with BACKUP_SEMANTICS */
        static const ULONG disp[] = { FILE_SUPERSEDE, FILE_OVERWRITE, FILE_OVERWRITE_IF };
        UNICODE_STRING us;
        OBJECT_ATTRIBUTES oa = { .Length = sizeof oa, .ObjectName = &us, .Attributes = OBJ_CASE_INSENSITIVE };
        IO_STATUS_BLOCK io;
        HANDLE h = CreateFileW(L"bs_save", GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(WriteFile(h, "savegame", 8, &n, NULL) && n == 8 && CloseHandle(h), "write");
        h = NULL;
        us.Length = (USHORT)(2 * swprintf(p, MAX_PATH + 40, L"\\??\\%ls\\%ls", cwd, names[i]));
        us.MaximumLength = us.Length; us.Buffer = p;
        BOOL refused = c < 3 ? NtCreateFile(&h, GENERIC_WRITE | SYNCHRONIZE, &oa, &io, NULL, 0x80, 7, disp[c], 0x20, NULL, 0) < 0 :
                       (h = CreateFileW(names[i], GENERIC_WRITE, 7, NULL, c & 1 ? CREATE_ALWAYS : TRUNCATE_EXISTING, c < 5 ? 0 : FILE_FLAG_BACKUP_SEMANTICS, NULL)) == INVALID_HANDLE_VALUE;
        if (!refused) CloseHandle(h);
        CHECK(GetFileAttributesExW(L"bs_save", GetFileExInfoStandard, &fa) && refused && fa.nFileSizeLow == 8, "%ls, call %d: refused %d, %lu bytes left", names[i], c, refused, fa.nFileSizeLow);
    }
    RemoveDirectoryW(L"bs_dfile"); RemoveDirectoryW(L"bs_jfile"); DeleteFileW(L"bs_save");
}
/* a file that appears at the target of a directory's dangling link while the link is opened to be cut keeps its bytes */
static volatile LONG g_appears;
static DWORD WINAPI appear(void *arg)
{
    WIN32_FILE_ATTRIBUTE_DATA fa;
    LONG *emptied = arg;
    for (int i = 0; i < 3000 && !*emptied; i++) {
        if (!MoveFileW(L"bs_save", L"no_such_dir") || !MoveFileW(L"no_such_dir", L"bs_save") || !GetFileAttributesExW(L"bs_save", GetFileExInfoStandard, &fa)) { *emptied = -1; break; }
        if (fa.nFileSizeLow != 8) *emptied = i + 1;
    }
    g_appears = 0;
    return 0;
}
static void link_to_nothing(void)
{
    LONG emptied = 0, opened = 0;
    DWORD n;
    HANDLE h = CreateFileW(L"bs_save", GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(WriteFile(h, "savegame", 8, &n, NULL) && n == 8 && CloseHandle(h), "write");
    CHECK(CreateSymbolicLinkW(L"bs_ddir", L"no_such_dir", 3), "link");
    g_appears = 1;
    HANDLE t = CreateThread(NULL, 0, appear, &emptied, 0, NULL);
    for (int i = 0; g_appears; i++) {
        h = CreateFileW(L"bs_ddir", GENERIC_WRITE, 7, NULL, TRUNCATE_EXISTING, i & 1 ? FILE_FLAG_BACKUP_SEMANTICS : 0, NULL);
        if (h != INVALID_HANDLE_VALUE) { opened++; CloseHandle(h); }
    }
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(!emptied && !opened, "a file appears behind a directory's link: emptied in round %ld, opened %ld times", emptied, opened);
    RemoveDirectoryW(L"bs_ddir"); DeleteFileW(L"bs_save");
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
    /* NtCreateFile, NtOpenFile (which write the IO_STATUS_BLOCK only when they open: sweep183 open.*) and CreateFileW without a flag, BACKUP_SEMANTICS */
    CreateSymbolicLinkW(L"bs_ddir", L"no_such_dir", 3);
    for (int k = 0; k < 8; k++) {
        enum { OK1 = 1, OK2 = 2, NODIR = 0xC0000103, INVAL = 0xC000000D, ISDIR = 0xC00000BA, NONAME = 0xC0000034, NOPATH = 0xC000003A, BADNAME = 0xC0000033 };
        static const struct { const WCHAR *name; DWORD open[5], create[3][2], err[2]; } r[8] = {
            { L"bs_file", { NODIR, NODIR, NODIR, INVAL, NODIR }, { { NODIR, NODIR }, { NODIR, NODIR }, { NODIR, NODIR } }, { 267, 267 } },
            { L"bs_dir", { OK1, OK1, ISDIR, INVAL, ISDIR }, { { 0 } }, { 3, 0 } },
            { L"bs_missing", { NONAME, NONAME, NONAME, INVAL, NONAME }, { { NODIR, NODIR }, { NODIR, NODIR }, { NODIR, NODIR } }, { 2, 2 } },
            { L"bs_file\\x", { NOPATH, NOPATH, NOPATH, INVAL, NOPATH }, { { 0 } }, { 3, 3 } },
            { L"bs_flink", { NODIR, NODIR, NODIR, INVAL, NODIR }, { { 0 } }, { 267, 267 } },
            { L"bs_dlink", { OK1, OK1, ISDIR, INVAL, ISDIR }, { { 0 } }, { 3, 0 } },
            { L"bs_dangling", { NODIR, NODIR, NODIR, INVAL, NODIR }, { { NODIR, NODIR }, { NODIR, NODIR }, { NODIR, NODIR } }, { 267, 267 } },
            { L"bs_ddir", { NONAME, NONAME, ISDIR, INVAL, ISDIR }, { { OK2, ISDIR }, { OK2, ISDIR }, { BADNAME, ISDIR } }, { 3, 2 } } };
        static const ULONG opt[] = { 0x20, 0x21, 0x60, 0x61, 0x200060 }, disp[] = { FILE_CREATE, FILE_OPEN_IF, FILE_OVERWRITE_IF };
        NT(NTSTATUS, NtCreateFile, (HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG));
        NT(NTSTATUS, NtOpenFile, (HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG));
        UNICODE_STRING us;
        OBJECT_ATTRIBUTES oa = { .Length = sizeof oa, .ObjectName = &us, .Attributes = OBJ_CASE_INSENSITIVE };
        us.Length = (USHORT)(2 * swprintf(p, MAX_PATH + 40, L"\\??\\%ls\\%ls\\", cwd, r[k].name));
        us.MaximumLength = us.Length; us.Buffer = p;
        for (int c = 0; c < 16; c++) {   /* 5 NtCreateFile FILE_OPEN, 5 NtOpenFile, 3 x 2 that create */
            DWORD want15 = c < 10 ? r[k].open[c % 5] : r[k].create[(c - 10) / 2][c & 1], o = c < 10 ? opt[c % 5] : c & 1 ? 0x60 : 0x20;
            if (!want15) continue;   /* (not recorded) */
            IO_STATUS_BLOCK io = { .Status = 0x55, .Information = 99 };
            HANDLE h = NULL;
            NTSTATUS st = c / 5 == 1 ? NtOpenFile(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, 7, o) :
                          NtCreateFile(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, NULL, 0x80, 7, c < 10 ? FILE_OPEN : disp[(c - 10) / 2], o, NULL, 0);
            if (want15 < 3) CHECK(!st && h && !io.Status && io.Information == want15, "%ls, %d: %lx, %d", p, c, st, (int)io.Information);
            else CHECK(st == (NTSTATUS)want15 && !h && io.Status == 0x55 && io.Information == 99, "%ls, %d: %lx, not %lx; %lx %d", p, c, st, want15, io.Status, (int)io.Information);
            if (h) CloseHandle(h);
            RemoveDirectoryW(L"no_such_dir"); DeleteFileW(L"no_such_file"); DeleteFileW(L"bs_missing");
        }
        for (int b = 0; b < 2; b++) {
            HANDLE h = CreateFileW(p + 4, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, b ? FILE_FLAG_BACKUP_SEMANTICS : 0, NULL);
            CHECK((h != INVALID_HANDLE_VALUE) == !r[k].err[b] && GetLastError() == r[k].err[b], "%ls, %d: not %lu", p + 4, b, r[k].err[b]);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
    }
    /* the CREATE_*, OPEN_ALWAYS answers of sweep193 slash.CreateFileW.*; sweep116 create.file.DIRECTORY.*, sweep183 open.*. Not recorded:
     * "link\" with FILE_OPEN_REPARSE_POINT and FILE_OVERWRITE_IF */
    CreateSymbolicLinkW(L"bs_loop", L"bs_loop", 3);
    for (int i = 0; i < 23; i++) {
        static const struct { const WCHAR *name; DWORD err; } r[3] = { { L"bs_missing\\", 267 }, { L"bs_no\\x\\", 3 }, { L"bs_file\\x\\", 3 } };
        static const struct { const WCHAR *name; ULONG disp, opts; NTSTATUS st; } q[23] = {
            { L"bs_file", FILE_CREATE, 0x21, 0xC0000035 }, { L"bs_file", FILE_OPEN, 0x21, 0xC0000103 }, { L"bs_file", FILE_OPEN_IF, 0x21, 0xC0000103 },
            { L"bs_file\\", FILE_CREATE, 0x21, 0xC0000035 }, { L"bs_flink\\", FILE_CREATE, 0x21, 0xC0000035 }, { L"bs_file\\", FILE_OPEN_IF, 0x21, 0xC0000103 },
            { L"bs_no\\x\\", FILE_CREATE, 0x20, 0xC000003A }, { L"bs_no\\x\\", FILE_OPEN_IF, 0x20, 0xC000003A }, { L"bs_file\\x\\", FILE_SUPERSEDE, 0x20, 0xC000003A },
            { L"bs_dlink\\", FILE_OVERWRITE_IF, 0x200020, 0xC0000035 }, { L"bs_dlink\\", FILE_OVERWRITE_IF, 0x20, 0xC0000035 },
            { L"bs_dlink\\", FILE_OVERWRITE, 0x20, 0xC0000035 }, { L"bs_dlink", FILE_SUPERSEDE, 0x20, 0xC0000035 },
            { L"bs_ddir", FILE_OVERWRITE, 0x20, 0xC0000034 }, { L"bs_ddir\\", FILE_OVERWRITE, 0x20, 0xC0000034 }, { L"bs_ddir", FILE_OVERWRITE_IF, 0x20, 0xC0000033 },
            { L"bs_ddir", FILE_SUPERSEDE, 0x20, 0 }, { L"bs_ddir\\", FILE_SUPERSEDE, 0x20, 0 },
            { L"bs_loop\\", FILE_OVERWRITE_IF, 0x20, 0xC0000280 }, { L"bs_loop", FILE_OVERWRITE_IF, 0x20, 0xC0000280 },
            { L"bs_loop", FILE_SUPERSEDE, 0x20, 0xC0000280 }, { L"bs_loop", FILE_OVERWRITE, 0x20, 0xC0000280 }, { L"bs_loop\\", FILE_OVERWRITE_IF, 0x200020, 0xC0000035 } };
        static const DWORD how[] = { CREATE_NEW, CREATE_ALWAYS, OPEN_ALWAYS };
        NT(NTSTATUS, NtCreateFile, (HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG));
        UNICODE_STRING us;
        OBJECT_ATTRIBUTES oa = { .Length = sizeof oa, .ObjectName = &us, .Attributes = OBJ_CASE_INSENSITIVE };
        IO_STATUS_BLOCK io = { .Pointer = (void *)(ULONG_PTR)0x6666666600000055, .Information = 99 };
        HANDLE h = NULL;
        us.Length = (USHORT)(2 * swprintf(p, MAX_PATH + 40, L"\\??\\%ls\\%ls", cwd, q[i].name));
        us.MaximumLength = us.Length; us.Buffer = p;
        NTSTATUS st = NtCreateFile(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, NULL, 0x80, 7, q[i].disp, q[i].opts, NULL, 0);
        if (q[i].st) CHECK(st == q[i].st && !h && io.Status == 0x55 && io.Information == 99, "%ls, %lu, %lx: %lx, not %lx", p, q[i].disp, q[i].opts, st, q[i].st);
        else CHECK(!st && h && !io.Status && io.Information == FILE_CREATED && RemoveDirectoryW(L"no_such_dir"), "%ls, %lu, %lx: %lx, %d", p, q[i].disp, q[i].opts, st, (int)io.Information);
#ifdef _WIN64
        CHECK((ULONG_PTR)io.Pointer >> 32 == 0x66666666, "%ls: the block's upper half %p", p, io.Pointer);   /* Status has 4 bytes, the union 8 */
#endif
        if (h) CloseHandle(h);
        if (i < 3) for (int d = 0; d < 3; d++) {
            h = CreateFileW(r[i].name, GENERIC_WRITE, 7, NULL, how[d], 0, NULL);
            CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == r[i].err, "%ls, %lu: %lu, not %lu", r[i].name, how[d], GetLastError(), r[i].err);
        }
    }
    RemoveDirectoryW(L"bs_ddir");
    RemoveDirectoryW(L"bs_loop");
    link_to_file(cwd);
    link_to_nothing();
    /* DeleteVolumeMountPoint of what is no mounted volume; the last one is a junction to a folder that is not there */
    CHECK(junction(L"bs_mp", L"\\??\\", L"C:\\Windows"), "junction");
    for (int i = 0; i < 7; i++) {
        static const struct { const WCHAR *name; DWORD err; } r[7] = { { L"bs_mp", 123 }, { L"bs_mp\\", 87 }, { L"bs_dlink\\", 0 }, { L"bs_dir\\", 4390 }, { L"bs_missing\\", 2 }, { L"bs_file\\", 267 }, { L"bs_junc\\", 87 } };
        DWORD before = GetFileAttributesW(r[i].name);
        SetLastError(SEED);
        BOOL ok = DeleteVolumeMountPointW(r[i].name);
        CHECK(!ok && GetLastError() == r[i].err && GetFileAttributesW(r[i].name) == before, "%ls: %d, not %lu", r[i].name, ok, r[i].err);
    }
    RemoveDirectoryW(L"bs_mp");
    reparse_length_changes();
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

/* LoadLibrary finds a DLL that is loaded before it reads the overrides in the program's environment (scanned on every
 * call: 4 KB of environment made each LoadLibrary half as slow again). An override still rules the next real load */
static __attribute__((noinline)) void test_loaded_first(void)
{
    static const char *const vars[] = { "WINEDLLOVERRIDES", "TITANIA_DLLOVERRIDES" };
    for (int i = 0; i < 2; i++) {
        HMODULE h = LoadLibraryA("msimg32.dll");
        CHECK(h != NULL, "msimg32 loads: %lu", GetLastError());
        SetEnvironmentVariableA(vars[i], "msimg32=d");
        HMODULE again = LoadLibraryA("msimg32.dll");
        CHECK(again == h, "%s: the loaded DLL %p, got %p %lu", vars[i], h, again, GetLastError());
        if (again) FreeLibrary(again);
        FreeLibrary(h);
        CHECK(!GetModuleHandleA("msimg32.dll"), "msimg32 is gone");
        SetLastError(0);
        again = LoadLibraryA("msimg32.dll");
        CHECK(!again && GetLastError() == ERROR_MOD_NOT_FOUND, "%s: the override: %p %lu", vars[i], again, GetLastError());
        SetEnvironmentVariableA(vars[i], NULL);
    }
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
    PART("slist", test_slist_pop());
    PART("sleepers", test_terminated_sleepers());
    PART("earlystop", test_early_stop());
    PART("flags", test_open_flags(argv[0]));
    PART("backslash", test_backslash());
    PART("loadedfirst", test_loaded_first());
    if (g_fail) { printf("TEST_KERNEL_LOADER_1440 FAIL (%d)\n", g_fail); return 1; }
    printf("TEST_KERNEL_LOADER_1440 OK\n");
    return 0;
}
