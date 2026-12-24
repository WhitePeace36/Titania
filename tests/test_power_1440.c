/* Sleep, wake-up, mains, battery and requests to stay awake (tests/power.sh MODE, with stand-ins for logind, the portal and /sys):
 *   idle    HPL-4: SetThreadExecutionState without ES_CONTINUOUS keeps the PC awake for a minute (here a hundredth of it) from the last
 *           call, with one request however often it is called
 *   request HPL-5: PowerRequestExecutionRequired; what a program that is ended still holds is given back
 *   late    HPL-7: a request made while there is no portal is made when one comes, and again when the portal was restarted
 *   demand  HPL-7: the portal is started by the bus for the first request
 *   sleep   WAIT-3: the events of logind's PrepareForSleep for windows and callbacks; the PC waits for them
 *   itself  PWS-3: callbacks that end their own registration before that has returned
 *   nobus   PWS-2: the system bus goes: nothing waits for the sleep of the PC any more, and a later registration connects again
 *   suspended  PWS-4: a thread suspended while it reads the batteries holds nobody else up
 *   slow    WAIT-3: for a callback that takes too long the PC waits 2 s
 *   supply  HPL-6: mains and battery level, told when they change; W19-164: callbacks get the present value soon after the
 *           registration (recorded on Windows 11 10.0.26100, sweep363 q1440.power.*); CPU2-13: SystemBatteryState */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <powrprof.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef DEVICE_NOTIFY_CALLBACK
#define DEVICE_NOTIFY_CALLBACK 2
#endif
typedef struct { ULONG (CALLBACK *Callback)(void *, ULONG, void *); void *Context; } subscribe_t;   /* DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS */

static int fails;
static const char *log_path;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); printf("FAIL line %d: %s (error %lu) ", __LINE__, #c, e_); printf(__VA_ARGS__); puts(""); fflush(stdout); fails++; } } while (0)
static void tell(const char *what) { printf("DO %s\n", what); fflush(stdout); }

/* the lines of the log that begin with `what`; the number behind the last one of them in *last */
static int logged(const char *what, int *last)
{
    static char buf[65536];
    DWORD n = 0;
    int count = 0;
    HANDLE f = CreateFileA(log_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return -1;
    ReadFile(f, buf, sizeof buf - 1, &n, NULL);
    CloseHandle(f);
    buf[n] = 0;
    for (char *p = buf, *e; (e = strchr(p, '\n')); p = e + 1)
        if (!strncmp(p, what, strlen(what)) && (p[strlen(what)] == ' ' || p[strlen(what)] == '\n' || p[strlen(what)] == '\r')) { count++; if (last) *last = atoi(p + strlen(what)); }
    return count;
}
static void pump(DWORD ms)   /* messages for the whole of that time */
{
    MSG m;
    for (ULONGLONG t0 = GetTickCount64(), t; (t = GetTickCount64() - t0) < ms; ) {
        MsgWaitForMultipleObjects(0, NULL, FALSE, ms - (DWORD)t, QS_ALLINPUT);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
}
static BOOL until_logged(const char *what, int n, DWORD ms)
{
    for (ULONGLONG t0 = GetTickCount64(); logged(what, NULL) < n; pump(5)) if (GetTickCount64() - t0 > ms) return FALSE;
    return TRUE;
}
static int thread_named(const char *name)   /* its id; 0: none */
{
    WIN32_FIND_DATAA fd;
    int found = 0;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\task\\*", &fd);
    CHECK(h != INVALID_HANDLE_VALUE, "no list of threads");
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        char path[128], comm[32] = "";
        snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%.32s\\comm", fd.cFileName);
        FILE *f = fopen(path, "r");
        if (f) { if (fgets(comm, sizeof comm, f)) { comm[strcspn(comm, "\n")] = 0; if (!strcmp(comm, name)) found = atoi(fd.cFileName); } fclose(f); }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return found;
}

static char thread_state(int tid)   /* R, S, D ...; 0: it is gone */
{
    char path[64], line[256], *e = NULL;
    snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%d\\stat", tid);
    FILE *f = fopen(path, "r");
    if (f) { if (fgets(line, sizeof line, f)) e = strrchr(line, ')'); fclose(f); }
    return e ? e[2] : 0;
}

/* ---- idle, late, demand */
static void idle(void)
{
    int flags = 0, calls = 0, looks = 0, waits = 0;
    char state;
    ULONGLONG end, last = 0;
    for (end = GetTickCount64() + 1200; GetTickCount64() < end; Sleep(10), calls++) {
        last = GetTickCount64();
        CHECK(SetThreadExecutionState(ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED) == ES_CONTINUOUS, "call %d", calls);
    }
    CHECK(logged("INHIBIT", &flags) == 1 && flags == 12, "%d requests for %d calls, flags %d", logged("INHIBIT", NULL), calls, flags);
    CHECK(logged("CLOSE", NULL) == 0, "given back while the program goes on calling");
    const int hold = thread_named("tt-idle-hold");
    CHECK(hold, "nobody holds");
    while (GetTickCount64() - last < 450) pump(5);
    while (logged("CLOSE", NULL) < 1 && GetTickCount64() - last < 3000) {}
    end = GetTickCount64() - last;
    CHECK(logged("CLOSE", NULL) == 1, "never given back");
    CHECK(end >= 500 && end <= 1500, "a minute is %llu00 ms", end);   /* (the last calls of a sixth of a minute renew nothing) */
    /* the thread that gave it back does not wait for anything any more: it runs until it is gone */
    end = GetTickCount64();
    do { state = thread_state(hold); looks++; waits += state == 'S' || state == 'D'; } while (state && GetTickCount64() - end < 300);
    CHECK(!waits, "the thread waits after the end: %d of %d looks", waits, looks);
    CHECK(!state && !thread_named("tt-idle-hold"), "a thread stays behind: %c", state);
    CHECK(SetThreadExecutionState(ES_CONTINUOUS) == ES_CONTINUOUS, "the state was changed");
    CHECK(logged("INHIBIT", NULL) == 1, "asked again");
    CHECK(SetThreadExecutionState(ES_DISPLAY_REQUIRED) == ES_CONTINUOUS, "display");
    CHECK(until_logged("INHIBIT", 2, 1000) && logged("INHIBIT", &flags) == 2 && flags == 8, "display alone: flags %d", flags);
    CHECK(until_logged("CLOSE", 2, 3000), "display: never given back");
}
static void request(void)
{
    int flags = 0;
    REASON_CONTEXT why = { POWER_REQUEST_CONTEXT_VERSION, POWER_REQUEST_CONTEXT_SIMPLE_STRING, { .SimpleReasonString = (WCHAR *)L"test" } };
    HANDLE r = PowerCreateRequest(&why);
    CHECK(PowerSetRequest(r, PowerRequestExecutionRequired), "execution required");
    CHECK(until_logged("INHIBIT", 1, 1000) && logged("INHIBIT", &flags) == 1 && flags == 4, "PowerRequestExecutionRequired: flags %d", flags);
    CHECK(PowerClearRequest(r, PowerRequestExecutionRequired) && until_logged("CLOSE", 1, 1000), "PowerClearRequest");
    CHECK(PowerSetRequest(r, PowerRequestExecutionRequired) && until_logged("INHIBIT", 2, 1000), "execution required again");
    CHECK(CloseHandle(r) && until_logged("CLOSE", 2, 1000), "CloseHandle of the request");
    SetThreadExecutionState(ES_CONTINUOUS | ES_DISPLAY_REQUIRED);
    CHECK(until_logged("INHIBIT", 3, 1000), "ES_CONTINUOUS");   /* (held when the program is ended below: fake_power.py looks) */
}
static void late(void)
{
    SetThreadExecutionState(ES_CONTINUOUS | ES_DISPLAY_REQUIRED);
    Sleep(150);
    tell("portal");
    CHECK(until_logged("INHIBIT", 1, 1500), "not asked when the portal came");
    tell("noportal"); Sleep(100); tell("portal");
    CHECK(until_logged("INHIBIT", 2, 1500), "not asked again after the portal was restarted");
    SetThreadExecutionState(ES_CONTINUOUS);
    CHECK(until_logged("CLOSE", 1, 1000), "not given back");
    SetThreadExecutionState(ES_CONTINUOUS | ES_DISPLAY_REQUIRED);
    CHECK(until_logged("INHIBIT", 3, 1000), "a later request");
    Sleep(50);
    CHECK(logged("INHIBIT", NULL) == 3, "%d requests", logged("INHIBIT", NULL));
}
static void demand(void)
{
    SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
    CHECK(until_logged("INHIBIT", 1, 3000), "the portal was not started");
    Sleep(50);
    CHECK(logged("INHIBIT", NULL) == 1, "%d requests", logged("INHIBIT", NULL));
}

/* ---- sleep, supply: what windows and callbacks were told */
struct heard { ULONG type[16]; DWORD value[16]; volatile LONG n; DWORD tid; };
static struct heard top, only, cb_user, cb_powr, cb_ac, cb_level, cb_display, cb_unknown;
static SYSTEM_POWER_STATUS in_handler;
static DWORD handler_ms, callback_ms;
static volatile LONG inside;
static void hear(struct heard *h, ULONG type, const POWERBROADCAST_SETTING *s)
{
    int i = h->n;
    if (i >= 16) return;
    h->type[i] = type;
    h->value[i] = 0xFFFFFFFF;
    if (type == PBT_POWERSETTINGCHANGE && s && s->DataLength == 4) memcpy(&h->value[i], s->Data, 4);
    h->tid = GetCurrentThreadId();
    InterlockedIncrement(&h->n);
}
static LRESULT CALLBACK proc(HWND wnd, UINT m, WPARAM wp, LPARAM lp)
{
    if (m != WM_POWERBROADCAST) return DefWindowProcW(wnd, m, wp, lp);
    if (wp == PBT_APMPOWERSTATUSCHANGE) GetSystemPowerStatus(&in_handler);
    if (wp == PBT_APMSUSPEND) Sleep(handler_ms);
    hear((struct heard *)GetWindowLongPtrW(wnd, GWLP_USERDATA), (ULONG)wp, (const POWERBROADCAST_SETTING *)lp);
    return TRUE;
}
static ULONG CALLBACK called(void *ctx, ULONG type, void *setting)
{
    InterlockedIncrement(&inside);
    if (type == PBT_APMSUSPEND || type == PBT_APMRESUMEAUTOMATIC) Sleep(callback_ms);
    hear((struct heard *)ctx, type, (const POWERBROADCAST_SETTING *)setting);
    InterlockedDecrement(&inside);
    return 0;
}
static HWND window(HWND parent, struct heard *h)
{
    WNDCLASSW wc = { .lpfnWndProc = proc, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"TTPower" };
    RegisterClassW(&wc);
    HWND w = CreateWindowW(L"TTPower", L"", WS_POPUP, 0, 0, 10, 10, parent, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "CreateWindow");
    SetWindowLongPtrW(w, GWLP_USERDATA, (LONG_PTR)h);
    return w;
}
static BOOL until_heard(struct heard *h, LONG n, DWORD ms)
{
    for (ULONGLONG t0 = GetTickCount64(); h->n < n; pump(5)) if (GetTickCount64() - t0 > ms) return FALSE;
    return TRUE;
}
static BOOL is(const struct heard *h, LONG from, ULONG a, ULONG b, ULONG c)
{
    return h->n == from + 3 && h->type[from] == a && h->type[from + 1] == b && h->type[from + 2] == c;
}
#define SHOW(h) "%ld events: %lx %lx %lx %lx %lx %lx", (h).n, (h).type[0], (h).type[1], (h).type[2], (h).type[3], (h).type[4], (h).type[5]
typedef DWORD (WINAPI *unreg_t)(HANDLE);
static unreg_t unreg;
static HWND w, o;
static HPOWERNOTIFY ho, ht, hu, hp;
static void listen_to_sleep(void)
{
    typedef DWORD (WINAPI *reg_t)(DWORD, HANDLE, HANDLE *);
    HMODULE powr = LoadLibraryA("powrprof.dll");
    reg_t reg = (reg_t)GetProcAddress(powr, "PowerRegisterSuspendResumeNotification");
    unreg = (unreg_t)GetProcAddress(powr, "PowerUnregisterSuspendResumeNotification");
    w = window(NULL, &top); o = window(HWND_MESSAGE, &only);
    pump(100);
    CHECK(!thread_named("tt-wts") && logged("LOCK", NULL) == 0, "a program with only a window pays for it");
    subscribe_t u = { called, &cb_user }, p = { called, &cb_powr };
    ho = RegisterSuspendResumeNotification(o, DEVICE_NOTIFY_WINDOW_HANDLE); ht = RegisterSuspendResumeNotification(w, DEVICE_NOTIFY_WINDOW_HANDLE);
    hu = RegisterSuspendResumeNotification(&u, DEVICE_NOTIFY_CALLBACK);
    CHECK(ho && ht && hu, "RegisterSuspendResumeNotification");
    CHECK(reg(DEVICE_NOTIFY_CALLBACK, &p, (HANDLE *)&hp) == ERROR_SUCCESS && hp, "PowerRegisterSuspendResumeNotification");
    memset(&u, 0xCC, sizeof u); memset(&p, 0xCC, sizeof p);   /* read at the registration */
    CHECK(until_logged("LOCK", 1, 1500), "logind is not asked to wait");
}
static void sleeping(void)
{
    int ms = -1;
    listen_to_sleep();
    handler_ms = 120;
    tell("sleep");
    CHECK(until_logged("UNLOCK", 1, 1500) && logged("UNLOCK", &ms) == 1 && ms >= 120 && ms < 1500, "the PC slept after %d ms", ms);
    CHECK(top.n == 1 && only.n == 1 && cb_user.n == 1 && cb_powr.n == 1, "PBT_APMSUSPEND: %ld %ld %ld %ld", top.n, only.n, cb_user.n, cb_powr.n);
    tell("wake");
    until_heard(&top, 3, 1000); until_heard(&only, 3, 200); until_heard(&cb_user, 3, 200); until_heard(&cb_powr, 3, 200);
    pump(50);
    CHECK(is(&top, 0, PBT_APMSUSPEND, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND), SHOW(top));
    CHECK(is(&only, 0, PBT_APMSUSPEND, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND), SHOW(only));
    CHECK(is(&cb_user, 0, PBT_APMSUSPEND, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND), SHOW(cb_user));
    CHECK(is(&cb_powr, 0, PBT_APMSUSPEND, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND), SHOW(cb_powr));
    CHECK(cb_user.tid && cb_user.tid != GetCurrentThreadId(), "the callback's thread");
    CHECK(until_logged("LOCK", 2, 1000), "no new lock after the wake-up");

    CHECK(unreg(hp) == ERROR_SUCCESS && UnregisterSuspendResumeNotification(ho) && UnregisterSuspendResumeNotification(hu) && UnregisterSuspendResumeNotification(ht), "unregister");
    handler_ms = 0;
    tell("sleep");
    CHECK(until_heard(&top, 4, 1000) && top.type[3] == PBT_APMSUSPEND, SHOW(top));   /* (a top-level window needs no registration) */
    CHECK(until_logged("UNLOCK", 2, 1000), "the PC does not sleep");
    CHECK(cb_user.n == 3 && cb_powr.n == 3 && only.n == 3, "told after the unregistration: %ld %ld %ld", cb_user.n, cb_powr.n, only.n);
    DestroyWindow(w); DestroyWindow(o);
}
/* a callback that takes too long: the PC sleeps after 2 s, the windows know of it before, nothing is lost or out of order */
static void slow(void)
{
    int ms = -1;
    listen_to_sleep();
    CHECK(unreg(hp) == ERROR_SUCCESS, "unregister");
    callback_ms = 2300;
    tell("sleep");
    CHECK(until_heard(&top, 1, 1000) && top.type[0] == PBT_APMSUSPEND, SHOW(top));
    CHECK(until_logged("UNLOCK", 1, 3000) && cb_user.n == 0, "the PC waited for the callback: %ld", cb_user.n);
    CHECK(logged("UNLOCK", &ms) == 1 && ms >= 2000, "the PC waited %d ms", ms);
    tell("wake");
    callback_ms = 200;
    CHECK(until_heard(&cb_user, 1, 1500), SHOW(cb_user));
    /* UnregisterSuspendResumeNotification while the callback runs: it does not run behind the return */
    for (ULONGLONG t0 = GetTickCount64(); !inside && GetTickCount64() - t0 < 1000; ) Sleep(1);
    CHECK(inside == 1, "the callback did not start");
    CHECK(UnregisterSuspendResumeNotification(hu), "unregister while it runs");
    CHECK(inside == 0 && cb_user.n == 2, "the callback still runs, %ld", cb_user.n);
    until_heard(&top, 3, 1000);
    pump(50);
    CHECK(is(&top, 0, PBT_APMSUSPEND, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND), SHOW(top));
    CHECK(is(&only, 0, PBT_APMSUSPEND, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND), SHOW(only));
    CHECK(cb_user.n == 2 && !cb_powr.n, "told after the unregistration: %ld %ld", cb_user.n, cb_powr.n);
    DestroyWindow(w); DestroyWindow(o);
}
DEFINE_GUID(g_display, 0x6fe69556, 0x704a, 0x47a0, 0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47);
DEFINE_GUID(g_ac, 0x5d3e9a59, 0xe9d5, 0x4b00, 0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48);
DEFINE_GUID(g_level, 0xa7ad8041, 0xb45a, 0x4cae, 0x87, 0xa3, 0xee, 0xcb, 0xb4, 0x68, 0xa9, 0xe1);
DEFINE_GUID(g_unknown, 0x12345678, 0x1234, 0x1234, 1, 2, 3, 4, 5, 6, 7, 8);
/* PWS-3: callbacks that come before their registration has returned and end it themselves */
enum { SELVES = 8 };
static struct self { struct heard h; HANDLE volatile handle; DWORD ended; } selves[SELVES];
static DWORD (WINAPI *reg_setting)(const GUID *, DWORD, HANDLE, HANDLE *);
static ULONG CALLBACK called_self(void *ctx, ULONG type, void *setting)
{
    struct self *s = ctx;
    if (!s->h.n) s->ended = unreg(s->handle);
    return called(&s->h, type, setting);
}
static DWORD WINAPI register_self(void *arg)
{
    subscribe_t s = { called_self, arg };
    return reg_setting(&g_ac, DEVICE_NOTIFY_CALLBACK, &s, (HANDLE *)&((struct self *)arg)->handle);
}
/* PWT-1: another thread ends the registration as soon as it sees the handle: a breakpoint stops the registering one right behind the write */
static struct self foreign;
static HANDLE written, go_on;
static LONG CALLBACK at_write(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    if (foreign.handle) { SetEvent(written); WaitForSingleObject(go_on, 2000); }   /* (0: only looked whether it can be written) */
    e->ContextRecord->Dr6 = 0;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void ended_by_another(void)
{
    CONTEXT c = { .ContextFlags = CONTEXT_DEBUG_REGISTERS };
    DWORD code = 99;
    written = CreateEventW(NULL, FALSE, FALSE, NULL); go_on = CreateEventW(NULL, FALSE, FALSE, NULL);
    void *veh = AddVectoredExceptionHandler(1, at_write);
    HANDLE t = CreateThread(NULL, 0, register_self, &foreign, CREATE_SUSPENDED, NULL);
    c.Dr0 = (DWORD_PTR)&foreign.handle;
    c.Dr7 = 1 | 1 << 16 | (sizeof(void *) == 8 ? 2 : 3) << 18;   /* writes of a pointer */
    CHECK(SetThreadContext(t, &c), "SetThreadContext");
    ResumeThread(t);
    CHECK(WaitForSingleObject(written, 1000) == 0, "not stopped at the write of the handle");
    CHECK(unreg(foreign.handle) == ERROR_SUCCESS, "unregister from another thread");
    SetEvent(go_on);
    CHECK(WaitForSingleObject(t, 1000) == 0 && GetExitCodeThread(t, &code) && code == ERROR_SUCCESS, "the registration: %lu", code);
    CloseHandle(t);
    RemoveVectoredExceptionHandler(veh);
}
static void itself(void)
{
    int early = 0;
    HMODULE powr = LoadLibraryA("powrprof.dll");
    reg_setting = (DWORD (WINAPI *)(const GUID *, DWORD, HANDLE, HANDLE *))GetProcAddress(powr, "PowerSettingRegisterNotification");
    unreg = (unreg_t)GetProcAddress(powr, "PowerSettingUnregisterNotification");
    subscribe_t a = { called, &cb_ac };
    HANDLE ha = NULL;
    CHECK(reg_setting(&g_ac, DEVICE_NOTIFY_CALLBACK, &a, &ha) == ERROR_SUCCESS && until_heard(&cb_ac, 1, 1000), "PowerSettingRegisterNotification");
    for (int i = 0; i < SELVES; i++) {
        struct self *s = &selves[i];
        DWORD code = 99;
        s->ended = 99;
        HANDLE t = CreateThread(NULL, 0, register_self, s, 0, NULL);
        for (ULONGLONG t0 = GetTickCount64(); !s->handle && GetTickCount64() - t0 < 1000; ) {}
        SuspendThread(t);   /* somewhere behind the handle: mostly where the teller was started */
        until_heard(&s->h, 1, 40);
        early += s->h.n && WaitForSingleObject(t, 0);
        ResumeThread(t);
        CHECK(WaitForSingleObject(t, 1000) == 0 && GetExitCodeThread(t, &code) && code == ERROR_SUCCESS, "the registration: %lu", code);
        CloseHandle(t);
        CHECK(until_heard(&s->h, 1, 1000), "%d: no first value", i);
    }
    CHECK(early > 0, "none of %d callbacks came before the return", SELVES);
    ended_by_another();
    tell("supply 0 42 Discharging 21000000 12000000");
    CHECK(until_heard(&cb_ac, 2, 1500) && cb_ac.value[1] == 1, "mains: %ld, %ld", cb_ac.n, cb_ac.value[1]);
    pump(50);
    for (int i = 0; i < SELVES; i++) {
        CHECK(selves[i].ended == ERROR_SUCCESS && selves[i].h.n == 1, "%d: ended with %lu, called %ld times", i, selves[i].ended, selves[i].h.n);
        CHECK(unreg(selves[i].handle) != ERROR_SUCCESS, "%d: ended twice", i);
    }
    CHECK(!foreign.h.n, "called %ld times after the end by another thread", foreign.h.n);
}
static void supply(void)
{
    typedef DWORD (WINAPI *reg_t)(const GUID *, DWORD, HANDLE, HANDLE *);
    typedef LONG (WINAPI *info_t)(int, void *, ULONG, void *, ULONG);
    HMODULE powr = LoadLibraryA("powrprof.dll");
    reg_t reg = (reg_t)GetProcAddress(powr, "PowerSettingRegisterNotification");
    info_t info = (info_t)GetProcAddress(powr, "CallNtPowerInformation");
    SYSTEM_BATTERY_STATE b;
    CHECK(info(5 /* SystemBatteryState */, NULL, 0, &b, sizeof b) == 0 && b.AcOnLine == 1 && b.BatteryPresent == 1 && !b.Charging && !b.Discharging && b.MaxCapacity == 50000 &&
          b.RemainingCapacity == 40000 && b.Rate == 0, "on mains: %d %d %d %d, %lu of %lu mWh, %ld mW", b.AcOnLine, b.BatteryPresent, b.Charging, b.Discharging, b.RemainingCapacity, b.MaxCapacity, (LONG)b.Rate);

    w = window(NULL, &top); o = window(HWND_MESSAGE, &only);
    subscribe_t a = { called, &cb_ac }, l = { called, &cb_level }, d = { called, &cb_display }, x = { called, &cb_unknown };
    HANDLE ha = NULL, hx = NULL;
    LONG early = reg(&g_ac, DEVICE_NOTIFY_CALLBACK, &a, &ha) == ERROR_SUCCESS && ha ? cb_ac.n : 99;
    CHECK(early == 0, "PowerSettingRegisterNotification: %ld", early);
    CHECK(reg(&g_unknown, DEVICE_NOTIFY_CALLBACK, &x, &hx) == ERROR_SUCCESS && hx, "an unknown setting");
    HPOWERNOTIFY hl = RegisterPowerSettingNotification(&l, &g_level, DEVICE_NOTIFY_CALLBACK), hd = RegisterPowerSettingNotification(&d, &g_display, DEVICE_NOTIFY_CALLBACK);
    CHECK(hl && hd && !cb_level.n && !cb_display.n, "RegisterPowerSettingNotification with a callback");
    until_heard(&cb_ac, 1, 1000); until_heard(&cb_level, 1, 200); until_heard(&cb_display, 1, 200);
    CHECK(cb_ac.n == 1 && cb_ac.type[0] == PBT_POWERSETTINGCHANGE && cb_ac.value[0] == 0 && cb_ac.tid != GetCurrentThreadId(), "mains at first: %ld, %lx, %ld", cb_ac.n, cb_ac.type[0], cb_ac.value[0]);
    CHECK(cb_level.n == 1 && cb_level.value[0] == 80, "level at first: %ld, %ld", cb_level.n, cb_level.value[0]);
    CHECK(cb_display.n == 1 && cb_display.value[0] == 1, "display at first: %ld, %ld", cb_display.n, cb_display.value[0]);
    HPOWERNOTIFY wa = RegisterPowerSettingNotification(o, &g_ac, DEVICE_NOTIFY_WINDOW_HANDLE), wl = RegisterPowerSettingNotification(o, &g_level, DEVICE_NOTIFY_WINDOW_HANDLE);
    CHECK(wa && wl && until_heard(&only, 2, 500) && only.value[0] == 0 && only.value[1] == 80, "windows at first: %ld, %ld %ld", only.n, only.value[0], only.value[1]);

    tell("supply 0 42 Discharging 21000000 12000000");   /* the mains goes */
    CHECK(until_heard(&cb_ac, 2, 1500) && cb_ac.value[1] == 1, "mains: %ld, %ld", cb_ac.n, cb_ac.value[1]);
    CHECK(until_heard(&cb_level, 2, 500) && cb_level.value[1] == 42, "level: %ld, %ld", cb_level.n, cb_level.value[1]);
    CHECK(until_heard(&only, 4, 500) && only.value[2] + only.value[3] == 43, "windows: %ld, %ld %ld", only.n, only.value[2], only.value[3]);
    CHECK(until_heard(&top, 1, 500) && top.type[0] == PBT_APMPOWERSTATUSCHANGE, SHOW(top));
    CHECK(in_handler.ACLineStatus == 0 && in_handler.BatteryLifePercent == 42, "GetSystemPowerStatus: %d, %d", in_handler.ACLineStatus, in_handler.BatteryLifePercent);
    CHECK(info(5, NULL, 0, &b, sizeof b) == 0 && b.AcOnLine == 0 && b.BatteryPresent == 1 && !b.Charging && b.Discharging == 1 && b.MaxCapacity == 50000 && b.RemainingCapacity == 21000 &&
          (LONG)b.Rate == -12000 && b.EstimatedTime == 6300, "on battery: %d %d, %lu mWh, %ld mW, %lu s", b.AcOnLine, b.Discharging, b.RemainingCapacity, (LONG)b.Rate, b.EstimatedTime);
    tell("event");
    tell("supply 0 41 Discharging 20500000 12000000");   /* one percent less: only who asked for the level hears it */
    CHECK(until_heard(&cb_level, 3, 1000) && cb_level.value[2] == 41, "level: %ld, %ld", cb_level.n, cb_level.value[2]);
    pump(50);
    CHECK(cb_ac.n == 2 && top.n == 1 && only.n == 5 && cb_display.n == 1 && !cb_unknown.n, "told without a change: %ld %ld %ld %ld %ld", cb_ac.n, top.n, only.n, cb_display.n, cb_unknown.n);
    /* PWS-9: a battery that counts in uAh and knows only its present voltage, or none */
    tell("charge 10000000");
    CHECK(until_logged("CHARGE", 1, 1000) && info(5, NULL, 0, &b, sizeof b) == 0 && b.MaxCapacity == 50000 && b.RemainingCapacity == 20000, "uAh: %lu of %lu mWh", b.RemainingCapacity, b.MaxCapacity);
    tell("charge");
    CHECK(until_logged("CHARGE", 2, 1000) && info(5, NULL, 0, &b, sizeof b) == 0 && b.MaxCapacity == 5000 && b.RemainingCapacity == 2000, "no voltage: %lu of %lu", b.RemainingCapacity, b.MaxCapacity);
    CHECK(UnregisterPowerSettingNotification(hl) && UnregisterPowerSettingNotification(hd) && UnregisterPowerSettingNotification(wa) && UnregisterPowerSettingNotification(wl), "unregister");
    DestroyWindow(w); DestroyWindow(o);
}
/* PWS-2: the system bus goes while the thread stays for the mains */
static void nobus(void)
{
    w = window(NULL, &top); o = window(HWND_MESSAGE, &only);
    CHECK(RegisterPowerSettingNotification(w, &g_ac, DEVICE_NOTIFY_WINDOW_HANDLE) != NULL, "RegisterPowerSettingNotification");
    CHECK(until_logged("LOCK", 1, 1500), "logind is not asked to wait");
    tell("nobus");
    CHECK(until_logged("UNLOCK", 1, 1000), "the lock is held without a bus: every sleep waits for it");
    CHECK(thread_named("tt-wts"), "nobody listens to the mains any more");
    tell("bus");
    CHECK(until_logged("BUS", 2, 3000), "tests/fake_power.py: no bus");
    CHECK(RegisterSuspendResumeNotification(o, DEVICE_NOTIFY_WINDOW_HANDLE) != NULL, "RegisterSuspendResumeNotification");
    CHECK(until_logged("LOCK", 2, 1500), "a later registration does not connect");
    tell("sleep");
    CHECK(until_heard(&only, 1, 1000) && only.type[0] == PBT_APMSUSPEND, SHOW(only));
    CHECK(until_logged("UNLOCK", 2, 1000), "the PC does not sleep");
    DestroyWindow(w); DestroyWindow(o);
}

/* PWS-4: a thread that is suspended while it reads the batteries (the file of the mains is a pipe) holds nobody else up */
static LONG (WINAPI *power_info)(int, void *, ULONG, void *, ULONG);
static DWORD WINAPI read_status(void *arg) { SYSTEM_POWER_STATUS s; return GetSystemPowerStatus(&s); }
static DWORD WINAPI read_state(void *arg) { SYSTEM_BATTERY_STATE b; return power_info(5, NULL, 0, &b, sizeof b) == 0; }
static void suspended(void)
{
    static const LPTHREAD_START_ROUTINE readers[2] = { read_status, read_state };
    power_info = (LONG (WINAPI *)(int, void *, ULONG, void *, ULONG))GetProcAddress(LoadLibraryA("powrprof.dll"), "CallNtPowerInformation");
    for (int i = 0; i < 2; i++) {
        tell("pipe");
        CHECK(until_logged("PIPE", i + 1, 1000), "no pipe");
        HANDLE t = CreateThread(NULL, 0, readers[i], NULL, 0, NULL);
        CHECK(until_logged("READER", i + 1, 1000), "%d: nobody reads", i);
        tell("feed 200");
        CHECK(SuspendThread(t) == 0, "SuspendThread");
        CHECK(until_logged("FED", i + 1, 1000), "not fed");
        HANDLE u = CreateThread(NULL, 0, read_state, NULL, 0, NULL);
        CHECK(WaitForSingleObject(u, 1000) == 0, "%d: SystemBatteryState waits for a suspended thread", i);
        ResumeThread(t);
        CHECK(WaitForSingleObject(t, 1000) == 0 && WaitForSingleObject(u, 1000) == 0, "%d: a thread hangs", i);
        CloseHandle(t); CloseHandle(u);
    }
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } modes[] = { { "idle", idle }, { "request", request }, { "late", late }, { "demand", demand }, { "sleep", sleeping }, { "slow", slow }, { "itself", itself }, { "supply", supply }, { "nobus", nobus }, { "suspended", suspended } };
    if (argc < 3) return 2;
    log_path = argv[2];
    CHECK(until_logged("READY", 1, 10000), "tests/fake_power.py did not start");
    for (size_t i = 0; i < sizeof modes / sizeof *modes; i++) if (!strcmp(argv[1], modes[i].name)) modes[i].run();
    if (!fails) printf("POWER %s OK\n", argv[1]);
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), fails ? 1 : 0);
}
