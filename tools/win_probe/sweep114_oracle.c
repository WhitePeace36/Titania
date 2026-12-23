/*
 * sweep114_oracle.c - open questions of wave 1440 on waiting, sockets and objects (frame and row format: q1440.h).
 *   timer        what becomes of a due completion routine after cancel, set, close; NtSetTimer, NtCancelTimer
 *   apc          can the issuing thread see a finished read before its completion routine is queued?
 *   apcex        NtQueueApcThreadEx and QueueUserAPC2 special calls (tests/process.c:903)
 *   sound        reset and stop while a callback runs; without a device, the error codes
 *   race         the same name created by two threads at once
 *   names        a name that belongs to an object of another type
 *   unix, mcast  AF_UNIX connect failures; interface addresses this machine does not have
 *   ssn          system call numbers past the end
 *   layout.*     where a process with and without LARGE_ADDRESS_AWARE gets its memory
 *   timezone     do the conversions follow a changed time zone at once? (the old one is put back)
 */
#include "q1440.h"
#include <ws2tcpip.h>
#include <mswsock.h>
#include <mmsystem.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#endif

/* ==== waitable timers ==== */
static volatile LONG g_calls, g_last_arg, g_tid_ok;
static LONGLONG g_when[64];
static VOID CALLBACK timer_apc(void *arg, DWORD lo, DWORD hi)
{
    LONG n = g_calls++;
    if (n < 64) g_when[n] = ((LONGLONG)hi << 32) | lo;
    g_last_arg = (LONG)(LONG_PTR)arg;
    (void)g_tid_ok;
}
static LONGLONG now_ft(void) { FILETIME f; GetSystemTimeAsFileTime(&f); return ((LONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime; }
static void timer_row(LONGLONG t0, const char *more)
{
    DWORD w1, w2;
    LONG c1;
    LONGLONG t1 = now_ft();
    w1 = SleepEx(0, TRUE);
    c1 = g_calls;
    w2 = SleepEx(30, TRUE);
    ROW("%scallbacks=%ld sleep=%lX last_arg=%ld later_callbacks=%ld sleep2=%lX first_time_ms=%lld collected_ms=%lld", more, c1, w1, g_last_arg, g_calls - c1, w2,
        c1 ? (g_when[0] - t0 + 5000) / 10000 : -1, (t1 - t0 + 5000) / 10000);
}
static void grp_timer(int arg)
{
    typedef NTS (WINAPI *ntst_t)(HANDLE, LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
    typedef NTS (WINAPI *ntct_t)(HANDLE, BOOLEAN *);
    static const char *const cn[] = { "periodic5_wait100", "due_only", "cancel", "set_again_other_arg", "set_again_no_routine", "close", "cancel_not_due", "manual_reset_due", "set_again_same_due_far",
                                      "periodic5_cancel_after100", "two_timers", "wait_nonalertable_then_alertable" };
    ntst_t nst = GET(g_nt, "NtSetTimer");
    ntct_t nct = GET(g_nt, "NtCancelTimer");
    int nt, c;
    (void)arg;
    for (nt = 0; nt < 2; nt++) for (c = 0; c < 12; c++) {
        LARGE_INTEGER due, far_;
        HANDLE t, t2 = NULL;
        LONGLONG t0, r;
        BOOLEAN prev = 0x55, state = 0x55;
        LONG period = c == 0 || c == 9 ? 5 : 0;
        DWORD e = SEED;
        char more[80];
        if (!CASE("%s.%s", nt ? "NtSetTimer" : "SetWaitableTimer", cn[c])) continue;
        due.QuadPart = c == 6 ? -10000000 : -50000;       /* 5 ms, or 1 s */
        far_.QuadPart = -100000000;
        g_calls = 0; g_last_arg = 0;
        t = CreateWaitableTimerW(NULL, c == 7, NULL);
        t0 = now_ft();
#define SET(h, d, fn, a, p) (nt ? (LONGLONG)nst(h, d, (void *)(fn), a, FALSE, p, &prev) : (LONGLONG)SetWaitableTimer(h, d, p, fn, a, FALSE))
        CALL(SET(t, &due, timer_apc, (void *)1, period));
        r = g_ret;
        if (c == 10) { t2 = CreateWaitableTimerW(NULL, FALSE, NULL); SET(t2, &due, timer_apc, (void *)2, 0); }
        if (c == 11) WaitForSingleObject(t, 1000);
        else Sleep(period ? 100 : 50);          /* not alertable */
        if (c == 2 || c == 6 || c == 9) { CALL(nt ? (LONGLONG)nct(t, &state) : (LONGLONG)CancelWaitableTimer(t)); r = g_ret; e = g_err; }
        if (c == 3) { CALL(SET(t, &due, timer_apc, (void *)7, 0)); r = g_ret; e = g_err; }
        if (c == 4) { CALL(SET(t, &far_, NULL, NULL, 0)); r = g_ret; e = g_err; }
        if (c == 8) { CALL(SET(t, &far_, timer_apc, (void *)8, 0)); r = g_ret; e = g_err; }
        if (c == 5) { CALL(CloseHandle(t)); r = g_ret; e = g_err; t = NULL; }
        g_ret = r; g_err = e;
        more[0] = 0;
        if (nt) sprintf(more, "previous_state=%X cancel_state=%X ", prev, state);
        timer_row(t0, more);
        if (t) { CancelWaitableTimer(t); CloseHandle(t); }
        if (t2) CloseHandle(t2);
        SleepEx(0, TRUE);
    }
}

/* ==== a finished read and its completion routine ==== */
static volatile LONG g_done;
static VOID CALLBACK io_done(DWORD e, DWORD n, OVERLAPPED *o) { (void)e; (void)n; (void)o; g_done++; }
static VOID CALLBACK ws_done(DWORD e, DWORD n, LPWSAOVERLAPPED o, DWORD f) { (void)e; (void)n; (void)o; (void)f; g_done++; }
static HANDLE g_kick;
static SOCKET g_ws;
static HANDLE g_wp;
static DWORD WINAPI feeder(void *p)
{
    DWORD n;
    for (;;) {
        WaitForSingleObject(g_kick, INFINITE);
        if (p) send(g_ws, "x", 1, 0); else WriteFile(g_wp, "x", 1, &n, NULL);
    }
    return 0;
}
static void grp_apc(int arg)       /* 0 socket, 1 pipe, 2 file */
{
    enum { ROUNDS = 1500 };
    static OVERLAPPED ov;
    HANDLE h = NULL;
    SOCKET l, c = INVALID_SOCKET;
    struct sockaddr_in a;
    int len = sizeof a, i, missed = 0, late = 0, never = 0, failed = 0;
    char b[8];
    WCHAR p[MAX_PATH];
    DWORD t0 = GetTickCount();
    g_kick = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!CASE("rounds")) return;
    if (arg == 0) {
        WSADATA wd;
        WSAStartup(MAKEWORD(2, 2), &wd);
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        l = socket(AF_INET, SOCK_STREAM, 0); bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 1); getsockname(l, (struct sockaddr *)&a, &len);
        c = WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED);
        connect(c, (struct sockaddr *)&a, sizeof a);
        g_ws = accept(l, NULL, NULL);
        i = 1; setsockopt(g_ws, IPPROTO_TCP, TCP_NODELAY, (char *)&i, sizeof i);
    } else if (arg == 1) {
        _snwprintf(p, MAX_PATH, L"\\\\.\\pipe\\q1440_%lu", GetCurrentProcessId());
        h = CreateNamedPipeW(p, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 4096, 4096, 0, NULL);
        g_wp = CreateFileW(p, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    } else {
        DWORD n;
        h = CreateFileW(path_in(p, L"apc.bin"), GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
        WriteFile(h, "abcdefgh", 8, &n, NULL);
        CloseHandle(h);
        h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    }
    if (arg < 2) CreateThread(NULL, 0, feeder, arg == 0 ? (void *)1 : NULL, 0, NULL);
    for (i = 0; i < ROUNDS && GetTickCount() - t0 < 9000; i++) {
        BOOL ok;
        g_done = 0;
        memset(&ov, 0, sizeof ov);
        if (arg == 0) {
            WSABUF wb;
            DWORD fl = 0;
            wb.len = 1; wb.buf = b;
            ok = !WSARecv(c, &wb, 1, NULL, &fl, &ov, ws_done) || WSAGetLastError() == WSA_IO_PENDING;
        } else ok = ReadFileEx(h, b, 1, &ov, io_done);
        if (!ok) { failed++; continue; }
        if (arg < 2) SetEvent(g_kick);
        while (*(volatile ULONG_PTR *)&ov.Internal == 0x103) YieldProcessor();
        if (SleepEx(0, TRUE) != WAIT_IO_COMPLETION || !g_done) { missed++; SleepEx(200, TRUE); if (g_done) late++; else never++; }
    }
    g_ret = missed; g_err = SEED;
    ROW("rounds=%d not_queued_yet=%d came_later=%d never=%d failed=%d", i, missed, late, never, failed);
}

/* ==== tests/process.c:886-913 ==== */
static volatile LONG g_ran;
static ULONG_PTR g_a3[3];
static VOID NTAPI apc3(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c) { g_ran++; g_a3[0] = a; g_a3[1] = b; g_a3[2] = c; }
static VOID NTAPI apc1(ULONG_PTR a) { g_ran++; g_a3[0] = a; }
static void grp_apcex(int arg)
{
    typedef NTS (WINAPI *q_t)(HANDLE, HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    typedef NTS (WINAPI *q2_t)(HANDLE, HANDLE, ULONG, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    typedef BOOL (WINAPI *u2_t)(PAPCFUNC, HANDLE, ULONG_PTR, int);
    q_t qx = GET(g_nt, "NtQueueApcThreadEx");
    q2_t qx2 = GET(g_nt, "NtQueueApcThreadEx2");
    u2_t u2 = GET(GetModuleHandleW(L"kernelbase.dll"), "QueueUserAPC2");
    static const ULONG_PTR rs[] = { 0, 1, 2, 3, 0x10000, 0x10001 };
    int i;
    (void)arg;
    if (!u2) u2 = GET(g_k32, "QueueUserAPC2");
#define APCROW(how) do { LONG at_once = g_ran; DWORD w = SleepEx(0, TRUE); how("ran_at_once=%ld ran_after_wait=%ld wait=%lX args=%d,%d,%d", at_once, g_ran, w, (int)g_a3[0], (int)g_a3[1], (int)g_a3[2]); } while (0)
    for (i = 0; i < 6; i++) if (CASE("NtQueueApcThreadEx.reserve_%lX", (unsigned long)rs[i])) { g_ran = 0; memset(g_a3, 0, sizeof g_a3); CALL(qx(GetCurrentThread(), (HANDLE)rs[i], (void *)apc3, 10, 11, 12)); APCROW(ROWST); }
    for (i = 0; i < 4; i++) if (qx2 && CASE("NtQueueApcThreadEx2.flags_%d", i)) { g_ran = 0; memset(g_a3, 0, sizeof g_a3); CALL(qx2(GetCurrentThread(), NULL, (ULONG)i, (void *)apc3, 10, 11, 12)); APCROW(ROWST); }
    for (i = 0; i < 4; i++) if (u2 && CASE("QueueUserAPC2.flags_%d", i)) { g_ran = 0; memset(g_a3, 0, sizeof g_a3); CALL(u2(apc1, GetCurrentThread(), 9, i)); APCROW(ROW); }
    if (CASE("NtQueueApcThread.null_routine")) {
        PF(NTS, (WINAPI *q))(HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR) = GET(g_nt, "NtQueueApcThread");
        g_ran = 0;
        CALL(q(GetCurrentThread(), NULL, 0, 0, 0));
        ROWST(NULL);        /* the wait would call the null routine */
    }
}

/* ==== sound ==== */
static volatile LONG g_cb_in, g_cb_out, g_nested;
static HWAVEOUT g_wo;
static void CALLBACK wave_cb(HWAVEOUT h, UINT m, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)p1; (void)p2;
    if (m != WOM_DONE && m != WIM_DATA) return;
    g_cb_in++;
    if (inst && g_cb_in == 1) g_nested = (LONG)waveOutReset(g_wo);
    Sleep(200);
    g_cb_out++;
}
static void grp_sound(int arg)
{
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 8000, 8000, 1, 8, 0 };
    HWAVEIN wi = NULL;
    HMIDIOUT mo = NULL;
    HMIDIIN mi = NULL;
    HMIDISTRM ms = NULL;
    UINT dev = 0;
    static char data[2][8000];
    WAVEHDR hd[2];
    int i, k;
    (void)arg;
    INFO("devices", "waveOut=%u waveIn=%u midiOut=%u midiIn=%u", waveOutGetNumDevs(), waveInGetNumDevs(), midiOutGetNumDevs(), midiInGetNumDevs());
#define MM(name, expr) if (CASE("%s", name)) { CALL(expr); g_err = SEED; ROW(NULL); }
    MM("waveOutOpen.mapper", waveOutOpen(&g_wo, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL)); if (g_wo) { waveOutClose(g_wo); g_wo = NULL; }
    MM("waveOutOpen.0", waveOutOpen(&g_wo, 0, &wf, 0, 0, CALLBACK_NULL)); if (g_wo) { waveOutClose(g_wo); g_wo = NULL; }
    MM("waveInOpen.mapper", waveInOpen(&wi, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL)); if (wi) { waveInClose(wi); wi = NULL; }
    MM("midiOutOpen.mapper", midiOutOpen(&mo, MIDI_MAPPER, 0, 0, CALLBACK_NULL)); if (mo) { midiOutClose(mo); mo = NULL; }
    MM("midiOutOpen.0", midiOutOpen(&mo, 0, 0, 0, CALLBACK_NULL)); if (mo) { midiOutClose(mo); mo = NULL; }
    MM("midiInOpen.0", midiInOpen(&mi, 0, 0, 0, CALLBACK_NULL)); if (mi) { midiInClose(mi); mi = NULL; }
    MM("midiStreamOpen.0", midiStreamOpen(&ms, &dev, 1, 0, 0, CALLBACK_NULL)); if (ms) { midiStreamClose(ms); ms = NULL; }
    MM("waveOutReset.null", waveOutReset(NULL));
    MM("waveInStop.null", waveInStop(NULL));
    MM("midiOutReset.null", midiOutReset(NULL));
    for (k = 0; k < 3; k++) {       /* 0 reset from outside, 1 reset from inside the callback, 2 waveIn stop */
        DWORD t0;
        LONG in, out;
        if (!CASE("callback_running.%s", k == 0 ? "waveOutReset" : k == 1 ? "waveOutReset.inside" : "waveInStop_then_Reset")) continue;
        g_cb_in = g_cb_out = 0; g_nested = -1; g_wo = NULL;
        if (k < 2 ? waveOutOpen(&g_wo, WAVE_MAPPER, &wf, (DWORD_PTR)wave_cb, (DWORD_PTR)k, CALLBACK_FUNCTION) : waveInOpen(&wi, WAVE_MAPPER, &wf, (DWORD_PTR)wave_cb, 0, CALLBACK_FUNCTION)) { SKIPROW("no_device"); continue; }
        memset(hd, 0, sizeof hd);
        for (i = 0; i < 2; i++) {
            hd[i].lpData = data[i]; hd[i].dwBufferLength = i ? 8000 : 400;
            if (k < 2) { waveOutPrepareHeader(g_wo, &hd[i], sizeof hd[i]); waveOutWrite(g_wo, &hd[i], sizeof hd[i]); }
            else { waveInPrepareHeader(wi, &hd[i], sizeof hd[i]); waveInAddBuffer(wi, &hd[i], sizeof hd[i]); }
        }
        if (k == 2) waveInStart(wi);
        for (t0 = GetTickCount(); !g_cb_in && GetTickCount() - t0 < 2000;) Sleep(1);
        t0 = GetTickCount();
        CALL(k < 2 ? waveOutReset(g_wo) : waveInStop(wi));
        in = g_cb_in; out = g_cb_out;
        g_err = SEED;
        t0 = GetTickCount() - t0;
        Sleep(700);
        ROW("callbacks_started=%ld ended_when_it_returned=%ld took_over_100ms=%d nested=%ld later_ended=%ld", in, out, t0 > 100, g_nested, g_cb_out);
        if (k < 2) { waveOutReset(g_wo); waveOutClose(g_wo); } else { waveInReset(wi); waveInClose(wi); }
    }
}

/* ==== two threads, one name ==== */
static HANDLE g_start[2], g_fin[2];
static HANDLE g_obj[2];
static DWORD g_oe[2];
static int g_kind, g_round;
static SC_HANDLE g_scm;
static HANDLE race_create(int kind, int round)
{
    WCHAR n[MAX_PATH], f[64];
    HANDLE h;
    _snwprintf(f, 64, L"q1440r%d_%d_%d", kind, round, g_from);
    SetLastError(SEED);
    switch (kind) {
    case 0: h = CreateFileW(path_in(n, f), GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, 0, NULL); break;
    case 1: h = CreateFileW(path_in(n, f), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); break;
    case 2: h = CreateEventW(NULL, TRUE, FALSE, f); break;
    case 3: h = CreateMutexW(NULL, FALSE, f); break;
    case 4: h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, f); break;
    case 5: h = CreateJobObjectW(NULL, f); break;
    default: h = (HANDLE)CreateServiceW(g_scm, f, f, DELETE | SERVICE_QUERY_CONFIG, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE, L"C:\\q1440\\none.exe", NULL, NULL, NULL, NULL, NULL); break;
    }
    if (h == INVALID_HANDLE_VALUE) h = NULL;
    return h;
}
static DWORD WINAPI racer(void *p)
{
    int i = (int)(ULONG_PTR)p;
    for (;;) {
        WaitForSingleObject(g_start[i], INFINITE);
        g_obj[i] = race_create(g_kind, g_round);
        g_oe[i] = GetLastError();
        SetEvent(g_fin[i]);
    }
    return 0;
}
static void grp_race(int arg)
{
    static const char *const kn[] = { "CreateFile.OPEN_ALWAYS", "CreateFile.CREATE_ALWAYS", "CreateEvent", "CreateMutex", "CreateFileMapping", "CreateJobObject", "CreateService" };
    PF(BOOL, (WINAPI *cmp))(HANDLE, HANDLE) = GET(GetModuleHandleW(L"kernelbase.dll"), "CompareObjectHandles");
    int k, i;
    (void)arg;
    g_scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    for (i = 0; i < 2; i++) { g_start[i] = CreateEventW(NULL, FALSE, FALSE, NULL); g_fin[i] = CreateEventW(NULL, FALSE, FALSE, NULL); }
    for (i = 0; i < 2; i++) CreateThread(NULL, 0, racer, (void *)(ULONG_PTR)i, 0, NULL);
    for (k = 0; k < 7; k++) {
        int rounds = k == 6 ? 30 : 300, both_new = 0, one_new = 0, none_new = 0, both_ok = 0, same = 0;
        DWORD other = 0;
        if (!CASE("%s", kn[k])) continue;
        if (k == 6 && !g_scm) { SKIPROW("no_service_manager"); continue; }
        g_kind = k;
        for (g_round = 0; g_round < rounds; g_round++) {
            int nw = 0;
            SetEvent(g_start[0]); SetEvent(g_start[1]);
            WaitForMultipleObjects(2, g_fin, TRUE, 5000);
            for (i = 0; i < 2; i++) {
                /* created: files 0, objects and services: a handle and an untouched or zero last error */
                if (g_obj[i] && g_oe[i] != ERROR_ALREADY_EXISTS) nw++;
                if (g_oe[i] && g_oe[i] != SEED && g_oe[i] != ERROR_ALREADY_EXISTS) other = g_oe[i];
            }
            if (nw == 2) both_new++; else if (nw == 1) one_new++; else none_new++;
            if (g_obj[0] && g_obj[1]) { both_ok++; if (k < 6 && cmp && cmp(g_obj[0], g_obj[1])) same++; }
            for (i = 0; i < 2; i++) if (g_obj[i]) { if (k == 6) { DeleteService((SC_HANDLE)g_obj[i]); CloseServiceHandle((SC_HANDLE)g_obj[i]); } else CloseHandle(g_obj[i]); }
        }
        g_ret = both_new; g_err = SEED;
        ROW("rounds=%d both_created=%d one_created=%d none_created=%d both_succeeded=%d same_object=%d other_error=%lu", rounds, both_new, one_new, none_new, both_ok, same, other);
    }
}

/* ==== a name of another type ==== */
static void grp_names(int arg)
{
    typedef NTS (WINAPI *nioc_t)(HANDLE *, DWORD, OAttr *, ULONG);
    typedef NTS (WINAPI *nwcp_t)(HANDLE *, DWORD, OAttr *);
    typedef NTS (WINAPI *nev_t)(HANDLE *, DWORD, OAttr *, int, BOOLEAN);
    typedef NTS (WINAPI *nsec_t)(HANDLE *, DWORD, OAttr *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
    typedef NTS (WINAPI *nopen_t)(HANDLE *, DWORD, OAttr *);
    static const char *const first[] = { "none", "completion_port", "event", "mutex", "semaphore", "section", "timer", "job" };
    static const char *const second[] = { "CreateEvent", "CreateMutex", "CreateSemaphore", "CreateFileMapping", "CreateWaitableTimer", "CreateJobObject", "OpenEvent", "OpenMutex", "OpenSemaphore",
        "OpenFileMapping", "OpenWaitableTimer", "OpenJobObject", "NtCreateIoCompletion", "NtCreateIoCompletion.OPENIF", "NtCreateWaitCompletionPacket", "NtCreateWaitCompletionPacket.OPENIF", "NtCreateEvent",
        "NtCreateEvent.OPENIF", "NtCreateSection", "NtCreateSection.OPENIF", "NtOpenIoCompletion", "NtOpenEvent" };
    int f, s;
    DWORD ses = 0;
    (void)arg;
    ProcessIdToSessionId(GetCurrentProcessId(), &ses);
    for (f = 0; f < 8; f++) for (s = 0; s < 22; s++) {
        WCHAR n[64], full[160];
        HANDLE a = NULL, h = NULL;
        UStr us;
        OAttr oa;
        LARGE_INTEGER z;
        if (!CASE("%s.%s", first[f], second[s])) continue;
        _snwprintf(n, 64, L"q1440n%d_%d_%d_%d", f, s, g_from, (int)sizeof(void *));
        if (ses) _snwprintf(full, 160, L"\\Sessions\\%lu\\BaseNamedObjects\\%ls", ses, n); else _snwprintf(full, 160, L"\\BaseNamedObjects\\%ls", n);
        us.Buffer = full; us.Length = (USHORT)(wcslen(full) * 2); us.MaximumLength = us.Length;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa; oa.ObjectName = &us; oa.Attributes = 0x40;
        z.QuadPart = 4096;
        switch (f) {
        case 1: ((nioc_t)GET(g_nt, "NtCreateIoCompletion"))(&a, 0x1F0003, &oa, 0); break;
        case 2: a = CreateEventW(NULL, TRUE, FALSE, n); break;
        case 3: a = CreateMutexW(NULL, FALSE, n); break;
        case 4: a = CreateSemaphoreW(NULL, 0, 1, n); break;
        case 5: a = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, n); break;
        case 6: a = CreateWaitableTimerW(NULL, TRUE, n); break;
        case 7: a = CreateJobObjectW(NULL, n); break;
        }
        if (f && !a) { SKIPROW("first_failed"); continue; }
        if (s == 13 || s == 15 || s == 17 || s == 19) oa.Attributes |= 0x80;     /* OBJ_OPENIF */
        switch (s) {
        case 0: CALL((h = CreateEventW(NULL, TRUE, FALSE, n)) != NULL); break;
        case 1: CALL((h = CreateMutexW(NULL, FALSE, n)) != NULL); break;
        case 2: CALL((h = CreateSemaphoreW(NULL, 0, 1, n)) != NULL); break;
        case 3: CALL((h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, n)) != NULL); break;
        case 4: CALL((h = CreateWaitableTimerW(NULL, TRUE, n)) != NULL); break;
        case 5: CALL((h = CreateJobObjectW(NULL, n)) != NULL); break;
        case 6: CALL((h = OpenEventW(SYNCHRONIZE, FALSE, n)) != NULL); break;
        case 7: CALL((h = OpenMutexW(SYNCHRONIZE, FALSE, n)) != NULL); break;
        case 8: CALL((h = OpenSemaphoreW(SYNCHRONIZE, FALSE, n)) != NULL); break;
        case 9: CALL((h = OpenFileMappingW(FILE_MAP_READ, FALSE, n)) != NULL); break;
        case 10: CALL((h = OpenWaitableTimerW(SYNCHRONIZE, FALSE, n)) != NULL); break;
        case 11: CALL((h = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, n)) != NULL); break;
        case 12: case 13: CALL(((nioc_t)GET(g_nt, "NtCreateIoCompletion"))(&h, 0x1F0003, &oa, 0)); break;
        case 14: case 15: CALL(((nwcp_t)GET(g_nt, "NtCreateWaitCompletionPacket"))(&h, 1, &oa)); break;
        case 16: case 17: CALL(((nev_t)GET(g_nt, "NtCreateEvent"))(&h, 0x1F0003, &oa, 0, FALSE)); break;
        case 18: case 19: CALL(((nsec_t)GET(g_nt, "NtCreateSection"))(&h, 0xF001F, &oa, &z, PAGE_READWRITE, SEC_COMMIT, NULL)); break;
        case 20: CALL(((nopen_t)GET(g_nt, "NtOpenIoCompletion"))(&h, 1, &oa)); break;
        case 21: CALL(((nopen_t)GET(g_nt, "NtOpenEvent"))(&h, 1, &oa)); break;
        }
        if (s < 12) ROW(NULL); else ROWST("handle=%d", h != NULL);
        if (h) CloseHandle(h);
        if (a) CloseHandle(a);
    }
}

/* ==== AF_UNIX ==== */
typedef struct { USHORT family; char path[108]; } Sun;
static SOCKET g_cs;
static Sun g_sa;
static volatile LONG g_crc, g_cerr, g_cfin;
static DWORD WINAPI connector(void *p) { (void)p; g_crc = connect(g_cs, (struct sockaddr *)&g_sa, sizeof g_sa); g_cerr = g_crc ? WSAGetLastError() : 0; g_cfin = 1; return 0; }
static void sun(Sun *s, const WCHAR *name) { WCHAR p[MAX_PATH]; memset(s, 0, sizeof *s); s->family = AF_UNIX; WideCharToMultiByte(CP_UTF8, 0, path_in(p, name), -1, s->path, 107, NULL, NULL); }
static void grp_unix(int arg)
{
    static const char *const cn[] = { "missing_path", "missing_folder", "file_that_is_no_socket", "dead_socket_file", "full_backlog", "bound_not_listening", "empty_path", "directory" };
    static const char *const hn[] = { "blocking", "nonblocking", "ConnectEx" };
    WSADATA wd;
    int c, k, i;
    GUID ge = WSAID_CONNECTEX;
    (void)arg;
    WSAStartup(MAKEWORD(2, 2), &wd);
    {
        SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
        INFO("socket", "created=%d", s != INVALID_SOCKET);
        if (s == INVALID_SOCKET) return;
        closesocket(s);
    }
    for (c = 0; c < 8; c++) for (k = 0; k < 3; k++) {
        SOCKET s, l = INVALID_SOCKET, extra[64];
        WCHAR p[MAX_PATH], nm[32];
        u_long nb = 1;
        int nex = 0;
        DWORD n;
        if (!CASE("connect.%s.%s", cn[c], hn[k])) continue;
        _snwprintf(nm, 32, c == 1 ? L"none\\u%d_%d" : L"u%d_%d", c, k);
        sun(&g_sa, nm);
        if (c == 2) CloseHandle(CreateFileW(path_in(p, nm), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
        if (c == 7) CreateDirectoryW(path_in(p, nm), NULL);
        if (c == 6) memset(g_sa.path, 0, sizeof g_sa.path);
        if (c >= 3 && c <= 5) {
            l = socket(AF_UNIX, SOCK_STREAM, 0);
            bind(l, (struct sockaddr *)&g_sa, sizeof g_sa);
            if (c != 5) listen(l, 1);
            if (c == 3) { closesocket(l); l = INVALID_SOCKET; }
            if (c == 4) for (i = 0; i < 64; i++) {      /* non-blocking connections until one is not taken at once */
                extra[nex] = socket(AF_UNIX, SOCK_STREAM, 0);
                ioctlsocket(extra[nex], FIONBIO, &nb);
                nex++;
                if (connect(extra[nex - 1], (struct sockaddr *)&g_sa, sizeof g_sa)) break;
            }
        }
        s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (k == 0) {
            HANDLE t;
            g_cs = s; g_cfin = 0; g_crc = 99; g_cerr = 99;
            t = CreateThread(NULL, 0, connector, NULL, 0, NULL);
            n = WaitForSingleObject(t, 1500);
            g_ret = g_crc; g_err = (DWORD)g_cerr;
            ROW("waits_over_1500ms=%d taken_before=%d", n == WAIT_TIMEOUT, nex);
            closesocket(s);
            WaitForSingleObject(t, 1000);
        } else if (k == 1) {
            fd_set w, x;
            struct timeval tv = { 0, 300000 };
            int so = 0, len = sizeof so, r, again;
            LONGLONG r0;
            DWORD e0;
            ioctlsocket(s, FIONBIO, &nb);
            CALL(connect(s, (struct sockaddr *)&g_sa, sizeof g_sa));
            r0 = g_ret; e0 = g_err;
            FD_ZERO(&w); FD_ZERO(&x); FD_SET(s, &w); FD_SET(s, &x);
            r = select(0, NULL, &w, &x, &tv);
            getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so, &len);
            again = connect(s, (struct sockaddr *)&g_sa, sizeof g_sa) ? WSAGetLastError() : 0;
            g_ret = r0; g_err = r0 ? e0 : SEED;
            ROW("select=%d writable=%d except=%d so_error=%d second_connect=%d taken_before=%d", r, FD_ISSET(s, &w) != 0, FD_ISSET(s, &x) != 0, so, again, nex);
        } else {
            LPFN_CONNECTEX cx = NULL;
            OVERLAPPED ov;
            Sun me;
            DWORD fl = 0;
            int ok, bd;
            CALL(WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &ge, sizeof ge, &cx, sizeof cx, &n, NULL, NULL));
            if (!cx) { ROW("no ConnectEx for this family"); }
            else {
                memset(&me, 0, sizeof me);
                me.family = AF_UNIX;
                bd = bind(s, (struct sockaddr *)&me, sizeof me) ? WSAGetLastError() : 0;
                memset(&ov, 0, sizeof ov);
                ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                CALL(cx(s, (struct sockaddr *)&g_sa, sizeof g_sa, NULL, 0, NULL, &ov));
                ok = g_ret || g_err == WSA_IO_PENDING ? (int)WaitForSingleObject(ov.hEvent, 500) : -1;
                n = 0;
                if (!ok && !WSAGetOverlappedResult(s, &ov, &n, FALSE, &fl)) n = (DWORD)WSAGetLastError();
                ROW("bind=%d wait=%d result_error=%lu internal=%08lX taken_before=%d", bd, ok, n, (unsigned long)ov.Internal, nex);
            }
        }
        if (k) closesocket(s);
        for (i = 0; i < nex; i++) closesocket(extra[i]);
        if (l != INVALID_SOCKET) closesocket(l);
    }
    for (c = 0; c < 6; c++) {
        static const char *const bn[] = { "missing_folder", "existing_file", "directory", "in_use", "empty_path", "relative" };
        static const WCHAR *const pn[] = { L"none\\b", L"bfile", L"bdir", L"bused", L"", L"" };
        SOCKET s, l = INVALID_SOCKET;
        WCHAR p[MAX_PATH];
        if (!CASE("bind.%s", bn[c])) continue;
        sun(&g_sa, pn[c]);
        if (c == 1) CloseHandle(CreateFileW(path_in(p, pn[c]), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
        if (c == 2) CreateDirectoryW(path_in(p, pn[c]), NULL);
        if (c == 3) { l = socket(AF_UNIX, SOCK_STREAM, 0); bind(l, (struct sockaddr *)&g_sa, sizeof g_sa); }
        if (c >= 4) memset(g_sa.path, 0, sizeof g_sa.path);
        if (c == 5) { SetCurrentDirectoryW(g_dir); strcpy(g_sa.path, "rel.sock"); }
        s = socket(AF_UNIX, SOCK_STREAM, 0);
        CALL(bind(s, (struct sockaddr *)&g_sa, sizeof g_sa));
        if (!g_ret) g_err = SEED;
        ROW(NULL);
        closesocket(s);
        if (l != INVALID_SOCKET) closesocket(l);
        SetCurrentDirectoryW(L"C:\\");
    }
}

/* ==== addresses this machine does not have ==== */
static void grp_mcast(int arg)
{
    static const struct { const char *n; DWORD group, ifc; } m[] = { { "foreign_interface", 0xEF010203, 0xC0000237 }, { "any_interface", 0xEF010203, 0 }, { "loopback_interface", 0xEF010203, 0x7F000001 },
        { "index_1", 0xEF010203, 1 }, { "index_9999", 0xEF010203, 9999 }, { "not_multicast", 0xC0000201, 0 }, { "broadcast_interface", 0xEF010203, 0xFFFFFFFF } };
    static const DWORD ba[] = { 0xC0000237, 0xE0000001, 0xFFFFFFFF, 0x7F000002, 0x7FFFFFFF };
    WSADATA wd;
    int i, k;
    (void)arg;
    WSAStartup(MAKEWORD(2, 2), &wd);
    for (i = 0; i < 7; i++) for (k = 0; k < 2; k++) {
        SOCKET s;
        struct ip_mreq mr;
        struct sockaddr_in a;
        int again, drop, drop2;
        LONGLONG r;
        DWORD e;
        if (!CASE("IP_ADD_MEMBERSHIP.%s.%s", m[i].n, k ? "bound" : "unbound")) continue;
        s = socket(AF_INET, SOCK_DGRAM, 0);
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        if (k) bind(s, (struct sockaddr *)&a, sizeof a);
        mr.imr_multiaddr.s_addr = htonl(m[i].group); mr.imr_interface.s_addr = htonl(m[i].ifc);
        CALL(setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, (char *)&mr, sizeof mr));
        r = g_ret; e = g_ret ? g_err : SEED;
        again = setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, (char *)&mr, sizeof mr) ? WSAGetLastError() : 0;
        drop = setsockopt(s, IPPROTO_IP, IP_DROP_MEMBERSHIP, (char *)&mr, sizeof mr) ? WSAGetLastError() : 0;
        drop2 = setsockopt(s, IPPROTO_IP, IP_DROP_MEMBERSHIP, (char *)&mr, sizeof mr) ? WSAGetLastError() : 0;
        g_ret = r; g_err = e;
        ROW("again=%d drop=%d drop_again=%d", again, drop, drop2);
        closesocket(s);
    }
    for (i = 0; i < 2; i++) if (CASE("IP_MULTICAST_IF.%s", i ? "loopback" : "foreign")) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
        DWORD v = htonl(i ? 0x7F000001 : 0xC0000237);
        CALL(setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, (char *)&v, 4));
        if (!g_ret) g_err = SEED;
        ROW(NULL);
        closesocket(s);
    }
    for (i = 0; i < 5; i++) for (k = 0; k < 3; k++) {
        struct sockaddr_in a;
        SOCKET s;
        if (!CASE("bind.%s.%08lX", k == 0 ? "tcp" : k == 1 ? "udp" : "tcp_overlapped", ba[i])) continue;
        s = WSASocketW(AF_INET, k == 1 ? SOCK_DGRAM : SOCK_STREAM, 0, NULL, 0, k == 2 ? WSA_FLAG_OVERLAPPED : 0);
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(ba[i]);
        CALL(bind(s, (struct sockaddr *)&a, sizeof a));
        if (!g_ret) g_err = SEED;
        ROW(NULL);
        closesocket(s);
    }
}

/* ==== system call numbers past the end ==== */
#if !defined(_WIN64)
static NTS __declspec(naked) wow_call(DWORD number, void *gate)
{
#ifdef _MSC_VER
    __asm { mov eax, [esp + 4]
            mov edx, [esp + 8]
            call edx
            ret }
#else
    (void)number; (void)gate;
    __asm__("movl 4(%esp), %eax\n\tmovl 8(%esp), %edx\n\tcall *%edx\n\tret");
#endif
}
#endif
static void grp_ssn(int arg)
{
    static const DWORD num[] = { 0x1E9, 0x1EA, 0x1F0, 0x1FD, 0x200, 0x300, 0x7FF, 0xFFF, 0x1FFF, 0x2000, 0x2FFF, 0x3FFF, 0x4000 };
    int i;
    (void)arg;
#ifdef _WIN64
    {
        static const BYTE code[] = { 0x49, 0x89, 0xCA, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
        BYTE *x = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        for (i = 0; i < 13; i++) if (CASE("syscall.%lX", num[i])) {
            memcpy(x, code, sizeof code);
            memcpy(x + 4, &num[i], 4);
            CALL(((NTS (WINAPI *)(void *, void *, void *, void *))(void *)x)(NULL, NULL, NULL, NULL));
            ROWST(NULL);
        }
    }
#else
    {
        const BYTE *c = GET(g_nt, "NtClose");
        void *gate = NULL;
        if (c && c[0] == 0xB8 && c[5] == 0xBA) memcpy(&gate, c + 6, 4);
        for (i = 3; i < 13; i++) if (CASE("gate.%lX", num[i])) {
            if (!gate) { SKIPROW("no_gate"); continue; }
            CALL(wow_call(num[i], gate));
            ROWST(NULL);
        }
    }
#endif
}

/* ==== where the memory of a process lies ==== */
static const char *zone(const void *p)
{
    unsigned long long v = (ULONG_PTR)p;
    return !v ? "null" : v < 0x80000000u ? "below_2G" : v < 0x100000000ULL ? "2G-4G" : v < 0x7F0000000000ULL ? "above_4G" : "near_128T";
}
static void place(const char *what, const void *p)
{
    if (!CASE("%s", what)) return;
    g_ret = p != NULL; g_err = SEED;
    ROW("%s", zone(p));
    INFO(what, "address=%p", p);        /* the address itself differs between the runs */
}
static DWORD WINAPI where_thread(void *p) { int x; ((void **)p)[0] = &x; ((void **)p)[1] = NtCurrentTeb(); ((void **)p)[2] = malloc(100); return 0; }
static void grp_layout(int arg)
{
    SYSTEM_INFO a, b;
    MEMORYSTATUSEX ms = { sizeof ms, 0, 0, 0, 0, 0, 0, 0, 0 };
    int on_stack = 0, i;
    void *t[3] = { NULL, NULL, NULL }, *teb = NtCurrentTeb(), *peb;
    HANDLE s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x100000, NULL), th;
    char k[60];
    (void)arg;
    GetSystemInfo(&a);
    GetNativeSystemInfo(&b);
    GlobalMemoryStatusEx(&ms);
    INFO("GetSystemInfo", "min=%p max=%p native_min=%p native_max=%p arch=%u native_arch=%u", a.lpMinimumApplicationAddress, a.lpMaximumApplicationAddress, b.lpMinimumApplicationAddress,
         b.lpMaximumApplicationAddress, a.wProcessorArchitecture, b.wProcessorArchitecture);
    INFO("GlobalMemoryStatusEx", "total_virtual=%llX", ms.ullTotalVirtual);
    peb = *(void **)((BYTE *)teb + 12 * sizeof(void *));
    place("main_stack", &on_stack);
    place("TEB", teb);
    place("PEB", peb);
    place("process_parameters", *(void **)((BYTE *)peb + 4 * sizeof(void *)));
    place("process_heap", GetProcessHeap());
    place("HeapAlloc.100", HeapAlloc(GetProcessHeap(), 0, 100));
    place("HeapAlloc.4M", HeapAlloc(GetProcessHeap(), 0, 4 << 20));
    place("HeapCreate", HeapCreate(0, 0, 0));
    place("exe", GetModuleHandleW(NULL));
    place("ntdll", g_nt);
    place("kernel32", g_k32);
    place("kernelbase", GetModuleHandleW(L"kernelbase.dll"));
    place("user32", LoadLibraryW(L"user32.dll"));
    place("winhttp", LoadLibraryW(L"winhttp.dll"));
    for (i = 0; i < 3; i++) {
        static const SIZE_T z[] = { 0x10000, 0x1000000, 0x10000000 };
        snprintf(k, sizeof k, "VirtualAlloc.%lX", (unsigned long)z[i]); place(k, VirtualAlloc(NULL, z[i], MEM_RESERVE, PAGE_NOACCESS));
        snprintf(k, sizeof k, "VirtualAlloc.TOP_DOWN.%lX", (unsigned long)z[i]); place(k, VirtualAlloc(NULL, z[i], MEM_RESERVE | MEM_TOP_DOWN, PAGE_NOACCESS));
    }
    place("MapViewOfFile", MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0));
    th = CreateThread(NULL, 0, where_thread, t, 0, NULL);
    WaitForSingleObject(th, 3000);
    place("thread_stack", t[0]);
    place("thread_TEB", t[1]);
    place("thread_malloc", t[2]);
    if (CASE("total_reservable")) {        /* how much fits in all, in 16 MiB pieces, at most 8 GiB */
        int n = 0;
        while (n < 512 && VirtualAlloc(NULL, 0x1000000, MEM_RESERVE, PAGE_NOACCESS)) n++;
        g_err = n < 512 ? GetLastError() : SEED; g_ret = n;
        ROW("pieces_of_16M%s", n == 512 ? " (stopped)" : "");
    }
}

/* ==== the time zone ==== */
typedef struct { volatile LONG ask, answered; LONG local_minus_system, filetime_minus, specific; } TzShare;
static LONG minutes(const SYSTEMTIME *a, const SYSTEMTIME *b)
{
    FILETIME x, y;
    LONGLONG d;
    SystemTimeToFileTime(a, &x); SystemTimeToFileTime(b, &y);
    d = (LONGLONG)((((ULONGLONG)x.dwHighDateTime << 32) | x.dwLowDateTime) - (((ULONGLONG)y.dwHighDateTime << 32) | y.dwLowDateTime));
    return (LONG)((d + (d < 0 ? -300000000 : 300000000)) / 600000000);
}
static void tz_measure(TzShare *t)
{
    SYSTEMTIME s, l, u = { 2025, 1, 3, 15, 12, 0, 0, 0 }, o;
    FILETIME f, g;
    GetSystemTime(&s); GetLocalTime(&l);
    t->local_minus_system = minutes(&l, &s);
    SystemTimeToFileTime(&s, &f); FileTimeToLocalFileTime(&f, &g); FileTimeToSystemTime(&g, &o);
    t->filetime_minus = minutes(&o, &s);
    SystemTimeToTzSpecificLocalTime(NULL, &u, &o);
    t->specific = minutes(&o, &u);
}
static int tz_child(const char *name)
{
    HANDLE m = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name);
    TzShare *t = m ? MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *t) : NULL;
    DWORD t0 = GetTickCount();
    if (!t) return 1;
    tz_measure(t);          /* the process has used its zone before the change */
    t->answered = 1;
    while (GetTickCount() - t0 < 8000) {
        if (t->ask != t->answered) { LONG q = t->ask; if (q < 0) return 0; tz_measure(t); InterlockedExchange(&t->answered, q); }
        Sleep(1);
    }
    return 0;
}
static void grp_timezone(int arg)
{
    DYNAMIC_TIME_ZONE_INFORMATION old, d;
    TIME_ZONE_INFORMATION tz;
    TzShare *t, me;
    char name[64], cmd[MAX_PATH + 100], exe[MAX_PATH];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    TOKEN_PRIVILEGES tp;
    HANDLE tok, m;
    LONG q = 1;
    int i;
    (void)arg;
    GetDynamicTimeZoneInformation(&old);
    tp.PrivilegeCount = 1; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok);
    LookupPrivilegeValueW(NULL, L"SeTimeZonePrivilege", &tp.Privileges[0].Luid);
    AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
    snprintf(name, sizeof name, "q1440tz_%lu", GetCurrentProcessId());
    m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *t, name);
    t = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *t);
    t->ask = 1;
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" tz %s", exe, name);
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return;
    for (i = 0; i < 3000 && t->answered != 1; i++) Sleep(1);
    tz_measure(&me);
    INFO("before", "local=%ld filetime=%ld specific=%ld child_local=%ld child_filetime=%ld child_specific=%ld", me.local_minus_system, me.filetime_minus, me.specific, t->local_minus_system, t->filetime_minus, t->specific);
    for (i = 0; i < 4; i++) {       /* fixed offsets without daylight time */
        static const LONG bias[] = { -330, 210, -765, 0 };
        TzShare again;
        if (!CASE("%s.bias%ld", i & 1 ? "SetDynamicTimeZoneInformation" : "SetTimeZoneInformation", bias[i])) continue;
        memset(&d, 0, sizeof d); memset(&tz, 0, sizeof tz);
        d.Bias = tz.Bias = bias[i];
        wcscpy(d.StandardName, L"Q1440"); wcscpy(d.DaylightName, L"Q1440"); wcscpy(tz.StandardName, L"Q1440"); wcscpy(tz.DaylightName, L"Q1440");
        d.DynamicDaylightTimeDisabled = TRUE;
        if (i & 1) CALL(SetDynamicTimeZoneInformation(&d)); else CALL(SetTimeZoneInformation(&tz));
        tz_measure(&me);
        t->ask = ++q;
        { DWORD t0 = GetTickCount(); while (t->answered != q && GetTickCount() - t0 < 1000) SwitchToThread(); }
        again = *t;
        ROW("expected=%ld local=%ld filetime=%ld specific=%ld child_local=%ld child_filetime=%ld child_specific=%ld", -bias[i], me.local_minus_system, me.filetime_minus, me.specific, again.local_minus_system,
            again.filetime_minus, again.specific);
    }
    INFO("restore", "ok=%d", SetDynamicTimeZoneInformation(&old));
    t->ask = -1;
    WaitForSingleObject(pi.hProcess, 2000);
    TerminateProcess(pi.hProcess, 0);
}

static const Group groups[] = {
    { "sync_env", grp_env, 0, 0, 10000 },
    { "timer", grp_timer, 0, 0, 10000 },
    { "apc.WSARecv", grp_apc, 0, 0, 12000 },
    { "apc.ReadFileEx_pipe", grp_apc, 1, 0, 12000 },
    { "apc.ReadFileEx_file", grp_apc, 2, 0, 12000 },
    { "apcex", grp_apcex, 0, 0, 5000 },
    { "sound", grp_sound, 0, 0, 12000 },
    { "race", grp_race, 0, 0, 15000 },
    { "names", grp_names, 0, 0, 10000 },
    { "unix", grp_unix, 0, 0, 20000 },
    { "mcast", grp_mcast, 0, 0, 10000 },
    { "ssn", grp_ssn, 0, 0, 10000 },
    { "layout.nolaa", grp_layout, 0, 1, 10000 },
    { "layout.laa", grp_layout, 0, 2, 10000 },
    { "timezone", grp_timezone, 0, 0, 10000 },
};

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "tz")) return tz_child(argv[2]);
    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440sync");
}
