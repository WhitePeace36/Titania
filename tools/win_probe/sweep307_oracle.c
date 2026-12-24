/*
 * sweep307_oracle.c - suite "q1440port": question 345 (row SCALE-5): how many threads of a completion port run at once.
 *   A port with the limit 1 or 2, four workers that wait, then eight packets at once. What the handler does is the case; afterwards it computes 6 ms.
 *   summary: the most handlers at once (also those that wait), the most that computed at once, packet:worker in the order of the starts
 *   times: start, start of the computing, end of each handler in ms after the first post, and the depth of the queue every 5 ms
 *   streams STREAM-1: a thread that ends with a pending request on a handle that is bound to a port
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include <ws2tcpip.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "synchronization.lib")
#endif
static LARGE_INTEGER hz, q0; static double now(void) { LARGE_INTEGER q; QueryPerformanceCounter(&q); return (double)(q.QuadPart - q0.QuadPart) * 1000.0 / (double)hz.QuadPart; }
static void burn(double ms) { double t = now(); while (now() - t < ms) ; }
enum { COMPUTE, SLEEP20, SLEEPEX, WAITEV, CRIT, SRW, ADDR, PIPE, SWITCH, SLEEP0, SIGNALED, SAME0, OTHER0, OTHER20, SAME0_LAST, ENDS, TERMINATED, SUSPENDED, EX4, LIMIT_SETS, SLEEP1, NTYIELD, MSGWAIT, APC, NK };
static const char *const kn[NK] = { "computes_20_ms", "Sleep_20", "SleepEx_20", "WaitForSingleObject_20", "EnterCriticalSection_held_for_60", "AcquireSRWLockExclusive_held_for_60", "WaitOnAddress_20", "ReadFile_of_a_pipe_filled_after_60", "SwitchToThread_for_20_ms", "Sleep_0_for_20_ms", "WaitForSingleObject_on_a_signaled_event_for_20_ms", "GetQueuedCompletionStatus_0_on_the_same_port", "GetQueuedCompletionStatus_0_on_another_port", "GetQueuedCompletionStatus_20_on_another_port", "two_packets_by_the_same_worker_without_a_wait", "first_handler_ends_its_thread", "first_handler_is_terminated", "first_handler_is_suspended_for_60", "GetQueuedCompletionStatusEx_4_entries", "computes_40_ms_two_packets_later", "Sleep_1_for_20_ms", "NtYieldExecution_for_20_ms", "MsgWaitForMultipleObjects_20", "Sleep_20_that_a_user_APC_does_not_end" };
typedef struct { int packet, worker, count; double s, c, e; } Ev;
static HANDLE q_port, q_other, q_ev, q_set, q_rd, q_wr, q_th[4]; static CRITICAL_SECTION q_cs; static SRWLOCK q_srw; static volatile LONG q_n, q_in, q_most, q_comp, q_mostc, q_done, q_kind, q_first; static volatile LONG q_addr; static Ev q_e[64];
static void most(volatile LONG *m, LONG v) { LONG o; while (v > (o = *m) && InterlockedCompareExchange(m, v, o) != o) ; }
static void handle_packet(int w, int packet, int count)
{
    Ev *e = &q_e[InterlockedIncrement(&q_n) - 1]; DWORD n; char b; double t0; OVERLAPPED *o; ULONG_PTR k; LONG zero = 0;
    e->packet = packet; e->worker = w; e->count = count; e->s = now(); e->c = e->e = -1; most(&q_most, InterlockedIncrement(&q_in)); t0 = now();
    switch (q_kind) { case COMPUTE: burn(14); break; case SLEEP20: Sleep(20); break; case APC: case SLEEPEX: SleepEx(20, TRUE); break; case WAITEV: WaitForSingleObject(q_ev, 20); break; case CRIT: EnterCriticalSection(&q_cs); LeaveCriticalSection(&q_cs); break; case SRW: AcquireSRWLockExclusive(&q_srw); ReleaseSRWLockExclusive(&q_srw); break; case ADDR: WaitOnAddress(&q_addr, &zero, 4, 20); break; case PIPE: ReadFile(q_rd, &b, 1, &n, NULL); break;
    case SWITCH: while (now() - t0 < 14) SwitchToThread(); break; case NTYIELD: while (now() - t0 < 14) NT(LONG, "NtYieldExecution", void)(); break; case SLEEP0: while (now() - t0 < 14) Sleep(0); break; case SLEEP1: while (now() - t0 < 14) Sleep(1); break; case SIGNALED: while (now() - t0 < 14) WaitForSingleObject(q_set, 1000); break; case MSGWAIT: MsgWaitForMultipleObjects(1, &q_ev, FALSE, 20, QS_ALLINPUT); break;
    case OTHER0: GetQueuedCompletionStatus(q_other, &n, &k, &o, 0); burn(14); break; case OTHER20: GetQueuedCompletionStatus(q_other, &n, &k, &o, 20); break;
    case ENDS: if (packet == 0) { e->e = now(); InterlockedDecrement(&q_in); InterlockedIncrement(&q_done); ExitThread(0); } burn(14); break; case TERMINATED: case SUSPENDED: if (packet == 0) { q_first = w + 1; burn(q_kind == TERMINATED ? 2000 : 30); } else burn(14); break; case LIMIT_SETS: if (packet == 2) burn(40); break; default: break; }
    e->c = now(); most(&q_mostc, InterlockedIncrement(&q_comp)); burn(6); InterlockedDecrement(&q_comp);
    if (q_kind == SAME0) { if (GetQueuedCompletionStatus(q_port, &n, &k, &o, 0)) { e->e = now(); InterlockedDecrement(&q_in); InterlockedIncrement(&q_done); handle_packet(w, (int)k, 1); return; } }
    e->e = now(); InterlockedDecrement(&q_in); InterlockedAdd(&q_done, count);
}
static DWORD WINAPI worker(void *p)
{
    int w = (int)(INT_PTR)p; DWORD n; ULONG_PTR k; OVERLAPPED *o; OVERLAPPED_ENTRY en[4]; ULONG c, i;
    if (q_kind == EX4) { while (GetQueuedCompletionStatusEx(q_port, en, 4, &c, INFINITE, FALSE)) { int id = 0; for (i = 0; i < c; i++) id = id * 10 + (int)en[i].lpCompletionKey; handle_packet(w, id, (int)c); } return 0; }
    while (GetQueuedCompletionStatus(q_port, &n, &k, &o, INFINITE)) handle_packet(w, (int)k, 1); return 0;
}
static VOID CALLBACK apc_fn(ULONG_PTR x) { (void)x; }
static int by_start(const void *a, const void *b) { double x = ((const Ev *)a)->s, y = ((const Ev *)b)->s; return x < y ? -1 : x > y; }
static void grp_limit(int arg)
{
    static const int lim[] = { 1, 2, 0 }; int l, k, i, n; char order[600], times[2500], depth[600]; (void)arg; QueryPerformanceFrequency(&hz); QueryPerformanceCounter(&q0);
    for (k = 0; k < NK; k++) for (l = 0; l < 3; l++) {
        double t0, end = -1, ts = -1; int a, b, at_end = 0; LONG dep; size_t dl = 0; if (l == 2 && k != COMPUTE && k != SLEEP20) continue; if (k == SAME0_LAST) continue;
        a = CASE("%s.limit_%d.summary", kn[k], lim[l]); if (!a && g_from > g_cur + 1) { CASE("x"); continue; }
        q_n = q_in = q_most = q_comp = q_mostc = q_done = q_first = 0; q_kind = k; memset(q_e, 0, sizeof q_e); q_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, (DWORD)lim[l]); q_other = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1); q_ev = CreateEventW(NULL, TRUE, FALSE, NULL); q_set = CreateEventW(NULL, TRUE, TRUE, NULL); InitializeCriticalSection(&q_cs); InitializeSRWLock(&q_srw); CreatePipe(&q_rd, &q_wr, NULL, 0);
        for (i = 0; i < 4; i++) { q_th[i] = CreateThread(NULL, 0, worker, (void *)(INT_PTR)i, 0, NULL); Sleep(15); } if (k == CRIT) EnterCriticalSection(&q_cs); if (k == SRW) AcquireSRWLockExclusive(&q_srw);
        Sleep(30); t0 = now(); for (i = 0; i < 8; i++) PostQueuedCompletionStatus(q_port, 0, (ULONG_PTR)i, NULL); depth[0] = 0;
        while (now() - t0 < 700 && (q_done < 8 || q_in)) { double t = now() - t0; if (k == TERMINATED || k == SUSPENDED) { if (ts < 0 && q_first && t > 10) { ts = t; if (k == TERMINATED) TerminateThread(q_th[q_first - 1], 0); else SuspendThread(q_th[q_first - 1]); } if (k == SUSPENDED && ts > 0 && end < 0 && t > ts + 60) { end = t; ResumeThread(q_th[q_first - 1]); } } if (k == TERMINATED && ts > 0 && q_done >= 7) break;
            if (end < 0 && t > 60) { if (k == CRIT) { LeaveCriticalSection(&q_cs); end = t; } if (k == SRW) { ReleaseSRWLockExclusive(&q_srw); end = t; } if (k == PIPE) { DWORD w; WriteFile(q_wr, "12345678", 8, &w, NULL); end = t; } } if (k == APC && t < 200) for (i = 0; i < 4; i++) QueueUserAPC(apc_fn, q_th[i], 0);
            dep = -1; NT(LONG, "NtQueryIoCompletion", HANDLE, int, void *, ULONG, ULONG *)(q_port, 0, &dep, 4, NULL); if (dl < sizeof depth - 20) dl += (size_t)sprintf(depth + dl, " %ld", (long)dep); Sleep(5); }
        n = q_n; at_end = q_done; { Ev e[64]; size_t ol = 0, tl = 0; memcpy(e, (void *)q_e, sizeof e); qsort(e, (size_t)n, sizeof *e, by_start); order[0] = times[0] = 0; for (i = 0; i < n && tl < sizeof times - 100; i++) { ol += (size_t)sprintf(order + ol, " %d:%d", e[i].packet, e[i].worker); tl += (size_t)sprintf(times + tl, " %d:%d %.1f/%.1f/%.1f", e[i].packet, e[i].worker, e[i].s - t0, e[i].c < 0 ? -1 : e[i].c - t0, e[i].e < 0 ? -1 : e[i].e - t0); } }
        if (a) { o_[0] = 0; SAY("handlers at once=%ld computing at once=%ld done=%d; packet:worker%s", (long)q_most, (long)q_mostc, at_end, order); put_row(); }
        b = CASE("%s.limit_%d.times", kn[k], lim[l]); if (b) { o_[0] = 0; SAY("start/computes/end%s; stopped at %.0f, let go at %.0f; depth:%s", times, ts, end, depth); put_row(); }
        CloseHandle(q_port); CloseHandle(q_wr); for (i = 0; i < 4; i++) { if (WaitForSingleObject(q_th[i], 200)) TerminateThread(q_th[i], 0); CloseHandle(q_th[i]); } CloseHandle(q_rd); CloseHandle(q_other); CloseHandle(q_ev); CloseHandle(q_set);
    }
}
/* after a wait inside the handler the port sees a place: how long until the next worker runs; and a post while the limit is full */
static volatile LONG u_state; static volatile double u_at[4];
static DWORD WINAPI u_first(void *p) { DWORD n; ULONG_PTR k; OVERLAPPED *o; int m = (int)(INT_PTR)p; GetQueuedCompletionStatus(q_port, &n, &k, &o, INFINITE); u_at[0] = now(); u_state = 1; if (m == 0) burn(60); else if (m == 1) { burn(20); u_at[2] = now(); Sleep(40); } else if (m == 2) { burn(20); u_at[2] = now(); GetQueuedCompletionStatus(q_other, &n, &k, &o, 40); } else if (m == 3) { burn(20); u_at[2] = now(); GetQueuedCompletionStatus(q_other, &n, &k, &o, 0); burn(40); } else if (m == 4) { burn(20); u_at[2] = now(); GetQueuedCompletionStatus(q_other, &n, &k, &o, 1); burn(40); } else { burn(20); u_at[2] = now(); GetQueuedCompletionStatus(q_port, &n, &k, &o, 0); u_at[3] = now(); burn(40); } u_at[3] = m == 5 ? u_at[3] : now(); return 0; }
static DWORD WINAPI u_second(void *p) { DWORD n; ULONG_PTR k; OVERLAPPED *o; int late = (int)(INT_PTR)p; if (late) { while (!u_state) Sleep(0); burn(3); } if (GetQueuedCompletionStatus(q_port, &n, &k, &o, late == 2 ? 10 : 2000)) u_at[1] = now(); else u_at[1] = -now(); return 0; }
static void grp_second(int arg)
{
    static const char *const mn[] = { "computes_60", "computes_20_then_Sleep_40", "computes_20_then_waits_40_on_another_port", "computes_20_then_asks_another_port_with_0_and_computes_40", "computes_20_then_asks_another_port_with_1_and_computes_40", "computes_20_then_asks_the_same_port_with_0_and_computes_40" }, *const sn[] = { "waits_before", "comes_while_the_first_computes", "comes_with_a_limit_of_10_ms" }; int m, s, two; (void)arg; QueryPerformanceFrequency(&hz); QueryPerformanceCounter(&q0);
    for (m = 0; m < 6; m++) for (s = 0; s < 3; s++) for (two = 1; two < 3; two++) if (CASE("first_%s.second_%s.packets_%d", mn[m], sn[s], two)) { HANDLE a, b; double t0; int i; u_state = 0; for (i = 0; i < 4; i++) u_at[i] = 0; q_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1); q_other = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1); if (s == 0) { b = CreateThread(NULL, 0, u_second, NULL, 0, NULL); Sleep(20); a = CreateThread(NULL, 0, u_first, (void *)(INT_PTR)m, 0, NULL); } else { a = CreateThread(NULL, 0, u_first, (void *)(INT_PTR)m, 0, NULL); b = CreateThread(NULL, 0, u_second, (void *)(INT_PTR)s, 0, NULL); } Sleep(20); t0 = now(); for (i = 0; i < two; i++) PostQueuedCompletionStatus(q_port, 0, 1, NULL); WaitForSingleObject(a, 300); if (WaitForSingleObject(b, 100)) { PostQueuedCompletionStatus(q_port, 0, 9, NULL); WaitForSingleObject(b, 2500); } o_[0] = 0; SAY("first starts %.1f, turns %.1f, second %s %.1f, first ends %.1f", u_at[0] - t0, u_at[2] ? u_at[2] - t0 : -1, u_at[1] < 0 ? "timed out" : "runs", (u_at[1] < 0 ? -u_at[1] : u_at[1]) - t0, u_at[3] - t0); put_row(); CloseHandle(a); CloseHandle(b); CloseHandle(q_port); CloseHandle(q_other); }
}
/* ==== streams ==== */
static HANDLE s_h; static SOCKET s_s; static OVERLAPPED s_o; static char s_buf[4096]; static volatile LONG s_rc, s_err; static int s_op, s_how;
static DWORD WINAPI s_thread(void *p) { BOOL b = FALSE; DWORD n = 0, fl = 0; (void)p; SetLastError(0); switch (s_op) { case 0: b = ReadFile(s_h, s_buf, 16, &n, &s_o); break; case 1: { WSABUF w = { 16, s_buf }; b = !WSARecv(s_s, &w, 1, &n, &fl, &s_o, NULL); break; } case 2: b = ReadDirectoryChangesW(s_h, s_buf, sizeof s_buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &s_o, NULL); break; case 3: b = LockFileEx(s_h, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &s_o); break; case 4: b = ConnectNamedPipe(s_h, &s_o); break; default: break; } s_rc = b; s_err = (LONG)GetLastError(); if (s_how == 1) ExitThread(0); if (s_how == 2) { SetEvent(q_ev); Sleep(5000); } return 0; }
static void grp_streams(int arg)
{
    static const char *const on[] = { "ReadFile_pipe", "WSARecv", "ReadDirectoryChangesW", "LockFileEx", "ConnectNamedPipe" }, *const hn[] = { "returns", "ExitThread", "TerminateThread" }, *const pn[] = { "bound_to_a_port", "no_port_event", "bound_and_event_with_bit_0" }; int o, h, p; WSADATA wd; (void)arg; WSAStartup(0x202, &wd);
    for (o = 0; o < 5; o++) for (p = 0; p < 3; p++) for (h = 0; h < 3; h++) if (CASE("%s.%s.thread_%s", on[o], pn[p], hn[h])) {
        HANDLE port = NULL, c = INVALID_HANDLE_VALUE, t, h2 = NULL, ev = CreateEventW(NULL, TRUE, FALSE, NULL); SOCKET ls = 0, cs = 0; WCHAR n[64], f[MAX_PATH]; DWORD got = 0, w; ULONG_PTR key = 0; OVERLAPPED *po = NULL, o2; BOOL b; HANDLE target; o_[0] = 0; memset(&s_o, 0, sizeof s_o); s_op = o; s_how = h; q_ev = CreateEventW(NULL, TRUE, FALSE, NULL); _snwprintf(n, 64, L"\\\\.\\pipe\\q1440s%lu_%d%d%d", GetCurrentProcessId(), o, p, h);
        if (o == 0 || o == 4) { s_h = CreateNamedPipeW(n, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 100, 100, 0, NULL); if (o == 0) c = CreateFileW(n, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); }
        if (o == 1) { struct sockaddr_in a; int al = sizeof a; ls = socket(AF_INET, SOCK_STREAM, 0); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(ls, (struct sockaddr *)&a, sizeof a); listen(ls, 1); getsockname(ls, (struct sockaddr *)&a, &al); cs = socket(AF_INET, SOCK_STREAM, 0); connect(cs, (struct sockaddr *)&a, sizeof a); s_s = accept(ls, NULL, NULL); s_h = (HANDLE)s_s; }
        if (o == 2) { path_in(f, L"watch"); CreateDirectoryW(f, NULL); s_h = CreateFileW(f, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL); }
        if (o == 3) { path_in(f, L"lockme"); h2 = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, 0, NULL); LockFile(h2, 0, 0, 1, 0); s_h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, FILE_FLAG_OVERLAPPED, NULL); }
        target = s_h; if (p != 1) port = CreateIoCompletionPort(target, NULL, 0x1440, 0); if (p) s_o.hEvent = p == 2 ? (HANDLE)((ULONG_PTR)ev | 1) : ev;
        t = CreateThread(NULL, 0, s_thread, NULL, 0, NULL); if (h == 2) { WaitForSingleObject(q_ev, 2000); TerminateThread(t, 0); } WaitForSingleObject(t, 3000); CloseHandle(t); SAY("call=%ld/%ld", (long)s_rc, (long)s_err);
        if (port && p == 0) { b = GetQueuedCompletionStatus(port, &got, &key, &po, 200); w = b ? 0 : GetLastError(); SAY(" packet after the thread's end=%s", po ? "yes" : "no"); if (po) SAY("/%lu bytes=%lu", w, got); } else { Sleep(100); w = WaitForSingleObject(ev, 100); SAY(" event=%s Internal=%lX", w ? "not set" : "set", (unsigned long)s_o.Internal); if (port) { b = GetQueuedCompletionStatus(port, &got, &key, &po, 0); SAY(" packet=%d", po != NULL); } }
        /* now the thing it waits for */ po = NULL; if (o == 0) WriteFile(c, "abc", 3, &w, NULL); if (o == 1) send(cs, "abc", 3, 0); if (o == 2) { WCHAR g[MAX_PATH]; _snwprintf(g, MAX_PATH, L"%ls\\new", f); CloseHandle(CreateFileW(g, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL)); DeleteFileW(g); } if (o == 3) UnlockFile(h2, 0, 0, 1, 0); if (o == 4) c = CreateFileW(n, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (port && p == 0) { b = GetQueuedCompletionStatus(port, &got, &key, &po, 200); w = b ? 0 : GetLastError(); SAY("; packet after the data=%s", po ? "yes" : "no"); if (po) SAY("/%lu%s", w, o == 2 ? "" : got == 3 ? " bytes=3" : got ? " bytes=?" : " bytes=0"); } else { w = WaitForSingleObject(ev, 200); SAY("; after the data: event=%s Internal=%lX bytes=%s", w ? "not set" : "set", (unsigned long)s_o.Internal, o == 2 ? "-" : s_o.InternalHigh == 3 ? "3" : s_o.InternalHigh ? "?" : "0"); }
        (void)o2; if (o == 1) { closesocket(s_s); closesocket(cs); closesocket(ls); } else CloseHandle(s_h); if (c != INVALID_HANDLE_VALUE) CloseHandle(c); if (h2) CloseHandle(h2); if (port) CloseHandle(port); put_row(); if (o == 2 || o == 3) Sleep(20); }
}
static const Group groups[] = { { "limit", grp_limit, 0, 0, 50000 }, { "second", grp_second, 0, 0, 20000 }, { "streams", grp_streams, 0, 0, 30000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440port"); }
static void sv_work(int mode) { (void)mode; }
