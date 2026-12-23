/*
 * sweep260_oracle.c - suite "q1440late": question 323, how late a wait ends and whether the system time has reached the due time by then.
 *   wait  50 waits of 20 ms and a random part of a tick: ordinary and high resolution timers and NtDelayExecution, absolute and relative,
 *         with timeBeginPeriod(1) and without; late=smallest/median/largest in microseconds against the due time, by QueryPerformanceCounter
 *         and by GetSystemTimePreciseAsFileTime; how often the times read directly afterwards are still before the due time
 *   file  (d) the creation time of a file made directly after an absolute wait
 *   tick  the steps of KUSER_SHARED_DATA.SystemTime
 * The numbers differ from run to run; the counts are what matters. Frame and output: see q1440.h.
 */
#include "q1440.h"
#ifdef _MSC_VER
#pragma comment(lib, "kernel32.lib")
#endif
typedef LONG(WINAPI *delay_t)(BOOLEAN, LARGE_INTEGER *); typedef void(WINAPI *precise_t)(FILETIME *); typedef UINT(WINAPI *period_t)(UINT); typedef HANDLE(WINAPI *mkt_t)(void *, const WCHAR *, DWORD, DWORD); typedef LONG(WINAPI *res_t)(ULONG *, ULONG *, ULONG *);
#define N 50
static delay_t n_delay; static precise_t n_precise; static mkt_t n_mkt; static LONGLONG n_f; static char o_[1500];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
static LONGLONG kuser(void) { volatile LONG *k = (volatile LONG *)(ULONG_PTR)0x7FFE0014; LONG hi, lo; do { hi = k[1]; lo = k[0]; } while (hi != k[2]); return (LONGLONG)(((ULONGLONG)(DWORD)hi << 32) | (DWORD)lo); }
static LONGLONG ft(void) { FILETIME f; GetSystemTimeAsFileTime(&f); return (LONGLONG)(((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime); }
static LONGLONG pt(void) { FILETIME f; n_precise(&f); return (LONGLONG)(((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime); }
static LONGLONG qpc(void) { LARGE_INTEGER q; QueryPerformanceCounter(&q); return q.QuadPart; }
static int cmp(const void *a, const void *b) { LONGLONG x = *(const LONGLONG *)a, y = *(const LONGLONG *)b; return x < y ? -1 : x > y; }
static void stat3(const char *n, LONGLONG *v) { qsort(v, N, sizeof *v, cmp); SAY("%s=%ld/%ld/%ld_us ", n, (long)(v[0] / 10), (long)(v[N / 2] / 10), (long)(v[N - 1] / 10)); }
static DWORD rnd_ = 1440; static LONGLONG some(void) { rnd_ = rnd_ * 1103515245u + 12345u; return 200000 + (LONGLONG)((rnd_ >> 8) % 156250); }
static void setup(int fine) { HMODULE w = LoadLibraryW(L"winmm.dll"); LARGE_INTEGER q; QueryPerformanceFrequency(&q); n_f = q.QuadPart; n_delay = (delay_t)GET(GetModuleHandleW(L"ntdll.dll"), "NtDelayExecution"); n_precise = (precise_t)GET(GetModuleHandleW(L"kernel32.dll"), "GetSystemTimePreciseAsFileTime"); n_mkt = (mkt_t)GET(GetModuleHandleW(L"kernel32.dll"), "CreateWaitableTimerExW"); ((period_t)GET(w, fine ? "timeBeginPeriod" : "timeEndPeriod"))(1); }
static const char *const kind_n[] = { "timer", "high_resolution_timer", "NtDelayExecution" };
static LONG one_wait(int kind, HANDLE t, LONGLONG due) { LARGE_INTEGER d; d.QuadPart = due; if (kind == 2) return n_delay(FALSE, &d); if (!SetWaitableTimer(t, &d, 0, NULL, NULL, FALSE)) return -1; return (LONG)WaitForSingleObject(t, 3000); }
static void grp_wait(int arg)
{
    int fine, kind, rel; (void)arg; for (fine = 0; fine < 2; fine++) for (kind = 0; kind < 3; kind++) for (rel = 0; rel < 2; rel++) if (CASE("%s.%s.%s", fine ? "timeBeginPeriod(1)" : "no_period", kind_n[kind], rel ? "relative" : "absolute")) {
        static LONGLONG a[N], b[N]; int i, bad = 0, bk = 0, bf = 0, bp = 0; LONGLONG worst = 0; HANDLE t; o_[0] = 0; setup(fine); t = kind == 1 ? n_mkt(NULL, NULL, 2, 0x1F0003) : CreateWaitableTimerW(NULL, FALSE, NULL); if (kind < 2 && !t) { SKIPROW("no_timer"); continue; } Sleep(20);
        for (i = 0; i < N; i++) { LONGLONG w = some(), q0 = qpc(), p0 = pt(), due = p0 + w, k, f, p, q; LONG r = one_wait(kind, t, rel ? -w : due); k = kuser(); f = ft(); q = qpc(); p = pt(); if (r) bad++; a[i] = (LONGLONG)((double)(q - q0) * 1e7 / (double)n_f) - w; b[i] = p - due; if (k < due) { bk++; if (due - k > worst) worst = due - k; } if (f < due) bf++; if (p < due) bp++; }
        SAY("errors=%d before_the_due_time:KUSER=%d,GetSystemTimeAsFileTime=%d,Precise=%d_of_%d most=%ld_us ", bad, bk, bf, bp, N, (long)(worst / 10)); stat3("late_by_QPC", a); stat3("late_by_Precise", b); g_ret = 0; g_exc = 0; ROWST("%s", o_); if (t) CloseHandle(t); if (fine) setup(0);
    }
}
static void grp_file(int arg)
{
    int fine, kind; (void)arg; for (fine = 0; fine < 2; fine++) for (kind = 0; kind < 2; kind++) if (CASE("%s.%s", fine ? "timeBeginPeriod(1)" : "no_period", kind_n[kind])) {
        static LONGLONG d[N]; int i, b_due = 0, b_f = 0, b_k = 0, after = 0, same = 0; WCHAR f[MAX_PATH]; HANDLE t; o_[0] = 0; setup(fine); t = kind == 1 ? n_mkt(NULL, NULL, 2, 0x1F0003) : CreateWaitableTimerW(NULL, FALSE, NULL); if (!t) { SKIPROW("no_timer"); continue; }
        for (i = 0; i < N; i++) { LONGLONG due = pt() + some(), k, g, g2, c; FILETIME cr = { 0, 0 }; HANDLE h; _snwprintf(f, MAX_PATH, L"q1440_%lu_%d_%d.tmp", GetCurrentProcessId(), fine * 2 + kind, i); one_wait(kind, t, due); k = kuser(); g = ft(); h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, NULL); g2 = ft(); GetFileTime(h, &cr, NULL, NULL); CloseHandle(h); c = (LONGLONG)(((ULONGLONG)cr.dwHighDateTime << 32) | cr.dwLowDateTime); d[i] = c - g; if (c < due) b_due++; if (c < g) b_f++; if (c < k) b_k++; if (c > g2) after++; if (c == g) same++; }
        SAY("creation_time_before:the_due_time=%d,GetSystemTimeAsFileTime_read_before=%d,KUSER_read_before=%d_of_%d the_same_as_it=%d after_GetSystemTimeAsFileTime_read_afterwards=%d ", b_due, b_f, b_k, N, same, after); stat3("creation_minus_GetSystemTimeAsFileTime", d); g_ret = 0; g_exc = 0; ROWST("%s", o_); CloseHandle(t); if (fine) setup(0);
    }
}
static void grp_tick(int arg)
{
    int fine; (void)arg; for (fine = 0; fine < 2; fine++) if (CASE("%s", fine ? "timeBeginPeriod(1)" : "no_period")) { LONGLONG d[N], k, l, p; ULONG a = 0, b = 0, c = 0; int i, back = 0; DWORD t0; o_[0] = 0; setup(fine); Sleep(5); l = kuser(); t0 = GetTickCount(); memset(d, 0, sizeof d); for (i = -1; i < N && GetTickCount() - t0 < 2000;) { k = kuser(); if (k < l) back++; if (k != l) { if (i >= 0) d[i] = k - l; i++; l = k; } } p = pt(); k = kuser(); ((res_t)GET(GetModuleHandleW(L"ntdll.dll"), "NtQueryTimerResolution"))(&a, &b, &c); SAY("steps=%d backwards=%d Precise_is_%s NtQueryTimerResolution=%lu/%lu/%lu ", i, back, p >= k ? "ahead_or_equal" : "behind", a, b, c); stat3("step", d); g_ret = 0; g_exc = 0; ROWST("%s", o_); if (fine) setup(0); }
}
static const Group groups[] = { { "tick", grp_tick, 0, 0, 6000 }, { "wait", grp_wait, 0, 0, 45000 }, { "file", grp_file, 0, 0, 20000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440late"); }
