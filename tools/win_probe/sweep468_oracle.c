/*
 * sweep468_oracle.c - suite "q1440threadend": row RMB-4: when the handle that one program holds of a thread of another program is signaled, and what GetExitCodeThread says until then.
 * The other program is run30/b30.exe of the same and of the other architecture. Times are taken by the thread that ends, its DLL and the program that looks, with one clock.
 */
#include "q20.h"
#include "bytes_run.inc"
#include "run30/rmt.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#endif
static void sv_work(int m) { (void)m; }
static int64_t f_; static double ms_(int64_t a) { return (double)a * 1000.0 / (double)f_; }
static void upto(int64_t t0, int ms) { int64_t e = t0 + f_ * ms / 1000; while (now_() < e) if (ms_(e - now_()) > 3) Sleep(1); else YieldProcessor(); }
static void look(HANDLE t, int64_t t0, int ms, const char *n) { DWORD w, c = 0; BOOL g; int64_t a; upto(t0, ms); w = WaitForSingleObject(t, 0); a = now_(); g = GetExitCodeThread(t, &c); SAY(" %s=%s,%s%lu", n, w == 0 ? "signaled" : w == 258 ? "not" : "error", g ? "" : "failed", c); if (ms_(a - t0) > ms + 20) SAY("(late)"); }
static void grp(int other)
{
    static const char hows[] = "rek", modes[] = "ibdls", whos[] = "mog"; static const char *const hn[] = { "return_77", "ExitThread_77", "TerminateThread_77" }, *const mn[] = { "idle", "8_threads_busy", "DLL_THREAD_DETACH_takes_500_ms", "another_thread_has_the_loader_lock_500_ms", "all_others_suspended" }, *const wn[] = { "first_thread.handle_of_CreateProcess", "other_thread.OpenThread", "other_thread_of_a_program_started_by_another.OpenThread" }; int h, m, w; LARGE_INTEGER fr; BOOL wow = FALSE;
    QueryPerformanceFrequency(&fr); f_ = fr.QuadPart; IsWow64Process(GetCurrentProcess(), &wow);
    for (w = 0; w < 3; w++) for (m = 0; m < 5; m++) for (h = 0; h < 3; h++) if (!(w != 1 && m > 2) && CASE("%s.%s.%s", wn[w], mn[m], hn[h])) {
        char n[60], a[2 * MAX_PATH]; WCHAR f[MAX_PATH], c[3 * MAX_PATH]; HANDLE map, t, p = NULL; Rmt *s; STARTUPINFOW si; PROCESS_INFORMATION pi; int64_t t0; DWORD i, x = 0; FILETIME ft[4]; o_[0] = 0; snprintf(n, 60, "q30r_%lu_%d", GetCurrentProcessId(), g_cur); map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *s, n); s = MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, 0);
        GetModuleFileNameW(NULL, f, MAX_PATH); _snwprintf(wcsrchr(f, L'\\') + 1, 60, L"%ls\\b30.exe", (sizeof(void *) == 8) != other ? L"x30_64" : L"x30_32"); snprintf(a, sizeof a, "%s %c %c %c", n, hows[h], modes[m], whos[w]); _snwprintf(c, 3 * MAX_PATH, L"\"%ls\" %hs", f, a); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
        if (!CreateProcessW(f, c, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, NULL, &si, &pi)) { SAY("start/%lu", GetLastError()); put_row(); continue; } for (i = 0; i < 6000 && !(s->ready && (m != 3 || s->lock)); i++) Sleep(1); if (!s->ready) { GetExitCodeProcess(pi.hProcess, &x); SAY("not ready, exit %lu", x); put_row(); TerminateProcess(pi.hProcess, 1); continue; } Sleep(60);
        p = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, (DWORD)s->pid); t = w ? OpenThread(SYNCHRONIZE | THREAD_QUERY_INFORMATION | THREAD_TERMINATE, FALSE, (DWORD)s->tid) : pi.hThread; look(t, now_(), 0, "before"); s->go = 1; if (h == 2) { BOOL k; Sleep(20); k = TerminateThread(t, 77); t0 = now_(); SAY(" TerminateThread=%d", k); } else { while (!s->ended) YieldProcessor(); t0 = s->t_end; }
        look(t, t0, 0, "at_once"); look(t, t0, 1, "1_ms"); look(t, t0, 10, "10"); look(t, t0, 50, "50"); look(t, t0, 200, "200"); x = WaitForSingleObject(t, 4000); { int64_t e = now_(); if (!x) { if (s->t_detached) SAY(" signaled_after_the_handler=%d", e >= s->t_detached); if (s->t_detach && !s->t_detached) SAY(" signaled_inside_the_handler"); if (s->t_lock) SAY(" signaled_after_the_lock=%d", e >= s->t_lock); if (m == 2 && !s->t_detach) SAY(" no_detach_call"); } else SAY(" NEVER_SIGNALED"); } look(t, now_(), 0, "at_last");
        if (GetThreadTimes(t, &ft[0], &ft[1], &ft[2], &ft[3])) { FILETIME z; ULARGE_INTEGER u, v; GetSystemTimeAsFileTime(&z); u.LowPart = ft[1].dwLowDateTime; u.HighPart = ft[1].dwHighDateTime; v.LowPart = z.dwLowDateTime; v.HighPart = z.dwHighDateTime; x = (DWORD)(((double)(int64_t)(v.QuadPart - u.QuadPart) / 10000.0 - ms_(now_() - t0)) * -1); SAY(" exit_time_after_the_end=%s", (int)x < -20 ? "before" : (int)x < 40 ? "0" : (int)x > 460 && (int)x < 560 ? "500_ms" : "other"); }
        s->spin = 1; put_row(); if (p) { TerminateProcess(p, 0); WaitForSingleObject(p, 2000); CloseHandle(p); } TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); if (w) CloseHandle(t); UnmapViewOfFile(s); CloseHandle(map); }
}
static const Group groups[] = { { "same_kind", grp, 0, 0, 40000 }, { "other_kind", grp, 1, 0, 40000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)sv_rows; (void)drop; (void)run_lines; (void)restart_rows; return frame_main(argc, argv, groups, 2, "q1440threadend"); }
