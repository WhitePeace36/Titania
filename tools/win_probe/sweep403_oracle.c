/*
 * sweep403_oracle.c - suite "q1440idle": how often a thread that waits in a blocking ReadFile of a pipe is switched (ContextSwitches of SystemProcessInformation).
 *   read   a child waits in ReadFile of a byte pipe, a message pipe, an anonymous pipe; its count when it waits, after 200 ms, 1 s, 3 s, after one write
 *   six    six such threads of one child on six byte pipes, as tests/test_idle_threads_1440.c has them
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
typedef struct { LARGE_INTEGER kernel, user, create; ULONG waited; PVOID start; HANDLE pid, tid; LONG prio, base; ULONG switches, state, reason; } Ti;   /* SYSTEM_THREAD_INFORMATION */
static BYTE *all_; static DWORD all_n = 1 << 20;
static BOOL look(DWORD pid, DWORD tid, Ti *t)
{
    static NTSTATUS (NTAPI *q)(ULONG, void *, ULONG, ULONG *); BYTE *p; ULONG got; NTSTATUS s; if (!q) q = (NTSTATUS (NTAPI *)(ULONG, void *, ULONG, ULONG *))GET(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    for (;;) { if (!all_) all_ = VirtualAlloc(NULL, all_n, MEM_COMMIT, PAGE_READWRITE); s = q(5, all_, all_n, &got); if ((DWORD)s != 0xC0000004) break; VirtualFree(all_, 0, MEM_RELEASE); all_ = NULL; all_n *= 2; } if (s) return FALSE;
    for (p = all_;; p += *(ULONG *)p) { if (*(HANDLE *)(p + (sizeof(void *) == 8 ? 0x50 : 0x44)) == (HANDLE)(ULONG_PTR)pid) { Ti *x = (Ti *)(p + (sizeof(void *) == 8 ? 0x100 : 0xB8)); ULONG i; for (i = 0; i < *(ULONG *)(p + 4); i++) if (x[i].tid == (HANDLE)(ULONG_PTR)tid) { *t = x[i]; return TRUE; } } if (!*(ULONG *)p) return FALSE; }
}
/* ==== the child ==== */
typedef struct { volatile LONG ready[6]; DWORD tid[6]; volatile LONG reads[6]; } Sh; static Sh *sh_; static HANDLE in_[6]; static int room_;
static DWORD WINAPI reader(void *p) { int i = (int)(INT_PTR)p; char *b = malloc(65536); DWORD n; sh_->ready[i] = 1; while (ReadFile(in_[i], b, (DWORD)room_, &n, NULL)) InterlockedIncrement(&sh_->reads[i]); return 0; }
static int reads(int argc, char **argv)     /* reads MAPPING N ROOM PIPE... : a number is an inherited handle */
{
    int i, n = atoi(argv[3]); HANDLE t[6]; (void)argc; sh_ = MapViewOfFile((HANDLE)(ULONG_PTR)strtoull(argv[2], NULL, 10), FILE_MAP_ALL_ACCESS, 0, 0, sizeof *sh_); room_ = atoi(argv[4]); if (!sh_) return 1;
    for (i = 0; i < n; i++) { const char *a = argv[5 + i]; DWORD m = PIPE_READMODE_MESSAGE; in_[i] = a[0] == '\\' ? CreateFileA(a, GENERIC_READ | FILE_WRITE_ATTRIBUTES, 0, NULL, OPEN_EXISTING, 0, NULL) : (HANDLE)(ULONG_PTR)strtoull(a, NULL, 10); if (strstr(a, "_message")) SetNamedPipeHandleState(in_[i], &m, NULL, NULL); }
    for (i = 0; i < n; i++) t[i] = CreateThread(NULL, 0, reader, (void *)(INT_PTR)i, 0, &sh_->tid[i]); WaitForMultipleObjects((DWORD)n, t, TRUE, 20000); return 0;
}
static Sh *start(int n, int room, const char *names, HANDLE *proc, DWORD *pid)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, sizeof(Sh), NULL); Sh *s = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *s); char me[MAX_PATH], c[1200]; STARTUPINFOA si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si; GetModuleFileNameA(NULL, me, MAX_PATH);
    snprintf(c, sizeof c, "\"%s\" reads %llu %d %d %s", me, (unsigned long long)(ULONG_PTR)m, n, room, names); if (!CreateProcessA(NULL, c, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) return NULL; CloseHandle(pi.hThread); *proc = pi.hProcess; *pid = pi.dwProcessId; return s;
}
static void say(const char *n, DWORD pid, DWORD tid) { Ti t; if (look(pid, tid, &t)) SAY(" %s=%lu", n, t.switches); else SAY(" %s=?", n); }
static void waits(Sh *s, int i, DWORD pid) { Ti t; int k; for (k = 0; k < 3000 && !s->ready[i]; k++) Sleep(1); for (k = 0; k < 2000; k++) { if (look(pid, s->tid[i], &t) && t.state == 5) break; Sleep(1); } SAY(" state=%lu reason=%lu", t.state, t.reason); }
static void grp_read(int arg)
{
    static const char *const kn[] = { "byte_pipe", "message_pipe", "anonymous_pipe" }; int k, r; (void)arg;
    for (k = 0; k < 3; k++) for (r = 0; r < 3; r++) if (CASE("%s.%d", kn[k], r)) { SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE w = NULL, rd = NULL, pr = NULL; char n[120]; DWORD pid = 0, g; Sh *s; int j; o_[0] = 0; if (k < 2) { snprintf(n, sizeof n, "\\\\.\\pipe\\q1440idle_%lu_%d%s", GetCurrentProcessId(), r, k ? "_message" : ""); w = CreateNamedPipeA(n, PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED, k ? PIPE_TYPE_MESSAGE : 0, 1, 4096, 4096, 0, NULL); } else { CreatePipe(&rd, &w, &sa, 4096); SetHandleInformation(w, 1, 0); snprintf(n, sizeof n, "%llu", (unsigned long long)(ULONG_PTR)rd); }
        s = start(1, 64, n, &pr, &pid); if (!s) { SKIPROW("no child"); continue; } waits(s, 0, pid); say("from creation until it waits", pid, s->tid[0]); Sleep(200); say("after 200 ms", pid, s->tid[0]); Sleep(800); say("1 s", pid, s->tid[0]); Sleep(2000); say("3 s", pid, s->tid[0]);
        if (k < 2) { OVERLAPPED o; memset(&o, 0, sizeof o); o.hEvent = CreateEventA(NULL, 1, 0, NULL); if (!WriteFile(w, "ab", 2, NULL, &o)) GetOverlappedResult(w, &o, &g, TRUE); CloseHandle(o.hEvent); } else WriteFile(w, "ab", 2, &g, NULL); for (j = 0; j < 1000 && !s->reads[0]; j++) Sleep(1); Sleep(100); SAY(" | one write, reads done=%ld", s->reads[0]); say("then", pid, s->tid[0]); Sleep(1000); say("1 s later", pid, s->tid[0]); put_row(); TerminateProcess(pr, 0); CloseHandle(pr); CloseHandle(w); if (rd) CloseHandle(rd); }
}
static void grp_six(int arg)
{
    int r, i; (void)arg;
    for (r = 0; r < 2; r++) if (CASE("byte_pipes.%d", r)) { HANDLE w[6], pr = NULL; char n[900]; DWORD pid = 0; Sh *s; int at = 0; o_[0] = 0; for (i = 0; i < 6; i++) { char p[100]; snprintf(p, sizeof p, "\\\\.\\pipe\\q1440six_%lu_%d_%d", GetCurrentProcessId(), r, i); w[i] = CreateNamedPipeA(p, PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED, 0, 1, 4096, 4096, 0, NULL); at += snprintf(n + at, sizeof n - (size_t)at, "%s ", p); }
        s = start(6, 65536, n, &pr, &pid); if (!s) { SKIPROW("no child"); continue; } for (i = 0; i < 6; i++) waits(s, i, pid); SAY(" | when all wait:"); for (i = 0; i < 6; i++) say("n", pid, s->tid[i]); Sleep(300); SAY(" | after 300 ms:"); for (i = 0; i < 6; i++) say("n", pid, s->tid[i]); Sleep(1000); SAY(" | 1 s more:"); for (i = 0; i < 6; i++) say("n", pid, s->tid[i]); put_row(); TerminateProcess(pr, 0); CloseHandle(pr); for (i = 0; i < 6; i++) CloseHandle(w[i]); }
}
static const Group groups[] = { { "read", grp_read, 0, 0, 60000 }, { "six", grp_six, 0, 0, 15000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; if (argc > 5 && !strcmp(argv[1], "reads")) return reads(argc, argv); return frame_main(argc, argv, groups, 2, "q1440idle"); }
