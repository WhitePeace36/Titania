/* The ids of processes and threads are Windows': multiples of 4, the same from every function, and id + 1 to id + 3 name
 * the same process or thread (recorded on Windows 11 26100: RUN6 Q83, RUN20 DS 1 and DS 3).
 *  out     what the functions hand out, for this process and threads of it, and that Linux' id is id / 4 - 1
 *  in      what they take: the exact id, id + 1 to + 3, 1 to 3 (no process), 4 to 7 (System)
 *  across  the ids of another process: pipe, window, debugger, parent, job
 *  list    WW7B-6: Idle, System, then the oldest process first, in all three lists
 */
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)
#define ID(got, want) do { const DWORD g_ = (DWORD)(got); CHECK(g_ == (DWORD)(want), "%lu, not %lu", g_, (DWORD)(want)); } while (0)
#define NT(f) ((void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), #f))

typedef struct { LONG status; void *teb; ULONG_PTR pid, tid, affinity; LONG prio, base; } TBI;
typedef struct { LONG status; void *peb; ULONG_PTR affinity; LONG prio; ULONG_PTR pid, parent; } PBI;
typedef struct { ULONG len; HANDLE root; void *name; ULONG attr; void *sd, *qos; } OA;
typedef struct { ULONG_PTR pid, tid; } CID;
static LONG (WINAPI *qip)(HANDLE, ULONG, void *, ULONG, ULONG *), (WINAPI *qit)(HANDLE, ULONG, void *, ULONG, ULONG *);
static LONG (WINAPI *qsi)(ULONG, void *, ULONG, ULONG *), (WINAPI *qmu)(HANDLE, ULONG, void *, ULONG, ULONG *);
static LONG (WINAPI *ntop)(HANDLE *, ACCESS_MASK, OA *, CID *);
static char self[MAX_PATH];

static PROCESS_INFORMATION start(const char *args, DWORD flags)
{
    char cmd[MAX_PATH + 64]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    CHECK(CreateProcessA(self, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, &pi), "error %lu", GetLastError());
    return pi;
}
static void end(PROCESS_INFORMATION *pi)
{
    TerminateProcess(pi->hProcess, 0); WaitForSingleObject(pi->hProcess, 5000);
    CloseHandle(pi->hThread); CloseHandle(pi->hProcess);
}
static DWORD parent_of(HANDLE p) { PBI b = { 0 }; qip(p, 0, &b, sizeof b, NULL); return (DWORD)b.parent; }

/* ---- out */
struct seen { HANDLE go; DWORD id; ULONG_PTR teb_pid, teb_tid; };
static DWORD WINAPI look(void *a)
{
    struct seen *s = a;
    s->id = GetCurrentThreadId();
    const ULONG_PTR *teb = (ULONG_PTR *)NtCurrentTeb();   /* ClientId: 8 pointers in */
    s->teb_pid = teb[8]; s->teb_tid = teb[9];
    WaitForSingleObject(s->go, INFINITE);
    return s->id;
}
static void out(void)
{
    const DWORD me = GetCurrentProcessId();
    DWORD pid = 0, ids[8], n;
    char line[128] = "";
    FILE *f = fopen("Z:\\proc\\self\\stat", "r");
    CHECK(f && fgets(line, sizeof line, f), "no /proc/self/stat"); if (f) fclose(f);
    ID(linux_id(me), strtoul(line, NULL, 10));
    CHECK(me % 4 == 0, "%lu", me);
    ID(_getpid(), me); ID(GetProcessId(GetCurrentProcess()), me);
    PBI pb = { 0 }; CHECK(!qip(GetCurrentProcess(), 0, &pb, sizeof pb, NULL), "class 0");
    ID(pb.pid, me); CHECK(pb.parent % 4 == 0, "parent %lu", (DWORD)pb.parent);
    n = GetConsoleProcessList(ids, 8);
    for (DWORD i = 0; i < n && n <= 8; i++) CHECK(ids[i] % 4 == 0, "console: %lu", ids[i]);

    struct seen s[5] = { 0 }; HANDLE t[5]; DWORD id[5], code;
    const HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 5; i++) { s[i].go = go; t[i] = CreateThread(NULL, 0, look, &s[i], CREATE_SUSPENDED, &id[i]); ID(GetThreadId(t[i]), id[i]); ResumeThread(t[i]); }
    SetEvent(go); WaitForMultipleObjects(5, t, TRUE, 5000);
    for (int i = 0; i < 5; i++) {
        CHECK(id[i] && id[i] % 4 == 0, "thread %lu", id[i]);
        ID(s[i].id, id[i]); ID(s[i].teb_tid, id[i]); ID(s[i].teb_pid, me);
        TBI b = { 0 }; CHECK(!qit(t[i], 0, &b, sizeof b, NULL), "thread class 0");
        ID(b.tid, id[i]); ID(b.pid, me); ID(GetProcessIdOfThread(t[i]), me);
        CHECK(GetExitCodeThread(t[i], &code) && code == id[i], "%lu", code);
        CloseHandle(t[i]);
    }
    CloseHandle(go);

    const DWORD tid = GetCurrentThreadId();
    CRITICAL_SECTION cs; InitializeCriticalSection(&cs); EnterCriticalSection(&cs);
    ID((ULONG_PTR)cs.OwningThread, tid); LeaveCriticalSection(&cs); DeleteCriticalSection(&cs);
    HANDLE m = CreateMutexA(NULL, TRUE, NULL); CID owner = { 0, 0 };
    CHECK(!qmu(m, 1, &owner, sizeof owner, NULL), "NtQueryMutant 1"); ID(owner.pid, me); ID(owner.tid, tid); CloseHandle(m);
    HWND w = CreateWindowA("STATIC", "", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
    ID(GetWindowThreadProcessId(w, &pid), tid); ID(pid, me); DestroyWindow(w);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD | TH32CS_SNAPMODULE, 0);
    PROCESSENTRY32 p = { .dwSize = sizeof p }; THREADENTRY32 h = { .dwSize = sizeof h }; MODULEENTRY32 mod = { .dwSize = sizeof mod };
    int mine = 0, threads = 0;
    for (BOOL ok = Process32First(snap, &p); ok; ok = Process32Next(snap, &p)) {
        CHECK(p.th32ProcessID % 4 == 0 && p.th32ParentProcessID % 4 == 0, "%s: %lu, parent %lu", p.szExeFile, p.th32ProcessID, p.th32ParentProcessID);
        if (p.th32ProcessID == me) { mine++; ID(p.th32ParentProcessID, pb.parent); }
    }
    for (BOOL ok = Thread32First(snap, &h); ok; ok = Thread32Next(snap, &h)) {
        CHECK(h.th32ThreadID % 4 == 0 && h.th32OwnerProcessID % 4 == 0, "thread %lu of %lu", h.th32ThreadID, h.th32OwnerProcessID);
        threads += h.th32ThreadID == tid && h.th32OwnerProcessID == me;
    }
    CHECK(Module32First(snap, &mod), "no modules"); ID(mod.th32ProcessID, me);
    CHECK(mine == 1 && threads == 1, "%d times the process, %d times the thread", mine, threads);
    CloseHandle(snap);

    WSADATA wsa; WSAStartup(0x202, &wsa);
    SOCKET so = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) }; int al = sizeof a;
    CHECK(!bind(so, (void *)&a, sizeof a) && !listen(so, 1) && !getsockname(so, (void *)&a, &al), "socket: %d", WSAGetLastError());
    static ULONG_PTR buf[8192]; DWORD size = sizeof buf, found = 0;
    CHECK(!GetExtendedTcpTable(buf, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0), "GetExtendedTcpTable");
    const MIB_TCPTABLE_OWNER_PID *tt = (void *)buf;
    for (DWORD i = 0; i < tt->dwNumEntries; i++) if (tt->table[i].dwLocalPort == a.sin_port) { found++; ID(tt->table[i].dwOwningPid, me); }
    CHECK(found == 1, "%lu rows", found);
    closesocket(so);
}

/* ---- in */
static BOOL CALLBACK count_window(HWND w, LPARAM p) { (void)w; ++*(int *)p; return TRUE; }
static LRESULT CALLBACK hook(int c, WPARAM w, LPARAM l) { return CallNextHookEx(NULL, c, w, l); }
static void in(void)
{
    const DWORD me = GetCurrentProcessId(), tid = GetCurrentThreadId();
    HWND w = CreateWindowA("STATIC", "", WS_POPUP, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
    for (DWORD k = 0; k < 4; k++) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, me + k);
        CHECK(h, "OpenProcess(%lu + %lu): %lu", me, k, GetLastError()); ID(GetProcessId(h), me); if (h) CloseHandle(h);
        h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid + k);
        CHECK(h, "OpenThread(%lu + %lu): %lu", tid, k, GetLastError()); ID(GetThreadId(h), tid); if (h) CloseHandle(h);
        OA oa = { .len = sizeof oa }; CID c = { me + k, tid + k }; h = NULL;
        const LONG st = ntop(&h, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &c);
        CHECK(!st, "NtOpenProcess(+%lu): %08lx", k, st); if (h) CloseHandle(h);
        DWORD sess = 99; CHECK(ProcessIdToSessionId(me + k, &sess) && sess != 99, "+%lu: %lu", k, GetLastError());
        if (k) {
            h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, k);
            CHECK(!h && GetLastError() == ERROR_INVALID_PARAMETER, "OpenProcess(%lu): %p %lu", k, h, GetLastError());
        }
        SetLastError(0); h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 4 + k);
        CHECK(!h && GetLastError() == ERROR_ACCESS_DENIED, "OpenProcess(%lu), System: %p %lu", 4 + k, h, GetLastError());
    }
    MSG msg; PeekMessageA(&msg, NULL, 0, 0, PM_NOREMOVE);
    CHECK(PostThreadMessageA(tid, WM_APP + 1, 7, 8) && PeekMessageA(&msg, (HWND)-1, WM_APP + 1, WM_APP + 1, PM_REMOVE) && msg.wParam == 7 && msg.lParam == 8, "PostThreadMessage: %lu", GetLastError());
    HHOOK hk = SetWindowsHookExA(WH_GETMESSAGE, hook, NULL, tid); CHECK(hk, "SetWindowsHookEx: %lu", GetLastError()); if (hk) UnhookWindowsHookEx(hk);
    GUITHREADINFO gi = { sizeof gi }; CHECK(GetGUIThreadInfo(tid, &gi), "GetGUIThreadInfo: %lu", GetLastError());
    int n = 0; EnumThreadWindows(tid, count_window, (LPARAM)&n); CHECK(n >= 1, "EnumThreadWindows: %d", n);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, me); CHECK(snap != INVALID_HANDLE_VALUE, "Toolhelp: %lu", GetLastError()); CloseHandle(snap);
    HDESK d = GetThreadDesktop(tid); CHECK(d, "GetThreadDesktop: %lu", GetLastError());
    DestroyWindow(w);
}

/* ---- across */
#define PIPE "\\\\.\\pipe\\test_win_ids_1440"
static int child(void)   /* gives its ids and its parent's through the pipe, then waits for its end */
{
    HANDLE h = CreateFileA(PIPE, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    ULONG server = 0; GetNamedPipeServerProcessId(h, &server);
    HWND w = CreateWindowA("STATIC", "test_win_ids_1440 child", WS_POPUP, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
    DWORD v[5] = { GetCurrentProcessId(), GetCurrentThreadId(), parent_of(GetCurrentProcess()), server, (DWORD)(ULONG_PTR)w }, n;
    WriteFile(h, v, sizeof v, &n, NULL);
    ReadFile(h, v, 1, &n, NULL);
    return 0;
}
static void across(void)
{
    const DWORD me = GetCurrentProcessId();
    HANDLE pipe = CreateNamedPipeA(PIPE, PIPE_ACCESS_DUPLEX, 0, 1, 64, 64, 0, NULL), job = CreateJobObjectA(NULL, NULL);
    PROCESS_INFORMATION c = start("child", CREATE_SUSPENDED);
    CHECK(c.dwProcessId % 4 == 0 && c.dwThreadId % 4 == 0, "%lu %lu", c.dwProcessId, c.dwThreadId);
    ID(GetProcessId(c.hProcess), c.dwProcessId); ID(GetThreadId(c.hThread), c.dwThreadId); ID(parent_of(c.hProcess), me);
    CHECK(AssignProcessToJobObject(job, c.hProcess), "job: %lu", GetLastError());
    JOBOBJECT_BASIC_PROCESS_ID_LIST ids = { 0 };
    CHECK(QueryInformationJobObject(job, JobObjectBasicProcessIdList, &ids, sizeof ids, NULL) && ids.NumberOfProcessIdsInList == 1, "job list: %lu", GetLastError());
    ID(ids.ProcessIdList[0], c.dwProcessId);
    ResumeThread(c.hThread);
    DWORD v[5] = { 0 }, n = 0, pid = 0;
    CHECK((ConnectNamedPipe(pipe, NULL) || GetLastError() == ERROR_PIPE_CONNECTED) && ReadFile(pipe, v, sizeof v, &n, NULL) && n == sizeof v, "pipe: %lu", GetLastError());
    ID(v[0], c.dwProcessId); ID(v[1], c.dwThreadId); ID(v[2], me); ID(v[3], me);
    CHECK(GetNamedPipeClientProcessId(pipe, &pid), "client: %lu", GetLastError()); ID(pid, c.dwProcessId);
    ID(GetWindowThreadProcessId((HWND)(ULONG_PTR)v[4], &pid), c.dwThreadId); ID(pid, c.dwProcessId);
    for (DWORD k = 0; k < 4; k++) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, c.dwProcessId + k), t = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, c.dwThreadId + k);
        CHECK(h && t, "+%lu: %p %p", k, h, t); ID(GetProcessId(h), c.dwProcessId); ID(GetThreadId(t), c.dwThreadId); ID(GetProcessIdOfThread(t), c.dwProcessId);
        if (h) CloseHandle(h);
        if (t) CloseHandle(t);
    }
    end(&c); CloseHandle(job); CloseHandle(pipe);

    c = start("end", DEBUG_ONLY_THIS_PROCESS);   /* the debugger's events */
    for (DEBUG_EVENT e; WaitForDebugEvent(&e, 5000); ContinueDebugEvent(e.dwProcessId, e.dwThreadId, DBG_CONTINUE)) {
        ID(e.dwProcessId, c.dwProcessId); CHECK(e.dwThreadId % 4 == 0, "event %lu of thread %lu", e.dwDebugEventCode, e.dwThreadId);
        if (e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) { ID(e.dwThreadId, c.dwThreadId); ID(GetProcessId(e.u.CreateProcessInfo.hProcess), c.dwProcessId); CloseHandle(e.u.CreateProcessInfo.hFile); }
        if (e.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) { ContinueDebugEvent(e.dwProcessId, e.dwThreadId, DBG_CONTINUE); break; }
    }
    end(&c);

    c = start("end", CREATE_SUSPENDED);   /* a debugger that comes and goes by the id; an event is answered by its own ids only */
    CHECK(DebugActiveProcess(c.dwProcessId), "%lu", GetLastError());
    DEBUG_EVENT e = { 0 };
    CHECK(WaitForDebugEvent(&e, 5000) && e.dwProcessId == c.dwProcessId, "%lu of %lu", GetLastError(), e.dwProcessId);
    if (e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) CloseHandle(e.u.CreateProcessInfo.hFile);
    CHECK(!ContinueDebugEvent(e.dwProcessId, e.dwThreadId + 1, DBG_CONTINUE) && GetLastError() == ERROR_INVALID_PARAMETER, "%lu", GetLastError());
    CHECK(!ContinueDebugEvent(e.dwProcessId + 1, e.dwThreadId, DBG_CONTINUE) && GetLastError() == ERROR_INVALID_PARAMETER, "%lu", GetLastError());
    CHECK(ContinueDebugEvent(e.dwProcessId, e.dwThreadId, DBG_CONTINUE), "%lu", GetLastError());
    CHECK(DebugActiveProcessStop(c.dwProcessId), "%lu", GetLastError());
    end(&c);
}

/* ---- list */
static void list(void)
{
    PROCESS_INFORMATION c[3]; DWORD want[4] = { GetCurrentProcessId() };
    for (int i = 0; i < 3; i++) { c[i] = start("child", CREATE_SUSPENDED); want[i + 1] = c[i].dwProcessId; Sleep(20); }
    static BYTE buf[1 << 20]; ULONG got = 0; DWORD a[512], b[512], n5 = 0, nth = 0, cb = 0, at = 0;
    CHECK(!qsi(5, buf, sizeof buf, &got), "class 5");
    LONGLONG was = 0;
    for (BYTE *e = buf;; e += *(ULONG *)e) {
        const LONGLONG created = *(LONGLONG *)(e + 0x20); const DWORD pid = (DWORD)*(ULONG_PTR *)(e + (sizeof(void *) == 8 ? 0x50 : 0x44));
        if (n5 >= 2) { CHECK(created >= was, "process %lu is older than the one before it", pid); was = created; }
        if (n5 < 512) a[n5++] = pid;
        if (at < 4 && pid == want[at]) at++;
        if (!*(ULONG *)e) break;
    }
    CHECK(n5 >= 6 && a[0] == 0 && a[1] == 4, "%lu rows, first %lu %lu", n5, a[0], a[1]);
    CHECK(at == 4, "this process and its three children: %lu in this order", at);
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); PROCESSENTRY32 p = { .dwSize = sizeof p };
    for (BOOL ok = Process32First(s, &p); ok && nth < 512; ok = Process32Next(s, &p)) b[nth++] = p.th32ProcessID;
    CloseHandle(s);
    CHECK(nth == n5 && !memcmp(a, b, n5 * sizeof *a), "Toolhelp has another order: %lu rows, %lu", nth, n5);
    CHECK(EnumProcesses(b, sizeof b, &cb) && cb == n5 * sizeof *a && !memcmp(a, b, cb), "EnumProcesses has another order: %lu bytes, %lu rows", cb, n5);
    for (int i = 0; i < 3; i++) end(&c[i]);
}

int main(int argc, char **argv)
{
    const char *g = argc > 1 ? argv[1] : "";
    qip = NT(NtQueryInformationProcess); qit = NT(NtQueryInformationThread); qsi = NT(NtQuerySystemInformation); qmu = NT(NtQueryMutant); ntop = NT(NtOpenProcess);
    GetModuleFileNameA(NULL, self, sizeof self);
    if (!strcmp(g, "child")) return child();
    if (!strcmp(g, "end")) return 0;
    if (!strcmp(g, "out")) out();
    else if (!strcmp(g, "in")) in();
    else if (!strcmp(g, "across")) across();
    else if (!strcmp(g, "list")) list();
    else { printf("no such group: %s\n", g); return 2; }
    printf(fails ? "%d FAILURES\n" : "TEST_WIN_IDS_1440 OK\n", fails);
    return fails != 0;
}
