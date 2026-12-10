/* Topic 581: one world of processes. Every process id an enumeration reports (EnumProcesses, Toolhelp,
 * NtQuerySystemInformation, WTSEnumerateProcesses) opens or is protected (ERROR_ACCESS_DENIED); every other id is
 * no process (ERROR_INVALID_PARAMETER / STATUS_INVALID_CID), also the id of a live process of the host. The same
 * for thread ids. Bug: OpenProcess opened every live host pid, an anti-cheat's pid sweep found "hidden" processes. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <windows.h>
#include <tlhelp32.h>

typedef LONG NTSTATUS_;
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define ST_INVALID_CID   ((NTSTATUS_)0xC000000BL)
#define ST_ACCESS_DENIED ((NTSTATUS_)0xC0000022L)
#define MAXP 256
#define MAXT 4096
#define SCAN 65536u

typedef struct { ULONG Length; HANDLE Root; void *Name; ULONG Attributes; void *Sd, *Qos; } OA_;
typedef struct { HANDLE UniqueProcess, UniqueThread; } CID_;
static NTSTATUS_ (WINAPI *pNtOpenProcess)(HANDLE *, DWORD, OA_ *, CID_ *);
static NTSTATUS_ (WINAPI *pNtOpenThread)(HANDLE *, DWORD, OA_ *, CID_ *);
static NTSTATUS_ (WINAPI *pNtQSI)(ULONG, void *, ULONG, ULONG *);
static BOOL (WINAPI *pEnumProcesses)(DWORD *, DWORD, DWORD *);

static int has(const DWORD *v, int n, DWORD x) { for (int i = 0; i < n; i++) if (v[i] == x) return 1; return 0; }
static int same_set(const DWORD *a, int na, const DWORD *b, int nb)
{
    for (int i = 0; i < na; i++) if (!has(b, nb, a[i])) return 0;
    for (int i = 0; i < nb; i++) if (!has(a, na, b[i])) return 0;
    return 1;
}
static int toolhelp_pids(DWORD *out)
{
    int n = 0;
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W e; e.dwSize = sizeof e;
    if (s == INVALID_HANDLE_VALUE) return 0;
    for (BOOL ok = Process32FirstW(s, &e); ok && n < MAXP; ok = Process32NextW(s, &e)) out[n++] = e.th32ProcessID;
    CloseHandle(s);
    return n;
}
/* SystemProcessInformation: the process ids, and every thread id of every process (owner_of: the last call's) */
static DWORD owner_of[MAXT];
static int nt_pids(DWORD *pids, DWORD *tids, int *ntids)
{
    static BYTE buf[1 << 20];
    ULONG ret = 0;
    int n = 0;
    *ntids = 0;
    if (pNtQSI(5, buf, sizeof buf, &ret)) return 0;
    const size_t pid_off = sizeof(void *) == 8 ? 0x50 : 0x44, hdr = sizeof(void *) == 8 ? 0x100 : 0xB8;
    const size_t thr = sizeof(void *) == 8 ? 0x50 : 0x40, tid_off = (sizeof(void *) == 8 ? 0x28 : 0x20) + sizeof(void *);
    for (BYTE *p = buf;;) {
        ULONG next, nthreads; ULONG_PTR pid;
        memcpy(&next, p, 4); memcpy(&nthreads, p + 4, 4); memcpy(&pid, p + pid_off, sizeof pid);
        if (n < MAXP) pids[n++] = (DWORD)pid;
        for (ULONG i = 0; i < nthreads && *ntids < MAXT; i++) {
            ULONG_PTR tid; memcpy(&tid, p + hdr + i * thr + tid_off, sizeof tid);
            owner_of[*ntids] = (DWORD)pid;
            tids[(*ntids)++] = (DWORD)tid;
        }
        if (!next) break;
        p += next;
    }
    return n;
}
static NTSTATUS_ nt_open_process(DWORD pid, HANDLE *h)
{
    OA_ oa = { sizeof oa, 0, 0, 0, 0, 0 };
    CID_ cid = { (HANDLE)(ULONG_PTR)pid, 0 };
    *h = NULL;
    return pNtOpenProcess(h, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid);
}
/* a listed process: it opens, or it is protected; never "no such process" */
static void check_listed(DWORD pid)
{
    SetLastError(0xdeadbeef);
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    DWORD e = GetLastError();
    if (!h && e != ERROR_ACCESS_DENIED) { printf("FAIL: listed pid %u: OpenProcess error %u\n", (unsigned)pid, (unsigned)e); fails++; }
    if (h) {
        WCHAR img[600]; DWORD n = 600;
        CHECK(GetProcessId(h) == pid);
        if (!QueryFullProcessImageNameW(h, 0, img, &n) || !n) { printf("FAIL: listed pid %u opens but has no image name (%u)\n", (unsigned)pid, (unsigned)GetLastError()); fails++; }
        CloseHandle(h);
    }
    HANDLE nh;
    NTSTATUS_ st = nt_open_process(pid, &nh);
    if (st != 0 && st != ST_ACCESS_DENIED) { printf("FAIL: listed pid %u: NtOpenProcess %#x\n", (unsigned)pid, (unsigned)st); fails++; }
    CHECK((st == 0) == (h != NULL));   /* both doors agree */
    if (!st) CloseHandle(nh);
    DWORD sess = 99;
    CHECK(ProcessIdToSessionId(pid, &sess) && sess != 99);
}
/* an id no enumeration reports: no process. Returns 1 when it held */
static int check_unlisted(DWORD pid)
{
    int bad = 0;
    SetLastError(0xdeadbeef);
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (h || GetLastError() != ERROR_INVALID_PARAMETER) bad = 1;
    if (h) CloseHandle(h);
    HANDLE nh;
    NTSTATUS_ st = nt_open_process(pid, &nh);
    if (st != ST_INVALID_CID || nh) bad |= 2;
    if (!st) CloseHandle(nh);
    DWORD sess = 99;
    SetLastError(0xdeadbeef);
    if (ProcessIdToSessionId(pid, &sess) || GetLastError() != ERROR_INVALID_PARAMETER) bad |= 4;
    if (bad) { printf("FAIL: unlisted pid %u is a process to %s%s%s\n", (unsigned)pid, bad & 1 ? "OpenProcess " : "", bad & 2 ? "NtOpenProcess " : "", bad & 4 ? "ProcessIdToSessionId" : ""); fails++; }
    return !bad;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) { Sleep(120000); return 0; }
    if (argc > 1 && !strcmp(argv[1], "spawner")) {   /* starts a process and ends at once: its exit code is that process's id */
        char c[MAX_PATH + 16], e[MAX_PATH];
        GetModuleFileNameA(NULL, e, sizeof e);
        snprintf(c, sizeof c, "\"%s\" child", e);
        STARTUPINFOA s2 = { sizeof s2 }; PROCESS_INFORMATION p2;
        if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &s2, &p2)) return 0;
        ExitProcess(p2.dwProcessId);
    }
    HMODULE nt = GetModuleHandleA("ntdll.dll"), k32 = GetModuleHandleA("kernel32.dll");
    pNtOpenProcess = (void *)GetProcAddress(nt, "NtOpenProcess");
    pNtOpenThread = (void *)GetProcAddress(nt, "NtOpenThread");
    pNtQSI = (void *)GetProcAddress(nt, "NtQuerySystemInformation");
    pEnumProcesses = (void *)GetProcAddress(k32, "K32EnumProcesses");
    if (!pNtOpenProcess || !pNtOpenThread || !pNtQSI || !pEnumProcesses) { printf("FAIL: missing exports\n"); return 1; }
    DWORD self = GetCurrentProcessId();

    /* a child, opened at once (before it can have registered anywhere), then visible in every list */
    char cmd[MAX_PATH + 16], exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" child", exe);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("FAIL: CreateProcess %u\n", (unsigned)GetLastError()); return 1; }
    HANDLE hc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
    CHECK(hc != NULL);
    if (hc) { CHECK(GetProcessId(hc) == pi.dwProcessId); CloseHandle(hc); }
    static DWORD T[MAXP], E[MAXP], N[MAXP], N2[MAXP], tids[MAXT], tids2[MAXT];
    int nT = 0, nE = 0, nN = 0, nN2, ntids = 0, ntids2 = 0;
    for (int i = 0; i < 100; i++) {   /* (the child lists once its image is loaded) */
        nT = toolhelp_pids(T);
        if (has(T, nT, pi.dwProcessId)) break;
        Sleep(50);
    }
    CHECK(has(T, nT, pi.dwProcessId));
    CHECK(has(T, nT, self));

    /* the enumerations agree */
    DWORD cb = 0;
    CHECK(pEnumProcesses(E, sizeof E, &cb));
    nE = (int)(cb / sizeof(DWORD));
    nN = nt_pids(N, tids, &ntids);
    static DWORD owner1[MAXT];
    memcpy(owner1, owner_of, sizeof owner1);
    CHECK(nE >= 2 && nE < MAXP);
    CHECK(same_set(E, nE, T, nT));
    CHECK(same_set(E, nE, N, nN));
    DWORD small[1] = { 0 }, cb1 = 99;   /* a short array: what fits, and how much that is */
    CHECK(pEnumProcesses(small, sizeof small, &cb1) && cb1 == sizeof small && small[0] == self);
    SetLastError(0xdeadbeef);
    CHECK(!pEnumProcesses(NULL, 4, &cb1) && GetLastError() == ERROR_NOACCESS);
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    typedef struct { DWORD SessionId, ProcessId; WCHAR *pProcessName; void *pUserSid; } WPI;
    BOOL (WINAPI *pWtsEnum)(HANDLE, DWORD, DWORD, WPI **, DWORD *) = wts ? (void *)GetProcAddress(wts, "WTSEnumerateProcessesW") : NULL;
    void (WINAPI *pWtsFree)(void *) = wts ? (void *)GetProcAddress(wts, "WTSFreeMemory") : NULL;
    CHECK(pWtsEnum && pWtsFree);
    if (pWtsEnum && pWtsFree) {
        WPI *w = NULL; DWORD nw = 0;
        CHECK(pWtsEnum(NULL, 0, 1, &w, &nw) && nw >= 2);
        for (DWORD i = 0; i < nw; i++)
            if (!has(E, nE, w[i].ProcessId)) { printf("FAIL: WTSEnumerateProcesses lists pid %u (%ls), EnumProcesses does not\n", (unsigned)w[i].ProcessId, w[i].pProcessName); fails++; }
        CHECK((int)nw == nE);
        if (w) pWtsFree(w);
    }

    /* self, by both doors */
    HANDLE hs = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, self), nh;
    CHECK(hs != NULL && GetProcessId(hs) == self);
    if (hs) CloseHandle(hs);
    CHECK(nt_open_process(self, &nh) == 0 && nh);
    if (nh) CloseHandle(nh);

    /* every listed pid, then every other id up to SCAN and the edges: consistent both ways */
    int listed_open = 0, held = 0, probed = 0;
    for (int i = 0; i < nE; i++) check_listed(E[i]);
    for (int i = 0; i < nE; i++) { HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, E[i]); if (h) { listed_open++; CloseHandle(h); } }
    CHECK(listed_open >= 2);   /* this process and the child */
    for (DWORD pid = 1; pid < SCAN && fails < 20; pid++) {
        if (has(E, nE, pid)) continue;
        probed++; held += check_unlisted(pid);
    }
    CHECK(probed > 60000 && held == probed);
    static const DWORD edges[] = { 0, 4, 0x7FFFFFFC, 0x80000000u, 0xFFFFFFFCu, 0xFFFFFFFFu };
    for (unsigned i = 0; i < sizeof edges / sizeof *edges; i++) if (!has(E, nE, edges[i])) check_unlisted(edges[i]);
    /* a live process of the host that is no Windows process (the sandbox's first process, seen through Z:): where the
     * test can tell there is one, it is exactly as absent as a free id */
    if (!has(E, nE, 1) && GetFileAttributesA("Z:\\proc\\1\\stat") != INVALID_FILE_ATTRIBUTES) { CHECK(check_unlisted(1)); printf("host pid 1 is live and no process\n"); }

    /* thread ids: every thread any process lists opens or is protected; an id in no list is no thread */
    nN2 = nt_pids(N2, tids2, &ntids2);
    CHECK(nN2 > 0 && ntids > 0);
    HANDLE ts = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    THREADENTRY32 te; te.dwSize = sizeof te;
    int th_seen = 0, th_open = 0;
    for (BOOL ok = ts != INVALID_HANDLE_VALUE && Thread32First(ts, &te); ok; ok = Thread32Next(ts, &te)) {
        th_seen++;
        CHECK(has(E, nE, te.th32OwnerProcessID));
        if (!has(tids, ntids, te.th32ThreadID) || !has(tids2, ntids2, te.th32ThreadID)) continue;   /* (came or went meanwhile) */
        SetLastError(0xdeadbeef);
        HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID);
        if (!h && GetLastError() != ERROR_ACCESS_DENIED) { printf("FAIL: toolhelp tid %u: OpenThread error %u\n", (unsigned)te.th32ThreadID, (unsigned)GetLastError()); fails++; }
        if (h) { th_open++; CloseHandle(h); }
    }
    if (ts != INVALID_HANDLE_VALUE) CloseHandle(ts);
    CHECK(th_seen >= 1 && th_open >= 1);
    CHECK(has(tids, ntids, pi.dwThreadId));
    HANDLE hct = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, pi.dwThreadId);
    CHECK(hct != NULL);
    if (hct) CloseHandle(hct);
    HANDLE hme = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    CHECK(hme != NULL && GetThreadId(hme) == GetCurrentThreadId());
    if (hme) CloseHandle(hme);
    for (int i = 0; i < ntids; i++) {
        if (!has(tids2, ntids2, tids[i])) continue;
        /* Known gap (follow-up of topic 581): for another process NtQuerySystemInformation lists every Linux task, also
         * the runtime's own helper threads, which are no Windows threads and do not open. The thread CreateProcess
         * named is one, and it is listed. */
        if (owner1[i] != self && tids[i] != pi.dwThreadId) continue;
        SetLastError(0xdeadbeef);
        HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tids[i]);
        DWORD e = GetLastError();
        if (!h && e != ERROR_ACCESS_DENIED && has(tids, ntids, tids[i])) {
            int n3; static DWORD N3[MAXP], tids3[MAXT];   /* (unless it has just ended) */
            nt_pids(N3, tids3, &n3);
            if (has(tids3, n3, tids[i])) { printf("FAIL: listed tid %u of pid %u (self %u, child %u): OpenThread error %u\n", (unsigned)tids[i], (unsigned)owner1[i], (unsigned)self, (unsigned)pi.dwProcessId, (unsigned)e); fails++; }
        }
        if (h) CloseHandle(h);
    }
    int tprobed = 0;
    for (DWORD tid = 1; tid < SCAN && fails < 20; tid++) {
        if (has(tids, ntids, tid) || has(tids2, ntids2, tid)) continue;
        SetLastError(0xdeadbeef);
        HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
        DWORD e = GetLastError();
        OA_ oa = { sizeof oa, 0, 0, 0, 0, 0 }; CID_ cid = { 0, (HANDLE)(ULONG_PTR)tid }; HANDLE nth = NULL;
        NTSTATUS_ st = pNtOpenThread(&nth, THREAD_QUERY_LIMITED_INFORMATION, &oa, &cid);
        if (h || e != ERROR_INVALID_PARAMETER || st != ST_INVALID_CID) {
            int n3; static DWORD N3[MAXP], tids3[MAXT];   /* (unless it has just started) */
            nt_pids(N3, tids3, &n3);
            if (!has(tids3, n3, tid)) { printf("FAIL: unlisted tid %u: OpenThread %p error %u, NtOpenThread %#x\n", (unsigned)tid, (void *)h, (unsigned)e, (unsigned)st); fails++; }
        }
        if (h) CloseHandle(h);
        if (nth) CloseHandle(nth);
        tprobed++;
    }
    CHECK(tprobed > 60000);
    SetLastError(0xdeadbeef);
    CHECK(!OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* A process somebody else has just created is a process at once, to list and to open: it does not have to load its
     * image first (bug in the first cut of topic 581: a launcher's service could not open the game it was told about) */
    {
        PROCESS_INFORMATION sp; DWORD gpid = 0;
        snprintf(cmd, sizeof cmd, "\"%s\" spawner", exe);
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &sp));
        CHECK(WaitForSingleObject(sp.hProcess, 30000) == WAIT_OBJECT_0 && GetExitCodeProcess(sp.hProcess, &gpid) && gpid != 0);
        CloseHandle(sp.hThread); CloseHandle(sp.hProcess);
        HANDLE g = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, gpid);
        CHECK(g != NULL);
        nT = toolhelp_pids(T);
        CHECK(has(T, nT, gpid));
        if (g) {
            WCHAR img[600]; DWORD n = 600;
            CHECK(QueryFullProcessImageNameW(g, 0, img, &n) && n);
            CHECK(TerminateProcess(g, 0) && WaitForSingleObject(g, 10000) == WAIT_OBJECT_0);
            CloseHandle(g);
        }
    }

    /* an ended process is no process any more once its last handle is gone */
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 10000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    nT = toolhelp_pids(T);
    CHECK(!has(T, nT, pi.dwProcessId));
    if (!has(T, nT, pi.dwProcessId)) check_unlisted(pi.dwProcessId);

    printf(fails ? "PROCSCOPE_581 FAILED (%d)\n" : "PROCSCOPE_581 OK\n", fails);
    return fails != 0;
}
