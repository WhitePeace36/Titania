/* Topic 581: one world of processes. Every process id an enumeration reports (EnumProcesses, Toolhelp,
 * NtQuerySystemInformation, WTSEnumerateProcesses) opens or is protected (ERROR_ACCESS_DENIED); every other id is
 * no process (ERROR_INVALID_PARAMETER / STATUS_INVALID_CID), also the id of a live process of the host. The same
 * for thread ids. Bug: OpenProcess opened every live host pid, an anti-cheat's pid sweep found "hidden" processes.
 * "host PID": PID is a host process shown as a process (tests/steambridge.sh: the Steam client): it can be asked, and
 * nothing here may end, stop, change or read it. "window CLASS 1|0": tests/procscope_prefix.sh. */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <windows.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <pdh.h>
#include <wbemidl.h>
#include "linux_id.h"

typedef LONG NTSTATUS_;
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define ST_INVALID_CID   ((NTSTATUS_)0xC000000BL)
#define REFUSED_IN       ((HANDLE)(ULONG_PTR)0x5A5A5A58)   /* in the handle's variable before a refused open, and after it */
#define REFUSED_OUT      (sizeof(void *) == 8 ? REFUSED_IN : NULL)
#define ST_ACCESS_DENIED ((NTSTATUS_)0xC0000022L)
#define MAXP 256
#define MAXT 4096

typedef struct { ULONG Length; HANDLE Root; void *Name; ULONG Attributes; void *Sd, *Qos; } OA_;
typedef struct { HANDLE UniqueProcess, UniqueThread; } CID_;
static NTSTATUS_ (WINAPI *pNtOpenProcess)(HANDLE *, DWORD, OA_ *, CID_ *);
static NTSTATUS_ (WINAPI *pNtOpenThread)(HANDLE *, DWORD, OA_ *, CID_ *);
static NTSTATUS_ (WINAPI *pNtQSI)(ULONG, void *, ULONG, ULONG *);
static BOOL (WINAPI *pEnumProcesses)(DWORD *, DWORD, DWORD *);

static NTSTATUS_ (WINAPI *pNtGetNextProcess)(HANDLE, DWORD, ULONG, ULONG, HANDLE *);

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
/* this process's threads in creation order, main thread first, in both lists (Wine kernel32 toolhelp.c 231/284/304;
 * bug: SystemProcessInformation listed them newest first) */
static DWORD WINAPI order_wait(void *ev) { return WaitForSingleObject(ev, 10000); }
static int in_order(const DWORD *own, int n, const DWORD *want, int nwant)   /* each after the one before (not adjacent) */
{
    int k = 0;
    for (int i = 0; i < n && k < nwant; i++) if (own[i] == want[k]) k++;
    return k == nwant;
}
static void check_thread_order(void)
{
    enum { N_ = 4 };
    static DWORD all[MAXT], own[MAXT];
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL), th[N_];
    DWORD ids[N_], self = GetCurrentProcessId();
    for (int i = 0; i < N_; i++) { th[i] = CreateThread(NULL, 0, order_wait, ev, 0, &ids[i]); CHECK(th[i] != NULL); if (!th[i]) { SetEvent(ev); return; } }
    static DWORD pids[MAXP];
    int nall = 0, n = 0;
    nt_pids(pids, all, &nall);
    for (int i = 0; i < nall; i++) if (owner_of[i] == self) own[n++] = all[i];
    CHECK(n > N_ && own[0] == GetCurrentThreadId() && in_order(own, n, ids, N_));
    n = 0;
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    THREADENTRY32 te; te.dwSize = sizeof te;
    for (BOOL ok = s != INVALID_HANDLE_VALUE && Thread32First(s, &te); ok && n < MAXT; ok = Thread32Next(s, &te))
        if (te.th32OwnerProcessID == self) own[n++] = te.th32ThreadID;
    if (s != INVALID_HANDLE_VALUE) CloseHandle(s);
    CHECK(n > N_ && own[0] == GetCurrentThreadId() && in_order(own, n, ids, N_));
    SetEvent(ev);
    WaitForMultipleObjects(N_, th, TRUE, 10000);
    for (int i = 0; i < N_; i++) CloseHandle(th[i]);
    CloseHandle(ev);
}
static NTSTATUS_ nt_open_process(DWORD pid, HANDLE *h)
{
    OA_ oa = { sizeof oa, 0, 0, 0, 0, 0 };
    CID_ cid = { (HANDLE)(ULONG_PTR)pid, 0 };
    *h = NULL;
    return pNtOpenProcess(h, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid);
}
/* Windows' kernel processes, listed first: Idle (0) and System (4; unless a process of the sandbox has pid 4) */
static int kernel_pid(DWORD pid)
{
    if (!pid) return 1;
    if (pid != 4) return 0;
    WCHAR name[MAX_PATH] = { 0 };
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W e; e.dwSize = sizeof e;
    for (BOOL ok = s != INVALID_HANDLE_VALUE && Process32FirstW(s, &e); ok; ok = Process32NextW(s, &e)) if (e.th32ProcessID == 4) lstrcpyW(name, e.szExeFile);
    if (s != INVALID_HANDLE_VALUE) CloseHandle(s);
    return !lstrcmpW(name, L"System");
}
/* a kernel process: never opens, as for a standard user on Windows (Idle: no process; System: denied) */
static void check_kernel(DWORD pid)
{
    DWORD want = pid ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER, sess = 99;
    SetLastError(0xdeadbeef);
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    CHECK(!h && GetLastError() == want);
    if (h) CloseHandle(h);
    HANDLE nh = NULL;
    CHECK(nt_open_process(pid, &nh) == (pid ? ST_ACCESS_DENIED : ST_INVALID_CID) && !nh);
    SetLastError(0xdeadbeef);
    CHECK(!ProcessIdToSessionId(pid, &sess) && GetLastError() == want);
    /* SystemProcessIdInformation: System is found, with no image name; Idle is no process (Windows) */
    WCHAR nm[64];
    struct { HANDLE pid; USHORT len, max; WCHAR *buf; } pii = { (HANDLE)(ULONG_PTR)pid, 0, sizeof nm, nm };
    ULONG rl = 0;
    NTSTATUS_ st = pNtQSI(88, &pii, sizeof pii, &rl);
    if (pid) CHECK(!st && rl == sizeof pii && !pii.len);
    else CHECK(st == ST_INVALID_CID && !pii.len && pii.buf == nm);
}
/* Idle and System, as Windows lists them: first, session 0, no parent; every list names them its own way */
static void check_kernel_list(const DWORD *E, int nE)
{
    static BYTE buf[1 << 20];
    const size_t P = sizeof(void *), pid_off = P == 8 ? 0x50 : 0x44, hdr = P == 8 ? 0x100 : 0xB8;
    const size_t thr = P == 8 ? 0x50 : 0x40, tid_off = (P == 8 ? 0x28 : 0x20) + P, sess_off = P == 8 ? 0x64 : 0x50;
    int sys = kernel_pid(4);
    for (int i = 0; i < nE; i++) for (int j = i + 1; j < nE; j++) if (E[i] == E[j]) { printf("FAIL: pid %u listed twice\n", (unsigned)E[i]); fails++; }
    CHECK(nE >= 2 && E[0] == 0 && (!sys || E[1] == 4));
    for (int cls = 5; cls <= 57; cls += 52) {   /* SystemProcessInformation, SystemExtendedProcessInformation */
        const size_t th = cls == 5 ? thr : (P == 8 ? 0x88 : 0x60);
        CHECK(pNtQSI(cls, buf, sizeof buf, NULL) == 0);
        BYTE *e = buf;
        for (int k = 0; k < 1 + sys; k++) {
            ULONG next, n, sess; ULONG_PTR pid, ppid; USHORT len, max; WCHAR *name; LONGLONG ct;
            memcpy(&next, e, 4); memcpy(&n, e + 4, 4); memcpy(&ct, e + 0x20, 8); memcpy(&len, e + 0x38, 2); memcpy(&max, e + 0x3A, 2);
            memcpy(&name, e + (P == 8 ? 0x40 : 0x3C), P); memcpy(&pid, e + pid_off, P); memcpy(&ppid, e + pid_off + P, P); memcpy(&sess, e + sess_off, 4);
            CHECK(pid == (k ? 4u : 0u) && !ppid && !sess && n >= 1);
            if (!k) CHECK(!len && !max && !name && !ct);   /* Idle: no name, no creation time */
            else CHECK(len == 12 && name && !memcmp(name, L"System", 12) && ct > 0);
            for (ULONG t = 0; t < n; t++) {
                ULONG_PTR tid; memcpy(&tid, e + hdr + t * th + tid_off, P);
                if (!k) { CHECK(!tid); continue; }   /* (Idle's threads: id 0) */
                SetLastError(0xdeadbeef);
                HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)tid);
                CHECK(!h && GetLastError() == ERROR_ACCESS_DENIED);
                OA_ oa = { sizeof oa, 0, 0, 0, 0, 0 }; CID_ cid = { (HANDLE)(ULONG_PTR)4, (HANDLE)tid }; HANDLE nth = NULL;
                CHECK(pNtOpenThread(&nth, THREAD_QUERY_LIMITED_INFORMATION, &oa, &cid) == ST_ACCESS_DENIED && !nth);
            }
            if (!next) break;
            e += next;
        }
    }
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe; pe.dwSize = sizeof pe;
    CHECK(s != INVALID_HANDLE_VALUE && Process32FirstW(s, &pe) && pe.th32ProcessID == 0 && !pe.th32ParentProcessID && !lstrcmpW(pe.szExeFile, L"[System Process]") && pe.cntThreads >= 1);
    if (sys) CHECK(Process32NextW(s, &pe) && pe.th32ProcessID == 4 && !pe.th32ParentProcessID && !lstrcmpW(pe.szExeFile, L"System"));
    if (s != INVALID_HANDLE_VALUE) CloseHandle(s);
}
/* a listed process: it opens, or it is protected; never "no such process" */
static void check_listed(DWORD pid)
{
    if (kernel_pid(pid)) { check_kernel(pid); return; }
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

/* the numeric names of Z:\proc: the live processes of the host (as far as the sandbox shows them) */
static int host_pids(DWORD *out, int max)
{
    WIN32_FIND_DATAA fd;
    int n = 0;
    HANDLE f = FindFirstFileA("Z:\\proc\\*", &fd);
    if (f == INVALID_HANDLE_VALUE) return 0;
    do { char *e; DWORD v = strtoul(fd.cFileName, &e, 10); if (v && !*e && n < max) out[n++] = windows_id(v); } while (FindNextFileA(f, &fd));
    FindClose(f);
    return n;
}
#define GETP(m, f) ((void *)GetProcAddress(LoadLibraryA(m), f))
static const char *basename_of(const char *p) { const char *b = strrchr(p, '\\'); return b ? b + 1 : p; }

/* every other door: a pid that is no process of a program is none here either. listed: the enumerations' set */
static void check_doors(const DWORD *E, int nE, DWORD child, const char *exe, DWORD none)
{
    BOOL (WINAPI *attach)(DWORD) = GETP("kernel32.dll", "AttachConsole");
    NTSTATUS_ (WINAPI *qdi)(ULONG, ULONG, void *) = GETP("ntdll.dll", "RtlQueryProcessDebugInformation");
    void *(WINAPI *mkdi)(ULONG, BOOL) = GETP("ntdll.dll", "RtlCreateQueryDebugBuffer");
    NTSTATUS_ (WINAPI *rmdi)(void *) = GETP("ntdll.dll", "RtlDestroyQueryDebugBuffer");
    BOOL (WINAPI *wtsterm)(HANDLE, DWORD, DWORD) = GETP("wtsapi32.dll", "WTSTerminateProcess");
    SetLastError(0); CHECK(!DebugActiveProcess(none) && GetLastError() == ERROR_INVALID_PARAMETER);
    FreeConsole();
    SetLastError(0); CHECK(!attach(none) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(!AllowSetForegroundWindow(none) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(AllowSetForegroundWindow(child) || GetLastError() != ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(!wtsterm(NULL, none, 0) && GetLastError() == (none == 1 ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER));
    SetLastError(0); CHECK(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, none) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    void *b = mkdi(0, FALSE);
    CHECK(b != NULL);
    if (b) { CHECK(qdi(none, 1, b) == ST_INVALID_CID); rmdi(b); }
    /* (a bad pointer, not NULL: EnumProcesses wrote through it) */
    DWORD cb = 0, one;
    SetLastError(0); CHECK(!pEnumProcesses((DWORD *)(ULONG_PTR)0x10, sizeof one, &cb) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0); CHECK(!pEnumProcesses(&one, sizeof one, (DWORD *)(ULONG_PTR)0x10) && GetLastError() == ERROR_NOACCESS);

    MIB_TCPROW_OWNER_MODULE row; memset(&row, 0, sizeof row);
    BYTE info[4096]; DWORD size = sizeof info;
    row.dwOwningPid = none;
    /* an id of no process: Windows Server 2025 10.0.26100.34034, sweep118_win26100_{x64,x86}.tsv 209-211 (owner.*.pid_99999999.*): 87 */
    CHECK(GetOwnerModuleFromTcpEntry(&row, TCPIP_OWNER_MODULE_INFO_BASIC, info, &size) == ERROR_INVALID_PARAMETER);
    row.dwOwningPid = child; size = sizeof info;
    CHECK(!GetOwnerModuleFromTcpEntry(&row, TCPIP_OWNER_MODULE_INFO_BASIC, info, &size));

    /* NtGetNextProcess walks the same set */
    DWORD W[MAXP]; int nW = 0;
    HANDLE h = NULL, next;
    NTSTATUS_ st;
    while (!(st = pNtGetNextProcess(h, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0, &next)) && nW < MAXP) { if (h) CloseHandle(h); h = next; W[nW++] = GetProcessId(h); }
    if (h) CloseHandle(h);
    DWORD Eu[MAXP]; int nEu = 0;   /* (Idle and System never open: NtGetNextProcess passes them, as on Windows) */
    for (int i = 0; i < nE; i++) if (!kernel_pid(E[i])) Eu[nEu++] = E[i];
    CHECK(st == (NTSTATUS_)0x8000001AL /* STATUS_NO_MORE_ENTRIES */ && same_set(W, nW, Eu, nEu));

    /* the counters and their instances: the processes of the list, under their Windows names */
    PDH_HQUERY q; PDH_HCOUNTER c, cp; PDH_FMT_COUNTERVALUE v;
    CHECK(!PdhOpenQueryA(NULL, 0, &q));
    CHECK(!PdhAddEnglishCounterA(q, "\\System\\Processes", 0, &c) && !PdhAddEnglishCounterA(q, "\\Process(procscope_581#1)\\ID Process", 0, &cp));
    CHECK(!PdhCollectQueryData(q));
    CHECK(!PdhGetFormattedCounterValue(c, PDH_FMT_LONG, NULL, &v) && v.longValue == nE);
    CHECK(!PdhGetFormattedCounterValue(cp, PDH_FMT_LONG, NULL, &v) && (DWORD)v.longValue == child);
    PdhCloseQuery(q);
    BOOL (WINAPI *perf)(void *, DWORD) = GETP("kernel32.dll", "K32GetPerformanceInfo");
    DWORD pi[32]; memset(pi, 0, sizeof pi);
    const int pcount = sizeof(void *) == 8 ? 23 : 12;   /* PERFORMANCE_INFORMATION.ProcessCount, after HandleCount */
    CHECK(perf(pi, sizeof(void *) == 8 ? 104 : 56) && (int)pi[pcount] == nE && pi[pcount + 1] >= (DWORD)nE && pi[pcount + 1] < 2000);

    /* the Restart Manager: who has this program's file open: us and the child, by its Windows name */
    typedef struct { DWORD pid; FILETIME start; WCHAR app[256], svc[64]; int type; ULONG status; DWORD session; BOOL restartable; } RMPI;
    DWORD (WINAPI *rmstart)(DWORD *, DWORD, WCHAR *) = GETP("rstrtmgr.dll", "RmStartSession");
    DWORD (WINAPI *rmreg)(DWORD, UINT, const WCHAR **, UINT, void *, UINT, void *) = GETP("rstrtmgr.dll", "RmRegisterResources");
    DWORD (WINAPI *rmlist)(DWORD, UINT *, UINT *, RMPI *, DWORD *) = GETP("rstrtmgr.dll", "RmGetList");
    DWORD (WINAPI *rmend)(DWORD) = GETP("rstrtmgr.dll", "RmEndSession");
    DWORD ses = 0, reasons = 0; WCHAR key[64], wexe[MAX_PATH]; const WCHAR *files[1] = { wexe };
    static RMPI rp[32]; UINT need = 0, nrp = 32;
    MultiByteToWideChar(CP_ACP, 0, exe, -1, wexe, MAX_PATH);
    CHECK(!rmstart(&ses, 0, key) && !rmreg(ses, 1, files, 0, NULL, 0, NULL) && !rmlist(ses, &need, &nrp, rp, &reasons));
    int saw = 0;
    for (UINT i = 0; i < nrp && i < 32; i++) {
        char name[600];
        WideCharToMultiByte(CP_UTF8, 0, rp[i].app, -1, name, sizeof name, NULL, NULL);
        CHECK(has(E, nE, rp[i].pid));
        if (rp[i].pid == child) { saw = 1; if (lstrcmpiA(name, basename_of(exe))) { printf("FAIL: the Restart Manager calls the child %s\n", name); fails++; } }
    }
    CHECK(saw);
    rmend(ses);

    /* WMI: Win32_Process's rows */
    IWbemLocator *loc; IWbemServices *svc; IEnumWbemClassObject *en; IWbemClassObject *o; ULONG got;
    CHECK(!CoInitializeEx(NULL, COINIT_MULTITHREADED));
    if (CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc)) { CHECK(!"WbemLocator"); return; }
    BSTR ns = SysAllocString(L"ROOT\\CIMV2"), wql = SysAllocString(L"WQL"), qs = SysAllocString(L"SELECT * FROM Win32_Process");
    CHECK(!IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc));
    CHECK(!IWbemServices_ExecQuery(svc, wql, qs, 0, NULL, &en));
    int nm = 0; DWORD M[MAXP];
    while (nm < MAXP && !IEnumWbemClassObject_Next(en, 5000, 1, &o, &got) && got) {
        VARIANT x; VariantInit(&x);
        CHECK(!IWbemClassObject_Get(o, L"ProcessId", 0, &x, NULL, NULL));
        M[nm++] = (DWORD)x.lVal;
        if (!x.lVal || kernel_pid((DWORD)x.lVal)) {   /* Idle and System: Windows' names, no image path */
            VARIANT nmv, path; VariantInit(&nmv); VariantInit(&path);
            CHECK(!IWbemClassObject_Get(o, L"Name", 0, &nmv, NULL, NULL) && nmv.vt == VT_BSTR && !lstrcmpW(nmv.bstrVal, x.lVal ? L"System" : L"System Idle Process"));
            CHECK(!IWbemClassObject_Get(o, L"ExecutablePath", 0, &path, NULL, NULL) && path.vt == VT_NULL);
            VariantClear(&nmv); VariantClear(&path);
            /* their owner is LocalSystem, which a standard user may not see: ReturnValue 2 (access denied), no owner */
            WCHAR ip[64];
            wsprintfW(ip, L"Win32_Process.Handle=\"%u\"", (unsigned)x.lVal);
            for (int g = 0; g < 2; g++) {
                BSTR inst = SysAllocString(ip), meth = SysAllocString(g ? L"GetOwnerSid" : L"GetOwner");
                IWbemClassObject *r = NULL; VARIANT rv, who; VariantInit(&rv); VariantInit(&who);
                CHECK(!IWbemServices_ExecMethod(svc, inst, meth, 0, NULL, NULL, &r, NULL) && r);
                if (r) {
                    CHECK(!IWbemClassObject_Get(r, L"ReturnValue", 0, &rv, NULL, NULL) && rv.lVal == 2);
                    CHECK(!IWbemClassObject_Get(r, g ? L"Sid" : L"User", 0, &who, NULL, NULL) && who.vt == VT_NULL);
                    IWbemClassObject_Release(r);
                }
                VariantClear(&rv); VariantClear(&who); SysFreeString(inst); SysFreeString(meth);
            }
        }
        IWbemClassObject_Release(o);
    }
    CHECK(same_set(M, nm, E, nE));
    IEnumWbemClassObject_Release(en); IWbemServices_Release(svc); IWbemLocator_Release(loc);
    SysFreeString(ns); SysFreeString(wql); SysFreeString(qs);
    CoUninitialize();
}

#define DENIED(c) do { SetLastError(0xdeadbeef); if ((c) || GetLastError() != ERROR_ACCESS_DENIED) { printf("FAIL line %d: %s: error %u\n", __LINE__, #c, (unsigned)GetLastError()); fails++; } } while (0)
#define NTDENIED(c) do { NTSTATUS_ st_ = (c); if (st_ != ST_ACCESS_DENIED) { printf("FAIL line %d: %s: %#x\n", __LINE__, #c, (unsigned)st_); fails++; } } while (0)
/* the host process pid is listed and answers; no call changes it */
static int check_host(DWORD pid)
{
    static DWORD T[MAXP], tids[MAXT]; int nt;
    const DWORD query = SYNCHRONIZE | READ_CONTROL | PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION;
    CHECK(has(T, toolhelp_pids(T), pid));
    CHECK(has(T, nt_pids(T, tids, &nt), pid));
    HANDLE h = OpenProcess(query, FALSE, pid), d, nh;
    DWORD code = 0;
    CHECK(h && GetExitCodeProcess(h, &code) && code == STILL_ACTIVE && WaitForSingleObject(h, 0) == WAIT_TIMEOUT && GetProcessId(h) == pid);
    check_listed(pid);
    static const DWORD rights[] = { 0x1, 0x2, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x800, 0x2000, 0x10000, 0x40000, 0x80000, 0x410,
        0x1FFFFF, 0x1F0FFF, 0x10000000, 0x40000000, 0x80000000, 0x02000001 };
    for (unsigned i = 0; i < sizeof rights / sizeof *rights; i++) {
        OA_ oa = { sizeof oa, 0, 0, 0, 0, 0 }; CID_ cid = { (HANDLE)(ULONG_PTR)pid, 0 };
        DENIED(OpenProcess(rights[i], FALSE, pid));
        NTDENIED(pNtOpenProcess(&nh, rights[i], &oa, &cid));
        if (h) DENIED(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &d, rights[i], FALSE, 0));
    }
    HANDLE m = OpenProcess(MAXIMUM_ALLOWED, FALSE, pid);
    CHECK(m != NULL);
    HANDLE s = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &s, 0, FALSE, DUPLICATE_SAME_ACCESS));
    HANDLE all[3] = { h, m, s };
    for (int i = 0; i < 3; i++) {
        HANDLE p = all[i];
        BYTE buf[16]; SIZE_T n; DWORD old; DWORD_PTR aff = 1;
        MEMORY_BASIC_INFORMATION mbi;
        DENIED(TerminateProcess(p, 1));
        NTDENIED((NTSTATUS_)((LONG (WINAPI *)(HANDLE, LONG))GETP("ntdll.dll", "NtTerminateProcess"))(p, 1));
        NTDENIED((NTSTATUS_)((LONG (WINAPI *)(HANDLE))GETP("ntdll.dll", "NtSuspendProcess"))(p));
        NTDENIED((NTSTATUS_)((LONG (WINAPI *)(HANDLE))GETP("ntdll.dll", "NtResumeProcess"))(p));
        HANDLE job = CreateJobObjectW(NULL, NULL);
        DENIED(AssignProcessToJobObject(job, p));
        TerminateJobObject(job, 1);
        CloseHandle(job);
        DENIED(ReadProcessMemory(p, (void *)0x10000, buf, sizeof buf, &n));
        SetLastError(0);
        CHECK(!WriteProcessMemory(p, (void *)0x10000, buf, sizeof buf, &n) && GetLastError() == ERROR_NOACCESS);
        NTDENIED((NTSTATUS_)((LONG (WINAPI *)(HANDLE, void *, const void *, SIZE_T, SIZE_T *))GETP("ntdll.dll", "NtWriteVirtualMemory"))(p, (void *)0x10000, buf, sizeof buf, &n));
        DENIED(VirtualAllocEx(p, NULL, 4096, MEM_COMMIT, PAGE_READWRITE));
        DENIED(VirtualProtectEx(p, (void *)0x10000, 4096, PAGE_READWRITE, &old));
        DENIED(VirtualFreeEx(p, (void *)0x10000, 0, MEM_RELEASE));
        DENIED(VirtualQueryEx(p, (void *)0x10000, &mbi, sizeof mbi) && GetLastError() != ERROR_ACCESS_DENIED);
        DENIED(CreateRemoteThread(p, NULL, 0, (LPTHREAD_START_ROUTINE)(void *)Sleep, NULL, CREATE_SUSPENDED, NULL));
        DENIED(SetPriorityClass(p, IDLE_PRIORITY_CLASS));
        DENIED(SetProcessAffinityMask(p, aff));
        DENIED(DuplicateHandle(p, (HANDLE)4, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS));
        DWORD t = GetTickCount();
        DENIED(DebugBreakProcess(p));
        CHECK(GetTickCount() - t < 2000);   /* (bug: 5 s, it waited for an answer that a host process never gives) */
        BOOL debugged = TRUE;
        t = GetTickCount();
        CHECK(CheckRemoteDebuggerPresent(p, &debugged) && !debugged);
        CHECK(GetTickCount() - t < 2000);
    }
    for (HANDLE p = NULL, n = NULL; pNtGetNextProcess(p, MAXIMUM_ALLOWED | PROCESS_TERMINATE, 0, 0, &n) == 0; p = n) {   /* (bug: without the right) */
        CHECK(GetProcessId(n) != pid);
        if (p) CloseHandle(p);
    }
    LONG (WINAPI *alert)(HANDLE) = GETP("ntdll.dll", "NtAlertThreadByThreadId");
    NTDENIED(alert((HANDLE)(ULONG_PTR)pid));   /* the thread it is listed with */
    DENIED(DebugActiveProcess(pid));
    DENIED(((BOOL (WINAPI *)(HANDLE, DWORD, DWORD))GETP("wtsapi32.dll", "WTSTerminateProcess"))(NULL, pid, 1));
    DENIED(OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, pid));
    DENIED(OpenThread(THREAD_TERMINATE, FALSE, pid));
    Sleep(50);
    CHECK(WaitForSingleObject(h, 0) == WAIT_TIMEOUT && GetExitCodeProcess(h, &code) && code == STILL_ACTIVE);
    for (int i = 0; i < 3; i++) if (all[i]) CloseHandle(all[i]);
    printf(fails ? "HOST FAILED (%d)\n" : "HOST OK\n", fails);
    return fails != 0;
}

static PROCESS_INFORMATION run_self(const char *exe, const char *args)
{
    char cmd[MAX_PATH * 2];
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION p = { 0 };
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &p));
    return p;
}
/* a session-0 process (started as the service manager does): every call that tells another process's session says 0 */
static void check_sessions(const char *exe)
{
    char name[64], args[96];
    snprintf(name, sizeof name, "\\\\.\\pipe\\procscope_%u", (unsigned)GetCurrentProcessId());
    snprintf(args, sizeof args, "service %s", name);
    HANDLE pipe = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX, 0, 1, 64, 64, 0, NULL);
    SetEnvironmentVariableA("TITANIA_SERVICE", "ps581");
    PROCESS_INFORMATION p = run_self(exe, args);
    SetEnvironmentVariableA("TITANIA_SERVICE", NULL);
    char c = 98; DWORD n, pid = p.dwProcessId, s = 99;
    ULONG cs = 99;
    CHECK(ConnectNamedPipe(pipe, NULL) || GetLastError() == ERROR_PIPE_CONNECTED);
    CHECK(ReadFile(pipe, &c, 1, &n, NULL) && c == 1);   /* the server's session, to the service */
    CHECK(GetNamedPipeClientSessionId(pipe, &cs) && cs == 0);
    CHECK(ProcessIdToSessionId(pid, &s) && s == 0);
    LONG (WINAPI *qip)(HANDLE, ULONG, void *, ULONG, ULONG *) = GETP("ntdll.dll", "NtQueryInformationProcess");
    ULONG v = 99;
    CHECK(qip(p.hProcess, 24 /* ProcessSessionInformation */, &v, 4, NULL) == 0 && v == 0);
    v = 99;
    CHECK(qip(GetCurrentProcess(), 24, &v, 4, NULL) == 0 && v == 1);
    HANDLE t = NULL;
    CHECK(OpenProcessToken(p.hProcess, TOKEN_QUERY, &t));
    s = 99;
    CHECK(GetTokenInformation(t, TokenSessionId, &s, 4, &n) && s == 0);
    CloseHandle(t);
    static BYTE buf[1 << 20];
    int seen = 0;
    if (pNtQSI(5, buf, sizeof buf, NULL) == 0)
        for (BYTE *at = buf; ; at += *(ULONG *)at) {
            const size_t P = sizeof(void *);   /* NextEntryOffset .. UserTime..: ImageName at 56, BasePriority, then the ids */
            if (*(ULONG_PTR *)(at + 56 + 2 * P + P) == pid) { seen = 1; CHECK(*(ULONG *)(at + 56 + 5 * P + 4) == 0); }
            if (!*(ULONG *)at) break;
        }
    CHECK(seen);
    /* winsta.dll's lists are the same one (bug: one invented process.exe) */
    typedef struct { ULONG Next, Threads; ULONGLONG Times[6]; struct { USHORT Length, Max; WCHAR *Buffer; } Name; LONG Priority; ULONG_PTR Pid, Parent; ULONG Handles, SessionId; } TSP;
    BOOLEAN (WINAPI *enum_procs)(HANDLE, TSP **) = GETP("winsta.dll", "WinStationEnumerateProcesses");
    BOOLEAN (WINAPI *all_procs)(HANDLE, ULONG, ULONG *, void **) = GETP("winsta.dll", "WinStationGetAllProcesses");
    BOOLEAN (WINAPI *ws_free)(void *) = GETP("winsta.dll", "WinStationFreeMemory");
    static DWORD T[MAXP], W[MAXP];
    int nT = toolhelp_pids(T), nW = 0;
    TSP *l = NULL;
    const char *base = basename_of(exe);
    CHECK(enum_procs(NULL, &l) && l);
    for (TSP *e = l; e && nW < MAXP; e = e->Next ? (TSP *)((BYTE *)e + e->Next) : NULL) {
        W[nW++] = (DWORD)e->Pid;
        if (e->Pid != pid) continue;
        CHECK(e->SessionId == 0 && e->Threads >= 1 && e->Parent == GetCurrentProcessId() && e->Name.Length == strlen(base) * 2);
        for (size_t i = 0; base[i]; i++) CHECK(e->Name.Buffer[i] == (WCHAR)base[i]);
    }
    CHECK(same_set(T, nT, W, nW));
    if (l) ws_free(l);
    struct { TSP *p; DWORD sid_len; void *sid; } *a = NULL;
    ULONG na = 0;
    CHECK(all_procs(NULL, 0, &na, (void **)&a) && a && na < MAXP);
    for (ULONG i = 0; a && i < na && i < MAXP; i++) { W[i] = (DWORD)a[i].p->Pid; CHECK(IsValidSid(a[i].sid) && GetLengthSid(a[i].sid) == a[i].sid_len); }
    CHECK(same_set(T, nT, W, (int)na));
    if (a) ws_free(a);
    WriteFile(pipe, &c, 1, &n, NULL);
    CHECK(WaitForSingleObject(p.hProcess, 20000) == WAIT_OBJECT_0);
    CloseHandle(p.hThread); CloseHandle(p.hProcess); CloseHandle(pipe);
}
/* a process opens the one that created it */
static void check_parent(const char *exe)
{
    char args[32]; DWORD code = 99;
    snprintf(args, sizeof args, "openpid %u", (unsigned)GetCurrentProcessId());
    PROCESS_INFORMATION p = run_self(exe, args);
    CHECK(WaitForSingleObject(p.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(p.hProcess, &code) && code == 0);
    CloseHandle(p.hThread); CloseHandle(p.hProcess);
}
/* A process that can open no file any more lists the processes: the live ones it cannot look at stay processes for the
 * others (bug: it took them for dead and cleared their entries away). "files": uses up its descriptors, has its
 * parent start a process it knows nothing of, frees one and lists. */
static int files_child(void)
{
    static HANDLE fs[4096];
    static DWORD T[MAXP];
    static BYTE qb[1 << 18];
    HANDLE full = OpenEventA(EVENT_ALL_ACCESS, FALSE, "procscope_full"), go = OpenEventA(EVENT_ALL_ACCESS, FALSE, "procscope_go");
    NTSTATUS_ (WINAPI *qsi)(ULONG, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    char e[MAX_PATH]; int n = 0; ULONG ret = 0;
    GetModuleFileNameA(NULL, e, sizeof e);
    while (n < 4096 && (fs[n] = CreateFileA(e, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE) n++;
    SetEvent(full);
    WaitForSingleObject(go, 20000);
    for (int i = 1; i <= 3 && i < n; i++) {
        CloseHandle(fs[n - i]);
        toolhelp_pids(T);
        if (qsi) { qsi(5, qb, sizeof qb, &ret); qsi(64, qb, sizeof qb, &ret); }
    }
    return n < 4096 ? 0 : 2;   /* (2: no limit reached) */
}
static void check_short_of_files(const char *exe)
{
    HANDLE full = CreateEventA(NULL, TRUE, FALSE, "procscope_full"), go = CreateEventA(NULL, TRUE, FALSE, "procscope_go");
    static DWORD T[MAXP];
    PROCESS_INFORMATION f = run_self(exe, "files");
    CHECK(WaitForSingleObject(full, 20000) == WAIT_OBJECT_0);
    PROCESS_INFORMATION p = run_self(exe, "child");
    for (int i = 0; i < 100 && !has(T, toolhelp_pids(T), p.dwProcessId); i++) Sleep(20);
    ULONGLONG t0 = GetTickCount64();
    SetEvent(go);
    DWORD code = 99;
    CHECK(WaitForSingleObject(f.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(f.hProcess, &code));
    ULONGLONG dt = GetTickCount64() - t0;
    CHECK(code == 0);   /* (2: no descriptor limit within 4096, nothing tested) */
    CHECK(dt < 2000);   /* MCT16: EMFILE must abort immediately, never spin to the 2 s handle-table deadline */
    CHECK(has(T, toolhelp_pids(T), p.dwProcessId) && has(T, toolhelp_pids(T), GetCurrentProcessId()));
    TerminateProcess(p.hProcess, 0);
    HANDLE hs[] = { f.hProcess, f.hThread, p.hProcess, p.hThread, full, go };
    for (int i = 0; i < 6; i++) CloseHandle(hs[i]);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) {
        char e[MAX_PATH];
        GetModuleFileNameA(NULL, e, sizeof e);
        CreateFileA(e, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);   /* (for the Restart Manager) */
        Sleep(120000);
        return 0;
    }
    if (argc > 2 && !strcmp(argv[1], "service")) {   /* check_sessions' child, in session 0 */
        HANDLE p = CreateFileA(argv[2], GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        ULONG s = 99; char c = GetNamedPipeServerSessionId(p, &s) ? (char)s : 99; DWORD n;
        WriteFile(p, &c, 1, &n, NULL);
        ReadFile(p, &c, 1, &n, NULL);
        return 0;
    }
    if (argc > 2 && !strcmp(argv[1], "openpid")) {
        HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, strtoul(argv[2], NULL, 10));
        return p && GetProcessId(p) == strtoul(argv[2], NULL, 10) ? 0 : 1;
    }
    if (argc > 2 && !strcmp(argv[1], "end")) {   /* tests/proc_identity_1440.sh: opens and ends the process with this Linux id */
        HANDLE p = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, windows_id(strtoul(argv[2], NULL, 10)));
        if (!p) printf("REFUSED %u\n", (unsigned)GetLastError());
        else puts(TerminateProcess(p, 7) && !WaitForSingleObject(p, 5000) ? "ENDED" : "STILL THERE");
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "parent")) {   /* tests/procscope_prefix.sh: without a runtime directory */
        char e[MAX_PATH];
        GetModuleFileNameA(NULL, e, sizeof e);
        check_parent(e);
        printf(fails ? "PARENT FAILED\n" : "PARENT OK\n");
        return fails != 0;
    }
    if (argc > 1 && !strcmp(argv[1], "files")) return files_child();
    if (argc > 1 && !strcmp(argv[1], "short")) {   /* tests/procscope_prefix.sh: with few descriptors */
        char e[MAX_PATH];
        GetModuleFileNameA(NULL, e, sizeof e);
        check_short_of_files(e);
        printf(fails ? "SHORT FAILED\n" : "SHORT OK\n");
        return fails != 0;
    }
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
    pNtGetNextProcess = (void *)GetProcAddress(nt, "NtGetNextProcess");
    if (argc > 3 && !strcmp(argv[1], "window")) {   /* window CLASS 1|0: another process has such a window (waits for it), or there is none */
        HWND w = NULL; int want = atoi(argv[3]);
        for (int i = 0; i < 400 && !(w = FindWindowA(argv[2], NULL)) && want; i++) Sleep(50);
        CHECK(!w == !want);
        if (w) { DWORD p = 0; HANDLE h; CHECK(GetWindowThreadProcessId(w, &p) && (h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p))); }
        printf(fails ? "WINDOW FAILED\n" : "WINDOW OK\n");
        return fails != 0;
    }
    if (argc > 2 && !strcmp(argv[1], "host")) return check_host(windows_id(strtoul(argv[2], NULL, 10)));
    DWORD self = GetCurrentProcessId();
    check_thread_order();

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
    check_kernel_list(E, nE);
    DWORD small[1] = { 0 }, cb1 = 99;   /* a short array: what fits, and how much that is */
    CHECK(pEnumProcesses(small, sizeof small, &cb1) && cb1 == sizeof small && small[0] == 0);   /* Idle first, as on Windows */
    CHECK(E[0] == 0 && has(T, nT, 0) && has(N, nN, 0));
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

    {   /* the thread id of a client id counts too, and so do the upper bits of both */
        OA_ oa = { sizeof oa, 0, 0, 0, 0, 0 }; CID_ cid = { (HANDLE)(ULONG_PTR)self, (HANDLE)(ULONG_PTR)GetCurrentThreadId() };
        CHECK(pNtOpenProcess(&nh, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) == 0 && nh && GetProcessId(nh) == self);
        if (nh) CloseHandle(nh);
        /* refused: x64 leaves the variable alone, x86 zeroes it (q1440.openid.NtOpenProcess.own_pid_wrong_tid,
         * q1440.cidexact.670, .672 and .751) */
        cid.UniqueThread = (HANDLE)(ULONG_PTR)0x7FFFFFFC; nh = REFUSED_IN;
        CHECK(pNtOpenProcess(&nh, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) == ST_INVALID_CID && nh == REFUSED_OUT);
#ifdef _WIN64
        cid.UniqueThread = 0; cid.UniqueProcess = (HANDLE)(self | 1ull << 32); nh = REFUSED_IN;
        CHECK(pNtOpenProcess(&nh, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) == ST_INVALID_CID && nh == REFUSED_OUT);
        cid.UniqueThread = (HANDLE)(GetCurrentThreadId() | 1ull << 32); cid.UniqueProcess = (HANDLE)(ULONG_PTR)self; nh = REFUSED_IN;
        CHECK(pNtOpenProcess(&nh, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) == ST_INVALID_CID && nh == REFUSED_OUT);
#endif
    }

    /* every listed pid; then every id that is none: the free ones around ours, and the live processes of the host that
     * are no Windows processes (the sandbox's first process and whatever else Z:\proc shows) */
    int listed_open = 0, held = 0, probed = 0, live = 0;
    for (int i = 0; i < nE; i++) check_listed(E[i]);
    for (int i = 0; i < nE; i++) { HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, E[i]); if (h) { listed_open++; CloseHandle(h); } }
    CHECK(listed_open >= 2);   /* this process and the child */
    for (DWORD d = 1; d < 4096 && fails < 20; d++) {
        const DWORD ids[4] = { 4 * d + 4, self + 4 * d, self > 4 * d ? self - 4 * d : 0, d < 4 ? d : 0 };   /* (the others name the same processes: test_win_ids_1440) */
        for (int i = 0; i < 4; i++) if (ids[i] && !has(E, nE, ids[i])) { probed++; held += check_unlisted(ids[i]); }
    }
    CHECK(probed > 8000 && held == probed);
    static DWORD host[4096];
    int nhost = host_pids(host, 4096);
    DWORD none = 0x7FFFFFFC;   /* no process: a live one of the host when there is one */
    for (int i = 0; i < nhost && fails < 20; i++) if (!has(E, nE, host[i])) { live++; if (none == 0x7FFFFFFC) none = host[i]; check_unlisted(host[i]); }
    printf("%d live processes of the host, %d of them no processes here\n", nhost, live);
    static const DWORD edges[] = { 0, 4, 0x7FFFFFFC, 0x80000000u, 0xFFFFFFFCu, 0xFFFFFFFFu };
    for (unsigned i = 0; i < sizeof edges / sizeof *edges; i++) if (!has(E, nE, edges[i])) check_unlisted(edges[i]);
    for (int i = 0; i < 100; i++) {   /* (the child's own entry, with its threads: its exe mapped, its counters) */
        HANDLE c = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId); DWORD n = 600; WCHAR img[600];
        BOOL ok = c && QueryFullProcessImageNameW(c, 0, img, &n);
        if (c) CloseHandle(c);
        if (ok && i >= 4) break;
        Sleep(50);
    }
    check_doors(E, nE, pi.dwProcessId, exe, none);

    /* thread ids: every thread any process lists opens or is protected; an id in no list is no thread */
    nN2 = nt_pids(N2, tids2, &ntids2);
    CHECK(nN2 > 0 && ntids > 0);
    HANDLE ts = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    THREADENTRY32 te; te.dwSize = sizeof te;
    int th_seen = 0, th_open = 0, child_thread = 0;
    for (BOOL ok = ts != INVALID_HANDLE_VALUE && Thread32First(ts, &te); ok; ok = Thread32Next(ts, &te)) {
        th_seen++;
        CHECK(has(E, nE, te.th32OwnerProcessID));
        if (te.th32OwnerProcessID == pi.dwProcessId && te.th32ThreadID == pi.dwThreadId) child_thread = 1;
        if (!te.th32ThreadID) { CHECK(te.th32OwnerProcessID == 0); continue; }   /* Idle's: no thread to open (OpenThread(0) fails) */
        if (!has(tids, ntids, te.th32ThreadID) || !has(tids2, ntids2, te.th32ThreadID)) continue;   /* (came or went meanwhile) */
        SetLastError(0xdeadbeef);
        HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID);
        if (!h && GetLastError() != ERROR_ACCESS_DENIED) { printf("FAIL: toolhelp tid %u: OpenThread error %u\n", (unsigned)te.th32ThreadID, (unsigned)GetLastError()); fails++; }
        if (h) { th_open++; CloseHandle(h); }
    }
    if (ts != INVALID_HANDLE_VALUE) CloseHandle(ts);
    CHECK(th_seen >= 2 && th_open >= 2 && child_thread);   /* (bug: Toolhelp listed only our own threads) */
    CHECK(has(tids, ntids, pi.dwThreadId));
    HANDLE hct = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, pi.dwThreadId);
    CHECK(hct != NULL);
    if (hct) CloseHandle(hct);
    HANDLE hme = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    CHECK(hme != NULL && GetThreadId(hme) == GetCurrentThreadId());
    if (hme) CloseHandle(hme);
    for (int i = 0; i < ntids; i++) {
        if (!tids[i] || !has(tids2, ntids2, tids[i])) continue;   /* (Idle's) */
        SetLastError(0xdeadbeef);
        HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tids[i]);
        DWORD e = GetLastError();
        if (!h && e != ERROR_ACCESS_DENIED && has(tids, ntids, tids[i])) {
            int n3; static DWORD N3[MAXP], tids3[MAXT];   /* (unless it has just ended) */
            nt_pids(N3, tids3, &n3);
            if (has(tids3, n3, tids[i])) { printf("FAIL: listed tid %u of pid %u (self %u, child %u): OpenThread error %u\n", (unsigned)tids[i], (unsigned)owner1[i], (unsigned)self, (unsigned)pi.dwProcessId, (unsigned)e); fails++; }
        }
        if (h) CloseHandle(h);
        if (!h) continue;
        /* by both ids; not as another process's */
        OA_ oa = { sizeof oa, 0, 0, 0, 0, 0 }; CID_ cid = { (HANDLE)(ULONG_PTR)owner1[i], (HANDLE)(ULONG_PTR)tids[i] }; HANDLE nth = NULL;
        CHECK(!pNtOpenThread(&nth, THREAD_QUERY_LIMITED_INFORMATION, &oa, &cid) && nth);
        if (nth) CloseHandle(nth);
        HANDLE ph = NULL;
        NTSTATUS_ pst = pNtOpenProcess(&ph, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid);
        CHECK((pst == 0 && ph) || pst == ST_ACCESS_DENIED);
        if (ph) CloseHandle(ph);
        cid.UniqueProcess = (HANDLE)(ULONG_PTR)(owner1[i] == self ? pi.dwProcessId : self); ph = REFUSED_IN;
        CHECK(pNtOpenProcess(&ph, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) == ST_INVALID_CID && ph == REFUSED_OUT);
        CHECK(pNtOpenThread(&nth, THREAD_QUERY_LIMITED_INFORMATION, &oa, &cid) == ST_INVALID_CID);
    }
    int tprobed = 0;
    for (DWORD k = 2; k < 8192 && fails < 20; k++) {   /* the ids below ours and around the child's */
        DWORD tid = k & 1 ? self - 4 * (k / 2) : pi.dwProcessId + 4 * (k / 2 - 2048);
        if ((int)tid <= 0) continue;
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
    CHECK(tprobed > 100);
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
    {   /* until then it opens, and has its NT path */
        HANDLE e2 = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
        WCHAR img[600]; DWORD n = 600;
        CHECK(e2 && GetProcessId(e2) == pi.dwProcessId && WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0);
        CHECK(e2 && QueryFullProcessImageNameW(e2, PROCESS_NAME_NATIVE, img, &n) && n);
        n = 600; SetLastError(0);
        CHECK(!QueryFullProcessImageNameW(e2, 0, img, &n) && GetLastError() == ERROR_GEN_FAILURE);
        BYTE ub[1300];
        LONG (WINAPI *qip)(HANDLE, ULONG, void *, ULONG, ULONG *) = GETP("ntdll.dll", "NtQueryInformationProcess");
        CHECK(qip(e2, 43 /* ProcessImageFileNameWin32 */, ub, sizeof ub, NULL) == (LONG)0xC0000001);
        SetLastError(0);
        CHECK(!OpenProcess(0, FALSE, pi.dwProcessId) && GetLastError() == ERROR_ACCESS_DENIED);   /* (bug: a handle) */
        if (e2) CloseHandle(e2);
    }
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    nT = toolhelp_pids(T);
    CHECK(!has(T, nT, pi.dwProcessId));
    if (!has(T, nT, pi.dwProcessId)) check_unlisted(pi.dwProcessId);

    check_sessions(exe);
    check_parent(exe);

    printf(fails ? "PROCSCOPE_581 FAILED (%d)\n" : "PROCSCOPE_581 OK\n", fails);
    return fails != 0;
}
