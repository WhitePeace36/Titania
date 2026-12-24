/*
 * test_sec8_tokens_1440: cross-process process/thread security descriptors (SEC-8, RUN30 sweep474),
 * logon SID / service client tokens / privilege propagation / WTS & debug stop parity (TKS-1..5, TKS-8),
 * and sandbox token restrictions (TOK-28A, NTS-7 siblings, TKR-1, TKR-4).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <sddl.h>
#include <winsafer.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define FN(dll, name, ret, ...) ((ret (WINAPI *)(__VA_ARGS__))(void *)GetProcAddress(LoadLibraryA(dll), name))

static BYTE admins[16] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2 };
static DWORD dw(HANDLE t, TOKEN_INFORMATION_CLASS c) { DWORD v = 99, n; return GetTokenInformation(t, c, &v, sizeof v, &n) ? v : 99; }
static DWORD level(HANDLE t)
{
    BYTE b[128]; DWORD n;
    if (!GetTokenInformation(t, TokenIntegrityLevel, b, sizeof b, &n)) return 0;
    PSID s = ((TOKEN_MANDATORY_LABEL *)b)->Label.Sid;
    return *GetSidSubAuthority(s, *GetSidSubAuthorityCount(s) - 1u);
}
static DWORD privileges(HANDLE t) { DWORD b[512], n; return GetTokenInformation(t, TokenPrivileges, b, sizeof b, &n) ? b[0] : 99; }
static DWORD attributes(HANDLE t, PSID sid)
{
    DWORD b[1024], n;
    TOKEN_GROUPS *g = (void *)b;
    if (GetTokenInformation(t, TokenGroups, b, sizeof b, &n))
        for (n = 0; n < g->GroupCount; n++)
            if (EqualSid(g->Groups[n].Sid, sid)) return g->Groups[n].Attributes;
    return 0;
}
static HANDLE own_token(void) { HANDLE t = NULL; CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t), "OpenProcessToken %lu", GetLastError()); return t; }
static DWORD debug_state(HANDLE t)
{
    DWORD b[512], n;
    TOKEN_PRIVILEGES *p = (void *)b;
    if (!GetTokenInformation(t, TokenPrivileges, b, sizeof b, &n)) return 99;
    for (n = 0; n < p->PrivilegeCount; n++)
        if (p->Privileges[n].Luid.LowPart == 20) return p->Privileges[n].Attributes;
    return 0x100;   /* privilege absent (stripped by SQOS_EFFECTIVE_ONLY; Win11 26100 RUN25 p53_sweep388:104) */
}
static void debug_privilege(BOOL on)
{
    HANDLE t = own_token();
    TOKEN_PRIVILEGES p = { 1, { { { 20, 0 }, on ? SE_PRIVILEGE_ENABLED : 0 } } };
    CHECK(AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL) && !GetLastError(), "SeDebugPrivilege %lu", GetLastError());
    CloseHandle(t);
}
static WCHAR g_cmd[MAX_PATH + 80];
static WCHAR *command(const WCHAR *what)
{
    g_cmd[0] = '"';
    GetModuleFileNameW(NULL, g_cmd + 1, MAX_PATH);
    wcscat(g_cmd, L"\" ");
    return wcscat(g_cmd, what);
}
static DWORD ended(BOOL started, PROCESS_INFORMATION *pi, const char *what)
{
    DWORD c = ~0u;
    CHECK(started, "%s: not started, %lu", what, GetLastError());
    if (!started) return c;
    CHECK(!WaitForSingleObject(pi->hProcess, 10000) && GetExitCodeProcess(pi->hProcess, &c), "%s: did not end", what);
    CloseHandle(pi->hProcess); CloseHandle(pi->hThread);
    return c;
}
static BOOL start_ex(const WCHAR *args, SECURITY_ATTRIBUTES *p, SECURITY_ATTRIBUTES *t, DWORD flags, PROCESS_INFORMATION *pi)
{
    STARTUPINFOW si = { sizeof si };
    return CreateProcessW(NULL, command(args), p, t, FALSE, flags, NULL, NULL, &si, pi);
}
static BOOL start(const WCHAR *args, SECURITY_ATTRIBUTES *p, SECURITY_ATTRIBUTES *t, PROCESS_INFORMATION *pi)
{
    return start_ex(args, p, t, 0, pi);
}
static BOOL start_with(DWORD_PTR attribute, void *value, SIZE_T size, const WCHAR *args, PROCESS_INFORMATION *pi)
{
    STARTUPINFOEXW si = { { sizeof si } };
    BYTE list[512]; SIZE_T n = sizeof list;
    si.lpAttributeList = (void *)list;
    CHECK(InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &n) &&
          UpdateProcThreadAttribute(si.lpAttributeList, 0, attribute, value, size, NULL, NULL), "attr %lu", GetLastError());
    BOOL ok = CreateProcessW(NULL, command(args), NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &si.StartupInfo, pi);
    DeleteProcThreadAttributeList(si.lpAttributeList);
    return ok;
}
static SECURITY_ATTRIBUTES *with_sd(const WCHAR *sddl)
{
    static SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE };
    LocalFree(sa.lpSecurityDescriptor);
    sa.lpSecurityDescriptor = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL), "%ls: %lu", sddl, GetLastError());
    return &sa;
}
static DWORD handle_granted(HANDLE h)
{
    DWORD b[14] = { 0 }, n;
    FN("ntdll", "NtQueryObject", LONG, HANDLE, int, void *, ULONG, ULONG *)(h, 0, b, sizeof b, &n);
    return b[1];
}
static DWORD opened(BOOL thread, DWORD id, DWORD access, DWORD *out_granted)
{
    HANDLE h = thread ? OpenThread(access, FALSE, id) : OpenProcess(access, FALSE, id);
    if (!h) return GetLastError();
    if (out_granted) *out_granted = handle_granted(h);
    CloseHandle(h);
    return 0;
}
static DWORD elsewhere(BOOL thread, DWORD id, DWORD access)
{
    PROCESS_INFORMATION pi;
    WCHAR a[64];
    swprintf(a, 64, L"%ls %lu %lu", thread ? L"thread" : L"process", id, access);
    return ended(start(a, NULL, NULL, &pi), &pi, "third process");
}

/* ---- shared IPC for victim */
#define ONLY_P L"D:P(A;;0x101000;;;WD)"
#define ONLY_T L"D:P(A;;0x100800;;;WD)"
static struct shared { DWORD main, reused, by_rtl; } *g_sh;
static HANDLE g_ready, g_go;
static void share(DWORD id)
{
    WCHAR n[48];
    swprintf(n, 48, L"sec8_1440-%lu-m", id);
    HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, n);
    g_sh = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    swprintf(n, 48, L"sec8_1440-%lu-r", id); g_ready = CreateEventW(NULL, FALSE, FALSE, n);
    swprintf(n, 48, L"sec8_1440-%lu-g", id); g_go = CreateEventW(NULL, TRUE, FALSE, n);
    CHECK(g_sh && g_ready && g_go, "shared %lu", GetLastError());
}
static DWORD WINAPI waits(void *p) { return p ? WaitForSingleObject(g_go, 20000) : 0; }
static LONG rtl_thread(HANDLE process, PSECURITY_DESCRIPTOR sd, void *start_fn, void *arg, HANDLE *h)
{
    return FN("ntdll", "RtlCreateUserThread", LONG, HANDLE, void *, BOOLEAN, ULONG, SIZE_T, SIZE_T, void *, void *, HANDLE *, void *)(process, sd, FALSE, 0, 0, 0, start_fn, arg, h, NULL);
}
static int victim(const char *how, DWORD id)
{
    HANDLE t;
    share(id);
    g_sh->main = GetCurrentThreadId();
    if (!strcmp(how, "self")) {
        CHECK(SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, with_sd(ONLY_P)->lpSecurityDescriptor), "own proc %lu", GetLastError());
        CHECK(SetKernelObjectSecurity(GetCurrentThread(), DACL_SECURITY_INFORMATION, with_sd(ONLY_T)->lpSecurityDescriptor), "own thr %lu", GetLastError());
        t = CreateThread(with_sd(ONLY_T), 0, waits, NULL, 0, NULL);
        WaitForSingleObject(t, 10000); CloseHandle(t);
        CloseHandle(CreateThread(NULL, 0, waits, g_sh, 0, &g_sh->reused));
        CHECK(!rtl_thread(GetCurrentProcess(), with_sd(ONLY_T)->lpSecurityDescriptor, waits, g_sh, &t), "RtlCreateUserThread");
        g_sh->by_rtl = GetThreadId(t); CloseHandle(t);
    } else if (!strcmp(how, "reuse_race")) {
        /* Review #202 #2: repeatedly create/exit D:P thread then spawn plain threads reusing slot while parent opens */
        t = CreateThread(with_sd(L"D:P"), 0, waits, NULL, 0, NULL);
        WaitForSingleObject(t, 10000); CloseHandle(t);
        SetEvent(g_ready);
        for (int i = 0; i < 16; i++) {
            DWORD tid = 0;
            t = CreateThread(NULL, 0, waits, NULL, 0, &tid);
            g_sh->reused = tid;
            WaitForSingleObject(t, 10000); CloseHandle(t);
        }
        WaitForSingleObject(g_go, 20000);
        return g_fails;
    } else if (!strcmp(how, "label")) {
        CHECK(SetKernelObjectSecurity(GetCurrentProcess(), LABEL_SECURITY_INFORMATION, with_sd(L"S:(ML;;NWNR;;;HI)")->lpSecurityDescriptor), "own label %lu", GetLastError());
    } else if (!strcmp(how, "self_empty")) {
        CHECK(SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, with_sd(L"D:P")->lpSecurityDescriptor), "self empty %lu", GetLastError());
        DWORD g = 0, e;
        debug_privilege(FALSE);
        CHECK((e = opened(FALSE, GetCurrentProcessId(), 0x1000, NULL)) == 5, "own empty 1000: %lu", e);
        CHECK(!(e = opened(FALSE, GetCurrentProcessId(), 0x20000, &g)) && g == 0x20000, "own empty 20000: %lu %lx", e, g);
        CHECK(!(e = opened(FALSE, GetCurrentProcessId(), 0x40000, &g)) && g == 0x40000, "own empty 40000: %lu %lx", e, g);
        CHECK(!(e = opened(FALSE, GetCurrentProcessId(), MAXIMUM_ALLOWED, &g)) && g == 0x60000, "own empty max: %lu %lx", e, g);
        debug_privilege(TRUE);
        CHECK(!(e = opened(FALSE, GetCurrentProcessId(), 0x400, &g)) && g == 0x1400, "own empty dbg 400: %lu %lx", e, g);
        CHECK(!(e = opened(FALSE, GetCurrentProcessId(), MAXIMUM_ALLOWED, &g)) && g == 0x1FFFFF, "own empty dbg max: %lu %lx", e, g);
        CHECK(SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, with_sd(L"D:P(A;;0x1000;;;OW)")->lpSecurityDescriptor), "self ow %lu", GetLastError());
        debug_privilege(FALSE);
        CHECK(!(e = opened(FALSE, GetCurrentProcessId(), 0x1000, &g)) && g == 0x1000, "own ow 1000: %lu %lx", e, g);
        CHECK((e = opened(FALSE, GetCurrentProcessId(), 0x20000, NULL)) == 5, "own ow 20000: %lu", e);
        CHECK(!(e = opened(FALSE, GetCurrentProcessId(), MAXIMUM_ALLOWED, &g)) && g == 0x1000, "own ow max: %lu %lx", e, g);
        debug_privilege(TRUE);
        CHECK(!(e = opened(FALSE, GetCurrentProcessId(), 0x40000, &g)) && g == 0, "own ow dbg 40000: %lu %lx", e, g);
        CHECK(!(e = opened(FALSE, GetCurrentProcessId(), 0x80000, &g)) && g == 0, "own ow dbg 80000: %lu %lx", e, g);
        CHECK(!(e = opened(FALSE, GetCurrentProcessId(), 0x1FFFFF, &g)) && g == 0x13FFFF, "own ow dbg 1FFFFF: %lu %lx", e, g);
        CHECK(!(e = opened(FALSE, GetCurrentProcessId(), MAXIMUM_ALLOWED, &g)) && g == 0x13FFFF, "own ow dbg max: %lu %lx", e, g);
        return g_fails;
    }
    SetEvent(g_ready);
    WaitForSingleObject(g_go, 20000);
    return g_fails;
}

static void check_run30_matrix(DWORD pid, DWORD tid, HANDLE hp, BOOL ow)
{
    LONG (WINAPI *next_t)(HANDLE, HANDLE, DWORD, ULONG, ULONG, HANDLE *) = FN("ntdll", "NtGetNextThread", LONG, HANDLE, HANDLE, DWORD, ULONG, ULONG, HANDLE *);
    DWORD g = 0, e;
    HANDLE h = NULL;
    const char *tag = ow ? "ow" : "empty";
    /* SeDebugPrivilege OFF */
    debug_privilege(FALSE);
    if (ow) {
        CHECK(!(e = opened(FALSE, pid, 0x1000, &g)) && g == 0x1000, "%s proc off 1000: %lu %lx", tag, e, g);
        CHECK((e = opened(FALSE, pid, 0x20000, NULL)) == 5, "%s proc off 20000: %lu", tag, e);
        CHECK((e = opened(FALSE, pid, 0x40000, NULL)) == 5, "%s proc off 40000: %lu", tag, e);
        CHECK(!(e = opened(FALSE, pid, MAXIMUM_ALLOWED, &g)) && g == 0x1000, "%s proc off max: %lu %lx", tag, e, g);
        CHECK((e = opened(TRUE, tid, 0x800, NULL)) == 5, "%s thr off 800: %lu", tag, e);
        CHECK((e = opened(TRUE, tid, 0x20000, NULL)) == 5, "%s thr off 20000: %lu", tag, e);
        CHECK((e = opened(TRUE, tid, 0x40000, NULL)) == 5, "%s thr off 40000: %lu", tag, e);
        CHECK(!(e = opened(TRUE, tid, MAXIMUM_ALLOWED, &g)) && g == 0x1000, "%s thr off max: %lu %lx", tag, e, g);
    } else {
        CHECK((e = opened(FALSE, pid, 0x1000, NULL)) == 5, "%s proc off 1000: %lu", tag, e);
        CHECK((e = opened(FALSE, pid, 0x400, NULL)) == 5, "%s proc off 400: %lu", tag, e);
        CHECK(!(e = opened(FALSE, pid, 0x20000, &g)) && g == 0x20000, "%s proc off 20000: %lu %lx", tag, e, g);
        CHECK(!(e = opened(FALSE, pid, 0x40000, &g)) && g == 0x40000, "%s proc off 40000: %lu %lx", tag, e, g);
        CHECK((e = opened(FALSE, pid, 0x80000, NULL)) == 5, "%s proc off 80000: %lu", tag, e);
        CHECK(!(e = opened(FALSE, pid, MAXIMUM_ALLOWED, &g)) && g == 0x60000, "%s proc off max: %lu %lx", tag, e, g);
        CHECK((e = opened(TRUE, tid, 0x800, NULL)) == 5, "%s thr off 800: %lu", tag, e);
        CHECK(!(e = opened(TRUE, tid, 0x20000, &g)) && g == 0x20000, "%s thr off 20000: %lu %lx", tag, e, g);
        CHECK(!(e = opened(TRUE, tid, 0x40000, &g)) && g == 0x40000, "%s thr off 40000: %lu %lx", tag, e, g);
        CHECK(!(e = opened(TRUE, tid, MAXIMUM_ALLOWED, &g)) && g == 0x60000, "%s thr off max: %lu %lx", tag, e, g);
    }
    if (hp) {
        LONG st = next_t(hp, NULL, 0x800, 0, 0, &h);
        CHECK(st == (LONG)0x8000001A, "%s NtGetNextThread off 800: %lx", tag, st);
        if (h) { CloseHandle(h); h = NULL; }
        st = next_t(hp, NULL, MAXIMUM_ALLOWED, 0, 0, &h);
        CHECK(!st && h && handle_granted(h) == (ow ? 0x1000u : 0x60000u), "%s NtGetNextThread off max: %lx %lx", tag, st, h ? handle_granted(h) : 0);
        if (h) { CloseHandle(h); h = NULL; }
    }
    /* SeDebugPrivilege ON */
    debug_privilege(TRUE);
    CHECK(!(e = opened(FALSE, pid, 0x400, &g)) && g == 0x1400, "%s proc on 400: %lu %lx", tag, e, g);
    CHECK(!(e = opened(FALSE, pid, 0x20000, &g)) && g == 0x20000, "%s proc on 20000: %lu %lx", tag, e, g);
    CHECK(!(e = opened(FALSE, pid, 0x40000, &g)) && g == (ow ? 0u : 0x40000u), "%s proc on 40000: %lu %lx", tag, e, g);
    CHECK(!(e = opened(FALSE, pid, 0x80000, &g)) && g == (ow ? 0u : 0x80000u), "%s proc on 80000: %lu %lx", tag, e, g);
    CHECK(!(e = opened(FALSE, pid, 0x1FFFFF, &g)) && g == (ow ? 0x13FFFFu : 0x1FFFFFu), "%s proc on 1FFFFF: %lu %lx", tag, e, g);
    CHECK(!(e = opened(FALSE, pid, MAXIMUM_ALLOWED, &g)) && g == (ow ? 0x13FFFFu : 0x1FFFFFu), "%s proc on max: %lu %lx", tag, e, g);
    CHECK(!(e = opened(TRUE, tid, 0x40, &g)) && g == 0x840, "%s thr on 40: %lu %lx", tag, e, g);
    CHECK(!(e = opened(TRUE, tid, 0x2, &g)) && g == 0x1002, "%s thr on 2: %lu %lx", tag, e, g);
    CHECK(!(e = opened(TRUE, tid, 0x20000, &g)) && g == 0x20000, "%s thr on 20000: %lu %lx", tag, e, g);
    CHECK(!(e = opened(TRUE, tid, 0x40000, &g)) && g == (ow ? 0u : 0x40000u), "%s thr on 40000: %lu %lx", tag, e, g);
    CHECK(!(e = opened(TRUE, tid, 0x80000, &g)) && g == (ow ? 0u : 0x80000u), "%s thr on 80000: %lu %lx", tag, e, g);
    CHECK(!(e = opened(TRUE, tid, 0x1FFFFF, &g)) && g == (ow ? 0x13FFFFu : 0x1FFFFFu), "%s thr on 1FFFFF: %lu %lx", tag, e, g);
    CHECK(!(e = opened(TRUE, tid, MAXIMUM_ALLOWED, &g)) && g == (ow ? 0x13FFFFu : 0x1FFFFFu), "%s thr on max: %lu %lx", tag, e, g);
    if (hp) {
        LONG st = next_t(hp, NULL, 0x1FFFFF, 0, 0, &h);
        CHECK(!st && h && handle_granted(h) == (ow ? 0x13FFFFu : 0x1FFFFFu), "%s NtGetNextThread on 1FFFFF: %lx %lx", tag, st, h ? handle_granted(h) : 0);
        if (h) { CloseHandle(h); h = NULL; }
        st = next_t(hp, NULL, MAXIMUM_ALLOWED, 0, 0, &h);
        CHECK(!st && h && handle_granted(h) == (ow ? 0x13FFFFu : 0x1FFFFFu), "%s NtGetNextThread on max: %lx %lx", tag, st, h ? handle_granted(h) : 0);
        if (h) { CloseHandle(h); h = NULL; }
    }
    debug_privilege(FALSE);
}

static void objects(void)
{
    LONG (WINAPI *next_t)(HANDLE, HANDLE, DWORD, ULONG, ULONG, HANDLE *) = FN("ntdll", "NtGetNextThread", LONG, HANDLE, HANDLE, DWORD, ULONG, ULONG, HANDLE *);
    LONG (WINAPI *next_p)(HANDLE, DWORD, ULONG, ULONG, HANDLE *) = FN("ntdll", "NtGetNextProcess", LONG, HANDLE, DWORD, ULONG, ULONG, HANDLE *);
    BOOL (WINAPI *wts_term)(HANDLE, DWORD, DWORD) = FN("wtsapi32", "WTSTerminateProcess", BOOL, HANDLE, DWORD, DWORD);
    PROCESS_INFORMATION pi;
    HANDLE h, t;
    WCHAR a[64];
    DWORD e, g = 0;
    debug_privilege(FALSE);
    share(GetCurrentProcessId());

    /* 1. Self-protected victim + reused slot + RtlCreateUserThread + CreateRemoteThreadEx + NtGetNext* + DebugActiveProcess */
    swprintf(a, 64, L"victim self %lu", GetCurrentProcessId());
    CHECK(start(a, NULL, NULL, &pi), "victim self %lu", GetLastError());
    CHECK(!WaitForSingleObject(g_ready, 10000), "victim self not ready");
    const DWORD pid = pi.dwProcessId;
    CHECK((e = opened(FALSE, pid, PROCESS_VM_READ, NULL)) == 5, "PROCESS_VM_READ: %lu", e);
    CHECK((e = opened(FALSE, pid, PROCESS_ALL_ACCESS, NULL)) == 5, "PROCESS_ALL_ACCESS: %lu", e);
    CHECK((e = elsewhere(FALSE, pid, PROCESS_VM_READ)) == 5, "PROCESS_VM_READ third: %lu", e);
    CHECK(!(e = opened(FALSE, pid, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | WRITE_DAC | READ_CONTROL, NULL)), "proc allowed: %lu", e);
    CHECK(!(e = opened(FALSE, pid, MAXIMUM_ALLOWED, &g)) && g == 0x161000, "proc max: %lu %lx", e, g);
    CHECK((e = opened(TRUE, g_sh->main, THREAD_TERMINATE, NULL)) == 5, "THREAD_TERMINATE: %lu", e);
    CHECK((e = elsewhere(TRUE, g_sh->main, THREAD_SUSPEND_RESUME)) == 5, "THREAD_SUSPEND_RESUME third: %lu", e);
    CHECK(!(e = opened(TRUE, g_sh->main, THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, NULL)), "thr allowed: %lu", e);
    CHECK(!(e = opened(TRUE, g_sh->main, MAXIMUM_ALLOWED, &g)) && g == 0x160800, "thr max: %lu %lx", e, g);
    CHECK((e = opened(TRUE, g_sh->by_rtl, THREAD_TERMINATE, NULL)) == 5, "RtlCreateUserThread local: %lu", e);
    CHECK(!(e = opened(TRUE, g_sh->reused, THREAD_ALL_ACCESS, NULL)), "reused thread without SD: %lu", e);
    int n = 0;
    for (h = NULL; !next_t(pi.hProcess, h, THREAD_TERMINATE | THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &t); h = t, n++) {
        CHECK(GetThreadId(t) == g_sh->reused, "NtGetNextThread got %lu", GetThreadId(t));
        if (h) CloseHandle(h);
    }
    if (h) CloseHandle(h);
    CHECK(n == 1, "NtGetNextThread count %d", n);
    for (h = NULL; !next_p(h, PROCESS_ALL_ACCESS, 0, 0, &t); h = t) {
        CHECK(GetProcessId(t) != pid, "NtGetNextProcess saw denied pid");
        if (h) CloseHandle(h);
    }
    if (h) CloseHandle(h);
    SetLastError(0);
    BOOL ok = DebugActiveProcess(pid);
    CHECK(!ok && GetLastError() == 5, "DebugActiveProcess denied: %d %lu", ok, GetLastError());
    if (ok) DebugActiveProcessStop(pid);

    /* Remote threads with SDs + RtlCreateUserThread damaged SD */
    void *sleep_fn = (void *)GetProcAddress(GetModuleHandleA("kernel32"), "Sleep");
    DWORD rid = 0;
    t = CreateRemoteThreadEx(pi.hProcess, with_sd(ONLY_T), 0, (LPTHREAD_START_ROUTINE)sleep_fn, (void *)20000, 0, NULL, &rid);
    CHECK(t && (e = opened(TRUE, rid, THREAD_TERMINATE, NULL)) == 5, "CreateRemoteThreadEx: %p %lu", (void *)t, e);
    CHECK((e = elsewhere(TRUE, rid, THREAD_TERMINATE)) == 5, "CreateRemoteThreadEx third: %lu", e);
    CloseHandle(t); t = NULL;
    CHECK(!rtl_thread(pi.hProcess, with_sd(ONLY_T)->lpSecurityDescriptor, sleep_fn, (void *)20000, &t) &&
          (e = opened(TRUE, GetThreadId(t), THREAD_TERMINATE, NULL)) == 5, "RtlCreateUserThread remote: %lu", e);
    CloseHandle(t); t = NULL;
    {
        SECURITY_DESCRIPTOR bad = { 0 };
        bad.Revision = 9;
        LONG st = rtl_thread(GetCurrentProcess(), &bad, waits, NULL, &t);
        CHECK(st == (LONG)0xC0000058, "RtlCreateUserThread bad rev: %lx", st);
        st = rtl_thread(GetCurrentProcess(), (void *)(ULONG_PTR)0x1000, waits, NULL, &t);
        CHECK(st == (LONG)0xC0000005, "RtlCreateUserThread bad ptr: %lx", st);
    }

    /* Owner updates DACL -> visible everywhere + DebugActiveProcess 0x0C3A + DebugActiveProcessStop on empty DACL (TKS-4) */
    h = OpenProcess(WRITE_DAC, FALSE, pid);
    CHECK(h && SetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, with_sd(L"D:P(A;;0x0C3A;;;WD)(A;;0;;;OW)")->lpSecurityDescriptor), "set 0x0C3A: %lu", GetLastError());
    CloseHandle(h);
    CHECK(DebugActiveProcess(pid), "DebugActiveProcess with exact 0x0C3A: %lu", GetLastError());
    CHECK(SetKernelObjectSecurity(pi.hProcess, DACL_SECURITY_INFORMATION, with_sd(L"D:P")->lpSecurityDescriptor), "set D:P while debugged: %lu", GetLastError());
    CHECK(DebugActiveProcessStop(pid), "DebugActiveProcessStop on empty DACL (TKS-4): %lu", GetLastError());
    CHECK(SetKernelObjectSecurity(pi.hProcess, DACL_SECURITY_INFORMATION, with_sd(L"D:P(A;;GA;;;WD)")->lpSecurityDescriptor), "restore GA: %lu", GetLastError());
    CHECK(!(e = opened(FALSE, pid, PROCESS_ALL_ACCESS, NULL)) && !(e = elsewhere(FALSE, pid, PROCESS_ALL_ACCESS)), "after restore: %lu", e);
    SetEvent(g_go);
    CHECK(!ended(TRUE, &pi, "victim self"), "victim self fails");
    ResetEvent(g_go);

    /* 2. RUN30 exact matrix on CREATE_SUSPENDED child (proves zero CREATE_SUSPENDED thread SD race!) + WTSTerminateProcess (TKS-4) */
    {
        SECURITY_ATTRIBUTES empty_sa = { sizeof empty_sa, NULL, FALSE };
        ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P", SDDL_REVISION_1, &empty_sa.lpSecurityDescriptor, NULL);
        swprintf(a, 64, L"victim given %lu", GetCurrentProcessId());
        CHECK(start_ex(a, &empty_sa, &empty_sa, CREATE_SUSPENDED, &pi), "suspended empty %lu", GetLastError());
        /* Check IMMEDIATELY before ResumeThread! */
        check_run30_matrix(pi.dwProcessId, pi.dwThreadId, NULL, FALSE);
        ResumeThread(pi.hThread);
        CHECK(!WaitForSingleObject(g_ready, 10000), "empty ready");
        check_run30_matrix(pi.dwProcessId, pi.dwThreadId, pi.hProcess, FALSE);
        /* Switch to owner_rights_0 D:P(A;;0x1000;;;OW) and verify RUN30 verbatim */
        SECURITY_ATTRIBUTES ow_sa = { sizeof ow_sa, NULL, FALSE };
        ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;0x1000;;;OW)", SDDL_REVISION_1, &ow_sa.lpSecurityDescriptor, NULL);
        CHECK(SetKernelObjectSecurity(pi.hProcess, DACL_SECURITY_INFORMATION, ow_sa.lpSecurityDescriptor), "set proc ow: %lu", GetLastError());
        CHECK(SetKernelObjectSecurity(pi.hThread, DACL_SECURITY_INFORMATION, ow_sa.lpSecurityDescriptor), "set thr ow: %lu", GetLastError());
        check_run30_matrix(pi.dwProcessId, pi.dwThreadId, pi.hProcess, TRUE);
        /* TKS-4: WTSTerminateProcess terminates empty-DACL child */
        CHECK(SetKernelObjectSecurity(pi.hProcess, DACL_SECURITY_INFORMATION, empty_sa.lpSecurityDescriptor), "restore empty: %lu", GetLastError());
        CHECK(wts_term && wts_term(NULL, pi.dwProcessId, 77), "WTSTerminateProcess empty DACL (TKS-4): %lu", GetLastError());
        CHECK(ended(TRUE, &pi, "wts terminated") == 77, "WTSTerminateProcess exit code");
        /* Review #202 #1: SetKernelObjectSecurity(pi.hThread, SD2) right after CREATE_SUSPENDED CreateProcess must NOT be overwritten by win_main_thread */
        swprintf(a, 64, L"victim given %lu", GetCurrentProcessId());
        CHECK(start_ex(a, NULL, &empty_sa, CREATE_SUSPENDED, &pi), "suspended sd2 %lu", GetLastError());
        CHECK(SetKernelObjectSecurity(pi.hThread, DACL_SECURITY_INFORMATION, with_sd(L"D:P(A;;GA;;;WD)")->lpSecurityDescriptor), "set sd2 suspended: %lu", GetLastError());
        ResumeThread(pi.hThread);
        CHECK(!WaitForSingleObject(g_ready, 10000), "sd2 ready");
        CHECK(!(e = opened(TRUE, pi.dwThreadId, THREAD_ALL_ACCESS, NULL)), "review #1: sd2 kept after ResumeThread: %lu", e);
        SetEvent(g_go);
        CHECK(!ended(TRUE, &pi, "sd2 victim"), "sd2 victim fails");
        ResetEvent(g_go);
        /* Review #202 #2: slot reuse after D:P thread exits never exposes stale D:P to concurrent OpenThread */
        swprintf(a, 64, L"victim reuse_race %lu", GetCurrentProcessId());
        CHECK(start(a, NULL, NULL, &pi), "reuse_race %lu", GetLastError());
        CHECK(!WaitForSingleObject(g_ready, 10000), "reuse_race ready");
        for (int k = 0; k < 200; k++) {
            DWORD rt = g_sh->reused;
            if (rt && rt != pi.dwThreadId) {
                e = opened(TRUE, rt, THREAD_ALL_ACCESS, NULL);
                CHECK(e == 0 || e == ERROR_INVALID_PARAMETER, "review #2: reused slot saw stale SD: %lu", e);
            }
        }
        SetEvent(g_go);
        CHECK(!ended(TRUE, &pi, "reuse_race victim"), "reuse_race fails");
        ResetEvent(g_go);
        LocalFree(empty_sa.lpSecurityDescriptor);
        LocalFree(ow_sa.lpSecurityDescriptor);
    }

    /* 3. RUN30 OpenProcess_the_own_one matrix */
    swprintf(a, 64, L"victim self_empty %lu", GetCurrentProcessId());
    CHECK(!ended(start(a, NULL, NULL, &pi), &pi, "self_empty"), "self_empty failed");

    /* 4. TKS-1: DACL naming ONLY creator's logon SID is opened by a third process */
    {
        HANDLE tok = own_token();
        BYTE buf[2048]; DWORD n2 = 0;
        TOKEN_GROUPS *tg = (void *)buf;
        WCHAR *lsid = NULL;
        CHECK(GetTokenInformation(tok, TokenGroups, buf, sizeof buf, &n2), "TokenGroups %lu", GetLastError());
        for (DWORD i = 0; i < tg->GroupCount; i++)
            if (tg->Groups[i].Attributes & 0xC0000000u /* SE_GROUP_LOGON_ID */)
                ConvertSidToStringSidW(tg->Groups[i].Sid, &lsid);
        CHECK(lsid != NULL, "logon SID missing");
        if (lsid) {
            WCHAR sddl[128];
            swprintf(sddl, 128, L"D:P(A;;GA;;;%ls)", lsid);
            swprintf(a, 64, L"victim given %lu", GetCurrentProcessId());
            CHECK(start(a, with_sd(sddl), NULL, &pi), "logon victim %lu", GetLastError());
            CHECK(!WaitForSingleObject(g_ready, 10000), "logon victim ready");
            CHECK(!(e = elsewhere(FALSE, pi.dwProcessId, PROCESS_VM_READ)), "TKS-1 third proc opens logon-SID DACL: %lu", e);
            SetEvent(g_go);
            ended(TRUE, &pi, "logon victim");
            ResetEvent(g_go);
            LocalFree(lsid);
        }
        CloseHandle(tok);
    }

    /* 5. Label-only victim */
    swprintf(a, 64, L"victim label %lu", GetCurrentProcessId());
    CHECK(start(a, NULL, NULL, &pi), "label victim %lu", GetLastError());
    CHECK(!WaitForSingleObject(g_ready, 10000), "label victim ready");
    CHECK(!(e = opened(FALSE, pi.dwProcessId, PROCESS_ALL_ACCESS, NULL)) && !(e = elsewhere(FALSE, pi.dwProcessId, PROCESS_ALL_ACCESS)), "label proc: %lu", e);
    SetEvent(g_go);
    CHECK(!ended(TRUE, &pi, "label victim"), "label victim fails");
}

/* ---- service: TKR-1, TKS-2 (pipe, ImpersonateSelf, SSPI, NtCreateToken), TKS-3 */
static void refused_with(HANDLE t, DWORD pid, const char *what)
{
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    WCHAR a[64];
    CHECK(!(debug_state(t) & SE_PRIVILEGE_ENABLED), "%s: SeDebugPrivilege %lx", what, debug_state(t));
    swprintf(a, 64, L"process %lu %lu", pid, (DWORD)PROCESS_VM_READ);
    DWORD e = ended(CreateProcessAsUserW(t, NULL, command(a), NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), &pi, what);
    CHECK(e == 5, "child with %s: %lu", what, e);
    CloseHandle(t);
}
static int pipe_client(const WCHAR *pname)
{
    HANDLE p = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (p == INVALID_HANDLE_VALUE) return (int)GetLastError();
    DWORD w = 0; BYTE b = 1;
    WriteFile(p, &b, 1, &w, NULL);
    ReadFile(p, &b, 1, &w, NULL);
    CloseHandle(p);
    return 0;
}
static int as_service(DWORD pid, DWORD tid, DWORD user)
{
    HANDLE t = own_token(), h = NULL;
    PROCESS_INFORMATION pi;
    WCHAR a[80], name[128], pname[80];
    DWORD e, n = 128;
    CHECK(debug_state(t) == 3, "TKR-1 service SeDebugPrivilege: %lx", debug_state(t));
    CHECK(!(e = opened(FALSE, pid, PROCESS_VM_READ, NULL)) && !(e = opened(FALSE, pid, PROCESS_ALL_ACCESS, NULL)), "service proc: %lu", e);
    CHECK(!(e = opened(TRUE, tid, THREAD_ALL_ACCESS, NULL)), "service thr: %lu", e);
    CHECK(!(e = elsewhere(FALSE, pid, PROCESS_ALL_ACCESS)), "service child proc: %lu", e);

    /* User tokens from service: SeDebugPrivilege off */
    CHECK(FN("wtsapi32", "WTSQueryUserToken", BOOL, ULONG, HANDLE *)(1, &h), "WTSQueryUserToken %lu", GetLastError());
    refused_with(h, pid, "WTSQueryUserToken");
    CHECK(GetUserNameW(name, &n) && LogonUserW(name, L".", L"", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &h), "LogonUserW %lu", GetLastError());
    refused_with(h, pid, "LogonUserW");
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_CREATE_PROCESS, FALSE, user), d = NULL;
    CHECK(p && OpenProcessToken(p, TOKEN_DUPLICATE | TOKEN_QUERY, &h) && DuplicateTokenEx(h, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &d), "user proc token %lu", GetLastError());
    CloseHandle(h);
    refused_with(d, pid, "OpenProcessToken(user)");
    swprintf(a, 80, L"process %lu %lu", pid, (DWORD)PROCESS_VM_READ);
    e = ended(start_with(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &p, sizeof p, a, &pi), &pi, "child of user parent");
    CHECK(e == 5, "child of user parent: %lu", e);
    CloseHandle(p);

    /* TKS-2a: Named pipe client from user process -> ImpersonateNamedPipeClient -> SeDebugPrivilege off + child refused */
    swprintf(pname, 80, L"\\\\.\\pipe\\sec8_1440_%lu", GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, with_sd(L"D:P(A;;GA;;;WD)"));
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW %lu", GetLastError());
    /* Start user-session pipe client using WTSQueryUserToken */
    HANDLE utok = NULL;
    CHECK(FN("wtsapi32", "WTSQueryUserToken", BOOL, ULONG, HANDLE *)(1, &utok), "WTSQueryUserToken pipe %lu", GetLastError());
    STARTUPINFOW si = { sizeof si };
    swprintf(a, 80, L"pipe_client %ls", pname);
    CHECK(CreateProcessAsUserW(utok, NULL, command(a), NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "start pipe client %lu", GetLastError());
    CloseHandle(utok);
    CHECK(ConnectNamedPipe(srv, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "ConnectNamedPipe %lu", GetLastError());
    BYTE b = 0; DWORD got = 0;
    CHECK(ReadFile(srv, &b, 1, &got, NULL) && got == 1, "pipe ReadFile %lu", GetLastError());
    CHECK(ImpersonateNamedPipeClient(srv), "ImpersonateNamedPipeClient %lu", GetLastError());
    HANDLE pt = NULL, pp = NULL;
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_ALL_ACCESS, TRUE, &pt), "OpenThreadToken pipe %lu", GetLastError());
    CHECK(!(debug_state(pt) & SE_PRIVILEGE_ENABLED), "TKS-2 pipe client SeDebugPrivilege: %lx", debug_state(pt));
    CHECK(DuplicateTokenEx(pt, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &pp), "Dup pipe tok %lu", GetLastError());
    RevertToSelf();
    WriteFile(srv, &b, 1, &got, NULL);
    CloseHandle(srv); CloseHandle(pt);
    CHECK(!ended(TRUE, &pi, "pipe client"), "pipe client exit");
    refused_with(pp, pid, "TKS-2 pipe client token");

    /* TKS-2b: ImpersonateSelf, RtlImpersonateSelf, RtlImpersonateSelfEx in service -> SeDebugPrivilege off (review #202 #3) */
    CHECK(ImpersonateSelf(SecurityImpersonation), "ImpersonateSelf %lu", GetLastError());
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &h), "OpenThreadToken self %lu", GetLastError());
    CHECK(!(debug_state(h) & SE_PRIVILEGE_ENABLED), "TKS-2 ImpersonateSelf SeDebugPrivilege: %lx", debug_state(h));
    RevertToSelf();
    CloseHandle(h);
    {
        LONG st = FN("ntdll", "RtlImpersonateSelf", LONG, DWORD)(SecurityImpersonation);
        CHECK(!st, "RtlImpersonateSelf %lx", st);
        h = NULL;
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &h), "OpenThreadToken RtlSelf %lu", GetLastError());
        CHECK(!(debug_state(h) & SE_PRIVILEGE_ENABLED), "review #3 RtlImpersonateSelf SeDebugPrivilege: %lx", debug_state(h));
        RevertToSelf();
        if (h) CloseHandle(h);
        h = NULL;
        st = FN("ntdll", "RtlImpersonateSelfEx", LONG, ULONG, DWORD, HANDLE *)(SecurityImpersonation, TOKEN_QUERY, &h);
        CHECK(!st && h, "RtlImpersonateSelfEx %lx", st);
        if (h) {
            CHECK(!(debug_state(h) & SE_PRIVILEGE_ENABLED), "review #3 RtlImpersonateSelfEx SeDebugPrivilege: %lx", debug_state(h));
            CloseHandle(h);
        }
        RevertToSelf();
    }

    /* TKS-2c: SSPI QuerySecurityContextToken & ImpersonateSecurityContext -> SeDebugPrivilege off + child refused */
    {
        typedef struct { ULONG_PTR lo, hi; } SH;
        typedef struct { ULONG cb, type; void *buf; } SB;
        typedef struct { ULONG ver, n; SB *b; } SBD;
        HMODULE hSec = LoadLibraryA("secur32.dll");
        LONG (WINAPI *acq)(const char *, const char *, ULONG, void *, void *, void *, void *, SH *, void *) = (void *)GetProcAddress(hSec, "AcquireCredentialsHandleA");
        LONG (WINAPI *isc)(SH *, SH *, const char *, ULONG, ULONG, ULONG, SBD *, ULONG, SH *, SBD *, ULONG *, void *) = (void *)GetProcAddress(hSec, "InitializeSecurityContextA");
        LONG (WINAPI *qtok)(SH *, HANDLE *) = (void *)GetProcAddress(hSec, "QuerySecurityContextToken");
        LONG (WINAPI *imp)(SH *) = (void *)GetProcAddress(hSec, "ImpersonateSecurityContext");
        LONG (WINAPI *rev)(SH *) = (void *)GetProcAddress(hSec, "RevertSecurityContext");
        LONG (WINAPI *delc)(SH *) = (void *)GetProcAddress(hSec, "DeleteSecurityContext");
        LONG (WINAPI *frec)(SH *) = (void *)GetProcAddress(hSec, "FreeCredentialsHandle");
        LONG (WINAPI *freb)(void *) = (void *)GetProcAddress(hSec, "FreeContextBuffer");
        SH cred = { 0, 0 }, ctx = { 0, 0 };
        SB ob = { 0, 2, NULL }; SBD od = { 0, 1, &ob }; ULONG attr = 0;
        CHECK(acq && acq(NULL, "Schannel", 2, NULL, NULL, NULL, NULL, &cred, NULL) == 0, "SSPI acq");
        CHECK(isc && isc(&cred, NULL, "example.com", 0x100, 0, 0, NULL, 0, &ctx, &od, &attr, NULL) == 0x00090312, "SSPI isc");
        if (ob.buf && freb) freb(ob.buf);
        HANDLE st = NULL, sp = NULL;
        CHECK(qtok && qtok(&ctx, &st) == 0 && st, "SSPI QuerySecurityContextToken");
        CHECK(!(debug_state(st) & SE_PRIVILEGE_ENABLED), "TKS-2 SSPI QuerySecurityContextToken SeDebugPrivilege: %lx", debug_state(st));
        CHECK(DuplicateTokenEx(st, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &sp), "Dup SSPI tok %lu", GetLastError());
        CloseHandle(st);
        refused_with(sp, pid, "TKS-2 SSPI token");
        CHECK(imp && imp(&ctx) == 0, "SSPI ImpersonateSecurityContext");
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &h), "OpenThreadToken SSPI %lu", GetLastError());
        CHECK(!(debug_state(h) & SE_PRIVILEGE_ENABLED), "TKS-2 SSPI ImpersonateSecurityContext SeDebugPrivilege: %lx", debug_state(h));
        CloseHandle(h);
        if (rev) rev(&ctx);
        if (delc) delc(&ctx);
        if (frec) frec(&cred);
    }

    /* TKS-2d: NtCreateToken in service -> SeDebugPrivilege off */
    {
        typedef struct { SID_AND_ATTRIBUTES User; } TUSER;
        typedef struct { PSID PrimaryGroup; } TPG;
        BYTE ubuf[128], pbuf[128]; DWORD un = 0, pn = 0;
        CHECK(GetTokenInformation(t, TokenUser, ubuf, sizeof ubuf, &un) &&
              GetTokenInformation(t, TokenPrimaryGroup, pbuf, sizeof pbuf, &pn), "tok user/pg");
        HANDLE nt = NULL;
        LONG st = FN("ntdll", "NtCreateToken", LONG, HANDLE *, DWORD, void *, int, void *, void *, void *, void *, void *, void *, void *, void *, void *)
            (&nt, TOKEN_ALL_ACCESS, NULL, 1 /* TokenPrimary */, NULL, NULL, ubuf, NULL, NULL, NULL, pbuf, NULL, NULL);
        CHECK(!st && nt, "NtCreateToken %lx", st);
        if (nt) {
            CHECK(!(debug_state(nt) & SE_PRIVILEGE_ENABLED), "TKS-2 NtCreateToken SeDebugPrivilege: %lx", debug_state(nt));
            CloseHandle(nt);
        }
    }

    /* Review #202 #5: non-elevated standard-user process (elevated=false, filtered=false, il=-1) removes privileges -> child keeps them removed */
    {
        HANDLE ut = NULL, linked = NULL; DWORD ln = 0;
        CHECK(FN("wtsapi32", "WTSQueryUserToken", BOOL, ULONG, HANDLE *)(1, &ut) && ut, "WTSQueryUserToken std %lu", GetLastError());
        CHECK(GetTokenInformation(ut, TokenLinkedToken, &linked, sizeof linked, &ln) && linked, "TokenLinkedToken std %lu", GetLastError());
        DWORD rc = ended(CreateProcessAsUserW(linked, NULL, command(L"removes_std"), NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), &pi, "removes_std");
        CHECK(rc == 1, "review #5 non-elevated removed privs child had %lu", rc);
        if (linked) CloseHandle(linked);
        if (ut) CloseHandle(ut);
    }

    /* TKS-3: service disables SeDebugPrivilege -> refused AND child has it off and is refused too */
    debug_privilege(FALSE);
    CHECK((e = opened(FALSE, pid, PROCESS_VM_READ, NULL)) == 5, "service off proc: %lu", e);
    CHECK((e = opened(TRUE, tid, THREAD_ALL_ACCESS, NULL)) == 5, "service off thr: %lu", e);
    CHECK((e = elsewhere(FALSE, pid, PROCESS_VM_READ)) == 5, "TKS-3 service child after off: %lu", e);
    CloseHandle(t);
    return g_fails;
}
static void service(void)
{
    PROCESS_INFORMATION pi, s;
    WCHAR a[64];
    DWORD e;
    share(GetCurrentProcessId());
    swprintf(a, 64, L"victim given %lu", GetCurrentProcessId());
    SECURITY_ATTRIBUTES *nobody = with_sd(L"D:P");
    CHECK(start(a, nobody, nobody, &pi), "service victim %lu", GetLastError());
    CHECK(!WaitForSingleObject(g_ready, 10000), "service victim ready");
    CHECK((e = elsewhere(FALSE, pi.dwProcessId, PROCESS_VM_READ)) == 5, "non-service refused: %lu", e);
    swprintf(a, 64, L"as_service %lu %lu %lu", pi.dwProcessId, pi.dwThreadId, GetCurrentProcessId());
    SetEnvironmentVariableW(L"TITANIA_SERVICE", L"sec8_1440");
    BOOL ok = start(a, NULL, NULL, &s);
    SetEnvironmentVariableW(L"TITANIA_SERVICE", NULL);
    CHECK(!ended(ok, &s, "service"), "service failed");
    SetEvent(g_go);
    ended(TRUE, &pi, "service victim");
}

/* ---- tokens: TOK-28A, NTS-7 siblings, TKS-5, sweep306 twice */
enum { ELEVATED = 0x100, MEMBER = 0x400, MACHINE = 0x800 };
static int rights(void)
{
    HANDLE t = own_token();
    HKEY k; BOOL m = FALSE;
    int r = (int)(level(t) >> 12);
    if (dw(t, TokenElevation)) r |= ELEVATED;
    if (CheckTokenMembership(NULL, admins, &m) && m) r |= MEMBER;
    if (!RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"Software\\TitaniaSec8_1440", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, NULL)) {
        r |= MACHINE;
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"Software\\TitaniaSec8_1440");
        RegCloseKey(k);
    }
    r |= (int)privileges(t) << 16;
    CloseHandle(t);
    return r;
}
static DWORD child_as(HANDLE t, const char *what)
{
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    return ended(CreateProcessAsUserW(t, NULL, command(L"rights"), NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), &pi, what);
}
static int removes(BOOL std_user)
{
    DWORD b[512], n;
    HANDLE t = own_token();
    TOKEN_PRIVILEGES *p = (void *)b;
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    if (std_user && dw(t, TokenElevation)) return 89;
    GetTokenInformation(t, TokenPrivileges, b, sizeof b, &n);
    for (DWORD i = 0; i < p->PrivilegeCount; i++)
        if (p->Privileges[i].Luid.LowPart != 23) p->Privileges[i].Attributes = SE_PRIVILEGE_REMOVED;
    if (!AdjustTokenPrivileges(t, FALSE, p, 0, NULL, NULL) || privileges(t) != 1) return 90;
    n = ended(CreateProcessW(NULL, command(L"rights"), NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), &pi, "removes child");
    if (std_user) return !(n & ELEVATED) ? (int)(n >> 16) : 92;
    return (n & 0xFFFF) == (ELEVATED | MEMBER | MACHINE | 3) ? (int)(n >> 16) : 91;
}
static BYTE world[12] = { 1, 1, 0, 0, 0, 0, 0, 1 }, authenticated[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 11 },
            users[16] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2 };
typedef struct { ULONG n; SID_AND_ATTRIBUTES s[2]; } sidlist;
static BOOL g_by_nt;
static HANDLE restrict_(HANDLE t, DWORD flags, const sidlist *l)
{
    HANDLE r = NULL; LONG st;
    if (!g_by_nt) return CreateRestrictedToken(t, flags, 0, NULL, 0, NULL, l->n, (void *)l->s, &r) ? r : NULL;
    st = FN("ntdll", "NtFilterToken", LONG, HANDLE, ULONG, void *, void *, const void *, HANDLE *)(t, flags, NULL, NULL, l->n ? l : NULL, &r);
    if (st) SetLastError(FN("ntdll", "RtlNtStatusToDosError", ULONG, LONG)(st));
    return st ? NULL : r;
}
static const char *sids_str(HANDLE t)
{
    static char r[16];
    BYTE b[1024]; DWORD n, i;
    TOKEN_GROUPS *g = (void *)b;
    if (!GetTokenInformation(t, TokenRestrictedSids, b, sizeof b, &n)) return "none";
    for (i = 0; i < g->GroupCount && i < 15; i++)
        r[i] = EqualSid(g->Groups[i].Sid, world) ? 'E' : EqualSid(g->Groups[i].Sid, users) ? 'U' : EqualSid(g->Groups[i].Sid, authenticated) ? 'A' : '?';
    r[i] = 0;
    return r;
}
static void tokens(void)
{
    const int all = rights();
    CHECK((all & 0xFFFF) == (ELEVATED | MEMBER | MACHINE | 3), "test itself: %x", all);
    HANDLE own = own_token(), t = NULL, u = NULL, v = NULL;
    PSID ac = NULL;
    PROCESS_INFORMATION pi;
    DWORD c; LONG st = 0;
    CHECK(ConvertStringSidToSidW(L"S-1-15-2-1-2-3-4-5-6-7", &ac), "ac sid");
    LONG (WINAPI *lowbox)(HANDLE *, HANDLE, DWORD, void *, PSID, ULONG, void *, ULONG, HANDLE *) = FN("ntdll", "NtCreateLowBoxToken", LONG, HANDLE *, HANDLE, DWORD, void *, PSID, ULONG, void *, ULONG, HANDLE *);
    CHECK(!(st = lowbox(&t, own, TOKEN_ALL_ACCESS, NULL, ac, 0, NULL, 0, NULL)), "NtCreateLowBoxToken %lx", st);
    CHECK(level(t) == 0x1000 && !dw(t, TokenElevation) && privileges(t) <= 1, "lowbox: level %lx elev %lu privs %lu", level(t), dw(t, TokenElevation), privileges(t));
    /* TKS-5 + RUN30 KZ: untrusted base -> lowbox is level 0x1000 */
    BYTE sid0[12] = { 1, 1, 0, 0, 0, 0, 0, 16 };
    TOKEN_MANDATORY_LABEL untrusted = { { sid0, SE_GROUP_INTEGRITY } };
    CHECK(DuplicateTokenEx(own, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &v) &&
          SetTokenInformation(v, TokenIntegrityLevel, &untrusted, sizeof untrusted + sizeof sid0) &&
          !(st = lowbox(&u, v, TOKEN_ALL_ACCESS, NULL, ac, 0, NULL, 0, NULL)), "untrusted lowbox %lu %lx", GetLastError(), st);
    CHECK(level(v) == 0 && level(u) == 0x1000, "TKS-5 untrusted lowbox: %lx -> %lx", level(v), level(u));
    CloseHandle(u); CloseHandle(v);

    /* CreateProcessInternalW/A with token */
    STARTUPINFOW si = { sizeof si };
    c = ended(FN("kernelbase", "CreateProcessInternalW", BOOL, HANDLE, LPCWSTR, LPWSTR, void *, void *, BOOL, DWORD, void *, LPCWSTR, STARTUPINFOW *, PROCESS_INFORMATION *, HANDLE *)
              (t, NULL, command(L"rights"), NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi, NULL), &pi, "CreateProcessInternalW");
    CHECK((c & 0xFFFF) == 1, "CreateProcessInternalW with token: %lx", c);
    STARTUPINFOA sia = { sizeof sia };
    char cmd[MAX_PATH + 80];
    sprintf(cmd, "%ls", command(L"rights"));
    c = ended(FN("kernelbase", "CreateProcessInternalA", BOOL, HANDLE, LPCSTR, LPSTR, void *, void *, BOOL, DWORD, void *, LPCSTR, STARTUPINFOA *, PROCESS_INFORMATION *, HANDLE *)
              (t, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &sia, &pi, NULL), &pi, "CreateProcessInternalA");
    CHECK((c & 0xFFFF) == 1, "CreateProcessInternalA with token: %lx", c);
    CloseHandle(t);

    /* TOK-28A: SaferComputeTokenFromLevel(NORMALUSER/CONSTRAINED/UNTRUSTED) disables Administrators */
    static const DWORD levels[] = { SAFER_LEVELID_NORMALUSER, SAFER_LEVELID_CONSTRAINED, SAFER_LEVELID_UNTRUSTED };
    for (int i = 0; i < 3; i++) {
        SAFER_LEVEL_HANDLE l; BOOL m = TRUE;
        CHECK(SaferCreateLevel(SAFER_SCOPEID_USER, levels[i], SAFER_LEVEL_OPEN, &l, NULL) &&
              SaferComputeTokenFromLevel(l, NULL, &t, 0, NULL), "safer %lx %lu", levels[i], GetLastError());
        c = child_as(t, "safer level");
        CHECK(!(c & (MEMBER | MACHINE)) && c >> 16 == 1, "safer child %lx: %lx", levels[i], c);
        CHECK(DuplicateTokenEx(t, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &u) && SetThreadToken(NULL, u), "SetThreadToken %lu", GetLastError());
        CHECK(CheckTokenMembership(NULL, admins, &m) && !m, "safer thread %lx still admin", levels[i]);
        RevertToSelf();
        CloseHandle(u); CloseHandle(t); SaferCloseLevel(l);
    }

    /* TOK-28A: Administrators deny-only attrs == 0x10; SANDBOX_INERT alone -> TokenHasRestrictions == 0 */
    SID_AND_ATTRIBUTES adm = { admins, 0 };
    CHECK(CreateRestrictedToken(own, 0, 1, &adm, 0, NULL, 0, NULL, &t) &&
          attributes(t, admins) == SE_GROUP_USE_FOR_DENY_ONLY && dw(t, TokenHasRestrictions) == 1, "Admins attrs: %lx", attributes(t, admins));
    CloseHandle(t);
    CHECK(CreateRestrictedToken(own, SANDBOX_INERT, 0, NULL, 0, NULL, 0, NULL, &t) && !dw(t, TokenHasRestrictions), "SANDBOX_INERT HasRestrictions: %lu", dw(t, TokenHasRestrictions));
    CloseHandle(t);

    /* Removed privileges stay removed in child */
    c = ended(CreateProcessW(NULL, command(L"removes"), NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), &pi, "removes");
    CHECK(c == 1, "removed privs child had %lu", c);

    /* sweep306: restricting twice intersects SIDs */
    const sidlist none = { 0 }, EU = { 2, { { world, 0 }, { users, 0 } } }, UA = { 2, { { users, 0 }, { authenticated, 0 } } },
                  E = { 1, { { world, 0 } } }, A = { 1, { { authenticated, 0 } } };
    for (g_by_nt = 0; g_by_nt < 2; g_by_nt++) {
        HANDLE a1 = restrict_(own, 0, &EU), b1;
        CHECK(a1 != NULL, "first restrict");
        b1 = restrict_(a1, 0, &UA);
        CHECK(b1 && !strcmp(sids_str(b1), "U"), "intersect EU&UA: %s", b1 ? sids_str(b1) : "NULL");
        if (b1) CloseHandle(b1);
        SetLastError(0);
        b1 = restrict_(a1, 0, &A);
        CHECK(!b1 && GetLastError() == ERROR_INVALID_PARAMETER, "disjoint: %p %lu", (void *)b1, GetLastError());
        SetLastError(0);
        b1 = restrict_(a1, WRITE_RESTRICTED, &none);
        CHECK(!b1 && GetLastError() == ERROR_INVALID_PARAMETER, "wr no sids after sids: %p %lu", (void *)b1, GetLastError());
        CloseHandle(a1);
        HANDLE w = restrict_(own, WRITE_RESTRICTED, &none);
        if (sizeof(void *) == 8) CHECK(dw(w, (TOKEN_INFORMATION_CLASS)40) == 1 && !IsTokenRestricted(w), "class 40: %lu", dw(w, (TOKEN_INFORMATION_CLASS)40));
        b1 = restrict_(w, 0, &E);
        CHECK(b1 && !strcmp(sids_str(b1), "E"), "sids after wr: %s", b1 ? sids_str(b1) : "NULL");
        if (b1) CloseHandle(b1);
        CloseHandle(w);
    }
    CloseHandle(own); LocalFree(ac);
}

int main(int argc, char **argv)
{
    const char *w = argc > 1 ? argv[1] : "";
    if (!strcmp(w, "rights")) return rights();
    if (!strcmp(w, "removes")) return removes(FALSE);
    if (!strcmp(w, "removes_std")) return removes(TRUE);
    if (!strcmp(w, "pipe_client")) { WCHAR p[80]; swprintf(p, 80, L"%hs", argv[2]); return pipe_client(p); }
    if (!strcmp(w, "as_service")) return as_service(strtoul(argv[2], NULL, 10), strtoul(argv[3], NULL, 10), strtoul(argv[4], NULL, 10));
    if (!strcmp(w, "victim")) return victim(argv[2], strtoul(argv[3], NULL, 10));
    if (!strcmp(w, "thread") || !strcmp(w, "process")) return (int)opened(*w == 't', strtoul(argv[2], NULL, 10), strtoul(argv[3], NULL, 10), NULL);
    if (!strcmp(w, "objects")) objects();
    else if (!strcmp(w, "service")) service();
    else if (!strcmp(w, "tokens")) tokens();
    else return 2;
    if (g_fails) { printf("%d failed\n", g_fails); return 1; }
    printf("SEC8 TOKENS %s OK\n", w);
    return 0;
}
