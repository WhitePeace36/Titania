/*
 * sweep192_oracle.c - suite "q1440small": questions 203 (the functions of ntdll), 208, 210, 211, 212, 213.
 *   remote     a thread in another process whose start routine is ExitProcess or TerminateProcess: what the creating call returns,
 *              counted over several processes; the target runs already, or was created suspended and is not initialised
 *   resume     NtResumeProcess on a process that ends as soon as it runs, and on one that has ended
 *   rtlprofile the cases of sweep189's profile group with the four functions of ntdll
 *   bitmap     which read clears WaitReasonBitMap and ContextSwitchCount
 *   proflines  the profiling calls of our test kernel32_win10_txf_543.c, as it makes them
 *   msi        a feature by the text in UserData\...\Features
 *   notwait    waiting for an object that cannot be waited for
 *   token      the handle variable after NtOpenProcessTokenEx and NtOpenThreadTokenEx fail
 *   stock      GetStockObject and NtGdiGetStockObject: type, handle, GetObject
 * Frame and output: see q1440.h.
 */
#define Q_PART
#include "sweep189_oracle.c"
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")

#define MISS ((HANDLE)(ULONG_PTR)0xDEADBEEFu)
static const char *hvar(HANDLE h) { return h == MISS ? "untouched" : !h ? "NULL" : h == INVALID_HANDLE_VALUE ? "-1" : "written"; }

/* ==== 208 ==== */
static HANDLE start_role(const WCHAR *role, DWORD flags, PROCESS_INFORMATION *pi)
{
    WCHAR me[MAX_PATH], cmd[2 * MAX_PATH]; STARTUPINFOW si; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE ev = CreateEventW(&sa, TRUE, FALSE, NULL);
    GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(cmd, 2 * MAX_PATH, L"\"%ls\" role %ls %llu", me, role, (unsigned long long)(ULONG_PTR)ev);
    memset(&si, 0, sizeof si); si.cb = sizeof si; memset(pi, 0, sizeof *pi);
    if (!CreateProcessW(me, cmd, NULL, NULL, TRUE, flags, NULL, NULL, &si, pi)) { CloseHandle(ev); return NULL; }
    if (!(flags & CREATE_SUSPENDED)) WaitForSingleObject(ev, 5000);
    return ev;
}
static int role_main(int argc, char **argv)
{
    if (argc > 3) SetEvent((HANDLE)(ULONG_PTR)strtoull(argv[3], NULL, 10));
    if (!strcmp(argv[2], "sleeps")) { Sleep(20000); return 2; }
    return 3;       /* "ends" */
}
typedef struct { LONGLONG v[8]; int n[8], k; } Count;
static void count(Count *c, LONGLONG v)       /* kept in the order of the values */
{
    int i, j; for (i = 0; i < c->k && c->v[i] < v; i++) { }
    if (i == c->k || c->v[i] != v) { if (c->k == 8) return; for (j = c->k++; j > i; j--) { c->v[j] = c->v[j - 1]; c->n[j] = c->n[j - 1]; } c->v[i] = v; c->n[i] = 0; }
    c->n[i]++;
}
static void show(const char *n, const Count *c, int hex) { int i; T_(" %s=", n); for (i = 0; i < c->k; i++) if (hex) T_("%s%08lX x%d", i ? "," : "", (unsigned long)c->v[i], c->n[i]); else T_("%s%lld x%d", i ? "," : "", (long long)c->v[i], c->n[i]); }
static void grp_remote(int arg)
{
    static const char *const cr[] = { "CreateRemoteThread", "RtlCreateUserThread", "NtCreateThreadEx" }, *const ro[] = { "ExitProcess_7", "TerminateProcess_-1", "ExitThread_7" }, *const ta[] = { "running", "created_suspended" };
    PF(NTS, (WINAPI *ucr))(HANDLE, void *, BOOLEAN, ULONG, SIZE_T, SIZE_T, void *, void *, HANDLE *, void *) = GET(g_nt, "RtlCreateUserThread");
    PF(NTS, (WINAPI *ncr))(HANDLE *, ACCESS_MASK, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *) = GET(g_nt, "NtCreateThreadEx");
    HMODULE k = GetModuleHandleW(L"kernel32.dll"); void *f[3]; int c, r, t, i; (void)arg;
    f[0] = GET(k, "ExitProcess"); f[1] = GET(k, "TerminateProcess"); f[2] = GET(k, "ExitThread");
    for (c = 0; c < 3; c++) for (r = 0; r < 3; r++) for (t = 0; t < 2; t++) {
        Count ret, err, hs, th, pr, own; int n = c ? 5 : 12;
        if (r == 2 && c) continue;
        if (!CASE("%s.%s.%s", cr[c], ro[r], ta[t])) continue;
        memset(&ret, 0, sizeof ret); err = hs = th = pr = own = ret; g_tl = 0;
        for (i = 0; i < n; i++) {
            PROCESS_INFORMATION pi; HANDLE ev = start_role(L"sleeps", t ? CREATE_SUSPENDED : 0, &pi), h = MISS; void *a = r == 1 ? (void *)(LONG_PTR)-1 : (void *)(ULONG_PTR)7; DWORD x = 0xDEAD, tid = 0xDEAD;
            struct { HANDLE p, t; } id = { NULL, NULL };
            if (!ev) { count(&ret, -1000 - (LONGLONG)GetLastError()); continue; }
            if (c == 0) { CALL((h = CreateRemoteThread(pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)f[r], a, 0, &tid)) != NULL); }
            else if (c == 1) CALL(ucr(pi.hProcess, NULL, FALSE, 0, 0, 0, f[r], a, &h, &id));
            else CALL(ncr(&h, THREAD_ALL_ACCESS, NULL, pi.hProcess, f[r], a, 0, 0, 0, 0, NULL));
            count(&ret, g_exc ? (LONGLONG)g_exc : g_ret); count(&err, c || g_err == SEED ? 0 : g_err); count(&hs, h == MISS ? 1 : !h ? 0 : 2);
            if (h && h != MISS) { count(&own, GetProcessIdOfThread(h) == pi.dwProcessId ? 1 : GetProcessIdOfThread(h) ? 2 : 0); WaitForSingleObject(h, 1500); GetExitCodeThread(h, &x); count(&th, (LONG)x); CloseHandle(h); }
            if (r == 2) { x = WaitForSingleObject(pi.hProcess, 30); count(&pr, x); } else { DWORD w = WaitForSingleObject(pi.hProcess, 1500); GetExitCodeProcess(pi.hProcess, &x); count(&pr, w ? -(LONGLONG)w : (LONG)x); }
            TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 1000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(ev);
        }
        g_ret = n; g_exc = 0; show("return", &ret, c != 0); if (!c) show("last_error(0:kept)", &err, 0); show("handle(0:NULL,1:untouched,2:written)", &hs, 0); show("thread's_process(1:the_target,0:none)", &own, 0); show("thread_exit", &th, 1); show(r == 2 ? "process_wait_30_ms" : "process_exit", &pr, 1);
        ROW("%s", g_t + 1); NEXT_PROCESS();
    }
}
static void grp_resume(int arg)
{
    static const char *const n[] = { "ends_as_soon_as_it_runs", "has_ended", "runs", "suspended_twice", "handle_without_SUSPEND_RESUME", "bad_handle" };
    PF(NTS, (WINAPI *res))(HANDLE) = GET(g_nt, "NtResumeProcess"), (WINAPI *sus)(HANDLE) = GET(g_nt, "NtSuspendProcess"); int k, s, i; (void)arg;
    for (k = 0; k < 6; k++) for (s = 0; s < 2; s++) {
        Count ret, pr, th; int m = k == 0 && !s ? 12 : 1;
        if (!CASE("%s.%s", s ? "NtSuspendProcess" : "NtResumeProcess", n[k])) continue;
        memset(&ret, 0, sizeof ret); pr = th = ret; g_tl = 0; g_t[0] = 0;
        for (i = 0; i < m; i++) {
            PROCESS_INFORMATION pi; HANDLE ev = start_role(k < 2 ? L"ends" : L"sleeps", k == 2 ? 0 : CREATE_SUSPENDED, &pi), h; DWORD x = 0xDEAD, d;
            if (!ev) { count(&ret, -1); continue; }
            h = pi.hProcess; if (k == 1) { ResumeThread(pi.hThread); WaitForSingleObject(h, 3000); } if (k == 3) SuspendThread(pi.hThread); if (k == 4) h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId); if (k == 5) h = (HANDLE)(ULONG_PTR)0x7770;
            CALL(s ? sus(h) : res(h)); count(&ret, g_exc ? (LONGLONG)g_exc : g_ret);
            if (k == 0 && !s) { d = WaitForSingleObject(pi.hProcess, 3000); GetExitCodeProcess(pi.hProcess, &x); count(&pr, d ? (LONGLONG)d : (LONGLONG)x); } else { CALL(ResumeThread(pi.hThread)); T_(" ResumeThread afterwards=%ld", (long)g_ret); if ((LONG)g_ret < 0) T_(" error=%lu", (unsigned long)g_err); }
            if (k == 4) CloseHandle(h);
            TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 1000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(ev);
        }
        g_ret = m; g_exc = 0; show("status", &ret, 1); if (pr.k) show("process_exit", &pr, 0); ROW("%s", g_t + 1); NEXT_PROCESS();
    }
}

/* ==== 203, which read takes the bitmap ==== */
static void grp_bitmap(int arg)
{
    static const char *const seq[] = { "S1S1", "S11S1", "S0123", "S3210", "S2S1", "S0S1", "SS11", "Y11", "11", "E1S1" }; int i; const char *q; HMODULE k = GetModuleHandleW(L"kernel32.dll"); (void)arg;
    *(void **)&p_enable = GET(k, "EnableThreadProfiling"); *(void **)&p_disable = GET(k, "DisableThreadProfiling"); *(void **)&p_query = GET(k, "QueryThreadProfiling"); *(void **)&p_read = GET(k, "ReadThreadProfilingData");
    if (!p_enable || !p_read) return;
    for (i = 0; i < (int)(sizeof seq / sizeof *seq); i++) {     /* S: Sleep(2), Y: SwitchToThread, E: a wait for an event, a digit: a read with these flags */
        HANDLE h = NULL, ev = CreateEventW(NULL, TRUE, FALSE, NULL); if (!CASE("%s", seq[i])) { CloseHandle(ev); continue; }
        g_tl = 0; g_t[0] = 0; CALL(p_enable(GetCurrentThread(), 1, 0, &h));
        if (h) for (q = seq[i]; *q; q++) {
            static Perf p; if (*q == 'S') { Sleep(2); T_(" Sleep"); continue; } if (*q == 'Y') { SwitchToThread(); T_(" SwitchToThread"); continue; } if (*q == 'E') { WaitForSingleObject(ev, 2); T_(" wait_2_ms"); continue; }
            memset(&p, 0xCC, sizeof p); p.Size = sizeof p; p.Version = 1; p_read(h, (DWORD)(*q - '0'), &p); T_(" flags_%c{", *q); if (p.ContextSwitchCount == 0xCCCCCCCC) T_("count=untouched"); else T_("count=%lu", (unsigned long)p.ContextSwitchCount); T_(" bitmap=%llX}", (unsigned long long)p.WaitReasonBitMap);
        }
        if (h) p_disable(h);
        ROW("%s", g_t[0] ? g_t + 1 : "-"); CloseHandle(ev);
    }
}

/* ==== 203, the calls of kernel32_win10_txf_543.c:451 to 545 in their form (the number is the line at 603e98614) ==== */
static void grp_proflines(int arg)
{
    HMODULE k = GetModuleHandleW(L"kernel32.dll"); HANDLE h = NULL, v, o; BOOLEAN b = 0xAA; static Perf p; int i; (void)arg;
    *(void **)&p_enable = GET(k, "EnableThreadProfiling"); *(void **)&p_disable = GET(k, "DisableThreadProfiling"); *(void **)&p_query = GET(k, "QueryThreadProfiling"); *(void **)&p_read = GET(k, "ReadThreadProfilingData");
    if (!p_enable || !p_read) return;
    if (CASE("Enable.output_NULL")) { CALL(p_enable(GetCurrentThread(), 0, 0, NULL)); ROW(NULL); NEXT_PROCESS(); }
    if (CASE("Enable.output_1234h")) { CALL(p_enable(GetCurrentThread(), 0, 0, (HANDLE *)0x1234)); ROW(NULL); NEXT_PROCESS(); }
    if (CASE("Enable.process_handle")) { v = NULL; CALL(p_enable(GetCurrentProcess(), 0, 0, &v)); ROW("handle=%s", hvar(v)); NEXT_PROCESS(); }
    for (i = 0; i < 6; i++) {
        static const DWORD ac[] = { THREAD_QUERY_INFORMATION, THREAD_QUERY_LIMITED_INFORMATION, THREAD_SET_INFORMATION, THREAD_SET_LIMITED_INFORMATION, THREAD_GET_CONTEXT, THREAD_SET_INFORMATION | THREAD_QUERY_INFORMATION };
        if (!CASE("Enable.own_thread_handle_with_access_%lX", (unsigned long)ac[i])) continue;
        o = OpenThread(ac[i], FALSE, GetCurrentThreadId()); v = NULL; CALL(p_enable(o, 1, 0, &v)); ROW("handle=%s", hvar(v)); NEXT_PROCESS();
    }
    if (CASE("Query.output_NULL")) { CALL(p_query(GetCurrentThread(), NULL)); ROW(NULL); }
    if (CASE("Query.output_1234h")) { CALL(p_query(GetCurrentThread(), (BOOLEAN *)0x1234)); ROW(NULL); }
    if (CASE("Query.handle_with_THREAD_QUERY_INFORMATION")) { o = OpenThread(THREAD_QUERY_INFORMATION, FALSE, GetCurrentThreadId()); p_enable(GetCurrentThread(), 1, 0, &h); CALL(p_query(o, &b)); ROW("value=%X", b); NEXT_PROCESS(); }
    for (i = 0; i < 10; i++) {
        static const struct { const char *n; WORD size; BYTE version; DWORD fl; } r[] = { { "version_2", 288, 2, 1 }, { "version_0", 288, 0, 1 }, { "size_16", 16, 1, 1 }, { "size_287", 287, 1, 1 }, { "size_289", 289, 1, 1 }, { "flags_8", 288, 1, 8 }, { "flags_4", 288, 1, 4 }, { "flags_FFFFFFFF", 288, 1, 0xFFFFFFFF }, { "size_0.flags_8", 0, 1, 8 }, { "output_1234h", 0, 0, 3 } };
        if (!CASE("Read.%s", r[i].n)) continue;
        p_enable(GetCurrentThread(), 1, 5, &h); memset(&p, 0, sizeof p); p.Size = r[i].size; p.Version = r[i].version; CALL(p_read(h, r[i].fl, i == 9 ? (Perf *)0x1234 : &p)); ROW("CycleTime=%s", p.CycleTime ? "more" : "0"); NEXT_PROCESS();
    }
    for (i = 0; i < 2; i++) if (CASE("Read.after_Enable_with_flags_%d_counters_%d", i, i ? 5 : 1)) {
        unsigned long long c1; int k2; p_enable(GetCurrentThread(), (DWORD)i, i ? 5 : 1, &h); memset(&p, 0, sizeof p); p.Size = sizeof p; p.Version = 1; CALL(p_read(h, 3, &p)); c1 = p.CycleTime; k2 = p.HwCountersCount;
        g_tl = 0; T_("CycleTime=%s ContextSwitchCount=%lu HwCountersCount=%d Hw0=%s Hw1=%s", c1 ? "more" : "0", (unsigned long)p.ContextSwitchCount, k2, p.Hw[0].Value ? "more" : "0", p.Hw[1].Value ? "more" : "0"); memset(&p, 0, sizeof p); p.Size = sizeof p; p.Version = 1; p_read(h, 1, &p); T_(" [again: CycleTime=%s HwCountersCount=%d]", p.CycleTime > c1 ? "more_than_before" : p.CycleTime == c1 ? "the_same" : "less", p.HwCountersCount); ROW("%s", g_t); NEXT_PROCESS();
    }
    if (CASE("Disable.after_SetHandleInformation_PROTECT_FROM_CLOSE")) { int set; p_enable(GetCurrentThread(), 1, 5, &h); set = SetHandleInformation(h, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE); i = set ? 0 : (int)GetLastError(); CALL(p_disable(h)); p_query(GetCurrentThread(), &b); ROW("SetHandleInformation=%d error=%d Query afterwards=%X", set, i, b); NEXT_PROCESS(); }
}

/* ==== 210 ==== */
#define SQ L"876543214321432121432143658709BA"
#define UD L"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\" SQ
static void key_text(const WCHAR *key, const WCHAR *name, const WCHAR *text) { HKEY h; if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, key, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &h, NULL)) return; if (text) RegSetValueExW(h, name, 0, REG_SZ, (const BYTE *)text, (DWORD)(2 * wcslen(text) + 2)); else if (name) RegDeleteValueW(h, name); RegCloseKey(h); }
static void msi_clean(void)
{
    static const WCHAR *const p[] = { L"Software\\Classes\\Installer\\Products\\", L"Software\\Classes\\Installer\\Features\\", L"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\" }; int i; HKEY h;
    for (i = 0; i < 3; i++) if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, p[i], 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &h)) { RegDeleteTreeW(h, SQ); RegCloseKey(h); }
}
static void grp_msi(int arg)
{
    static const char prod[] = "{12345678-1234-1234-1234-1234567890AB}";
    static const struct { const char *n; const WCHAR *v; int cls; } c[] = { { "text_1", L"1", 1 }, { "text_empty", L"", 1 }, { "value_missing", NULL, 1 }, { "text_19_characters", L"1234567890123456789", 1 }, { "text_20_characters", L"12345678901234567890", 1 }, { "text_21_characters", L"123456789012345678901", 1 }, { "text_1.no_value_in_Classes", L"1", 0 } };
    HMODULE m = LoadLibraryW(L"msi.dll"); int i, w, f, user;
    PF(UINT, (WINAPI *qex))(LPCSTR, LPCSTR, int, LPCSTR, int *) = GET(m, "MsiQueryFeatureStateExA"); PF(int, (WINAPI *q))(LPCSTR, LPCSTR) = GET(m, "MsiQueryFeatureStateA"), (WINAPI *use)(LPCSTR, LPCSTR, DWORD, DWORD) = GET(m, "MsiUseFeatureExA"), (WINAPI *qp)(LPCSTR) = GET(m, "MsiQueryProductStateA"); (void)arg;
    if (!qex || !q || !use || !qp) { INFO("exports", "missing"); return; }
    for (w = 0; w < 2; w++) for (i = 0; i < (int)(sizeof c / sizeof *c); i++) for (f = 0; f < 5; f++) {
        static const char *const fn[] = { "MsiQueryFeatureStateExA", "MsiQueryFeatureStateA", "MsiUseFeatureExA", "MsiUseFeatureExA.NODETECT", "MsiQueryProductStateA" }; HKEY h; DWORD one = 1; int st = -99;
        if (!CASE("%s.%s.%s", w ? "WindowsInstaller_1" : "as_in_the_test", c[i].n, fn[f])) continue;
        msi_clean(); key_text(L"Software\\Classes\\Installer\\Products\\" SQ, L"ProductName", L"Test441"); key_text(L"Software\\Classes\\Installer\\Products\\" SQ L"\\SourceList", NULL, NULL); if (c[i].cls) key_text(L"Software\\Classes\\Installer\\Features\\" SQ, L"Core", L"");
        key_text(UD L"\\InstallProperties", L"DisplayName", L"Test441"); if (w && !RegOpenKeyExW(HKEY_LOCAL_MACHINE, UD L"\\InstallProperties", 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &h)) { RegSetValueExW(h, L"WindowsInstaller", 0, REG_DWORD, (const BYTE *)&one, 4); RegCloseKey(h); }
        key_text(UD L"\\Features", L"Core", c[i].v);
        if (f == 0) { CALL(qex(prod, NULL, 4, "Core", &st)); ROW("state=%d", st); } else { CALL(f == 1 ? q(prod, "Core") : f == 2 ? use(prod, "Core", 0, 0) : f == 3 ? use(prod, "Core", (DWORD)-2147483647 - 1, 0) : qp(prod)); ROW(NULL); }
        msi_clean();
    }
    for (user = 1; user < 8; user *= 2) { int st = -99; if (!CASE("no_such_product.MsiQueryFeatureStateExA.context_%d", user)) continue; msi_clean(); CALL(qex(prod, NULL, user, "Core", &st)); ROW("state=%d", st); }
}

/* ==== 211 ==== */
static void grp_notwait(int arg)
{
    static const char *const on[] = { "CreateFileMappingW", "CreateFileMappingW.named", "section_with_SYNCHRONIZE", "registry_key", "registry_key_with_SYNCHRONIZE", "token", "event_without_SYNCHRONIZE", "event" };
    static const char *const wn[] = { "NtWaitForSingleObject", "NtWaitForMultipleObjects.any.after_a_set_event", "NtWaitForMultipleObjects.any.before_a_set_event", "NtWaitForMultipleObjects.all", "NtSignalAndWaitForSingleObject", "WaitForSingleObject", "WaitForSingleObjectEx", "WaitForMultipleObjects.any", "WaitForMultipleObjects.all", "MsgWaitForMultipleObjects", "SignalObjectAndWait" };
    PF(NTS, (WINAPI *w1))(HANDLE, BOOLEAN, LARGE_INTEGER *) = GET(g_nt, "NtWaitForSingleObject"), (WINAPI *wn_)(ULONG, const HANDLE *, int, BOOLEAN, LARGE_INTEGER *) = GET(g_nt, "NtWaitForMultipleObjects"), (WINAPI *sw)(HANDLE, HANDLE, BOOLEAN, LARGE_INTEGER *) = GET(g_nt, "NtSignalAndWaitForSingleObject");
    int i, w; (void)arg;
    for (i = 0; i < 8; i++) for (w = 0; w < 11; w++) {
        LARGE_INTEGER z; HANDLE o = NULL, ev = CreateEventW(NULL, TRUE, TRUE, NULL), ev2 = CreateEventW(NULL, TRUE, FALSE, NULL), t, a[2]; HKEY k = NULL; z.QuadPart = 0;
        if (!CASE("%s.%s", on[i], wn[w])) { CloseHandle(ev); CloseHandle(ev2); continue; }
        if (i < 3) o = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, i == 1 ? L"q1440_section" : NULL);
        if (i == 2) { t = o; o = NULL; DuplicateHandle(GetCurrentProcess(), t, GetCurrentProcess(), &o, SYNCHRONIZE | FILE_MAP_READ, FALSE, 0); CloseHandle(t); }
        if (i == 3 || i == 4) { RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k); if (i == 4) { o = NULL; DuplicateHandle(GetCurrentProcess(), (HANDLE)k, GetCurrentProcess(), &o, KEY_QUERY_VALUE | SYNCHRONIZE, FALSE, 0); RegCloseKey(k); } else o = (HANDLE)k; }
        if (i == 5) OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &o);
        if (i == 6) DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &o, EVENT_MODIFY_STATE, FALSE, 0);
        if (i == 7) DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &o, 0, FALSE, DUPLICATE_SAME_ACCESS);
        if (!o) { g_ret = 0; ROW("the object could not be made"); CloseHandle(ev); CloseHandle(ev2); continue; }
        a[0] = w == 2 ? o : ev; a[1] = w == 2 ? ev : o;
        if (w == 0) CALL(w1(o, FALSE, &z)); else if (w == 1 || w == 2) CALL(wn_(2, a, 1, FALSE, &z)); else if (w == 3) CALL(wn_(2, a, 0, FALSE, &z)); else if (w == 4) CALL(sw(ev2, o, FALSE, &z));
        else if (w == 5) CALL(WaitForSingleObject(o, 0)); else if (w == 6) CALL(WaitForSingleObjectEx(o, 0, TRUE)); else if (w == 7 || w == 8) CALL(WaitForMultipleObjects(2, a, w == 8, 0)); else if (w == 9) CALL(MsgWaitForMultipleObjects(2, a, FALSE, 0, QS_ALLINPUT)); else CALL(SignalObjectAndWait(ev2, o, 0, FALSE));
        { LONGLONG r = g_ret; DWORD e = g_err, x = g_exc; int set = !WaitForSingleObject(ev2, 0); g_ret = r; g_err = e; g_exc = x; if (w < 4) ROWST(NULL); else if (w == 4) ROWST("the first event was set=%d", set); else if (w == 10) ROW("the first event was set=%d", set); else ROW(NULL); }
        CloseHandle(o); CloseHandle(ev); CloseHandle(ev2);
    }
}

/* ==== 212 ==== */
static void grp_token(int arg)
{
    static const char *const hn[] = { "own_process", "own_thread", "real_process_handle", "real_thread_handle", "event", "0x7770", "NULL", "process_handle_without_query" }, *const fn[] = { "NtOpenProcessToken", "NtOpenProcessTokenEx", "NtOpenThreadToken", "NtOpenThreadTokenEx", "OpenProcessToken", "OpenThreadToken" };
    PF(NTS, (WINAPI *pt))(HANDLE, ACCESS_MASK, HANDLE *) = GET(g_nt, "NtOpenProcessToken"), (WINAPI *px)(HANDLE, ACCESS_MASK, ULONG, HANDLE *) = GET(g_nt, "NtOpenProcessTokenEx"), (WINAPI *tt)(HANDLE, ACCESS_MASK, BOOLEAN, HANDLE *) = GET(g_nt, "NtOpenThreadToken"), (WINAPI *tx)(HANDLE, ACCESS_MASK, BOOLEAN, ULONG, HANDLE *) = GET(g_nt, "NtOpenThreadTokenEx");
    int f, i, a; (void)arg;
    for (f = 0; f < 6; f++) for (i = 0; i < 8; i++) for (a = 0; a < 2; a++) {
        HANDLE h = NULL, v = MISS, ev = NULL; ACCESS_MASK ac = a ? 0x0FFFFFFF & ~MAXIMUM_ALLOWED : TOKEN_QUERY; LONGLONG r; DWORD e, x;
        if (a && i != (f == 2 || f == 3 || f == 5 ? 1 : 0)) continue;
        if (!CASE("%s.%s%s", fn[f], hn[i], a ? ".impossible_access" : "")) continue;
        if (i == 0) h = GetCurrentProcess(); else if (i == 1) h = GetCurrentThread(); else if (i == 2) h = ev = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId()); else if (i == 3) h = ev = OpenThread(THREAD_ALL_ACCESS, FALSE, GetCurrentThreadId()); else if (i == 4) h = ev = CreateEventW(NULL, TRUE, FALSE, NULL); else if (i == 5) h = (HANDLE)(ULONG_PTR)0x7770; else if (i == 7) h = ev = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
        if (f == 0) CALL(pt(h, ac, &v)); else if (f == 1) CALL(px(h, ac, 0, &v)); else if (f == 2) CALL(tt(h, ac, TRUE, &v)); else if (f == 3) CALL(tx(h, ac, TRUE, 0, &v)); else if (f == 4) CALL(OpenProcessToken(h, ac, &v)); else CALL(OpenThreadToken(h, ac, TRUE, &v));
        r = g_ret; e = g_err; x = g_exc; if (v && v != MISS && v != INVALID_HANDLE_VALUE) CloseHandle(v); if (ev) CloseHandle(ev); g_ret = r; g_err = e; g_exc = x;
        if (f < 4) ROWST("handle=%s", hvar(v)); else ROW("handle=%s", hvar(v));
    }
}

/* ==== 213 ==== */
static void grp_stock(int arg)
{
    HMODULE u = LoadLibraryW(L"win32u.dll"); PF(HGDIOBJ, (WINAPI *ng))(int) = u ? GET(u, "NtGdiGetStockObject") : NULL; int i, s; (void)arg;
    INFO("exports", "NtGdiGetStockObject=%d", !!ng); GetDC(NULL);
    for (s = 0; s < 2; s++) for (i = -1; i < 33; i++) {
        HGDIOBJ h; BYTE b[400]; int n, j; DWORD t; if (s && !ng) break; if (!CASE("%s.%d", s ? "NtGdiGetStockObject" : "GetStockObject", i)) continue;
        PCALL(s ? ng(i) : GetStockObject(i)); h = (HGDIOBJ)(ULONG_PTR)g_ret; g_tl = 0; g_t[0] = 0;
        if (h) {
            LONGLONG r = g_ret; DWORD e = g_err; T_("handle=%08lX the_same_again=%d", (unsigned long)(ULONG_PTR)h, (s ? ng(i) : GetStockObject(i)) == h); if (s) T_(" the_same_as_GetStockObject=%d", GetStockObject(i) == h);
            CALL(GetObjectType(h)); t = (DWORD)g_ret; T_(" type=%lu", (unsigned long)t); CALL(GetObjectW(h, 0, NULL)); T_(" GetObjectW(NULL)=%lld", (long long)g_ret); if (!g_ret) { if (g_err == SEED) T_(" error=kept"); else T_(" error=%lu", (unsigned long)g_err); }
            memset(b, 0xCC, sizeof b); CALL(GetObjectW(h, sizeof b, b)); n = (int)g_ret; T_(" GetObjectW=%d", n); if (!n) { if (g_err == SEED) T_(" error=kept"); else T_(" error=%lu", (unsigned long)g_err); } if (n > 0 && n < 120) { T_(" bytes="); for (j = 0; j < n; j++) T_("%02X", b[j]); } CALL(GetObjectA(h, sizeof b, b)); T_(" GetObjectA=%lld", (long long)g_ret);
            if (i == 20 || i == 21) { LOGCOLORSPACEW lc; HDC dc = CreateCompatibleDC(NULL); HGDIOBJ o; memset(&lc, 0, sizeof lc); CALL(GetLogColorSpaceW((HCOLORSPACE)h, &lc, sizeof lc)); T_(" GetLogColorSpaceW=%lld size=%lu type=%lX intent=%ld", (long long)g_ret, (unsigned long)lc.lcsSize, (unsigned long)lc.lcsCSType, (long)lc.lcsIntent); o = SelectObject(dc, h); T_(" SelectObject=%s", !o ? "0" : o == h ? "the_same" : "another"); o = (HGDIOBJ)GetColorSpace(dc); T_(" the_new_DC's_colour_space=%s", !o ? "0" : o == GetStockObject(20) ? "GetStockObject(20)" : o == GetStockObject(21) ? "GetStockObject(21)" : "another"); o = GetCurrentObject(dc, OBJ_BITMAP); T_(" its_bitmap=%s", o == GetStockObject(21) ? "GetStockObject(21)" : o == GetStockObject(20) ? "GetStockObject(20)" : "another"); DeleteDC(dc); T_(" DeleteObject=%d type_afterwards=%lu", DeleteObject(h), (unsigned long)GetObjectType(h)); }
            g_ret = 1; g_err = e; g_exc = 0; (void)r;
        }
        ROW("%s", g_t);
    }
}

static const Group groups192[] = {
    { "notwait", grp_notwait, 0, 0, 10000 }, { "token", grp_token, 0, 0, 10000 }, { "stock", grp_stock, 0, 0, 10000 }, { "msi", grp_msi, 0, 0, 15000 }, { "bitmap", grp_bitmap, 0, 0, 5000 }, { "proflines", grp_proflines, 0, 0, 10000 },
    { "remote", grp_remote, 0, 0, 40000 }, { "resume", grp_resume, 0, 0, 15000 }, { "rtlprofile", grp_profile, 1, 0, 20000 } };
int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "role")) return role_main(argc, argv);
    return frame_main(argc, argv, groups192, sizeof groups192 / sizeof *groups192, "q1440small");
}
