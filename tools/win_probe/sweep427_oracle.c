/*
 * sweep427_oracle.c - suite "q1440kern27": open questions about kernel objects and processes.
 *   memory  QueryMemoryResourceNotification while memory gets short (ANTI-2)      write  WriteProcessMemory and others with one right (SPD-3)      keep  the caller's variable after a create that failed (CORE-2)
 *   timer   NtQueryTimer after NtCancelTimer (KL-4)      taken  a descriptor with a SACL or a foreign owner on a name that is taken (SEC-31, SD-212, SD-213)      order  waiters of two processes at one event (SPD-2)      user  CreateProcessAsUserA with a long command line (PCR-6)
 * Names are used once; no process id in a row.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#endif
#include "run27/one.h"
static void sv_work(int m) { (void)m; }
static int is_titania(void) { return !!GetProcAddress(g_nt, "wine_get_version"); }
static int counter; static WCHAR *fresh(WCHAR *b, const WCHAR *pre) { _snwprintf(b, 100, L"%lsQ27k_%lu_%d", pre, GetCurrentProcessId(), counter++); return b; }
/* ---- memory ---- */
static void grp_memory(int arg)
{
    static const int left[] = { 100, 60, 45, 30, 20, 12, 8, 5 }; HANDLE lo = CreateMemoryResourceNotification(LowMemoryResourceNotification), hi = CreateMemoryResourceNotification(HighMemoryResourceNotification); int i; (void)arg;
    for (i = 0; i < 8; i++) if (CASE("until_%d_percent_are_free", left[i])) {
        MEMORYSTATUSEX m; BOOL a = 9, b = 9; HANDLE nl, nh; int stop = 0; o_[0] = 0; m.dwLength = sizeof m; GlobalMemoryStatusEx(&m);
        while (i && !is_titania() && sizeof(void *) == 8 && m.ullAvailPhys * 100 > m.ullTotalPhys * left[i] && m.ullAvailPhys > 700u * 1048576ull) { SIZE_T n = 64u << 20, k; volatile char *p = VirtualAlloc(NULL, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); if (!p) { stop = 1; break; } for (k = 0; k < n; k += 4096) p[k] = 1; GlobalMemoryStatusEx(&m); }
        if (i && (is_titania() || sizeof(void *) == 4)) { SAY(" not asked here"); put_row(); continue; }
        Sleep(200); GlobalMemoryStatusEx(&m); nl = CreateMemoryResourceNotification(LowMemoryResourceNotification); nh = CreateMemoryResourceNotification(HighMemoryResourceNotification);
        QueryMemoryResourceNotification(lo, &a); QueryMemoryResourceNotification(hi, &b); SAY(" total_GB=%d free_percent=%d free_MB=%d00%s old:low=%d,high=%d,wait_low=%lX,wait_high=%lX", (int)((m.ullTotalPhys + (1u << 29)) >> 30), (int)(m.ullAvailPhys * 100 / m.ullTotalPhys), (int)(m.ullAvailPhys / 104857600), stop ? " no_more_memory" : "", a, b, WaitForSingleObject(lo, 0), WaitForSingleObject(hi, 0));
        QueryMemoryResourceNotification(nl, &a); QueryMemoryResourceNotification(nh, &b); SAY(" new:low=%d,high=%d", a, b); CloseHandle(nl); CloseHandle(nh); put_row();
    }
    if (CASE("bad_arguments")) { BOOL a = 9; HANDLE e = CreateEventW(NULL, 0, 0, NULL); o_[0] = 0; YES("an_event", QueryMemoryResourceNotification(e, &a)); YES("NULL_handle", QueryMemoryResourceNotification(NULL, &a)); YES("no_result", QueryMemoryResourceNotification(lo, NULL)); SAY(" kept=%d", a == 9); YES("type_2", CreateMemoryResourceNotification((MEMORY_RESOURCE_NOTIFICATION_TYPE)2)); put_row(); }
}
/* ---- write ---- */
static void grp_write(int arg)
{
    static const struct { DWORD m; const char *n; } r[] = { { 0x20, "VM_WRITE" }, { 0x8, "VM_OPERATION" }, { 0x10, "VM_READ" }, { 0x28, "VM_WRITE_OPERATION" }, { 0x30, "VM_READ_WRITE" }, { 0x100000, "SYNCHRONIZE" }, { 0x1000, "QUERY_LIMITED" }, { 0x400, "QUERY" }, { 0x1FFFFF, "ALL" } };
    static const struct { DWORD p; const char *n; } pr[] = { { PAGE_READWRITE, "READWRITE" }, { PAGE_READONLY, "READONLY" }, { PAGE_EXECUTE_READ, "EXECUTE_READ" }, { PAGE_NOACCESS, "NOACCESS" } }; WCHAR f[MAX_PATH], c[MAX_PATH + 10]; STARTUPINFOW si; PROCESS_INFORMATION pi; char *at[4]; int i, k; DWORD old; (void)arg;
    memset(&si, 0, sizeof si); si.cb = sizeof si; GetModuleFileNameW(NULL, f, MAX_PATH); _snwprintf(c, MAX_PATH + 10, L"\"%ls\" sleeper", f); if (!CreateProcessW(f, c, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) return;
    for (k = 0; k < 4; k++) { at[k] = VirtualAllocEx(pi.hProcess, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); WriteProcessMemory(pi.hProcess, at[k], "abcd", 4, NULL); VirtualProtectEx(pi.hProcess, at[k], 4096, pr[k].p, &old); }
    for (i = 0; i < 9; i++) {
        HANDLE h = OpenProcess(r[i].m, FALSE, pi.dwProcessId); int all = i == 8;
        for (k = 0; k < 4; k++) if (CASE("%s.WriteProcessMemory.%s", r[i].n, pr[k].n)) { SIZE_T n = 99; o_[0] = 0; YES("write", WriteProcessMemory(h, at[k], "wxyz", 4, &n)); SAY(" n=%d", (int)n); { ULONG_PTR w = 99; LONG s = NT(LONG, "NtWriteVirtualMemory", HANDLE, void *, const void *, SIZE_T, ULONG_PTR *)(h, at[k], "wxyz", 4, &w); SAY(" Nt=%lX n=%d", (unsigned long)s, (int)w); } put_row(); }
        if (CASE("%s.others", r[i].n)) { char b[4]; SIZE_T n = 99; BOOL w = 9; MEMORY_BASIC_INFORMATION mi; void *p; DWORD x = 9; USHORT m1 = 9, m2 = 9; o_[0] = 0; YES("ReadProcessMemory", ReadProcessMemory(h, at[0], b, 4, &n)); YES("IsWow64Process", IsWow64Process(h, &w)); YES("IsWow64Process2", IsWow64Process2(h, &m1, &m2)); YES("VirtualQueryEx", VirtualQueryEx(h, at[0], &mi, sizeof mi)); YES("GetExitCodeProcess", GetExitCodeProcess(h, &x)); YES("GetProcessId", GetProcessId(h)); YES("GetPriorityClass", GetPriorityClass(h)); YES("VirtualProtectEx", VirtualProtectEx(h, at[0], 4096, PAGE_READWRITE, &old)); YES("FlushInstructionCache", FlushInstructionCache(h, at[0], 4)); p = NULL; YES("VirtualAllocEx", (p = VirtualAllocEx(h, NULL, 4096, MEM_RESERVE, PAGE_READWRITE))); if (p) VirtualFreeEx(pi.hProcess, p, 0, MEM_RELEASE); (void)all; put_row(); }
        CloseHandle(h);
    }
    TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}
/* ---- keep, taken: native creates ---- */
enum { EVENT_, MUTANT, SEMAPHORE, TIMER_, SECTION, KEYED, PORT, JOB, DEBUG_, PACKET, DIR_, LINK_, NK };
static const char *const knam[] = { "NtCreateEvent", "NtCreateMutant", "NtCreateSemaphore", "NtCreateTimer", "NtCreateSection", "NtCreateKeyedEvent", "NtCreateIoCompletion", "NtCreateJobObject", "NtCreateDebugObject", "NtCreateWaitCompletionPacket", "NtCreateDirectoryObject", "NtCreateSymbolicLinkObject" };
static LONG create(int k, HANDLE *h, OAttr *o)
{
    LARGE_INTEGER s; UStr t; s.QuadPart = 4096; ustr(&t, L"\\q27_nowhere");
    switch (k) {
    case EVENT_: return NT(LONG, "NtCreateEvent", HANDLE *, DWORD, OAttr *, int, BOOLEAN)(h, 0x1F0003, o, 0, 0); case MUTANT: return NT(LONG, "NtCreateMutant", HANDLE *, DWORD, OAttr *, BOOLEAN)(h, 0x1F0001, o, 0); case SEMAPHORE: return NT(LONG, "NtCreateSemaphore", HANDLE *, DWORD, OAttr *, LONG, LONG)(h, 0x1F0003, o, 0, 1);
    case TIMER_: return NT(LONG, "NtCreateTimer", HANDLE *, DWORD, OAttr *, int)(h, 0x1F0003, o, 0); case SECTION: return NT(LONG, "NtCreateSection", HANDLE *, DWORD, OAttr *, LARGE_INTEGER *, ULONG, ULONG, HANDLE)(h, 0xF001F, o, &s, 4, 0x8000000, NULL); case KEYED: return NT(LONG, "NtCreateKeyedEvent", HANDLE *, DWORD, OAttr *, ULONG)(h, 0xF0003, o, 0);
    case PORT: return NT(LONG, "NtCreateIoCompletion", HANDLE *, DWORD, OAttr *, ULONG)(h, 0x1F0003, o, 0); case JOB: return NT(LONG, "NtCreateJobObject", HANDLE *, DWORD, OAttr *)(h, 0x1F003F, o); case DEBUG_: return NT(LONG, "NtCreateDebugObject", HANDLE *, DWORD, OAttr *, ULONG)(h, 0x1F000F, o, 0); case PACKET: return NT(LONG, "NtCreateWaitCompletionPacket", HANDLE *, DWORD, OAttr *)(h, 1, o);
    case DIR_: return NT(LONG, "NtCreateDirectoryObject", HANDLE *, DWORD, OAttr *)(h, 0xF000F, o); case LINK_: return NT(LONG, "NtCreateSymbolicLinkObject", HANDLE *, DWORD, OAttr *, UStr *)(h, 0xF0001, o, &t);
    }
    return 0;
}
static const char *kept(HANDLE h) { return h == (HANDLE)0x5A5A ? "kept" : h ? "set" : "zero"; }
static const char *const wh[] = { "the_name_is_taken", "another_kind_has_the_name", "the_folder_is_missing", "bad_Length", "bad_attributes", "unreadable_attributes", "the_name_is_taken.OPENIF" };
static void grp_keep(int arg)
{
    int k, w; (void)arg; for (k = 0; k < NK; k++) for (w = 0; w < 7; w++) if (CASE("%s.%s", knam[k], wh[w])) {
        WCHAR n[100]; UStr u; OAttr o, *po = &o; HANDLE first = NULL, h = (HANDLE)0x5A5A; LONG s = 0, e; o_[0] = 0; fresh(n, w == 2 ? L"\\Q27missing\\" : L"\\BaseNamedObjects\\"); oattr(&o, &u, n, NULL, 0x40, NULL); if (w < 2 || w == 6) s = create(w == 1 ? (k == EVENT_ ? MUTANT : EVENT_) : k, &first, &o);
        if (w == 3) o.Length = 7; if (w == 4) o.Attributes = 0x80000000; if (w == 5) po = (OAttr *)0x1000; if (w == 6) o.Attributes = 0xC0; CALL(e = create(k, &h, po)); (void)e; if (s) SAY(" first=%lX", (unsigned long)s); if (g_exc) SAY(" EXC:%lX", (unsigned long)g_exc); else SAY(" %lX", (unsigned long)g_ret); g_exc = 0; SAY(" handle=%s", kept(h)); if (h && h != (HANDLE)0x5A5A) CloseHandle(h); if (first) CloseHandle(first); put_row(); }
}
/* ---- timer ---- */
typedef struct { LARGE_INTEGER left; BOOLEAN state; } TInfo;
static void grp_timer(int arg)
{
    static const char *const wn[] = { "never_set", "set_2_s", "set_2_s.cancelled", "set_30_ms.fired", "set_30_ms.fired.cancelled", "fired.set_2_s.cancelled", "period_30_ms.fired.cancelled", "set_2_s.cancelled.cancelled", "set_2_s.cancelled.50_ms_later", "set_in_the_past.cancelled" }; int t, w; (void)arg;
    for (t = 0; t < 2; t++) for (w = 0; w < 10; w++) if (CASE("%s.%s", t ? "synchronization" : "notification", wn[w])) {
        HANDLE h = NULL; LARGE_INTEGER d; TInfo i; BOOLEAN was = 9; LONG s; ULONG n = 0; LONGLONG v; LONG (NTAPI *set)(HANDLE, LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *) = (void *)GET(g_nt, "NtSetTimer"); LONG (NTAPI *cancel)(HANDLE, BOOLEAN *) = (void *)GET(g_nt, "NtCancelTimer"); o_[0] = 0; NT(LONG, "NtCreateTimer", HANDLE *, DWORD, OAttr *, int)(&h, 0x1F0003, NULL, t);
        if (w == 1 || w == 2 || w == 7 || w == 8) { d.QuadPart = -20000000; set(h, &d, NULL, NULL, 0, 0, NULL); } if (w >= 3 && w <= 6) { d.QuadPart = -300000; set(h, &d, NULL, NULL, 0, w == 6 ? 30 : 0, NULL); Sleep(100); } if (w == 5) { d.QuadPart = -20000000; set(h, &d, NULL, NULL, 0, 0, NULL); } if (w == 9) { d.QuadPart = 116444736000000000; set(h, &d, NULL, NULL, 0, 0, NULL); }
        if (w == 2 || w >= 4) { s = cancel(h, &was); SAY(" cancel=%lX,%d", (unsigned long)s, was); } if (w == 7) { s = cancel(h, &was); SAY(" cancel=%lX,%d", (unsigned long)s, was); } if (w == 8) Sleep(50);
        memset(&i, 0x77, sizeof i); s = NT(LONG, "NtQueryTimer", HANDLE, int, void *, ULONG, ULONG *)(h, 0, &i, sizeof i, &n); v = i.left.QuadPart; SAY(" query=%lX length=%lu state=%d left=%s", (unsigned long)s, n, i.state, !v ? "0" : v > 0 && v <= 20000000 ? "up_to_2_s" : v < 0 && v > -20000000 ? "negative_up_to_2_s" : v < -100000000000000000 ? "negative_as_a_date" : v < 0 && v > -36000000000000 ? "negative_as_the_time_since_the_start" : v < 0 ? "negative" : "large"); CloseHandle(h); put_row(); }
}
/* ---- taken ---- */
static void *sds[4]; static const char *const sdn[] = { "no_descriptor", "SACL_NULL", "SACL_empty", "foreign_owner" };
static void grp_taken(int arg)
{
    static SECURITY_DESCRIPTOR nul; SECURITY_ATTRIBUTES sa; int k, w, d; (void)arg; InitializeSecurityDescriptor(&nul, 1); SetSecurityDescriptorSacl(&nul, TRUE, NULL, FALSE); sds[1] = &nul; sds[2] = sd_of_text("S:"); sds[3] = sd_of_text("O:S-1-5-21-1-2-3-1440"); privilege("SeSecurityPrivilege", 1); privilege("SeRestorePrivilege", 1); sa.nLength = sizeof sa; sa.bInheritHandle = FALSE;
    for (k = 0; k < NK; k++) for (w = 0; w < 3; w++) for (d = 0; d < 4; d++) if (CASE("%s.%s.%s", knam[k], w == 0 ? "new" : w == 1 ? "taken" : "taken_OPENIF", sdn[d])) { WCHAR n[100]; UStr u; OAttr o; HANDLE first = NULL, h = (HANDLE)0x5A5A; LONG s; o_[0] = 0; fresh(n, L"\\BaseNamedObjects\\"); oattr(&o, &u, n, NULL, 0x40, NULL); if (w) create(k, &first, &o); o.Attributes = w == 2 ? 0xC0 : 0x40; o.Sd = sds[d]; s = create(k, &h, &o); SAY(" %lX handle=%s", (unsigned long)s, kept(h)); if (h && h != (HANDLE)0x5A5A) CloseHandle(h); if (first) CloseHandle(first); put_row(); }
    for (w = 0; w < 2; w++) for (d = 0; d < 4; d++) {
        SECURITY_ATTRIBUTES *p = d ? &sa : NULL; sa.lpSecurityDescriptor = sds[d];
        if (CASE("CreateMailslot.%s.%s", w ? "taken" : "new", sdn[d])) { WCHAR n[100]; HANDLE a = NULL, h; o_[0] = 0; fresh(n, L"\\\\.\\mailslot\\"); if (w) a = CreateMailslotW(n, 0, 0, NULL); SetLastError(SEED); h = CreateMailslotW(n, 0, 0, p); SAY(" %s/%lu", h == INVALID_HANDLE_VALUE ? "no" : "yes", GetLastError() == SEED ? 0 : GetLastError()); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); if (a) CloseHandle(a); put_row(); }
        if (CASE("CreatePrivateNamespace.%s.%s", w ? "taken" : "new", sdn[d])) { WCHAR n[100]; HANDLE a = NULL, h, b = CreateBoundaryDescriptorW(fresh(n, L""), 0); BYTE sid[68]; DWORD z = 68; o_[0] = 0; CreateWellKnownSid(WinWorldSid, NULL, sid, &z); AddSIDToBoundaryDescriptor(&b, sid); if (w) a = CreatePrivateNamespaceW(NULL, b, L"q27first"); SetLastError(SEED); h = CreatePrivateNamespaceW(p, b, L"q27second"); SAY(" %s/%lu", h ? "yes" : "no", GetLastError() == SEED ? 0 : GetLastError()); if (h) ClosePrivateNamespace(h, 0); if (a) ClosePrivateNamespace(a, 0); DeleteBoundaryDescriptor(b); put_row(); }
        if (CASE("CreateWindowStation.%s.%s", w ? "taken" : "new", sdn[d])) { WCHAR n[100]; HWINSTA a = NULL, h; o_[0] = 0; fresh(n, L""); if (w) a = CreateWindowStationW(n, 0, 0x37F, NULL); SetLastError(SEED); h = CreateWindowStationW(n, 0, 0x37F, p); SAY(" %s/%lu", h ? "yes" : "no", GetLastError() == SEED ? 0 : GetLastError()); if (h) CloseWindowStation(h); if (a) CloseWindowStation(a); put_row(); }
        if (CASE("CreateDesktop.%s.%s", w ? "taken" : "new", sdn[d])) { WCHAR n[100]; HDESK a = NULL, h; o_[0] = 0; fresh(n, L""); if (w) a = CreateDesktopW(n, NULL, NULL, 0, 0x1FF, NULL); SetLastError(SEED); h = CreateDesktopW(n, NULL, NULL, 0, 0x1FF, p); SAY(" %s/%lu", h ? "yes" : "no", GetLastError() == SEED ? 0 : GetLastError()); if (h) CloseDesktop(h); if (a) CloseDesktop(a); put_row(); }
        if (CASE("CreateFile_on_a_pipe.%s.%s", w ? "there" : "missing", sdn[d])) { WCHAR n[100]; HANDLE a = NULL, h; o_[0] = 0; fresh(n, L"\\\\.\\pipe\\"); if (w) a = CreateNamedPipeW(n, 3, 0, 1, 0, 0, 0, NULL); SetLastError(SEED); h = CreateFileW(n, GENERIC_READ | GENERIC_WRITE, 0, p, OPEN_EXISTING, 0, NULL); SAY(" %s/%lu", h == INVALID_HANDLE_VALUE ? "no" : "yes", GetLastError() == SEED ? 0 : GetLastError()); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); if (a) CloseHandle(a); put_row(); }
    }
}
/* ---- order: child: waiter EVENT READY ---- */
static DWORD WINAPI t_wait(void *e) { return WaitForSingleObject(e, 1500); }
static void grp_order(int arg)
{
    int w, op; (void)arg; for (op = 0; op < 3; op++) for (w = 0; w < 2; w++) if (CASE("%s.%s", op == 0 ? "SetEvent" : op == 1 ? "PulseEvent" : "ReleaseSemaphore", w ? "the_own_thread_waits_first" : "the_other_process_waits_first")) {
        WCHAR n[100], r[110], c[2 * MAX_PATH], me[MAX_PATH]; HANDLE e, rd, t = NULL; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD own = 9, other = 9; o_[0] = 0; fresh(n, L"Local\\"); _snwprintf(r, 110, L"%lsr", n); e = op == 2 ? CreateSemaphoreW(NULL, 0, 1, n) : CreateEventW(NULL, FALSE, FALSE, n); rd = CreateEventW(NULL, FALSE, FALSE, r); memset(&si, 0, sizeof si); si.cb = sizeof si; GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(c, 2 * MAX_PATH, L"\"%ls\" waiter %ls %ls %d", me, n, r, op);
        if (w) { t = CreateThread(NULL, 0, t_wait, e, 0, NULL); Sleep(150); } if (!CreateProcessW(me, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { SAY(" no child"); put_row(); continue; } WaitForSingleObject(rd, 3000); Sleep(150); if (!w) { t = CreateThread(NULL, 0, t_wait, e, 0, NULL); Sleep(150); }
        if (op == 0) SetEvent(e); else if (op == 1) PulseEvent(e); else ReleaseSemaphore(e, 1, NULL); WaitForSingleObject(t, 3000); WaitForSingleObject(pi.hProcess, 3000); GetExitCodeThread(t, &own); GetExitCodeProcess(pi.hProcess, &other); SAY(" woken: %s%s", own == 0 ? "the_own_thread " : "", other == 0 ? "the_other_process" : ""); CloseHandle(t); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(e); CloseHandle(rd); put_row(); }
}
static int waiter(int argc, char **argv) { HANDLE e, r; if (argc < 5) return 8; e = argv[4][0] == '2' ? OpenSemaphoreA(SEMAPHORE_ALL_ACCESS, FALSE, argv[2]) : OpenEventA(EVENT_ALL_ACCESS, FALSE, argv[2]); r = OpenEventA(EVENT_ALL_ACCESS, FALSE, argv[3]); if (!e || !r) return 7; SetEvent(r); return WaitForSingleObject(e, 1500) ? 1 : 0; }
/* ---- user ---- */
static void grp_user(int arg)
{
    static const int len[] = { 700, 32766, 32767, 40000, 65534, 65535, 70000 }; int i, app; HANDLE t = NULL, d = NULL; char me[MAX_PATH], *c; (void)arg; OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t); DuplicateTokenEx(t, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &d); GetModuleFileNameA(NULL, me, MAX_PATH);
    for (app = 0; app < 2; app++) for (i = 0; i < 7; i++) if (CASE("CreateProcessAsUserA.%s.%d_characters", app ? "with_application_name" : "command_line_only", len[i])) { STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD x = 9; int n; o_[0] = 0; memset(&si, 0, sizeof si); si.cb = sizeof si; c = malloc(len[i] + 1); n = snprintf(c, len[i] + 1, "\"%s\" sleeper ", me); memset(c + n, 'a', len[i] - n); c[len[i]] = 0; YES("made", CreateProcessAsUserA(d, app ? me : NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)); if (g_ret) { WaitForSingleObject(pi.hProcess, 3000); GetExitCodeProcess(pi.hProcess, &x); SAY(" exit=%lX", x); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); } free(c); put_row(); }
}
static const Group groups[] = { { "write", grp_write, 0, 0, 9000 }, { "keep", grp_keep, 0, 0, 9000 }, { "timer", grp_timer, 0, 0, 9000 }, { "taken", grp_taken, 0, 0, 20000 }, { "order", grp_order, 0, 0, 25000 }, { "user", grp_user, 0, 0, 9000 }, { "memory", grp_memory, 0, 0, 40000 } };
int main(int argc, char **argv)
{
    (void)grp_env; (void)sv_run; (void)drop; (void)run_lines; (void)restart_rows; (void)one;
    if (argc >= 2 && !strncmp(argv[1], "sleeper", 7)) return 0x51; if (argc >= 2 && !strcmp(argv[1], "waiter")) return waiter(argc, argv);
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440kern27");
}
