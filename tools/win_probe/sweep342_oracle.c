/*
 * sweep342_oracle.c - suite "q1440engine": wave4-engines.md, questions 1 to 4. No static import of user32.dll: a child that never uses it does not load it.
 *   idle      (run by sweep343) ENG-1: WaitForInputIdle and WinExec for children that become idle in different ways ("ready": the child had reached the point behind its delay)
 *   display   ENG-2: the values of the display class key and of the DeviceKey of EnumDisplayDevices
 *   power     ENG-4: CallNtPowerInformation(ProcessorInformation) beside the registry and WMI
 *   dump      ENG-5: MiniDumpWriteDump of the own process with each flag alone: streams and sizes
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
#include <shellapi.h>
static void sv_work(int m) { (void)m; }
static HMODULE u32_; static void *U(const char *n) { if (!u32_) u32_ = LoadLibraryW(L"user32.dll"); return GET(u32_, n); }
#define UF(ret, name, ...) ((ret (WINAPI *)(__VA_ARGS__))U(name))
#define RDY L"q1440idle_ready"
/* ==== idle: the child ==== */
static void ready(void) { HANDLE e = OpenEventW(EVENT_MODIFY_STATE, FALSE, RDY); if (e) { SetEvent(e); CloseHandle(e); } }
static HWND window(int show) { WNDCLASSW c; memset(&c, 0, sizeof c); c.lpfnWndProc = (WNDPROC)U("DefWindowProcW"); c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"q1440idle"; UF(ATOM, "RegisterClassW", const WNDCLASSW *)(&c); return UF(HWND, "CreateWindowExW", DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *)(0, L"q1440idle", L"q", show ? WS_OVERLAPPEDWINDOW | WS_VISIBLE : WS_OVERLAPPEDWINDOW, 10, 10, 100, 100, NULL, NULL, c.hInstance, NULL); }
static void loop_(void) { MSG m; while (UF(int, "GetMessageW", MSG *, HWND, UINT, UINT)(&m, NULL, 0, 0) > 0) { if (m.message == 0x8001) Sleep(2000); UF(LRESULT, "DispatchMessageW", const MSG *)(&m); } }
static DWORD WINAPI pump_(void *p) { (void)p; window(0); ready(); loop_(); return 0; }
static int child(int how)
{
    MSG m; DWORD t;
    if (how != 13) Sleep(500);
    switch (how) {
    case 0: window(1); ready(); loop_(); break;
    case 1: ready(); Sleep(4000); break;                                     /* user32 is not loaded */
    case 2: U("GetMessageW"); ready(); Sleep(4000); break;                    /* loaded, not used */
    case 3: window(1); ready(); for (t = GetTickCount(); GetTickCount() - t < 4000; Sleep(1)) while (UF(BOOL, "PeekMessageW", MSG *, HWND, UINT, UINT, UINT)(&m, NULL, 0, 0, 1)) UF(LRESULT, "DispatchMessageW", const MSG *)(&m); break;
    case 4: ready(); loop_(); break;                                         /* GetMessage without a window */
    case 5: UF(BOOL, "PeekMessageW", MSG *, HWND, UINT, UINT, UINT)(&m, NULL, 0, 0, 0); ready(); Sleep(4000); break;
    case 6: ready(); UF(DWORD, "MsgWaitForMultipleObjects", DWORD, const HANDLE *, BOOL, DWORD, DWORD)(0, NULL, FALSE, 4000, 0x4FF); break;
    case 7: ready(); UF(BOOL, "WaitMessage", void)(); Sleep(4000); break;
    case 8: window(1); ready(); Sleep(4000); break;                          /* a window, no messages */
    case 9: CreateThread(NULL, 0, pump_, NULL, 0, NULL); Sleep(4000); break; /* another thread is idle */
    case 10: ready(); UF(int, "MessageBoxW", HWND, const WCHAR *, const WCHAR *, UINT)(NULL, L"q1440", L"q1440", 0); break;
    case 11: ready(); return 7;
    case 12: { HWND w = window(0); UF(BOOL, "PostMessageW", HWND, UINT, WPARAM, LPARAM)(w, 0x8001, 0, 0); ready(); loop_(); break; }  /* a message that keeps it busy for 2 s waits already */
    case 13: window(1); ready(); loop_(); break;                             /* without the delay */
    case 14: ready(); UF(DWORD, "GetSysColor", int)(5); UF(int, "GetSystemMetrics", int)(0); UF(HWND, "GetDesktopWindow", void)(); Sleep(4000); break;
    }
    return 3;
}
/* ==== idle: the caller ==== */
static WCHAR gui_[MAX_PATH]; static HANDLE rdy_;
static void gui_copy(void) { HANDLE h; DWORD off = 0, n; WORD s = 2; WCHAR me[MAX_PATH]; path_in(gui_, L"gui.exe"); GetModuleFileNameW(NULL, me, MAX_PATH); if (GetFileAttributesW(gui_) != INVALID_FILE_ATTRIBUTES) return; CopyFileW(me, gui_, FALSE); h = CreateFileW(gui_, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); SetFilePointer(h, 0x3C, NULL, FILE_BEGIN); ReadFile(h, &off, 4, &n, NULL); SetFilePointer(h, (LONG)off + 24 + 68, NULL, FILE_BEGIN); WriteFile(h, &s, 2, &n, NULL); CloseHandle(h); }
static HANDLE begin(const WCHAR *exe, int how, DWORD *tid, DWORD *pid) { WCHAR c[2 * MAX_PATH]; STARTUPINFOW si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(c, 2 * MAX_PATH, L"\"%ls\" idle_ %d", exe, how); ResetEvent(rdy_); if (!CreateProcessW(exe, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return NULL; CloseHandle(pi.hThread); if (tid) *tid = pi.dwThreadId; if (pid) *pid = pi.dwProcessId; return pi.hProcess; }
static const char *took(DWORD t) { return t < 60 ? "at once" : t < 250 ? "0.06 to 0.25 s" : t < 450 ? "0.25 to 0.45 s" : t < 1400 ? "0.45 to 1.4 s" : t < 2400 ? "1.4 to 2.4 s" : t < 3800 ? "2.4 to 3.8 s" : t < 6000 ? "3.8 to 6 s" : "more than 6 s"; }
static void wfii(const char *n, HANDLE p, DWORD ms) { DWORD t = GetTickCount(), r, e; SetLastError(SEED); r = UF(DWORD, "WaitForInputIdle", HANDLE, DWORD)(p, ms); e = GetLastError(); t = GetTickCount() - t; SAY(" %s=%lX", n, r); if (e != SEED) SAY("/%lu", e); SAY(" %s ready=%d", took(t), WaitForSingleObject(rdy_, 0) == 0); }
static void stop(HANDLE p) { if (p) { TerminateProcess(p, 0); WaitForSingleObject(p, 2000); CloseHandle(p); } }
static void stop_name(DWORD pid) { stop(OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid)); }
static const char *const hn[] = { "window_and_GetMessage", "never_loads_user32", "loads_user32_only", "polls_with_PeekMessage", "GetMessage_without_a_window", "one_PeekMessage_NOREMOVE", "MsgWaitForMultipleObjects", "WaitMessage", "window_but_no_messages", "another_thread_is_idle", "MessageBox", "ends_after_0.5_s", "first_message_keeps_it_busy", "no_delay", "asks_user32_without_messages" };
static void grp_idle(int part)
{
    int i; HANDLE p, h; DWORD tid = 0, pid; WCHAR me[MAX_PATH]; GetModuleFileNameW(NULL, me, MAX_PATH); gui_copy(); rdy_ = CreateEventW(NULL, TRUE, FALSE, RDY); U("WaitForInputIdle");
    if (part == 0) for (i = 0; i < 15; i++) if (CASE("%s.limit_3000", hn[i])) { o_[0] = 0; p = begin(gui_, i, &tid, NULL); wfii("first", p, 3000); wfii("second", p, 100); stop(p); put_row(); }
    if (part != 1) return;
    if (CASE("window_and_GetMessage.limit_0_and_100")) { o_[0] = 0; p = begin(gui_, 0, NULL, NULL); wfii("0", p, 0); wfii("100", p, 100); wfii("INFINITE", p, INFINITE); stop(p); put_row(); }
    if (CASE("busy_after_the_first_success")) { o_[0] = 0; p = begin(gui_, 0, &tid, NULL); wfii("first", p, 3000); UF(BOOL, "PostThreadMessageW", DWORD, UINT, WPARAM, LPARAM)(tid, 0x8001, 0, 0); Sleep(150); wfii("while busy", p, 300); stop(p); put_row(); }
    if (CASE("console_program")) { o_[0] = 0; p = begin(me, 0, NULL, NULL); wfii("first", p, 3000); wfii("0", p, 0); stop(p); put_row(); }
    if (CASE("console_program.never_loads_user32")) { o_[0] = 0; p = begin(me, 1, NULL, NULL); wfii("first", p, 3000); stop(p); put_row(); }
    if (CASE("ended_before")) { o_[0] = 0; p = begin(gui_, 11, NULL, NULL); WaitForSingleObject(p, 5000); wfii("gui", p, 300); stop(p); p = begin(me, 11, NULL, NULL); WaitForSingleObject(p, 5000); wfii("console", p, 300); stop(p); put_row(); }
    if (CASE("own_process")) { o_[0] = 0; wfii("pseudo handle", GetCurrentProcess(), 300); h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId()); wfii("handle", h, 300); CloseHandle(h); put_row(); }
    if (CASE("bad_handles")) { o_[0] = 0; wfii("NULL", NULL, 100); wfii("not a handle", BAD, 100); wfii("event", rdy_, 100); wfii("-2", (HANDLE)(LONG_PTR)-2, 100); put_row(); }
    { static const struct { const char *n; DWORD a; } ac[] = { { "SYNCHRONIZE", SYNCHRONIZE }, { "QUERY_INFORMATION", PROCESS_QUERY_INFORMATION }, { "LIMITED", PROCESS_QUERY_LIMITED_INFORMATION }, { "both", PROCESS_QUERY_INFORMATION | SYNCHRONIZE }, { "limited_and_sync", PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE } }; for (i = 0; i < 5; i++) if (CASE("access.%s", ac[i].n)) { o_[0] = 0; p = begin(gui_, 13, NULL, &pid); h = OpenProcess(ac[i].a, FALSE, pid); wfii("result", h, 2000); CloseHandle(h); stop(p); put_row(); } }
}
static DWORD newest_child(void) { static DWORD b[60000]; ULONG n = 0; BYTE *q = (BYTE *)b; DWORD me = GetCurrentProcessId(), r = 0; if (NT(LONG, "NtQuerySystemInformation", ULONG, void *, ULONG, ULONG *)(5, b, sizeof b, &n)) return 0; for (;;) { const DWORD next = *(DWORD *)q; const int o = sizeof(void *) == 8 ? 0x50 : 0x44; if (*(ULONG_PTR *)(q + o + sizeof(void *)) == me) r = (DWORD)*(ULONG_PTR *)(q + o); if (!next) break; q += next; } return r; }
static void grp_winexec(int arg)
{
    static const int h[] = { 0, 1, 2, 11, 8, 9 }; int i; char a[2 * MAX_PATH]; WCHAR me[MAX_PATH]; DWORD t, r, e; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH); gui_copy(); rdy_ = CreateEventW(NULL, TRUE, FALSE, RDY);
    for (i = 0; i < 6; i++) if (CASE("WinExec.%s", hn[h[i]])) { o_[0] = 0; ResetEvent(rdy_); snprintf(a, sizeof a, "\"%ls\" idle_ %d", gui_, h[i]); SetLastError(SEED); t = GetTickCount(); r = WinExec(a, SW_SHOWNOACTIVATE); e = GetLastError(); t = GetTickCount() - t; SAY("%s ready=%d", took(t), WaitForSingleObject(rdy_, 0) == 0); SAY(" result=%lu", r > 31 ? 33ul : r); if (e == SEED) SAY(" last error kept"); else SAY(" last error=%lu", e); r = newest_child(); if (r) stop_name(r); put_row(); }
    if (CASE("WinExec.console_program")) { o_[0] = 0; ResetEvent(rdy_); snprintf(a, sizeof a, "\"%ls\" idle_ 0", me); t = GetTickCount(); r = WinExec(a, SW_HIDE); t = GetTickCount() - t; SAY("%s ready=%d", took(t), WaitForSingleObject(rdy_, 0) == 0); SAY(" result=%lu", r > 31 ? 33ul : r); r = newest_child(); if (r) stop_name(r); put_row(); }
    for (i = 0; i < 3; i++) if (CASE("ShellExecuteEx.WAITFORINPUTIDLE.%s", hn[h[i]])) { SHELLEXECUTEINFOW s; WCHAR p[20]; BOOL ok; o_[0] = 0; ResetEvent(rdy_); memset(&s, 0, sizeof s); s.cbSize = sizeof s; s.fMask = 0x02000000 | SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC; s.lpFile = gui_; _snwprintf(p, 20, L"idle_ %d", h[i]); s.lpParameters = p; s.nShow = SW_SHOWNOACTIVATE; ((HRESULT (WINAPI *)(void *, DWORD))GET(LoadLibraryW(L"ole32.dll"), "CoInitializeEx"))(NULL, 2); t = GetTickCount(); ok = ((BOOL (WINAPI *)(SHELLEXECUTEINFOW *))GET(LoadLibraryW(L"shell32.dll"), "ShellExecuteExW"))(&s); t = GetTickCount() - t; SAY("%s ready=%d ok=%d", took(t), WaitForSingleObject(rdy_, 0) == 0, ok); stop(s.hProcess); put_row(); }
}
/* ==== display ==== */
static char *mask(char *s) { char *p; int i; for (p = s; (p = strchr(p, '{')) != NULL && strlen(p) > 37 && p[37] == '}'; p += 38) if (_strnicmp(p, "{4d36e968", 9)) for (i = 1; i < 37; i++) if (p[i] != '-') p[i] = 'x'; return s; }
static void dump_key(const char *what, HKEY k)
{
    char n[200]; static BYTE d[4096]; char x[900]; DWORD i, cn, cd, ty; size_t l; if (CASE("%s.count", what)) { DWORD v = 0, s = 0; RegQueryInfoKeyW(k, NULL, NULL, NULL, &s, NULL, NULL, &v, NULL, NULL, NULL, NULL); o_[0] = 0; SAY("values=%lu subkeys=%lu", v, s); put_row(); }
    for (i = 0; cn = sizeof n, cd = sizeof d - 2, memset(d, 0, 300), RegEnumValueA(k, i, n, &cn, NULL, &ty, d, &cd) == 0; i++) if (CASE("%s.%s", what, *n ? n : "(default)")) { o_[0] = 0; SAY("type=%lu size=%lu ", ty, cd); if (ty == 1 || ty == 2 || ty == 6 || ty == 7) { d[cd] = 0; for (l = 0; l + 1 < cd; l++) if (!d[l]) d[l] = '|'; snprintf(x, sizeof x, "%.600s", (char *)d); SAY("%s", mask(x)); } else for (l = 0; l < cd && l < 32; l++) SAY("%02X", d[l]); put_row(); }
    for (i = 0; cn = sizeof n, RegEnumKeyExA(k, i, n, &cn, NULL, NULL, NULL, NULL) == 0 && i < 30; i++) if (CASE("%s.subkey.%s", what, n)) { o_[0] = 0; SAY("yes"); put_row(); }
}
static void grp_display(int arg)
{
    static const WCHAR cls[] = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}"; HKEY k, s; WCHAR n[300]; int i; char w[60]; DISPLAY_DEVICEW d; (void)arg;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, cls, 0, KEY_READ, &k) == 0) { dump_key("class", k); for (i = 0; i < 4; i++) { _snwprintf(n, 300, L"%04d", i); if (RegOpenKeyExW(k, n, 0, KEY_READ, &s) == 0) { snprintf(w, sizeof w, "class.%04d", i); dump_key(w, s); RegCloseKey(s); } } RegCloseKey(k); }
    for (i = 0; i < 6; i++) { d.cb = sizeof d; if (!UF(BOOL, "EnumDisplayDevicesW", const WCHAR *, DWORD, DISPLAY_DEVICEW *, DWORD)(NULL, (DWORD)i, &d, 0)) break;
        if (CASE("adapter_%d", i)) { char x[300]; o_[0] = 0; SAY("name=%ls string=%ls flags=%lX", d.DeviceName, d.DeviceString, d.StateFlags); snprintf(x, sizeof x, "%ls", d.DeviceID); SAY(" id=%s", x); snprintf(x, sizeof x, "%ls", d.DeviceKey); SAY(" key=%s", mask(x)); put_row(); }
        if (_wcsnicmp(d.DeviceKey, L"\\Registry\\Machine\\", 18)) continue;
        if (CASE("adapter_%d.link", i)) { DWORD ty = 0, c = sizeof n - 2; LONG e; memset(n, 0, sizeof n); o_[0] = 0; e = RegOpenKeyExW(HKEY_LOCAL_MACHINE, d.DeviceKey + 18, REG_OPTION_OPEN_LINK, KEY_READ, &s); SAY("open=%ld", e); if (!e) { char x[300]; e = RegQueryValueExW(s, L"SymbolicLinkValue", NULL, &ty, (BYTE *)n, &c); snprintf(x, sizeof x, "%ls", n); SAY(" SymbolicLinkValue=%ld type=%lu %s", e, ty, mask(x)); RegCloseKey(s); } put_row(); }
        if (i < 2 && RegOpenKeyExW(HKEY_LOCAL_MACHINE, d.DeviceKey + 18, 0, KEY_READ, &s) == 0) { snprintf(w, sizeof w, "adapter_%d.key", i); dump_key(w, s); RegCloseKey(s); }
        d.cb = sizeof d; if (UF(BOOL, "EnumDisplayDevicesW", const WCHAR *, DWORD, DISPLAY_DEVICEW *, DWORD)(d.DeviceName, 0, &d, 0) && CASE("adapter_%d.monitor", i)) { char x[300]; o_[0] = 0; snprintf(x, sizeof x, "%ls", d.DeviceKey); SAY("string=%ls flags=%lX key=%s", d.DeviceString, d.StateFlags, mask(x)); put_row(); } }
}
/* ==== power ==== */
static void grp_power(int arg)
{
    typedef struct { ULONG Number, MaxMhz, CurrentMhz, MhzLimit, MaxIdleState, CurrentIdleState; } PPI; static PPI p[80]; SYSTEM_INFO si; DWORD i; LONG r; LONG (WINAPI *f)(int, void *, ULONG, void *, ULONG) = GET(LoadLibraryW(L"powrprof.dll"), "CallNtPowerInformation"); int same = 1; (void)arg; GetSystemInfo(&si);
    if (CASE("CallNtPowerInformation")) { o_[0] = 0; memset(p, 0x55, sizeof p); r = f(11, NULL, 0, p, si.dwNumberOfProcessors * (ULONG)sizeof *p); SAY("status=%lX processors=%lu", r, si.dwNumberOfProcessors); for (i = 1; i < si.dwNumberOfProcessors; i++) if (memcmp(&p[i].MaxMhz, &p[0].MaxMhz, 12)) same = 0; SAY(" the same for all=%d number of the last=%lu MaxMhz=%lu CurrentMhz=%lu MhzLimit=%lu MaxIdleState=%lu CurrentIdleState=%lu", same, p[si.dwNumberOfProcessors - 1].Number, p[0].MaxMhz, p[0].CurrentMhz, p[0].MhzLimit, p[0].MaxIdleState, p[0].CurrentIdleState); put_row(); }
    if (CASE("CallNtPowerInformation.short")) { o_[0] = 0; for (i = 0; i < 3; i++) { memset(p, 0x55, sizeof p); r = f(11, NULL, 0, i == 2 ? NULL : (void *)p, i == 0 ? sizeof *p : i == 1 ? 4 : 0); SAY(" status=%lX first=%lX", r, p[0].MaxMhz == 0x55555555 ? 0x55555555ul : 1ul); } put_row(); }
    if (CASE("registry")) { DWORD v = 0, c = 4; HKEY k; o_[0] = 0; for (i = 0; i < 2; i++) { WCHAR n[100]; _snwprintf(n, 100, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\%lu", i); if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, n, 0, KEY_READ, &k)) break; c = 4; RegQueryValueExW(k, L"~MHz", NULL, NULL, (BYTE *)&v, &c); SAY(" %lu: ~MHz=%lu", i, v); { char s[100] = ""; c = 99; RegQueryValueExA(k, "ProcessorNameString", NULL, NULL, (BYTE *)s, &c); SAY(" %s", s); } RegCloseKey(k); } put_row(); }
    if (CASE("Win32_Processor")) { WCHAR v[MAX_PATH], o[MAX_PATH], c[3 * MAX_PATH]; FILE *t; STARTUPINFOW s; PROCESS_INFORMATION pi; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; char b[500]; DWORD g = 0; HANDLE h; path_in(v, L"p.vbs"); path_in(o, L"p.txt"); t = _wfopen(v, L"wb"); fprintf(t, "For Each p In GetObject(\"winmgmts:\").ExecQuery(\"select * from Win32_Processor\")\r\nWScript.Echo \"MaxClockSpeed=\" & p.MaxClockSpeed & \" CurrentClockSpeed=\" & p.CurrentClockSpeed & \" ExtClock=\" & p.ExtClock & \" cores=\" & p.NumberOfCores & \" logical=\" & p.NumberOfLogicalProcessors\r\nNext\r\n"); fclose(t); h = CreateFileW(o, GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL); memset(&s, 0, sizeof s); s.cb = sizeof s; s.dwFlags = STARTF_USESTDHANDLES; s.hStdOutput = s.hStdError = h; _snwprintf(c, 3 * MAX_PATH, L"cscript.exe //nologo \"%ls\"", v); o_[0] = 0; if (CreateProcessW(NULL, c, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &s, &pi)) { WaitForSingleObject(pi.hProcess, 12000); SetFilePointer(h, 0, NULL, FILE_BEGIN); ReadFile(h, b, 499, &g, NULL); b[g] = 0; for (g = 0; b[g]; g++) if (b[g] < 32) b[g] = ' '; SAY("%s", b); } put_row(); }
}
/* ==== dump ==== */
static LONG dump(DWORD type, const WCHAR *f, int rights) { static BOOL (WINAPI *w)(HANDLE, DWORD, HANDLE, DWORD, void *, void *, void *); HANDLE h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); BOOL ok; DWORD e; (void)rights; if (!w) w = GET(LoadLibraryW(L"dbghelp.dll"), "MiniDumpWriteDump"); SetLastError(0); ok = w(GetCurrentProcess(), GetCurrentProcessId(), h, type, NULL, NULL, NULL); e = GetLastError(); CloseHandle(h); return ok ? 0 : (LONG)e; }
static void grp_dump(int arg)
{
    static const struct { const char *n; DWORD t; } d[] = { { "Normal", 0 }, { "WithDataSegs", 1 }, { "WithFullMemory", 2 }, { "WithHandleData", 4 }, { "FilterMemory", 8 }, { "ScanMemory", 0x10 }, { "WithUnloadedModules", 0x20 }, { "WithIndirectlyReferencedMemory", 0x40 }, { "FilterModulePaths", 0x80 }, { "WithProcessThreadData", 0x100 }, { "WithPrivateReadWriteMemory", 0x200 }, { "WithoutOptionalData", 0x400 }, { "WithFullMemoryInfo", 0x800 }, { "WithThreadInfo", 0x1000 }, { "WithCodeSegs", 0x2000 }, { "WithoutAuxiliaryState", 0x4000 }, { "WithFullAuxiliaryState", 0x8000 }, { "WithPrivateWriteCopyMemory", 0x10000 }, { "IgnoreInaccessibleMemory", 0x20000 }, { "WithTokenInformation", 0x40000 }, { "WithModuleHeaders", 0x80000 }, { "FilterTriage", 0x100000 }, { "WithAvxXStateContext", 0x200000 }, { "WithIptTrace", 0x400000 }, { "ScanInaccessiblePartialPages", 0x800000 }, { "bit_26", 0x4000000 }, { "bit_31", 0x80000000 }, { "full_memory_and_all_infos", 0x1826 }, { "data_segs_handles_unloaded_thread_infos", 0x1025 } }; int i; WCHAR f[MAX_PATH]; HMODULE m; (void)arg; path_in(f, L"d.dmp"); m = LoadLibraryW(L"winmm.dll"); FreeLibrary(m); CreateEventW(NULL, 0, 0, NULL);
    for (i = 0; i < 29; i++) if (CASE("%s", d[i].n)) { LONG e = dump(d[i].t, f, 0); BYTE hd[32], dir[60 * 12]; DWORD g, n = 0, k; char sizes[1600]; HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); LARGE_INTEGER z; char key[260]; size_t l = 0; o_[0] = 0; z.QuadPart = 0; GetFileSizeEx(h, &z); memset(hd, 0, 32); ReadFile(h, hd, 32, &g, NULL); n = *(DWORD *)(hd + 8); if (n > 60) n = 60; SetFilePointer(h, *(LONG *)(hd + 12), NULL, FILE_BEGIN); ReadFile(h, dir, n * 12, &g, NULL); SAY("error=%lX flags=%lX streams:", e, *(DWORD *)(hd + 24)); sizes[0] = 0; for (k = 0; k < n; k++) { SAY(" %lu", *(DWORD *)(dir + 12 * k)); l += (size_t)snprintf(sizes + l, sizeof sizes - l, " %lu:%lu", *(DWORD *)(dir + 12 * k), *(DWORD *)(dir + 12 * k + 4)); } put_row(); snprintf(key, sizeof key, "%s.sizes", g_key); CloseHandle(h); DeleteFileW(f); { char b[1800]; snprintf(b, sizeof b, "file=%lld KiB%s", z.QuadPart >> 10, sizes); line(key, "INFO", "-", "-", b); } }
}
#ifndef Q342_PART
static const Group groups[] = { { "display", grp_display, 0, 0, 10000 }, { "power", grp_power, 0, 0, 20000 }, { "dump", grp_dump, 0, 0, 46000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; (void)grp_idle; (void)grp_winexec; (void)child; return frame_main(argc, argv, groups, 3, "q1440engine"); }
#endif
