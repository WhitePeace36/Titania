/*
 * sweep458_oracle.c - suite "q1440rest29": question 44 (CORE-REST-2): resources written into a file, _cwait and _spawnvp with odd arguments, a DOS device, signs of NaN, power settings, handles NULL, FindFirstChangeNotification.
 */
#include "run29/member.h"
#include <process.h>
#include <powrprof.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#endif
static void when(FILETIME *f, int y) { SYSTEMTIME s; memset(&s, 0, sizeof s); s.wYear = (WORD)y; s.wMonth = 5; s.wDay = 6; SystemTimeToFileTime(&s, f); }
static void look(const WCHAR *f, const WCHAR *l, DWORD *idx, int first)
{
    BY_HANDLE_FILE_INFORMATION i; HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL); SYSTEMTIME c, w; WIN32_FILE_ATTRIBUTE_DATA a; BYTE sd[600]; DWORD n = 0; BYTE b[1024]; DWORD got = 0, sum = 0, o; WCHAR *t = NULL; (void)l;
    if (h == INVALID_HANDLE_VALUE) { SAY(" open/%lu", GetLastError()); return; }
    GetFileInformationByHandle(h, &i); FileTimeToSystemTime(&i.ftCreationTime, &c); FileTimeToSystemTime(&i.ftLastWriteTime, &w); ReadFile(h, b, 1024, &got, NULL); CloseHandle(h); o = *(DWORD *)(b + 0x3C); if (o < 800) sum = *(DWORD *)(b + o + 24 + 64);
    if (first) *idx = i.nFileIndexLow;
    SAY(" attributes=%lX created=%d written=%s links=%lu same_file=%d", i.dwFileAttributes, c.wYear, w.wYear == 2002 ? "2002" : "now", i.nNumberOfLinks, *idx == i.nFileIndexLow); if (l && GetFileAttributesExW(l, 0, &a)) SAY(" link_size_is_the_same=%d", a.nFileSizeLow == i.nFileSizeLow);
    SAY(" checksum=%lX", sum);
    if (GetFileSecurityW(f, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)sd, sizeof sd, &n)) { BOOL (WINAPI *cv)(PSECURITY_DESCRIPTOR, DWORD, SECURITY_INFORMATION, WCHAR **, ULONG *) = (void *)GET(GetModuleHandleW(L"advapi32.dll"), "ConvertSecurityDescriptorToStringSecurityDescriptorW"); if (cv && cv((PSECURITY_DESCRIPTOR)sd, 1, DACL_SECURITY_INFORMATION, &t, NULL)) { SAY(" dacl=%ls", t); LocalFree(t); } }
}
static void grp_res(int arg)
{
    WCHAR f[MAX_PATH], l[MAX_PATH], me[MAX_PATH]; int i; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH);
    static const char *const k[] = { "one_added", "nothing_changed", "discarded", "missing_removed", "missing_removed_and_one_added", "readonly", "one_added.plain_file", "one_added.plain_file_own_dacl", "one_added.system", "one_added.hidden", "one_added.not_indexed" };
    for (i = 0; i < 11; i++) if (CASE("%s", k[i])) {
        HANDLE h, u; FILETIME c, w; DWORD idx = 0, n; BOOL r; WCHAR nm[20]; DWORD sum = 0x12345, o; PSECURITY_DESCRIPTOR sd = sd_of_text("D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;BU)"); BEGIN(); _snwprintf(nm, 20, L"r%d.exe", i); path_in(f, nm); _snwprintf(nm, 20, L"r%d.lnk.exe", i); path_in(l, nm);
        CopyFileW(me, f, FALSE); SetFileAttributesW(f, 128); if (i < 6 || i == 7) SetFileSecurityW(f, DACL_SECURITY_INFORMATION, sd); h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL); SetFilePointer(h, 0x3C, NULL, 0); ReadFile(h, &o, 4, &n, NULL); SetFilePointer(h, o + 24 + 64, NULL, 0); WriteFile(h, &sum, 4, &n, NULL); when(&c, 2001); when(&w, 2002); SetFileTime(h, &c, NULL, &w); CloseHandle(h);
        if (!CreateHardLinkW(l, f, NULL)) SAY(" link/%lu", GetLastError()); SetFileAttributesW(f, i == 5 ? 0x2027 : i < 5 ? 0x2024 : i == 8 ? 0x24 : i == 9 ? 0x22 : i == 10 ? 0x2020 : 0x20); SAY("before:"); look(f, l, &idx, 1);
        SetLastError(SEED); u = BeginUpdateResourceW(f, FALSE); if (!u) { SAY(" | begin/%lu", GetLastError()); put_row(); continue; }
        if (i == 0 || i == 2 || i == 4 || i >= 5) { SetLastError(SEED); r = UpdateResourceW(u, (WCHAR *)RT_RCDATA, MAKEINTRESOURCEW(76), 0x409, (void *)"abc", 3); SAY(" | add=%d", r); }
        if (i == 3 || i == 4) { SetLastError(SEED); r = UpdateResourceW(u, (WCHAR *)RT_RCDATA, MAKEINTRESOURCEW(77), 0x409, NULL, 0); SAY(" | remove_missing=%d", r); if (GetLastError() == SEED) SAY("/kept"); else SAY("/%lu", GetLastError()); }
        SetLastError(SEED); r = EndUpdateResourceW(u, i == 2); SAY(" | end=%d", r); if (!r) SAY("/%lu", GetLastError()); SAY(" after:"); look(f, l, &idx, 0); put_row(); SetFileAttributesW(f, 128); DeleteFileW(f); DeleteFileW(l);
    }
}
typedef int *(__cdecl *ERRF)(void); typedef void (__cdecl *IPHF)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned, uintptr_t); static int nh; static void __cdecl hcount(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned l, uintptr_t r) { (void)a; (void)b; (void)c; (void)l; (void)r; nh++; }
static HMODULE crt; static intptr_t cwh; static intptr_t cwr; static int cwe, cws;
static DWORD WINAPI cw(void *x) { (void)x; cws = 77; *((ERRF)GET(crt, "_errno"))() = 88; cwr = ((intptr_t (__cdecl *)(int *, intptr_t, int))GET(crt, "_cwait"))(&cws, cwh, 0); cwe = *((ERRF)GET(crt, "_errno"))(); return 0; }
static void grp_crt(int arg)
{
    static const WCHAR *const d[] = { L"ucrtbase.dll", L"msvcrt.dll" }; static const intptr_t hs[] = { -1, -2, 0, 0x1234 }; static const char *const hn[] = { "-1", "-2", "0", "1234h" }; static const int md[] = { 77, -1, 5, 3, 0 }; int i, k; (void)arg;
    for (i = 0; i < 2; i++) { crt = LoadLibraryW(d[i]); { void *sh = (void *)GET(crt, "_set_invalid_parameter_handler"); if (sh) ((IPHF (__cdecl *)(IPHF))sh)(hcount); }
        for (k = 0; k < 4; k++) if (CASE("%ls._cwait(%s)", d[i], hn[k])) { HANDLE t; BEGIN(); nh = 0; cwh = hs[k]; t = CreateThread(NULL, 0, cw, NULL, 0, NULL); if (WaitForSingleObject(t, 1000)) { SAY("still waiting after 1 s"); put_row(); NEXT_PROCESS(); } SAY("%d errno=%d status=%d handler=%d", (int)cwr, cwe, cws, nh); put_row(); CloseHandle(t); }
        for (k = 0; k < 5; k++) if (CASE("%ls._spawnvp(%d)", d[i], md[k])) { const char *a[] = { "cmd.exe", "/d", "/c", "echo started>>q29spawn.txt", NULL }; WCHAR dir[MAX_PATH], f[MAX_PATH]; intptr_t r; int e; HANDLE h; BEGIN(); nh = 0; path_in(f, L"q29spawn.txt"); wcscpy(dir, f); *wcsrchr(dir, '\\') = 0; SetCurrentDirectoryW(dir); DeleteFileW(f); *((ERRF)GET(crt, "_errno"))() = 88; r = ((intptr_t (__cdecl *)(int, const char *, const char *const *))GET(crt, "_spawnvp"))(md[k], "cmd.exe", a); e = *((ERRF)GET(crt, "_errno"))(); Sleep(400); h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); SAY("%s errno=%d handler=%d started=%d", r == -1 ? "-1" : r == 0 ? "0" : "a value", e, nh, h != INVALID_HANDLE_VALUE); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); DeleteFileW(f); put_row(); SetCurrentDirectoryW(L"C:\\"); }
        { static const struct { const char *n; double v[2]; } m[] = { { "acos", { 2, 0 } }, { "asin", { 2, 0 } }, { "log10", { -1, 0 } }, { "tgamma", { -1, 0 } }, { "log", { -1, 0 } }, { "sqrt", { -1, 0 } }, { "acosh", { 0.5, 0 } }, { "atanh", { 2, 0 } }, { "log2", { -1, 0 } }, { "log1p", { -2, 0 } }, { "lgamma", { -1, 0 } }, { "sin", { 1e308 * 10, 0 } }, { "cos", { 1e308 * 10, 0 } }, { "tan", { 1e308 * 10, 0 } }, { "y0", { -1, 0 } }, { "_y0", { -1, 0 } }, { "exp", { 0, 0 } } };
          for (k = 0; k < 17; k++) if (CASE("%ls.nan.%s", d[i], m[k].n)) { volatile double x = m[k].v[0]; union { double d; unsigned long long q; } u; union { float f; unsigned q; } v; char nm[20]; void *p = (void *)GET(crt, m[k].n), *q; BEGIN(); snprintf(nm, 20, "%sf", m[k].n); q = (void *)GET(crt, nm); if (p) { u.d = ((double (__cdecl *)(double))p)(x); SAY("double=%016llX", u.q); } else SAY("no double"); if (q) { v.f = ((float (__cdecl *)(float))q)((float)x); SAY(" float=%08X", v.q); } else SAY(" no float"); put_row(); }
          if (CASE("%ls.nan.pow(-1,0.5)", d[i])) { volatile double x = -1, y = 0.5; union { double d; unsigned long long q; } u; BEGIN(); u.d = ((double (__cdecl *)(double, double))GET(crt, "pow"))(x, y); SAY("double=%016llX", u.q); put_row(); }
          if (CASE("%ls.nan.fmod(1,0)", d[i])) { volatile double x = 1, y = 0; union { double d; unsigned long long q; } u; BEGIN(); u.d = ((double (__cdecl *)(double, double))GET(crt, "fmod"))(x, y); SAY("double=%016llX", u.q); put_row(); } }
    }
}
static DWORD WINAPI recov(void *x) { (void)x; return 0; }
static void job_x(void) { char t[200]; DWORD n = GetLogicalDrives(); WCHAR q[MAX_PATH] = L""; DWORD r = QueryDosDeviceW(L"X:", q, MAX_PATH); snprintf(t, 200, "child: X in GetLogicalDrives=%d type=%u query=%d attributes=%lX", (int)(n >> 23 & 1), GetDriveTypeW(L"X:\\"), r != 0, GetFileAttributesW(L"X:\\")); printf("%s", t); }
static void grp_dev(int arg)
{
    WCHAR d[MAX_PATH], q[MAX_PATH]; (void)arg;
    if (CASE("DefineDosDevice.a_folder")) { HANDLE h, o; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; WCHAR of[MAX_PATH]; char t[300] = ""; DWORD n = 0; BOOL r; BEGIN(); path_in(d, L"xdir"); CreateDirectoryW(d, NULL); SAY("before=%d", (int)(GetLogicalDrives() >> 23 & 1)); SetLastError(SEED); r = DefineDosDeviceW(0, L"X:", d); SAY(" define=%d", r); n = QueryDosDeviceW(L"X:", q, MAX_PATH); SAY(" X in GetLogicalDrives=%d type=%u query=%.4ls attributes=%lX", (int)(GetLogicalDrives() >> 23 & 1), GetDriveTypeW(L"X:\\"), n ? q : L"none", GetFileAttributesW(L"X:\\"));
        path_in(of, L"x.txt"); o = CreateFileW(of, GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL); h = member("x", NULL, NULL, o, 0, NULL, NULL); WaitForSingleObject(h, 4000); CloseHandle(h); SetFilePointer(o, 0, NULL, 0); ReadFile(o, t, 299, &n, NULL); t[n] = 0; CloseHandle(o); SAY(" | %s", t); r = DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"X:", d); SAY(" | remove=%d X in GetLogicalDrives=%d", r, (int)(GetLogicalDrives() >> 23 & 1)); put_row(); }
    { static const DWORD ac[] = { PROCESS_ALL_ACCESS, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ, PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ | PROCESS_QUERY_INFORMATION }; static const char *const an[] = { "ALL", "QUERY_LIMITED", "QUERY", "VM_READ", "VM_READ.QUERY_LIMITED", "VM_READ.QUERY" }; int i;
      for (i = 0; i < 6; i++) if (CASE("restart_of_a_child.%s", an[i])) { DWORD pid = 0, sz = 100, fl = 0, iv = 0, cf = 0; HANDLE h, o, e; WCHAR c[100] = L""; APPLICATION_RECOVERY_CALLBACK cb = NULL; void *pa = NULL; HRESULT r; HMODULE k = GetModuleHandleW(L"kernel32.dll"); BEGIN(); h = member("r", NULL, NULL, NULL, 0, &pid, NULL); e = evt("reg", pid); WaitForSingleObject(e, 4000); o = OpenProcess(ac[i], FALSE, pid);
        r = ((HRESULT (WINAPI *)(HANDLE, WCHAR *, DWORD *, DWORD *))GET(k, "GetApplicationRestartSettings"))(o, c, &sz, &fl); SAY("restart=%lX [%ls] size=%lu flags=%lu", (unsigned long)r, c, sz, fl); r = ((HRESULT (WINAPI *)(HANDLE, APPLICATION_RECOVERY_CALLBACK *, void **, DWORD *, DWORD *))GET(k, "GetApplicationRecoveryCallback"))(o, &cb, &pa, &iv, &cf); SAY(" recovery=%lX callback=%d parameter=%d interval=%lu flags=%lu", (unsigned long)r, cb != NULL, (int)(INT_PTR)pa, iv, cf); put_row(); CloseHandle(o); over(h); CloseHandle(e); } }
}
static volatile LONG pc_; static DWORD ptid, pmain; static ULONG ptype, plen, pdata; static GUID pg_; static ULONG CALLBACK pcb(void *c, ULONG t, void *s) { POWERBROADCAST_SETTING *b = s; (void)c; ptid = GetCurrentThreadId(); ptype = t; if (b) { pg_ = b->PowerSetting; plen = b->DataLength; pdata = b->DataLength >= 4 ? *(DWORD *)b->Data : b->Data[0]; } InterlockedIncrement(&pc_); return 0; }
static int pm_; static ULONG pmd; static LRESULT CALLBACK pwp(HWND w, UINT m, WPARAM a, LPARAM l) { if (m == WM_POWERBROADCAST) { pm_++; if (a == 0x8013 && l) pmd = ((POWERBROADCAST_SETTING *)l)->Data[0]; else pmd = 1000 + (ULONG)a; return TRUE; } return DefWindowProcW(w, m, a, l); }
static void grp_power(int arg)
{
    static const GUID g[] = { { 0x6fe69556, 0x704a, 0x47a0, { 0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47 } }, { 0x245d8541, 0x3943, 0x4422, { 0xb0, 0x25, 0x13, 0xa7, 0x84, 0xf6, 0x79, 0xb7 } }, { 0x11111111, 1, 1, { 1, 1, 1, 1, 1, 1, 1, 1 } } }; static const char *const n[] = { "CONSOLE_DISPLAY_STATE", "POWERSCHEME_PERSONALITY", "unknown_guid" }; HMODULE p = LoadLibraryW(L"powrprof.dll"); int i; (void)arg;
    DWORD (WINAPI *reg)(const GUID *, DWORD, HANDLE, void **) = (void *)GET(p, "PowerSettingRegisterNotification"); DWORD (WINAPI *un)(void *) = (void *)GET(p, "PowerSettingUnregisterNotification"); DWORD (WINAPI *ga)(HKEY, GUID **) = (void *)GET(p, "PowerGetActiveScheme"); DWORD (WINAPI *sa)(HKEY, const GUID *) = (void *)GET(p, "PowerSetActiveScheme"); static const GUID high = { 0x8c5e7fda, 0xe8bf, 0x4a96, { 0x9a, 0x85, 0xa6, 0xe2, 0x3a, 0x8c, 0x63, 0x5c } };
    for (i = 0; i < 3; i++) if (CASE("callback.%s", n[i])) { struct { void *cb, *ctx; } s = { (void *)pcb, NULL }; void *h = NULL; DWORD r; LONG c0; GUID *old = NULL; BEGIN(); pc_ = 0; pmain = GetCurrentThreadId(); r = reg(&g[i], 2, &s, &h); c0 = pc_; Sleep(500); SAY("%lu handle=%d | called on return %ld, after 0.5 s %ld", r, h != NULL, c0, pc_); if (pc_) SAY(" thread=%s type=%lX guid_is_the_same=%d length=%lu data=%lX", ptid == pmain ? "the caller" : "another", ptype, !memcmp(&pg_, &g[i], 16), plen, pdata);
        if (i == 1 && ga && !ga(NULL, &old)) { LONG c1 = pc_; r = sa(NULL, &high); Sleep(700); SAY(" | set high performance=%lu calls=%ld data=%lX", r, pc_ - c1, pdata); r = sa(NULL, old); Sleep(300); SAY(" | set back=%lu calls=%ld", r, pc_ - c1); LocalFree(old); } if (h) SAY(" | unregister=%lu", un(h)); put_row(); }
    for (i = 0; i < 2; i++) if (CASE("window.%s", n[i])) { WNDCLASSW c; HWND w; MSG m; void *h = NULL; DWORD r, t; memset(&c, 0, sizeof c); c.lpfnWndProc = pwp; c.lpszClassName = L"q29pw"; RegisterClassW(&c); w = CreateWindowW(L"q29pw", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL); BEGIN(); pm_ = 0; r = reg(&g[i], 0, w, &h); SAY("%lu handle=%d | on return %d", r, h != NULL, pm_); for (t = GetTickCount(); GetTickCount() - t < 500; Sleep(10)) while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); SAY(" after 0.5 s %d data=%lX", pm_, pmd); if (h) un(h); DestroyWindow(w); put_row(); }
}
static void grp_null(int arg)
{
    HANDLE hs[4]; static const char *const n[] = { "NULL", "a_thread", "an_event", "closed" }; int i; (void)arg; hs[0] = NULL; DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &hs[1], 0, FALSE, DUPLICATE_SAME_ACCESS); hs[2] = CreateEventA(NULL, 0, 0, NULL); hs[3] = (HANDLE)(ULONG_PTR)0x7FF4;
#define ONE(name, expr, ...) if (CASE("%s.%s", name, n[i])) { DWORD r; BEGIN(); SetLastError(SEED); r = (DWORD)(expr); SAY("%lu", r); if (GetLastError() == SEED) SAY(" error=kept"); else SAY(" error=%lu", GetLastError()); __VA_ARGS__; put_row(); }
    for (i = 0; i < 4; i++) { BOOL b = 77; USHORT a = 7, m = 7; BOOL (WINAPI *w2)(HANDLE, USHORT *, USHORT *) = (void *)GET(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2");
        ONE("IsWow64Process", IsWow64Process(hs[i], &b), SAY(" out=%d", b)); ONE("IsWow64Process2", w2(hs[i], &a, &m), SAY(" out=%X/%X", a, m)); ONE("GetGuiResources", GetGuiResources(hs[i], 0)); ONE("GetGuiResources.peak", GetGuiResources(hs[i], 2)); ONE("CheckRemoteDebuggerPresent", CheckRemoteDebuggerPresent(hs[i], &b), SAY(" out=%d", b)); ONE("GetPriorityClass", GetPriorityClass(hs[i])); }
}
static void grp_change(int arg)
{
    static const DWORD f[] = { 0, 1, 0x80, 0x81, 0x200, 0x201, 0x1000, 0x1001, 0x17F, 0x1FF, 0xFFF, 0x20, 0x21, 0x40, 0x80000000, 0x80000001, 0xFFFFFFFF, 0x400, 0x800 }; int i; WCHAR d[MAX_PATH]; (void)arg; path_in(d, L"chg"); CreateDirectoryW(d, NULL);
    for (i = 0; i < 19; i++) if (CASE("%lX", f[i])) { HANDLE h; BYTE b[256]; DWORD n = 0, e; BOOL r; OVERLAPPED o; BEGIN(); SetLastError(SEED); h = FindFirstChangeNotificationW(d, FALSE, f[i]); if (h == INVALID_HANDLE_VALUE) SAY("find=refused/%lu", GetLastError()); else { SAY("find=handle"); FindCloseChangeNotification(h); }
        h = CreateFileW(d, 1, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL); memset(&o, 0, sizeof o); o.hEvent = CreateEventA(NULL, 1, 0, NULL); SetLastError(SEED); r = ReadDirectoryChangesW(h, b, sizeof b, FALSE, f[i], NULL, &o, NULL); e = GetLastError(); if (r) SAY(" read=waits"); else SAY(" read=0/%lu", e); if (r) { CancelIo(h); GetOverlappedResult(h, &o, &n, TRUE); } CloseHandle(h); CloseHandle(o.hEvent); put_row(); }
}
static const Group groups[] = { { "res", grp_res, 0, 0, 20000 }, { "crt", grp_crt, 0, 0, 20000 }, { "dev", grp_dev, 0, 0, 20000 }, { "power", grp_power, 0, 0, 12000 }, { "null", grp_null, 0, 0, 5000 }, { "change", grp_change, 0, 0, 5000 } };
int main(int argc, char **argv)
{
    (void)grp_env; (void)sv_run; (void)sv_rows; (void)drop; (void)run_lines; (void)restart_rows; (void)start;
    if (argc > 2 && !strcmp(argv[1], "m")) { if (*argv[2] == 'x') { job_x(); fflush(stdout); return 0; } RegisterApplicationRestart(L"-again 29", 3); RegisterApplicationRecoveryCallback(recov, (void *)(INT_PTR)29, 7000, 0); SetEvent(evt("reg", GetCurrentProcessId())); Sleep(20000); return 0; }
    return frame_main(argc, argv, groups, 6, "q1440rest29");
}
