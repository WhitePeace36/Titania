/*
 * sweep181_oracle.c - suite "q1440rest": what is left of questions 155, 157, 161 and 163.
 *   ws       SetProcessWorkingSetSize: rounding, smallest values, odd pairs; limits above 4 GiB for a 32-bit process (x64 only)
 *   guard    does ReadProcessMemory or WriteProcessMemory use up a guard page, in this process and in a child
 *   base     the base priority of another process
 *   hive     a registry file whose stored security descriptor is damaged: load, open, read the descriptor, load once more
 *   task     an InteractiveTokenOrPassword task of the logged-on user, registered without a password
 *   deep     an exception out of a callback, and a C++ throw, with little stack left; a stack overflow through nested callbacks
 * Frame and output: see q1440.h.
 */
#define COBJMACROS
#include "q1440.h"
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <taskschd.h>
#include <sddl.h>
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#ifndef STACK_SIZE_PARAM_IS_A_RESERVATION
#define STACK_SIZE_PARAM_IS_A_RESERVATION 0x10000
#endif
static WCHAR g_self[MAX_PATH];
static BOOL child(const WCHAR *exe, WCHAR *cmd, DWORD fl, PROCESS_INFORMATION *pi) { STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si; return CreateProcessW(exe, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW | fl, NULL, NULL, &si, pi); }
static BOOL sleeper(PROCESS_INFORMATION *pi, DWORD fl) { WCHAR c[MAX_PATH + 20]; _snwprintf(c, MAX_PATH + 20, L"\"%ls\" sleep", g_self); return child(g_self, c, fl, pi); }
static void end(PROCESS_INFORMATION *pi) { TerminateProcess(pi->hProcess, 0); WaitForSingleObject(pi->hProcess, 2000); CloseHandle(pi->hThread); CloseHandle(pi->hProcess); }

/* ==== working set ==== */
static void grp_ws(int arg)
{
    static const SIZE_T v[][2] = { { 0, 0 }, { 0, 1 }, { 1, 1 }, { 0, 4096 }, { 4096, 4096 }, { 19 * 4096, 40 * 4096 }, { 20 * 4096, 40 * 4096 }, { 0, 20 * 4096 }, { 0, 40 * 4096 }, { 0, 41 * 4096 }, { 0, 60 * 4096 }, { 0, 61 * 4096 }, { 0, 62 * 4096 }, { 0, 70 * 4096 }, { 0, 100 * 4096 }, { 50 * 4096, 50 * 4096 }, { 50 * 4096, 51 * 4096 }, { 50 * 4096, 57 * 4096 }, { 50 * 4096, 58 * 4096 }, { 50 * 4096, 59 * 4096 }, { 50 * 4096, 60 * 4096 }, { 50 * 4096, 70 * 4096 }, { 50 * 4096 + 1, 200 * 4096 + 1 }, { 50 * 4096 + 4095, 200 * 4096 + 4095 },
        { 0x123456, 0x345678 }, { 200 * 4096, 100 * 4096 }, { (SIZE_T)-1, (SIZE_T)-1 }, { (SIZE_T)-1, 0x100000 }, { 0x100000, (SIZE_T)-1 }, { (SIZE_T)-2, (SIZE_T)-2 }, { 0x100000, (SIZE_T)-2 }, { 0x100000, (SIZE_T)-4096 }, { 0x100000, (SIZE_T)-4097 }, { 0x100000, 0x7FFFF000 }, { 0x7FFFF000, 0x7FFFFFFF } };
    static const DWORD fl[] = { 0, 1, 2, 4, 8, 3, 12, 9, 6, 5, 10, 16, 0x80000000u }; static const struct { ULONGLONG a, b; } big[] = { { 0x100000, 0x100000000ULL }, { 0x100000, 0x140000000ULL }, { 0x100000, 0xFFFFF000ULL }, { 0x100000, 0xFFFFFFFFULL }, { 0x100000, 0x8000000000ULL }, { 0x100000000ULL, 0x200000000ULL } };
    int i, k; SIZE_T a, b; DWORD f; PROCESS_INFORMATION pi; (void)arg;
    if (CASE("start")) { a = b = 0; f = 99; CALL(GetProcessWorkingSetSizeEx(GetCurrentProcess(), &a, &b, &f)); ROW("min=%llu max=%llu flags=%lX page=4096", (ULONGLONG)a, (ULONGLONG)b, f); }
    for (k = 0; k < 2; k++) for (i = 0; i < (int)(sizeof v / sizeof *v); i++) {
        SIZE_T a0 = 0, b0 = 0; HANDLE p = GetCurrentProcess(); if (!CASE("%s.%llX_%llX", k ? "child" : "own", (ULONGLONG)v[i][0], (ULONGLONG)v[i][1])) continue; if (k) { if (!sleeper(&pi, CREATE_SUSPENDED)) { SKIPROW("no child"); continue; } p = pi.hProcess; }
        SetProcessWorkingSetSize(p, 0x32000, 0x159000); GetProcessWorkingSetSize(p, &a0, &b0); CALL(SetProcessWorkingSetSize(p, v[i][0], v[i][1])); a = b = 0; f = 99; GetProcessWorkingSetSizeEx(p, &a, &b, &f); ROW("before %llu/%llu; now min=%llu max=%llu flags=%lX (pages %llu/%llu)", (ULONGLONG)a0, (ULONGLONG)b0, (ULONGLONG)a, (ULONGLONG)b, f, (ULONGLONG)a / 4096, (ULONGLONG)b / 4096); if (k) end(&pi);
    }
    for (i = 0; i < 13; i++) { if (!CASE("flags.%lX", fl[i])) continue; SetProcessWorkingSetSizeEx(GetCurrentProcess(), 0x32000, 0x159000, 10); CALL(SetProcessWorkingSetSizeEx(GetCurrentProcess(), 0x100000, 0x200000, fl[i])); a = b = 0; f = 99; GetProcessWorkingSetSizeEx(GetCurrentProcess(), &a, &b, &f); ROW("now min=%llu max=%llu flags=%lX", (ULONGLONG)a, (ULONGLONG)b, f); }
    if (sizeof(void *) == 8) for (i = 0; i < 6; i++) for (k = 0; k < 2; k++) {
        WCHAR c[600], out[MAX_PATH], exe[MAX_PATH]; char r[200] = "-"; HANDLE h; DWORD n = 0; if (k && i > 2) continue; if (!CASE("of_a_%s_process.%llX_%llX", k ? "32-bit_that_asks_itself" : "32-bit", big[i].a, big[i].b)) continue;
        path_in(out, L"ws.txt"); DeleteFileW(out); GetWindowsDirectoryW(exe, MAX_PATH); wcscat(exe, k ? L"\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe" : L"\\SysWOW64\\cmd.exe"); _snwprintf(c, 600, k ? L"\"%ls\" -NoProfile -Command \"$p=Get-Process -Id $PID; Set-Content -Encoding ascii -LiteralPath '%ls' ('size '+[IntPtr]::Size+' min '+$p.MinWorkingSet+' max '+$p.MaxWorkingSet)\"" : L"\"%ls\" /c exit", exe, out);
        if (!child(exe, c, CREATE_SUSPENDED, &pi)) { SKIPROW("no child"); continue; } CALL(SetProcessWorkingSetSize(pi.hProcess, (SIZE_T)big[i].a, (SIZE_T)big[i].b)); a = b = 0; GetProcessWorkingSetSize(pi.hProcess, &a, &b);
        if (k) { ResumeThread(pi.hThread); WaitForSingleObject(pi.hProcess, 12000); h = CreateFileW(out, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) { ReadFile(h, r, 199, &n, NULL); CloseHandle(h); r[n] = 0; r[strcspn(r, "\r\n")] = 0; } } ROW("seen from outside: min=%llX max=%llX; by itself: %s", (ULONGLONG)a, (ULONGLONG)b, r); end(&pi);
    }
}

/* ==== guard pages ==== */
static void grp_guard(int arg)
{
    static const char *const on[] = { "ReadProcessMemory", "ReadProcessMemory.from_the_page_before", "WriteProcessMemory", "WriteProcessMemory.from_the_page_before", "Toolhelp32ReadProcessMemory", "NtReadVirtualMemory" }; static const DWORD pr[] = { PAGE_READWRITE | PAGE_GUARD, PAGE_READONLY | PAGE_GUARD, PAGE_NOACCESS, PAGE_EXECUTE_READ | PAGE_GUARD }; int w, o, p; (void)arg;
    for (w = 0; w < 2; w++) for (p = 0; p < 4; p++) for (o = 0; o < 6; o++) {
        PROCESS_INFORMATION pi; HANDLE h = GetCurrentProcess(); BYTE *m, b[4096]; MEMORY_BASIC_INFORMATION q, q2; DWORD old; SIZE_T n = 77, n2 = 77; BOOL again; DWORD e2; if (!CASE("%s.%lX.%s", w ? "child" : "own", pr[p], on[o])) continue; if (w) { if (!sleeper(&pi, CREATE_SUSPENDED)) { SKIPROW("no child"); continue; } h = pi.hProcess; }
        m = VirtualAllocEx(h, NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); VirtualProtectEx(h, m + 4096, 4096, pr[p], &old); memset(b, 7, sizeof b); memset(&q, 0, sizeof q); memset(&q2, 0, sizeof q2);
        switch (o) { case 0: CALL(ReadProcessMemory(h, m + 4096, b, 16, &n)); break; case 1: CALL(ReadProcessMemory(h, m + 4096 - 8, b, 16, &n)); break; case 2: CALL(WriteProcessMemory(h, m + 4096, b, 16, &n)); break; case 3: CALL(WriteProcessMemory(h, m + 4096 - 8, b, 16, &n)); break;
        case 4: { PF(BOOL, (WINAPI *t))(DWORD, LPCVOID, LPVOID, SIZE_T, SIZE_T *) = GET(GetModuleHandleW(L"kernel32.dll"), "Toolhelp32ReadProcessMemory"); CALL(t(w ? pi.dwProcessId : 0, m + 4096, b, 16, &n)); break; } default: { PF(LONG, (NTAPI *t))(HANDLE, const void *, void *, SIZE_T, SIZE_T *) = GET(GetModuleHandleW(L"ntdll.dll"), "NtReadVirtualMemory"); CALL(t(h, m + 4096, b, 16, &n)); g_ret = (DWORD)g_ret; } }
        VirtualQueryEx(h, m + 4096, &q, sizeof q); { LONGLONG r = g_ret; DWORD e = g_err; SetLastError(0); again = ReadProcessMemory(h, m + 4096, b, 16, &n2); e2 = GetLastError(); VirtualQueryEx(h, m + 4096, &q2, sizeof q2); g_ret = r; g_err = e; }
        ROW("copied=%lld protection now=%lX; a second read=%d/%lu copied=%lld protection=%lX", (LONGLONG)n, q.Protect, again, again ? 0 : e2, (LONGLONG)n2, q2.Protect); VirtualFreeEx(h, m, 0, MEM_RELEASE); if (w) end(&pi);
    }
}

/* ==== base priority ==== */
typedef struct { LONG st; void *peb; ULONG_PTR aff; LONG base; ULONG_PTR pid, ppid; } Basic;
static LONG base_of(HANDLE p, LONG *st) { Basic b; PF(LONG, (NTAPI *q))(HANDLE, int, void *, ULONG, ULONG *) = GET(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"); memset(&b, 0, sizeof b); b.base = -99; *st = q(p, 0, &b, sizeof b, NULL); return b.base; }
static LONG base_listed(DWORD pid)
{
    PF(LONG, (NTAPI *q))(int, void *, ULONG, ULONG *) = GET(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"); static BYTE *b; ULONG n; BYTE *p; if (!b) b = VirtualAlloc(NULL, 0x400000, MEM_COMMIT, PAGE_READWRITE); if (q(5, b, 0x400000, &n)) return -98;
    for (p = b;; p += *(ULONG *)p) { /* NextEntryOffset ... ImageName at 0x38, BasePriority behind it, then the id */ BYTE *x = p + 0x38 + 2 * sizeof(void *); if (*(ULONG_PTR *)(x + sizeof(void *)) == pid) return *(LONG *)x; if (!*(ULONG *)p) return -97; }
}
static void grp_base(int arg)
{
    static const DWORD c[] = { 0, IDLE_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, ABOVE_NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS, REALTIME_PRIORITY_CLASS }; static const char *const wn[] = { "at_creation.suspended", "at_creation.running", "changed_later.suspended", "changed_later.running", "class_of_the_parent" }; int w, i; (void)arg;
    if (CASE("own")) { LONG st, b = base_of(GetCurrentProcess(), &st); CALL(b); ROW("status=%08lX listed=%ld", st, base_listed(GetCurrentProcessId())); }
    for (w = 0; w < 5; w++) for (i = 0; i < 7; i++) {
        PROCESS_INFORMATION pi; LONG st, b; HANDLE l; LONG bl, stl; DWORD cl; if (w == 4 && i == 6) continue; if (!CASE("%s.%lX", wn[w], c[i])) continue; if (w == 4 && c[i]) SetPriorityClass(GetCurrentProcess(), c[i]); if (!sleeper(&pi, (w < 2 ? c[i] : 0) | (w == 0 || w == 2 || w == 4 ? CREATE_SUSPENDED : 0))) { SKIPROW("no child"); continue; } if (w == 4) SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS);
        if (w == 1 || w == 3) Sleep(60); if ((w == 2 || w == 3) && c[i]) SetPriorityClass(pi.hProcess, c[i]); b = base_of(pi.hProcess, &st); l = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId); bl = base_of(l, &stl); cl = GetPriorityClass(pi.hProcess); CALL(b); ROW("status=%08lX class=%lX thread priority=%d; with limited rights %ld/%08lX; listed=%ld", st, cl, GetThreadPriority(pi.hThread), bl, stl, base_listed(pi.dwProcessId)); CloseHandle(l); end(&pi);
    }
}

/* ==== a damaged descriptor in a registry file ==== */
static BYTE *cell_sk(BYTE *f, DWORD n, int which)
{
    DWORD p = 4096, e; while (p + 32 < n && !memcmp(f + p, "hbin", 4)) { DWORD bs = *(DWORD *)(f + p + 8), q = p + 32; e = p + bs; while (q + 24 < e && q + 24 < n) { LONG s = *(LONG *)(f + q); DWORD as = (DWORD)(s < 0 ? -s : s); if (as < 8) break; if (s < 0 && !memcmp(f + q + 4, "sk", 2) && !which--) return f + q + 4; q += as; } p = e; } return NULL;
}
static LONG WINAPI load(const WCHAR *f, HKEY *k) { int i; LONG r = 0; *k = NULL; for (i = 0; i < 40; i++) { r = RegLoadAppKeyW(f, k, KEY_ALL_ACCESS, 0, 0); if (r != ERROR_SHARING_VIOLATION && r != ERROR_LOCK_VIOLATION && r != ERROR_ALREADY_EXISTS) break; Sleep(50); } return r; }
static void drop_logs(const WCHAR *f) { WCHAR x[MAX_PATH + 8]; static const WCHAR *const e[] = { L".LOG1", L".LOG2", L".LOG" }; int i; for (i = 0; i < 3; i++) { _snwprintf(x, MAX_PATH + 8, L"%ls%ls", f, e[i]); SetFileAttributesW(x, FILE_ATTRIBUTE_NORMAL); DeleteFileW(x); } }
static void state_of(HKEY k, char *o)
{
    BYTE d[600]; DWORD n = sizeof d; HKEY s = NULL; LONG r = RegOpenKeyExW(k, L"s", 0, KEY_READ, &s), q = -1; WCHAR *t = NULL; DWORD v = 0, vl = 4; LONG rv = -1; if (!s) { sprintf(o, "open=%ld", r); return; } q = RegGetKeySecurity(s, 7, (PSECURITY_DESCRIPTOR)d, &n); if (!q) ConvertSecurityDescriptorToStringSecurityDescriptorW((PSECURITY_DESCRIPTOR)d, 1, 4, &t, NULL); rv = RegQueryValueExW(s, L"v", NULL, NULL, (BYTE *)&v, &vl);
    if (t) { WCHAR *z; while ((z = wcsstr(t, L"S-1-5-21-")) != NULL) { size_t l = wcscspn(z, L")"); memmove(z + 2, z + l, (wcslen(z + l) + 1) * 2); z[0] = L'm'; z[1] = L'e'; } }
    sprintf(o, "open=%ld value=%ld/%lu descriptor=%ld length=%lu %.150ls", r, rv, v, q, n, t ? t : L"-"); LocalFree(t); RegCloseKey(s);
}
static void grp_hive(int arg)
{
    static const char *const hn[] = { "nothing", "revision_2", "not_self_relative", "owner_offset_past_the_end", "owner_offset_0", "dacl_offset_past_the_end", "dacl_offset_not_aligned", "dacl_size_past_the_end", "dacl_count_1000", "dacl_revision_9", "ace_size_0", "owner_16_subauthorities", "length_field_4", "length_field_huge", "all_zero", "signature_xx", "count_of_users_0" }; int i, w; (void)arg;
    for (w = 0; w < 2; w++) for (i = 0; i < 17; i++) {
        WCHAR f[MAX_PATH]; HKEY k = NULL, s = NULL; LONG r; HANDLE h; DWORD n, x; BYTE *b, *sk, *d, *acl; DWORD v = 42; PSECURITY_DESCRIPTOR sd = NULL; char o1[500] = "-", o2[500] = "-"; LONG r2; int t, same = -1; if (!CASE("%s.%s", w ? "root" : "subkey", hn[i])) continue;
        path_in(f, L"h.dat"); drop_logs(f); DeleteFileW(f); r = load(f, &k); if (r) { char m[40]; sprintf(m, "RegLoadAppKeyW_%ld", r); SKIPROW(m); continue; }
        RegCreateKeyExW(k, L"s", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &s, NULL); RegSetValueExW(s, L"v", 0, REG_DWORD, (BYTE *)&v, 4); ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;KA;;;WD)(A;;KR;;;BU)", 1, &sd, NULL); RegSetKeySecurity(w ? k : s, 4, sd); LocalFree(sd); RegFlushKey(k); RegCloseKey(s); RegCloseKey(k);
        for (t = 0; t < 60; t++) { h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) break; Sleep(50); } if (h == INVALID_HANDLE_VALUE) { SKIPROW("file stays open"); continue; }
        n = GetFileSize(h, NULL); b = VirtualAlloc(NULL, n, MEM_COMMIT, PAGE_READWRITE); ReadFile(h, b, n, &x, NULL); sk = NULL; for (t = 0; t < 8; t++) { BYTE *z = cell_sk(b, n, t); static const BYTE ww[] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 }; DWORD j, l; if (!z) break; l = *(DWORD *)(z + 16); for (j = 0; j + 12 <= l && l < 1000; j++) if (!memcmp(z + 20 + j, ww, 12)) sk = z; }
        if (!sk) { CloseHandle(h); VirtualFree(b, 0, MEM_RELEASE); SKIPROW("no such file format"); continue; }
        d = sk + 20; acl = d + *(DWORD *)(d + 16);
        switch (i) { case 1: d[0] = 2; break; case 2: d[3] &= 0x7F; break; case 3: *(DWORD *)(d + 4) = 0x10000; break; case 4: *(DWORD *)(d + 4) = 0; break; case 5: *(DWORD *)(d + 16) = 0x10000; break; case 6: *(DWORD *)(d + 16) += 1; break; case 7: *(WORD *)(acl + 2) = 0x4000; break; case 8: *(WORD *)(acl + 4) = 1000; break; case 9: acl[0] = 9; break; case 10: *(WORD *)(acl + 8 + 2) = 0; break; case 11: d[*(DWORD *)(d + 4) + 1] = 16; break; case 12: *(DWORD *)(sk + 16) = 4; break; case 13: *(DWORD *)(sk + 16) = 0x7FFFFFF0; break; case 14: memset(d, 0, *(DWORD *)(sk + 16)); break; case 15: memcpy(sk, "xx", 2); break; case 16: *(DWORD *)(sk + 12) = 0; break; }
        SetFilePointer(h, 0, NULL, FILE_BEGIN); WriteFile(h, b, n, &x, NULL); CloseHandle(h); drop_logs(f); CALL(load(f, &k)); if (k) { state_of(k, o1); RegCloseKey(k); }
        { LONGLONG rr = g_ret; for (t = 0; t < 60; t++) { h = CreateFileW(f, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) break; Sleep(50); } if (h != INVALID_HANDLE_VALUE) { BYTE *c = VirtualAlloc(NULL, n, MEM_COMMIT, PAGE_READWRITE); ReadFile(h, c, n, &x, NULL); same = !memcmp(c + (sk - b), sk, 40 + 40); CloseHandle(h); VirtualFree(c, 0, MEM_RELEASE); } drop_logs(f); r2 = load(f, &k); if (k) { state_of(k, o2); RegCloseKey(k); } g_ret = rr; g_err = SEED; }
        ROW("first load: %s; the file's descriptor is unchanged=%d; second load %ld: %s", o1, same, r2, o2); VirtualFree(b, 0, MEM_RELEASE); Sleep(30); drop_logs(f); DeleteFileW(f);
    }
}

/* ==== task ==== */
static const CLSID x_sched = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } }; static const IID x_isvc = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };
static void grp_task(int arg)
{
    static const char *const xn[] = { "InteractiveTokenOrPassword", "InteractiveToken", "Password", "no_LogonType" }, *const pn[] = { "NONE", "PASSWORD", "INTERACTIVE_TOKEN", "INTERACTIVE_TOKEN_OR_PASSWORD" }, *const un[] = { "no_user", "the_user", "the_user_empty_password" }; static const int pt[] = { 0, 1, 3, 6 }; ITaskService *sv = NULL; ITaskFolder *fo = NULL; VARIANT v; HRESULT h; BSTR s; int x, p, u; WCHAR user[300], d[128], me[128]; DWORD mine = 0; (void)arg;
    CoInitialize(NULL); VariantInit(&v); h = CoCreateInstance(&x_sched, NULL, CLSCTX_INPROC_SERVER, &x_isvc, (void **)&sv); if (!h) h = ITaskService_Connect(sv, v, v, v, v); s = SysAllocString(L"\\"); if (!h) h = ITaskService_GetFolder(sv, s, &fo); SysFreeString(s); INFO("folder", "%08lX", h); if (h) return;
    GetEnvironmentVariableW(L"USERDOMAIN", d, 128); GetEnvironmentVariableW(L"USERNAME", me, 128); _snwprintf(user, 300, L"%ls\\%ls", d, me); ProcessIdToSessionId(GetCurrentProcessId(), &mine);
    for (x = 0; x < 4; x++) for (p = 0; p < 4; p++) for (u = 0; u < 3; u++) {
        static WCHAR xml[3000]; WCHAR tn[60], f[MAX_PATH], lt[80]; BSTR bx, nm; VARIANT vu, vp; IRegisteredTask *rt = NULL; IRunningTask *ru = NULL; char o[200] = "-", b[100] = ""; HANDLE q; DWORD n = 0; int t; HRESULT hr = 1; int stored = -1; if (u == 2 && (x || !(p & 1))) continue; 
        /* (few wrong passwords: no locked account) */
        if (!CASE("%s.%s.%s", xn[x], pn[p], un[u])) continue;
        _snwprintf(tn, 60, L"q1440it_%lx_%d%d%d", GetTickCount(), x, p, u); path_in(f, L"task.txt"); DeleteFileW(f); lt[0] = 0; if (x < 3) _snwprintf(lt, 80, L"<LogonType>%hs</LogonType>", xn[x]);
        _snwprintf(xml, 3000, L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Principals><Principal id=\"A\"><UserId>%ls</UserId>%ls</Principal></Principals><Settings><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries></Settings><Actions Context=\"A\"><Exec><Command>\"%ls\"</Command><Arguments>where \"%ls\"</Arguments></Exec></Actions></Task>", user, lt, g_self, f);
        VariantInit(&vu); VariantInit(&vp); if (u) { vu.vt = VT_BSTR; vu.bstrVal = SysAllocString(user); } if (u == 2) { vp.vt = VT_BSTR; vp.bstrVal = SysAllocString(L""); } bx = SysAllocString(xml); nm = SysAllocString(tn); CALL(ITaskFolder_RegisterTask(fo, nm, bx, TASK_CREATE, vu, vp, (TASK_LOGON_TYPE)pt[p], v, &rt));
        if (rt) { ITaskDefinition *df = NULL; IPrincipal *pr = NULL; TASK_LOGON_TYPE l = (TASK_LOGON_TYPE)-1; IRegisteredTask_get_Definition(rt, &df); if (df) { ITaskDefinition_get_Principal(df, &pr); if (pr) { IPrincipal_get_LogonType(pr, &l); IPrincipal_Release(pr); } ITaskDefinition_Release(df); } stored = (int)l;
            hr = IRegisteredTask_Run(rt, v, &ru); for (t = 0; t < 80 && !b[0]; t++) { Sleep(50); q = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (q != INVALID_HANDLE_VALUE) { n = 0; ReadFile(q, b, 99, &n, NULL); b[n] = 0; CloseHandle(q); } }
            if (b[0]) { DWORD se = 0; char st[60] = ""; sscanf(b, "%lu %59s", &se, st); sprintf(o, "session=%s station=%s", se == mine ? "the user's" : se ? "another" : "0", strncmp(st, "Service-", 8) ? st : "Service-"); } if (ru) IRunningTask_Release(ru); IRegisteredTask_Release(rt); ITaskFolder_DeleteTask(fo, nm, 0); }
        SysFreeString(bx); SysFreeString(nm); VariantClear(&vu); VariantClear(&vp); ROWST("stored LogonType=%d Run=%08lX %s", stored, hr, o);
    }
}

/* ==== little stack left ==== */
static int d_api, d_kind; static DWORD d_want; static volatile DWORD d_code; static volatile int d_deep, d_after, d_mode; static HWND d_w; static BYTE d_info[64];
static LONG_PTR left(void) { MEMORY_BASIC_INFORMATION m; char c; VirtualQuery(&c, &m, sizeof m); return &c - (char *)m.AllocationBase; }
static void boom(void)
{
    static PF(void, (WINAPI *cxx))(void *, void *); int one = 1;
    switch (d_kind) { case 0: *(volatile int *)(ULONG_PTR)16 = 1; break; case 1: RaiseException(0xE0001234, 0, 0, NULL); break; default: if (!cxx) cxx = GET(GetModuleHandleW(d_kind == 2 ? L"msvcrt.dll" : L"vcruntime140.dll"), "_CxxThrowException"); cxx(&one, d_info); }
}
static void again(void);
static void inside(void) { if (d_mode) { d_deep++; again(); } else boom(); }
static BOOL CALLBACK cb_mon(HMONITOR m, HDC d, RECT *r, LPARAM l) { (void)m; (void)d; (void)r; (void)l; inside(); return TRUE; } static BOOL CALLBACK cb_win(HWND w, LPARAM l) { (void)w; (void)l; inside(); return TRUE; } static BOOL CALLBACK cb_once(INIT_ONCE *o, void *p, void **c) { (void)o; (void)p; (void)c; inside(); return TRUE; }
static BOOL CALLBACK cb_loc(WCHAR *s) { (void)s; inside(); return TRUE; } static int __cdecl cb_cmp(const void *a, const void *b) { (void)a; (void)b; inside(); return 0; } static LRESULT CALLBACK cb_wnd(HWND w, UINT m, WPARAM a, LPARAM b) { if (m == WM_USER + 7) { inside(); return 0; } return DefWindowProcW(w, m, a, b); }
static void again(void)
{
    INIT_ONCE o = INIT_ONCE_STATIC_INIT; int v[2] = { 1, 2 };
    switch (d_api) { case 0: inside(); break; case 1: EnumDisplayMonitors(NULL, NULL, cb_mon, 0); break; case 2: EnumWindows(cb_win, 0); break; case 3: InitOnceExecuteOnce(&o, cb_once, NULL, NULL); break; case 4: SendMessageW(d_w, WM_USER + 7, 0, 0); break; case 5: EnumSystemLocalesW(cb_loc, LCID_INSTALLED); break; case 6: qsort(v, 2, sizeof *v, cb_cmp); break; }
}
#ifdef _MSC_VER
#pragma warning(disable: 4717)
#endif
static void at_depth(void) { g_exc = 0; TRY again(); CATCH d_code = g_exc; }
static int down(volatile char *q) { volatile char b[600]; b[0] = q ? q[0] : 1; if (left() > (LONG_PTR)d_want) return down(b) + b[0]; at_depth(); return b[0]; }
static DWORD WINAPI deep(void *p) { (void)p; if (d_api == 4) { WNDCLASSW c; memset(&c, 0, sizeof c); c.lpfnWndProc = cb_wnd; c.lpszClassName = L"q1440d"; RegisterClassW(&c); d_w = CreateWindowExW(0, L"q1440d", L"", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL); } if (d_mode) at_depth(); else down(NULL); d_after = 1; return 0; }
static void grp_deep(int arg)
{
    static const char *const an[] = { "no_API", "EnumDisplayMonitors", "EnumWindows", "InitOnceExecuteOnce", "SendMessageW_own_thread", "EnumSystemLocalesW", "qsort" }, *const kn[] = { "access_violation", "RaiseException", "cxx_throw.msvcrt", "cxx_throw.vcruntime140" }; static const DWORD kb[] = { 128, 64, 48, 40, 36, 32, 28, 24, 20, 16, 12 }; int a, k, i; (void)arg; LoadLibraryW(L"msvcrt.dll"); LoadLibraryW(L"vcruntime140.dll");
    for (a = 0; a < 7; a++) { HANDLE t; if (!CASE("overflow_through_nested_callbacks.%s", an[a])) continue; d_api = a; d_mode = 1; d_deep = d_after = 0; d_code = 0; t = CreateThread(NULL, 0x80000, deep, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL); CALL(WaitForSingleObject(t, 8000)); g_err = SEED; g_exc = 0; ROW("(wait) handler code=%08lX went on=%d more than 10 deep=%d", d_code, d_after, d_deep > 10); NEXT_PROCESS(); }
    d_mode = 0;
    for (a = 0; a < 7; a++) for (k = 0; k < 4; k++) for (i = 0; i < 11; i++) {
        HANDLE t; if (a && k == 3) continue; if (!CASE("%s.%s.%lu_KB_left", an[a], kn[k], kb[i])) continue; if (k > 1 && !GetProcAddress(GetModuleHandleW(k == 2 ? L"msvcrt.dll" : L"vcruntime140.dll"), "_CxxThrowException")) { SKIPROW("no such DLL"); continue; }
        d_api = a; d_kind = k; d_want = kb[i] * 1024 + 700; d_after = 0; d_code = 0; t = CreateThread(NULL, 0x40000, deep, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL); CALL(WaitForSingleObject(t, 4000)); g_err = SEED; g_exc = 0; ROW("(wait) handler code=%08lX went on=%d", d_code, d_after); CloseHandle(t);
    }
}
static const Group groups[] = { { "ws", grp_ws, 0, 0, 40000 }, { "guard", grp_guard, 0, 0, 15000 }, { "base", grp_base, 0, 0, 15000 }, { "hive", grp_hive, 0, 0, 30000 }, { "task", grp_task, 0, 0, 40000 }, { "deep", grp_deep, 0, 0, 44000 } };
int main(int argc, char **argv)
{
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    if (argc == 2 && !strcmp(argv[1], "sleep")) { Sleep(10000); return 0; }
    if (argc == 3 && !strcmp(argv[1], "where")) { char b[200], tmp[MAX_PATH + 4]; DWORD s = 0, n; WCHAR st[80] = L"-"; HANDLE h; ProcessIdToSessionId(GetCurrentProcessId(), &s); GetUserObjectInformationW(GetProcessWindowStation(), UOI_NAME, st, sizeof st, &n); snprintf(b, sizeof b, "%lu %ls", s, st); snprintf(tmp, sizeof tmp, "%s.t", argv[2]); h = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, b, (DWORD)strlen(b), &n, NULL); CloseHandle(h); MoveFileA(tmp, argv[2]); return 0; }
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440rest");
}
