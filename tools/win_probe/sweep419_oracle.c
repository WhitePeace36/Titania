/*
 * sweep419_oracle.c - suite "q1440prc27": TerminateThread on a thread inside a DLL's thread notifications (PIP-9), starting programs whose file is open for writing or no PE (PRC-1, 2),
 *   NtCreateUserProcess with a handle list and another parent (PRC-3) and a long command line, CreateProcessA between 40000 and 65535 characters (PRC-4).
 */
#include "q20.h"
#include "run27/one.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
/* ==== detach ==== */
static HANDLE here, go, begun; static volatile DWORD tid2;
static DWORD WINAPI t_nothing(void *x) { SetEvent(x); return 0; }
static DWORD WINAPI t_load(void *x) { HANDLE *e = x; WaitForSingleObject(e[0], INFINITE); LoadLibraryA("version.dll"); SetEvent(e[1]); return 0; }
static DWORD WINAPI t_ask(void *x) { HANDLE *e = x; WaitForSingleObject(e[0], INFINITE); GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtClose"); GetModuleHandleA("b27.dll"); SetEvent(e[1]); return 0; }
static DWORD WINAPI t_exit(void *x) { WaitForSingleObject(x, INFINITE); return 3; }
typedef struct { LONG LockCount, Recursion; HANDLE Owner, Sem; ULONG_PTR Spin; } Cs2;
static void lock_state(const char *n, DWORD dead) { ULONG_PTR *peb = (ULONG_PTR *)((ULONG_PTR *)NtCurrentTeb())[sizeof(void *) == 8 ? 12 : 12]; RTL_CRITICAL_SECTION *c = *(RTL_CRITICAL_SECTION **)((BYTE *)peb + (sizeof(void *) == 8 ? 0x110 : 0xA0)); DWORD o = (DWORD)(ULONG_PTR)c->OwningThread; SAY(" %s:loader_lock_%s,count=%ld,recursion=%ld", n, !o ? "free" : o == dead ? "of_that_thread" : "of_another", c->LockCount, c->RecursionCount); }
static void grp_detach(int arg)
{
    static const char *const wn[] = { "terminated_in_DLL_THREAD_DETACH", "terminated_in_DLL_THREAD_ATTACH", "stays_in_DLL_THREAD_DETACH", "stays_in_DLL_THREAD_ATTACH", "terminated_in_an_FLS_callback", "terminated_while_it_sleeps" }; int i, q; (void)arg;
    for (i = 0; i < 6; i++) for (q = 0; q < 5; q++) if (CASE("%s.%s", wn[i], q == 0 ? "CreateThread" : q == 1 ? "LoadLibrary_of_an_old_thread" : q == 2 ? "GetModuleHandle_GetProcAddress" : q == 3 ? "an_old_thread_ends" : "ExitProcess")) {
        char n[40]; WCHAR f[MAX_PATH]; HANDLE a[2], h, r, w = NULL, ev; DWORD id, z; o_[0] = 0; snprintf(n, 40, "Q27here%lu", GetCurrentProcessId()); here = CreateEventA(NULL, FALSE, FALSE, n); snprintf(n, 40, "Q27go%lu", GetCurrentProcessId()); go = CreateEventA(NULL, TRUE, TRUE, n); a[0] = CreateEventA(NULL, TRUE, FALSE, NULL); a[1] = CreateEventA(NULL, TRUE, FALSE, NULL); ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (q == 1) w = CreateThread(NULL, 0, t_load, a, 0, NULL); if (q == 2) w = CreateThread(NULL, 0, t_ask, a, 0, NULL); if (q == 3) w = CreateThread(NULL, 0, t_exit, a[0], 0, NULL); Sleep(100);
        SetEnvironmentVariableA("Q27_b27", i == 1 || i == 3 ? "qa" : "qd"); beside(f, L"b27.dll"); if (i != 4 && !LoadLibraryW(f)) { SAY(" no DLL %lu", GetLastError()); put_row(); NEXT_PROCESS(); }
        if (i == 5) { r = CreateThread(NULL, 0, t_exit, a[0], 0, &id); Sleep(100); if (q >= 3 || q <= 2) { } } else if (i == 4) { extern DWORD WINAPI t_fls(void *); r = CreateThread(NULL, 0, t_fls, NULL, 0, &id); } else { ResetEvent(go); r = CreateThread(NULL, 0, t_nothing, ev, 0, &id); }
        if (i != 5) SAY(" reached=%lX", WaitForSingleObject(here, 3000)); lock_state("before", id); if (i != 2 && i != 3) { YES("TerminateThread", TerminateThread(r, 9)); SAY(" wait=%lX", WaitForSingleObject(r, 1000)); lock_state("after", id); } SetEvent(go);
        if (i == 2 || i == 3) ResetEvent(go), SetEnvironmentVariableA("Q27_b27", "q"); if (i < 2 || i > 3) SetEvent(go);
        if (q == 4) { HANDLE me; DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &me, 0, FALSE, DUPLICATE_SAME_ACCESS); SAY(" ExitProcess: the row after this one says whether it ended"); put_row(); g_sh->again = 1; ExitProcess(0); }
        if (q == 0) { HANDLE e2 = CreateEventA(NULL, TRUE, FALSE, NULL); h = CreateThread(NULL, 0, t_nothing, e2, 0, &z); SAY(" CreateThread=%s its_routine=%s", h ? "yes" : "no", WaitForSingleObject(e2, 2000) ? "NOT_REACHED_IN_2_S" : "reached"); if (h) SAY(" it_%s", WaitForSingleObject(h, 500) ? "does_not_end" : "ends"); }
        else { SetEvent(a[0]); SAY(" %s", WaitForSingleObject(q == 3 ? w : a[1], 2000) ? "DOES_NOT_COME_BACK_IN_2_S" : "comes_back"); } put_row(); NEXT_PROCESS(); }
}
static void WINAPI f_cb(void *x) { (void)x; SetEvent(here); Sleep(INFINITE); }
DWORD WINAPI t_fls(void *x) { DWORD i = FlsAlloc(f_cb); (void)x; FlsSetValue(i, (void *)1); return 0; }
/* ==== pipe ==== the probe of the row PIP-9 */
static HANDLE wr_; static BYTE big[8192]; static DWORD WINAPI t_write(void *x) { DWORD n; (void)x; SetEvent(begun); WriteFile(wr_, big, sizeof big, &n, NULL); return 0; }
static void grp_pipe(int arg)
{
    int run, i; (void)arg;
    for (run = 0; run < 6; run++) if (CASE("rounds.%s.%d", run & 1 ? "with_a_DLL" : "plain", run / 2)) { WCHAR f[MAX_PATH]; LARGE_INTEGER fr, a, b; o_[0] = 0; QueryPerformanceFrequency(&fr); SetEnvironmentVariableA("Q27_b27", "q"); if (run & 1) { beside(f, L"b27.dll"); LoadLibraryW(f); } begun = CreateEventA(NULL, FALSE, FALSE, NULL);
        for (i = 0; i < 120; i++) { char n[60]; HANDLE rd, t, e, h; DWORD z; snprintf(n, 60, "\\\\.\\pipe\\q27_%lu_%d_%d", GetCurrentProcessId(), run, i); wr_ = CreateNamedPipeA(n, PIPE_ACCESS_OUTBOUND, PIPE_TYPE_MESSAGE, 1, 4096, 4096, 0, NULL); rd = CreateFileA(n, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); t = CreateThread(NULL, 0, t_write, NULL, 0, NULL); WaitForSingleObject(begun, 1000); Sleep(1);
            CancelSynchronousIo(t); QueryPerformanceCounter(&a); do QueryPerformanceCounter(&b); while ((b.QuadPart - a.QuadPart) * 1000000 / fr.QuadPart < i % 60); TerminateThread(t, 9); WaitForSingleObject(t, 1000); CloseHandle(t); CloseHandle(rd); CloseHandle(wr_);
            e = CreateEventA(NULL, TRUE, FALSE, NULL); h = CreateThread(NULL, 0, t_nothing, e, 0, &z); if (WaitForSingleObject(e, 1500)) { SAY(" NOT_REACHED in round %d (%d us)", i, i % 60); lock_state("then", 0); break; } WaitForSingleObject(h, 1500); CloseHandle(h); CloseHandle(e); }
        if (i == 120) SAY(" 120 rounds: every thread reached its routine"); put_row(); NEXT_PROCESS(); }
}
/* ==== busy ==== */
static void run_it(const WCHAR *f, const WCHAR *args) { STARTUPINFOW s; PROCESS_INFORMATION p; WCHAR c[600]; DWORD x = 0; memset(&s, 0, sizeof s); s.cb = sizeof s; _snwprintf(c, 600, L"\"%ls\"%ls", f, args); SetLastError(SEED); if (!CreateProcessW(f, c, NULL, NULL, FALSE, 0, NULL, NULL, &s, &p)) { SAY(" CreateProcessW=no/%lu", GetLastError()); return; } if (WaitForSingleObject(p.hProcess, 3000)) TerminateProcess(p.hProcess, 0xDEAD); GetExitCodeProcess(p.hProcess, &x); SAY(" CreateProcessW=yes exit=%lX", x); CloseHandle(p.hThread); CloseHandle(p.hProcess); }
static void grp_busy(int arg)
{
    static const struct { const char *n; DWORD acc, sh; int kind; } q[] = { { "nobody", 0, 0, 0 }, { "GENERIC_WRITE.share_all", GENERIC_WRITE, 7, 1 }, { "GENERIC_READ_WRITE.share_all", GENERIC_READ | GENERIC_WRITE, 7, 1 }, { "FILE_APPEND_DATA.share_all", FILE_APPEND_DATA, 7, 1 }, { "GENERIC_READ.share_all", GENERIC_READ, 7, 1 }, { "GENERIC_READ.share_read", GENERIC_READ, 1, 1 }, { "GENERIC_READ.share_nothing", GENERIC_READ, 0, 1 }, { "GENERIC_READ.share_write", GENERIC_READ, 2, 1 }, { "DELETE.share_all", DELETE, 7, 1 }, { "WRITE_ATTRIBUTES.share_nothing", FILE_WRITE_ATTRIBUTES, 0, 1 }, { "GENERIC_EXECUTE.share_read", GENERIC_EXECUTE, 1, 1 }, { "writable_view_without_the_file_handle", GENERIC_READ | GENERIC_WRITE, 7, 2 }, { "DELETE_ON_CLOSE.share_all", GENERIC_READ | DELETE, 7, 3 } };
    int i; WCHAR src[MAX_PATH], sd[MAX_PATH], f[MAX_PATH], leaf[40]; (void)arg; beside(src, L"plain27.exe"); beside(sd, L"b27.dll"); SetEnvironmentVariableA("Q27_b27", "q");
    for (i = 0; i < 13; i++) if (CASE("file_open_with.%s", q[i].n)) { HANDLE h = NULL, m = NULL; void *v = NULL; int k; o_[0] = 0; for (k = 0; k < 2; k++) { _snwprintf(leaf, 40, L"busy27_%d.%ls", i, k ? L"dll" : L"exe"); path_in(f, leaf); CopyFileW(k ? sd : src, f, TRUE); if (q[i].kind) { h = CreateFileW(f, q[i].acc, q[i].sh, NULL, OPEN_EXISTING, q[i].kind == 3 ? FILE_FLAG_DELETE_ON_CLOSE : 0, NULL); SAY(" open=%s", h != INVALID_HANDLE_VALUE ? "yes" : "no"); if (q[i].kind == 2) { m = CreateFileMappingW(h, NULL, PAGE_READWRITE, 0, 0, NULL); v = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0); CloseHandle(m); CloseHandle(h); h = NULL; SAY(" view=%s", v ? "yes" : "no"); } }
        if (!k) run_it(f, L" 0"); else { HMODULE l; SetLastError(SEED); l = LoadLibraryW(f); if (l) SAY(" LoadLibraryW=yes"); else SAY(" LoadLibraryW=no/%lu", GetLastError()); } if (v) UnmapViewOfFile(v); if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); v = NULL; h = NULL; } put_row(); }
}
/* ==== kinds ==== a file of 0x400 bytes that is no PE */
static void grp_kinds(int arg)
{
    static const char *const n[] = { "empty", "MZ_only", "MZ_64_bytes_e_lfanew_0", "MZ_e_lfanew_behind_the_end", "MZ_e_lfanew_to_text", "NE", "NE_for_Windows", "NE_for_OS2", "LE", "LX", "PE_signature_only", "PE_ARM64", "PE_ARM", "PE_IA64", "PE_i386_DLL_flag", "text", "ZM", "MZ_DOS_program", "PE_subsystem_native", "PE_subsystem_0", "PE_not_executable_flag", "zeros" }; int i, e; WCHAR src[MAX_PATH], f[MAX_PATH], leaf[40]; (void)arg; beside(src, L"plain27.exe");
    for (i = 0; i < 22; i++) for (e = 0; e < 3; e++) if (CASE("%s.%s", n[i], e == 0 ? "exe" : e == 1 ? "com" : "bin")) { static BYTE b[0x10000]; DWORD len = 0x400, w; HANDLE h; o_[0] = 0; memset(b, 0, sizeof b); b[0] = 'M'; b[1] = 'Z'; b[2] = 0x90; b[4] = 3; b[8] = 4; b[0xC] = 0xFF; b[0xD] = 0xFF; b[0x18] = 0x40; b[0x3C] = 0x80; { IMAGE_DOS_HEADER *d = (void *)b;
        switch (i) { case 0: len = 0; break; case 1: len = 2; break; case 2: len = 64; b[0x3C] = 0; break; case 3: d->e_lfanew = 0x10000; break; case 4: memcpy(b + 0x80, "text", 4); break; case 5: memcpy(b + 0x80, "NE", 2); break; case 6: case 7: memcpy(b + 0x80, "NE\5\0", 4); b[0x80 + 0x36] = i == 6 ? 2 : 1; b[0x80 + 0x3F] = 3; b[0x80 + 0xC] = 2; break; case 8: memcpy(b + 0x80, "LE", 2); break; case 9: memcpy(b + 0x80, "LX", 2); break; case 10: memcpy(b + 0x80, "PE\0\0", 4); break; case 15: memcpy(b, "hello, text", 11); break; case 16: b[0] = 'Z'; b[1] = 'M'; break; case 17: b[0x3C] = 0; b[0x18] = 0x1C; memcpy(b + 0x40, "\xB8\x00\x4C\xCD\x21", 5); break; case 21: memset(b, 0, sizeof b); break; }
        if ((i >= 11 && i <= 14) || (i >= 18 && i <= 20)) { IMAGE_NT_HEADERS *t; h = CreateFileW(src, GENERIC_READ, 1, NULL, OPEN_EXISTING, 0, NULL); len = 0; ReadFile(h, b, sizeof b, &len, NULL); CloseHandle(h); t = (void *)(b + d->e_lfanew); if (i == 11) t->FileHeader.Machine = 0xAA64; if (i == 12) t->FileHeader.Machine = 0x1C4; if (i == 13) t->FileHeader.Machine = 0x200; if (i == 14) t->FileHeader.Characteristics |= IMAGE_FILE_DLL; if (i == 18) t->OptionalHeader.Subsystem = 1; if (i == 19) t->OptionalHeader.Subsystem = 0; if (i == 20) t->FileHeader.Characteristics &= ~IMAGE_FILE_EXECUTABLE_IMAGE; } }
        _snwprintf(leaf, 40, L"kind27_%d.%ls", i, e == 0 ? L"exe" : e == 1 ? L"com" : L"bin"); path_in(f, leaf); h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); if (len) WriteFile(h, b, len, &w, NULL); CloseHandle(h); run_it(f, L" 0"); if (!e) { DWORD t = 0; SetLastError(SEED); if (GetBinaryTypeW(f, &t)) SAY(" GetBinaryType=%lu", t); else SAY(" GetBinaryType=no/%lu", GetLastError()); } put_row(); }
}
/* ==== ansi ==== */
static void grp_ansi(int arg)
{
    static const int ln[] = { 32766, 32767, 40000, 40001, 50000, 65532, 65533, 65534, 65535, 65536, 70000 }; int i, app; WCHAR w[MAX_PATH]; char me[MAX_PATH]; (void)arg; beside(w, L"plain27.exe"); WideCharToMultiByte(CP_ACP, 0, w, -1, me, MAX_PATH, NULL, NULL);
    for (app = 0; app < 2; app++) for (i = 0; i < 11; i++) if (CASE("CreateProcessA.%s.%d_characters", app ? "with_application_name" : "command_line_only", ln[i])) { char *c = malloc(ln[i] + 1); STARTUPINFOA s; PROCESS_INFORMATION p; int k = snprintf(c, MAX_PATH, "\"%s\" 0 ", me); memset(c + k, 'x', ln[i] - k); c[ln[i]] = 0; memset(&s, 0, sizeof s); s.cb = sizeof s; o_[0] = 0; SetLastError(SEED); if (CreateProcessA(app ? me : NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &s, &p)) { DWORD x = 0; WaitForSingleObject(p.hProcess, 3000); GetExitCodeProcess(p.hProcess, &x); SAY(" yes exit=%lX", x); } else SAY(" no/%lu", GetLastError()); put_row(); }
}
/* ==== nt ==== */
typedef struct { ULONG_PTR a; SIZE_T n; ULONG_PTR v; SIZE_T *r; } PsAt; typedef struct { SIZE_T total; PsAt a[4]; } PsList;
static LONG nt_start(const WCHAR *f, const WCHAR *cmd, USHORT cmdlen, HANDLE parent, HANDLE *list, int nlist, ULONG pflags, DWORD *code, LONG *params)
{
    WCHAR nt[MAX_PATH + 8]; UStr im, cl, img; void *pp = NULL; PsList l; ULONG_PTR info[16]; HANDLE p = NULL, t = NULL; LONG s; int n = 0; _snwprintf(nt, MAX_PATH + 8, L"\\??\\%ls", f); ustr(&img, nt); ustr(&im, f); cl.Buffer = (WCHAR *)cmd; cl.Length = cmdlen; cl.MaximumLength = (USHORT)(cmdlen >= 65534 ? 65534 : cmdlen + 2);
    s = NT(LONG, "RtlCreateProcessParametersEx", void **, UStr *, UStr *, UStr *, UStr *, void *, UStr *, UStr *, UStr *, UStr *, ULONG)(&pp, &im, NULL, NULL, &cl, GetEnvironmentStringsW(), NULL, NULL, NULL, NULL, 1); *params = s; if (s < 0) return s;
    memset(&l, 0, sizeof l); memset(info, 0, sizeof info); info[0] = sizeof(void *) == 8 ? 0x58 : 0x48; l.a[n].a = 0x20005; l.a[n].n = img.Length; l.a[n++].v = (ULONG_PTR)img.Buffer; if (parent) { l.a[n].a = 0x60000; l.a[n].n = sizeof parent; l.a[n++].v = (ULONG_PTR)parent; } if (nlist) { l.a[n].a = 0x2000B; /* 0x2000A are the standard handles (push 61 asked that) */ l.a[n].n = nlist * sizeof(HANDLE); l.a[n++].v = (ULONG_PTR)list; } l.total = sizeof(SIZE_T) + n * sizeof(PsAt);
    s = NT(LONG, "NtCreateUserProcess", HANDLE *, HANDLE *, ULONG, ULONG, void *, void *, ULONG, ULONG, void *, void *, void *)(&p, &t, 0x2000000, 0x2000000, NULL, NULL, pflags, 0, pp, info, &l); *code = 0; if (s >= 0) { if (WaitForSingleObject(p, 3000)) TerminateProcess(p, 0xDEAD); GetExitCodeProcess(p, code); CloseHandle(p); CloseHandle(t); } return s;
}
static int valid_in(HANDLE p, HANDLE v) { HANDLE d; if (!DuplicateHandle(p, v, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS)) return 0; CloseHandle(d); return 1; }
static void grp_nt(int arg)
{
    static const char *const vn[] = { "only_in_the_caller", "only_in_the_parent", "in_both", "in_none", "in_the_parent_not_inheritable", "no_list" }; int v, l, k; WCHAR f[MAX_PATH]; static WCHAR c[33000]; (void)arg; beside(f, L"plain27.exe");
    for (l = 0; l < 3; l++) for (v = 0; v < 6; v++) if (CASE("%s.%s", l == 0 ? "another_parent.INHERIT_HANDLES" : l == 1 ? "another_parent.flags_0" : "no_parent_named.INHERIT_HANDLES", vn[v])) { STARTUPINFOW si; PROCESS_INFORMATION pp; HANDLE mine[200], theirs[200], val = NULL; DWORD x; LONG st, par; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; o_[0] = 0; memset(&si, 0, sizeof si); si.cb = sizeof si;
        _snwprintf(c, 600, L"\"%ls\" 5000", f); CreateProcessW(f, c, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pp); for (k = 0; k < 200; k++) { mine[k] = CreateEventW(&sa, TRUE, FALSE, NULL); theirs[k] = NULL; if (v != 0 && v != 3) DuplicateHandle(GetCurrentProcess(), mine[k], pp.hProcess, &theirs[k], 0, v != 4, DUPLICATE_SAME_ACCESS); }
        if (v == 0) val = mine[199]; if (v == 1 || v == 4) { val = theirs[199]; for (k = 0; k < 200; k++) CloseHandle(mine[k]); } if (v == 2) for (k = 0; k < 200 && !val; k++) { int j; for (j = 0; j < 200; j++) if (mine[k] == theirs[j]) val = mine[k]; } if (v == 3) val = (HANDLE)(ULONG_PTR)0x7FF0;
        if (v != 5) SAY(" in_the_caller=%d in_the_parent=%d", valid_in(GetCurrentProcess(), val), valid_in(pp.hProcess, val)); _snwprintf(c, 600, L"\"%ls\" 0", f); st = nt_start(f, c, (USHORT)(2 * wcslen(c)), l < 2 ? pp.hProcess : NULL, &val, v == 5 ? 0 : 1, l == 1 ? 0 : 4, &x, &par); SAY(" NtCreateUserProcess=%lX exit=%lX", (unsigned long)st, x); put_row(); TerminateProcess(pp.hProcess, 0); CloseHandle(pp.hProcess); CloseHandle(pp.hThread); if (v != 1 && v != 4) for (k = 0; k < 200; k++) CloseHandle(mine[k]); }
    { static const int ln[] = { 20, 60000, 65000, 65530, 65532, 65534, 65533 }; for (k = 0; k < 7; k++) if (CASE("command_line_of_%d_bytes", ln[k])) { DWORD x = 0; LONG par = 0, st; int i; o_[0] = 0; for (i = 0; i < 32767; i++) c[i] = i % 9 ? L'x' : L' '; c[32767] = 0; c[0] = L'p'; st = nt_start(f, c, (USHORT)ln[k], NULL, NULL, 0, 0, &x, &par); SAY(" RtlCreateProcessParametersEx=%lX NtCreateUserProcess=%lX exit=%lX", (unsigned long)par, (unsigned long)st, x); put_row(); } }
}
#ifndef Q419_PART
static const Group groups[] = { { "detach", grp_detach, 0, 0, 60000 }, { "pipe", grp_pipe, 0, 0, 20000 }, { "busy", grp_busy, 0, 0, 12000 }, { "kinds", grp_kinds, 0, 0, 14000 }, { "ansi", grp_ansi, 0, 0, 10000 }, { "nt", grp_nt, 0, 0, 14000 } };
int main(int argc, char **argv) { SetEnvironmentVariableA("Q27_quiet", "1"); (void)grp_env; (void)sv_run; (void)drop; (void)run_lines; (void)one; (void)restart_rows; (void)tid2; return frame_main(argc, argv, groups, 6, "q1440prc27"); }
#endif
