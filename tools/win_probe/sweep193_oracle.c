/*
 * sweep193_oracle.c - suite "q1440mutex": questions 214 and 215.
 *   tpwait   SetThreadpoolWait, SetThreadpoolWaitEx, RegisterWaitForSingleObject and RtlRegisterWait on a mutex by its owner and name, and
 *            on handles that cannot be waited for; the output handle held 1234h before
 *   link     NtCreateFile of a link that points to itself, with and without a backslash at the end
 *   slash    CreateFileW of names with a backslash at the end below a missing directory and below a file
 *   ktm      a transaction whose target name another process wants to take before the commit
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <winioctl.h>
#include <shellapi.h>
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")

static char g_t[4000]; static int g_tl;
#define T_(...) g_tl += snprintf(g_t + g_tl, sizeof g_t - (size_t)g_tl, __VA_ARGS__)
static void err_(void) { if (g_exc) T_(" EXC:%08lX", (unsigned long)g_exc); else if (g_err == SEED) T_(" error=kept"); else T_(" error=%lu", (unsigned long)g_err); }

/* ==== another process: this program with "role" ==== */
static HANDLE role(const WCHAR *what, const WCHAR *a, const WCHAR *b, HANDLE *ready)
{
    WCHAR me[MAX_PATH], cmd[4 * MAX_PATH]; STARTUPINFOW si; PROCESS_INFORMATION pi; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE ev = CreateEventW(&sa, TRUE, FALSE, NULL);
    GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(cmd, 4 * MAX_PATH, L"\"%ls\" role %ls \"%ls\" \"%ls\" %llu", me, what, a, b, (unsigned long long)(ULONG_PTR)ev);
    memset(&si, 0, sizeof si); si.cb = sizeof si; if (!CreateProcessW(me, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CloseHandle(ev); return NULL; }
    CloseHandle(pi.hThread); if (ready) { HANDLE w[2]; w[0] = ev; w[1] = pi.hProcess; WaitForMultipleObjects(2, w, FALSE, 5000); } CloseHandle(ev); return pi.hProcess;
}
static int put_file(const WCHAR *p, DWORD disp, const char *text) { DWORD n, e = 0; HANDLE h; SetLastError(0); h = CreateFileW(p, GENERIC_WRITE, FILE_SHARE_READ, NULL, disp, 0, NULL); if (h == INVALID_HANDLE_VALUE) return (int)GetLastError(); if (!WriteFile(h, text, (DWORD)strlen(text), &n, NULL)) e = GetLastError(); CloseHandle(h); return (int)e; }
static int role_main(void)
{
    int n; WCHAR **v = CommandLineToArgvW(GetCommandLineW(), &n); const WCHAR *w = v[2], *a = v[3], *b = v[4]; HANDLE ev = (HANDLE)(ULONG_PTR)_wcstoui64(v[5], NULL, 10), m;
    if (!wcsncmp(w, L"mutex", 5)) { m = CreateMutexW(NULL, !wcscmp(w, L"mutex_owned"), a); SetEvent(ev); Sleep(20000); CloseHandle(m); return 0; }
    if (!wcscmp(w, L"create_new")) return put_file(a, CREATE_NEW, "other");
    if (!wcscmp(w, L"create_always")) return put_file(a, CREATE_ALWAYS, "other");
    if (!wcscmp(w, L"mkdir")) return CreateDirectoryW(a, NULL) ? 0 : (int)GetLastError();
    if (!wcscmp(w, L"move")) return MoveFileExW(a, b, 0) ? 0 : (int)GetLastError();
    if (!wcscmp(w, L"move_replace")) return MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING) ? 0 : (int)GetLastError();
    if (!wcscmp(w, L"delete")) return DeleteFileW(a) ? 0 : (int)GetLastError();
    if (!wcscmp(w, L"write")) return put_file(a, OPEN_EXISTING, "other");
    if (!wcscmp(w, L"attributes")) return GetFileAttributesW(a) != INVALID_FILE_ATTRIBUTES ? 0 : (int)GetLastError();
    return 87;
}
static DWORD other(const WCHAR *what, const WCHAR *a, const WCHAR *b) { DWORD x = 0xDEAD; HANDLE p = role(what, a, b, NULL); if (!p) return 0xBAD; if (WaitForSingleObject(p, 5000)) { TerminateProcess(p, 0); CloseHandle(p); return 0xDEAD; } GetExitCodeProcess(p, &x); CloseHandle(p); return x; }

/* ==== 214: waits of the thread pool ==== */
#define HELD ((HANDLE)(ULONG_PTR)0x1234)
static volatile LONG g_calls, g_res = -1; static HANDLE g_m; static HANDLE g_go, g_have;
static void CALLBACK tp_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)c; (void)w; g_res = (LONG)r; InterlockedIncrement(&g_calls); }
static void CALLBACK rw_cb(void *c, BOOLEAN t) { (void)c; g_res = t; if (InterlockedIncrement(&g_calls) > 20) Sleep(20); }
static DWORD WINAPI owns(void *p) { WaitForSingleObject(g_m, 0); SetEvent(g_have); if (!p) WaitForSingleObject(g_go, 5000); return 0; }
static void grp_tpwait(int arg)
{
    static const char *const on[] = { "mutex_free", "mutex_owned_by_the_caller", "mutex_owned_by_another_thread", "mutex_abandoned", "mutex_named_free", "mutex_named_owned_by_the_caller", "mutex_opened_free", "mutex_opened_owned_by_another_process", "mutex_handle_SYNCHRONIZE_only",
        "mutex_handle_without_SYNCHRONIZE", "own_thread", "own_process", "NULL", "-1", "0x7770", "closed_handle", "registry_key", "event_without_SYNCHRONIZE", "section", "file", "semaphore_1", "event_set" };
    static const char *const fn[] = { "SetThreadpoolWait", "SetThreadpoolWaitEx", "RegisterWaitForSingleObject", "RegisterWaitForSingleObject.once", "RtlRegisterWait" };
    HMODULE k = GetModuleHandleW(L"kernel32.dll"); PF(BOOL, (WINAPI *ex))(PTP_WAIT, HANDLE, FILETIME *, void *) = GET(k, "SetThreadpoolWaitEx"); PF(NTS, (WINAPI *rr))(HANDLE *, HANDLE, void *, void *, ULONG, ULONG) = GET(g_nt, "RtlRegisterWait"); int o, f; (void)arg;
    for (o = 0; o < 22; o++) for (f = 0; f < 5; f++) {
        HANDLE h = NULL, p = NULL, th = NULL, w = HELD, t; WCHAR name[64], path[MAX_PATH]; PTP_WAIT tw = NULL; LONGLONG r; DWORD e, x; HKEY key; int ok;
        if (!CASE("%s.%s", fn[f], on[o])) continue;
        _snwprintf(name, 64, L"q1440_mutex_%lu", GetCurrentProcessId()); g_go = CreateEventW(NULL, TRUE, FALSE, NULL); g_have = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (o < 4) h = CreateMutexW(NULL, o == 1, NULL); else if (o < 6) h = CreateMutexW(NULL, o == 5, name); else if (o < 8) { p = role(o == 7 ? L"mutex_owned" : L"mutex_free", name, L"", &t); h = OpenMutexW(MUTEX_ALL_ACCESS, FALSE, name); }
        else if (o < 10) { t = CreateMutexW(NULL, FALSE, NULL); DuplicateHandle(GetCurrentProcess(), t, GetCurrentProcess(), &h, o == 8 ? SYNCHRONIZE : MUTEX_MODIFY_STATE, FALSE, 0); }
        else if (o == 10) h = GetCurrentThread(); else if (o == 11) h = GetCurrentProcess(); else if (o == 13) h = INVALID_HANDLE_VALUE; else if (o == 14) h = (HANDLE)(ULONG_PTR)0x7770; else if (o == 15) { h = CreateEventW(NULL, TRUE, FALSE, NULL); CloseHandle(h); }
        else if (o == 16) { RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &key); h = (HANDLE)key; } else if (o == 17) { t = CreateEventW(NULL, TRUE, TRUE, NULL); DuplicateHandle(GetCurrentProcess(), t, GetCurrentProcess(), &h, EVENT_MODIFY_STATE, FALSE, 0); }
        else if (o == 18) h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL); else if (o == 19) h = CreateFileW(path_in(path, L"tp"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); else if (o == 20) h = CreateSemaphoreW(NULL, 1, 5, NULL); else if (o == 21) h = CreateEventW(NULL, TRUE, TRUE, NULL);
        if ((o < 10 || o > 15) && !h) { g_ret = 0; ROW("the object could not be made, error=%lu", GetLastError()); if (p) TerminateProcess(p, 0); NEXT_PROCESS(); }
        g_m = h; if (o == 2 || o == 3) { th = CreateThread(NULL, 0, owns, (void *)(LONG_PTR)(o == 3), 0, NULL); WaitForSingleObject(o == 3 ? th : g_have, 3000); }
        g_tl = 0; g_t[0] = 0;
        if (f < 2) tw = CreateThreadpoolWait(tp_cb, NULL, NULL);
        if (f == 0) CALL((SetThreadpoolWait(tw, h, NULL), 1)); else if (f == 1) CALL(ex ? ex(tw, h, NULL, NULL) : -1); else if (f < 4) CALL(RegisterWaitForSingleObject(&w, h, rw_cb, NULL, INFINITE, f == 3 ? WT_EXECUTEONLYONCE : 0)); else CALL(rr(&w, h, (void *)rw_cb, NULL, INFINITE, 0));
        r = g_ret; e = g_err; x = g_exc; ok = !x && (f == 1 || (f < 4 ? r != 0 : r >= 0));
        if (f > 1) T_("output handle=%s ", w == HELD ? "untouched" : !w ? "NULL" : w == INVALID_HANDLE_VALUE ? "-1" : "written");
        Sleep(120); T_("callbacks_in_120_ms=%s result=%ld", !g_calls ? "0" : g_calls == 1 ? "1" : "more", (long)g_res);
        if (ok && o < 9 && o != 0) { SetEvent(g_go); if (o == 1 || o == 5) ReleaseMutex(h); if (p) TerminateProcess(p, 0); g_calls = 0; g_res = -1; Sleep(120); T_(" [let go: callbacks=%s result=%ld]", !g_calls ? "0" : g_calls == 1 ? "1" : "more", (long)g_res); }
        if (p) TerminateProcess(p, 0);
        g_ret = r; g_err = e; g_exc = x; if (g_exc) ROW("%s", g_t); else if (f == 4) ROWST("%s", g_t); else ROW("%s", g_t);
        NEXT_PROCESS();
    }
}

/* ==== 214: a link that points to itself ==== */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US;
typedef struct { ULONG Length; HANDLE Root; US *Name; ULONG Attributes; void *Sd, *Qos; } OA;
typedef struct { union { LONG Status; void *P; } u; ULONG_PTR Information; } IOSB;
static int junction(const WCHAR *at, const WCHAR *to)
{
    BYTE b[2048]; DWORD n; USHORT *s = (USHORT *)b; WCHAR nt[MAX_PATH]; size_t l, m; BOOL ok; HANDLE h; CreateDirectoryW(at, NULL); h = CreateFileW(at, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    _snwprintf(nt, MAX_PATH, L"\\??\\%ls", to); l = 2 * wcslen(nt); m = 2 * wcslen(to); memset(b, 0, sizeof b); *(DWORD *)b = IO_REPARSE_TAG_MOUNT_POINT; s[2] = (USHORT)(8 + l + 2 + m + 2); s[4] = 0; s[5] = (USHORT)l; s[6] = (USHORT)(l + 2); s[7] = (USHORT)m; memcpy(b + 16, nt, l); memcpy(b + 16 + l + 2, to, m);
    ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, b, (DWORD)(8 + s[2]), NULL, 0, &n, NULL); CloseHandle(h); return ok;
}
static void grp_link(int arg)
{
    static const char *const kn[] = { "file_link_to_itself", "directory_link_to_itself", "junction_to_itself", "file_link", "directory_link", "junction", "file", "directory", "missing" };
    static const DWORD op[] = { 0x200020, 0x20, 0x200021, 0x21, 0x200060, 0x60 }; static const WCHAR *const nm[] = { L"fself", L"dself", L"jself", L"flink", L"dlink", L"jlink", L"afile", L"adir", L"none" };
    PF(NTS, (WINAPI *cf))(HANDLE *, ACCESS_MASK, OA *, IOSB *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG) = GET(g_nt, "NtCreateFile"), (WINAPI *of)(HANDLE *, ACCESS_MASK, OA *, IOSB *, ULONG, ULONG) = GET(g_nt, "NtOpenFile"), (WINAPI *qi)(HANDLE, IOSB *, void *, ULONG, int) = GET(g_nt, "NtQueryInformationFile");
    WCHAR p[12][MAX_PATH]; int made[9], k, s, o, d; static const int di[] = { 1, 3, 2, 0 }; static const char *const dn[] = { "OPEN", "OPEN_IF", "CREATE", "SUPERSEDE" }; (void)arg;
    for (k = 0; k < 9; k++) { path_in(p[k], nm[k]); if (GetFileAttributesW(p[k]) != INVALID_FILE_ATTRIBUTES) made[k] = 1; else made[k] = 0; }
    if (!made[6]) {
        put_file(p[6], CREATE_NEW, "x"); CreateDirectoryW(p[7], NULL); CreateSymbolicLinkW(p[0], p[0], 2); CreateSymbolicLinkW(p[1], p[1], 3); junction(p[2], p[2]); CreateSymbolicLinkW(p[3], p[6], 2); CreateSymbolicLinkW(p[4], p[7], 3); junction(p[5], p[7]);
        for (k = 0; k < 9; k++) made[k] = GetFileAttributesW(p[k]) != INVALID_FILE_ATTRIBUTES;
    }
    INFO("made", "%d%d%d%d%d%d%d%d%d", made[0], made[1], made[2], made[3], made[4], made[5], made[6], made[7], made[8]);
    for (k = 0; k < 9; k++) for (s = 0; s < 2; s++) for (o = 0; o < 6; o++) for (d = 0; d < 5; d++) {
        WCHAR n[MAX_PATH + 8]; US u; OA a; IOSB io; HANDLE h = HELD; DWORD tag[2] = { 0xCC, 0xCC }; LONGLONG r;
        if (d && (o > 1 || (k > 2 && k != 8))) continue;
        if (d > 1 && d < 4 && k == 8) continue;     /* these would make something */
        if (!CASE("%s%s.options_%lX.%s", kn[k], s ? ".backslash" : "", (unsigned long)op[o], d == 4 ? "NtOpenFile" : dn[d])) continue;
        if (k != 8 && !made[k]) { SKIPROW("not_made"); continue; }
        _snwprintf(n, MAX_PATH + 8, L"\\??\\%ls%ls", p[k], s ? L"\\" : L""); u.Buffer = n; u.Length = (USHORT)(2 * wcslen(n)); u.MaximumLength = (USHORT)(u.Length + 2); memset(&a, 0, sizeof a); a.Length = sizeof a; a.Name = &u; a.Attributes = 0x40; memset(&io, 0xCC, sizeof io);
        if (d == 3) { SKIPROW("replaces_the_link"); continue; }
        if (d == 4) CALL(of(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &a, &io, 7, op[o])); else CALL(cf(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &a, &io, NULL, 0, 7, (ULONG)di[d], op[o], NULL, 0));
        r = g_ret; if (r >= 0 && !g_exc) { IOSB j; qi(h, &j, tag, 8, 35 /* FileAttributeTagInformation */); CloseHandle(h); g_ret = r; g_exc = 0; ROWST("Information=%llu attributes=%lX tag=%lX", (unsigned long long)io.Information, (unsigned long)tag[0], (unsigned long)tag[1]); if (k == 8 && d) DeleteFileW(p[k]); }
        else ROWST("Information=%s handle=%s", io.Information == (ULONG_PTR)0xCCCCCCCCCCCCCCCCull ? "untouched" : "written", h == HELD ? "untouched" : !h ? "NULL" : "written");
    }
}

/* ==== 214: a backslash at the end ==== */
static void grp_slash(int arg)
{
    static const WCHAR *const nm[] = { L"sm\\x\\", L"sm\\x", L"sm\\", L"sf\\x\\", L"sf\\x", L"sf\\", L"sd\\x\\", L"sd\\", L"sd\\f\\", L"sd\\sub\\", L"sf\\x\\y\\" }; static const char *const kn[] = { "missing_dir_x_", "missing_dir_x", "missing_", "file_x_", "file_x", "file_", "dir_x_", "dir_", "dir_file_", "dir_sub_", "file_x_y_" };
    static const char *const dn[] = { "CREATE_NEW", "CREATE_ALWAYS", "OPEN_EXISTING", "OPEN_ALWAYS", "TRUNCATE_EXISTING" }; WCHAR p[MAX_PATH], q[MAX_PATH]; int i, d, f; (void)arg;
    CreateDirectoryW(path_in(p, L"sd"), NULL); CreateDirectoryW(path_in(p, L"sd\\sub"), NULL); put_file(path_in(p, L"sf"), CREATE_ALWAYS, "x"); put_file(path_in(p, L"sd\\f"), CREATE_ALWAYS, "x");
    for (i = 0; i < 11; i++) for (d = 1; d < 6; d++) for (f = 0; f < 2; f++) {
        LONGLONG r; DWORD e, x; int there; size_t l; if (!CASE("CreateFileW.%s.%s%s", kn[i], dn[d - 1], f ? ".BACKUP_SEMANTICS" : "")) continue;
        path_in(p, nm[i]); PCALL(CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 7, NULL, (DWORD)d, f ? FILE_FLAG_BACKUP_SEMANTICS : 0, NULL)); r = g_ret; e = g_err; x = g_exc; if ((HANDLE)(LONG_PTR)r != INVALID_HANDLE_VALUE) CloseHandle((HANDLE)(LONG_PTR)r);
        wcscpy(q, p); l = wcslen(q); if (q[l - 1] == L'\\') q[l - 1] = 0; there = GetFileAttributesW(q) != INVALID_FILE_ATTRIBUTES; if (there && (i == 0 || i == 1 || i == 2 || i == 3 || i == 4 || i == 6 || i == 10)) { DeleteFileW(q); RemoveDirectoryW(q); }
        g_ret = (HANDLE)(LONG_PTR)r != INVALID_HANDLE_VALUE; g_err = e; g_exc = x; ROW("there afterwards=%d", there);
    }
}

/* ==== 215 ==== */
static HANDLE (WINAPI *p_ct)(void *, GUID *, DWORD, DWORD, DWORD, DWORD, WCHAR *); static BOOL (WINAPI *p_cm)(HANDLE), (WINAPI *p_rb)(HANDLE), (WINAPI *p_gi)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, DWORD, WCHAR *);
static void state(const char *name, const WCHAR *f)
{
    WCHAR p[MAX_PATH]; char b[32]; DWORD n = 0, a; HANDLE h; path_in(p, f); a = GetFileAttributesW(p); T_(" %s=", name); if (a == INVALID_FILE_ATTRIBUTES) { T_("missing(%lu)", GetLastError()); return; } if (a & FILE_ATTRIBUTE_DIRECTORY) { T_("directory"); return; }
    h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) { T_("not_readable(%lu)", GetLastError()); return; } if (!ReadFile(h, b, 31, &n, NULL)) n = 0; b[n] = 0; CloseHandle(h); T_("\"%s\"", b);
}
static void outcome(HANDLE t, const char *when) { DWORD o = 0xCC; CALL(p_gi(t, &o, NULL, NULL, NULL, 0, NULL)); T_(" [%s: GetTransactionInformation=%lld", when, (long long)g_ret); if (!g_ret) err_(); else T_(" outcome=%lu", (unsigned long)o); T_("]"); }
static void grp_ktm(int arg)
{
    static const char *const an[] = { "MoveFileTransacted", "MoveFileTransacted.REPLACE_EXISTING", "CreateFileTransacted_CREATE_NEW", "CreateFileTransacted_CREATE_NEW.still_open", "three_moves", "CreateDirectoryTransacted" };
    static const struct { const char *n; const WCHAR *what, *b; int src; } in[] = { { "nothing", NULL, L"", 0 }, { "creates_the_target", L"create_new", L"", 0 }, { "CREATE_ALWAYS_of_the_target", L"create_always", L"", 0 }, { "makes_a_directory", L"mkdir", L"", 0 }, { "moves_a_file_there", L"move", L"", 1 }, { "moves_a_file_there.replace", L"move_replace", L"", 1 }, { "deletes_the_source", L"delete", L"", 2 }, { "writes_to_the_source", L"write", L"", 2 }, { "asks_for_the_target", L"attributes", L"", 0 }, { "creates_it_before_the_move", L"create_new", L"", 3 } };
    static const char *const en[] = { "commit", "rollback", "commit.other_after_it", "close_only" };
    HMODULE k = LoadLibraryW(L"ktmw32.dll"), kb = GetModuleHandleW(L"kernel32.dll"); PF(BOOL, (WINAPI *mv))(LPCWSTR, LPCWSTR, void *, void *, DWORD, HANDLE) = GET(kb, "MoveFileTransactedW"), (WINAPI *cd)(LPCWSTR, LPCWSTR, void *, HANDLE) = GET(kb, "CreateDirectoryTransactedW"); PF(HANDLE, (WINAPI *cr))(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE, HANDLE, USHORT *, void *) = GET(kb, "CreateFileTransactedW");
    int a, i, e, j; WCHAR fs[32] = L"?", root[MAX_PATH]; (void)arg;
    *(void **)&p_ct = GET(k, "CreateTransaction"); *(void **)&p_cm = GET(k, "CommitTransaction"); *(void **)&p_rb = GET(k, "RollbackTransaction"); *(void **)&p_gi = GET(k, "GetTransactionInformation");
    wcscpy(root, g_dir); root[3] = 0; GetVolumeInformationW(root, NULL, 0, NULL, NULL, NULL, fs, 32); INFO("exports", "%d%d%d%d%d%d%d file system=%ls", !!p_ct, !!p_cm, !!p_rb, !!p_gi, !!mv, !!cr, !!cd, fs); if (!p_ct || !p_cm || !p_rb || !p_gi || !mv || !cr || !cd) return;
    for (a = 0; a < 6; a++) for (i = 0; i < 10; i++) for (e = 0; e < 4; e++) {
        HANDLE t, h = INVALID_HANDLE_VALUE; WCHAR s[MAX_PATH], d[MAX_PATH], o[MAX_PATH], x[MAX_PATH]; DWORD n, r; LONGLONG cret; DWORD cerr, cexc; const char *tn;
        if (in[i].src == 2 && (a == 2 || a == 3 || a == 5)) continue;
        if (e && i > 1 && !(e == 1 && i == 4)) continue;
        if (!CASE("%s.other_%s.%s", an[a], in[i].n, en[e])) continue;
        for (j = 0; j < 4; j++) { static const WCHAR *const all[] = { L"kd0", L"kd1", L"kd2", L"ko" }; path_in(x, all[j]); DeleteFileW(x); RemoveDirectoryW(x); }
        put_file(path_in(s, L"ks0"), CREATE_ALWAYS, "new0"); put_file(path_in(s, L"ks1"), CREATE_ALWAYS, "new1"); put_file(path_in(s, L"ks2"), CREATE_ALWAYS, "new2"); put_file(path_in(o, L"ko"), CREATE_ALWAYS, "other"); path_in(d, L"kd2");
        g_tl = 0; g_t[0] = 0; t = p_ct(NULL, NULL, 0, 0, 0, 0, NULL); if (t == INVALID_HANDLE_VALUE) { g_ret = 0; g_err = GetLastError(); ROW("CreateTransaction"); continue; }
#define OTHER() do { r = other(in[i].what, in[i].src == 1 ? o : in[i].src == 2 ? s : d, in[i].src == 1 ? d : in[i].b); T_(" the other process=%lu", (unsigned long)r); } while (0)
        if (in[i].src == 3) OTHER();
        if (a == 4) for (j = 0; j < 2; j++) { WCHAR s2[MAX_PATH]; path_in(s2, j ? L"ks1" : L"ks0"); path_in(x, j ? L"kd1" : L"kd0"); CALL(mv(s2, x, NULL, NULL, 0, t)); T_(" move%d=%lld", j, (long long)g_ret); if (!g_ret) err_(); }
        if (a < 2 || a == 4) { CALL(mv(s, d, NULL, NULL, a == 1 ? MOVEFILE_REPLACE_EXISTING : 0, t)); T_(" %s=%lld", a == 4 ? "move2" : "move", (long long)g_ret); if (!g_ret) err_(); }
        else if (a == 5) { CALL(cd(NULL, d, NULL, t)); T_(" create=%lld", (long long)g_ret); if (!g_ret) err_(); }
        else { PCALL(cr(d, GENERIC_WRITE, 7, NULL, CREATE_NEW, 0, NULL, t, NULL, NULL)); h = (HANDLE)(LONG_PTR)g_ret; T_(" create=%d", h != INVALID_HANDLE_VALUE); if (h == INVALID_HANDLE_VALUE) err_(); else { WriteFile(h, "new", 3, &n, NULL); if (a == 2) { CloseHandle(h); h = INVALID_HANDLE_VALUE; } } }
        if (in[i].what && in[i].src != 3 && e != 2) OTHER();
        T_(" before:"); state("target", L"kd2"); if (a != 2 && a != 3 && a != 5) state("source", L"ks2");
        tn = e == 1 ? "RollbackTransaction" : e == 3 ? "CloseHandle" : "CommitTransaction"; if (e == 1) CALL(p_rb(t)); else if (e == 3) CALL(CloseHandle(t)); else CALL(p_cm(t)); cret = g_ret; cerr = g_err; cexc = g_exc; T_(" %s=%lld", tn, (long long)g_ret); if (!g_ret || g_exc) err_();
        if (in[i].what && in[i].src != 3 && e == 2) OTHER();
        T_(" after:"); state("target", L"kd2"); if (a != 2 && a != 3 && a != 5) state("source", L"ks2"); if (a == 4) { state("kd0", L"kd0"); state("ks0", L"ks0"); state("kd1", L"kd1"); state("ks1", L"ks1"); }
        if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); state("closed: target", L"kd2"); }
        if (e != 3) { outcome(t, "then"); CALL(p_rb(t)); T_(" RollbackTransaction=%lld", (long long)g_ret); if (!g_ret) err_(); CALL(p_cm(t)); T_(" CommitTransaction=%lld", (long long)g_ret); if (!g_ret) err_(); outcome(t, "at last"); T_(" at last:"); state("target", L"kd2"); if (a != 2 && a != 3 && a != 5) state("source", L"ks2"); CloseHandle(t); }
        g_ret = cret; g_err = cerr; g_exc = cexc; ROW("%s", g_t[0] ? g_t + 1 : "-");
    }
}

static const Group groups[] = { { "tpwait", grp_tpwait, 0, 0, 40000 }, { "link", grp_link, 0, 0, 10000 }, { "slash", grp_slash, 0, 0, 10000 }, { "ktm", grp_ktm, 0, 0, 30000 } };
int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "role")) return role_main();
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440mutex");
}
