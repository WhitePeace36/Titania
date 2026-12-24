/*
 * sweep466_oracle.c - suite "q1440again29": what sweep448 (race: data left in the pipe looked like a process), 458 (the SYSTEM bit) and 460 (which read waits) did not answer.
 */
#include "run29/member.h"
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#endif
static void limit(HANDLE j, DWORD fl, DWORD active) { JOBOBJECT_EXTENDED_LIMIT_INFORMATION l; memset(&l, 0, sizeof l); l.BasicLimitInformation.LimitFlags = fl; l.BasicLimitInformation.ActiveProcessLimit = active; if (!SetInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l)) SAY(" limit/%lu", GetLastError()); }
/* i */
static void grp_race(int arg)
{
    int w, r; (void)arg;
    for (w = 0; w < 2; w++) if (CASE("%s_50_rounds", w ? "last_handle_closed" : "TerminateJobObject")) { int left = 0, made = 0, late = 0; BEGIN(); for (r = 0; r < 50; r++) { SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE rd, wr, j = CreateJobObjectW(NULL, NULL), m; char a[60]; DWORD t0, n; CreatePipe(&rd, &wr, &sa, 0); SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0); if (w) limit(j, 0x2000, 0); snprintf(a, 60, "loop %llu", (unsigned long long)(ULONG_PTR)wr); m = member(a, j, NULL, NULL, 0, NULL, NULL); CloseHandle(wr); for (t0 = GetTickCount(); GetTickCount() - t0 < 1000 && PeekNamedPipe(rd, NULL, 0, NULL, &n, NULL) && n < 2 + (DWORD)r % 3; ) Sleep(0); if (n >= 2) made++; if (!w) TerminateJobObject(j, 5); CloseHandle(j); WaitForSingleObject(m, 2000); for (t0 = GetTickCount(); PeekNamedPipe(rd, NULL, 0, NULL, &n, NULL); Sleep(n ? 0 : 5)) if (n) { char x_[64]; ReadFile(rd, x_, n < 64 ? n : 64, &n, NULL); } else if (GetTickCount() - t0 > 150) { left++; break; } if (GetTickCount() - t0 > 30) late++; CloseHandle(rd); CloseHandle(m); } SAY(" the member had made processes in %d rounds, a process survived in %d rounds, more than 30 ms in %d", made, left, late); put_row(); }
}

static void grp_missing(int arg)
{
    static const char *const n[] = { "remove", "remove.and_add", "remove_another_type", "remove_all_of_an_empty_type", "remove_twice" }; WCHAR f[MAX_PATH], me[MAX_PATH]; int i; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH);
    for (i = 0; i < 5; i++) if (CASE("%s", n[i])) { HANDLE u; BOOL r; int z; BEGIN(); path_in(f, L"m.exe"); CopyFileW(me, f, FALSE); u = BeginUpdateResourceW(f, FALSE); SAY("begin=%d", u != NULL); if (i == 1) SAY(" add=%d", UpdateResourceW(u, (WCHAR *)RT_RCDATA, MAKEINTRESOURCEW(76), 0x409, (void *)"abc", 3));
        for (z = 0; z < (i == 4 ? 2 : 1); z++) { SetLastError(SEED); r = UpdateResourceW(u, i == 2 ? L"Q29TYPE" : (WCHAR *)RT_RCDATA, MAKEINTRESOURCEW(77), i == 3 ? 0 : 0x409, NULL, 0); SAY(" remove=%d", r); if (GetLastError() == SEED) SAY("/kept"); else SAY("/%lu", GetLastError()); } SetLastError(SEED); r = EndUpdateResourceW(u, FALSE); SAY(" end=%d", r); if (GetLastError() == SEED) SAY("/kept"); else SAY("/%lu", GetLastError());
        { HMODULE m = LoadLibraryExW(f, NULL, LOAD_LIBRARY_AS_DATAFILE); SAY(" 76=%d 77=%d", m && FindResourceW(m, MAKEINTRESOURCEW(76), (WCHAR *)RT_RCDATA), m && FindResourceW(m, MAKEINTRESOURCEW(77), (WCHAR *)RT_RCDATA)); if (m) FreeLibrary(m); } put_row(); DeleteFileW(f); }
}
static HANDLE rh; static DWORD rn, re_; static int rr; static DWORD WINAPI zero(void *x) { char b[4]; (void)x; rn = 77; SetLastError(SEED); rr = ReadFile(rh, b, 0, &rn, NULL); re_ = GetLastError(); return 0; }
static void grp_zero(int arg)
{
    static const char *const n[] = { "named_byte.data_left.writer_closed", "named_byte.data_there.writer_open", "named_byte.empty.writer_open", "anonymous.data_there.writer_open", "anonymous.empty.writer_open", "named_message.data_left.writer_closed", "named_message.data_there.writer_open" }; int i, t; (void)arg;
    for (i = 0; i < 7; i++) if (CASE("%s", n[i])) { HANDLE w = NULL, th; char nm[60]; DWORD g; BEGIN(); if (i == 3 || i == 4) CreatePipe(&rh, &w, NULL, 0); else { snprintf(nm, 60, "\\\\.\\pipe\\q29z_%lu_%d", GetCurrentProcessId(), i); rh = CreateNamedPipeA(nm, PIPE_ACCESS_INBOUND, i > 4 ? PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE : 0, 1, 0, 0, 0, NULL); w = CreateFileA(nm, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); }
        if (i != 2 && i != 4) { WriteFile(w, "x", 1, &g, NULL); if (i > 4) WriteFile(w, "yz", 2, &g, NULL); } if (i == 0 || i == 5) CloseHandle(w); for (t = 0; t < 3; t++) { th = CreateThread(NULL, 0, zero, NULL, 0, NULL); if (WaitForSingleObject(th, 500)) { SAY("%swaits", t ? " | " : ""); put_row(); NEXT_PROCESS(); } SAY("%s%d/%s bytes=%lu", t ? " | " : "", rr, re_ == SEED ? "kept" : re_ == 109 ? "109" : re_ == 234 ? "234" : "other", rn); } { DWORD a = 0; if (PeekNamedPipe(rh, NULL, 0, NULL, &a, NULL)) SAY(" | left=%lu", a); else SAY(" | peek/%lu", GetLastError()); } put_row(); }
}
static const Group groups[] = { { "race", grp_race, 0, 0, 40000 }, { "missing", grp_missing, 0, 0, 8000 }, { "zero", grp_zero, 0, 0, 12000 } };
int main(int argc, char **argv)
{
    (void)grp_env; (void)sv_run; (void)sv_rows; (void)drop; (void)run_lines; (void)restart_rows; (void)start; (void)evt; (void)over;
    if (argc > 3 && !strcmp(argv[1], "m") && !strcmp(argv[2], "sleep")) { Sleep(atoi(argv[3])); return 0; }
    if (argc > 3 && !strcmp(argv[1], "m")) { HANDLE wr = (HANDLE)(ULONG_PTR)strtoull(argv[3], NULL, 10); int i; DWORD n; for (i = 0; i < 60; i++) { member("sleep 2000", NULL, NULL, NULL, 0, NULL, NULL); WriteFile(wr, "x", 1, &n, NULL); } Sleep(2000); return 0; }
    return frame_main(argc, argv, groups, 3, "q1440again29");
}
