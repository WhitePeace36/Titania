/*
 * sweep186_oracle.c - suite "q1440lines": question 197 and test lines of ours in exactly their form.
 *   cmd     Ctrl+Z and Enter, typed: at the prompt of cmd.exe, at set /p, copy con, type con, more, sort, findstr, pause; and
 *           ReadConsoleW of our own. A row has the screen afterwards (lines joined with |), and "echo alive" typed behind it
 *   lines   tests/security.c 2660-2678 and 2817-2831, tests/wave_874.c 224-234, tests/wave_1217 430-432
 * Frame and output: see q1440.h.
 */
#define SECURITY_WIN32
#include <winsock2.h>
#include "q1440.h"
#include <sspi.h>
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "secur32.lib")

/* ==== a console of our own ==== */
static HANDLE c_in, c_out;
static void con_open(void)
{
    HANDLE std = GetStdHandle(STD_OUTPUT_HANDLE), si = GetStdHandle(STD_INPUT_HANDLE); SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    if (!getenv("Q_TTY")) { FreeConsole(); AllocConsole(); } SetStdHandle(STD_OUTPUT_HANDLE, std); SetStdHandle(STD_INPUT_HANDLE, si);
    c_in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, 3, &sa, OPEN_EXISTING, 0, NULL); c_out = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, 3, &sa, OPEN_EXISTING, 0, NULL);
}
static void type(const WCHAR *s)
{
    INPUT_RECORD r[2]; DWORD n;
    for (; *s; s++) {
        memset(r, 0, sizeof r); r[0].EventType = r[1].EventType = KEY_EVENT; r[0].Event.KeyEvent.bKeyDown = TRUE; r[0].Event.KeyEvent.wRepeatCount = r[1].Event.KeyEvent.wRepeatCount = 1;
        r[0].Event.KeyEvent.uChar.UnicodeChar = r[1].Event.KeyEvent.uChar.UnicodeChar = *s; r[0].Event.KeyEvent.wVirtualKeyCode = r[1].Event.KeyEvent.wVirtualKeyCode = *s == '\r' ? VK_RETURN : *s == 0x1A ? 'Z' : 0;
        if (*s == 0x1A) r[0].Event.KeyEvent.dwControlKeyState = r[1].Event.KeyEvent.dwControlKeyState = LEFT_CTRL_PRESSED;
        WriteConsoleInputW(c_in, r, 2, &n);
    }
}
/* the screen up to the cursor, without blanks at the ends of the lines */
static void screen(char *o, size_t cap)
{
    CONSOLE_SCREEN_BUFFER_INFO b; COORD at = { 0, 0 }; WCHAR w[300]; size_t n = 0; DWORD k, j; o[0] = 0; GetConsoleScreenBufferInfo(c_out, &b);
    for (; at.Y <= b.dwCursorPosition.Y && n + 700 < cap; at.Y++) {
        k = 0; ReadConsoleOutputCharacterW(c_out, w, (DWORD)min(b.dwSize.X, 300), at, &k); while (k && (w[k - 1] == ' ' || !w[k - 1])) k--;
        if (at.Y) o[n++] = '|';
        for (j = 0; j < k; j++) if (w[j] >= 32 && w[j] < 127) o[n++] = (char)w[j]; else n += (size_t)sprintf(o + n, "<%02X>", w[j]);
        o[n] = 0;
    }
}
static int seen(const char *t, DWORD ms) { char s[4000]; DWORD t0 = GetTickCount(); do { screen(s, sizeof s); if (strstr(s, t)) return 1; Sleep(30); } while (GetTickCount() - t0 < ms); return 0; }
static void quiet(DWORD ms) { char a[4000], b[4000]; DWORD t0 = GetTickCount(), t1 = t0; screen(a, sizeof a); while (GetTickCount() - t0 < 4000 && GetTickCount() - t1 < ms) { Sleep(30); screen(b, sizeof b); if (strcmp(a, b)) { strcpy(a, b); t1 = GetTickCount(); } } }

static DWORD WINAPI c_read(void *p) { DWORD n = 0; WCHAR *b = p; if (!ReadConsoleW(c_in, b + 1, 60, &n, NULL)) n = 0xFFFF; b[0] = (WCHAR)n; return 0; }
static void grp_cmd(int arg)
{
    static const struct { const char *n; const WCHAR *cmd, *text; } c[] = {
        { "prompt.Ctrl+Z", NULL, L"\x1A\r" }, { "prompt.Ctrl+Z_three_times", NULL, L"\x1A\r\x1A\r\x1A\r" }, { "prompt.Ctrl+Z_echo_x", NULL, L"\x1A" L"echo x\r" }, { "prompt.echo_ab_Ctrl+Z_cd", NULL, L"echo ab\x1A" L"cd\r" }, { "prompt.echo_ab_Ctrl+Z", NULL, L"echo ab\x1A\r" }, { "prompt.blank_Ctrl+Z", NULL, L" \x1A\r" }, { "prompt.in_brackets", NULL, L"(\r\x1A\recho y\r)\r" }, { "prompt.after_a_caret", NULL, L"echo a^\r\x1A\r" },
        { "set_p.Ctrl+Z", L"set /p v=?", L"\x1A\r" }, { "set_p.Ctrl+Z_ab", L"set /p v=?", L"\x1A" L"ab\r" }, { "set_p.ab_Ctrl+Z_cd", L"set /p v=?", L"ab\x1A" L"cd\r" }, { "set_p.only_Enter", L"set /p v=?", L"\r" },
        { "copy_con.line_then_Ctrl+Z", L"copy con f.txt", L"ab\r\x1A\r" }, { "copy_con.Ctrl+Z_at_the_end_of_a_line", L"copy con f.txt", L"ab\x1A\r" }, { "copy_con.Ctrl+Z_in_a_line", L"copy con f.txt", L"ab\x1A" L"cd\r" }, { "copy_con.Ctrl+Z_first_in_a_line", L"copy con f.txt", L"\x1A" L"ab\r" }, { "copy_con.only_Ctrl+Z", L"copy con f.txt", L"\x1A\r" }, { "copy_b_con.line_then_Ctrl+Z", L"copy /b con f.txt", L"ab\r\x1A\r" },
        { "type_con.line_then_Ctrl+Z", L"type con", L"ab\r\x1A\r" }, { "more.line_then_Ctrl+Z", L"more", L"ab\r\x1A\r" }, { "sort.lines_then_Ctrl+Z", L"sort", L"b\ra\r\x1A\r" }, { "findstr.line_then_Ctrl+Z", L"findstr a", L"ab\r\x1A\r" }, { "find.line_then_Ctrl+Z", L"find \"a\"", L"ab\r\x1A\r" }, { "pause.Ctrl+Z", L"pause", L"\x1A" }, { "batch_set_p.Ctrl+Z", L"b.cmd", L"\x1A\r" },
    };
    int i; (void)arg;
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR cmd[] = L"cmd.exe /d /k prompt $G", p[MAX_PATH]; char s[4000], f[200] = ""; DWORD code = 0, n, k; BYTE b[40]; HANDLE h; int alive, ended;
        if (!CASE("%s", c[i].n)) continue;
        con_open(); path_in(p, L"f.txt"); DeleteFileW(p); path_in(p, L"b.cmd"); h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); { static const char t[] = "@set /p v=?\r\n@echo [%v%] %errorlevel%\r\n@echo end\r\n"; WriteFile(h, t, sizeof t - 1, &n, NULL); } CloseHandle(h);
        memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = c_in; si.hStdOutput = si.hStdError = c_out; SetEnvironmentVariableW(L"v", NULL);
        CALL(CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, g_dir, &si, &pi)); if (!g_ret) { ROW("no cmd.exe"); NEXT_PROCESS(); }
        seen(">", 5000); quiet(200);
        if (c[i].cmd) { type(c[i].cmd); type(L"\r"); quiet(350); }
        type(c[i].text); quiet(400); ended = WaitForSingleObject(pi.hProcess, 0) == 0;
        if (!ended) { type(L"echo [%v%] %errorlevel% alive\r"); quiet(300); }
        screen(s, sizeof s); alive = !ended && WaitForSingleObject(pi.hProcess, 0); GetExitCodeProcess(pi.hProcess, &code); if (ended) sprintf(f + strlen(f), " ended with %lu", code); TerminateProcess(pi.hProcess, 0);
        path_in(p, L"f.txt"); h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) { n = 0; ReadFile(h, b, sizeof b, &n, NULL); strcat(f, " file="); if (!n) strcat(f, "empty"); for (k = 0; k < n; k++) sprintf(f + strlen(f), "%02X", b[k]); CloseHandle(h); }
        g_ret = alive; g_err = SEED; ROW("(1: runs on)%s screen: %s", f, s); NEXT_PROCESS();
    }
    for (i = 0; i < 6; i++) {
        static const char *const n[] = { "Ctrl+Z", "Ctrl+Z.no_processed_input", "ab_Ctrl+Z" }; static WCHAR b[64]; HANDLE t; char o[300] = ""; int k; const WCHAR *txt = i / 2 == 2 ? L"ab\x1A\r" : L"\x1A\r";
        if (!CASE("ReadConsoleW.%s.%s", n[i / 2], i & 1 ? "no_echo" : "echo")) continue;
        con_open(); SetConsoleMode(c_in, ENABLE_LINE_INPUT | (i / 2 == 1 ? 0 : ENABLE_PROCESSED_INPUT) | (i & 1 ? 0 : ENABLE_ECHO_INPUT)); b[0] = 0xEEEE; t = CreateThread(NULL, 0, c_read, b, 0, NULL); Sleep(200); type(txt); WaitForSingleObject(t, 1500);
        if (b[0] < 60) for (k = 0; k < b[0]; k++) sprintf(o + strlen(o), "%04X", b[1 + k]); g_ret = b[0]; g_exc = 0; g_err = SEED; { char s[4000]; screen(s, sizeof s); ROW("characters=%s screen: %s", o, s); } NEXT_PROCESS();
    }
}

/* ==== the lines ==== */
static void grp_lines(int arg)
{
    static const char *const n[] = { "security_2656.IsValidAcl.AceSize_0", "security_2660.AccessCheck.AceSize_0", "security_2664.IsValidAcl.AceSize_128", "security_2667.AccessCheck.AceSize_128", "security_2674.GetAce.AceSize_0", "security_2676.GetAclInformation.AceSize_0", "security_2678.AddAccessAllowedAce.AceSize_0",
        "security_2818.IsValidSecurityDescriptor.absolute.AceSize_0", "security_2824.IsValidSecurityDescriptor.owner_offset_8", "security_2827.AccessCheck.owner_offset_8", "security_2831.IsValidSecurityDescriptor.owner_offset_21", "AccessCheck.owner_offset_21", "AccessCheck.owner_offset_24_points_to_zeros", "AccessCheck.owner_offset_0" };
    static const char *const n2[] = { "wave_874_224.WSALookupServiceEnd.1234", "wave_874_227.WSAGetServiceClassNameByClassIdW.bad_pointers", "wave_874_230.WSAGetServiceClassInfoW.bad_pointers", "wave_874_233.WSAGetServiceClassInfoW.all_NULL", "WSAGetServiceClassInfoW.bad_pointers.after_WSAStartup", "wave_1217_431.ApplyControlToken.NULL_NULL", "wave_1217_432.ApplyControlToken.deadbeef_NULL" };
    int i; (void)arg;
    for (i = 0; i < 14; i++) {
        static BYTE bad[64], rel[64]; ACL *a = (ACL *)bad; SECURITY_DESCRIPTOR sd; BYTE wd[SECURITY_MAX_SID_SIZE]; DWORD wl = sizeof wd, gr = 0xDEAD, pl; BOOL st = 2; HANDLE t = NULL, imp = NULL; GENERIC_MAPPING map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS }; PRIVILEGE_SET ps; void *ace = (void *)1; ACL_SIZE_INFORMATION as;
        if (!CASE("%s", n[i])) continue;
        memset(bad, 0, sizeof bad); memset(rel, 0, sizeof rel); memset(&as, 0x77, sizeof as); a->AclRevision = ACL_REVISION; a->AclSize = sizeof bad; a->AceCount = 1; if (i == 2 || i == 3) *(WORD *)(bad + 10) = 128;
        CreateWellKnownSid(WinWorldSid, NULL, wd, &wl); InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION); SetSecurityDescriptorOwner(&sd, wd, FALSE); SetSecurityDescriptorGroup(&sd, wd, FALSE); SetSecurityDescriptorDacl(&sd, TRUE, a, FALSE);
        OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &t); DuplicateToken(t, SecurityImpersonation, &imp); pl = sizeof ps;
        rel[0] = 1; *(WORD *)(rel + 2) = SE_SELF_RELATIVE | SE_DACL_PRESENT; *(DWORD *)(rel + 4) = i < 10 ? 8 : i < 12 ? 21 : i == 12 ? 24 : 0;
        switch (i) {
        case 0: case 2: CALL(IsValidAcl(a)); break;
        case 1: case 3: CALL(AccessCheck(&sd, imp, FILE_READ_DATA, &map, &ps, &pl, &gr, &st)); break;
        case 4: CALL(GetAce(a, 0, &ace)); break; case 5: CALL(GetAclInformation(a, &as, sizeof as, AclSizeInformation)); break; case 6: CALL(AddAccessAllowedAce(a, ACL_REVISION, FILE_READ_DATA, wd)); break;
        case 7: CALL(IsValidSecurityDescriptor(&sd)); break; case 8: case 10: CALL(IsValidSecurityDescriptor((PSECURITY_DESCRIPTOR)rel)); break;
        default: CALL(AccessCheck((PSECURITY_DESCRIPTOR)rel, imp, FILE_READ_DATA, &map, &ps, &pl, &gr, &st)); break;
        }
        if (i == 4) ROW("ace=%s", !ace ? "NULL" : ace == (void *)1 ? "untouched" : (BYTE *)ace == bad + 8 ? "the first" : "another"); else if (i == 5) ROW("count=%lX in_use=%lX free=%lX", as.AceCount, as.AclBytesInUse, as.AclBytesFree); else if (i == 6) ROW("AceCount=%d", a->AceCount); else if (i == 1 || i == 3 || i == 9 || i >= 11) ROW("granted=%lX status=%d", gr, st); else ROW(NULL);
    }
    for (i = 0; i < 7; i++) {
        WSADATA wd; DWORD len = 0; CtxtHandle bogus; GUID *bad = (GUID *)(ULONG_PTR)0x1000; bogus.dwLower = bogus.dwUpper = 0xdeadbeef;
        if (!CASE("%s", n2[i])) continue;
        if (i == 4) { WSAStartup(MAKEWORD(2, 2), &wd); WSASetLastError(SEED); }
        switch (i) {
        case 0: CALL(WSALookupServiceEnd((HANDLE)(ULONG_PTR)0x1234)); break; case 1: CALL(WSAGetServiceClassNameByClassIdW(bad, NULL, (DWORD *)bad)); break;
        case 2: case 4: CALL(WSAGetServiceClassInfoW(bad, bad, &len, NULL)); break; case 3: CALL(WSAGetServiceClassInfoW(NULL, NULL, NULL, NULL)); break;
        case 5: CALL(ApplyControlToken(NULL, NULL)); break; case 6: CALL(ApplyControlToken(&bogus, NULL)); break;
        }
        if (i >= 5) ROWST(NULL); else ROW("length=%lu", len);
        NEXT_PROCESS();
    }
}
static const Group groups[] = { { "cmd", grp_cmd, 0, 0, 70000 }, { "lines", grp_lines, 0, 0, 15000 } };
int main(int argc, char **argv) { (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440lines"); }
