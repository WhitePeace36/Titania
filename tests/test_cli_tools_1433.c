/*
 * Dual-arch regression test for the 10 builtin Windows CLI programs (+ cscript.exe):
 * xcopy, find, findstr, fc, net, sc, tasklist, timeout, wscript/cscript, conhost.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static DWORD run_cli(const char *cmdline, const char *stdin_data, int stdin_len,
                     char *out_buf, size_t out_cap, char *err_buf, size_t err_cap,
                     BOOL inherit_console_in)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL, err_r = NULL, err_w = NULL;
    if (!inherit_console_in) {
        CreatePipe(&in_r, &in_w, &sa, 0);
        SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    }
    CreatePipe(&out_r, &out_w, &sa, 0);
    CreatePipe(&err_r, &err_w, &sa, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = inherit_console_in ? GetStdHandle(STD_INPUT_HANDLE) : in_r;
    si.hStdOutput = out_w;
    si.hStdError = err_w;

    char cmd[2048];
    snprintf(cmd, sizeof(cmd), "%s", cmdline);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    if (in_r) CloseHandle(in_r);
    CloseHandle(out_w);
    CloseHandle(err_w);
    if (!ok) {
        if (in_w) CloseHandle(in_w);
        CloseHandle(out_r);
        CloseHandle(err_r);
        return 0xDEAD0001u;
    }
    if (in_w) {
        if (stdin_data && stdin_len > 0) {
            DWORD nw = 0;
            WriteFile(in_w, stdin_data, (DWORD)stdin_len, &nw, NULL);
        }
        CloseHandle(in_w);
    }

    if (out_buf && out_cap) {
        size_t pos = 0; char tmp[1024]; DWORD nr = 0;
        while (ReadFile(out_r, tmp, sizeof(tmp), &nr, NULL) && nr > 0) {
            size_t take = (pos + nr < out_cap) ? nr : (out_cap - 1 - pos);
            if (take) { memcpy(out_buf + pos, tmp, take); pos += take; }
        }
        out_buf[pos] = '\0';
    }
    if (err_buf && err_cap) {
        size_t pos = 0; char tmp[1024]; DWORD nr = 0;
        while (ReadFile(err_r, tmp, sizeof(tmp), &nr, NULL) && nr > 0) {
            size_t take = (pos + nr < err_cap) ? nr : (err_cap - 1 - pos);
            if (take) { memcpy(err_buf + pos, tmp, take); pos += take; }
        }
        err_buf[pos] = '\0';
    }
    CloseHandle(out_r);
    CloseHandle(err_r);

    WaitForSingleObject(pi.hProcess, 15000);
    DWORD rc = 0xDEAD0002u;
    GetExitCodeProcess(pi.hProcess, &rc);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return rc;
}

static void write_file_bytes(const char *path, const void *data, size_t len)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileA(%s) failed (%lu)", path, GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(h, data, (DWORD)len, &nw, NULL);
        CloseHandle(h);
    }
}

int main(void)
{
    char tmp[MAX_PATH], base[MAX_PATH], p1[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH], cmd[1024];
    char out[16384], err[4096];
    DWORD rc;

    GetTempPathA(sizeof(tmp), tmp);
    snprintf(base, sizeof(base), "%scli_tools_1433_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryA(base, NULL);
    SetCurrentDirectoryA(base);

    /* 1. xcopy.exe */
    CreateDirectoryA("xsrc", NULL);
    CreateDirectoryA("xempty", NULL);
    write_file_bytes("xsrc\\a.txt", "hello xcopy", 11);
    SetFileAttributesA("xsrc\\a.txt", FILE_ATTRIBUTE_READONLY);
    rc = run_cli("xcopy.exe xsrc\\a.txt xdst\\", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0, "xcopy file rc=%lu", rc);
    CHECK((GetFileAttributesA("xdst\\a.txt") & FILE_ATTRIBUTE_READONLY) == 0, "xcopy should clear RO without /K");
    DeleteFileA("xdst\\a.txt");
    rc = run_cli("xcopy.exe /K xsrc\\a.txt xdst\\", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0, "xcopy /K rc=%lu", rc);
    CHECK((GetFileAttributesA("xdst\\a.txt") & FILE_ATTRIBUTE_READONLY) != 0, "xcopy /K should keep RO");
    SetFileAttributesA("xdst\\a.txt", FILE_ATTRIBUTE_NORMAL);
    SetFileAttributesA("xsrc\\a.txt", FILE_ATTRIBUTE_NORMAL);
    rc = run_cli("xcopy.exe /D/S xempty xdst_noempty\\", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && GetFileAttributesA("xdst_noempty") == INVALID_FILE_ATTRIBUTES, "xcopy /S empty dir");
    rc = run_cli("xcopy.exe xempty xdst_empty\\/DSE", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && GetFileAttributesA("xdst_empty") != INVALID_FILE_ATTRIBUTES, "xcopy /DSE empty dir");
    rc = run_cli("xcopy.exe /D:20-01-2000 xsrc\\a.txt xdst\\", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 4, "xcopy bad date rc=%lu", rc);
    rc = run_cli("xcopy.exe xsrc\\a.txt xsrc\\a.txt", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 4, "xcopy self copy rc=%lu", rc);

    /* 2. find.exe */
    rc = run_cli("find.exe \"world\"", "hello\nworld line\nbye\n", 21, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strcmp(out, "world line\r\n") == 0, "find stdin rc=%lu out='%s'", rc, out);
    rc = run_cli("find.exe /I /N \"WORLD\"", "hello\nworld line\n", 17, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strcmp(out, "[2]world line\r\n") == 0, "find /I /N rc=%lu out='%s'", rc, out);
    rc = run_cli("find.exe /C /V \"world\"", "hello\nworld\nbye\n", 16, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strcmp(out, "2\r\n") == 0, "find /C /V rc=%lu out='%s'", rc, out);
    rc = run_cli("find.exe", "", 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 2 && strstr(out, "Parameter format not correct") != NULL, "find bad syntax rc=%lu", rc);
    rc = run_cli("find.exe \"zzz\"", "hello\n", 6, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 1, "find not found rc=%lu", rc);

    /* 3. findstr.exe */
    rc = run_cli("findstr.exe", "", 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 2 && strcmp(err, "FINDSTR: Bad command line\r\n") == 0, "findstr empty rc=%lu err='%s'", rc, err);
    rc = run_cli("findstr.exe /R /I \"^foo.*bar$\"", "FOO123BAR\r\nnope\r\n", 17, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strcmp(out, "FOO123BAR\r\n") == 0, "findstr regex rc=%lu out='%s'", rc, out);
    write_file_bytes("fs.txt", "abc", 3);
    rc = run_cli("findstr.exe /R /C:abc$ fs.txt", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 1 && out[0] == '\0', "findstr $ without newline rc=%lu", rc);
    rc = run_cli("findstr.exe /L abc fs.txt", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strcmp(out, "abc") == 0, "findstr file no newline rc=%lu out='%s'", rc, out);

    /* 4. fc.exe */
    write_file_bytes("fc1.txt", "apple\nmango\n", 12);
    write_file_bytes("fc2.txt", "apple\nmango\n", 12);
    write_file_bytes("fc3.txt", "apple\nkiwi\n", 11);
    rc = run_cli("fc.exe fc1.txt fc2.txt", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strstr(out, "FC: no differences encountered") != NULL, "fc same rc=%lu", rc);
    rc = run_cli("fc.exe fc1.txt fc3.txt", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 1 && strstr(out, "*****") != NULL && strstr(out, "mango") && strstr(out, "kiwi"), "fc diff rc=%lu", rc);
    rc = run_cli("fc.exe /B fc1.txt fc3.txt", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 1 && strstr(out, "00000006:") != NULL, "fc /B rc=%lu out='%s'", rc, out);
    rc = run_cli("fc.exe fc1.txt no_such_file.txt", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 2, "fc missing rc=%lu", rc);

    /* 5. net.exe */
    rc = run_cli("net.exe help", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strstr(out, "NET") != NULL, "net help rc=%lu", rc);
    rc = run_cli("net.exe stop nonexistent_service_1433", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 2, "net stop nonexistent rc=%lu", rc);
    rc = run_cli("net.exe start", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strstr(out, "completed successfully") != NULL, "net start list rc=%lu", rc);
    rc = run_cli("net.exe user", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strstr(out, "User accounts") != NULL, "net user rc=%lu", rc);

    /* 6. sc.exe */
    rc = run_cli("sc.exe create", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 1639, "sc create missing args rc=%lu", rc);
    rc = run_cli("sc.exe create tt_cli_1433 binpath= \"C:\\Windows\\System32\\cmd.exe\" start= demand displayname= \"Titania 1433\"",
                 NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0, "sc create rc=%lu out='%s'", rc, out);
    rc = run_cli("sc.exe qc tt_cli_1433", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strstr(out, "Titania 1433") != NULL, "sc qc rc=%lu out='%s'", rc, out);
    rc = run_cli("sc.exe query tt_cli_1433", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strstr(out, "STOPPED") != NULL, "sc query rc=%lu", rc);
    rc = run_cli("sc.exe description tt_cli_1433 \"Test desc\"", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0, "sc description rc=%lu", rc);
    rc = run_cli("sc.exe delete tt_cli_1433", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0, "sc delete rc=%lu", rc);
    rc = run_cli("sc.exe delete tt_cli_1433", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 1060, "sc delete nonexistent rc=%lu", rc);

    /* 7. tasklist.exe */
    rc = run_cli("tasklist.exe", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strstr(out, "Image Name") != NULL && strstr(out, "tasklist.exe") != NULL,
          "tasklist table rc=%lu", rc);
    rc = run_cli("tasklist.exe /FO CSV /NH", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strstr(out, "Image Name") == NULL && strstr(out, "\"tasklist.exe\",") != NULL,
          "tasklist csv /nh rc=%lu", rc);
    snprintf(cmd, sizeof(cmd), "tasklist.exe /FI \"PID eq %lu\" /FO LIST", GetCurrentProcessId());
    rc = run_cli(cmd, NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strstr(out, "Image Name:   ") != NULL, "tasklist /FI PID rc=%lu", rc);
    rc = run_cli("tasklist.exe /FO bogus", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 1 && err[0] != '\0', "tasklist bad /FO rc=%lu", rc);

    /* 8. timeout.exe */
    rc = run_cli("timeout.exe /?", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strstr(out, "TIMEOUT") != NULL, "timeout /? rc=%lu", rc);
    rc = run_cli("timeout.exe", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 1, "timeout empty rc=%lu", rc);
    rc = run_cli("timeout.exe /T 1ab", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 1, "timeout bad int rc=%lu", rc);
    rc = run_cli("timeout.exe /T 0", "", 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 1, "timeout piped stdin should reject rc=%lu", rc);
    FreeConsole();
    SetStdHandle(STD_INPUT_HANDLE, NULL);
    AllocConsole();
    rc = run_cli("timeout.exe /T 0", NULL, 0, out, sizeof(out), err, sizeof(err), TRUE);
    CHECK(rc == 0, "timeout /T 0 on console rc=%lu", rc);

    /* 9. wscript.exe & cscript.exe */
    const char *js_src =
        "WScript.Echo(WScript.Name + '|' + WScript.Arguments.Count() + '|' + WScript.Arguments.Item(0));\n"
        "WScript.Quit(7);\n"
        "WScript.Echo('UNREACHABLE');\n";
    write_file_bytes("hello.js", js_src, strlen(js_src));
    rc = run_cli("cscript.exe //nologo hello.js foo bar", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 7, "cscript js quit rc=%lu", rc);
    CHECK(strstr(out, "Windows Script Host|2|foo") != NULL && strstr(out, "UNREACHABLE") == NULL,
          "cscript js out='%s'", out);
    const char *vbs_src = "WScript.Echo \"VBS:\" & WScript.Arguments.Count\nWScript.Quit 5\n";
    write_file_bytes("hello.vbs", vbs_src, strlen(vbs_src));
    rc = run_cli("cscript.exe //nologo hello.vbs a1", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 5 && strstr(out, "VBS:1") != NULL, "cscript vbs rc=%lu out='%s'", rc, out);
    rc = run_cli("wscript.exe //b hello.vbs a1", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 5, "wscript vbs rc=%lu", rc);

    /* 10. conhost.exe */
    rc = run_cli("conhost.exe --headless", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0, "conhost --headless rc=%lu", rc);
    rc = run_cli("conhost.exe --headless --width 80 --height 25 cmd.exe /c exit 42",
                 NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 42, "conhost child exit code rc=%lu", rc);

    /* Cleanup */
    (void)p1; (void)p2; (void)p3;
    SetCurrentDirectoryA(tmp);
    DeleteFileA("hello.js");
    DeleteFileA("hello.vbs");

    if (g_fail) {
        fprintf(stderr, "TEST_CLI_TOOLS_1433 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("CLI_TOOLS_1433 OK\n");
    return 0;
}
