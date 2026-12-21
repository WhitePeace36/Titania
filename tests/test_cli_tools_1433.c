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

static DWORD run_cli_ex(const char *cmdline, const char *stdin_data, int stdin_len,
                        char *out_buf, size_t out_cap, size_t *out_len,
                        char *err_buf, size_t err_cap, BOOL inherit_console_in)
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
        if (out_len) *out_len = 0;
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
        if (out_len) *out_len = pos;
    } else if (out_len) {
        *out_len = 0;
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

static DWORD run_cli(const char *cmdline, const char *stdin_data, int stdin_len,
                     char *out_buf, size_t out_cap, char *err_buf, size_t err_cap,
                     BOOL inherit_console_in)
{
    return run_cli_ex(cmdline, stdin_data, stdin_len, out_buf, out_cap, NULL, err_buf, err_cap, inherit_console_in);
}

static int mem_contains(const char *hay, size_t hlen, const char *needle, size_t nlen)
{
    if (nlen == 0 || nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) return 1;
    }
    return 0;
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

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--check-consize") == 0) {
        CONSOLE_SCREEN_BUFFER_INFO csbi;
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!GetConsoleScreenBufferInfo(hOut, &csbi)) return 99;
        printf("%dx%d\n", (int)csbi.dwSize.X, (int)csbi.dwSize.Y);
        return (csbi.dwSize.X == 40 && csbi.dwSize.Y == 10) ? 0 : 1;
    }

    char tmp[MAX_PATH], base[MAX_PATH], cmd[1024];
    static char out[65536];
    char err[4096];
    size_t out_len = 0;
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
    /* Cyclic copy must fail with rc=4 BEFORE creating dst dir */
    rc = run_cli("xcopy.exe /E xsrc xsrc\\sub\\", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 4 && GetFileAttributesA("xsrc\\sub") == INVALID_FILE_ATTRIBUTES,
          "xcopy cyclic /E rc=%lu sub_attr=%#lx", rc, GetFileAttributesA("xsrc\\sub"));
    rc = run_cli("xcopy.exe /S xsrc\\* xsrc\\sub2\\", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 4 && GetFileAttributesA("xsrc\\sub2") == INVALID_FILE_ATTRIBUTES,
          "xcopy cyclic /S wildcard rc=%lu", rc);
    /* /T creates directory tree without copying files */
    CreateDirectoryA("tsrc", NULL);
    CreateDirectoryA("tsrc\\sub", NULL);
    CreateDirectoryA("tsrc\\emptydir", NULL);
    write_file_bytes("tsrc\\sub\\f.txt", "data", 4);
    rc = run_cli("xcopy.exe /T tsrc tdst\\", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0, "xcopy /T rc=%lu", rc);
    CHECK((GetFileAttributesA("tdst\\sub") & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
          GetFileAttributesA("tdst\\sub\\f.txt") == INVALID_FILE_ATTRIBUTES &&
          GetFileAttributesA("tdst\\emptydir") == INVALID_FILE_ATTRIBUTES,
          "xcopy /T dirs/files mismatch");
    rc = run_cli("xcopy.exe /T /E tsrc tdst2\\", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && (GetFileAttributesA("tdst2\\emptydir") & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
          GetFileAttributesA("tdst2\\sub\\f.txt") == INVALID_FILE_ATTRIBUTES,
          "xcopy /T /E mismatch");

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
    /* Linear-time regex check: multi-* non-matching input must finish fast */
    {
        ULONGLONG t0 = GetTickCount64();
        rc = run_cli("findstr.exe /R \"a*a*a*a*a*a*a*a*a*a*a*a*b\"",
                     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n", 42,
                     out, sizeof(out), err, sizeof(err), FALSE);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(rc == 1 && dt < 2000, "findstr NFA perf rc=%lu dt=%llu ms", rc, (unsigned long long)dt);
    }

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
    /* /LB1000000 clamped to file size, /LBabc rejected, >50-line resync, embedded NUL */
    rc = run_cli("fc.exe /LBabc fc1.txt fc3.txt", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == (DWORD)-1, "fc /LBabc rc=%lu", rc);
    {
        ULONGLONG t0 = GetTickCount64();
        rc = run_cli("fc.exe /LB1000000 fc1.txt fc3.txt", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(rc == 1 && dt < 2000, "fc /LB1000000 rc=%lu dt=%llu ms", rc, (unsigned long long)dt);
    }
    {
        char b1[4096], b2[4096];
        int o1 = 0, o2 = 0;
        for (int i = 0; i < 60; i++) {
            o1 += snprintf(b1 + o1, sizeof(b1) - (size_t)o1, "left_%d\n", i);
            o2 += snprintf(b2 + o2, sizeof(b2) - (size_t)o2, "right_%d\n", i);
        }
        o1 += snprintf(b1 + o1, sizeof(b1) - (size_t)o1, "sync1\nsync2\nsync3\ntailA\n");
        o2 += snprintf(b2 + o2, sizeof(b2) - (size_t)o2, "sync1\nsync2\nsync3\ntailB\n");
        write_file_bytes("fc_big1.txt", b1, (size_t)o1);
        write_file_bytes("fc_big2.txt", b2, (size_t)o2);
        rc = run_cli("fc.exe fc_big1.txt fc_big2.txt", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
        CHECK(rc == 1 && strstr(out, "Resync Failed") == NULL && strstr(out, "tailA") != NULL && strstr(out, "tailB") != NULL,
              "fc >50-line resync rc=%lu", rc);
    }
    {
        const char n1[] = { 'a', 'b', '\0', 'c', 'd', '\n' };
        const char n2[] = { 'a', 'b', '\0', 'e', 'f', '\n' };
        write_file_bytes("fc_nul1.txt", n1, sizeof(n1));
        write_file_bytes("fc_nul2.txt", n2, sizeof(n2));
        rc = run_cli_ex("fc.exe fc_nul1.txt fc_nul2.txt", NULL, 0, out, sizeof(out), &out_len, err, sizeof(err), FALSE);
        CHECK(rc == 1 && mem_contains(out, out_len, "cd", 2) && mem_contains(out, out_len, "ef", 2),
              "fc embedded NUL rc=%lu len=%zu", rc, out_len);
    }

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
    /* /M /FO CSV unbroken quotes, /SVC + /FO LIST extra fields, strict /FI validation */
    rc = run_cli("tasklist.exe /M /FO CSV", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strstr(out, "\"Modules\"") != NULL && out[strlen(out) - 1] == '\n',
          "tasklist /M /FO CSV rc=%lu", rc);
    {
        int bad_csv = 0;
        const char *p = out;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t ll = nl ? (size_t)(nl - p) : strlen(p);
            if (ll > 0 && p[ll - 1] == '\r') ll--;
            if (ll > 0 && (p[0] != '"' || p[ll - 1] != '"')) bad_csv = 1;
            if (!nl) break;
            p = nl + 1;
        }
        CHECK(!bad_csv, "tasklist /M /FO CSV truncated/broken CSV line");
    }
    rc = run_cli("tasklist.exe /SVC /FO LIST", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strstr(out, "Services:") != NULL, "tasklist /SVC /FO LIST rc=%lu", rc);
    rc = run_cli("tasklist.exe /V /FO LIST", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strstr(out, "Status:") != NULL, "tasklist /V /FO LIST rc=%lu", rc);
    rc = run_cli("tasklist.exe /FI \"BOGUS eq 1\"", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 1 && err[0] != '\0', "tasklist bad /FI field rc=%lu", rc);
    rc = run_cli("tasklist.exe /FI \"PID eq abc\"", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 1 && err[0] != '\0', "tasklist bad /FI numeric rc=%lu", rc);
    rc = run_cli("tasklist.exe /FI \"IMAGENAME gt a\"", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 1 && err[0] != '\0', "tasklist bad /FI string op rc=%lu", rc);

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
    /* Strict //T: parsing, Echo empty first arg, Quit non-numeric, StdOut.ReadLine direction check */
    rc = run_cli("cscript.exe //nologo //T:abc hello.js", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 1, "cscript //T:abc rc=%lu", rc);
    const char *edge_js =
        "WScript.Echo('', 'a');\n"
        "try { WScript.Quit('bad'); WScript.Echo('NO_THROW'); } catch(e) { WScript.Echo('QUIT_CAUGHT'); }\n"
        "try { WScript.StdOut.ReadLine(); WScript.Echo('NO_MODE_ERR'); } catch(e) { WScript.Echo('MODE_CAUGHT'); }\n";
    write_file_bytes("edge.js", edge_js, strlen(edge_js));
    rc = run_cli("cscript.exe //nologo //T:10 edge.js", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0 && strncmp(out, " a\r\n", 4) == 0 &&
          strstr(out, "QUIT_CAUGHT") != NULL && strstr(out, "NO_THROW") == NULL &&
          strstr(out, "MODE_CAUGHT") != NULL && strstr(out, "NO_MODE_ERR") == NULL,
          "cscript edge.js rc=%lu out='%s'", rc, out);

    /* 10. conhost.exe */
    rc = run_cli("conhost.exe --headless", NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 0, "conhost --headless rc=%lu", rc);
    rc = run_cli("conhost.exe --headless --width 80 --height 25 cmd.exe /c exit 42",
                 NULL, 0, out, sizeof(out), err, sizeof(err), FALSE);
    CHECK(rc == 42, "conhost child exit code rc=%lu", rc);
    /* Shrinking console buffer dimensions via conhost */
    {
        char self_exe[MAX_PATH];
        GetModuleFileNameA(NULL, self_exe, sizeof(self_exe));
        snprintf(cmd, sizeof(cmd), "conhost.exe --headless --width 40 --height 10 \"%s\" --check-consize", self_exe);
        STARTUPINFOA si;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof(pi));
        BOOL cok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(cok, "conhost shrink CreateProcess failed (%lu)", GetLastError());
        if (cok) {
            WaitForSingleObject(pi.hProcess, 15000);
            DWORD crc = 99;
            GetExitCodeProcess(pi.hProcess, &crc);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CHECK(crc == 0, "conhost shrink to 40x10 rc=%lu", crc);
        }
    }

    /* Cleanup */
    SetCurrentDirectoryA(tmp);
    DeleteFileA("hello.js");
    DeleteFileA("hello.vbs");
    DeleteFileA("edge.js");

    if (g_fail) {
        fprintf(stderr, "TEST_CLI_TOOLS_1433 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("CLI_TOOLS_1433 OK\n");
    return 0;
}
