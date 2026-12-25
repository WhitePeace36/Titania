/* The builtin reg.exe (src/reg_exe.cpp): add/query/delete/copy/import/export with Windows' switches, output and exit
 * codes (the outputs as Windows' reg.exe prints them; Wine's programs/reg tests, which run on Windows, agree).
 * winetricks runs "reg add ... /f"; before, there was no reg.exe. */
#include "cli_run.h"
#include "own_prefix.h"
#include <sddl.h>

#define KEY "Software\\TitaniaRegTest"
#define REG "C:\\windows\\system32\\reg.exe "

static int reg(const char *args)
{
    char c[2048];
    snprintf(c, sizeof c, REG "%s", args);
    return run(c);
}
static DWORD get(const char *sub, const char *name, void *buf, DWORD *size, REGSAM sam)
{
    HKEY k; DWORD t = 0;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, sub, 0, KEY_READ | sam, &k)) return 0xFFFF;
    LONG r = RegQueryValueExA(k, name, NULL, &t, buf, size);
    RegCloseKey(k);
    return r ? 0xFFFF : t;
}

/* deletes path (or imports a file that does) with the view; its exit code */
static int delete_in_view(int import, const char *full, const char *path, int view, const char *file)
{
    char a[512], text[512];
    if (import) {
        snprintf(text, sizeof text, "REGEDIT4\r\n\r\n[-%s\\%s]\r\n", full, path);
        write_file(file, text, strlen(text));
        snprintf(a, sizeof a, "import \"%s\" /reg:%d", file, view);
    } else snprintf(a, sizeof a, "delete \"%s\\%s\" /f /reg:%d", full, path, view);
    printf("%s\n", a);
    return reg(a);
}
/* the user's hive refuses and is not emptied; of a hive loaded from a file the subkeys go, the root stays, for delete and import */
static void hives(const char *file)
{
    char user[200], hive[MAX_PATH], b[16], *sid = NULL; DWORD n = sizeof user, d; HANDLE t; HKEY k; BOOLEAN was;
    BOOLEAN (WINAPI *priv)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "RtlAdjustPrivilege");
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t) && GetTokenInformation(t, TokenUser, user, n, &n) && ConvertSidToStringSidA(((TOKEN_USER *)user)->User.Sid, &sid)); CloseHandle(t);
    priv(17, TRUE, FALSE, &was); priv(18, TRUE, FALSE, &was);   /* SeBackup, SeRestore */
    GetTempPathA(sizeof hive - 16, hive); strcat(hive, "regviews.dat"); DeleteFileA(hive);
    CHECK(reg("add HKCU\\" KEY "\\sub /v V /d whole /f") == 0);
    CHECK(!RegOpenKeyExA(HKEY_CURRENT_USER, KEY, 0, KEY_READ, &k) && !RegSaveKeyA(k, hive, NULL)); RegCloseKey(k);
#define WHOLE(root, sub) (n = sizeof b, !RegGetValueA(root, sub, "V", RRF_RT_REG_SZ, NULL, b, &n) && !strcmp(b, "whole"))
    for (int import = 0; import < 2; import++) for (int view = 32; view <= 64; view += 32) {
        CHECK(delete_in_view(import, "HKEY_USERS", sid, view, file) == !import);
        CHECK(WHOLE(HKEY_CURRENT_USER, KEY "\\sub"));
        for (int i = 0; i < 2; i++) {
            const HKEY root = i ? HKEY_USERS : HKEY_LOCAL_MACHINE;
            CHECK(!(d = RegLoadKeyA(root, "TitaniaHive", hive))); CHECK(WHOLE(root, "TitaniaHive\\sub"));
            d = delete_in_view(import, i ? "HKEY_USERS" : "HKEY_LOCAL_MACHINE", "TitaniaHive", view, file);
            /* Win11 26100, q1440.root.reg_delete_f.HKLM.* and .HKU.*: "Access is denied.", the subkeys are gone, the root stays, and so it is loaded again;
             * q1440.root.reg_import_minus_key.HKLM.* and .HKU.*: the same with a success */
            CHECK(import ? !d : d == 1 && strstr(err, "ERROR: Access is denied.")); CHECK(!RegUnLoadKeyA(root, "TitaniaHive"));
            CHECK(!RegLoadKeyA(root, "TitaniaHive", hive));
            CHECK(RegOpenKeyExA(root, "TitaniaHive\\sub", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND);
            CHECK(!RegUnLoadKeyA(root, "TitaniaHive"));
            DeleteFileA(hive); CHECK(!RegOpenKeyExA(HKEY_CURRENT_USER, KEY, 0, KEY_READ, &k) && !RegSaveKeyA(k, hive, NULL)); RegCloseKey(k);
        }
    }
    DeleteFileA(hive); LocalFree(sid);
}
/* a name with a NUL in a .reg file is not the name before the NUL, and not the root: nothing is deleted, nothing written */
static void nul_names(const char *file)
{
    static const struct { const char *text; DWORD size; } in[] = {
#define T(s) { s, sizeof s - 1 }
        T("REGEDIT4\r\n\r\n[-HKEY_CURRENT_USER\\\0x]\r\n"), T("REGEDIT4\r\n\r\n[-HKEY_LOCAL_MACHINE\\\0x]\r\n"), T("REGEDIT4\r\n\r\n[-HKEY_LOCAL_MACHINE\\Software\\\0x]\r\n"),
        T("REGEDIT4\r\n\r\n[-HKEY_LOCAL_MACHINE\\Software\\TitaniaNul\0junk]\r\n"), T("REGEDIT4\r\n\r\n[-HKEY_LOCAL_MACHINE\\Software\0junk\\TitaniaNul]\r\n"),
        T("REGEDIT4\r\n\r\n[HKEY_LOCAL_MACHINE\\Software\\TitaniaNul\0junk]\r\n\"V\"=-\r\n@=\"bad\"\r\n"), T("REGEDIT4\r\n\r\n[HKEY_LOCAL_MACHINE\\Software\\TitaniaNul]\r\n\"V\0junk\"=-\r\n\"\0junk\"=\"bad\"\r\n"),
        T("REGEDIT\r\nHKEY_CLASSES_ROOT\\TitaniaNul\0junk = bad\r\n") };
#undef T
    const HKEY roots[] = { HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_CLASSES_ROOT }; const char *keys[] = { "Software\\TitaniaNul", "Software\\TitaniaNul", "TitaniaNul" }; char a[512], b[16]; DWORD n; HKEY k;
    for (int c = 0; c < (int)(sizeof in / sizeof *in); c++) for (int by = 0; by < 4; by++) {
        const char *const how[] = { REG "import \"%s\"", REG "import \"%s\" /reg:32", REG "import \"%s\" /reg:64", "C:\\windows\\regedit.exe /s \"%s\"" };
        for (int i = 0; i < 6; i++) {
            CHECK(!RegCreateKeyExA(roots[i / 2], keys[i / 2], 0, NULL, 0, KEY_ALL_ACCESS | (i % 2 ? KEY_WOW64_64KEY : KEY_WOW64_32KEY), NULL, &k, NULL) && !RegSetValueExA(k, "V", 0, REG_SZ, (const BYTE *)"whole", 6));
            RegDeleteValueA(k, NULL); RegCloseKey(k);
        }
        write_file(file, in[c].text, in[c].size); snprintf(a, sizeof a, how[by], file); CHECK(run(a) == 0);
        for (int i = 0; i < 3; i++) for (int view = 0; view < 2; view++) {
            const DWORD sam = KEY_READ | (view ? KEY_WOW64_64KEY : KEY_WOW64_32KEY); BOOL whole = !RegOpenKeyExA(roots[i], keys[i], 0, sam, &k);
            whole = whole && (n = sizeof b, !RegQueryValueExA(k, "V", NULL, NULL, (BYTE *)b, &n)) && !strcmp(b, "whole") && RegQueryValueExA(k, NULL, NULL, NULL, NULL, &n) == ERROR_FILE_NOT_FOUND;
            RegCloseKey(k); if (!whole) { printf("FAIL NUL %d, %s: root %d, view %d\n", c, how[by], i, view); fails++; }
        }
    }
    for (int i = 0; i < 3; i++) for (int view = 0; view < 2; view++) if (!RegOpenKeyExA(roots[i], i < 2 ? "Software" : NULL, 0, KEY_ALL_ACCESS | (view ? KEY_WOW64_64KEY : KEY_WOW64_32KEY), &k)) { RegDeleteTreeA(k, "TitaniaNul"); RegCloseKey(k); }
}
/* a key directly below a root, in one view: the other view's key of that name stays (its own prefix: HKLM\Software) */
static int views(void)
{
    need_own_prefix();
    static const char *const root[] = { "HKEY_CLASSES_ROOT", "HKEY_CLASSES_ROOT", "HKEY_LOCAL_MACHINE" }, *const key[] = { "Media Type", "CLSID", "Software" };
    char a[512], file[MAX_PATH], text[512];
    GetTempPathA(sizeof file - 16, file); strcat(file, "regviews.reg");
    nul_names(file); hives(file);
    for (int import = 0; import < 2; import++) for (int i = 0; i < 3; i++) for (int v = 0; v < 2; v++) {
        const int gone = v ? 64 : 32, kept = v ? 32 : 64;
        for (int w = 32; w <= 64; w += 32) {
            snprintf(a, sizeof a, "add \"%s\\%s\\TitaniaView\\sub\" /v V /d %d /f /reg:%d", root[i], key[i], w, w);
            CHECK(reg(a) == 0);
        }
        CHECK(delete_in_view(import, root[i], key[i], gone, file) == 0);
        if (import && i == 2) {
            /* TDR-7 (RUN29): [-HKEY_LOCAL_MACHINE\Software] in .reg import protects the hive root;
             * verify TitaniaView survives it, then verify [-HKEY_LOCAL_MACHINE\Software\TitaniaView]
             * deletes only the requested view while leaving the other view intact. */
            snprintf(a, sizeof a, "query \"%s\\%s\\TitaniaView\\sub\" /v V /reg:%d", root[i], key[i], gone);
            snprintf(text, sizeof text, "    V    REG_SZ    %d\r\n", gone);
            CHECK(reg(a) == 0 && strstr(out, text));
            CHECK(delete_in_view(1, root[i], "Software\\TitaniaView", gone, file) == 0);
        }
        snprintf(a, sizeof a, "query \"%s\\%s\\TitaniaView\" /reg:%d", root[i], key[i], gone);
        CHECK(reg(a) == 1);
        if (!import && i == 2 && v) { CHECK(reg("query HKLM\\System /reg:64") == 0); continue; }   /* the 64-bit Software holds the 32-bit one */
        snprintf(a, sizeof a, "query \"%s\\%s\\TitaniaView\\sub\" /v V /reg:%d", root[i], key[i], kept);
        snprintf(text, sizeof text, "    V    REG_SZ    %d\r\n", kept);
        CHECK(reg(a) == 0 && strstr(out, text));
    }
    DeleteFileA(file);
    if (!fails) printf("REG VIEWS OK\n");
    return fails != 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "views")) return views();
    char tmp[MAX_PATH], file[MAX_PATH], args[1024], buf[4096];
    DWORD l, d;
    GetTempPathA(sizeof tmp, tmp);
    CHECK(GetFileAttributesA("C:\\windows\\SysWOW64\\reg.exe") != INVALID_FILE_ATTRIBUTES);
    RegDeleteTreeA(HKEY_CURRENT_USER, KEY);
    setvbuf(stdout, NULL, _IONBF, 0);

    /* syntax */
    CHECK(reg("") == 1 && strstr(err, "ERROR: Invalid syntax."));
    CHECK(reg("/?") == 0 && strstr(out, "REG Operation [Parameter List]"));
    CHECK(reg("query /?") == 0);
    CHECK(reg("query") == 1);
    CHECK(reg("query HKCU\\" KEY " /v") == 1 && !strcmp(err, "ERROR: Invalid syntax.\r\nType \"REG QUERY /?\" for usage.\r\n"));
    CHECK(reg("query HKCU\\" KEY " /v a /ve") == 1);
    CHECK(reg("query HKCU\\" KEY " /s /s") == 1);
    CHECK(reg("query HKCU\\" KEY " /reg:32 /reg:64") == 1);
    CHECK(reg("query HKXX\\" KEY) == 1 && strstr(err, "ERROR: Invalid key name."));
    CHECK(reg("query HKCU\\" KEY) == 1 && !strcmp(err, "ERROR: The system was unable to find the specified registry key or value.\r\n"));
    CHECK(reg("bogus") == 1);

    /* add */
    CHECK(reg("add HKCU\\" KEY " /v Test1 /d \"Hello, World\" /f") == 0 && !strcmp(out, "The operation completed successfully.\r\n"));
    CHECK(reg("add HKCU\\" KEY " /v Test2 /t REG_DWORD /d 0x123 /f") == 0);
    l = sizeof buf; CHECK(get(KEY, "Test1", buf, &l, 0) == REG_SZ && l == 13 && !strcmp(buf, "Hello, World"));
    l = 4; CHECK(get(KEY, "Test2", &d, &l, 0) == REG_DWORD && d == 0x123);
    /* numbers: decimal with leading zeros, hex, limits, junk */
    CHECK(reg("add HKCU\\" KEY " /v d6 /t REG_DWORD /d 0123 /f") == 0);
    l = 4; CHECK(get(KEY, "d6", &d, &l, 0) == REG_DWORD && d == 123);
    CHECK(reg("add HKCU\\" KEY " /v d7 /t REG_DWORD /d 0xffffffff /f") == 0);
    CHECK(reg("add HKCU\\" KEY " /v dx /t REG_DWORD /d 4294967296 /f") == 1);
    CHECK(reg("add HKCU\\" KEY " /v dx /t REG_DWORD /d zzz /f") == 1);
    CHECK(reg("add HKCU\\" KEY " /v dx /t REG_DWORD /d -1 /f") == 1);
    CHECK(reg("add HKCU\\" KEY " /v dx /t REG_DWORD /f") == 1);
    l = 4; CHECK(get(KEY, "dx", &d, &l, 0) == 0xFFFF);
    ULONGLONG q;
    CHECK(reg("add HKCU\\" KEY " /v q /t REG_QWORD /d -1 /f") == 0);
    l = 8; CHECK(get(KEY, "q", &q, &l, 0) == REG_QWORD && q == ~0ull);
    CHECK(reg("add HKCU\\" KEY " /v q2 /t REG_QWORD /d -0x1 /f") == 1);
    CHECK(reg("add HKCU\\" KEY " /v b /t REG_BINARY /d deadbeef /f") == 0);
    l = sizeof buf; CHECK(get(KEY, "b", buf, &l, 0) == REG_BINARY && l == 4 && !memcmp(buf, "\xde\xad\xbe\xef", 4));
    CHECK(reg("add HKCU\\" KEY " /v b2 /t REG_BINARY /d xyz /f") == 1);
    /* REG_MULTI_SZ: \0 or /s separators; no empty strings in the middle */
    CHECK(reg("add HKCU\\" KEY " /v m0 /t REG_MULTI_SZ /d \"three\\0little\\0strings\" /f") == 0);
    l = sizeof buf; CHECK(get(KEY, "m0", buf, &l, 0) == REG_MULTI_SZ && l == 22 && !memcmp(buf, "three\0little\0strings\0", 22));
    CHECK(reg("add HKCU\\" KEY " /v m1 /t REG_MULTI_SZ /s # /d \"a#b\" /f") == 0);
    l = sizeof buf; CHECK(get(KEY, "m1", buf, &l, 0) == REG_MULTI_SZ && l == 5 && !memcmp(buf, "a\0b\0", 5));
    CHECK(reg("add HKCU\\" KEY " /v m2 /t REG_MULTI_SZ /s # /d \"two##strings\" /f") == 1);
    CHECK(reg("add HKCU\\" KEY " /v m3 /t REG_MULTI_SZ /s ## /d \"a##b\" /f") == 1);
    CHECK(reg("add HKCU\\" KEY " /v e /t REG_EXPAND_SZ /d %TEMP%x /f") == 0);
    l = sizeof buf; CHECK(get(KEY, "e", buf, &l, 0) == REG_EXPAND_SZ && !strcmp(buf, "%TEMP%x"));
    CHECK(reg("add HKCU\\" KEY " /ve /d def /f") == 0);
    l = sizeof buf; CHECK(get(KEY, NULL, buf, &l, 0) == REG_SZ && !strcmp(buf, "def"));
    CHECK(reg("add HKCU\\" KEY " /v t /t REG_BOGUS /d 1 /f") == 1);
    CHECK(reg("add HKCU\\" KEY " /v a /v b /f") == 1);
    CHECK(reg("add HKCU\\" KEY "\\Created") == 0);   /* just the key */
    /* an existing value without /f: asked; "n" keeps it (exit code 0), "y" replaces it */
    {
        char c[512];
        snprintf(c, sizeof c, REG "add HKCU\\" KEY " /v Test1 /d other");
        CHECK(run_in(c, "n\r\n") == 0 && strstr(out, "Value Test1 exists, overwrite(Yes/No)?") && strstr(out, "The operation was canceled by the user."));
        l = sizeof buf; CHECK(get(KEY, "Test1", buf, &l, 0) == REG_SZ && !strcmp(buf, "Hello, World"));
        CHECK(run_in(c, "y\r\n") == 0 && strstr(out, "The operation completed successfully."));
        l = sizeof buf; CHECK(get(KEY, "Test1", buf, &l, 0) == REG_SZ && !strcmp(buf, "other"));
        reg("add HKCU\\" KEY " /v Test1 /d \"Hello, World\" /f");
    }

    /* query: Windows' layout */
    RegDeleteTreeA(HKEY_CURRENT_USER, KEY);
    reg("add HKCU\\" KEY " /v Test1 /d \"Hello, World\" /f");
    reg("add HKCU\\" KEY " /v Test2 /t REG_DWORD /d 0x123 /f");
    CHECK(reg("query HKCU\\" KEY) == 0 &&
          !strcmp(out, "\r\nHKEY_CURRENT_USER\\" KEY "\r\n    Test1    REG_SZ    Hello, World\r\n    Test2    REG_DWORD    0x123\r\n\r\n"));
    CHECK(reg("query HKCU\\" KEY " /v Test1") == 0 && !strcmp(out, "\r\nHKEY_CURRENT_USER\\" KEY "\r\n    Test1    REG_SZ    Hello, World\r\n\r\n"));
    CHECK(reg("query HKCU\\" KEY " /v Missing") == 1);
    CHECK(reg("query HKCU\\" KEY " /ve") == 0 && strstr(out, "    (Default)    REG_SZ    (value not set)\r\n"));
    reg("add HKCU\\" KEY "\\subkey /v Test3 /d \"Some string data\" /f");
    reg("add HKCU\\" KEY "\\subkey /v Wine /d \"Second instance\" /f");
    reg("add HKCU\\" KEY " /v Wine /d \"First instance\" /f");
    reg("add HKCU\\" KEY " /v Xbin /t REG_BINARY /d 0aFF /f");
    reg("add HKCU\\" KEY " /v Ymulti /t REG_MULTI_SZ /d a\\0b /f");
    CHECK(reg("query HKCU\\" KEY) == 0 &&
          !strcmp(out, "\r\nHKEY_CURRENT_USER\\" KEY "\r\n    Test1    REG_SZ    Hello, World\r\n    Test2    REG_DWORD    0x123\r\n"
                       "    Wine    REG_SZ    First instance\r\n    Xbin    REG_BINARY    0AFF\r\n    Ymulti    REG_MULTI_SZ    a\\0b\r\n\r\n"
                       "HKEY_CURRENT_USER\\" KEY "\\subkey\r\n"));
    CHECK(reg("query HKCU\\" KEY "\\ /v Wine /s") == 0 &&
          !strcmp(out, "\r\nHKEY_CURRENT_USER\\" KEY "\r\n    Wine    REG_SZ    First instance\r\n\r\n"
                       "HKEY_CURRENT_USER\\" KEY "\\subkey\r\n    Wine    REG_SZ    Second instance\r\n\r\nEnd of search: 2 match(es) found.\r\n"));
    CHECK(reg("query HKCU\\" KEY "\\subkey /s") == 0 &&
          !strcmp(out, "\r\nHKEY_CURRENT_USER\\" KEY "\\subkey\r\n    Test3    REG_SZ    Some string data\r\n    Wine    REG_SZ    Second instance\r\n\r\n"));

    /* copy */
    CHECK(reg("copy HKCU\\" KEY " HKCU\\" KEY "Copy /s /f") == 0 && !strcmp(out, "The operation completed successfully.\r\n"));
    l = sizeof buf; CHECK(get(KEY "Copy\\subkey", "Test3", buf, &l, 0) == REG_SZ && !strcmp(buf, "Some string data"));
    CHECK(reg("copy HKCU\\" KEY " HKCU\\" KEY " /f") == 1);
    /* /s into its own subkey: refused (bug: copied into itself without end), nothing created */
    CHECK(reg("copy HKCU\\" KEY " hkcu\\" KEY "\\Inner /s /f") == 1 && strstr(err, "cannot be the same"));
    CHECK(reg("query HKCU\\" KEY "\\Inner") == 1);
    CHECK(reg("copy HKCU\\" KEY "Missing HKCU\\" KEY "Copy2 /f") == 1);
    RegDeleteTreeA(HKEY_CURRENT_USER, KEY "Copy");

    /* export and import */
    snprintf(file, sizeof file, "%sregexe.reg", tmp);
    DeleteFileA(file);
    snprintf(args, sizeof args, "export HKCU\\" KEY " \"%s\"", file);
    CHECK(reg(args) == 0 && !strcmp(out, "The operation completed successfully.\r\n"));
    WCHAR w[2048];
    HANDLE h = CreateFileA(file, GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
    l = 0; ReadFile(h, w, sizeof w - 2, &l, NULL); CloseHandle(h);
    w[l / 2] = 0;
    CHECK(w[0] == 0xFEFF && !wcsncmp(w + 1, L"Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\" KEY L"]\r\n", 75));
    CHECK(wcsstr(w, L"\"Test2\"=dword:00000123\r\n") && wcsstr(w, L"\"Xbin\"=hex:0a,ff\r\n"));
    snprintf(args, sizeof args, "export HKCU\\" KEY "Missing \"%s\" /y", file);
    CHECK(reg(args) == 1);
    RegDeleteTreeA(HKEY_CURRENT_USER, KEY);
    snprintf(args, sizeof args, "import \"%s\"", file);
    CHECK(reg(args) == 0 && !strcmp(out, "The operation completed successfully.\r\n"));
    l = 4; CHECK(get(KEY, "Test2", &d, &l, 0) == REG_DWORD && d == 0x123);
    l = sizeof buf; CHECK(get(KEY "\\subkey", "Wine", buf, &l, 0) == REG_SZ && !strcmp(buf, "Second instance"));
    CHECK(reg("import C:\\does\\not\\exist.reg") == 1);
    /* /reg:32 and /reg:64: HKLM\Software is redirected for the 32-bit view */
    CHECK(reg("add HKLM\\Software\\TitaniaRegView /v V /d 32 /f /reg:32") == 0);
    CHECK(reg("query HKLM\\Software\\Wow6432Node\\TitaniaRegView /v V /reg:64") == 0 && strstr(out, "    V    REG_SZ    32\r\n"));
    CHECK(reg("query HKLM\\Software\\TitaniaRegView /reg:64") == 1);
    CHECK(reg("delete HKLM\\Software\\TitaniaRegView /f /reg:32") == 0);
    CHECK(reg("query HKLM\\Software\\Wow6432Node\\TitaniaRegView /reg:64") == 1);

    /* delete */
    CHECK(reg("delete HKCU\\" KEY " /v Test1 /f") == 0 && !strcmp(out, "The operation completed successfully.\r\n"));
    l = sizeof buf; CHECK(get(KEY, "Test1", buf, &l, 0) == 0xFFFF);
    CHECK(reg("delete HKCU\\" KEY " /v Test1 /f") == 1 && strstr(err, "ERROR: The system was unable to find the specified registry key or value."));
    CHECK(reg("delete HKCU\\" KEY " /va /f") == 0);
    l = sizeof buf; CHECK(get(KEY, "Test2", buf, &l, 0) == 0xFFFF);
    CHECK(reg("delete HKCU /f") == 1);
    {
        char c[512];
        snprintf(c, sizeof c, REG "delete HKCU\\" KEY);
        CHECK(run_in(c, "n\n") == 0 && strstr(out, "Permanently delete the registry key HKEY_CURRENT_USER\\" KEY " (Yes/No)?"));
        HKEY k; CHECK(!RegOpenKeyExA(HKEY_CURRENT_USER, KEY, 0, KEY_READ, &k)); RegCloseKey(k);
    }
    CHECK(reg("delete HKCU\\" KEY " /f") == 0);
    HKEY k; CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, KEY, 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND);
    CHECK(reg("delete HKCU\\" KEY " /f") == 1);
    CHECK(reg("save HKCU\\x y") == 1);

    DeleteFileA(file);
    if (!fails) printf("REG OK\n");
    return fails != 0;
}
