/* The builtin regedit.exe (src/regedit.cpp): /s imports of "Windows Registry Editor Version 5.00" (UTF-16LE) and
 * REGEDIT4 (ANSI) files with every value form, deletions of keys and values, continued hex lines; /e and /a exports
 * read back and imported again (round trip); errors and exit codes. winetricks and Lutris import .reg files this way
 * ("regedit /S x.reg"); before, there was no regedit.exe. */
#include "cli_run.h"
#include <stdlib.h>

#define KEY "Software\\TitaniaRegeditTest"
static char tmp[MAX_PATH];
static void write_str(const char *path, const char *s) { write_file(path, s, strlen(s)); }

static int reg_str(const char *sub, const char *name, WCHAR *buf, DWORD size, DWORD *type)
{
    HKEY k;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, sub, 0, KEY_READ, &k)) return 0;
    WCHAR wn[128]; MultiByteToWideChar(CP_ACP, 0, name, -1, wn, 128);
    DWORD l = size;
    LONG r = RegQueryValueExW(k, name[0] ? wn : NULL, NULL, type, (BYTE *)buf, &l);
    RegCloseKey(k);
    return r ? -1 : (int)l;
}
static BOOL key_exists(const char *sub)
{
    HKEY k;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, sub, 0, KEY_READ, &k)) return FALSE;
    RegCloseKey(k);
    return TRUE;
}
static void regedit(char *cmd, size_t n, const char *args) { snprintf(cmd, n, "C:\\windows\\regedit.exe %s", args); }

/* every value as the first import leaves it */
static void check_values(void)
{
    WCHAR b[256]; DWORD t = 0; int l;
    l = reg_str(KEY, "Str", b, sizeof b, &t);
    CHECK(l == 2 * 14 && t == REG_SZ && !wcscmp(b, L"a \"quoted\" \\x"));
    l = reg_str(KEY, "Unicode", b, sizeof b, &t);
    CHECK(l == 2 * 10 && t == REG_SZ && !wcscmp(b, L"Gr\x00fc\x00df" L"e \x65e5\x672c\x8a9e"));
    l = reg_str(KEY, "", b, sizeof b, &t);
    CHECK(l == 2 * 8 && t == REG_SZ && !wcscmp(b, L"default"));
    l = reg_str(KEY, "Dw", b, sizeof b, &t);
    CHECK(l == 4 && t == REG_DWORD && *(DWORD *)b == 0xdeadbeef);
    l = reg_str(KEY, "Bin", b, sizeof b, &t);
    CHECK(l == 40 && t == REG_BINARY && ((BYTE *)b)[0] == 0 && ((BYTE *)b)[39] == 39);
    l = reg_str(KEY, "Exp", b, sizeof b, &t);
    CHECK(l == 2 * 14 && t == REG_EXPAND_SZ && !wcscmp(b, L"%SystemRoot%x"));
    l = reg_str(KEY, "Multi", b, sizeof b, &t);
    CHECK(l == 2 * 6 && t == REG_MULTI_SZ && !memcmp(b, L"a\0bc\0", 12));
    l = reg_str(KEY, "Q", b, sizeof b, &t);
    CHECK(l == 8 && t == REG_QWORD && *(ULONGLONG *)b == 0x0102030405060708ull);
    l = reg_str(KEY, "None", b, sizeof b, &t);
    CHECK(l == 2 && t == REG_NONE && ((BYTE *)b)[0] == 0xab);
    l = reg_str(KEY, "Odd", b, sizeof b, &t);
    CHECK(l == 1 && t == 0x123 && ((BYTE *)b)[0] == 0x7f);
    l = reg_str(KEY, "Empty", b, sizeof b, &t);
    CHECK(l == 0 && t == REG_BINARY);
    l = reg_str(KEY "\\Sub key", "Name \"with\" quotes", b, sizeof b, &t);
    CHECK(l == 2 * 2 && t == REG_SZ && !wcscmp(b, L"v"));
}

int main(void)
{
    char cmd[2048], file[MAX_PATH], file2[MAX_PATH], buf[65536];
    GetTempPathA(sizeof tmp, tmp);
    /* the files exist where Windows has them */
    CHECK(GetFileAttributesA("C:\\windows\\regedit.exe") != INVALID_FILE_ATTRIBUTES);
    CHECK(GetFileAttributesA("C:\\windows\\SysWOW64\\regedit.exe") != INVALID_FILE_ATTRIBUTES);
    SetEnvironmentVariableA("TITANIA_MSGBOX", "auto");

    RegDeleteTreeA(HKEY_CURRENT_USER, KEY);
    /* a key and a value the import deletes */
    HKEY k;
    RegCreateKeyExA(HKEY_CURRENT_USER, KEY "\\Gone\\Deeper", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL); RegCloseKey(k);
    RegCreateKeyExA(HKEY_CURRENT_USER, KEY, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    RegSetValueExA(k, "Del", 0, REG_SZ, (const BYTE *)"x", 2);
    RegCloseKey(k);

    /* Version 5.00, UTF-16LE with a BOM */
    static const WCHAR v5[] =
        L"\xfeff" L"Windows Registry Editor Version 5.00\r\n"
        L"\r\n"
        L"; a comment\r\n"
        L"[HKEY_CURRENT_USER\\" KEY L"]\r\n"
        L"\"Str\"=\"a \\\"quoted\\\" \\\\x\"\r\n"
        L"\"Unicode\"=\"Gr\x00fc\x00df" L"e \x65e5\x672c\x8a9e\"\r\n"
        L"@=\"default\"\r\n"
        L"\"Dw\"=dword:deadbeef\r\n"
        L"\"Bin\"=hex:00,01,02,03,04,05,06,07,08,09,0a,0b,0c,0d,0e,0f,10,11,12,13,14,15,\\\r\n"
        L"  16,17,18,19,1a,1b,1c,1d,1e,1f,20,21,22,23,24,25,26,27\r\n"
        L"\"Exp\"=hex(2):25,00,53,00,79,00,73,00,74,00,65,00,6d,00,52,00,6f,00,6f,00,74,00,25,00,78,00,00,00\r\n"
        L"\"Multi\"=hex(7):61,00,00,00,62,00,63,00,00,00,00,00\r\n"
        L"\"Q\"=hex(b):08,07,06,05,04,03,02,01\r\n"
        L"\"None\"=hex(0):ab,cd\r\n"
        L"\"Odd\"=hex(123):7f\r\n"
        L"\"Empty\"=hex:\r\n"
        L"\"Del\"=-\r\n"
        L"\"Bad\"=dword:123456789\r\n"
        L"\r\n"
        L"[HKEY_CURRENT_USER\\" KEY L"\\Sub key]\r\n"
        L"\"Name \\\"with\\\" quotes\"=\"v\"\r\n"
        L"\r\n"
        L"[-HKEY_CURRENT_USER\\" KEY L"\\Gone]\r\n";
    snprintf(file, sizeof file, "%sregedit_v5.reg", tmp);
    write_file(file, v5, sizeof v5 - sizeof(WCHAR));
    snprintf(buf, sizeof buf, "/S \"%s\"", file);
    regedit(cmd, sizeof cmd, buf);
    CHECK(run(cmd) == 0);
    check_values();
    WCHAR b[64]; DWORD t;
    CHECK(reg_str(KEY, "Del", b, sizeof b, &t) == -1);      /* "Del"=- */
    CHECK(reg_str(KEY, "Bad", b, sizeof b, &t) == -1);      /* nine digits: the line is skipped */
    CHECK(!key_exists(KEY "\\Gone"));                       /* [-key] with its subkeys */

    /* REGEDIT4, ANSI: string types in hex are ANSI bytes, stored as UTF-16 */
    static const char v4[] =
        "REGEDIT4\r\n\r\n"
        "[HKEY_CURRENT_USER\\" KEY "\\Four]\r\n"
        "\"E\"=hex(2):25,54,45,4d,50,25,00\r\n"
        "\"M\"=hex(7):61,00,62,00,00\r\n"
        "\"S\"=\"four\"\r\n";
    snprintf(file2, sizeof file2, "%sregedit_v4.reg", tmp);
    write_file(file2, v4, sizeof v4 - 1);
    snprintf(buf, sizeof buf, "/s %s", file2);
    regedit(cmd, sizeof cmd, buf);
    CHECK(run(cmd) == 0);
    CHECK(reg_str(KEY "\\Four", "S", b, sizeof b, &t) == 10 && t == REG_SZ && !wcscmp(b, L"four"));
    CHECK(reg_str(KEY "\\Four", "E", b, sizeof b, &t) == 14 && t == REG_EXPAND_SZ && !wcscmp(b, L"%TEMP%"));
    CHECK(reg_str(KEY "\\Four", "M", b, sizeof b, &t) == 10 && t == REG_MULTI_SZ && !memcmp(b, L"a\0b\0", 10));

    /* a large REG_BINARY over ~10000 continued lines (bug: each line rescanned the whole value, quadratic: minutes
     * for a 1 MB value) */
    {
        enum { BIG = 256 * 1024 };
        size_t cap = BIG * 4 + 256, k = 0;
        char *big = malloc(cap);
        k += sprintf(big + k, "REGEDIT4\r\n\r\n[HKEY_CURRENT_USER\\" KEY "\\Big]\r\n\"Big\"=hex:");
        for (int i = 0; i < BIG; i++) {
            k += sprintf(big + k, "%02x", (i * 7) & 0xff);
            if (i + 1 < BIG) k += sprintf(big + k, (i % 25 == 24) ? ",\\\r\n  " : ",");
        }
        k += sprintf(big + k, "\r\n");
        snprintf(file2, sizeof file2, "%sregedit_big.reg", tmp);
        write_file(file2, big, k);
        free(big);
        snprintf(buf, sizeof buf, "/s %s", file2);
        regedit(cmd, sizeof cmd, buf);
        DWORD t0 = GetTickCount();
        CHECK(run(cmd) == 0);
        printf("big import: %lu ms\n", (unsigned long)(GetTickCount() - t0));
        HKEY hk; DWORD sz = 0, ty = 0;
        BYTE *got = malloc(BIG);
        CHECK(!RegOpenKeyExA(HKEY_CURRENT_USER, KEY "\\Big", 0, KEY_READ, &hk));
        sz = BIG;
        CHECK(!RegQueryValueExA(hk, "Big", NULL, &ty, got, &sz) && ty == REG_BINARY && sz == BIG && got[1] == 7 && got[BIG - 1] == (BYTE)(((BIG - 1) * 7) & 0xff));
        RegCloseKey(hk);
        free(got);
        RegDeleteTreeA(HKEY_CURRENT_USER, KEY "\\Big");   /* out of the export below */
    }

    /* not a registry script, a missing file: exit code 1, nothing changes */
    snprintf(file2, sizeof file2, "%sregedit_bad.reg", tmp);
    write_str(file2, "[HKEY_CURRENT_USER\\" KEY "\\Bad]\r\n");
    snprintf(buf, sizeof buf, "/s %s", file2);
    regedit(cmd, sizeof cmd, buf);
    CHECK(run(cmd) == 1);
    CHECK(!key_exists(KEY "\\Bad"));
    regedit(cmd, sizeof cmd, "/s C:\\does\\not\\exist.reg");
    CHECK(run(cmd) == 1);
    /* short root names are not .reg syntax: skipped without creating the key (exit code 0, as Windows) */
    write_str(file2, "REGEDIT4\r\n[HKCU\\" KEY "\\Short]\r\n");
    snprintf(buf, sizeof buf, "/s %s", file2);
    regedit(cmd, sizeof cmd, buf);
    CHECK(run(cmd) == 0);
    CHECK(!key_exists(KEY "\\Short"));

    /* export (/e): UTF-16LE with a BOM, Windows' line forms */
    char exp[MAX_PATH];
    snprintf(exp, sizeof exp, "%sregedit_export.reg", tmp);
    snprintf(buf, sizeof buf, "/e \"%s\" HKEY_CURRENT_USER\\" KEY, exp);
    regedit(cmd, sizeof cmd, buf);
    CHECK(run(cmd) == 0);
    size_t n = read_file(exp, buf, sizeof buf);
    CHECK(n > 2 && (BYTE)buf[0] == 0xFF && (BYTE)buf[1] == 0xFE);
    const WCHAR *w = (const WCHAR *)(buf + 2);
    CHECK(!wcsncmp(w, L"Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\" KEY L"]\r\n", 79));
    CHECK(wcsstr(w, L"\r\n\"Str\"=\"a \\\"quoted\\\" \\\\x\"\r\n"));
    CHECK(wcsstr(w, L"\r\n\"Dw\"=dword:deadbeef\r\n"));
    CHECK(wcsstr(w, L"\r\n@=\"default\"\r\n"));
    CHECK(wcsstr(w, L"\r\n\"Q\"=hex(b):08,07,06,05,04,03,02,01\r\n"));
    CHECK(wcsstr(w, L"\r\n\"Odd\"=hex(123):7f\r\n"));
    CHECK(wcsstr(w, L"\r\n\"Empty\"=hex:\r\n"));
    CHECK(wcsstr(w, L"\"Bin\"=hex:00,01,02,03,04,05,06,07,08,09,0a,0b,0c,0d,0e,0f,10,11,12,13,14,15,16,\\\r\n  17,"));
    CHECK(wcsstr(w, L"\r\n[HKEY_CURRENT_USER\\" KEY L"\\Sub key]\r\n\"Name \\\"with\\\" quotes\"=\"v\"\r\n\r\n"));
    CHECK(wcsstr(w, L"\r\n[HKEY_CURRENT_USER\\" KEY L"\\Four]\r\n"));
    /* round trip: the key deleted, the export imported again */
    RegDeleteTreeA(HKEY_CURRENT_USER, KEY);
    CHECK(!key_exists(KEY));
    snprintf(buf, sizeof buf, "/s \"%s\"", exp);
    regedit(cmd, sizeof cmd, buf);
    CHECK(run(cmd) == 0);
    check_values();
    CHECK(reg_str(KEY "\\Four", "E", b, sizeof b, &t) == 14 && t == REG_EXPAND_SZ && !wcscmp(b, L"%TEMP%"));

    /* /a: REGEDIT4 in ANSI */
    snprintf(buf, sizeof buf, "/a \"%s\" HKEY_CURRENT_USER\\" KEY "\\Four", exp);
    regedit(cmd, sizeof cmd, buf);
    CHECK(run(cmd) == 0);
    n = read_file(exp, buf, sizeof buf);
    memcpy(out, buf, n + 1);
    CHECK(!strcmp(buf, "REGEDIT4\r\n\r\n[HKEY_CURRENT_USER\\" KEY "\\Four]\r\n\"E\"=hex(2):25,54,45,4d,50,25,00\r\n"
                       "\"M\"=hex(7):61,00,62,00,00\r\n\"S\"=\"four\"\r\n\r\n"));
    /* a key that does not exist; a bad root */
    snprintf(buf, sizeof buf, "/s /e \"%s\" HKEY_CURRENT_USER\\" KEY "\\Missing", exp);
    regedit(cmd, sizeof cmd, buf);
    CHECK(run(cmd) == 1);
    snprintf(buf, sizeof buf, "/s /e \"%s\" HKEY_NOWHERE\\x", exp);
    regedit(cmd, sizeof cmd, buf);
    CHECK(run(cmd) == 1);

    /* without /s: a confirmation box (answered by TITANIA_MSGBOX=auto), then the import */
    write_str(file2, "REGEDIT4\r\n[HKEY_CURRENT_USER\\" KEY "\\Asked]\r\n");
    snprintf(buf, sizeof buf, "%s", file2);
    regedit(cmd, sizeof cmd, buf);
    CHECK(run(cmd) == 0);
    CHECK(key_exists(KEY "\\Asked"));

    /* /d deletes a key; the editor window (no arguments) is not there: exit code 1 */
    regedit(cmd, sizeof cmd, "/s /d HKEY_CURRENT_USER\\" KEY "\\Asked");
    CHECK(run(cmd) == 0);
    CHECK(!key_exists(KEY "\\Asked"));
    regedit(cmd, sizeof cmd, "");
    CHECK(run(cmd) == 1);

    RegDeleteTreeA(HKEY_CURRENT_USER, KEY);
    DeleteFileA(file); DeleteFileA(file2); DeleteFileA(exp);
    if (!fails) printf("REGEDIT OK\n");
    return fails != 0;
}
