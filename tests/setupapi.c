/* setupapi INF engine and the helpers DirectX setup needs (src/setupapi_inf.cpp, src/advpack.cpp, src/regsvr32.cpp,
 * WOW64 redirection in src/process.cpp, SetupDiSetDeviceRegistryProperty in src/devenum.cpp):
 *   INF parsing and queries, string and directory-id substitution, appended INFs, UTF-16 files, SetupGetInfInformation;
 *   file queues and their callbacks, SetupInstallFromInfSection (CopyFiles from files and from the cabinet a tag file
 *   names, DelFiles, RenFiles, AddReg, DelReg, RegisterDlls), SetupIterateCabinet, SetupCopyOEMInf, OS components;
 *   advpack (IsNTAdmin, GetVersionFromFileEx), sfc, regsvr32.exe, WOW64 file-system redirection.
 * It writes only under C:\setupapi_test, %windir%\inf\oem*.inf it made, and HKCU\Software\TitaniaSetupapiTest.
 * Prints SETUPAPI OK. */
#include <windows.h>
#include <setupapi.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <psapi.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

#define T "C:\\setupapi_test"
static void write_file(const char *path, const void *data, size_t n)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w;
    WriteFile(h, data, (DWORD)n, &w, NULL);
    CloseHandle(h);
}
static void write_text(const char *path, const char *s) { write_file(path, s, strlen(s)); }
static int read_text(const char *path, char *out, size_t n)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD r = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ReadFile(h, out, (DWORD)n - 1, &r, NULL);
    out[r] = 0;
    CloseHandle(h);
    return 1;
}
static int exists(const char *p) { return GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES; }
static HINF open_text(const char *name, const char *text, DWORD style, UINT *errline)
{
    char p[MAX_PATH];
    snprintf(p, sizeof p, T "\\%s", name);
    write_text(p, text);
    return SetupOpenInfFileA(p, NULL, style, errline);
}

/* a cabinet with stored (uncompressed) files, one folder, one data block */
static size_t make_cab(BYTE *out, const char *const *names, const char *const *datas, int n)
{
    size_t hdr = 36, fold = 8, files = 0, total = 0;
    for (int i = 0; i < n; i++) { files += 16 + strlen(names[i]) + 1; total += strlen(datas[i]); }
    size_t data_off = hdr + fold + files, size = data_off + 8 + total;
    memset(out, 0, size);
    BYTE *p = out;
    memcpy(p, "MSCF", 4);
    *(DWORD *)(p + 8) = (DWORD)size;
    *(DWORD *)(p + 16) = (DWORD)(hdr + fold);
    p[24] = 3; p[25] = 1;
    *(WORD *)(p + 26) = 1; *(WORD *)(p + 28) = (WORD)n; *(WORD *)(p + 32) = 0x1234;
    p += hdr;
    *(DWORD *)p = (DWORD)data_off; *(WORD *)(p + 4) = 1; *(WORD *)(p + 6) = 0;
    p += fold;
    DWORD off = 0;
    for (int i = 0; i < n; i++) {
        *(DWORD *)p = (DWORD)strlen(datas[i]); *(DWORD *)(p + 4) = off;
        *(WORD *)(p + 10) = 0x5A21 /* 2025-01-01 */; *(WORD *)(p + 12) = 0x6000; *(WORD *)(p + 14) = 0x20;
        strcpy((char *)p + 16, names[i]);
        off += (DWORD)strlen(datas[i]);
        p += 16 + strlen(names[i]) + 1;
    }
    *(WORD *)(p + 4) = (WORD)total; *(WORD *)(p + 6) = (WORD)total;
    p += 8;
    for (int i = 0; i < n; i++) { memcpy(p, datas[i], strlen(datas[i])); p += strlen(datas[i]); }
    return size;
}

/* ------------------------------------------------------------------ parsing */

static void test_parse(void)
{
    UINT line = 0;
    HINF h;
    INFCONTEXT c;
    char b[512];
    WCHAR w[512];
    DWORD need;
    INT iv;

    /* ---- SetupOpenInfFile ---- */
    SetLastError(0xdeadbeef);
    h = SetupOpenInfFileA(T "\\nosuch.inf", NULL, INF_STYLE_WIN4, &line);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    h = open_text("nosig.inf", "[a]\nx=1\n", INF_STYLE_WIN4, &line);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_WRONG_INF_STYLE);
    h = open_text("nosig.inf", "[a]\nx=1\n", INF_STYLE_OLDNT, &line);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) SetupCloseInfFile(h);
    line = 77;
    h = open_text("before.inf", "[Version]\nSignature=\"$Chicago$\"\n", INF_STYLE_WIN4, &line);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) SetupCloseInfFile(h);
    /* a line before the first section (no [Strings]): ERROR_EXPECTED_SECTION_NAME with its line */
    line = 0;
    h = open_text("bad1.inf", "\nfoo\n[Version]\nSignature=\"$Chicago$\"\n", INF_STYLE_WIN4, &line);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_EXPECTED_SECTION_NAME && line == 2);
    line = 0;
    h = open_text("bad2.inf", "[Version]\nSignature=\"$Chicago$\"\n[unterminated\n", INF_STYLE_WIN4, &line);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_BAD_SECTION_NAME_LINE && line == 3);
    {
        char big[600] = "[Version]\nSignature=\"$Chicago$\"\n[";
        memset(big + strlen(big), 'a', 300); strcat(big, "]\n");
        h = open_text("bad3.inf", big, INF_STYLE_WIN4, &line);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SECTION_NAME_TOO_LONG);
    }
    SetupCloseInfFile(NULL);                    /* harmless */
    SetupCloseInfFile(INVALID_HANDLE_VALUE);

    h = open_text("main.inf",
        "; a comment\n"
        "[Version]\nSignature = \"$Windows NT$\"\nProvider=%MSFT%\nLayoutFile=layout.inf\n"
        "[Strings]\nMSFT = \"Microsoft\"\nQuoted=\"a \"\"b\"\" c\"\nfile=\"x.dll\"\n"
        "[Sect]\n"
        "Key1 = Field1 , \"Field 2\",  %MSFT% ; trailing comment\n"
        "Single\n"
        "a,b,c\n"
        "Pct = 100%%, %11%\\x.dll, %1%, %unknown%, %Quoted%\n"
        "Long = one,\\\n   two\n"
        "Num = 0x10, 022, , abc, 7\n"
        "Bin = 0,11,022,0xaA,0x0Ff\n"
        "Multi = s1,s2,,s3\n"
        "[Sect]\n"
        "Key2 = merged\n"
        "[empty]\n",
        INF_STYLE_WIN4, &line);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;

    /* ---- SetupFindFirstLine / NextLine / NextMatchLine ---- */
    SetLastError(0xdeadbeef);
    CHECK(SetupFindFirstLineA(h, "Sect", NULL, &c) && GetLastError() == 0 && c.Line == 0);
    SetLastError(0xdeadbeef);
    CHECK(!SetupFindFirstLineA(h, "nosect", NULL, &c) && GetLastError() == ERROR_LINE_NOT_FOUND);
    CHECK(!SetupFindFirstLineA(h, "empty", NULL, &c) && GetLastError() == ERROR_LINE_NOT_FOUND);
    CHECK(!SetupFindFirstLineA(h, "Sect", "nokey", &c) && GetLastError() == ERROR_LINE_NOT_FOUND);
    CHECK(SetupFindFirstLineA(h, "sect", "KEY1", &c));   /* case-insensitive */
    CHECK(SetupFindNextMatchLineA(&c, "key2", &c) && c.Line == 8);   /* the second [Sect] merged into the first */
    CHECK(!SetupFindNextLine(&c, &c) && GetLastError() == ERROR_LINE_NOT_FOUND);
    CHECK(SetupFindFirstLineW(h, L"Sect", L"Single", &c));   /* a lone field is its own key */
    CHECK(SetupGetFieldCount(&c) == 1);
    CHECK(SetupGetStringFieldA(&c, 0, b, sizeof b, NULL) && !strcmp(b, "Single"));
    SetLastError(0xdeadbeef);
    CHECK(!SetupFindFirstLineA(INVALID_HANDLE_VALUE, "Sect", NULL, &c) && GetLastError() == ERROR_INVALID_HANDLE);

    /* ---- SetupGetStringField ---- */
    CHECK(SetupFindFirstLineA(h, "Sect", "Key1", &c));
    CHECK(SetupGetFieldCount(&c) == 3);
    CHECK(SetupGetStringFieldA(&c, 0, b, sizeof b, &need) && !strcmp(b, "Key1") && need == 5);
    CHECK(SetupGetStringFieldA(&c, 1, b, sizeof b, NULL) && !strcmp(b, "Field1"));
    CHECK(SetupGetStringFieldA(&c, 2, b, sizeof b, NULL) && !strcmp(b, "Field 2"));
    CHECK(SetupGetStringFieldA(&c, 3, b, sizeof b, NULL) && !strcmp(b, "Microsoft"));
    CHECK(SetupGetStringFieldW(&c, 3, w, 512, NULL) && !lstrcmpW(w, L"Microsoft"));
    need = 0; SetLastError(0xdeadbeef);
    CHECK(!SetupGetStringFieldA(&c, 3, b, 9, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 10);
    CHECK(SetupGetStringFieldA(&c, 3, NULL, 0, &need) && need == 10);   /* size query */
    SetLastError(0xdeadbeef);
    CHECK(!SetupGetStringFieldA(&c, 4, b, sizeof b, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);   /* no such field */
    CHECK(SetupFindFirstLineA(h, "Sect", "Pct", &c));
    CHECK(SetupGetStringFieldA(&c, 1, b, sizeof b, NULL) && !strcmp(b, "100%"));
    CHECK(SetupGetStringFieldA(&c, 2, b, sizeof b, NULL) && !_stricmp(b, "C:\\windows\\system32\\x.dll"));
    CHECK(SetupGetStringFieldA(&c, 3, b, sizeof b, NULL) && !_stricmp(b, T));   /* %1%: the INF's directory */
    CHECK(SetupGetStringFieldA(&c, 4, b, sizeof b, NULL) && !strcmp(b, "%unknown%"));
    CHECK(SetupGetStringFieldA(&c, 5, b, sizeof b, NULL) && !strcmp(b, "a \"b\" c"));
    CHECK(SetupFindFirstLineA(h, "Sect", "Long", &c));   /* backslash continues the line */
    CHECK(SetupGetFieldCount(&c) == 2 && SetupGetStringFieldA(&c, 2, b, sizeof b, NULL) && !strcmp(b, "two"));

    /* ---- SetupGetLineText ---- */
    CHECK(SetupFindFirstLineA(h, "Sect", "Key1", &c));
    CHECK(SetupGetLineTextA(&c, NULL, NULL, NULL, b, sizeof b, &need) && !strcmp(b, "Field1,Field 2,Microsoft") && need == 25);
    SetLastError(0xdeadbeef);
    CHECK(!SetupGetLineTextA(&c, NULL, NULL, NULL, b, 10, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 25);
    CHECK(SetupGetLineByIndexA(h, "Sect", 2, &c) && SetupGetLineTextA(&c, NULL, NULL, NULL, b, sizeof b, NULL) && !strcmp(b, "a,b,c"));
    CHECK(!SetupGetLineTextA(NULL, h, "Sect", "a", b, sizeof b, NULL) && GetLastError() == ERROR_LINE_NOT_FOUND);   /* several fields, no '=': no key */
    CHECK(SetupGetLineTextW(NULL, h, L"Sect", L"Key2", w, 512, NULL) && !lstrcmpW(w, L"merged"));
    SetLastError(0xdeadbeef);
    CHECK(!SetupGetLineTextA(NULL, h, "Sect", "nokey", b, sizeof b, NULL) && GetLastError() == ERROR_LINE_NOT_FOUND);

    /* ---- SetupGetIntField ---- */
    CHECK(SetupFindFirstLineA(h, "Sect", "Num", &c));
    CHECK(SetupGetIntField(&c, 1, &iv) && iv == 16);
    CHECK(SetupGetIntField(&c, 2, &iv) && iv == 18);   /* C rules: octal */
    iv = -1;
    CHECK(SetupGetIntField(&c, 3, &iv) && iv == 0);   /* an empty field is 0 */
    iv = -1; SetLastError(0xdeadbeef);
    CHECK(!SetupGetIntField(&c, 4, &iv) && GetLastError() == ERROR_INVALID_DATA && iv == -1);
    CHECK(!SetupGetIntField(&c, 0, &iv) && GetLastError() == ERROR_INVALID_DATA);   /* the key "Num" */

    /* ---- SetupGetBinaryField ---- */
    {
        BYTE bin[8];
        memset(bin, 0xcc, sizeof bin);
        CHECK(SetupFindFirstLineA(h, "Sect", "Bin", &c));
        need = 0; SetLastError(0xdeadbeef);
        CHECK(!SetupGetBinaryField(&c, 2, bin, 3, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 4 && bin[0] == 0xcc);
        CHECK(SetupGetBinaryField(&c, 2, bin, 4, &need) && need == 4 && bin[0] == 0x11 && bin[1] == 0x22 && bin[2] == 0xaa && bin[3] == 0xff);
        CHECK(SetupFindFirstLineA(h, "Sect", "Num", &c));
        need = 0xdeadbeef; SetLastError(0xdeadbeef);
        CHECK(!SetupGetBinaryField(&c, 4, bin, sizeof bin, &need) && GetLastError() == ERROR_INVALID_DATA && need == 0xdeadbeef);
    }

    /* ---- SetupGetMultiSzField ---- */
    CHECK(SetupFindFirstLineA(h, "Sect", "Multi", &c));
    CHECK(SetupGetMultiSzFieldA(&c, 1, b, sizeof b, &need) && need == 7 && !memcmp(b, "s1\0s2\0\0", 7));   /* an empty field ends it */
    SetLastError(0xdeadbeef);
    CHECK(!SetupGetMultiSzFieldA(&c, 1, b, 3, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(SetupGetMultiSzFieldW(&c, 4, w, 512, &need) && need == 4 && !memcmp(w, L"s3\0", 8));
    CHECK(!SetupGetMultiSzFieldA(&c, 0, b, sizeof b, &need) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* ---- SetupGetLineCount / SetupGetLineByIndex / SetupEnumInfSections ---- */
    SetLastError(0xdeadbeef);
    CHECK(SetupGetLineCountA(h, "Sect") == 9 && GetLastError() == 0);
    CHECK(SetupGetLineCountA(h, "empty") == 0);
    CHECK(SetupGetLineCountA(h, "nosect") == -1 && GetLastError() == ERROR_SECTION_NOT_FOUND);
    CHECK(SetupGetLineByIndexA(h, "Sect", 8, &c) && SetupGetStringFieldA(&c, 1, b, sizeof b, NULL) && !strcmp(b, "merged"));
    CHECK(!SetupGetLineByIndexA(h, "Sect", 9, &c) && GetLastError() == ERROR_LINE_NOT_FOUND);
    CHECK(!SetupGetLineByIndexA(h, "nosect", 0, &c) && GetLastError() == ERROR_LINE_NOT_FOUND);
    {
        UINT i, n = 0, sz = 0;
        int sawsect = 0;
        for (i = 0; SetupEnumInfSectionsA(h, i, b, sizeof b, &sz); i++) { n++; sawsect |= !strcmp(b, "Sect"); }
        CHECK(n == 4 && sawsect && GetLastError() == ERROR_NO_MORE_ITEMS);
        CHECK(!SetupEnumInfSectionsA(h, 0, b, 3, &sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == 8);
    }

    /* ---- SetupSetDirectoryId: user ids (>= 0x8000) in %ids% ---- */
    CHECK(SetupSetDirectoryIdA(h, 32768, "D:\\games") );
    CHECK(!SetupSetDirectoryIdA(h, 10, "D:\\x") && GetLastError() == ERROR_INVALID_PARAMETER);
    {
        HINF h2 = open_text("dirid.inf", "[Version]\nSignature=\"$Chicago$\"\n[s]\nk=%32768%\\sub\n", INF_STYLE_WIN4, &line);
        CHECK(SetupSetDirectoryIdA(h2, 32768, "D:\\games"));
        CHECK(SetupFindFirstLineA(h2, "s", "k", &c) && SetupGetStringFieldA(&c, 1, b, sizeof b, NULL) && !strcmp(b, "D:\\games\\sub"));
        SetupCloseInfFile(h2);
    }

    /* ---- SetupGetInfInformation / SetupQueryInfFileInformation / SetupQueryInfVersionInformation ---- */
    {
        BYTE ib[2048];
        SP_INF_INFORMATION *info = (SP_INF_INFORMATION *)ib;
        CHECK(SetupGetInfInformationA(h, INFINFO_INF_SPEC_IS_HINF, NULL, 0, &need) && need > 8);
        SetLastError(0xdeadbeef);
        CHECK(!SetupGetInfInformationA(h, INFINFO_INF_SPEC_IS_HINF, info, 8, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        CHECK(SetupGetInfInformationA(h, INFINFO_INF_SPEC_IS_HINF, info, sizeof ib, &need) && info->InfStyle == INF_STYLE_WIN4 && info->InfCount == 1);
        CHECK(SetupQueryInfFileInformationA(info, 0, b, sizeof b, NULL) && !_stricmp(b, T "\\main.inf"));
        CHECK(!SetupQueryInfFileInformationA(info, 1, b, sizeof b, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(SetupQueryInfVersionInformationA(info, 0, "provider", b, sizeof b, NULL) && !strcmp(b, "Microsoft"));
        CHECK(!SetupQueryInfVersionInformationA(info, 0, "nokey", b, sizeof b, NULL));
        CHECK(SetupGetInfInformationA(T "\\main.inf", INFINFO_INF_NAME_IS_ABSOLUTE, info, sizeof ib, NULL) && info->InfCount == 1);
        CHECK(!SetupGetInfInformationA(T "\\nosuch.inf", INFINFO_INF_NAME_IS_ABSOLUTE, info, sizeof ib, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND);
        CHECK(!SetupGetInfInformationA(h, 99, info, sizeof ib, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    }

    /* ---- SetupOpenAppendInfFile: NULL = the LayoutFile entries; the sections of all files in order ---- */
    write_text(T "\\layout.inf", "[Version]\nSignature=\"$Chicago$\"\n[Sect]\nFromLayout=yes\n[Strings]\nLay=\"L\"\n");
    CHECK(SetupOpenAppendInfFileA(NULL, h, NULL));
    CHECK(SetupGetLineCountA(h, "Sect") == 10);
    CHECK(SetupFindFirstLineA(h, "Sect", "Key2", &c) && SetupFindNextLine(&c, &c) && SetupGetStringFieldA(&c, 0, b, sizeof b, NULL) && !strcmp(b, "FromLayout"));
    CHECK(SetupFindFirstLineA(h, "Sect", "FromLayout", &c));
    CHECK(!SetupOpenAppendInfFileA(T "\\nosuch.inf", h, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!SetupOpenAppendInfFileA(T "\\layout.inf", INVALID_HANDLE_VALUE, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetupCloseInfFile(h);

    /* a UTF-16 file with a BOM, non-ASCII text */
    {
        static const WCHAR text[] = L"\xfeff[Version]\r\nSignature=\"$Windows NT$\"\r\n[s]\r\nk=\x00e4\x00f6\x00fc\r\n";
        write_file(T "\\utf16.inf", text, sizeof text - 2);
        h = SetupOpenInfFileA(T "\\utf16.inf", NULL, INF_STYLE_WIN4, &line);
        CHECK(h != INVALID_HANDLE_VALUE && SetupFindFirstLineA(h, "s", "k", &c) && SetupGetStringFieldW(&c, 1, w, 512, NULL) && !lstrcmpW(w, L"\x00e4\x00f6\x00fc"));
        if (h != INVALID_HANDLE_VALUE) SetupCloseInfFile(h);
    }
}

/* ------------------------------------------------------------------ queues, installs, cabinets */

static int notes[0x30];
static UINT WINAPI count_cb(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    if (n < 0x30) notes[n]++;
    if (n == SPFILENOTIFY_STARTCOPY && ctx == (void *)1) return FILEOP_ABORT;
    if (n == SPFILENOTIFY_STARTCOPY && ctx == (void *)2) return FILEOP_SKIP;
    return SetupDefaultQueueCallbackA(NULL, n, p1, p2);
}
static UINT WINAPI count_cbW(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    if (n < 0x30) notes[n]++;
    return SetupDefaultQueueCallbackW(ctx, n, p1, p2);
}
static DWORD reg_fail;
static UINT WINAPI reg_cb(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    if (n == SPFILENOTIFY_ENDREGISTRATION) reg_fail = ((SP_REGISTER_CONTROL_STATUSA *)p1)->FailureCode;
    if (n < 0x30) notes[n]++;
    return SetupDefaultQueueCallbackA(ctx, n, p1, p2);
}

static void test_install(const char *dir)
{
    char b[512], inf[4096];
    UINT line;
    HINF h;
    HSPFILEQ q;
    UINT cnt;
    void *ctx;

    static const char *const leftovers[] = { T "\\dst\\new.txt", T "\\dst\\one.txt", T "\\dst\\renamed1.txt", T "\\dst\\three.txt",
        T "\\dst\\q3.txt", T "\\dst\\deep\\er\\two.txt", T "\\dst2\\q1.txt", T "\\dst2\\two.txt", T "\\dst2\\two-renamed.txt" };
    for (size_t i = 0; i < sizeof leftovers / sizeof *leftovers; i++) DeleteFileA(leftovers[i]);   /* a run before */
    CreateDirectoryA(T "\\src", NULL);
    CreateDirectoryA(T "\\src\\sub", NULL);
    write_text(T "\\src\\one.txt", "one");
    write_text(T "\\src\\sub\\two.txt", "two");
    write_text(T "\\src\\keep.txt", "new");
    CreateDirectoryA(T "\\dst", NULL);
    write_text(T "\\dst\\keep.txt", "old");
    write_text(T "\\dst\\gone.txt", "x");
    write_text(T "\\dst\\old.txt", "renamed");
    {   /* the cabinet a tag file names: three.txt is only in there */
        static BYTE cab[1024];
        const char *names[] = { "three.txt", "other.txt" }, *datas[] = { "three", "other" };
        write_file(T "\\src\\pack.cab", cab, make_cab(cab, names, datas, 2));
    }
    snprintf(inf, sizeof inf,
        "[Version]\nSignature=\"$Windows NT$\"\n"
        "[SourceDisksNames]\n1=\"disk\",,,\n2=\"disk2\",,,sub\n3=\"cab disk\",pack.cab,,\n"
        "[SourceDisksFiles]\none.txt=1\ntwo.txt=2\nthree.txt=3\nkeep.txt=1\n"
        "[DestinationDirs]\nDefaultDestDir=-1," T "\\dst\nFiles2=-1," T "\\dst\\deep\\er\n"
        "[Install]\nCopyFiles=Files1,Files2\nCopyFiles=@one.txt\nDelFiles=Del\nRenFiles=Ren\nAddReg=Reg\nDelReg=Unreg\n"
        "[Files1]\none.txt\nrenamed1.txt,one.txt\nkeep.txt,,,%u\nthree.txt\n"
        "[Files2]\ntwo.txt\n"
        "[Del]\ngone.txt\nnever-there.txt\n"
        "[Ren]\nnew.txt,old.txt\n"
        "[Reg]\nHKCU,Software\\TitaniaSetupapiTest,sz,,\"text\"\nHKCU,Software\\TitaniaSetupapiTest,dw,0x10001,0x1234\n"
        "HKCU,Software\\TitaniaSetupapiTest,ms,0x10000,a,b\nHKCU,Software\\TitaniaSetupapiTest,ms,0x10008,b,c\n"
        "HKCU,Software\\TitaniaSetupapiTest,keepme,2,\"new\"\nHKCU,Software\\TitaniaSetupapiTest,bin,1,de,ad\n"
        "HKCU,Software\\TitaniaSetupapiTest,exp,0x20000,\"%%%%windir%%%%\"\n"
        "[Unreg]\nHKCU,Software\\TitaniaSetupapiTest,todelete\n"
        "[Regsvr]\nRegisterDlls=Dlls\n[Dlls]\n-1,%s,setupapi_reg.dll,1\n-1,%s,nosuch.dll,1\n"
        "[Reinstall]\nCopyFiles=Files3\n[Files3]\nkeep.txt,,,%u\n",
        COPYFLG_NO_OVERWRITE, dir, dir, COPYFLG_REPLACEONLY);
    {
        HKEY k;
        RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaSetupapiTest", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
        RegSetValueExA(k, "keepme", 0, REG_SZ, (BYTE *)"old", 4);
        RegSetValueExA(k, "todelete", 0, REG_SZ, (BYTE *)"y", 2);
        RegCloseKey(k);
    }
    h = open_text("install.inf", inf, INF_STYLE_WIN4, &line);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;

    /* ---- SetupInstallFromInfSection: files, registry ---- */
    memset(notes, 0, sizeof notes);
    ctx = SetupInitDefaultQueueCallback(NULL);
    CHECK(SetupInstallFromInfSectionA(NULL, h, "Install", SPINST_FILES | SPINST_REGISTRY, NULL, T "\\src", 0, count_cb, ctx, NULL, NULL));
    SetupTermDefaultQueueCallback(ctx);
    CHECK(read_text(T "\\dst\\one.txt", b, sizeof b) && !strcmp(b, "one"));
    CHECK(read_text(T "\\dst\\renamed1.txt", b, sizeof b) && !strcmp(b, "one"));
    CHECK(read_text(T "\\dst\\deep\\er\\two.txt", b, sizeof b) && !strcmp(b, "two"));   /* subdirectory of the disk, made directories */
    CHECK(read_text(T "\\dst\\three.txt", b, sizeof b) && !strcmp(b, "three"));       /* from pack.cab */
    CHECK(!exists(T "\\dst\\other.txt"));
    CHECK(read_text(T "\\dst\\keep.txt", b, sizeof b) && !strcmp(b, "old"));          /* COPYFLG_NO_OVERWRITE */
    CHECK(!exists(T "\\dst\\gone.txt"));
    CHECK(read_text(T "\\dst\\new.txt", b, sizeof b) && !strcmp(b, "renamed") && !exists(T "\\dst\\old.txt"));
    CHECK(notes[SPFILENOTIFY_STARTQUEUE] == 1 && notes[SPFILENOTIFY_ENDQUEUE] == 1 && notes[SPFILENOTIFY_STARTSUBQUEUE] == 3);
    CHECK(notes[SPFILENOTIFY_STARTCOPY] == 6 && notes[SPFILENOTIFY_ENDCOPY] == 6 && notes[SPFILENOTIFY_STARTDELETE] == 2 && notes[SPFILENOTIFY_STARTRENAME] == 1);
    CHECK(notes[SPFILENOTIFY_NEEDMEDIA] == 3);   /* once per source medium */
    CHECK(notes[SPFILENOTIFY_DELETEERROR] == 1);  /* never-there.txt: the default callback skips it */
    {
        HKEY k;
        char v[64];
        DWORD t, n = sizeof v, dw = 0;
        CHECK(!RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaSetupapiTest", 0, KEY_READ, &k));
        CHECK(!RegQueryValueExA(k, "sz", NULL, &t, (BYTE *)v, &n) && t == REG_SZ && !strcmp(v, "text"));
        n = 4; CHECK(!RegQueryValueExA(k, "dw", NULL, &t, (BYTE *)&dw, &n) && t == REG_DWORD && dw == 0x1234);
        n = sizeof v; CHECK(!RegQueryValueExA(k, "ms", NULL, &t, (BYTE *)v, &n) && t == REG_MULTI_SZ && n == 7 && !memcmp(v, "a\0b\0c\0\0", 7));   /* APPEND adds c only */
        n = sizeof v; CHECK(!RegQueryValueExA(k, "keepme", NULL, &t, (BYTE *)v, &n) && !strcmp(v, "old"));   /* NOCLOBBER */
        n = sizeof v; CHECK(!RegQueryValueExA(k, "bin", NULL, &t, (BYTE *)v, &n) && t == REG_BINARY && n == 2 && (BYTE)v[0] == 0xde && (BYTE)v[1] == 0xad);
        n = sizeof v; CHECK(!RegQueryValueExA(k, "exp", NULL, &t, (BYTE *)v, &n) && t == REG_EXPAND_SZ && !strcmp(v, "%windir%"));
        CHECK(RegQueryValueExA(k, "todelete", NULL, &t, NULL, NULL) == ERROR_FILE_NOT_FOUND);   /* DelReg before AddReg */
        RegCloseKey(k);
    }
    /* COPYFLG_REPLACEONLY: only files that are there */
    DeleteFileA(T "\\dst\\keep.txt");
    CHECK(SetupInstallFromInfSectionA(NULL, h, "Reinstall", SPINST_FILES, NULL, T "\\src", 0, SetupDefaultQueueCallbackA, NULL, NULL, NULL));
    CHECK(!exists(T "\\dst\\keep.txt"));
    /* a source that is nowhere: the default callback ends the queue with the error */
    {
        HINF h2;
        snprintf(inf, sizeof inf, "[Version]\nSignature=\"$Chicago$\"\n[DestinationDirs]\nDefaultDestDir=-1," T "\\dst\n[i]\nCopyFiles=f\n[f]\nmissing.txt\n");
        h2 = open_text("missing.inf", inf, INF_STYLE_WIN4, &line);
        SetLastError(0xdeadbeef);
        CHECK(!SetupInstallFromInfSectionA(NULL, h2, "i", SPINST_FILES, NULL, T "\\src", 0, SetupDefaultQueueCallbackA, NULL, NULL, NULL) &&
              GetLastError() == ERROR_FILE_NOT_FOUND);
        SetupCloseInfFile(h2);
    }
    SetLastError(0xdeadbeef);
    CHECK(!SetupInstallFromInfSectionA(NULL, h, "NoSuchSection", SPINST_FILES, NULL, NULL, 0, SetupDefaultQueueCallbackA, NULL, NULL, NULL) &&
          GetLastError() == ERROR_SECTION_NOT_FOUND);
    CHECK(!SetupInstallFromInfSectionA(NULL, h, "Install", SPINST_FILES, NULL, NULL, 0, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!SetupInstallFromInfSectionA(NULL, INVALID_HANDLE_VALUE, "Install", SPINST_REGISTRY, NULL, NULL, 0, NULL, NULL, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_HANDLE);

    /* ---- RegisterDlls: DllRegisterServer; a DLL that does not load is reported to a callback-aware caller ---- */
    memset(notes, 0, sizeof notes);
    reg_fail = 0xdead;
    CHECK(SetupInstallFromInfSectionA(NULL, h, "Regsvr", SPINST_REGSVR | SPINST_REGISTERCALLBACKAWARE, NULL, NULL, 0, reg_cb, NULL, NULL, NULL));
    CHECK(notes[SPFILENOTIFY_STARTREGISTRATION] == 2 && notes[SPFILENOTIFY_ENDREGISTRATION] == 2 && reg_fail == SPREG_LOADLIBRARY);
    {
        HKEY k; DWORD v = 0, n = 4;
        RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaSetupapiTest", 0, KEY_ALL_ACCESS, &k);
        CHECK(!RegQueryValueExA(k, "reg", NULL, NULL, (BYTE *)&v, &n) && v == 1);
        RegDeleteValueA(k, "reg");
        RegCloseKey(k);
    }

    /* ---- file queues by hand ---- */
    q = SetupOpenFileQueue();
    CHECK(q != INVALID_HANDLE_VALUE && q);
    memset(notes, 0, sizeof notes);
    CHECK(SetupCommitFileQueueA(NULL, q, count_cb, NULL) && notes[SPFILENOTIFY_STARTQUEUE] == 0);   /* empty: nothing, no callbacks */
    CHECK(SetupQueueCopyA(q, T "\\src", NULL, "one.txt", "desc", NULL, T "\\dst2", "q1.txt", 0));
    CHECK(SetupQueueCopyA(q, T "\\src", "sub", "two.txt", NULL, NULL, T "\\dst2", NULL, 0));
    CHECK(SetupQueueDefaultCopyA(q, h, T "\\src", "one.txt", "q3.txt", 0));   /* DefaultDestDir */
    CHECK(SetupGetFileQueueCount(q, FILEOP_COPY, &cnt) && cnt == 3);
    CHECK(SetupGetFileQueueCount(q, FILEOP_DELETE, &cnt) && cnt == 0);
    CHECK(!SetupGetFileQueueCount(q, 7, &cnt) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!SetupQueueCopyA(q, T "\\src", NULL, NULL, NULL, NULL, T "\\dst2", NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* a callback that aborts at the first copy: FALSE, ENDQUEUE still comes */
    memset(notes, 0, sizeof notes);
    CHECK(!SetupCommitFileQueueA(NULL, q, count_cb, (void *)1) && notes[SPFILENOTIFY_ENDQUEUE] == 1 && !exists(T "\\dst2\\q1.txt"));
    /* skipping each copy: TRUE, nothing copied */
    CHECK(SetupCommitFileQueueA(NULL, q, count_cb, (void *)2) && !exists(T "\\dst2\\q1.txt"));
    memset(notes, 0, sizeof notes);
    CHECK(SetupCommitFileQueueW(NULL, q, count_cbW, NULL));
    CHECK(read_text(T "\\dst2\\q1.txt", b, sizeof b) && !strcmp(b, "one") && read_text(T "\\dst2\\two.txt", b, sizeof b) && read_text(T "\\dst\\q3.txt", b, sizeof b));
    CHECK(!SetupCommitFileQueueA(NULL, q, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SetupCloseFileQueue(q));
    SetLastError(0xdeadbeef);
    CHECK(!SetupCloseFileQueue(q) && GetLastError() == ERROR_INVALID_HANDLE);   /* closed twice */
    CHECK(!SetupQueueCopyA(q, T "\\src", NULL, "one.txt", NULL, NULL, T "\\dst2", NULL, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    q = SetupOpenFileQueue();
    CHECK(SetupQueueDeleteA(q, T "\\dst2", "q1.txt") && SetupQueueRenameA(q, T "\\dst2", "two.txt", NULL, "two-renamed.txt"));
    CHECK(SetupGetFileQueueCount(q, FILEOP_DELETE, &cnt) && cnt == 1 && SetupGetFileQueueCount(q, FILEOP_RENAME, &cnt) && cnt == 1);
    CHECK(SetupCommitFileQueueA(NULL, q, SetupDefaultQueueCallbackA, NULL));
    CHECK(!exists(T "\\dst2\\q1.txt") && exists(T "\\dst2\\two-renamed.txt"));
    SetupCloseFileQueue(q);
    SetupCloseInfFile(h);
}

static int cab_files, cab_info;
static char cab_target[MAX_PATH];
static UINT WINAPI cab_cb(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    if (n == SPFILENOTIFY_CABINETINFO) { CABINET_INFO_A *ci = (CABINET_INFO_A *)p1; cab_info += ci->SetId == 0x1234 && !strcmp(ci->CabinetFile, "it.cab"); return 0; }
    if (n == SPFILENOTIFY_FILEINCABINET) {
        FILE_IN_CABINET_INFO_A *fi = (FILE_IN_CABINET_INFO_A *)p1;
        cab_files++;
        if (ctx == (void *)1) { fi->Win32Error = ERROR_ACCESS_DENIED; return FILEOP_ABORT; }
        if (strcmp(fi->NameInCabinet, "b.txt") || fi->FileSize != 2 || strcmp((const char *)p2, T "\\it.cab")) return FILEOP_SKIP;
        strcpy(fi->FullTargetName, cab_target);
        return FILEOP_DOIT;
    }
    if (n == SPFILENOTIFY_FILEEXTRACTED) return ((FILEPATHS_A *)p1)->Win32Error;
    return 0;
}
static void test_cabinet(void)
{
    static BYTE cab[1024];
    const char *names[] = { "a.txt", "b.txt", "c.txt" }, *datas[] = { "a", "bb", "ccc" };
    char b[64];
    write_file(T "\\it.cab", cab, make_cab(cab, names, datas, 3));
    write_text(T "\\notacab.cab", "this is not a cabinet");
    write_file(T "\\empty.cab", "", 0);
    snprintf(cab_target, sizeof cab_target, T "\\b-extracted.txt");
    /* ---- SetupIterateCabinet ---- */
    CHECK(SetupIterateCabinetA(T "\\it.cab", 0, cab_cb, NULL) && cab_files == 3 && cab_info == 1);
    CHECK(read_text(cab_target, b, sizeof b) && !strcmp(b, "bb") && !exists(T "\\a.txt"));
    cab_files = 0; SetLastError(0xdeadbeef);
    CHECK(!SetupIterateCabinetA(T "\\it.cab", 0, cab_cb, (void *)1) && cab_files == 1 && GetLastError() == ERROR_ACCESS_DENIED);   /* abort */
    SetLastError(0xdeadbeef);
    CHECK(!SetupIterateCabinetA(NULL, 0, cab_cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!SetupIterateCabinetA(T "\\nosuch.cab", 0, NULL, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND);   /* the file before the callback */
    CHECK(!SetupIterateCabinetA(T "\\empty.cab", 0, NULL, NULL) && GetLastError() == ERROR_INVALID_DATA);
    CHECK(!SetupIterateCabinetA(T "\\notacab.cab", 0, cab_cb, NULL) && GetLastError() == ERROR_INVALID_DATA);
    CHECK(!SetupIterateCabinetA("", 0, cab_cb, NULL) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    CHECK(!SetupIterateCabinetW(NULL, 0, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
}

/* a stored folder in data blocks of 1000 bytes: sa.bin and sb.bin share their data (one folder offset, the same
 * size), sc.txt follows */
static size_t make_shared_cab(BYTE *out, const BYTE *big, DWORD bigsz, const char *tail)
{
    const char *names[] = { "sa.bin", "sb.bin", "sc.txt" };
    DWORD sizes[] = { bigsz, bigsz, (DWORD)strlen(tail) }, offs[] = { 0, 0, bigsz };
    DWORD total = bigsz + sizes[2], nblocks = (total + 999) / 1000;
    size_t files = 0;
    for (int i = 0; i < 3; i++) files += 16 + strlen(names[i]) + 1;
    size_t data_off = 36 + 8 + files, size = data_off + nblocks * 8 + total;
    memset(out, 0, size);
    memcpy(out, "MSCF", 4);
    *(DWORD *)(out + 8) = (DWORD)size;
    *(DWORD *)(out + 16) = 36 + 8;
    out[24] = 3; out[25] = 1;
    *(WORD *)(out + 26) = 1; *(WORD *)(out + 28) = 3; *(WORD *)(out + 32) = 0x1234;
    BYTE *p = out + 36;
    *(DWORD *)p = (DWORD)data_off; *(WORD *)(p + 4) = (WORD)nblocks; *(WORD *)(p + 6) = 0;
    p += 8;
    for (int i = 0; i < 3; i++) {
        *(DWORD *)p = sizes[i]; *(DWORD *)(p + 4) = offs[i];
        *(WORD *)(p + 10) = 0x5A21; *(WORD *)(p + 12) = 0x6000; *(WORD *)(p + 14) = 0x20;
        strcpy((char *)p + 16, names[i]);
        p += 16 + strlen(names[i]) + 1;
    }
    BYTE *all = malloc(total);
    memcpy(all, big, bigsz);
    memcpy(all + bigsz, tail, sizes[2]);
    for (DWORD b = 0, done = 0; b < nblocks; b++) {
        DWORD n = total - done < 1000 ? total - done : 1000;
        *(WORD *)(p + 4) = (WORD)n; *(WORD *)(p + 6) = (WORD)n;
        memcpy(p + 8, all + done, n);
        p += 8 + n; done += n;
    }
    free(all);
    return size;
}
/* a stored folder of n bytes in 32 KiB blocks, held by `members` names that all start at offset 0 */
static BYTE *make_alias_cab(DWORD n, int members, size_t *size_out)
{
    DWORD nblocks = (n + 32767) / 32768;
    size_t files = (size_t)members * (16 + 7), data_off = 36 + 8 + files, size = data_off + (size_t)nblocks * 8 + n;
    BYTE *out = calloc(1, size), *p;
    if (!out) return NULL;
    memcpy(out, "MSCF", 4);
    *(DWORD *)(out + 8) = (DWORD)size;
    *(DWORD *)(out + 16) = 36 + 8;
    out[24] = 3; out[25] = 1;
    *(WORD *)(out + 26) = 1; *(WORD *)(out + 28) = (WORD)members; *(WORD *)(out + 32) = 0x1234;
    p = out + 36;
    *(DWORD *)p = (DWORD)data_off; *(WORD *)(p + 4) = (WORD)nblocks;
    p += 8;
    for (int i = 0; i < members; i++) {
        *(DWORD *)p = n; *(DWORD *)(p + 4) = 0;
        *(WORD *)(p + 10) = 0x5A21; *(WORD *)(p + 12) = 0x6000; *(WORD *)(p + 14) = 0x20;
        snprintf((char *)p + 16, 7, "m%02d.bn", i);
        p += 16 + 7;
    }
    for (DWORD b = 0, done = 0; b < nblocks; b++) {
        DWORD k = n - done < 32768 ? n - done : 32768;
        *(WORD *)(p + 4) = (WORD)k; *(WORD *)(p + 6) = (WORD)k;
        for (DWORD i = 0; i < k; i++) p[8 + i] = (BYTE)((done + i) * 7 + (done + i) / 251);
        p += 8 + k; done += k;
    }
    *size_out = size;
    return out;
}
static UINT WINAPI alias_cb(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    int *count = ctx;
    if (n == SPFILENOTIFY_FILEINCABINET) {
        FILE_IN_CABINET_INFO_A *fi = (FILE_IN_CABINET_INFO_A *)p1;
        int idx = atoi(fi->NameInCabinet + 1);
        count[0]++;
        if (idx != 0 && idx != 7) return FILEOP_SKIP;   /* only the first and the last name are wanted */
        snprintf(fi->FullTargetName, MAX_PATH, T "\\alias-%d.bin", idx);
        return FILEOP_DOIT;
    }
    if (n == SPFILENOTIFY_FILEEXTRACTED) { count[1]++; return ((FILEPATHS_A *)p1)->Win32Error; }
    return 0;
}
static BOOL file_is_pattern(const char *path, DWORD n)
{
    FILE *f = fopen(path, "rb");
    if (!f) return FALSE;
    static BYTE buf[65536];
    DWORD pos = 0;
    BOOL ok = TRUE;
    size_t got;
    while (ok && (got = fread(buf, 1, sizeof buf, f)) > 0) {
        for (size_t i = 0; i < got; i++) if (buf[i] != (BYTE)((pos + i) * 7 + (pos + i) / 251)) { ok = FALSE; break; }
        pos += (DWORD)got;
    }
    fclose(f);
    return ok && pos == n;
}
/* Bug: members that share their data were held in memory whole before the callback was asked about them: N names
 * for one big file cost N - 1 copies (an abort when the allocation fails; i386: at the second ~1 GiB copy). Eight
 * names for 16 MiB, only the first and the last wanted: the waiting data stays bounded and the last one, written
 * from a second pass, is whole. */
static void test_alias_cabinet(void)
{
    const DWORD n = 16u << 20;
    size_t size;
    BYTE *cab = make_alias_cab(n, 8, &size);
    CHECK(cab != NULL);
    if (!cab) return;
    write_file(T "\\alias.cab", cab, size);
    free(cab);
    PROCESS_MEMORY_COUNTERS pmc = { sizeof pmc };
    CHECK(K32GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc));
    SIZE_T before = pmc.PeakWorkingSetSize;
    int count[2] = { 0, 0 };
    CHECK(SetupIterateCabinetA(T "\\alias.cab", 0, alias_cb, count));
    CHECK(count[0] == 8 && count[1] == 2);
    CHECK(K32GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc));
    if (pmc.PeakWorkingSetSize > before + (40u << 20)) printf("  peak working set grew by %lu MiB\n", (unsigned long)((pmc.PeakWorkingSetSize - before) >> 20));
    CHECK(pmc.PeakWorkingSetSize <= before + (40u << 20));
    CHECK(file_is_pattern(T "\\alias-0.bin", n));
    CHECK(file_is_pattern(T "\\alias-7.bin", n));
    DeleteFileA(T "\\alias-0.bin");
    DeleteFileA(T "\\alias-7.bin");
    DeleteFileA(T "\\alias.cab");
}
static long file_size(const char *p)
{
    WIN32_FILE_ATTRIBUTE_DATA a;
    return GetFileAttributesExA(p, GetFileExInfoStandard, &a) ? (long)a.nFileSizeLow : -1;
}
static char shared_log[256];
static UINT WINAPI shared_cb(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    if (n == SPFILENOTIFY_FILEINCABINET) {
        FILE_IN_CABINET_INFO_A *fi = (FILE_IN_CABINET_INFO_A *)p1;
        strcat(shared_log, "+"); strcat(shared_log, fi->NameInCabinet);
        snprintf(fi->FullTargetName, MAX_PATH, T "\\shared-%s", fi->NameInCabinet);
        return FILEOP_DOIT;
    }
    if (n == SPFILENOTIFY_FILEEXTRACTED) {
        const char *t = ((FILEPATHS_A *)p1)->Target;
        strcat(shared_log, "-"); strcat(shared_log, strrchr(t, '-') + 1);
        return ((FILEPATHS_A *)p1)->Win32Error;
    }
    return 0;
}
/* Bug: members that share their data (one folder offset: the .NET Framework's cabinets store one file under
 * several names) arrive interleaved from the decompressor, and the extractor restarted its output file whenever
 * the member changed: each such file got only its last block. Both must be whole, the member after them too, and
 * the callback sees each member's FILEINCABINET and FILEEXTRACTED before the next member's, as FDI calls them. */
static void test_shared_cabinet(void)
{
    static BYTE cab[8192], big[2500], got[2600];
    for (int i = 0; i < (int)sizeof big; i++) big[i] = (BYTE)(i * 7 + i / 251);
    write_file(T "\\shared.cab", cab, make_shared_cab(cab, big, sizeof big, "after the shared data"));
    shared_log[0] = 0;
    CHECK(SetupIterateCabinetA(T "\\shared.cab", 0, shared_cb, NULL));
    CHECK(!strcmp(shared_log, "+sa.bin-sa.bin+sb.bin-sb.bin+sc.txt-sc.txt"));
    static const char *const outs[] = { T "\\shared-sa.bin", T "\\shared-sb.bin" };
    for (int i = 0; i < 2; i++) {
        FILE *f = fopen(outs[i], "rb");
        size_t n = f ? fread(got, 1, sizeof got, f) : 0;
        if (f) fclose(f);
        CHECK(n == sizeof big && !memcmp(got, big, sizeof big));
    }
    char b[64];
    CHECK(read_text(T "\\shared-sc.txt", b, sizeof b) && !strcmp(b, "after the shared data"));
    /* SetupDecompressOrCopyFile: a cabinet gives its first member whatever the target is called; members that
     * share their data come out whole */
    DeleteFileA(T "\\dc-out.bin");
    CHECK(SetupDecompressOrCopyFileA(T "\\shared.cab", T "\\dc-out.bin", NULL) == ERROR_SUCCESS);
    {
        FILE *f = fopen(T "\\dc-out.bin", "rb");
        size_t n = f ? fread(got, 1, sizeof got, f) : 0;
        if (f) fclose(f);
        CHECK(n == sizeof big && !memcmp(got, big, sizeof big));
    }
    UINT type = FILE_COMPRESSION_MSZIP;
    CHECK(SetupDecompressOrCopyFileA(T "\\shared.cab", T "\\dc-out.bin", &type) == ERROR_SUCCESS && file_size(T "\\dc-out.bin") == sizeof big);
    type = FILE_COMPRESSION_NONE;   /* a copy of the cabinet itself */
    CHECK(SetupDecompressOrCopyFileA(T "\\shared.cab", T "\\dc-out.bin", &type) == ERROR_SUCCESS && file_size(T "\\dc-out.bin") == file_size(T "\\shared.cab"));
    write_text(T "\\dc-plain.txt", "plain text");
    CHECK(SetupDecompressOrCopyFileA(T "\\dc-plain.txt", T "\\dc-out.bin", NULL) == ERROR_SUCCESS && read_text(T "\\dc-out.bin", b, sizeof b) && !strcmp(b, "plain text"));
    type = FILE_COMPRESSION_WINLZA;   /* LZ32 copies a file that is not SZDD as it is */
    CHECK(SetupDecompressOrCopyFileA(T "\\dc-plain.txt", T "\\dc-out.bin", &type) == ERROR_SUCCESS && read_text(T "\\dc-out.bin", b, sizeof b) && !strcmp(b, "plain text"));
    type = 5;
    CHECK(SetupDecompressOrCopyFileA(T "\\dc-plain.txt", T "\\dc-out.bin", &type) == ERROR_INVALID_PARAMETER);
    CHECK(SetupDecompressOrCopyFileA(NULL, T "\\dc-out.bin", NULL) == ERROR_INVALID_PARAMETER);
    CHECK(SetupDecompressOrCopyFileA(T "\\dc-plain.txt", NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(SetupDecompressOrCopyFileW(NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(SetupDecompressOrCopyFileA(T "\\nosuch.txt", T "\\dc-out.bin", NULL) == ERROR_FILE_NOT_FOUND);
    type = FILE_COMPRESSION_MSZIP;   /* not a cabinet */
    CHECK(SetupDecompressOrCopyFileA(T "\\dc-plain.txt", T "\\dc-out.bin", &type) == ERROR_INVALID_DATA);
}

static void test_copy_oem_inf(void)
{
    char dest[MAX_PATH], *comp = NULL, b[256];
    DWORD need = 0;
    write_text(T "\\oemsrc.inf", "[Version]\nSignature=\"$Windows NT$\"\nCatalogFile=oemsrc.cat\n; titania setupapi test\n");
    write_text(T "\\oemsrc.cat", "catalog");
    /* ---- SetupCopyOEMInf ---- */
    CHECK(SetupCopyOEMInfA(T "\\oemsrc.inf", NULL, SPOST_NONE, 0, dest, sizeof dest, &need, &comp));
    CHECK(!_strnicmp(dest, "C:\\windows\\inf\\oem", 18) && need == strlen(dest) + 1 && comp && !_strnicmp(comp, "oem", 3));
    CHECK(read_text(dest, b, sizeof b) && strstr(b, "titania setupapi test"));
    {
        char cat[MAX_PATH];
        snprintf(cat, sizeof cat, "C:\\windows\\system32\\catroot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\\%.*s.cat", (int)(strlen(comp) - 4), comp);
        CHECK(exists(cat));
    }
    char again[MAX_PATH];
    CHECK(SetupCopyOEMInfA(T "\\oemsrc.inf", NULL, SPOST_NONE, 0, again, sizeof again, NULL, NULL) && !strcmp(again, dest));   /* the same file: its name again */
    SetLastError(0xdeadbeef);
    CHECK(!SetupCopyOEMInfA(T "\\oemsrc.inf", NULL, SPOST_NONE, SP_COPY_NOOVERWRITE, again, sizeof again, NULL, NULL) && GetLastError() == ERROR_FILE_EXISTS && !strcmp(again, dest));
    CHECK(!SetupCopyOEMInfA(T "\\oemsrc.inf", NULL, SPOST_NONE, 0, again, 5, &need, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == strlen(dest) + 1);
    CHECK(!SetupCopyOEMInfA(T "\\oemsrc.inf", NULL, SPOST_NONE, 0, NULL, 5, NULL, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    CHECK(!SetupCopyOEMInfA(T "\\nosuch.inf", NULL, SPOST_NONE, 0, again, sizeof again, NULL, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!SetupCopyOEMInfA(NULL, NULL, SPOST_NONE, 0, again, sizeof again, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!SetupCopyOEMInfA(T "\\oemsrc.inf", NULL, 7, 0, again, sizeof again, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    DeleteFileA(dest);
}

typedef struct { DWORD SizeOfStruct; GUID ComponentGuid; WCHAR FriendlyName[64]; WORD VersionMajor, VersionMinor; } OSC;
typedef struct { DWORD SizeOfStruct; WCHAR ExceptionInfName[MAX_PATH]; WCHAR CatalogFileName[MAX_PATH]; } OSE;
static void test_os_components(void)
{
    BOOL (WINAPI *reg)(OSC *, OSE *) = (void *)GetProcAddress(GetModuleHandleA("setupapi.dll"), "SetupRegisterOsComponent");
    BOOL (WINAPI *query)(const GUID *, OSC *, OSE *) = (void *)GetProcAddress(GetModuleHandleA("setupapi.dll"), "SetupQueryRegisteredOsComponent");
    BOOL (WINAPI *unreg)(const GUID *) = (void *)GetProcAddress(GetModuleHandleA("setupapi.dll"), "SetupUnRegisterOsComponent");
    static const GUID g = { 0x12345678, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    OSC c = { sizeof c }, c2 = { sizeof c2 };
    OSE e = { sizeof e }, e2 = { sizeof e2 };
    CHECK(reg && query && unreg);
    if (!reg) return;
    c.ComponentGuid = g; lstrcpyW(c.FriendlyName, L"Titania test component"); c.VersionMajor = 4; c.VersionMinor = 9;
    lstrcpyW(e.ExceptionInfName, L"C:\\windows\\inf\\test.inf"); lstrcpyW(e.CatalogFileName, L"C:\\windows\\inf\\test.cat");
    /* ---- SetupRegisterOsComponent / SetupQueryRegisteredOsComponent / SetupUnRegisterOsComponent ---- */
    CHECK(reg(&c, &e));
    CHECK(query(&g, &c2, &e2) && c2.VersionMajor == 4 && c2.VersionMinor == 9 && !lstrcmpW(c2.FriendlyName, L"Titania test component") &&
          !lstrcmpW(e2.CatalogFileName, L"C:\\windows\\inf\\test.cat") && !memcmp(&c2.ComponentGuid, &g, sizeof g));
    c.SizeOfStruct = 4;
    SetLastError(0xdeadbeef);
    CHECK(!reg(&c, &e) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!query(&g, &c, &e2) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(unreg(&g));
    CHECK(!query(&g, &c2, &e2));
    CHECK(!unreg(&g));
    /* Bug: an unterminated FriendlyName (all 64 characters used) was read past its end; at most 63 are kept
     * and the query terminates them */
    c.SizeOfStruct = sizeof c;
    for (int i = 0; i < 64; i++) c.FriendlyName[i] = L'A';
    memset(&c2, 0x55, sizeof c2); c2.SizeOfStruct = sizeof c2;
    CHECK(reg(&c, &e));
    CHECK(query(&g, &c2, &e2) && c2.FriendlyName[63] == 0 && lstrlenW(c2.FriendlyName) == 63 && c2.VersionMajor == 4);
    CHECK(unreg(&g));
}

static void test_set_device_property(void)
{
    HDEVINFO set = SetupDiGetClassDevsA(NULL, NULL, NULL, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    SP_DEVINFO_DATA d = { sizeof d };
    char b[256];
    DWORD t, need;
    CHECK(set != INVALID_HANDLE_VALUE);
    if (!SetupDiEnumDeviceInfo(set, 0, &d)) { printf("no device: SetupDiSetDeviceRegistryProperty untested\n"); SetupDiDestroyDeviceInfoList(set); return; }
    /* ---- SetupDiSetDeviceRegistryProperty ---- */
    CHECK(SetupDiSetDeviceRegistryPropertyA(set, &d, SPDRP_FRIENDLYNAME, (const BYTE *)"Titania Friendly", 17));
    CHECK(SetupDiGetDeviceRegistryPropertyA(set, &d, SPDRP_FRIENDLYNAME, &t, (BYTE *)b, sizeof b, &need) && t == REG_SZ && !strcmp(b, "Titania Friendly"));
    {
        WCHAR w[64];
        CHECK(SetupDiGetDeviceRegistryPropertyW(set, &d, SPDRP_FRIENDLYNAME, &t, (BYTE *)w, sizeof w, NULL) && !lstrcmpW(w, L"Titania Friendly"));
    }
    DWORD flags = 0x400;
    CHECK(SetupDiSetDeviceRegistryPropertyW(set, &d, SPDRP_CONFIGFLAGS, (const BYTE *)&flags, 4));
    CHECK(!SetupDiSetDeviceRegistryPropertyW(set, &d, SPDRP_CONFIGFLAGS, (const BYTE *)&flags, 2) && GetLastError() == ERROR_INVALID_DATA);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiSetDeviceRegistryPropertyA(set, &d, SPDRP_CLASS, (const BYTE *)"x", 2) && GetLastError() == ERROR_INVALID_REG_PROPERTY);   /* read-only */
    CHECK(!SetupDiSetDeviceRegistryPropertyA(set, &d, SPDRP_MAXIMUM_PROPERTY, (const BYTE *)"x", 2) && GetLastError() == ERROR_INVALID_REG_PROPERTY);
    CHECK(!SetupDiSetDeviceRegistryPropertyA(set, &d, SPDRP_FRIENDLYNAME, NULL, 5) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!SetupDiSetDeviceRegistryPropertyA(INVALID_HANDLE_VALUE, &d, SPDRP_FRIENDLYNAME, (const BYTE *)"x", 2) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(SetupDiSetDeviceRegistryPropertyA(set, &d, SPDRP_FRIENDLYNAME, NULL, 0));   /* removes it */
    {
        BOOL r = SetupDiGetDeviceRegistryPropertyA(set, &d, SPDRP_FRIENDLYNAME, &t, (BYTE *)b, sizeof b, NULL);
        CHECK(!r || strcmp(b, "Titania Friendly"));
    }
    SetupDiDestroyDeviceInfoList(set);
}

/* ------------------------------------------------------------------ advpack, sfc, regsvr32 */

static DWORD run(const char *cmd)
{
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    char c[1024];
    DWORD code = 0xdead;
    snprintf(c, sizeof c, "%s", cmd);
    if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0xbad;
    WaitForSingleObject(pi.hProcess, 30000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}
static void test_helpers(const char *dir)
{
    HMODULE adv = LoadLibraryA("advpack.dll"), sfc = LoadLibraryA("sfc.dll");
    char c[1024], v[64];
    HKEY k;
    DWORD n, val;
    CHECK(adv && sfc);
    if (!adv || !sfc) return;
    /* ---- IsNTAdmin (this program asks for elevation in its manifest) ---- */
    BOOL (WINAPI *IsNTAdmin)(DWORD, DWORD *) = (void *)GetProcAddress(adv, "IsNTAdmin");
    CHECK(IsNTAdmin && IsNTAdmin(0, NULL));
    /* ---- GetVersionFromFileEx ---- */
    HRESULT (WINAPI *gvA)(const char *, DWORD *, DWORD *, BOOL) = (void *)GetProcAddress(adv, "GetVersionFromFileEx");
    HRESULT (WINAPI *gvW)(const WCHAR *, DWORD *, DWORD *, BOOL) = (void *)GetProcAddress(adv, "GetVersionFromFileExW");
    DWORD ms = 1, ls = 1;
    CHECK(gvA && gvW);
    snprintf(c, sizeof c, "%s\\vcredist_fake.exe", dir);
    CHECK(gvA(c, &ms, &ls, TRUE) == S_OK && ms == MAKELONG(99, 14) && ls == MAKELONG(0, 12345));
    CHECK(gvA(c, &ms, &ls, FALSE) == S_OK && ms == 0x409 && ls == 1200);   /* language and code page */
    ms = ls = 1;
    CHECK(gvW(L"C:\\nosuch.dll", &ms, &ls, TRUE) == S_OK && ms == 0 && ls == 0);   /* S_OK and zeros, as Windows */
    /* ---- sfc ---- */
    BOOL (WINAPI *prot)(HANDLE, const WCHAR *) = (void *)GetProcAddress(sfc, "SfcIsFileProtected");
    CHECK(prot);
    SetLastError(0xdeadbeef);
    CHECK(!prot(NULL, L"C:\\windows\\system32\\d3dx9_43.dll") && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!prot(NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* ---- regsvr32.exe ---- */
    RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaSetupapiTest", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    RegDeleteValueA(k, "reg"); RegDeleteValueA(k, "fail"); RegDeleteValueA(k, "install");
    snprintf(c, sizeof c, "regsvr32.exe /s \"%s\\setupapi_reg.dll\"", dir);
    CHECK(run(c) == 0);
    n = 4; CHECK(!RegQueryValueExA(k, "reg", NULL, NULL, (BYTE *)&val, &n) && val == 1);
    snprintf(c, sizeof c, "regsvr32.exe /u /s \"%s\\setupapi_reg.dll\"", dir);
    CHECK(run(c) == 0 && RegQueryValueExA(k, "reg", NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND);
    snprintf(c, sizeof c, "regsvr32 /s /n /i:hello \"%s\\setupapi_reg.dll\"", dir);
    CHECK(run(c) == 0);
    n = sizeof v; CHECK(!RegQueryValueExA(k, "install", NULL, NULL, (BYTE *)v, &n) && !strcmp(v, "1:hello") && RegQueryValueExA(k, "reg", NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND);
    snprintf(c, sizeof c, "regsvr32 /s /u /i \"%s\\setupapi_reg.dll\"", dir);
    CHECK(run(c) == 0);
    n = sizeof v; CHECK(!RegQueryValueExA(k, "install", NULL, NULL, (BYTE *)v, &n) && !strcmp(v, "0:"));
    RegSetValueExA(k, "fail", 0, REG_DWORD, (BYTE *)&val, 4);
    snprintf(c, sizeof c, "regsvr32 /s \"%s\\setupapi_reg.dll\"", dir);
    CHECK(run(c) == 5);                                    /* DllRegisterServer failed */
    RegDeleteValueA(k, "fail");
    CHECK(run("regsvr32 /s C:\\nosuch\\x.dll") == 3);      /* did not load */
    CHECK(run("regsvr32 /s version.dll") == 4);            /* no DllRegisterServer */
    CHECK(run("regsvr32 /s") == 1);                        /* no DLL */
    CHECK(run("regsvr32 /s /n x.dll") == 1);               /* /n without /i */
    CHECK(run("regsvr32 /s /q x.dll") == 1);               /* unknown flag */
    RegCloseKey(k);
}

/* ------------------------------------------------------------------ COPYFLG_*, DelReg roots, the drive_c rule, hostile INFs */

/* Bug: the CopyFiles flags field (COPYFLG_*) was ORed into SP_COPY_*: COPYFLG_WARN_IF_SKIP (1) became
 * SP_COPY_DELETESOURCE (the source file was deleted), COPYFLG_NOSKIP (2) became SP_COPY_REPLACEONLY (nothing
 * installed on a fresh target), COPYFLG_NOVERSIONCHECK (4) a version check. */
static void test_copyflags(void)
{
    char inf[2048], b[64];
    HINF h;
    UINT line;
    static const char *const names[] = { "plain", "warn", "noskip", "nover", "odd", "inuse", "noover", "older", "repl" };
    CreateDirectoryA(T "\\cf", NULL);
    CreateDirectoryA(T "\\cf\\src", NULL);
    CreateDirectoryA(T "\\cf\\dst", NULL);
    for (int i = 0; i < 9; i++) {
        char p[MAX_PATH];
        snprintf(p, sizeof p, T "\\cf\\src\\%s.txt", names[i]); write_text(p, "new");
        snprintf(p, sizeof p, T "\\cf\\dst\\%s.txt", names[i]); DeleteFileA(p);
    }
    write_text(T "\\cf\\dst\\noover.txt", "old");
    snprintf(inf, sizeof inf, "[Version]\nSignature=\"$Windows NT$\"\n[DestinationDirs]\nDefaultDestDir=-1," T "\\cf\\dst\n"
        "[Install]\nCopyFiles=F\n[F]\nplain.txt\nwarn.txt,,,1\nnoskip.txt,,,2\nnover.txt,,,4\nodd.txt,,,0x21\ninuse.txt,,,8\n"
        "noover.txt,,,0x10\nolder.txt,,,0x40\nrepl.txt,,,0x400\n");
    h = open_text("copyflags.inf", inf, INF_STYLE_WIN4, &line);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;
    /* the caller's SP_COPY_DELETESOURCE does not reach INF copies either (Titania rule: an INF copy never deletes its source) */
    CHECK(SetupInstallFromInfSectionA(NULL, h, "Install", SPINST_FILES, NULL, T "\\cf\\src", SP_COPY_DELETESOURCE, SetupDefaultQueueCallbackA, NULL, NULL, NULL));
    for (int i = 0; i < 9; i++) {
        char p[MAX_PATH];
        snprintf(p, sizeof p, T "\\cf\\src\\%s.txt", names[i]);
        if (!exists(p)) { printf("FAIL: source %s deleted\n", names[i]); fails++; }
        snprintf(p, sizeof p, T "\\cf\\dst\\%s.txt", names[i]);
        int want = strcmp(names[i], "repl") != 0;   /* COPYFLG_REPLACEONLY: only a target that is there */
        if (exists(p) != want) { printf("FAIL: target %s.txt there=%d, expected %d\n", names[i], exists(p), want); fails++; }
    }
    CHECK(read_text(T "\\cf\\dst\\noover.txt", b, sizeof b) && !strcmp(b, "old"));   /* COPYFLG_NO_OVERWRITE */
    write_text(T "\\cf\\dst\\repl.txt", "old");
    CHECK(SetupInstallFromInfSectionA(NULL, h, "Install", SPINST_FILES, NULL, T "\\cf\\src", 0, SetupDefaultQueueCallbackA, NULL, NULL, NULL));
    CHECK(read_text(T "\\cf\\dst\\repl.txt", b, sizeof b) && !strcmp(b, "new"));     /* there now: replaced */
    SetupCloseInfFile(h);
    /* SetupQueueCopy's own SP_COPY_DELETESOURCE (not INF data) still moves a file inside drive_c, as on Windows */
    {
        HSPFILEQ q = SetupOpenFileQueue();
        write_text(T "\\cf\\src\\moved.txt", "m");
        DeleteFileA(T "\\cf\\dst\\moved.txt");
        CHECK(SetupQueueCopyA(q, T "\\cf\\src", NULL, "moved.txt", NULL, NULL, T "\\cf\\dst", NULL, SP_COPY_DELETESOURCE));
        CHECK(SetupCommitFileQueueA(NULL, q, SetupDefaultQueueCallbackA, NULL));
        CHECK(exists(T "\\cf\\dst\\moved.txt") && !exists(T "\\cf\\src\\moved.txt"));
        SetupCloseFileQueue(q);
    }
}

/* Titania safety rule: setupapi's file queues write, rename and delete only inside the prefix's drive_c. A file
 * outside (here: next to this program, on Z: = the host) is refused with ERROR_ACCESS_DENIED and stays as it is.
 * Only scratch files this test made are named, so a broken rule cannot harm anything. */
static UINT WINAPI err_cb(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    if (n == SPFILENOTIFY_DELETEERROR || n == SPFILENOTIFY_RENAMEERROR || n == SPFILENOTIFY_COPYERROR) { *(UINT *)ctx = ((FILEPATHS_A *)p1)->Win32Error; return FILEOP_SKIP; }
    return SetupDefaultQueueCallbackA(NULL, n, p1, p2);
}
static void test_drive_c_rule(const char *dir)
{
    char z[MAX_PATH], zf[MAX_PATH], zs[MAX_PATH], inf[2048];
    UINT line, err;
    HINF h;
    HSPFILEQ q;
    if (_strnicmp(dir, "Z:", 2)) { printf("test program not on Z: (%s): the drive_c rule's host checks are skipped\n", dir); return; }
    snprintf(z, sizeof z, "%s\\tt_guard", dir);
    CreateDirectoryA(z, NULL);
    snprintf(zf, sizeof zf, "%s\\victim.txt", z);
    snprintf(zs, sizeof zs, "%s\\src.txt", z);
    write_text(zf, "keep");
    write_text(zs, "src");
    /* DelFiles, RenFiles and CopyFiles into a host directory */
    snprintf(inf, sizeof inf, "[Version]\nSignature=\"$Windows NT$\"\n[DestinationDirs]\nDefaultDestDir=-1,%s\n"
        "[Del]\nDelFiles=D\n[D]\nvictim.txt\n[Ren]\nRenFiles=R\n[R]\nrenamed.txt,victim.txt\n[Copy]\nCopyFiles=C\n[C]\ncopied.txt,one.txt\n", z);
    h = open_text("guard.inf", inf, INF_STYLE_WIN4, &line);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;
    SetLastError(0xdeadbeef);
    CHECK(!SetupInstallFromInfSectionA(NULL, h, "Del", SPINST_FILES, NULL, NULL, 0, SetupDefaultQueueCallbackA, NULL, NULL, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(exists(zf));
    SetLastError(0xdeadbeef);
    CHECK(!SetupInstallFromInfSectionA(NULL, h, "Ren", SPINST_FILES, NULL, NULL, 0, SetupDefaultQueueCallbackA, NULL, NULL, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    snprintf(inf, sizeof inf, "%s\\renamed.txt", z);
    CHECK(exists(zf) && !exists(inf));
    SetLastError(0xdeadbeef);
    CHECK(!SetupInstallFromInfSectionA(NULL, h, "Copy", SPINST_FILES, NULL, T "\\src", 0, SetupDefaultQueueCallbackA, NULL, NULL, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    snprintf(inf, sizeof inf, "%s\\copied.txt", z);
    CHECK(!exists(inf));
    SetupCloseInfFile(h);
    /* the queue functions by hand: the error goes to the callback */
    q = SetupOpenFileQueue();
    CHECK(SetupQueueDeleteA(q, z, "victim.txt"));
    err = 0;
    CHECK(SetupCommitFileQueueA(NULL, q, err_cb, &err) && err == ERROR_ACCESS_DENIED && exists(zf));
    SetupCloseFileQueue(q);
    /* a host source with SP_COPY_DELETESOURCE: copied into drive_c, the source stays */
    q = SetupOpenFileQueue();
    DeleteFileA(T "\\dst\\zsrc.txt");
    CHECK(SetupQueueCopyA(q, z, NULL, "src.txt", NULL, NULL, T "\\dst", "zsrc.txt", SP_COPY_DELETESOURCE));
    CHECK(SetupCommitFileQueueA(NULL, q, SetupDefaultQueueCallbackA, NULL));
    CHECK(exists(T "\\dst\\zsrc.txt") && exists(zs));
    SetupCloseFileQueue(q);
    DeleteFileA(zf); DeleteFileA(zs); RemoveDirectoryA(z);
}

/* Bug: a DelReg line with a root and no subkey deleted the whole root (HKCU emptied). Nothing is deleted then,
 * except a value named on the line, from the root itself. */
static void test_delreg_root(void)
{
    HKEY k;
    HINF h;
    UINT line;
    RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaSetupapiTest\\Keep", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    RegSetValueExA(k, "v", 0, REG_SZ, (BYTE *)"x", 2);
    RegCloseKey(k);
    RegSetValueExA(HKEY_CURRENT_USER, "TitaniaSetupapiRootValue", 0, REG_SZ, (BYTE *)"x", 2);
    h = open_text("delroot.inf", "[Version]\nSignature=\"$Windows NT$\"\n[Install]\nDelReg=D\n"
        "[D]\nHKCU\nHKCU,,\nHKCU,\"\",,0x2000\nHKLM,,\nHKCU,,TitaniaSetupapiRootValue\n", INF_STYLE_WIN4, &line);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;
    CHECK(SetupInstallFromInfSectionA(NULL, h, "Install", SPINST_REGISTRY, NULL, NULL, 0, NULL, NULL, NULL, NULL));
    CHECK(!RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaSetupapiTest\\Keep", 0, KEY_READ, &k));
    RegCloseKey(k);
    CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software", 0, KEY_READ, &k));
    RegCloseKey(k);
    CHECK(RegQueryValueExA(HKEY_CURRENT_USER, "TitaniaSetupapiRootValue", NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND);
    SetupCloseInfFile(h);
}

static void test_hostile(void)
{
    HINF h;
    UINT line;
    INFCONTEXT c;
    char b[512];
    /* Bug (i386): the directory-id parse overflowed its 32-bit long: %4294967306% became dirid 10 */
    h = open_text("dirid.inf", "[Version]\nSignature=\"$Windows NT$\"\n[s]\na=%4294967306%\nb=%2147483648%\nc=%10%\n", INF_STYLE_WIN4, &line);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        CHECK(SetupFindFirstLineA(h, "s", "a", &c) && SetupGetStringFieldA(&c, 1, b, sizeof b, NULL) && _stricmp(b, "C:\\windows"));
        CHECK(SetupFindFirstLineA(h, "s", "b", &c) && SetupGetStringFieldA(&c, 1, b, sizeof b, NULL) && _stricmp(b, "C:\\windows"));
        CHECK(SetupFindFirstLineA(h, "s", "c", &c) && SetupGetStringFieldA(&c, 1, b, sizeof b, NULL) && !_stricmp(b, "C:\\windows"));
        SetupCloseInfFile(h);
    }
    /* Bug: a non-regular file was read until it ended (Z:\dev\zero grew without end); only regular files open */
    SetLastError(0xdeadbeef);
    h = SetupOpenInfFileA("Z:\\dev\\null", NULL, INF_STYLE_WIN4 | INF_STYLE_OLDNT, &line);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    /* Bug: each section header searched all sections before it (quadratic): 60000 sections and 60000 strings, each
     * line substituted, open in well under the time the old lookup needed (minutes) */
    {
        size_t cap = 8 << 20, n = 0;
        char *t = malloc(cap);
        n += sprintf(t + n, "[Version]\nSignature=\"$Windows NT$\"\n[Strings]\n");
        for (int i = 0; i < 60000; i++) n += sprintf(t + n, "k%d=\"v%d\"\n", i, i);
        for (int i = 0; i < 60000; i++) n += sprintf(t + n, "[sec%d]\nx=%%k%d%%\n", i, i);
        write_file(T "\\big.inf", t, n);
        free(t);
        DWORD t0 = GetTickCount();
        h = SetupOpenInfFileA(T "\\big.inf", NULL, INF_STYLE_WIN4, &line);
        CHECK(h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE) {
            for (int i = 0; i < 60000; i += 997) {
                char sec[32], want[32];
                snprintf(sec, sizeof sec, "SEC%d", i); snprintf(want, sizeof want, "v%d", i);
                if (!(SetupFindFirstLineA(h, sec, "x", &c) && SetupGetStringFieldA(&c, 1, b, sizeof b, NULL) && !strcmp(b, want))) { printf("FAIL: big.inf %s\n", sec); fails++; break; }
            }
            SetupCloseInfFile(h);
        }
        DWORD ms = GetTickCount() - t0;
        if (ms > 5000) { printf("FAIL: 60000 sections took %lu ms\n", ms); fails++; }
        DeleteFileA(T "\\big.inf");
    }
}

/* ------------------------------------------------------------------ WOW64 file-system redirection */

static void test_wow64(void)
{
    BOOL wow = FALSE;
    void *old = (void *)0x1234;
    IsWow64Process(GetCurrentProcess(), &wow);
    DeleteFileA("C:\\windows\\SysWOW64\\tt_wow.txt");
    if (!wow) {   /* 64-bit: nothing is redirected; not a WOW64 process, so the calls fail as on Windows (bug: they succeeded) */
        if (sizeof(void *) == 8) {
            SetLastError(0xdeadbeef);
            CHECK(!Wow64DisableWow64FsRedirection(&old) && GetLastError() == ERROR_INVALID_FUNCTION && old == (void *)0x1234);
            SetLastError(0xdeadbeef);
            CHECK(!Wow64RevertWow64FsRedirection(NULL) && GetLastError() == ERROR_INVALID_FUNCTION);
            SetLastError(0xdeadbeef);
            CHECK(!Wow64EnableWow64FsRedirection(FALSE) && GetLastError() == ERROR_INVALID_FUNCTION);
        }
        write_text("C:\\windows\\system32\\tt_wow.txt", "64");
        CHECK(!exists("C:\\windows\\SysWOW64\\tt_wow.txt") && !exists("C:\\windows\\Sysnative\\tt_wow.txt"));
        DeleteFileA("C:\\windows\\system32\\tt_wow.txt");
        return;
    }
    /* ---- 32-bit: system32 is SysWOW64 ---- */
    write_text("C:\\windows\\system32\\tt_wow.txt", "32");
    CHECK(exists("C:\\windows\\SysWOW64\\tt_wow.txt") && !exists("C:\\windows\\Sysnative\\tt_wow.txt"));
    CHECK(exists("C:\\WINDOWS\\SYSTEM32\\TT_WOW.TXT") && exists("C:\\windows\\system32\\..\\system32\\tt_wow.txt"));   /* case, normalisation */
    /* the exempt directories */
    CreateDirectoryA("C:\\windows\\Sysnative\\drivers", NULL);   /* the real system32\drivers\etc (Windows has it) */
    CreateDirectoryA("C:\\windows\\Sysnative\\drivers\\etc", NULL);
    write_text("C:\\windows\\system32\\drivers\\etc\\tt_hosts", "h");
    CHECK(exists("C:\\windows\\Sysnative\\drivers\\etc\\tt_hosts") && !exists("C:\\windows\\SysWOW64\\drivers\\etc\\tt_hosts"));
    DeleteFileA("C:\\windows\\system32\\drivers\\etc\\tt_hosts");
    /* ---- Wow64DisableWow64FsRedirection / Wow64RevertWow64FsRedirection ---- */
    CHECK(Wow64DisableWow64FsRedirection(&old));
    CHECK(!exists("C:\\windows\\system32\\tt_wow.txt"));
    write_text("C:\\windows\\system32\\tt_native.txt", "n");
    {
        void *old2;
        CHECK(Wow64DisableWow64FsRedirection(&old2));   /* nested */
        CHECK(Wow64RevertWow64FsRedirection(old2));
        CHECK(!exists("C:\\windows\\system32\\tt_wow.txt"));   /* still off: the inner revert restored "off" */
    }
    CHECK(Wow64RevertWow64FsRedirection(old));
    CHECK(exists("C:\\windows\\system32\\tt_wow.txt") && !exists("C:\\windows\\system32\\tt_native.txt") && exists("C:\\windows\\Sysnative\\tt_native.txt"));
    SetLastError(0xdeadbeef);
    CHECK(!Wow64DisableWow64FsRedirection(NULL) && GetLastError() == ERROR_NOACCESS);
    CHECK(Wow64EnableWow64FsRedirection(FALSE) && !exists("C:\\windows\\system32\\tt_wow.txt"));
    CHECK(Wow64EnableWow64FsRedirection(TRUE) && exists("C:\\windows\\system32\\tt_wow.txt"));
    DeleteFileA("C:\\windows\\Sysnative\\tt_native.txt");

    /* Bug: driverstore was not exempt */
    CreateDirectoryA("C:\\windows\\Sysnative\\DriverStore", NULL);
    write_text("C:\\windows\\system32\\DriverStore\\tt_ds.txt", "d");
    CHECK(exists("C:\\windows\\Sysnative\\DriverStore\\tt_ds.txt") && !exists("C:\\windows\\SysWOW64\\DriverStore\\tt_ds.txt"));
    DeleteFileA("C:\\windows\\Sysnative\\DriverStore\\tt_ds.txt");

    /* Bug: only drive-absolute paths were redirected; root-relative and relative ones reached the real system32 */
    {
        char cwd[MAX_PATH], b[64], cur[MAX_PATH];
        void *o;
        GetCurrentDirectoryA(MAX_PATH, cwd);
        write_text("C:\\windows\\Sysnative\\tt_where.txt", "SYSTEM32");
        write_text("C:\\windows\\SysWOW64\\tt_where.txt", "SYSWOW64");
        CHECK(read_text("\\\\?\\C:\\windows\\system32\\tt_where.txt", b, sizeof b) && !strcmp(b, "SYSWOW64"));
        CHECK(SetCurrentDirectoryA("C:\\windows"));
        CHECK(read_text("\\windows\\system32\\tt_where.txt", b, sizeof b) && !strcmp(b, "SYSWOW64"));
        CHECK(read_text("system32\\tt_where.txt", b, sizeof b) && !strcmp(b, "SYSWOW64"));
        CHECK(read_text("Sysnative\\tt_where.txt", b, sizeof b) && !strcmp(b, "SYSTEM32"));
        CHECK(read_text(".\\system32\\..\\system32\\tt_where.txt", b, sizeof b) && !strcmp(b, "SYSWOW64"));
        /* Bug: GetCurrentDirectory reported SysWOW64 after SetCurrentDirectory(system32), and relative names kept
         * the redirection of the time the directory was set */
        CHECK(SetCurrentDirectoryA("C:\\windows\\system32"));
        CHECK(GetCurrentDirectoryA(MAX_PATH, cur) && !_stricmp(cur, "C:\\windows\\system32"));
        CHECK(read_text("tt_where.txt", b, sizeof b) && !strcmp(b, "SYSWOW64"));
        CHECK(Wow64DisableWow64FsRedirection(&o));
        CHECK(read_text("tt_where.txt", b, sizeof b) && !strcmp(b, "SYSTEM32"));
        CHECK(GetCurrentDirectoryA(MAX_PATH, cur) && !_stricmp(cur, "C:\\windows\\system32"));
        CHECK(Wow64RevertWow64FsRedirection(o));
        CHECK(SetCurrentDirectoryA("..\\SysWOW64\\"));
        CHECK(GetCurrentDirectoryA(MAX_PATH, cur) && !_stricmp(cur, "C:\\windows\\SysWOW64"));
        CHECK(!SetCurrentDirectoryA("C:\\windows\\system32\\tt_no_such_dir") && GetLastError() == ERROR_FILE_NOT_FOUND);
        CHECK(GetCurrentDirectoryA(MAX_PATH, cur) && !_stricmp(cur, "C:\\windows\\SysWOW64"));   /* unchanged */
        CHECK(SetCurrentDirectoryA(cwd));
        CHECK(GetCurrentDirectoryA(MAX_PATH, cur) && !_stricmp(cur, cwd));
        /* a redirected path longer than 4096 bytes is not cut short (it names no file here) */
        {
            static char lp[9000];
            int n = sprintf(lp, "\\\\?\\C:\\windows\\system32\\");
            while (n < 4200) { memcpy(lp + n, "aaaaaaaaa\\", 10); n += 10; }
            strcpy(lp + n, "tt_where.txt");
            CHECK(GetFileAttributesA(lp) == INVALID_FILE_ATTRIBUTES);
        }
        DeleteFileA("C:\\windows\\Sysnative\\tt_where.txt");
        DeleteFileA("C:\\windows\\SysWOW64\\tt_where.txt");
    }
    DeleteFileA("C:\\windows\\system32\\tt_wow.txt");
    CHECK(!exists("C:\\windows\\SysWOW64\\tt_wow.txt"));
}

int main(void)
{
    char dir[MAX_PATH], *s;
    GetModuleFileNameA(NULL, dir, MAX_PATH);
    if ((s = strrchr(dir, '\\'))) *s = 0;
    CreateDirectoryA(T, NULL);
    test_parse();
    test_install(dir);
    test_cabinet();
    test_shared_cabinet();
    test_alias_cabinet();
    test_copy_oem_inf();
    test_os_components();
    test_set_device_property();
    test_helpers(dir);
    test_copyflags();
    test_drive_c_rule(dir);
    test_delreg_root();
    test_hostile();
    test_wow64();
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaSetupapiTest");
    if (!fails) printf("SETUPAPI OK\n");
    return fails != 0;
}
