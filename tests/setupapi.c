/* setupapi INF engine and the helpers DirectX setup needs (src/setupapi_inf.cpp, src/advpack.cpp, src/regsvr32.cpp,
 * WOW64 redirection in src/process.cpp, SetupDiSetDeviceRegistryProperty in src/devenum.cpp):
 *   INF parsing and queries, string and directory-id substitution, appended INFs, UTF-16 files, SetupGetInfInformation;
 *   file queues and their callbacks, SetupInstallFromInfSection (CopyFiles from files and from the cabinet a tag file
 *   names, DelFiles, RenFiles, AddReg, DelReg, RegisterDlls), SetupIterateCabinet, SetupCopyOEMInf, OS components;
 *   advpack (IsNTAdmin, GetVersionFromFileEx), sfc, regsvr32.exe, WOW64 file-system redirection.
 * It writes only under C:\setupapi_test, %windir%\inf\oem*.inf it made, HKCU\Software\TitaniaSetupapiTest,
 * and temporary synthetic HKLM\SYSTEM\CurrentControlSet\{Enum\ROOT\TITANIA_*,Control\DeviceClasses\{11223344-...}}
 * keys that are cleaned up before exit.
 * Prints SETUPAPI OK. */
#include <windows.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devpropdef.h>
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
    /* an empty file: ERROR_GENERAL_SYNTAX (Windows 26100, oracle p14.xml.inf.open.empty_file); text without a section: wrong style */
    h = open_text("empty.inf", "", INF_STYLE_WIN4, &line);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_GENERAL_SYNTAX);
    h = open_text("text.inf", "garbage\n", INF_STYLE_WIN4, &line);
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
    /* Windows deduplicates identical target paths in a file queue (CopyFiles=@one.txt duplicates Files1's one.txt) */
    CHECK(notes[SPFILENOTIFY_STARTCOPY] == 5 && notes[SPFILENOTIFY_ENDCOPY] == 5 && notes[SPFILENOTIFY_STARTDELETE] == 2 && notes[SPFILENOTIFY_STARTRENAME] == 1);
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

static UINT WINAPI shared_cb(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2);
static int cab_files, cab_info;
static char cab_target[MAX_PATH];
static UINT WINAPI cab_cb(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    /* CabinetFile names the next cabinet of a set: empty for a lone one (Wine setupapi setupcab.c simple_callbackA) */
    if (n == SPFILENOTIFY_CABINETINFO) { CABINET_INFO_A *ci = (CABINET_INFO_A *)p1; cab_info += ci->SetId == 0x1234 && !ci->CabinetFile[0]; return 0; }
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
    /* a second extraction of a hidden or system member writes over the first (FDR-1: error 5, and the old file stayed) */
    static const WORD attribs[] = { FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE };
    for (int i = 0; i < 6; i++) {
        const char *text = i & 1 ? "22" : "11", *again[] = { "a", text, "ccc" };
        size_t size = make_cab(cab, names, again, 3);
        *(WORD *)(cab + 36 + 8 + (16 + 6) + 14) = attribs[i / 2];   /* of b.txt */
        write_file(T "\\it.cab", cab, size);
        SetLastError(0xdeadbeef);
        CHECK(SetupIterateCabinetA(T "\\it.cab", 0, cab_cb, NULL));
        CHECK(read_text(cab_target, b, sizeof b) && !strcmp(b, text));
        CHECK(GetFileAttributesA(cab_target) == attribs[i / 2]);
    }
    SetFileAttributesA(cab_target, FILE_ATTRIBUTE_NORMAL);
    {   /* a member that is longer than its cabinet: what is written of it is no hidden file */
        const char *name = "cut.txt", *text = "abc";
        size_t size = make_cab(cab, &name, &text, 1);
        *(DWORD *)(cab + 36 + 8) = 30;
        write_file(T "\\cut.cab", cab, size);
        CHECK(!SetupIterateCabinetA(T "\\cut.cab", 0, shared_cb, NULL) && GetLastError() == ERROR_INVALID_DATA);
        DWORD at = GetFileAttributesA(T "\\shared-cut.txt");
        CHECK(at != INVALID_FILE_ATTRIBUTES && !(at & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)));
    }
    write_file(T "\\it.cab", cab, make_cab(cab, names, datas, 3));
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

static DWORD WINAPI destroy_race_thread(LPVOID p)
{
    HDEVINFO h = (HDEVINFO)p;
    SP_DEVINSTALL_PARAMS_A ip = { sizeof ip };
    SetupDiGetDeviceInstallParamsA(h, NULL, &ip);
    return SetupDiDestroyDeviceInfoList(h) ? 1 : 0;
}

static void test_devenum_cfgmgr32(void)
{
    HMODULE cm = LoadLibraryA("cfgmgr32.dll");
    HMODULE sa = GetModuleHandleA("setupapi.dll");
    CHECK(cm && sa);
    if (!cm || !sa) return;

    /* Verify every CM_* export exists on BOTH cfgmgr32.dll and setupapi.dll */
    static const char *const cm_names[] = {
        "CMP_WaitNoPendingInstallEvents", "CM_Get_Version", "CM_Get_Version_Ex",
        "CM_Locate_DevNodeA", "CM_Locate_DevNodeW", "CM_Locate_DevNode_ExA", "CM_Locate_DevNode_ExW",
        "CM_Create_DevNodeA", "CM_Create_DevNodeW", "CM_Create_DevNode_ExA", "CM_Create_DevNode_ExW",
        "CM_Get_Parent", "CM_Get_Parent_Ex", "CM_Get_Child", "CM_Get_Child_Ex", "CM_Get_Sibling", "CM_Get_Sibling_Ex",
        "CM_Get_Device_IDA", "CM_Get_Device_IDW", "CM_Get_Device_ID_ExA", "CM_Get_Device_ID_ExW",
        "CM_Get_Device_ID_Size", "CM_Get_Device_ID_Size_Ex",
        "CM_Get_Device_ID_ListA", "CM_Get_Device_ID_ListW", "CM_Get_Device_ID_List_ExA", "CM_Get_Device_ID_List_ExW",
        "CM_Get_Device_ID_List_SizeA", "CM_Get_Device_ID_List_SizeW", "CM_Get_Device_ID_List_Size_ExA", "CM_Get_Device_ID_List_Size_ExW",
        "CM_Get_DevNode_Status", "CM_Get_DevNode_Status_Ex",
        "CM_Get_DevNode_PropertyW", "CM_Get_DevNode_Property_ExW",
        "CM_Get_DevNode_Property_Keys", "CM_Get_DevNode_Property_Keys_Ex",
        "CM_Get_DevNode_Registry_PropertyA", "CM_Get_DevNode_Registry_PropertyW",
        "CM_Get_DevNode_Registry_Property_ExA", "CM_Get_DevNode_Registry_Property_ExW",
        "CM_Set_DevNode_Registry_PropertyA", "CM_Set_DevNode_Registry_PropertyW",
        "CM_Set_DevNode_Registry_Property_ExA", "CM_Set_DevNode_Registry_Property_ExW",
        "CM_Get_Device_Interface_ListA", "CM_Get_Device_Interface_ListW",
        "CM_Get_Device_Interface_List_ExA", "CM_Get_Device_Interface_List_ExW",
        "CM_Get_Device_Interface_List_SizeA", "CM_Get_Device_Interface_List_SizeW",
        "CM_Get_Device_Interface_List_Size_ExA", "CM_Get_Device_Interface_List_Size_ExW",
        "CM_Get_Device_Interface_PropertyW", "CM_Get_Device_Interface_Property_ExW",
        "CM_Get_Device_Interface_Property_KeysW", "CM_Get_Device_Interface_Property_Keys_ExW",
        "CM_Get_Device_Interface_AliasA", "CM_Get_Device_Interface_AliasW",
        "CM_Enumerate_Classes", "CM_Enumerate_Classes_Ex",
        "CM_Enumerate_EnumeratorsA", "CM_Enumerate_EnumeratorsW",
        "CM_Enumerate_Enumerators_ExA", "CM_Enumerate_Enumerators_ExW",
        "CM_Get_Class_Key_NameA", "CM_Get_Class_Key_NameW", "CM_Get_Class_Key_Name_ExA", "CM_Get_Class_Key_Name_ExW",
        "CM_Open_Class_KeyA", "CM_Open_Class_KeyW", "CM_Open_Class_Key_ExA", "CM_Open_Class_Key_ExW",
        "CM_Open_DevNode_Key", "CM_Open_DevNode_Key_Ex",
        "CM_Open_Device_Interface_KeyA", "CM_Open_Device_Interface_KeyW",
        "CM_Open_Device_Interface_Key_ExA", "CM_Open_Device_Interface_Key_ExW",
        "CM_Get_Class_Registry_PropertyA", "CM_Get_Class_Registry_PropertyW",
        "CM_Set_Class_Registry_PropertyA", "CM_Set_Class_Registry_PropertyW",
        "CM_Get_Class_PropertyW", "CM_Get_Class_Property_ExW",
        "CM_Get_Class_Property_Keys", "CM_Get_Class_Property_Keys_Ex",
        "CM_Reenumerate_DevNode", "CM_Reenumerate_DevNode_Ex",
        "CM_Connect_MachineA", "CM_Connect_MachineW", "CM_Disconnect_Machine",
    };
    for (size_t i = 0; i < sizeof cm_names / sizeof cm_names[0]; i++) {
        if (!GetProcAddress(cm, cm_names[i])) { printf("FAIL: cfgmgr32 missing %s\n", cm_names[i]); fails++; }
        if (!GetProcAddress(sa, cm_names[i])) { printf("FAIL: setupapi missing %s\n", cm_names[i]); fails++; }
    }

    /* Exact struct sizes pinned for both x64 and i386 */
#ifdef _WIN64
    CHECK(sizeof(SP_DEVINFO_DATA) == 32);
    CHECK(sizeof(SP_DEVICE_INTERFACE_DATA) == 32);
    CHECK(sizeof(SP_DEVINFO_LIST_DETAIL_DATA_A) == 296);
    CHECK(sizeof(SP_DEVINFO_LIST_DETAIL_DATA_W) == 560);
    CHECK(sizeof(SP_DEVINSTALL_PARAMS_A) == 320);
    CHECK(sizeof(SP_DEVINSTALL_PARAMS_W) == 584);
    CHECK(sizeof(SP_DRVINFO_DATA_V1_A) == 784);
    CHECK(sizeof(SP_DRVINFO_DATA_V2_A) == 800);
    CHECK(sizeof(SP_DRVINFO_DATA_V1_W) == 1552);
    CHECK(sizeof(SP_DRVINFO_DATA_V2_W) == 1568);
#else
    CHECK(sizeof(SP_DEVINFO_DATA) == 28);
    CHECK(sizeof(SP_DEVICE_INTERFACE_DATA) == 28);
    CHECK(sizeof(SP_DEVINFO_LIST_DETAIL_DATA_A) == 287);
    CHECK(sizeof(SP_DEVINFO_LIST_DETAIL_DATA_W) == 550);
    CHECK(sizeof(SP_DEVINSTALL_PARAMS_A) == 296);
    CHECK(sizeof(SP_DEVINSTALL_PARAMS_W) == 556);
    CHECK(sizeof(SP_DRVINFO_DATA_V1_A) == 780);
    CHECK(sizeof(SP_DRVINFO_DATA_V2_A) == 796);
    CHECK(sizeof(SP_DRVINFO_DATA_V1_W) == 1548);
    CHECK(sizeof(SP_DRVINFO_DATA_V2_W) == 1564);
#endif
    CHECK(sizeof(SP_CLASSINSTALL_HEADER) == 8);
    CHECK(sizeof(DEVPROPKEY) == 20);

    HMACHINE bogus = (HMACHINE)(ULONG_PTR)0x1234;
    static const GUID g_hid = { 0x745a17a0, 0x74d3, 0x11d0, { 0xb6, 0xfe, 0x00, 0xa0, 0xc9, 0x0f, 0x57, 0xda } };
    static const GUID g_sys = { 0x4d36e97d, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
    static const GUID g_bad = { 0xdeadbeef, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    static const GUID g_if1 = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
    static const GUID g_if2 = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x02 } };
    static const DEVPROPKEY k_class_name = { { 0x259abffc, 0x50a7, 0x47ce, { 0xaf, 0x08, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66 } }, 2 };
    static const DEVPROPKEY k_class_short = { { 0x259abffc, 0x50a7, 0x47ce, { 0xaf, 0x08, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66 } }, 3 };
    static const DEVPROPKEY k_inst_id = { { 0x78c34fc8, 0x104a, 0x4aca, { 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 } }, 256 };

    /* ---- CM_Get_Version / _Ex, CMP_WaitNoPendingInstallEvents ---- */
    CHECK(CM_Get_Version() == 0x0400);
    CHECK(CM_Get_Version_Ex(NULL) == 0x0400);
    CHECK(CM_Get_Version_Ex(bogus) == 0);
    {
        DWORD (WINAPI *pWait)(DWORD) = (void *)GetProcAddress(cm, "CMP_WaitNoPendingInstallEvents");
        CHECK(pWait && pWait(0) == WAIT_OBJECT_0);
    }

    /* ---- CM_Connect_Machine / CM_Disconnect_Machine ---- */
    {
        HMACHINE mh = (HMACHINE)(ULONG_PTR)0x99;
        char cname[64], unc[80];
        DWORD clen = sizeof cname;
        CHECK(CM_Connect_MachineA(NULL, &mh) == CR_SUCCESS && mh == NULL);
        CHECK(CM_Connect_MachineA("", &mh) == CR_SUCCESS && mh == NULL);
        if (GetComputerNameA(cname, &clen)) {
            CHECK(CM_Connect_MachineA(cname, &mh) == CR_SUCCESS && mh == NULL);
            snprintf(unc, sizeof unc, "\\\\%s", cname);
            CHECK(CM_Connect_MachineA(unc, &mh) == CR_SUCCESS && mh == NULL);
        }
        CHECK(CM_Connect_MachineA("\\\\remote-nope", &mh) == CR_ACCESS_DENIED && mh == NULL);
        CHECK(CM_Connect_MachineA("\\\\", &mh) == CR_ACCESS_DENIED && mh == NULL);
        CHECK(CM_Connect_MachineA(NULL, NULL) == CR_INVALID_POINTER);
        CHECK(CM_Disconnect_Machine(NULL) == CR_SUCCESS);
        CHECK(CM_Disconnect_Machine(bogus) == CR_ACCESS_DENIED);
    }

    /* ---- CM_Get_Device_ID_ListA/W + _Ex + _Size ---- */
    {
        ULONG szA = 0, szW = 0;
        CHECK(CM_Get_Device_ID_List_SizeA(&szA, NULL, 0) == CR_SUCCESS && szA >= 2);
        CHECK(CM_Get_Device_ID_List_SizeW(&szW, NULL, 0) == CR_SUCCESS && szW == szA);
        CHECK(CM_Get_Device_ID_List_Size_ExA(&szA, NULL, 0, bogus) == CR_ACCESS_DENIED);
        CHECK(CM_Get_Device_ID_List_Size_ExW(&szW, NULL, 0, bogus) == CR_ACCESS_DENIED);
        char *bufA = calloc(szA + 4, 1);
        WCHAR *bufW = calloc(szW + 4, sizeof(WCHAR));
        CHECK(CM_Get_Device_ID_ListA(NULL, bufA, szA, 0) == CR_SUCCESS);
        CHECK(bufA[szA - 1] == 0 && (szA == 1 || bufA[szA - 2] == 0));
        CHECK(CM_Get_Device_ID_List_ExA(NULL, bufA, szA, 0, NULL) == CR_SUCCESS);
        CHECK(CM_Get_Device_ID_List_ExW(NULL, bufW, szW, 0, NULL) == CR_SUCCESS);
        CHECK(bufW[szW - 1] == 0 && (szW == 1 || bufW[szW - 2] == 0));
        /* Back-to-back paired size+data queries hit the cached snapshot and must stay consistent (Perf #5) */
        {
            ULONG szW2 = 0;
            CHECK(CM_Get_Device_ID_List_SizeW(&szW2, NULL, 0) == CR_SUCCESS && szW2 == szW);
            WCHAR *bufW2 = calloc(szW2 + 4, sizeof(WCHAR));
            CHECK(CM_Get_Device_ID_ListW(NULL, bufW2, szW2, 0) == CR_SUCCESS);
            CHECK(szW2 == szW && memcmp(bufW, bufW2, szW * sizeof(WCHAR)) == 0);
            free(bufW2);
        }
        CHECK(CM_Get_Device_ID_ListA(NULL, bufA, 1, 0) == CR_BUFFER_SMALL);
        CHECK(CM_Get_Device_ID_ListA(NULL, bufA, 0, 0) == CR_INVALID_POINTER);
        CHECK(CM_Get_Device_ID_ListA(NULL, NULL, szA, 0) == CR_INVALID_POINTER);
        CHECK(CM_Get_Device_ID_List_ExA(NULL, bufA, szA, 0, bogus) == CR_ACCESS_DENIED);
        CHECK(CM_Get_Device_ID_List_ExW(NULL, bufW, szW, 0, bogus) == CR_ACCESS_DENIED);
        free(bufA); free(bufW);
    }

    /* ---- CM_Enumerate_Classes(_Ex), CM_Enumerate_Enumerators(_Ex)A/W ---- */
    {
        GUID g;
        ULONG idx = 0;
        while (CM_Enumerate_Classes_Ex(idx, &g, CM_ENUMERATE_CLASSES_INSTALLER, NULL) == CR_SUCCESS) idx++;
        CHECK(idx >= 8);
        CHECK(CM_Enumerate_Classes_Ex(0, &g, CM_ENUMERATE_CLASSES_INSTALLER, bogus) == CR_ACCESS_DENIED);
        CHECK(CM_Enumerate_Classes_Ex(0, &g, CM_ENUMERATE_CLASSES_INTERFACE, NULL) == CR_SUCCESS);
        CHECK(CM_Enumerate_Classes(0, &g, 0x80) == CR_INVALID_FLAG);

        char eb[64]; WCHAR ebw[64];
        ULONG el = sizeof eb, elw = 64;
        CHECK(CM_Enumerate_EnumeratorsA(0, eb, &el, 0) == CR_SUCCESS && el == strlen(eb) + 1);
        CHECK(CM_Enumerate_EnumeratorsW(0, ebw, &elw, 0) == CR_SUCCESS && elw == (ULONG)lstrlenW(ebw) + 1);
        el = 1;
        CHECK(CM_Enumerate_Enumerators_ExA(0, eb, &el, 0, NULL) == CR_BUFFER_SMALL && el > 1);
        el = 0;
        CHECK(CM_Enumerate_EnumeratorsA(0, eb, &el, 0) == CR_INVALID_DATA);
        el = sizeof eb;
        CHECK(CM_Enumerate_Enumerators_ExA(0, eb, &el, 0, bogus) == CR_ACCESS_DENIED);
        CHECK(CM_Enumerate_Enumerators_ExW(9999, ebw, &elw, 0, NULL) == CR_NO_SUCH_VALUE);
        /* Looped CM_Enumerate_EnumeratorsW must produce a consistent, duplicate-free list across cached scans */
        {
            WCHAR first_pass[16][64], second_pass[16][64];
            ULONG n1 = 0, n2 = 0;
            for (; n1 < 16; n1++) {
                ULONG l = 64;
                CONFIGRET cr = CM_Enumerate_EnumeratorsW(n1, first_pass[n1], &l, 0);
                if (cr == CR_NO_SUCH_VALUE) break;
                CHECK(cr == CR_SUCCESS && l == (ULONG)lstrlenW(first_pass[n1]) + 1);
                for (ULONG j = 0; j < n1; j++) CHECK(_wcsicmp(first_pass[j], first_pass[n1]) != 0);
            }
            for (; n2 < 16; n2++) {
                ULONG l = 64;
                CONFIGRET cr = CM_Enumerate_EnumeratorsW(n2, second_pass[n2], &l, 0);
                if (cr == CR_NO_SUCH_VALUE) break;
                CHECK(cr == CR_SUCCESS && l == (ULONG)lstrlenW(second_pass[n2]) + 1);
            }
            CHECK(n1 >= 1 && n1 == n2);
            for (ULONG j = 0; j < n1 && j < n2; j++) CHECK(wcscmp(first_pass[j], second_pass[j]) == 0);
        }
    }

    /* ---- CM_Get_Class_Key_Name(_Ex)A/W, CM_Open_Class_Key(_Ex)A/W ---- */
    {
        char kn[48]; WCHAR knw[48];
        ULONG l = 10;
        CHECK(CM_Get_Class_Key_NameA((GUID *)&g_hid, kn, &l, 0) == CR_BUFFER_SMALL && l == 39);
        l = sizeof kn;
        CHECK(CM_Get_Class_Key_NameA((GUID *)&g_hid, kn, &l, 0) == CR_SUCCESS && l == 39 && !_stricmp(kn, "{745A17A0-74D3-11D0-B6FE-00A0C90F57DA}"));
        l = 48;
        CHECK(CM_Get_Class_Key_Name_ExW((GUID *)&g_hid, knw, &l, 0, NULL) == CR_SUCCESS && l == 39);
        CHECK(CM_Get_Class_Key_Name_ExA((GUID *)&g_hid, kn, &l, 0, bogus) == CR_ACCESS_DENIED);

        HKEY k = NULL;
        /* M5: OpenExisting works on fresh prefix for built-in classes and root Class key */
        CHECK(CM_Open_Class_KeyW(NULL, NULL, KEY_READ, RegDisposition_OpenExisting, &k, CM_OPEN_CLASS_KEY_INSTALLER) == CR_SUCCESS && k);
        if (k) { RegCloseKey(k); k = NULL; }
        CHECK(CM_Open_Class_KeyW((GUID *)&g_hid, NULL, KEY_READ, RegDisposition_OpenExisting, &k, CM_OPEN_CLASS_KEY_INSTALLER) == CR_SUCCESS && k);
        if (k) { RegCloseKey(k); k = NULL; }
        CHECK(CM_Open_Class_KeyW((GUID *)&g_bad, NULL, KEY_READ, RegDisposition_OpenExisting, &k, CM_OPEN_CLASS_KEY_INSTALLER) == CR_NO_SUCH_REGISTRY_KEY && !k);
        /* H3: pszClassName never appends subkeys and rejects path injection */
        CHECK(CM_Open_Class_KeyW((GUID *)&g_hid, L"..\\..\\evil", KEY_READ, RegDisposition_OpenExisting, &k, CM_OPEN_CLASS_KEY_INSTALLER) == CR_INVALID_DATA && !k);
        CHECK(CM_Open_Class_KeyW((GUID *)&g_hid, L"sub\\key", KEY_READ, RegDisposition_OpenExisting, &k, CM_OPEN_CLASS_KEY_INSTALLER) == CR_INVALID_DATA && !k);
        CHECK(CM_Open_Class_KeyW(NULL, L"HIDClass", KEY_READ, RegDisposition_OpenExisting, &k, CM_OPEN_CLASS_KEY_INSTALLER) == CR_INVALID_DATA && !k);
        CHECK(CM_Open_Class_KeyW((GUID *)&g_hid, L"HIDClass", KEY_READ, RegDisposition_OpenExisting, &k, CM_OPEN_CLASS_KEY_INSTALLER) == CR_SUCCESS && k);
        if (k) { RegCloseKey(k); k = NULL; }
        {
            HKEY rootk = SetupDiOpenClassRegKeyExW(NULL, KEY_READ, DIOCR_INSTALLER, NULL, NULL);
            CHECK(rootk != INVALID_HANDLE_VALUE);
            if (rootk != INVALID_HANDLE_VALUE) RegCloseKey(rootk);
        }
        CHECK(CM_Open_Class_KeyA((GUID *)&g_hid, NULL, KEY_READ, RegDisposition_OpenAlways, &k, CM_OPEN_CLASS_KEY_INSTALLER) == CR_SUCCESS && k);
        if (k) RegCloseKey(k);
        CHECK(CM_Open_Class_KeyW((GUID *)&g_hid, NULL, KEY_READ, RegDisposition_OpenAlways, &k, CM_OPEN_CLASS_KEY_INSTALLER) == CR_SUCCESS && k);
        if (k) RegCloseKey(k);
        CHECK(CM_Open_Class_Key_ExA((GUID *)&g_hid, NULL, KEY_READ, RegDisposition_OpenAlways, &k, 0, bogus) == CR_ACCESS_DENIED && !k);
    }

    /* ---- CM_Get/Set_Class_Registry_PropertyA/W & CM_Get_Class_Property_Keys(_Ex) ---- */
    {
        DWORD excl = 1, got = 0, rtype = 0;
        ULONG sz = sizeof got;
        CHECK(CM_Set_Class_Registry_PropertyA((GUID *)&g_hid, CM_CRP_EXCLUSIVE, &excl, sizeof excl, 0, NULL) == CR_SUCCESS);
        CHECK(CM_Get_Class_Registry_PropertyA((GUID *)&g_hid, CM_CRP_EXCLUSIVE, &rtype, &got, &sz, 0, NULL) == CR_SUCCESS && rtype == REG_DWORD && got == 1 && sz == 4);
        sz = sizeof got; got = 0;
        CHECK(CM_Get_Class_Registry_PropertyW((GUID *)&g_hid, CM_CRP_EXCLUSIVE, &rtype, &got, &sz, 0, NULL) == CR_SUCCESS && got == 1);
        /* L3: Exclusive class property returns DEVPROP_TYPE_BOOLEAN (1 byte: 0xFF) via DEVPKEY */
        static const DEVPROPKEY k_cls_excl = { { 0x4321918b, 0xf69e, 0x470d, { 0xa5, 0xde, 0x4d, 0x88, 0xc7, 0x5a, 0xd2, 0x4b } }, 28 };
        CONFIGRET (WINAPI *pClsPropEx0)(const GUID *, const DEVPROPKEY *, DEVPROPTYPE *, BYTE *, ULONG *, ULONG, HMACHINE) = (void *)GetProcAddress(cm, "CM_Get_Class_Property_ExW");
        if (pClsPropEx0) {
            DEVPROPTYPE pt = 0; BYTE bv = 0; ULONG bsz = sizeof bv;
            CHECK(pClsPropEx0(&g_hid, &k_cls_excl, &pt, &bv, &bsz, 0, NULL) == CR_SUCCESS && pt == DEVPROP_TYPE_BOOLEAN && bsz == 1 && bv == 0xFF);
            /* M3: buf == NULL && size > 0 -> CR_INVALID_POINTER */
            bsz = 4;
            CHECK(pClsPropEx0(&g_hid, &k_cls_excl, &pt, NULL, &bsz, 0, NULL) == CR_INVALID_POINTER);
        }
        /* M3: buf == NULL && len > 0 -> CR_INVALID_POINTER */
        sz = 4;
        CHECK(CM_Get_Class_Registry_PropertyA((GUID *)&g_hid, CM_CRP_EXCLUSIVE, &rtype, NULL, &sz, 0, NULL) == CR_INVALID_POINTER);
        /* H5: REG_MULTI_SZ class registry property round-trip with embedded NULs */
        {
            const char msz[] = "fltA\0fltB\0";
            char mbuf[64]; ULONG msz_len = sizeof mbuf;
            CHECK(CM_Set_Class_Registry_PropertyA((GUID *)&g_hid, CM_CRP_UPPERFILTERS, msz, sizeof msz, 0, NULL) == CR_SUCCESS);
            CHECK(CM_Get_Class_Registry_PropertyA((GUID *)&g_hid, CM_CRP_UPPERFILTERS, &rtype, mbuf, &msz_len, 0, NULL) == CR_SUCCESS &&
                  rtype == REG_MULTI_SZ && msz_len == sizeof msz && !memcmp(mbuf, msz, sizeof msz));
            CHECK(CM_Set_Class_Registry_PropertyW((GUID *)&g_hid, CM_CRP_UPPERFILTERS, NULL, 0, 0, NULL) == CR_SUCCESS);
        }
        CHECK(CM_Set_Class_Registry_PropertyW((GUID *)&g_hid, CM_CRP_EXCLUSIVE, NULL, 0, 0, NULL) == CR_SUCCESS);
        sz = sizeof got;
        CHECK(CM_Get_Class_Registry_PropertyA((GUID *)&g_hid, CM_CRP_EXCLUSIVE, &rtype, &got, &sz, 0, NULL) == CR_NO_SUCH_VALUE);
        CHECK(CM_Set_Class_Registry_PropertyA((GUID *)&g_hid, CM_CRP_EXCLUSIVE, &excl, sizeof excl, 0, bogus) == CR_ACCESS_DENIED);

        CONFIGRET (WINAPI *pClsKeys)(const GUID *, DEVPROPKEY *, ULONG *, ULONG) = (void *)GetProcAddress(cm, "CM_Get_Class_Property_Keys");
        CONFIGRET (WINAPI *pClsKeysEx)(const GUID *, DEVPROPKEY *, ULONG *, ULONG, HMACHINE) = (void *)GetProcAddress(cm, "CM_Get_Class_Property_Keys_Ex");
        CONFIGRET (WINAPI *pClsPropEx)(const GUID *, const DEVPROPKEY *, DEVPROPTYPE *, BYTE *, ULONG *, ULONG, HMACHINE) = (void *)GetProcAddress(cm, "CM_Get_Class_Property_ExW");
        CHECK(pClsKeys && pClsKeysEx && pClsPropEx);
        if (pClsKeys && pClsKeysEx && pClsPropEx) {
            ULONG cnt = 0;
            CHECK(pClsKeys(&g_hid, NULL, &cnt, 0) == CR_BUFFER_SMALL && cnt >= 3);
            DEVPROPKEY ks[16]; ULONG cap = 16;
            CHECK(pClsKeysEx(&g_hid, ks, &cap, 0, NULL) == CR_SUCCESS && cap == cnt);
            CHECK(pClsKeysEx(&g_hid, ks, &cap, 0, bogus) == CR_ACCESS_DENIED);
            CHECK(pClsKeys(&g_bad, ks, &cap, 0) == CR_NO_SUCH_REGISTRY_KEY);
            DEVPROPTYPE pt = 0; WCHAR nb[64]; ULONG nsz = sizeof nb;
            CHECK(pClsPropEx(&g_hid, &k_class_short, &pt, (BYTE *)nb, &nsz, 0, NULL) == CR_SUCCESS && !lstrcmpW(nb, L"HIDClass"));
            CHECK(pClsPropEx(&g_hid, &k_class_short, &pt, (BYTE *)nb, &nsz, 0, bogus) == CR_ACCESS_DENIED);
        }
    }

    /* ---- CM_Create_DevNodeA/W & _Ex, CM_Open_DevNode_Key(_Ex), CM_Set/Get_DevNode_Registry_Property_Ex,
     *      CM_Get_DevNode_Property_Keys(_Ex), CM_Reenumerate_DevNode(_Ex) ---- */
    {
        DEVINST root = 0, dn = 0, dn2 = 0, parent = 0;
        ULONG st = 0, prob = 0, idlen = 0;
        char idbuf[128];
        CHECK(CM_Locate_DevNode_ExA(&root, NULL, 0, NULL) == CR_SUCCESS && root);
        CHECK(CM_Locate_DevNode_ExA(&dn, NULL, 0, bogus) == CR_ACCESS_DENIED);
        CHECK(CM_Create_DevNodeA(&dn, "ROOT\\TITANIA_CM_TEST\\0001", root, 0) == CR_SUCCESS && dn);
        CHECK(CM_Create_DevNodeA(&dn2, "ROOT\\TITANIA_CM_TEST\\0001", root, 0) == CR_ALREADY_SUCH_DEVNODE);
        /* H3: strict device instance ID validation rejects path injection / extra backslashes / control chars */
        CHECK(CM_Create_DevNodeA(&dn2, "ROOT\\..\\0001", root, 0) == CR_INVALID_DEVICE_ID);
        CHECK(CM_Create_DevNodeA(&dn2, "ROOT\\A\\B\\C", root, 0) == CR_INVALID_DEVICE_ID);
        CHECK(CM_Create_DevNodeA(&dn2, "ROOT\\BAD,ID\\0001", root, 0) == CR_INVALID_DEVICE_ID);
        CHECK(CM_Create_DevNodeA(&dn2, "ROOT\\BAD\x01\\0001", root, 0) == CR_INVALID_DEVICE_ID);
        CHECK(CM_Create_DevNodeA(&dn2, "ROOT\\\\0001", root, 0) == CR_INVALID_DEVICE_ID);
        CHECK(CM_Create_DevNodeA(&dn2, "..\\EVIL", root, CM_CREATE_DEVNODE_GENERATE_ID) == CR_INVALID_DEVICE_ID);
        CHECK(CM_Create_DevNode_ExW(&dn2, L"TITANIA_GEN", root, CM_CREATE_DEVNODE_GENERATE_ID, NULL) == CR_SUCCESS && dn2);
        CHECK(CM_Create_DevNode_ExA(&dn2, "ROOT\\BAD\\1", root, 0, bogus) == CR_ACCESS_DENIED);
        /* M1: phantom devnode + FILTER_PRESENT + DONOTGENERATE + FILTER_ENUMERATOR NULL/empty/nonexistent */
        {
            DEVINST dn_ph = 0;
            CHECK(CM_Create_DevNodeA(&dn_ph, "ROOT\\TITANIA_PHANTOM\\0001", root, CM_CREATE_DEVNODE_PHANTOM) == CR_SUCCESS && dn_ph);
            ULONG sz_all = 0, sz_pres = 0, sz_dng = 0, sz_none = 0;
            CHECK(CM_Get_Device_ID_List_SizeA(&sz_all, "ROOT", CM_GETIDLIST_FILTER_ENUMERATOR) == CR_SUCCESS);
            CHECK(CM_Get_Device_ID_List_SizeA(&sz_pres, "ROOT", CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT) == CR_SUCCESS);
            CHECK(sz_all > sz_pres);
            CHECK(CM_Get_Device_ID_List_SizeA(&sz_dng, "ROOT", CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT | CM_GETIDLIST_DONOTGENERATE) == CR_SUCCESS && sz_dng == sz_pres);
            CHECK(CM_Get_Device_ID_List_SizeA(&sz_none, NULL, CM_GETIDLIST_FILTER_ENUMERATOR) == CR_INVALID_POINTER);
            CHECK(CM_Get_Device_ID_List_SizeA(&sz_none, "", CM_GETIDLIST_FILTER_ENUMERATOR) == CR_NO_SUCH_VALUE);
            CHECK(CM_Get_Device_ID_List_SizeA(&sz_none, "NO_SUCH_ENUM_TITANIA", CM_GETIDLIST_FILTER_ENUMERATOR) == CR_SUCCESS && sz_none == 1);
            char *la = calloc(sz_all + 2, 1), *lp = calloc(sz_pres + 2, 1);
            CHECK(CM_Get_Device_ID_ListA("ROOT", la, sz_all, CM_GETIDLIST_FILTER_ENUMERATOR) == CR_SUCCESS);
            CHECK(CM_Get_Device_ID_ListA("ROOT", lp, sz_pres, CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT | CM_GETIDLIST_DONOTGENERATE) == CR_SUCCESS);
            int in_all = 0, in_pres = 0;
            for (const char *p = la; *p; p += strlen(p) + 1) if (!_stricmp(p, "ROOT\\TITANIA_PHANTOM\\0001")) in_all = 1;
            for (const char *p = lp; *p; p += strlen(p) + 1) if (!_stricmp(p, "ROOT\\TITANIA_PHANTOM\\0001")) in_pres = 1;
            CHECK(in_all && !in_pres);
            free(la); free(lp);
            /* FILTER_CLASS & FILTER_SERVICE */
            ULONG sz_cls = 0, sz_svc = 0;
            CHECK(CM_Get_Device_ID_List_SizeA(&sz_cls, "{4d36e97d-e325-11ce-bfc1-08002be10318}", CM_GETIDLIST_FILTER_CLASS) == CR_SUCCESS && sz_cls > 2);
            CHECK(CM_Get_Device_ID_List_SizeA(&sz_svc, "NO_SUCH_SVC_TITANIA", CM_GETIDLIST_FILTER_SERVICE) == CR_SUCCESS && sz_svc == 1);
        }
        CHECK(CM_Get_Parent_Ex(&parent, dn, 0, NULL) == CR_SUCCESS && parent == root);
        CHECK(CM_Get_Device_ID_Size_Ex(&idlen, dn, 0, NULL) == CR_SUCCESS && idlen == strlen("ROOT\\TITANIA_CM_TEST\\0001"));
        CHECK(CM_Get_Device_ID_ExA(dn, idbuf, sizeof idbuf, 0, NULL) == CR_SUCCESS && !strcmp(idbuf, "ROOT\\TITANIA_CM_TEST\\0001"));
        CHECK(CM_Get_Device_ID_ExA(dn, idbuf, sizeof idbuf, 0, bogus) == CR_ACCESS_DENIED);
        CHECK(CM_Get_DevNode_Status_Ex(&st, &prob, dn, 0, NULL) == CR_SUCCESS && st != 0 && prob == 0);
        CHECK(CM_Get_DevNode_Status_Ex(&st, &prob, dn, 0, bogus) == CR_ACCESS_DENIED);
        CHECK(CM_Reenumerate_DevNode(root, 0) == CR_SUCCESS);
        CHECK(CM_Reenumerate_DevNode_Ex(root, 0, bogus) == CR_ACCESS_DENIED);
        CHECK(CM_Reenumerate_DevNode(0x999999, 0) == CR_INVALID_DEVNODE);

        HKEY dk = NULL;
        CHECK(CM_Open_DevNode_Key(dn, KEY_ALL_ACCESS, 0, RegDisposition_OpenAlways, &dk, CM_REGISTRY_HARDWARE) == CR_SUCCESS && dk);
        if (dk) RegCloseKey(dk);
        CHECK(CM_Open_DevNode_Key_Ex(dn, KEY_READ, 0, RegDisposition_OpenExisting, &dk, CM_REGISTRY_HARDWARE, NULL) == CR_SUCCESS && dk);
        if (dk) RegCloseKey(dk);
        CHECK(CM_Open_DevNode_Key_Ex(dn, KEY_READ, 0, RegDisposition_OpenExisting, &dk, CM_REGISTRY_HARDWARE, bogus) == CR_ACCESS_DENIED);

        /* CM_Set/Get_DevNode_Registry_Property_Ex */
        {
            const char *fn = "CM Test Node";
            ULONG rt = 0, blen = sizeof idbuf;
            CHECK(CM_Set_DevNode_Registry_Property_ExA(dn, CM_DRP_FRIENDLYNAME, fn, (ULONG)strlen(fn) + 1, 0, NULL) == CR_SUCCESS);
            CHECK(CM_Get_DevNode_Registry_Property_ExA(dn, CM_DRP_FRIENDLYNAME, &rt, idbuf, &blen, 0, NULL) == CR_SUCCESS && rt == REG_SZ && !strcmp(idbuf, fn));
            /* M3: buf == NULL && len > 0 -> CR_INVALID_POINTER */
            blen = 16;
            CHECK(CM_Get_DevNode_Registry_Property_ExA(dn, CM_DRP_FRIENDLYNAME, &rt, NULL, &blen, 0, NULL) == CR_INVALID_POINTER);
            /* H5: REG_MULTI_SZ round-trip (embedded NULs preserved) & huge size rejection */
            const char msz[] = "up1\0up2\0";
            char mbuf[64]; ULONG mlen = sizeof mbuf;
            CHECK(CM_Set_DevNode_Registry_Property_ExA(dn, CM_DRP_UPPERFILTERS, msz, sizeof msz, 0, NULL) == CR_SUCCESS);
            CHECK(CM_Get_DevNode_Registry_Property_ExA(dn, CM_DRP_UPPERFILTERS, &rt, mbuf, &mlen, 0, NULL) == CR_SUCCESS &&
                  rt == REG_MULTI_SZ && mlen == sizeof msz && !memcmp(mbuf, msz, sizeof msz));
            CHECK(CM_Set_DevNode_Registry_Property_ExA(dn, CM_DRP_FRIENDLYNAME, fn, 0x80000001u, 0, NULL) == CR_NO_SUCH_VALUE);
            CHECK(CM_Set_DevNode_Registry_Property_ExA(dn, CM_DRP_UPPERFILTERS, NULL, 0, 0, NULL) == CR_SUCCESS);
            CHECK(CM_Set_DevNode_Registry_Property_ExA(dn, CM_DRP_FRIENDLYNAME, NULL, 0, 0, NULL) == CR_SUCCESS);
            blen = sizeof idbuf;
            CHECK(CM_Get_DevNode_Registry_Property_ExA(dn, CM_DRP_FRIENDLYNAME, &rt, idbuf, &blen, 0, NULL) == CR_NO_SUCH_VALUE);
            CHECK(CM_Set_DevNode_Registry_Property_ExA(dn, CM_DRP_FRIENDLYNAME, fn, 5, 0, bogus) == CR_ACCESS_DENIED);
        }

        /* CM_Get_DevNode_Property_Keys(_Ex) */
        {
            CONFIGRET (WINAPI *pDnKeys)(DEVINST, DEVPROPKEY *, ULONG *, ULONG) = (void *)GetProcAddress(cm, "CM_Get_DevNode_Property_Keys");
            CONFIGRET (WINAPI *pDnKeysEx)(DEVINST, DEVPROPKEY *, ULONG *, ULONG, HMACHINE) = (void *)GetProcAddress(cm, "CM_Get_DevNode_Property_Keys_Ex");
            CHECK(pDnKeys && pDnKeysEx);
            if (pDnKeys && pDnKeysEx) {
                ULONG cnt = 0;
                CHECK(pDnKeys(dn, NULL, &cnt, 0) == CR_BUFFER_SMALL && cnt >= 3);
                DEVPROPKEY ks[32]; ULONG cap = 32;
                CHECK(pDnKeysEx(dn, ks, &cap, 0, NULL) == CR_SUCCESS && cap == cnt);
                CHECK(pDnKeysEx(dn, ks, &cap, 0, bogus) == CR_ACCESS_DENIED);
            }
        }
    }

    /* ---- SetupDiBuildClassInfoList(ExA/W), ClassGuidsFromNameEx, ClassNameFromGuidEx, GetClassDescription(Ex) ---- */
    {
        DWORD cnt = 0;
        GUID gl[32];
        CHECK(!SetupDiBuildClassInfoList(0, NULL, 0, &cnt) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cnt >= 8);
        CHECK(SetupDiBuildClassInfoList(0, gl, 32, &cnt) && cnt >= 8);
        CHECK(SetupDiBuildClassInfoListExA(0, gl, 32, &cnt, NULL, NULL));
        CHECK(!SetupDiBuildClassInfoListExW(0, gl, 32, &cnt, L"\\\\other", NULL) && GetLastError() == ERROR_INVALID_MACHINENAME);

        GUID one[2]; DWORD got = 0;
        CHECK(SetupDiClassGuidsFromNameExA("HIDClass", one, 2, &got, NULL, NULL) && got == 1 && !memcmp(&one[0], &g_hid, sizeof g_hid));
        /* M3: out == NULL && size > 0 fails instead of returning TRUE; req == NULL -> ERROR_INVALID_PARAMETER */
        CHECK(!SetupDiClassGuidsFromNameExA("HIDClass", NULL, 10, &got, NULL, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER);
        CHECK(!SetupDiClassGuidsFromNameExA("HIDClass", one, 2, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(!SetupDiClassGuidsFromNameExA("HIDClass", NULL, 0, &got, NULL, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && got == 1);
        CHECK(!SetupDiClassGuidsFromNameExW(L"HIDClass", one, 2, &got, L"\\\\other", NULL) && GetLastError() == ERROR_INVALID_MACHINENAME);
        char sbuf[128]; WCHAR wbuf[128];
        CHECK(SetupDiClassNameFromGuidExA(&g_hid, sbuf, sizeof sbuf, &got, NULL, NULL) && !strcmp(sbuf, "HIDClass"));
        CHECK(!SetupDiClassNameFromGuidExW(&g_bad, wbuf, 128, &got, NULL, NULL) && GetLastError() == ERROR_INVALID_CLASS);
        CHECK(SetupDiGetClassDescriptionA(&g_hid, sbuf, sizeof sbuf, &got) && !strcmp(sbuf, "Human Interface Devices"));
        CHECK(SetupDiGetClassDescriptionExW(&g_hid, wbuf, 128, &got, NULL, NULL) && !lstrcmpW(wbuf, L"Human Interface Devices"));
        CHECK(!SetupDiGetClassDescriptionExA(&g_hid, sbuf, 4, &got, NULL, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && got == strlen("Human Interface Devices") + 1);
        CHECK(!SetupDiGetClassDescriptionExA(&g_hid, sbuf, sizeof sbuf, &got, "\\\\other", NULL) && GetLastError() == ERROR_INVALID_MACHINENAME);
    }

    /* ---- SetupDiCreateDeviceInfoListExA, GetDeviceInfoListClass/DetailA/W, CreateDeviceInfo/Interface/Alias/RegKey ---- */
    {
        HDEVINFO set = SetupDiCreateDeviceInfoListExA(&g_sys, NULL, NULL, NULL);
        CHECK(set != INVALID_HANDLE_VALUE);
        CHECK(SetupDiCreateDeviceInfoListExA(&g_sys, NULL, "\\\\other", NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_MACHINENAME);
        CHECK(SetupDiCreateDeviceInfoListExA(&g_sys, NULL, "\\\\", NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_MACHINENAME);

        /* M4: unregistered SetupDiCreateDeviceInfo stays private to its HDEVINFO until SetupDiRegisterDeviceInfo */
        {
            SP_DEVINFO_DATA di_priv = { sizeof di_priv };
            DEVINST dn_priv = 0;
            CHECK(SetupDiCreateDeviceInfoA(set, "ROOT\\TITANIA_PRIV\\0000", &g_sys, "Private Node", NULL, 0, &di_priv));
            CHECK(CM_Locate_DevNodeA(&dn_priv, "ROOT\\TITANIA_PRIV\\0000", 0) == CR_NO_SUCH_DEVNODE);
            HDEVINFO other = SetupDiCreateDeviceInfoList(NULL, NULL);
            SP_DEVINFO_DATA di_o = { sizeof di_o };
            CHECK(!SetupDiOpenDeviceInfoA(other, "ROOT\\TITANIA_PRIV\\0000", NULL, 0, &di_o) && GetLastError() == ERROR_NO_SUCH_DEVINST);
            CHECK(SetupDiRegisterDeviceInfo(set, &di_priv, 0, NULL, NULL, NULL));
            CHECK(CM_Locate_DevNodeA(&dn_priv, "ROOT\\TITANIA_PRIV\\0000", 0) == CR_SUCCESS && dn_priv != 0);
            CHECK(SetupDiOpenDeviceInfoA(other, "ROOT\\TITANIA_PRIV\\0000", NULL, 0, &di_o));
            SetupDiDestroyDeviceInfoList(other);
            CHECK(SetupDiDeleteDeviceInfo(set, &di_priv));
        }
        /* H3: reject invalid devinst IDs in SetupDiCreateDeviceInfo */
        {
            SP_DEVINFO_DATA di_bad = { sizeof di_bad };
            CHECK(!SetupDiCreateDeviceInfoA(set, "ROOT\\..\\0000", &g_sys, NULL, NULL, 0, &di_bad) && GetLastError() == ERROR_INVALID_DEVINST_NAME);
            CHECK(!SetupDiCreateDeviceInfoA(set, "ROOT\\A\\B\\C", &g_sys, NULL, NULL, 0, &di_bad) && GetLastError() == ERROR_INVALID_DEVINST_NAME);
            CHECK(!SetupDiCreateDeviceInfoA(set, "BAD\\GEN", &g_sys, NULL, NULL, DICD_GENERATE_ID, &di_bad) && GetLastError() == ERROR_INVALID_DEVINST_NAME);
        }

        GUID cls = { 0 };
        CHECK(SetupDiGetDeviceInfoListClass(set, &cls) && !memcmp(&cls, &g_sys, sizeof g_sys));
        HDEVINFO nocls = SetupDiCreateDeviceInfoList(NULL, NULL);
        CHECK(!SetupDiGetDeviceInfoListClass(nocls, &cls) && GetLastError() == ERROR_NO_ASSOCIATED_CLASS);
        SetupDiDestroyDeviceInfoList(nocls);

        SP_DEVINFO_LIST_DETAIL_DATA_A da = { sizeof da };
        SP_DEVINFO_LIST_DETAIL_DATA_W dw = { sizeof dw };
        CHECK(SetupDiGetDeviceInfoListDetailA(set, &da) && !memcmp(&da.ClassGuid, &g_sys, sizeof g_sys) && da.RemoteMachineHandle == NULL && da.RemoteMachineName[0] == 0);
        CHECK(SetupDiGetDeviceInfoListDetailW(set, &dw) && !memcmp(&dw.ClassGuid, &g_sys, sizeof g_sys) && dw.RemoteMachineName[0] == 0);
        da.cbSize = 4;
        CHECK(!SetupDiGetDeviceInfoListDetailA(set, &da) && GetLastError() == ERROR_INVALID_USER_BUFFER);

        SP_DEVINFO_DATA di = { sizeof di };
        CHECK(SetupDiCreateDeviceInfoA(set, "TITANIA_SA_DEV", &g_sys, "Titania Synthetic Device", NULL, DICD_GENERATE_ID, &di));
        CHECK(SetupDiRegisterDeviceInfo(set, &di, 0, NULL, NULL, NULL));

        /* H1, H5, L3, M3: SPDRP_UI_NUMBER_DESC_FORMAT (0x1D), SPDRP_REMOVAL_POLICY_OVERRIDE (0x21),
         * read-only DEVICE_POWER_DATA (0x1E) / INSTALL_STATE (0x22), buf!=NULL&&size==0 non-delete, odd wide len,
         * DEVPROP_TYPE_BOOLEAN for Exclusive & SECURITY_DESCRIPTOR_STRING for SecuritySDS */
        {
            DWORD rt = 0, req = 0;
            char sb[64]; WCHAR wb[64];
            CHECK(SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_UI_NUMBER_DESC_FORMAT, (const BYTE *)"Slot %u", 8));
            CHECK(SetupDiGetDeviceRegistryPropertyW(set, &di, SPDRP_UI_NUMBER_DESC_FORMAT, &rt, (BYTE *)wb, sizeof wb, &req) && rt == REG_SZ && !lstrcmpW(wb, L"Slot %u"));
            static const DEVPROPKEY k_uidf = { { 0xa45c254e, 0xdf1c, 0x4efd, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 31 };
            static const DEVPROPKEY k_excl = { { 0xa45c254e, 0xdf1c, 0x4efd, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 28 };
            static const DEVPROPKEY k_sds  = { { 0xa45c254e, 0xdf1c, 0x4efd, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 26 };
            BOOL (WINAPI *pGetDevProp)(HDEVINFO, PSP_DEVINFO_DATA, const DEVPROPKEY *, DEVPROPTYPE *, PBYTE, DWORD, PDWORD, DWORD) =
                (void *)GetProcAddress(sa, "SetupDiGetDevicePropertyW");
            if (pGetDevProp) {
                DEVPROPTYPE pt = 0;
                CHECK(pGetDevProp(set, &di, &k_uidf, &pt, (BYTE *)wb, sizeof wb, &req, 0) && pt == DEVPROP_TYPE_STRING && !lstrcmpW(wb, L"Slot %u"));
                DWORD ex = 1;
                CHECK(SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_EXCLUSIVE, (const BYTE *)&ex, 4));
                BYTE bv = 0;
                CHECK(pGetDevProp(set, &di, &k_excl, &pt, &bv, 1, &req, 0) && pt == DEVPROP_TYPE_BOOLEAN && req == 1 && bv == 0xFF);
                CHECK(SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_SECURITY_SDS, (const BYTE *)"D:P(A;;GA;;;SY)", 16));
                CHECK(pGetDevProp(set, &di, &k_sds, &pt, (BYTE *)wb, sizeof wb, &req, 0) && pt == DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING);
                CHECK(SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_EXCLUSIVE, NULL, 0));
                CHECK(SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_SECURITY_SDS, NULL, 0));
            }
            DWORD rpo = 3, rpo_out = 0;
            CHECK(SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_REMOVAL_POLICY_OVERRIDE, (const BYTE *)&rpo, 4));
            CHECK(SetupDiGetDeviceRegistryPropertyA(set, &di, SPDRP_REMOVAL_POLICY_OVERRIDE, &rt, (BYTE *)&rpo_out, 4, &req) && rt == REG_DWORD && rpo_out == 3);
            CHECK(SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_REMOVAL_POLICY_OVERRIDE, NULL, 0));
            CHECK(!SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_DEVICE_POWER_DATA, (const BYTE *)&rpo, 4) && GetLastError() == ERROR_INVALID_REG_PROPERTY);
            CHECK(!SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_INSTALL_STATE, (const BYTE *)&rpo, 4) && GetLastError() == ERROR_INVALID_REG_PROPERTY);
            /* H5: buf != NULL && size == 0 does NOT delete the value; odd W length rejected; unterminated string normalized */
            CHECK(SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_FRIENDLYNAME, (const BYTE *)"KeepMe", 6)); /* unterminated */
            CHECK(SetupDiGetDeviceRegistryPropertyA(set, &di, SPDRP_FRIENDLYNAME, &rt, (BYTE *)sb, sizeof sb, &req) && !strcmp(sb, "KeepMe"));
            CHECK(SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_FRIENDLYNAME, (const BYTE *)"", 0));
            CHECK(SetupDiGetDeviceRegistryPropertyA(set, &di, SPDRP_FRIENDLYNAME, &rt, (BYTE *)sb, sizeof sb, &req) && sb[0] == 0);
            CHECK(!SetupDiSetDeviceRegistryPropertyW(set, &di, SPDRP_FRIENDLYNAME, (const BYTE *)L"ab", 3) && GetLastError() == ERROR_INVALID_DATA);
            CHECK(!SetupDiGetDeviceRegistryPropertyA(set, &di, SPDRP_FRIENDLYNAME, &rt, NULL, 16, &req) && GetLastError() == ERROR_INVALID_USER_BUFFER);
            CHECK(SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_SECURITY, (const BYTE *)"", 0));
            CHECK(SetupDiGetDeviceRegistryPropertyA(set, &di, SPDRP_SECURITY, &rt, (BYTE *)sb, sizeof sb, &req) && rt == REG_BINARY && req == 0);
            CHECK(SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_SECURITY, NULL, 0));
            CHECK(SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_FRIENDLYNAME, NULL, 0));
            CHECK(SetupDiSetDeviceRegistryPropertyA(set, &di, SPDRP_UI_NUMBER_DESC_FORMAT, NULL, 0));
        }

        /* Device property keys */
        {
            BOOL (WINAPI *pDevKeys)(HDEVINFO, PSP_DEVINFO_DATA, DEVPROPKEY *, DWORD, DWORD *, DWORD) = (void *)GetProcAddress(sa, "SetupDiGetDevicePropertyKeys");
            CHECK(pDevKeys != NULL);
            if (pDevKeys) {
                DWORD req = 0; DEVPROPKEY ks[32];
                CHECK(!pDevKeys(set, &di, NULL, 0, &req, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && req >= 3);
                CHECK(pDevKeys(set, &di, ks, 32, &req, 0) && req >= 3);
            }
        }

        /* Create two device interfaces on the same device & test alias + CM_Get_Device_Interface_Alias + RegKey + Keys */
        SP_DEVICE_INTERFACE_DATA if1 = { sizeof if1 }, if2 = { sizeof if2 }, alias = { sizeof alias }, ifref = { sizeof ifref };
        CHECK(SetupDiCreateDeviceInterfaceA(set, &di, &g_if1, NULL, 0, &if1));
        CHECK(SetupDiCreateDeviceInterfaceA(set, &di, &g_if2, NULL, 0, &if2));
        /* H3: invalid ReferenceString rejected; valid non-empty ReferenceString uses #ref subkey */
        CHECK(!SetupDiCreateDeviceInterfaceA(set, &di, &g_if1, "bad\\ref", 0, &ifref) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(!SetupDiCreateDeviceInterfaceA(set, &di, &g_if1, "..\\evil", 0, &ifref) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(!SetupDiCreateDeviceInterfaceA(set, &di, &g_if1, "bad\x01ref", 0, &ifref) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(SetupDiCreateDeviceInterfaceA(set, &di, &g_if1, "MyRef", 0, &ifref));
        {
            HKEY rk = SetupDiCreateDeviceInterfaceRegKeyA(set, &ifref, 0, KEY_ALL_ACCESS, NULL, NULL);
            CHECK(rk != INVALID_HANDLE_VALUE);
            if (rk != INVALID_HANDLE_VALUE) RegCloseKey(rk);
            HKEY chk = NULL;
            CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\{11223344-5566-7788-99aa-bbccddeeff01}\\##?#ROOT#TITANIA_SA_DEV#0000#{11223344-5566-7788-99aa-bbccddeeff01}\\#MyRef\\Device Parameters",
                0, KEY_READ, &chk) && chk);
            if (chk) RegCloseKey(chk);
            CHECK(SetupDiDeleteDeviceInterfaceRegKey(set, &ifref, 0));
            BOOL (WINAPI *pIfKeysSa)(HDEVINFO, PSP_DEVICE_INTERFACE_DATA, DEVPROPKEY *, DWORD, PDWORD, DWORD) =
                (void *)GetProcAddress(sa, "SetupDiGetDeviceInterfacePropertyKeys");
            if (pIfKeysSa) {
                DWORD ireq = 0; DEVPROPKEY iks[16];
                CHECK(!pIfKeysSa(set, &ifref, NULL, 0, &ireq, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && ireq >= 3);
                CHECK(pIfKeysSa(set, &ifref, iks, 16, &ireq, 0) && ireq >= 3);
            }
        }
        CHECK(SetupDiGetDeviceInterfaceAlias(set, &if1, &g_if2, &alias) && !memcmp(&alias.InterfaceClassGuid, &g_if2, sizeof g_if2));
        CHECK(!SetupDiGetDeviceInterfaceAlias(set, &if1, &g_bad, &alias) && GetLastError() == ERROR_NO_SUCH_DEVICE_INTERFACE);

        BYTE detbuf[512];
        SP_DEVICE_INTERFACE_DETAIL_DATA_A *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_A *)detbuf;
        det->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_A);
        /* M2: detail != NULL with size < 4 fails cleanly without reading OOB */
        CHECK(!SetupDiGetDeviceInterfaceDetailA(set, &if1, det, 2, NULL, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER);
        CHECK(SetupDiGetDeviceInterfaceDetailA(set, &if1, det, sizeof detbuf, NULL, NULL));
        char aliasPathA[512]; ULONG alen = sizeof aliasPathA;
        CHECK(CM_Get_Device_Interface_AliasA(det->DevicePath, (GUID *)&g_if2, aliasPathA, &alen, 0) == CR_SUCCESS && strstr(aliasPathA, "ff02"));
        alen = 4;
        CHECK(CM_Get_Device_Interface_AliasA(det->DevicePath, (GUID *)&g_if2, aliasPathA, &alen, 0) == CR_BUFFER_SMALL && alen > 10);

        /* CM_Get_Device_Interface_List_Ex & Property_ExW & Property_KeysW */
        {
            /* Newly created interfaces start inactive (Flags == 0); ALL_DEVICES enumerates them */
            ULONG ls = 0;
            CHECK(CM_Get_Device_Interface_List_Size_ExA(&ls, (GUID *)&g_if1, NULL, CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES, NULL) == CR_SUCCESS && ls > 10);
            CHECK(CM_Get_Device_Interface_List_Size_ExA(&ls, (GUID *)&g_if1, NULL, CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES, bogus) == CR_ACCESS_DENIED);
            char *ib = calloc(ls + 2, 1);
            CHECK(CM_Get_Device_Interface_List_ExA((GUID *)&g_if1, NULL, ib, ls, CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES, NULL) == CR_SUCCESS && !_stricmp(ib, det->DevicePath));
            free(ib);

            WCHAR wp[512];
            MultiByteToWideChar(CP_ACP, 0, det->DevicePath, -1, wp, 512);
            CONFIGRET (WINAPI *pIfPropEx)(const WCHAR *, const DEVPROPKEY *, DEVPROPTYPE *, BYTE *, ULONG *, ULONG, HMACHINE) = (void *)GetProcAddress(cm, "CM_Get_Device_Interface_Property_ExW");
            CONFIGRET (WINAPI *pIfKeys)(const WCHAR *, DEVPROPKEY *, ULONG *, ULONG) = (void *)GetProcAddress(cm, "CM_Get_Device_Interface_Property_KeysW");
            CONFIGRET (WINAPI *pIfKeysEx)(const WCHAR *, DEVPROPKEY *, ULONG *, ULONG, HMACHINE) = (void *)GetProcAddress(cm, "CM_Get_Device_Interface_Property_Keys_ExW");
            CHECK(pIfPropEx && pIfKeys && pIfKeysEx);
            if (pIfPropEx && pIfKeys && pIfKeysEx) {
                DEVPROPTYPE pt = 0; WCHAR val[256]; ULONG vsz = sizeof val;
                CHECK(pIfPropEx(wp, &k_inst_id, &pt, (BYTE *)val, &vsz, 0, NULL) == CR_SUCCESS && pt == DEVPROP_TYPE_STRING);
                CHECK(pIfPropEx(wp, &k_inst_id, &pt, (BYTE *)val, &vsz, 0, bogus) == CR_ACCESS_DENIED);
                ULONG kcnt = 0; DEVPROPKEY iks[16];
                CHECK(pIfKeys(wp, NULL, &kcnt, 0) == CR_BUFFER_SMALL && kcnt >= 3);
                ULONG icap = 16;
                CHECK(pIfKeysEx(wp, iks, &icap, 0, NULL) == CR_SUCCESS && icap == kcnt);
                CHECK(pIfKeysEx(wp, iks, &icap, 0, bogus) == CR_ACCESS_DENIED);
            }
        }

        /* SetupDiCreateDevRegKey / SetupDiDeleteDevRegKey & DeviceInterfaceRegKey */
        HKEY hk = SetupDiCreateDevRegKeyA(set, &di, DICS_FLAG_GLOBAL, 0, DIREG_DEV, NULL, NULL);
        CHECK(hk != INVALID_HANDLE_VALUE);
        if (hk != INVALID_HANDLE_VALUE) {
            DWORD v = 42;
            CHECK(!RegSetValueExA(hk, "TestVal", 0, REG_DWORD, (const BYTE *)&v, 4));
            RegCloseKey(hk);
        }
        CHECK(SetupDiDeleteDevRegKey(set, &di, DICS_FLAG_GLOBAL, 0, DIREG_DEV));
        /* H3/L4: SetupDiOpenDevRegKey on deleted K_CUSTOM key returns ERROR_KEY_DOES_NOT_EXIST, does NOT recreate */
        CHECK(SetupDiOpenDevRegKey(set, &di, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_KEY_DOES_NOT_EXIST);
        /* M5: DIREG_BOTH deletes DIREG_DRV even when DIREG_DEV does not exist, and allows scope = GLOBAL|CONFIGSPECIFIC */
        hk = SetupDiCreateDevRegKeyA(set, &di, DICS_FLAG_GLOBAL, 0, DIREG_DRV, NULL, NULL);
        CHECK(hk != INVALID_HANDLE_VALUE);
        if (hk != INVALID_HANDLE_VALUE) RegCloseKey(hk);
        CHECK(SetupDiDeleteDevRegKey(set, &di, DICS_FLAG_GLOBAL | DICS_FLAG_CONFIGSPECIFIC, 0, DIREG_BOTH));
        CHECK(SetupDiOpenDevRegKey(set, &di, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_KEY_DOES_NOT_EXIST);

        HKEY ik = SetupDiCreateDeviceInterfaceRegKeyA(set, &if1, 0, KEY_ALL_ACCESS, NULL, NULL);
        CHECK(ik != INVALID_HANDLE_VALUE);
        if (ik != INVALID_HANDLE_VALUE) RegCloseKey(ik);
        ik = SetupDiOpenDeviceInterfaceRegKey(set, &if1, 0, KEY_READ);
        CHECK(ik != INVALID_HANDLE_VALUE);
        if (ik != INVALID_HANDLE_VALUE) RegCloseKey(ik);
        CHECK(SetupDiDeleteDeviceInterfaceRegKey(set, &if1, 0));

        /* SetupDiDeleteDeviceInterfaceData + L4: deleted alias is not returned */
        CHECK(SetupDiDeleteDeviceInterfaceData(set, &if2));
        CHECK(!SetupDiEnumDeviceInterfaces(set, &di, &g_if2, 0, &alias) && GetLastError() == ERROR_NO_MORE_ITEMS);
        CHECK(!SetupDiGetDeviceInterfaceAlias(set, &if1, &g_if2, &alias) && GetLastError() == ERROR_NO_SUCH_DEVICE_INTERFACE);

        /* SetupDiGet/SetDeviceInstallParamsA/W & ClassInstallParamsA/W */
        SP_DEVINSTALL_PARAMS_A ipa = { sizeof ipa };
        SP_DEVINSTALL_PARAMS_W ipw = { sizeof ipw };
        CHECK(SetupDiGetDeviceInstallParamsA(set, &di, &ipa));
        ipa.Flags = DI_QUIETINSTALL;
        strcpy(ipa.DriverPath, "C:\\drivers\\test");
        CHECK(SetupDiSetDeviceInstallParamsA(set, &di, &ipa));
        CHECK(SetupDiGetDeviceInstallParamsW(set, &di, &ipw) && ipw.Flags == DI_QUIETINSTALL && !lstrcmpW(ipw.DriverPath, L"C:\\drivers\\test"));
        /* L1: unterminated 260-char DriverPath truncates to 259 chars instead of clearing to "" */
        memset(ipa.DriverPath, 'X', sizeof ipa.DriverPath);
        CHECK(SetupDiSetDeviceInstallParamsA(set, &di, &ipa));
        memset(&ipa, 0, sizeof ipa); ipa.cbSize = sizeof ipa;
        CHECK(SetupDiGetDeviceInstallParamsA(set, &di, &ipa) && strlen(ipa.DriverPath) == 259 && ipa.DriverPath[0] == 'X');
        ipa.cbSize = 4;
        CHECK(!SetupDiSetDeviceInstallParamsA(set, &di, &ipa) && GetLastError() == ERROR_INVALID_USER_BUFFER);

        SP_CLASSINSTALL_HEADER ch = { sizeof ch, DIF_REMOVE }, ch2 = { sizeof ch2, 0 };
        DWORD creq = 0;
        CHECK(!SetupDiGetClassInstallParamsA(set, &di, &ch2, sizeof ch2, &creq) && GetLastError() == ERROR_NO_CLASSINSTALL_PARAMS);
        CHECK(SetupDiSetClassInstallParamsA(set, &di, &ch, sizeof ch));
        /* Nit: DI_CLASSINSTALLPARAMS set/cleared in InstallParams::Flags */
        memset(&ipa, 0, sizeof ipa); ipa.cbSize = sizeof ipa;
        CHECK(SetupDiGetDeviceInstallParamsA(set, &di, &ipa) && (ipa.Flags & DI_CLASSINSTALLPARAMS));
        CHECK(SetupDiGetClassInstallParamsA(set, &di, &ch2, sizeof ch2, &creq) && creq == sizeof ch && ch2.InstallFunction == DIF_REMOVE);
        CHECK(SetupDiSetClassInstallParamsA(set, &di, NULL, 0));
        memset(&ipa, 0, sizeof ipa); ipa.cbSize = sizeof ipa;
        CHECK(SetupDiGetDeviceInstallParamsA(set, &di, &ipa) && !(ipa.Flags & DI_CLASSINSTALLPARAMS));
        CHECK(!SetupDiGetClassInstallParamsA(set, &di, &ch2, sizeof ch2, &creq) && GetLastError() == ERROR_NO_CLASSINSTALL_PARAMS);

        /* SetupDiBuildDriverInfoList / EnumDriverInfo (V1 & V2) / Get/SetSelectedDriver / CallClassInstaller / DestroyDriverInfoList */
        /* H4/M2: invalid SP_DEVINFO_DATA (Reserved overflow / bogus) fails cleanly */
        {
            SP_DEVINFO_DATA bad_di = { sizeof bad_di };
            bad_di.Reserved = (ULONG_PTR)0x80000000u;
            CHECK(!SetupDiBuildDriverInfoList(set, &bad_di, SPDIT_COMPATDRIVER) && GetLastError() == ERROR_INVALID_PARAMETER);
#ifdef _WIN64
            bad_di.Reserved = (ULONG_PTR)0x100000001ULL;
            CHECK(!SetupDiBuildDriverInfoList(set, &bad_di, SPDIT_COMPATDRIVER) && GetLastError() == ERROR_INVALID_PARAMETER);
#endif
        }
        CHECK(SetupDiBuildDriverInfoList(set, &di, SPDIT_COMPATDRIVER));
        SP_DRVINFO_DATA_V2_A drv2 = { sizeof drv2 };
        SP_DRVINFO_DATA_V1_W drv1 = { sizeof drv1 };
        CHECK(SetupDiEnumDriverInfoA(set, &di, SPDIT_COMPATDRIVER, 0, &drv2) && !strcmp(drv2.Description, "Titania Synthetic Device"));
        CHECK(SetupDiEnumDriverInfoW(set, &di, SPDIT_COMPATDRIVER, 0, (PSP_DRVINFO_DATA_W)&drv1) && !lstrcmpW(drv1.Description, L"Titania Synthetic Device"));
        CHECK(!SetupDiEnumDriverInfoA(set, &di, SPDIT_COMPATDRIVER, 1, &drv2) && GetLastError() == ERROR_NO_MORE_ITEMS);
        CHECK(!SetupDiGetSelectedDriverA(set, &di, &drv2) && GetLastError() == ERROR_NO_DRIVER_SELECTED);
        CHECK(SetupDiCallClassInstaller(DIF_SELECTBESTCOMPATDRV, set, &di));
        memset(&drv2, 0, sizeof drv2); drv2.cbSize = sizeof drv2;
        CHECK(SetupDiGetSelectedDriverA(set, &di, &drv2) && !strcmp(drv2.Description, "Titania Synthetic Device"));
        CHECK(SetupDiSetSelectedDriverA(set, &di, NULL));
        CHECK(!SetupDiGetSelectedDriverA(set, &di, &drv2) && GetLastError() == ERROR_NO_DRIVER_SELECTED);
        CHECK(SetupDiSetSelectedDriverA(set, &di, &drv2));
        CHECK(SetupDiGetSelectedDriverA(set, &di, &drv2) && !strcmp(drv2.Description, "Titania Synthetic Device"));
        /* H2: DIF_DESTROYPRIVATEDATA (0x0C) & DIF_REGISTER_COINSTALLERS (0x22) succeed; 0x11 & 0x1F return DO_DEFAULT */
        CHECK(SetupDiCallClassInstaller(DIF_DESTROYPRIVATEDATA, set, &di));
        CHECK(SetupDiCallClassInstaller(DIF_REGISTER_COINSTALLERS, set, &di));
        CHECK(SetupDiCallClassInstaller(DIF_REGISTERDEVICE, set, &di));
        CHECK(!SetupDiCallClassInstaller(DIF_DESTROYWIZARDDATA, set, &di) && GetLastError() == ERROR_DI_DO_DEFAULT);
        CHECK(!SetupDiCallClassInstaller(DIF_UNUSED1, set, &di) && GetLastError() == ERROR_DI_DO_DEFAULT);
        CHECK(!SetupDiCallClassInstaller(0x9999, set, &di) && GetLastError() == ERROR_DI_DO_DEFAULT);
        CHECK(SetupDiDestroyDriverInfoList(set, &di, SPDIT_COMPATDRIVER));

        /* SetupDiDeleteDeviceInfo & H4: double-destroy + concurrent destroy race */
        CHECK(SetupDiDeleteDeviceInfo(set, &di));
        CHECK(!SetupDiEnumDeviceInfo(set, 0, &di) && GetLastError() == ERROR_NO_MORE_ITEMS);
        CHECK(SetupDiDestroyDeviceInfoList(set));
        CHECK(!SetupDiDestroyDeviceInfoList(set) && GetLastError() == ERROR_INVALID_HANDLE);
        {
            for (int iter = 0; iter < 8; iter++) {
                HDEVINFO race = SetupDiCreateDeviceInfoList(&g_sys, NULL);
                HANDLE th[2];
                DWORD rc0 = 0, rc1 = 0;
                th[0] = CreateThread(NULL, 0, destroy_race_thread, race, 0, NULL);
                th[1] = CreateThread(NULL, 0, destroy_race_thread, race, 0, NULL);
                WaitForMultipleObjects(2, th, TRUE, 10000);
                GetExitCodeThread(th[0], &rc0); GetExitCodeThread(th[1], &rc1);
                CloseHandle(th[0]); CloseHandle(th[1]);
                CHECK(rc0 + rc1 == 1);
            }
        }
    }

    /* ---- SetupDiGetClassPropertyW/ExW, SetupDiGetClassPropertyKeys/ExW, SetupDiGet/SetClassRegistryPropertyA/W ---- */
    {
        BOOL (WINAPI *pGCP)(const GUID *, const DEVPROPKEY *, DEVPROPTYPE *, BYTE *, DWORD, DWORD *, DWORD) = (void *)GetProcAddress(sa, "SetupDiGetClassPropertyW");
        BOOL (WINAPI *pGCPEx)(const GUID *, const DEVPROPKEY *, DEVPROPTYPE *, BYTE *, DWORD, DWORD *, DWORD, const WCHAR *, void *) = (void *)GetProcAddress(sa, "SetupDiGetClassPropertyExW");
        BOOL (WINAPI *pGCPK)(const GUID *, DEVPROPKEY *, DWORD, DWORD *, DWORD) = (void *)GetProcAddress(sa, "SetupDiGetClassPropertyKeys");
        BOOL (WINAPI *pGCPKEx)(const GUID *, DEVPROPKEY *, DWORD, DWORD *, DWORD, const WCHAR *, void *) = (void *)GetProcAddress(sa, "SetupDiGetClassPropertyKeysExW");
        CHECK(pGCP && pGCPEx && pGCPK && pGCPKEx);
        if (pGCP && pGCPEx && pGCPK && pGCPKEx) {
            DEVPROPTYPE pt = 0; WCHAR wb[64]; DWORD req = 0;
            CHECK(pGCP(&g_hid, &k_class_name, &pt, (BYTE *)wb, sizeof wb, &req, 1 /* DICLASSPROP_INSTALLER */) && !lstrcmpW(wb, L"Human Interface Devices"));
            CHECK(!pGCPEx(&g_hid, &k_class_name, &pt, (BYTE *)wb, sizeof wb, &req, 1, L"\\\\other", NULL) && GetLastError() == ERROR_INVALID_MACHINENAME);
            DEVPROPKEY ks[16]; DWORD kreq = 0;
            CHECK(pGCPK(&g_hid, ks, 16, &kreq, 1) && kreq >= 3);
            CHECK(!pGCPKEx(&g_hid, ks, 16, &kreq, 0, NULL, NULL) && GetLastError() == ERROR_INVALID_FLAGS);
        }
        DWORD dv = 0x55, gv = 0, rt = 0, req = 0;
        CHECK(SetupDiSetClassRegistryPropertyA(&g_hid, SPCRP_CHARACTERISTICS, (const BYTE *)&dv, 4, NULL, NULL));
        CHECK(SetupDiGetClassRegistryPropertyW(&g_hid, SPCRP_CHARACTERISTICS, &rt, (BYTE *)&gv, 4, &req, NULL, NULL) && rt == REG_DWORD && gv == 0x55);
        CHECK(SetupDiSetClassRegistryPropertyW(&g_hid, SPCRP_CHARACTERISTICS, NULL, 0, NULL, NULL));
        CHECK(!SetupDiGetClassRegistryPropertyA(&g_hid, SPCRP_CHARACTERISTICS, &rt, (BYTE *)&gv, 4, &req, NULL, NULL));
    }

    /* ---- SetupDiGetActualSectionToInstallA/W & ExA/W ---- */
    {
        UINT eline = 0;
        HINF h = open_text("actual.inf",
            "[Version]\nSignature=\"$Windows NT$\"\n"
            "[Inst]\nx=1\n"
            "[Inst.NT]\nx=2\n"
            "[Inst.NTx86]\nx=3\n"
            "[Inst.NTamd64]\nx=4\n"
            "[OnlyBase]\nx=5\n", INF_STYLE_WIN4, &eline);
        CHECK(h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE) {
            char outA[128], *extA = NULL;
            WCHAR outW[128], *extW = NULL;
            DWORD req = 0;
            CHECK(SetupDiGetActualSectionToInstallA(h, "Inst", outA, sizeof outA, &req, &extA));
#ifdef _WIN64
            CHECK(!strcmp(outA, "Inst.NTamd64") && extA && !strcmp(extA, ".NTamd64"));
#else
            CHECK(!strcmp(outA, "Inst.NTx86") && extA && !strcmp(extA, ".NTx86"));
#endif
            SP_ALTPLATFORM_INFO_V2 alt = { sizeof alt };
            alt.Platform = VER_PLATFORM_WIN32_NT;
            alt.MajorVersion = 10; alt.MinorVersion = 0;
            alt.ProcessorArchitecture = PROCESSOR_ARCHITECTURE_INTEL;
            CHECK(SetupDiGetActualSectionToInstallExW(h, L"Inst", (PSP_ALTPLATFORM_INFO)&alt, outW, 128, &req, &extW, NULL));
            CHECK(!lstrcmpW(outW, L"Inst.NTx86") && extW && !lstrcmpW(extW, L".NTx86"));
            alt.ProcessorArchitecture = PROCESSOR_ARCHITECTURE_ARM64;
            CHECK(SetupDiGetActualSectionToInstallExW(h, L"Inst", (PSP_ALTPLATFORM_INFO)&alt, outW, 128, &req, &extW, NULL));
            CHECK(!lstrcmpW(outW, L"Inst.NT") && extW && !lstrcmpW(extW, L".NT"));
            SP_ALTPLATFORM_INFO_V1 alt1 = { sizeof alt1 };
            alt1.Platform = VER_PLATFORM_WIN32_NT;
            alt1.MajorVersion = 10; alt1.MinorVersion = 0;
            alt1.ProcessorArchitecture = PROCESSOR_ARCHITECTURE_INTEL;
            CHECK(SetupDiGetActualSectionToInstallExA(h, "Inst", (PSP_ALTPLATFORM_INFO)&alt1, outA, sizeof outA, &req, &extA, NULL));
            CHECK(!strcmp(outA, "Inst.NTx86") && extA && !strcmp(extA, ".NTx86"));
            alt1.Platform = 99;
            CHECK(!SetupDiGetActualSectionToInstallExA(h, "Inst", (PSP_ALTPLATFORM_INFO)&alt1, outA, sizeof outA, &req, &extA, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
            extA = (char *)1;
            CHECK(SetupDiGetActualSectionToInstallA(h, "OnlyBase", outA, sizeof outA, &req, &extA) && !strcmp(outA, "OnlyBase") && extA == NULL);
            CHECK(!SetupDiGetActualSectionToInstallA(h, "Inst", outA, 4, &req, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && req > 4);
            CHECK(!SetupDiGetActualSectionToInstallA(INVALID_HANDLE_VALUE, "Inst", outA, sizeof outA, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
            SetupCloseInfFile(h);
        }
    }

    /* M6: Clean up all synthetic HKLM test keys created during this test */
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Enum\\ROOT\\TITANIA_CM_TEST");
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Enum\\ROOT\\TITANIA_SA_DEV");
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Enum\\ROOT\\TITANIA_PRIV");
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Enum\\ROOT\\TITANIA_PHANTOM");
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\{11223344-5566-7788-99aa-bbccddeeff01}");
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\{11223344-5566-7788-99aa-bbccddeeff02}");
    {
        HKEY leftover = NULL;
        CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Enum\\ROOT\\TITANIA_CM_TEST", 0, KEY_READ, &leftover) != ERROR_SUCCESS);
        CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Enum\\ROOT\\TITANIA_SA_DEV", 0, KEY_READ, &leftover) != ERROR_SUCCESS);
        CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\{11223344-5566-7788-99aa-bbccddeeff01}", 0, KEY_READ, &leftover) != ERROR_SUCCESS);
    }

    FreeLibrary(cm);
}

static void test_devenum_topic386(void)
{
    HMODULE cm = LoadLibraryA("cfgmgr32.dll");
    HMODULE sa = GetModuleHandleA("setupapi.dll");
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cm && sa && cc);
    if (!cm || !sa || !cc) return;

    static const GUID g_hid = { 0x745a17a0, 0x74d3, 0x11d0, { 0xb6, 0xfe, 0x00, 0xa0, 0xc9, 0x0f, 0x57, 0xda } };
    static const GUID g_sys = { 0x4d36e97d, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
    static const GUID g_bad = { 0xdeadbeef, 0x0001, 0x0002, { 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a } };
    static const GUID g_inf_cls = { 0xaabbccdd, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0x11, 0x22 } };
    static const GUID g_if_t = { 0x22334455, 0x6677, 0x8899, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x03, 0x86 } };
    static const DEVPROPKEY k_custom_str = { { 0x12345678, 0x9abc, 0x4def, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } }, 2 };
    static const DEVPROPKEY k_custom_u32 = { { 0x12345678, 0x9abc, 0x4def, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } }, 3 };
    static const DEVPROPKEY k_if_custom  = { { 0x87654321, 0x4321, 0x4abc, { 0x90, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70 } }, 5 };
    HMACHINE bogus = (HMACHINE)(ULONG_PTR)0x12345;

    /* Verify new CM_* exports exist in BOTH cfgmgr32 and setupapi */
    {
        static const char *const cm_names[] = {
            "CM_Get_Class_NameA", "CM_Get_Class_NameW", "CM_Get_Class_Name_ExA", "CM_Get_Class_Name_ExW",
            "CM_Get_Depth", "CM_Get_Depth_Ex",
            "CM_Get_DevNode_Custom_PropertyA", "CM_Get_DevNode_Custom_PropertyW",
            "CM_Get_DevNode_Custom_Property_ExA", "CM_Get_DevNode_Custom_Property_ExW",
            "CMP_WaitNoPendingInstallEvents"
        };
        for (size_t i = 0; i < sizeof cm_names / sizeof cm_names[0]; i++) {
            CHECK(GetProcAddress(cm, cm_names[i]) != NULL);
            CHECK(GetProcAddress(sa, cm_names[i]) != NULL);
        }
        DWORD (WINAPI *pWaitCm)(DWORD) = (void *)GetProcAddress(cm, "CMP_WaitNoPendingInstallEvents");
        DWORD (WINAPI *pWaitSa)(DWORD) = (void *)GetProcAddress(sa, "CMP_WaitNoPendingInstallEvents");
        if (pWaitCm && pWaitSa) {
            CHECK(pWaitCm(0) == WAIT_OBJECT_0);
            CHECK(pWaitSa(50) == WAIT_OBJECT_0);
            /* M4: large near-INFINITE and INFINITE timeouts must not overflow time_t on i386 */
            CHECK(pWaitCm(0xFFFFFFFEu) == WAIT_OBJECT_0);
            CHECK(pWaitSa(INFINITE) == WAIT_OBJECT_0);
        }
    }

    /* ---- 1. SetupDiSetDevicePropertyW, SetupDiSetDeviceInterfacePropertyW, CustomDeviceProperty, CM_Get_DevNode_Custom_Property ---- */
    {
        BOOL (WINAPI *pGetDevProp)(HDEVINFO, PSP_DEVINFO_DATA, const DEVPROPKEY *, DEVPROPTYPE *, PBYTE, DWORD, PDWORD, DWORD) =
            (void *)GetProcAddress(sa, "SetupDiGetDevicePropertyW");
        BOOL (WINAPI *pSetDevProp)(HDEVINFO, PSP_DEVINFO_DATA, const DEVPROPKEY *, DEVPROPTYPE, const BYTE *, DWORD, DWORD) =
            (void *)GetProcAddress(sa, "SetupDiSetDevicePropertyW");
        BOOL (WINAPI *pDevKeys)(HDEVINFO, PSP_DEVINFO_DATA, DEVPROPKEY *, DWORD, PDWORD, DWORD) =
            (void *)GetProcAddress(sa, "SetupDiGetDevicePropertyKeys");
        BOOL (WINAPI *pGetIfProp)(HDEVINFO, PSP_DEVICE_INTERFACE_DATA, const DEVPROPKEY *, DEVPROPTYPE *, PBYTE, DWORD, PDWORD, DWORD) =
            (void *)GetProcAddress(sa, "SetupDiGetDeviceInterfacePropertyW");
        BOOL (WINAPI *pSetIfProp)(HDEVINFO, PSP_DEVICE_INTERFACE_DATA, const DEVPROPKEY *, DEVPROPTYPE, const BYTE *, DWORD, DWORD) =
            (void *)GetProcAddress(sa, "SetupDiSetDeviceInterfacePropertyW");
        BOOL (WINAPI *pIfKeys)(HDEVINFO, PSP_DEVICE_INTERFACE_DATA, DEVPROPKEY *, DWORD, PDWORD, DWORD) =
            (void *)GetProcAddress(sa, "SetupDiGetDeviceInterfacePropertyKeys");
        CONFIGRET (WINAPI *pCmGetDevProp)(DEVINST, const DEVPROPKEY *, DEVPROPTYPE *, BYTE *, ULONG *, ULONG) =
            (void *)GetProcAddress(cm, "CM_Get_DevNode_PropertyW");
        CONFIGRET (WINAPI *pCmGetIfProp)(const WCHAR *, const DEVPROPKEY *, DEVPROPTYPE *, BYTE *, ULONG *, ULONG) =
            (void *)GetProcAddress(cm, "CM_Get_Device_Interface_PropertyW");
        CHECK(pGetDevProp && pSetDevProp && pDevKeys && pGetIfProp && pSetIfProp && pIfKeys && pCmGetDevProp && pCmGetIfProp);

        HDEVINFO set = SetupDiCreateDeviceInfoList(&g_sys, NULL);
        CHECK(set != INVALID_HANDLE_VALUE);
        SP_DEVINFO_DATA di = { sizeof di };
        CHECK(SetupDiCreateDeviceInfoA(set, "ROOT\\TITANIA_T386\\0000", &g_sys, "Topic 386 Device", NULL, 0, &di));
        CHECK(SetupDiRegisterDeviceInfo(set, &di, 0, NULL, NULL, NULL));

        if (pGetDevProp && pSetDevProp && pDevKeys && pCmGetDevProp) {
            const WCHAR sval[] = L"Hello Custom Prop";
            DWORD uval = 0xCAFEBABEu, got_u = 0, req = 0;
            DEVPROPTYPE pt = 0;
            WCHAR wbuf[64];

            /* Invalid args & L2: DEVPROP_TYPE_NULL and unterminated STRING rejected */
            CHECK(!pSetDevProp(INVALID_HANDLE_VALUE, &di, &k_custom_str, DEVPROP_TYPE_STRING, (const BYTE *)sval, sizeof sval, 0) && GetLastError() == ERROR_INVALID_HANDLE);
            CHECK(!pSetDevProp(set, &di, &k_custom_str, DEVPROP_TYPE_STRING, (const BYTE *)sval, sizeof sval, 1) && GetLastError() == ERROR_INVALID_FLAGS);
            CHECK(!pSetDevProp(set, &di, &k_custom_str, DEVPROP_TYPE_STRING, NULL, 4, 0) && GetLastError() == ERROR_INVALID_USER_BUFFER);
            CHECK(!pSetDevProp(set, &di, &k_custom_u32, DEVPROP_TYPE_UINT32, (const BYTE *)&uval, 2, 0) && GetLastError() == ERROR_INVALID_DATA);
            CHECK(!pSetDevProp(set, &di, &k_custom_str, DEVPROP_TYPE_EMPTY, (const BYTE *)sval, sizeof sval, 0) && GetLastError() == ERROR_INVALID_DATA);
            CHECK(!pSetDevProp(set, &di, &k_custom_str, DEVPROP_TYPE_NULL, (const BYTE *)sval, 4, 0) && GetLastError() == ERROR_INVALID_DATA);
            CHECK(!pSetDevProp(set, &di, &k_custom_str, DEVPROP_TYPE_STRING, (const BYTE *)L"ab", 4, 0) && GetLastError() == ERROR_INVALID_DATA);

            /* L1 + M2: writable DEVPKEY_Device_FriendlyName syncs to registry & failed SetDeviceRegistryProperty preserves value */
            {
                static const DEVPROPKEY k_fn = { { 0xa45c254e, 0xdf1c, 0x4efd, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 14 };
                const WCHAR fn[] = L"Synced Friendly";
                DWORD rt = 0;
                CHECK(pSetDevProp(set, &di, &k_fn, DEVPROP_TYPE_STRING, (const BYTE *)fn, sizeof fn, 0));
                CHECK(SetupDiGetDeviceRegistryPropertyW(set, &di, SPDRP_FRIENDLYNAME, &rt, (BYTE *)wbuf, sizeof wbuf, &req) && rt == REG_SZ && !lstrcmpW(wbuf, fn));
                CHECK(!SetupDiSetDeviceRegistryPropertyW(set, &di, SPDRP_FRIENDLYNAME, (const BYTE *)L"ab", 3) && GetLastError() == ERROR_INVALID_DATA);
                CHECK(pGetDevProp(set, &di, &k_fn, &pt, (BYTE *)wbuf, sizeof wbuf, &req, 0) && !lstrcmpW(wbuf, fn));
                CHECK(pSetDevProp(set, &di, &k_fn, DEVPROP_TYPE_EMPTY, NULL, 0, 0));
                CHECK(!SetupDiGetDeviceRegistryPropertyW(set, &di, SPDRP_FRIENDLYNAME, &rt, (BYTE *)wbuf, sizeof wbuf, &req));
            }

            /* Set + Get + buffer-too-small + Keys + CM_Get_DevNode_PropertyW */
            CHECK(pSetDevProp(set, &di, &k_custom_str, DEVPROP_TYPE_STRING, (const BYTE *)sval, sizeof sval, 0));
            CHECK(pSetDevProp(set, &di, &k_custom_u32, DEVPROP_TYPE_UINT32, (const BYTE *)&uval, sizeof uval, 0));
            CHECK(!pGetDevProp(set, &di, &k_custom_str, &pt, (BYTE *)wbuf, 4, &req, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && req == sizeof sval && pt == DEVPROP_TYPE_STRING);
            CHECK(pGetDevProp(set, &di, &k_custom_str, &pt, (BYTE *)wbuf, sizeof wbuf, &req, 0) && pt == DEVPROP_TYPE_STRING && !lstrcmpW(wbuf, sval));
            CHECK(pGetDevProp(set, &di, &k_custom_u32, &pt, (BYTE *)&got_u, sizeof got_u, &req, 0) && pt == DEVPROP_TYPE_UINT32 && got_u == uval);
            ULONG cm_sz = sizeof got_u; got_u = 0;
            CHECK(pCmGetDevProp(di.DevInst, &k_custom_u32, &pt, (BYTE *)&got_u, &cm_sz, 0) == CR_SUCCESS && got_u == uval);
            DEVPROPKEY ks[64]; DWORD kcnt = 0;
            CHECK(pDevKeys(set, &di, ks, 64, &kcnt, 0));
            int saw_str = 0, saw_u32 = 0;
            for (DWORD i = 0; i < kcnt; i++) {
                if (!memcmp(&ks[i], &k_custom_str, sizeof k_custom_str)) saw_str = 1;
                if (!memcmp(&ks[i], &k_custom_u32, sizeof k_custom_u32)) saw_u32 = 1;
            }
            CHECK(saw_str && saw_u32);

            /* Delete requires DEVPROP_TYPE_EMPTY or DEVPROP_TYPE_NULL (non-empty type + NULL buf -> ERROR_INVALID_USER_BUFFER) */
            CHECK(pSetDevProp(set, &di, &k_custom_str, DEVPROP_TYPE_EMPTY, NULL, 0, 0));
            CHECK(!pGetDevProp(set, &di, &k_custom_str, &pt, (BYTE *)wbuf, sizeof wbuf, &req, 0) && GetLastError() == ERROR_NOT_FOUND);
            CHECK(!pSetDevProp(set, &di, &k_custom_u32, DEVPROP_TYPE_UINT32, NULL, 0, 0) && GetLastError() == ERROR_INVALID_USER_BUFFER);
            CHECK(pSetDevProp(set, &di, &k_custom_u32, DEVPROP_TYPE_NULL, NULL, 0, 0));
            CHECK(!pGetDevProp(set, &di, &k_custom_u32, &pt, (BYTE *)&got_u, sizeof got_u, &req, 0) && GetLastError() == ERROR_NOT_FOUND);
        }

        /* Device interface property set/get/delete roundtrip */
        SP_DEVICE_INTERFACE_DATA ifd = { sizeof ifd };
        CHECK(SetupDiCreateDeviceInterfaceA(set, &di, &g_if_t, "P386", 0, &ifd));
        if (pGetIfProp && pSetIfProp && pIfKeys && pCmGetIfProp) {
            DWORD iv = 0x13572468u, got = 0, req = 0;
            DEVPROPTYPE pt = 0;
            CHECK(pSetIfProp(set, &ifd, &k_if_custom, DEVPROP_TYPE_UINT32, (const BYTE *)&iv, sizeof iv, 0));
            CHECK(!pGetIfProp(set, &ifd, &k_if_custom, &pt, (BYTE *)&got, 2, &req, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && req == 4);
            CHECK(pGetIfProp(set, &ifd, &k_if_custom, &pt, (BYTE *)&got, sizeof got, &req, 0) && pt == DEVPROP_TYPE_UINT32 && got == iv);
            BYTE db[512];
            SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)db;
            det->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W);
            CHECK(SetupDiGetDeviceInterfaceDetailW(set, &ifd, det, sizeof db, NULL, NULL));
            ULONG cm_sz = sizeof got; got = 0;
            CHECK(pCmGetIfProp(det->DevicePath, &k_if_custom, &pt, (BYTE *)&got, &cm_sz, 0) == CR_SUCCESS && got == iv);
            DEVPROPKEY iks[32]; DWORD icnt = 0; int saw_if = 0;
            CHECK(pIfKeys(set, &ifd, iks, 32, &icnt, 0));
            for (DWORD i = 0; i < icnt; i++) if (!memcmp(&iks[i], &k_if_custom, sizeof k_if_custom)) saw_if = 1;
            CHECK(saw_if);
            CHECK(pSetIfProp(set, &ifd, &k_if_custom, DEVPROP_TYPE_EMPTY, NULL, 0, 0));
            CHECK(!pGetIfProp(set, &ifd, &k_if_custom, &pt, (BYTE *)&got, sizeof got, &req, 0) && GetLastError() == ERROR_NOT_FOUND);
        }

        /* SetupDiGetCustomDevicePropertyA/W & CM_Get_DevNode_Custom_PropertyA/W/_ExA/_ExW + MERGE_MULTISZ */
        {
            HKEY dk = SetupDiCreateDevRegKeyA(set, &di, DICS_FLAG_GLOBAL, 0, DIREG_DEV, NULL, NULL);
            CHECK(dk != INVALID_HANDLE_VALUE);
            if (dk != INVALID_HANDLE_VALUE) {
                const char *sz = "CustomVal386";
                const char mdev[] = "devA\0devB\0";
                DWORD dw = 0x55AA1234u;
                CHECK(!RegSetValueExA(dk, "MyStr", 0, REG_SZ, (const BYTE *)sz, (DWORD)strlen(sz) + 1));
                CHECK(!RegSetValueExA(dk, "MyDw", 0, REG_DWORD, (const BYTE *)&dw, 4));
                CHECK(!RegSetValueExA(dk, "MyMulti", 0, REG_MULTI_SZ, (const BYTE *)mdev, sizeof mdev));
                RegCloseKey(dk);
            }
            HKEY ck = NULL;
            CHECK(!RegCreateKeyExA(HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e97d-e325-11ce-bfc1-08002be10318}\\Device Parameters",
                0, NULL, 0, KEY_ALL_ACCESS, NULL, &ck, NULL));
            if (ck) {
                const char mcls[] = "clsC\0";
                CHECK(!RegSetValueExA(ck, "MyMulti", 0, REG_MULTI_SZ, (const BYTE *)mcls, sizeof mcls));
                RegCloseKey(ck);
            }

            DWORD rt = 0, req = 0, got_dw = 0;
            char ab[128]; WCHAR wb[128];
            CHECK(!SetupDiGetCustomDevicePropertyA(set, &di, "MyStr", 0, &rt, (BYTE *)ab, 4, &req) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && rt == REG_SZ && req == 13);
            CHECK(SetupDiGetCustomDevicePropertyA(set, &di, "MyStr", 0, &rt, (BYTE *)ab, sizeof ab, &req) && rt == REG_SZ && !strcmp(ab, "CustomVal386"));
            CHECK(SetupDiGetCustomDevicePropertyW(set, &di, L"MyStr", 0, &rt, (BYTE *)wb, sizeof wb, &req) && rt == REG_SZ && !lstrcmpW(wb, L"CustomVal386"));
            CHECK(SetupDiGetCustomDevicePropertyA(set, &di, "MyDw", 0, &rt, (BYTE *)&got_dw, 4, &req) && rt == REG_DWORD && got_dw == 0x55AA1234u);
            /* Without MERGE_MULTISZ: only device entries */
            CHECK(SetupDiGetCustomDevicePropertyA(set, &di, "MyMulti", 0, &rt, (BYTE *)ab, sizeof ab, &req) && rt == REG_MULTI_SZ && req == 11 && !memcmp(ab, "devA\0devB\0\0", 11));
            /* With MERGE_MULTISZ: device + class entries merged */
            CHECK(SetupDiGetCustomDevicePropertyA(set, &di, "MyMulti", DICUSTOMDEVPROP_MERGE_MULTISZ, &rt, (BYTE *)ab, sizeof ab, &req) && rt == REG_MULTI_SZ && req == 16 && !memcmp(ab, "devA\0devB\0clsC\0\0", 16));
            CHECK(SetupDiGetCustomDevicePropertyW(set, &di, L"MyMulti", DICUSTOMDEVPROP_MERGE_MULTISZ, &rt, (BYTE *)wb, sizeof wb, &req) && rt == REG_MULTI_SZ && req == 32 && !memcmp(wb, L"devA\0devB\0clsC\0", 32));
            /* Error cases */
            CHECK(!SetupDiGetCustomDevicePropertyA(set, &di, "NoSuchProp", 0, &rt, (BYTE *)ab, sizeof ab, &req) && GetLastError() == ERROR_INVALID_DATA);
            CHECK(!SetupDiGetCustomDevicePropertyA(set, &di, "MyStr", 0x80, &rt, (BYTE *)ab, sizeof ab, &req) && GetLastError() == ERROR_INVALID_FLAGS);
            CHECK(!SetupDiGetCustomDevicePropertyA(INVALID_HANDLE_VALUE, &di, "MyStr", 0, &rt, (BYTE *)ab, sizeof ab, &req) && GetLastError() == ERROR_INVALID_HANDLE);

            /* CM_Get_DevNode_Custom_PropertyA/W/_ExA/_ExW */
            ULONG clen = 4, crt = 0;
            CHECK(CM_Get_DevNode_Custom_PropertyA(di.DevInst, "MyStr", &crt, ab, &clen, 0) == CR_BUFFER_SMALL && clen == 13 && crt == REG_SZ);
            clen = sizeof ab;
            CHECK(CM_Get_DevNode_Custom_PropertyA(di.DevInst, "MyStr", &crt, ab, &clen, 0) == CR_SUCCESS && !strcmp(ab, "CustomVal386"));
            clen = sizeof wb;
            CHECK(CM_Get_DevNode_Custom_PropertyW(di.DevInst, L"MyStr", &crt, wb, &clen, 0) == CR_SUCCESS && !lstrcmpW(wb, L"CustomVal386"));
            clen = sizeof ab;
            CHECK(CM_Get_DevNode_Custom_Property_ExA(di.DevInst, "MyMulti", &crt, ab, &clen, CM_CUSTOMDEVPROP_MERGE_MULTISZ, NULL) == CR_SUCCESS && clen == 16 && !memcmp(ab, "devA\0devB\0clsC\0\0", 16));
            clen = sizeof wb;
            CHECK(CM_Get_DevNode_Custom_Property_ExW(di.DevInst, L"MyMulti", &crt, wb, &clen, CM_CUSTOMDEVPROP_MERGE_MULTISZ, NULL) == CR_SUCCESS && clen == 32);
            CHECK(CM_Get_DevNode_Custom_Property_ExA(di.DevInst, "MyStr", &crt, ab, &clen, 0, bogus) == CR_ACCESS_DENIED);
            CHECK(CM_Get_DevNode_Custom_PropertyA(di.DevInst, "NoSuchProp", &crt, ab, &clen, 0) == CR_NO_SUCH_VALUE);
            CHECK(CM_Get_DevNode_Custom_PropertyA(0x999999, "MyStr", &crt, ab, &clen, 0) == CR_INVALID_DEVNODE);
            CHECK(CM_Get_DevNode_Custom_PropertyA(di.DevInst, "MyStr", &crt, ab, &clen, 0x80) == CR_INVALID_FLAG);

            RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e97d-e325-11ce-bfc1-08002be10318}\\Device Parameters");
        }

        /* ---- 3. SelectedDevice, DriverInfoDetail, SelectBestCompatDrv, Install*, RemoveDevice/Interface ---- */
        {
            SP_DEVINFO_DATA sel = { sizeof sel };
            CHECK(!SetupDiGetSelectedDevice(set, &sel) && GetLastError() == ERROR_NO_DEVICE_SELECTED);
            CHECK(SetupDiSetSelectedDevice(set, &di));
            CHECK(SetupDiGetSelectedDevice(set, &sel) && sel.DevInst == di.DevInst);
            CHECK(SetupDiSetSelectedDevice(set, NULL));
            CHECK(!SetupDiGetSelectedDevice(set, &sel) && GetLastError() == ERROR_NO_DEVICE_SELECTED);
            CHECK(SetupDiSetSelectedDevice(set, &di));
            CHECK(!SetupDiSetSelectedDevice(INVALID_HANDLE_VALUE, &di) && GetLastError() == ERROR_INVALID_HANDLE);
            sel.cbSize = 4;
            CHECK(!SetupDiGetSelectedDevice(set, &sel) && GetLastError() == ERROR_INVALID_USER_BUFFER);

            /* Driver selection & DriverInfoDetailA/W */
            CHECK(!SetupDiInstallDriverFiles(set, &di) && GetLastError() == ERROR_NO_DRIVER_SELECTED);
            CHECK(!SetupDiSelectBestCompatDrv(set, &di) && GetLastError() == ERROR_NO_DRIVER_SELECTED);
            CHECK(SetupDiBuildDriverInfoList(set, &di, SPDIT_COMPATDRIVER));
            CHECK(SetupDiSelectBestCompatDrv(set, &di));
            SP_DRVINFO_DATA_V2_A drvA = { sizeof drvA };
            SP_DRVINFO_DATA_V2_W drvW = { sizeof drvW };
            CHECK(SetupDiGetSelectedDriverA(set, &di, &drvA));
            CHECK(SetupDiGetSelectedDriverW(set, &di, &drvW));

            DWORD dreq = 0;
            BYTE detBuf[2048];
            CHECK(!SetupDiGetDriverInfoDetailA(set, &di, &drvA, NULL, 0, &dreq) && GetLastError() == ERROR_INVALID_USER_BUFFER && dreq >= sizeof(SP_DRVINFO_DETAIL_DATA_A));
            SP_DRVINFO_DETAIL_DATA_A *detA = (SP_DRVINFO_DETAIL_DATA_A *)detBuf;
            memset(detBuf, 0, sizeof detBuf);
            detA->cbSize = 4;
            CHECK(!SetupDiGetDriverInfoDetailA(set, &di, &drvA, detA, sizeof detBuf, &dreq) && GetLastError() == ERROR_INVALID_USER_BUFFER);
            detA->cbSize = sizeof(SP_DRVINFO_DETAIL_DATA_A);
            CHECK(SetupDiGetDriverInfoDetailA(set, &di, &drvA, detA, sizeof detBuf, &dreq) &&
                  !strcmp(detA->DrvDescription, "Topic 386 Device") && detA->SectionName[0] && detA->InfFileName[0]);

            SP_DRVINFO_DETAIL_DATA_W *detW = (SP_DRVINFO_DETAIL_DATA_W *)detBuf;
            memset(detBuf, 0, sizeof detBuf);
            detW->cbSize = sizeof(SP_DRVINFO_DETAIL_DATA_W);
            CHECK(SetupDiGetDriverInfoDetailW(set, &di, &drvW, detW, sizeof detBuf, &dreq) &&
                  !lstrcmpW(detW->DrvDescription, L"Topic 386 Device") && detW->SectionName[0] && detW->InfFileName[0]);

            CHECK(SetupDiInstallDriverFiles(set, &di));
            CHECK(SetupDiRegisterCoDeviceInstallers(set, &di));
            CHECK(SetupDiInstallDeviceInterfaces(set, &di));
            CHECK(SetupDiInstallDevice(set, &di));
            CHECK(!SetupDiInstallDevice(INVALID_HANDLE_VALUE, &di) && GetLastError() == ERROR_INVALID_HANDLE);
            CHECK(!SetupDiRegisterCoDeviceInstallers(INVALID_HANDLE_VALUE, &di) && GetLastError() == ERROR_INVALID_HANDLE);
            CHECK(!SetupDiInstallDeviceInterfaces(INVALID_HANDLE_VALUE, &di) && GetLastError() == ERROR_INVALID_HANDLE);

            /* L4: SetupDiInstallDriverFiles with DeviceInfoData == NULL uses set-level selected driver */
            CHECK(!SetupDiInstallDriverFiles(set, NULL) && GetLastError() == ERROR_NO_DRIVER_SELECTED);
            CHECK(SetupDiBuildDriverInfoList(set, NULL, SPDIT_CLASSDRIVER));
            SP_DRVINFO_DATA_V2_A sdrv = { sizeof sdrv };
            if (SetupDiEnumDriverInfoA(set, NULL, SPDIT_CLASSDRIVER, 0, &sdrv)) {
                CHECK(SetupDiSetSelectedDriverA(set, NULL, &sdrv));
                CHECK(SetupDiInstallDriverFiles(set, NULL));
                CHECK(SetupDiSetSelectedDriverA(set, NULL, NULL));
            }
            CHECK(SetupDiDestroyDriverInfoList(set, NULL, SPDIT_CLASSDRIVER));

            /* RemoveDeviceInterface marks SPINT_REMOVED while remaining enumerable until DeleteDeviceInterfaceData */
            CHECK(SetupDiRemoveDeviceInterface(set, &ifd));
            CHECK((ifd.Flags & SPINT_REMOVED) && !(ifd.Flags & SPINT_ACTIVE));
            SP_DEVICE_INTERFACE_DATA tmp_if = { sizeof tmp_if };
            CHECK(SetupDiEnumDeviceInterfaces(set, &di, &g_if_t, 0, &tmp_if) && (tmp_if.Flags & SPINT_REMOVED));
            CHECK(SetupDiDeleteDeviceInterfaceData(set, &ifd));
            CHECK(!SetupDiRemoveDeviceInterface(set, &ifd) && GetLastError() == ERROR_NO_SUCH_DEVICE_INTERFACE);
            CHECK(!SetupDiEnumDeviceInterfaces(set, &di, &g_if_t, 0, &tmp_if) && GetLastError() == ERROR_NO_MORE_ITEMS);

            CHECK(SetupDiRemoveDevice(set, &di));
            sel.cbSize = sizeof sel;
            CHECK(!SetupDiGetSelectedDevice(set, &sel) && GetLastError() == ERROR_NO_DEVICE_SELECTED);
            DEVINST gone = 0;
            CHECK(CM_Locate_DevNodeA(&gone, "ROOT\\TITANIA_T386\\0000", 0) == CR_NO_SUCH_DEVNODE);

            /* M1: recreating the same DeviceInstanceId after SetupDiRemoveDevice succeeds */
            {
                SP_DEVINFO_DATA di_re = { sizeof di_re };
                CHECK(SetupDiCreateDeviceInfoA(set, "ROOT\\TITANIA_T386\\0000", &g_sys, "Recreated 386 Device", NULL, 0, &di_re));
                CHECK(SetupDiRegisterDeviceInfo(set, &di_re, 0, NULL, NULL, NULL));
                CHECK(CM_Locate_DevNodeA(&gone, "ROOT\\TITANIA_T386\\0000", 0) == CR_SUCCESS && gone == di_re.DevInst);
                CHECK(SetupDiRemoveDevice(set, &di_re));
            }
        }
        SetupDiDestroyDeviceInfoList(set);
    }

    /* ---- 2. SetupDiGetINFClassA/W, SetupDiInstallClassA/W, CM_Get_Class_Name* ---- */
    {
        write_text(T "\\cls386.inf",
            "; comment line\r\n"
            "[Version]\r\n"
            "Signature=\"$Windows NT$\"\r\n"
            "Class = \"Titania386Class\" ; trailing comment\r\n"
            "ClassGUID = {aabbccdd-1122-3344-5566-778899001122}\r\n"
            "[ClassInstall32]\r\n"
            "AddReg = ClsReg\r\n"
            "[ClsReg]\r\n"
            "HKR,,,0,\"Titania 386 Test Class\"\r\n");
        static const WCHAR u16_inf[] =
            L"\xfeff[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=\"Utf16Class\"\r\nClassGUID={aabbccdd-1122-3344-5566-778899001122}\r\n";
        write_file(T "\\cls386_u16.inf", u16_inf, sizeof u16_inf - 2);
        write_text(T "\\cls386_nover.inf", "[OtherSection]\r\nfoo=bar\r\n");
        write_text(T "\\cls386_badguid.inf", "[Version]\r\nSignature=\"$Windows NT$\"\r\nClassGUID=not-a-guid\r\n");
        write_text(T "\\cls386_guidonly.inf", "[Version]\r\nSignature=\"$Windows NT$\"\r\nClassGUID={745a17a0-74d3-11d0-b6fe-00a0c90f57da}\r\n");

        GUID g = { 0 };
        char na[64]; WCHAR nw[64];
        DWORD req = 0;
        CHECK(!SetupDiGetINFClassA(T "\\cls386.inf", &g, na, 4, &req) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && req == strlen("Titania386Class") + 1);
        CHECK(SetupDiGetINFClassA(T "\\cls386.inf", &g, na, sizeof na, &req) && !strcmp(na, "Titania386Class") && !memcmp(&g, &g_inf_cls, sizeof g));
        memset(&g, 0, sizeof g);
        CHECK(SetupDiGetINFClassW(L"" T "\\cls386_u16.inf", &g, nw, 64, &req) && !lstrcmpW(nw, L"Utf16Class") && !memcmp(&g, &g_inf_cls, sizeof g));
        memset(&g, 0, sizeof g);
        CHECK(SetupDiGetINFClassA(T "\\cls386_guidonly.inf", &g, na, sizeof na, &req) && !strcmp(na, "HIDClass") && !memcmp(&g, &g_hid, sizeof g));
        CHECK(!SetupDiGetINFClassA(T "\\nosuch386.inf", &g, na, sizeof na, &req) && GetLastError() == ERROR_FILE_NOT_FOUND);
        CHECK(!SetupDiGetINFClassA(T "\\cls386_nover.inf", &g, na, sizeof na, &req) && GetLastError() == ERROR_INVALID_DATA);
        CHECK(!SetupDiGetINFClassA(T "\\cls386_badguid.inf", &g, na, sizeof na, &req) && GetLastError() == ERROR_INVALID_PARAMETER);

        /* SetupDiInstallClassA/W + CM_Get_Class_NameA/W/_ExA/_ExW + L3: class-only INF lookup */
        CHECK(!SetupDiInstallClassA(NULL, T "\\cls386.inf", DI_NOVCP, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(SetupDiInstallClassA(NULL, T "\\cls386.inf", 0, NULL));
        CHECK(SetupDiInstallClassW(NULL, L"" T "\\cls386.inf", 0, NULL));
        write_text(T "\\cls386_nameonly.inf", "[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=Titania386Class\r\n");
        memset(&g, 0, sizeof g);
        CHECK(SetupDiGetINFClassA(T "\\cls386_nameonly.inf", &g, na, sizeof na, &req) && !strcmp(na, "Titania386Class") && !memcmp(&g, &g_inf_cls, sizeof g));
        DeleteFileA(T "\\cls386_nameonly.inf");
        ULONG cnl = 4;
        CHECK(CM_Get_Class_NameA((GUID *)&g_inf_cls, na, &cnl, 0) == CR_BUFFER_SMALL && cnl == strlen("Titania386Class") + 1);
        cnl = sizeof na;
        CHECK(CM_Get_Class_NameA((GUID *)&g_inf_cls, na, &cnl, 0) == CR_SUCCESS && !strcmp(na, "Titania386Class"));
        cnl = 64;
        CHECK(CM_Get_Class_Name_ExW((GUID *)&g_inf_cls, nw, &cnl, 0, NULL) == CR_SUCCESS && !lstrcmpW(nw, L"Titania386Class"));
        cnl = sizeof na;
        CHECK(CM_Get_Class_Name_ExA((GUID *)&g_hid, na, &cnl, 0, NULL) == CR_SUCCESS && !strcmp(na, "HIDClass"));
        CHECK(CM_Get_Class_Name_ExA((GUID *)&g_hid, na, &cnl, 0, bogus) == CR_ACCESS_DENIED);
        CHECK(CM_Get_Class_NameA((GUID *)&g_bad, na, &cnl, 0) == CR_NO_SUCH_REGISTRY_KEY);
        CHECK(CM_Get_Class_NameW((GUID *)&g_hid, nw, &cnl, 1) == CR_INVALID_FLAG);
        CHECK(CM_Get_Class_NameW(NULL, nw, &cnl, 0) == CR_INVALID_POINTER);

        RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Class\\{aabbccdd-1122-3344-5566-778899001122}");
        DeleteFileA(T "\\cls386.inf");
        DeleteFileA(T "\\cls386_u16.inf");
        DeleteFileA(T "\\cls386_nover.inf");
        DeleteFileA(T "\\cls386_badguid.inf");
        DeleteFileA(T "\\cls386_guidonly.inf");
    }

    /* ---- Class Image List, Icons, MiniIcons ---- */
    {
        int (WINAPI *pILCount)(HIMAGELIST) = (void *)GetProcAddress(cc, "ImageList_GetImageCount");
        CHECK(pILCount != NULL);

        SP_CLASSIMAGELIST_DATA cil = { 0 };
        cil.cbSize = 4;
        CHECK(!SetupDiGetClassImageList(&cil) && GetLastError() == ERROR_INVALID_USER_BUFFER);
        cil.cbSize = sizeof cil;
        CHECK(SetupDiGetClassImageList(&cil) && cil.ImageList != NULL);
        if (pILCount && cil.ImageList) CHECK(pILCount(cil.ImageList) >= 9);
        INT idx = -1;
        CHECK(SetupDiGetClassImageIndex(&cil, &g_hid, &idx) && idx > 0);
        CHECK(!SetupDiGetClassImageIndex(&cil, &g_bad, &idx) && idx == 0);
        CHECK(SetupDiDestroyClassImageList(&cil) && cil.ImageList == NULL);
        CHECK(!SetupDiDestroyClassImageList(&cil) && GetLastError() == ERROR_INVALID_PARAMETER);

        INT bidx = -1, midx = -1;
        CHECK(SetupDiGetClassBitmapIndex(&g_hid, &bidx) && bidx > 0);
        CHECK(!SetupDiGetClassBitmapIndex(&g_bad, &bidx) && bidx == 0);
        HICON hIcon = NULL;
        CHECK(SetupDiLoadClassIcon(&g_hid, &hIcon, &midx) && hIcon != NULL && midx > 0);
        if (hIcon) {
            ICONINFO ii = { 0 };
            CHECK(GetIconInfo(hIcon, &ii));
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
            if (ii.hbmColor) DeleteObject(ii.hbmColor);
            CHECK(DestroyIcon(hIcon));
        }

        HDC hdc = CreateCompatibleDC(NULL);
        HBITMAP hbm = CreateCompatibleBitmap(hdc, 32, 32);
        HGDIOBJ old = SelectObject(hdc, hbm);
        RECT rc = { 0, 0, 24, 24 };
        RECT rc_bad = { (-2147483647 - 1), 0, 2147483647, 16 };
        RECT rc_edge = { 2147483640, 2147483640, 2147483647, 2147483647 };
        CHECK(SetupDiDrawMiniIcon(hdc, rc, midx, 0) == 16);
        CHECK(SetupDiDrawMiniIcon(hdc, rc, midx, DMI_USERECT | DMI_BKCOLOR) == 24);
        CHECK(SetupDiDrawMiniIcon(hdc, rc_edge, midx, DMI_BKCOLOR) == 16);
        CHECK(SetupDiDrawMiniIcon(hdc, rc_bad, midx, DMI_USERECT) == 0);
        CHECK(SetupDiDrawMiniIcon(NULL, rc, midx, 0) == 0);
        SelectObject(hdc, old);
        DeleteObject(hbm);
        DeleteDC(hdc);
    }

    /* ---- 4. CM_Get_Depth & CM_Get_Depth_Ex ---- */
    {
        DEVINST root = 0, child = 0, grand = 0;
        ULONG depth = 99;
        CHECK(CM_Locate_DevNodeA(&root, NULL, 0) == CR_SUCCESS && root);
        CHECK(CM_Get_Depth(&depth, root, 0) == CR_SUCCESS && depth == 0);
        CHECK(CM_Create_DevNodeA(&child, "ROOT\\TITANIA_DEPTH\\0001", root, 0) == CR_SUCCESS && child);
        CHECK(CM_Create_DevNodeA(&grand, "ROOT\\TITANIA_DEPTH\\0002", child, 0) == CR_SUCCESS && grand);
        CHECK(CM_Get_Depth(&depth, child, 0) == CR_SUCCESS && depth == 1);
        CHECK(CM_Get_Depth_Ex(&depth, grand, 0, NULL) == CR_SUCCESS && depth == 2);
        CHECK(CM_Get_Depth_Ex(&depth, grand, 0, bogus) == CR_ACCESS_DENIED);
        CHECK(CM_Get_Depth(&depth, 0x999999, 0) == CR_INVALID_DEVNODE);
        CHECK(CM_Get_Depth(&depth, root, 1) == CR_INVALID_FLAG);
        CHECK(CM_Get_Depth(NULL, root, 0) == CR_INVALID_POINTER);
    }

    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Enum\\ROOT\\TITANIA_T386");
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Enum\\ROOT\\TITANIA_DEPTH");
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\{22334455-6677-8899-aabb-ccddeeff0386}");
    FreeLibrary(cc);
    FreeLibrary(cm);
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
    CHECK(!prot(NULL, NULL) && GetLastError() == ERROR_BAD_ARGUMENTS);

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
    SetLastError(0xdeadbeef);   /* bug: an unwritable pointer crashed */
    CHECK(!Wow64DisableWow64FsRedirection((void **)8) && GetLastError() == ERROR_NOACCESS && exists("C:\\windows\\system32\\tt_wow.txt"));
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

static void test_driver_store_location(void)
{
    typedef BOOL (WINAPI *loc_w_t)(PCWSTR, const void *, PCWSTR, PWSTR, DWORD, PDWORD);
    typedef BOOL (WINAPI *loc_a_t)(PCSTR, const void *, PCSTR, PSTR, DWORD, PDWORD);
    HMODULE sa = GetModuleHandleA("setupapi.dll");
    loc_w_t locW = (loc_w_t)(void *)GetProcAddress(sa, "SetupGetInfDriverStoreLocationW");
    loc_a_t locA = (loc_a_t)(void *)GetProcAddress(sa, "SetupGetInfDriverStoreLocationA");
    CHECK(locW != NULL && locA != NULL);
    if (!locW || !locA) return;

    write_text(T "\\ds_test.inf", "[Version]\r\nSignature=\"$Windows NT$\"\r\n");

    DWORD req = 0;
    /* Invalid args */
    SetLastError(0);
    CHECK(!locW(NULL, NULL, NULL, NULL, 0, &req) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!locA("", NULL, NULL, NULL, 0, &req) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!locW(L"C:\\setupapi_test\\ds_test.inf", NULL, NULL, NULL, 10, &req) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* Nonexistent INF */
    SetLastError(0);
    CHECK(!locA("C:\\setupapi_test\\no_such_ds.inf", NULL, NULL, NULL, 0, &req) && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* Existing INF (wide): MSDN sizing query returns FALSE + ERROR_INSUFFICIENT_BUFFER, then success */
    req = 0;
    SetLastError(0);
    CHECK(!locW(L"C:\\setupapi_test\\ds_test.inf", NULL, NULL, NULL, 0, &req) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && req > 10);
    WCHAR wbuf[MAX_PATH] = { 0 };
    SetLastError(0);
    CHECK(!locW(L"C:\\setupapi_test\\ds_test.inf", NULL, NULL, wbuf, 4, &req) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(locW(L"C:\\setupapi_test\\ds_test.inf", NULL, NULL, wbuf, MAX_PATH, &req));
    CHECK(wcsstr(wbuf, L"ds_test.inf") != NULL);

    /* Existing INF (ANSI): sizing query + success */
    char abuf[MAX_PATH] = { 0 };
    req = 0;
    SetLastError(0);
    CHECK(!locA("C:\\setupapi_test\\ds_test.inf", NULL, NULL, NULL, 0, &req) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && req > 10);
    CHECK(locA("C:\\setupapi_test\\ds_test.inf", NULL, NULL, abuf, MAX_PATH, &req));
    CHECK(strstr(abuf, "ds_test.inf") != NULL);

    /* Bare name lookup in %windir%\inf */
    char infdir[MAX_PATH], bare_path[MAX_PATH];
    GetWindowsDirectoryA(infdir, MAX_PATH);
    snprintf(bare_path, sizeof bare_path, "%s\\inf\\tt_ds_bare.inf", infdir);
    write_text(bare_path, "[Version]\r\nSignature=\"$Windows NT$\"\r\n");
    abuf[0] = 0;
    CHECK(locA("tt_ds_bare.inf", NULL, NULL, abuf, MAX_PATH, &req) && strstr(abuf, "tt_ds_bare.inf") != NULL);
    DeleteFileA(bare_path);
}

static UINT CALLBACK topic426_copy_cb(PVOID ctx, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    int *seen = (int *)ctx;
    (void)p1; (void)p2;
    if (notif == SPFILENOTIFY_STARTCOPY) { *seen |= 1; return FILEOP_DOIT; }
    if (notif == SPFILENOTIFY_ENDCOPY) { *seen |= 2; return 0; }
    return FILEOP_DOIT;
}

static void test_topic426_cm(void)
{
    HMODULE cm = LoadLibraryA("cfgmgr32.dll");
    HMODULE sa = GetModuleHandleA("setupapi.dll");
    CHECK(cm != NULL && sa != NULL);
    if (!cm || !sa) return;

    /* Verify new CM_* exports resolve in BOTH cfgmgr32.dll and setupapi.dll */
    static const char *const kBoth[] = {
        "CM_Create_Range_List", "CM_Free_Range_List", "CM_Add_Range", "CM_Delete_Range",
        "CM_Dup_Range_List", "CM_First_Range", "CM_Next_Range", "CM_Find_Range",
        "CM_Intersect_Range_List", "CM_Invert_Range_List", "CM_Merge_Range_List", "CM_Test_Range_Available",
        "CM_Add_Empty_Log_Conf", "CM_Free_Log_Conf", "CM_Free_Log_Conf_Handle",
        "CM_Get_First_Log_Conf", "CM_Get_Next_Log_Conf", "CM_Get_Log_Conf_Priority",
        "CM_Add_Res_Des", "CM_Modify_Res_Des", "CM_Free_Res_Des", "CM_Free_Res_Des_Handle",
        "CM_Get_Next_Res_Des", "CM_Get_Res_Des_Data", "CM_Get_Res_Des_Data_Size",
        "CM_Detect_Resource_Conflict", "CM_Query_Resource_Conflict_List",
        "CM_Free_Resource_Conflict_Handle", "CM_Get_Resource_Conflict_Count",
        "CM_Get_Resource_Conflict_DetailsA", "CM_Get_Resource_Conflict_DetailsW",
        "CM_Get_Global_State", "CM_Get_Hardware_Profile_InfoW", "CM_Get_HW_Prof_FlagsW",
        "CM_Set_HW_Prof_FlagsW", "CM_Add_IDW", "CM_Enable_DevNode", "CM_Disable_DevNode",
        "CM_Is_Version_Available", "CM_Is_Dock_Station_Present", "CM_Set_DevNode_Problem"
    };
    for (size_t i = 0; i < sizeof(kBoth) / sizeof(kBoth[0]); i++) {
        CHECK(GetProcAddress(cm, kBoth[i]) != NULL);
        CHECK(GetProcAddress(sa, kBoth[i]) != NULL);
    }

    /* ---- 1. Range Lists ---- */
    {
        RANGE_LIST rl1 = 0, rl2 = 0, rl3 = 0;
        CHECK(CM_Create_Range_List(NULL, 0) == CR_INVALID_POINTER);
        CHECK(CM_Create_Range_List(&rl1, 1) == CR_INVALID_FLAG);
        CHECK(CM_Create_Range_List(&rl1, 0) == CR_SUCCESS && rl1 != 0);
        CHECK(CM_Create_Range_List(&rl2, 0) == CR_SUCCESS && rl2 != 0);
        CHECK(CM_Create_Range_List(&rl3, 0) == CR_SUCCESS && rl3 != 0);

        /* Invalid range / flags */
        CHECK(CM_Add_Range(20, 10, rl1, 0) == CR_INVALID_RANGE);
        CHECK(CM_Add_Range(10, 20, rl1, 0xFF) == CR_INVALID_FLAG);
        CHECK(CM_Add_Range(10, 20, 0, 0) == CR_INVALID_RANGE_LIST);

        /* Add, merge overlapping and adjacent intervals */
        CHECK(CM_Add_Range(0x1000, 0x1FFF, rl1, CM_ADD_RANGE_ADDIFCONFLICT) == CR_SUCCESS);
        CHECK(CM_Add_Range(0x2000, 0x2FFF, rl1, CM_ADD_RANGE_ADDIFCONFLICT) == CR_SUCCESS); /* adjacent -> [0x1000, 0x2FFF] */
        CHECK(CM_Add_Range(0x5000, 0x5FFF, rl1, CM_ADD_RANGE_ADDIFCONFLICT) == CR_SUCCESS);
        CHECK(CM_Add_Range(0x2500, 0x3500, rl1, CM_ADD_RANGE_DONOTADDIFCONFLICT) == CR_FAILURE);
        CHECK(CM_Add_Range(0x6000, 0x6FFF, rl1, CM_ADD_RANGE_DONOTADDIFCONFLICT) == CR_SUCCESS); /* adjacent non-overlapping -> [0x5000, 0x6FFF] */

        /* Test availability */
        CHECK(CM_Test_Range_Available(0x0000, 0x0FFF, rl1, 0) == CR_SUCCESS);
        CHECK(CM_Test_Range_Available(0x3000, 0x4FFF, rl1, 0) == CR_SUCCESS);
        CHECK(CM_Test_Range_Available(0x2FFF, 0x3000, rl1, 0) == CR_FAILURE);
        CHECK(CM_Test_Range_Available(0x5500, 0x5600, rl1, 0) == CR_FAILURE);

        /* First / Next enumeration */
        DWORDLONG s = 0, e = 0;
        RANGE_ELEMENT el = 0;
        CHECK(CM_First_Range(rl1, &s, &e, &el, 0) == CR_SUCCESS && s == 0x1000 && e == 0x2FFF && el != 0);
        CHECK(CM_Next_Range(&el, &s, &e, 0) == CR_SUCCESS && s == 0x5000 && e == 0x6FFF);
        CHECK(CM_Next_Range(&el, &s, &e, 0) == CR_FAILURE && el == 0);

        /* Find range with alignment (both stride and MR_Align mask forms) */
        DWORDLONG found = 0;
        CHECK(CM_Find_Range(&found, 0x1000, 0x1000, 0x1000, 0xFFFF, rl1, 0) == CR_SUCCESS && found == 0x3000);
        CHECK(CM_Find_Range(&found, 0x1001, 0x2000, ~0xFFFULL, 0xFFFF, rl1, 0) == CR_SUCCESS && found == 0x3000);
        CHECK(CM_Find_Range(&found, 0x1000, 0x3000, 0x1000, 0xFFFF, rl1, 0) == CR_SUCCESS && found == 0x7000);
        CHECK(CM_Find_Range(&found, 0x1000, 0x3000, 0x1000, 0x6FFF, rl1, 0) == CR_FAILURE);

        /* Delete middle of interval -> splits into two */
        CHECK(CM_Delete_Range(0x1800, 0x27FF, rl1, 0) == CR_SUCCESS);
        CHECK(CM_First_Range(rl1, &s, &e, &el, 0) == CR_SUCCESS && s == 0x1000 && e == 0x17FF);
        CHECK(CM_Next_Range(&el, &s, &e, 0) == CR_SUCCESS && s == 0x2800 && e == 0x2FFF);
        CHECK(CM_Next_Range(&el, &s, &e, 0) == CR_SUCCESS && s == 0x5000 && e == 0x6FFF);
        CHECK(CM_Next_Range(&el, &s, &e, 0) == CR_FAILURE);

        /* Dup, Intersect, Merge, Invert (including UINT64_MAX boundary) */
        CHECK(CM_Dup_Range_List(rl1, rl2, 0) == CR_SUCCESS);
        CHECK(CM_Add_Range(0x2C00, 0x5500, rl3, 0) == CR_SUCCESS);
        CHECK(CM_Intersect_Range_List(rl1, rl3, rl2, 0) == CR_SUCCESS);
        CHECK(CM_First_Range(rl2, &s, &e, &el, 0) == CR_SUCCESS && s == 0x2C00 && e == 0x2FFF);
        CHECK(CM_Next_Range(&el, &s, &e, 0) == CR_SUCCESS && s == 0x5000 && e == 0x5500);
        CHECK(CM_Next_Range(&el, &s, &e, 0) == CR_FAILURE);

        /* Merge with DONOTADDIFCONFLICT fails on overlap, succeeds on disjoint */
        CHECK(CM_Merge_Range_List(rl1, rl3, rl2, CM_ADD_RANGE_DONOTADDIFCONFLICT) == CR_FAILURE);
        CHECK(CM_Merge_Range_List(rl1, rl3, rl2, CM_ADD_RANGE_ADDIFCONFLICT) == CR_SUCCESS);
        CHECK(CM_First_Range(rl2, &s, &e, &el, 0) == CR_SUCCESS && s == 0x1000 && e == 0x17FF);
        CHECK(CM_Next_Range(&el, &s, &e, 0) == CR_SUCCESS && s == 0x2800 && e == 0x6FFF);
        CHECK(CM_Next_Range(&el, &s, &e, 0) == CR_FAILURE);

        /* Invert up to 0x7FFF and UINT64_MAX edge */
        CHECK(CM_Invert_Range_List(rl2, rl3, 0x7FFF, 0) == CR_SUCCESS);
        CHECK(CM_First_Range(rl3, &s, &e, &el, 0) == CR_SUCCESS && s == 0 && e == 0x0FFF);
        CHECK(CM_Next_Range(&el, &s, &e, 0) == CR_SUCCESS && s == 0x1800 && e == 0x27FF);
        CHECK(CM_Next_Range(&el, &s, &e, 0) == CR_SUCCESS && s == 0x7000 && e == 0x7FFF);
        CHECK(CM_Next_Range(&el, &s, &e, 0) == CR_FAILURE);

        CHECK(CM_Add_Range(0xFFFFFFFFFFFFFFF0ULL, 0xFFFFFFFFFFFFFFFFULL, rl3, 0) == CR_SUCCESS);
        CHECK(CM_Invert_Range_List(rl3, rl3, 0xFFFFFFFFFFFFFFFFULL, 0) == CR_SUCCESS);
        CHECK(CM_Test_Range_Available(0xFFFFFFFFFFFFFFF0ULL, 0xFFFFFFFFFFFFFFFFULL, rl3, 0) == CR_SUCCESS);

        CHECK(CM_Free_Range_List(rl1, 0) == CR_SUCCESS);
        CHECK(CM_Free_Range_List(rl1, 0) == CR_INVALID_RANGE_LIST);
        CHECK(CM_Free_Range_List(rl2, 0) == CR_SUCCESS);
        CHECK(CM_Free_Range_List(rl3, 0) == CR_SUCCESS);
    }

    /* ---- 2. LogConf, ResDes & Resource Conflict Detection ---- */
    {
        DEVINST root = 0, dev1 = 0, dev2 = 0;
        CHECK(CM_Locate_DevNodeW(&root, NULL, CM_LOCATE_DEVNODE_NORMAL) == CR_SUCCESS && root != 0);
        CHECK(CM_Create_DevNodeW(&dev1, (DEVINSTID_W)L"ROOT\\TITANIA_CM426\\0001", root, CM_CREATE_DEVNODE_PHANTOM) == CR_SUCCESS);
        CHECK(CM_Create_DevNodeW(&dev2, (DEVINSTID_W)L"ROOT\\TITANIA_CM426\\0002", root, CM_CREATE_DEVNODE_PHANTOM) == CR_SUCCESS);

        LOG_CONF lc_hi = 0, lc_lo = 0, lc_first = 0, lc_next = 0;
        CHECK(CM_Get_First_Log_Conf(&lc_first, dev1, ALLOC_LOG_CONF) == CR_NO_MORE_LOG_CONF);
        CHECK(CM_Add_Empty_Log_Conf(&lc_lo, dev1, 0x2000, ALLOC_LOG_CONF) == CR_SUCCESS);
        CHECK(CM_Add_Empty_Log_Conf(&lc_hi, dev1, 0x1000, ALLOC_LOG_CONF) == CR_SUCCESS);

        PRIORITY pri = 0;
        CHECK(CM_Get_First_Log_Conf(&lc_first, dev1, ALLOC_LOG_CONF) == CR_SUCCESS);
        CHECK(CM_Get_Log_Conf_Priority(lc_first, &pri, 0) == CR_SUCCESS && pri == 0x1000);
        CHECK(CM_Get_Next_Log_Conf(&lc_next, lc_first, 0) == CR_SUCCESS);
        CHECK(CM_Get_Log_Conf_Priority(lc_next, &pri, 0) == CR_SUCCESS && pri == 0x2000);
        CHECK(CM_Get_Next_Log_Conf(&lc_next, lc_next, 0) == CR_NO_MORE_LOG_CONF);

        /* Add Mem + IO resource descriptors to dev1's ALLOC_LOG_CONF */
        MEM_DES mem1;
        memset(&mem1, 0, sizeof(mem1));
        mem1.MD_Count = 0; mem1.MD_Type = MType_Range;
        mem1.MD_Alloc_Base = 0xFE000000ULL; mem1.MD_Alloc_End = 0xFE00FFFFULL;
        RES_DES rd1 = 0, rd2 = 0, rd_mod = 0, rd_cur = 0, rd_prev = 0;
        CHECK(CM_Add_Res_Des(&rd1, lc_hi, ResType_Mem, &mem1, sizeof(mem1), 0) == CR_SUCCESS && rd1 != 0);

        IO_DES io1;
        memset(&io1, 0, sizeof(io1));
        io1.IOD_Alloc_Base = 0x03F8; io1.IOD_Alloc_End = 0x03FF;
        CHECK(CM_Add_Res_Des(&rd2, lc_hi, ResType_IO, &io1, sizeof(io1), 0) == CR_SUCCESS && rd2 != 0);

        /* Enumerate & read data */
        RESOURCEID rid = 0;
        ULONG sz = 0;
        CHECK(CM_Get_Next_Res_Des(&rd_cur, lc_hi, ResType_All, &rid, 0) == CR_SUCCESS && rid == ResType_Mem);
        CHECK(CM_Get_Res_Des_Data_Size(&sz, rd_cur, 0) == CR_SUCCESS && sz == sizeof(mem1));
        MEM_DES mem_out;
        memset(&mem_out, 0, sizeof(mem_out));
        CHECK(CM_Get_Res_Des_Data(rd_cur, &mem_out, 4, 0) == CR_BUFFER_SMALL);
        CHECK(CM_Get_Res_Des_Data(rd_cur, &mem_out, sizeof(mem_out), 0) == CR_SUCCESS &&
              mem_out.MD_Alloc_Base == 0xFE000000ULL && mem_out.MD_Alloc_End == 0xFE00FFFFULL);
        CHECK(CM_Free_Res_Des_Handle(rd_cur) == CR_SUCCESS);

        /* Filter by ResType_IO */
        CHECK(CM_Get_Next_Res_Des(&rd_cur, lc_hi, ResType_IO, &rid, 0) == CR_SUCCESS && rid == ResType_IO);
        CHECK(CM_Free_Res_Des_Handle(rd_cur) == CR_SUCCESS);

        /* Modify ResDes */
        mem1.MD_Alloc_End = 0xFE01FFFFULL;
        CHECK(CM_Modify_Res_Des(&rd_mod, rd1, ResType_Mem, &mem1, sizeof(mem1), 0) == CR_SUCCESS);
        CHECK(CM_Get_Res_Des_Data(rd_mod, &mem_out, sizeof(mem_out), 0) == CR_SUCCESS &&
              mem_out.MD_Alloc_End == 0xFE01FFFFULL);

        /* Conflict detection from dev2 against dev1's ALLOC_LOG_CONF */
        MEM_DES probe_hit = mem1;
        probe_hit.MD_Alloc_Base = 0xFE010000ULL; probe_hit.MD_Alloc_End = 0xFE020000ULL;
        BOOL conflict = FALSE;
        CHECK(CM_Detect_Resource_Conflict(dev2, ResType_Mem, &probe_hit, sizeof(probe_hit), &conflict, 0) == CR_SUCCESS && conflict == TRUE);
        MEM_DES probe_miss = mem1;
        probe_miss.MD_Alloc_Base = 0xFE050000ULL; probe_miss.MD_Alloc_End = 0xFE05FFFFULL;
        CHECK(CM_Detect_Resource_Conflict(dev2, ResType_Mem, &probe_miss, sizeof(probe_miss), &conflict, 0) == CR_SUCCESS && conflict == FALSE);

        CONFLICT_LIST cl = 0;
        ULONG ccnt = 0;
        CHECK(CM_Query_Resource_Conflict_List(&cl, dev2, ResType_Mem, &probe_hit, sizeof(probe_hit), 0, NULL) == CR_SUCCESS && cl != 0);
        CHECK(CM_Get_Resource_Conflict_Count(cl, &ccnt) == CR_SUCCESS && ccnt == 1);
        CONFLICT_DETAILS_W cdw;
        memset(&cdw, 0, sizeof(cdw));
        cdw.CD_ulSize = 4;
        CHECK(CM_Get_Resource_Conflict_DetailsW(cl, 0, &cdw) == CR_INVALID_STRUCTURE_SIZE);
        cdw.CD_ulSize = sizeof(cdw);
        cdw.CD_ulMask = CM_CDMASK_DEVINST | CM_CDMASK_FLAGS | CM_CDMASK_DESCRIPTION;
        CHECK(CM_Get_Resource_Conflict_DetailsW(cl, 0, &cdw) == CR_SUCCESS &&
              cdw.CD_dnDevInst == dev1 && wcsstr(cdw.CD_szDescription, L"TITANIA_CM426") != NULL);
        CONFLICT_DETAILS_A cda;
        memset(&cda, 0, sizeof(cda));
        cda.CD_ulSize = sizeof(cda);
        cda.CD_ulMask = CM_CDMASK_DEVINST | CM_CDMASK_DESCRIPTION;
        CHECK(CM_Get_Resource_Conflict_DetailsA(cl, 0, &cda) == CR_SUCCESS &&
              cda.CD_dnDevInst == dev1 && strstr(cda.CD_szDescription, "TITANIA_CM426") != NULL);
        CHECK(CM_Get_Resource_Conflict_DetailsA(cl, 1, &cda) == CR_INVALID_INDEX);
        CHECK(CM_Free_Resource_Conflict_Handle(cl) == CR_SUCCESS);
        CHECK(CM_Free_Resource_Conflict_Handle(cl) == CR_INVALID_CONFLICT_LIST);

        /* Free ResDes and LogConf */
        CHECK(CM_Free_Res_Des(&rd_prev, rd2, 0) == CR_SUCCESS && rd_prev != 0);
        CHECK(CM_Free_Res_Des_Handle(rd_prev) == CR_SUCCESS);
        CHECK(CM_Free_Res_Des_Handle(rd2) == CR_SUCCESS);
        CHECK(CM_Free_Res_Des_Handle(rd_mod) == CR_SUCCESS);
        CHECK(CM_Free_Res_Des_Handle(rd1) == CR_SUCCESS);
        CHECK(CM_Free_Log_Conf(lc_hi, 0) == CR_SUCCESS);
        CHECK(CM_Free_Log_Conf(lc_lo, 0) == CR_SUCCESS);
        CHECK(CM_Free_Log_Conf_Handle(lc_hi) == CR_SUCCESS);
        CHECK(CM_Free_Log_Conf_Handle(lc_lo) == CR_SUCCESS);
        CHECK(CM_Free_Log_Conf_Handle(lc_first) == CR_SUCCESS);
        CHECK(CM_Free_Log_Conf_Handle(lc_next) == CR_SUCCESS);

        /* ---- 3. Global state, HW profiles, flags, Add_ID, devnode state ---- */
        ULONG gstate = 0;
        CHECK(CM_Get_Global_State(&gstate, 0) == CR_SUCCESS &&
              (gstate & (CM_GLOBAL_STATE_CAN_DO_UI | CM_GLOBAL_STATE_SERVICES_AVAILABLE)) ==
              (CM_GLOBAL_STATE_CAN_DO_UI | CM_GLOBAL_STATE_SERVICES_AVAILABLE));
        CHECK(CM_Get_Global_State_Ex(&gstate, 0, (HMACHINE)(ULONG_PTR)1) == CR_ACCESS_DENIED);

        HWPROFILEINFO_W hpw;
        memset(&hpw, 0, sizeof(hpw));
        CHECK(CM_Get_Hardware_Profile_InfoW(0, &hpw, 0) == CR_SUCCESS &&
              hpw.HWPI_ulHWProfile == 1 && !wcscmp(hpw.HWPI_szFriendlyName, L"Profile 0001"));
        CHECK(CM_Get_Hardware_Profile_InfoW(0xFFFFFFFFu, &hpw, 0) == CR_SUCCESS && hpw.HWPI_ulHWProfile == 1);
        CHECK(CM_Get_Hardware_Profile_InfoW(1, &hpw, 0) == CR_NO_MORE_HW_PROFILES);
        HWPROFILEINFO_A hpa;
        memset(&hpa, 0, sizeof(hpa));
        CHECK(CM_Get_Hardware_Profile_InfoA(0, &hpa, 0) == CR_SUCCESS &&
              hpa.HWPI_ulHWProfile == 1 && !strcmp(hpa.HWPI_szFriendlyName, "Profile 0001"));

        ULONG pflags = 0x99;
        CHECK(CM_Get_HW_Prof_FlagsW((DEVINSTID_W)L"ROOT\\TITANIA_CM426\\0001", 0, &pflags, 0) == CR_SUCCESS && pflags == 0);
        CHECK(CM_Set_HW_Prof_FlagsW((DEVINSTID_W)L"ROOT\\TITANIA_CM426\\0001", 0, 1 /* CSCONFIGFLAG_DISABLED */, 0) == CR_SUCCESS);
        CHECK(CM_Get_HW_Prof_FlagsA((DEVINSTID_A)"ROOT\\TITANIA_CM426\\0001", 1, &pflags, 0) == CR_SUCCESS && pflags == 1);
        CHECK(CM_Set_HW_Prof_FlagsA((DEVINSTID_A)"ROOT\\TITANIA_CM426\\0001", 0, 0, 0) == CR_SUCCESS);

        CHECK(CM_Add_IDW(dev1, (WCHAR *)L"TITANIA\\HWID_426", CM_ADD_ID_HARDWARE) == CR_SUCCESS);
        WCHAR hwbuf[128] = { 0 };
        ULONG hwlen = sizeof(hwbuf), hwtype = 0;
        CHECK(CM_Get_DevNode_Registry_PropertyW(dev1, CM_DRP_HARDWAREID, &hwtype, hwbuf, &hwlen, 0) == CR_SUCCESS &&
              wcsstr(hwbuf, L"TITANIA\\HWID_426") != NULL);

        CHECK(CM_Is_Version_Available(0x0400) == TRUE);
        CHECK(CM_Is_Version_Available(0x0500) == FALSE);
        CHECK(CM_Is_Version_Available_Ex(0x0400, (HMACHINE)(ULONG_PTR)1) == FALSE);
        BOOL docked = TRUE;
        CHECK(CM_Is_Dock_Station_Present(&docked) == CR_SUCCESS && docked == FALSE);
        CHECK(CM_Disable_DevNode(dev1, 0) == CR_SUCCESS);
        CHECK(CM_Enable_DevNode(dev1, 0) == CR_SUCCESS);
        CHECK(CM_Setup_DevNode(dev1, CM_SETUP_DEVNODE_READY) == CR_SUCCESS);
        CHECK(CM_Set_DevNode_Problem(dev1, 22, 0) == CR_SUCCESS);
        CHECK(CM_Set_DevNode_Problem(dev1, 0, 0) == CR_SUCCESS);
        CHECK(CM_Run_Detection(0) == CR_SUCCESS);
        ULONG arb_sz = 99;
        CHECK(CM_Query_Arbitrator_Free_Size(&arb_sz, dev1, ResType_Mem, 0) == CR_SUCCESS && arb_sz == 0);
        CHECK(CM_Query_Arbitrator_Free_Data(NULL, 0, dev1, ResType_Mem, 0) == CR_SUCCESS);
        CHECK(CM_Register_Device_Driver(dev1, 0) == CR_SUCCESS);
        PNP_VETO_TYPE veto = 99;
        WCHAR vname[32] = L"old";
        CHECK(CM_Query_And_Remove_SubTreeW(dev1, &veto, vname, 32, 0) == CR_SUCCESS && veto == 0 && vname[0] == 0);
        CHECK(CM_Request_Device_EjectW(dev1, &veto, vname, 32, 0) == CR_SUCCESS && veto == 0 && vname[0] == 0);

        /* CM_Delete_Class_Key on an existing temp class key with subkey (review #1) */
        {
            GUID tmp_cls = { 0x42601234, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa } };
            HKEY hk = NULL, hksub = NULL;
            CHECK(RegCreateKeyExA(HKEY_LOCAL_MACHINE,
                  "SYSTEM\\CurrentControlSet\\Control\\Class\\{42601234-1111-2222-3344-5566778899AA}",
                  0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0);
            CHECK(RegCreateKeyExA(hk, "0000", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hksub, NULL) == 0);
            if (hksub) RegCloseKey(hksub);
            if (hk) RegCloseKey(hk);
            CHECK(CM_Delete_Class_Key(&tmp_cls, CM_DELETE_CLASS_SUBKEYS) == CR_SUCCESS);
            CHECK(CM_Delete_Class_Key(&tmp_cls, CM_DELETE_CLASS_SUBKEYS) == CR_NO_SUCH_REGISTRY_KEY);
        }

        RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Enum\\ROOT\\TITANIA_CM426");
    }
    FreeLibrary(cm);
}

static void test_topic426_setupapi(void)
{
    /* ---- 1. Disk Space Lists ---- */
    {
        HDSKSPC dsl = SetupCreateDiskSpaceListW(NULL, 0, SPDSL_IGNORE_DISK | SPDSL_DISALLOW_NEGATIVE_ADJUST);
        CHECK(dsl != NULL);
        CHECK(SetupCreateDiskSpaceListW((void *)1, 0, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);

        CHECK(SetupAddToDiskSpaceListW(dsl, L"C:\\setupapi_test\\f1.bin", 4096, FILEOP_COPY, NULL, 0));
        CHECK(SetupAddToDiskSpaceListA(dsl, "C:\\setupapi_test\\f2.bin", 8192, FILEOP_COPY, NULL, 0));
        CHECK(SetupAddToDiskSpaceListW(dsl, L"D:\\other\\f3.bin", 2048, FILEOP_COPY, NULL, 0));
        /* Re-adding same file replaces its previous size */
        CHECK(SetupAddToDiskSpaceListW(dsl, L"C:\\setupapi_test\\f1.bin", 1024, FILEOP_COPY, NULL, 0));

        LONGLONG req_c = 0, req_d = 0, req_z = 0;
        /* File sizes are rounded up to 4096-byte clusters: f1=1024->4096, f2=8192->8192, f3=2048->4096 */
        CHECK(SetupQuerySpaceRequiredOnDriveW(dsl, L"C:", &req_c, NULL, 0) && req_c == 12288);
        CHECK(!SetupQuerySpaceRequiredOnDriveA(dsl, "d:\\", &req_d, NULL, 0) && GetLastError() == ERROR_INVALID_DRIVE);
        CHECK(SetupQuerySpaceRequiredOnDriveA(dsl, "d:", &req_d, NULL, 0) && req_d == 4096);
        CHECK(!SetupQuerySpaceRequiredOnDriveW(dsl, L"Z:", &req_z, NULL, 0) && GetLastError() == ERROR_INVALID_DRIVE);

        /* Adjust + negative adjust disallowed check */
        CHECK(SetupAdjustDiskSpaceListW(dsl, L"C:", 500, NULL, 0));
        CHECK(!SetupAdjustDiskSpaceListW(dsl, L"C:", -100, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(SetupQuerySpaceRequiredOnDriveW(dsl, L"C:", &req_c, NULL, 0) && req_c == 12788);

        /* Query drives MULTI_SZ (Windows lowercases drive specs) */
        WCHAR drvs[64] = { 0 };
        DWORD dreq = 0;
        CHECK(SetupQueryDrivesInDiskSpaceListW(dsl, NULL, 0, &dreq) && dreq == 7); /* "c:\0d:\0\0" */
        CHECK(SetupQueryDrivesInDiskSpaceListW(dsl, drvs, 64, &dreq) &&
              !wcscmp(drvs, L"c:") && !wcscmp(drvs + 3, L"d:") && drvs[6] == 0);

        /* Duplicate & independent remove */
        HDSKSPC dup = SetupDuplicateDiskSpaceListW(dsl, NULL, 0, 0);
        CHECK(dup != NULL);
        CHECK(SetupRemoveFromDiskSpaceListW(dsl, L"C:\\setupapi_test\\f2.bin", FILEOP_COPY, NULL, 0));
        CHECK(SetupQuerySpaceRequiredOnDriveW(dsl, L"C:", &req_c, NULL, 0) && req_c == 4596);
        CHECK(SetupQuerySpaceRequiredOnDriveW(dup, L"C:", &req_c, NULL, 0) && req_c == 12788);

        CHECK(SetupDestroyDiskSpaceList(dup));
        CHECK(SetupDestroyDiskSpaceList(dsl));
        CHECK(!SetupDestroyDiskSpaceList(dsl) && GetLastError() == ERROR_INVALID_HANDLE);
    }

    /* ---- 2. Source Lists ---- */
    {
        const WCHAR *init_list[] = { L"C:\\src_a", L"C:\\src_b" };
        CHECK(SetupSetSourceListW(SRCLIST_USER, init_list, 2));
        CHECK(SetupAddToSourceListW(SRCLIST_USER | SRCLIST_APPEND, L"C:\\src_c"));
        CHECK(SetupAddToSourceListW(SRCLIST_USER, L"C:\\src_front"));

        PCWSTR *out_list = NULL;
        UINT cnt = 0;
        CHECK(SetupQuerySourceListW(SRCLIST_USER, &out_list, &cnt) && cnt == 4 && out_list != NULL);
        if (out_list && cnt == 4) {
            CHECK(!wcscmp(out_list[0], L"C:\\src_front"));
            CHECK(!wcscmp(out_list[1], L"C:\\src_a"));
            CHECK(!wcscmp(out_list[3], L"C:\\src_c"));
        }
        CHECK(SetupFreeSourceListW(&out_list, cnt) && out_list == NULL);

        /* Temporary source list overrides default query until cancelled */
        const WCHAR *tmp_list[] = { L"C:\\tmp_only" };
        CHECK(SetupSetSourceListW(SRCLIST_TEMPORARY, tmp_list, 1));
        CHECK(SetupQuerySourceListW(0, &out_list, &cnt) && cnt == 1 && !wcscmp(out_list[0], L"C:\\tmp_only"));
        CHECK(SetupFreeSourceListW(&out_list, cnt));
        CHECK(SetupCancelTemporarySourceList());
        CHECK(SetupRemoveFromSourceListW(SRCLIST_USER, L"C:\\src_front"));
        CHECK(SetupQuerySourceListW(SRCLIST_USER, &out_list, &cnt) && cnt == 3);
        CHECK(SetupFreeSourceListW(&out_list, cnt));
    }

    /* ---- 3. SetupLog & FileLog ---- */
    {
        CHECK(SetupOpenLog(TRUE));
        CHECK(SetupLogErrorW(L"Topic 426 info entry", LogSevInformation));
        CHECK(SetupLogErrorA("Topic 426 warn entry", LogSevWarning));
        CHECK(!SetupLogErrorA("bad sev", LogSevMaximum));
        SetupCloseLog();

        HSPFILELOG fl = SetupInitializeFileLogW(L"" T "\\t426_filelog.log", SPFILELOG_FORCENEW);
        CHECK(fl != INVALID_HANDLE_VALUE);
        CHECK(SetupLogFileW(fl, L"MySec", L"src.dll", L"C:\\setupapi_test\\dst.dll", 0x1234ABCDu,
                            L"disk1.tag", L"Disk 1", L"extra-meta", 0));
        WCHAR qbuf[128] = { 0 };
        DWORD qreq = 0;
        CHECK(SetupQueryFileLogW(fl, L"MySec", L"C:\\setupapi_test\\dst.dll", SetupFileLogSourceFilename, qbuf, 128, &qreq) &&
              !wcscmp(qbuf, L"src.dll"));
        CHECK(SetupQueryFileLogW(fl, L"MySec", L"C:\\setupapi_test\\dst.dll", SetupFileLogChecksum, qbuf, 128, &qreq) &&
              !_wcsicmp(qbuf, L"1234abcd"));
        CHECK(SetupQueryFileLogW(fl, L"MySec", L"C:\\setupapi_test\\dst.dll", SetupFileLogDiskTagfile, qbuf, 128, &qreq) &&
              !wcscmp(qbuf, L"disk1.tag"));
        CHECK(SetupQueryFileLogW(fl, L"MySec", L"C:\\setupapi_test\\dst.dll", SetupFileLogDiskDescription, qbuf, 128, &qreq) &&
              !wcscmp(qbuf, L"Disk 1"));
        CHECK(SetupQueryFileLogW(fl, L"MySec", L"C:\\setupapi_test\\dst.dll", SetupFileLogOtherInfo, qbuf, 128, &qreq) &&
              !wcscmp(qbuf, L"extra-meta"));
        CHECK(SetupTerminateFileLog(fl));

        /* Reopen query-only and verify persistence on disk */
        fl = SetupInitializeFileLogW(L"" T "\\t426_filelog.log", SPFILELOG_QUERYONLY);
        CHECK(fl != INVALID_HANDLE_VALUE);
        CHECK(SetupQueryFileLogW(fl, L"MySec", L"C:\\setupapi_test\\dst.dll", SetupFileLogSourceFilename, qbuf, 128, &qreq) &&
              !wcscmp(qbuf, L"src.dll"));
        CHECK(!SetupLogFileW(fl, L"MySec", L"a", L"b", 0, NULL, NULL, NULL, 0) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(SetupTerminateFileLog(fl));
        DeleteFileA(T "\\t426_filelog.log");
    }

    /* ---- 4. Compression Info (uncompressed, LZ SZDD + fallback, CAB) ---- */
    {
        write_text(T "\\comp_plain.txt", "hello uncompressed world");
        WCHAR actual[MAX_PATH] = { 0 };
        DWORD req = 0, ssz = 0, dsz = 0;
        UINT ctype = 99;
        CHECK(SetupGetFileCompressionInfoExW(L"" T "\\comp_plain.txt", actual, MAX_PATH, &req, &ssz, &dsz, &ctype) &&
              ctype == FILE_COMPRESSION_NONE && ssz == 24 && dsz == 24);

        /* Synthetic LZ SZDD header: 8-byte magic + 'A' + 't' + uint32 uncompressed size (1234) */
        static const BYTE szdd[16] = { 'S','Z','D','D', 0x88,0xF0,0x27,0x33, 'A','t', 0xD2,0x04,0x00,0x00, 0xFF, 0x41 };
        write_file(T "\\comp_lz.tx_", szdd, sizeof(szdd));
        /* Querying comp_lz.txt should automatically find comp_lz.tx_ */
        CHECK(SetupGetFileCompressionInfoExW(L"" T "\\comp_lz.txt", actual, MAX_PATH, &req, &ssz, &dsz, &ctype) &&
              ctype == FILE_COMPRESSION_WINLZA && ssz == sizeof(szdd) && dsz == 1234 &&
              wcsstr(actual, L"comp_lz.tx_") != NULL);

        /* CAB file via make_cab */
        BYTE cab_buf[512];
        const char *cnames[] = { "inside.dat" };
        const char *cdatas[] = { "0123456789ABCDEF0123456789ABCDEF" };
        size_t csz = make_cab(cab_buf, cnames, cdatas, 1);
        write_file(T "\\comp_test.cab", cab_buf, csz);
        CHECK(SetupGetFileCompressionInfoExW(L"" T "\\comp_test.cab", actual, MAX_PATH, &req, &ssz, &dsz, &ctype) &&
              (ctype == FILE_COMPRESSION_NTCAB || ctype == FILE_COMPRESSION_MSZIP) &&
              ssz == (DWORD)csz && dsz == 32);

        /* Non-Ex allocates via LocalAlloc; Ex accepts optional NULL size/type out params (review #3) */
        req = 0;
        /* a size query fails but reports the length (Wine setupapi misc.c test_SetupGetFileCompressionInfoEx) */
        CHECK(!SetupGetFileCompressionInfoExW(L"" T "\\comp_plain.txt", NULL, 0, &req, NULL, NULL, NULL) && req > 10);
        WCHAR *alloc_name = NULL;
        CHECK(SetupGetFileCompressionInfoW(L"" T "\\comp_plain.txt", &alloc_name, &ssz, &dsz, &ctype) == 0 &&
              alloc_name != NULL && ctype == FILE_COMPRESSION_NONE);
        if (alloc_name) LocalFree(alloc_name);

        DeleteFileA(T "\\comp_plain.txt");
        DeleteFileA(T "\\comp_lz.tx_");
        DeleteFileA(T "\\comp_test.cab");
    }

    /* ---- 5. INF queries, file install, queue flags, non-interactive mode ---- */
    {
        CreateDirectoryA(T "\\inf_dir426", NULL);
        write_text(T "\\inf_dir426\\sample426.inf",
            "[Version]\r\n"
            "Signature=\"$Windows NT$\"\r\n"
            "CatalogFile=sample426.cat\r\n"
            "CatalogFile.NTx86=sample426_x86.cat\r\n"
            "[DestinationDirs]\r\n"
            "DefaultDestDir=10,SubDef\r\n"
            "MyFiles=11,SubSys\r\n"
            "[SourceDisksNames]\r\n"
            "1=\"Test Media One\",disk1.cab,,\\media1\r\n"
            "[SourceDisksFiles]\r\n"
            "payload.dat=1,subdir1,4096\r\n"
            "[MyFiles]\r\n"
            "payload.dat\r\n"
            "[EmptyFiles]\r\n"
            "[DefaultInstall]\r\n"
            "CopyFiles=MyFiles\r\n");

        /* SetupGetInfFileListW */
        WCHAR listbuf[256] = { 0 };
        DWORD lreq = 0;
        CHECK(SetupGetInfFileListW(L"" T "\\inf_dir426", INF_STYLE_WIN4, listbuf, 256, &lreq) &&
              !_wcsicmp(listbuf, L"sample426.inf") && listbuf[wcslen(listbuf) + 1] == 0);

        HINF hinf = SetupOpenInfFileW(L"" T "\\inf_dir426\\sample426.inf", NULL, INF_STYLE_WIN4, NULL);
        CHECK(hinf != INVALID_HANDLE_VALUE);

        /* SetupGetTargetPathW */
        WCHAR tpath[MAX_PATH] = { 0 };
        DWORD treq = 0;
        CHECK(SetupGetTargetPathW(hinf, NULL, L"MyFiles", tpath, MAX_PATH, &treq) &&
              !_wcsicmp(tpath, L"C:\\windows\\system32\\SubSys"));
        CHECK(SetupGetTargetPathW(hinf, NULL, NULL, tpath, MAX_PATH, &treq) &&
              !_wcsicmp(tpath, L"C:\\windows\\SubDef"));

        /* SetupGetSourceFileLocationW & SetupGetSourceInfoW */
        UINT sid = 0;
        WCHAR sbuf[MAX_PATH] = { 0 };
        DWORD sreq = 0;
        CHECK(SetupGetSourceFileLocationW(hinf, NULL, L"payload.dat", &sid, sbuf, MAX_PATH, &sreq) &&
              sid == 1 && !_wcsicmp(sbuf, L"subdir1"));
        CHECK(SetupGetSourceInfoW(hinf, 1, SRCINFO_DESCRIPTION, sbuf, MAX_PATH, &sreq) &&
              !wcscmp(sbuf, L"Test Media One"));
        CHECK(SetupGetSourceInfoW(hinf, 1, SRCINFO_TAGFILE, sbuf, MAX_PATH, &sreq) &&
              !_wcsicmp(sbuf, L"disk1.cab"));
        CHECK(SetupGetSourceInfoW(hinf, 1, SRCINFO_PATH, sbuf, MAX_PATH, &sreq) &&
              !_wcsicmp(sbuf, L"\\media1"));

        /* SetupQueryInfOriginalFileInformationW */
        DWORD ireq = 0;
        CHECK(SetupGetInfInformationW(hinf, INFINFO_INF_SPEC_IS_HINF, NULL, 0, &ireq) && ireq > 0);
        SP_INF_INFORMATION *info = (SP_INF_INFORMATION *)calloc(1, ireq);
        CHECK(info != NULL && SetupGetInfInformationW(hinf, INFINFO_INF_SPEC_IS_HINF, info, ireq, &ireq));
        SP_ORIGINAL_FILE_INFO_W ofi;
        memset(&ofi, 0, sizeof(ofi));
        ofi.cbSize = 4;
        CHECK(!SetupQueryInfOriginalFileInformationW(info, 0, NULL, &ofi) && GetLastError() == ERROR_INVALID_USER_BUFFER);
        ofi.cbSize = sizeof(ofi);
        CHECK(SetupQueryInfOriginalFileInformationW(info, 0, NULL, &ofi) &&
              !_wcsicmp(ofi.OriginalInfName, L"sample426.inf") &&
              !_wcsicmp(ofi.OriginalCatalogName, sizeof(void *) == 8 ? L"sample426.cat" : L"sample426_x86.cat"));
        /* Explicit alt-platform x86 selects CatalogFile.NTx86 even on x64 (review #9) */
        SP_ALTPLATFORM_INFO alt_x86;
        memset(&alt_x86, 0, sizeof(alt_x86));
        alt_x86.cbSize = sizeof(alt_x86);
        alt_x86.Platform = VER_PLATFORM_WIN32_NT;
        alt_x86.MajorVersion = 10;
        alt_x86.ProcessorArchitecture = PROCESSOR_ARCHITECTURE_INTEL;
        CHECK(SetupQueryInfOriginalFileInformationW(info, 0, &alt_x86, &ofi) &&
              !_wcsicmp(ofi.OriginalCatalogName, L"sample426_x86.cat"));
        free(info);

        /* SetupAddInstallSectionToDiskSpaceListW / Remove + existing empty section (review #6) */
        HDSKSPC idsl = SetupCreateDiskSpaceListW(NULL, 0, SPDSL_IGNORE_DISK);
        CHECK(idsl != NULL);
        CHECK(SetupAddSectionToDiskSpaceListW(idsl, hinf, NULL, L"EmptyFiles", FILEOP_COPY, NULL, 0));
        CHECK(SetupAddInstallSectionToDiskSpaceListW(idsl, hinf, NULL, L"DefaultInstall", NULL, 0));
        LONGLONG ispc = 0;
        CHECK(SetupQuerySpaceRequiredOnDriveW(idsl, L"C:", &ispc, NULL, 0) && ispc == 4096);
        CHECK(SetupRemoveInstallSectionFromDiskSpaceListW(idsl, hinf, NULL, L"DefaultInstall", NULL, 0));
        CHECK(!SetupQuerySpaceRequiredOnDriveW(idsl, L"C:", &ispc, NULL, 0) && GetLastError() == ERROR_INVALID_DRIVE);
        CHECK(SetupDestroyDiskSpaceList(idsl));

        /* SetupInstallFileExW with callback */
        write_text(T "\\inf_dir426\\src426.txt", "installed-content-426");
        int cb_seen = 0;
        BOOL in_use = TRUE;
        CHECK(SetupInstallFileExW(NULL, NULL, L"src426.txt", L"" T "\\inf_dir426",
                                  L"" T "\\inf_dir426\\dst426.txt", 0, topic426_copy_cb, &cb_seen, &in_use));
        CHECK(cb_seen == 3 && in_use == FALSE);
        char readb[64] = { 0 };
        CHECK(read_text(T "\\inf_dir426\\dst426.txt", readb, sizeof(readb)) && !strcmp(readb, "installed-content-426"));

        /* Non-interactive mode & file queue flags */
        BOOL prev_ni = SetupSetNonInteractiveMode(TRUE);
        CHECK(prev_ni == FALSE && SetupGetNonInteractiveMode() == TRUE);
        CHECK(SetupSetNonInteractiveMode(prev_ni) == TRUE && SetupGetNonInteractiveMode() == prev_ni);

        HSPFILEQ q = SetupOpenFileQueue();
        CHECK(q != INVALID_HANDLE_VALUE);
        DWORD qf = 0xFF;
        CHECK(SetupGetFileQueueFlags(q, &qf) && qf == 0);
        CHECK(SetupSetFileQueueFlags(q, SPQ_FLAG_BACKUP_AWARE | SPQ_FLAG_ABORT_IF_UNSIGNED, SPQ_FLAG_BACKUP_AWARE));
        CHECK(SetupGetFileQueueFlags(q, &qf) && qf == SPQ_FLAG_BACKUP_AWARE);
        CHECK(!SetupSetFileQueueFlags(q, 0x80000000u, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(SetupPromptReboot(q, NULL, TRUE) == 0);
        CHECK(SetupCloseFileQueue(q));

        /* PromptForDisk / CopyError / DeleteError */
        WCHAR pbuf[MAX_PATH] = { 0 };
        DWORD preq = 0;
        CHECK(SetupPromptForDiskW(NULL, L"Title", L"Disk", L"" T "\\inf_dir426", L"src426.txt", NULL, 0, pbuf, MAX_PATH, &preq) == DPROMPT_SUCCESS);
        CHECK(SetupPromptForDiskW(NULL, L"Title", L"Disk", L"" T "\\inf_dir426", L"no_such_file.xyz", NULL, 0, pbuf, MAX_PATH, &preq) == DPROMPT_CANCEL);
        CHECK(SetupDeleteErrorW(NULL, NULL, L"x", ERROR_FILE_NOT_FOUND, 0) == DPROMPT_SKIPFILE);
        CHECK(SetupCopyErrorW(NULL, NULL, NULL, NULL, NULL, NULL, ERROR_ACCESS_DENIED, 0, NULL, 0, NULL) == DPROMPT_CANCEL);

        SetupCloseInfFile(hinf);
        DeleteFileA(T "\\inf_dir426\\src426.txt");
        DeleteFileA(T "\\inf_dir426\\dst426.txt");
        DeleteFileA(T "\\inf_dir426\\sample426.inf");
        RemoveDirectoryA(T "\\inf_dir426");
    }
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
    test_devenum_cfgmgr32();
    test_devenum_topic386();
    test_helpers(dir);
    test_copyflags();
    test_drive_c_rule(dir);
    test_delreg_root();
    test_hostile();
    test_wow64();
    test_driver_store_location();
    test_topic426_cm();
    test_topic426_setupapi();
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaSetupapiTest");
    if (!fails) printf("SETUPAPI OK\n");
    return fails != 0;
}
