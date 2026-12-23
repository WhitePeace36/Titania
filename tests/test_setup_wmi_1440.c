/* Wave 1440: INF sections that were reported as done and were not (UpdateInis, UpdateIniFields, Ini2Reg, BitReg, CopyINF, the
 * shortcuts of ProfileItems, SetupVerifyInfFile), the 32- and 64-bit half of the registry in INF files and in WMI's StdRegProv,
 * WMI's Win32_Bus, CPAcquireContext of dssenh.dll and the flags of a file queue. What is expected is Microsoft's documentation of
 * the directives; "recorded" is Windows 11 26100 (win-26100-q1440: RUN4 for SetupVerifyInfFile, RUN16 C, RUN17 D). */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include "own_prefix.h"
#include <windows.h>
#include <wincrypt.h>
#include <setupapi.h>
#include <shlobj.h>
#include <wbemcli.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { SetLastError(0xBADF00D); if (!(c)) { printf("FAIL line %d: %s (error %#lx)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define T "C:\\w1440setup"
#define KEY "Software\\W1440setup"
#define HEAD "[Version]\nSignature=\"$Windows NT$\"\n"
#ifndef KEY_WOW64_32KEY
#define KEY_WOW64_32KEY 0x200
#define KEY_WOW64_64KEY 0x100
#endif

static void put(const char *path, const char *data, DWORD n)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, data, n, &n, NULL));
    CloseHandle(h);
}
static void text(const char *path, const char *data) { put(path, data, (DWORD)strlen(data)); }
static BOOL there(const char *path) { return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES; }
/* the section "I" of the INF text: SetupInstallFromInfSection */
static BOOL install(const char *inf, UINT flags)
{
    static int n;
    char path[MAX_PATH]; UINT line;
    snprintf(path, sizeof path, T "\\i%d.inf", n++);
    text(path, inf);
    HINF h = SetupOpenInfFileA(path, NULL, INF_STYLE_WIN4, &line);
    if (h == INVALID_HANDLE_VALUE) { printf("FAIL: %s does not open (%#lx, line %u)\n", path, GetLastError(), line); fails++; return FALSE; }
    BOOL ok = SetupInstallFromInfSectionA(NULL, h, "I", flags, NULL, NULL, 0, NULL, NULL, NULL, NULL);
    DWORD e = GetLastError();
    SetupCloseInfFile(h);
    SetLastError(e);
    return ok;
}
/* one value of an INI file; a missing one is "-" */
static const char *ini(const char *sec, const char *key)
{
    static char b[300];
    GetPrivateProfileStringA(sec, key, "-", b, sizeof b, T "\\a.ini");
    return b;
}
#define INI(sec, key, want) do { const char *g_ = ini(sec, key); if (strcmp(g_, want)) { printf("FAIL line %d: [%s] %s is \"%s\", not \"%s\"\n", __LINE__, sec, key, g_, want); fails++; } } while (0)

static void update_inis(void)
{
    char b[4096]; DWORD n = 0; HANDLE h;
    text(T "\\a.ini", "[S]\r\n; stays\r\nk1=old\r\nk2=two\r\nren=val\r\nboth=1\r\nother=2\r\n[D]\r\ndevice=a.386\r\ndevice=b.386\r\ndevice=*mouse\r\nswap=1\r\n"
                      "[F]\r\npath=one,two three ; remark\r\nlist=abc xyz x\r\nstar=a* ab\r\n");
    CHECK(install(HEAD "[I]\nUpdateInis=U,U2\nUpdateIniFields=L\n"
        "[U]\n%24%\\w1440setup\\a.ini,S,,\"new=1\"\n"
        "%24%\\w1440setup\\a.ini,S,\"k1=anything\",\"k1=fresh\"\n"          /* 0: only the key must match */
        "%24%\\w1440setup\\a.ini,S,\"k2\"\n"                                /* no new entry: deleted */
        "%24%\\w1440setup\\a.ini,S,\"nokey=1\",\"never=1\"\n"
        "%24%\\w1440setup\\a.ini,S,\"both=9\",\"never=1\",1\n"              /* 1: the value too */
        "%24%\\w1440setup\\a.ini,S,\"ren=\",\"renamed=no\",2\n"             /* 2: a new key, the old value */
        "%24%\\w1440setup\\a.ini,D,\"device=b.386\",,1\n%24%\\w1440setup\\a.ini,D,,\"device=c.386\"\n"   /* a key with several lines: one more */
        "%24%\\w1440setup\\a.ini,D,\"swap=1\",\"device=d.386\"\n"   /* and no line of it lost */
        "[U2]\n%24%\\w1440setup\\a.ini,S,\"both=*\",\"other=3\",3\n"        /* 3: other=3 is not there: other gets the old value */
        "%24%\\w1440setup\\a.ini,New,,\"a=b=c\"\n"
        "[L]\n%24%\\w1440setup\\a.ini,F,path,two,TWO\n%24%\\w1440setup\\a.ini,F,path,,four,2\n%24%\\w1440setup\\a.ini,F,path,one\n"
        "%24%\\w1440setup\\a.ini,F,list,x*,,1\n%24%\\w1440setup\\a.ini,F,star,a*,b\n", SPINST_INIFILES));
    INI("S", "new", "1"); INI("S", "k1", "fresh"); INI("S", "k2", "-"); INI("S", "never", "-"); INI("S", "ren", "-");
    INI("S", "renamed", "val"); INI("S", "both", "-"); INI("S", "other", "1"); INI("New", "a", "b=c");
    INI("F", "path", "TWO three,four"); INI("F", "list", "abc"); INI("F", "star", "b ab");
    n = GetPrivateProfileSectionA("D", b, sizeof b, T "\\a.ini");
    CHECK(n == 53 && !memcmp(b, "device=a.386\0device=*mouse\0device=d.386\0device=c.386\0", 54));
    h = CreateFileA(T "\\a.ini", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ReadFile(h, b, sizeof b - 1, &n, NULL)); CloseHandle(h); b[n] = 0;
    CHECK(strstr(b, "; stays"));
    /* a name alone is in the Windows directory, as for WritePrivateProfileString */
    CHECK(install(HEAD "[I]\nUpdateInis=U\n[U]\nw1440s.ini,S,,\"a=1\"\n", SPINST_INIFILES) && there("C:\\windows\\w1440s.ini"));
    /* outside the prefix's drive: refused, as for the files of an INF */
    CHECK(!install(HEAD "[I]\nUpdateInis=U\n[U]\nZ:\\tmp\\w1440.ini,S,,\"a=1\"\n", SPINST_INIFILES) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(!there("Z:\\tmp\\w1440.ini"));
    /* a flag that is not given: nothing is done */
    CHECK(install(HEAD "[I]\nUpdateInis=U\n[U]\n%24%\\w1440setup\\a.ini,S,,\"new=2\"\n", SPINST_REGISTRY));
    INI("S", "new", "1");
    /* InstallHinfSection does all of it */
    text(T "\\hinf.inf", HEAD "[I]\nUpdateInis=U\nAddReg=A\nBitReg=B\n[U]\n%24%\\w1440setup\\a.ini,S,,\"hinf=1\"\n"
         "[A]\nHKCU," KEY "\\hinf,v,1,00,00\n[B]\nHKCU," KEY "\\hinf,v,1,0x02,1\n");
    InstallHinfSectionA(NULL, NULL, "I 128 " T "\\hinf.inf", 0);
    INI("S", "hinf", "1");
    BYTE v[8]; n = sizeof v;
    CHECK(!RegGetValueA(HKEY_CURRENT_USER, KEY "\\hinf", "v", RRF_RT_REG_BINARY, NULL, v, &n) && n == 2 && v[0] == 0 && v[1] == 2);
}

static const char *reg(HKEY root, const char *key, const char *name, DWORD view);
/* a line that fails does not keep the rest of the section from being done; the first error is the answer */
static void after_a_failure(void)
{
    HKEY k; BYTE v[4]; DWORD n = sizeof v;
    text(T "\\a.ini", "[S]\r\nk=1\r\n");
    CHECK(!install(HEAD "[I]\nUpdateInis=U\nIni2Reg=R\nAddReg=A\nBitReg=B\n[U]\nZ:\\tmp\\w1440.ini,S,,\"a=1\"\n%24%\\w1440setup\\a.ini,S,,\"after=1\"\n"
        "[R]\n%24%\\w1440setup\\a.ini,S,k,HKNO," KEY "\\after\n%24%\\w1440setup\\a.ini,S,k,HKCU," KEY "\\after2\n"
        "[A]\nHKCU," KEY "\\after,v,,yes\nHKCU," KEY "\\after,b,1,00\n[B]\nHKCU," KEY "\\after,b,1,1,9\nHKCU," KEY "\\after,b,1,4,0\n",
        SPINST_INIFILES | SPINST_INI2REG | SPINST_REGISTRY | SPINST_BITREG) && GetLastError() == ERROR_ACCESS_DENIED);
    INI("S", "after", "1");
    CHECK(!strcmp(reg(HKEY_CURRENT_USER, KEY "\\after2", "k", 0), "1") && !strcmp(reg(HKEY_CURRENT_USER, KEY "\\after", "v", 0), "yes"));
    CHECK(!RegOpenKeyExA(HKEY_CURRENT_USER, KEY "\\after", 0, KEY_READ, &k) && !RegQueryValueExA(k, "b", NULL, NULL, v, &n) && v[0] == 4); RegCloseKey(k);
}
/* what a line does not name stays: other lines of a key with several, remarks, blank lines */
static void nothing_lost(void)
{
    static const char rem[] = "[Rem]\r\n; first\r\n\r\ndevice=a\r\ndevice=b\r\n; mid\r\nk=2\r\n";
    char b[1000]; DWORD n; HANDLE h;
    text(T "\\a.ini", "[E]\r\ndevice=a.386\r\ndevice=b.386\r\ndevice=c.386\r\n[E2]\r\ndevice=a.386\r\ndevice=b.386\r\ndevice=c.386\r\n"
                      "[Rem]\r\n; first\r\n\r\ndevice=a\r\ndevice=b\r\n; mid\r\nk=1\r\n");
    CHECK(install(HEAD "[I]\nUpdateInis=U\n[U]\n%24%\\w1440setup\\a.ini,E,\"device=a.386\",\"device=n.386\"\n"
        "%24%\\w1440setup\\a.ini,E2,\"device=a.386\"\n%24%\\w1440setup\\a.ini,Rem,\"k=1\",\"k=2\"\n", SPINST_INIFILES));
    n = GetPrivateProfileSectionA("E", b, sizeof b, T "\\a.ini");
    CHECK(n == 39 && !memcmp(b, "device=n.386\0device=b.386\0device=c.386\0", 40));
    n = GetPrivateProfileSectionA("E2", b, sizeof b, T "\\a.ini");
    CHECK(n == 26 && !memcmp(b, "device=b.386\0device=c.386\0", 27));
    h = CreateFileA(T "\\a.ini", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ReadFile(h, b, sizeof b - 1, &n, NULL)); CloseHandle(h); b[n] = 0;
    CHECK(strstr(b, rem));
}

static const char *reg(HKEY root, const char *key, const char *name, DWORD view)
{
    static char b[200]; DWORD n = sizeof b, t = 0; HKEY k;
    strcpy(b, "-");
    if (RegOpenKeyExA(root, key, 0, KEY_READ | view, &k)) return b;
    if (RegQueryValueExA(k, name, NULL, &t, (BYTE *)b, &n) || t != REG_SZ) strcpy(b, "-");
    RegCloseKey(k);
    return b;
}
static void ini2reg(void)
{
    HKEY k;
    text(T "\\a.ini", "[R]\r\nname=\"quoted value\"\r\nn=5\r\n[Whole]\r\na=1\r\nb=2\r\n[Old]\r\nv=new\r\n[Over]\r\nv=new\r\n");
    RegCreateKeyA(HKEY_CURRENT_USER, KEY "\\old", &k); RegSetValueExA(k, "v", 0, REG_SZ, (BYTE *)"old", 4); RegCloseKey(k);
    RegCreateKeyA(HKEY_CURRENT_USER, KEY "\\over", &k); RegSetValueExA(k, "v", 0, REG_SZ, (BYTE *)"old", 4); RegCloseKey(k);
    CHECK(install(HEAD "[I]\nIni2Reg=R\n[R]\n%24%\\w1440setup\\a.ini,R,name,HKCU," KEY "\\r\n%24%\\w1440setup\\a.ini,R,n,HKCU," KEY "\\r,1\n"
        "%24%\\w1440setup\\a.ini,Whole,,HKCU," KEY "\\whole,1\n%24%\\w1440setup\\a.ini,Old,v,HKCU," KEY "\\old,1\n"
        "%24%\\w1440setup\\a.ini,Over,v,HKCU," KEY "\\over,2\n", SPINST_INI2REG));
    CHECK(!strcmp(reg(HKEY_CURRENT_USER, KEY "\\r", "name", 0), "quoted value") && !strcmp(reg(HKEY_CURRENT_USER, KEY "\\r", "n", 0), "5"));
    CHECK(!strcmp(reg(HKEY_CURRENT_USER, KEY "\\whole", "a", 0), "1") && !strcmp(reg(HKEY_CURRENT_USER, KEY "\\whole", "b", 0), "2"));
    CHECK(!strcmp(reg(HKEY_CURRENT_USER, KEY "\\old", "v", 0), "old"));   /* bit 1 clear: a key that is there stays as it is */
    CHECK(!strcmp(reg(HKEY_CURRENT_USER, KEY "\\over", "v", 0), "new"));
    INI("R", "name", "quoted value"); INI("R", "n", "-"); INI("Whole", "a", "-"); INI("Whole", "b", "-");
    INI("Old", "v", "new");   /* what was not moved is not deleted */
    INI("Over", "v", "new");
    /* a file outside drive_c is read, but nothing is deleted from it */
    text("Z:\\tmp\\w1440r.ini", "[R]\r\nv=out\r\n");
    CHECK(install(HEAD "[I]\nIni2Reg=R\n[R]\nZ:\\tmp\\w1440r.ini,R,v,HKCU," KEY "\\out\n", SPINST_INI2REG));
    CHECK(!strcmp(reg(HKEY_CURRENT_USER, KEY "\\out", "v", 0), "out"));
    CHECK(!install(HEAD "[I]\nIni2Reg=R\n[R]\nZ:\\tmp\\w1440r.ini,R,v,HKCU," KEY "\\out2,1\n", SPINST_INI2REG) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(GetPrivateProfileIntA("R", "v", 7, "Z:\\tmp\\w1440r.ini") == 0);   /* ("out": still there) */
    DeleteFileA("Z:\\tmp\\w1440r.ini");
}

static void bitreg(void)
{
    static const BYTE start[] = { 0x30, 0x00, 0xf0 };
    HKEY k; BYTE v[8]; DWORD n = sizeof v;
    RegCreateKeyA(HKEY_CURRENT_USER, KEY "\\bits", &k);
    RegSetValueExA(k, "v", 0, REG_BINARY, start, 3); RegSetValueExA(k, "s", 0, REG_SZ, (BYTE *)"abc", 4);
    /* the documentation's three examples */
    CHECK(install(HEAD "[I]\nBitReg=B\n[B]\nHKCU," KEY "\\bits,v,1,0x01,0\nHKCU," KEY "\\bits,v,,0x80,2\nHKCU," KEY "\\bits,v,1,0x06,1\n", SPINST_BITREG));
    CHECK(!RegQueryValueExA(k, "v", NULL, NULL, v, &n) && n == 3 && v[0] == 0x31 && v[1] == 0x06 && v[2] == 0x70);
    /* what cannot be done is no success */
    CHECK(!install(HEAD "[I]\nBitReg=B\n[B]\nHKCU," KEY "\\bits,v,1,0x01,3\n", SPINST_BITREG));
    CHECK(!install(HEAD "[I]\nBitReg=B\n[B]\nHKCU," KEY "\\bits,v,1,0x01,-1\n", SPINST_BITREG));
    CHECK(!install(HEAD "[I]\nBitReg=B\n[B]\nHKNO," KEY "\\bits,v,1,0x01,0\n", SPINST_BITREG));
    CHECK(!install(HEAD "[I]\nBitReg=B\n[B]\nHKCU," KEY "\\bits,s,1,0x01,0\n", SPINST_BITREG));
    CHECK(!install(HEAD "[I]\nBitReg=B\n[B]\nHKCU," KEY "\\bits,none,1,0x01,0\n", SPINST_BITREG) && GetLastError() == ERROR_FILE_NOT_FOUND);
    n = sizeof v;
    CHECK(!RegQueryValueExA(k, "v", NULL, NULL, v, &n) && n == 3 && v[0] == 0x31 && v[1] == 0x06 && v[2] == 0x70);
    CHECK(!strcmp(reg(HKEY_CURRENT_USER, KEY "\\bits", "s", 0), "abc"));
    RegCloseKey(k);
}

/* oem*.inf files in the Windows directory that hold the text */
static int oem_infs(const char *what)
{
    WIN32_FIND_DATAA f; char p[MAX_PATH], b[2000]; int c = 0; DWORD n;
    HANDLE h = FindFirstFileA("C:\\windows\\inf\\oem*.inf", &f);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        snprintf(p, sizeof p, "C:\\windows\\inf\\%s", f.cFileName);
        HANDLE o = CreateFileA(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        n = 0; ReadFile(o, b, sizeof b - 1, &n, NULL); CloseHandle(o); b[n] = 0;
        c += strstr(b, what) != NULL;
    } while (FindNextFileA(h, &f));
    FindClose(h);
    return c;
}
static void copyinf(void)
{
    CreateDirectoryA(T "\\sub", NULL);
    text(T "\\sub\\two.inf", HEAD "; w1440 second function\n");
    text("C:\\w1440out.inf", HEAD "; w1440 outside\n");
    CHECK(install(HEAD "[I]\nCopyINF=sub\\two.inf\n", SPINST_COPYINF));
    CHECK(oem_infs("w1440 second function") == 1);
    /* only the INF's directory and those below it */
    CHECK(!install(HEAD "[I]\nCopyINF=..\\w1440out.inf\n", SPINST_COPYINF));
    CHECK(!install(HEAD "[I]\nCopyINF=C:\\w1440out.inf\n", SPINST_COPYINF));
    CHECK(oem_infs("w1440 outside") == 0);
    CHECK(!install(HEAD "[I]\nCopyINF=missing.inf\n", SPINST_COPYINF) && GetLastError() == ERROR_FILE_NOT_FOUND);
    DeleteFileA("C:\\w1440out.inf");
}

static void profile_items(void)
{
    char prog[MAX_PATH], lnk[MAX_PATH + 40]; WCHAR w[MAX_PATH + 40], b[MAX_PATH]; IShellLinkW *sl; IPersistFile *pf; int i; WORD hk = 0;
    SHGetFolderPathA(NULL, CSIDL_PROGRAMS, NULL, 0, prog);
    CHECK(install(HEAD "[I]\nProfileItems=P,G\n[P]\nName=%name%,1\nCmdLine=24,w1440setup,prog.exe\nSubDir=W1440\\Games\nWorkingDir=24,w1440setup\\sub\n"
        "IconPath=24,w1440setup,icons.dll\nIconIndex=3\nHotKey=0x641\nInfoTip=\"plays, a lot\"\n"
        "[G]\nName=W1440Group,5\nSubDir=W1440\n[Strings]\nname=\"The Game\"\n", SPINST_PROFILEITEMS));
    snprintf(lnk, sizeof lnk, "%s\\W1440\\Games\\The Game.lnk", prog);
    MultiByteToWideChar(CP_ACP, 0, lnk, -1, w, MAX_PATH + 40);
    CHECK(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl) == S_OK);
    CHECK(IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf) == S_OK);
    CHECK(IPersistFile_Load(pf, w, STGM_READ) == S_OK);   /* bug: a file of 0 bytes */
    b[0] = 0; CHECK(IShellLinkW_GetPath(sl, b, MAX_PATH, NULL, SLGP_RAWPATH) == S_OK && !_wcsicmp(b, L"" T "\\prog.exe"));
    b[0] = 0; CHECK(IShellLinkW_GetWorkingDirectory(sl, b, MAX_PATH) == S_OK && !_wcsicmp(b, L"" T "\\sub"));
    b[0] = 0; i = 0; CHECK(IShellLinkW_GetIconLocation(sl, b, MAX_PATH, &i) == S_OK && !_wcsicmp(b, L"" T "\\icons.dll") && i == 3);
    b[0] = 0; CHECK(IShellLinkW_GetDescription(sl, b, MAX_PATH) == S_OK && !wcscmp(b, L"plays, a lot"));
    CHECK(IShellLinkW_GetHotkey(sl, &hk) == S_OK && hk == 0x641);
    /* a group: SubDir is ignored */
    snprintf(lnk, sizeof lnk, "%s\\W1440Group", prog); CHECK(there(lnk));
    snprintf(lnk, sizeof lnk, "%s\\W1440\\W1440Group", prog); CHECK(!there(lnk));
    /* no working directory: the program's; and for all users */
    CHECK(install(HEAD "[I]\nProfileItems=P\n[P]\nName=W1440 all\nCmdLine=24,w1440setup,prog.exe\n", SPINST_PROFILEITEMS));
    SHGetFolderPathW(NULL, CSIDL_COMMON_PROGRAMS, NULL, 0, w); wcscat(w, L"\\W1440 all.lnk");
    CHECK(IPersistFile_Load(pf, w, STGM_READ) == S_OK);
    b[0] = 0; CHECK(IShellLinkW_GetWorkingDirectory(sl, b, MAX_PATH) == S_OK && !_wcsicmp(b, L"" T));
    CHECK(install(HEAD "[I]\nProfileItems=P\n[P]\nName=W1440 all,2\n", SPINST_PROFILEITEMS) && GetFileAttributesW(w) == INVALID_FILE_ATTRIBUTES);
    /* FLG_PROFITEM_CSIDL: below the folder of the third field */
    CHECK(install(HEAD "[I]\nProfileItems=P\n[P]\nName=W1440 menu,8,0x0b\nCmdLine=24,w1440setup,prog.exe\n", SPINST_PROFILEITEMS));
    SHGetFolderPathW(NULL, CSIDL_STARTMENU, NULL, 0, w); wcscat(w, L"\\W1440 menu.lnk");
    CHECK(GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES);
    /* a name never leads out of the start menu */
    CHECK(!install(HEAD "[I]\nProfileItems=P\n[P]\nName=\"..\\w1440evil\",1\nCmdLine=24,w1440setup,prog.exe\n", SPINST_PROFILEITEMS));
    CHECK(!install(HEAD "[I]\nProfileItems=P\n[P]\nName=w1440evil,1\nSubDir=\"..\\..\"\nCmdLine=24,w1440setup,prog.exe\n", SPINST_PROFILEITEMS));
    CHECK(!install(HEAD "[I]\nProfileItems=P\n[P]\nName=\"..\\w1440evil\",5\n", SPINST_PROFILEITEMS));
    snprintf(lnk, sizeof lnk, "%s\\..\\w1440evil.lnk", prog); CHECK(!there(lnk));
    snprintf(lnk, sizeof lnk, "%s\\..\\..\\w1440evil.lnk", prog); CHECK(!there(lnk));
    snprintf(lnk, sizeof lnk, "%s\\..\\w1440evil", prog); CHECK(!there(lnk));
    IPersistFile_Release(pf); IShellLinkW_Release(sl);
}

static void verify_inf(void)
{
    SP_INF_SIGNER_INFO_W si = { sizeof si };
#define V(name, err) do { SetLastError(0); BOOL ok_ = SetupVerifyInfFileW(name, NULL, &si); if (ok_ || GetLastError() != (err)) { printf("FAIL line %d: SetupVerifyInfFile(%s) %d %#lx\n", __LINE__, #name, ok_, GetLastError()); fails++; } } while (0)
    text(T "\\t.txt", "[Vers");
    text(T "\\u.inf", "[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=Net\r\nProvider=q\r\nDriverVer=01/01/2020,1.0.0.0\r\n");
    /* recorded */
    V(L"" T "\\none.inf", ERROR_FILE_NOT_FOUND); V(L"q1440none.inf", ERROR_FILE_NOT_FOUND); V(NULL, ERROR_INVALID_PARAMETER);
    V(L"" T "\\t.txt", 0xE0000100); V(L"" T "\\u.inf", ERROR_INVALID_PARAMETER); V(L"" T, 0xE0000003);
    CHECK(!SetupVerifyInfFileA(T "\\none.inf", NULL, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* an INF that names a catalog, before and after SetupCopyOEMInf, as an installer asks (row SWR-8: the catalog itself is not looked at) */
    char oem[MAX_PATH];
    text(T "\\c.cat", "no catalog");
    for (int i = 0; i < 2; i++) {
        text(T "\\c.inf", i ? HEAD "CatalogFile.NTamd64=c.cat\n; two\n" : HEAD "CatalogFile=c.cat\n");
        CHECK(SetupVerifyInfFileA(T "\\c.inf", NULL, NULL));
        CHECK(SetupCopyOEMInfA(T "\\c.inf", NULL, SPOST_NONE, 0, oem, sizeof oem, NULL, NULL));
        CHECK(SetupVerifyInfFileA(oem, NULL, NULL));
    }
}

static void queue_flags(void)
{
    HSPFILEQ q = SetupOpenFileQueue(); DWORD f = 0;
    CHECK(SetupSetFileQueueFlags(q, 8 /* SPQ_FLAG_DO_SHUFFLEMOVE */, 8) && SetupGetFileQueueFlags(q, &f) && f == 8);
    CHECK(!SetupSetFileQueueFlags(q, 0x10, 0x10) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetupCloseFileQueue(q);
}

/* a NUL in an INF with a UTF-8 mark (a comment here) ended the file: the sections after it were not there */
static void nul_in_inf(void)
{
    static const char t[] = "\xEF\xBB\xBF" HEAD "; a\0b\n[I]\nAddReg=A\n[A]\nHKCU," KEY "\\nul,v,,yes\n";
    UINT line;
    put(T "\\nul.inf", t, sizeof t - 1);
    HINF h = SetupOpenInfFileA(T "\\nul.inf", NULL, INF_STYLE_WIN4, &line);
    CHECK(h != INVALID_HANDLE_VALUE && SetupInstallFromInfSectionA(NULL, h, "I", SPINST_REGISTRY, NULL, NULL, 0, NULL, NULL, NULL, NULL));
    CHECK(!strcmp(reg(HKEY_CURRENT_USER, KEY "\\nul", "v", 0), "yes"));
    SetupCloseInfFile(h);
}

/* ---- the half of the registry: FLG_ADDREG_64BITKEY 0x1000, FLG_ADDREG_32BITKEY and FLG_DELREG_32BITKEY 0x4000 */
#define LM HKEY_LOCAL_MACHINE
static void views(void)
{
    HKEY k; BYTE v[4]; DWORD n = 4;
    CHECK(install(HEAD "[I]\nAddReg=A\n[A]\nHKLM," KEY ",v,0x4000,32\nHKLM," KEY ",v,0x1000,64\nHKLM," KEY ",bits,0x4001,00\nHKLM," KEY "\\tree,,0x4010\n"
        "HKLM," KEY "\\tree,,0x1010\n", SPINST_REGISTRY));
    CHECK(!strcmp(reg(LM, KEY, "v", KEY_WOW64_32KEY), "32")); CHECK(!strcmp(reg(LM, KEY, "v", KEY_WOW64_64KEY), "64"));
    CHECK(install(HEAD "[I]\nBitReg=B\n[B]\nHKLM," KEY ",bits,0x4001,0x10,0\n", SPINST_BITREG));
    CHECK(!RegOpenKeyExA(LM, KEY, 0, KEY_READ | KEY_WOW64_32KEY, &k) && !RegQueryValueExA(k, "bits", NULL, NULL, v, &n) && v[0] == 0x10); RegCloseKey(k);
    text(T "\\a.ini", "[S]\r\nv=32\r\n[S2]\r\nv=64\r\n");
    CHECK(install(HEAD "[I]\nIni2Reg=R\n[R]\n%24%\\w1440setup\\a.ini,S,v,HKLM," KEY "\\i2r,0x4000\n%24%\\w1440setup\\a.ini,S2,v,HKLM," KEY "\\i2r,0x1000\n", SPINST_INI2REG));
    CHECK(!strcmp(reg(LM, KEY "\\i2r", "v", KEY_WOW64_32KEY), "32")); CHECK(!strcmp(reg(LM, KEY "\\i2r", "v", KEY_WOW64_64KEY), "64"));
    CHECK(install(HEAD "[I]\nDelReg=D\n[D]\nHKLM," KEY ",v,0x4000\nHKLM," KEY "\\tree,,0x6000\n", SPINST_REGISTRY));
    CHECK(!strcmp(reg(LM, KEY, "v", KEY_WOW64_32KEY), "-")); CHECK(!strcmp(reg(LM, KEY, "v", KEY_WOW64_64KEY), "64"));
    CHECK(RegOpenKeyExA(LM, KEY "\\tree", 0, KEY_READ | KEY_WOW64_32KEY, &k) == ERROR_FILE_NOT_FOUND);
    CHECK(!RegOpenKeyExA(LM, KEY "\\tree", 0, KEY_READ | KEY_WOW64_64KEY, &k)); RegCloseKey(k);
}

/* ---- WMI */
static IWbemServices *services(const WCHAR *ns)
{
    IWbemLocator *loc = NULL; IWbemServices *svc = NULL; BSTR s = SysAllocString(ns);
    CHECK(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc) == S_OK);
    CHECK(IWbemLocator_ConnectServer(loc, s, NULL, NULL, NULL, 0, NULL, NULL, &svc) == S_OK);
    IWbemLocator_Release(loc); SysFreeString(s);
    return svc;
}
/* StdRegProv's method on HKLM\KEY with __ProviderArchitecture bits (0: no context); its return value, the string in out */
static DWORD std_reg(IWbemServices *svc, const WCHAR *method, const WCHAR *sub, int bits, WCHAR *out)
{
    BSTR cls = SysAllocString(L"StdRegProv"), m = SysAllocString(method); VARIANT v; DWORD rc = 0xDEAD;
    IWbemClassObject *c = NULL, *in = NULL, *args = NULL, *res = NULL; IWbemContext *ctx = NULL;
    if (out) *out = 0;
    CHECK(IWbemServices_GetObject(svc, cls, 0, NULL, &c, NULL) == S_OK && IWbemClassObject_GetMethod(c, method, 0, &in, NULL) == S_OK && IWbemClassObject_SpawnInstance(in, 0, &args) == S_OK);
    V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(sub); IWbemClassObject_Put(args, L"sSubKeyName", 0, &v, 0); VariantClear(&v);
    if (out) { V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"v"); IWbemClassObject_Put(args, L"sValueName", 0, &v, 0); VariantClear(&v); }
    if (bits) {
        CHECK(CoCreateInstance(&CLSID_WbemContext, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemContext, (void **)&ctx) == S_OK);
        V_VT(&v) = VT_I4; V_I4(&v) = bits; CHECK(IWbemContext_SetValue(ctx, L"__ProviderArchitecture", 0, &v) == S_OK);
    }
    CHECK(IWbemServices_ExecMethod(svc, cls, m, 0, ctx, args, &res, NULL) == S_OK);
    if (res) {
        if (!IWbemClassObject_Get(res, L"ReturnValue", 0, &v, NULL, NULL)) rc = V_UI4(&v);
        if (out && !IWbemClassObject_Get(res, L"sValue", 0, &v, NULL, NULL)) { if (V_VT(&v) == VT_BSTR) lstrcpynW(out, V_BSTR(&v), 40); VariantClear(&v); }
        IWbemClassObject_Release(res);
    }
    if (ctx) IWbemContext_Release(ctx);
    IWbemClassObject_Release(args); IWbemClassObject_Release(in); IWbemClassObject_Release(c);
    SysFreeString(cls); SysFreeString(m);
    return rc;
}
static void wmi_views(void)
{
    static const WCHAR K[] = L"" KEY "\\wmi", NEW[] = L"" KEY "\\made";
    IWbemServices *svc = services(L"root\\default"); WCHAR b[40]; HKEY k;
    RegCreateKeyExW(LM, K, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_32KEY, NULL, &k, NULL); RegSetValueExW(k, L"v", 0, REG_SZ, (BYTE *)L"32", 6); RegCloseKey(k);
    RegCreateKeyExW(LM, K, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &k, NULL); RegSetValueExW(k, L"v", 0, REG_SZ, (BYTE *)L"64", 6); RegCloseKey(k);
    CHECK(!std_reg(svc, L"GetStringValue", K, 32, b) && !wcscmp(b, L"32"));
    CHECK(!std_reg(svc, L"GetStringValue", K, 64, b) && !wcscmp(b, L"64"));
    CHECK(!std_reg(svc, L"GetStringValue", K, 0, b) && !wcscmp(b, sizeof(void *) == 8 ? L"64" : L"32"));   /* the program's own */
    for (int bits = 32; bits <= 64; bits += 32) {
        DWORD own = bits == 32 ? KEY_WOW64_32KEY : KEY_WOW64_64KEY, other = own ^ (KEY_WOW64_32KEY | KEY_WOW64_64KEY);
        CHECK(!std_reg(svc, L"CreateKey", NEW, bits, NULL));
        CHECK(RegOpenKeyExW(LM, NEW, 0, KEY_READ | other, &k) == ERROR_FILE_NOT_FOUND);
        CHECK(!RegOpenKeyExW(LM, NEW, 0, KEY_READ | own, &k)); RegCloseKey(k);
        CHECK(!RegCreateKeyExW(LM, NEW, 0, NULL, 0, KEY_READ | other, NULL, &k, NULL)); RegCloseKey(k);
        CHECK(!std_reg(svc, L"DeleteKey", NEW, bits, NULL));
        CHECK(!RegOpenKeyExW(LM, NEW, 0, KEY_READ | other, &k)); RegCloseKey(k);
        CHECK(RegOpenKeyExW(LM, NEW, 0, KEY_READ | own, &k) == ERROR_FILE_NOT_FOUND);
        RegDeleteKeyExW(LM, NEW, other, 0);
    }
    IWbemServices_Release(svc);
}
/* recorded: the first instance, all its properties and types; CIM type 19 = uint32, 18 = uint16, 8 = string, 11 = boolean, 101 = datetime */
static void win32_bus(void)
{
    static const struct { const WCHAR *name; CIMTYPE type; const WCHAR *text; int num; } want[] = {   /* text and num NULL, -1: a NULL value */
        { L"Availability", 18, NULL, -1 }, { L"BusNum", 19, NULL, 0 }, { L"BusType", 19, NULL, 17 }, { L"Caption", 8, L"Bus", -1 },
        { L"ConfigManagerErrorCode", 19, NULL, -1 }, { L"ConfigManagerUserConfig", 11, NULL, -1 }, { L"CreationClassName", 8, L"Win32_Bus", -1 },
        { L"Description", 8, L"Bus", -1 }, { L"DeviceID", 8, L"ACPIBus_BUS_0", -1 }, { L"ErrorCleared", 11, NULL, -1 }, { L"ErrorDescription", 8, NULL, -1 },
        { L"InstallDate", 101, NULL, -1 }, { L"LastErrorCode", 19, NULL, -1 }, { L"Name", 8, L"Bus", -1 }, { L"PNPDeviceID", 8, NULL, -1 },
        { L"PowerManagementCapabilities", 0x2012, NULL, -1 }, { L"PowerManagementSupported", 11, NULL, -1 }, { L"Status", 8, NULL, -1 }, { L"StatusInfo", 18, NULL, -1 },
        { L"SystemCreationClassName", 8, L"Win32_ComputerSystem", -1 } };
    IWbemServices *svc = services(L"root\\cimv2"); IEnumWbemClassObject *e = NULL; IWbemClassObject *o; ULONG got; VARIANT v; CIMTYPE t; int rows = 0;
    BSTR wql = SysAllocString(L"WQL"), q = SysAllocString(L"SELECT * FROM Win32_Bus"), path = SysAllocString(L"Win32_Bus.DeviceID=\"ACPIBus_BUS_0\"");
    CHECK(IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY, NULL, &e) == S_OK && e);
    while (e && IEnumWbemClassObject_Next(e, 10000, 1, &o, &got) == S_OK) {
        if (!rows++) for (size_t i = 0; i < sizeof want / sizeof *want; i++) {
            HRESULT hr = IWbemClassObject_Get(o, want[i].name, 0, &v, &t, NULL);
            BOOL ok = hr == S_OK && t == want[i].type;
            if (ok) ok = want[i].text ? V_VT(&v) == VT_BSTR && !wcscmp(V_BSTR(&v), want[i].text) : want[i].num >= 0 ? V_VT(&v) == VT_I4 && V_I4(&v) == want[i].num : V_VT(&v) == VT_NULL;
            if (!ok) { printf("FAIL: Win32_Bus.%ls: %#lx, type %ld, variant %d\n", want[i].name, hr, hr ? 0 : t, hr ? 0 : V_VT(&v)); fails++; }
            if (!hr) VariantClear(&v);
        } else {   /* recorded: PCI_BUS_<number>, type 5, for a PCI bus */
            WCHAR id[40]; LONG num = -1;
            if (!IWbemClassObject_Get(o, L"BusNum", 0, &v, NULL, NULL)) num = V_I4(&v);
            swprintf(id, 40, L"PCI_BUS_%ld", num);
            CHECK(IWbemClassObject_Get(o, L"DeviceID", 0, &v, NULL, NULL) == S_OK && !wcscmp(V_BSTR(&v), id)); VariantClear(&v);
            CHECK(IWbemClassObject_Get(o, L"BusType", 0, &v, NULL, NULL) == S_OK && V_I4(&v) == 5);
        }
        IWbemClassObject_Release(o);
    }
    CHECK(rows >= 1 && (rows >= 2 || !there("Z:\\sys\\bus\\pci\\devices\\0000:00:00.0")));
    CHECK(IWbemServices_GetObject(svc, path, 0, NULL, &o, NULL) == S_OK); if (o) IWbemClassObject_Release(o);
    if (e) IEnumWbemClassObject_Release(e);
    IWbemServices_Release(svc); SysFreeString(wql); SysFreeString(q); SysFreeString(path);
}

/* ---- dssenh.dll, called directly (recorded, RUN17 D) */
static BOOL WINAPI no_image(LPCSTR a, BYTE *b) { (void)a; (void)b; return TRUE; }
static void WINAPI no_window(HWND *w) { *w = NULL; }
static void dss(void)
{
    HMODULE m = LoadLibraryA("dssenh.dll");
    BOOL (WINAPI *acquire)(ULONG_PTR *, const char *, DWORD, const void *) = (void *)GetProcAddress(m, "CPAcquireContext");
    BOOL (WINAPI *release)(ULONG_PTR, DWORD) = (void *)GetProcAddress(m, "CPReleaseContext");
    struct { DWORD v; void *a, *b; DWORD type; BYTE *c; DWORD n; const char *name; } vt =
        { 3, (void *)no_image, (void *)no_window, PROV_DSS_DH, NULL, 0, "Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider" };
    static const struct { DWORD flags; const char *name; DWORD err; } bad[] = { { 0x80, NULL, NTE_BAD_FLAGS }, { 0x80, "n", NTE_BAD_FLAGS },
        { 0xC0, NULL, NTE_BAD_FLAGS }, { CRYPT_VERIFYCONTEXT | 0x80, NULL, NTE_BAD_FLAGS }, { 0x1000, NULL, NTE_BAD_FLAGS },
        { CRYPT_VERIFYCONTEXT, "n", NTE_BAD_FLAGS }, { 0, NULL, NTE_BAD_KEYSET } };
    CHECK(!GetProcAddress(m, "CPAcquireContextW"));
    for (int i = 0; i < 7; i++) {
        ULONG_PTR p = 0x55; SetLastError(0);
        BOOL ok = acquire(&p, bad[i].name, bad[i].flags, &vt);
        if (ok || GetLastError() != bad[i].err || p != 0x55) { printf("FAIL: CPAcquireContext flags %#lx: %d %#lx, output %#lx\n", bad[i].flags, ok, GetLastError(), (DWORD)p); fails++; }
        if (ok) release(p, 0);
    }
    ULONG_PTR p = 0x55;
    CHECK(acquire(&p, NULL, CRYPT_VERIFYCONTEXT, &vt) && p && p != 0x55 && release(p, 0));
}

int main(void)
{
    need_own_prefix();
    CoInitialize(NULL);
    CreateDirectoryA(T, NULL);
    update_inis(); after_a_failure(); nothing_lost(); ini2reg(); bitreg(); copyinf(); profile_items(); verify_inf(); queue_flags(); nul_in_inf();
    views(); wmi_views(); win32_bus();
    dss();
    if (!fails) printf("TEST_SETUP_WMI_1440 OK\n");
    return fails != 0;
}
