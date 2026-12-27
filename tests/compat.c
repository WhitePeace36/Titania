/* Compatibility subsystems found while bringing up an MFC/Inno-Setup game (4Classic): atoms, INI
 * files, activation contexts, mmio/RIFF, Unicode normalization and IDN, processor topology, WMI,
 * the LISTBOX control, CBT hooks, registered messages, scroll bars, critical-section debug info,
 * KTM transactions, VirtualProtect on system code, delay-load forwarders (shfolder, combase), the
 * explicit AppUserModelID (Electron/Chromium). */
#define COBJMACROS
#define _WIN32_DCOM
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <string.h>
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <wbemidl.h>
#include <shlobj.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static void test_atoms(void)
{
    ATOM a = GlobalAddAtomW(L"Titania.Test"), b = GlobalAddAtomW(L"titania.test");
    CHECK(a >= 0xC000 && a == b);                                   /* case-insensitive, refcounted */
    WCHAR name[64];
    CHECK(GlobalGetAtomNameW(a, name, 64) == 12 && !wcscmp(name, L"Titania.Test"));
    CHECK(GlobalFindAtomW(L"TITANIA.TEST") == a);
    CHECK(GlobalDeleteAtom(a) == 0 && GlobalFindAtomW(L"Titania.Test") == a);   /* one reference left */
    CHECK(GlobalDeleteAtom(a) == 0 && GlobalFindAtomW(L"Titania.Test") == 0);
    CHECK(AddAtomA("#123") == 123 && AddAtomA((LPCSTR)MAKEINTATOM(77)) == 77);
    char an[16]; CHECK(GetAtomNameA(123, an, sizeof an) == 4 && !strcmp(an, "#123"));
    CHECK(FindAtomA("not-there") == 0 && GetLastError() == ERROR_FILE_NOT_FOUND);
}

static void test_ini(void)
{
    char dir[MAX_PATH], path[MAX_PATH], buf[256];
    GetTempPathA(MAX_PATH, dir);
    snprintf(path, sizeof path, "%stitania_compat.ini", dir);
    DeleteFileA(path);
    FILE *f = fopen(path, "wb");
    fputs("; comment\r\n[Main]\r\nName = \"Quoted Value\" \r\nCount=42\r\nHex=0x1F\r\n\r\n[Other]\r\nKey=v\r\n", f);
    fclose(f);
    CHECK(GetPrivateProfileStringA("main", "NAME", "x", buf, sizeof buf, path) == 12 && !strcmp(buf, "Quoted Value"));
    CHECK(GetPrivateProfileIntA("Main", "Count", 7, path) == 42);
    CHECK(GetPrivateProfileIntA("Main", "Hex", 7, path) == 0x1F);
    CHECK(GetPrivateProfileIntA("Main", "Missing", 7, path) == 7);
    CHECK(GetPrivateProfileStringA("Main", "Missing", "def  ", buf, sizeof buf, path) == 3 && !strcmp(buf, "def"));
    CHECK(GetPrivateProfileStringA("Main", "Name", "", buf, 5, path) == 4 && !strcmp(buf, "Quot"));   /* truncated: size - 1 */
    /* section names and keys as double-NUL lists */
    DWORD n = GetPrivateProfileSectionNamesA(buf, sizeof buf, path);
    CHECK(n == 11 && !strcmp(buf, "Main") && !strcmp(buf + 5, "Other") && buf[11] == 0);
    n = GetPrivateProfileStringA("Main", NULL, "", buf, sizeof buf, path);
    CHECK(n == 15 && !strcmp(buf, "Name") && !strcmp(buf + 5, "Count") && !strcmp(buf + 11, "Hex"));
    /* writing keeps the rest of the file */
    CHECK(WritePrivateProfileStringA("Main", "Count", "43", path));
    CHECK(WritePrivateProfileStringA("New", "K", "1", path));
    CHECK(WritePrivateProfileStringA("Other", NULL, NULL, path));   /* delete a section */
    CHECK(GetPrivateProfileIntA("Main", "Count", 0, path) == 43);
    CHECK(GetPrivateProfileIntA("New", "K", 0, path) == 1);
    CHECK(GetPrivateProfileStringA("Other", "Key", "gone", buf, sizeof buf, path) == 4 && !strcmp(buf, "gone"));
    f = fopen(path, "rb"); size_t got = fread(buf, 1, sizeof buf - 1, f); buf[got] = 0; fclose(f);
    CHECK(strstr(buf, "; comment\r\n[Main]\r\n") == buf);
    /* structs carry a checksum */
    struct { int a; short b; } s = { 0x12345678, 0x55 }, t = { 0, 0 };
    CHECK(WritePrivateProfileStructA("S", "v", &s, sizeof s, path));
    CHECK(GetPrivateProfileStructA("S", "v", &t, sizeof t, path) && t.a == s.a && t.b == s.b);
    CHECK(!GetPrivateProfileStructA("S", "v", &t, sizeof t - 2, path));
    /* Unicode file (UTF-16 with BOM) stays UTF-16 */
    snprintf(path, sizeof path, "%stitania_compat16.ini", dir);
    f = fopen(path, "wb"); fwrite("\xFF\xFE[\0A\0]\0\r\0\n\0k\0=\0\xE4\0\r\0\n\0", 1, 24, f); fclose(f);
    WCHAR wpath[MAX_PATH], wb[32]; MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, MAX_PATH);
    CHECK(GetPrivateProfileStringW(L"A", L"k", L"", wb, 32, wpath) == 1 && wb[0] == 0xE4);
    CHECK(WritePrivateProfileStringW(L"A", L"j", L"\x00F6", wpath));
    f = fopen(path, "rb"); unsigned char head[2]; CHECK(fread(head, 1, 2, f) == 2 && head[0] == 0xFF && head[1] == 0xFE); fclose(f);
    CHECK(GetPrivateProfileStringW(L"A", L"j", L"", wb, 32, wpath) == 1 && wb[0] == 0xF6);
    DeleteFileA(path);
}

/* contexts made, used and released on several threads at once: the live set stays consistent */
static volatile LONG actctx_bad;
static DWORD WINAPI actctx_churn(void *p)
{
    ACTCTXW ac = { sizeof ac };
    ac.lpSource = (const WCHAR *)p;
    for (int i = 0; i < 300; i++) {
        HANDLE h = CreateActCtxW(&ac);
        ULONG_PTR c = 0;
        if (h == INVALID_HANDLE_VALUE || !ActivateActCtx(h, &c) || !DeactivateActCtx(0, c)) InterlockedIncrement(&actctx_bad);
        AddRefActCtx(h); ReleaseActCtx(h); ReleaseActCtx(h);
    }
    return 0;
}
/* one handle shared: three threads activate it while another creates, publishes and releases it
 * (bug: lookup and reference were two steps; a handle released between them was freed under the
 * activating thread, whose DeactivateActCtx then freed it again: free(): invalid pointer) */
static HANDLE volatile actctx_shared;
static volatile LONG actctx_stop, actctx_ok, actctx_badrc;
static DWORD WINAPI actctx_user(void *p)
{
    (void)p;
    while (!actctx_stop) {
        HANDLE h = actctx_shared; ULONG_PTR c = 0;
        if (!h) continue;
        SetLastError(0xdeadbeef);
        if (ActivateActCtx(h, &c)) { InterlockedIncrement(&actctx_ok); if (!DeactivateActCtx(0, c)) InterlockedIncrement(&actctx_badrc); }
        else if (GetLastError() != ERROR_INVALID_PARAMETER) InterlockedIncrement(&actctx_badrc);
        ZombifyActCtx(h);   /* stale: ERROR_INVALID_PARAMETER, never a write to freed memory */
        /* (no AddRef/Release here: a stale handle whose address a new context reuses would release
         * the creator's reference, a program bug Windows does not survive either) */
    }
    return 0;
}
static void test_actctx_shared(const WCHAR *exe)
{
    ACTCTXW ac = { sizeof ac };
    ac.lpSource = exe;
    HANDLE t[3];
    for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, actctx_user, NULL, 0, NULL);
    DWORD t0 = GetTickCount();
    int n = 0;
    while (GetTickCount() - t0 < 1500) { HANDLE h = CreateActCtxW(&ac); actctx_shared = h; ReleaseActCtx(h); n++; }
    actctx_stop = 1;
    WaitForMultipleObjects(3, t, TRUE, INFINITE);
    for (int i = 0; i < 3; i++) CloseHandle(t[i]);
    CHECK(actctx_badrc == 0 && n > 100);
}

/* INI writes produce exactly the bytes Windows writes (Wine's kernel32 profile tests pass these on
 * Windows): no blank line before a new section, the rest of the file byte for byte */
static void put_file(const char *path, const char *data, size_t n) { FILE *f = fopen(path, "wb"); fwrite(data, 1, n, f); fclose(f); }
static int file_is(const char *path, const char *data, size_t n)
{
    char buf[512];
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t got = fread(buf, 1, sizeof buf, f);
    fclose(f);
    if (got != n || memcmp(buf, data, n)) {
        printf("  file %s: got %u bytes '", path, (unsigned)got);
        for (size_t i = 0; i < got; i++) printf(buf[i] == '\r' ? "\\r" : buf[i] == '\n' ? "\\n" : buf[i] ? "%c" : "\\0", buf[i]);
        printf("'\n");
        return 0;
    }
    return 1;
}
#define FILE_IS(p, s) file_is(p, s, sizeof s - 1)
#define PUT_FILE(p, s) put_file(p, s, sizeof s - 1)

static void test_ini_write(void)
{
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, dir);
    snprintf(path, sizeof path, "%stitania_iniw.ini", dir);
    DeleteFileA(path);
    /* NULL section: ERROR_FILE_NOT_FOUND, the file is not created (bug: TRUE) */
    SetLastError(0xdeadbeef);
    CHECK(!WritePrivateProfileStringA(NULL, "key", "string", path) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES);
    /* all NULL: the documented flush returns FALSE */
    CHECK(!WritePrivateProfileStringA(NULL, NULL, NULL, path));
    CHECK(!WritePrivateProfileSectionA(NULL, NULL, path));
    SetLastError(0xdeadbeef);
    CHECK(!WritePrivateProfileSectionA(NULL, "a=1\0", path) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES);
    /* a write with a section opens (creates) the file even when there is nothing to change */
    CHECK(WritePrivateProfileStringA("App", NULL, NULL, path) && FILE_IS(path, ""));
    DeleteFileA(path);
    CHECK(WritePrivateProfileStringA("App", "key", NULL, path) && FILE_IS(path, ""));
    /* deleting what is not there leaves an empty file empty */
    PUT_FILE(path, "");
    CHECK(WritePrivateProfileStringA("App", NULL, "string", path) && FILE_IS(path, ""));
    CHECK(WritePrivateProfileStringA("App", "key", NULL, path) && FILE_IS(path, ""));
    CHECK(WritePrivateProfileStringA("App", "key", "", path) && FILE_IS(path, "[App]\r\nkey=\r\n"));
    DeleteFileA(path);
    /* empty file name */
    SetLastError(0xdeadbeef);
    CHECK(!WritePrivateProfileStringA("App", "key", "string", "") && GetLastError() == ERROR_ACCESS_DENIED);
    /* building a file: sections follow each other without blank lines (bug: one before each new section) */
    CHECK(WritePrivateProfileStringA("App1", "key1", "string1", path));
    CHECK(WritePrivateProfileStringA("App1", "key2", "string2", path));
    CHECK(WritePrivateProfileStringA("App1", "key3", "string3", path));
    CHECK(WritePrivateProfileStringA("App2", "key4", "string4", path));
    CHECK(WritePrivateProfileStringA("App3", "key5", "string5", path));
    CHECK(FILE_IS(path, "[App1]\r\nkey1=string1\r\nkey2=string2\r\nkey3=string3\r\n[App2]\r\nkey4=string4\r\n[App3]\r\nkey5=string5\r\n"));
    CHECK(WritePrivateProfileStringA("App1", "key2", NULL, path) && WritePrivateProfileStringA("App1", "key2", NULL, path));
    CHECK(FILE_IS(path, "[App1]\r\nkey1=string1\r\nkey3=string3\r\n[App2]\r\nkey4=string4\r\n[App3]\r\nkey5=string5\r\n"));
    CHECK(WritePrivateProfileStringA("App1", NULL, "string1", path));
    CHECK(FILE_IS(path, "[App2]\r\nkey4=string4\r\n[App3]\r\nkey5=string5\r\n"));
    CHECK(WritePrivateProfileStringA("App2", NULL, NULL, path) && FILE_IS(path, "[App3]\r\nkey5=string5\r\n"));
    CHECK(WritePrivateProfileStringA("App3", "key5", NULL, path) && FILE_IS(path, "[App3]\r\n"));
    /* WritePrivateProfileSection: a new section at the end without a blank line, an existing one in place */
    PUT_FILE(path, "[a]\r\nk=1\r\n");
    CHECK(WritePrivateProfileSectionA("b", "x=1\0y=2\0", path) && FILE_IS(path, "[a]\r\nk=1\r\n[b]\r\nx=1\r\ny=2\r\n"));
    CHECK(WritePrivateProfileSectionA("A", "z=9\0", path) && FILE_IS(path, "[A]\r\nz=9\r\n[b]\r\nx=1\r\ny=2\r\n"));
    CHECK(WritePrivateProfileSectionA("b", NULL, path) && FILE_IS(path, "[A]\r\nz=9\r\n"));
    /* a hand-written file keeps its comments, blank lines, LF line ends and the blanks around '=' of a
     * changed key (bug: every line was rewritten with CRLF, "x = old" became "x=new") */
    static const char lf[] = "; top\n[a]\nk=1\n; note\n\n[b]\nX = old \n";
    put_file(path, lf, sizeof lf - 1);
    CHECK(WritePrivateProfileStringA("b", "x", "new", path));
    CHECK(FILE_IS(path, "; top\n[a]\nk=1\n; note\n\n[b]\nX = new\n"));
    CHECK(WritePrivateProfileStringA("a", "j", "2", path));   /* after the last key, before the comment and blank line */
    CHECK(FILE_IS(path, "; top\n[a]\nk=1\nj=2\r\n; note\n\n[b]\nX = new\n"));
    /* a last line without a line end gets one before anything is appended */
    PUT_FILE(path, "[a]\r\nk=1");
    CHECK(WritePrivateProfileStringA("a", "j", "2", path) && FILE_IS(path, "[a]\r\nk=1\r\nj=2\r\n"));
    PUT_FILE(path, "[a]\r\nk=1");
    CHECK(WritePrivateProfileStringA("c", "n", "3", path) && FILE_IS(path, "[a]\r\nk=1\r\n[c]\r\nn=3\r\n"));
    /* a key without '=' gets one */
    PUT_FILE(path, "[s]\r\nname3\r\n");
    CHECK(WritePrivateProfileStringA("s", "NAME3", "v", path) && FILE_IS(path, "[s]\r\nname3=v\r\n"));
    /* UTF-16LE with BOM: written back as UTF-16LE, exact bytes */
    PUT_FILE(path, "\xFF\xFE[\0s\0]\0\r\0\n\0");
    WCHAR wpath[MAX_PATH]; MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, MAX_PATH);
    CHECK(WritePrivateProfileStringW(L"t", L"k", L"\x20AC", wpath));
    CHECK(file_is(path, "\xFF\xFE[\0s\0]\0\r\0\n\0[\0t\0]\0\r\0\n\0k\0=\0\xAC\x20\r\0\n\0", 32));
    /* UTF-16BE with BOM is read and kept */
    PUT_FILE(path, "\xFE\xFF\0[\0s\0]\0\r\0\n\0k\0=\0v");
    char buf[16];
    CHECK(GetPrivateProfileStringA("s", "k", "", buf, sizeof buf, path) == 1 && !strcmp(buf, "v"));
    CHECK(WritePrivateProfileStringA("s", "k", "w", path) && file_is(path, "\xFE\xFF\0[\0s\0]\0\r\0\n\0k\0=\0w", 18));
    /* reading: CR-only line ends; a line without '=' is no key in the key list but is one in the section */
    PUT_FILE(path, "[s]\rname1=val1\rname3\rname4=a\r[t]\r");
    CHECK(GetPrivateProfileStringA("s", "name4", "", buf, sizeof buf, path) == 1 && !strcmp(buf, "a"));
    char list[64];
    memset(list, 'x', sizeof list);
    CHECK(GetPrivateProfileStringA("s", NULL, "", list, sizeof list, path) == 12 && !memcmp(list, "name1\0name4\0\0", 13));
    SetLastError(0xdeadbeef);
    CHECK(GetPrivateProfileSectionA("s", list, sizeof list, path) == 25 && !memcmp(list, "name1=val1\0name3\0name4=a\0\0", 26) && GetLastError() == 0);
    SetLastError(0xdeadbeef);
    CHECK(GetPrivateProfileSectionA("t", list, sizeof list, path) == 0 && GetLastError() == 0);   /* empty but there */
    SetLastError(0xdeadbeef);
    CHECK(GetPrivateProfileSectionA("u", list, sizeof list, path) == 0 && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* a list that fits exactly is still cut: size - 2 (bug: the full list, size - 1) */
    memset(list, 'x', sizeof list);
    CHECK(GetPrivateProfileSectionNamesA(list, 5, path) == 3 && !memcmp(list, "s\0t\0\0", 5));
    memset(list, 'x', sizeof list);
    CHECK(GetPrivateProfileSectionNamesA(list, 6, path) == 4 && !memcmp(list, "s\0t\0\0", 5));
    /* GetPrivateProfileInt: an empty value is the default; NULL section or key reads the list (no number: 0) */
    PUT_FILE(path, "[s]\r\nempty=\r\nn=12\r\n");
    CHECK(GetPrivateProfileIntA("s", "empty", 7, path) == 7);
    CHECK(GetPrivateProfileIntA("s", "n", 7, path) == 12);
    CHECK(GetPrivateProfileIntA(NULL, NULL, 70, path) == 0);
    CHECK(GetPrivateProfileIntA("s", NULL, 70, path) == 0);
    CHECK(GetPrivateProfileIntA("none", NULL, 70, path) == 70);
    /* win.ini exists as on Windows (its [Mail] section) */
    CHECK(GetProfileIntA("Mail", "MAPI", 0) == 1);
    CHECK(GetPrivateProfileIntA(NULL, NULL, 70, NULL) == 0);
    /* a program holding the file without sharing: writes fail with ERROR_SHARING_VIOLATION, reads see no file */
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0xdeadbeef);
    CHECK(!WritePrivateProfileStringA("s", "n", "13", path) && GetLastError() == ERROR_SHARING_VIOLATION);
    CloseHandle(h);
    h = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(GetPrivateProfileIntA("s", "n", 7, path) == 7);
    CloseHandle(h);
    h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(WritePrivateProfileStringA("s", "n", "13", path) && GetPrivateProfileIntA("s", "n", 7, path) == 13);
    CloseHandle(h);
    /* NUL bytes before the first section stay */
    PUT_FILE(path, "a\0b\r\n[s]\r\n");
    CHECK(WritePrivateProfileStringA("s", "k", "v", path) && file_is(path, "a\0b\r\n[s]\r\nk=v\r\n", 15));
    /* review F6: bytes that are no UTF-8 (a CP1252/CP932 file) stay byte for byte when another key is
     * written (bug: the blank was eaten and U+FFFD written) */
    PUT_FILE(path, "[s]\r\nname=caf\xe9 \x82\xa0\r\nbare\r\nk=1\r\n[e]\r\n");
    CHECK(WritePrivateProfileStringA("s", "k", "2", path) && FILE_IS(path, "[s]\r\nname=caf\xe9 \x82\xa0\r\nbare\r\nk=2\r\n[e]\r\n"));
    PUT_FILE(path, "[s]\nx=\xff\xfe\x80\n[t]\ny=1\n");
    CHECK(WritePrivateProfileStringA("t", "z", "3", path) && FILE_IS(path, "[s]\nx=\xff\xfe\x80\n[t]\ny=1\nz=3\r\n"));
    /* review F10: a line without '=' is no key (the default), lists and sections with size 1 return 0 */
    {
        WCHAR wpath[MAX_PATH], wbuf[16];
        char abuf[16];
        MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, MAX_PATH);
        PUT_FILE(path, "[s]\r\nbare\r\nk=1\r\n");
        CHECK(GetPrivateProfileStringA("s", "bare", "DEF", abuf, sizeof abuf, path) == 3 && !strcmp(abuf, "DEF"));
        wbuf[0] = 'x'; CHECK(GetPrivateProfileSectionW(L"s", wbuf, 1, wpath) == 0 && !wbuf[0]);
        wbuf[0] = 'x'; CHECK(GetPrivateProfileStringW(L"s", NULL, L"", wbuf, 1, wpath) == 0 && !wbuf[0]);
        abuf[0] = 'x'; CHECK(GetPrivateProfileStringA("s", NULL, "", abuf, 1, path) == 0 && !abuf[0]);
        /* a size of 2^30 (more than the buffer, but the value fits) does not wrap the internal size */
        PUT_FILE(path, "[s]\r\nk=abcdefgh\r\n");
        CHECK(GetPrivateProfileStringA("s", "k", "", abuf, 0x40000000, path) == 8 && !strcmp(abuf, "abcdefgh"));
    }
    DeleteFileA(path);
}

static void test_actctx(void)
{
    WCHAR exe[MAX_PATH]; GetModuleFileNameW(NULL, exe, MAX_PATH);
    ACTCTXW ac = { sizeof ac };
    /* Win11 10.0.26100: an exe with no .rsrc section fails with ERROR_RESOURCE_DATA_NOT_FOUND (1812);
     * a PE with .rsrc but no RT_MANIFEST fails with ERROR_RESOURCE_TYPE_NOT_FOUND (1813). */
    ac.lpSource = exe;
    SetLastError(0xdeadbeef);
    CHECK(CreateActCtxW(&ac) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_RESOURCE_DATA_NOT_FOUND);
    char adir[MAX_PATH], apath[MAX_PATH + 32];
    GetTempPathA(MAX_PATH, adir);
    snprintf(apath, sizeof apath, "%stt_compat_%lu.manifest", adir, GetCurrentProcessId());
    static const char minimal_manifest[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity version=\"1.0.0.0\" name=\"Titania.Compat\" type=\"win32\"/>"
        "</assembly>";
    FILE *mf = fopen(apath, "wb");
    CHECK(mf != NULL);
    if (mf) { fwrite(minimal_manifest, 1, sizeof minimal_manifest - 1, mf); fclose(mf); }
    WCHAR mpath[MAX_PATH + 32];
    MultiByteToWideChar(CP_ACP, 0, apath, -1, mpath, MAX_PATH + 32);
    ac.lpSource = mpath;
    HANDLE h = CreateActCtxW(&ac);
    CHECK(h != INVALID_HANDLE_VALUE);
    ULONG_PTR c1 = 0, c2 = 0;
    CHECK(ActivateActCtx(h, &c1) && c1);
    CHECK(ActivateActCtx(NULL, &c2) && c2 && c2 != c1);
    HANDLE cur = (HANDLE)1; CHECK(GetCurrentActCtx(&cur) && cur == NULL);
    CHECK(DeactivateActCtx(0, c2));
    CHECK(GetCurrentActCtx(&cur) && cur == h); ReleaseActCtx(cur);
    ACTIVATION_CONTEXT_BASIC_INFORMATION bi; SIZE_T w = 0;
    CHECK(QueryActCtxW(QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX, NULL, NULL, ActivationContextBasicInformation, &bi, sizeof bi, &w) && bi.hActCtx == h);
    ReleaseActCtx(bi.hActCtx);
    ACTCTX_SECTION_KEYED_DATA kd = { sizeof kd };
    CHECK(!FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"comctl32.dll", &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
    CHECK(DeactivateActCtx(0, c1));
    ReleaseActCtx(h);
    ac.lpSource = L"C:\\does\\not\\exist.manifest";
    CHECK(CreateActCtxW(&ac) == INVALID_HANDLE_VALUE);
    /* handles are checked against the live contexts: memory that merely looks like one (its magic)
     * and a released context are ERROR_INVALID_PARAMETER (bug: a readable block with the magic
     * passed as a context) */
    static DWORD __attribute__((aligned(16))) fake[16] = { 0x58544341u, 5 };
    ULONG_PTR c3 = 0;
    SetLastError(0xdeadbeef);
    CHECK(!ActivateActCtx((HANDLE)fake, &c3) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!ZombifyActCtx((HANDLE)fake) && GetLastError() == ERROR_INVALID_PARAMETER);
    ReleaseActCtx((HANDLE)fake); AddRefActCtx((HANDLE)fake);   /* ignored */
    CHECK(fake[1] == 5);
    ac.lpSource = mpath;
    h = CreateActCtxW(&ac);
    CHECK(h != INVALID_HANDLE_VALUE);
    ReleaseActCtx(h);
    SetLastError(0xdeadbeef);
    CHECK(!ActivateActCtx(h, &c3) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* cost of the handle check (MFC activates around every window message): Activate + Deactivate */
    h = CreateActCtxW(&ac);
    LARGE_INTEGER f0, t0, t1; QueryPerformanceFrequency(&f0);
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < 200000; i++) { ActivateActCtx(h, &c3); DeactivateActCtx(0, c3); }
    QueryPerformanceCounter(&t1);
    printf("actctx: Activate+Deactivate %.0f ns\n", (double)(t1.QuadPart - t0.QuadPart) * 1e9 / f0.QuadPart / 200000);
    ReleaseActCtx(h);
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, actctx_churn, mpath, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, INFINITE);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(actctx_bad == 0);
    test_actctx_shared(mpath);
    DeleteFileA(apath);
}

/* QueryActCtxSettingsW: <windowsSettings> of a context's manifest (cases from Wine's kernel32 actctx
 * tests, which record Windows' results) */
static HANDLE settings_ctx(const char *xml)
{
    char dir[MAX_PATH], path[MAX_PATH + 32];
    GetTempPathA(MAX_PATH, dir);
    snprintf(path, sizeof path, "%stt_settings_%lu.manifest", dir, GetCurrentProcessId());
    FILE *f = fopen(path, "wb"); fputs(xml, f); fclose(f);
    ACTCTXA ac = { sizeof ac };
    ac.lpSource = path;
    HANDLE h = CreateActCtxA(&ac);
    DeleteFileA(path);
    return h;
}
static void test_actctx_settings(void)
{
    static const char m1[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity version=\"1.0.0.0\" name=\"Titania.Test\" type=\"win32\"></assemblyIdentity>"
        "<application xmlns=\"urn:schemas-microsoft-com:asm.v3\"><windowsSettings>"
        "<dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">true</dpiAware>"
        "<dpiAwareness xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">true</dpiAwareness>"
        "</windowsSettings></application></assembly>";
    static const char m2[] =   /* prefixed namespaces */
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<application xmlns=\"urn:schemas-microsoft-com:asm.v3\" xmlns:ws05=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\""
        " xmlns:ws16=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\"><windowsSettings>"
        "<ws05:disableTheming>true</ws05:disableTheming><ws05:dpiAware>True/PM</ws05:dpiAware>"
        "<ws16:longPathAware>true</ws16:longPathAware></windowsSettings></application></assembly>";
    static const char m3[] =   /* broken: the asmv3 prefix is never declared -> nothing found */
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><asmv3:application>"
        "<asmv3:windowsSettings xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\"><dpiAware>true</dpiAware>"
        "</asmv3:windowsSettings></asmv3:application></assembly>";
    static const char m4[] =   /* only the first application element with content is looked at */
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><application/>"
        "<application xmlns=\"urn:schemas-microsoft-com:asm.v3\"><windowsSettings>"
        "<dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">true</dpiAware></windowsSettings></application>"
        "<application/><application xmlns=\"urn:schemas-microsoft-com:asm.v3\"><windowsSettings>"
        "<dpiAwareness xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">true</dpiAwareness></windowsSettings></application>"
        "</assembly>";
    static const WCHAR ns05[] = L"http://schemas.microsoft.com/SMI/2005/WindowsSettings";
    static const WCHAR ns16[] = L"http://schemas.microsoft.com/SMI/2016/WindowsSettings";
    WCHAR buf[80]; SIZE_T size;
    HANDLE h = settings_ctx(m1);
    CHECK(h != INVALID_HANDLE_VALUE);
    SetLastError(0xdeadbeef);
    CHECK(!QueryActCtxSettingsW(1, h, NULL, L"dpiAware", buf, 80, &size) && GetLastError() == ERROR_INVALID_PARAMETER);   /* flags */
    SetLastError(0xdeadbeef);
    CHECK(!QueryActCtxSettingsW(0, h, L"dummy", L"dpiAware", buf, 80, &size) && GetLastError() == ERROR_INVALID_PARAMETER);   /* unknown namespace */
    SetLastError(0xdeadbeef);
    CHECK(!QueryActCtxSettingsW(0, h, NULL, NULL, buf, 80, &size) && GetLastError() == ERROR_INVALID_PARAMETER);   /* no name */
    SetLastError(0xdeadbeef);
    CHECK(!QueryActCtxSettingsW(0, (HANDLE)(ULONG_PTR)0x1234, NULL, L"dpiAware", buf, 80, &size) && GetLastError() == ERROR_INVALID_PARAMETER);   /* bad handle */
    size = 0xdead; memset(buf, 0xcc, sizeof buf);
    CHECK(QueryActCtxSettingsW(0, h, NULL, L"dpiAware", buf, 80, &size) && !wcscmp(buf, L"true") && size == 5);   /* 2005 namespace by default */
    size = 0xdead; memset(buf, 0xcc, sizeof buf); SetLastError(0xdeadbeef);
    CHECK(!QueryActCtxSettingsW(0, h, NULL, L"dummy", buf, 80, &size) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND && buf[0] == 0xcccc);
    size = 0xdead; memset(buf, 0xcc, sizeof buf);
    CHECK(QueryActCtxSettingsW(0, h, ns05, L"dpiAware", buf, 5, &size) && !wcscmp(buf, L"true") && size == 5);
    memset(buf, 0xcc, sizeof buf); SetLastError(0xdeadbeef);
    CHECK(!QueryActCtxSettingsW(0, h, ns16, L"dpiAware", buf, 5, &size) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND && buf[0] == 0xcccc);   /* other namespace */
    memset(buf, 0xcc, sizeof buf); SetLastError(0xdeadbeef);
    CHECK(!QueryActCtxSettingsW(0, h, NULL, L"dpiAwareness", buf, 5, &size) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND && buf[0] == 0xcccc);
    size = 0xdead; memset(buf, 0xcc, sizeof buf);
    CHECK(QueryActCtxSettingsW(0, h, ns16, L"dpiAwareness", buf, 5, &size) && !wcscmp(buf, L"true") && size == 5);
    size = 0xdead; memset(buf, 0xcc, sizeof buf);
    CHECK(QueryActCtxSettingsW(0, h, NULL, L"dpiAware", buf, 4, &size) && !wcscmp(buf, L"true") && size == 5);   /* Windows: the string's length is enough */
    size = 0xdead; memset(buf, 0xcc, sizeof buf); SetLastError(0xdeadbeef);
    CHECK(!QueryActCtxSettingsW(0, h, NULL, L"dpiAware", buf, 3, &size) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && buf[0] == 0xcccc && size == 5);
    size = 0xdead; SetLastError(0xdeadbeef);
    CHECK(!QueryActCtxSettingsW(0, h, NULL, L"dpiAware", NULL, 0, &size) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && size == 5);   /* size query */
    CHECK(QueryActCtxSettingsW(0, h, NULL, L"dpiAware", buf, 80, NULL) && !wcscmp(buf, L"true"));   /* no length wanted */
    ReleaseActCtx(h);
    h = settings_ctx(m2);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK(QueryActCtxSettingsW(0, h, NULL, L"dpiAware", buf, 80, &size) && !wcscmp(buf, L"True/PM") && size == 8);   /* value as written */
    CHECK(QueryActCtxSettingsW(0, h, ns16, L"longPathAware", buf, 80, &size) && !wcscmp(buf, L"true"));
    ReleaseActCtx(h);
    h = settings_ctx(m3);
    CHECK(h != INVALID_HANDLE_VALUE);
    SetLastError(0xdeadbeef);
    CHECK(!QueryActCtxSettingsW(0, h, NULL, L"dpiAware", buf, 80, &size) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
    ReleaseActCtx(h);
    h = settings_ctx(m4);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK(QueryActCtxSettingsW(0, h, NULL, L"dpiAware", buf, 80, &size));
    SetLastError(0xdeadbeef);
    CHECK(!QueryActCtxSettingsW(0, h, ns16, L"dpiAwareness", buf, 80, &size) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
    ReleaseActCtx(h);
    /* not XML at all: nothing to find */
    h = settings_ctx("this is not a manifest");
    if (h != INVALID_HANDLE_VALUE) {
        SetLastError(0xdeadbeef);
        CHECK(!QueryActCtxSettingsW(0, h, NULL, L"dpiAware", buf, 80, &size) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
        ReleaseActCtx(h);
    }
    /* the process default context: compat.exe has no manifest */
    SetLastError(0xdeadbeef);
    CHECK(!QueryActCtxSettingsW(0, NULL, NULL, L"dpiAware", buf, 80, &size) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
    /* a context made from a PE file without a manifest resource */
    WCHAR exe[MAX_PATH]; GetModuleFileNameW(NULL, exe, MAX_PATH);
    ACTCTXW ac = { sizeof ac }; ac.lpSource = exe;
    h = CreateActCtxW(&ac);
    if (h != INVALID_HANDLE_VALUE) {
        SetLastError(0xdeadbeef);
        CHECK(!QueryActCtxSettingsW(0, h, NULL, L"dpiAware", buf, 80, &size) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
        ReleaseActCtx(h);
    }
}

/* ---- custom I/O procedures: a game's "PAK " archive with WAVs in it, opened as "game.pak+boom.wav" (bug:
 * mmioInstallIOProc was a stub returning NULL and mmioOpen of such a name failed: no sound) */
static BYTE pak_wav[44 + 32];
static struct { int opens, closes, reads, bad_reads, seeks, renames, user; char name[64]; WCHAR wname[64]; LPARAM a, b; } pak;
static LRESULT pak_io(MMIOINFO *mi, UINT msg, LPARAM a, LPARAM b, BOOL wide)
{
    LONG size = sizeof pak_wav;
    switch (msg) {
    case MMIOM_OPEN:
        pak.opens++;
        if (wide) lstrcpynW(pak.wname, (const WCHAR *)a, 64); else lstrcpynA(pak.name, (const char *)a, 64);
        if (wide ? !wcsstr((const WCHAR *)a, L"+boom.wav") : !strstr((const char *)a, "boom.wav")) return MMIOERR_FILENOTFOUND;
        mi->lDiskOffset = 0;
        mi->adwInfo[1] = 0x1234;   /* the procedure's own state */
        return 0;
    case MMIOM_CLOSE: pak.closes++; pak.a = a; return 0;
    case MMIOM_READ: {
        pak.reads++;
        if (mi->lDiskOffset >= size) { pak.bad_reads++; return 0; }
        LONG n = (LONG)b < size - mi->lDiskOffset ? (LONG)b : size - mi->lDiskOffset;
        memcpy((char *)a, pak_wav + mi->lDiskOffset, n);
        mi->lDiskOffset += n;
        return n;
    }
    case MMIOM_WRITE: case MMIOM_WRITEFLUSH: return -1;
    case MMIOM_SEEK: {
        pak.seeks++;
        LONG base = b == SEEK_SET ? 0 : b == SEEK_CUR ? mi->lDiskOffset : size;
        if (base + (LONG)a < 0 || base + (LONG)a > size) return -1;
        return mi->lDiskOffset = base + (LONG)a;
    }
    case MMIOM_RENAME: pak.renames++; lstrcpynA(pak.name, (const char *)a, 64); return 0;
    default: pak.user = msg; pak.a = a; pak.b = b; return 42;
    }
}
static LRESULT CALLBACK pak_proc(LPSTR mi, UINT msg, LPARAM a, LPARAM b) { return pak_io((MMIOINFO *)mi, msg, a, b, FALSE); }
static LRESULT CALLBACK pak_procw(LPSTR mi, UINT msg, LPARAM a, LPARAM b) { return pak_io((MMIOINFO *)mi, msg, a, b, TRUE); }
static LRESULT CALLBACK other_proc(LPSTR mi, UINT msg, LPARAM a, LPARAM b) { (void)mi; (void)msg; (void)a; (void)b; return MMIOERR_CANNOTOPEN; }
/* a "CPK " archive procedure that chains to the system's DOS procedure (MMIO_FINDPROC): the element is pak_wav at
 * offset 16 of a real file; opens, reads, seeks and closes are forwarded with the file's own MMIOINFO */
static LPMMIOPROC chain_dos;
static char chain_path[MAX_PATH];
static int chain_reads;
static LRESULT CALLBACK chain_proc(LPSTR s, UINT msg, LPARAM a, LPARAM b)
{
    MMIOINFO *mi = (MMIOINFO *)s;
    LRESULT r;
    switch (msg) {
    case MMIOM_OPEN:
        if ((r = chain_dos(s, MMIOM_OPEN, (LPARAM)chain_path, 0))) return r;
        if (chain_dos(s, MMIOM_SEEK, 16, SEEK_SET) != 16) { chain_dos(s, MMIOM_CLOSE, 0, 0); return MMIOERR_CANNOTOPEN; }
        mi->lDiskOffset = 0;
        return 0;
    case MMIOM_READ: chain_reads++; return chain_dos(s, MMIOM_READ, a, b);   /* the DOS procedure advances lDiskOffset */
    case MMIOM_SEEK:
        r = chain_dos(s, MMIOM_SEEK, b == SEEK_SET ? a + 16 : a, b);
        if (r == -1 || r < 16) return -1;
        return mi->lDiskOffset = (LONG)r - 16;
    case MMIOM_CLOSE: return chain_dos(s, MMIOM_CLOSE, a, b);
    default: return MMSYSERR_NOTSUPPORTED;
    }
}
/* a writable memory-backed procedure ("WMP "): logs the MMIOM_SEEK / MMIOM_WRITE it gets */
static BYTE wmp_data[64];
static LONG wmp_size;
static struct { int n; UINT msg[16]; LONG a[16], b[16]; } wmp;
static LRESULT CALLBACK wmp_proc(LPSTR s, UINT msg, LPARAM a, LPARAM b)
{
    MMIOINFO *mi = (MMIOINFO *)s;
    switch (msg) {
    case MMIOM_OPEN: mi->lDiskOffset = 0; if (mi->dwFlags & MMIO_CREATE) wmp_size = 0; return 0;
    case MMIOM_CLOSE: return 0;
    case MMIOM_READ: {
        LONG n = mi->lDiskOffset >= wmp_size ? 0 : (LONG)b < wmp_size - mi->lDiskOffset ? (LONG)b : wmp_size - mi->lDiskOffset;
        memcpy((char *)a, wmp_data + mi->lDiskOffset, n);
        mi->lDiskOffset += n;
        return n;
    }
    case MMIOM_WRITE: case MMIOM_WRITEFLUSH:
        if (wmp.n < 16) { wmp.msg[wmp.n] = MMIOM_WRITE; wmp.a[wmp.n] = mi->lDiskOffset; wmp.b[wmp.n++] = (LONG)b; }
        if (b < 0 || mi->lDiskOffset + (LONG)b > (LONG)sizeof wmp_data) return -1;
        memcpy(wmp_data + mi->lDiskOffset, (const char *)a, b);
        mi->lDiskOffset += (LONG)b;
        if (mi->lDiskOffset > wmp_size) wmp_size = mi->lDiskOffset;
        return b;
    case MMIOM_SEEK: {
        if (wmp.n < 16) { wmp.msg[wmp.n] = MMIOM_SEEK; wmp.a[wmp.n] = (LONG)a; wmp.b[wmp.n++] = (LONG)b; }
        LONG base = b == SEEK_SET ? 0 : b == SEEK_CUR ? mi->lDiskOffset : wmp_size;
        if (base + (LONG)a < 0 || base + (LONG)a > (LONG)sizeof wmp_data) return -1;
        return mi->lDiskOffset = base + (LONG)a;
    }
    default: return MMSYSERR_NOTSUPPORTED;
    }
}
static int read_pak_wav(HMMIO h)
{
    MMCKINFO riff = { 0 }, ck = { 0 };
    BYTE data[32];
    riff.fccType = mmioFOURCC('W', 'A', 'V', 'E');
    if (mmioDescend(h, &riff, NULL, MMIO_FINDRIFF)) return 0;
    ck.ckid = mmioFOURCC('d', 'a', 't', 'a');
    if (mmioDescend(h, &ck, &riff, MMIO_FINDCHUNK) || ck.cksize != sizeof data) return 0;
    return mmioRead(h, (char *)data, sizeof data) == sizeof data && !memcmp(data, pak_wav + 44, sizeof data);
}
static void test_mmio_ioproc(void)
{
    const FOURCC PAK = mmioFOURCC('P', 'A', 'K', ' ');
    memcpy(pak_wav, "RIFF", 4); *(DWORD *)(pak_wav + 4) = sizeof pak_wav - 8; memcpy(pak_wav + 8, "WAVEfmt ", 8);
    *(DWORD *)(pak_wav + 16) = 16; *(WORD *)(pak_wav + 20) = 1; *(WORD *)(pak_wav + 22) = 1; *(DWORD *)(pak_wav + 24) = 8000;
    *(DWORD *)(pak_wav + 28) = 8000; *(WORD *)(pak_wav + 32) = 1; *(WORD *)(pak_wav + 34) = 8;
    memcpy(pak_wav + 36, "data", 4); *(DWORD *)(pak_wav + 40) = 32;
    for (int i = 0; i < 32; i++) pak_wav[44 + i] = (BYTE)(i * 7);

    /* nothing installed yet: a '+' name is a file (not found), finding fails, odd requests fail */
    CHECK(mmioInstallIOProcA(PAK, NULL, MMIO_FINDPROC) == NULL);
    CHECK(mmioOpenA((char *)"game.pak+boom.wav", NULL, MMIO_READ) == NULL);
    CHECK(mmioInstallIOProcA(PAK, NULL, MMIO_INSTALLPROC) == NULL);   /* no procedure */
    CHECK(mmioInstallIOProcA(PAK, pak_proc, 0) == NULL);               /* no action */
    CHECK(mmioInstallIOProcA(PAK, NULL, MMIO_REMOVEPROC) == NULL);     /* none installed */

    CHECK(mmioInstallIOProcA(PAK, pak_proc, MMIO_INSTALLPROC) == pak_proc);
    CHECK(mmioInstallIOProcA(PAK, NULL, MMIO_FINDPROC) == pak_proc);
    CHECK(mmioInstallIOProcA(mmioFOURCC('X', 'Y', 'Z', ' '), NULL, MMIO_FINDPROC) == NULL);

    /* unbuffered and buffered (MMIO_ALLOCBUF) reads through the procedure; the procedure's MMIOINFO is the file's */
    for (int buffered = 0; buffered < 2; buffered++) {
        memset(&pak, 0, sizeof pak);
        HMMIO h = mmioOpenA((char *)"game.pak+boom.wav", NULL, MMIO_READ | (buffered ? MMIO_ALLOCBUF : 0));
        CHECK(h && pak.opens == 1 && !strcmp(pak.name, "game.pak+boom.wav"));
        if (!h) continue;
        MMIOINFO info;
        CHECK(mmioGetInfo(h, &info, 0) == 0 && info.fccIOProc == PAK && info.pIOProc == pak_proc && info.adwInfo[1] == 0x1234);
        CHECK(read_pak_wav(h));
        CHECK(mmioSeek(h, 0, SEEK_END) == sizeof pak_wav);
        CHECK(mmioSeek(h, 8, SEEK_SET) == 8);
        char wave[4];
        CHECK(mmioRead(h, wave, 4) == 4 && !memcmp(wave, "WAVE", 4));
        if (!buffered) CHECK(pak.bad_reads == 0);   /* exact reads stay inside the element */
        CHECK(mmioWrite(h, wave, 4) == -1);           /* read-only */
        /* user messages reach the procedure; the standard ones are refused */
        CHECK(mmioSendMessage(h, MMIOM_USER + 1, 5, 6) == 42 && pak.user == MMIOM_USER + 1 && pak.a == 5 && pak.b == 6);
        CHECK(mmioSendMessage(h, MMIOM_READ, 0, 0) == 0);
        /* in use: not removable */
        CHECK(mmioInstallIOProcA(PAK, NULL, MMIO_REMOVEPROC) == NULL);
        CHECK(mmioClose(h, 0) == 0 && pak.closes == 1);
    }
    /* invalid and closed handles (bug: read through as the file's state) */
    CHECK(mmioSendMessage((HMMIO)0xdead, MMIOM_USER, 0, 0) == 0);
    CHECK(mmioClose((HMMIO)0xdead, 0) == MMSYSERR_INVALHANDLE);
    CHECK(mmioRead((HMMIO)0xdead, (char *)&pak, 4) == -1 && mmioSeek((HMMIO)0xdead, 0, SEEK_SET) == -1);
    {
        HMMIO h = mmioOpenA((char *)"game.pak+boom.wav", NULL, MMIO_READ);
        CHECK(h && mmioClose(h, 0) == 0);
        CHECK(mmioClose(h, 0) == MMSYSERR_INVALHANDLE && mmioSendMessage(h, MMIOM_USER, 0, 0) == 0);
    }
    /* a built-in (memory) file knows no user messages */
    {
        MMIOINFO mi = { 0 };
        char mem[16] = { 0 };
        mi.fccIOProc = FOURCC_MEM; mi.pchBuffer = mem; mi.cchBuffer = sizeof mem;
        HMMIO h = mmioOpenA(NULL, &mi, MMIO_READ);
        CHECK(h && mmioSendMessage(h, MMIOM_USER, 0, 0) == MMSYSERR_NOTSUPPORTED);
        if (h) mmioClose(h, 0);
    }
    /* the procedure's open error is mmioOpen's */
    MMIOINFO mi = { 0 };
    memset(&pak, 0, sizeof pak);
    CHECK(mmioOpenA((char *)"game.pak+missing.wav", &mi, MMIO_READ) == NULL && mi.wErrorRet == MMIOERR_FILENOTFOUND && pak.opens == 1);
    /* the FOURCC in the MMIOINFO, a name without '+' */
    memset(&mi, 0, sizeof mi); mi.fccIOProc = PAK; mi.adwInfo[0] = 77;
    HMMIO h = mmioOpenA((char *)"boom.wav", &mi, MMIO_READ);
    CHECK(h && read_pak_wav(h));
    if (h) CHECK(mmioClose(h, MMIO_FHOPEN) == 0 && pak.a == MMIO_FHOPEN);   /* the close flags reach it */
    /* an unknown FOURCC in the MMIOINFO fails */
    memset(&mi, 0, sizeof mi); mi.fccIOProc = mmioFOURCC('X', 'Y', 'Z', ' ');
    CHECK(mmioOpenA((char *)"boom.wav", &mi, MMIO_READ) == NULL && mi.wErrorRet != 0);
    /* a procedure given in the MMIOINFO, installed or not */
    memset(&mi, 0, sizeof mi); mi.pIOProc = pak_proc;
    h = mmioOpenA((char *)"x+boom.wav", &mi, MMIO_READ);
    CHECK(h && read_pak_wav(h));
    if (h) mmioClose(h, 0);
    /* rename through the procedure */
    memset(&pak, 0, sizeof pak);
    CHECK(mmioRenameA("game.pak+boom.wav", "game.pak+bang.wav", NULL, 0) == 0 && pak.renames == 1 && !strcmp(pak.name, "game.pak+boom.wav"));
    /* the most recent procedure for a FOURCC shadows the older one; removing it brings the older one back */
    CHECK(mmioInstallIOProcA(PAK, other_proc, MMIO_INSTALLPROC) == other_proc);
    CHECK(mmioInstallIOProcA(PAK, NULL, MMIO_FINDPROC) == other_proc);
    memset(&mi, 0, sizeof mi);
    CHECK(mmioOpenA((char *)"game.pak+boom.wav", &mi, MMIO_READ) == NULL && mi.wErrorRet == MMIOERR_CANNOTOPEN);
    CHECK(mmioInstallIOProcA(PAK, pak_proc, MMIO_REMOVEPROC) == pak_proc);   /* a given procedure: that one */
    CHECK(mmioInstallIOProcA(PAK, NULL, MMIO_FINDPROC) == other_proc);
    CHECK(mmioInstallIOProcA(PAK, NULL, MMIO_REMOVEPROC) == other_proc);
    CHECK(mmioInstallIOProcA(PAK, NULL, MMIO_FINDPROC) == NULL);
    CHECK(mmioOpenA((char *)"game.pak+boom.wav", NULL, MMIO_READ) == NULL);   /* a file again */
    /* a Unicode procedure gets the name as WCHAR, from mmioOpenA too */
    const FOURCC WPK = mmioFOURCC('W', 'P', 'K', ' ');
    CHECK(mmioInstallIOProcW(WPK, pak_procw, MMIO_INSTALLPROC) == pak_procw);
    memset(&pak, 0, sizeof pak);
    h = mmioOpenA((char *)"Data.wpk+boom.wav", NULL, MMIO_READ);
    CHECK(h && !wcscmp(pak.wname, L"Data.wpk+boom.wav") && read_pak_wav(h));
    if (h) mmioClose(h, 0);
    memset(&pak, 0, sizeof pak);
    h = mmioOpenW((WCHAR *)L"data.WPK+boom.wav", NULL, MMIO_READ);   /* the extension is case-insensitive */
    CHECK(h && !wcscmp(pak.wname, L"data.WPK+boom.wav"));
    if (h) mmioClose(h, 0);
    CHECK(mmioInstallIOProcW(WPK, NULL, MMIO_REMOVEPROC) == pak_procw);

    /* the system's DOS and MEM procedures are found (programs chain to them) and cannot be removed (bug: NULL, and
     * the program called it) */
    chain_dos = mmioInstallIOProcA(FOURCC_DOS, NULL, MMIO_FINDPROC);
    LPMMIOPROC memp = mmioInstallIOProcA(FOURCC_MEM, NULL, MMIO_FINDPROC);
    CHECK(chain_dos != NULL && memp != NULL && memp != chain_dos);
    CHECK(mmioInstallIOProcW(FOURCC_DOS, NULL, MMIO_FINDPROC) == chain_dos);
    CHECK(mmioInstallIOProcA(FOURCC_DOS, NULL, MMIO_REMOVEPROC) == NULL && mmioInstallIOProcA(FOURCC_MEM, memp, MMIO_REMOVEPROC) == NULL);
    CHECK(mmioInstallIOProcA(FOURCC_DOS, NULL, MMIO_FINDPROC) == chain_dos);
    if (chain_dos) {
        GetTempPathA(MAX_PATH, chain_path); strcat(chain_path, "titania_compat.cpk");
        HANDLE f = CreateFileA(chain_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD w = 0;
        CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, "CPK archive head", 16, &w, NULL) && WriteFile(f, pak_wav, sizeof pak_wav, &w, NULL));
        CloseHandle(f);
        /* a missing file through the DOS procedure directly */
        MMIOINFO dm = { 0 };
        CHECK(chain_dos((LPSTR)&dm, MMIOM_OPEN, (LPARAM)"titania-no-such-dir\\none.cpk", 0) == MMIOERR_FILENOTFOUND);
        const FOURCC CPK = mmioFOURCC('C', 'P', 'K', ' ');
        CHECK(mmioInstallIOProcA(CPK, chain_proc, MMIO_INSTALLPROC) == chain_proc);
        for (int buffered = 0; buffered < 2; buffered++) {
            chain_reads = 0;
            h = mmioOpenA((char *)"data.cpk+boom.wav", NULL, MMIO_READ | (buffered ? MMIO_ALLOCBUF : 0));
            CHECK(h != NULL);
            if (!h) continue;
            CHECK(read_pak_wav(h) && chain_reads > 0);
            CHECK(mmioSeek(h, 0, SEEK_END) == sizeof pak_wav);
            CHECK(mmioSeek(h, 8, SEEK_SET) == 8);
            char wave[4] = { 0 };
            CHECK(mmioRead(h, wave, 4) == 4 && !memcmp(wave, "WAVE", 4));
            CHECK(mmioSeek(h, sizeof pak_wav, SEEK_SET) == sizeof pak_wav && mmioRead(h, wave, 4) == 0);   /* the end */
            CHECK(mmioClose(h, 0) == 0);
        }
        CHECK(mmioInstallIOProcA(CPK, NULL, MMIO_REMOVEPROC) == chain_proc);
        DeleteFileA(chain_path);
    }
    /* the built-in procedures given by pointer are the file and memory files */
    {
        char mem[8] = "abcdefg", got[8] = { 0 };
        memset(&mi, 0, sizeof mi); mi.pIOProc = memp; mi.pchBuffer = mem; mi.cchBuffer = sizeof mem;
        h = mmioOpenA(NULL, &mi, MMIO_READ);
        CHECK(h && mmioRead(h, got, 8) == 8 && !memcmp(got, mem, 8));
        if (h) mmioClose(h, 0);
    }

    /* buffered writes through a procedure: each mmioAdvance(MMIO_WRITE) writes the buffer at the procedure's disk
     * offset, a jump elsewhere seeks first, MMIO_DIRTY is cleared after the write */
    const FOURCC WMP = mmioFOURCC('W', 'M', 'P', ' ');
    CHECK(mmioInstallIOProcA(WMP, wmp_proc, MMIO_INSTALLPROC) == wmp_proc);
    memset(&wmp, 0, sizeof wmp); memset(wmp_data, 0, sizeof wmp_data);
    memset(&mi, 0, sizeof mi); mi.cchBuffer = 8;
    h = mmioOpenA((char *)"out.wmp+a.wav", &mi, MMIO_READWRITE | MMIO_CREATE | MMIO_ALLOCBUF);
    CHECK(h != NULL);
    if (h) {
        MMIOINFO info;
        CHECK(mmioGetInfo(h, &info, 0) == 0 && info.cchBuffer == 8);
        for (int k = 0; k < 3; k++) {
            CHECK(info.pchEndWrite - info.pchNext == 8);
            for (int i = 0; info.pchNext < info.pchEndWrite; i++) *info.pchNext++ = (char)(k * 8 + i + 1);
            info.dwFlags |= MMIO_DIRTY;
            CHECK(mmioAdvance(h, &info, MMIO_WRITE) == 0 && !(info.dwFlags & MMIO_DIRTY));
        }
        CHECK(mmioSetInfo(h, &info, 0) == 0);
        CHECK(mmioSeek(h, 0, SEEK_END) == 24 && wmp_size == 24);
        CHECK(mmioSeek(h, 4, SEEK_SET) == 4 && mmioWrite(h, "WXYZ", 4) == 4 && mmioFlush(h, 0) == 0);
        CHECK(mmioGetInfo(h, &info, 0) == 0 && !(info.dwFlags & MMIO_DIRTY));
        int ok = 1;
        for (int i = 0; i < 24; i++) ok &= wmp_data[i] == (i >= 4 && i < 8 ? (BYTE)"WXYZ"[i - 4] : (BYTE)(i + 1));
        CHECK(ok);
        /* WRITE 8 at 0, 8, 16 (no seeks between consecutive buffers), SEEK END, SEEK 4, WRITE 4 at 4 */
        static const UINT want_msg[] = { MMIOM_WRITE, MMIOM_WRITE, MMIOM_WRITE, MMIOM_SEEK, MMIOM_SEEK, MMIOM_WRITE };
        static const LONG want_a[] = { 0, 8, 16, 0, 4, 4 }, want_b[] = { 8, 8, 8, SEEK_END, SEEK_SET, 4 };
        CHECK(wmp.n == 6);
        for (int i = 0; i < wmp.n && i < 6; i++) {
            CHECK(wmp.msg[i] == want_msg[i] && wmp.a[i] == want_a[i] && wmp.b[i] == want_b[i]);
            if (wmp.msg[i] != want_msg[i] || wmp.a[i] != want_a[i] || wmp.b[i] != want_b[i])
                printf("wmp %d: msg %u a %ld b %ld\n", i, wmp.msg[i], (long)wmp.a[i], (long)wmp.b[i]);
        }
        CHECK(mmioClose(h, 0) == 0);
    }
    CHECK(mmioInstallIOProcA(WMP, NULL, MMIO_REMOVEPROC) == wmp_proc);

    /* the procedure's extension is in the last path component only (a '.' in a directory name is no FOURCC) */
    CHECK(mmioInstallIOProcA(mmioFOURCC('V', '2', '\\', 'N'), pak_proc, MMIO_INSTALLPROC) == pak_proc);
    memset(&pak, 0, sizeof pak);
    CHECK(mmioOpenA((char *)"titania-no-such.v2\\Notepad++\\a.wav", NULL, MMIO_READ) == NULL && pak.opens == 0);
    CHECK(mmioInstallIOProcA(mmioFOURCC('V', '2', '\\', 'N'), NULL, MMIO_REMOVEPROC) == pak_proc);
}

static void test_mmio(void)
{
    /* write a WAV into a growable memory file, read it back with chunk navigation */
    MMIOINFO mi = { 0 };
    mi.fccIOProc = FOURCC_MEM; mi.cchBuffer = 64; mi.adwInfo[0] = 256;
    HMMIO h = mmioOpenA(NULL, &mi, MMIO_READWRITE | MMIO_CREATE);
    CHECK(h != NULL);
    MMCKINFO riff = { 0 }, fmt = { 0 }, data = { 0 };
    riff.fccType = mmioFOURCC('W', 'A', 'V', 'E');
    CHECK(mmioCreateChunk(h, &riff, MMIO_CREATERIFF) == 0);
    fmt.ckid = mmioFOURCC('f', 'm', 't', ' ');
    CHECK(mmioCreateChunk(h, &fmt, 0) == 0);
    PCMWAVEFORMAT pf = { { WAVE_FORMAT_PCM, 1, 22050, 44100, 2 }, 16 };
    CHECK(mmioWrite(h, (char *)&pf, sizeof pf) == sizeof pf);
    CHECK(mmioAscend(h, &fmt, 0) == 0 && fmt.cksize == sizeof pf);
    data.ckid = mmioFOURCC('d', 'a', 't', 'a');
    CHECK(mmioCreateChunk(h, &data, 0) == 0);
    short samples[200]; for (int i = 0; i < 200; i++) samples[i] = (short)(i * 100);
    CHECK(mmioWrite(h, (char *)samples, sizeof samples) == sizeof samples);
    CHECK(mmioAscend(h, &data, 0) == 0 && mmioAscend(h, &riff, 0) == 0);
    CHECK(riff.cksize == 4 + 8 + sizeof pf + 8 + sizeof samples);
    CHECK(mmioSeek(h, 0, SEEK_SET) == 0);
    MMCKINFO r2 = { 0 }, c2 = { 0 };
    r2.fccType = mmioFOURCC('W', 'A', 'V', 'E');
    CHECK(mmioDescend(h, &r2, NULL, MMIO_FINDRIFF) == 0 && r2.cksize == riff.cksize);
    c2.ckid = mmioFOURCC('d', 'a', 't', 'a');
    CHECK(mmioDescend(h, &c2, &r2, MMIO_FINDCHUNK) == 0 && c2.cksize == sizeof samples);
    short back[200] = { 0 };
    CHECK(mmioRead(h, (char *)back, sizeof back) == sizeof back && !memcmp(back, samples, sizeof back));
    c2.ckid = mmioFOURCC('n', 'o', 'n', 'e');
    mmioSeek(h, r2.dwDataOffset + 4, SEEK_SET);
    CHECK(mmioDescend(h, &c2, &r2, MMIO_FINDCHUNK) == MMIOERR_CHUNKNOTFOUND);
    /* not found: the position stays where the search stopped, the parent's end (Win11 26100) */
    CHECK(mmioSeek(h, 0, SEEK_CUR) == (LONG)(r2.dwDataOffset + ((r2.cksize + 1) & ~1u)));
    /* a zero form type (MMIO_FINDRIFF/FINDLIST) or ckid (MMIO_FINDCHUNK) matches any (bug: only 0;
     * Wine's mmio.c test_mmioDescend) */
    mmioSeek(h, 0, SEEK_SET);
    memset(&r2, 0x66, sizeof r2); r2.fccType = 0;
    CHECK(mmioDescend(h, &r2, NULL, MMIO_FINDRIFF) == 0 && r2.ckid == FOURCC_RIFF && r2.fccType == mmioFOURCC('W', 'A', 'V', 'E'));
    memset(&c2, 0x66, sizeof c2); c2.ckid = 0;
    CHECK(mmioDescend(h, &c2, &r2, MMIO_FINDCHUNK) == 0 && c2.ckid == mmioFOURCC('f', 'm', 't', ' ') && c2.fccType == 0);
    mmioSeek(h, 0, SEEK_SET);
    memset(&r2, 0x66, sizeof r2); r2.fccType = 0;
    CHECK(mmioDescend(h, &r2, NULL, MMIO_FINDLIST) == MMIOERR_CHUNKNOTFOUND && mmioSeek(h, 0, SEEK_CUR) == (LONG)riff.cksize + 8);   /* no LIST: at the end */
    /* copy the bytes to a file, then read it buffered the way the DirectX SDK samples do */
    LONG size = riff.cksize + 8;
    char *bytes = malloc(size);
    mmioSeek(h, 0, SEEK_SET);
    CHECK(mmioRead(h, bytes, size) == size);
    mmioClose(h, 0);
    char path[MAX_PATH]; GetTempPathA(MAX_PATH, path); strcat(path, "titania_compat.wav");
    FILE *f = fopen(path, "wb"); fwrite(bytes, 1, size, f); fclose(f);
    h = mmioOpenA(path, NULL, MMIO_READ | MMIO_ALLOCBUF);
    CHECK(h != NULL);
    MMCKINFO r3 = { 0 }, d3 = { 0 };
    CHECK(mmioDescend(h, &r3, NULL, 0) == 0 && r3.ckid == FOURCC_RIFF);
    d3.ckid = mmioFOURCC('d', 'a', 't', 'a');
    CHECK(mmioDescend(h, &d3, &r3, MMIO_FINDCHUNK) == 0);
    MMIOINFO info;
    CHECK(mmioGetInfo(h, &info, 0) == 0 && info.pchBuffer);
    unsigned char *dst = (unsigned char *)back; memset(back, 0, sizeof back);
    for (DWORD i = 0; i < d3.cksize; i++) {
        if (info.pchNext == info.pchEndRead) { CHECK(mmioAdvance(h, &info, MMIO_READ) == 0); if (info.pchNext == info.pchEndRead) break; }
        dst[i] = *(unsigned char *)info.pchNext++;
    }
    CHECK(mmioSetInfo(h, &info, 0) == 0);
    CHECK(!memcmp(back, samples, sizeof back));
    mmioClose(h, 0);
    CHECK(mmioOpenA(path, NULL, MMIO_EXIST) != NULL);
    CHECK(mmioOpenA(path, NULL, MMIO_DELETE) != NULL);
    CHECK(mmioOpenA(path, NULL, MMIO_EXIST) == NULL);
    free(bytes);
    CHECK(mmioStringToFOURCCA("wave", MMIO_TOUPPER) == mmioFOURCC('W', 'A', 'V', 'E'));
}

static void test_normalize(void)
{
    typedef int (WINAPI *norm_t)(int, LPCWSTR, int, LPWSTR, int);
    typedef BOOL (WINAPI *isnorm_t)(int, LPCWSTR, int);
    typedef int (WINAPI *idn_t)(DWORD, LPCWSTR, int, LPWSTR, int);
    HMODULE k = GetModuleHandleA("kernel32.dll");
    norm_t norm = (norm_t)GetProcAddress(k, "NormalizeString");
    isnorm_t isnorm = (isnorm_t)GetProcAddress(k, "IsNormalizedString");
    idn_t to_ascii = (idn_t)GetProcAddress(k, "IdnToAscii"), to_uni = (idn_t)GetProcAddress(k, "IdnToUnicode");
    CHECK(norm && isnorm && to_ascii && to_uni);
    CHECK(LoadLibraryA("normaliz.dll") != NULL);
    if (!norm || !isnorm || !to_ascii || !to_uni) return;
    WCHAR out[64];
    CHECK(norm(NormalizationC, L"abc", -1, out, 64) == 4 && !wcscmp(out, L"abc"));
    /* the rest needs the host's ICU */
    int n = norm(NormalizationD, L"\x00E9", 1, out, 64);
    if (!n && GetLastError() == ERROR_NOT_SUPPORTED) { printf("  (no ICU: non-ASCII normalization skipped)\n"); return; }
    CHECK(n == 2 && out[0] == 'e' && out[1] == 0x301);
    CHECK(norm(NormalizationC, L"e\x0301", 2, out, 64) == 1 && out[0] == 0xE9);
    CHECK(norm(NormalizationKC, L"\xFB01", 1, out, 64) == 2 && out[0] == 'f' && out[1] == 'i');
    CHECK(norm(NormalizationC, L"e\x0301", -1, NULL, 0) >= 2);
    CHECK(isnorm(NormalizationC, L"\x00E9", 1) && !isnorm(NormalizationD, L"\x00E9", 1));
    /* bugs (Wine's locale test, Windows-verified): a size query returns Windows' estimate, not the exact
     * length, and every success sets ERROR_SUCCESS; a buffer too small returns minus the length needed;
     * an unpaired surrogate is ERROR_NO_UNICODE_TRANSLATION with its position; srclen 0 is no error */
    SetLastError(0xdeadbeef);
    CHECK(norm(NormalizationC, L"D\x0323\x0307", -1, NULL, 0) == 12 && GetLastError() == ERROR_SUCCESS);
    CHECK(norm(NormalizationKD, L"D\x0323\x0307", -1, NULL, 0) == 64);
    SetLastError(0xdeadbeef);
    CHECK(norm(NormalizationC, L"D\x0323\x0307", -1, out, 64) == 3 && out[0] == 0x1e0c && out[1] == 0x307 && GetLastError() == ERROR_SUCCESS);
    SetLastError(0xdeadbeef);
    CHECK(norm(NormalizationD, L"\x1e0a", -1, out, 1) == -7 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    SetLastError(0xdeadbeef);
    CHECK(norm(NormalizationC, L"AB\xd800Z", -1, out, 64) == -3 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION);
    CHECK(norm(NormalizationC, L"ABCD\xdc12Z", -1, out, 64) == -4 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION);
    SetLastError(0xdeadbeef);
    CHECK(norm(NormalizationC, L"abc", 0, out, 64) == 0 && GetLastError() == ERROR_SUCCESS);
    SetLastError(0xdeadbeef);
    CHECK(norm(3, L"abc", -1, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(norm(13 /* IDNA */, L"ABC", -1, NULL, 0) > 0);
    {
        typedef NTSTATUS (WINAPI *rtlnorm_t)(ULONG, const WCHAR *, int, WCHAR *, int *);
        typedef NTSTATUS (WINAPI *rtlisnorm_t)(ULONG, const WCHAR *, int, BOOLEAN *);
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        rtlnorm_t rn = (rtlnorm_t)GetProcAddress(nt, "RtlNormalizeString");          /* were missing */
        rtlisnorm_t rin = (rtlisnorm_t)GetProcAddress(nt, "RtlIsNormalizedString");
        int len = 0; BOOLEAN b = FALSE;
        CHECK(rn && rin);
        if (rn && rin) {
            CHECK(rn(NormalizationC, L"e\x0301", 2, NULL, &len) == 0 && len == 6);
            len = 64; CHECK(rn(NormalizationC, L"e\x0301", 2, out, &len) == 0 && len == 1 && out[0] == 0xe9);
            len = 0; CHECK(rn(NormalizationD, L"\x00e9", 1, out, &len) == 0 && len == 3);   /* a query */
            len = 1; CHECK(rn(NormalizationD, L"\x00e9", 1, out, &len) == (NTSTATUS)0xC0000023 && len == 4);
            len = 0; CHECK(rn(7, L"abc", 3, NULL, &len) == (NTSTATUS)0xC0000034);
            CHECK(rin(NormalizationD, L"e\x0301", 2, &b) == 0 && b);
            CHECK(rin(NormalizationC, L"e\x0301", 2, &b) == 0 && !b);
        }
    }
    CHECK(to_ascii(0, L"b\x00FC" L"cher.example", -1, out, 64) && !wcscmp(out, L"xn--bcher-kva.example"));
    CHECK(to_uni(0, L"xn--bcher-kva.example", -1, out, 64) && !wcscmp(out, L"b\x00FC" L"cher.example"));
}

static void test_topology(void)
{
    DWORD len = 0, cpus = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    CHECK(!GetLogicalProcessorInformation(NULL, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len % sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION) == 0);
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION *lpi = malloc(len);
    CHECK(GetLogicalProcessorInformation(lpi, &len));
    DWORD logical = 0, cores = 0, packages = 0, nodes = 0;
    for (DWORD i = 0; i < len / sizeof *lpi; i++) {
        if (lpi[i].Relationship == RelationProcessorCore) { cores++; logical += __builtin_popcountll(lpi[i].ProcessorMask); }
        if (lpi[i].Relationship == RelationProcessorPackage) packages++;
        if (lpi[i].Relationship == RelationNumaNode) nodes++;
    }
    CHECK(logical == cpus && cores >= 1 && packages >= 1 && nodes >= 1);
    free(lpi);
    /* the Ex records: each relation alone, and all of them */
    LOGICAL_PROCESSOR_RELATIONSHIP rels[] = { RelationProcessorCore, RelationNumaNode, RelationProcessorPackage, RelationGroup, RelationAll };
    for (int r = 0; r < 5; r++) {
        len = 0;
        CHECK(!GetLogicalProcessorInformationEx(rels[r], NULL, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len);
        BYTE *buf = malloc(len);
        CHECK(GetLogicalProcessorInformationEx(rels[r], (void *)buf, &len));
        DWORD count = 0, bits = 0;
        for (DWORD o = 0; o < len; count++) {
            SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *e = (void *)(buf + o);
            CHECK(rels[r] == RelationAll || e->Relationship == rels[r]);
            if (e->Relationship == RelationProcessorCore) bits += __builtin_popcountll(e->Processor.GroupMask[0].Mask);
            if (e->Relationship == RelationGroup) CHECK(e->Group.ActiveGroupCount == 1 && e->Group.GroupInfo[0].ActiveProcessorCount == cpus);
            if (e->Relationship == RelationNumaNode) CHECK(e->NumaNode.GroupMask.Mask != 0);
            CHECK(e->Size >= 8);
            o += e->Size;
        }
        CHECK(count >= 1);
        if (rels[r] == RelationProcessorCore) CHECK(bits == cpus);
        free(buf);
    }
    /* RelationProcessorModule: the cores sharing an L2 cluster cover every processor once; too small a buffer fails */
    len = 0;
    CHECK(!GetLogicalProcessorInformationEx(RelationProcessorModule, NULL, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len);
    {
        BYTE *buf = malloc(len), dummy[4];
        DWORD full = len, small = 1;
        ULONG64 bits = 0;
        CHECK(!GetLogicalProcessorInformationEx(RelationProcessorModule, (void *)dummy, &small) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && small == full);
        CHECK(GetLogicalProcessorInformationEx(RelationProcessorModule, (void *)buf, &len) && len == full);
        for (DWORD o = 0; o + 8 <= len; ) {
            SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *e = (void *)(buf + o);
            CHECK(e->Relationship == RelationProcessorModule && e->Size >= 8 && e->Processor.GroupCount == 1);
            CHECK(!(bits & e->Processor.GroupMask[0].Mask));
            bits |= e->Processor.GroupMask[0].Mask;
            o += e->Size;
        }
        CHECK((DWORD)__builtin_popcountll(bits) == cpus);
        free(buf);
    }
    /* unknown relationships: ERROR_GEN_FAILURE (64-bit reports empty length, 32-bit keeps it);
     * x64 Win11 26100 probes (buf, *len) first when *len > 0 -> ERROR_NOACCESS with *len preserved */
    LOGICAL_PROCESSOR_RELATIONSHIP bad[] = { 8, 0x1234, -1 };
    BYTE scratch[8];
    for (int i = 0; i < 3; i++) {
        len = 5; SetLastError(0);
        CHECK(!GetLogicalProcessorInformationEx(bad[i], (void *)scratch, &len) && GetLastError() == ERROR_GEN_FAILURE && len == (sizeof(void *) == 8 ? 0 : 5));
        len = 5; SetLastError(0);
        CHECK(!GetLogicalProcessorInformationEx(bad[i], NULL, &len) && GetLastError() == (DWORD)(sizeof(void *) == 8 ? ERROR_NOACCESS : ERROR_GEN_FAILURE) && len == 5);
    }
    /* processor groups: only group 0 (and ALL_PROCESSOR_GROUPS) */
    SetLastError(0); CHECK(GetActiveProcessorCount(0) == cpus && GetLastError() == 0);
    SetLastError(0); CHECK(GetActiveProcessorCount(99) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(GetMaximumProcessorCount(99) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    GROUP_AFFINITY ga, prev;
    memset(&ga, 0, sizeof ga); ga.Mask = 1;
    CHECK(SetThreadGroupAffinity(GetCurrentThread(), &ga, &prev) && prev.Group == 0 && prev.Mask);
    memset(&ga, 0xff, sizeof ga);
    SetLastError(0); CHECK(!SetThreadGroupAffinity(GetCurrentThread(), &ga, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    memset(&ga, 0, sizeof ga); ga.Group = 1; ga.Mask = 1;
    SetLastError(0); CHECK(!SetThreadGroupAffinity(GetCurrentThread(), &ga, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    ga.Group = 0; ga.Reserved[0] = 1;
    SetLastError(0); CHECK(!SetThreadGroupAffinity(GetCurrentThread(), &ga, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    ga.Reserved[0] = 0; ga.Mask = 0;   /* the whole group (Windows 10.0.26100) */
    CHECK(SetThreadGroupAffinity(GetCurrentThread(), &ga, NULL));
    ga.Mask = 1;
    SetLastError(0); CHECK(!SetThreadGroupAffinity((HANDLE)(ULONG_PTR)0xdead0, &ga, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0); CHECK(!GetThreadGroupAffinity((HANDLE)(ULONG_PTR)0xdead0, &prev) && GetLastError() == ERROR_INVALID_HANDLE);
    /* NtSetInformationThread probes the buffer: ERROR_NOACCESS (93eab492, threads.c) */
    SetLastError(0); CHECK(!SetThreadGroupAffinity(GetCurrentThread(), NULL, NULL) && GetLastError() == ERROR_NOACCESS);
    /* NUMA: node 0 or no preference; past the highest node fails */
    void *p = VirtualAllocExNuma(GetCurrentProcess(), NULL, 4096, MEM_RESERVE, PAGE_NOACCESS, 0);
    CHECK(p && VirtualFree(p, 0, MEM_RELEASE));
    p = VirtualAllocExNuma(GetCurrentProcess(), NULL, 4096, MEM_RESERVE, PAGE_NOACCESS, NUMA_NO_PREFERRED_NODE);
    CHECK(p && VirtualFree(p, 0, MEM_RELEASE));
    SetLastError(0); CHECK(!VirtualAllocExNuma(GetCurrentProcess(), NULL, 4096, MEM_RESERVE, PAGE_NOACCESS, 0xfffe) && GetLastError() == ERROR_INVALID_PARAMETER);
}

/* SetThreadExecutionState returns the thread's previous state (ES_CONTINUOUS at first) and keeps only continuous
 * requests; ES_USER_PRESENT, a lone ES_AWAYMODE_REQUIRED and unknown bits fail. Power requests count per type. */
static DWORD WINAPI es_other_thread(void *p) { (void)p; return SetThreadExecutionState(ES_CONTINUOUS); }
static void test_power(void)
{
    CHECK(SetThreadExecutionState(ES_CONTINUOUS) == ES_CONTINUOUS);
    CHECK(SetThreadExecutionState(0) == ES_CONTINUOUS);
    CHECK(SetThreadExecutionState(ES_SYSTEM_REQUIRED) == ES_CONTINUOUS);   /* one-shot: not kept */
    CHECK(SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED) == ES_CONTINUOUS);
    DWORD bad[] = { ES_USER_PRESENT, ES_AWAYMODE_REQUIRED, 0x10, ES_CONTINUOUS | ES_USER_PRESENT, 0x40000000 };
    for (int i = 0; i < 5; i++) { SetLastError(0); CHECK(SetThreadExecutionState(bad[i]) == 0 && GetLastError() == ERROR_INVALID_PARAMETER); }
    /* the state is per thread: another thread starts at ES_CONTINUOUS */
    HANDLE t = CreateThread(NULL, 0, es_other_thread, NULL, 0, NULL);
    DWORD code = 0;
    CHECK(t && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == ES_CONTINUOUS);
    CloseHandle(t);
    CHECK(SetThreadExecutionState(ES_CONTINUOUS | ES_AWAYMODE_REQUIRED | ES_SYSTEM_REQUIRED) == (ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED));
    CHECK(SetThreadExecutionState(ES_CONTINUOUS) == (ES_CONTINUOUS | ES_AWAYMODE_REQUIRED | ES_SYSTEM_REQUIRED));
    CHECK(SetThreadExecutionState(ES_CONTINUOUS) == ES_CONTINUOUS);

    REASON_CONTEXT rc;
    memset(&rc, 0, sizeof rc);
    rc.Version = POWER_REQUEST_CONTEXT_VERSION; rc.Flags = POWER_REQUEST_CONTEXT_SIMPLE_STRING; rc.Reason.SimpleReasonString = L"compat";
    HANDLE rq = PowerCreateRequest(&rc);
    CHECK(rq && rq != INVALID_HANDLE_VALUE);
    CHECK(PowerSetRequest(rq, PowerRequestDisplayRequired));
    CHECK(PowerSetRequest(rq, PowerRequestDisplayRequired));   /* counted */
    CHECK(PowerClearRequest(rq, PowerRequestDisplayRequired));
    CHECK(PowerClearRequest(rq, PowerRequestDisplayRequired));
    SetLastError(0); CHECK(!PowerClearRequest(rq, PowerRequestDisplayRequired) && GetLastError() == ERROR_NOT_SUPPORTED);
    SetLastError(0); CHECK(!PowerSetRequest(rq, (POWER_REQUEST_TYPE)99) && GetLastError() == ERROR_NOT_SUPPORTED);
    CHECK(PowerSetRequest(rq, PowerRequestSystemRequired));
    CHECK(SetThreadExecutionState(ES_CONTINUOUS) == ES_CONTINUOUS);   /* a request is not the thread's state */
    CHECK(CloseHandle(rq));                                           /* (ends the system request) */
    SetLastError(0); CHECK(!PowerSetRequest(rq, PowerRequestSystemRequired) && GetLastError() == ERROR_INVALID_HANDLE);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    SetLastError(0); CHECK(!PowerSetRequest(ev, PowerRequestSystemRequired) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(ev);
    rc.Version = 99;
    SetLastError(0); CHECK(PowerCreateRequest(&rc) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    rc.Version = 0; rc.Flags = 0;
    SetLastError(0); CHECK(PowerCreateRequest(&rc) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(PowerCreateRequest(NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);
}

static void test_wmi(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);
    IWbemLocator *loc = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc)) && loc);
    if (!loc) return;
    IWbemServices *svc = NULL;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    CHECK(SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc)) && svc);
    SysFreeString(ns);
    ns = SysAllocString(L"ROOT\\nonsense");
    IWbemServices *bad = NULL;
    CHECK(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &bad) == WBEM_E_INVALID_NAMESPACE);
    SysFreeString(ns);
    if (!svc) { IWbemLocator_Release(loc); return; }
    CHECK(SUCCEEDED(CoSetProxyBlanket((IUnknown *)svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE)));
    BSTR lang = SysAllocString(L"WQL");
    BSTR q = SysAllocString(L"SELECT Name, NumberOfLogicalProcessors FROM Win32_Processor");
    IEnumWbemClassObject *en = NULL;
    CHECK(SUCCEEDED(IWbemServices_ExecQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en)) && en);
    if (en) {
        IWbemClassObject *o = NULL; ULONG got = 0;
        CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == WBEM_S_NO_ERROR && got == 1);
        if (o) {
            VARIANT v; CIMTYPE t;
            CHECK(SUCCEEDED(IWbemClassObject_Get(o, L"Name", 0, &v, &t, NULL)) && V_VT(&v) == VT_BSTR && t == CIM_STRING && SysStringLen(V_BSTR(&v)) > 0);
            VariantClear(&v);
            CHECK(SUCCEEDED(IWbemClassObject_Get(o, L"NumberOfLogicalProcessors", 0, &v, &t, NULL)) && V_VT(&v) == VT_I4 &&
                  (DWORD)V_I4(&v) == GetActiveProcessorCount(ALL_PROCESSOR_GROUPS));
            CHECK(SUCCEEDED(IWbemClassObject_Get(o, L"Manufacturer", 0, &v, &t, NULL)) && V_VT(&v) == VT_NULL && t == CIM_STRING);   /* not selected: VT_NULL + schema CIMTYPE */
            CHECK(IWbemClassObject_Get(o, L"NoSuchProperty", 0, &v, NULL, NULL) == WBEM_E_NOT_FOUND);                                /* unknown property */
            CHECK(SUCCEEDED(IWbemClassObject_Get(o, L"__CLASS", 0, &v, NULL, NULL)) && !wcscmp(V_BSTR(&v), L"Win32_Processor"));
            VariantClear(&v);
            IWbemClassObject_Release(o);
        }
        CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == WBEM_S_FALSE && got == 0);
        IEnumWbemClassObject_Release(en);
    }
    SysFreeString(q);
    /* WHERE clauses, uint64 as strings, unknown classes */
    q = SysAllocString(L"SELECT * FROM Win32_OperatingSystem WHERE Primary = TRUE AND Caption LIKE '%Windows%'");
    en = NULL;
    CHECK(SUCCEEDED(IWbemServices_ExecQuery(svc, lang, q, 0, NULL, &en)) && en);
    if (en) {
        IWbemClassObject *o = NULL; ULONG got = 0;
        CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == S_OK && got == 1);
        if (o) {
            VARIANT v; CIMTYPE t;
            CHECK(SUCCEEDED(IWbemClassObject_Get(o, L"TotalVisibleMemorySize", 0, &v, &t, NULL)) && V_VT(&v) == VT_BSTR && t == CIM_UINT64);
            VariantClear(&v);
            /* Topic 570 (bug: VT_NULL): the local time as a CIM datetime with the UTC offset in minutes, the same
             * offset as CurrentTimeZone and as GetTimeZoneInformation; the process count; the service pack */
            SYSTEMTIME lt; GetLocalTime(&lt);
            int off = 0;
            CHECK(SUCCEEDED(IWbemClassObject_Get(o, L"LocalDateTime", 0, &v, &t, NULL)) && V_VT(&v) == VT_BSTR && t == CIM_DATETIME);
            if (V_VT(&v) == VT_BSTR) {
                const WCHAR *d = V_BSTR(&v);
                CHECK(SysStringLen(V_BSTR(&v)) == 25 && d[14] == L'.' && (d[21] == L'+' || d[21] == L'-'));
                if (SysStringLen(V_BSTR(&v)) == 25) off = (int)wcstol(d + 21, NULL, 10);
                WCHAR yr[5] = { d[0], d[1], d[2], d[3], 0 };
                CHECK(abs((int)wcstol(yr, NULL, 10) - (int)lt.wYear) <= 1);
            }
            VariantClear(&v);
            CHECK(SUCCEEDED(IWbemClassObject_Get(o, L"CurrentTimeZone", 0, &v, &t, NULL)) && V_VT(&v) == VT_I2 && t == CIM_SINT16);
            if (V_VT(&v) == VT_I2) {
                TIME_ZONE_INFORMATION tzi; DWORD id = GetTimeZoneInformation(&tzi);
                LONG bias = tzi.Bias + (id == TIME_ZONE_ID_DAYLIGHT ? tzi.DaylightBias : id == TIME_ZONE_ID_STANDARD ? tzi.StandardBias : 0);
                CHECK(V_I2(&v) == off && V_I2(&v) == -bias);
            }
            VariantClear(&v);
            CHECK(SUCCEEDED(IWbemClassObject_Get(o, L"NumberOfProcesses", 0, &v, &t, NULL)) && V_VT(&v) == VT_I4 && t == CIM_UINT32 && V_I4(&v) >= 1);
            VariantClear(&v);
            CHECK(SUCCEEDED(IWbemClassObject_Get(o, L"ServicePackMinorVersion", 0, &v, &t, NULL)) && V_VT(&v) == VT_I4 && t == CIM_UINT16 && V_I4(&v) == 0);
            VariantClear(&v);
            CHECK(SUCCEEDED(IWbemClassObject_Get(o, L"SuiteMask", 0, &v, &t, NULL)) && V_VT(&v) == VT_I4 && V_I4(&v) == 0x100);
            VariantClear(&v);
            IWbemClassObject_Release(o);
        }
        IEnumWbemClassObject_Release(en);
    }
    SysFreeString(q);
    q = SysAllocString(L"SELECT LoadPercentage, CpuStatus FROM Win32_Processor");
    en = NULL;
    CHECK(SUCCEEDED(IWbemServices_ExecQuery(svc, lang, q, 0, NULL, &en)) && en);
    if (en) {
        IWbemClassObject *o = NULL; ULONG got = 0;
        CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == S_OK && got == 1);
        if (o) {
            VARIANT v; CIMTYPE t;
            CHECK(SUCCEEDED(IWbemClassObject_Get(o, L"LoadPercentage", 0, &v, &t, NULL)) && V_VT(&v) == VT_I4 && t == CIM_UINT16 && V_I4(&v) >= 0 && V_I4(&v) <= 100);
            VariantClear(&v);
            CHECK(SUCCEEDED(IWbemClassObject_Get(o, L"CpuStatus", 0, &v, &t, NULL)) && V_VT(&v) == VT_I4 && V_I4(&v) == 1);
            VariantClear(&v);
            IWbemClassObject_Release(o);
        }
        IEnumWbemClassObject_Release(en);
    }
    SysFreeString(q);
    q = SysAllocString(L"SELECT * FROM Win32_NoSuchClass");
    en = NULL;
    CHECK(IWbemServices_ExecQuery(svc, lang, q, 0, NULL, &en) == WBEM_E_INVALID_CLASS);
    SysFreeString(q);
    q = SysAllocString(L"SELECT FROM");
    CHECK(IWbemServices_ExecQuery(svc, lang, q, 0, NULL, &en) == WBEM_E_INVALID_QUERY);
    SysFreeString(q);
    SysFreeString(lang);
    BSTR path = SysAllocString(L"Win32_LogicalDisk.DeviceID='C:'");
    IWbemClassObject *disk = NULL;
    CHECK(SUCCEEDED(IWbemServices_GetObject(svc, path, 0, NULL, &disk, NULL)) && disk);
    if (disk) {
        VARIANT v;
        CHECK(SUCCEEDED(IWbemClassObject_Get(disk, L"VolumeSerialNumber", 0, &v, NULL, NULL)) && V_VT(&v) == VT_BSTR);
        DWORD serial = 0; GetVolumeInformationA("C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0);
        char want[16]; snprintf(want, sizeof want, "%08lX", (unsigned long)serial);
        char got[16]; WideCharToMultiByte(CP_ACP, 0, V_BSTR(&v), -1, got, sizeof got, NULL, NULL);
        CHECK(!strcmp(want, got));   /* the same serial as the file system API */
        VariantClear(&v);
        IWbemClassObject_Release(disk);
    }
    SysFreeString(path);
    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
    CoUninitialize();
}

static int cbt_creates, cbt_destroys;
static HHOOK cbt_hook;
static LRESULT CALLBACK cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) {
        CBT_CREATEWNDW *c = (CBT_CREATEWNDW *)lp;
        /* Ignore the system "IME" ("Default IME") window Windows auto-creates on the thread's first window */
        WCHAR cls[32] = { 0 };
        GetClassNameW((HWND)wp, cls, 32);
        if (IsWindow((HWND)wp) && c->lpcs && lstrcmpiW(cls, L"IME") != 0) cbt_creates++;
        if (c->lpcs && c->lpcs->lpszName && !wcscmp(c->lpcs->lpszName, L"veto")) return 1;
    }
    if (code == HCBT_DESTROYWND) cbt_destroys++;
    return CallNextHookEx(cbt_hook, code, wp, lp);
}
static int measured, deleted;
static LRESULT CALLBACK owner_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_MEASUREITEM) { ((MEASUREITEMSTRUCT *)lp)->itemHeight = 20; measured++; return TRUE; }
    if (m == WM_DELETEITEM) { deleted++; return TRUE; }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_windows(void)
{
    /* system classes have real window procedures (superclassing reads them) */
    WNDCLASSA wca; WNDCLASSW wcw;
    CHECK(GetClassInfoA(NULL, "LISTBOX", &wca) && wca.lpfnWndProc && wca.lpfnWndProc != (WNDPROC)DefWindowProcA);
    CHECK(GetClassInfoW(NULL, L"ListBox", &wcw) && wcw.lpfnWndProc);
    /* registered messages: one value per name */
    UINT m1 = RegisterWindowMessageA("TitaniaCompatMsg"), m2 = RegisterWindowMessageW(L"titaniacompatmsg");
    CHECK(m1 >= 0xC000 && m1 == m2 && m1 != RegisterWindowMessageA("OtherMsg"));
    /* CBT hooks see creation and destruction and can veto */
    cbt_hook = SetWindowsHookExW(WH_CBT, cbt_proc, NULL, GetCurrentThreadId());
    CHECK(cbt_hook != NULL);
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = owner_proc; wc.lpszClassName = L"CompatOwner"; wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    HWND owner = CreateWindowW(L"CompatOwner", L"owner", WS_OVERLAPPED, 0, 0, 300, 300, NULL, NULL, wc.hInstance, NULL);
    CHECK(owner && cbt_creates == 1);
    CHECK(CreateWindowW(L"CompatOwner", L"veto", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL) == NULL);
    /* LISTBOX: sorted strings, data, find, selection */
    HWND lb = CreateWindowW(L"LISTBOX", NULL, WS_CHILD | LBS_SORT | LBS_NOTIFY | LBS_HASSTRINGS, 0, 0, 100, 100, owner, (HMENU)7, NULL, NULL);
    CHECK(lb != NULL);
    CHECK(SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"pear") == 0);
    CHECK(SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"Apple") == 0);
    CHECK(SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"zucchini") == 2);
    CHECK(SendMessageW(lb, LB_INSERTSTRING, 1, (LPARAM)L"banana") == 1);   /* inserts at the index, no sorting */
    CHECK(SendMessageW(lb, LB_GETCOUNT, 0, 0) == 4);
    WCHAR t[32];
    CHECK(SendMessageW(lb, LB_GETTEXT, 0, (LPARAM)t) == 5 && !wcscmp(t, L"Apple"));
    CHECK(SendMessageW(lb, LB_GETTEXTLEN, 3, 0) == 8);
    CHECK(SendMessageW(lb, LB_FINDSTRING, -1, (LPARAM)L"PE") == 2);
    CHECK(SendMessageW(lb, LB_FINDSTRINGEXACT, -1, (LPARAM)L"pe") == LB_ERR);
    /* Win11 10.0.26100 (user32:listbox:989-990, comctl32:listbox:1202-1203): LB_SETITEMDATA returns TRUE (1) */
    CHECK(SendMessageW(lb, LB_SETITEMDATA, 2, 1234) == TRUE && SendMessageW(lb, LB_GETITEMDATA, 2, 0) == 1234);
    CHECK(SendMessageW(lb, LB_SETCURSEL, 3, 0) == 3 && SendMessageW(lb, LB_GETCURSEL, 0, 0) == 3);
    CHECK(SendMessageW(lb, LB_GETSEL, 3, 0) > 0 && SendMessageW(lb, LB_GETSEL, 2, 0) == 0);
    CHECK(SendMessageW(lb, LB_DELETESTRING, 0, 0) == 3 && SendMessageW(lb, LB_GETCURSEL, 0, 0) == 2);
    CHECK(SendMessageW(lb, LB_GETTEXT, 9, (LPARAM)t) == LB_ERR);
    CHECK(SendMessageA(lb, LB_GETTEXTLEN, 0, 0) == 6);
    SendMessageW(lb, LB_RESETCONTENT, 0, 0);
    CHECK(SendMessageW(lb, LB_GETCOUNT, 0, 0) == 0);
    CHECK(deleted == 1);   /* WM_DELETEITEM also goes out for items with nonzero data */
    deleted = 0;
    /* owner-draw variable: measured per item, data-only items deleted with WM_DELETEITEM */
    HWND od = CreateWindowW(L"LISTBOX", NULL, WS_CHILD | LBS_OWNERDRAWVARIABLE | LBS_EXTENDEDSEL, 0, 0, 100, 100, owner, (HMENU)8, NULL, NULL);
    CHECK(SendMessageW(od, LB_ADDSTRING, 0, 0x1111) == 0 && SendMessageW(od, LB_ADDSTRING, 0, 0x2222) == 1);
    CHECK(measured == 2 && SendMessageW(od, LB_GETITEMHEIGHT, 1, 0) == 20);
    CHECK(SendMessageW(od, LB_GETITEMDATA, 1, 0) == 0x2222);
    CHECK(SendMessageW(od, LB_SELITEMRANGEEX, 0, 1) == 0 && SendMessageW(od, LB_GETSELCOUNT, 0, 0) == 2);
    /* Win11 10.0.26100 (user32:listbox:925-926, 950-953): LB_GETITEMRECT returns 1 for visible items */
    RECT r; CHECK(SendMessageW(od, LB_GETITEMRECT, 1, (LPARAM)&r) == 1 && r.top == 20 && r.bottom == 40);
    DestroyWindow(od);
    CHECK(deleted == 2);
    /* scroll bars keep their state */
    SCROLLINFO si = { sizeof si, SIF_RANGE | SIF_PAGE | SIF_POS, 0, 99, 10, 95 };
    CHECK(SetScrollInfo(owner, SB_VERT, &si, FALSE) == 90);            /* clamped to max - page + 1 */
    CHECK(GetScrollPos(owner, SB_VERT) == 90 && SetScrollPos(owner, SB_VERT, 5, FALSE) == 90);
    int lo, hi; CHECK(GetScrollRange(owner, SB_VERT, &lo, &hi) && lo == 0 && hi == 99);
    CHECK(GetDlgCtrlID(lb) == 7);
    int before = cbt_destroys;
    DestroyWindow(owner);
    CHECK(cbt_destroys > before);
    CHECK(UnhookWindowsHookEx(cbt_hook) && !UnhookWindowsHookEx(cbt_hook));
}

static void test_misc(void)
{
    /* RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO gives a real debug block (Wine's DLLs name locks there) */
    CRITICAL_SECTION cs;
    CHECK(InitializeCriticalSectionEx(&cs, 0, 0x10000000));
    CHECK(cs.DebugInfo && cs.DebugInfo != (void *)(LONG_PTR)-1 && cs.DebugInfo->CriticalSection == &cs);
    *(DWORD_PTR *)&cs.DebugInfo->Flags = (DWORD_PTR)"compat lock";   /* Wine: Spare[0] */
    EnterCriticalSection(&cs); LeaveCriticalSection(&cs);
    DeleteCriticalSection(&cs);
    /* KTM: transactions and transacted registry calls */
    typedef HANDLE (WINAPI *ct_t)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    typedef BOOL (WINAPI *tx_t)(HANDLE);
    HMODULE ktm = LoadLibraryA("ktmw32.dll");
    CHECK(ktm != NULL);
    if (ktm) {
        ct_t create = (ct_t)GetProcAddress(ktm, "CreateTransaction");
        tx_t commit = (tx_t)GetProcAddress(ktm, "CommitTransaction");
        HANDLE tx = create ? create(NULL, NULL, 0, 0, 0, 0, NULL) : INVALID_HANDLE_VALUE;
        CHECK(tx != INVALID_HANDLE_VALUE);
        HKEY k = NULL;
        CHECK(RegCreateKeyTransactedW(HKEY_CURRENT_USER, L"Software\\TitaniaCompatTx", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL, tx, NULL) == ERROR_SUCCESS);
        if (k) RegCloseKey(k);
        CHECK(commit && commit(tx));
        CloseHandle(tx);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaCompatTx");
    }
    /* patching system code (crash reporters, overlays): the old protection is executable */
    void *fn = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetUnhandledExceptionFilter");
    DWORD old = 0, old2 = 0;
    CHECK(fn && VirtualProtect(fn, 5, PAGE_EXECUTE_READWRITE, &old) && (old == PAGE_EXECUTE_READ || old == PAGE_EXECUTE_READWRITE));
    /* an image page asked for RWX reads back as copy-on-write until written (Wine kernel32 loader.c test_VirtualProtect) */
    CHECK(VirtualProtect(fn, 5, old, &old2) && old2 == PAGE_EXECUTE_WRITECOPY);
    SetUnhandledExceptionFilter(NULL);   /* still callable */
    /* forwarder DLLs */
    HMODULE shf = LoadLibraryA("shfolder.dll");
    typedef HRESULT (WINAPI *sgfp_t)(HWND, int, HANDLE, DWORD, LPSTR);
    char p[MAX_PATH];
    CHECK(shf && GetProcAddress(shf, "SHGetFolderPathA") && ((sgfp_t)GetProcAddress(shf, "SHGetFolderPathA"))(NULL, CSIDL_COMMON_PROGRAMS, NULL, 0, p) == S_OK &&
          strstr(p, "Start Menu\\Programs"));
    HMODULE cb = LoadLibraryExA("combase.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    CHECK(cb && GetProcAddress(cb, "RoInitialize") && GetProcAddress(cb, "CoCreateInstance"));
    /* wininet's connection state is answered */
    HMODULE wi = LoadLibraryA("wininet.dll");
    typedef BOOL (WINAPI *gcs_t)(DWORD *, DWORD);
    DWORD flags = 0;
    CHECK(wi && GetProcAddress(wi, "InternetGetConnectedState"));
    if (wi) {
        BOOL on = ((gcs_t)GetProcAddress(wi, "InternetGetConnectedState"))(&flags, 0);
        CHECK((flags & 0x10 /* INTERNET_RAS_INSTALLED */) &&
              (on ? ((flags & 0x02 /* LAN */) && !(flags & 0x40 /* CONFIGURED */)) : (flags & 0x40)));
    }
}

/* Set/GetCurrentProcessExplicitAppUserModelID: Unity Hub (Electron) delay-loads the getter and
 * crashed when it was missing; the setter used to forget the ID */
static void test_appusermodelid(void)
{
    WCHAR *id = (WCHAR *)1;
    CHECK(GetCurrentProcessExplicitAppUserModelID(&id) == E_FAIL && id == NULL);   /* none set yet */
    CHECK(SetCurrentProcessExplicitAppUserModelID(L"Titania.Test.App") == S_OK);
    CHECK(GetCurrentProcessExplicitAppUserModelID(&id) == S_OK && id && !wcscmp(id, L"Titania.Test.App"));
    CoTaskMemFree(id);
    CHECK(SetCurrentProcessExplicitAppUserModelID(L"Second") == S_OK);
    CHECK(GetCurrentProcessExplicitAppUserModelID(&id) == S_OK && !wcscmp(id, L"Second"));
    CoTaskMemFree(id);
    WCHAR big[200];
    for (int i = 0; i < 199; i++) big[i] = 'a';
    big[199] = 0;
    CHECK(SetCurrentProcessExplicitAppUserModelID(big) == E_INVALIDARG);   /* longer than 128 characters */
    CHECK(SetCurrentProcessExplicitAppUserModelID(NULL) == E_INVALIDARG);
    CHECK(GetCurrentProcessExplicitAppUserModelID(NULL) == E_INVALIDARG);
    CHECK(GetCurrentProcessExplicitAppUserModelID(&id) == S_OK && !wcscmp(id, L"Second"));   /* failures keep the old one */
    CoTaskMemFree(id);
}

/* GetSystemFirmwareTable('RSMB'): an SMBIOS table with BIOS, system, baseboard, chassis and processor
 * structures, the system UUID the same as Win32_ComputerSystemProduct's. Bug: a stub returning 0
 * (4Classic sends the SMBIOS system UUID as a hardware id at login; it was empty). */
static void test_smbios(void)
{
    const DWORD rsmb = 0x52534D42;   /* 'RSMB' */
    UINT need = GetSystemFirmwareTable(rsmb, 0, NULL, 0);
    CHECK(need > 8);
    if (need <= 8) return;
    BYTE *t = malloc(need + 16);
    SetLastError(0);
    CHECK(GetSystemFirmwareTable(rsmb, 0, t, 4) == need && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(GetSystemFirmwareTable(rsmb, 0, t, need) == need);
    DWORD len; memcpy(&len, t + 4, 4);
    CHECK(t[1] >= 2 && len == need - 8);   /* RawSMBIOSData: major version, table length */
    int seen[128] = { 0 }; BYTE uuid[16] = { 0 };
    for (BYTE *p = t + 8, *end = t + 8 + len; p + 4 <= end; ) {
        BYTE type = p[0], flen = p[1];
        CHECK(flen >= 4 && p + flen <= end);
        if (flen < 4 || p + flen > end) break;
        if (type < 128) seen[type]++;
        if (type == 1 && flen >= 0x19) memcpy(uuid, p + 8, 16);
        if (type == 0 && flen >= 0x12) CHECK(p[4] && p[5] && p[8]);   /* vendor, version, date strings */
        if (type == 127) break;
        BYTE *q = p + flen;   /* the string set ends with two NULs */
        while (q + 1 < end && (q[0] || q[1])) q++;
        p = q + 2;
    }
    CHECK(seen[0] == 1 && seen[1] == 1 && seen[2] == 1 && seen[3] == 1 && seen[4] >= 1 && seen[127] == 1);
    /* the UUID as Windows shows it (first three fields little-endian in the table) */
    WCHAR us[40];
    swprintf(us, 40, L"%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X", uuid[3], uuid[2], uuid[1], uuid[0], uuid[5], uuid[4], uuid[7], uuid[6],
             uuid[8], uuid[9], uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15]);
    IWbemLocator *loc = NULL; IWbemServices *svc = NULL; IEnumWbemClassObject *en = NULL; IWbemClassObject *o = NULL; ULONG got = 0;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2"), lang = SysAllocString(L"WQL"), q = SysAllocString(L"SELECT UUID FROM Win32_ComputerSystemProduct");
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    if (SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc)) &&
        SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc)) &&
        SUCCEEDED(IWbemServices_ExecQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en)) &&
        IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == S_OK && got) {
        VARIANT v; VariantInit(&v);
        CHECK(SUCCEEDED(IWbemClassObject_Get(o, L"UUID", 0, &v, NULL, NULL)) && V_VT(&v) == VT_BSTR && !wcscmp(V_BSTR(&v), us));
        VariantClear(&v); IWbemClassObject_Release(o);
    } else CHECK(!"WMI query");
    if (en) IEnumWbemClassObject_Release(en);
    if (svc) IWbemServices_Release(svc);
    if (loc) IWbemLocator_Release(loc);
    CoUninitialize();
    SysFreeString(ns); SysFreeString(lang); SysFreeString(q);
    free(t);
    /* EnumSystemFirmwareTables: RSMB has the one table id 0; unknown providers fail */
    DWORD ids[4] = { 0xFFFFFFFF };
    CHECK(EnumSystemFirmwareTables(rsmb, ids, sizeof ids) == 4 && ids[0] == 0);
    SetLastError(0);
    CHECK(GetSystemFirmwareTable(0x58585858 /* 'XXXX' */, 0, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_FUNCTION);
    /* ACPI: the host's table signatures as DWORDs (sysfs); an absent table or a bad id is ERROR_NOT_FOUND */
    const DWORD acpi = 0x41435049;   /* 'ACPI' */
    UINT acb = EnumSystemFirmwareTables(acpi, NULL, 0);
    CHECK(acb % 4 == 0);
    if (acb) {
        DWORD *aid = (DWORD *)malloc(acb);
        SetLastError(0);
        CHECK(aid && EnumSystemFirmwareTables(acpi, aid, 4) == acb && (acb == 4 || GetLastError() == ERROR_INSUFFICIENT_BUFFER));
        CHECK(aid && EnumSystemFirmwareTables(acpi, aid, acb) == acb);
        free(aid);
    }
    SetLastError(0);
    CHECK(GetSystemFirmwareTable(acpi, 0x34315058 /* 'XP14' */, NULL, 0) == 0 && GetLastError() == ERROR_NOT_FOUND);
    SetLastError(0);
    CHECK(GetSystemFirmwareTable(acpi, 0x2F2E2E2F /* '/../' */, NULL, 0) == 0 && GetLastError() == ERROR_NOT_FOUND);
}

static int lb_reent_mode, lb_del_seen, lb_focus_seen;
static ULONG_PTR lb_del_items[16];
static LRESULT CALLBACK lb_reent_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_COMMAND && HIWORD(w) == LBN_SETFOCUS && lb_reent_mode == 1) {
        lb_focus_seen++;
        DestroyWindow((HWND)l);
        return 0;
    }
    if (m == WM_DELETEITEM) {
        DELETEITEMSTRUCT *di = (DELETEITEMSTRUCT *)l;
        if (lb_del_seen < 16) lb_del_items[lb_del_seen] = di->itemData;
        lb_del_seen++;
        if (lb_reent_mode == 2 && di->hwndItem) {
            /* destroy listbox inside WM_DELETEITEM */
            DestroyWindow(di->hwndItem);
        } else if (lb_reent_mode == 3 && di->hwndItem) {
            /* mutate listbox (delete all remaining items) inside WM_DELETEITEM */
            lb_reent_mode = 0;
            SendMessageW(di->hwndItem, LB_RESETCONTENT, 0, 0);
        } else if (lb_reent_mode == 4 && di->hwndItem) {
            /* insert at index 0 inside WM_DELETEITEM: must not cause LB_DELETESTRING to erase the shifted neighbor */
            lb_reent_mode = 0;
            SendMessageW(di->hwndItem, LB_INSERTSTRING, 0, (LPARAM)99);
        }
        return TRUE;
    }
    return DefWindowProcW(h, m, w, l);
}
static void test_listbox_reentrant_uaf(void)
{
    /* Audit 1.14: LISTBOX destroyed in LBN_SETFOCUS (WM_LBUTTONDOWN), and destroyed/mutated in WM_DELETEITEM */
    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSW wc = { 0, lb_reent_parent_proc, 0, 0, hi, NULL, NULL, NULL, NULL, L"LbReentParent" };
    RegisterClassW(&wc);
    HWND p = CreateWindowExW(0, L"LbReentParent", L"p", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 240, 200, NULL, NULL, hi, NULL);
    CHECK(p != NULL);

    /* 1. Destroy inside LBN_SETFOCUS during WM_LBUTTONDOWN */
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_NOTIFY, 0, 0, 120, 120, p, (HMENU)201, hi, NULL);
    CHECK(lb != NULL);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"one");
    SetFocus(p);
    lb_reent_mode = 1; lb_focus_seen = 0;
    SendMessageW(lb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(10, 5));
    CHECK(lb_focus_seen == 1 && !IsWindow(lb));

    /* 2. Destroy inside WM_DELETEITEM during LB_DELETESTRING (Review B-M1: each item notified exactly once) */
    lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_OWNERDRAWFIXED, 0, 0, 120, 120, p, (HMENU)202, hi, NULL);
    CHECK(lb != NULL);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)11);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)22);
    lb_reent_mode = 2; lb_del_seen = 0;
    SendMessageW(lb, LB_DELETESTRING, 0, 0);
    CHECK(lb_del_seen == 2 && lb_del_items[0] == 11 && lb_del_items[1] == 22 && !IsWindow(lb));

    /* 3. Destroy inside WM_DELETEITEM during LB_RESETCONTENT */
    lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_OWNERDRAWFIXED, 0, 0, 120, 120, p, (HMENU)203, hi, NULL);
    CHECK(lb != NULL);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)11);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)22);
    lb_reent_mode = 2; lb_del_seen = 0;
    SendMessageW(lb, LB_RESETCONTENT, 0, 0);
    CHECK(lb_del_seen >= 1 && !IsWindow(lb));

    /* 4. Mutate (LB_RESETCONTENT) inside WM_DELETEITEM during LB_DELETESTRING (each item notified exactly once) */
    lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_OWNERDRAWFIXED, 0, 0, 120, 120, p, (HMENU)204, hi, NULL);
    CHECK(lb != NULL);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)11);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)22);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)33);
    lb_reent_mode = 3; lb_del_seen = 0;
    SendMessageW(lb, LB_DELETESTRING, 0, 0);
    CHECK(lb_del_seen == 3 && lb_del_items[0] == 11 && lb_del_items[1] == 22 && lb_del_items[2] == 33 && IsWindow(lb) && SendMessageW(lb, LB_GETCOUNT, 0, 0) == 0);
    DestroyWindow(lb);

    /* 5. Insert at index 0 inside WM_DELETEITEM during LB_DELETESTRING(1): must erase item 22, keep [99, 11, 33] */
    lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_OWNERDRAWFIXED, 0, 0, 120, 120, p, (HMENU)205, hi, NULL);
    CHECK(lb != NULL);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)11);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)22);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)33);
    lb_reent_mode = 4; lb_del_seen = 0;
    LRESULT rem = SendMessageW(lb, LB_DELETESTRING, 1, 0);
    CHECK(rem == 3 && lb_del_seen == 1 && lb_del_items[0] == 22);
    CHECK(SendMessageW(lb, LB_GETITEMDATA, 0, 0) == 99 && SendMessageW(lb, LB_GETITEMDATA, 1, 0) == 11 && SendMessageW(lb, LB_GETITEMDATA, 2, 0) == 33);
    DestroyWindow(lb);
    DestroyWindow(p);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "topology")) {   /* tests/run_tests.sh: the sysfs detail is read on this call */
        test_topology();
        if (fails) { printf("%d failures\n", fails); return 1; }
        printf("COMPAT TOPOLOGY OK\n");
        return 0;
    }
    test_atoms();
    test_ini();
    test_ini_write();
    test_actctx();
    test_actctx_settings();
    test_mmio();
    test_mmio_ioproc();
    test_normalize();
    test_topology();
    test_power();
    test_wmi();
    test_smbios();
    test_windows();
    test_listbox_reentrant_uaf();
    test_misc();
    test_appusermodelid();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("COMPAT OK\n");
    return 0;
}
