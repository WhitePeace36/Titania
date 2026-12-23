/* CLSID_ShellLink (src/shelllink.cpp, src/lnk.cpp): IShellLinkW/A getters and setters, IPersistFile
 * and IPersistStream on real .lnk files: what we write is checked byte by byte against [MS-SHLLINK],
 * and hand-built links in the shapes other writers produce (Windows 7+ ID lists without LinkInfo,
 * ANSI strings, %VARIABLE% targets, advertised shortcuts) load. At least one successful and one
 * failing case per method.
 *   shelllink.exe                     the tests
 *   shelllink.exe mk LNK TARGET [ARGS [WORKDIR [ICON]]]   save a link (tests/run_tests.sh, shortcuts)
 *   shelllink.exe rm LNK              DeleteFileW it
 *   shelllink.exe mv FROM TO          MoveFileExW it
 *   shelllink.exe args                print the command line (the target of --open tests) */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <objidl.h>
#include <commctrl.h>
#include "strict_stream.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static WCHAR tmpdir[MAX_PATH], self[MAX_PATH], selfdir[MAX_PATH];
static char selfa[MAX_PATH];

static IShellLinkW *new_link(void)
{
    IShellLinkW *sl = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
    CHECK(hr == S_OK && sl);
    return sl;
}
static BYTE *slurp(const WCHAR *path, DWORD *n)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(h, NULL);
    BYTE *b = malloc(sz + 1);
    ReadFile(h, b, sz, n, NULL);
    CloseHandle(h);
    return b;
}
static void spit(const WCHAR *path, const void *d, DWORD n)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD put;
    WriteFile(h, d, n, &put, NULL);
    CloseHandle(h);
}

/* ---------------------------------------------------------------- getters and setters */

static void test_strings(void)
{
    IShellLinkW *sl = new_link();
    IShellLinkA *sa = NULL;
    WCHAR b[MAX_PATH];
    char ba[MAX_PATH];
    HRESULT hr;
    if (!sl) return;
    CHECK(IShellLinkW_QueryInterface(sl, &IID_IShellLinkA, (void **)&sa) == S_OK && sa);

    /* description */
    wcscpy(b, L"garbage");
    CHECK(IShellLinkW_GetDescription(sl, b, MAX_PATH) == S_OK && !b[0]);
    CHECK(IShellLinkW_SetDescription(sl, L"Some description") == S_OK);
    CHECK(IShellLinkW_GetDescription(sl, b, MAX_PATH) == S_OK && !wcscmp(b, L"Some description"));
    CHECK(IShellLinkA_GetDescription(sa, ba, MAX_PATH) == S_OK && !strcmp(ba, "Some description"));
    CHECK(IShellLinkW_GetDescription(sl, b, 5) == S_OK && !wcscmp(b, L"Some"));   /* truncated, terminated */
    CHECK(IShellLinkW_GetDescription(sl, NULL, MAX_PATH) == E_INVALIDARG);
    CHECK(IShellLinkW_SetDescription(sl, NULL) == S_OK);
    CHECK(IShellLinkW_GetDescription(sl, b, MAX_PATH) == S_OK && !b[0]);

    /* working directory */
    CHECK(IShellLinkW_GetWorkingDirectory(sl, b, MAX_PATH) == S_OK && !b[0]);
    CHECK(IShellLinkA_SetWorkingDirectory(sa, "c:\\nonexistent\\directory") == S_OK);
    CHECK(IShellLinkW_GetWorkingDirectory(sl, b, MAX_PATH) == S_OK && !_wcsicmp(b, L"c:\\nonexistent\\directory"));
    CHECK(IShellLinkA_GetWorkingDirectory(sa, NULL, MAX_PATH) == E_INVALIDARG);

    /* arguments */
    CHECK(IShellLinkW_GetArguments(sl, b, MAX_PATH) == S_OK && !b[0]);
    CHECK(IShellLinkA_SetArguments(sa, "param1 \"spaced param2\"") == S_OK);
    CHECK(IShellLinkA_GetArguments(sa, ba, MAX_PATH) == S_OK && !strcmp(ba, "param1 \"spaced param2\""));
    CHECK(IShellLinkW_GetArguments(sl, b, MAX_PATH) == S_OK && !wcscmp(b, L"param1 \"spaced param2\""));
    CHECK(IShellLinkW_SetArguments(sl, L"") == S_OK);
    CHECK(IShellLinkW_GetArguments(sl, b, MAX_PATH) == S_OK && !b[0]);
    CHECK(IShellLinkW_GetArguments(sl, NULL, MAX_PATH) == E_INVALIDARG);

    /* show command, hotkey */
    int i = 0xdead;
    CHECK(IShellLinkW_GetShowCmd(sl, &i) == S_OK && i == SW_SHOWNORMAL);
    CHECK(IShellLinkW_SetShowCmd(sl, SW_SHOWMAXIMIZED) == S_OK);
    CHECK(IShellLinkA_GetShowCmd(sa, &i) == S_OK && i == SW_SHOWMAXIMIZED);
    CHECK(IShellLinkW_GetShowCmd(sl, NULL) == E_INVALIDARG);
    WORD w = 0xbeef;
    CHECK(IShellLinkW_GetHotkey(sl, &w) == S_OK && w == 0);
    CHECK(IShellLinkW_SetHotkey(sl, 0x5678) == S_OK);
    CHECK(IShellLinkA_GetHotkey(sa, &w) == S_OK && w == 0x5678);
    CHECK(IShellLinkW_GetHotkey(sl, NULL) == E_INVALIDARG);

    /* icon location */
    i = 0xdead;
    CHECK(IShellLinkW_GetIconLocation(sl, b, MAX_PATH, &i) == S_OK && !b[0] && i == 0);
    CHECK(IShellLinkA_SetIconLocation(sa, "c:\\nonexistent\\file", 0xbabecafe) == S_OK);
    CHECK(IShellLinkA_GetIconLocation(sa, ba, MAX_PATH, &i) == S_OK && !_stricmp(ba, "c:\\nonexistent\\file") && i == (int)0xbabecafe);
    CHECK(IShellLinkW_GetIconLocation(sl, b, MAX_PATH, NULL) == E_INVALIDARG);
    /* %VARIABLES% stay as given */
    CHECK(IShellLinkW_SetIconLocation(sl, L"%SystemRoot%\\system32\\shell32.dll", -3) == S_OK);
    CHECK(IShellLinkW_GetIconLocation(sl, b, MAX_PATH, &i) == S_OK && !wcscmp(b, L"%SystemRoot%\\system32\\shell32.dll") && i == -3);

    CHECK(IShellLinkW_SetRelativePath(sl, L".\\x.exe", 0) == S_OK);
    CHECK(IShellLinkW_Resolve(sl, NULL, SLR_NO_UI) == S_OK);

    /* one identity across the tear-offs */
    IUnknown *u1 = NULL, *u2 = NULL;
    IPersistFile *pf = NULL;
    CHECK(IShellLinkW_QueryInterface(sl, &IID_IUnknown, (void **)&u1) == S_OK);
    CHECK(IShellLinkA_QueryInterface(sa, &IID_IPersistFile, (void **)&pf) == S_OK && pf);
    if (pf) CHECK(IPersistFile_QueryInterface(pf, &IID_IUnknown, (void **)&u2) == S_OK && u1 == u2);
    void *none = (void *)1;
    CHECK(IShellLinkW_QueryInterface(sl, &IID_IDropTarget, &none) == E_NOINTERFACE && !none);
    if (u2) IUnknown_Release(u2);
    if (u1) IUnknown_Release(u1);
    if (pf) IPersistFile_Release(pf);
    IShellLinkA_Release(sa);
    CHECK(IShellLinkW_Release(sl) == 0);
}

static void test_path(void)
{
    IShellLinkW *sl = new_link();
    IShellLinkA *sa = NULL;
    WCHAR b[MAX_PATH];
    char ba[MAX_PATH];
    WIN32_FIND_DATAW fd;
    WIN32_FIND_DATAA fda;
    if (!sl) return;
    IShellLinkW_QueryInterface(sl, &IID_IShellLinkA, (void **)&sa);

    /* empty link */
    wcscpy(b, L"garbage");
    memset(&fd, 0xaa, sizeof fd);
    CHECK(IShellLinkW_GetPath(sl, b, MAX_PATH, &fd, SLGP_RAWPATH) == S_FALSE && !b[0]);
    CHECK(fd.dwFileAttributes == 0 && fd.cFileName[0] == 0);
    void *pidl = (void *)1;
    CHECK(IShellLinkW_GetIDList(sl, (PIDLIST_ABSOLUTE *)&pidl) == S_FALSE && !pidl);

    /* failures */
    CHECK(IShellLinkW_SetPath(sl, NULL) == E_INVALIDARG);
    CHECK(IShellLinkA_SetPath(sa, NULL) == E_INVALIDARG);
    CHECK(IShellLinkW_SetPath(sl, L"c:\\foo\"bar") == E_INVALIDARG);   /* quotes inside */
    CHECK(IShellLinkW_SetIDList(sl, NULL) == S_OK);   /* Windows 11, shelllink:156 */
    CHECK(IShellLinkW_GetIDList(sl, NULL) == E_INVALIDARG);

    CHECK(IShellLinkW_SetPath(sl, L"") == S_OK);
    CHECK(IShellLinkW_GetPath(sl, b, MAX_PATH, NULL, 0) == S_FALSE && !b[0]);

    /* a missing file: kept as an absolute path without the trailing backslash */
    CHECK(IShellLinkA_SetPath(sa, "c:\\nonexistent\\file\\") == S_OK);
    CHECK(IShellLinkA_GetPath(sa, ba, MAX_PATH, NULL, SLGP_RAWPATH) == S_OK && !_stricmp(ba, "c:\\nonexistent\\file"));
    memset(&fda, 0xaa, sizeof fda);
    CHECK(IShellLinkA_GetPath(sa, ba, MAX_PATH, &fda, 0) == S_OK);
    CHECK(fda.dwFileAttributes == 0 && !_stricmp(fda.cFileName, "file"));
    CHECK(IShellLinkW_GetIDList(sl, (PIDLIST_ABSOLUTE *)&pidl) == S_OK && pidl);
    if (pidl) { CHECK(SHGetPathFromIDListW(pidl, b) && !_wcsicmp(b, L"c:\\nonexistent\\file")); CoTaskMemFree(pidl); }

    /* quotes at both ends are stripped */
    CHECK(IShellLinkW_SetPath(sl, L"\"c:\\nonexistent\\file\"") == S_OK);
    CHECK(IShellLinkW_GetPath(sl, b, MAX_PATH, NULL, 0) == S_OK && !_wcsicmp(b, L"c:\\nonexistent\\file"));

    /* an existing file: attributes, name, size in the find data */
    CHECK(IShellLinkW_SetPath(sl, self) == S_OK);
    memset(&fd, 0, sizeof fd);
    CHECK(IShellLinkW_GetPath(sl, b, MAX_PATH, &fd, 0) == S_OK && !_wcsicmp(b, self));
    CHECK(fd.dwFileAttributes != 0 && !_wcsicmp(fd.cFileName, L"shelllink.exe") && fd.nFileSizeLow > 1000);
    CHECK(IShellLinkW_GetPath(sl, b, 4, NULL, 0) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && wcslen(b) == 3);   /* truncated (Win11) */

    /* "C:\dir\program" without .exe names the program */
    WCHAR noext[MAX_PATH];
    wcscpy(noext, self);
    noext[wcslen(noext) - 4] = 0;
    CHECK(IShellLinkW_SetPath(sl, noext) == S_OK);
    CHECK(IShellLinkW_GetPath(sl, b, MAX_PATH, NULL, 0) == S_OK && !_wcsicmp(b, self));

    /* a relative name is searched (the program's directory is on the search path) */
    CHECK(IShellLinkW_SetPath(sl, L"shelllink") == S_OK);
    CHECK(IShellLinkW_GetPath(sl, b, MAX_PATH, NULL, 0) == S_OK && !_wcsicmp(b, self));

    /* %VARIABLES%: GetPath expands them, SLGP_RAWPATH does not */
    CHECK(IShellLinkW_SetPath(sl, L"%SystemRoot%\\notepad.exe") == S_OK);
    WCHAR want[MAX_PATH];
    GetWindowsDirectoryW(want, MAX_PATH);
    wcscat(want, L"\\notepad.exe");
    CHECK(IShellLinkW_GetPath(sl, b, MAX_PATH, NULL, 0) == S_OK && !_wcsicmp(b, want));
    CHECK(IShellLinkW_GetPath(sl, b, MAX_PATH, NULL, SLGP_RAWPATH) == S_OK && !wcscmp(b, L"%SystemRoot%\\notepad.exe"));

    /* SetIDList / GetIDList */
    PIDLIST_ABSOLUTE p = ILCreateFromPathW(self), q = NULL, q2 = NULL;
    CHECK(p != NULL);
    CHECK(IShellLinkW_SetIDList(sl, p) == S_OK);
    CHECK(IShellLinkW_GetIDList(sl, &q) == S_OK && q && ILIsEqual(p, q));
    CHECK(IShellLinkW_GetIDList(sl, &q2) == S_OK && q2 && q2 != q);
    CHECK(IShellLinkW_GetPath(sl, b, MAX_PATH, NULL, 0) == S_OK && !_wcsicmp(b, self));
    ILFree(p); ILFree(q); ILFree(q2);

    IShellLinkA_Release(sa);
    IShellLinkW_Release(sl);
}

/* ---------------------------------------------------------------- IPersistFile */

static void test_persist_file(void)
{
    IShellLinkW *sl = new_link();
    IPersistFile *pf = NULL;
    WCHAR lnk[MAX_PATH], b[MAX_PATH];
    LPOLESTR cur = (LPOLESTR)1;
    HRESULT hr;
    CLSID clsid;
    if (!sl) return;
    swprintf(lnk, MAX_PATH, L"%s\\test link.lnk", tmpdir);
    DeleteFileW(lnk);
    CHECK(IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf) == S_OK && pf);
    if (!pf) { IShellLinkW_Release(sl); return; }
    CHECK(IPersistFile_GetClassID(pf, &clsid) == S_OK && IsEqualCLSID(&clsid, &CLSID_ShellLink));
    CHECK(IPersistFile_IsDirty(pf) == S_FALSE);   /* a new link is clean */
    CHECK(IPersistFile_GetCurFile(pf, &cur) == S_FALSE && cur == NULL);
    CHECK(IPersistFile_Save(pf, NULL, TRUE) == S_OK);   /* no file yet: nothing to do (Windows 11, shelllink:232) */
    CHECK(IPersistFile_IsDirty(pf) == S_FALSE && IPersistFile_GetCurFile(pf, &cur) == S_FALSE && cur == NULL);
    CHECK(IPersistFile_GetCurFile(pf, NULL) == E_POINTER);

    IShellLinkW_SetPath(sl, self);
    IShellLinkW_SetDescription(sl, L"test \x00e9\x4e2d description");
    IShellLinkW_SetWorkingDirectory(sl, selfdir);
    IShellLinkW_SetArguments(sl, L"/option1 /option2 \"Some string\"");
    IShellLinkW_SetShowCmd(sl, SW_SHOWMINNOACTIVE);
    IShellLinkW_SetIconLocation(sl, self, 2);
    IShellLinkW_SetHotkey(sl, 0x1234);
    CHECK(IPersistFile_IsDirty(pf) == S_OK);
    CHECK(IPersistFile_Save(pf, lnk, TRUE) == S_OK);
    CHECK(IPersistFile_IsDirty(pf) == S_FALSE);
    CHECK(IPersistFile_GetCurFile(pf, &cur) == S_OK && cur && !wcscmp(cur, lnk));
    CoTaskMemFree(cur);
    CHECK(IPersistFile_Save(pf, NULL, TRUE) == S_OK);   /* to the current file */
    CHECK(GetFileAttributesW(lnk) != INVALID_FILE_ATTRIBUTES);
    /* Save(name, FALSE): a copy, the current file stays */
    WCHAR copy[MAX_PATH];
    swprintf(copy, MAX_PATH, L"%s\\copy.lnk", tmpdir);
    IShellLinkW_SetHotkey(sl, 0x1235);
    CHECK(IPersistFile_Save(pf, copy, FALSE) == S_OK);
    CHECK(IPersistFile_IsDirty(pf) == S_OK);
    CHECK(IPersistFile_GetCurFile(pf, &cur) == S_OK && !wcscmp(cur, lnk));
    CoTaskMemFree(cur);
    IShellLinkW_SetHotkey(sl, 0x1234);
    /* a directory that does not exist */
    WCHAR bad[MAX_PATH];
    swprintf(bad, MAX_PATH, L"%s\\no\\such\\dir\\x.lnk", tmpdir);
    hr = IPersistFile_Save(pf, bad, TRUE);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND));
    IPersistFile_Release(pf);
    IShellLinkW_Release(sl);

    /* load it into a new object: every field comes back */
    sl = new_link();
    IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf);
    cur = (LPOLESTR)1;
    CHECK(IPersistFile_GetCurFile(pf, &cur) == S_FALSE && !cur);
    CHECK(IPersistFile_Load(pf, lnk, STGM_READ) == S_OK);
    CHECK(IPersistFile_GetCurFile(pf, &cur) == S_OK && cur && !wcscmp(cur, lnk));
    CoTaskMemFree(cur);
    CHECK(IPersistFile_IsDirty(pf) == S_FALSE);
    CHECK(IShellLinkW_GetPath(sl, b, MAX_PATH, NULL, 0) == S_OK && !_wcsicmp(b, self));
    CHECK(IShellLinkW_GetDescription(sl, b, MAX_PATH) == S_OK && !wcscmp(b, L"test \x00e9\x4e2d description"));
    CHECK(IShellLinkW_GetWorkingDirectory(sl, b, MAX_PATH) == S_OK && !_wcsicmp(b, selfdir));
    CHECK(IShellLinkW_GetArguments(sl, b, MAX_PATH) == S_OK && !wcscmp(b, L"/option1 /option2 \"Some string\""));
    int i = 0; WORD w = 0;
    CHECK(IShellLinkW_GetShowCmd(sl, &i) == S_OK && i == SW_SHOWMINNOACTIVE);
    CHECK(IShellLinkW_GetIconLocation(sl, b, MAX_PATH, &i) == S_OK && !_wcsicmp(b, self) && i == 2);
    CHECK(IShellLinkW_GetHotkey(sl, &w) == S_OK && w == 0x1234);
    /* failures: missing file, not a link; a failed Load keeps the fields */
    WCHAR missing[MAX_PATH], junk[MAX_PATH];
    swprintf(missing, MAX_PATH, L"%s\\missing.lnk", tmpdir);
    swprintf(junk, MAX_PATH, L"%s\\junk.lnk", tmpdir);
    spit(junk, "this is not a shell link, not at all......................................................", 90);
    CHECK(IPersistFile_Load(pf, missing, STGM_READ) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    CHECK(IPersistFile_Load(pf, junk, STGM_READ) == E_FAIL);
    CHECK(IPersistFile_Load(pf, NULL, STGM_READ) == E_INVALIDARG);
    CHECK(IShellLinkW_GetHotkey(sl, &w) == S_OK && w == 0x1234);
    IPersistFile_Release(pf);
    IShellLinkW_Release(sl);

    /* the bytes: [MS-SHLLINK] header, ID list My Computer -> drive -> file entries, LinkInfo with
     * the local base path, Unicode StringData */
    DWORD n = 0;
    BYTE *d = slurp(lnk, &n);
    CHECK(d && n > 0x4C);
    if (d && n > 0x4C) {
        static const BYTE clsid_link[16] = { 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46 };
        static const BYTE clsid_mycomp[16] = { 0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30, 0x9D };
        DWORD flags = *(DWORD *)(d + 20);
        CHECK(*(DWORD *)d == 0x4C && !memcmp(d + 4, clsid_link, 16));
        CHECK((flags & 0xFF) == (0x01 | 0x02 | 0x04 | 0x10 | 0x20 | 0x40 | 0x80));   /* IDList LinkInfo Name WorkDir Args Icon Unicode */
        CHECK(*(int *)(d + 56) == 2 && *(DWORD *)(d + 60) == SW_SHOWMINNOACTIVE && *(WORD *)(d + 64) == 0x1234);
        CHECK(*(DWORD *)(d + 52) > 1000);   /* the target's size */
        WORD idl = *(WORD *)(d + 0x4C);
        BYTE *it = d + 0x4C + 2;
        CHECK(*(WORD *)it == 0x14 && it[2] == 0x1F && !memcmp(it + 4, clsid_mycomp, 16));
        it += *(WORD *)it;
        CHECK(it[2] == 0x2F && (it[3] | 0x20) == (self[0] | 0x20) && it[4] == ':' && it[5] == '\\');
        it += *(WORD *)it;
        /* the last file entry has the long name in its 0xBEEF0004 block */
        BYTE *last = it;
        while (*(WORD *)it) { last = it; CHECK((it[2] & 0x70) == 0x30); it += *(WORD *)it; }
        CHECK(it == d + 0x4C + 2 + idl - 2);
        WORD extoff = *(WORD *)(last + *(WORD *)last - 2);
        CHECK(*(DWORD *)(last + extoff + 4) == 0xBEEF0004 && *(WORD *)(last + extoff + 2) == 9 &&   /* Win8+ layout */
              !_wcsicmp((WCHAR *)(last + extoff + 46), L"shelllink.exe"));
        BYTE *li = d + 0x4C + 2 + idl;
        CHECK(*(DWORD *)(li + 8) == 1);   /* VolumeIDAndLocalBasePath */
        CHECK(!_stricmp((char *)li + *(DWORD *)(li + 16), selfa));
        BYTE *sd = li + *(DWORD *)li;
        CHECK(*(WORD *)sd == wcslen(L"test \x00e9\x4e2d description") && !memcmp(sd + 2, L"test \x00e9\x4e2d", 14));
        free(d);
    }
    DeleteFileW(copy);
    DeleteFileW(junk);
}

/* ---------------------------------------------------------------- links from other writers */

struct buf { BYTE d[4096]; DWORD n; };
static void put(struct buf *b, const void *p, DWORD n) { memcpy(b->d + b->n, p, n); b->n += n; }
static void put16(struct buf *b, WORD v) { put(b, &v, 2); }
static void put32(struct buf *b, DWORD v) { put(b, &v, 4); }
static void header(struct buf *b, DWORD flags)
{
    static const BYTE clsid_link[16] = { 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46 };
    b->n = 0;
    put32(b, 0x4C); put(b, clsid_link, 16); put32(b, flags);
    put32(b, 0x20);              /* attributes */
    BYTE z[24] = { 0 }; put(b, z, 24);
    put32(b, 0); put32(b, 0); put32(b, SW_SHOWNORMAL); put16(b, 0);
    BYTE r[10] = { 0 }; put(b, r, 10);
}
/* a Windows 7+ file entry: version 9 extension block, long name at offset 46 */
static void file_entry_v9(struct buf *b, const char *shortname, const WCHAR *longname, int dir)
{
    DWORD start = b->n;
    put16(b, 0); b->d[b->n++] = dir ? 0x31 : 0x32; b->d[b->n++] = 0;
    put32(b, 0); put16(b, 0x21); put16(b, 0); put16(b, dir ? 0x10 : 0x20);
    put(b, shortname, (DWORD)strlen(shortname) + 1);
    if ((b->n - start) & 1) b->d[b->n++] = 0;
    DWORD ext = b->n;
    put16(b, 0); put16(b, 9); put32(b, 0xBEEF0004);
    put32(b, 0); put32(b, 0); put16(b, 0x2E);
    BYTE z[28] = { 0 }; put(b, z, 28);   /* 18..45: NTFS reference, unknowns, long string size, v9 field */
    put(b, longname, (DWORD)(wcslen(longname) + 1) * 2);
    put16(b, (WORD)(ext - start));
    *(WORD *)(b->d + ext) = (WORD)(b->n - ext);
    *(WORD *)(b->d + start) = (WORD)(b->n - start);
}
static void env_block(struct buf *b, DWORD sig, const char *a, const WCHAR *w)
{
    BYTE ansi[260] = { 0 }; WCHAR wide[260] = { 0 };
    strcpy((char *)ansi, a); wcscpy(wide, w);
    put32(b, 0x314); put32(b, sig); put(b, ansi, 260); put(b, wide, 520);
}
static IShellLinkW *load_bytes(const struct buf *b, HRESULT *hr)
{
    WCHAR p[MAX_PATH];
    swprintf(p, MAX_PATH, L"%s\\built.lnk", tmpdir);
    spit(p, b->d, b->n);
    IShellLinkW *sl = new_link();
    IPersistFile *pf;
    IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf);
    *hr = IPersistFile_Load(pf, p, STGM_READ);
    IPersistFile_Release(pf);
    DeleteFileW(p);
    return sl;
}

static void test_foreign(void)
{
    struct buf b;
    WCHAR s[MAX_PATH];
    char sa[MAX_PATH];
    HRESULT hr;
    static const BYTE mycomp[20] = { 0x14, 0, 0x1F, 0x50, 0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30, 0x9D };

    /* ID list only (no LinkInfo), Windows 7 items, ANSI strings */
    header(&b, 0x01 | 0x04 | 0x20);
    DWORD at = b.n; put16(&b, 0);
    put(&b, mycomp, 20);
    BYTE drive[25] = { 25, 0, 0x2F, 'C', ':', '\\' }; put(&b, drive, 25);
    file_entry_v9(&b, "PROGRA~1", L"Program Files", 1);
    file_entry_v9(&b, "GAMEST~1", L"Game Studio \x00c4", 1);
    file_entry_v9(&b, "LAUNCH~1.EXE", L"launcher.exe", 0);
    put16(&b, 0);
    *(WORD *)(b.d + at) = (WORD)(b.n - at - 2);
    put16(&b, 4); put(&b, "Game", 4);              /* NAME (ANSI) */
    put16(&b, 3); put(&b, "-\xe9x", 3);            /* ARGUMENTS: Windows-1252 e acute */
    put32(&b, 0);
    IShellLinkW *sl = load_bytes(&b, &hr);
    CHECK(hr == S_OK);
    CHECK(IShellLinkW_GetPath(sl, s, MAX_PATH, NULL, 0) == S_OK && !wcscmp(s, L"C:\\Program Files\\Game Studio \x00c4\\launcher.exe"));
    CHECK(IShellLinkW_GetDescription(sl, s, MAX_PATH) == S_OK && !wcscmp(s, L"Game"));
    CHECK(IShellLinkW_GetArguments(sl, s, MAX_PATH) == S_OK && !wcscmp(s, L"-\x00e9x"));
    IShellLinkW_Release(sl);

    /* LinkInfo with ANSI base path + common path suffix (header 0x1C), no ID list */
    header(&b, 0x02 | 0x80);
    DWORD li = b.n;
    put32(&b, 0); put32(&b, 0x1C); put32(&b, 1); put32(&b, 0x1C); put32(&b, 0x1C + 0x11); put32(&b, 0); put32(&b, 0);
    put32(&b, 0x11); put32(&b, 3); put32(&b, 0x1234); put32(&b, 0x10); b.d[b.n++] = 0;
    put(&b, "C:\\Games", 9);
    *(DWORD *)(b.d + li + 24) = b.n - li;
    put(&b, "Sub\\game.exe", 13);
    *(DWORD *)(b.d + li) = b.n - li;
    put32(&b, 0);
    sl = load_bytes(&b, &hr);
    CHECK(hr == S_OK);
    CHECK(IShellLinkW_GetPath(sl, s, MAX_PATH, NULL, 0) == S_OK && !wcscmp(s, L"C:\\Games\\Sub\\game.exe"));
    IShellLinkW_Release(sl);

    /* EnvironmentVariableDataBlock wins (installers write %ProgramFiles% links) */
    header(&b, 0x200 | 0x80);
    env_block(&b, 0xA0000001, "%ProgramFiles%\\App\\app.exe", L"%ProgramFiles%\\App\\app.exe");
    put32(&b, 0);
    sl = load_bytes(&b, &hr);
    CHECK(hr == S_OK);
    WCHAR pf[MAX_PATH];
    ExpandEnvironmentStringsW(L"%ProgramFiles%\\App\\app.exe", pf, MAX_PATH);
    CHECK(IShellLinkW_GetPath(sl, s, MAX_PATH, NULL, 0) == S_OK && !_wcsicmp(s, pf));
    CHECK(IShellLinkW_GetPath(sl, s, MAX_PATH, NULL, SLGP_RAWPATH) == S_OK && !wcscmp(s, L"%ProgramFiles%\\App\\app.exe"));
    IShellLinkA *a;
    IShellLinkW_QueryInterface(sl, &IID_IShellLinkA, (void **)&a);
    char pfa[MAX_PATH];   /* a 32-bit program's %ProgramFiles% is Program Files (x86), as under WOW64 */
    ExpandEnvironmentStringsA("%ProgramFiles%\\App\\app.exe", pfa, MAX_PATH);
    CHECK(IShellLinkA_GetPath(a, sa, MAX_PATH, NULL, 0) == S_OK && !_stricmp(sa, pfa));
    IShellLinkA_Release(a);
    IShellLinkW_Release(sl);

    /* an advertised (Windows Installer) shortcut: no file system target */
    header(&b, 0x1000 | 0x80);
    env_block(&b, 0xA0000006, "{12345678-ABCD}", L"{12345678-ABCD}");
    put32(&b, 0);
    sl = load_bytes(&b, &hr);
    CHECK(hr == S_OK);
    CHECK(IShellLinkW_GetPath(sl, s, MAX_PATH, NULL, 0) == S_FALSE && !s[0]);
    IShellLinkW_Release(sl);

    /* truncated: StringData count beyond the end */
    header(&b, 0x04 | 0x80);
    put16(&b, 200); put(&b, L"ab", 4);
    sl = load_bytes(&b, &hr);
    CHECK(hr == E_FAIL);
    IShellLinkW_Release(sl);
    /* wrong header size */
    header(&b, 0);
    b.d[0] = 0x4D;
    put32(&b, 0);
    sl = load_bytes(&b, &hr);
    CHECK(hr == E_FAIL);
    IShellLinkW_Release(sl);
}

/* ---------------------------------------------------------------- IPersistStream */

static void test_persist_stream(void)
{
    IShellLinkW *sl = new_link(), *sl2 = new_link();
    IPersistStream *ps = NULL, *ps2 = NULL;
    IStream *st = NULL;
    ULARGE_INTEGER max;
    LARGE_INTEGER zero = { 0 };
    WCHAR b[MAX_PATH];
    CLSID clsid;
    if (!sl || !sl2) return;
    CHECK(IShellLinkW_QueryInterface(sl, &IID_IPersistStream, (void **)&ps) == S_OK && ps);
    IShellLinkW_QueryInterface(sl2, &IID_IPersistStream, (void **)&ps2);
    CHECK(IPersistStream_GetClassID(ps, &clsid) == S_OK && IsEqualCLSID(&clsid, &CLSID_ShellLink));
    CHECK(IPersistStream_GetClassID(ps, NULL) == E_POINTER);
    IShellLinkW_SetPath(sl, self);
    IShellLinkW_SetArguments(sl, L"--stream");
    CHECK(IPersistStream_IsDirty(ps) == S_OK);
    CHECK(IPersistStream_GetSizeMax(ps, &max) == S_OK && max.QuadPart > 0x4C);
    CHECK(IPersistStream_GetSizeMax(ps, NULL) == E_POINTER);
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK);
    CHECK(IPersistStream_Save(ps, st, TRUE) == S_OK);
    CHECK(IPersistStream_IsDirty(ps) == S_FALSE);
    CHECK(IPersistStream_Save(ps, NULL, TRUE) == E_POINTER);
    IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
    CHECK(IPersistStream_Load(ps2, st) == S_OK);
    CHECK(IShellLinkW_GetPath(sl2, b, MAX_PATH, NULL, 0) == S_OK && !_wcsicmp(b, self));
    CHECK(IShellLinkW_GetArguments(sl2, b, MAX_PATH) == S_OK && !wcscmp(b, L"--stream"));
    CHECK(IPersistStream_Load(ps2, NULL) == E_POINTER);
    /* an empty stream is not a link */
    IStream *empty = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &empty);
    CHECK(IPersistStream_Load(ps2, empty) == E_FAIL);
    IStream_Release(empty);
    IStream_Release(st);
    IPersistStream_Release(ps); IPersistStream_Release(ps2);
    IShellLinkW_Release(sl); IShellLinkW_Release(sl2);
}

/* ---------------------------------------------------------------- helpers for the shell tests */

static int make_link(int argc, WCHAR **argv)
{
    IShellLinkW *sl = new_link();
    IPersistFile *pf;
    if (!sl) return 1;
    IShellLinkW_SetPath(sl, argv[3]);
    if (argc > 4) IShellLinkW_SetArguments(sl, argv[4]);
    if (argc > 5) IShellLinkW_SetWorkingDirectory(sl, argv[5]);
    if (argc > 6) IShellLinkW_SetIconLocation(sl, argv[6], 0);
    IShellLinkW_SetDescription(sl, L"made by shelllink.exe");
    IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf);
    WCHAR dir[MAX_PATH];
    wcscpy(dir, argv[2]);
    if (wcsrchr(dir, L'\\')) { *wcsrchr(dir, L'\\') = 0; SHCreateDirectoryExW(NULL, dir, NULL); }   /* as installers do */
    HRESULT hr = IPersistFile_Save(pf, argv[2], TRUE);
    IPersistFile_Release(pf);
    IShellLinkW_Release(sl);
    printf(hr == S_OK ? "MK OK\n" : "MK FAILED %08lx\n", hr);
    return hr != S_OK;
}


/* ---- SHGetFileInfoW, ExtractIcon(Ex) (src/shfileinfo.cpp) ---- */
static void reg_sz(const WCHAR *key, const WCHAR *name, const WCHAR *val)
{
    HKEY k;
    if (!RegCreateKeyExW(HKEY_CLASSES_ROOT, key, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) {
        RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)val, (DWORD)(wcslen(val) + 1) * 2); RegCloseKey(k);
    }
}
static int icon_size(HICON h)
{
    ICONINFO ii; BITMAP bm = { 0 };
    if (!GetIconInfo(h, &ii)) return 0;
    GetObjectW(ii.hbmColor ? ii.hbmColor : ii.hbmMask, sizeof bm, &bm);
    if (ii.hbmColor) DeleteObject(ii.hbmColor);
    DeleteObject(ii.hbmMask);
    return bm.bmWidth;
}
/* IPersistStream::Load reads exactly the link (header, IDList, LinkInfo, strings, extra data to the terminal block) and
 * leaves the stream right after it, as Windows. Bug: it read 4 KiB parts to the end of the stream, eating what followed
 * the link and reading at the end of the program's stream (the Guild Wars 2 crash class). */
static IPersistStream *link_stream(const WCHAR *path, const WCHAR *args, IShellLinkW **out)
{
    IShellLinkW *sl = new_link();
    IPersistStream *ps = NULL;
    *out = sl;
    if (!sl) return NULL;
    if (path) IShellLinkW_SetPath(sl, path);
    if (args) IShellLinkW_SetArguments(sl, args);
    IShellLinkW_QueryInterface(sl, &IID_IPersistStream, (void **)&ps);
    return ps;
}
static void test_persist_stream_bounds(void)
{
    IShellLinkW *a, *b, *c;
    IPersistStream *pa = link_stream(self, L"--first", &a), *pb = link_stream(selfdir, L"--second", &b), *pc = link_stream(NULL, NULL, &c);
    if (!pa || !pb || !pc) { CHECK(0); return; }
    IStream *st = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK);
    ULARGE_INTEGER end1;
    LARGE_INTEGER zero = { 0 };
    CHECK(IPersistStream_Save(pa, st, FALSE) == S_OK);
    IStream_Seek(st, zero, STREAM_SEEK_CUR, &end1);
    CHECK(IPersistStream_Save(pb, st, FALSE) == S_OK);
    static const char tail[] = "after";
    IStream_Write(st, tail, sizeof tail, NULL);   /* another object's data after the links */
    HGLOBAL g = NULL;
    GetHGlobalFromStream(st, &g);
    ULONG size = (ULONG)GlobalSize(g);
    BYTE *data = malloc(size);
    memcpy(data, GlobalLock(g), size); GlobalUnlock(g);
    IStream_Release(st);
    ULONG two = size - sizeof tail;
    WCHAR w[MAX_PATH];

    /* both links back, each leaving the stream right after itself; the data after them untouched */
    strict_stream t;
    strict_stream_init(&t, data, size);
    CHECK(IPersistStream_Load(pc, &t.iface) == S_OK && t.pos == end1.LowPart);
    CHECK(IShellLinkW_GetArguments(c, w, MAX_PATH) == S_OK && !wcscmp(w, L"--first"));
    CHECK(IPersistStream_Load(pc, &t.iface) == S_OK && t.pos == two);
    CHECK(IShellLinkW_GetArguments(c, w, MAX_PATH) == S_OK && !wcscmp(w, L"--second"));
    CHECK(strict_stream_ok(&t));
    /* a link exactly at the end of the stream (no Read at its end), then a Load at the end: no link, nothing read */
    strict_stream_init(&t, data, end1.LowPart);
    CHECK(IPersistStream_Load(pc, &t.iface) == S_OK && t.pos == end1.LowPart);
    int reads = t.reads;
    CHECK(IPersistStream_Load(pc, &t.iface) == E_FAIL && t.reads == reads);
    CHECK(strict_stream_ok(&t));
    /* Stat failing, or claiming no data at all past the header: the link's own sizes still say what to read */
    strict_stream_init(&t, data, end1.LowPart);
    t.stat_hr = E_NOTIMPL;
    CHECK(IPersistStream_Load(pc, &t.iface) == S_OK && t.pos == end1.LowPart && strict_stream_ok(&t));
    strict_stream_init(&t, data, end1.LowPart);
    t.stat_override = TRUE; t.stat_size = 0x4C;
    CHECK(IPersistStream_Load(pc, &t.iface) == S_OK && t.pos == end1.LowPart && strict_stream_ok(&t));
    CHECK(IShellLinkW_GetArguments(c, w, MAX_PATH) == S_OK && !wcscmp(w, L"--first"));
    /* empty, 1 byte, a header cut short, the link without its terminal block (older writers: loads) */
    ULONG cuts[] = { 0, 1, 0x4B, end1.LowPart - 4 };
    for (int i = 0; i < 4; i++) {
        strict_stream_init(&t, data, cuts[i]);
        t.strict_cross = FALSE;   /* a cut header is read as far as it goes, as on Windows */
        HRESULT hr = IPersistStream_Load(pc, &t.iface);
        CHECK(hr == (i == 3 ? S_OK : E_FAIL));
        CHECK(t.bad_reads == 0 && t.bad_seeks == 0);
        if (!i) CHECK(t.reads == 0);
    }
    /* a link cut inside its data fails */
    strict_stream_init(&t, data, end1.LowPart - 12);
    t.strict_cross = FALSE;
    CHECK(IPersistStream_Load(pc, &t.iface) == E_FAIL);
    free(data);
    IPersistStream_Release(pa); IPersistStream_Release(pb); IPersistStream_Release(pc);
    IShellLinkW_Release(a); IShellLinkW_Release(b); IShellLinkW_Release(c);
}

static void test_file_info(void)
{
    WCHAR ico_exe[MAX_PATH], doc[MAX_PATH], unk[MAX_PATH];
    swprintf(ico_exe, MAX_PATH, L"%s\\cursoricon.exe", selfdir);              /* has icon group 100 */
    swprintf(doc, MAX_PATH, L"%s\\report.ttsweep", tmpdir);
    swprintf(unk, MAX_PATH, L"%s\\data.qqzz", tmpdir);
    HANDLE f = CreateFileW(doc, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CloseHandle(f);
    f = CreateFileW(unk, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CloseHandle(f);
    SetFileAttributesW(unk, FILE_ATTRIBUTE_READONLY);
    reg_sz(L".ttsweep", NULL, L"TTSweep.Document");
    reg_sz(L"TTSweep.Document", NULL, L"Sweep Report");
    WCHAR di[MAX_PATH + 8]; swprintf(di, MAX_PATH + 8, L"%s,0", ico_exe);
    reg_sz(L"TTSweep.Document\\DefaultIcon", NULL, di);

    SHFILEINFOW fi;
    /* a registered type: its name, the extension hidden (Explorer's default), DefaultIcon */
    memset(&fi, 0, sizeof fi);
    CHECK(SHGetFileInfoW(doc, 0, &fi, sizeof fi, SHGFI_DISPLAYNAME | SHGFI_TYPENAME | SHGFI_ATTRIBUTES) == 1);
    CHECK(!wcscmp(fi.szDisplayName, L"report") && !wcscmp(fi.szTypeName, L"Sweep Report"));
    CHECK((fi.dwAttributes & SFGAO_FILESYSTEM) && (fi.dwAttributes & SFGAO_STREAM) && !(fi.dwAttributes & SFGAO_FOLDER));
    memset(&fi, 0, sizeof fi);
    CHECK(SHGetFileInfoW(doc, 0, &fi, sizeof fi, SHGFI_ICONLOCATION) == 1 && !_wcsicmp(fi.szDisplayName, ico_exe) && fi.iIcon == 0);
    memset(&fi, 0, sizeof fi);
    CHECK(SHGetFileInfoW(doc, 0, &fi, sizeof fi, SHGFI_ICON | SHGFI_SMALLICON) == 1 && fi.hIcon && icon_size(fi.hIcon) == 16);
    if (fi.hIcon) DestroyIcon(fi.hIcon);
    memset(&fi, 0, sizeof fi);
    CHECK(SHGetFileInfoW(doc, 0, &fi, sizeof fi, SHGFI_ICON | SHGFI_LARGEICON) == 1 && fi.hIcon && icon_size(fi.hIcon) == 32);
    if (fi.hIcon) DestroyIcon(fi.hIcon);
    /* system image list: the same location, the same index */
    memset(&fi, 0, sizeof fi);
    HIMAGELIST il = (HIMAGELIST)SHGetFileInfoW(doc, 0, &fi, sizeof fi, SHGFI_SYSICONINDEX | SHGFI_SMALLICON);
    int idx = fi.iIcon;
    CHECK(il != NULL && idx >= 0 && ImageList_GetImageCount(il) > idx);
    memset(&fi, 0, sizeof fi);
    CHECK((HIMAGELIST)SHGetFileInfoW(ico_exe, 0, &fi, sizeof fi, SHGFI_SYSICONINDEX | SHGFI_SMALLICON) == il && fi.iIcon == idx);
    /* unknown extension: "QQZZ File", the extension stays; read-only shows */
    memset(&fi, 0, sizeof fi);
    CHECK(SHGetFileInfoW(unk, 0, &fi, sizeof fi, SHGFI_DISPLAYNAME | SHGFI_TYPENAME | SHGFI_ATTRIBUTES) == 1);
    CHECK(!wcscmp(fi.szDisplayName, L"data.qqzz") && !wcscmp(fi.szTypeName, L"QQZZ File"));
    CHECK(!(GetFileAttributesW(unk) & FILE_ATTRIBUTE_READONLY) || (fi.dwAttributes & SFGAO_READONLY));
    /* folders and drives */
    memset(&fi, 0, sizeof fi);
    CHECK(SHGetFileInfoW(tmpdir, 0, &fi, sizeof fi, SHGFI_TYPENAME | SHGFI_ATTRIBUTES) == 1 && !wcscmp(fi.szTypeName, L"File folder") && (fi.dwAttributes & SFGAO_FOLDER));
    memset(&fi, 0, sizeof fi);
    CHECK(SHGetFileInfoW(L"C:\\", 0, &fi, sizeof fi, SHGFI_DISPLAYNAME) == 1 && !wcscmp(fi.szDisplayName, L"Local Disk (C:)"));
    /* SHGFI_USEFILEATTRIBUTES: no file needed */
    memset(&fi, 0, sizeof fi);
    CHECK(SHGetFileInfoW(L"nothere.ttsweep", FILE_ATTRIBUTE_NORMAL, &fi, sizeof fi, SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME) == 1 && !wcscmp(fi.szTypeName, L"Sweep Report"));
    memset(&fi, 0, sizeof fi);
    CHECK(SHGetFileInfoW(L"zzz", FILE_ATTRIBUTE_DIRECTORY, &fi, sizeof fi, SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME) == 1 && !wcscmp(fi.szTypeName, L"File folder"));
    /* SHGFI_ATTR_SPECIFIED masks with what the caller asks for */
    fi.dwAttributes = SFGAO_FOLDER | SFGAO_CANRENAME;
    CHECK(SHGetFileInfoW(doc, 0, &fi, sizeof fi, SHGFI_ATTRIBUTES | SHGFI_ATTR_SPECIFIED) == 1 && fi.dwAttributes == SFGAO_CANRENAME);
    /* SHGFI_EXETYPE: 'PE' + subsystem version for GUI programs, plain 'PE' for console ones */
    DWORD_PTR t = SHGetFileInfoW(self, 0, NULL, 0, SHGFI_EXETYPE);
    CHECK(LOWORD(t) == 0x4550 && HIWORD(t) == 0);                          /* this test is a console program */
    CHECK(SHGetFileInfoW(doc, 0, NULL, 0, SHGFI_EXETYPE) == 0);
    /* failures: a missing file; empty path resolves to Desktop on Win11 */
    memset(&fi, 0, sizeof fi);
    CHECK(SHGetFileInfoW(L"C:\\no\\such\\file.txt", 0, &fi, sizeof fi, SHGFI_TYPENAME) == 0);
    CHECK(SHGetFileInfoW(L"", 0, &fi, sizeof fi, SHGFI_TYPENAME) == 1 && fi.szTypeName[0] != 0);
    /* bug: SHGetFileInfoA went through a W that returned 0 for everything */
    SHFILEINFOA fa; char da[MAX_PATH]; WideCharToMultiByte(CP_UTF8, 0, unk, -1, da, MAX_PATH, NULL, NULL);
    memset(&fa, 0, sizeof fa);
    CHECK(SHGetFileInfoA(da, 0, &fa, sizeof fa, SHGFI_TYPENAME) == 1 && !strcmp(fa.szTypeName, "QQZZ File"));

    /* ExtractIcon(Ex): the module's real icons (bug: a stock handle for every icon) */
    CHECK(ExtractIconW(NULL, ico_exe, (UINT)-1) == (HICON)1);
    HICON big = ExtractIconW(NULL, ico_exe, 0);
    CHECK(big && big != LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION) && icon_size(big) == 32);
    if (big) DestroyIcon(big);
    CHECK(ExtractIconW(NULL, ico_exe, 1) == NULL);
    HICON l = NULL, s = NULL;
    CHECK(ExtractIconExW(ico_exe, 0, &l, &s, 1) == 1 && l && s && icon_size(l) == 32 && icon_size(s) == 16);
    if (l) DestroyIcon(l);
    if (s) DestroyIcon(s);
    CHECK(ExtractIconExW(ico_exe, -100, &l, NULL, 1) == 1 && l);           /* by resource id */
    if (l) DestroyIcon(l);
    CHECK(ExtractIconExW(ico_exe, -1, NULL, NULL, 0) == 1);
    CHECK(ExtractIconExW(self, 0, &l, NULL, 1) == 0);                      /* no icons */

    DeleteFileW(doc); SetFileAttributesW(unk, 0); DeleteFileW(unk);
    RegDeleteTreeW(HKEY_CLASSES_ROOT, L".ttsweep"); RegDeleteTreeW(HKEY_CLASSES_ROOT, L"TTSweep.Document");
}
int main(void)
{
    int argc;
    WCHAR **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    CoInitialize(NULL);
    if (argc > 1 && !wcscmp(argv[1], L"args")) {
        WCHAR cwd[MAX_PATH];
        GetCurrentDirectoryW(MAX_PATH, cwd);
        printf("ARGS [%ls] CWD [%ls]\n", GetCommandLineW(), cwd);
        return 0;
    }
    if (argc > 3 && !wcscmp(argv[1], L"mk")) return make_link(argc, argv);
    if (argc > 2 && !wcscmp(argv[1], L"rm")) { BOOL ok = DeleteFileW(argv[2]); printf(ok ? "RM OK\n" : "RM FAILED\n"); return !ok; }
    if (argc > 3 && !wcscmp(argv[1], L"mv")) { BOOL ok = MoveFileExW(argv[2], argv[3], MOVEFILE_REPLACE_EXISTING); printf(ok ? "MV OK\n" : "MV FAILED\n"); return !ok; }

    GetModuleFileNameW(NULL, self, MAX_PATH);
    GetModuleFileNameA(NULL, selfa, MAX_PATH);
    wcscpy(selfdir, self);
    *wcsrchr(selfdir, L'\\') = 0;
    GetTempPathW(MAX_PATH, tmpdir);
    wcscat(tmpdir, L"shelllink-test");
    CreateDirectoryW(tmpdir, NULL);

    test_strings();
    test_path();
    test_persist_file();
    test_foreign();
    test_persist_stream();
    test_persist_stream_bounds();
    test_file_info();
    /* SHCreateDirectory (shell32 #165, unresolved before): the whole path, ERROR_ALREADY_EXISTS the second time */
    {
        int (WINAPI *shcd)(HWND, LPCWSTR) = (void *)GetProcAddress(GetModuleHandleW(L"shell32.dll"), (LPCSTR)165);
        CHECK(shcd != NULL && (void *)shcd == (void *)GetProcAddress(GetModuleHandleW(L"shell32.dll"), "SHCreateDirectory"));
        WCHAR d1[MAX_PATH], d2[MAX_PATH];
        swprintf(d1, MAX_PATH, L"%s\\shcd", tmpdir); swprintf(d2, MAX_PATH, L"%s\\shcd\\inner", tmpdir);
        if (shcd) {
            CHECK(shcd(NULL, d2) == ERROR_SUCCESS && (GetFileAttributesW(d2) & FILE_ATTRIBUTE_DIRECTORY) && GetFileAttributesW(d2) != INVALID_FILE_ATTRIBUTES);
            CHECK(shcd(NULL, d2) == ERROR_ALREADY_EXISTS);
        }
        RemoveDirectoryW(d2); RemoveDirectoryW(d1);
    }

    WCHAR p[MAX_PATH];
    swprintf(p, MAX_PATH, L"%s\\test link.lnk", tmpdir);
    DeleteFileW(p);
    RemoveDirectoryW(tmpdir);
    CoUninitialize();
    if (!fails) printf("SHELLLINK OK\n");
    return fails != 0;
}
