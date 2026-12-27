/* File dialogs on the desktop portal (src/portal.cpp, src/comdlg.cpp) with tests/fake_portal.py on a
 * private session bus: GetOpenFileName/GetSaveFileName (W/A), CommDlgExtendedError, GetFileTitle,
 * SHBrowseForFolder, item ID lists, shell items, IFileOpenDialog/IFileSaveDialog with events.
 * "filedlg.exe noportal" runs without a portal (all dialogs fail cleanly). At least one successful and
 * one failing case per function. */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <commdlg.h>
#include <shlobj.h>
#include <shobjidl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static WCHAR dir[MAX_PATH], cwd0[MAX_PATH];
static char dira[MAX_PATH];

static void init_ofn(OPENFILENAMEW *o, WCHAR *file, DWORD n, const WCHAR *title)
{
    memset(o, 0, sizeof *o);
    o->lStructSize = sizeof *o;
    o->lpstrFilter = L"Text\0*.txt\0All\0*.*\0";
    o->nFilterIndex = 1;
    o->lpstrFile = file; o->nMaxFile = n;
    o->lpstrInitialDir = dir;
    o->lpstrTitle = title;
}
static int path_is(const WCHAR *got, const WCHAR *name)
{
    WCHAR want[MAX_PATH * 2];
    swprintf(want, MAX_PATH * 2, L"%s\\%s", dir, name);
    return !_wcsicmp(got, want);
}

static void test_open(void)
{
    WCHAR file[MAX_PATH] = L"", title[MAX_PATH];
    OPENFILENAMEW o;
    /* a single file; the current directory follows the dialog (no OFN_NOCHANGEDIR) */
    init_ofn(&o, file, MAX_PATH, L"Pick one");
    o.lpstrFileTitle = title; o.nMaxFileTitle = MAX_PATH;
    CHECK(GetOpenFileNameW(&o));
    CHECK(path_is(file, L"open-f2-cText.txt"));
    CHECK(o.nFileOffset == wcslen(dir) + 1 && o.nFileExtension == wcslen(file) - 3 && !wcscmp(title, L"open-f2-cText.txt"));
    CHECK(o.nFilterIndex == 1 && CommDlgExtendedError() == 0);
    WCHAR cwd[MAX_PATH];
    CHECK(GetCurrentDirectoryW(MAX_PATH, cwd) && !_wcsicmp(cwd, dir));
    SetCurrentDirectoryW(cwd0);
    /* the chosen filter comes back; OFN_NOCHANGEDIR keeps the directory */
    init_ofn(&o, file, MAX_PATH, L"lastfilter");
    file[0] = 0;
    o.Flags = OFN_NOCHANGEDIR;
    CHECK(GetOpenFileNameW(&o) && o.nFilterIndex == 2 && path_is(file, L"open-f2-cText.txt"));
    CHECK(GetCurrentDirectoryW(MAX_PATH, cwd) && !_wcsicmp(cwd, cwd0));
    /* several files: directory, then the names */
    init_ofn(&o, file, MAX_PATH, L"multi");
    file[0] = 0;
    o.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_NOCHANGEDIR;
    CHECK(GetOpenFileNameW(&o));
    CHECK(!_wcsicmp(file, dir) && o.nFileOffset == wcslen(dir) + 1);
    CHECK(!wcscmp(file + o.nFileOffset, L"one.txt") && !wcscmp(file + o.nFileOffset + 8, L"two.txt") && !file[o.nFileOffset + 16]);
    /* the folder from a path in lpstrFile */
    swprintf(file, MAX_PATH, L"%s\\start.txt", dir);
    init_ofn(&o, file, MAX_PATH, L"from file");
    o.lpstrInitialDir = NULL; o.lpstrFilter = NULL; o.Flags = OFN_NOCHANGEDIR;
    CHECK(GetOpenFileNameW(&o) && path_is(file, L"open-f0-cnone.txt"));
    /* failures */
    WCHAR small[10] = L"";
    init_ofn(&o, small, 10, L"Pick one");
    o.Flags = OFN_NOCHANGEDIR;
    CHECK(!GetOpenFileNameW(&o) && CommDlgExtendedError() == FNERR_BUFFERTOOSMALL && *(WORD *)small == wcslen(dir) + 19);
    init_ofn(&o, file, MAX_PATH, L"cancel");
    CHECK(!GetOpenFileNameW(&o) && CommDlgExtendedError() == 0);
    init_ofn(&o, file, MAX_PATH, L"fail");
    CHECK(!GetOpenFileNameW(&o) && CommDlgExtendedError() == CDERR_DIALOGFAILURE);
    init_ofn(&o, file, MAX_PATH, L"Pick one");
    o.lStructSize = 20;
    CHECK(!GetOpenFileNameW(&o) && CommDlgExtendedError() == CDERR_STRUCTSIZE);

    /* GetOpenFileNameA */
    char fa[MAX_PATH] = "", ta[MAX_PATH];
    OPENFILENAMEA oa = { sizeof oa };
    oa.lpstrFilter = "Text\0*.txt\0"; oa.nFilterIndex = 1; oa.lpstrFile = fa; oa.nMaxFile = MAX_PATH;
    oa.lpstrInitialDir = dira; oa.lpstrTitle = "ansi"; oa.lpstrFileTitle = ta; oa.nMaxFileTitle = MAX_PATH; oa.Flags = OFN_NOCHANGEDIR;
    CHECK(GetOpenFileNameA(&oa) && !strcmp(ta, "open-f1-cText.txt") && !_strnicmp(fa, dira, strlen(dira)) && oa.nFileOffset == strlen(dira) + 1);
    /* Audit 1.19: exact-size ANSI single-file & multi-file buffers must not write past nMaxFile and must double-NUL terminate multi-select */
    {
        char exact[MAX_PATH + 16];
        DWORD single_len = (DWORD)strlen(fa) + 1;   /* includes NUL */
        memset(exact, 0xA5, sizeof exact); exact[0] = 0;
        oa.lpstrFile = exact; oa.nMaxFile = single_len - 1; oa.lpstrFileTitle = NULL; oa.nMaxFileTitle = 0; oa.lpstrTitle = "ansi"; oa.Flags = OFN_NOCHANGEDIR;
        CHECK(!GetOpenFileNameA(&oa) && CommDlgExtendedError() == FNERR_BUFFERTOOSMALL);
        memset(exact, 0xA5, sizeof exact); exact[0] = 0;
        oa.nMaxFile = single_len;
        CHECK(GetOpenFileNameA(&oa) && !strcmp(exact, fa) && (unsigned char)exact[single_len] == 0xA5);

        /* multi-file ANSI: dir\0one.txt\0two.txt\0\0 */
        DWORD multi_need = (DWORD)strlen(dira) + 1 + 8 + 8 + 1;
        memset(exact, 0xA5, sizeof exact); exact[0] = 0;
        oa.lpstrTitle = "multi"; oa.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_NOCHANGEDIR;
        oa.nMaxFile = multi_need - 1;
        CHECK(!GetOpenFileNameA(&oa) && CommDlgExtendedError() == FNERR_BUFFERTOOSMALL);
        memset(exact, 0xA5, sizeof exact); exact[0] = 0;
        oa.nMaxFile = multi_need;
        CHECK(GetOpenFileNameA(&oa));
        CHECK(!_stricmp(exact, dira) && oa.nFileOffset == strlen(dira) + 1);
        CHECK(!strcmp(exact + oa.nFileOffset, "one.txt") && !strcmp(exact + oa.nFileOffset + 8, "two.txt"));
        CHECK(exact[multi_need - 2] == '\0' && exact[multi_need - 1] == '\0' && (unsigned char)exact[multi_need] == 0xA5);
    }
    oa.lpstrFile = fa; oa.nMaxFile = MAX_PATH; oa.Flags = OFN_NOCHANGEDIR;
    oa.lpstrTitle = "cancel";
    CHECK(!GetOpenFileNameA(&oa) && CommDlgExtendedError() == 0);
}

static void test_save(void)
{
    WCHAR file[MAX_PATH];
    OPENFILENAMEW o;
    /* no extension typed: the chosen filter's (*.txt) */
    wcscpy(file, L"report");
    init_ofn(&o, file, MAX_PATH, L"Save");
    o.lpstrFilter = L"CSV\0*.csv\0Text\0*.txt\0"; o.nFilterIndex = 2; o.lpstrDefExt = L"dat"; o.Flags = OFN_NOCHANGEDIR | OFN_OVERWRITEPROMPT;
    CHECK(GetSaveFileNameW(&o) && path_is(file, L"report.txt") && o.nFilterIndex == 2);
    /* the default extension when the filter has none */
    wcscpy(file, L"notes");
    init_ofn(&o, file, MAX_PATH, L"Save");
    o.lpstrFilter = L"All\0*.*\0"; o.lpstrDefExt = L"dat"; o.Flags = OFN_NOCHANGEDIR;
    CHECK(GetSaveFileNameW(&o) && path_is(file, L"notes.dat"));
    /* no lpstrDefExt: the name as given; an extension is kept */
    wcscpy(file, L"plain");
    init_ofn(&o, file, MAX_PATH, L"Save");
    o.Flags = OFN_NOCHANGEDIR;
    CHECK(GetSaveFileNameW(&o) && path_is(file, L"plain"));
    wcscpy(file, L"data.bin");
    o.lpstrDefExt = L"txt";
    CHECK(GetSaveFileNameW(&o) && path_is(file, L"data.bin"));
    init_ofn(&o, file, MAX_PATH, L"cancel");
    CHECK(!GetSaveFileNameW(&o) && CommDlgExtendedError() == 0);
    o.lStructSize = sizeof o + 4;
    CHECK(!GetSaveFileNameW(&o) && CommDlgExtendedError() == CDERR_STRUCTSIZE);
    /* GetSaveFileNameA */
    char fa[MAX_PATH] = "ansi.txt";
    OPENFILENAMEA oa = { sizeof oa };
    oa.lpstrFile = fa; oa.nMaxFile = MAX_PATH; oa.lpstrInitialDir = dira; oa.Flags = OFN_NOCHANGEDIR;
    CHECK(GetSaveFileNameA(&oa) && strstr(fa, "\\ansi.txt") && oa.nFileExtension == strlen(fa) - 3);
    oa.lpstrFile = NULL;
    CHECK(!GetSaveFileNameA(&oa) && CommDlgExtendedError() == CDERR_INITIALIZATION);

    /* GetFileTitle (Win11 hides registered .txt ext, accepts wildcards/trailing sep, NULL -> -10) */
    WCHAR t[16];
    CHECK(GetFileTitleW(L"C:\\dir\\name.txt", t, 16) == 0 && !wcscmp(t, L"name"));
    CHECK(GetFileTitleW(L"C:\\dir\\name.txt", t, 4) == 5);
    CHECK(GetFileTitleW(L"C:\\dir\\", t, 16) == 0);
    CHECK(GetFileTitleW(NULL, t, 16) == -10);
    char ta[16];
    CHECK(GetFileTitleA("a/b.c", ta, 16) == 0 && !strcmp(ta, "b.c"));
    CHECK(GetFileTitleA("x*?", ta, 16) == 0);
}

static void test_pidls_items(void)
{
    /* item ID lists */
    PIDLIST_ABSOLUTE p = ILCreateFromPathW(dir);
    CHECK(p != NULL && ILGetSize(p) > 2);
    WCHAR path[MAX_PATH];
    CHECK(SHGetPathFromIDListW(p, path) && !_wcsicmp(path, dir));
    PIDLIST_ABSOLUTE q = ILClone(p);
    CHECK(q && ILIsEqual(p, q) && ILGetNext(ILFindLastID(q))->mkid.cb == 0);
    ILFree(q);
    CHECK(ILCreateFromPathW(L"C:\\no\\such\\dir") == NULL);
    CHECK(!SHGetPathFromIDListW(NULL, path));
    PIDLIST_ABSOLUTE r = NULL; SFGAOF attrs = 0;
    CHECK(SHParseDisplayName(dir, NULL, &r, SFGAO_FOLDER | SFGAO_FILESYSTEM, &attrs) == S_OK && r && attrs == (SFGAO_FOLDER | SFGAO_FILESYSTEM));
    CHECK(ILIsEqual(p, r));
    ILFree(r);
    CHECK(SHParseDisplayName(L"C:\\no\\such\\file", NULL, &r, 0, NULL) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !r);
    PIDLIST_ABSOLUTE desk = NULL;
    CHECK(SHGetSpecialFolderLocation(NULL, CSIDL_DESKTOP, &desk) == S_OK && ILGetSize(desk) == 2 && SHGetPathFromIDListW(desk, path) && path[0]);
    ILFree(desk);
    CHECK(SHGetSpecialFolderLocation(NULL, CSIDL_DESKTOP, NULL) == E_INVALIDARG);

    /* shell items */
    IShellItem *si = NULL, *parent = NULL, *other = NULL;
    CHECK(SHCreateItemFromParsingName(dir, NULL, &IID_IShellItem, (void **)&si) == S_OK && si);
    WCHAR *s = NULL;
    CHECK(IShellItem_GetDisplayName(si, SIGDN_FILESYSPATH, &s) == S_OK && !_wcsicmp(s, dir));
    CoTaskMemFree(s);
    CHECK(IShellItem_GetDisplayName(si, SIGDN_NORMALDISPLAY, &s) == S_OK && !wcscmp(s, L"fdtest"));
    CoTaskMemFree(s);
    CHECK(IShellItem_GetDisplayName(si, 0x12345, &s) == S_OK && s != NULL);
    CoTaskMemFree(s);
    SFGAOF a = 0;
    CHECK(IShellItem_GetAttributes(si, SFGAO_FOLDER | SFGAO_FILESYSTEM, &a) == S_OK && a == (SFGAO_FOLDER | SFGAO_FILESYSTEM));
    CHECK(IShellItem_GetAttributes(si, SFGAO_STREAM, &a) == S_FALSE && a == 0);
    CHECK(IShellItem_GetParent(si, &parent) == S_OK);
    CHECK(IShellItem_GetDisplayName(parent, SIGDN_FILESYSPATH, &s) == S_OK && !_wcsicmp(s, cwd0));
    CoTaskMemFree(s);
    CHECK(SHCreateItemFromIDList(p, &IID_IShellItem, (void **)&other) == S_OK);
    int order = 5;
    CHECK(IShellItem_Compare(si, other, SICHINT_DISPLAY, &order) == S_OK && order == 0);
    CHECK(IShellItem_Compare(si, parent, SICHINT_DISPLAY, &order) == S_FALSE && order != 0);
    PIDLIST_ABSOLUTE back = NULL;
    CHECK(SHGetIDListFromObject((IUnknown *)si, &back) == S_OK && ILIsEqual(back, p));
    ILFree(back);
    IShellItem_Release(other); IShellItem_Release(parent);
    IShellItem *none = (IShellItem *)1;
    CHECK(SHCreateItemFromParsingName(L"C:\\no\\such\\thing", NULL, &IID_IShellItem, (void **)&none) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !none);
    CHECK(SHCreateItemFromIDList(NULL, &IID_IShellItem, (void **)&none) == E_INVALIDARG);
    none = (IShellItem *)1;   /* CLSID_NULL names no class: E_INVALIDARG, an unregistered CLSID is not found (Windows 10.0.26100) */
    CHECK(SHCreateItemFromParsingName(L"::{00000000-0000-0000-0000-000000000000}", NULL, &IID_IShellItem, (void **)&none) == E_INVALIDARG && !none);
    IShellItem_Release(si);

    /* SHBrowseForFolder: the portal's folder picker, starting at pidlRoot */
    WCHAR name[MAX_PATH] = L"";
    BROWSEINFOW bi = { 0 };
    bi.pidlRoot = p; bi.pszDisplayName = name; bi.lpszTitle = L"Choose";
    PIDLIST_ABSOLUTE chosen = SHBrowseForFolderW(&bi);
    CHECK(chosen && SHGetPathFromIDListW(chosen, path) && !_wcsicmp(path, dir) && !wcscmp(name, L"fdtest"));
    ILFree(chosen);
    bi.lpszTitle = L"cancel";
    CHECK(SHBrowseForFolderW(&bi) == NULL);
    char namea[MAX_PATH];
    BROWSEINFOA bia = { 0 };
    bia.pidlRoot = p; bia.pszDisplayName = namea; bia.lpszTitle = "Choose";
    chosen = SHBrowseForFolderA(&bia);
    CHECK(chosen && !strcmp(namea, "fdtest"));
    ILFree(chosen);
    ILFree(p);
}

/* IFileDialogEvents: counts OnFileOk, refuses the first n */
static int ok_calls, refuse;
static HRESULT WINAPI ev_qi(IFileDialogEvents *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IFileDialogEvents)) { *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ev_addref(IFileDialogEvents *t) { (void)t; return 2; }
static ULONG WINAPI ev_release(IFileDialogEvents *t) { (void)t; return 1; }
static HRESULT WINAPI ev_fileok(IFileDialogEvents *t, IFileDialog *fd) { (void)t; (void)fd; ok_calls++; return refuse-- > 0 ? S_FALSE : S_OK; }
static HRESULT WINAPI ev_folderchanging(IFileDialogEvents *t, IFileDialog *fd, IShellItem *si) { (void)t; (void)fd; (void)si; return S_OK; }
static HRESULT WINAPI ev_simple(IFileDialogEvents *t, IFileDialog *fd) { (void)t; (void)fd; return S_OK; }
static HRESULT WINAPI ev_share(IFileDialogEvents *t, IFileDialog *fd, IShellItem *si, FDE_SHAREVIOLATION_RESPONSE *r) { (void)t; (void)fd; (void)si; (void)r; return S_OK; }
static HRESULT WINAPI ev_overwrite(IFileDialogEvents *t, IFileDialog *fd, IShellItem *si, FDE_OVERWRITE_RESPONSE *r) { (void)t; (void)fd; (void)si; (void)r; return S_OK; }
static IFileDialogEventsVtbl ev_vtbl = { ev_qi, ev_addref, ev_release, ev_fileok, ev_folderchanging, ev_simple, ev_simple, ev_share, ev_simple, ev_overwrite };
static IFileDialogEvents events = { &ev_vtbl };

static void test_com_dialogs(void)
{
    IFileOpenDialog *od = NULL;
    CHECK(CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&od) == S_OK && od);
    /* Windows' FileOpenDialog implements IFileDialogCustomize (documented; Titania since 8cffbec2) */
    IUnknown *cust = NULL;
    CHECK(IFileOpenDialog_QueryInterface(od, &IID_IFileDialogCustomize, (void **)&cust) == S_OK && cust);
    if (cust) IUnknown_Release(cust);
    COMDLG_FILTERSPEC types[2] = { { L"Images", L"*.png;*.jpg" }, { L"All", L"*.*" } };
    CHECK(IFileOpenDialog_SetFileTypes(od, 2, types) == S_OK);
    CHECK(IFileOpenDialog_SetFileTypes(od, 2, types) == E_UNEXPECTED);
    IShellItem *folder = NULL, *res = NULL;
    SHCreateItemFromParsingName(dir, NULL, &IID_IShellItem, (void **)&folder);
    CHECK(IFileOpenDialog_SetFolder(od, NULL) == S_OK && IFileOpenDialog_SetFolder(od, folder) == S_OK);
    CHECK(IFileOpenDialog_GetResult(od, &res) == E_UNEXPECTED && !res);
    DWORD cookie = 0;
    CHECK(IFileOpenDialog_Advise(od, &events, &cookie) == S_OK && cookie);
    CHECK(IFileOpenDialog_SetTitle(od, L"com open") == S_OK && IFileOpenDialog_SetOkButtonLabel(od, L"&Load") == S_OK);
    ok_calls = 0; refuse = 1;   /* the first answer is refused: the dialog asks again */
    CHECK(IFileOpenDialog_Show(od, NULL) == S_OK && ok_calls == 2);
    WCHAR *s = NULL;
    CHECK(IFileOpenDialog_GetResult(od, &res) == S_OK && IShellItem_GetDisplayName(res, SIGDN_FILESYSPATH, &s) == S_OK && path_is(s, L"open-f2-cImages.txt"));
    CoTaskMemFree(s); IShellItem_Release(res);
    UINT ti = 0;
    CHECK(IFileOpenDialog_GetFileTypeIndex(od, &ti) == S_OK && ti == 1 && IFileOpenDialog_GetFileTypeIndex(od, NULL) == E_INVALIDARG);
    CHECK(IFileOpenDialog_GetFileName(od, &s) == S_OK && !wcscmp(s, L"open-f2-cImages.txt"));
    CoTaskMemFree(s);
    /* several files */
    FILEOPENDIALOGOPTIONS fos = 0;
    CHECK(IFileOpenDialog_GetOptions(od, &fos) == S_OK && (fos & FOS_FILEMUSTEXIST));
    CHECK(IFileOpenDialog_SetOptions(od, fos | FOS_ALLOWMULTISELECT) == S_OK);
    IFileOpenDialog_SetTitle(od, L"multi");
    IShellItemArray *arr = NULL;
    DWORD n = 0;
    CHECK(IFileOpenDialog_Show(od, NULL) == S_OK && IFileOpenDialog_GetResults(od, &arr) == S_OK && IShellItemArray_GetCount(arr, &n) == S_OK && n == 2);
    CHECK(IShellItemArray_GetItemAt(arr, 1, &res) == S_OK && IShellItem_GetDisplayName(res, SIGDN_NORMALDISPLAY, &s) == S_OK && !wcscmp(s, L"two.txt"));
    CoTaskMemFree(s); IShellItem_Release(res);
    CHECK(IShellItemArray_GetItemAt(arr, 2, &res) == E_FAIL);
    IShellItemArray_Release(arr);
    /* a folder */
    IFileOpenDialog_SetOptions(od, FOS_PICKFOLDERS);
    IFileOpenDialog_SetTitle(od, L"folder");
    CHECK(IFileOpenDialog_Show(od, NULL) == S_OK && IFileOpenDialog_GetResult(od, &res) == S_OK && IShellItem_GetDisplayName(res, SIGDN_FILESYSPATH, &s) == S_OK && !_wcsicmp(s, dir));
    CoTaskMemFree(s); IShellItem_Release(res);
    /* cancel */
    IFileOpenDialog_SetTitle(od, L"cancel");
    CHECK(IFileOpenDialog_Show(od, NULL) == HRESULT_FROM_WIN32(ERROR_CANCELLED));
    CHECK(IFileOpenDialog_Unadvise(od, cookie) == S_OK && IFileOpenDialog_Unadvise(od, cookie) == E_INVALIDARG);
    IFileOpenDialog_Release(od);

    /* IFileSaveDialog: the default extension */
    IFileSaveDialog *sd = NULL;
    CHECK(CoCreateInstance(&CLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSaveDialog, (void **)&sd) == S_OK);
    CHECK(IFileSaveDialog_SetFolder(sd, folder) == S_OK && IFileSaveDialog_SetFileName(sd, L"out") == S_OK && IFileSaveDialog_SetDefaultExtension(sd, L"dat") == S_OK);
    CHECK(IFileSaveDialog_Show(sd, NULL) == S_OK && IFileSaveDialog_GetResult(sd, &res) == S_OK && IShellItem_GetDisplayName(res, SIGDN_FILESYSPATH, &s) == S_OK && path_is(s, L"out.dat"));
    CoTaskMemFree(s); IShellItem_Release(res);
    void *store = (void *)1;
    CHECK(IFileSaveDialog_GetProperties(sd, (IPropertyStore **)&store) == E_UNEXPECTED && store == (void *)1);
    CHECK(IFileSaveDialog_SetSaveAsItem(sd, NULL) == S_OK);
    IFileSaveDialog_Release(sd);
    IShellItem_Release(folder);
}

/* bug: lone surrogates in a title, filter name or pattern, OK label or file name reached libdbus
 * unchecked (WTF-8 from tt_w2u), which aborts the process. They arrive as U+FFFD; the chosen filter
 * is still matched by its (cleaned) name. */
static void test_bad_utf16(void)
{
    WCHAR file[MAX_PATH] = L"";
    OPENFILENAMEW o;
    init_ofn(&o, file, MAX_PATH, L"bad" L"\xD800" L"title");
    o.lpstrFilter = L"T" L"\xDC00" L"xt\0*.t" L"\xD800" L"xt\0All\0*.*\0";
    o.Flags = OFN_NOCHANGEDIR;
    CHECK(GetOpenFileNameW(&o) && path_is(file, L"open-f2-cT\xFFFDxt.txt") && o.nFilterIndex == 1);
    IFileOpenDialog *od = NULL;
    CHECK(CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&od) == S_OK && od);
    COMDLG_FILTERSPEC types[1] = { { L"Im" L"\xD83D" L"ages", L"*.p" L"\xDE00" L"ng" } };
    IShellItem *folder = NULL, *res = NULL;
    SHCreateItemFromParsingName(dir, NULL, &IID_IShellItem, (void **)&folder);
    CHECK(IFileOpenDialog_SetFileTypes(od, 1, types) == S_OK && IFileOpenDialog_SetFolder(od, folder) == S_OK);
    CHECK(IFileOpenDialog_SetTitle(od, L"\xDBFF") == S_OK && IFileOpenDialog_SetOkButtonLabel(od, L"&L" L"\xDC01" L"oad") == S_OK);
    WCHAR *s = NULL;
    CHECK(IFileOpenDialog_Show(od, NULL) == S_OK && IFileOpenDialog_GetResult(od, &res) == S_OK && IShellItem_GetDisplayName(res, SIGDN_FILESYSPATH, &s) == S_OK && path_is(s, L"open-f1-cIm\xFFFD" L"ages.txt"));
    CoTaskMemFree(s); if (res) IShellItem_Release(res);
    IFileOpenDialog_Release(od);
    IFileSaveDialog *sd = NULL;
    CHECK(CoCreateInstance(&CLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSaveDialog, (void **)&sd) == S_OK);
    res = NULL;
    CHECK(IFileSaveDialog_SetFolder(sd, folder) == S_OK && IFileSaveDialog_SetFileName(sd, L"o" L"\xD800" L"ut.dat") == S_OK);
    CHECK(IFileSaveDialog_Show(sd, NULL) == S_OK && IFileSaveDialog_GetResult(sd, &res) == S_OK && IShellItem_GetDisplayName(res, SIGDN_FILESYSPATH, &s) == S_OK && path_is(s, L"o\xFFFDut.dat"));
    CoTaskMemFree(s); if (res) IShellItem_Release(res);
    IFileSaveDialog_Release(sd);
    IShellItem_Release(folder);
}

static void test_no_portal(void)
{
    WCHAR file[MAX_PATH] = L"";
    OPENFILENAMEW o;
    init_ofn(&o, file, MAX_PATH, L"Pick one");
    CHECK(!GetOpenFileNameW(&o) && CommDlgExtendedError() == CDERR_DIALOGFAILURE);
    CHECK(!GetSaveFileNameW(&o) && CommDlgExtendedError() == CDERR_DIALOGFAILURE);
    BROWSEINFOW bi = { 0 };
    CHECK(SHBrowseForFolderW(&bi) == NULL);
    IFileOpenDialog *od = NULL;
    CHECK(CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&od) == S_OK);
    CHECK(IFileOpenDialog_Show(od, NULL) == E_FAIL);
    IFileOpenDialog_Release(od);
}

int main(int argc, char **argv)
{
    CoInitialize(NULL);
    GetCurrentDirectoryW(MAX_PATH, cwd0);
    CreateDirectoryW(L"fdtest", NULL);
    GetFullPathNameW(L"fdtest", MAX_PATH, dir, NULL);
    WideCharToMultiByte(CP_ACP, 0, dir, -1, dira, MAX_PATH, NULL, NULL);
    if (argc > 1 && !strcmp(argv[1], "noportal")) {
        test_no_portal();
        if (!fails) printf("FILEDLG NOPORTAL OK\n");
        return fails;
    }
    test_open();
    test_save();
    test_pidls_items();
    test_com_dialogs();
    test_bad_utf16();
    if (!fails) printf("FILEDLG OK\n");
    return fails;
}
