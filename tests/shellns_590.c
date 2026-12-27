/* shell32's namespace: item ID lists in Windows' formats, virtual folders, IShellFolder, IShellLinkDataList (topic 590) */
#define _WIN32_IE 0x0A00
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include <shlwapi.h>
#include <knownfolders.h>
#include <stdio.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static WCHAR path[MAX_PATH];

static void lists(void)
{
    LPITEMIDLIST p = ILCreateFromPathW(L"C:\\windows\\system32"), q;
    CHECK(p != NULL, "ILCreateFromPath");
    if (!p) return;
    CHECK(p->mkid.cb == 20 && p->mkid.abID[0] == 0x1F, "starts at My Computer: %u %02x", p->mkid.cb, p->mkid.abID[0]);
    CHECK((ILGetNext(p)->mkid.abID[0] & 0x70) == 0x20, "then the drive");
    CHECK(SHGetPathFromIDListW(p, path) && !lstrcmpiW(path, L"C:\\windows\\system32"), "path %ls", path);
    q = ILCreateFromPathW(L"C:\\windows");
    CHECK(ILIsParent(q, p, TRUE) && !ILIsParent(p, q, FALSE), "ILIsParent");
    CHECK(ILFindChild(q, p) == ILFindLastID(p), "ILFindChild");
    CHECK(ILRemoveLastID(p) && ILIsEqual(p, q), "removing the last id leads to the parent");
    ILFree(p); ILFree(q);

    /* hostile lists: no path, no crash */
    static const BYTE cut[] = { 40, 0, 0x32, 0, 1, 2, 0, 0 };
    BYTE *pages = VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_NOACCESS);
    VirtualAlloc(pages, 0x1000, MEM_COMMIT, PAGE_READWRITE);
    memcpy(pages + 0x1000 - sizeof cut, cut, sizeof cut);
    CHECK(!SHGetPathFromIDListW((LPCITEMIDLIST)(pages + 0x1000 - sizeof cut), path), "an item shorter than it claims: %ls", path);
    VirtualFree(pages, 0, MEM_RELEASE);
    BYTE bad[128] = { 0 };
    p = ILCreateFromPathW(L"C:\\windows\\win.ini");
    if (!p) p = ILCreateFromPathW(L"C:\\windows\\system32");
    UINT n = ILGetSize(p);
    /* a file entry whose (ANSI) name walks out of its folder */
    static const BYTE up[] = { 20, 0, 0x32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, '.', '.', '\\', 'x', 0, 0, 0, 0 };
    LPITEMIDLIST dir = ILCreateFromPathW(L"C:\\windows");
    LPITEMIDLIST out = ILCombine(dir, (LPCITEMIDLIST)up);
    CHECK(out && !SHGetPathFromIDListW(out, path), "a name with a backslash is no component: %ls", path);
    ILFree(out); ILFree(dir);
    /* every byte of a real list changed: must not crash */
    if (p && n <= sizeof bad * 4) {
        BYTE *c = malloc(n);
        for (UINT i = 0; i < n; i++) {
            memcpy(c, p, n);
            c[i] ^= 0xFF;
            c[n - 2] = c[n - 1] = 0;
            if (ILGetSize((LPCITEMIDLIST)c)) SHGetPathFromIDListW((LPCITEMIDLIST)c, path);
        }
        free(c);
    }
    ILFree(p);
}

static void virtual_folders(void)
{
    LPITEMIDLIST p = NULL, q = NULL;
    WCHAR *name = NULL;
    CHECK(SHGetKnownFolderIDList(&FOLDERID_ComputerFolder, 0, NULL, &p) == S_OK && p && p->mkid.cb == 20, "This PC's list");
    CHECK(!SHGetPathFromIDListW(p, path), "This PC has no path");
    CHECK(SHGetNameFromIDList(p, SIGDN_DESKTOPABSOLUTEPARSING, &name) == S_OK && name &&
          !lstrcmpiW(name, L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}"), "parsing name %ls", name ? name : L"(null)");
    CoTaskMemFree(name); name = NULL;
    CHECK(SHGetNameFromIDList(p, SIGDN_FILESYSPATH, &name) == E_INVALIDARG && !name, "no file system path");
    CHECK(SHParseDisplayName(L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}", NULL, &q, 0, NULL) == S_OK && ILIsEqual(p, q), "parsed back");
    ILFree(q); q = NULL;
    IShellFolder *f = NULL;
    CHECK(SHBindToObject(NULL, p, NULL, &IID_IShellFolder, (void **)&f) == S_OK && f, "bind This PC");
    if (f) {
        IEnumIDList *e = NULL;
        BOOL c = FALSE;
        LPITEMIDLIST it;
        CHECK(IShellFolder_EnumObjects(f, NULL, SHCONTF_FOLDERS, &e) == S_OK, "drives");
        while (e && IEnumIDList_Next(e, 1, &it, NULL) == S_OK) {
            STRRET s;
            if (IShellFolder_GetDisplayNameOf(f, it, SHGDN_FORPARSING, &s) == S_OK && StrRetToBufW(&s, it, path, MAX_PATH) == S_OK)
                c |= !lstrcmpiW(path, L"C:\\");
            ILFree(it);
        }
        CHECK(c, "C: is among them");
        if (e) IEnumIDList_Release(e);
        IShellFolder_Release(f);
    }
    ILFree(p);
    CHECK(SHGetFolderLocation(NULL, CSIDL_BITBUCKET, NULL, 0, &p) == S_OK && p && p->mkid.cb == 20, "the recycle bin's list");
    ILFree(p);
    WCHAR docs[MAX_PATH];
    SHGetFolderPathW(NULL, CSIDL_PERSONAL, NULL, 0, docs);
    CHECK(SHGetFolderLocation(NULL, CSIDL_PERSONAL, NULL, 0, &p) == S_OK && SHGetPathFromIDListW(p, path) && !lstrcmpiW(path, docs), "Documents: %ls", path);
    ILFree(p);
    /* names the desktop does not parse */
    CHECK(SHParseDisplayName(L"c:fake", NULL, &p, 0, NULL) == E_INVALIDARG && !p, "c:fake");
    CHECK(SHParseDisplayName(L"c:\\windows\\..", NULL, &p, 0, NULL) == E_INVALIDARG, "..");
    CHECK(SHParseDisplayName(L"c:\\no such file", NULL, &p, 0, NULL) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "missing file");
    CHECK(SHParseDisplayName(NULL, NULL, &p, 0, NULL) == E_INVALIDARG, "NULL name");
    CHECK(SHParseDisplayName(L"shell:AppData", NULL, &p, 0, NULL) == S_OK, "shell:AppData");
    ILFree(p);
}

static void folder(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], a[MAX_PATH], b[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    GetLongPathNameW(tmp, tmp, MAX_PATH);
    wsprintfW(dir, L"%lsns590", tmp);
    CreateDirectoryW(dir, NULL);
    wsprintfW(a, L"%ls\\One \x00e9\x4e2d.txt", dir);
    wsprintfW(b, L"%ls\\two.txt", dir);
    DeleteFileW(b);
    CloseHandle(CreateFileW(a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    LPITEMIDLIST d = ILCreateFromPathW(dir), it = NULL, renamed = NULL;
    IShellFolder *f = NULL;
    CHECK(SHBindToObject(NULL, d, NULL, &IID_IShellFolder, (void **)&f) == S_OK && f, "bind");
    if (!f) return;
    ULONG attrs = SFGAO_FOLDER | SFGAO_STREAM | SFGAO_FILESYSTEM;
    CHECK(IShellFolder_ParseDisplayName(f, NULL, NULL, wcsrchr(a, '\\') + 1, NULL, &it, &attrs) == S_OK && it, "parse a child");
    CHECK((attrs & (SFGAO_FOLDER | SFGAO_STREAM | SFGAO_FILESYSTEM)) == (SFGAO_STREAM | SFGAO_FILESYSTEM), "attributes %lx", attrs);
    CHECK(it && ILGetNext(it)->mkid.cb == 0, "one item");
    CHECK(IShellFolder_CompareIDs(f, 0, it, it) == 0, "equal to itself");
    CHECK(IShellFolder_ParseDisplayName(f, NULL, NULL, (WCHAR *)L"none", NULL, &renamed, NULL) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "missing");
    CHECK(IShellFolder_SetNameOf(f, NULL, it, L"a:b", SHGDN_NORMAL, NULL) == HRESULT_FROM_WIN32(ERROR_CANCELLED), "a bad name");
    CHECK(IShellFolder_SetNameOf(f, NULL, it, L"two.txt", SHGDN_NORMAL, &renamed) == S_OK && renamed, "SetNameOf");
    CHECK(GetFileAttributesW(a) == INVALID_FILE_ATTRIBUTES && GetFileAttributesW(b) != INVALID_FILE_ATTRIBUTES, "renamed on disk");
    STRRET s;
    CHECK(IShellFolder_GetDisplayNameOf(f, renamed, SHGDN_INFOLDER | SHGDN_FORPARSING, &s) == S_OK &&
          StrRetToBufW(&s, renamed, path, MAX_PATH) == S_OK && !lstrcmpW(path, L"two.txt"), "new name %ls", path);
    ULONG zero = 0;
    CHECK(IShellFolder_GetAttributesOf(f, 1, (LPCITEMIDLIST *)&renamed, &zero) == S_OK && !zero, "nothing asked, nothing answered: %lx", zero);
    CHECK(IShellFolder_GetAttributesOf(f, 1, NULL, &zero) == E_INVALIDARG, "no items");
    /* the items' data object keeps what is set on it */
    IDataObject *data = NULL;
    CHECK(IShellFolder_GetUIObjectOf(f, NULL, 1, (LPCITEMIDLIST *)&renamed, &IID_IDataObject, NULL, (void **)&data) == S_OK && data, "data object");
    if (data) {
        FORMATETC fmt = { RegisterClipboardFormatW(L"titania590"), NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        STGMEDIUM med = { TYMED_HGLOBAL }, got;
        CHECK(IDataObject_QueryGetData(data, &fmt) == S_FALSE && IDataObject_GetData(data, &fmt, &got) == DV_E_FORMATETC, "not set");
        med.hGlobal = GlobalAlloc(GMEM_MOVEABLE, 4);
        *(DWORD *)GlobalLock(med.hGlobal) = 590;
        GlobalUnlock(med.hGlobal);
        CHECK(IDataObject_SetData(data, &fmt, &med, FALSE) == E_NOTIMPL, "SetData without giving it away");
        CHECK(IDataObject_SetData(data, &fmt, &med, TRUE) == S_OK, "SetData");
        CHECK(IDataObject_GetData(data, &fmt, &got) == S_OK && *(DWORD *)GlobalLock(got.hGlobal) == 590, "GetData");
        ReleaseStgMedium(&got);
        IDataObject_Release(data);
    }
    /* an item's parent and file name round trip */
    LPITEMIDLIST full = ILCombine(d, renamed);
    IShellItem *item = NULL, *up = NULL;
    WCHAR *n = NULL;
    CHECK(SHCreateItemFromIDList(full, &IID_IShellItem, (void **)&item) == S_OK, "item");
    if (item) {
        CHECK(IShellItem_GetDisplayName(item, SIGDN_FILESYSPATH, &n) == S_OK && !lstrcmpiW(n, b), "item path %ls", n);
        CoTaskMemFree(n); n = NULL;
        CHECK(IShellItem_GetParent(item, &up) == S_OK, "parent");
        if (up) {
            CHECK(IShellItem_GetDisplayName(up, SIGDN_FILESYSPATH, &n) == S_OK && !lstrcmpiW(n, dir), "parent path %ls", n);
            CoTaskMemFree(n);
            IShellItem_Release(up);
        }
        LPITEMIDLIST again = NULL;
        CHECK(SHGetIDListFromObject((IUnknown *)item, &again) == S_OK && ILIsEqual(again, full), "the item's list");
        ILFree(again);
        IShellItem_Release(item);
    }
    IShellFolder_Release(f);
    ILFree(full); ILFree(it); ILFree(renamed); ILFree(d);
    DeleteFileW(b);
    RemoveDirectoryW(dir);
}

static void link_data(void)
{
    IShellLinkW *sl = NULL;
    IShellLinkDataList *dl = NULL;
    DWORD flags = 99;
    void *block = (void *)1;
    CHECK(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl) == S_OK, "ShellLink");
    CHECK(IShellLinkW_QueryInterface(sl, &IID_IShellLinkDataList, (void **)&dl) == S_OK && dl, "IShellLinkDataList");
    if (!dl) return;
    CHECK(IShellLinkDataList_GetFlags(dl, &flags) == S_OK && !flags, "flags %lx", flags);
    CHECK(IShellLinkDataList_CopyDataBlock(dl, 0xA0000006, &block) == E_FAIL && !block, "no block");
    struct { DWORD cb, sig; char data[8]; } mine = { 16, 0xA0000099, "titania" };
    CHECK(IShellLinkDataList_AddDataBlock(dl, &mine) == S_OK, "add");
    CHECK(IShellLinkDataList_CopyDataBlock(dl, mine.sig, &block) == S_OK && block && !memcmp(block, &mine, sizeof mine), "copy");
    LocalFree(block);
    CHECK(IShellLinkDataList_RemoveDataBlock(dl, mine.sig) == S_OK && IShellLinkDataList_CopyDataBlock(dl, mine.sig, &block) == E_FAIL, "remove");
    mine.cb = 4;
    CHECK(FAILED(IShellLinkDataList_AddDataBlock(dl, &mine)), "a block shorter than its header");
    CHECK(IShellLinkW_SetPath(sl, L"::{9db1186e-40df-11d1-aa8c-00c04fb67863}:descriptor::") == S_OK, "an advertised target");
    CHECK(IShellLinkDataList_GetFlags(dl, &flags) == S_OK && flags == SLDF_HAS_DARWINID, "flags %lx", flags);
    CHECK(IShellLinkDataList_CopyDataBlock(dl, EXP_DARWIN_ID_SIG, &block) == S_OK &&
          !lstrcmpW(((EXP_DARWIN_LINK *)block)->szwDarwinID, L"descriptor"), "its descriptor");
    LocalFree(block);
    IShellLinkDataList_Release(dl);
    IShellLinkW_Release(sl);
}

static void icons(void)
{
    SHSTOCKICONINFO si = { sizeof si };
    CHECK(SHGetStockIconInfo(SIID_SHIELD, SHGSI_ICON, &si) == S_OK && si.hIcon, "the shield");
    if (si.hIcon) CHECK(DestroyIcon(si.hIcon), "it is the caller's");
    CHECK(SHGetStockIconInfo(SIID_FOLDER, SHGSI_ICONLOCATION, &si) == S_OK && !si.hIcon && si.iSysImageIndex == -1, "location only");
    CHECK(SHGetStockIconInfo(-1, 0, &si) == E_INVALIDARG && SHGetStockIconInfo(999, 0, &si) == E_INVALIDARG, "ids out of range");
    si.cbSize--;
    CHECK(SHGetStockIconInfo(SIID_FOLDER, 0, &si) == E_INVALIDARG && SHGetStockIconInfo(SIID_FOLDER, 0, NULL) == E_INVALIDARG, "the size");
}

/* ---- the review of part 1 */

static WCHAR dir[MAX_PATH];   /* a directory of our own */
static WCHAR *in_dir(const WCHAR *name)
{
    static WCHAR p[4][MAX_PATH];
    static int i;
    WCHAR *r = p[i++ & 3];
    wsprintfW(r, L"%ls\\%ls", dir, name);
    return r;
}
static void make_file(const WCHAR *p) { CloseHandle(CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL)); }
static BOOL there(const WCHAR *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }
static IShellFolder *folder_at(const WCHAR *p)
{
    LPITEMIDLIST l = ILCreateFromPathW(p);
    IShellFolder *f = NULL;
    SHBindToObject(NULL, l, NULL, &IID_IShellFolder, (void **)&f);
    ILFree(l);
    CHECK(f != NULL, "bind %ls", p);
    return f;
}
static LPITEMIDLIST child_of(IShellFolder *f, const WCHAR *name)
{
    LPITEMIDLIST l = NULL;
    HRESULT hr = IShellFolder_ParseDisplayName(f, NULL, NULL, (WCHAR *)name, NULL, &l, NULL);
    CHECK(hr == S_OK && l, "parse %ls: %lx", name, hr);
    return l;
}

static void foreign_lists(void)
{
    /* My Computer in an item longer than ours: a name parsed below it is a whole list */
    BYTE big[34] = { 32, 0, 0x1F, 0x50, 0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0, 0x2B, 0x30, 0x30, 0x9D };
    BYTE control[22] = { 20, 0, 0x1F, 0x50, 0x20, 0x20, 0xEC, 0x21, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xDD, 0x08, 0, 0x2B, 0x30, 0x30, 0x9D };
    IShellFolder *f = NULL;
    LPITEMIDLIST l = NULL, abs, p = ILCreateFromPathW(L"C:\\windows"), drive;
    CHECK(SHBindToObject(NULL, (LPCITEMIDLIST)big, NULL, &IID_IShellFolder, (void **)&f) == S_OK && f, "a long My Computer item");
    if (f) {
        CHECK(IShellFolder_ParseDisplayName(f, NULL, NULL, (WCHAR *)L"C:\\windows", NULL, &l, NULL) == S_OK && l, "parse below it");
        if (l) {
            CHECK(l->mkid.cb == ILGetNext(p)->mkid.cb && ILGetSize(l) == ILGetSize(p) - 20, "its size %u", ILGetSize(l));
            abs = ILCombine((LPCITEMIDLIST)big, l);
            CHECK(SHGetPathFromIDListW(abs, path) && !lstrcmpiW(path, L"C:\\windows"), "its path %ls", path);
            ILFree(abs); ILFree(l);
        }
        IShellFolder_Release(f);
    }
    f = NULL;
    CHECK(SHBindToObject(NULL, (LPCITEMIDLIST)control, NULL, &IID_IShellFolder, (void **)&f) == S_OK && f, "the Control Panel on the desktop");
    if (f) {
        l = NULL;
        CHECK(IShellFolder_ParseDisplayName(f, NULL, NULL, (WCHAR *)L"::{2227A280-3AEA-1069-A2DE-08002B30309D}", NULL, &l, NULL) == S_OK && l, "Printers");
        CHECK(l && ILGetSize(l) == l->mkid.cb + 2u, "one item: %u", ILGetSize(l));
        ILFree(l);
        IShellFolder_Release(f);
    }
    /* a drive is not inside a folder */
    drive = ILCloneFirst(ILGetNext(p));
    abs = ILCombine(p, drive);
    CHECK(abs && !SHGetPathFromIDListW(abs, path), "a drive below a folder: %ls", path);
    ILFree(abs); ILFree(drive); ILFree(p);
    p = SHSimpleIDListFromPath(L"\\\\?\\UNC\\server\\share\\x");
    CHECK(p && SHGetPathFromIDListW(p, path) && !lstrcmpiW(path, L"\\\\server\\share\\x"), "a share: %ls", path);
    ILFree(p);
    /* a list that ends where its memory ends */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    BYTE *page = VirtualAlloc(NULL, si.dwPageSize * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old;
    VirtualProtect(page + si.dwPageSize, si.dwPageSize, PAGE_NOACCESS, &old);
    memcpy(page + si.dwPageSize - 22, control, 22);
    CHECK(ILGetSize((LPCITEMIDLIST)(page + si.dwPageSize - 22)) == 22, "up to the last byte");
    CHECK(ILGetSize((LPCITEMIDLIST)(page + si.dwPageSize - 20)) == 0 && !ILClone((LPCITEMIDLIST)(page + si.dwPageSize - 1)), "past it");
    CHECK(ILGetSize((LPCITEMIDLIST)16) == 0, "no memory");
    VirtualFree(page, 0, MEM_RELEASE);
}

static ULONG WINAPI fsb_ref(IFileSystemBindData *f) { return 2; }
static HRESULT WINAPI fsb_qi(IFileSystemBindData *f, REFIID iid, void **out)
{
    *out = IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IFileSystemBindData) ? f : NULL;
    return *out ? S_OK : E_NOINTERFACE;
}
static HRESULT WINAPI fsb_set(IFileSystemBindData *f, const WIN32_FIND_DATAW *d) { return E_NOTIMPL; }
static HRESULT WINAPI fsb_get(IFileSystemBindData *f, WIN32_FIND_DATAW *d) { return E_NOTIMPL; }

static void parsing(void)
{
    static const struct { const WCHAR *name; HRESULT hr, hr_pc; const WCHAR *path; } t[] = {
        { L"C:", S_OK, S_OK, L"C:\\" },
        { L"c:fake", E_INVALIDARG, E_INVALIDARG },
        { L"C:/windows", E_INVALIDARG, E_INVALIDARG },
        { L"windows", HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), E_INVALIDARG },
        { L"::{11111111-2222-3333-4444-555555555555}", HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) },
        { L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}\\C:\\windows", S_OK, S_OK, L"C:\\windows" },
        { L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}\\C:\\windows\\..", E_INVALIDARG, E_INVALIDARG },
    };
    IShellFolder *desk, *pc = NULL;
    LPITEMIDLIST l, pcl = NULL;
    CHECK(SHGetDesktopFolder(&desk) == S_OK, "desktop");
    SHGetKnownFolderIDList(&FOLDERID_ComputerFolder, 0, NULL, &pcl);
    SHBindToObject(NULL, pcl, NULL, &IID_IShellFolder, (void **)&pc);
    if (!pc) { CHECK(0, "This PC"); return; }
    for (int i = 0; i < sizeof t / sizeof *t; i++) {
        l = NULL;
        HRESULT hr = SHParseDisplayName(t[i].name, NULL, &l, 0, NULL);
        CHECK(hr == t[i].hr, "%ls: %lx", t[i].name, hr);
        CHECK(!t[i].path || (SHGetPathFromIDListW(l, path) && !lstrcmpiW(path, t[i].path)), "%ls: %ls", t[i].name, path);
        ILFree(l); l = NULL;
        if (t[i].name[0] == ':' && !t[i].hr) continue;   /* This PC below itself */
        hr = IShellFolder_ParseDisplayName(pc, NULL, NULL, (WCHAR *)t[i].name, NULL, &l, NULL);
        CHECK(FAILED(t[i].hr_pc) ? FAILED(hr) : hr == S_OK, "This PC, %ls: %lx", t[i].name, hr);
        ILFree(l);
    }
    l = NULL;
    CHECK(IShellFolder_ParseDisplayName(pc, NULL, NULL, (WCHAR *)L"\\\\?\\C:\\", NULL, &l, NULL) == E_INVALIDARG && !l, "a device path in This PC");
    /* URLs have lists too, but no paths */
    WCHAR *n = NULL;
    CHECK(SHParseDisplayName(L"http://example.invalid/a b", NULL, &l, 0, NULL) == S_OK && l && !SHGetPathFromIDListW(l, path), "a URL");
    CHECK(SHGetNameFromIDList(l, SIGDN_URL, &n) == S_OK && !lstrcmpW(n, L"http://example.invalid/a b"), "its name %ls", n);
    CoTaskMemFree(n); ILFree(l); l = NULL;
    CHECK(SHParseDisplayName(L"xx:", NULL, &l, 0, NULL) == S_OK, "xx:");
    ILFree(l); l = NULL;
    /* a folder's own names */
    IShellFolder *f = folder_at(dir);
    CHECK(IShellFolder_ParseDisplayName(f, NULL, NULL, (WCHAR *)L"a\\..\\b", NULL, &l, NULL) == E_INVALIDARG && !l, "a\\..\\b");
    CHECK(IShellFolder_ParseDisplayName(f, NULL, NULL, (WCHAR *)L"a/b", NULL, &l, NULL) == E_INVALIDARG && !l, "a/b");
    /* what a bind context with the file's data says exists */
    static IFileSystemBindDataVtbl vtbl = { fsb_qi, fsb_ref, fsb_ref, fsb_set, fsb_get };
    IFileSystemBindData fsb = { &vtbl };
    IBindCtx *bc = NULL;
    CreateBindCtx(0, &bc);
    IBindCtx_RegisterObjectParam(bc, (WCHAR *)L"File System Bind Data", (IUnknown *)&fsb);
    CHECK(SHParseDisplayName(L"C:\\no590\\x.txt", bc, &l, 0, NULL) == S_OK && SHGetPathFromIDListW(l, path) &&
          !lstrcmpiW(path, L"C:\\no590\\x.txt"), "GetFindData fails");
    ILFree(l);
    IBindCtx_Release(bc);
    /* files are no folders */
    make_file(in_dir(L"file.txt"));
    IUnknown *u = (IUnknown *)1;
    l = child_of(f, L"file.txt");
    CHECK(IShellFolder_BindToObject(f, l, NULL, &IID_IShellFolder, (void **)&u) == E_FAIL && !u, "a file as a folder");
    CHECK(IShellFolder_BindToObject(f, l, NULL, &IID_IUnknown, (void **)&u) == E_NOTIMPL && !u, "as IUnknown");
    /* the 8.3 name keeps its case */
    CHECK(!strcmp((char *)l->mkid.abID + 12, "file.txt"), "short name %s", (char *)l->mkid.abID + 12);
    ILFree(l);
    /* a part of what was asked for */
    IEnumIDList *e = NULL;
    LPITEMIDLIST many[10] = { 0 };
    ULONG got = 0;
    CHECK(IShellFolder_EnumObjects(f, NULL, SHCONTF_NONFOLDERS, &e) == S_OK, "EnumObjects");
    CHECK(IEnumIDList_Next(e, 10, many, &got) == S_OK && got == 1, "one of ten: %lu", got);
    CHECK(IEnumIDList_Next(e, 10, many + 1, &got) == S_FALSE && !got, "none of ten");
    ILFree(many[0]);
    IEnumIDList_Release(e);
    DeleteFileW(in_dir(L"file.txt"));
    /* a folder that is gone */
    CreateDirectoryW(in_dir(L"gone"), NULL);
    IShellFolder *gone = folder_at(in_dir(L"gone"));
    RemoveDirectoryW(in_dir(L"gone"));
    CHECK(FAILED(IShellFolder_EnumObjects(gone, NULL, SHCONTF_NONFOLDERS, &e)), "its files");
    IShellFolder_Release(gone);
    IShellFolder_Release(f); IShellFolder_Release(pc); IShellFolder_Release(desk);
    ILFree(pcl);
    CHECK(SHGetItemFromObject(NULL, &IID_IShellItem, (void **)&u) == E_NOINTERFACE, "SHGetItemFromObject(NULL)");
}

static void renames(void)
{
    /* items that stand for a folder of the user's data are not that folder's name */
    static const WCHAR *const names[] = { L"::{450D8FBA-AD25-11D0-98A8-0800361B1103}",
        L"::{59031A47-3F72-44A7-89C5-5595FE6B30EE}", L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}" };
    IShellFolder *desk, *f;
    SHGetDesktopFolder(&desk);
    for (int i = 0; i < 3; i++) {
        LPITEMIDLIST l = NULL;
        WCHAR before[MAX_PATH] = { 0 };
        if (IShellFolder_ParseDisplayName(desk, NULL, NULL, (WCHAR *)names[i], NULL, &l, NULL) != S_OK) continue;
        SHGetPathFromIDListW(l, before);
        CHECK(IShellFolder_SetNameOf(desk, NULL, l, L"renamed590", SHGDN_NORMAL, NULL) == E_FAIL, "%ls renamed", names[i]);
        CHECK(!before[0] || there(before), "%ls is gone", before);
        ULONG a = SFGAO_CANRENAME | SFGAO_CANDELETE | SFGAO_CANMOVE;
        if (before[0]) CHECK(IShellFolder_GetAttributesOf(desk, 1, (LPCITEMIDLIST *)&l, &a) == S_OK && !(a & (SFGAO_CANDELETE | SFGAO_CANMOVE)), "%ls: %lx", before, a);
        ILFree(l);
    }
    f = folder_at(dir);
    make_file(in_dir(L"a.txt"));
    LPITEMIDLIST l = child_of(f, L"a.txt");
    CHECK(IShellFolder_SetNameOf(f, NULL, l, L"b\x01.txt", SHGDN_NORMAL, NULL) == HRESULT_FROM_WIN32(ERROR_CANCELLED) && there(in_dir(L"a.txt")), "a control character");
    ILFree(l);
    DeleteFileW(in_dir(L"a.txt"));
    IShellFolder_Release(f); IShellFolder_Release(desk);
}

static void file_info(void)
{
    SHFILEINFOW fi;
    LPITEMIDLIST l = NULL;
    SHGetKnownFolderIDList(&FOLDERID_ComputerFolder, 0, NULL, &l);
    memset(&fi, 0, sizeof fi);
    CHECK(SHGetFileInfoW((WCHAR *)l, 0, &fi, sizeof fi, SHGFI_PIDL | SHGFI_DISPLAYNAME | SHGFI_TYPENAME | SHGFI_ATTRIBUTES | SHGFI_ICON) == 1, "This PC");
    CHECK(!lstrcmpW(fi.szDisplayName, L"This PC") && !lstrcmpW(fi.szTypeName, L"System Folder") && fi.hIcon, "%ls, %ls", fi.szDisplayName, fi.szTypeName);
    CHECK((fi.dwAttributes & SFGAO_FOLDER) && !(fi.dwAttributes & SFGAO_FILESYSTEM), "attributes %lx", fi.dwAttributes);
    DestroyIcon(fi.hIcon);
    CHECK(SHGetFileInfoW((WCHAR *)l, 0, &fi, sizeof fi, SHGFI_PIDL | SHGFI_SYSICONINDEX) > 1, "its image list");
    IShellFolder *desk;
    WIN32_FIND_DATAW fd;
    SHGetDesktopFolder(&desk);
    CHECK(SHGetDataFromIDListW(desk, l, SHGDFIL_FINDDATA, &fd, sizeof fd) == E_INVALIDARG, "find data of This PC");
    IShellFolder_Release(desk);
    ILFree(l);
    l = SHSimpleIDListFromPath(L"C:\\no590\\missing.txt");
    memset(&fi, 0, sizeof fi);
    CHECK(SHGetFileInfoW((WCHAR *)l, 0, &fi, sizeof fi, SHGFI_PIDL | SHGFI_DISPLAYNAME | SHGFI_ATTRIBUTES) == 1 &&
          !wcsncmp(fi.szDisplayName, L"missing", 7) && !(fi.dwAttributes & SFGAO_FOLDER), "a missing file: %ls %lx", fi.szDisplayName, fi.dwAttributes);
    ILFree(l);
    CHECK(!SHGetFileInfoW(L"C:\\no590\\missing.txt", 0, &fi, sizeof fi, SHGFI_DISPLAYNAME), "by its path");
    /* the same attributes by path and by list */
    for (int i = 0; i < 2; i++) {
        SHFILEINFOW a = { 0 }, b = { 0 };
        const WCHAR *p = i ? dir : L"C:\\";
        l = ILCreateFromPathW(p);
        SHGetFileInfoW(p, 0, &a, sizeof a, SHGFI_ATTRIBUTES);
        SHGetFileInfoW((WCHAR *)l, 0, &b, sizeof b, SHGFI_ATTRIBUTES | SHGFI_PIDL);
        CHECK(a.dwAttributes == b.dwAttributes && (a.dwAttributes & SFGAO_FOLDER), "%ls: %lx, %lx", p, a.dwAttributes, b.dwAttributes);
        ILFree(l);
    }
    /* the shield for a button */
    for (int i = 0; i < 2; i++) {
        SHSTOCKICONINFO si = { sizeof si };
        ICONINFO ii = { 0 };
        BITMAP bm = { 0 };
        CHECK(SHGetStockIconInfo(SIID_SHIELD, SHGSI_ICON | (i ? SHGSI_SMALLICON : 0), &si) == S_OK && GetIconInfo(si.hIcon, &ii), "the shield");
        CHECK(GetObjectW(ii.hbmColor, sizeof bm, &bm) && bm.bmWidth == GetSystemMetrics(i ? SM_CXSMICON : SM_CXICON), "shield %d: %ld", i, bm.bmWidth);
        DeleteObject(ii.hbmMask); DeleteObject(ii.hbmColor); DestroyIcon(si.hIcon);
    }
    /* the system's icons have pictures, each its own */
    DWORD sums[7];
    for (int i = 0; i < 7; i++) {
        HICON h = LoadIconW(NULL, MAKEINTRESOURCEW(32512 + i));
        BITMAPINFO bi = { { sizeof bi.bmiHeader, 32, -32, 1, 32 } };
        DWORD *px;
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP b = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
        HGDIOBJ old = SelectObject(dc, b);
        CHECK(h && h == LoadIconW(NULL, MAKEINTRESOURCEW(32512 + i)) && DrawIconEx(dc, 0, 0, h, 32, 32, 0, NULL, DI_NORMAL), "icon %d", i);
        GdiFlush();
        sums[i] = 0;
        int n = 0;
        for (int k = 0; k < 32 * 32; k++) { sums[i] = sums[i] * 31 + (px[k] & 0xFFFFFF); n += (px[k] & 0xFFFFFF) != 0; }
        CHECK(n > 300, "icon %d: %d pixels", i, n);
        for (int k = 0; k < i; k++) CHECK(sums[k] != sums[i] || i == 5, "icons %d and %d", k, i);
        SelectObject(dc, old); DeleteObject(b); DeleteDC(dc);
        CHECK(DestroyIcon(h), "a shared icon");
    }
    ICONINFOEXW ix = { sizeof ix };
    CHECK(GetIconInfoExW(LoadIconW(NULL, MAKEINTRESOURCEW(32515)), &ix) && ix.fIcon && ix.wResID == 32515 && GetModuleHandleW(ix.szModName) == GetModuleHandleW(L"user32.dll"), "warning: %d %d %ls", ix.fIcon, ix.wResID, ix.szModName);
    DeleteObject(ix.hbmMask); DeleteObject(ix.hbmColor);
    SHSTOCKICONINFO w = { sizeof w }, e = { sizeof e };
    SHGetStockIconInfo(SIID_WARNING, SHGSI_SYSICONINDEX, &w);
    SHGetStockIconInfo(SIID_ERROR, SHGSI_SYSICONINDEX, &e);
    CHECK(w.iSysImageIndex >= 0 && e.iSysImageIndex >= 0 && w.iSysImageIndex != e.iSysImageIndex, "system indices %d %d", w.iSysImageIndex, e.iSysImageIndex);
}

static HRESULT verb(IContextMenu *m, const char *v)
{
    CMINVOKECOMMANDINFO ci = { sizeof ci };
    ci.lpVerb = v;
    return IContextMenu_InvokeCommand(m, &ci);
}
static IContextMenu *menu_of(IShellFolder *f, const WCHAR *name)
{
    LPITEMIDLIST l = child_of(f, name);
    IContextMenu *m = NULL;
    CHECK(IShellFolder_GetUIObjectOf(f, NULL, 1, (LPCITEMIDLIST *)&l, &IID_IContextMenu, NULL, (void **)&m) == S_OK && m, "menu of %ls", name);
    ILFree(l);
    return m;
}
static HRESULT CALLBACK folder_menu_cb(IShellFolder *f, HWND h, IDataObject *d, UINT msg, WPARAM w, LPARAM l)
{
    if (msg == DFM_MERGECONTEXTMENU) {
        QCMINFO *q = (QCMINFO *)l;
        CHECK(d && q, "data object %p, QCMINFO %p", d, q);
        InsertMenuW(q->hmenu, q->indexMenu++, MF_BYPOSITION, q->idCmdFirst++, L"Mine");
        return S_OK;
    }
    if (msg == DFM_INVOKECOMMAND) return w == 0 ? 0x590 : w == (WPARAM)-5 /* DFM_CMD_PROPERTIES; mingw has a UINT */ ? 0x591 : S_FALSE;
    return E_NOTIMPL;
}
/* files with names Windows does not have come from the host: they are no items, and nothing beside or above them goes */
static BOOL private_dir(void)
{
    WCHAR env[MAX_PATH], tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    GetLongPathNameW(tmp, tmp, MAX_PATH);
    return GetEnvironmentVariableW(L"XDG_DATA_HOME", env, MAX_PATH) && wcsstr(env, L"titania-test-trash") &&
           !_wcsnicmp(dir, tmp, wcslen(tmp)) && wcsstr(dir, L"\\Temp\\ns590r");
}
static HRESULT CALLBACK item_menu_cb(IShellFolder *f, HWND h, IDataObject *d, UINT msg, WPARAM w, LPARAM l) { return E_NOTIMPL; }
static void odd_names(void)
{
    static const WCHAR *const odd[] = { L"...", L"x.", L" ", L"y " };
    WCHAR in[MAX_PATH], p[MAX_PATH + 16];
    HRESULT hr;
    wsprintfW(in, L"%ls\\in", dir);
    CreateDirectoryW(in, NULL);
    for (int i = 0; i < 4; i++) {
        wsprintfW(p, L"\\\\?\\%ls\\%ls", in, odd[i]);
        CloseHandle(CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
        CHECK(there(p), "%ls", p);
    }
    static const WCHAR *const plain[] = { L"x", L"y", L"a%.txt", L"ab.txt" };   /* ab.txt becomes ac.txt */
    for (int i = 0; i < 4; i++) { wsprintfW(p, L"%ls\\%ls", in, plain[i]); make_file(p); }
    wsprintfW(p, L"\\\\?\\%ls\\a*.txt", in);
    SetLastError(0);
    HANDLE hstar = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    /* Windows 11 NTFS forbids wildcard '*' even under \\?\ (ERROR_INVALID_NAME). */
    CHECK(hstar == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME, "a*.txt err=%lu", GetLastError());
    if (hstar != INVALID_HANDLE_VALUE) CloseHandle(hstar);

    IShellFolder *f = folder_at(in);
    IEnumIDList *e = NULL;
    LPITEMIDLIST l, star = NULL;
    int n = 0;
    IShellFolder_EnumObjects(f, NULL, SHCONTF_FOLDERS | SHCONTF_NONFOLDERS, &e);
    while (IEnumIDList_Next(e, 1, &l, NULL) == S_OK) {
        STRRET sr;
        IShellFolder_GetDisplayNameOf(f, l, SHGDN_FORPARSING | SHGDN_INFOLDER, &sr);
        StrRetToBufW(&sr, l, path, MAX_PATH);
        n++;
        if (!wcscmp(path, L"a*.txt")) star = l; else ILFree(l);
    }
    IEnumIDList_Release(e);
    CHECK(n == 4 && !star, "%d items", n);
    /* a list of such an item, made elsewhere */
    for (int i = 0; i < 4; i++) {
        BYTE bad[64] = { 0 };
        SHITEMID *id = (SHITEMID *)bad;
        char name[8];
        int len = wsprintfA(name, "%ls", odd[i]) + 1;
        id->cb = (14 + len + 1) & ~1;
        bad[2] = 0x32; bad[12] = 0x20;
        memcpy(bad + 14, name, len);
        LPCITEMIDLIST one = (LPCITEMIDLIST)bad;
        IContextMenu *m = NULL;
        IShellFolder_GetUIObjectOf(f, NULL, 1, &one, &IID_IContextMenu, NULL, (void **)&m);
        if (m) { CHECK(FAILED(verb(m, "delete")) && FAILED(verb(m, "cut")), "delete '%s'", name); IContextMenu_Release(m); }
        /* the same from a program's own folder menu */
        m = NULL;
        LPITEMIDLIST abs = ILCreateFromPathW(in);
        if (CDefFolderMenu_Create2(abs, NULL, 1, &one, f, item_menu_cb, 0, NULL, &m) == S_OK) { CHECK(FAILED(verb(m, "delete")), "delete '%s'", name); IContextMenu_Release(m); }
        ILFree(abs);
        CHECK(IShellFolder_SetNameOf(f, NULL, one, L"z", SHGDN_NORMAL, NULL) != S_OK, "rename '%s'", name);
    }
    /* what the host's file manager may offer */
    for (int i = 0; i < 5; i++) {
        struct { DROPFILES d; WCHAR name[MAX_PATH + 2]; } *g = GlobalAlloc(GMEM_FIXED | GMEM_ZEROINIT, sizeof *g);
        FORMATETC fmt = { CF_HDROP, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        STGMEDIUM med = { TYMED_HGLOBAL };
        IDataObject *data = NULL;
        g->d.pFiles = sizeof g->d; g->d.fWide = TRUE;
        wsprintfW(g->name, L"%ls\\%ls", in, i < 4 ? odd[i] : L"b*.txt");
        LPITEMIDLIST none = ILCreateFromPathW(L"C:\\windows");
        LPCITEMIDLIST last = ILFindLastID(none);
        CHECK(SHCreateDataObject(NULL, 1, &last, NULL, &IID_IDataObject, (void **)&data) == S_OK, "a data object");
        ILFree(none);
        med.hGlobal = g;
        CHECK(IDataObject_SetData(data, &fmt, &med, TRUE) == S_OK, "its files");
        fmt.cfFormat = RegisterClipboardFormatW(L"Preferred DropEffect");
        med.hGlobal = GlobalAlloc(GMEM_FIXED, 4); *(DWORD *)med.hGlobal = DROPEFFECT_MOVE;
        IDataObject_SetData(data, &fmt, &med, TRUE);
        OleSetClipboard(data);
        IDataObject_Release(data);
        if (i == 4) make_file(in_dir(L"in\\bc.txt"));
        IShellFolder *top = folder_at(dir);
        IContextMenu *m = menu_of(top, L"in");
        CHECK((hr = verb(m, "paste")) == E_FAIL, "paste %ls: %lx", g->name, hr);
        IContextMenu_Release(m);
        IShellFolder_Release(top);
    }
    OleSetClipboard(NULL);
    CHECK(there(in_dir(L"in\\bc.txt")), "bc.txt");
    DeleteFileW(in_dir(L"in\\bc.txt"));
    /* * is a letter in a name that exists */
    if (star) {
        IContextMenu *m = NULL;
        IShellFolder_GetUIObjectOf(f, NULL, 1, (LPCITEMIDLIST *)&star, &IID_IContextMenu, NULL, (void **)&m);
        wsprintfW(p, L"\\\\?\\%ls\\a*.txt", in);
        CHECK((hr = verb(m, "delete")) == S_OK && !there(p), "delete a*.txt: %lx", hr);
        CHECK(verb(m, "delete") != S_OK, "again");
        IContextMenu_Release(m);
        ILFree(star);
    }
    /* a new name loses its dots and spaces */
    l = child_of(f, L"ab.txt");
    CHECK(IShellFolder_SetNameOf(f, NULL, l, L" ...", SHGDN_NORMAL, NULL) == HRESULT_FROM_WIN32(ERROR_CANCELLED), "only dots");
    CHECK(IShellFolder_SetNameOf(f, NULL, l, L"ac.txt. ", SHGDN_NORMAL, NULL) == S_OK && there(in_dir(L"in\\ac.txt")), "trailing dot");
    ILFree(l);
    IShellFolder_Release(f);
    for (int i = 0; i < 4; i++) {
        wsprintfW(p, L"\\\\?\\%ls\\%ls", in, odd[i]);
        CHECK(there(p) && DeleteFileW(p), "'%ls' stays", odd[i]);
        wsprintfW(p, L"%ls\\%ls", in, i == 3 ? L"ac.txt" : plain[i]);
        CHECK(there(p) && DeleteFileW(p), "%ls stays", p);
    }
    CHECK(RemoveDirectoryW(in), "nothing else in it");
}
/* paste and delete: what is gone, what is kept, how quiet */
static void verbs(void)
{
    IShellFolder *f = folder_at(dir), *t;
    HRESULT hr;
    CreateDirectoryW(in_dir(L"to"), NULL);
    make_file(in_dir(L"a.txt"));
    IContextMenu *m = menu_of(f, L"a.txt"), *to = menu_of(f, L"to");
    /* the folder to paste into is gone, or a file now */
    verb(m, "cut");
    RemoveDirectoryW(in_dir(L"to"));
    CHECK((hr = verb(to, "paste")) == E_FAIL && there(in_dir(L"a.txt")), "no folder: %lx", hr);
    make_file(in_dir(L"to"));
    CHECK((hr = verb(to, "paste")) == E_FAIL && there(in_dir(L"a.txt")), "a file: %lx", hr);
    DeleteFileW(in_dir(L"to"));
    CreateDirectoryW(in_dir(L"to"), NULL);
    /* two items: into the first */
    LPITEMIDLIST two[2] = { child_of(f, L"to"), child_of(f, L"a.txt") };
    IContextMenu *both = NULL;
    IShellFolder_GetUIObjectOf(f, NULL, 2, (LPCITEMIDLIST *)two, &IID_IContextMenu, NULL, (void **)&both);
    CHECK(both && verb(both, "paste") == S_OK && there(in_dir(L"to\\a.txt")) && !there(in_dir(L"a.txt")), "the first one");
    CHECK(MoveFileW(in_dir(L"to\\a.txt"), in_dir(L"a.txt")), "back");
    if (both) IContextMenu_Release(both);
    ILFree(two[0]); ILFree(two[1]);
    /* a copy beside the original */
    t = folder_at(dir);
    IContextMenu *back = NULL;
    IShellFolder_CreateViewObject(t, NULL, &IID_IContextMenu, (void **)&back);
    CHECK(verb(m, "copy") == S_OK && back && (hr = verb(back, "paste")) == S_OK && there(in_dir(L"a - Copy.txt")) && there(in_dir(L"a.txt")), "a copy: %lx", hr);
    DeleteFileW(in_dir(L"a - Copy.txt"));
    if (back) IContextMenu_Release(back);
    IShellFolder_Release(t);
    /* without windows: an open file is an error and no box, so this returns */
    CMINVOKECOMMANDINFO ci = { sizeof ci };
    ci.lpVerb = "delete";
    ci.fMask = CMIC_MASK_FLAG_NO_UI;
    HANDLE h = CreateFileW(in_dir(L"a.txt"), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK((hr = IContextMenu_InvokeCommand(m, &ci)) == E_FAIL && there(in_dir(L"a.txt")), "an open file: %lx", hr);
    CloseHandle(h);
    OleSetClipboard(NULL);
    CHECK(IContextMenu_InvokeCommand(m, &ci) == S_OK && !there(in_dir(L"a.txt")), "quietly deleted");
    IContextMenu_Release(m); IContextMenu_Release(to);
    RemoveDirectoryW(in_dir(L"to"));
    IShellFolder_Release(f);
}
static void menus(void)
{
    if (!private_dir()) { CHECK(0, "deletes only in run_tests.sh's trash and the test's folder, not in %ls", dir); return; }
    odd_names();
    verbs();
    IShellFolder *f = folder_at(dir);
    CreateDirectoryW(in_dir(L"to"), NULL);
    make_file(in_dir(L"a.txt"));
    IContextMenu *m = menu_of(f, L"a.txt"), *to = menu_of(f, L"to");
    HMENU menu = CreatePopupMenu();
    HRESULT hr = IContextMenu_QueryContextMenu(m, menu, 0, 100, 200, CMF_NORMAL);
    char s[64];
    BOOL copy = FALSE, props = FALSE;
    CHECK(SUCCEEDED(hr) && HRESULT_CODE(hr) > 0 && GetMenuItemCount(menu) > 3, "items: %lx, %d", hr, GetMenuItemCount(menu));
    for (int i = 0; i < GetMenuItemCount(menu); i++) {
        UINT id = GetMenuItemID(menu, i);
        if (!id || id == ~0u) continue;
        CHECK(id >= 100 && id < 100 + HRESULT_CODE(hr), "id %u", id);
        if (IContextMenu_GetCommandString(m, id - 100, GCS_VERBA, NULL, s, sizeof s) != S_OK) continue;
        copy |= !strcmp(s, "copy"); props |= !strcmp(s, "properties");
    }
    CHECK(copy && props, "copy %d properties %d", copy, props);
    CHECK(IContextMenu_GetCommandString(m, 999, GCS_VERBA, NULL, s, sizeof s) == E_INVALIDARG && IContextMenu_GetCommandString(m, 25, GCS_VERBA, NULL, s, 2) == E_INVALIDARG, "no such command");
    DestroyMenu(menu);
    CHECK(verb(m, "foobar590") == E_INVALIDARG && verb(m, MAKEINTRESOURCEA(9999)) == E_INVALIDARG, "no such verb");
    CHECK(verb(m, "paste") == E_FAIL, "paste into a file");

    /* the items' data object */
    IDataObject *data = NULL;
    LPITEMIDLIST l = child_of(f, L"a.txt");
    IShellFolder_GetUIObjectOf(f, NULL, 1, (LPCITEMIDLIST *)&l, &IID_IDataObject, NULL, (void **)&data);
    ILFree(l);
    FORMATETC fmt = { CF_HDROP, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    STGMEDIUM med;
    CHECK(data && IDataObject_QueryGetData(data, &fmt) == S_OK && IDataObject_GetData(data, &fmt, &med) == S_OK, "CF_HDROP");
    CHECK(DragQueryFileW(med.hGlobal, ~0u, NULL, 0) == 1 && DragQueryFileW(med.hGlobal, 0, path, MAX_PATH) && !lstrcmpiW(path, in_dir(L"a.txt")), "file %ls", path);
    ReleaseStgMedium(&med);
    fmt.cfFormat = RegisterClipboardFormatW(L"FileNameW");
    CHECK(IDataObject_GetData(data, &fmt, &med) == S_OK && !lstrcmpiW(GlobalLock(med.hGlobal), in_dir(L"a.txt")), "FileNameW");
    ReleaseStgMedium(&med);
    fmt.cfFormat = RegisterClipboardFormatA(CFSTR_FILENAMEA);
    CHECK(IDataObject_GetData(data, &fmt, &med) == S_OK && strstr(GlobalLock(med.hGlobal), "a.txt"), "FileName");
    ReleaseStgMedium(&med);
    fmt.cfFormat = RegisterClipboardFormatW(L"Shell IDList Array");
    IEnumFORMATETC *e = NULL;
    FORMATETC one;
    int n = 0, ida = 0;
    med.tymed = TYMED_HGLOBAL; med.pUnkForRelease = NULL; med.hGlobal = GlobalAlloc(GMEM_FIXED | GMEM_ZEROINIT, 16);
    CHECK(IDataObject_SetData(data, &fmt, &med, TRUE) == S_OK && IDataObject_EnumFormatEtc(data, DATADIR_GET, &e) == S_OK, "formats");
    while (IEnumFORMATETC_Next(e, 1, &one, NULL) == S_OK) { n++; ida += one.cfFormat == fmt.cfFormat; }
    CHECK(n == 4 && ida == 1, "%d formats, %d lists", n, ida);
    IEnumFORMATETC_Release(e);
    IDataObject_Release(data);

    /* copy, cut, paste, delete */
    CHECK(OleSetClipboard(NULL) == S_OK && verb(to, "paste") == S_OK, "nothing to paste");
    memset(&med, 0xCC, sizeof med);
    fmt.cfFormat = CF_HDROP;
    CHECK(OleGetClipboard(&data) == S_OK && FAILED(IDataObject_GetData(data, &fmt, &med)) && !med.tymed && !med.hGlobal, "an empty medium");
    ReleaseStgMedium(&med);
    IDataObject_Release(data);
    CHECK((hr = verb(m, "copy")) == S_OK && IsClipboardFormatAvailable(CF_HDROP), "copy %lx", hr);
    CHECK((hr = verb(to, "paste")) == S_OK && there(in_dir(L"to\\a.txt")) && there(in_dir(L"a.txt")), "paste a copy %lx", hr);
    DeleteFileW(in_dir(L"to\\a.txt"));
    CHECK((hr = verb(m, "cut")) == S_OK && there(in_dir(L"a.txt")), "cut %lx", hr);
    CHECK((hr = verb(to, "paste")) == S_OK && there(in_dir(L"to\\a.txt")) && !there(in_dir(L"a.txt")), "move %lx", hr);
    CHECK(verb(to, "paste") == S_OK && there(in_dir(L"to\\a.txt")), "moved once");
    IContextMenu_Release(m);
    IShellFolder *t = folder_at(in_dir(L"to"));
    m = menu_of(t, L"a.txt");
    CHECK((hr = verb(m, "delete")) == S_OK && !there(in_dir(L"to\\a.txt")), "delete %lx", hr);
    IContextMenu_Release(m);
    IContextMenu_Release(to);
    /* the folder's own menu */
    m = NULL;
    CHECK(IShellFolder_CreateViewObject(t, NULL, &IID_IContextMenu, (void **)&m) == S_OK && m, "background");
    if (m) {
        CHECK(verb(m, "delete") == E_INVALIDARG && there(in_dir(L"to")), "it has no items");
        IUnknown *u = NULL;
        CHECK(IContextMenu_QueryInterface(m, &IID_IObjectWithSite, (void **)&u) == S_OK && u, "IObjectWithSite");
        if (u) IUnknown_Release(u);
        IContextMenu_Release(m);
    }
    IShellFolder_Release(t);
    /* Documents is not deleted through its item */
    IShellFolder *desk;
    SHGetDesktopFolder(&desk);
    WCHAR docs[MAX_PATH];
    SHGetFolderPathW(NULL, CSIDL_PERSONAL, NULL, 0, docs);
    if (IShellFolder_ParseDisplayName(desk, NULL, NULL, (WCHAR *)L"::{450D8FBA-AD25-11D0-98A8-0800361B1103}", NULL, &l, NULL) == S_OK) {
        IShellFolder_GetUIObjectOf(desk, NULL, 1, (LPCITEMIDLIST *)&l, &IID_IContextMenu, NULL, (void **)&m);
        CHECK(FAILED(verb(m, "cut")), "cut Documents");
        IContextMenu_Release(m);
        ILFree(l);
    }
    CHECK(there(docs), "Documents %ls", docs);
    IShellFolder_Release(desk);
    /* a folder's callback */
    make_file(in_dir(L"b.txt"));
    LPITEMIDLIST d = ILCreateFromPathW(dir);
    l = child_of(f, L"b.txt");
    CHECK(CDefFolderMenu_Create2(d, NULL, 1, (LPCITEMIDLIST *)&l, f, folder_menu_cb, 0, NULL, &m) == S_OK && m, "CDefFolderMenu_Create2");
    menu = CreatePopupMenu();
    hr = IContextMenu_QueryContextMenu(m, menu, 0, 1, 1000, CMF_NORMAL);
    for (int i = 0; i < GetMenuItemCount(menu); i++)
        if (GetMenuStringA(menu, i, s, sizeof s, MF_BYPOSITION) && !strcmp(s, "Mine")) {
            CHECK((hr = verb(m, MAKEINTRESOURCEA(GetMenuItemID(menu, i) - 1))) == 0x590, "its command %lx", hr);
            n = -1;
        }
    CHECK(n == -1, "its item");
    CHECK((hr = verb(m, "properties")) == 0x591, "its properties %lx", hr);
    DestroyMenu(menu);
    IContextMenu_Release(m);
    ILFree(l); ILFree(d);
    DeleteFileW(in_dir(L"b.txt"));
    RemoveDirectoryW(in_dir(L"to"));
    IShellFolder_Release(f);
}

static void links(void)
{
    IShellLinkW *sl = NULL;
    IShellLinkDataList *dl = NULL;
    IPersistFile *pf = NULL;
    DWORD flags = 0, put;
    void *block = NULL;
    CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
    IShellLinkW_QueryInterface(sl, &IID_IShellLinkDataList, (void **)&dl);
    IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf);
    /* blocks that lead to the old target do not outlive it, others do */
    struct { DWORD cb, sig; char data[8]; } b = { 16, 0xA000000C };
    static const DWORD sigs[] = { 0xA000000C, 0xA000000B, 0xA0000005, 0xA0000003, 0xA0000099 };
    LPITEMIDLIST l = ILCreateFromPathW(L"C:\\windows");
    for (int k = 0; k < 2; k++) {
        for (int i = 0; i < 5; i++) { b.sig = sigs[i]; IShellLinkDataList_AddDataBlock(dl, &b); }
        if (k) IShellLinkW_SetIDList(sl, l); else IShellLinkW_SetPath(sl, L"C:\\windows\\system32");
        for (int i = 0; i < 5; i++) {
            HRESULT hr = IShellLinkDataList_CopyDataBlock(dl, sigs[i], &block);
            CHECK((hr == S_OK) == (i == 4), "block %lx: %lx", sigs[i], hr);
            if (hr == S_OK) LocalFree(block);
        }
    }
    ILFree(l);
    static const BYTE cut[] = { 1, 0, 0x32, 0 };
    CHECK(IShellLinkW_SetIDList(sl, (LPCITEMIDLIST)cut) == E_INVALIDARG && IShellLinkW_GetPath(sl, path, MAX_PATH, NULL, 0) == S_OK && !lstrcmpiW(path, L"C:\\windows"), "a malformed list");
    CHECK(IShellLinkDataList_SetFlags(dl, SLDF_FORCE_NO_LINKINFO) == S_OK && IShellLinkDataList_GetFlags(dl, &flags) == S_OK && (flags & SLDF_FORCE_NO_LINKINFO), "flags %lx", flags);
    /* a link by a relative name stays that file */
    WCHAR cwd[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, cwd);
    SetCurrentDirectoryW(dir);
    CHECK(IPersistFile_Save(pf, L"r.lnk", TRUE) == S_OK && there(in_dir(L"r.lnk")), "save");
    CHECK(IPersistFile_Load(pf, L"r.lnk", 0) == S_OK, "load");
    CreateDirectoryW(in_dir(L"sub"), NULL);
    SetCurrentDirectoryW(in_dir(L"sub"));
    DeleteFileW(in_dir(L"r.lnk"));
    CHECK(IPersistFile_Save(pf, NULL, TRUE) == S_OK && there(in_dir(L"r.lnk")) && !there(in_dir(L"sub\\r.lnk")), "save again");
    SetCurrentDirectoryW(cwd);
    RemoveDirectoryW(in_dir(L"sub"));
    /* a list too long for the file is not in it */
    BYTE *longlist = calloc(1, 80002);
    LPITEMIDLIST got = NULL;
    *(WORD *)longlist = *(WORD *)(longlist + 40000) = 40000;
    longlist[2] = longlist[40002] = 0x77;
    IShellLinkW_SetIDList(sl, (LPCITEMIDLIST)longlist);
    CHECK(IPersistFile_Save(pf, in_dir(L"long.lnk"), TRUE) == S_OK && IPersistFile_Load(pf, in_dir(L"long.lnk"), 0) == S_OK, "a long list");
    IShellLinkW_GetIDList(sl, &got);
    CHECK(ILGetSize(got) < 65536, "a list of %u", ILGetSize(got));
    ILFree(got);
    free(longlist);
    DeleteFileW(in_dir(L"long.lnk"));
    IShellLinkW_SetPath(sl, L"C:\\windows");
    CHECK(IPersistFile_Save(pf, in_dir(L"r.lnk"), TRUE) == S_OK, "save a short one");
    /* a file of nothing but extra blocks */
    HANDLE h = CreateFileW(in_dir(L"r.lnk"), GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD *many = malloc(130000 * 8);
    for (int i = 0; i < 130000; i++) { many[i * 2] = 8; many[i * 2 + 1] = 0xB0000000 + i; }
    SetFilePointer(h, -4, NULL, FILE_END);
    WriteFile(h, many, 130000 * 8, &put, NULL);
    CloseHandle(h);
    free(many);
    DWORD t0 = GetTickCount();
    CHECK(IPersistFile_Load(pf, in_dir(L"r.lnk"), 0) == S_OK && IShellLinkW_GetPath(sl, path, MAX_PATH, NULL, 0) == S_OK && !lstrcmpiW(path, L"C:\\windows"), "load %ls", path);
    CHECK(GetTickCount() - t0 < 2000, "in %lu ms", GetTickCount() - t0);
    block = NULL;
    CHECK(IShellLinkDataList_CopyDataBlock(dl, 0xB0000000 + 129999, &block) == S_OK && block && ((DWORD *)block)[0] == 8 && ((DWORD *)block)[1] == 0xB0000000 + 129999, "its last block");
    if (block) LocalFree(block);
    IPersistFile_Release(pf); IShellLinkDataList_Release(dl); IShellLinkW_Release(sl);
    DeleteFileW(in_dir(L"r.lnk"));
}

int main(void)
{
    OleInitialize(NULL);
    lists();
    virtual_folders();
    folder();
    link_data();
    icons();
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    GetLongPathNameW(tmp, tmp, MAX_PATH);
    wsprintfW(dir, L"%lsns590r", tmp);
    CreateDirectoryW(dir, NULL);
    foreign_lists();
    parsing();
    renames();
    file_info();
    menus();
    links();
    CHECK(RemoveDirectoryW(dir), "the directory is empty again");
    OleUninitialize();
    if (!fails) printf("shellns_590: all tests passed\n");
    return fails != 0;
}
