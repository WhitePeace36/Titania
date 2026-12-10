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
    CHECK(!SHGetPathFromIDListW((LPCITEMIDLIST)cut, path), "an item shorter than it claims: %ls", path);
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
        CHECK(IDataObject_QueryGetData(data, &fmt) == DV_E_FORMATETC && IDataObject_GetData(data, &fmt, &got) == DV_E_FORMATETC, "not set");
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

int main(void)
{
    CoInitialize(NULL);
    lists();
    virtual_folders();
    folder();
    link_data();
    icons();
    CoUninitialize();
    if (!fails) printf("shellns_590: all tests passed\n");
    return fails != 0;
}
