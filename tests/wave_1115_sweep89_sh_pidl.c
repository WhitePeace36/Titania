/* Wave 1115: shell32 item ID lists against the live Windows 11 26100 sweep89 sh_pidl oracle.
 *  1. File system items carry the Windows 8+ 0xBEEF0004 block (version 9, long name at offset 46): "windows" is an
 *     86-byte item, System32 90, kernel32.dll 102 (bug: version 3 block, 26 bytes shorter).
 *  2. ILCreateFromPathW / SHILCreateFromPath of "::{CLSID}" give that shell folder's one-item list (bug: NULL /
 *     file not found).
 *  3. The Desktop sorts after every other item: IShellItem::Compare and the desktop folder's CompareIDs
 *     (bug: C:\Windows sorted after the Desktop by its parsing name).
 *  4. SHGetPathFromIDListEx with a too small buffer cuts the path to cch - 1 characters and returns FALSE
 *     (bug: an empty string).
 *  5. SHGetFolderPathW/A of a CSIDL that does not exist fail without touching the buffer (bug: emptied it). */
#define COBJMACROS
#include <windows.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); fails++; } } while (0)

#ifndef SICHINT_TEST_FILESYSPATH_IF_NOT_EQUAL
#define SICHINT_TEST_FILESYSPATH_IF_NOT_EQUAL 0x20000000
#endif

static BOOL (WINAPI *pPathEx)(PCIDLIST_ABSOLUTE, WCHAR *, DWORD, int);
static WCHAR win[MAX_PATH];

static int count(LPCITEMIDLIST p, UINT *last)
{
    const BYTE *b = (const BYTE *)p;
    int n = 0;
    *last = 0;
    for (USHORT cb; memcpy(&cb, b, 2), cb && n < 64; b += cb, n++) *last = cb;
    return n;
}
static const BYTE *last_item(LPCITEMIDLIST p) { return (const BYTE *)ILFindLastID(p); }
/* an 8.3 name of n characters: 14-byte head, short name padded to even, 46-byte version 9 block, long name, offset */
static UINT item_size(size_t n) { return 14 + (UINT)((n + 2) & ~(size_t)1) + 46 + 2 * (UINT)(n + 1) + 2; }

static void check_v9(LPCITEMIDLIST p, const WCHAR *name)
{
    const BYTE *it = last_item(p);
    USHORT cb, off, ver;
    DWORD sig;
    memcpy(&cb, it, 2);
    CHECK(cb == item_size(wcslen(name)));
    memcpy(&off, it + cb - 2, 2);
    CHECK(off >= 14 && off + 46u < cb);
    if (off < 14 || off + 46u >= cb) return;
    memcpy(&ver, it + off + 2, 2);
    memcpy(&sig, it + off + 4, 4);
    CHECK(ver == 9 && sig == 0xBEEF0004);
    CHECK(!_wcsicmp((const WCHAR *)(it + off + 46), name));
}

static void test_items(void)
{
    WCHAR p[MAX_PATH];
    UINT last = 0;
    LPITEMIDLIST w = ILCreateFromPathW(win);
    CHECK(w != NULL);
    if (!w) return;
    CHECK(count(w, &last) == 3 && last == 86 && ILGetSize(w) == 20 + 25 + 86 + 2);
    check_v9(w, L"windows");
    LPITEMIDLIST s = NULL;
    CHECK(SHParseDisplayName(win, NULL, &s, 0, NULL) == S_OK && s && ILIsEqual(w, s) && ILGetSize(s) == ILGetSize(w));
    ILFree(s);
    swprintf(p, MAX_PATH, L"%ls\\System32\\kernel32.dll", win);
    LPITEMIDLIST k = ILCreateFromPathW(p);
    CHECK(k && count(k, &last) == 5 && last == 102 && ILGetSize(k) == 20 + 25 + 86 + 90 + 102 + 2);
    if (k) {
        check_v9(k, L"kernel32.dll");
        CHECK(ILRemoveLastID(k) && count(k, &last) == 4 && last == 90);
        check_v9(k, L"System32");
        LPITEMIDLIST c = ILCombine(w, ILFindLastID(k));
        CHECK(c && count(c, &last) == 4 && ILGetSize(c) == ILGetSize(k));
        ILFree(c);
        ILFree(k);
    }
    /* the long name is read back from the version 9 block */
    CHECK(pPathEx && pPathEx(w, p, MAX_PATH, 0) && !_wcsicmp(p, win));
    ILFree(w);
}

static void test_clsid_paths(void)
{
    static const WCHAR *const names[2] = { L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}", L"::{645FF040-5081-101B-9F08-00AA002F954E}" };
    UINT last = 0;
    for (int i = 0; i < 2; i++) {
        LPITEMIDLIST p = ILCreateFromPathW(names[i]), q = NULL;
        CHECK(p && count(p, &last) == 1 && last == 20 && ILGetSize(p) == 22 && p->mkid.abID[0] == 0x1F);
        ULONG want = SFGAO_FOLDER | SFGAO_HASSUBFOLDER;
        CHECK(SHParseDisplayName(names[i], NULL, &q, want, &want) == S_OK && q && p && ILIsEqual(p, q));
        ILFree(q);
        q = NULL;
        DWORD attrs = SFGAO_FOLDER | SFGAO_HASSUBFOLDER;
        CHECK(SHILCreateFromPath(names[i], &q, &attrs) == S_OK && q && p && ILIsEqual(p, q) && attrs == want);
        ILFree(q);
        ILFree(p);
    }
    LPITEMIDLIST a = ILCreateFromPathA("::{645FF040-5081-101B-9F08-00AA002F954E}");
    CHECK(a && ILGetSize(a) == 22);
    /* the Recycle Bin: an item without a file system path or URL */
    IShellItem *si = NULL;
    CHECK(a && SHCreateItemFromIDList(a, &IID_IShellItem, (void **)&si) == S_OK && si);
    if (si) {
        WCHAR *n = NULL;
        CHECK(IShellItem_GetDisplayName(si, SIGDN_URL, &n) == E_NOTIMPL && !n);
        n = NULL;
        CHECK(IShellItem_GetDisplayName(si, SIGDN_PARENTRELATIVE, &n) == S_OK && n && !wcscmp(n, L"Recycle Bin"));
        CoTaskMemFree(n);
        IShellItem_Release(si);
    }
    WCHAR buf[8] = { 0x55AA, 0 };
    CHECK(a && pPathEx && !pPathEx(a, buf, 4, 0x80) && buf[0] == 0);
    ILFree(a);
    /* misuse: a name that is no CLSID */
    LPITEMIDLIST q = (LPITEMIDLIST)1;
    CHECK(!ILCreateFromPathW(L"::{not-a-guid}"));
    CHECK(FAILED(SHILCreateFromPath(L"::{not-a-guid}", &q, NULL)) && !q);
}

static void test_desktop_order(void)
{
    LPITEMIDLIST w = ILCreateFromPathW(win), d = NULL;
    CHECK(w && SHGetSpecialFolderLocation(NULL, CSIDL_DESKTOP, &d) == S_OK && d && ILGetSize(d) == 2);
    if (!w || !d) { ILFree(w); ILFree(d); return; }
    IShellItem *iw = NULL, *id = NULL, *idir = NULL;
    CHECK(SHCreateItemFromIDList(w, &IID_IShellItem, (void **)&iw) == S_OK);
    CHECK(SHCreateItemFromIDList(d, &IID_IShellItem, (void **)&id) == S_OK);
    int o = 7;
    if (iw && id) {
        CHECK(IShellItem_Compare(iw, id, SICHINT_DISPLAY, &o) == S_FALSE && o < 0);
        o = 7;
        CHECK(IShellItem_Compare(iw, id, SICHINT_CANONICAL, &o) == S_FALSE && o < 0);
        o = 7;
        CHECK(IShellItem_Compare(id, iw, SICHINT_DISPLAY, &o) == S_FALSE && o > 0);
        o = 7;
        CHECK(IShellItem_Compare(id, id, SICHINT_DISPLAY, &o) == S_OK && o == 0);
        CHECK(IShellItem_Compare(iw, id, SICHINT_DISPLAY, NULL) == E_INVALIDARG);
    }
    /* the Desktop and its own folder: different items, the same file system path */
    WCHAR dir[MAX_PATH];
    CHECK(SHGetFolderPathW(NULL, CSIDL_DESKTOPDIRECTORY, NULL, 0, dir) == S_OK);
    CHECK(SHCreateItemFromParsingName(dir, NULL, &IID_IShellItem, (void **)&idir) == S_OK && idir);
    if (id && idir) {
        o = 7;
        CHECK(IShellItem_Compare(idir, id, SICHINT_DISPLAY, &o) == S_FALSE && o < 0);
        o = 7;
        CHECK(IShellItem_Compare(idir, id, SICHINT_TEST_FILESYSPATH_IF_NOT_EQUAL, &o) == S_OK && o == 0);
    }
    if (idir) IShellItem_Release(idir);
    if (iw) IShellItem_Release(iw);
    if (id) IShellItem_Release(id);
    IShellFolder *desk = NULL;
    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk);
    if (desk) {
        HRESULT hr = IShellFolder_CompareIDs(desk, 0, w, d);
        CHECK(SUCCEEDED(hr) && (short)HRESULT_CODE(hr) < 0);
        hr = IShellFolder_CompareIDs(desk, 0, d, w);
        CHECK(SUCCEEDED(hr) && (short)HRESULT_CODE(hr) > 0);
        CHECK(IShellFolder_CompareIDs(desk, 0, d, d) == S_OK);
        IShellFolder_Release(desk);
    }
    ILFree(w);
    ILFree(d);
}

static void test_path_truncation(void)
{
    LPITEMIDLIST w = ILCreateFromPathW(win), d = NULL;
    WCHAR buf[MAX_PATH];
    size_t n = wcslen(win);
    CHECK(w && pPathEx && SHGetSpecialFolderLocation(NULL, CSIDL_DESKTOP, &d) == S_OK);
    if (!w || !pPathEx || !d) { ILFree(w); ILFree(d); return; }
    for (int fl = 0; fl < 3; fl++) {   /* 0, GPFIDL_ALTNAME, GPFIDL_UNCPRINTER */
        wmemset(buf, 0x55AA, MAX_PATH);
        CHECK(!pPathEx(w, buf, 4, fl) && !_wcsnicmp(buf, win, 3) && buf[3] == 0);
        wmemset(buf, 0x55AA, MAX_PATH);
        CHECK(!pPathEx(d, buf, 4, fl) && buf[1] == ':' && buf[2] == '\\' && buf[3] == 0);
    }
    wmemset(buf, 0x55AA, MAX_PATH);
    CHECK(!pPathEx(w, buf, (DWORD)n, 0) && wcslen(buf) == n - 1 && !_wcsnicmp(buf, win, n - 1));
    wmemset(buf, 0x55AA, MAX_PATH);
    CHECK(pPathEx(w, buf, (DWORD)n + 1, 0) && !_wcsicmp(buf, win));
    wmemset(buf, 0x55AA, MAX_PATH);
    CHECK(!pPathEx(w, buf, 1, 0) && buf[0] == 0 && buf[1] == 0x55AA);
    buf[0] = 0x55AA;
    CHECK(!pPathEx(w, buf, 0, 0) && buf[0] == 0x55AA);
    CHECK(!pPathEx(w, NULL, MAX_PATH, 0));
    /* a virtual folder has no path: an empty string */
    LPITEMIDLIST mc = ILCreateFromPathW(L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}");
    buf[0] = 0x55AA;
    CHECK(mc && !pPathEx(mc, buf, 4, 1) && buf[0] == 0);
    ILFree(mc);
    ILFree(w);
    ILFree(d);
}

static void test_folder_path_untouched(void)
{
    WCHAR w[MAX_PATH];
    char a[MAX_PATH];
    w[0] = 0x55AA;
    CHECK(SHGetFolderPathW(NULL, 0xFF, NULL, 0, w) == E_INVALIDARG && w[0] == 0x55AA);
    CHECK(SHGetFolderPathW(NULL, 0x3E, NULL, 1, w) == E_INVALIDARG && w[0] == 0x55AA);
    a[0] = 'x';
    CHECK(SHGetFolderPathA(NULL, 0xFF, NULL, 0, a) == E_INVALIDARG && a[0] == 'x');
    CHECK(SHGetFolderPathW(NULL, 0xFF, NULL, 0, NULL) == E_INVALIDARG);
    CHECK(SHGetFolderPathW(NULL, CSIDL_WINDOWS, NULL, 0, w) == S_OK && !_wcsicmp(w, win));
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    pPathEx = (void *)GetProcAddress(GetModuleHandleA("shell32.dll"), "SHGetPathFromIDListEx");
    CHECK(pPathEx != NULL);
    CHECK(GetWindowsDirectoryW(win, MAX_PATH) > 3);
    test_items();
    test_clsid_paths();
    test_desktop_order();
    test_path_truncation();
    test_folder_path_untouched();
    CoUninitialize();
    if (fails) { printf("WAVE_1115 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1115 OK\n");
    return 0;
}
