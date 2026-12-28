/* Wave 919 regression tests: comdlg32 + msi Win11 26100 conformance & Matrix OK->EXC zero-kill. */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <commdlg.h>
#include <msi.h>
#include <msiquery.h>
#include <shobjidl.h>
#include <oleauto.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* 1. Matrix OK->EXC probes (must return exact Win11 error codes, never AV) */
static void test_msi_unmapped_probes(void)
{
    void *bad = (void *)(ULONG_PTR)0x40;
    DWORD h = 0;

    /* Handle-before-pointer-deref -> ERROR_INVALID_HANDLE (6) */
    CHECK(MsiDatabaseOpenViewW(16, (const WCHAR *)bad, (MSIHANDLE *)bad) == ERROR_INVALID_HANDLE);
    CHECK(MsiDatabaseOpenViewW(0, NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(MsiViewFetch(16, (MSIHANDLE *)bad) == ERROR_INVALID_HANDLE);
    CHECK(MsiViewFetch(0, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(MsiViewGetColumnInfo(16, 0, (MSIHANDLE *)bad) == ERROR_INVALID_HANDLE);
    CHECK(MsiViewGetColumnInfo(0, 0, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(MsiRecordSetStringW(16, 1, (const WCHAR *)bad) == ERROR_INVALID_HANDLE);
    CHECK(MsiRecordSetStringA(16, 1, (const char *)bad) == ERROR_INVALID_HANDLE);
    CHECK(MsiSummaryInfoSetPropertyW(16, 2, 30, 0, NULL, (const WCHAR *)bad) == ERROR_INVALID_HANDLE);
    CHECK(MsiSummaryInfoSetPropertyA(16, 2, 30, 0, NULL, (const char *)bad) == ERROR_INVALID_HANDLE);
    CHECK(MsiGetPropertyW(16, (const WCHAR *)bad, (WCHAR *)bad, (DWORD *)bad) == ERROR_INVALID_HANDLE);
    CHECK(MsiGetPropertyA(16, (const char *)bad, (char *)bad, (DWORD *)bad) == ERROR_INVALID_HANDLE);
    CHECK(MsiGetTargetPathW(16, (const WCHAR *)bad, (WCHAR *)bad, (DWORD *)bad) == ERROR_INVALID_HANDLE);
    CHECK(MsiGetTargetPathA(16, (const char *)bad, (char *)bad, (DWORD *)bad) == ERROR_INVALID_HANDLE);
    CHECK(MsiGetSourcePathW(16, (const WCHAR *)bad, (WCHAR *)bad, (DWORD *)bad) == ERROR_INVALID_HANDLE);
    CHECK(MsiGetSourcePathA(16, (const char *)bad, (char *)bad, (DWORD *)bad) == ERROR_INVALID_HANDLE);

    /* Probed GUID / string / out pointers -> ERROR_INVALID_PARAMETER (87) or INSTALLSTATE_INVALIDARG (-2) */
    CHECK(MsiOpenProductW((const WCHAR *)bad, &h) == ERROR_INVALID_PARAMETER);
    CHECK(MsiOpenProductA((const char *)bad, &h) == ERROR_INVALID_PARAMETER);
    CHECK(MsiQueryProductStateW((const WCHAR *)bad) == INSTALLSTATE_INVALIDARG);
    CHECK(MsiQueryProductStateA((const char *)bad) == INSTALLSTATE_INVALIDARG);
    CHECK(MsiGetProductInfoW((const WCHAR *)bad, (const WCHAR *)bad, (WCHAR *)bad, (DWORD *)bad) == ERROR_INVALID_PARAMETER);
    CHECK(MsiGetProductInfoA((const char *)bad, (const char *)bad, (char *)bad, (DWORD *)bad) == ERROR_INVALID_PARAMETER);
    CHECK(MsiEnumRelatedProductsA((const char *)bad, 0, 0, (char *)bad) == ERROR_INVALID_PARAMETER);
    CHECK(MsiGetComponentPathW((const WCHAR *)bad, (const WCHAR *)bad, (WCHAR *)bad, (DWORD *)bad) == INSTALLSTATE_INVALIDARG);
    CHECK(MsiGetComponentPathA((const char *)bad, (const char *)bad, (char *)bad, (DWORD *)bad) == INSTALLSTATE_INVALIDARG);
    CHECK(MsiLocateComponentW((const WCHAR *)bad, (WCHAR *)bad, (DWORD *)bad) == INSTALLSTATE_INVALIDARG);
    CHECK(MsiLocateComponentA((const char *)bad, (char *)bad, (DWORD *)bad) == INSTALLSTATE_INVALIDARG);
    CHECK(MsiQueryFeatureStateW((const WCHAR *)bad, (const WCHAR *)bad) == INSTALLSTATE_INVALIDARG);
    CHECK(MsiQueryFeatureStateA((const char *)bad, (const char *)bad) == INSTALLSTATE_INVALIDARG);
    CHECK(MsiUseFeatureW((const WCHAR *)bad, (const WCHAR *)bad) == INSTALLSTATE_INVALIDARG);
    CHECK(MsiUseFeatureA((const char *)bad, (const char *)bad) == INSTALLSTATE_INVALIDARG);
    CHECK(MsiGetProductCodeW((const WCHAR *)bad, (WCHAR *)bad) == ERROR_INVALID_PARAMETER);
    CHECK(MsiGetProductCodeA((const char *)bad, (char *)bad) == ERROR_INVALID_PARAMETER);
    CHECK(MsiGetFileHashA((const char *)bad, 16, (PMSIFILEHASHINFO)bad) == ERROR_INVALID_PARAMETER);
    CHECK(MsiGetFileHashW((const WCHAR *)bad, 0, (PMSIFILEHASHINFO)bad) == ERROR_INVALID_PARAMETER);
    CHECK(MsiGetPatchInfoW((const WCHAR *)bad, (const WCHAR *)bad, (WCHAR *)bad, (DWORD *)bad) == ERROR_INVALID_PARAMETER);
    CHECK(MsiGetPatchInfoA((const char *)bad, (const char *)bad, (char *)bad, (DWORD *)bad) == ERROR_INVALID_PARAMETER);
    CHECK(MsiGetPatchInfoExW((const WCHAR *)bad, (const WCHAR *)bad, (const WCHAR *)bad, 4, (const WCHAR *)bad, (WCHAR *)bad, (DWORD *)bad) == ERROR_INVALID_PARAMETER);
    CHECK(MsiEnumPatchesW((const WCHAR *)bad, 0, (WCHAR *)bad, (WCHAR *)bad, (DWORD *)bad) == ERROR_INVALID_PARAMETER);
}

/* 2. MSI Win11 behavioral invariants: MsiGetFileHash empty path / 0-byte file, _Streams deletion, _Property virtual table */
static void test_msi_win11_invariants(void)
{
    char tmpdir[MAX_PATH], empty_file[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathA(sizeof(tmpdir), tmpdir);
    snprintf(empty_file, sizeof(empty_file), "%sw919_empty.bin", tmpdir);
    snprintf(dbpath, sizeof(dbpath), "%sw919_test.msi", tmpdir);

    /* Empty path -> ERROR_PATH_NOT_FOUND */
    MSIFILEHASHINFO hi = { sizeof(hi), { 1, 2, 3, 4 } };
    CHECK(MsiGetFileHashA("", 0, &hi) == ERROR_PATH_NOT_FOUND);

    /* 0-byte file -> all-zero hash */
    HANDLE hf = CreateFileA(empty_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    CloseHandle(hf);
    memset(&hi, 0xCC, sizeof(hi));
    hi.dwFileHashInfoSize = sizeof(hi);
    CHECK(MsiGetFileHashA(empty_file, 0, &hi) == ERROR_SUCCESS);
    CHECK(hi.dwData[0] == 0 && hi.dwData[1] == 0 && hi.dwData[2] == 0 && hi.dwData[3] == 0);
    DeleteFileA(empty_file);

    /* _Streams deletion invalidates previously fetched record stream (size == 0) */
    DeleteFileA(dbpath);
    MSIHANDLE hdb = 0, hv = 0, hr = 0;
    CHECK(MsiOpenDatabaseA(dbpath, MSIDBOPEN_CREATEDIRECT, &hdb) == ERROR_SUCCESS);
    CHECK(MsiDatabaseOpenViewA(hdb, "INSERT INTO `_Streams` (`Name`, `Data`) VALUES ('s1', ?)", &hv) == ERROR_SUCCESS);
    hr = MsiCreateRecord(1);
    HANDLE sf = CreateFileA(empty_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    WriteFile(sf, "abcdefgh", 8, &wr, NULL);
    CloseHandle(sf);
    CHECK(MsiRecordSetStreamA(hr, 1, empty_file) == ERROR_SUCCESS);
    CHECK(MsiViewExecute(hv, hr) == ERROR_SUCCESS);
    MsiCloseHandle(hr); MsiViewClose(hv); MsiCloseHandle(hv);
    DeleteFileA(empty_file);

    CHECK(MsiDatabaseOpenViewA(hdb, "SELECT `Name`, `Data` FROM `_Streams` WHERE `Name` = 's1'", &hv) == ERROR_SUCCESS);
    CHECK(MsiViewExecute(hv, 0) == ERROR_SUCCESS);
    CHECK(MsiViewFetch(hv, &hr) == ERROR_SUCCESS);
    MsiViewClose(hv); MsiCloseHandle(hv);

    CHECK(MsiDatabaseOpenViewA(hdb, "DELETE FROM `_Streams` WHERE `Name` = 's1'", &hv) == ERROR_SUCCESS);
    CHECK(MsiViewExecute(hv, 0) == ERROR_SUCCESS);
    MsiViewClose(hv); MsiCloseHandle(hv);

    char buf[32] = {0};
    DWORD sz = sizeof(buf);
    CHECK(MsiRecordReadStream(hr, 2, buf, &sz) == ERROR_SUCCESS);
    CHECK(sz == 0);
    MsiCloseHandle(hr);

    /* _Property virtual table on active package DB */
    CHECK(MsiDatabaseOpenViewA(hdb, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)", &hv) == ERROR_SUCCESS);
    CHECK(MsiViewExecute(hv, 0) == ERROR_SUCCESS);
    MsiCloseHandle(hv);
    CHECK(MsiDatabaseOpenViewA(hdb, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('W919KEY', 'W919VAL')", &hv) == ERROR_SUCCESS);
    CHECK(MsiViewExecute(hv, 0) == ERROR_SUCCESS);
    MsiCloseHandle(hv);
    {
        MSIHANDLE si = 0;
        CHECK(MsiGetSummaryInformationA(hdb, NULL, 4, &si) == ERROR_SUCCESS && si != 0);
        CHECK(MsiSummaryInfoSetPropertyA(si, 9 /* PID_REVNUMBER */, VT_LPSTR, 0, NULL, "{09190001-0000-4000-8000-000000000919}") == ERROR_SUCCESS);
        CHECK(MsiSummaryInfoSetPropertyA(si, 14 /* PID_PAGECOUNT */, VT_I4, 200, NULL, NULL) == ERROR_SUCCESS);
        CHECK(MsiSummaryInfoPersist(si) == ERROR_SUCCESS);
        MsiCloseHandle(si);
    }
    CHECK(MsiDatabaseCommit(hdb) == ERROR_SUCCESS);
    MsiCloseHandle(hdb);

    MSIHANDLE hpkg = 0;
    CHECK(MsiOpenPackageA(dbpath, &hpkg) == ERROR_SUCCESS);
    hdb = MsiGetActiveDatabase(hpkg);
    CHECK(hdb != 0);
    /* WHERE on _Property must return ERROR_BAD_QUERY_SYNTAX */
    CHECK(MsiDatabaseOpenViewA(hdb, "SELECT * FROM `_Property` WHERE `Property` = 'W919KEY'", &hv) == ERROR_BAD_QUERY_SYNTAX);
    /* Full SELECT * FROM _Property must find W919KEY */
    CHECK(MsiDatabaseOpenViewA(hdb, "SELECT * FROM `_Property`", &hv) == ERROR_SUCCESS);
    CHECK(MsiViewExecute(hv, 0) == ERROR_SUCCESS);
    int found = 0;
    while (MsiViewFetch(hv, &hr) == ERROR_SUCCESS) {
        char k[64] = {0}, v[64] = {0};
        DWORD kl = sizeof(k), vl = sizeof(v);
        MsiRecordGetStringA(hr, 1, k, &kl);
        MsiRecordGetStringA(hr, 2, v, &vl);
        if (!strcmp(k, "W919KEY") && !strcmp(v, "W919VAL")) found = 1;
        MsiCloseHandle(hr);
    }
    CHECK(found == 1);
    MsiCloseHandle(hv);
    MsiCloseHandle(hdb);
    MsiCloseHandle(hpkg);

    /* Unclosed quote in command line -> ERROR_INVALID_COMMAND_LINE (1639) */
    CHECK(MsiInstallProductA(dbpath, "P=\"unclosed") == ERROR_INVALID_COMMAND_LINE);
    DeleteFileA(dbpath);
}

/* 3. comdlg32 Win11 IFileDialog / IFileDialogCustomize + GetSaveFileName hook invariants */
static UINT_PTR CALLBACK w919_ofn_hook(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NOTIFY && ((LPNMHDR)lp)->code == CDN_FOLDERCHANGE) {
        PostMessageA(GetParent(dlg), WM_COMMAND, IDOK, 0);
    }
    return 0;
}

static void test_comdlg32_invariants(void)
{
    CHECK(SUCCEEDED(CoInitialize(NULL)));
    IFileSaveDialog *fsd = NULL;
    IFileDialogCustomize *fdc = NULL;
    CHECK(CoCreateInstance(&CLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSaveDialog, (void **)&fsd) == S_OK);
    CHECK(IFileSaveDialog_QueryInterface(fsd, &IID_IFileDialogCustomize, (void **)&fdc) == S_OK);

    /* GetResult / GetProperties return E_UNEXPECTED before Show */
    IShellItem *psi = (IShellItem *)(ULONG_PTR)0xdeadbeef;
    CHECK(IFileSaveDialog_GetResult(fsd, &psi) == E_UNEXPECTED);
    IPropertyStore *ps = (IPropertyStore *)(ULONG_PTR)0xdeadbeef;
    CHECK(IFileSaveDialog_GetProperties(fsd, &ps) == E_UNEXPECTED);
    CHECK(ps == (IPropertyStore *)(ULONG_PTR)0xdeadbeef);

    /* SetFolder(NULL) -> S_OK */
    CHECK(IFileSaveDialog_SetFolder(fsd, NULL) == S_OK);

    /* IFileDialogCustomize Win11 error codes */
    CDCONTROLSTATEF state = (CDCONTROLSTATEF)0xdeadbeef;
    DWORD sel = 0xdeadbeef;
    CHECK(IFileDialogCustomize_GetControlState(fdc, 9999, &state) == E_INVALIDARG);
    CHECK(state == (CDCONTROLSTATEF)0xdeadbeef);
    CHECK(IFileDialogCustomize_SetControlLabel(fdc, 9999, L"x") == E_INVALIDARG);
    CHECK(IFileDialogCustomize_AddControlItem(fdc, 9999, 0, L"x") == E_INVALIDARG);

    CHECK(IFileDialogCustomize_EnableOpenDropDown(fdc, 10) == S_OK);
    CHECK(IFileDialogCustomize_SetControlLabel(fdc, 10, L"x") == E_NOTIMPL);
    CHECK(IFileDialogCustomize_AddControlItem(fdc, 10, 42, L"first") == S_OK);
    CHECK(IFileDialogCustomize_GetSelectedControlItem(fdc, 10, &sel) == S_OK && sel == 42);
    CHECK(IFileDialogCustomize_SetSelectedControlItem(fdc, 10, 42) == E_NOTIMPL);
    CHECK(IFileDialogCustomize_RemoveAllControlItems(fdc, 10) == E_NOTIMPL);
    CHECK(IFileDialogCustomize_RemoveControlItem(fdc, 10, 42) == S_OK);

    CHECK(IFileDialogCustomize_AddMenu(fdc, 11, L"menu") == S_OK);
    CHECK(IFileDialogCustomize_GetSelectedControlItem(fdc, 11, &sel) == E_NOTIMPL);

    IFileDialogCustomize_Release(fdc);
    IFileSaveDialog_Release(fsd);
    CoUninitialize();

    /* Headless GetSaveFileNameA with OFN_ENABLEHOOK + extension rule */
    char dir[MAX_PATH] = {0}, file[MAX_PATH] = "deadbeef";
    GetTempPathA(sizeof(dir), dir);
    OPENFILENAMEA ofn = {0};
    ofn.lStructSize = OPENFILENAME_SIZE_VERSION_400A;
    ofn.lpstrFilter = "Test (*.abc)\0*.abc\0";
    ofn.lpstrFile = file;
    ofn.nMaxFile = sizeof(file);
    ofn.lpstrInitialDir = dir;
    ofn.lpstrDefExt = "xyz";
    ofn.Flags = OFN_EXPLORER | OFN_ENABLEHOOK | OFN_NOCHANGEDIR;
    ofn.lpfnHook = w919_ofn_hook;
    CHECK(GetSaveFileNameA(&ofn) == TRUE);
    CHECK(CommDlgExtendedError() == 0);
    CHECK(strcmp(ofn.lpstrFile + ofn.nFileOffset, "deadbeef.abc") == 0);
}

int main(void)
{
    test_msi_unmapped_probes();
    test_msi_win11_invariants();
    test_comdlg32_invariants();
    if (fails) { printf("WAVE_919 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_919 OK\n");
    return 0;
}
