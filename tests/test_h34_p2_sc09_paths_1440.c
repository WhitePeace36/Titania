/*
 * Regression test for Bug Hunt 34 P2 H34-SC-09 (fixed stack 260/512/520/1024 path/name buffers)
 * and H34-SC-05 (unbounded global container leaks) across 9 subsystems:
 *   ansi_compat, apphelp, msi_package, oleaut32_typelib, shell32_folder,
 *   shlwapi_reg, p2_security_ext, user32_mag_desk_ime_ext, utildll.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void make_ext_path(WCHAR *dst, const WCHAR *src)
{
    wcscpy(dst, L"\\\\?\\");
    wcscat(dst, src);
}

static int build_deep_dir(WCHAR *out, size_t cap, WCHAR dirs[][1600], int *ndirs, const WCHAR *tag, size_t target_len)
{
    WCHAR base[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    if (!n || n >= MAX_PATH) return 0;
    size_t len = (size_t)n;
    if (len + 64 >= cap) return 0;
    wcscpy(out, base);
    if (out[len - 1] != L'\\') { out[len++] = L'\\'; out[len] = 0; }
    WCHAR root[64];
    wsprintfW(root, L"%s_%lu", tag, (unsigned long)GetCurrentProcessId());
    wcscat(out, root);
    len = wcslen(out);
    CreateDirectoryW(out, NULL);
    *ndirs = 0;
    if (len < 1600) { wcscpy(dirs[*ndirs], out); (*ndirs)++; }

    int step = 0;
    while (len < target_len && *ndirs < 40) {
        WCHAR seg[64];
        wsprintfW(seg, L"\\d%02d_abcdefghijklmnopqrstuvwxyz0123456789_pad", step++);
        size_t sl = wcslen(seg);
        if (len + sl + 64 >= cap) break;
        wcscat(out, seg);
        len += sl;
        WCHAR ext_p[2048];
        make_ext_path(ext_p, out);
        if (!CreateDirectoryW(ext_p, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
            if (!CreateDirectoryW(out, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)
                return 0;
        }
        if (len < 1600) { wcscpy(dirs[*ndirs], out); (*ndirs)++; }
    }
    return len >= target_len;
}

static void cleanup_deep_dirs(WCHAR dirs[][1600], int ndirs)
{
    for (int i = ndirs - 1; i >= 0; i--) {
        WCHAR ext_p[2048];
        make_ext_path(ext_p, dirs[i]);
        if (!RemoveDirectoryW(ext_p)) RemoveDirectoryW(dirs[i]);
    }
}

/* 1. shlwapi_reg.cpp: MIME_GetExtensionW / MIME_GetExtensionA > 260 chars */
static void test_shlwapi_mime_ext(void)
{
    HMODULE hSh = LoadLibraryA("shlwapi.dll");
    CHECK(hSh != NULL, "LoadLibrary shlwapi");
    if (!hSh) return;
    typedef BOOL (WINAPI *reg_ext_w_t)(LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *unreg_ext_w_t)(LPCWSTR);
    typedef BOOL (WINAPI *get_ext_w_t)(LPCWSTR, LPWSTR, int);
    typedef BOOL (WINAPI *get_ext_a_t)(LPCSTR, LPSTR, int);
    reg_ext_w_t pReg = (reg_ext_w_t)GetProcAddress(hSh, "RegisterExtensionForMIMETypeW");
    unreg_ext_w_t pUnreg = (unreg_ext_w_t)GetProcAddress(hSh, "UnregisterExtensionForMIMETypeW");
    get_ext_w_t pGetW = (get_ext_w_t)GetProcAddress(hSh, "MIME_GetExtensionW");
    get_ext_a_t pGetA = (get_ext_a_t)GetProcAddress(hSh, "MIME_GetExtensionA");
    CHECK(pReg && pUnreg && pGetW && pGetA, "resolve shlwapi MIME procs");
    if (!pReg || !pUnreg || !pGetW || !pGetA) return;

    WCHAR long_ext_w[340];
    char long_ext_a[340];
    long_ext_w[0] = L'.'; long_ext_a[0] = '.';
    for (int i = 1; i < 320; i++) {
        char c = (char)('a' + (i % 26));
        long_ext_w[i] = (WCHAR)c;
        long_ext_a[i] = c;
    }
    long_ext_w[320] = 0; long_ext_a[320] = 0;

    const WCHAR *mime_w = L"application/x-titania-h34-sc09-1440";
    const char *mime_a = "application/x-titania-h34-sc09-1440";
    CHECK(pReg(long_ext_w, mime_w), "RegisterExtensionForMIMETypeW 320-char ext");

    WCHAR out_w[400] = { 0 };
    CHECK(pGetW(mime_w, out_w, 400) && wcscmp(out_w, long_ext_w) == 0,
          "MIME_GetExtensionW >260 chars (got len=%u)", (unsigned)wcslen(out_w));

    char out_a[400] = { 0 };
    CHECK(pGetA(mime_a, out_a, 400) && strcmp(out_a, long_ext_a) == 0,
          "MIME_GetExtensionA >260 chars (got len=%u)", (unsigned)strlen(out_a));

    /* Small buffer must still fail cleanly and zero-terminate */
    out_w[0] = L'X';
    CHECK(!pGetW(mime_w, out_w, 100) && out_w[0] == 0, "MIME_GetExtensionW small buf fails");
    out_a[0] = 'X';
    CHECK(!pGetA(mime_a, out_a, 100) && out_a[0] == 0, "MIME_GetExtensionA small buf fails");

    pUnreg(mime_w);
}

/* 2. apphelp.cpp: SdbOpenDbFromGuid with >1024-WCHAR DatabasePath */
static void test_apphelp_long_sdb(void)
{
    HMODULE hAh = LoadLibraryA("apphelp.dll");
    CHECK(hAh != NULL, "LoadLibrary apphelp");
    if (!hAh) return;
    typedef HANDLE (WINAPI *open_guid_t)(HANDLE, const GUID *);
    typedef void (WINAPI *close_db_t)(HANDLE);
    typedef BOOL (WINAPI *unreg_db_t)(const GUID *);
    open_guid_t pOpenGuid = (open_guid_t)GetProcAddress(hAh, "SdbOpenDbFromGuid");
    close_db_t pCloseDb = (close_db_t)GetProcAddress(hAh, "SdbCloseDatabase");
    unreg_db_t pUnregDb = (unreg_db_t)GetProcAddress(hAh, "SdbUnregisterDatabase");
    CHECK(pOpenGuid && pCloseDb && pUnregDb, "resolve apphelp procs");
    if (!pOpenGuid || !pCloseDb || !pUnregDb) return;

    static WCHAR dirs[40][1600];
    int ndirs = 0;
    WCHAR dir_path[1600] = { 0 };
    CHECK(build_deep_dir(dir_path, 1600, dirs, &ndirs, L"h34_sdb", 1120), "build deep dir >1120 chars");

    WCHAR sdb_path[1700];
    wcscpy(sdb_path, dir_path);
    wcscat(sdb_path, L"\\t.sdb");
    WCHAR ext_sdb[1720];
    make_ext_path(ext_sdb, sdb_path);
    CHECK(wcslen(sdb_path) > 1120, "sdb_path len=%u >1024", (unsigned)wcslen(sdb_path));

    HANDLE hf = CreateFileW(ext_sdb, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW long sdb (gle=%lu)", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD hdr[3] = { 3u, 0u, 0x66626473u }; /* "sdbf" */
        DWORD nw = 0;
        WriteFile(hf, hdr, sizeof(hdr), &nw, NULL);
        CloseHandle(hf);

        GUID g = { 0x14403409, 0x1234, 0x4567, { 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67 } };
        const WCHAR *sub = L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\InstalledSDB\\{14403409-1234-4567-89ab-cdef01234567}";
        HKEY hk = NULL;
        LONG rr = RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
        CHECK(rr == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW custom sdb (r=%ld)", (long)rr);
        if (rr == ERROR_SUCCESS && hk) {
            DWORD dtype = 0x10000u;
            RegSetValueExW(hk, L"DatabasePath", 0, REG_SZ, (const BYTE *)sdb_path, (DWORD)((wcslen(sdb_path) + 1) * sizeof(WCHAR)));
            RegSetValueExW(hk, L"DatabaseType", 0, REG_DWORD, (const BYTE *)&dtype, sizeof(dtype));
            RegCloseKey(hk);

            HANDLE pdb = pOpenGuid(NULL, &g);
            CHECK(pdb != NULL, "SdbOpenDbFromGuid >1024-WCHAR path succeeded");
            if (pdb) pCloseDb(pdb);
            pUnregDb(&g);
        }
        DeleteFileW(ext_sdb);
    }
    cleanup_deep_dirs(dirs, ndirs);
}

/* 3. oleaut32_typelib.cpp: QueryPathOfRegTypeLib & UnRegisterTypeLib >1024-WCHAR path */
static void test_oleaut32_long_typelib(void)
{
    HMODULE hOa = LoadLibraryA("oleaut32.dll");
    CHECK(hOa != NULL, "LoadLibrary oleaut32");
    if (!hOa) return;
    typedef HRESULT (WINAPI *qpath_t)(const GUID *, WORD, WORD, LCID, WCHAR **);
    typedef HRESULT (WINAPI *unreg_t)(const GUID *, WORD, WORD, LCID, int);
    typedef void (WINAPI *sfree_t)(WCHAR *);
    qpath_t pQuery = (qpath_t)GetProcAddress(hOa, "QueryPathOfRegTypeLib");
    unreg_t pUnreg = (unreg_t)GetProcAddress(hOa, "UnRegisterTypeLib");
    sfree_t pFree = (sfree_t)GetProcAddress(hOa, "SysFreeString");
    CHECK(pQuery && pUnreg && pFree, "resolve oleaut32 procs");
    if (!pQuery || !pUnreg || !pFree) return;

    GUID g = { 0x14403499, 0x2222, 0x4333, { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x09, 0x34 } };
    WCHAR long_tlb[1280];
    wcscpy(long_tlb, L"Z:\\tmp\\h34_typelib");
    while (wcslen(long_tlb) < 1150) wcscat(long_tlb, L"\\seg_0123456789abcdef_longdir");
    wcscat(long_tlb, L"\\dummy.tlb");
    CHECK(wcslen(long_tlb) > 1150, "long_tlb len=%u >1024", (unsigned)wcslen(long_tlb));

    const WCHAR *plat_key = (sizeof(void *) == 8)
        ? L"TypeLib\\{14403499-2222-4333-AABB-CCDDEEFF0934}\\1.0\\0\\win64"
        : L"TypeLib\\{14403499-2222-4333-AABB-CCDDEEFF0934}\\1.0\\0\\win32";
    int syskind = (sizeof(void *) == 8) ? 3 /* SYS_WIN64 */ : 1 /* SYS_WIN32 */;

    HKEY hk = NULL;
    LONG rr = RegCreateKeyExW(HKEY_CLASSES_ROOT, plat_key, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHECK(rr == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW TypeLib key (r=%ld)", (long)rr);
    if (rr == ERROR_SUCCESS && hk) {
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)long_tlb, (DWORD)((wcslen(long_tlb) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);

        WCHAR *bstr = NULL;
        HRESULT hr = pQuery(&g, 1, 0, 0, &bstr);
        CHECK(hr == S_OK && bstr != NULL && wcscmp(bstr, long_tlb) == 0,
              "QueryPathOfRegTypeLib >1024 chars (hr=%#lx, len=%u)",
              (unsigned long)hr, bstr ? (unsigned)wcslen(bstr) : 0u);
        if (bstr) pFree(bstr);

        hr = pUnreg(&g, 1, 0, 0, syskind);
        CHECK(hr == S_OK, "UnRegisterTypeLib >1024 chars (hr=%#lx)", (unsigned long)hr);

        /* Verify key was removed */
        HKEY chk = NULL;
        LONG cr = RegOpenKeyExW(HKEY_CLASSES_ROOT, L"TypeLib\\{14403499-2222-4333-AABB-CCDDEEFF0934}", 0, KEY_READ, &chk);
        CHECK(cr != ERROR_SUCCESS, "UnRegisterTypeLib deleted TypeLib key");
        if (chk) RegCloseKey(chk);
    }
}

/* 4. shell32_folder.cpp: desktop.ini LocalizedResourceName > 512 chars */
static void test_shell32_desktop_ini_long(void)
{
    HMODULE hS32 = LoadLibraryA("shell32.dll");
    HMODULE hOle = LoadLibraryA("ole32.dll");
    CHECK(hS32 && hOle, "LoadLibrary shell32/ole32");
    if (!hS32 || !hOle) return;
    typedef HRESULT (WINAPI *parse_dn_t)(LPCWSTR, void *, void **, DWORD, DWORD *);
    typedef HRESULT (WINAPI *get_name_t)(const void *, DWORD, WCHAR **);
    typedef void (WINAPI *co_free_t)(void *);
    parse_dn_t pParse = (parse_dn_t)GetProcAddress(hS32, "SHParseDisplayName");
    get_name_t pGetName = (get_name_t)GetProcAddress(hS32, "SHGetNameFromIDList");
    co_free_t pCoFree = (co_free_t)GetProcAddress(hOle, "CoTaskMemFree");
    CHECK(pParse && pGetName && pCoFree, "resolve shell32 PIDL procs");
    if (!pParse || !pGetName || !pCoFree) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], ini[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%sh34_dini_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    wsprintfW(ini, L"%s\\desktop.ini", dir);

    WCHAR want[680];
    for (int i = 0; i < 650; i++) want[i] = (WCHAR)(L'A' + (i % 26));
    want[650] = 0;

    WritePrivateProfileStringW(L".ShellClassInfo", L"LocalizedResourceName", want, ini);
    SetFileAttributesW(dir, FILE_ATTRIBUTE_READONLY);

    void *pidl = NULL;
    HRESULT hr = pParse(dir, NULL, &pidl, 0, NULL);
    CHECK(hr == S_OK && pidl != NULL, "SHParseDisplayName desktop.ini folder (hr=%#lx)", (unsigned long)hr);
    if (hr == S_OK && pidl) {
        WCHAR *disp = NULL;
        hr = pGetName(pidl, 0 /* SIGDN_NORMALDISPLAY */, &disp);
        CHECK(hr == S_OK && disp != NULL && wcslen(disp) == 650 && wcscmp(disp, want) == 0,
              "desktop.ini LocalizedResourceName >512 chars (hr=%#lx, got len=%u)",
              (unsigned long)hr, disp ? (unsigned)wcslen(disp) : 0u);
        if (disp) pCoFree(disp);
        pCoFree(pidl);
    }

    SetFileAttributesW(dir, FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(ini);
    RemoveDirectoryW(dir);
}

/* 5. ansi_compat.cpp: SHAddToRecentDocs(SHARD_PIDL) with >300-char path + FOLDERID_Recent */
static void test_ansi_compat_recent_docs(void)
{
    HMODULE hS32 = LoadLibraryA("shell32.dll");
    HMODULE hOle = LoadLibraryA("ole32.dll");
    if (!hS32 || !hOle) return;
    typedef HRESULT (WINAPI *parse_dn_t)(LPCWSTR, void *, void **, DWORD, DWORD *);
    typedef void (WINAPI *add_recent_t)(UINT, const void *);
    typedef HRESULT (WINAPI *get_kf_t)(const GUID *, DWORD, HANDLE, WCHAR **);
    typedef void (WINAPI *co_free_t)(void *);
    parse_dn_t pParse = (parse_dn_t)GetProcAddress(hS32, "SHParseDisplayName");
    add_recent_t pAddRec = (add_recent_t)GetProcAddress(hS32, "SHAddToRecentDocs");
    get_kf_t pGetKf = (get_kf_t)GetProcAddress(hS32, "SHGetKnownFolderPath");
    co_free_t pCoFree = (co_free_t)GetProcAddress(hOle, "CoTaskMemFree");
    CHECK(pParse && pAddRec && pGetKf && pCoFree, "resolve recent docs procs");
    if (!pParse || !pAddRec || !pGetKf || !pCoFree) return;

    static WCHAR dirs[40][1600];
    int ndirs = 0;
    WCHAR dir_path[1600] = { 0 };
    CHECK(build_deep_dir(dir_path, 1600, dirs, &ndirs, L"h34_rec", 320), "build deep dir >320 chars");

    WCHAR file_path[1700], ext_file[1720], fname[64];
    wsprintfW(fname, L"\\h34_recent_doc_%lu.txt", (unsigned long)GetCurrentProcessId());
    wcscpy(file_path, dir_path);
    wcscat(file_path, fname);
    make_ext_path(ext_file, file_path);
    HANDLE hf = CreateFileW(ext_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW long recent target");
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        void *pidl = NULL;
        HRESULT hr = pParse(file_path, NULL, &pidl, 0, NULL);
        CHECK(hr == S_OK && pidl != NULL, "SHParseDisplayName >300-char file (hr=%#lx)", (unsigned long)hr);
        if (hr == S_OK && pidl) {
            pAddRec(1 /* SHARD_PIDL */, pidl);
            pCoFree(pidl);

            static const GUID kRecent = { 0xAE50C081, 0xEBD2, 0x438A, { 0x86, 0x55, 0x8A, 0x09, 0x2E, 0x34, 0x98, 0x7A } };
            WCHAR *rec_dir = NULL;
            if (pGetKf(&kRecent, 0x8000u /* KF_FLAG_CREATE */, NULL, &rec_dir) == S_OK && rec_dir) {
                WCHAR lnk[1024];
                wsprintfW(lnk, L"%s\\h34_recent_doc_%lu.txt.lnk", rec_dir, (unsigned long)GetCurrentProcessId());
                DWORD fa = GetFileAttributesW(lnk);
                CHECK(fa != INVALID_FILE_ATTRIBUTES, "SHAddToRecentDocs(SHARD_PIDL >300 chars) created .lnk");
                DeleteFileW(lnk);
                pCoFree(rec_dir);
            } else {
                CHECK(0, "SHGetKnownFolderPath(FOLDERID_Recent) failed");
            }
        }
        DeleteFileW(ext_file);
    }
    cleanup_deep_dirs(dirs, ndirs);
}

/* 6. msi_package.cpp: folder() resolves known folders without MAX_PATH fallback */
static void test_msi_known_folders(void)
{
    HMODULE hMsi = LoadLibraryA("msi.dll");
    CHECK(hMsi != NULL, "LoadLibrary msi");
    if (!hMsi) return;
    typedef UINT (WINAPI *open_db_t)(LPCWSTR, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *open_pkg_t)(LPCWSTR, DWORD *);
    typedef UINT (WINAPI *get_prop_t)(DWORD, LPCWSTR, LPWSTR, DWORD *);
    typedef UINT (WINAPI *close_h_t)(DWORD);
    open_db_t pOpenDb = (open_db_t)GetProcAddress(hMsi, "MsiOpenDatabaseW");
    open_pkg_t pOpenPkg = (open_pkg_t)GetProcAddress(hMsi, "MsiOpenPackageW");
    get_prop_t pGetProp = (get_prop_t)GetProcAddress(hMsi, "MsiGetPropertyW");
    close_h_t pClose = (close_h_t)GetProcAddress(hMsi, "MsiCloseHandle");
    CHECK(pOpenDb && pOpenPkg && pGetProp && pClose, "resolve msi procs");
    if (!pOpenDb || !pOpenPkg || !pGetProp || !pClose) return;

    WCHAR tmp[MAX_PATH], msi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(msi_path, L"%sh34_kf_%lu.msi", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(msi_path);

    DWORD hdb = 0;
    UINT r = pOpenDb(msi_path, (LPCWSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &hdb);
    CHECK(r == ERROR_SUCCESS && hdb != 0, "MsiOpenDatabaseW create (r=%u)", r);
    if (r == ERROR_SUCCESS && hdb) {
        typedef UINT (WINAPI *get_si_t)(DWORD, LPCSTR, UINT, DWORD *);
        typedef UINT (WINAPI *set_sip_t)(DWORD, UINT, UINT, INT, FILETIME *, LPCSTR);
        typedef UINT (WINAPI *pers_si_t)(DWORD);
        typedef UINT (WINAPI *commit_t)(DWORD);
        get_si_t pGetSi = (get_si_t)GetProcAddress(hMsi, "MsiGetSummaryInformationA");
        set_sip_t pSetSip = (set_sip_t)GetProcAddress(hMsi, "MsiSummaryInfoSetPropertyA");
        pers_si_t pPersSi = (pers_si_t)GetProcAddress(hMsi, "MsiSummaryInfoPersist");
        commit_t pCommit = (commit_t)GetProcAddress(hMsi, "MsiDatabaseCommit");
        if (pGetSi && pSetSip && pPersSi) {
            DWORD hsi = 0;
            if (pGetSi(hdb, NULL, 10, &hsi) == ERROR_SUCCESS && hsi) {
                pSetSip(hsi, 1 /* PID_CODEPAGE */, 2 /* VT_I2 */, 1252, NULL, NULL);
                pSetSip(hsi, 2 /* PIDSI_TITLE */, 30 /* VT_LPSTR */, 0, NULL, "H34 Test");
                pSetSip(hsi, 7 /* PIDSI_TEMPLATE */, 30 /* VT_LPSTR */, 0, NULL, "Intel;1033");
                pSetSip(hsi, 9 /* PIDSI_REVNUMBER */, 30 /* VT_LPSTR */, 0, NULL, "{14403409-AAAA-4BBB-CCCC-DDDDDDDDDDDD}");
                pSetSip(hsi, 14 /* PIDSI_PAGECOUNT */, 3 /* VT_I4 */, 200, NULL, NULL);
                pSetSip(hsi, 15 /* PIDSI_WORDCOUNT */, 3 /* VT_I4 */, 2, NULL, NULL);
                pPersSi(hsi);
                pClose(hsi);
            }
        }
        if (pCommit) pCommit(hdb);
        pClose(hdb);

        DWORD hpkg = 0;
        r = pOpenPkg(msi_path, &hpkg);
        CHECK(r == ERROR_SUCCESS && hpkg != 0, "MsiOpenPackageW (r=%u)", r);
        if (r == ERROR_SUCCESS && hpkg) {
            const WCHAR *props[] = { L"AppDataFolder", L"LocalAppDataFolder", L"RecentFolder", L"DesktopFolder" };
            for (int i = 0; i < 4; i++) {
                WCHAR val[512] = { 0 };
                DWORD cch = 512;
                UINT pr = pGetProp(hpkg, props[i], val, &cch);
                CHECK(pr == ERROR_SUCCESS && cch > 3 && val[cch - 1] == L'\\',
                      "MSI %ls resolved via SHGetKnownFolderPath (r=%u, cch=%lu)",
                      props[i], pr, (unsigned long)cch);
            }
            pClose(hpkg);
        }
        DeleteFileW(msi_path);
    }
}

/* 7. p2_security_ext.cpp: LsaApLogonTerminated repeated calls without unbounded set leak */
static void test_msv1_0_logon_terminated(void)
{
    HMODULE hM = LoadLibraryA("msv1_0.dll");
    CHECK(hM != NULL, "LoadLibrary msv1_0");
    if (!hM) return;
    typedef void (WINAPI *term_t)(void *);
    term_t pTerm = (term_t)GetProcAddress(hM, "LsaApLogonTerminated");
    CHECK(pTerm != NULL, "resolve LsaApLogonTerminated");
    if (!pTerm) return;

    pTerm(NULL);
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (noacc) {
        pTerm(noacc);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
    for (uint64_t i = 1; i <= 20000; i++) {
        uint64_t luid = 0x100000000ULL + i;
        pTerm(&luid);
    }
}

/* 8. user32_mag_desk_ime_ext.cpp: RecordShutdownReason O(1) state + CancelShutdown */
static void test_user32_shutdown_reason(void)
{
    HMODULE hU32 = GetModuleHandleA("user32.dll");
    CHECK(hU32 != NULL, "GetModuleHandle user32");
    if (!hU32) return;
    typedef BOOL (WINAPI *rec_t)(const void *);
    typedef BOOL (WINAPI *cancel_t)(void);
    rec_t pRec = (rec_t)GetProcAddress(hU32, "RecordShutdownReason");
    cancel_t pCancel = (cancel_t)GetProcAddress(hU32, "CancelShutdown");
    CHECK(pRec && pCancel, "resolve RecordShutdownReason/CancelShutdown");
    if (!pRec || !pCancel) return;

    struct {
        DWORD cbSize;
        DWORD uFlags;
        DWORD dwReasonCode;
        DWORD dwEventType;
        WCHAR szComment[512];
        WCHAR szBugID[128];
    } full;
    memset(&full, 0, sizeof(full));
    full.cbSize = sizeof(full);
    full.uFlags = 2; /* EWX_REBOOT */
    wcscpy(full.szComment, L"H34-SC-05 stress comment");
    wcscpy(full.szBugID, L"BUG-1440");

    int ok_cnt = 0;
    for (int i = 0; i < 5000; i++) {
        full.dwReasonCode = (DWORD)i;
        if (pRec(&full)) ok_cnt++;
    }
    CHECK(ok_cnt == 5000, "RecordShutdownReason 5000x succeeded (%d/5000)", ok_cnt);
    CHECK(pCancel() == TRUE, "CancelShutdown clears pending");
    SetLastError(0);
    CHECK(pCancel() == FALSE && GetLastError() == ERROR_NO_SHUTDOWN_IN_PROGRESS,
          "CancelShutdown second call reports ERROR_NO_SHUTDOWN_IN_PROGRESS");
}

/* 9. utildll.cpp: InitializeAnonymousUserCompareList / HaveAnonymousUsersChanged O(1) */
static void test_utildll_anon_compare_list(void)
{
    HMODULE hUt = LoadLibraryA("utildll.dll");
    CHECK(hUt != NULL, "LoadLibrary utildll");
    if (!hUt) return;
    typedef BOOL (WINAPI *init_t)(void **);
    typedef BOOL (WINAPI *have_t)(void *);
    init_t pInit = (init_t)GetProcAddress(hUt, "InitializeAnonymousUserCompareList");
    have_t pHave = (have_t)GetProcAddress(hUt, "HaveAnonymousUsersChanged");
    CHECK(pInit && pHave, "resolve utildll anon list procs");
    if (!pInit || !pHave) return;

    void *first = NULL, *mid = NULL, *last = NULL;
    int ok = 0;
    for (int i = 0; i < 10000; i++) {
        void *tok = NULL;
        if (pInit(&tok) && tok != NULL) {
            if (i == 0) first = tok;
            if (i == 5000) mid = tok;
            last = tok;
            ok++;
        }
    }
    CHECK(ok == 10000 && first != mid && mid != last, "10000 distinct anon list tokens (%d)", ok);
    SetLastError(0);
    CHECK(!pHave(first) && GetLastError() == ERROR_SUCCESS, "HaveAnonymousUsersChanged(first)");
    SetLastError(0);
    CHECK(!pHave(mid) && GetLastError() == ERROR_SUCCESS, "HaveAnonymousUsersChanged(mid)");
    SetLastError(0);
    CHECK(!pHave(last) && GetLastError() == ERROR_SUCCESS, "HaveAnonymousUsersChanged(last)");
    SetLastError(0);
    CHECK(!pHave((void *)((uintptr_t)last + 1u)) && GetLastError() == ERROR_INVALID_HANDLE,
          "HaveAnonymousUsersChanged(unissued) -> ERROR_INVALID_HANDLE");
    SetLastError(0);
    CHECK(!pHave((void *)(uintptr_t)0x9999u) && GetLastError() == ERROR_INVALID_HANDLE,
          "HaveAnonymousUsersChanged(0x9999) -> ERROR_INVALID_HANDLE");
    SetLastError(0);
    CHECK(!pHave(NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "HaveAnonymousUsersChanged(NULL) -> ERROR_INVALID_PARAMETER");
}

int main(void)
{
    test_shlwapi_mime_ext();
    test_apphelp_long_sdb();
    test_oleaut32_long_typelib();
    test_shell32_desktop_ini_long();
    test_ansi_compat_recent_docs();
    test_msi_known_folders();
    test_msv1_0_logon_terminated();
    test_user32_shutdown_reason();
    test_utildll_anon_compare_list();

    if (g_fail) {
        fprintf(stderr, "TEST_H34_P2_SC09_PATHS_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H34_P2_SC09_PATHS_1440 OK\n");
    return 0;
}
