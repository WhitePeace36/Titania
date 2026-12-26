/*
 * Regression test for SIB-FIFO-OPEN Part 1 (w1440-sib-fifo-open-p1):
 * Verifies non-blocking S_ISREG rejection of FIFOs across guest-reachable
 * TypeLib, SHGetFileInfo(SHGFI_EXETYPE), PrivateProfile INI, AMD AGS,
 * SetupAPI setupapi.log (both ENXIO no-reader and !S_ISREG with-reader),
 * and MSI fd-backed blob export with a pre-existing <dst>.tmp FIFO.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void join_path(WCHAR *dst, size_t cap, const WCHAR *base, const WCHAR *rel)
{
    _snwprintf(dst, cap, L"%ls\\%ls", base, rel);
    dst[cap - 1] = 0;
    for (WCHAR *p = dst; *p; p++) {
        if (*p == L'/') *p = L'\\';
    }
}

/* 1. SIB-FIFO-OPEN-3: oleaut32_typelib.cpp file_bytes() */
static void test_typelib_fifo(const WCHAR *base)
{
    WCHAR path[MAX_PATH * 2];
    join_path(path, MAX_PATH * 2, base, L"typelib.fifo");

    ITypeLib *tl = (ITypeLib *)(uintptr_t)0x1234;
    HRESULT hr = LoadTypeLib(path, &tl);
    CHECK(hr == TYPE_E_CANTLOADLIBRARY, "LoadTypeLib(fifo) hr=0x%08lx expected TYPE_E_CANTLOADLIBRARY", (unsigned long)hr);
    CHECK(tl == NULL, "LoadTypeLib(fifo) did not null out-param");

    tl = (ITypeLib *)(uintptr_t)0x1234;
    hr = LoadTypeLibEx(path, REGKIND_NONE, &tl);
    CHECK(hr == TYPE_E_CANTLOADLIBRARY, "LoadTypeLibEx(fifo) hr=0x%08lx expected TYPE_E_CANTLOADLIBRARY", (unsigned long)hr);
    CHECK(tl == NULL, "LoadTypeLibEx(fifo) did not null out-param");
}

/* 2. SIB-FIFO-OPEN-6: shfileinfo.cpp exe_type() */
static void test_shfileinfo_fifo(const WCHAR *base)
{
    WCHAR path[MAX_PATH * 2];
    join_path(path, MAX_PATH * 2, base, L"exetype.fifo");

    SHFILEINFOW sfi;
    memset(&sfi, 0, sizeof(sfi));
    DWORD_PTR r = SHGetFileInfoW(path, 0, &sfi, sizeof(sfi), SHGFI_EXETYPE);
    CHECK(r == 0, "SHGetFileInfoW(SHGFI_EXETYPE, fifo) returned 0x%lx expected 0", (unsigned long)r);

    WCHAR self[MAX_PATH * 2];
    DWORD n = GetModuleFileNameW(NULL, self, MAX_PATH * 2);
    CHECK(n > 0, "GetModuleFileNameW failed");
    if (n > 0) {
        r = SHGetFileInfoW(self, 0, &sfi, sizeof(sfi), SHGFI_EXETYPE);
        CHECK((r & 0xFFFF) == 0x4550, "SHGetFileInfoW(SHGFI_EXETYPE, self) returned 0x%lx expected 'PE'", (unsigned long)r);
    }
}

/* 3. SIB-FIFO-OPEN-7: profile.cpp load_read() */
static void test_profile_fifo(const WCHAR *base)
{
    WCHAR fifo[MAX_PATH * 2], okini[MAX_PATH * 2];
    join_path(fifo, MAX_PATH * 2, base, L"profile.fifo");
    join_path(okini, MAX_PATH * 2, base, L"profile_ok.ini");

    WCHAR buf[128] = {0};
    DWORD n = GetPrivateProfileStringW(L"sec", L"key", L"def", buf, 128, fifo);
    CHECK(n == 3 && wcscmp(buf, L"def") == 0, "GetPrivateProfileStringW(fifo) got n=%lu '%ls'", (unsigned long)n, buf);

    memset(buf, 0, sizeof(buf));
    n = GetPrivateProfileStringW(L"sec", L"key", L"def", buf, 128, okini);
    CHECK(n == 6 && wcscmp(buf, L"val_ok") == 0, "GetPrivateProfileStringW(ok.ini) got n=%lu '%ls'", (unsigned long)n, buf);
}

/* 4. SIB-FIFO-OPEN-13: amd_ags.cpp game_version() */
static void test_amd_ags_fifo(const WCHAR *base)
{
    WCHAR dll_path[MAX_PATH * 2];
#ifdef _WIN64
    join_path(dll_path, MAX_PATH * 2, base, L"ags_dir\\amd_ags_x64.dll");
#else
    join_path(dll_path, MAX_PATH * 2, base, L"ags_dir\\amd_ags_x86.dll");
#endif
    HMODULE h = LoadLibraryW(dll_path);
    CHECK(h != NULL, "LoadLibraryW(ags fifo) failed err=%lu", (unsigned long)GetLastError());
    if (!h) return;

    typedef int (__cdecl *fn_agsGetVersionNumber)(void);
    fn_agsGetVersionNumber pVer = (fn_agsGetVersionNumber)GetProcAddress(h, "agsGetVersionNumber");
    CHECK(pVer != NULL, "GetProcAddress(agsGetVersionNumber) failed");
    if (pVer) {
        int ver = pVer();
        /* Default fallback when game_version() rejects FIFO -> AGS_MAKE_VERSION(6, 3, 1) */
        int expect = (6 << 22) | (3 << 12) | 1;
        CHECK(ver == expect, "agsGetVersionNumber(fifo) = 0x%08x expected 0x%08x", ver, expect);
    }
    FreeLibrary(h);
}

/* 5. SIB-FIFO-OPEN-16: setupapi_inf.cpp SetupOpenLog / SetupLogErrorW */
static void test_setupapi_log_fifo(void)
{
    HMODULE h = LoadLibraryW(L"setupapi.dll");
    CHECK(h != NULL, "LoadLibraryW(setupapi.dll) failed");
    if (!h) return;

    typedef BOOL (WINAPI *fn_SetupOpenLog)(BOOL);
    typedef BOOL (WINAPI *fn_SetupLogErrorW)(const WCHAR *, DWORD);
    typedef void (WINAPI *fn_SetupCloseLog)(void);
    fn_SetupOpenLog pOpen = (fn_SetupOpenLog)GetProcAddress(h, "SetupOpenLog");
    fn_SetupLogErrorW pLogW = (fn_SetupLogErrorW)GetProcAddress(h, "SetupLogErrorW");
    fn_SetupCloseLog pClose = (fn_SetupCloseLog)GetProcAddress(h, "SetupCloseLog");
    CHECK(pOpen && pLogW && pClose, "missing Setup*Log exports");
    if (!pOpen || !pLogW || !pClose) { FreeLibrary(h); return; }

    /* Phase A: C:\windows\setupapi.log is a FIFO with NO reader (ENXIO path) */
    SetLastError(0);
    BOOL ok = pOpen(FALSE);
    DWORD err = GetLastError();
    CHECK(!ok && err == ERROR_ACCESS_DENIED, "SetupOpenLog(FALSE, fifo no-reader) ok=%d err=%lu", ok, (unsigned long)err);

    SetLastError(0);
    ok = pOpen(TRUE);
    err = GetLastError();
    CHECK(!ok && err == ERROR_ACCESS_DENIED, "SetupOpenLog(TRUE, fifo no-reader) ok=%d err=%lu", ok, (unsigned long)err);

    /* Phase B: swap in FIFO WITH open reader (!S_ISREG path) */
    CHECK(MoveFileW(L"C:\\windows\\setupapi.log", L"C:\\windows\\setupapi_nr.fifo"), "move nr fifo aside err=%lu", (unsigned long)GetLastError());
    CHECK(MoveFileW(L"C:\\windows\\setupapi_rw.fifo", L"C:\\windows\\setupapi.log"), "move rw fifo in err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    ok = pOpen(FALSE);
    err = GetLastError();
    CHECK(!ok && err == ERROR_ACCESS_DENIED, "SetupOpenLog(FALSE, fifo with-reader) ok=%d err=%lu", ok, (unsigned long)err);

    /* Phase C: remove FIFO -> regular SetupOpenLog + SetupLogErrorW succeed */
    CHECK(MoveFileW(L"C:\\windows\\setupapi.log", L"C:\\windows\\setupapi_rw.fifo"), "move rw fifo back err=%lu", (unsigned long)GetLastError());
    ok = pOpen(TRUE);
    CHECK(ok, "SetupOpenLog(TRUE, regular) failed err=%lu", (unsigned long)GetLastError());
    if (ok) {
        CHECK(pLogW(L"regular_ok", 0 /* LogSevInformation */), "SetupLogErrorW(regular) failed err=%lu", (unsigned long)GetLastError());

        /* Phase D: swap no-reader FIFO back while log refcount > 0 -> SetupLogErrorW ENXIO path */
        CHECK(DeleteFileW(L"C:\\windows\\setupapi.log"), "delete regular setupapi.log err=%lu", (unsigned long)GetLastError());
        CHECK(MoveFileW(L"C:\\windows\\setupapi_nr.fifo", L"C:\\windows\\setupapi.log"), "restore nr fifo err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        BOOL lok = pLogW(L"fifo_no_reader", 1 /* LogSevWarning */);
        err = GetLastError();
        CHECK(!lok && err == ERROR_ACCESS_DENIED, "SetupLogErrorW(fifo no-reader) ok=%d err=%lu", lok, (unsigned long)err);

        /* Phase E: swap with-reader FIFO in -> SetupLogErrorW !S_ISREG path */
        CHECK(MoveFileW(L"C:\\windows\\setupapi.log", L"C:\\windows\\setupapi_nr.fifo"), "move nr fifo err=%lu", (unsigned long)GetLastError());
        CHECK(MoveFileW(L"C:\\windows\\setupapi_rw.fifo", L"C:\\windows\\setupapi.log"), "move rw fifo err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        lok = pLogW(L"fifo_with_reader", 2 /* LogSevError */);
        err = GetLastError();
        CHECK(!lok && err == ERROR_ACCESS_DENIED, "SetupLogErrorW(fifo with-reader) ok=%d err=%lu", lok, (unsigned long)err);

        pClose();
    }
    FreeLibrary(h);
}

/* 6. SIB-FIFO-OPEN-17: msi_ext.cpp export_fd_blob_to_file() */
typedef unsigned long MSIHANDLE_;
static void test_msi_export_tmp_fifo(const WCHAR *base)
{
    HMODULE h = LoadLibraryW(L"msi.dll");
    CHECK(h != NULL, "LoadLibraryW(msi.dll) failed");
    if (!h) return;

    typedef UINT (WINAPI *fn_MsiOpenDatabaseW)(const WCHAR *, const WCHAR *, MSIHANDLE_ *);
    typedef UINT (WINAPI *fn_MsiDatabaseOpenViewW)(MSIHANDLE_, const WCHAR *, MSIHANDLE_ *);
    typedef UINT (WINAPI *fn_MsiViewExecute)(MSIHANDLE_, MSIHANDLE_);
    typedef UINT (WINAPI *fn_MsiViewClose)(MSIHANDLE_);
    typedef MSIHANDLE_ (WINAPI *fn_MsiCreateRecord)(unsigned int);
    typedef UINT (WINAPI *fn_MsiRecordSetStringW)(MSIHANDLE_, unsigned int, const WCHAR *);
    typedef UINT (WINAPI *fn_MsiRecordSetStreamW)(MSIHANDLE_, unsigned int, const WCHAR *);
    typedef UINT (WINAPI *fn_MsiDatabaseExportW)(MSIHANDLE_, const WCHAR *, const WCHAR *, const WCHAR *);
    typedef UINT (WINAPI *fn_MsiCloseHandle)(MSIHANDLE_);

    fn_MsiOpenDatabaseW pOpenDb = (fn_MsiOpenDatabaseW)GetProcAddress(h, "MsiOpenDatabaseW");
    fn_MsiDatabaseOpenViewW pOpenView = (fn_MsiDatabaseOpenViewW)GetProcAddress(h, "MsiDatabaseOpenViewW");
    fn_MsiViewExecute pExec = (fn_MsiViewExecute)GetProcAddress(h, "MsiViewExecute");
    fn_MsiViewClose pViewClose = (fn_MsiViewClose)GetProcAddress(h, "MsiViewClose");
    fn_MsiCreateRecord pCreateRec = (fn_MsiCreateRecord)GetProcAddress(h, "MsiCreateRecord");
    fn_MsiRecordSetStringW pSetStr = (fn_MsiRecordSetStringW)GetProcAddress(h, "MsiRecordSetStringW");
    fn_MsiRecordSetStreamW pSetStream = (fn_MsiRecordSetStreamW)GetProcAddress(h, "MsiRecordSetStreamW");
    fn_MsiDatabaseExportW pExport = (fn_MsiDatabaseExportW)GetProcAddress(h, "MsiDatabaseExportW");
    fn_MsiCloseHandle pClose = (fn_MsiCloseHandle)GetProcAddress(h, "MsiCloseHandle");

    CHECK(pOpenDb && pOpenView && pExec && pViewClose && pCreateRec && pSetStr && pSetStream && pExport && pClose,
          "missing MSI exports");
    if (!pOpenDb || !pOpenView || !pExec || !pViewClose || !pCreateRec || !pSetStr || !pSetStream || !pExport || !pClose) {
        FreeLibrary(h);
        return;
    }

    WCHAR db_path[MAX_PATH * 2], blob_path[MAX_PATH * 2], out_dir[MAX_PATH * 2], out_ibd[MAX_PATH * 2];
    join_path(db_path, MAX_PATH * 2, base, L"test.msi");
    join_path(blob_path, MAX_PATH * 2, base, L"msi_blob.bin");
    join_path(out_dir, MAX_PATH * 2, base, L"msi_out");
    join_path(out_ibd, MAX_PATH * 2, base, L"msi_out\\BinTab\\k1.ibd");

    MSIHANDLE_ db = 0, view = 0, rec = 0;
    /* MSIDBOPEN_CREATE = (LPCWSTR)3 */
    UINT rc = pOpenDb(db_path, (const WCHAR *)(uintptr_t)3, &db);
    CHECK(rc == ERROR_SUCCESS && db != 0, "MsiOpenDatabaseW rc=%u", rc);
    if (rc != ERROR_SUCCESS || !db) { FreeLibrary(h); return; }

    rc = pOpenView(db, L"CREATE TABLE `BinTab` (`Name` CHAR(64) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`)", &view);
    CHECK(rc == ERROR_SUCCESS, "CREATE TABLE BinTab open view rc=%u", rc);
    if (rc == ERROR_SUCCESS) {
        CHECK(pExec(view, 0) == ERROR_SUCCESS, "CREATE TABLE BinTab exec");
        pViewClose(view);
        pClose(view);
        view = 0;
    }

    rec = pCreateRec(2);
    CHECK(rec != 0, "MsiCreateRecord failed");
    if (rec) {
        CHECK(pSetStr(rec, 1, L"k1") == ERROR_SUCCESS, "MsiRecordSetStringW");
        /* > 64 MiB regular file creates fd-backed Blob -> hits export_fd_blob_to_file */
        rc = pSetStream(rec, 2, blob_path);
        CHECK(rc == ERROR_SUCCESS, "MsiRecordSetStreamW(>64MiB) rc=%u", rc);
        rc = pOpenView(db, L"INSERT INTO `BinTab` (`Name`, `Data`) VALUES (?, ?)", &view);
        CHECK(rc == ERROR_SUCCESS, "INSERT BinTab open view rc=%u", rc);
        if (rc == ERROR_SUCCESS) {
            CHECK(pExec(view, rec) == ERROR_SUCCESS, "INSERT BinTab exec");
            pViewClose(view);
            pClose(view);
            view = 0;
        }
        pClose(rec);
    }

    /* Pre-existing FIFO at msi_out/BinTab/k1.ibd.tmp must NOT hang MsiDatabaseExportW */
    rc = pExport(db, L"BinTab", out_dir, L"BinTab.idt");
    CHECK(rc == ERROR_SUCCESS, "MsiDatabaseExportW(with k1.ibd.tmp FIFO) rc=%u", rc);
    pClose(db);

    HANDLE fh = CreateFileW(out_ibd, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "exported k1.ibd missing err=%lu", (unsigned long)GetLastError());
    if (fh != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz;
        CHECK(GetFileSizeEx(fh, &sz) && sz.QuadPart == 67108865LL,
              "exported k1.ibd size=%lld expected 67108865", (long long)sz.QuadPart);
        char head[8] = {0}, tail[8] = {0};
        DWORD got = 0;
        CHECK(ReadFile(fh, head, 8, &got, NULL) && got == 8 && memcmp(head, "MSIBLOB0", 8) == 0,
              "exported k1.ibd head mismatch");
        LARGE_INTEGER off;
        off.QuadPart = 67108865LL - 8;
        CHECK(SetFilePointerEx(fh, off, NULL, FILE_BEGIN) &&
              ReadFile(fh, tail, 8, &got, NULL) && got == 8 && memcmp(tail, "ENDMAGIC", 8) == 0,
              "exported k1.ibd tail mismatch");
        CloseHandle(fh);
    }
    FreeLibrary(h);
}

/* 7. R1 regression: 4 KiB-commit guest thread calling modified guest-reachable paths
 *    (TypeLib, SHGetFileInfo, PrivateProfile, AMD AGS, LoadLibrary -> proton manifest). */
static DWORD WINAPI small_stack_worker(LPVOID arg)
{
    const WCHAR *base = (const WCHAR *)arg;
    test_typelib_fifo(base);
    test_shfileinfo_fifo(base);
    test_profile_fifo(base);
    test_amd_ags_fifo(base);
    HMODULE m = LoadLibraryW(L"nonexistent_proton_probe_1440.dll");
    CHECK(m == NULL, "unexpected nonexistent_proton_probe_1440.dll handle");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: test_sib_fifo_open_p1_1440.exe <Z:\\path\\to\\tmpdir>\n");
        return 2;
    }
    WCHAR base[MAX_PATH * 2];
    if (!MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, base, MAX_PATH * 2)) {
        fprintf(stderr, "bad argv[1]\n");
        return 2;
    }
    HANDLE th = CreateThread(NULL, 4096, small_stack_worker, base, 0, NULL);
    CHECK(th != NULL, "CreateThread(4096 commit) failed err=%lu", (unsigned long)GetLastError());
    if (th) {
        DWORD w = WaitForSingleObject(th, 15000);
        CHECK(w == WAIT_OBJECT_0, "small_stack_worker wait=%lu", (unsigned long)w);
        CloseHandle(th);
    }
    test_setupapi_log_fifo();
    test_msi_export_tmp_fifo(base);

    if (g_fails) {
        fprintf(stderr, "TEST_SIB_FIFO_OPEN_P1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_FIFO_OPEN_P1_1440 OK\n");
    return 0;
}
