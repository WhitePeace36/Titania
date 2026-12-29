/*
 * Dual-arch regression test for Bug Hunt 32 Code Unification wave w1440-h32-unify-sh2
 * (H32-UNIFY-10 batch 2: unify 17 duplicate shared_ptr control-block allocators onto
 * src/util/try_shared.h tt::try_make_shared).
 *
 * Exercises migrated tt::try_make_shared paths across:
 *   1. dirwatch.cpp           (ReadDirectoryChangesW overlapped dw_drain)
 *   2. propsheet.cpp          (CreatePropertySheetPageW / DestroyPropertySheetPage)
 *   3. ole32_storage.cpp +
 *      ole32_propset.cpp      (StgCreateStorageEx transacted Scope + Revert + IPropertySetStorage/OwnedPV/PropEnum)
 *   4. msi_db.cpp + msi_ext.cpp + msi_patch.cpp
 *                             (MSI DB create/query/virtual tables/streams/SummaryInfo, IDT export/import/merge,
 *                              transform generate/apply)
 *   5. ntdll_obj.cpp +
 *      ntdll_syscalls_ext.cpp (NtCreateDirectoryObject/NtQueryDirectoryObject + NtAlpcCreatePort)
 *   6. rpc_rt.cpp +
 *      rpcrt4_ext.cpp         (RpcServerRegisterIfEx/UnregisterIf, RpcSs*Allocate, I_RpcRequestMutex)
 *   7. process_env.cpp        (GetShortPathNameW CiShortNames cache)
 *   8. kernelbase_state_ext.cpp (OpenStateExplicit/CreateStateContainer/Write/ReadStateContainerValue)
 *   9. p3_adsldpc.cpp         (adsldpc!LdapOpenObject / LdapCloseObject)
 *  10. p3_nobuiltin_b.cpp     (slbcsp!CPAcquireContext / CPCreateHash / CPDuplicateHash)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <propidl.h>
#include <prsht.h>
#include <rpc.h>
#include <rpcdcep.h>
#include <winternl.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void make_temp_dir(WCHAR *out, DWORD cap, const WCHAR *tag)
{
    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    _snwprintf(out, cap, L"%s%s_%lu_%lu", tmp, tag,
               (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    out[cap - 1] = 0;
    CreateDirectoryW(out, NULL);
}

static void delete_dir_tree(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH];
    _snwprintf(pat, MAX_PATH, L"%s\\*", dir);
    pat[MAX_PATH - 1] = 0;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            WCHAR sub[MAX_PATH];
            _snwprintf(sub, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
            sub[MAX_PATH - 1] = 0;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                delete_dir_tree(sub);
            else
                DeleteFileW(sub);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

/* ================================================================== 1. dirwatch.cpp */
static void test_dirwatch(const WCHAR *base)
{
    WCHAR dir[MAX_PATH];
    _snwprintf(dir, MAX_PATH, L"%s\\dw", base);
    CHECK(CreateDirectoryW(dir, NULL), "dirwatch mkdir");

    HANDLE hdir = CreateFileW(dir, FILE_LIST_DIRECTORY,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hdir != INVALID_HANDLE_VALUE, "dirwatch open");
    if (hdir == INVALID_HANDLE_VALUE) return;

    BYTE buf[1024];
    memset(buf, 0, sizeof buf);
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ov.hEvent != NULL, "dirwatch event");

    DWORD bytes = 0;
    BOOL ok = ReadDirectoryChangesW(hdir, buf, sizeof buf, FALSE,
                                    FILE_NOTIFY_CHANGE_FILE_NAME, &bytes, &ov, NULL);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING, "ReadDirectoryChangesW err=%lu", GetLastError());

    WCHAR fpath[MAX_PATH];
    _snwprintf(fpath, MAX_PATH, L"%s\\hello.txt", dir);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "dirwatch create file");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    DWORD w = WaitForSingleObject(ov.hEvent, 5000);
    CHECK(w == WAIT_OBJECT_0, "dirwatch wait=%lu", w);
    DWORD got = 0;
    CHECK(GetOverlappedResult(hdir, &ov, &got, FALSE) && got > 0, "dirwatch result got=%lu", got);

    CloseHandle(ov.hEvent);
    CloseHandle(hdir);
}

/* ================================================================== 2. propsheet.cpp */
static INT_PTR CALLBACK dummy_dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)h; (void)m; (void)w; (void)l;
    return FALSE;
}

static void test_propsheet(void)
{
    static const BYTE dlg_tmpl[32] = {
        /* minimal DLGTEMPLATE: style, exstyle, cdit=0, x,y,cx,cy, menu=0, class=0, title=0 */
        0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00,
        0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    PROPSHEETPAGEW psp;
    memset(&psp, 0, sizeof psp);
    psp.dwSize = sizeof psp;
    psp.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE;
    psp.pResource = (LPCDLGTEMPLATEW)dlg_tmpl;
    psp.pfnDlgProc = dummy_dlg_proc;
    psp.pszTitle = L"UnifyPage";

    HPROPSHEETPAGE h1 = CreatePropertySheetPageW(&psp);
    HPROPSHEETPAGE h2 = CreatePropertySheetPageW(&psp);
    CHECK(h1 != NULL && h2 != NULL && h1 != h2, "CreatePropertySheetPageW");
    if (h1) CHECK(DestroyPropertySheetPage(h1), "DestroyPropertySheetPage h1");
    if (h2) CHECK(DestroyPropertySheetPage(h2), "DestroyPropertySheetPage h2");

    /* Undersized dwSize must fail cleanly without crashing */
    psp.dwSize = 8;
    CHECK(CreatePropertySheetPageW(&psp) == NULL, "undersized PROPSHEETPAGEW rejected");
}

/* ================================================================== 3. ole32_storage + ole32_propset */
static const GUID TEST_FMTID =
    { 0x91827364, 0x55AA, 0x4B1C, { 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 } };

static void test_ole32_storage_propset(const WCHAR *base)
{
    WCHAR stg_path[MAX_PATH];
    _snwprintf(stg_path, MAX_PATH, L"%s\\propset.stg", base);

    IStorage *stg = NULL;
    HRESULT hr = StgCreateStorageEx(stg_path,
                                    STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED,
                                    STGFMT_STORAGE, 0, NULL, NULL, &IID_IStorage, (void **)&stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateStorageEx hr=0x%lx", hr);
    if (!stg) return;

    IPropertySetStorage *pss = NULL;
    hr = IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss);
    CHECK(SUCCEEDED(hr) && pss != NULL, "QI IPropertySetStorage hr=0x%lx", hr);

    if (pss) {
        IPropertyStorage *ps = NULL;
        hr = IPropertySetStorage_Create(pss, &TEST_FMTID, NULL, PROPSETFLAG_DEFAULT,
                                        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
        CHECK(SUCCEEDED(hr) && ps != NULL, "IPropertySetStorage::Create hr=0x%lx", hr);
        if (ps) {
            PROPSPEC spec[2];
            PROPVARIANT val[2];
            memset(spec, 0, sizeof spec);
            memset(val, 0, sizeof val);
            spec[0].ulKind = PRSPEC_PROPID;
            spec[0].propid = 2;
            val[0].vt = VT_UI4;
            val[0].ulVal = 0x1440u;

            spec[1].ulKind = PRSPEC_PROPID;
            spec[1].propid = 3;
            val[1].vt = VT_LPWSTR;
            val[1].pwszVal = (LPWSTR)L"unify-sh2";

            hr = IPropertyStorage_WriteMultiple(ps, 2, spec, val, PID_FIRST_USABLE);
            CHECK(SUCCEEDED(hr), "WriteMultiple hr=0x%lx", hr);

            IEnumSTATPROPSTG *en = NULL;
            hr = IPropertyStorage_Enum(ps, &en);
            CHECK(SUCCEEDED(hr) && en != NULL, "IPropertyStorage::Enum hr=0x%lx", hr);
            if (en) {
                STATPROPSTG stat[4];
                ULONG fetched = 0;
                hr = IEnumSTATPROPSTG_Next(en, 4, stat, &fetched);
                CHECK(SUCCEEDED(hr) && fetched == 2, "Enum Next fetched=%lu", fetched);
                for (ULONG i = 0; i < fetched; i++)
                    if (stat[i].lpwstrName) CoTaskMemFree(stat[i].lpwstrName);
                IEnumSTATPROPSTG_Release(en);
            }

            hr = IPropertyStorage_Commit(ps, STGC_DEFAULT);
            CHECK(SUCCEEDED(hr), "IPropertyStorage::Commit hr=0x%lx", hr);
            IPropertyStorage_Release(ps);
        }

        hr = IStorage_Commit(stg, STGC_DEFAULT);
        CHECK(SUCCEEDED(hr), "IStorage::Commit hr=0x%lx", hr);

        /* Exercise transacted IStorage::Revert (ole32_storage.cpp Scope re-alloc) */
        IStream *tmp_stm = NULL;
        hr = IStorage_CreateStream(stg, L"RevertMe",
                                   STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE,
                                   0, 0, &tmp_stm);
        CHECK(SUCCEEDED(hr) && tmp_stm != NULL, "CreateStream RevertMe hr=0x%lx", hr);
        if (tmp_stm) IStream_Release(tmp_stm);

        hr = IStorage_Revert(stg);
        CHECK(SUCCEEDED(hr), "IStorage::Revert hr=0x%lx", hr);

        IStream *check_stm = NULL;
        hr = IStorage_OpenStream(stg, L"RevertMe", NULL,
                                 STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &check_stm);
        CHECK(FAILED(hr), "Reverted stream must not exist");
        if (check_stm) IStream_Release(check_stm);

        /* Re-open committed property set and verify values survived Revert */
        IPropertyStorage *ps2 = NULL;
        hr = IPropertySetStorage_Open(pss, &TEST_FMTID,
                                      STGM_READ | STGM_SHARE_EXCLUSIVE, &ps2);
        CHECK(SUCCEEDED(hr) && ps2 != NULL, "IPropertySetStorage::Open after Revert hr=0x%lx", hr);
        if (ps2) {
            PROPSPEC spec;
            PROPVARIANT out;
            spec.ulKind = PRSPEC_PROPID;
            spec.propid = 2;
            PropVariantInit(&out);
            hr = IPropertyStorage_ReadMultiple(ps2, 1, &spec, &out);
            CHECK(SUCCEEDED(hr) && out.vt == VT_UI4 && out.ulVal == 0x1440u,
                  "ReadMultiple vt=%u val=0x%lx", out.vt, out.ulVal);
            PropVariantClear(&out);
            IPropertyStorage_Release(ps2);
        }

        IPropertySetStorage_Release(pss);
    }
    IStorage_Release(stg);
}

/* ================================================================== 4. msi_db + msi_ext + msi_patch */
typedef unsigned long MSIH;
typedef UINT (WINAPI *pMsiOpenDatabaseW)(LPCWSTR, LPCWSTR, MSIH *);
typedef UINT (WINAPI *pMsiDatabaseCommit)(MSIH);
typedef UINT (WINAPI *pMsiCloseHandle)(MSIH);
typedef UINT (WINAPI *pMsiDatabaseOpenViewW)(MSIH, LPCWSTR, MSIH *);
typedef UINT (WINAPI *pMsiViewExecute)(MSIH, MSIH);
typedef UINT (WINAPI *pMsiViewFetch)(MSIH, MSIH *);
typedef UINT (WINAPI *pMsiViewClose)(MSIH);
typedef MSIH (WINAPI *pMsiCreateRecord)(UINT);
typedef UINT (WINAPI *pMsiRecordSetStringW)(MSIH, UINT, LPCWSTR);
typedef UINT (WINAPI *pMsiRecordSetInteger)(MSIH, UINT, int);
typedef UINT (WINAPI *pMsiRecordSetStreamW)(MSIH, UINT, LPCWSTR);
typedef UINT (WINAPI *pMsiRecordReadStream)(MSIH, UINT, char *, DWORD *);
typedef UINT (WINAPI *pMsiRecordGetStringW)(MSIH, UINT, LPWSTR, DWORD *);
typedef UINT (WINAPI *pMsiGetSummaryInformationW)(MSIH, LPCWSTR, UINT, MSIH *);
typedef UINT (WINAPI *pMsiSummaryInfoSetPropertyW)(MSIH, UINT, UINT, INT, FILETIME *, LPCWSTR);
typedef UINT (WINAPI *pMsiSummaryInfoPersist)(MSIH);
typedef UINT (WINAPI *pMsiDatabaseExportW)(MSIH, LPCWSTR, LPCWSTR, LPCWSTR);
typedef UINT (WINAPI *pMsiDatabaseImportW)(MSIH, LPCWSTR, LPCWSTR);
typedef UINT (WINAPI *pMsiDatabaseMergeW)(MSIH, MSIH, LPCWSTR);
typedef UINT (WINAPI *pMsiDatabaseGenerateTransformW)(MSIH, MSIH, LPCWSTR, int, int);
typedef UINT (WINAPI *pMsiDatabaseApplyTransformW)(MSIH, LPCWSTR, int);

static void test_msi(const WCHAR *base)
{
    HMODULE msi = LoadLibraryA("msi.dll");
    CHECK(msi != NULL, "LoadLibrary msi.dll");
    if (!msi) return;

    pMsiOpenDatabaseW fOpen = (pMsiOpenDatabaseW)GetProcAddress(msi, "MsiOpenDatabaseW");
    pMsiDatabaseCommit fCommit = (pMsiDatabaseCommit)GetProcAddress(msi, "MsiDatabaseCommit");
    pMsiCloseHandle fClose = (pMsiCloseHandle)GetProcAddress(msi, "MsiCloseHandle");
    pMsiDatabaseOpenViewW fOpenView = (pMsiDatabaseOpenViewW)GetProcAddress(msi, "MsiDatabaseOpenViewW");
    pMsiViewExecute fExec = (pMsiViewExecute)GetProcAddress(msi, "MsiViewExecute");
    pMsiViewFetch fFetch = (pMsiViewFetch)GetProcAddress(msi, "MsiViewFetch");
    pMsiViewClose fVClose = (pMsiViewClose)GetProcAddress(msi, "MsiViewClose");
    pMsiCreateRecord fRec = (pMsiCreateRecord)GetProcAddress(msi, "MsiCreateRecord");
    pMsiRecordSetStringW fRecStr = (pMsiRecordSetStringW)GetProcAddress(msi, "MsiRecordSetStringW");
    pMsiRecordSetStreamW fRecStm = (pMsiRecordSetStreamW)GetProcAddress(msi, "MsiRecordSetStreamW");
    pMsiRecordReadStream fRecRd = (pMsiRecordReadStream)GetProcAddress(msi, "MsiRecordReadStream");
    pMsiRecordGetStringW fRecGetStr = (pMsiRecordGetStringW)GetProcAddress(msi, "MsiRecordGetStringW");
    pMsiGetSummaryInformationW fSum = (pMsiGetSummaryInformationW)GetProcAddress(msi, "MsiGetSummaryInformationW");
    pMsiSummaryInfoSetPropertyW fSumSet = (pMsiSummaryInfoSetPropertyW)GetProcAddress(msi, "MsiSummaryInfoSetPropertyW");
    pMsiSummaryInfoPersist fSumPers = (pMsiSummaryInfoPersist)GetProcAddress(msi, "MsiSummaryInfoPersist");
    pMsiDatabaseExportW fExport = (pMsiDatabaseExportW)GetProcAddress(msi, "MsiDatabaseExportW");
    pMsiDatabaseImportW fImport = (pMsiDatabaseImportW)GetProcAddress(msi, "MsiDatabaseImportW");
    pMsiDatabaseMergeW fMerge = (pMsiDatabaseMergeW)GetProcAddress(msi, "MsiDatabaseMergeW");
    pMsiDatabaseGenerateTransformW fGenTr = (pMsiDatabaseGenerateTransformW)GetProcAddress(msi, "MsiDatabaseGenerateTransformW");
    pMsiDatabaseApplyTransformW fAppTr = (pMsiDatabaseApplyTransformW)GetProcAddress(msi, "MsiDatabaseApplyTransformW");

    CHECK(fOpen && fCommit && fClose && fOpenView && fExec && fFetch && fVClose &&
          fRec && fRecStr && fRecStm && fRecRd && fRecGetStr &&
          fSum && fSumSet && fSumPers && fExport && fImport && fMerge && fGenTr && fAppTr,
          "msi exports resolved");
    if (!fOpen || !fGenTr || !fAppTr) { FreeLibrary(msi); return; }

    WCHAR db1_path[MAX_PATH], db2_path[MAX_PATH], db3_path[MAX_PATH], mst_path[MAX_PATH];
    WCHAR bin_path[MAX_PATH], idt_dir[MAX_PATH];
    _snwprintf(db1_path, MAX_PATH, L"%s\\db1.msi", base);
    _snwprintf(db2_path, MAX_PATH, L"%s\\db2.msi", base);
    _snwprintf(db3_path, MAX_PATH, L"%s\\db3.msi", base);
    _snwprintf(mst_path, MAX_PATH, L"%s\\diff.mst", base);
    _snwprintf(bin_path, MAX_PATH, L"%s\\payload.bin", base);
    _snwprintf(idt_dir, MAX_PATH, L"%s\\idt", base);
    CreateDirectoryW(idt_dir, NULL);

    HANDLE hb = CreateFileW(bin_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hb != INVALID_HANDLE_VALUE, "msi payload.bin create");
    if (hb != INVALID_HANDLE_VALUE) {
        const char data[] = "MSI_TRY_SHARED_PAYLOAD_1440";
        DWORD wr = 0;
        WriteFile(hb, data, (DWORD)(sizeof(data) - 1), &wr, NULL);
        CloseHandle(hb);
    }

    /* DB1: table + rows + binary stream + SummaryInfo */
    MSIH db1 = 0;
    UINT r = fOpen(db1_path, (LPCWSTR)(ULONG_PTR)4 /* MSIDBOPEN_CREATEDIRECT */, &db1);
    CHECK(r == 0 && db1 != 0, "MsiOpenDatabaseW db1 r=%u", r);
    if (db1) {
        MSIH v = 0;
        r = fOpenView(db1, L"CREATE TABLE `Props` (`Key` CHAR(64) NOT NULL, `Val` CHAR(64), `Bin` OBJECT PRIMARY KEY `Key`)", &v);
        CHECK(r == 0, "CREATE TABLE Props r=%u", r);
        if (v) { CHECK(fExec(v, 0) == 0, "exec CREATE"); fVClose(v); fClose(v); }

        v = 0;
        r = fOpenView(db1, L"INSERT INTO `Props` (`Key`, `Val`, `Bin`) VALUES (?, ?, ?)", &v);
        CHECK(r == 0, "prepare INSERT r=%u", r);
        if (v) {
            MSIH rec = fRec(3);
            fRecStr(rec, 1, L"K1");
            fRecStr(rec, 2, L"V1");
            fRecStm(rec, 3, bin_path);
            CHECK(fExec(v, rec) == 0, "exec INSERT K1");
            fClose(rec);
            fVClose(v);
            fClose(v);
        }

        /* Query virtual _Tables / _Columns / _Streams (msi_db.cpp virtual rows) */
        v = 0;
        if (fOpenView(db1, L"SELECT `Name` FROM `_Tables`", &v) == 0) {
            CHECK(fExec(v, 0) == 0, "exec _Tables");
            MSIH fr = 0;
            int cnt = 0;
            while (fFetch(v, &fr) == 0) { cnt++; fClose(fr); }
            CHECK(cnt >= 1, "_Tables rows=%d", cnt);
            fVClose(v);
            fClose(v);
        }

        /* SummaryInfo */
        MSIH si = 0;
        CHECK(fSum(db1, NULL, 4, &si) == 0 && si != 0, "MsiGetSummaryInformationW");
        if (si) {
            CHECK(fSumSet(si, 2 /* PID_TITLE */, VT_LPSTR, 0, NULL, L"H32Unify") == 0, "SummaryInfoSet");
            CHECK(fSumPers(si) == 0, "SummaryInfoPersist");
            fClose(si);
        }

        CHECK(fCommit(db1) == 0, "MsiDatabaseCommit db1");
        CHECK(fExport(db1, L"Props", idt_dir, L"Props.idt") == 0, "MsiDatabaseExportW");
    }

    /* DB2: import IDT (msi_ext.cpp) and add second row for transform + merge */
    MSIH db2 = 0;
    r = fOpen(db2_path, (LPCWSTR)(ULONG_PTR)4, &db2);
    CHECK(r == 0 && db2 != 0, "MsiOpenDatabaseW db2 r=%u", r);
    if (db2) {
        CHECK(fImport(db2, idt_dir, L"Props.idt") == 0, "MsiDatabaseImportW");
        MSIH v = 0;
        if (fOpenView(db2, L"INSERT INTO `Props` (`Key`, `Val`) VALUES ('K2', 'V2')", &v) == 0) {
            CHECK(fExec(v, 0) == 0, "exec INSERT K2");
            fVClose(v);
            fClose(v);
        }
        CHECK(fCommit(db2) == 0, "MsiDatabaseCommit db2");

        /* Transform DB2 vs DB1, then apply to DB1 (msi_patch.cpp) */
        if (db1) {
            CHECK(fGenTr(db2, db1, mst_path, 0, 0) == 0, "MsiDatabaseGenerateTransformW");
            CHECK(fAppTr(db1, mst_path, 0x3F) == 0, "MsiDatabaseApplyTransformW");

            /* Verify K2 row now exists in db1 */
            v = 0;
            if (fOpenView(db1, L"SELECT `Val` FROM `Props` WHERE `Key` = 'K2'", &v) == 0) {
                CHECK(fExec(v, 0) == 0, "exec SELECT K2");
                MSIH fr = 0;
                CHECK(fFetch(v, &fr) == 0 && fr != 0, "fetch K2 after ApplyTransform");
                if (fr) {
                    WCHAR val[32];
                    DWORD cch = 32;
                    CHECK(fRecGetStr(fr, 1, val, &cch) == 0 && wcscmp(val, L"V2") == 0, "K2 val");
                    fClose(fr);
                }
                fVClose(v);
                fClose(v);
            }
        }

        /* Merge db2 into fresh db3 (msi_ext.cpp MsiDatabaseMergeW) */
        MSIH db3 = 0;
        if (fOpen(db3_path, (LPCWSTR)(ULONG_PTR)4, &db3) == 0 && db3) {
            CHECK(fMerge(db3, db2, L"_MergeErr") == 0, "MsiDatabaseMergeW");
            v = 0;
            if (fOpenView(db3, L"SELECT `Bin` FROM `Props` WHERE `Key` = 'K1'", &v) == 0) {
                CHECK(fExec(v, 0) == 0, "exec SELECT Bin");
                MSIH fr = 0;
                CHECK(fFetch(v, &fr) == 0 && fr != 0, "fetch Bin after Merge");
                if (fr) {
                    char rbuf[64];
                    DWORD rlen = sizeof rbuf;
                    CHECK(fRecRd(fr, 1, rbuf, &rlen) == 0 && rlen == 27 &&
                          memcmp(rbuf, "MSI_TRY_SHARED_PAYLOAD_1440", 27) == 0,
                          "merged binary stream rlen=%lu", rlen);
                    fClose(fr);
                }
                fVClose(v);
                fClose(v);
            }
            fClose(db3);
        }

        fClose(db2);
    }
    if (db1) fClose(db1);
    FreeLibrary(msi);
}

/* ================================================================== 5. ntdll_obj + ntdll_syscalls_ext */
typedef NTSTATUS (NTAPI *pNtCreateDirectoryObject)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (NTAPI *pNtQueryDirectoryObject)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
typedef NTSTATUS (NTAPI *pNtAlpcCreatePort)(PHANDLE, POBJECT_ATTRIBUTES, PVOID);
typedef NTSTATUS (NTAPI *pNtClose)(HANDLE);

static void test_ntdll_obj_and_alpc(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandle ntdll");
    if (!ntdll) return;

    pNtCreateDirectoryObject fCreateDir = (pNtCreateDirectoryObject)GetProcAddress(ntdll, "NtCreateDirectoryObject");
    pNtQueryDirectoryObject fQueryDir = (pNtQueryDirectoryObject)GetProcAddress(ntdll, "NtQueryDirectoryObject");
    pNtAlpcCreatePort fAlpcCreate = (pNtAlpcCreatePort)GetProcAddress(ntdll, "NtAlpcCreatePort");
    pNtClose fNtClose = (pNtClose)GetProcAddress(ntdll, "NtClose");

    CHECK(fCreateDir && fQueryDir && fAlpcCreate && fNtClose, "ntdll obj/alpc exports");
    if (!fCreateDir || !fQueryDir || !fAlpcCreate || !fNtClose) return;

    WCHAR dname[64];
    _snwprintf(dname, 64, L"\\BaseNamedObjects\\H32UnifyDir_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING us;
    us.Buffer = dname;
    us.Length = (USHORT)(wcslen(dname) * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));

    OBJECT_ATTRIBUTES oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &us;

    HANDLE hdir = NULL;
    NTSTATUS st = fCreateDir(&hdir, 0x000F000Fu /* DIRECTORY_ALL_ACCESS */, &oa);
    CHECK(st == 0 && hdir != NULL, "NtCreateDirectoryObject st=0x%lx", st);
    if (hdir) {
        BYTE qbuf[512];
        ULONG ctx = 0, retlen = 0;
        st = fQueryDir(hdir, qbuf, sizeof qbuf, FALSE, TRUE, &ctx, &retlen);
        /* Empty directory returns STATUS_NO_MORE_ENTRIES (0x8000001A) after creating snap via try_make_shared */
        CHECK(st == 0 || st == (NTSTATUS)0x8000001A, "NtQueryDirectoryObject st=0x%lx", st);
        fNtClose(hdir);
    }

    WCHAR pname[64];
    _snwprintf(pname, 64, L"\\RPC Control\\H32UnifyPort_%lu", (unsigned long)GetCurrentProcessId());
    us.Buffer = pname;
    us.Length = (USHORT)(wcslen(pname) * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
    oa.ObjectName = &us;

    HANDLE hport = NULL;
    st = fAlpcCreate(&hport, &oa, NULL);
    CHECK(st == 0 && hport != NULL, "NtAlpcCreatePort st=0x%lx", st);
    if (hport) fNtClose(hport);
}

/* ================================================================== 6. rpc_rt + rpcrt4_ext */
typedef void (WINAPI *pRpcSsEnableAllocate)(void);
typedef void *(WINAPI *pRpcSsAllocate)(size_t);
typedef void (WINAPI *pRpcSsFree)(void *);
typedef void (WINAPI *pRpcSsDisableAllocate)(void);
typedef void (WINAPI *pI_RpcRequestMutex)(void **);
typedef void (WINAPI *pI_RpcClearMutex)(void *);
typedef void (WINAPI *pI_RpcDeleteMutex)(void *);

static void test_rpc(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary rpcrt4.dll");
    if (!rpc) return;

    pRpcSsEnableAllocate fEn = (pRpcSsEnableAllocate)GetProcAddress(rpc, "RpcSsEnableAllocate");
    pRpcSsAllocate fAlloc = (pRpcSsAllocate)GetProcAddress(rpc, "RpcSsAllocate");
    pRpcSsFree fFree = (pRpcSsFree)GetProcAddress(rpc, "RpcSsFree");
    pRpcSsDisableAllocate fDis = (pRpcSsDisableAllocate)GetProcAddress(rpc, "RpcSsDisableAllocate");
    pI_RpcRequestMutex fReqMu = (pI_RpcRequestMutex)GetProcAddress(rpc, "I_RpcRequestMutex");
    pI_RpcClearMutex fClrMu = (pI_RpcClearMutex)GetProcAddress(rpc, "I_RpcClearMutex");
    pI_RpcDeleteMutex fDelMu = (pI_RpcDeleteMutex)GetProcAddress(rpc, "I_RpcDeleteMutex");

    CHECK(fEn && fAlloc && fFree && fDis && fReqMu && fClrMu && fDelMu, "rpcrt4_ext exports");
    if (fEn && fAlloc && fFree && fDis) {
        fEn();
        void *p = fAlloc(64);
        CHECK(p != NULL, "RpcSsAllocate");
        if (p) {
            memset(p, 0x5A, 64);
            fFree(p);
        }
        fDis();
    }

    if (fReqMu && fClrMu && fDelMu) {
        void *mu = NULL;
        fReqMu(&mu);
        CHECK(mu != NULL, "I_RpcRequestMutex created RpcMutexObj");
        if (mu) {
            fClrMu(mu);
            fDelMu(mu);
        }
    }

    /* rpc_rt.cpp: RpcServerRegisterIfEx -> tt::try_make_shared<int>(0) */
    RPC_SERVER_INTERFACE ifspec;
    memset(&ifspec, 0, sizeof ifspec);
    ifspec.Length = sizeof ifspec;
    ifspec.InterfaceId.SyntaxGUID = TEST_FMTID;
    ifspec.InterfaceId.SyntaxVersion.MajorVersion = 1;
    ifspec.TransferSyntax.SyntaxGUID =
        (GUID){ 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } };
    ifspec.TransferSyntax.SyntaxVersion.MajorVersion = 2;

    RPC_STATUS rs = RpcServerRegisterIfEx(&ifspec, NULL, NULL, RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH,
                                          RPC_C_LISTEN_MAX_CALLS_DEFAULT, NULL);
    CHECK(rs == RPC_S_OK, "RpcServerRegisterIfEx rs=%ld", rs);
    if (rs == RPC_S_OK) {
        rs = RpcServerUnregisterIf(&ifspec, NULL, FALSE);
        CHECK(rs == RPC_S_OK, "RpcServerUnregisterIf rs=%ld", rs);
    }

    FreeLibrary(rpc);
}

/* ================================================================== 7. process_env.cpp */
static void test_short_names(const WCHAR *base)
{
    WCHAR lpath[MAX_PATH];
    _snwprintf(lpath, MAX_PATH, L"%s\\VeryLongFilenameForTrySharedTest.txt", base);
    HANDLE h = CreateFileW(lpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create long filename");
    if (h == INVALID_HANDLE_VALUE) return;
    CloseHandle(h);

    WCHAR spath[MAX_PATH];
    DWORD n = GetShortPathNameW(lpath, spath, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetShortPathNameW n=%lu", n);
    if (n > 0 && n < MAX_PATH) {
        HANDLE h2 = CreateFileW(spath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h2 != INVALID_HANDLE_VALUE, "open via short path");
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
    }
}

/* ================================================================== 8. kernelbase_state_ext.cpp */
typedef HANDLE (WINAPI *pOpenStateExplicit)(HANDLE, LPCWSTR);
typedef BOOL (WINAPI *pCloseState)(HANDLE);
typedef HANDLE (WINAPI *pCreateStateContainer)(HANDLE, DWORD, LPCWSTR, DWORD);
typedef BOOL (WINAPI *pCloseStateContainer)(HANDLE);
typedef BOOL (WINAPI *pWriteStateContainerValue)(HANDLE, LPCWSTR, DWORD, const void *, UINT32, DWORD);
typedef BOOL (WINAPI *pReadStateContainerValue)(HANDLE, LPCWSTR, DWORD *, void *, UINT32 *);

static void test_kernelbase_state(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "kernelbase.dll loaded");
    if (!kb) return;

    pOpenStateExplicit fOpen = (pOpenStateExplicit)GetProcAddress(kb, "OpenStateExplicit");
    pCloseState fClose = (pCloseState)GetProcAddress(kb, "CloseState");
    pCreateStateContainer fCreateC = (pCreateStateContainer)GetProcAddress(kb, "CreateStateContainer");
    pCloseStateContainer fCloseC = (pCloseStateContainer)GetProcAddress(kb, "CloseStateContainer");
    pWriteStateContainerValue fWrite = (pWriteStateContainerValue)GetProcAddress(kb, "WriteStateContainerValue");
    pReadStateContainerValue fRead = (pReadStateContainerValue)GetProcAddress(kb, "ReadStateContainerValue");

    CHECK(fOpen && fClose && fCreateC && fCloseC && fWrite && fRead, "kernelbase state exports");
    if (!fOpen || !fClose || !fCreateC || !fCloseC || !fWrite || !fRead) return;

    HANDLE hs = fOpen(NULL, L"H32UnifyPkg_1440");
    CHECK(hs != NULL, "OpenStateExplicit err=%lu", GetLastError());
    if (!hs) return;

    HANDLE hc = fCreateC(hs, 1 /* Local */, L"Sub\\Leaf", 1 /* CreateAlways */);
    CHECK(hc != NULL, "CreateStateContainer err=%lu", GetLastError());
    if (hc) {
        const BYTE payload[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
        CHECK(fWrite(hc, L"Val1", 12 /* Bytes */, payload, sizeof payload, 0),
              "WriteStateContainerValue err=%lu", GetLastError());
        BYTE out[16];
        UINT32 sz = sizeof out;
        DWORD vtype = 0;
        CHECK(fRead(hc, L"Val1", &vtype, out, &sz) && sz == sizeof payload &&
              memcmp(out, payload, sizeof payload) == 0,
              "ReadStateContainerValue sz=%u err=%lu", sz, GetLastError());
        CHECK(fCloseC(hc), "CloseStateContainer");
    }
    CHECK(fClose(hs), "CloseState");
}

/* ================================================================== 9. p3_adsldpc.cpp */
typedef HRESULT (WINAPI *pLdapOpenObject)(LPCWSTR, LPCWSTR, void **, void *, DWORD);
typedef void (WINAPI *pLdapCloseObject)(void *);

static void test_adsldpc(void)
{
    HMODULE m = LoadLibraryA("adsldpc.dll");
    CHECK(m != NULL, "LoadLibrary adsldpc.dll");
    if (!m) return;

    pLdapOpenObject fOpen = (pLdapOpenObject)GetProcAddress(m, "LdapOpenObject");
    pLdapCloseObject fClose = (pLdapCloseObject)GetProcAddress(m, "LdapCloseObject");
    CHECK(fOpen && fClose, "adsldpc exports");
    if (fOpen && fClose) {
        void *h = NULL;
        HRESULT hr = fOpen(L"corp.local", L"dc1.corp.local", &h, NULL, 389);
        CHECK(SUCCEEDED(hr) && h != NULL, "LdapOpenObject hr=0x%lx", hr);
        if (h) fClose(h);
    }
    FreeLibrary(m);
}

/* ================================================================== 10. p3_nobuiltin_b.cpp */
typedef BOOL (WINAPI *pCPAcquireContext)(ULONG_PTR *, const char *, DWORD, const void *);
typedef BOOL (WINAPI *pCPReleaseContext)(ULONG_PTR, DWORD);
typedef BOOL (WINAPI *pCPCreateHash)(ULONG_PTR, ALG_ID, ULONG_PTR, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *pCPDuplicateHash)(ULONG_PTR, ULONG_PTR, DWORD *, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *pCPDestroyHash)(ULONG_PTR, ULONG_PTR);

static void test_slbcsp(void)
{
    HMODULE m = LoadLibraryA("slbcsp.dll");
    CHECK(m != NULL, "LoadLibrary slbcsp.dll");
    if (!m) return;

    pCPAcquireContext fAcq = (pCPAcquireContext)GetProcAddress(m, "CPAcquireContext");
    pCPReleaseContext fRel = (pCPReleaseContext)GetProcAddress(m, "CPReleaseContext");
    pCPCreateHash fCrH = (pCPCreateHash)GetProcAddress(m, "CPCreateHash");
    pCPDuplicateHash fDupH = (pCPDuplicateHash)GetProcAddress(m, "CPDuplicateHash");
    pCPDestroyHash fDesH = (pCPDestroyHash)GetProcAddress(m, "CPDestroyHash");
    CHECK(fAcq && fRel && fCrH && fDupH && fDesH, "slbcsp exports");
    if (fAcq && fRel && fCrH && fDupH && fDesH) {
        ULONG_PTR prov = 0;
        CHECK(fAcq(&prov, NULL, CRYPT_VERIFYCONTEXT, NULL) && prov != 0,
              "slbcsp CPAcquireContext err=%lu", GetLastError());
        if (prov) {
            ULONG_PTR h1 = 0, h2 = 0;
            CHECK(fCrH(prov, CALG_SHA1, 0, 0, &h1) && h1 != 0,
                  "slbcsp CPCreateHash err=%lu", GetLastError());
            if (h1) {
                CHECK(fDupH(prov, h1, NULL, 0, &h2) && h2 != 0 && h2 != h1,
                      "slbcsp CPDuplicateHash err=%lu", GetLastError());
                if (h2) CHECK(fDesH(prov, h2), "slbcsp CPDestroyHash h2");
                CHECK(fDesH(prov, h1), "slbcsp CPDestroyHash h1");
            }
            CHECK(fRel(prov, 0), "slbcsp CPReleaseContext");
        }
    }
    FreeLibrary(m);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", hr);

    WCHAR base[MAX_PATH];
    make_temp_dir(base, MAX_PATH, L"tt_h32_sh2");

    test_dirwatch(base);
    test_propsheet();
    test_ole32_storage_propset(base);
    test_msi(base);
    test_ntdll_obj_and_alpc();
    test_rpc();
    test_short_names(base);
    test_kernelbase_state();
    test_adsldpc();
    test_slbcsp();

    delete_dir_tree(base);
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H32_UNIFY_SH2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H32_UNIFY_SH2_1440 OK\n");
    return 0;
}
