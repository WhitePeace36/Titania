/*
 * Regression test for Bug Hunt 20 Slice 6 (H20-S6-39): Artificial Cap Removals
 * across mapi32, apphelp, loadperf, perflib, msvfw32, dmusic, console_output,
 * and ansi_compat (comm.cpp SetupComm >64 MiB is pinned in tests/comm.c).
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <vfw.h>
#include <dmusicc.h>
#include <dmusici.h>
#include <dmusics.h>
#include <dmplugin.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0, g_fails = 0;

#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

/* ================================================================== 1. mapi32 */

typedef struct {
    ULONG cValues;
    ULONG aulPropTag[1];
} T_SPropTagArray;

typedef struct {
    ULONG ulPropTag;
    ULONG dwAlignPad;
    union {
        LONG l;
        ULONGLONG ull;
        struct { ULONG cb; BYTE *lpb; } bin;
    } Value;
} T_SPropValue;

typedef struct {
    ULONG ulIndex;
    ULONG ulPropTag;
    SCODE scode;
} T_SPropProblem;

typedef struct {
    ULONG cProblem;
    T_SPropProblem aProblem[1];
} T_SPropProblemArray;

static void test_mapi32(void)
{
    HMODULE hm = LoadLibraryA("mapi32.dll");
    CHECK(hm != NULL, "LoadLibrary(mapi32)");
    if (!hm) return;

    typedef HRESULT (WINAPI *open_stm_t)(void *, void *, ULONG, LPCSTR, LPCSTR, IStream **);
    typedef SCODE (WINAPI *create_tbl_t)(const GUID *, void *, void *, void *, void *, ULONG, ULONG, T_SPropTagArray *, void **);
    typedef SCODE (WINAPI *create_iprop_t)(const GUID *, void *, void *, void *, void *, void **);
    typedef ULONG (WINAPI *free_buf_t)(LPVOID);
    open_stm_t pOpen = (open_stm_t)(void *)GetProcAddress(hm, "OpenStreamOnFile");
    create_tbl_t pCreateTbl = (create_tbl_t)(void *)GetProcAddress(hm, "CreateTable@36");
    create_iprop_t pCreateIProp = (create_iprop_t)(void *)GetProcAddress(hm, "CreateIProp@24");
    free_buf_t pFreeBuf = (free_buf_t)(void *)GetProcAddress(hm, "MAPIFreeBuffer");
    CHECK(pOpen != NULL && pCreateTbl != NULL && pCreateIProp != NULL && pFreeBuf != NULL, "mapi32 exports present");
    if (!pOpen || !pCreateTbl || !pCreateIProp || !pFreeBuf) return;

    char tmp_dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof(tmp_dir), tmp_dir);
    snprintf(path, sizeof(path), "%sh20_s6_mapi_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());

    IStream *stm = NULL;
    HRESULT hr = pOpen(NULL, NULL, STGM_CREATE | STGM_READWRITE, path, NULL, &stm);
    CHECK(hr == S_OK && stm != NULL, "OpenStreamOnFile hr=0x%08lx", (unsigned long)hr);
    if (stm) {
        ULARGE_INTEGER big;
        big.QuadPart = 65ULL << 20; /* > old 64 MiB MAX_MAPI_STREAM_BYTES */
        hr = IStream_SetSize(stm, big);
        CHECK(hr == S_OK, "MAPI IStream::SetSize(65 MiB) hr=0x%08lx", (unsigned long)hr);

        LARGE_INTEGER mov;
        ULARGE_INTEGER np;
        mov.QuadPart = (LONGLONG)(65ULL << 20);
        np.QuadPart = 0;
        hr = IStream_Seek(stm, mov, STREAM_SEEK_SET, &np);
        CHECK(hr == S_OK && np.QuadPart == (65ULL << 20),
              "MAPI IStream::Seek(65 MiB) hr=0x%08lx pos=%llu",
              (unsigned long)hr, (unsigned long long)np.QuadPart);
        IStream_Release(stm);
    }
    DeleteFileA(path);

    /* CreateTable(65537) -> HrGetView -> QueryColumns + IPropData SetProps/GetProps/HrSetPropAccess (>65536) */
    const ULONG ntags = 65537u;
    size_t tbytes = sizeof(ULONG) + (size_t)ntags * sizeof(ULONG);
    T_SPropTagArray *tags = (T_SPropTagArray *)VirtualAlloc(NULL, tbytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(tags != NULL, "VirtualAlloc MAPI tag array");
    if (tags) {
        tags->cValues = ntags;
        for (ULONG i = 0; i < ntags; i++) tags->aulPropTag[i] = 0x0003u | ((i + 1u) << 16);
        IUnknown *tbl = NULL;
        SCODE sc = pCreateTbl(NULL, NULL, NULL, NULL, NULL, 2, 0x3E000003u, tags, (void **)&tbl);
        CHECK(sc == S_OK && tbl != NULL, "CreateTable(65537 tags) sc=0x%08lx", (unsigned long)sc);
        if (tbl) {
            /* ITableData::HrGetView is vtable slot 3 */
            typedef HRESULT (WINAPI *hr_get_view_t)(void *, void *, void *, ULONG, void **);
            void **tvt = *(void ***)tbl;
            IUnknown *view = NULL;
            hr = ((hr_get_view_t)tvt[3])(tbl, NULL, NULL, 0, (void **)&view);
            CHECK(hr == S_OK && view != NULL, "ITableData::HrGetView(65537) hr=0x%08lx", (unsigned long)hr);
            if (view) {
                /* IMAPITable::QueryColumns is vtable slot 8 */
                typedef HRESULT (WINAPI *query_cols_t)(void *, ULONG, T_SPropTagArray **);
                void **vvt = *(void ***)view;
                T_SPropTagArray *qcols = NULL;
                hr = ((query_cols_t)vvt[8])(view, 0, &qcols);
                CHECK(hr == S_OK && qcols != NULL && qcols->cValues == ntags &&
                      qcols->aulPropTag[ntags - 1] == tags->aulPropTag[ntags - 1],
                      "IMAPITable::QueryColumns(65537) hr=0x%08lx c=%lu",
                      (unsigned long)hr, qcols ? (unsigned long)qcols->cValues : 0ul);
                if (qcols) pFreeBuf(qcols);
                IUnknown_Release(view);
            }
            IUnknown_Release(tbl);
        }

        /* CreateIProp: SetProps(65537 invalid -> probs growth) + 1 valid + GetProps(65537) + HrSetPropAccess(65537) */
        IUnknown *iprop = NULL;
        sc = pCreateIProp(NULL, NULL, NULL, NULL, NULL, (void **)&iprop);
        CHECK(sc == S_OK && iprop != NULL, "CreateIProp sc=0x%08lx", (unsigned long)sc);
        if (iprop) {
            void **pvt = *(void ***)iprop;
            /* IMAPIProp: 5=GetProps, 8=SetProps; IPropData: 15=HrSetPropAccess */
            typedef HRESULT (WINAPI *get_props_t)(void *, T_SPropTagArray *, ULONG, ULONG *, T_SPropValue **);
            typedef HRESULT (WINAPI *set_props_t)(void *, ULONG, T_SPropValue *, T_SPropProblemArray **);
            typedef HRESULT (WINAPI *set_acc_t)(void *, T_SPropTagArray *, ULONG *);

            T_SPropValue *in_props = (T_SPropValue *)VirtualAlloc(NULL, (size_t)ntags * sizeof(T_SPropValue),
                                                                  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(in_props != NULL, "VirtualAlloc 65537 SPropValue");
            if (in_props) {
                /* Entry 0 valid PT_LONG; entries 1..65536 PT_ERROR -> exercises probs growth on 65536 problems */
                in_props[0].ulPropTag = tags->aulPropTag[0];
                in_props[0].Value.l = 0x1440;
                for (ULONG i = 1; i < ntags; i++)
                    in_props[i].ulPropTag = 0x000Au /* PT_ERROR */ | ((i + 1u) << 16);
                T_SPropProblemArray *probs = NULL;
                hr = ((set_props_t)pvt[8])(iprop, ntags, in_props, &probs);
                CHECK(hr == S_OK && probs != NULL && probs->cProblem == ntags - 1u,
                      "IPropData::SetProps(65537) hr=0x%08lx cProb=%lu",
                      (unsigned long)hr, probs ? (unsigned long)probs->cProblem : 0ul);
                if (probs) pFreeBuf(probs);
                VirtualFree(in_props, 0, MEM_RELEASE);
            }

            ULONG got_cnt = 0;
            T_SPropValue *got_vals = NULL;
            hr = ((get_props_t)pvt[5])(iprop, tags, 0, &got_cnt, &got_vals);
            CHECK(SUCCEEDED(hr) && got_cnt == ntags && got_vals != NULL && got_vals[0].Value.l == 0x1440,
                  "IPropData::GetProps(65537) hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)got_cnt);
            if (got_vals) pFreeBuf(got_vals);

            ULONG *acc = (ULONG *)VirtualAlloc(NULL, (size_t)ntags * sizeof(ULONG),
                                               MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(acc != NULL, "VirtualAlloc 65537 rgulAccess");
            if (acc) {
                for (ULONG i = 0; i < ntags; i++) acc[i] = 2u; /* IPROP_READWRITE */
                hr = ((set_acc_t)pvt[15])(iprop, tags, acc);
                CHECK(hr == S_OK, "IPropData::HrSetPropAccess(65537) hr=0x%08lx", (unsigned long)hr);
                VirtualFree(acc, 0, MEM_RELEASE);
            }
            IUnknown_Release(iprop);
        }

        VirtualFree(tags, 0, MEM_RELEASE);
    }
}

/* ================================================================== 2. apphelp */

static void test_apphelp(void)
{
    HMODULE ha = LoadLibraryA("apphelp.dll");
    CHECK(ha != NULL, "LoadLibrary(apphelp)");
    if (!ha) return;

    typedef void *(WINAPI *pCreateDb_t)(LPCWSTR, DWORD);
    typedef void *(WINAPI *pOpenDb_t)(LPCWSTR, DWORD);
    typedef void (WINAPI *pCloseDb_t)(void *);
    typedef BOOL (WINAPI *pDeclIdx_t)(void *, WORD, WORD, DWORD, BOOL, DWORD *);
    typedef DWORD (WINAPI *pBeginList_t)(void *, WORD);
    typedef BOOL (WINAPI *pEndList_t)(void *, DWORD);
    typedef BOOL (WINAPI *pWrBin_t)(void *, WORD, const BYTE *, DWORD);
    typedef BOOL (WINAPI *pRegDb_t)(LPCWSTR, DWORD);
    typedef BOOL (WINAPI *pUnregDb_t)(const GUID *);
    typedef BOOL (WINAPI *pResolveDb_t)(void *, const GUID *, DWORD *, LPWSTR, DWORD);

    pCreateDb_t  pCreateDb  = (pCreateDb_t)(void *)GetProcAddress(ha, "SdbCreateDatabase");
    pOpenDb_t    pOpenDb    = (pOpenDb_t)(void *)GetProcAddress(ha, "SdbOpenDatabase");
    pCloseDb_t   pCloseDb   = (pCloseDb_t)(void *)GetProcAddress(ha, "SdbCloseDatabase");
    pCloseDb_t   pCloseWr   = (pCloseDb_t)(void *)GetProcAddress(ha, "SdbCloseDatabaseWrite");
    pDeclIdx_t   pDeclIdx   = (pDeclIdx_t)(void *)GetProcAddress(ha, "SdbDeclareIndex");
    pBeginList_t pBeginList = (pBeginList_t)(void *)GetProcAddress(ha, "SdbBeginWriteListTag");
    pEndList_t   pEndList   = (pEndList_t)(void *)GetProcAddress(ha, "SdbEndWriteListTag");
    pWrBin_t     pWrBin     = (pWrBin_t)(void *)GetProcAddress(ha, "SdbWriteBinaryTag");
    pRegDb_t     pRegDb     = (pRegDb_t)(void *)GetProcAddress(ha, "SdbRegisterDatabase");
    pUnregDb_t   pUnregDb   = (pUnregDb_t)(void *)GetProcAddress(ha, "SdbUnregisterDatabase");
    pResolveDb_t pResolveDb = (pResolveDb_t)(void *)GetProcAddress(ha, "SdbResolveDatabase");

    CHECK(pCreateDb && pOpenDb && pCloseDb && pCloseWr && pDeclIdx && pBeginList && pEndList && pWrBin && pRegDb && pUnregDb && pResolveDb,
          "apphelp exports present");
    if (!pCreateDb || !pOpenDb || !pCloseDb || !pCloseWr || !pDeclIdx || !pBeginList || !pEndList || !pWrBin || !pRegDb || !pUnregDb || !pResolveDb)
        return;

    WCHAR tmp_dir[MAX_PATH], sdb1[MAX_PATH], sdb2[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(sdb1, MAX_PATH, L"%lsh20_s6_idx_%lu.sdb", tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(sdb2, MAX_PATH, L"%lsh20_s6_big_%lu.sdb", tmp_dir, (unsigned long)GetCurrentProcessId());

    /* (a) SdbDeclareIndex > 1048576 entries (sibling cap) */
    void *wdb1 = pCreateDb(sdb1, 0);
    CHECK(wdb1 != NULL, "SdbCreateDatabase(idx)");
    if (wdb1) {
        DWORD ix = 0;
        CHECK(pDeclIdx(wdb1, 0x7007, 0x6001, 1048577u, FALSE, &ix) && ix != 0,
              "SdbDeclareIndex(1048577) gle=%lu", (unsigned long)GetLastError());
        pCloseDb(wdb1);
    }
    DeleteFileW(sdb1);

    /* (b) SDB > 32 MiB write + read + SdbResolveDatabase with > 1 MiB output buffer */
    static const GUID kTestSdbGuid = { 0x6a144020, 0x5639, 0x4abc, { 0x91,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
    const DWORD big_sz = 33u << 20; /* > old 32 MiB MAX_SDB_FILE_BYTES_ */
    BYTE *big_buf = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_buf != NULL, "VirtualAlloc 33 MiB SDB payload");
    if (big_buf) {
        big_buf[0] = 0xAA;
        big_buf[big_sz - 1] = 0x55;
        void *wdb2 = pCreateDb(sdb2, 0);
        CHECK(wdb2 != NULL, "SdbCreateDatabase(33M)");
        if (wdb2) {
            DWORD ti_db = pBeginList(wdb2, 0x7001 /* TAG_DATABASE */);
            CHECK(ti_db != 0, "SdbBeginWriteListTag(TAG_DATABASE)");
            CHECK(pWrBin(wdb2, 0x9007 /* TAG_DATABASE_ID */, (const BYTE *)&kTestSdbGuid, sizeof(GUID)),
                  "SdbWriteBinaryTag(DATABASE_ID)");
            CHECK(pWrBin(wdb2, 0x9001 /* TAG_TYPE_BINARY */, big_buf, big_sz),
                  "SdbWriteBinaryTag(33 MiB) gle=%lu", (unsigned long)GetLastError());
            CHECK(pEndList(wdb2, ti_db), "SdbEndWriteListTag(TAG_DATABASE)");
            pCloseWr(wdb2);

            void *rdb = pOpenDb(sdb2, 0);
            CHECK(rdb != NULL, "SdbOpenDatabase(33 MiB) gle=%lu", (unsigned long)GetLastError());
            if (rdb) pCloseDb(rdb);

            /* SdbResolveDatabase with > 1 MiB (600000 WCHARs = 1.2 MiB) buffer */
            CHECK(pRegDb(sdb2, 0), "SdbRegisterDatabase");
            const DWORD big_cch = 600000u;
            WCHAR *out_path = (WCHAR *)VirtualAlloc(NULL, (size_t)big_cch * sizeof(WCHAR),
                                                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(out_path != NULL, "VirtualAlloc 1.2 MiB SdbResolveDatabase buffer");
            if (out_path) {
                DWORD db_type = 0xdeadbeef;
                BOOL ok = pResolveDb(NULL, &kTestSdbGuid, &db_type, out_path, big_cch);
                CHECK(ok && wcscmp(out_path, sdb2) == 0,
                      "SdbResolveDatabase(600000 WCHARs > 1 MiB) ok=%d", (int)ok);
                VirtualFree(out_path, 0, MEM_RELEASE);
            }
            pUnregDb(&kTestSdbGuid);
        }
        VirtualFree(big_buf, 0, MEM_RELEASE);
    }
    DeleteFileW(sdb2);
}

/* ================================================================== 3. loadperf */

static BOOL make_sparse_file(LPCWSTR path, const void *head, DWORD head_len, ULONGLONG total_size)
{
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = (!head_len || (WriteFile(hf, head, head_len, &wr, NULL) && wr == head_len));
    if (ok) {
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)total_size;
        ok = SetFilePointerEx(hf, li, NULL, FILE_BEGIN) && SetEndOfFile(hf);
    }
    CloseHandle(hf);
    return ok;
}

static void test_loadperf(void)
{
    HMODULE hl = LoadLibraryA("loadperf.dll");
    CHECK(hl != NULL, "LoadLibrary(loadperf)");
    if (!hl) return;

    typedef DWORD (WINAPI *pLoadMof_t)(LPCWSTR, LPCWSTR, ULONG_PTR);
    typedef DWORD (WINAPI *pRestore_t)(LPCWSTR, LPCWSTR);
    pLoadMof_t pLoadMof = (pLoadMof_t)(void *)GetProcAddress(hl, "LoadMofFromInstalledServiceW");
    pRestore_t pRestore = (pRestore_t)(void *)GetProcAddress(hl, "RestorePerfRegistryFromFileW");
    CHECK(pLoadMof != NULL && pRestore != NULL, "loadperf exports present");
    if (!pLoadMof || !pRestore) return;

    WCHAR tmp_dir[MAX_PATH], mof_path[MAX_PATH], bak_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(mof_path, MAX_PATH, L"%lsh20_s6_mof_%lu.mof", tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(bak_path, MAX_PATH, L"%lsh20_s6_bak_%lu.dat", tmp_dir, (unsigned long)GetCurrentProcessId());

    /* (a) > 16 MiB MOF file: must pass read_file_safe and fail only on missing service (ERROR_FILE_NOT_FOUND=2),
     * NOT ERROR_INVALID_DATA (13) from old MAX_INI_BYTES = 16 MiB cap. */
    CHECK(make_sparse_file(mof_path, "// mof\n", 7, (16ULL << 20) + 64ULL), "create >16 MiB mof");
    DWORD rc = pLoadMof(L"TtNoSuchSvc_H20S6_1440", mof_path, 0);
    CHECK(rc == ERROR_FILE_NOT_FOUND, "LoadMofFromInstalledServiceW(>16 MiB) rc=%lu (want 2)", (unsigned long)rc);
    DeleteFileW(mof_path);

    /* (b) > 32 MiB backup file: must pass read_file_safe and fail header magic (ERROR_BAD_FORMAT=11),
     * NOT ERROR_INVALID_DATA (13) from old MAX_BACKUP_BYTES = 32 MiB cap. */
    CHECK(make_sparse_file(bak_path, "NOTMAGIC", 8, (32ULL << 20) + 64ULL), "create >32 MiB backup");
    rc = pRestore(bak_path, NULL);
    CHECK(rc == ERROR_BAD_FORMAT, "RestorePerfRegistryFromFileW(>32 MiB) rc=%lu (want 11)", (unsigned long)rc);
    DeleteFileW(bak_path);
}

/* ================================================================== 4. perflib */

typedef struct {
    GUID CounterSetGuid;
    GUID ProviderGuid;
    ULONG NumCounters;
    ULONG InstanceType;
} T_PERF_COUNTERSET_INFO;

typedef struct {
    ULONG CounterId;
    ULONG Type;
    ULONGLONG Attrib;
    ULONG Size;
    ULONG DetailLevel;
    LONG Scale;
    ULONG Offset;
} T_PERF_COUNTER_INFO;

static void test_perflib(void)
{
    HMODULE ha = LoadLibraryA("advapi32.dll");
    CHECK(ha != NULL, "LoadLibrary(advapi32)");
    if (!ha) return;

    typedef ULONG (WINAPI *pStart_t)(const GUID *, void *, HANDLE *);
    typedef ULONG (WINAPI *pStop_t)(HANDLE);
    typedef ULONG (WINAPI *pSetInfo_t)(HANDLE, void *, ULONG);
    typedef void *(WINAPI *pCreateInst_t)(HANDLE, const GUID *, LPCWSTR, ULONG);
    typedef ULONG (WINAPI *pSetULong_t)(HANDLE, void *, ULONG, ULONG);

    pStart_t      pStart      = (pStart_t)(void *)GetProcAddress(ha, "PerfStartProvider");
    pStop_t       pStop       = (pStop_t)(void *)GetProcAddress(ha, "PerfStopProvider");
    pSetInfo_t    pSetInfo    = (pSetInfo_t)(void *)GetProcAddress(ha, "PerfSetCounterSetInfo");
    pCreateInst_t pCreateInst = (pCreateInst_t)(void *)GetProcAddress(ha, "PerfCreateInstance");
    pSetULong_t   pSetULong   = (pSetULong_t)(void *)GetProcAddress(ha, "PerfSetULongCounterValue");
    CHECK(pStart && pStop && pSetInfo && pCreateInst && pSetULong, "perflib exports present");
    if (!pStart || !pStop || !pSetInfo || !pCreateInst || !pSetULong) return;

    GUID prov_g = { 0x6a144021, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
    GUID set_g  = { 0x6a144022, 0x1111, 0x2222, { 1,2,3,4,5,6,7,9 } };
    HANDLE prov = NULL;
    CHECK(pStart(&prov_g, NULL, &prov) == ERROR_SUCCESS && prov != NULL, "PerfStartProvider");
    if (!prov) return;

    const ULONG nc = 4097u; /* > old MAX_PERF_COUNTERS = 4096 */
    ULONG total_sz = (ULONG)(sizeof(T_PERF_COUNTERSET_INFO) + (size_t)nc * sizeof(T_PERF_COUNTER_INFO));
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, total_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc 4097-counter template");
    if (buf) {
        T_PERF_COUNTERSET_INFO *hdr = (T_PERF_COUNTERSET_INFO *)buf;
        hdr->CounterSetGuid = set_g;
        hdr->ProviderGuid = prov_g;
        hdr->NumCounters = nc;
        hdr->InstanceType = 2; /* PERF_COUNTERSET_MULTI_INSTANCES */
        T_PERF_COUNTER_INFO *ci = (T_PERF_COUNTER_INFO *)(buf + sizeof(T_PERF_COUNTERSET_INFO));
        for (ULONG i = 0; i < nc; i++) {
            ci[i].CounterId = i + 1u;
            ci[i].Type = 0x00010000u; /* PERF_COUNTER_RAWCOUNT */
            ci[i].Attrib = 0ULL; /* BY_VALUE (0x1 = PERF_ATTRIB_BY_REFERENCE) */
            ci[i].Size = 4;
            ci[i].DetailLevel = 100;
            ci[i].Offset = i * 8u;
        }
        ULONG r = pSetInfo(prov, buf, total_sz);
        CHECK(r == ERROR_SUCCESS, "PerfSetCounterSetInfo(4097 counters) r=%lu", (unsigned long)r);
        if (r == ERROR_SUCCESS) {
            void *inst = pCreateInst(prov, &set_g, L"inst4097", 1);
            CHECK(inst != NULL, "PerfCreateInstance(4097 counters) gle=%lu", (unsigned long)GetLastError());
            if (inst) {
                ULONG sr = pSetULong(prov, inst, 4097u, 12345u);
                CHECK(sr == ERROR_SUCCESS, "PerfSetULongCounterValue(#4097) sr=%lu", (unsigned long)sr);
            }
        }
        VirtualFree(buf, 0, MEM_RELEASE);
    }

    /* Unreadable huge template must fail cleanly with ERROR_NOACCESS */
    T_PERF_COUNTERSET_INFO bad_cs;
    memset(&bad_cs, 0, sizeof(bad_cs));
    bad_cs.CounterSetGuid = prov_g;
    bad_cs.ProviderGuid = prov_g;
    bad_cs.NumCounters = 50000000u;
    CHECK(pSetInfo(prov, &bad_cs, 0xFFFFFFFFu) == ERROR_NOACCESS,
          "PerfSetCounterSetInfo(unreadable huge) -> ERROR_NOACCESS");

    pStop(prov);
}

/* ================================================================== 5. msvfw32 */

static void test_msvfw32(void)
{
    HMODULE hv = LoadLibraryA("msvfw32.dll");
    CHECK(hv != NULL, "LoadLibrary(msvfw32)");
    if (!hv) return;

    typedef HIC (WINAPI *pICOpen_t)(DWORD, DWORD, UINT);
    typedef LRESULT (WINAPI *pICSend_t)(HIC, UINT, DWORD_PTR, DWORD_PTR);
    typedef LRESULT (WINAPI *pICClose_t)(HIC);
    pICOpen_t  pICOpen  = (pICOpen_t)(void *)GetProcAddress(hv, "ICOpen");
    pICSend_t  pICSend  = (pICSend_t)(void *)GetProcAddress(hv, "ICSendMessage");
    pICClose_t pICClose = (pICClose_t)(void *)GetProcAddress(hv, "ICClose");
    CHECK(pICOpen && pICSend && pICClose, "msvfw32 exports present");
    if (!pICOpen || !pICSend || !pICClose) return;

    HIC hic = pICOpen(ICTYPE_VIDEO, mmioFOURCC('M','R','L','E'), ICMODE_DECOMPRESS);
    CHECK(hic != NULL, "ICOpen(MRLE)");
    if (hic) {
        /* (a) Width > old MAX_DIB_DIM (32768) */
        BITMAPINFOHEADER bi_wide;
        memset(&bi_wide, 0, sizeof(bi_wide));
        bi_wide.biSize = sizeof(bi_wide);
        bi_wide.biWidth = 32770;
        bi_wide.biHeight = 2;
        bi_wide.biPlanes = 1;
        bi_wide.biBitCount = 24;
        bi_wide.biCompression = BI_RGB;
        LRESULT qr1 = pICSend(hic, ICM_DECOMPRESS_QUERY, (DWORD_PTR)&bi_wide, (DWORD_PTR)&bi_wide);
        CHECK(qr1 == ICERR_OK, "MRLE ICM_DECOMPRESS_QUERY(32770x2) r=%ld", (long)qr1);

        /* (b) Image bytes > old MAX_DIB_BYTES (256 MiB): 16384 x 6000 x 32bpp = 375 MiB */
        BITMAPINFOHEADER bi_big;
        memset(&bi_big, 0, sizeof(bi_big));
        bi_big.biSize = sizeof(bi_big);
        bi_big.biWidth = 16384;
        bi_big.biHeight = 6000;
        bi_big.biPlanes = 1;
        bi_big.biBitCount = 32;
        bi_big.biCompression = BI_RGB;
        LRESULT qr2 = pICSend(hic, ICM_DECOMPRESS_QUERY, (DWORD_PTR)&bi_big, (DWORD_PTR)&bi_big);
        CHECK(qr2 == ICERR_OK, "MRLE ICM_DECOMPRESS_QUERY(375 MiB) r=%ld", (long)qr2);

        pICClose(hic);
    }

    HIC hyuv = pICOpen(ICTYPE_VIDEO, mmioFOURCC('I','Y','U','V'), ICMODE_DECOMPRESS);
    CHECK(hyuv != NULL, "ICOpen(IYUV)");
    if (hyuv) {
        BITMAPINFOHEADER bi_in, bi_out;
        memset(&bi_in, 0, sizeof(bi_in));
        bi_in.biSize = sizeof(bi_in);
        bi_in.biWidth = 32770;
        bi_in.biHeight = 2;
        bi_in.biPlanes = 1;
        bi_in.biBitCount = 12;
        bi_in.biCompression = mmioFOURCC('I','Y','U','V');
        memset(&bi_out, 0, sizeof(bi_out));
        LRESULT fr = pICSend(hyuv, ICM_DECOMPRESS_GET_FORMAT, (DWORD_PTR)&bi_in, (DWORD_PTR)&bi_out);
        CHECK(fr == ICERR_OK && bi_out.biWidth == 32770,
              "IYUV ICM_DECOMPRESS_GET_FORMAT(32770x2) r=%ld w=%ld", (long)fr, (long)bi_out.biWidth);
        pICClose(hyuv);
    }

    /* (c) Cinepak ('cvid') genuine 16-bit wire-format dimension limit (<= 65535) & 32-bit biSizeImage bound */
    HIC hcv = pICOpen(ICTYPE_VIDEO, mmioFOURCC('c','v','i','d'), ICMODE_DECOMPRESS);
    if (hcv) {
        BITMAPINFOHEADER bi_cv;
        memset(&bi_cv, 0, sizeof(bi_cv));
        bi_cv.biSize = sizeof(bi_cv);
        bi_cv.biWidth = 65535;
        bi_cv.biHeight = 4;
        bi_cv.biPlanes = 1;
        bi_cv.biBitCount = 24;
        bi_cv.biCompression = mmioFOURCC('c','v','i','d');
        CHECK(pICSend(hcv, ICM_DECOMPRESS_QUERY, (DWORD_PTR)&bi_cv, 0) == ICERR_OK,
              "cvid 65535x4 query must return ICERR_OK");
        bi_cv.biWidth = 65536;
        CHECK(pICSend(hcv, ICM_DECOMPRESS_QUERY, (DWORD_PTR)&bi_cv, 0) == ICERR_BADFORMAT,
              "cvid 65536x4 query (>16-bit wire limit) must return ICERR_BADFORMAT");
        bi_cv.biWidth = 0x20000;
        bi_cv.biHeight = 0x20000;
        CHECK(pICSend(hcv, ICM_DECOMPRESS_QUERY, (DWORD_PTR)&bi_cv, 0) == ICERR_BADFORMAT,
              "cvid 0x20000x0x20000 query must return ICERR_BADFORMAT");
        pICClose(hcv);
    }
}

/* ================================================================== 6. dmusic */

typedef struct {
    IDirectMusicTool8Vtbl *lpVtbl;
    LONG refs;
} FakeDmTool;

static HRESULT WINAPI ft_QI(IDirectMusicTool8 *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDirectMusicTool) ||
        IsEqualGUID(riid, &IID_IDirectMusicTool8)) {
        *ppv = self;
        InterlockedIncrement(&((FakeDmTool *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ft_AddRef(IDirectMusicTool8 *self) { return (ULONG)InterlockedIncrement(&((FakeDmTool *)self)->refs); }
static ULONG WINAPI ft_Release(IDirectMusicTool8 *self) { return (ULONG)InterlockedDecrement(&((FakeDmTool *)self)->refs); }
static HRESULT WINAPI ft_Init(IDirectMusicTool8 *s, IDirectMusicGraph *g) { (void)s; (void)g; return S_OK; }
static HRESULT WINAPI ft_GetMsgDeliveryType(IDirectMusicTool8 *s, DWORD *t) { (void)s; if (t) *t = 0; return S_OK; }
static HRESULT WINAPI ft_GetMediaTypeArraySize(IDirectMusicTool8 *s, DWORD *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI ft_GetMediaTypes(IDirectMusicTool8 *s, DWORD **a, DWORD n) { (void)s; (void)a; (void)n; return S_OK; }
static HRESULT WINAPI ft_ProcessPMsg(IDirectMusicTool8 *s, IDirectMusicPerformance *p, DMUS_PMSG *m) { (void)s; (void)p; (void)m; return DMUS_S_REQUEUE; }
static HRESULT WINAPI ft_Flush(IDirectMusicTool8 *s, IDirectMusicPerformance *p, DMUS_PMSG *m, REFERENCE_TIME rt) { (void)s; (void)p; (void)m; (void)rt; return S_OK; }
static HRESULT WINAPI ft_Clone(IDirectMusicTool8 *s, IDirectMusicTool **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }

static IDirectMusicTool8Vtbl g_fake_tool_vtbl = {
    ft_QI, ft_AddRef, ft_Release, ft_Init, ft_GetMsgDeliveryType,
    ft_GetMediaTypeArraySize, ft_GetMediaTypes, ft_ProcessPMsg, ft_Flush, ft_Clone
};

/* H21-S6-04: tight-stack guard-page check for DirectMusicSynth::Render & DirectMusicLoader::GetObject */
typedef struct {
    IDirectMusicSynth8  *synth;
    IDirectMusicLoader8 *loader;
    int16_t             *pcm;
    DMUS_OBJECTDESC      gd;
    HRESULT              hr;
    int                  near_guard_ok;
} DmTightStackCtx;

__attribute__((noinline))
static void dm_burn_and_call(DmTightStackCtx *ctx, int depth)
{
    volatile BYTE pad[256];
    pad[0] = (BYTE)depth;
    pad[255] = (BYTE)(depth ^ 0xA5);
    ULONG_PTR sp = (ULONG_PTR)&pad[0];
    ULONG_PTR lim = (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit;
    if (sp > lim && (sp - lim) > 768 && depth < 1024) {
        dm_burn_and_call(ctx, depth + 1);
        return;
    }
    if (sp > lim && (sp - lim) <= 768) ctx->near_guard_ok = 1;
    if (ctx->synth) {
        ctx->hr = IDirectMusicSynth8_Render(ctx->synth, ctx->pcm, 600, 0);
    } else if (ctx->loader) {
        IDirectMusicCollection *coll = NULL;
        ctx->hr = IDirectMusicLoader8_GetObject(ctx->loader, &ctx->gd, &IID_IDirectMusicCollection, (void **)&coll);
        if (coll) IDirectMusicCollection_Release(coll);
    }
    (void)pad[0];
}

static DWORD WINAPI dm_tight_stack_thread(void *arg)
{
    DmTightStackCtx *ctx = (DmTightStackCtx *)arg;
    dm_burn_and_call(ctx, 0);
    return 0;
}

static void test_dmusic_h21_s6_04_stack(void)
{
    IDirectMusicSynth8 *synth = NULL;
    IDirectMusicSynthSink *sink = NULL;
    IDirectMusicLoader8 *loader = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DirectMusicSynth, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IDirectMusicSynth8, (void **)&synth);
    if (FAILED(hr) || !synth) return;
    hr = CoCreateInstance(&CLSID_DirectMusicSynthSink, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IDirectMusicSynthSink, (void **)&sink);
    if (SUCCEEDED(hr) && sink) {
        IDirectMusicSynth8_SetSynthSink(synth, sink);
        if (SUCCEEDED(IDirectMusicSynth8_Open(synth, NULL))) {
            HRESULT ahr = IDirectMusicSynth8_Activate(synth, TRUE);
            CHECK(SUCCEEDED(ahr), "H21-S6-04 Synth::Activate hr=0x%08lx", (unsigned long)ahr);
        }
    }
    hr = CoCreateInstance(&CLSID_DirectMusicLoader, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IDirectMusicLoader8, (void **)&loader);
    CHECK(SUCCEEDED(hr) && loader != NULL, "H21-S6-04 CoCreate DirectMusicLoader hr=0x%08lx", (unsigned long)hr);
    if (loader) {
        DMUS_OBJECTDESC md;
        memset(&md, 0, sizeof(md));
        md.dwSize = sizeof(md);
        md.dwValidData = DMUS_OBJ_CLASS | DMUS_OBJ_OBJECT | DMUS_OBJ_NAME;
        md.guidClass = CLSID_DirectMusicCollection;
        md.guidObject = GUID_DefaultGMCollection;
        wcscpy(md.wszName, L"DefaultGM");
        IDirectMusicLoader8_SetObject(loader, &md);
    }

    int16_t pcm[600 * 2];
    memset(pcm, 0x5A, sizeof(pcm));
    DmTightStackCtx ctx_r;
    memset(&ctx_r, 0, sizeof(ctx_r));
    ctx_r.synth = synth;
    ctx_r.pcm = pcm;
    ctx_r.hr = E_FAIL;
    HANDLE th_r = CreateThread(NULL, 128 * 1024, dm_tight_stack_thread, &ctx_r, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th_r != NULL, "H21-S6-04 CreateThread(Render)");
    if (th_r) {
        DWORD w = WaitForSingleObject(th_r, 5000);
        CHECK(w == WAIT_OBJECT_0, "H21-S6-04 Render thread wait=%lu", (unsigned long)w);
        CloseHandle(th_r);
    }
    CHECK(ctx_r.near_guard_ok == 1, "H21-S6-04 Render positioned within 768 B of live guard page");
    CHECK(ctx_r.hr == S_OK, "H21-S6-04 DirectMusicSynth::Render tight-stack hr=0x%08lx", (unsigned long)ctx_r.hr);

    DmTightStackCtx ctx_g;
    memset(&ctx_g, 0, sizeof(ctx_g));
    ctx_g.loader = loader;
    ctx_g.gd.dwSize = sizeof(ctx_g.gd);
    ctx_g.gd.dwValidData = DMUS_OBJ_CLASS | DMUS_OBJ_OBJECT;
    ctx_g.gd.guidClass = CLSID_DirectMusicCollection;
    ctx_g.gd.guidObject = GUID_DefaultGMCollection;
    ctx_g.hr = E_FAIL;
    HANDLE th_g = CreateThread(NULL, 128 * 1024, dm_tight_stack_thread, &ctx_g, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th_g != NULL, "H21-S6-04 CreateThread(GetObject)");
    if (th_g) {
        DWORD w = WaitForSingleObject(th_g, 5000);
        CHECK(w == WAIT_OBJECT_0, "H21-S6-04 GetObject thread wait=%lu", (unsigned long)w);
        CloseHandle(th_g);
    }
    CHECK(ctx_g.near_guard_ok == 1, "H21-S6-04 GetObject positioned within 768 B of live guard page");
    CHECK(ctx_g.hr == S_OK, "H21-S6-04 DirectMusicLoader::GetObject tight-stack hr=0x%08lx", (unsigned long)ctx_g.hr);

    if (loader) IDirectMusicLoader8_Release(loader);
    if (synth) {
        IDirectMusicSynth8_Activate(synth, FALSE);
        IDirectMusicSynth8_Close(synth);
        IDirectMusicSynth8_Release(synth);
    }
    if (sink) IDirectMusicSynthSink_Release(sink);
}

static void test_dmusic(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

#ifndef _WIN64
    /* dmime.dll (Segment/Graph/Performance) is 32-bit-only on Win11 26100 */
    const DWORD nch = 65537u; /* > old 65536 cap */
    DWORD *pch = (DWORD *)VirtualAlloc(NULL, (size_t)nch * sizeof(DWORD), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pch != NULL, "VirtualAlloc 65537 PChannels");
    if (pch) {
        for (DWORD i = 0; i < nch; i++) pch[i] = i;

        /* (a) IDirectMusicSegment8::SetPChannelsUsed(>65536) */
        IDirectMusicSegment8 *seg = NULL;
        hr = CoCreateInstance(&CLSID_DirectMusicSegment, NULL, CLSCTX_INPROC_SERVER,
                              &IID_IDirectMusicSegment8, (void **)&seg);
        CHECK(hr == S_OK && seg != NULL, "CoCreate DirectMusicSegment hr=0x%08lx", (unsigned long)hr);
        if (seg) {
            hr = IDirectMusicSegment8_SetPChannelsUsed(seg, nch, pch);
            CHECK(hr == S_OK, "SetPChannelsUsed(65537) hr=0x%08lx", (unsigned long)hr);
            IDirectMusicSegment8_Release(seg);
        }

        /* (b) IDirectMusicGraph::InsertTool(>65536 PChannels) */
        IDirectMusicGraph *graph = NULL;
        hr = CoCreateInstance(&CLSID_DirectMusicGraph, NULL, CLSCTX_INPROC_SERVER,
                              &IID_IDirectMusicGraph, (void **)&graph);
        CHECK(hr == S_OK && graph != NULL, "CoCreate DirectMusicGraph hr=0x%08lx", (unsigned long)hr);
        if (graph) {
            FakeDmTool tool = { &g_fake_tool_vtbl, 1 };
            hr = IDirectMusicGraph_InsertTool(graph, (IDirectMusicTool *)&tool, pch, nch, 0);
            CHECK(hr == S_OK, "InsertTool(65537 PChannels) hr=0x%08lx", (unsigned long)hr);
            IDirectMusicGraph_Release(graph);
        }

        VirtualFree(pch, 0, MEM_RELEASE);
    }

    /* (c) IDirectMusicPerformance8::AllocPMsg (>65536 bytes + >65536 live PMsgs) */
    IDirectMusicPerformance8 *perf = NULL;
    hr = CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IDirectMusicPerformance8, (void **)&perf);
    CHECK(hr == S_OK && perf != NULL, "CoCreate DirectMusicPerformance hr=0x%08lx", (unsigned long)hr);
    if (perf) {
        DMUS_PMSG *big = NULL;
        hr = IDirectMusicPerformance8_AllocPMsg(perf, 70000u, &big);
        CHECK(hr == S_OK && big != NULL && big->dwSize == 70000u,
              "AllocPMsg(70000 B) hr=0x%08lx", (unsigned long)hr);
        if (big) IDirectMusicPerformance8_FreePMsg(perf, big);

        const DWORD nlive = 65537u;
        DMUS_PMSG **msgs = (DMUS_PMSG **)VirtualAlloc(NULL, (size_t)nlive * sizeof(DMUS_PMSG *),
                                                      MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(msgs != NULL, "VirtualAlloc PMsg pointer array");
        if (msgs) {
            DWORD ok_cnt = 0;
            for (DWORD i = 0; i < nlive; i++) {
                hr = IDirectMusicPerformance8_AllocPMsg(perf, sizeof(DMUS_PMSG), &msgs[i]);
                if (hr != S_OK || !msgs[i]) break;
                ok_cnt++;
            }
            CHECK(ok_cnt == nlive, "AllocPMsg 65537 live msgs got=%lu", (unsigned long)ok_cnt);
            for (DWORD i = 0; i < ok_cnt; i++) IDirectMusicPerformance8_FreePMsg(perf, msgs[i]);
            VirtualFree(msgs, 0, MEM_RELEASE);
        }
        IDirectMusicPerformance8_Release(perf);
    }
#endif

    /* (d) IDirectMusicSynth8::Download (>65536 downloads) */
    IDirectMusicSynth8 *synth = NULL;
    hr = CoCreateInstance(&CLSID_DirectMusicSynth, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IDirectMusicSynth8, (void **)&synth);
    CHECK(hr == S_OK && synth != NULL, "CoCreate DirectMusicSynth hr=0x%08lx", (unsigned long)hr);
    if (synth) {
        hr = IDirectMusicSynth8_Open(synth, NULL);
        CHECK(hr == S_OK, "IDirectMusicSynth8::Open hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK) {
            DWORD dummy = 0x12345678u;
            DWORD ok_dl = 0;
            for (DWORD i = 0; i < 65537u; i++) {
                HANDLE hdl = NULL;
                BOOL bfree = FALSE;
                hr = IDirectMusicSynth8_Download(synth, &hdl, &dummy, &bfree);
                if (hr != S_OK) break;
                ok_dl++;
            }
            CHECK(ok_dl == 65537u, "IDirectMusicSynth8::Download 65537 got=%lu", (unsigned long)ok_dl);
            IDirectMusicSynth8_Close(synth);
        }
        IDirectMusicSynth8_Release(synth);
    }

    test_dmusic_h21_s6_04_stack();

    CoUninitialize();
}

/* ================================================================== 7. console_output */

static void test_console_output(void)
{
    HANDLE csb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                                           NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(csb != INVALID_HANDLE_VALUE, "CreateConsoleScreenBuffer gle=%lu", (unsigned long)GetLastError());
    if (csb == INVALID_HANDLE_VALUE) return;

    /* Use '\r' so put_text does zero scrolling/memmove on 16 MiB+ writes (completes in ~30 ms). */
    const DWORD big_a = (16u << 20) + 64u; /* > old 16 MiB MAX_ANSI_CONVERT */
    char *abuf = (char *)VirtualAlloc(NULL, big_a, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(abuf != NULL, "VirtualAlloc >16 MiB ANSI console buffer");
    if (abuf) {
        memset(abuf, '\r', big_a);
        DWORD wr = 0;
        BOOL ok = WriteConsoleA(csb, abuf, big_a, &wr, NULL);
        CHECK(ok && wr == big_a, "WriteConsoleA(>16 MiB) ok=%d wr=%lu gle=%lu",
              (int)ok, (unsigned long)wr, (unsigned long)GetLastError());

        wr = 0;
        ok = WriteFile(csb, abuf, big_a, &wr, NULL);
        CHECK(ok && wr == big_a, "WriteFile(csb, >16 MiB) ok=%d wr=%lu gle=%lu",
              (int)ok, (unsigned long)wr, (unsigned long)GetLastError());
        VirtualFree(abuf, 0, MEM_RELEASE);
    }

    const DWORD big_w = (8u << 20) + 64u; /* > old MAX_ANSI_CONVERT / sizeof(WCHAR) */
    WCHAR *wbuf = (WCHAR *)VirtualAlloc(NULL, (size_t)big_w * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(wbuf != NULL, "VirtualAlloc >16 MiB WCHAR console buffer");
    if (wbuf) {
        for (DWORD i = 0; i < big_w; i++) wbuf[i] = L'\r';
        DWORD wr = 0;
        BOOL ok = WriteConsoleW(csb, wbuf, big_w, &wr, NULL);
        CHECK(ok && wr == big_w, "WriteConsoleW(>8M WCHARs) ok=%d wr=%lu gle=%lu",
              (int)ok, (unsigned long)wr, (unsigned long)GetLastError());
        VirtualFree(wbuf, 0, MEM_RELEASE);
    }

    CloseHandle(csb);

    /* S126-OPEN-5 (Win11 26100 S126-RP-05): CreateConsoleScreenBuffer accepts FILE_SHARE_DELETE (4) */
    SetLastError(0x13572468u);
    HANDLE csb_del = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE,
                                               FILE_SHARE_DELETE,
                                               NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(csb_del != INVALID_HANDLE_VALUE && GetLastError() == 0x13572468u,
          "S126-OPEN-5 CreateConsoleScreenBuffer(FILE_SHARE_DELETE) h=%p gle=%lu",
          csb_del, (unsigned long)GetLastError());
    if (csb_del != INVALID_HANDLE_VALUE) CloseHandle(csb_del);

    SetLastError(0);
    HANDLE csb_badsh = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE,
                                                 8u,
                                                 NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(csb_badsh == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
          "S126-OPEN-5 CreateConsoleScreenBuffer(share=8) h=%p gle=%lu",
          csb_badsh, (unsigned long)GetLastError());
    if (csb_badsh != INVALID_HANDLE_VALUE) CloseHandle(csb_badsh);
}

/* ================================================================== 8. ansi_compat */

static void test_ansi_compat(void)
{
    char tmp_dir[MAX_PATH], path[MAX_PATH], out[MAX_PATH];
    GetTempPathA(sizeof(tmp_dir), tmp_dir);
    snprintf(path, sizeof(path), "%sh20_s6_sp_%lu.txt", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA(shortpath test)");
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        DWORD need = GetShortPathNameA(path, NULL, 0);
        CHECK(need > 1 && need <= MAX_PATH, "GetShortPathNameA size query need=%lu", (unsigned long)need);
        DWORD got = GetShortPathNameA(path, out, sizeof(out));
        CHECK(got > 0 && got + 1 == need, "GetShortPathNameA got=%lu need=%lu", (unsigned long)got, (unsigned long)need);
        SetLastError(0);
        CHECK(GetShortPathNameA(path, (LPSTR)(uintptr_t)0x1000, sizeof(out)) == 0 &&
              GetLastError() == ERROR_NOACCESS,
              "GetShortPathNameA(unwritable) -> ERROR_NOACCESS");
        DeleteFileA(path);
    }
}

int main(void)
{
    test_mapi32();
    test_apphelp();
    test_loadperf();
    test_perflib();
    test_msvfw32();
    test_dmusic();
    test_console_output();
    test_ansi_compat();

    if (g_fails) {
        fprintf(stderr, "TEST_H20_S6_CAPS_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H20_S6_CAPS_1440 OK (%d checks)\n", g_checks);
    return 0;
}
