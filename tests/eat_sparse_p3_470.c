/*
 * eat_sparse_p3_470.c — Comprehensive verification for Topic 470:
 * Sparse Satellite Synthetic PE EAT Parity Sweep #4 (11 DLLs -> 100% Wine .spec coverage).
 *
 * Tests BOTH x86_64 and i386:
 *  1. Manual PE Export Address Table (EAT) walk + GetProcAddress on all 11 DLLs.
 *  2. Pure-Windows functional round-trips, size queries, handle lifecycle, and
 *     bad-pointer / i386 stdcall & cdecl stack safety across all 11 DLLs.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* Walk the in-memory PE Export Address Table of hMod and count + verify exported names. */
static DWORD walk_pe_eat(HMODULE hMod, const char *const *must_have, size_t n_must, const char *dll)
{
    if (!hMod) {
        CHECK(0, "%s: LoadLibrary failed (err=%lu)", dll, GetLastError());
        return 0;
    }
    const BYTE *base = (const BYTE *)hMod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE, "%s: bad DOS signature 0x%x", dll, dos->e_magic);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;

    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    CHECK(nt->Signature == IMAGE_NT_SIGNATURE, "%s: bad NT signature 0x%lx", dll, (unsigned long)nt->Signature);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;

    DWORD exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    CHECK(exp_rva != 0, "%s: empty export directory", dll);
    if (!exp_rva) return 0;

    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + exp_rva);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    DWORD count = ed->NumberOfNames;

    for (size_t i = 0; i < n_must; i++) {
        int found_eat = 0;
        for (DWORD j = 0; j < count; j++) {
            const char *en = (const char *)(base + names[j]);
            if (strcmp(en, must_have[i]) == 0) { found_eat = 1; break; }
        }
        FARPROC fp = GetProcAddress(hMod, must_have[i]);
        CHECK(found_eat, "%s: missing '%s' in PE EAT (count=%lu)", dll, must_have[i], (unsigned long)count);
        CHECK(fp != NULL, "%s: GetProcAddress('%s') returned NULL", dll, must_have[i]);
    }
    return count;
}

/* ================================================================== 1. esent.dll */
typedef LONG JET_ERR_T;
typedef ULONG_PTR JET_INSTANCE_T;
typedef ULONG_PTR JET_SESID_T;
typedef ULONG JET_DBID_T;
typedef ULONG_PTR JET_TABLEID_T;
typedef ULONG JET_COLUMNID_T;

typedef struct {
    ULONG cbStruct;
    ULONG columnid;
    ULONG coltyp;
    WORD  wCountry, langid, cp, wCollate;
    ULONG cbMax;
    ULONG grbit;
} JET_COLUMNDEF_T;

typedef struct {
    ULONG columnid;
    const void *pvData;
    ULONG cbData;
    ULONG grbit;
    ULONG ibLongValue;
    ULONG itagSequence;
    LONG  err;
} JET_SETCOLUMN_T;

typedef struct {
    ULONG columnid;
    void *pvData;
    ULONG cbData;
    ULONG cbActual;
    ULONG grbit;
    ULONG ibLongValue;
    ULONG itagSequence;
    ULONG columnidNextTagged;
    LONG  err;
} JET_RETRIEVECOLUMN_T;

typedef struct {
    ULONG cbStruct;
    ULONG centriesLT;
    ULONG centriesInRange;
    ULONG centriesTotal;
} JET_RECPOS_T;

static void test_esent(void)
{
    HMODULE m = LoadLibraryA("esent.dll");
    static const char *const req[] = {
        "DebugExtensionInitialize", "DebugExtensionNotify", "DebugExtensionUninitialize",
        "JetCreateInstance", "JetCreateInstance2", "JetCreateInstance2W",
        "JetInit3", "JetEnableMultiInstance", "JetGetInstanceInfo", "JetGetVersion",
        "JetBeginSession", "JetDupSession", "JetSetSessionContext", "JetResetSessionContext",
        "JetCreateDatabase", "JetOpenDatabase", "JetAttachDatabase", "JetDetachDatabase2",
        "JetCreateTable", "JetRenameTable", "JetAddColumn", "JetDeleteColumn", "JetRenameColumn",
        "JetCreateIndex", "JetDeleteIndex", "JetSetCurrentIndex", "JetGetCurrentIndex",
        "JetDupCursor", "JetOpenTempTable", "JetSetColumns", "JetRetrieveColumns",
        "JetUpdate2", "JetEscrowUpdate", "JetMakeKey", "JetSeek", "JetRetrieveKey",
        "JetGetBookmark", "JetGotoBookmark", "JetGetRecordPosition", "JetGotoPosition",
        "JetIndexRecordCount", "JetSetLS", "JetGetLS", "JetGetTableInfo",
        "JetOSSnapshotPrepare", "JetOSSnapshotEnd", "JetFreeBuffer", "JetUpgradeDatabase"
    };
    DWORD n = walk_pe_eat(m, req, sizeof(req) / sizeof(req[0]), "esent.dll");
    CHECK(n >= 336, "esent.dll EAT count=%lu < 336", (unsigned long)n);
    if (!m) return;

    /* DebugExtension round-trip (checks DebugExtensionNotify ULONG + uint64_t = @12 ABI on i386!) */
    HRESULT (WINAPI *pDbgInit)(ULONG *, ULONG *) = (void *)GetProcAddress(m, "DebugExtensionInitialize");
    void (WINAPI *pDbgNotify)(ULONG, uint64_t) = (void *)GetProcAddress(m, "DebugExtensionNotify");
    void (WINAPI *pDbgUninit)(void) = (void *)GetProcAddress(m, "DebugExtensionUninitialize");
    ULONG ver = 0, flg = 99;
    CHECK(pDbgInit(&ver, &flg) == S_OK && ver == 0x00010000u && flg == 0, "DebugExtensionInitialize failed");
    CHECK(pDbgInit(NULL, &flg) == E_INVALIDARG, "DebugExtensionInitialize(NULL) should fail");
    pDbgNotify(1, 0x1122334455667788ULL);
    pDbgUninit();

    /* Full ANSI ESE engine round-trip */
    JET_ERR_T (WINAPI *pCreateInst)(JET_INSTANCE_T *, const char *) = (void *)GetProcAddress(m, "JetCreateInstance");
    JET_ERR_T (WINAPI *pInit)(JET_INSTANCE_T *) = (void *)GetProcAddress(m, "JetInit");
    JET_ERR_T (WINAPI *pTerm)(JET_INSTANCE_T) = (void *)GetProcAddress(m, "JetTerm");
    JET_ERR_T (WINAPI *pBeginSes)(JET_INSTANCE_T, JET_SESID_T *, const char *, const char *) = (void *)GetProcAddress(m, "JetBeginSession");
    JET_ERR_T (WINAPI *pEndSes)(JET_SESID_T, ULONG) = (void *)GetProcAddress(m, "JetEndSession");
    JET_ERR_T (WINAPI *pGetVer)(JET_SESID_T, ULONG *) = (void *)GetProcAddress(m, "JetGetVersion");
    JET_ERR_T (WINAPI *pSetCtx)(JET_SESID_T, ULONG_PTR) = (void *)GetProcAddress(m, "JetSetSessionContext");
    JET_ERR_T (WINAPI *pResetCtx)(JET_SESID_T) = (void *)GetProcAddress(m, "JetResetSessionContext");
    JET_ERR_T (WINAPI *pCreateDb)(JET_SESID_T, const char *, const char *, JET_DBID_T *, ULONG) = (void *)GetProcAddress(m, "JetCreateDatabase");
    JET_ERR_T (WINAPI *pCloseDb)(JET_SESID_T, JET_DBID_T, ULONG) = (void *)GetProcAddress(m, "JetCloseDatabase");
    JET_ERR_T (WINAPI *pSetMax)(JET_SESID_T, JET_DBID_T, ULONG, ULONG) = (void *)GetProcAddress(m, "JetSetMaxDatabaseSize");
    JET_ERR_T (WINAPI *pGetMax)(JET_SESID_T, JET_DBID_T, ULONG *, ULONG) = (void *)GetProcAddress(m, "JetGetMaxDatabaseSize");
    JET_ERR_T (WINAPI *pCreateTbl)(JET_SESID_T, JET_DBID_T, const char *, ULONG, ULONG, JET_TABLEID_T *) = (void *)GetProcAddress(m, "JetCreateTable");
    JET_ERR_T (WINAPI *pCloseTbl)(JET_SESID_T, JET_TABLEID_T) = (void *)GetProcAddress(m, "JetCloseTable");
    JET_ERR_T (WINAPI *pAddCol)(JET_SESID_T, JET_TABLEID_T, const char *, const JET_COLUMNDEF_T *, const void *, ULONG, JET_COLUMNID_T *) = (void *)GetProcAddress(m, "JetAddColumn");
    JET_ERR_T (WINAPI *pCreateIdx)(JET_SESID_T, JET_TABLEID_T, const char *, ULONG, const char *, ULONG, ULONG) = (void *)GetProcAddress(m, "JetCreateIndex");
    JET_ERR_T (WINAPI *pSetIdx)(JET_SESID_T, JET_TABLEID_T, const char *) = (void *)GetProcAddress(m, "JetSetCurrentIndex");
    JET_ERR_T (WINAPI *pGetIdx)(JET_SESID_T, JET_TABLEID_T, char *, ULONG) = (void *)GetProcAddress(m, "JetGetCurrentIndex");
    JET_ERR_T (WINAPI *pPrepUpd)(JET_SESID_T, JET_TABLEID_T, ULONG) = (void *)GetProcAddress(m, "JetPrepareUpdate");
    JET_ERR_T (WINAPI *pSetCols)(JET_SESID_T, JET_TABLEID_T, JET_SETCOLUMN_T *, ULONG) = (void *)GetProcAddress(m, "JetSetColumns");
    JET_ERR_T (WINAPI *pRetCols)(JET_SESID_T, JET_TABLEID_T, JET_RETRIEVECOLUMN_T *, ULONG) = (void *)GetProcAddress(m, "JetRetrieveColumns");
    JET_ERR_T (WINAPI *pUpd2)(JET_SESID_T, JET_TABLEID_T, void *, ULONG, ULONG *, ULONG) = (void *)GetProcAddress(m, "JetUpdate2");
    JET_ERR_T (WINAPI *pMove)(JET_SESID_T, JET_TABLEID_T, LONG, ULONG) = (void *)GetProcAddress(m, "JetMove");
    JET_ERR_T (WINAPI *pEscrow)(JET_SESID_T, JET_TABLEID_T, JET_COLUMNID_T, void *, ULONG, void *, ULONG, ULONG *, ULONG) = (void *)GetProcAddress(m, "JetEscrowUpdate");
    JET_ERR_T (WINAPI *pGetBm)(JET_SESID_T, JET_TABLEID_T, void *, ULONG, ULONG *) = (void *)GetProcAddress(m, "JetGetBookmark");
    JET_ERR_T (WINAPI *pGotoBm)(JET_SESID_T, JET_TABLEID_T, void *, ULONG) = (void *)GetProcAddress(m, "JetGotoBookmark");
    JET_ERR_T (WINAPI *pRecCnt)(JET_SESID_T, JET_TABLEID_T, ULONG *, ULONG) = (void *)GetProcAddress(m, "JetIndexRecordCount");
    JET_ERR_T (WINAPI *pGetPos)(JET_SESID_T, JET_TABLEID_T, JET_RECPOS_T *, ULONG) = (void *)GetProcAddress(m, "JetGetRecordPosition");
    JET_ERR_T (WINAPI *pSetLS)(JET_SESID_T, JET_TABLEID_T, ULONG_PTR, ULONG) = (void *)GetProcAddress(m, "JetSetLS");
    JET_ERR_T (WINAPI *pGetLS)(JET_SESID_T, JET_TABLEID_T, ULONG_PTR *, ULONG) = (void *)GetProcAddress(m, "JetGetLS");
    JET_ERR_T (WINAPI *pDupCur)(JET_SESID_T, JET_TABLEID_T, JET_TABLEID_T *, ULONG) = (void *)GetProcAddress(m, "JetDupCursor");
    JET_ERR_T (WINAPI *pOpenTmp)(JET_SESID_T, const JET_COLUMNDEF_T *, ULONG, ULONG, JET_TABLEID_T *, JET_COLUMNID_T *) = (void *)GetProcAddress(m, "JetOpenTempTable");

    JET_INSTANCE_T inst = 0;
    JET_SESID_T ses = 0;
    JET_DBID_T db = 0;
    JET_TABLEID_T tbl = 0, dup = 0, tmp = 0;
    CHECK(pCreateInst(&inst, "p3_470_inst") == 0 && inst != 0, "JetCreateInstance failed");
    CHECK(pInit(&inst) == 0, "JetInit failed");
    CHECK(pBeginSes(inst, &ses, NULL, NULL) == 0 && ses != 0, "JetBeginSession failed");

    ULONG jver = 0;
    CHECK(pGetVer(ses, &jver) == 0 && jver != 0, "JetGetVersion failed");
    CHECK(pSetCtx(ses, 0x1234) == 0 && pResetCtx(ses) == 0, "JetSet/ResetSessionContext failed");

    char dbpath[MAX_PATH];
    GetTempPathA(MAX_PATH, dbpath);
    strcat(dbpath, "titania_470_test.edb");
    DeleteFileA(dbpath);
    CHECK(pCreateDb(ses, dbpath, NULL, &db, 1 /* JET_bitDbOverwriteExisting */) == 0, "JetCreateDatabase failed");

    ULONG maxpg = 0;
    CHECK(pSetMax(ses, db, 4096, 0) == 0 && pGetMax(ses, db, &maxpg, 0) == 0 && maxpg == 4096, "JetSet/GetMaxDatabaseSize failed");
    CHECK(pCreateTbl(ses, db, "items", 1, 80, &tbl) == 0, "JetCreateTable failed");

    JET_COLUMNDEF_T cdef = { sizeof(cdef), 0, 4 /* JET_coltypLong */, 1, 0x0409, 1200, 0, 4, 0 };
    JET_COLUMNID_T cid = 0;
    CHECK(pAddCol(ses, tbl, "count", &cdef, NULL, 0, &cid) == 0 && cid != 0, "JetAddColumn failed");
    CHECK(pCreateIdx(ses, tbl, "pk_count", 0, "+count\0\0", 8, 80) == 0, "JetCreateIndex failed");
    CHECK(pSetIdx(ses, tbl, "pk_count") == 0, "JetSetCurrentIndex failed");
    char idxname[64] = {0};
    CHECK(pGetIdx(ses, tbl, idxname, sizeof(idxname)) == 0 && strcmp(idxname, "pk_count") == 0, "JetGetCurrentIndex='%s'", idxname);

    LONG v1 = 100;
    JET_SETCOLUMN_T sc = { cid, &v1, sizeof(v1), 0, 0, 1, 0 };
    CHECK(pPrepUpd(ses, tbl, 0) == 0, "JetPrepareUpdate failed");
    CHECK(pSetCols(ses, tbl, &sc, 1) == 0 && sc.err == 0, "JetSetColumns failed");
    ULONG bm = 0, bm_act = 0;
    CHECK(pUpd2(ses, tbl, &bm, sizeof(bm), &bm_act, 0) == 0 && bm_act == sizeof(ULONG), "JetUpdate2 failed");
    CHECK(pMove(ses, tbl, (LONG)0x80000000u, 0) == 0, "JetMove first failed");

    LONG delta = 23, oldv = 0;
    ULONG oldact = 0;
    CHECK(pEscrow(ses, tbl, cid, &delta, sizeof(delta), &oldv, sizeof(oldv), &oldact, 0) == 0 && oldv == 100, "JetEscrowUpdate old=%ld", (long)oldv);

    LONG gotv = 0;
    JET_RETRIEVECOLUMN_T rc = { cid, &gotv, sizeof(gotv), 0, 0, 0, 1, 0, 0 };
    CHECK(pRetCols(ses, tbl, &rc, 1) == 0 && rc.err == 0 && gotv == 123, "JetRetrieveColumns got=%ld", (long)gotv);

    ULONG bm2 = 0, bm2_act = 0, nrec = 0;
    JET_RECPOS_T pos = {0};
    CHECK(pGetBm(ses, tbl, &bm2, sizeof(bm2), &bm2_act) == 0 && bm2 == bm, "JetGetBookmark failed");
    CHECK(pRecCnt(ses, tbl, &nrec, 0) == 0 && nrec == 1, "JetIndexRecordCount=%lu", (unsigned long)nrec);
    CHECK(pGetPos(ses, tbl, &pos, sizeof(pos)) == 0 && pos.centriesTotal == 1, "JetGetRecordPosition failed");

    ULONG_PTR ls_out = 0;
    CHECK(pSetLS(ses, tbl, 0xCAFE, 0) == 0 && pGetLS(ses, tbl, &ls_out, 0) == 0 && ls_out == 0xCAFE, "JetSet/GetLS failed");
    CHECK(pDupCur(ses, tbl, &dup, 0) == 0 && dup != 0, "JetDupCursor failed");
    CHECK(pGotoBm(ses, dup, &bm2, sizeof(bm2)) == 0, "JetGotoBookmark failed");
    CHECK(pCloseTbl(ses, dup) == 0, "JetCloseTable(dup) failed");

    JET_COLUMNID_T tcid = 0;
    CHECK(pOpenTmp(ses, &cdef, 1, 0, &tmp, &tcid) == 0 && tmp != 0 && tcid != 0, "JetOpenTempTable failed");
    CHECK(pCloseTbl(ses, tmp) == 0, "JetCloseTable(tmp) failed");

    /* Round 2 regressions: H1, H2, H3, M1, L1 */
    JET_ERR_T (WINAPI *pSetIdxW)(JET_SESID_T, JET_TABLEID_T, const WCHAR *) = (void *)GetProcAddress(m, "JetSetCurrentIndexW");
    JET_ERR_T (WINAPI *pOpenTmp3)(JET_SESID_T, const JET_COLUMNDEF_T *, ULONG, void *, ULONG, JET_TABLEID_T *, JET_COLUMNID_T *) = (void *)GetProcAddress(m, "JetOpenTempTable3");
    JET_ERR_T (WINAPI *pGetTblColA)(JET_SESID_T, JET_TABLEID_T, const char *, void *, ULONG, ULONG) = (void *)GetProcAddress(m, "JetGetTableColumnInfoA");
    JET_ERR_T (WINAPI *pGetColA)(JET_SESID_T, JET_DBID_T, const char *, const char *, void *, ULONG, ULONG) = (void *)GetProcAddress(m, "JetGetColumnInfoA");
    JET_ERR_T (WINAPI *pSetSysA)(JET_INSTANCE_T *, JET_SESID_T, ULONG, ULONG_PTR, const char *) = (void *)GetProcAddress(m, "JetSetSystemParameterA");
    JET_ERR_T (WINAPI *pGetSysA)(JET_INSTANCE_T, JET_SESID_T, ULONG, ULONG_PTR *, char *, ULONG) = (void *)GetProcAddress(m, "JetGetSystemParameterA");
    JET_ERR_T (WINAPI *pRecSz)(JET_SESID_T, JET_TABLEID_T, void *, ULONG) = (void *)GetProcAddress(m, "JetGetRecordSize");
    JET_ERR_T (WINAPI *pAttachInfoA)(void *, ULONG, ULONG *) = (void *)GetProcAddress(m, "JetGetAttachInfoA");
    JET_ERR_T (WINAPI *pRetKey)(JET_SESID_T, JET_TABLEID_T, void *, ULONG, ULONG *, ULONG) = (void *)GetProcAddress(m, "JetRetrieveKey");

    /* H1: unreadable non-null string pointers must fail, never crash or coerce to NULL */
    CHECK(pSetIdxW(ses, tbl, (const WCHAR *)(uintptr_t)0x1) == -1003, "H1: JetSetCurrentIndexW(bad) should fail");
    CHECK(pSetIdx(ses, tbl, (const char *)(uintptr_t)0x1) == -1003, "H1: JetSetCurrentIndexA(bad) should fail");

    /* H2: i386 mul overflow guards */
    JET_TABLEID_T bad_tmp = 0;
    CHECK(pOpenTmp3(ses, &cdef, 0x20000001u, NULL, 0, &bad_tmp, &tcid) == -1003, "H2: JetOpenTempTable3 overflow should fail");
    CHECK(pSetCols(ses, tbl, &sc, 0x0924924Au) == -1003, "H2: JetSetColumns overflow should fail");
    CHECK(pRetCols(ses, tbl, &rc, 0x08000001u) == -1003, "H2: JetRetrieveColumns overflow should fail");

    /* H3: JET_ColInfoByColid (6) passes ULONG* colid; JET_ColInfoBase (4) fills 540B JET_COLUMNBASE_A */
    JET_COLUMNDEF_T byid = {0};
    CHECK(pGetTblColA(ses, tbl, (const char *)&cid, &byid, sizeof(byid), 6 /* JET_ColInfoByColid */) == 0 && byid.columnid == cid,
          "H3: JetGetTableColumnInfoA(ByColid) failed");
    typedef struct {
        ULONG cbStruct, columnid, coltyp;
        WORD wCountry, langid, cp, wFiller;
        ULONG cbMax, grbit;
        char szBaseTableName[256], szBaseColumnName[256];
    } JET_COLUMNBASE_A_T;
    JET_COLUMNBASE_A_T cba = {0};
    CHECK(sizeof(cba) == 540, "H3: JET_COLUMNBASE_A size=%zu", sizeof(cba));
    CHECK(pGetTblColA(ses, tbl, "count", &cba, sizeof(cba), 4 /* JET_ColInfoBase */) == 0 &&
          cba.columnid == cid && strcmp(cba.szBaseTableName, "items") == 0 && strcmp(cba.szBaseColumnName, "count") == 0,
          "H3: JetGetTableColumnInfoA(ColInfoBase) failed");
    memset(&cba, 0, sizeof(cba));
    CHECK(pGetColA(ses, db, "items", "count", &cba, sizeof(cba), 4) == 0 && cba.columnid == cid,
          "H3: JetGetColumnInfoA(ColInfoBase) failed");

    /* M1: JetGetSystemParameterA preserves truncated output on JET_wrnBufferTruncated (1006) */
    CHECK(pSetSysA(&inst, 0, 100 /* JET_paramBaseName */, 0, "abcdefghijkl") == 0, "M1: JetSetSystemParameterA failed");
    char trunc[6] = {0};
    CHECK(pGetSysA(inst, 0, 100, NULL, trunc, sizeof(trunc)) == 1006 && strcmp(trunc, "abcde") == 0,
          "M1: JetGetSystemParameterA truncated='%s'", trunc);

    /* L1: full 64B JET_RECSIZE + bad out-pointer checks */
    uint64_t rsz[8] = { 99, 99, 99, 99, 99, 99, 99, 99 };
    CHECK(pRecSz(ses, tbl, rsz, 0) == 0 && rsz[0] == 4 && rsz[4] == 1 && rsz[7] == 0, "L1: JetGetRecordSize failed");
    CHECK(pAttachInfoA((void *)(uintptr_t)0x1, 16, NULL) == -1003, "L1: JetGetAttachInfoA(bad) failed");
    CHECK(pRetKey(ses, tbl, (void *)(uintptr_t)0x1, 16, NULL, 0) == -1003, "L1: JetRetrieveKey(bad) failed");

    CHECK(pCloseTbl(ses, tbl) == 0, "JetCloseTable failed");
    CHECK(pCloseDb(ses, db, 0) == 0, "JetCloseDatabase failed");
    CHECK(pEndSes(ses, 0) == 0, "JetEndSession failed");
    CHECK(pTerm(inst) == 0, "JetTerm failed");
    DeleteFileA(dbpath);
}

/* ================================================================== 2. rasapi32.dll */
typedef struct {
    DWORD dwSize;
    DWORD dwCountryID;
    DWORD dwNextCountryID;
    DWORD dwCountryCode;
    DWORD dwCountryNameOffset;
} RASCTRYINFO_T;

static void test_rasapi32(void)
{
    HMODULE m = LoadLibraryA("rasapi32.dll");
    static const char *const req[] = {
        "RasClearConnectionStatistics", "RasClearLinkStatistics",
        "RasGetCountryInfoA", "RasGetCountryInfoW",
        "RasGetCustomAuthDataA", "RasGetCustomAuthDataW",
        "RasGetEapUserDataA", "RasGetEapUserDataW",
        "RasSetEapUserDataA", "RasSetEapUserDataW",
        "RasGetEapUserIdentityA", "RasGetEapUserIdentityW",
        "RasFreeEapUserIdentityA", "RasFreeEapUserIdentityW",
        "RasGetSubEntryPropertiesA", "RasGetSubEntryPropertiesW",
        "RasInvokeEapUI", "RasUpdateConnection", "RasGetNapStatus",
        "RasQuerySharedAutoDial", "RasSetSharedAutoDial", "RasIsSharedConnection",
        "RasEnumConnectionsWow", "DDMGetPhonebookInfo", "RnaValidateEntryName"
    };
    DWORD n = walk_pe_eat(m, req, sizeof(req) / sizeof(req[0]), "rasapi32.dll");
    CHECK(n >= 202, "rasapi32.dll EAT count=%lu < 202", (unsigned long)n);
    if (!m) return;

    DWORD (WINAPI *pClearConn)(HANDLE) = (void *)GetProcAddress(m, "RasClearConnectionStatistics");
    DWORD (WINAPI *pClearLink)(HANDLE, DWORD) = (void *)GetProcAddress(m, "RasClearLinkStatistics");
    DWORD (WINAPI *pGetCtryA)(RASCTRYINFO_T *, DWORD *) = (void *)GetProcAddress(m, "RasGetCountryInfoA");
    DWORD (WINAPI *pGetCtryW)(RASCTRYINFO_T *, DWORD *) = (void *)GetProcAddress(m, "RasGetCountryInfoW");
    DWORD (WINAPI *pQuerySh)(BOOL *) = (void *)GetProcAddress(m, "RasQuerySharedAutoDial");
    DWORD (WINAPI *pSetSh)(BOOL) = (void *)GetProcAddress(m, "RasSetSharedAutoDial");
    DWORD (WINAPI *pIsSh)(void *, BOOL *) = (void *)GetProcAddress(m, "RasIsSharedConnection");
    DWORD (WINAPI *pGetEapW)(HANDLE, LPCWSTR, LPCWSTR, BYTE *, DWORD *) = (void *)GetProcAddress(m, "RasGetEapUserDataW");
    DWORD (WINAPI *pRnaVal)(LPCSTR) = (void *)GetProcAddress(m, "RnaValidateEntryName");

    CHECK(pClearConn(NULL) == ERROR_INVALID_HANDLE, "RasClearConnectionStatistics(NULL) expected ERROR_INVALID_HANDLE");
    CHECK(pClearLink(NULL, 1) == ERROR_INVALID_HANDLE, "RasClearLinkStatistics(NULL) expected ERROR_INVALID_HANDLE");

    /* Size query + fill for RasGetCountryInfoA & W */
    DWORD cb = 0;
    CHECK(pGetCtryA(NULL, &cb) == 603 /* ERROR_BUFFER_TOO_SMALL */ && cb > sizeof(RASCTRYINFO_T), "RasGetCountryInfoA size query failed cb=%lu", (unsigned long)cb);
    BYTE buf[128] = {0};
    RASCTRYINFO_T *ci = (RASCTRYINFO_T *)buf;
    ci->dwSize = sizeof(RASCTRYINFO_T);
    cb = sizeof(buf);
    CHECK(pGetCtryA(ci, &cb) == 0 && ci->dwCountryID == 1 && strcmp((const char *)(buf + ci->dwCountryNameOffset), "United States") == 0,
          "RasGetCountryInfoA fill failed");
    cb = sizeof(buf);
    memset(buf, 0, sizeof(buf));
    ci->dwSize = sizeof(RASCTRYINFO_T);
    CHECK(pGetCtryW(ci, &cb) == 0 && ci->dwCountryCode == 1, "RasGetCountryInfoW fill failed");

    BOOL en = FALSE;
    CHECK(pSetSh(TRUE) == 0 && pQuerySh(&en) == 0 && en == TRUE, "RasSet/QuerySharedAutoDial(TRUE) failed");
    CHECK(pSetSh(FALSE) == 0 && pQuerySh(&en) == 0 && en == FALSE, "RasSet/QuerySharedAutoDial(FALSE) failed");
    BOOL sh = TRUE;
    CHECK(pIsSh(NULL, &sh) == 0 && sh == FALSE, "RasIsSharedConnection failed");
    DWORD eap_cb = 0;
    CHECK(pGetEapW(NULL, NULL, L"NoSuchEntry", NULL, &eap_cb) == 623 /* ERROR_CANNOT_FIND_PHONEBOOK_ENTRY */, "RasGetEapUserDataW failed");
    CHECK(pRnaVal("ValidConn") == 0, "RnaValidateEntryName failed");

    /* H6 regressions: bad string pointers + RasGetPbkPath i386 mul overflow */
    DWORD (WINAPI *pGetHras)(LPCWSTR, LPCWSTR, HANDLE *) = (void *)GetProcAddress(m, "RasGetEntryHrasconnW");
    DWORD (WINAPI *pQRedial)(LPCWSTR, LPCWSTR, BOOL *) = (void *)GetProcAddress(m, "RasQueryRedialOnLinkFailure");
    DWORD (WINAPI *pClone)(LPCWSTR, LPCWSTR, LPCWSTR) = (void *)GetProcAddress(m, "DwCloneEntry");
    DWORD (WINAPI *pCustAuthA)(LPCSTR, LPCSTR, BYTE *, DWORD *) = (void *)GetProcAddress(m, "RasGetCustomAuthDataA");
    DWORD (WINAPI *pPbkPath)(LPCWSTR, LPWSTR, DWORD) = (void *)GetProcAddress(m, "RasGetPbkPath");
    HANDLE rh = NULL;
    BOOL rb = FALSE;
    WCHAR pbuf[8] = {0};
    CHECK(pGetHras(NULL, (LPCWSTR)(uintptr_t)0x1, &rh) == ERROR_INVALID_PARAMETER, "H6: RasGetEntryHrasconnW(bad) failed");
    CHECK(pQRedial(NULL, (LPCWSTR)(uintptr_t)0x1, &rb) == ERROR_INVALID_PARAMETER, "H6: RasQueryRedialOnLinkFailure(bad) failed");
    CHECK(pClone(NULL, (LPCWSTR)(uintptr_t)0x1, NULL) == ERROR_INVALID_PARAMETER, "H6: DwCloneEntry(bad) failed");
    CHECK(pCustAuthA((LPCSTR)(uintptr_t)0x1, "x", NULL, &eap_cb) == ERROR_INVALID_PARAMETER, "H6: RasGetCustomAuthDataA(bad) failed");
    CHECK(pPbkPath(NULL, pbuf, 0x80000001u) == ERROR_INVALID_PARAMETER, "H6: RasGetPbkPath overflow failed");
}

/* ================================================================== 3. mscms.dll */
static void test_mscms(void)
{
    HMODULE m = LoadLibraryA("mscms.dll");
    static const char *const req[] = {
        "WcsAssociateColorProfileWithDevice", "WcsDisassociateColorProfileFromDevice",
        "WcsEnumColorProfiles", "WcsSetDefaultColorProfile", "WcsSetDefaultRenderingIntent",
        "WcsSetUsePerUserProfiles", "WcsSetCalibrationManagementState",
        "WcsCheckColors", "WcsTranslateColors", "WcsGpCanInstallOrUninstallProfiles",
        "OpenDisplay", "CloseDisplay", "DeviceRenameEvent",
        "InternalGetDeviceConfig", "InternalSetDeviceConfig",
        "ColorCplInitialize", "ColorCplUninitialize", "DccwCreateDisplayProfileAssociationList",
        "DccwReleaseDisplayProfileAssociationList", "DccwGetGamutSize"
    };
    DWORD n = walk_pe_eat(m, req, sizeof(req) / sizeof(req[0]), "mscms.dll");
    CHECK(n >= 103, "mscms.dll EAT count=%lu < 103", (unsigned long)n);
    if (!m) return;

    BOOL (WINAPI *pSetPerUser)(LPCWSTR, DWORD, BOOL) = (void *)GetProcAddress(m, "WcsSetUsePerUserProfiles");
    BOOL (WINAPI *pGetPerUser)(LPCWSTR, DWORD, BOOL *) = (void *)GetProcAddress(m, "WcsGetUsePerUserProfiles");
    BOOL (WINAPI *pSetIntent)(DWORD, DWORD) = (void *)GetProcAddress(m, "WcsSetDefaultRenderingIntent");
    BOOL (WINAPI *pGetIntent)(DWORD, DWORD *) = (void *)GetProcAddress(m, "WcsGetDefaultRenderingIntent");
    BOOL (WINAPI *pSetCal)(BOOL) = (void *)GetProcAddress(m, "WcsSetCalibrationManagementState");
    BOOL (WINAPI *pGetCal)(BOOL *) = (void *)GetProcAddress(m, "WcsGetCalibrationManagementState");
    BOOL (WINAPI *pSetDef)(int, LPCWSTR, int, int, DWORD, LPCWSTR) = (void *)GetProcAddress(m, "WcsSetDefaultColorProfile");
    BOOL (WINAPI *pGetDefSz)(int, LPCWSTR, int, int, DWORD, DWORD *) = (void *)GetProcAddress(m, "WcsGetDefaultColorProfileSize");
    BOOL (WINAPI *pGetDef)(int, LPCWSTR, int, int, DWORD, DWORD, LPWSTR) = (void *)GetProcAddress(m, "WcsGetDefaultColorProfile");
    HANDLE (WINAPI *pOpenDisp)(LPCWSTR, LPCWSTR, DWORD, DWORD) = (void *)GetProcAddress(m, "OpenDisplay");
    BOOL (WINAPI *pCloseDisp)(HANDLE) = (void *)GetProcAddress(m, "CloseDisplay");
    BOOL (WINAPI *pSetCfg)(LPCWSTR, LPCWSTR, DWORD, DWORD, void *, DWORD) = (void *)GetProcAddress(m, "InternalSetDeviceConfig");
    BOOL (WINAPI *pGetCfg)(LPCWSTR, LPCWSTR, DWORD, DWORD, void *, DWORD *) = (void *)GetProcAddress(m, "InternalGetDeviceConfig");
    HRESULT (WINAPI *pDccwCreate)(void **) = (void *)GetProcAddress(m, "DccwCreateDisplayProfileAssociationList");
    HRESULT (WINAPI *pDccwRel)(void *) = (void *)GetProcAddress(m, "DccwReleaseDisplayProfileAssociationList");
    HRESULT (WINAPI *pDccwGamut)(LPCWSTR, float *) = (void *)GetProcAddress(m, "DccwGetGamutSize");

    BOOL b = FALSE;
    CHECK(pSetPerUser(L"DISPLAY1", 0x6D6E7472u, TRUE) && pGetPerUser(L"DISPLAY1", 0x6D6E7472u, &b) && b == TRUE, "WcsSet/GetUsePerUserProfiles failed");
    DWORD intent = 99;
    CHECK(pSetIntent(1, 2) && pGetIntent(1, &intent) && intent == 2, "WcsSet/GetDefaultRenderingIntent failed");
    CHECK(pSetCal(TRUE) && pGetCal(&b) && b == TRUE, "WcsSet/GetCalibrationManagementState failed");
    CHECK(pSetDef(1, L"DISPLAY1", 1, 1, 0, L"custom_p3.icc"), "WcsSetDefaultColorProfile failed");
    DWORD psz = 0;
    WCHAR pbuf[64] = {0};
    CHECK(pGetDefSz(1, L"DISPLAY1", 1, 1, 0, &psz) && psz == sizeof(L"custom_p3.icc"), "WcsGetDefaultColorProfileSize=%lu", (unsigned long)psz);
    CHECK(pGetDef(1, L"DISPLAY1", 1, 1, 0, sizeof(pbuf), pbuf) && wcscmp(pbuf, L"custom_p3.icc") == 0, "WcsGetDefaultColorProfile failed");
    CHECK(pSetDef(1, L"DISPLAY1", 1, 1, 0, NULL), "WcsSetDefaultColorProfile reset failed");

    HANDLE hd = pOpenDisp(NULL, L"\\\\.\\DISPLAY1", 1, 0);
    CHECK(hd != NULL && pCloseDisp(hd) && !pCloseDisp(hd), "OpenDisplay/CloseDisplay lifecycle failed");

    BYTE cfg_in[4] = { 0xDE, 0xAD, 0xBE, 0xEF }, cfg_out[4] = {0};
    DWORD csz = 0;
    CHECK(pSetCfg(NULL, L"DISPLAY1", 1, 1, cfg_in, 4), "InternalSetDeviceConfig failed");
    CHECK(!pGetCfg(NULL, L"DISPLAY1", 1, 1, NULL, &csz) && csz == 4, "InternalGetDeviceConfig size query failed");
    CHECK(pGetCfg(NULL, L"DISPLAY1", 1, 1, cfg_out, &csz) && memcmp(cfg_in, cfg_out, 4) == 0, "InternalGetDeviceConfig read failed");

    void *dl = NULL;
    float gamut = 0.0f;
    CHECK(pDccwCreate(&dl) == S_OK && dl != NULL && pDccwRel(dl) == S_OK, "Dccw list lifecycle failed");
    CHECK(pDccwGamut(L"sRGB.icm", &gamut) == S_OK && gamut > 0.5f, "DccwGetGamutSize failed");

    /* M2 & L2 regressions: WcsEnumColorProfilesSize bad record, WcsTranslateColors FLOAT16, unreadable device */
    BOOL (WINAPI *pEnumSz)(DWORD, void *, DWORD *) = (void *)GetProcAddress(m, "WcsEnumColorProfilesSize");
    HANDLE (WINAPI *pOpenProfW)(void *, DWORD, DWORD, DWORD) = (void *)GetProcAddress(m, "OpenColorProfileW");
    BOOL (WINAPI *pCloseProf)(HANDLE) = (void *)GetProcAddress(m, "CloseColorProfile");
    HANDLE (WINAPI *pCreateXform)(HANDLE *, DWORD, DWORD *, DWORD, DWORD, DWORD) = (void *)GetProcAddress(m, "CreateMultiProfileTransform");
    BOOL (WINAPI *pDelXform)(HANDLE) = (void *)GetProcAddress(m, "DeleteColorTransform");
    BOOL (WINAPI *pWcsTrans)(HANDLE, DWORD, DWORD, DWORD, DWORD, void *, DWORD, DWORD, DWORD, void *) = (void *)GetProcAddress(m, "WcsTranslateColors");

    HANDLE (WINAPI *pCreateIcc)(HANDLE, DWORD) = (void *)GetProcAddress(m, "WcsCreateIccProfile");

    DWORD esz = 99;
    CHECK(!pEnumSz(0, (void *)(uintptr_t)0x1, &esz), "M2: WcsEnumColorProfilesSize(bad) should fail");
    CHECK(!pGetDefSz(0, (LPCWSTR)(uintptr_t)0x1, 1, 1, 0, &esz), "L2: WcsGetDefaultColorProfileSize(bad) should fail");
    CHECK(pCreateIcc != NULL, "WcsCreateIccProfile missing");
    if (pCreateIcc) {
        SetLastError(0);
        CHECK(pCreateIcc((HANDLE)(uintptr_t)0x12345, 0) == NULL && GetLastError() == ERROR_INVALID_HANDLE,
              "C1-R2: WcsCreateIccProfile(invalid) should fail with ERROR_INVALID_HANDLE (err=%lu)", (unsigned long)GetLastError());
    }
    if (pOpenProfW && pCloseProf && pCreateXform && pDelXform && pWcsTrans) {
        typedef struct { DWORD dwType; void *pProfileData; DWORD cbDataSize; } PROF_T;
        WCHAR srgb[] = L"sRGB Color Space Profile.icm";
        PROF_T pr = { 1 /* PROFILE_FILENAME */, srgb, sizeof(srgb) };
        HANDLE hp = pOpenProfW(&pr, 1 /* PROFILE_READ */, 1, 3 /* OPEN_EXISTING */);
        CHECK(hp != NULL, "OpenColorProfileW(sRGB) failed");
        if (hp) {
            if (pCreateIcc) {
                HANDLE hicc = pCreateIcc(hp, 0);
                CHECK(hicc != NULL && hicc != hp && pCloseProf(hicc), "C1-R2: WcsCreateIccProfile(valid) failed");
            }
            HANDLE hs[2] = { hp, hp };
            DWORD intents[2] = { 0, 0 };
            HANDLE hx = pCreateXform(hs, 2, intents, 2, 0, 0);
            if (hx) {
                uint16_t in_f16[3] = { 0x3C00u, 0x3800u, 0x0000u }; /* 1.0, 0.5, 0.0 */
                uint16_t out_f16[3] = { 0, 0, 0 };
                CHECK(pWcsTrans(hx, 1, 3, 7 /* COLOR_FLOAT16 */, sizeof(in_f16), in_f16, 3, 7, sizeof(out_f16), out_f16) &&
                      out_f16[0] != 0 && out_f16[1] != 0, "M2: WcsTranslateColors(COLOR_FLOAT16) failed (out=0x%x,0x%x)", out_f16[0], out_f16[1]);
                pDelXform(hx);
            }
            pCloseProf(hp);
        }
    }
}

/* ================================================================== 4. t2embed.dll */
static void test_t2embed(void)
{
    HMODULE m = LoadLibraryA("t2embed.dll");
    static const char *const req[] = {
        "TTCharToUnicode", "TTEmbedFontEx", "TTEmbedFontFromFileA",
        "TTEnableEmbeddingForFacename", "TTGetEmbeddedFontInfo", "TTGetNewFontName",
        "TTRunValidationTests", "TTRunValidationTestsEx",
        "_TTCharToUnicode@24", "_TTDeleteEmbeddedFont@12", "_TTEmbedFontFromFileA@52",
        "_TTEnableEmbeddingForFacename@8", "_TTGetEmbeddedFontInfo@28", "_TTRunValidationTests@8"
    };
    DWORD n = walk_pe_eat(m, req, sizeof(req) / sizeof(req[0]), "t2embed.dll");
    CHECK(n >= 25, "t2embed.dll EAT count=%lu < 25", (unsigned long)n);
    if (!m) return;

    LONG (WINAPI *pEn)(LPCSTR, BOOL) = (void *)GetProcAddress(m, "TTEnableEmbeddingForFacename");
    LONG (WINAPI *pIsEn)(LPCSTR, BOOL *) = (void *)GetProcAddress(m, "TTIsEmbeddingEnabledForFacename");
    LONG (WINAPI *pEnDec)(LPCSTR, BOOL) = (void *)GetProcAddress(m, "_TTEnableEmbeddingForFacename@8");
    LONG (WINAPI *pNewName)(HANDLE *, LPWSTR, LONG, LPSTR, LONG) = (void *)GetProcAddress(m, "TTGetNewFontName");
    LONG (WINAPI *pVal)(HDC, void *) = (void *)GetProcAddress(m, "TTRunValidationTests");

    BOOL enabled = TRUE;
    CHECK(pEn("TestFace470", FALSE) == 0 && pIsEn("TestFace470", &enabled) == 0 && enabled == FALSE, "TTEnableEmbeddingForFacename(FALSE) failed");
    CHECK(pEnDec("TestFace470", TRUE) == 0 && pIsEn("TestFace470", &enabled) == 0 && enabled == TRUE, "_TTEnableEmbeddingForFacename@8(TRUE) failed");
    HANDLE badh = (HANDLE)(uintptr_t)0x1234;
    CHECK(pNewName(&badh, NULL, 0, NULL, 0) != 0, "TTGetNewFontName(bad) should fail");
    CHECK(pVal(NULL, NULL) == 0x0006 /* E_HDCINVALID */, "TTRunValidationTests(NULL) expected E_HDCINVALID");
}

/* ================================================================== 5 & 6. coremessaging.dll & twinapi.appcore.dll */
static void test_coremessaging_and_twinapi(void)
{
    HMODULE cm = LoadLibraryA("coremessaging.dll");
    static const char *const req_cm[] = {
        "CoreUICallComputeMaximumMessageSize", "CoreUICallCreateConversationHost",
        "CoreUICallCreateEndpointHost", "CoreUICallSend", "CoreUICallReceive",
        "CoreUIConfigureTestHost", "CoreUICreate", "CoreUICreateEx",
        "CreateDispatcherQueueController", "CreateDispatcherQueueForCurrentThread",
        "GetDispatcherQueueForCurrentThread",
        "MsgBlobCreateShared", "MsgBlobCreateStack", "MsgBufferShare", "MsgRelease",
        "MsgStringCreateShared", "MsgStringCreateStack", "ServiceMain", "SvchostPushServiceGlobals"
    };
    DWORD n_cm = walk_pe_eat(cm, req_cm, sizeof(req_cm) / sizeof(req_cm[0]), "coremessaging.dll");
    CHECK(n_cm >= 28, "coremessaging.dll EAT count=%lu < 28", (unsigned long)n_cm);
    if (cm) {
        HRESULT (WINAPI *pCreateDQ)(IUnknown **) = (void *)GetProcAddress(cm, "CreateDispatcherQueueForCurrentThread");
        HRESULT (WINAPI *pGetDQ)(IUnknown **) = (void *)GetProcAddress(cm, "GetDispatcherQueueForCurrentThread");
        HRESULT (WINAPI *pBlobShared)(const void *, DWORD, void **) = (void *)GetProcAddress(cm, "MsgBlobCreateShared");
        HRESULT (WINAPI *pBufShare)(void *, void **) = (void *)GetProcAddress(cm, "MsgBufferShare");
        HRESULT (WINAPI *pMsgRel)(void *) = (void *)GetProcAddress(cm, "MsgRelease");
        HRESULT (__cdecl *pCallSend)(void *, int, int) = (void *)GetProcAddress(cm, "CoreUICallSend");

        IUnknown *dqc = NULL, *dq = NULL;
        CHECK(pCreateDQ(&dqc) == S_OK && dqc != NULL, "CreateDispatcherQueueForCurrentThread failed");
        CHECK(pGetDQ(&dq) == S_OK && dq != NULL, "GetDispatcherQueueForCurrentThread failed");
        if (dq) dq->lpVtbl->Release(dq);
        if (dqc) dqc->lpVtbl->Release(dqc);

        void *b1 = NULL, *b2 = NULL;
        CHECK(pBlobShared("hello", 5, &b1) == S_OK && b1 != NULL, "MsgBlobCreateShared failed");
        CHECK(pBufShare(b1, &b2) == S_OK && b2 == b1, "MsgBufferShare failed");
        CHECK(pMsgRel(b2) == S_OK && pMsgRel(b1) == S_OK, "MsgRelease failed");
        CHECK(pCallSend(NULL, 1, 2) == E_INVALIDARG, "CoreUICallSend(NULL) CDECL failed");

        /* svchost service entry points outside the SCM: globals are kept, ServiceMain rejects a bad argv and returns */
        void (WINAPI *pSvcMain)(DWORD, LPWSTR *) = (void *)GetProcAddress(cm, "ServiceMain");
        void (WINAPI *pPushGlobals)(void *) = (void *)GetProcAddress(cm, "SvchostPushServiceGlobals");
        HRESULT (WINAPI *pTestSvc)(void *, void *, void *) = (void *)GetProcAddress(cm, "CoreUIInitializeTestService");
        WCHAR empty[1] = { 0 };
        LPWSTR argv_empty[1] = { empty };
        pPushGlobals(NULL);
        pSvcMain(1, NULL);
        pSvcMain(1, argv_empty);
        CHECK(pTestSvc(NULL, NULL, NULL) == E_NOTIMPL, "CoreUIInitializeTestService: no test registrar");

        /* H4 regression: MsgStringCreateStack cch*2 / bytes+2 overflow on i386 */
        HRESULT (WINAPI *pStrStack)(void *, DWORD, const WCHAR *, DWORD) = (void *)GetProcAddress(cm, "MsgStringCreateStack");
        WCHAR sbuf[16] = {0};
        CHECK(pStrStack(sbuf, sizeof(sbuf), L"hi", 0x7FFFFFFFu) == E_INVALIDARG, "H4: MsgStringCreateStack(0x7FFFFFFF) failed");
        CHECK(pStrStack(sbuf, sizeof(sbuf), L"hi", 0x80000001u) == E_INVALIDARG, "H4: MsgStringCreateStack(0x80000001) failed");
        CHECK(pStrStack(sbuf, sizeof(sbuf), L"ok", 2) == S_OK && wcscmp(sbuf, L"ok") == 0, "H4: MsgStringCreateStack valid failed");
    }

    HMODULE ta = LoadLibraryA("twinapi.appcore.dll");
    static const char *const req_ta[] = {
        "ValidateSystemShutdown", "BiActivateWorkItemForUser", "BiGetCancellationTimeoutInMs",
        "BiIsApplicationTerminateSensitive", "BiPlmFreeMemory", "BiPtCreateEvent", "BiPtDeleteEvent",
        "BiPtEnumerateBrokeredEvents", "BiPtFreeMemory", "PsmQueryCurrentAppState",
        "PsmIsProcessInApplication", "PsmQueryApplicationList", "PsmRegisterAppStateChangeNotification",
        "PsmUnregisterAppStateChangeNotification", "PsmTimerInitialize", "PsmTimerStart",
        "PsmTimerElapsedResourceTimeGet", "PsmTimerRemainingResourceTimeGet", "PsmTimerCleanup"
    };
    DWORD n_ta = walk_pe_eat(ta, req_ta, sizeof(req_ta) / sizeof(req_ta[0]), "twinapi.appcore.dll");
    CHECK(n_ta >= 124, "twinapi.appcore.dll EAT count=%lu < 124", (unsigned long)n_ta);
    if (ta) {
        HRESULT (WINAPI *pValShut)(DWORD) = (void *)GetProcAddress(ta, "ValidateSystemShutdown");
        DWORD (WINAPI *pCancelMs)(DWORD *) = (void *)GetProcAddress(ta, "BiGetCancellationTimeoutInMs");
        LONG (WINAPI *pBiCreateEv)(GUID *, DWORD, void *) = (void *)GetProcAddress(ta, "BiPtCreateEvent");
        LONG (WINAPI *pBiDelEv)(const GUID *) = (void *)GetProcAddress(ta, "BiPtDeleteEvent");
        LONG (WINAPI *pPsmState)(HANDLE, DWORD *) = (void *)GetProcAddress(ta, "PsmQueryCurrentAppState");
        LONG (WINAPI *pTmInit)(void **) = (void *)GetProcAddress(ta, "PsmTimerInitialize");
        LONG (WINAPI *pTmStart)(void *, uint64_t) = (void *)GetProcAddress(ta, "PsmTimerStart");
        LONG (WINAPI *pTmElap)(void *, uint64_t *) = (void *)GetProcAddress(ta, "PsmTimerElapsedResourceTimeGet");
        LONG (WINAPI *pTmClean)(void *) = (void *)GetProcAddress(ta, "PsmTimerCleanup");

        CHECK(pValShut(0) == S_OK, "ValidateSystemShutdown failed");
        DWORD ms = 0;
        CHECK(pCancelMs(&ms) == 0 && ms > 0, "BiGetCancellationTimeoutInMs=%lu", (unsigned long)ms);
        GUID trig = { 0x11112222, 0x3333, 0x4444, { 5, 6, 7, 8, 9, 10, 11, 12 } };
        GUID ev = {0};
        CHECK(pBiCreateEv(NULL, 0, NULL) == (LONG)0xC0030009u, "BiPtCreateEvent(NULL) -> RPC_NT_NULL_REF_POINTER");
        CHECK(pBiCreateEv(&trig, 0, &ev) == 0 && ev.Data1 != 0 && pBiDelEv(&ev) == 0, "BiPtCreate/DeleteEvent failed");
        DWORD state = 99;
        CHECK(pPsmState(GetCurrentProcess(), &state) == 0 && state == 0, "PsmQueryCurrentAppState=%lu", (unsigned long)state);
        void *tm = (void *)(uintptr_t)0xdead;
        uint64_t elap = 999999;
        CHECK(pTmInit(&tm) == 0 && tm == NULL && pTmStart(&tm, 10000000ULL) == 0 && pTmElap(&tm, &elap) == 0 && pTmClean(&tm) == 0,
              "PsmTimer lifecycle failed");

        /* M3 regressions: PsmTimerStart saturation + PsmRegister*Notification bad out-ptr probe */
        LONG (WINAPI *pTmRem)(void *, uint64_t *) = (void *)GetProcAddress(ta, "PsmTimerRemainingResourceTimeGet");
        LONG (WINAPI *pPsmReg)(void *, void *, void **) = (void *)GetProcAddress(ta, "PsmRegisterAppStateChangeNotification");
        tm = NULL;
        uint64_t rem = 0;
        CHECK(pTmInit(&tm) == 0 && pTmStart(&tm, UINT64_MAX) == 0 && pTmRem(&tm, &rem) == 0 && rem > 1000000ULL && pTmClean(&tm) == 0,
              "M3: PsmTimerStart saturation failed (rem=%llu)", (unsigned long long)rem);
        CHECK(pPsmReg((void *)(uintptr_t)0x1000, NULL, (void **)(uintptr_t)0x1) == (LONG)0xC000000D,
              "M3: PsmRegisterAppStateChangeNotification(bad reg) failed");

        /* Bi* / Psm*: no packaged applications, PSM keys or broker work items exist; lifecycle calls are system-only */
        const LONG INV = (LONG)0xC000000D, NOTF = (LONG)0xC0000225, DENIED = (LONG)0xC0000022, BADH = (LONG)0xC0000008;
        static const BYTE sid_system[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };   /* S-1-5-18 */
        static const BYTE sid_bad[8] = { 2, 0, 0, 0, 0, 0, 0, 5 };                    /* revision 2 */
        void *sid = (void *)sid_system;
        const WCHAR *pkg = L"Contoso.App_1.0.0.0_x64__8wekyb3d8bbwe";
        GUID wi = { 0x12345678, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        static const char *const wi_fns[] = { "BiPtActivateWorkItem", "BiPtActivateDeferredWorkItem", "BiPtCancelWorkItem",
                                              "BiPtDisableWorkItem", "BiPtEnableWorkItem" };
        for (size_t i = 0; i < sizeof(wi_fns) / sizeof(wi_fns[0]); i++) {
            LONG (WINAPI *f)(const GUID *) = (void *)GetProcAddress(ta, wi_fns[i]);
            CHECK(f && f(NULL) == INV && f(&wi) == NOTF, "%s work-item lookup", wi_fns[i]);
        }
        LONG (WINAPI *pActBgEx)(const GUID *, DWORD, void *) = (void *)GetProcAddress(ta, "BiPtActivateInBackgroundEx");
        LONG (WINAPI *pDisEx)(const GUID *, DWORD, void *) = (void *)GetProcAddress(ta, "BiPtDisassociateWorkItemEx");
        LONG (WINAPI *pCancelEx)(const GUID *, DWORD) = (void *)GetProcAddress(ta, "BiPtCancelWorkItemEx");
        LONG (WINAPI *pActUser)(void *, const GUID *) = (void *)GetProcAddress(ta, "BiActivateWorkItemForUser");
        LONG (WINAPI *pAssoc)(void *, void *, void *, void *) = (void *)GetProcAddress(ta, "BiPtAssociateApplicationEntryPoint");
        CHECK(pActBgEx(NULL, 0, NULL) == INV && pActBgEx(&wi, 0, NULL) == NOTF, "BiPtActivateInBackgroundEx");
        CHECK(pDisEx(NULL, 0, NULL) == INV && pDisEx(&wi, 0, NULL) == NOTF, "BiPtDisassociateWorkItemEx");
        CHECK(pCancelEx(NULL, 0) == INV && pCancelEx(&wi, 1) == NOTF, "BiPtCancelWorkItemEx");
        CHECK(pActUser(NULL, &wi) == INV && pActUser((void *)sid_bad, &wi) == INV && pActUser(sid, NULL) == INV &&
              pActUser(sid, &wi) == NOTF, "BiActivateWorkItemForUser");
        CHECK(pAssoc(NULL, NULL, NULL, NULL) == INV && pAssoc(&wi, NULL, NULL, NULL) == NOTF, "BiPtAssociateApplicationEntryPoint");

        /* events: signals reach events BiPtCreateEvent made, unknown or deleted ones are not found */
        LONG (WINAPI *pSig)(const GUID *, void *, DWORD) = (void *)GetProcAddress(ta, "BiPtSignalEvent");
        LONG (WINAPI *pSigEx)(const GUID *, void *, DWORD, DWORD) = (void *)GetProcAddress(ta, "BiPtSignalTriggerEventEx");
        LONG (WINAPI *pSigN)(DWORD, const GUID *, void *, DWORD) = (void *)GetProcAddress(ta, "BiPtSignalMultipleEvents");
        GUID ev2[2] = { { 0 }, wi };
        DWORD payload = 7;
        CHECK(pBiCreateEv(&trig, 0, &ev2[0]) == 0, "BiPtCreateEvent");
        CHECK(pSig(&ev2[0], NULL, 0) == 0 && pSig(&ev2[0], &payload, sizeof(payload)) == 0, "BiPtSignalEvent(known)");
        CHECK(pSig(NULL, NULL, 0) == INV && pSig(&ev2[0], NULL, 4) == INV && pSig(&wi, NULL, 0) == NOTF, "BiPtSignalEvent(misuse)");
        CHECK(pSigEx(&ev2[0], &payload, sizeof(payload), 0) == 0, "BiPtSignalTriggerEventEx");
        CHECK(pSigN(1, ev2, NULL, 0) == 0 && pSigN(2, ev2, NULL, 0) == NOTF && pSigN(0, ev2, NULL, 0) == INV &&
              pSigN(1, NULL, NULL, 0) == INV, "BiPtSignalMultipleEvents");
        CHECK(pBiDelEv(&ev2[0]) == 0 && pBiDelEv(&ev2[0]) == NOTF && pSig(&ev2[0], NULL, 0) == NOTF && pBiDelEv(NULL) == INV,
              "BiPtDeleteEvent twice");

        /* system-only lifecycle calls: arguments first, then the caller (no SeTcbPrivilege here) */
        LONG (WINAPI *pChgPkg)(const WCHAR *, DWORD, DWORD) = (void *)GetProcAddress(ta, "BiChangeApplicationStateForPackageName");
        LONG (WINAPI *pChgSess)(DWORD, DWORD) = (void *)GetProcAddress(ta, "BiChangeSessionState");
        LONG (WINAPI *pChgUser)(void *, DWORD) = (void *)GetProcAddress(ta, "BiChangeUserState");
        LONG (WINAPI *pNewUser)(void *) = (void *)GetProcAddress(ta, "BiNotifyNewUser");
        LONG (WINAPI *pTermUser)(void *, const WCHAR *, DWORD) = (void *)GetProcAddress(ta, "BiTerminateApplicationHostForUser");
        LONG (WINAPI *pSetSess)(const WCHAR *, DWORD) = (void *)GetProcAddress(ta, "BiSetActiveSessionForPackage");
        LONG (WINAPI *pLock)(void *, DWORD, void *) = (void *)GetProcAddress(ta, "BiUpdateLockScreenApplications");
        CHECK(pChgPkg(NULL, 1, 0) == INV && pChgPkg(L"", 1, 0) == INV && pChgPkg(pkg, 1, 0) == DENIED, "BiChangeApplicationStateForPackageName");
        CHECK(pChgSess(1, 0) == DENIED, "BiChangeSessionState");
        CHECK(pChgUser(NULL, 0) == INV && pChgUser(sid, 0) == DENIED, "BiChangeUserState");
        CHECK(pNewUser((void *)sid_bad) == INV && pNewUser(sid) == DENIED, "BiNotifyNewUser");
        CHECK(pTermUser(sid, NULL, 0) == INV && pTermUser(sid, pkg, 0) == DENIED, "BiTerminateApplicationHostForUser");
        CHECK(pSetSess(NULL, 1) == INV && pSetSess(pkg, 1) == DENIED, "BiSetActiveSessionForPackage");
        CHECK(pLock(sid, 2, NULL) == INV && pLock(NULL, 0, NULL) == INV && pLock(sid, 0, NULL) == DENIED, "BiUpdateLockScreenApplications");

        /* PSM: keys name packaged applications, none of which exist */
        int key = 1, props = 0;
        LONG (WINAPI *pSetState)(void *, DWORD) = (void *)GetProcAddress(ta, "PsmSetApplicationState");
        LONG (WINAPI *pSetProps)(void *, void *) = (void *)GetProcAddress(ta, "PsmSetApplicationProperties");
        LONG (WINAPI *pSetPropsU)(void *, void *, void *) = (void *)GetProcAddress(ta, "PsmSetApplicationPropertiesByUser");
        LONG (WINAPI *pShut)(void *, DWORD) = (void *)GetProcAddress(ta, "PsmShutdownApplication");
        LONG (WINAPI *pWait)(void *, DWORD) = (void *)GetProcAddress(ta, "PsmWaitForAppResume");
        LONG (WINAPI *pResetU)(void *) = (void *)GetProcAddress(ta, "PsmResetMaxMemoryUsageByUser");
        LONG (WINAPI *pDyn)(HANDLE, void *) = (void *)GetProcAddress(ta, "PsmRegisterDynamicProcess");
        LONG (WINAPI *pExt)(void *, void *) = (void *)GetProcAddress(ta, "PsmInitializeExtension");
        CHECK(pSetState(NULL, 1) == INV && pSetState(&key, 1) == NOTF, "PsmSetApplicationState");
        CHECK(pSetProps(&key, NULL) == INV && pSetProps(NULL, &props) == INV && pSetProps(&key, &props) == NOTF, "PsmSetApplicationProperties");
        CHECK(pSetPropsU(NULL, &key, &props) == INV && pSetPropsU(sid, &key, &props) == NOTF, "PsmSetApplicationPropertiesByUser");
        CHECK(pShut(&key, 0) == NOTF && pWait(NULL, 0) == INV && pWait(&key, 0) == NOTF, "PsmShutdownApplication/WaitForAppResume");
        CHECK(pResetU(NULL) == INV && pResetU(sid) == 0, "PsmResetMaxMemoryUsageByUser");
        CHECK(pDyn(GetCurrentProcess(), NULL) == INV && pDyn(NULL, &props) == BADH && pDyn(GetCurrentProcess(), &props) == NOTF,
              "PsmRegisterDynamicProcess");
        CHECK(pExt(NULL, NULL) == INV && pExt(&key, NULL) == DENIED, "PsmInitializeExtension");
    }
}

/* ================================================================== 7. bcp47langs.dll */
static void test_bcp47langs(void)
{
    HMODULE m = LoadLibraryA("bcp47langs.dll");
    static const char *const req[] = {
        "GetUnIsoRegionCode", "Bcp47IsWellFormed", "Bcp47Normalize", "Bcp47FromLcid",
        "Bcp47BufferFromLcid", "LcidFromBcp47", "IsTransientLcid", "Bcp47GetAbbreviation",
        "Bcp47GetDirectionality", "Bcp47GetDistance", "Bcp47FindClosestLanguage",
        "Bcp47GetIsoLanguageCode", "Bcp47GetIsoScriptCode", "Bcp47GetNeutralForm",
        "GetApplicationLanguageOverride", "SetApplicationLanguageOverride", "ClearApplicationLanguageOverride",
        "GetHttpAcceptLanguageOptOut", "SetHttpAcceptLanguageOptOut", "GetUserLanguages",
        "GetFontFallbackLanguageList"
    };
    DWORD n = walk_pe_eat(m, req, sizeof(req) / sizeof(req[0]), "bcp47langs.dll");
    CHECK(n >= 69, "bcp47langs.dll EAT count=%lu < 69", (unsigned long)n);
    if (!m) return;

    HMODULE cb = LoadLibraryA("combase.dll");
    HRESULT (WINAPI *pCreateStr)(const WCHAR *, UINT32, void **) = (void *)GetProcAddress(cb, "WindowsCreateString");
    const WCHAR *(WINAPI *pRawStr)(void *, UINT32 *) = (void *)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    HRESULT (WINAPI *pDelStr)(void *) = (void *)GetProcAddress(cb, "WindowsDeleteString");

    HRESULT (WINAPI *pWellFormed)(void *, BOOL *) = (void *)GetProcAddress(m, "Bcp47IsWellFormed");
    HRESULT (WINAPI *pNorm)(void *, void **) = (void *)GetProcAddress(m, "Bcp47Normalize");
    HRESULT (WINAPI *pBufLcid)(DWORD, WCHAR *, DWORD) = (void *)GetProcAddress(m, "Bcp47BufferFromLcid");
    HRESULT (WINAPI *pDir)(void *, DWORD *) = (void *)GetProcAddress(m, "Bcp47GetDirectionality");
    HRESULT (WINAPI *pDist)(void *, void *, double *) = (void *)GetProcAddress(m, "Bcp47GetDistance");
    HRESULT (WINAPI *pRegion)(void *, void **) = (void *)GetProcAddress(m, "Bcp47GetUnIsoRegionCode");
    HRESULT (WINAPI *pSetOvr)(void *) = (void *)GetProcAddress(m, "SetApplicationLanguageOverride");
    HRESULT (WINAPI *pGetOvr)(void **) = (void *)GetProcAddress(m, "GetApplicationLanguageOverride");
    HRESULT (WINAPI *pClrOvr)(void) = (void *)GetProcAddress(m, "ClearApplicationLanguageOverride");
    BOOL (WINAPI *pTrans)(DWORD) = (void *)GetProcAddress(m, "IsTransientLcid");

    WCHAR lbuf[32] = {0};
    CHECK(pBufLcid(0x0409, lbuf, 5) == (HRESULT)0x8007007A && wcscmp(lbuf, L"en-U") == 0, "Bcp47BufferFromLcid short buffer failed");
    CHECK(pBufLcid(0x0409, lbuf, 32) == S_OK && wcscmp(lbuf, L"en-US") == 0, "Bcp47BufferFromLcid fill failed");
    CHECK(pBufLcid(0x0411, lbuf, 32) == S_OK && wcscmp(lbuf, L"ja") == 0, "Bcp47BufferFromLcid minimal ja failed");
    CHECK(pTrans(0x1000) == TRUE && pTrans(0x0409) == FALSE, "IsTransientLcid failed");

    if (pCreateStr && pRawStr && pDelStr) {
        void *h_en = NULL, *h_ar = NULL, *h_out = NULL;
        pCreateStr(L"en_us", 5, &h_en);
        pCreateStr(L"ar-SA", 5, &h_ar);
        BOOL wf = FALSE;
        CHECK(pWellFormed(h_en, &wf) == S_OK && wf == TRUE, "Bcp47IsWellFormed failed");
        CHECK(pNorm(h_en, &h_out) == S_OK && wcscmp(pRawStr(h_out, NULL), L"en-US") == 0, "Bcp47Normalize failed");
        pDelStr(h_out); h_out = NULL;
        CHECK(pRegion(h_en, &h_out) == S_OK && wcscmp(pRawStr(h_out, NULL), L"US") == 0, "Bcp47GetUnIsoRegionCode failed");
        pDelStr(h_out); h_out = NULL;

        DWORD d_en = 9, d_ar = 9;
        CHECK(pDir(h_en, &d_en) == S_OK && d_en == 0 && pDir(h_ar, &d_ar) == S_OK && d_ar == 1, "Bcp47GetDirectionality failed");
        double dist = -1.0;
        CHECK(pDist(h_en, h_ar, &dist) == S_OK && dist > 0.5, "Bcp47GetDistance failed");

        CHECK(pSetOvr(h_en) == S_OK && pGetOvr(&h_out) == S_OK && wcscmp(pRawStr(h_out, NULL), L"en-US") == 0, "AppLanguageOverride failed");
        pDelStr(h_out);
        CHECK(pClrOvr() == S_OK, "ClearApplicationLanguageOverride failed");

        /* H5 & M5 regressions: bad HSTRING probe + multi-language GetClosestMatchingUserLanguage */
        HRESULT (WINAPI *pSetUL)(void *, DWORD) = (void *)GetProcAddress(m, "SetUserLanguagesInternal");
        HRESULT (WINAPI *pClosest)(void *, void **) = (void *)GetProcAddress(m, "GetClosestMatchingUserLanguage");
        BOOL bad_wf = TRUE;
        void *bad_out = NULL;
        CHECK(pWellFormed((void *)(uintptr_t)0x1, &bad_wf) == S_OK && bad_wf == FALSE, "H5: Bcp47IsWellFormed(bad) failed");
        CHECK(pNorm((void *)(uintptr_t)0x1, &bad_out) == E_INVALIDARG, "H5: Bcp47Normalize(bad) failed");

        void *h_ul = NULL, *h_cands = NULL, *h_best = NULL;
        pCreateStr(L"de-DE;en-US", 11, &h_ul);
        pCreateStr(L"fr-FR;de-AT;ja-JP", 17, &h_cands);
        CHECK(pSetUL(h_ul, 0) == S_OK && pClosest(h_cands, &h_best) == S_OK &&
              wcscmp(pRawStr(h_best, NULL), L"de-AT") == 0, "M5: GetClosestMatchingUserLanguage multi-lang failed");
        if (h_best) pDelStr(h_best);
        pDelStr(h_ul);
        pDelStr(h_cands);
        pCreateStr(L"", 0, &h_ul);
        pSetUL(h_ul, 0);

        pDelStr(h_en);
        pDelStr(h_ar);
    }
}

/* ================================================================== 8. activeds.dll */
typedef struct {
    DWORD dwType;
    DWORD _pad;
    union {
        WCHAR *strVal;
        DWORD Boolean;
        LONG  Integer;
        BYTE  raw[16];
    };
} ADSVALUE_T;

static void test_activeds(void)
{
    HMODULE m = LoadLibraryA("activeds.dll");
    static const char *const req[] = {
        "ADsDecodeBinaryData", "AdsFreeAdsValues",
        "PropVariantToAdsType", "AdsTypeToPropVariant",
        "PropVariantToAdsType2", "AdsTypeToPropVariant2",
        "ConvertSecDescriptorToVariant", "ConvertSecurityDescriptorToSecDes"
    };
    DWORD n = walk_pe_eat(m, req, sizeof(req) / sizeof(req[0]), "activeds.dll");
    CHECK(n >= 24, "activeds.dll EAT count=%lu < 24", (unsigned long)n);
    if (!m) return;

    HRESULT (WINAPI *pEnc)(const BYTE *, DWORD, WCHAR **) = (void *)GetProcAddress(m, "ADsEncodeBinaryData");
    HRESULT (WINAPI *pDec)(const WCHAR *, BYTE **, ULONG *) = (void *)GetProcAddress(m, "ADsDecodeBinaryData");
    BOOL (WINAPI *pFreeMem)(void *) = (void *)GetProcAddress(m, "FreeADsMem");
    HRESULT (WINAPI *pV2A)(VARIANT *, DWORD, ADSVALUE_T **, DWORD *) = (void *)GetProcAddress(m, "PropVariantToAdsType");
    HRESULT (WINAPI *pA2V)(ADSVALUE_T *, DWORD, VARIANT *) = (void *)GetProcAddress(m, "AdsTypeToPropVariant");
    void (WINAPI *pFreeV)(ADSVALUE_T *, DWORD) = (void *)GetProcAddress(m, "AdsFreeAdsValues");
    HRESULT (WINAPI *pConvSD)(LPCWSTR, void *, DWORD, BYTE *, DWORD, VARIANT *) = (void *)GetProcAddress(m, "ConvertSecDescriptorToVariant");

    const BYTE src[4] = { 0x00, 0xAB, 0xCD, 0xFF };
    WCHAR *enc = NULL;
    BYTE *dec = NULL;
    ULONG dlen = 0;
    CHECK(pEnc(src, 4, &enc) == S_OK && enc != NULL, "ADsEncodeBinaryData failed");
    CHECK(pDec(enc, &dec, &dlen) == S_OK && dlen == 4 && memcmp(dec, src, 4) == 0, "ADsDecodeBinaryData round-trip failed");
    pFreeMem(enc);
    pFreeMem(dec);

    VARIANT vin, vout;
    VariantInit(&vin); VariantInit(&vout);
    vin.vt = VT_I4;
    vin.lVal = 4242;
    ADSVALUE_T *av = NULL;
    DWORD nav = 0;
    CHECK(pV2A(&vin, 1, &av, &nav) == S_OK && nav == 1 && av->dwType == 7 && av->Integer == 4242, "PropVariantToAdsType failed");
    CHECK(pA2V(av, 1, &vout) == S_OK && vout.vt == VT_I4 && vout.lVal == 4242, "AdsTypeToPropVariant failed");
    pFreeV(av, nav);
    pFreeMem(av);

    VARIANT sdvar;
    VariantInit(&sdvar);
    CHECK(pConvSD(NULL, NULL, 0, NULL, 0, &sdvar) == (HRESULT)0x80005008 /* E_ADS_BAD_PARAMETER */, "ConvertSecDescriptorToVariant(NULL) failed");

    /* M4 regression: bad bstrVal / strVal pointers must fail without faulting */
    VARIANT badv;
    VariantInit(&badv);
    badv.vt = VT_BSTR;
    badv.bstrVal = (BSTR)(uintptr_t)0x1;
    ADSVALUE_T *bad_av = NULL;
    DWORD bad_n = 0;
    CHECK(pV2A(&badv, 1, &bad_av, &bad_n) == (HRESULT)0x80005008, "M4: PropVariantToAdsType(bad bstrVal) failed");
    ADSVALUE_T bad_in = {0};
    bad_in.dwType = 3 /* ADSTYPE_CASE_IGNORE_STRING */;
    bad_in.strVal = (WCHAR *)(uintptr_t)0x1;
    CHECK(pA2V(&bad_in, 1, &vout) == (HRESULT)0x80005008, "M4: AdsTypeToPropVariant(bad strVal) failed");
}

/* ================================================================== 9. srvcli.dll */
static void test_srvcli(void)
{
    HMODULE m = LoadLibraryA("srvcli.dll");
    static const char *const req[] = {
        "I_NetDfsGetVersion", "I_NetServerSetServiceBits", "I_NetServerSetServiceBitsEx",
        "LocalShareAdd", "LocalShareEnum", "LocalShareGetInfo", "LocalShareSetInfo",
        "LocalFileClose", "LocalSessionEnum", "LocalServerCertificateMappingEnum",
        "NetConnectionEnum", "NetFileClose", "NetFileGetInfo",
        "NetServerAliasAdd", "NetServerAliasDel", "NetServerAliasEnum",
        "NetServerComputerNameAdd", "NetServerComputerNameDel",
        "NetServerSetInfo", "NetServerStatisticsGet", "NetServerTransportEnum",
        "NetSessionDel", "NetSessionGetInfo", "NetShareCheck", "NetShareDelEx",
        "NetShareDelSticky", "NetShareEnumSticky", "NetShareSetInfo",
        "NetpsNameCanonicalize", "NetpsNameCompare", "NetpsNameValidate",
        "NetpsPathCanonicalize", "NetpsPathCompare", "NetpsPathType"
    };
    DWORD n = walk_pe_eat(m, req, sizeof(req) / sizeof(req[0]), "srvcli.dll");
    CHECK(n >= 61, "srvcli.dll EAT count=%lu < 61", (unsigned long)n);
    if (!m) return;

    DWORD (WINAPI *pDfsVer)(LPCWSTR, DWORD *) = (void *)GetProcAddress(m, "I_NetDfsGetVersion");
    DWORD (WINAPI *pNameVal)(LPCWSTR, LPCWSTR, DWORD, DWORD) = (void *)GetProcAddress(m, "NetpsNameValidate");
    DWORD (WINAPI *pNameCanon)(LPCWSTR, LPCWSTR, LPWSTR, DWORD, DWORD, DWORD) = (void *)GetProcAddress(m, "NetpsNameCanonicalize");
    DWORD (WINAPI *pPathType)(LPCWSTR, LPCWSTR, DWORD *, DWORD) = (void *)GetProcAddress(m, "NetpsPathType");
    DWORD (WINAPI *pPathCanon)(LPCWSTR, LPCWSTR, LPWSTR, DWORD, LPCWSTR, DWORD *, DWORD) = (void *)GetProcAddress(m, "NetpsPathCanonicalize");
    DWORD (WINAPI *pFileClose)(LPCWSTR, DWORD) = (void *)GetProcAddress(m, "NetFileClose");
    DWORD (WINAPI *pCompAdd)(LPCWSTR, LPCWSTR, LPCWSTR) = (void *)GetProcAddress(m, "NetServerComputerNameAdd");
    DWORD (WINAPI *pCompDel)(LPCWSTR, LPCWSTR) = (void *)GetProcAddress(m, "NetServerComputerNameDel");

    DWORD ver = 0;
    CHECK(pDfsVer(NULL, &ver) == 0 && ver == 4, "I_NetDfsGetVersion=%lu", (unsigned long)ver);
    CHECK(pNameVal(NULL, L"TestShare470", 9, 0) == 0, "NetpsNameValidate failed");
    WCHAR out[64] = {0};
    CHECK(pNameCanon(NULL, L"TestShare470", out, sizeof(out), 9, 0) == 0 && wcscmp(out, L"TestShare470") == 0, "NetpsNameCanonicalize failed");
    DWORD ptype = 0;
    CHECK(pPathType(NULL, L"\\\\server\\share", &ptype, 0) == 0 && ptype == 0x1000u, "NetpsPathType UNC failed");
    CHECK(pPathCanon(NULL, L"C:/temp/foo", out, sizeof(out), NULL, &ptype, 0) == 0 && wcscmp(out, L"C:\\temp\\foo") == 0, "NetpsPathCanonicalize failed");
    CHECK(pFileClose(NULL, 9999) == 2314 /* NERR_FileIdNotFound */, "NetFileClose failed");
    CHECK(pCompAdd(NULL, L"WORKGROUP", L"EMU470") == 0 && pCompDel(NULL, L"EMU470") == 0, "NetServerComputerNameAdd/Del failed");
}

/* ================================================================== 10 & 11. windows.networking.{hostname,connectivity}.dll */
static void test_winrt_net(void)
{
    HMODULE hm = LoadLibraryA("windows.networking.hostname.dll");
    static const char *const req_h[] = {
        "CreateEndpointPairFromSockAddrs", "CreateHostNameFromSockAddr",
        "CreateHostNameFromString", "CreateNetworkAdapterFromGuid",
        "GetAllHostNames", "GetSortedEndpointPairs"
    };
    DWORD nh = walk_pe_eat(hm, req_h, sizeof(req_h) / sizeof(req_h[0]), "windows.networking.hostname.dll");
    CHECK(nh >= 6, "windows.networking.hostname.dll EAT count=%lu < 6", (unsigned long)nh);
    if (hm) {
        HRESULT (WINAPI *pFromStr)(LPCWSTR, IUnknown **) = (void *)GetProcAddress(hm, "CreateHostNameFromString");
        HRESULT (WINAPI *pFromSa)(const void *, IUnknown **) = (void *)GetProcAddress(hm, "CreateHostNameFromSockAddr");
        HRESULT (WINAPI *pEpSa)(const void *, const void *, IUnknown **) = (void *)GetProcAddress(hm, "CreateEndpointPairFromSockAddrs");
        HRESULT (WINAPI *pAdap)(const GUID *, IUnknown **) = (void *)GetProcAddress(hm, "CreateNetworkAdapterFromGuid");
        HRESULT (WINAPI *pAll)(IUnknown **) = (void *)GetProcAddress(hm, "GetAllHostNames");

        IUnknown *o = NULL;
        CHECK(pFromStr(L"example.com", &o) == S_OK && o != NULL, "CreateHostNameFromString failed");
        if (o) o->lpVtbl->Release(o);
        CHECK(pFromStr(NULL, &o) == E_INVALIDARG, "CreateHostNameFromString(NULL) should fail");

        BYTE sa[16] = {0};
        sa[0] = 2; /* AF_INET */
        sa[2] = 0; sa[3] = 80; /* port 80 */
        sa[4] = 127; sa[5] = 0; sa[6] = 0; sa[7] = 1;
        o = NULL;
        CHECK(pFromSa(sa, &o) == S_OK && o != NULL, "CreateHostNameFromSockAddr failed");
        if (o) o->lpVtbl->Release(o);

        o = NULL;
        CHECK(pEpSa(sa, sa, &o) == S_OK && o != NULL, "CreateEndpointPairFromSockAddrs failed");
        if (o) o->lpVtbl->Release(o);

        GUID g = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
        o = NULL;
        CHECK(pAdap(&g, &o) == S_OK && o != NULL, "CreateNetworkAdapterFromGuid failed");
        if (o) o->lpVtbl->Release(o);

        o = NULL;
        CHECK(pAll(&o) == S_OK && o != NULL, "GetAllHostNames failed");
        if (o) o->lpVtbl->Release(o);
    }

    HMODULE cm = LoadLibraryA("windows.networking.connectivity.dll");
    static const char *const req_c[] = {
        "SetHostNameMediaStreamingMode", "FixDisabledComponentsForTeredo",
        "RefreshTeredoClientState", "TeredoExtAcquireTeredoConsumerHandle",
        "TeredoExtReleaseTeredoConsumerHandle"
    };
    DWORD nc = walk_pe_eat(cm, req_c, sizeof(req_c) / sizeof(req_c[0]), "windows.networking.connectivity.dll");
    CHECK(nc >= 5, "windows.networking.connectivity.dll EAT count=%lu < 5", (unsigned long)nc);
    if (cm) {
        HRESULT (WINAPI *pStream)(BOOL) = (void *)GetProcAddress(cm, "SetHostNameMediaStreamingMode");
        HRESULT (WINAPI *pFix)(void) = (void *)GetProcAddress(cm, "FixDisabledComponentsForTeredo");
        HRESULT (WINAPI *pRef)(void) = (void *)GetProcAddress(cm, "RefreshTeredoClientState");
        HRESULT (WINAPI *pAcq)(DWORD, HANDLE *) = (void *)GetProcAddress(cm, "TeredoExtAcquireTeredoConsumerHandle");
        HRESULT (WINAPI *pRel)(HANDLE) = (void *)GetProcAddress(cm, "TeredoExtReleaseTeredoConsumerHandle");

        CHECK(pStream(TRUE) == S_OK && pStream(FALSE) == S_OK, "SetHostNameMediaStreamingMode failed");
        CHECK(pFix() == S_OK && pRef() == S_OK, "Teredo fix/refresh failed");
        HANDLE th = NULL;
        CHECK(pAcq(0, &th) == S_OK && th != NULL, "TeredoExtAcquireTeredoConsumerHandle failed");
        CHECK(pRel(th) == S_OK && pRel(th) == E_INVALIDARG, "TeredoExtReleaseTeredoConsumerHandle lifecycle failed");
    }
}

int main(void)
{
    test_esent();
    test_rasapi32();
    test_mscms();
    test_t2embed();
    test_coremessaging_and_twinapi();
    test_bcp47langs();
    test_activeds();
    test_srvcli();
    test_winrt_net();

    if (g_fail) {
        fprintf(stderr, "EAT_SPARSE_P3_470 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("EAT_SPARSE_P3_470 OK\n");
    return 0;
}
