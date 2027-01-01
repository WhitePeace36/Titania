/* Regression test for sib-h69-locked-stl Tier 3 Part B (20 files:
 * esent, fingerprint, http, httpapi, iphlpapi, licensing, marshal,
 * mf_dxva_ifaces, mf_ext_asf, mfengine, mfplat, mfreader, mftransform,
 * mfwriter, mpr, msasn1, msvfw32, netapi32, netapi32_ext, nsi). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL [%d]: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. ESENT ---- */
typedef ULONG_PTR JET_INSTANCE_;
typedef ULONG_PTR JET_SESID_;
typedef ULONG     JET_DBID_;
typedef ULONG_PTR JET_TABLEID_;
typedef ULONG     JET_COLUMNID_;
typedef ULONG_PTR JET_OSSNAPID_;
typedef LONG      JET_ERR_;

typedef struct {
    ULONG cbStruct;
    JET_COLUMNID_ columnid;
    ULONG coltyp;
    WORD  wCountry;
    WORD  langid;
    WORD  cp;
    WORD  wCollate;
    ULONG cbMax;
    ULONG grbit;
} JET_COLUMNDEF_T;

typedef struct {
    ULONG cbStruct;
    ULONG ibLongValue;
    ULONG itagSequence;
} JET_SETINFO_T;

typedef struct {
    ULONG cbStruct;
    ULONG ibLongValue;
    ULONG itagSequence;
    JET_COLUMNID_ columnidNextTagged;
} JET_RETINFO_T;

typedef struct {
    ULONG cbStruct;
    JET_TABLEID_ tableid;
    ULONG cRecord;
    JET_COLUMNID_ columnidPresentationOrder;
    JET_COLUMNID_ columnidcolumnname;
    JET_COLUMNID_ columnidcolumnid;
    JET_COLUMNID_ columnidcoltyp;
    JET_COLUMNID_ columnidCountry;
    JET_COLUMNID_ columnidLangid;
    JET_COLUMNID_ columnidCp;
    JET_COLUMNID_ columnidCollate;
    JET_COLUMNID_ columnidcbMax;
    JET_COLUMNID_ columnidgrbit;
    JET_COLUMNID_ columnidDefault;
    JET_COLUMNID_ columnidBaseTableName;
    JET_COLUMNID_ columnidBaseColumnName;
    JET_COLUMNID_ columnidDefinitionName;
} JET_COLUMNLIST_T;

typedef JET_ERR_ (WINAPI *pJetCreateInstanceW)(JET_INSTANCE_ *, const WCHAR *);
typedef JET_ERR_ (WINAPI *pJetInit)(JET_INSTANCE_ *);
typedef JET_ERR_ (WINAPI *pJetTerm)(JET_INSTANCE_);
typedef JET_ERR_ (WINAPI *pJetBeginSessionW)(JET_INSTANCE_, JET_SESID_ *, const WCHAR *, const WCHAR *);
typedef JET_ERR_ (WINAPI *pJetEndSession)(JET_SESID_, ULONG);
typedef JET_ERR_ (WINAPI *pJetCreateDatabaseW)(JET_SESID_, const WCHAR *, const WCHAR *, JET_DBID_ *, ULONG);
typedef JET_ERR_ (WINAPI *pJetCloseDatabase)(JET_SESID_, JET_DBID_, ULONG);
typedef JET_ERR_ (WINAPI *pJetDetachDatabaseW)(JET_SESID_, const WCHAR *);
typedef JET_ERR_ (WINAPI *pJetCreateTableW)(JET_SESID_, JET_DBID_, const WCHAR *, ULONG, ULONG, JET_TABLEID_ *);
typedef JET_ERR_ (WINAPI *pJetCloseTable)(JET_SESID_, JET_TABLEID_);
typedef JET_ERR_ (WINAPI *pJetAddColumnW)(JET_SESID_, JET_TABLEID_, const WCHAR *, const JET_COLUMNDEF_T *, const void *, ULONG, JET_COLUMNID_ *);
typedef JET_ERR_ (WINAPI *pJetBeginTransaction)(JET_SESID_);
typedef JET_ERR_ (WINAPI *pJetCommitTransaction)(JET_SESID_, ULONG);
typedef JET_ERR_ (WINAPI *pJetRollback)(JET_SESID_, ULONG);
typedef JET_ERR_ (WINAPI *pJetPrepareUpdate)(JET_SESID_, JET_TABLEID_, ULONG);
typedef JET_ERR_ (WINAPI *pJetSetColumn)(JET_SESID_, JET_TABLEID_, JET_COLUMNID_, const void *, ULONG, ULONG, const JET_SETINFO_T *);
typedef JET_ERR_ (WINAPI *pJetUpdate)(JET_SESID_, JET_TABLEID_, void *, ULONG, ULONG *);
typedef JET_ERR_ (WINAPI *pJetRetrieveColumn)(JET_SESID_, JET_TABLEID_, JET_COLUMNID_, void *, ULONG, ULONG *, ULONG, JET_RETINFO_T *);
typedef JET_ERR_ (WINAPI *pJetMove)(JET_SESID_, JET_TABLEID_, LONG, ULONG);
typedef JET_ERR_ (WINAPI *pJetEscrowUpdate)(JET_SESID_, JET_TABLEID_, JET_COLUMNID_, void *, ULONG, void *, ULONG, ULONG *, ULONG);
typedef JET_ERR_ (WINAPI *pJetDelete)(JET_SESID_, JET_TABLEID_);
typedef JET_ERR_ (WINAPI *pJetCreateIndexW)(JET_SESID_, JET_TABLEID_, const WCHAR *, ULONG, const WCHAR *, ULONG, ULONG);
typedef JET_ERR_ (WINAPI *pJetDeleteIndexW)(JET_SESID_, JET_TABLEID_, const WCHAR *);
typedef JET_ERR_ (WINAPI *pJetRenameTableW)(JET_SESID_, JET_DBID_, const WCHAR *, const WCHAR *);
typedef JET_ERR_ (WINAPI *pJetRenameColumnW)(JET_SESID_, JET_TABLEID_, const WCHAR *, const WCHAR *, ULONG);
typedef JET_ERR_ (WINAPI *pJetSetColumnDefaultValueW)(JET_SESID_, JET_DBID_, const WCHAR *, const WCHAR *, const void *, ULONG, ULONG);
typedef JET_ERR_ (WINAPI *pJetDeleteColumnW)(JET_SESID_, JET_TABLEID_, const WCHAR *);
typedef JET_ERR_ (WINAPI *pJetGetTableColumnInfoW)(JET_SESID_, JET_TABLEID_, const WCHAR *, void *, ULONG, ULONG);
typedef JET_ERR_ (WINAPI *pJetDupCursor)(JET_SESID_, JET_TABLEID_, JET_TABLEID_ *, ULONG);
typedef JET_ERR_ (WINAPI *pJetOpenTempTable3)(JET_SESID_, const JET_COLUMNDEF_T *, ULONG, void *, ULONG, JET_TABLEID_ *, JET_COLUMNID_ *);
typedef JET_ERR_ (WINAPI *pJetMakeKey)(JET_SESID_, JET_TABLEID_, const void *, ULONG, ULONG);
typedef JET_ERR_ (WINAPI *pJetSetResourceParam)(JET_INSTANCE_, ULONG, ULONG, ULONG_PTR);
typedef JET_ERR_ (WINAPI *pJetTracing)(ULONG, ULONG, ULONG_PTR);
typedef JET_ERR_ (WINAPI *pJetOSSnapshotPrepare)(JET_OSSNAPID_ *, ULONG);
typedef JET_ERR_ (WINAPI *pJetOSSnapshotPrepareInstance)(JET_OSSNAPID_, JET_INSTANCE_, ULONG);
typedef JET_ERR_ (WINAPI *pJetOSSnapshotFreezeW)(JET_OSSNAPID_, ULONG *, void **, ULONG);
typedef JET_ERR_ (WINAPI *pJetOSSnapshotThaw)(JET_OSSNAPID_, ULONG);
typedef JET_ERR_ (WINAPI *pJetOSSnapshotEnd)(JET_OSSNAPID_, ULONG);
typedef JET_ERR_ (WINAPI *pJetBeginDatabaseIncrementalReseedW)(JET_INSTANCE_, const WCHAR *, ULONG);
typedef JET_ERR_ (WINAPI *pJetEndDatabaseIncrementalReseedW)(JET_INSTANCE_, const WCHAR *, LONG, LONG, LONG, ULONG);
typedef JET_ERR_ (WINAPI *pJetStopServiceInstance)(JET_INSTANCE_);

static void test_esent(void)
{
    HMODULE h = LoadLibraryA("esent.dll");
    CHECK(h != NULL, "load esent.dll");
    if (!h) return;

    pJetCreateInstanceW fCreateInst = (pJetCreateInstanceW)GetProcAddress(h, "JetCreateInstanceW");
    pJetInit fInit = (pJetInit)GetProcAddress(h, "JetInit");
    pJetTerm fTerm = (pJetTerm)GetProcAddress(h, "JetTerm");
    pJetBeginSessionW fBegSes = (pJetBeginSessionW)GetProcAddress(h, "JetBeginSessionW");
    pJetEndSession fEndSes = (pJetEndSession)GetProcAddress(h, "JetEndSession");
    pJetCreateDatabaseW fCreateDb = (pJetCreateDatabaseW)GetProcAddress(h, "JetCreateDatabaseW");
    pJetCloseDatabase fCloseDb = (pJetCloseDatabase)GetProcAddress(h, "JetCloseDatabase");
    pJetDetachDatabaseW fDetachDb = (pJetDetachDatabaseW)GetProcAddress(h, "JetDetachDatabaseW");
    pJetCreateTableW fCreateTbl = (pJetCreateTableW)GetProcAddress(h, "JetCreateTableW");
    pJetCloseTable fCloseTbl = (pJetCloseTable)GetProcAddress(h, "JetCloseTable");
    pJetAddColumnW fAddCol = (pJetAddColumnW)GetProcAddress(h, "JetAddColumnW");
    pJetBeginTransaction fBegTx = (pJetBeginTransaction)GetProcAddress(h, "JetBeginTransaction");
    pJetCommitTransaction fComTx = (pJetCommitTransaction)GetProcAddress(h, "JetCommitTransaction");
    pJetRollback fRollback = (pJetRollback)GetProcAddress(h, "JetRollback");
    pJetPrepareUpdate fPrepUpd = (pJetPrepareUpdate)GetProcAddress(h, "JetPrepareUpdate");
    pJetSetColumn fSetCol = (pJetSetColumn)GetProcAddress(h, "JetSetColumn");
    pJetUpdate fUpd = (pJetUpdate)GetProcAddress(h, "JetUpdate");
    pJetRetrieveColumn fRetCol = (pJetRetrieveColumn)GetProcAddress(h, "JetRetrieveColumn");
    pJetMove fMove = (pJetMove)GetProcAddress(h, "JetMove");
    pJetEscrowUpdate fEscrow = (pJetEscrowUpdate)GetProcAddress(h, "JetEscrowUpdate");
    pJetDelete fDelete = (pJetDelete)GetProcAddress(h, "JetDelete");
    pJetCreateIndexW fCreateIdx = (pJetCreateIndexW)GetProcAddress(h, "JetCreateIndexW");
    pJetDeleteIndexW fDelIdx = (pJetDeleteIndexW)GetProcAddress(h, "JetDeleteIndexW");
    pJetRenameTableW fRenTbl = (pJetRenameTableW)GetProcAddress(h, "JetRenameTableW");
    pJetRenameColumnW fRenCol = (pJetRenameColumnW)GetProcAddress(h, "JetRenameColumnW");
    pJetSetColumnDefaultValueW fSetDef = (pJetSetColumnDefaultValueW)GetProcAddress(h, "JetSetColumnDefaultValueW");
    pJetDeleteColumnW fDelCol = (pJetDeleteColumnW)GetProcAddress(h, "JetDeleteColumnW");
    pJetGetTableColumnInfoW fColInfo = (pJetGetTableColumnInfoW)GetProcAddress(h, "JetGetTableColumnInfoW");
    pJetDupCursor fDup = (pJetDupCursor)GetProcAddress(h, "JetDupCursor");
    pJetOpenTempTable3 fTemp3 = (pJetOpenTempTable3)GetProcAddress(h, "JetOpenTempTable3");
    pJetMakeKey fMakeKey = (pJetMakeKey)GetProcAddress(h, "JetMakeKey");
    pJetSetResourceParam fSetRes = (pJetSetResourceParam)GetProcAddress(h, "JetSetResourceParam");
    pJetTracing fTrace = (pJetTracing)GetProcAddress(h, "JetTracing");
    pJetOSSnapshotPrepare fSnapPrep = (pJetOSSnapshotPrepare)GetProcAddress(h, "JetOSSnapshotPrepare");
    pJetOSSnapshotPrepareInstance fSnapInst = (pJetOSSnapshotPrepareInstance)GetProcAddress(h, "JetOSSnapshotPrepareInstance");
    pJetOSSnapshotFreezeW fSnapFreeze = (pJetOSSnapshotFreezeW)GetProcAddress(h, "JetOSSnapshotFreezeW");
    pJetOSSnapshotThaw fSnapThaw = (pJetOSSnapshotThaw)GetProcAddress(h, "JetOSSnapshotThaw");
    pJetOSSnapshotEnd fSnapEnd = (pJetOSSnapshotEnd)GetProcAddress(h, "JetOSSnapshotEnd");
    pJetBeginDatabaseIncrementalReseedW fBegReseed = (pJetBeginDatabaseIncrementalReseedW)GetProcAddress(h, "JetBeginDatabaseIncrementalReseedW");
    pJetEndDatabaseIncrementalReseedW fEndReseed = (pJetEndDatabaseIncrementalReseedW)GetProcAddress(h, "JetEndDatabaseIncrementalReseedW");
    pJetStopServiceInstance fStopSvc = (pJetStopServiceInstance)GetProcAddress(h, "JetStopServiceInstance");

    CHECK(fCreateInst && fInit && fTerm && fBegSes && fEndSes && fCreateDb && fCreateTbl && fAddCol, "esent core procs");
    if (!fCreateInst || !fInit || !fTerm || !fBegSes || !fEndSes || !fCreateDb || !fCreateTbl || !fAddCol) return;

    WCHAR tmp_dir[MAX_PATH], db_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(db_path, L"%ssib_stl_t3b_%lu.edb", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(db_path);

    JET_INSTANCE_ inst = 0;
    CHECK(fCreateInst(&inst, L"sib_stl_t3b_inst") == 0, "JetCreateInstanceW");
    if (fSetRes) {
        CHECK(fSetRes(0, 1, 1, 42) == 0, "JetSetResourceParam global");
        CHECK(fSetRes(inst, 1, 1, 99) == 0, "JetSetResourceParam inst");
    }
    if (fTrace) CHECK(fTrace(1, 7, 1) == 0, "JetTracing");
    CHECK(fInit(&inst) == 0, "JetInit");

    JET_SESID_ ses = 0;
    CHECK(fBegSes(inst, &ses, NULL, NULL) == 0, "JetBeginSessionW");

    JET_DBID_ dbid = 0;
    CHECK(fCreateDb(ses, db_path, NULL, &dbid, 0) == 0, "JetCreateDatabaseW");

    JET_TABLEID_ tbl = 0;
    CHECK(fCreateTbl(ses, dbid, L"Items", 1, 100, &tbl) == 0, "JetCreateTableW");

    JET_COLUMNDEF_T cd = { sizeof(cd), 0, 4 /* Long */, 1, 0x0409, 0, 0, 4, 0 };
    JET_COLUMNID_ cid_id = 0, cid_mv = 0, cid_esc = 0;
    LONG def_val = 7;
    CHECK(fAddCol(ses, tbl, L"Id", &cd, &def_val, sizeof(def_val), &cid_id) == 0, "JetAddColumnW Id");

    JET_COLUMNDEF_T cd_mv = { sizeof(cd_mv), 0, 10 /* Text */, 1, 0x0409, 1200, 0, 255, 0x00000400 /* MultiValued */ };
    CHECK(fAddCol(ses, tbl, L"Tags", &cd_mv, NULL, 0, &cid_mv) == 0, "JetAddColumnW MultiValued");

    JET_COLUMNDEF_T cd_esc = { sizeof(cd_esc), 0, 4 /* Long */, 1, 0x0409, 0, 0, 4, 0x00000800 /* EscrowUpdate */ };
    LONG esc_def = 10;
    CHECK(fAddCol(ses, tbl, L"Counter", &cd_esc, &esc_def, sizeof(esc_def), &cid_esc) == 0, "JetAddColumnW Escrow");

    /* Insert row, commit */
    CHECK(fBegTx(ses) == 0, "JetBeginTransaction 1");
    CHECK(fPrepUpd(ses, tbl, 0 /* Insert */) == 0, "JetPrepareUpdate Insert");
    LONG v1 = 123;
    CHECK(fSetCol(ses, tbl, cid_id, &v1, sizeof(v1), 0, NULL) == 0, "JetSetColumn Id");
    const WCHAR *t1 = L"alpha", *t2 = L"beta";
    JET_SETINFO_T si1 = { sizeof(si1), 0, 1 }, si2 = { sizeof(si2), 0, 2 };
    CHECK(fSetCol(ses, tbl, cid_mv, t1, (ULONG)(wcslen(t1) * sizeof(WCHAR)), 0, &si1) == 0, "JetSetColumn mv 1");
    CHECK(fSetCol(ses, tbl, cid_mv, t2, (ULONG)(wcslen(t2) * sizeof(WCHAR)), 0, &si2) == 0, "JetSetColumn mv 2");
    CHECK(fUpd(ses, tbl, NULL, 0, NULL) == 0, "JetUpdate Insert");
    CHECK(fComTx(ses, 0) == 0, "JetCommitTransaction 1");

    /* Move to first row and test Retrieve + Escrow + Index + Rename + Delete + Rollback */
    CHECK(fMove(ses, tbl, (LONG)0x80000000u /* JET_MoveFirst */, 0) == 0, "JetMove First");
    LONG got = 0; ULONG actual = 0;
    CHECK(fRetCol(ses, tbl, cid_id, &got, sizeof(got), &actual, 0, NULL) == 0 && got == 123, "JetRetrieveColumn Id");

    CHECK(fBegTx(ses) == 0, "JetBeginTransaction 2 (rollback)");
    LONG delta = 5, old_esc = 0; ULONG old_act = 0;
    CHECK(fEscrow(ses, tbl, cid_esc, &delta, sizeof(delta), &old_esc, sizeof(old_esc), &old_act, 0) == 0 && old_esc == 10, "JetEscrowUpdate");
    static const WCHAR idx_key[] = L"+Id\0";
    CHECK(fCreateIdx(ses, tbl, L"idx_id", 0, idx_key, sizeof(idx_key), 80) == 0, "JetCreateIndexW");
    CHECK(fRenCol(ses, tbl, L"Tags", L"Labels", 0) == 0, "JetRenameColumnW");
    LONG new_def = 99;
    CHECK(fSetDef(ses, dbid, L"Items", L"Id", &new_def, sizeof(new_def), 0) == 0, "JetSetColumnDefaultValueW");
    CHECK(fDelIdx(ses, tbl, L"idx_id") == 0, "JetDeleteIndexW");
    CHECK(fDelCol(ses, tbl, L"Labels") == 0, "JetDeleteColumnW");
    CHECK(fRenTbl(ses, dbid, L"Items", L"ItemsRenamed") == 0, "JetRenameTableW");
    CHECK(fRollback(ses, 1 /* JET_bitRollbackAll */) == 0, "JetRollback All");

    /* Verify rollback restored table name, column, and escrow value */
    LONG esc_after = 0;
    CHECK(fMove(ses, tbl, (LONG)0x80000000u, 0) == 0, "JetMove First after rollback");
    CHECK(fRetCol(ses, tbl, cid_esc, &esc_after, sizeof(esc_after), &actual, 0, NULL) == 0 && esc_after == 10, "Escrow rolled back to 10");

    /* Column list, DupCursor, TempTable3, MakeKey */
    if (fColInfo) {
        JET_COLUMNLIST_T cl;
        memset(&cl, 0, sizeof(cl));
        CHECK(fColInfo(ses, tbl, NULL, &cl, sizeof(cl), 1 /* JET_ColInfoList */) == 0 && cl.cRecord == 3, "JetGetTableColumnInfoW List");
        if (cl.tableid) {
            JET_TABLEID_ dup = 0;
            if (fDup) CHECK(fDup(ses, cl.tableid, &dup, 0) == 0 && dup != 0, "JetDupCursor temp");
            if (dup) fCloseTbl(ses, dup);
            fCloseTbl(ses, cl.tableid);
        }
    }
    if (fTemp3) {
        JET_TABLEID_ tt = 0;
        JET_COLUMNID_ tcid = 0;
        CHECK(fTemp3(ses, &cd, 1, NULL, 0, &tt, &tcid) == 0 && tt != 0, "JetOpenTempTable3");
        if (tt) {
            if (fMakeKey) CHECK(fMakeKey(ses, tt, &v1, sizeof(v1), 1 /* JET_bitNewKey */) == 0, "JetMakeKey");
            fCloseTbl(ses, tt);
        }
    }

    /* Delete row inside rollback tx to exercise free_rows + ROW_DELETE undo */
    CHECK(fBegTx(ses) == 0, "JetBeginTransaction 3");
    CHECK(fDelete(ses, tbl) == 0, "JetDelete");
    CHECK(fRollback(ses, 0) == 0, "JetRollback Delete");

    /* OS Snapshot + Incremental Reseed */
    if (fSnapPrep && fSnapInst && fSnapFreeze && fSnapThaw && fSnapEnd) {
        JET_OSSNAPID_ sid = 0;
        CHECK(fSnapPrep(&sid, 4 /* ContinueAfterThaw */) == 0, "JetOSSnapshotPrepare");
        CHECK(fSnapInst(sid, inst, 0) == 0, "JetOSSnapshotPrepareInstance");
        ULONG cinfo = 0; void *ainfo = NULL;
        CHECK(fSnapFreeze(sid, &cinfo, &ainfo, 0) == 0, "JetOSSnapshotFreezeW");
        CHECK(fSnapThaw(sid, 0) == 0, "JetOSSnapshotThaw");
        CHECK(fSnapEnd(sid, 0) == 0, "JetOSSnapshotEnd");
    }
    if (fBegReseed && fEndReseed) {
        CHECK(fBegReseed(inst, db_path, 0) == 0, "JetBeginDatabaseIncrementalReseedW");
        CHECK(fEndReseed(inst, db_path, 1, 1, 2, 0) == 0, "JetEndDatabaseIncrementalReseedW");
    }

    fCloseTbl(ses, tbl);
    if (fStopSvc) CHECK(fStopSvc(inst) == 0, "JetStopServiceInstance");
    fCloseDb(ses, dbid, 0);
    if (fDetachDb) CHECK(fDetachDb(ses, db_path) == 0, "JetDetachDatabaseW");
    fEndSes(ses, 0);
    fTerm(inst);
    DeleteFileW(db_path);
}

/* ---- 2. IPHLPAPI port reservations ---- */
typedef ULONG (WINAPI *pCreatePortRes)(USHORT, USHORT, ULONG64 *);
typedef ULONG (WINAPI *pLookupPortRes)(USHORT, USHORT, ULONG64 *);
typedef ULONG (WINAPI *pDeletePortRes)(USHORT, USHORT);

static void test_iphlpapi(void)
{
    HMODULE h = LoadLibraryA("iphlpapi.dll");
    CHECK(h != NULL, "load iphlpapi.dll");
    if (!h) return;
    pCreatePortRes fCreate = (pCreatePortRes)GetProcAddress(h, "CreatePersistentTcpPortReservation");
    pLookupPortRes fLookup = (pLookupPortRes)GetProcAddress(h, "LookupPersistentTcpPortReservation");
    pDeletePortRes fDelete = (pDeletePortRes)GetProcAddress(h, "DeletePersistentTcpPortReservation");
    if (fCreate && fLookup && fDelete) {
        USHORT port_net = (USHORT)((44123u >> 8) | ((44123u & 0xFFu) << 8));
        ULONG64 tok1 = 0, tok2 = 0;
        CHECK(fCreate(port_net, 4, &tok1) == 0 && tok1 != 0, "CreatePersistentTcpPortReservation");
        CHECK(fLookup(port_net, 4, &tok2) == 0 && tok2 == tok1, "LookupPersistentTcpPortReservation");
        CHECK(fDelete(port_net, 4) == 0, "DeletePersistentTcpPortReservation");
    }
}

/* ---- 3. Licensing (slc.dll) ---- */
typedef HRESULT (WINAPI *pSLOpen)(HANDLE *);
typedef HRESULT (WINAPI *pSLClose)(HANDLE);
typedef HRESULT (WINAPI *pSLGetSLIDList)(HANDLE, UINT, const GUID *, UINT, UINT *, GUID **);
typedef HRESULT (WINAPI *pSLSetAuthData)(HANDLE, UINT, const BYTE *);
typedef HRESULT (WINAPI *pSLGetAuthRes)(HANDLE, UINT *, BYTE **);
typedef HRESULT (WINAPI *pSLRegPlugin)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
typedef HRESULT (WINAPI *pSLUnregPlugin)(HANDLE, LPCWSTR);
typedef HRESULT (WINAPI *pSLInstallSAM)(const GUID *, UINT, const BYTE *);
typedef HRESULT (WINAPI *pSLGetSAMApps)(UINT *, GUID **);

static void test_licensing(void)
{
    HMODULE h = LoadLibraryA("slc.dll");
    CHECK(h != NULL, "load slc.dll");
    if (!h) return;
    pSLOpen fOpen = (pSLOpen)GetProcAddress(h, "SLOpen");
    pSLClose fClose = (pSLClose)GetProcAddress(h, "SLClose");
    pSLGetSLIDList fList = (pSLGetSLIDList)GetProcAddress(h, "SLGetSLIDList");
    pSLSetAuthData fSetAuth = (pSLSetAuthData)GetProcAddress(h, "SLSetAuthenticationData");
    pSLGetAuthRes fGetAuth = (pSLGetAuthRes)GetProcAddress(h, "SLGetAuthenticationResult");
    pSLRegPlugin fReg = (pSLRegPlugin)GetProcAddress(h, "SLRegisterPlugin");
    pSLUnregPlugin fUnreg = (pSLUnregPlugin)GetProcAddress(h, "SLUnregisterPlugin");
    pSLInstallSAM fSam = (pSLInstallSAM)GetProcAddress(h, "SLInstallSAMLicense");
    pSLGetSAMApps fSamApps = (pSLGetSAMApps)GetProcAddress(h, "SLGetInstalledSAMLicenseApplications");
    if (!fOpen || !fClose) return;

    HANDLE slc = NULL;
    CHECK(SUCCEEDED(fOpen(&slc)) && slc != NULL, "SLOpen");
    if (slc) {
        if (fList) {
            UINT n = 0; GUID *ids = NULL;
            HRESULT hr = fList(slc, 0 /* APP */, NULL, 4 /* PKEY */, &n, &ids);
            CHECK(SUCCEEDED(hr) && n >= 1 && ids != NULL, "SLGetSLIDList PKEY");
            if (ids) LocalFree(ids);
        }
        if (fSetAuth && fGetAuth) {
            const BYTE payload[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            CHECK(SUCCEEDED(fSetAuth(slc, sizeof(payload), payload)), "SLSetAuthenticationData");
            UINT cb = 0; BYTE *out = NULL;
            CHECK(SUCCEEDED(fGetAuth(slc, &cb, &out)) && cb == sizeof(payload) && out && memcmp(out, payload, sizeof(payload)) == 0, "SLGetAuthenticationResult");
            if (out) LocalFree(out);
        }
        if (fReg && fUnreg) {
            CHECK(SUCCEEDED(fReg(slc, L"SibStlT3bSvc", L"C:\\test\\plug.dll", 0)), "SLRegisterPlugin");
            CHECK(SUCCEEDED(fUnreg(slc, L"SibStlT3bSvc")), "SLUnregisterPlugin");
        }
        if (fSam && fSamApps) {
            GUID app = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
            const char xml[] = "<SAM/>";
            CHECK(SUCCEEDED(fSam(&app, (UINT)sizeof(xml), (const BYTE *)xml)), "SLInstallSAMLicense");
            UINT n = 0; GUID *apps = NULL;
            CHECK(SUCCEEDED(fSamApps(&n, &apps)) && n >= 1, "SLGetInstalledSAMLicenseApplications");
            if (apps) LocalFree(apps);
        }
        CHECK(SUCCEEDED(fClose(slc)), "SLClose");
    }
}

/* ---- 4. MSASN1 ---- */
typedef void *ASN1module_t_;
typedef void *ASN1decoding_t_;
typedef int   ASN1error_e_;
typedef int   (WINAPI *ASN1EncDecFn_t)(void *, UINT, void *);
typedef void  (WINAPI *ASN1FreeFn_t)(void *);
typedef ASN1module_t_ (WINAPI *pASN1_CreateModule)(UINT, int, DWORD, UINT, const ASN1EncDecFn_t *, const ASN1EncDecFn_t *, const ASN1FreeFn_t *, const UINT *, UINT);
typedef void          (WINAPI *pASN1_CloseModule)(ASN1module_t_);
typedef ASN1error_e_  (WINAPI *pASN1_CreateDecoder)(ASN1module_t_, ASN1decoding_t_ *, BYTE *, ULONG, ASN1decoding_t_);
typedef void          (WINAPI *pASN1_CloseDecoder)(ASN1decoding_t_);
typedef ASN1error_e_  (WINAPI *pASN1_CreateWorld)(ASN1module_t_, void **);
typedef void          (WINAPI *pASN1_CloseWorld)(void *);

static int WINAPI dummy_asn1_fn(void *a, UINT b, void *c) { (void)a; (void)b; (void)c; return 1; }
static void WINAPI dummy_asn1_free(void *a) { (void)a; }

static void test_msasn1(void)
{
    HMODULE h = LoadLibraryA("msasn1.dll");
    CHECK(h != NULL, "load msasn1.dll");
    if (!h) return;
    pASN1_CreateModule fMod = (pASN1_CreateModule)GetProcAddress(h, "ASN1_CreateModule");
    pASN1_CloseModule fCloseMod = (pASN1_CloseModule)GetProcAddress(h, "ASN1_CloseModule");
    pASN1_CreateDecoder fDec = (pASN1_CreateDecoder)GetProcAddress(h, "ASN1_CreateDecoder");
    pASN1_CloseDecoder fCloseDec = (pASN1_CloseDecoder)GetProcAddress(h, "ASN1_CloseDecoder");
    pASN1_CreateWorld fWorld = (pASN1_CreateWorld)GetProcAddress(h, "ASN1_CreateWorld");
    pASN1_CloseWorld fCloseWorld = (pASN1_CloseWorld)GetProcAddress(h, "ASN1_CloseWorld");
    if (!fMod || !fCloseMod || !fDec || !fCloseDec) return;

    static const ASN1EncDecFn_t encfns[1] = { dummy_asn1_fn };
    static const ASN1EncDecFn_t decfns[1] = { dummy_asn1_fn };
    static const ASN1FreeFn_t freefns[1] = { dummy_asn1_free };
    static const UINT sizes[1] = { 16 };
    ASN1module_t_ mod = fMod(0, 0x100 /* BER */, 0, 1, encfns, decfns, freefns, sizes, 0x1234);
    CHECK(mod != NULL, "ASN1_CreateModule");
    if (mod) {
        ASN1decoding_t_ dec = NULL;
        CHECK(fDec(mod, &dec, NULL, 0, NULL) == 0 && dec != NULL, "ASN1_CreateDecoder");
        if (dec) fCloseDec(dec);
        if (fWorld && fCloseWorld) {
            void *w = NULL;
            CHECK(fWorld(mod, &w) == 0 && w != NULL, "ASN1_CreateWorld");
            if (w) fCloseWorld(w);
        }
        fCloseMod(mod);
    }
}

/* ---- 5. MSVFW32 ---- */
typedef struct {
    DWORD dwSize;
    DWORD fccType;
    DWORD fccHandler;
    DWORD dwFlags;
    DWORD dwVersion;
    DWORD dwVersionICM;
    WCHAR szName[16];
    WCHAR szDescription[128];
    WCHAR szDriver[128];
} ICINFO_T;
typedef BOOL (WINAPI *pICInfo)(DWORD, DWORD, ICINFO_T *);

static void test_msvfw32(void)
{
    HMODULE h = LoadLibraryA("msvfw32.dll");
    CHECK(h != NULL, "load msvfw32.dll");
    if (!h) return;
    pICInfo fICInfo = (pICInfo)GetProcAddress(h, "ICInfo");
    if (!fICInfo) return;
    ICINFO_T info;
    memset(&info, 0, sizeof(info));
    info.dwSize = sizeof(info);
    DWORD count = 0;
    for (DWORD i = 0; i < 64; i++) {
        if (!fICInfo(0, i, &info)) break;
        count++;
    }
    CHECK(count > 0, "ICInfo enumerated codecs");
}

/* ---- 6. NetAPI32 + netapi32_ext ---- */
typedef DWORD (WINAPI *pNetApiBufferFree)(LPVOID);
typedef DWORD (WINAPI *pNetServerGetInfo)(LPCWSTR, DWORD, LPBYTE *);
typedef DWORD (WINAPI *pNetUserEnum)(LPCWSTR, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD);
typedef DWORD (WINAPI *pNetUserGetInfo)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *);
typedef DWORD (WINAPI *pNetUserGetGroups)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD);
typedef DWORD (WINAPI *pNetUserGetLocalGroups)(LPCWSTR, LPCWSTR, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD);
typedef DWORD (WINAPI *pNetQueryDisplayInformation)(LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPDWORD, PVOID *);
typedef DWORD (WINAPI *pNetGetDisplayInformationIndex)(LPCWSTR, DWORD, LPCWSTR, LPDWORD);
typedef DWORD (WINAPI *pNetLocalGroupGetMembers)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, PDWORD_PTR);
typedef DWORD (WINAPI *pNetWkstaTransportEnum)(LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD);
typedef DWORD (WINAPI *pNetConfigSet)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD, LPBYTE, DWORD);
typedef DWORD (WINAPI *pNetConfigGetAll)(LPCWSTR, LPCWSTR, LPBYTE *);

typedef struct { LPWSTR cfgi0_key; LPWSTR cfgi0_data; } CONFIG_INFO_0_T;

static void test_netapi32(void)
{
    HMODULE h = LoadLibraryA("netapi32.dll");
    CHECK(h != NULL, "load netapi32.dll");
    if (!h) return;
    pNetApiBufferFree fFree = (pNetApiBufferFree)GetProcAddress(h, "NetApiBufferFree");
    pNetServerGetInfo fSrv = (pNetServerGetInfo)GetProcAddress(h, "NetServerGetInfo");
    pNetUserEnum fUEnum = (pNetUserEnum)GetProcAddress(h, "NetUserEnum");
    pNetUserGetInfo fUGet = (pNetUserGetInfo)GetProcAddress(h, "NetUserGetInfo");
    pNetUserGetGroups fUG = (pNetUserGetGroups)GetProcAddress(h, "NetUserGetGroups");
    pNetUserGetLocalGroups fULG = (pNetUserGetLocalGroups)GetProcAddress(h, "NetUserGetLocalGroups");
    pNetQueryDisplayInformation fQDI = (pNetQueryDisplayInformation)GetProcAddress(h, "NetQueryDisplayInformation");
    pNetGetDisplayInformationIndex fGDII = (pNetGetDisplayInformationIndex)GetProcAddress(h, "NetGetDisplayInformationIndex");
    pNetLocalGroupGetMembers fLGM = (pNetLocalGroupGetMembers)GetProcAddress(h, "NetLocalGroupGetMembers");
    pNetWkstaTransportEnum fWTE = (pNetWkstaTransportEnum)GetProcAddress(h, "NetWkstaTransportEnum");
    pNetConfigSet fCfgSet = (pNetConfigSet)GetProcAddress(h, "NetConfigSet");
    pNetConfigGetAll fCfgAll = (pNetConfigGetAll)GetProcAddress(h, "NetConfigGetAll");
    if (!fFree) return;

    LPBYTE buf = NULL;
    if (fSrv) {
        CHECK(fSrv(NULL, 101, &buf) == 0 && buf != NULL, "NetServerGetInfo 101");
        if (buf) { fFree(buf); buf = NULL; }
        CHECK(fSrv(NULL, 503, &buf) == 0 && buf != NULL, "NetServerGetInfo 503");
        if (buf) { fFree(buf); buf = NULL; }
    }
    DWORD er = 0, te = 0;
    if (fUEnum) {
        CHECK(fUEnum(NULL, 0, 0, &buf, (DWORD)-1, &er, &te, NULL) == 0 && er >= 1, "NetUserEnum");
        if (buf) { fFree(buf); buf = NULL; }
    }
    if (fUGet) {
        CHECK(fUGet(NULL, L"Administrator", 1, &buf) == 0 && buf != NULL, "NetUserGetInfo");
        if (buf) { fFree(buf); buf = NULL; }
    }
    if (fUG) {
        CHECK(fUG(NULL, L"Administrator", 0, &buf, (DWORD)-1, &er, &te) == 0, "NetUserGetGroups");
        if (buf) { fFree(buf); buf = NULL; }
    }
    if (fULG) {
        CHECK(fULG(NULL, L"Administrator", 0, 0, &buf, (DWORD)-1, &er, &te) == 0, "NetUserGetLocalGroups");
        if (buf) { fFree(buf); buf = NULL; }
    }
    if (fQDI) {
        DWORD rc = 0; PVOID p = NULL;
        CHECK(fQDI(NULL, 1, 0, 10, (DWORD)-1, &rc, &p) == 0 && rc >= 1, "NetQueryDisplayInformation 1");
        if (p) { fFree(p); p = NULL; }
        CHECK(fQDI(NULL, 3, 0, 10, (DWORD)-1, &rc, &p) == 0 && rc >= 1, "NetQueryDisplayInformation 3");
        if (p) { fFree(p); p = NULL; }
    }
    if (fGDII) {
        DWORD idx = 0;
        CHECK(fGDII(NULL, 1, L"A", &idx) == 0, "NetGetDisplayInformationIndex 1");
        CHECK(fGDII(NULL, 3, L"N", &idx) == 0, "NetGetDisplayInformationIndex 3");
    }
    if (fLGM) {
        CHECK(fLGM(NULL, L"Administrators", 1, &buf, (DWORD)-1, &er, &te, NULL) == 0 && er >= 1, "NetLocalGroupGetMembers");
        if (buf) { fFree(buf); buf = NULL; }
    }
    if (fWTE) {
        CHECK(fWTE(NULL, 0, &buf, (DWORD)-1, &er, &te, NULL) == 0 && er >= 1, "NetWkstaTransportEnum");
        if (buf) { fFree(buf); buf = NULL; }
    }
    if (fCfgSet && fCfgAll) {
        CONFIG_INFO_0_T ci = { (LPWSTR)L"KeyA", (LPWSTR)L"ValA" };
        CHECK(fCfgSet(NULL, NULL, L"SibComp", 0, 0, (LPBYTE)&ci, 0) == 0, "NetConfigSet");
        CHECK(fCfgAll(NULL, L"SibComp", &buf) == 0 && buf != NULL, "NetConfigGetAll");
        if (buf) {
            CHECK(wcsstr((const WCHAR *)buf, L"KEYA=ValA") != NULL, "NetConfigGetAll content");
            fFree(buf); buf = NULL;
        }
    }
}

/* ---- 7. Media Foundation (mfplat + mf ASF + MFT enum) ---- */
typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pMFShutdown)(void);
typedef HRESULT (WINAPI *pMFCreateASFProfile)(IUnknown **);
typedef HRESULT (WINAPI *pMFTEnumEx)(GUID, UINT32, const void *, const void *, void ***, UINT32 *);

static void test_mf(void)
{
    HMODULE hplat = LoadLibraryA("mfplat.dll");
    CHECK(hplat != NULL, "load mfplat.dll");
    if (!hplat) return;
    pMFStartup fStart = (pMFStartup)GetProcAddress(hplat, "MFStartup");
    pMFShutdown fShut = (pMFShutdown)GetProcAddress(hplat, "MFShutdown");
    pMFTEnumEx fEnum = (pMFTEnumEx)GetProcAddress(hplat, "MFTEnumEx");
    if (!fStart || !fShut) return;

    CHECK(SUCCEEDED(fStart(0x00020070, 0)), "MFStartup full");
    CHECK(SUCCEEDED(fStart(0x00020070, 1 /* NOSOCKET */)), "MFStartup nosocket");

    if (fEnum) {
        GUID null_g = { 0 };
        void **acts = NULL;
        UINT32 count = 0;
        HRESULT hr = fEnum(null_g, 0x11 /* SYNC | LOCAL */, NULL, NULL, &acts, &count);
        CHECK(SUCCEEDED(hr), "MFTEnumEx");
        if (acts) {
            for (UINT32 i = 0; i < count; i++) {
                if (acts[i]) ((IUnknown *)acts[i])->lpVtbl->Release((IUnknown *)acts[i]);
            }
            CoTaskMemFree(acts);
        }
    }

    HMODULE hmf = LoadLibraryA("mf.dll");
    if (hmf) {
        pMFCreateASFProfile fProf = (pMFCreateASFProfile)GetProcAddress(hmf, "MFCreateASFProfile");
        if (fProf) {
            IUnknown *prof = NULL;
            CHECK(SUCCEEDED(fProf(&prof)) && prof != NULL, "MFCreateASFProfile");
            if (prof) prof->lpVtbl->Release(prof);
        }
    }

    CHECK(SUCCEEDED(fShut()), "MFShutdown 1");
    CHECK(SUCCEEDED(fShut()), "MFShutdown 2");
}

/* ---- 8. COM Marshal (ole32) ---- */
static void test_marshal(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx");
    IStream *stm = NULL;
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm != NULL, "CreateStreamOnHGlobal");
    if (stm) {
        IStream *target = NULL;
        CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &target)) && target != NULL, "CreateStreamOnHGlobal target");
        if (target) {
            CHECK(SUCCEEDED(CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)target, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL)), "CoMarshalInterface");
            LARGE_INTEGER zero = { 0 };
            stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL);
            IUnknown *unm = NULL;
            CHECK(SUCCEEDED(CoUnmarshalInterface(stm, &IID_IUnknown, (void **)&unm)) && unm != NULL, "CoUnmarshalInterface");
            if (unm) unm->lpVtbl->Release(unm);
            target->lpVtbl->Release(target);
        }
        stm->lpVtbl->Release(stm);
    }
    if (SUCCEEDED(hr)) CoUninitialize();
}

/* ---- 9. WinHTTP query headers (http.cpp tt_http_query) ---- */
typedef void *HINTERNET_;
typedef HINTERNET_ (WINAPI *pWinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef HINTERNET_ (WINAPI *pWinHttpConnect)(HINTERNET_, LPCWSTR, WORD, DWORD);
typedef HINTERNET_ (WINAPI *pWinHttpOpenRequest)(HINTERNET_, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
typedef BOOL (WINAPI *pWinHttpAddRequestHeaders)(HINTERNET_, LPCWSTR, DWORD, DWORD);
typedef BOOL (WINAPI *pWinHttpQueryHeaders)(HINTERNET_, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
typedef BOOL (WINAPI *pWinHttpCloseHandle)(HINTERNET_);

static void test_winhttp_query(void)
{
    HMODULE h = LoadLibraryA("winhttp.dll");
    CHECK(h != NULL, "load winhttp.dll");
    if (!h) return;
    pWinHttpOpen fOpen = (pWinHttpOpen)GetProcAddress(h, "WinHttpOpen");
    pWinHttpConnect fConn = (pWinHttpConnect)GetProcAddress(h, "WinHttpConnect");
    pWinHttpOpenRequest fReq = (pWinHttpOpenRequest)GetProcAddress(h, "WinHttpOpenRequest");
    pWinHttpAddRequestHeaders fAdd = (pWinHttpAddRequestHeaders)GetProcAddress(h, "WinHttpAddRequestHeaders");
    pWinHttpQueryHeaders fQry = (pWinHttpQueryHeaders)GetProcAddress(h, "WinHttpQueryHeaders");
    pWinHttpCloseHandle fClose = (pWinHttpCloseHandle)GetProcAddress(h, "WinHttpCloseHandle");
    if (!fOpen || !fConn || !fReq || !fAdd || !fQry || !fClose) return;

    HINTERNET_ ses = fOpen(L"SibStlT3b/1.0", 1 /* NO_PROXY */, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen");
    if (!ses) return;
    HINTERNET_ con = fConn(ses, L"127.0.0.1", 80, 0);
    CHECK(con != NULL, "WinHttpConnect");
    if (con) {
        HINTERNET_ req = fReq(con, L"GET", L"/test/path?q=1", NULL, NULL, NULL, 0);
        CHECK(req != NULL, "WinHttpOpenRequest");
        if (req) {
            CHECK(fAdd(req, L"X-Test-Hdr: hello-world\r\n", (DWORD)-1, 0x20000000u /* ADD */), "WinHttpAddRequestHeaders");
            WCHAR buf[512];
            DWORD len = sizeof(buf);
            CHECK(fQry(req, 0x80000000u | 22 /* RAW_HEADERS_CRLF */, NULL, buf, &len, NULL), "WinHttpQueryHeaders RAW_CRLF");
            CHECK(wcsstr(buf, L"X-Test-Hdr: hello-world") != NULL, "WinHttpQueryHeaders RAW_CRLF content");
            len = sizeof(buf);
            CHECK(fQry(req, 0x80000000u | 21 /* RAW_HEADERS */, NULL, buf, &len, NULL), "WinHttpQueryHeaders RAW");
            fClose(req);
        }
        fClose(con);
    }
    fClose(ses);
}

int main(void)
{
    test_esent();
    test_iphlpapi();
    test_licensing();
    test_msasn1();
    test_msvfw32();
    test_netapi32();
    test_mf();
    test_marshal();
    test_winhttp_query();

    if (g_fail) {
        printf("TEST_SIB_STL_T3B_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_STL_T3B_1440 OK\n");
    return 0;
}
