/*
 * Wave 1139: Sweep93 Win11 26100 oracle parity regressions across:
 *   1. esent.dll (JET Blue column IDs, read-only cursors, NotNULL/cbMax/LV-tx, multi-valued tags,
 *      index key parsing/order, Seek LT/GE/miss, SetIndexRange, EscrowUpdate, 5-byte PK bookmarks)
 *   2. mscms.dll (invalid MEMBUFFER, CreateProfileFromLogColorSpaceW LCS_CALIBRATED_RGB,
 *      GetColorProfileElement tag-not-found & full size on NULL buf, CreateColorTransformW validation,
 *      TranslateBitmapBits color-space check, COLOR_Yxy)
 *   3. oleaut32.dll (CreateDispTypeInfo coclass TypeAttr/GetFuncDesc, CreateTypeLib2/ICreateTypeInfo2
 *      SetTypeFlags/AddFuncDesc/AddVarDesc/AddImplType/GetVarDesc/GetIDsOfNames/GetImplTypeFlags/
 *      record cbSizeInstance/owner lifetime/active LoadTypeLib/SaveAllChanges E_ACCESSDENIED)
 *   4. webservices.dll (WsResetHeap trimSize retention, WsCreateChannel binding/type & maxBufferedSize
 *      validation, WS_XML_READER empty-buffer BOF + faulted state -> WS_E_OBJECT_FAULTED)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ================================================================ 1. ESENT */
typedef struct {
    ULONG cbStruct, columnid, coltyp;
    WORD wCountry, langid, cp, wCollate;
    ULONG cbMax, grbit;
} T_JET_COLUMNDEF;
typedef struct { ULONG cbStruct, ibLongValue, itagSequence; } T_JET_SETINFO;
typedef struct { ULONG cbStruct, ibLongValue, itagSequence, columnidNextTagged; } T_JET_RETINFO;

static void test_esent(void)
{
    HMODULE m = LoadLibraryA("esent.dll");
    CHECK(m != NULL, "LoadLibrary(esent.dll)");
    if (!m) return;

#define EFN(ret, name, args) ret (WINAPI *p_##name) args = (ret (WINAPI *) args)(void *)GetProcAddress(m, #name); CHECK(p_##name != NULL, "GetProcAddress(" #name ")")
    EFN(LONG, JetCreateInstanceW, (ULONG_PTR *, const WCHAR *));
    EFN(LONG, JetInit, (ULONG_PTR *));
    EFN(LONG, JetTerm, (ULONG_PTR));
    EFN(LONG, JetBeginSessionW, (ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *));
    EFN(LONG, JetEndSession, (ULONG_PTR, ULONG));
    EFN(LONG, JetCreateDatabaseW, (ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG));
    EFN(LONG, JetCloseDatabase, (ULONG_PTR, ULONG, ULONG));
    EFN(LONG, JetCreateTableW, (ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *));
    EFN(LONG, JetOpenTableW, (ULONG_PTR, ULONG, const WCHAR *, const void *, ULONG, ULONG, ULONG_PTR *));
    EFN(LONG, JetCloseTable, (ULONG_PTR, ULONG_PTR));
    EFN(LONG, JetAddColumnW, (ULONG_PTR, ULONG_PTR, const WCHAR *, const T_JET_COLUMNDEF *, const void *, ULONG, ULONG *));
    EFN(LONG, JetCreateIndexW, (ULONG_PTR, ULONG_PTR, const WCHAR *, ULONG, const WCHAR *, ULONG, ULONG));
    EFN(LONG, JetDeleteIndexW, (ULONG_PTR, ULONG_PTR, const WCHAR *));
    EFN(LONG, JetBeginTransaction, (ULONG_PTR));
    EFN(LONG, JetCommitTransaction, (ULONG_PTR, ULONG));
    EFN(LONG, JetRollback, (ULONG_PTR, ULONG));
    EFN(LONG, JetPrepareUpdate, (ULONG_PTR, ULONG_PTR, ULONG));
    EFN(LONG, JetSetColumn, (ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, const T_JET_SETINFO *));
    EFN(LONG, JetUpdate, (ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *));
    EFN(LONG, JetDelete, (ULONG_PTR, ULONG_PTR));
    EFN(LONG, JetMove, (ULONG_PTR, ULONG_PTR, LONG, ULONG));
    EFN(LONG, JetMakeKey, (ULONG_PTR, ULONG_PTR, const void *, ULONG, ULONG));
    EFN(LONG, JetSeek, (ULONG_PTR, ULONG_PTR, ULONG));
    EFN(LONG, JetSetIndexRange, (ULONG_PTR, ULONG_PTR, ULONG));
    EFN(LONG, JetRetrieveColumn, (ULONG_PTR, ULONG_PTR, ULONG, void *, ULONG, ULONG *, ULONG, T_JET_RETINFO *));
    EFN(LONG, JetSetCurrentIndexW, (ULONG_PTR, ULONG_PTR, const WCHAR *));
    EFN(LONG, JetIndexRecordCount, (ULONG_PTR, ULONG_PTR, ULONG *, ULONG));
    EFN(LONG, JetGetBookmark, (ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *));
    EFN(LONG, JetGotoBookmark, (ULONG_PTR, ULONG_PTR, void *, ULONG));
    EFN(LONG, JetGetTableColumnInfoW, (ULONG_PTR, ULONG_PTR, const WCHAR *, void *, ULONG, ULONG));
    EFN(LONG, JetEscrowUpdate, (ULONG_PTR, ULONG_PTR, ULONG, void *, ULONG, void *, ULONG, ULONG *, ULONG));
#undef EFN
    if (g_fails) return;

    WCHAR tmp[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dbpath, L"%swave1139_%lu.edb", tmp, GetCurrentProcessId());
    DeleteFileW(dbpath);

    ULONG_PTR inst = 0, ses = 0, tbl = 0, cur_ro = 0;
    ULONG dbid = 0;
    CHECK(p_JetCreateInstanceW(&inst, L"w1139_inst") == 0, "JetCreateInstanceW");
    CHECK(p_JetInit(&inst) == 0, "JetInit");
    CHECK(p_JetBeginSessionW(inst, &ses, NULL, NULL) == 0, "JetBeginSessionW");
    CHECK(p_JetCreateDatabaseW(ses, dbpath, NULL, &dbid, 0x200) == 0, "JetCreateDatabaseW");
    CHECK(p_JetCreateTableW(ses, dbid, L"t1", 0, 100, &tbl) == 0, "JetCreateTableW");

    /* 1a. Column ID ranges: fixed 1.., variable 128.., tagged 256..; cp=0 for non-text */
    ULONG c_id = 0, c_name = 0, c_blob = 0, c_cnt = 0, c_tags = 0;
    LONG zero = 0;
    T_JET_COLUMNDEF cd;
    memset(&cd, 0, sizeof(cd)); cd.cbStruct = sizeof(cd);
    cd.coltyp = 4; cd.grbit = 1 | 4; /* fixed, not null */
    CHECK(p_JetAddColumnW(ses, tbl, L"id", &cd, NULL, 0, &c_id) == 0 && c_id == 1, "c_id=%lu", (unsigned long)c_id);
    cd.coltyp = 10; cd.grbit = 0; cd.cp = 1200; cd.cbMax = 8;
    CHECK(p_JetAddColumnW(ses, tbl, L"name", &cd, NULL, 0, &c_name) == 0 && c_name == 128, "c_name=%lu", (unsigned long)c_name);
    cd.coltyp = 11; cd.grbit = 2; cd.cp = 0; cd.cbMax = 0;
    CHECK(p_JetAddColumnW(ses, tbl, L"blob", &cd, NULL, 0, &c_blob) == 0 && c_blob == 256, "c_blob=%lu", (unsigned long)c_blob);
    cd.coltyp = 4; cd.grbit = 1 | 0x800; /* fixed, escrow */
    CHECK(p_JetAddColumnW(ses, tbl, L"cnt", &cd, &zero, sizeof(zero), &c_cnt) == 0 && c_cnt == 2, "c_cnt=%lu", (unsigned long)c_cnt);
    cd.coltyp = 4; cd.grbit = 2 | 0x400; /* tagged, multi-valued */
    CHECK(p_JetAddColumnW(ses, tbl, L"tags", &cd, NULL, 0, &c_tags) == 0 && c_tags == 257, "c_tags=%lu", (unsigned long)c_tags);

    /* Rollback preserves monotonic column IDs */
    CHECK(p_JetBeginTransaction(ses) == 0, "BeginTx");
    ULONG c_tmp1 = 0, c_tmp2 = 0;
    cd.coltyp = 4; cd.grbit = 1 | 4; cd.cbMax = 0; cd.cp = 0;
    CHECK(p_JetAddColumnW(ses, tbl, L"tmp_not_null", &cd, NULL, 0, &c_tmp1) == 0 && c_tmp1 == 3, "c_tmp1=%lu", (unsigned long)c_tmp1);

    /* NotNULL enforcement on JetUpdate + cbMax truncation (1512) */
    CHECK(p_JetPrepareUpdate(ses, tbl, 0) == 0, "PrepInsert");
    LONG id1 = 10;
    CHECK(p_JetSetColumn(ses, tbl, c_id, &id1, 4, 0, NULL) == 0, "SetCol id");
    const WCHAR *long_name = L"0123456789"; /* 20 bytes > cbMax(8) */
    CHECK(p_JetSetColumn(ses, tbl, c_name, long_name, 20, 0, NULL) == 1512, "cbMax truncation -> 1512");
    CHECK(p_JetUpdate(ses, tbl, NULL, 0, NULL) == -1504, "NotNULL -> -1504");
    CHECK(p_JetPrepareUpdate(ses, tbl, 3) == 0, "Cancel still-prepared update");
    CHECK(p_JetRollback(ses, 0) == 0, "Rollback tmp_not_null");

    cd.coltyp = 2; cd.grbit = 0;
    CHECK(p_JetAddColumnW(ses, tbl, L"after_rb", &cd, NULL, 0, &c_tmp2) == 0 && c_tmp2 == 4, "post-rollback fixed cid=%lu", (unsigned long)c_tmp2);

    /* 1b. Index creation: column validation (-1507) before duplicate check (-1403) */
    static const WCHAR kPk[16] = L"+id\0";
    static const WCHAR kDesc[16] = L"-id\0+name\0";
    static const WCHAR kBad[16] = L"+nocol\0";
    CHECK(p_JetCreateIndexW(ses, tbl, L"pk", 2 /* Primary */, kPk, 5 * 2, 100) == 0, "CreateIndex pk");
    CHECK(p_JetCreateIndexW(ses, tbl, L"pk", 0, kBad, 8 * 2, 100) == -1507, "missing col before dup -> -1507");
    CHECK(p_JetCreateIndexW(ses, tbl, L"pk", 0, kPk, 5 * 2, 100) == -1403, "dup index -> -1403");
    CHECK(p_JetCreateIndexW(ses, tbl, L"ixdesc", 0, kDesc, 11 * 2, 100) == 0, "CreateIndex ixdesc");

    /* 1c. ColInfo buffer-too-small (-1038), cp=0 for Long, Updatable bit (0x20) vs read-only */
    CHECK(p_JetOpenTableW(ses, dbid, L"t1", NULL, 0, 4 /* ReadOnly */, &cur_ro) == 0, "OpenTable RO");
    T_JET_COLUMNDEF ci;
    memset(&ci, 0, sizeof(ci));
    CHECK(p_JetGetTableColumnInfoW(ses, tbl, L"cnt", &ci, 8, 0) == -1038, "ColInfo small buf -> -1038");
    CHECK(p_JetGetTableColumnInfoW(ses, tbl, L"cnt", &ci, sizeof(ci), 0) == 0 && ci.columnid == 2 && ci.cp == 0 && ci.grbit == 0x821,
          "ColInfo RW cnt cid=%lu cp=%u g=%lx", (unsigned long)ci.columnid, ci.cp, (unsigned long)ci.grbit);
    memset(&ci, 0, sizeof(ci));
    CHECK(p_JetGetTableColumnInfoW(ses, cur_ro, L"cnt", &ci, sizeof(ci), 0) == 0 && ci.grbit == 0x801,
          "ColInfo RO cnt g=%lx", (unsigned long)ci.grbit);

    /* 1d. Read-only cursor rejects writes with -1809; misuse checks (-1609, -1607) */
    CHECK(p_JetAddColumnW(ses, cur_ro, L"ro_col", &cd, NULL, 0, NULL) == -1809, "RO AddColumn -> -1809");
    CHECK(p_JetCreateIndexW(ses, cur_ro, L"pk", 0, kBad, 8 * 2, 100) == -1809, "RO CreateIndex -> -1809");
    CHECK(p_JetDeleteIndexW(ses, cur_ro, L"ixdesc") == -1809, "RO DeleteIndex -> -1809");
    CHECK(p_JetPrepareUpdate(ses, cur_ro, 0) == -1809, "RO PrepInsert -> -1809");
    CHECK(p_JetSetColumn(ses, cur_ro, c_id, &id1, 4, 0, NULL) == -1809, "RO SetColumn before !prep -> -1809");
    CHECK(p_JetUpdate(ses, cur_ro, NULL, 0, NULL) == -1609, "RO Update !prep -> -1609");
    CHECK(p_JetPrepareUpdate(ses, tbl, 3) == -1609, "Cancel without prep -> -1609");
    CHECK(p_JetPrepareUpdate(ses, tbl, 0) == 0, "PrepInsert");
    CHECK(p_JetPrepareUpdate(ses, tbl, 0) == -1607, "Double PrepInsert -> -1607");
    CHECK(p_JetPrepareUpdate(ses, tbl, 3) == 0, "Cancel prep");

    /* 1e. AppendLV outside tx -> -1054; Insert returns 5-byte PK bookmark without moving cursor */
    ULONG cnt = 99;
    CHECK(p_JetIndexRecordCount(ses, tbl, &cnt, 0) == -1603 && cnt == 0, "Empty IndexRecordCount -> -1603, 0");
    BYTE bm[16] = {0};
    ULONG cb_bm = 0;
    LONG ids[3] = { 47, 4, 29 };
    for (int i = 0; i < 3; i++) {
        CHECK(p_JetPrepareUpdate(ses, tbl, 0) == 0, "PrepInsert %d", i);
        CHECK(p_JetSetColumn(ses, tbl, c_id, &ids[i], 4, 0, NULL) == 0, "SetCol id %d", i);
        if (i == 0) {
            BYTE lv[4] = { 1, 2, 3, 4 };
            CHECK(p_JetSetColumn(ses, tbl, c_blob, lv, 4, 1 /* AppendLV */, NULL) == -1054, "AppendLV outside tx -> -1054");
        }
        cb_bm = 0;
        CHECK(p_JetUpdate(ses, tbl, bm, sizeof(bm), &cb_bm) == 0 && cb_bm == 5, "Update PK bm len=%lu", (unsigned long)cb_bm);
    }
    /* Verify 5-byte bookmark format for id=4: 7F 80 00 00 04 */
    CHECK(p_JetSetCurrentIndexW(ses, tbl, NULL) == 0, "SetCurrentIndex primary");
    LONG got_id = 0; ULONG got_cb = 0;
    CHECK(p_JetRetrieveColumn(ses, tbl, c_id, &got_id, 4, &got_cb, 0, NULL) == 0 && got_id == 4, "primary first id=%ld", (long)got_id);
    BYTE bm4[16] = {0};
    CHECK(p_JetGetBookmark(ses, tbl, bm4, sizeof(bm4), &cb_bm) == 0 && cb_bm == 5 &&
          bm4[0] == 0x7F && bm4[1] == 0x80 && bm4[2] == 0x00 && bm4[3] == 0x00 && bm4[4] == 0x04,
          "5-byte PK bookmark");

    /* Descending index puts 47 first; GotoBookmark jumps back to 4 */
    CHECK(p_JetSetCurrentIndexW(ses, tbl, L"ixdesc") == 0, "SetCurrentIndex ixdesc");
    CHECK(p_JetRetrieveColumn(ses, tbl, c_id, &got_id, 4, &got_cb, 0, NULL) == 0 && got_id == 47, "ixdesc first id=%ld", (long)got_id);
    CHECK(p_JetGotoBookmark(ses, tbl, bm4, cb_bm) == 0, "GotoBookmark(4)");
    CHECK(p_JetRetrieveColumn(ses, tbl, c_id, &got_id, 4, &got_cb, 0, NULL) == 0 && got_id == 4, "GotoBookmark landed id=%ld", (long)got_id);

    /* 1f. Multi-valued tags */
    CHECK(p_JetPrepareUpdate(ses, tbl, 2 /* Replace */) == 0, "PrepReplace tags");
    LONG tv1 = 56, tv2 = 66;
    T_JET_SETINFO si1 = { sizeof(si1), 0, 1 }, si2 = { sizeof(si2), 0, 2 };
    CHECK(p_JetSetColumn(ses, tbl, c_tags, &tv1, 4, 0, &si1) == 0, "SetCol tag1");
    CHECK(p_JetSetColumn(ses, tbl, c_tags, &tv2, 4, 0, &si2) == 0, "SetCol tag2");
    CHECK(p_JetUpdate(ses, tbl, NULL, 0, NULL) == 0, "Update tags");
    LONG r1 = 0, r2 = 0, r3 = 0;
    T_JET_RETINFO ri1 = { sizeof(ri1), 0, 1, 0 }, ri2 = { sizeof(ri2), 0, 2, 0 }, ri3 = { sizeof(ri3), 0, 3, 0 };
    CHECK(p_JetRetrieveColumn(ses, tbl, c_tags, &r1, 4, &got_cb, 0, &ri1) == 0 && r1 == 56, "tag1=%ld", (long)r1);
    CHECK(p_JetRetrieveColumn(ses, tbl, c_tags, &r2, 4, &got_cb, 0, &ri2) == 0 && r2 == 66, "tag2=%ld", (long)r2);
    CHECK(p_JetRetrieveColumn(ses, tbl, c_tags, &r3, 4, &got_cb, 0, &ri3) == 1004, "tag3 -> wrnColumnNull");

    /* 1g. Seek LT/GE/miss + SetIndexRange + EscrowUpdate precedence */
    CHECK(p_JetSetCurrentIndexW(ses, tbl, NULL) == 0, "SetCurrentIndex primary");
    LONG k16 = 16, k6 = 6, k9 = 9, k27 = 27;
    CHECK(p_JetMakeKey(ses, tbl, &k16, 4, 1) == 0 && p_JetSeek(ses, tbl, 2 /* LT */) == 0, "Seek LT(16) -> 0");
    CHECK(p_JetRetrieveColumn(ses, tbl, c_id, &got_id, 4, &got_cb, 0, NULL) == 0 && got_id == 4, "Seek LT(16) id=%ld", (long)got_id);
    CHECK(p_JetMakeKey(ses, tbl, &k6, 4, 1) == 0 && p_JetSeek(ses, tbl, 8 /* GE */) == 1039, "Seek GE(6) -> 1039");
    CHECK(p_JetMakeKey(ses, tbl, &k9, 4, 1) == 0 && p_JetSetIndexRange(ses, tbl, 2 /* UpperLimit */) == -1603, "Range 6..9 empty -> -1603");

    /* Escrow outside tx -> -1054 even on RO; inside tx RO -> -1809; inside tx after seek miss -> -1017 */
    LONG delta = 1, oldv = 0; ULONG oldcb = 0;
    CHECK(p_JetEscrowUpdate(ses, cur_ro, c_cnt, &delta, 4, &oldv, 4, &oldcb, 0) == -1054, "RO Escrow outside tx -> -1054");
    CHECK(p_JetBeginTransaction(ses) == 0, "BeginTx escrow");
    CHECK(p_JetEscrowUpdate(ses, cur_ro, c_cnt, &delta, 4, &oldv, 4, &oldcb, 0) == -1809, "RO Escrow inside tx -> -1809");
    CHECK(p_JetMakeKey(ses, tbl, &k27, 4, 1) == 0 && p_JetSeek(ses, tbl, 1 /* EQ */) == -1601, "Seek EQ(27) miss");
    CHECK(p_JetMove(ses, tbl, 1, 0) == 0, "Move(+1) after seek miss");
    CHECK(p_JetRetrieveColumn(ses, tbl, c_id, &got_id, 4, &got_cb, 0, NULL) == 0 && got_id == 29, "Move(+1) after miss -> 29 (got %ld)", (long)got_id);
    CHECK(p_JetMakeKey(ses, tbl, &k27, 4, 1) == 0 && p_JetSeek(ses, tbl, 1 /* EQ */) == -1601, "Seek EQ(27) miss 2");
    CHECK(p_JetEscrowUpdate(ses, tbl, c_cnt, &delta, 4, &oldv, 4, &oldcb, 0) == -1017, "Escrow after seek miss -> -1017");
    CHECK(p_JetMove(ses, tbl, -1, 0) == -1603, "Move(-1) after escrow miss -> -1603");
    CHECK(p_JetCommitTransaction(ses, 0) == 0, "CommitTx");

    p_JetCloseTable(ses, cur_ro);
    p_JetCloseTable(ses, tbl);
    p_JetCloseDatabase(ses, dbid, 0);
    p_JetEndSession(ses, 0);
    p_JetTerm(inst);
    DeleteFileW(dbpath);
}

/* ================================================================ 2. MSCMS */
typedef struct { DWORD dwType; void *pProfileData; DWORD cbDataSize; } T_PROFILE;
typedef union {
    struct { WORD red, green, blue; } rgb;
    struct { WORD Y, x, y; } Yxy;
    DWORD pad[2];
} T_COLOR;

static void test_mscms(void)
{
    HMODULE m = LoadLibraryA("mscms.dll");
    CHECK(m != NULL, "LoadLibrary(mscms.dll)");
    if (!m) return;

#define MFN(ret, name, args) ret (WINAPI *p_##name) args = (ret (WINAPI *) args)(void *)GetProcAddress(m, #name); CHECK(p_##name != NULL, "GetProcAddress(" #name ")")
    MFN(HANDLE, OpenColorProfileW, (T_PROFILE *, DWORD, DWORD, DWORD));
    MFN(BOOL, CloseColorProfile, (HANDLE));
    MFN(BOOL, GetColorProfileElement, (HANDLE, DWORD, DWORD, DWORD *, void *, BOOL *));
    MFN(BOOL, CreateProfileFromLogColorSpaceW, (LOGCOLORSPACEW *, PBYTE *));
    MFN(HANDLE, CreateColorTransformW, (LOGCOLORSPACEW *, HANDLE, HANDLE, DWORD));
    MFN(BOOL, DeleteColorTransform, (HANDLE));
    MFN(BOOL, TranslateBitmapBits, (HANDLE, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD, DWORD, void *, LPARAM));
    MFN(BOOL, TranslateColors, (HANDLE, T_COLOR *, DWORD, DWORD, T_COLOR *, DWORD));
#undef MFN
    if (g_fails) return;

    /* 2a. Invalid PROFILE_MEMBUFFER rejected with ERROR_INVALID_PROFILE (2011) */
    BYTE junk[160];
    memset(junk, 0x41, sizeof(junk));
    T_PROFILE p_bad = { 2 /* PROFILE_MEMBUFFER */, junk, sizeof(junk) };
    SetLastError(0);
    HANDLE h_bad = p_OpenColorProfileW(&p_bad, 1 /* PROFILE_READ */, 1, 3);
    CHECK(h_bad == NULL && GetLastError() == 2011, "invalid MEMBUFFER h=%p err=%lu", h_bad, (unsigned long)GetLastError());

    /* 2b. CreateProfileFromLogColorSpaceW rejects LCS_sRGB (87) and accepts LCS_CALIBRATED_RGB */
    LOGCOLORSPACEW lcs;
    memset(&lcs, 0, sizeof(lcs));
    lcs.lcsSignature = 0x50534F43u;
    lcs.lcsVersion = 0x400u;
    lcs.lcsSize = sizeof(lcs);
    lcs.lcsCSType = 0x73524742u; /* LCS_sRGB */
    lcs.lcsIntent = 2;
    PBYTE buf = NULL;
    SetLastError(0);
    CHECK(!p_CreateProfileFromLogColorSpaceW(&lcs, &buf) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateProfileFromLogColorSpaceW(LCS_sRGB) err=%lu", (unsigned long)GetLastError());

    lcs.lcsCSType = 0 /* LCS_CALIBRATED_RGB */;
    lcs.lcsEndpoints.ciexyzRed.ciexyzX = 0x28F5C28Fu; lcs.lcsEndpoints.ciexyzRed.ciexyzY = 0x147AE148u; lcs.lcsEndpoints.ciexyzRed.ciexyzZ = 0x03333333u;
    lcs.lcsEndpoints.ciexyzGreen.ciexyzX = 0x13333333u; lcs.lcsEndpoints.ciexyzGreen.ciexyzY = 0x26666666u; lcs.lcsEndpoints.ciexyzGreen.ciexyzZ = 0x06666666u;
    lcs.lcsEndpoints.ciexyzBlue.ciexyzX = 0x0999999Au; lcs.lcsEndpoints.ciexyzBlue.ciexyzY = 0x03D70A3Du; lcs.lcsEndpoints.ciexyzBlue.ciexyzZ = 0x31EB851Fu;
    lcs.lcsGammaRed = lcs.lcsGammaGreen = lcs.lcsGammaBlue = 0x00023333u;
    CHECK(p_CreateProfileFromLogColorSpaceW(&lcs, &buf) && buf != NULL, "CreateProfileFromLogColorSpaceW(CALIBRATED_RGB)");
    if (!buf) return;
    DWORD prof_sz = ((DWORD)buf[0] << 24) | ((DWORD)buf[1] << 16) | ((DWORD)buf[2] << 8) | (DWORD)buf[3];
    T_PROFILE p_ok = { 2, buf, prof_sz };
    HANDLE hprof = p_OpenColorProfileW(&p_ok, 1, 1, 3);
    CHECK(hprof != NULL, "OpenColorProfileW generated profile");

    /* 2c. GetColorProfileElement: missing tag -> 2012; NULL buf with offset -> full tag size */
    DWORD cb = 0; BOOL ref = FALSE;
    SetLastError(0);
    CHECK(!p_GetColorProfileElement(hprof, 0x4E4F5045u /* 'NOPE' */, 0, &cb, NULL, &ref) && GetLastError() == 2012,
          "missing tag err=%lu", (unsigned long)GetLastError());
    DWORD sz0 = 0, sz4 = 0;
    CHECK(!p_GetColorProfileElement(hprof, 0x63707274u /* 'cprt' */, 0, &sz0, NULL, &ref) && sz0 > 4, "cprt sz0=%lu", (unsigned long)sz0);
    CHECK(!p_GetColorProfileElement(hprof, 0x63707274u /* 'cprt' */, 4, &sz4, NULL, &ref) && sz4 == sz0,
          "cprt NULL buf offset=4 returns full size %lu (expected %lu)", (unsigned long)sz4, (unsigned long)sz0);

    /* 2d. CreateColorTransformW validates LCS signature and target profile handle */
    LOGCOLORSPACEW bad_lcs = lcs;
    bad_lcs.lcsSignature = 0x12345678u;
    SetLastError(0);
    CHECK(p_CreateColorTransformW(&bad_lcs, hprof, NULL, 2) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "bad LCS sig err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(p_CreateColorTransformW(&lcs, hprof, (HANDLE)(uintptr_t)0xDEAD, 2) == NULL && GetLastError() == ERROR_INVALID_HANDLE,
          "bad target profile err=%lu", (unsigned long)GetLastError());

    HANDLE hxf = p_CreateColorTransformW(&lcs, hprof, NULL, 2);
    CHECK(hxf != NULL, "CreateColorTransformW valid");
    if (hxf) {
        /* 2e. TranslateBitmapBits color-space validation -> 2021 (ERROR_TRANSFORM_NOT_SUPPORTED) */
        BYTE src[16] = { 10, 20, 30, 40, 50, 60, 70, 80 };
        BYTE dst[16] = {0};
        SetLastError(0);
        CHECK(!p_TranslateBitmapBits(hxf, src, 0x0209 /* BM_GRAY */, 2, 1, 0, dst, 0x0002 /* BM_RGBTRIPLETS */, 0, NULL, 0) &&
              GetLastError() == 2021, "BM_GRAY -> RGB err=%lu", (unsigned long)GetLastError());
        CHECK(p_TranslateBitmapBits(hxf, src, 0x0002 /* BM_RGBTRIPLETS */, 2, 1, 0, dst, 0x0008 /* BM_xRGBQUADS */, 0, NULL, 0),
              "BM_RGBTRIPLETS -> BM_xRGBQUADS");

        /* 2f. TranslateColors with COLOR_Yxy (6) produces non-trivial conversion */
        T_COLOR in_c, out_c;
        memset(&in_c, 0, sizeof(in_c));
        memset(&out_c, 0, sizeof(out_c));
        in_c.rgb.red = 0xFFFF; in_c.rgb.green = 0x8000; in_c.rgb.blue = 0x2000;
        CHECK(p_TranslateColors(hxf, &in_c, 1, 2 /* COLOR_RGB */, &out_c, 6 /* COLOR_Yxy */), "TranslateColors RGB->Yxy");
        CHECK(out_c.Yxy.Y > 0 && out_c.Yxy.x > 0 && out_c.Yxy.y > 0,
              "Yxy=(%u,%u,%u)", out_c.Yxy.Y, out_c.Yxy.x, out_c.Yxy.y);
        p_DeleteColorTransform(hxf);
    }

    p_CloseColorProfile(hprof);
    GlobalFree((HGLOBAL)buf);
}

/* ================================================================ 3. OLE TypeLib */
static void test_ole_typelib(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    /* 3a. CreateDispTypeInfo coclass GetTypeAttr & GetFuncDesc */
    static PARAMDATA s_p = { (OLECHAR *)L"x", VT_I4 };
    static METHODDATA s_m = { (OLECHAR *)L"Foo", &s_p, 1, 0, CC_STDCALL, 1, DISPATCH_METHOD, VT_I4 };
    static INTERFACEDATA s_id = { &s_m, 1 };
    ITypeInfo *dti = NULL;
    CHECK(CreateDispTypeInfo(&s_id, 0x0409, &dti) == S_OK && dti != NULL, "CreateDispTypeInfo");
    if (dti) {
        TYPEATTR *ta = NULL;
        CHECK(ITypeInfo_GetTypeAttr(dti, &ta) == S_OK && ta != NULL, "DispTI GetTypeAttr");
        if (ta) {
            CHECK(ta->typekind == TKIND_COCLASS && ta->cbSizeVft == 0xFFFF && ta->cbSizeInstance == 0xFFFF && ta->cbAlignment == 2,
                  "DispTI coclass tk=%d vft=%u inst=%lu al=%u", ta->typekind, ta->cbSizeVft, (unsigned long)ta->cbSizeInstance, ta->cbAlignment);
            ITypeInfo_ReleaseTypeAttr(dti, ta);
        }
        FUNCDESC *fd = NULL;
        CHECK(ITypeInfo_GetFuncDesc(dti, 0, &fd) == E_FAIL, "DispTI coclass GetFuncDesc -> E_FAIL");
        ITypeInfo_Release(dti);
    }

    /* 3b. CreateTypeLib2 / ICreateTypeInfo2 validation, view methods, lifetime, LoadTypeLibEx, SaveAllChanges */
    WCHAR tmp[MAX_PATH], tlbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(tlbpath, L"%swave1139_%lu.tlb", tmp, GetCurrentProcessId());
    DeleteFileW(tlbpath);

    SYSKIND native_sk = (sizeof(void *) == 8) ? SYS_WIN64 : SYS_WIN32;
    ICreateTypeLib2 *ctl = NULL;
    CHECK(CreateTypeLib2(native_sk, tlbpath, &ctl) == S_OK && ctl != NULL, "CreateTypeLib2");
    if (ctl) {
        GUID lib_guid = { 0x11391139, 0x2222, 0x3333, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        CHECK(ICreateTypeLib2_SetGuid(ctl, &lib_guid) == S_OK, "SetGuid");
        CHECK(ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"W1139Lib") == S_OK, "SetName");

        ICreateTypeInfo *ct_rec = NULL, *ct_if = NULL, *ct_co = NULL;
        CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"MyRec", TKIND_RECORD, &ct_rec) == S_OK, "CreateTypeInfo RECORD");
        CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IMyIf", TKIND_INTERFACE, &ct_if) == S_OK, "CreateTypeInfo INTERFACE");
        CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"MyCo", TKIND_COCLASS, &ct_co) == S_OK, "CreateTypeInfo COCLASS");

        /* SetTypeFlags rejects DUAL/OLEAUTOMATION on non-interface */
        CHECK(ICreateTypeInfo_SetTypeFlags(ct_rec, TYPEFLAG_FDUAL) == TYPE_E_BADMODULEKIND, "SetTypeFlags(DUAL) on RECORD -> BADMODULEKIND");
        CHECK(ICreateTypeInfo_SetTypeFlags(ct_co, TYPEFLAG_FOLEAUTOMATION) == TYPE_E_BADMODULEKIND, "SetTypeFlags(OLEAUTO) on COCLASS -> BADMODULEKIND");

        /* AddFuncDesc: PROPERTYPUT non-VOID/HRESULT -> INCONSISTENTPROPFUNCS; wrong funckind -> BADMODULEKIND */
        FUNCDESC bad_put;
        memset(&bad_put, 0, sizeof(bad_put));
        bad_put.memid = 1;
        bad_put.funckind = FUNC_PUREVIRTUAL;
        bad_put.invkind = INVOKE_PROPERTYPUT;
        bad_put.callconv = CC_STDCALL;
        bad_put.elemdescFunc.tdesc.vt = VT_I4;
        CHECK(ICreateTypeInfo_AddFuncDesc(ct_if, 0, &bad_put) == TYPE_E_INCONSISTENTPROPFUNCS, "AddFuncDesc propput VT_I4 -> INCONSISTENTPROPFUNCS");
        bad_put.invkind = INVOKE_FUNC;
        bad_put.funckind = FUNC_STATIC;
        CHECK(ICreateTypeInfo_AddFuncDesc(ct_if, 0, &bad_put) == TYPE_E_BADMODULEKIND, "AddFuncDesc FUNC_STATIC on IF -> BADMODULEKIND");

        /* AddVarDesc: valid VAR_PERINSTANCE on RECORD, invalid on INTERFACE */
        VARDESC vd;
        memset(&vd, 0, sizeof(vd));
        vd.memid = 0x40000001;
        vd.varkind = VAR_PERINSTANCE;
        vd.elemdescVar.tdesc.vt = VT_I4;
        CHECK(ICreateTypeInfo_AddVarDesc(ct_if, 0, &vd) == TYPE_E_BADMODULEKIND, "AddVarDesc PERINSTANCE on IF -> BADMODULEKIND");
        CHECK(ICreateTypeInfo_AddVarDesc(ct_rec, 0, &vd) == S_OK, "AddVarDesc on RECORD");
        LPOLESTR vname = (LPOLESTR)L"fieldA";
        CHECK(ICreateTypeInfo_SetVarName(ct_rec, 0, vname) == S_OK, "SetVarName");

        /* AddImplType: RECORD -> BADMODULEKIND; target typekind checked BEFORE index != size -> WRONGTYPEKIND */
        ITypeInfo *ti_rec = NULL, *ti_co = NULL;
        HREFTYPE href_rec = 0, href_co_rec = 0;
        CHECK(ICreateTypeInfo_QueryInterface(ct_rec, &IID_ITypeInfo, (void **)&ti_rec) == S_OK, "QI ITypeInfo(rec)");
        CHECK(ICreateTypeInfo_QueryInterface(ct_co, &IID_ITypeInfo, (void **)&ti_co) == S_OK, "QI ITypeInfo(co)");
        CHECK(ICreateTypeInfo_AddRefTypeInfo(ct_rec, ti_rec, &href_rec) == S_OK, "AddRefTypeInfo(rec)");
        CHECK(ICreateTypeInfo_AddRefTypeInfo(ct_co, ti_rec, &href_co_rec) == S_OK, "AddRefTypeInfo(co->rec)");
        CHECK(ICreateTypeInfo_AddImplType(ct_rec, 0, href_rec) == TYPE_E_BADMODULEKIND, "AddImplType on RECORD -> BADMODULEKIND");
        CHECK(ICreateTypeInfo_AddImplType(ct_co, 5, href_co_rec) == TYPE_E_WRONGTYPEKIND, "AddImplType wrong target before index -> WRONGTYPEKIND");

        /* View GetVarDesc, GetIDsOfNames on var, GetImplTypeFlags zeroes out on error, cbSizeInstance on RECORD */
        VARDESC *out_vd = NULL;
        CHECK(ITypeInfo_GetVarDesc(ti_rec, 0, &out_vd) == S_OK && out_vd && out_vd->memid == 0x40000001, "view GetVarDesc");
        if (out_vd) ITypeInfo_ReleaseVarDesc(ti_rec, out_vd);
        LPOLESTR qnames[2] = { (LPOLESTR)L"fieldA", (LPOLESTR)L"other" };
        MEMBERID mids[2] = { 123, 456 };
        CHECK(ITypeInfo_GetIDsOfNames(ti_rec, qnames, 2, mids) == S_OK && mids[0] == 0x40000001 && mids[1] == MEMBERID_NIL,
              "view GetIDsOfNames var hr/mids=(%lx,%lx)", (unsigned long)mids[0], (unsigned long)mids[1]);
        INT flags = 0x77;
        CHECK(ITypeInfo_GetImplTypeFlags(ti_co, 0, &flags) != S_OK && flags == 0, "GetImplTypeFlags zeroes out (%d)", flags);
        TYPEATTR *rta = NULL;
        CHECK(ITypeInfo_GetTypeAttr(ti_rec, &rta) == S_OK && rta && rta->cbSizeInstance == 4,
              "RECORD cbSizeInstance=%lu", rta ? (unsigned long)rta->cbSizeInstance : 0ul);
        if (rta) ITypeInfo_ReleaseTypeAttr(ti_rec, rta);

        /* Active native-syskind CreateTypeLib2 visible to LoadTypeLibEx before SaveAllChanges */
        ITypeLib *loaded_active = NULL;
        CHECK(LoadTypeLibEx(tlbpath, REGKIND_NONE, &loaded_active) == S_OK && loaded_active != NULL, "LoadTypeLibEx active unsaved");
        if (loaded_active) {
            CHECK(ITypeLib_GetTypeInfoCount(loaded_active) == 3, "active loaded count=%u", ITypeLib_GetTypeInfoCount(loaded_active));
            ITypeLib_Release(loaded_active);
        }

        CHECK(ICreateTypeLib2_SaveAllChanges(ctl) == S_OK, "SaveAllChanges");

        /* Release ctl while keeping ti_rec alive: GetContainingTypeLib must still succeed */
        ITypeInfo_Release(ti_co);
        ICreateTypeInfo_Release(ct_co);
        ICreateTypeInfo_Release(ct_if);
        ICreateTypeInfo_Release(ct_rec);
        ICreateTypeLib2_Release(ctl);

        ITypeLib *owner_tl = NULL;
        UINT idx = 99;
        CHECK(ITypeInfo_GetContainingTypeLib(ti_rec, &owner_tl, &idx) == S_OK && owner_tl != NULL && idx == 0,
              "GetContainingTypeLib after ctl release");
        if (owner_tl) ITypeLib_Release(owner_tl);
        ITypeInfo_Release(ti_rec);

        /* Open disk TLB, then SaveAllChanges to same path -> E_ACCESSDENIED (0x80070005) */
        ITypeLib *disk_tl = NULL;
        CHECK(LoadTypeLibEx(tlbpath, REGKIND_NONE, &disk_tl) == S_OK && disk_tl != NULL, "LoadTypeLibEx from disk");
        ICreateTypeLib2 *ctl2 = NULL;
        CHECK(CreateTypeLib2(native_sk, tlbpath, &ctl2) == S_OK && ctl2 != NULL, "CreateTypeLib2 same path");
        if (ctl2) {
            CHECK(ICreateTypeLib2_SaveAllChanges(ctl2) == E_ACCESSDENIED, "SaveAllChanges while disk TLB loaded -> E_ACCESSDENIED");
            ICreateTypeLib2_Release(ctl2);
        }
        if (disk_tl) ITypeLib_Release(disk_tl);
    }
    DeleteFileW(tlbpath);
    CoUninitialize();
}

/* ================================================================ 4. WebServices */
typedef struct { ULONG id; void *value; ULONG valueSize; } T_WS_PROP;
typedef struct { ULONG inputType; const void *encodedData; ULONG encodedDataSize; } T_WS_XML_READER_BUF_IN;
typedef struct { ULONG encodingType; ULONG charSet; } T_WS_XML_TEXT_ENC;
typedef struct { ULONG nodeType; } T_WS_XML_NODE;

static void test_webservices(void)
{
    HMODULE m = LoadLibraryA("webservices.dll");
    CHECK(m != NULL, "LoadLibrary(webservices.dll)");
    if (!m) return;

#define WFN(ret, name, args) ret (WINAPI *p_##name) args = (ret (WINAPI *) args)(void *)GetProcAddress(m, #name); CHECK(p_##name != NULL, "GetProcAddress(" #name ")")
    WFN(HRESULT, WsCreateHeap, (SIZE_T, SIZE_T, const T_WS_PROP *, ULONG, void **, void *));
    WFN(HRESULT, WsAlloc, (void *, SIZE_T, void **, void *));
    WFN(HRESULT, WsResetHeap, (void *, void *));
    WFN(HRESULT, WsGetHeapProperty, (void *, ULONG, void *, ULONG, void *));
    WFN(void, WsFreeHeap, (void *));
    WFN(HRESULT, WsCreateChannel, (ULONG, ULONG, const T_WS_PROP *, ULONG, const void *, void **, void *));
    WFN(void, WsFreeChannel, (void *));
    WFN(HRESULT, WsCreateReader, (const T_WS_PROP *, ULONG, void **, void *));
    WFN(HRESULT, WsSetInput, (void *, const T_WS_XML_TEXT_ENC *, const T_WS_XML_READER_BUF_IN *, const T_WS_PROP *, ULONG, void *));
    WFN(HRESULT, WsReadNode, (void *, void *));
    WFN(HRESULT, WsGetReaderNode, (void *, const T_WS_XML_NODE **, void *));
    WFN(HRESULT, WsReadStartElement, (void *, void *));
    WFN(HRESULT, WsReadEndElement, (void *, void *));
    WFN(HRESULT, WsReadToStartElement, (void *, const void *, const void *, BOOL *, void *));
    WFN(HRESULT, WsMoveReader, (void *, ULONG, BOOL *, void *));
    WFN(HRESULT, WsSkipNode, (void *, void *));
    WFN(void, WsFreeReader, (void *));
#undef WFN
    if (g_fails) return;

    /* 4a. WsResetHeap retains initial 128B chunk regardless of trimSize, trims >128B chunks above trimSize (Win11 26100, run18/p27_sweep269:113-128) */
    void *heap = NULL;
    CHECK(p_WsCreateHeap(65536, 1, NULL, 0, &heap, NULL) == S_OK && heap != NULL, "WsCreateHeap");
    if (heap) {
        void *mem = NULL;
        CHECK(p_WsAlloc(heap, 64, &mem, NULL) == S_OK && mem != NULL, "WsAlloc");
        CHECK(p_WsResetHeap(heap, NULL) == S_OK, "WsResetHeap");
        SIZE_T actual = 0;
        CHECK(p_WsGetHeapProperty(heap, 3 /* WS_HEAP_PROPERTY_ACTUAL_SIZE */, &actual, sizeof(actual), NULL) == S_OK && actual == 128,
              "WsResetHeap actualSize=%lu (expected 128)", (unsigned long)actual);
        p_WsFreeHeap(heap);
    }
    heap = NULL;
    CHECK(p_WsCreateHeap(65536, 1, NULL, 0, &heap, NULL) == S_OK && heap != NULL, "WsCreateHeap(4096)");
    if (heap) {
        void *mem = NULL;
        CHECK(p_WsAlloc(heap, 4096, &mem, NULL) == S_OK && mem != NULL, "WsAlloc(4096)");
        CHECK(p_WsResetHeap(heap, NULL) == S_OK, "WsResetHeap(4096)");
        SIZE_T actual = 99;
        CHECK(p_WsGetHeapProperty(heap, 3 /* WS_HEAP_PROPERTY_ACTUAL_SIZE */, &actual, sizeof(actual), NULL) == S_OK && actual == 0,
              "WsResetHeap(4096, trim=1) actualSize=%lu (expected 0)", (unsigned long)actual);
        p_WsFreeHeap(heap);
    }

    /* 4b. WsCreateChannel binding/type compatibility & maxBufferedMessageSize == 0 */
    void *ch = NULL;
    ULONG zero_sz = 0;
    T_WS_PROP bad_sz = { 0 /* WS_CHANNEL_PROPERTY_MAX_BUFFERED_MESSAGE_SIZE */, &zero_sz, sizeof(zero_sz) };
    CHECK(p_WsCreateChannel(0x08 /* REQUEST */, 0 /* HTTP */, &bad_sz, 1, NULL, &ch, NULL) == E_INVALIDARG,
          "WsCreateChannel maxBufferedSize=0 -> E_INVALIDARG");
    CHECK(p_WsCreateChannel(0x03 /* DUPLEX */, 0 /* HTTP */, NULL, 0, NULL, &ch, NULL) == E_INVALIDARG,
          "WsCreateChannel DUPLEX+HTTP -> E_INVALIDARG");
    CHECK(p_WsCreateChannel(0x08 /* REQUEST */, 1 /* TCP */, NULL, 0, NULL, &ch, NULL) == E_INVALIDARG,
          "WsCreateChannel REQUEST+TCP -> E_INVALIDARG");
    CHECK(p_WsCreateChannel(0x07 /* DUPLEX_SESSION */, 2 /* UDP */, NULL, 0, NULL, &ch, NULL) == E_INVALIDARG,
          "WsCreateChannel DUPLEX_SESSION+UDP -> E_INVALIDARG");
    CHECK(p_WsCreateChannel(0x08 /* REQUEST */, 0 /* HTTP */, NULL, 0, NULL, &ch, NULL) == S_OK && ch != NULL,
          "WsCreateChannel REQUEST+HTTP -> S_OK");
    if (ch) p_WsFreeChannel(ch);

    /* 4c. WS_XML_READER empty buffer -> WS_E_INVALID_FORMAT at BOF(9), then WS_E_OBJECT_FAULTED */
    void *reader = NULL;
    CHECK(p_WsCreateReader(NULL, 0, &reader, NULL) == S_OK && reader != NULL, "WsCreateReader");
    if (reader) {
        T_WS_XML_TEXT_ENC enc = { 1 /* WS_XML_READER_ENCODING_TYPE_TEXT */, 1 /* UTF8 */ };
        const char dummy[1] = { 0 };
        T_WS_XML_READER_BUF_IN empty_in = { 1 /* WS_XML_READER_INPUT_TYPE_BUFFER */, dummy, 0 };
        CHECK(p_WsSetInput(reader, &enc, &empty_in, NULL, 0, NULL) == S_OK, "WsSetInput(empty)");
        CHECK(p_WsReadNode(reader, NULL) == (HRESULT)0x803D0000u, "WsReadNode(empty) -> WS_E_INVALID_FORMAT");
        const T_WS_XML_NODE *node = NULL;
        CHECK(p_WsGetReaderNode(reader, &node, NULL) == S_OK && node && node->nodeType == 9 /* BOF */,
              "nodeType after empty read=%lu (expected 9)", node ? (unsigned long)node->nodeType : 99ul);
        CHECK(p_WsReadNode(reader, NULL) == (HRESULT)0x803D0001u, "faulted WsReadNode -> WS_E_OBJECT_FAULTED");
        CHECK(p_WsReadStartElement(reader, NULL) == (HRESULT)0x803D0001u, "faulted WsReadStartElement -> WS_E_OBJECT_FAULTED");
        CHECK(p_WsReadEndElement(reader, NULL) == (HRESULT)0x803D0001u, "faulted WsReadEndElement -> WS_E_OBJECT_FAULTED");
        CHECK(p_WsSkipNode(reader, NULL) == (HRESULT)0x803D0001u, "faulted WsSkipNode -> WS_E_OBJECT_FAULTED");
        BOOL found = FALSE;
        CHECK(p_WsReadToStartElement(reader, NULL, NULL, &found, NULL) == (HRESULT)0x803D0001u, "faulted WsReadToStartElement -> WS_E_OBJECT_FAULTED");
        CHECK(p_WsMoveReader(reader, 0, &found, NULL) == (HRESULT)0x803D0001u, "faulted WsMoveReader -> WS_E_OBJECT_FAULTED");

        /* Resetting input clears faulted state */
        const char xml[] = "<a/>";
        T_WS_XML_READER_BUF_IN valid_in = { 1 /* WS_XML_READER_INPUT_TYPE_BUFFER */, xml, (ULONG)(sizeof(xml) - 1) };
        CHECK(p_WsSetInput(reader, &enc, &valid_in, NULL, 0, NULL) == S_OK, "WsSetInput(valid)");
        CHECK(p_WsReadNode(reader, NULL) == S_OK, "WsReadNode after reset");
        CHECK(p_WsGetReaderNode(reader, &node, NULL) == S_OK && node && node->nodeType == 1 /* ELEMENT */,
              "valid element nodeType=%lu", node ? (unsigned long)node->nodeType : 99ul);
        p_WsFreeReader(reader);
    }
}

int main(void)
{
    test_esent();
    test_mscms();
    test_ole_typelib();
    test_webservices();
    if (!g_fails) printf("WAVE_1139 OK\n");
    return g_fails ? 1 : 0;
}
