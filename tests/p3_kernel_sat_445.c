/*
 * Comprehensive functional & export test for Topic 445 (P3-1 Kernel Stubs & Satellite DLLs):
 *   esent, mscms, atl, atlthunk, powrprof, icu, icuuc, icuin,
 *   userenv, version, winsta, vssapi, tbs, virtdisk, cldapi, vdmdbg, srclient, wofutil.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

static HMODULE must_load(const char *dll)
{
    HMODULE h = LoadLibraryA(dll);
    CHECK(h != NULL, "LoadLibraryA(%s) failed (err=%lu)", dll, GetLastError());
    return h;
}

static FARPROC must_proc(HMODULE h, const char *dll, const char *name)
{
    FARPROC p = h ? GetProcAddress(h, name) : NULL;
    CHECK(p != NULL, "GetProcAddress(%s, %s) failed", dll, name);
    return p;
}

/* ================================================================ 1. esent */
typedef struct {
    ULONG cbStruct;
    ULONG columnid;
    ULONG coltyp;
    WORD  wCountry;
    WORD  langid;
    WORD  cp;
    WORD  wCollate;
    ULONG cbMax;
    ULONG grbit;
} TEST_JET_COLUMNDEF;

typedef struct {
    ULONG cbStruct;
    ULONG columnid;
    ULONG coltyp;
    WORD  wCountry;
    WORD  langid;
    WORD  cp;
    WORD  wFiller;
    ULONG cbMax;
    ULONG grbit;
    WCHAR szBaseTableName[256];
    WCHAR szBaseColumnName[256];
} TEST_JET_COLUMNBASE_W;

static void test_esent(void)
{
    HMODULE m = must_load("esent.dll");
    if (!m) return;

    typedef LONG (WINAPI *pJetCreateInstanceW)(ULONG_PTR *, const WCHAR *);
    typedef LONG (WINAPI *pJetSetSystemParameterW)(ULONG_PTR *, ULONG_PTR, ULONG, ULONG_PTR, const WCHAR *);
    typedef LONG (WINAPI *pJetInit)(ULONG_PTR *);
    typedef LONG (WINAPI *pJetTerm)(ULONG_PTR);
    typedef LONG (WINAPI *pJetBeginSessionW)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
    typedef LONG (WINAPI *pJetEndSession)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *pJetCreateDatabaseW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
    typedef LONG (WINAPI *pJetAttachDatabase2W)(ULONG_PTR, const WCHAR *, ULONG, ULONG);
    typedef LONG (WINAPI *pJetDetachDatabaseW)(ULONG_PTR, const WCHAR *);
    typedef LONG (WINAPI *pJetOpenDatabaseW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
    typedef LONG (WINAPI *pJetCloseDatabase)(ULONG_PTR, ULONG, ULONG);
    typedef LONG (WINAPI *pJetCreateTableW)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *pJetAddColumnW)(ULONG_PTR, ULONG_PTR, const WCHAR *, const TEST_JET_COLUMNDEF *, const void *, ULONG, ULONG *);
    typedef LONG (WINAPI *pJetOpenTableW)(ULONG_PTR, ULONG, const WCHAR *, const void *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *pJetCloseTable)(ULONG_PTR, ULONG_PTR);
    typedef LONG (WINAPI *pJetBeginTransaction)(ULONG_PTR);
    typedef LONG (WINAPI *pJetCommitTransaction)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *pJetRollback)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *pJetPrepareUpdate)(ULONG_PTR, ULONG_PTR, ULONG);
    typedef LONG (WINAPI *pJetSetColumn)(ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, const void *);
    typedef LONG (WINAPI *pJetUpdate)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *pJetMove)(ULONG_PTR, ULONG_PTR, LONG, ULONG);
    typedef LONG (WINAPI *pJetRetrieveColumn)(ULONG_PTR, ULONG_PTR, ULONG, void *, ULONG, ULONG *, ULONG, void *);
    typedef LONG (WINAPI *pJetGetTableColumnInfoW)(ULONG_PTR, ULONG_PTR, const WCHAR *, void *, ULONG, ULONG);

    pJetCreateInstanceW fCreateInst = (pJetCreateInstanceW)must_proc(m, "esent", "JetCreateInstanceW");
    pJetSetSystemParameterW fSetParam = (pJetSetSystemParameterW)must_proc(m, "esent", "JetSetSystemParameterW");
    pJetInit fInit = (pJetInit)must_proc(m, "esent", "JetInit");
    pJetTerm fTerm = (pJetTerm)must_proc(m, "esent", "JetTerm");
    pJetBeginSessionW fBeginSes = (pJetBeginSessionW)must_proc(m, "esent", "JetBeginSessionW");
    pJetEndSession fEndSes = (pJetEndSession)must_proc(m, "esent", "JetEndSession");
    pJetCreateDatabaseW fCreateDb = (pJetCreateDatabaseW)must_proc(m, "esent", "JetCreateDatabaseW");
    pJetAttachDatabase2W fAttach2 = (pJetAttachDatabase2W)must_proc(m, "esent", "JetAttachDatabase2W");
    pJetDetachDatabaseW fDetach = (pJetDetachDatabaseW)must_proc(m, "esent", "JetDetachDatabaseW");
    pJetOpenDatabaseW fOpenDb = (pJetOpenDatabaseW)must_proc(m, "esent", "JetOpenDatabaseW");
    pJetCloseDatabase fCloseDb = (pJetCloseDatabase)must_proc(m, "esent", "JetCloseDatabase");
    pJetCreateTableW fCreateTbl = (pJetCreateTableW)must_proc(m, "esent", "JetCreateTableW");
    pJetAddColumnW fAddCol = (pJetAddColumnW)must_proc(m, "esent", "JetAddColumnW");
    pJetOpenTableW fOpenTbl = (pJetOpenTableW)must_proc(m, "esent", "JetOpenTableW");
    pJetCloseTable fCloseTbl = (pJetCloseTable)must_proc(m, "esent", "JetCloseTable");
    pJetBeginTransaction fBeginTx = (pJetBeginTransaction)must_proc(m, "esent", "JetBeginTransaction");
    pJetCommitTransaction fCommitTx = (pJetCommitTransaction)must_proc(m, "esent", "JetCommitTransaction");
    pJetRollback fRollback = (pJetRollback)must_proc(m, "esent", "JetRollback");
    pJetPrepareUpdate fPrep = (pJetPrepareUpdate)must_proc(m, "esent", "JetPrepareUpdate");
    pJetSetColumn fSetCol = (pJetSetColumn)must_proc(m, "esent", "JetSetColumn");
    pJetUpdate fUpdate = (pJetUpdate)must_proc(m, "esent", "JetUpdate");
    pJetMove fMove = (pJetMove)must_proc(m, "esent", "JetMove");
    pJetRetrieveColumn fRetCol = (pJetRetrieveColumn)must_proc(m, "esent", "JetRetrieveColumn");
    pJetGetTableColumnInfoW fColInfo = (pJetGetTableColumnInfoW)must_proc(m, "esent", "JetGetTableColumnInfoW");

    WCHAR tmpdir[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(dbpath, L"%sp3_445_test.edb", tmpdir);
    DeleteFileW(dbpath);

    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    ULONG dbid = 0, col_id = 0, col_name = 0;
    CHECK(fCreateInst(&inst, L"TestInst445") == 0 && inst != 0, "JetCreateInstanceW");
    CHECK(fSetParam(&inst, 0, 64 /* DatabasePageSize */, 4096, NULL) == 0, "JetSetSystemParameterW");
    CHECK(fInit(&inst) == 0, "JetInit");
    CHECK(fBeginSes(inst, &ses, NULL, NULL) == 0 && ses != 0, "JetBeginSessionW");
    CHECK(fCreateDb(ses, dbpath, NULL, &dbid, 0x200) == 0 && dbid != 0, "JetCreateDatabaseW");
    CHECK(fCreateTbl(ses, dbid, L"Users", 1, 80, &tbl) == 0 && tbl != 0, "JetCreateTableW");

    TEST_JET_COLUMNDEF cd = { sizeof(cd), 0, 4 /* Long */, 1, 0x0409, 1200, 0, 4, 0 };
    CHECK(fAddCol(ses, tbl, L"Id", &cd, NULL, 0, &col_id) == 0 && col_id > 0, "JetAddColumnW Id");
    cd.coltyp = 10 /* Text */; cd.cbMax = 64;
    CHECK(fAddCol(ses, tbl, L"Name", &cd, NULL, 0, &col_name) == 0 && col_name > col_id, "JetAddColumnW Name");

    /* Insert committed row */
    CHECK(fBeginTx(ses) == 0, "JetBeginTransaction");
    CHECK(fPrep(ses, tbl, 0 /* Insert */) == 0, "JetPrepareUpdate");
    DWORD val_id = 42;
    CHECK(fSetCol(ses, tbl, col_id, &val_id, sizeof(val_id), 0, NULL) == 0, "JetSetColumn Id");
    CHECK(fSetCol(ses, tbl, col_name, "Alice", 5, 0, NULL) == 0, "JetSetColumn Name");
    CHECK(fUpdate(ses, tbl, NULL, 0, NULL) == 0, "JetUpdate");
    CHECK(fCommitTx(ses, 0) == 0, "JetCommitTransaction");

    /* Insert rolled-back row */
    CHECK(fBeginTx(ses) == 0, "JetBeginTransaction 2");
    CHECK(fPrep(ses, tbl, 0) == 0, "JetPrepareUpdate 2");
    DWORD val_id2 = 99;
    CHECK(fSetCol(ses, tbl, col_id, &val_id2, sizeof(val_id2), 0, NULL) == 0, "JetSetColumn Id 2");
    CHECK(fUpdate(ses, tbl, NULL, 0, NULL) == 0, "JetUpdate 2");
    CHECK(fRollback(ses, 0) == 0, "JetRollback");

    CHECK(fCloseTbl(ses, tbl) == 0, "JetCloseTable");
    CHECK(fCloseDb(ses, dbid, 0) == 0, "JetCloseDatabase");
    CHECK(fDetach(ses, dbpath) == 0, "JetDetachDatabaseW");
    CHECK(fEndSes(ses, 0) == 0, "JetEndSession");
    CHECK(fTerm(inst) == 0, "JetTerm");

    /* Re-open from disk and verify persisted row + schema + rollback */
    inst = 0; ses = 0; dbid = 0; tbl = 0;
    CHECK(fCreateInst(&inst, L"TestInst445Reload") == 0, "JetCreateInstanceW reload");
    CHECK(fInit(&inst) == 0, "JetInit reload");
    CHECK(fBeginSes(inst, &ses, NULL, NULL) == 0, "JetBeginSessionW reload");
    CHECK(fAttach2(ses, dbpath, 0, 0) == 0, "JetAttachDatabase2W reload");
    CHECK(fOpenDb(ses, dbpath, NULL, &dbid, 0) == 0, "JetOpenDatabaseW reload");
    CHECK(fOpenTbl(ses, dbid, L"Users", NULL, 0, 0, &tbl) == 0, "JetOpenTableW reload");

    TEST_JET_COLUMNDEF out_cd = {0};
    CHECK(fColInfo(ses, tbl, L"Name", &out_cd, sizeof(out_cd), 0) == 0, "JetGetTableColumnInfoW");
    CHECK(out_cd.columnid == col_name && out_cd.coltyp == 10, "column metadata matches");

    TEST_JET_COLUMNBASE_W cbase = {0};
    CHECK(fColInfo(ses, tbl, L"Id", &cbase, sizeof(cbase), 4) == 0, "JetGetTableColumnInfoW base");
    CHECK(wcscmp(cbase.szBaseTableName, L"Users") == 0, "base table name");

    CHECK(fMove(ses, tbl, (LONG)0x80000000u /* JET_MoveFirst */, 0) == 0, "JetMove first");
    DWORD got_id = 0; ULONG actual = 0;
    char got_name[32] = {0};
    CHECK(fRetCol(ses, tbl, col_id, &got_id, sizeof(got_id), &actual, 0, NULL) == 0 && got_id == 42 && actual == 4, "JetRetrieveColumn Id");
    CHECK(fRetCol(ses, tbl, col_name, got_name, sizeof(got_name), &actual, 0, NULL) == 0 && actual == 5 && memcmp(got_name, "Alice", 5) == 0, "JetRetrieveColumn Name");
    CHECK(fMove(ses, tbl, 1 /* Next */, 0) == -1603 /* JET_errNoCurrentRecord */, "rolled-back row absent");

    /* H2: verify 32-bit overflow / >64 MiB cap in JetSetColumn (JET_bitSetOverwriteLV) is rejected safely */
    {
        struct { ULONG cbStruct; ULONG ibLongValue; ULONG itagSequence; } setinfo;
        setinfo.cbStruct = sizeof(setinfo);
        setinfo.ibLongValue = 0xFFFFFFF0u;
        setinfo.itagSequence = 1;
        CHECK(fPrep(ses, tbl, 0) == 0, "JetPrepareUpdate H2");
        CHECK(fSetCol(ses, tbl, col_name, "X", 1, 0x4 /* JET_bitSetOverwriteLV */, &setinfo) == -1047 /* JET_errInvalidBufferSize */,
              "JetSetColumn overflow rejected");
        CHECK(fPrep(ses, tbl, 3 /* JET_prepCancel */) == 0, "JetPrepareUpdate cancel H2");
    }

    CHECK(fCloseTbl(ses, tbl) == 0, "JetCloseTable reload");
    CHECK(fTerm(inst) == 0, "JetTerm reload");
    DeleteFileW(dbpath);

    /* L2: legacy JetInit(NULL) -> JetBeginSessionW(0) -> JetTerm(0) */
    {
        ULONG_PTR ses0 = 0;
        CHECK(fInit(NULL) == 0, "JetInit(NULL)");
        CHECK(fBeginSes(0, &ses0, NULL, NULL) == 0 && ses0 != 0, "JetBeginSessionW(0)");
        CHECK(fEndSes(ses0, 0) == 0, "JetEndSession(0)");
        CHECK(fTerm(0) == 0, "JetTerm(0)");
    }
}

/* ================================================================ 2. mscms */
typedef struct { DWORD dwType; void *pProfileData; DWORD cbDataSize; } TEST_PROFILE;
typedef struct {
    DWORD phSize, phCMMType, phVersion, phClass, phDataColorSpace, phConnectionSpace;
    DWORD phDateTime[3], phSignature, phPlatform, phProfileFlags, phManufacturer, phModel;
    DWORD phAttributes[2], phRenderingIntent;
    CIEXYZ phIlluminant;
    DWORD phCreator;
    BYTE phReserved[44];
} TEST_PROFILEHEADER;
typedef union {
    struct { WORD gray; } gray;
    struct { WORD red, green, blue; } rgb;
    struct { DWORD r1; void *r2; } pad;
} TEST_COLOR;
typedef struct {
    DWORD dwSize, dwVersion, dwFields;
    const WCHAR *pDeviceName;
    DWORD dwMediaType, dwDitheringMode, dwResolution[2];
    DWORD dwCMMType, dwClass, dwDataColorSpace, dwConnectionSpace;
    DWORD dwSignature, dwPlatform, dwProfileFlags, dwManufacturer, dwModel;
    DWORD dwAttributes[2], dwRenderingIntent, dwCreator, dwDeviceClass;
} TEST_ENUMTYPEW;

static void test_mscms(void)
{
    HMODULE m = must_load("mscms.dll");
    if (!m) return;

    static const char *const exports[] = {
        "OpenColorProfileW", "OpenColorProfileA", "CloseColorProfile", "GetColorProfileFromHandle",
        "IsColorProfileValid", "GetColorProfileHeader", "SetColorProfileHeader",
        "GetCountColorProfileElements", "GetColorProfileElementTag", "IsColorProfileTagPresent",
        "GetColorProfileElement", "SetColorProfileElement", "SetColorProfileElementReference",
        "SetColorProfileElementSize", "GetStandardColorSpaceProfileW", "GetStandardColorSpaceProfileA",
        "SetStandardColorSpaceProfileW", "SetStandardColorSpaceProfileA",
        "GetColorDirectoryW", "GetColorDirectoryA", "InstallColorProfileW", "InstallColorProfileA",
        "UninstallColorProfileW", "UninstallColorProfileA",
        "AssociateColorProfileWithDeviceW", "AssociateColorProfileWithDeviceA",
        "DisassociateColorProfileFromDeviceW", "DisassociateColorProfileFromDeviceA",
        "EnumColorProfilesW", "EnumColorProfilesA",
        "WcsGetUsePerUserProfiles", "WcsGetDefaultColorProfileSize", "WcsGetDefaultColorProfile",
        "WcsEnumColorProfilesSize", "WcsGetDefaultRenderingIntent", "WcsGetCalibrationManagementState",
        "WcsOpenColorProfileW", "WcsOpenColorProfileA", "WcsCreateIccProfile",
        "CreateProfileFromLogColorSpaceW", "CreateProfileFromLogColorSpaceA", "CreateDeviceLinkProfile",
        "CreateColorTransformW", "CreateColorTransformA", "CreateMultiProfileTransform",
        "DeleteColorTransform", "TranslateColors", "TranslateBitmapBits",
        "CheckColors", "CheckBitmapBits",
        "GetCMMInfo", "RegisterCMMW", "RegisterCMMA", "UnregisterCMMW", "UnregisterCMMA", "SelectCMM",
        "GetNamedProfileInfo", "ConvertColorNameToIndex", "ConvertIndexToColorName",
        "GetPS2ColorRenderingDictionary", "GetPS2ColorRenderingIntent", "GetPS2ColorSpaceArray",
        "GenerateCopyFilePaths", "SpoolerCopyFileEvent"
    };
    for (size_t i = 0; i < sizeof(exports) / sizeof(exports[0]); i++)
        must_proc(m, "mscms", exports[i]);

    typedef BOOL (WINAPI *pGetDirA)(LPCSTR, LPSTR, DWORD *);
    typedef BOOL (WINAPI *pGetStdA)(LPCSTR, DWORD, LPSTR, DWORD *);
    typedef HANDLE (WINAPI *pOpenW)(const TEST_PROFILE *, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *pClose)(HANDLE);
    typedef BOOL (WINAPI *pGetHdr)(HANDLE, TEST_PROFILEHEADER *);
    typedef BOOL (WINAPI *pGetCnt)(HANDLE, DWORD *);
    typedef BOOL (WINAPI *pGetTag)(HANDLE, DWORD, DWORD *);
    typedef BOOL (WINAPI *pTagPres)(HANDLE, DWORD, BOOL *);
    typedef BOOL (WINAPI *pSetEl)(HANDLE, DWORD, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *pGetEl)(HANDLE, DWORD, DWORD, DWORD *, void *, BOOL *);
    typedef HANDLE (WINAPI *pCreateXformW)(LPLOGCOLORSPACEW, HANDLE, HANDLE, DWORD);
    typedef HANDLE (WINAPI *pCreateMulti)(HANDLE *, DWORD, DWORD *, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *pDelXform)(HANDLE);
    typedef BOOL (WINAPI *pTransColors)(HANDLE, TEST_COLOR *, DWORD, DWORD, TEST_COLOR *, DWORD);
    typedef BOOL (WINAPI *pTransBits)(HANDLE, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD, DWORD, void *, LPARAM);
    typedef BOOL (WINAPI *pCheckColors)(HANDLE, TEST_COLOR *, DWORD, DWORD, BYTE *);
    typedef DWORD (WINAPI *pGetCMM)(HANDLE, DWORD);
    typedef BOOL (WINAPI *pAssocW)(LPCWSTR, LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *pDisassocW)(LPCWSTR, LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *pEnumW)(LPCWSTR, TEST_ENUMTYPEW *, BYTE *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *pCreateFromLcsW)(LPLOGCOLORSPACEW, BYTE **);

    char dir[MAX_PATH] = {0}; DWORD sz = sizeof(dir);
    CHECK(((pGetDirA)GetProcAddress(m, "GetColorDirectoryA"))(NULL, dir, &sz) && strlen(dir) > 5, "GetColorDirectoryA");
    char stdp[MAX_PATH] = {0}; sz = sizeof(stdp);
    CHECK(((pGetStdA)GetProcAddress(m, "GetStandardColorSpaceProfileA"))(NULL, 0x73524742, stdp, &sz) && strstr(stdp, "sRGB"), "GetStandardColorSpaceProfileA");

    /* Create ICC profile from LOGCOLORSPACEW, open in memory RW, edit tag, run transform */
    LOGCOLORSPACEW lcs;
    memset(&lcs, 0, sizeof(lcs));
    lcs.lcsSignature = 0x50534F43;
    lcs.lcsVersion = 0x400;
    lcs.lcsSize = sizeof(lcs);
    lcs.lcsCSType = LCS_CALIBRATED_RGB;
    lcs.lcsEndpoints.ciexyzRed.ciexyzX = 0x28F5C28F;
    lcs.lcsEndpoints.ciexyzRed.ciexyzY = 0x1547AE14;
    lcs.lcsEndpoints.ciexyzRed.ciexyzZ = 0x01EB851F;
    lcs.lcsEndpoints.ciexyzGreen.ciexyzX = 0x13333333;
    lcs.lcsEndpoints.ciexyzGreen.ciexyzY = 0x26666666;
    lcs.lcsEndpoints.ciexyzGreen.ciexyzZ = 0x06666666;
    lcs.lcsEndpoints.ciexyzBlue.ciexyzX = 0x0999999A;
    lcs.lcsEndpoints.ciexyzBlue.ciexyzY = 0x03D70A3D;
    lcs.lcsEndpoints.ciexyzBlue.ciexyzZ = 0x328F5C29;
    lcs.lcsGammaRed = 0x00023333;
    lcs.lcsGammaGreen = 0x00023333;
    lcs.lcsGammaBlue = 0x00023333;
    BYTE *icc_mem = NULL;
    CHECK(((pCreateFromLcsW)GetProcAddress(m, "CreateProfileFromLogColorSpaceW"))(&lcs, &icc_mem) && icc_mem != NULL, "CreateProfileFromLogColorSpaceW");
    DWORD icc_sz = (DWORD)GlobalSize(icc_mem);
    TEST_PROFILE pr = { 2 /* PROFILE_MEMBUFFER */, icc_mem, icc_sz };
    HANDLE hp = ((pOpenW)GetProcAddress(m, "OpenColorProfileW"))(&pr, 2 /* PROFILE_READWRITE */, 0, 3);
    CHECK(hp != NULL, "OpenColorProfileW mem");
    TEST_PROFILEHEADER hdr = {0};
    CHECK(((pGetHdr)GetProcAddress(m, "GetColorProfileHeader"))(hp, &hdr) && hdr.phSignature == 0x61637370u, "GetColorProfileHeader acsp");
    DWORD cnt = 0;
    CHECK(((pGetCnt)GetProcAddress(m, "GetCountColorProfileElements"))(hp, &cnt) && cnt >= 9, "GetCountColorProfileElements");
    DWORD tag1 = 0;
    CHECK(((pGetTag)GetProcAddress(m, "GetColorProfileElementTag"))(hp, 1, &tag1) && tag1 != 0, "GetColorProfileElementTag");
    BOOL pres = FALSE;
    CHECK(((pTagPres)GetProcAddress(m, "IsColorProfileTagPresent"))(hp, 0x7258595Au /* rXYZ */, &pres) && pres, "IsColorProfileTagPresent rXYZ");

    char custom_data[8] = "TITANIA";
    DWORD csz = 8;
    CHECK(((pSetEl)GetProcAddress(m, "SetColorProfileElement"))(hp, 0x74657374u /* test */, 0, &csz, custom_data), "SetColorProfileElement");
    char read_back[16] = {0}; DWORD rsz = sizeof(read_back); BOOL is_ref = TRUE;
    CHECK(((pGetEl)GetProcAddress(m, "GetColorProfileElement"))(hp, 0x74657374u, 0, &rsz, read_back, &is_ref) && rsz == 8 && memcmp(read_back, "TITANIA", 8) == 0, "GetColorProfileElement custom");

    /* Color transform & translation */
    HANDLE hx = ((pCreateXformW)GetProcAddress(m, "CreateColorTransformW"))(&lcs, hp, NULL, 0);
    CHECK(hx != NULL, "CreateColorTransformW");
    CHECK(((pGetCMM)GetProcAddress(m, "GetCMMInfo"))(hx, 1) == 0x57696E20u, "GetCMMInfo Win");

    TEST_COLOR cin[2], cout[2];
    memset(cin, 0, sizeof(cin)); memset(cout, 0, sizeof(cout));
    cin[0].rgb.red = 65535; cin[0].rgb.green = 32768; cin[0].rgb.blue = 0;
    cin[1].rgb.red = 0;     cin[1].rgb.green = 65535; cin[1].rgb.blue = 65535;
    CHECK(((pTransColors)GetProcAddress(m, "TranslateColors"))(hx, cin, 2, 2 /* COLOR_RGB */, cout, 2), "TranslateColors");
    CHECK(cout[0].rgb.red > 60000 && cout[0].rgb.blue < 5000, "TranslateColors RGB roundtrip");
    BYTE gamut[2] = { 99, 99 };
    CHECK(((pCheckColors)GetProcAddress(m, "CheckColors"))(hx, cin, 2, 2, gamut) && gamut[0] == 0 && gamut[1] == 0, "CheckColors in-gamut");

    BYTE src_px[6] = { 10, 128, 250, 200, 50, 20 }, dst_px[8];
    memset(dst_px, 0xAA, sizeof(dst_px));
    CHECK(((pTransBits)GetProcAddress(m, "TranslateBitmapBits"))(hx, src_px, 2 /* BM_RGBTRIPLETS */, 2, 1, 6, dst_px, 8 /* BM_xRGBQUADS */, 8, NULL, 0), "TranslateBitmapBits");
    /* Win11 26100 (mscms:profile): BM_xRGBQUADS zeros the unused 4th padding byte (x=0, not alpha=255) */
    CHECK(dst_px[2] > 230 && dst_px[3] == 0 && dst_px[7] == 0, "TranslateBitmapBits output pixel");
    CHECK(((pDelXform)GetProcAddress(m, "DeleteColorTransform"))(hx), "DeleteColorTransform");

    HANDLE profs[2] = { hp, hp }; DWORD intents[1] = { 0 };
    HANDLE hm = ((pCreateMulti)GetProcAddress(m, "CreateMultiProfileTransform"))(profs, 2, intents, 1, 0, 0);
    CHECK(hm != NULL && ((pDelXform)GetProcAddress(m, "DeleteColorTransform"))(hm), "CreateMultiProfileTransform");

    /* Device association & enum */
    CHECK(((pAssocW)GetProcAddress(m, "AssociateColorProfileWithDeviceW"))(NULL, L"sRGB Color Space Profile.icm", L"TEST_DISPLAY_445"), "AssociateColorProfileWithDeviceW");
    TEST_ENUMTYPEW et; memset(&et, 0, sizeof(et));
    et.dwSize = sizeof(et); et.dwVersion = 0x300; et.dwFields = 1 /* ET_DEVICENAME */; et.pDeviceName = L"TEST_DISPLAY_445";
    BYTE ebuf[512] = {0}; DWORD esz = sizeof(ebuf), ecnt = 0;
    CHECK(((pEnumW)GetProcAddress(m, "EnumColorProfilesW"))(NULL, &et, ebuf, &esz, &ecnt) && ecnt == 1, "EnumColorProfilesW associated");
    CHECK(((pDisassocW)GetProcAddress(m, "DisassociateColorProfileFromDeviceW"))(NULL, L"sRGB Color Space Profile.icm", L"TEST_DISPLAY_445"), "DisassociateColorProfileFromDeviceW");

    /* H1 & H6 & M8 regressions: overflow rejections, forged handle rejections, GenerateCopyFilePaths buffer check */
    {
        DWORD bad_sz = 0x20;
        CHECK(!((pSetEl)GetProcAddress(m, "SetColorProfileElement"))(hp, 0x74657374u, 0xFFFFFFF0u, &bad_sz, custom_data),
              "SetColorProfileElement rejects 32-bit offset+size overflow");

        typedef BOOL (WINAPI *pCheckBits)(HANDLE, void *, DWORD, DWORD, DWORD, DWORD, BYTE *, void *, LPARAM);
        HANDLE hx2 = ((pCreateXformW)GetProcAddress(m, "CreateColorTransformW"))(&lcs, hp, NULL, 0);
        if (hx2) {
            BYTE res_g[4] = {0};
            CHECK(!((pCheckBits)GetProcAddress(m, "CheckBitmapBits"))(hx2, src_px, 2 /* BM_RGBTRIPLETS */, 2, 1, 1 /* stride < 6 */, res_g, NULL, 0),
                  "CheckBitmapBits rejects stride < width*bpp");
            ((pDelXform)GetProcAddress(m, "DeleteColorTransform"))(hx2);
        }

        /* Forged profile / transform handles with matching magic must be rejected (not deleted!) */
        DWORD forged_prof[16] = { 0x434D5350u /* PROFILE_MAGIC */ };
        DWORD forged_xform[16] = { 0x434D5354u /* TRANSFORM_MAGIC */ };
        CHECK(!((pClose)GetProcAddress(m, "CloseColorProfile"))((HANDLE)forged_prof), "CloseColorProfile rejects forged handle");
        CHECK(!((pDelXform)GetProcAddress(m, "DeleteColorTransform"))((HANDLE)forged_xform), "DeleteColorTransform rejects forged handle");

        typedef DWORD (WINAPI *pGenPaths)(LPCWSTR, LPCWSTR, BYTE *, DWORD, LPWSTR, DWORD *, LPWSTR, DWORD *, DWORD);
        WCHAR sdir[4] = {0}, tdir[4] = {0};
        DWORD slen = 4, tlen = 4;
        CHECK(((pGenPaths)GetProcAddress(m, "GenerateCopyFilePaths"))(NULL, NULL, NULL, 0, sdir, &slen, tdir, &tlen, 0) == ERROR_INSUFFICIENT_BUFFER && slen > 4,
              "GenerateCopyFilePaths returns ERROR_INSUFFICIENT_BUFFER on small buffer");
    }

    CHECK(((pClose)GetProcAddress(m, "CloseColorProfile"))(hp), "CloseColorProfile");
    GlobalFree(icc_mem);
}

/* ================================================================ 3. atl & atlthunk */
static uintptr_t g_thunk_got_this = 0;
static UINT g_thunk_got_msg = 0;
static LRESULT WINAPI test_thunk_target(HWND this_as_hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    g_thunk_got_this = (uintptr_t)this_as_hwnd;
    g_thunk_got_msg = msg;
    return (LRESULT)(wp + lp + 7);
}

static int g_term_called = 0;
static void WINAPI test_atl_term_cb(DWORD_PTR dw)
{
    if (dw == 0x1234) g_term_called++;
}

/* Mock IOleObject control to test C3 (real IOleClientSite vtable) and H3 (Release calls AtlAxGetHost without deadlock) */
typedef HRESULT (WINAPI *pAtlAxGetHostFn)(HWND, IUnknown **);
static pAtlAxGetHostFn g_ax_get_host_fn = NULL;
static HWND g_mock_ole_hwnd = NULL;
static int g_mock_ole_site_ok = 0;
static int g_mock_ole_release_reentered = 0;

typedef struct MockOleObj MockOleObj;
typedef struct MockOleVtbl {
    HRESULT (WINAPI *QueryInterface)(MockOleObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockOleObj *);
    ULONG   (WINAPI *Release)(MockOleObj *);
    HRESULT (WINAPI *SetClientSite)(MockOleObj *, IOleClientSite *);
    HRESULT (WINAPI *GetClientSite)(MockOleObj *, IOleClientSite **);
    HRESULT (WINAPI *SetHostNames)(MockOleObj *, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *Close)(MockOleObj *, DWORD);
} MockOleVtbl;

struct MockOleObj {
    const MockOleVtbl *lpVtbl;
    LONG ref;
    IOleClientSite *site;
};

static HRESULT WINAPI mock_ole_qi(MockOleObj *self, REFIID riid, void **ppv)
{
    static const GUID iid_unk = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID iid_ole = { 0x00000112, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    if (memcmp(riid, &iid_unk, sizeof(GUID)) == 0 || memcmp(riid, &iid_ole, sizeof(GUID)) == 0) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_ole_addref(MockOleObj *self) { return (ULONG)InterlockedIncrement(&self->ref); }
static ULONG WINAPI mock_ole_release(MockOleObj *self)
{
    ULONG r = (ULONG)InterlockedDecrement(&self->ref);
    if (g_ax_get_host_fn && g_mock_ole_hwnd) {
        IUnknown *h = NULL;
        /* If g_ax_lock were still held during Release(), this would deadlock immediately! */
        if (g_ax_get_host_fn(g_mock_ole_hwnd, &h) == S_OK && h) {
            h->lpVtbl->Release(h);
        }
        g_mock_ole_release_reentered++;
    }
    if (r == 0 && self->site) {
        self->site->lpVtbl->Release(self->site);
        self->site = NULL;
    }
    return r;
}
static HRESULT WINAPI mock_ole_set_site(MockOleObj *self, IOleClientSite *pSite)
{
    if (self->site) {
        self->site->lpVtbl->Release(self->site);
        self->site = NULL;
    }
    if (pSite) {
        pSite->lpVtbl->AddRef(pSite);
        self->site = pSite;
        /* Exercise IOleClientSite vtable slots 3 (SaveObject) and 5 (GetContainer) */
        HRESULT hr1 = pSite->lpVtbl->SaveObject(pSite);
        IOleContainer *cont = (IOleContainer *)(uintptr_t)0x1;
        HRESULT hr2 = pSite->lpVtbl->GetContainer(pSite, &cont);
        if (hr1 == S_OK && hr2 == E_NOINTERFACE && cont == NULL)
            g_mock_ole_site_ok = 1;
    }
    return S_OK;
}
static HRESULT WINAPI mock_ole_get_site(MockOleObj *self, IOleClientSite **ppSite)
{
    *ppSite = self->site;
    if (self->site) self->site->lpVtbl->AddRef(self->site);
    return S_OK;
}
static HRESULT WINAPI mock_ole_set_host_names(MockOleObj *self, LPCOLESTR a, LPCOLESTR b)
{ (void)self; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI mock_ole_close(MockOleObj *self, DWORD opt)
{ (void)self; (void)opt; return S_OK; }

static const MockOleVtbl g_mock_ole_vtbl = {
    mock_ole_qi, mock_ole_addref, mock_ole_release,
    mock_ole_set_site, mock_ole_get_site, mock_ole_set_host_names, mock_ole_close
};

static void test_atl_and_thunk(void)
{
    /* atlthunk: allocate, init, execute thunk WNDPROC, free */
    HMODULE mt = must_load("atlthunk.dll");
    if (mt) {
        typedef void *(WINAPI *pAlloc)(void);
        typedef void (WINAPI *pInit)(void *, void *, SIZE_T);
        typedef WNDPROC (WINAPI *pCode)(void *);
        typedef void (WINAPI *pFree)(void *);
        pAlloc fAlloc = (pAlloc)must_proc(mt, "atlthunk", "AtlThunk_AllocateData");
        pInit  fInit  = (pInit)must_proc(mt, "atlthunk", "AtlThunk_InitData");
        pCode  fCode  = (pCode)must_proc(mt, "atlthunk", "AtlThunk_DataToCode");
        pFree  fFree  = (pFree)must_proc(mt, "atlthunk", "AtlThunk_FreeData");

        void *td = fAlloc();
        CHECK(td != NULL, "AtlThunk_AllocateData");
        SIZE_T fake_this = (SIZE_T)0x13572468u;
        fInit(td, (void *)test_thunk_target, fake_this);
        WNDPROC proc = fCode(td);
        CHECK(proc != NULL, "AtlThunk_DataToCode");
        LRESULT r = proc((HWND)(uintptr_t)0x9999, 0x0401, 10, 25);
        CHECK(r == 42, "AtlThunk executed result=%ld", (long)r);
        CHECK(g_thunk_got_this == (uintptr_t)fake_this && g_thunk_got_msg == 0x0401, "AtlThunk substituted first param");
        fFree(td);
    }

    /* atl.dll: verify all 45 REAL-Wine exports + Registrar COM + helpers */
    HMODULE ma = must_load("atl.dll");
    if (!ma) return;
    static const char *const atl_exports[] = {
        "AtlAdvise", "AtlUnadvise", "AtlFreeMarshalStream", "AtlMarshalPtrInProc", "AtlUnmarshalPtr",
        "AtlModuleGetClassObject", "AtlModuleInit", "AtlModuleRegisterClassObjects",
        "AtlModuleRegisterServer", "AtlModuleRegisterTypeLib", "AtlModuleRevokeClassObjects",
        "AtlModuleTerm", "AtlModuleUnregisterServer", "AtlModuleUnregisterServerEx",
        "AtlModuleUpdateRegistryFromResourceD", "AtlModuleAddTermFunc", "AtlModuleLoadTypeLib",
        "AtlModuleAddCreateWndData", "AtlModuleExtractCreateWndData",
        "AtlModuleRegisterWndClassInfoW", "AtlModuleRegisterWndClassInfoA",
        "AtlWaitWithMessageLoop", "AtlCreateTargetDC", "AtlHiMetricToPixel", "AtlPixelToHiMetric",
        "AtlComPtrAssign", "AtlComQIPtrAssign", "AtlInternalQueryInterface",
        "AtlGetVersion", "AtlRegisterClassCategoriesHelper", "AtlGetObjectSourceInterface",
        "AtlIPersistStreamInit_Load", "AtlIPersistStreamInit_Save",
        "AtlIPersistPropertyBag_Load", "AtlIPersistPropertyBag_Save",
        "AtlAxWinInit", "AtlAxAttachControl", "AtlAxCreateControl", "AtlAxCreateControlEx",
        "AtlAxGetControl", "AtlAxGetHost",
        "AtlAxCreateDialogW", "AtlAxCreateDialogA", "AtlAxDialogBoxW", "AtlAxDialogBoxA",
        "DllCanUnloadNow", "DllGetClassObject"
    };
    for (size_t i = 0; i < sizeof(atl_exports) / sizeof(atl_exports[0]); i++)
        must_proc(ma, "atl", atl_exports[i]);

    typedef DWORD (WINAPI *pVer)(void *);
    typedef void (WINAPI *pHM)(const SIZEL *, SIZEL *);
    typedef BOOL (WINAPI *pAxInit)(void);
#ifdef _WIN64
    CHECK(((pVer)GetProcAddress(ma, "AtlGetVersion"))(NULL) == 0x0301u, "AtlGetVersion");
#else
    CHECK(((pVer)GetProcAddress(ma, "AtlGetVersion"))(NULL) == 0x0300u, "AtlGetVersion");
#endif
    SIZEL px = { 96, 96 }, hm = {0}, px2 = {0};
    ((pHM)GetProcAddress(ma, "AtlPixelToHiMetric"))(&px, &hm);
    ((pHM)GetProcAddress(ma, "AtlHiMetricToPixel"))(&hm, &px2);
    CHECK(hm.cx > 2000 && px2.cx == 96 && px2.cy == 96, "AtlPixelToHiMetric/HiMetricToPixel roundtrip");
    CHECK(((pAxInit)GetProcAddress(ma, "AtlAxWinInit"))(), "AtlAxWinInit");

    /* Test ATL Registrar COM class via CoCreateInstance */
    CoInitialize(NULL);
    static const GUID CLSID_Reg = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
    static const GUID IID_IReg  = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
    typedef struct IRegVtbl {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        HRESULT (WINAPI *AddReplacement)(void *, LPCOLESTR, LPCOLESTR);
        HRESULT (WINAPI *ClearReplacements)(void *);
        HRESULT (WINAPI *ResourceRegisterSz)(void *, LPCOLESTR, LPCOLESTR, LPCOLESTR);
        HRESULT (WINAPI *ResourceUnregisterSz)(void *, LPCOLESTR, LPCOLESTR, LPCOLESTR);
        HRESULT (WINAPI *FileRegister)(void *, LPCOLESTR);
        HRESULT (WINAPI *FileUnregister)(void *, LPCOLESTR);
        HRESULT (WINAPI *StringRegister)(void *, LPCOLESTR);
        HRESULT (WINAPI *StringUnregister)(void *, LPCOLESTR);
    } IRegVtbl;
    typedef struct { IRegVtbl *lpVtbl; } IRegObj;

    IRegObj *reg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_Reg, NULL, CLSCTX_INPROC_SERVER, &IID_IReg, (void **)&reg);
    CHECK(hr == S_OK && reg != NULL, "CoCreateInstance(CLSID_Registrar) hr=0x%lx", (unsigned long)hr);
    if (reg) {
        CHECK(reg->lpVtbl->AddReplacement(reg, L"VAL", L"Hello445") == S_OK, "IRegistrar::AddReplacement");
        const WCHAR *rgs = L"HKCU { NoRemove Software { ForceRemove TitaniaTest445 { val Greeting = s '%VAL%' } } }";
        CHECK(reg->lpVtbl->StringRegister(reg, rgs) == S_OK, "IRegistrar::StringRegister");
        HKEY hk = NULL;
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest445", 0, KEY_READ, &hk) == 0, "RGS created registry key");
        if (hk) {
            WCHAR val[64] = {0}; DWORD sz = sizeof(val);
            CHECK(RegQueryValueExW(hk, L"Greeting", NULL, NULL, (BYTE *)val, &sz) == 0 && wcscmp(val, L"Hello445") == 0, "RGS wrote replaced value");
            RegCloseKey(hk);
        }
        CHECK(reg->lpVtbl->StringUnregister(reg, rgs) == S_OK, "IRegistrar::StringUnregister");

        /* M6: unterminated RGS quote and excessive nesting depth must fail cleanly */
        CHECK(FAILED(reg->lpVtbl->StringRegister(reg, L"HKCU { 'unterminated")), "RGS unterminated quote rejected");
        WCHAR deep[512];
        WCHAR *dp = deep;
        dp += wsprintfW(dp, L"HKCU ");
        for (int i = 0; i < 72; i++) dp += wsprintfW(dp, L"{ A ");
        for (int i = 0; i < 72; i++) *dp++ = L'}';
        *dp = 0;
        CHECK(FAILED(reg->lpVtbl->StringRegister(reg, deep)), "RGS nesting >64 rejected");
        reg->lpVtbl->Release(reg);
    }

    /* C3 & H3: AtlAxAttachControl gives a valid IOleClientSite vtable and does not deadlock on Release */
    {
        typedef HRESULT (WINAPI *pAxAttach)(IUnknown *, HWND, IUnknown **);
        pAxAttach fAttach = (pAxAttach)GetProcAddress(ma, "AtlAxAttachControl");
        g_ax_get_host_fn = (pAtlAxGetHostFn)GetProcAddress(ma, "AtlAxGetHost");
        HWND hw = CreateWindowExW(0, L"AtlAxWin", L"", WS_POPUP, 0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(hw != NULL, "CreateWindowExW(AtlAxWin)");
        if (hw) {
            g_mock_ole_hwnd = hw;
            g_mock_ole_site_ok = 0;
            g_mock_ole_release_reentered = 0;
            MockOleObj ctrl1 = { &g_mock_ole_vtbl, 1, NULL };
            MockOleObj ctrl2 = { &g_mock_ole_vtbl, 1, NULL };
            IUnknown *host1 = NULL;
            CHECK(fAttach((IUnknown *)&ctrl1, hw, &host1) == S_OK && host1 != NULL, "AtlAxAttachControl ctrl1");
            CHECK(g_mock_ole_site_ok == 1, "C3: IOleClientSite SaveObject/GetContainer vtable valid");
            if (host1) {
                static const GUID iid_site = { 0x00000118, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
                IOleClientSite *cs = NULL;
                CHECK(host1->lpVtbl->QueryInterface(host1, &iid_site, (void **)&cs) == S_OK && cs != NULL && (void *)cs != (void *)host1,
                      "C3: QI(IID_IOleClientSite) returns distinct tear-off interface");
                if (cs) {
                    CHECK(cs->lpVtbl->SaveObject(cs) == S_OK, "C3: tear-off SaveObject");
                    cs->lpVtbl->Release(cs);
                }
                host1->lpVtbl->Release(host1);
            }
            /* Re-attaching ctrl2 releases ctrl1 (which calls AtlAxGetHost inside Release) */
            CHECK(fAttach((IUnknown *)&ctrl2, hw, NULL) == S_OK, "H3: re-attach ctrl2 without deadlock");
            DestroyWindow(hw);
            CHECK(g_mock_ole_release_reentered > 0, "H3: Release re-entered AtlAxGetHost cleanly");
            g_mock_ole_hwnd = NULL;
        }
    }

    /* Test AtlModuleInit / AddTermFunc / CreateWndData / RegisterWndClassInfoW / CreateTargetDC / Term */
    BYTE mod_buf[256];
    memset(mod_buf, 0, sizeof(mod_buf));
    *(UINT *)mod_buf = (UINT)(sizeof(void *) == 8 ? 248 : 132);
    typedef HRESULT (WINAPI *pModInit)(void *, void *, HINSTANCE);
    typedef HRESULT (WINAPI *pModTerm)(void *);
    typedef HRESULT (WINAPI *pAddTerm)(void *, void (WINAPI *)(DWORD_PTR), DWORD_PTR);
    typedef void (WINAPI *pAddWnd)(void *, void *, void *);
    typedef void *(WINAPI *pExtWnd)(void *);
    typedef ATOM (WINAPI *pRegWciW)(void *, void *, WNDPROC *);
    typedef HDC (WINAPI *pTargetDC)(HDC, void *);
    CHECK(((pModInit)GetProcAddress(ma, "AtlModuleInit"))(mod_buf, NULL, GetModuleHandleA(NULL)) == S_OK, "AtlModuleInit");
    CHECK(((pAddTerm)GetProcAddress(ma, "AtlModuleAddTermFunc"))(mod_buf, test_atl_term_cb, 0x1234) == S_OK, "AtlModuleAddTermFunc");
    BYTE wdata[32] = {0};
    ((pAddWnd)GetProcAddress(ma, "AtlModuleAddCreateWndData"))(mod_buf, wdata, (void *)(uintptr_t)0xCAFE);
    CHECK(((pExtWnd)GetProcAddress(ma, "AtlModuleExtractCreateWndData"))(mod_buf) == (void *)(uintptr_t)0xCAFE, "AtlModuleExtractCreateWndData");

    /* M5: AtlModuleRegisterWndClassInfoW NUL-terminates m_szAutoName cleanly */
    {
        struct {
            WNDCLASSEXW m_wc;
            LPCWSTR m_lpszOrigName;
            WNDPROC pWndProc;
            LPCWSTR m_lpszCursorID;
            BOOL m_bSystemCursor;
            ATOM m_atom;
            WCHAR m_szAutoName[sizeof("ATL:") + sizeof(void *) * 2];
        } wci;
        memset(&wci, 0, sizeof(wci));
        memset(wci.m_szAutoName, 0x55, sizeof(wci.m_szAutoName));
        wci.m_wc.cbSize = sizeof(WNDCLASSEXW);
        wci.m_wc.lpfnWndProc = DefWindowProcW;
        ATOM at = ((pRegWciW)GetProcAddress(ma, "AtlModuleRegisterWndClassInfoW"))(mod_buf, &wci, NULL);
        CHECK(at != 0 && wci.m_wc.lpszClassName == wci.m_szAutoName && wcsncmp(wci.m_szAutoName, L"ATL:", 4) == 0 && wcschr(wci.m_szAutoName, 0x5555) == NULL,
              "M5: AtlModuleRegisterWndClassInfoW NUL-terminated");
    }

    /* M6: AtlCreateTargetDC rejects out-of-bounds tdDriverNameOffset */
    {
        struct { DWORD tdSize; WORD drv, dev, prt, dm; BYTE data[4]; } bad_td = { 16, 64, 0, 0, 0, {0} };
        CHECK(((pTargetDC)GetProcAddress(ma, "AtlCreateTargetDC"))(NULL, &bad_td) == NULL, "M6: AtlCreateTargetDC rejects OOB offset");
    }

    CHECK(((pModTerm)GetProcAddress(ma, "AtlModuleTerm"))(mod_buf) == S_OK && g_term_called == 1, "AtlModuleTerm invokes term func");
    CoUninitialize();
}

/* ================================================================ 4. powrprof */
static int g_enum_schemes_cnt = 0;
static BOOLEAN WINAPI test_enum_pwr_cb(UINT id, DWORD ns, LPWSTR name, DWORD ds, LPWSTR desc, void *pol, LPARAM lp)
{
    (void)id; (void)ns; (void)name; (void)ds; (void)desc; (void)pol;
    if (lp == 0x777) g_enum_schemes_cnt++;
    return TRUE;
}

static int g_eff_mode = -1;
static void WINAPI test_eff_mode_cb(int mode, void *ctx)
{
    if (ctx == (void *)(uintptr_t)0x555) g_eff_mode = mode;
}

static void test_powrprof(void)
{
    HMODULE m = must_load("powrprof.dll");
    if (!m) return;
    static const char *const exports[] = {
        "CanUserWritePwrScheme", "DeletePwrScheme", "EnumPwrSchemes", "GetActivePwrScheme",
        "GetCurrentPowerPolicies", "GetPwrCapabilities", "GetPwrDiskSpindownRange",
        "IsAdminOverrideActive", "IsPwrHibernateAllowed", "IsPwrShutdownAllowed", "IsPwrSuspendAllowed",
        "PowerEnumerate", "PowerReadFriendlyName", "PowerRegisterForEffectivePowerModeNotifications",
        "PowerRegisterSuspendResumeNotification", "PowerSetActiveScheme",
        "PowerSettingRegisterNotification", "PowerSettingUnregisterNotification",
        "PowerUnregisterSuspendResumeNotification", "PowerWriteACValueIndex",
        "ReadGlobalPwrPolicy", "ReadProcessorPwrScheme", "ReadPwrScheme",
        "SetActivePwrScheme", "SetSuspendState",
        "WriteGlobalPwrPolicy", "WriteProcessorPwrScheme", "WritePwrScheme",
        "PowerGetActiveScheme", "PowerReadACValueIndex", "CallNtPowerInformation"
    };
    for (size_t i = 0; i < sizeof(exports) / sizeof(exports[0]); i++)
        must_proc(m, "powrprof", exports[i]);

    typedef BOOLEAN (WINAPI *pBoolVoid)(void);
    typedef BOOLEAN (WINAPI *pGetAct)(UINT *);
    typedef BOOLEAN (WINAPI *pSetAct)(UINT, void *, void *);
    typedef BOOLEAN (WINAPI *pEnum)(void *, LPARAM);
    typedef BOOLEAN (WINAPI *pDisk)(UINT *, UINT *);
    typedef BOOLEAN (WINAPI *pCap)(void *);
    typedef BOOLEAN (WINAPI *pWriteSch)(UINT *, LPWSTR, LPWSTR, void *);
    typedef BOOLEAN (WINAPI *pReadSch)(UINT, void *);
    typedef BOOLEAN (WINAPI *pDelSch)(UINT);
    typedef DWORD (WINAPI *pPwrEnum)(HKEY, const GUID *, const GUID *, DWORD, ULONG, BYTE *, DWORD *);
    typedef DWORD (WINAPI *pPwrName)(HKEY, const GUID *, const GUID *, const GUID *, BYTE *, DWORD *);
    typedef DWORD (WINAPI *pPwrSetAct)(HKEY, const GUID *);
    typedef DWORD (WINAPI *pPwrGetAct)(HKEY, GUID **);
    typedef DWORD (WINAPI *pPwrWriteAC)(HKEY, const GUID *, const GUID *, const GUID *, DWORD);
    typedef DWORD (WINAPI *pPwrReadAC)(HKEY, const GUID *, const GUID *, const GUID *, DWORD *);
    typedef HRESULT (WINAPI *pRegEff)(ULONG, void *, void *, void **);

    CHECK(((pBoolVoid)GetProcAddress(m, "CanUserWritePwrScheme"))(), "CanUserWritePwrScheme");
    CHECK(((pBoolVoid)GetProcAddress(m, "IsPwrSuspendAllowed"))(), "IsPwrSuspendAllowed");
    CHECK(((pBoolVoid)GetProcAddress(m, "IsPwrShutdownAllowed"))(), "IsPwrShutdownAllowed");
    UINT dmax = 0, dmin = 0;
    CHECK(((pDisk)GetProcAddress(m, "GetPwrDiskSpindownRange"))(&dmax, &dmin) && dmax > dmin, "GetPwrDiskSpindownRange");
    BYTE cap[76] = {0};
    CHECK(((pCap)GetProcAddress(m, "GetPwrCapabilities"))(cap) && cap[0] == 1, "GetPwrCapabilities");

    UINT act = 99;
    CHECK(((pGetAct)GetProcAddress(m, "GetActivePwrScheme"))(&act) && act == 0, "GetActivePwrScheme");
    CHECK(((pEnum)GetProcAddress(m, "EnumPwrSchemes"))((void *)test_enum_pwr_cb, 0x777) && g_enum_schemes_cnt >= 3, "EnumPwrSchemes");

    /* Create, read, delete a custom legacy scheme */
    BYTE pol[144] = {0}, pol2[144] = {0};
    *(ULONG *)pol = 1;
    UINT new_id = (UINT)-1;
    CHECK(((pWriteSch)GetProcAddress(m, "WritePwrScheme"))(&new_id, L"Custom445", L"Desc", pol) && new_id >= 3, "WritePwrScheme");
    CHECK(((pReadSch)GetProcAddress(m, "ReadPwrScheme"))(new_id, pol2) && *(ULONG *)pol2 == 1, "ReadPwrScheme");
    CHECK(((pDelSch)GetProcAddress(m, "DeletePwrScheme"))(new_id), "DeletePwrScheme");

    /* Modern GUID scheme enum + friendly name + set active + write/read AC index */
    GUID sch = {0}; DWORD ssz = sizeof(sch);
    CHECK(((pPwrEnum)GetProcAddress(m, "PowerEnumerate"))(NULL, NULL, NULL, 16 /* ACCESS_SCHEME */, 1, (BYTE *)&sch, &ssz) == 0, "PowerEnumerate scheme[1]");
    WCHAR fname[64] = {0}; DWORD fsz = sizeof(fname);
    CHECK(((pPwrName)GetProcAddress(m, "PowerReadFriendlyName"))(NULL, &sch, NULL, NULL, (BYTE *)fname, &fsz) == 0 && wcslen(fname) > 0, "PowerReadFriendlyName");
    CHECK(((pPwrSetAct)GetProcAddress(m, "PowerSetActiveScheme"))(NULL, &sch) == 0, "PowerSetActiveScheme");
    GUID *got_sch = NULL;
    CHECK(((pPwrGetAct)GetProcAddress(m, "PowerGetActiveScheme"))(NULL, &got_sch) == 0 && got_sch && memcmp(got_sch, &sch, sizeof(GUID)) == 0, "PowerGetActiveScheme matches set");
    LocalFree(got_sch);

    static const GUID SUB_VID = { 0x7516b95f, 0xf776, 0x4464, { 0x8c, 0x53, 0x06, 0x16, 0x7f, 0x40, 0xcc, 0x99 } };
    static const GUID VID_TO  = { 0x3c0bc021, 0xc8a8, 0x4e07, { 0xa9, 0x73, 0x6b, 0x14, 0xcb, 0xcb, 0x2b, 0x7e } };
    CHECK(((pPwrWriteAC)GetProcAddress(m, "PowerWriteACValueIndex"))(NULL, &sch, &SUB_VID, &VID_TO, 777) == 0, "PowerWriteACValueIndex");
    DWORD got_v = 0;
    CHECK(((pPwrReadAC)GetProcAddress(m, "PowerReadACValueIndex"))(NULL, &sch, &SUB_VID, &VID_TO, &got_v) == 0 && got_v == 777, "PowerReadACValueIndex updated");

    void *eff_h = NULL;
    CHECK(((pRegEff)GetProcAddress(m, "PowerRegisterForEffectivePowerModeNotifications"))(1, (void *)test_eff_mode_cb, (void *)(uintptr_t)0x555, &eff_h) == S_OK && eff_h && g_eff_mode >= 0, "PowerRegisterForEffectivePowerModeNotifications");

    /* H6: forged power notification handle rejected safely */
    {
        typedef DWORD (WINAPI *pUnregSR)(HANDLE);
        DWORD forged_pwr[8] = { 0x5057524Eu /* PWR_NOTIFY_MAGIC */, 1 };
        CHECK(((pUnregSR)GetProcAddress(m, "PowerUnregisterSuspendResumeNotification"))((HANDLE)forged_pwr) == ERROR_INVALID_PARAMETER,
              "H6: PowerUnregisterSuspendResumeNotification rejects forged handle");
    }

    /* M7: api-ms-win-power-base-l1-1-0 resolves to powrprof in-image thunk (pointer identity) */
    {
        HMODULE mapi = LoadLibraryA("api-ms-win-power-base-l1-1-0.dll");
        if (mapi) {
            FARPROC p1 = GetProcAddress(mapi, "CallNtPowerInformation");
            FARPROC p2 = GetProcAddress(m, "CallNtPowerInformation");
            CHECK(p1 != NULL && p1 == p2, "M7: api-ms-win-power-base thunk identity matches powrprof");
        }
    }

    /* Restore balanced */
    CHECK(((pSetAct)GetProcAddress(m, "SetActivePwrScheme"))(0, NULL, NULL), "SetActivePwrScheme(0)");
}

/* ================================================================ 5. icu / icuuc / icuin */
static int g_custom_from_u_hits = 0;
static uint16_t g_custom_from_u_code = 0;
static void __cdecl test_custom_from_u_cb(const void *ctx, void *args, const uint16_t *codeUnits, int32_t length, int32_t codePoint, int reason, int32_t *err)
{
    (void)args; (void)length; (void)codePoint;
    if (ctx == (const void *)(uintptr_t)0x4451 && reason == 0 /* UCNV_UNASSIGNED */) {
        g_custom_from_u_hits++;
        if (codeUnits && length > 0) g_custom_from_u_code = codeUnits[0];
        *err = 0; /* swallow error (skip) */
    }
}

static void test_icu(void)
{
    HMODULE m_icu = must_load("icu.dll");
    HMODULE m_uc  = must_load("icuuc.dll");
    HMODULE m_in  = must_load("icuin.dll");
    if (!m_icu || !m_uc || !m_in) return;

    static const char *const uc_names[] = {
        "UCNV_FROM_U_CALLBACK_ESCAPE", "UCNV_FROM_U_CALLBACK_SKIP", "UCNV_FROM_U_CALLBACK_STOP", "UCNV_FROM_U_CALLBACK_SUBSTITUTE",
        "UCNV_TO_U_CALLBACK_ESCAPE", "UCNV_TO_U_CALLBACK_SKIP", "UCNV_TO_U_CALLBACK_STOP", "UCNV_TO_U_CALLBACK_SUBSTITUTE",
        "ubrk_safeClone", "ucnv_safeClone", "utrace_format"
    };
    static const char *const in_names[] = {
        "u_formatMessage", "u_formatMessageWithError", "u_parseMessage", "u_parseMessageWithError",
        "ucol_safeClone", "umsg_format", "umsg_parse"
    };
    for (size_t i = 0; i < sizeof(uc_names) / sizeof(uc_names[0]); i++) {
        must_proc(m_icu, "icu", uc_names[i]);
        must_proc(m_uc, "icuuc", uc_names[i]);
    }
    for (size_t i = 0; i < sizeof(in_names) / sizeof(in_names[0]); i++) {
        must_proc(m_icu, "icu", in_names[i]);
        must_proc(m_in, "icuin", in_names[i]);
    }

    /* Test variadic utrace_format */
    typedef int32_t (__cdecl *pUtraceFmt)(char *, int32_t, int32_t, const char *, ...);
    pUtraceFmt fTrace = (pUtraceFmt)GetProcAddress(m_icu, "utrace_format");
    char tbuf[128] = {0};
    int32_t tlen = fTrace(tbuf, sizeof(tbuf), 0, "hello %s %d", "icu", 445);
    CHECK(tlen > 0 && strstr(tbuf, "icu") && strstr(tbuf, "1bd"), "utrace_format got='%s'", tbuf);

    /* Test variadic u_formatMessage with string + number (double) + integer */
    typedef int32_t (__cdecl *pFmtMsg)(const char *, const WCHAR *, int32_t, WCHAR *, int32_t, int32_t *, ...);
    pFmtMsg fFmt = (pFmtMsg)GetProcAddress(m_in, "u_formatMessage");
    WCHAR out[128] = {0};
    int32_t err = 0;
    int32_t olen = fFmt("en_US", L"User {0} has {1,number,integer} pts ({2,number,#.##})", -1, out, 128, &err, L"Bob", (int32_t)7, (double)3.5);
    CHECK(err <= 0 && olen > 0 && wcsstr(out, L"Bob") && wcsstr(out, L"7") && wcsstr(out, L"3.5"), "u_formatMessage err=%d", err);

    /* M1: plural pattern with digit-prefixed submessages must not misparse {1 item} as arg 1 */
    {
        WCHAR pout[128] = {0};
        err = 0;
        int32_t plen = fFmt("en_US", L"{0,plural, =0{0 items} one{1 item} other{# items}}", -1, pout, 128, &err, (double)1.0);
        CHECK(err <= 0 && plen > 0 && wcscmp(pout, L"1 item") == 0, "M1: u_formatMessage plural(1) err=%d", err);
        err = 0;
        plen = fFmt("en_US", L"{0,plural, =0{0 items} one{1 item} other{# items}}", -1, pout, 128, &err, (double)5.0);
        CHECK(err <= 0 && plen > 0 && wcscmp(pout, L"5 items") == 0, "M1: u_formatMessage plural(5) err=%d", err);
    }

    /* Test u_parseMessage */
    typedef void (__cdecl *pParseMsg)(const char *, const WCHAR *, int32_t, const WCHAR *, int32_t, int32_t *, ...);
    pParseMsg fParse = (pParseMsg)GetProcAddress(m_in, "u_parseMessage");
    double pval = 0.0;
    err = 0;
    fParse("en_US", L"Count={0,number}", -1, L"Count=12.5", -1, &err, &pval);
    CHECK(err <= 0 && pval > 12.4 && pval < 12.6, "u_parseMessage err=%d val=%f", err, pval);

    /* Test ucnv_safeClone + C2: UCNV_*_CALLBACK_* & custom callback ABI bridging */
    typedef void *(__cdecl *pCnvOpen)(const char *, int32_t *);
    typedef void *(__cdecl *pCnvClone)(const void *, void *, int32_t *, int32_t *);
    typedef void  (__cdecl *pCnvClose)(void *);
    typedef void  (__cdecl *pSetFromCb)(void *, void *, const void *, void **, const void **, int32_t *);
    typedef void  (__cdecl *pGetFromCb)(const void *, void **, const void **);
    typedef void  (__cdecl *pSetToCb)(void *, void *, const void *, void **, const void **, int32_t *);
    typedef int32_t (__cdecl *pFromUChars)(void *, char *, int32_t, const uint16_t *, int32_t, int32_t *);
    typedef int32_t (__cdecl *pToUChars)(void *, uint16_t *, int32_t, const char *, int32_t, int32_t *);
    pCnvOpen fCnvOpen = (pCnvOpen)GetProcAddress(m_uc, "ucnv_open");
    pCnvClone fCnvClone = (pCnvClone)GetProcAddress(m_uc, "ucnv_safeClone");
    pCnvClose fCnvClose = (pCnvClose)GetProcAddress(m_uc, "ucnv_close");
    err = 0;
    void *cnv = fCnvOpen("UTF-8", &err);
    CHECK(cnv != NULL && err == 0, "ucnv_open");
    int32_t csz = 0;
    void *clone = fCnvClone(cnv, NULL, &csz, &err);
    /* Query size call returns NULL with csz > 0; passing buffer size or NULL pBufferSize clones */
    err = 0;
    clone = fCnvClone(cnv, NULL, NULL, &err);
    CHECK(clone != NULL && err >= 0, "ucnv_safeClone err=%d", err);
    if (clone) fCnvClose(clone);
    if (cnv) fCnvClose(cnv);

    /* C2: register exported UCNV_FROM_U_CALLBACK_SKIP, custom Win callback, and UCNV_TO_U_CALLBACK_SKIP on US-ASCII */
    {
        pSetFromCb fSetFrom = (pSetFromCb)GetProcAddress(m_uc, "ucnv_setFromUCallBack");
        pGetFromCb fGetFrom = (pGetFromCb)GetProcAddress(m_uc, "ucnv_getFromUCallBack");
        pSetToCb   fSetTo   = (pSetToCb)GetProcAddress(m_uc, "ucnv_setToUCallBack");
        pFromUChars fFromU  = (pFromUChars)GetProcAddress(m_uc, "ucnv_fromUChars");
        pToUChars   fToU    = (pToUChars)GetProcAddress(m_uc, "ucnv_toUChars");
        void *cb_from_skip  = (void *)GetProcAddress(m_uc, "UCNV_FROM_U_CALLBACK_SKIP");
        void *cb_to_skip    = (void *)GetProcAddress(m_uc, "UCNV_TO_U_CALLBACK_SKIP");
        err = 0;
        void *ascii = fCnvOpen("US-ASCII", &err);
        CHECK(ascii != NULL && err == 0, "C2: ucnv_open(US-ASCII)");
        if (ascii && fSetFrom && fGetFrom && fSetTo && fFromU && fToU) {
            void *old_cb = NULL, *cur_cb = NULL;
            const void *old_ctx = NULL, *cur_ctx = NULL;
            fSetFrom(ascii, cb_from_skip, NULL, &old_cb, &old_ctx, &err);
            CHECK(err <= 0, "C2: ucnv_setFromUCallBack(SKIP) err=%d", err);
            fGetFrom(ascii, &cur_cb, &cur_ctx);
            CHECK(cur_cb == cb_from_skip, "C2: ucnv_getFromUCallBack returns SKIP");

            uint16_t src_u[4] = { 'A', 0x00E9, 'Z', 0 };
            char dst_a[16] = {0};
            err = 0;
            int32_t n = fFromU(ascii, dst_a, sizeof(dst_a), src_u, 3, &err);
            CHECK(err <= 0 && n == 2 && strcmp(dst_a, "AZ") == 0, "C2: UCNV_FROM_U_CALLBACK_SKIP worked got='%s'", dst_a);

            /* Custom user callback */
            g_custom_from_u_hits = 0;
            g_custom_from_u_code = 0;
            err = 0;
            fSetFrom(ascii, (void *)test_custom_from_u_cb, (const void *)(uintptr_t)0x4451, &old_cb, &old_ctx, &err);
            CHECK(err <= 0 && old_cb == cb_from_skip, "C2: ucnv_setFromUCallBack(custom)");
            memset(dst_a, 0, sizeof(dst_a));
            err = 0;
            n = fFromU(ascii, dst_a, sizeof(dst_a), src_u, 3, &err);
            CHECK(err <= 0 && n == 2 && strcmp(dst_a, "AZ") == 0 && g_custom_from_u_hits == 1 && g_custom_from_u_code == 0x00E9,
                  "C2: custom Win callback invoked cleanly hits=%d code=0x%x", g_custom_from_u_hits, g_custom_from_u_code);

            /* ToU skip */
            err = 0;
            fSetTo(ascii, cb_to_skip, NULL, &old_cb, &old_ctx, &err);
            CHECK(err <= 0, "C2: ucnv_setToUCallBack(SKIP)");
            const char bad_bytes[3] = { 'X', (char)0xFF, 'Y' };
            uint16_t dst_u[16] = {0};
            err = 0;
            n = fToU(ascii, dst_u, 16, bad_bytes, 3, &err);
            CHECK(err <= 0 && n == 2 && dst_u[0] == 'X' && dst_u[1] == 'Y', "C2: UCNV_TO_U_CALLBACK_SKIP worked n=%d", n);
        }
        if (ascii) fCnvClose(ascii);
    }
}

/* ================================================================ 6. userenv & version */
typedef struct {
    DWORD dwSize, dwFlags;
    LPWSTR lpUserName, lpProfilePath, lpDefaultPath, lpServerName, lpPolicyPath;
    HANDLE hProfile;
} TEST_PROFILEINFOW;

static void test_userenv_and_version(void)
{
    HMODULE mu = must_load("userenv.dll");
    if (mu) {
        static const char *const u_exports[] = {
            "CreateAppContainerProfile", "GetAllUsersProfileDirectoryA", "GetAllUsersProfileDirectoryW",
            "GetAppliedGPOListW", "GetDefaultUserProfileDirectoryA", "GetDefaultUserProfileDirectoryW",
            "GetProfilesDirectoryA", "GetProfilesDirectoryW", "GetUserProfileDirectoryA",
            "LoadUserProfileA", "LoadUserProfileW", "UnloadUserProfile"
        };
        for (size_t i = 0; i < sizeof(u_exports) / sizeof(u_exports[0]); i++)
            must_proc(mu, "userenv", u_exports[i]);

        typedef BOOL (WINAPI *pDirW)(LPWSTR, DWORD *);
        typedef BOOL (WINAPI *pDirA)(LPSTR, DWORD *);
        typedef BOOL (WINAPI *pUserA)(HANDLE, LPSTR, DWORD *);
        typedef BOOL (WINAPI *pLoadW)(HANDLE, TEST_PROFILEINFOW *);
        typedef BOOL (WINAPI *pUnload)(HANDLE, HANDLE);
        typedef DWORD (WINAPI *pGpo)(DWORD, LPCWSTR, PSID, GUID *, void **);
        typedef HRESULT (WINAPI *pCreateAC)(LPCWSTR, LPCWSTR, LPCWSTR, void *, DWORD, PSID *);

        WCHAR wbuf[MAX_PATH] = {0}; DWORD sz = MAX_PATH;
        CHECK(((pDirW)GetProcAddress(mu, "GetAllUsersProfileDirectoryW"))(wbuf, &sz) && wcslen(wbuf) > 3, "GetAllUsersProfileDirectoryW");
        sz = MAX_PATH;
        CHECK(((pDirW)GetProcAddress(mu, "GetDefaultUserProfileDirectoryW"))(wbuf, &sz) && wcsstr(wbuf, L"Default"), "GetDefaultUserProfileDirectoryW");
        sz = MAX_PATH;
        CHECK(((pDirW)GetProcAddress(mu, "GetProfilesDirectoryW"))(wbuf, &sz) && wcslen(wbuf) > 3, "GetProfilesDirectoryW");
        char abuf[MAX_PATH] = {0}; sz = MAX_PATH;
        CHECK(((pDirA)GetProcAddress(mu, "GetAllUsersProfileDirectoryA"))(abuf, &sz) && strlen(abuf) > 3, "GetAllUsersProfileDirectoryA");
        sz = MAX_PATH;
        HANDLE ptok = NULL;   /* a real token: (HANDLE)1 is none (ERROR_INVALID_HANDLE, Windows 26100 oracle p14.sys.userenv.*) */
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &ptok), "OpenProcessToken");
        CHECK(((pUserA)GetProcAddress(mu, "GetUserProfileDirectoryA"))(ptok, abuf, &sz) && strlen(abuf) > 3, "GetUserProfileDirectoryA");
        sz = MAX_PATH;
        SetLastError(0);
        CHECK(!((pUserA)GetProcAddress(mu, "GetUserProfileDirectoryA"))((HANDLE)(uintptr_t)1, abuf, &sz) && GetLastError() == ERROR_INVALID_HANDLE,
              "GetUserProfileDirectoryA bogus token");
        if (ptok) CloseHandle(ptok);

        TEST_PROFILEINFOW pi; memset(&pi, 0, sizeof(pi));
        pi.dwSize = sizeof(pi); pi.lpUserName = L"user";
        HANDLE tok = (HANDLE)(uintptr_t)-4;
        CHECK(((pLoadW)GetProcAddress(mu, "LoadUserProfileW"))(tok, &pi) && pi.hProfile != NULL, "LoadUserProfileW");
        if (pi.hProfile) CHECK(((pUnload)GetProcAddress(mu, "UnloadUserProfile"))(tok, pi.hProfile), "UnloadUserProfile");

        GUID g = { 1, 2, 3, {0} }; void *gpo = (void *)(uintptr_t)1;
        CHECK(((pGpo)GetProcAddress(mu, "GetAppliedGPOListW"))(0, NULL, NULL, &g, &gpo) == 0 && gpo == NULL, "GetAppliedGPOListW");

        PSID sid = NULL;
        HRESULT hr = ((pCreateAC)GetProcAddress(mu, "CreateAppContainerProfile"))(L"Titania.TestApp445", L"TestApp", L"Desc", NULL, 0, &sid);
        CHECK(hr == S_OK && sid != NULL, "CreateAppContainerProfile hr=0x%lx", (unsigned long)hr);
        if (sid) FreeSid(sid);
        /* H5: reject path traversal in AppContainer name */
        sid = NULL;
        hr = ((pCreateAC)GetProcAddress(mu, "CreateAppContainerProfile"))(L"..\\evil445", L"Evil", L"Desc", NULL, 0, &sid);
        CHECK(hr == (HRESULT)0x80070057u && sid == NULL, "H5: CreateAppContainerProfile rejects path traversal");
    }

    HMODULE mv = must_load("version.dll");
    if (mv) {
        typedef DWORD (WINAPI *pLangW)(DWORD, LPWSTR, DWORD);
        typedef DWORD (WINAPI *pLangA)(DWORD, LPSTR, DWORD);
        typedef DWORD (WINAPI *pFindW)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, UINT *, LPWSTR, UINT *);
        typedef DWORD (WINAPI *pFindA)(DWORD, LPCSTR, LPCSTR, LPCSTR, LPSTR, UINT *, LPSTR, UINT *);
        typedef DWORD (WINAPI *pInstW)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, UINT *);
        typedef DWORD (WINAPI *pInstA)(DWORD, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPSTR, UINT *);
        pLangW fLangW = (pLangW)must_proc(mv, "version", "VerLanguageNameW");
        pLangA fLangA = (pLangA)must_proc(mv, "version", "VerLanguageNameA");
        pFindW fFindW = (pFindW)must_proc(mv, "version", "VerFindFileW");
        pFindA fFindA = (pFindA)must_proc(mv, "version", "VerFindFileA");
        pInstW fInstW = (pInstW)must_proc(mv, "version", "VerInstallFileW");
        pInstA fInstA = (pInstA)must_proc(mv, "version", "VerInstallFileA");
        (void)fFindA; (void)fInstA;

        WCHAR wlang[64] = {0}; char alang[64] = {0};
        CHECK(fLangW(0x0409, wlang, 64) > 0 && wcsstr(wlang, L"English"), "VerLanguageNameW 0x0409");
        CHECK(fLangA(0x0407, alang, 64) > 0 && strstr(alang, "German"), "VerLanguageNameA 0x0407");

        WCHAR cur[MAX_PATH] = {0}, dst[MAX_PATH] = {0};
        UINT clen = MAX_PATH, dlen = MAX_PATH;
        fFindW(1 /* VFFF_ISSHAREDFILE */, L"kernel32.dll", L"C:\\windows", L"C:\\", cur, &clen, dst, &dlen);
        CHECK(wcslen(dst) > 5, "VerFindFileW dst");

        WCHAR tmpdir[MAX_PATH], srcf[MAX_PATH], dstf[MAX_PATH], tmpout[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(srcf, L"%svif_src445.bin", tmpdir);
        wsprintfW(dstf, L"%svif_dst445.bin", tmpdir);
        DeleteFileW(dstf);
        HANDLE hf = CreateFileW(srcf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, "DATA445", 7, &w, NULL); CloseHandle(hf); }
        UINT tlen = MAX_PATH;
        DWORD r = fInstW(1, L"vif_src445.bin", L"vif_dst445.bin", tmpdir, tmpdir, NULL, tmpout, &tlen);
        CHECK(r == 0 && GetFileAttributesW(dstf) != INVALID_FILE_ATTRIBUTES, "VerInstallFileW r=0x%lx", (unsigned long)r);
        /* H4: reject path traversal and verify correct VIF_* constants */
        CHECK(fInstW(1, L"..\\escape.bin", L"vif_dst445.bin", tmpdir, tmpdir, NULL, tmpout, &tlen) == 0x00010000u /* VIF_CANNOTREADSRC */,
              "H4: VerInstallFileW rejects src traversal");
        CHECK(fInstW(1, L"vif_src445.bin", L"..\\escape.bin", tmpdir, tmpdir, NULL, tmpout, &tlen) == 0x00000800u /* VIF_CANNOTCREATE */,
              "H4: VerInstallFileW rejects dst traversal with VIF_CANNOTCREATE");
        DeleteFileW(srcf); DeleteFileW(dstf);
    }
}

/* ================================================================ 7. 8 satellite DLLs */
#pragma pack(push, 1)
typedef struct { DWORD dwEventType, dwRestorePtType; int64_t llSequenceNumber; char szDescription[64]; } TEST_RPINFOA;
typedef struct { DWORD dwEventType, dwRestorePtType; int64_t llSequenceNumber; WCHAR szDescription[256]; } TEST_RPINFOW;
typedef struct { DWORD nStatus; int64_t llSequenceNumber; } TEST_SMGRSTATUS;
#pragma pack(pop)

static void test_satellites(void)
{
    /* winsta */
    HMODULE mw = must_load("winsta.dll");
    if (mw) {
        typedef BOOLEAN (WINAPI *pEnumW)(HANDLE, void **, DWORD *);
        typedef BOOLEAN (WINAPI *pFree)(void *);
        typedef BOOLEAN (WINAPI *pAllProc)(HANDLE, ULONG, ULONG *, void **);
        typedef BOOLEAN (WINAPI *pSid)(HANDLE, DWORD, ULONGLONG, void *, DWORD *);
        typedef BOOLEAN (WINAPI *pQryW)(HANDLE, ULONG, int, void *, ULONG, ULONG *);
        typedef BOOLEAN (WINAPI *pQryA)(HANDLE, ULONG, int, void *, ULONG, ULONG *);
        typedef BOOLEAN (WINAPI *pReg)(HANDLE, HWND, DWORD);
        typedef BOOLEAN (WINAPI *pUnreg)(HANDLE, HWND);
        typedef HANDLE  (WINAPI *pVOpen)(HANDLE, DWORD, const char *);

        pEnumW fEnum = (pEnumW)must_proc(mw, "winsta", "WinStationEnumerateW");
        pFree  fFree = (pFree)must_proc(mw, "winsta", "WinStationFreeMemory");
        pAllProc fAll = (pAllProc)must_proc(mw, "winsta", "WinStationGetAllProcesses");
        pSid fSid = (pSid)must_proc(mw, "winsta", "WinStationGetProcessSid");
        pQryW fQryW = (pQryW)must_proc(mw, "winsta", "WinStationQueryInformationW");
        pQryA fQryA = (pQryA)must_proc(mw, "winsta", "WinStationQueryInformationA");
        pReg fReg = (pReg)must_proc(mw, "winsta", "WinStationRegisterConsoleNotification");
        pUnreg fUnreg = (pUnreg)must_proc(mw, "winsta", "WinStationUnRegisterConsoleNotification");
        pVOpen fVOpen = (pVOpen)must_proc(mw, "winsta", "WinStationVirtualOpen");

        void *sids = NULL; DWORD scnt = 0;
        CHECK(fEnum(NULL, &sids, &scnt) && sids && scnt == 1, "WinStationEnumerateW");
        if (sids) fFree(sids);
        void *plist = NULL; ULONG pcnt = 0;
        CHECK(fAll(NULL, 0, &pcnt, &plist) && plist && pcnt >= 1, "WinStationGetAllProcesses");
        if (plist) fFree(plist);
        BYTE sidbuf[64] = {0}; DWORD ssz = sizeof(sidbuf);
        CHECK(fSid(NULL, GetCurrentProcessId(), 0, sidbuf, &ssz) && ssz == 28, "WinStationGetProcessSid");
        BYTE qbuf[1216] = {0}; ULONG qret = 0;
        CHECK(fQryW(NULL, 1, 8, qbuf, sizeof(qbuf), &qret) && qret == 1216 && *(ULONG *)(qbuf + 72) == 1,
              "M2: WinStationQueryInformationW 1216B layout (ret=%lu)", qret);
        CHECK(fQryA(NULL, 1, 8, qbuf, sizeof(qbuf), &qret) && qret == 1216 && *(ULONG *)(qbuf + 72) == 1,
              "M2: WinStationQueryInformationA 1216B layout (ret=%lu)", qret);
        CHECK(fReg(NULL, (HWND)(uintptr_t)0x1234, 0) && fUnreg(NULL, (HWND)(uintptr_t)0x1234), "WinStation console notify");
        SetLastError(0);
        HANDLE vc = fVOpen(NULL, (DWORD)-1, "TESTVC");
        CHECK(vc == NULL && GetLastError() == 1 /* CONST-47: own-tests, this line */, "WinStationVirtualOpen err=%lu", GetLastError());

        /* WinStationTerminateProcess / WinStationSendMessage are WTSTerminateProcess / WTSSendMessage's back-ends: same
         * results (bug: terminate always ERROR_ACCESS_DENIED; send said TRUE/IDTIMEOUT with no box and no checks) */
        typedef BOOLEAN (WINAPI *pTerm)(HANDLE, ULONG, ULONG);
        typedef BOOLEAN (WINAPI *pSendW)(HANDLE, ULONG, const WCHAR *, ULONG, const WCHAR *, ULONG, ULONG, ULONG, ULONG *, BOOLEAN);
        typedef BOOLEAN (WINAPI *pSendA)(HANDLE, ULONG, const char *, ULONG, const char *, ULONG, ULONG, ULONG, ULONG *, BOOLEAN);
        pTerm fTerm = (pTerm)must_proc(mw, "winsta", "WinStationTerminateProcess");
        pSendW fSendW = (pSendW)must_proc(mw, "winsta", "WinStationSendMessageW");
        pSendA fSendA = (pSendA)must_proc(mw, "winsta", "WinStationSendMessageA");
        if (fTerm && fSendW && fSendA) {
            char self[MAX_PATH];
            STARTUPINFOA si = { sizeof si };
            PROCESS_INFORMATION pi;
            DWORD ec = 0;
            ULONG resp = 0;
            GetModuleFileNameA(NULL, self, sizeof self);
            CHECK(CreateProcessA(self, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi), "child err=%lu", GetLastError());
            CHECK(fTerm(NULL, pi.dwProcessId, 42), "WinStationTerminateProcess(child) err=%lu", GetLastError());
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &ec) && ec == 42,
                  "child exit code %lu", ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            SetLastError(0);
            CHECK(!fTerm(NULL, 0, 1) && GetLastError() == ERROR_ACCESS_DENIED, "WinStationTerminateProcess(0) err=%lu", GetLastError());
            SetLastError(0);
            CHECK(!fTerm((HANDLE)(ULONG_PTR)0x1234, pi.dwProcessId, 1) && GetLastError() == ERROR_INVALID_HANDLE,
                  "WinStationTerminateProcess(bad server) err=%lu", GetLastError());
            CHECK(fSendW(NULL, 0, L"t", 2, L"m", 2, MB_OK, 0, &resp, FALSE) && resp == 32001 /* IDASYNC */,
                  "WinStationSendMessageW(session 0) resp=%lu err=%lu", resp, GetLastError());
            resp = 0;
            CHECK(fSendA(NULL, 0, "t", 1, "m", 1, MB_OK, 0, &resp, FALSE) && resp == 32001, "WinStationSendMessageA resp=%lu", resp);
            SetLastError(0);
            CHECK(!fSendW(NULL, 99, L"t", 2, L"m", 2, MB_OK, 0, &resp, FALSE) && GetLastError() == 7022 /* ERROR_CTX_WINSTATION_NOT_FOUND */,
                  "WinStationSendMessageW(99) err=%lu", GetLastError());
            SetLastError(0);
            CHECK(!fSendW(NULL, 0, L"t", 2, L"m", 2, MB_OK, 0, NULL, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "WinStationSendMessageW(NULL response) err=%lu", GetLastError());
            /* bad pointers fail cleanly instead of faulting (bug: *response written unchecked) */
            SetLastError(0);
            CHECK(!fSendW(NULL, 0, L"t", 2, L"m", 2, MB_OK, 0, (ULONG *)1, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "WinStationSendMessageW(bad response) err=%lu", GetLastError());
            SetLastError(0);
            CHECK(!fSendW(NULL, 1, (const WCHAR *)1, 2, L"m", 2, MB_OK, 0, &resp, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "WinStationSendMessageW(bad title) err=%lu", GetLastError());
            SetLastError(0);
            CHECK(!fSendW(NULL, 1, L"t", 2, L"m", 0x7FFFFFF0, MB_OK, 0, &resp, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "WinStationSendMessageW(huge message) err=%lu", GetLastError());
            SetLastError(0);
            CHECK(!fSendA(NULL, 1, "t", 0xFFFFFFF0u, "m", 1, MB_OK, 0, &resp, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "WinStationSendMessageA(huge title) err=%lu", GetLastError());
            SetLastError(0);
            CHECK(!fSendA(NULL, 0, "t", 1, "m", 1, MB_OK, 0, (ULONG *)1, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "WinStationSendMessageA(bad response) err=%lu", GetLastError());
            SetLastError(0);
            CHECK(!fSendW((HANDLE)(ULONG_PTR)0x1234, 0, L"t", 2, L"m", 2, MB_OK, 0, &resp, FALSE) && GetLastError() == ERROR_INVALID_HANDLE,
                  "WinStationSendMessageW(bad server) err=%lu", GetLastError());
        }
    }

    /* vssapi */
    HMODULE mvss = must_load("vssapi.dll");
    if (mvss) {
        typedef HRESULT (WINAPI *pCreateVss)(void **);
#ifdef _WIN64
        typedef void *(__cdecl *pVssCtor)(void *);
        typedef void  (__cdecl *pVssDtor)(void *);
#else
        typedef void *(__attribute__((thiscall)) *pVssCtor)(void *);
        typedef void  (__attribute__((thiscall)) *pVssDtor)(void *);
#endif
        typedef HRESULT (WINAPI *pVssInit)(void *, GUID, LPCWSTR, int, int, int, DWORD, int, BYTE, LPCWSTR);
        typedef HRESULT (WINAPI *pVssSub)(void *, DWORD);
        typedef HRESULT (WINAPI *pVssUnsub)(void *);

        pCreateVss fInt = (pCreateVss)must_proc(mvss, "vssapi", "CreateVssBackupComponentsInternal");
#ifdef _WIN64
        pCreateVss fCpp = (pCreateVss)must_proc(mvss, "vssapi", "?CreateVssBackupComponents@@YAJPEAPEAVIVssBackupComponents@@@Z");
        pVssCtor  fCtor  = (pVssCtor)must_proc(mvss, "vssapi", "??0CVssWriter@@QEAA@XZ");
        pVssDtor  fDtor  = (pVssDtor)must_proc(mvss, "vssapi", "??1CVssWriter@@UEAA@XZ");
        pVssInit  fInit  = (pVssInit)must_proc(mvss, "vssapi", "?Initialize@CVssWriter@@QEAAJU_GUID@@PEBGW4VSS_USAGE_TYPE@@W4VSS_SOURCE_TYPE@@W4_VSS_APPLICATION_LEVEL@@KW4VSS_ALTERNATE_WRITER_STATE@@_N1@Z");
        pVssSub   fSub   = (pVssSub)must_proc(mvss, "vssapi", "?Subscribe@CVssWriter@@QEAAJK@Z");
        pVssUnsub fUnsub = (pVssUnsub)must_proc(mvss, "vssapi", "?Unsubscribe@CVssWriter@@QEAAJXZ");
#else
        pCreateVss fCpp = (pCreateVss)must_proc(mvss, "vssapi", "?CreateVssBackupComponents@@YGJPAPAVIVssBackupComponents@@@Z");
        pVssCtor  fCtor  = (pVssCtor)must_proc(mvss, "vssapi", "??0CVssWriter@@QAE@XZ");
        pVssDtor  fDtor  = (pVssDtor)must_proc(mvss, "vssapi", "??1CVssWriter@@UAE@XZ");
        pVssInit  fInit  = (pVssInit)must_proc(mvss, "vssapi", "?Initialize@CVssWriter@@QAGJU_GUID@@PBGW4VSS_USAGE_TYPE@@W4VSS_SOURCE_TYPE@@W4_VSS_APPLICATION_LEVEL@@KW4VSS_ALTERNATE_WRITER_STATE@@_N1@Z");
        pVssSub   fSub   = (pVssSub)must_proc(mvss, "vssapi", "?Subscribe@CVssWriter@@QAGJK@Z");
        pVssUnsub fUnsub = (pVssUnsub)must_proc(mvss, "vssapi", "?Unsubscribe@CVssWriter@@QAGJXZ");
#endif
        /* C1 & L4: actually invoke CVssWriter ctor, Initialize, Subscribe, Unsubscribe, dtor */
        void *writer_buf[8] = {0};
        CHECK(fCtor(writer_buf) == writer_buf && writer_buf[0] != NULL, "C1/L4: CVssWriter ctor initializes vptr");
        GUID wid = { 0x11111111, 0x2222, 0x3333, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        CHECK(fInit(writer_buf, wid, L"TestWriter445", 0, 0, 2, 60000, 0, 0, NULL) == S_OK, "C1: CVssWriter::Initialize");
        CHECK(fSub(writer_buf, 1) == S_OK, "C1: CVssWriter::Subscribe");
        CHECK(fUnsub(writer_buf) == S_OK, "C1: CVssWriter::Unsubscribe");
        fDtor(writer_buf);

        IUnknown *pBak = NULL;
        CHECK(fInt((void **)&pBak) == S_OK && pBak != NULL, "CreateVssBackupComponentsInternal");
        if (pBak) {
            /* M4: verify slot 35 (SetContext) exists on full IVssBackupComponents vtable */
            typedef HRESULT (WINAPI *pSetCtx)(void *, LONG);
            void **vtbl = *(void ***)pBak;
            CHECK(((pSetCtx)vtbl[35])(pBak, 0) == S_OK, "M4: IVssBackupComponents::SetContext (slot 35)");
            pBak->lpVtbl->Release(pBak);
        }
        pBak = NULL;
        CHECK(fCpp((void **)&pBak) == S_OK && pBak != NULL, "CreateVssBackupComponents C++");
        if (pBak) pBak->lpVtbl->Release(pBak);
    }

    /* tbs */
    HMODULE mtbs = must_load("tbs.dll");
    if (mtbs) {
        typedef UINT32 (WINAPI *pTbsCreate)(const UINT32 *, void **);
        typedef UINT32 (WINAPI *pTbsInfo)(UINT32, void *);
        typedef BOOL   (WINAPI *pTbsPresent)(void);
        typedef HRESULT (WINAPI *pDevId)(WCHAR *, ULONG, ULONG *, BOOL *);
        pTbsCreate  fCr = (pTbsCreate)must_proc(mtbs, "tbs", "Tbsi_Context_Create");
        pTbsInfo    fIn = (pTbsInfo)must_proc(mtbs, "tbs", "Tbsi_GetDeviceInfo");
        pTbsPresent fPr = (pTbsPresent)must_proc(mtbs, "tbs", "Tbsi_Is_Tpm_Present");
        pDevId      fId = (pDevId)must_proc(mtbs, "tbs", "GetDeviceIDString");
        UINT32 ver = 1; void *ctx = NULL;
        CHECK(fCr(&ver, &ctx) == 0x8028400Fu /* TBS_E_TPM_NOT_FOUND */, "Tbsi_Context_Create");
        UINT32 tinfo[4] = {0};
        BOOL present = fPr();
        UINT32 rinfo = fIn(16, tinfo);
        if (present) {
            CHECK(rinfo == 0u && tinfo[0] == 1u && (tinfo[1] == 1u || tinfo[1] == 2u) && tinfo[2] == 1u,
                  "Tbsi_GetDeviceInfo (present)");
        } else {
            CHECK(rinfo == 0x8028400Fu, "Tbsi_GetDeviceInfo (absent)");
        }
        ULONG rlen = 99; BOOL prot = TRUE;
        CHECK(fId(NULL, 0, &rlen, &prot) == (HRESULT)0x8028400Fu && !prot && rlen == 0, "GetDeviceIDString");
    }

    /* virtdisk */
    HMODULE mvd = must_load("virtdisk.dll");
    if (mvd) {
        typedef struct { ULONG DeviceId; GUID VendorId; } VST;
        typedef DWORD (WINAPI *pOpenVD)(VST *, const WCHAR *, DWORD, DWORD, void *, HANDLE *);
        typedef DWORD (WINAPI *pDetVD)(HANDLE, DWORD, ULONG);
        typedef DWORD (WINAPI *pDepVD)(HANDLE, DWORD, ULONG, void *, ULONG *);
        pOpenVD fOpen = (pOpenVD)must_proc(mvd, "virtdisk", "OpenVirtualDisk");
        pDetVD  fDet  = (pDetVD)must_proc(mvd, "virtdisk", "DetachVirtualDisk");
        pDepVD  fDep  = (pDepVD)must_proc(mvd, "virtdisk", "GetStorageDependencyInformation");

        /* Create a minimal VHDX header file */
        WCHAR tmpdir[MAX_PATH], vdpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(vdpath, L"%stest445.vhdx", tmpdir);
        HANDLE hf = CreateFileW(vdpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, "vhdxfile01234567", 16, &w, NULL); CloseHandle(hf); }
        VST vst = { 3 /* VHDX */, {0} }; HANDLE hvd = INVALID_HANDLE_VALUE;
        CHECK(fOpen(&vst, vdpath, 0, 0, NULL, &hvd) == 0 && hvd != INVALID_HANDLE_VALUE, "OpenVirtualDisk VHDX");
        DWORD dep_info[4] = { 1 /* Version 1 */, 0, 0, 0 }; ULONG used = 0;
        CHECK(fDep(hvd, 0, sizeof(dep_info), dep_info, &used) == 0 && used == 8, "GetStorageDependencyInformation");
        CHECK(fDet(hvd, 0, 0) == 21 /* ERROR_NOT_READY */, "DetachVirtualDisk unattached");
        /* M3: virtdisk handle is CloseHandle-compatible and frees the handle cleanly */
        CHECK(CloseHandle(hvd), "M3: CloseHandle(virtdisk)");
        CHECK(fDet(hvd, 0, 0) == ERROR_INVALID_HANDLE, "M3: DetachVirtualDisk after CloseHandle fails");
        DeleteFileW(vdpath);
    }

    /* cldapi */
    HMODULE mcl = must_load("cldapi.dll");
    if (mcl) {
        typedef struct { DWORD Build, Rev, Integ; } CF_PLAT;
        typedef HRESULT (WINAPI *pPlat)(CF_PLAT *);
        typedef HRESULT (WINAPI *pPh)(HANDLE, DWORD, void *, DWORD, DWORD *);
        CF_PLAT pl = {0};
        CHECK(((pPlat)must_proc(mcl, "cldapi", "CfGetPlatformInfo"))(&pl) == S_OK && pl.Build == 26100, "CfGetPlatformInfo");
        WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(fpath, L"%scld445.tmp", tmpdir);
        HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        BYTE pbuf[64] = {0}; DWORD retl = 0;
        HRESULT hr = ((pPh)must_proc(mcl, "cldapi", "CfGetPlaceholderInfo"))(hf, 0, pbuf, sizeof(pbuf), &retl);
        CHECK(hr == (HRESULT)0x80070001u /* Win11 26100 S149-OPEN-13: ERROR_INVALID_FUNCTION */, "CfGetPlaceholderInfo local file hr=0x%lx", (unsigned long)hr);
        CloseHandle(hf);
        DeleteFileW(fpath);
    }

    /* vdmdbg */
    HMODULE mvdm = must_load("vdmdbg.dll");
    if (mvdm) {
        typedef INT (WINAPI *pEP)(void *, LPARAM);
        typedef INT (WINAPI *pET)(DWORD, void *, LPARAM);
        CHECK(((pEP)must_proc(mvdm, "vdmdbg", "VDMEnumProcessWOW"))(NULL, 0) == 0, "VDMEnumProcessWOW");
        CHECK(((pET)must_proc(mvdm, "vdmdbg", "VDMEnumTaskWOW"))(GetCurrentProcessId(), NULL, 0) == 0, "VDMEnumTaskWOW");
    }

    /* srclient */
    HMODULE msr = must_load("srclient.dll");
    if (msr) {
        typedef BOOL (WINAPI *pSRW)(TEST_RPINFOW *, TEST_SMGRSTATUS *);
        typedef BOOL (WINAPI *pSRA)(TEST_RPINFOA *, TEST_SMGRSTATUS *);
        TEST_RPINFOW rpw; memset(&rpw, 0, sizeof(rpw));
        rpw.dwEventType = 100 /* BEGIN_SYSTEM_CHANGE */;
        TEST_SMGRSTATUS st = { 99, 0 };
        CHECK(((pSRW)must_proc(msr, "srclient", "SRSetRestorePointW"))(&rpw, &st) && st.nStatus == 0 && st.llSequenceNumber > 0, "SRSetRestorePointW begin");
        TEST_RPINFOA rpa; memset(&rpa, 0, sizeof(rpa));
        rpa.dwEventType = 101 /* END_SYSTEM_CHANGE */; rpa.llSequenceNumber = st.llSequenceNumber;
        CHECK(((pSRA)must_proc(msr, "srclient", "SRSetRestorePointA"))(&rpa, &st) && st.nStatus == 0, "SRSetRestorePointA end");
    }

    /* wofutil */
    HMODULE mwof = must_load("wofutil.dll");
    if (mwof) {
        typedef HRESULT (WINAPI *pIsExt)(const WCHAR *, BOOL *, ULONG *, void *, ULONG *);
        typedef BOOL    (WINAPI *pComp)(const WCHAR *, ULONG *);
        BOOL is_ext = TRUE; ULONG prov = 99, blen = 99;
        WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(fpath, L"%swof445.tmp", tmpdir);
        HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        CHECK(((pIsExt)must_proc(mwof, "wofutil", "WofIsExternalFile"))(fpath, &is_ext, &prov, NULL, &blen) == S_OK && !is_ext && prov == 0, "WofIsExternalFile");
        DeleteFileW(fpath);
        ULONG algo = 99;
        CHECK(!((pComp)must_proc(mwof, "wofutil", "WofShouldCompressBinaries"))(L"C:\\", &algo) && algo == 0, "WofShouldCompressBinaries");
    }
}

int main(void)
{
    test_esent();
    test_mscms();
    test_atl_and_thunk();
    test_powrprof();
    test_icu();
    test_userenv_and_version();
    test_satellites();
    if (g_failures) {
        fprintf(stderr, "P3_KERNEL_SAT_445 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("P3_KERNEL_SAT_445 OK\n");
    return 0;
}
