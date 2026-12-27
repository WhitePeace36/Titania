/*
 * Regression test for String-Reserve (SIB-STR-RESERVE-2X), dsound SetFX
 * geometric reserve (SIB-UNCAP-EXACT-RESERVE), and MSI-API unprobed guest
 * string pointers (SIB-MSIAPI-UNPROBED-STR) across 9 disjoint .cpp files:
 *   1. src/msi_api.cpp        (unprobed guest strings + large round-trip)
 *   2. src/fwpuclnt.cpp       (probe_read_wstr large/reused + invalid ptr)
 *   3. src/wldap32.cpp        (safe_read_cstr/wstr reused in ber_printf + ldap_dn2ufnW)
 *   4. src/wlanapi.cpp        (read_wlan_str large/reused + invalid ptr)
 *   5. src/p123_com_classes.cpp (safe_read_wstr via DNWithString + invalid ptr)
 *   6. src/propsys.cpp        (pb_subname large + invalid ptr)
 *   7. src/wbemdisp.cpp       (probe_bstr_copy large + invalid ptr)
 *   8. src/opcservices.cpp    (get_uri_raw_u16 large + 0xFFFFFFFE wrap guard)
 *   9. src/dsound.cpp         (Buffer::SetFX repeated across 64 buffers)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <olectl.h>
#include <mmsystem.h>
#include <dsound.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static BYTE *g_noacc = NULL;
static BYTE *g_ro = NULL;

/* ============================================================================
 * 1. src/msi_api.cpp — SIB-MSIAPI-UNPROBED-STR + large string round-trip
 * ============================================================================ */
static void test_msi_api(void)
{
    HMODULE m = LoadLibraryA("msi.dll");
    CHECK(m != NULL, "load msi.dll");
    if (!m) return;

    typedef UINT  (WINAPI *pOpenW)(LPCWSTR, LPCWSTR, DWORD *);
    typedef UINT  (WINAPI *pOpenA)(LPCSTR, LPCSTR, DWORD *);
    typedef UINT  (WINAPI *pViewW)(DWORD, LPCWSTR, DWORD *);
    typedef UINT  (WINAPI *pViewA)(DWORD, LPCSTR, DWORD *);
    typedef UINT  (WINAPI *pPKeyW)(DWORD, LPCWSTR, DWORD *);
    typedef UINT  (WINAPI *pPKeyA)(DWORD, LPCSTR, DWORD *);
    typedef int   (WINAPI *pPersW)(DWORD, LPCWSTR);
    typedef int   (WINAPI *pPersA)(DWORD, LPCSTR);
    typedef UINT  (WINAPI *pXfrmW)(DWORD, LPCWSTR, int);
    typedef UINT  (WINAPI *pXfrmA)(DWORD, LPCSTR, int);
    typedef DWORD (WINAPI *pMkRec)(UINT);
    typedef UINT  (WINAPI *pSetSW)(DWORD, UINT, LPCWSTR);
    typedef UINT  (WINAPI *pSetSA)(DWORD, UINT, LPCSTR);
    typedef UINT  (WINAPI *pGetSW)(DWORD, UINT, LPWSTR, DWORD *);
    typedef UINT  (WINAPI *pGetSA)(DWORD, UINT, LPSTR, DWORD *);
    typedef UINT  (WINAPI *pSetStW)(DWORD, UINT, LPCWSTR);
    typedef UINT  (WINAPI *pSetStA)(DWORD, UINT, LPCSTR);
    typedef UINT  (WINAPI *pSumW)(DWORD, LPCWSTR, UINT, DWORD *);
    typedef UINT  (WINAPI *pSumA)(DWORD, LPCSTR, UINT, DWORD *);
    typedef UINT  (WINAPI *pClose)(DWORD);

    pOpenW  fnOpenW  = (pOpenW)(void *)GetProcAddress(m, "MsiOpenDatabaseW");
    pOpenA  fnOpenA  = (pOpenA)(void *)GetProcAddress(m, "MsiOpenDatabaseA");
    pViewW  fnViewW  = (pViewW)(void *)GetProcAddress(m, "MsiDatabaseOpenViewW");
    pViewA  fnViewA  = (pViewA)(void *)GetProcAddress(m, "MsiDatabaseOpenViewA");
    pPKeyW  fnPKeyW  = (pPKeyW)(void *)GetProcAddress(m, "MsiDatabaseGetPrimaryKeysW");
    pPKeyA  fnPKeyA  = (pPKeyA)(void *)GetProcAddress(m, "MsiDatabaseGetPrimaryKeysA");
    pPersW  fnPersW  = (pPersW)(void *)GetProcAddress(m, "MsiDatabaseIsTablePersistentW");
    pPersA  fnPersA  = (pPersA)(void *)GetProcAddress(m, "MsiDatabaseIsTablePersistentA");
    pXfrmW  fnXfrmW  = (pXfrmW)(void *)GetProcAddress(m, "MsiDatabaseApplyTransformW");
    pXfrmA  fnXfrmA  = (pXfrmA)(void *)GetProcAddress(m, "MsiDatabaseApplyTransformA");
    pMkRec  fnMkRec  = (pMkRec)(void *)GetProcAddress(m, "MsiCreateRecord");
    pSetSW  fnSetSW  = (pSetSW)(void *)GetProcAddress(m, "MsiRecordSetStringW");
    pSetSA  fnSetSA  = (pSetSA)(void *)GetProcAddress(m, "MsiRecordSetStringA");
    pGetSW  fnGetSW  = (pGetSW)(void *)GetProcAddress(m, "MsiRecordGetStringW");
    pGetSA  fnGetSA  = (pGetSA)(void *)GetProcAddress(m, "MsiRecordGetStringA");
    pSetStW fnSetStW = (pSetStW)(void *)GetProcAddress(m, "MsiRecordSetStreamW");
    pSetStA fnSetStA = (pSetStA)(void *)GetProcAddress(m, "MsiRecordSetStreamA");
    pSumW   fnSumW   = (pSumW)(void *)GetProcAddress(m, "MsiGetSummaryInformationW");
    pSumA   fnSumA   = (pSumA)(void *)GetProcAddress(m, "MsiGetSummaryInformationA");
    pClose  fnClose  = (pClose)(void *)GetProcAddress(m, "MsiCloseHandle");
    CHECK(fnOpenW && fnOpenA && fnViewW && fnViewA && fnPKeyW && fnPKeyA &&
          fnPersW && fnPersA && fnXfrmW && fnXfrmA && fnMkRec && fnSetSW &&
          fnSetSA && fnGetSW && fnGetSA && fnSetStW && fnSetStA && fnSumW &&
          fnSumA && fnClose, "msi exports");
    if (!fnOpenW || !fnOpenA || !fnViewW || !fnViewA || !fnMkRec || !fnClose) return;

    const WCHAR *bad_w = (const WCHAR *)g_noacc;
    const char  *bad_a = (const char *)g_noacc;
    DWORD h = 0x1234u;

    /* Unreadable path & persist pointers must return ERROR_INVALID_PARAMETER without AV */
    CHECK(fnOpenW(bad_w, (LPCWSTR)0, &h) == ERROR_INVALID_PARAMETER, "MsiOpenDatabaseW(bad path)");
    CHECK(fnOpenA(bad_a, (LPCSTR)0, &h) == ERROR_INVALID_PARAMETER, "MsiOpenDatabaseA(bad path)");
    CHECK(fnOpenW(L"C:\\nonexistent_1440.msi", bad_w, &h) == ERROR_INVALID_PARAMETER, "MsiOpenDatabaseW(bad persist)");
    CHECK(fnOpenA("C:\\nonexistent_1440.msi", bad_a, &h) == ERROR_INVALID_PARAMETER, "MsiOpenDatabaseA(bad persist)");
    CHECK(fnOpenW(L"C:\\nonexistent_1440.msi", (LPCWSTR)0, (DWORD *)g_ro) == ERROR_INVALID_PARAMETER, "MsiOpenDatabaseW(ro ph)");
    CHECK(fnSumW(0, bad_w, 0, &h) == ERROR_INVALID_PARAMETER, "MsiGetSummaryInformationW(bad path)");
    CHECK(fnSumA(0, bad_a, 0, &h) == ERROR_INVALID_PARAMETER, "MsiGetSummaryInformationA(bad path)");

    /* Create a temporary MSI database to test DB/view/transform/record string probes */
    WCHAR tmpdir[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"sib", 0, dbpath);
    DeleteFileW(dbpath);

    DWORD hdb = 0;
    UINT r = fnOpenW(dbpath, (LPCWSTR)4 /* MSIDBOPEN_CREATEDIRECT */, &hdb);
    CHECK(r == ERROR_SUCCESS && hdb != 0, "MsiOpenDatabaseW(CREATEDIRECT) r=%u", r);
    if (hdb) {
        DWORD hv = 0, hp = 0;
        CHECK(fnViewW(hdb, bad_w, &hv) == ERROR_INVALID_PARAMETER, "MsiDatabaseOpenViewW(bad q)");
        CHECK(fnViewA(hdb, bad_a, &hv) == ERROR_INVALID_PARAMETER, "MsiDatabaseOpenViewA(bad q)");
        CHECK(fnViewW(hdb, L"SELECT * FROM `_Tables`", (DWORD *)g_ro) == ERROR_INVALID_PARAMETER, "MsiDatabaseOpenViewW(ro ph)");
        CHECK(fnPKeyW(hdb, bad_w, &hp) == ERROR_INVALID_PARAMETER, "MsiDatabaseGetPrimaryKeysW(bad table)");
        CHECK(fnPKeyA(hdb, bad_a, &hp) == ERROR_INVALID_PARAMETER, "MsiDatabaseGetPrimaryKeysA(bad table)");
        CHECK(fnPKeyW(hdb, L"Property", (DWORD *)g_ro) == ERROR_INVALID_PARAMETER, "MsiDatabaseGetPrimaryKeysW(ro ph)");
        CHECK(fnPersW(hdb, bad_w) == 3 /* MSICONDITION_ERROR */, "MsiDatabaseIsTablePersistentW(bad)");
        CHECK(fnPersA(hdb, bad_a) == 3 /* MSICONDITION_ERROR */, "MsiDatabaseIsTablePersistentA(bad)");
        CHECK(fnXfrmW(hdb, bad_w, 0) == ERROR_INVALID_PARAMETER, "MsiDatabaseApplyTransformW(bad)");
        CHECK(fnXfrmA(hdb, bad_a, 0) == ERROR_INVALID_PARAMETER, "MsiDatabaseApplyTransformA(bad)");
        fnClose(hdb);
    }
    DeleteFileW(dbpath);

    /* Record string/stream probes + >64 KiB round-trip */
    DWORD hrec = fnMkRec(2);
    CHECK(hrec != 0, "MsiCreateRecord(2)");
    if (hrec) {
        CHECK(fnSetSW(hrec, 1, bad_w) == ERROR_INVALID_PARAMETER, "MsiRecordSetStringW(bad)");
        CHECK(fnSetSA(hrec, 1, bad_a) == ERROR_INVALID_PARAMETER, "MsiRecordSetStringA(bad)");
        CHECK(fnSetStW(hrec, 2, bad_w) == ERROR_INVALID_PARAMETER, "MsiRecordSetStreamW(bad)");
        CHECK(fnSetStA(hrec, 2, bad_a) == ERROR_INVALID_PARAMETER, "MsiRecordSetStreamA(bad)");

        /* Large (>64 KiB) W and A round-trip */
        const DWORD big_n = 96u * 1024u;
        WCHAR *wbig = (WCHAR *)malloc(((size_t)big_n + 1) * sizeof(WCHAR));
        char  *abig = (char *)malloc((size_t)big_n + 1);
        CHECK(wbig && abig, "malloc 96K msi strings");
        if (wbig && abig) {
            for (DWORD i = 0; i < big_n; i++) { wbig[i] = L'M'; abig[i] = 'A'; }
            wbig[0] = L'S'; wbig[big_n - 1] = L'E'; wbig[big_n] = 0;
            abig[0] = 'P';  abig[big_n - 1] = 'Q';  abig[big_n] = 0;

            CHECK(fnSetSW(hrec, 1, wbig) == ERROR_SUCCESS, "MsiRecordSetStringW(96K)");
            DWORD got_n = big_n + 1;
            WCHAR *wout = (WCHAR *)malloc(((size_t)big_n + 2) * sizeof(WCHAR));
            if (wout) {
                r = fnGetSW(hrec, 1, wout, &got_n);
                CHECK(r == ERROR_SUCCESS && got_n == big_n && wout[0] == L'S' && wout[big_n - 1] == L'E',
                      "MsiRecordGetStringW(96K) r=%u n=%lu", r, (unsigned long)got_n);
                free(wout);
            }
            CHECK(fnSetSA(hrec, 1, abig) == ERROR_SUCCESS, "MsiRecordSetStringA(96K)");
            got_n = big_n + 1;
            char *aout = (char *)malloc((size_t)big_n + 2);
            if (aout) {
                r = fnGetSA(hrec, 1, aout, &got_n);
                CHECK(r == ERROR_SUCCESS && got_n == big_n && aout[0] == 'P' && aout[big_n - 1] == 'Q',
                      "MsiRecordGetStringA(96K) r=%u n=%lu", r, (unsigned long)got_n);
                free(aout);
            }
            /* NULL clears field */
            CHECK(fnSetSW(hrec, 1, NULL) == ERROR_SUCCESS, "MsiRecordSetStringW(NULL)");
            CHECK(fnSetSA(hrec, 1, NULL) == ERROR_SUCCESS, "MsiRecordSetStringA(NULL)");
        }
        free(wbig);
        free(abig);
        fnClose(hrec);
    }
}

/* ============================================================================
 * 2. src/fwpuclnt.cpp — probe_read_wstr large/reused + invalid ptr
 * ============================================================================ */
typedef struct { WCHAR *name; WCHAR *description; } T_FWP_DISP;
typedef struct { UINT32 size; UINT8 *data; } T_FWP_BLOB;
typedef struct {
    GUID sessionKey;
    T_FWP_DISP displayData;
    UINT32 flags;
    UINT32 txnWaitTimeoutInMSec;
    DWORD processId;
    void *sid;
    WCHAR *username;
    BOOL kernelMode;
} T_FWPM_SESSION0;
typedef struct {
    UINT32 type;
    union { UINT8 uint8; UINT16 uint16; UINT32 uint32; UINT64 *uint64; T_FWP_BLOB *byteBlob; };
} T_FWP_VAL0;
typedef struct { GUID fieldKey; UINT32 matchType; T_FWP_VAL0 conditionValue; } T_FWPM_COND0;
typedef struct { UINT32 type; GUID calloutKey; } T_FWPM_ACTION0;
typedef struct {
    GUID filterKey;
    T_FWP_DISP displayData;
    UINT32 flags;
    GUID *providerKey;
    T_FWP_BLOB providerData;
    GUID layerKey;
    GUID subLayerKey;
    T_FWP_VAL0 weight;
    UINT32 numFilterConditions;
    T_FWPM_COND0 *filterCondition;
    T_FWPM_ACTION0 action;
    UINT64 rawContext;
    GUID *reserved;
    UINT64 filterId;
    T_FWP_VAL0 effectiveWeight;
} T_FWPM_FILTER0;

static void test_fwpuclnt(void)
{
    HMODULE fwp = LoadLibraryA("fwpuclnt.dll");
    CHECK(fwp != NULL, "load fwpuclnt.dll");
    if (!fwp) return;

    typedef DWORD (WINAPI *pOpen)(const WCHAR *, UINT32, void *, const T_FWPM_SESSION0 *, HANDLE *);
    typedef DWORD (WINAPI *pClose)(HANDLE);
    typedef DWORD (WINAPI *pAdd)(HANDLE, const T_FWPM_FILTER0 *, void *, UINT64 *);
    typedef DWORD (WINAPI *pGet)(HANDLE, const GUID *, T_FWPM_FILTER0 **);
    typedef DWORD (WINAPI *pDel)(HANDLE, const GUID *);
    typedef void  (WINAPI *pFree)(void **);

    pOpen  fnOpen  = (pOpen)(void *)GetProcAddress(fwp, "FwpmEngineOpen0");
    pClose fnClose = (pClose)(void *)GetProcAddress(fwp, "FwpmEngineClose0");
    pAdd   fnAdd   = (pAdd)(void *)GetProcAddress(fwp, "FwpmFilterAdd0");
    pGet   fnGet   = (pGet)(void *)GetProcAddress(fwp, "FwpmFilterGetByKey0");
    pDel   fnDel   = (pDel)(void *)GetProcAddress(fwp, "FwpmFilterDeleteByKey0");
    pFree  fnFree  = (pFree)(void *)GetProcAddress(fwp, "FwpmFreeMemory0");
    CHECK(fnOpen && fnClose && fnAdd && fnGet && fnDel && fnFree, "fwpuclnt exports");
    if (!fnOpen || !fnClose || !fnAdd || !fnGet || !fnDel || !fnFree) return;

    T_FWPM_SESSION0 sess;
    memset(&sess, 0, sizeof(sess));
    sess.flags = 1u; /* FWPM_SESSION_FLAG_DYNAMIC */
    HANDLE eng = NULL;
    DWORD rc = fnOpen(NULL, 10u, NULL, &sess, &eng);
    CHECK(rc == 0 && eng != NULL, "FwpmEngineOpen0 rc=0x%08lx", (unsigned long)rc);
    if (!eng) return;

    static const GUID kLayer = { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } };
    GUID fkey = { 0x1440cafe, 0x1440, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 1 } };

    const size_t n1 = 65536, n2 = 98304;
    WCHAR *w1 = (WCHAR *)malloc((n1 + 1) * sizeof(WCHAR));
    WCHAR *w2 = (WCHAR *)malloc((n2 + 1) * sizeof(WCHAR));
    if (w1 && w2) {
        for (size_t i = 0; i < n1; i++) w1[i] = L'F';
        w1[n1] = 0;
        for (size_t i = 0; i < n2; i++) w2[i] = L'D';
        w2[n2] = 0;

        T_FWPM_FILTER0 f;
        memset(&f, 0, sizeof(f));
        f.filterKey = fkey;
        f.displayData.name = w1;
        f.displayData.description = w2;
        f.layerKey = kLayer;
        f.action.type = 0x1002u; /* FWP_ACTION_PERMIT */
        UINT64 fid = 0;
        rc = fnAdd(eng, &f, NULL, &fid);
        CHECK(rc == 0 && fid != 0, "FwpmFilterAdd0(64K name, 96K desc) rc=0x%08lx", (unsigned long)rc);
        if (rc == 0) {
            T_FWPM_FILTER0 *fo = NULL;
            rc = fnGet(eng, &fkey, &fo);
            CHECK(rc == 0 && fo && fo->displayData.name && wcslen(fo->displayData.name) == n1 &&
                  fo->displayData.description && wcslen(fo->displayData.description) == n2,
                  "FwpmFilterGetByKey0(large strings) rc=0x%08lx", (unsigned long)rc);
            if (fo) fnFree((void **)&fo);
            fnDel(eng, &fkey);
        }

        /* Unreadable displayData.name -> FWP_E_INVALID_PARAMETER (0x80320035) */
        f.displayData.name = (WCHAR *)g_noacc;
        f.displayData.description = NULL;
        rc = fnAdd(eng, &f, NULL, &fid);
        CHECK(rc == 0x80320035u, "FwpmFilterAdd0(noacc name) rc=0x%08lx", (unsigned long)rc);
    }
    free(w1);
    free(w2);
    fnClose(eng);
}

/* ============================================================================
 * 3. src/wldap32.cpp — safe_read_cstr / safe_read_wstr reused in ber_printf
 * ============================================================================ */
typedef struct { ULONG bv_len; char *bv_val; } T_BERVAL;

static void test_wldap32(void)
{
    HMODULE m = LoadLibraryA("wldap32.dll");
    CHECK(m != NULL, "load wldap32.dll");
    if (!m) return;

    typedef void * (CDECL *pBerAlloc)(INT);
    typedef INT    (CDECL *pBerPrintf)(void *, const char *, ...);
    typedef INT    (CDECL *pBerFlatten)(void *, T_BERVAL **);
    typedef void   (CDECL *pBerFree)(void *, INT);
    typedef void   (CDECL *pBvFree)(T_BERVAL *);
    typedef WCHAR *(CDECL *pDn2UfnW)(WCHAR *);
    typedef void   (CDECL *pMemFreeW)(WCHAR *);

    pBerAlloc   fnAlloc  = (pBerAlloc)(void *)GetProcAddress(m, "ber_alloc_t");
    pBerPrintf  fnPrintf = (pBerPrintf)(void *)GetProcAddress(m, "ber_printf");
    pBerFlatten fnFlat   = (pBerFlatten)(void *)GetProcAddress(m, "ber_flatten");
    pBerFree    fnFree   = (pBerFree)(void *)GetProcAddress(m, "ber_free");
    pBvFree     fnBvFree = (pBvFree)(void *)GetProcAddress(m, "ber_bvfree");
    pDn2UfnW    fnDnW    = (pDn2UfnW)(void *)GetProcAddress(m, "ldap_dn2ufnW");
    pMemFreeW   fnMFreeW = (pMemFreeW)(void *)GetProcAddress(m, "ldap_memfreeW");
    CHECK(fnAlloc && fnPrintf && fnFlat && fnFree && fnBvFree && fnDnW && fnMFreeW, "wldap32 exports");
    if (!fnAlloc || !fnPrintf || !fnFlat || !fnFree || !fnBvFree) return;

    /* Reuse loop-scoped std::string in ber_printf: 64K then 96K (old_cap < len < 2*old_cap) */
    const size_t n1 = 65536, n2 = 98304;
    char *s1 = (char *)malloc(n1 + 1);
    char *s2 = (char *)malloc(n2 + 1);
    if (s1 && s2) {
        memset(s1, 'a', n1); s1[n1] = '\0';
        memset(s2, 'b', n2); s2[n2] = '\0';
        void *ber = fnAlloc(1);
        CHECK(ber != NULL, "ber_alloc_t");
        if (ber) {
            INT pr = fnPrintf(ber, "{ss}", s1, s2);
            CHECK(pr >= 0, "ber_printf({ss}, 64K, 96K) pr=%d", pr);
            char *vec[3] = { s1, s2, NULL };
            INT pv = fnPrintf(ber, "{v}", vec);
            CHECK(pv >= 0, "ber_printf({v}, 64K, 96K) pv=%d", pv);
            T_BERVAL *flat = NULL;
            INT fr = fnFlat(ber, &flat);
            CHECK(fr == 0 && flat != NULL && flat->bv_len > (ULONG)(n1 + n2) * 2,
                  "ber_flatten fr=%d len=%lu", fr, flat ? (unsigned long)flat->bv_len : 0ul);
            if (flat) fnBvFree(flat);
            CHECK(fnPrintf(ber, "{s}", (const char *)g_noacc) == -1, "ber_printf(noacc)");
            fnFree(ber, 1);
        }
    }
    free(s1);
    free(s2);

    if (fnDnW && fnMFreeW) {
        WCHAR *dn = (WCHAR *)malloc((n1 + 8) * sizeof(WCHAR));
        if (dn) {
            wcscpy(dn, L"cn=");
            for (size_t i = 0; i < n1; i++) dn[3 + i] = L'x';
            dn[3 + n1] = 0;
            WCHAR *ufn = fnDnW(dn);
            CHECK(ufn != NULL && wcslen(ufn) == n1 + 3 && wcsncmp(ufn, L"cn=", 3) == 0,
                  "ldap_dn2ufnW(64K) len=%zu", ufn ? wcslen(ufn) : 0u);
            if (ufn) fnMFreeW(ufn);
            free(dn);
        }
        CHECK(fnDnW((WCHAR *)g_noacc) == NULL, "ldap_dn2ufnW(noacc)");
    }
}

/* ============================================================================
 * 4. src/wlanapi.cpp — read_wlan_str large/reused + invalid ptr
 * ============================================================================ */
static void test_wlanapi(void)
{
    HMODULE hw = LoadLibraryA("wlanapi.dll");
    CHECK(hw != NULL, "load wlanapi.dll");
    if (!hw) return;

    typedef DWORD (WINAPI *pOpen)(DWORD, void *, DWORD *, HANDLE *);
    typedef DWORD (WINAPI *pClose)(HANDLE, void *);
    typedef DWORD (WINAPI *pSetSec)(HANDLE, DWORD, const WCHAR *);
    typedef DWORD (WINAPI *pGetSec)(HANDLE, DWORD, DWORD *, WCHAR **, DWORD *);
    typedef void  (WINAPI *pFree)(void *);

    pOpen   fnOpen   = (pOpen)(void *)GetProcAddress(hw, "WlanOpenHandle");
    pClose  fnClose  = (pClose)(void *)GetProcAddress(hw, "WlanCloseHandle");
    pSetSec fnSetSec = (pSetSec)(void *)GetProcAddress(hw, "WlanSetSecuritySettings");
    pGetSec fnGetSec = (pGetSec)(void *)GetProcAddress(hw, "WlanGetSecuritySettings");
    pFree   fnFree   = (pFree)(void *)GetProcAddress(hw, "WlanFreeMemory");
    CHECK(fnOpen && fnClose && fnSetSec && fnGetSec && fnFree, "wlanapi exports");
    if (!fnOpen || !fnClose || !fnSetSec || !fnGetSec || !fnFree) return;

    DWORD neg = 0;
    HANDLE cli = NULL;
    CHECK(fnOpen(2, NULL, &neg, &cli) == 0 && cli != NULL, "WlanOpenHandle");
    if (!cli) return;

    const size_t n1 = 65536, n2 = 98304;
    WCHAR *w1 = (WCHAR *)malloc((n1 + 1) * sizeof(WCHAR));
    WCHAR *w2 = (WCHAR *)malloc((n2 + 1) * sizeof(WCHAR));
    if (w1 && w2) {
        for (size_t i = 0; i < n1; i++) w1[i] = L'W';
        w1[n1] = 0;
        for (size_t i = 0; i < n2; i++) w2[i] = L'L';
        w2[n2] = 0;
        CHECK(fnSetSec(cli, 0, w1) == 0, "WlanSetSecuritySettings(64K)");
        CHECK(fnSetSec(cli, 0, w2) == 0, "WlanSetSecuritySettings(96K)");
        DWORD granted = 0, src = 0;
        WCHAR *got = NULL;
        CHECK(fnGetSec(cli, 0, &granted, &got, &src) == 0 && got != NULL && wcslen(got) == n2,
              "WlanGetSecuritySettings(96K) len=%zu", got ? wcslen(got) : 0u);
        if (got) fnFree(got);
        CHECK(fnSetSec(cli, 0, (const WCHAR *)g_noacc) == ERROR_INVALID_PARAMETER,
              "WlanSetSecuritySettings(noacc)");
    }
    free(w1);
    free(w2);
    fnClose(cli, NULL);
}

/* ============================================================================
 * 5. src/p123_com_classes.cpp — safe_read_wstr via DNWithString
 * ============================================================================ */
typedef struct DNWithStrVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AR)(void *);
    ULONG   (STDMETHODCALLTYPE *Rel)(void *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfoCount)(void *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (STDMETHODCALLTYPE *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (STDMETHODCALLTYPE *get_StringValue)(void *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *put_StringValue)(void *, BSTR);
    HRESULT (STDMETHODCALLTYPE *get_DNString)(void *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *put_DNString)(void *, BSTR);
} DNWithStrVtbl;
typedef struct DNWithStrIface { const DNWithStrVtbl *lpVtbl; } DNWithStrIface;

static void test_p123_com_classes(void)
{
    static const CLSID clsid_dnstr = { 0x334857CCu, 0xF934u, 0x11D2u, { 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1 } };
    static const IID   iid_dnstr   = { 0x370DF02Eu, 0xF934u, 0x11D2u, { 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1 } };
    DNWithStrIface *obj = NULL;
    HRESULT hr = CoCreateInstance(&clsid_dnstr, NULL, CLSCTX_INPROC_SERVER, &iid_dnstr, (void **)&obj);
    CHECK(hr == S_OK && obj != NULL, "CoCreateInstance(DNWithString) hr=0x%08lx", (unsigned long)hr);
    if (!obj) return;

    const UINT n1 = 65536u, n2 = 98304u;
    BSTR b1 = SysAllocStringLen(NULL, n1);
    BSTR b2 = SysAllocStringLen(NULL, n2);
    if (b1 && b2) {
        for (UINT i = 0; i < n1; i++) b1[i] = L'C';
        for (UINT i = 0; i < n2; i++) b2[i] = L'K';
        CHECK(obj->lpVtbl->put_StringValue(obj, b1) == S_OK, "put_StringValue(64K)");
        CHECK(obj->lpVtbl->put_StringValue(obj, b2) == S_OK, "put_StringValue(96K)");
        BSTR got = NULL;
        hr = obj->lpVtbl->get_StringValue(obj, &got);
        CHECK(hr == S_OK && got != NULL && SysStringLen(got) == n2 && got[0] == L'K' && got[n2 - 1] == L'K',
              "get_StringValue(96K) hr=0x%08lx len=%u", (unsigned long)hr, got ? SysStringLen(got) : 0u);
        if (got) SysFreeString(got);
        CHECK(obj->lpVtbl->put_StringValue(obj, (BSTR)g_noacc) == E_INVALIDARG, "put_StringValue(noacc)");
    }
    if (b1) SysFreeString(b1);
    if (b2) SysFreeString(b2);
    obj->lpVtbl->Rel(obj);
}

/* ============================================================================
 * 6. src/propsys.cpp — pb_subname large + invalid ptr
 * ============================================================================ */
typedef struct MemBag {
    const void *const *lpVtbl;
    LONG refs;
    LONG pt_x, pt_y;
} MemBag;

static HRESULT STDMETHODCALLTYPE mbag_qi(void *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPropertyBag)) {
        *o = s; InterlockedIncrement(&((MemBag *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mbag_ar(void *s) { return (ULONG)InterlockedIncrement(&((MemBag *)s)->refs); }
static ULONG STDMETHODCALLTYPE mbag_rel(void *s) { return (ULONG)InterlockedDecrement(&((MemBag *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mbag_read(void *s, LPCOLESTR name, VARIANT *v, IErrorLog *el)
{
    MemBag *b = (MemBag *)s;
    (void)el;
    size_t nlen = name ? wcslen(name) : 0;
    if (nlen >= 2 && wcscmp(name + nlen - 2, L".x") == 0) { v->vt = VT_I4; v->lVal = b->pt_x; return S_OK; }
    if (nlen >= 2 && wcscmp(name + nlen - 2, L".y") == 0) { v->vt = VT_I4; v->lVal = b->pt_y; return S_OK; }
    return E_FAIL;
}
static HRESULT STDMETHODCALLTYPE mbag_write(void *s, LPCOLESTR name, VARIANT *v)
{
    MemBag *b = (MemBag *)s;
    size_t nlen = name ? wcslen(name) : 0;
    if (nlen >= 2 && wcscmp(name + nlen - 2, L".x") == 0) { b->pt_x = v->lVal; return S_OK; }
    if (nlen >= 2 && wcscmp(name + nlen - 2, L".y") == 0) { b->pt_y = v->lVal; return S_OK; }
    return E_FAIL;
}
static const void *const g_mbag_vtbl[] = {
    (void *)mbag_qi, (void *)mbag_ar, (void *)mbag_rel, (void *)mbag_read, (void *)mbag_write
};

static void test_propsys(void)
{
    HMODULE hp = LoadLibraryA("propsys.dll");
    CHECK(hp != NULL, "load propsys.dll");
    if (!hp) return;

    typedef HRESULT (WINAPI *pPbWPt)(void *, LPCWSTR, const POINTL *);
    typedef HRESULT (WINAPI *pPbRPt)(void *, LPCWSTR, POINTL *);
    pPbWPt fnW = (pPbWPt)(void *)GetProcAddress(hp, "PSPropertyBag_WritePOINTL");
    pPbRPt fnR = (pPbRPt)(void *)GetProcAddress(hp, "PSPropertyBag_ReadPOINTL");
    CHECK(fnW && fnR, "propsys POINTL exports");
    if (!fnW || !fnR) return;

    MemBag bag = { g_mbag_vtbl, 1, 0, 0 };
    const size_t n = 65536;
    WCHAR *name = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    if (name) {
        for (size_t i = 0; i < n; i++) name[i] = L'P';
        name[n] = 0;
        POINTL in = { 77, 88 }, out = { 0, 0 };
        CHECK(fnW(&bag, name, &in) == S_OK, "PSPropertyBag_WritePOINTL(64K name)");
        CHECK(fnR(&bag, name, &out) == S_OK && out.x == 77 && out.y == 88,
              "PSPropertyBag_ReadPOINTL(64K name) (%ld,%ld)", (long)out.x, (long)out.y);
        CHECK(fnW(&bag, (LPCWSTR)g_noacc, &in) == E_INVALIDARG, "PSPropertyBag_WritePOINTL(noacc)");
        CHECK(fnR(&bag, (LPCWSTR)g_noacc, &out) == E_INVALIDARG, "PSPropertyBag_ReadPOINTL(noacc)");
        free(name);
    }
}

/* ============================================================================
 * 7. src/wbemdisp.cpp — probe_bstr_copy large + invalid ptr
 * ============================================================================ */
static void test_wbemdisp(void)
{
    static const CLSID clsid_swloc = { 0x76A64158u, 0xCB41u, 0x11D1u, { 0x8B, 0x02, 0x00, 0x60, 0x08, 0x06, 0xD9, 0xB6 } };
    IDispatch *swloc = NULL;
    HRESULT hr = CoCreateInstance(&clsid_swloc, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&swloc);
    CHECK(hr == S_OK && swloc != NULL, "CoCreateInstance(SWbemLocator) hr=0x%08lx", (unsigned long)hr);
    if (!swloc) return;

    LPOLESTR n_conn = (LPOLESTR)L"ConnectServer";
    DISPID id_conn = 0;
    CHECK(IDispatch_GetIDsOfNames(swloc, &IID_NULL, &n_conn, 1, 0, &id_conn) == S_OK, "GetIDs(ConnectServer)");
    VARIANT args[2]; VariantInit(&args[0]); VariantInit(&args[1]);
    args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"ROOT\\CIMV2");
    args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L".");
    DISPPARAMS dp = { args, NULL, 2, 0 };
    VARIANT rsvc; VariantInit(&rsvc);
    hr = IDispatch_Invoke(swloc, id_conn, &IID_NULL, 0, DISPATCH_METHOD, &dp, &rsvc, NULL, NULL);
    CHECK(hr == S_OK && rsvc.vt == VT_DISPATCH && rsvc.pdispVal != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && rsvc.vt == VT_DISPATCH && rsvc.pdispVal) {
        LPOLESTR n_eq = (LPOLESTR)L"ExecQuery";
        DISPID id_eq = 0;
        CHECK(IDispatch_GetIDsOfNames(rsvc.pdispVal, &IID_NULL, &n_eq, 1, 0, &id_eq) == S_OK, "GetIDs(ExecQuery)");

        /* Large 64K WQL query */
        const size_t pad = 65536;
        const WCHAR *base = L"SELECT * FROM Win32_OperatingSystem";
        size_t blen = wcslen(base);
        BSTR bq = SysAllocStringLen(NULL, (UINT)(blen + pad));
        if (bq) {
            memcpy(bq, base, blen * sizeof(WCHAR));
            for (size_t i = 0; i < pad; i++) bq[blen + i] = L' ';
            VARIANT qarg; VariantInit(&qarg);
            qarg.vt = VT_BSTR; qarg.bstrVal = bq;
            DISPPARAMS qdp = { &qarg, NULL, 1, 0 };
            VARIANT rset; VariantInit(&rset);
            hr = IDispatch_Invoke(rsvc.pdispVal, id_eq, &IID_NULL, 0, DISPATCH_METHOD, &qdp, &rset, NULL, NULL);
            CHECK(hr == S_OK && rset.vt == VT_DISPATCH && rset.pdispVal != NULL,
                  "ISWbemServices::ExecQuery(64K) hr=0x%08lx", (unsigned long)hr);
            VariantClear(&rset);
            SysFreeString(bq);
        }

        /* Unreadable BSTR must fail cleanly without AV */
        VARIANT badq; VariantInit(&badq);
        badq.vt = VT_BSTR; badq.bstrVal = (BSTR)g_noacc;
        DISPPARAMS bdp = { &badq, NULL, 1, 0 };
        VARIANT rbad; VariantInit(&rbad);
        hr = IDispatch_Invoke(rsvc.pdispVal, id_eq, &IID_NULL, 0, DISPATCH_METHOD, &bdp, &rbad, NULL, NULL);
        CHECK(FAILED(hr), "ISWbemServices::ExecQuery(noacc BSTR) hr=0x%08lx", (unsigned long)hr);
        VariantClear(&rbad);
    }
    VariantClear(&rsvc);
    VariantClear(&args[0]); VariantClear(&args[1]);
    IDispatch_Release(swloc);
}

/* ============================================================================
 * 8. src/opcservices.cpp — get_uri_raw_u16 large + 0xFFFFFFFE wrap guard
 * ============================================================================ */
typedef struct FakeUri {
    const void *const *lpVtbl;
    LONG refs;
    BSTR raw_ret;
} FakeUri;

static HRESULT STDMETHODCALLTYPE furi_qi(void *s, REFIID r, void **o)
{
    static const IID iid_iuri = { 0xA39EE748u, 0x6A27u, 0x4817u, { 0xA6, 0xF2, 0x13, 0x91, 0x4B, 0xEF, 0x58, 0x90 } };
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &iid_iuri)) {
        *o = s; InterlockedIncrement(&((FakeUri *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE furi_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeUri *)s)->refs); }
static ULONG STDMETHODCALLTYPE furi_rel(void *s) { return (ULONG)InterlockedDecrement(&((FakeUri *)s)->refs); }
static HRESULT STDMETHODCALLTYPE furi_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE furi_getraw(void *s, BSTR *out) { *out = ((FakeUri *)s)->raw_ret; return S_OK; }

static const void *const g_furi_vtbl[20] = {
    (void *)furi_qi, (void *)furi_ar, (void *)furi_rel,
    (void *)furi_stub, (void *)furi_stub, (void *)furi_stub, (void *)furi_stub,
    (void *)furi_stub, (void *)furi_stub, (void *)furi_stub, (void *)furi_stub,
    (void *)furi_stub, (void *)furi_stub, (void *)furi_stub, (void *)furi_stub,
    (void *)furi_stub, (void *)furi_stub, (void *)furi_stub, (void *)furi_getraw,
    (void *)furi_stub
};

typedef struct OpcFactoryVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AR)(void *);
    ULONG   (STDMETHODCALLTYPE *Rel)(void *);
    HRESULT (STDMETHODCALLTYPE *CreatePackageRootUri)(void *, void **);
    HRESULT (STDMETHODCALLTYPE *CreatePartUri)(void *, LPCWSTR, void **);
} OpcFactoryVtbl;
typedef struct OpcFactoryIface { const OpcFactoryVtbl *lpVtbl; } OpcFactoryIface;

typedef struct OpcPartUriVtbl {
    void *pad[28]; /* IUnknown(3) + IUri(25) */
    HRESULT (STDMETHODCALLTYPE *GetRelationshipsPartUri)(void *, void **);
    HRESULT (STDMETHODCALLTYPE *GetRelativeUri)(void *, void *, void **);
    HRESULT (STDMETHODCALLTYPE *CombinePartUri)(void *, void *, void **);
    HRESULT (STDMETHODCALLTYPE *ComparePartUri)(void *, void *, INT32 *);
} OpcPartUriVtbl;
typedef struct OpcPartUriIface { const OpcPartUriVtbl *lpVtbl; } OpcPartUriIface;

static void test_opcservices(void)
{
    static const CLSID clsid_opc = { 0x6B2D6BA0u, 0x9F3Eu, 0x4F27u, { 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E } };
    static const IID   iid_opcf  = { 0x6D0B4446u, 0xCD73u, 0x4AB3u, { 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54 } };
    OpcFactoryIface *fac = NULL;
    HRESULT hr = CoCreateInstance(&clsid_opc, NULL, CLSCTX_INPROC_SERVER, &iid_opcf, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(OpcFactory) hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    OpcPartUriIface *part = NULL;
    hr = fac->lpVtbl->CreatePartUri(fac, L"/word/document.xml", (void **)&part);
    CHECK(hr == S_OK && part != NULL, "CreatePartUri hr=0x%08lx", (unsigned long)hr);
    if (part) {
        /* 1. Large 64K relative URI via FakeUri (get_uri_raw_u16 frees the returned BSTR) */
        const UINT n = 65536u;
        BSTR big_uri = SysAllocStringLen(NULL, n);
        if (big_uri) {
            for (UINT i = 0; i < n; i++) big_uri[i] = L'a';
            FakeUri good = { g_furi_vtbl, 1, big_uri };
            void *comb = NULL;
            hr = part->lpVtbl->CombinePartUri(part, &good, &comb);
            CHECK(hr == S_OK && comb != NULL, "CombinePartUri(64K URI) hr=0x%08lx", (unsigned long)hr);
            if (comb) ((IUnknown *)comb)->lpVtbl->Release((IUnknown *)comb);
        }

        /* 2. Forged BSTR with byte_len == 0xFFFFFFFEu (i386 payload+2 wrap guard) */
        BYTE *forged = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (forged) {
            DWORD bad_cb = 0xFFFFFFFEu;
            memcpy(forged, &bad_cb, 4);
            FakeUri wrap = { g_furi_vtbl, 1, (BSTR)(forged + 4) };
            void *comb = NULL;
            hr = part->lpVtbl->CombinePartUri(part, &wrap, &comb);
            CHECK(hr == E_INVALIDARG && comb == NULL, "CombinePartUri(0xFFFFFFFE BSTR) hr=0x%08lx", (unsigned long)hr);
            VirtualFree(forged, 0, MEM_RELEASE);
        }
        ((IUnknown *)part)->lpVtbl->Release((IUnknown *)part);
    }
    fac->lpVtbl->Rel(fac);
}

/* ============================================================================
 * 9. src/dsound.cpp — Buffer::SetFX geometric dev->fx_jobs growth (64 buffers)
 * ============================================================================ */
static const GUID MY_IID_IDirectSoundBuffer8  = { 0x6825a449, 0x7524, 0x4d82, { 0x92, 0x0f, 0x50, 0xe3, 0x6a, 0xb3, 0xab, 0x1e } };
static const GUID MY_IID_IMediaObjectInPlace  = { 0x651b9ad0, 0x0fc7, 0x4aa9, { 0x95, 0x38, 0xd8, 0x99, 0x31, 0x01, 0x07, 0x41 } };
static const GUID MY_CLSID_TestAppFx          = { 0x1440d501, 0x1440, 0x4f01, { 0x81, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 } };

static volatile LONG g_appfx_in_type_calls = 0;

static HRESULT STDMETHODCALLTYPE appfx_qi(void *p, REFIID iid, void **out);
static ULONG   STDMETHODCALLTYPE appfx_ref(void *p) { (void)p; return 2; }
static HRESULT STDMETHODCALLTYPE appfx_set_type(void *p, DWORD idx, const void *pmt, DWORD flags)
{
    (void)p; (void)idx; (void)pmt; (void)flags;
    InterlockedIncrement(&g_appfx_in_type_calls);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE appfx_flush(void *p) { (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE appfx_process(void *p, ULONG n, BYTE *d, LONGLONG t, DWORD f)
{
    (void)p; (void)n; (void)d; (void)t; (void)f;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE appfx_create(void *p, IUnknown *o, REFIID iid, void **out)
{
    (void)o;
    return appfx_qi(p, iid, out);
}
static HRESULT STDMETHODCALLTYPE appfx_lock(void *p, BOOL f) { (void)p; (void)f; return S_OK; }

static const void *const g_appfx_mo_vtbl[24] = {
    [0] = (const void *)appfx_qi,  [1] = (const void *)appfx_ref, [2] = (const void *)appfx_ref,
    [8] = (const void *)appfx_set_type, [9] = (const void *)appfx_set_type,
    [17] = (const void *)appfx_flush
};
static const void *const g_appfx_ip_vtbl[6] = {
    [0] = (const void *)appfx_qi, [1] = (const void *)appfx_ref, [2] = (const void *)appfx_ref,
    [3] = (const void *)appfx_process
};
static const void *const g_appfx_cf_vtbl[5] = {
    [0] = (const void *)appfx_qi, [1] = (const void *)appfx_ref, [2] = (const void *)appfx_ref,
    [3] = (const void *)appfx_create, [4] = (const void *)appfx_lock
};
static struct { const void *const *mo, *const *ip, *const *cf; } g_appfx = {
    g_appfx_mo_vtbl, g_appfx_ip_vtbl, g_appfx_cf_vtbl
};
static HRESULT STDMETHODCALLTYPE appfx_qi(void *p, REFIID iid, void **out)
{
    (void)p;
    if (IsEqualGUID(iid, &MY_IID_IMediaObjectInPlace)) *out = (void *)&g_appfx.ip;
    else if (IsEqualGUID(iid, &IID_IClassFactory))     *out = (void *)&g_appfx.cf;
    else                                               *out = (void *)&g_appfx.mo;
    return S_OK;
}

static void test_dsound_setfx(void)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "load dsound.dll");
    if (!hds) return;
    typedef HRESULT (WINAPI *pCreate8)(LPCGUID, LPDIRECTSOUND8 *, LPUNKNOWN);
    pCreate8 fnCreate8 = (pCreate8)(void *)GetProcAddress(hds, "DirectSoundCreate8");
    CHECK(fnCreate8 != NULL, "DirectSoundCreate8 export");
    if (!fnCreate8) return;

    DWORD reg_cookie = 0;
    HRESULT hr = CoRegisterClassObject(&MY_CLSID_TestAppFx, (IUnknown *)&g_appfx.cf,
                                       CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject(TestAppFx) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK) return;

    IDirectSound8 *ds = NULL;
    hr = fnCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    if (!ds) { CoRevokeClassObject(reg_cookie); return; }
    IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY);

    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;

    DSBUFFERDESC d;
    memset(&d, 0, sizeof(d));
    d.dwSize = sizeof(d);
    d.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_LOCSOFTWARE;
    d.dwBufferBytes = wf.nAvgBytesPerSec / 4; /* 250 ms (>= DSBSIZE_FX_MIN 150 ms) */
    d.lpwfxFormat = &wf;

    DSEFFECTDESC ed;
    memset(&ed, 0, sizeof(ed));
    ed.dwSize = sizeof(ed);
    ed.guidDSFXClass = MY_CLSID_TestAppFx;

    /* Application DMO sets inplace != NULL -> allocates fxdata and grows dev->fx_jobs for k = 1..NBUF */
    enum { NBUF = 64 };
    InterlockedExchange(&g_appfx_in_type_calls, 0);
    IDirectSoundBuffer8 *bufs[NBUF];
    memset(bufs, 0, sizeof(bufs));
    int ok_cnt = 0;
    for (int i = 0; i < NBUF; i++) {
        IDirectSoundBuffer *b = NULL;
        hr = IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL);
        if (hr != DS_OK || !b) {
            CHECK(0, "CreateSoundBuffer[%d] hr=0x%08lx", i, (unsigned long)hr);
            break;
        }
        hr = IDirectSoundBuffer_QueryInterface(b, &MY_IID_IDirectSoundBuffer8, (void **)&bufs[i]);
        IDirectSoundBuffer_Release(b);
        if (hr != DS_OK || !bufs[i]) {
            CHECK(0, "QI IDirectSoundBuffer8[%d] hr=0x%08lx", i, (unsigned long)hr);
            break;
        }
        DWORD res = 0;
        hr = IDirectSoundBuffer8_SetFX(bufs[i], 1, &ed, &res);
        if (hr == DS_OK && (res == DSFXR_LOCSOFTWARE || res == DSFXR_PRESENT)) {
            ok_cnt++;
        } else {
            CHECK(0, "SetFX[%d] hr=0x%08lx res=%lu", i, (unsigned long)hr, (unsigned long)res);
            break;
        }
    }
    CHECK(ok_cnt == NBUF, "SetFX(app DMO) succeeded on %d/%d buffers", ok_cnt, (int)NBUF);
    CHECK(g_appfx_in_type_calls >= NBUF * 2, "app DMO SetInput/OutputType called %ld times", (long)g_appfx_in_type_calls);

    for (int i = 0; i < NBUF; i++) {
        if (bufs[i]) {
            CHECK(IDirectSoundBuffer8_SetFX(bufs[i], 0, NULL, NULL) == DS_OK, "SetFX(0) [%d]", i);
            IDirectSoundBuffer8_Release(bufs[i]);
        }
    }
    IDirectSound8_Release(ds);
    CoRevokeClassObject(reg_cookie);
}

int main(void)
{
    g_noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro    = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noacc != NULL && g_ro != NULL, "VirtualAlloc guard pages");
    if (!g_noacc || !g_ro) return 1;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_msi_api();
    test_fwpuclnt();
    test_wldap32();
    test_wlanapi();
    test_p123_com_classes();
    test_propsys();
    test_wbemdisp();
    test_opcservices();
    test_dsound_setfx();

    CoUninitialize();
    VirtualFree(g_noacc, 0, MEM_RELEASE);
    VirtualFree(g_ro, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_SIB_STR_CPP_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_STR_CPP_1440 OK\n");
    return 0;
}
