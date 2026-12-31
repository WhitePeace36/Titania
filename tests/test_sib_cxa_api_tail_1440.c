/*
 * Regression test for w1440-sib-cxa-api-tail:
 * Verifies per-call-site cached builtin lookups (zero slot aliasing, race-free
 * lazy init, zero behavioral regression) across crypt_message, lzexpand,
 * eventlog, activeds, ole32_ole1, ole32_propset, ole32_comcat, newdev, loadperf.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <comcat.h>
#include <wincrypt.h>
#include <lzexpand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { InterlockedIncrement(&g_fail); fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

/* ---- 1. crypt_message (CryptHashMessage / CryptVerifyMessageHash / CryptVerifyDetachedMessageHash) ---- */
static void test_crypt_message(void)
{
    const BYTE msg[] = "cached-builtin-crypt-message-payload";
    const BYTE *arr[1] = { msg };
    DWORD sz[1] = { (DWORD)(sizeof(msg) - 1) };

    CRYPT_HASH_MESSAGE_PARA hp;
    memset(&hp, 0, sizeof(hp));
    hp.cbSize = sizeof(hp);
    hp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    hp.HashAlgorithm.pszObjId = (LPSTR)"2.16.840.1.101.3.4.2.1"; /* SHA-256 */

    for (int iter = 0; iter < 3; iter++) {
        DWORD blob_len = 0;
        /* Size-only query hits CryptMsgCalculateEncodedLength */
        BOOL ok = CryptHashMessage(&hp, FALSE, 1, arr, sz, NULL, &blob_len, NULL, NULL);
        CHECK(ok && blob_len > 0, "CryptHashMessage size query iter=%d err=%lu", iter, (unsigned long)GetLastError());
        if (!ok || !blob_len) return;

        BYTE *blob = (BYTE *)calloc(1, blob_len + 64);
        DWORD actual = blob_len + 64;
        BYTE digest[64] = {0};
        DWORD dlen = sizeof(digest);
        ok = CryptHashMessage(&hp, FALSE, 1, arr, sz, blob, &actual, digest, &dlen);
        CHECK(ok && actual > 0 && dlen == 32, "CryptHashMessage encode iter=%d ok=%d actual=%lu dlen=%lu",
              iter, ok, (unsigned long)actual, (unsigned long)dlen);

        BYTE dec[128] = {0};
        DWORD declen = sizeof(dec);
        BYTE vdigest[64] = {0};
        DWORD vdlen = sizeof(vdigest);
        ok = CryptVerifyMessageHash(&hp, blob, actual, dec, &declen, vdigest, &vdlen);
        CHECK(ok && declen == sz[0] && memcmp(dec, msg, sz[0]) == 0 && vdlen == 32 && memcmp(digest, vdigest, 32) == 0,
              "CryptVerifyMessageHash iter=%d ok=%d declen=%lu", iter, ok, (unsigned long)declen);
        free(blob);

        /* Detached hash roundtrip */
        DWORD det_len = 0;
        ok = CryptHashMessage(&hp, TRUE, 1, arr, sz, NULL, &det_len, NULL, NULL);
        CHECK(ok && det_len > 0, "CryptHashMessage detached size iter=%d", iter);
        if (ok && det_len) {
            BYTE *dblob = (BYTE *)calloc(1, det_len + 64);
            DWORD dact = det_len + 64;
            ok = CryptHashMessage(&hp, TRUE, 1, arr, sz, dblob, &dact, NULL, NULL);
            CHECK(ok && dact > 0, "CryptHashMessage detached encode iter=%d", iter);
            BYTE dv[64] = {0};
            DWORD dvl = sizeof(dv);
            ok = CryptVerifyDetachedMessageHash(&hp, dblob, dact, 1, arr, sz, dv, &dvl);
            CHECK(ok && dvl == 32 && memcmp(dv, digest, 32) == 0, "CryptVerifyDetachedMessageHash iter=%d ok=%d", iter, ok);
            free(dblob);
        }
    }
}

/* ---- 2. lzexpand (OpenFile, LZOpenFileA, LZCopy, LZSeek, LZRead, LZClose, GetExpandedNameW) ---- */
static void test_lzexpand(int tag)
{
    char dir[MAX_PATH] = {0}, src[MAX_PATH] = {0}, dst[MAX_PATH] = {0};
    DWORD n = GetTempPathA(sizeof(dir), dir);
    CHECK(n > 0 && n < sizeof(dir) - 64, "GetTempPathA");
    snprintf(src, sizeof(src), "%ssib_lz_src_%lu_%d.dat", dir, (unsigned long)GetCurrentProcessId(), tag);
    snprintf(dst, sizeof(dst), "%ssib_lz_dst_%lu_%d.dat", dir, (unsigned long)GetCurrentProcessId(), tag);

    const char payload[] = "LZExpand cached builtin lookup verification payload 1234567890!";
    OFSTRUCT ofs;
    memset(&ofs, 0, sizeof(ofs));
    HFILE hf = OpenFile(src, &ofs, OF_CREATE | OF_READWRITE);
    CHECK(hf != HFILE_ERROR, "OpenFile OF_CREATE err=%lu", (unsigned long)GetLastError());
    if (hf != HFILE_ERROR) {
        DWORD wr = 0;
        CHECK(WriteFile((HANDLE)(INT_PTR)hf, payload, (DWORD)(sizeof(payload) - 1), &wr, NULL) && wr == sizeof(payload) - 1,
              "WriteFile src");
        CloseHandle((HANDLE)(INT_PTR)hf);
    }

    OFSTRUCT ofs_parse;
    memset(&ofs_parse, 0, sizeof(ofs_parse));
    CHECK(OpenFile(src, &ofs_parse, OF_PARSE) != HFILE_ERROR, "OpenFile OF_PARSE");

    OFSTRUCT ofs_s, ofs_d;
    memset(&ofs_s, 0, sizeof(ofs_s));
    memset(&ofs_d, 0, sizeof(ofs_d));
    INT lz_src = LZOpenFileA(src, &ofs_s, OF_READ);
    INT lz_dst = LZOpenFileA(dst, &ofs_d, OF_CREATE | OF_READWRITE);
    CHECK(lz_src >= 0 && lz_dst >= 0, "LZOpenFileA src=%d dst=%d", lz_src, lz_dst);
    if (lz_src >= 0 && lz_dst >= 0) {
        LONG copied = LZCopy(lz_src, lz_dst);
        CHECK(copied == (LONG)(sizeof(payload) - 1), "LZCopy copied=%ld", (long)copied);
        CHECK(LZSeek(lz_dst, 0, 0) == 0, "LZSeek(0)");
        char buf[128] = {0};
        INT got = LZRead(lz_dst, buf, (INT)(sizeof(payload) - 1));
        CHECK(got == (INT)(sizeof(payload) - 1) && memcmp(buf, payload, sizeof(payload) - 1) == 0,
              "LZRead got=%d", got);
    }
    if (lz_src >= 0) LZClose(lz_src);
    if (lz_dst >= 0) LZClose(lz_dst);

    WCHAR wsrc[MAX_PATH] = {0}, wexp[MAX_PATH] = {0};
    MultiByteToWideChar(CP_ACP, 0, src, -1, wsrc, MAX_PATH);
    INT gr = GetExpandedNameW(wsrc, wexp);
    CHECK(gr >= 0 && wexp[0] != 0, "GetExpandedNameW r=%d", gr);

    OFSTRUCT ofs_del;
    memset(&ofs_del, 0, sizeof(ofs_del));
    CHECK(OpenFile(src, &ofs_del, OF_DELETE) != HFILE_ERROR, "OpenFile OF_DELETE src");
    memset(&ofs_del, 0, sizeof(ofs_del));
    CHECK(OpenFile(dst, &ofs_del, OF_DELETE) != HFILE_ERROR, "OpenFile OF_DELETE dst");
}

/* ---- 3. eventlog (OpenEventLogW, RegisterEventSourceW, ReportEventW, BackupEventLogW) ---- */
static void test_eventlog(void)
{
    HANDLE hsrc = RegisterEventSourceW(NULL, L"TitaniaSibCxa1440");
    CHECK(hsrc != NULL, "RegisterEventSourceW err=%lu", (unsigned long)GetLastError());
    if (hsrc) {
        LPCWSTR strs[1] = { L"sib-cxa-api-tail-event" };
        CHECK(ReportEventW(hsrc, EVENTLOG_INFORMATION_TYPE, 0, 0x1001, NULL, 1, 0, strs, NULL),
              "ReportEventW err=%lu", (unsigned long)GetLastError());
        CHECK(DeregisterEventSource(hsrc), "DeregisterEventSource");
    }

    HANDLE hlog = OpenEventLogW(NULL, L"Application");
    CHECK(hlog != NULL, "OpenEventLogW err=%lu", (unsigned long)GetLastError());
    if (hlog) {
        WCHAR dir[MAX_PATH] = {0}, bak[MAX_PATH] = {0};
        GetTempPathW(MAX_PATH, dir);
        _snwprintf(bak, MAX_PATH, L"%ssib_evt_%lu.evt", dir, (unsigned long)GetCurrentProcessId());
        DeleteFileW(bak);
        BOOL ok = BackupEventLogW(hlog, bak);
        CHECK(ok, "BackupEventLogW err=%lu", (unsigned long)GetLastError());
        DeleteFileW(bak);
        CHECK(CloseEventLog(hlog), "CloseEventLog");
    }
}

/* ---- 4. activeds (AdsTypeToPropVariant / PropVariantToAdsType: UTC_TIME, OCTET_STRING, multi-val) ---- */
typedef struct { DWORD dwLength; BYTE *lpValue; } TT_ADS_OCTET;
typedef struct {
    DWORD dwType;
    DWORD _pad;
    union {
        WCHAR *strVal;
        DWORD Boolean;
        LONG Integer;
        TT_ADS_OCTET OctetString;
        SYSTEMTIME UTCTime;
        int64_t LargeInteger;
        BYTE raw[16];
    };
} TT_ADSVALUE;

static void test_activeds(void)
{
    HMODULE hmod = LoadLibraryA("activeds.dll");
    CHECK(hmod != NULL, "LoadLibraryA(activeds.dll)");
    if (!hmod) return;
    typedef HRESULT (WINAPI *a2v_t)(TT_ADSVALUE *, DWORD, VARIANT *);
    typedef HRESULT (WINAPI *v2a_t)(VARIANT *, DWORD, TT_ADSVALUE **, DWORD *);
    typedef BOOL (WINAPI *free_vals_t)(TT_ADSVALUE *, DWORD);
    typedef BOOL (WINAPI *free_mem_t)(void *);
    a2v_t a2v = (a2v_t)GetProcAddress(hmod, "AdsTypeToPropVariant");
    v2a_t v2a = (v2a_t)GetProcAddress(hmod, "PropVariantToAdsType");
    free_vals_t free_vals = (free_vals_t)GetProcAddress(hmod, "AdsFreeAdsValues");
    free_mem_t free_mem = (free_mem_t)GetProcAddress(hmod, "FreeADsMem");
    CHECK(a2v && v2a && free_vals && free_mem, "activeds exports");
    if (!a2v || !v2a || !free_vals || !free_mem) { FreeLibrary(hmod); return; }

    /* Octet string + UTC time roundtrip */
    BYTE oct[5] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x42 };
    TT_ADSVALUE vals[2];
    memset(vals, 0, sizeof(vals));
    vals[0].dwType = 8; /* ADSTYPE_OCTET_STRING */
    vals[0].OctetString.dwLength = sizeof(oct);
    vals[0].OctetString.lpValue = oct;
    vals[1].dwType = 9; /* ADSTYPE_UTC_TIME */
    vals[1].UTCTime.wYear = 2026;
    vals[1].UTCTime.wMonth = 6;
    vals[1].UTCTime.wDay = 15;
    vals[1].UTCTime.wHour = 12;
    vals[1].UTCTime.wMinute = 30;

    VARIANT v_oct;
    VariantInit(&v_oct);
    CHECK(a2v(&vals[0], 1, &v_oct) == S_OK && v_oct.vt == (VT_ARRAY | VT_UI1), "AdsTypeToPropVariant octet");

    VARIANT v_dt;
    VariantInit(&v_dt);
    CHECK(a2v(&vals[1], 1, &v_dt) == S_OK && v_dt.vt == VT_DATE, "AdsTypeToPropVariant utc");

    /* Multi-value array (exercises SafeArrayPutElement + SafeArrayCreateVector) */
    VARIANT v_multi;
    VariantInit(&v_multi);
    CHECK(a2v(vals, 2, &v_multi) == S_OK && v_multi.vt == (VT_ARRAY | VT_VARIANT), "AdsTypeToPropVariant multi");
    VariantClear(&v_multi);

    /* PropVariantToAdsType back for both octet & date */
    VARIANT in_vars[2] = { v_oct, v_dt };
    TT_ADSVALUE *out_vals = NULL;
    DWORD out_cnt = 0;
    HRESULT hr = v2a(in_vars, 2, &out_vals, &out_cnt);
    CHECK(hr == S_OK && out_cnt == 2 && out_vals != NULL, "PropVariantToAdsType hr=0x%lx cnt=%lu",
          (unsigned long)hr, (unsigned long)out_cnt);
    if (hr == S_OK && out_vals && out_cnt == 2) {
        CHECK(out_vals[0].dwType == 8 && out_vals[0].OctetString.dwLength == 5 &&
              memcmp(out_vals[0].OctetString.lpValue, oct, 5) == 0, "octet roundtrip");
        CHECK(out_vals[1].dwType == 9 && out_vals[1].UTCTime.wYear == 2026 &&
              out_vals[1].UTCTime.wMonth == 6 && out_vals[1].UTCTime.wDay == 15, "utc roundtrip");
        free_vals(out_vals, out_cnt);
        free_mem(out_vals);
    }
    VariantClear(&v_oct);
    VariantClear(&v_dt);
    FreeLibrary(hmod);
}

/* ---- 5. ole32_ole1 + ole32_propset + ole32_comcat ---- */
static const CLSID TT_CLSID_ManualResetEvent =
    { 0x0000032C, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const IID TT_IID_ISynchronize =
    { 0x00000030, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const FMTID TT_FMTID_TestAnsi =
    { 0x6A1B2C3D, 0x1440, 0x4E5F, { 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 } };

static void test_ole32_ole1(void)
{
    HMODULE hole32 = GetModuleHandleA("ole32.dll");
    typedef HRESULT (WINAPI *cqro_t)(IUnknown *);
    typedef HRESULT (WINAPI *wos_t)(IStorage *, void *, DWORD, IStream **);
    typedef HRESULT (WINAPI *ros_t)(IStorage *, DWORD *, DWORD *, DWORD *, IMoniker **, IStream **);
    cqro_t pCoQueryReleaseObject = (cqro_t)GetProcAddress(hole32, "CoQueryReleaseObject");
    wos_t pWriteOleStg = (wos_t)GetProcAddress(hole32, "WriteOleStg");
    ros_t pReadOleStg = (ros_t)GetProcAddress(hole32, "ReadOleStg");
    CHECK(pCoQueryReleaseObject && pWriteOleStg && pReadOleStg, "ole32_ole1 exports");

    IMoniker *mk1 = NULL, *mk2 = NULL, *mk3 = NULL, *comp12 = NULL, *comp = NULL, *rel = NULL;
    CHECK(CreateFileMoniker(L"C:\\sib_a", &mk1) == S_OK && mk1, "CreateFileMoniker 1");
    CHECK(CreateItemMoniker(L"!", L"item1", &mk2) == S_OK && mk2, "CreateItemMoniker 1");
    CHECK(CreateItemMoniker(L"!", L"item2", &mk3) == S_OK && mk3, "CreateItemMoniker 2");
    if (mk1 && mk2 && mk3) {
        if (pCoQueryReleaseObject) CHECK(pCoQueryReleaseObject((IUnknown *)mk1) == S_OK, "CoQueryReleaseObject file moniker");
        CHECK(CreateGenericComposite(mk1, mk2, &comp12) == S_OK && comp12, "CreateGenericComposite 1");
        if (comp12) {
            CHECK(CreateGenericComposite(comp12, mk3, &comp) == S_OK && comp, "CreateGenericComposite 2");
            if (comp) {
                HRESULT hr = MonikerRelativePathTo(mk1, comp, &rel, TRUE);
                CHECK(SUCCEEDED(hr) && rel != NULL, "MonikerRelativePathTo hr=0x%lx", (unsigned long)hr);
                if (rel) IMoniker_Release(rel);
                IMoniker_Release(comp);
            }
            IMoniker_Release(comp12);
        }
    }

    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    CHECK(CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK && lb, "CreateILockBytesOnHGlobal");
    if (lb) {
        CHECK(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK && stg,
              "StgCreateDocfileOnILockBytes");
        if (stg) {
            if (pCoQueryReleaseObject) CHECK(pCoQueryReleaseObject((IUnknown *)stg) == S_OK, "CoQueryReleaseObject docfile");
            IStream *stm = NULL;
            if (pWriteOleStg) CHECK(pWriteOleStg(stg, NULL, 0, &stm) == S_OK, "WriteOleStg");
            if (stm) IStream_Release(stm);
            DWORD fl = 99;
            if (pReadOleStg) CHECK(pReadOleStg(stg, &fl, NULL, NULL, NULL, NULL) == S_OK, "ReadOleStg");
            IStorage_Release(stg);
        }
        ILockBytes_Release(lb);
    }
    if (mk1) IMoniker_Release(mk1);
    if (mk2) IMoniker_Release(mk2);
    if (mk3) IMoniker_Release(mk3);
}

static void test_ole32_propset_ansi(void)
{
    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    IPropertySetStorage *pss = NULL;
    IPropertyStorage *ps = NULL;
    CHECK(CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK && lb, "propset lb");
    if (!lb) return;
    CHECK(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK && stg, "propset stg");
    if (stg) {
        CHECK(StgCreatePropSetStg(stg, 0, &pss) == S_OK && pss, "StgCreatePropSetStg");
        if (pss) {
            /* PROPSETFLAG_ANSI forces acp() / mb_to_u() / u_to_mb() cached paths */
            HRESULT hr = IPropertySetStorage_Create(pss, &TT_FMTID_TestAnsi, NULL, PROPSETFLAG_ANSI,
                                                    STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
            CHECK(hr == S_OK && ps, "PropSet Create ANSI hr=0x%lx", (unsigned long)hr);
            if (ps) {
                PROPSPEC spec;
                spec.ulKind = PRSPEC_PROPID;
                spec.propid = 2;
                PROPVARIANT pv;
                PropVariantInit(&pv);
                pv.vt = VT_LPWSTR;
                pv.pwszVal = L"CachedAnsiPropValue";
                hr = IPropertyStorage_WriteMultiple(ps, 1, &spec, &pv, 2);
                CHECK(hr == S_OK, "WriteMultiple ANSI hr=0x%lx", (unsigned long)hr);

                PROPID pid = 2;
                LPOLESTR pname = L"MyAnsiPropName";
                hr = IPropertyStorage_WritePropertyNames(ps, 1, &pid, &pname);
                CHECK(hr == S_OK, "WritePropertyNames ANSI hr=0x%lx", (unsigned long)hr);

                CHECK(IPropertyStorage_Commit(ps, STGC_DEFAULT) == S_OK, "Commit ANSI");

                PROPVARIANT out_pv;
                PropVariantInit(&out_pv);
                hr = IPropertyStorage_ReadMultiple(ps, 1, &spec, &out_pv);
                CHECK(hr == S_OK && ((out_pv.vt == VT_LPSTR && strcmp(out_pv.pszVal, "CachedAnsiPropValue") == 0) ||
                                     (out_pv.vt == VT_LPWSTR && wcscmp(out_pv.pwszVal, L"CachedAnsiPropValue") == 0)),
                      "ReadMultiple ANSI hr=0x%lx vt=%u", (unsigned long)hr, (unsigned)out_pv.vt);
                PropVariantClear(&out_pv);

                LPOLESTR out_name = NULL;
                hr = IPropertyStorage_ReadPropertyNames(ps, 1, &pid, &out_name);
                CHECK(hr == S_OK && out_name && _wcsicmp(out_name, L"MyAnsiPropName") == 0,
                      "ReadPropertyNames ANSI hr=0x%lx", (unsigned long)hr);
                if (out_name) CoTaskMemFree(out_name);
                IPropertyStorage_Release(ps);
            }
            IPropertySetStorage_Release(pss);
        }
        IStorage_Release(stg);
    }
    ILockBytes_Release(lb);
}

static void test_ole32_comcat(void)
{
    /* ManualResetEvent: exercises CreateEventW, SetEvent, ResetEvent, CloseHandle, CoWaitForMultipleHandles.
     * Proves Signal (SetEvent) and Reset (ResetEvent) and destructor (CloseHandle) do NOT alias slots! */
    ISynchronize *sync = NULL;
    HRESULT hr = CoCreateInstance(&TT_CLSID_ManualResetEvent, NULL, CLSCTX_INPROC_SERVER,
                                  &TT_IID_ISynchronize, (void **)&sync);
    CHECK(hr == S_OK && sync != NULL, "CoCreateInstance ManualResetEvent hr=0x%lx", (unsigned long)hr);
    if (sync) {
        /* Initially nonsignaled -> Wait(0) times out */
        hr = ISynchronize_Wait(sync, 0, 0);
        CHECK(hr == RPC_S_CALLPENDING || FAILED(hr), "ManualResetEvent initial Wait(0) hr=0x%lx", (unsigned long)hr);
        /* Signal -> Wait(0) succeeds */
        CHECK(ISynchronize_Signal(sync) == S_OK, "ManualResetEvent Signal");
        CHECK(ISynchronize_Wait(sync, 0, 50) == S_OK, "ManualResetEvent Wait after Signal");
        /* Reset -> Wait(0) times out again (would fail if Reset aliased SetEvent!) */
        CHECK(ISynchronize_Reset(sync) == S_OK, "ManualResetEvent Reset");
        hr = ISynchronize_Wait(sync, 0, 0);
        CHECK(hr == RPC_S_CALLPENDING || FAILED(hr), "ManualResetEvent Wait after Reset hr=0x%lx", (unsigned long)hr);
        ISynchronize_Release(sync);
    }

    /* StdComponentCategoriesMgr: exercises RegCreateKeyExW/Open/Query/Close, IIDFromString, StringFromGUID2 */
    ICatRegister *reg = NULL;
    hr = CoCreateInstance(&CLSID_StdComponentCategoriesMgr, NULL, CLSCTX_INPROC_SERVER,
                          &IID_ICatRegister, (void **)&reg);
    CHECK(hr == S_OK && reg != NULL, "CoCreateInstance StdComponentCategoriesMgr hr=0x%lx", (unsigned long)hr);
    if (reg) {
        CATID cat = { 0x1440CAFE, 0x1234, 0x5678, { 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89 } };
        CATEGORYINFO ci;
        memset(&ci, 0, sizeof(ci));
        ci.catid = cat;
        ci.lcid = 0x0409;
        wcscpy(ci.szDescription, L"SibCxa1440Cat");
        CHECK(ICatRegister_RegisterCategories(reg, 1, &ci) == S_OK, "RegisterCategories");

        ICatInformation *info = NULL;
        CHECK(ICatRegister_QueryInterface(reg, &IID_ICatInformation, (void **)&info) == S_OK && info, "QI ICatInformation");
        if (info) {
            LPWSTR desc = NULL;
            hr = ICatInformation_GetCategoryDesc(info, &cat, 0x0409, &desc);
            CHECK(hr == S_OK && desc && wcscmp(desc, L"SibCxa1440Cat") == 0, "GetCategoryDesc hr=0x%lx", (unsigned long)hr);
            if (desc) CoTaskMemFree(desc);

            IEnumCATEGORYINFO *en = NULL;
            hr = ICatInformation_EnumCategories(info, 0x0409, &en);
            CHECK(hr == S_OK && en, "EnumCategories hr=0x%lx", (unsigned long)hr);
            if (en) IEnumCATEGORYINFO_Release(en);
            ICatInformation_Release(info);
        }
        CHECK(ICatRegister_UnRegisterCategories(reg, 1, &cat) == S_OK, "UnRegisterCategories");
        ICatRegister_Release(reg);
    }
}

/* ---- 6. newdev + loadperf ---- */
static void test_newdev_and_loadperf(void)
{
    HMODULE hnd = LoadLibraryA("newdev.dll");
    CHECK(hnd != NULL, "LoadLibraryA(newdev.dll)");
    if (hnd) {
        typedef BOOL (WINAPI *di_a_t)(HWND, LPCSTR, DWORD, BOOL *);
        di_a_t fn = (di_a_t)GetProcAddress(hnd, "DiInstallDriverA");
        CHECK(fn != NULL, "GetProcAddress(DiInstallDriverA)");
        if (fn) {
            BOOL reboot = TRUE;
            SetLastError(0);
            BOOL ok = fn(NULL, "C:\\nonexistent_sib_cxa_1440.inf", 0, &reboot);
            CHECK(!ok && GetLastError() != 0 && reboot == FALSE,
                  "DiInstallDriverA nonexistent ok=%d err=%lu", ok, (unsigned long)GetLastError());
        }
        FreeLibrary(hnd);
    }

    HMODULE hlp = LoadLibraryA("loadperf.dll");
    CHECK(hlp != NULL, "LoadLibraryA(loadperf.dll)");
    if (hlp) {
        typedef DWORD (WINAPI *lp_w_t)(LPCWSTR, BOOL);
        lp_w_t fn = (lp_w_t)GetProcAddress(hlp, "UnloadPerfCounterTextStringsW");
        CHECK(fn != NULL, "GetProcAddress(UnloadPerfCounterTextStringsW)");
        if (fn) {
            DWORD rc = fn(L"x NonexistentSibCxa1440Svc", TRUE);
            CHECK(rc != 0, "UnloadPerfCounterTextStringsW nonexistent rc=%lu", (unsigned long)rc);
        }
        FreeLibrary(hlp);
    }
}

/* ---- 7. Multi-threaded stress across cached slots ---- */
static DWORD WINAPI stress_worker(LPVOID arg)
{
    int id = (int)(INT_PTR)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (int i = 0; i < 4; i++) {
        test_crypt_message();
        test_lzexpand(id * 16 + i + 1);
        test_activeds();
        test_ole32_propset_ansi();

        ISynchronize *sync = NULL;
        if (CoCreateInstance(&TT_CLSID_ManualResetEvent, NULL, CLSCTX_INPROC_SERVER,
                             &TT_IID_ISynchronize, (void **)&sync) == S_OK && sync) {
            CHECK(ISynchronize_Signal(sync) == S_OK, "mt Signal");
            CHECK(ISynchronize_Wait(sync, 0, 50) == S_OK, "mt Wait");
            CHECK(ISynchronize_Reset(sync) == S_OK, "mt Reset");
            ISynchronize_Release(sync);
        }
    }
    CoUninitialize();
    return 0;
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    test_crypt_message();
    test_lzexpand(0);
    test_eventlog();
    test_activeds();
    test_ole32_ole1();
    test_ole32_propset_ansi();
    test_ole32_comcat();
    test_newdev_and_loadperf();

    HANDLE th[4];
    for (int i = 0; i < 4; i++)
        th[i] = CreateThread(NULL, 0, stress_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 30000) == WAIT_OBJECT_0, "join thread %d", i);
            CloseHandle(th[i]);
        }
    }
    CoUninitialize();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_SIB_CXA_API_TAIL_1440 FAIL (%ld passed, %ld failed)\n", (long)g_pass, (long)g_fail);
        return 1;
    }
    printf("TEST_SIB_CXA_API_TAIL_1440 OK (%ld checks)\n", (long)g_pass);
    return 0;
}
