/*
 * Wave 1177: Pass 2 Class 1A / Class 2 sibling fixes regression test.
 *   - CertEnumSystemStore / CertEnumSystemStoreLocation / CertEnumPhysicalStore /
 *     CryptEnumKeyIdentifierProperties / CryptSetAsyncParam / CryptCloseAsyncHandle /
 *     I_CryptCreateLruCache / I_CryptWalkAllLruCacheEntries:
 *       unmapped callback pointer rejection & post-unmap safety + valid round-trips
 *   - OleConvertOLESTREAMToIStorageEx: unmapped lpstbl / lpstbl->Get rejection
 *   - WintrustLoadFunctionPointers (wt_alloc / wt_free) & TrustFreeDecode:
 *       valid alloc/free + NULL / unmapped / stack pointer safety
 */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <ole2.h>

static int g_fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, msg, (unsigned long)GetLastError()); g_fails++; } \
} while (0)

#define BAD_FN ((void *)(ULONG_PTR)0x1000)

/* ---- CertEnumSystemStore ---- */
static int g_sys_count;
static BOOL g_sys_stop;
static BOOL WINAPI sys_store_cb(const void *pvSystemStore, DWORD dwFlags,
                                PCERT_SYSTEM_STORE_INFO pStoreInfo,
                                void *pvReserved, void *pvArg)
{
    (void)pvSystemStore; (void)dwFlags; (void)pStoreInfo; (void)pvReserved; (void)pvArg;
    g_sys_count++;
    return g_sys_stop ? FALSE : TRUE;
}

/* ---- CertEnumSystemStoreLocation ---- */
static int g_loc_count;
static BOOL g_loc_stop;
static BOOL WINAPI loc_cb(LPCWSTR pwszStoreLocation, DWORD dwFlags,
                          void *pvReserved, void *pvArg)
{
    (void)pwszStoreLocation; (void)dwFlags; (void)pvReserved; (void)pvArg;
    g_loc_count++;
    return g_loc_stop ? FALSE : TRUE;
}

/* ---- CertEnumPhysicalStore ---- */
static int g_phys_count;
static BOOL WINAPI phys_cb(const void *pvSystemStore, DWORD dwFlags,
                           LPCWSTR pwszStoreName, PCERT_PHYSICAL_STORE_INFO pStoreInfo,
                           void *pvReserved, void *pvArg)
{
    (void)pvSystemStore; (void)dwFlags; (void)pwszStoreName; (void)pStoreInfo; (void)pvReserved; (void)pvArg;
    g_phys_count++;
    return TRUE;
}

/* ---- CryptEnumKeyIdentifierProperties ---- */
static int g_kid_count;
static BOOL WINAPI kid_cb(const CRYPT_HASH_BLOB *pKeyIdentifier, DWORD dwFlags,
                          void *pvReserved, void *pvArg, DWORD cProp,
                          DWORD *rgdwPropId, void **rgpvData, DWORD *rgcbData)
{
    (void)pKeyIdentifier; (void)dwFlags; (void)pvReserved; (void)pvArg;
    (void)cProp; (void)rgdwPropId; (void)rgpvData; (void)rgcbData;
    g_kid_count++;
    return TRUE;
}

/* ---- CryptSetAsyncParam / CryptCloseAsyncHandle ---- */
static int g_async_freed;
static void *g_async_last_pv;
static void WINAPI async_free_cb(LPCSTR pszParamOid, void *pvParam)
{
    (void)pszParamOid;
    g_async_freed++;
    g_async_last_pv = pvParam;
}

/* ---- I_Crypt* LRU ---- */
typedef struct {
    DWORD dwFlags;
    void *pfnHash;
    void (WINAPI *pfnOnRemoval)(void *, void *);
    DWORD cBuckets;
    DWORD cMaxEntries;
} LRU_CFG_LOCAL;

static int g_lru_removed;
static int g_lru_walked;
static void WINAPI lru_remove_cb(void *pvData, void *pvCtx)
{
    (void)pvData; (void)pvCtx;
    g_lru_removed++;
}
static BOOL WINAPI lru_walk_cb(void *pvData, void *pvArg)
{
    (void)pvData; (void)pvArg;
    g_lru_walked++;
    return TRUE;
}

/* ---- OLE 1.0 OLESTREAM ---- */
typedef struct {
    DWORD (WINAPI *Get)(void *, void *, DWORD);
    DWORD (WINAPI *Put)(void *, const void *, DWORD);
} OLESTREAMVTBL_LOCAL;
typedef struct {
    OLESTREAMVTBL_LOCAL *lpstbl;
    const BYTE *buf;
    DWORD pos;
    DWORD len;
    DWORD calls;
} OLESTREAM_LOCAL;

static DWORD WINAPI mem_os_get(void *self, void *dst, DWORD n)
{
    OLESTREAM_LOCAL *os = (OLESTREAM_LOCAL *)self;
    os->calls++;
    DWORD avail = os->pos < os->len ? os->len - os->pos : 0;
    DWORD take = n < avail ? n : avail;
    if (take) memcpy(dst, os->buf + os->pos, take);
    os->pos += take;
    return take;
}

static void test_crypt_enum_callbacks(void)
{
    /* 1. CertEnumSystemStore */
    SetLastError(0);
    CHECK(!CertEnumSystemStore(CERT_SYSTEM_STORE_CURRENT_USER, NULL, NULL,
                               (PFN_CERT_ENUM_SYSTEM_STORE)BAD_FN) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "CertEnumSystemStore rejects unmapped cb");
    SetLastError(0);
    CHECK(!CertEnumSystemStore(0, NULL, NULL, NULL) &&
          GetLastError() == ERROR_FILE_NOT_FOUND,
          "CertEnumSystemStore NULL cb preserves ERROR_FILE_NOT_FOUND");
    g_sys_count = 0; g_sys_stop = FALSE;
    CHECK(CertEnumSystemStore(CERT_SYSTEM_STORE_CURRENT_USER, NULL, NULL, sys_store_cb) && g_sys_count >= 3,
          "CertEnumSystemStore valid cb enumerates");
    g_sys_count = 0; g_sys_stop = TRUE;
    CHECK(!CertEnumSystemStore(CERT_SYSTEM_STORE_CURRENT_USER, NULL, NULL, sys_store_cb) && g_sys_count == 1,
          "CertEnumSystemStore stops when cb returns FALSE");

    /* 2. CertEnumSystemStoreLocation */
    SetLastError(0);
    CHECK(!CertEnumSystemStoreLocation(0, NULL, (PFN_CERT_ENUM_SYSTEM_STORE_LOCATION)BAD_FN) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "CertEnumSystemStoreLocation rejects unmapped cb");
    SetLastError(0);
    CHECK(!CertEnumSystemStoreLocation(0, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "CertEnumSystemStoreLocation rejects NULL cb");
    g_loc_count = 0; g_loc_stop = FALSE;
    CHECK(CertEnumSystemStoreLocation(0, NULL, loc_cb) && g_loc_count >= 2,
          "CertEnumSystemStoreLocation valid cb enumerates");
    g_loc_count = 0; g_loc_stop = TRUE;
    CHECK(!CertEnumSystemStoreLocation(0, NULL, loc_cb) && g_loc_count == 1,
          "CertEnumSystemStoreLocation stops when cb returns FALSE");

    /* 3. CertEnumPhysicalStore */
    SetLastError(0);
    CHECK(!CertEnumPhysicalStore(L"MY", CERT_SYSTEM_STORE_CURRENT_USER, NULL,
                                 (PFN_CERT_ENUM_PHYSICAL_STORE)BAD_FN) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "CertEnumPhysicalStore rejects unmapped cb");
    SetLastError(0);
    CHECK(!CertEnumPhysicalStore(L"MY", CERT_SYSTEM_STORE_CURRENT_USER, NULL, NULL) &&
          GetLastError() == ERROR_FILE_NOT_FOUND,
          "CertEnumPhysicalStore NULL cb preserves ERROR_FILE_NOT_FOUND");
    g_phys_count = 0;
    CHECK(CertEnumPhysicalStore(L"MY", CERT_SYSTEM_STORE_CURRENT_USER, NULL, phys_cb) && g_phys_count >= 1,
          "CertEnumPhysicalStore valid cb enumerates");

    /* 4. CryptEnumKeyIdentifierProperties */
    BYTE id_bytes[16];
    memset(id_bytes, 0x77, sizeof id_bytes);
    CRYPT_HASH_BLOB kid = { sizeof id_bytes, id_bytes };
    BYTE prop_val[4] = { 1, 2, 3, 4 };
    CRYPT_DATA_BLOB prop_blob = { sizeof prop_val, prop_val };
    DWORD prop_id = 0x8177u;

    SetLastError(0);
    CHECK(!CryptEnumKeyIdentifierProperties(NULL, 0, 0, NULL, NULL, NULL,
                                            (PFN_CRYPT_ENUM_KEYID_PROP)BAD_FN) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptEnumKeyIdentifierProperties rejects unmapped cb");
    SetLastError(0);
    CHECK(!CryptEnumKeyIdentifierProperties(NULL, 0, 0, NULL, NULL, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptEnumKeyIdentifierProperties rejects NULL cb");
    CHECK(CryptSetKeyIdentifierProperty(&kid, prop_id, 0, NULL, NULL, &prop_blob),
          "CryptSetKeyIdentifierProperty sets test prop");
    g_kid_count = 0;
    CHECK(CryptEnumKeyIdentifierProperties(&kid, prop_id, 0, NULL, NULL, NULL, kid_cb) && g_kid_count == 1,
          "CryptEnumKeyIdentifierProperties valid cb hits test prop");
    CryptSetKeyIdentifierProperty(&kid, prop_id, 0, NULL, NULL, NULL);
}

static void test_async_and_lru_callbacks(void)
{
    HMODULE c32 = GetModuleHandleA("crypt32.dll");
    CHECK(c32 != NULL, "crypt32 loaded");
    if (!c32) return;

    typedef BOOL (WINAPI *ca_t)(DWORD, void **);
    typedef BOOL (WINAPI *cl_t)(void *);
    typedef BOOL (WINAPI *sa_t)(void *, const char *, void *, void *);
    ca_t pCreateAsync = (ca_t)(void *)GetProcAddress(c32, "CryptCreateAsyncHandle");
    cl_t pCloseAsync  = (cl_t)(void *)GetProcAddress(c32, "CryptCloseAsyncHandle");
    sa_t pSetAsync    = (sa_t)(void *)GetProcAddress(c32, "CryptSetAsyncParam");
    CHECK(pCreateAsync && pCloseAsync && pSetAsync, "Crypt*Async* exports resolved");
    if (pCreateAsync && pCloseAsync && pSetAsync) {
        void *ha = NULL;
        CHECK(pCreateAsync(0, &ha) && ha != NULL, "CryptCreateAsyncHandle");

        int v1 = 11, v2 = 22;
        SetLastError(0);
        CHECK(!pSetAsync(ha, "1.2.3.1177", &v1, BAD_FN) &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "CryptSetAsyncParam rejects unmapped pfnFree");

        /* Unmapped-after-registration safety: valid executable page freed before CryptCloseAsyncHandle */
        void *tmp_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(tmp_page != NULL, "VirtualAlloc temp page for async");
        if (tmp_page) {
            CHECK(pSetAsync(ha, "1.2.3.1177.unmap", &v1, tmp_page), "CryptSetAsyncParam accepts executable page");
            VirtualFree(tmp_page, 0, MEM_RELEASE);
        }

        /* Valid callback round-trip (replace + close) */
        g_async_freed = 0; g_async_last_pv = NULL;
        CHECK(pSetAsync(ha, "1.2.3.1177", &v1, (void *)async_free_cb), "CryptSetAsyncParam valid 1");
        CHECK(pSetAsync(ha, "1.2.3.1177", &v2, (void *)async_free_cb), "CryptSetAsyncParam replace");
        CHECK(g_async_freed == 1 && g_async_last_pv == &v1, "CryptSetAsyncParam invoked old pfnFree");
        CHECK(pCloseAsync(ha), "CryptCloseAsyncHandle safe with unmapped + valid pfnFree");
        CHECK(g_async_freed == 2 && g_async_last_pv == &v2, "CryptCloseAsyncHandle invoked valid pfnFree");
    }

    typedef BOOL (WINAPI *lru_create_t)(void *, void **);
    typedef BOOL (WINAPI *lru_entry_t)(void *, const CRYPT_DATA_BLOB *, void *, void **);
    typedef BOOL (WINAPI *lru_insert_t)(void *, void *);
    typedef void (WINAPI *lru_rel_t)(void *);
    typedef void *(WINAPI *lru_free_t)(void *, DWORD, void *);
    typedef void (WINAPI *lru_walk_t)(void *, BOOL (WINAPI *)(void *, void *), void *);
    lru_create_t pLruCreate = (lru_create_t)(void *)GetProcAddress(c32, "I_CryptCreateLruCache");
    lru_entry_t  pLruEntry  = (lru_entry_t)(void *)GetProcAddress(c32, "I_CryptCreateLruEntry");
    lru_insert_t pLruInsert = (lru_insert_t)(void *)GetProcAddress(c32, "I_CryptInsertLruEntry");
    lru_rel_t    pLruRel    = (lru_rel_t)(void *)GetProcAddress(c32, "I_CryptReleaseLruEntry");
    lru_free_t   pLruFree   = (lru_free_t)(void *)GetProcAddress(c32, "I_CryptFreeLruCache");
    lru_walk_t   pLruWalk   = (lru_walk_t)(void *)GetProcAddress(c32, "I_CryptWalkAllLruCacheEntries");
    CHECK(pLruCreate && pLruEntry && pLruInsert && pLruRel && pLruFree && pLruWalk, "I_Crypt*Lru* exports resolved");
    if (pLruCreate && pLruEntry && pLruInsert && pLruRel && pLruFree && pLruWalk) {
        LRU_CFG_LOCAL bad_cfg;
        memset(&bad_cfg, 0, sizeof bad_cfg);
        bad_cfg.pfnOnRemoval = (void (WINAPI *)(void *, void *))BAD_FN;
        void *bad_cache = (void *)(ULONG_PTR)1;
        SetLastError(0);
        CHECK(!pLruCreate(&bad_cfg, &bad_cache) && bad_cache == NULL &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "I_CryptCreateLruCache rejects unmapped pfnOnRemoval");

        /* Unmap-before-destroy safety for lru_destroy_entry */
        void *tmp_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(tmp_page != NULL, "VirtualAlloc temp page for lru");
        if (tmp_page) {
            LRU_CFG_LOCAL ucfg;
            memset(&ucfg, 0, sizeof ucfg);
            ucfg.pfnOnRemoval = (void (WINAPI *)(void *, void *))tmp_page;
            void *ucache = NULL, *uent = NULL;
            CRYPT_DATA_BLOB k = { 4, (BYTE *)"k177" };
            CHECK(pLruCreate(&ucfg, &ucache) && ucache != NULL, "I_CryptCreateLruCache temp page");
            CHECK(pLruEntry(ucache, &k, (void *)(ULONG_PTR)0x123, &uent) && uent != NULL, "I_CryptCreateLruEntry temp");
            CHECK(pLruInsert(uent, NULL), "I_CryptInsertLruEntry temp");
            pLruRel(uent);
            VirtualFree(tmp_page, 0, MEM_RELEASE);
            pLruFree(ucache, 0, NULL); /* must not crash when calling on_removal */
        }

        /* Valid LRU walk + bad walk cb + valid on_removal */
        LRU_CFG_LOCAL cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.pfnOnRemoval = lru_remove_cb;
        void *cache = NULL, *ent = NULL;
        CRYPT_DATA_BLOB key = { 4, (BYTE *)"w177" };
        CHECK(pLruCreate(&cfg, &cache) && cache != NULL, "I_CryptCreateLruCache valid");
        CHECK(pLruEntry(cache, &key, (void *)(ULONG_PTR)0x456, &ent) && ent != NULL, "I_CryptCreateLruEntry valid");
        CHECK(pLruInsert(ent, NULL), "I_CryptInsertLruEntry valid");
        pLruRel(ent);

        /* Unmapped walk callback must not crash */
        pLruWalk(cache, (BOOL (WINAPI *)(void *, void *))BAD_FN, NULL);

        g_lru_walked = 0;
        pLruWalk(cache, lru_walk_cb, NULL);
        CHECK(g_lru_walked == 1, "I_CryptWalkAllLruCacheEntries valid cb hit");

        g_lru_removed = 0;
        pLruFree(cache, 0, NULL);
        CHECK(g_lru_removed == 1, "I_CryptFreeLruCache invoked on_removal");
    }
}

static void test_ole1_callback_probe(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "ole32 loaded");
    if (!ole) return;
    typedef HRESULT (WINAPI *conv_t)(void *, IStorage *, CLIPFORMAT *, LONG *, LONG *, DWORD *, STGMEDIUM *);
    conv_t pConv = (conv_t)(void *)GetProcAddress(ole, "OleConvertOLESTREAMToIStorageEx");
    CHECK(pConv != NULL, "OleConvertOLESTREAMToIStorageEx resolved");
    if (!pConv) { FreeLibrary(ole); return; }

    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_CREATE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfile");
    if (stg) {
        CLIPFORMAT cf = 0; LONG w = 0, h = 0; DWORD sz = 0;
        STGMEDIUM med;
        memset(&med, 0, sizeof med);

        OLESTREAM_LOCAL bad_vtbl = { (OLESTREAMVTBL_LOCAL *)BAD_FN, NULL, 0, 0, 0 };
        hr = pConv(&bad_vtbl, stg, &cf, &w, &h, &sz, &med);
        CHECK(hr == E_INVALIDARG, "OleConvertOLESTREAMToIStorageEx rejects unmapped lpstbl");

        OLESTREAMVTBL_LOCAL vtbl = { (DWORD (WINAPI *)(void *, void *, DWORD))BAD_FN, NULL };
        OLESTREAM_LOCAL bad_get = { &vtbl, NULL, 0, 0, 0 };
        hr = pConv(&bad_get, stg, &cf, &w, &h, &sz, &med);
        CHECK(hr == E_INVALIDARG, "OleConvertOLESTREAMToIStorageEx rejects unmapped lpstbl->Get");

        /* Valid OLE 1.0 embedded object + format_id=0 presentation exercises os_get AppCall */
        BYTE raw[64];
        DWORD at = 0, v;
        v = 0x501; memcpy(raw + at, &v, 4); at += 4;
        v = 2;     memcpy(raw + at, &v, 4); at += 4;
        v = 4;     memcpy(raw + at, &v, 4); at += 4;
        memcpy(raw + at, "Pkg\0", 4);       at += 4;
        v = 0;     memcpy(raw + at, &v, 4); at += 4;
        v = 0;     memcpy(raw + at, &v, 4); at += 4;
        v = 4;     memcpy(raw + at, &v, 4); at += 4;
        memcpy(raw + at, "NATV", 4);        at += 4;
        v = 0x501; memcpy(raw + at, &v, 4); at += 4;
        v = 0;     memcpy(raw + at, &v, 4); at += 4;
        OLESTREAMVTBL_LOCAL ok_vtbl = { mem_os_get, NULL };
        OLESTREAM_LOCAL ok_os = { &ok_vtbl, raw, 0, at, 0 };
        hr = pConv(&ok_os, stg, &cf, &w, &h, &sz, &med);
        CHECK(hr == S_OK && ok_os.pos == at && ok_os.calls >= 2,
              "OleConvertOLESTREAMToIStorageEx valid os_get round-trip");

        IStorage_Release(stg);
    }
    FreeLibrary(ole);
}

static void test_wintrust_alloc_free(void)
{
    GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    CRYPT_PROVIDER_FUNCTIONS pf;
    memset(&pf, 0, sizeof pf);
    pf.cbStruct = sizeof pf;
    CHECK(WintrustLoadFunctionPointers(&act, &pf) && pf.pfnAlloc && pf.pfnFree,
          "WintrustLoadFunctionPointers returns wt_alloc & wt_free");
    if (pf.pfnAlloc && pf.pfnFree) {
        typedef void *(WINAPI *wt_alloc_t)(DWORD);
        typedef void (WINAPI *wt_free_t)(void *);
        wt_alloc_t fn_alloc = (wt_alloc_t)(void *)pf.pfnAlloc;
        wt_free_t fn_free = (wt_free_t)(void *)pf.pfnFree;
        BYTE *buf = (BYTE *)fn_alloc(64);
        CHECK(buf != NULL, "wt_alloc(64) succeeds");
        if (buf) {
            int all_zero = 1;
            for (int i = 0; i < 64; i++) if (buf[i] != 0) all_zero = 0;
            CHECK(all_zero, "wt_alloc(64) is zero-initialized");
            buf[0] = 0x5A; buf[63] = 0xA5;
            fn_free(buf);
        }
        /* Must safely ignore NULL, unmapped, and stack pointers without crashing host glibc */
        fn_free(NULL);
        fn_free(BAD_FN);
        int stack_var = 0x12345678;
        fn_free(&stack_var);
    }

    /* WTHelperProvDataFromStateData on invalid state returns NULL cleanly */
    CHECK(WTHelperProvDataFromStateData(NULL) == NULL, "WTHelperProvDataFromStateData(NULL) == NULL");

    /* TrustFreeDecode with unmapped pfnFree must not crash */
    HMODULE wt = GetModuleHandleA("wintrust.dll");
    if (!wt) wt = LoadLibraryA("wintrust.dll");
    if (wt) {
        typedef void (WINAPI *tfd_t)(void *, void *);
        tfd_t pTfd = (tfd_t)(void *)GetProcAddress(wt, "TrustFreeDecode");
        if (pTfd) {
            int dummy = 7;
            pTfd(BAD_FN, &dummy);
        }
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_crypt_enum_callbacks();
    test_async_and_lru_callbacks();
    test_ole1_callback_probe();
    test_wintrust_alloc_free();

    CoUninitialize();
    if (g_fails) {
        printf("WAVE_1177 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1177 OK\n");
    return 0;
}
