/*
 * Regression test for Bug Hunt 34 P1 H34-AV-04 (Wave A):
 *   1. src/crypt32.cpp:
 *      - CertSetStoreProperty: tt::try_vec_grow(payload, cbData) & s->props growth (no volatile malloc probe)
 *      - kpi_flatten (CertSetCertificateContextProperty CERT_KEY_PROV_INFO_PROP_ID): can_alloc_hw + try_vec_grow
 *      - set_prop (CertSetCertificateContextProperty user blob): try_vec_grow + apply_copy
 *   2. src/dwrite_fontset.cpp:
 *      - GetFirstFontResources: probed seen_paths.reserve, set_ready/vec_ready rehash-safe dedup,
 *        single-copy try_str_reserve for GetReferenceKey (including huge rs / rs==0 / >13 unique keys)
 *      - GetPropertyValues: set_ready/vec_ready across >20 unique values (crossing prime rehash)
 *      - GetFilteredFonts (indices / axis_ranges): can_alloc_hw + try_vec_grow on oversized counts
 *   3. src/mlang.cpp:
 *      - IMLangFontLink2::GetFontUnicodeRanges: tt::try_vec_grow(buf, bytes) + bounds checks
 *      - IMultiLanguage3::DetectOutboundCodePage: tt::try_vec_grow(results, ...) across >20 preferred CPs
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <dwrite_3.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ================================================================== 1. crypt32.cpp */
typedef HCERTSTORE (WINAPI *fn_CertOpenStore)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *);
typedef BOOL (WINAPI *fn_CertCloseStore)(HCERTSTORE, DWORD);
typedef BOOL (WINAPI *fn_CertSetStoreProperty)(HCERTSTORE, DWORD, DWORD, const void *);
typedef BOOL (WINAPI *fn_CertGetStoreProperty)(HCERTSTORE, DWORD, void *, DWORD *);
typedef BOOL (WINAPI *fn_CertStrToNameA)(DWORD, LPCSTR, DWORD, void *, BYTE *, DWORD *, LPCSTR *);
typedef PCCERT_CONTEXT (WINAPI *fn_CertCreateSelfSignCertificate)(HCRYPTPROV_OR_NCRYPT_KEY_HANDLE, PCERT_NAME_BLOB, DWORD, PCRYPT_KEY_PROV_INFO, PCRYPT_ALGORITHM_IDENTIFIER, PSYSTEMTIME, PSYSTEMTIME, PCERT_EXTENSIONS);
typedef BOOL (WINAPI *fn_CertFreeCertificateContext)(PCCERT_CONTEXT);
typedef BOOL (WINAPI *fn_CertSetCertificateContextProperty)(PCCERT_CONTEXT, DWORD, DWORD, const void *);
typedef BOOL (WINAPI *fn_CertGetCertificateContextProperty)(PCCERT_CONTEXT, DWORD, void *, DWORD *);

static void test_crypt32(void)
{
    HMODULE h = LoadLibraryA("crypt32.dll");
    CHECK(h != NULL, "load crypt32.dll");
    if (!h) return;

    fn_CertOpenStore pOpenStore = (fn_CertOpenStore)GetProcAddress(h, "CertOpenStore");
    fn_CertCloseStore pCloseStore = (fn_CertCloseStore)GetProcAddress(h, "CertCloseStore");
    fn_CertSetStoreProperty pSetStoreProp = (fn_CertSetStoreProperty)GetProcAddress(h, "CertSetStoreProperty");
    fn_CertGetStoreProperty pGetStoreProp = (fn_CertGetStoreProperty)GetProcAddress(h, "CertGetStoreProperty");
    fn_CertStrToNameA pStrToNameA = (fn_CertStrToNameA)GetProcAddress(h, "CertStrToNameA");
    fn_CertCreateSelfSignCertificate pSelfSign = (fn_CertCreateSelfSignCertificate)GetProcAddress(h, "CertCreateSelfSignCertificate");
    fn_CertFreeCertificateContext pFreeCert = (fn_CertFreeCertificateContext)GetProcAddress(h, "CertFreeCertificateContext");
    fn_CertSetCertificateContextProperty pSetCertProp = (fn_CertSetCertificateContextProperty)GetProcAddress(h, "CertSetCertificateContextProperty");
    fn_CertGetCertificateContextProperty pGetCertProp = (fn_CertGetCertificateContextProperty)GetProcAddress(h, "CertGetCertificateContextProperty");
    CHECK(pOpenStore && pCloseStore && pSetStoreProp && pGetStoreProp && pStrToNameA &&
          pSelfSign && pFreeCert && pSetCertProp && pGetCertProp, "crypt32 exports");
    if (!pOpenStore || !pCloseStore || !pSetStoreProp || !pGetStoreProp || !pStrToNameA ||
        !pSelfSign || !pFreeCert || !pSetCertProp || !pGetCertProp)
        return;

    HCERTSTORE st = pOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(st != NULL, "CertOpenStore(MEMORY)");
    if (!st) return;

    /* 1a. CertSetStoreProperty: set, update in-place, grow >20 properties, delete, and oversized cbData */
    const BYTE v1[] = "store-prop-v1";
    const BYTE v2[] = "store-prop-v2-longer";
    CRYPT_DATA_BLOB b1 = { sizeof(v1), (BYTE *)v1 };
    CRYPT_DATA_BLOB b2 = { sizeof(v2), (BYTE *)v2 };
    CHECK(pSetStoreProp(st, CERT_FIRST_USER_PROP_ID + 1, 0, &b1), "CertSetStoreProperty initial");

    BYTE rbuf[64];
    DWORD rlen = sizeof(rbuf);
    CHECK(pGetStoreProp(st, CERT_FIRST_USER_PROP_ID + 1, rbuf, &rlen) &&
          rlen == sizeof(v1) && memcmp(rbuf, v1, sizeof(v1)) == 0, "CertGetStoreProperty initial");

    /* Update existing property in-place */
    CHECK(pSetStoreProp(st, CERT_FIRST_USER_PROP_ID + 1, 0, &b2), "CertSetStoreProperty update");
    rlen = sizeof(rbuf);
    CHECK(pGetStoreProp(st, CERT_FIRST_USER_PROP_ID + 1, rbuf, &rlen) &&
          rlen == sizeof(v2) && memcmp(rbuf, v2, sizeof(v2)) == 0, "CertGetStoreProperty updated");

    /* Grow s->props across multiple reallocations */
    for (DWORD i = 0; i < 24; i++) {
        BYTE tmp[8];
        sprintf((char *)tmp, "p%02lu", (unsigned long)i);
        CRYPT_DATA_BLOB bi = { (DWORD)strlen((char *)tmp) + 1, tmp };
        CHECK(pSetStoreProp(st, CERT_FIRST_USER_PROP_ID + 10 + i, 0, &bi), "CertSetStoreProperty grow %lu", (unsigned long)i);
    }
    rlen = sizeof(rbuf);
    CHECK(pGetStoreProp(st, CERT_FIRST_USER_PROP_ID + 10 + 23, rbuf, &rlen) &&
          strcmp((char *)rbuf, "p23") == 0, "CertGetStoreProperty last grown");

    /* Delete property */
    CHECK(pSetStoreProp(st, CERT_FIRST_USER_PROP_ID + 1, 0, NULL), "CertSetStoreProperty delete");
    rlen = sizeof(rbuf);
    CHECK(!pGetStoreProp(st, CERT_FIRST_USER_PROP_ID + 1, rbuf, &rlen), "CertGetStoreProperty after delete");

    /* Oversized / >PTRDIFF_MAX on i386 blobs must fail cleanly without abort */
    BYTE small_byte = 0x5A;
    CRYPT_DATA_BLOB huge1 = { 0x80000001u, &small_byte };
    CRYPT_DATA_BLOB huge2 = { 0xFFFFFFFFu, &small_byte };
    CRYPT_DATA_BLOB huge3 = { 0xFFFFFFFFu, NULL };
    CHECK(!pSetStoreProp(st, CERT_FIRST_USER_PROP_ID + 2, 0, &huge1), "CertSetStoreProperty >2GiB rejected");
    CHECK(!pSetStoreProp(st, CERT_FIRST_USER_PROP_ID + 2, 0, &huge2), "CertSetStoreProperty 0xFFFFFFFF rejected");
    CHECK(!pSetStoreProp(st, CERT_FIRST_USER_PROP_ID + 2, 0, &huge3), "CertSetStoreProperty NULL+huge rejected");

    /* 1b. kpi_flatten & set_prop via CertSetCertificateContextProperty */
    BYTE name_blob[128];
    DWORD name_cb = sizeof(name_blob);
    CHECK(pStrToNameA(X509_ASN_ENCODING, "CN=H34AV04Test", CERT_X500_NAME_STR, NULL, name_blob, &name_cb, NULL), "CertStrToNameA");
    CERT_NAME_BLOB subj = { name_cb, name_blob };
    PCCERT_CONTEXT cert = pSelfSign(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(cert != NULL, "CertCreateSelfSignCertificate");
    if (cert) {
        /* Valid CRYPT_KEY_PROV_INFO with 2 params */
        BYTE pdata0[4] = { 1, 2, 3, 4 };
        BYTE pdata1[6] = { 9, 8, 7, 6, 5, 4 };
        CRYPT_KEY_PROV_PARAM kparams[2] = {
            { 11, pdata0, sizeof(pdata0), 0 },
            { 22, pdata1, sizeof(pdata1), 1 }
        };
        CRYPT_KEY_PROV_INFO kpi;
        memset(&kpi, 0, sizeof(kpi));
        kpi.pwszContainerName = L"H34Container";
        kpi.pwszProvName = L"H34Provider";
        kpi.dwProvType = PROV_RSA_AES;
        kpi.cProvParam = 2;
        kpi.rgProvParam = kparams;
        kpi.dwKeySpec = AT_KEYEXCHANGE;
        CHECK(pSetCertProp(cert, CERT_KEY_PROV_INFO_PROP_ID, 0, &kpi), "CertSetCertProp valid KPI");

        DWORD ksz = 0;
        CHECK(pGetCertProp(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &ksz) && ksz >= sizeof(CRYPT_KEY_PROV_INFO), "GetCertProp KPI size");
        if (ksz >= sizeof(CRYPT_KEY_PROV_INFO)) {
            BYTE *kbuf = (BYTE *)malloc(ksz);
            CHECK(kbuf != NULL, "malloc kbuf");
            if (kbuf) {
                CHECK(pGetCertProp(cert, CERT_KEY_PROV_INFO_PROP_ID, kbuf, &ksz), "GetCertProp KPI data");
                CRYPT_KEY_PROV_INFO *out_kpi = (CRYPT_KEY_PROV_INFO *)kbuf;
                CHECK(out_kpi->cProvParam == 2 &&
                      out_kpi->pwszContainerName && wcscmp(out_kpi->pwszContainerName, L"H34Container") == 0 &&
                      out_kpi->pwszProvName && wcscmp(out_kpi->pwszProvName, L"H34Provider") == 0 &&
                      out_kpi->rgProvParam && out_kpi->rgProvParam[1].cbData == sizeof(pdata1) &&
                      memcmp(out_kpi->rgProvParam[1].pbData, pdata1, sizeof(pdata1)) == 0,
                      "GetCertProp KPI round-trip");
                free(kbuf);
            }
        }

        /* Oversized KPI param count and oversized param cbData must fail cleanly */
        CRYPT_KEY_PROV_INFO bad_kpi = kpi;
        bad_kpi.cProvParam = 0x40000001u;
        CHECK(!pSetCertProp(cert, CERT_KEY_PROV_INFO_PROP_ID, 0, &bad_kpi), "KPI huge cProvParam rejected");

        CRYPT_KEY_PROV_PARAM huge_param = { 1, &small_byte, 0x80000001u, 0 };
        bad_kpi.cProvParam = 1;
        bad_kpi.rgProvParam = &huge_param;
        CHECK(!pSetCertProp(cert, CERT_KEY_PROV_INFO_PROP_ID, 0, &bad_kpi), "KPI huge param cbData rejected");

        /* User blob property valid + grow >20 props (exercises apply_move try_vec_grow) + oversized */
        CHECK(pSetCertProp(cert, CERT_FIRST_USER_PROP_ID + 5, 0, &b1), "CertSetCertProp valid blob");
        rlen = sizeof(rbuf);
        CHECK(pGetCertProp(cert, CERT_FIRST_USER_PROP_ID + 5, rbuf, &rlen) &&
              rlen == sizeof(v1) && memcmp(rbuf, v1, sizeof(v1)) == 0, "CertGetCertProp valid blob");
        for (DWORD i = 0; i < 24; i++) {
            BYTE tmp[8];
            sprintf((char *)tmp, "c%02lu", (unsigned long)i);
            CRYPT_DATA_BLOB bi = { (DWORD)strlen((char *)tmp) + 1, tmp };
            CHECK(pSetCertProp(cert, CERT_FIRST_USER_PROP_ID + 20 + i, 0, &bi), "CertSetCertProp grow %lu", (unsigned long)i);
        }
        CHECK(!pSetCertProp(cert, CERT_FIRST_USER_PROP_ID + 5, 0, &huge1), "CertSetCertProp >2GiB rejected");
        CHECK(!pSetCertProp(cert, CERT_FIRST_USER_PROP_ID + 5, 0, &huge2), "CertSetCertProp 0xFFFFFFFF rejected");

        pFreeCert(cert);
    }
    pCloseStore(st, 0);
}

/* ================================================================== 2. dwrite_fontset.cpp */
typedef HRESULT (WINAPI *fn_DWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

static const GUID kIID_IDWriteFactory3      = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };
static const GUID kIID_IDWriteFontSet1      = { 0x7e9fda85, 0x6c92, 0x4053, { 0xbc, 0x47, 0x7a, 0xe3, 0x53, 0x0d, 0xb4, 0xd3 } };
static const GUID kIID_IDWriteFontSet4      = { 0xeec175fc, 0xbea9, 0x4c86, { 0x8b, 0x53, 0xcc, 0xbd, 0xd7, 0xdf, 0x0c, 0x82 } };
static const GUID kIID_IDWriteFontSetBuilder2 = { 0xee5ba612, 0xb131, 0x463c, { 0x8f, 0x4f, 0x31, 0x89, 0xb9, 0x40, 0x1e, 0x45 } };

typedef struct MockLoader {
    IDWriteFontFileLoader iface;
    LONG refs;
} MockLoader;

static HRESULT WINAPI ml_qi(IDWriteFontFileLoader *self, REFIID riid, void **out)
{
    (void)riid;
    *out = self;
    InterlockedIncrement(&((MockLoader *)self)->refs);
    return S_OK;
}
static ULONG WINAPI ml_addref(IDWriteFontFileLoader *self) { return (ULONG)InterlockedIncrement(&((MockLoader *)self)->refs); }
static ULONG WINAPI ml_release(IDWriteFontFileLoader *self) { return (ULONG)InterlockedDecrement(&((MockLoader *)self)->refs); }
static HRESULT WINAPI ml_create_stream(IDWriteFontFileLoader *self, const void *k, UINT32 ks, IDWriteFontFileStream **out)
{
    (void)self; (void)k; (void)ks;
    if (out) *out = NULL;
    return E_FAIL;
}
static IDWriteFontFileLoaderVtbl g_ml_vtbl = { ml_qi, ml_addref, ml_release, ml_create_stream };

typedef struct MockFontFile {
    IDWriteFontFile iface;
    LONG refs;
    MockLoader *loader;
    const void *key;
    UINT32 key_size;
} MockFontFile;

static HRESULT WINAPI mf_qi(IDWriteFontFile *self, REFIID riid, void **out)
{
    (void)riid;
    *out = self;
    InterlockedIncrement(&((MockFontFile *)self)->refs);
    return S_OK;
}
static ULONG WINAPI mf_addref(IDWriteFontFile *self) { return (ULONG)InterlockedIncrement(&((MockFontFile *)self)->refs); }
static ULONG WINAPI mf_release(IDWriteFontFile *self) { return (ULONG)InterlockedDecrement(&((MockFontFile *)self)->refs); }
static HRESULT WINAPI mf_get_ref_key(IDWriteFontFile *self, const void **k, UINT32 *ks)
{
    MockFontFile *m = (MockFontFile *)self;
    *k = m->key;
    *ks = m->key_size;
    return S_OK;
}
static HRESULT WINAPI mf_get_loader(IDWriteFontFile *self, IDWriteFontFileLoader **out)
{
    MockFontFile *m = (MockFontFile *)self;
    InterlockedIncrement(&m->loader->refs);
    *out = &m->loader->iface;
    return S_OK;
}
static HRESULT WINAPI mf_analyze(IDWriteFontFile *self, BOOL *sup, DWRITE_FONT_FILE_TYPE *ft, DWRITE_FONT_FACE_TYPE *fft, UINT32 *nf)
{
    (void)self;
    if (sup) *sup = FALSE;
    if (ft) *ft = DWRITE_FONT_FILE_TYPE_UNKNOWN;
    if (fft) *fft = DWRITE_FONT_FACE_TYPE_UNKNOWN;
    if (nf) *nf = 0;
    return S_OK;
}
static IDWriteFontFileVtbl g_mf_vtbl = { mf_qi, mf_addref, mf_release, mf_get_ref_key, mf_get_loader, mf_analyze };

static void test_dwrite_fontset(void)
{
    HMODULE h = LoadLibraryA("dwrite.dll");
    CHECK(h != NULL, "load dwrite.dll");
    if (!h) return;

    fn_DWriteCreateFactory pCreate = (fn_DWriteCreateFactory)GetProcAddress(h, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory export");
    if (!pCreate) return;

    IDWriteFactory3 *f3 = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &kIID_IDWriteFactory3, (IUnknown **)&f3);
    CHECK(SUCCEEDED(hr) && f3 != NULL, "DWriteCreateFactory(IDWriteFactory3) hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !f3) return;

    /* 2a. System font set GetFirstFontResources (seen_paths.reserve + set_ready + vec_ready) */
    IDWriteFontSet *sys_fs = NULL;
    hr = IDWriteFactory3_GetSystemFontSet(f3, &sys_fs);
    CHECK(SUCCEEDED(hr) && sys_fs != NULL, "GetSystemFontSet hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && sys_fs) {
        void *sys_fs1 = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)sys_fs, &kIID_IDWriteFontSet1, &sys_fs1);
        CHECK(SUCCEEDED(hr) && sys_fs1 != NULL, "QI IDWriteFontSet1");
        if (SUCCEEDED(hr) && sys_fs1) {
            typedef HRESULT (WINAPI *fn_match1)(void *, const DWRITE_FONT_PROPERTY *, const void *, UINT32, void **);
            typedef HRESULT (WINAPI *fn_get_first)(void *, void **);
            typedef HRESULT (WINAPI *fn_filt_idx)(void *, const UINT32 *, UINT32, void **);
            typedef HRESULT (WINAPI *fn_filt_rng)(void *, const void *, UINT32, BOOL, void **);
            void **vt = *(void ***)sys_fs1;
            void *first_out = NULL;
            hr = ((fn_get_first)vt[14])(sys_fs1, &first_out);
            CHECK(SUCCEEDED(hr) && first_out != NULL, "System GetFirstFontResources hr=%#lx", (unsigned long)hr);
            if (first_out) {
                UINT32 cnt = IDWriteFontSet_GetFontCount((IDWriteFontSet *)first_out);
                CHECK(cnt <= IDWriteFontSet_GetFontCount(sys_fs), "System FirstFontResources count=%u", (unsigned)cnt);
                IUnknown_Release((IUnknown *)first_out);
            }

            /* Oversized GetMatchingFonts (IDWriteFontSet1 slot 13 & IDWriteFontSet4 slot 31) */
            DWORD dummy_ax[2] = { 0x74686777u /* wght */, 0x43c80000u /* 400.0f */ };
            void *match_out = (void *)(uintptr_t)0xdead;
            hr = ((fn_match1)vt[13])(sys_fs1, NULL, dummy_ax, 0x40000001u, &match_out);
            CHECK(FAILED(hr) && match_out == NULL, "FS1 GetMatchingFonts(axes huge) hr=%#lx", (unsigned long)hr);

            void *sys_fs4 = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)sys_fs, &kIID_IDWriteFontSet4, &sys_fs4)) && sys_fs4) {
                typedef HRESULT (WINAPI *fn_match4)(void *, const WCHAR *, const void *, UINT32, int, void **);
                void **vt4 = *(void ***)sys_fs4;
                match_out = (void *)(uintptr_t)0xdead;
                hr = ((fn_match4)vt4[31])(sys_fs4, L"Arial", dummy_ax, 0x40000001u, 0, &match_out);
                CHECK(FAILED(hr) && match_out == NULL, "FS4 GetMatchingFonts(axes huge) hr=%#lx", (unsigned long)hr);
                IUnknown_Release((IUnknown *)sys_fs4);
            }

            /* Oversized GetFilteredFonts(indices / axis_ranges) must fail cleanly without abort */
            UINT32 dummy_idx = 0;
            void *filt_out = (void *)(uintptr_t)0xdead;
            hr = ((fn_filt_idx)vt[15])(sys_fs1, &dummy_idx, 0x40000001u, &filt_out);
            CHECK(FAILED(hr) && filt_out == NULL, "GetFilteredFonts(indices huge) hr=%#lx", (unsigned long)hr);

            DWORD dummy_rng[3] = { 0, 0, 0 };
            filt_out = (void *)(uintptr_t)0xdead;
            hr = ((fn_filt_rng)vt[16])(sys_fs1, dummy_rng, 0x40000001u, TRUE, &filt_out);
            CHECK(FAILED(hr) && filt_out == NULL, "GetFilteredFonts(ranges huge) hr=%#lx", (unsigned long)hr);

            IUnknown_Release((IUnknown *)sys_fs1);
        }
        IDWriteFontSet_Release(sys_fs);
    }

    /* 2b. Custom mock files: >20 unique keys (crosses unordered_set prime rehash 13->29) + duplicates + huge rs + rs==0 */
    IDWriteFontSetBuilder *b = NULL;
    hr = IDWriteFactory3_CreateFontSetBuilder(f3, &b);
    CHECK(SUCCEEDED(hr) && b != NULL, "CreateFontSetBuilder hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && b) {
        void *b2 = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)b, &kIID_IDWriteFontSetBuilder2, &b2);
        CHECK(SUCCEEDED(hr) && b2 != NULL, "QI IDWriteFontSetBuilder2");
        if (SUCCEEDED(hr) && b2) {
            typedef HRESULT (WINAPI *fn_add_font)(void *, IDWriteFontFile *, UINT32, int, const void *, UINT32, const void *, UINT32, const DWRITE_FONT_PROPERTY *, UINT32);
            void **vt_b2 = *(void ***)b2;

            MockLoader ldr = { { &g_ml_vtbl }, 1 };
            enum { N_UNIQ = 20 };
            MockFontFile files[N_UNIQ + 3];
            char keys[N_UNIQ][16];
            WCHAR fam_names[N_UNIQ + 3][32];

            for (int i = 0; i < N_UNIQ; i++) {
                sprintf(keys[i], "refkey-%02d", i);
                files[i].iface.lpVtbl = &g_mf_vtbl;
                files[i].refs = 1;
                files[i].loader = &ldr;
                files[i].key = keys[i];
                files[i].key_size = (UINT32)strlen(keys[i]);
                swprintf(fam_names[i], 32, L"H34Fam%02d", i);

                DWRITE_FONT_PROPERTY props[2] = {
                    { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, fam_names[i], L"en-us" },
                    { DWRITE_FONT_PROPERTY_ID_WEIGHT, L"400", NULL }
                };
                hr = ((fn_add_font)vt_b2[8])(b2, &files[i].iface, 0, 0, NULL, 0, NULL, 0, props, 2);
                CHECK(SUCCEEDED(hr), "AddFont unique %d hr=%#lx", i, (unsigned long)hr);
            }

            /* Duplicate of files[0] (same loader, key, index) — should be deduplicated by mem_seen_set */
            files[N_UNIQ].iface.lpVtbl = &g_mf_vtbl;
            files[N_UNIQ].refs = 1;
            files[N_UNIQ].loader = &ldr;
            files[N_UNIQ].key = keys[0];
            files[N_UNIQ].key_size = (UINT32)strlen(keys[0]);
            DWRITE_FONT_PROPERTY dup_props[1] = { { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"H34FamDup", L"en-us" } };
            CHECK(SUCCEEDED(((fn_add_font)vt_b2[8])(b2, &files[N_UNIQ].iface, 0, 0, NULL, 0, NULL, 0, dup_props, 1)), "AddFont dup");

            /* rs == 0 mock file */
            files[N_UNIQ + 1].iface.lpVtbl = &g_mf_vtbl;
            files[N_UNIQ + 1].refs = 1;
            files[N_UNIQ + 1].loader = &ldr;
            files[N_UNIQ + 1].key = NULL;
            files[N_UNIQ + 1].key_size = 0;
            DWRITE_FONT_PROPERTY z_props[1] = { { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"H34FamZero", L"en-us" } };
            CHECK(SUCCEEDED(((fn_add_font)vt_b2[8])(b2, &files[N_UNIQ + 1].iface, 0, 0, NULL, 0, NULL, 0, z_props, 1)), "AddFont rs==0");

            /* Huge rs = 0x80000001u mock file (must not abort) */
            BYTE small_k = 1;
            files[N_UNIQ + 2].iface.lpVtbl = &g_mf_vtbl;
            files[N_UNIQ + 2].refs = 1;
            files[N_UNIQ + 2].loader = &ldr;
            files[N_UNIQ + 2].key = &small_k;
            files[N_UNIQ + 2].key_size = 0x80000001u;
            DWRITE_FONT_PROPERTY h_props[1] = { { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"H34FamHuge", L"en-us" } };
            CHECK(SUCCEEDED(((fn_add_font)vt_b2[8])(b2, &files[N_UNIQ + 2].iface, 0, 0, NULL, 0, NULL, 0, h_props, 1)), "AddFont huge rs");

            IDWriteFontSet *custom_fs = NULL;
            hr = IDWriteFontSetBuilder_CreateFontSet(b, &custom_fs);
            CHECK(SUCCEEDED(hr) && custom_fs != NULL, "CreateFontSet hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && custom_fs) {
                /* GetPropertyValues across >20 unique family names (crosses unordered_set prime rehash 13->29) */
                typedef HRESULT (WINAPI *fn_get_pv1)(void *, int, IDWriteStringList **);
                typedef HRESULT (WINAPI *fn_get_pv2)(void *, int, const WCHAR *, IDWriteStringList **);
                void **vt_fs = *(void ***)custom_fs;
                IDWriteStringList *sl = NULL;
                hr = ((fn_get_pv1)vt_fs[7])(custom_fs, DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, &sl);
                CHECK(SUCCEEDED(hr) && sl != NULL && IDWriteStringList_GetCount(sl) == N_UNIQ + 3,
                      "GetPropertyValues(id) count=%u", sl ? (unsigned)IDWriteStringList_GetCount(sl) : 0u);
                if (sl) IDWriteStringList_Release(sl);

                sl = NULL;
                hr = ((fn_get_pv2)vt_fs[8])(custom_fs, DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"en-us", &sl);
                CHECK(SUCCEEDED(hr) && sl != NULL && IDWriteStringList_GetCount(sl) == N_UNIQ + 3,
                      "GetPropertyValues(id, locales) count=%u", sl ? (unsigned)IDWriteStringList_GetCount(sl) : 0u);
                if (sl) IDWriteStringList_Release(sl);

                /* GetFirstFontResources deduplicates files[N_UNIQ] (same as files[0]), keeps N_UNIQ + 2 */
                void *custom_fs1 = NULL;
                hr = IUnknown_QueryInterface((IUnknown *)custom_fs, &kIID_IDWriteFontSet1, &custom_fs1);
                CHECK(SUCCEEDED(hr) && custom_fs1 != NULL, "QI custom IDWriteFontSet1");
                if (SUCCEEDED(hr) && custom_fs1) {
                    typedef HRESULT (WINAPI *fn_get_first)(void *, void **);
                    void **vt = *(void ***)custom_fs1;
                    void *first_out = NULL;
                    hr = ((fn_get_first)vt[14])(custom_fs1, &first_out);
                    CHECK(SUCCEEDED(hr) && first_out != NULL, "Custom GetFirstFontResources hr=%#lx", (unsigned long)hr);
                    if (first_out) {
                        UINT32 cnt = IDWriteFontSet_GetFontCount((IDWriteFontSet *)first_out);
                        CHECK(cnt == N_UNIQ + 2, "Custom GetFirstFontResources dedup expected %u got %u",
                              (unsigned)(N_UNIQ + 2), (unsigned)cnt);
                        IUnknown_Release((IUnknown *)first_out);
                    }
                    CHECK(ldr.refs == 1, "MockLoader refs balanced=%ld", (long)ldr.refs);
                    IUnknown_Release((IUnknown *)custom_fs1);
                }
                IDWriteFontSet_Release(custom_fs);
            }
            IUnknown_Release((IUnknown *)b2);
            IDWriteFontSetBuilder_Release(b);
            b = NULL;

            for (int i = 0; i < N_UNIQ + 3; i++)
                CHECK(files[i].refs == 1, "MockFontFile[%d] refs=%ld", i, (long)files[i].refs);
        }
        if (b) IDWriteFontSetBuilder_Release(b);
    }

    IDWriteFactory3_Release(f3);
}

/* ================================================================== 3. mlang.cpp */
typedef HRESULT (WINAPI *fn_CoInitializeEx)(void *, DWORD);
typedef void (WINAPI *fn_CoUninitialize)(void);
typedef HRESULT (WINAPI *fn_CoCreateInstance)(REFCLSID, IUnknown *, DWORD, REFIID, void **);
typedef HDC (WINAPI *fn_CreateCompatibleDC)(HDC);
typedef BOOL (WINAPI *fn_DeleteDC)(HDC);

static const GUID kCLSID_CMultiLanguage = { 0x275C23E2, 0x3747, 0x11D0, { 0x9F, 0xEA, 0x00, 0xAA, 0x00, 0x3F, 0x86, 0x46 } };
static const GUID kIID_IMLangFontLink2  = { 0xDCCFC162, 0x2B38, 0x11D2, { 0xB7, 0xEC, 0x00, 0xC0, 0x4F, 0x8F, 0x5D, 0x9A } };
static const GUID kIID_IMultiLanguage3  = { 0x4E5868AB, 0xB157, 0x4623, { 0x9A, 0xCC, 0x6A, 0x1D, 0x9C, 0xAE, 0xBE, 0x04 } };

typedef struct {
    WCHAR wcFrom;
    WCHAR wcTo;
} UNICODERANGE_;

static void test_mlang(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    HMODULE hgdi = LoadLibraryA("gdi32.dll");
    CHECK(hole != NULL && hgdi != NULL, "load ole32/gdi32");
    if (!hole || !hgdi) return;

    fn_CoInitializeEx pCoInit = (fn_CoInitializeEx)GetProcAddress(hole, "CoInitializeEx");
    fn_CoUninitialize pCoUninit = (fn_CoUninitialize)GetProcAddress(hole, "CoUninitialize");
    fn_CoCreateInstance pCoCreate = (fn_CoCreateInstance)GetProcAddress(hole, "CoCreateInstance");
    fn_CreateCompatibleDC pCreateDC = (fn_CreateCompatibleDC)GetProcAddress(hgdi, "CreateCompatibleDC");
    fn_DeleteDC pDeleteDC = (fn_DeleteDC)GetProcAddress(hgdi, "DeleteDC");
    CHECK(pCoInit && pCoUninit && pCoCreate && pCreateDC && pDeleteDC, "ole32/gdi32 exports");
    if (!pCoInit || !pCoUninit || !pCoCreate || !pCreateDC || !pDeleteDC) return;

    pCoInit(NULL, 0);

    void *fl2 = NULL;
    HRESULT hr = pCoCreate(&kCLSID_CMultiLanguage, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangFontLink2, &fl2);
    CHECK(SUCCEEDED(hr) && fl2 != NULL, "CoCreateInstance(IMLangFontLink2) hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && fl2) {
        typedef HRESULT (WINAPI *fn_get_ranges)(void *, HDC, UINT *, UNICODERANGE_ *);
        void **vt = *(void ***)fl2;
        fn_get_ranges pGetRanges = (fn_get_ranges)vt[11];

        HDC dc = pCreateDC(NULL);
        CHECK(dc != NULL, "CreateCompatibleDC");
        if (dc) {
            UINT n = 0;
            hr = pGetRanges(fl2, NULL, &n, NULL);
            CHECK(hr == E_FAIL, "GetFontUnicodeRanges(NULL dc) hr=%#lx", (unsigned long)hr);

            hr = pGetRanges(fl2, dc, NULL, NULL);
            CHECK(hr == E_INVALIDARG, "GetFontUnicodeRanges(NULL count) hr=%#lx", (unsigned long)hr);

            hr = pGetRanges(fl2, dc, &n, NULL);
            CHECK(SUCCEEDED(hr) && n > 0, "GetFontUnicodeRanges query hr=%#lx n=%u", (unsigned long)hr, (unsigned)n);
            if (SUCCEEDED(hr) && n > 0) {
                UNICODERANGE_ *ranges = (UNICODERANGE_ *)calloc(n, sizeof(UNICODERANGE_));
                CHECK(ranges != NULL, "calloc ranges");
                if (ranges) {
                    UINT got = n;
                    hr = pGetRanges(fl2, dc, &got, ranges);
                    CHECK(SUCCEEDED(hr) && got == n, "GetFontUnicodeRanges fill hr=%#lx got=%u n=%u",
                          (unsigned long)hr, (unsigned)got, (unsigned)n);
                    int valid_ranges = 1;
                    for (UINT i = 0; i < got; i++) {
                        if (ranges[i].wcFrom > ranges[i].wcTo) { valid_ranges = 0; break; }
                    }
                    CHECK(valid_ranges, "GetFontUnicodeRanges wcFrom <= wcTo");
                    free(ranges);
                }

                /* Unwritable pUranges must return E_POINTER */
                void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (ro) {
                    DWORD oldp = 0;
                    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
                    UINT got = 1;
                    hr = pGetRanges(fl2, dc, &got, (UNICODERANGE_ *)ro);
                    CHECK(hr == E_POINTER, "GetFontUnicodeRanges(RO) hr=%#lx", (unsigned long)hr);
                    VirtualFree(ro, 0, MEM_RELEASE);
                }
            }
            pDeleteDC(dc);
        }

        /* IMultiLanguage3::DetectOutboundCodePage across >20 preferred codepages */
        void *ml3 = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)fl2, &kIID_IMultiLanguage3, &ml3);
        CHECK(SUCCEEDED(hr) && ml3 != NULL, "QI IMultiLanguage3 hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ml3) {
            typedef HRESULT (WINAPI *fn_detect_out)(void *, DWORD, const WCHAR *, UINT, UINT *, UINT, UINT *, UINT *, WCHAR *);
            void **vt3 = *(void ***)ml3;
            fn_detect_out pDetect = (fn_detect_out)vt3[30];
            UINT pref[20] = {
                1252, 28591, 20127, 1250, 1251, 1253, 1254, 1255, 1256, 1257,
                1258, 932, 936, 949, 950, 28592, 28595, 28597, 28599, 65001
            };
            UINT det[24];
            UINT ndet = 24;
            const WCHAR sample[] = L"Hello H34-AV-04!";
            hr = pDetect(ml3, 0, sample, (UINT)(sizeof(sample) / sizeof(sample[0]) - 1), pref, 20, det, &ndet, NULL);
            CHECK(SUCCEEDED(hr) && ndet >= 3, "DetectOutboundCodePage hr=%#lx ndet=%u", (unsigned long)hr, (unsigned)ndet);
            IUnknown_Release((IUnknown *)ml3);
        }

        IUnknown_Release((IUnknown *)fl2);
    }

    pCoUninit();
}

int main(void)
{
    test_crypt32();
    test_dwrite_fontset();
    test_mlang();
    if (g_fail) {
        fprintf(stderr, "TEST_H34_P1_AV04_A_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H34_P1_AV04_A_1440 OK\n");
    return 0;
}
