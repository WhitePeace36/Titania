/*
 * test_post141_mopup_1440.c: Regression tests for post-Push-141 mop-up batch:
 *   1. SIB-ELIDED-MALLOC-9  (src/crypt32.cpp): CertSetStoreProperty, kpi_flatten,
 *      set_prop (memory + registry store apply_copy)
 *   2. SIB-ELIDED-MALLOC-10 (src/crypt32_ext.cpp): lru_extract_key,
 *      CertRegisterPhysicalStore, CertVerifyCTLUsage (all 5 vectors),
 *      Crypt{Set,Get,Enum}KeyIdentifierProperty, CertFindSubjectIn{,Sorted}CTL,
 *      I_CryptAddSmartCardCertToStore
 *   3. SIB-ELIDED-MALLOC-12 (src/crypto.cpp): tls1_prf (exact RFC 2246 vectors,
 *      empty label/seed, large output), HP_HMAC_INFO inner/outer,
 *      CryptImportKey CRYPT_IPSEC_HMAC_KEY, BCryptCreateMultiHash
 *   4. SIB-H19B5-OLEDRAG-1024 (src/oledrag.cpp): IDragSourceHelper::InitializeFromBitmap
 *      with >1024px bitmaps (2048x1024, 3072x1536) without artificial 1024px cap
 *   5. SIB-MTA-5 (src/p4_com_classes.cpp): SpVoiceObj::ensure_mta() concurrent
 *      race-free implicit-MTA acquisition + clean release on ~SpVoiceObj()
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shobjidl.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Dynamic crypt32 / ole32 / bcrypt helpers ---- */
typedef struct {
    DWORD dwFlags;
    void *pfnHash;
    void (WINAPI *pfnOnRemoval)(void *, void *);
    DWORD cBuckets;
    DWORD cMaxEntries;
} LRU_CONFIG_T;

typedef BOOL (WINAPI *pfn_I_CryptCreateLruCache)(void *, void **);
typedef BOOL (WINAPI *pfn_I_CryptCreateLruEntry)(void *, const CRYPT_DATA_BLOB *, void *, void **);
typedef void *(WINAPI *pfn_I_CryptFindLruEntryData)(void *, const CRYPT_DATA_BLOB *, void **);
typedef BOOL (WINAPI *pfn_I_CryptInsertLruEntry)(void *, void *);
typedef void (WINAPI *pfn_I_CryptReleaseLruEntry)(void *);
typedef void *(WINAPI *pfn_I_CryptFreeLruCache)(void *, DWORD, void *);
typedef BOOL (WINAPI *pfn_I_CryptAddSmartCardCertToStore)(HCERTSTORE, const CRYPT_DATA_BLOB *, const WCHAR *, const WCHAR *, DWORD);
typedef BOOL (WINAPI *pfn_CertFindSubjectInSortedCTL)(PCRYPT_DATA_BLOB, PCCTL_CONTEXT, DWORD, void *, PCRYPT_DER_BLOB);
typedef HRESULT (WINAPI *pfn_CoGetApartmentType)(int *, int *);
typedef NTSTATUS (WINAPI *pfn_BCryptCreateMultiHash)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, ULONG, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);

#ifndef CALG_TLS1PRF
#define CALG_TLS1PRF 0x0000800A
#endif
#ifndef HP_TLS1PRF_LABEL
#define HP_TLS1PRF_LABEL 0x0006
#endif
#ifndef HP_TLS1PRF_SEED
#define HP_TLS1PRF_SEED 0x0007
#endif
#ifndef CRYPT_IPSEC_HMAC_KEY
#define CRYPT_IPSEC_HMAC_KEY 0x00000100
#endif

static const GUID MY_CLSID_DragDropHelper = { 0x4657278A, 0x411B, 0x11D2, { 0x83, 0x9A, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0xD0 } };
static const GUID MY_IID_IDragSourceHelper = { 0xDE5BF786, 0x477A, 0x11D2, { 0x83, 0x9D, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0xD0 } };
static const GUID MY_CLSID_SpVoice = { 0x96749377, 0x3391, 0x11D2, { 0x9E, 0xE3, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96 } };
static const GUID MY_IID_ISpVoice = { 0x6C44DF74, 0x72B9, 0x4992, { 0xA1, 0xEC, 0xEF, 0x99, 0x6E, 0x04, 0x22, 0xD4 } };

/* Minimal IDataObject for IDragSourceHelper::InitializeFromBitmap */
typedef struct {
    IDataObject iface;
    LONG refs;
} DummyDataObj;

static HRESULT WINAPI ddo_qi(IDataObject *self, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDataObject)) {
        *out = self;
        IDataObject_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ddo_addref(IDataObject *self) { return (ULONG)InterlockedIncrement(&((DummyDataObj *)self)->refs); }
static ULONG WINAPI ddo_release(IDataObject *self) { return (ULONG)InterlockedDecrement(&((DummyDataObj *)self)->refs); }
static HRESULT WINAPI ddo_getdata(IDataObject *s, FORMATETC *f, STGMEDIUM *m) { (void)s; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI ddo_getdatahere(IDataObject *s, FORMATETC *f, STGMEDIUM *m) { (void)s; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI ddo_querygetdata(IDataObject *s, FORMATETC *f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ddo_canonical(IDataObject *s, FORMATETC *i, FORMATETC *o) { (void)s; (void)i; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI ddo_setdata(IDataObject *s, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)s; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI ddo_enum(IDataObject *s, DWORD d, IEnumFORMATETC **o) { (void)s; (void)d; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ddo_dadvise(IDataObject *s, FORMATETC *f, DWORD a, IAdviseSink *k, DWORD *c) { (void)s; (void)f; (void)a; (void)k; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ddo_dunadvise(IDataObject *s, DWORD c) { (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ddo_enumdadvise(IDataObject *s, IEnumSTATDATA **o) { (void)s; *o = NULL; return E_NOTIMPL; }

static IDataObjectVtbl g_ddo_vtbl = {
    ddo_qi, ddo_addref, ddo_release,
    ddo_getdata, ddo_getdatahere, ddo_querygetdata, ddo_canonical,
    ddo_setdata, ddo_enum, ddo_dadvise, ddo_dunadvise, ddo_enumdadvise
};

static PCCERT_CONTEXT make_self_cert(void)
{
    BYTE name_buf[128];
    DWORD name_cb = sizeof(name_buf);
    if (!CertStrToNameA(X509_ASN_ENCODING, "CN=Post141MopupTest", CERT_X500_NAME_STR, NULL, name_buf, &name_cb, NULL))
        return NULL;
    CERT_NAME_BLOB sub = { name_cb, name_buf };
    return CertCreateSelfSignCertificate(0, &sub, CERT_CREATE_SELFSIGN_NO_KEY_INFO, NULL, NULL, NULL, NULL, NULL);
}

/* =========================================================================
 * 1. SIB-ELIDED-MALLOC-9 (src/crypt32.cpp)
 * ========================================================================= */
static void test_crypt32_probes(PCCERT_CONTEXT cert)
{
    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(mem != NULL, "CertOpenStore(MEMORY)");
    if (!mem) return;

    /* CertSetStoreProperty + CertGetStoreProperty (small & 64 KiB blob) */
    BYTE *big = (BYTE *)malloc(65536);
    CHECK(big != NULL, "malloc 64 KiB");
    if (big) {
        for (size_t i = 0; i < 65536; i++) big[i] = (BYTE)(i * 31u + 7u);
        CRYPT_DATA_BLOB b = { 65536, big };
        CHECK(CertSetStoreProperty(mem, CERT_FIRST_USER_PROP_ID + 11, 0, &b), "CertSetStoreProperty 64KiB");
        DWORD got_cb = 0;
        CHECK(CertGetStoreProperty(mem, CERT_FIRST_USER_PROP_ID + 11, NULL, &got_cb) && got_cb == 65536,
              "CertGetStoreProperty size=%lu", (unsigned long)got_cb);
        BYTE *out = (BYTE *)malloc(65536);
        if (out) {
            CHECK(CertGetStoreProperty(mem, CERT_FIRST_USER_PROP_ID + 11, out, &got_cb) &&
                  got_cb == 65536 && memcmp(out, big, 65536) == 0, "CertGetStoreProperty data");
            free(out);
        }
        /* Delete property */
        CHECK(CertSetStoreProperty(mem, CERT_FIRST_USER_PROP_ID + 11, 0, NULL), "CertSetStoreProperty delete");
        free(big);
    }

    if (cert) {
        /* kpi_flatten via CERT_KEY_PROV_INFO_PROP_ID with 2 params */
        BYTE p0[] = { 1, 2, 3, 4 }, p1[] = { 9, 8, 7, 6, 5 };
        CRYPT_KEY_PROV_PARAM kpp[2] = {
            { 1, p0, sizeof(p0), 0 },
            { 2, p1, sizeof(p1), 0 },
        };
        CRYPT_KEY_PROV_INFO kpi;
        memset(&kpi, 0, sizeof(kpi));
        kpi.pwszContainerName = (LPWSTR)L"Post141Container";
        kpi.pwszProvName = (LPWSTR)L"Microsoft Enhanced RSA and AES Cryptographic Provider";
        kpi.dwProvType = PROV_RSA_AES;
        kpi.cProvParam = 2;
        kpi.rgProvParam = kpp;
        kpi.dwKeySpec = AT_SIGNATURE;
        CHECK(CertSetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, 0, &kpi),
              "CertSetCertificateContextProperty(KPI)");
        DWORD kcb = 0;
        CHECK(CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &kcb) && kcb >= sizeof(kpi),
              "CertGetCertificateContextProperty(KPI) size=%lu", (unsigned long)kcb);

        /* set_prop on registry store (exercises apply_copy probe!) */
        HKEY hk = NULL;
        LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestPost141Mopup\\Store",
                                  0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
        CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", (long)rc);
        if (hk) {
            HCERTSTORE regst = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, hk);
            CHECK(regst != NULL, "CertOpenStore(REG)");
            if (regst) {
                PCCERT_CONTEXT added = NULL;
                CHECK(CertAddCertificateContextToStore(regst, cert, CERT_STORE_ADD_REPLACE_EXISTING, &added) && added,
                      "CertAddCertificateContextToStore(REG)");
                if (added) {
                    BYTE prop_bytes[1024];
                    for (size_t i = 0; i < sizeof(prop_bytes); i++) prop_bytes[i] = (BYTE)(i ^ 0x5A);
                    CRYPT_DATA_BLOB pb = { sizeof(prop_bytes), prop_bytes };
                    CHECK(CertSetCertificateContextProperty(added, CERT_FIRST_USER_PROP_ID + 3, 0, &pb),
                          "CertSetCertificateContextProperty(REG apply_copy)");
                    BYTE got[1024];
                    DWORD gcb = sizeof(got);
                    CHECK(CertGetCertificateContextProperty(added, CERT_FIRST_USER_PROP_ID + 3, got, &gcb) &&
                          gcb == sizeof(got) && memcmp(got, prop_bytes, sizeof(got)) == 0,
                          "CertGetCertificateContextProperty(REG)");
                    CertFreeCertificateContext(added);
                }
                CertCloseStore(regst, 0);
            }
            RegCloseKey(hk);
            RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaTestPost141Mopup");
        }
    }
    CertCloseStore(mem, 0);
}

/* =========================================================================
 * 2. SIB-ELIDED-MALLOC-10 (src/crypt32_ext.cpp)
 * ========================================================================= */
static BOOL WINAPI keyid_enum_cb(const CRYPT_HASH_BLOB *id, DWORD flags, void *res, void *arg,
                                 DWORD cprop, DWORD *ids, void **data, DWORD *cbs)
{
    (void)id; (void)flags; (void)res; (void)cprop; (void)ids; (void)data; (void)cbs;
    if (arg) (*(int *)arg)++;
    return TRUE;
}

static void test_crypt32_ext_probes(PCCERT_CONTEXT cert)
{
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    CHECK(c32 != NULL, "LoadLibrary crypt32.dll");
    if (!c32) return;

    /* 2a. LRU cache (lru_extract_key) */
    pfn_I_CryptCreateLruCache pCreateLru = (pfn_I_CryptCreateLruCache)(void *)GetProcAddress(c32, "I_CryptCreateLruCache");
    pfn_I_CryptCreateLruEntry pCreateEnt = (pfn_I_CryptCreateLruEntry)(void *)GetProcAddress(c32, "I_CryptCreateLruEntry");
    pfn_I_CryptInsertLruEntry pInsertEnt = (pfn_I_CryptInsertLruEntry)(void *)GetProcAddress(c32, "I_CryptInsertLruEntry");
    pfn_I_CryptFindLruEntryData pFindData = (pfn_I_CryptFindLruEntryData)(void *)GetProcAddress(c32, "I_CryptFindLruEntryData");
    pfn_I_CryptReleaseLruEntry pRelEnt = (pfn_I_CryptReleaseLruEntry)(void *)GetProcAddress(c32, "I_CryptReleaseLruEntry");
    pfn_I_CryptFreeLruCache pFreeLru = (pfn_I_CryptFreeLruCache)(void *)GetProcAddress(c32, "I_CryptFreeLruCache");
    CHECK(pCreateLru && pCreateEnt && pInsertEnt && pFindData && pRelEnt && pFreeLru, "LRU exports");
    if (pCreateLru && pCreateEnt && pInsertEnt && pFindData && pRelEnt && pFreeLru) {
        LRU_CONFIG_T cfg = { 0, NULL, NULL, 16, 64 };
        void *hc = NULL;
        CHECK(pCreateLru(&cfg, &hc) && hc != NULL, "I_CryptCreateLruCache");
        if (hc) {
            BYTE key_bytes[32];
            for (int i = 0; i < 32; i++) key_bytes[i] = (BYTE)(0xA0 + i);
            CRYPT_DATA_BLOB kb = { sizeof(key_bytes), key_bytes };
            int tag = 1440;
            void *he = NULL;
            CHECK(pCreateEnt(hc, &kb, &tag, &he) && he != NULL, "I_CryptCreateLruEntry");
            if (he) {
                CHECK(pInsertEnt(he, NULL), "I_CryptInsertLruEntry");
                void *found_he = NULL;
                void *val = pFindData(hc, &kb, &found_he);
                CHECK(val == &tag && found_he != NULL, "I_CryptFindLruEntryData");
                if (found_he) pRelEnt(found_he);
                pRelEnt(he);
            }
            pFreeLru(hc, 0, NULL);
        }
    }

    /* 2b. CertRegisterPhysicalStore with OpenParameters */
    BYTE open_p[128];
    memset(open_p, 0x3C, sizeof(open_p));
    CERT_PHYSICAL_STORE_INFO psi;
    memset(&psi, 0, sizeof(psi));
    psi.cbSize = sizeof(psi);
    psi.pszOpenStoreProvider = (LPSTR)CERT_STORE_PROV_MEMORY;
    psi.OpenParameters.cbData = sizeof(open_p);
    psi.OpenParameters.pbData = open_p;
    BOOL reg_ok = CertRegisterPhysicalStore(L"Post141TestSysStore", CERT_SYSTEM_STORE_CURRENT_USER,
                                            L"Post141Phys", &psi, NULL);
    CHECK(reg_ok, "CertRegisterPhysicalStore err=%lu", (unsigned long)GetLastError());
    if (reg_ok) {
        CHECK(CertUnregisterPhysicalStore(L"Post141TestSysStore", CERT_SYSTEM_STORE_CURRENT_USER, L"Post141Phys"),
              "CertUnregisterPhysicalStore");
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Microsoft\\SystemCertificates\\Post141TestSysStore");
    }

    /* 2c. CryptSet/Get/EnumKeyIdentifierProperty */
    BYTE kid_raw[20];
    for (int i = 0; i < 20; i++) kid_raw[i] = (BYTE)(0x41 + i);
    CRYPT_HASH_BLOB kid = { sizeof(kid_raw), kid_raw };
    BYTE kval[256];
    for (int i = 0; i < 256; i++) kval[i] = (BYTE)(i ^ 0xCC);
    CRYPT_DATA_BLOB kbv = { sizeof(kval), kval };
    CHECK(CryptSetKeyIdentifierProperty(&kid, CERT_FIRST_USER_PROP_ID + 5, 0, NULL, NULL, &kbv),
          "CryptSetKeyIdentifierProperty err=%lu", (unsigned long)GetLastError());
    BYTE kgot[256];
    DWORD kcb = sizeof(kgot);
    CHECK(CryptGetKeyIdentifierProperty(&kid, CERT_FIRST_USER_PROP_ID + 5, 0, NULL, NULL, kgot, &kcb) &&
          kcb == sizeof(kval) && memcmp(kgot, kval, sizeof(kval)) == 0,
          "CryptGetKeyIdentifierProperty");
    int enum_hits = 0;
    CHECK(CryptEnumKeyIdentifierProperties(&kid, CERT_FIRST_USER_PROP_ID + 5, 0, NULL, NULL, &enum_hits, keyid_enum_cb) &&
          enum_hits == 1, "CryptEnumKeyIdentifierProperties hits=%d", enum_hits);
    CHECK(CryptSetKeyIdentifierProperty(&kid, CERT_FIRST_USER_PROP_ID + 5, 0, NULL, NULL, NULL),
          "CryptSetKeyIdentifierProperty delete");

    /* 2d. CTL: CertVerifyCTLUsage (all 5 vectors), CertFindSubjectInCTL, CertFindSubjectInSortedCTL */
    BYTE subj_id_bytes[20];
    for (int i = 0; i < 20; i++) subj_id_bytes[i] = (BYTE)(0x10 + i);
    CTL_ENTRY ent;
    memset(&ent, 0, sizeof(ent));
    ent.SubjectIdentifier.cbData = sizeof(subj_id_bytes);
    ent.SubjectIdentifier.pbData = subj_id_bytes;
    LPSTR oid = (LPSTR)"1.3.6.1.5.5.7.3.1";
    BYTE list_id_bytes[4] = { 0xDE, 0xAD, 0x14, 0x40 };
    CTL_INFO cinfo;
    memset(&cinfo, 0, sizeof(cinfo));
    cinfo.dwVersion = CTL_V1;
    cinfo.SubjectUsage.cUsageIdentifier = 1;
    cinfo.SubjectUsage.rgpszUsageIdentifier = &oid;
    cinfo.ListIdentifier.cbData = sizeof(list_id_bytes);
    cinfo.ListIdentifier.pbData = list_id_bytes;
    cinfo.SubjectAlgorithm.pszObjId = (LPSTR)szOID_OIWSEC_sha1;
    GetSystemTimeAsFileTime(&cinfo.ThisUpdate);
    cinfo.cCTLEntry = 1;
    cinfo.rgCTLEntry = &ent;
    CMSG_SIGNED_ENCODE_INFO sei;
    memset(&sei, 0, sizeof(sei));
    sei.cbSize = sizeof(sei);
    BYTE enc_ctl[2048];
    DWORD enc_cb = sizeof(enc_ctl);
    BOOL enc_ok = CryptMsgEncodeAndSignCTL(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &cinfo, &sei, 0, enc_ctl, &enc_cb);
    CHECK(enc_ok, "CryptMsgEncodeAndSignCTL err=%lu", (unsigned long)GetLastError());
    if (enc_ok) {
        PCCTL_CONTEXT ctl = CertCreateCTLContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, enc_ctl, enc_cb);
        CHECK(ctl != NULL, "CertCreateCTLContext");
        if (ctl) {
            HCERTSTORE cst = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
            CHECK(cst != NULL && CertAddCTLContextToStore(cst, ctl, CERT_STORE_ADD_ALWAYS, NULL),
                  "add CTL to store");
            CTL_ANY_SUBJECT_INFO any;
            memset(&any, 0, sizeof(any));
            any.SubjectAlgorithm.pszObjId = (LPSTR)szOID_OIWSEC_sha1;
            any.SubjectIdentifier.cbData = sizeof(subj_id_bytes);
            any.SubjectIdentifier.pbData = subj_id_bytes;
            /* CertFindSubjectInCTL */
            PCTL_ENTRY fe = CertFindSubjectInCTL(X509_ASN_ENCODING, CTL_ANY_SUBJECT_TYPE, &any, ctl, 0);
            CHECK(fe != NULL && fe == &ctl->pCtlInfo->rgCTLEntry[0], "CertFindSubjectInCTL");
            /* CertFindSubjectInSortedCTL */
            pfn_CertFindSubjectInSortedCTL pSorted =
                (pfn_CertFindSubjectInSortedCTL)(void *)GetProcAddress(c32, "CertFindSubjectInSortedCTL");
            CHECK(pSorted != NULL, "GetProcAddress CertFindSubjectInSortedCTL");
            if (pSorted) {
                CRYPT_DATA_BLOB sb = { sizeof(subj_id_bytes), subj_id_bytes };
                CHECK(pSorted(&sb, ctl, 0, NULL, NULL), "CertFindSubjectInSortedCTL");
            }
            /* CertVerifyCTLUsage exercising usage_oids, list_id, signer_stores, subj_raw, stores */
            CTL_USAGE su = { 1, &oid };
            CTL_VERIFY_USAGE_PARA vp;
            memset(&vp, 0, sizeof(vp));
            vp.cbSize = sizeof(vp);
            vp.ListIdentifier.cbData = sizeof(list_id_bytes);
            vp.ListIdentifier.pbData = list_id_bytes;
            vp.cCtlStore = 1;
            vp.rghCtlStore = &cst;
            vp.cSignerStore = 1;
            vp.rghSignerStore = &cst;
            CTL_VERIFY_USAGE_STATUS vs;
            memset(&vs, 0, sizeof(vs));
            vs.cbSize = sizeof(vs);
            BOOL vu = CertVerifyCTLUsage(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                         CTL_ANY_SUBJECT_TYPE, &any, &su, 0, &vp, &vs);
            CHECK(!vu && GetLastError() == (DWORD)CRYPT_E_NO_TRUSTED_SIGNER,
                  "CertVerifyCTLUsage vu=%d err=0x%08lx", vu, (unsigned long)GetLastError());
            CertCloseStore(cst, 0);
            CertFreeCTLContext(ctl);
        }
    }

    /* 2e. I_CryptAddSmartCardCertToStore */
    pfn_I_CryptAddSmartCardCertToStore pAddSc =
        (pfn_I_CryptAddSmartCardCertToStore)(void *)GetProcAddress(c32, "I_CryptAddSmartCardCertToStore");
    CHECK(pAddSc != NULL, "GetProcAddress I_CryptAddSmartCardCertToStore");
    if (pAddSc && cert) {
        HCERTSTORE scst = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        if (scst) {
            CRYPT_DATA_BLOB cb = { cert->cbCertEncoded, cert->pbCertEncoded };
            CHECK(pAddSc(scst, &cb, L"Cont", L"Prov", PROV_RSA_FULL), "I_CryptAddSmartCardCertToStore");
            PCCERT_CONTEXT got = CertEnumCertificatesInStore(scst, NULL);
            CHECK(got != NULL, "SmartCard cert enumerated");
            if (got) CertFreeCertificateContext(got);
            CertCloseStore(scst, 0);
        }
    }
}

/* =========================================================================
 * 3. SIB-ELIDED-MALLOC-12 (src/crypto.cpp)
 * ========================================================================= */
static void test_crypto_probes(void)
{
    HCRYPTPROV prov = 0;
    CHECK(CryptAcquireContextA(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT),
          "CryptAcquireContextA err=%lu", (unsigned long)GetLastError());
    if (prov) {
        /* 3a. CryptImportKey with CRYPT_IPSEC_HMAC_KEY (unbounded 4096-byte key) */
        struct {
            BLOBHEADER hdr;
            DWORD key_len;
            BYTE key[4096];
        } big_blob;
        memset(&big_blob, 0, sizeof(big_blob));
        big_blob.hdr.bType = PLAINTEXTKEYBLOB;
        big_blob.hdr.bVersion = CUR_BLOB_VERSION;
        big_blob.hdr.aiKeyAlg = CALG_RC2;
        big_blob.key_len = 4096;
        for (int i = 0; i < 4096; i++) big_blob.key[i] = (BYTE)(i & 0xFF);
        HCRYPTKEY hbig = 0;
        CHECK(CryptImportKey(prov, (const BYTE *)&big_blob, sizeof(big_blob), 0, CRYPT_IPSEC_HMAC_KEY, &hbig) && hbig,
              "CryptImportKey(4096B HMAC) err=%lu", (unsigned long)GetLastError());

        /* 3b. HP_HMAC_INFO custom inner & outer strings */
        if (hbig) {
            HCRYPTHASH hh = 0;
            CHECK(CryptCreateHash(prov, CALG_HMAC, hbig, 0, &hh) && hh, "CryptCreateHash(CALG_HMAC)");
            if (hh) {
                BYTE inner[64], outer[64];
                memset(inner, 0x36, sizeof(inner));
                memset(outer, 0x5C, sizeof(outer));
                HMAC_INFO hi;
                memset(&hi, 0, sizeof(hi));
                hi.HashAlgid = CALG_SHA_256;
                hi.pbInnerString = inner;
                hi.cbInnerString = sizeof(inner);
                hi.pbOuterString = outer;
                hi.cbOuterString = sizeof(outer);
                CHECK(CryptSetHashParam(hh, HP_HMAC_INFO, (const BYTE *)&hi, 0),
                      "CryptSetHashParam(HP_HMAC_INFO) err=%lu", (unsigned long)GetLastError());
                CHECK(CryptHashData(hh, (const BYTE *)"payload", 7, 0), "CryptHashData");
                BYTE md[32];
                DWORD mdlen = sizeof(md);
                CHECK(CryptGetHashParam(hh, HP_HASHVAL, md, &mdlen, 0) && mdlen == 32, "HMAC digest");
                CryptDestroyHash(hh);
            }
            CryptDestroyKey(hbig);
        }

        /* 3c. tls1_prf exact RFC 2246 vectors (normal, empty label/seed, large 16 KiB output) */
        struct {
            BLOBHEADER hdr;
            DWORD key_len;
            BYTE key[16];
        } sec_blob;
        memset(&sec_blob, 0, sizeof(sec_blob));
        sec_blob.hdr.bType = PLAINTEXTKEYBLOB;
        sec_blob.hdr.bVersion = CUR_BLOB_VERSION;
        sec_blob.hdr.aiKeyAlg = CALG_RC2;
        sec_blob.key_len = 16;
        memcpy(sec_blob.key, "0123456789abcdef", 16);
        HCRYPTKEY hsec = 0;
        CHECK(CryptImportKey(prov, (const BYTE *)&sec_blob, sizeof(sec_blob), 0, CRYPT_IPSEC_HMAC_KEY, &hsec) && hsec,
              "CryptImportKey(TLS1PRF secret)");
        if (hsec) {
            static const BYTE expect_v1[48] = {
                0x16, 0x18, 0x55, 0x15, 0xc7, 0x4e, 0xcc, 0x54,
                0x10, 0x72, 0xe0, 0x20, 0x82, 0x19, 0x23, 0x41,
                0x3f, 0xe7, 0x9e, 0x3f, 0x1b, 0x10, 0x7d, 0xee,
                0x83, 0x44, 0x59, 0xad, 0x46, 0xe6, 0x16, 0xed,
                0x1f, 0xf2, 0x33, 0xc3, 0x2e, 0xe8, 0xe8, 0xf2,
                0x82, 0x66, 0xd2, 0xb0, 0xcd, 0xee, 0x20, 0x74
            };
            static const BYTE expect_v2[32] = {
                0xb4, 0x9e, 0xf7, 0x43, 0xae, 0xaa, 0xc4, 0x98,
                0x89, 0xcd, 0xc6, 0xfd, 0x74, 0x06, 0x9c, 0x76,
                0xe4, 0x6a, 0xf3, 0x72, 0x49, 0x98, 0x23, 0x28,
                0xb2, 0xfe, 0x40, 0x3d, 0x8b, 0x23, 0x75, 0x21
            };
            HCRYPTHASH hp = 0;
            CHECK(CryptCreateHash(prov, CALG_TLS1PRF, hsec, 0, &hp) && hp, "CryptCreateHash(CALG_TLS1PRF)");
            if (hp) {
                CRYPT_DATA_BLOB lbl = { 13, (BYTE *)"master secret" };
                CRYPT_DATA_BLOB sd = { 32, (BYTE *)"client_random_server_random_seed" };
                CHECK(CryptSetHashParam(hp, HP_TLS1PRF_LABEL, (const BYTE *)&lbl, 0), "HP_TLS1PRF_LABEL");
                CHECK(CryptSetHashParam(hp, HP_TLS1PRF_SEED, (const BYTE *)&sd, 0), "HP_TLS1PRF_SEED");
                BYTE out1[48];
                DWORD len1 = sizeof(out1);
                CHECK(CryptGetHashParam(hp, HP_HASHVAL, out1, &len1, 0) && len1 == 48 &&
                      memcmp(out1, expect_v1, 48) == 0, "TLS1PRF vector 1");
                /* Large 16 KiB output exercises single combined ls+p1+p2 allocation */
                BYTE *big_out = (BYTE *)malloc(16384);
                if (big_out) {
                    DWORD big_len = 16384;
                    CHECK(CryptGetHashParam(hp, HP_HASHVAL, big_out, &big_len, 0) && big_len == 16384 &&
                          memcmp(big_out, expect_v1, 48) == 0, "TLS1PRF 16KiB prefix matches v1");
                    free(big_out);
                }
                /* Empty label + empty seed (ls_len == 0 path) */
                CRYPT_DATA_BLOB empty_b = { 0, NULL };
                CHECK(CryptSetHashParam(hp, HP_TLS1PRF_LABEL, (const BYTE *)&empty_b, 0), "HP_TLS1PRF_LABEL empty");
                CHECK(CryptSetHashParam(hp, HP_TLS1PRF_SEED, (const BYTE *)&empty_b, 0), "HP_TLS1PRF_SEED empty");
                BYTE out2[32];
                DWORD len2 = sizeof(out2);
                CHECK(CryptGetHashParam(hp, HP_HASHVAL, out2, &len2, 0) && len2 == 32 &&
                      memcmp(out2, expect_v2, 32) == 0, "TLS1PRF vector 2 (empty label/seed)");
                CryptDestroyHash(hp);
            }
            CryptDestroyKey(hsec);
        }
        CryptReleaseContext(prov, 0);
    }

    /* 3d. BCryptCreateMultiHash */
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    CHECK(bc != NULL, "LoadLibrary bcrypt.dll");
    if (bc) {
        pfn_BCryptCreateMultiHash pMulti =
            (pfn_BCryptCreateMultiHash)(void *)GetProcAddress(bc, "BCryptCreateMultiHash");
        CHECK(pMulti != NULL, "GetProcAddress BCryptCreateMultiHash");
        BCRYPT_ALG_HANDLE alg = NULL;
        NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_HASH_REUSABLE_FLAG);
        CHECK(st == 0 && alg != NULL, "BCryptOpenAlgorithmProvider st=0x%08lx", (unsigned long)st);
        if (pMulti && alg) {
            BCRYPT_HASH_HANDLE mh = NULL;
            st = pMulti(alg, &mh, 4, NULL, 0, NULL, 0, BCRYPT_HASH_REUSABLE_FLAG);
            CHECK(st == 0 && mh != NULL, "BCryptCreateMultiHash(4) st=0x%08lx", (unsigned long)st);
            if (mh) BCryptDestroyHash(mh);
            mh = (BCRYPT_HASH_HANDLE)(uintptr_t)0x1234;
            st = pMulti(alg, &mh, 0, NULL, 0, NULL, 0, 0);
            CHECK(st == (NTSTATUS)0xC000000D && mh == NULL, "BCryptCreateMultiHash(0) st=0x%08lx", (unsigned long)st);
            if (sizeof(void *) == 4) {
                mh = (BCRYPT_HASH_HANDLE)(uintptr_t)0x1234;
                st = pMulti(alg, &mh, 0x40000000u, NULL, 0, NULL, 0, 0);
                CHECK(st == (NTSTATUS)0xC0000017 && mh == NULL,
                      "BCryptCreateMultiHash(i386 overflow) st=0x%08lx", (unsigned long)st);
            }
            BCryptCloseAlgorithmProvider(alg, 0);
        }
    }
}

/* =========================================================================
 * 4. SIB-H19B5-OLEDRAG-1024 (src/oledrag.cpp)
 * ========================================================================= */
static HBITMAP make_solid_dib(int w, int h)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (bmp && bits) memset(bits, 0x7F, (size_t)w * (size_t)h * 4u);
    return bmp;
}

static void test_oledrag_uncapped(void)
{
    IDragSourceHelper *sh = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_DragDropHelper, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IDragSourceHelper, (void **)&sh);
    CHECK(SUCCEEDED(hr) && sh != NULL, "CoCreateInstance(DragDropHelper) hr=0x%08lx", (unsigned long)hr);
    if (!sh) return;

    DummyDataObj ddo = { { &g_ddo_vtbl }, 1 };

    /* 2048x1024 (> 1024px) must succeed without artificial downscale */
    HBITMAP b1 = make_solid_dib(2048, 1024);
    CHECK(b1 != NULL, "make_solid_dib 2048x1024");
    if (b1) {
        SHDRAGIMAGE img = { { 2048, 1024 }, { 1000, 10 }, b1, CLR_NONE };
        hr = IDragSourceHelper_InitializeFromBitmap(sh, &img, &ddo.iface);
        CHECK(hr == S_OK, "InitializeFromBitmap(2048x1024) hr=0x%08lx", (unsigned long)hr);
        if (FAILED(hr)) DeleteObject(b1);
    }

    /* 3072x1536 (> 2048px) must also succeed */
    HBITMAP b2 = make_solid_dib(3072, 1536);
    CHECK(b2 != NULL, "make_solid_dib 3072x1536");
    if (b2) {
        SHDRAGIMAGE img = { { 3072, 1536 }, { 500, 250 }, b2, CLR_NONE };
        hr = IDragSourceHelper_InitializeFromBitmap(sh, &img, &ddo.iface);
        CHECK(hr == S_OK, "InitializeFromBitmap(3072x1536) hr=0x%08lx", (unsigned long)hr);
        if (FAILED(hr)) DeleteObject(b2);
    }

    /* NULL bitmap must fail cleanly */
    {
        SHDRAGIMAGE bad = { { 16, 16 }, { 0, 0 }, NULL, CLR_NONE };
        hr = IDragSourceHelper_InitializeFromBitmap(sh, &bad, &ddo.iface);
        CHECK(hr == E_FAIL, "InitializeFromBitmap(NULL bmp) hr=0x%08lx", (unsigned long)hr);
    }

    IDragSourceHelper_Release(sh);
}

/* =========================================================================
 * 5. SIB-MTA-5 (src/p4_com_classes.cpp SpVoiceObj::ensure_mta race & release)
 * ========================================================================= */
typedef struct {
    IUnknown *voice;
    HANDLE go_ev;
    pfn_CoGetApartmentType pGetApt;
    int idx;
    HRESULT call_hr;
    HRESULT apt_hr;
    int apt_type;
    int apt_qual;
} SpMtaWorkerArg;

typedef HRESULT (WINAPI *pfn_SpSetOutput)(IUnknown *, IUnknown *, BOOL);
typedef HRESULT (WINAPI *pfn_SpSetVoice)(IUnknown *, IUnknown *);

static DWORD WINAPI sp_mta_race_worker(LPVOID p)
{
    SpMtaWorkerArg *a = (SpMtaWorkerArg *)p;
    WaitForSingleObject(a->go_ev, 5000);
    void **vt = *(void ***)a->voice;
    if ((a->idx & 1) == 0) {
        pfn_SpSetOutput fn = (pfn_SpSetOutput)vt[13];
        a->call_hr = fn(a->voice, NULL, TRUE);
    } else {
        pfn_SpSetVoice fn = (pfn_SpSetVoice)vt[18];
        a->call_hr = fn(a->voice, NULL);
    }
    /* Immediately after ensure_mta() returns, implicit MTA MUST already be active! */
    a->apt_type = -1;
    a->apt_qual = -1;
    a->apt_hr = a->pGetApt(&a->apt_type, &a->apt_qual);
    return 0;
}

static DWORD WINAPI check_uninit_apt_worker(LPVOID p)
{
    SpMtaWorkerArg *a = (SpMtaWorkerArg *)p;
    a->apt_type = -1;
    a->apt_qual = -1;
    a->apt_hr = a->pGetApt(&a->apt_type, &a->apt_qual);
    return 0;
}

static void test_spvoice_mta_race(void)
{
    HMODULE ole = GetModuleHandleA("ole32.dll");
    pfn_CoGetApartmentType pGetApt = ole ? (pfn_CoGetApartmentType)(void *)GetProcAddress(ole, "CoGetApartmentType") : NULL;
    CHECK(pGetApt != NULL, "GetProcAddress CoGetApartmentType");
    if (!pGetApt) return;

    /* Baseline: main thread is STA, so an uninitialized thread must see CO_E_NOTINITIALIZED */
    {
        SpMtaWorkerArg probe;
        memset(&probe, 0, sizeof(probe));
        probe.pGetApt = pGetApt;
        HANDLE th = CreateThread(NULL, 0, check_uninit_apt_worker, &probe, 0, NULL);
        CHECK(th != NULL, "CreateThread baseline");
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(probe.apt_hr == CO_E_NOTINITIALIZED, "baseline uninit apt hr=0x%08lx", (unsigned long)probe.apt_hr);
    }

    for (int round = 0; round < 16; round++) {
        IUnknown *voice = NULL;
        HRESULT hr = CoCreateInstance(&MY_CLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER,
                                      &MY_IID_ISpVoice, (void **)&voice);
        CHECK(SUCCEEDED(hr) && voice != NULL, "round %d CoCreateInstance(SpVoice) hr=0x%08lx", round, (unsigned long)hr);
        if (!voice) break;

        HANDLE go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        enum { NWORKERS = 8 };
        SpMtaWorkerArg args[NWORKERS];
        HANDLE ths[NWORKERS];
        for (int i = 0; i < NWORKERS; i++) {
            memset(&args[i], 0, sizeof(args[i]));
            args[i].voice = voice;
            args[i].go_ev = go_ev;
            args[i].pGetApt = pGetApt;
            args[i].idx = i;
            ths[i] = CreateThread(NULL, 0, sp_mta_race_worker, &args[i], 0, NULL);
            CHECK(ths[i] != NULL, "round %d CreateThread(%d)", round, i);
        }
        SetEvent(go_ev);
        WaitForMultipleObjects(NWORKERS, ths, TRUE, 10000);
        for (int i = 0; i < NWORKERS; i++) {
            if (ths[i]) CloseHandle(ths[i]);
            CHECK(SUCCEEDED(args[i].call_hr), "round %d worker %d call hr=0x%08lx", round, i, (unsigned long)args[i].call_hr);
            CHECK(args[i].apt_hr == S_OK && args[i].apt_type == 1 /* APTTYPE_MTA */ &&
                  args[i].apt_qual == 1 /* APTTYPEQUALIFIER_IMPLICIT_MTA */,
                  "round %d worker %d implicit MTA race! hr=0x%08lx type=%d qual=%d",
                  round, i, (unsigned long)args[i].apt_hr, args[i].apt_type, args[i].apt_qual);
        }
        CloseHandle(go_ev);
        IUnknown_Release(voice);

        /* After SpVoice destruction, implicit MTA must be released (zero leak) */
        SpMtaWorkerArg after;
        memset(&after, 0, sizeof(after));
        after.pGetApt = pGetApt;
        HANDLE th = CreateThread(NULL, 0, check_uninit_apt_worker, &after, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(after.apt_hr == CO_E_NOTINITIALIZED,
              "round %d post-Release MTA leaked! hr=0x%08lx type=%d qual=%d",
              round, (unsigned long)after.apt_hr, after.apt_type, after.apt_qual);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx(STA) hr=0x%08lx", (unsigned long)hr);

    PCCERT_CONTEXT cert = make_self_cert();
    CHECK(cert != NULL, "make_self_cert");

    test_crypt32_probes(cert);
    test_crypt32_ext_probes(cert);
    if (cert) CertFreeCertificateContext(cert);

    test_crypto_probes();
    test_oledrag_uncapped();
    test_spvoice_mta_race();

    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_POST141_MOPUP_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_POST141_MOPUP_1440 OK (%d checks)\n", g_pass);
    return 0;
}
