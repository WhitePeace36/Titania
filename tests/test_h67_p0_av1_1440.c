/*
 * Focused dual-arch regression tests for Hunt 67 P0 (H67-AV-01) + H67-AV-03 (crypt_chain):
 *   - CNG publish() + tt_poke + ABA-safe obj_destroy rollback:
 *     BCryptGenerateSymmetricKey, BCryptGenerateKeyPair, BCryptImportKeyPair,
 *     BCryptDuplicateKey, BCryptSecretAgreement
 *   - NCrypt nc_register() + tt_poke_copy + ABA-safe nc_close rollback:
 *     NCryptOpenStorageProvider, NCryptCreatePersistedKey,
 *     NCryptGetProperty("Provider Handle"), NCryptImportKey, NCryptSecretAgreement
 *   - CryptChain engine_register() + tt_poke_copy + rollback & CertVerifyRevocation hardening:
 *     CertCreateCertificateChainEngine, CertVerifyRevocation
 *   - Crypt32 CertAddEncodedCertificateToStore & CertAddSerializedElementToStore:
 *     tt_poke_copy + ctx_release rollback
 *   - Locked-container smoke paths (user32, gdi32, ole32)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG pause;
    volatile LONG paused;
} FlipArg;

static DWORD WINAPI flip_thread(void *arg)
{
    FlipArg *fa = (FlipArg *)arg;
    DWORD oldp = 0;
    int iter = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        if (InterlockedCompareExchange(&fa->pause, 0, 0)) {
            VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
            InterlockedExchange(&fa->paused, 1);
            while (InterlockedCompareExchange(&fa->pause, 0, 0) && !InterlockedCompareExchange(&fa->stop, 0, 0))
                SwitchToThread();
            InterlockedExchange(&fa->paused, 0);
            continue;
        }
        VirtualProtect(fa->page, 4096, (iter++ & 1) ? PAGE_READWRITE : PAGE_NOACCESS, &oldp);
    }
    VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void flip_pause(FlipArg *fa)
{
    InterlockedExchange(&fa->pause, 1);
    while (!InterlockedCompareExchange(&fa->paused, 0, 0))
        SwitchToThread();
}

static void flip_resume(FlipArg *fa)
{
    InterlockedExchange(&fa->pause, 0);
    while (InterlockedCompareExchange(&fa->paused, 0, 0))
        SwitchToThread();
}

/* Generate a genuine self-signed X.509 cert via CertCreateSelfSignCertificate. */
static PCCERT_CONTEXT make_test_cert(void)
{
    BYTE name_der[256];
    DWORD name_cb = sizeof(name_der);
    if (!CertStrToNameA(X509_ASN_ENCODING, "CN=h67test", CERT_X500_NAME_STR, NULL, name_der, &name_cb, NULL))
        return NULL;
    CERT_NAME_BLOB subj = { name_cb, name_der };
    return CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
}

/* ---- 1. CNG (bcrypt.dll) ---- */
static void test_bcrypt(FlipArg *fa)
{
    BCRYPT_ALG_HANDLE aes = NULL, ecdh = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&aes, BCRYPT_AES_ALGORITHM, NULL, 0) == 0, "BCryptOpenAlg AES");
    CHECK(BCryptOpenAlgorithmProvider(&ecdh, BCRYPT_ECDH_P256_ALGORITHM, NULL, 0) == 0, "BCryptOpenAlg ECDH_P256");
    if (!aes || !ecdh) return;

    BYTE secret[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    NTSTATUS st = BCryptGenerateSymmetricKey(aes, (BCRYPT_KEY_HANDLE *)g_ro_page, NULL, 0, secret, sizeof(secret), 0);
    CHECK(st == (NTSTATUS)0xC000000D, "GenerateSymmetricKey RO out -> %#lx", (unsigned long)st);
    st = BCryptGenerateSymmetricKey(aes, (BCRYPT_KEY_HANDLE *)g_na_page, NULL, 0, secret, sizeof(secret), 0);
    CHECK(st == (NTSTATUS)0xC000000D, "GenerateSymmetricKey NA out -> %#lx", (unsigned long)st);

    BCRYPT_KEY_HANDLE k1 = NULL, kdup = NULL;
    CHECK(BCryptGenerateSymmetricKey(aes, &k1, NULL, 0, secret, sizeof(secret), 0) == 0 && k1 != NULL, "GenerateSymmetricKey valid");
    st = BCryptDuplicateKey(k1, (BCRYPT_KEY_HANDLE *)g_ro_page, NULL, 0, 0);
    CHECK(st == (NTSTATUS)0xC000000D, "DuplicateKey RO out -> %#lx", (unsigned long)st);
    st = BCryptDuplicateKey(k1, (BCRYPT_KEY_HANDLE *)g_na_page, NULL, 0, 0);
    CHECK(st == (NTSTATUS)0xC000000D, "DuplicateKey NA out -> %#lx", (unsigned long)st);
    CHECK(BCryptDuplicateKey(k1, &kdup, NULL, 0, 0) == 0 && kdup != NULL, "DuplicateKey valid");
    BCryptDestroyKey(kdup);

    /* Asymmetric keypair + import + secret agreement */
    st = BCryptGenerateKeyPair(ecdh, (BCRYPT_KEY_HANDLE *)g_ro_page, 256, 0);
    CHECK(st == (NTSTATUS)0xC000000D, "GenerateKeyPair RO out -> %#lx", (unsigned long)st);
    st = BCryptGenerateKeyPair(ecdh, (BCRYPT_KEY_HANDLE *)g_na_page, 256, 0);
    CHECK(st == (NTSTATUS)0xC000000D, "GenerateKeyPair NA out -> %#lx", (unsigned long)st);

    BCRYPT_KEY_HANDLE ek1 = NULL, ek2 = NULL;
    CHECK(BCryptGenerateKeyPair(ecdh, &ek1, 256, 0) == 0 && BCryptFinalizeKeyPair(ek1, 0) == 0, "ECDH key1");
    CHECK(BCryptGenerateKeyPair(ecdh, &ek2, 256, 0) == 0 && BCryptFinalizeKeyPair(ek2, 0) == 0, "ECDH key2");

    ULONG pub_cb = 0;
    CHECK(BCryptExportKey(ek2, NULL, BCRYPT_ECCPUBLIC_BLOB, NULL, 0, &pub_cb, 0) == 0 && pub_cb > 0, "ExportKey size");
    BYTE *pub_blob = (BYTE *)malloc(pub_cb);
    CHECK(pub_blob && BCryptExportKey(ek2, NULL, BCRYPT_ECCPUBLIC_BLOB, pub_blob, pub_cb, &pub_cb, 0) == 0, "ExportKey data");

    if (pub_blob) {
        st = BCryptImportKeyPair(ecdh, NULL, BCRYPT_ECCPUBLIC_BLOB, (BCRYPT_KEY_HANDLE *)g_ro_page, pub_blob, pub_cb, 0);
        CHECK(st == (NTSTATUS)0xC000000D, "ImportKeyPair RO out -> %#lx", (unsigned long)st);
        BCRYPT_KEY_HANDLE imp = NULL;
        CHECK(BCryptImportKeyPair(ecdh, NULL, BCRYPT_ECCPUBLIC_BLOB, &imp, pub_blob, pub_cb, 0) == 0 && imp != NULL, "ImportKeyPair valid");
        if (imp) BCryptDestroyKey(imp);
    }

    st = BCryptSecretAgreement(ek1, ek2, (BCRYPT_SECRET_HANDLE *)g_ro_page, 0);
    CHECK(st == (NTSTATUS)0xC000000D, "SecretAgreement RO out -> %#lx", (unsigned long)st);
    BCRYPT_SECRET_HANDLE sec = NULL;
    CHECK(BCryptSecretAgreement(ek1, ek2, &sec, 0) == 0 && sec != NULL, "SecretAgreement valid");
    if (sec) BCryptDestroySecret(sec);

    /* Concurrent VirtualProtect TOCTOU stress on output handle slot */
    BCRYPT_KEY_HANDLE *slot = (BCRYPT_KEY_HANDLE *)fa->page;
    flip_resume(fa);
    for (int i = 0; i < 150; i++) {
        BCRYPT_KEY_HANDLE kh = NULL;
        st = BCryptGenerateSymmetricKey(aes, slot, NULL, 0, secret, sizeof(secret), 0);
        if (st == 0) {
            flip_pause(fa);
            kh = *slot;
            *slot = NULL;
            flip_resume(fa);
            if (kh) BCryptDestroyKey(kh);
        }
        st = BCryptDuplicateKey(k1, slot, NULL, 0, 0);
        if (st == 0) {
            flip_pause(fa);
            kh = *slot;
            *slot = NULL;
            flip_resume(fa);
            if (kh) BCryptDestroyKey(kh);
        }
        st = BCryptGenerateKeyPair(ecdh, slot, 256, 0);
        if (st == 0) {
            flip_pause(fa);
            kh = *slot;
            *slot = NULL;
            flip_resume(fa);
            if (kh) BCryptDestroyKey(kh);
        }
        if (pub_blob) {
            st = BCryptImportKeyPair(ecdh, NULL, BCRYPT_ECCPUBLIC_BLOB, slot, pub_blob, pub_cb, 0);
            if (st == 0) {
                flip_pause(fa);
                kh = *slot;
                *slot = NULL;
                flip_resume(fa);
                if (kh) BCryptDestroyKey(kh);
            }
        }
        st = BCryptSecretAgreement(ek1, ek2, (BCRYPT_SECRET_HANDLE *)slot, 0);
        if (st == 0) {
            flip_pause(fa);
            BCRYPT_SECRET_HANDLE sh = *(BCRYPT_SECRET_HANDLE *)slot;
            *slot = NULL;
            flip_resume(fa);
            if (sh) BCryptDestroySecret(sh);
        }
    }
    flip_pause(fa);

    free(pub_blob);
    BCryptDestroyKey(ek2);
    BCryptDestroyKey(ek1);
    BCryptDestroyKey(k1);
    BCryptCloseAlgorithmProvider(ecdh, 0);
    BCryptCloseAlgorithmProvider(aes, 0);
}

/* ---- 2. NCrypt (ncrypt.dll) ---- */
static void test_ncrypt(FlipArg *fa)
{
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    CHECK(nc != NULL, "LoadLibraryA(ncrypt.dll)");
    if (!nc) return;

    typedef LONG (WINAPI *pNCryptOpenStorageProvider)(ULONG_PTR *, const WCHAR *, DWORD);
    typedef LONG (WINAPI *pNCryptFreeObject)(ULONG_PTR);
    typedef LONG (WINAPI *pNCryptCreatePersistedKey)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
    typedef LONG (WINAPI *pNCryptFinalizeKey)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *pNCryptGetProperty)(ULONG_PTR, const WCHAR *, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *pNCryptSecretAgreement)(ULONG_PTR, ULONG_PTR, ULONG_PTR *, DWORD);

    pNCryptOpenStorageProvider fn_open = (pNCryptOpenStorageProvider)GetProcAddress(nc, "NCryptOpenStorageProvider");
    pNCryptFreeObject fn_free = (pNCryptFreeObject)GetProcAddress(nc, "NCryptFreeObject");
    pNCryptCreatePersistedKey fn_create = (pNCryptCreatePersistedKey)GetProcAddress(nc, "NCryptCreatePersistedKey");
    pNCryptFinalizeKey fn_fin = (pNCryptFinalizeKey)GetProcAddress(nc, "NCryptFinalizeKey");
    pNCryptGetProperty fn_getp = (pNCryptGetProperty)GetProcAddress(nc, "NCryptGetProperty");
    pNCryptSecretAgreement fn_sec = (pNCryptSecretAgreement)GetProcAddress(nc, "NCryptSecretAgreement");
    CHECK(fn_open && fn_free && fn_create && fn_fin && fn_getp && fn_sec, "NCrypt exports");
    if (!fn_open || !fn_free || !fn_create || !fn_fin || !fn_getp || !fn_sec) { FreeLibrary(nc); return; }

    LONG st = fn_open((ULONG_PTR *)g_ro_page, NULL, 0);
    CHECK(st != 0, "NCryptOpenStorageProvider RO out -> %#lx", (unsigned long)st);
    st = fn_open((ULONG_PTR *)g_na_page, NULL, 0);
    CHECK(st != 0, "NCryptOpenStorageProvider NA out -> %#lx", (unsigned long)st);

    ULONG_PTR prov = 0;
    CHECK(fn_open(&prov, NULL, 0) == 0 && prov != 0, "NCryptOpenStorageProvider valid");

    st = fn_create(prov, (ULONG_PTR *)g_ro_page, L"ECDH_P256", NULL, 0, 0);
    CHECK(st != 0, "NCryptCreatePersistedKey RO out -> %#lx", (unsigned long)st);

    ULONG_PTR k1 = 0, k2 = 0;
    CHECK(fn_create(prov, &k1, L"ECDH_P256", NULL, 0, 0) == 0 && fn_fin(k1, 0) == 0, "NCrypt ECDH k1");
    CHECK(fn_create(prov, &k2, L"ECDH_P256", NULL, 0, 0) == 0 && fn_fin(k2, 0) == 0, "NCrypt ECDH k2");

    DWORD cb = 0;
    st = fn_getp(k1, L"Provider Handle", (BYTE *)g_ro_page, sizeof(ULONG_PTR), &cb, 0);
    CHECK(st != 0, "NCryptGetProperty(Provider Handle) RO out -> %#lx", (unsigned long)st);

    ULONG_PTR ph_out = 0;
    cb = 0;
    CHECK(fn_getp(k1, L"Provider Handle", (BYTE *)&ph_out, sizeof(ph_out), &cb, 0) == 0 && ph_out != 0 && cb == sizeof(ph_out),
          "NCryptGetProperty(Provider Handle) valid");
    if (ph_out) CHECK(fn_free(ph_out) == 0, "NCryptFreeObject(Provider Handle)");

    st = fn_sec(k1, k2, (ULONG_PTR *)g_ro_page, 0);
    CHECK(st != 0, "NCryptSecretAgreement RO out -> %#lx", (unsigned long)st);

    /* Concurrent VirtualProtect TOCTOU stress */
    ULONG_PTR *slot = (ULONG_PTR *)fa->page;
    flip_resume(fa);
    for (int i = 0; i < 120; i++) {
        ULONG_PTR h = 0;
        if (fn_open(slot, NULL, 0) == 0) {
            flip_pause(fa); h = *slot; *slot = 0; flip_resume(fa);
            if (h) fn_free(h);
        }
        if (fn_create(prov, slot, L"ECDH_P256", NULL, 0, 0) == 0) {
            flip_pause(fa); h = *slot; *slot = 0; flip_resume(fa);
            if (h) fn_free(h);
        }
        cb = 0;
        if (fn_getp(k1, L"Provider Handle", (BYTE *)slot, sizeof(ULONG_PTR), &cb, 0) == 0) {
            flip_pause(fa); h = *slot; *slot = 0; flip_resume(fa);
            if (h) fn_free(h);
        }
        if (fn_sec(k1, k2, slot, 0) == 0) {
            flip_pause(fa); h = *slot; *slot = 0; flip_resume(fa);
            if (h) fn_free(h);
        }
    }
    flip_pause(fa);

    fn_free(k2);
    fn_free(k1);
    fn_free(prov);
    FreeLibrary(nc);
}

/* ---- 3. CryptChain & Crypt32 ---- */
static void test_crypt32_and_chain(FlipArg *fa)
{
    CERT_CHAIN_ENGINE_CONFIG cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cbSize = sizeof(cfg);

    BOOL ok = CertCreateCertificateChainEngine(&cfg, (HCERTCHAINENGINE *)g_ro_page);
    CHECK(!ok, "CertCreateCertificateChainEngine RO out should fail");
    ok = CertCreateCertificateChainEngine(&cfg, (HCERTCHAINENGINE *)g_na_page);
    CHECK(!ok, "CertCreateCertificateChainEngine NA out should fail");
    HCERTCHAINENGINE eng = NULL;
    ok = CertCreateCertificateChainEngine(&cfg, &eng);
    CHECK(ok && eng != NULL, "CertCreateCertificateChainEngine valid");
    if (eng) CertFreeCertificateChainEngine(eng);

    PCCERT_CONTEXT seed_cert = make_test_cert();
    CHECK(seed_cert != NULL, "make_test_cert");
    if (!seed_cert) return;
    const BYTE *cert_der = seed_cert->pbCertEncoded;
    DWORD cert_len = seed_cert->cbCertEncoded;

    /* CertAddEncodedCertificateToStore (NULL store + memory store) */
    ok = CertAddEncodedCertificateToStore(NULL, X509_ASN_ENCODING, cert_der, cert_len,
                                          CERT_STORE_ADD_ALWAYS, (PCCERT_CONTEXT *)g_ro_page);
    CHECK(!ok, "CertAddEncodedCertificateToStore(NULL, RO out) should fail");
    PCCERT_CONTEXT c0 = NULL;
    ok = CertAddEncodedCertificateToStore(NULL, X509_ASN_ENCODING, cert_der, cert_len,
                                          CERT_STORE_ADD_ALWAYS, &c0);
    CHECK(ok && c0 != NULL, "CertAddEncodedCertificateToStore(NULL) valid");

    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(mem != NULL, "CertOpenStore(MEMORY)");
    if (mem) {
        ok = CertAddEncodedCertificateToStore(mem, X509_ASN_ENCODING, cert_der, cert_len,
                                              CERT_STORE_ADD_ALWAYS, (PCCERT_CONTEXT *)g_ro_page);
        CHECK(!ok, "CertAddEncodedCertificateToStore(mem, RO out) should fail");
        PCCERT_CONTEXT c1 = NULL;
        ok = CertAddEncodedCertificateToStore(mem, X509_ASN_ENCODING, cert_der, cert_len,
                                              CERT_STORE_ADD_ALWAYS, &c1);
        CHECK(ok && c1 != NULL, "CertAddEncodedCertificateToStore(mem) valid");
        if (c1) {
            DWORD slen = 0;
            CHECK(CertSerializeCertificateStoreElement(c1, 0, NULL, &slen) && slen > 0, "Serialize size");
            BYTE *sbuf = (BYTE *)malloc(slen);
            if (sbuf && CertSerializeCertificateStoreElement(c1, 0, sbuf, &slen)) {
                ok = CertAddSerializedElementToStore(mem, sbuf, slen, CERT_STORE_ADD_ALWAYS, 0,
                                                     CERT_STORE_CERTIFICATE_CONTEXT_FLAG,
                                                     (DWORD *)g_ro_page, NULL);
                CHECK(!ok, "CertAddSerializedElementToStore(RO type_out) should fail");
                ok = CertAddSerializedElementToStore(mem, sbuf, slen, CERT_STORE_ADD_ALWAYS, 0,
                                                     CERT_STORE_CERTIFICATE_CONTEXT_FLAG,
                                                     NULL, (const void **)g_ro_page);
                CHECK(!ok, "CertAddSerializedElementToStore(RO out) should fail");
                DWORD ctype = 0;
                const void *sc = NULL;
                ok = CertAddSerializedElementToStore(mem, sbuf, slen, CERT_STORE_ADD_ALWAYS, 0,
                                                     CERT_STORE_CERTIFICATE_CONTEXT_FLAG,
                                                     &ctype, &sc);
                CHECK(ok && ctype == CERT_STORE_CERTIFICATE_CONTEXT && sc != NULL,
                      "CertAddSerializedElementToStore valid");
                if (sc) CertFreeCertificateContext((PCCERT_CONTEXT)sc);
            }
            free(sbuf);
            CertFreeCertificateContext(c1);
        }
        CertCloseStore(mem, 0);
    }

    /* CertVerifyRevocation (H67-AV-03) */
    CERT_REVOCATION_STATUS rstat;
    memset(&rstat, 0, sizeof(rstat));
    rstat.cbSize = sizeof(rstat);
    CHECK(!CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 0, NULL, 0, NULL,
                                (PCERT_REVOCATION_STATUS)g_ro_page), "CertVerifyRevocation RO status");
    CHECK(!CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 0, NULL, 0, NULL,
                                (PCERT_REVOCATION_STATUS)g_na_page), "CertVerifyRevocation NA status");
    CHECK(CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 0, NULL, 0, NULL, &rstat),
          "CertVerifyRevocation n=0 valid");
    if (c0) {
        void *ctxs[1] = { (void *)c0 };
        CHECK(!CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, (PVOID *)g_na_page,
                                    CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION, NULL, &rstat),
              "CertVerifyRevocation NA contexts");
        CHECK(!CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctxs,
                                    CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION, (PCERT_REVOCATION_PARA)g_na_page, &rstat),
              "CertVerifyRevocation NA para");
        /* Valid cert, cache-only -> returns FALSE with CRYPT_E_NO_REVOCATION_CHECK, no crash */
        CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctxs,
                             CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION, NULL, &rstat);
    }

    /* Concurrent VirtualProtect TOCTOU stress on CertChain / CertAddEncoded / CertVerifyRevocation */
    void **slot = (void **)fa->page;
    CERT_REVOCATION_STATUS *rslot = (CERT_REVOCATION_STATUS *)((BYTE *)fa->page + 64);
    rslot->cbSize = sizeof(*rslot);
    flip_resume(fa);
    for (int i = 0; i < 120; i++) {
        if (CertCreateCertificateChainEngine(&cfg, (HCERTCHAINENGINE *)slot)) {
            flip_pause(fa);
            HCERTCHAINENGINE h = (HCERTCHAINENGINE)*slot;
            *slot = NULL;
            flip_resume(fa);
            if (h) CertFreeCertificateChainEngine(h);
        }
        if (CertAddEncodedCertificateToStore(NULL, X509_ASN_ENCODING, cert_der, cert_len,
                                             CERT_STORE_ADD_ALWAYS, (PCCERT_CONTEXT *)slot)) {
            flip_pause(fa);
            PCCERT_CONTEXT h = (PCCERT_CONTEXT)*slot;
            *slot = NULL;
            flip_resume(fa);
            if (h) CertFreeCertificateContext(h);
        }
        CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 0, NULL, 0, NULL, rslot);
    }
    flip_pause(fa);
    if (c0) CertFreeCertificateContext(c0);
    CertFreeCertificateContext(seed_cert);
}

/* ---- 4. Locked-container smoke paths ---- */
static LRESULT CALLBACK smoke_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static void test_locked_container_smoke(void)
{
    /* user32 RegisterClassExW */
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = smoke_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H67P0Av1SmokeClass";
    ATOM a = RegisterClassExW(&wc);
    CHECK(a != 0, "RegisterClassExW smoke");
    if (a) UnregisterClassW(wc.lpszClassName, wc.hInstance);

    /* gdi32 CreateCompatibleDC + SetVirtualResolution */
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC smoke");
    if (dc) {
        typedef BOOL (WINAPI *pSetVirtualResolution)(HDC, DWORD, DWORD, DWORD, DWORD);
        HMODULE gdi = GetModuleHandleA("gdi32.dll");
        pSetVirtualResolution fn_svr = gdi ? (pSetVirtualResolution)GetProcAddress(gdi, "SetVirtualResolution") : NULL;
        if (fn_svr) {
            CHECK(fn_svr(dc, 1920, 1080, 500, 300), "SetVirtualResolution set");
            CHECK(fn_svr(dc, 0, 0, 0, 0), "SetVirtualResolution reset");
        }
        DeleteDC(dc);
    }

    /* ole32 CreateObjrefMoniker */
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) {
        IMoniker *mk = NULL;
        HRESULT hr = CreateObjrefMoniker(NULL, &mk);
        CHECK(SUCCEEDED(hr) && mk != NULL, "CreateObjrefMoniker smoke -> %#lx", (unsigned long)hr);
        if (mk) IMoniker_Release(mk);
        CoUninitialize();
    }
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro_page && g_na_page && flip_page, "VirtualAlloc pages");
    if (!g_ro_page || !g_na_page || !flip_page) return 1;

    FlipArg fa = { flip_page, 0, 1, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_thread, &fa, 0, NULL);
    CHECK(th != NULL, "CreateThread flip");
    if (th) {
        while (!InterlockedCompareExchange(&fa.paused, 0, 0)) SwitchToThread();
    }

    test_bcrypt(&fa);
    test_ncrypt(&fa);
    test_crypt32_and_chain(&fa);
    test_locked_container_smoke();

    if (th) {
        InterlockedExchange(&fa.stop, 1);
        InterlockedExchange(&fa.pause, 0);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    VirtualFree(flip_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H67_P0_AV1_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H67_P0_AV1_1440 OK\n");
    return 0;
}
