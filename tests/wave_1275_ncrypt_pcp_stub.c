/* Wave 1275: Microsoft Platform Crypto Provider (PCP) lightweight Proton-matching stub. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ncrypt.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s\n", __LINE__, (msg)); \
        failures++; \
    } \
} while (0)

#define CHECK_ST(got, exp, msg) do { \
    SECURITY_STATUS _g = (got), _e = (exp); \
    if (_g != _e) { \
        fprintf(stderr, "FAIL line %d: %s (got 0x%08lx expected 0x%08lx)\n", \
                __LINE__, (msg), (unsigned long)_g, (unsigned long)_e); \
        failures++; \
    } \
} while (0)

int main(void)
{
    NCRYPT_PROV_HANDLE ksp = 0, pcp = 0, pcp2 = 0;
    NCRYPT_KEY_HANDLE ksp_key = 0, ksp_key2 = 0, pcp_key = 0;
    DWORD cb = 0, dw = 0;
    WCHAR wbuf[128];

    /* 1. Open existing KSP and create a persisted key to verify PCP isolation. */
    CHECK_ST(NCryptOpenStorageProvider(&ksp, MS_KEY_STORAGE_PROVIDER, 0), ERROR_SUCCESS, "open KSP");
    CHECK(ksp != 0, "KSP handle non-zero");

    if (NCryptOpenKey(ksp, &ksp_key, L"w1275-ksp-isolation-key", 0, 0) == ERROR_SUCCESS)
        NCryptDeleteKey(ksp_key, 0);
    ksp_key = 0;

    CHECK_ST(NCryptCreatePersistedKey(ksp, &ksp_key, BCRYPT_ECDSA_P256_ALGORITHM,
                                      L"w1275-ksp-isolation-key", 0, 0),
             ERROR_SUCCESS, "KSP create persisted key");
    CHECK_ST(NCryptFinalizeKey(ksp_key, 0), ERROR_SUCCESS, "KSP finalize key");

    BYTE hash[32] = { 0x42 }, sig[64];
    DWORD sig_len = 0;
    CHECK_ST(NCryptSignHash(ksp_key, NULL, hash, sizeof hash, sig, sizeof sig, &sig_len, 0),
             ERROR_SUCCESS, "KSP sign hash");
    CHECK_ST(NCryptVerifySignature(ksp_key, NULL, hash, sizeof hash, sig, sig_len, 0),
             ERROR_SUCCESS, "KSP verify signature");

    /* Verify KSP properties remain unchanged. */
    memset(wbuf, 0, sizeof wbuf);
    CHECK_ST(NCryptGetProperty(ksp, NCRYPT_NAME_PROPERTY, (BYTE *)wbuf, sizeof wbuf, &cb, 0),
             ERROR_SUCCESS, "KSP Name property");
    CHECK(wcscmp(wbuf, MS_KEY_STORAGE_PROVIDER) == 0, "KSP Name matches");
    CHECK_ST(NCryptGetProperty(ksp, NCRYPT_IMPL_TYPE_PROPERTY, (BYTE *)&dw, sizeof dw, &cb, 0),
             ERROR_SUCCESS, "KSP Impl Type");
    CHECK(cb == sizeof(DWORD) && dw == NCRYPT_IMPL_SOFTWARE_FLAG, "KSP Impl Type is SOFTWARE");

    /* 2. Open PCP stub (exact + case-insensitive) and check flag validation. */
    CHECK_ST(NCryptOpenStorageProvider(&pcp, MS_PLATFORM_CRYPTO_PROVIDER, 0),
             ERROR_SUCCESS, "open PCP");
    CHECK(pcp != 0 && !NCryptIsKeyHandle(pcp), "PCP handle valid and not a key");

    CHECK_ST(NCryptOpenStorageProvider(&pcp2, L"microsoft platform crypto provider", 0),
             ERROR_SUCCESS, "open PCP case-insensitive");
    CHECK(pcp2 != 0, "PCP case-insensitive handle non-zero");
    CHECK_ST(NCryptFreeObject(pcp2), ERROR_SUCCESS, "free PCP case-insensitive handle");
    pcp2 = 0;

    CHECK_ST(NCryptOpenStorageProvider(&pcp2, MS_PLATFORM_CRYPTO_PROVIDER, 1),
             NTE_BAD_FLAGS, "open PCP bad flags");
    CHECK(pcp2 == 0, "open PCP bad flags leaves handle zero");

    /* 3. PCP standard provider properties (including size query + buffer-too-small). */
    cb = 0;
    CHECK_ST(NCryptGetProperty(pcp, NCRYPT_NAME_PROPERTY, NULL, 0, &cb, 0),
             ERROR_SUCCESS, "PCP Name size query");
    CHECK(cb == sizeof(MS_PLATFORM_CRYPTO_PROVIDER), "PCP Name size matches");

    CHECK_ST(NCryptGetProperty(pcp, NCRYPT_NAME_PROPERTY, (BYTE *)wbuf, 8, &cb, 0),
             NTE_BUFFER_TOO_SMALL, "PCP Name small buffer");
    CHECK(cb == sizeof(MS_PLATFORM_CRYPTO_PROVIDER), "PCP Name small buffer reports required size");

    memset(wbuf, 0, sizeof wbuf);
    CHECK_ST(NCryptGetProperty(pcp, NCRYPT_NAME_PROPERTY, (BYTE *)wbuf, sizeof wbuf, &cb, 0),
             ERROR_SUCCESS, "PCP Name query");
    CHECK(wcscmp(wbuf, MS_PLATFORM_CRYPTO_PROVIDER) == 0, "PCP Name string matches");

    dw = 0; cb = 0;
    CHECK_ST(NCryptGetProperty(pcp, NCRYPT_VERSION_PROPERTY, (BYTE *)&dw, sizeof dw, &cb, 0),
             ERROR_SUCCESS, "PCP Version property");
    CHECK(cb == sizeof(DWORD) && dw == 0x00010000u, "PCP Version is 0x00010000");

    dw = 0; cb = 0;
    CHECK_ST(NCryptGetProperty(pcp, NCRYPT_IMPL_TYPE_PROPERTY, (BYTE *)&dw, sizeof dw, &cb, 0),
             ERROR_SUCCESS, "PCP Impl Type property");
    CHECK(cb == sizeof(DWORD) && dw == NCRYPT_IMPL_HARDWARE_FLAG, "PCP Impl Type is HARDWARE");

    dw = 0; cb = 0;
    CHECK_ST(NCryptGetProperty(pcp, NCRYPT_MAX_NAME_LENGTH_PROPERTY, (BYTE *)&dw, sizeof dw, &cb, 0),
             ERROR_SUCCESS, "PCP Max Name Length property");
    CHECK(cb == sizeof(DWORD) && dw == 512u, "PCP Max Name Length is 512");

    CHECK_ST(NCryptGetProperty(pcp, NCRYPT_USE_CONTEXT_PROPERTY, (BYTE *)wbuf, sizeof wbuf, &cb, 0),
             NTE_NOT_FOUND, "PCP Use Context not found");

    /* 4. Hardware-TPM-only NCRYPT_PCP_* properties must return NTE_NOT_SUPPORTED (no fake quotes). */
    static const WCHAR *const pcp_hw_props[] = {
        L"PCP_PLATFORM_TYPE",
        L"PCP_PROVIDER_VERSION",
        L"PCP_EKPUB",
        L"PCP_EKCERT",
        L"PCP_SRKPUB",
        L"PCP_PCRTABLE",
        L"PCP_TPM12_KEYATTESTATION",
    };
    for (size_t i = 0; i < sizeof(pcp_hw_props) / sizeof(pcp_hw_props[0]); i++) {
        BYTE tmp[64];
        cb = 0xdeadbeef;
        CHECK_ST(NCryptGetProperty(pcp, pcp_hw_props[i], tmp, sizeof tmp, &cb, 0),
                 NTE_NOT_SUPPORTED, "PCP hardware property NTE_NOT_SUPPORTED");
        CHECK(cb == 0, "PCP hardware property zeroes pcbResult");
    }

    CHECK_ST(NCryptSetProperty(pcp, L"PCP_USAGEAUTH", (BYTE *)"1234", 4, 0),
             NTE_NOT_SUPPORTED, "PCP SetProperty NTE_NOT_SUPPORTED");

    /* 5. Key enum / open / create / import / alg support on PCP. */
    NCryptKeyName *kn = NULL;
    void *enum_state = NULL;
    CHECK_ST(NCryptEnumKeys(pcp, NULL, &kn, &enum_state, 0),
             NTE_NO_MORE_ITEMS, "PCP EnumKeys returns NTE_NO_MORE_ITEMS (isolated from KSP)");
    CHECK(kn == NULL && enum_state == NULL, "PCP EnumKeys allocates no state/key");

    pcp_key = (NCRYPT_KEY_HANDLE)0x1234;
    CHECK_ST(NCryptOpenKey(pcp, &pcp_key, L"w1275-ksp-isolation-key", 0, 0),
             NTE_BAD_KEYSET, "PCP OpenKey does not open KSP key");
    CHECK(pcp_key == 0, "PCP OpenKey zeroes out handle");

    CHECK_ST(NCryptIsAlgSupported(pcp, BCRYPT_RSA_ALGORITHM, 0),
             ERROR_SUCCESS, "PCP IsAlgSupported(RSA)");
    CHECK_ST(NCryptIsAlgSupported(pcp, BCRYPT_SHA256_ALGORITHM, 0),
             NTE_NOT_SUPPORTED, "PCP IsAlgSupported(SHA256) unsupported");

    DWORD acount = 0;
    NCryptAlgorithmName *algs = NULL;
    CHECK_ST(NCryptEnumAlgorithms(pcp, 0, &acount, &algs, 0),
             ERROR_SUCCESS, "PCP EnumAlgorithms");
    CHECK(acount >= 1 && algs != NULL, "PCP EnumAlgorithms non-empty");
    if (algs) CHECK_ST(NCryptFreeBuffer(algs), ERROR_SUCCESS, "free PCP EnumAlgorithms buffer");

    pcp_key = (NCRYPT_KEY_HANDLE)0x1234;
    CHECK_ST(NCryptCreatePersistedKey(pcp, &pcp_key, BCRYPT_RSA_ALGORITHM,
                                      L"w1275-pcp-key", 0, 0),
             NTE_NOT_SUPPORTED, "PCP CreatePersistedKey NTE_NOT_SUPPORTED");
    CHECK(pcp_key == 0, "PCP CreatePersistedKey zeroes out handle");

    BYTE dummy_blob[16] = { 0 };
    pcp_key = (NCRYPT_KEY_HANDLE)0x1234;
    CHECK_ST(NCryptImportKey(pcp, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, &pcp_key,
                             dummy_blob, sizeof dummy_blob, 0),
             NTE_NOT_SUPPORTED, "PCP ImportKey NTE_NOT_SUPPORTED");
    CHECK(pcp_key == 0, "PCP ImportKey zeroes out handle");

    /* 6. NCryptEnumStorageProviders lists both KSP and PCP. */
    DWORD pcount = 0;
    NCryptProviderName *plist = NULL;
    CHECK_ST(NCryptEnumStorageProviders(&pcount, &plist, 0),
             ERROR_SUCCESS, "EnumStorageProviders");
    int found_ksp = 0, found_pcp = 0;
    for (DWORD i = 0; i < pcount && plist; i++) {
        if (plist[i].pszName && wcscmp(plist[i].pszName, MS_KEY_STORAGE_PROVIDER) == 0) found_ksp = 1;
        if (plist[i].pszName && wcscmp(plist[i].pszName, MS_PLATFORM_CRYPTO_PROVIDER) == 0) found_pcp = 1;
    }
    CHECK(found_ksp && found_pcp, "EnumStorageProviders contains KSP and PCP");
    if (plist) CHECK_ST(NCryptFreeBuffer(plist), ERROR_SUCCESS, "free EnumStorageProviders");

    /* 7. Close PCP handle and verify double-free fails cleanly. */
    CHECK_ST(NCryptFreeObject(pcp), ERROR_SUCCESS, "free PCP handle");
    CHECK_ST(NCryptFreeObject(pcp), NTE_INVALID_HANDLE, "double-free PCP handle");

    /* 8. Verify KSP key still opens and deletes cleanly. */
    CHECK_ST(NCryptOpenKey(ksp, &ksp_key2, L"w1275-ksp-isolation-key", 0, 0),
             ERROR_SUCCESS, "KSP reopen persisted key");
    CHECK_ST(NCryptFreeObject(ksp_key), ERROR_SUCCESS, "free KSP key1");
    CHECK_ST(NCryptDeleteKey(ksp_key2, 0), ERROR_SUCCESS, "delete KSP key");
    CHECK_ST(NCryptFreeObject(ksp), ERROR_SUCCESS, "free KSP handle");

    if (failures) {
        fprintf(stderr, "WAVE_1275_NCRYPT_PCP_STUB FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("WAVE_1275_NCRYPT_PCP_STUB OK\n");
    return 0;
}
