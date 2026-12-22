/* Authenticode: WinVerifyTrust, CryptQueryObject, CryptMsgGetParam and the publisher lookup programs
 * do. usage: authenticode.exe SIGNED.exe TAMPERED.exe UNSIGNED.exe [EXPECTED-SIGNER] */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <mscat.h>
#include "crypt32_trust_fixtures.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (error %#lx)\n", GetLastError()); fails++; } } while (0)

static LONG verify(const WCHAR *path)
{
    WINTRUST_FILE_INFO fi = { sizeof fi };
    fi.pcwszFilePath = path;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd = { sizeof wd };
    wd.dwUIChoice = WTD_UI_NONE; wd.fdwRevocationChecks = WTD_REVOKE_NONE; wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi; wd.dwStateAction = WTD_STATEACTION_VERIFY;
    LONG r = WinVerifyTrust(NULL, &action, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &action, &wd);
    return r;
}

/* the publisher through the provider data of an open WinVerifyTrust state (Chromium's module
 * verification): WTHelperProvDataFromStateData -> signer -> certificate chain */
static void provider_data(const WCHAR *path, const WCHAR *want)
{
    WINTRUST_FILE_INFO fi = { sizeof fi };
    fi.pcwszFilePath = path;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd = { sizeof wd };
    wd.dwUIChoice = WTD_UI_NONE; wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &fi; wd.dwStateAction = WTD_STATEACTION_VERIFY;
    LONG r = WinVerifyTrust(NULL, &action, &wd);
    CHECK(r == 0 && wd.hWVTStateData, "verify with state: %#lx", r);
    CRYPT_PROVIDER_DATA *pd = WTHelperProvDataFromStateData(wd.hWVTStateData);
    CHECK(pd && pd->csSigners == 1 && pd->pWintrustData == &wd, "provider data");
    CRYPT_PROVIDER_SGNR *sg = pd ? WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : NULL;
    CHECK(sg && sg->csCertChain >= 1 && sg->psSigner && !strcmp(sg->psSigner->HashAlgorithm.pszObjId, szOID_NIST_sha256), "signer");
    CRYPT_PROVIDER_CERT *pc = sg ? WTHelperGetProvCertFromChain(sg, 0) : NULL;
    WCHAR name[256] = L"";
    CHECK(pc && pc->pCert && CertGetNameStringW(pc->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, 256) > 1 && !wcscmp(name, want), "signer certificate '%ls'", name);
    CHECK(!WTHelperGetProvSignerFromChain(pd, 1, FALSE, 0) && !WTHelperGetProvCertFromChain(sg, 99) && !WTHelperGetProvSignerFromChain(pd, 0, TRUE, 0), "out of range");
    CHECK(!WTHelperProvDataFromStateData((HANDLE)(ULONG_PTR)0x1234), "not a state");
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &action, &wd);
    CHECK(!wd.hWVTStateData, "state closed");
    /* by handle instead of by path */
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    fi.pcwszFilePath = NULL; fi.hFile = h;
    wd.dwStateAction = WTD_STATEACTION_IGNORE;
    r = WinVerifyTrust(NULL, &action, &wd);
    CHECK(r == 0, "verify by handle: %#lx", r);
    /* catalogs: the file's hash; no catalog holds it */
    HCATADMIN cat = NULL;
    CHECK(CryptCATAdminAcquireContext(&cat, NULL, 0) && cat, "CryptCATAdminAcquireContext");
    BYTE hash[64]; DWORD hl = 0;
    SetLastError(0);
    CHECK(CryptCATAdminCalcHashFromFileHandle(h, &hl, NULL, 0) && hl == 20, "hash size %lu", hl);
    hl = 4;
    CHECK(!CryptCATAdminCalcHashFromFileHandle(h, &hl, hash, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && hl == 20, "small buf %lu", hl);
    CHECK(CryptCATAdminCalcHashFromFileHandle(h, &hl, hash, 0) && hl == 20, "hash");
    SetLastError(0);
    CHECK(!CryptCATAdminCalcHashFromFileHandle(NULL, &hl, hash, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "no file");
    CHECK(!CryptCATAdminCalcHashFromFileHandle(h, &hl, hash, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "flags");
    SetLastError(0);
    CHECK(!CryptCATAdminEnumCatalogFromHash(cat, hash, hl, 0, NULL) && GetLastError() == ERROR_NOT_FOUND, "no catalog");
    CHECK(!CryptCATAdminReleaseCatalogContext(cat, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "release NULL catalog");
    CHECK(!CryptCATCatalogInfoFromContext(NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "catalog info");
    CHECK(CryptCATAdminReleaseContext(cat, 0), "release");
    CHECK(!CryptCATAdminReleaseContext(NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "release NULL");
    CHECK(!CryptCATAdminAcquireContext(NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "acquire NULL");
    CloseHandle(h);
}

/* the usual "who signed this file" code */
static int signer_name(const WCHAR *path, WCHAR *name, DWORD n)
{
    DWORD enc, content, format;
    HCERTSTORE store = NULL; HCRYPTMSG msg = NULL;
    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, path, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                          &enc, &content, &format, &store, &msg, NULL)) return 0;
    CHECK(content == CERT_QUERY_CONTENT_PKCS7_SIGNED_EMBED && format == CERT_QUERY_FORMAT_BINARY, "content %lu format %lu", content, format);
    DWORD count = 0, cl = sizeof count;
    CHECK(CryptMsgGetParam(msg, CMSG_SIGNER_COUNT_PARAM, 0, &count, &cl) && count == 1, "signer count %lu", count);
    DWORD len = 0;
    CHECK(CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, NULL, &len) && len > sizeof(CMSG_SIGNER_INFO), "signer info size %lu", len);
    CMSG_SIGNER_INFO *si = (CMSG_SIGNER_INFO *)malloc(len);
    int ok = 0;
    if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, si, &len)) {
        CHECK(!strcmp(si->HashAlgorithm.pszObjId, szOID_NIST_sha256), "hash %s", si->HashAlgorithm.pszObjId);
        CHECK(si->AuthAttrs.cAttr >= 2 && si->EncryptedHash.cbData >= 128, "attrs %lu", si->AuthAttrs.cAttr);
        CERT_INFO ci = { 0 };
        ci.Issuer = si->Issuer; ci.SerialNumber = si->SerialNumber;
        PCCERT_CONTEXT c = CertFindCertificateInStore(store, enc, 0, CERT_FIND_SUBJECT_CERT, &ci, NULL);
        CHECK(c != NULL, "signer certificate");
        if (c) { ok = CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, n) > 1; CertFreeCertificateContext(c); }
    }
    free(si);
    CryptMsgClose(msg);
    CertCloseStore(store, 0);
    return ok;
}

/* `authenticode.exe pkg`: Windows Installer packages and cabinets (tests/authenticode_pkg.py, in the current directory).
 * Bug: only PE images were known, every other signed file was TRUST_E_NOSIGNATURE; Burn (the VC++ 2012 bundle) and
 * the VC++ 2010 setup engine verify their .msi and .cab payloads and need the signer's chain from the provider data. */
static void chain_of(const WCHAR *path)
{
    WINTRUST_FILE_INFO fi = { sizeof fi };
    fi.pcwszFilePath = path;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd = { sizeof wd };
    wd.dwUIChoice = WTD_UI_NONE; wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &fi; wd.dwStateAction = WTD_STATEACTION_VERIFY;
    LONG r = WinVerifyTrust(NULL, &action, &wd);
    CRYPT_PROVIDER_DATA *pd = WTHelperProvDataFromStateData(wd.hWVTStateData);
    CRYPT_PROVIDER_SGNR *sg = pd ? WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : NULL;
    CHECK(r == 0 && sg && sg->pChainContext && sg->pChainContext->cChain == 1 && sg->pChainContext->rgpChain[0]->cElement >= 1, "%ls: the signer's chain (%#lx)", path, r);
    WCHAR name[256] = L"";
    if (sg && sg->pChainContext) CertGetNameStringW(sg->pChainContext->rgpChain[0]->rgpElement[0]->pCertContext, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, 256);
    CHECK(!wcscmp(name, L"Titania Test Signer"), "%ls: chain leaf '%ls'", path, name);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &action, &wd);
}
/* the package fixtures' self-signed signer, added to or removed from the user's Root store */
static PCCERT_CONTEXT trust_test_signer(const WCHAR *path)
{
    HCERTSTORE store = NULL; HCRYPTMSG msg = NULL;
    DWORD enc, content, format;
    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, path, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                          &enc, &content, &format, &store, &msg, NULL)) return NULL;
    PCCERT_CONTEXT c = CertEnumCertificatesInStore(store, NULL), added = NULL;
    HCERTSTORE root = CertOpenSystemStoreW(0, L"Root");
    if (c && root) CertAddCertificateContextToStore(root, c, CERT_STORE_ADD_REPLACE_EXISTING, &added);
    if (c) CertFreeCertificateContext(c);
    if (root) CertCloseStore(root, 0);
    CryptMsgClose(msg);
    CertCloseStore(store, 0);
    return added;
}
static LONG verify_flags(const WCHAR *path, DWORD prov)
{
    WINTRUST_FILE_INFO fi = { sizeof fi };
    fi.pcwszFilePath = path;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd = { sizeof wd };
    wd.dwUIChoice = WTD_UI_NONE; wd.fdwRevocationChecks = WTD_REVOKE_NONE; wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi; wd.dwProvFlags = prov;
    return WinVerifyTrust(NULL, &action, &wd);
}
/* CERT_DISALLOWED_FILETIME_PROP_ID on the trusted root: now + secs */
static BOOL disable_root(PCCERT_CONTEXT root, LONGLONG secs)
{
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER u; u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime; u.QuadPart += (ULONGLONG)(secs * 10000000LL);
    CRYPT_DATA_BLOB b = { sizeof u, (BYTE *)&u };
    return CertSetCertificateContextProperty(root, 104 /* CERT_DISALLOWED_FILETIME_PROP_ID */, 0, &b);
}
/* review 101 F3: a root disabled by date (CERT_DISALLOWED_FILETIME_PROP_ID) anchors only signatures that a valid
 * timestamp proves older than the date. Bug: the date was not checked at all; timestamps were not evaluated. The
 * files (tests/authenticode_sign.py --timestamp) are timestamped now (RFC 3161 and countersignature), two days from
 * now, or with a countersignature whose signature is broken; each self-signed signer also issued its timestamper. */
static void timestamps(const WCHAR *untimestamped)
{
    static const struct { const WCHAR *file; LONG disabled_tomorrow, disabled_yesterday; } cases[] = {
        { L"signed_ts.exe", 0, CERT_E_UNTRUSTEDROOT },
        { L"signed_tsl.exe", 0, CERT_E_UNTRUSTEDROOT },
        { L"signed_tsfut.exe", CERT_E_UNTRUSTEDROOT, CERT_E_UNTRUSTEDROOT },
        { L"signed_tsbad.exe", CERT_E_UNTRUSTEDROOT, CERT_E_UNTRUSTEDROOT },
        /* re-check R1: a timestamper without the time stamping usage makes no timestamp */
        { L"signed_tsnoeku.exe", CERT_E_UNTRUSTEDROOT, CERT_E_UNTRUSTEDROOT },
        /* Legacy VeriSign/Symantec raw-digest PKCS#1 v1.5 countersignatures (no DigestInfo wrapper) */
        { L"signed_tsraw.exe", 0, CERT_E_UNTRUSTEDROOT },
        { L"signed_tsrawbad.exe", CERT_E_UNTRUSTEDROOT, CERT_E_UNTRUSTEDROOT },
    };
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0] + 1; i++) {
        const WCHAR *f = i < sizeof cases / sizeof cases[0] ? cases[i].file : untimestamped;
        if (GetFileAttributesW(f) == INVALID_FILE_ATTRIBUTES) { printf("skip %ls: missing\n", f); continue; }
        PCCERT_CONTEXT root = trust_test_signer(f);
        CHECK(root != NULL, "%ls: signer trusted", f);
        if (!root) continue;
        LONG r = verify(f);
        CHECK(r == 0, "%ls, root not disabled: %#lx", f, r);
        CHECK(disable_root(root, 86400), "%ls: disable date set", f);
        r = verify(f);
        LONG want = i < sizeof cases / sizeof cases[0] ? cases[i].disabled_tomorrow : CERT_E_UNTRUSTEDROOT;   /* no timestamp: no anchor */
        CHECK(r == want, "%ls, root disabled tomorrow: %#lx, expected %#lx", f, r, want);
        CHECK(disable_root(root, -86400), "%ls: disable date set", f);
        r = verify(f);
        want = i < sizeof cases / sizeof cases[0] ? cases[i].disabled_yesterday : CERT_E_UNTRUSTEDROOT;
        CHECK(r == want, "%ls, root disabled yesterday: %#lx, expected %#lx", f, r, want);
        CHECK(CertSetCertificateContextProperty(root, 104, 0, NULL), "%ls: disable date removed", f);
        r = verify(f);   /* the verdict cache (review 101 F11) follows the store change */
        CHECK(r == 0, "%ls, root enabled again: %#lx", f, r);
        CHECK(CertDeleteCertificateFromStore(root), "%ls: signer removed from the Root store", f);
    }
    /* Expired leaf + expired TSA (2020-2021) with legacy VeriSign/Symantec raw-digest PKCS#1 v1.5
     * countersignature timestamped 2020-06-01T00:00:00Z (0x01d637a797cf0000): must pass WinVerifyTrust,
     * populate sftVerifyAsOf & a time-valid state-data chain (both cold and verdict-cached), reject
     * WTD_LIFETIME_SIGNING_FLAG and tampered countersignatures with CERT_E_EXPIRED, and verify via
     * CryptMsgVerifyCountersignatureEncoded. */
    if (GetFileAttributesW(L"signed_tsrawexp.exe") != INVALID_FILE_ATTRIBUTES) {
        const ULONGLONG want_ft = 0x01d637a797cf0000ULL; /* 2020-06-01 00:00:00Z */
        HCERTSTORE st = NULL; HCRYPTMSG msg = NULL;
        DWORD enc = 0, content = 0, format = 0;
        PCCERT_CONTEXT root = NULL;
        if (CryptQueryObject(CERT_QUERY_OBJECT_FILE, L"signed_tsrawexp.exe", CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                             CERT_QUERY_FORMAT_FLAG_BINARY, 0, &enc, &content, &format, &st, &msg, NULL)) {
            HCERTSTORE rstore = CertOpenSystemStoreW(0, L"Root");
            PCCERT_CONTEXT c = NULL;
            while ((c = CertEnumCertificatesInStore(st, c)) != NULL) {
                if (CertCompareCertificateName(enc, &c->pCertInfo->Issuer, &c->pCertInfo->Subject)) {
                    if (rstore) CertAddCertificateContextToStore(rstore, c, CERT_STORE_ADD_REPLACE_EXISTING, &root);
                    CertFreeCertificateContext(c);
                    break;
                }
            }
            if (rstore) CertCloseStore(rstore, 0);
            /* Direct CryptMsgVerifyCountersignatureEncoded check (src/crypt_cmsg.cpp sibling) */
            DWORD sil = 0, csi_len = 0, si_dec_len = 0;
            CHECK(CryptMsgGetParam(msg, CMSG_ENCODED_SIGNER, 0, NULL, &sil) && sil > 0, "tsrawexp encoded signer len");
            BYTE *si_enc = sil ? (BYTE *)malloc(sil) : NULL;
            CHECK(si_enc && CryptMsgGetParam(msg, CMSG_ENCODED_SIGNER, 0, si_enc, &sil), "tsrawexp encoded signer");
            CHECK(CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, NULL, &si_dec_len) && si_dec_len > 0, "tsrawexp signer info len");
            CMSG_SIGNER_INFO *si_dec = si_dec_len ? (CMSG_SIGNER_INFO *)malloc(si_dec_len) : NULL;
            if (si_enc && si_dec && CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, si_dec, &si_dec_len)) {
                BYTE *csi = NULL;
                for (DWORD i = 0; i < si_dec->UnauthAttrs.cAttr; i++) {
                    if (!strcmp(si_dec->UnauthAttrs.rgAttr[i].pszObjId, szOID_RSA_counterSign) &&
                        si_dec->UnauthAttrs.rgAttr[i].cValue >= 1) {
                        csi = si_dec->UnauthAttrs.rgAttr[i].rgValue[0].pbData;
                        csi_len = si_dec->UnauthAttrs.rgAttr[i].rgValue[0].cbData;
                        break;
                    }
                }
                CHECK(csi && csi_len > 16, "tsrawexp countersignature attr present");
                PCCERT_CONTEXT tsa = NULL;
                PCCERT_CONTEXT it = NULL;
                while ((it = CertEnumCertificatesInStore(st, it)) != NULL) {
                    WCHAR nm[128] = L"";
                    CertGetNameStringW(it, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, nm, 128);
                    if (!wcscmp(nm, L"Titania Expired Timestamper")) { tsa = it; break; }
                }
                CHECK(tsa != NULL, "tsrawexp TSA cert found");
                if (csi && tsa) {
                    CHECK(CryptMsgVerifyCountersignatureEncoded(0, PKCS_7_ASN_ENCODING, si_enc, sil, csi, csi_len, tsa->pCertInfo),
                          "CryptMsgVerifyCountersignatureEncoded raw PKCS1");
                    BYTE *bad = (BYTE *)malloc(csi_len);
                    if (bad) {
                        memcpy(bad, csi, csi_len);
                        bad[csi_len - 8] ^= 1;
                        SetLastError(0);
                        CHECK(!CryptMsgVerifyCountersignatureEncoded(0, PKCS_7_ASN_ENCODING, si_enc, sil, bad, csi_len, tsa->pCertInfo),
                              "CryptMsgVerifyCountersignatureEncoded rejects tampered raw PKCS1");
                        free(bad);
                    }
                    CertFreeCertificateContext(tsa);
                }
            }
            free(si_enc); free(si_dec);
            CryptMsgClose(msg);
            CertCloseStore(st, 0);
        }
        CHECK(root != NULL, "tsrawexp root added to Root store");
        if (root) {
            for (int pass = 0; pass < 2; pass++) {
                WINTRUST_FILE_INFO fi = { sizeof fi };
                fi.pcwszFilePath = L"signed_tsrawexp.exe";
                GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                WINTRUST_DATA wd = { sizeof wd };
                wd.dwUIChoice = WTD_UI_NONE; wd.fdwRevocationChecks = WTD_REVOKE_NONE;
                wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &fi;
                wd.dwStateAction = WTD_STATEACTION_VERIFY;
                wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
                LONG r = WinVerifyTrust(NULL, &action, &wd);
                CHECK(r == 0 && wd.hWVTStateData, "tsrawexp pass %d: %#lx", pass, r);
                CRYPT_PROVIDER_DATA *pd = wd.hWVTStateData ? WTHelperProvDataFromStateData(wd.hWVTStateData) : NULL;
                CRYPT_PROVIDER_SGNR *sg = pd ? WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : NULL;
                CRYPT_PROVIDER_CERT *pc = sg ? WTHelperGetProvCertFromChain(sg, 0) : NULL;
                ULONGLONG got_ft = sg ? (((ULONGLONG)sg->sftVerifyAsOf.dwHighDateTime << 32) | sg->sftVerifyAsOf.dwLowDateTime) : 0;
                CHECK(got_ft == want_ft, "tsrawexp pass %d sftVerifyAsOf=%#llx expected %#llx", pass, (unsigned long long)got_ft, (unsigned long long)want_ft);
                CHECK(sg && sg->pChainContext && sg->pChainContext->TrustStatus.dwErrorStatus == 0,
                      "tsrawexp pass %d chain err=%#lx", pass, sg && sg->pChainContext ? sg->pChainContext->TrustStatus.dwErrorStatus : 0xdeadbeefUL);
                CHECK(pc && pc->dwError == 0, "tsrawexp pass %d cert dwError=%#lx", pass, pc ? pc->dwError : 0xdeadbeefUL);
                wd.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust(NULL, &action, &wd);
            }
            /* WTD_LIFETIME_SIGNING_FLAG must ignore the timestamp and reject the expired leaf */
            {
                WINTRUST_FILE_INFO fi = { sizeof fi };
                fi.pcwszFilePath = L"signed_tsrawexp.exe";
                GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                WINTRUST_DATA wd = { sizeof wd };
                wd.dwUIChoice = WTD_UI_NONE; wd.fdwRevocationChecks = WTD_REVOKE_NONE;
                wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &fi;
                wd.dwStateAction = WTD_STATEACTION_VERIFY;
                wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_LIFETIME_SIGNING_FLAG;
                LONG r = WinVerifyTrust(NULL, &action, &wd);
                CHECK(r == CERT_E_EXPIRED, "tsrawexp lifetime signing: %#lx", r);
                CRYPT_PROVIDER_DATA *pd = wd.hWVTStateData ? WTHelperProvDataFromStateData(wd.hWVTStateData) : NULL;
                CRYPT_PROVIDER_SGNR *sg = pd ? WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : NULL;
                ULONGLONG got_ft = sg ? (((ULONGLONG)sg->sftVerifyAsOf.dwHighDateTime << 32) | sg->sftVerifyAsOf.dwLowDateTime) : 0;
                CHECK(got_ft != want_ft, "tsrawexp lifetime signing sftVerifyAsOf must not use timestamp");
                CHECK(sg && sg->pChainContext && (sg->pChainContext->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_TIME_VALID),
                      "tsrawexp lifetime signing chain err=%#lx", sg && sg->pChainContext ? sg->pChainContext->TrustStatus.dwErrorStatus : 0UL);
                wd.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust(NULL, &action, &wd);
            }
            CHECK(CertDeleteCertificateFromStore(root), "tsrawexp root removed");
        }
    } else printf("skip signed_tsrawexp.exe: missing\n");
    if (GetFileAttributesW(L"signed_tsrawexpbad.exe") != INVALID_FILE_ATTRIBUTES) {
        HCERTSTORE st = NULL; HCRYPTMSG msg = NULL;
        DWORD enc = 0, content = 0, format = 0;
        PCCERT_CONTEXT root = NULL;
        if (CryptQueryObject(CERT_QUERY_OBJECT_FILE, L"signed_tsrawexpbad.exe", CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                             CERT_QUERY_FORMAT_FLAG_BINARY, 0, &enc, &content, &format, &st, &msg, NULL)) {
            HCERTSTORE rstore = CertOpenSystemStoreW(0, L"Root");
            PCCERT_CONTEXT c = NULL;
            while ((c = CertEnumCertificatesInStore(st, c)) != NULL) {
                if (CertCompareCertificateName(enc, &c->pCertInfo->Issuer, &c->pCertInfo->Subject)) {
                    if (rstore) CertAddCertificateContextToStore(rstore, c, CERT_STORE_ADD_REPLACE_EXISTING, &root);
                    CertFreeCertificateContext(c);
                    break;
                }
            }
            if (rstore) CertCloseStore(rstore, 0);
            CryptMsgClose(msg);
            CertCloseStore(st, 0);
        }
        CHECK(root != NULL, "tsrawexpbad root added");
        if (root) {
            LONG r = verify_flags(L"signed_tsrawexpbad.exe", WTD_CACHE_ONLY_URL_RETRIEVAL);
            CHECK(r == CERT_E_EXPIRED, "tsrawexpbad must fail CERT_E_EXPIRED: %#lx", r);
            CHECK(CertDeleteCertificateFromStore(root), "tsrawexpbad root removed");
        }
    } else printf("skip signed_tsrawexpbad.exe: missing\n");
    /* review 101 F8: WTD_CACHE_ONLY_URL_RETRIEVAL reaches the chain. The signer names a root of the Microsoft Root
     * Program (not compiled in) as issuer, which RootDirUrl has: fetched, the chain is complete and its signature
     * bad; without URL retrieval it stays partial. */
    if (GetFileAttributesW(L"signed_fake.exe") != INVALID_FILE_ATTRIBUTES) {
        WCHAR dir[MAX_PATH], file[MAX_PATH + 64];
        GetTempPathW(MAX_PATH, dir);
        wcscat(dir, L"autoroot_wvt");
        CreateDirectoryW(dir, NULL);
        swprintf(file, MAX_PATH + 64, L"%ls\\14D76562741050479F8B32C6868A18FAE11999B0.crt", dir);
        HANDLE h = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD n = 0;
        CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, tr_fetch3_root, sizeof tr_fetch3_root, &n, NULL) && n == sizeof tr_fetch3_root, "root file written");
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        CHECK(!RegSetKeyValueW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\SystemCertificates\\AuthRoot\\AutoUpdate", L"RootDirUrl", REG_SZ, dir,
                               (DWORD)(wcslen(dir) + 1) * 2), "RootDirUrl set");
        /* installed into AuthRoot by an earlier run in this prefix: out again, so that it has to be fetched */
        HCERTSTORE ar = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, L"AuthRoot");
        BYTE sha1[20] = { 0x14,0xD7,0x65,0x62,0x74,0x10,0x50,0x47,0x9F,0x8B,0x32,0xC6,0x86,0x8A,0x18,0xFA,0xE1,0x19,0x99,0xB0 };
        CRYPT_HASH_BLOB hb = { 20, sha1 };
        PCCERT_CONTEXT old = ar ? CertFindCertificateInStore(ar, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, NULL) : NULL;
        if (old) CHECK(CertDeleteCertificateFromStore(old), "earlier copy removed from AuthRoot");
        if (ar) CertCloseStore(ar, 0);
        LONG r = verify_flags(L"signed_fake.exe", WTD_CACHE_ONLY_URL_RETRIEVAL);
        CHECK(r == CERT_E_CHAINING, "cache only: %#lx", r);
        r = verify_flags(L"signed_fake.exe", 0);
        CHECK(r == TRUST_E_CERT_SIGNATURE, "root fetched: %#lx", r);
        RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\SystemCertificates\\AuthRoot\\AutoUpdate", L"RootDirUrl");
    } else printf("skip signed_fake.exe: missing\n");
}
static int packages(void)
{
    /* DECISION 18 bug: a package or cabinet whose chain ends in a self-signed certificate that is not in the Root store
     * was ERROR_SUCCESS; Windows says CERT_E_UNTRUSTEDROOT (the fixtures' signer is a throwaway self-signed one) */
    static const struct { const WCHAR *file; LONG want; } cases[] = {
        { L"pkg_signed.msi", 0 },                           /* contents and metadata signed (MsiDigitalSignatureEx) */
        { L"pkg_plain.msi", 0 },                            /* contents only */
        { L"pkg_tampered.msi", TRUST_E_BAD_DIGEST },        /* a stream's byte changed */
        { L"pkg_renamed.msi", TRUST_E_BAD_DIGEST },         /* a stream renamed: the extended signature covers names */
        { L"pkg_renamed_plain.msi", 0 },                    /* ...the plain one does not */
        { L"pkg_unsigned.msi", TRUST_E_NOSIGNATURE },
        /* review 133 F1: \5MsiDigitalSignatureEx is hashed at its sorted place, not first (GameInputRedist.msi) */
        { L"pkg_low.msi", 0 },
        { L"pkg_low_exfirst.msi", TRUST_E_BAD_DIGEST },
        { L"pkg_signed.cab", 0 },
        { L"pkg_tampered.cab", TRUST_E_BAD_DIGEST },
        { L"pkg_reserve.cab", TRUST_E_NOSIGNATURE },        /* review 73a F2: cbCFFolder/cbCFData changed after signing */
        { L"pkg_unsigned.cab", TRUST_E_NOSIGNATURE } };
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        LONG r = verify(cases[i].file);
        LONG want = cases[i].want ? cases[i].want : CERT_E_UNTRUSTEDROOT;
        CHECK(r == want, "%ls, signer not trusted: %#lx, expected %#lx", cases[i].file, r, want);
    }
    /* every fixture has its own signer */
    PCCERT_CONTEXT trusted[16] = { 0 };
    unsigned ntrusted = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++)
        if (cases[i].want != TRUST_E_NOSIGNATURE && (trusted[ntrusted] = trust_test_signer(cases[i].file))) ntrusted++;
    CHECK(ntrusted == 9, "the test signers added to the Root store: %u", ntrusted);
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        LONG r = verify(cases[i].file);
        CHECK(r == cases[i].want, "%ls: %#lx, expected %#lx", cases[i].file, r, cases[i].want);
    }
    chain_of(L"pkg_signed.msi");
    /* review 154: opening a signed package for writing and committing nothing keeps its digest (no header
     * rewrite, no truncation, no metadata change), direct and transacted */
    {
        WCHAR tmp[MAX_PATH], copy[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(copy, MAX_PATH, L"%lspkg_noop.msi", tmp);
        CHECK(CopyFileW(L"pkg_signed.msi", copy, FALSE), "copy");
        for (int t = 0; t < 2; t++) {
            IStorage *stg = NULL;
            HRESULT hr = StgOpenStorage(copy, NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE | (t ? STGM_TRANSACTED : 0), NULL, 0, &stg);
            CHECK(hr == S_OK, "open for writing: %#lx", hr);
            if (stg) { IStorage_Commit(stg, STGC_DEFAULT); IStorage_Release(stg); }
            LONG r = verify(copy);
            CHECK(r == 0, "after a no-op commit (%s): %#lx", t ? "transacted" : "direct", r);
        }
        DeleteFileW(copy);
    }
    chain_of(L"pkg_signed.cab");
    /* by handle, and through CryptQueryObject as an embedded signature */
    WINTRUST_FILE_INFO fi = { sizeof fi };
    fi.hFile = CreateFileW(L"pkg_signed.msi", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd = { sizeof wd };
    wd.dwUIChoice = WTD_UI_NONE; wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &fi;
    LONG r = WinVerifyTrust(NULL, &action, &wd);
    CHECK(r == 0, "package by handle: %#lx", r);
    CloseHandle(fi.hFile);
    WCHAR name[256] = L"";
    CHECK(signer_name(L"pkg_signed.msi", name, 256) && !wcscmp(name, L"Titania Test Signer"), "package signer '%ls'", name);
    name[0] = 0;
    CHECK(signer_name(L"pkg_signed.cab", name, 256) && !wcscmp(name, L"Titania Test Signer"), "cabinet signer '%ls'", name);
    CHECK(!signer_name(L"pkg_unsigned.msi", name, 256) && !signer_name(L"pkg_unsigned.cab", name, 256), "unsigned files have no embedded signature");
    /* files that only look like one: a compound file header and nothing else, a cabinet header whose signature lies
     * outside the file */
    static const BYTE cfb[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    BYTE junk[1024] = { 0 }; DWORD n;
    memcpy(junk, cfb, 8);
    HANDLE f = CreateFileW(L"pkg_junk.msi", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(f, junk, sizeof junk, &n, NULL); CloseHandle(f);
    r = verify(L"pkg_junk.msi");
    CHECK(r == TRUST_E_NOSIGNATURE, "a broken compound file: %#lx", r);
    memset(junk, 0, sizeof junk); memcpy(junk, "MSCF", 4); junk[30] = 4; junk[36] = 20; junk[44] = 0xF0; junk[45] = 0xFF; junk[46] = 0xFF; junk[47] = 0x7F; junk[48] = 16;
    f = CreateFileW(L"pkg_junk.cab", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(f, junk, sizeof junk, &n, NULL); CloseHandle(f);
    r = verify(L"pkg_junk.cab");
    CHECK(r == TRUST_E_NOSIGNATURE, "a cabinet whose signature offset is past its end: %#lx", r);
    /* review 73a F1: on 32-bit, sector 0x7FFFFE (512-byte sectors) or 0xFFFFE (4096) put the sector's end at 2^32, the
     * bounds check wrapped and the parser read before the mapping (crash) */
    static const struct { const WCHAR *name; int shift; DWORD sec, nfat, difat; } cfbs[] = {
        { L"pkg_wrap9.msi", 9, 0x7FFFFE, 1, 0xFFFFFFFE },
        { L"pkg_wrap12.msi", 12, 0xFFFFE, 1, 0xFFFFFFFE },
        /* review 73a F11: a FAT sector count far beyond the file, the DIFAT chain looping on sector 0: gigabytes of FAT */
        { L"pkg_nfat.msi", 9, 0, 0x7FFFFFFF, 0 } };
    for (unsigned i = 0; i < sizeof cfbs / sizeof cfbs[0]; i++) {
        static BYTE h[512];
        memset(h, 0, sizeof h);
        memcpy(h, cfb, 8);
        *(WORD *)(h + 0x18) = 0x3E; *(WORD *)(h + 0x1A) = cfbs[i].shift == 9 ? 3 : 4; *(WORD *)(h + 0x1C) = 0xFFFE;
        *(WORD *)(h + 0x1E) = (WORD)cfbs[i].shift; *(WORD *)(h + 0x20) = 6;
        *(DWORD *)(h + 0x2C) = cfbs[i].nfat; *(DWORD *)(h + 0x38) = 4096;
        *(DWORD *)(h + 0x3C) = 0xFFFFFFFE; *(DWORD *)(h + 0x44) = cfbs[i].difat;
        for (int k = 0; k < 109; k++) *(DWORD *)(h + 0x4C + k * 4) = k && cfbs[i].nfat == 1 ? 0xFFFFFFFF : cfbs[i].sec;
        f = CreateFileW(cfbs[i].name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        WriteFile(f, h, sizeof h, &n, NULL);
        static BYTE zero[65536];
        for (int k = 0; k < 16; k++) WriteFile(f, zero, sizeof zero, &n, NULL);
        CloseHandle(f);
        r = verify(cfbs[i].name);
        CHECK(r == TRUST_E_NOSIGNATURE, "%ls: %#lx", cfbs[i].name, r);
    }
    /* review 73a F11: storages that share children were hashed once per path (2^40). Since the compound file
     * engine (topic 154) such a file is damaged at open, as Windows' StgOpenStorage has it: no signature to check */
    DWORD t0 = GetTickCount();
    r = verify(L"pkg_dag.msi");
    CHECK(r == TRUST_E_NOSIGNATURE && GetTickCount() - t0 < 5000, "shared storages: %#lx in %lu ms", r, GetTickCount() - t0);
    /* DECISION 18 bug: a signature whose leaf's issuer is neither in it nor in the stores (a partial chain) was
     * ERROR_SUCCESS; Windows' Authenticode policy says CERT_E_CHAINING (Wine's wintrust tests: test_wintrust_digest).
     * With the issuer in the Root store it verifies; removed again, it fails again. */
    static const WCHAR *partial[] = { L"pkg_partial.msi", L"pkg_partial.cab" };
    for (unsigned i = 0; i < 2; i++) {
        r = verify(partial[i]);
        CHECK(r == CERT_E_CHAINING, "%ls, issuer not in the signature: %#lx, expected CERT_E_CHAINING", partial[i], r);
    }
    {
        BYTE der[4096]; DWORD len = 0;
        HANDLE cf = CreateFileW(L"pkg_partial_root.cer", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cf != INVALID_HANDLE_VALUE && ReadFile(cf, der, sizeof der, &len, NULL) && len > 0, "pkg_partial_root.cer read");
        if (cf != INVALID_HANDLE_VALUE) CloseHandle(cf);
        HCERTSTORE root = CertOpenSystemStoreW(0, L"Root");
        PCCERT_CONTEXT added = NULL;
        BOOL ok = root && CertAddEncodedCertificateToStore(root, X509_ASN_ENCODING, der, len, CERT_STORE_ADD_REPLACE_EXISTING, &added);
        CHECK(ok && added, "the partial fixtures' issuer added to the Root store (%lu)", GetLastError());
        for (unsigned i = 0; i < 2; i++) {
            r = verify(partial[i]);
            CHECK(r == 0, "%ls, issuer in the Root store: %#lx", partial[i], r);
        }
        if (added) CHECK(CertDeleteCertificateFromStore(added), "the partial fixtures' issuer removed from the Root store");
        if (root) CertCloseStore(root, 0);
        r = verify(L"pkg_partial.cab");
        CHECK(r == CERT_E_CHAINING, "issuer removed from Root again: %#lx", r);
    }
    for (unsigned i = 0; i < ntrusted; i++) CHECK(CertDeleteCertificateFromStore(trusted[i]), "test signer %u removed from the Root store", i);
    r = verify(L"pkg_signed.cab");
    CHECK(r == CERT_E_UNTRUSTEDROOT, "removed from Root again: %#lx", r);
    printf(fails ? "AUTHENTICODE PKG FAILED (%d)\n" : "AUTHENTICODE PKG OK\n", fails);
    return fails != 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "pkg")) return packages();
    if (argc < 4) { printf("usage: authenticode SIGNED TAMPERED UNSIGNED [SIGNER]\n"); return 2; }
    WCHAR signed_[MAX_PATH], tampered[MAX_PATH], unsigned_[MAX_PATH], want[256] = L"Titania Test Signer";
    MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, signed_, MAX_PATH);
    MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, tampered, MAX_PATH);
    MultiByteToWideChar(CP_UTF8, 0, argv[3], -1, unsigned_, MAX_PATH);
    if (argc > 4) MultiByteToWideChar(CP_UTF8, 0, argv[4], -1, want, 256);

    /* topic 101 bug: a PE image whose chain ends in a self-signed certificate that is not in the Root store was
     * ERROR_SUCCESS (the chain was reported, not enforced); Windows says CERT_E_UNTRUSTEDROOT. The throwaway signer
     * is trusted for the rest of the checks and removed at the end. */
    LONG r = verify(signed_);
    CHECK(r == CERT_E_UNTRUSTEDROOT, "signed file, signer not trusted: %#lx", r);
    PCCERT_CONTEXT trusted = trust_test_signer(signed_);
    CHECK(trusted != NULL, "the test signer added to the Root store (%lu)", GetLastError());
    r = verify(signed_);
    CHECK(r == ERROR_SUCCESS, "signed file: %#lx", r);
    r = verify(tampered);
    CHECK(r == TRUST_E_BAD_DIGEST, "tampered file: %#lx", r);
    r = verify(unsigned_);
    CHECK(r == TRUST_E_NOSIGNATURE, "unsigned file: %#lx", r);
    WCHAR name[256] = L"";
    CHECK(signer_name(signed_, name, 256) && !wcscmp(name, want), "signer '%ls'", name);
    provider_data(signed_, want);
    DWORD enc, content, format; HCERTSTORE st = NULL; HCRYPTMSG msg = NULL;
    CHECK(!CryptQueryObject(CERT_QUERY_OBJECT_FILE, unsigned_, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                            &enc, &content, &format, &st, &msg, NULL), "unsigned file has no embedded signature");
    if (trusted) CHECK(CertDeleteCertificateFromStore(trusted), "the test signer removed from the Root store");
    r = verify(signed_);
    CHECK(r == CERT_E_UNTRUSTEDROOT, "signer removed from Root again: %#lx", r);

    /* Audit Critical #1 regression: flipping ASCII case in SignerInfo.issuerAndSerialNumber.issuer
     * (outside authenticatedAttributes, so OpenSSL X509_find_by_issuer_and_serial still verifies the
     * signature while raw DER blob_eq fails) must NOT fail open to ERROR_SUCCESS. */
    {
        HANDLE hf = CreateFileW(signed_, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        DWORD fsz = hf != INVALID_HANDLE_VALUE ? GetFileSize(hf, NULL) : 0;
        BYTE *buf = fsz > 0 && fsz < (16u << 20) ? (BYTE *)malloc(fsz) : NULL;
        DWORD rd = 0;
        BOOL ok = hf != INVALID_HANDLE_VALUE && buf && ReadFile(hf, buf, fsz, &rd, NULL) && rd == fsz;
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        if (ok) {
            const char *needle = "Titania Test Signer";
            size_t nlen = strlen(needle), last = 0;
            for (size_t i = 0; i + nlen <= fsz; i++)
                if (!memcmp(buf + i, needle, nlen)) last = i;
            CHECK(last > 0, "found SignerInfo issuer string in signed PE");
            if (last > 0) {
                buf[last] = 't';   /* "titania Test Signer" in SignerInfo only */
                HANDLE wf = CreateFileW(L"signed_diff.exe", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
                DWORD wr = 0;
                CHECK(wf != INVALID_HANDLE_VALUE && WriteFile(wf, buf, fsz, &wr, NULL) && wr == fsz, "write signed_diff.exe");
                if (wf != INVALID_HANDLE_VALUE) CloseHandle(wf);
                LONG dr = verify(L"signed_diff.exe");
                CHECK(dr == CERT_E_UNTRUSTEDROOT, "X509_NAME case differential must not fail open: got %#lx", dr);
                DeleteFileW(L"signed_diff.exe");
            }
        }
        free(buf);
    }

    timestamps(signed_);
    if (!fails) printf("AUTHENTICODE OK\n");
    return fails != 0;
}
