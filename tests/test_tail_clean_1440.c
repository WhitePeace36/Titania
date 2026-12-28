/*
 * Regression tests for tail cleanup fixes:
 *  1. InspectableSnapshotIterator::GetMany (src/winrt_classes_ext.cpp):
 *     zeroes caller-provided `val` buffer up front (no stale out-params on partial/empty/error)
 *     and validates `actual`, `val`, overflow `cap`, and read-only pages cleanly.
 *  2. Direct CryptMsgControl CMSG_CTRL_DECRYPT & CMSG_CTRL_KEY_TRANS_DECRYPT (src/crypt_cmsg_param.cpp):
 *     rejects legacy CAPI AT_SIGNATURE (dwKeySpec=2) with NTE_BAD_KEY (0x80090003) without
 *     spoiling the message or taking ownership on F_RELEASE, never falls back to AT_SIGNATURE
 *     when dwKeySpec=0 on a signature-only CAPI container (NTE_NO_KEY), returns NTE_BAD_KEYSET
 *     for invalid non-zero handles with AT_SIGNATURE, and decrypts cleanly with AT_KEYEXCHANGE
 *     (explicit spec=1 or default spec=0).
 */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. WinRT InspectableSnapshotIterator::GetMany out-param zeroing ---- */
typedef void *HSTRING_;
typedef HRESULT (WINAPI *fn_RoInitialize)(int);
typedef void    (WINAPI *fn_RoUninitialize)(void);
typedef HRESULT (WINAPI *fn_RoGetActivationFactory)(HSTRING_, const GUID *, void **);
typedef HRESULT (WINAPI *fn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *fn_WindowsDeleteString)(HSTRING_);

typedef struct IUnk_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnk_Vtbl;

typedef struct IInstalledVoicesStatic_Vtbl {
    IUnk_Vtbl base;
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_AllVoices)(void *, void **);
    HRESULT (WINAPI *get_DefaultVoice)(void *, void **);
} IInstalledVoicesStatic_Vtbl;

typedef struct IIterable_Vtbl {
    IUnk_Vtbl base;
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *First)(void *, void **);
} IIterable_Vtbl;

typedef struct IIterator_Vtbl {
    IUnk_Vtbl base;
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Current)(void *, void **);
    HRESULT (WINAPI *get_HasCurrent)(void *, uint8_t *);
    HRESULT (WINAPI *MoveNext)(void *, uint8_t *);
    HRESULT (WINAPI *GetMany)(void *, uint32_t, void **, uint32_t *);
} IIterator_Vtbl;

typedef struct ComObj { void *vtbl; } ComObj;

static const GUID kIID_IInstalledVoicesStatic =
    { 0x7d526ecc, 0x7533, 0x4c3f, { 0x85,0xbe,0x88,0x8c,0x2b,0xae,0xeb,0xdc } };
static const GUID kIID_IIterable_VoiceInfo =
    { 0x3c33bb52, 0xbd98, 0x5c8c, { 0xad,0xee,0xee,0x8d,0xa0,0x62,0x8e,0xfc } };

static void test_winrt_snapshot_getmany(void)
{
    HMODULE combase = LoadLibraryW(L"combase.dll");
    CHECK(combase != NULL, "LoadLibrary(combase.dll)");
    if (!combase) return;

    fn_RoInitialize pRoInit = (fn_RoInitialize)(void *)GetProcAddress(combase, "RoInitialize");
    fn_RoUninitialize pRoUninit = (fn_RoUninitialize)(void *)GetProcAddress(combase, "RoUninitialize");
    fn_RoGetActivationFactory pRoGetAF = (fn_RoGetActivationFactory)(void *)GetProcAddress(combase, "RoGetActivationFactory");
    fn_WindowsCreateString pWinCreateStr = (fn_WindowsCreateString)(void *)GetProcAddress(combase, "WindowsCreateString");
    fn_WindowsDeleteString pWinDeleteStr = (fn_WindowsDeleteString)(void *)GetProcAddress(combase, "WindowsDeleteString");
    CHECK(pRoInit && pRoUninit && pRoGetAF && pWinCreateStr && pWinDeleteStr, "combase WinRT exports");
    if (!pRoInit || !pRoUninit || !pRoGetAF || !pWinCreateStr || !pWinDeleteStr) {
        FreeLibrary(combase);
        return;
    }

    HRESULT hr = pRoInit(1 /* RO_INIT_MULTITHREADED */);
    CHECK(SUCCEEDED(hr), "RoInitialize hr=0x%08lx", (unsigned long)hr);

    static const WCHAR kCls[] = L"Windows.Media.SpeechSynthesis.SpeechSynthesizer";
    HSTRING_ hs = NULL;
    hr = pWinCreateStr(kCls, (UINT32)(sizeof(kCls) / sizeof(WCHAR) - 1), &hs);
    CHECK(hr == S_OK && hs != NULL, "WindowsCreateString hr=0x%08lx", (unsigned long)hr);

    void *voicesStatic = NULL;
    hr = pRoGetAF(hs, &kIID_IInstalledVoicesStatic, &voicesStatic);
    pWinDeleteStr(hs);
    CHECK(hr == S_OK && voicesStatic != NULL, "RoGetActivationFactory SpeechSynthesizer hr=0x%08lx", (unsigned long)hr);
    if (voicesStatic) {
        IInstalledVoicesStatic_Vtbl *sv = (IInstalledVoicesStatic_Vtbl *)((ComObj *)voicesStatic)->vtbl;
        void *view = NULL;
        hr = sv->get_AllVoices(voicesStatic, &view);
        CHECK(hr == S_OK && view != NULL, "get_AllVoices hr=0x%08lx", (unsigned long)hr);
        if (view) {
            IUnk_Vtbl *vv = (IUnk_Vtbl *)((ComObj *)view)->vtbl;
            void *iterable = NULL;
            hr = vv->QueryInterface(view, &kIID_IIterable_VoiceInfo, &iterable);
            CHECK(hr == S_OK && iterable != NULL, "QI IIterable<VoiceInformation> hr=0x%08lx", (unsigned long)hr);
            if (iterable) {
                IIterable_Vtbl *ibv = (IIterable_Vtbl *)((ComObj *)iterable)->vtbl;
                void *it = NULL;
                hr = ibv->First(iterable, &it);
                CHECK(hr == S_OK && it != NULL, "First() -> InspectableSnapshotIterator hr=0x%08lx", (unsigned long)hr);
                if (it) {
                    IIterator_Vtbl *itv = (IIterator_Vtbl *)((ComObj *)it)->vtbl;
                    void *sentinel = (void *)(uintptr_t)0xdeadbeefu;

                    /* Probe rejections must fail cleanly */
                    uint32_t actual = 99;
                    CHECK(itv->GetMany(it, 1, NULL, &actual) == E_POINTER && actual == 0,
                          "GetMany(1, NULL, &actual) -> E_POINTER");
                    void *out[4] = { sentinel, sentinel, sentinel, sentinel };
                    CHECK(itv->GetMany(it, 1, out, NULL) == E_POINTER,
                          "GetMany(1, out, NULL) -> E_POINTER");
                    actual = 99;
                    CHECK(itv->GetMany(it, 0x40000001u, out, &actual) == E_POINTER && actual == 0,
                          "GetMany(overflow cap) -> E_POINTER");
                    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
                    CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY");
                    if (ro) {
                        actual = 99;
                        CHECK(itv->GetMany(it, 1, (void **)ro, &actual) == E_POINTER && actual == 0,
                              "GetMany(1, ro, &actual) -> E_POINTER");
                        VirtualFree(ro, 0, MEM_RELEASE);
                    }
                    actual = 99;
                    CHECK(itv->GetMany(it, 0, NULL, &actual) == S_OK && actual == 0,
                          "GetMany(0, NULL, &actual) -> S_OK");

                    /* Partial fill: trailing slots beyond `actual` must be zeroed (no stale pointers) */
                    out[0] = out[1] = out[2] = out[3] = sentinel;
                    actual = 99;
                    hr = itv->GetMany(it, 4, out, &actual);
                    CHECK(hr == S_OK && actual == 1 && out[0] != NULL && out[0] != sentinel,
                          "GetMany(4) hr=0x%08lx actual=%u out[0]=%p", (unsigned long)hr, actual, out[0]);
                    CHECK(out[1] == NULL && out[2] == NULL && out[3] == NULL,
                          "GetMany(4) trailing slots zeroed (%p %p %p)", out[1], out[2], out[3]);
                    if (out[0] && out[0] != sentinel) {
                        IUnk_Vtbl *ev = (IUnk_Vtbl *)((ComObj *)out[0])->vtbl;
                        ev->Release(out[0]);
                    }

                    /* Exhausted iterator: full `val` buffer must still be zeroed */
                    out[0] = out[1] = sentinel;
                    actual = 99;
                    hr = itv->GetMany(it, 2, out, &actual);
                    CHECK(hr == S_OK && actual == 0 && out[0] == NULL && out[1] == NULL,
                          "GetMany(2) exhausted hr=0x%08lx actual=%u out=(%p,%p)",
                          (unsigned long)hr, actual, out[0], out[1]);

                    itv->base.Release(it);
                }
                ibv->base.Release(iterable);
            }
            vv->Release(view);
        }
        sv->base.Release(voicesStatic);
    }

    pRoUninit();
    FreeLibrary(combase);
}

/* ---- 2. Direct CMSG_CTRL_DECRYPT & CMSG_CTRL_KEY_TRANS_DECRYPT AT_SIGNATURE parity ---- */
static void cleanup_cert_key(PCCERT_CONTEXT cert)
{
    if (!cert) return;
    DWORD cb = 0;
    if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &cb) &&
        cb >= sizeof(CRYPT_KEY_PROV_INFO)) {
        CRYPT_KEY_PROV_INFO *kpi = (CRYPT_KEY_PROV_INFO *)calloc(1, cb);
        if (kpi) {
            if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, kpi, &cb) &&
                kpi->pwszContainerName) {
                HCRYPTPROV hp = 0;
                CryptAcquireContextW(&hp, kpi->pwszContainerName, kpi->pwszProvName, kpi->dwProvType,
                                     CRYPT_DELETEKEYSET | CRYPT_SILENT);
            }
            free(kpi);
        }
    }
    CertFreeCertificateContext(cert);
}

static HCRYPTMSG open_decoded_msg(const BYTE *enc, DWORD encLen)
{
    HCRYPTMSG h = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
    if (!h) return NULL;
    if (!CryptMsgUpdate(h, enc, encLen, TRUE)) {
        CryptMsgClose(h);
        return NULL;
    }
    return h;
}

static void test_cmsg_ctrl_decrypt_at_signature(void)
{
    static const BYTE kPlain[] = "TailCleanDirectDecryptSecret";
    DWORD plainLen = (DWORD)(sizeof(kPlain) - 1);

    BYTE subjDer[128];
    DWORD subjLen = sizeof(subjDer);
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=TailClean1440", CERT_X500_NAME_STR,
                         NULL, subjDer, &subjLen, NULL), "CertStrToNameW");
    CERT_NAME_BLOB subj = { subjLen, subjDer };

    /* 1. Signature-only container + self-signed cert (AT_SIGNATURE) */
    WCHAR sigCont[96], kxCont[96];
    _snwprintf(sigCont, 96, L"titania_tc1440_sig_%lu", (unsigned long)GetCurrentProcessId());
    _snwprintf(kxCont,  96, L"titania_tc1440_kx_%lu",  (unsigned long)GetCurrentProcessId());

    HCRYPTPROV sigProv = 0, kxProv = 0;
    HCRYPTKEY hKey = 0;
    CryptAcquireContextW(&sigProv, sigCont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT);
    CHECK(CryptAcquireContextW(&sigProv, sigCont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET | CRYPT_SILENT) &&
          CryptGenKey(sigProv, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hKey),
          "GenKey AT_SIGNATURE gle=%lu", (unsigned long)GetLastError());
    if (hKey) { CryptDestroyKey(hKey); hKey = 0; }

    CRYPT_KEY_PROV_INFO sigKpi;
    memset(&sigKpi, 0, sizeof(sigKpi));
    sigKpi.pwszContainerName = sigCont;
    sigKpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    sigKpi.dwProvType = PROV_RSA_AES;
    sigKpi.dwKeySpec = AT_SIGNATURE;
    PCCERT_CONTEXT sigCert = CertCreateSelfSignCertificate(0, &subj, 0, &sigKpi, NULL, NULL, NULL, NULL);
    CHECK(sigCert != NULL, "CertCreateSelfSignCertificate AT_SIGNATURE");

    /* 2. Key-exchange container + self-signed cert (AT_KEYEXCHANGE) */
    CryptAcquireContextW(&kxProv, kxCont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT);
    CHECK(CryptAcquireContextW(&kxProv, kxCont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET | CRYPT_SILENT) &&
          CryptGenKey(kxProv, AT_KEYEXCHANGE, (1024u << 16) | CRYPT_EXPORTABLE, &hKey),
          "GenKey AT_KEYEXCHANGE gle=%lu", (unsigned long)GetLastError());
    if (hKey) { CryptDestroyKey(hKey); hKey = 0; }

    CRYPT_KEY_PROV_INFO kxKpi;
    memset(&kxKpi, 0, sizeof(kxKpi));
    kxKpi.pwszContainerName = kxCont;
    kxKpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    kxKpi.dwProvType = PROV_RSA_AES;
    kxKpi.dwKeySpec = AT_KEYEXCHANGE;
    PCCERT_CONTEXT kxCert = CertCreateSelfSignCertificate(0, &subj, 0, &kxKpi, NULL, NULL, NULL, NULL);
    CHECK(kxCert != NULL, "CertCreateSelfSignCertificate AT_KEYEXCHANGE");

    if (sigCert && kxCert && sigProv && kxProv) {
        PCERT_INFO recs[2] = { sigCert->pCertInfo, kxCert->pCertInfo };
        CMSG_ENVELOPED_ENCODE_INFO ei;
        memset(&ei, 0, sizeof(ei));
        ei.cbSize = sizeof(ei);
        ei.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC;
        ei.cRecipients = 2;
        ei.rgpRecipients = recs;

        HCRYPTMSG he = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_ENVELOPED, &ei, NULL, NULL);
        BYTE enc[8192];
        DWORD encLen = sizeof(enc);
        CHECK(he && CryptMsgUpdate(he, kPlain, plainLen, TRUE) &&
              CryptMsgGetParam(he, CMSG_CONTENT_PARAM, 0, enc, &encLen) && encLen > 0,
              "encode enveloped message gle=%lu", (unsigned long)GetLastError());
        if (he) CryptMsgClose(he);

        HCRYPTMSG hd = open_decoded_msg(enc, encLen);
        CHECK(hd != NULL, "open_decoded_msg #1");
        DWORD sigIdx = (DWORD)-1, kxIdx = (DWORD)-1;
        if (hd) {
            /* RecipientInfos is a DER SET OF (sorted by encoded bytes / random serial), so locate each recipient. */
            for (DWORD r = 0; r < 2; r++) {
                BYTE rbuf[1024];
                DWORD rlen = sizeof(rbuf);
                if (CryptMsgGetParam(hd, CMSG_RECIPIENT_INFO_PARAM, r, rbuf, &rlen)) {
                    if (CertCompareCertificate(X509_ASN_ENCODING, (PCERT_INFO)rbuf, sigCert->pCertInfo)) sigIdx = r;
                    if (CertCompareCertificate(X509_ASN_ENCODING, (PCERT_INFO)rbuf, kxCert->pCertInfo))  kxIdx = r;
                }
            }
            CHECK(sigIdx < 2 && kxIdx < 2 && sigIdx != kxIdx, "locate sigIdx=%lu kxIdx=%lu",
                  (unsigned long)sigIdx, (unsigned long)kxIdx);
        }
        if (hd && sigIdx < 2 && kxIdx < 2) {
            /* Direct CMSG_CTRL_DECRYPT with AT_SIGNATURE -> FALSE, NTE_BAD_KEY (0x80090003) */
            CMSG_CTRL_DECRYPT_PARA dp = { sizeof(dp), sigProv, AT_SIGNATURE, sigIdx };
            SetLastError(0xdeadbeef);
            CHECK(!CryptMsgControl(hd, 0, CMSG_CTRL_DECRYPT, &dp) && GetLastError() == (DWORD)NTE_BAD_KEY,
                  "CMSG_CTRL_DECRYPT AT_SIGNATURE gle=0x%08lx (want NTE_BAD_KEY)", (unsigned long)GetLastError());

            /* With CMSG_CRYPT_RELEASE_CONTEXT_FLAG on failure: still NTE_BAD_KEY, handle remains usable */
            SetLastError(0xdeadbeef);
            CHECK(!CryptMsgControl(hd, CMSG_CRYPT_RELEASE_CONTEXT_FLAG, CMSG_CTRL_DECRYPT, &dp) &&
                  GetLastError() == (DWORD)NTE_BAD_KEY,
                  "CMSG_CTRL_DECRYPT AT_SIGNATURE + F_RELEASE gle=0x%08lx", (unsigned long)GetLastError());
            DWORD provType = 0, ptLen = sizeof(provType);
            CHECK(CryptGetProvParam(sigProv, PP_PROVTYPE, (BYTE *)&provType, &ptLen, 0) && provType == PROV_RSA_AES,
                  "sigProv still alive after failed CMSG_CRYPT_RELEASE_CONTEXT_FLAG");

            /* dwKeySpec=0 on AT_SIGNATURE-only container must NOT fall back to AT_SIGNATURE -> NTE_NO_KEY */
            CMSG_CTRL_DECRYPT_PARA dp0 = { sizeof(dp0), sigProv, 0, sigIdx };
            SetLastError(0xdeadbeef);
            CHECK(!CryptMsgControl(hd, 0, CMSG_CTRL_DECRYPT, &dp0) && GetLastError() == (DWORD)NTE_NO_KEY,
                  "CMSG_CTRL_DECRYPT spec=0 sig-only gle=0x%08lx (want NTE_NO_KEY)", (unsigned long)GetLastError());

            /* Bogus non-zero handle + AT_SIGNATURE -> NTE_BAD_KEYSET */
            CMSG_CTRL_DECRYPT_PARA dpBad = { sizeof(dpBad), (HCRYPTPROV_OR_NCRYPT_KEY_HANDLE)0x1234, AT_SIGNATURE, sigIdx };
            SetLastError(0xdeadbeef);
            CHECK(!CryptMsgControl(hd, 0, CMSG_CTRL_DECRYPT, &dpBad) && GetLastError() == (DWORD)NTE_BAD_KEYSET,
                  "CMSG_CTRL_DECRYPT bogus+AT_SIGNATURE gle=0x%08lx (want NTE_BAD_KEYSET)", (unsigned long)GetLastError());

            /* Direct CMSG_CTRL_KEY_TRANS_DECRYPT with AT_SIGNATURE -> FALSE, NTE_BAD_KEY */
            BYTE riBuf[4096];
            DWORD riLen = sizeof(riBuf);
            CHECK(CryptMsgGetParam(hd, CMSG_CMS_RECIPIENT_INFO_PARAM, sigIdx, riBuf, &riLen),
                  "get CMSG_CMS_RECIPIENT_INFO_PARAM[sigIdx]");
            CMSG_CMS_RECIPIENT_INFO *ri = (CMSG_CMS_RECIPIENT_INFO *)riBuf;
            CMSG_CTRL_KEY_TRANS_DECRYPT_PARA kd = { sizeof(kd), sigProv, AT_SIGNATURE, ri->pKeyTrans, sigIdx };
            SetLastError(0xdeadbeef);
            CHECK(!CryptMsgControl(hd, 0, CMSG_CTRL_KEY_TRANS_DECRYPT, &kd) && GetLastError() == (DWORD)NTE_BAD_KEY,
                  "CMSG_CTRL_KEY_TRANS_DECRYPT AT_SIGNATURE gle=0x%08lx (want NTE_BAD_KEY)", (unsigned long)GetLastError());

            /* Message was not spoiled: AT_KEYEXCHANGE on kxIdx still succeeds */
            CMSG_CTRL_DECRYPT_PARA dpKx = { sizeof(dpKx), kxProv, AT_KEYEXCHANGE, kxIdx };
            CHECK(CryptMsgControl(hd, 0, CMSG_CTRL_DECRYPT, &dpKx),
                  "CMSG_CTRL_DECRYPT AT_KEYEXCHANGE after rejections gle=0x%08lx", (unsigned long)GetLastError());
            BYTE out[64];
            DWORD outLen = sizeof(out);
            CHECK(CryptMsgGetParam(hd, CMSG_CONTENT_PARAM, 0, out, &outLen) &&
                  outLen == plainLen && memcmp(out, kPlain, plainLen) == 0,
                  "decrypted plaintext matches (len=%lu)", (unsigned long)outLen);
        }
        if (hd) CryptMsgClose(hd);

        /* Default dwKeySpec=0 on AT_KEYEXCHANGE container still decrypts cleanly */
        HCRYPTMSG hd2 = open_decoded_msg(enc, encLen);
        CHECK(hd2 != NULL, "open_decoded_msg #2");
        if (hd2 && kxIdx < 2) {
            CMSG_CTRL_DECRYPT_PARA dpKx0 = { sizeof(dpKx0), kxProv, 0, kxIdx };
            CHECK(CryptMsgControl(hd2, 0, CMSG_CTRL_DECRYPT, &dpKx0),
                  "CMSG_CTRL_DECRYPT spec=0 AT_KEYEXCHANGE gle=0x%08lx", (unsigned long)GetLastError());
            BYTE out[64];
            DWORD outLen = sizeof(out);
            CHECK(CryptMsgGetParam(hd2, CMSG_CONTENT_PARAM, 0, out, &outLen) &&
                  outLen == plainLen && memcmp(out, kPlain, plainLen) == 0,
                  "spec=0 decrypted plaintext matches");
        }
        if (hd2) CryptMsgClose(hd2);
    }

    if (sigProv) CHECK(CryptReleaseContext(sigProv, 0), "CryptReleaseContext(sigProv)");
    if (kxProv)  CHECK(CryptReleaseContext(kxProv, 0),  "CryptReleaseContext(kxProv)");
    cleanup_cert_key(sigCert);
    cleanup_cert_key(kxCert);
}

int main(void)
{
    test_winrt_snapshot_getmany();
    test_cmsg_ctrl_decrypt_at_signature();
    if (g_fails) {
        printf("TEST_TAIL_CLEAN_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_TAIL_CLEAN_1440 OK\n");
    return 0;
}
