/*
 * Hunt-10 Wave 3H regression tests:
 *  - H10S-7 (src/cryptxml.cpp): off-lock guest memory reads/writes across
 *    CryptXmlSetHMACSecret, CryptXmlCreateReference, CryptXmlAddObject,
 *    CryptXmlGetStatus, CryptXmlGetSignature, CryptXmlGetReference.
 *  - H10S-9 (src/crypt32_ext.cpp): guest cbData upper caps and 64-bit hex_blob
 *    sizing in CryptGetKeyIdentifierProperty, CryptEnumKeyIdentifierProperties,
 *    CertFindSubjectInSortedCTL, CertFindSubjectInCTL, I_CryptAddSmartCardCertToStore.
 *  - H10S-11 (src/msisip.cpp, src/crypt_cmsg_param.cpp): EINTR-safe regular file
 *    reading in MsiSIPIsMyTypeOfFile/MsiSIPGetSignedDataMsg and non-destructive
 *    mid-stream CMSG_COMPUTED_HASH_PARAM on CMSG_SIGNED encode messages.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <wincrypt.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Minimal cryptxml.dll ABI definitions ---- */
typedef void *HCRYPTXML_T;

typedef struct {
    DWORD dwCharset;
    ULONG cbData;
    BYTE *pbData;
} CXML_BLOB;

typedef struct {
    ULONG cbSize;
    LPCWSTR wszAlgorithm;
    CXML_BLOB Encoded;
} CXML_ALG;

typedef struct {
    ULONG cbSize;
    DWORD dwErrorStatus;
    DWORD dwInfoStatus;
} CXML_STATUS;

typedef HRESULT (WINAPI *pfn_WriteCb)(void *pvCallbackState, const BYTE *pbData, ULONG cbData);
typedef HRESULT (WINAPI *pfn_OpenToEncode)(const void *, DWORD, LPCWSTR, const void *, ULONG, void *, HCRYPTXML_T *);
typedef HRESULT (WINAPI *pfn_OpenToDecode)(const void *, DWORD, const void *, ULONG, const CXML_BLOB *, HCRYPTXML_T *);
typedef HRESULT (WINAPI *pfn_AddObject)(HCRYPTXML_T, DWORD, const void *, ULONG, const CXML_BLOB *, const void **);
typedef HRESULT (WINAPI *pfn_CreateRef)(HCRYPTXML_T, DWORD, LPCWSTR, LPCWSTR, LPCWSTR, const CXML_ALG *, ULONG, const CXML_ALG *, HCRYPTXML_T *);
typedef HRESULT (WINAPI *pfn_SetHmac)(HCRYPTXML_T, const BYTE *, ULONG);
typedef HRESULT (WINAPI *pfn_Sign)(HCRYPTXML_T, ULONG_PTR, DWORD, DWORD, DWORD, const void *, const CXML_ALG *, const CXML_ALG *);
typedef HRESULT (WINAPI *pfn_Encode)(HCRYPTXML_T, DWORD, const void *, ULONG, void *, pfn_WriteCb);
typedef HRESULT (WINAPI *pfn_Verify)(HCRYPTXML_T, void *, DWORD);
typedef HRESULT (WINAPI *pfn_GetDoc)(HCRYPTXML_T, const void **);
typedef HRESULT (WINAPI *pfn_GetSig)(HCRYPTXML_T, const void **);
typedef HRESULT (WINAPI *pfn_GetRef)(HCRYPTXML_T, const void **);
typedef HRESULT (WINAPI *pfn_GetStatus)(HCRYPTXML_T, CXML_STATUS *);
typedef HRESULT (WINAPI *pfn_Close)(HCRYPTXML_T);

/* ================================================================== H10S-7 */

static BYTE *g_flip_page = NULL;
static volatile LONG g_stop = 0;
static volatile LONG g_veh_hits = 0;

static LONG CALLBACK flip_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2 && g_flip_page) {
        ULONG_PTR addr = ep->ExceptionRecord->ExceptionInformation[1];
        ULONG_PTR base = (ULONG_PTR)g_flip_page;
        if (addr >= base && addr < base + 4096) {
            DWORD old = 0;
            VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
            InterlockedIncrement(&g_veh_hits);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    pfn_GetStatus fn_status;
    pfn_SetHmac fn_hmac;
    pfn_Sign fn_sign;
    HCRYPTXML_T hsig;
    CXML_ALG sig_alg;
    CXML_ALG c14n_alg;
} MtxContendCtx;

static DWORD WINAPI mtx_contend_thread(void *arg)
{
    MtxContendCtx *ctx = (MtxContendCtx *)arg;
    BYTE key[32];
    memset(key, 0x5A, sizeof(key));
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        CXML_STATUS st;
        memset(&st, 0, sizeof(st));
        ctx->fn_status(ctx->hsig, &st);
        ctx->fn_sign(ctx->hsig, 0, 0, 0, 0, NULL, &ctx->sig_alg, &ctx->c14n_alg);
    }
    return 0;
}

static DWORD WINAPI page_flipper_thread(void *arg)
{
    (void)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        VirtualProtect(g_flip_page, 4096, PAGE_NOACCESS, &old);
        VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
    }
    VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
    return 0;
}

typedef struct {
    BYTE buf[16384];
    ULONG len;
} EncBuf;

static HRESULT WINAPI enc_write_cb(void *state, const BYTE *pb, ULONG cb)
{
    EncBuf *b = (EncBuf *)state;
    if (b->len + cb > sizeof(b->buf)) return E_OUTOFMEMORY;
    memcpy(b->buf + b->len, pb, cb);
    b->len += cb;
    return S_OK;
}

static void test_h10s7_cryptxml(void)
{
    HMODULE cx = LoadLibraryA("cryptxml.dll");
    CHECK(cx != NULL, "LoadLibrary(cryptxml.dll)");
    if (!cx) return;

    pfn_OpenToEncode pOpenEnc = (pfn_OpenToEncode)GetProcAddress(cx, "CryptXmlOpenToEncode");
    pfn_OpenToDecode pOpenDec = (pfn_OpenToDecode)GetProcAddress(cx, "CryptXmlOpenToDecode");
    pfn_AddObject    pAddObj  = (pfn_AddObject)GetProcAddress(cx, "CryptXmlAddObject");
    pfn_CreateRef    pCrRef   = (pfn_CreateRef)GetProcAddress(cx, "CryptXmlCreateReference");
    pfn_SetHmac      pSetHmac = (pfn_SetHmac)GetProcAddress(cx, "CryptXmlSetHMACSecret");
    pfn_Sign         pSign    = (pfn_Sign)GetProcAddress(cx, "CryptXmlSign");
    pfn_Encode       pEncode  = (pfn_Encode)GetProcAddress(cx, "CryptXmlEncode");
    pfn_Verify       pVerify  = (pfn_Verify)GetProcAddress(cx, "CryptXmlVerifySignature");
    pfn_GetSig       pGetSig  = (pfn_GetSig)GetProcAddress(cx, "CryptXmlGetSignature");
    pfn_GetRef       pGetRef  = (pfn_GetRef)GetProcAddress(cx, "CryptXmlGetReference");
    pfn_GetStatus    pGetSt   = (pfn_GetStatus)GetProcAddress(cx, "CryptXmlGetStatus");
    pfn_Close        pClose   = (pfn_Close)GetProcAddress(cx, "CryptXmlClose");
    CHECK(pOpenEnc && pOpenDec && pAddObj && pCrRef && pSetHmac && pSign &&
          pEncode && pVerify && pGetSig && pGetRef && pGetSt && pClose,
          "cryptxml.dll exports");
    if (!pOpenEnc || !pAddObj || !pCrRef || !pSetHmac || !pSign || !pEncode ||
        !pGetSig || !pGetRef || !pGetSt || !pClose) {
        FreeLibrary(cx);
        return;
    }

    /* 1. Baseline functional encode/sign/decode/verify with HMAC-SHA256 */
    HCRYPTXML_T hsig = NULL;
    HRESULT hr = pOpenEnc(NULL, 0, L"Sig1", NULL, 0, NULL, &hsig);
    CHECK(hr == S_OK && hsig != NULL, "CryptXmlOpenToEncode hr=0x%08lx", (unsigned long)hr);
    if (!hsig) { FreeLibrary(cx); return; }

    static const char obj_xml[] = "<Object Id=\"o1\">hello-h10s7</Object>";
    CXML_BLOB obj_blob;
    memset(&obj_blob, 0, sizeof(obj_blob));
    obj_blob.dwCharset = 1; /* UTF8 */
    obj_blob.cbData = (ULONG)(sizeof(obj_xml) - 1);
    obj_blob.pbData = (BYTE *)obj_xml;

    const void *pobj = NULL;
    hr = pAddObj(hsig, 0, NULL, 0, &obj_blob, &pobj);
    CHECK(hr == S_OK && pobj != NULL, "CryptXmlAddObject hr=0x%08lx", (unsigned long)hr);

    CXML_ALG sha256;
    memset(&sha256, 0, sizeof(sha256));
    sha256.cbSize = sizeof(sha256);
    sha256.wszAlgorithm = L"http://www.w3.org/2001/04/xmlenc#sha256";

    HCRYPTXML_T href = NULL;
    hr = pCrRef(hsig, 0, L"r1", L"#o1", NULL, &sha256, 0, NULL, &href);
    CHECK(hr == S_OK && href != NULL, "CryptXmlCreateReference hr=0x%08lx", (unsigned long)hr);

    static const BYTE secret[16] = "0123456789abcdef";
    hr = pSetHmac(hsig, secret, sizeof(secret));
    CHECK(hr == S_OK, "CryptXmlSetHMACSecret hr=0x%08lx", (unsigned long)hr);

    CXML_ALG hmac_alg, c14n_alg;
    memset(&hmac_alg, 0, sizeof(hmac_alg));
    hmac_alg.cbSize = sizeof(hmac_alg);
    hmac_alg.wszAlgorithm = L"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
    memset(&c14n_alg, 0, sizeof(c14n_alg));
    c14n_alg.cbSize = sizeof(c14n_alg);
    c14n_alg.wszAlgorithm = L"http://www.w3.org/TR/2001/REC-xml-c14n-20010315";

    hr = pSign(hsig, 0, 0, 0, 0, NULL, &hmac_alg, &c14n_alg);
    CHECK(hr == S_OK, "CryptXmlSign hr=0x%08lx", (unsigned long)hr);

    EncBuf enc;
    memset(&enc, 0, sizeof(enc));
    hr = pEncode(hsig, 1, NULL, 0, &enc, enc_write_cb);
    CHECK(hr == S_OK && enc.len > 0, "CryptXmlEncode hr=0x%08lx len=%lu", (unsigned long)hr, (unsigned long)enc.len);

    const void *psig_s = NULL, *pref_s = NULL;
    CXML_STATUS st;
    memset(&st, 0, sizeof(st));
    CHECK(pGetSig(hsig, &psig_s) == S_OK && psig_s != NULL, "CryptXmlGetSignature");
    CHECK(pGetRef(href, &pref_s) == S_OK && pref_s != NULL, "CryptXmlGetReference");
    CHECK(pGetSt(hsig, &st) == S_OK && st.cbSize == sizeof(st) && st.dwErrorStatus == 0,
          "CryptXmlGetStatus err=0x%lx", (unsigned long)st.dwErrorStatus);

    /* 2. Concurrent PAGE_NOACCESS + VEH stress: any guest deref under ScopedLock
     *    triggers tt_host_fault_fatal (uncatchable process abort). Off-lock faults
     *    are safely recovered by flip_veh -> EXCEPTION_CONTINUE_EXECUTION. */
    g_flip_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_flip_page != NULL, "VirtualAlloc flip page");
    if (g_flip_page) {
        memset(g_flip_page, 0xA5, 4096);
        PVOID veh = AddVectoredExceptionHandler(1, flip_veh);
        CHECK(veh != NULL, "AddVectoredExceptionHandler");
        g_stop = 0;
        g_veh_hits = 0;

        MtxContendCtx mctx;
        mctx.fn_status = pGetSt;
        mctx.fn_hmac = pSetHmac;
        mctx.fn_sign = pSign;
        mctx.hsig = hsig;
        mctx.sig_alg = hmac_alg;
        mctx.c14n_alg = c14n_alg;

        HANDLE th_mtx = CreateThread(NULL, 0, mtx_contend_thread, &mctx, 0, NULL);
        HANDLE th_flip = CreateThread(NULL, 0, page_flipper_thread, NULL, 0, NULL);
        CHECK(th_mtx != NULL && th_flip != NULL, "CreateThread stress");

        DWORD deadline = GetTickCount() + 450;
        int iters = 0;
        while ((int)(GetTickCount() - deadline) < 0 && iters < 600) {
            iters++;
            /* All 6 functions touched by H10S-7 (reported + siblings): */
            hr = pSetHmac(hsig, g_flip_page, 4096);
            CHECK(hr == S_OK || hr == E_INVALIDARG, "stress SetHMAC hr=0x%08lx", (unsigned long)hr);

            hr = pGetSt(hsig, (CXML_STATUS *)g_flip_page);
            CHECK(hr == S_OK || hr == E_INVALIDARG, "stress GetStatus hr=0x%08lx", (unsigned long)hr);

            hr = pGetSig(hsig, (const void **)g_flip_page);
            CHECK(hr == S_OK || hr == E_INVALIDARG, "stress GetSignature hr=0x%08lx", (unsigned long)hr);

            hr = pGetRef(href, (const void **)g_flip_page);
            CHECK(hr == S_OK || hr == E_INVALIDARG, "stress GetReference hr=0x%08lx", (unsigned long)hr);

            if ((iters & 7) == 0) {
                HCRYPTXML_T htmp = NULL;
                if (pOpenEnc(NULL, 0, NULL, NULL, 0, NULL, &htmp) == S_OK && htmp) {
                    hr = pAddObj(htmp, 0, NULL, 0, &obj_blob, (const void **)g_flip_page);
                    CHECK(hr == S_OK || hr == E_INVALIDARG, "stress AddObject hr=0x%08lx", (unsigned long)hr);
                    hr = pCrRef(htmp, 0, NULL, L"#o1", NULL, &sha256, 0, NULL, (HCRYPTXML_T *)g_flip_page);
                    CHECK(hr == S_OK || hr == E_INVALIDARG, "stress CreateRef hr=0x%08lx", (unsigned long)hr);
                    pClose(htmp);
                }
            }
        }

        InterlockedExchange(&g_stop, 1);
        if (th_mtx) { WaitForSingleObject(th_mtx, 5000); CloseHandle(th_mtx); }
        if (th_flip) { WaitForSingleObject(th_flip, 5000); CloseHandle(th_flip); }

        DWORD old = 0;
        VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
        if (veh) RemoveVectoredExceptionHandler(veh);
        VirtualFree(g_flip_page, 0, MEM_RELEASE);
        g_flip_page = NULL;
    }

    CHECK(pClose(hsig) == S_OK, "CryptXmlClose");
    FreeLibrary(cx);
}

/* ================================================================== H10S-9 */

static BOOL WINAPI dummy_kid_enum_cb(const CRYPT_HASH_BLOB *kid, DWORD flags, void *res, void *arg,
                                     DWORD cprop, DWORD *ids, void **datas, DWORD *lens)
{
    (void)kid; (void)flags; (void)res; (void)arg; (void)cprop; (void)ids; (void)datas; (void)lens;
    return TRUE;
}

typedef BOOL (WINAPI *pfn_AddScardCert)(HCERTSTORE, const CRYPT_DATA_BLOB *, LPCWSTR, LPCWSTR, DWORD);

static void test_h10s9_crypt32_caps(void)
{
    /* 1. Key identifier >64 KiB readable returns Win11 ERROR_FILE_NOT_FOUND (no artificial 65536 B cap);
     *    unreadable tail returns ERROR_INVALID_PARAMETER without crashing. */
    BYTE *kid_buf = (BYTE *)VirtualAlloc(NULL, 65536 + 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(kid_buf != NULL, "VirtualAlloc kid_buf");
    if (kid_buf) {
        memset(kid_buf, 0x42, 65537);
        DWORD oldp = 0;
        VirtualProtect(kid_buf + 65536 + 4096, 4096, PAGE_NOACCESS, &oldp);
        CRYPT_HASH_BLOB over_kid = { 65537u, kid_buf };
        CRYPT_HASH_BLOB edge_kid = { 65536u, kid_buf };
        CRYPT_HASH_BLOB bad_kid  = { 65536u + 8192u, kid_buf };
        DWORD cb = 0;

        SetLastError(0);
        BOOL ok = CryptGetKeyIdentifierProperty(&over_kid, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL, NULL, NULL, &cb);
        DWORD err = GetLastError();
        CHECK(!ok && err == ERROR_FILE_NOT_FOUND,
              "CryptGetKeyIdentifierProperty cb=65537 ok=%d err=%lu (want 2)", ok, (unsigned long)err);

        SetLastError(0);
        ok = CryptGetKeyIdentifierProperty(&edge_kid, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL, NULL, NULL, &cb);
        err = GetLastError();
        CHECK(!ok && err == ERROR_FILE_NOT_FOUND,
              "CryptGetKeyIdentifierProperty cb=65536 ok=%d err=%lu (want 2)", ok, (unsigned long)err);

        SetLastError(0);
        ok = CryptGetKeyIdentifierProperty(&bad_kid, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL, NULL, NULL, &cb);
        err = GetLastError();
        CHECK(!ok && err == ERROR_INVALID_PARAMETER,
              "CryptGetKeyIdentifierProperty unreadable tail ok=%d err=%lu (want 87)", ok, (unsigned long)err);

        SetLastError(0);
        ok = CryptEnumKeyIdentifierProperties(&over_kid, 0, 0, NULL, NULL, NULL, dummy_kid_enum_cb);
        err = GetLastError();
        CHECK(!ok && err == ERROR_FILE_NOT_FOUND,
              "CryptEnumKeyIdentifierProperties cb=65537 ok=%d err=%lu (want 2)", ok, (unsigned long)err);

        SetLastError(0);
        ok = CryptEnumKeyIdentifierProperties(&edge_kid, 0, 0, NULL, NULL, NULL, dummy_kid_enum_cb);
        err = GetLastError();
        CHECK(!ok && err == ERROR_FILE_NOT_FOUND,
              "CryptEnumKeyIdentifierProperties cb=65536 ok=%d err=%lu (want 2)", ok, (unsigned long)err);

        SetLastError(0);
        ok = CryptEnumKeyIdentifierProperties(&bad_kid, 0, 0, NULL, NULL, NULL, dummy_kid_enum_cb);
        err = GetLastError();
        CHECK(!ok && err == ERROR_INVALID_PARAMETER,
              "CryptEnumKeyIdentifierProperties unreadable tail ok=%d err=%lu (want 87)", ok, (unsigned long)err);

        VirtualFree(kid_buf, 0, MEM_RELEASE);
    }

    /* 2. CTL / smart-card cert >64 MiB readable returns real Win11 semantic errors (no artificial 64 MiB cap) */
    const DWORD over_64m = (64u << 20) + 4096u;
    BYTE *big_buf = (BYTE *)VirtualAlloc(NULL, over_64m, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_buf != NULL, "VirtualAlloc 64MiB+4KiB");
    if (big_buf) {
        /* Touch first & last page to ensure mapping is live without paging all 64 MiB */
        big_buf[0] = 0x30;
        big_buf[over_64m - 1] = 0x00;

        CTL_INFO ctl_info;
        memset(&ctl_info, 0, sizeof(ctl_info));
        CTL_CONTEXT ctl_ctx;
        memset(&ctl_ctx, 0, sizeof(ctl_ctx));
        ctl_ctx.pCtlInfo = &ctl_info;

        CRYPT_DATA_BLOB big_subj = { over_64m, big_buf };
        SetLastError(0);
        BOOL ok = CertFindSubjectInSortedCTL(&big_subj, &ctl_ctx, 0, NULL, NULL);
        DWORD err = GetLastError();
        CHECK(!ok && err == (DWORD)CRYPT_E_NOT_FOUND,
              "CertFindSubjectInSortedCTL cb>64M ok=%d err=0x%08lx (want CRYPT_E_NOT_FOUND)", ok, (unsigned long)err);

        CTL_ANY_SUBJECT_INFO any_subj;
        memset(&any_subj, 0, sizeof(any_subj));
        any_subj.SubjectIdentifier.cbData = over_64m;
        any_subj.SubjectIdentifier.pbData = big_buf;
        SetLastError(0);
        PCTL_ENTRY found = CertFindSubjectInCTL(X509_ASN_ENCODING, CTL_ANY_SUBJECT_TYPE, &any_subj, &ctl_ctx, 0);
        err = GetLastError();
        CHECK(found == NULL && err == (DWORD)CRYPT_E_NOT_FOUND,
              "CertFindSubjectInCTL cb>64M found=%p err=0x%08lx (want CRYPT_E_NOT_FOUND)", (void *)found, (unsigned long)err);

        HMODULE hcrypt = GetModuleHandleA("crypt32.dll");
        pfn_AddScardCert pAddSc = hcrypt ? (pfn_AddScardCert)GetProcAddress(hcrypt, "I_CryptAddSmartCardCertToStore") : NULL;
        CHECK(pAddSc != NULL, "GetProcAddress(I_CryptAddSmartCardCertToStore)");
        HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(store != NULL, "CertOpenStore(MEMORY)");
        if (pAddSc && store) {
            SetLastError(0);
            ok = pAddSc(store, &big_subj, L"c", L"p", 1);
            err = GetLastError();
            CHECK(!ok && err == (DWORD)CRYPT_E_ASN1_EOD,
                  "I_CryptAddSmartCardCertToStore cb>64M ok=%d err=0x%08lx (want CRYPT_E_ASN1_EOD)", ok, (unsigned long)err);
        }
        if (store) CertCloseStore(store, 0);

        /* Valid small subject lookup still succeeds on sorted & unsorted CTL */
        BYTE needle[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        CTL_ENTRY entry;
        memset(&entry, 0, sizeof(entry));
        entry.SubjectIdentifier.cbData = sizeof(needle);
        entry.SubjectIdentifier.pbData = needle;
        ctl_info.cCTLEntry = 1;
        ctl_info.rgCTLEntry = &entry;
        CRYPT_DATA_BLOB sm = { sizeof(needle), needle };
        CHECK(CertFindSubjectInSortedCTL(&sm, &ctl_ctx, 0, NULL, NULL) == TRUE,
              "CertFindSubjectInSortedCTL valid match");
        any_subj.SubjectIdentifier = sm;
        CHECK(CertFindSubjectInCTL(X509_ASN_ENCODING, CTL_ANY_SUBJECT_TYPE, &any_subj, &ctl_ctx, 0) == &entry,
              "CertFindSubjectInCTL valid match");

        VirtualFree(big_buf, 0, MEM_RELEASE);
    }
}

/* ================================================================== H10S-11 */

static BOOL WINAPI cmsg_sink_cb(const void *arg, BYTE *data, DWORD len, BOOL final)
{
    (void)arg; (void)data; (void)len; (void)final;
    return TRUE;
}

static void test_h10s11_msisip_and_cmsg(void)
{
    /* Part A: msisip.dll EINTR-safe regular file read via MsiSIPIsMyTypeOfFile & MsiSIPGetSignedDataMsg */
    HMODULE m = LoadLibraryA("msisip.dll");
    CHECK(m != NULL, "LoadLibrary(msisip.dll)");
    if (m) {
        typedef BOOL (WINAPI *ismy_t)(WCHAR *, GUID *);
        typedef BOOL (WINAPI *getsig_t)(void *, DWORD *, DWORD, DWORD *, BYTE *);
        ismy_t pIsMy = (ismy_t)GetProcAddress(m, "MsiSIPIsMyTypeOfFile");
        getsig_t pGetSig = (getsig_t)GetProcAddress(m, "MsiSIPGetSignedDataMsg");
        CHECK(pIsMy && pGetSig, "msisip exports");
        if (pIsMy && pGetSig) {
            WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
            GetTempPathW(MAX_PATH, tmp_dir);
            GetTempFileNameW(tmp_dir, L"m11", 0, path);

            CoInitializeEx(NULL, COINIT_MULTITHREADED);
            IStorage *stg = NULL;
            HRESULT hr = StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
            CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
            if (stg) {
                static const GUID clsid_msi_db = { 0x000C1084, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
                CHECK(SUCCEEDED(stg->lpVtbl->SetClass(stg, &clsid_msi_db)), "SetClass");
                IStream *stm = NULL;
                hr = stg->lpVtbl->CreateStream(stg, L"\005DigitalSignature", STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
                const BYTE der_sig[8] = { 0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x09 };
                if (stm) {
                    ULONG wr = 0;
                    stm->lpVtbl->Write(stm, der_sig, sizeof(der_sig), &wr);
                    stm->lpVtbl->Release(stm);
                }
                stg->lpVtbl->Commit(stg, STGC_DEFAULT);
                stg->lpVtbl->Release(stg);

                GUID subj;
                memset(&subj, 0, sizeof(subj));
                CHECK(pIsMy(path, &subj) == TRUE && subj.Data1 == 0x000C10F1, "MsiSIPIsMyTypeOfFile");

                struct {
                    DWORD cbSize; GUID *pgSubjectType; HANDLE hFile; const WCHAR *pwsFileName;
                    const WCHAR *pwsDisplayName; DWORD r1, iv; ULONG_PTR hp;
                    char *oid; DWORD cb; BYTE *pb; DWORD fl, enc, r2, cs, ss, idx, uc; void *u, *cd;
                } si;
                memset(&si, 0, sizeof(si));
                si.cbSize = sizeof(si);
                si.pwsFileName = path;
                DWORD enc = 0, cb = sizeof(der_sig);
                BYTE out[16] = { 0 };
                CHECK(pGetSig(&si, &enc, 0, &cb, out) == TRUE && cb == 8 && memcmp(out, der_sig, 8) == 0,
                      "MsiSIPGetSignedDataMsg");

                /* Directory (non-regular) must fail cleanly */
                memset(&subj, 0, sizeof(subj));
                CHECK(pIsMy(tmp_dir, &subj) == FALSE, "MsiSIPIsMyTypeOfFile rejects dir");
            }
            DeleteFileW(path);
            CoUninitialize();
        }
        FreeLibrary(m);
    }

    /* Part B: CryptMsgGetParam(CMSG_COMPUTED_HASH_PARAM) on unfinished M_SIGNED encode message */
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    BOOL ok = CryptAcquireContextW(&prov, NULL, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    CHECK(ok && prov != 0, "CryptAcquireContextW");
    if (ok && prov) {
        ok = CryptGenKey(prov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &key);
        CHECK(ok && key != 0, "CryptGenKey");
        if (ok && key) {
            BYTE name_der[64];
            DWORD name_len = sizeof(name_der);
            CERT_NAME_BLOB name_blob = { 0, NULL };
            if (CertStrToNameW(X509_ASN_ENCODING, L"CN=H10S11", CERT_X500_NAME_STR, NULL, name_der, &name_len, NULL)) {
                name_blob.cbData = name_len;
                name_blob.pbData = name_der;
            }
            PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &name_blob, 0, NULL, NULL, NULL, NULL, NULL);
            CHECK(cert != NULL, "CertCreateSelfSignCertificate");
            if (cert) {
                CMSG_SIGNER_ENCODE_INFO signer;
                memset(&signer, 0, sizeof(signer));
                signer.cbSize = sizeof(signer);
                signer.pCertInfo = cert->pCertInfo;
                signer.hCryptProv = prov;
                signer.dwKeySpec = AT_SIGNATURE;
                signer.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;

                CMSG_SIGNED_ENCODE_INFO sei;
                memset(&sei, 0, sizeof(sei));
                sei.cbSize = sizeof(sei);
                sei.cSigners = 1;
                sei.rgSigners = &signer;

                CMSG_STREAM_INFO si_stream;
                memset(&si_stream, 0, sizeof(si_stream));
                si_stream.cbContent = CMSG_INDEFINITE_LENGTH;
                si_stream.pfnStreamOutput = cmsg_sink_cb;

                HCRYPTMSG msg = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_SIGNED, &sei, NULL, &si_stream);
                CHECK(msg != NULL, "CryptMsgOpenToEncode(CMSG_SIGNED)");
                if (msg) {
                    /* Feed "abc" non-final and query CMSG_COMPUTED_HASH_PARAM mid-stream */
                    static const BYTE sha256_abc[32] = {
                        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
                        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
                    };
                    static const BYTE sha256_abcdef[32] = {
                        0xbe,0xf5,0x7e,0xc7,0xf5,0x3a,0x6d,0x40,0xbe,0xb6,0x40,0xa7,0x80,0xa6,0x39,0xc8,
                        0x3b,0xc2,0x9a,0xc8,0xa9,0x81,0x6f,0x1f,0xc6,0xc5,0xc6,0xdc,0xd9,0x3c,0x47,0x21
                    };
                    CHECK(CryptMsgUpdate(msg, (const BYTE *)"abc", 3, FALSE), "CryptMsgUpdate(abc, FALSE)");
                    BYTE mid[64];
                    DWORD mid_len = sizeof(mid);
                    CHECK(CryptMsgGetParam(msg, CMSG_COMPUTED_HASH_PARAM, 0, mid, &mid_len) &&
                          mid_len == 32 && memcmp(mid, sha256_abc, 32) == 0,
                          "mid-stream CMSG_COMPUTED_HASH_PARAM len=%lu", (unsigned long)mid_len);

                    /* Continue with "def" final and verify hash was NOT prematurely finalized */
                    CHECK(CryptMsgUpdate(msg, (const BYTE *)"def", 3, TRUE), "CryptMsgUpdate(def, TRUE)");
                    BYTE fin[64];
                    DWORD fin_len = sizeof(fin);
                    CHECK(CryptMsgGetParam(msg, CMSG_COMPUTED_HASH_PARAM, 0, fin, &fin_len) &&
                          fin_len == 32 && memcmp(fin, sha256_abcdef, 32) == 0,
                          "final CMSG_COMPUTED_HASH_PARAM len=%lu", (unsigned long)fin_len);

                    CryptMsgClose(msg);
                }
                CertFreeCertificateContext(cert);
            }
            CryptDestroyKey(key);
        }
        CryptReleaseContext(prov, 0);
    }
}

int main(void)
{
    test_h10s9_crypt32_caps();
    test_h10s11_msisip_and_cmsg();
    test_h10s7_cryptxml();
    if (g_fails == 0) {
        printf("TEST_H10_W3H_CRYPT_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H10_W3H_CRYPT_1440 FAILED (%d)\n", g_fails);
    return 1;
}
