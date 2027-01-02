/* Regression test for Hunt 85 Wave 0 (Crypto P2/P3):
 *   - H84-AV-11 carryover: src/crypt_asn1.cpp fault-safe peek/poke in
 *     CryptGetDefaultOIDDllList, CryptGetOIDFunctionAddress,
 *     CryptGetDefaultOIDFunctionAddress, CertNameToStrA/W, CertRDNValueToStrW,
 *     CryptFormatObject, and CryptRegisterOIDInfo (RO/NOACCESS/boundary probes).
 *   - H84-PRF-09 carryover: src/crypto_*.inc SysvScoped{,Rd,Wr}Lock across
 *     CAPI RSA/provider locks, BCrypt object/property/asym/config-notify locks,
 *     NCrypt/DPAPI-NG locks, and Ssl provider refcount/handle locks (single & MT).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define X509_ASN_ENCODING_ 0x00000001u
#define E_INVALIDARG_      0x80070057u

typedef struct {
    DWORD cbData;
    BYTE *pbData;
} BLOB_;

typedef struct {
    const char *pszOID;
    void *pvFuncAddr;
} OID_FUNC_ENTRY_;

static BOOL WINAPI dummy_oid_fn(void) { return TRUE; }

static void test_crypt_asn1_fault_safety(void)
{
    HMODULE hc = LoadLibraryA("crypt32.dll");
    CHECK(hc != NULL, "LoadLibrary(crypt32.dll)");
    if (!hc) return;

    typedef void *(WINAPI *fn_InitSet)(const char *, DWORD);
    typedef BOOL (WINAPI *fn_InstallAddr)(HMODULE, DWORD, const char *, DWORD, const OID_FUNC_ENTRY_ *, DWORD);
    typedef BOOL (WINAPI *fn_GetAddr)(void *, DWORD, const char *, DWORD, void **, void **);
    typedef BOOL (WINAPI *fn_FreeAddr)(void *, DWORD);
    typedef BOOL (WINAPI *fn_GetDefList)(void *, DWORD, WCHAR *, DWORD *);
    typedef BOOL (WINAPI *fn_GetDefAddr)(void *, DWORD, const WCHAR *, DWORD, void **, void **);
    typedef BOOL (WINAPI *fn_RegDef)(DWORD, const char *, DWORD, const WCHAR *);
    typedef BOOL (WINAPI *fn_UnregDef)(DWORD, const char *, const WCHAR *);
    typedef DWORD (WINAPI *fn_NameToStrW)(DWORD, const BLOB_ *, DWORD, WCHAR *, DWORD);
    typedef DWORD (WINAPI *fn_NameToStrA)(DWORD, const BLOB_ *, DWORD, char *, DWORD);
    typedef DWORD (WINAPI *fn_RdnToStrW)(DWORD, const BLOB_ *, WCHAR *, DWORD);
    typedef BOOL (WINAPI *fn_StrToNameW)(DWORD, const WCHAR *, DWORD, void *, BYTE *, DWORD *, const WCHAR **);
    typedef BOOL (WINAPI *fn_FormatObj)(DWORD, DWORD, DWORD, void *, const char *, const BYTE *, DWORD, void *, DWORD *);
    typedef BOOL (WINAPI *fn_RegOidInfo)(const void *, DWORD);

    fn_InitSet pInitSet = (fn_InitSet)(void *)GetProcAddress(hc, "CryptInitOIDFunctionSet");
    fn_InstallAddr pInstallAddr = (fn_InstallAddr)(void *)GetProcAddress(hc, "CryptInstallOIDFunctionAddress");
    fn_GetAddr pGetAddr = (fn_GetAddr)(void *)GetProcAddress(hc, "CryptGetOIDFunctionAddress");
    fn_FreeAddr pFreeAddr = (fn_FreeAddr)(void *)GetProcAddress(hc, "CryptFreeOIDFunctionAddress");
    fn_GetDefList pGetDefList = (fn_GetDefList)(void *)GetProcAddress(hc, "CryptGetDefaultOIDDllList");
    fn_GetDefAddr pGetDefAddr = (fn_GetDefAddr)(void *)GetProcAddress(hc, "CryptGetDefaultOIDFunctionAddress");
    fn_RegDef pRegDef = (fn_RegDef)(void *)GetProcAddress(hc, "CryptRegisterDefaultOIDFunction");
    fn_UnregDef pUnregDef = (fn_UnregDef)(void *)GetProcAddress(hc, "CryptUnregisterDefaultOIDFunction");
    fn_NameToStrW pNameToStrW = (fn_NameToStrW)(void *)GetProcAddress(hc, "CertNameToStrW");
    fn_NameToStrA pNameToStrA = (fn_NameToStrA)(void *)GetProcAddress(hc, "CertNameToStrA");
    fn_RdnToStrW pRdnToStrW = (fn_RdnToStrW)(void *)GetProcAddress(hc, "CertRDNValueToStrW");
    fn_StrToNameW pStrToNameW = (fn_StrToNameW)(void *)GetProcAddress(hc, "CertStrToNameW");
    fn_FormatObj pFormatObj = (fn_FormatObj)(void *)GetProcAddress(hc, "CryptFormatObject");
    fn_RegOidInfo pRegOidInfo = (fn_RegOidInfo)(void *)GetProcAddress(hc, "CryptRegisterOIDInfo");

    CHECK(pInitSet && pInstallAddr && pGetAddr && pFreeAddr && pGetDefList && pGetDefAddr &&
          pRegDef && pUnregDef && pNameToStrW && pNameToStrA && pRdnToStrW && pStrToNameW &&
          pFormatObj && pRegOidInfo, "crypt32 exports");
    if (!pInitSet || !pGetDefList) { FreeLibrary(hc); return; }

    /* Allocate 2 adjacent pages: page 0 = RW, page 1 = RO or NOACCESS */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 8192");
    if (!pages) { FreeLibrary(hc); return; }
    DWORD old_prot = 0;
    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *na_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page && na_page, "VirtualAlloc ro/na");
    if (!ro_page || !na_page) { FreeLibrary(hc); return; }
    *(DWORD *)ro_page = 4096;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &old_prot), "VirtualProtect split RO");

    /* 1. CryptGetDefaultOIDDllList normal + RO/NOACCESS/split-page out-params */
    const char *set_name = "TitaniaH85DefOidSet";
    const WCHAR *dll_name = L"h85_dummy_oid_dll.dll";
    void *hset = pInitSet(set_name, 0);
    CHECK(hset != NULL, "CryptInitOIDFunctionSet");
    if (hset) {
        (void)pUnregDef(X509_ASN_ENCODING_, set_name, dll_name);
        CHECK(pRegDef(X509_ASN_ENCODING_, set_name, 0, dll_name), "CryptRegisterDefaultOIDFunction");

        /* Size query */
        DWORD need = 0;
        CHECK(pGetDefList(hset, X509_ASN_ENCODING_, NULL, &need), "GetDefList size query");
        CHECK(need >= (DWORD)(wcslen(dll_name) + 2), "GetDefList need=%lu", (unsigned long)need);

        /* ERROR_MORE_DATA when too small */
        WCHAR small_buf[2] = {0};
        DWORD small_len = 2;
        SetLastError(0);
        CHECK(!pGetDefList(hset, X509_ASN_ENCODING_, small_buf, &small_len), "GetDefList small fails");
        CHECK(GetLastError() == ERROR_MORE_DATA, "GetDefList small err=%lu", (unsigned long)GetLastError());
        CHECK(small_len == need, "GetDefList small updates len");

        /* Normal retrieval */
        WCHAR full_buf[128];
        DWORD full_len = 128;
        memset(full_buf, 0xCC, sizeof full_buf);
        CHECK(pGetDefList(hset, X509_ASN_ENCODING_, full_buf, &full_len), "GetDefList full");
        CHECK(full_len == need, "GetDefList full len=%lu vs %lu", (unsigned long)full_len, (unsigned long)need);
        CHECK(wcscmp(full_buf, dll_name) == 0, "GetDefList content matches");
        CHECK(full_buf[wcslen(dll_name) + 1] == 0, "GetDefList double-NUL");

        /* RO len pointer (list == NULL and list != NULL) */
        SetLastError(0);
        CHECK(!pGetDefList(hset, X509_ASN_ENCODING_, NULL, (DWORD *)ro_page), "GetDefList RO len NULL list");
        CHECK(GetLastError() == E_INVALIDARG_, "GetDefList RO len err=%#lx", (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(!pGetDefList(hset, X509_ASN_ENCODING_, full_buf, (DWORD *)ro_page), "GetDefList RO len valid list");
        CHECK(GetLastError() == E_INVALIDARG_, "GetDefList RO len2 err=%#lx", (unsigned long)GetLastError());

        /* NOACCESS len pointer */
        SetLastError(0);
        CHECK(!pGetDefList(hset, X509_ASN_ENCODING_, NULL, (DWORD *)na_page), "GetDefList NA len");
        CHECK(GetLastError() == E_INVALIDARG_, "GetDefList NA len err=%#lx", (unsigned long)GetLastError());

        /* RO list buffer */
        DWORD len_ok = 128;
        SetLastError(0);
        CHECK(!pGetDefList(hset, X509_ASN_ENCODING_, (WCHAR *)ro_page, &len_ok), "GetDefList RO list");
        CHECK(GetLastError() == E_INVALIDARG_, "GetDefList RO list err=%#lx", (unsigned long)GetLastError());

        /* NOACCESS list buffer */
        len_ok = 128;
        SetLastError(0);
        CHECK(!pGetDefList(hset, X509_ASN_ENCODING_, (WCHAR *)na_page, &len_ok), "GetDefList NA list");
        CHECK(GetLastError() == E_INVALIDARG_, "GetDefList NA list err=%#lx", (unsigned long)GetLastError());

        /* Split RW -> RO boundary list buffer */
        WCHAR *split_list = (WCHAR *)(pages + 4096 - 8);
        len_ok = 128;
        SetLastError(0);
        CHECK(!pGetDefList(hset, X509_ASN_ENCODING_, split_list, &len_ok), "GetDefList split RW->RO list");
        CHECK(GetLastError() == E_INVALIDARG_, "GetDefList split err=%#lx", (unsigned long)GetLastError());

        CHECK(pUnregDef(X509_ASN_ENCODING_, set_name, dll_name), "CryptUnregisterDefaultOIDFunction");
    }

    /* 2. Sibling: CryptGetOIDFunctionAddress RO/NOACCESS out-params */
    if (hset) {
        OID_FUNC_ENTRY_ ent = { "1.2.840.113549.99.85", (void *)dummy_oid_fn };
        CHECK(pInstallAddr(NULL, X509_ASN_ENCODING_, set_name, 1, &ent, 0), "CryptInstallOIDFunctionAddress");
        void *fn = NULL, *hfa = NULL;
        CHECK(pGetAddr(hset, X509_ASN_ENCODING_, "1.2.840.113549.99.85", 0, &fn, &hfa), "CryptGetOIDFunctionAddress ok");
        CHECK(fn == (void *)dummy_oid_fn && hfa != NULL, "CryptGetOIDFunctionAddress values");
        if (hfa) CHECK(pFreeAddr(hfa, 0), "CryptFreeOIDFunctionAddress");

        CHECK(!pGetAddr(hset, X509_ASN_ENCODING_, "1.2.840.113549.99.85", 0, (void **)ro_page, &hfa), "GetAddr RO fn");
        CHECK(!pGetAddr(hset, X509_ASN_ENCODING_, "1.2.840.113549.99.85", 0, &fn, (void **)ro_page), "GetAddr RO hfunc");
        CHECK(!pGetAddr(hset, X509_ASN_ENCODING_, "1.2.840.113549.99.85", 0, (void **)na_page, &hfa), "GetAddr NA fn");
        CHECK(!pGetAddr(hset, X509_ASN_ENCODING_, "1.2.840.113549.99.85", 0, &fn, (void **)na_page), "GetAddr NA hfunc");

        /* Sibling: CryptGetDefaultOIDFunctionAddress RO/NOACCESS out-params */
        CHECK(!pGetDefAddr(hset, X509_ASN_ENCODING_, NULL, 0, (void **)ro_page, &hfa), "GetDefAddr RO fn");
        CHECK(!pGetDefAddr(hset, X509_ASN_ENCODING_, NULL, 0, &fn, (void **)ro_page), "GetDefAddr RO hfunc");
        CHECK(!pGetDefAddr(hset, X509_ASN_ENCODING_, NULL, 0, (void **)na_page, &hfa), "GetDefAddr NA fn");
        CHECK(!pGetDefAddr(hset, X509_ASN_ENCODING_, NULL, 0, &fn, (void **)na_page), "GetDefAddr NA hfunc");
    }

    /* 3. Siblings: CertNameToStrW/A, CertRDNValueToStrW, CryptFormatObject, CryptRegisterOIDInfo */
    BYTE der_name[256];
    DWORD der_len = sizeof der_name;
    if (pStrToNameW(X509_ASN_ENCODING_, L"CN=TitaniaH85", 3 /* CERT_X500_NAME_STR */, NULL, der_name, &der_len, NULL)) {
        BLOB_ nb = { der_len, der_name };
        WCHAR wout[64];
        char aout[64];
        CHECK(pNameToStrW(X509_ASN_ENCODING_, &nb, 3, wout, 64) > 1, "CertNameToStrW ok");
        CHECK(pNameToStrA(X509_ASN_ENCODING_, &nb, 3, aout, 64) > 1, "CertNameToStrA ok");
        CHECK(pNameToStrW(X509_ASN_ENCODING_, &nb, 3, (WCHAR *)ro_page, 64) == 0, "CertNameToStrW RO");
        CHECK(pNameToStrW(X509_ASN_ENCODING_, &nb, 3, (WCHAR *)na_page, 64) == 0, "CertNameToStrW NA");
        CHECK(pNameToStrA(X509_ASN_ENCODING_, &nb, 3, (char *)ro_page, 64) == 0, "CertNameToStrA RO");
        CHECK(pNameToStrA(X509_ASN_ENCODING_, &nb, 3, (char *)na_page, 64) == 0, "CertNameToStrA NA");
        CHECK(pNameToStrA(X509_ASN_ENCODING_, &nb, 3, (char *)ro_page, 2) == 0, "CertNameToStrA small RO");
    }
    {
        static const char rdn_val[] = "TitaniaRDN";
        BLOB_ vb = { (DWORD)(sizeof(rdn_val) - 1), (BYTE *)rdn_val };
        CHECK(pRdnToStrW(3 /* CERT_RDN_PRINTABLE_STRING */, &vb, (WCHAR *)ro_page, 2) == 0, "CertRDNValueToStrW small RO");
        CHECK(pRdnToStrW(3, &vb, (WCHAR *)na_page, 32) == 0, "CertRDNValueToStrW NA");
    }
    {
        static const BYTE raw[4] = { 0xde, 0xad, 0xbe, 0xef };
        DWORD flen = 0;
        CHECK(pFormatObj(X509_ASN_ENCODING_, 0, 0, NULL, "1.2.3.4.5.85", raw, sizeof raw, NULL, &flen), "CryptFormatObject size");
        CHECK(flen >= sizeof(WCHAR) * 12, "CryptFormatObject flen=%lu", (unsigned long)flen);
        WCHAR fbuf[128];
        DWORD fcap = sizeof fbuf;
        CHECK(pFormatObj(X509_ASN_ENCODING_, 0, 0, NULL, "1.2.3.4.5.85", raw, sizeof raw, fbuf, &fcap), "CryptFormatObject ok");
        CHECK(wcscmp(fbuf, L"de ad be ef") == 0, "CryptFormatObject hex");
        CHECK(!pFormatObj(X509_ASN_ENCODING_, 0, 0, NULL, "1.2.3.4.5.85", raw, sizeof raw, NULL, (DWORD *)ro_page), "CryptFormatObject RO len");
        fcap = sizeof fbuf;
        CHECK(!pFormatObj(X509_ASN_ENCODING_, 0, 0, NULL, "1.2.3.4.5.85", raw, sizeof raw, ro_page, &fcap), "CryptFormatObject RO out");
        fcap = sizeof fbuf;
        CHECK(!pFormatObj(X509_ASN_ENCODING_, 0, 0, NULL, "1.2.3.4.5.85", raw, sizeof raw, na_page, &fcap), "CryptFormatObject NA out");
        /* Structured X509_BASIC_CONSTRAINTS2 (id=15) snapshot path: valid DER + NOACCESS input */
        static const BYTE bc2_der[] = { 0x30, 0x03, 0x01, 0x01, 0xff };
        fcap = sizeof fbuf;
        CHECK(pFormatObj(X509_ASN_ENCODING_, 0, 0, NULL, (const char *)(uintptr_t)15, bc2_der, sizeof bc2_der, fbuf, &fcap), "CryptFormatObject BC2 ok");
        CHECK(wcsstr(fbuf, L"Subject Type=CA") != NULL, "CryptFormatObject BC2 text");
        fcap = sizeof fbuf;
        CHECK(!pFormatObj(X509_ASN_ENCODING_, 0, 0, NULL, (const char *)(uintptr_t)15, na_page, 5, fbuf, &fcap), "CryptFormatObject BC2 NA");
        /* probe_guest_blob snapshot: NOACCESS pbData */
        BLOB_ bad_blob = { 8, na_page };
        CHECK(pRdnToStrW(3, &bad_blob, fbuf, 32) == 0 && GetLastError() == 0xC0000005u, "CertRDNValueToStrW bad pbData");
        /* CryptRegisterOIDInfo: NOACCESS info + NOACCESS ExtraInfo.pbData */
        CHECK(!pRegOidInfo(na_page, 0), "CryptRegisterOIDInfo NA");
        typedef struct {
            DWORD cbSize;
            const char *pszOID;
            const WCHAR *pwszName;
            DWORD dwGroupId;
            DWORD Algid;
            BLOB_ ExtraInfo;
            const WCHAR *pwszCNGAlgid;
            const WCHAR *pwszCNGExtraAlgid;
        } OID_INFO_T;
        OID_INFO_T oi;
        memset(&oi, 0, sizeof oi);
        oi.cbSize = sizeof oi;
        oi.pszOID = "1.2.840.113549.99.85.1";
        oi.pwszName = L"H85BadExtra";
        oi.dwGroupId = 1;
        oi.ExtraInfo.cbData = 16;
        oi.ExtraInfo.pbData = na_page;
        CHECK(!pRegOidInfo(&oi, 0) && GetLastError() == E_INVALIDARG_, "CryptRegisterOIDInfo NA ExtraInfo");
    }

    VirtualFree(na_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(pages, 0, MEM_RELEASE);
    FreeLibrary(hc);
}

/* ---- 2. H84-PRF-09 carryover: CAPI, BCrypt, NCrypt, DPAPI-NG, Ssl locks ---- */
typedef LONG NTSTATUS_;

typedef struct {
    HMODULE adv, bc, nc;
    int tid;
} worker_ctx;

static DWORD WINAPI crypto_lock_worker(LPVOID arg)
{
    worker_ctx *w = (worker_ctx *)arg;
    /* CAPI provider + key + hash + sign/verify */
    typedef BOOL (WINAPI *fn_Acq)(ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
    typedef BOOL (WINAPI *fn_Rel)(ULONG_PTR, DWORD);
    typedef BOOL (WINAPI *fn_GenKey)(ULONG_PTR, DWORD, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *fn_GetUserKey)(ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *fn_DestroyKey)(ULONG_PTR);
    typedef BOOL (WINAPI *fn_CreateHash)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *fn_HashData)(ULONG_PTR, const BYTE *, DWORD, DWORD);
    typedef BOOL (WINAPI *fn_SignHashW)(ULONG_PTR, DWORD, const WCHAR *, DWORD, BYTE *, DWORD *);
    typedef BOOL (WINAPI *fn_DestroyHash)(ULONG_PTR);

    fn_Acq pAcq = (fn_Acq)(void *)GetProcAddress(w->adv, "CryptAcquireContextW");
    fn_Rel pRel = (fn_Rel)(void *)GetProcAddress(w->adv, "CryptReleaseContext");
    fn_GenKey pGenKey = (fn_GenKey)(void *)GetProcAddress(w->adv, "CryptGenKey");
    fn_GetUserKey pGetUserKey = (fn_GetUserKey)(void *)GetProcAddress(w->adv, "CryptGetUserKey");
    fn_DestroyKey pDestroyKey = (fn_DestroyKey)(void *)GetProcAddress(w->adv, "CryptDestroyKey");
    fn_CreateHash pCreateHash = (fn_CreateHash)(void *)GetProcAddress(w->adv, "CryptCreateHash");
    fn_HashData pHashData = (fn_HashData)(void *)GetProcAddress(w->adv, "CryptHashData");
    fn_SignHashW pSignHashW = (fn_SignHashW)(void *)GetProcAddress(w->adv, "CryptSignHashW");
    fn_DestroyHash pDestroyHash = (fn_DestroyHash)(void *)GetProcAddress(w->adv, "CryptDestroyHash");

    if (pAcq && pRel && pGenKey && pGetUserKey && pDestroyKey && pCreateHash && pHashData && pSignHashW && pDestroyHash) {
        ULONG_PTR prov = 0;
        if (pAcq(&prov, NULL, NULL, 24 /* PROV_RSA_AES */, 0xF0000000u /* CRYPT_VERIFYCONTEXT */)) {
            ULONG_PTR key = 0, ukey = 0, h = 0;
            /* 1024-bit RSA key for fast concurrent test */
            if (pGenKey(prov, 2 /* AT_SIGNATURE */, (1024u << 16) | 1u, &key)) {
                if (pGetUserKey(prov, 2, &ukey)) pDestroyKey(ukey);
                if (pCreateHash(prov, 0x800cu /* CALG_SHA_256 */, 0, 0, &h)) {
                    const BYTE msg[] = "h85-capi-lock-test";
                    pHashData(h, msg, sizeof msg - 1, 0);
                    DWORD slen = 0;
                    pSignHashW(h, 2, NULL, 0, NULL, &slen);
                    if (slen > 0 && slen <= 512) {
                        BYTE sig[512];
                        pSignHashW(h, 2, NULL, 0, sig, &slen);
                    }
                    pDestroyHash(h);
                }
                pDestroyKey(key);
            }
            pRel(prov, 0);
        } else {
            InterlockedIncrement((LONG *)&g_fail);
        }
    }

    /* BCrypt open/hash/sym-encrypt/asym-finalize/properties/close */
    typedef NTSTATUS_ (WINAPI *fn_BOpen)(void **, const WCHAR *, const WCHAR *, ULONG);
    typedef NTSTATUS_ (WINAPI *fn_BClose)(void *, ULONG);
    typedef NTSTATUS_ (WINAPI *fn_BCreateHash)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *fn_BHashData)(void *, BYTE *, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *fn_BFinishHash)(void *, BYTE *, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *fn_BDestroyHash)(void *);
    typedef NTSTATUS_ (WINAPI *fn_BGenSym)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *fn_BEnc)(void *, BYTE *, ULONG, void *, BYTE *, ULONG, BYTE *, ULONG, ULONG *, ULONG);
    typedef NTSTATUS_ (WINAPI *fn_BDestroyKey)(void *);
    typedef NTSTATUS_ (WINAPI *fn_BGenPair)(void *, void **, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *fn_BFinPair)(void *, ULONG);
    typedef NTSTATUS_ (WINAPI *fn_BGetProp)(void *, const WCHAR *, BYTE *, ULONG, ULONG *, ULONG);

    fn_BOpen pBOpen = (fn_BOpen)(void *)GetProcAddress(w->bc, "BCryptOpenAlgorithmProvider");
    fn_BClose pBClose = (fn_BClose)(void *)GetProcAddress(w->bc, "BCryptCloseAlgorithmProvider");
    fn_BCreateHash pBCreateHash = (fn_BCreateHash)(void *)GetProcAddress(w->bc, "BCryptCreateHash");
    fn_BHashData pBHashData = (fn_BHashData)(void *)GetProcAddress(w->bc, "BCryptHashData");
    fn_BFinishHash pBFinishHash = (fn_BFinishHash)(void *)GetProcAddress(w->bc, "BCryptFinishHash");
    fn_BDestroyHash pBDestroyHash = (fn_BDestroyHash)(void *)GetProcAddress(w->bc, "BCryptDestroyHash");
    fn_BGenSym pBGenSym = (fn_BGenSym)(void *)GetProcAddress(w->bc, "BCryptGenerateSymmetricKey");
    fn_BEnc pBEnc = (fn_BEnc)(void *)GetProcAddress(w->bc, "BCryptEncrypt");
    fn_BDestroyKey pBDestroyKey = (fn_BDestroyKey)(void *)GetProcAddress(w->bc, "BCryptDestroyKey");
    fn_BGenPair pBGenPair = (fn_BGenPair)(void *)GetProcAddress(w->bc, "BCryptGenerateKeyPair");
    fn_BFinPair pBFinPair = (fn_BFinPair)(void *)GetProcAddress(w->bc, "BCryptFinalizeKeyPair");
    fn_BGetProp pBGetProp = (fn_BGetProp)(void *)GetProcAddress(w->bc, "BCryptGetProperty");

    if (pBOpen && pBClose && pBCreateHash && pBHashData && pBFinishHash && pBDestroyHash) {
        for (int i = 0; i < 8; i++) {
            void *alg = NULL, *hh = NULL;
            if (pBOpen(&alg, L"SHA256", NULL, 0) == 0 && alg) {
                if (pBCreateHash(alg, &hh, NULL, 0, NULL, 0, 0) == 0 && hh) {
                    BYTE data[16] = { (BYTE)w->tid, (BYTE)i };
                    BYTE dig[32];
                    pBHashData(hh, data, sizeof data, 0);
                    pBFinishHash(hh, dig, sizeof dig, 0);
                    pBDestroyHash(hh);
                }
                pBClose(alg, 0);
            }
        }
    }
    if (pBOpen && pBClose && pBGenSym && pBEnc && pBDestroyKey) {
        void *alg = NULL, *key = NULL;
        if (pBOpen(&alg, L"AES", NULL, 0) == 0 && alg) {
            BYTE secret[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
            if (pBGenSym(alg, &key, NULL, 0, secret, sizeof secret, 0) == 0 && key) {
                BYTE pt[16] = {0}, ct[32] = {0};
                ULONG outn = 0;
                pBEnc(key, pt, sizeof pt, NULL, NULL, 0, ct, sizeof ct, &outn, 0);
                pBDestroyKey(key);
            }
            pBClose(alg, 0);
        }
    }
    if (pBOpen && pBClose && pBGenPair && pBFinPair && pBGetProp && pBDestroyKey) {
        void *alg = NULL, *kp = NULL;
        if (pBOpen(&alg, L"ECDSA_P256", NULL, 0) == 0 && alg) {
            if (pBGenPair(alg, &kp, 256, 0) == 0 && kp) {
                if (pBFinPair(kp, 0) == 0) {
                    ULONG bits = 0, cb = 0;
                    pBGetProp(kp, L"KeyLength", (BYTE *)&bits, sizeof bits, &cb, 0);
                }
                pBDestroyKey(kp);
            }
            pBClose(alg, 0);
        }
    }

    /* NCrypt + Ssl provider locks */
    typedef LONG (WINAPI *fn_NOp)(ULONG_PTR *, const WCHAR *, DWORD);
    typedef LONG (WINAPI *fn_NFree)(ULONG_PTR);
    typedef LONG (WINAPI *fn_NCreate)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
    typedef LONG (WINAPI *fn_NFin)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *fn_NGet)(ULONG_PTR, const WCHAR *, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *fn_NDel)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *fn_SslOpen)(ULONG_PTR *, const WCHAR *, DWORD);
    typedef LONG (WINAPI *fn_SslInc)(ULONG_PTR);
    typedef LONG (WINAPI *fn_SslDec)(ULONG_PTR);
    typedef LONG (WINAPI *fn_SslFree)(ULONG_PTR, DWORD);

    fn_NOp pNOp = (fn_NOp)(void *)GetProcAddress(w->nc, "NCryptOpenStorageProvider");
    fn_NFree pNFree = (fn_NFree)(void *)GetProcAddress(w->nc, "NCryptFreeObject");
    fn_NCreate pNCreate = (fn_NCreate)(void *)GetProcAddress(w->nc, "NCryptCreatePersistedKey");
    fn_NFin pNFin = (fn_NFin)(void *)GetProcAddress(w->nc, "NCryptFinalizeKey");
    fn_NGet pNGet = (fn_NGet)(void *)GetProcAddress(w->nc, "NCryptGetProperty");
    fn_NDel pNDel = (fn_NDel)(void *)GetProcAddress(w->nc, "NCryptDeleteKey");
    fn_SslOpen pSslOpen = (fn_SslOpen)(void *)GetProcAddress(w->nc, "SslOpenProvider");
    fn_SslInc pSslInc = (fn_SslInc)(void *)GetProcAddress(w->nc, "SslIncrementProviderReferenceCount");
    fn_SslDec pSslDec = (fn_SslDec)(void *)GetProcAddress(w->nc, "SslDecrementProviderReferenceCount");
    fn_SslFree pSslFree = (fn_SslFree)(void *)GetProcAddress(w->nc, "SslFreeObject");

    if (pNOp && pNFree && pNCreate && pNFin && pNGet && pNDel) {
        ULONG_PTR prov = 0, key = 0;
        if (pNOp(&prov, NULL, 0) == 0 && prov) {
            if (pNCreate(prov, &key, L"ECDSA_P256", NULL, 0, 0) == 0 && key) {
                pNFin(key, 0);
                DWORD len = 0, cb = 0;
                pNGet(key, L"Length", (BYTE *)&len, sizeof len, &cb, 0);
                pNDel(key, 0);
            }
            pNFree(prov);
        }
    }
    if (pSslOpen && pSslInc && pSslDec && pSslFree) {
        ULONG_PTR sp = 0;
        if (pSslOpen(&sp, NULL, 0) == 0 && sp) {
            pSslInc(sp);
            pSslDec(sp);
            pSslFree(sp, 0);
        }
    }
    return 0;
}

static void test_crypto_sysv_locks(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    CHECK(adv && bc && nc, "LoadLibrary advapi32/bcrypt/ncrypt");
    if (!adv || !bc || !nc) return;

    /* BCrypt config change notify + provider enum + DPAPI-NG descriptor */
    typedef NTSTATUS_ (WINAPI *fn_RegNot)(HANDLE *);
    typedef NTSTATUS_ (WINAPI *fn_UnregNot)(HANDLE);
    typedef NTSTATUS_ (WINAPI *fn_EnumProv)(ULONG *, void **);
    typedef void (WINAPI *fn_BFree)(void *);
    typedef LONG (WINAPI *fn_CreateDesc)(const WCHAR *, DWORD, void **);
    typedef LONG (WINAPI *fn_CloseDesc)(void *);

    fn_RegNot pRegNot = (fn_RegNot)(void *)GetProcAddress(bc, "BCryptRegisterConfigChangeNotify");
    fn_UnregNot pUnregNot = (fn_UnregNot)(void *)GetProcAddress(bc, "BCryptUnregisterConfigChangeNotify");
    fn_EnumProv pEnumProv = (fn_EnumProv)(void *)GetProcAddress(bc, "BCryptEnumRegisteredProviders");
    fn_BFree pBFree = (fn_BFree)(void *)GetProcAddress(bc, "BCryptFreeBuffer");
    fn_CreateDesc pCreateDesc = (fn_CreateDesc)(void *)GetProcAddress(nc, "NCryptCreateProtectionDescriptor");
    fn_CloseDesc pCloseDesc = (fn_CloseDesc)(void *)GetProcAddress(nc, "NCryptCloseProtectionDescriptor");

    if (pRegNot && pUnregNot) {
        HANDLE ev = NULL;
        CHECK(pRegNot(&ev) == 0 && ev != NULL, "BCryptRegisterConfigChangeNotify");
        if (ev) CHECK(pUnregNot(ev) == 0, "BCryptUnregisterConfigChangeNotify");
        CHECK(pUnregNot(NULL) != 0, "BCryptUnregisterConfigChangeNotify(NULL)");
    }
    if (pEnumProv && pBFree) {
        ULONG cb = 0;
        void *buf = NULL;
        CHECK(pEnumProv(&cb, &buf) == 0 && buf != NULL, "BCryptEnumRegisteredProviders");
        if (buf) pBFree(buf);
    }
    if (pCreateDesc && pCloseDesc) {
        void *desc = NULL;
        CHECK(pCreateDesc(L"LOCAL=user", 0, &desc) == 0 && desc != NULL, "NCryptCreateProtectionDescriptor");
        if (desc) CHECK(pCloseDesc(desc) == 0, "NCryptCloseProtectionDescriptor");
    }

    /* Multi-threaded CAPI/BCrypt/NCrypt/Ssl lock stress */
    worker_ctx ctx[4];
    HANDLE th[4] = {0};
    for (int i = 0; i < 4; i++) {
        ctx[i].adv = adv;
        ctx[i].bc = bc;
        ctx[i].nc = nc;
        ctx[i].tid = i;
        th[i] = CreateThread(NULL, 0, crypto_lock_worker, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "Wait worker %d", i);
            CloseHandle(th[i]);
        }
    }

    FreeLibrary(nc);
    FreeLibrary(bc);
    FreeLibrary(adv);
}

int main(void)
{
    test_crypt_asn1_fault_safety();
    test_crypto_sysv_locks();
    if (g_fail) {
        fprintf(stderr, "TEST_H85_P3_CRYPTO_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H85_P3_CRYPTO_1440 OK\n");
    return 0;
}
