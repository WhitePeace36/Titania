/*
 * Regression tests for Hunt-14 crypto/cert OOM, callback NX, TOCTOU, and probe fixes:
 *   - LT-C2-03 + siblings: tt_code_callable on guest callbacks in crypt32, crypt32_ext,
 *     crypt_chain, crypt_message, cryptnet, wintrust_cat, crypt_sip, crypto_ncrypt.inc
 *   - LT-C1-05..08 + siblings: guest-struct snapshots & probing in crypt_sip, cryptnet,
 *     crypt_msg, msasn1, crypt32 (CertOpenStore BLOB, oversized property), crypt32_ext
 *     (CertEnumSubjectInSortedCTL), wintrust_cat (SoftpubCheckCert), crypto (CryptSetHashParam)
 *   - SIB-OOM-6 / SIB-OOM-8: new (std::nothrow) + pooled<T> nothrow allocators across
 *     BCrypt, NCrypt, Ssl, CAPI, CertStore, CertChain, CryptMsg, CryptOID
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <mssip.h>
#include <bcrypt.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ---- Cross-arch SEH helper ---- */
struct seh_ctx {
    DWORD code;
};

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.ctx = ctx;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *g_rw_cb = NULL;
static void *g_noaccess = NULL;

/* Minimal valid self-signed DER X.509 v3 certificate (generated standard test cert) */
static PCCERT_CONTEXT make_test_cert(void)
{
    BYTE name_blob[128];
    DWORD name_cb = sizeof(name_blob);
    if (!CertStrToNameA(X509_ASN_ENCODING, "CN=TitaniaH14Test", CERT_X500_NAME_STR,
                        NULL, name_blob, &name_cb, NULL))
        return NULL;
    CERT_NAME_BLOB subj = { name_cb, name_blob };
    return CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
}

/* ---- Valid callbacks for positive checks ---- */
static volatile LONG g_valid_cb_hits = 0;
static BOOL WINAPI valid_enum_sys_cb(const void *pv, DWORD fl, PCERT_SYSTEM_STORE_INFO info, void *res, void *arg)
{
    (void)pv; (void)fl; (void)info; (void)res; (void)arg;
    InterlockedIncrement(&g_valid_cb_hits);
    return FALSE;
}
static BOOL WINAPI valid_enum_loc_cb(LPCWSTR name, DWORD fl, void *res, void *arg)
{
    (void)name; (void)fl; (void)res; (void)arg;
    InterlockedIncrement(&g_valid_cb_hits);
    return FALSE;
}
static BOOL WINAPI valid_chain_find_cb(PCCERT_CONTEXT c, void *arg)
{
    (void)c; (void)arg;
    InterlockedIncrement(&g_valid_cb_hits);
    return TRUE;
}
static BOOL WINAPI valid_cancel_cb(DWORD fl, void *arg)
{
    (void)fl; (void)arg;
    return FALSE;
}

/* ---- SEH wrappers for NX callback tests ---- */
struct cb_res {
    BOOL ok;
    DWORD err;
    LONG status;
    const void *ptr;
};

static void call_enum_sys(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    SetLastError(0);
    r->ok = CertEnumSystemStore(CERT_SYSTEM_STORE_CURRENT_USER, NULL, NULL,
                                (PFN_CERT_ENUM_SYSTEM_STORE)g_rw_cb);
    r->err = GetLastError();
}

static void call_enum_phys(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    SetLastError(0);
    r->ok = CertEnumPhysicalStore(L"MY", CERT_SYSTEM_STORE_CURRENT_USER, NULL,
                                  (PFN_CERT_ENUM_PHYSICAL_STORE)g_rw_cb);
    r->err = GetLastError();
}

static void call_enum_loc(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    SetLastError(0);
    r->ok = CertEnumSystemStoreLocation(0, NULL, (PFN_CERT_ENUM_SYSTEM_STORE_LOCATION)g_rw_cb);
    r->err = GetLastError();
}

static void call_enum_kid(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    SetLastError(0);
    r->ok = CryptEnumKeyIdentifierProperties(NULL, 0, 0, NULL, NULL, NULL,
                                             (PFN_CRYPT_ENUM_KEYID_PROP)g_rw_cb);
    r->err = GetLastError();
}

typedef BOOL (WINAPI *pfn_CryptEnumOIDFunction_t)(DWORD, LPCSTR, LPCSTR, DWORD, void *, void *);
static pfn_CryptEnumOIDFunction_t fn_CryptEnumOIDFunction;
static void call_enum_oid_fn(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    SetLastError(0);
    r->ok = fn_CryptEnumOIDFunction(0, NULL, NULL, 0, NULL, g_rw_cb);
    r->err = GetLastError();
}

typedef struct {
    DWORD dwFlags;
    void *pfnHash;
    void (WINAPI *pfnOnRemoval)(void *, void *);
    DWORD cBuckets;
    DWORD cMaxEntries;
} LRU_CFG_T;
typedef BOOL (WINAPI *pfn_CreateLru_t)(void *, void **);
typedef BOOL (WINAPI *pfn_CreateLruEntry_t)(void *, const CRYPT_DATA_BLOB *, void *, void **);
typedef void (WINAPI *pfn_InsertLru_t)(void *, void *);
typedef void (WINAPI *pfn_WalkLru_t)(void *, BOOL (WINAPI *)(void *, void *), void *);
typedef void (WINAPI *pfn_ReleaseLruEntry_t)(void *);
typedef void (WINAPI *pfn_FreeLru_t)(void *, DWORD, void *);
static pfn_CreateLru_t fn_CreateLru;
static pfn_CreateLruEntry_t fn_CreateLruEntry;
static pfn_InsertLru_t fn_InsertLru;
static pfn_WalkLru_t fn_WalkLru;
static pfn_ReleaseLruEntry_t fn_ReleaseLruEntry;
static pfn_FreeLru_t fn_FreeLru;

static void call_walk_lru(void *p)
{
    fn_WalkLru(p, (BOOL (WINAPI *)(void *, void *))g_rw_cb, NULL);
}

typedef BOOL (WINAPI *pfn_CreateAsync_t)(DWORD, void **);
typedef BOOL (WINAPI *pfn_SetAsync_t)(void *, LPCSTR, void *, void *);
typedef BOOL (WINAPI *pfn_CloseAsync_t)(void *);
static pfn_CreateAsync_t fn_CreateAsync;
static pfn_SetAsync_t fn_SetAsync;
static pfn_CloseAsync_t fn_CloseAsync;

typedef BOOL (WINAPI *pfn_InstallCancel_t)(void *, const void *, DWORD, void *);
typedef BOOL (WINAPI *pfn_UninstallCancel_t)(DWORD, void *);
static pfn_InstallCancel_t fn_InstallCancel;
static pfn_UninstallCancel_t fn_UninstallCancel;

typedef BOOL (WINAPI *pfn_AddTrustPages_t)(void *, DWORD, void *);
typedef void (WINAPI *pfn_TrustFreeDecode_t)(void *, void *);
static pfn_AddTrustPages_t fn_AddTrustPages;
static pfn_TrustFreeDecode_t fn_TrustFreeDecode;

static void call_trust_free_decode(void *p)
{
    int dummy = 42;
    (void)p;
    fn_TrustFreeDecode(g_rw_cb, &dummy);
}

struct chain_find_arg {
    HCERTSTORE store;
    PCCERT_CHAIN_CONTEXT chain;
    DWORD err;
};
static void call_chain_find(void *p)
{
    struct chain_find_arg *a = (struct chain_find_arg *)p;
    CERT_CHAIN_FIND_BY_ISSUER_PARA fbi;
    memset(&fbi, 0, sizeof(fbi));
    fbi.cbSize = sizeof(fbi);
    fbi.pfnFindCallback = (PFN_CERT_CHAIN_FIND_BY_ISSUER_CALLBACK)g_rw_cb;
    SetLastError(0);
    a->chain = CertFindChainInStore(a->store, X509_ASN_ENCODING, 0,
                                    CERT_CHAIN_FIND_BY_ISSUER, &fbi, NULL);
    a->err = GetLastError();
}

static void call_verify_msg_sig(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    CRYPT_VERIFY_MESSAGE_PARA vp;
    memset(&vp, 0, sizeof(vp));
    vp.cbSize = sizeof(vp);
    vp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    vp.pfnGetSignerCertificate = (PFN_CRYPT_GET_SIGNER_CERTIFICATE)g_rw_cb;
    BYTE dummy_msg[4] = { 0x30, 0x02, 0x05, 0x00 };
    DWORD cb = 0;
    SetLastError(0);
    r->ok = CryptVerifyMessageSignature(&vp, 0, dummy_msg, sizeof(dummy_msg), NULL, &cb, NULL);
    r->err = GetLastError();
}

/* ---- NCrypt DPAPI-NG prototypes ---- */
typedef struct {
    DWORD cbSize;
    void *(WINAPI *pfnAlloc)(SIZE_T);
    void (WINAPI *pfnFree)(void *);
} NCRYPT_ALLOC_PARA_T;
typedef struct {
    void *pvCallbackCtxt;
    LONG (WINAPI *pfnStreamOutput)(void *, const BYTE *, SIZE_T, BOOL);
} NCRYPT_STREAM_INFO_T;
typedef LONG (WINAPI *pfn_NCryptCreateProtectionDescriptor_t)(LPCWSTR, DWORD, void **);
typedef LONG (WINAPI *pfn_NCryptCloseProtectionDescriptor_t)(void *);
typedef LONG (WINAPI *pfn_NCryptGetProtectionDescriptorInfo_t)(void *, const NCRYPT_ALLOC_PARA_T *, DWORD, void **);
typedef LONG (WINAPI *pfn_NCryptProtectSecret_t)(void *, DWORD, const BYTE *, ULONG, const NCRYPT_ALLOC_PARA_T *, void *, BYTE **, ULONG *);
typedef LONG (WINAPI *pfn_NCryptUnprotectSecret_t)(void **, DWORD, const BYTE *, ULONG, const NCRYPT_ALLOC_PARA_T *, void *, BYTE **, ULONG *);
typedef LONG (WINAPI *pfn_NCryptStreamOpenToProtect_t)(void *, DWORD, void *, NCRYPT_STREAM_INFO_T *, void **);
typedef LONG (WINAPI *pfn_NCryptStreamOpenToUnprotect_t)(NCRYPT_STREAM_INFO_T *, DWORD, void *, void **);
typedef LONG (WINAPI *pfn_NCryptStreamClose_t)(void *);

static pfn_NCryptGetProtectionDescriptorInfo_t fn_NCryptGetProtInfo;
static pfn_NCryptProtectSecret_t fn_NCryptProtectSecret;
static void call_ncrypt_prot_info_nx(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    NCRYPT_ALLOC_PARA_T mp;
    memset(&mp, 0, sizeof(mp));
    mp.cbSize = sizeof(mp);
    mp.pfnAlloc = (void *(WINAPI *)(SIZE_T))g_rw_cb;
    void *info = NULL;
    r->status = fn_NCryptGetProtInfo((void *)r->ptr, &mp, 1, &info);
}
static void call_ncrypt_protect_nx(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    NCRYPT_ALLOC_PARA_T mp;
    memset(&mp, 0, sizeof(mp));
    mp.cbSize = sizeof(mp);
    mp.pfnAlloc = (void *(WINAPI *)(SIZE_T))g_rw_cb;
    BYTE msg[4] = { 1, 2, 3, 4 };
    BYTE *blob = NULL;
    ULONG cb = 0;
    r->status = fn_NCryptProtectSecret((void *)r->ptr, 0, msg, sizeof(msg), &mp, NULL, &blob, &cb);
}

/* ---- Probe/TOCTOU SEH wrappers ---- */
static void call_enum_sorted_ctl_bad(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    CTL_INFO info;
    memset(&info, 0, sizeof(info));
    info.cCTLEntry = 1;
    info.rgCTLEntry = (PCTL_ENTRY)g_noaccess;
    CTL_CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    ctx.pCtlInfo = &info;
    void *state = NULL;
    CRYPT_DATA_BLOB eid = { 0, NULL };
    SetLastError(0);
    r->ok = CertEnumSubjectInSortedCTL(&ctx, &state, &eid, NULL);
    r->err = GetLastError();
}

static void call_open_store_bad_blob(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    SetLastError(0);
    r->ptr = CertOpenStore(CERT_STORE_PROV_SERIALIZED, X509_ASN_ENCODING, 0, 0, g_noaccess);
    r->err = GetLastError();
}

static void call_open_store_bad_pbdata(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    CRYPT_DATA_BLOB b = { 64, (BYTE *)g_noaccess };
    SetLastError(0);
    r->ptr = CertOpenStore(CERT_STORE_PROV_SERIALIZED, X509_ASN_ENCODING, 0, 0, &b);
    r->err = GetLastError();
}

static void call_open_store_pkcs7_bad(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    CRYPT_DATA_BLOB b = { 64, (BYTE *)g_noaccess };
    SetLastError(0);
    r->ptr = CertOpenStore(CERT_STORE_PROV_PKCS7, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, &b);
    r->err = GetLastError();
}

typedef BOOL (WINAPI *pfn_SoftpubCheckCert_t)(void *, DWORD, BOOL, DWORD);
typedef LONG (WINAPI *pfn_SoftpubCleanup_t)(void *);
typedef void *(WINAPI *pfn_WTHelperGetProvSignerFromChain_t)(void *, DWORD, BOOL, DWORD);
typedef void *(WINAPI *pfn_WTHelperGetProvCertFromChain_t)(void *, DWORD);
static pfn_SoftpubCheckCert_t fn_SoftpubCheckCert;
static pfn_SoftpubCleanup_t fn_SoftpubCleanup;
static pfn_WTHelperGetProvSignerFromChain_t fn_WTHelperGetProvSigner;
static pfn_WTHelperGetProvCertFromChain_t fn_WTHelperGetProvCert;

typedef struct {
    DWORD cbStruct;
    void *pWintrustData;
    BOOL fOpenedFile;
    HWND hWndParent;
    GUID *pgActionID;
    HCRYPTPROV hProv;
    DWORD dwError;
    DWORD dwRegSecuritySettings;
    DWORD dwRegPolicySettings;
    void *psPfns;
    DWORD cdwTrustStepErrors;
    DWORD *padwTrustStepErrors;
    DWORD chStores;
    HCERTSTORE *pahStores;
    DWORD dwEncoding;
    HCRYPTMSG hMsg;
    DWORD csSigners;
    void *pasSigners;
    DWORD csProvPrivData;
    void *pasProvPrivData;
    DWORD dwSubjectChoice;
    void *pPDSip;
    char *pszUsageOID;
    BOOL fRecallWithState;
    FILETIME sftSystemTime;
    char *pszCTLSignerUsageOID;
    DWORD dwProvFlags;
    DWORD dwFinalError;
    void *pRequestUsage;
    DWORD dwTrustPubSettings;
    DWORD dwUIStateFlags;
} PROV_DATA_T;

static void call_softpub_check_cert_bad(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    PROV_DATA_T pd;
    memset(&pd, 0, sizeof(pd));
    pd.cbStruct = sizeof(pd);
    pd.csSigners = 1;
    pd.pasSigners = g_noaccess;
    SetLastError(0);
    r->ok = fn_SoftpubCheckCert(&pd, 0, FALSE, 0);
    r->err = GetLastError();
}

static void call_softpub_check_cert_wrap(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    PROV_DATA_T pd;
    memset(&pd, 0, sizeof(pd));
    pd.cbStruct = sizeof(pd);
    pd.csSigners = 0xFFFFFFFFu;
    pd.pasSigners = (void *)(~(uintptr_t)0xFu);
    SetLastError(0);
    r->ok = fn_SoftpubCheckCert(&pd, 0x40000000u, FALSE, 0);
    r->err = GetLastError();
}

static void call_softpub_cleanup_nx(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    struct {
        DWORD cbStruct;
        GUID gSubject;
        void *pSip;
        void *pCATSip;
        void *psSipSubjectInfo;
        void *psSipCATSubjectInfo;
        void *psIndirectData;
    } sip;
    memset(&sip, 0, sizeof(sip));
    sip.cbStruct = sizeof(sip);
    sip.pSip = (void *)(uintptr_t)0x1234;
    struct {
        DWORD cbStruct;
        void *(WINAPI *pfnAlloc)(DWORD);
        void (WINAPI *pfnFree)(void *);
    } pfns;
    memset(&pfns, 0, sizeof(pfns));
    pfns.cbStruct = sizeof(pfns);
    pfns.pfnFree = (void (WINAPI *)(void *))g_rw_cb;
    PROV_DATA_T pd;
    memset(&pd, 0, sizeof(pd));
    pd.cbStruct = sizeof(pd);
    pd.pPDSip = &sip;
    pd.psPfns = &pfns;
    r->status = fn_SoftpubCleanup(&pd);
}

static void call_wthelper_cert_bad(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    r->ptr = fn_WTHelperGetProvCert(g_noaccess, 0);
}

static void call_enum_sorted_ctl_wrap(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    CTL_INFO info;
    memset(&info, 0, sizeof(info));
    info.cCTLEntry = 0xFFFFFFFFu;
    info.rgCTLEntry = (PCTL_ENTRY)(~(uintptr_t)0xFu);
    CTL_CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    ctx.pCtlInfo = &info;
    void *state = (void *)(uintptr_t)0x40000000u;
    CRYPT_DATA_BLOB eid = { 0, NULL };
    SetLastError(0);
    r->ok = CertEnumSubjectInSortedCTL(&ctx, &state, &eid, NULL);
    r->err = GetLastError();
}

typedef BOOL (WINAPI *pfn_CryptGetObjectUrl_t)(LPCSTR, LPVOID, DWORD, PCRYPT_URL_ARRAY, DWORD *, PCRYPT_URL_INFO, DWORD *, LPVOID);
static pfn_CryptGetObjectUrl_t fn_CryptGetObjectUrl;
static void call_get_obj_url_ctl_bad_oid(void *p)
{
    struct cb_res *r = (struct cb_res *)p;
    CERT_EXTENSION ext;
    memset(&ext, 0, sizeof(ext));
    ext.pszObjId = (LPSTR)g_noaccess;
    CTL_INFO info;
    memset(&info, 0, sizeof(info));
    info.cExtension = 1;
    info.rgExtension = &ext;
    CTL_CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    ctx.pCtlInfo = &info;
    DWORD cb = 0;
    SetLastError(0);
    r->ok = fn_CryptGetObjectUrl(URL_OID_CTL_NEXT_UPDATE, &ctx, 0, NULL, &cb, NULL, NULL, NULL);
    r->err = GetLastError();
}

/* ---- MSASN1 prototypes ---- */
typedef struct {
    unsigned short length;
    unsigned char *value;
} ASN1encodedOID_T;
typedef struct {
    unsigned int length;
    unsigned char *value;
} ASN1octetstring_T;
typedef int (WINAPI *pfn_ASN1octetstring_cmp_t)(ASN1octetstring_T *, ASN1octetstring_T *);
typedef int (WINAPI *pfn_ASN1BEREoid2DotVal_t)(void *, ASN1encodedOID_T *, char **);

static void test_nx_callbacks(void)
{
    struct seh_ctx sctx;
    struct cb_res r;
    HMODULE hc32 = LoadLibraryA("crypt32.dll");
    HMODULE hcn  = LoadLibraryA("cryptnet.dll");
    HMODULE hwt  = LoadLibraryA("wintrust.dll");
    HMODULE hnc  = LoadLibraryA("ncrypt.dll");
    CHECK(hc32 && hcn && hwt && hnc, "LoadLibrary crypto DLLs");

    /* 1. CertEnumSystemStore */
    memset(&r, 0, sizeof(r));
    CHECK(!seh_call(call_enum_sys, &r, &sctx), "CertEnumSystemStore(RW cb) faulted code=%#lx", (unsigned long)sctx.code);
    CHECK(!r.ok && r.err == ERROR_INVALID_PARAMETER, "CertEnumSystemStore(RW cb) ok=%d err=%lu", r.ok, (unsigned long)r.err);
    g_valid_cb_hits = 0;
    CertEnumSystemStore(CERT_SYSTEM_STORE_CURRENT_USER, NULL, NULL, valid_enum_sys_cb);
    CHECK(g_valid_cb_hits == 1, "CertEnumSystemStore valid cb hits=%ld", (long)g_valid_cb_hits);

    /* 2. CertEnumPhysicalStore */
    memset(&r, 0, sizeof(r));
    CHECK(!seh_call(call_enum_phys, &r, &sctx), "CertEnumPhysicalStore(RW cb) faulted code=%#lx", (unsigned long)sctx.code);
    CHECK(!r.ok && r.err == ERROR_INVALID_PARAMETER, "CertEnumPhysicalStore(RW cb) ok=%d err=%lu", r.ok, (unsigned long)r.err);

    /* 3. CertEnumSystemStoreLocation */
    memset(&r, 0, sizeof(r));
    CHECK(!seh_call(call_enum_loc, &r, &sctx), "CertEnumSystemStoreLocation(RW cb) faulted code=%#lx", (unsigned long)sctx.code);
    CHECK(!r.ok && r.err == ERROR_INVALID_PARAMETER, "CertEnumSystemStoreLocation(RW cb) ok=%d err=%lu", r.ok, (unsigned long)r.err);
    g_valid_cb_hits = 0;
    CHECK(!CertEnumSystemStoreLocation(0, NULL, valid_enum_loc_cb), "CertEnumSystemStoreLocation valid cb stop returns FALSE");
    CHECK(g_valid_cb_hits == 1, "CertEnumSystemStoreLocation valid cb hits=%ld", (long)g_valid_cb_hits);

    /* 4. CryptEnumKeyIdentifierProperties */
    memset(&r, 0, sizeof(r));
    CHECK(!seh_call(call_enum_kid, &r, &sctx), "CryptEnumKeyIdentifierProperties(RW cb) faulted code=%#lx", (unsigned long)sctx.code);
    CHECK(!r.ok && r.err == ERROR_INVALID_PARAMETER, "CryptEnumKeyIdentifierProperties(RW cb) ok=%d err=%lu", r.ok, (unsigned long)r.err);

    /* 5. CryptEnumOIDFunction */
    fn_CryptEnumOIDFunction = (pfn_CryptEnumOIDFunction_t)GetProcAddress(hc32, "CryptEnumOIDFunction");
    if (fn_CryptEnumOIDFunction) {
        memset(&r, 0, sizeof(r));
        CHECK(!seh_call(call_enum_oid_fn, &r, &sctx), "CryptEnumOIDFunction(RW cb) faulted");
        CHECK(!r.ok && r.err == (DWORD)E_INVALIDARG, "CryptEnumOIDFunction(RW cb) ok=%d err=%#lx", r.ok, (unsigned long)r.err);
    }

    /* 6. I_CryptCreateLruCache & I_CryptWalkAllLruCacheEntries */
    fn_CreateLru = (pfn_CreateLru_t)GetProcAddress(hc32, "I_CryptCreateLruCache");
    fn_CreateLruEntry = (pfn_CreateLruEntry_t)GetProcAddress(hc32, "I_CryptCreateLruEntry");
    fn_InsertLru = (pfn_InsertLru_t)GetProcAddress(hc32, "I_CryptInsertLruEntry");
    fn_WalkLru = (pfn_WalkLru_t)GetProcAddress(hc32, "I_CryptWalkAllLruCacheEntries");
    fn_ReleaseLruEntry = (pfn_ReleaseLruEntry_t)GetProcAddress(hc32, "I_CryptReleaseLruEntry");
    fn_FreeLru = (pfn_FreeLru_t)GetProcAddress(hc32, "I_CryptFreeLruCache");
    if (fn_CreateLru && fn_CreateLruEntry && fn_InsertLru && fn_WalkLru && fn_ReleaseLruEntry && fn_FreeLru) {
        LRU_CFG_T cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.pfnOnRemoval = (void (WINAPI *)(void *, void *))g_rw_cb;
        void *cache = NULL;
        SetLastError(0);
        BOOL ok = fn_CreateLru(&cfg, &cache);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && !cache,
              "I_CryptCreateLruCache(RW onRemoval) ok=%d err=%lu", ok, (unsigned long)GetLastError());

        /* Valid cache with an entry, walk with RW cb must not fault */
        cfg.pfnOnRemoval = NULL;
        CHECK(fn_CreateLru(&cfg, &cache) && cache, "I_CryptCreateLruCache valid");
        BYTE keyb[4] = { 1, 2, 3, 4 };
        CRYPT_DATA_BLOB kb = { sizeof(keyb), keyb };
        void *entry = NULL;
        if (cache && fn_CreateLruEntry(cache, &kb, (void *)(uintptr_t)0x1234, &entry) && entry) {
            fn_InsertLru(entry, NULL);
            CHECK(!seh_call(call_walk_lru, cache, &sctx),
                  "I_CryptWalkAllLruCacheEntries(RW cb) faulted code=%#lx", (unsigned long)sctx.code);
            fn_ReleaseLruEntry(entry);
        }
        if (cache) fn_FreeLru(cache, 0, NULL);
    }

    /* 7. CryptSetAsyncParam */
    fn_CreateAsync = (pfn_CreateAsync_t)GetProcAddress(hc32, "CryptCreateAsyncHandle");
    fn_SetAsync = (pfn_SetAsync_t)GetProcAddress(hc32, "CryptSetAsyncParam");
    fn_CloseAsync = (pfn_CloseAsync_t)GetProcAddress(hc32, "CryptCloseAsyncHandle");
    if (fn_CreateAsync && fn_SetAsync && fn_CloseAsync) {
        void *ha = NULL;
        CHECK(fn_CreateAsync(0, &ha) && ha, "CryptCreateAsyncHandle");
        if (ha) {
            SetLastError(0);
            BOOL ok = fn_SetAsync(ha, "1.2.3.4", (void *)(uintptr_t)0x1111, g_rw_cb);
            CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptSetAsyncParam(RW pfnFree) ok=%d err=%lu", ok, (unsigned long)GetLastError());
            fn_CloseAsync(ha);
        }
    }

    /* 8. CryptInstallCancelRetrieval */
    fn_InstallCancel = (pfn_InstallCancel_t)GetProcAddress(hcn, "CryptInstallCancelRetrieval");
    fn_UninstallCancel = (pfn_UninstallCancel_t)GetProcAddress(hcn, "CryptUninstallCancelRetrieval");
    if (fn_InstallCancel && fn_UninstallCancel) {
        SetLastError(0);
        BOOL ok = fn_InstallCancel(g_rw_cb, NULL, 0, NULL);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "CryptInstallCancelRetrieval(RW cb) ok=%d err=%lu", ok, (unsigned long)GetLastError());
        CHECK(fn_InstallCancel((void *)valid_cancel_cb, NULL, 0, NULL), "CryptInstallCancelRetrieval valid");
        CHECK(fn_UninstallCancel(0, NULL), "CryptUninstallCancelRetrieval");
    }

    /* 9. AddPersonalTrustDBPages & TrustFreeDecode */
    fn_AddTrustPages = (pfn_AddTrustPages_t)GetProcAddress(hwt, "AddPersonalTrustDBPages");
    fn_TrustFreeDecode = (pfn_TrustFreeDecode_t)GetProcAddress(hwt, "TrustFreeDecode");
    if (fn_AddTrustPages) {
        DWORD dummy = 1;
        SetLastError(0);
        BOOL ok = fn_AddTrustPages(&dummy, 0, g_rw_cb);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "AddPersonalTrustDBPages(RW cb) ok=%d err=%lu", ok, (unsigned long)GetLastError());
    }
    if (fn_TrustFreeDecode) {
        CHECK(!seh_call(call_trust_free_decode, NULL, &sctx),
              "TrustFreeDecode(RW cb) faulted code=%#lx", (unsigned long)sctx.code);
    }

    /* 10. CertFindChainInStore */
    PCCERT_CONTEXT cert = make_test_cert();
    CHECK(cert != NULL, "make_test_cert");
    if (cert) {
        HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(mem != NULL, "CertOpenStore(MEMORY)");
        if (mem) {
            CHECK(CertAddCertificateContextToStore(mem, cert, CERT_STORE_ADD_ALWAYS, NULL), "AddCert");
            struct chain_find_arg cfa = { mem, NULL, 0 };
            CHECK(!seh_call(call_chain_find, &cfa, &sctx),
                  "CertFindChainInStore(RW cb) faulted code=%#lx", (unsigned long)sctx.code);
            CHECK(cfa.chain == NULL, "CertFindChainInStore(RW cb) returned non-NULL chain");
            if (cfa.chain) CertFreeCertificateChain(cfa.chain);

            /* Valid callback succeeds */
            g_valid_cb_hits = 0;
            CERT_CHAIN_FIND_BY_ISSUER_PARA fbi;
            memset(&fbi, 0, sizeof(fbi));
            fbi.cbSize = sizeof(fbi);
            fbi.pfnFindCallback = valid_chain_find_cb;
            PCCERT_CHAIN_CONTEXT ch = CertFindChainInStore(mem, X509_ASN_ENCODING,
                                                           CERT_CHAIN_FIND_BY_ISSUER_CACHE_ONLY_FLAG,
                                                           CERT_CHAIN_FIND_BY_ISSUER, &fbi, NULL);
            CHECK(ch != NULL && g_valid_cb_hits >= 1, "CertFindChainInStore valid cb ch=%p hits=%ld", ch, (long)g_valid_cb_hits);
            if (ch) CertFreeCertificateChain(ch);
            CertCloseStore(mem, 0);
        }
        CertFreeCertificateContext(cert);
    }

    /* 11. CryptVerifyMessageSignature */
    memset(&r, 0, sizeof(r));
    CHECK(!seh_call(call_verify_msg_sig, &r, &sctx),
          "CryptVerifyMessageSignature(RW cb) faulted code=%#lx", (unsigned long)sctx.code);
    CHECK(!r.ok && r.err == (DWORD)E_INVALIDARG,
          "CryptVerifyMessageSignature(RW cb) ok=%d err=%#lx", r.ok, (unsigned long)r.err);

    /* 12. NCrypt DPAPI-NG callbacks */
    pfn_NCryptCreateProtectionDescriptor_t pCreateDesc = (pfn_NCryptCreateProtectionDescriptor_t)GetProcAddress(hnc, "NCryptCreateProtectionDescriptor");
    pfn_NCryptCloseProtectionDescriptor_t pCloseDesc  = (pfn_NCryptCloseProtectionDescriptor_t)GetProcAddress(hnc, "NCryptCloseProtectionDescriptor");
    fn_NCryptGetProtInfo  = (pfn_NCryptGetProtectionDescriptorInfo_t)GetProcAddress(hnc, "NCryptGetProtectionDescriptorInfo");
    fn_NCryptProtectSecret = (pfn_NCryptProtectSecret_t)GetProcAddress(hnc, "NCryptProtectSecret");
    pfn_NCryptStreamOpenToProtect_t pStreamProt   = (pfn_NCryptStreamOpenToProtect_t)GetProcAddress(hnc, "NCryptStreamOpenToProtect");
    pfn_NCryptStreamOpenToUnprotect_t pStreamUnprot = (pfn_NCryptStreamOpenToUnprotect_t)GetProcAddress(hnc, "NCryptStreamOpenToUnprotect");
    pfn_NCryptStreamClose_t pStreamClose  = (pfn_NCryptStreamClose_t)GetProcAddress(hnc, "NCryptStreamClose");
    if (pCreateDesc && pCloseDesc && fn_NCryptGetProtInfo && fn_NCryptProtectSecret &&
        pStreamProt && pStreamUnprot && pStreamClose) {
        void *hdesc = NULL;
        LONG st = pCreateDesc(L"LOCAL=user", 0, &hdesc);
        CHECK(st == 0 && hdesc != NULL, "NCryptCreateProtectionDescriptor st=%#lx", (unsigned long)st);
        if (hdesc) {
            memset(&r, 0, sizeof(r));
            r.ptr = hdesc;
            CHECK(!seh_call(call_ncrypt_prot_info_nx, &r, &sctx),
                  "NCryptGetProtectionDescriptorInfo(RW pfnAlloc) faulted code=%#lx", (unsigned long)sctx.code);
            CHECK(r.status == (LONG)NTE_INVALID_PARAMETER,
                  "NCryptGetProtectionDescriptorInfo(RW pfnAlloc) st=%#lx", (unsigned long)r.status);

            memset(&r, 0, sizeof(r));
            r.ptr = hdesc;
            CHECK(!seh_call(call_ncrypt_protect_nx, &r, &sctx),
                  "NCryptProtectSecret(RW pfnAlloc) faulted code=%#lx", (unsigned long)sctx.code);
            CHECK(r.status == (LONG)NTE_INVALID_PARAMETER,
                  "NCryptProtectSecret(RW pfnAlloc) st=%#lx", (unsigned long)r.status);

            NCRYPT_STREAM_INFO_T si = { NULL, (LONG (WINAPI *)(void *, const BYTE *, SIZE_T, BOOL))g_rw_cb };
            void *hstream = NULL;
            st = pStreamProt(hdesc, 0, NULL, &si, &hstream);
            CHECK(st == (LONG)NTE_INVALID_PARAMETER && !hstream,
                  "NCryptStreamOpenToProtect(RW cb) st=%#lx", (unsigned long)st);
            if (hstream) pStreamClose(hstream);

            hstream = NULL;
            st = pStreamUnprot(&si, 0, NULL, &hstream);
            CHECK(st == (LONG)NTE_INVALID_PARAMETER && !hstream,
                  "NCryptStreamOpenToUnprotect(RW cb) st=%#lx", (unsigned long)st);
            if (hstream) pStreamClose(hstream);

            pCloseDesc(hdesc);
        }
    }
}

static void test_probes_and_bounds(void)
{
    struct seh_ctx sctx;
    struct cb_res r;

    /* 1. CertEnumSubjectInSortedCTL unprobed rgCTLEntry + huge-index wraparound */
    memset(&r, 0, sizeof(r));
    CHECK(!seh_call(call_enum_sorted_ctl_bad, &r, &sctx),
          "CertEnumSubjectInSortedCTL(bad rgCTLEntry) faulted code=%#lx", (unsigned long)sctx.code);
    CHECK(!r.ok, "CertEnumSubjectInSortedCTL(bad rgCTLEntry) returned TRUE");
    memset(&r, 0, sizeof(r));
    CHECK(!seh_call(call_enum_sorted_ctl_wrap, &r, &sctx),
          "CertEnumSubjectInSortedCTL(wrap idx) faulted code=%#lx", (unsigned long)sctx.code);
    CHECK(!r.ok && r.err == ERROR_INVALID_PARAMETER,
          "CertEnumSubjectInSortedCTL(wrap idx) ok=%d err=%lu", r.ok, (unsigned long)r.err);

    /* 2. CertOpenStore(SERIALIZED / PKCS7) unprobed BLOB & pbData */
    memset(&r, 0, sizeof(r));
    CHECK(!seh_call(call_open_store_bad_blob, &r, &sctx),
          "CertOpenStore(SERIALIZED, bad BLOB*) faulted code=%#lx", (unsigned long)sctx.code);
    CHECK(r.ptr == NULL, "CertOpenStore(SERIALIZED, bad BLOB*) non-null");

    memset(&r, 0, sizeof(r));
    CHECK(!seh_call(call_open_store_bad_pbdata, &r, &sctx),
          "CertOpenStore(SERIALIZED, bad pbData) faulted code=%#lx", (unsigned long)sctx.code);
    CHECK(r.ptr == NULL, "CertOpenStore(SERIALIZED, bad pbData) non-null");

    memset(&r, 0, sizeof(r));
    CHECK(!seh_call(call_open_store_pkcs7_bad, &r, &sctx),
          "CertOpenStore(PKCS7, bad pbData) faulted code=%#lx", (unsigned long)sctx.code);
    CHECK(r.ptr == NULL, "CertOpenStore(PKCS7, bad pbData) non-null");

    /* 3. SoftpubCheckCert, SoftpubCleanup, WTHelperGetProvSigner/CertFromChain probes & wraparound */
    HMODULE hwt = LoadLibraryA("wintrust.dll");
    fn_SoftpubCheckCert = hwt ? (pfn_SoftpubCheckCert_t)GetProcAddress(hwt, "SoftpubCheckCert") : NULL;
    fn_SoftpubCleanup = hwt ? (pfn_SoftpubCleanup_t)GetProcAddress(hwt, "SoftpubCleanup") : NULL;
    fn_WTHelperGetProvSigner = hwt ? (pfn_WTHelperGetProvSignerFromChain_t)GetProcAddress(hwt, "WTHelperGetProvSignerFromChain") : NULL;
    fn_WTHelperGetProvCert = hwt ? (pfn_WTHelperGetProvCertFromChain_t)GetProcAddress(hwt, "WTHelperGetProvCertFromChain") : NULL;
    if (fn_SoftpubCheckCert) {
        memset(&r, 0, sizeof(r));
        CHECK(!seh_call(call_softpub_check_cert_bad, &r, &sctx),
              "SoftpubCheckCert(bad pasSigners) faulted code=%#lx", (unsigned long)sctx.code);
        CHECK(!r.ok && r.err == ERROR_INVALID_PARAMETER,
              "SoftpubCheckCert(bad pasSigners) ok=%d err=%lu", r.ok, (unsigned long)r.err);
        memset(&r, 0, sizeof(r));
        CHECK(!seh_call(call_softpub_check_cert_wrap, &r, &sctx),
              "SoftpubCheckCert(wrap idx) faulted code=%#lx", (unsigned long)sctx.code);
        CHECK(!r.ok && r.err == ERROR_INVALID_PARAMETER,
              "SoftpubCheckCert(wrap idx) ok=%d err=%lu", r.ok, (unsigned long)r.err);
    }
    if (fn_SoftpubCleanup) {
        memset(&r, 0, sizeof(r));
        CHECK(!seh_call(call_softpub_cleanup_nx, &r, &sctx),
              "SoftpubCleanup(RW pfnFree) faulted code=%#lx", (unsigned long)sctx.code);
        CHECK(r.status == 0, "SoftpubCleanup(RW pfnFree) st=%#lx", (unsigned long)r.status);
    }
    if (fn_WTHelperGetProvSigner) {
        PROV_DATA_T wpd;
        memset(&wpd, 0, sizeof(wpd));
        wpd.cbStruct = sizeof(wpd);
        wpd.csSigners = 0xFFFFFFFFu;
        wpd.pasSigners = (void *)(~(uintptr_t)0xFu);
        CHECK(fn_WTHelperGetProvSigner(&wpd, 0x40000000u, FALSE, 0) == NULL,
              "WTHelperGetProvSignerFromChain(wrap idx) non-null");
    }
    if (fn_WTHelperGetProvCert) {
        memset(&r, 0, sizeof(r));
        CHECK(!seh_call(call_wthelper_cert_bad, &r, &sctx),
              "WTHelperGetProvCertFromChain(bad sgnr) faulted code=%#lx", (unsigned long)sctx.code);
        CHECK(r.ptr == NULL, "WTHelperGetProvCertFromChain(bad sgnr) non-null");
        struct {
            DWORD cbStruct;
            FILETIME sftVerifyAsOf;
            DWORD csCertChain;
            void *pasCertChain;
            DWORD dwSignerType;
            void *psSigner;
            DWORD dwError;
            DWORD csCounterSigners;
            void *pasCounterSigners;
            void *pChainContext;
        } sgnr;
        memset(&sgnr, 0, sizeof(sgnr));
        sgnr.cbStruct = sizeof(sgnr);
        sgnr.csCertChain = 0xFFFFFFFFu;
        sgnr.pasCertChain = (void *)(~(uintptr_t)0xFu);
        CHECK(fn_WTHelperGetProvCert(&sgnr, 0x40000000u) == NULL,
              "WTHelperGetProvCertFromChain(wrap idx) non-null");
    }

    /* 3b. CryptSIPGetSignedDataMsg with bad psBlob snapshot */
    {
        SIP_SUBJECTINFO si;
        memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si);
        si.dwUnionChoice = MSSIP_ADDINFO_BLOB;
        si.psBlob = (MS_ADDINFO_BLOB *)g_noaccess;
        DWORD enc = 0, cb = 0;
        SetLastError(0);
        CHECK(!CryptSIPGetSignedDataMsg(&si, &enc, 0, &cb, NULL),
              "CryptSIPGetSignedDataMsg(bad psBlob) returned TRUE");
    }

    /* 4. CryptGetObjectUrl(URL_OID_CTL_NEXT_UPDATE) unprobed ext.pszObjId */
    HMODULE hcn = LoadLibraryA("cryptnet.dll");
    fn_CryptGetObjectUrl = hcn ? (pfn_CryptGetObjectUrl_t)GetProcAddress(hcn, "CryptGetObjectUrl") : NULL;
    if (fn_CryptGetObjectUrl) {
        memset(&r, 0, sizeof(r));
        CHECK(!seh_call(call_get_obj_url_ctl_bad_oid, &r, &sctx),
              "CryptGetObjectUrl(CTL bad pszObjId) faulted code=%#lx", (unsigned long)sctx.code);
        CHECK(!r.ok, "CryptGetObjectUrl(CTL bad pszObjId) returned TRUE");
    }

    /* 5. CertSetStoreProperty / CertSetCertificateContextProperty oversized cbData cap */
    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(mem != NULL, "CertOpenStore(MEMORY) for prop cap");
    if (mem) {
        BYTE small_b[16] = { 0 };
        CRYPT_DATA_BLOB huge = { 0x05000000u /* 80 MiB */, small_b };
        SetLastError(0);
        BOOL ok = CertSetStoreProperty(mem, CERT_STORE_LOCALIZED_NAME_PROP_ID, 0, &huge);
        DWORD err = GetLastError();
        CHECK(!ok && (err == ERROR_NOT_ENOUGH_MEMORY || err == (DWORD)E_INVALIDARG),
              "CertSetStoreProperty(80MiB) ok=%d err=%#lx", ok, (unsigned long)err);

        PCCERT_CONTEXT cert = make_test_cert();
        if (cert) {
            SetLastError(0);
            ok = CertSetCertificateContextProperty(cert, CERT_FIRST_USER_PROP_ID, 0, &huge);
            err = GetLastError();
            CHECK(!ok && (err == ERROR_NOT_ENOUGH_MEMORY || err == (DWORD)E_INVALIDARG),
                  "CertSetCertificateContextProperty(80MiB) ok=%d err=%#lx", ok, (unsigned long)err);
            CertFreeCertificateContext(cert);
        }
        CertCloseStore(mem, 0);
    }

    /* 6. MSASN1 snapshot sanity */
    HMODULE hms = LoadLibraryA("msasn1.dll");
    if (hms) {
        pfn_ASN1octetstring_cmp_t pCmp = (pfn_ASN1octetstring_cmp_t)GetProcAddress(hms, "ASN1octetstring_cmp");
        pfn_ASN1BEREoid2DotVal_t pE2D = (pfn_ASN1BEREoid2DotVal_t)GetProcAddress(hms, "ASN1BEREoid2DotVal");
        if (pCmp) {
            unsigned char b1[3] = { 1, 2, 3 }, b2[3] = { 1, 2, 4 };
            ASN1octetstring_T s1 = { 3, b1 }, s2 = { 3, b2 }, bad = { 4, (unsigned char *)g_noaccess };
            CHECK(pCmp(&s1, &s1) == 0, "ASN1octetstring_cmp eq");
            CHECK(pCmp(&s1, &s2) < 0, "ASN1octetstring_cmp lt");
            CHECK(pCmp(&bad, &s1) == -1, "ASN1octetstring_cmp bad");
        }
        if (pE2D) {
            ASN1encodedOID_T bad = { 4, (unsigned char *)g_noaccess };
            char *out = NULL;
            CHECK(pE2D(NULL, &bad, &out) == 0 && out == NULL, "ASN1BEREoid2DotVal bad");
        }
    }

    /* 7. CryptQueryObject(BLOB) sanity */
    CRYPT_DATA_BLOB badq = { 16, (BYTE *)g_noaccess };
    SetLastError(0);
    CHECK(!CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &badq, CERT_QUERY_CONTENT_FLAG_ALL,
                            CERT_QUERY_FORMAT_FLAG_ALL, 0, NULL, NULL, NULL, NULL, NULL, NULL),
          "CryptQueryObject bad blob");

    /* 8. CryptSetHashParam sanity (off-lock snapshot + NTE_BAD_TYPE precedence) */
    HCRYPTPROV hprov = 0;
    if (CryptAcquireContextW(&hprov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        HCRYPTHASH hhash = 0;
        if (CryptCreateHash(hprov, CALG_SHA_256, 0, 0, &hhash)) {
            SetLastError(0);
            CHECK(!CryptSetHashParam(hhash, HP_HMAC_INFO, NULL, 0) && GetLastError() == (DWORD)NTE_BAD_TYPE,
                  "CryptSetHashParam(SHA256, HP_HMAC_INFO, NULL) err=%#lx (want NTE_BAD_TYPE)", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!CryptSetHashParam(hhash, 6 /* HP_TLS1PRF_LABEL */, NULL, 0) && GetLastError() == (DWORD)NTE_BAD_TYPE,
                  "CryptSetHashParam(SHA256, HP_TLS1PRF_LABEL, NULL) err=%#lx (want NTE_BAD_TYPE)", (unsigned long)GetLastError());
            BYTE bad_hash[32] = { 0 };
            CHECK(!CryptSetHashParam(hhash, HP_HASHVAL, (const BYTE *)g_noaccess, 0),
                  "CryptSetHashParam(bad HP_HASHVAL)");
            CHECK(CryptSetHashParam(hhash, HP_HASHVAL, bad_hash, 0),
                  "CryptSetHashParam(valid HP_HASHVAL)");
            CryptDestroyHash(hhash);
        }
        CryptReleaseContext(hprov, 0);
    }
}

static void test_nothrow_alloc_smoke(void)
{
    /* BCrypt pooled<T> nothrow smoke: alg, hash, dup hash, sym key, asym key */
    BCRYPT_ALG_HANDLE halg = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&halg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0 && halg,
          "BCryptOpenAlgorithmProvider(SHA256)");
    if (halg) {
        BCRYPT_HASH_HANDLE hh = NULL, hdup = NULL;
        CHECK(BCryptCreateHash(halg, &hh, NULL, 0, NULL, 0, 0) == 0 && hh, "BCryptCreateHash");
        if (hh) {
            BYTE msg[4] = { 'a', 'b', 'c', 'd' };
            CHECK(BCryptHashData(hh, msg, sizeof(msg), 0) == 0, "BCryptHashData");
            CHECK(BCryptDuplicateHash(hh, &hdup, NULL, 0, 0) == 0 && hdup, "BCryptDuplicateHash");
            BYTE d1[32] = { 0 }, d2[32] = { 0 };
            CHECK(BCryptFinishHash(hh, d1, 32, 0) == 0, "BCryptFinishHash orig");
            if (hdup) {
                CHECK(BCryptFinishHash(hdup, d2, 32, 0) == 0, "BCryptFinishHash dup");
                CHECK(memcmp(d1, d2, 32) == 0, "BCrypt dup hash match");
                BCryptDestroyHash(hdup);
            }
            BCryptDestroyHash(hh);
        }
        BCryptCloseAlgorithmProvider(halg, 0);
    }

    BCRYPT_ALG_HANDLE haes = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&haes, BCRYPT_AES_ALGORITHM, NULL, 0) == 0 && haes, "BCryptOpen AES");
    if (haes) {
        BYTE kbytes[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        BCRYPT_KEY_HANDLE hk = NULL;
        CHECK(BCryptGenerateSymmetricKey(haes, &hk, NULL, 0, kbytes, 16, 0) == 0 && hk, "BCryptGenerateSymmetricKey");
        if (hk) BCryptDestroyKey(hk);
        BCryptCloseAlgorithmProvider(haes, 0);
    }

    /* NCrypt + Ssl smoke */
    HMODULE hnc = LoadLibraryA("ncrypt.dll");
    if (hnc) {
        typedef LONG (WINAPI *pNOpen_t)(ULONG_PTR *, LPCWSTR, DWORD);
        typedef LONG (WINAPI *pNCreate_t)(ULONG_PTR, ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
        typedef LONG (WINAPI *pNFin_t)(ULONG_PTR, DWORD);
        typedef LONG (WINAPI *pNFree_t)(ULONG_PTR);
        pNOpen_t pNOpen = (pNOpen_t)GetProcAddress(hnc, "NCryptOpenStorageProvider");
        pNCreate_t pNCreate = (pNCreate_t)GetProcAddress(hnc, "NCryptCreatePersistedKey");
        pNFin_t pNFin = (pNFin_t)GetProcAddress(hnc, "NCryptFinalizeKey");
        pNFree_t pNFree = (pNFree_t)GetProcAddress(hnc, "NCryptFreeObject");
        if (pNOpen && pNCreate && pNFin && pNFree) {
            ULONG_PTR hsp = 0;
            CHECK(pNOpen(&hsp, L"Microsoft Software Key Storage Provider", 0) == 0 && hsp, "NCryptOpenStorageProvider");
            if (hsp) {
                ULONG_PTR hnk = 0;
                CHECK(pNCreate(hsp, &hnk, L"ECDSA_P256", NULL, 0, 0) == 0 && hnk, "NCryptCreatePersistedKey");
                if (hnk) {
                    CHECK(pNFin(hnk, 0) == 0, "NCryptFinalizeKey");
                    pNFree(hnk);
                }
                pNFree(hsp);
            }
        }
        typedef LONG (WINAPI *pSslOpen_t)(ULONG_PTR *, LPCWSTR, DWORD);
        typedef LONG (WINAPI *pSslCreateHash_t)(ULONG_PTR, ULONG_PTR *, DWORD, DWORD, DWORD);
        typedef LONG (WINAPI *pSslFree_t)(ULONG_PTR, DWORD);
        pSslOpen_t pOpen = (pSslOpen_t)GetProcAddress(hnc, "SslOpenProvider");
        pSslCreateHash_t pHash = (pSslCreateHash_t)GetProcAddress(hnc, "SslCreateHandshakeHash");
        pSslFree_t pFree = (pSslFree_t)GetProcAddress(hnc, "SslFreeObject");
        if (pOpen && pHash && pFree) {
            ULONG_PTR sp = 0, sh = 0;
            CHECK(pOpen(&sp, NULL, 0) == 0 && sp, "SslOpenProvider");
            if (sp) {
                CHECK(pHash(sp, &sh, 0x0303, 0xC02F, 0) == 0 && sh, "SslCreateHandshakeHash");
                if (sh) pFree(sh, 0);
                pFree(sp, 0);
            }
        }
    }

    /* CertChainEngine + CryptOIDFunctionSet smoke */
    CERT_CHAIN_ENGINE_CONFIG cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cbSize = sizeof(cfg);
    HCERTCHAINENGINE eng = NULL;
    CHECK(CertCreateCertificateChainEngine(&cfg, &eng) && eng, "CertCreateCertificateChainEngine");
    if (eng) CertFreeCertificateChainEngine(eng);

    HCRYPTOIDFUNCSET fset = CryptInitOIDFunctionSet("TitaniaH14OidSet", 0);
    CHECK(fset != NULL, "CryptInitOIDFunctionSet");
}

int main(void)
{
    g_rw_cb = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_rw_cb != NULL && g_noaccess != NULL, "VirtualAlloc fixtures");
    if (g_rw_cb) memset(g_rw_cb, 0xC3, 16); /* ret */

    test_nx_callbacks();
    test_probes_and_bounds();
    test_nothrow_alloc_smoke();

    if (g_rw_cb) VirtualFree(g_rw_cb, 0, MEM_RELEASE);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H14_OOMCRY_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H14_OOMCRY_1440 OK\n");
    return 0;
}
