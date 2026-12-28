/*
 * Regression test for Hunt-13 Wave 7B (H13S-7, H13S-10, H13S-13, H13S-14, H13S-15, H13S-16, H13S-22):
 *   1. H13S-7  (credman.cpp): CredReadW / CredEnumerateW / CredReadDomainCredentialsW write outputs
 *              off cred_lock via tt_poke (no tt_host_fault_fatal on concurrent VirtualProtect).
 *   2. H13S-10 (advapi32_lsa_efs_safer.cpp): LsaGetQuotasForAccount / LsaGetSystemAccessAccount /
 *              LsaQueryLocalSystemAccess / LsaIsUserArsoEnabled write outputs off g_lsa3_lock via
 *              tt_poke/tt_poke_copy (no tt_host_fault_fatal on concurrent VirtualProtect).
 *   3. H13S-13 (cryptxml.cpp): CryptXmlDigestReference / CryptXmlEncode release EVP_MD_CTX, buffer,
 *              and doc handle ref across pfnRead/pfnClose/pfnWrite SEH unwind (no leak).
 *   4. H13S-14 (crypt_message.cpp): CryptVerifyMessageSignature / CryptVerifyDetachedMessageSignature
 *              release HCERTSTORE, HCRYPTMSG, and cert-info buffer across pfnGetSignerCertificate SEH unwind.
 *   5. H13S-15 (crypt_chain.cpp): CertFindChainInStore releases CERT_CONTEXT and CERT_CHAIN_CONTEXT
 *              across pfnFindCallback SEH unwind and pdwIssuerChainIndex write fault.
 *   6. H13S-16 (cryptui.cpp): CryptUIDlgSelectCertificateW/A and CryptUIWizDigitalSign invoke
 *              pFilterCallback inside tt::AppCall and release CERT_CONTEXT on SEH unwind.
 *   7. H13S-22 (advapi32_ext.cpp): CreateProcessWithLogonW restores tt_spawn_no_job and closes tok
 *              when CreateProcessAsUserW raises an SEH fault.
 */
#define _WIN32_WINNT 0x0602
#define CERT_CHAIN_FIND_BY_ISSUER_PARA_HAS_EXTRA_FIELDS
#include <windows.h>
#include <wincrypt.h>
#include <wincred.h>
#include <psapi.h>
#include <setjmp.h>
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

#define TEST_SEH_CODE 0xE014407Bu

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static SIZE_T get_rss_bytes(void)
{
    PROCESS_MEMORY_COUNTERS_EX pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    typedef BOOL (WINAPI *gpmi_t)(HANDLE, void *, DWORD);
    static gpmi_t pGpmi = NULL;
    if (!pGpmi) pGpmi = (gpmi_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32GetProcessMemoryInfo");
    if (pGpmi && pGpmi(GetCurrentProcess(), &pmc, sizeof(pmc)))
        return pmc.WorkingSetSize;
    return 0;
}

static WCHAR g_test_cert_cont[96];

static PCCERT_CONTEXT make_test_cert(void)
{
    BYTE nameBuf[256];
    DWORD nameLen = sizeof(nameBuf);
    if (!CertStrToNameA(X509_ASN_ENCODING, "CN=TitaniaH13W7B", CERT_X500_NAME_STR, NULL, nameBuf, &nameLen, NULL))
        return NULL;
    CERT_NAME_BLOB subj = { nameLen, nameBuf };
    _snwprintf(g_test_cert_cont, 96, L"titania_h13w7b_kx_%lu", (unsigned long)GetCurrentProcessId());
    HCRYPTPROV hp = 0; HCRYPTKEY hk = 0;
    CryptAcquireContextW(&hp, g_test_cert_cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT);
    if (CryptAcquireContextW(&hp, g_test_cert_cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET | CRYPT_SILENT)) {
        if (CryptGenKey(hp, AT_KEYEXCHANGE, (1024u << 16) | CRYPT_EXPORTABLE, &hk)) CryptDestroyKey(hk);
        CryptReleaseContext(hp, 0);
    }
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = g_test_cert_cont;
    kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    return CertCreateSelfSignCertificate(0, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
}

/* ---- Flipper helper for VirtualProtect races ---- */
struct flip_ctx {
    void *page;
    volatile LONG stop;
};

static DWORD WINAPI flipper_thread(void *arg)
{
    struct flip_ctx *fc = (struct flip_ctx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&fc->stop, 0, 0)) {
        VirtualProtect(fc->page, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

/* ==================================================================
 * 1. H13S-7 (credman.cpp): CredReadW / CredEnumerateW / CredReadDomainCredentialsW
 * ================================================================== */
static int run_race_cred(void)
{
    static const WCHAR kGenTarget[] = L"TitaniaH13S7_Generic";
    static const WCHAR kDomTarget[] = L"h13s7.example.local";
    static const BYTE kSecret[] = "H13S7_secret_blob";

    CREDENTIALW cw;
    memset(&cw, 0, sizeof(cw));
    cw.Type = CRED_TYPE_GENERIC;
    cw.TargetName = (LPWSTR)kGenTarget;
    cw.CredentialBlobSize = sizeof(kSecret) - 1;
    cw.CredentialBlob = (LPBYTE)kSecret;
    cw.Persist = CRED_PERSIST_SESSION;
    cw.UserName = (LPWSTR)L"user7";
    CHECK(CredWriteW(&cw, 0), "CredWriteW generic failed err=%lu", GetLastError());

    cw.Type = CRED_TYPE_DOMAIN_PASSWORD;
    cw.TargetName = (LPWSTR)kDomTarget;
    CHECK(CredWriteW(&cw, 0), "CredWriteW domain failed err=%lu", GetLastError());

    /* Baseline sanity */
    PCREDENTIALW c0 = NULL;
    CHECK(CredReadW(kGenTarget, CRED_TYPE_GENERIC, 0, &c0) && c0 != NULL, "CredReadW baseline failed err=%lu", GetLastError());
    if (c0) {
        CHECK(c0->CredentialBlobSize == sizeof(kSecret) - 1 &&
              memcmp(c0->CredentialBlob, kSecret, sizeof(kSecret) - 1) == 0, "CredReadW blob mismatch");
        CredFree(c0);
    }

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc failed");
    if (!page) return 1;

    struct flip_ctx fc = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, flipper_thread, &fc, 0, NULL);
    CHECK(th != NULL, "CreateThread flipper failed");

    PCREDENTIALW *out_read = (PCREDENTIALW *)page;
    DWORD *out_cnt = (DWORD *)((BYTE *)page + 64);
    PCREDENTIALW **out_arr = (PCREDENTIALW **)((BYTE *)page + 128);

    CREDENTIAL_TARGET_INFORMATIONW ti;
    memset(&ti, 0, sizeof(ti));
    ti.TargetName = (LPWSTR)kDomTarget;

    int ok_read = 0, err_read = 0, ok_enum = 0, err_enum = 0, ok_dom = 0, err_dom = 0;
    for (int i = 0; i < 160; i++) {
        SetLastError(0);
        if (CredReadW(kGenTarget, CRED_TYPE_GENERIC, 0, out_read)) {
            PCREDENTIALW got = *out_read;
            if (got) CredFree(got);
            ok_read++;
        } else {
            DWORD e = GetLastError();
            CHECK(e == ERROR_NOACCESS, "CredReadW unexpected err=%lu", e);
            err_read++;
        }

        SetLastError(0);
        if (CredEnumerateW(L"TitaniaH13S7_*", 0, out_cnt, out_arr)) {
            PCREDENTIALW *arr = *out_arr;
            if (arr) CredFree(arr);
            ok_enum++;
        } else {
            DWORD e = GetLastError();
            CHECK(e == ERROR_NOACCESS, "CredEnumerateW unexpected err=%lu", e);
            err_enum++;
        }

        SetLastError(0);
        if (CredReadDomainCredentialsW(&ti, 0, out_cnt, out_arr)) {
            PCREDENTIALW *arr = *out_arr;
            if (arr) CredFree(arr);
            ok_dom++;
        } else {
            DWORD e = GetLastError();
            CHECK(e == ERROR_NOACCESS || e == ERROR_INVALID_PARAMETER, "CredReadDomainCredentialsW unexpected err=%lu", e);
            err_dom++;
        }
    }

    InterlockedExchange(&fc.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);
    CredDeleteW(kGenTarget, CRED_TYPE_GENERIC, 0);
    CredDeleteW(kDomTarget, CRED_TYPE_DOMAIN_PASSWORD, 0);
    (void)ok_read; (void)err_read; (void)ok_enum; (void)err_enum; (void)ok_dom; (void)err_dom;
    return g_fails ? 1 : 0;
}

/* ==================================================================
 * 2. H13S-10 (advapi32_lsa_efs_safer.cpp): LSA outputs off g_lsa3_lock
 * ================================================================== */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } T_LSA_US;
typedef struct { ULONG Length; HANDLE RootDirectory; T_LSA_US *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } T_LSA_OA;
typedef struct {
    SIZE_T PagedPoolLimit;
    SIZE_T NonPagedPoolLimit;
    SIZE_T MinimumWorkingSetSize;
    SIZE_T MaximumWorkingSetSize;
    SIZE_T PagefileLimit;
    int64_t TimeLimit;
} T_QUOTA_LIMITS;

typedef LONG (WINAPI *pLsaOpenPolicy_t)(T_LSA_US *, T_LSA_OA *, DWORD, HANDLE *);
typedef LONG (WINAPI *pLsaClose_t)(HANDLE);
typedef LONG (WINAPI *pLsaCreateAccount_t)(HANDLE, PSID, DWORD, HANDLE *);
typedef LONG (WINAPI *pLsaSetQuotasForAccount_t)(HANDLE, T_QUOTA_LIMITS *);
typedef LONG (WINAPI *pLsaGetQuotasForAccount_t)(HANDLE, T_QUOTA_LIMITS *);
typedef LONG (WINAPI *pLsaSetSystemAccessAccount_t)(HANDLE, ULONG);
typedef LONG (WINAPI *pLsaGetSystemAccessAccount_t)(HANDLE, ULONG *);
typedef LONG (WINAPI *pLsaSetLocalSystemAccess_t)(PSID, ULONG);
typedef LONG (WINAPI *pLsaQueryLocalSystemAccess_t)(PSID, ULONG *);
typedef LONG (WINAPI *pLsaEnableUserArso_t)(PSID);
typedef LONG (WINAPI *pLsaIsUserArsoEnabled_t)(PSID, BOOLEAN *);

struct lsa_contend_ctx {
    pLsaSetLocalSystemAccess_t pSetLocal;
    PSID sid;
    volatile LONG stop;
};

static DWORD WINAPI lsa_contender_thread(void *arg)
{
    struct lsa_contend_ctx *lc = (struct lsa_contend_ctx *)arg;
    while (!InterlockedCompareExchange(&lc->stop, 0, 0)) {
        lc->pSetLocal(lc->sid, 0x11u);
    }
    return 0;
}

static int run_race_lsa(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    pLsaOpenPolicy_t             pOpenPol   = (pLsaOpenPolicy_t)(void *)GetProcAddress(adv, "LsaOpenPolicy");
    pLsaClose_t                  pClose     = (pLsaClose_t)(void *)GetProcAddress(adv, "LsaClose");
    pLsaCreateAccount_t          pCreateAcc = (pLsaCreateAccount_t)(void *)GetProcAddress(adv, "LsaCreateAccount");
    pLsaSetQuotasForAccount_t    pSetQuota  = (pLsaSetQuotasForAccount_t)(void *)GetProcAddress(adv, "LsaSetQuotasForAccount");
    pLsaGetQuotasForAccount_t    pGetQuota  = (pLsaGetQuotasForAccount_t)(void *)GetProcAddress(adv, "LsaGetQuotasForAccount");
    pLsaSetSystemAccessAccount_t pSetSys    = (pLsaSetSystemAccessAccount_t)(void *)GetProcAddress(adv, "LsaSetSystemAccessAccount");
    pLsaGetSystemAccessAccount_t pGetSys    = (pLsaGetSystemAccessAccount_t)(void *)GetProcAddress(adv, "LsaGetSystemAccessAccount");
    pLsaSetLocalSystemAccess_t   pSetLocal  = (pLsaSetLocalSystemAccess_t)(void *)GetProcAddress(adv, "LsaSetLocalSystemAccess");
    pLsaQueryLocalSystemAccess_t pQryLocal  = (pLsaQueryLocalSystemAccess_t)(void *)GetProcAddress(adv, "LsaQueryLocalSystemAccess");
    pLsaEnableUserArso_t         pEnArso    = (pLsaEnableUserArso_t)(void *)GetProcAddress(adv, "LsaEnableUserArso");
    pLsaIsUserArsoEnabled_t      pIsArso    = (pLsaIsUserArsoEnabled_t)(void *)GetProcAddress(adv, "LsaIsUserArsoEnabled");

    CHECK(pOpenPol && pClose && pCreateAcc && pSetQuota && pGetQuota &&
          pSetSys && pGetSys && pSetLocal && pQryLocal && pEnArso && pIsArso, "missing advapi32 LSA exports");
    if (!pOpenPol || !pCreateAcc || !pGetQuota || !pGetSys || !pQryLocal || !pIsArso) return 1;

    T_LSA_OA oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    HANDLE pol = NULL;
    LONG st = pOpenPol(NULL, &oa, 0x000F0FFFu /* POLICY_ALL_ACCESS */, &pol);
    CHECK(st == 0 && pol != NULL, "LsaOpenPolicy failed st=0x%08lx", (unsigned long)st);

    /* Custom SID S-1-5-21-13-7-10 */
    BYTE sid_mem[32];
    memset(sid_mem, 0, sizeof(sid_mem));
    sid_mem[0] = 1; sid_mem[1] = 4; sid_mem[7] = 5;
    DWORD rids[4] = { 21, 13, 7, 10 };
    memcpy(sid_mem + 8, rids, sizeof(rids));
    PSID sid = (PSID)sid_mem;

    HANDLE acct = NULL;
    st = pCreateAcc(pol, sid, 0x000F000Fu /* ACCOUNT_ALL_ACCESS */, &acct);
    CHECK(st == 0 && acct != NULL, "LsaCreateAccount failed st=0x%08lx", (unsigned long)st);

    T_QUOTA_LIMITS qin;
    memset(&qin, 0, sizeof(qin));
    qin.PagedPoolLimit = 4096;
    qin.NonPagedPoolLimit = 2048;
    qin.MinimumWorkingSetSize = 65536;
    qin.MaximumWorkingSetSize = 131072;
    qin.PagefileLimit = 262144;
    qin.TimeLimit = 99999;
    CHECK(pSetQuota(acct, &qin) == 0, "LsaSetQuotasForAccount failed");
    CHECK(pSetSys(acct, 0x25u) == 0, "LsaSetSystemAccessAccount failed");
    CHECK(pSetLocal(sid, 0x11u) == 0, "LsaSetLocalSystemAccess failed");
    CHECK(pEnArso(sid) == 0, "LsaEnableUserArso failed");

    /* Baseline checks */
    T_QUOTA_LIMITS qout;
    memset(&qout, 0, sizeof(qout));
    CHECK(pGetQuota(acct, &qout) == 0 && qout.PagedPoolLimit == 4096 && qout.TimeLimit == 99999, "LsaGetQuotasForAccount baseline");
    ULONG sa = 0, lsa = 0;
    BOOLEAN arso = FALSE;
    CHECK(pGetSys(acct, &sa) == 0 && sa == 0x25u, "LsaGetSystemAccessAccount baseline");
    CHECK(pQryLocal(sid, &lsa) == 0 && lsa == 0x11u, "LsaQueryLocalSystemAccess baseline");
    CHECK(pIsArso(sid, &arso) == 0 && arso == TRUE, "LsaIsUserArsoEnabled baseline");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc failed");
    if (!page) return 1;

    struct flip_ctx fc = { page, 0 };
    struct lsa_contend_ctx lc = { pSetLocal, sid, 0 };
    HANDLE th_flip = CreateThread(NULL, 0, flipper_thread, &fc, 0, NULL);
    HANDLE th_cont = CreateThread(NULL, 0, lsa_contender_thread, &lc, 0, NULL);

    T_QUOTA_LIMITS *pq = (T_QUOTA_LIMITS *)page;
    ULONG *psa = (ULONG *)((BYTE *)page + 64);
    ULONG *plsa = (ULONG *)((BYTE *)page + 128);
    BOOLEAN *parso = (BOOLEAN *)((BYTE *)page + 192);

    for (int i = 0; i < 6000; i++) {
        st = pGetQuota(acct, pq);
        CHECK(st == 0 || (DWORD)st == STATUS_ACCESS_VIOLATION, "LsaGetQuotasForAccount bad st=0x%08lx", (unsigned long)st);
        st = pGetSys(acct, psa);
        CHECK(st == 0 || (DWORD)st == STATUS_ACCESS_VIOLATION, "LsaGetSystemAccessAccount bad st=0x%08lx", (unsigned long)st);
        st = pQryLocal(sid, plsa);
        CHECK(st == 0 || (DWORD)st == STATUS_ACCESS_VIOLATION, "LsaQueryLocalSystemAccess bad st=0x%08lx", (unsigned long)st);
        st = pIsArso(sid, parso);
        CHECK(st == 0 || (DWORD)st == STATUS_ACCESS_VIOLATION, "LsaIsUserArsoEnabled bad st=0x%08lx", (unsigned long)st);
    }

    InterlockedExchange(&fc.stop, 1);
    InterlockedExchange(&lc.stop, 1);
    WaitForSingleObject(th_flip, 5000);
    WaitForSingleObject(th_cont, 5000);
    CloseHandle(th_flip);
    CloseHandle(th_cont);
    VirtualFree(page, 0, MEM_RELEASE);
    pClose(acct);
    pClose(pol);
    return g_fails ? 1 : 0;
}

/* ==================================================================
 * 3. H13S-13 (cryptxml.cpp): CryptXmlDigestReference & CryptXmlEncode SEH unwind
 * ================================================================== */
typedef void *T_HCRYPTXML;
typedef struct { DWORD dwCharset; ULONG cbData; BYTE *pbData; } T_CXML_BLOB;
typedef struct { ULONG cbSize; const WCHAR *wszAlgorithm; T_CXML_BLOB Encoded; } T_CXML_ALG;
typedef HRESULT (WINAPI *T_CXML_READ)(void *, BYTE *, ULONG, ULONG *);
typedef HRESULT (WINAPI *T_CXML_CLOSE)(void *);
typedef HRESULT (WINAPI *T_CXML_WRITE)(void *, const BYTE *, ULONG);
typedef struct { void *pvCallbackState; ULONG cbBufferSize; T_CXML_READ pfnRead; T_CXML_CLOSE pfnClose; } T_CXML_DP;

typedef HRESULT (WINAPI *pCryptXmlOpenToEncode_t)(const void *, DWORD, const WCHAR *, const void *, ULONG, const T_CXML_BLOB *, T_HCRYPTXML *);
typedef HRESULT (WINAPI *pCryptXmlOpenToDecode_t)(const void *, DWORD, const void *, ULONG, const T_CXML_BLOB *, T_HCRYPTXML *);
typedef HRESULT (WINAPI *pCryptXmlCreateReference_t)(T_HCRYPTXML, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const T_CXML_ALG *, ULONG, const T_CXML_ALG *, T_HCRYPTXML *);
typedef HRESULT (WINAPI *pCryptXmlDigestReference_t)(T_HCRYPTXML, DWORD, const T_CXML_DP *);
typedef HRESULT (WINAPI *pCryptXmlEncode_t)(T_HCRYPTXML, DWORD, const void *, ULONG, void *, T_CXML_WRITE);
typedef HRESULT (WINAPI *pCryptXmlClose_t)(T_HCRYPTXML);

static pCryptXmlDigestReference_t g_pXmlDigest;
static pCryptXmlEncode_t g_pXmlEncode;

static HRESULT WINAPI xml_read_throw(void *st, BYTE *buf, ULONG cb, ULONG *got)
{
    (void)st; (void)got;
    /* Touch all pages of buf so RSS reflects physical backing if leaked */
    for (ULONG off = 0; off < cb; off += 4096) buf[off] = 0x5Au;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}

struct xml_ok_state { int calls; int closed; };
static HRESULT WINAPI xml_read_ok(void *st, BYTE *buf, ULONG cb, ULONG *got)
{
    struct xml_ok_state *s = (struct xml_ok_state *)st;
    if (s->calls++ == 0 && cb >= 5) {
        memcpy(buf, "hello", 5);
        *got = 5;
        return S_OK;
    }
    *got = 0;
    return S_FALSE;
}
static HRESULT WINAPI xml_close_ok(void *st)
{
    ((struct xml_ok_state *)st)->closed++;
    return S_OK;
}

static HRESULT WINAPI xml_write_throw(void *st, const BYTE *buf, ULONG cb)
{
    (void)st; (void)buf; (void)cb;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}

struct xml_dig_arg { T_HCRYPTXML href; T_CXML_DP dp; };
static void call_xml_digest(void *arg)
{
    struct xml_dig_arg *a = (struct xml_dig_arg *)arg;
    g_pXmlDigest(a->href, 0, &a->dp);
}
static void call_xml_encode(void *arg)
{
    T_HCRYPTXML hsig = (T_HCRYPTXML)arg;
    g_pXmlEncode(hsig, 0, NULL, 0, NULL, xml_write_throw);
}

static void test_h13s13_cryptxml(void)
{
    HMODULE m = LoadLibraryA("cryptxml.dll");
    CHECK(m != NULL, "LoadLibraryA(cryptxml.dll) failed");
    if (!m) return;
    pCryptXmlOpenToEncode_t    pOpen   = (pCryptXmlOpenToEncode_t)(void *)GetProcAddress(m, "CryptXmlOpenToEncode");
    pCryptXmlOpenToDecode_t    pOpenD  = (pCryptXmlOpenToDecode_t)(void *)GetProcAddress(m, "CryptXmlOpenToDecode");
    pCryptXmlCreateReference_t pCreate = (pCryptXmlCreateReference_t)(void *)GetProcAddress(m, "CryptXmlCreateReference");
    g_pXmlDigest                       = (pCryptXmlDigestReference_t)(void *)GetProcAddress(m, "CryptXmlDigestReference");
    g_pXmlEncode                       = (pCryptXmlEncode_t)(void *)GetProcAddress(m, "CryptXmlEncode");
    pCryptXmlClose_t           pClose  = (pCryptXmlClose_t)(void *)GetProcAddress(m, "CryptXmlClose");
    CHECK(pOpen && pOpenD && pCreate && g_pXmlDigest && g_pXmlEncode && pClose, "missing cryptxml exports");
    if (!pOpen || !pOpenD || !pCreate || !g_pXmlDigest || !g_pXmlEncode || !pClose) return;

    T_HCRYPTXML hsig = NULL, href = NULL;
    HRESULT hr = pOpen(NULL, 0, L"sig1", NULL, 0, NULL, &hsig);
    CHECK(hr == S_OK && hsig != NULL, "CryptXmlOpenToEncode hr=0x%08lx", (unsigned long)hr);
    if (!hsig) return;

    T_CXML_ALG alg;
    memset(&alg, 0, sizeof(alg));
    alg.cbSize = sizeof(alg);
    alg.wszAlgorithm = L"http://www.w3.org/2001/04/xmlenc#sha256";
    hr = pCreate(hsig, 0, L"ref1", L"urn:h13s13", NULL, &alg, 0, NULL, &href);
    CHECK(hr == S_OK && href != NULL, "CryptXmlCreateReference hr=0x%08lx", (unsigned long)hr);
    if (!href) { pClose(hsig); return; }

    struct xml_dig_arg da;
    da.href = href;
    da.dp.pvCallbackState = NULL;
    da.dp.cbBufferSize = 65536;
    da.dp.pfnRead = xml_read_throw;
    da.dp.pfnClose = NULL;

    /* Warmup */
    for (int i = 0; i < 4; i++) {
        struct seh_node sn = { 0, 0 };
        CHECK(seh_call(call_xml_digest, &da, &sn) == 1 && sn.code == TEST_SEH_CODE, "CryptXmlDigestReference warmup SEH");
    }
    SIZE_T rss0 = get_rss_bytes();
    for (int i = 0; i < 320; i++) {
        struct seh_node sn = { 0, 0 };
        if (!seh_call(call_xml_digest, &da, &sn) || sn.code != TEST_SEH_CODE) {
            CHECK(0, "CryptXmlDigestReference iter %d missed SEH", i);
            break;
        }
    }
    SIZE_T rss1 = get_rss_bytes();
    /* 320 * 64 KiB = 20 MiB leaked on buggy code; fixed code reuses freed heap (~0 MiB delta) */
    CHECK(rss0 > 0 && rss1 < rss0 + (8u * 1024u * 1024u),
          "H13S-13 CryptXmlDigestReference SEH leak: rss0=%llu rss1=%llu delta=%lld",
          (unsigned long long)rss0, (unsigned long long)rss1, (long long)rss1 - (long long)rss0);

    /* Normal digest still succeeds */
    struct xml_ok_state okst = { 0, 0 };
    T_CXML_DP dpok = { &okst, 4096, xml_read_ok, xml_close_ok };
    hr = g_pXmlDigest(href, 0, &dpok);
    CHECK(hr == S_OK && okst.closed == 1, "CryptXmlDigestReference ok hr=0x%08lx closed=%d", (unsigned long)hr, okst.closed);

    /* Sibling (R1-2): CryptXmlEncode on a real decoded Doc handle strictly triggers pfnWrite SEH unwind */
    size_t xml_sz = 32768;
    char *big_xml = (char *)malloc(xml_sz + 64);
    CHECK(big_xml != NULL, "malloc big_xml");
    if (big_xml) {
        memcpy(big_xml, "<root>", 6);
        memset(big_xml + 6, 'A', xml_sz);
        memcpy(big_xml + 6 + xml_sz, "</root>", 8);
        T_CXML_BLOB xb = { 0, (ULONG)(xml_sz + 13), (BYTE *)big_xml };
        T_HCRYPTXML hdoc = NULL;
        hr = pOpenD(NULL, 0, NULL, 0, &xb, &hdoc);
        CHECK(hr == S_OK && hdoc != NULL, "CryptXmlOpenToDecode hr=0x%08lx", (unsigned long)hr);
        if (hdoc) {
            for (int i = 0; i < 4; i++) {
                struct seh_node sn = { 0, 0 };
                CHECK(seh_call(call_xml_encode, hdoc, &sn) == 1 && sn.code == TEST_SEH_CODE, "CryptXmlEncode warmup SEH");
            }
            SIZE_T er0 = get_rss_bytes();
            for (int i = 0; i < 200; i++) {
                struct seh_node sn = { 0, 0 };
                if (seh_call(call_xml_encode, hdoc, &sn) != 1 || sn.code != TEST_SEH_CODE) {
                    CHECK(0, "CryptXmlEncode iter %d missed SEH code=0x%08lx", i, sn.code);
                    break;
                }
            }
            SIZE_T er1 = get_rss_bytes();
            CHECK(er0 > 0 && er1 < er0 + (6u * 1024u * 1024u),
                  "H13S-13 CryptXmlEncode SEH leak: er0=%llu er1=%llu delta=%lld",
                  (unsigned long long)er0, (unsigned long long)er1, (long long)er1 - (long long)er0);
            pClose(hdoc);
        }
        free(big_xml);
    }

    pClose(href);
    pClose(hsig);
}

/* ==================================================================
 * 4. H13S-14 (crypt_message.cpp): CryptVerify[Detached]MessageSignature SEH unwind
 * ================================================================== */
static PCCERT_CONTEXT g_msg_cert = NULL;
static BYTE *g_msg_attached = NULL;
static DWORD g_msg_attached_len = 0;
static BYTE *g_msg_detached = NULL;
static DWORD g_msg_detached_len = 0;
static BYTE *g_msg_payload = NULL;
static DWORD g_msg_payload_len = 65536;

static PCCERT_CONTEXT WINAPI msg_get_signer_throw(void *arg, DWORD enc, PCERT_INFO ci, HCERTSTORE store)
{
    (void)arg; (void)enc; (void)ci; (void)store;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return NULL;
}

static PCCERT_CONTEXT WINAPI msg_get_signer_ok(void *arg, DWORD enc, PCERT_INFO ci, HCERTSTORE store)
{
    (void)arg; (void)enc; (void)ci; (void)store;
    return CertDuplicateCertificateContext(g_msg_cert);
}

static void call_verify_attached(void *arg)
{
    (void)arg;
    CRYPT_VERIFY_MESSAGE_PARA vp;
    memset(&vp, 0, sizeof(vp));
    vp.cbSize = sizeof(vp);
    vp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    vp.pfnGetSignerCertificate = msg_get_signer_throw;
    DWORD dlen = 0;
    CryptVerifyMessageSignature(&vp, 0, g_msg_attached, g_msg_attached_len, NULL, &dlen, NULL);
}

static void call_verify_detached(void *arg)
{
    (void)arg;
    CRYPT_VERIFY_MESSAGE_PARA vp;
    memset(&vp, 0, sizeof(vp));
    vp.cbSize = sizeof(vp);
    vp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    vp.pfnGetSignerCertificate = msg_get_signer_throw;
    const BYTE *arr[1] = { g_msg_payload };
    DWORD szs[1] = { g_msg_payload_len };
    CryptVerifyDetachedMessageSignature(&vp, 0, g_msg_detached, g_msg_detached_len, 1, arr, szs, NULL);
}

static BYTE *g_msg_env = NULL;
static DWORD g_msg_env_len = 0;
static HCERTSTORE g_msg_dec_store = NULL;

static void call_decrypt_and_verify(void *arg)
{
    (void)arg;
    CRYPT_DECRYPT_MESSAGE_PARA dp;
    memset(&dp, 0, sizeof(dp));
    dp.cbSize = sizeof(dp);
    dp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    dp.cCertStore = 1;
    dp.rghCertStore = &g_msg_dec_store;

    CRYPT_VERIFY_MESSAGE_PARA vp;
    memset(&vp, 0, sizeof(vp));
    vp.cbSize = sizeof(vp);
    vp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    vp.pfnGetSignerCertificate = msg_get_signer_throw;

    DWORD dlen = 0;
    CryptDecryptAndVerifyMessageSignature(&dp, &vp, 0, g_msg_env, g_msg_env_len, NULL, &dlen, NULL, NULL);
}

static void test_h13s14_crypt_message(PCCERT_CONTEXT cert)
{
    g_msg_cert = cert;
    g_msg_payload = (BYTE *)malloc(g_msg_payload_len);
    CHECK(g_msg_payload != NULL, "malloc payload");
    if (!g_msg_payload) return;
    memset(g_msg_payload, 0x42, g_msg_payload_len);

    CRYPT_SIGN_MESSAGE_PARA sp;
    memset(&sp, 0, sizeof(sp));
    sp.cbSize = sizeof(sp);
    sp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    sp.pSigningCert = cert;
    sp.HashAlgorithm.pszObjId = (LPSTR)"2.16.840.1.101.3.4.2.1"; /* SHA-256 */
    sp.cMsgCert = 1;
    sp.rgpMsgCert = &cert;

    const BYTE *arr[1] = { g_msg_payload };
    DWORD szs[1] = { g_msg_payload_len };

    CHECK(CryptSignMessage(&sp, FALSE, 1, arr, szs, NULL, &g_msg_attached_len) && g_msg_attached_len > 0, "CryptSignMessage attached size");
    g_msg_attached = (BYTE *)malloc(g_msg_attached_len);
    CHECK(g_msg_attached && CryptSignMessage(&sp, FALSE, 1, arr, szs, g_msg_attached, &g_msg_attached_len), "CryptSignMessage attached");

    CHECK(CryptSignMessage(&sp, TRUE, 1, arr, szs, NULL, &g_msg_detached_len) && g_msg_detached_len > 0, "CryptSignMessage detached size");
    g_msg_detached = (BYTE *)malloc(g_msg_detached_len);
    CHECK(g_msg_detached && CryptSignMessage(&sp, TRUE, 1, arr, szs, g_msg_detached, &g_msg_detached_len), "CryptSignMessage detached");
    if (!g_msg_attached || !g_msg_detached) return;

    /* Warmup */
    for (int i = 0; i < 4; i++) {
        struct seh_node sn = { 0, 0 };
        CHECK(seh_call(call_verify_attached, NULL, &sn) == 1 && sn.code == TEST_SEH_CODE, "attached warmup SEH");
        CHECK(seh_call(call_verify_detached, NULL, &sn) == 1 && sn.code == TEST_SEH_CODE, "detached warmup SEH");
    }

    SIZE_T rss0 = get_rss_bytes();
    for (int i = 0; i < 200; i++) {
        struct seh_node sn = { 0, 0 };
        if (!seh_call(call_verify_attached, NULL, &sn) || sn.code != TEST_SEH_CODE) {
            CHECK(0, "attached iter %d missed SEH", i);
            break;
        }
        if (!seh_call(call_verify_detached, NULL, &sn) || sn.code != TEST_SEH_CODE) {
            CHECK(0, "detached iter %d missed SEH", i);
            break;
        }
    }
    SIZE_T rss1 = get_rss_bytes();
    /* 200 attached (64 KiB blob + 64 KiB content + store + msg) + 200 detached = >25 MiB leaked before fix */
    CHECK(rss0 > 0 && rss1 < rss0 + (10u * 1024u * 1024u),
          "H13S-14 CryptVerify[Detached]MessageSignature SEH leak: rss0=%llu rss1=%llu delta=%lld",
          (unsigned long long)rss0, (unsigned long long)rss1, (long long)rss1 - (long long)rss0);

    /* Positive path checks */
    CRYPT_VERIFY_MESSAGE_PARA vp;
    memset(&vp, 0, sizeof(vp));
    vp.cbSize = sizeof(vp);
    vp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    vp.pfnGetSignerCertificate = msg_get_signer_ok;
    DWORD dlen = g_msg_payload_len;
    BYTE *dec = (BYTE *)malloc(dlen);
    PCCERT_CONTEXT out_signer = NULL;
    CHECK(dec && CryptVerifyMessageSignature(&vp, 0, g_msg_attached, g_msg_attached_len, dec, &dlen, &out_signer) &&
          dlen == g_msg_payload_len && memcmp(dec, g_msg_payload, dlen) == 0 && out_signer != NULL,
          "CryptVerifyMessageSignature positive failed err=0x%08lx", GetLastError());
    if (out_signer) CertFreeCertificateContext(out_signer);
    out_signer = NULL;
    CHECK(CryptVerifyDetachedMessageSignature(&vp, 0, g_msg_detached, g_msg_detached_len, 1, arr, szs, &out_signer) && out_signer != NULL,
          "CryptVerifyDetachedMessageSignature positive failed err=0x%08lx", GetLastError());
    if (out_signer) CertFreeCertificateContext(out_signer);

    /* R1-1 sibling: CryptDecryptAndVerifyMessageSignature SEH unwind must not leak xchg cert ref or plaintext */
    CRYPT_ENCRYPT_MESSAGE_PARA ep;
    memset(&ep, 0, sizeof(ep));
    ep.cbSize = sizeof(ep);
    ep.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    ep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)"2.16.840.1.101.3.4.1.42"; /* AES-256-CBC */
    CHECK(CryptSignAndEncryptMessage(&sp, &ep, 1, &cert, g_msg_payload, g_msg_payload_len, NULL, &g_msg_env_len) && g_msg_env_len > 0,
          "CryptSignAndEncryptMessage size err=0x%08lx", GetLastError());
    g_msg_env = (BYTE *)malloc(g_msg_env_len);
    CHECK(g_msg_env && CryptSignAndEncryptMessage(&sp, &ep, 1, &cert, g_msg_payload, g_msg_payload_len, g_msg_env, &g_msg_env_len),
          "CryptSignAndEncryptMessage err=0x%08lx", GetLastError());
    if (g_msg_env) {
        g_msg_dec_store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(g_msg_dec_store && CertAddCertificateContextToStore(g_msg_dec_store, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL),
              "dec_store setup");
        if (g_msg_dec_store) {
            struct seh_node sn = { 0, 0 };
            CHECK(seh_call(call_decrypt_and_verify, NULL, &sn) == 1 && sn.code == TEST_SEH_CODE,
                  "CryptDecryptAndVerifyMessageSignature SEH");
            CHECK(CertCloseStore(g_msg_dec_store, CERT_CLOSE_STORE_CHECK_FLAG),
                  "H13S-14 R1-1: CryptDecryptAndVerifyMessageSignature leaked xchg cert ref (err=0x%08lx)", GetLastError());
            g_msg_dec_store = NULL;
        }
        /* Positive path */
        HCERTSTORE dec_ok = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        if (dec_ok && CertAddCertificateContextToStore(dec_ok, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL)) {
            CRYPT_DECRYPT_MESSAGE_PARA dp;
            memset(&dp, 0, sizeof(dp));
            dp.cbSize = sizeof(dp);
            dp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            dp.cCertStore = 1;
            dp.rghCertStore = &dec_ok;
            DWORD elen = g_msg_payload_len;
            PCCERT_CONTEXT xout = NULL, sout = NULL;
            CHECK(CryptDecryptAndVerifyMessageSignature(&dp, &vp, 0, g_msg_env, g_msg_env_len, dec, &elen, &xout, &sout) &&
                  elen == g_msg_payload_len && memcmp(dec, g_msg_payload, elen) == 0 && xout && sout,
                  "CryptDecryptAndVerifyMessageSignature positive failed err=0x%08lx", GetLastError());
            if (xout) CertFreeCertificateContext(xout);
            if (sout) CertFreeCertificateContext(sout);
            CHECK(CertCloseStore(dec_ok, CERT_CLOSE_STORE_CHECK_FLAG), "dec_ok close failed");
        }
        free(g_msg_env); g_msg_env = NULL;
    }

    free(dec);
    free(g_msg_attached); g_msg_attached = NULL;
    free(g_msg_detached); g_msg_detached = NULL;
    free(g_msg_payload);  g_msg_payload  = NULL;
}

/* ==================================================================
 * 5. H13S-15 (crypt_chain.cpp): CertFindChainInStore SEH & out-ptr fault leak
 * ================================================================== */
static BOOL WINAPI chain_find_cb_throw(PCCERT_CONTEXT c, void *arg)
{
    (void)c; (void)arg;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return TRUE;
}

struct chain_arg {
    HCERTSTORE store;
    CERT_CHAIN_FIND_BY_ISSUER_PARA fbi;
};
static void call_find_chain(void *arg)
{
    struct chain_arg *a = (struct chain_arg *)arg;
    CertFindChainInStore(a->store, X509_ASN_ENCODING, CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG,
                         CERT_CHAIN_FIND_BY_ISSUER, &a->fbi, NULL);
}

static void test_h13s15_crypt_chain(PCCERT_CONTEXT cert)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (!ro_page) return;

    /* Case A: pfnFindCallback unwinds via SEH */
    HCERTSTORE s1 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(s1 && CertAddCertificateContextToStore(s1, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "store s1 setup");
    struct chain_arg a1;
    memset(&a1, 0, sizeof(a1));
    a1.store = s1;
    a1.fbi.cbSize = sizeof(a1.fbi);
    a1.fbi.pfnFindCallback = chain_find_cb_throw;
    struct seh_node sn = { 0, 0 };
    CHECK(seh_call(call_find_chain, &a1, &sn) == 1 && sn.code == TEST_SEH_CODE, "CertFindChainInStore cb SEH");
    CHECK(CertCloseStore(s1, CERT_CLOSE_STORE_CHECK_FLAG), "H13S-15 Case A: leaked cert/chain ref in s1 (err=0x%08lx)", GetLastError());

    /* Case B: pdwIssuerChainIndex points to read-only page -> write fault */
    HCERTSTORE s2 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(s2 && CertAddCertificateContextToStore(s2, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "store s2 setup");
    struct chain_arg a2;
    memset(&a2, 0, sizeof(a2));
    a2.store = s2;
    a2.fbi.cbSize = sizeof(a2.fbi);
    a2.fbi.pdwIssuerChainIndex = (DWORD *)ro_page;
    memset(&sn, 0, sizeof(sn));
    CHECK(seh_call(call_find_chain, &a2, &sn) == 1 && sn.code == STATUS_ACCESS_VIOLATION, "CertFindChainInStore ro_page AV");
    CHECK(CertCloseStore(s2, CERT_CLOSE_STORE_CHECK_FLAG), "H13S-15 Case B: leaked cert/chain ref in s2 (err=0x%08lx)", GetLastError());

    /* Case C: normal match */
    HCERTSTORE s3 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(s3 && CertAddCertificateContextToStore(s3, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "store s3 setup");
    DWORD ci = 99, ei = 99;
    CERT_CHAIN_FIND_BY_ISSUER_PARA fbi3;
    memset(&fbi3, 0, sizeof(fbi3));
    fbi3.cbSize = sizeof(fbi3);
    fbi3.pdwIssuerChainIndex = &ci;
    fbi3.pdwIssuerElementIndex = &ei;
    PCCERT_CHAIN_CONTEXT ch = CertFindChainInStore(s3, X509_ASN_ENCODING, CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG,
                                                   CERT_CHAIN_FIND_BY_ISSUER, &fbi3, NULL);
    CHECK(ch != NULL && ci == 0 && ei == 0, "CertFindChainInStore normal match failed");
    if (ch) CertFreeCertificateChain(ch);
    CHECK(CertCloseStore(s3, CERT_CLOSE_STORE_CHECK_FLAG), "H13S-15 Case C: store close failed");

    VirtualFree(ro_page, 0, MEM_RELEASE);
}

/* ==================================================================
 * 6. H13S-16 (cryptui.cpp): CryptUIDlgSelectCertificateW/A & CryptUIWizDigitalSign
 * ================================================================== */
typedef BOOL (WINAPI *T_FILTER_CB)(PCCERT_CONTEXT, BOOL *, void *);
typedef struct {
    DWORD        dwSize;
    HWND         hwndParent;
    DWORD        dwFlags;
    const WCHAR *szTitle;
    DWORD        dwDontUseColumn;
    const WCHAR *szDisplayString;
    T_FILTER_CB  pFilterCallback;
    void        *pDisplayCallback;
    void        *pvCallbackData;
    DWORD        cDisplayStores;
    HCERTSTORE  *rghDisplayStores;
    DWORD        cStores;
    HCERTSTORE  *rghStores;
    DWORD        cPropSheetPages;
    const void  *rgPropSheetPages;
    HCERTSTORE   hSelectedCertStore;
} T_CRYPTUI_SEL_W;
typedef struct {
    DWORD        dwSize;
    HWND         hwndParent;
    DWORD        dwFlags;
    const char  *szTitle;
    DWORD        dwDontUseColumn;
    const char  *szDisplayString;
    T_FILTER_CB  pFilterCallback;
    void        *pDisplayCallback;
    void        *pvCallbackData;
    DWORD        cDisplayStores;
    HCERTSTORE  *rghDisplayStores;
    DWORD        cStores;
    HCERTSTORE  *rghStores;
    DWORD        cPropSheetPages;
    const void  *rgPropSheetPages;
    HCERTSTORE   hSelectedCertStore;
} T_CRYPTUI_SEL_A;
typedef struct {
    DWORD        dwSize;
    void        *pGuidSubject;
    DWORD        cbBlob;
    BYTE        *pbBlob;
    const WCHAR *pwszDisplayName;
} T_CRYPTUI_DS_BLOB;
typedef struct {
    DWORD        dwSize;
    DWORD        cCertStore;
    HCERTSTORE  *rghCertStore;
    T_FILTER_CB  pFilterCallback;
    void        *pvCallbackData;
} T_CRYPTUI_DS_STORE;
typedef struct {
    DWORD                    dwSize;
    DWORD                    dwSubjectChoice;
    const T_CRYPTUI_DS_BLOB *pSignBlobInfo;
    DWORD                    dwSigningCertChoice;
    const T_CRYPTUI_DS_STORE *pSigningCertStore;
    const WCHAR             *pwszTimestampURL;
    DWORD                    dwAdditionalCertChoice;
    const void              *pSignExtInfo;
} T_CRYPTUI_DS_INFO;

typedef PCCERT_CONTEXT (WINAPI *pSelW_t)(const T_CRYPTUI_SEL_W *);
typedef PCCERT_CONTEXT (WINAPI *pSelA_t)(const T_CRYPTUI_SEL_A *);
typedef BOOL (WINAPI *pWizDs_t)(DWORD, HWND, const WCHAR *, const T_CRYPTUI_DS_INFO *, void **);

static pSelW_t g_pSelW;
static pSelA_t g_pSelA;
static pWizDs_t g_pWizDs;

static BOOL WINAPI ui_filter_throw(PCCERT_CONTEXT c, BOOL *init_sel, void *arg)
{
    (void)c; (void)init_sel; (void)arg;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return FALSE;
}

static BOOL WINAPI ui_filter_count(PCCERT_CONTEXT c, BOOL *init_sel, void *arg)
{
    (void)c; (void)init_sel;
    (*(int *)arg)++;
    return FALSE;
}

static void call_sel_w(void *arg) { g_pSelW((const T_CRYPTUI_SEL_W *)arg); }
static void call_sel_a(void *arg) { g_pSelA((const T_CRYPTUI_SEL_A *)arg); }
static void call_wiz_ds(void *arg) { g_pWizDs(1 /* CRYPTUI_WIZ_NO_UI */, NULL, NULL, (const T_CRYPTUI_DS_INFO *)arg, NULL); }

static void test_h13s16_cryptui(PCCERT_CONTEXT cert)
{
    HMODULE m = LoadLibraryA("cryptui.dll");
    CHECK(m != NULL, "LoadLibraryA(cryptui.dll) failed");
    if (!m) return;
    g_pSelW  = (pSelW_t)(void *)GetProcAddress(m, "CryptUIDlgSelectCertificateW");
    g_pSelA  = (pSelA_t)(void *)GetProcAddress(m, "CryptUIDlgSelectCertificateA");
    g_pWizDs = (pWizDs_t)(void *)GetProcAddress(m, "CryptUIWizDigitalSign");
    CHECK(g_pSelW && g_pSelA && g_pWizDs, "missing cryptui exports");
    if (!g_pSelW || !g_pSelA || !g_pWizDs) return;

    /* Case A: CryptUIDlgSelectCertificateW filter SEH unwind */
    HCERTSTORE s1 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(s1 && CertAddCertificateContextToStore(s1, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "ui s1 setup");
    T_CRYPTUI_SEL_W sw;
    memset(&sw, 0, sizeof(sw));
    sw.dwSize = sizeof(sw);
    sw.pFilterCallback = ui_filter_throw;
    sw.cDisplayStores = 1;
    sw.rghDisplayStores = &s1;
    struct seh_node sn = { 0, 0 };
    CHECK(seh_call(call_sel_w, &sw, &sn) == 1 && sn.code == TEST_SEH_CODE, "CryptUIDlgSelectCertificateW SEH");
    CHECK(CertCloseStore(s1, CERT_CLOSE_STORE_CHECK_FLAG), "H13S-16 Case A: leaked CERT_CONTEXT in s1 (err=0x%08lx)", GetLastError());

    /* Case B: CryptUIDlgSelectCertificateA filter SEH unwind */
    HCERTSTORE s2 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(s2 && CertAddCertificateContextToStore(s2, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "ui s2 setup");
    T_CRYPTUI_SEL_A sa;
    memset(&sa, 0, sizeof(sa));
    sa.dwSize = sizeof(sa);
    sa.pFilterCallback = ui_filter_throw;
    sa.cDisplayStores = 1;
    sa.rghDisplayStores = &s2;
    memset(&sn, 0, sizeof(sn));
    CHECK(seh_call(call_sel_a, &sa, &sn) == 1 && sn.code == TEST_SEH_CODE, "CryptUIDlgSelectCertificateA SEH");
    CHECK(CertCloseStore(s2, CERT_CLOSE_STORE_CHECK_FLAG), "H13S-16 Case B: leaked CERT_CONTEXT in s2 (err=0x%08lx)", GetLastError());

    /* Case C (sibling): CryptUIWizDigitalSign store filter SEH unwind */
    HCERTSTORE s3 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(s3 && CertAddCertificateContextToStore(s3, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "ui s3 setup");
    BYTE blob_data[64];
    memset(blob_data, 0x33, sizeof(blob_data));
    T_CRYPTUI_DS_BLOB dsb = { sizeof(dsb), NULL, sizeof(blob_data), blob_data, L"b" };
    T_CRYPTUI_DS_STORE dss = { sizeof(dss), 1, &s3, ui_filter_throw, NULL };
    T_CRYPTUI_DS_INFO dsi;
    memset(&dsi, 0, sizeof(dsi));
    dsi.dwSize = sizeof(dsi);
    dsi.dwSubjectChoice = 2; /* BLOB */
    dsi.pSignBlobInfo = &dsb;
    dsi.dwSigningCertChoice = 2; /* STORE */
    dsi.pSigningCertStore = &dss;
    memset(&sn, 0, sizeof(sn));
    CHECK(seh_call(call_wiz_ds, &dsi, &sn) == 1 && sn.code == TEST_SEH_CODE, "CryptUIWizDigitalSign SEH");
    CHECK(CertCloseStore(s3, CERT_CLOSE_STORE_CHECK_FLAG), "H13S-16 Case C (sibling): leaked CERT_CONTEXT in s3 (err=0x%08lx)", GetLastError());

    /* Case D: Normal non-throwing filter */
    HCERTSTORE s4 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(s4 && CertAddCertificateContextToStore(s4, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "ui s4 setup");
    int cnt = 0;
    sw.pFilterCallback = ui_filter_count;
    sw.pvCallbackData = &cnt;
    sw.rghDisplayStores = &s4;
    CHECK(g_pSelW(&sw) == NULL && cnt == 1, "CryptUIDlgSelectCertificateW normal filter cnt=%d", cnt);
    CHECK(CertCloseStore(s4, CERT_CLOSE_STORE_CHECK_FLAG), "H13S-16 Case D: s4 close failed");
}

/* ==================================================================
 * 7. H13S-22 (advapi32_ext.cpp): CreateProcessWithLogonW SEH unwind
 * ================================================================== */
typedef BOOL (WINAPI *pCPWL_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPWSTR, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
static pCPWL_t g_pCPWL;

static WCHAR g_cpwl_user[256];

static void call_cpwl_fault(void *arg)
{
    (void)arg;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    g_pCPWL(g_cpwl_user, L".", L"", 0, NULL, (LPWSTR)(uintptr_t)0x1000, 0, NULL, NULL, &si, &pi);
}

static int run_uac_child(const WCHAR *self_exe)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    g_pCPWL = (pCPWL_t)(void *)GetProcAddress(adv, "CreateProcessWithLogonW");
    CHECK(g_pCPWL != NULL, "missing CreateProcessWithLogonW");
    if (!g_pCPWL) return 1;
    DWORD ulen = 256;
    CHECK(GetUserNameW(g_cpwl_user, &ulen) && ulen > 1, "GetUserNameW failed");

    /* Confirm we are actually inside a job */
    BOOL self_in_job = FALSE;
    CHECK(IsProcessInJob(GetCurrentProcess(), NULL, &self_in_job) && self_in_job, "uac-child not in job");

    /* Warmup once to ensure lazy handles/DLLs are already opened before measuring handle count */
    struct seh_node sn = { 0, 0 };
    CHECK(seh_call(call_cpwl_fault, NULL, &sn) == 1 && sn.code == STATUS_ACCESS_VIOLATION,
          "CreateProcessWithLogonW warmup AV code=0x%08lx", sn.code);

    DWORD h_before = 0, h_after = 0;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &h_before), "GetProcessHandleCount before");
    for (int i = 0; i < 8; i++) {
        memset(&sn, 0, sizeof(sn));
        CHECK(seh_call(call_cpwl_fault, NULL, &sn) == 1 && sn.code == STATUS_ACCESS_VIOLATION,
              "CreateProcessWithLogonW iter %d AV code=0x%08lx", i, sn.code);
    }
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &h_after), "GetProcessHandleCount after");
    CHECK(h_after <= h_before, "H13S-22 leaked token handles: before=%lu after=%lu", h_before, h_after);

    /* Spawn grandchild normally: must STILL be assigned to our job (tt_spawn_no_job must be false) */
    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --noop", self_exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi),
          "grandchild CreateProcessW failed err=%lu", GetLastError());
    if (pi.hProcess) {
        BOOL child_in_job = FALSE;
        CHECK(IsProcessInJob(pi.hProcess, NULL, &child_in_job) && child_in_job,
              "H13S-22 tt_spawn_no_job left sticky true: grandchild not in job!");
        ResumeThread(pi.hThread);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    return g_fails ? 1 : 0;
}

static void spawn_self_check(const WCHAR *self_exe, const WCHAR *mode, BOOL with_uac_job)
{
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" %ls", self_exe, mode);

    HANDLE job = NULL, proc_tok = NULL, lua_tok = NULL;
    if (with_uac_job) {
        job = CreateJobObjectW(NULL, NULL);
        CHECK(job != NULL, "CreateJobObjectW failed");
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc_tok)) {
            CreateRestrictedToken(proc_tok, 0x4 /* LUA_TOKEN */, 0, NULL, 0, NULL, 0, NULL, &lua_tok);
        }
        SetEnvironmentVariableW(L"TITANIA_UAC", L"1");
    }

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    DWORD flags = with_uac_job ? CREATE_SUSPENDED : 0;
    BOOL ok = lua_tok
        ? CreateProcessAsUserW(lua_tok, self_exe, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, &pi)
        : CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, &pi);
    if (with_uac_job) SetEnvironmentVariableW(L"TITANIA_UAC", NULL);
    if (lua_tok) CloseHandle(lua_tok);
    if (proc_tok) CloseHandle(proc_tok);
    CHECK(ok, "CreateProcessW(%ls) failed err=%lu", mode, GetLastError());
    if (!ok) {
        if (job) CloseHandle(job);
        return;
    }
    if (with_uac_job && job) {
        CHECK(AssignProcessToJobObject(job, pi.hProcess), "AssignProcessToJobObject failed err=%lu", GetLastError());
        ResumeThread(pi.hThread);
    }
    DWORD wr = WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 999;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(wr == WAIT_OBJECT_0 && ec == 0, "child %ls failed wr=%lu exit=0x%08lx", mode, wr, ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (job) CloseHandle(job);
}

int main(int argc, char **argv)
{
    WCHAR self_exe[MAX_PATH];
    GetModuleFileNameW(NULL, self_exe, MAX_PATH);

    if (argc >= 2) {
        if (strcmp(argv[1], "--noop") == 0) return 0;
        if (strcmp(argv[1], "--race-cred") == 0) return run_race_cred();
        if (strcmp(argv[1], "--race-lsa") == 0) return run_race_lsa();
        if (strcmp(argv[1], "--uac-child") == 0) return run_uac_child(self_exe);
    }

    /* 1. H13S-7: CredMan off-lock VirtualProtect race */
    spawn_self_check(self_exe, L"--race-cred", FALSE);

    /* 2. H13S-10: Advapi32 LSA off-lock VirtualProtect race */
    spawn_self_check(self_exe, L"--race-lsa", FALSE);

    /* 3. H13S-13: CryptXmlDigestReference / CryptXmlEncode SEH unwind */
    test_h13s13_cryptxml();

    /* Shared self-signed cert for tests 4, 5, 6 */
    PCCERT_CONTEXT cert = make_test_cert();
    CHECK(cert != NULL, "make_test_cert failed err=0x%08lx", GetLastError());
    if (cert) {
        /* 4. H13S-14: CryptVerify[Detached]MessageSignature SEH unwind */
        test_h13s14_crypt_message(cert);
        /* 5. H13S-15: CertFindChainInStore SEH unwind & out-ptr fault */
        test_h13s15_crypt_chain(cert);
        /* 6. H13S-16: CryptUIDlgSelectCertificateW/A & CryptUIWizDigitalSign SEH unwind */
        test_h13s16_cryptui(cert);
        CertFreeCertificateContext(cert);
        if (g_test_cert_cont[0]) {
            HCRYPTPROV hp = 0;
            CryptAcquireContextW(&hp, g_test_cert_cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT);
        }
    }

    /* 7. H13S-22: CreateProcessWithLogonW SEH unwind (tt_spawn_no_job + tok leak) */
    spawn_self_check(self_exe, L"--uac-child", TRUE);

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W7B_CRYPT2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W7B_CRYPT2_1440 OK\n");
    return 0;
}
