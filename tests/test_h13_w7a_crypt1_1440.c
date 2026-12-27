/*
 * Regression tests for Hunt-13 Wave 7A:
 *   H13S-1:  CryptMsgCalculateEncodedLength analytical DER sizing (no uncapped vector OOM/abort)
 *   H13S-12: CryptMsgControl(CMSG_CTRL_VERIFY_SIGNATURE) NULL extension/OID/blob safety in signer_index_of
 *   H13S-3:  BCryptProcessMultiOperations streaming chunking & no throwing alloc on huge buffers/counts
 *   H13S-19: SystemFunction004/005 sf_ustring snapshot (no TOCTOU across validation)
 *   H13S-4:  dssenh CPEncrypt/CPDecrypt nothrow wiped buffers & off-lock guest copy in CPDecrypt
 *   H13S-5:  CryptSIP SipDepthGuard UnwindUndo across SEH unwind & off-lock sip_lock snapshots
 *   H13S-8:  CryptCloseAsyncHandle UnwindUndo on pfn_free SEH & CryptGetAsyncParam off-lock writes
 */
#define WIN32_LEAN_AND_MEAN
#define CMSG_SIGNER_ENCODE_INFO_HAS_CMS_FIELDS
#include <windows.h>
#include <wincrypt.h>
#include <mssip.h>
#include <bcrypt.h>
#ifndef BCRYPT_MULTI_FLAG
#define BCRYPT_MULTI_FLAG 0x00000040u
#endif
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

/* ================================================================== H13S-5: Custom SIP export */

static volatile LONG g_sip_raise = 0;
static volatile LONG g_sip_calls = 0;

typedef struct {
    DWORD cbSize;
    DWORD dwVersion;
    BOOL isMultiSign;
    DWORD dwFlags;
} SIP_CAP_SET_V3_T;

typedef struct {
    DWORD cbStruct;
    GUID *pgSubject;
    WCHAR *pwszDLLFileName;
    WCHAR *pwszMagicNumber;
    WCHAR *pwszIsFunctionName;
    WCHAR *pwszGetFuncName;
    WCHAR *pwszPutFuncName;
    WCHAR *pwszCreateFuncName;
    WCHAR *pwszVerifyFuncName;
    WCHAR *pwszRemoveFuncName;
    WCHAR *pwszIsFunctionNameFmt2;
    WCHAR *pwszGetCapFuncName;
} SIP_ADD_NEWPROVIDER_V2_T;

__declspec(dllexport) BOOL WINAPI CustomSipGetCaps1440(SIP_SUBJECTINFO *si, SIP_CAP_SET_V3_T *caps)
{
    (void)si;
    InterlockedIncrement(&g_sip_calls);
    if (g_sip_raise)
        RaiseException(0xE0001440u, 0, 0, NULL);
    if (caps) {
        caps->dwVersion = 0x1440u;
        caps->isMultiSign = TRUE;
        caps->dwFlags = 0x55u;
    }
    return TRUE;
}

typedef BOOL (WINAPI *pfn_CryptSIPGetCaps)(SIP_SUBJECTINFO *, SIP_CAP_SET_V3_T *);

struct sip_caps_arg {
    pfn_CryptSIPGetCaps fn;
    SIP_SUBJECTINFO *si;
    SIP_CAP_SET_V3_T *caps;
    BOOL ret;
    DWORD err;
};

static void call_sip_caps(void *p)
{
    struct sip_caps_arg *a = (struct sip_caps_arg *)p;
    SetLastError(0);
    a->ret = a->fn(a->si, a->caps);
    a->err = GetLastError();
}

struct sip_race_arg {
    void *page;
    volatile LONG stop;
};

static DWORD WINAPI sip_prot_thread(void *p)
{
    struct sip_race_arg *r = (struct sip_race_arg *)p;
    DWORD old = 0;
    while (!r->stop) {
        VirtualProtect(r->page, 4096, PAGE_NOACCESS, &old);
        VirtualProtect(r->page, 4096, PAGE_READWRITE, &old);
    }
    VirtualProtect(r->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

struct sip_load_arg {
    const GUID *g;
    SIP_DISPATCH_INFO *d;
};

static void call_sip_load(void *p)
{
    struct sip_load_arg *a = (struct sip_load_arg *)p;
    (void)CryptSIPLoad(a->g, 0, a->d);
}

static void test_h13s5_crypt_sip(void)
{
    HMODULE c32 = LoadLibraryW(L"crypt32.dll");
    CHECK(c32 != NULL, "LoadLibrary crypt32");
    if (!c32) return;
    pfn_CryptSIPGetCaps fnGetCaps = (pfn_CryptSIPGetCaps)GetProcAddress(c32, "CryptSIPGetCaps");
    CHECK(fnGetCaps != NULL, "GetProcAddress CryptSIPGetCaps");
    if (!fnGetCaps) return;

    WCHAR exe_path[MAX_PATH];
    DWORD plen = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    CHECK(plen > 0 && plen < MAX_PATH, "GetModuleFileNameW");

    HMODULE self = GetModuleHandleW(NULL);
    const WCHAR *fn_name = L"CustomSipGetCaps1440";
    if (!GetProcAddress(self, "CustomSipGetCaps1440") && GetProcAddress(self, "CustomSipGetCaps1440@8"))
        fn_name = L"CustomSipGetCaps1440@8";

    GUID g = { 0x14407A05u, 0x1234, 0x5678, { 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44 } };
    SIP_ADD_NEWPROVIDER_V2_T prov;
    memset(&prov, 0, sizeof prov);
    prov.cbStruct = sizeof prov;
    prov.pgSubject = &g;
    prov.pwszDLLFileName = exe_path;
    prov.pwszIsFunctionName = (WCHAR *)fn_name;
    prov.pwszGetFuncName = (WCHAR *)fn_name;
    prov.pwszPutFuncName = (WCHAR *)fn_name;
    prov.pwszCreateFuncName = (WCHAR *)fn_name;
    prov.pwszVerifyFuncName = (WCHAR *)fn_name;
    prov.pwszRemoveFuncName = (WCHAR *)fn_name;
    prov.pwszIsFunctionNameFmt2 = (WCHAR *)fn_name;
    prov.pwszGetCapFuncName = (WCHAR *)fn_name;
    CHECK(CryptSIPAddProvider((SIP_ADD_NEWPROVIDER *)&prov), "CryptSIPAddProvider err=%lu", (unsigned long)GetLastError());

    SIP_SUBJECTINFO si;
    memset(&si, 0, sizeof si);
    si.cbSize = sizeof si;
    si.pgSubjectType = &g;
    SIP_CAP_SET_V3_T caps;

    g_sip_calls = 0;
    g_sip_raise = 1;
    for (int i = 0; i < 6; i++) {
        memset(&caps, 0, sizeof caps);
        caps.cbSize = sizeof caps;
        struct sip_caps_arg a = { fnGetCaps, &si, &caps, FALSE, 0 };
        struct seh_ctx ctx = { 0 };
        int caught = seh_call(call_sip_caps, &a, &ctx);
        CHECK(caught == 1 && ctx.code == 0xE0001440u,
              "iter %d expected SEH 0xE0001440 caught=%d code=0x%lx ret=%d err=0x%lx",
              i, caught, (unsigned long)ctx.code, a.ret, (unsigned long)a.err);
    }
    CHECK(g_sip_calls == 6, "expected 6 custom GetCaps calls, got %ld", (long)g_sip_calls);

    g_sip_raise = 0;
    memset(&caps, 0, sizeof caps);
    caps.cbSize = sizeof caps;
    SetLastError(0);
    BOOL ok = fnGetCaps(&si, &caps);
    CHECK(ok && caps.dwVersion == 0x1440u && caps.dwFlags == 0x55u,
          "7th GetCaps after 6 SEH unwinds failed: ok=%d ver=0x%lx err=0x%lx",
          ok, (unsigned long)caps.dwVersion, (unsigned long)GetLastError());

    /* Off-lock race on CryptSIPLoad & CryptSIPGetCaps with VirtualProtect(PAGE_NOACCESS) */
    BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc sip page");
    if (page) {
        GUID *pg = (GUID *)page;
        SIP_DISPATCH_INFO *pdisp = (SIP_DISPATCH_INFO *)(page + 64);
        *pg = g;
        struct sip_race_arg ra = { page, 0 };
        HANDLE th = CreateThread(NULL, 0, sip_prot_thread, &ra, 0, NULL);
        DWORD t0 = GetTickCount();
        for (int i = 0; i < 400 && (GetTickCount() - t0) < 100; i++) {
            struct seh_ctx ctx = { 0 };
            struct sip_load_arg la = { pg, pdisp };
            __try_dummy:;
            (void)0;
            /* Ignore faults; must NEVER trigger tt_host_fault_fatal */
            DWORD old = 0;
            (void)old;
            seh_call(call_sip_load, &la, &ctx);
            SIP_SUBJECTINFO si2;
            memset(&si2, 0, sizeof si2);
            si2.cbSize = sizeof si2;
            si2.pgSubjectType = pg;
            SIP_CAP_SET_V3_T c2;
            memset(&c2, 0, sizeof c2);
            c2.cbSize = sizeof c2;
            struct sip_caps_arg ca = { fnGetCaps, &si2, &c2, FALSE, 0 };
            seh_call(call_sip_caps, &ca, &ctx);
        }
        InterlockedExchange(&ra.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualFree(page, 0, MEM_RELEASE);
    }

    CHECK(CryptSIPRemoveProvider(&g), "CryptSIPRemoveProvider err=%lu", (unsigned long)GetLastError());
}

/* ================================================================== H13S-8: CryptAsyncHandle */

typedef BOOL (WINAPI *pfn_CryptCreateAsyncHandle)(DWORD, PHCRYPTASYNC);
typedef BOOL (WINAPI *pfn_CryptCloseAsyncHandle)(HCRYPTASYNC);
typedef BOOL (WINAPI *pfn_CryptSetAsyncParam)(HCRYPTASYNC, LPSTR, LPVOID, PFN_CRYPT_ASYNC_PARAM_FREE_FUNC);
typedef BOOL (WINAPI *pfn_CryptGetAsyncParam)(HCRYPTASYNC, LPSTR, LPVOID *, PFN_CRYPT_ASYNC_PARAM_FREE_FUNC *);

static volatile LONG g_async_free_calls = 0;
static void WINAPI async_free_raise(LPSTR oid, LPVOID pv)
{
    (void)oid; (void)pv;
    InterlockedIncrement(&g_async_free_calls);
    RaiseException(0xE0001441u, 0, 0, NULL);
}

struct async_close_arg {
    pfn_CryptCloseAsyncHandle fn;
    HCRYPTASYNC h;
};

static void call_async_close(void *p)
{
    struct async_close_arg *a = (struct async_close_arg *)p;
    (void)a->fn(a->h);
}

struct async_get_arg {
    pfn_CryptGetAsyncParam fn;
    HCRYPTASYNC h;
    void **ppv;
    PFN_CRYPT_ASYNC_PARAM_FREE_FUNC *ppfn;
    BOOL ret;
    DWORD err;
};

static void call_async_get(void *p)
{
    struct async_get_arg *a = (struct async_get_arg *)p;
    SetLastError(0);
    a->ret = a->fn(a->h, (LPSTR)(ULONG_PTR)1, a->ppv, a->ppfn);
    a->err = GetLastError();
}

static DWORD WINAPI async_ro_thread(void *p)
{
    struct sip_race_arg *r = (struct sip_race_arg *)p;
    DWORD old = 0;
    while (!r->stop) {
        VirtualProtect(r->page, 4096, PAGE_READONLY, &old);
        VirtualProtect(r->page, 4096, PAGE_READWRITE, &old);
    }
    VirtualProtect(r->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_h13s8_async_param(void)
{
    HMODULE c32 = LoadLibraryW(L"crypt32.dll");
    if (!c32) return;
    pfn_CryptCreateAsyncHandle fnCreate = (pfn_CryptCreateAsyncHandle)GetProcAddress(c32, "CryptCreateAsyncHandle");
    pfn_CryptCloseAsyncHandle fnClose = (pfn_CryptCloseAsyncHandle)GetProcAddress(c32, "CryptCloseAsyncHandle");
    pfn_CryptSetAsyncParam fnSet = (pfn_CryptSetAsyncParam)GetProcAddress(c32, "CryptSetAsyncParam");
    pfn_CryptGetAsyncParam fnGet = (pfn_CryptGetAsyncParam)GetProcAddress(c32, "CryptGetAsyncParam");
    CHECK(fnCreate && fnClose && fnSet && fnGet, "Crypt*Async* exports");
    if (!fnCreate || !fnClose || !fnSet || !fnGet) return;

    /* 1. SEH unwind inside pfn_free during CryptCloseAsyncHandle must clean up h */
    g_async_free_calls = 0;
    for (int i = 0; i < 64; i++) {
        HCRYPTASYNC h = NULL;
        CHECK(fnCreate(0, &h) && h != NULL, "CryptCreateAsyncHandle iter %d", i);
        CHECK(fnSet(h, "1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16", (void *)(uintptr_t)(0x100 + i), async_free_raise),
              "CryptSetAsyncParam iter %d", i);
        struct async_close_arg a = { fnClose, h };
        struct seh_ctx ctx = { 0 };
        int caught = seh_call(call_async_close, &a, &ctx);
        CHECK(caught == 1 && ctx.code == 0xE0001441u, "async close SEH iter %d caught=%d code=0x%lx",
              i, caught, (unsigned long)ctx.code);
        /* Handle must already be closed/unregistered */
        SetLastError(0);
        CHECK(!fnClose(h) && GetLastError() == (DWORD)E_INVALIDARG, "double close after SEH");
    }
    CHECK(g_async_free_calls == 64, "async_free_raise calls=%ld", (long)g_async_free_calls);

    /* 2. Race CryptGetAsyncParam against VirtualProtect(PAGE_READONLY) -> never tt_host_fault_fatal */
    HCRYPTASYNC h = NULL;
    CHECK(fnCreate(0, &h) && h != NULL, "CryptCreateAsyncHandle race");
    CHECK(fnSet(h, (LPSTR)(ULONG_PTR)1, (void *)(uintptr_t)0xCAFEBABEu, NULL), "CryptSetAsyncParam race");
    BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc async page");
    if (page) {
        void **ppv = (void **)page;
        PFN_CRYPT_ASYNC_PARAM_FREE_FUNC *ppfn = (PFN_CRYPT_ASYNC_PARAM_FREE_FUNC *)(page + 16);
        struct sip_race_arg ra = { page, 0 };
        HANDLE th = CreateThread(NULL, 0, async_ro_thread, &ra, 0, NULL);
        DWORD t0 = GetTickCount();
        for (int i = 0; i < 600 && (GetTickCount() - t0) < 100; i++) {
            struct async_get_arg ga = { fnGet, h, ppv, ppfn, FALSE, 0 };
            struct seh_ctx ctx = { 0 };
            seh_call(call_async_get, &ga, &ctx);
        }
        InterlockedExchange(&ra.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        void *out_v = NULL;
        PFN_CRYPT_ASYNC_PARAM_FREE_FUNC out_f = NULL;
        CHECK(fnGet(h, (LPSTR)(ULONG_PTR)1, &out_v, &out_f) && out_v == (void *)(uintptr_t)0xCAFEBABEu,
              "CryptGetAsyncParam post-race ok");
        VirtualFree(page, 0, MEM_RELEASE);
    }
    CHECK(fnClose(h), "CryptCloseAsyncHandle race");
}

/* ================================================================== H13S-12: signer_index_of */

static void test_h13s12_signer_index_of(void)
{
    HCRYPTPROV prov = 0;
    CHECK(CryptAcquireContextA(&prov, NULL, MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES, CRYPT_VERIFYCONTEXT),
          "CryptAcquireContext err=0x%lx", (unsigned long)GetLastError());
    if (!prov) return;

    HCRYPTKEY key = 0;
    CHECK(CryptGenKey(prov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &key),
          "CryptGenKey err=0x%lx", (unsigned long)GetLastError());
    if (!key) { CryptReleaseContext(prov, 0); return; }

    DWORD spki_cb = 0;
    CHECK(CryptExportPublicKeyInfo(prov, AT_SIGNATURE, X509_ASN_ENCODING, NULL, &spki_cb), "ExportPubKey size");
    CERT_PUBLIC_KEY_INFO *spki = (CERT_PUBLIC_KEY_INFO *)calloc(1, spki_cb);
    CHECK(spki && CryptExportPublicKeyInfo(prov, AT_SIGNATURE, X509_ASN_ENCODING, spki, &spki_cb), "ExportPubKey");

    BYTE ski_val[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    BYTE ski_der[10] = { 0x04, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    BYTE dummy_issuer[4] = { 0x30, 0x02, 0x31, 0x00 };
    BYTE dummy_serial[2] = { 0x01, 0x02 };

    CERT_INFO signer_ci;
    memset(&signer_ci, 0, sizeof signer_ci);
    signer_ci.Issuer.cbData = sizeof dummy_issuer;
    signer_ci.Issuer.pbData = dummy_issuer;
    signer_ci.SerialNumber.cbData = sizeof dummy_serial;
    signer_ci.SerialNumber.pbData = dummy_serial;
    if (spki) signer_ci.SubjectPublicKeyInfo = *spki;

    CMSG_SIGNER_ENCODE_INFO sei;
    memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei;
    sei.pCertInfo = &signer_ci;
    sei.hCryptProv = prov;
    sei.dwKeySpec = AT_SIGNATURE;
    sei.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    sei.SignerId.dwIdChoice = CERT_ID_KEY_IDENTIFIER;
    sei.SignerId.KeyId.cbData = sizeof ski_val;
    sei.SignerId.KeyId.pbData = ski_val;

    CMSG_SIGNED_ENCODE_INFO sinfo;
    memset(&sinfo, 0, sizeof sinfo);
    sinfo.cbSize = sizeof sinfo;
    sinfo.cSigners = 1;
    sinfo.rgSigners = &sei;

    const DWORD ENC = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    const BYTE msg_body[] = "hello-h13s12";
    HCRYPTMSG hm = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sinfo, NULL, NULL);
    CHECK(hm != NULL, "CryptMsgOpenToEncode SKI err=0x%lx", (unsigned long)GetLastError());
    if (hm) {
        CHECK(CryptMsgUpdate(hm, msg_body, sizeof msg_body - 1, TRUE), "CryptMsgUpdate encode");
        DWORD cb = 0;
        CHECK(CryptMsgGetParam(hm, CMSG_CONTENT_PARAM, 0, NULL, &cb) && cb > 0, "CryptMsgGetParam size");
        BYTE *der = (BYTE *)malloc(cb);
        CHECK(der && CryptMsgGetParam(hm, CMSG_CONTENT_PARAM, 0, der, &cb), "CryptMsgGetParam");
        CryptMsgClose(hm);

        if (der) {
            HCRYPTMSG hd = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
            CHECK(hd && CryptMsgUpdate(hd, der, cb, TRUE), "CryptMsgDecode SKI");
            if (hd) {
                /* Case A: extension with pszObjId == NULL (crashed before fix!) */
                CERT_EXTENSION bad_ext;
                memset(&bad_ext, 0, sizeof bad_ext);
                bad_ext.pszObjId = NULL;
                CERT_INFO bad_ci = signer_ci;
                bad_ci.cExtension = 1;
                bad_ci.rgExtension = &bad_ext;
                SetLastError(0);
                CHECK(!CryptMsgControl(hd, 0, CMSG_CTRL_VERIFY_SIGNATURE, &bad_ci) &&
                      GetLastError() == (DWORD)CRYPT_E_SIGNER_NOT_FOUND,
                      "NULL pszObjId should return CRYPT_E_SIGNER_NOT_FOUND err=0x%lx", (unsigned long)GetLastError());

                /* Case B: cExtension > 0 with rgExtension == NULL */
                bad_ci.cExtension = 2;
                bad_ci.rgExtension = NULL;
                SetLastError(0);
                CHECK(!CryptMsgControl(hd, 0, CMSG_CTRL_VERIFY_SIGNATURE, &bad_ci) &&
                      GetLastError() == (DWORD)CRYPT_E_SIGNER_NOT_FOUND,
                      "NULL rgExtension should return CRYPT_E_SIGNER_NOT_FOUND err=0x%lx", (unsigned long)GetLastError());

                /* Case C: ext[0].pszObjId == NULL followed by matching SKI ext[1] -> succeeds! */
                CERT_EXTENSION exts[2];
                memset(exts, 0, sizeof exts);
                exts[0].pszObjId = NULL;
                exts[1].pszObjId = (LPSTR)"2.5.29.14";
                exts[1].Value.cbData = sizeof ski_der;
                exts[1].Value.pbData = ski_der;
                bad_ci.cExtension = 2;
                bad_ci.rgExtension = exts;
                CHECK(CryptMsgControl(hd, 0, CMSG_CTRL_VERIFY_SIGNATURE, &bad_ci),
                      "SKI after NULL pszObjId should verify err=0x%lx", (unsigned long)GetLastError());

                CryptMsgClose(hd);
            }
            free(der);
        }
    }

    /* Case D: Issuer/Serial signer with NULL Issuer.pbData -> no crash */
    sei.SignerId.dwIdChoice = 0;
    hm = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sinfo, NULL, NULL);
    if (hm) {
        DWORD cb = 0;
        if (CryptMsgUpdate(hm, msg_body, sizeof msg_body - 1, TRUE) &&
            CryptMsgGetParam(hm, CMSG_CONTENT_PARAM, 0, NULL, &cb) && cb > 0) {
            BYTE *der = (BYTE *)malloc(cb);
            if (der && CryptMsgGetParam(hm, CMSG_CONTENT_PARAM, 0, der, &cb)) {
                HCRYPTMSG hd = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
                if (hd && CryptMsgUpdate(hd, der, cb, TRUE)) {
                    CERT_INFO bad_ci = signer_ci;
                    bad_ci.Issuer.pbData = NULL;
                    SetLastError(0);
                    CHECK(!CryptMsgControl(hd, 0, CMSG_CTRL_VERIFY_SIGNATURE, &bad_ci) &&
                          GetLastError() == (DWORD)CRYPT_E_SIGNER_NOT_FOUND,
                          "NULL Issuer.pbData err=0x%lx", (unsigned long)GetLastError());
                }
                if (hd) CryptMsgClose(hd);
            }
            free(der);
        }
        CryptMsgClose(hm);
    }

    free(spki);
    CryptDestroyKey(key);
    CryptReleaseContext(prov, 0);
}

/* ================================================================== H13S-3: BCryptProcessMultiOperations */

typedef struct {
    ULONG iHash;
    ULONG hashOperation;
    PUCHAR pbBuffer;
    ULONG cbBuffer;
} BCRYPT_MULTI_HASH_OP_T;

typedef NTSTATUS (WINAPI *pfn_BCryptCreateMultiHash)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, ULONG, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pfn_BCryptProcessMultiOperations)(BCRYPT_HANDLE, ULONG, PVOID, ULONG, ULONG);

static void test_h13s3_bcrypt_multi(void)
{
    HMODULE bc = LoadLibraryW(L"bcrypt.dll");
    CHECK(bc != NULL, "LoadLibrary bcrypt");
    if (!bc) return;
    pfn_BCryptCreateMultiHash fnCreateMulti = (pfn_BCryptCreateMultiHash)GetProcAddress(bc, "BCryptCreateMultiHash");
    pfn_BCryptProcessMultiOperations fnProcMulti = (pfn_BCryptProcessMultiOperations)GetProcAddress(bc, "BCryptProcessMultiOperations");
    CHECK(fnCreateMulti && fnProcMulti, "BCrypt multi-hash exports");
    if (!fnCreateMulti || !fnProcMulti) return;

    BCRYPT_ALG_HANDLE alg = NULL;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_MULTI_FLAG);
    CHECK(st == 0 && alg != NULL, "BCryptOpenAlgorithmProvider MULTI st=0x%lx", (unsigned long)st);
    if (st != 0 || !alg) return;

    BCRYPT_HASH_HANDLE mh = NULL;
    st = fnCreateMulti(alg, &mh, 2, NULL, 0, NULL, 0, 0);
    CHECK(st == 0 && mh != NULL, "BCryptCreateMultiHash st=0x%lx", (unsigned long)st);
    if (st != 0 || !mh) { BCryptCloseAlgorithmProvider(alg, 0); return; }

    /* 2 MiB buffer parity with single-shot BCryptHashData */
    const ULONG big_sz = 2u * 1024u * 1024u + 137u;
    BYTE *big = (BYTE *)malloc(big_sz);
    CHECK(big != NULL, "malloc 2MiB");
    if (big) {
        for (ULONG i = 0; i < big_sz; i++) big[i] = (BYTE)((i * 31u + 7u) & 0xFFu);

        BYTE d0[32] = { 0 }, d1[32] = { 0 }, ref0[32] = { 0 }, ref1[32] = { 0 };
        BCRYPT_MULTI_HASH_OP_T ops[5];
        ops[0].iHash = 0; ops[0].hashOperation = 1 /* HASH_DATA */; ops[0].pbBuffer = big; ops[0].cbBuffer = big_sz;
        ops[1].iHash = 1; ops[1].hashOperation = 1 /* HASH_DATA */; ops[1].pbBuffer = NULL; ops[1].cbBuffer = 0;
        ops[2].iHash = 1; ops[2].hashOperation = 1 /* HASH_DATA */; ops[2].pbBuffer = big + 17; ops[2].cbBuffer = 70000;
        ops[3].iHash = 0; ops[3].hashOperation = 2 /* FINISH */;    ops[3].pbBuffer = d0;  ops[3].cbBuffer = 32;
        ops[4].iHash = 1; ops[4].hashOperation = 2 /* FINISH */;    ops[4].pbBuffer = d1;  ops[4].cbBuffer = 32;

        st = fnProcMulti(mh, 1 /* BCRYPT_OPERATION_TYPE_HASH */, ops, sizeof ops, 0);
        CHECK(st == 0, "BCryptProcessMultiOperations 2MiB st=0x%lx", (unsigned long)st);

        BCRYPT_ALG_HANDLE sal = NULL;
        BCRYPT_HASH_HANDLE sh0 = NULL, sh1 = NULL;
        CHECK(BCryptOpenAlgorithmProvider(&sal, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0, "open single sha256");
        if (sal) {
            CHECK(BCryptCreateHash(sal, &sh0, NULL, 0, NULL, 0, 0) == 0 &&
                  BCryptHashData(sh0, big, big_sz, 0) == 0 &&
                  BCryptFinishHash(sh0, ref0, 32, 0) == 0, "ref hash 0");
            CHECK(BCryptCreateHash(sal, &sh1, NULL, 0, NULL, 0, 0) == 0 &&
                  BCryptHashData(sh1, big + 17, 70000, 0) == 0 &&
                  BCryptFinishHash(sh1, ref1, 32, 0) == 0, "ref hash 1");
            if (sh0) BCryptDestroyHash(sh0);
            if (sh1) BCryptDestroyHash(sh1);
            BCryptCloseAlgorithmProvider(sal, 0);
        }
        CHECK(memcmp(d0, ref0, 32) == 0, "multi-hash 2MiB digest parity");
        CHECK(memcmp(d1, ref1, 32) == 0, "multi-hash 0+70000B digest parity");

        /* Oversized cbOperations & oversized op.cbBuffer must fail cleanly without abort */
        ULONG huge_cb = (0x7FFFF000u / (ULONG)sizeof(BCRYPT_MULTI_HASH_OP_T)) * (ULONG)sizeof(BCRYPT_MULTI_HASH_OP_T);
        st = fnProcMulti(mh, 1, ops, huge_cb, 0);
        CHECK(st == (NTSTATUS)0xC000000Du, "oversized cbOperations st=0x%lx", (unsigned long)st);

        BCRYPT_MULTI_HASH_OP_T bad_op = { 0, 1, big, 0x7FFFFFFFu };
        st = fnProcMulti(mh, 1, &bad_op, sizeof bad_op, 0);
        CHECK(st == (NTSTATUS)0xC000000Du, "oversized op.cbBuffer st=0x%lx", (unsigned long)st);
        free(big);
    }

    BCryptDestroyHash(mh);
    BCryptCloseAlgorithmProvider(alg, 0);
}

/* ================================================================== H13S-19: SystemFunction004/005 */

typedef struct {
    DWORD Length;
    DWORD MaximumLength;
    BYTE *Buffer;
} SF_USTRING;

typedef NTSTATUS (WINAPI *pfn_SF004)(const SF_USTRING *, const SF_USTRING *, SF_USTRING *);

struct sf_race_state {
    SF_USTRING in;
    SF_USTRING key;
    SF_USTRING out;
    BYTE *valid_in;
    BYTE *valid_out;
    BYTE *noaccess;
    volatile LONG stop;
};

static DWORD WINAPI sf_mutator_thread(void *p)
{
    struct sf_race_state *s = (struct sf_race_state *)p;
    DWORD iter = 0;
    while (!s->stop) {
        if (iter & 1) {
            s->in.Buffer = s->noaccess;
            s->out.Buffer = s->noaccess;
        } else {
            s->in.Buffer = s->valid_in;
            s->out.Buffer = s->valid_out;
        }
        iter++;
    }
    s->in.Buffer = s->valid_in;
    s->out.Buffer = s->valid_out;
    return 0;
}

struct sf_call_arg {
    pfn_SF004 fn;
    SF_USTRING *in;
    SF_USTRING *key;
    SF_USTRING *out;
    NTSTATUS st;
};

static void call_sf(void *p)
{
    struct sf_call_arg *a = (struct sf_call_arg *)p;
    a->st = a->fn(a->in, a->key, a->out);
}

static void test_h13s19_sf004_005(void)
{
    HMODULE cb = LoadLibraryW(L"cryptbase.dll");
    CHECK(cb != NULL, "LoadLibrary cryptbase");
    if (!cb) return;
    pfn_SF004 fn004 = (pfn_SF004)GetProcAddress(cb, "SystemFunction004");
    pfn_SF004 fn005 = (pfn_SF004)GetProcAddress(cb, "SystemFunction005");
    CHECK(fn004 && fn005, "SystemFunction004/005 exports");
    if (!fn004 || !fn005) return;

    /* Functional round-trip including overlap */
    BYTE key_b[7] = { 'k', 'e', 'y', '1', '2', '3', '4' };
    BYTE pt[13] = "HelloWorld123";
    BYTE buf[64] = { 0 };
    memcpy(buf, pt, 13);
    SF_USTRING k = { 7, 7, key_b };
    SF_USTRING in = { 13, 64, buf };
    SF_USTRING out = { 0, 64, buf };
    NTSTATUS st = fn004(&in, &k, &out);
    CHECK(st == 0 && out.Length == 24, "SF004 overlap st=0x%lx len=%lu", (unsigned long)st, (unsigned long)out.Length);
    BYTE dec[64] = { 0 };
    SF_USTRING dec_u = { 0, 64, dec };
    st = fn005(&out, &k, &dec_u);
    CHECK(st == 0 && dec_u.Length == 13 && memcmp(dec, pt, 13) == 0,
          "SF005 round-trip st=0x%lx len=%lu", (unsigned long)st, (unsigned long)dec_u.Length);

    /* TOCTOU race: mutating in.Buffer / out.Buffer to PAGE_NOACCESS must NEVER fault */
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc noaccess");
    if (noacc) {
        BYTE vin[64], vout[64];
        memcpy(vin, out.Buffer, out.Length);
        struct sf_race_state rs;
        memset(&rs, 0, sizeof rs);
        rs.in.Length = 13; rs.in.MaximumLength = 64; rs.in.Buffer = vin;
        rs.key = k;
        rs.out.Length = 0; rs.out.MaximumLength = 64; rs.out.Buffer = vout;
        rs.valid_in = vin; rs.valid_out = vout; rs.noaccess = noacc;

        HANDLE th = CreateThread(NULL, 0, sf_mutator_thread, &rs, 0, NULL);
        DWORD t0 = GetTickCount();
        LONG faults = 0;
        for (int i = 0; i < 4000 && (GetTickCount() - t0) < 100; i++) {
            struct sf_call_arg a = { (i & 1) ? fn005 : fn004, &rs.in, &rs.key, &rs.out, 0 };
            struct seh_ctx ctx = { 0 };
            if (seh_call(call_sf, &a, &ctx)) faults++;
        }
        InterlockedExchange(&rs.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(faults == 0, "SF004/005 TOCTOU caused %ld SEH faults", (long)faults);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
}

/* ================================================================== H13S-4: dssenh CPEncrypt/CPDecrypt */

typedef struct {
    DWORD Version;
    void *FuncVerifyImage;
    void *FuncReturnhWnd;
    DWORD dwProvType;
    BYTE *pbContextInfo;
    DWORD cbContextInfo;
    const char *pszProvName;
} VTABLE_PROV_STRUC_A_;

typedef BOOL (WINAPI *pfn_CPAcquireContext)(HCRYPTPROV *, const char *, DWORD, const VTABLE_PROV_STRUC_A_ *);
typedef BOOL (WINAPI *pfn_CPReleaseContext)(HCRYPTPROV, DWORD);
typedef BOOL (WINAPI *pfn_CPGenKey)(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *);
typedef BOOL (WINAPI *pfn_CPDestroyKey)(HCRYPTPROV, HCRYPTKEY);
typedef BOOL (WINAPI *pfn_CPEncrypt)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *pfn_CPDecrypt)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *);

struct dss_dec_arg {
    pfn_CPDecrypt fn;
    HCRYPTPROV prov;
    HCRYPTKEY key;
    BYTE *buf;
    DWORD len;
};

static void call_dss_dec(void *p)
{
    struct dss_dec_arg *a = (struct dss_dec_arg *)p;
    DWORD l = a->len;
    (void)a->fn(a->prov, a->key, 0, TRUE, 0, a->buf, &l);
}

struct dss_enc_arg {
    pfn_CPEncrypt fn;
    HCRYPTPROV prov;
    HCRYPTKEY key;
    BYTE *buf;
    DWORD len;
    DWORD buflen;
};

static void call_dss_enc(void *p)
{
    struct dss_enc_arg *a = (struct dss_enc_arg *)p;
    DWORD l = a->len;
    (void)a->fn(a->prov, a->key, 0, TRUE, 0, a->buf, &l, a->buflen);
}

static void test_h13s4_dssenh(void)
{
    HMODULE hmod = LoadLibraryW(L"dssenh.dll");
    CHECK(hmod != NULL, "LoadLibrary dssenh");
    if (!hmod) return;

    pfn_CPAcquireContext pAcq = (pfn_CPAcquireContext)GetProcAddress(hmod, "CPAcquireContext");
    pfn_CPReleaseContext pRel = (pfn_CPReleaseContext)GetProcAddress(hmod, "CPReleaseContext");
    pfn_CPGenKey pGen = (pfn_CPGenKey)GetProcAddress(hmod, "CPGenKey");
    pfn_CPDestroyKey pDes = (pfn_CPDestroyKey)GetProcAddress(hmod, "CPDestroyKey");
    pfn_CPEncrypt pEnc = (pfn_CPEncrypt)GetProcAddress(hmod, "CPEncrypt");
    pfn_CPDecrypt pDec = (pfn_CPDecrypt)GetProcAddress(hmod, "CPDecrypt");
    CHECK(pAcq && pRel && pGen && pDes && pEnc && pDec, "dssenh exports");
    if (!pAcq || !pRel || !pGen || !pDes || !pEnc || !pDec) return;

    HCRYPTPROV prov = 0;
    VTABLE_PROV_STRUC_A_ vt;
    memset(&vt, 0, sizeof vt);
    vt.Version = 3;
    vt.dwProvType = PROV_DSS_DH;
    CHECK(pAcq(&prov, NULL, CRYPT_VERIFYCONTEXT, &vt) && prov, "CPAcquireContext");
    if (!prov) return;

    HCRYPTKEY key = 0;
    CHECK(pGen(prov, CALG_3DES, 0, &key) && key, "CPGenKey 3DES");
    if (!key) { pRel(prov, 0); return; }

    /* Normal round-trip */
    BYTE data[64];
    memcpy(data, "dssenh-h13s4-plaintext", 22);
    DWORD dlen = 22;
    CHECK(pEnc(prov, key, 0, TRUE, 0, data, &dlen, sizeof data) && dlen == 24,
          "CPEncrypt normal dlen=%lu err=0x%lx", (unsigned long)dlen, (unsigned long)GetLastError());
    BYTE ct[64];
    memcpy(ct, data, dlen);
    DWORD ct_len = dlen;
    CHECK(pDec(prov, key, 0, TRUE, 0, data, &dlen) && dlen == 22 && memcmp(data, "dssenh-h13s4-plaintext", 22) == 0,
          "CPDecrypt normal dlen=%lu err=0x%lx", (unsigned long)dlen, (unsigned long)GetLastError());

    /* H20-S5-28 (coordinator-cleared): uncapped 1 GiB size query succeeds; genuine DWORD overflow -> NTE_BAD_LEN;
     * short stack buffer with 1 GiB length -> ERROR_INVALID_PARAMETER */
    DWORD huge_len = 0x40000000u;
    SetLastError(0);
    CHECK(pEnc(prov, key, 0, TRUE, 0, NULL, &huge_len, 0) && huge_len == 0x40000008u,
          "CPEncrypt 1GiB size query sz=0x%lx err=0x%lx", (unsigned long)huge_len, (unsigned long)GetLastError());
    huge_len = 0xFFFFFFF8u;
    SetLastError(0);
    CHECK(!pEnc(prov, key, 0, TRUE, 0, NULL, &huge_len, 0) && GetLastError() == (DWORD)NTE_BAD_LEN,
          "CPEncrypt DWORD overflow NTE_BAD_LEN err=0x%lx", (unsigned long)GetLastError());
    huge_len = 0x40000000u;
    SetLastError(0);
    CHECK(!pEnc(prov, key, 0, TRUE, 0, data, &huge_len, 0x40000010u) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CPEncrypt short buf 1GiB ERROR_INVALID_PARAMETER err=0x%lx", (unsigned long)GetLastError());
    huge_len = 0x40000000u;
    SetLastError(0);
    CHECK(!pDec(prov, key, 0, TRUE, 0, data, &huge_len) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CPDecrypt short buf 1GiB ERROR_INVALID_PARAMETER err=0x%lx", (unsigned long)GetLastError());

    /* Concurrent VirtualProtect(PAGE_NOACCESS) race on CPDecrypt & CPEncrypt -> no fatal fault / no leak / key usable */
    BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc dss page");
    if (page) {
        memcpy(page, ct, ct_len);
        struct sip_race_arg ra = { page, 0 };
        HANDLE th = CreateThread(NULL, 0, sip_prot_thread, &ra, 0, NULL);
        DWORD t0 = GetTickCount();
        for (int i = 0; i < 600 && (GetTickCount() - t0) < 100; i++) {
            struct seh_ctx ctx = { 0 };
            if (i & 1) {
                struct dss_dec_arg da = { pDec, prov, key, page, ct_len };
                seh_call(call_dss_dec, &da, &ctx);
            } else {
                struct dss_enc_arg ea = { pEnc, prov, key, page, 16, 64 };
                seh_call(call_dss_enc, &ea, &ctx);
            }
        }
        InterlockedExchange(&ra.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* Key still works cleanly after race (no stuck CallLock or wedged state) */
    memcpy(data, "after-race-ok!!", 15);
    dlen = 15;
    CHECK(pEnc(prov, key, 0, TRUE, 0, data, &dlen, sizeof data) && dlen == 16, "post-race CPEncrypt");
    CHECK(pDec(prov, key, 0, TRUE, 0, data, &dlen) && dlen == 15 && memcmp(data, "after-race-ok!!", 15) == 0,
          "post-race CPDecrypt");

    pDes(prov, key);
    pRel(prov, 0);
}

/* ================================================================== H13S-1: CryptMsgCalculateEncodedLength */

static void test_h13s1_calc_encoded_length(void)
{
    const DWORD ENC = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

    /* 1. CMSG_DATA analytical parity & huge sizes (would std::terminate() before fix!) */
    CHECK(CryptMsgCalculateEncodedLength(ENC, CMSG_BARE_CONTENT_FLAG, CMSG_DATA, NULL, NULL, 0) == 2, "DATA bare 0");
    CHECK(CryptMsgCalculateEncodedLength(ENC, CMSG_BARE_CONTENT_FLAG, CMSG_DATA, NULL, NULL, 3) == 5, "DATA bare 3");
    CHECK(CryptMsgCalculateEncodedLength(ENC, 0, CMSG_DATA, NULL, NULL, 300) == 4 + 11 + 4 + 4 + 300, "DATA 300");

    /* 0x7FFFFFFF: bare = 6 + 0x7FFFFFFF = 0x80000005; full = 6 + 11 + 6 + 0x80000005 = 0x8000001C */
    DWORD l_bare_max = CryptMsgCalculateEncodedLength(ENC, CMSG_BARE_CONTENT_FLAG, CMSG_DATA, NULL, NULL, 0x7FFFFFFFu);
    CHECK(l_bare_max == 0x80000005u, "DATA bare 0x7FFFFFFF got=0x%lx", (unsigned long)l_bare_max);
    DWORD l_full_max = CryptMsgCalculateEncodedLength(ENC, 0, CMSG_DATA, NULL, NULL, 0x7FFFFFFFu);
    CHECK(l_full_max == 0x8000001Cu, "DATA full 0x7FFFFFFF got=0x%lx", (unsigned long)l_full_max);

    /* 0xFFFFFFFF overflows 32-bit DWORD -> must return 0 with ERROR_NOT_ENOUGH_MEMORY, NEVER abort */
    SetLastError(0);
    DWORD l_ovf = CryptMsgCalculateEncodedLength(ENC, 0, CMSG_DATA, NULL, NULL, 0xFFFFFFFFu);
    CHECK(l_ovf == 0 && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
          "DATA 0xFFFFFFFF overflow len=%lu err=%lu", (unsigned long)l_ovf, (unsigned long)GetLastError());

    /* 2. CMSG_HASHED parity against actual encoded message + huge size */
    CMSG_HASHED_ENCODE_INFO hei;
    memset(&hei, 0, sizeof hei);
    hei.cbSize = sizeof hei;
    hei.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;

    DWORD test_lens[] = { 0, 17, 300 };
    for (int i = 0; i < 3; i++) {
        DWORD n = test_lens[i];
        BYTE buf[300];
        memset(buf, 0x42, sizeof buf);
        for (int bare = 0; bare < 2; bare++) {
            for (int det = 0; det < 2; det++) {
                DWORD fl = (bare ? CMSG_BARE_CONTENT_FLAG : 0) | (det ? CMSG_DETACHED_FLAG : 0);
                DWORD calc = CryptMsgCalculateEncodedLength(ENC, fl, CMSG_HASHED, &hei, NULL, n);
                HCRYPTMSG hm = CryptMsgOpenToEncode(ENC, det ? CMSG_DETACHED_FLAG : 0, CMSG_HASHED, &hei, NULL, NULL);
                DWORD actual = 0;
                CHECK(hm && CryptMsgUpdate(hm, buf, n, TRUE) &&
                      CryptMsgGetParam(hm, bare ? CMSG_BARE_CONTENT_PARAM : CMSG_CONTENT_PARAM, 0, NULL, &actual),
                      "HASHED encode n=%lu bare=%d det=%d", (unsigned long)n, bare, det);
                if (hm) CryptMsgClose(hm);
                CHECK(calc == actual, "HASHED calc=%lu != actual=%lu (n=%lu bare=%d det=%d)",
                      (unsigned long)calc, (unsigned long)actual, (unsigned long)n, bare, det);
            }
        }
    }
    DWORD h_big = CryptMsgCalculateEncodedLength(ENC, 0, CMSG_HASHED, &hei, NULL, 0x7FFFFFFFu);
    CHECK(h_big > 0x80000000u, "HASHED 0x7FFFFFFF len=0x%lx", (unsigned long)h_big);
    SetLastError(0);
    CHECK(CryptMsgCalculateEncodedLength(ENC, 0, CMSG_HASHED, &hei, NULL, 0xFFFFFFFFu) == 0 &&
          GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "HASHED 0xFFFFFFFF overflow");

    /* 3. CMSG_SIGNED parity against actual encoded message + huge size */
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    if (CryptAcquireContextA(&prov, NULL, MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) &&
        CryptGenKey(prov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &key)) {
        BYTE iss[4] = { 0x30, 0x02, 0x31, 0x00 };
        BYTE ser[2] = { 0x05, 0x06 };
        CERT_INFO ci;
        memset(&ci, 0, sizeof ci);
        ci.Issuer.cbData = sizeof iss; ci.Issuer.pbData = iss;
        ci.SerialNumber.cbData = sizeof ser; ci.SerialNumber.pbData = ser;

        CMSG_SIGNER_ENCODE_INFO sei;
        memset(&sei, 0, sizeof sei);
        sei.cbSize = sizeof sei;
        sei.pCertInfo = &ci;
        sei.hCryptProv = prov;
        sei.dwKeySpec = AT_SIGNATURE;
        sei.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;

        CMSG_SIGNED_ENCODE_INFO si;
        memset(&si, 0, sizeof si);
        si.cbSize = sizeof si;
        si.cSigners = 1;
        si.rgSigners = &sei;

        for (int i = 0; i < 3; i++) {
            DWORD n = test_lens[i];
            BYTE buf[300];
            memset(buf, 0x55, sizeof buf);
            for (int bare = 0; bare < 2; bare++) {
                for (int det = 0; det < 2; det++) {
                    DWORD fl = (bare ? CMSG_BARE_CONTENT_FLAG : 0) | (det ? CMSG_DETACHED_FLAG : 0);
                    DWORD calc = CryptMsgCalculateEncodedLength(ENC, fl, CMSG_SIGNED, &si, NULL, n);
                    HCRYPTMSG hm = CryptMsgOpenToEncode(ENC, det ? CMSG_DETACHED_FLAG : 0, CMSG_SIGNED, &si, NULL, NULL);
                    DWORD actual = 0;
                    CHECK(hm && CryptMsgUpdate(hm, buf, n, TRUE) &&
                          CryptMsgGetParam(hm, bare ? CMSG_BARE_CONTENT_PARAM : CMSG_CONTENT_PARAM, 0, NULL, &actual),
                          "SIGNED encode n=%lu bare=%d det=%d", (unsigned long)n, bare, det);
                    if (hm) CryptMsgClose(hm);
                    CHECK(calc == actual, "SIGNED calc=%lu != actual=%lu (n=%lu bare=%d det=%d)",
                          (unsigned long)calc, (unsigned long)actual, (unsigned long)n, bare, det);
                }
            }
        }
        DWORD s_big = CryptMsgCalculateEncodedLength(ENC, 0, CMSG_SIGNED, &si, NULL, 0x7FFFFFFFu);
        CHECK(s_big > 0x80000000u, "SIGNED 0x7FFFFFFF len=0x%lx", (unsigned long)s_big);
        SetLastError(0);
        CHECK(CryptMsgCalculateEncodedLength(ENC, 0, CMSG_SIGNED, &si, NULL, 0xFFFFFFFFu) == 0 &&
              GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "SIGNED 0xFFFFFFFF overflow");

        /* 4. CMSG_ENVELOPED (AES-128-CBC and RC4) parity against actual + huge size */
        DWORD spki_cb = 0;
        if (CryptExportPublicKeyInfo(prov, AT_SIGNATURE, X509_ASN_ENCODING, NULL, &spki_cb)) {
            CERT_PUBLIC_KEY_INFO *spki = (CERT_PUBLIC_KEY_INFO *)calloc(1, spki_cb);
            if (spki && CryptExportPublicKeyInfo(prov, AT_SIGNATURE, X509_ASN_ENCODING, spki, &spki_cb)) {
                ci.SubjectPublicKeyInfo = *spki;
                PCERT_INFO recip = &ci;
                const char *ciphers[2] = { szOID_NIST_AES128_CBC, szOID_RSA_RC4 };
                DWORD env_lens[4] = { 0, 15, 16, 300 };
                for (int ci_idx = 0; ci_idx < 2; ci_idx++) {
                    CMSG_ENVELOPED_ENCODE_INFO eei;
                    memset(&eei, 0, sizeof eei);
                    eei.cbSize = sizeof eei;
                    eei.ContentEncryptionAlgorithm.pszObjId = (LPSTR)ciphers[ci_idx];
                    eei.cRecipients = 1;
                    eei.rgpRecipients = &recip;

                    for (int li = 0; li < 4; li++) {
                        DWORD n = env_lens[li];
                        BYTE buf[300];
                        memset(buf, 0x33, sizeof buf);
                        for (int bare = 0; bare < 2; bare++) {
                            for (int det = 0; det < 2; det++) {
                                DWORD fl = (bare ? CMSG_BARE_CONTENT_FLAG : 0) | (det ? CMSG_DETACHED_FLAG : 0);
                                DWORD calc = CryptMsgCalculateEncodedLength(ENC, fl, CMSG_ENVELOPED, &eei, NULL, n);
                                HCRYPTMSG hm = CryptMsgOpenToEncode(ENC, det ? CMSG_DETACHED_FLAG : 0, CMSG_ENVELOPED, &eei, NULL, NULL);
                                DWORD actual = 0;
                                CHECK(hm && CryptMsgUpdate(hm, buf, n, TRUE) &&
                                      CryptMsgGetParam(hm, bare ? CMSG_BARE_CONTENT_PARAM : CMSG_CONTENT_PARAM, 0, NULL, &actual),
                                      "ENVELOPED encode alg=%d n=%lu bare=%d det=%d", ci_idx, (unsigned long)n, bare, det);
                                if (hm) CryptMsgClose(hm);
                                CHECK(calc == actual, "ENVELOPED calc=%lu != actual=%lu (alg=%d n=%lu bare=%d det=%d)",
                                      (unsigned long)calc, (unsigned long)actual, ci_idx, (unsigned long)n, bare, det);
                            }
                        }
                    }
                    DWORD e_big = CryptMsgCalculateEncodedLength(ENC, 0, CMSG_ENVELOPED, &eei, NULL, 0x7FFFFFFFu);
                    CHECK(e_big > 0x80000000u, "ENVELOPED alg=%d 0x7FFFFFFF len=0x%lx", ci_idx, (unsigned long)e_big);
                    SetLastError(0);
                    CHECK(CryptMsgCalculateEncodedLength(ENC, 0, CMSG_ENVELOPED, &eei, NULL, 0xFFFFFFFFu) == 0 &&
                          GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "ENVELOPED alg=%d 0xFFFFFFFF overflow", ci_idx);
                }
            }
            free(spki);
        }
    }
    if (key) CryptDestroyKey(key);
    if (prov) CryptReleaseContext(prov, 0);
}

int main(void)
{
    test_h13s5_crypt_sip();
    test_h13s8_async_param();
    test_h13s3_bcrypt_multi();
    test_h13s19_sf004_005();
    test_h13s4_dssenh();
    test_h13s12_signer_index_of();
    test_h13s1_calc_encoded_length();

    if (g_fails == 0) {
        printf("TEST_H13_W7A_CRYPT1_1440 OK\n");
        return 0;
    }
    printf("TEST_H13_W7A_CRYPT1_1440 FAILED (%ld)\n", (long)g_fails);
    return 1;
}
