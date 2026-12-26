/*
 * Bug Hunt 18 Slice 5 Security / Crypto / ESENT Regression Tests:
 *   - H18E-1 (crypt_message.cpp:78, cryptxml.cpp:2961,3399, advapi32_sec_audit_ext.cpp:1307):
 *     at_end=false tt_heap_free UnwindUndo (frees on SEH unwind, does NOT call tt_heap_free
 *     under tt_nosuspend on TerminateThread)
 *   - H18E-5 (esent.cpp:2002, advapi32_lsa_efs_safer.cpp:2603, crypto_ncrypt.inc:2322):
 *     fallible staging on unbounded guest sizes (no throwing STL SIGABRT)
 *   - H18E-12 (esent.cpp, advapi32_lsa_efs_safer.cpp, crypto_ncrypt.inc, crypt_message.cpp,
 *     cryptxml.cpp, advapi32_sec_audit_ext.cpp): removal of artificial size/count caps
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <aclapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define H18_SEH_CODE 0xE0181440u
struct seh_ctx { DWORD code; };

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
    struct seh_frame32 f;
    volatile int caught = 0;
    f.handler = (void *)seh_call_handler;
    f.ctx = ctx;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.prev));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    if (setjmp(f.jb) == 0) {
        fn(arg);
    } else {
        caught = 1;
    }
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.prev) : "memory");
    return caught;
}
#endif

/* =====================================================================
 * 1. H18E-1 + H18E-12: crypt_message.cpp
 * ===================================================================== */
typedef struct {
    int mode; /* 1 = raise SEH, 2 = park for TerminateThread */
    void *seen_buf;
    HANDLE ev_in;
    const BYTE *msg;
    DWORD msg_len;
} MsgCbCtx;

static PCCERT_CONTEXT WINAPI msg_get_signer_cb(void *pvGetArg, DWORD dwEnc, PCERT_INFO pSignerId, HCERTSTORE hStore)
{
    MsgCbCtx *c = (MsgCbCtx *)pvGetArg;
    (void)dwEnc; (void)hStore;
    c->seen_buf = (void *)pSignerId;
    if (c->mode == 1) RaiseException(H18_SEH_CODE, 0, 0, NULL);
    if (c->mode == 2) {
        SetEvent(c->ev_in);
        WaitForSingleObject(GetCurrentThread(), INFINITE);
    }
    return NULL;
}

static void msg_seh_tramp(void *arg)
{
    MsgCbCtx *c = (MsgCbCtx *)arg;
    CRYPT_VERIFY_MESSAGE_PARA vp;
    memset(&vp, 0, sizeof(vp));
    vp.cbSize = sizeof(vp);
    vp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    vp.pfnGetSignerCertificate = msg_get_signer_cb;
    vp.pvGetArg = c;
    BYTE out[32];
    DWORD ol = sizeof(out);
    CryptVerifyMessageSignature(&vp, 0, c->msg, c->msg_len, out, &ol, NULL);
}

static DWORD WINAPI msg_term_thread(void *arg)
{
    msg_seh_tramp(arg);
    return 0;
}

static void test_crypt_message(void)
{
    /* H18E-12: CryptHashMessage detached with >65536 (65537) pieces */
    {
        DWORD n = 65537;
        const BYTE **items = (const BYTE **)calloc(n, sizeof(const BYTE *));
        DWORD *sizes = (DWORD *)calloc(n, sizeof(DWORD));
        CHECK(items && sizes, "alloc 65537 piece arrays");
        if (items && sizes) {
            static const BYTE payload[] = "H18E-12";
            items[0] = payload;
            sizes[0] = 7;
            CRYPT_HASH_MESSAGE_PARA hp;
            memset(&hp, 0, sizeof(hp));
            hp.cbSize = sizeof(hp);
            hp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            hp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
            BYTE out[512], hash[64];
            DWORD ol = sizeof(out), hl = sizeof(hash);
            BOOL ok = CryptHashMessage(&hp, TRUE, n, items, sizes, out, &ol, hash, &hl);
            CHECK(ok && ol > 0 && hl == 32, "H18E-12: CryptHashMessage(count=65537) ok=%d err=0x%lx",
                  ok, (unsigned long)GetLastError());
            if (ok) {
                BYTE hash2[64];
                DWORD hl2 = sizeof(hash2);
                BOOL vok = CryptVerifyDetachedMessageHash(&hp, out, ol, n, items, sizes, hash2, &hl2);
                CHECK(vok && hl2 == 32 && memcmp(hash, hash2, 32) == 0,
                      "H18E-12: CryptVerifyDetachedMessageHash(count=65537) ok=%d err=0x%lx",
                      vok, (unsigned long)GetLastError());
            }
        }
        free(items);
        free(sizes);
    }

    /* H18E-1: CryptVerifyMessageSignature pfnGetSignerCertificate ci_undo at_end=false */
    {
        HCRYPTPROV hprov = 0;
        HCRYPTKEY hkey = 0;
        static const WCHAR kname[] = L"TitaniaH18MsgKey1440";
        CryptAcquireContextW(&hprov, kname, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
        BOOL ok = CryptAcquireContextW(&hprov, kname, NULL, PROV_RSA_AES, CRYPT_NEWKEYSET);
        CHECK(ok, "CryptAcquireContextW for H18E-1 msg");
        if (ok) ok = CryptGenKey(hprov, AT_SIGNATURE, (2048u << 16), &hkey);
        CHECK(ok, "CryptGenKey for H18E-1 msg");
        BYTE subj[128];
        DWORD sl = sizeof(subj);
        if (ok) ok = CertStrToNameA(X509_ASN_ENCODING, "CN=H18Msg1440", CERT_X500_NAME_STR, NULL, subj, &sl, NULL);
        CERT_NAME_BLOB sn = { sl, subj };
        CRYPT_KEY_PROV_INFO kpi;
        memset(&kpi, 0, sizeof(kpi));
        kpi.pwszContainerName = (LPWSTR)kname;
        kpi.dwProvType = PROV_RSA_AES;
        kpi.dwKeySpec = AT_SIGNATURE;
        PCCERT_CONTEXT cert = ok ? CertCreateSelfSignCertificate(hprov, &sn, 0, &kpi, NULL, NULL, NULL, NULL) : NULL;
        CHECK(cert != NULL, "CertCreateSelfSignCertificate");
        if (cert) {
            CRYPT_SIGN_MESSAGE_PARA sp;
            memset(&sp, 0, sizeof(sp));
            sp.cbSize = sizeof(sp);
            sp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            sp.pSigningCert = cert;
            sp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
            sp.cMsgCert = 1;
            sp.rgpMsgCert = &cert;
            static const BYTE data[] = "hello-h18";
            const BYTE *arr[1] = { data };
            DWORD szs[1] = { 9 };
            BYTE msg[4096];
            DWORD ml = sizeof(msg);
            BOOL sok = CryptSignMessage(&sp, FALSE, 1, arr, szs, msg, &ml);
            CHECK(sok && ml > 0, "CryptSignMessage");
            if (sok) {
                /* SEH unwind: ci must be freed */
                MsgCbCtx ctx = { 1, NULL, NULL, msg, ml };
                struct seh_ctx sctx = { 0 };
                int caught = seh_call(msg_seh_tramp, &ctx, &sctx);
                CHECK(caught && sctx.code == H18_SEH_CODE && ctx.seen_buf != NULL,
                      "H18E-1 crypt_message SEH caught=%d buf=%p", caught, ctx.seen_buf);
                if (ctx.seen_buf) {
                    CHECK(!HeapValidate(GetProcessHeap(), 0, ctx.seen_buf),
                          "H18E-1 crypt_message SEH must free guest ci buffer");
                }
                /* TerminateThread: at_end=false must NOT call tt_heap_free under tt_nosuspend */
                MsgCbCtx tctx = { 2, NULL, CreateEventA(NULL, TRUE, FALSE, NULL), msg, ml };
                HANDLE th = CreateThread(NULL, 0, msg_term_thread, &tctx, 0, NULL);
                CHECK(th != NULL, "CreateThread crypt_message term");
                if (th) {
                    CHECK(WaitForSingleObject(tctx.ev_in, 2000) == WAIT_OBJECT_0, "crypt_message worker entered cb");
                    CHECK(TerminateThread(th, 1) != 0, "TerminateThread crypt_message");
                    CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "crypt_message worker joined");
                    CloseHandle(th);
                    CHECK(tctx.seen_buf != NULL && HeapValidate(GetProcessHeap(), 0, tctx.seen_buf),
                          "H18E-1 crypt_message TerminateThread must NOT tt_heap_free ci (at_end=false)");
                    if (tctx.seen_buf && HeapValidate(GetProcessHeap(), 0, tctx.seen_buf))
                        HeapFree(GetProcessHeap(), 0, tctx.seen_buf);
                }
                CloseHandle(tctx.ev_in);
            }
            CertFreeCertificateContext(cert);
        }
        if (hkey) CryptDestroyKey(hkey);
        if (hprov) CryptReleaseContext(hprov, 0);
        CryptAcquireContextW(&hprov, kname, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    }
}

/* =====================================================================
 * 2. H18E-1 + H18E-12: cryptxml.cpp
 * ===================================================================== */
typedef void *HCRYPTXML_T;
typedef struct { DWORD dwCharset; ULONG cbData; BYTE *pbData; } CXML_BLOB;
typedef struct { DWORD dwPropId; const void *pvValue; ULONG cbValue; } CXML_PROP;
typedef struct { ULONG cbSize; LPCWSTR wszAlgorithm; CXML_BLOB Encoded; } CXML_ALG;
typedef HRESULT (WINAPI *pfn_CxmlRead)(void *, BYTE *, ULONG, ULONG *);
typedef HRESULT (WINAPI *pfn_CxmlClose)(void *);
typedef HRESULT (WINAPI *pfn_CxmlWrite)(void *, const BYTE *, ULONG);
typedef struct { void *pvCallbackState; ULONG cbBufferSize; pfn_CxmlRead pfnRead; pfn_CxmlClose pfnClose; } CXML_DATA_PROV;

typedef HRESULT (WINAPI *pfn_CxmlOpenEncode)(const void *, DWORD, LPCWSTR, const CXML_PROP *, ULONG, const CXML_BLOB *, HCRYPTXML_T *);
typedef HRESULT (WINAPI *pfn_CxmlOpenDecode)(const void *, DWORD, const CXML_PROP *, ULONG, const CXML_BLOB *, HCRYPTXML_T *);
typedef HRESULT (WINAPI *pfn_CxmlCreateRef)(HCRYPTXML_T, DWORD, LPCWSTR, LPCWSTR, LPCWSTR, const CXML_ALG *, ULONG, const CXML_ALG *, HCRYPTXML_T *);
typedef HRESULT (WINAPI *pfn_CxmlDigestRef)(HCRYPTXML_T, DWORD, CXML_DATA_PROV *);
typedef HRESULT (WINAPI *pfn_CxmlSetHmac)(HCRYPTXML_T, const BYTE *, ULONG);
typedef HRESULT (WINAPI *pfn_CxmlSign)(HCRYPTXML_T, ULONG_PTR, DWORD, DWORD, DWORD, const void *, const CXML_ALG *, const CXML_ALG *);
typedef HRESULT (WINAPI *pfn_CxmlEncode)(HCRYPTXML_T, DWORD, const CXML_PROP *, ULONG, void *, pfn_CxmlWrite);
typedef HRESULT (WINAPI *pfn_CxmlCloseHandle)(HCRYPTXML_T);

typedef struct {
    int mode; /* 0 = stream 17 MiB, 1 = raise SEH, 2 = park for TerminateThread */
    ULONG remaining;
    void *seen_buf;
    HANDLE ev_in;
    pfn_CxmlDigestRef pDigest;
    pfn_CxmlEncode pEncode;
    HCRYPTXML_T hObj;
} CxmlCbCtx;

static HRESULT WINAPI cxml_read_cb(void *state, BYTE *buf, ULONG cb, ULONG *got)
{
    CxmlCbCtx *c = (CxmlCbCtx *)state;
    c->seen_buf = buf;
    if (c->mode == 1) RaiseException(H18_SEH_CODE, 0, 0, NULL);
    if (c->mode == 2) {
        SetEvent(c->ev_in);
        WaitForSingleObject(GetCurrentThread(), INFINITE);
    }
    if (c->remaining == 0) { *got = 0; return S_FALSE; }
    ULONG take = c->remaining < cb ? c->remaining : cb;
    memset(buf, 'A', take);
    c->remaining -= take;
    *got = take;
    return S_OK;
}

static HRESULT WINAPI cxml_write_cb(void *state, const BYTE *buf, ULONG cb)
{
    CxmlCbCtx *c = (CxmlCbCtx *)state;
    (void)cb;
    c->seen_buf = (void *)buf;
    if (c->mode == 1) RaiseException(H18_SEH_CODE, 0, 0, NULL);
    if (c->mode == 2) {
        SetEvent(c->ev_in);
        WaitForSingleObject(GetCurrentThread(), INFINITE);
    }
    return S_OK;
}

static void cxml_digest_tramp(void *arg)
{
    CxmlCbCtx *c = (CxmlCbCtx *)arg;
    CXML_DATA_PROV dp = { c, 4096, cxml_read_cb, NULL };
    c->pDigest(c->hObj, 0, &dp);
}
static DWORD WINAPI cxml_digest_term_thread(void *arg) { cxml_digest_tramp(arg); return 0; }

static void cxml_encode_tramp(void *arg)
{
    CxmlCbCtx *c = (CxmlCbCtx *)arg;
    c->pEncode(c->hObj, 0, NULL, 0, c, cxml_write_cb);
}
static DWORD WINAPI cxml_encode_term_thread(void *arg) { cxml_encode_tramp(arg); return 0; }

static void test_cryptxml(void)
{
    HMODULE m = LoadLibraryA("cryptxml.dll");
    CHECK(m != NULL, "LoadLibraryA(cryptxml.dll)");
    if (!m) return;
    pfn_CxmlOpenEncode pOpenEnc = (pfn_CxmlOpenEncode)GetProcAddress(m, "CryptXmlOpenToEncode");
    pfn_CxmlOpenDecode pOpenDec = (pfn_CxmlOpenDecode)GetProcAddress(m, "CryptXmlOpenToDecode");
    pfn_CxmlCreateRef pCreateRef = (pfn_CxmlCreateRef)GetProcAddress(m, "CryptXmlCreateReference");
    pfn_CxmlDigestRef pDigestRef = (pfn_CxmlDigestRef)GetProcAddress(m, "CryptXmlDigestReference");
    pfn_CxmlSetHmac pSetHmac = (pfn_CxmlSetHmac)GetProcAddress(m, "CryptXmlSetHMACSecret");
    pfn_CxmlSign pSign = (pfn_CxmlSign)GetProcAddress(m, "CryptXmlSign");
    pfn_CxmlEncode pEncode = (pfn_CxmlEncode)GetProcAddress(m, "CryptXmlEncode");
    pfn_CxmlCloseHandle pClose = (pfn_CxmlCloseHandle)GetProcAddress(m, "CryptXmlClose");
    CHECK(pOpenEnc && pOpenDec && pCreateRef && pDigestRef && pSetHmac && pSign && pEncode && pClose, "resolve cryptxml");
    if (!pOpenEnc || !pOpenDec || !pCreateRef || !pDigestRef || !pSetHmac || !pSign || !pEncode || !pClose) return;

    HCRYPTXML_T hSig = NULL, hRef = NULL;
    HRESULT hr = pOpenEnc(NULL, 0, L"sig1", NULL, 0, NULL, &hSig);
    CHECK(hr == S_OK && hSig != NULL, "CryptXmlOpenToEncode hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK && hSig) {
        /* H18E-12: CryptXmlSetHMACSecret > 64 KiB (70 KiB) */
        ULONG hlen = 70 * 1024;
        BYTE *hsec = (BYTE *)malloc(hlen);
        if (hsec) {
            memset(hsec, 0x5A, hlen);
            hr = pSetHmac(hSig, hsec, hlen);
            CHECK(hr == S_OK, "H18E-12: CryptXmlSetHMACSecret(70 KiB) hr=0x%lx", (unsigned long)hr);
            free(hsec);
        }

        CXML_ALG dm;
        memset(&dm, 0, sizeof(dm));
        dm.cbSize = sizeof(dm);
        dm.wszAlgorithm = L"http://www.w3.org/2001/04/xmlenc#sha256";
        hr = pCreateRef(hSig, 0, L"ref1", L"http://example.invalid/big", NULL, &dm, 0, NULL, &hRef);
        CHECK(hr == S_OK && hRef != NULL, "CryptXmlCreateReference hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK && hRef) {
            /* H18E-12: CryptXmlDigestReference streaming > 16 MiB (17 MiB) */
            CxmlCbCtx sc = { 0, 17u * 1024u * 1024u, NULL, NULL, pDigestRef, NULL, hRef };
            CXML_DATA_PROV dp = { &sc, 65536, cxml_read_cb, NULL };
            hr = pDigestRef(hRef, 0, &dp);
            CHECK(hr == S_OK && sc.remaining == 0, "H18E-12: CryptXmlDigestReference(17 MiB stream) hr=0x%lx", (unsigned long)hr);

            /* H18E-1: CryptXmlDigestReference SEH unwind + TerminateThread */
            CxmlCbCtx ec = { 1, 4096, NULL, NULL, pDigestRef, NULL, hRef };
            struct seh_ctx sctx = { 0 };
            int caught = seh_call(cxml_digest_tramp, &ec, &sctx);
            CHECK(caught && sctx.code == H18_SEH_CODE && ec.seen_buf != NULL, "H18E-1 cryptxml digest SEH");
            if (ec.seen_buf)
                CHECK(!HeapValidate(GetProcessHeap(), 0, ec.seen_buf), "H18E-1 cryptxml digest SEH freed buf");

            CxmlCbCtx tc = { 2, 4096, NULL, CreateEventA(NULL, TRUE, FALSE, NULL), pDigestRef, NULL, hRef };
            HANDLE th = CreateThread(NULL, 0, cxml_digest_term_thread, &tc, 0, NULL);
            CHECK(th != NULL, "CreateThread cryptxml digest term");
            if (th) {
                CHECK(WaitForSingleObject(tc.ev_in, 2000) == WAIT_OBJECT_0, "cryptxml digest entered cb");
                CHECK(TerminateThread(th, 1) != 0, "TerminateThread cryptxml digest");
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "cryptxml digest joined");
                CloseHandle(th);
                CHECK(tc.seen_buf != NULL && HeapValidate(GetProcessHeap(), 0, tc.seen_buf),
                      "H18E-1 cryptxml digest TerminateThread must NOT tt_heap_free buf (at_end=false)");
                if (tc.seen_buf && HeapValidate(GetProcessHeap(), 0, tc.seen_buf))
                    HeapFree(GetProcessHeap(), 0, tc.seen_buf);
            }
            CloseHandle(tc.ev_in);
        }

        /* Sign so CryptXmlEncode has XML to serialize, then test H18E-1 SEH unwind + TerminateThread */
        {
            CXML_ALG sm, cm;
            memset(&sm, 0, sizeof(sm));
            sm.cbSize = sizeof(sm);
            sm.wszAlgorithm = L"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
            memset(&cm, 0, sizeof(cm));
            cm.cbSize = sizeof(cm);
            cm.wszAlgorithm = L"http://www.w3.org/2001/10/xml-exc-c14n#";
            hr = pSign(hSig, 0, 0, 0, 0, NULL, &sm, &cm);
            CHECK(hr == S_OK, "CryptXmlSign for encode test hr=0x%lx", (unsigned long)hr);

            CxmlCbCtx ec = { 1, 0, NULL, NULL, NULL, pEncode, hSig };
            struct seh_ctx sctx = { 0 };
            int caught = seh_call(cxml_encode_tramp, &ec, &sctx);
            CHECK(caught && sctx.code == H18_SEH_CODE && ec.seen_buf != NULL, "H18E-1 cryptxml encode SEH");
            if (ec.seen_buf)
                CHECK(!HeapValidate(GetProcessHeap(), 0, ec.seen_buf), "H18E-1 cryptxml encode SEH freed out_buf");

            CxmlCbCtx tc = { 2, 0, NULL, CreateEventA(NULL, TRUE, FALSE, NULL), NULL, pEncode, hSig };
            HANDLE th = CreateThread(NULL, 0, cxml_encode_term_thread, &tc, 0, NULL);
            CHECK(th != NULL, "CreateThread cryptxml encode term");
            if (th) {
                CHECK(WaitForSingleObject(tc.ev_in, 2000) == WAIT_OBJECT_0, "cryptxml encode entered cb");
                CHECK(TerminateThread(th, 1) != 0, "TerminateThread cryptxml encode");
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "cryptxml encode joined");
                CloseHandle(th);
                CHECK(tc.seen_buf != NULL && HeapValidate(GetProcessHeap(), 0, tc.seen_buf),
                      "H18E-1 cryptxml encode TerminateThread must NOT tt_heap_free out_buf (at_end=false)");
                if (tc.seen_buf && HeapValidate(GetProcessHeap(), 0, tc.seen_buf))
                    HeapFree(GetProcessHeap(), 0, tc.seen_buf);
            }
            CloseHandle(tc.ev_in);
        }
        pClose(hSig);
    }

    /* H18E-12: CryptXmlOpenToDecode > 16 MiB XML document (17 MiB) + explicit PROP_MAX_HEAP_SIZE honored */
    {
        size_t pad = 17u * 1024u * 1024u;
        const char *pfx = "<root>";
        const char *sfx = "</root>";
        size_t total = strlen(pfx) + pad + strlen(sfx);
        BYTE *xml = (BYTE *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(xml != NULL, "alloc 17 MiB XML");
        if (xml) {
            memcpy(xml, pfx, strlen(pfx));
            memset(xml + strlen(pfx), 'x', pad);
            memcpy(xml + strlen(pfx) + pad, sfx, strlen(sfx));
            CXML_BLOB blob = { 1 /* UTF8 */, (ULONG)total, xml };
            HCRYPTXML_T hDoc = NULL;
            hr = pOpenDec(NULL, 0, NULL, 0, &blob, &hDoc);
            CHECK(hr == S_OK && hDoc != NULL, "H18E-12: CryptXmlOpenToDecode(17 MiB) hr=0x%lx", (unsigned long)hr);
            if (hDoc) pClose(hDoc);

            ULONG lim = 1024;
            CXML_PROP prop = { 1 /* PROP_MAX_HEAP_SIZE */, &lim, sizeof(lim) };
            hDoc = NULL;
            hr = pOpenDec(NULL, 0, &prop, 1, &blob, &hDoc);
            CHECK(hr == (HRESULT)0x80092101u /* CRYPT_XML_E_LARGE */ && hDoc == NULL,
                  "CryptXmlOpenToDecode explicit PROP_MAX_HEAP_SIZE hr=0x%lx", (unsigned long)hr);
            VirtualFree(xml, 0, MEM_RELEASE);
        }
    }
}

/* =====================================================================
 * 3. H18E-1 + H18E-12: advapi32_sec_audit_ext.cpp
 * ===================================================================== */
typedef DWORD (WINAPI *pfn_TreeResetA)(LPSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID, PSID, PACL, PACL, BOOL, void *, PROG_INVOKE_SETTING, PVOID);
typedef DWORD (WINAPI *pfn_SetEntriesAlistW)(ULONG, void *, ACCESS_MODE, LPCWSTR, void *, void **);
typedef BOOL (WINAPI *pfn_AccessCheckRLH)(LPCSTR, LPVOID, LPCSTR, LPCSTR, PSECURITY_DESCRIPTOR, PSID, DWORD, AUDIT_EVENT_TYPE, DWORD, POBJECT_TYPE_LIST, DWORD, PGENERIC_MAPPING, BOOL, LPDWORD, LPDWORD, LPBOOL);

typedef struct {
    int mode; /* 1 = raise SEH, 2 = park for TerminateThread */
    void *seen_buf;
    HANDLE ev_in;
    pfn_TreeResetA pResetA;
    char dir[MAX_PATH];
    ACL *acl;
} TreeCbCtx;

static VOID WINAPI tree_cb(LPSTR obj_name, DWORD status, PPROG_INVOKE_SETTING pis, PVOID args, BOOL sec_set)
{
    TreeCbCtx *c = (TreeCbCtx *)args;
    (void)status; (void)pis; (void)sec_set;
    c->seen_buf = (void *)obj_name;
    if (c->mode == 1) RaiseException(H18_SEH_CODE, 0, 0, NULL);
    if (c->mode == 2) {
        SetEvent(c->ev_in);
        WaitForSingleObject(GetCurrentThread(), INFINITE);
    }
}

static void tree_seh_tramp(void *arg)
{
    TreeCbCtx *c = (TreeCbCtx *)arg;
    c->pResetA(c->dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, c->acl, NULL,
               TRUE, (void *)tree_cb, ProgressInvokeEveryObject, c);
}
static DWORD WINAPI tree_term_thread(void *arg) { tree_seh_tramp(arg); return 0; }

static void test_advapi32_sec_audit(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibraryA(advapi32)");
    if (!adv) return;
    pfn_TreeResetA pResetA = (pfn_TreeResetA)GetProcAddress(adv, "TreeResetNamedSecurityInfoA");
    pfn_SetEntriesAlistW pSetAlistW = (pfn_SetEntriesAlistW)GetProcAddress(adv, "SetEntriesInAccessListW");
    CHECK(pResetA && pSetAlistW, "resolve advapi32_sec_audit_ext");

    /* H18E-1: TreeResetNamedSecurityInfoA ANSI progress thunk at_end=false */
    if (pResetA) {
        char tdir[MAX_PATH], dir[MAX_PATH];
        GetTempPathA(MAX_PATH, tdir);
        snprintf(dir, sizeof(dir), "%s\\h18_tree_%lu", tdir, (unsigned long)GetCurrentProcessId());
        CreateDirectoryA(dir, NULL);
        BYTE acl_buf[64];
        ACL *acl = (ACL *)acl_buf;
        InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION);

        TreeCbCtx ec;
        memset(&ec, 0, sizeof(ec));
        ec.mode = 1;
        ec.pResetA = pResetA;
        strcpy(ec.dir, dir);
        ec.acl = acl;
        struct seh_ctx sctx = { 0 };
        int caught = seh_call(tree_seh_tramp, &ec, &sctx);
        CHECK(caught && sctx.code == H18_SEH_CODE && ec.seen_buf != NULL, "H18E-1 tree_ansi SEH");
        if (ec.seen_buf)
            CHECK(!HeapValidate(GetProcessHeap(), 0, ec.seen_buf), "H18E-1 tree_ansi SEH freed heap_buf");

        TreeCbCtx tc;
        memset(&tc, 0, sizeof(tc));
        tc.mode = 2;
        tc.ev_in = CreateEventA(NULL, TRUE, FALSE, NULL);
        tc.pResetA = pResetA;
        strcpy(tc.dir, dir);
        tc.acl = acl;
        HANDLE th = CreateThread(NULL, 0, tree_term_thread, &tc, 0, NULL);
        CHECK(th != NULL, "CreateThread tree_ansi term");
        if (th) {
            CHECK(WaitForSingleObject(tc.ev_in, 2000) == WAIT_OBJECT_0, "tree_ansi entered cb");
            CHECK(TerminateThread(th, 1) != 0, "TerminateThread tree_ansi");
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "tree_ansi joined");
            CloseHandle(th);
            CHECK(tc.seen_buf != NULL && HeapValidate(GetProcessHeap(), 0, tc.seen_buf),
                  "H18E-1 tree_ansi TerminateThread must NOT tt_heap_free heap_buf (at_end=false)");
            if (tc.seen_buf && HeapValidate(GetProcessHeap(), 0, tc.seen_buf))
                HeapFree(GetProcessHeap(), 0, tc.seen_buf);
        }
        CloseHandle(tc.ev_in);
        RemoveDirectoryA(dir);
    }

    /* H18E-12: SetEntriesInAccessListW with >4096 (5000) entries */
    if (pSetAlistW) {
        SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
        PSID wsid = NULL;
        CHECK(AllocateAndInitializeSid(&world_auth, 1, 0, 0, 0, 0, 0, 0, 0, 0, &wsid), "alloc Everyone SID");
        if (wsid) {
            ULONG cnt = 5000;
            ACTRL_ACCESS_ENTRYW *entries = (ACTRL_ACCESS_ENTRYW *)calloc(cnt, sizeof(ACTRL_ACCESS_ENTRYW));
            CHECK(entries != NULL, "alloc 5000 ACTRL entries");
            if (entries) {
                for (ULONG i = 0; i < cnt; i++) {
                    entries[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
                    entries[i].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
                    entries[i].Trustee.ptstrName = (LPWSTR)wsid;
                    entries[i].fAccessFlags = ACTRL_ACCESS_ALLOWED;
                    entries[i].Access = GENERIC_READ;
                }
                void *out_list = NULL;
                DWORD err = pSetAlistW(cnt, entries, GRANT_ACCESS, NULL, NULL, &out_list);
                CHECK(err == ERROR_SUCCESS && out_list != NULL,
                      "H18E-12: SetEntriesInAccessListW(5000) err=%lu", (unsigned long)err);
                if (out_list) LocalFree(out_list);
                free(entries);
            }
            FreeSid(wsid);
        }
    }

    /* R1 #7: AuditComputeEffectivePolicyByToken accepts count > 1024 (no cap before TokRef;
     * downstream sechost!AuditComputeEffectivePolicyBySid in eat_grouped_sat.cpp still caps >1024, logged in bugs.tsv) */
    {
        typedef BOOLEAN (WINAPI *pfn_AuditEff)(HANDLE, const GUID *, ULONG, void **);
        typedef void (WINAPI *pfn_AuditFree)(void *);
        pfn_AuditEff pAudEff = (pfn_AuditEff)GetProcAddress(adv, "AuditComputeEffectivePolicyByToken");
        pfn_AuditFree pAudFree = (pfn_AuditFree)GetProcAddress(adv, "AuditFree");
        if (pAudEff && pAudFree) {
            ULONG n = 1025;
            GUID *gs = (GUID *)calloc(n, sizeof(GUID));
            if (gs) {
                static const GUID g0 = { 0x0CCE9212u, 0x69AEu, 0x11D9u, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } };
                for (ULONG i = 0; i < n; i++) gs[i] = g0;
                void *pol = NULL;
                /* With count=1025 and an invalid token handle, advancing past the count validation returns ERROR_INVALID_HANDLE (6), not ERROR_INVALID_PARAMETER (87). */
                SetLastError(0);
                BOOLEAN ok = pAudEff((HANDLE)(ULONG_PTR)0x123456, gs, n, &pol);
                DWORD gle = GetLastError();
                CHECK(!ok && gle == ERROR_INVALID_HANDLE,
                      "R1 #7: AuditComputeEffectivePolicyByToken(bad_tok, 1025) passed count check -> gle=%lu (expected 6)",
                      (unsigned long)gle);
                HANDLE tok = NULL;
                if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
                    ok = pAudEff(tok, gs, 1024, &pol);
                    CHECK(ok && pol != NULL, "R1 #7: AuditComputeEffectivePolicyByToken(valid_tok, 1024) ok=%d err=%lu",
                          (int)ok, (unsigned long)GetLastError());
                    if (pol) pAudFree(pol);
                    CloseHandle(tok);
                }
                free(gs);
            }
        }
    }
}

/* =====================================================================
 * 4. H18E-5 + H18E-12: advapi32_lsa_efs_safer.cpp
 * ===================================================================== */
typedef struct { DWORD cbCertEncodingType; DWORD cbData; BYTE *pbData; } EFS_BLOB_T;
typedef struct { DWORD cbTotalLength; void *pUserSid; EFS_BLOB_T *pCertBlob; } EFS_CERT_T;
typedef DWORD (WINAPI *pfn_SetUserFileEncryptionKey)(void *);

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } LSA_US_T;
typedef struct { ULONG Length; HANDLE RootDirectory; LSA_US_T *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } LSA_OA_T;
typedef struct { LSA_US_T Name; PSID Sid; } LSA_TI_T;
typedef struct { ULONG Length; BYTE *Buffer; } LSA_FT_BIN_T;
typedef struct {
    ULONG Flags;
    ULONG ForestTrustType;
    LARGE_INTEGER Time;
    union {
        LSA_US_T TopLevelName;
        struct { PSID Sid; LSA_US_T DnsName; LSA_US_T NetbiosName; } DomainInfo;
        LSA_FT_BIN_T Data;
    } ForestTrustData;
} LSA_FT_REC_T;
typedef struct { ULONG RecordCount; LSA_FT_REC_T **Entries; } LSA_FT_INFO_T;

typedef LONG (WINAPI *pfn_LsaOpenPolicy)(LSA_US_T *, LSA_OA_T *, ULONG, HANDLE *);
typedef LONG (WINAPI *pfn_LsaClose)(HANDLE);
typedef LONG (WINAPI *pfn_LsaFreeMemory)(PVOID);
typedef LONG (WINAPI *pfn_LsaCreateTD)(HANDLE, LSA_TI_T *, ULONG, HANDLE *);
typedef LONG (WINAPI *pfn_LsaDeleteTD)(HANDLE, PSID);
typedef LONG (WINAPI *pfn_LsaSetFT)(HANDLE, LSA_US_T *, LSA_FT_INFO_T *, BOOLEAN, PVOID *);
typedef LONG (WINAPI *pfn_LsaQueryFT)(HANDLE, LSA_US_T *, LSA_FT_INFO_T **);

static void init_us(LSA_US_T *u, const WCHAR *s)
{
    USHORT len = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u->Length = len;
    u->MaximumLength = len + sizeof(WCHAR);
    u->Buffer = (WCHAR *)s;
}

static void test_advapi32_lsa_efs(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    if (!adv) return;
    pfn_SetUserFileEncryptionKey pSetKey = (pfn_SetUserFileEncryptionKey)GetProcAddress(adv, "SetUserFileEncryptionKey");
    CHECK(pSetKey != NULL, "resolve SetUserFileEncryptionKey");
    if (pSetKey) {
        /* H18E-12: > 256 KiB (300 KiB) cert blob must succeed */
        DWORD big_sz = 300u * 1024u;
        BYTE *buf = (BYTE *)malloc(big_sz);
        if (buf) {
            memset(buf, 0x33, big_sz);
            EFS_BLOB_T blob = { X509_ASN_ENCODING, big_sz, buf };
            EFS_CERT_T cert = { sizeof(cert), NULL, &blob };
            DWORD rc = pSetKey(&cert);
            CHECK(rc == ERROR_SUCCESS, "H18E-12: SetUserFileEncryptionKey(300 KiB) rc=%lu", (unsigned long)rc);
            free(buf);
        }
        /* H18E-5: unbounded DWORD with unmapped page must return ERROR_NOACCESS, never SIGABRT */
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        if (noacc) {
            EFS_BLOB_T blob = { X509_ASN_ENCODING, 0x7FFFFFFFu, (BYTE *)noacc };
            EFS_CERT_T cert = { sizeof(cert), NULL, &blob };
            DWORD rc = pSetKey(&cert);
            CHECK(rc == ERROR_NOACCESS, "H18E-5: SetUserFileEncryptionKey(0x7FFFFFFF, PAGE_NOACCESS) rc=%lu", (unsigned long)rc);
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
        pSetKey(NULL);
    }

    /* H18E-12: LsaSetForestTrustInformation type 3 binary data > 128 KiB (200 KiB) */
    pfn_LsaOpenPolicy pOpenPol = (pfn_LsaOpenPolicy)GetProcAddress(adv, "LsaOpenPolicy");
    pfn_LsaClose pClose = (pfn_LsaClose)GetProcAddress(adv, "LsaClose");
    pfn_LsaFreeMemory pFree = (pfn_LsaFreeMemory)GetProcAddress(adv, "LsaFreeMemory");
    pfn_LsaCreateTD pCreateTD = (pfn_LsaCreateTD)GetProcAddress(adv, "LsaCreateTrustedDomain");
    pfn_LsaDeleteTD pDelTD = (pfn_LsaDeleteTD)GetProcAddress(adv, "LsaDeleteTrustedDomain");
    pfn_LsaSetFT pSetFT = (pfn_LsaSetFT)GetProcAddress(adv, "LsaSetForestTrustInformation");
    pfn_LsaQueryFT pQueryFT = (pfn_LsaQueryFT)GetProcAddress(adv, "LsaQueryForestTrustInformation");
    if (pOpenPol && pClose && pFree && pCreateTD && pDelTD && pSetFT && pQueryFT) {
        LSA_OA_T oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        HANDLE pol = NULL;
        LONG st = pOpenPol(NULL, &oa, 0x000F0FFF /* POLICY_ALL_ACCESS */, &pol);
        CHECK(st == 0 && pol != NULL, "LsaOpenPolicy st=0x%lx", (unsigned long)st);
        if (st == 0 && pol) {
            SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
            PSID td_sid = NULL;
            if (AllocateAndInitializeSid(&nt_auth, 2, 21, 18440, 0, 0, 0, 0, 0, 0, &td_sid)) {
                LSA_TI_T tdi;
                init_us(&tdi.Name, L"h18ft1440.local");
                tdi.Sid = td_sid;
                HANDLE tdh = NULL;
                st = pCreateTD(pol, &tdi, 0x000F007F, &tdh);
                CHECK(st == 0 && tdh != NULL, "LsaCreateTrustedDomain st=0x%lx", (unsigned long)st);
                if (st == 0 && tdh) {
                    ULONG bsz = 200u * 1024u;
                    BYTE *bdata = (BYTE *)malloc(bsz);
                    if (bdata) {
                        for (ULONG i = 0; i < bsz; i++) bdata[i] = (BYTE)(i & 0xFF);
                        LSA_FT_REC_T rec;
                        memset(&rec, 0, sizeof(rec));
                        rec.ForestTrustType = 3; /* ForestTrustBinaryData */
                        rec.ForestTrustData.Data.Length = bsz;
                        rec.ForestTrustData.Data.Buffer = bdata;
                        LSA_FT_REC_T *recs[1] = { &rec };
                        LSA_FT_INFO_T info = { 1, recs };
                        LSA_US_T td_us;
                        init_us(&td_us, L"h18ft1440.local");
                        PVOID coll = NULL;
                        st = pSetFT(pol, &td_us, &info, FALSE, &coll);
                        CHECK(st == 0 && coll == NULL, "H18E-12: LsaSetForestTrustInformation(200 KiB) st=0x%lx", (unsigned long)st);
                        if (st == 0) {
                            LSA_FT_INFO_T *qout = NULL;
                            st = pQueryFT(pol, &td_us, &qout);
                            CHECK(st == 0 && qout && qout->RecordCount == 1 &&
                                  qout->Entries[0]->ForestTrustData.Data.Length == bsz &&
                                  memcmp(qout->Entries[0]->ForestTrustData.Data.Buffer, bdata, bsz) == 0,
                                  "H18E-12: LsaQueryForestTrustInformation(200 KiB) roundtrip");
                            if (qout) pFree(qout);
                        }
                        free(bdata);
                    }
                    pClose(tdh);
                    pDelTD(pol, td_sid);
                }
                FreeSid(td_sid);
            }

            /* R1 #7: LsaSetDomainInformationPolicy / LsaQueryDomainInformationPolicy > 256 KiB (300 KiB) */
            {
                typedef struct { ULONG InfoLength; BYTE *EfsBlob; } DOM_EFS_T;
                typedef LONG (WINAPI *pfn_LsaSetDom)(HANDLE, int, void *);
                typedef LONG (WINAPI *pfn_LsaQryDom)(HANDLE, int, void **);
                pfn_LsaSetDom pSetDom = (pfn_LsaSetDom)GetProcAddress(adv, "LsaSetDomainInformationPolicy");
                pfn_LsaQryDom pQryDom = (pfn_LsaQryDom)GetProcAddress(adv, "LsaQueryDomainInformationPolicy");
                if (pSetDom && pQryDom) {
                    ULONG elen = 300u * 1024u;
                    BYTE *ebuf = (BYTE *)malloc(elen);
                    if (ebuf) {
                        for (ULONG i = 0; i < elen; i++) ebuf[i] = (BYTE)((i * 7) & 0xFF);
                        DOM_EFS_T di = { elen, ebuf };
                        LONG dst = pSetDom(pol, 2 /* PolicyDomainEfsInformation */, &di);
                        CHECK(dst == 0, "R1 #7: LsaSetDomainInformationPolicy(300 KiB) st=0x%lx", (unsigned long)dst);
                        if (dst == 0) {
                            DOM_EFS_T *qdi = NULL;
                            dst = pQryDom(pol, 2, (void **)&qdi);
                            CHECK(dst == 0 && qdi && qdi->InfoLength == elen &&
                                  memcmp(qdi->EfsBlob, ebuf, elen) == 0,
                                  "R1 #7: LsaQueryDomainInformationPolicy(300 KiB) roundtrip");
                            if (qdi) pFree(qdi);
                        }
                        pSetDom(pol, 2, NULL);
                        free(ebuf);
                    }
                }
            }

            /* R1 #7: LsaQueryCAPs with cap_id_count=1025 (> 1024) */
            {
                typedef LONG (WINAPI *pfn_LsaQryCAPs)(void **, ULONG, void **, ULONG *);
                pfn_LsaQryCAPs pQryCAPs = (pfn_LsaQryCAPs)GetProcAddress(adv, "LsaQueryCAPs");
                if (pQryCAPs) {
                    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
                    PSID wsid = NULL;
                    if (AllocateAndInitializeSid(&world_auth, 1, 0, 0, 0, 0, 0, 0, 0, 0, &wsid)) {
                        ULONG cnt = 1025;
                        void **ids = (void **)calloc(cnt, sizeof(void *));
                        if (ids) {
                            for (ULONG i = 0; i < cnt; i++) ids[i] = wsid;
                            void *caps = NULL;
                            ULONG out_cnt = 99;
                            LONG cst = pQryCAPs(ids, cnt, &caps, &out_cnt);
                            CHECK(cst == 0 && out_cnt == 0, "R1 #7: LsaQueryCAPs(1025) st=0x%lx", (unsigned long)cst);
                            if (caps) pFree(caps);
                            free(ids);
                        }
                        FreeSid(wsid);
                    }
                }
            }
            pClose(pol);
        }
    }
}

/* =====================================================================
 * 5. H18E-5 + H18E-12: crypto_ncrypt.inc
 * ===================================================================== */
typedef NTSTATUS (WINAPI *pfn_BCryptSetCtxFnProp)(ULONG, LPCWSTR, ULONG, LPCWSTR, LPCWSTR, ULONG, PUCHAR);
typedef NTSTATUS (WINAPI *pfn_BCryptQueryCtxFnProp)(ULONG, LPCWSTR, ULONG, LPCWSTR, LPCWSTR, ULONG *, PUCHAR *);
typedef void (WINAPI *pfn_BCryptFreeBuffer)(PVOID);
typedef SECURITY_STATUS (WINAPI *pfn_NCryptStreamOpenToProtect)(void *, DWORD, HWND, void *, void **);
typedef SECURITY_STATUS (WINAPI *pfn_NCryptStreamOpenToUnprotect)(void *, DWORD, HWND, void **);
typedef SECURITY_STATUS (WINAPI *pfn_NCryptStreamUpdate)(void *, const BYTE *, SIZE_T, BOOL);
typedef SECURITY_STATUS (WINAPI *pfn_NCryptStreamClose)(void *);
typedef SECURITY_STATUS (WINAPI *pfn_NCryptCreateProtDesc)(LPCWSTR, DWORD, void **);
typedef SECURITY_STATUS (WINAPI *pfn_NCryptCloseProtDesc)(void *);
typedef SECURITY_STATUS (WINAPI *pfn_StreamOutCb)(void *, const BYTE *, SIZE_T, BOOL);
typedef struct { pfn_StreamOutCb pfnStreamOutput; void *pvCallbackCtxt; } NC_STREAM_INFO_T;

typedef struct { BYTE out[4096]; SIZE_T len; } CapStreamBuf;

static SECURITY_STATUS WINAPI cap_stream_cb(void *ctx, const BYTE *pb, SIZE_T cb, BOOL fin)
{
    CapStreamBuf *c = (CapStreamBuf *)ctx;
    (void)fin;
    if (c && pb && cb && c->len + cb <= sizeof(c->out)) {
        memcpy(c->out + c->len, pb, cb);
        c->len += cb;
    }
    return 0;
}

static SECURITY_STATUS WINAPI dummy_stream_cb(void *ctx, const BYTE *pb, SIZE_T cb, BOOL fin)
{
    (void)ctx; (void)pb; (void)cb; (void)fin;
    return 0;
}

static void test_crypto_ncrypt(void)
{
    /* H18E-5: BCryptSetContextFunctionProperty */
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    CHECK(bc != NULL, "LoadLibraryA(bcrypt.dll)");
    if (bc) {
        pfn_BCryptSetCtxFnProp pSetProp = (pfn_BCryptSetCtxFnProp)GetProcAddress(bc, "BCryptSetContextFunctionProperty");
        pfn_BCryptQueryCtxFnProp pQryProp = (pfn_BCryptQueryCtxFnProp)GetProcAddress(bc, "BCryptQueryContextFunctionProperty");
        pfn_BCryptFreeBuffer pFreeBuf = (pfn_BCryptFreeBuffer)GetProcAddress(bc, "BCryptFreeBuffer");
        CHECK(pSetProp && pQryProp && pFreeBuf, "resolve BCrypt*ContextFunctionProperty");
        if (pSetProp && pQryProp && pFreeBuf) {
            BYTE val[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
            NTSTATUS st = pSetProp(1 /* CRYPT_LOCAL */, L"Default", 1 /* BCRYPT_CIPHER_INTERFACE */,
                                   L"AES", L"H18Prop1440", sizeof(val), val);
            CHECK(st == 0, "BCryptSetContextFunctionProperty valid st=0x%lx", (unsigned long)st);
            ULONG qlen = 0;
            BYTE *qbuf = NULL;
            st = pQryProp(1, L"Default", 1, L"AES", L"H18Prop1440", &qlen, &qbuf);
            CHECK(st == 0 && qlen == sizeof(val) && qbuf && memcmp(qbuf, val, sizeof(val)) == 0,
                  "BCryptQueryContextFunctionProperty roundtrip st=0x%lx", (unsigned long)st);
            if (qbuf) pFreeBuf(qbuf);

            void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            if (noacc) {
                st = pSetProp(1, L"Default", 1, L"AES", L"H18Prop1440", 0xFFFFFFFFu, (PUCHAR)noacc);
                CHECK(st == (NTSTATUS)0xC000000Du, "H18E-5: BCryptSetContextFunctionProperty(0xFFFFFFFF, PAGE_NOACCESS) st=0x%lx",
                      (unsigned long)st);
                VirtualFree(noacc, 0, MEM_RELEASE);
            }
            pSetProp(1, L"Default", 1, L"AES", L"H18Prop1440", 0, NULL);
        }
    }

    /* H18E-12: NCryptSetProperty SmartCardKeyCertificate > 1 MiB (1.5 MiB) & Use Context > 64 KiB */
    {
        NCRYPT_PROV_HANDLE prov = 0;
        NCRYPT_KEY_HANDLE key = 0;
        SECURITY_STATUS st = NCryptOpenStorageProvider(&prov, MS_KEY_STORAGE_PROVIDER, 0);
        CHECK(st == 0 && prov, "NCryptOpenStorageProvider st=0x%lx", (unsigned long)st);
        if (st == 0) {
            st = NCryptCreatePersistedKey(prov, &key, BCRYPT_RSA_ALGORITHM, NULL, 0, 0);
            CHECK(st == 0 && key, "NCryptCreatePersistedKey st=0x%lx", (unsigned long)st);
            if (st == 0) {
                DWORD cert_sz = 1536u * 1024u; /* 1.5 MiB > 1 MiB */
                BYTE *cert_buf = (BYTE *)malloc(cert_sz);
                if (cert_buf) {
                    memset(cert_buf, 0xA5, cert_sz);
                    st = NCryptSetProperty(key, L"SmartCardKeyCertificate", cert_buf, cert_sz, 0);
                    CHECK(st == 0, "H18E-12: NCryptSetProperty(SmartCardKeyCertificate 1.5 MiB) st=0x%lx", (unsigned long)st);
                    if (st == 0) {
                        DWORD need = 0;
                        st = NCryptGetProperty(key, L"SmartCardKeyCertificate", NULL, 0, &need, 0);
                        CHECK(st == 0 && need == cert_sz, "SmartCardKeyCertificate size query=%lu", (unsigned long)need);
                    }
                    free(cert_buf);
                }
                DWORD ctx_chars = 36000; /* 72 KiB > 64 KiB */
                WCHAR *uctx = (WCHAR *)malloc((ctx_chars + 1) * sizeof(WCHAR));
                if (uctx) {
                    for (DWORD i = 0; i < ctx_chars; i++) uctx[i] = L'C';
                    uctx[ctx_chars] = 0;
                    st = NCryptSetProperty(key, L"Use Context", (PBYTE)uctx, (ctx_chars + 1) * sizeof(WCHAR), 0);
                    CHECK(st == 0, "H18E-12: NCryptSetProperty(Use Context 72 KiB) st=0x%lx", (unsigned long)st);
                    if (st == 0) {
                        DWORD need = 0;
                        st = NCryptGetProperty(key, L"Use Context", NULL, 0, &need, 0);
                        CHECK(st == 0 && need == (ctx_chars + 1) * sizeof(WCHAR),
                              "R1 #3: NCryptGetProperty(Use Context 72 KiB) need=%lu", (unsigned long)need);
                    }
                    free(uctx);
                }
                /* R1 #7: nc_params_readable/param_find with >64 (70) NCryptBuffer entries */
                {
                    NCRYPT_KEY_HANDLE ek = 0;
                    if (NCryptCreatePersistedKey(prov, &ek, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0) == 0) {
                        DWORD ep = NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
                        NCryptSetProperty(ek, NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE)&ep, sizeof(ep), 0);
                        if (NCryptFinalizeKey(ek, 0) == 0) {
                            NCryptBuffer bufs[70];
                            memset(bufs, 0, sizeof(bufs));
                            static WCHAR pw[] = L"h18pw";
                            bufs[69].BufferType = NCRYPTBUFFER_PKCS_SECRET;
                            bufs[69].cbBuffer = sizeof(pw);
                            bufs[69].pvBuffer = pw;
                            NCryptBufferDesc desc = { NCRYPTBUFFER_VERSION, 70, bufs };
                            DWORD need = 0;
                            st = NCryptExportKey(ek, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, NULL, 0, &need, 0);
                            CHECK(st == 0 && need > 0, "R1 #7: NCryptExportKey(70 NCryptBuffers, secret at [69]) st=0x%lx", (unsigned long)st);
                        }
                        NCryptFreeObject(ek);
                    }
                }
                NCryptFreeObject(key);
            }
            NCryptFreeObject(prov);
        }
    }

    /* H18E-12: NCryptStreamUpdate > 64 MiB (2 x 33 MiB = 66 MiB) */
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    if (nc) {
        pfn_NCryptCreateProtDesc pCrtDesc = (pfn_NCryptCreateProtDesc)GetProcAddress(nc, "NCryptCreateProtectionDescriptor");
        pfn_NCryptCloseProtDesc pClsDesc = (pfn_NCryptCloseProtDesc)GetProcAddress(nc, "NCryptCloseProtectionDescriptor");
        pfn_NCryptStreamOpenToProtect pOpenS = (pfn_NCryptStreamOpenToProtect)GetProcAddress(nc, "NCryptStreamOpenToProtect");
        pfn_NCryptStreamUpdate pUpdS = (pfn_NCryptStreamUpdate)GetProcAddress(nc, "NCryptStreamUpdate");
        pfn_NCryptStreamClose pClsS = (pfn_NCryptStreamClose)GetProcAddress(nc, "NCryptStreamClose");
        if (pCrtDesc && pClsDesc && pOpenS && pUpdS && pClsS) {
            void *hdesc = NULL, *hstream = NULL;
            SECURITY_STATUS st = pCrtDesc(L"LOCAL=user", 0, &hdesc);
            CHECK(st == 0 && hdesc != NULL, "NCryptCreateProtectionDescriptor st=0x%lx", (unsigned long)st);
            if (st == 0 && hdesc) {
                NC_STREAM_INFO_T sinfo = { dummy_stream_cb, NULL };
                st = pOpenS(hdesc, 0, NULL, &sinfo, &hstream);
                CHECK(st == 0 && hstream != NULL, "NCryptStreamOpenToProtect st=0x%lx", (unsigned long)st);
                if (st == 0 && hstream) {
                    SIZE_T chunk = 33u * 1024u * 1024u;
                    BYTE *buf = (BYTE *)VirtualAlloc(NULL, chunk, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    CHECK(buf != NULL, "alloc 33 MiB stream chunk");
                    if (buf) {
                        st = pUpdS(hstream, buf, chunk, FALSE);
                        CHECK(st == 0, "NCryptStreamUpdate chunk 1 (33 MiB) st=0x%lx", (unsigned long)st);
                        st = pUpdS(hstream, buf, chunk, FALSE);
                        CHECK(st == 0, "H18E-12: NCryptStreamUpdate chunk 2 (total 66 MiB > 64 MiB) st=0x%lx", (unsigned long)st);
                        VirtualFree(buf, 0, MEM_RELEASE);
                    }
                    pClsS(hstream);
                }
                /* R1 #4: NCryptStreamUpdate mid-call fault rollback preserves prior s->accum */
                {
                    pfn_NCryptStreamOpenToUnprotect pOpenU = (pfn_NCryptStreamOpenToUnprotect)GetProcAddress(nc, "NCryptStreamOpenToUnprotect");
                    CapStreamBuf sealed_cap, plain_cap;
                    memset(&sealed_cap, 0, sizeof(sealed_cap));
                    memset(&plain_cap, 0, sizeof(plain_cap));
                    void *hs2 = NULL;
                    NC_STREAM_INFO_T si2 = { cap_stream_cb, &sealed_cap };
                    if (pOpenS(hdesc, 0, NULL, &si2, &hs2) == 0 && hs2) {
                        static const BYTE good[] = "H18-VALID-PREFIX";
                        CHECK(pUpdS(hs2, good, sizeof(good) - 1, FALSE) == 0, "R1 #4 stream good prefix");
                        /* 64 KiB readable followed by 4 KiB PAGE_NOACCESS -> fails cleanly without corrupting s->accum */
                        BYTE *twopg = (BYTE *)VirtualAlloc(NULL, 128u * 1024u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                        if (twopg) {
                            DWORD oldp = 0;
                            VirtualProtect(twopg + 64u * 1024u, 4096, PAGE_NOACCESS, &oldp);
                            SECURITY_STATUS fst = pUpdS(hs2, twopg, 68u * 1024u, FALSE);
                            CHECK(fst != 0, "R1 #4 stream mid-fault rejected st=0x%lx", (unsigned long)fst);
                            SECURITY_STATUS fin_st = pUpdS(hs2, NULL, 0, TRUE);
                            CHECK(fin_st == 0 && sealed_cap.len > 0, "R1 #4 stream finalize after fault rollback st=0x%lx", (unsigned long)fin_st);
                            if (fin_st == 0 && pOpenU && sealed_cap.len > 0) {
                                void *hu = NULL;
                                NC_STREAM_INFO_T siu = { cap_stream_cb, &plain_cap };
                                if (pOpenU(&siu, 0, NULL, &hu) == 0 && hu) {
                                    SECURITY_STATUS ust = pUpdS(hu, sealed_cap.out, sealed_cap.len, TRUE);
                                    CHECK(ust == 0 && plain_cap.len == sizeof(good) - 1 &&
                                          memcmp(plain_cap.out, good, sizeof(good) - 1) == 0,
                                          "R1 #4 unsealed matches exact intact prefix len=%zu", plain_cap.len);
                                    pClsS(hu);
                                }
                            }
                            VirtualFree(twopg, 0, MEM_RELEASE);
                        }
                        pClsS(hs2);
                    }
                }
                pClsDesc(hdesc);
            }
        }
    }
}

/* =====================================================================
 * 6. H18E-5 + H18E-12: esent.cpp
 * ===================================================================== */
typedef struct {
    ULONG cbStruct;
    ULONG columnid;
    ULONG coltyp;
    USHORT wCountry;
    USHORT langid;
    USHORT cp;
    USHORT wCollate;
    ULONG cbMax;
    ULONG grbit;
} JET_COLDEF_T;

typedef LONG (WINAPI *pfn_JetCreateInstanceW)(ULONG_PTR *, const WCHAR *);
typedef LONG (WINAPI *pfn_JetInit)(ULONG_PTR *);
typedef LONG (WINAPI *pfn_JetTerm)(ULONG_PTR);
typedef LONG (WINAPI *pfn_JetBeginSessionW)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
typedef LONG (WINAPI *pfn_JetEndSession)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *pfn_JetCreateDatabaseW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *pfn_JetCloseDatabase)(ULONG_PTR, ULONG, ULONG);
typedef LONG (WINAPI *pfn_JetCreateTableW)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *pfn_JetCloseTable)(ULONG_PTR, ULONG_PTR);
typedef LONG (WINAPI *pfn_JetAddColumnW)(ULONG_PTR, ULONG_PTR, const WCHAR *, const JET_COLDEF_T *, const void *, ULONG, ULONG *);
typedef LONG (WINAPI *pfn_JetSetColDefW)(ULONG_PTR, ULONG, const WCHAR *, const WCHAR *, const void *, ULONG, ULONG);
typedef LONG (WINAPI *pfn_JetPrepareUpdate)(ULONG_PTR, ULONG_PTR, ULONG);
typedef LONG (WINAPI *pfn_JetSetColumn)(ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, const void *);
typedef LONG (WINAPI *pfn_JetOpenTempTable3)(ULONG_PTR, const JET_COLDEF_T *, ULONG, void *, ULONG, ULONG_PTR *, ULONG *);

static void test_esent(void)
{
    HMODULE es = LoadLibraryA("esent.dll");
    CHECK(es != NULL, "LoadLibraryA(esent.dll)");
    if (!es) return;
    pfn_JetCreateInstanceW pCreateInst = (pfn_JetCreateInstanceW)GetProcAddress(es, "JetCreateInstanceW");
    pfn_JetInit pInit = (pfn_JetInit)GetProcAddress(es, "JetInit");
    pfn_JetTerm pTerm = (pfn_JetTerm)GetProcAddress(es, "JetTerm");
    pfn_JetBeginSessionW pBeginSes = (pfn_JetBeginSessionW)GetProcAddress(es, "JetBeginSessionW");
    pfn_JetEndSession pEndSes = (pfn_JetEndSession)GetProcAddress(es, "JetEndSession");
    pfn_JetCreateDatabaseW pCreateDb = (pfn_JetCreateDatabaseW)GetProcAddress(es, "JetCreateDatabaseW");
    pfn_JetCloseDatabase pCloseDb = (pfn_JetCloseDatabase)GetProcAddress(es, "JetCloseDatabase");
    pfn_JetCreateTableW pCreateTbl = (pfn_JetCreateTableW)GetProcAddress(es, "JetCreateTableW");
    pfn_JetCloseTable pCloseTbl = (pfn_JetCloseTable)GetProcAddress(es, "JetCloseTable");
    pfn_JetAddColumnW pAddCol = (pfn_JetAddColumnW)GetProcAddress(es, "JetAddColumnW");
    pfn_JetSetColDefW pSetColDef = (pfn_JetSetColDefW)GetProcAddress(es, "JetSetColumnDefaultValueW");
    pfn_JetPrepareUpdate pPrep = (pfn_JetPrepareUpdate)GetProcAddress(es, "JetPrepareUpdate");
    pfn_JetSetColumn pSetCol = (pfn_JetSetColumn)GetProcAddress(es, "JetSetColumn");
    pfn_JetOpenTempTable3 pOpenTmp3 = (pfn_JetOpenTempTable3)GetProcAddress(es, "JetOpenTempTable3");
    CHECK(pCreateInst && pInit && pTerm && pBeginSes && pEndSes && pCreateDb && pCloseDb &&
          pCreateTbl && pCloseTbl && pAddCol && pSetColDef && pPrep && pSetCol && pOpenTmp3, "resolve esent");
    if (!pCreateInst || !pInit || !pTerm || !pBeginSes || !pEndSes || !pCreateDb || !pCloseDb ||
        !pCreateTbl || !pCloseTbl || !pAddCol || !pSetColDef || !pPrep || !pSetCol || !pOpenTmp3) return;

    WCHAR tdir[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    swprintf(dbpath, MAX_PATH, L"%s\\h18_ese_%lu.edb", tdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(dbpath);

    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    ULONG dbid = 0;
    CHECK(pCreateInst(&inst, L"H18Ese1440") == 0, "JetCreateInstanceW");
    CHECK(pInit(&inst) == 0, "JetInit");
    CHECK(pBeginSes(inst, &ses, NULL, NULL) == 0, "JetBeginSessionW");
    CHECK(pCreateDb(ses, dbpath, NULL, &dbid, 0x200 /* OverwriteExisting */) == 0, "JetCreateDatabaseW");
    CHECK(pCreateTbl(ses, dbid, L"BigTbl", 1, 80, &tbl) == 0, "JetCreateTableW");

    JET_COLDEF_T cd;
    memset(&cd, 0, sizeof(cd));
    cd.cbStruct = sizeof(cd);
    cd.coltyp = 11; /* JET_coltypLongBinary */

    /* H18E-5: JetAddColumnW with unmapped pvDefault and cbDefault=0xFFFFFFFF must return JET_errInvalidParameter, not SIGABRT or JET_errInvalidBufferSize */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (noacc) {
        ULONG cid = 0;
        LONG err = pAddCol(ses, tbl, L"BadDef", &cd, noacc, 0xFFFFFFFFu, &cid);
        CHECK(err == -1003 /* JET_errInvalidParameter */,
              "H18E-5: JetAddColumnW(PAGE_NOACCESS, 0xFFFFFFFF) err=%ld (expected -1003)", (long)err);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

    /* H18E-5 + H18E-12: JetAddColumnW, JetSetColumnDefaultValueW, JetSetColumn with >64 MiB (65 MiB) */
    {
        ULONG big = 65u * 1024u * 1024u;
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, big, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(buf != NULL, "alloc 65 MiB esent buffer");
        if (buf) {
            buf[0] = 0x11;
            buf[big - 1] = 0x22;
            ULONG cid1 = 0, cid2 = 0;
            LONG err = pAddCol(ses, tbl, L"BigDef", &cd, buf, big, &cid1);
            CHECK(err == 0 && cid1 != 0, "H18E-12: JetAddColumnW(65 MiB default) err=%ld", (long)err);

            err = pAddCol(ses, tbl, L"BigCol", &cd, NULL, 0, &cid2);
            CHECK(err == 0 && cid2 != 0, "JetAddColumnW(BigCol) err=%ld", (long)err);
            if (err == 0) {
                err = pSetColDef(ses, dbid, L"BigTbl", L"BigCol", buf, big, 0);
                CHECK(err == 0, "H18E-12: JetSetColumnDefaultValueW(65 MiB) err=%ld", (long)err);
                err = pPrep(ses, tbl, 0);
                CHECK(err == 0, "JetPrepareUpdate err=%ld", (long)err);
                if (err == 0) {
                    err = pSetCol(ses, tbl, cid2, buf, big, 0, NULL);
                    CHECK(err == 0, "H18E-12: JetSetColumn(65 MiB) err=%ld", (long)err);
                    pPrep(ses, tbl, 3 /* JET_prepCancel */);
                }
            }
            VirtualFree(buf, 0, MEM_RELEASE);
        }
    }

    /* H18E-12: JetOpenTempTable3 with >65536 (65537) columns */
    {
        ULONG ncols = 65537;
        JET_COLDEF_T *defs = (JET_COLDEF_T *)calloc(ncols, sizeof(JET_COLDEF_T));
        ULONG *cids = (ULONG *)calloc(ncols, sizeof(ULONG));
        CHECK(defs && cids, "alloc 65537 temp col defs");
        if (defs && cids) {
            for (ULONG i = 0; i < ncols; i++) {
                defs[i].cbStruct = sizeof(JET_COLDEF_T);
                defs[i].coltyp = 4; /* JET_coltypLong */
            }
            ULONG_PTR ttbl = 0;
            LONG err = pOpenTmp3(ses, defs, ncols, NULL, 0, &ttbl, cids);
            CHECK(err == 0 && ttbl != 0, "H18E-12: JetOpenTempTable3(65537 cols) err=%ld", (long)err);
            if (err == 0 && ttbl) pCloseTbl(ses, ttbl);
        }
        free(defs);
        free(cids);
    }

    pCloseTbl(ses, tbl);
    pCloseDb(ses, dbid, 0);
    pEndSes(ses, 0);
    pTerm(inst);

    /* R1 #6: esent fread_str handles empty (0-length) string cleanly without UB */
    {
        typedef LONG (WINAPI *pfn_JetAttachW)(ULONG_PTR, const WCHAR *, ULONG);
        pfn_JetAttachW pAttach = (pfn_JetAttachW)GetProcAddress(es, "JetAttachDatabaseW");
        if (pAttach) {
            HANDLE hf = CreateFileW(dbpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                /* TTESE01\0 + 1 table with 0-length name, 0 cols, 0 rows */
                BYTE raw[8 + 4 + 4 + 4 + 4 + 4 + 4];
                memset(raw, 0, sizeof(raw));
                memcpy(raw, "TTESE01\0", 8);
                raw[8] = 1; /* ntables = 1, t.name len = 0 */
                DWORD nw = 0;
                WriteFile(hf, raw, sizeof(raw), &nw, NULL);
                CloseHandle(hf);
                ULONG_PTR inst2 = 0, ses2 = 0;
                if (pCreateInst(&inst2, L"H18EseEmpty1440") == 0 && pInit(&inst2) == 0 &&
                    pBeginSes(inst2, &ses2, NULL, NULL) == 0) {
                    LONG aerr = pAttach(ses2, dbpath, 0);
                    CHECK(aerr == 0, "R1 #6: JetAttachDatabaseW with 0-len fread_str err=%ld", (long)aerr);
                    pEndSes(ses2, 0);
                    pTerm(inst2);
                }
            }
        }
    }
    DeleteFileW(dbpath);
}

int main(void)
{
    test_crypt_message();
    test_cryptxml();
    test_advapi32_sec_audit();
    test_advapi32_lsa_efs();
    test_crypto_ncrypt();
    test_esent();

    if (g_fail == 0) {
        printf("TEST_H18_SECCRY_1440 OK (%ld checks)\n", (long)g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H18_SECCRY_1440 FAILED (%ld passed, %ld failed)\n", (long)g_pass, (long)g_fail);
    return 1;
}
