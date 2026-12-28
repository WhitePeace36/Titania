/*
 * Hunt-14 Priority #6B Crypto Batch 1 regression tests:
 *   - H14P6B-2  (cryptnet.cpp): heap-allocated tt_http_req + UnwindUndo across is_cancelled() SEH unwind
 *   - H14P6B-8  (cryptxml.cpp): non-LAA i386 host-heap BCRYPT_KEY_HANDLE accepted in CryptXmlVerifySignature
 *   - H14P6B-20 (crypt_sip.cpp): try_custom_is_my_file_type tt_code_callable + AppCall + UnwindUndo + blob TryBuf
 *   - H14P6B-21 (crypt_cmsg.cpp): pfnStreamOutput tt_code_callable rejects non-executable callback
 *   - H14P6B-22 (crypt_cmsg_param/crypt_cert/crypt_keys/crypt_chain/cryptnet/cryptdlg): guest probing & NULL pCertInfo
 *   - H14P6B-25 (crypto.cpp): SslUnprotectSessionTicket no plaintext leak on bad tag, SslProtectSessionTicket in-place overlap,
 *                             SslExpandTrafficKeys local key handling, sym_CryptImportKey cap
 *   - H14P6B-32 (crypt_sip.cpp): CryptSIPCreateIndirectData writes *pcbIndirectData = need on success
 *   - H14P6B-33 (crypt_keys.cpp): PFXImportCertStore CNG key attach
 *   - H14P6B-34 (crypt_message.cpp): CryptDecryptMessage preserves E_ACCESS_VIOLATION across cert_free + CryptSignAndEncryptMessage
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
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

static void *g_noaccess = NULL;
static void *g_ro_page = NULL;
static BYTE *g_rw_cb = NULL;

static PCCERT_CONTEXT make_self_cert(const char *cn, BOOL with_cdp)
{
    BYTE name_blob[128];
    DWORD name_cb = sizeof(name_blob);
    if (!CertStrToNameA(X509_ASN_ENCODING, cn, CERT_X500_NAME_STR,
                        NULL, name_blob, &name_cb, NULL))
        return NULL;
    CERT_NAME_BLOB subj = { name_cb, name_blob };
    /* DER-encoded CRLDistributionPoints with URI "http://127.0.0.1/test.crl" */
    static BYTE cdp_der[] = {
        0x30, 0x25, 0x30, 0x23, 0xA0, 0x21, 0xA0, 0x1F,
        0x86, 0x1D, 'h','t','t','p',':','/','/','1','2','7','.','0','.','0','.','1',
        '/','t','e','s','t','.','c','r','l', 0x00, 0x00
    };
    /* Fix exact length: "http://127.0.0.1/test.crl" is 25 bytes (0x19) */
    static BYTE cdp_exact[] = {
        0x30, 0x21, 0x30, 0x1F, 0xA0, 0x1D, 0xA0, 0x1B,
        0x86, 0x19, 'h','t','t','p',':','/','/','1','2','7','.','0','.','0','.','1',
        '/','t','e','s','t','.','c','r','l'
    };
    (void)cdp_der;
    CERT_EXTENSION ext;
    memset(&ext, 0, sizeof(ext));
    ext.pszObjId = (LPSTR)"2.5.29.31";
    ext.fCritical = FALSE;
    ext.Value.cbData = sizeof(cdp_exact);
    ext.Value.pbData = cdp_exact;
    CERT_EXTENSIONS exts = { 1, &ext };
    static DWORD seq = 0;
    WCHAR cont[96];
    _snwprintf(cont, 96, L"titania_h14p6b_%lu_%lu", (unsigned long)GetCurrentProcessId(), (unsigned long)++seq);
    HCRYPTPROV hp = 0; HCRYPTKEY hk = 0;
    CryptAcquireContextW(&hp, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT);
    if (CryptAcquireContextW(&hp, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET | CRYPT_SILENT)) {
        if (CryptGenKey(hp, AT_KEYEXCHANGE, (1024u << 16) | CRYPT_EXPORTABLE, &hk)) CryptDestroyKey(hk);
        CryptReleaseContext(hp, 0);
    }
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = cont;
    kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    return CertCreateSelfSignCertificate(0, &subj, 0, &kpi, NULL, NULL, NULL, with_cdp ? &exts : NULL);
}

/* ================================================================== H14P6B-2: cryptnet SEH unwind */
typedef BOOL (WINAPI *pfn_CancelCb)(DWORD, void *);
typedef BOOL (WINAPI *pfn_InstallCancel)(pfn_CancelCb, const void *, DWORD, void *);
typedef BOOL (WINAPI *pfn_UninstallCancel)(DWORD, void *);
typedef BOOL (WINAPI *pfn_RetrieveUrlA)(LPCSTR, LPCSTR, DWORD, DWORD, LPVOID *, HANDLE, void *, void *, void *);
typedef BOOL (WINAPI *pfn_RetrieveUrlW)(LPCWSTR, LPCSTR, DWORD, DWORD, LPVOID *, HANDLE, void *, void *, void *);
typedef BOOL (WINAPI *pfn_GetObjectUrl)(LPCSTR, LPVOID, DWORD, void *, DWORD *, void *, DWORD *, LPVOID);
typedef BOOL (WINAPI *pfn_GetTimeValidObj)(LPCSTR, LPVOID, PCCERT_CONTEXT, LPFILETIME, DWORD, DWORD, LPVOID *, void *, void *);

static volatile LONG g_srv_stop = 0;
static volatile LONG g_cancel_hits = 0;
static volatile LONG g_cancel_raise = 0;

static BOOL WINAPI unwind_cancel_cb(DWORD fl, void *arg)
{
    (void)fl; (void)arg;
    LONG hit = InterlockedIncrement(&g_cancel_hits);
    /* Raise on the 2nd call (inside tt_http_read loop; 1st call is at entry before tt_http_start) */
    if (g_cancel_raise && hit >= 2) {
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return FALSE;
}

static DWORD WINAPI http_stream_server(void *arg)
{
    SOCKET ls = (SOCKET)(ULONG_PTR)arg;
    static const char hdr[] = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n";
    char chunk[1024];
    memset(chunk, 'A', sizeof(chunk));
    while (!InterlockedCompareExchange(&g_srv_stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(ls, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET cs = accept(ls, NULL, NULL);
        if (cs == INVALID_SOCKET) continue;
        char req[1024];
        recv(cs, req, sizeof(req), 0);
        send(cs, hdr, (int)(sizeof(hdr) - 1), 0);
        /* Send chunks continuously so the background libcurl thread stays busy writing r->body */
        for (int i = 0; i < 64 && !InterlockedCompareExchange(&g_srv_stop, 0, 0); i++) {
            if (send(cs, chunk, sizeof(chunk), 0) <= 0) break;
            Sleep(2);
        }
        closesocket(cs);
    }
    return 0;
}

struct retrieve_arg {
    pfn_RetrieveUrlA fnA;
    pfn_RetrieveUrlW fnW;
    char urlA[128];
    WCHAR urlW[128];
    BOOL use_a;
};

static void call_retrieve_seh(void *p)
{
    struct retrieve_arg *a = (struct retrieve_arg *)p;
    void *obj = NULL;
    /* CRYPT_WIRE_ONLY_RETRIEVAL (0x4) | CRYPT_DONT_CACHE_RESULT (0x20) */
    if (a->use_a)
        a->fnA(a->urlA, NULL, 0x24u, 3000, &obj, NULL, NULL, NULL, NULL);
    else
        a->fnW(a->urlW, NULL, 0x24u, 3000, &obj, NULL, NULL, NULL, NULL);
    if (obj) LocalFree(obj);
}

static void test_h14p6b_2_cryptnet_unwind(void)
{
    HMODULE cn = LoadLibraryA("cryptnet.dll");
    CHECK(cn != NULL, "LoadLibrary(cryptnet.dll)");
    if (!cn) return;

    pfn_InstallCancel pInst = (pfn_InstallCancel)GetProcAddress(cn, "CryptInstallCancelRetrieval");
    pfn_UninstallCancel pUninst = (pfn_UninstallCancel)GetProcAddress(cn, "CryptUninstallCancelRetrieval");
    pfn_RetrieveUrlA pRetA = (pfn_RetrieveUrlA)GetProcAddress(cn, "CryptRetrieveObjectByUrlA");
    pfn_RetrieveUrlW pRetW = (pfn_RetrieveUrlW)GetProcAddress(cn, "CryptRetrieveObjectByUrlW");
    CHECK(pInst && pUninst && pRetA && pRetW, "cryptnet exports");
    if (!pInst || !pUninst || !pRetA || !pRetW) return;

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { CHECK(0, "WSAStartup"); return; }

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (ls == INVALID_SOCKET || bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(ls, 8) != 0) {
        CHECK(0, "bind/listen loopback");
        if (ls != INVALID_SOCKET) closesocket(ls);
        WSACleanup();
        return;
    }
    int slen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    unsigned short port = ntohs(sa.sin_port);

    g_srv_stop = 0;
    HANDLE th = CreateThread(NULL, 0, http_stream_server, (void *)(ULONG_PTR)ls, 0, NULL);
    CHECK(th != NULL, "CreateThread http_stream_server");

    CHECK(pInst(unwind_cancel_cb, NULL, 0, NULL), "CryptInstallCancelRetrieval");

    struct retrieve_arg a;
    memset(&a, 0, sizeof(a));
    a.fnA = pRetA;
    a.fnW = pRetW;
    snprintf(a.urlA, sizeof(a.urlA), "http://127.0.0.1:%u/stream", (unsigned)port);
    for (int i = 0; a.urlA[i]; i++) a.urlW[i] = (WCHAR)(unsigned char)a.urlA[i];

    /* Unwind 6 times (alternating A/W) while background libcurl thread is actively streaming chunks */
    g_cancel_raise = 1;
    for (int iter = 0; iter < 6; iter++) {
        g_cancel_hits = 0;
        a.use_a = (iter & 1) != 0;
        struct seh_ctx ctx = { 0 };
        int caught = seh_call(call_retrieve_seh, &a, &ctx);
        CHECK(caught == 1 && ctx.code == 0xE0001440u,
              "iter %d: expected SEH 0xE0001440, caught=%d code=0x%lx", iter, caught, (unsigned long)ctx.code);
        /* Clobber stack immediately after unwind so any live stack-UAF thread would collide with stack */
        volatile BYTE scrub[4096];
        memset((void *)scrub, 0xCC, sizeof(scrub));
        (void)scrub[0];
    }

    /* Positive path: normal retrieval succeeds after unwinds */
    g_cancel_raise = 0;
    g_cancel_hits = 0;
    void *obj = NULL;
    BOOL ok = pRetW(a.urlW, NULL, 0x24u, 3000, &obj, NULL, NULL, NULL, NULL);
    CHECK(ok && obj != NULL, "normal retrieval after SEH unwind ok=%d gle=%lu", ok, (unsigned long)GetLastError());
    if (obj) LocalFree(obj);

    CHECK(pUninst(0, NULL), "CryptUninstallCancelRetrieval");
    InterlockedExchange(&g_srv_stop, 1);
    closesocket(ls);
    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
    WSACleanup();
}

/* ================================================================== H14P6B-8: cryptxml non-LAA i386 BCRYPT_KEY_HANDLE */
typedef void *HCRYPTXML_T;
typedef struct { DWORD dwCharset; ULONG cbData; BYTE *pbData; } CXML_BLOB;
typedef struct { ULONG cbSize; LPCWSTR wszAlgorithm; CXML_BLOB Encoded; } CXML_ALG;
typedef struct { ULONG cbSize; DWORD dwErrorStatus; DWORD dwInfoStatus; } CXML_STATUS;
typedef struct {
    ULONG cbSize;
    HCRYPTXML_T hDoc;
    LPCWSTR wszId;
    ULONG cSignature;
    const void **rgpSignature;
} CXML_DOC_CTX;
typedef struct {
    ULONG cbSize;
    HCRYPTXML_T hSignature;
} CXML_SIG_HEAD;

typedef HRESULT (WINAPI *pfn_WriteCb)(void *, const BYTE *, ULONG);
typedef HRESULT (WINAPI *pfn_OpenToEncode)(const void *, DWORD, LPCWSTR, const void *, ULONG, void *, HCRYPTXML_T *);
typedef HRESULT (WINAPI *pfn_OpenToDecode)(const void *, DWORD, const void *, ULONG, const CXML_BLOB *, HCRYPTXML_T *);
typedef HRESULT (WINAPI *pfn_GetDocCtx)(HCRYPTXML_T, const CXML_DOC_CTX **);
typedef HRESULT (WINAPI *pfn_AddObject)(HCRYPTXML_T, DWORD, const void *, ULONG, const CXML_BLOB *, const void **);
typedef HRESULT (WINAPI *pfn_CreateRef)(HCRYPTXML_T, DWORD, LPCWSTR, LPCWSTR, LPCWSTR, const CXML_ALG *, ULONG, const CXML_ALG *, HCRYPTXML_T *);
typedef HRESULT (WINAPI *pfn_Sign)(HCRYPTXML_T, ULONG_PTR, DWORD, DWORD, DWORD, const void *, const CXML_ALG *, const CXML_ALG *);
typedef HRESULT (WINAPI *pfn_Encode)(HCRYPTXML_T, DWORD, const void *, ULONG, void *, pfn_WriteCb);
typedef HRESULT (WINAPI *pfn_Verify)(HCRYPTXML_T, BCRYPT_KEY_HANDLE, DWORD);
typedef HRESULT (WINAPI *pfn_Close)(HCRYPTXML_T);

typedef struct { BYTE buf[16384]; ULONG len; } EncBuf;
static HRESULT WINAPI enc_cb(void *st, const BYTE *pb, ULONG cb)
{
    EncBuf *b = (EncBuf *)st;
    if (b->len + cb > sizeof(b->buf)) return E_OUTOFMEMORY;
    memcpy(b->buf + b->len, pb, cb);
    b->len += cb;
    return S_OK;
}

static void test_h14p6b_8_cryptxml_bcrypt_handle(PCCERT_CONTEXT cert)
{
    HMODULE cx = LoadLibraryA("cryptxml.dll");
    CHECK(cx != NULL, "LoadLibrary(cryptxml.dll)");
    if (!cx || !cert) return;

    pfn_OpenToEncode pOpenEnc = (pfn_OpenToEncode)GetProcAddress(cx, "CryptXmlOpenToEncode");
    pfn_OpenToDecode pOpenDec = (pfn_OpenToDecode)GetProcAddress(cx, "CryptXmlOpenToDecode");
    pfn_GetDocCtx    pGetDoc  = (pfn_GetDocCtx)GetProcAddress(cx, "CryptXmlGetDocContext");
    pfn_AddObject    pAddObj  = (pfn_AddObject)GetProcAddress(cx, "CryptXmlAddObject");
    pfn_CreateRef    pCrRef   = (pfn_CreateRef)GetProcAddress(cx, "CryptXmlCreateReference");
    pfn_Sign         pSign    = (pfn_Sign)GetProcAddress(cx, "CryptXmlSign");
    pfn_Encode       pEncode  = (pfn_Encode)GetProcAddress(cx, "CryptXmlEncode");
    pfn_Verify       pVerify  = (pfn_Verify)GetProcAddress(cx, "CryptXmlVerifySignature");
    pfn_Close        pClose   = (pfn_Close)GetProcAddress(cx, "CryptXmlClose");
    if (!pOpenEnc || !pOpenDec || !pGetDoc || !pAddObj || !pCrRef || !pSign || !pEncode || !pVerify || !pClose) {
        CHECK(0, "cryptxml exports missing");
        return;
    }

    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hProv = 0;
    DWORD keySpec = 0;
    BOOL callerFree = FALSE;
    CHECK(CryptAcquireCertificatePrivateKey(cert, 0x20000u /* CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG */,
                                            NULL, &hProv, &keySpec, &callerFree),
          "CryptAcquireCertificatePrivateKey gle=0x%lx", (unsigned long)GetLastError());
    if (!hProv) return;

    /* Import the cert's public key as a fresh host-heap BCRYPT_KEY_HANDLE (above 0x80000000 on non-LAA i386!) */
    BCRYPT_KEY_HANDLE hBKey = NULL;
    CHECK(CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &cert->pCertInfo->SubjectPublicKeyInfo, 0, NULL, &hBKey) && hBKey != NULL,
          "CryptImportPublicKeyInfoEx2 gle=0x%lx", (unsigned long)GetLastError());

    HCRYPTXML_T hsig = NULL;
    HRESULT hr = pOpenEnc(NULL, 0, L"SigRSA", NULL, 0, NULL, &hsig);
    CHECK(hr == S_OK && hsig, "CryptXmlOpenToEncode hr=0x%lx", (unsigned long)hr);
    if (hsig && hBKey) {
        static const char obj_xml[] = "<Object Id=\"o1\">h14p6b8-payload</Object>";
        CXML_BLOB ob = { 1, (ULONG)(sizeof(obj_xml) - 1), (BYTE *)obj_xml };
        const void *po = NULL;
        CHECK(pAddObj(hsig, 0, NULL, 0, &ob, &po) == S_OK, "CryptXmlAddObject");

        CXML_ALG sha256 = { sizeof(CXML_ALG), L"http://www.w3.org/2001/04/xmlenc#sha256", {0,0,NULL} };
        HCRYPTXML_T href = NULL;
        CHECK(pCrRef(hsig, 0, L"r1", L"#o1", NULL, &sha256, 0, NULL, &href) == S_OK, "CryptXmlCreateReference");

        CXML_ALG rsa_sha256 = { sizeof(CXML_ALG), L"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", {0,0,NULL} };
        CXML_ALG c14n = { sizeof(CXML_ALG), L"http://www.w3.org/TR/2001/REC-xml-c14n-20010315", {0,0,NULL} };
        hr = pSign(hsig, hProv, keySpec, 0, 0, NULL, &rsa_sha256, &c14n);
        CHECK(hr == S_OK, "CryptXmlSign RSA hr=0x%lx", (unsigned long)hr);

        EncBuf enc;
        memset(&enc, 0, sizeof(enc));
        hr = pEncode(hsig, 1, NULL, 0, &enc, enc_cb);
        CHECK(hr == S_OK && enc.len > 0, "CryptXmlEncode hr=0x%lx", (unsigned long)hr);

        /* Decode and verify with our externally-created BCRYPT_KEY_HANDLE */
        CXML_BLOB dec_blob = { 1, enc.len, enc.buf };
        HCRYPTXML_T hdoc = NULL;
        hr = pOpenDec(NULL, 0, NULL, 0, &dec_blob, &hdoc);
        CHECK(hr == S_OK && hdoc, "CryptXmlOpenToDecode hr=0x%lx", (unsigned long)hr);
        if (hdoc) {
            const CXML_DOC_CTX *dc = NULL;
            hr = pGetDoc(hdoc, &dc);
            CHECK(hr == S_OK && dc && dc->cSignature == 1 && dc->rgpSignature && dc->rgpSignature[0],
                  "CryptXmlGetDocContext hr=0x%lx", (unsigned long)hr);
            if (dc && dc->cSignature >= 1 && dc->rgpSignature && dc->rgpSignature[0]) {
                const CXML_SIG_HEAD *sh = (const CXML_SIG_HEAD *)dc->rgpSignature[0];
                hr = pVerify(sh->hSignature, hBKey, 0);
                CHECK(hr == S_OK, "CryptXmlVerifySignature with external BCRYPT_KEY_HANDLE (%p) hr=0x%lx",
                      hBKey, (unsigned long)hr);
            }
            pClose(hdoc);
        }
        pClose(hsig);
    }
    if (hBKey) BCryptDestroyKey(hBKey);
    if (callerFree) {
        if (keySpec == CERT_NCRYPT_KEY_SPEC) {
            HMODULE nc = LoadLibraryA("ncrypt.dll");
            if (nc) {
                LONG (WINAPI *pNF)(ULONG_PTR) = (LONG (WINAPI *)(ULONG_PTR))GetProcAddress(nc, "NCryptFreeObject");
                if (pNF) pNF(hProv);
            }
        } else {
            CryptReleaseContext(hProv, 0);
        }
    }
}

/* ================================================================== H14P6B-20 & H14P6B-32: crypt_sip */
static void test_h14p6b_20_32_crypt_sip(void)
{
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"sip", 0, tmp_file);
    HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW sip temp");
    if (hf != INVALID_HANDLE_VALUE) {
        static const char payload[] = "hello-sip-indirect-data-payload-1440";
        DWORD wr = 0;
        WriteFile(hf, payload, (DWORD)(sizeof(payload) - 1), &wr, NULL);
        CloseHandle(hf);
    }

    /* H14P6B-32: CryptSIPCreateIndirectData must update *pcbIndirectData = need on oversized buffer */
    GUID g_flat = { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
    SIP_SUBJECTINFO si;
    memset(&si, 0, sizeof(si));
    si.cbSize = sizeof(si);
    si.pgSubjectType = &g_flat;
    si.pwsFileName = tmp_file;
    si.DigestAlgorithm.pszObjId = (LPSTR)"2.16.840.1.101.3.4.2.1"; /* SHA256 */

    DWORD need = 0;
    CHECK(CryptSIPCreateIndirectData(&si, &need, NULL) && need > 0 && need < 4096,
          "CryptSIPCreateIndirectData size query need=%lu gle=0x%lx", (unsigned long)need, (unsigned long)GetLastError());
    BYTE buf[4096];
    DWORD cb = sizeof(buf);
    BOOL ok = CryptSIPCreateIndirectData(&si, &cb, (SIP_INDIRECT_DATA *)buf);
    CHECK(ok && cb == need, "H14P6B-32: CryptSIPCreateIndirectData cb=%lu expected=%lu (was stale 4096)",
          (unsigned long)cb, (unsigned long)need);

    /* H14P6B-20: custom SIP IsMyFileType2 pointing to non-executable data export (NlsMbCodePageTag in ntdll)
     * must be rejected cleanly by tt_code_callable without DEP SIGSEGV */
    static const WCHAR reg_key[] = L"Software\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllIsMyFileType2\\{11223344-5566-7788-99AA-BBCCDDEEFF01}";
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, reg_key, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        static const WCHAR dll_val[] = L"ntdll.dll";
        static const WCHAR fn_val[] = L"NlsMbCodePageTag";
        RegSetValueExW(hk, L"Dll", 0, REG_SZ, (const BYTE *)dll_val, sizeof(dll_val));
        RegSetValueExW(hk, L"FuncName", 0, REG_SZ, (const BYTE *)fn_val, sizeof(fn_val));
        RegCloseKey(hk);

        GUID g_out;
        memset(&g_out, 0, sizeof(g_out));
        /* Must not crash when enumerating custom IsMyFileType2 with non-executable data export;
         * plain text file has no built-in SIP GUID so TRUST_E_SUBJECT_FORM_UNKNOWN is expected. */
        BOOL r = CryptSIPRetrieveSubjectGuid(tmp_file, NULL, &g_out);
        CHECK(!r && GetLastError() == (DWORD)0x800B0003u,
              "CryptSIPRetrieveSubjectGuid with NX custom SIP survived r=%d gle=0x%lx", r, (unsigned long)GetLastError());

        RegDeleteKeyW(HKEY_LOCAL_MACHINE, reg_key);
    }

    DeleteFileW(tmp_file);
}

/* ================================================================== H14P6B-21: crypt_cmsg NX pfnStreamOutput */
static void test_h14p6b_21_cmsg_nx_stream(void)
{
    /* Put a valid 'ret' (0xC3) on a non-executable PAGE_READWRITE page: if tt_code_callable is missing,
     * executing it triggers DEP/NX fault instead of clean early rejection; verify clean STATUS_ACCESS_VIOLATION. */
    g_rw_cb[0] = 0xC3;
    CMSG_STREAM_INFO si;
    memset(&si, 0, sizeof(si));
    si.cbContent = 4;
    si.pfnStreamOutput = (PFN_CMSG_STREAM_OUTPUT)g_rw_cb;
    HCRYPTMSG hm = CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, &si);
    CHECK(hm != NULL, "CryptMsgOpenToEncode streamed");
    if (hm) {
        static const BYTE data[4] = { 1, 2, 3, 4 };
        BOOL ok = CryptMsgUpdate(hm, data, 4, TRUE);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == STATUS_ACCESS_VIOLATION,
              "H14P6B-21: NX pfnStreamOutput ok=%d gle=0x%lx", ok, (unsigned long)gle);
        CryptMsgClose(hm);
    }
}

/* ================================================================== H14P6B-22: Guest probing & NULL pCertInfo */
typedef DWORD (WINAPI *pfn_GetFriendlyW)(PCCERT_CONTEXT, LPWSTR, DWORD);
typedef DWORD (WINAPI *pfn_GetFriendlyA)(PCCERT_CONTEXT, LPSTR, DWORD);
typedef LONG  (WINAPI *pfn_CertTrustInit)(void *);
typedef BOOL  (WINAPI *pfn_CertTrustCertPolicy)(void *, DWORD, BOOL, DWORD);

typedef struct {
    DWORD cbSize; LPCSTR pszUsageIdentifier; DWORD dwKeySpec, dwAcquirePrivateKeyFlags, cIssuer;
    CERT_NAME_BLOB *rgIssuer; PFN_CERT_CHAIN_FIND_BY_ISSUER_CALLBACK pfnFindCallback; void *pvFindArg;
    DWORD *pdwIssuerChainIndex, *pdwIssuerElementIndex;
} FIND_BY_ISSUER_EX;

struct find_chain_seh_arg {
    HCERTSTORE store;
    FIND_BY_ISSUER_EX *fp;
};
static BOOL WINAPI find_chain_raise_cb(PCCERT_CONTEXT c, void *arg)
{
    (void)c; (void)arg;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return TRUE;
}
static void call_find_chain_seh(void *p)
{
    struct find_chain_seh_arg *a = (struct find_chain_seh_arg *)p;
    CertFindChainInStore(a->store, X509_ASN_ENCODING, CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG,
                         CERT_CHAIN_FIND_BY_ISSUER, a->fp, NULL);
}

static void test_h14p6b_22_probes(PCCERT_CONTEXT cert, PCCERT_CONTEXT cdp_cert)
{
    /* 1. crypt_cmsg_param.cpp: unprobed CryptMsgControl under m->lock + CryptMsgGetAndVerifySigner + countersig */
    {
        /* Build a minimal signed message to decode */
        CRYPT_SIGN_MESSAGE_PARA sp;
        memset(&sp, 0, sizeof(sp));
        sp.cbSize = sizeof(sp);
        sp.dwMsgEncodingType = PKCS_7_ASN_ENCODING | X509_ASN_ENCODING;
        sp.pSigningCert = cert;
        sp.HashAlgorithm.pszObjId = (LPSTR)"2.16.840.1.101.3.4.2.1";
        static const BYTE msg_txt[] = "signed-payload-h14p6b22";
        const BYTE *arr[1] = { msg_txt };
        DWORD szs[1] = { sizeof(msg_txt) - 1 };
        DWORD sl = 0;
        BYTE sbuf[4096];
        sl = sizeof(sbuf);
        BOOL sok = CryptSignMessage(&sp, FALSE, 1, arr, szs, sbuf, &sl);
        CHECK(sok && sl > 0, "CryptSignMessage setup ok=%d gle=0x%lx", sok, (unsigned long)GetLastError());

        if (sok) {
            HCRYPTMSG hm = CryptMsgOpenToDecode(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, 0, 0, 0, NULL, NULL);
            CHECK(hm && CryptMsgUpdate(hm, sbuf, sl, TRUE), "CryptMsgOpenToDecode + Update");
            if (hm) {
                /* All of these previously dereferenced unprobed guest memory under m->lock -> fatal abort! */
                CHECK(!CryptMsgControl(hm, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, g_noaccess), "CTRL_VERIFY_EX noaccess");
                CHECK(!CryptMsgControl(hm, 0, CMSG_CTRL_ADD_CERT, g_noaccess), "CTRL_ADD_CERT noaccess");
                CHECK(!CryptMsgControl(hm, 0, CMSG_CTRL_DEL_CERT, g_noaccess), "CTRL_DEL_CERT noaccess");
                CHECK(!CryptMsgControl(hm, 0, CMSG_CTRL_DEL_SIGNER, g_noaccess), "CTRL_DEL_SIGNER noaccess");
                CHECK(!CryptMsgControl(hm, 0, CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR, g_noaccess), "CTRL_ADD_UNAUTH noaccess");
                CHECK(!CryptMsgControl(hm, 0, CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR, g_noaccess), "CTRL_DEL_UNAUTH noaccess");

                /* Forged CERT_CONTEXT with NULL pCertInfo in VERIFY_SIGNATURE_EX */
                CERT_CONTEXT bad_cert;
                memset(&bad_cert, 0, sizeof(bad_cert));
                CMSG_CTRL_VERIFY_SIGNATURE_EX_PARA vp;
                memset(&vp, 0, sizeof(vp));
                vp.cbSize = sizeof(vp);
                vp.dwSignerIndex = 0;
                vp.dwSignerType = CMSG_VERIFY_SIGNER_CERT;
                vp.pvSigner = &bad_cert;
                CHECK(!CryptMsgControl(hm, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &vp), "CTRL_VERIFY_EX NULL pCertInfo");

                /* CMSG_CTRL_ADD_CMS_SIGNER_INFO with bad nested pointers + ADD_SIGNER + Countersign + GetParam ro buf */
                CMSG_CMS_SIGNER_INFO bad_si;
                memset(&bad_si, 0, sizeof(bad_si));
                bad_si.dwVersion = 1;
                bad_si.SignerId.dwIdChoice = CERT_ID_ISSUER_SERIAL_NUMBER;
                bad_si.SignerId.IssuerSerialNumber.Issuer.cbData = 16;
                bad_si.SignerId.IssuerSerialNumber.Issuer.pbData = (BYTE *)g_noaccess;
                bad_si.HashAlgorithm.pszObjId = (LPSTR)g_noaccess;
                CHECK(!CryptMsgControl(hm, 0, CMSG_CTRL_ADD_CMS_SIGNER_INFO, &bad_si), "CTRL_ADD_CMS_SIGNER_INFO bad nested ptrs");
                CHECK(!CryptMsgControl(hm, 0, CMSG_CTRL_ADD_SIGNER, g_noaccess), "CTRL_ADD_SIGNER noaccess");
                CHECK(!CryptMsgCountersign(hm, 0, 1, (PCMSG_SIGNER_ENCODE_INFO)g_noaccess), "CryptMsgCountersign noaccess");
                DWORD gl = 4096;
                CHECK(!CryptMsgGetParam(hm, CMSG_CONTENT_PARAM, 0, g_ro_page, &gl), "CryptMsgGetParam ro buf");

                /* CryptMsgGetAndVerifySigner unprobed out/index/stores */
                CHECK(!CryptMsgGetAndVerifySigner(hm, 0, NULL, 0, (PCCERT_CONTEXT *)g_ro_page, NULL), "GetAndVerify ro signer");
                CHECK(!CryptMsgGetAndVerifySigner(hm, 1, (HCERTSTORE *)g_noaccess, 0, NULL, NULL), "GetAndVerify noaccess stores");
                CHECK(!CryptMsgGetAndVerifySigner(hm, 0, NULL, CMSG_USE_SIGNER_INDEX_FLAG, NULL, (DWORD *)g_noaccess), "GetAndVerify noaccess index");

                CryptMsgClose(hm);
            }
        }
        /* Countersignature unprobed inputs */
        CHECK(!CryptMsgVerifyCountersignatureEncoded(0, PKCS_7_ASN_ENCODING, (PBYTE)g_noaccess, 32, (PBYTE)g_noaccess, 32, (PCERT_INFO)g_noaccess),
              "VerifyCountersig noaccess");
        CHECK(!CryptMsgVerifyCountersignatureEncodedEx(0, PKCS_7_ASN_ENCODING, (PBYTE)g_noaccess, 32, (PBYTE)g_noaccess, 32, 1, g_noaccess, 0, NULL),
              "VerifyCountersigEx noaccess");
    }

    /* 2. crypt_cert.cpp: unprobed inputs/outputs & NULL pCertInfo */
    {
        CHECK(!CertCompareIntegerBlob((PCRYPT_INTEGER_BLOB)g_noaccess, (PCRYPT_INTEGER_BLOB)g_noaccess), "CertCompareIntegerBlob noaccess");
        CHECK(!CertCompareCertificate(X509_ASN_ENCODING, (PCERT_INFO)g_noaccess, (PCERT_INFO)g_noaccess), "CertCompareCertificate noaccess");
        CHECK(CertGetPublicKeyLength(X509_ASN_ENCODING, (PCERT_PUBLIC_KEY_INFO)g_noaccess) == 0, "CertGetPublicKeyLength noaccess");
        CHECK(CertVerifyTimeValidity((LPFILETIME)g_noaccess, (PCERT_INFO)g_noaccess) == -1, "CertVerifyTimeValidity noaccess");
        CHECK(!CertGetIntendedKeyUsage(X509_ASN_ENCODING, cert->pCertInfo, (BYTE *)g_ro_page, 2), "CertGetIntendedKeyUsage ro out");
        CHECK(!CertGetIntendedKeyUsage(X509_ASN_ENCODING, (PCERT_INFO)g_noaccess, (BYTE *)g_ro_page, 2), "CertGetIntendedKeyUsage noaccess ci");

        CERT_CONTEXT null_ci;
        memset(&null_ci, 0, sizeof(null_ci));
        CHECK(!CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT, (void *)cert,
                                                 CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, &null_ci, 0, NULL),
              "CryptVerifyCertificateSignatureEx NULL issuer pCertInfo");
        BCRYPT_KEY_HANDLE hk = NULL;
        CHECK(!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, (PCERT_PUBLIC_KEY_INFO)g_noaccess, 0, NULL, &hk),
              "CryptImportPublicKeyInfoEx2 noaccess spki");
        CHECK(!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &cert->pCertInfo->SubjectPublicKeyInfo, 0, NULL, (BCRYPT_KEY_HANDLE *)g_ro_page),
              "CryptImportPublicKeyInfoEx2 ro key");
        PCRL_ENTRY crle = NULL;
        CHECK(!CertFindCertificateInCRL(&null_ci, (PCCRL_CONTEXT)g_noaccess, 0, NULL, &crle),
              "CertFindCertificateInCRL noaccess");
        CHECK(!CertIsValidCRLForCertificate(&null_ci, (PCCRL_CONTEXT)g_noaccess, 0, NULL),
              "CertIsValidCRLForCertificate noaccess");
    }

    /* 3. crypt_keys.cpp: NULL pCertInfo in spki_matches via CryptAcquireCertificatePrivateKey */
    {
        CERT_CONTEXT fake_c = *cert;
        fake_c.pCertInfo = NULL;
        HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hp = 0;
        DWORD ks = 0;
        BOOL cf = FALSE;
        /* May fail earlier in getprop or in spki_matches; must never crash */
        BOOL r = CryptAcquireCertificatePrivateKey(&fake_c, CRYPT_ACQUIRE_COMPARE_KEY_FLAG | CRYPT_ACQUIRE_USE_PROV_INFO_FLAG,
                                                   NULL, &hp, &ks, &cf);
        CHECK(!r, "CryptAcquireCertificatePrivateKey NULL pCertInfo r=%d", r);
    }

    /* 4. crypt_chain.cpp: unprobed engine stores, chain out/leaf/para/time, FindChainInStore, VerifyRevocation NULL pCertInfo */
    {
        CERT_CHAIN_ENGINE_CONFIG cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.cbSize = sizeof(cfg);
        cfg.cAdditionalStore = 1;
        cfg.rghAdditionalStore = (HCERTSTORE *)g_noaccess;
        HCERTCHAINENGINE eng = NULL;
        CHECK(!CertCreateCertificateChainEngine(&cfg, &eng) && !eng, "CreateChainEngine noaccess rghAdditionalStore");

        CERT_CHAIN_PARA cp;
        memset(&cp, 0, sizeof(cp));
        cp.cbSize = sizeof(cp);
        PCCERT_CHAIN_CONTEXT ch = NULL;
        CHECK(!CertGetCertificateChain(NULL, cert, NULL, NULL, &cp, 0, NULL, (PCCERT_CHAIN_CONTEXT *)g_ro_page),
              "CertGetCertificateChain ro out");
        CHECK(!CertGetCertificateChain(NULL, (PCCERT_CONTEXT)g_noaccess, NULL, NULL, &cp, 0, NULL, &ch),
              "CertGetCertificateChain noaccess leaf");
        CHECK(!CertGetCertificateChain(NULL, cert, (LPFILETIME)g_noaccess, NULL, &cp, 0, NULL, &ch),
              "CertGetCertificateChain noaccess time");
        CHECK(!CertGetCertificateChain(NULL, cert, NULL, NULL, (PCERT_CHAIN_PARA)g_noaccess, 0, NULL, &ch),
              "CertGetCertificateChain noaccess para");

        HCERTSTORE ms = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        if (ms) {
            CertAddCertificateContextToStore(ms, cert, CERT_STORE_ADD_ALWAYS, NULL);
            FIND_BY_ISSUER_EX fp;
            memset(&fp, 0, sizeof(fp));
            fp.cbSize = sizeof(fp);
            fp.pszUsageIdentifier = (LPCSTR)g_noaccess;
            CHECK(CertFindChainInStore(ms, X509_ASN_ENCODING, CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG,
                                       CERT_CHAIN_FIND_BY_ISSUER, &fp, NULL) == NULL,
                  "CertFindChainInStore noaccess pszUsageIdentifier");

            memset(&fp, 0, sizeof(fp));
            fp.cbSize = sizeof(fp);
            fp.cIssuer = 1;
            fp.rgIssuer = (CERT_NAME_BLOB *)g_noaccess;
            CHECK(CertFindChainInStore(ms, X509_ASN_ENCODING, CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG,
                                       CERT_CHAIN_FIND_BY_ISSUER, &fp, NULL) == NULL,
                  "CertFindChainInStore noaccess rgIssuer");

            memset(&fp, 0, sizeof(fp));
            fp.cbSize = sizeof(fp);
            fp.pdwIssuerChainIndex = (DWORD *)g_ro_page;
            {
                struct find_chain_seh_arg ro_arg = { ms, &fp };
                struct seh_ctx ro_ctx = { 0 };
                int ro_unwound = seh_call(call_find_chain_seh, &ro_arg, &ro_ctx);
                CHECK(ro_unwound && ro_ctx.code == STATUS_ACCESS_VIOLATION,
                      "CertFindChainInStore ro pdwIssuerChainIndex AV unwound=%d code=0x%lx",
                      ro_unwound, (unsigned long)ro_ctx.code);
            }

            /* 5 MiB issuer list accepted cleanly without artificial 4 MiB cap or OOM abort */
            BYTE *big_iss = (BYTE *)VirtualAlloc(NULL, 1u << 20, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (big_iss) {
                CERT_NAME_BLOB big_blobs[5];
                for (int bi = 0; bi < 5; bi++) { big_blobs[bi].cbData = 1u << 20; big_blobs[bi].pbData = big_iss; }
                memset(&fp, 0, sizeof(fp));
                fp.cbSize = sizeof(fp);
                fp.cIssuer = 5;
                fp.rgIssuer = big_blobs;
                CHECK(CertFindChainInStore(ms, X509_ASN_ENCODING, CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG,
                                           CERT_CHAIN_FIND_BY_ISSUER, &fp, NULL) == NULL &&
                      GetLastError() == (DWORD)CRYPT_E_NOT_FOUND,
                      "CertFindChainInStore 5 MiB non-matching issuer list gle=0x%lx", (unsigned long)GetLastError());
                VirtualFree(big_iss, 0, MEM_RELEASE);
            }

            /* SEH unwind out of pfnFindCallback with cIssuer > 0 (must free FindIssuerSnap/c/ch cleanly) */
            CERT_NAME_BLOB match_iss = cert->pCertInfo->Issuer;
            memset(&fp, 0, sizeof(fp));
            fp.cbSize = sizeof(fp);
            fp.cIssuer = 1;
            fp.rgIssuer = &match_iss;
            fp.pfnFindCallback = find_chain_raise_cb;
            struct find_chain_seh_arg sarg = { ms, &fp };
            struct seh_ctx sctx = { 0 };
            int unwound = seh_call(call_find_chain_seh, &sarg, &sctx);
            CHECK(unwound && sctx.code == 0xE0001440u,
                  "CertFindChainInStore SEH unwind unwound=%d code=0x%lx", unwound, (unsigned long)sctx.code);

            CertCloseStore(ms, 0);
        }

        CERT_CONTEXT bad_c;
        memset(&bad_c, 0, sizeof(bad_c));
        void *ctxs[1] = { &bad_c };
        CERT_REVOCATION_STATUS rs;
        memset(&rs, 0, sizeof(rs));
        rs.cbSize = sizeof(rs);
        CHECK(!CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctxs, 0, NULL, &rs),
              "CertVerifyRevocation NULL pCertInfo");
    }

    /* 5. cryptnet.cpp: CryptGetObjectUrl read-only pUrlArray/pUrlInfo & CryptGetTimeValidObject unprobed pvPara */
    {
        HMODULE cn = LoadLibraryA("cryptnet.dll");
        if (cn) {
            pfn_GetObjectUrl pGetUrl = (pfn_GetObjectUrl)GetProcAddress(cn, "CryptGetObjectUrl");
            pfn_GetTimeValidObj pTVO = (pfn_GetTimeValidObj)GetProcAddress(cn, "CryptGetTimeValidObject");
            if (pGetUrl && cdp_cert) {
                DWORD cbA = 4096, cbI = 4096;
                CHECK(!pGetUrl((LPCSTR)2 /* URL_OID_CERTIFICATE_CRL_DIST_POINT */, (void *)cdp_cert, 0,
                               g_ro_page, &cbA, g_ro_page, &cbI, NULL),
                      "CryptGetObjectUrl ro pUrlArray/pUrlInfo");
            }
            if (pTVO) {
                void *obj = NULL;
                CHECK(!pTVO((LPCSTR)2 /* TIME_VALID_OID_GET_CRL */, g_noaccess, NULL, NULL, 0, 500, &obj, NULL, NULL),
                      "CryptGetTimeValidObject noaccess CRL");
            }
        }
    }

    /* 6. cryptdlg.cpp: GetFriendlyNameOfCertA/W ro buf, CertTrustInit/CertTrustCertPolicy unprobed arrays */
    {
        HMODULE cd = LoadLibraryA("cryptdlg.dll");
        CHECK(cd != NULL, "LoadLibrary(cryptdlg.dll)");
        if (cd) {
            pfn_GetFriendlyW pFW = (pfn_GetFriendlyW)GetProcAddress(cd, "GetFriendlyNameOfCertW");
            pfn_GetFriendlyA pFA = (pfn_GetFriendlyA)GetProcAddress(cd, "GetFriendlyNameOfCertA");
            pfn_CertTrustInit pTI = (pfn_CertTrustInit)GetProcAddress(cd, "CertTrustInit");
            pfn_CertTrustCertPolicy pTP = (pfn_CertTrustCertPolicy)GetProcAddress(cd, "CertTrustCertPolicy");
            if (pFW) CHECK(pFW(NULL, (LPWSTR)g_ro_page, 16) == 0, "GetFriendlyNameOfCertW NULL cert ro buf");
            if (pFA) CHECK(pFA(NULL, (LPSTR)g_ro_page, 16) == 0, "GetFriendlyNameOfCertA NULL cert ro buf");

            /* CRYPT_PROVIDER_DATA layout matches src/crypt_int.h PROV_DATA (padded/aligned to 8) */
            BYTE prov_buf[512];
            memset(prov_buf, 0, sizeof(prov_buf));
            /* Fill offsets carefully using a matching struct */
            #pragma pack(push, 8)
            struct {
                DWORD cbStruct; void *pWintrustData; BOOL fOpenedFile; HWND hWndParent; void *pgActionID;
                ULONG_PTR hProv; DWORD dwError, dwRegSec, dwRegPol; void *psPfns;
                DWORD cdwTrustStepErrors; DWORD *padwTrustStepErrors; DWORD chStores; void **pahStores;
                DWORD dwEncoding; void *hMsg; DWORD csSigners; void *pasSigners;
            } pd;
            #pragma pack(pop)
            memset(&pd, 0, sizeof(pd));
            pd.cbStruct = sizeof(pd);
            pd.cdwTrustStepErrors = 40;
            pd.padwTrustStepErrors = (DWORD *)g_noaccess;
            pd.csSigners = 1;
            pd.pasSigners = g_noaccess;
            memcpy(prov_buf, &pd, sizeof(pd));
            if (pTI) CHECK(pTI(prov_buf) != 0, "CertTrustInit noaccess padwTrustStepErrors");
            if (pTP) CHECK(!pTP(prov_buf, 0, FALSE, 0), "CertTrustCertPolicy noaccess pasSigners");
        }
    }
}

/* ================================================================== H14P6B-25: crypto.cpp SSL tickets & HMAC key cap */
typedef LONG (WINAPI *pfn_SslOpenProvider)(ULONG_PTR *, LPCWSTR, DWORD);
typedef LONG (WINAPI *pfn_SslFreeObject)(ULONG_PTR, DWORD);
typedef LONG (WINAPI *pfn_SslDeriveTicketKey)(ULONG_PTR, ULONG_PTR *, const BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *pfn_SslProtectTicket)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pfn_SslUnprotectTicket)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pfn_SslExpandTraffic)(ULONG_PTR, ULONG_PTR, LPCWSTR, ULONG_PTR, ULONG_PTR *, ULONG_PTR *, DWORD);

static void test_h14p6b_25_crypto_ssl_hmac(void)
{
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    CHECK(nc != NULL, "LoadLibrary(ncrypt.dll)");
    if (nc) {
        pfn_SslOpenProvider    pOpen   = (pfn_SslOpenProvider)GetProcAddress(nc, "SslOpenProvider");
        pfn_SslFreeObject      pFree   = (pfn_SslFreeObject)GetProcAddress(nc, "SslFreeObject");
        pfn_SslDeriveTicketKey pDerive = (pfn_SslDeriveTicketKey)GetProcAddress(nc, "SslDeriveSessionTicketKey");
        pfn_SslProtectTicket   pProt   = (pfn_SslProtectTicket)GetProcAddress(nc, "SslProtectSessionTicket");
        pfn_SslUnprotectTicket pUnprot = (pfn_SslUnprotectTicket)GetProcAddress(nc, "SslUnprotectSessionTicket");
        pfn_SslExpandTraffic   pExpand = (pfn_SslExpandTraffic)GetProcAddress(nc, "SslExpandTrafficKeys");
        CHECK(pOpen && pFree && pDerive && pProt && pUnprot && pExpand, "ncrypt Ssl* exports");

        if (pOpen && pFree && pDerive && pProt && pUnprot && pExpand) {
            ULONG_PTR prov = 0, key = 0;
            CHECK(pOpen(&prov, NULL, 0) == 0 && prov, "SslOpenProvider");
            static const BYTE seed[16] = "h14p6b25-seed!!";
            CHECK(pDerive(prov, &key, seed, sizeof(seed), 0) == 0 && key, "SslDeriveSessionTicketKey");
            if (prov && key) {
                /* 1. Tampered GCM tag must NOT leak unauthenticated plaintext into pbPlain */
                static const BYTE secret[48] = "TOP-SECRET-SESSION-TICKET-PLAINTEXT-H14P6B25!!";
                BYTE ct[128];
                DWORD cb = 0;
                CHECK(pProt(prov, key, secret, sizeof(secret), ct, sizeof(ct), &cb, 0) == 0 && cb == sizeof(secret) + 28,
                      "SslProtectSessionTicket cb=%lu", (unsigned long)cb);
                ct[cb - 1] ^= 0xFF; /* corrupt GCM tag */
                BYTE plain[64];
                memset(plain, 0xAA, sizeof(plain));
                DWORD pt_cb = 0;
                LONG rc = pUnprot(prov, key, ct, cb, plain, sizeof(plain), &pt_cb, 0);
                CHECK(rc == (LONG)0x80090005u /* NTE_BAD_DATA */, "tampered tag rc=0x%lx", (unsigned long)rc);
                int leaked = 0;
                for (size_t i = 0; i < sizeof(secret); i++) if (plain[i] != 0xAA) { leaked = 1; break; }
                CHECK(!leaked, "H14P6B-25: tampered GCM tag leaked plaintext into pbPlain!");

                /* 2. In-place overlapping SslProtectSessionTicket (pbProtected == pbPlain) */
                BYTE inplace[128];
                memcpy(inplace, secret, sizeof(secret));
                DWORD icb = 0;
                rc = pProt(prov, key, inplace, sizeof(secret), inplace, sizeof(inplace), &icb, 0);
                CHECK(rc == 0 && icb == sizeof(secret) + 28, "in-place SslProtectSessionTicket rc=0x%lx", (unsigned long)rc);
                BYTE recovered[64];
                memset(recovered, 0, sizeof(recovered));
                DWORD rcb = 0;
                rc = pUnprot(prov, key, inplace, icb, recovered, sizeof(recovered), &rcb, 0);
                CHECK(rc == 0 && rcb == sizeof(secret) && memcmp(recovered, secret, sizeof(secret)) == 0,
                      "H14P6B-25: in-place SslProtectSessionTicket corrupted ciphertext rc=0x%lx", (unsigned long)rc);

                /* 3. SslExpandTrafficKeys: positive + invalid server out pointer leaves client untouched */
                ULONG_PTR ck = 0, sk = 0;
                rc = pExpand(prov, key, L"SHA256", 0, &ck, &sk, 0);
                CHECK(rc == 0 && ck && sk, "SslExpandTrafficKeys ok rc=0x%lx", (unsigned long)rc);
                if (ck) pFree(ck, 0);
                if (sk) pFree(sk, 0);

                ck = 0x1234;
                rc = pExpand(prov, key, L"SHA256", 0, &ck, (ULONG_PTR *)g_ro_page, 0);
                CHECK(rc != 0 && ck == 0, "SslExpandTrafficKeys ro server out rc=0x%lx", (unsigned long)rc);

                pFree(key, 0);
            }
            if (prov) pFree(prov, 0);
        }
    }

    /* 4. sym_CryptImportKey HMAC key cap */
    HCRYPTPROV hp = 0;
    if (CryptAcquireContextW(&hp, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        /* Valid 32-byte HMAC key */
        BYTE kb[12 + 32];
        memset(kb, 0, sizeof(kb));
        kb[0] = 8; kb[1] = 2; /* PLAINTEXTKEYBLOB, CUR_BLOB_VERSION */
        DWORD alg = CALG_RC2, kl = 32;
        memcpy(kb + 4, &alg, 4);
        memcpy(kb + 8, &kl, 4);
        HCRYPTKEY hk = 0;
        CHECK(CryptImportKey(hp, kb, sizeof(kb), 0, CRYPT_IPSEC_HMAC_KEY, &hk) && hk != 0,
              "CryptImportKey valid 32B HMAC key gle=0x%lx", (unsigned long)GetLastError());
        if (hk) CryptDestroyKey(hk);

        /* > 1 MiB HMAC key succeeds cleanly (no artificial cap) */
        DWORD big_kl = (2u << 20);
        BYTE *big = (BYTE *)VirtualAlloc(NULL, 12 + big_kl, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (big) {
            big[0] = 8; big[1] = 2;
            memcpy(big + 4, &alg, 4);
            memcpy(big + 8, &big_kl, 4);
            hk = 0;
            BOOL ok = CryptImportKey(hp, big, 12 + big_kl, 0, CRYPT_IPSEC_HMAC_KEY, &hk);
            CHECK(ok && hk != 0, "H14P6B-25: 2 MiB HMAC key succeeds gle=0x%lx", (unsigned long)GetLastError());
            if (hk) CryptDestroyKey(hk);
            VirtualFree(big, 0, MEM_RELEASE);
        }
        CryptReleaseContext(hp, 0);
    }
}

/* ================================================================== H14P6B-33 & H14P6B-34: PFX + CryptDecryptMessage */
static void test_h14p6b_33_34_pfx_and_msg(PCCERT_CONTEXT cert)
{
    if (!cert) return;

    /* H14P6B-33: PFX export/import with PKCS12_NO_PERSIST_KEY | PKCS12_PREFER_CNG_KSP round-trip */
    HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(st != NULL, "CertOpenStore memory");
    if (st) {
        CHECK(CertAddCertificateContextToStore(st, cert, CERT_STORE_ADD_ALWAYS, NULL), "CertAddCertificateContextToStore");
        CRYPT_DATA_BLOB pfx = { 0, NULL };
        if (PFXExportCertStoreEx(st, &pfx, L"pw1440", NULL, EXPORT_PRIVATE_KEYS) && pfx.cbData) {
            pfx.pbData = (BYTE *)malloc(pfx.cbData);
            if (pfx.pbData && PFXExportCertStoreEx(st, &pfx, L"pw1440", NULL, EXPORT_PRIVATE_KEYS)) {
                HCERTSTORE imp = PFXImportCertStore(&pfx, L"pw1440", 0x8000u /* PKCS12_NO_PERSIST_KEY */ | 0x200u /* PKCS12_PREFER_CNG_KSP */);
                CHECK(imp != NULL, "PFXImportCertStore CNG NO_PERSIST_KEY gle=0x%lx", (unsigned long)GetLastError());
                if (imp) CertCloseStore(imp, 0);
            }
            free(pfx.pbData);
        }

        /* H14P6B-34: CryptDecryptMessage must preserve E_ACCESS_VIOLATION (not overwrite with ERROR_MORE_DATA) */
        CRYPT_ENCRYPT_MESSAGE_PARA ep;
        memset(&ep, 0, sizeof(ep));
        ep.cbSize = sizeof(ep);
        ep.dwMsgEncodingType = PKCS_7_ASN_ENCODING | X509_ASN_ENCODING;
        ep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)"2.16.840.1.101.3.4.1.42"; /* AES-256-CBC */
        static const BYTE plain[] = "secret-msg-h14p6b34";
        BYTE enc[4096];
        DWORD enc_cb = sizeof(enc);
        PCCERT_CONTEXT recips[1] = { cert };
        BOOL eok = CryptEncryptMessage(&ep, 1, recips, plain, sizeof(plain) - 1, enc, &enc_cb);
        CHECK(eok && enc_cb > 0, "CryptEncryptMessage ok=%d gle=0x%lx", eok, (unsigned long)GetLastError());
        if (eok) {
            CRYPT_DECRYPT_MESSAGE_PARA dp;
            memset(&dp, 0, sizeof(dp));
            dp.cbSize = sizeof(dp);
            dp.dwMsgAndCertEncodingType = PKCS_7_ASN_ENCODING | X509_ASN_ENCODING;
            dp.cCertStore = 1;
            dp.rghCertStore = &st;

            DWORD out_cb = 1024;
            PCCERT_CONTEXT xchg = (PCCERT_CONTEXT)(uintptr_t)0xDEAD;
            BOOL dok = CryptDecryptMessage(&dp, enc, enc_cb, (BYTE *)g_ro_page, &out_cb, &xchg);
            DWORD gle = GetLastError();
            CHECK(!dok && xchg == NULL && gle == 0xC0000005u,
                  "H14P6B-34: CryptDecryptMessage ro out dok=%d xchg=%p gle=0x%lx (expected 0xC0000005)",
                  dok, (void *)xchg, (unsigned long)gle);

            /* Positive: decrypt into valid buffer works */
            BYTE out_ok[256];
            out_cb = sizeof(out_ok);
            xchg = NULL;
            dok = CryptDecryptMessage(&dp, enc, enc_cb, out_ok, &out_cb, &xchg);
            CHECK(dok && out_cb == sizeof(plain) - 1 && memcmp(out_ok, plain, out_cb) == 0 && xchg != NULL,
                  "CryptDecryptMessage positive ok=%d cb=%lu", dok, (unsigned long)out_cb);
            if (xchg) CertFreeCertificateContext(xchg);

            /* Positive: CryptSignAndEncryptMessage size query + real output */
            CRYPT_SIGN_MESSAGE_PARA sp;
            memset(&sp, 0, sizeof(sp));
            sp.cbSize = sizeof(sp);
            sp.dwMsgEncodingType = PKCS_7_ASN_ENCODING | X509_ASN_ENCODING;
            sp.pSigningCert = cert;
            sp.HashAlgorithm.pszObjId = (LPSTR)"2.16.840.1.101.3.4.2.1";
            DWORD se_cb = 0;
            CHECK(CryptSignAndEncryptMessage(&sp, &ep, 1, recips, plain, sizeof(plain) - 1, NULL, &se_cb) && se_cb > 0,
                  "CryptSignAndEncryptMessage size query cb=%lu gle=0x%lx", (unsigned long)se_cb, (unsigned long)GetLastError());
            BYTE *se_buf = (BYTE *)malloc(se_cb + 256);
            DWORD se_cap = se_cb + 256;
            CHECK(se_buf && CryptSignAndEncryptMessage(&sp, &ep, 1, recips, plain, sizeof(plain) - 1, se_buf, &se_cap) && se_cap > 0,
                  "CryptSignAndEncryptMessage real cb=%lu gle=0x%lx", (unsigned long)se_cap, (unsigned long)GetLastError());
            free(se_buf);
        }
        CertCloseStore(st, 0);
    }
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_rw_cb    = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_noaccess || !g_ro_page || !g_rw_cb) {
        printf("FAIL: VirtualAlloc setup\n");
        return 1;
    }

    PCCERT_CONTEXT cert = make_self_cert("CN=H14P6BCry1", FALSE);
    PCCERT_CONTEXT cdp_cert = make_self_cert("CN=H14P6BCry1CDP", TRUE);
    CHECK(cert != NULL && cdp_cert != NULL, "make_self_cert");

    test_h14p6b_2_cryptnet_unwind();
    test_h14p6b_8_cryptxml_bcrypt_handle(cert);
    test_h14p6b_20_32_crypt_sip();
    test_h14p6b_21_cmsg_nx_stream();
    if (cert) test_h14p6b_22_probes(cert, cdp_cert);
    test_h14p6b_25_crypto_ssl_hmac();
    if (cert) test_h14p6b_33_34_pfx_and_msg(cert);

    if (cert) {
        DWORD cb = 0;
        if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &cb) && cb >= sizeof(CRYPT_KEY_PROV_INFO)) {
            CRYPT_KEY_PROV_INFO *kpi = (CRYPT_KEY_PROV_INFO *)calloc(1, cb);
            if (kpi) {
                if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, kpi, &cb) && kpi->pwszContainerName) {
                    HCRYPTPROV hp = 0;
                    CryptAcquireContextW(&hp, kpi->pwszContainerName, kpi->pwszProvName, kpi->dwProvType, CRYPT_DELETEKEYSET | CRYPT_SILENT);
                }
                free(kpi);
            }
        }
        CertFreeCertificateContext(cert);
    }
    if (cdp_cert) {
        DWORD cb = 0;
        if (CertGetCertificateContextProperty(cdp_cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &cb) && cb >= sizeof(CRYPT_KEY_PROV_INFO)) {
            CRYPT_KEY_PROV_INFO *kpi = (CRYPT_KEY_PROV_INFO *)calloc(1, cb);
            if (kpi) {
                if (CertGetCertificateContextProperty(cdp_cert, CERT_KEY_PROV_INFO_PROP_ID, kpi, &cb) && kpi->pwszContainerName) {
                    HCRYPTPROV hp = 0;
                    CryptAcquireContextW(&hp, kpi->pwszContainerName, kpi->pwszProvName, kpi->dwProvType, CRYPT_DELETEKEYSET | CRYPT_SILENT);
                }
                free(kpi);
            }
        }
        CertFreeCertificateContext(cdp_cert);
    }
    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_rw_cb, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H14_P6B_CRY1_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H14_P6B_CRY1_1440 OK\n");
    return 0;
}
