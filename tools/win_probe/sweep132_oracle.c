/*
 * sweep132_oracle.c - suite "q1440locks": an object whose user ends in the middle of a call (question 84), and SSPI and
 * certificate functions with bad buffers, files that cannot be written and two threads (question 8).
 *   lockend     every case is a process of its own: a worker is inside a call on a shared object and ends (TerminateThread,
 *               ExitProcess, ExitThread from a vectored handler) or is suspended; then another thread uses the same object
 *   schannel    EncryptMessage and DecryptMessage with buffers that cannot be read or written, TLS in memory
 *   certstore   CertAddCertificateContextToStore, CertDeleteCertificateFromStore, COMMIT and CertCloseStore on a file store
 *   cryptmsg    CryptMsgUpdate from two threads on one message
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <bcrypt.h>
#include <wincrypt.h>
#define SECURITY_WIN32
#include <sspi.h>
#include <schannel.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")
#endif

/* ==== lockend ==== */
enum { K_BENC, K_BDEC, K_BHASH, K_CHASH, K_CENC, K_GDI, K_MSVCRT, K_UCRT, K_HEAP, KINDS };
enum { W_CONTROL, W_TERMINATE, W_EXITPROCESS, W_VEH, W_SUSPENDED, WAYS };
static const char *const kname[] = { "BCryptEncrypt", "BCryptDecrypt", "BCryptHashData", "CryptHashData", "CryptEncrypt", "StretchBlt", "fwrite.msvcrt", "fwrite.ucrtbase", "HeapValidate" };
static const char *const wname[] = { "control", "TerminateThread", "ExitProcess_and_detach_uses_it", "ExitThread_from_vectored_handler", "SuspendThread" };
typedef struct { volatile LONG step, inside, calls, fault; char use[90], close[90]; } Lk;   /* step 1: before the use, 2: used, 3: closed */
enum { BIG = 16 << 20 };
static Lk *g_lk;
static int g_kind, g_way = -1;
static BYTE *g_buf, *g_out;
static BCRYPT_KEY_HANDLE g_bk; static BCRYPT_HASH_HANDLE g_bh;
static HCRYPTPROV g_prov; static HCRYPTKEY g_ck; static HCRYPTHASH g_ch;
static HDC g_dc, g_src;
static void *g_file; static HANDLE g_heap;
typedef void *(__cdecl *fopen_t)(const char *, const char *);
typedef size_t (__cdecl *fwrite_t)(const void *, size_t, size_t, void *);
typedef int (__cdecl *fseek_t)(void *, long, int);
typedef int (__cdecl *setvbuf_t)(void *, char *, int, size_t);
typedef int (__cdecl *fclose_t)(void *);
static fwrite_t c_fwrite; static fseek_t c_fseek; static fclose_t c_fclose;

static LONGLONG op(DWORD n)     /* n bytes; the calls of both threads */
{
    ULONG got = 0;
    DWORD len = n;
    static const UCHAR iv0[16];
    UCHAR iv[16];
    memcpy(iv, iv0, 16);
    switch (g_kind) {
    case K_BENC: return (ULONG)BCryptEncrypt(g_bk, g_buf, n, NULL, iv, 16, g_out, n, &got, 0);
    case K_BDEC: return (ULONG)BCryptDecrypt(g_bk, g_buf, n, NULL, iv, 16, g_out, n, &got, 0);
    case K_BHASH: return (ULONG)BCryptHashData(g_bh, g_buf, n, 0);
    case K_CHASH: return CryptHashData(g_ch, g_buf, n, 0);
    case K_CENC: return CryptEncrypt(g_ck, 0, FALSE, 0, g_buf, &len, n);
    case K_GDI: return n == BIG ? StretchBlt(g_dc, 0, 0, 1900, 1900, g_src, 0, 0, 1000, 1000, SRCCOPY) : (LONGLONG)SetPixel(g_dc, 1, 1, RGB(1, 2, 3));
    case K_MSVCRT: case K_UCRT: if (g_way != W_VEH) c_fseek(g_file, 0, 0); return (LONGLONG)c_fwrite(g_buf, 1, n, g_file);
    case K_HEAP: if (n == BIG && g_way == W_VEH) return HeapWalk(g_heap, (PROCESS_HEAP_ENTRY *)(g_buf + BIG)); return n == BIG ? HeapValidate(g_heap, 0, NULL) : HeapAlloc(g_heap, 0, 16) != NULL;
    }
    return -1;
}
static LONGLONG op_close(void)
{
    switch (g_kind) {
    case K_BENC: case K_BDEC: return (ULONG)BCryptDestroyKey(g_bk);
    case K_BHASH: return (ULONG)BCryptDestroyHash(g_bh);
    case K_CHASH: return CryptDestroyHash(g_ch);
    case K_CENC: return CryptDestroyKey(g_ck);
    case K_GDI: return DeleteDC(g_dc);
    case K_MSVCRT: case K_UCRT: return c_fclose(g_file);
    case K_HEAP: return HeapDestroy(g_heap);
    }
    return -1;
}
static void use_it(void)
{
    ULONGLONG t = GetTickCount64();
    LONGLONG r;
    DWORD e;
    g_lk->step = 1;
    SetLastError(SEED);
    r = op(16); e = GetLastError();
    snprintf(g_lk->use, sizeof g_lk->use, "%llX/%s%lX", (unsigned long long)r, e == SEED ? "kept:" : "", e == SEED ? 0 : e);
    if (GetTickCount64() - t > 500) strcat(g_lk->use, " after_a_wait");
    g_lk->step = 2;
    SetLastError(SEED);
    r = op_close(); e = GetLastError();
    snprintf(g_lk->close, sizeof g_lk->close, "%llX/%s%lX", (unsigned long long)r, e == SEED ? "kept:" : "", e == SEED ? 0 : e);
    g_lk->step = 3;
}
static DWORD g_wtid;
static LONG CALLBACK lk_veh(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() == g_wtid && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && g_way == W_VEH) { g_lk->fault = 1; ExitThread(77); }
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI lk_worker(void *p)
{
    (void)p;
    g_wtid = GetCurrentThreadId();
    do { g_lk->inside = 1; op(BIG); g_lk->inside = 0; g_lk->calls++; } while (g_way != W_CONTROL && g_way != W_VEH);
    return 0;
}
static DWORD WINAPI lk_user(void *p) { (void)p; use_it(); return 0; }
static void NTAPI at_detach(void *m, DWORD why, void *r) { (void)m; (void)r; if (why == DLL_PROCESS_DETACH && g_lk && g_way == W_EXITPROCESS) use_it(); }
#ifdef _MSC_VER
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:q1440_tls_cb")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_q1440_tls_cb")
#endif
#pragma const_seg(".CRT$XLB")
extern const PIMAGE_TLS_CALLBACK q1440_tls_cb;
const PIMAGE_TLS_CALLBACK q1440_tls_cb = at_detach;
#pragma const_seg()
#else
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK q1440_tls_cb = at_detach;
#endif
static int lk_main(int argc, char **argv)
{
    HANDLE m = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, argv[2]), t;
    BCRYPT_ALG_HANDLE a;
    UCHAR key[16] = { 1, 2, 3 };
    DWORD old;
    int i;
    BITMAPINFO bi;
    void *bits;
    (void)argc;
    if (!m) return 1;
    g_lk = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    g_kind = atoi(argv[3]);
    g_buf = VirtualAlloc(NULL, BIG + 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); g_out = VirtualAlloc(NULL, BIG, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    switch (g_kind) {
    case K_BENC: case K_BDEC:
        BCryptOpenAlgorithmProvider(&a, BCRYPT_AES_ALGORITHM, NULL, 0);
        BCryptGenerateSymmetricKey(a, &g_bk, NULL, 0, key, 16, 0); break;
    case K_BHASH: BCryptOpenAlgorithmProvider(&a, BCRYPT_SHA256_ALGORITHM, NULL, 0); BCryptCreateHash(a, &g_bh, NULL, 0, NULL, 0, 0); break;
    case K_CHASH: case K_CENC:
        CryptAcquireContextW(&g_prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
        if (g_kind == K_CHASH) CryptCreateHash(g_prov, CALG_SHA_256, 0, 0, &g_ch); else CryptGenKey(g_prov, CALG_AES_128, 0, &g_ck);
        break;
    case K_GDI:
        memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 2000; bi.bmiHeader.biHeight = 2000; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
        g_dc = CreateCompatibleDC(NULL); SelectObject(g_dc, CreateDIBSection(NULL, &bi, 0, &bits, NULL, 0)); g_src = CreateCompatibleDC(NULL); SelectObject(g_src, CreateDIBSection(NULL, &bi, 0, &bits, NULL, 0));
        SetStretchBltMode(g_dc, HALFTONE); break;
    case K_MSVCRT: case K_UCRT: {
        HMODULE c = LoadLibraryA(g_kind == K_MSVCRT ? "msvcrt.dll" : "ucrtbase.dll");
        c_fwrite = (fwrite_t)GET(c, "fwrite"); c_fseek = (fseek_t)GET(c, "fseek"); c_fclose = (fclose_t)GET(c, "fclose");
        g_file = ((fopen_t)GET(c, "fopen"))(argv[5], "wb");
        if (!g_file) return 2;
        if (atoi(argv[4]) == W_VEH) ((setvbuf_t)GET(c, "setvbuf"))(g_file, NULL, 0, 4 * BIG);
        break; }
    case K_HEAP: g_heap = HeapCreate(0, 0, 0); for (i = 0; i < 200000; i++) HeapAlloc(g_heap, 0, 100); break;
    }
    g_way = atoi(argv[4]);
    if (g_way == W_VEH) { VirtualProtect(g_buf + (g_kind == K_HEAP ? BIG : BIG / 2), 0x1000, PAGE_NOACCESS, &old); AddVectoredExceptionHandler(1, lk_veh); }
    t = CreateThread(NULL, 0, lk_worker, NULL, 0, NULL);
    if (g_way == W_CONTROL || g_way == W_VEH) WaitForSingleObject(t, 3000);
    else for (i = 0; i < 3000 && (g_lk->calls < 1 || !g_lk->inside); i++) Sleep(1);      /* the second call and later ones */
    if (g_way != W_CONTROL && g_way != W_VEH) Sleep(3);
    if (g_way == W_TERMINATE) { TerminateThread(t, 5); WaitForSingleObject(t, 1000); }
    if (g_way == W_SUSPENDED) { CONTEXT c; SuspendThread(t); memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_INTEGER; GetThreadContext(t, &c); }
    if (g_way == W_EXITPROCESS) ExitProcess(9);
    WaitForSingleObject(CreateThread(NULL, 0, lk_user, NULL, 0, NULL), 2000);
    TerminateProcess(GetCurrentProcess(), 8);
    return 0;
}
static void grp_lockend(int arg)
{
    static Lk *sh[WAYS]; static HANDLE pr[WAYS]; static ULONGLONG t0;
    int k, w, i;
    (void)arg;
    for (k = 0; k < KINDS; k++) {
        for (i = 0; i < WAYS; i++) pr[i] = NULL;
        for (w = 0; w < WAYS; w++) {
            DWORD code = 0, wr;
            ULONGLONG gone;
            if (!CASE("%s.%s", kname[k], wname[w])) continue;
            if (!pr[w]) for (i = w; i < WAYS; i++) {     /* the first case of a kind starts all its ways at once */
                char nm[60], me[MAX_PATH], cmd[4000];
                HANDLE m;
                STARTUPINFOA si; PROCESS_INFORMATION pi;
                snprintf(nm, sizeof nm, "Local\\q1440lk_%lu_%d_%d", GetCurrentProcessId(), k, i);
                m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(Lk), nm);
                sh[i] = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
                GetModuleFileNameA(NULL, me, MAX_PATH);
                snprintf(cmd, sizeof cmd, "\"%s\" lock %s %d %d \"%ls\\lk%d_%d.bin\"", me, nm, k, i, g_dir, k, i);
                memset(&si, 0, sizeof si); si.cb = sizeof si;
                if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { pr[i] = pi.hProcess; CloseHandle(pi.hThread); }
                t0 = GetTickCount64();
            }
            if (!pr[w]) { SKIPROW("no_process"); continue; }
            gone = GetTickCount64() - t0;
            wr = WaitForSingleObject(pr[w], gone < 7000 ? (DWORD)(7000 - gone) : 0);
            if (wr) { TerminateProcess(pr[w], 99); WaitForSingleObject(pr[w], 1000); }
            GetExitCodeProcess(pr[w], &code);
            g_ret = sh[w]->step; g_err = SEED; g_exc = 0;
            ROW("%s use=%s close=%s worker_was_inside=%ld fault=%ld exit_code=%lX", sh[w]->step == 3 ? "returns" : sh[w]->step == 2 ? "CLOSE_HANGS" : sh[w]->step == 1 ? wr ? "USE_HANGS" : code == 9 || code > 99 ? "PROCESS_ENDS_IN_THE_USE" : "USE_HANGS" : "not_reached", sh[w]->use[0] ? sh[w]->use : "-", sh[w]->close[0] ? sh[w]->close : "-", sh[w]->inside, sh[w]->fault, code);
        }
    }
}

/* ==== schannel ==== */
static PCCERT_CONTEXT g_cert;
static HCRYPTPROV g_cp;
static PCCERT_CONTEXT own_cert(void)
{
    static WCHAR cont[60];
    CRYPT_KEY_PROV_INFO kpi;
    BYTE nm[128];
    CERT_NAME_BLOB sub;
    HCRYPTKEY k;
    sub.cbData = sizeof nm; sub.pbData = nm;
    CertStrToNameW(X509_ASN_ENCODING, L"CN=q1440.test", CERT_X500_NAME_STR, NULL, nm, &sub.cbData, NULL);
    _snwprintf(cont, 60, L"q1440_%lu", GetCurrentProcessId());
    if (!CryptAcquireContextW(&g_cp, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) return NULL;
    CryptGenKey(g_cp, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &k); CryptDestroyKey(k);
    memset(&kpi, 0, sizeof kpi); kpi.pwszContainerName = cont; kpi.pwszProvName = (WCHAR *)MS_ENH_RSA_AES_PROV_W; kpi.dwProvType = PROV_RSA_AES; kpi.dwKeySpec = AT_KEYEXCHANGE;
    return CertCreateSelfSignCertificate(g_cp, &sub, 0, &kpi, NULL, NULL, NULL, NULL);
}
static void own_cert_done(void) { HCRYPTPROV p; WCHAR c[60]; _snwprintf(c, 60, L"q1440_%lu", GetCurrentProcessId()); if (g_cp) CryptReleaseContext(g_cp, 0); CryptAcquireContextW(&p, c, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET); }
typedef struct { CredHandle cc, sc; CtxtHandle c, s; LONG cs, ss; SecPkgContext_StreamSizes z; } Tls;
static int handshake(Tls *t, int v12)
{
    static BYTE cb[0x10000], sb[0x10000];
    SCHANNEL_CRED a;
    DWORD cn = 0, sn = 0;
    int i, hc = 0, hs = 0;
    memset(t, 0, sizeof *t);
    memset(&a, 0, sizeof a); a.dwVersion = SCHANNEL_CRED_VERSION; a.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS; a.grbitEnabledProtocols = v12 ? SP_PROT_TLS1_2_CLIENT : 0;
    t->cs = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &a, NULL, NULL, &t->cc, NULL);
    a.dwFlags = 0; a.cCreds = 1; a.paCred = &g_cert; a.grbitEnabledProtocols = v12 ? SP_PROT_TLS1_2_SERVER : 0;
    t->ss = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &a, NULL, NULL, &t->sc, NULL);
    if (t->cs || t->ss) return 0;
    t->cs = t->ss = SEC_I_CONTINUE_NEEDED;
    for (i = 0; i < 12 && (t->cs == SEC_I_CONTINUE_NEEDED || t->ss == SEC_I_CONTINUE_NEEDED); i++) {
        SecBuffer in[2], out; SecBufferDesc id = { SECBUFFER_VERSION, 2, NULL }, od = { SECBUFFER_VERSION, 1, NULL };
        ULONG at;
        id.pBuffers = in; od.pBuffers = &out;
        if (t->cs == SEC_I_CONTINUE_NEEDED) {
            in[0].BufferType = SECBUFFER_TOKEN; in[0].cbBuffer = sn; in[0].pvBuffer = sb; memset(&in[1], 0, sizeof in[1]);
            out.BufferType = SECBUFFER_TOKEN; out.cbBuffer = sizeof cb; out.pvBuffer = cb;
            t->cs = InitializeSecurityContextW(&t->cc, hc ? &t->c : NULL, (WCHAR *)L"q1440.test", ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY | ISC_REQ_MANUAL_CRED_VALIDATION, 0, 0, sn ? &id : NULL, 0, &t->c, &od, &at, NULL);
            hc = 1; sn = 0; cn = out.cbBuffer;
            if (t->cs < 0) return 0;
        }
        if (cn) {
            in[0].BufferType = SECBUFFER_TOKEN; in[0].cbBuffer = cn; in[0].pvBuffer = cb; memset(&in[1], 0, sizeof in[1]);
            out.BufferType = SECBUFFER_TOKEN; out.cbBuffer = sizeof sb; out.pvBuffer = sb;
            t->ss = AcceptSecurityContext(&t->sc, hs ? &t->s : NULL, &id, ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY, 0, &t->s, &od, &at, NULL);
            hs = 1; cn = 0; sn = out.cbBuffer;
            if (t->ss < 0) return 0;
        }
    }
    return t->cs == 0 && t->ss == 0 && QueryContextAttributesW(&t->c, SECPKG_ATTR_STREAM_SIZES, &t->z) == 0;
}
static LONG enc(Tls *t, void *h, void *d, void *tr, DWORD n, SecBuffer *b)
{
    SecBufferDesc dsc = { SECBUFFER_VERSION, 4, NULL };
    memset(b, 0, 4 * sizeof *b); dsc.pBuffers = b;
    b[0].BufferType = SECBUFFER_STREAM_HEADER; b[0].cbBuffer = t->z.cbHeader; b[0].pvBuffer = h;
    b[1].BufferType = SECBUFFER_DATA; b[1].cbBuffer = n; b[1].pvBuffer = d;
    b[2].BufferType = SECBUFFER_STREAM_TRAILER; b[2].cbBuffer = t->z.cbTrailer; b[2].pvBuffer = tr;
    return EncryptMessage(&t->c, 0, &dsc, 0);
}
static LONG dec(Tls *t, void *d, DWORD n, SecBuffer *b)
{
    SecBufferDesc dsc = { SECBUFFER_VERSION, 4, NULL };
    memset(b, 0, 4 * sizeof *b); dsc.pBuffers = b;
    b[0].BufferType = SECBUFFER_DATA; b[0].cbBuffer = n; b[0].pvBuffer = d;
    return DecryptMessage(&t->s, &dsc, 0, NULL);
}
static void grp_schannel(int arg)
{
    static const char *const n[] = { "EncryptMessage.good", "EncryptMessage.data_noaccess", "EncryptMessage.data_readonly", "EncryptMessage.data_ends_in_noaccess", "EncryptMessage.header_noaccess", "EncryptMessage.header_readonly", "EncryptMessage.trailer_noaccess", "EncryptMessage.data_null",
        "DecryptMessage.good", "DecryptMessage.data_noaccess", "DecryptMessage.data_readonly", "DecryptMessage.data_ends_in_noaccess", "DecryptMessage.data_null", "EncryptMessage.descriptor_noaccess", "DecryptMessage.descriptor_noaccess" };
    static BYTE rec[0x8000];
    int v, i;
    (void)arg;
    g_cert = own_cert();
    if (g_from <= 1) INFO("setup", "certificate=%d error=%lX", g_cert != NULL, g_cert ? 0 : GetLastError());
    if (!g_cert) return;
    for (v = 0; v < 2; v++) for (i = 0; i < 15; i++) {
        Tls t;
        SecBuffer b[4];
        SecBufferDesc *ds;
        BYTE *pg, *msg, *na, *at;
        DWORD old, total, e, x;
        LONG again, r2 = 0, w2 = 0;
        LONGLONG r;
        char vals[80];
        if (!CASE("%s.%s", v ? "TLS12" : "default_version", n[i])) continue;
        if (!handshake(&t, v)) { g_ret = t.cs; g_exc = 0; ROWST("no handshake, server=%08lX", t.ss); continue; }
        msg = guarded(0x3000, 0, &na);          /* three pages, then a page that cannot be used */
        pg = VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        memset(pg, 'a', 0x4000);
        memset(rec, 0, sizeof rec);
        ds = (SecBufferDesc *)na;
        if (i < 8) {
            void *h = rec, *d = pg, *tr = rec + 0x4000;
            DWORD len = 0x2000;
            if (i == 1) d = na;
            if (i == 2) { VirtualProtect(pg, 0x4000, PAGE_READONLY, &old); }
            if (i == 3) { at = na - 0x1000; memset(at, 'a', 0x1000); d = at; }
            if (i == 4) h = na;
            if (i == 5) { VirtualProtect(pg, 0x1000, PAGE_READONLY, &old); h = pg; d = pg + 0x1000; }
            if (i == 6) tr = na;
            if (i == 7) d = NULL;
            CALL((LONG)enc(&t, h, d, tr, len, b));
        } else if (i == 13) CALL((LONG)EncryptMessage(&t.c, 0, ds, 0));
        else if (i == 14) CALL((LONG)DecryptMessage(&t.s, ds, 0, NULL));
        else {
            enc(&t, rec, pg, rec + 0x4000, 0x2000, b);
            total = b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer;
            at = i == 11 ? na - 0x1000 : msg;
            memcpy(at, rec, b[0].cbBuffer);
            if (i == 11) memcpy(at + b[0].cbBuffer, pg, 0x1000 - b[0].cbBuffer);
            else { memcpy(at + b[0].cbBuffer, pg, b[1].cbBuffer); memcpy(at + b[0].cbBuffer + b[1].cbBuffer, rec + 0x4000, b[2].cbBuffer); }
            if (i == 10) VirtualProtect(msg, 0x3000, PAGE_READONLY, &old);
            CALL((LONG)dec(&t, i == 9 ? na : i == 12 ? NULL : at, total, b));
        }
        r = g_ret; e = g_err; x = g_exc;
        snprintf(vals, sizeof vals, "%lu:%lu,%lu:%lu,%lu:%lu,%lu:%lu", b[0].BufferType, b[0].cbBuffer, b[1].BufferType, b[1].cbBuffer, b[2].BufferType, b[2].cbBuffer, b[3].BufferType, b[3].cbBuffer);
        if (i >= 13) strcpy(vals, "-");
        /* does the connection still work: a whole message from the client to the server */
        VirtualProtect(msg, 0x3000, PAGE_READWRITE, &old); VirtualProtect(pg, 0x4000, PAGE_READWRITE, &old);
        memset(pg, 'b', 0x100);
        g_exc = 0;
        QUIET(again = enc(&t, rec, pg, rec + 0x4000, 0x100, b));
        if (!again) {
            memcpy(msg, rec, b[0].cbBuffer); memcpy(msg + b[0].cbBuffer, pg, b[1].cbBuffer); memcpy(msg + b[0].cbBuffer + b[1].cbBuffer, rec + 0x4000, b[2].cbBuffer);
            total = b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer;
            QUIET(r2 = dec(&t, msg, total, b));
            w2 = !r2 && b[1].cbBuffer == 0x100 && *(BYTE *)b[1].pvBuffer == 'b';
        }
        g_ret = r; g_err = e; g_exc = x;
        ROWST("buffers=%s next_message: EncryptMessage=%08lX DecryptMessage=%08lX text_ok=%ld", vals, again, r2, w2);
        DeleteSecurityContext(&t.c); DeleteSecurityContext(&t.s); FreeCredentialsHandle(&t.cc); FreeCredentialsHandle(&t.sc);
    }
    own_cert_done();
}

/* ==== certstore ==== */
static int count_certs(HCERTSTORE s) { PCCERT_CONTEXT c = NULL; int n = 0; while ((c = CertEnumCertificatesInStore(s, c)) != NULL) n++; return n; }
static void grp_certstore(int arg)
{
    static const char *const sn[] = { "file.normal", "file.readonly_attribute", "file.CERT_STORE_READONLY_FLAG", "file.commit_enable", "file.commit_enable.became_readonly", "file.commit_enable.became_locked", "file.missing_folder", "file.a_folder" };
    static const char *const on[] = { "add", "delete", "add_then_COMMIT", "add_then_COMMIT_FORCE", "add_then_COMMIT_CLEAR", "add_then_close", "add_then_close_CHECK", "COMMIT_without_change" };
    HCERTSTORE root = CertOpenSystemStoreW(0, L"ROOT");
    PCCERT_CONTEXT c1 = CertEnumCertificatesInStore(root, NULL), c2 = c1 ? CertDuplicateCertificateContext(c1) : NULL;
    int s, o;
    (void)arg;
    if (c2) c2 = CertEnumCertificatesInStore(root, c2);
    INFO("setup", "certificates=%d", (c1 != NULL) + (c2 != NULL));
    if (!c2) return;
    for (s = 0; s < 8; s++) for (o = 0; o < 8; o++) {
        WCHAR p[MAX_PATH];
        HCERTSTORE st;
        HANDLE lock = NULL, h;
        DWORD oe = 0, ae = 0, e, sz0, sz1, ce;
        BOOL add = -1, cl;
        LONGLONG r;
        int cnt = -1;
        if (s >= 6 && o) continue;
        if (!CASE("%s.%s", sn[s], on[o])) continue;
        path_in(p, s == 6 ? L"no_folder\\s.sst" : s == 7 ? L"" : L"s.sst");
        if (s < 6) {
            SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL); DeleteFileW(p);
            st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL); CertAddCertificateContextToStore(st, c1, CERT_STORE_ADD_ALWAYS, NULL);
            CertSaveStore(st, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILENAME_W, p, 0); CertCloseStore(st, 0);
        }
        if (s == 1) SetFileAttributesW(p, FILE_ATTRIBUTE_READONLY);
        SetLastError(SEED);
        st = CertOpenStore(CERT_STORE_PROV_FILENAME_W, X509_ASN_ENCODING, 0, CERT_STORE_OPEN_EXISTING_FLAG | (s == 2 ? CERT_STORE_READONLY_FLAG : s >= 3 && s <= 5 ? CERT_FILE_STORE_COMMIT_ENABLE_FLAG : 0), p);
        if (!st) { g_ret = 0; g_err = GetLastError(); g_exc = 0; ROW("CertOpenStore failed"); continue; }
        if (s == 4) SetFileAttributesW(p, FILE_ATTRIBUTE_READONLY);
        if (s == 5) lock = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        h = CreateFileW(p, 0, 7, NULL, OPEN_EXISTING, 0, NULL); sz0 = GetFileSize(h, NULL); CloseHandle(h);
        if (o >= 2 && o != 7) { SetLastError(SEED); add = CertAddCertificateContextToStore(st, c2, CERT_STORE_ADD_ALWAYS, NULL); ae = GetLastError(); }
        switch (o) {
        case 0: CALL(CertAddCertificateContextToStore(st, c2, CERT_STORE_ADD_ALWAYS, NULL)); break;
        case 1: { PCCERT_CONTEXT x = CertEnumCertificatesInStore(st, NULL); CALL(CertDeleteCertificateFromStore(x)); break; }
        case 2: case 7: CALL(CertControlStore(st, 0, CERT_STORE_CTRL_COMMIT, NULL)); break;
        case 3: CALL(CertControlStore(st, CERT_STORE_CTRL_COMMIT_FORCE_FLAG, CERT_STORE_CTRL_COMMIT, NULL)); break;
        case 4: CALL(CertControlStore(st, CERT_STORE_CTRL_COMMIT_CLEAR_FLAG, CERT_STORE_CTRL_COMMIT, NULL)); break;
        case 5: CALL(CertCloseStore(st, 0)); st = NULL; break;
        case 6: CALL(CertCloseStore(st, CERT_CLOSE_STORE_CHECK_FLAG)); st = NULL; break;
        }
        r = g_ret; e = g_err;
        if (st) cnt = count_certs(st);
        SetLastError(SEED);
        cl = st ? CertCloseStore(st, 0) : -1; ce = GetLastError();
        if (lock) CloseHandle(lock);
        h = CreateFileW(p, 0, 7, NULL, OPEN_EXISTING, 0, NULL); sz1 = GetFileSize(h, NULL); CloseHandle(h);
        g_ret = r; g_err = e; g_exc = 0;
        (void)oe;
        ROW("add=%d/%ld certificates_in_store=%d CertCloseStore_afterwards=%d/%ld file_written=%d", add, ae == SEED ? -1L : (long)ae, cnt, cl, ce == SEED ? -1L : (long)ce, sz1 != sz0);
    }
    { WCHAR p[MAX_PATH]; SetFileAttributesW(path_in(p, L"s.sst"), FILE_ATTRIBUTE_NORMAL); }
}

/* ==== cryptmsg ==== */
static HCRYPTMSG g_m;
static HANDLE g_go;
static volatile LONG g_streamed;
static BYTE *g_enc; static DWORD g_enclen;
static struct { int ok, bad; DWORD err; } g_t2[2];
static BOOL WINAPI on_stream(const void *a, BYTE *p, DWORD n, BOOL f) { (void)a; (void)p; (void)f; InterlockedExchangeAdd(&g_streamed, (LONG)n); return TRUE; }
static DWORD WINAPI mt_blocks(void *a)
{
    static BYTE block[2][4096];
    int me = (int)(ULONG_PTR)a, i;
    WaitForSingleObject(g_go, 5000);
    for (i = 0; i < 500; i++) if (CryptMsgUpdate(g_m, block[me], 4096, FALSE)) g_t2[me].ok++; else { g_t2[me].bad++; g_t2[me].err = GetLastError(); }
    return 0;
}
static DWORD WINAPI mt_whole(void *a)
{
    int me = (int)(ULONG_PTR)a;
    WaitForSingleObject(g_go, 5000);
    if (CryptMsgUpdate(g_m, g_enc, g_enclen, TRUE)) g_t2[me].ok++; else { g_t2[me].bad++; g_t2[me].err = GetLastError(); }
    return 0;
}
static void grp_cryptmsg(int arg)
{
    CMSG_HASHED_ENCODE_INFO hi;
    CMSG_STREAM_INFO si;
    HANDLE t[2];
    int i, r;
    (void)arg;
    memset(&hi, 0, sizeof hi); hi.cbSize = sizeof hi; hi.HashAlgorithm.pszObjId = (char *)szOID_OIWSEC_sha1;
    memset(&si, 0, sizeof si); si.cbContent = 1000 * 4096; si.pfnStreamOutput = on_stream;
    for (r = 0; r < 3; r++) {
        if (!CASE("two_threads.encode_streamed.round_%d", r)) continue;
        memset(g_t2, 0, sizeof g_t2); g_streamed = 0;
        g_go = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_m = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_HASHED, &hi, NULL, &si);
        for (i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, mt_blocks, (void *)(ULONG_PTR)i, 0, NULL);
        SetEvent(g_go);
        WaitForMultipleObjects(2, t, TRUE, 10000);
        CALL(CryptMsgUpdate(g_m, NULL, 0, TRUE));
        ROW("thread0: ok=%d failed=%d/%lX thread1: ok=%d failed=%d/%lX streamed_bytes_more_than_the_content=%ld", g_t2[0].ok, g_t2[0].bad, g_t2[0].err, g_t2[1].ok, g_t2[1].bad, g_t2[1].err, g_streamed - 1000 * 4096);
        CryptMsgClose(g_m);
    }
    g_enc = VirtualAlloc(NULL, 0x120000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); g_enclen = 0x120000;
    g_m = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_HASHED, &hi, NULL, NULL);
    CryptMsgUpdate(g_m, g_enc + 0x20000, 0x100000, TRUE); CryptMsgGetParam(g_m, CMSG_CONTENT_PARAM, 0, g_enc, &g_enclen); CryptMsgClose(g_m);
    if (CASE("two_threads.decode_whole_message")) {
        int one = 0, both = 0, none = 0, ver = 0;
        DWORD err = 0;
        for (r = 0; r < 60; r++) {
            memset(g_t2, 0, sizeof g_t2);
            g_go = CreateEventW(NULL, TRUE, FALSE, NULL);
            g_m = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
            for (i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, mt_whole, (void *)(ULONG_PTR)i, 0, NULL);
            SetEvent(g_go);
            WaitForMultipleObjects(2, t, TRUE, 5000);
            i = g_t2[0].ok + g_t2[1].ok; one += i == 1; both += i == 2; none += i == 0;
            if (g_t2[0].bad) err = g_t2[0].err;
            if (g_t2[1].bad) err = g_t2[1].err;
            ver += CryptMsgControl(g_m, 0, CMSG_CTRL_VERIFY_HASH, NULL);
            CryptMsgClose(g_m); CloseHandle(t[0]); CloseHandle(t[1]); CloseHandle(g_go);
        }
        g_ret = one; g_err = SEED; g_exc = 0;
        ROW("of_60: one_succeeds=%d both=%d none=%d error_of_the_loser=%lX hash_verifies=%d message_bytes=%lu", one, both, none, err, ver, g_enclen);
    }
    if (CASE("one_thread.decode_twice")) {
        BOOL a;
        g_m = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
        a = CryptMsgUpdate(g_m, g_enc, g_enclen, TRUE);
        CALL(CryptMsgUpdate(g_m, g_enc, g_enclen, TRUE));
        ROW("first=%d", a);
    }
}

static const Group groups[] = {
    { "locks_env", grp_env, 0, 0, 5000 },
    { "lockend", grp_lockend, 0, 0, 60000 },
    { "schannel", grp_schannel, 0, 0, 20000 },
    { "certstore", grp_certstore, 0, 0, 10000 },
    { "cryptmsg", grp_cryptmsg, 0, 0, 15000 },
};
int main(int argc, char **argv)
{
    if (argc == 6 && !strcmp(argv[1], "lock")) return lk_main(argc, argv);
    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440locks");
}
