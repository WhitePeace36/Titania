/*
 * test_p137_stk64k_1440: Regression tests for H19C-1 + SIB-STK64K-4 + SIB-STK64K-6
 * (all guest-callable >= 4 KiB stack buffers across advapi32_lsa_efs_safer,
 *  advapi32_sec_audit_ext, crypto_ncrypt, cryptxml, esent, and mshtml_xhr).
 *
 * Each subsystem is invoked on its own fresh 4 KiB-commit thread
 * (CreateThread(NULL, 4096, ...)) so any >= 4 KiB single-shot stack subtraction
 * skips the 4 KiB PAGE_GUARD and faults immediately.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <sddl.h>
#include <ncrypt.h>
#include <initguid.h>
#include <mshtml.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

typedef struct {
    LPTHREAD_START_ROUTINE fn;
    void *arg;
    const char *name;
    SIZE_T stack_delta;
    SIZE_T stack_after;
} Thread4kWrap;

static DWORD WINAPI wrap_4k_thread(LPVOID p)
{
    Thread4kWrap *w = (Thread4kWrap *)p;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    uintptr_t base = (uintptr_t)tib->StackBase;
    uintptr_t lim0 = (uintptr_t)tib->StackLimit;
    DWORD rc = w->fn(w->arg);
    uintptr_t lim1 = (uintptr_t)tib->StackLimit;
    w->stack_after = (SIZE_T)(base - lim1);
    w->stack_delta = (lim0 > lim1) ? (SIZE_T)(lim0 - lim1) : 0;
    return rc;
}

static void run_4k_thread(const char *name, LPTHREAD_START_ROUTINE fn, void *arg, SIZE_T max_delta)
{
    Thread4kWrap w = { fn, arg, name, 0, 0 };
    HANDLE th = CreateThread(NULL, 4096, wrap_4k_thread, &w, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread(4096) failed err=%lu", name, (unsigned long)GetLastError());
    if (!th) return;
    DWORD wr = WaitForSingleObject(th, 15000);
    DWORD ec = 0xDEADu;
    if (wr == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
    CHECK(wr == WAIT_OBJECT_0 && ec == 0, "%s: 4K thread failed wait=%lu ec=0x%08lx",
          name, (unsigned long)wr, (unsigned long)ec);
    CHECK(w.stack_delta <= max_delta,
          "%s: stack commit grew by %lu B (> %lu B limit, total=%lu B)",
          name, (unsigned long)w.stack_delta, (unsigned long)max_delta, (unsigned long)w.stack_after);
    CloseHandle(th);
}

/* =========================================================================
 * 1. advapi32_lsa_efs_safer.cpp: peek_guest_trybuf + tt_EncryptionDisable
 * ========================================================================= */
typedef struct {
    DWORD cbTotalLength;
    void *pUserSid;
    void *pCertBlob;
} EFS_CERT_T;

typedef struct {
    DWORD dwCertEncodingType;
    DWORD cbData;
    BYTE *pbData;
} EFS_CERT_BLOB_T;

typedef DWORD (WINAPI *pfn_SetUserFileEncryptionKey)(void *);
typedef BOOL (WINAPI *pfn_EncryptionDisable)(LPCWSTR, BOOL);

typedef struct {
    pfn_SetUserFileEncryptionKey fn_set;
    pfn_EncryptionDisable fn_dis;
    BYTE *cert_bytes;
    DWORD cert_len;
    WCHAR dir_path[MAX_PATH];
} LsaEfsCtx;

static DWORD WINAPI worker_lsa_efs_cert(LPVOID p)
{
    LsaEfsCtx *c = (LsaEfsCtx *)p;
    EFS_CERT_BLOB_T blob = { 1, c->cert_len, c->cert_bytes };
    EFS_CERT_T cert = { sizeof(EFS_CERT_T), NULL, &blob };
    DWORD rc = c->fn_set(&cert);
    CHECK(rc == ERROR_SUCCESS, "SetUserFileEncryptionKey(5000B) rc=%lu", (unsigned long)rc);
    c->fn_set(NULL);
    return 0;
}

static DWORD WINAPI worker_enc_disable(LPVOID p)
{
    LsaEfsCtx *c = (LsaEfsCtx *)p;
    BOOL ok1 = c->fn_dis(c->dir_path, TRUE);
    BOOL ok2 = c->fn_dis(c->dir_path, FALSE);
    CHECK(ok1 && ok2, "EncryptionDisable failed ok1=%d ok2=%d err=%lu",
          (int)ok1, (int)ok2, (unsigned long)GetLastError());
    return 0;
}

static void test_advapi32_lsa_efs(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibraryA(advapi32.dll)");
    if (!adv) return;

    LsaEfsCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fn_set = (pfn_SetUserFileEncryptionKey)GetProcAddress(adv, "SetUserFileEncryptionKey");
    ctx.fn_dis = (pfn_EncryptionDisable)GetProcAddress(adv, "EncryptionDisable");
    CHECK(ctx.fn_set != NULL && ctx.fn_dis != NULL, "resolve EFS exports");
    if (!ctx.fn_set || !ctx.fn_dis) return;

    ctx.cert_len = 5000;
    ctx.cert_bytes = (BYTE *)malloc(ctx.cert_len);
    memset(ctx.cert_bytes, 0x3C, ctx.cert_len);
    run_4k_thread("advapi32_efs_peek", worker_lsa_efs_cert, &ctx, 16384);
    free(ctx.cert_bytes);

    WCHAR tdir[MAX_PATH], ini_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    swprintf(ctx.dir_path, MAX_PATH, L"%sp137_efs_%lu", tdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(ctx.dir_path, NULL);
    swprintf(ini_path, MAX_PATH, L"%s\\desktop.ini", ctx.dir_path);
    HANDLE hf = CreateFileW(ini_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        char pad[5000];
        memset(pad, 'A', sizeof(pad));
        memcpy(pad, "[.ShellClassInfo]\r\n; ", 21);
        DWORD wr = 0;
        WriteFile(hf, pad, sizeof(pad), &wr, NULL);
        CloseHandle(hf);
    }
    run_4k_thread("advapi32_enc_disable", worker_enc_disable, &ctx, 24576);
    DeleteFileW(ini_path);
    RemoveDirectoryW(ctx.dir_path);
}

/* =========================================================================
 * 2. advapi32_sec_audit_ext.cpp: tt_GetStringConditionFromBinary
 * ========================================================================= */
typedef BOOL (WINAPI *pfn_GetStringConditionFromBinary)(const BYTE *, DWORD, DWORD, LPWSTR *);

typedef struct {
    pfn_GetStringConditionFromBinary fn;
    const BYTE *bin;
    DWORD bin_sz;
} AuditCondCtx;

static DWORD WINAPI worker_audit_cond(LPVOID p)
{
    AuditCondCtx *c = (AuditCondCtx *)p;
    LPWSTR out = NULL;
    BOOL ok = c->fn(c->bin, c->bin_sz, 0, &out);
    CHECK(ok && out != NULL && wcsstr(out, L"SYSAPPID") != NULL,
          "GetStringConditionFromBinary ok=%d err=%lu out='%ls'",
          (int)ok, (unsigned long)GetLastError(), out ? out : L"(null)");
    if (out) LocalFree(out);
    return 0;
}

static void test_advapi32_audit_cond(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    pfn_GetStringConditionFromBinary fn = kb ? (pfn_GetStringConditionFromBinary)GetProcAddress(kb, "GetStringConditionFromBinary") : NULL;
    if (!fn) {
        HMODULE adv = LoadLibraryA("advapi32.dll");
        if (adv) fn = (pfn_GetStringConditionFromBinary)GetProcAddress(adv, "GetStringConditionFromBinary");
    }
    CHECK(fn != NULL, "resolve GetStringConditionFromBinary");
    if (!fn) return;

    PSECURITY_DESCRIPTOR sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
              L"D:(XA;;GA;;;WD;(WIN://SYSAPPID == \"stk64k_test\"))",
              SDDL_REVISION_1, &sd, NULL) && sd != NULL,
          "ConvertStringSD conditional ACE");
    if (!sd) return;

    BOOL dp = FALSE, dd = FALSE;
    PACL dacl = NULL;
    if (GetSecurityDescriptorDacl(sd, &dp, &dacl, &dd) && dp && dacl) {
        ACE_HEADER *ace = NULL;
        if (GetAce(dacl, 0, (LPVOID *)&ace) && ace && ace->AceSize > 16) {
            const BYTE *p = (const BYTE *)ace;
            for (DWORD off = 8; off + 4 <= ace->AceSize; off++) {
                if (memcmp(p + off, "artx", 4) == 0) {
                    AuditCondCtx ctx = { fn, p + off, ace->AceSize - off };
                    run_4k_thread("advapi32_audit_cond", worker_audit_cond, &ctx, 16384);
                    break;
                }
            }
        }
    }
    LocalFree(sd);
}

/* =========================================================================
 * 3. crypto_ncrypt.inc: read_file, NCryptSetProperty,
 *    BCryptSetContextFunctionProperty, NCryptStreamUpdate
 * ========================================================================= */
typedef NTSTATUS (WINAPI *pfn_BCryptSetCtxFnProp)(ULONG, LPCWSTR, ULONG, LPCWSTR, LPCWSTR, ULONG, PUCHAR);
typedef NTSTATUS (WINAPI *pfn_BCryptQueryCtxFnProp)(ULONG, LPCWSTR, ULONG, LPCWSTR, LPCWSTR, ULONG *, PUCHAR *);
typedef void (WINAPI *pfn_BCryptFreeBuffer)(PVOID);
typedef SECURITY_STATUS (WINAPI *pfn_StreamOutCb)(void *, const BYTE *, SIZE_T, BOOL);
typedef struct { pfn_StreamOutCb pfnStreamOutput; void *pvCallbackCtxt; } NC_STREAM_INFO_T;
typedef SECURITY_STATUS (WINAPI *pfn_NCryptCreateProtDesc)(LPCWSTR, DWORD, void **);
typedef SECURITY_STATUS (WINAPI *pfn_NCryptCloseProtDesc)(void *);
typedef SECURITY_STATUS (WINAPI *pfn_NCryptStreamOpenToProtect)(void *, DWORD, HWND, void *, void **);
typedef SECURITY_STATUS (WINAPI *pfn_NCryptStreamUpdate)(void *, const BYTE *, SIZE_T, BOOL);
typedef SECURITY_STATUS (WINAPI *pfn_NCryptStreamClose)(void *);

static SECURITY_STATUS WINAPI noop_stream_cb(void *ctx, const BYTE *pb, SIZE_T cb, BOOL fin)
{
    (void)ctx; (void)pb; (void)cb; (void)fin;
    return 0;
}

typedef struct {
    NCRYPT_PROV_HANDLE prov;
    NCRYPT_KEY_HANDLE key;
    WCHAR key_name[64];
    BYTE *buf;
    DWORD len;
    pfn_BCryptSetCtxFnProp fn_bset;
    pfn_BCryptQueryCtxFnProp fn_bqry;
    pfn_BCryptFreeBuffer fn_bfree;
    pfn_NCryptStreamUpdate fn_supd;
    void *hstream;
} NcryptCtx;

static DWORD WINAPI worker_ncrypt_setprop(LPVOID p)
{
    NcryptCtx *c = (NcryptCtx *)p;
    SECURITY_STATUS st = NCryptSetProperty(c->key, L"SmartCardKeyCertificate", c->buf, c->len, 0);
    CHECK(st == 0, "NCryptSetProperty(5000B) st=0x%lx", (unsigned long)st);
    DWORD need = 0;
    st = NCryptGetProperty(c->key, L"SmartCardKeyCertificate", NULL, 0, &need, 0);
    CHECK(st == 0 && need == c->len, "NCryptGetProperty need=%lu", (unsigned long)need);
    return 0;
}

static DWORD WINAPI worker_ncrypt_readfile(LPVOID p)
{
    NcryptCtx *c = (NcryptCtx *)p;
    NCRYPT_KEY_HANDLE k2 = 0;
    SECURITY_STATUS st = NCryptOpenKey(c->prov, &k2, c->key_name, 0, 0);
    CHECK(st == 0 && k2 != 0, "NCryptOpenKey(read_file) st=0x%lx", (unsigned long)st);
    if (k2) NCryptFreeObject(k2);
    return 0;
}

static DWORD WINAPI worker_bcrypt_ctxprop(LPVOID p)
{
    NcryptCtx *c = (NcryptCtx *)p;
    NTSTATUS st = c->fn_bset(1, L"Default", 1, L"AES", L"P137StkProp", c->len, c->buf);
    CHECK(st == 0, "BCryptSetContextFunctionProperty st=0x%lx", (unsigned long)st);
    ULONG qlen = 0;
    BYTE *qbuf = NULL;
    st = c->fn_bqry(1, L"Default", 1, L"AES", L"P137StkProp", &qlen, &qbuf);
    CHECK(st == 0 && qlen == c->len && qbuf && memcmp(qbuf, c->buf, c->len) == 0,
          "BCryptQueryContextFunctionProperty roundtrip st=0x%lx qlen=%lu",
          (unsigned long)st, (unsigned long)qlen);
    if (qbuf) c->fn_bfree(qbuf);
    c->fn_bset(1, L"Default", 1, L"AES", L"P137StkProp", 0, NULL);
    return 0;
}

static DWORD WINAPI worker_ncrypt_stream(LPVOID p)
{
    NcryptCtx *c = (NcryptCtx *)p;
    SECURITY_STATUS st = c->fn_supd(c->hstream, c->buf, c->len, TRUE);
    CHECK(st == 0, "NCryptStreamUpdate(5000B) st=0x%lx", (unsigned long)st);
    return 0;
}

static void test_crypto_ncrypt(void)
{
    NcryptCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.len = 5000;
    ctx.buf = (BYTE *)malloc(ctx.len);
    for (DWORD i = 0; i < ctx.len; i++) ctx.buf[i] = (BYTE)((i * 7u + 3u) & 0xFFu);

    swprintf(ctx.key_name, 64, L"P137StkKey_%lu", (unsigned long)GetCurrentProcessId());
    SECURITY_STATUS st = NCryptOpenStorageProvider(&ctx.prov, MS_KEY_STORAGE_PROVIDER, 0);
    CHECK(st == 0 && ctx.prov != 0, "NCryptOpenStorageProvider st=0x%lx", (unsigned long)st);
    if (st == 0 && ctx.prov) {
        st = NCryptCreatePersistedKey(ctx.prov, &ctx.key, BCRYPT_ECDSA_P256_ALGORITHM, ctx.key_name, 0, NCRYPT_OVERWRITE_KEY_FLAG);
        CHECK(st == 0 && ctx.key != 0, "NCryptCreatePersistedKey st=0x%lx", (unsigned long)st);
        if (st == 0 && ctx.key) {
            run_4k_thread("ncrypt_setprop", worker_ncrypt_setprop, &ctx, 16384);
            st = NCryptFinalizeKey(ctx.key, 0);
            CHECK(st == 0, "NCryptFinalizeKey st=0x%lx", (unsigned long)st);
            if (st == 0)
                run_4k_thread("ncrypt_readfile", worker_ncrypt_readfile, &ctx, 24576);
            NCryptDeleteKey(ctx.key, 0);
            ctx.key = 0;
        }
        NCryptFreeObject(ctx.prov);
    }

    HMODULE bc = LoadLibraryA("bcrypt.dll");
    if (bc) {
        ctx.fn_bset = (pfn_BCryptSetCtxFnProp)GetProcAddress(bc, "BCryptSetContextFunctionProperty");
        ctx.fn_bqry = (pfn_BCryptQueryCtxFnProp)GetProcAddress(bc, "BCryptQueryContextFunctionProperty");
        ctx.fn_bfree = (pfn_BCryptFreeBuffer)GetProcAddress(bc, "BCryptFreeBuffer");
        CHECK(ctx.fn_bset && ctx.fn_bqry && ctx.fn_bfree, "resolve bcrypt ctx prop");
        if (ctx.fn_bset && ctx.fn_bqry && ctx.fn_bfree)
            run_4k_thread("bcrypt_ctxprop", worker_bcrypt_ctxprop, &ctx, 16384);
    }

    HMODULE nc = LoadLibraryA("ncrypt.dll");
    if (nc) {
        pfn_NCryptCreateProtDesc pCrt = (pfn_NCryptCreateProtDesc)GetProcAddress(nc, "NCryptCreateProtectionDescriptor");
        pfn_NCryptCloseProtDesc pClsD = (pfn_NCryptCloseProtDesc)GetProcAddress(nc, "NCryptCloseProtectionDescriptor");
        pfn_NCryptStreamOpenToProtect pOpenS = (pfn_NCryptStreamOpenToProtect)GetProcAddress(nc, "NCryptStreamOpenToProtect");
        ctx.fn_supd = (pfn_NCryptStreamUpdate)GetProcAddress(nc, "NCryptStreamUpdate");
        pfn_NCryptStreamClose pClsS = (pfn_NCryptStreamClose)GetProcAddress(nc, "NCryptStreamClose");
        if (pCrt && pClsD && pOpenS && ctx.fn_supd && pClsS) {
            void *hdesc = NULL;
            if (pCrt(L"LOCAL=user", 0, &hdesc) == 0 && hdesc) {
                NC_STREAM_INFO_T si = { noop_stream_cb, NULL };
                if (pOpenS(hdesc, 0, NULL, &si, &ctx.hstream) == 0 && ctx.hstream) {
                    run_4k_thread("ncrypt_stream_update", worker_ncrypt_stream, &ctx, 24576);
                    pClsS(ctx.hstream);
                }
                pClsD(hdesc);
            }
        }
    }
    free(ctx.buf);
}

/* =========================================================================
 * 4. cryptxml.cpp: tt_CryptXmlSign (raw_chunk base64 streaming)
 * ========================================================================= */
typedef void *HCRYPTXML_T;
typedef struct { ULONG cbData; BYTE *pbData; } CXML_BLOB_T;
typedef struct { ULONG cbSize; LPCWSTR wszAlgorithm; CXML_BLOB_T Encoded; } CXML_ALG_T;
typedef HRESULT (WINAPI *pfn_CxmlReadCb)(void *, BYTE *, ULONG, ULONG *);
typedef struct { void *pvCallbackState; ULONG cbBufferSize; pfn_CxmlReadCb pfnRead; void *pfnClose; } CXML_DP_T;
typedef struct {
    ULONG cbSize;
    LPCWSTR wszId;
    LPCWSTR wszKeyName;
    ULONG cCertificate;
    CXML_BLOB_T *rgCertificate;
    ULONG cCRL;
    CXML_BLOB_T *rgCRL;
} CXML_KEYINFO_PARAM_T;

typedef HRESULT (WINAPI *pfn_CxmlOpenEncode)(const void *, ULONG, LPCWSTR, const void *, ULONG, const void *, HCRYPTXML_T *);
typedef HRESULT (WINAPI *pfn_CxmlCreateRef)(HCRYPTXML_T, ULONG, LPCWSTR, LPCWSTR, LPCWSTR, const CXML_ALG_T *, ULONG, const void *, HCRYPTXML_T *);
typedef HRESULT (WINAPI *pfn_CxmlDigestRef)(HCRYPTXML_T, ULONG, CXML_DP_T *);
typedef HRESULT (WINAPI *pfn_CxmlSetHmac)(HCRYPTXML_T, const BYTE *, ULONG);
typedef HRESULT (WINAPI *pfn_CxmlSign)(HCRYPTXML_T, ULONG_PTR, DWORD, DWORD, DWORD, const void *, const CXML_ALG_T *, const CXML_ALG_T *);
typedef HRESULT (WINAPI *pfn_CxmlClose)(HCRYPTXML_T);

static HRESULT WINAPI cxml_small_read(void *st, BYTE *buf, ULONG cb, ULONG *got)
{
    int *done = (int *)st;
    if (*done) { *got = 0; return S_OK; }
    *done = 1;
    const char *msg = "p137-cryptxml";
    ULONG n = (ULONG)strlen(msg);
    if (n > cb) n = cb;
    memcpy(buf, msg, n);
    *got = n;
    return S_OK;
}

typedef struct {
    pfn_CxmlSign fn_sign;
    HCRYPTXML_T hSig;
    CXML_KEYINFO_PARAM_T kp;
} CryptXmlCtx;

static DWORD WINAPI worker_cryptxml_sign(LPVOID p)
{
    CryptXmlCtx *c = (CryptXmlCtx *)p;
    CXML_ALG_T sm, cm;
    memset(&sm, 0, sizeof(sm));
    sm.cbSize = sizeof(sm);
    sm.wszAlgorithm = L"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
    memset(&cm, 0, sizeof(cm));
    cm.cbSize = sizeof(cm);
    cm.wszAlgorithm = L"http://www.w3.org/2001/10/xml-exc-c14n#";
    /* CRYPT_XML_KEYINFO_SPEC_PARAM = 3 */
    HRESULT hr = c->fn_sign(c->hSig, 0, 0, 0, 3, &c->kp, &sm, &cm);
    CHECK(hr == S_OK, "CryptXmlSign(4000B X509 cert) hr=0x%08lx", (unsigned long)hr);
    return 0;
}

static void test_cryptxml_sign(void)
{
    HMODULE m = LoadLibraryA("cryptxml.dll");
    CHECK(m != NULL, "LoadLibraryA(cryptxml.dll)");
    if (!m) return;
    pfn_CxmlOpenEncode pOpen = (pfn_CxmlOpenEncode)GetProcAddress(m, "CryptXmlOpenToEncode");
    pfn_CxmlCreateRef pRef = (pfn_CxmlCreateRef)GetProcAddress(m, "CryptXmlCreateReference");
    pfn_CxmlDigestRef pDig = (pfn_CxmlDigestRef)GetProcAddress(m, "CryptXmlDigestReference");
    pfn_CxmlSetHmac pHmac = (pfn_CxmlSetHmac)GetProcAddress(m, "CryptXmlSetHMACSecret");
    pfn_CxmlSign pSign = (pfn_CxmlSign)GetProcAddress(m, "CryptXmlSign");
    pfn_CxmlClose pClose = (pfn_CxmlClose)GetProcAddress(m, "CryptXmlClose");
    CHECK(pOpen && pRef && pDig && pHmac && pSign && pClose, "resolve cryptxml");
    if (!pOpen || !pRef || !pDig || !pHmac || !pSign || !pClose) return;

    HCRYPTXML_T hSig = NULL, hRef = NULL;
    if (pOpen(NULL, 0, L"sig1", NULL, 0, NULL, &hSig) == S_OK && hSig) {
        static const BYTE secret[32] = { 0x42 };
        pHmac(hSig, secret, sizeof(secret));
        CXML_ALG_T dm;
        memset(&dm, 0, sizeof(dm));
        dm.cbSize = sizeof(dm);
        dm.wszAlgorithm = L"http://www.w3.org/2001/04/xmlenc#sha256";
        if (pRef(hSig, 0, L"ref1", L"http://example.invalid/stk", NULL, &dm, 0, NULL, &hRef) == S_OK && hRef) {
            int done = 0;
            CXML_DP_T dp = { &done, 256, cxml_small_read, NULL };
            pDig(hRef, 0, &dp);
        }
        /* 4000 bytes (> 1536 chunk, non-multiple of 3) tests streaming base64 */
        BYTE *cert = (BYTE *)malloc(4000);
        for (int i = 0; i < 4000; i++) cert[i] = (BYTE)(i & 0xFF);
        CXML_BLOB_T cblob = { 4000, cert };
        CryptXmlCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.fn_sign = pSign;
        ctx.hSig = hSig;
        ctx.kp.cbSize = sizeof(ctx.kp);
        ctx.kp.wszKeyName = L"k1";
        ctx.kp.cCertificate = 1;
        ctx.kp.rgCertificate = &cblob;
        run_4k_thread("cryptxml_sign", worker_cryptxml_sign, &ctx, 32768);
        free(cert);
        pClose(hSig);
    }
}

/* =========================================================================
 * 5. esent.cpp: try_peek_assign, try_overwrite, read_jet_wstr (>256 chars),
 *    fread_str, fread_shared_bytes, JetOpenTempTable3, copy_host_file_atomic
 * ========================================================================= */
typedef struct {
    ULONG cbStruct, columnid, coltyp;
    USHORT wCountry, langid, cp, wCollate;
    ULONG cbMax, grbit;
} JET_COLDEF_T;

typedef struct {
    ULONG cbStruct;
    ULONG ibLongValue;
    ULONG itagSequence;
} JET_SETINFO_T;

typedef LONG (WINAPI *pfn_JetCreateInstanceW)(ULONG_PTR *, const WCHAR *);
typedef LONG (WINAPI *pfn_JetInit)(ULONG_PTR *);
typedef LONG (WINAPI *pfn_JetTerm)(ULONG_PTR);
typedef LONG (WINAPI *pfn_JetBeginSessionW)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
typedef LONG (WINAPI *pfn_JetEndSession)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *pfn_JetCreateDatabaseW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *pfn_JetAttachDatabaseW)(ULONG_PTR, const WCHAR *, ULONG);
typedef LONG (WINAPI *pfn_JetOpenDatabaseW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *pfn_JetCloseDatabase)(ULONG_PTR, ULONG, ULONG);
typedef LONG (WINAPI *pfn_JetCreateTableW)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *pfn_JetOpenTableW)(ULONG_PTR, ULONG, const WCHAR *, const void *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *pfn_JetCloseTable)(ULONG_PTR, ULONG_PTR);
typedef LONG (WINAPI *pfn_JetAddColumnW)(ULONG_PTR, ULONG_PTR, const WCHAR *, const JET_COLDEF_T *, const void *, ULONG, ULONG *);
typedef LONG (WINAPI *pfn_JetPrepareUpdate)(ULONG_PTR, ULONG_PTR, ULONG);
typedef LONG (WINAPI *pfn_JetSetColumn)(ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, const void *);
typedef LONG (WINAPI *pfn_JetUpdate)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
typedef LONG (WINAPI *pfn_JetBeginTransaction)(ULONG_PTR);
typedef LONG (WINAPI *pfn_JetCommitTransaction)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *pfn_JetOpenTempTable3)(ULONG_PTR, const JET_COLDEF_T *, ULONG, void *, ULONG, ULONG_PTR *, ULONG *);
typedef LONG (WINAPI *pfn_JetBackupInstanceW)(ULONG_PTR, const WCHAR *, ULONG, void *);

typedef struct {
    pfn_JetOpenTempTable3 pOpenTmp3;
    pfn_JetCloseTable pCloseTbl;
    pfn_JetBeginTransaction pBeginTx;
    pfn_JetCommitTransaction pCommitTx;
    pfn_JetPrepareUpdate pPrep;
    pfn_JetSetColumn pSetCol;
    pfn_JetUpdate pUpd;
    pfn_JetAttachDatabaseW pAttach;
    pfn_JetOpenDatabaseW pOpenDb;
    pfn_JetCloseDatabase pCloseDb;
    pfn_JetBackupInstanceW pBackup;
    ULONG_PTR inst;
    ULONG_PTR ses;
    ULONG_PTR tbl;
    ULONG cid;
    JET_COLDEF_T *defs;
    ULONG *cids;
    ULONG ncols;
    BYTE *data;
    ULONG data_len;
    WCHAR *long_path;
    WCHAR *backup_dir;
} EsentCtx;

static DWORD WINAPI worker_esent_temptbl(LPVOID p)
{
    EsentCtx *c = (EsentCtx *)p;
    ULONG_PTR ttbl = 0;
    LONG err = c->pOpenTmp3(c->ses, c->defs, c->ncols, NULL, 0, &ttbl, c->cids);
    CHECK(err == 0 && ttbl != 0, "JetOpenTempTable3(200 cols) err=%ld", (long)err);
    if (err == 0 && ttbl) c->pCloseTbl(c->ses, ttbl);
    return 0;
}

static DWORD WINAPI worker_esent_col(LPVOID p)
{
    EsentCtx *c = (EsentCtx *)p;
    LONG err = c->pBeginTx(c->ses);
    CHECK(err == 0, "JetBeginTransaction err=%ld", (long)err);
    err = c->pPrep(c->ses, c->tbl, 0);
    CHECK(err == 0, "JetPrepareUpdate err=%ld", (long)err);
    if (err == 0) {
        err = c->pSetCol(c->ses, c->tbl, c->cid, c->data, c->data_len, 0, NULL);
        CHECK(err == 0, "JetSetColumn(try_peek_assign 5000B) err=%ld", (long)err);
        JET_SETINFO_T si = { sizeof(JET_SETINFO_T), 9000, 1 };
        /* JET_bitSetOverwriteLV = 0x4 -> triggers SharedBytes::try_overwrite zero pad */
        err = c->pSetCol(c->ses, c->tbl, c->cid, c->data, 64, 0x4u, &si);
        CHECK(err == 0, "JetSetColumn(try_overwrite) err=%ld", (long)err);
        err = c->pUpd(c->ses, c->tbl, NULL, 0, NULL);
        CHECK(err == 0, "JetUpdate err=%ld", (long)err);
    }
    err = c->pCommitTx(c->ses, 0);
    CHECK(err == 0, "JetCommitTransaction err=%ld", (long)err);
    return 0;
}

static DWORD WINAPI worker_esent_backup(LPVOID p)
{
    EsentCtx *c = (EsentCtx *)p;
    LONG err = c->pBackup(c->inst, c->backup_dir, 0, NULL);
    CHECK(err == 0, "JetBackupInstanceW(copy_host_file_atomic) err=%ld", (long)err);
    return 0;
}

static DWORD WINAPI worker_esent_reopen(LPVOID p)
{
    EsentCtx *c = (EsentCtx *)p;
    LONG err = c->pAttach(c->ses, c->long_path, 0);
    CHECK(err == 0, "JetAttachDatabaseW(>256 chars + fread_str/fread_shared_bytes) err=%ld", (long)err);
    ULONG dbid = 0;
    if (err == 0) {
        err = c->pOpenDb(c->ses, c->long_path, NULL, &dbid, 0);
        CHECK(err == 0, "JetOpenDatabaseW err=%ld", (long)err);
        if (err == 0) c->pCloseDb(c->ses, dbid, 0);
    }
    return 0;
}

static void test_esent_stk(void)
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
    pfn_JetCreateTableW pCreateTbl = (pfn_JetCreateTableW)GetProcAddress(es, "JetCreateTableW");
    pfn_JetAddColumnW pAddCol = (pfn_JetAddColumnW)GetProcAddress(es, "JetAddColumnW");

    EsentCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.pOpenTmp3 = (pfn_JetOpenTempTable3)GetProcAddress(es, "JetOpenTempTable3");
    ctx.pCloseTbl = (pfn_JetCloseTable)GetProcAddress(es, "JetCloseTable");
    ctx.pBeginTx = (pfn_JetBeginTransaction)GetProcAddress(es, "JetBeginTransaction");
    ctx.pCommitTx = (pfn_JetCommitTransaction)GetProcAddress(es, "JetCommitTransaction");
    ctx.pPrep = (pfn_JetPrepareUpdate)GetProcAddress(es, "JetPrepareUpdate");
    ctx.pSetCol = (pfn_JetSetColumn)GetProcAddress(es, "JetSetColumn");
    ctx.pUpd = (pfn_JetUpdate)GetProcAddress(es, "JetUpdate");
    ctx.pAttach = (pfn_JetAttachDatabaseW)GetProcAddress(es, "JetAttachDatabaseW");
    ctx.pOpenDb = (pfn_JetOpenDatabaseW)GetProcAddress(es, "JetOpenDatabaseW");
    ctx.pCloseDb = (pfn_JetCloseDatabase)GetProcAddress(es, "JetCloseDatabase");
    ctx.pBackup = (pfn_JetBackupInstanceW)GetProcAddress(es, "JetBackupInstanceW");

    CHECK(pCreateInst && pInit && pTerm && pBeginSes && pEndSes && pCreateDb && pCreateTbl && pAddCol &&
          ctx.pOpenTmp3 && ctx.pCloseTbl && ctx.pPrep && ctx.pSetCol && ctx.pUpd &&
          ctx.pAttach && ctx.pOpenDb && ctx.pCloseDb && ctx.pBackup, "resolve esent exports");
    if (!pCreateInst || !pInit || !pTerm || !pBeginSes || !pEndSes || !pCreateDb || !pCreateTbl || !pAddCol ||
        !ctx.pOpenTmp3 || !ctx.pCloseTbl || !ctx.pPrep || !ctx.pSetCol || !ctx.pUpd ||
        !ctx.pAttach || !ctx.pOpenDb || !ctx.pCloseDb || !ctx.pBackup) return;

    /* Build a > 260-char path using nested temp subdirectories so read_jet_wstr hits > 256 path */
    WCHAR tdir[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    WCHAR d1[512], d2[512], d3[512], dbpath[640], bakdir[512];
    swprintf(d1, 512, L"%sp137_ese_%lu", tdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(d1, NULL);
    swprintf(d2, 512, L"%s\\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", d1);
    CreateDirectoryW(d2, NULL);
    swprintf(d3, 512, L"%s\\bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", d2);
    CreateDirectoryW(d3, NULL);
    swprintf(dbpath, 640, L"%s\\cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc.edb", d3);
    swprintf(bakdir, 512, L"%s\\bak", d1);
    CreateDirectoryW(bakdir, NULL);
    DeleteFileW(dbpath);

    ctx.long_path = dbpath;
    ctx.backup_dir = bakdir;
    ctx.ncols = 200;
    ctx.defs = (JET_COLDEF_T *)calloc(ctx.ncols, sizeof(JET_COLDEF_T));
    ctx.cids = (ULONG *)calloc(ctx.ncols, sizeof(ULONG));
    for (ULONG i = 0; i < ctx.ncols; i++) {
        ctx.defs[i].cbStruct = sizeof(JET_COLDEF_T);
        ctx.defs[i].coltyp = 4; /* JET_coltypLong */
    }
    ctx.data_len = 5000;
    ctx.data = (BYTE *)malloc(ctx.data_len);
    memset(ctx.data, 0x5E, ctx.data_len);

    ULONG dbid = 0;
    CHECK(pCreateInst(&ctx.inst, L"P137Ese1") == 0, "JetCreateInstanceW");
    CHECK(pInit(&ctx.inst) == 0, "JetInit");
    CHECK(pBeginSes(ctx.inst, &ctx.ses, NULL, NULL) == 0, "JetBeginSessionW");
    CHECK(pCreateDb(ctx.ses, dbpath, NULL, &dbid, 0x200u) == 0, "JetCreateDatabaseW(long_path)");
    CHECK(pCreateTbl(ctx.ses, dbid, L"StkTbl", 1, 80, &ctx.tbl) == 0, "JetCreateTableW");

    JET_COLDEF_T cd;
    memset(&cd, 0, sizeof(cd));
    cd.cbStruct = sizeof(cd);
    cd.coltyp = 11; /* JET_coltypLongBinary */
    CHECK(pAddCol(ctx.ses, ctx.tbl, L"BinCol", &cd, NULL, 0, &ctx.cid) == 0, "JetAddColumnW");

    run_4k_thread("esent_temptbl", worker_esent_temptbl, &ctx, 16384);
    run_4k_thread("esent_col", worker_esent_col, &ctx, 16384);
    ctx.pCloseTbl(ctx.ses, ctx.tbl);
    ctx.pCloseDb(ctx.ses, dbid, 0);
    run_4k_thread("esent_backup", worker_esent_backup, &ctx, 24576);
    pEndSes(ctx.ses, 0);
    pTerm(ctx.inst);

    /* Fresh instance to reopen persisted DB on a 4K thread (hits read_jet_wstr + fread_str + fread_shared_bytes) */
    ctx.inst = 0; ctx.ses = 0;
    CHECK(pCreateInst(&ctx.inst, L"P137Ese2") == 0, "JetCreateInstanceW #2");
    CHECK(pInit(&ctx.inst) == 0, "JetInit #2");
    CHECK(pBeginSes(ctx.inst, &ctx.ses, NULL, NULL) == 0, "JetBeginSessionW #2");
    run_4k_thread("esent_reopen", worker_esent_reopen, &ctx, 24576);
    pEndSes(ctx.ses, 0);
    pTerm(ctx.inst);

    free(ctx.defs);
    free(ctx.cids);
    free(ctx.data);
    DeleteFileW(dbpath);
    WCHAR bak_edb[640];
    swprintf(bak_edb, 640, L"%s\\cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc.edb", bakdir);
    DeleteFileW(bak_edb);
    RemoveDirectoryW(bakdir);
    RemoveDirectoryW(d3);
    RemoveDirectoryW(d2);
    RemoveDirectoryW(d1);
}

/* =========================================================================
 * 6. mshtml_xhr.cpp: read_bstr_u16_x, append_u16_utf8_x, resolve_xhr_url,
 *    append_bstr_utf8_x (with surrogate pair across 512-WCHAR boundary)
 * ========================================================================= */
static IHTMLXMLHttpRequest *create_xhr_local(IHTMLDocument2 *doc)
{
    IHTMLWindow2 *win = NULL;
    IHTMLWindow5 *win5 = NULL;
    IHTMLXMLHttpRequestFactory *xfac = NULL;
    IHTMLXMLHttpRequest *xhr = NULL;
    if (IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win) {
        if (IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow5, (void **)&win5) == S_OK && win5) {
            VARIANT v; VariantInit(&v);
            if (IHTMLWindow5_get_XMLHttpRequest(win5, &v) == S_OK && v.vt == VT_DISPATCH && v.pdispVal)
                IDispatch_QueryInterface(v.pdispVal, &IID_IHTMLXMLHttpRequestFactory, (void **)&xfac);
            VariantClear(&v);
            IHTMLWindow5_Release(win5);
        }
        IHTMLWindow2_Release(win);
    }
    if (xfac) {
        IHTMLXMLHttpRequestFactory_create(xfac, &xhr);
        IHTMLXMLHttpRequestFactory_Release(xfac);
    }
    return xhr;
}

typedef struct {
    BSTR method;
    BSTR url_abs;
    BSTR url_rel_long;
    BSTR hdr_name;
    BSTR hdr_val;
} XhrCtx;

static DWORD WINAPI worker_mshtml_xhr(LPVOID p)
{
    XhrCtx *c = (XhrCtx *)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IHTMLDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (doc) {
        IHTMLXMLHttpRequest *xhr = create_xhr_local(doc);
        CHECK(xhr != NULL, "create_xhr_local");
        if (xhr) {
            NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
            uintptr_t lim_before = (uintptr_t)tib->StackLimit;
            VARIANT ve; VariantInit(&ve);
            hr = IHTMLXMLHttpRequest_open(xhr, c->method, c->url_abs, ve, ve, ve);
            CHECK(SUCCEEDED(hr), "XHR::open(abs URL) hr=0x%08lx", (unsigned long)hr);
            hr = IHTMLXMLHttpRequest_setRequestHeader(xhr, c->hdr_name, c->hdr_val);
            CHECK(SUCCEEDED(hr), "XHR::setRequestHeader(surrogate-boundary BSTR) hr=0x%08lx", (unsigned long)hr);
            hr = IHTMLXMLHttpRequest_open(xhr, c->method, c->url_rel_long, ve, ve, ve);
            CHECK(SUCCEEDED(hr), "XHR::open(long relative URL > 512 WCHAR) hr=0x%08lx", (unsigned long)hr);
            uintptr_t lim_after = (uintptr_t)tib->StackLimit;
            SIZE_T xhr_delta = (lim_before > lim_after) ? (SIZE_T)(lim_before - lim_after) : 0;
            CHECK(xhr_delta <= 8192, "mshtml_xhr open+setRequestHeader grew stack by %lu B (> 8192 B)",
                  (unsigned long)xhr_delta);
            IHTMLXMLHttpRequest_Release(xhr);
        }
        IHTMLDocument2_Release(doc);
    }
    CoUninitialize();
    return 0;
}

static void test_mshtml_xhr_stk(void)
{
    /* Long relative URL > 1024 WCHARs exercises resolve_xhr_url sbuf[512] -> dbuf fallback + read_bstr_u16_x + append_u16_utf8_x */
    WCHAR *rel = (WCHAR *)malloc(1600 * sizeof(WCHAR));
    wcscpy(rel, L"/p137/");
    size_t rlen = wcslen(rel);
    for (size_t i = rlen; i < 1500; i++) rel[i] = L'x';
    rel[1500] = 0;

    /* Header value with surrogate pair (U+1F600 = D83D DE00) straddling index 511..512 */
    WCHAR *val = (WCHAR *)malloc(1200 * sizeof(WCHAR));
    for (int i = 0; i < 1100; i++) val[i] = L'v';
    val[511] = 0xD83D;
    val[512] = 0xDE00;
    val[1100] = 0;

    XhrCtx ctx;
    ctx.method = SysAllocString(L"GET");
    ctx.url_abs = SysAllocString(L"http://127.0.0.1/p137");
    ctx.url_rel_long = SysAllocString(rel);
    ctx.hdr_name = SysAllocString(L"X-P137-Test");
    ctx.hdr_val = SysAllocString(val);
    free(rel);
    free(val);

    run_4k_thread("mshtml_xhr_stk", worker_mshtml_xhr, &ctx, 32768);

    SysFreeString(ctx.method);
    SysFreeString(ctx.url_abs);
    SysFreeString(ctx.url_rel_long);
    SysFreeString(ctx.hdr_name);
    SysFreeString(ctx.hdr_val);
}

int main(void)
{
    test_advapi32_lsa_efs();
    test_advapi32_audit_cond();
    test_crypto_ncrypt();
    test_cryptxml_sign();
    test_esent_stk();
    test_mshtml_xhr_stk();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_P137_STK64K_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_P137_STK64K_1440 OK\n");
    return 0;
}
