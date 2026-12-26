/*
 * Regression tests for Push-139-unlocked Hunt-19 tail fixes:
 *  - H19A-8 / SIB-ALIM-10-SETDLLDIR (src/kernel32_ext.cpp):
 *      query_sys_drivers fallible/uncapped, GetDateFormatW >65536 chars,
 *      SetDllDirectoryW >1024 chars, GetProcessImageFileNameW/A, GetConsoleProcessList probe
 *  - H19C-8 (src/crypt_cmsg_param.cpp):
 *      CryptMsgGetAndVerifySigner nstores >65536 + probe-before-alloc,
 *      FallibleBytes >1MiB / >65536 SKI extension cap removal
 *  - H19C-9 (src/com_runtime.cpp, src/ole32_moniker.cpp, src/orpc_types.cpp):
 *      BindCtx Register/Get/RevokeObjectParam >65536-char keys,
 *      FileMoniker::Load/Save >64KiB + truncated huge-length stream + SEH unwind,
 *      ItemMoniker::Load/Save >64KiB + SEH unwind,
 *      CompositeMoniker::Load >1024 parts,
 *      orpc_types K_DISPPARAMS >65536 args, TKIND_RECORD >1MiB & >4096 fields,
 *      VT_CARRAY >65536 elements
 */
#define COBJMACROS
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <wincrypt.h>
#include <objbase.h>
#include <oleauto.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. kernel32_ext (H19A-8) */
static void test_kernel32_ext(void)
{
    /* SetDllDirectoryW > 1024 chars (SIB-ALIM-10-SETDLLDIR) */
    WCHAR long_dir[1600];
    wcscpy(long_dir, L"C:\\");
    size_t pos = 3;
    while (pos < 1400) {
        memcpy(long_dir + pos, L"sub\\", 4 * sizeof(WCHAR));
        pos += 4;
    }
    long_dir[pos] = 0;
    CHECK(SetDllDirectoryW(long_dir), "SetDllDirectoryW(>1024) gle=%lu", GetLastError());
    WCHAR got_dir[1600] = {0};
    DWORD n = GetDllDirectoryW(1600, got_dir);
    CHECK(n == pos && wcscmp(got_dir, long_dir) == 0, "GetDllDirectoryW n=%lu want=%zu", n, pos);
    CHECK(SetDllDirectoryW(NULL), "SetDllDirectoryW(NULL) reset");

    /* GetDateFormatW > 65536 chars (wbuf::addw 65536 cap) */
    const size_t body_len = 70000;
    WCHAR *fmt = (WCHAR *)malloc((body_len + 3) * sizeof(WCHAR));
    CHECK(fmt != NULL, "alloc fmt");
    if (fmt) {
        fmt[0] = L'\'';
        for (size_t i = 0; i < body_len; i++) fmt[1 + i] = L'A';
        fmt[1 + body_len] = L'\'';
        fmt[2 + body_len] = 0;
        SYSTEMTIME st = { 2026, 12, 0, 27, 0, 0, 0, 0 };
        int need = GetDateFormatW(LOCALE_INVARIANT, 0, &st, fmt, NULL, 0);
        CHECK(need == (int)(body_len + 1), "GetDateFormatW(>65536) need=%d want=%zu", need, body_len + 1);
        if (need == (int)(body_len + 1)) {
            WCHAR *out = (WCHAR *)malloc((size_t)need * sizeof(WCHAR));
            CHECK(out != NULL, "alloc date out");
            if (out) {
                int wrote = GetDateFormatW(LOCALE_INVARIANT, 0, &st, fmt, out, need);
                CHECK(wrote == need && out[0] == L'A' && out[body_len - 1] == L'A' && out[body_len] == 0,
                      "GetDateFormatW(>65536) wrote=%d", wrote);
                free(out);
            }
        }
        free(fmt);
    }

    /* R1 #1: GetDateFormatA & GetTimeFormatA > 65536 chars (wbuf::finish() TryBuf path) */
    {
        char *fmta = (char *)malloc(body_len + 3);
        CHECK(fmta != NULL, "alloc fmta");
        if (fmta) {
            fmta[0] = '\'';
            memset(fmta + 1, 'B', body_len);
            fmta[1 + body_len] = '\'';
            fmta[2 + body_len] = 0;
            SYSTEMTIME st = { 2026, 12, 0, 27, 12, 34, 56, 0 };
            int nd = GetDateFormatA(LOCALE_INVARIANT, 0, &st, fmta, NULL, 0);
            int nt = GetTimeFormatA(LOCALE_INVARIANT, 0, &st, fmta, NULL, 0);
            CHECK(nd == (int)(body_len + 1) && nt == (int)(body_len + 1),
                  "GetDateFormatA/GetTimeFormatA(>65536) nd=%d nt=%d", nd, nt);
            free(fmta);
        }
    }

    /* K32EnumDeviceDrivers + K32GetDeviceDriverBaseNameW (enable SeDebugPrivilege for non-NULL bases) */
    {
        HANDLE tok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
            TOKEN_PRIVILEGES tp;
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            if (LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &tp.Privileges[0].Luid))
                AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
            CloseHandle(tok);
        }
    }
    void *drv[64];
    memset(drv, 0, sizeof(drv));
    DWORD needed = 0xdeadbeef;
    CHECK(K32EnumDeviceDrivers(drv, sizeof(drv), &needed), "K32EnumDeviceDrivers gle=%lu", GetLastError());
    if (needed >= sizeof(void *) && drv[0] != NULL) {
        WCHAR bn[260] = {0};
        DWORD bl = K32GetDeviceDriverBaseNameW(drv[0], bn, 260);
        CHECK(bl > 0, "K32GetDeviceDriverBaseNameW bl=%lu", bl);
    }

    /* K32GetProcessImageFileNameW/A smoke */
    WCHAR imgw[1024] = {0};
    char imga[1024] = {0};
    DWORD nw = K32GetProcessImageFileNameW(GetCurrentProcess(), imgw, 1024);
    DWORD na = K32GetProcessImageFileNameA(GetCurrentProcess(), imga, 1024);
    CHECK(nw > 0 && na > 0, "K32GetProcessImageFileName W=%lu A=%lu", nw, na);

    /* GetConsoleProcessList probe-before-write on huge bogus count */
    SetLastError(0);
    DWORD cpl = GetConsoleProcessList((DWORD *)(uintptr_t)0x1000, 0x20000000u);
    CHECK(cpl == 0 && GetLastError() == ERROR_NOACCESS,
          "GetConsoleProcessList(bad, 0x20000000) ret=%lu gle=%lu", cpl, GetLastError());
}

/* ------------------------------------------------------------------ 2. crypt_cmsg_param (H19C-8) */
static void test_crypt_cmsg_param(void)
{
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    const WCHAR *cont = L"tt_h19_post139a_1440_c";
    CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CHECK(CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET),
          "CryptAcquireContextW gle=%lu", GetLastError());
    if (!prov) return;
    CHECK(CryptGenKey(prov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &key), "CryptGenKey gle=%lu", GetLastError());
    if (!key) { CryptReleaseContext(prov, 0); return; }

    BYTE sub_buf[256];
    DWORD sub_len = sizeof(sub_buf);
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=h19post139a", CERT_X500_NAME_STR, NULL, sub_buf, &sub_len, NULL),
          "CertStrToNameW gle=%lu", GetLastError());
    CERT_NAME_BLOB sub = { sub_len, sub_buf };
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = (LPWSTR)cont;
    kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_SIGNATURE;
    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(prov, &sub, 0, &kpi, NULL, NULL, NULL, NULL);
    CHECK(cert != NULL, "CertCreateSelfSignCertificate gle=%lu", GetLastError());
    if (!cert) { CryptDestroyKey(key); CryptReleaseContext(prov, 0); return; }

    CRYPT_SIGN_MESSAGE_PARA sp;
    memset(&sp, 0, sizeof(sp));
    sp.cbSize = sizeof(sp);
    sp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    sp.pSigningCert = cert;
    sp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    const BYTE *arr[1] = { (const BYTE *)"hello-h19c8" };
    DWORD lens[1] = { 11 };
    BYTE msg[8192];
    DWORD mlen = sizeof(msg);
    CHECK(CryptSignMessage(&sp, FALSE, 1, arr, lens, msg, &mlen), "CryptSignMessage gle=%lu", GetLastError());

    HCRYPTMSG hm = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
    CHECK(hm && CryptMsgUpdate(hm, msg, mlen, TRUE), "CryptMsgOpenToDecode/Update gle=%lu", GetLastError());

    HCERTSTORE good = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(good && CertAddCertificateContextToStore(good, cert, CERT_STORE_ADD_ALWAYS, NULL), "CertOpenStore/Add");

    /* H19C-8: nstores = 65537 (> 65536 artificial cap), valid store at slot 65536 */
    const DWORD nstores = 65537u;
    HCERTSTORE *stores = (HCERTSTORE *)calloc(nstores, sizeof(HCERTSTORE));
    CHECK(stores != NULL, "calloc stores");
    if (hm && good && stores) {
        stores[nstores - 1] = good;
        PCCERT_CONTEXT out_signer = NULL;
        DWORD idx = 99;
        BOOL ok = CryptMsgGetAndVerifySigner(hm, nstores, stores, CMSG_TRUSTED_SIGNER_FLAG, &out_signer, &idx);
        CHECK(ok && out_signer != NULL && idx == 0,
              "CryptMsgGetAndVerifySigner(nstores=65537) ok=%d gle=0x%lx", ok, GetLastError());
        if (out_signer) CertFreeCertificateContext(out_signer);

        /* Probe-before-alloc: huge nstores with unreadable pointer must return E_INVALIDARG cleanly */
        SetLastError(0);
        BOOL bad = CryptMsgGetAndVerifySigner(hm, 0x20000000u, (HCERTSTORE *)(uintptr_t)0x1000,
                                              CMSG_TRUSTED_SIGNER_FLAG, NULL, NULL);
        CHECK(!bad && GetLastError() == (DWORD)E_INVALIDARG,
              "CryptMsgGetAndVerifySigner(huge, badptr) bad=%d gle=0x%lx", bad, GetLastError());
    }
    free(stores);

    /* H19C-8 sibling: OwnedCertInfo with > 4096 extensions (4098th is SKI) + > 64 KiB SKI value */
    if (hm) {
        CERT_INFO ci = *cert->pCertInfo;
        const DWORD nexts = 4098;
        CERT_EXTENSION *exts = (CERT_EXTENSION *)calloc(nexts, sizeof(CERT_EXTENSION));
        const DWORD big_ext_len = 70000;
        BYTE *big_ext = (BYTE *)malloc(big_ext_len + 6);
        CHECK(exts != NULL && big_ext != NULL, "alloc exts");
        if (exts && big_ext) {
            /* DER OCTET STRING: tag 0x04, long length 0x83 0x01 0x11 0x70 (70000) */
            big_ext[0] = 0x04; big_ext[1] = 0x83;
            big_ext[2] = (BYTE)((big_ext_len >> 16) & 0xFF);
            big_ext[3] = (BYTE)((big_ext_len >> 8) & 0xFF);
            big_ext[4] = (BYTE)(big_ext_len & 0xFF);
            memset(big_ext + 5, 0x5A, big_ext_len);
            for (DWORD i = 0; i < nexts - 1; i++) {
                exts[i].pszObjId = (LPSTR)"1.2.3.4";
                exts[i].Value.cbData = 0;
            }
            exts[nexts - 1].pszObjId = (LPSTR)szOID_SUBJECT_KEY_IDENTIFIER;
            exts[nexts - 1].Value.cbData = big_ext_len + 5;
            exts[nexts - 1].Value.pbData = big_ext;
            ci.cExtension = nexts;
            ci.rgExtension = exts;
            CHECK(CryptMsgControl(hm, 0, CMSG_CTRL_VERIFY_SIGNATURE, &ci),
                  "CryptMsgControl(VERIFY_SIGNATURE, >4096 exts & >64KiB SKI) gle=0x%lx", GetLastError());
        }
        free(big_ext);
        free(exts);
    }

    if (good) CertCloseStore(good, 0);
    if (hm) CryptMsgClose(hm);
    CertFreeCertificateContext(cert);
    CryptDestroyKey(key);
    CryptReleaseContext(prov, 0);
    CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
}

/* ------------------------------------------------------------------ 3. BindCtx (H19C-9 com_runtime.cpp) */
typedef struct DummyUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} DummyUnk;

static HRESULT WINAPI dummy_qi(IUnknown *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) {
        *out = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((DummyUnk *)self)->refs); }
static ULONG WINAPI dummy_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((DummyUnk *)self)->refs); }
static const IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

static void test_bindctx_long_key(void)
{
    IBindCtx *bc = NULL;
    CHECK(SUCCEEDED(CreateBindCtx(0, &bc)) && bc != NULL, "CreateBindCtx");
    if (!bc) return;

    const size_t klen = 70000;
    WCHAR *key = (WCHAR *)malloc((klen + 1) * sizeof(WCHAR));
    CHECK(key != NULL, "alloc bindctx key");
    if (key) {
        for (size_t i = 0; i < klen; i++) key[i] = (WCHAR)(L'A' + (i % 26));
        key[klen] = 0;
        DummyUnk obj = { &g_dummy_vtbl, 1 };

        HRESULT hr = IBindCtx_RegisterObjectParam(bc, key, (IUnknown *)&obj);
        CHECK(hr == S_OK && obj.refs == 2, "RegisterObjectParam(70000) hr=0x%lx refs=%ld", hr, obj.refs);

        IUnknown *got = NULL;
        hr = IBindCtx_GetObjectParam(bc, key, &got);
        CHECK(hr == S_OK && got == (IUnknown *)&obj && obj.refs == 3,
              "GetObjectParam(70000) hr=0x%lx got=%p refs=%ld", hr, got, obj.refs);
        if (got) IUnknown_Release(got);

        hr = IBindCtx_RevokeObjectParam(bc, key);
        CHECK(hr == S_OK && obj.refs == 1, "RevokeObjectParam(70000) hr=0x%lx refs=%ld", hr, obj.refs);

        got = (IUnknown *)1;
        hr = IBindCtx_GetObjectParam(bc, key, &got);
        CHECK(hr == E_FAIL && got == NULL, "GetObjectParam(revoked) hr=0x%lx", hr);

        /* Bad key pointer returns E_INVALIDARG cleanly */
        hr = IBindCtx_GetObjectParam(bc, (LPOLESTR)(uintptr_t)0x1000, &got);
        CHECK(hr == E_INVALIDARG, "GetObjectParam(badptr) hr=0x%lx", hr);
        free(key);
    }
    IBindCtx_Release(bc);
}

/* ------------------------------------------------------------------ 4. Monikers (H19C-9 ole32_moniker.cpp) */
static const CLSID CLSID_FileMoniker_ = { 0x00000303, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const CLSID CLSID_ItemMoniker_ = { 0x00000304, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const CLSID CLSID_CompositeMoniker_ = { 0x00000309, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

/* Custom IStream that feeds bytes up to throw_after, then raises a guest SEH exception */
typedef struct ThrowingStream {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    const BYTE *data;
    ULONG len;
    ULONG pos;
    ULONG throw_after;
} ThrowingStream;

static HRESULT WINAPI ts_qi(IStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        *out = s; s->lpVtbl->AddRef(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((ThrowingStream *)s)->refs); }
static ULONG WINAPI ts_release(IStream *s) { return (ULONG)InterlockedDecrement(&((ThrowingStream *)s)->refs); }
static HRESULT WINAPI ts_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    ThrowingStream *t = (ThrowingStream *)s;
    if (t->pos >= t->throw_after) {
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    ULONG avail = t->len - t->pos;
    ULONG take = cb < avail ? cb : avail;
    if (take) memcpy(pv, t->data + t->pos, take);
    t->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI ts_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten) { (void)s; (void)pv; (void)cb; (void)pcbWritten; return E_NOTIMPL; }
static HRESULT WINAPI ts_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)d; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ts_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ts_copyto(IStream *s, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ts_commit(IStream *s, DWORD f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ts_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ts_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI ts_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI ts_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ts_clone(IStream *s, IStream **p) { (void)s; (void)p; return E_NOTIMPL; }
static const IStreamVtbl g_ts_vtbl = {
    ts_qi, ts_addref, ts_release, ts_read, ts_write, ts_seek, ts_setsize,
    ts_copyto, ts_commit, ts_revert, ts_lock, ts_unlock, ts_stat, ts_clone
};

/* MinGW-friendly SEH unwind helper via RtlUnwind + VEH or __try if MSVC */
#include <setjmp.h>
static jmp_buf g_seh_jmp;
static volatile int g_seh_armed = 0;
static LONG CALLBACK seh_veh(PEXCEPTION_POINTERS ep)
{
    if (g_seh_armed && ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        g_seh_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_monikers(void)
{
    IBindCtx *bc = NULL;
    CHECK(SUCCEEDED(CreateBindCtx(0, &bc)) && bc, "CreateBindCtx monikers");

    /* 4a. FileMoniker Save/Load with > 64 KiB Unicode extent (40000 WCHARs = 80000 bytes, ANSI > 32 KiB) */
    const size_t fchars = 40000;
    WCHAR *fpath = (WCHAR *)malloc((fchars + 1) * sizeof(WCHAR));
    CHECK(fpath != NULL, "alloc fpath");
    if (fpath) {
        fpath[0] = L'C'; fpath[1] = L':'; fpath[2] = L'\\';
        for (size_t i = 3; i < fchars; i++) fpath[i] = (i % 100 == 0) ? L'\\' : (WCHAR)(L'a' + (i % 26));
        fpath[fchars] = 0;

        IMoniker *fm = NULL, *fm2 = NULL;
        IStream *stm = NULL;
        CHECK(CreateFileMoniker(fpath, &fm) == S_OK && fm, "CreateFileMoniker(40000)");
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal fm");
        if (fm && stm) {
            IPersistStream *ps = NULL;
            CHECK(IMoniker_QueryInterface(fm, &IID_IPersistStream, (void **)&ps) == S_OK && ps, "QI IPersistStream fm");
            if (ps) {
                CHECK(IPersistStream_Save(ps, stm, TRUE) == S_OK, "FileMoniker::Save(40000)");
                IPersistStream_Release(ps);
            }
            LARGE_INTEGER zero = {{0}};
            IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
            CHECK(CoCreateInstance(&CLSID_FileMoniker_, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&fm2) == S_OK && fm2,
                  "CoCreateInstance FileMoniker");
            if (fm2) {
                IPersistStream *ps2 = NULL;
                CHECK(IMoniker_QueryInterface(fm2, &IID_IPersistStream, (void **)&ps2) == S_OK && ps2, "QI IPersistStream fm2");
                if (ps2) {
                    HRESULT lhr = IPersistStream_Load(ps2, stm);
                    CHECK(lhr == S_OK, "FileMoniker::Load(>64KiB) hr=0x%lx", lhr);
                    if (lhr == S_OK && bc) {
                        LPOLESTR disp = NULL;
                        CHECK(IMoniker_GetDisplayName(fm2, bc, NULL, &disp) == S_OK && disp && wcscmp(disp, fpath) == 0,
                              "FileMoniker roundtrip display name");
                        if (disp) CoTaskMemFree(disp);
                    }
                    IPersistStream_Release(ps2);
                }
                IMoniker_Release(fm2);
            }
            IStream_Release(stm);
        }
        if (fm) IMoniker_Release(fm);
        free(fpath);
    }

    /* 4b. FileMoniker::Load truncated stream claiming 2 GiB Unicode extent must fail fast without OOM/crash */
    {
        BYTE bad[44];
        memset(bad, 0, sizeof(bad));
        DWORD one = 1;
        WORD es = 0xFFFF, ver = 0xDEAD;
        DWORD ext = 0x80000004u, cb = 0x7FFFFFFEu;
        WORD key = 3;
        memcpy(bad + 2, &one, 4);        /* ansi_len = 1 (just NUL at +6) */
        memcpy(bad + 7, &es, 2);
        memcpy(bad + 9, &ver, 2);
        /* +11..+30: 20 bytes reserved */
        memcpy(bad + 31, &ext, 4);
        memcpy(bad + 35, &cb, 4);
        memcpy(bad + 39, &key, 2);
        IStream *stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal trunc");
        if (stm) {
            ULONG w = 0;
            IStream_Write(stm, bad, 41, &w);
            LARGE_INTEGER zero = {{0}};
            IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
            IPersistStream *ps = NULL;
            CHECK(CoCreateInstance(&CLSID_FileMoniker_, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&ps) == S_OK && ps,
                  "CoCreateInstance FileMoniker trunc");
            if (ps) {
                HRESULT hr = IPersistStream_Load(ps, stm);
                CHECK(hr == STG_E_READFAULT, "FileMoniker::Load(2GiB trunc) hr=0x%lx want=STG_E_READFAULT", hr);
                IPersistStream_Release(ps);
            }
            IStream_Release(stm);
        }
    }

    /* 4b2. R1 #3: FileMoniker::Load valid empty Unicode extent (ext=6, cb=0, key=3) must not hit nullptr UB */
    {
        BYTE empty_uni[41];
        memset(empty_uni, 0, sizeof(empty_uni));
        DWORD one = 1, ext = 6, cb = 0;
        WORD es = 0xFFFF, ver = 0xDEAD, key = 3;
        memcpy(empty_uni + 2, &one, 4);
        memcpy(empty_uni + 7, &es, 2);
        memcpy(empty_uni + 9, &ver, 2);
        memcpy(empty_uni + 31, &ext, 4);
        memcpy(empty_uni + 35, &cb, 4);
        memcpy(empty_uni + 39, &key, 2);
        IStream *stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal empty_uni");
        if (stm) {
            ULONG w = 0;
            IStream_Write(stm, empty_uni, 41, &w);
            LARGE_INTEGER zero = {{0}};
            IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
            IMoniker *fm_empty = NULL;
            CHECK(CoCreateInstance(&CLSID_FileMoniker_, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&fm_empty) == S_OK && fm_empty,
                  "CoCreateInstance FileMoniker empty_uni");
            if (fm_empty) {
                IPersistStream *ps = NULL;
                CHECK(IMoniker_QueryInterface(fm_empty, &IID_IPersistStream, (void **)&ps) == S_OK && ps, "QI ps empty_uni");
                if (ps) {
                    HRESULT hr = IPersistStream_Load(ps, stm);
                    CHECK(hr == S_OK, "FileMoniker::Load(ext=6,cb=0) hr=0x%lx", hr);
                    if (hr == S_OK && bc) {
                        LPOLESTR disp = NULL;
                        CHECK(IMoniker_GetDisplayName(fm_empty, bc, NULL, &disp) == S_OK && disp && disp[0] == 0,
                              "FileMoniker(ext=6,cb=0) empty display name");
                        if (disp) CoTaskMemFree(disp);
                    }
                    IPersistStream_Release(ps);
                }
                IMoniker_Release(fm_empty);
            }
            IStream_Release(stm);
        }
    }

    /* 4c. ItemMoniker Save/Load with > 64 KiB item (70000 chars + Unicode) */
    const size_t ichars = 70000;
    WCHAR *iname = (WCHAR *)malloc((ichars + 1) * sizeof(WCHAR));
    CHECK(iname != NULL, "alloc iname");
    if (iname) {
        iname[0] = 0x03B1; /* Greek alpha to force Unicode tail as well */
        for (size_t i = 1; i < ichars; i++) iname[i] = (WCHAR)(L'A' + (i % 26));
        iname[ichars] = 0;
        IMoniker *im = NULL, *im2 = NULL;
        IStream *stm = NULL;
        CHECK(CreateItemMoniker(L"!", iname, &im) == S_OK && im, "CreateItemMoniker(70000)");
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal im");
        if (im && stm) {
            IPersistStream *ps = NULL;
            CHECK(IMoniker_QueryInterface(im, &IID_IPersistStream, (void **)&ps) == S_OK && ps, "QI IPersistStream im");
            if (ps) {
                CHECK(IPersistStream_Save(ps, stm, TRUE) == S_OK, "ItemMoniker::Save(70000)");
                IPersistStream_Release(ps);
            }
            LARGE_INTEGER zero = {{0}};
            IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
            CHECK(CoCreateInstance(&CLSID_ItemMoniker_, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&im2) == S_OK && im2,
                  "CoCreateInstance ItemMoniker");
            if (im2) {
                IPersistStream *ps2 = NULL;
                CHECK(IMoniker_QueryInterface(im2, &IID_IPersistStream, (void **)&ps2) == S_OK && ps2, "QI IPersistStream im2");
                if (ps2) {
                    HRESULT lhr = IPersistStream_Load(ps2, stm);
                    CHECK(lhr == S_OK, "ItemMoniker::Load(>64KiB) hr=0x%lx", lhr);
                    if (lhr == S_OK && bc) {
                        LPOLESTR disp = NULL;
                        CHECK(IMoniker_GetDisplayName(im2, bc, NULL, &disp) == S_OK && disp &&
                              disp[0] == L'!' && wcscmp(disp + 1, iname) == 0,
                              "ItemMoniker roundtrip display name");
                        if (disp) CoTaskMemFree(disp);
                    }
                    IPersistStream_Release(ps2);
                }
                IMoniker_Release(im2);
            }
            IStream_Release(stm);
        }
        if (im) IMoniker_Release(im);
        free(iname);
    }

    /* 4d. SEH unwind during FileMoniker::Load and ItemMoniker::Load */
    PVOID veh = AddVectoredExceptionHandler(1, seh_veh);
    if (veh) {
        /* ItemMoniker::Load: feeds 5000 bytes (first 2048-byte chunk allocates TryBuf), throws on second Read */
        BYTE ibuf[5004];
        DWORD ilen = 5000;
        memcpy(ibuf, &ilen, 4);
        memset(ibuf + 4, 'x', 4999);
        ibuf[5003] = 0;
        IPersistStream *ips = NULL;
        if (CoCreateInstance(&CLSID_ItemMoniker_, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&ips) == S_OK && ips) {
            ThrowingStream ts = { &g_ts_vtbl, 1, ibuf, sizeof(ibuf), 0, 2000 };
            int caught = 0;
            g_seh_armed = 1;
            if (setjmp(g_seh_jmp) == 0) {
                IPersistStream_Load(ips, (IStream *)&ts);
            } else {
                caught = 1;
            }
            g_seh_armed = 0;
            CHECK(caught == 1, "ItemMoniker::Load SEH caught");
            ULONG rem = IPersistStream_Release(ips);
            CHECK(rem == 0, "ItemMoniker::Load SEH refcount clean rem=%lu", rem);
        }

        /* FileMoniker::Load: throws midway through Unicode extent */
        BYTE fbuf[3000];
        memset(fbuf, 0, sizeof(fbuf));
        DWORD one = 1, ext = 2506, cb = 2500;
        WORD es = 0xFFFF, ver = 0xDEAD, key = 3;
        memcpy(fbuf + 2, &one, 4);
        memcpy(fbuf + 7, &es, 2);
        memcpy(fbuf + 9, &ver, 2);
        memcpy(fbuf + 31, &ext, 4);
        memcpy(fbuf + 35, &cb, 4);
        memcpy(fbuf + 39, &key, 2);
        IPersistStream *fps = NULL;
        if (CoCreateInstance(&CLSID_FileMoniker_, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&fps) == S_OK && fps) {
            ThrowingStream ts = { &g_ts_vtbl, 1, fbuf, sizeof(fbuf), 0, 2000 };
            int caught = 0;
            g_seh_armed = 1;
            if (setjmp(g_seh_jmp) == 0) {
                IPersistStream_Load(fps, (IStream *)&ts);
            } else {
                caught = 1;
            }
            g_seh_armed = 0;
            CHECK(caught == 1, "FileMoniker::Load SEH caught");
            ULONG rem = IPersistStream_Release(fps);
            CHECK(rem == 0, "FileMoniker::Load SEH refcount clean rem=%lu", rem);
        }

        /* R1 #6: CompositeMoniker::Load SEH unwind after loading 1st part must release partial parts & self */
        {
            IStream *prep = NULL;
            IMoniker *it = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &prep) == S_OK && prep &&
                CreateItemMoniker(L"!", L"p", &it) == S_OK && it) {
                DWORD cnt = 3;
                ULONG w = 0;
                IStream_Write(prep, &cnt, 4, &w);
                IPersistStream *ips_it = NULL;
                if (IMoniker_QueryInterface(it, &IID_IPersistStream, (void **)&ips_it) == S_OK && ips_it) {
                    OleSaveToStream(ips_it, prep);
                    OleSaveToStream(ips_it, prep);
                    IPersistStream_Release(ips_it);
                }
                HGLOBAL hg = NULL;
                if (GetHGlobalFromStream(prep, &hg) == S_OK && hg) {
                    SIZE_T sz = GlobalSize(hg);
                    BYTE *raw = (BYTE *)GlobalLock(hg);
                    IPersistStream *cps = NULL;
                    if (raw && sz > 24 &&
                        CoCreateInstance(&CLSID_CompositeMoniker_, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&cps) == S_OK && cps) {
                        /* Throw halfway through 2nd part (after 1st part is pushed into TryBuf) */
                        ThrowingStream ts = { &g_ts_vtbl, 1, raw, (ULONG)sz, 0, (ULONG)(sz / 2) };
                        int caught = 0;
                        g_seh_armed = 1;
                        if (setjmp(g_seh_jmp) == 0) {
                            IPersistStream_Load(cps, (IStream *)&ts);
                        } else {
                            caught = 1;
                        }
                        g_seh_armed = 0;
                        CHECK(caught == 1, "CompositeMoniker::Load SEH caught");
                        ULONG rem = IPersistStream_Release(cps);
                        CHECK(rem == 0, "CompositeMoniker::Load SEH refcount clean rem=%lu", rem);
                    }
                    if (raw) GlobalUnlock(hg);
                }
                IMoniker_Release(it);
                IStream_Release(prep);
            }
        }
        RemoveVectoredExceptionHandler(veh);
    }

    /* 4e. CompositeMoniker::Load with 1025 parts (> 1024 cap) */
    {
        IStream *stm = NULL;
        IMoniker *item = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal comp");
        CHECK(CreateItemMoniker(L"!", L"p", &item) == S_OK && item, "CreateItemMoniker comp");
        if (stm && item) {
            DWORD cnt = 1025;
            ULONG w = 0;
            IStream_Write(stm, &cnt, 4, &w);
            IPersistStream *ips = NULL;
            CHECK(IMoniker_QueryInterface(item, &IID_IPersistStream, (void **)&ips) == S_OK && ips, "QI item ps");
            if (ips) {
                for (DWORD i = 0; i < cnt; i++) {
                    HRESULT shr = OleSaveToStream(ips, stm);
                    if (shr != S_OK) { CHECK(0, "OleSaveToStream i=%lu hr=0x%lx", i, shr); break; }
                }
                IPersistStream_Release(ips);
            }
            LARGE_INTEGER zero = {{0}};
            IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
            IMoniker *cm = NULL;
            CHECK(CoCreateInstance(&CLSID_CompositeMoniker_, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&cm) == S_OK && cm,
                  "CoCreateInstance CompositeMoniker");
            if (cm) {
                IPersistStream *cps = NULL;
                CHECK(IMoniker_QueryInterface(cm, &IID_IPersistStream, (void **)&cps) == S_OK && cps, "QI comp ps");
                if (cps) {
                    HRESULT lhr = IPersistStream_Load(cps, stm);
                    CHECK(lhr == S_OK, "CompositeMoniker::Load(1025) hr=0x%lx", lhr);
                    if (lhr == S_OK) {
                        IEnumMoniker *en = NULL;
                        CHECK(IMoniker_Enum(cm, TRUE, &en) == S_OK && en, "CompositeMoniker::Enum");
                        if (en) {
                            DWORD seen = 0;
                            IMoniker *part = NULL;
                            while (IEnumMoniker_Next(en, 1, &part, NULL) == S_OK && part) {
                                seen++;
                                IMoniker_Release(part);
                            }
                            CHECK(seen == cnt, "CompositeMoniker::Enum seen=%lu want=%lu", seen, cnt);
                            IEnumMoniker_Release(en);
                        }
                    }
                    IPersistStream_Release(cps);
                }
                IMoniker_Release(cm);
            }
            IMoniker_Release(item);
            IStream_Release(stm);
        }
    }

    if (bc) IBindCtx_Release(bc);
}

/* ------------------------------------------------------------------ 5. orpc_types (H19C-9) */
typedef struct BigDisp {
    const IDispatchVtbl *lpVtbl;
    LONG refs;
    UINT last_cargs;
    LONG first_val;
    LONG last_val;
} BigDisp;

static HRESULT WINAPI bd_qi(IDispatch *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch)) {
        *out = s; s->lpVtbl->AddRef(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bd_addref(IDispatch *s) { return (ULONG)InterlockedIncrement(&((BigDisp *)s)->refs); }
static ULONG WINAPI bd_release(IDispatch *s) { return (ULONG)InterlockedDecrement(&((BigDisp *)s)->refs); }
static HRESULT WINAPI bd_gtic(IDispatch *s, UINT *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI bd_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **p) { (void)s; (void)i; (void)l; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI bd_gids(IDispatch *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI bd_invoke(IDispatch *s, DISPID id, REFIID r, LCID l, WORD w, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)id; (void)r; (void)l; (void)w; (void)ei; (void)ae;
    BigDisp *b = (BigDisp *)s;
    b->last_cargs = dp ? dp->cArgs : 0;
    if (dp && dp->cArgs > 0 && dp->rgvarg) {
        b->first_val = dp->rgvarg[0].lVal;
        b->last_val = dp->rgvarg[dp->cArgs - 1].lVal;
    }
    if (res) { VariantInit(res); res->vt = VT_I4; res->lVal = (LONG)b->last_cargs; }
    return S_OK;
}
static const IDispatchVtbl g_bd_vtbl = { bd_qi, bd_addref, bd_release, bd_gtic, bd_gti, bd_gids, bd_invoke };

/* Custom TypeLib interface for TKIND_RECORD (>1MiB & >4096 fields) and VT_CARRAY (>65536 elements) */
static const GUID IID_ITestBigTlb = { 0x1440c901, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xc9, 0x01 } };
static const GUID LIBID_TestBigTlb = { 0x1440c902, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xc9, 0x02 } };
static const GUID IID_ITestFifoTlb = { 0x1440c903, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xc9, 0x03 } };
static const GUID LIBID_TestFifoTlb = { 0x1440c904, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xc9, 0x04 } };

#define BIG_REC_SIZE   0x110000u  /* > 1 MiB */
#define BIG_REC_NVARS  4097u      /* > 4096 fields */
#define BIG_CARRAY_LEN 70000u     /* > 65536 elements */

typedef struct ITestBigTlb ITestBigTlb;
typedef struct ITestBigTlbVtbl {
    HRESULT (WINAPI *QueryInterface)(ITestBigTlb *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITestBigTlb *);
    ULONG   (WINAPI *Release)(ITestBigTlb *);
    HRESULT (WINAPI *PassBigRec)(ITestBigTlb *, const BYTE *rec);
    HRESULT (WINAPI *PassBigArr)(ITestBigTlb *, const BYTE *arr);
} ITestBigTlbVtbl;
struct ITestBigTlb { const ITestBigTlbVtbl *lpVtbl; };

typedef struct BigTlbObj {
    const ITestBigTlbVtbl *lpVtbl;
    LONG refs;
    int rec_ok;
    int arr_ok;
} BigTlbObj;

static HRESULT WINAPI bt_qi(ITestBigTlb *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITestBigTlb) || IsEqualIID(iid, &IID_ITestFifoTlb)) {
        *out = s; s->lpVtbl->AddRef(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bt_addref(ITestBigTlb *s) { return (ULONG)InterlockedIncrement(&((BigTlbObj *)s)->refs); }
static ULONG WINAPI bt_release(ITestBigTlb *s) { return (ULONG)InterlockedDecrement(&((BigTlbObj *)s)->refs); }
static HRESULT WINAPI bt_pass_rec(ITestBigTlb *s, const BYTE *rec)
{
    BigTlbObj *o = (BigTlbObj *)s;
    if (rec && rec[0] == 0xA1 && rec[16384] == 0xB2 && rec[BIG_REC_SIZE - 1] == 0xC3)
        o->rec_ok = 1;
    return S_OK;
}
static HRESULT WINAPI bt_pass_arr(ITestBigTlb *s, const BYTE *arr)
{
    BigTlbObj *o = (BigTlbObj *)s;
    if (arr && arr[0] == 0xD4 && arr[BIG_CARRAY_LEN - 1] == 0xE5)
        o->arr_ok = 1;
    return S_OK;
}
static const ITestBigTlbVtbl g_bt_vtbl = { bt_qi, bt_addref, bt_release, bt_pass_rec, bt_pass_arr };

static void wr32(BYTE *b, size_t off, uint32_t v) { memcpy(b + off, &v, 4); }
static void wr16(BYTE *b, size_t off, uint16_t v) { memcpy(b + off, &v, 2); }

static int write_big_tlb(const WCHAR *path)
{
    /* Minimal valid MSFT TypeLib with:
     *   TypeInfo[0]: TKIND_INTERFACE IID_ITestBigTlb, slot 3 PassBigRec([in] BigRec*), slot 4 PassBigArr([in] BYTE[70000])
     *   TypeInfo[1]: TKIND_RECORD size=BIG_REC_SIZE (>1MiB), nvars=BIG_REC_NVARS (>4096)
     */
    const uint32_t vsize = sizeof(void *) == 8 ? 8u : 4u;
    const uint32_t syskind = sizeof(void *) == 8 ? 3u : 1u;
    const size_t seg = 0x54 + 2 * 4; /* 0x5C */
    const size_t ti_off = seg + 15 * 16; /* 0x14C */
    const size_t ti_len = 2 * 0x64;
    const size_t guid_off = ti_off + ti_len;
    const size_t guid_len = 24;
    const size_t td_off = guid_off + guid_len;
    const size_t td_len = 3 * 8;
    const size_t ad_off = td_off + td_len;
    const size_t ad_len = 16;
    const size_t fblk_off = ad_off + ad_len;
    const size_t fblk_len = 4 + 2 * 36;
    const size_t vblk_off = fblk_off + fblk_len;
    const size_t vblk_len = 4 + BIG_REC_NVARS * 20;
    const size_t total = vblk_off + vblk_len;

    BYTE *b = (BYTE *)calloc(1, total);
    if (!b) return 0;
    wr32(b, 0x00, 0x5446534Du); /* "MSFT" */
    wr32(b, 0x14, syskind);
    wr32(b, 0x20, 2u); /* ntypes */

    /* Segment table */
    wr32(b, seg + 0 * 16, (uint32_t)ti_off); wr32(b, seg + 0 * 16 + 4, (uint32_t)ti_len);
    wr32(b, seg + 1 * 16, 0xFFFFFFFFu);      wr32(b, seg + 1 * 16 + 4, 0);
    wr32(b, seg + 2 * 16, 0xFFFFFFFFu);      wr32(b, seg + 2 * 16 + 4, 0);
    wr32(b, seg + 3 * 16, 0xFFFFFFFFu);      wr32(b, seg + 3 * 16 + 4, 0);
    wr32(b, seg + 5 * 16, (uint32_t)guid_off); wr32(b, seg + 5 * 16 + 4, (uint32_t)guid_len);
    wr32(b, seg + 9 * 16, (uint32_t)td_off); wr32(b, seg + 9 * 16 + 4, (uint32_t)td_len);
    wr32(b, seg + 10 * 16, (uint32_t)ad_off); wr32(b, seg + 10 * 16 + 4, (uint32_t)ad_len);

    /* GUID table */
    memcpy(b + guid_off, &IID_ITestBigTlb, 16);

    /* TypeDesc table:
     *   0: VT_PTR -> td 8
     *   8: VT_USERDEFINED -> href 0x64 (TypeInfo[1])
     *  16: VT_CARRAY -> ad 0
     */
    wr16(b, td_off + 0, VT_PTR);         wr32(b, td_off + 4, 8u);
    wr16(b, td_off + 8, VT_USERDEFINED); wr32(b, td_off + 12, 0x64u);
    wr16(b, td_off + 16, VT_CARRAY);     wr32(b, td_off + 20, 0u);

    /* ArrayDesc at ad_off: elem=VT_UI1, dims=1, cElements=BIG_CARRAY_LEN, lLbound=0 */
    wr32(b, ad_off + 0, 0x80000000u | VT_UI1);
    wr16(b, ad_off + 4, 1u);
    wr32(b, ad_off + 8, BIG_CARRAY_LEN);
    wr32(b, ad_off + 12, 0u);

    /* TypeInfo[0]: TKIND_INTERFACE */
    wr32(b, ti_off + 0x00, 3u); /* TKIND_INTERFACE */
    wr32(b, ti_off + 0x04, (uint32_t)fblk_off);
    wr32(b, ti_off + 0x18, 2u); /* nfuncs=2 */
    wr32(b, ti_off + 0x2C, 0u); /* oGuid=0 */
    wr32(b, ti_off + 0x30, 0u); /* flags */
    wr16(b, ti_off + 0x4E, (uint16_t)(5u * vsize)); /* cbSizeVft */
    wr32(b, ti_off + 0x54, 0xFFFFFFFFu); /* base=-1 */

    /* Func block */
    wr32(b, fblk_off, (uint32_t)(2 * 36));
    size_t f0 = fblk_off + 4;
    wr32(b, f0 + 0, 36u);
    wr16(b, f0 + 12, (uint16_t)(3u * vsize));
    wr32(b, f0 + 16, 0u);
    wr16(b, f0 + 20, 1u);
    wr32(b, f0 + 24, 0u); /* param0 td=0 (VT_PTR -> BigRec) */
    wr32(b, f0 + 28, 0xFFFFFFFFu);
    wr32(b, f0 + 32, 1u); /* PARAMFLAG_FIN */

    size_t f1 = f0 + 36;
    wr32(b, f1 + 0, 36u);
    wr16(b, f1 + 12, (uint16_t)(4u * vsize));
    wr32(b, f1 + 16, 0u);
    wr16(b, f1 + 20, 1u);
    wr32(b, f1 + 24, 16u); /* param0 td=16 (VT_CARRAY) */
    wr32(b, f1 + 28, 0xFFFFFFFFu);
    wr32(b, f1 + 32, 1u); /* PARAMFLAG_FIN */

    /* TypeInfo[1]: TKIND_RECORD */
    size_t ti1 = ti_off + 0x64;
    wr32(b, ti1 + 0x00, 1u); /* TKIND_RECORD */
    wr32(b, ti1 + 0x04, (uint32_t)vblk_off);
    wr32(b, ti1 + 0x18, (BIG_REC_NVARS << 16));
    wr32(b, ti1 + 0x50, BIG_REC_SIZE);

    /* Var block */
    wr32(b, vblk_off, (uint32_t)(BIG_REC_NVARS * 20));
    for (uint32_t i = 0; i < BIG_REC_NVARS; i++) {
        size_t vo = vblk_off + 4 + (size_t)i * 20;
        wr32(b, vo + 0, 20u);
        wr32(b, vo + 4, 0x80000000u | VT_I4);
        wr32(b, vo + 12, 0u); /* VAR_PERINSTANCE */
        wr32(b, vo + 16, i * 4u);
    }

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { free(b); return 0; }
    DWORD w = 0;
    BOOL ok = WriteFile(hf, b, (DWORD)total, &w, NULL) && w == total;
    CloseHandle(hf);
    free(b);
    return ok ? 1 : 0;
}

static void reg_set_w(const WCHAR *sub, const WCHAR *val)
{
    HKEY k = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(k, NULL, 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));
        RegCloseKey(k);
    }
}

typedef struct OrpcClientArgs {
    IStream *st_disp;
    IStream *st_tlb;
    IStream *st_fifo;
    void *orig_bt;
    HANDLE done;
} OrpcClientArgs;

static DWORD WINAPI orpc_mta_client(void *arg)
{
    OrpcClientArgs *a = (OrpcClientArgs *)arg;
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "client CoInit MTA");

    /* 5a. K_DISPPARAMS with 65537 args (> 65536 artificial cap) */
    IDispatch *dp = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(a->st_disp, &IID_IDispatch, (void **)&dp);
    CHECK(hr == S_OK && dp != NULL, "unmarshal IDispatch hr=0x%lx", hr);
    if (dp) {
        const UINT nargs = 65537;
        VARIANT *vars = (VARIANT *)calloc(nargs, sizeof(VARIANT));
        CHECK(vars != NULL, "alloc 65537 VARIANTs");
        if (vars) {
            for (UINT i = 0; i < nargs; i++) {
                vars[i].vt = VT_I4;
                vars[i].lVal = (LONG)(1000 + i);
            }
            DISPPARAMS params = { vars, NULL, nargs, 0 };
            VARIANT res;
            VariantInit(&res);
            hr = IDispatch_Invoke(dp, 1, &IID_NULL, 0, DISPATCH_METHOD, &params, &res, NULL, NULL);
            CHECK(hr == S_OK && res.vt == VT_I4 && res.lVal == (LONG)nargs,
                  "IDispatch::Invoke(65537 args) hr=0x%lx res=%ld", hr, res.lVal);
            free(vars);
        }
        IDispatch_Release(dp);
    }

    /* 5b. TypeLib interface with TKIND_RECORD (>1MiB, >4096 fields) & VT_CARRAY (>65536 elements) */
    ITestBigTlb *bt = NULL;
    hr = CoGetInterfaceAndReleaseStream(a->st_tlb, &IID_ITestBigTlb, (void **)&bt);
    CHECK(hr == S_OK && bt != NULL && (void *)bt != a->orig_bt, "unmarshal ITestBigTlb proxy hr=0x%lx", hr);
    if (bt) {
        BYTE *rec = (BYTE *)calloc(1, BIG_REC_SIZE);
        BYTE *arr = (BYTE *)calloc(1, BIG_CARRAY_LEN);
        CHECK(rec != NULL && arr != NULL, "alloc rec/arr");
        if (rec && arr) {
            rec[0] = 0xA1; rec[16384] = 0xB2; rec[BIG_REC_SIZE - 1] = 0xC3;
            arr[0] = 0xD4; arr[BIG_CARRAY_LEN - 1] = 0xE5;
            hr = bt->lpVtbl->PassBigRec(bt, rec);
            CHECK(hr == S_OK, "ITestBigTlb::PassBigRec(>1MiB, >4096 fields) hr=0x%lx", hr);
            hr = bt->lpVtbl->PassBigArr(bt, arr);
            CHECK(hr == S_OK, "ITestBigTlb::PassBigArr(>65536 elements) hr=0x%lx", hr);
        }
        free(arr);
        free(rec);
        bt->lpVtbl->Release(bt);
    }

    /* 5c. SIB-FIFO-OPEN-4: TypeLib pointing at a FIFO must not hang (orpc::lookup returns NULL -> no ORPC proxy) */
    if (a->st_fifo) {
        IUnknown *fp = NULL;
        hr = CoGetInterfaceAndReleaseStream(a->st_fifo, &IID_ITestFifoTlb, (void **)&fp);
        CHECK(FAILED(hr) || (void *)fp == a->orig_bt, "FIFO TypeLib must not create proxy or hang hr=0x%lx fp=%p", hr, fp);
        if (fp) IUnknown_Release(fp);
    }

    CoUninitialize();
    SetEvent(a->done);
    return 0;
}

static void test_orpc_types(void)
{
    WCHAR tdir[MAX_PATH], tlb_path[MAX_PATH + 64];
    GetTempPathW(MAX_PATH, tdir);
    swprintf(tlb_path, MAX_PATH + 64, L"%lsh19_post139a_%lu.tlb", tdir, GetCurrentProcessId());
    CHECK(write_big_tlb(tlb_path), "write_big_tlb");

    const WCHAR *iid_s = L"{1440C901-1111-2222-3344-55667788C901}";
    const WCHAR *lib_s = L"{1440C902-1111-2222-3344-55667788C902}";
    WCHAR key[256];
    swprintf(key, 256, L"Software\\Classes\\Interface\\%ls\\ProxyStubClsid32", iid_s);
    reg_set_w(key, L"{00020424-0000-0000-C000-000000000046}");
    swprintf(key, 256, L"Software\\Classes\\Interface\\%ls\\TypeLib", iid_s);
    reg_set_w(key, lib_s);
    swprintf(key, 256, L"Software\\Classes\\TypeLib\\%ls\\1.0\\0\\%ls",
             lib_s, sizeof(void *) == 8 ? L"win64" : L"win32");
    reg_set_w(key, tlb_path);

    const WCHAR *fifo_iid_s = L"{1440C903-1111-2222-3344-55667788C903}";
    const WCHAR *fifo_lib_s = L"{1440C904-1111-2222-3344-55667788C904}";
    WCHAR fifo_path[MAX_PATH] = {0};
    DWORD have_fifo = GetEnvironmentVariableW(L"TITANIA_TEST_FIFO", fifo_path, MAX_PATH);
    if (have_fifo > 0 && have_fifo < MAX_PATH) {
        swprintf(key, 256, L"Software\\Classes\\Interface\\%ls\\ProxyStubClsid32", fifo_iid_s);
        reg_set_w(key, L"{00020424-0000-0000-C000-000000000046}");
        swprintf(key, 256, L"Software\\Classes\\Interface\\%ls\\TypeLib", fifo_iid_s);
        reg_set_w(key, fifo_lib_s);
        swprintf(key, 256, L"Software\\Classes\\TypeLib\\%ls\\1.0\\0\\%ls",
                 fifo_lib_s, sizeof(void *) == 8 ? L"win64" : L"win32");
        reg_set_w(key, fifo_path);
    }

    BigDisp bd = { &g_bd_vtbl, 1, 0, 0, 0 };
    BigTlbObj bt = { &g_bt_vtbl, 1, 0, 0 };
    OrpcClientArgs args = { NULL, NULL, NULL, &bt, CreateEventW(NULL, TRUE, FALSE, NULL) };
    CHECK(CoMarshalInterThreadInterfaceInStream(&IID_IDispatch, (IUnknown *)&bd, &args.st_disp) == S_OK,
          "marshal IDispatch");
    CHECK(CoMarshalInterThreadInterfaceInStream(&IID_ITestBigTlb, (IUnknown *)&bt, &args.st_tlb) == S_OK,
          "marshal ITestBigTlb");
    if (have_fifo > 0 && have_fifo < MAX_PATH) {
        CHECK(CoMarshalInterThreadInterfaceInStream(&IID_ITestFifoTlb, (IUnknown *)&bt, &args.st_fifo) == S_OK,
              "marshal ITestFifoTlb");
    }

    HANDLE th = CreateThread(NULL, 0, orpc_mta_client, &args, 0, NULL);
    CHECK(th != NULL, "CreateThread orpc client");
    if (th) {
        /* Pump STA messages until client finishes */
        for (;;) {
            DWORD r = MsgWaitForMultipleObjects(1, &args.done, FALSE, 5000, QS_ALLINPUT);
            if (r == WAIT_OBJECT_0) break;
            if (r == WAIT_OBJECT_0 + 1) {
                MSG msg;
                while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            } else {
                CHECK(0, "orpc STA pump timeout r=%lu", r);
                break;
            }
        }
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(args.done);

    CHECK(bd.last_cargs == 65537 && bd.first_val == 1000 && bd.last_val == 1000 + 65536,
          "BigDisp server saw cargs=%u first=%ld last=%ld", bd.last_cargs, bd.first_val, bd.last_val);
    CHECK(bt.rec_ok == 1, "BigTlbObj server saw full >1MiB record");
    CHECK(bt.arr_ok == 1, "BigTlbObj server saw full >65536 carray");

    /* Cleanup temp file & HKCU keys */
    DeleteFileW(tlb_path);
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\Interface", 0, KEY_ALL_ACCESS, &hk) == ERROR_SUCCESS) {
        RegDeleteTreeW(hk, iid_s);
        RegDeleteTreeW(hk, fifo_iid_s);
        RegCloseKey(hk);
    }
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\TypeLib", 0, KEY_ALL_ACCESS, &hk) == ERROR_SUCCESS) {
        RegDeleteTreeW(hk, lib_s);
        RegDeleteTreeW(hk, fifo_lib_s);
        RegCloseKey(hk);
    }
}

/* ------------------------------------------------------------------ 6. services.cpp FIFO no-hang (SIB-FIFO-OPEN-27) */
static void test_services_fifo(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    CHECK(scm != NULL, "OpenSCManagerW gle=%lu", GetLastError());
    if (!scm) return;
    SetLastError(0);
    SC_HANDLE svc = OpenServiceW(scm, L"tt_h19_fifo_svc", SERVICE_QUERY_CONFIG);
    CHECK(svc == NULL && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST,
          "OpenServiceW(FIFO conf) svc=%p gle=%lu", svc, GetLastError());
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "main CoInit STA");
    test_kernel32_ext();
    test_crypt_cmsg_param();
    test_bindctx_long_key();
    test_monikers();
    test_orpc_types();
    test_services_fifo();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H19_POST139A_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H19_POST139A_1440 OK\n");
    return 0;
}
