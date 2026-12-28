/*
 * Regression tests for Hunt 23 Slice A (P0-2, P0-3, P1-2, P1-3, P1-4, P2-2):
 *   1. P0-2 (opcservices.cpp): OpcDigitalSignatureManagerObj::ReplaceSignatureXml (+ siblings)
 *      pins `this` across find_origin_uri / guest AppCalls (preventing UAF on self-release) and
 *      heap-boxes `xml` under CallRefs (no leak on SEH unwind).
 *   2. P0-3 (opcservices.cpp): OpcPackageObj::ensure_loaded registers `load_undo` with at_end=true
 *      atomically under load_lock_ so TerminateThread during lazy IStream::Read wakes waiting threads
 *      with E_FAIL instead of deadlocking forever in pthread_cond_wait.
 *   3. P1-2 (opcservices.cpp): populate_package_from_stream heap-boxes TryBuf under CallRefs so
 *      SEH unwind during read_stream_all never leaks partial read buffers.
 *   4. P1-3 (windows_storage.cpp): StorageFile::CreateStreamedFileAsync / ReplaceWithStreamedFileAsync
 *      heap-box std::u16string across ws_streamed_handler_wrong_thread QueryInterface AppCall.
 *   5. P1-4 (d2d1_internal.h): flock_leave_ms / FUnlock / atlas_reset move drained font-face refs
 *      into CallRefs so an SEH unwind during a guest face Release() still releases remaining faces.
 *   6. P2-2 (msxml.cpp): xml_valid_trailing_misc allows partial "<", "<!", "<!-" at transcoded chunk
 *      boundaries when complete == false while still rejecting invalid trailing tokens.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d3d11.h>
#include <dxgi.h>
#include <dwrite.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0, g_fails = 0;

#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define H23_SEH_CODE 0xE0001440u

static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK h23_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        ep->ExceptionRecord->ExceptionCode == H23_SEH_CODE) {
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void raise_seh(void)
{
    RaiseException(H23_SEH_CODE, 0, 0, NULL);
}

static int run_expect_unwind(void (*fn)(void *), void *ctx)
{
    g_veh_tid = GetCurrentThreadId();
    g_veh_armed = 1;
    if (setjmp(g_veh_jmp) == 0) {
        fn(ctx);
        g_veh_armed = 0;
        return 0;
    }
    return 1;
}

typedef void *HSTRING_;

static const GUID kCLSID_OpcFactory        = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID kIID_IOpcFactory         = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };
static const GUID kIID_IStorageFileStatics = { 0x5984C710, 0xDAF2, 0x43C8, { 0x8B,0xB4,0xA4,0xD3,0xEA,0xCF,0xD0,0x3F } };
static const GUID kIID_IStorageItem        = { 0x4207A996, 0xCA2F, 0x42F7, { 0xBD,0xE8,0x8B,0x10,0x45,0x7A,0x7F,0x30 } };
static const GUID kIID_IAsyncInfo          = { 0x00000036, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IMarshal            = { 0x00000003, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_DOMDoc60          = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };

static HRESULT (WINAPI *pCoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *pCoUninitialize)(void);
static HRESULT (WINAPI *pCoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
static HRESULT (WINAPI *pCreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM *);
static HRESULT (WINAPI *pRoGetActivationFactory)(HSTRING_, const GUID *, void **);
static HRESULT (WINAPI *pWindowsCreateString)(LPCWSTR, UINT32, HSTRING_ *);
static HRESULT (WINAPI *pWindowsDeleteString)(HSTRING_);

/* =========================================================================
 * Minimal OPC COM vtables
 * ========================================================================= */
typedef struct OpcPkg OpcPkg;
typedef struct OpcPartSet OpcPartSet;
typedef struct OpcPart OpcPart;
typedef struct OpcDSM OpcDSM;
typedef struct OpcSig OpcSig;
typedef struct OpcSigOpts OpcSigOpts;
typedef struct OpcFac OpcFac;

struct OpcFac {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(OpcFac *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(OpcFac *);
        ULONG   (STDMETHODCALLTYPE *Release)(OpcFac *);
        HRESULT (STDMETHODCALLTYPE *CreatePackageRootUri)(OpcFac *, void **);
        HRESULT (STDMETHODCALLTYPE *CreatePartUri)(OpcFac *, LPCWSTR, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *CreateStreamOnFile)(OpcFac *, LPCWSTR, DWORD, void *, DWORD, IStream **);
        HRESULT (STDMETHODCALLTYPE *CreatePackage)(OpcFac *, OpcPkg **);
        HRESULT (STDMETHODCALLTYPE *ReadPackageFromStream)(OpcFac *, IStream *, DWORD, OpcPkg **);
        HRESULT (STDMETHODCALLTYPE *WritePackageToStream)(OpcFac *, OpcPkg *, DWORD, IStream *);
        HRESULT (STDMETHODCALLTYPE *CreateDigitalSignatureManager)(OpcFac *, OpcPkg *, OpcDSM **);
    } *lpVtbl;
};

struct OpcPkg {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(OpcPkg *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(OpcPkg *);
        ULONG   (STDMETHODCALLTYPE *Release)(OpcPkg *);
        HRESULT (STDMETHODCALLTYPE *GetPartSet)(OpcPkg *, OpcPartSet **);
        HRESULT (STDMETHODCALLTYPE *GetRelationshipSet)(OpcPkg *, IUnknown **);
    } *lpVtbl;
};

struct OpcPartSet {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(OpcPartSet *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(OpcPartSet *);
        ULONG   (STDMETHODCALLTYPE *Release)(OpcPartSet *);
        HRESULT (STDMETHODCALLTYPE *GetPart)(OpcPartSet *, IUnknown *, OpcPart **);
        HRESULT (STDMETHODCALLTYPE *CreatePart)(OpcPartSet *, IUnknown *, LPCWSTR, int32_t, OpcPart **);
        HRESULT (STDMETHODCALLTYPE *DeletePart)(OpcPartSet *, IUnknown *);
        HRESULT (STDMETHODCALLTYPE *PartExists)(OpcPartSet *, IUnknown *, BOOL *);
        HRESULT (STDMETHODCALLTYPE *GetEnumerator)(OpcPartSet *, IUnknown **);
    } *lpVtbl;
};

struct OpcPart {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(OpcPart *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(OpcPart *);
        ULONG   (STDMETHODCALLTYPE *Release)(OpcPart *);
        HRESULT (STDMETHODCALLTYPE *GetRelationshipSet)(OpcPart *, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *GetContentStream)(OpcPart *, IStream **);
        HRESULT (STDMETHODCALLTYPE *GetName)(OpcPart *, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *GetContentType)(OpcPart *, LPWSTR *);
        HRESULT (STDMETHODCALLTYPE *GetCompressionOptions)(OpcPart *, int32_t *);
    } *lpVtbl;
};

struct OpcSig {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(OpcSig *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(OpcSig *);
        ULONG   (STDMETHODCALLTYPE *Release)(OpcSig *);
        void   *GetNamespaces;
        HRESULT (STDMETHODCALLTYPE *GetSignatureId)(OpcSig *, LPWSTR *);
        HRESULT (STDMETHODCALLTYPE *GetSignaturePartName)(OpcSig *, IUnknown **);
    } *lpVtbl;
};

struct OpcSigOpts {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(OpcSigOpts *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(OpcSigOpts *);
        ULONG   (STDMETHODCALLTYPE *Release)(OpcSigOpts *);
        HRESULT (STDMETHODCALLTYPE *GetSignatureId)(OpcSigOpts *, LPWSTR *);
        HRESULT (STDMETHODCALLTYPE *SetSignatureId)(OpcSigOpts *, LPCWSTR);
        HRESULT (STDMETHODCALLTYPE *GetSignatureMethod)(OpcSigOpts *, LPWSTR *);
        HRESULT (STDMETHODCALLTYPE *SetSignatureMethod)(OpcSigOpts *, LPCWSTR);
        HRESULT (STDMETHODCALLTYPE *GetDefaultDigestMethod)(OpcSigOpts *, LPWSTR *);
        HRESULT (STDMETHODCALLTYPE *SetDefaultDigestMethod)(OpcSigOpts *, LPCWSTR);
    } *lpVtbl;
};

struct OpcDSM {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(OpcDSM *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(OpcDSM *);
        ULONG   (STDMETHODCALLTYPE *Release)(OpcDSM *);
        HRESULT (STDMETHODCALLTYPE *GetSignatureOriginPartName)(OpcDSM *, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *SetSignatureOriginPartName)(OpcDSM *, IUnknown *);
        HRESULT (STDMETHODCALLTYPE *GetSignatureEnumerator)(OpcDSM *, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *RemoveSignature)(OpcDSM *, IUnknown *);
        HRESULT (STDMETHODCALLTYPE *CreateSigningOptions)(OpcDSM *, OpcSigOpts **);
        HRESULT (STDMETHODCALLTYPE *Validate)(OpcDSM *, OpcSig *, const void *, DWORD *);
        HRESULT (STDMETHODCALLTYPE *Sign)(OpcDSM *, const void *, OpcSigOpts *, OpcSig **);
        HRESULT (STDMETHODCALLTYPE *ReplaceSignatureXml)(OpcDSM *, IUnknown *, const uint8_t *, uint32_t, OpcSig **);
    } *lpVtbl;
};

/* =========================================================================
 * Subtest 1 (P0-2): ReplaceSignatureXml (+ siblings) self-release & SEH unwind
 * ========================================================================= */
typedef struct WrapPkg WrapPkg;
typedef struct WrapPkgVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(WrapPkg *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(WrapPkg *);
    ULONG   (STDMETHODCALLTYPE *Release)(WrapPkg *);
    HRESULT (STDMETHODCALLTYPE *GetPartSet)(WrapPkg *, OpcPartSet **);
    HRESULT (STDMETHODCALLTYPE *GetRelationshipSet)(WrapPkg *, IUnknown **);
} WrapPkgVtbl;
struct WrapPkg {
    const WrapPkgVtbl *lpVtbl;
    LONG refs;
    OpcPkg *inner;
    OpcDSM *drop_dsm;
    int drop_on_relset;
    int raise_on_partset;
    int dropped;
};

static HRESULT STDMETHODCALLTYPE wp_qi(WrapPkg *s, REFIID r, void **o)
{
    (void)r;
    InterlockedIncrement(&s->refs);
    *o = s;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE wp_ar(WrapPkg *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE wp_rl(WrapPkg *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE wp_get_ps(WrapPkg *s, OpcPartSet **out)
{
    if (s->raise_on_partset) raise_seh();
    return s->inner->lpVtbl->GetPartSet(s->inner, out);
}
static HRESULT STDMETHODCALLTYPE wp_get_rs(WrapPkg *s, IUnknown **out)
{
    if (s->drop_on_relset && s->drop_dsm) {
        OpcDSM *d = s->drop_dsm;
        s->drop_dsm = NULL;
        s->drop_on_relset = 0;
        d->lpVtbl->Release(d);
        s->dropped = 1;
    }
    return s->inner->lpVtbl->GetRelationshipSet(s->inner, out);
}
static const WrapPkgVtbl g_wp_vtbl = { wp_qi, wp_ar, wp_rl, wp_get_ps, wp_get_rs };

struct replace_ctx {
    OpcDSM *dsm;
    IUnknown *sig_uri;
    const uint8_t *xml;
    uint32_t len;
};

static void call_replace_sig(void *p)
{
    struct replace_ctx *c = (struct replace_ctx *)p;
    OpcSig *out = NULL;
    c->dsm->lpVtbl->ReplaceSignatureXml(c->dsm, c->sig_uri, c->xml, c->len, &out);
    if (out) out->lpVtbl->Release(out);
}

static void test_p0_2_opc_replace_sig(OpcFac *fac)
{
    OpcPkg *real_pkg = NULL;
    HRESULT hr = fac->lpVtbl->CreatePackage(fac, &real_pkg);
    CHECK(hr == S_OK && real_pkg, "P0-2: CreatePackage hr=0x%08lx", (unsigned long)hr);
    if (!real_pkg) return;

    /* Sign the package so it has a valid signature origin & signature part */
    OpcDSM *dsm0 = NULL;
    hr = fac->lpVtbl->CreateDigitalSignatureManager(fac, real_pkg, &dsm0);
    CHECK(hr == S_OK && dsm0, "P0-2: CreateDigitalSignatureManager hr=0x%08lx", (unsigned long)hr);
    if (!dsm0) { real_pkg->lpVtbl->Release(real_pkg); return; }

    OpcSigOpts *opts = NULL;
    OpcSig *sig = NULL;
    IUnknown *sig_uri = NULL;
    DWORD fake_cert = 1;
    hr = dsm0->lpVtbl->CreateSigningOptions(dsm0, &opts);
    CHECK(hr == S_OK && opts, "P0-2: CreateSigningOptions hr=0x%08lx", (unsigned long)hr);
    if (opts) {
        opts->lpVtbl->SetSignatureMethod(opts, L"http://www.w3.org/2000/09/xmldsig#rsa-sha1");
        opts->lpVtbl->SetDefaultDigestMethod(opts, L"http://www.w3.org/2000/09/xmldsig#sha1");
        hr = dsm0->lpVtbl->Sign(dsm0, &fake_cert, opts, &sig);
        CHECK(hr == S_OK && sig, "P0-2: Sign hr=0x%08lx", (unsigned long)hr);
        if (sig) {
            hr = sig->lpVtbl->GetSignaturePartName(sig, &sig_uri);
            CHECK(hr == S_OK && sig_uri, "P0-2: GetSignaturePartName hr=0x%08lx", (unsigned long)hr);
            sig->lpVtbl->Release(sig);
        }
        opts->lpVtbl->Release(opts);
    }
    dsm0->lpVtbl->Release(dsm0);
    if (!sig_uri) { real_pkg->lpVtbl->Release(real_pkg); return; }

    /* Case A: ReplaceSignatureXml where guest GetRelationshipSet releases final ref on manager */
    WrapPkg wp = { &g_wp_vtbl, 1, real_pkg, NULL, 0, 0, 0 };
    OpcDSM *dsm = NULL;
    hr = fac->lpVtbl->CreateDigitalSignatureManager(fac, (OpcPkg *)&wp, &dsm);
    CHECK(hr == S_OK && dsm, "P0-2a: CreateDSM(wrap) hr=0x%08lx", (unsigned long)hr);
    if (dsm) {
        static const char kNewXml[] = "<Signature Id=\"s2\"><SignatureValue>BBBB</SignatureValue></Signature>";
        wp.drop_dsm = dsm;
        wp.drop_on_relset = 1;
        wp.dropped = 0;
        OpcSig *sig2 = NULL;
        hr = dsm->lpVtbl->ReplaceSignatureXml(dsm, sig_uri, (const uint8_t *)kNewXml,
                                               (uint32_t)(sizeof(kNewXml) - 1), &sig2);
        CHECK(hr == S_OK && wp.dropped == 1 && sig2 != NULL,
              "P0-2a: self-release during ReplaceSignatureXml hr=0x%08lx dropped=%d sig2=%p",
              (unsigned long)hr, wp.dropped, (void *)sig2);
        if (sig2) sig2->lpVtbl->Release(sig2);
        /* dsm was destroyed on return; wp.refs must return to 1 */
        CHECK(wp.refs == 1, "P0-2a: wp.refs=%ld expected 1 after self-release", (long)wp.refs);
    }

    /* Case B: SEH unwind after allocating 8 KiB xml payload in ReplaceSignatureXml */
    dsm = NULL;
    hr = fac->lpVtbl->CreateDigitalSignatureManager(fac, (OpcPkg *)&wp, &dsm);
    CHECK(hr == S_OK && dsm, "P0-2b: CreateDSM(wrap) hr=0x%08lx", (unsigned long)hr);
    if (dsm) {
        uint8_t *big_xml = (uint8_t *)malloc(8192);
        memset(big_xml, 'A', 8192);
        wp.raise_on_partset = 1;
        struct replace_ctx rc = { dsm, sig_uri, big_xml, 8192 };
        CHECK(run_expect_unwind(call_replace_sig, &rc) == 1, "P0-2b: SEH unwind not caught");
        wp.raise_on_partset = 0;
        free(big_xml);
        /* Verify manager is still valid and normal ReplaceSignatureXml succeeds */
        static const char kOkXml[] = "<Signature Id=\"ok\"><SignatureValue>CCCC</SignatureValue></Signature>";
        OpcSig *sig3 = NULL;
        hr = dsm->lpVtbl->ReplaceSignatureXml(dsm, sig_uri, (const uint8_t *)kOkXml,
                                               (uint32_t)(sizeof(kOkXml) - 1), &sig3);
        CHECK(hr == S_OK && sig3 != NULL, "P0-2b: post-unwind ReplaceSignatureXml hr=0x%08lx", (unsigned long)hr);
        if (sig3) sig3->lpVtbl->Release(sig3);
        dsm->lpVtbl->Release(dsm);
        CHECK(wp.refs == 1, "P0-2b: wp.refs=%ld expected 1", (long)wp.refs);
    }

    /* Case C: Sibling GetSignatureEnumerator self-release during find_origin_uri */
    dsm = NULL;
    hr = fac->lpVtbl->CreateDigitalSignatureManager(fac, (OpcPkg *)&wp, &dsm);
    if (hr == S_OK && dsm) {
        wp.drop_dsm = dsm;
        wp.drop_on_relset = 1;
        wp.dropped = 0;
        IUnknown *en = NULL;
        hr = dsm->lpVtbl->GetSignatureEnumerator(dsm, &en);
        CHECK(hr == S_OK && wp.dropped == 1 && en != NULL,
              "P0-2c: GetSignatureEnumerator self-release hr=0x%08lx dropped=%d", (unsigned long)hr, wp.dropped);
        if (en) IUnknown_Release(en);
        CHECK(wp.refs == 1, "P0-2c: wp.refs=%ld expected 1", (long)wp.refs);
    }

    IUnknown_Release(sig_uri);
    real_pkg->lpVtbl->Release(real_pkg);
}

/* =========================================================================
 * Subtests 2 & 3 (P0-3 & P1-2): ensure_loaded TerminateThread + populate_package_from_stream SEH
 * ========================================================================= */
typedef struct HookStream HookStream;
struct HookStream {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    HANDLE ev_entered;
    HANDLE ev_release;
    int block_on_read;
    int seh_on_second_read;
    int read_calls;
};

static HRESULT STDMETHODCALLTYPE hs_qi(IStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&((HookStream *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE hs_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((HookStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE hs_rl(IStream *s) { return (ULONG)InterlockedDecrement(&((HookStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE hs_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    HookStream *h = (HookStream *)s;
    h->read_calls++;
    if (h->block_on_read) {
        if (h->ev_entered) SetEvent(h->ev_entered);
        if (h->ev_release) WaitForSingleObject(h->ev_release, 10000);
        if (pcbRead) *pcbRead = 0;
        return S_FALSE;
    }
    if (h->seh_on_second_read) {
        if (h->read_calls == 1) {
            /* Return full chunk so TryBuf allocates heap storage, then unwind on call #2 */
            memset(pv, 'Z', cb);
            if (pcbRead) *pcbRead = cb;
            return S_OK;
        }
        raise_seh();
    }
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT STDMETHODCALLTYPE hs_write(IStream *s, const void *pv, ULONG cb, ULONG *w)
{ (void)s; (void)pv; (void)cb; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hs_seek(IStream *s, LARGE_INTEGER mv, DWORD o, ULARGE_INTEGER *np)
{ (void)s; (void)mv; (void)o; if (np) np->QuadPart = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE hs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hs_copyto(IStream *s, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)d; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hs_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE hs_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hs_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD f)
{ (void)s; (void)a; (void)b; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hs_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD f)
{ (void)s; (void)a; (void)b; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hs_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hs_clone(IStream *s, IStream **pp) { (void)s; (void)pp; return E_NOTIMPL; }

static const IStreamVtbl g_hs_vtbl = {
    hs_qi, hs_ar, hs_rl, hs_read, hs_write, hs_seek, hs_setsize,
    hs_copyto, hs_commit, hs_revert, hs_lock, hs_unlock, hs_stat, hs_clone
};

struct load_thr_ctx {
    OpcPkg *pkg;
    HRESULT hr;
};

static DWORD WINAPI loader_thread_proc(LPVOID arg)
{
    struct load_thr_ctx *c = (struct load_thr_ctx *)arg;
    OpcPartSet *ps = NULL;
    c->hr = c->pkg->lpVtbl->GetPartSet(c->pkg, &ps);
    if (ps) ps->lpVtbl->Release(ps);
    return 0;
}

static void test_p0_3_ensure_loaded_terminate(OpcFac *fac)
{
    HANDLE ev_in = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev_rel = CreateEventA(NULL, TRUE, FALSE, NULL);
    HookStream hs = { &g_hs_vtbl, 1, ev_in, ev_rel, 1, 0, 0 };

    OpcPkg *pkg = NULL;
    HRESULT hr = fac->lpVtbl->ReadPackageFromStream(fac, (IStream *)&hs, 0 /* OPC_READ_DEFAULT */, &pkg);
    CHECK(hr == S_OK && pkg != NULL, "P0-3: ReadPackageFromStream(lazy) hr=0x%08lx", (unsigned long)hr);
    if (!pkg) { CloseHandle(ev_in); CloseHandle(ev_rel); return; }

    struct load_thr_ctx c1 = { pkg, S_OK };
    struct load_thr_ctx c2 = { pkg, S_OK };
    HANDLE t1 = CreateThread(NULL, 0, loader_thread_proc, &c1, 0, NULL);
    CHECK(t1 != NULL, "P0-3: CreateThread t1");
    DWORD w = WaitForSingleObject(ev_in, 2000);
    CHECK(w == WAIT_OBJECT_0, "P0-3: t1 did not enter IStream::Read (w=0x%lx)", (unsigned long)w);

    /* Start waiter thread t2 while t1 holds load_state_ == LOADING */
    HANDLE t2 = CreateThread(NULL, 0, loader_thread_proc, &c2, 0, NULL);
    CHECK(t2 != NULL, "P0-3: CreateThread t2");
    Sleep(50);

    /* Terminate t1 mid-Read; load_undo(at_end=true) must wake t2 with E_FAIL */
    CHECK(TerminateThread(t1, 0xDEAD) != 0, "P0-3: TerminateThread(t1)");
    WaitForSingleObject(t1, 2000);
    CloseHandle(t1);

    DWORD w2 = WaitForSingleObject(t2, 2500);
    CHECK(w2 == WAIT_OBJECT_0, "P0-3: waiter t2 deadlocked after TerminateThread (w2=0x%lx)", (unsigned long)w2);
    if (w2 != WAIT_OBJECT_0) TerminateThread(t2, 0);
    CloseHandle(t2);
    CHECK(c2.hr == E_FAIL, "P0-3: waiter t2 hr=0x%08lx expected E_FAIL", (unsigned long)c2.hr);

    /* Subsequent GetPartSet must also return E_FAIL immediately without hanging */
    OpcPartSet *ps = NULL;
    hr = pkg->lpVtbl->GetPartSet(pkg, &ps);
    CHECK(hr == E_FAIL && ps == NULL, "P0-3: post-terminate GetPartSet hr=0x%08lx", (unsigned long)hr);

    pkg->lpVtbl->Release(pkg);
    SetEvent(ev_rel);
    CloseHandle(ev_in);
    CloseHandle(ev_rel);
}

struct pop_ctx {
    OpcFac *fac;
    IStream *stm;
};
static void call_validate_load(void *p)
{
    struct pop_ctx *c = (struct pop_ctx *)p;
    OpcPkg *pkg = NULL;
    c->fac->lpVtbl->ReadPackageFromStream(c->fac, c->stm, 1 /* OPC_VALIDATE_ON_LOAD */, &pkg);
    if (pkg) pkg->lpVtbl->Release(pkg);
}

static void test_p1_2_populate_seh_unwind(OpcFac *fac)
{
    HookStream hs = { &g_hs_vtbl, 1, NULL, NULL, 0, 1, 0 };
    struct pop_ctx pc = { fac, (IStream *)&hs };
    CHECK(run_expect_unwind(call_validate_load, &pc) == 1 && hs.read_calls == 2,
          "P1-2: SEH unwind in populate_package_from_stream not caught (reads=%d)", hs.read_calls);
    CHECK(hs.refs == 1, "P1-2: stream refs=%ld expected 1", (long)hs.refs);

    /* Verify normal write+read roundtrip still succeeds */
    OpcPkg *pkg = NULL;
    IStream *mem = NULL;
    HRESULT hr = fac->lpVtbl->CreatePackage(fac, &pkg);
    CHECK(hr == S_OK && pkg, "P1-2: CreatePackage hr=0x%08lx", (unsigned long)hr);
    if (pkg && pCreateStreamOnHGlobal(NULL, TRUE, &mem) == S_OK && mem) {
        hr = fac->lpVtbl->WritePackageToStream(fac, pkg, 0, mem);
        CHECK(hr == S_OK, "P1-2: WritePackageToStream hr=0x%08lx", (unsigned long)hr);
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(mem, z, STREAM_SEEK_SET, NULL);
        OpcPkg *pkg2 = NULL;
        hr = fac->lpVtbl->ReadPackageFromStream(fac, mem, 1, &pkg2);
        CHECK(hr == S_OK && pkg2, "P1-2: ReadPackageFromStream(valid) hr=0x%08lx", (unsigned long)hr);
        if (pkg2) pkg2->lpVtbl->Release(pkg2);
        IStream_Release(mem);
    }
    if (pkg) pkg->lpVtbl->Release(pkg);
}

/* =========================================================================
 * Subtest 4 (P1-3): windows_storage CreateStreamedFileAsync / ReplaceWithStreamedFileAsync SEH
 * ========================================================================= */
typedef struct WsHandler WsHandler;
typedef struct WsHandlerVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(WsHandler *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(WsHandler *);
    ULONG   (STDMETHODCALLTYPE *Release)(WsHandler *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(WsHandler *, IUnknown *);
} WsHandlerVtbl;
struct WsHandler {
    const WsHandlerVtbl *lpVtbl;
    LONG refs;
    int raise_on_qi;
    int allow_marshal;
};

static HRESULT STDMETHODCALLTYPE wsh_qi(WsHandler *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (s->raise_on_qi && IsEqualIID(r, &kIID_IMarshal)) raise_seh();
    if (IsEqualIID(r, &IID_IUnknown) || (s->allow_marshal && IsEqualIID(r, &kIID_IMarshal))) {
        InterlockedIncrement(&s->refs);
        *o = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE wsh_ar(WsHandler *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE wsh_rl(WsHandler *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE wsh_inv(WsHandler *s, IUnknown *r) { (void)s; (void)r; return S_OK; }

static const WsHandlerVtbl g_wsh_vtbl = { wsh_qi, wsh_ar, wsh_rl, wsh_inv };

typedef struct WsFakeFile WsFakeFile;
struct WsFakeFile {
    const void *const *lpVtbl;
    LONG refs;
    HSTRING_ path;
};
static HRESULT STDMETHODCALLTYPE wsf_qi(WsFakeFile *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IStorageItem)) {
        InterlockedIncrement(&s->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE wsf_ar(WsFakeFile *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE wsf_rl(WsFakeFile *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE wsf_stub(WsFakeFile *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE wsf_get_path(WsFakeFile *s, HSTRING_ *out)
{
    if (!out) return E_POINTER;
    /* Return a fresh HSTRING copy (caller deletes it) */
    const WCHAR *p = L"C:\\Windows\\Temp\\h23_long_target_path_exceeding_sso_capacity_0123456789abcdef.bin";
    return pWindowsCreateString(p, (UINT32)wcslen(p), out);
}
static const void *g_wsf_vtbl[14] = {
    (void *)wsf_qi, (void *)wsf_ar, (void *)wsf_rl,
    (void *)wsf_stub, (void *)wsf_stub, (void *)wsf_stub,
    (void *)wsf_stub, (void *)wsf_stub, (void *)wsf_stub,
    (void *)wsf_stub, (void *)wsf_stub, (void *)wsf_stub,
    (void *)wsf_get_path, (void *)wsf_stub
};

typedef struct SfStatics SfStatics;
struct SfStatics {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(SfStatics *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(SfStatics *);
        ULONG   (STDMETHODCALLTYPE *Release)(SfStatics *);
        void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
        void *GetFileFromPathAsync, *GetFileFromApplicationUriAsync;
        HRESULT (STDMETHODCALLTYPE *CreateStreamedFileAsync)(SfStatics *, HSTRING_, IUnknown *, IUnknown *, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *ReplaceWithStreamedFileAsync)(SfStatics *, IUnknown *, IUnknown *, IUnknown *, IUnknown **);
    } *lpVtbl;
};

struct ws_call_ctx {
    SfStatics *sf;
    HSTRING_ name;
    IUnknown *file;
    IUnknown *handler;
    int is_replace;
};
static void call_ws_streamed(void *p)
{
    struct ws_call_ctx *c = (struct ws_call_ctx *)p;
    IUnknown *op = NULL;
    if (!c->is_replace)
        c->sf->lpVtbl->CreateStreamedFileAsync(c->sf, c->name, c->handler, NULL, &op);
    else
        c->sf->lpVtbl->ReplaceWithStreamedFileAsync(c->sf, c->file, c->handler, NULL, &op);
    if (op) IUnknown_Release(op);
}

static void test_p1_3_windows_storage(void)
{
    if (!pRoGetActivationFactory || !pWindowsCreateString || !pWindowsDeleteString) {
        CHECK(0, "P1-3: missing WinRT exports");
        return;
    }
    HSTRING_ cls = NULL;
    const WCHAR *cname = L"Windows.Storage.StorageFile";
    HRESULT hr = pWindowsCreateString(cname, (UINT32)wcslen(cname), &cls);
    CHECK(hr == S_OK && cls, "P1-3: WindowsCreateString hr=0x%08lx", (unsigned long)hr);
    SfStatics *sf = NULL;
    hr = pRoGetActivationFactory(cls, &kIID_IStorageFileStatics, (void **)&sf);
    pWindowsDeleteString(cls);
    CHECK(hr == S_OK && sf, "P1-3: RoGetActivationFactory hr=0x%08lx", (unsigned long)hr);
    if (!sf) return;

    /* Long displayName (> 64 chars) to force heap allocation in std::u16string */
    const WCHAR *long_name = L"h23_streamed_display_name_exceeding_sso_buffer_0123456789abcdef_test.dat";
    HSTRING_ hname = NULL;
    hr = pWindowsCreateString(long_name, (UINT32)wcslen(long_name), &hname);
    CHECK(hr == S_OK && hname, "P1-3: create hname");

    WsHandler h = { &g_wsh_vtbl, 1, 1, 0 };
    struct ws_call_ctx cc = { sf, hname, NULL, (IUnknown *)&h, 0 };
    CHECK(run_expect_unwind(call_ws_streamed, &cc) == 1, "P1-3a: CreateStreamedFileAsync SEH not caught");
    CHECK(h.refs == 1, "P1-3a: handler refs=%ld expected 1", (long)h.refs);

    WsFakeFile ff = { g_wsf_vtbl, 1, NULL };
    struct ws_call_ctx rc = { sf, NULL, (IUnknown *)&ff, (IUnknown *)&h, 1 };
    CHECK(run_expect_unwind(call_ws_streamed, &rc) == 1, "P1-3b: ReplaceWithStreamedFileAsync SEH not caught");
    CHECK(h.refs == 1 && ff.refs == 1, "P1-3b: refs h=%ld ff=%ld expected 1,1", (long)h.refs, (long)ff.refs);

    /* Normal STA path with IMarshal succeeds */
    h.raise_on_qi = 0;
    h.allow_marshal = 1;
    IUnknown *op = NULL;
    hr = sf->lpVtbl->CreateStreamedFileAsync(sf, hname, (IUnknown *)&h, NULL, &op);
    CHECK(hr == S_OK && op != NULL, "P1-3c: normal CreateStreamedFileAsync hr=0x%08lx", (unsigned long)hr);
    if (op) IUnknown_Release(op);
    CHECK(h.refs == 1, "P1-3c: handler refs=%ld expected 1", (long)h.refs);

    pWindowsDeleteString(hname);
    sf->lpVtbl->Release(sf);
}

/* =========================================================================
 * Subtest 5 (P1-4): d2d1_internal.h dropped_faces SEH unwind releases remaining faces
 * ========================================================================= */
typedef struct FakeFace FakeFace;
struct FakeFace {
    const void *const *lpVtbl;
    LONG refs;
    LONG release_calls;
    int raise_on_release;
};

static HRESULT STDMETHODCALLTYPE ff_qi(FakeFace *s, REFIID r, void **o)
{
    (void)r;
    InterlockedIncrement(&s->refs);
    *o = s;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE ff_ar(FakeFace *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE ff_rl(FakeFace *s)
{
    InterlockedIncrement(&s->release_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->raise_on_release) {
        s->raise_on_release = 0;
        raise_seh();
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE ff_stub(FakeFace *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ff_get_outline(
    FakeFace *s, FLOAT emSize, const UINT16 *glyphIndices, const FLOAT *glyphAdvances,
    const DWRITE_GLYPH_OFFSET *glyphOffsets, UINT32 glyphCount, BOOL isSideways, BOOL isRightToLeft,
    IDWriteGeometrySink *sink)
{
    (void)s; (void)emSize; (void)glyphIndices; (void)glyphAdvances; (void)glyphOffsets;
    (void)glyphCount; (void)isSideways; (void)isRightToLeft;
    if (!sink) return E_INVALIDARG;
    /* 480x480 square: 4x4=16 fit in 2048x2048 atlas, 17th triggers atlas_reset() under FLock */
    D2D1_POINT_2F p0 = { 0.f, 0.f }, p1 = { 480.f, 0.f }, p2 = { 480.f, 480.f }, p3 = { 0.f, 480.f };
    ID2D1SimplifiedGeometrySink_BeginFigure((ID2D1SimplifiedGeometrySink *)sink, p0, D2D1_FIGURE_BEGIN_FILLED);
    D2D1_POINT_2F lines[3] = { p1, p2, p3 };
    ID2D1SimplifiedGeometrySink_AddLines((ID2D1SimplifiedGeometrySink *)sink, lines, 3);
    ID2D1SimplifiedGeometrySink_EndFigure((ID2D1SimplifiedGeometrySink *)sink, D2D1_FIGURE_END_CLOSED);
    return S_OK;
}
/* IDWriteFontFace vtable: 0..2 IUnknown, 3..13 other methods, 14 GetGlyphRunOutline */
static const void *g_ff_vtbl[18] = {
    (void *)ff_qi, (void *)ff_ar, (void *)ff_rl,
    (void *)ff_stub, (void *)ff_stub, (void *)ff_stub, (void *)ff_stub, (void *)ff_stub,
    (void *)ff_stub, (void *)ff_stub, (void *)ff_stub, (void *)ff_stub,
    (void *)ff_stub, (void *)ff_stub,
    (void *)ff_get_outline, (void *)ff_stub, (void *)ff_stub, (void *)ff_stub
};

struct glyph_ctx {
    ID2D1DeviceContext *dc;
    ID2D1SolidColorBrush *br;
    FakeFace *face;
    UINT16 glyphs[18];
    FLOAT adv[18];
    UINT32 count;
};

static void call_draw_glyphs(void *p)
{
    struct glyph_ctx *c = (struct glyph_ctx *)p;
    DWRITE_GLYPH_RUN run;
    memset(&run, 0, sizeof run);
    run.fontFace = (IDWriteFontFace *)c->face;
    run.fontEmSize = 16.f;
    run.glyphCount = c->count;
    run.glyphIndices = c->glyphs;
    run.glyphAdvances = c->adv;
    D2D1_POINT_2F orig = { 10.f, 10.f };
    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)c->dc, orig, &run, (ID2D1Brush *)c->br, DWRITE_MEASURING_MODE_NATURAL);
}

static void test_p1_4_d2d1_dropped_faces(void)
{
    HMODULE md3d = LoadLibraryA("d3d11.dll");
    HMODULE md2d = LoadLibraryA("d2d1.dll");
    typedef HRESULT (WINAPI *pD3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                                 const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                 ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    typedef HRESULT (WINAPI *pD2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    pD3D11CreateDevice fn_d3d = md3d ? (pD3D11CreateDevice)(void *)GetProcAddress(md3d, "D3D11CreateDevice") : NULL;
    pD2D1CreateFactory fn_d2d = md2d ? (pD2D1CreateFactory)(void *)GetProcAddress(md2d, "D2D1CreateFactory") : NULL;
    CHECK(fn_d3d && fn_d2d, "P1-4: resolve D3D11/D2D1 exports");
    if (!fn_d3d || !fn_d2d) return;

    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3dctx = NULL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    HRESULT hr = fn_d3d(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                        &fl, 1, D3D11_SDK_VERSION, &d3d, NULL, &d3dctx);
    if (FAILED(hr) || !d3d) {
        printf("P1-4: D3D11 unavailable (hr=0x%08lx), skipping GPU part\n", (unsigned long)hr);
        return;
    }

    IDXGIDevice *dxgi = NULL;
    hr = IUnknown_QueryInterface((IUnknown *)d3d, &IID_IDXGIDevice, (void **)&dxgi);
    ID2D1Factory1 *fac = NULL;
    if (SUCCEEDED(hr))
        hr = fn_d2d(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    ID2D1Device *dev = NULL;
    if (SUCCEEDED(hr) && fac)
        hr = ID2D1Factory1_CreateDevice(fac, dxgi, &dev);
    ID2D1DeviceContext *dc = NULL;
    if (SUCCEEDED(hr) && dev)
        hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);

    D2D1_BITMAP_PROPERTIES1 bp;
    memset(&bp, 0, sizeof bp);
    bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    bp.dpiX = 96.f; bp.dpiY = 96.f;
    bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
    D2D1_SIZE_U sz = { 64, 64 };
    ID2D1Bitmap1 *tgt = NULL;
    if (SUCCEEDED(hr) && dc)
        hr = dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &tgt);
    ID2D1SolidColorBrush *br = NULL;
    D2D1_COLOR_F col = { 1.f, 1.f, 1.f, 1.f };
    ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;
    if (SUCCEEDED(hr) && dc)
        hr = ID2D1RenderTarget_CreateSolidColorBrush(rt, &col, NULL, &br);

    CHECK(SUCCEEDED(hr) && dc && tgt && br, "P1-4: D2D1 MT setup hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && dc && tgt && br) {
        dc->lpVtbl->SetTarget(dc, (void *)tgt);
        ID2D1RenderTarget_BeginDraw(rt);

        FakeFace f1 = { g_ff_vtbl, 1, 0, 0 };
        FakeFace f2 = { g_ff_vtbl, 1, 0, 0 };
        struct glyph_ctx gc;
        memset(&gc, 0, sizeof gc);
        gc.dc = dc; gc.br = br;
        for (int i = 0; i < 18; i++) { gc.glyphs[i] = (UINT16)(i + 1); gc.adv[i] = 0.f; }

        /* Cache both f1 and f2 into dev->faces */
        gc.face = &f1; gc.count = 1;
        call_draw_glyphs(&gc);
        gc.face = &f2; gc.count = 1;
        call_draw_glyphs(&gc);
        CHECK(f1.refs == 2 && f2.refs == 2, "P1-4: faces cached refs f1=%ld f2=%ld (expected 2,2)",
              (long)f1.refs, (long)f2.refs);

        /* Overflow the 2048x2048 atlas with 17 distinct 480x480 glyphs -> atlas_reset() under FLock ->
         * FUnlock drains dropped_faces [f1, f2]; f1->Release raises SEH, f2->Release MUST still run! */
        f1.raise_on_release = 1;
        gc.face = &f2; gc.count = 17;
        CHECK(run_expect_unwind(call_draw_glyphs, &gc) == 1, "P1-4: f1->Release SEH not caught");
        CHECK(f1.release_calls == 1 && f1.refs == 1, "P1-4: f1 release_calls=%ld refs=%ld",
              (long)f1.release_calls, (long)f1.refs);
        CHECK(f2.release_calls == 1 && f2.refs == 1, "P1-4: f2 was dropped on SEH unwind! release_calls=%ld refs=%ld",
              (long)f2.release_calls, (long)f2.refs);

        ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        dc->lpVtbl->SetTarget(dc, NULL);
    }

    if (br) IUnknown_Release((IUnknown *)br);
    if (tgt) IUnknown_Release((IUnknown *)tgt);
    if (dc) IUnknown_Release((IUnknown *)dc);
    if (dev) IUnknown_Release((IUnknown *)dev);
    if (fac) IUnknown_Release((IUnknown *)fac);
    if (dxgi) IUnknown_Release((IUnknown *)dxgi);
    if (d3dctx) IUnknown_Release((IUnknown *)d3dctx);
    if (d3d) IUnknown_Release((IUnknown *)d3d);
}

/* =========================================================================
 * Subtest 6 (P2-2): msxml xml_valid_trailing_misc partial "<", "<!", "<!-" at chunk boundary
 * ========================================================================= */
static int dom_load_bytes(IDispatch *doc, const char *bytes, size_t len, LONG *out_err)
{
    if (out_err) *out_err = 0;
    IStream *stm = NULL;
    if (pCreateStreamOnHGlobal(NULL, TRUE, &stm) != S_OK || !stm) return -1;
    ULONG wr = 0;
    IStream_Write(stm, bytes, (ULONG)len, &wr);
    LARGE_INTEGER z = { { 0, 0 } };
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);

    LPOLESTR nm = (LPOLESTR)L"load";
    DISPID did = DISPID_UNKNOWN;
    if (IDispatch_GetIDsOfNames(doc, &IID_NULL, &nm, 1, LOCALE_USER_DEFAULT, &did) != S_OK) {
        IStream_Release(stm);
        return -1;
    }
    VARIANT arg, res;
    VariantInit(&arg);
    VariantInit(&res);
    arg.vt = VT_UNKNOWN;
    arg.punkVal = (IUnknown *)stm;
    DISPPARAMS dp = { &arg, NULL, 1, 0 };
    HRESULT hr = IDispatch_Invoke(doc, did, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    int ok = (hr == S_OK && res.vt == VT_BOOL && res.boolVal == VARIANT_TRUE) ? 1 : 0;
    VariantClear(&res);
    IStream_Release(stm);

    if (out_err && !ok) {
        LPOLESTR pe_nm = (LPOLESTR)L"parseError";
        DISPID pe_id = DISPID_UNKNOWN;
        if (IDispatch_GetIDsOfNames(doc, &IID_NULL, &pe_nm, 1, LOCALE_USER_DEFAULT, &pe_id) == S_OK) {
            DISPPARAMS empty = { NULL, NULL, 0, 0 };
            VARIANT pe;
            VariantInit(&pe);
            if (IDispatch_Invoke(doc, pe_id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &empty, &pe, NULL, NULL) == S_OK &&
                pe.vt == VT_DISPATCH && pe.pdispVal) {
                LPOLESTR ec_nm = (LPOLESTR)L"errorCode";
                DISPID ec_id = DISPID_UNKNOWN;
                if (IDispatch_GetIDsOfNames(pe.pdispVal, &IID_NULL, &ec_nm, 1, LOCALE_USER_DEFAULT, &ec_id) == S_OK) {
                    VARIANT ec;
                    VariantInit(&ec);
                    if (IDispatch_Invoke(pe.pdispVal, ec_id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &empty, &ec, NULL, NULL) == S_OK &&
                        ec.vt == VT_I4) {
                        *out_err = ec.lVal;
                    }
                    VariantClear(&ec);
                }
            }
            VariantClear(&pe);
        }
    }
    return ok;
}

static void test_p2_2_msxml_chunked_trailing_misc(void)
{
    IDispatch *doc = NULL;
    HRESULT hr = pCoCreateInstance(&kCLSID_DOMDoc60, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "P2-2: CoCreateInstance(DOMDocument60) hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    /* ISO-8859-1 forces libxml2 transcoded chunked input (force_utf8=false -> complete_tail=false).
     * Sweep root padding across libxml2's 4000-byte transcoder chunk boundary so "<", "<!", "<!-"
     * each land exactly at ctx->input->end when guard_end runs on </r>. */
    char *buf = (char *)malloc(8192);
    CHECK(buf != NULL, "P2-2: malloc");
    if (!buf) { IDispatch_Release(doc); return; }

    static const char kHdr[] = "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r xmlns:x=\"http://a b\">";
    static const char kCloseComment[] = "</r><!-- ok -->";
    static const char kClosePi[]      = "</r><?pi ok?>";
    static const char kCloseBadElem[] = "</r><extra/>";
    static const char kCloseBadTok[]  = "</r><!bad>";

    int comment_fails = 0, pi_fails = 0;
    for (int pad = 3900; pad <= 4060; pad++) {
        size_t pos = 0;
        memcpy(buf + pos, kHdr, sizeof(kHdr) - 1); pos += sizeof(kHdr) - 1;
        memset(buf + pos, 'a', (size_t)pad); pos += (size_t)pad;
        memcpy(buf + pos, kCloseComment, sizeof(kCloseComment) - 1);
        LONG ec = 0;
        if (dom_load_bytes(doc, buf, pos + sizeof(kCloseComment) - 1, &ec) != 1) {
            if (comment_fails == 0)
                fprintf(stderr, "P2-2 comment fail at pad=%d ec=0x%08lx\n", pad, (unsigned long)ec);
            comment_fails++;
        }

        memcpy(buf + pos, kClosePi, sizeof(kClosePi) - 1);
        ec = 0;
        if (dom_load_bytes(doc, buf, pos + sizeof(kClosePi) - 1, &ec) != 1) {
            if (pi_fails == 0)
                fprintf(stderr, "P2-2 pi fail at pad=%d ec=0x%08lx\n", pad, (unsigned long)ec);
            pi_fails++;
        }
    }
    CHECK(comment_fails == 0, "P2-2: valid chunked trailing comment failed %d times", comment_fails);
    CHECK(pi_fails == 0, "P2-2: valid chunked trailing PI failed %d times", pi_fails);

    /* Invalid trailing tokens must still fail with exact MSXML error codes */
    {
        size_t pos = 0;
        memcpy(buf + pos, kHdr, sizeof(kHdr) - 1); pos += sizeof(kHdr) - 1;
        memset(buf + pos, 'a', 3930); pos += 3930;
        memcpy(buf + pos, kCloseBadElem, sizeof(kCloseBadElem) - 1);
        LONG ec = 0;
        CHECK(dom_load_bytes(doc, buf, pos + sizeof(kCloseBadElem) - 1, &ec) == 0 && ec == (LONG)0xC00CE555,
              "P2-2: trailing element expected 0xC00CE555 got 0x%08lx", (unsigned long)ec);

        memcpy(buf + pos, kCloseBadTok, sizeof(kCloseBadTok) - 1);
        ec = 0;
        CHECK(dom_load_bytes(doc, buf, pos + sizeof(kCloseBadTok) - 1, &ec) == 0 && ec == (LONG)0xC00CE556,
              "P2-2: trailing <!bad> expected 0xC00CE556 got 0x%08lx", (unsigned long)ec);
    }

    free(buf);
    IDispatch_Release(doc);
}

int main(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE cb = LoadLibraryA("combase.dll");
    pCoInitializeEx = (HRESULT (WINAPI *)(LPVOID, DWORD))(void *)GetProcAddress(ole, "CoInitializeEx");
    pCoUninitialize = (void (WINAPI *)(void))(void *)GetProcAddress(ole, "CoUninitialize");
    pCoCreateInstance = (HRESULT (WINAPI *)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *))(void *)GetProcAddress(ole, "CoCreateInstance");
    pCreateStreamOnHGlobal = (HRESULT (WINAPI *)(HGLOBAL, BOOL, LPSTREAM *))(void *)GetProcAddress(ole, "CreateStreamOnHGlobal");
    pRoGetActivationFactory = cb ? (HRESULT (WINAPI *)(HSTRING_, const GUID *, void **))(void *)GetProcAddress(cb, "RoGetActivationFactory") : NULL;
    pWindowsCreateString = cb ? (HRESULT (WINAPI *)(LPCWSTR, UINT32, HSTRING_ *))(void *)GetProcAddress(cb, "WindowsCreateString") : NULL;
    pWindowsDeleteString = cb ? (HRESULT (WINAPI *)(HSTRING_))(void *)GetProcAddress(cb, "WindowsDeleteString") : NULL;

    PVOID veh = AddVectoredExceptionHandler(1, h23_veh);
    pCoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    OpcFac *fac = NULL;
    HRESULT hr = pCoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(OpcFactory) hr=0x%08lx", (unsigned long)hr);
    if (fac) {
        test_p0_2_opc_replace_sig(fac);
        test_p0_3_ensure_loaded_terminate(fac);
        test_p1_2_populate_seh_unwind(fac);
        fac->lpVtbl->Release(fac);
    }

    test_p1_3_windows_storage();
    test_p1_4_d2d1_dropped_faces();
    test_p2_2_msxml_chunked_trailing_misc();

    pCoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        printf("TEST_H23_REC_A_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H23_REC_A_1440 OK (%d checks)\n", g_checks);
    return 0;
}
