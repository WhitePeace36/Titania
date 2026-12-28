/*
 * Pass-1 Wave F30 Win11 10.0.26100 parity regression tests (#115-#117):
 *   #115a (opcservices.cpp): IOpcDigitalSignatureManager::ReplaceSignatureXml returns
 *         OPC_E_DS_UNSIGNED_PACKAGE (0x80510055) on unsigned packages before part lookup,
 *         OPC_E_NO_SUCH_PART (0x80510018) for missing parts on signed packages, and S_OK on valid replacement.
 *   #115b (opcservices.cpp): IOpcFactory::ReadPackageFromStream defers ZIP/EOCD/part parsing on
 *         OPC_READ_DEFAULT (0) until first package access (retaining IStream ref + guarding re-entrancy),
 *         while validating eagerly on OPC_VALIDATE_ON_LOAD (1).
 *   #116  (winrt_classes_ext.cpp): Windows.Globalization.Calendar::SetToMin sets Gregorian 0001-01-01T00:00:00Z
 *         (-504911232000000000 100ns ticks from 1601-01-01Z), preserved by Clone(), and SetDateTime/SetToNow work.
 *   #117a (windows_storage.cpp): StorageFile::CreateStreamedFileAsync / ReplaceWithStreamedFileAsync return S_OK +
 *         faulted IAsyncOperation(RPC_E_WRONG_THREAD) on classic STA when delegate lacks IMarshal, while succeeding
 *         on STA with IMarshal and on MTA without IMarshal.
 *   #117b (windows_storage.cpp): StorageFile::GetFileFromApplicationUriAsync(ms-appdata://...) returns S_OK +
 *         faulted IAsyncOperation(E_INVALIDARG) in unpackaged processes, while ms-appx:/// still resolves.
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef void *HSTRING_;

static const GUID kCLSID_OpcFactory         = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID kIID_IOpcFactory          = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };
static const GUID kIID_ICalendar            = { 0xCA30221D, 0x86D9, 0x40FB, { 0xA2,0x6B,0xD4,0x4E,0xB7,0xCF,0x08,0xEA } };
static const GUID kIID_IUriFactory          = { 0x44A9796F, 0x723E, 0x4FDF, { 0xA2,0x18,0x03,0x3E,0x75,0xB0,0xC0,0x84 } };
static const GUID kIID_IStorageFileStatics  = { 0x5984C710, 0xDAF2, 0x43C8, { 0x8B,0xB4,0xA4,0xD3,0xEA,0xCF,0xD0,0x3F } };
static const GUID kIID_IBufferFactory       = { 0x71AF914D, 0xC10F, 0x484B, { 0xBC,0x50,0x14,0xBC,0x62,0x3B,0x3A,0x27 } };
static const GUID kIID_IBufferByteAccess    = { 0x905A0FEF, 0xBC53, 0x11DF, { 0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA } };
static const GUID kIID_IOutputStream        = { 0x905A0FE6, 0xBC53, 0x11DF, { 0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA } };
static const GUID kIID_IClosable            = { 0x30D5A829, 0x7FA4, 0x4026, { 0x83,0xBB,0xD7,0x5B,0xAE,0x4E,0xA9,0x9E } };
static const GUID kIID_IAsyncInfo           = { 0x00000036, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IAgileObject         = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0,0xFF,0xEE,0x64,0xCA,0x8F,0x5B,0x90 } };
static const GUID kIID_IMarshal             = { 0x00000003, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IStreamedHandler     = { 0xFEF6A824, 0x2FE1, 0x4D07, { 0xA3,0x5B,0xB7,0x7C,0x50,0xB5,0xF4,0xCC } };
static const GUID kIID_IInputStream         = { 0x905A0FE2, 0xBC53, 0x11DF, { 0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA } };

static HRESULT (WINAPI *pOleInitialize)(LPVOID);
static void    (WINAPI *pOleUninitialize)(void);
static HRESULT (WINAPI *pCoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *pCoUninitialize)(void);
static HRESULT (WINAPI *pCoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
static HRESULT (WINAPI *pCreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM *);
static void    (WINAPI *pCoTaskMemFree)(LPVOID);

static HRESULT (WINAPI *pRoActivateInstance)(HSTRING_, void **);
static HRESULT (WINAPI *pRoGetActivationFactory)(HSTRING_, const GUID *, void **);
static HRESULT (WINAPI *pWindowsCreateString)(LPCWSTR, UINT32, HSTRING_ *);
static HRESULT (WINAPI *pWindowsDeleteString)(HSTRING_);

/* ---- Minimal OPC COM vtables ---- */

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

/* Custom IStream that tracks Read count and optionally triggers re-entrant GetPartSet */
typedef struct CountingStream CountingStream;
struct CountingStream {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    const uint8_t *data;
    ULONG len;
    ULONG pos;
    int read_calls;
    OpcPkg *reenter_pkg;
    HRESULT reenter_hr;
};

static HRESULT STDMETHODCALLTYPE cs_qi(IStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&((CountingStream *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cs_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((CountingStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE cs_rl(IStream *s)
{
    CountingStream *c = (CountingStream *)s;
    return (ULONG)InterlockedDecrement(&c->refs);
}
static HRESULT STDMETHODCALLTYPE cs_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    CountingStream *c = (CountingStream *)s;
    c->read_calls++;
    if (c->reenter_pkg && c->read_calls == 1) {
        OpcPartSet *ps = NULL;
        c->reenter_hr = c->reenter_pkg->lpVtbl->GetPartSet(c->reenter_pkg, &ps);
        if (ps) ps->lpVtbl->Release(ps);
    }
    ULONG rem = (c->pos < c->len) ? (c->len - c->pos) : 0;
    ULONG take = cb < rem ? cb : rem;
    if (take) { memcpy(pv, c->data + c->pos, take); c->pos += take; }
    if (pcbRead) *pcbRead = take;
    return take < cb ? S_FALSE : S_OK;
}
static HRESULT STDMETHODCALLTYPE cs_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbW)
{ (void)s; (void)pv; (void)cb; (void)pcbW; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cs_seek(IStream *s, LARGE_INTEGER mv, DWORD orig, ULARGE_INTEGER *np)
{
    CountingStream *c = (CountingStream *)s;
    int64_t base = (orig == 0) ? 0 : (orig == 1) ? (int64_t)c->pos : (int64_t)c->len;
    int64_t dst = base + mv.QuadPart;
    if (dst < 0) return STG_E_INVALIDFUNCTION;
    c->pos = (ULONG)dst;
    if (np) np->QuadPart = c->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cs_copyto(IStream *s, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)d; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cs_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE cs_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cs_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD f) { (void)s; (void)a; (void)b; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cs_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD f) { (void)s; (void)a; (void)b; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cs_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cs_clone(IStream *s, IStream **pp) { (void)s; (void)pp; return E_NOTIMPL; }

static const IStreamVtbl g_cs_vtbl = {
    cs_qi, cs_ar, cs_rl, cs_read, cs_write, cs_seek, cs_setsize,
    cs_copyto, cs_commit, cs_revert, cs_lock, cs_unlock, cs_stat, cs_clone
};

static void test_115_opcservices(void)
{
    OpcFac *fac = NULL;
    HRESULT hr = pCoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "#115: CoCreateInstance(OpcFactory) hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    /* #115a: ReplaceSignatureXml on unsigned package -> OPC_E_DS_UNSIGNED_PACKAGE (0x80510055) */
    {
        OpcPkg *pkg = NULL;
        OpcDSM *dsm = NULL;
        IUnknown *suri = NULL;
        CHECK(fac->lpVtbl->CreatePackage(fac, &pkg) == S_OK && pkg, "#115a: CreatePackage");
        CHECK(fac->lpVtbl->CreateDigitalSignatureManager(fac, pkg, &dsm) == S_OK && dsm, "#115a: CreateDSM");
        CHECK(fac->lpVtbl->CreatePartUri(fac, L"/package/services/digital-signature/xml-signature/s1.xml", &suri) == S_OK && suri,
              "#115a: CreatePartUri");
        if (dsm && suri) {
            const char *xml = "<Signature Id=\"idMut\"><SignatureValue>AQ==</SignatureValue></Signature>";
            OpcSig *sig = (OpcSig *)(uintptr_t)0x1;
            hr = dsm->lpVtbl->ReplaceSignatureXml(dsm, suri, (const uint8_t *)xml, (uint32_t)strlen(xml), &sig);
            CHECK(hr == (HRESULT)0x80510055u && sig == NULL,
                  "#115a: ReplaceSignatureXml(unsigned) hr=0x%08lx (want 0x80510055 OPC_E_DS_UNSIGNED_PACKAGE)", (unsigned long)hr);

            /* Now sign the package so it has a signature origin */
            OpcSigOpts *opts = NULL;
            CHECK(dsm->lpVtbl->CreateSigningOptions(dsm, &opts) == S_OK && opts, "#115a: CreateSigningOptions");
            if (opts) {
                opts->lpVtbl->SetSignatureMethod(opts, L"http://www.w3.org/2000/09/xmldsig#rsa-sha256");
                opts->lpVtbl->SetDefaultDigestMethod(opts, L"http://www.w3.org/2001/04/xmlenc#sha256");
                opts->lpVtbl->SetSignatureId(opts, L"idOrig");
                DWORD dummy_cert[10] = { 1 };
                OpcSig *signed_sig = NULL;
                CHECK(dsm->lpVtbl->Sign(dsm, dummy_cert, opts, &signed_sig) == S_OK && signed_sig, "#115a: Sign");
                opts->lpVtbl->Release(opts);
                if (signed_sig) {
                    /* Signed package, missing target signature part -> OPC_E_NO_SUCH_PART (0x80510018) */
                    OpcSig *miss = NULL;
                    hr = dsm->lpVtbl->ReplaceSignatureXml(dsm, suri, (const uint8_t *)xml, (uint32_t)strlen(xml), &miss);
                    CHECK(hr == (HRESULT)0x80510018u && miss == NULL,
                          "#115a: ReplaceSignatureXml(signed, missing part) hr=0x%08lx (want 0x80510018)", (unsigned long)hr);

                    /* Signed package, existing signature part -> S_OK */
                    IUnknown *real_uri = NULL;
                    CHECK(signed_sig->lpVtbl->GetSignaturePartName(signed_sig, &real_uri) == S_OK && real_uri,
                          "#115a: GetSignaturePartName");
                    if (real_uri) {
                        OpcSig *rep = NULL;
                        hr = dsm->lpVtbl->ReplaceSignatureXml(dsm, real_uri, (const uint8_t *)xml, (uint32_t)strlen(xml), &rep);
                        CHECK(hr == S_OK && rep != NULL, "#115a: ReplaceSignatureXml(existing) hr=0x%08lx", (unsigned long)hr);
                        if (rep) {
                            LPWSTR sid = NULL;
                            CHECK(rep->lpVtbl->GetSignatureId(rep, &sid) == S_OK && sid && wcscmp(sid, L"idMut") == 0,
                                  "#115a: replaced GetSignatureId=%ls", sid ? sid : L"(null)");
                            if (sid) pCoTaskMemFree(sid);
                            rep->lpVtbl->Release(rep);
                        }
                        IUnknown_Release(real_uri);
                    }
                    signed_sig->lpVtbl->Release(signed_sig);
                }
            }
        }
        if (suri) IUnknown_Release(suri);
        if (dsm) dsm->lpVtbl->Release(dsm);
        if (pkg) pkg->lpVtbl->Release(pkg);
    }

    /* #115b: ReadPackageFromStream lazy OPC_READ_DEFAULT (0) vs eager OPC_VALIDATE_ON_LOAD (1) */
    {
        static const uint8_t one_byte[1] = { 0x50 };
        CountingStream cs = { &g_cs_vtbl, 1, one_byte, 1, 0, 0, NULL, S_OK };
        OpcPkg *pkg = NULL;
        hr = fac->lpVtbl->ReadPackageFromStream(fac, (IStream *)&cs, 0 /* OPC_READ_DEFAULT */, &pkg);
        CHECK(hr == S_OK && pkg != NULL && cs.read_calls == 0 && cs.refs == 2,
              "#115b: lazy ReadPackageFromStream(1-byte, flags=0) hr=0x%08lx reads=%d refs=%ld",
              (unsigned long)hr, cs.read_calls, (long)cs.refs);
        if (pkg) {
            OpcPartSet *ps = NULL;
            hr = pkg->lpVtbl->GetPartSet(pkg, &ps);
            CHECK(hr == (HRESULT)0x80511005u && ps == NULL && cs.read_calls > 0 && cs.refs == 1,
                  "#115b: lazy GetPartSet(1-byte) hr=0x%08lx reads=%d refs=%ld",
                  (unsigned long)hr, cs.read_calls, (long)cs.refs);
            int prev_reads = cs.read_calls;
            IUnknown *rs = NULL;
            hr = pkg->lpVtbl->GetRelationshipSet(pkg, &rs);
            CHECK(hr == (HRESULT)0x80511005u && rs == NULL && cs.read_calls == prev_reads,
                  "#115b: cached lazy error on GetRelationshipSet hr=0x%08lx reads=%d", (unsigned long)hr, cs.read_calls);
            pkg->lpVtbl->Release(pkg);
        }

        /* Eager OPC_VALIDATE_ON_LOAD (1) fails immediately on 1-byte stream */
        cs.pos = 0; cs.read_calls = 0;
        pkg = NULL;
        hr = fac->lpVtbl->ReadPackageFromStream(fac, (IStream *)&cs, 1 /* OPC_VALIDATE_ON_LOAD */, &pkg);
        CHECK(hr == (HRESULT)0x80511005u && pkg == NULL && cs.read_calls > 0 && cs.refs == 1,
              "#115b: eager ReadPackageFromStream(1-byte, flags=1) hr=0x%08lx reads=%d refs=%ld",
              (unsigned long)hr, cs.read_calls, (long)cs.refs);

        /* Re-entrant GetPartSet inside guest IStream::Read must fail cleanly (no self-deadlock) */
        cs.pos = 0; cs.read_calls = 0; cs.reenter_hr = S_OK;
        pkg = NULL;
        hr = fac->lpVtbl->ReadPackageFromStream(fac, (IStream *)&cs, 0, &pkg);
        CHECK(hr == S_OK && pkg != NULL, "#115b: reentrant setup hr=0x%08lx", (unsigned long)hr);
        if (pkg) {
            cs.reenter_pkg = pkg;
            OpcPartSet *ps = NULL;
            hr = pkg->lpVtbl->GetPartSet(pkg, &ps);
            CHECK(hr == (HRESULT)0x80511005u && FAILED(cs.reenter_hr) && ps == NULL,
                  "#115b: reentrant GetPartSet hr=0x%08lx inner=0x%08lx",
                  (unsigned long)hr, (unsigned long)cs.reenter_hr);
            cs.reenter_pkg = NULL;
            pkg->lpVtbl->Release(pkg);
        }

        /* Valid package round-trip: release caller's IStream ref BEFORE lazy GetPartSet */
        OpcPkg *src_pkg = NULL;
        IUnknown *pu = NULL;
        IStream *zip_stm = NULL;
        if (fac->lpVtbl->CreatePackage(fac, &src_pkg) == S_OK && src_pkg &&
            fac->lpVtbl->CreatePartUri(fac, L"/hello.txt", &pu) == S_OK && pu &&
            pCreateStreamOnHGlobal(NULL, TRUE, &zip_stm) == S_OK && zip_stm) {
            OpcPartSet *sps = NULL;
            if (src_pkg->lpVtbl->GetPartSet(src_pkg, &sps) == S_OK && sps) {
                OpcPart *pt = NULL;
                if (sps->lpVtbl->CreatePart(sps, pu, L"text/plain", 0, &pt) == S_OK && pt) {
                    IStream *cst = NULL;
                    if (pt->lpVtbl->GetContentStream(pt, &cst) == S_OK && cst) {
                        IStream_Write(cst, "LAZY_OPC_OK", 11, NULL);
                        IStream_Release(cst);
                    }
                    pt->lpVtbl->Release(pt);
                }
                sps->lpVtbl->Release(sps);
            }
            CHECK(fac->lpVtbl->WritePackageToStream(fac, src_pkg, 1, zip_stm) == S_OK, "#115b: WritePackageToStream");
            LARGE_INTEGER z = { 0 };
            IStream_Seek(zip_stm, z, STREAM_SEEK_SET, NULL);

            OpcPkg *lazy_pkg = NULL;
            hr = fac->lpVtbl->ReadPackageFromStream(fac, zip_stm, 0, &lazy_pkg);
            CHECK(hr == S_OK && lazy_pkg != NULL, "#115b: ReadPackageFromStream(valid, flags=0) hr=0x%08lx", (unsigned long)hr);
            /* Drop caller's reference to zip_stm before accessing lazy_pkg */
            IStream_Release(zip_stm);
            zip_stm = NULL;
            if (lazy_pkg) {
                OpcPartSet *lps = NULL;
                hr = lazy_pkg->lpVtbl->GetPartSet(lazy_pkg, &lps);
                CHECK(hr == S_OK && lps != NULL, "#115b: lazy GetPartSet after caller released stream hr=0x%08lx", (unsigned long)hr);
                if (lps) {
                    OpcPart *lpt = NULL;
                    hr = lps->lpVtbl->GetPart(lps, pu, &lpt);
                    CHECK(hr == S_OK && lpt != NULL, "#115b: lazy GetPart hr=0x%08lx", (unsigned long)hr);
                    if (lpt) {
                        IStream *lst = NULL;
                        char buf[32] = { 0 };
                        ULONG rd = 0;
                        if (lpt->lpVtbl->GetContentStream(lpt, &lst) == S_OK && lst) {
                            IStream_Read(lst, buf, sizeof(buf) - 1, &rd);
                            IStream_Release(lst);
                        }
                        CHECK(rd == 11 && strcmp(buf, "LAZY_OPC_OK") == 0, "#115b: lazy part payload rd=%lu '%s'", (unsigned long)rd, buf);
                        lpt->lpVtbl->Release(lpt);
                    }
                    lps->lpVtbl->Release(lps);
                }
                lazy_pkg->lpVtbl->Release(lazy_pkg);
            }
        }
        if (zip_stm) IStream_Release(zip_stm);
        if (pu) IUnknown_Release(pu);
        if (src_pkg) src_pkg->lpVtbl->Release(src_pkg);
    }

    fac->lpVtbl->Release(fac);
}

static void test_116_calendar(void)
{
    HSTRING_ hs = NULL;
    void *insp = NULL;
    const WCHAR *cname = L"Windows.Globalization.Calendar";
    CHECK(pWindowsCreateString(cname, (UINT32)wcslen(cname), &hs) == S_OK, "#116: WindowsCreateString");
    HRESULT hr = pRoActivateInstance(hs, &insp);
    pWindowsDeleteString(hs);
    CHECK(hr == S_OK && insp != NULL, "#116: RoActivateInstance(Calendar) hr=0x%08lx", (unsigned long)hr);
    if (!insp) return;

    void *cal = NULL;
    hr = IUnknown_QueryInterface((IUnknown *)insp, &kIID_ICalendar, &cal);
    CHECK(hr == S_OK && cal != NULL, "#116: QI(ICalendar) hr=0x%08lx", (unsigned long)hr);
    if (cal) {
        void **vt = *(void ***)cal;
        typedef HRESULT (WINAPI *clone_t)(void *, void **);
        typedef HRESULT (WINAPI *setmin_t)(void *);
        typedef HRESULT (WINAPI *getdt_t)(void *, int64_t *);
        typedef HRESULT (WINAPI *setdt_t)(void *, int64_t);
        typedef HRESULT (WINAPI *setnow_t)(void *);

        int64_t dt_min = 0, dt_clone = 0, dt_fix = 0, dt_now = 0;
        CHECK(((setmin_t)vt[7])(cal) == S_OK, "#116: SetToMin");
        CHECK(((getdt_t)vt[16])(cal, &dt_min) == S_OK && dt_min == -504911232000000000LL,
              "#116: SetToMin GetDateTime=%lld (want -504911232000000000)", (long long)dt_min);

        void *cl = NULL;
        CHECK(((clone_t)vt[6])(cal, &cl) == S_OK && cl != NULL, "#116: Clone after SetToMin");
        if (cl) {
            void **clvt = *(void ***)cl;
            CHECK(((getdt_t)clvt[16])(cl, &dt_clone) == S_OK && dt_clone == -504911232000000000LL,
                  "#116: Clone preserved SetToMin=%lld", (long long)dt_clone);
            IUnknown_Release((IUnknown *)cl);
        }

        CHECK(((setdt_t)vt[17])(cal, 133500000000000000LL) == S_OK &&
              ((getdt_t)vt[16])(cal, &dt_fix) == S_OK && dt_fix == 133500000000000000LL,
              "#116: SetDateTime round-trip=%lld", (long long)dt_fix);

        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        int64_t sys_ft = ((int64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
        CHECK(((setnow_t)vt[18])(cal) == S_OK && ((getdt_t)vt[16])(cal, &dt_now) == S_OK &&
              dt_now >= sys_ft - 600000000LL && dt_now <= sys_ft + 600000000LL,
              "#116: SetToNow=%lld sys=%lld", (long long)dt_now, (long long)sys_ft);
        IUnknown_Release((IUnknown *)cal);
    }
    IUnknown_Release((IUnknown *)insp);
}

/* ---- #117: StorageFile streamed handler + STA/MTA + unpackaged ms-appdata ---- */

typedef struct F30Handler F30Handler;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(F30Handler *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(F30Handler *);
    ULONG   (STDMETHODCALLTYPE *Release)(F30Handler *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(F30Handler *, void *);
} F30HandlerVtbl;

struct F30Handler {
    const F30HandlerVtbl *lpVtbl;
    LONG refs;
    int expose_agile;
    int expose_marshal;
    int calls;
    const char *payload;
    void *buf_fac;
};

static HRESULT STDMETHODCALLTYPE f30h_qi(F30Handler *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IStreamedHandler) ||
        (s->expose_agile && IsEqualIID(r, &kIID_IAgileObject)) ||
        (s->expose_marshal && IsEqualIID(r, &kIID_IMarshal))) {
        InterlockedIncrement(&s->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE f30h_ar(F30Handler *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE f30h_rl(F30Handler *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE f30h_inv(F30Handler *s, void *req)
{
    s->calls++;
    if (!req || !s->buf_fac) return E_INVALIDARG;
    void *os = NULL;
    if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)req, &kIID_IOutputStream, &os)) && os) {
        size_t len = strlen(s->payload);
        void *buf = NULL;
        if (SUCCEEDED(((HRESULT (STDMETHODCALLTYPE *)(void *, UINT32, void **))(*(void ***)s->buf_fac)[6])(s->buf_fac, (UINT32)len, &buf)) && buf) {
            void *ba = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)buf, &kIID_IBufferByteAccess, &ba)) && ba) {
                BYTE *raw = NULL;
                if (SUCCEEDED(((HRESULT (STDMETHODCALLTYPE *)(void *, BYTE **))(*(void ***)ba)[3])(ba, &raw)) && raw) {
                    memcpy(raw, s->payload, len);
                    ((HRESULT (STDMETHODCALLTYPE *)(void *, UINT32))(*(void ***)buf)[8])(buf, (UINT32)len);
                }
                IUnknown_Release((IUnknown *)ba);
            }
            void *wop = NULL;
            if (SUCCEEDED(((HRESULT (STDMETHODCALLTYPE *)(void *, void *, void **))(*(void ***)os)[6])(os, buf, &wop)) && wop)
                IUnknown_Release((IUnknown *)wop);
            IUnknown_Release((IUnknown *)buf);
        }
        IUnknown_Release((IUnknown *)os);
    }
    void *cl = NULL;
    if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)req, &kIID_IClosable, &cl)) && cl) {
        ((HRESULT (STDMETHODCALLTYPE *)(void *))(*(void ***)cl)[6])(cl);
        IUnknown_Release((IUnknown *)cl);
    }
    return S_OK;
}
static const F30HandlerVtbl g_f30h_vtbl = { f30h_qi, f30h_ar, f30h_rl, f30h_inv };

static int read_storage_file_text(void *sf, void *buf_fac, char *dst, size_t dst_cap)
{
    dst[0] = 0;
    void *oa = NULL;
    HRESULT hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, int, void **))(*(void ***)sf)[8])(sf, 0, &oa);
    if (FAILED(hr) || !oa) return -1;
    void *ras = NULL;
    hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, void **))(*(void ***)oa)[8])(oa, &ras);
    IUnknown_Release((IUnknown *)oa);
    if (FAILED(hr) || !ras) return -1;

    int got = -1;
    void *is = NULL;
    if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)ras, &kIID_IInputStream, &is)) && is) {
        void *buf = NULL;
        if (SUCCEEDED(((HRESULT (STDMETHODCALLTYPE *)(void *, UINT32, void **))(*(void ***)buf_fac)[6])(buf_fac, (UINT32)(dst_cap - 1), &buf)) && buf) {
            void *rop = NULL;
            if (SUCCEEDED(((HRESULT (STDMETHODCALLTYPE *)(void *, void *, UINT32, UINT32, void **))(*(void ***)is)[6])(is, buf, (UINT32)(dst_cap - 1), 0, &rop)) && rop) {
                void *rbuf = NULL;
                if (SUCCEEDED(((HRESULT (STDMETHODCALLTYPE *)(void *, void **))(*(void ***)rop)[10])(rop, &rbuf)) && rbuf) {
                    UINT32 blen = 0;
                    ((HRESULT (STDMETHODCALLTYPE *)(void *, UINT32 *))(*(void ***)rbuf)[7])(rbuf, &blen);
                    void *ba = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)rbuf, &kIID_IBufferByteAccess, &ba)) && ba) {
                        BYTE *raw = NULL;
                        if (SUCCEEDED(((HRESULT (STDMETHODCALLTYPE *)(void *, BYTE **))(*(void ***)ba)[3])(ba, &raw)) && raw) {
                            UINT32 n = blen < (UINT32)(dst_cap - 1) ? blen : (UINT32)(dst_cap - 1);
                            memcpy(dst, raw, n);
                            dst[n] = 0;
                            got = (int)n;
                        }
                        IUnknown_Release((IUnknown *)ba);
                    }
                    IUnknown_Release((IUnknown *)rbuf);
                }
                IUnknown_Release((IUnknown *)rop);
            }
            IUnknown_Release((IUnknown *)buf);
        }
        IUnknown_Release((IUnknown *)is);
    }
    IUnknown_Release((IUnknown *)ras);
    return got;
}

static void check_async_fault(void *op, HRESULT want_hr, const char *label)
{
    void *ai = NULL;
    CHECK(IUnknown_QueryInterface((IUnknown *)op, &kIID_IAsyncInfo, &ai) == S_OK && ai != NULL, "%s: QI(IAsyncInfo)", label);
    if (ai) {
        int status = -1;
        HRESULT err = S_OK;
        ((HRESULT (STDMETHODCALLTYPE *)(void *, int *))(*(void ***)ai)[7])(ai, &status);
        ((HRESULT (STDMETHODCALLTYPE *)(void *, HRESULT *))(*(void ***)ai)[8])(ai, &err);
        CHECK(status == 3 && err == want_hr, "%s: status=%d err=0x%08lx (want status=3 err=0x%08lx)",
              label, status, (unsigned long)err, (unsigned long)want_hr);
        IUnknown_Release((IUnknown *)ai);
    }
    void *res = (void *)(uintptr_t)0x1;
    HRESULT rhr = ((HRESULT (STDMETHODCALLTYPE *)(void *, void **))(*(void ***)op)[8])(op, &res);
    CHECK(rhr == want_hr && res == NULL, "%s: GetResults hr=0x%08lx (want 0x%08lx)",
          label, (unsigned long)rhr, (unsigned long)want_hr);
}

static DWORD WINAPI mta_storagefile_thread(LPVOID param)
{
    (void)param;
    HRESULT ihr = pCoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(ihr), "#117a(MTA): CoInitializeEx(MTA) hr=0x%08lx", (unsigned long)ihr);

    HSTRING_ hcn = NULL;
    void *sf_stat = NULL, *buf_fac = NULL;
    pWindowsCreateString(L"Windows.Storage.StorageFile", 27, &hcn);
    pRoGetActivationFactory(hcn, &kIID_IStorageFileStatics, &sf_stat);
    pWindowsDeleteString(hcn);
    pWindowsCreateString(L"Windows.Storage.Streams.Buffer", 30, &hcn);
    pRoGetActivationFactory(hcn, &kIID_IBufferFactory, &buf_fac);
    pWindowsDeleteString(hcn);
    CHECK(sf_stat && buf_fac, "#117a(MTA): factories");
    if (sf_stat && buf_fac) {
        /* MTA: handler without IAgileObject or IMarshal succeeds */
        F30Handler h = { &g_f30h_vtbl, 1, 0, 0, 0, "F30_MTA_OK", buf_fac };
        HSTRING_ hdn = NULL;
        pWindowsCreateString(L"mta.txt", 7, &hdn);
        void *op = NULL;
        HRESULT hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, HSTRING_, IUnknown *, void *, void **))(*(void ***)sf_stat)[8])(
            sf_stat, hdn, (IUnknown *)&h, NULL, &op);
        pWindowsDeleteString(hdn);
        CHECK(hr == S_OK && op != NULL, "#117a(MTA): CreateStreamedFileAsync hr=0x%08lx", (unsigned long)hr);
        if (op) {
            void *sf = NULL;
            hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, void **))(*(void ***)op)[8])(op, &sf);
            CHECK(hr == S_OK && sf != NULL, "#117a(MTA): GetResults hr=0x%08lx", (unsigned long)hr);
            if (sf) {
                char got[32] = { 0 };
                int n = read_storage_file_text(sf, buf_fac, got, sizeof(got));
                CHECK(h.calls == 1 && n == 10 && strcmp(got, "F30_MTA_OK") == 0,
                      "#117a(MTA): OpenAsync calls=%d n=%d '%s'", h.calls, n, got);
                IUnknown_Release((IUnknown *)sf);
            }
            IUnknown_Release((IUnknown *)op);
        }
    }
    if (buf_fac) IUnknown_Release((IUnknown *)buf_fac);
    if (sf_stat) IUnknown_Release((IUnknown *)sf_stat);
    if (SUCCEEDED(ihr)) pCoUninitialize();
    return 0;
}

static void test_117_storagefile_sta(void)
{
    HSTRING_ hcn = NULL;
    void *uri_fac = NULL, *sf_stat = NULL, *buf_fac = NULL;
    pWindowsCreateString(L"Windows.Foundation.Uri", 22, &hcn);
    pRoGetActivationFactory(hcn, &kIID_IUriFactory, &uri_fac);
    pWindowsDeleteString(hcn);
    pWindowsCreateString(L"Windows.Storage.StorageFile", 27, &hcn);
    pRoGetActivationFactory(hcn, &kIID_IStorageFileStatics, &sf_stat);
    pWindowsDeleteString(hcn);
    pWindowsCreateString(L"Windows.Storage.Streams.Buffer", 30, &hcn);
    pRoGetActivationFactory(hcn, &kIID_IBufferFactory, &buf_fac);
    pWindowsDeleteString(hcn);
    CHECK(uri_fac && sf_stat && buf_fac, "#117: factories");
    if (!uri_fac || !sf_stat || !buf_fac) return;

    /* #117a on classic STA: agile-only handler (no IMarshal) -> S_OK + faulted RPC_E_WRONG_THREAD */
    {
        F30Handler h = { &g_f30h_vtbl, 1, 1, 0, 0, "NO_MARSHAL", buf_fac };
        HSTRING_ hdn = NULL;
        pWindowsCreateString(L"sta_nomarshal.txt", 17, &hdn);
        void *op = NULL;
        HRESULT hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, HSTRING_, IUnknown *, void *, void **))(*(void ***)sf_stat)[8])(
            sf_stat, hdn, (IUnknown *)&h, NULL, &op);
        pWindowsDeleteString(hdn);
        CHECK(hr == S_OK && op != NULL, "#117a(STA no-IMarshal): CreateStreamedFileAsync hr=0x%08lx", (unsigned long)hr);
        if (op) {
            check_async_fault(op, RPC_E_WRONG_THREAD, "#117a(STA no-IMarshal)");
            IUnknown_Release((IUnknown *)op);
        }
        CHECK(h.refs == 1 && h.calls == 0, "#117a(STA no-IMarshal): refs=%ld calls=%d", (long)h.refs, h.calls);
    }

    /* #117a on classic STA: handler exposing IMarshal -> S_OK + succeeds end-to-end */
    {
        F30Handler h = { &g_f30h_vtbl, 1, 1, 1, 0, "F30_STA_MARSHAL", buf_fac };
        HSTRING_ hdn = NULL;
        pWindowsCreateString(L"sta_marshal.txt", 15, &hdn);
        void *op = NULL;
        HRESULT hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, HSTRING_, IUnknown *, void *, void **))(*(void ***)sf_stat)[8])(
            sf_stat, hdn, (IUnknown *)&h, NULL, &op);
        pWindowsDeleteString(hdn);
        CHECK(hr == S_OK && op != NULL, "#117a(STA IMarshal): CreateStreamedFileAsync hr=0x%08lx", (unsigned long)hr);
        if (op) {
            void *sf = NULL;
            hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, void **))(*(void ***)op)[8])(op, &sf);
            CHECK(hr == S_OK && sf != NULL, "#117a(STA IMarshal): GetResults hr=0x%08lx", (unsigned long)hr);
            if (sf) {
                char got[32] = { 0 };
                int n = read_storage_file_text(sf, buf_fac, got, sizeof(got));
                CHECK(h.calls == 1 && n == 15 && strcmp(got, "F30_STA_MARSHAL") == 0,
                      "#117a(STA IMarshal): OpenAsync calls=%d n=%d '%s'", h.calls, n, got);
                IUnknown_Release((IUnknown *)sf);
            }
            IUnknown_Release((IUnknown *)op);
        }
    }

    /* #117a sibling ReplaceWithStreamedFileAsync on STA without IMarshal -> RPC_E_WRONG_THREAD */
    WCHAR tmp_dir[MAX_PATH] = { 0 }, tmp_name[64] = { 0 }, tmp_full[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);
    _snwprintf(tmp_name, 64, L"tt_f30_%lu.txt", (unsigned long)GetCurrentProcessId());
    _snwprintf(tmp_full, MAX_PATH, L"%ls%ls", tmp_dir, tmp_name);
    tmp_full[MAX_PATH - 1] = 0;
    HANDLE hf = CreateFileW(tmp_full, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, "F30_TMP", 7, &wr, NULL); CloseHandle(hf); }

    {
        HSTRING_ hfp = NULL;
        pWindowsCreateString(tmp_full, (UINT32)wcslen(tmp_full), &hfp);
        void *gfp = NULL;
        HRESULT hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, HSTRING_, void **))(*(void ***)sf_stat)[6])(sf_stat, hfp, &gfp);
        pWindowsDeleteString(hfp);
        if (hr == S_OK && gfp) {
            void *orig_sf = NULL;
            if (((HRESULT (STDMETHODCALLTYPE *)(void *, void **))(*(void ***)gfp)[8])(gfp, &orig_sf) == S_OK && orig_sf) {
                F30Handler h = { &g_f30h_vtbl, 1, 1, 0, 0, "NO_MARSHAL", buf_fac };
                void *rop = NULL;
                hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, void *, IUnknown *, void *, void **))(*(void ***)sf_stat)[9])(
                    sf_stat, orig_sf, (IUnknown *)&h, NULL, &rop);
                CHECK(hr == S_OK && rop != NULL, "#117a(STA Replace no-IMarshal) hr=0x%08lx", (unsigned long)hr);
                if (rop) {
                    check_async_fault(rop, RPC_E_WRONG_THREAD, "#117a(STA Replace no-IMarshal)");
                    IUnknown_Release((IUnknown *)rop);
                }
                IUnknown_Release((IUnknown *)orig_sf);
            }
            IUnknown_Release((IUnknown *)gfp);
        }
    }

    /* #117b: unpackaged GetFileFromApplicationUriAsync(ms-appdata:///temp/...) -> S_OK + faulted E_INVALIDARG */
    {
        const WCHAR *schemes[2] = { L"ms-appdata:///temp/%ls", L"MS-APPDATA:///temp/%ls" };
        for (int i = 0; i < 2; i++) {
            WCHAR ubuf[256] = { 0 };
            _snwprintf(ubuf, 256, schemes[i], tmp_name);
            ubuf[255] = 0;
            HSTRING_ hu = NULL;
            void *uobj = NULL;
            pWindowsCreateString(ubuf, (UINT32)wcslen(ubuf), &hu);
            HRESULT hcu = ((HRESULT (STDMETHODCALLTYPE *)(void *, HSTRING_, void **))(*(void ***)uri_fac)[6])(uri_fac, hu, &uobj);
            pWindowsDeleteString(hu);
            CHECK(hcu == S_OK && uobj != NULL, "#117b[%d]: CreateUri", i);
            if (uobj) {
                void *op = NULL;
                HRESULT hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, void *, void **))(*(void ***)sf_stat)[7])(sf_stat, uobj, &op);
                CHECK(hr == S_OK && op != NULL, "#117b[%d]: GetFileFromApplicationUriAsync hr=0x%08lx", i, (unsigned long)hr);
                if (op) {
                    check_async_fault(op, E_INVALIDARG, "#117b(unpackaged ms-appdata)");
                    IUnknown_Release((IUnknown *)op);
                }
                IUnknown_Release((IUnknown *)uobj);
            }
        }
    }

    /* #117b non-regression: ms-appx:///<exe> still resolves */
    {
        WCHAR exe_full[MAX_PATH] = { 0 }, ubuf[256] = { 0 };
        GetModuleFileNameW(NULL, exe_full, MAX_PATH);
        const WCHAR *base = wcsrchr(exe_full, L'\\');
        base = base ? base + 1 : exe_full;
        _snwprintf(ubuf, 256, L"ms-appx:///%ls", base);
        ubuf[255] = 0;
        HSTRING_ hu = NULL;
        void *uobj = NULL;
        pWindowsCreateString(ubuf, (UINT32)wcslen(ubuf), &hu);
        HRESULT hcu = ((HRESULT (STDMETHODCALLTYPE *)(void *, HSTRING_, void **))(*(void ***)uri_fac)[6])(uri_fac, hu, &uobj);
        pWindowsDeleteString(hu);
        if (hcu == S_OK && uobj) {
            void *op = NULL;
            HRESULT hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, void *, void **))(*(void ***)sf_stat)[7])(sf_stat, uobj, &op);
            void *sf = NULL;
            if (hr == S_OK && op) hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, void **))(*(void ***)op)[8])(op, &sf);
            CHECK(hr == S_OK && sf != NULL, "#117b: ms-appx still resolves hr=0x%08lx", (unsigned long)hr);
            if (sf) IUnknown_Release((IUnknown *)sf);
            if (op) IUnknown_Release((IUnknown *)op);
            IUnknown_Release((IUnknown *)uobj);
        }
    }

    DeleteFileW(tmp_full);
    IUnknown_Release((IUnknown *)buf_fac);
    IUnknown_Release((IUnknown *)sf_stat);
    IUnknown_Release((IUnknown *)uri_fac);

    /* Run MTA worker thread to verify MTA CreateStreamedFileAsync still succeeds without IMarshal */
    HANDLE th = CreateThread(NULL, 0, mta_storagefile_thread, NULL, 0, NULL);
    CHECK(th != NULL, "#117a(MTA): CreateThread");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
}

int main(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    HMODULE hcb  = LoadLibraryA("combase.dll");
    pOleInitialize          = hole ? (HRESULT (WINAPI *)(LPVOID))(void *)GetProcAddress(hole, "OleInitialize") : NULL;
    pOleUninitialize        = hole ? (void    (WINAPI *)(void))(void *)GetProcAddress(hole, "OleUninitialize") : NULL;
    pCoInitializeEx         = hole ? (HRESULT (WINAPI *)(LPVOID, DWORD))(void *)GetProcAddress(hole, "CoInitializeEx") : NULL;
    pCoUninitialize         = hole ? (void    (WINAPI *)(void))(void *)GetProcAddress(hole, "CoUninitialize") : NULL;
    pCoCreateInstance       = hole ? (HRESULT (WINAPI *)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *))(void *)GetProcAddress(hole, "CoCreateInstance") : NULL;
    pCreateStreamOnHGlobal  = hole ? (HRESULT (WINAPI *)(HGLOBAL, BOOL, LPSTREAM *))(void *)GetProcAddress(hole, "CreateStreamOnHGlobal") : NULL;
    pCoTaskMemFree          = hole ? (void    (WINAPI *)(LPVOID))(void *)GetProcAddress(hole, "CoTaskMemFree") : NULL;
    pRoActivateInstance     = hcb  ? (HRESULT (WINAPI *)(HSTRING_, void **))(void *)GetProcAddress(hcb, "RoActivateInstance") : NULL;
    pRoGetActivationFactory = hcb  ? (HRESULT (WINAPI *)(HSTRING_, const GUID *, void **))(void *)GetProcAddress(hcb, "RoGetActivationFactory") : NULL;
    pWindowsCreateString    = hcb  ? (HRESULT (WINAPI *)(LPCWSTR, UINT32, HSTRING_ *))(void *)GetProcAddress(hcb, "WindowsCreateString") : NULL;
    pWindowsDeleteString    = hcb  ? (HRESULT (WINAPI *)(HSTRING_))(void *)GetProcAddress(hcb, "WindowsDeleteString") : NULL;

    CHECK(pOleInitialize && pOleUninitialize && pCoInitializeEx && pCoUninitialize &&
          pCoCreateInstance && pCreateStreamOnHGlobal && pCoTaskMemFree &&
          pRoActivateInstance && pRoGetActivationFactory && pWindowsCreateString && pWindowsDeleteString,
          "resolve ole32/combase exports");
    if (g_fails) return 1;

    HRESULT hr = pOleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize hr=0x%08lx", (unsigned long)hr);

    test_115_opcservices();
    test_116_calendar();
    test_117_storagefile_sta();

    if (SUCCEEDED(hr)) pOleUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_FUZZ_F30_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_F30_1440 OK\n");
    return 0;
}
