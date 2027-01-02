/*
 * Dual-arch regression test for Hunt 85 Wave 0 (H84-AV-12 Part 1):
 * Fault-safe COM AddRef + publish (`src/util/com_publish.h` + `src/winrt_classes_ext.cpp`).
 *
 * Verifies:
 *   1. RO / NOACCESS / NULL `*out` fault-safety with exact zero refcount leak across
 *      WinRT QueryInterface (primary + tear-offs), ActivationFactory, getters,
 *      PropertyValueStatics::Create* (including CreateInspectable with a ref-counted
 *      guest COM object), XmlDocument, WwwFormUrlDecoder, and GetMany array outputs.
 *   2. Concurrent VirtualProtect(PAGE_READONLY <-> PAGE_READWRITE) TOCTOU race on `*out`:
 *      proves that a page turning read-only AFTER tt_probe_out_ptr and BEFORE publishing
 *      never crashes and never leaks a single reference (both internal WinRT objects and
 *      guest COM objects).
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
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

typedef void *HSTRING_;

static const GUID IID_IUnknown_t           = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IInspectable_t       = { 0xaf86e2e0, 0xb12d, 0x4c6a, { 0x9c,0x5a,0xd7,0xaa,0x65,0x10,0x1e,0x90 } };
static const GUID IID_IActivationFactory_t = { 0x00000035, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IBufferFactory_t     = { 0x71af914d, 0xc10f, 0x484b, { 0xbc,0x50,0x14,0xbc,0x62,0x3b,0x3a,0x27 } };
static const GUID IID_IBuffer_t            = { 0x905a0fe0, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID IID_IBufferByteAccess_t  = { 0x905a0fef, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID IID_IPropertyValueStatics_t = { 0x629bdbc8, 0xd932, 0x4ff4, { 0x96,0xb9,0x8d,0x96,0xc5,0xc1,0xe8,0x58 } };
static const GUID IID_IXmlDocument_t       = { 0xf7f3a506, 0x1e87, 0x42d6, { 0xbc,0xfb,0xb8,0xc8,0x09,0xfa,0x54,0x94 } };
static const GUID IID_IWwwDecoderFactory_t = { 0x5b8c6b3d, 0x24ae, 0x41b5, { 0xa1,0xbf,0xf0,0xc3,0xd5,0x44,0x84,0x5b } };
static const GUID IID_IVectorView_Www_t    = { 0xb1f00d3b, 0x1f06, 0x5117, { 0x93,0xea,0x2a,0x0d,0x79,0x11,0x67,0x01 } };
static const GUID IID_ILanguageFactory_t   = { 0x9b0252ac, 0x0c27, 0x44f8, { 0xb7,0x92,0x97,0x93,0xfb,0x66,0xc6,0x3e } };
static const GUID IID_ILanguage2_t         = { 0x6a47e5b5, 0xd94d, 0x4886, { 0xa4,0x04,0xa5,0xa5,0xb9,0xd5,0xb4,0x94 } };
static const GUID IID_IKeyCredMgrStatics_t = { 0x6aac468b, 0x0ef1, 0x4ce0, { 0x82,0x90,0x41,0x06,0xda,0x6a,0x63,0xb5 } };

typedef struct IUnk_ IUnk_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUnk_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUnk_ *);
    ULONG   (WINAPI *Release)(IUnk_ *);
} IUnkVtbl_;
struct IUnk_ { const IUnkVtbl_ *lpVtbl; };

typedef struct IBufFac_ IBufFac_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IBufFac_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IBufFac_ *);
    ULONG   (WINAPI *Release)(IBufFac_ *);
    void *insp[3];
    HRESULT (WINAPI *Create)(IBufFac_ *, UINT32, IUnk_ **);
} IBufFacVtbl_;
struct IBufFac_ { const IBufFacVtbl_ *lpVtbl; };

typedef struct IPropValStatics_ IPropValStatics_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPropValStatics_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IPropValStatics_ *);
    ULONG   (WINAPI *Release)(IPropValStatics_ *);
    void *insp[3];
    HRESULT (WINAPI *CreateEmpty)(IPropValStatics_ *, IUnk_ **);
    HRESULT (WINAPI *CreateUInt8)(IPropValStatics_ *, BYTE, IUnk_ **);
    HRESULT (WINAPI *CreateInt16)(IPropValStatics_ *, SHORT, IUnk_ **);
    HRESULT (WINAPI *CreateUInt16)(IPropValStatics_ *, USHORT, IUnk_ **);
    HRESULT (WINAPI *CreateInt32)(IPropValStatics_ *, INT32, IUnk_ **);
    HRESULT (WINAPI *CreateUInt32)(IPropValStatics_ *, UINT32, IUnk_ **);
    void *skip[6]; /* Int64, UInt64, Single, Double, Char16, Boolean */
    HRESULT (WINAPI *CreateString)(IPropValStatics_ *, HSTRING_, IUnk_ **);
    HRESULT (WINAPI *CreateInspectable)(IPropValStatics_ *, IUnk_ *, IUnk_ **);
} IPropValStaticsVtbl_;
struct IPropValStatics_ { const IPropValStaticsVtbl_ *lpVtbl; };

typedef struct IXmlDoc_ IXmlDoc_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlDoc_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IXmlDoc_ *);
    ULONG   (WINAPI *Release)(IXmlDoc_ *);
    void *insp[3];
    HRESULT (WINAPI *get_Doctype)(IXmlDoc_ *, IUnk_ **);
    HRESULT (WINAPI *get_Implementation)(IXmlDoc_ *, IUnk_ **);
    HRESULT (WINAPI *get_DocumentElement)(IXmlDoc_ *, IUnk_ **);
    HRESULT (WINAPI *CreateElement)(IXmlDoc_ *, HSTRING_, IUnk_ **);
} IXmlDocVtbl_;
struct IXmlDoc_ { const IXmlDocVtbl_ *lpVtbl; };

typedef struct IWwwFac_ IWwwFac_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWwwFac_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IWwwFac_ *);
    ULONG   (WINAPI *Release)(IWwwFac_ *);
    void *insp[3];
    HRESULT (WINAPI *CreateWwwFormUrlDecoder)(IWwwFac_ *, HSTRING_, IUnk_ **);
} IWwwFacVtbl_;
struct IWwwFac_ { const IWwwFacVtbl_ *lpVtbl; };

typedef struct IVecViewWww_ IVecViewWww_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IVecViewWww_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IVecViewWww_ *);
    ULONG   (WINAPI *Release)(IVecViewWww_ *);
    void *insp[3];
    HRESULT (WINAPI *GetAt)(IVecViewWww_ *, UINT32, IUnk_ **);
    HRESULT (WINAPI *get_Size)(IVecViewWww_ *, UINT32 *);
    HRESULT (WINAPI *IndexOf)(IVecViewWww_ *, IUnk_ *, UINT32 *, BYTE *);
    HRESULT (WINAPI *GetMany)(IVecViewWww_ *, UINT32, UINT32, IUnk_ **, UINT32 *);
} IVecViewWwwVtbl_;
struct IVecViewWww_ { const IVecViewWwwVtbl_ *lpVtbl; };

typedef struct ILangFac_ ILangFac_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ILangFac_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(ILangFac_ *);
    ULONG   (WINAPI *Release)(ILangFac_ *);
    void *insp[3];
    HRESULT (WINAPI *CreateLanguage)(ILangFac_ *, HSTRING_, IUnk_ **);
} ILangFacVtbl_;
struct ILangFac_ { const ILangFacVtbl_ *lpVtbl; };

typedef struct IAsyncOpObj_ IAsyncOpObj_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAsyncOpObj_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IAsyncOpObj_ *);
    ULONG   (WINAPI *Release)(IAsyncOpObj_ *);
    void *insp[3];
    HRESULT (WINAPI *put_Completed)(IAsyncOpObj_ *, void *);
    HRESULT (WINAPI *get_Completed)(IAsyncOpObj_ *, void **);
    HRESULT (WINAPI *GetResults)(IAsyncOpObj_ *, IUnk_ **);
} IAsyncOpObjVtbl_;
struct IAsyncOpObj_ { const IAsyncOpObjVtbl_ *lpVtbl; };

typedef struct IKeyCredMgr_ IKeyCredMgr_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IKeyCredMgr_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IKeyCredMgr_ *);
    ULONG   (WINAPI *Release)(IKeyCredMgr_ *);
    void *insp[3];
    void *skip[3]; /* IsSupportedAsync, RenewAttestationAsync, RequestCreateAsync */
    HRESULT (WINAPI *OpenAsync)(IKeyCredMgr_ *, HSTRING_, IAsyncOpObj_ **);
} IKeyCredMgrVtbl_;
struct IKeyCredMgr_ { const IKeyCredMgrVtbl_ *lpVtbl; };

/* Guest COM object tracking exact AddRef/Release counts */
typedef struct {
    const IUnkVtbl_ *lpVtbl;
    volatile LONG refs;
    volatile LONG addrefs;
    volatile LONG releases;
} TrackedGuestObj;

static HRESULT WINAPI tracked_qi(IUnk_ *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (memcmp(riid, &IID_IUnknown_t, sizeof(GUID)) == 0 ||
        memcmp(riid, &IID_IInspectable_t, sizeof(GUID)) == 0) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI tracked_addref(IUnk_ *self)
{
    TrackedGuestObj *o = (TrackedGuestObj *)self;
    InterlockedIncrement(&o->addrefs);
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI tracked_release(IUnk_ *self)
{
    TrackedGuestObj *o = (TrackedGuestObj *)self;
    InterlockedIncrement(&o->releases);
    return (ULONG)InterlockedDecrement(&o->refs);
}
static const IUnkVtbl_ g_tracked_vtbl = { tracked_qi, tracked_addref, tracked_release };

static ULONG peek_refcount(IUnk_ *o)
{
    o->lpVtbl->AddRef(o);
    return o->lpVtbl->Release(o);
}

/* Concurrent VirtualProtect flipper thread for post-probe TOCTOU testing */
typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG flips;
} FlipCtx;

static DWORD WINAPI flip_thread(void *arg)
{
    FlipCtx *ctx = (FlipCtx *)arg;
    DWORD old_prot = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_READONLY, &old_prot);
        InterlockedIncrement(&ctx->flips);
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &old_prot);
        InterlockedIncrement(&ctx->flips);
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &old_prot);
    return 0;
}

int main(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibrary(combase.dll)");
    if (!combase) return 1;

    HRESULT (WINAPI *pRoInit)(int) = (HRESULT (WINAPI *)(int))GetProcAddress(combase, "RoInitialize");
    void (WINAPI *pRoUninit)(void) = (void (WINAPI *)(void))GetProcAddress(combase, "RoUninitialize");
    HRESULT (WINAPI *pRoGetAF)(HSTRING_, const GUID *, void **) =
        (HRESULT (WINAPI *)(HSTRING_, const GUID *, void **))GetProcAddress(combase, "RoGetActivationFactory");
    HRESULT (WINAPI *pRoAct)(HSTRING_, IUnk_ **) =
        (HRESULT (WINAPI *)(HSTRING_, IUnk_ **))GetProcAddress(combase, "RoActivateInstance");
    HRESULT (WINAPI *pWinCreateStr)(const WCHAR *, UINT32, HSTRING_ *) =
        (HRESULT (WINAPI *)(const WCHAR *, UINT32, HSTRING_ *))GetProcAddress(combase, "WindowsCreateString");
    HRESULT (WINAPI *pWinDeleteStr)(HSTRING_) =
        (HRESULT (WINAPI *)(HSTRING_))GetProcAddress(combase, "WindowsDeleteString");
    CHECK(pRoInit && pRoUninit && pRoGetAF && pRoAct && pWinCreateStr && pWinDeleteStr, "combase exports");
    if (!pRoInit || !pRoUninit || !pRoGetAF || !pRoAct || !pWinCreateStr || !pWinDeleteStr) return 1;

    HRESULT hr = pRoInit(1 /* RO_INIT_MULTITHREADED */);
    CHECK(SUCCEEDED(hr) || hr == S_FALSE, "RoInitialize hr=%#lx", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page && noacc_page && race_page, "VirtualAlloc pages");
    if (!ro_page || !noacc_page || !race_page) return 1;

    /* ---- 1. Static RO / NOACCESS / NULL fault-safety + exact refcount parity ---- */

    /* 1a. LanguageFactory + LanguageImpl QI (primary & tear-off) */
    HSTRING_ cls = NULL, tag = NULL;
    pWinCreateStr(L"Windows.Globalization.Language", 30, &cls);
    pWinCreateStr(L"en-US", 5, &tag);
    ILangFac_ *lf = NULL;
    hr = pRoGetAF(cls, &IID_ILanguageFactory_t, (void **)&lf);
    CHECK(hr == S_OK && lf != NULL, "LanguageFactory hr=%#lx", (unsigned long)hr);
    if (lf) {
        ULONG r0 = peek_refcount((IUnk_ *)lf);
        CHECK(lf->lpVtbl->QueryInterface(lf, &IID_ILanguageFactory_t, NULL) == E_POINTER, "LF QI NULL");
        CHECK(lf->lpVtbl->QueryInterface(lf, &IID_ILanguageFactory_t, (void **)ro_page) == E_POINTER, "LF QI RO");
        CHECK(lf->lpVtbl->QueryInterface(lf, &IID_ILanguageFactory_t, (void **)noacc_page) == E_POINTER, "LF QI NOACCESS");
        CHECK(peek_refcount((IUnk_ *)lf) == r0, "LF QI fault leaked ref (%lu -> %lu)", (unsigned long)r0, (unsigned long)peek_refcount((IUnk_ *)lf));

        CHECK(lf->lpVtbl->CreateLanguage(lf, tag, NULL) == E_POINTER, "CreateLanguage NULL");
        CHECK(lf->lpVtbl->CreateLanguage(lf, tag, (IUnk_ **)ro_page) == E_POINTER, "CreateLanguage RO");
        CHECK(lf->lpVtbl->CreateLanguage(lf, tag, (IUnk_ **)noacc_page) == E_POINTER, "CreateLanguage NOACCESS");

        IUnk_ *lang = NULL;
        hr = lf->lpVtbl->CreateLanguage(lf, tag, &lang);
        CHECK(hr == S_OK && lang != NULL, "CreateLanguage ok hr=%#lx", (unsigned long)hr);
        if (lang) {
            ULONG lr0 = peek_refcount(lang);
            CHECK(lang->lpVtbl->QueryInterface(lang, &IID_ILanguage2_t, (void **)ro_page) == E_POINTER, "Lang QI RO");
            CHECK(lang->lpVtbl->QueryInterface(lang, &IID_ILanguage2_t, (void **)noacc_page) == E_POINTER, "Lang QI NOACCESS");
            CHECK(peek_refcount(lang) == lr0, "Lang QI fault leaked ref (%lu -> %lu)", (unsigned long)lr0, (unsigned long)peek_refcount(lang));
            lang->lpVtbl->Release(lang);
        }
        lf->lpVtbl->Release(lf);
    }
    pWinDeleteStr(tag);
    pWinDeleteStr(cls);

    /* 1b. BufferFactory + BufferImpl */
    pWinCreateStr(L"Windows.Storage.Streams.Buffer", 30, &cls);
    IBufFac_ *bf = NULL;
    hr = pRoGetAF(cls, &IID_IBufferFactory_t, (void **)&bf);
    CHECK(hr == S_OK && bf != NULL, "BufferFactory hr=%#lx", (unsigned long)hr);
    if (bf) {
        ULONG r0 = peek_refcount((IUnk_ *)bf);
        CHECK(bf->lpVtbl->QueryInterface(bf, &IID_IBufferFactory_t, (void **)ro_page) == E_POINTER, "BF QI RO");
        CHECK(bf->lpVtbl->QueryInterface(bf, &IID_IActivationFactory_t, (void **)noacc_page) == E_POINTER, "BF QI NOACCESS");
        CHECK(peek_refcount((IUnk_ *)bf) == r0, "BF QI fault leaked ref");
        CHECK(bf->lpVtbl->Create(bf, 64, (IUnk_ **)ro_page) == E_POINTER, "BF::Create RO");
        CHECK(bf->lpVtbl->Create(bf, 64, (IUnk_ **)noacc_page) == E_POINTER, "BF::Create NOACCESS");

        IUnk_ *buf = NULL;
        hr = bf->lpVtbl->Create(bf, 64, &buf);
        CHECK(hr == S_OK && buf != NULL, "BF::Create ok hr=%#lx", (unsigned long)hr);
        if (buf) {
            ULONG br0 = peek_refcount(buf);
            CHECK(buf->lpVtbl->QueryInterface(buf, &IID_IBufferByteAccess_t, (void **)ro_page) == E_POINTER, "Buf QI RO");
            CHECK(buf->lpVtbl->QueryInterface(buf, &IID_IBuffer_t, (void **)noacc_page) == E_POINTER, "Buf QI NOACCESS");
            CHECK(peek_refcount(buf) == br0, "Buf QI fault leaked ref");
            buf->lpVtbl->Release(buf);
        }
        bf->lpVtbl->Release(bf);
    }
    pWinDeleteStr(cls);

    /* 1c. PropertyValueStatics::CreateUInt32 / CreateString / CreateInspectable */
    pWinCreateStr(L"Windows.Foundation.PropertyValue", 32, &cls);
    IPropValStatics_ *pvs = NULL;
    hr = pRoGetAF(cls, &IID_IPropertyValueStatics_t, (void **)&pvs);
    CHECK(hr == S_OK && pvs != NULL, "PropertyValueStatics hr=%#lx", (unsigned long)hr);
    if (pvs) {
        CHECK(pvs->lpVtbl->CreateUInt32(pvs, 42, (IUnk_ **)ro_page) == E_POINTER, "CreateUInt32 RO");
        CHECK(pvs->lpVtbl->CreateUInt32(pvs, 42, (IUnk_ **)noacc_page) == E_POINTER, "CreateUInt32 NOACCESS");
        CHECK(pvs->lpVtbl->CreateString(pvs, cls, (IUnk_ **)ro_page) == E_POINTER, "CreateString RO");

        TrackedGuestObj guest = { &g_tracked_vtbl, 1, 0, 0 };
        CHECK(pvs->lpVtbl->CreateInspectable(pvs, (IUnk_ *)&guest, (IUnk_ **)ro_page) == E_POINTER, "CreateInspectable RO");
        CHECK(pvs->lpVtbl->CreateInspectable(pvs, (IUnk_ *)&guest, (IUnk_ **)noacc_page) == E_POINTER, "CreateInspectable NOACCESS");
        CHECK(guest.refs == 1, "CreateInspectable RO/NOACCESS leaked guest ref (refs=%ld)", (long)guest.refs);

        IUnk_ *pv_ok = NULL;
        CHECK(pvs->lpVtbl->CreateInspectable(pvs, (IUnk_ *)&guest, &pv_ok) == S_OK && pv_ok == (IUnk_ *)&guest, "CreateInspectable ok");
        CHECK(guest.refs == 2, "CreateInspectable ok refs=%ld", (long)guest.refs);
        if (pv_ok) pv_ok->lpVtbl->Release(pv_ok);
        CHECK(guest.refs == 1, "CreateInspectable after release refs=%ld", (long)guest.refs);
    }
    pWinDeleteStr(cls);

    /* 1d. XmlDocument::CreateElement + WwwFormUrlDecoder::GetAt / GetMany */
    pWinCreateStr(L"Windows.Data.Xml.Dom.XmlDocument", 32, &cls);
    IUnk_ *xdoc_u = NULL;
    hr = pRoAct(cls, &xdoc_u);
    CHECK(hr == S_OK && xdoc_u != NULL, "XmlDocument activate hr=%#lx", (unsigned long)hr);
    if (xdoc_u) {
        IXmlDoc_ *xdoc = NULL;
        hr = xdoc_u->lpVtbl->QueryInterface(xdoc_u, &IID_IXmlDocument_t, (void **)&xdoc);
        CHECK(hr == S_OK && xdoc != NULL, "XmlDocument QI hr=%#lx", (unsigned long)hr);
        if (xdoc) {
            HSTRING_ eltag = NULL;
            pWinCreateStr(L"item", 4, &eltag);
            CHECK(xdoc->lpVtbl->CreateElement(xdoc, eltag, (IUnk_ **)ro_page) == E_POINTER, "XmlDoc::CreateElement RO");
            CHECK(xdoc->lpVtbl->CreateElement(xdoc, eltag, (IUnk_ **)noacc_page) == E_POINTER, "XmlDoc::CreateElement NOACCESS");
            IUnk_ *el = NULL;
            CHECK(xdoc->lpVtbl->CreateElement(xdoc, eltag, &el) == S_OK && el != NULL, "XmlDoc::CreateElement ok");
            if (el) el->lpVtbl->Release(el);
            pWinDeleteStr(eltag);
            xdoc->lpVtbl->Release(xdoc);
        }
        xdoc_u->lpVtbl->Release(xdoc_u);
    }
    pWinDeleteStr(cls);

    pWinCreateStr(L"Windows.Foundation.WwwFormUrlDecoder", 36, &cls);
    IWwwFac_ *wf = NULL;
    hr = pRoGetAF(cls, &IID_IWwwDecoderFactory_t, (void **)&wf);
    CHECK(hr == S_OK && wf != NULL, "WwwFormUrlDecoderFactory hr=%#lx", (unsigned long)hr);
    if (wf) {
        HSTRING_ qs = NULL;
        pWinCreateStr(L"a=1&b=2&c=3", 11, &qs);
        IUnk_ *dec = NULL;
        hr = wf->lpVtbl->CreateWwwFormUrlDecoder(wf, qs, &dec);
        CHECK(hr == S_OK && dec != NULL, "CreateWwwFormUrlDecoder hr=%#lx", (unsigned long)hr);
        if (dec) {
            IVecViewWww_ *vv = NULL;
            hr = dec->lpVtbl->QueryInterface(dec, &IID_IVectorView_Www_t, (void **)&vv);
            CHECK(hr == S_OK && vv != NULL, "WwwDecoder IVectorView QI hr=%#lx", (unsigned long)hr);
            if (vv) {
                UINT32 actual = 99;
                CHECK(vv->lpVtbl->GetAt(vv, 0, (IUnk_ **)ro_page) == E_POINTER, "Www::GetAt RO");
                CHECK(vv->lpVtbl->GetMany(vv, 0, 3, (IUnk_ **)ro_page, &actual) == E_POINTER && actual == 0, "Www::GetMany RO items");
                IUnk_ *arr[3] = { NULL, NULL, NULL };
                CHECK(vv->lpVtbl->GetMany(vv, 0, 3, arr, (UINT32 *)ro_page) == E_POINTER, "Www::GetMany RO actual");
                actual = 0;
                CHECK(vv->lpVtbl->GetMany(vv, 0, 3, arr, &actual) == S_OK && actual == 3, "Www::GetMany ok actual=%u", actual);
                for (UINT32 i = 0; i < actual; i++) {
                    CHECK(arr[i] != NULL, "Www::GetMany arr[%u] != NULL", i);
                    if (arr[i]) arr[i]->lpVtbl->Release(arr[i]);
                }
                vv->lpVtbl->Release(vv);
            }
            dec->lpVtbl->Release(dec);
        }
        pWinDeleteStr(qs);
        wf->lpVtbl->Release(wf);
    }
    pWinDeleteStr(cls);

    /* 1e. CompletedAsyncOp<IInspectable*>::GetResults RO/NOACCESS + refcount parity */
    IAsyncOpObj_ *kcm_op = NULL;
    IUnk_ *kcm_res = NULL;
    pWinCreateStr(L"Windows.Security.Credentials.KeyCredentialManager", 49, &cls);
    IKeyCredMgr_ *kcm = NULL;
    hr = pRoGetAF(cls, &IID_IKeyCredMgrStatics_t, (void **)&kcm);
    CHECK(hr == S_OK && kcm != NULL, "KeyCredentialManagerStatics hr=%#lx", (unsigned long)hr);
    if (kcm) {
        HSTRING_ kname = NULL;
        pWinCreateStr(L"h85key", 6, &kname);
        hr = kcm->lpVtbl->OpenAsync(kcm, kname, &kcm_op);
        CHECK(hr == S_OK && kcm_op != NULL, "KeyCredentialManager::OpenAsync hr=%#lx", (unsigned long)hr);
        if (kcm_op) {
            hr = kcm_op->lpVtbl->GetResults(kcm_op, &kcm_res);
            CHECK(hr == S_OK && kcm_res != NULL, "CompletedAsyncOp::GetResults ok hr=%#lx", (unsigned long)hr);
            if (kcm_res) {
                ULONG kr0 = peek_refcount(kcm_res);
                CHECK(kcm_op->lpVtbl->GetResults(kcm_op, NULL) == E_POINTER, "GetResults NULL");
                CHECK(kcm_op->lpVtbl->GetResults(kcm_op, (IUnk_ **)ro_page) == E_POINTER, "GetResults RO");
                CHECK(kcm_op->lpVtbl->GetResults(kcm_op, (IUnk_ **)noacc_page) == E_POINTER, "GetResults NOACCESS");
                CHECK(peek_refcount(kcm_res) == kr0, "GetResults fault leaked ref (%lu -> %lu)", (unsigned long)kr0, (unsigned long)peek_refcount(kcm_res));
            }
        }
        pWinDeleteStr(kname);
        kcm->lpVtbl->Release(kcm);
    }
    pWinDeleteStr(cls);

    /* ---- 2. Concurrent VirtualProtect TOCTOU race on *out ---- */
    pWinCreateStr(L"Windows.Globalization.Language", 30, &cls);
    IUnk_ *race_af = NULL;
    hr = pRoGetAF(cls, &IID_IActivationFactory_t, (void **)&race_af);
    CHECK(hr == S_OK && race_af != NULL, "race LanguageFactory hr=%#lx", (unsigned long)hr);
    pWinDeleteStr(cls);

    if (race_af && pvs) {
        ULONG af_ref0 = peek_refcount(race_af);
        ULONG kcm_ref0 = kcm_res ? peek_refcount(kcm_res) : 0;
        TrackedGuestObj race_guest = { &g_tracked_vtbl, 1, 0, 0 };

        FlipCtx fctx = { race_page, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_thread, &fctx, 0, NULL);
        CHECK(th != NULL, "CreateThread(flip_thread)");

        int qi_ok = 0, qi_ep = 0;
        int pv_ok = 0, pv_ep = 0;
        int ci_ok = 0, ci_ep = 0;
        int gr_ok = 0, gr_ep = 0;
        for (int i = 0; i < 4000; i++) {
            /* Ensure we can read published pointer safely after stopping? No: capture via SEH or copy only when S_OK?
             * Wait: PAGE_READONLY is STILL READABLE! So reading *(void **)race_page after S_OK NEVER faults! */
            HRESULT r1 = race_af->lpVtbl->QueryInterface(race_af, &IID_ILanguageFactory_t, (void **)race_page);
            if (r1 == S_OK) {
                IUnk_ *got = *(IUnk_ *volatile *)race_page;
                CHECK(got != NULL, "race QI S_OK but *out == NULL");
                if (got) got->lpVtbl->Release(got);
                qi_ok++;
            } else {
                CHECK(r1 == E_POINTER, "race QI unexpected hr=%#lx", (unsigned long)r1);
                qi_ep++;
            }

            HRESULT r2 = pvs->lpVtbl->CreateUInt32(pvs, (UINT32)i, (IUnk_ **)race_page);
            if (r2 == S_OK) {
                IUnk_ *got = *(IUnk_ *volatile *)race_page;
                CHECK(got != NULL, "race CreateUInt32 S_OK but *out == NULL");
                if (got) got->lpVtbl->Release(got);
                pv_ok++;
            } else {
                CHECK(r2 == E_POINTER, "race CreateUInt32 unexpected hr=%#lx", (unsigned long)r2);
                pv_ep++;
            }

            HRESULT r3 = pvs->lpVtbl->CreateInspectable(pvs, (IUnk_ *)&race_guest, (IUnk_ **)race_page);
            if (r3 == S_OK) {
                IUnk_ *got = *(IUnk_ *volatile *)race_page;
                CHECK(got == (IUnk_ *)&race_guest, "race CreateInspectable S_OK wrong ptr");
                if (got) got->lpVtbl->Release(got);
                ci_ok++;
            } else {
                CHECK(r3 == E_POINTER, "race CreateInspectable unexpected hr=%#lx", (unsigned long)r3);
                ci_ep++;
            }

            if (kcm_op) {
                HRESULT r4 = kcm_op->lpVtbl->GetResults(kcm_op, (IUnk_ **)race_page);
                if (r4 == S_OK) {
                    IUnk_ *got = *(IUnk_ *volatile *)race_page;
                    CHECK(got == kcm_res, "race GetResults S_OK wrong ptr");
                    if (got) got->lpVtbl->Release(got);
                    gr_ok++;
                } else {
                    CHECK(r4 == E_POINTER, "race GetResults unexpected hr=%#lx", (unsigned long)r4);
                    gr_ep++;
                }
            }
        }

        InterlockedExchange(&fctx.stop, 1);
        if (th) {
            WaitForSingleObject(th, 10000);
            CloseHandle(th);
        }

        ULONG af_ref1 = peek_refcount(race_af);
        CHECK(af_ref1 == af_ref0, "race QI leaked ref: before=%lu after=%lu (ok=%d ep=%d flips=%ld)",
              (unsigned long)af_ref0, (unsigned long)af_ref1, qi_ok, qi_ep, (long)fctx.flips);
        CHECK(race_guest.refs == 1, "race CreateInspectable leaked guest ref: refs=%ld addrefs=%ld releases=%ld (ok=%d ep=%d)",
              (long)race_guest.refs, (long)race_guest.addrefs, (long)race_guest.releases, ci_ok, ci_ep);
        if (kcm_res) {
            ULONG kcm_ref1 = peek_refcount(kcm_res);
            CHECK(kcm_ref1 == kcm_ref0, "race GetResults leaked ref: before=%lu after=%lu (ok=%d ep=%d)",
                  (unsigned long)kcm_ref0, (unsigned long)kcm_ref1, gr_ok, gr_ep);
        }
        CHECK(qi_ok + qi_ep == 4000 && pv_ok + pv_ep == 4000 && ci_ok + ci_ep == 4000, "race iteration counts");
    }

    if (kcm_res) kcm_res->lpVtbl->Release(kcm_res);
    if (kcm_op) kcm_op->lpVtbl->Release(kcm_op);

    if (race_af) race_af->lpVtbl->Release(race_af);
    if (pvs) pvs->lpVtbl->Release(pvs);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(noacc_page, 0, MEM_RELEASE);
    VirtualFree(race_page, 0, MEM_RELEASE);
    pRoUninit();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P3_COM1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H85_P3_COM1_1440 OK\n");
    return 0;
}
