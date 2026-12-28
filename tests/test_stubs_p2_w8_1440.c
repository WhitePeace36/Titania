/*
 * Regression tests for Slice 4 P2 Stubs Wave 8 (#68-#72) + Sweep 144/145 Core Fixes:
 *   1. src/winrt_net.cpp       (#68): Teredo helpers + ConnectionProfile2::get_WwanConnectionProfileDetails
 *   2. src/atl.cpp             (#69): AxHostWindow::ClientSiteImpl::GetMoniker & RequestNewObjectLayout
 *   3. src/p123_com_classes.cpp(#70): XmlDocument::GetSizeMax stays E_NOTIMPL; PackagerMoniker Save/Load;
 *                                     StdOleLink BindToSource/GetBoundSource/UnbindSource/BindIfRunning/Update
 *                                     + IPersistStorage Save/Load (\1Ole)
 *   4. src/comsvcs.cpp         (#71): IObjectContext::IsInTransaction, IsSecurityEnabled, IsCallerInRole
 *   5. src/webauthn.cpp        (#72 + S144-OPEN-3): UVPA(NULL)->S_OK; ES256/ES384/ES512/RS256/EdDSA
 *   6. src/nls.cpp             (S144-OPEN-4, S144-OPEN-5): x-iv_mathan (0x1007F); EnumTimeFormatsEx transient
 *   7. src/sync.cpp            (S144-OPEN-6, S145-OPEN-1): DuplicateHandle(me,h,me,NULL,DUPLICATE_CLOSE_SOURCE)
 *   8. src/scrollbar.cpp       (S144-OPEN-8): GetScrollInfo/SetScrollInfo(bar=99) -> ERROR_INVALID_PARAMETER (87)
 *   9. src/gdi_text.cpp        (S144-OPEN-9, S145-OPEN-13): GetCharacterPlacementW LastError=0; GetGlyphIndicesW(c=0)->GDI_ERROR
 *  10. src/metafile.cpp        (S145-OPEN-14): GetEnhMetaFileHeader(emf,0,NULL) returns full EMR_HEADER::nSize
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleidl.h>
#include <ocidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== 1. winrt_net (#68) */
static void test_winrt_net(void)
{
    HMODULE hm = LoadLibraryW(L"windows.networking.connectivity.dll");
    CHECK(hm != NULL, "LoadLibraryW(windows.networking.connectivity.dll)");
    if (hm) {
        typedef HRESULT (WINAPI *fn_void)(void);
        typedef HRESULT (WINAPI *fn_acq)(DWORD, HANDLE *);
        typedef HRESULT (WINAPI *fn_rel)(HANDLE);
        fn_void pFix = (fn_void)GetProcAddress(hm, "FixDisabledComponentsForTeredo");
        fn_void pRef = (fn_void)GetProcAddress(hm, "RefreshTeredoClientState");
        fn_acq  pAcq = (fn_acq)GetProcAddress(hm, "TeredoExtAcquireTeredoConsumerHandle");
        fn_rel  pRel = (fn_rel)GetProcAddress(hm, "TeredoExtReleaseTeredoConsumerHandle");
        CHECK(pFix && pFix() == S_OK, "FixDisabledComponentsForTeredo");
        CHECK(pRef && pRef() == S_OK, "RefreshTeredoClientState");
        if (pAcq && pRel) {
            HANDLE th = NULL;
            CHECK(pAcq(0, &th) == S_OK && th != NULL, "TeredoExtAcquireTeredoConsumerHandle");
            CHECK(pRel(th) == S_OK && pRel(th) == E_INVALIDARG, "TeredoExtReleaseTeredoConsumerHandle");
        }
        FreeLibrary(hm);
    }

    /* S145-RP-19: verify NetworkInformation activation + ConnectionProfile2::get_WwanConnectionProfileDetails if a profile exists */
    HMODULE hcb = LoadLibraryW(L"combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *fn_roinit)(int);
        typedef void    (WINAPI *fn_rouninit)(void);
        typedef HRESULT (WINAPI *fn_wcs)(const WCHAR *, UINT32, void **);
        typedef HRESULT (WINAPI *fn_wdel)(void *);
        typedef HRESULT (WINAPI *fn_roaf)(void *, const GUID *, void **);
        fn_roinit pRoInit = (fn_roinit)GetProcAddress(hcb, "RoInitialize");
        fn_rouninit pRoUninit = (fn_rouninit)GetProcAddress(hcb, "RoUninitialize");
        fn_wcs pWcs = (fn_wcs)GetProcAddress(hcb, "WindowsCreateString");
        fn_wdel pWdel = (fn_wdel)GetProcAddress(hcb, "WindowsDeleteString");
        fn_roaf pRoAf = (fn_roaf)GetProcAddress(hcb, "RoGetActivationFactory");
        if (pRoInit && pRoUninit && pWcs && pWdel && pRoAf) {
            static const GUID IID_INetInfoStatics = { 0x5074F851, 0x950D, 0x4165, { 0x9C,0x15,0x36,0x56,0x19,0x48,0x1E,0xEA } };
            static const GUID IID_IConnProfile2   = { 0xE2045145, 0x4C9F, 0x400C, { 0x91,0x50,0x7E,0xC7,0xD6,0xE2,0x88,0x8A } };
            HRESULT rhr = pRoInit(1);
            void *hs = NULL;
            const WCHAR *cn = L"Windows.Networking.Connectivity.NetworkInformation";
            if (pWcs(cn, (UINT32)wcslen(cn), &hs) == S_OK && hs) {
                void *ni = NULL;
                HRESULT hr = pRoAf(hs, &IID_INetInfoStatics, &ni);
                CHECK(hr == S_OK && ni != NULL, "RoGetActivationFactory(NetworkInformation) hr=0x%08lx", (unsigned long)hr);
                if (ni) {
                    typedef HRESULT (WINAPI *fn_get_icp)(void *, void **);
                    typedef ULONG   (WINAPI *fn_rel)(void *);
                    typedef HRESULT (WINAPI *fn_qi)(void *, const GUID *, void **);
                    void **v = *(void ***)ni;
                    void *cp = NULL;
                    hr = ((fn_get_icp)v[7])(ni, &cp);
                    CHECK(hr == S_OK, "GetInternetConnectionProfile hr=0x%08lx", (unsigned long)hr);
                    if (cp) {
                        void *cp2 = NULL;
                        void **cpv = *(void ***)cp;
                        if (((fn_qi)cpv[0])(cp, &IID_IConnProfile2, &cp2) == S_OK && cp2) {
                            typedef HRESULT (WINAPI *fn_get_wwan)(void *, void **);
                            void **v2 = *(void ***)cp2;
                            void *det = (void *)(uintptr_t)0xdead;
                            CHECK(((fn_get_wwan)v2[8])(cp2, &det) == S_OK && det == NULL,
                                  "get_WwanConnectionProfileDetails non-WWAN -> S_OK + NULL");
                            CHECK(((fn_get_wwan)v2[8])(cp2, NULL) == E_POINTER,
                                  "get_WwanConnectionProfileDetails(NULL) -> E_POINTER");
                            ((fn_rel)v2[2])(cp2);
                        }
                        ((fn_rel)cpv[2])(cp);
                    }
                    ((fn_rel)v[2])(ni);
                }
                pWdel(hs);
            }
            if (SUCCEEDED(rhr)) pRoUninit();
        }
        FreeLibrary(hcb);
    }
}

/* ================================================================== 2. atl (#69) */
typedef struct MockAxControl {
    IOleObjectVtbl *ole_vtbl;
    IOleInPlaceObjectVtbl *ipo_vtbl;
    LONG refs;
    IOleClientSite *site;
    int get_extent_calls;
    int set_rects_calls;
    RECT last_pos;
    RECT last_clip;
} MockAxControl;

static MockAxControl *ax_from_ipo(IOleInPlaceObject *p)
{
    return (MockAxControl *)((char *)p - offsetof(MockAxControl, ipo_vtbl));
}

static HRESULT WINAPI mock_ax_qi(MockAxControl *c, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IOleObject)) {
        InterlockedIncrement(&c->refs);
        *out = &c->ole_vtbl;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IOleInPlaceObject)) {
        InterlockedIncrement(&c->refs);
        *out = &c->ipo_vtbl;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mock_ax_ole_qi(IOleObject *s, REFIID r, void **o) { return mock_ax_qi((MockAxControl *)s, r, o); }
static ULONG   WINAPI mock_ax_ole_ar(IOleObject *s) { return (ULONG)InterlockedIncrement(&((MockAxControl *)s)->refs); }
static ULONG   WINAPI mock_ax_ole_rl(IOleObject *s) { return (ULONG)InterlockedDecrement(&((MockAxControl *)s)->refs); }
static HRESULT WINAPI mock_ax_set_site(IOleObject *s, IOleClientSite *cs)
{
    MockAxControl *c = (MockAxControl *)s;
    if (c->site) IOleClientSite_Release(c->site);
    c->site = cs;
    if (cs) IOleClientSite_AddRef(cs);
    return S_OK;
}
static HRESULT WINAPI mock_ax_get_extent(IOleObject *s, DWORD aspect, SIZEL *sz)
{
    (void)aspect;
    MockAxControl *c = (MockAxControl *)s;
    c->get_extent_calls++;
    if (!sz) return E_POINTER;
    sz->cx = 2540; /* 1 inch -> 96 px at 96 DPI */
    sz->cy = 5080; /* 2 inches -> 192 px at 96 DPI */
    return S_OK;
}
static HRESULT WINAPI mock_ax_stub(IOleObject *s) { (void)s; return E_NOTIMPL; }

static HRESULT WINAPI mock_ax_ipo_qi(IOleInPlaceObject *s, REFIID r, void **o) { return mock_ax_qi(ax_from_ipo(s), r, o); }
static ULONG   WINAPI mock_ax_ipo_ar(IOleInPlaceObject *s) { return (ULONG)InterlockedIncrement(&ax_from_ipo(s)->refs); }
static ULONG   WINAPI mock_ax_ipo_rl(IOleInPlaceObject *s) { return (ULONG)InterlockedDecrement(&ax_from_ipo(s)->refs); }
static HRESULT WINAPI mock_ax_set_rects(IOleInPlaceObject *s, LPCRECT pos, LPCRECT clip)
{
    MockAxControl *c = ax_from_ipo(s);
    c->set_rects_calls++;
    if (pos) c->last_pos = *pos;
    if (clip) c->last_clip = *clip;
    return S_OK;
}
static HRESULT WINAPI mock_ax_ipo_stub(IOleInPlaceObject *s) { (void)s; return E_NOTIMPL; }

static IOleObjectVtbl g_mock_ax_ole_vtbl = {
    mock_ax_ole_qi, mock_ax_ole_ar, mock_ax_ole_rl,
    mock_ax_set_site,
    (void *)mock_ax_stub, (void *)mock_ax_stub, (void *)mock_ax_stub,
    (void *)mock_ax_stub, (void *)mock_ax_stub, (void *)mock_ax_stub,
    (void *)mock_ax_stub, (void *)mock_ax_stub, (void *)mock_ax_stub,
    (void *)mock_ax_stub, (void *)mock_ax_stub, (void *)mock_ax_stub,
    (void *)mock_ax_stub, (void *)mock_ax_stub, mock_ax_get_extent,
    (void *)mock_ax_stub, (void *)mock_ax_stub, (void *)mock_ax_stub,
    (void *)mock_ax_stub, (void *)mock_ax_stub
};
static IOleInPlaceObjectVtbl g_mock_ax_ipo_vtbl = {
    mock_ax_ipo_qi, mock_ax_ipo_ar, mock_ax_ipo_rl,
    (void *)mock_ax_ipo_stub, (void *)mock_ax_ipo_stub,
    (void *)mock_ax_ipo_stub, (void *)mock_ax_ipo_stub,
    mock_ax_set_rects, (void *)mock_ax_ipo_stub
};

static void test_atl_request_layout(void)
{
    HMODULE hatl = LoadLibraryW(L"atl.dll");
    CHECK(hatl != NULL, "LoadLibraryW(atl.dll)");
    if (!hatl) return;
    typedef BOOL    (WINAPI *fn_init)(void);
    typedef HRESULT (WINAPI *fn_attach)(IUnknown *, HWND, IUnknown **);
    fn_init   pInit   = (fn_init)GetProcAddress(hatl, "AtlAxWinInit");
    fn_attach pAttach = (fn_attach)GetProcAddress(hatl, "AtlAxAttachControl");
    CHECK(pInit && pAttach, "atl exports");
    if (pInit && pAttach) {
        /* S146-OPEN-7: AtlAxWinInit() returns registered class ATOM (>= 0xC000), not 1 */
        BOOL atom1 = pInit();
        BOOL atom2 = pInit();
        CHECK(atom1 >= 0xC000 && atom1 <= 0xFFFF && atom2 == atom1,
              "AtlAxWinInit returns cached class ATOM (got %d, %d)", (int)atom1, (int)atom2);
        HWND hw = CreateWindowW(L"STATIC", L"axhost", WS_OVERLAPPEDWINDOW, 0, 0, 300, 240, NULL, NULL, NULL, NULL);
        CHECK(hw != NULL, "CreateWindowW for AtlAxAttachControl");
        if (hw) {
            MockAxControl ctrl;
            memset(&ctrl, 0, sizeof ctrl);
            ctrl.ole_vtbl = &g_mock_ax_ole_vtbl;
            ctrl.ipo_vtbl = &g_mock_ax_ipo_vtbl;
            ctrl.refs = 1;
            IUnknown *host_unk = NULL;
            HRESULT hr = pAttach((IUnknown *)&ctrl.ole_vtbl, hw, &host_unk);
            CHECK(hr == S_OK && ctrl.site != NULL, "AtlAxAttachControl hr=0x%08lx site=%p", (unsigned long)hr, (void *)ctrl.site);
            if (ctrl.site) {
                IMoniker *mk = (IMoniker *)(uintptr_t)0xdead;
                /* Win11 26100 (S150-RP-25): GetMoniker & RequestNewObjectLayout return E_NOTIMPL; GetExtent called on attach */
                CHECK(IOleClientSite_GetMoniker(ctrl.site, 1, 1, &mk) == E_NOTIMPL && mk == (IMoniker *)(uintptr_t)0xdead,
                      "ClientSite::GetMoniker -> E_NOTIMPL");
                hr = IOleClientSite_RequestNewObjectLayout(ctrl.site);
                CHECK(hr == E_NOTIMPL, "ClientSite::RequestNewObjectLayout hr=0x%08lx", (unsigned long)hr);
                CHECK(ctrl.get_extent_calls == 1, "GetExtent called on attach (%d)", ctrl.get_extent_calls);
                CHECK(ctrl.set_rects_calls == 0, "SetObjectRects not called (%d)", ctrl.set_rects_calls);
            }
            if (host_unk) IUnknown_Release(host_unk);
            DestroyWindow(hw);
            CHECK(ctrl.site == NULL, "DestroyWindow called SetClientSite(NULL)");
            if (ctrl.site) { IOleClientSite_Release(ctrl.site); ctrl.site = NULL; }
        }
    }
    FreeLibrary(hatl);
}

/* ================================================================== 3. p123_com_classes (#70) */
static const GUID kCLSID_PackagerMoniker = { 0x00000308, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_StdOleLink      = { 0x00000300, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_XMLDocument     = { 0xCFC399AF, 0xD876, 0x11D0, { 0x9C,0x10,0x00,0xC0,0x4F,0xC9,0x9C,0x8E } };

typedef struct MockTarget {
    IUnknownVtbl *vtbl;
    LONG refs;
} MockTarget;
static HRESULT WINAPI mt_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((MockTarget *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mt_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockTarget *)s)->refs); }
static ULONG WINAPI mt_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockTarget *)s)->refs); }
static IUnknownVtbl g_mt_vtbl = { mt_qi, mt_ar, mt_rl };

typedef struct MockBindMoniker {
    IMonikerVtbl *vtbl;
    LONG refs;
    IUnknown *target;
    BOOL running;
    int bind_calls;
    IOleLink *clear_on_bind;
    void *raw_bound;
} MockBindMoniker;
static HRESULT WINAPI mbm_qi(IMoniker *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMoniker) || IsEqualIID(r, &IID_IPersistStream) || IsEqualIID(r, &IID_IPersist)) {
        InterlockedIncrement(&((MockBindMoniker *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mbm_ar(IMoniker *s) { return (ULONG)InterlockedIncrement(&((MockBindMoniker *)s)->refs); }
static ULONG WINAPI mbm_rl(IMoniker *s) { return (ULONG)InterlockedDecrement(&((MockBindMoniker *)s)->refs); }
static HRESULT WINAPI mbm_bind(IMoniker *s, IBindCtx *bc, IMoniker *left, REFIID riid, void **out)
{
    (void)bc; (void)left; (void)riid;
    MockBindMoniker *m = (MockBindMoniker *)s;
    m->bind_calls++;
    if (!out) return E_POINTER;
    if (m->clear_on_bind) IOleLink_SetSourceMoniker(m->clear_on_bind, NULL, &CLSID_NULL);
    if (m->raw_bound) { *out = m->raw_bound; return S_OK; }
    if (!m->target) { *out = NULL; return E_FAIL; }
    IUnknown_AddRef(m->target);
    *out = m->target;
    return S_OK;
}
static HRESULT WINAPI mbm_is_running(IMoniker *s, IBindCtx *bc, IMoniker *l, IMoniker *n)
{
    (void)bc; (void)l; (void)n;
    return ((MockBindMoniker *)s)->running ? S_OK : S_FALSE;
}
static HRESULT WINAPI mbm_stub(IMoniker *s) { (void)s; return E_NOTIMPL; }
static IMonikerVtbl g_mbm_vtbl = {
    mbm_qi, mbm_ar, mbm_rl,
    (void *)mbm_stub, (void *)mbm_stub, (void *)mbm_stub, (void *)mbm_stub, (void *)mbm_stub,
    mbm_bind, (void *)mbm_stub, (void *)mbm_stub, (void *)mbm_stub, (void *)mbm_stub,
    (void *)mbm_stub, (void *)mbm_stub, mbm_is_running,
    (void *)mbm_stub, (void *)mbm_stub, (void *)mbm_stub, (void *)mbm_stub,
    (void *)mbm_stub, (void *)mbm_stub, (void *)mbm_stub
};

static void test_p123_com_classes(void)
{
    /* XmlDocument::IPersistStreamInit::GetSizeMax stays E_NOTIMPL (Win11 26100 parity) */
    IPersistStreamInit *xpsi = NULL;
    if (CoCreateInstance(&kCLSID_XMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStreamInit, (void **)&xpsi) == S_OK && xpsi) {
        ULARGE_INTEGER sz; sz.QuadPart = 0;
        CHECK(IPersistStreamInit_GetSizeMax(xpsi, &sz) == E_NOTIMPL, "XMLDocument GetSizeMax == E_NOTIMPL");
        IPersistStreamInit_Release(xpsi);
    }

    /* PackagerMonikerObj: Load/Save/GetSizeMax/GetDisplayName round-trip */
    IMoniker *pm1 = NULL, *pm2 = NULL;
    CHECK(CoCreateInstance(&kCLSID_PackagerMoniker, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&pm1) == S_OK && pm1,
          "CoCreateInstance(PackagerMoniker 1)");
    CHECK(CoCreateInstance(&kCLSID_PackagerMoniker, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&pm2) == S_OK && pm2,
          "CoCreateInstance(PackagerMoniker 2)");
    if (pm1 && pm2) {
        IStream *stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
        if (stm) {
            /* Win11 26100 (S150-RP-27): Empty stream Load fails with STG_E_READFAULT */
            CHECK(IMoniker_Load(pm1, stm) == STG_E_READFAULT, "PackagerMoniker Load(empty) -> STG_E_READFAULT");
            CHECK(IMoniker_Load(pm1, NULL) == E_INVALIDARG, "PackagerMoniker Load(NULL)");
            CHECK(IMoniker_Save(pm1, NULL, TRUE) == E_INVALIDARG, "PackagerMoniker Save(NULL)");
            /* Write CFileMoniker-compatible PackagerMoniker stream, Load into pm1, Save, Load into pm2 */
            const WCHAR custom[] = L"MyPkgItem";
            const char custom_a[] = "MyPkgItem";
            UINT32 wchars = (UINT32)wcslen(custom);
            ULONG wr = 0;
            LARGE_INTEGER zero = {0};
            {
                WORD cAnti = 0, endSrv = 0xFFFFu, ver = 0xDEADu, key = 3u;
                DWORD cbAnsi = (DWORD)sizeof(custom_a), cbUni = wchars * 2u, ext = cbUni + 6u;
                BYTE res20[20] = {0};
                IStream_Write(stm, &cAnti, 2, &wr);
                IStream_Write(stm, &cbAnsi, 4, &wr);
                IStream_Write(stm, custom_a, cbAnsi, &wr);
                IStream_Write(stm, &endSrv, 2, &wr);
                IStream_Write(stm, &ver, 2, &wr);
                IStream_Write(stm, res20, 20, &wr);
                IStream_Write(stm, &ext, 4, &wr);
                IStream_Write(stm, &cbUni, 4, &wr);
                IStream_Write(stm, &key, 2, &wr);
                IStream_Write(stm, custom, cbUni, &wr);
            }
            IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
            CHECK(IMoniker_Load(pm1, stm) == S_OK, "PackagerMoniker Load(custom)");
            LPOLESTR dn1 = NULL;
            CHECK(IMoniker_GetDisplayName(pm1, NULL, NULL, &dn1) == S_OK && dn1 && wcscmp(dn1, custom) == 0,
                  "PackagerMoniker GetDisplayName after Load");
            if (dn1) CoTaskMemFree(dn1);
            ULARGE_INTEGER smax = {0};
            CHECK(IMoniker_GetSizeMax(pm1, &smax) == S_OK && smax.QuadPart == 57 + wchars * 3,
                  "PackagerMoniker GetSizeMax=%llu", (unsigned long long)smax.QuadPart);
            IStream *stm2 = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm2) == S_OK && stm2, "CreateStreamOnHGlobal 2");
            if (stm2) {
                CHECK(IMoniker_Save(pm1, stm2, TRUE) == S_OK, "PackagerMoniker Save");
                IStream_Seek(stm2, zero, STREAM_SEEK_SET, NULL);
                CHECK(IMoniker_Load(pm2, stm2) == S_OK, "PackagerMoniker Load(saved)");
                LPOLESTR dn2 = NULL;
                CHECK(IMoniker_GetDisplayName(pm2, NULL, NULL, &dn2) == S_OK && dn2 && wcscmp(dn2, custom) == 0,
                      "PackagerMoniker round-trip GetDisplayName");
                if (dn2) CoTaskMemFree(dn2);
                IStream_Release(stm2);
            }
            /* Truncated stream fails with STG_E_READFAULT */
            IStream *stm_bad = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &stm_bad) == S_OK && stm_bad) {
                UINT32 big = 10;
                IStream_Write(stm_bad, &big, sizeof big, &wr);
                IStream_Seek(stm_bad, zero, STREAM_SEEK_SET, NULL);
                CHECK(IMoniker_Load(pm1, stm_bad) == STG_E_READFAULT, "PackagerMoniker Load(truncated) -> STG_E_READFAULT");
                IStream_Release(stm_bad);
            }
            /* R1 Must-Fix 1: 0x7FFFFFFFu wchars must not wrap 32-bit size_t or pre-allocate 4 GiB */
            IStream *stm_ovf = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &stm_ovf) == S_OK && stm_ovf) {
                UINT32 huge = 0x7FFFFFFFu;
                IStream_Write(stm_ovf, &huge, sizeof huge, &wr);
                IStream_Seek(stm_ovf, zero, STREAM_SEEK_SET, NULL);
                HRESULT ohr = IMoniker_Load(pm1, stm_ovf);
                CHECK(ohr == STG_E_READFAULT || ohr == E_OUTOFMEMORY, "PackagerMoniker Load(0x7FFFFFFF) hr=0x%08lx", (unsigned long)ohr);
                IStream_Release(stm_ovf);
            }
            IStream_Release(stm);
        }
    }
    if (pm1) IMoniker_Release(pm1);
    if (pm2) IMoniker_Release(pm2);

    /* StdOleLinkObj: BindToSource/GetBoundSource/UnbindSource/BindIfRunning/Update + IPersistStorage Save/Load */
    IOleLink *ol = NULL;
    CHECK(CoCreateInstance(&kCLSID_StdOleLink, NULL, CLSCTX_INPROC_SERVER, &IID_IOleLink, (void **)&ol) == S_OK && ol,
          "CoCreateInstance(StdOleLink)");
    if (ol) {
        IUnknown *bound = (IUnknown *)(uintptr_t)0xdead;
        /* Win11 26100 (S150-RP-26): BindToSource without moniker returns E_FAIL */
        CHECK(IOleLink_BindToSource(ol, 0, NULL) == E_FAIL, "BindToSource without moniker");
        CHECK(IOleLink_GetBoundSource(ol, &bound) == E_FAIL && bound == NULL, "GetBoundSource unbound");

        MockTarget tgt = { &g_mt_vtbl, 1 };
        MockBindMoniker mk = { &g_mbm_vtbl, 1, (IUnknown *)&tgt, TRUE, 0, NULL, NULL };
        CHECK(IOleLink_SetSourceMoniker(ol, (IMoniker *)&mk, &CLSID_NULL) == S_OK, "SetSourceMoniker");
        CHECK(IOleLink_BindToSource(ol, 0, NULL) == S_OK && mk.bind_calls == 1, "BindToSource bound");
        bound = NULL;
        CHECK(IOleLink_GetBoundSource(ol, &bound) == S_OK && bound == (IUnknown *)&tgt, "GetBoundSource returns target");
        if (bound) IUnknown_Release(bound);
        CHECK(IOleLink_UnbindSource(ol) == S_OK, "UnbindSource");
        CHECK(IOleLink_GetBoundSource(ol, &bound) == E_FAIL && bound == NULL, "GetBoundSource after UnbindSource");
        CHECK(IOleLink_BindIfRunning(ol) == S_OK && mk.bind_calls == 2, "BindIfRunning binds running moniker");
        bound = NULL;
        CHECK(IOleLink_GetBoundSource(ol, &bound) == S_OK && bound == (IUnknown *)&tgt, "GetBoundSource after BindIfRunning");
        if (bound) IUnknown_Release(bound);
        CHECK(IOleLink_UnbindSource(ol) == S_OK, "UnbindSource 2");
        /* Win11 26100 (S150-RP-26): Update on non-IOleObject target returns OLE_E_NOTRUNNING after binding */
        CHECK(IOleLink_Update(ol, NULL) == OLE_E_NOTRUNNING && mk.bind_calls == 3, "Update non-IOleObject -> OLE_E_NOTRUNNING");
        CHECK(IOleLink_SetSourceMoniker(ol, NULL, &CLSID_NULL) == S_OK, "clear source moniker");
        CHECK(tgt.refs == 1 && mk.refs == 1, "StdOleLink refcounts clean tgt=%ld mk=%ld", tgt.refs, mk.refs);

        /* R1 Must-Fix 2a: invalid guest pointer returned by BindToObject is rejected cleanly without fault */
        {
            MockBindMoniker bad_mk = { &g_mbm_vtbl, 1, NULL, FALSE, 0, NULL, (void *)(uintptr_t)0x1000 };
            CHECK(IOleLink_SetSourceMoniker(ol, (IMoniker *)&bad_mk, &CLSID_NULL) == S_OK, "SetSourceMoniker(bad_bound)");
            CHECK(IOleLink_BindToSource(ol, 0, NULL) == OLE_E_CANT_BINDTOSOURCE, "BindToSource(invalid bound ptr) -> CANT_BIND");
            bound = (IUnknown *)(uintptr_t)0xdead;
            CHECK(IOleLink_GetBoundSource(ol, &bound) == E_FAIL && bound == NULL, "GetBoundSource after invalid bound");
            CHECK(IOleLink_SetSourceMoniker(ol, NULL, &CLSID_NULL) == S_OK, "clear bad_mk");
            CHECK(bad_mk.refs == 1, "bad_mk refs clean (%ld)", bad_mk.refs);
        }

        /* R1 Must-Fix 2b: reentrant SetSourceMoniker(NULL) inside BindToObject must not install stale bound_src */
        {
            MockBindMoniker re_mk = { &g_mbm_vtbl, 1, (IUnknown *)&tgt, FALSE, 0, ol, NULL };
            CHECK(IOleLink_SetSourceMoniker(ol, (IMoniker *)&re_mk, &CLSID_NULL) == S_OK, "SetSourceMoniker(reentrant)");
            CHECK(IOleLink_BindToSource(ol, 0, NULL) == OLE_E_CANT_BINDTOSOURCE, "BindToSource stale moniker -> CANT_BIND");
            bound = (IUnknown *)(uintptr_t)0xdead;
            CHECK(IOleLink_GetBoundSource(ol, &bound) == E_FAIL && bound == NULL, "GetBoundSource after stale bind");
            CHECK(tgt.refs == 1 && re_mk.refs == 1, "reentrant bind refcounts clean tgt=%ld mk=%ld", tgt.refs, re_mk.refs);
        }

        /* IPersistStorage Save/Load round-trip with real CreateItemMoniker + StgCreateDocfile */
        IPersistStorage *ps1 = NULL;
        CHECK(IOleLink_QueryInterface(ol, &IID_IPersistStorage, (void **)&ps1) == S_OK && ps1, "QI IPersistStorage");
        if (ps1) {
            WCHAR tmp_dir[MAX_PATH], stg_path[MAX_PATH];
            GetTempPathW(MAX_PATH, tmp_dir);
            wsprintfW(stg_path, L"%sstg_p2w8_%lu.stg", tmp_dir, (unsigned long)GetCurrentProcessId());
            IStorage *stg = NULL;
            HRESULT hr = StgCreateDocfile(stg_path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
            CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
            if (stg) {
                IMoniker *item_mk = NULL;
                CHECK(CreateItemMoniker(L"!", L"Sheet1", &item_mk) == S_OK && item_mk, "CreateItemMoniker");
                CHECK(IOleLink_SetSourceMoniker(ol, item_mk, &kCLSID_PackagerMoniker) == S_OK, "SetSourceMoniker(item)");
                CHECK(IOleLink_SetSourceDisplayName(ol, L"Sheet1!R1C1") == S_OK, "SetSourceDisplayName");
                CHECK(IOleLink_SetUpdateOptions(ol, 3 /* OLEUPDATE_ONCALL */) == S_OK, "SetUpdateOptions(ONCALL)");
                CHECK(IPersistStorage_IsDirty(ps1) == S_OK, "StdOleLink IsDirty before Save");
                CHECK(IPersistStorage_Save(ps1, stg, TRUE) == S_OK, "StdOleLink Save");
                CHECK(IPersistStorage_IsDirty(ps1) == S_FALSE, "StdOleLink IsDirty after Save");

                IOleLink *ol2 = NULL;
                IPersistStorage *ps2 = NULL;
                CHECK(CoCreateInstance(&kCLSID_StdOleLink, NULL, CLSCTX_INPROC_SERVER, &IID_IOleLink, (void **)&ol2) == S_OK && ol2,
                      "CoCreateInstance(StdOleLink 2)");
                if (ol2 && IOleLink_QueryInterface(ol2, &IID_IPersistStorage, (void **)&ps2) == S_OK && ps2) {
                    CHECK(IPersistStorage_Load(ps2, stg) == S_OK, "StdOleLink Load");
                    DWORD opt = 0;
                    CHECK(IOleLink_GetUpdateOptions(ol2, &opt) == S_OK && opt == 3, "loaded update_opt=%lu", (unsigned long)opt);
                    LPOLESTR disp = NULL;
                    /* Win11 26100 (S150-RP-26): GetSourceDisplayName derives from source moniker */
                    CHECK(IOleLink_GetSourceDisplayName(ol2, &disp) == S_OK && disp && wcscmp(disp, L"!Sheet1") == 0,
                          "loaded src_display from moniker");
                    if (disp) CoTaskMemFree(disp);
                    IMoniker *lmk = NULL;
                    CHECK(IOleLink_GetSourceMoniker(ol2, &lmk) == S_OK && lmk != NULL, "loaded src_moniker");
                    if (lmk) {
                        CHECK(IMoniker_IsEqual(lmk, item_mk) == S_OK, "loaded moniker equals saved item moniker");
                        IMoniker_Release(lmk);
                    }
                    /* Win11 26100 (S150-RP-26): InitNew after Load returns CO_E_ALREADYINITIALIZED without clearing moniker */
                    CHECK(IPersistStorage_InitNew(ps2, stg) == CO_E_ALREADYINITIALIZED, "StdOleLink InitNew after Load");
                    lmk = NULL;
                    CHECK(IOleLink_GetSourceMoniker(ol2, &lmk) == S_OK && lmk != NULL, "failed InitNew kept moniker");
                    if (lmk) IMoniker_Release(lmk);

                    /* R1 Must-Fix 1: \1Ole header with disp_chars = 0x7FFFFFFFu must return E_OUTOFMEMORY without wrap */
                    IStream *ole_stm = NULL;
                    static const WCHAR kOleName[] = { 1, 'O', 'l', 'e', 0 };
                    if (IStorage_CreateStream(stg, kOleName, STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_CREATE, 0, 0, &ole_stm) == S_OK && ole_stm) {
                        struct { uint32_t ver, flags, upd, r0, r1; GUID clsid; uint32_t disp_chars; } ovf_hdr;
                        memset(&ovf_hdr, 0, sizeof ovf_hdr);
                        ovf_hdr.ver = 0x02000001u; ovf_hdr.flags = 1u; ovf_hdr.upd = 1u; ovf_hdr.disp_chars = 0x7FFFFFFFu;
                        ULONG wr2 = 0;
                        IStream_Write(ole_stm, &ovf_hdr, sizeof ovf_hdr, &wr2);
                        IStream_Release(ole_stm);
                        HRESULT ohr = IPersistStorage_Load(ps2, stg);
                        CHECK(ohr == STG_E_READFAULT || ohr == E_OUTOFMEMORY, "StdOleLink Load(0x7FFFFFFF disp_chars) hr=0x%08lx", (unsigned long)ohr);
                    }
                    IPersistStorage_Release(ps2);
                }
                if (ol2) IOleLink_Release(ol2);
                if (item_mk) IMoniker_Release(item_mk);
                IStorage_Release(stg);
                DeleteFileW(stg_path);
            }
            IPersistStorage_Release(ps1);
        }
        IOleLink_Release(ol);
    }
}

/* ================================================================== 4. comsvcs (#71) */
static const GUID kCLSID_CServiceConfig             = { 0xecabb0c8, 0x7f19, 0x11d2, { 0x97,0x8e,0x00,0x00,0xf8,0x75,0x7e,0x2a } };
static const GUID kIID_IServiceTransactionConfig    = { 0x59f4c2a3, 0xd3d7, 0x4a31, { 0xb6,0xe4,0x6a,0xb3,0x17,0x7c,0x50,0xb9 } };

typedef struct IObjectContext_t IObjectContext_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IObjectContext_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IObjectContext_t *);
    ULONG   (WINAPI *Release)(IObjectContext_t *);
    HRESULT (WINAPI *CreateInstance)(IObjectContext_t *, REFCLSID, REFIID, void **);
    HRESULT (WINAPI *SetComplete)(IObjectContext_t *);
    HRESULT (WINAPI *SetAbort)(IObjectContext_t *);
    HRESULT (WINAPI *EnableCommit)(IObjectContext_t *);
    HRESULT (WINAPI *DisableCommit)(IObjectContext_t *);
    BOOL    (WINAPI *IsInTransaction)(IObjectContext_t *);
    BOOL    (WINAPI *IsSecurityEnabled)(IObjectContext_t *);
    HRESULT (WINAPI *IsCallerInRole)(IObjectContext_t *, WCHAR *, BOOL *);
} IObjectContext_Vtbl_t;
struct IObjectContext_t { IObjectContext_Vtbl_t *lpVtbl; };

typedef struct IServiceTxCfg_t IServiceTxCfg_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IServiceTxCfg_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IServiceTxCfg_t *);
    ULONG   (WINAPI *Release)(IServiceTxCfg_t *);
    HRESULT (WINAPI *ConfigureTransaction)(IServiceTxCfg_t *, int);
    HRESULT (WINAPI *IsolationLevel)(IServiceTxCfg_t *, int);
    HRESULT (WINAPI *TransactionTimeout)(IServiceTxCfg_t *, ULONG);
    HRESULT (WINAPI *BringYourOwnTransaction)(IServiceTxCfg_t *, const WCHAR *);
    HRESULT (WINAPI *NewTransactionDescription)(IServiceTxCfg_t *, const WCHAR *);
    HRESULT (WINAPI *ConfigureBYOT)(IServiceTxCfg_t *, IUnknown *);
} IServiceTxCfg_Vtbl_t;
struct IServiceTxCfg_t { IServiceTxCfg_Vtbl_t *lpVtbl; };

static void test_comsvcs(void)
{
    HMODULE hcs = LoadLibraryW(L"comsvcs.dll");
    CHECK(hcs != NULL, "LoadLibraryW(comsvcs.dll)");
    if (!hcs) return;
    typedef HRESULT (WINAPI *fn_enter)(IUnknown *);
    typedef void    (WINAPI *fn_leave)(IUnknown *);
    typedef HRESULT (WINAPI *fn_getctx)(void **);
    fn_enter  pEnter  = (fn_enter)GetProcAddress(hcs, "CoEnterServiceDomain");
    fn_leave  pLeave  = (fn_leave)GetProcAddress(hcs, "CoLeaveServiceDomain");
    fn_getctx pGetCtx = (fn_getctx)GetProcAddress(hcs, "GetObjectContext");
    CHECK(pEnter && pLeave && pGetCtx, "comsvcs exports");
    if (!pEnter || !pLeave || !pGetCtx) { FreeLibrary(hcs); return; }

    /* Default config: not transactional, security off */
    IServiceTxCfg_t *cfg_def = NULL, *cfg_tx = NULL, *cfg_inh = NULL;
    CHECK(CoCreateInstance(&kCLSID_CServiceConfig, NULL, CLSCTX_INPROC_SERVER, &kIID_IServiceTransactionConfig, (void **)&cfg_def) == S_OK && cfg_def,
          "CServiceConfig QI IServiceTransactionConfig");
    CHECK(CoCreateInstance(&kCLSID_CServiceConfig, NULL, CLSCTX_INPROC_SERVER, &kIID_IServiceTransactionConfig, (void **)&cfg_tx) == S_OK && cfg_tx,
          "CServiceConfig tx");
    CHECK(CoCreateInstance(&kCLSID_CServiceConfig, NULL, CLSCTX_INPROC_SERVER, &kIID_IServiceTransactionConfig, (void **)&cfg_inh) == S_OK && cfg_inh,
          "CServiceConfig inh");
    if (cfg_def && cfg_tx && cfg_inh) {
        CHECK(cfg_tx->lpVtbl->ConfigureTransaction(cfg_tx, 99) == E_INVALIDARG, "ConfigureTransaction(99) -> E_INVALIDARG");
        CHECK(cfg_tx->lpVtbl->ConfigureTransaction(cfg_tx, 3 /* CSC_NewTransaction */) == S_OK, "ConfigureTransaction(NewTx)");
        CHECK(cfg_inh->lpVtbl->ConfigureTransaction(cfg_inh, 1 /* CSC_IfContainerIsTransactional */) == S_OK, "ConfigureTransaction(Inherit)");

        CHECK(pEnter((IUnknown *)cfg_def) == S_OK, "Enter default domain");
        IObjectContext_t *oc = NULL;
        CHECK(pGetCtx((void **)&oc) == S_OK && oc, "GetObjectContext default");
        if (oc) {
            CHECK(oc->lpVtbl->IsInTransaction(oc) == FALSE, "default IsInTransaction == FALSE");
            CHECK(oc->lpVtbl->IsSecurityEnabled(oc) == FALSE, "default IsSecurityEnabled == FALSE");
            BOOL in_role = FALSE;
            /* Win11 26100 (S150-RP-28): IsCallerInRole returns TRUE when IsSecurityEnabled() == FALSE */
            CHECK(oc->lpVtbl->IsCallerInRole(oc, L"Users", &in_role) == S_OK && in_role == TRUE, "default IsCallerInRole(Users) == TRUE");

            /* Enter transactional nested domain: Win11 26100 (Wave F13 #53) outer oc keeps
             * its captured non-tx domain while fresh GetObjectContext inside cfg_tx is TRUE. */
            CHECK(pEnter((IUnknown *)cfg_tx) == S_OK, "Enter tx domain");
            CHECK(oc->lpVtbl->IsInTransaction(oc) == FALSE, "outer oc stays FALSE inside nested tx");
            IObjectContext_t *oc_tx = NULL;
            CHECK(pGetCtx((void **)&oc_tx) == S_OK && oc_tx, "GetObjectContext inside tx");
            if (oc_tx) {
                CHECK(oc_tx->lpVtbl->IsInTransaction(oc_tx) == TRUE, "tx IsInTransaction == TRUE");
                oc_tx->lpVtbl->Release(oc_tx);
            }

            /* Nested IfContainerIsTransactional inherits TRUE for fresh context; outer oc stays FALSE */
            CHECK(pEnter((IUnknown *)cfg_inh) == S_OK, "Enter inherit domain");
            CHECK(oc->lpVtbl->IsInTransaction(oc) == FALSE, "outer oc stays FALSE inside nested inherit");
            IObjectContext_t *oc_inh = NULL;
            CHECK(pGetCtx((void **)&oc_inh) == S_OK && oc_inh, "GetObjectContext inside inherit");
            if (oc_inh) {
                CHECK(oc_inh->lpVtbl->IsInTransaction(oc_inh) == TRUE, "inherited IsInTransaction == TRUE");
                oc_inh->lpVtbl->Release(oc_inh);
            }
            pLeave(NULL);

            /* Win11 26100 (S150-RP-28): ImpersonateSelf does not enable COM+ security; NULL out -> E_INVALIDARG */
            CHECK(ImpersonateSelf(SecurityImpersonation), "ImpersonateSelf");
            CHECK(oc->lpVtbl->IsSecurityEnabled(oc) == FALSE, "impersonated IsSecurityEnabled == FALSE");
            in_role = FALSE;
            CHECK(oc->lpVtbl->IsCallerInRole(oc, L"Everyone", &in_role) == S_OK && in_role == TRUE, "IsCallerInRole(Everyone) == TRUE");
            CHECK(oc->lpVtbl->IsCallerInRole(oc, L"Everyone", NULL) == E_INVALIDARG, "IsCallerInRole(NULL out) == E_INVALIDARG");
            CHECK(RevertToSelf(), "RevertToSelf");
            CHECK(oc->lpVtbl->IsSecurityEnabled(oc) == FALSE, "post-RevertToSelf IsSecurityEnabled == FALSE");

            pLeave(NULL); /* leave tx */
            CHECK(oc->lpVtbl->IsInTransaction(oc) == FALSE, "restored default IsInTransaction == FALSE");
            oc->lpVtbl->Release(oc);
        }
        pLeave(NULL); /* leave default */
    }
    if (cfg_def) cfg_def->lpVtbl->Release(cfg_def);
    if (cfg_tx)  cfg_tx->lpVtbl->Release(cfg_tx);
    if (cfg_inh) cfg_inh->lpVtbl->Release(cfg_inh);
    FreeLibrary(hcs);
}

/* ================================================================== 5. webauthn (#72 + S144-OPEN-3) */
typedef struct { DWORD dwVersion; const WCHAR *pwszId; const WCHAR *pwszName; const WCHAR *pwszIcon; } WA_RP_INFO_;
typedef struct { DWORD dwVersion; DWORD cbId; BYTE *pbId; const WCHAR *pwszName; const WCHAR *pwszIcon; const WCHAR *pwszDisplayName; } WA_USER_INFO_;
typedef struct { DWORD dwVersion; DWORD cbClientDataJSON; BYTE *pbClientDataJSON; const WCHAR *pwszHashAlgId; } WA_CLIENT_DATA_;
typedef struct { DWORD dwVersion; const WCHAR *pwszCredentialType; LONG lAlg; } WA_COSE_PARAM_;
typedef struct { DWORD cCredentialParameters; WA_COSE_PARAM_ *pCredentialParameters; } WA_COSE_PARAMS_;
typedef struct { DWORD dwVersion; DWORD cbId; BYTE *pbId; const WCHAR *pwszCredentialType; } WA_CRED_;
typedef struct { DWORD cCredentials; WA_CRED_ *pCredentials; } WA_CREDS_;
typedef struct { const WCHAR *id; DWORD cb; void *pv; } WA_EXT_;
typedef struct { DWORD c; WA_EXT_ *p; } WA_EXTS_;
typedef struct {
    DWORD dwVersion; DWORD dwTimeoutMilliseconds; WA_CREDS_ CredentialList; WA_EXTS_ Extensions;
    DWORD dwAuthenticatorAttachment; DWORD dwUserVerificationRequirement; DWORD dwFlags;
} WA_ASSERT_OPTS_V1_;
typedef struct {
    DWORD dwVersion; const WCHAR *pwszFormatType;
    DWORD cbAuthenticatorData; BYTE *pbAuthenticatorData;
    DWORD cbAttestation; BYTE *pbAttestation;
    DWORD dwAttestationDecodeType; void *pvAttestationDecode;
    DWORD cbAttestationObject; BYTE *pbAttestationObject;
    DWORD cbCredentialId; BYTE *pbCredentialId;
    WA_EXTS_ Extensions; DWORD dwUsedTransport; BOOL bEpAtt; BOOL bLargeBlobSupported; BOOL bResidentKey;
} WA_ATTEST_;
typedef struct {
    DWORD dwVersion;
    DWORD cbAuthenticatorData; BYTE *pbAuthenticatorData;
    DWORD cbSignature; BYTE *pbSignature;
    WA_CRED_ Credential;
    DWORD cbUserId; BYTE *pbUserId;
    WA_EXTS_ Extensions; DWORD cbCredLargeBlob; BYTE *pbCredLargeBlob; DWORD dwCredLargeBlobStatus;
} WA_ASSERT_;

static void test_webauthn(void)
{
    HMODULE hwa = LoadLibraryW(L"webauthn.dll");
    CHECK(hwa != NULL, "LoadLibraryW(webauthn.dll)");
    if (!hwa) return;

    typedef HRESULT (WINAPI *fn_uvpa)(BOOL *);
    typedef HRESULT (WINAPI *fn_make)(HWND, const WA_RP_INFO_ *, const WA_USER_INFO_ *, const WA_COSE_PARAMS_ *, const WA_CLIENT_DATA_ *, const void *, WA_ATTEST_ **);
    typedef HRESULT (WINAPI *fn_assert)(HWND, const WCHAR *, const WA_CLIENT_DATA_ *, const void *, WA_ASSERT_ **);
    typedef void    (WINAPI *fn_free_att)(WA_ATTEST_ *);
    typedef void    (WINAPI *fn_free_as)(WA_ASSERT_ *);
    typedef HRESULT (WINAPI *fn_del)(DWORD, const BYTE *);

    fn_uvpa     pUvpa = (fn_uvpa)GetProcAddress(hwa, "WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable");
    fn_make     pMake = (fn_make)GetProcAddress(hwa, "WebAuthNAuthenticatorMakeCredential");
    fn_assert   pAsrt = (fn_assert)GetProcAddress(hwa, "WebAuthNAuthenticatorGetAssertion");
    fn_free_att pFAtt = (fn_free_att)GetProcAddress(hwa, "WebAuthNFreeCredentialAttestation");
    fn_free_as  pFAs  = (fn_free_as)GetProcAddress(hwa, "WebAuthNFreeAssertion");
    fn_del      pDel  = (fn_del)GetProcAddress(hwa, "WebAuthNDeletePlatformCredential");
    CHECK(pUvpa && pMake && pAsrt && pFAtt && pFAs && pDel, "webauthn exports");
    if (!pUvpa || !pMake || !pAsrt || !pFAtt || !pFAs || !pDel) { FreeLibrary(hwa); return; }

    /* S144-OPEN-3: NULL pbAvailable returns S_OK */
    CHECK(pUvpa(NULL) == S_OK, "WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(NULL) == S_OK");

    SetEnvironmentVariableW(L"TITANIA_WEBAUTHN_PLATFORM", L"1");
    BOOL avail = FALSE;
    CHECK(pUvpa(&avail) == S_OK && avail == TRUE, "platform authenticator enabled");

    const char *cjson = "{\"type\":\"webauthn.create\",\"challenge\":\"dGVzdA\",\"origin\":\"https://p2w8.test\"}";
    const char *ajson = "{\"type\":\"webauthn.get\",\"challenge\":\"dGVzdA\",\"origin\":\"https://p2w8.test\"}";
    WA_CLIENT_DATA_ ccd = { 1, (DWORD)strlen(cjson), (BYTE *)cjson, L"SHA-256" };
    WA_CLIENT_DATA_ acd = { 1, (DWORD)strlen(ajson), (BYTE *)ajson, L"SHA-256" };

    HWND hwnd = GetDesktopWindow();

    /* Unsupported algorithm fails with NTE_NOT_SUPPORTED */
    {
        WA_RP_INFO_ rp = { 1, L"p2w8-unsup.test", L"Unsup", NULL };
        BYTE uid[] = { 1, 2, 3 };
        WA_USER_INFO_ us = { 1, sizeof uid, uid, L"u", NULL, L"U" };
        WA_COSE_PARAM_ cp = { 1, L"public-key", -999 };
        WA_COSE_PARAMS_ cps = { 1, &cp };
        WA_ATTEST_ *att = NULL;
        CHECK(pMake(hwnd, &rp, &us, &cps, &ccd, NULL, &att) == (HRESULT)0x80090029u && att == NULL,
              "MakeCredential unsupported alg -> NTE_NOT_SUPPORTED");
    }

    /* All 5 supported COSE algorithms: ES256 (-7), ES384 (-35), ES512 (-36), RS256 (-257), EdDSA (-8) */
    const struct { LONG alg; const WCHAR *rpid; DWORD min_sig; DWORD max_sig; const char *name; } algs[] = {
        { -7,   L"p2w8-es256.test",  64,  74, "ES256" },
        { -35,  L"p2w8-es384.test",  96, 106, "ES384" },
        { -36,  L"p2w8-es512.test", 128, 142, "ES512" },
        { -257, L"p2w8-rs256.test", 256, 256, "RS256" },
        { -8,   L"p2w8-eddsa.test",  64,  64, "EdDSA" },
    };
    for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        WA_RP_INFO_ rp = { 1, algs[i].rpid, L"P2W8", NULL };
        BYTE uid[4] = { (BYTE)(i + 1), 0xAA, 0xBB, 0xCC };
        WA_USER_INFO_ us = { 1, sizeof uid, uid, L"user", NULL, L"User" };
        /* Include an unsupported alg first to verify preference fallback picks algs[i].alg */
        WA_COSE_PARAM_ cp[2] = { { 1, L"public-key", -999 }, { 1, L"public-key", algs[i].alg } };
        WA_COSE_PARAMS_ cps = { 2, cp };
        WA_ATTEST_ *att = NULL;
        HRESULT hr = pMake(hwnd, &rp, &us, &cps, &ccd, NULL, &att);
        CHECK(hr == S_OK && att != NULL && att->cbCredentialId == 32 && att->cbAuthenticatorData > 55,
              "MakeCredential(%s) hr=0x%08lx", algs[i].name, (unsigned long)hr);
        if (att) {
            BYTE cid[32];
            memcpy(cid, att->pbCredentialId, 32);
            WA_CRED_ allow = { 1, 32, cid, L"public-key" };
            WA_ASSERT_OPTS_V1_ aopts;
            memset(&aopts, 0, sizeof aopts);
            aopts.dwVersion = 1;
            aopts.CredentialList.cCredentials = 1;
            aopts.CredentialList.pCredentials = &allow;
            WA_ASSERT_ *as = NULL;
            hr = pAsrt(hwnd, algs[i].rpid, &acd, &aopts, &as);
            CHECK(hr == S_OK && as != NULL && as->cbSignature >= algs[i].min_sig && as->cbSignature <= algs[i].max_sig,
                  "GetAssertion(%s) hr=0x%08lx sig_len=%lu (want %lu..%lu)",
                  algs[i].name, (unsigned long)hr, as ? (unsigned long)as->cbSignature : 0ul,
                  (unsigned long)algs[i].min_sig, (unsigned long)algs[i].max_sig);
            if (as) pFAs(as);
            CHECK(pDel(32, cid) == S_OK, "DeletePlatformCredential(%s)", algs[i].name);
            pFAtt(att);
        }
    }
    SetEnvironmentVariableW(L"TITANIA_WEBAUTHN_PLATFORM", NULL);
    FreeLibrary(hwa);
}

/* ================================================================== 6. nls (S144-OPEN-4 & 5) */
static int g_fmt_cnt = 0;
static BOOL CALLBACK enum_time_cb(LPWSTR fmt, LPARAM lp) { (void)fmt; (void)lp; g_fmt_cnt++; return FALSE; }
static BOOL CALLBACK enum_date_cb(LPWSTR fmt, CALID cal, LPARAM lp) { (void)fmt; (void)cal; (void)lp; g_fmt_cnt++; return FALSE; }
static BOOL CALLBACK enum_cal_cb(LPWSTR info, CALID cal, LPWSTR res, LPARAM lp) { (void)info; (void)cal; (void)res; (void)lp; g_fmt_cnt++; return FALSE; }

static void test_nls(void)
{
    /* S144-OPEN-4: x-iv_mathan == 0x1007F */
    CHECK(LocaleNameToLCID(L"x-iv_mathan", 0) == 0x1007Fu, "LocaleNameToLCID(x-iv_mathan)=0x%lx",
          (unsigned long)LocaleNameToLCID(L"x-iv_mathan", 0));
    CHECK(LocaleNameToLCID(L"X-IV_MATHAN", 0) == 0x1007Fu, "LocaleNameToLCID(X-IV_MATHAN)");
    CHECK(IsValidLocaleName(L"x-iv_mathan") == TRUE, "IsValidLocaleName(x-iv_mathan)");
    CHECK(IsValidLocale(0x1007Fu, LCID_INSTALLED) == TRUE, "IsValidLocale(0x1007F)");
    WCHAR buf[64] = {0};
    CHECK(LCIDToLocaleName(0x1007Fu, buf, 64, 0) > 0 && wcscmp(buf, L"x-iv_mathan") == 0,
          "LCIDToLocaleName(0x1007F)='%ls'", buf);
    buf[0] = 0;
    CHECK(GetLocaleInfoEx(L"x-iv_mathan", LOCALE_SNAME, buf, 64) > 0 && wcscmp(buf, L"x-iv_mathan") == 0,
          "GetLocaleInfoEx(x-iv_mathan, LOCALE_SNAME)='%ls'", buf);

    /* S144-OPEN-5: EnumTimeFormatsEx (+ siblings) transient BCP-47 fallback */
    g_fmt_cnt = 0;
    SetLastError(0x55AA);
    CHECK(EnumTimeFormatsEx(enum_time_cb, L"zz-ZZ-invalid", 0, 0) && g_fmt_cnt == 1 && GetLastError() == 0x55AA,
          "EnumTimeFormatsEx(zz-ZZ-invalid) transient");
    SetLastError(0x55AA);
    CHECK(!EnumTimeFormatsEx(enum_time_cb, L"xx-INVALID", 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "EnumTimeFormatsEx(xx-INVALID) rejected");
    g_fmt_cnt = 0;
    CHECK(EnumDateFormatsExEx(enum_date_cb, L"zz-ZZ-invalid", DATE_SHORTDATE, 0) && g_fmt_cnt == 1,
          "EnumDateFormatsExEx(zz-ZZ-invalid) transient");
    g_fmt_cnt = 0;
    CHECK(EnumCalendarInfoExEx(enum_cal_cb, L"zz-ZZ-invalid", CAL_GREGORIAN, NULL, CAL_SSHORTDATE, 0) && g_fmt_cnt == 1,
          "EnumCalendarInfoExEx(zz-ZZ-invalid) transient");
}

/* ================================================================== 7. sync (S144-OPEN-6 & S145-OPEN-1) */
static DWORD WINAPI dummy_thr(void *p) { (void)p; return 0; }

static void check_dup_cs_null(const char *kind, HANDLE h)
{
    HANDLE me = GetCurrentProcess();
    DWORD info = 0;
    CHECK(h != NULL && h != INVALID_HANDLE_VALUE, "create %s", kind);
    if (!h || h == INVALID_HANDLE_VALUE) return;
    SetLastError(0xBEEF);
    CHECK(DuplicateHandle(me, h, me, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE) && GetLastError() == 0xBEEF,
          "Dup(me, %s, me, NULL, CLOSE_SOURCE)", kind);
    CHECK(GetHandleInformation(h, &info), "%s stayed alive after CLOSE_SOURCE", kind);
    SetLastError(0xBEEF);
    CHECK(DuplicateHandle(me, h, me, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS) && GetLastError() == 0xBEEF,
          "Dup(me, %s, me, NULL, CLOSE_SOURCE|SAME_ACCESS)", kind);
    CHECK(GetHandleInformation(h, &info), "%s stayed alive after CLOSE_SOURCE|SAME_ACCESS", kind);
    /* Only hTargetProcess == NULL closes h */
    SetLastError(0xBEEF);
    CHECK(DuplicateHandle(me, h, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE) && GetLastError() == 0xBEEF,
          "Dup(me, %s, NULL, NULL, CLOSE_SOURCE)", kind);
    SetLastError(0);
    CHECK(!GetHandleInformation(h, &info) && GetLastError() == ERROR_INVALID_HANDLE,
          "%s closed by hTargetProcess==NULL", kind);
}

static void test_sync_dup_close_source(void)
{
    check_dup_cs_null("Event",   CreateEventW(NULL, TRUE, FALSE, NULL));
    check_dup_cs_null("Mutex",   CreateMutexW(NULL, FALSE, NULL));
    check_dup_cs_null("File",    CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL));
    check_dup_cs_null("Section", CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL));
    HANDLE th = CreateThread(NULL, 0, dummy_thr, NULL, 0, NULL);
    if (th) WaitForSingleObject(th, 5000);
    check_dup_cs_null("Thread",  th);
    HANDLE hp = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &hp, PROCESS_ALL_ACCESS, FALSE, 0);
    check_dup_cs_null("Process", hp);
}

/* ================================================================== 8. scrollbar (S144-OPEN-8) */
static void test_scrollbar(void)
{
    HWND hw = CreateWindowW(L"STATIC", L"sb", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowW for scrollbar");
    if (!hw) return;
    SCROLLINFO si;
    memset(&si, 0, sizeof si);
    si.cbSize = sizeof si;
    si.fMask = SIF_ALL;
    SetLastError(0xdead);
    CHECK(!GetScrollInfo(hw, 99, &si) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetScrollInfo(bar=99) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0xdead);
    CHECK(!GetScrollInfo(hw, -1, &si) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetScrollInfo(bar=-1) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0xdead);
    CHECK(!GetScrollInfo(hw, SB_VERT, &si) && GetLastError() == ERROR_NO_SCROLLBARS,
          "GetScrollInfo(SB_VERT no scrollbar) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0xdead);
    CHECK(SetScrollInfo(hw, 99, &si, FALSE) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetScrollInfo(bar=99) gle=%lu", (unsigned long)GetLastError());
    DestroyWindow(hw);
}

/* ================================================================== 9. gdi_text (S144-OPEN-9 & S145-OPEN-13) */
static void test_gdi_text(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    /* S144-OPEN-9: GetCharacterPlacementW clears LastError = 0 on success */
    GCP_RESULTSW gcp;
    UINT order[16];
    memset(&gcp, 0, sizeof gcp);
    gcp.lStructSize = sizeof gcp;
    gcp.lpOrder = order;
    gcp.nGlyphs = 16;
    SetLastError(0x12345678u);
    DWORD r = GetCharacterPlacementW(dc, L"Hello", 5, 0, &gcp, 0);
    CHECK(r != 0 && GetLastError() == 0, "GetCharacterPlacementW r=0x%lx gle=%lu",
          (unsigned long)r, (unsigned long)GetLastError());

    /* S145-OPEN-13 & S146-OPEN-10: GetGlyphIndicesW(c=0)->GDI_ERROR/kept; GetGlyphIndicesA(c=0)->0/kept; GetGlyphIndicesA(NULL)->GDI_ERROR/87 */
    WORD gi[8] = {0};
    SetLastError(0x55AA);
    CHECK(GetGlyphIndicesW(dc, L"", 0, gi, 0) == GDI_ERROR && GetLastError() == 0x55AA,
          "GetGlyphIndicesW(c=0) -> GDI_ERROR/kept");
    CHECK(GetGlyphIndicesW(dc, L"ABC", 3, gi, 0) == 3, "GetGlyphIndicesW(ABC) == 3");
    SetLastError(0x55AA);
    CHECK(GetGlyphIndicesA(dc, "", 0, gi, 0) == 0 && GetLastError() == 0x55AA,
          "GetGlyphIndicesA(c=0) == 0/kept");
    SetLastError(0x55AA);
    CHECK(GetGlyphIndicesA(NULL, "AB", 2, gi, 0) == GDI_ERROR && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetGlyphIndicesA(NULL hdc) -> GDI_ERROR/87 (gle=%lu)", (unsigned long)GetLastError());
    SetLastError(0x55AA);
    CHECK(GetGlyphIndicesA(dc, "AB", 2, NULL, 0) == GDI_ERROR && GetLastError() == 0x55AA,
          "GetGlyphIndicesA(NULL out) -> GDI_ERROR/kept (gle=%lu)", (unsigned long)GetLastError());

    DeleteDC(dc);
}

/* ================================================================== 10. metafile (S145-OPEN-14) */
static void test_metafile_header(void)
{
    RECT frame = { 0, 0, 1000, 1000 };
    /* 18 WCHARs: "Titania\0TestDesc\0\0" -> 36 bytes -> 108 + 36 = 144 */
    HDC rec = CreateEnhMetaFileW(NULL, NULL, &frame, L"Titania\0TestDesc\0");
    CHECK(rec != NULL, "CreateEnhMetaFileW with desc");
    if (rec) {
        MoveToEx(rec, 0, 0, NULL);
        LineTo(rec, 10, 10);
        HENHMETAFILE emf = CloseEnhMetaFile(rec);
        CHECK(emf != NULL, "CloseEnhMetaFile");
        if (emf) {
            UINT sz = GetEnhMetaFileHeader(emf, 0, NULL);
            CHECK(sz == 144, "GetEnhMetaFileHeader(0, NULL) with desc = %u (want 144)", sz);
            ENHMETAHEADER eh;
            memset(&eh, 0, sizeof eh);
            CHECK(GetEnhMetaFileHeader(emf, sizeof eh, &eh) == sizeof eh && eh.nSize == 144 && eh.nDescription == 18,
                  "GetEnhMetaFileHeader(sizeof, &eh) nSize=%lu nDesc=%lu",
                  (unsigned long)eh.nSize, (unsigned long)eh.nDescription);
            DeleteEnhMetaFile(emf);
        }
    }
    /* Without description: full EMR_HEADER::nSize == 108 */
    HDC rec2 = CreateEnhMetaFileW(NULL, NULL, &frame, NULL);
    if (rec2) {
        MoveToEx(rec2, 0, 0, NULL);
        LineTo(rec2, 5, 5);
        HENHMETAFILE emf2 = CloseEnhMetaFile(rec2);
        if (emf2) {
            CHECK(GetEnhMetaFileHeader(emf2, 0, NULL) == sizeof(ENHMETAHEADER), "EMF without desc == 108");
            DeleteEnhMetaFile(emf2);
        }
    }
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    test_winrt_net();
    test_atl_request_layout();
    test_p123_com_classes();
    test_comsvcs();
    test_webauthn();
    test_nls();
    test_sync_dup_close_source();
    test_scrollbar();
    test_gdi_text();
    test_metafile_header();
    CoUninitialize();

    if (g_fails) {
        printf("TEST_STUBS_P2_W8_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_STUBS_P2_W8_1440 OK\n");
    return 0;
}
