/*
 * test_h32_p0_dshow_ctf_1440.c — Bug Hunt 29/30/31/32 DShow / MSCTF / MSHTML / Script regression test
 * (dual-arch x86_64 & i386):
 *   1. msctf (H31-WGD-02 P0, H29-CMC-04, H32-UNIFY-02):
 *      - ITfLangBarItemMgr::AdviseItemsSink & UnadviseItemsSink reentrant last-ref Release() (CtfSelfPin)
 *      - UnadviseItemsSink snapshot of pdwCookie across guest Release() mutation
 *      - Non-executable vtable slot rejected by tt_code_callable (no NX crash)
 *      - TfObjEnum::Next (EnumItems) reentrant last-ref Release() (CtfSelfPin)
 *   2. mshtml_dom (H32-SC-04 P1):
 *      - O(N) normalize() collapsing 4,000 alternating empty + non-empty text nodes
 *      - O(N+M) batch DocumentFragment insertBefore & replaceChild, outerHTML, insertAdjacentHTML, removeNode(FALSE)
 *      - Pre-parsed multi-clause querySelectorAll over 2,000+ elements
 *   3. dshow_classes (H32-AV-02, H32-AV-04, H29-CMC-01/03/07, H30-GUM-02, H31-MIS-03/05):
 *      - WmpPlaylistArrayImpl::Item read-only out pointer (post-writeback TOCTOU fix) & valid path
 *      - WmpOleObjectTearOff::Close reentrant last-ref Release() (owner_ pin)
 *      - DmoWrapperPersistStreamTearOff::Load reentrant last-ref Release() (owner_ pin)
 *      - MediaStreamFilter::Run & SupportSeeking reentrant last-ref Release() (this pin + AppCall/slot probes)
 *      - SeekingPassThru::Init with bad/non-exec ConnectedTo vtable slot (safe probe, no crash)
 *      - MediaStreamFilter::WaitUntil + TerminateThread clean waiter unlink & shutdown
 *   4. p2_web_mshtml_classes (H32-AV-06, H30-NSCS-03, H30-NSCS-09):
 *      - ResProtocol::ParseUrl(PARSE_SECURITY_URL) with >MAX_PATH (>300 chars) path (RH-2 dynamic growth)
 *      - AboutProtocol::Start + Read + HttpProtocol::Abort with guest sink
 *      - HTMLDocument IPersistHistory::SaveHistory with guest IStream
 *   5. p2_web_script_classes (H32-UNIFY-02, H31-CSW-03, H31-MIS-05, H31-MIS-12):
 *      - FileSystemObject::GetSpecialFolder(TemporaryFolder) with TEMP > 1024 chars (RH-2 dynamic growth)
 *      - ActiveScript JScript & VBScript lifecycle (SetScriptSite, AddNamedItem, ParseScriptText,
 *        STARTED -> INITIALIZED -> UNINITIALIZED -> SetScriptSite -> STARTED -> CLOSED) exercising
 *        tt::ComBoxNode-backed ComBox, WeakGlobalScope::lock(), and BoxVec/CallRefs SEH hygiene
 *      - ScriptControl language switch JScript -> VBScript (close_engine & put_Language)
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef HRESULT (WINAPI *fn_QI)(void *, REFIID, void **);
typedef ULONG   (WINAPI *fn_AddRef)(void *);
typedef ULONG   (WINAPI *fn_Release)(void *);
static ULONG com_addref(void *p) { return p ? ((fn_AddRef)(*(void ***)p)[1])(p) : 0; }
static ULONG com_rel(void *p)    { return p ? ((fn_Release)(*(void ***)p)[2])(p) : 0; }
static HRESULT com_qi(void *p, const GUID *iid, void **out) {
    return ((fn_QI)(*(void ***)p)[0])(p, iid, out);
}

/* =========================================================================
 * GUIDs
 * ========================================================================= */
static const GUID MY_CLSID_TF_LangBarItemMgr =
    { 0xb9931692, 0xa2b3, 0x4fab, { 0xbf, 0x33, 0x9e, 0xc6, 0xf9, 0xfb, 0x96, 0xac } };
static const GUID MY_IID_ITfLangBarItemMgr =
    { 0xba468c55, 0x9956, 0x4fb1, { 0xa5, 0x9d, 0x52, 0xa7, 0xdd, 0x7c, 0xc6, 0xaa } };
static const GUID MY_CLSID_TF_ThreadMgr =
    { 0x529a9e6b, 0x6587, 0x4f23, { 0xab, 0x9e, 0x9c, 0x7d, 0x68, 0x3e, 0x3c, 0x50 } };
static const GUID MY_IID_ITfThreadMgr =
    { 0xaa80e801, 0x2021, 0x11d2, { 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e } };
static const GUID MY_IID_ITfContextComposition =
    { 0xd40c8aae, 0xac92, 0x4fc7, { 0x9a, 0x11, 0x0e, 0xe0, 0xe2, 0x3a, 0xa3, 0x9b } };

static const GUID MY_CLSID_HTMLDocument =
    { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
static const GUID MY_IID_IHTMLDocument2 =
    { 0x332C4425, 0x26CB, 0x11D0, { 0xB4, 0x83, 0x00, 0xC0, 0x4F, 0xD9, 0x01, 0x19 } };
static const GUID MY_IID_IHTMLDocument3 =
    { 0x3050F485, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };
static const GUID MY_IID_IPersistHistory =
    { 0x91A565C1, 0xE38F, 0x11D0, { 0x94, 0xBF, 0x00, 0xA0, 0xC9, 0x05, 0x5C, 0xBF } };
static const GUID MY_IID_IHTMLElement =
    { 0x3050F1FF, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };
static const GUID MY_IID_IHTMLElement4 =
    { 0x3050F80F, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };
static const GUID MY_IID_IHTMLDOMNode =
    { 0x3050F5DA, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };

static const GUID MY_CLSID_WindowsMediaPlayer =
    { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6 } };
static const GUID MY_IID_IWMPPlayer =
    { 0x6bf52a4f, 0x394a, 0x11d3, { 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6 } };
static const GUID MY_IID_IOleObject =
    { 0x00000112, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_IOleClientSite =
    { 0x00000118, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static const GUID MY_CLSID_DMOWrapperFilter =
    { 0x94297043, 0xbd82, 0x4dfd, { 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20 } };
static const GUID MY_IID_IPersistStream =
    { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_ISequentialStream =
    { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };

static const GUID MY_CLSID_MediaStreamFilter =
    { 0x49c47ce0, 0x9ba4, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const GUID MY_IID_IMediaStreamFilter =
    { 0xbebe595e, 0x9a6f, 0x11d0, { 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d } };
static const GUID MY_IID_IPin =
    { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID MY_IID_IMediaSeeking =
    { 0x36b73880, 0xc2c8, 0x11cf, { 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60 } };

static const GUID MY_CLSID_SeekingPassThru =
    { 0x060af76c, 0x68dd, 0x11d0, { 0x8f, 0xc1, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d } };
static const GUID MY_IID_ISeekingPassThru =
    { 0x36b73883, 0xc2c8, 0x11cf, { 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60 } };

static const GUID MY_CLSID_ResProtocol =
    { 0x3050F3BC, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };
static const GUID MY_CLSID_AboutProtocol =
    { 0x3050F406, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };
static const GUID MY_CLSID_HttpProtocol =
    { 0x79EAC9E2, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };
static const GUID MY_IID_IInternetProtocol =
    { 0x79EAC9E4, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };
static const GUID MY_IID_IInternetProtocolInfo =
    { 0x79EAC9EC, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };

static const GUID MY_CLSID_FileSystemObject =
    { 0x0D43FE01, 0xF093, 0x11CF, { 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28 } };
static const GUID MY_IID_IFileSystem =
    { 0x0AB5A3D0, 0xE5B6, 0x11D0, { 0xAB, 0xF5, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0 } };
static const GUID MY_CLSID_JScript =
    { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
static const GUID MY_CLSID_VBScript =
    { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const GUID MY_IID_IActiveScript =
    { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const GUID MY_IID_IActiveScriptSite =
    { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const GUID MY_IID_IActiveScriptParse =
    { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID MY_IID_IActiveScriptParse =
    { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif
static const GUID MY_CLSID_ScriptControl =
    { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };
static const GUID MY_IID_IScriptControl =
    { 0x0E59F1D3, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };

/* =========================================================================
 * IDispatch helpers (for MSHTML / WMP / ScriptControl)
 * ========================================================================= */
static HRESULT disp_get_id(IDispatch *d, const WCHAR *name, DISPID *id)
{
    LPOLESTR nm = (LPOLESTR)name;
    return IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, 0x0409, id);
}

static HRESULT disp_invoke_args(IDispatch *d, const WCHAR *name, WORD flags,
                                VARIANT *args_rev, UINT nargs, VARIANT *out)
{
    DISPID id = 0;
    HRESULT hr = disp_get_id(d, name, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp;
    memset(&dp, 0, sizeof(dp));
    dp.rgvarg = args_rev;
    dp.cArgs = nargs;
    DISPID propput = DISPID_PROPERTYPUT;
    if (flags == DISPATCH_PROPERTYPUT) {
        dp.rgdispidNamedArgs = &propput;
        dp.cNamedArgs = 1;
    }
    if (out) VariantInit(out);
    return IDispatch_Invoke(d, id, &IID_NULL, 0x0409, flags, &dp, out, NULL, NULL);
}

static HRESULT disp_get(IDispatch *d, const WCHAR *name, VARIANT *out)
{
    return disp_invoke_args(d, name, DISPATCH_PROPERTYGET, NULL, 0, out);
}

static HRESULT disp_put_bstr(IDispatch *d, const WCHAR *name, const WCHAR *s)
{
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_BSTR;
    v.bstrVal = SysAllocString(s);
    HRESULT hr = disp_invoke_args(d, name, DISPATCH_PROPERTYPUT, &v, 1, NULL);
    VariantClear(&v);
    return hr;
}

static HRESULT disp_call0(IDispatch *d, const WCHAR *name, VARIANT *out)
{
    return disp_invoke_args(d, name, DISPATCH_METHOD, NULL, 0, out);
}

static HRESULT disp_call1_bstr(IDispatch *d, const WCHAR *name, const WCHAR *s, VARIANT *out)
{
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_BSTR;
    v.bstrVal = SysAllocString(s);
    HRESULT hr = disp_invoke_args(d, name, DISPATCH_METHOD, &v, 1, out);
    VariantClear(&v);
    return hr;
}

static HRESULT disp_call1_disp(IDispatch *d, const WCHAR *name, IDispatch *arg, VARIANT *out)
{
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_DISPATCH;
    v.pdispVal = arg;
    if (arg) IDispatch_AddRef(arg);
    HRESULT hr = disp_invoke_args(d, name, DISPATCH_METHOD, &v, 1, out);
    VariantClear(&v);
    return hr;
}

/* =========================================================================
 * 1. MSCTF: H31-WGD-02 (CtfSelfPin UAF) + H29-CMC-04 + H32-UNIFY-02
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    int addrefs;
    int releases;
    void *drop_target_on_addref;
    void *drop_target_on_release;
    DWORD *mutate_cookie_ptr;
    GUID item_guid;
} GuestCtfObj;

static HRESULT WINAPI gctf_qi(GuestCtfObj *self, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    self->refs++;
    *out = self;
    return S_OK;
}
static ULONG WINAPI gctf_addref(GuestCtfObj *self)
{
    self->addrefs++;
    if (self->drop_target_on_addref) {
        void *t = self->drop_target_on_addref;
        self->drop_target_on_addref = NULL;
        com_rel(t);
    }
    return (ULONG)(++self->refs);
}
static ULONG WINAPI gctf_release(GuestCtfObj *self)
{
    self->releases++;
    if (self->mutate_cookie_ptr) {
        /* Mutate caller's cookie array mid-UnadviseItemsSink to verify snapshotting */
        *self->mutate_cookie_ptr = 0xDEADBEEFu;
        self->mutate_cookie_ptr = NULL;
    }
    if (self->drop_target_on_release) {
        void *t = self->drop_target_on_release;
        self->drop_target_on_release = NULL;
        com_rel(t);
    }
    return (ULONG)(--self->refs);
}
static HRESULT WINAPI gctf_on_update(GuestCtfObj *self, DWORD flags) { (void)self; (void)flags; return S_OK; }
static HRESULT WINAPI gctf_get_info(GuestCtfObj *self, void *info)
{
    if (!info) return E_INVALIDARG;
    /* TF_LANGBARITEMINFO: CLSID (16) + GUID guidItem (16) + DWORD dwStyle + ULONG ulSort + WCHAR szDescription[32] */
    memset(info, 0, 104);
    memcpy((BYTE *)info + 16, &self->item_guid, sizeof(GUID));
    return S_OK;
}
static HRESULT WINAPI gctf_get_status(GuestCtfObj *self, DWORD *st) { (void)self; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI gctf_show(GuestCtfObj *self, BOOL f) { (void)self; (void)f; return S_OK; }
static HRESULT WINAPI gctf_tooltip(GuestCtfObj *self, BSTR *b) { (void)self; if (b) *b = NULL; return S_OK; }

static void *g_ctf_sink_vtbl[] = { (void *)gctf_qi, (void *)gctf_addref, (void *)gctf_release, (void *)gctf_on_update };
static void *g_ctf_item_vtbl[] = { (void *)gctf_qi, (void *)gctf_addref, (void *)gctf_release,
                                   (void *)gctf_get_info, (void *)gctf_get_status, (void *)gctf_show, (void *)gctf_tooltip };

typedef struct {
    void **vtbl;
    LONG refs;
    void *ctx;
    GuestCtfObj *ok_sink;
    int ran;
} GuestCtfEditSession;

static HRESULT WINAPI gctf_on_comp_term(GuestCtfObj *self, DWORD ec, void *comp)
{ (void)self; (void)ec; (void)comp; return S_OK; }
static void *g_ctf_comp_sink_vtbl[] = {
    (void *)gctf_qi, (void *)gctf_addref, (void *)gctf_release, (void *)gctf_on_comp_term
};

static HRESULT WINAPI ges_qi(GuestCtfEditSession *s, REFIID riid, void **out)
{ (void)riid; if (!out) return E_POINTER; s->refs++; *out = s; return S_OK; }
static ULONG WINAPI ges_addref(GuestCtfEditSession *s) { return (ULONG)(++s->refs); }
static ULONG WINAPI ges_release(GuestCtfEditSession *s) { return (ULONG)(--s->refs); }
static HRESULT WINAPI ges_do_edit(GuestCtfEditSession *s, DWORD ec)
{
    typedef HRESULT (WINAPI *fn_GetStart)(void *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_StartComp)(void *, DWORD, void *, void *, void **);
    s->ran++;
    void *rng = NULL;
    void *cc = NULL;
    HRESULT hr = ((fn_GetStart)(*(void ***)s->ctx)[7])(s->ctx, ec, &rng);
    CHECK(hr == S_OK && rng != NULL, "ITfContext::GetStart hr=0x%lx", (unsigned long)hr);
    hr = com_qi(s->ctx, &MY_IID_ITfContextComposition, &cc);
    CHECK(hr == S_OK && cc != NULL, "QI ITfContextComposition hr=0x%lx", (unsigned long)hr);
    if (rng && cc) {
        void *null_slot3_vtbl[4] = { (void *)gctf_qi, (void *)gctf_addref, (void *)gctf_release, NULL };
        GuestCtfObj bad_sink;
        memset(&bad_sink, 0, sizeof(bad_sink));
        bad_sink.vtbl = null_slot3_vtbl;
        bad_sink.refs = 1;
        void *comp = (void *)(uintptr_t)0x1234;
        hr = ((fn_StartComp)(*(void ***)cc)[3])(cc, ec, rng, &bad_sink, &comp);
        CHECK(hr == E_INVALIDARG && comp == NULL && bad_sink.addrefs == 0,
              "StartComposition rejects NULL slot 3 sink hr=0x%lx comp=%p addrefs=%d",
              (unsigned long)hr, comp, bad_sink.addrefs);

        comp = NULL;
        hr = ((fn_StartComp)(*(void ***)cc)[3])(cc, ec, rng, s->ok_sink, &comp);
        CHECK(hr == S_OK && comp != NULL && s->ok_sink->addrefs >= 1,
              "StartComposition accepts valid sink hr=0x%lx", (unsigned long)hr);
        if (comp) {
            typedef HRESULT (WINAPI *fn_EndComp)(void *, DWORD);
            ((fn_EndComp)(*(void ***)comp)[6])(comp, ec);
            com_rel(comp);
        }
    }
    if (cc) com_rel(cc);
    if (rng) com_rel(rng);
    return S_OK;
}
static void *g_ctf_es_vtbl[] = { (void *)ges_qi, (void *)ges_addref, (void *)ges_release, (void *)ges_do_edit };

static void test_msctf_p0(void)
{
    typedef HRESULT (WINAPI *fn_EnumItems)(void *, void **);
    typedef HRESULT (WINAPI *fn_AddItem)(void *, void *);
    typedef HRESULT (WINAPI *fn_AdviseItemSink)(void *, void *, DWORD *, const GUID *);
    typedef HRESULT (WINAPI *fn_AdviseItemsSink)(void *, ULONG, void **, const GUID *, DWORD *);
    typedef HRESULT (WINAPI *fn_UnadviseItemsSink)(void *, ULONG, DWORD *);
    typedef HRESULT (WINAPI *fn_EnumNext)(void *, ULONG, void **, ULONG *);

    /* 1a. AdviseItemsSink & UnadviseItemsSink reentrant last-ref Release() */
    void *mgr = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_TF_LangBarItemMgr, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_ITfLangBarItemMgr, &mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance TF_LangBarItemMgr hr=0x%lx", (unsigned long)hr);
    if (mgr) {
        void **vt = *(void ***)mgr;
        fn_AdviseItemSink pAdviseOne = (fn_AdviseItemSink)vt[7];
        fn_AdviseItemsSink pAdviseMany = (fn_AdviseItemsSink)vt[13];
        fn_UnadviseItemsSink pUnadviseMany = (fn_UnadviseItemsSink)vt[14];

        /* Non-executable vtable slot rejected cleanly by tt_code_callable (H32-UNIFY-02) */
        BYTE *nx_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(nx_page != NULL, "VirtualAlloc nx_page");
        if (nx_page) {
            void *fake_vtbl[4] = { nx_page, nx_page, nx_page, nx_page };
            struct { void **vtbl; } fake_obj = { fake_vtbl };
            GUID g0 = { 0x1001, 1, 1, { 1, 2, 3, 4, 5, 6, 7, 8 } };
            DWORD ck = 0;
            HRESULT nhr = pAdviseOne(mgr, &fake_obj, &ck, &g0);
            CHECK(FAILED(nhr), "AdviseItemSink with NX vtable rejected safely hr=0x%lx", (unsigned long)nhr);
            VirtualFree(nx_page, 0, MEM_RELEASE);
        }

        /* AdviseItemsSink where sink[0]->AddRef drops caller's last ref on mgr! */
        GuestCtfObj s0, s1;
        memset(&s0, 0, sizeof(s0));
        memset(&s1, 0, sizeof(s1));
        s0.vtbl = g_ctf_sink_vtbl; s0.refs = 1;
        s1.vtbl = g_ctf_sink_vtbl; s1.refs = 1;
        s0.drop_target_on_addref = mgr; /* Drops caller's ONLY ref during item 0! */

        void *sinks[2] = { &s0, &s1 };
        GUID guids[2] = {
            { 0x2001, 1, 1, { 1, 0, 0, 0, 0, 0, 0, 1 } },
            { 0x2002, 1, 1, { 1, 0, 0, 0, 0, 0, 0, 2 } }
        };
        DWORD cookies[2] = { 0, 0 };
        /* Keep an extra ref only via a separate check? No: drop_target_on_addref drops the ONLY ref!
         * If CtfSelfPin is missing, mgr is freed right after AdviseItemSink(s0) returns and i=1 crashes UAF.
         * With CtfSelfPin, mgr stays alive through i=1 and frees cleanly on ~CtfSelfPin! */
        hr = pAdviseMany(mgr, 2, sinks, guids, cookies);
        CHECK(hr == S_OK && cookies[0] != 0 && cookies[1] != 0,
              "AdviseItemsSink reentrant last-ref drop hr=0x%lx c0=%lu c1=%lu",
              (unsigned long)hr, (unsigned long)cookies[0], (unsigned long)cookies[1]);
        /* Because mgr's last ref was dropped, ~CtfSelfPin destroyed mgr and released both sinks! */
        CHECK(s0.refs == 1 && s1.refs == 1, "AdviseItemsSink sinks balanced after mgr destruction (%ld,%ld)",
              (long)s0.refs, (long)s1.refs);
    }

    /* 1b. UnadviseItemsSink reentrant last-ref Release() + cookie array snapshotting */
    mgr = NULL;
    hr = CoCreateInstance(&MY_CLSID_TF_LangBarItemMgr, NULL, CLSCTX_INPROC_SERVER,
                          &MY_IID_ITfLangBarItemMgr, &mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance TF_LangBarItemMgr #2");
    if (mgr) {
        void **vt = *(void ***)mgr;
        fn_AdviseItemsSink pAdviseMany = (fn_AdviseItemsSink)vt[13];
        fn_UnadviseItemsSink pUnadviseMany = (fn_UnadviseItemsSink)vt[14];

        GuestCtfObj s0, s1;
        memset(&s0, 0, sizeof(s0));
        memset(&s1, 0, sizeof(s1));
        s0.vtbl = g_ctf_sink_vtbl; s0.refs = 1;
        s1.vtbl = g_ctf_sink_vtbl; s1.refs = 1;
        void *sinks[2] = { &s0, &s1 };
        GUID guids[2] = {
            { 0x2003, 1, 1, { 2, 0, 0, 0, 0, 0, 0, 1 } },
            { 0x2004, 1, 1, { 2, 0, 0, 0, 0, 0, 0, 2 } }
        };
        DWORD cookies[2] = { 0, 0 };
        hr = pAdviseMany(mgr, 2, sinks, guids, cookies);
        CHECK(hr == S_OK && s0.refs == 2 && s1.refs == 2, "AdviseItemsSink #2 ok");

        /* During UnadviseItemsSink: s0->Release() drops caller's last ref on mgr AND corrupts cookies[1] */
        s0.drop_target_on_release = mgr;
        s0.mutate_cookie_ptr = &cookies[1];
        hr = pUnadviseMany(mgr, 2, cookies);
        CHECK(hr == S_OK, "UnadviseItemsSink reentrant last-ref drop hr=0x%lx", (unsigned long)hr);
        CHECK(s0.refs == 1 && s1.refs == 1, "UnadviseItemsSink snapshotted cookie[1] and released both (%ld,%ld)",
              (long)s0.refs, (long)s1.refs);
    }

    /* 1c. TfObjEnum::Next reentrant last-ref Release() */
    mgr = NULL;
    hr = CoCreateInstance(&MY_CLSID_TF_LangBarItemMgr, NULL, CLSCTX_INPROC_SERVER,
                          &MY_IID_ITfLangBarItemMgr, &mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance TF_LangBarItemMgr #3");
    if (mgr) {
        void **vt = *(void ***)mgr;
        fn_EnumItems pEnumItems = (fn_EnumItems)vt[3];
        fn_AddItem pAddItem = (fn_AddItem)vt[5];

        GuestCtfObj it0, it1;
        memset(&it0, 0, sizeof(it0));
        memset(&it1, 0, sizeof(it1));
        it0.vtbl = g_ctf_item_vtbl; it0.refs = 1; it0.item_guid = (GUID){ 0x3001, 1, 1, { 3, 0, 0, 0, 0, 0, 0, 1 } };
        it1.vtbl = g_ctf_item_vtbl; it1.refs = 1; it1.item_guid = (GUID){ 0x3002, 1, 1, { 3, 0, 0, 0, 0, 0, 0, 2 } };
        CHECK(pAddItem(mgr, &it0) == S_OK && pAddItem(mgr, &it1) == S_OK, "AddItem 2 items");

        void *en = NULL;
        hr = pEnumItems(mgr, &en);
        CHECK(hr == S_OK && en != NULL, "EnumItems hr=0x%lx", (unsigned long)hr);
        if (en) {
            it0.drop_target_on_addref = en; /* Drops caller's ONLY ref on enumerator during Next item 0! */
            void *got_items[2] = { NULL, NULL };
            ULONG got = 0;
            fn_EnumNext pNext = (fn_EnumNext)(*(void ***)en)[4];
            hr = pNext(en, 2, got_items, &got);
            CHECK(hr == S_OK && got == 2 && got_items[0] == &it0 && got_items[1] == &it1,
                  "TfObjEnum::Next reentrant last-ref drop hr=0x%lx got=%lu", (unsigned long)hr, (unsigned long)got);
            if (got_items[0]) com_rel(got_items[0]);
            if (got_items[1]) com_rel(got_items[1]);
        }
        com_rel(mgr);
        CHECK(it0.refs == 1 && it1.refs == 1, "TfObjEnum items balanced (%ld,%ld)", (long)it0.refs, (long)it1.refs);
    }

    /* 1d. StartComposition with valid AddRef/Release but NULL slot 3 (OnCompositionTerminated) -> E_INVALIDARG */
    void *tm = NULL;
    hr = CoCreateInstance(&MY_CLSID_TF_ThreadMgr, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ITfThreadMgr, &tm);
    CHECK(hr == S_OK && tm != NULL, "CoCreateInstance TF_ThreadMgr hr=0x%lx", (unsigned long)hr);
    if (tm) {
        typedef HRESULT (WINAPI *fn_Activate)(void *, DWORD *);
        typedef HRESULT (WINAPI *fn_Deactivate)(void *);
        typedef HRESULT (WINAPI *fn_CreateDocMgr)(void *, void **);
        typedef HRESULT (WINAPI *fn_CreateCtx)(void *, DWORD, DWORD, void *, void **, DWORD *);
        typedef HRESULT (WINAPI *fn_Push)(void *, void *);
        typedef HRESULT (WINAPI *fn_Pop)(void *, DWORD);
        typedef HRESULT (WINAPI *fn_ReqEdit)(void *, DWORD, void *, DWORD, HRESULT *);
        DWORD cid = 0;
        hr = ((fn_Activate)(*(void ***)tm)[3])(tm, &cid);
        CHECK(hr == S_OK, "ITfThreadMgr::Activate hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK) {
            void *dm = NULL;
            hr = ((fn_CreateDocMgr)(*(void ***)tm)[5])(tm, &dm);
            CHECK(hr == S_OK && dm != NULL, "ITfThreadMgr::CreateDocumentMgr hr=0x%lx", (unsigned long)hr);
            if (dm) {
                void *ctx = NULL;
                DWORD ec_ts = 0;
                hr = ((fn_CreateCtx)(*(void ***)dm)[3])(dm, cid, 0, NULL, &ctx, &ec_ts);
                CHECK(hr == S_OK && ctx != NULL, "ITfDocumentMgr::CreateContext hr=0x%lx", (unsigned long)hr);
                if (ctx) {
                    hr = ((fn_Push)(*(void ***)dm)[4])(dm, ctx);
                    CHECK(hr == S_OK, "ITfDocumentMgr::Push hr=0x%lx", (unsigned long)hr);
                    GuestCtfObj ok_sink;
                    memset(&ok_sink, 0, sizeof(ok_sink));
                    ok_sink.vtbl = g_ctf_comp_sink_vtbl;
                    ok_sink.refs = 1;
                    GuestCtfEditSession es = { g_ctf_es_vtbl, 1, ctx, &ok_sink, 0 };
                    HRESULT hr_sess = E_FAIL;
                    hr = ((fn_ReqEdit)(*(void ***)ctx)[3])(ctx, cid, &es, 0x7u /* TF_ES_SYNC|TF_ES_READWRITE */, &hr_sess);
                    CHECK(hr == S_OK && hr_sess == S_OK && es.ran == 1,
                          "ITfContext::RequestEditSession hr=0x%lx hr_sess=0x%lx ran=%d",
                          (unsigned long)hr, (unsigned long)hr_sess, es.ran);
                    ((fn_Pop)(*(void ***)dm)[5])(dm, 0);
                    com_rel(ctx);
                    CHECK(ok_sink.refs == 1, "StartComposition ok_sink refs balanced (%ld)", (long)ok_sink.refs);
                }
                com_rel(dm);
            }
            ((fn_Deactivate)(*(void ***)tm)[4])(tm);
        }
        com_rel(tm);
    }
}

/* =========================================================================
 * 2. MSHTML DOM: H32-SC-04 (O(N) normalize, batch inserts, pre-parsed QSA)
 * ========================================================================= */
static void test_mshtml_dom_scaling(void)
{
    IDispatch *doc = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance HTMLDocument hr=0x%lx", (unsigned long)hr);
    if (!doc) return;

    /* 2a. normalize(): 4,000 alternating empty + non-empty text nodes */
    VARIANT vdiv;
    hr = disp_call1_bstr(doc, L"createElement", L"div", &vdiv);
    CHECK(hr == S_OK && vdiv.vt == VT_DISPATCH && vdiv.pdispVal, "createElement div");
    if (vdiv.vt == VT_DISPATCH && vdiv.pdispVal) {
        IDispatch *div = vdiv.pdispVal;
        for (int i = 0; i < 2000; i++) {
            VARIANT vt1, vt2, vr;
            disp_call1_bstr(doc, L"createTextNode", L"", &vt1);
            if (vt1.vt == VT_DISPATCH && vt1.pdispVal) {
                disp_call1_disp(div, L"appendChild", vt1.pdispVal, &vr);
                VariantClear(&vr);
            }
            VariantClear(&vt1);
            disp_call1_bstr(doc, L"createTextNode", L"ab", &vt2);
            if (vt2.vt == VT_DISPATCH && vt2.pdispVal) {
                disp_call1_disp(div, L"appendChild", vt2.pdispVal, &vr);
                VariantClear(&vr);
            }
            VariantClear(&vt2);
        }
        DWORD t0 = GetTickCount();
        void *el4 = NULL;
        hr = com_qi(div, &MY_IID_IHTMLElement4, &el4);
        CHECK(hr == S_OK && el4 != NULL, "QI IHTMLElement4");
        if (el4) {
            typedef HRESULT (WINAPI *fn_norm)(void *);
            /* IHTMLElement4: IUnknown(3)+IDispatch(4)+put_onmousewheel(7)+get_onmousewheel(8)+normalize(9) */
            hr = ((fn_norm)(*(void ***)el4)[9])(el4);
            com_rel(el4);
        }
        DWORD dt = GetTickCount() - t0;
        CHECK(hr == S_OK && dt < 2000, "normalize() 4000 text nodes hr=0x%lx dt=%lums", (unsigned long)hr, (unsigned long)dt);

        VARIANT vcn, vlen, vfirst, vdata;
        disp_get(div, L"childNodes", &vcn);
        CHECK(vcn.vt == VT_DISPATCH && vcn.pdispVal, "childNodes after normalize");
        if (vcn.vt == VT_DISPATCH && vcn.pdispVal) {
            disp_get(vcn.pdispVal, L"length", &vlen);
            CHECK(vlen.vt == VT_I4 && vlen.lVal == 1, "normalize collapsed to 1 text node (got %ld)",
                  vlen.vt == VT_I4 ? (long)vlen.lVal : -1L);
            VariantClear(&vlen);
        }
        VariantClear(&vcn);
        disp_get(div, L"firstChild", &vfirst);
        if (vfirst.vt == VT_DISPATCH && vfirst.pdispVal) {
            disp_get(vfirst.pdispVal, L"data", &vdata);
            CHECK(vdata.vt == VT_BSTR && vdata.bstrVal && SysStringLen(vdata.bstrVal) == 4000,
                  "normalize merged text len=%u", vdata.vt == VT_BSTR && vdata.bstrVal ? SysStringLen(vdata.bstrVal) : 0u);
            VariantClear(&vdata);
        }
        VariantClear(&vfirst);
    }
    VariantClear(&vdiv);

    /* 2b. DocumentFragment batch insertBefore, replaceChild, insertAdjacentHTML, outerHTML, removeNode(FALSE) + querySelectorAll */
    VARIANT vbody;
    disp_get(doc, L"body", &vbody);
    CHECK(vbody.vt == VT_DISPATCH && vbody.pdispVal, "doc.body");
    if (vbody.vt == VT_DISPATCH && vbody.pdispVal) {
        IDispatch *body = vbody.pdispVal;
        VARIANT vroot, vr;
        disp_call1_bstr(doc, L"createElement", L"section", &vroot);
        IDispatch *root = (vroot.vt == VT_DISPATCH) ? vroot.pdispVal : NULL;
        CHECK(root != NULL, "createElement section");
        if (root) {
            disp_call1_disp(body, L"appendChild", root, &vr);
            VariantClear(&vr);

            /* Populate 400 tail <p data-flag='1'> via IHTMLElement::insertAdjacentHTML (slot 65) */
            WCHAR html_buf[16384];
            size_t pos = 0;
            for (int i = 0; i < 400; i++) {
                pos += (size_t)swprintf(html_buf + pos, 16384 - pos, L"<p data-flag='1'>%d</p>", i);
            }
            void *root_el = NULL, *root_nd = NULL;
            com_qi(root, &MY_IID_IHTMLElement, &root_el);
            com_qi(root, &MY_IID_IHTMLDOMNode, &root_nd);
            CHECK(root_el != NULL && root_nd != NULL, "QI IHTMLElement & IHTMLDOMNode on root");
            if (root_el && root_nd) {
                typedef HRESULT (WINAPI *fn_insAdjHtml)(void *, BSTR, BSTR);
                typedef HRESULT (WINAPI *fn_insBefore)(void *, void *, VARIANT, void **);
                typedef HRESULT (WINAPI *fn_repChild)(void *, void *, void *, void **);
                typedef HRESULT (WINAPI *fn_remNode)(void *, VARIANT_BOOL, void **);
                BSTR bw = SysAllocString(L"beforeend");
                BSTR bh = SysAllocString(html_buf);
                hr = ((fn_insAdjHtml)(*(void ***)root_el)[65])(root_el, bw, bh);
                SysFreeString(bw); SysFreeString(bh);
                CHECK(hr == S_OK, "insertAdjacentHTML beforeend 400 elems hr=0x%lx", (unsigned long)hr);

                /* Insert DocumentFragment with 400 div.alpha.beta[data-k='v'] at front via IHTMLDOMNode::insertBefore */
                VARIANT vfrag;
                disp_call0(doc, L"createDocumentFragment", &vfrag);
                CHECK(vfrag.vt == VT_DISPATCH && vfrag.pdispVal, "createDocumentFragment");
                if (vfrag.vt == VT_DISPATCH && vfrag.pdispVal) {
                    for (int i = 0; i < 400; i++) {
                        VARIANT vd;
                        disp_call1_bstr(doc, L"createElement", L"div", &vd);
                        if (vd.vt == VT_DISPATCH && vd.pdispVal) {
                            disp_put_bstr(vd.pdispVal, L"className", L"alpha beta");
                            VARIANT ak, av;
                            VariantInit(&ak); ak.vt = VT_BSTR; ak.bstrVal = SysAllocString(L"data-k");
                            VariantInit(&av); av.vt = VT_BSTR; av.bstrVal = SysAllocString(L"v");
                            VARIANT sa[2] = { av, ak };
                            disp_invoke_args(vd.pdispVal, L"setAttribute", DISPATCH_METHOD, sa, 2, NULL);
                            VariantClear(&ak); VariantClear(&av);
                            disp_call1_disp(vfrag.pdispVal, L"appendChild", vd.pdispVal, &vr);
                            VariantClear(&vr);
                        }
                        VariantClear(&vd);
                    }
                    void *frag_nd = NULL;
                    com_qi(vfrag.pdispVal, &MY_IID_IHTMLDOMNode, &frag_nd);
                    VARIANT vfirst;
                    disp_get(root, L"firstChild", &vfirst);
                    void *out_nd = NULL;
                    hr = ((fn_insBefore)(*(void ***)root_nd)[12])(root_nd, frag_nd, vfirst, &out_nd);
                    CHECK(hr == S_OK, "insertBefore DocumentFragment 400 elems hr=0x%lx", (unsigned long)hr);
                    if (out_nd) com_rel(out_nd);
                    if (frag_nd) com_rel(frag_nd);
                    VariantClear(&vfirst);
                }
                VariantClear(&vfrag);

                /* outerHTML replacement with 2 spans on firstChild */
                VARIANT vfirst;
                disp_get(root, L"firstChild", &vfirst);
                if (vfirst.vt == VT_DISPATCH && vfirst.pdispVal) {
                    hr = disp_put_bstr(vfirst.pdispVal, L"outerHTML",
                                       L"<span id='target'>A</span><span class='s2'>B</span>");
                    CHECK(hr == S_OK, "outerHTML replace hr=0x%lx", (unsigned long)hr);
                }
                VariantClear(&vfirst);

                /* replaceChild with DocumentFragment of 3 nodes */
                VARIANT vfrag2, vlast;
                disp_call0(doc, L"createDocumentFragment", &vfrag2);
                disp_get(root, L"lastChild", &vlast);
                if (vfrag2.vt == VT_DISPATCH && vfrag2.pdispVal && vlast.vt == VT_DISPATCH && vlast.pdispVal) {
                    for (int i = 0; i < 3; i++) {
                        VARIANT ve;
                        disp_call1_bstr(doc, L"createElement", L"b", &ve);
                        if (ve.vt == VT_DISPATCH && ve.pdispVal) {
                            disp_call1_disp(vfrag2.pdispVal, L"appendChild", ve.pdispVal, &vr);
                            VariantClear(&vr);
                        }
                        VariantClear(&ve);
                    }
                    void *frag2_nd = NULL, *last_nd = NULL, *rep_out = NULL;
                    com_qi(vfrag2.pdispVal, &MY_IID_IHTMLDOMNode, &frag2_nd);
                    com_qi(vlast.pdispVal, &MY_IID_IHTMLDOMNode, &last_nd);
                    hr = ((fn_repChild)(*(void ***)root_nd)[14])(root_nd, frag2_nd, last_nd, &rep_out);
                    CHECK(hr == S_OK, "replaceChild DocumentFragment hr=0x%lx", (unsigned long)hr);
                    if (rep_out) com_rel(rep_out);
                    if (last_nd) com_rel(last_nd);
                    if (frag2_nd) com_rel(frag2_nd);
                }
                VariantClear(&vfrag2); VariantClear(&vlast);

                /* removeNode(VARIANT_FALSE): hoist wrapper's 5 children into root */
                VARIANT vwrap;
                disp_call1_bstr(doc, L"createElement", L"article", &vwrap);
                if (vwrap.vt == VT_DISPATCH && vwrap.pdispVal) {
                    for (int i = 0; i < 5; i++) {
                        VARIANT ve;
                        disp_call1_bstr(doc, L"createElement", L"em", &ve);
                        if (ve.vt == VT_DISPATCH && ve.pdispVal) {
                            disp_call1_disp(vwrap.pdispVal, L"appendChild", ve.pdispVal, &vr);
                            VariantClear(&vr);
                        }
                        VariantClear(&ve);
                    }
                    disp_call1_disp(root, L"appendChild", vwrap.pdispVal, &vr);
                    VariantClear(&vr);
                    void *wrap_nd = NULL, *rem_out = NULL;
                    com_qi(vwrap.pdispVal, &MY_IID_IHTMLDOMNode, &wrap_nd);
                    hr = ((fn_remNode)(*(void ***)wrap_nd)[16])(wrap_nd, VARIANT_FALSE, &rem_out);
                    CHECK(hr == S_OK, "removeNode(VARIANT_FALSE) hr=0x%lx", (unsigned long)hr);
                    if (rem_out) com_rel(rem_out);
                    if (wrap_nd) com_rel(wrap_nd);
                }
                VariantClear(&vwrap);

                /* Total expected children in root: 400 (p) - 1 (replaced by 3 b) + 400 (div) - 1 (replaced by 2 span) + 5 (em) = 808 */
                VARIANT vcn, vlen;
                disp_get(root, L"childNodes", &vcn);
                if (vcn.vt == VT_DISPATCH && vcn.pdispVal) {
                    disp_get(vcn.pdispVal, L"length", &vlen);
                    CHECK(vlen.vt == VT_I4 && vlen.lVal == 808, "root childNodes.length=%ld (expected 808)",
                          vlen.vt == VT_I4 ? (long)vlen.lVal : -1L);
                    VariantClear(&vlen);
                }
                VariantClear(&vcn);

                /* Pre-parsed multi-clause querySelectorAll:
                 * 399 div.alpha.beta[data-k='v'] + 1 span#target + 399 p[data-flag] = 799 */
                VARIANT vqsa;
                hr = disp_call1_bstr(doc, L"querySelectorAll",
                                     L"div.alpha.beta[data-k='v'], span#target, p[data-flag]", &vqsa);
                CHECK(hr == S_OK && vqsa.vt == VT_DISPATCH && vqsa.pdispVal, "querySelectorAll hr=0x%lx", (unsigned long)hr);
                if (vqsa.vt == VT_DISPATCH && vqsa.pdispVal) {
                    disp_get(vqsa.pdispVal, L"length", &vlen);
                    CHECK(vlen.vt == VT_I4 && vlen.lVal == 799, "querySelectorAll matched %ld (expected 799)",
                          vlen.vt == VT_I4 ? (long)vlen.lVal : -1L);
                    VariantClear(&vlen);
                }
                VariantClear(&vqsa);
            }
            if (root_el) com_rel(root_el);
            if (root_nd) com_rel(root_nd);
        }
        VariantClear(&vroot);
    }
    VariantClear(&vbody);
    IDispatch_Release(doc);
}

/* =========================================================================
 * 3. DShow: H32-AV-04, H29-CMC-01/03/07, H30-GUM-02, H31-MIS-03/05
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    void *drop_target;
    int calls;
} GuestSimpleCom;

static HRESULT WINAPI gscom_qi(GuestSimpleCom *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (memcmp(riid, &IID_IUnknown, sizeof(GUID)) != 0 &&
        memcmp(riid, &MY_IID_IOleClientSite, sizeof(GUID)) != 0 &&
        memcmp(riid, &MY_IID_ISequentialStream, sizeof(GUID)) != 0) {
        *out = NULL;
        return E_NOINTERFACE;
    }
    s->calls++;
    if (s->drop_target) {
        void *t = s->drop_target;
        s->drop_target = NULL;
        com_rel(t);
    }
    s->refs++;
    *out = s;
    return S_OK;
}
static ULONG WINAPI gscom_addref(GuestSimpleCom *s) { return (ULONG)(++s->refs); }
static ULONG WINAPI gscom_release(GuestSimpleCom *s) { return (ULONG)(--s->refs); }
/* IOleClientSite::OnShowWindow is slot 7 */
static HRESULT WINAPI gscom_stub0(GuestSimpleCom *s) { (void)s; return S_OK; }
static HRESULT WINAPI gscom_onshow(GuestSimpleCom *s, BOOL f) { (void)s; (void)f; s->calls++; return S_OK; }
static void *g_ole_site_vtbl[] = {
    (void *)gscom_qi, (void *)gscom_addref, (void *)gscom_release,
    (void *)gscom_stub0, (void *)gscom_stub0, (void *)gscom_stub0, (void *)gscom_stub0,
    (void *)gscom_onshow, (void *)gscom_stub0
};

/* Guest ISequentialStream for DmoWrapperPersistStreamTearOff::Load */
static HRESULT WINAPI gstm_read(GuestSimpleCom *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    s->calls++;
    if (s->drop_target) {
        void *t = s->drop_target;
        s->drop_target = NULL;
        com_rel(t);
    }
    if (pv && cb > 0) memset(pv, 0, cb);
    if (pcbRead) *pcbRead = cb;
    return S_OK;
}
static HRESULT WINAPI gstm_write(GuestSimpleCom *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)pv;
    s->calls += (int)cb;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static void *g_seq_stm_vtbl[] = {
    (void *)gscom_qi, (void *)gscom_addref, (void *)gscom_release,
    (void *)gstm_read, (void *)gstm_write
};

/* Guest IAMMediaStream + IPin + IMediaSeeking for MediaStreamFilter::Run & SupportSeeking */
typedef struct {
    void **vtbl;
    LONG refs;
    void *drop_on_setstate;
    void *drop_on_getdur;
    int setstate_calls;
    int getdur_calls;
} GuestMsStream;

static HRESULT WINAPI gms_qi(GuestMsStream *s, REFIID riid, void **out);
static ULONG WINAPI gms_addref(GuestMsStream *s) { return (ULONG)(++s->refs); }
static ULONG WINAPI gms_release(GuestMsStream *s) { return (ULONG)(--s->refs); }
static HRESULT WINAPI gms_stub(GuestMsStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI gms_setstate(GuestMsStream *s, int st)
{
    (void)st;
    s->setstate_calls++;
    if (s->drop_on_setstate) {
        void *t = s->drop_on_setstate;
        s->drop_on_setstate = NULL;
        com_rel(t);
    }
    return S_OK;
}
static HRESULT WINAPI gms_joinfilter(GuestMsStream *s, void *f) { (void)s; (void)f; return S_OK; }
static void *g_amms_vtbl[] = {
    (void *)gms_qi, (void *)gms_addref, (void *)gms_release,
    (void *)gms_stub, (void *)gms_stub, (void *)gms_stub, (void *)gms_stub, (void *)gms_stub, (void *)gms_stub,
    (void *)gms_stub, (void *)gms_setstate, (void *)gms_stub, (void *)gms_joinfilter, (void *)gms_stub
};

/* Guest IPin (ConnectedTo is slot 6) & IMediaSeeking (GetDuration is slot 10) */
typedef struct {
    void **vtbl;
    GuestMsStream *owner;
} GuestMsTearoff;
static HRESULT WINAPI gmst_qi(GuestMsTearoff *t, REFIID riid, void **out) { return gms_qi(t->owner, riid, out); }
static ULONG WINAPI gmst_addref(GuestMsTearoff *t) { return gms_addref(t->owner); }
static ULONG WINAPI gmst_release(GuestMsTearoff *t) { return gms_release(t->owner); }
static HRESULT WINAPI gmst_connected_to(GuestMsTearoff *t, void **peer)
{
    if (!peer) return E_POINTER;
    gms_addref(t->owner);
    *peer = t;
    return S_OK;
}
static HRESULT WINAPI gmst_get_duration(GuestMsTearoff *t, LONGLONG *dur)
{
    t->owner->getdur_calls++;
    if (t->owner->drop_on_getdur) {
        void *d = t->owner->drop_on_getdur;
        t->owner->drop_on_getdur = NULL;
        com_rel(d);
    }
    if (dur) *dur = 10000000LL;
    return S_OK;
}
static void *g_ms_pin_vtbl[] = {
    (void *)gmst_qi, (void *)gmst_addref, (void *)gmst_release,
    (void *)gms_stub, (void *)gms_stub, (void *)gms_stub, (void *)gmst_connected_to
};
static void *g_ms_seek_vtbl[] = {
    (void *)gmst_qi, (void *)gmst_addref, (void *)gmst_release,
    (void *)gms_stub, (void *)gms_stub, (void *)gms_stub, (void *)gms_stub,
    (void *)gms_stub, (void *)gms_stub, (void *)gms_stub, (void *)gmst_get_duration
};
static GuestMsTearoff g_ms_pin_obj  = { g_ms_pin_vtbl, NULL };
static GuestMsTearoff g_ms_seek_obj = { g_ms_seek_vtbl, NULL };

static HRESULT WINAPI gms_qi(GuestMsStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (memcmp(riid, &MY_IID_IPin, sizeof(GUID)) == 0) {
        g_ms_pin_obj.owner = s;
        s->refs++;
        *out = &g_ms_pin_obj;
        return S_OK;
    }
    if (memcmp(riid, &MY_IID_IMediaSeeking, sizeof(GUID)) == 0) {
        g_ms_seek_obj.owner = s;
        s->refs++;
        *out = &g_ms_seek_obj;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

/* Mock IReferenceClock for MediaStreamFilter::WaitUntil + TerminateThread */
typedef struct {
    void **vtbl;
    LONG refs;
    HANDLE entered_ev;
    int unadvise_calls;
} GuestRefClock;
static HRESULT WINAPI gclk_qi(GuestRefClock *c, REFIID riid, void **out) { (void)riid; c->refs++; *out = c; return S_OK; }
static ULONG WINAPI gclk_addref(GuestRefClock *c) { return (ULONG)(++c->refs); }
static ULONG WINAPI gclk_release(GuestRefClock *c) { return (ULONG)(--c->refs); }
static HRESULT WINAPI gclk_gettime(GuestRefClock *c, LONGLONG *t) { (void)c; if (t) *t = 0; return S_OK; }
static HRESULT WINAPI gclk_advisetime(GuestRefClock *c, LONGLONG b, LONGLONG o, HANDLE ev, DWORD_PTR *ck)
{
    (void)b; (void)o; (void)ev;
    if (ck) *ck = 0x1234;
    if (c->entered_ev) SetEvent(c->entered_ev);
    return S_OK;
}
static HRESULT WINAPI gclk_adviseper(GuestRefClock *c, LONGLONG a, LONGLONG b, HANDLE h, DWORD_PTR *ck)
{ (void)c; (void)a; (void)b; (void)h; if (ck) *ck = 0; return E_NOTIMPL; }
static HRESULT WINAPI gclk_unadvise(GuestRefClock *c, DWORD_PTR ck) { (void)ck; c->unadvise_calls++; return S_OK; }
static void *g_clk_vtbl[] = {
    (void *)gclk_qi, (void *)gclk_addref, (void *)gclk_release,
    (void *)gclk_gettime, (void *)gclk_advisetime, (void *)gclk_adviseper, (void *)gclk_unadvise
};

typedef struct { void *msf; } WaitThreadArg;
static DWORD WINAPI wait_until_thread(LPVOID p)
{
    WaitThreadArg *a = (WaitThreadArg *)p;
    /* IMediaStreamFilter::WaitUntil is slot 14 (IUnknown 3 + IPersist 1 + IMediaFilter 6 + IBaseFilter 5 = 15?
     * Wait: IBaseFilter has 5 slots (10..14), so IMediaStreamFilter starts at 15:
     * 15=AddMediaStream, 16=GetMediaStream, 17=EnumMediaStreams, 18=SupportSeeking,
     * 19=ReferenceTimeToStreamTime, 20=GetCurrentStreamTime, 21=WaitUntil */
    typedef HRESULT (WINAPI *fn_WaitUntil)(void *, LONGLONG);
    fn_WaitUntil pWait = (fn_WaitUntil)(*(void ***)a->msf)[21];
    (void)pWait(a->msf, 100000000LL);
    return 0;
}

static void test_dshow_p0(BYTE *ro_page)
{
    /* 3a. WmpPlaylistArrayImpl::Item read-only out pointer (H32-AV-04) */
    IDispatch *wmp = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IWMPPlayer, (void **)&wmp);
    CHECK(hr == S_OK && wmp != NULL, "CoCreateInstance WMP hr=0x%lx", (unsigned long)hr);
    if (wmp) {
        VARIANT vcol, varr;
        hr = disp_get(wmp, L"playlistCollection", &vcol);
        CHECK(hr == S_OK && vcol.vt == VT_DISPATCH && vcol.pdispVal, "WMP playlistCollection");
        if (vcol.vt == VT_DISPATCH && vcol.pdispVal) {
            /* Create 1 playlist so getAll() has count >= 1 */
            VARIANT vpl;
            disp_call1_bstr(vcol.pdispVal, L"newPlaylist", L"TestPL", &vpl);
            VariantClear(&vpl);
            hr = disp_call0(vcol.pdispVal, L"getAll", &varr);
            CHECK(hr == S_OK && varr.vt == VT_DISPATCH && varr.pdispVal, "WMP playlistCollection.getAll");
            if (varr.vt == VT_DISPATCH && varr.pdispVal) {
                /* IWMPPlaylistArray: IDispatch(7) + get_count(7) + Item(8) */
                typedef HRESULT (WINAPI *fn_Item)(void *, LONG, void **);
                fn_Item pItem = (fn_Item)(*(void ***)varr.pdispVal)[8];
                CHECK(pItem(varr.pdispVal, 0, (void **)ro_page) == E_POINTER,
                      "WmpPlaylistArray::Item ro out -> E_POINTER");
                void *pl = NULL;
                CHECK(pItem(varr.pdispVal, 0, &pl) == S_OK && pl != NULL, "WmpPlaylistArray::Item(0) ok");
                if (pl) com_rel(pl);
            }
            VariantClear(&varr);
        }
        VariantClear(&vcol);

        /* 3b. WmpOleObjectTearOff::Close reentrant last-ref Release() (H29-CMC-01 #2) */
        void *ole = NULL;
        hr = com_qi(wmp, &MY_IID_IOleObject, &ole);
        com_rel(wmp); /* ole now holds the ONLY ref on WMP */
        CHECK(hr == S_OK && ole != NULL, "WMP QI IOleObject");
        if (ole) {
            typedef HRESULT (WINAPI *fn_SetClientSite)(void *, void *);
            typedef HRESULT (WINAPI *fn_DoVerb)(void *, LONG, void *, void *, LONG, HWND, const void *);
            typedef HRESULT (WINAPI *fn_Close)(void *, DWORD);
            GuestSimpleCom site = { g_ole_site_vtbl, 1, NULL, 0 };
            ((fn_SetClientSite)(*(void ***)ole)[3])(ole, &site);
            /* Activate via OLEIVERB_INPLACEACTIVATE (-5) so in_place_active_ becomes true */
            ((fn_DoVerb)(*(void ***)ole)[11])(ole, -5, NULL, &site, 0, NULL, NULL);
            site.drop_target = ole; /* Drop caller's last ref during Close's site->QueryInterface! */
            hr = ((fn_Close)(*(void ***)ole)[6])(ole, 1);
            CHECK(hr == S_OK && site.calls > 0, "WmpOleObjectTearOff::Close reentrant drop hr=0x%lx calls=%d",
                  (unsigned long)hr, site.calls);
        }
    }

    /* 3c. DmoWrapperPersistStreamTearOff::Load reentrant last-ref Release() (H29-CMC-01 #1) */
    void *dmo_ps = NULL;
    hr = CoCreateInstance(&MY_CLSID_DMOWrapperFilter, NULL, CLSCTX_INPROC_SERVER,
                          &MY_IID_IPersistStream, &dmo_ps);
    CHECK(hr == S_OK && dmo_ps != NULL, "CoCreateInstance DMOWrapperFilter IPersistStream hr=0x%lx", (unsigned long)hr);
    if (dmo_ps) {
        typedef HRESULT (WINAPI *fn_Load)(void *, void *);
        GuestSimpleCom stm = { g_seq_stm_vtbl, 1, dmo_ps, 0 }; /* Read drops caller's last ref on dmo_ps! */
        hr = ((fn_Load)(*(void ***)dmo_ps)[5])(dmo_ps, &stm);
        CHECK(hr == S_OK && stm.calls >= 1, "DmoWrapperPersistStream::Load reentrant drop hr=0x%lx calls=%d",
              (unsigned long)hr, stm.calls);
    }

    /* 3d. MediaStreamFilter::Run & SupportSeeking reentrant last-ref Release() (H29-CMC-01 #3, H29-CMC-03) */
    void *msf = NULL;
    hr = CoCreateInstance(&MY_CLSID_MediaStreamFilter, NULL, CLSCTX_INPROC_SERVER,
                          &MY_IID_IMediaStreamFilter, &msf);
    CHECK(hr == S_OK && msf != NULL, "CoCreateInstance MediaStreamFilter hr=0x%lx", (unsigned long)hr);
    if (msf) {
        typedef HRESULT (WINAPI *fn_Run)(void *, LONGLONG);
        typedef HRESULT (WINAPI *fn_AddMS)(void *, void *);
        GuestMsStream st;
        memset(&st, 0, sizeof(st));
        st.vtbl = g_amms_vtbl; st.refs = 1;
        hr = ((fn_AddMS)(*(void ***)msf)[15])(msf, &st);
        CHECK(hr == S_OK, "MediaStreamFilter::AddMediaStream hr=0x%lx", (unsigned long)hr);
        st.drop_on_setstate = msf; /* Run's s->SetState drops caller's last ref on msf! */
        hr = ((fn_Run)(*(void ***)msf)[6])(msf, 0);
        CHECK(hr == S_OK && st.setstate_calls == 1, "MediaStreamFilter::Run reentrant drop hr=0x%lx", (unsigned long)hr);
    }

    msf = NULL;
    hr = CoCreateInstance(&MY_CLSID_MediaStreamFilter, NULL, CLSCTX_INPROC_SERVER,
                          &MY_IID_IMediaStreamFilter, &msf);
    if (msf) {
        typedef HRESULT (WINAPI *fn_AddMS)(void *, void *);
        typedef HRESULT (WINAPI *fn_SupportSeeking)(void *, BOOL);
        GuestMsStream st;
        memset(&st, 0, sizeof(st));
        st.vtbl = g_amms_vtbl; st.refs = 1;
        ((fn_AddMS)(*(void ***)msf)[15])(msf, &st);
        st.drop_on_getdur = msf; /* SupportSeeking's ms->GetDuration drops caller's last ref on msf! */
        hr = ((fn_SupportSeeking)(*(void ***)msf)[18])(msf, TRUE);
        CHECK(hr == S_OK && st.getdur_calls == 1, "MediaStreamFilter::SupportSeeking reentrant drop hr=0x%lx",
              (unsigned long)hr);
    }

    /* 3e. SeekingPassThru with non-executable ConnectedTo slot (H29-CMC-03 #1) */
    void *spt = NULL;
    hr = CoCreateInstance(&MY_CLSID_SeekingPassThru, NULL, CLSCTX_INPROC_SERVER,
                          &MY_IID_ISeekingPassThru, &spt);
    CHECK(hr == S_OK && spt != NULL, "CoCreateInstance SeekingPassThru hr=0x%lx", (unsigned long)hr);
    if (spt) {
        BYTE *nx_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (nx_page) {
            void *bad_pin_vtbl[8] = {
                (void *)gscom_qi, (void *)gscom_addref, (void *)gscom_release,
                nx_page, nx_page, nx_page, nx_page, nx_page
            };
            GuestSimpleCom bad_pin = { bad_pin_vtbl, 1, NULL, 0 };
            typedef HRESULT (WINAPI *fn_Init)(void *, BOOL, void *);
            hr = ((fn_Init)(*(void ***)spt)[3])(spt, FALSE, &bad_pin);
            CHECK(hr == S_OK, "SeekingPassThru::Init hr=0x%lx", (unsigned long)hr);
            void *seek = NULL;
            if (com_qi(spt, &MY_IID_IMediaSeeking, &seek) == S_OK && seek) {
                typedef HRESULT (WINAPI *fn_GetCaps)(void *, DWORD *);
                DWORD caps = 99;
                hr = ((fn_GetCaps)(*(void ***)seek)[3])(seek, &caps);
                CHECK(hr == S_OK && caps == 0, "SeekingPassThru::GetCapabilities safe on NX ConnectedTo slot hr=0x%lx",
                      (unsigned long)hr);
                com_rel(seek);
            }
            VirtualFree(nx_page, 0, MEM_RELEASE);
        }
        com_rel(spt);
    }

    /* 3f. MediaStreamFilter::WaitUntil + TerminateThread waiter unlink (H29-CMC-07 #4) */
    msf = NULL;
    hr = CoCreateInstance(&MY_CLSID_MediaStreamFilter, NULL, CLSCTX_INPROC_SERVER,
                          &MY_IID_IMediaStreamFilter, &msf);
    if (msf) {
        typedef HRESULT (WINAPI *fn_SetSyncSource)(void *, void *);
        typedef HRESULT (WINAPI *fn_Stop)(void *);
        GuestRefClock clk = { g_clk_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
        ((fn_SetSyncSource)(*(void ***)msf)[8])(msf, &clk);
        WaitThreadArg arg = { msf };
        HANDLE th = CreateThread(NULL, 0, wait_until_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread WaitUntil");
        if (th) {
            CHECK(WaitForSingleObject(clk.entered_ev, 3000) == WAIT_OBJECT_0, "WaitUntil entered AdviseTime");
            Sleep(30);
            CHECK(TerminateThread(th, 1) != 0, "TerminateThread WaitUntil worker");
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
        }
        /* Stop() must not crash or touch a dead waiter; clk.unadvise_calls should be 0 since u_unlink removed waiter! */
        hr = ((fn_Stop)(*(void ***)msf)[4])(msf);
        CHECK(hr == S_OK && clk.unadvise_calls == 0,
              "MediaStreamFilter::Stop after TerminateThread clean hr=0x%lx unadv=%d",
              (unsigned long)hr, clk.unadvise_calls);
        CloseHandle(clk.entered_ev);
        com_rel(msf);
    }
}

/* =========================================================================
 * 4. p2_web_mshtml_classes: H32-AV-06, H30-NSCS-03, H30-NSCS-09
 * ========================================================================= */
static void test_p2_web_mshtml(void)
{
    /* 4a. ResProtocol::ParseUrl(PARSE_SECURITY_URL) with >MAX_PATH file */
    void *rp = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_ResProtocol, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IInternetProtocolInfo, &rp);
    CHECK(hr == S_OK && rp != NULL, "CoCreateInstance ResProtocol hr=0x%lx", (unsigned long)hr);
    if (rp) {
        WCHAR tmp[MAX_PATH];
        DWORD tn = GetTempPathW(MAX_PATH, tmp);
        if (tn > 0 && tn < MAX_PATH) {
            WCHAR long_dir[600];
            wcscpy(long_dir, tmp);
            /* Create a nested directory chain > 280 chars */
            for (int d = 0; d < 6; d++) {
                wcscat(long_dir, L"h32_long_res_dir_0123456789abcdef0123456789\\");
                CreateDirectoryW(long_dir, NULL);
            }
            WCHAR file_path[640];
            swprintf(file_path, 640, L"%sres_test.bin", long_dir);
            HANDLE hf = CreateFileW(file_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, "OK", 2, &wr, NULL);
                CloseHandle(hf);

                WCHAR url[700];
                swprintf(url, 700, L"res://%s/1", file_path);
                CHECK(wcslen(file_path) > 270, "res test path len=%u > MAX_PATH", (unsigned)wcslen(file_path));
                typedef HRESULT (WINAPI *fn_ParseUrl)(void *, const WCHAR *, int, DWORD, WCHAR *, DWORD, DWORD *, DWORD);
                WCHAR out[720];
                DWORD got = 0;
                hr = ((fn_ParseUrl)(*(void ***)rp)[3])(rp, url, 3 /* PARSE_SECURITY_URL */, 0, out, 720, &got, 0);
                CHECK(hr == S_OK && got > 270 && wcsncmp(out, L"file://", 7) == 0,
                      "ResProtocol ParseUrl >MAX_PATH hr=0x%lx got=%lu", (unsigned long)hr, (unsigned long)got);
                DeleteFileW(file_path);
            }
            /* Clean up nested dirs */
            for (int d = 5; d >= 0; d--) {
                WCHAR rm[600];
                wcscpy(rm, tmp);
                for (int k = 0; k <= d; k++) wcscat(rm, L"h32_long_res_dir_0123456789abcdef0123456789\\");
                RemoveDirectoryW(rm);
            }
        }
        com_rel(rp);
    }

    /* 4b. AboutProtocol Start + Read & HttpProtocol Abort */
    void *ap = NULL;
    hr = CoCreateInstance(&MY_CLSID_AboutProtocol, NULL, CLSCTX_INPROC_SERVER,
                          &MY_IID_IInternetProtocol, &ap);
    CHECK(hr == S_OK && ap != NULL, "CoCreateInstance AboutProtocol hr=0x%lx", (unsigned long)hr);
    if (ap) {
        typedef HRESULT (WINAPI *fn_Start)(void *, const WCHAR *, void *, void *, DWORD, ULONG_PTR);
        typedef HRESULT (WINAPI *fn_Read)(void *, void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *fn_Abort)(void *, HRESULT, DWORD);
        hr = ((fn_Start)(*(void ***)ap)[3])(ap, L"about:blank", NULL, NULL, 0, 0);
        CHECK(hr == S_OK, "AboutProtocol::Start hr=0x%lx", (unsigned long)hr);
        BYTE buf[64];
        ULONG rd = 0;
        hr = ((fn_Read)(*(void ***)ap)[9])(ap, buf, sizeof(buf), &rd);
        CHECK(SUCCEEDED(hr) && rd > 0, "AboutProtocol::Read hr=0x%lx rd=%lu", (unsigned long)hr, (unsigned long)rd);
        hr = ((fn_Abort)(*(void ***)ap)[5])(ap, E_ABORT, 0);
        CHECK(hr == S_OK, "AboutProtocol::Abort hr=0x%lx", (unsigned long)hr);
        com_rel(ap);
    }

    void *hp = NULL;
    hr = CoCreateInstance(&MY_CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER,
                          &MY_IID_IInternetProtocol, &hp);
    CHECK(hr == S_OK && hp != NULL, "CoCreateInstance HttpProtocol hr=0x%lx", (unsigned long)hr);
    if (hp) {
        typedef HRESULT (WINAPI *fn_Abort)(void *, HRESULT, DWORD);
        hr = ((fn_Abort)(*(void ***)hp)[5])(hp, E_ABORT, 0);
        CHECK(hr == S_OK, "HttpProtocol::Abort idle hr=0x%lx", (unsigned long)hr);
        com_rel(hp);
    }

    /* 4c. HTMLDocument IPersistHistory::SaveHistory with guest IStream */
    void *ph = NULL;
    hr = CoCreateInstance(&MY_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER,
                          &MY_IID_IPersistHistory, &ph);
    CHECK(hr == S_OK && ph != NULL, "CoCreateInstance HTMLDocument IPersistHistory hr=0x%lx", (unsigned long)hr);
    if (ph) {
        typedef HRESULT (WINAPI *fn_SaveHistory)(void *, void *);
        GuestSimpleCom stm = { g_seq_stm_vtbl, 1, NULL, 0 };
        /* IPersistHistory: IUnknown(3)+IPersist(1)+LoadHistory(4)+SaveHistory(5) */
        hr = ((fn_SaveHistory)(*(void ***)ph)[5])(ph, &stm);
        CHECK(hr == S_OK && stm.calls >= 4, "PersistHistory::SaveHistory hr=0x%lx written=%d",
              (unsigned long)hr, stm.calls);
        com_rel(ph);
    }
}

/* =========================================================================
 * 5. p2_web_script_classes: H32-UNIFY-02, H31-CSW-03, H31-MIS-05, H31-MIS-12
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    int state_changes;
    int item_info_calls;
} GuestScriptSite;

static HRESULT WINAPI gss_qi(GuestScriptSite *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (memcmp(riid, &IID_IUnknown, sizeof(GUID)) == 0 ||
        memcmp(riid, &MY_IID_IActiveScriptSite, sizeof(GUID)) == 0) {
        s->refs++;
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gss_addref(GuestScriptSite *s) { return (ULONG)(++s->refs); }
static ULONG WINAPI gss_release(GuestScriptSite *s) { return (ULONG)(--s->refs); }
static HRESULT WINAPI gss_get_lcid(GuestScriptSite *s, LCID *p) { (void)s; if (p) *p = 0x0409; return S_OK; }
static HRESULT WINAPI gss_get_item_info(GuestScriptSite *s, const WCHAR *nm, DWORD mask, IUnknown **ppu, ITypeInfo **ppti)
{
    (void)nm; (void)mask;
    s->item_info_calls++;
    if (ppu) *ppu = NULL;
    if (ppti) *ppti = NULL;
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI gss_get_doc_ver(GuestScriptSite *s, BSTR *b) { (void)s; if (b) *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gss_on_term(GuestScriptSite *s, const VARIANT *r, const EXCEPINFO *e) { (void)s; (void)r; (void)e; return S_OK; }
static HRESULT WINAPI gss_on_state(GuestScriptSite *s, LONG ss) { (void)ss; s->state_changes++; return S_OK; }
static HRESULT WINAPI gss_on_err(GuestScriptSite *s, IUnknown *e) { (void)s; (void)e; return S_OK; }
static HRESULT WINAPI gss_on_enter(GuestScriptSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI gss_on_leave(GuestScriptSite *s) { (void)s; return S_OK; }

static void *g_script_site_vtbl[] = {
    (void *)gss_qi, (void *)gss_addref, (void *)gss_release,
    (void *)gss_get_lcid, (void *)gss_get_item_info, (void *)gss_get_doc_ver,
    (void *)gss_on_term, (void *)gss_on_state, (void *)gss_on_err,
    (void *)gss_on_enter, (void *)gss_on_leave
};

static void test_p2_web_script(void)
{
    /* 5a. FileSystemObject::GetSpecialFolder(TemporaryFolder) with TEMP > 1024 chars (H31-MIS-12 #4) */
    void *fso = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_FileSystemObject, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IFileSystem, &fso);
    CHECK(hr == S_OK && fso != NULL, "CoCreateInstance FileSystemObject hr=0x%lx", (unsigned long)hr);
    if (fso) {
        WCHAR saved_temp[2048], saved_tmp[2048];
        DWORD saved_n = GetEnvironmentVariableW(L"TEMP", saved_temp, 2048);
        DWORD saved_t = GetEnvironmentVariableW(L"TMP", saved_tmp, 2048);
        WCHAR base_tmp[MAX_PATH];
        DWORD bt = GetTempPathW(MAX_PATH, base_tmp);
        if (bt > 0 && bt < MAX_PATH) {
            WCHAR long_tmp[1400];
            wcscpy(long_tmp, base_tmp);
            int depth = 0;
            while (wcslen(long_tmp) < 1080 && depth < 30) {
                wcscat(long_tmp, L"h32_fso_long_temp_dir_0123456789abcdef\\");
                CreateDirectoryW(long_tmp, NULL);
                depth++;
            }
            CHECK(wcslen(long_tmp) > 1050, "long_tmp len=%u > 1024", (unsigned)wcslen(long_tmp));
            SetEnvironmentVariableW(L"TMP", long_tmp);
            SetEnvironmentVariableW(L"TEMP", long_tmp);

            /* IFileSystem: IDispatch(7) + 15 methods -> GetSpecialFolder is slot 22 */
            typedef HRESULT (WINAPI *fn_GetSpecialFolder)(void *, LONG, IDispatch **);
            IDispatch *folder = NULL;
            hr = ((fn_GetSpecialFolder)(*(void ***)fso)[22])(fso, 2 /* TemporaryFolder */, &folder);
            CHECK(hr == S_OK && folder != NULL, "FSO::GetSpecialFolder(TEMP > 1024) hr=0x%lx", (unsigned long)hr);
            if (folder) {
                VARIANT vp;
                hr = disp_get(folder, L"Path", &vp);
                CHECK(hr == S_OK && vp.vt == VT_BSTR && vp.bstrVal && SysStringLen(vp.bstrVal) > 1040,
                      "FSO special folder path len=%u",
                      (vp.vt == VT_BSTR && vp.bstrVal) ? SysStringLen(vp.bstrVal) : 0u);
                VariantClear(&vp);
                IDispatch_Release(folder);
            }
            SetEnvironmentVariableW(L"TMP", saved_t ? saved_tmp : NULL);
            SetEnvironmentVariableW(L"TEMP", saved_n ? saved_temp : NULL);
            for (int d = depth - 1; d >= 0; d--) {
                WCHAR rm[1400];
                wcscpy(rm, base_tmp);
                for (int k = 0; k <= d; k++) wcscat(rm, L"h32_fso_long_temp_dir_0123456789abcdef\\");
                RemoveDirectoryW(rm);
            }
        }
        com_rel(fso);
    }

    /* 5b. ActiveScript JScript & VBScript lifecycle: ComBox (tt::ComBoxNode), WeakGlobalScope, BoxVec */
    const GUID *engines[2] = { &MY_CLSID_JScript, &MY_CLSID_VBScript };
    const WCHAR *exprs[2] = { L"var x = 20; x + 22", L"x = 20\r\n" };
    for (int e = 0; e < 2; e++) {
        void *as = NULL;
        hr = CoCreateInstance(engines[e], NULL, CLSCTX_INPROC_SERVER, &MY_IID_IActiveScript, &as);
        CHECK(hr == S_OK && as != NULL, "CoCreateInstance ActiveScript[%d] hr=0x%lx", e, (unsigned long)hr);
        if (!as) continue;
        void *asp = NULL;
        hr = com_qi(as, &MY_IID_IActiveScriptParse, &asp);
        CHECK(hr == S_OK && asp != NULL, "QI IActiveScriptParse[%d]", e);
        if (asp) {
            typedef HRESULT (WINAPI *fn_SetSite)(void *, void *);
            typedef HRESULT (WINAPI *fn_SetState)(void *, LONG);
            typedef HRESULT (WINAPI *fn_Close)(void *);
            typedef HRESULT (WINAPI *fn_AddNamed)(void *, const WCHAR *, DWORD);
            typedef HRESULT (WINAPI *fn_InitNew)(void *);
            typedef HRESULT (WINAPI *fn_ParseText)(void *, const WCHAR *, const WCHAR *, IUnknown *, const WCHAR *,
                                                   DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
            GuestScriptSite site = { g_script_site_vtbl, 1, 0, 0 };
            CHECK(((fn_InitNew)(*(void ***)asp)[3])(asp) == S_OK, "InitNew[%d]", e);
            CHECK(((fn_SetSite)(*(void ***)as)[3])(as, &site) == S_OK, "SetScriptSite[%d]", e);
            /* Persistent item exercises persist_names BoxVec on UNINITIALIZED -> SetScriptSite */
            CHECK(((fn_AddNamed)(*(void ***)as)[8])(as, L"PersistItem", 0x42u /* PERSISTENT|ISVISIBLE */) == S_OK,
                  "AddNamedItem[%d]", e);
            CHECK(((fn_SetState)(*(void ***)as)[5])(as, 1 /* STARTED */) == S_OK, "SetScriptState STARTED[%d]", e);
            VARIANT res;
            VariantInit(&res);
            hr = ((fn_ParseText)(*(void ***)asp)[5])(asp, exprs[e], NULL, NULL, NULL, 0, 0,
                                                     e == 0 ? 0x20u /* SCRIPTTEXT_ISEXPRESSION */ : 0u, &res, NULL);
            CHECK(hr == S_OK, "ParseScriptText[%d] hr=0x%lx", e, (unsigned long)hr);
            if (e == 0) {
                CHECK((res.vt == VT_I4 && res.lVal == 42) || (res.vt == VT_R8 && res.dblVal == 42.0),
                      "JScript eval 20+22==42 (vt=%u)", res.vt);
            }
            VariantClear(&res);
            /* Cycle STARTED -> INITIALIZED -> UNINITIALIZED -> SetScriptSite -> STARTED -> CLOSED */
            CHECK(((fn_SetState)(*(void ***)as)[5])(as, 5 /* INITIALIZED */) == S_OK, "SetState INITIALIZED[%d]", e);
            CHECK(((fn_SetState)(*(void ***)as)[5])(as, 0 /* UNINITIALIZED */) == S_OK, "SetState UNINITIALIZED[%d]", e);
            CHECK(((fn_SetSite)(*(void ***)as)[3])(as, &site) == S_OK, "Re-SetScriptSite[%d]", e);
            CHECK(site.item_info_calls >= 1, "Persistent item GetItemInfo called on re-SetScriptSite[%d]", e);
            CHECK(((fn_SetState)(*(void ***)as)[5])(as, 1 /* STARTED */) == S_OK, "Re-STARTED[%d]", e);
            CHECK(((fn_Close)(*(void ***)as)[7])(as) == S_OK, "Close[%d]", e);
            CHECK(site.refs == 1, "ActiveScript site refs balanced (%ld)[%d]", (long)site.refs, e);
            com_rel(asp);
        }
        com_rel(as);
    }

    /* 5c. ScriptControl language switch JScript -> VBScript (32-bit-only msscript.ocx on Win11) */
    IDispatch *sc = NULL;
    hr = CoCreateInstance(&MY_CLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER,
                          &MY_IID_IScriptControl, (void **)&sc);
#ifdef _WIN64
    CHECK(hr == REGDB_E_CLASSNOTREG, "ScriptControl 32-bit only on x64 hr=0x%lx", (unsigned long)hr);
    if (sc) IDispatch_Release(sc);
#else
    CHECK(hr == S_OK && sc != NULL, "CoCreateInstance ScriptControl hr=0x%lx", (unsigned long)hr);
    if (sc) {
        CHECK(disp_put_bstr(sc, L"Language", L"JScript") == S_OK, "ScriptControl Language=JScript");
        VARIANT vr;
        hr = disp_call1_bstr(sc, L"Eval", L"6 * 7", &vr);
        CHECK(hr == S_OK && ((vr.vt == VT_I4 && vr.lVal == 42) || (vr.vt == VT_R8 && vr.dblVal == 42.0)),
              "ScriptControl JScript Eval 6*7==42 hr=0x%lx vt=%u", (unsigned long)hr, vr.vt);
        VariantClear(&vr);
        CHECK(disp_put_bstr(sc, L"Language", L"VBScript") == S_OK, "ScriptControl switch Language=VBScript");
        hr = disp_call1_bstr(sc, L"Eval", L"21 + 21", &vr);
        CHECK(hr == S_OK && ((vr.vt == VT_I4 && vr.lVal == 42) || (vr.vt == VT_I2 && vr.iVal == 42)),
              "ScriptControl VBScript Eval 21+21==42 hr=0x%lx vt=%u", (unsigned long)hr, vr.vt);
        VariantClear(&vr);
        IDispatch_Release(sc);
    }
#endif
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");

    test_msctf_p0();
    test_mshtml_dom_scaling();
    test_dshow_p0(ro_page);
    test_p2_web_mshtml();
    test_p2_web_script();

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H32_P0_DSHOW_CTF_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H32_P0_DSHOW_CTF_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
