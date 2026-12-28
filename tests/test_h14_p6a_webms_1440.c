/* Hunt-14 Priority #6A Web/MSHTML regression test (H14P6A-6/7/8/9/18/20/21/25/26).
 * Covers:
 *  - H14P6A-6  (P1): ImgCtxObj::SetCallback enforces tt_code_callable (E_INVALIDARG on NX);
 *                    Load/SelectChanges re-check tt_code_callable and pin `this` across SEH unwind.
 *  - H14P6A-7  (P1): VBScript MsgBox balances IActiveScriptSiteWindow::EnableModeless(FALSE)/(TRUE).
 *  - H14P6A-8  (P1): ScriptDispatchObj::InvokeEx caps cArgs <= 4096 and frees sd + fwd_args on SEH unwind.
 *  - H14P6A-9  (P1): p2_web_ifaces SEH-safe ComRef/ScopedCom (BindHost MonikerBindToStorage) & BstrGuard (VBSAX).
 *  - H14P6A-18 (P1): mshtml_doc IHlinkTarget::Navigate releases IOleDocumentSite on SEH unwind in ActivateMe.
 *  - H14P6A-21 (P2): ScriptControl IOleObject::Advise/Unadvise unwind cleanly on guest IAdviseSink SEH.
 *  - H14P6A-25 (P3): AnalyticsVersionInfo::get_DeviceFamilyVersion masks UBR & 0xFFFFu.
 *  - H14P6A-26 (P3): mshtml_events invoke_handler frees guest-populated EXCEPINFO BSTRs.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <activscp.h>
#include <dispex.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#define H14_UNWIND_EXC 0xE0001440u

static jmp_buf g_jb;
static volatile LONG g_catch_exc;
static volatile LONG g_exc_hits;

static LONG CALLBACK h14_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == H14_UNWIND_EXC && g_catch_exc) {
        g_catch_exc = 0;
        InterlockedIncrement(&g_exc_hits);
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ============================================================================
 * 1. H14P6A-6: ImgCtxObj::SetCallback / Load / SelectChanges
 * ============================================================================ */
static const GUID kCLSID_IImgCtx = { 0x3050F3D6, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IImgCtx   = { 0x3050F3D7, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

typedef void (WINAPI *PFNIMGCTXCB)(void *pImgCtx, void *pvPrivateData);

typedef struct IImgCtxVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Load)(void *, LPCWSTR, DWORD);
    HRESULT (WINAPI *SelectChanges)(void *, ULONG, ULONG, BOOL);
    HRESULT (WINAPI *SetCallback)(void *, PFNIMGCTXCB, void *);
    HRESULT (WINAPI *Disconnect)(void *);
} IImgCtxVtbl_t;

typedef struct IImgCtx_t { IImgCtxVtbl_t *lpVtbl; } IImgCtx_t;

static volatile LONG g_imgctx_cb_ran;
static volatile ULONG g_imgctx_refs_in_cb;
static volatile ULONG g_imgctx_after_caller_rel;

static void WINAPI imgctx_seh_cb(void *pctx, void *priv)
{
    IImgCtx_t *ctx = (IImgCtx_t *)pctx;
    (void)priv;
    InterlockedIncrement(&g_imgctx_cb_ran);
    /* Caller held 1 ref; if SelectChanges/Load pinned `this`, AddRef returns >= 3 and Release >= 2. */
    ULONG r1 = ctx->lpVtbl->AddRef(ctx);
    g_imgctx_refs_in_cb = r1;
    ctx->lpVtbl->Release(ctx);
    /* Drop the caller's reference while inside callback; pinned `this` must stay >= 1. */
    g_imgctx_after_caller_rel = ctx->lpVtbl->Release(ctx);
    RaiseException(H14_UNWIND_EXC, 0, 0, NULL);
}

static void test_h14p6a_6_imgctx(void)
{
    IImgCtx_t *ctx = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_IImgCtx, NULL, CLSCTX_INPROC_SERVER, &kIID_IImgCtx, (void **)&ctx);
    CHECK(hr == S_OK && ctx != NULL, "CoCreateInstance(IImgCtx) hr=%#lx", (unsigned long)hr);
    if (!ctx) return;

    /* 1a. Non-executable callback rejected by SetCallback */
    void *nx = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "VirtualAlloc NX");
    if (nx) {
        hr = ctx->lpVtbl->SetCallback(ctx, (PFNIMGCTXCB)nx, NULL);
        CHECK(hr == E_INVALIDARG, "SetCallback(NX) expected E_INVALIDARG got %#lx", (unsigned long)hr);
        VirtualFree(nx, 0, MEM_RELEASE);
    }

    /* 1b. Callback becomes non-executable after SetCallback -> re-check in Load/SelectChanges skips it safely */
    void *rwx = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(rwx != NULL, "VirtualAlloc RWX");
    if (rwx) {
        ((unsigned char *)rwx)[0] = 0xC3; /* ret */
        hr = ctx->lpVtbl->SetCallback(ctx, (PFNIMGCTXCB)rwx, NULL);
        CHECK(hr == S_OK, "SetCallback(RWX) hr=%#lx", (unsigned long)hr);
        DWORD oldp = 0;
        VirtualProtect(rwx, 4096, PAGE_READWRITE, &oldp);
        hr = ctx->lpVtbl->Load(ctx, L"http://example.invalid/a.png", 0);
        CHECK(hr == S_OK, "Load after RWX->RW hr=%#lx", (unsigned long)hr);
        hr = ctx->lpVtbl->SelectChanges(ctx, 0x0004u /* IMGCHG_COMPLETE */, 0, TRUE);
        CHECK(hr == S_OK, "SelectChanges after RWX->RW hr=%#lx", (unsigned long)hr);
        VirtualFree(rwx, 0, MEM_RELEASE);
    }

    /* 1c. Re-entrant Release + SEH unwind inside callback: `this` must be pinned */
    g_imgctx_cb_ran = 0;
    g_imgctx_refs_in_cb = 0;
    g_imgctx_after_caller_rel = 99;
    hr = ctx->lpVtbl->SetCallback(ctx, imgctx_seh_cb, NULL);
    CHECK(hr == S_OK, "SetCallback(imgctx_seh_cb) hr=%#lx", (unsigned long)hr);

    LONG hits_before = g_exc_hits;
    if (setjmp(g_jb) == 0) {
        g_catch_exc = 1;
        ctx->lpVtbl->SelectChanges(ctx, 0x0004u /* IMGCHG_COMPLETE */, 0, TRUE);
        g_catch_exc = 0;
    }
    CHECK(g_imgctx_cb_ran == 1, "imgctx_seh_cb ran (%ld)", (long)g_imgctx_cb_ran);
    CHECK(g_exc_hits == hits_before + 1, "imgctx SEH caught");
    CHECK(g_imgctx_refs_in_cb >= 3, "imgctx pinned during cb (refs=%lu, expected >=3)", (unsigned long)g_imgctx_refs_in_cb);
    CHECK(g_imgctx_after_caller_rel >= 1, "imgctx survived caller Release inside cb (rem=%lu)", (unsigned long)g_imgctx_after_caller_rel);
    /* Caller's ref was already released inside imgctx_seh_cb, and CallRefs released the pin on unwind. */
}

/* ============================================================================
 * 2. H14P6A-7: VBScript MsgBox EnableModeless(FALSE) / EnableModeless(TRUE)
 * ============================================================================ */
static const GUID kCLSID_VBScript = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4,0xB0,0x00,0xAA,0x00,0x4A,0x55,0xE8 } };
static const GUID kCLSID_JScript  = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6,0xD1,0x00,0xAA,0x00,0xBB,0xBB,0x58 } };

typedef struct VbsSite {
    IActiveScriptSite       site;
    IActiveScriptSiteWindow win;
    LONG refs;
    LONG false_cnt;
    LONG true_cnt;
    LONG order_ok;
} VbsSite;

static HRESULT WINAPI vbs_site_qi(IActiveScriptSite *iface, REFIID riid, void **ppv)
{
    VbsSite *s = (VbsSite *)iface;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IActiveScriptSite)) {
        InterlockedIncrement(&s->refs);
        *ppv = &s->site;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IActiveScriptSiteWindow)) {
        InterlockedIncrement(&s->refs);
        *ppv = &s->win;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI vbs_site_addref(IActiveScriptSite *iface) { return (ULONG)InterlockedIncrement(&((VbsSite *)iface)->refs); }
static ULONG WINAPI vbs_site_release(IActiveScriptSite *iface) { return (ULONG)InterlockedDecrement(&((VbsSite *)iface)->refs); }
static HRESULT WINAPI vbs_site_get_lcid(IActiveScriptSite *i, LCID *l) { (void)i; *l = LOCALE_USER_DEFAULT; return S_OK; }
static HRESULT WINAPI vbs_site_get_item(IActiveScriptSite *i, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t) { (void)i; (void)n; (void)m; if (u) *u = NULL; if (t) *t = NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI vbs_site_get_doc(IActiveScriptSite *i, BSTR *b) { (void)i; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI vbs_site_on_term(IActiveScriptSite *i, const VARIANT *v, const EXCEPINFO *e) { (void)i; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI vbs_site_on_state(IActiveScriptSite *i, SCRIPTSTATE s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI vbs_site_on_err(IActiveScriptSite *i, IActiveScriptError *e) { (void)i; (void)e; return S_OK; }
static HRESULT WINAPI vbs_site_on_enter(IActiveScriptSite *i) { (void)i; return S_OK; }
static HRESULT WINAPI vbs_site_on_leave(IActiveScriptSite *i) { (void)i; return S_OK; }

static IActiveScriptSiteVtbl g_vbs_site_vtbl = {
    vbs_site_qi, vbs_site_addref, vbs_site_release,
    vbs_site_get_lcid, vbs_site_get_item, vbs_site_get_doc,
    vbs_site_on_term, vbs_site_on_state, vbs_site_on_err,
    vbs_site_on_enter, vbs_site_on_leave
};

static VbsSite *vbs_from_win(IActiveScriptSiteWindow *w)
{
    return (VbsSite *)((char *)w - offsetof(VbsSite, win));
}
static HRESULT WINAPI vbs_win_qi(IActiveScriptSiteWindow *w, REFIID r, void **p) { return vbs_site_qi(&vbs_from_win(w)->site, r, p); }
static ULONG WINAPI vbs_win_addref(IActiveScriptSiteWindow *w) { return vbs_site_addref(&vbs_from_win(w)->site); }
static ULONG WINAPI vbs_win_release(IActiveScriptSiteWindow *w) { return vbs_site_release(&vbs_from_win(w)->site); }
static HRESULT WINAPI vbs_win_get_hwnd(IActiveScriptSiteWindow *w, HWND *ph) { (void)w; *ph = NULL; return S_OK; }
static HRESULT WINAPI vbs_win_enable_modeless(IActiveScriptSiteWindow *w, BOOL fEnable)
{
    VbsSite *s = vbs_from_win(w);
    if (!fEnable) {
        s->false_cnt++;
    } else {
        if (s->false_cnt > s->true_cnt) s->order_ok++;
        s->true_cnt++;
    }
    return S_OK;
}

static IActiveScriptSiteWindowVtbl g_vbs_win_vtbl = {
    vbs_win_qi, vbs_win_addref, vbs_win_release,
    vbs_win_get_hwnd, vbs_win_enable_modeless
};

static void test_h14p6a_7_vbs_msgbox(void)
{
    IActiveScript *as = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_VBScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "CoCreateInstance(VBScript) hr=%#lx", (unsigned long)hr);
    if (!as) return;

    IActiveScriptParse *asp = NULL;
    hr = IActiveScript_QueryInterface(as, &IID_IActiveScriptParse, (void **)&asp);
    CHECK(hr == S_OK && asp != NULL, "QI(IActiveScriptParse) hr=%#lx", (unsigned long)hr);
    if (!asp) { IActiveScript_Release(as); return; }

    VbsSite site;
    memset(&site, 0, sizeof(site));
    site.site.lpVtbl = &g_vbs_site_vtbl;
    site.win.lpVtbl = &g_vbs_win_vtbl;
    site.refs = 1;

    hr = asp->lpVtbl->InitNew(asp);
    CHECK(hr == S_OK, "VBScript InitNew hr=%#lx", (unsigned long)hr);
    hr = IActiveScript_SetScriptSite(as, &site.site);
    CHECK(hr == S_OK, "VBScript SetScriptSite hr=%#lx", (unsigned long)hr);
    hr = IActiveScript_SetScriptState(as, SCRIPTSTATE_STARTED);
    CHECK(hr == S_OK, "VBScript SetScriptState hr=%#lx", (unsigned long)hr);

    EXCEPINFO ei;
    memset(&ei, 0, sizeof(ei));
    hr = asp->lpVtbl->ParseScriptText(asp, L"Dim r : r = MsgBox(\"hi\")", NULL, NULL, NULL, 0, 0, 0, NULL, &ei);
    CHECK(hr == S_OK, "VBScript MsgBox parse hr=%#lx", (unsigned long)hr);
    CHECK(site.false_cnt == 1, "EnableModeless(FALSE) count=%ld", (long)site.false_cnt);
    CHECK(site.true_cnt == 1, "EnableModeless(TRUE) count=%ld (expected 1)", (long)site.true_cnt);
    CHECK(site.order_ok == 1, "EnableModeless FALSE->TRUE ordering ok=%ld", (long)site.order_ok);

    IActiveScript_Close(as);
    asp->lpVtbl->Release(asp);
    IActiveScript_Release(as);
}

/* ============================================================================
 * 3. H14P6A-8: ScriptDispatchObj::InvokeEx cArgs cap + SEH unwind sd & fwd_args
 * ============================================================================ */
typedef struct TrackDisp {
    IDispatch disp;
    LONG refs;
    BOOL raise_on_invoke;
    LONG raise_on_addref_at; /* 0 = never; >0 = raise SEH on N-th AddRef */
    LONG addref_calls;
} TrackDisp;

static HRESULT WINAPI td_qi(IDispatch *i, REFIID r, void **p)
{
    TrackDisp *t = (TrackDisp *)i;
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) {
        InterlockedIncrement(&t->refs);
        *p = &t->disp;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI td_addref(IDispatch *i)
{
    TrackDisp *t = (TrackDisp *)i;
    LONG n = InterlockedIncrement(&t->addref_calls);
    if (t->raise_on_addref_at > 0 && n == t->raise_on_addref_at)
        RaiseException(H14_UNWIND_EXC, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG WINAPI td_release(IDispatch *i) { return (ULONG)InterlockedDecrement(&((TrackDisp *)i)->refs); }
static HRESULT WINAPI td_gtic(IDispatch *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI td_gti(IDispatch *i, UINT idx, LCID l, ITypeInfo **p) { (void)i; (void)idx; (void)l; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI td_gids(IDispatch *i, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)i; (void)r; (void)l;
    for (UINT k = 0; k < c; k++) ids[k] = (lstrcmpiW(names[k], L"boom") == 0) ? 1 : DISPID_UNKNOWN;
    return (c == 1 && ids[0] == 1) ? S_OK : DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI td_invoke(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    TrackDisp *t = (TrackDisp *)i;
    (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae;
    if ((id == 1 || id == DISPID_VALUE) && t->raise_on_invoke) RaiseException(H14_UNWIND_EXC, 0, 0, NULL);
    return S_OK;
}

static IDispatchVtbl g_td_vtbl = { td_qi, td_addref, td_release, td_gtic, td_gti, td_gids, td_invoke };

typedef struct JsSite {
    IActiveScriptSite site;
    LONG refs;
    TrackDisp *host_obj;
} JsSite;

static HRESULT WINAPI js_site_qi(IActiveScriptSite *i, REFIID r, void **p)
{
    JsSite *s = (JsSite *)i;
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IActiveScriptSite)) {
        InterlockedIncrement(&s->refs); *p = &s->site; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI js_site_addref(IActiveScriptSite *i) { return (ULONG)InterlockedIncrement(&((JsSite *)i)->refs); }
static ULONG WINAPI js_site_release(IActiveScriptSite *i) { return (ULONG)InterlockedDecrement(&((JsSite *)i)->refs); }
static HRESULT WINAPI js_site_get_item(IActiveScriptSite *i, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t)
{
    JsSite *s = (JsSite *)i;
    if (t) *t = NULL;
    if (u) *u = NULL;
    if ((m & SCRIPTINFO_IUNKNOWN) && lstrcmpiW(n, L"host") == 0 && u) {
        InterlockedIncrement(&s->host_obj->refs);
        *u = (IUnknown *)&s->host_obj->disp;
        return S_OK;
    }
    return TYPE_E_ELEMENTNOTFOUND;
}

static IActiveScriptSiteVtbl g_js_site_vtbl = {
    js_site_qi, js_site_addref, js_site_release,
    vbs_site_get_lcid, js_site_get_item, vbs_site_get_doc,
    vbs_site_on_term, vbs_site_on_state, vbs_site_on_err,
    vbs_site_on_enter, vbs_site_on_leave
};

static void test_h14p6a_8_script_invokeex(void)
{
    IActiveScript *as = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_JScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "CoCreateInstance(JScript) hr=%#lx", (unsigned long)hr);
    if (!as) return;

    IActiveScriptParse *asp = NULL;
    hr = IActiveScript_QueryInterface(as, &IID_IActiveScriptParse, (void **)&asp);
    CHECK(hr == S_OK && asp != NULL, "JScript QI(Parse) hr=%#lx", (unsigned long)hr);
    if (!asp) { IActiveScript_Release(as); return; }

    TrackDisp host_obj = { { &g_td_vtbl }, 1, TRUE, 0, 0 };
    JsSite site = { { &g_js_site_vtbl }, 1, &host_obj };

    CHECK(asp->lpVtbl->InitNew(asp) == S_OK, "JS InitNew");
    CHECK(IActiveScript_SetScriptSite(as, &site.site) == S_OK, "JS SetScriptSite");
    CHECK(IActiveScript_AddNamedItem(as, L"host", SCRIPTITEM_ISVISIBLE) == S_OK, "JS AddNamedItem");
    CHECK(IActiveScript_SetScriptState(as, SCRIPTSTATE_STARTED) == S_OK, "JS SetScriptState");

    EXCEPINFO ei;
    memset(&ei, 0, sizeof(ei));
    hr = asp->lpVtbl->ParseScriptText(asp,
        L"var o = { f: function(x) { host.boom(); }, g: function() { return 42; } };",
        NULL, NULL, NULL, 0, 0, 0, NULL, &ei);
    CHECK(hr == S_OK, "JS parse hr=%#lx", (unsigned long)hr);

    IDispatch *glob = NULL;
    hr = IActiveScript_GetScriptDispatch(as, NULL, &glob);
    CHECK(hr == S_OK && glob != NULL, "JS GetScriptDispatch hr=%#lx", (unsigned long)hr);
    if (glob) {
        static const GUID kNullGuid = { 0 };
        LPOLESTR oname = (LPOLESTR)L"o";
        DISPID oid = 0;
        hr = IDispatch_GetIDsOfNames(glob, &kNullGuid, &oname, 1, 0, &oid);
        CHECK(hr == S_OK, "GetIDsOfNames(o) hr=%#lx", (unsigned long)hr);
        DISPPARAMS empty = { NULL, NULL, 0, 0 };
        VARIANT ov;
        VariantInit(&ov);
        hr = IDispatch_Invoke(glob, oid, &kNullGuid, 0, DISPATCH_PROPERTYGET, &empty, &ov, NULL, NULL);
        CHECK(hr == S_OK && ov.vt == VT_DISPATCH && ov.pdispVal != NULL, "get o hr=%#lx vt=%u", (unsigned long)hr, ov.vt);
        if (ov.vt == VT_DISPATCH && ov.pdispVal) {
            IDispatchEx *odex = NULL;
            hr = IDispatch_QueryInterface(ov.pdispVal, &IID_IDispatchEx, (void **)&odex);
            CHECK(hr == S_OK && odex != NULL, "o QI(IDispatchEx) hr=%#lx", (unsigned long)hr);
            if (odex) {
                BSTR bf = SysAllocString(L"f");
                BSTR bg = SysAllocString(L"g");
                DISPID fid = 0, gid = 0;
                CHECK(IDispatchEx_GetDispID(odex, bf, 0, &fid) == S_OK, "GetDispID(f)");
                CHECK(IDispatchEx_GetDispID(odex, bg, 0, &gid) == S_OK, "GetDispID(g)");

                /* Measure f's baseline refcount via PROPERTYGET */
                VARIANT fv;
                VariantInit(&fv);
                CHECK(IDispatchEx_InvokeEx(odex, fid, 0, DISPATCH_PROPERTYGET, &empty, &fv, NULL, NULL) == S_OK && fv.vt == VT_DISPATCH, "get o.f");
                ULONG f_refs_before = 0;
                if (fv.vt == VT_DISPATCH && fv.pdispVal) {
                    f_refs_before = IDispatch_AddRef(fv.pdispVal) - 1;
                    IDispatch_Release(fv.pdispVal);
                }

                /* 8a. SEH unwind inside o.f(argObj): neither argObj nor sd (o.f) may leak */
                TrackDisp arg_obj = { { &g_td_vtbl }, 1, FALSE, 0, 0 };
                VARIANT varg;
                VariantInit(&varg);
                varg.vt = VT_DISPATCH;
                varg.pdispVal = &arg_obj.disp;
                DISPPARAMS dp = { &varg, NULL, 1, 0 };
                LONG hits_before = g_exc_hits;
                if (setjmp(g_jb) == 0) {
                    g_catch_exc = 1;
                    IDispatchEx_InvokeEx(odex, fid, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
                    g_catch_exc = 0;
                }
                CHECK(g_exc_hits == hits_before + 1, "InvokeEx SEH caught");
                CHECK(arg_obj.refs == 1, "fwd_args VARIANT leaked on SEH unwind (refs=%ld, expected 1)", (long)arg_obj.refs);

                if (fv.vt == VT_DISPATCH && fv.pdispVal) {
                    ULONG f_refs_after = IDispatch_AddRef(fv.pdispVal) - 1;
                    IDispatch_Release(fv.pdispVal);
                    CHECK(f_refs_after == f_refs_before, "sd (o.f) leaked on SEH unwind (before=%lu after=%lu)",
                          (unsigned long)f_refs_before, (unsigned long)f_refs_after);
                }

                /* 8a-2 (review #3): SEH inside aobj->set_member AddRef during call_with_this setup
                 * (1st AddRef is VariantCopy into fwd_args; 2nd AddRef is aobj->set_member("0", args[0])) */
                TrackDisp ar_seh_obj = { { &g_td_vtbl }, 1, FALSE, 2, 0 };
                VARIANT var2;
                VariantInit(&var2);
                var2.vt = VT_DISPATCH;
                var2.pdispVal = &ar_seh_obj.disp;
                DISPPARAMS dp2 = { &var2, NULL, 1, 0 };
                hits_before = g_exc_hits;
                if (setjmp(g_jb) == 0) {
                    g_catch_exc = 1;
                    IDispatchEx_InvokeEx(odex, fid, 0, DISPATCH_METHOD, &dp2, NULL, NULL, NULL);
                    g_catch_exc = 0;
                }
                CHECK(g_exc_hits == hits_before + 1, "call_with_this AddRef SEH caught");
                CHECK(ar_seh_obj.refs == 1, "call_with_this early SEH leaked arg/aobj (refs=%ld, expected 1)", (long)ar_seh_obj.refs);

                /* 8a-3 (review #2a): clearing o.f must drop o.f refcount by exactly 1 (no leaked VarHolder vb;
                 * remaining refs are fv + f.prototype.constructor) */
                CHECK(IDispatchEx_DeleteMemberByName(odex, bf, 0) == S_OK, "DeleteMemberByName(f)");
                if (fv.vt == VT_DISPATCH && fv.pdispVal) {
                    ULONG f_refs_final = IDispatch_AddRef(fv.pdispVal) - 1;
                    IDispatch_Release(fv.pdispVal);
                    CHECK(f_refs_final == f_refs_before - 1,
                          "o.f leaked VarHolder vb on SEH unwind (before=%lu final=%lu, expected %lu)",
                          (unsigned long)f_refs_before, (unsigned long)f_refs_final, (unsigned long)(f_refs_before - 1));
                }
                VariantClear(&fv);

                /* 8a-4 (review #2b): external guest IDispatch property o.ext() raising SEH must not leak VarHolder/ext */
                BSTR bext = SysAllocString(L"ext");
                DISPID ext_id = 0;
                CHECK(IDispatchEx_GetDispID(odex, bext, fdexNameEnsure, &ext_id) == S_OK, "GetDispID(ext)");
                TrackDisp ext_obj = { { &g_td_vtbl }, 1, TRUE, 0, 0 };
                VARIANT vext;
                VariantInit(&vext);
                vext.vt = VT_DISPATCH;
                vext.pdispVal = &ext_obj.disp;
                DISPID put_id = DISPID_PROPERTYPUT;
                DISPPARAMS dp_put = { &vext, &put_id, 1, 1 };
                CHECK(IDispatchEx_InvokeEx(odex, ext_id, 0, DISPATCH_PROPERTYPUTREF, &dp_put, NULL, NULL, NULL) == S_OK, "set o.ext");
                hits_before = g_exc_hits;
                if (setjmp(g_jb) == 0) {
                    g_catch_exc = 1;
                    IDispatchEx_InvokeEx(odex, ext_id, 0, DISPATCH_METHOD, &empty, NULL, NULL, NULL);
                    g_catch_exc = 0;
                }
                CHECK(g_exc_hits == hits_before + 1, "o.ext() SEH caught");
                CHECK(IDispatchEx_DeleteMemberByName(odex, bext, 0) == S_OK, "DeleteMemberByName(ext)");
                CHECK(ext_obj.refs == 1, "external disp branch leaked VarHolder/ext on SEH unwind (refs=%ld, expected 1)", (long)ext_obj.refs);
                SysFreeString(bext);

                /* 8b. cArgs > 4096 succeeds on valid buffer (no artificial 4096 cap), while NULL rgvarg fails cleanly */
                const UINT big_n = 5000;
                VARIANT *big_args = (VARIANT *)VirtualAlloc(NULL, big_n * sizeof(VARIANT), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(big_args != NULL, "VirtualAlloc big_args");
                if (big_args) {
                    DISPPARAMS big_dp = { big_args, NULL, big_n, 0 };
                    VARIANT res;
                    VariantInit(&res);
                    hr = IDispatchEx_InvokeEx(odex, gid, 0, DISPATCH_METHOD, &big_dp, &res, NULL, NULL);
                    CHECK(hr == S_OK, "InvokeEx(cArgs=5000) expected S_OK, got %#lx", (unsigned long)hr);
                    VariantClear(&res);
                    DISPPARAMS null_dp = { NULL, NULL, big_n, 0 };
                    hr = IDispatchEx_InvokeEx(odex, gid, 0, DISPATCH_METHOD, &null_dp, &res, NULL, NULL);
                    CHECK(FAILED(hr), "InvokeEx(rgvarg=NULL, cArgs=5000) expected failure, got %#lx", (unsigned long)hr);
                    VariantClear(&res);
                    VirtualFree(big_args, 0, MEM_RELEASE);
                }

                SysFreeString(bf);
                SysFreeString(bg);
                IDispatchEx_Release(odex);
            }
        }
        VariantClear(&ov);
        IDispatch_Release(glob);
    }

    IActiveScript_Close(as);
    asp->lpVtbl->Release(asp);
    IActiveScript_Release(as);
}

/* ============================================================================
 * 4. H14P6A-9: p2_web_ifaces SEH unwind in BindHost & VBSAX BstrGuard
 * ============================================================================ */
static const GUID kCLSID_HTMLDocument    = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IBindHost         = { 0xFC4801A1, 0x2BA9, 0x11CF, { 0xA2,0x29,0x00,0xAA,0x00,0x3D,0x73,0x52 } };
static const GUID kCLSID_SAXXMLReader60  = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kIID_IVBSAXXMLReader   = { 0x8C033CAA, 0x6CD6, 0x4F73, { 0xB7,0x28,0x45,0x31,0xAF,0x74,0x94,0x5F } };
static const GUID kIID_IVBSAXContentHdl  = { 0x2ED7290A, 0x4DD5, 0x4B46, { 0xBB,0x26,0x4E,0x41,0x55,0xE7,0x7F,0xAA } };

typedef struct IBindHostVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateMoniker)(void *, LPOLESTR, IBindCtx *, IMoniker **, DWORD);
    HRESULT (WINAPI *MonikerBindToStorage)(void *, IMoniker *, IBindCtx *, IUnknown *, REFIID, void **);
    HRESULT (WINAPI *MonikerBindToObject)(void *, IMoniker *, IBindCtx *, IUnknown *, REFIID, void **);
} IBindHostVtbl_t;
typedef struct IBindHost_t { IBindHostVtbl_t *lpVtbl; } IBindHost_t;

typedef struct TrackBC {
    IBindCtx bc;
    LONG refs;
} TrackBC;

static HRESULT WINAPI tbc_qi(IBindCtx *i, REFIID r, void **p)
{
    TrackBC *t = (TrackBC *)i; *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IBindCtx)) { InterlockedIncrement(&t->refs); *p = &t->bc; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI tbc_ar(IBindCtx *i) { return (ULONG)InterlockedIncrement(&((TrackBC *)i)->refs); }
static ULONG WINAPI tbc_rel(IBindCtx *i) { return (ULONG)InterlockedDecrement(&((TrackBC *)i)->refs); }
static HRESULT WINAPI tbc_stub(IBindCtx *i) { (void)i; return E_NOTIMPL; }

static IBindCtxVtbl g_tbc_vtbl = {
    tbc_qi, tbc_ar, tbc_rel,
    (void *)tbc_stub, (void *)tbc_stub, (void *)tbc_stub,
    (void *)tbc_stub, (void *)tbc_stub, (void *)tbc_stub,
    (void *)tbc_stub, (void *)tbc_stub, (void *)tbc_stub, (void *)tbc_stub
};

typedef struct SehMoniker {
    IMoniker mk;
    LONG refs;
} SehMoniker;

static HRESULT WINAPI smk_qi(IMoniker *i, REFIID r, void **p) { (void)i; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI smk_ar(IMoniker *i) { return (ULONG)InterlockedIncrement(&((SehMoniker *)i)->refs); }
static ULONG WINAPI smk_rel(IMoniker *i) { return (ULONG)InterlockedDecrement(&((SehMoniker *)i)->refs); }
static HRESULT WINAPI smk_stub(IMoniker *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI smk_bind_obj(IMoniker *i, IBindCtx *bc, IMoniker *l, REFIID r, void **p)
{
    (void)i; (void)bc; (void)l; (void)r; (void)p;
    RaiseException(H14_UNWIND_EXC, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI smk_bind_stg(IMoniker *i, IBindCtx *bc, IMoniker *l, REFIID r, void **p)
{
    (void)i; (void)bc; (void)l; (void)r; (void)p;
    RaiseException(H14_UNWIND_EXC, 0, 0, NULL);
    return E_FAIL;
}

static IMonikerVtbl g_smk_vtbl = {
    smk_qi, smk_ar, smk_rel,
    (void *)smk_stub, (void *)smk_stub, (void *)smk_stub, (void *)smk_stub, (void *)smk_stub,
    smk_bind_obj, smk_bind_stg,
    (void *)smk_stub, (void *)smk_stub, (void *)smk_stub, (void *)smk_stub, (void *)smk_stub,
    (void *)smk_stub, (void *)smk_stub, (void *)smk_stub, (void *)smk_stub, (void *)smk_stub,
    (void *)smk_stub, (void *)smk_stub, (void *)smk_stub
};

/* IVBSAXXMLReader / IVBSAXContentHandler minimal C vtables */
typedef struct IVBSAXXMLReaderVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *getFeature)(void *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(void *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(void *, BSTR, VARIANT *);
    HRESULT (WINAPI *putProperty)(void *, BSTR, VARIANT);
    HRESULT (WINAPI *get_entityResolver)(void *, void **);
    HRESULT (WINAPI *putref_entityResolver)(void *, void *);
    HRESULT (WINAPI *get_contentHandler)(void *, void **);
    HRESULT (WINAPI *putref_contentHandler)(void *, void *);
    HRESULT (WINAPI *get_dtdHandler)(void *, void **);
    HRESULT (WINAPI *putref_dtdHandler)(void *, void *);
    HRESULT (WINAPI *get_errorHandler)(void *, void **);
    HRESULT (WINAPI *putref_errorHandler)(void *, void *);
    HRESULT (WINAPI *get_baseURL)(void *, BSTR *);
    HRESULT (WINAPI *put_baseURL)(void *, BSTR);
    HRESULT (WINAPI *get_secureBaseURL)(void *, BSTR *);
    HRESULT (WINAPI *put_secureBaseURL)(void *, BSTR);
    HRESULT (WINAPI *parse)(void *, VARIANT);
    HRESULT (WINAPI *parseURL)(void *, BSTR);
} IVBSAXXMLReaderVtbl_t;
typedef struct IVBSAXXMLReader_t { IVBSAXXMLReaderVtbl_t *lpVtbl; } IVBSAXXMLReader_t;

typedef struct IVBSAXContentHandlerVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *putref_documentLocator)(void *, void *);
    HRESULT (WINAPI *startDocument)(void *);
    HRESULT (WINAPI *endDocument)(void *);
    HRESULT (WINAPI *startPrefixMapping)(void *, BSTR *, BSTR *);
    HRESULT (WINAPI *endPrefixMapping)(void *, BSTR *);
    HRESULT (WINAPI *startElement)(void *, BSTR *, BSTR *, BSTR *, void *);
    HRESULT (WINAPI *endElement)(void *, BSTR *, BSTR *, BSTR *);
    HRESULT (WINAPI *characters)(void *, BSTR *);
    HRESULT (WINAPI *ignorableWhitespace)(void *, BSTR *);
    HRESULT (WINAPI *processingInstruction)(void *, BSTR *, BSTR *);
    HRESULT (WINAPI *skippedEntity)(void *, BSTR *);
} IVBSAXContentHandlerVtbl_t;

typedef struct SehVbSaxCh {
    IVBSAXContentHandlerVtbl_t *lpVtbl;
    LONG refs;
    BSTR seen_local;
    BSTR seen_qname;
    int seen_start;
} SehVbSaxCh;

static HRESULT WINAPI vbsax_qi(void *i, REFIID r, void **p)
{
    SehVbSaxCh *c = (SehVbSaxCh *)i; *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &kIID_IVBSAXContentHdl)) {
        InterlockedIncrement(&c->refs); *p = c; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI vbsax_ar(void *i) { return (ULONG)InterlockedIncrement(&((SehVbSaxCh *)i)->refs); }
static ULONG WINAPI vbsax_rel(void *i) { return (ULONG)InterlockedDecrement(&((SehVbSaxCh *)i)->refs); }
static HRESULT WINAPI vbsax_ok(void *i) { (void)i; return S_OK; }
static HRESULT WINAPI vbsax_putref_loc(void *i, void *loc) { (void)i; (void)loc; return S_OK; }
static HRESULT WINAPI vbsax_start_pm(void *i, BSTR *a, BSTR *b) { (void)i; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI vbsax_end_pm(void *i, BSTR *a) { (void)i; (void)a; return S_OK; }
static HRESULT WINAPI vbsax_start_el(void *i, BSTR *uri, BSTR *local, BSTR *qname, void *atts)
{
    SehVbSaxCh *c = (SehVbSaxCh *)i;
    (void)uri; (void)atts;
    c->seen_start++;
    c->seen_local = local ? *local : NULL;
    c->seen_qname = qname ? *qname : NULL;
    RaiseException(H14_UNWIND_EXC, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI vbsax_end_el(void *i, BSTR *a, BSTR *b, BSTR *c) { (void)i; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI vbsax_chars(void *i, BSTR *a) { (void)i; (void)a; return S_OK; }
static HRESULT WINAPI vbsax_pi(void *i, BSTR *a, BSTR *b) { (void)i; (void)a; (void)b; return S_OK; }

static IVBSAXContentHandlerVtbl_t g_vbsax_ch_vtbl = {
    vbsax_qi, vbsax_ar, vbsax_rel,
    (void *)td_gtic, (void *)td_gti, (void *)td_gids, (void *)td_invoke,
    vbsax_putref_loc, vbsax_ok, vbsax_ok,
    vbsax_start_pm, vbsax_end_pm, vbsax_start_el, vbsax_end_el,
    vbsax_chars, vbsax_chars, vbsax_pi, vbsax_chars
};

static void test_h14p6a_9_web_ifaces(void)
{
    /* 9a. BindHost::MonikerBindToStorage / MonikerBindToObject SEH unwind must release bc */
    IUnknown *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(HTMLDocument) for BindHost hr=%#lx", (unsigned long)hr);
    if (doc) {
        IBindHost_t *bh = NULL;
        hr = IUnknown_QueryInterface(doc, &kIID_IBindHost, (void **)&bh);
        CHECK(hr == S_OK && bh != NULL, "HTMLDocument QI(IBindHost) hr=%#lx", (unsigned long)hr);
        if (bh) {
            TrackBC bc = { { &g_tbc_vtbl }, 1 };
            SehMoniker mk = { { &g_smk_vtbl }, 1 };
            void *out = NULL;

            LONG hits_before = g_exc_hits;
            if (setjmp(g_jb) == 0) {
                g_catch_exc = 1;
                bh->lpVtbl->MonikerBindToStorage(bh, &mk.mk, &bc.bc, NULL, &IID_IStream, &out);
                g_catch_exc = 0;
            }
            CHECK(g_exc_hits == hits_before + 1, "MonikerBindToStorage SEH caught");
            CHECK(bc.refs == 1, "BindHost MonikerBindToStorage leaked pBC on SEH unwind (refs=%ld, expected 1)", (long)bc.refs);

            hits_before = g_exc_hits;
            if (setjmp(g_jb) == 0) {
                g_catch_exc = 1;
                bh->lpVtbl->MonikerBindToObject(bh, &mk.mk, &bc.bc, NULL, &IID_IUnknown, &out);
                g_catch_exc = 0;
            }
            CHECK(g_exc_hits == hits_before + 1, "MonikerBindToObject SEH caught");
            CHECK(bc.refs == 1, "BindHost MonikerBindToObject leaked pBC on SEH unwind (refs=%ld, expected 1)", (long)bc.refs);

            bh->lpVtbl->Release(bh);
        }
        IUnknown_Release(doc);
    }

    /* 9b. VBSAXXMLReader BstrGuard SEH unwind frees BSTRs (verified via BSTR TLS cache reuse) */
    IVBSAXXMLReader_t *rdr = NULL;
    hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &kIID_IVBSAXXMLReader, (void **)&rdr);
    CHECK(hr == S_OK && rdr != NULL, "CoCreateInstance(SAXXMLReader60, IVBSAXXMLReader) hr=%#lx", (unsigned long)hr);
    if (rdr) {
        SehVbSaxCh ch;
        memset(&ch, 0, sizeof(ch));
        ch.lpVtbl = &g_vbsax_ch_vtbl;
        ch.refs = 1;
        hr = rdr->lpVtbl->putref_contentHandler(rdr, &ch);
        CHECK(hr == S_OK, "VBSAXXMLReader putref_contentHandler hr=%#lx", (unsigned long)hr);

        /* Drain small BSTR TLS cache slots so freed BSTRs from startElement land in the cache */
        BSTR drain[8];
        for (int i = 0; i < 8; i++) drain[i] = SysAllocString(L"xxxx");

        VARIANT inp;
        VariantInit(&inp);
        inp.vt = VT_BSTR;
        inp.bstrVal = SysAllocString(L"<item/>");

        LONG hits_before = g_exc_hits;
        if (setjmp(g_jb) == 0) {
            g_catch_exc = 1;
            rdr->lpVtbl->parse(rdr, inp);
            g_catch_exc = 0;
        }
        CHECK(g_exc_hits == hits_before + 1, "VBSAX startElement SEH caught");
        CHECK(ch.seen_start == 1 && ch.seen_local != NULL && ch.seen_qname != NULL, "VBSAX startElement captured BSTRs");

        /* Allocate 6 small BSTRs; if BstrGuard freed seen_local & seen_qname on SEH unwind, both reappear from cache */
        BSTR probe[6];
        int local_reused = 0, qname_reused = 0;
        for (int i = 0; i < 6; i++) {
            probe[i] = SysAllocString(L"item");
            if (probe[i] == ch.seen_local) local_reused = 1;
            if (probe[i] == ch.seen_qname) qname_reused = 1;
        }
        CHECK(local_reused && qname_reused, "VBSAX BstrGuard freed BSTRs on SEH unwind (local=%d qname=%d)", local_reused, qname_reused);
        for (int i = 0; i < 6; i++) SysFreeString(probe[i]);
        for (int i = 0; i < 8; i++) SysFreeString(drain[i]);
        VariantClear(&inp);

        rdr->lpVtbl->putref_contentHandler(rdr, NULL);
        rdr->lpVtbl->Release(rdr);
    }
}

/* ============================================================================
 * 5. H14P6A-18: mshtml_doc IHlinkTarget::Navigate doc_site SEH unwind leak
 * ============================================================================ */
static const GUID kIID_IHlinkTarget    = { 0x79EAC9C4, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IOleDocumentSite = { 0xB722BCC7, 0x4E68, 0x101B, { 0xA2,0xBC,0x00,0xAA,0x00,0x40,0x47,0x70 } };

typedef struct IHlinkTargetVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetBrowseContext)(void *, IUnknown *);
    HRESULT (WINAPI *GetBrowseContext)(void *, IUnknown **);
    HRESULT (WINAPI *Navigate)(void *, DWORD, LPCWSTR);
} IHlinkTargetVtbl_t;
typedef struct IHlinkTarget_t { IHlinkTargetVtbl_t *lpVtbl; } IHlinkTarget_t;

typedef struct IOleDocumentSiteVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *ActivateMe)(void *, void *);
} IOleDocumentSiteVtbl_t;

typedef struct IServiceProviderVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *QueryService)(void *, REFGUID, REFIID, void **);
} IServiceProviderVtbl_t;
typedef struct IServiceProvider_t { IServiceProviderVtbl_t *lpVtbl; } IServiceProvider_t;

typedef struct SehDocSite {
    IOleClientSite          cs;
    IOleDocumentSiteVtbl_t *ds_vtbl;
    IServiceProviderVtbl_t *sp_vtbl;
    LONG refs;
    LONG activate_calls;
    LONG qs_calls;
} SehDocSite;

static HRESULT WINAPI sds_qi(IOleClientSite *i, REFIID r, void **p)
{
    SehDocSite *s = (SehDocSite *)i; *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IOleClientSite)) {
        InterlockedIncrement(&s->refs); *p = &s->cs; return S_OK;
    }
    if (IsEqualIID(r, &kIID_IOleDocumentSite)) {
        InterlockedIncrement(&s->refs); *p = &s->ds_vtbl; return S_OK;
    }
    if (IsEqualIID(r, &IID_IServiceProvider)) {
        InterlockedIncrement(&s->refs); *p = &s->sp_vtbl; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI sds_ar(IOleClientSite *i) { return (ULONG)InterlockedIncrement(&((SehDocSite *)i)->refs); }
static ULONG WINAPI sds_rel(IOleClientSite *i) { return (ULONG)InterlockedDecrement(&((SehDocSite *)i)->refs); }
static HRESULT WINAPI sds_stub(IOleClientSite *i) { (void)i; return E_NOTIMPL; }

static IOleClientSiteVtbl g_sds_cs_vtbl = {
    sds_qi, sds_ar, sds_rel,
    (void *)sds_stub, (void *)sds_stub, (void *)sds_stub,
    (void *)sds_stub, (void *)sds_stub, (void *)sds_stub
};

static SehDocSite *sds_from_ds(void *ds) { return (SehDocSite *)((char *)ds - offsetof(SehDocSite, ds_vtbl)); }
static HRESULT WINAPI sds_ds_qi(void *ds, REFIID r, void **p) { return sds_qi(&sds_from_ds(ds)->cs, r, p); }
static ULONG WINAPI sds_ds_ar(void *ds) { return sds_ar(&sds_from_ds(ds)->cs); }
static ULONG WINAPI sds_ds_rel(void *ds) { return sds_rel(&sds_from_ds(ds)->cs); }
static HRESULT WINAPI sds_ds_activate(void *ds, void *view)
{
    SehDocSite *s = sds_from_ds(ds);
    (void)view;
    InterlockedIncrement(&s->activate_calls);
    RaiseException(H14_UNWIND_EXC, 0, 0, NULL);
    return S_OK;
}

static IOleDocumentSiteVtbl_t g_sds_ds_vtbl = { sds_ds_qi, sds_ds_ar, sds_ds_rel, sds_ds_activate };

static SehDocSite *sds_from_sp(void *sp) { return (SehDocSite *)((char *)sp - offsetof(SehDocSite, sp_vtbl)); }
static HRESULT WINAPI sds_sp_qi(void *sp, REFIID r, void **p) { return sds_qi(&sds_from_sp(sp)->cs, r, p); }
static ULONG WINAPI sds_sp_ar(void *sp) { return sds_ar(&sds_from_sp(sp)->cs); }
static ULONG WINAPI sds_sp_rel(void *sp) { return sds_rel(&sds_from_sp(sp)->cs); }
static HRESULT WINAPI sds_sp_qs(void *sp, REFGUID svc, REFIID iid, void **ppv)
{
    SehDocSite *s = sds_from_sp(sp);
    (void)svc; (void)iid; (void)ppv;
    InterlockedIncrement(&s->qs_calls);
    RaiseException(H14_UNWIND_EXC, 0, 0, NULL);
    return E_NOINTERFACE;
}

static IServiceProviderVtbl_t g_sds_sp_vtbl = { sds_sp_qi, sds_sp_ar, sds_sp_rel, sds_sp_qs };

static void test_h14p6a_18_mshtml_doc_navigate(void)
{
    IOleObject *ole = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&ole);
    CHECK(hr == S_OK && ole != NULL, "CoCreateInstance(HTMLDocument, IOleObject) hr=%#lx", (unsigned long)hr);
    if (!ole) return;

    SehDocSite site;
    memset(&site, 0, sizeof(site));
    site.cs.lpVtbl = &g_sds_cs_vtbl;
    site.ds_vtbl = &g_sds_ds_vtbl;
    site.sp_vtbl = &g_sds_sp_vtbl;
    site.refs = 1;

    hr = IOleObject_SetClientSite(ole, &site.cs);
    CHECK(hr == S_OK, "HTMLDocument SetClientSite hr=%#lx", (unsigned long)hr);

    IHlinkTarget_t *ht = NULL;
    hr = IOleObject_QueryInterface(ole, &kIID_IHlinkTarget, (void **)&ht);
    CHECK(hr == S_OK && ht != NULL, "HTMLDocument QI(IHlinkTarget) hr=%#lx", (unsigned long)hr);
    if (ht) {
        LONG refs_before = site.refs;
        LONG hits_before = g_exc_hits;
        if (setjmp(g_jb) == 0) {
            g_catch_exc = 1;
            ht->lpVtbl->Navigate(ht, 0, L"http://example.invalid/nav");
            g_catch_exc = 0;
        }
        CHECK(site.activate_calls == 1, "IOleDocumentSite::ActivateMe called (%ld)", (long)site.activate_calls);
        CHECK(g_exc_hits == hits_before + 1, "Navigate ActivateMe SEH caught");
        CHECK(site.refs == refs_before, "mshtml_doc Navigate leaked doc_site on SEH unwind (before=%ld after=%ld)",
              (long)refs_before, (long)site.refs);
        ht->lpVtbl->Release(ht);
    }

    /* Sibling (review #4): IServiceProvider::QueryService forwarding to client site must release csp on SEH unwind */
    IServiceProvider_t *sp = NULL;
    hr = IOleObject_QueryInterface(ole, &IID_IServiceProvider, (void **)&sp);
    CHECK(hr == S_OK && sp != NULL, "HTMLDocument QI(IServiceProvider) hr=%#lx", (unsigned long)hr);
    if (sp) {
        static const GUID kUnknownSvc = { 0x14401440, 0x1440, 0x1440, { 0x14,0x40,0x14,0x40,0x14,0x40,0x14,0x40 } };
        void *out = NULL;
        LONG refs_before = site.refs;
        LONG hits_before = g_exc_hits;
        if (setjmp(g_jb) == 0) {
            g_catch_exc = 1;
            sp->lpVtbl->QueryService(sp, &kUnknownSvc, &IID_IUnknown, &out);
            g_catch_exc = 0;
        }
        CHECK(site.qs_calls == 1, "client site QueryService called (%ld)", (long)site.qs_calls);
        CHECK(g_exc_hits == hits_before + 1, "QueryService SEH caught");
        CHECK(site.refs == refs_before, "mshtml_doc QueryService leaked csp on SEH unwind (before=%ld after=%ld)",
              (long)refs_before, (long)site.refs);
        sp->lpVtbl->Release(sp);
    }

    IOleObject_SetClientSite(ole, NULL);
    IOleObject_Release(ole);
}

/* ============================================================================
 * 6. H14P6A-21: ScriptControl IOleObject::Advise/Unadvise SEH unwind
 * ============================================================================ */
static const GUID kCLSID_ShellFolderViewOC = { 0x9BA05971, 0xF6A8, 0x11CF, { 0xA4,0x42,0x00,0xA0,0xC9,0x0A,0x8F,0x39 } };
#ifndef _WIN64
static const GUID kCLSID_ScriptControl = { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F,0xF2,0x00,0xA0,0xD1,0x00,0x38,0xBC } };
#endif

typedef struct SehAdvSink {
    IAdviseSink sink;
    LONG refs;
    BOOL raise_on_addref;
    BOOL raise_on_release;
} SehAdvSink;

static HRESULT WINAPI sas_qi(IAdviseSink *i, REFIID r, void **p)
{
    SehAdvSink *s = (SehAdvSink *)i; *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IAdviseSink)) {
        InterlockedIncrement(&s->refs); *p = &s->sink; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI sas_ar(IAdviseSink *i)
{
    SehAdvSink *s = (SehAdvSink *)i;
    if (s->raise_on_addref) RaiseException(H14_UNWIND_EXC, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI sas_rel(IAdviseSink *i)
{
    SehAdvSink *s = (SehAdvSink *)i;
    if (s->raise_on_release) {
        s->raise_on_release = FALSE;
        InterlockedDecrement(&s->refs);
        RaiseException(H14_UNWIND_EXC, 0, 0, NULL);
    }
    return (ULONG)InterlockedDecrement(&s->refs);
}
static void WINAPI sas_void(IAdviseSink *i) { (void)i; }

static IAdviseSinkVtbl g_sas_vtbl = {
    sas_qi, sas_ar, sas_rel,
    (void *)sas_void, (void *)sas_void, (void *)sas_void, (void *)sas_void, (void *)sas_void
};

static void exercise_ole_advise_unwind(const GUID *clsid, const char *label)
{
    IOleObject *ole = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&ole);
    CHECK(hr == S_OK && ole != NULL, "CoCreateInstance(%s, IOleObject) hr=%#lx", label, (unsigned long)hr);
    if (!ole) return;

    SehAdvSink sink = { { &g_sas_vtbl }, 1, TRUE, FALSE };
    DWORD cookie = 0;
    LONG hits_before = g_exc_hits;
    if (setjmp(g_jb) == 0) {
        g_catch_exc = 1;
        IOleObject_Advise(ole, &sink.sink, &cookie);
        g_catch_exc = 0;
    }
    CHECK(g_exc_hits == hits_before + 1, "%s Advise SEH caught", label);

    /* Normal Advise + Unadvise with SEH inside Release */
    sink.raise_on_addref = FALSE;
    hr = IOleObject_Advise(ole, &sink.sink, &cookie);
    CHECK(hr == S_OK && cookie != 0, "%s Advise normal hr=%#lx cookie=%lu", label, (unsigned long)hr, (unsigned long)cookie);
    sink.raise_on_release = TRUE;
    hits_before = g_exc_hits;
    if (setjmp(g_jb) == 0) {
        g_catch_exc = 1;
        IOleObject_Unadvise(ole, cookie);
        g_catch_exc = 0;
    }
    CHECK(g_exc_hits == hits_before + 1, "%s Unadvise SEH caught", label);
    CHECK(sink.refs == 1, "%s sink refs=%ld", label, (long)sink.refs);

    IOleObject_Release(ole);
}

static void test_h14p6a_21_advise_unwind(void)
{
    exercise_ole_advise_unwind(&kCLSID_ShellFolderViewOC, "ShellFolderViewOC");
#ifndef _WIN64
    exercise_ole_advise_unwind(&kCLSID_ScriptControl, "ScriptControl");
#endif
}

/* ============================================================================
 * 7. H14P6A-25: AnalyticsVersionInfo::get_DeviceFamilyVersion UBR > 0xFFFF mask
 * ============================================================================ */
typedef void *HSTRING_t;
typedef HRESULT (WINAPI *pfn_WinCreateStr)(LPCWSTR, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *pfn_WinDelStr)(HSTRING_t);
typedef LPCWSTR (WINAPI *pfn_WinGetBuf)(HSTRING_t, UINT32 *);
typedef HRESULT (WINAPI *pfn_RoGetAF)(HSTRING_t, REFIID, void **);

typedef struct IInspectableVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
} IInspectableVtbl_t;

typedef struct IAnalyticsVersionInfoVtbl_t {
    IInspectableVtbl_t base;
    HRESULT (WINAPI *get_DeviceFamily)(void *, HSTRING_t *);
    HRESULT (WINAPI *get_DeviceFamilyVersion)(void *, HSTRING_t *);
} IAnalyticsVersionInfoVtbl_t;
typedef struct IAnalyticsVersionInfo_t { IAnalyticsVersionInfoVtbl_t *lpVtbl; } IAnalyticsVersionInfo_t;

typedef struct IAnalyticsInfoStaticsVtbl_t {
    IInspectableVtbl_t base;
    HRESULT (WINAPI *get_VersionInfo)(void *, IAnalyticsVersionInfo_t **);
    HRESULT (WINAPI *get_DeviceForm)(void *, HSTRING_t *);
} IAnalyticsInfoStaticsVtbl_t;
typedef struct IAnalyticsInfoStatics_t { IAnalyticsInfoStaticsVtbl_t *lpVtbl; } IAnalyticsInfoStatics_t;

static void test_h14p6a_25_analytics_ubr(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibrary(combase.dll)");
    if (!combase) return;
    pfn_WinCreateStr fn_cs = (pfn_WinCreateStr)GetProcAddress(combase, "WindowsCreateString");
    pfn_WinDelStr    fn_ds = (pfn_WinDelStr)GetProcAddress(combase, "WindowsDeleteString");
    pfn_WinGetBuf    fn_gb = (pfn_WinGetBuf)GetProcAddress(combase, "WindowsGetStringRawBuffer");
    pfn_RoGetAF      fn_af = (pfn_RoGetAF)GetProcAddress(combase, "RoGetActivationFactory");
    CHECK(fn_cs && fn_ds && fn_gb && fn_af, "WinRT exports present");
    if (!fn_cs || !fn_ds || !fn_gb || !fn_af) return;

    static const GUID kIID_IAnalyticsInfoStatics = { 0x1d5ee066, 0x188d, 0x5ba9, { 0x43, 0x87, 0xac, 0xae, 0xb0, 0xe7, 0xe3, 0x05 } };
    HSTRING_t cls = NULL;
    const WCHAR *cname = L"Windows.System.Profile.AnalyticsInfo";
    CHECK(fn_cs(cname, (UINT32)wcslen(cname), &cls) == S_OK, "WindowsCreateString AnalyticsInfo");

    IAnalyticsInfoStatics_t *st = NULL;
    HRESULT hr = fn_af(cls, &kIID_IAnalyticsInfoStatics, (void **)&st);
    fn_ds(cls);
    CHECK(hr == S_OK && st != NULL, "RoGetActivationFactory(AnalyticsInfo) hr=%#lx", (unsigned long)hr);
    if (!st) return;

    IAnalyticsVersionInfo_t *vi = NULL;
    hr = st->lpVtbl->get_VersionInfo(st, &vi);
    CHECK(hr == S_OK && vi != NULL, "get_VersionInfo hr=%#lx", (unsigned long)hr);
    if (!vi) { st->lpVtbl->base.Release(st); return; }

    /* Save existing UBR (if any) and read baseline build from get_DeviceFamilyVersion */
    HKEY hk = NULL;
    DWORD old_ubr = 0, old_type = 0, old_sz = sizeof(old_ubr);
    BOOL had_ubr = FALSE;
    LONG r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion",
                             0, NULL, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegCreateKeyEx CurrentVersion r=%ld", (long)r);
    if (hk) {
        if (RegQueryValueExW(hk, L"UBR", NULL, &old_type, (BYTE *)&old_ubr, &old_sz) == ERROR_SUCCESS && old_type == REG_DWORD)
            had_ubr = TRUE;

        /* Set UBR = 0 (baseline) to capture exact expected build */
        DWORD zero = 0;
        RegSetValueExW(hk, L"UBR", 0, REG_DWORD, (const BYTE *)&zero, sizeof(zero));
        HSTRING_t v0s = NULL;
        hr = vi->lpVtbl->get_DeviceFamilyVersion(vi, &v0s);
        CHECK(hr == S_OK && v0s != NULL, "get_DeviceFamilyVersion(UBR=0) hr=%#lx", (unsigned long)hr);
        uint64_t ver0 = 0;
        if (v0s) {
            UINT32 len = 0;
            LPCWSTR buf = fn_gb(v0s, &len);
            ver0 = _wcstoui64(buf, NULL, 10);
            fn_ds(v0s);
        }
        uint16_t base_build = (uint16_t)((ver0 >> 16) & 0xFFFFu);

        /* Set UBR = 0x00010002 (> 0xFFFF): bit 16 MUST NOT leak into build field! */
        DWORD big_ubr = 0x00010002u;
        RegSetValueExW(hk, L"UBR", 0, REG_DWORD, (const BYTE *)&big_ubr, sizeof(big_ubr));
        HSTRING_t v1s = NULL;
        hr = vi->lpVtbl->get_DeviceFamilyVersion(vi, &v1s);
        CHECK(hr == S_OK && v1s != NULL, "get_DeviceFamilyVersion(UBR=0x10002) hr=%#lx", (unsigned long)hr);
        uint64_t ver1 = 0;
        if (v1s) {
            UINT32 len = 0;
            LPCWSTR buf = fn_gb(v1s, &len);
            ver1 = _wcstoui64(buf, NULL, 10);
            fn_ds(v1s);
        }
        uint16_t got_build = (uint16_t)((ver1 >> 16) & 0xFFFFu);
        uint16_t got_rev   = (uint16_t)(ver1 & 0xFFFFu);
        CHECK(got_build == base_build, "get_DeviceFamilyVersion UBR overflow corrupted build (base=%u got=%u)",
              (unsigned)base_build, (unsigned)got_build);
        CHECK(got_rev == 0x0002u, "get_DeviceFamilyVersion rev=%u (expected 2)", (unsigned)got_rev);

        /* Restore original UBR */
        if (had_ubr) RegSetValueExW(hk, L"UBR", 0, REG_DWORD, (const BYTE *)&old_ubr, sizeof(old_ubr));
        else RegDeleteValueW(hk, L"UBR");
        RegCloseKey(hk);
    }

    vi->lpVtbl->base.Release(vi);
    st->lpVtbl->base.Release(st);
}

/* ============================================================================
 * 8. H14P6A-26: mshtml_events invoke_handler frees guest EXCEPINFO BSTRs
 * ============================================================================ */
static const GUID kIID_IEventTarget   = { 0x305104B9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IDocumentEvent = { 0x305104BC, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IDOMEvent      = { 0x305104BA, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

typedef struct IEventTargetVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *addEventListener)(void *, BSTR, IDispatch *, VARIANT_BOOL);
    HRESULT (WINAPI *removeEventListener)(void *, BSTR, IDispatch *, VARIANT_BOOL);
    HRESULT (WINAPI *dispatchEvent)(void *, void *, VARIANT_BOOL *);
} IEventTargetVtbl_t;
typedef struct IEventTarget_t { IEventTargetVtbl_t *lpVtbl; } IEventTarget_t;

typedef struct IDocumentEventVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *createEvent)(void *, BSTR, void **);
} IDocumentEventVtbl_t;
typedef struct IDocumentEvent_t { IDocumentEventVtbl_t *lpVtbl; } IDocumentEvent_t;

typedef struct IDOMEventVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_bubbles)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_cancelable)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_currentTarget)(void *, void **);
    HRESULT (WINAPI *get_defaultPrevented)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_eventPhase)(void *, USHORT *);
    HRESULT (WINAPI *get_target)(void *, void **);
    HRESULT (WINAPI *get_timeStamp)(void *, ULONGLONG *);
    HRESULT (WINAPI *get_type)(void *, BSTR *);
    HRESULT (WINAPI *initEvent)(void *, BSTR, VARIANT_BOOL, VARIANT_BOOL);
} IDOMEventVtbl_t;
typedef struct IDOMEvent_t { IDOMEventVtbl_t *lpVtbl; } IDOMEvent_t;

typedef struct ExcepEvDisp {
    IDispatch disp;
    LONG refs;
    int calls;
    BSTR p_src;
    BSTR p_desc;
    BSTR p_help;
} ExcepEvDisp;

static HRESULT WINAPI eed_qi(IDispatch *i, REFIID r, void **p)
{
    ExcepEvDisp *e = (ExcepEvDisp *)i; *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) {
        InterlockedIncrement(&e->refs); *p = &e->disp; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI eed_ar(IDispatch *i) { return (ULONG)InterlockedIncrement(&((ExcepEvDisp *)i)->refs); }
static ULONG WINAPI eed_rel(IDispatch *i) { return (ULONG)InterlockedDecrement(&((ExcepEvDisp *)i)->refs); }
static HRESULT WINAPI eed_invoke(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    ExcepEvDisp *e = (ExcepEvDisp *)i;
    (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ae;
    e->calls++;
    if (ei) {
        memset(ei, 0, sizeof(*ei));
        e->p_src  = SysAllocString(L"src1440");
        e->p_desc = SysAllocString(L"dsc1440");
        e->p_help = SysAllocString(L"hlp1440");
        ei->bstrSource      = e->p_src;
        ei->bstrDescription = e->p_desc;
        ei->bstrHelpFile    = e->p_help;
        ei->scode           = E_FAIL;
        return DISP_E_EXCEPTION;
    }
    return S_OK;
}

static IDispatchVtbl g_eed_vtbl = { eed_qi, eed_ar, eed_rel, td_gtic, td_gti, td_gids, eed_invoke };

static void test_h14p6a_26_excepinfo_bstrs(void)
{
    IUnknown *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(HTMLDocument) for events hr=%#lx", (unsigned long)hr);
    if (!doc) return;

    IEventTarget_t *et = NULL;
    IDocumentEvent_t *de = NULL;
    CHECK(IUnknown_QueryInterface(doc, &kIID_IEventTarget, (void **)&et) == S_OK && et != NULL, "QI(IEventTarget)");
    CHECK(IUnknown_QueryInterface(doc, &kIID_IDocumentEvent, (void **)&de) == S_OK && de != NULL, "QI(IDocumentEvent)");
    if (et && de) {
        ExcepEvDisp listener;
        memset(&listener, 0, sizeof(listener));
        listener.disp.lpVtbl = &g_eed_vtbl;
        listener.refs = 1;

        BSTR btype = SysAllocString(L"custom1440");
        BSTR bkind = SysAllocString(L"Event");
        CHECK(et->lpVtbl->addEventListener(et, btype, &listener.disp, VARIANT_FALSE) == S_OK, "addEventListener");

        IDOMEvent_t *ev = NULL;
        CHECK(de->lpVtbl->createEvent(de, bkind, (void **)&ev) == S_OK && ev != NULL, "createEvent(Event)");
        if (ev) {
            CHECK(ev->lpVtbl->initEvent(ev, btype, VARIANT_TRUE, VARIANT_TRUE) == S_OK, "initEvent");

            /* Drain small BSTR TLS cache bucket so freed EXCEPINFO BSTRs land in the cache */
            BSTR drain[8];
            for (int i = 0; i < 8; i++) drain[i] = SysAllocString(L"xxxxxxx");

            VARIANT_BOOL res = VARIANT_FALSE;
            CHECK(et->lpVtbl->dispatchEvent(et, ev, &res) == S_OK, "dispatchEvent");
            CHECK(listener.calls == 1 && listener.p_src && listener.p_desc && listener.p_help, "listener populated EXCEPINFO");

            BSTR probe[6];
            int got_src = 0, got_desc = 0, got_help = 0;
            for (int i = 0; i < 6; i++) {
                probe[i] = SysAllocString(L"probe00");
                if (probe[i] == listener.p_src)  got_src = 1;
                if (probe[i] == listener.p_desc) got_desc = 1;
                if (probe[i] == listener.p_help) got_help = 1;
            }
            CHECK(got_src && got_desc && got_help,
                  "mshtml_events freed EXCEPINFO BSTRs (src=%d desc=%d help=%d)", got_src, got_desc, got_help);
            for (int i = 0; i < 6; i++) SysFreeString(probe[i]);
            for (int i = 0; i < 8; i++) SysFreeString(drain[i]);
            ev->lpVtbl->Release(ev);
        }

        et->lpVtbl->removeEventListener(et, btype, &listener.disp, VARIANT_FALSE);
        SysFreeString(btype);
        SysFreeString(bkind);
    }
    if (de) de->lpVtbl->Release(de);
    if (et) et->lpVtbl->Release(et);
    IUnknown_Release(doc);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    PVOID veh = AddVectoredExceptionHandler(1, h14_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    test_h14p6a_6_imgctx();
    test_h14p6a_7_vbs_msgbox();
    test_h14p6a_8_script_invokeex();
    test_h14p6a_9_web_ifaces();
    test_h14p6a_18_mshtml_doc_navigate();
    test_h14p6a_21_advise_unwind();
    test_h14p6a_25_analytics_ubr();
    test_h14p6a_26_excepinfo_bstrs();

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H14_P6A_WEBMS_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H14_P6A_WEBMS_1440 OK\n");
    return 0;
}
