/*
 * shlwapi's COM helpers: IUnknown_* (sites, services, windows, command targets, input objects,
 * control sites), SHIsSameObject, SHWeakQueryInterface/SHWeakReleaseInterface, connection points
 * (ConnectToConnectionPoint, IConnectionPoint_SimpleInvoke/OnChanged, IUnknown_CPContainer*),
 * SHPackDispParams and SHPropertyBag_ReadLONG. Each helper queries the object for the interface
 * and calls one method; methods are called through their vtable slot (objidl/ocidl/shobjidl
 * order), so no interface declarations are needed for objects Titania only calls.
 */
#include "shlwapi_int.h"
#include "oleauto.h"

using namespace shl;

namespace {
TT_GUID(IID_IObjectWithSite_, 0xfc4801a3, 0x2ba9, 0x11cf, 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52);
TT_GUID(IID_IServiceProvider_, 0x6d5140c1, 0x7436, 0x11ce, 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa);
TT_GUID(IID_IOleWindow_, 0x00000114, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellView_, 0x000214e3, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IInternetSecurityMgrSite_, 0x79eac9ed, 0xbaf9, 0x11ce, 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b);
TT_GUID(IID_IPersist_, 0x0000010c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFolder_, 0x000214ea, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleCommandTarget_, 0xb722bccb, 0x4e68, 0x101b, 0xa2, 0xbc, 0x00, 0xaa, 0x00, 0x40, 0x47, 0x70);
TT_GUID(IID_IInputObject_, 0x68284faa, 0x6a48, 0x11d0, 0x8c, 0x78, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0xb4);
TT_GUID(IID_IInputObjectSite_, 0xf1db8392, 0x7331, 0x11d0, 0x8c, 0x99, 0x00, 0xa0, 0xc9, 0x2d, 0xbf, 0xe8);
TT_GUID(IID_IOleControlSite_, 0xb196b289, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
TT_GUID(IID_IProfferService_, 0xcb728b20, 0xf786, 0x11ce, 0x92, 0xad, 0x00, 0xaa, 0x00, 0xa7, 0x4c, 0xd0);
TT_GUID(IID_IWebBrowserApp_, 0x0002df05, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellService_, 0x5836fb00, 0x8187, 0x11cf, 0xa1, 0x2b, 0x00, 0xaa, 0x00, 0x4a, 0xe8, 0x37);
TT_GUID(IID_IOleInPlaceActiveObject_, 0x00000117, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleInPlaceFrame_, 0x00000116, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellBrowser_, 0x000214e2, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDocHostUIHandler_, 0xbd3f23c0, 0xd43e, 0x11cf, 0x89, 0x3b, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x1a);
TT_GUID(IID_IConnectionPointContainer_, 0xb196b284, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
TT_GUID(IID_IDispatch_, 0x00020400, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPropertyNotifySink_, 0x9bfbbc02, 0xeff1, 0x101a, 0x84, 0xed, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
TT_GUID(IID_NULL_, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
constexpr HRESULT DISP_E_BADVARTYPE_ = (HRESULT)0x80020008;
inline bool failed(HRESULT h) { return h < 0; }

/* method 'slot' of an interface pointer (slot 0-2: IUnknown) */
template <class R, class... A> R call(void *obj, int slot, A... a)
{
    typedef R (WINAPI *fn)(void *, A...);
    return (*(fn **)obj)[slot](obj, a...);
}
/* QueryInterface for iid, then one call; the interface is released afterwards */
template <class... A> HRESULT qi_call(IUnknown *u, const GUID &iid, int slot, A... a)
{
    void *p = nullptr;
    HRESULT hr = u->QueryInterface(iid, &p);
    if (failed(hr) || !p) return failed(hr) ? hr : E_NOINTERFACE;
    hr = call<HRESULT>(p, slot, a...);
    ((IUnknown *)p)->Release();
    return hr;
}

struct CONNECTDATA_ { IUnknown *unk; DWORD cookie; };
/* every sink of a connection point (IEnumConnections), queried for iid (then for fallback, when
 * given) and handed to f */
template <class F> HRESULT for_each_sink(void *point, const GUID *iid, const GUID *fallback, F f)
{
    void *en = nullptr;
    HRESULT hr = call<HRESULT>(point, 7 /* EnumConnections */, &en);
    if (failed(hr) || !en) return failed(hr) ? hr : E_FAIL;
    CONNECTDATA_ cd; ULONG got;
    while (call<HRESULT>(en, 3 /* Next */, (ULONG)1, &cd, &got) == S_OK && got == 1) {
        void *sink = nullptr;
        if (cd.unk && ((iid && cd.unk->QueryInterface(*iid, &sink) >= 0 && sink) ||
                       (fallback && (sink = nullptr, cd.unk->QueryInterface(*fallback, &sink) >= 0) && sink))) {
            f(sink);
            ((IUnknown *)sink)->Release();
        }
        if (cd.unk) cd.unk->Release();
    }
    ((IUnknown *)en)->Release();
    return S_OK;
}
/* IDispatch::Invoke on every sink; a sink is asked for the connection point's own interface (a
 * dispinterface) first, then for IDispatch (Windows; Wine's SHLWAPI_InvokeByIID) */
HRESULT simple_invoke(void *point, const GUID *iid, DISPID id, DISPPARAMS *params)
{
    DISPPARAMS empty = { nullptr, nullptr, 0, 0 };
    return for_each_sink(point, iid, &IID_IDispatch_, [&](void *d) {
        ((IDispatch *)d)->Invoke(id, IID_NULL_, 0, 1 /* DISPATCH_METHOD */, params ? params : &empty, nullptr, nullptr, nullptr);
    });
}
HRESULT find_point(IUnknown *container, const GUID &iid, void **point)
{
    *point = nullptr;
    return qi_call(container, IID_IConnectionPointContainer_, 4 /* FindConnectionPoint */, &iid, point);
}
/* SHPackDispParams' (VARTYPE, value) pairs, stored last argument first as DISPPARAMS wants */
HRESULT pack_params(DISPPARAMS *params, VARIANT *vars, UINT n, tt_va_list ap)
{
    if (!params || (n && !vars)) return E_INVALIDARG;
    params->cArgs = n;
    params->cNamedArgs = 0;
    params->rgdispidNamedArgs = nullptr;
    params->rgvarg = n ? vars : nullptr;
    for (UINT i = 0; i < n; i++) {
        VARIANT *v = &vars[n - 1 - i];
        memset(v, 0, sizeof *v);
        v->vt = (VARTYPE)__builtin_va_arg(ap, int);
        if (v->vt == VT_EMPTY) v->vt = VT_I4;   /* as Windows does (Wine's ordinal tests) */
        switch (v->vt) {
        case VT_R8: case VT_DATE: v->dblVal = __builtin_va_arg(ap, double); break;
        case VT_R4: v->fltVal = (float)__builtin_va_arg(ap, double); break;
        case VT_I8: case VT_UI8: case VT_CY: v->llVal = __builtin_va_arg(ap, LONGLONG); break;
        case VT_I1: case VT_UI1: case VT_I2: case VT_UI2: case VT_BOOL: case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_ERROR:
            v->lVal = __builtin_va_arg(ap, LONG); break;
        default: v->byref = __builtin_va_arg(ap, void *); break;   /* pointers: BSTR, IUnknown, IDispatch, VT_BYREF */
        }
    }
    return S_OK;
}
} // namespace

static WINAPI void tt_IUnknown_AtomicRelease(IUnknown **pp)
{
    if (!pp || !*pp) return;
    IUnknown *u = *pp;
    *pp = nullptr;
    u->Release();
}
static WINAPI void tt_IUnknown_Set(IUnknown **pp, IUnknown *u)
{
    if (!pp) return;
    if (u) u->AddRef();
    IUnknown *old = *pp;
    *pp = u;
    if (old) old->Release();
}
static WINAPI HRESULT tt_IUnknown_SetSite(IUnknown *obj, IUnknown *site)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IObjectWithSite_, 3 /* SetSite */, site);
}
static WINAPI HRESULT tt_IUnknown_GetSite(IUnknown *obj, const GUID *iid, void **out)
{
    if (out) *out = nullptr;
    if (!obj || !iid || !out) return E_INVALIDARG;
    return qi_call(obj, IID_IObjectWithSite_, 4 /* GetSite */, iid, out);
}
static WINAPI HRESULT tt_IUnknown_QueryService(IUnknown *obj, const GUID *sid, const GUID *iid, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!obj || !sid || !iid) return E_FAIL;
    return qi_call(obj, IID_IServiceProvider_, 3 /* QueryService */, sid, iid, out);
}
static WINAPI HRESULT tt_IUnknown_QueryServiceForWebBrowserApp(IUnknown *obj, const GUID *iid, void **out)
{
    return tt_IUnknown_QueryService(obj, &IID_IWebBrowserApp_, iid, out);
}
static WINAPI HRESULT tt_IUnknown_QueryServiceExec(IUnknown *obj, const GUID *sid, const GUID *group, DWORD id, DWORD opt, VARIANT *in, VARIANT *out)
{
    void *t = nullptr;
    HRESULT hr = tt_IUnknown_QueryService(obj, sid, &IID_IOleCommandTarget_, &t);
    if (failed(hr) || !t) return failed(hr) ? hr : E_FAIL;
    hr = call<HRESULT>(t, 4 /* Exec */, group, id, opt, in, out);
    ((IUnknown *)t)->Release();
    return hr;
}
/* IUnknown_ProfferService: offer a service provider (or revoke the cookie's when it is NULL) */
static WINAPI HRESULT tt_IUnknown_ProfferService(IUnknown *obj, const GUID *sid, IUnknown *provider, DWORD *cookie)
{
    void *ps = nullptr;
    /* no object: E_FAIL from the service query, whatever the other arguments (Wine's ordinal.c) */
    HRESULT hr = tt_IUnknown_QueryService(obj, &IID_IProfferService_, &IID_IProfferService_, &ps);
    if (failed(hr) || !ps) return failed(hr) ? hr : E_FAIL;
    if (provider) hr = call<HRESULT>(ps, 3 /* ProfferService */, sid, provider, cookie);
    else if (!cookie) hr = E_INVALIDARG;   /* nothing to revoke */
    else { hr = call<HRESULT>(ps, 4 /* RevokeService */, *cookie); *cookie = 0; }
    ((IUnknown *)ps)->Release();
    return hr;
}
static WINAPI HRESULT tt_IUnknown_GetWindow(IUnknown *obj, HWND *out)
{
    if (!obj || !out) return E_FAIL;
    *out = nullptr;
    static const GUID *const ifaces[] = { &IID_IOleWindow_, &IID_IInternetSecurityMgrSite_, &IID_IShellView_ };
    for (const GUID *g : ifaces) {
        void *p = nullptr;
        if (obj->QueryInterface(*g, &p) == S_OK && p) {
            HRESULT hr = call<HRESULT>(p, 3 /* GetWindow */, out);
            ((IUnknown *)p)->Release();
            return hr;
        }
    }
    return E_FAIL;
}
/* IUnknown_EnableModeless: the first of these interfaces the object has, at its EnableModeless slot */
static WINAPI HRESULT tt_IUnknown_EnableModeless(IUnknown *obj, BOOL enable)
{
    if (!obj) return E_FAIL;
    static const struct { const GUID *iid; int slot; } t[] = {
        { &IID_IOleInPlaceActiveObject_, 9 }, { &IID_IOleInPlaceFrame_, 13 }, { &IID_IShellBrowser_, 9 },
        { &IID_IInternetSecurityMgrSite_, 4 }, { &IID_IDocHostUIHandler_, 8 },
    };
    for (auto &e : t) {
        void *p = nullptr;
        if (obj->QueryInterface(*e.iid, &p) == S_OK && p) {
            HRESULT hr = call<HRESULT>(p, e.slot, enable);
            ((IUnknown *)p)->Release();
            return hr;
        }
    }
    return E_FAIL;
}
static WINAPI HRESULT tt_IUnknown_GetClassID(IUnknown *obj, GUID *clsid)
{
    if (!clsid) return E_INVALIDARG;
    memset(clsid, 0, sizeof *clsid);
    if (!obj) return E_FAIL;
    void *p = nullptr;
    if ((obj->QueryInterface(IID_IPersist_, &p) != S_OK || !p) && (obj->QueryInterface(IID_IPersistFolder_, &p) != S_OK || !p)) return E_FAIL;
    HRESULT hr = call<HRESULT>(p, 3 /* GetClassID */, clsid);
    ((IUnknown *)p)->Release();
    return hr;
}
static WINAPI HRESULT tt_IUnknown_Exec(IUnknown *obj, const GUID *group, DWORD id, DWORD opt, VARIANT *in, VARIANT *out)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IOleCommandTarget_, 4 /* Exec */, group, id, opt, in, out);
}
static WINAPI HRESULT tt_IUnknown_QueryStatus(IUnknown *obj, const GUID *group, ULONG n, void *cmds, void *text)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IOleCommandTarget_, 3 /* QueryStatus */, group, n, cmds, text);
}
static WINAPI HRESULT tt_IUnknown_UIActivateIO(IUnknown *obj, BOOL activate, void *msg)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IInputObject_, 3, activate, msg);
}
static WINAPI HRESULT tt_IUnknown_HasFocusIO(IUnknown *obj)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IInputObject_, 4);
}
static WINAPI HRESULT tt_IUnknown_TranslateAcceleratorIO(IUnknown *obj, void *msg)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IInputObject_, 5, msg);
}
static WINAPI HRESULT tt_IUnknown_OnFocusChangeIS(IUnknown *obj, IUnknown *unk, BOOL set)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IInputObjectSite_, 3, unk, set);
}
static WINAPI HRESULT tt_IUnknown_TranslateAcceleratorOCS(IUnknown *obj, void *msg, DWORD mods)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IOleControlSite_, 7, msg, mods);
}
static WINAPI HRESULT tt_IUnknown_OnFocusOCS(IUnknown *obj, BOOL got)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IOleControlSite_, 8, got);
}
static WINAPI HRESULT tt_IUnknown_SetOwner(IUnknown *obj, IUnknown *owner)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IShellService_, 3, owner);
}
/* SHIsSameObject: the same identity (IUnknown) behind both */
static WINAPI BOOL tt_SHIsSameObject(IUnknown *a, IUnknown *b)
{
    if (!a || !b) return FALSE;
    if (a == b) return TRUE;
    IUnknown *x = nullptr, *y = nullptr;
    bool same = false;
    if (a->QueryInterface(IID_IUnknown, (void **)&x) == S_OK && b->QueryInterface(IID_IUnknown, (void **)&y) == S_OK) same = x == y;
    if (x) x->Release();
    if (y) y->Release();
    return same;
}
/* SHWeakQueryInterface: an interface of an inner object without keeping its outer object alive */
static WINAPI HRESULT tt_SHWeakQueryInterface(IUnknown *outer, IUnknown *inner, const GUID *iid, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!outer || !inner || !iid) return E_INVALIDARG;
    HRESULT hr = inner->QueryInterface(*iid, out);
    if (hr == S_OK && *out) outer->Release();
    return hr;
}
static WINAPI void tt_SHWeakReleaseInterface(IUnknown *outer, IUnknown **inner)
{
    if (!outer || !inner || !*inner) return;
    outer->AddRef();
    (*inner)->Release();
    *inner = nullptr;
}

/* connection points */
static WINAPI HRESULT tt_ConnectToConnectionPoint(IUnknown *sink, const GUID *iid, BOOL connect, IUnknown *container, DWORD *cookie, void **out)
{
    if (out) *out = nullptr;
    if (!container || !iid || !cookie) return E_FAIL;
    void *point = nullptr;
    HRESULT hr = find_point(container, *iid, &point);
    if (failed(hr) || !point) return failed(hr) ? hr : E_FAIL;
    if (connect) hr = sink ? call<HRESULT>(point, 5 /* Advise */, sink, cookie) : E_INVALIDARG;
    else { hr = call<HRESULT>(point, 6 /* Unadvise */, *cookie); *cookie = 0; }
    if (out && !failed(hr)) *out = point;
    else ((IUnknown *)point)->Release();
    return hr;
}
static WINAPI HRESULT tt_IConnectionPoint_SimpleInvoke(void *point, DISPID id, DISPPARAMS *params)
{
    if (!point) return E_INVALIDARG;
    GUID iid;
    bool have = call<HRESULT>(point, 3 /* GetConnectionInterface */, &iid) >= 0;
    return simple_invoke(point, have ? &iid : nullptr, id, params);
}
/* IConnectionPoint_InvokeWithCancel (#283): SimpleInvoke that stops once *cancel turns TRUE (a sink
 * sets it through the BOOL* the caller also handed it in the parameters) */
static WINAPI HRESULT tt_IConnectionPoint_InvokeWithCancel(void *point, DISPID id, DISPPARAMS *params, BOOL *cancel, void **cancel_obj)
{
    (void)cancel_obj;
    if (!point) return E_INVALIDARG;
    GUID iid;
    bool have = call<HRESULT>(point, 3 /* GetConnectionInterface */, &iid) >= 0;
    DISPPARAMS empty = { nullptr, nullptr, 0, 0 };
    return for_each_sink(point, have ? &iid : nullptr, &IID_IDispatch_, [&](void *d) {
        if (cancel && *cancel) return;
        ((IDispatch *)d)->Invoke(id, IID_NULL_, 0, 1 /* DISPATCH_METHOD */, params ? params : &empty, nullptr, nullptr, nullptr);
    });
}
static WINAPI HRESULT tt_IConnectionPoint_OnChanged(void *point, DISPID id)
{
    if (!point) return E_INVALIDARG;
    return for_each_sink(point, &IID_IPropertyNotifySink_, nullptr, [&](void *s) { call<HRESULT>(s, 3 /* OnChanged */, id); });
}
static WINAPI HRESULT tt_IUnknown_CPContainerOnChanged(IUnknown *container, DISPID id)
{
    if (!container) return E_NOINTERFACE;
    void *point = nullptr;
    HRESULT hr = find_point(container, IID_IPropertyNotifySink_, &point);
    if (failed(hr) || !point) return failed(hr) ? hr : E_FAIL;
    hr = tt_IConnectionPoint_OnChanged(point, id);
    ((IUnknown *)point)->Release();
    return hr;
}
static CDECL HRESULT tt_SHPackDispParams(DISPPARAMS *params, VARIANT *vars, UINT n, ...)
{
    tt_va_list ap; tt_va_start(ap, n);
    HRESULT hr = pack_params(params, vars, n, ap);
    tt_va_end(ap);
    return hr;
}
static CDECL HRESULT tt_IUnknown_CPContainerInvokeParam(IUnknown *container, const GUID *iid, DISPID id, VARIANT *vars, UINT n, ...)
{
    if (!container || !iid) return E_NOINTERFACE;
    DISPPARAMS params;
    tt_va_list ap; tt_va_start(ap, n);
    HRESULT hr = pack_params(&params, vars, n, ap);
    tt_va_end(ap);
    if (failed(hr)) return hr;
    void *point = nullptr;
    hr = find_point(container, *iid, &point);
    if (failed(hr) || !point) return failed(hr) ? hr : E_FAIL;
    hr = simple_invoke(point, iid, id, &params);
    ((IUnknown *)point)->Release();
    return hr;
}
/* SHPropertyBag_ReadLONG: IPropertyBag::Read as VT_I4; another type is DISP_E_BADVARTYPE */
static WINAPI HRESULT tt_SHPropertyBag_ReadLONG(IUnknown *bag, const WCHAR *name, LONG *out)
{
    if (!bag || !name || !out) return E_INVALIDARG;
    VARIANT v;
    memset(&v, 0, sizeof v);
    v.vt = VT_I4;
    HRESULT hr = call<HRESULT>(bag, 3 /* Read */, name, &v, (void *)nullptr);
    if (failed(hr)) return hr;
    if (v.vt != VT_I4) { tt_VariantClear(&v); return DISP_E_BADVARTYPE_; }
    *out = v.lVal;
    return hr;
}

/* SHSimulateDrop (#186): a drop without dragging. DragEnter with the effects allowed (link, move, copy unless
 * given); if DragEnter fails return its HRESULT without calling Drop; else Drop when the target accepts an
 * effect (returning Drop's HRESULT), or DragLeave and S_FALSE when *effect is DROPEFFECT_NONE. */
namespace { struct POINTL_ { LONG x, y; }; }
static WINAPI HRESULT tt_SHSimulateDrop(void *target, void *data, DWORD keys, const POINTL_ *pt, DWORD *effect)
{
    if (!target) return E_INVALIDARG;
    if ((pt && !tt_mem_readable(pt, sizeof *pt)) || (effect && !tt_mem_writable(effect, sizeof *effect))) return E_INVALIDARG;
    POINTL_ at = pt ? *pt : POINTL_{ 0, 0 };
    DWORD own = 1 | 2 | 4;   /* DROPEFFECT_COPY | DROPEFFECT_MOVE | DROPEFFECT_LINK */
    DWORD *e = effect ? effect : &own;
    HRESULT hr = call<HRESULT>(target, 3 /* IDropTarget::DragEnter */, data, keys, at, e);
    if (failed(hr)) return hr;
    if (*e) return call<HRESULT>(target, 6 /* Drop */, data, keys, at, e);
    call<HRESULT>(target, 5 /* DragLeave */);
    return S_FALSE;
}

/* IUnknown_HandleIRestrict (#190): IRestrict::IsRestricted of the object's restriction handler service */
namespace {
TT_GUID(SID_SRestrictionHandler_, 0xd12f26b2, 0xd90a, 0x11d0, 0x83, 0x0d, 0x00, 0xaa, 0x00, 0x5b, 0x43, 0x83);
TT_GUID(IID_IRestrict_, 0xd12f26b1, 0xd90a, 0x11d0, 0x83, 0x0d, 0x00, 0xaa, 0x00, 0x5b, 0x43, 0x83);
}
static WINAPI HRESULT tt_IUnknown_HandleIRestrict(IUnknown *obj, const GUID *id, DWORD action, VARIANT *args, DWORD *result)
{
    if (!obj || !result || !tt_mem_writable(result, sizeof *result)) return E_INVALIDARG;
    void *r = nullptr;
    HRESULT hr = tt_IUnknown_QueryService(obj, &SID_SRestrictionHandler_, &IID_IRestrict_, &r);
    if (failed(hr) || !r) return failed(hr) ? hr : E_NOINTERFACE;
    hr = call<HRESULT>(r, 3 /* IsRestricted */, id, action, args, result);
    ((IUnknown *)r)->Release();
    return hr;
}

/* SHIsExpandableFolder (#195): S_OK when the item's IQueryInfo reports QIF_DONTEXPANDFOLDER's opposite (flag 2,
 * "expandable"), S_FALSE when it has no IQueryInfo or not the flag */
namespace {
TT_GUID(IID_IQueryInfo_, 0x00021500, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IContextMenu_, 0x000214e4, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
}
static WINAPI HRESULT tt_SHIsExpandableFolder(void *folder, const void *pidl)
{
    if (!folder || !pidl) return E_INVALIDARG;
    void *qi = nullptr;
    if (failed(call<HRESULT>(folder, 10 /* IShellFolder::GetUIObjectOf */, (HWND)nullptr, (UINT)1, &pidl, &IID_IQueryInfo_,
                             (UINT *)nullptr, &qi)) || !qi)
        return S_FALSE;
    DWORD flags = 0;
    HRESULT hr = call<HRESULT>(qi, 4 /* IQueryInfo::GetInfoFlags */, &flags);
    ((IUnknown *)qi)->Release();
    return failed(hr) ? hr : (flags & 2) ? S_OK : S_FALSE;
}

/* SHInvokeCommand (#363): InvokeCommand on the item's context menu. The verb is a string, an integer verb (the
 * command's offset, as InvokeCommand takes it), or NULL: the menu's default item (CMF_DEFAULTONLY), whose menu ID
 * minus the first ID (1) is its offset (Wine passes the ID itself, one too high). No default item: E_FAIL. */
namespace { struct CMINVOKECOMMANDINFO_ { DWORD cbSize, fMask; HWND hwnd; const char *verb, *params, *dir; int show; DWORD hotkey; HANDLE icon; }; }
static WINAPI HRESULT tt_SHInvokeCommand(HWND hwnd, void *folder, const void *pidl, const char *verb)
{
    if (!folder) return E_FAIL;
    if ((ULONG_PTR)verb >> 16 && !tt_safe_cstrnlen(verb, 4096, nullptr)) return E_INVALIDARG;
    void *cm = nullptr;
    HRESULT hr = call<HRESULT>(folder, 10 /* GetUIObjectOf */, hwnd, (UINT)1, &pidl, &IID_IContextMenu_, (UINT *)nullptr, &cm);
    if (failed(hr) || !cm) return failed(hr) ? hr : E_FAIL;
    HMENU menu = SHL_API("user32", CreatePopupMenu, HMENU)();
    if (!menu) hr = E_OUTOFMEMORY;
    else {
        hr = call<HRESULT>(cm, 3 /* QueryContextMenu */, menu, (UINT)0, (UINT)1, (UINT)0x7FFF, (UINT)(verb ? 0 /* CMF_NORMAL */ : 1 /* CMF_DEFAULTONLY */));
        if (!failed(hr)) {
            UINT id = verb ? 0 : SHL_API("user32", GetMenuDefaultItem, UINT, HMENU, UINT, UINT)(menu, 0, 0);
            if (!verb && (id == (UINT)-1 || id == 0)) hr = E_FAIL;
            else {
                CMINVOKECOMMANDINFO_ ici = {};
                ici.cbSize = sizeof ici;
                ici.fMask = 0x00100000;   /* CMIC_MASK_ASYNCOK */
                ici.hwnd = hwnd;
                ici.verb = verb ? verb : (const char *)(ULONG_PTR)(id - 1);
                ici.show = 1;   /* SW_SHOWNORMAL */
                hr = call<HRESULT>(cm, 4 /* InvokeCommand */, &ici);
            }
        }
        SHL_API("user32", DestroyMenu, BOOL, HMENU)(menu);
    }
    ((IUnknown *)cm)->Release();
    return hr;
}
static WINAPI HRESULT tt_SHInvokeDefaultCommand(HWND hwnd, void *folder, const void *pidl) { return tt_SHInvokeCommand(hwnd, folder, pidl, nullptr); }

TT_EXPORTS("shlwapi", shlwapi_com,
    TT_X(SHSimulateDrop), TT_X(IUnknown_HandleIRestrict), TT_X(SHIsExpandableFolder), TT_X(SHInvokeCommand), TT_X(SHInvokeDefaultCommand),
    TT_X(IUnknown_AtomicRelease), TT_X(IUnknown_Set), TT_X(IUnknown_SetSite), TT_X(IUnknown_GetSite), TT_X(IUnknown_QueryService),
    TT_X(IUnknown_QueryServiceForWebBrowserApp), TT_X(IUnknown_QueryServiceExec), TT_X(IUnknown_ProfferService), TT_X(IUnknown_GetWindow),
    TT_X(IUnknown_EnableModeless), TT_X(IUnknown_GetClassID), TT_X(IUnknown_Exec), TT_X(IUnknown_QueryStatus), TT_X(IUnknown_UIActivateIO),
    TT_X(IUnknown_HasFocusIO), TT_X(IUnknown_TranslateAcceleratorIO), TT_X(IUnknown_OnFocusChangeIS), TT_X(IUnknown_TranslateAcceleratorOCS),
    TT_X(IUnknown_OnFocusOCS), TT_X(IUnknown_SetOwner), TT_X(SHIsSameObject), TT_X(SHWeakQueryInterface), TT_X(SHWeakReleaseInterface),
    TT_X(ConnectToConnectionPoint), TT_X(IConnectionPoint_SimpleInvoke), TT_X(IConnectionPoint_InvokeWithCancel), TT_X(IConnectionPoint_OnChanged), TT_X(IUnknown_CPContainerOnChanged),
    TT_X(SHPackDispParams), TT_X(IUnknown_CPContainerInvokeParam), TT_X(SHPropertyBag_ReadLONG))
