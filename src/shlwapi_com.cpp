/*
 * shlwapi's COM helpers: IUnknown_* (sites, services, windows, command targets, input objects,
 * control sites), SHIsSameObject, SHWeakQueryInterface/SHWeakReleaseInterface, connection points
 * (ConnectToConnectionPoint, IConnectionPoint_SimpleInvoke/OnChanged, IUnknown_CPContainer*),
 * SHPackDispParams and the typed property-bag helpers SHPropertyBag_*. Each helper queries the object for the interface
 * and calls one method; methods are called through their vtable slot (objidl/ocidl/shobjidl
 * order), so no interface declarations are needed for objects Titania only calls.
 */
#include "shlwapi_int.h"
#include "oleauto.h"
#include "util/oleaut_decl.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/call_refs.h"
#include "util/unwind_undo.h"
#include <new>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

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
    tt::AppCall app;
    return (*(fn **)obj)[slot](obj, a...);
}
static inline void release_safe(void *p)
{
    if (tt_probe_com_iface(p, 3, true)) { tt::AppCall app; ((IUnknown *)p)->Release(); }
}
/* QueryInterface for iid, then one call; the interface is released afterwards */
template <class... A> HRESULT qi_call(IUnknown *u, const GUID &iid, int slot, A... a)
{
    if (!tt_probe_com_iface(u, 3, true)) return E_FAIL;
    void *p = nullptr;
    HRESULT hr;
    GUID g = iid;
    { tt::AppCall app; hr = u->QueryInterface(g, &p); }
    if (failed(hr) || !p) return failed(hr) ? hr : E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(p, release_safe);
    if (!tt_probe_com_iface(p, (size_t)slot + 1, true)) return E_FAIL;
    return call<HRESULT>(p, slot, a...);
}

struct CONNECTDATA_ { IUnknown *unk; DWORD cookie; };
/* every sink of a connection point (IEnumConnections), queried for iid (then for fallback, when
 * given) and handed to f */
template <class F> HRESULT for_each_sink(void *point, const GUID *iid, const GUID *fallback, F f)
{
    if (!tt_probe_com_iface(point, 8, true)) return E_INVALIDARG;
    void *en = nullptr;
    HRESULT hr = call<HRESULT>(point, 7 /* EnumConnections */, &en);
    if (failed(hr) || !en) return failed(hr) ? hr : E_FAIL;
    tt::CallRefs refs;
    refs.hold(en, release_safe);
    if (!tt_probe_com_iface(en, 4, true)) return E_FAIL;
    CONNECTDATA_ cd; ULONG got;
    while (call<HRESULT>(en, 3 /* Next */, (ULONG)1, &cd, &got) == S_OK && got == 1) {
        if (cd.unk) refs.hold(cd.unk, release_safe);
        void *sink = nullptr;
        if (tt_probe_com_iface(cd.unk, 3, true)) {
            bool got_sink = false;
            if (iid) {
                GUID g = *iid;
                HRESULT qhr;
                { tt::AppCall app; qhr = cd.unk->QueryInterface(g, &sink); }
                got_sink = (qhr >= 0 && sink);
            }
            if (!got_sink && fallback) {
                sink = nullptr;
                GUID fg = *fallback;
                HRESULT qhr;
                { tt::AppCall app; qhr = cd.unk->QueryInterface(fg, &sink); }
                got_sink = (qhr >= 0 && sink);
            }
            if (got_sink) {
                refs.hold(sink, release_safe);
                f(sink);
                refs.undo(sink);
            }
        }
        if (cd.unk) refs.undo(cd.unk);
    }
    return S_OK;
}
/* IDispatch::Invoke on every sink; a sink is asked for the connection point's own interface (a
 * dispinterface) first, then for IDispatch (Windows; Wine's SHLWAPI_InvokeByIID) */
HRESULT simple_invoke(void *point, const GUID *iid, DISPID id, DISPPARAMS *params)
{
    DISPPARAMS empty = { nullptr, nullptr, 0, 0 };
    return for_each_sink(point, iid, &IID_IDispatch_, [&](void *d) {
        if (!tt_probe_com_iface(d, 7, true)) return;
        GUID null_iid = IID_NULL_;
        tt::AppCall app;
        ((IDispatch *)d)->Invoke(id, null_iid, 0, 1 /* DISPATCH_METHOD */, params ? params : &empty, nullptr, nullptr, nullptr);
    });
}
HRESULT find_point(IUnknown *container, const GUID &iid, void **point)
{
    *point = nullptr;
    GUID g = iid;
    return qi_call(container, IID_IConnectionPointContainer_, 4 /* FindConnectionPoint */, &g, point);
}
/* SHPackDispParams' (VARTYPE, value) pairs, stored last argument first as DISPPARAMS wants */
HRESULT pack_params(DISPPARAMS *params, VARIANT *vars, UINT n, tt_va_list ap)
{
    size_t vbytes = 0;
    if (!params || (n && (!vars || !tt::checked_mul((size_t)n, sizeof(VARIANT), &vbytes)))) return E_INVALIDARG;
    if (!tt_mem_writable(params, sizeof *params) || (n && !tt_mem_writable(vars, vbytes))) return E_INVALIDARG;
    for (UINT i = 0; i < n; i++) {
        VARIANT v;
        memset(&v, 0, sizeof v);
        v.vt = (VARTYPE)__builtin_va_arg(ap, int);
        if (v.vt == VT_EMPTY) v.vt = VT_I4;   /* as Windows does (Wine's ordinal tests) */
        switch (v.vt) {
        case VT_R8: case VT_DATE: v.dblVal = __builtin_va_arg(ap, double); break;
        case VT_R4: v.fltVal = (float)__builtin_va_arg(ap, double); break;
        case VT_I8: case VT_UI8: case VT_CY: v.llVal = __builtin_va_arg(ap, LONGLONG); break;
        case VT_I1: case VT_UI1: case VT_I2: case VT_UI2: case VT_BOOL: case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_ERROR:
            v.lVal = __builtin_va_arg(ap, LONG); break;
        default: v.byref = __builtin_va_arg(ap, void *); break;   /* pointers: BSTR, IUnknown, IDispatch, VT_BYREF */
        }
        if (!tt_probe_poke_copy(&vars[n - 1 - i], &v, sizeof v)) return E_INVALIDARG;
    }
    DISPPARAMS dp{};
    dp.cArgs = n;
    dp.cNamedArgs = 0;
    dp.rgdispidNamedArgs = nullptr;
    dp.rgvarg = n ? vars : nullptr;
    return tt_probe_poke_copy(params, &dp, sizeof dp) ? S_OK : E_INVALIDARG;
}
} // namespace

static WINAPI TT_NOSP void tt_IUnknown_AtomicRelease(IUnknown **pp)
{
    IUnknown *u = nullptr;
    if (!pp || !tt_peek_copy(&u, pp, sizeof(u)) || !u) return;
    IUnknown *z = nullptr;
    if (!tt_probe_poke_copy(pp, &z, sizeof(z))) return;
    release_safe(u);
}
static WINAPI TT_NOSP void tt_IUnknown_Set(IUnknown **pp, IUnknown *u)
{
    if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return;
    if (u) {
        if (!tt_probe_com_iface(u, 3, true)) return;
        tt::AppCall app;
        u->AddRef();
    }
    IUnknown *old = nullptr;
    if (!tt_peek_copy(&old, pp, sizeof(old)) || !tt_probe_poke_copy(pp, &u, sizeof(u))) {
        if (u) release_safe(u);
        return;
    }
    release_safe(old);
}
static WINAPI HRESULT tt_IUnknown_SetSite(IUnknown *obj, IUnknown *site)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IObjectWithSite_, 3 /* SetSite */, site);
}
static WINAPI TT_NOSP HRESULT tt_IUnknown_GetSite(IUnknown *obj, const GUID *iid, void **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    GUID giid{};
    if (!obj || !tt_probe_read_guid(iid, &giid)) return E_INVALIDARG;
    void *tmp = nullptr;
    HRESULT hr = qi_call(obj, IID_IObjectWithSite_, 4 /* GetSite */, &giid, &tmp);
    if (failed(hr)) return hr;
    return tt::com_publish_guest_owned(out, tmp);
}
static WINAPI TT_NOSP HRESULT tt_IUnknown_QueryService(IUnknown *obj, const GUID *sid, const GUID *iid, void **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    GUID gsid{}, giid{};
    if (!obj || !tt_probe_read_guid(sid, &gsid) || !tt_probe_read_guid(iid, &giid)) return E_FAIL;
    void *tmp = nullptr;
    HRESULT hr = qi_call(obj, IID_IServiceProvider_, 3 /* QueryService */, &gsid, &giid, &tmp);
    if (failed(hr)) return hr;
    return tt::com_publish_guest_owned(out, tmp);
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
    tt::CallRefs refs;
    refs.hold(t, release_safe);
    if (!tt_probe_com_iface(t, 5, true)) return E_FAIL;
    return call<HRESULT>(t, 4 /* Exec */, group, id, opt, in, out);
}
/* IUnknown_ProfferService: offer a service provider (or revoke the cookie's when it is NULL) */
static WINAPI HRESULT tt_IUnknown_ProfferService(IUnknown *obj, const GUID *sid, IUnknown *provider, DWORD *cookie)
{
    void *ps = nullptr;
    /* no object: E_FAIL from the service query, whatever the other arguments (Wine's ordinal.c) */
    HRESULT hr = tt_IUnknown_QueryService(obj, &IID_IProfferService_, &IID_IProfferService_, &ps);
    if (failed(hr) || !ps) return failed(hr) ? hr : E_FAIL;
    tt::CallRefs refs;
    refs.hold(ps, release_safe);
    if (provider) {
        hr = tt_probe_com_iface(ps, 4, true) ? call<HRESULT>(ps, 3 /* ProfferService */, sid, provider, cookie) : E_FAIL;
    } else if (!cookie || !tt_mem_writable(cookie, sizeof(*cookie))) {
        hr = E_INVALIDARG;   /* nothing to revoke */
    } else if (!tt_probe_com_iface(ps, 5, true)) {
        hr = E_FAIL;
    } else {
        DWORD c = 0;
        if (!tt_probe_peek_copy(&c, cookie, sizeof c)) {
            hr = E_INVALIDARG;
        } else {
            hr = call<HRESULT>(ps, 4 /* RevokeService */, c);
            (void)tt::com_poke_u32_ms(cookie, 0);
        }
    }
    return hr;
}
static __attribute__((noinline)) HRESULT get_window_slow(IUnknown *obj, HWND *out)
{
    if (!tt::com_clear(out)) return E_FAIL;
    if (!tt_probe_com_iface(obj, 3, true)) return E_FAIL;
    static const GUID *const ifaces[] = { &IID_IOleWindow_, &IID_IInternetSecurityMgrSite_, &IID_IShellView_ };
    for (const GUID *g : ifaces) {
        void *p = nullptr;
        HRESULT qhr;
        GUID lg = *g;
        { tt::AppCall app; qhr = obj->QueryInterface(lg, &p); }
        if (qhr == S_OK && p) {
            tt::CallRefs refs;
            refs.hold(p, release_safe);
            if (!tt_probe_com_iface(p, 4, true)) return E_FAIL;
            HWND hw = nullptr;
            HRESULT hr = call<HRESULT>(p, 3 /* GetWindow */, &hw);
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), hw)) return E_POINTER;
            return hr;
        }
    }
    return E_FAIL;
}
static WINAPI TT_NOSP HRESULT tt_IUnknown_GetWindow(IUnknown *obj, HWND *out)
{
    if (!obj || !out) return E_FAIL;
    return get_window_slow(obj, out);
}
/* IUnknown_EnableModeless: the first of these interfaces the object has, at its EnableModeless slot */
static WINAPI HRESULT tt_IUnknown_EnableModeless(IUnknown *obj, BOOL enable)
{
    if (!tt_probe_com_iface(obj, 3, true)) return E_FAIL;
    static const struct { const GUID *iid; int slot; } t[] = {
        { &IID_IOleInPlaceActiveObject_, 9 }, { &IID_IOleInPlaceFrame_, 13 }, { &IID_IShellBrowser_, 9 },
        { &IID_IInternetSecurityMgrSite_, 4 }, { &IID_IDocHostUIHandler_, 8 },
    };
    for (auto &e : t) {
        void *p = nullptr;
        HRESULT qhr;
        GUID lg = *e.iid;
        { tt::AppCall app; qhr = obj->QueryInterface(lg, &p); }
        if (qhr == S_OK && p) {
            tt::CallRefs refs;
            refs.hold(p, release_safe);
            return tt_probe_com_iface(p, (size_t)e.slot + 1, true) ? call<HRESULT>(p, e.slot, enable) : E_FAIL;
        }
    }
    return E_FAIL;
}
static __attribute__((noinline)) HRESULT get_class_id_slow(IUnknown *obj, GUID *clsid)
{
    if (!tt_poke_zero(clsid, sizeof *clsid)) return E_INVALIDARG;
    if (!tt_probe_com_iface(obj, 3, true)) return E_FAIL;
    void *p = nullptr;
    HRESULT qhr;
    GUID g1 = IID_IPersist_;
    { tt::AppCall app; qhr = obj->QueryInterface(g1, &p); }
    if (qhr != S_OK || !p) {
        p = nullptr;
        GUID g2 = IID_IPersistFolder_;
        { tt::AppCall app; qhr = obj->QueryInterface(g2, &p); }
        if (qhr != S_OK || !p) return E_FAIL;
    }
    tt::CallRefs refs;
    refs.hold(p, release_safe);
    if (!tt_probe_com_iface(p, 4, true)) return E_FAIL;
    GUID out_g{};
    HRESULT hr = call<HRESULT>(p, 3 /* GetClassID */, &out_g);
    if (!tt_probe_poke_copy(clsid, &out_g, sizeof out_g)) return E_POINTER;
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_IUnknown_GetClassID(IUnknown *obj, GUID *clsid)
{
    if (!clsid) return E_INVALIDARG;
    return get_class_id_slow(obj, clsid);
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
static WINAPI TT_NOSP HRESULT tt_IUnknown_UIActivateIO(IUnknown *obj, BOOL activate, void *msg)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IInputObject_, 3, activate, msg);
}
static WINAPI TT_NOSP HRESULT tt_IUnknown_HasFocusIO(IUnknown *obj)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IInputObject_, 4);
}
static WINAPI HRESULT tt_IUnknown_TranslateAcceleratorIO(IUnknown *obj, void *msg)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IInputObject_, 5, msg);
}
static WINAPI TT_NOSP HRESULT tt_IUnknown_OnFocusChangeIS(IUnknown *obj, IUnknown *unk, BOOL set)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IInputObjectSite_, 3, unk, set);
}
static WINAPI TT_NOSP HRESULT tt_IUnknown_TranslateAcceleratorOCS(IUnknown *obj, void *msg, DWORD mods)
{
    if (!obj) return E_FAIL;
    return qi_call(obj, IID_IOleControlSite_, 7, msg, mods);
}
static WINAPI TT_NOSP HRESULT tt_IUnknown_OnFocusOCS(IUnknown *obj, BOOL got)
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
static WINAPI TT_NOSP BOOL tt_SHIsSameObject(IUnknown *a, IUnknown *b)
{
    if (!a || !b) return FALSE;
    if (a == b) return TRUE;
    if (!tt_probe_com_iface(a, 3, true) || !tt_probe_com_iface(b, 3, true)) return FALSE;
    tt::CallRefs refs;
    IUnknown *x = nullptr, *y = nullptr;
    bool same = false;
    HRESULT h1, h2 = E_FAIL;
    GUID g_unk = IID_IUnknown;
    { tt::AppCall app; h1 = a->QueryInterface(g_unk, (void **)&x); }
    if (h1 == S_OK) {
        if (x) refs.hold(x, release_safe);
        { tt::AppCall app; h2 = b->QueryInterface(g_unk, (void **)&y); }
        if (h2 == S_OK) {
            if (y) refs.hold(y, release_safe);
            same = (x == y);
        }
    }
    return same;
}
/* SHWeakQueryInterface: an interface of an inner object without keeping its outer object alive */
static WINAPI TT_NOSP HRESULT tt_SHWeakQueryInterface(IUnknown *outer, IUnknown *inner, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG;
    GUID lg{};
    if (!tt_probe_com_iface(outer, 3, true) || !tt_probe_com_iface(inner, 3, true) ||
        !tt_probe_read_guid(iid, &lg))
        return E_INVALIDARG;
    void *tmp = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = inner->QueryInterface(lg, &tmp); }
    if (hr == S_OK && tmp) {
        if (!tt::com_poke_ptr_ms(out, tmp)) {
            release_safe(tmp);
            return E_POINTER;
        }
        tt::AppCall app;
        outer->Release();
    }
    return hr;
}
static WINAPI TT_NOSP void tt_SHWeakReleaseInterface(IUnknown *outer, IUnknown **inner)
{
    IUnknown *cur = nullptr;
    if (!inner || !tt_peek_copy(&cur, inner, sizeof cur) || !cur) return;
    if (!tt_probe_com_iface(outer, 3, true) || !tt_probe_com_iface(cur, 3, true)) return;
    if (!tt::com_clear(inner)) return;
    { tt::AppCall app; outer->AddRef(); }
    { tt::AppCall app; cur->Release(); }
}

/* connection points */
static WINAPI HRESULT tt_ConnectToConnectionPoint(IUnknown *sink, const GUID *iid, BOOL connect, IUnknown *container, DWORD *cookie, void **out)
{
    if (out && !tt::com_clear(out)) return E_POINTER;
    GUID giid{};
    if (!tt_probe_com_iface(container, 3, true) || !tt_probe_read_guid(iid, &giid) ||
        !cookie || !tt_mem_writable(cookie, sizeof(*cookie)))
        return E_FAIL;
    if (connect && sink && !tt_probe_com_iface(sink, 3, true)) return E_INVALIDARG;
    void *point = nullptr;
    HRESULT hr = find_point(container, giid, &point);
    if (failed(hr) || !point) return failed(hr) ? hr : E_FAIL;
    tt::CallRefs refs;
    refs.hold(point, release_safe);
    if (!tt_probe_com_iface(point, connect ? 6u : 7u, true)) return E_FAIL;
    if (connect) {
        hr = sink ? call<HRESULT>(point, 5 /* Advise */, sink, cookie) : E_INVALIDARG;
    } else {
        DWORD c = 0;
        if (!tt_probe_peek_copy(&c, cookie, sizeof c)) return E_FAIL;
        hr = call<HRESULT>(point, 6 /* Unadvise */, c);
        (void)tt::com_poke_u32_ms(cookie, 0);
    }
    if (out && !failed(hr)) {
        if (!tt::com_poke_ptr_ms(out, point)) return E_POINTER;
        refs.give(point);
    }
    return hr;
}
static WINAPI HRESULT tt_IConnectionPoint_SimpleInvoke(void *point, DISPID id, DISPPARAMS *params)
{
    if (!tt_probe_com_iface(point, 4, true)) return E_INVALIDARG;
    if (params && !tt_mem_readable(params, sizeof(*params))) return E_INVALIDARG;
    GUID iid;
    bool have = call<HRESULT>(point, 3 /* GetConnectionInterface */, &iid) >= 0;
    return simple_invoke(point, have ? &iid : nullptr, id, params);
}
/* IConnectionPoint_InvokeWithCancel (#283): SimpleInvoke that stops once *cancel turns TRUE (a sink
 * sets it through the BOOL* the caller also handed it in the parameters) */
static WINAPI HRESULT tt_IConnectionPoint_InvokeWithCancel(void *point, DISPID id, DISPPARAMS *params, BOOL *cancel, void **cancel_obj)
{
    (void)cancel_obj;
    if (!tt_probe_com_iface(point, 4, true)) return E_INVALIDARG;
    if (params && !tt_mem_readable(params, sizeof(*params))) return E_INVALIDARG;
    if (cancel && !tt_mem_readable(cancel, sizeof(*cancel))) return E_INVALIDARG;
    GUID iid;
    bool have = call<HRESULT>(point, 3 /* GetConnectionInterface */, &iid) >= 0;
    DISPPARAMS empty = { nullptr, nullptr, 0, 0 };
    return for_each_sink(point, have ? &iid : nullptr, &IID_IDispatch_, [&](void *d) {
        if (cancel) {
            BOOL cancelled = FALSE;
            if (!tt_probe_peek_copy(&cancelled, cancel, sizeof cancelled) || cancelled) return;
        }
        if (!tt_probe_com_iface(d, 7, true)) return;
        GUID null_iid = IID_NULL_;
        tt::AppCall app;
        ((IDispatch *)d)->Invoke(id, null_iid, 0, 1 /* DISPATCH_METHOD */, params ? params : &empty, nullptr, nullptr, nullptr);
    });
}
static WINAPI HRESULT tt_IConnectionPoint_OnChanged(void *point, DISPID id)
{
    if (!tt_probe_com_iface(point, 8, true)) return E_INVALIDARG;
    return for_each_sink(point, &IID_IPropertyNotifySink_, nullptr, [&](void *s) {
        if (!tt_probe_com_iface(s, 4, true)) return;
        call<HRESULT>(s, 3 /* OnChanged */, id);
    });
}
static WINAPI HRESULT tt_IUnknown_CPContainerOnChanged(IUnknown *container, DISPID id)
{
    if (!tt_probe_com_iface(container, 3, true)) return E_NOINTERFACE;
    void *point = nullptr;
    HRESULT hr = find_point(container, IID_IPropertyNotifySink_, &point);
    if (failed(hr) || !point) return failed(hr) ? hr : E_FAIL;
    tt::CallRefs refs;
    refs.hold(point, release_safe);
    return tt_IConnectionPoint_OnChanged(point, id);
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
    GUID giid{};
    if (!tt_probe_com_iface(container, 3, true) || !tt_probe_read_guid(iid, &giid)) return E_NOINTERFACE;
    DISPPARAMS params;
    tt_va_list ap; tt_va_start(ap, n);
    HRESULT hr = pack_params(&params, vars, n, ap);
    tt_va_end(ap);
    if (failed(hr)) return hr;
    void *point = nullptr;
    hr = find_point(container, giid, &point);
    if (failed(hr) || !point) return failed(hr) ? hr : E_FAIL;
    tt::CallRefs refs;
    refs.hold(point, release_safe);
    return simple_invoke(point, &giid, id, &params);
}
/* SHPropertyBag_* (#493-#535; ReadLONG also by name): typed IPropertyBag::Read (slot 3) / Write (slot 4). A bag
 * that answers in another type is coerced to the one asked for (VariantChangeType; an unusable type stays
 * DISP_E_BADVARTYPE), and outputs are only written on success. POINTL/POINTS/RECTL are LONG sub-properties
 * "name.x"/"name.y" and "name.left"/".top"/".right"/".bottom"; a failed write removes the parts already written. */
namespace {
#define W_(s) ((const WCHAR *)u##s)
struct POINTL_ { LONG x, y; };
struct POINTS_ { SHORT x, y; };
struct RECTL_ { LONG left, top, right, bottom; };
TT_GUID(IID_IStream_, 0x0000000c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
const WCHAR *const k_xy[] = { W_(".x"), W_(".y") };
const WCHAR *const k_rect[] = { W_(".left"), W_(".top"), W_(".right"), W_(".bottom") };

/* the object and its IPropertyBag vtable (IUnknown + Read + Write) are readable */
bool bag_ok(const void *bag)
{
    return tt_probe_com_iface(bag, 5, true);
}
template <class T> bool out_ok(T *p) { return p && tt_mem_writable(p, sizeof *p); }
template <class T> bool in_ok(const T *p) { return p && tt_mem_readable(p, sizeof *p); }

/* SHPropertyBag_ReadType's core; *v is VT_EMPTY on failure (a failed Read may leave anything behind) */
static void free_heap_variant(void *p)
{
    VARIANT *hv = static_cast<VARIANT *>(p);
    if (!hv || tt_unwind_ending) return;
    VARIANT tmp = *hv;
    delete hv;
    tt_VariantClear(&tmp);
}
HRESULT bag_read(void *bag, const WCHAR *name, VARIANT *v, VARTYPE vt)
{
    memset(v, 0, sizeof *v);
    v->vt = vt;
    HRESULT hr = call<HRESULT>(bag, 3 /* Read */, name, v, (void *)nullptr);
    if (!failed(hr) && vt != VT_EMPTY && v->vt != vt) {
        VARIANT *hv = new (std::nothrow) VARIANT;
        if (!hv) {
            tt_VariantClear(v);
            memset(v, 0, sizeof *v);
            return E_OUTOFMEMORY;
        }
        *hv = *v;
        memset(v, 0, sizeof *v);
        tt::UnwindUndo drop_hv(hv, free_heap_variant);
        hr = tt_VariantChangeType(hv, hv, 0, vt);
        drop_hv.end();
        if (failed(hr)) {
            free_heap_variant(hv);
        } else {
            *v = *hv;
            delete hv;
        }
    }
    if (failed(hr)) memset(v, 0, sizeof *v);
    return hr;
}
HRESULT bag_write(void *bag, const WCHAR *name, VARIANT *v) { return call<HRESULT>(bag, 4 /* Write */, name, v); }

/* VT_I4/VT_UI4/VT_UI2 into a LONG/DWORD/SHORT: each value starts the VARIANT's union */
template <class T> HRESULT read_scalar(void *bag, const WCHAR *name, T *out, VARTYPE vt)
{
    if (!bag_ok(bag) || !name || !out_ok(out)) return E_INVALIDARG;
    VARIANT v;
    HRESULT hr = bag_read(bag, name, &v, vt);
    if (!failed(hr) && !tt_probe_poke_copy(out, &v.lVal, sizeof *out)) return E_INVALIDARG;
    return hr;
}
HRESULT write_scalar(void *bag, const WCHAR *name, VARTYPE vt, LONG val)
{
    if (!bag_ok(bag) || !name) return E_INVALIDARG;
    VARIANT v;
    memset(&v, 0, sizeof v);
    v.vt = vt;
    if (vt == VT_UI2) v.uiVal = (USHORT)val;
    else if (vt == VT_BOOL) v.boolVal = val ? VARIANT_TRUE : VARIANT_FALSE;
    else v.lVal = val;
    return bag_write(bag, name, &v);
}
HRESULT write_str(void *bag, const WCHAR *name, const WCHAR *s, size_t n)
{
    VARIANT v;
    memset(&v, 0, sizeof v);
    v.vt = VT_BSTR;
    if (!(v.bstrVal = tt_alloc_bstr(s, n))) return E_OUTOFMEMORY;
    tt::UnwindUndo free_bstr((void *)v.bstrVal, [](void *p) { tt_SysFreeString((BSTR)p); });
    HRESULT hr = bag_write(bag, name, &v);
    free_bstr.end();
    tt_SysFreeString(v.bstrVal);
    return hr;
}

/* name + suffix in buf (MAX_PATH characters, as Windows); false when the name is unreadable or too long */
bool sub_name(WCHAR (&buf)[260], const WCHAR *name, const WCHAR *suffix)
{
    size_t s = tt_wcslen(suffix);
    if (!name || s >= 260) return false;
    std::u16string tmp;
    if (tt_peek_cstr_u16(name, tmp, 260 - s, false) != TT_PROBE_STR_OK) return false;
    if (!tmp.empty()) memcpy(buf, tmp.data(), tmp.size() * sizeof(WCHAR));
    memcpy(buf + tmp.size(), suffix, (s + 1) * sizeof(WCHAR));
    return true;
}
HRESULT read_longs(void *bag, const WCHAR *name, const WCHAR *const *suffix, int n, LONG *out)
{
    WCHAR buf[260];
    for (int i = 0; i < n; i++) {
        VARIANT v;
        if (!sub_name(buf, name, suffix[i])) return E_FAIL;
        HRESULT hr = bag_read(bag, buf, &v, VT_I4);
        if (failed(hr)) return hr;
        out[i] = v.lVal;
    }
    return S_OK;
}
HRESULT write_longs(void *bag, const WCHAR *name, const WCHAR *const *suffix, int n, const LONG *val)
{
    WCHAR buf[260];
    for (int i = 0; i < n; i++) {
        VARIANT v;
        memset(&v, 0, sizeof v);
        v.vt = VT_I4;
        v.lVal = val[i];
        HRESULT hr = sub_name(buf, name, suffix[i]) ? bag_write(bag, buf, &v) : E_FAIL;
        if (!failed(hr)) continue;
        while (i-- > 0) {                       /* no half-written point or rectangle stays behind */
            VARIANT e;
            memset(&e, 0, sizeof e);
            if (sub_name(buf, name, suffix[i])) bag_write(bag, buf, &e);
        }
        return hr;
    }
    return S_OK;
}
} // namespace

static WINAPI HRESULT tt_SHPropertyBag_ReadType(IUnknown *bag, const WCHAR *name, VARIANT *v, VARTYPE vt)
{
    if (!bag_ok(bag) || !name || !out_ok(v)) return E_INVALIDARG;
    VARIANT lv;
    HRESULT hr = bag_read(bag, name, &lv, vt);
    if (!tt_probe_poke_copy(v, &lv, sizeof lv)) {
        tt_VariantClear(&lv);
        return E_INVALIDARG;
    }
    return hr;
}
static WINAPI HRESULT tt_SHPropertyBag_ReadLONG(IUnknown *bag, const WCHAR *name, LONG *out) { return read_scalar(bag, name, out, VT_I4); }
static WINAPI HRESULT tt_SHPropertyBag_ReadInt(IUnknown *bag, const WCHAR *name, INT *out) { return read_scalar(bag, name, out, VT_I4); }
static WINAPI HRESULT tt_SHPropertyBag_ReadDWORD(IUnknown *bag, const WCHAR *name, DWORD *out) { return read_scalar(bag, name, out, VT_UI4); }
static WINAPI HRESULT tt_SHPropertyBag_ReadSHORT(IUnknown *bag, const WCHAR *name, SHORT *out) { return read_scalar(bag, name, out, VT_UI2); }
static WINAPI HRESULT tt_SHPropertyBag_WriteLONG(IUnknown *bag, const WCHAR *name, LONG val) { return write_scalar(bag, name, VT_I4, val); }
static WINAPI HRESULT tt_SHPropertyBag_WriteInt(IUnknown *bag, const WCHAR *name, INT val) { return write_scalar(bag, name, VT_I4, val); }
static WINAPI HRESULT tt_SHPropertyBag_WriteDWORD(IUnknown *bag, const WCHAR *name, DWORD val) { return write_scalar(bag, name, VT_UI4, (LONG)val); }
static WINAPI HRESULT tt_SHPropertyBag_WriteSHORT(IUnknown *bag, const WCHAR *name, SHORT val) { return write_scalar(bag, name, VT_UI2, (USHORT)val); }
static WINAPI HRESULT tt_SHPropertyBag_WriteBOOL(IUnknown *bag, const WCHAR *name, BOOL val) { return write_scalar(bag, name, VT_BOOL, val); }
static WINAPI HRESULT tt_SHPropertyBag_ReadBOOL(IUnknown *bag, const WCHAR *name, BOOL *out)
{
    if (!bag_ok(bag) || !name || !out_ok(out)) return E_INVALIDARG;
    VARIANT v;
    HRESULT hr = bag_read(bag, name, &v, VT_BOOL);
    if (!failed(hr)) {
        BOOL val = v.boolVal == VARIANT_TRUE;
        if (!tt_probe_poke_copy(out, &val, sizeof(val))) return E_INVALIDARG;
    }
    return hr;
}
/* #498: the value, or def when it cannot be read */
static WINAPI BOOL tt_SHPropertyBag_ReadBOOLOld(IUnknown *bag, const WCHAR *name, BOOL def)
{
    BOOL b = FALSE;
    return failed(tt_SHPropertyBag_ReadBOOL(bag, name, &b)) ? def : b;
}
/* Delete: a VT_EMPTY write */
static WINAPI HRESULT tt_SHPropertyBag_Delete(IUnknown *bag, const WCHAR *name)
{
    if (!bag_ok(bag) || !name) return E_INVALIDARG;
    VARIANT v;
    memset(&v, 0, sizeof v);
    return bag_write(bag, name, &v);
}
/* ReadStr: at most cch - 1 characters, always terminated */
static WINAPI HRESULT tt_SHPropertyBag_ReadStr(IUnknown *bag, const WCHAR *name, WCHAR *buf, int cch)
{
    if (!bag_ok(bag) || !name || !buf || cch <= 0 || !tt_mem_writable(buf, (size_t)cch * sizeof(WCHAR))) return E_INVALIDARG;
    VARIANT v;
    HRESULT hr = bag_read(bag, name, &v, VT_BSTR);
    if (failed(hr)) return hr;
    tt::UnwindUndo free_bstr((void *)v.bstrVal, [](void *p) { if (p) tt_SysFreeString((BSTR)p); });
    std::u16string tmp;
    if (v.bstrVal && !tt_peek_guest_wstr(v.bstrVal, tmp)) hr = E_FAIL;
    else {
        size_t copy_n = std::min(tmp.size(), (size_t)cch - 1);
        WCHAR nul_ch = 0;
        if ((copy_n && !tt_probe_poke_copy(buf, tmp.data(), copy_n * sizeof(WCHAR))) ||
            !tt_probe_poke_copy(buf + copy_n, &nul_ch, sizeof(WCHAR)))
            hr = E_FAIL;
    }
    free_bstr.end();
    tt_VariantClear(&v);
    return hr;
}
/* ReadBSTR: the caller owns the string (SysFreeString) */
static WINAPI HRESULT tt_SHPropertyBag_ReadBSTR(IUnknown *bag, const WCHAR *name, BSTR *out)
{
    if (!bag_ok(bag) || !name || !out_ok(out)) return E_INVALIDARG;
    BSTR nil = nullptr;
    if (!tt_probe_poke_copy(out, &nil, sizeof nil)) return E_INVALIDARG;
    VARIANT v;
    HRESULT hr = bag_read(bag, name, &v, VT_BSTR);
    if (!failed(hr) && !tt_probe_poke_copy(out, &v.bstrVal, sizeof v.bstrVal)) {
        tt_VariantClear(&v);
        return E_FAIL;
    }
    return hr;
}
static WINAPI HRESULT tt_SHPropertyBag_WriteStr(IUnknown *bag, const WCHAR *name, const WCHAR *s)
{
    if (!bag_ok(bag) || !name || !s) return E_INVALIDARG;
    std::u16string tmp;
    if (!tt_peek_guest_wstr(s, tmp)) return E_INVALIDARG;
    if (tmp.size() > 0x7ffffffeu) return E_INVALIDARG;
    return write_str(bag, name, (const WCHAR *)tmp.c_str(), tmp.size());
}
/* ReadGUID: a 16-byte (or longer) VT_UI1 array, or a "{...}" string */
static WINAPI HRESULT tt_SHPropertyBag_ReadGUID(IUnknown *bag, const WCHAR *name, GUID *out)
{
    if (!bag_ok(bag) || !name || !out_ok(out)) return E_INVALIDARG;
    VARIANT v;
    HRESULT hr = bag_read(bag, name, &v, VT_EMPTY);
    if (failed(hr)) return hr;
    VARIANT *hv = new (std::nothrow) VARIANT;
    if (!hv) {
        tt_VariantClear(&v);
        return E_OUTOFMEMORY;
    }
    *hv = v;
    tt::UnwindUndo drop_hv(hv, free_heap_variant);
    GUID g;
    bool ok = false;
    if (hv->vt == (VT_ARRAY | VT_UI1)) {
        const SAFEARRAY *sa = hv->parray;
        SAFEARRAY sac{};
        ok = in_ok(sa) && tt_probe_peek_copy(&sac, sa, sizeof sac) &&
             sac.cDims == 1 && sac.rgsabound[0].cElements >= sizeof g && sac.pvData &&
             tt_mem_readable(sac.pvData, sizeof g) && tt_probe_peek_copy(&g, sac.pvData, sizeof g);
    } else if (hv->vt == VT_BSTR) {
        std::u16string gs;
        if (hv->bstrVal && tt_peek_guest_wstr(hv->bstrVal, gs)) {
            size_t nul = gs.find(u'\0');
            if (nul != std::u16string::npos) gs.resize(nul);
            ok = gs.size() < 64 &&
                 SHL_API("shlwapi", GUIDFromStringW, BOOL, const WCHAR *, GUID *)((const WCHAR *)gs.c_str(), &g);
        }
    }
    drop_hv.end();
    free_heap_variant(hv);
    if (!ok) return E_FAIL;
    if (!tt_probe_poke_copy(out, &g, sizeof g)) return E_INVALIDARG;
    return hr;
}
/* WriteGUID: the "{...}" string form */
static WINAPI HRESULT tt_SHPropertyBag_WriteGUID(IUnknown *bag, const WCHAR *name, const GUID *g)
{
    GUID lg{};
    if (!bag_ok(bag) || !name || !tt_probe_read_guid(g, &lg)) return E_INVALIDARG;
    WCHAR s[39];
    int n = SHL_API("shlwapi", SHStringFromGUIDW, int, const GUID *, WCHAR *, int)(&lg, s, 39);
    return n > 0 ? write_str(bag, name, s, (size_t)n - 1) : E_FAIL;
}
/* ReadStream: the property's object, queried for IStream */
static WINAPI HRESULT tt_SHPropertyBag_ReadStream(IUnknown *bag, const WCHAR *name, void **out)
{
    if (!bag_ok(bag) || !name || !tt::com_clear(out)) return E_INVALIDARG;
    VARIANT v;
    HRESULT hr = bag_read(bag, name, &v, VT_UNKNOWN);
    if (failed(hr)) return hr;
    IUnknown *unk = v.punkVal;
    if (!unk) return E_FAIL;
    tt::CallRefs refs;
    refs.hold(unk, release_safe);
    void *tmp = nullptr;
    if (tt_probe_com_slots(unk, {0}, false)) {
        GUID g_stm = IID_IStream_;
        tt::AppCall app;
        hr = unk->QueryInterface(g_stm, &tmp);
    } else {
        hr = E_FAIL;
    }
    if (failed(hr)) return hr;
    return tt::com_publish_guest_owned(out, tmp);
}
static WINAPI HRESULT tt_SHPropertyBag_WriteStream(IUnknown *bag, const WCHAR *name, IUnknown *stm)
{
    if (!bag_ok(bag) || !name || !stm) return E_INVALIDARG;
    VARIANT v;
    memset(&v, 0, sizeof v);
    v.vt = VT_UNKNOWN;
    v.punkVal = stm;
    return bag_write(bag, name, &v);
}
static WINAPI HRESULT tt_SHPropertyBag_ReadPOINTL(IUnknown *bag, const WCHAR *name, POINTL_ *pt)
{
    if (!bag_ok(bag) || !name || !out_ok(pt)) return E_INVALIDARG;
    LONG l[2];
    HRESULT hr = read_longs(bag, name, k_xy, 2, l);
    if (!failed(hr)) {
        POINTL_ res = { l[0], l[1] };
        if (!tt_probe_poke_copy(pt, &res, sizeof res)) return E_INVALIDARG;
    }
    return hr;
}
static WINAPI HRESULT tt_SHPropertyBag_ReadPOINTS(IUnknown *bag, const WCHAR *name, POINTS_ *pt)
{
    if (!bag_ok(bag) || !name || !out_ok(pt)) return E_INVALIDARG;
    LONG l[2];
    HRESULT hr = read_longs(bag, name, k_xy, 2, l);
    if (!failed(hr)) {
        POINTS_ res = { (SHORT)l[0], (SHORT)l[1] };
        if (!tt_probe_poke_copy(pt, &res, sizeof res)) return E_INVALIDARG;
    }
    return hr;
}
static WINAPI HRESULT tt_SHPropertyBag_ReadRECTL(IUnknown *bag, const WCHAR *name, RECTL_ *rc)
{
    if (!bag_ok(bag) || !name || !out_ok(rc)) return E_INVALIDARG;
    LONG l[4];
    HRESULT hr = read_longs(bag, name, k_rect, 4, l);
    if (!failed(hr) && !tt_probe_poke_copy(rc, l, sizeof l)) return E_INVALIDARG;
    return hr;
}
static WINAPI HRESULT tt_SHPropertyBag_WritePOINTL(IUnknown *bag, const WCHAR *name, const POINTL_ *pt)
{
    POINTL_ p{};
    if (!bag_ok(bag) || !name || !pt || !tt_probe_peek_copy(&p, pt, sizeof p)) return E_INVALIDARG;
    const LONG l[2] = { p.x, p.y };
    return write_longs(bag, name, k_xy, 2, l);
}
static WINAPI HRESULT tt_SHPropertyBag_WritePOINTS(IUnknown *bag, const WCHAR *name, const POINTS_ *pt)
{
    POINTS_ p{};
    if (!bag_ok(bag) || !name || !pt || !tt_probe_peek_copy(&p, pt, sizeof p)) return E_INVALIDARG;
    const LONG l[2] = { p.x, p.y };
    return write_longs(bag, name, k_xy, 2, l);
}
static WINAPI HRESULT tt_SHPropertyBag_WriteRECTL(IUnknown *bag, const WCHAR *name, const RECTL_ *rc)
{
    LONG l[4];
    if (!bag_ok(bag) || !name || !rc || !tt_probe_peek_copy(l, rc, sizeof l)) return E_INVALIDARG;
    return write_longs(bag, name, k_rect, 4, l);
}

/* SHSimulateDrop (#186): a drop without dragging. DragEnter with the effects allowed (link, move, copy unless
 * given); its HRESULT is ignored (Windows 11): when the target leaves an effect, Drop gets the caller's original
 * effects back and its HRESULT is returned, else DragLeave and TRUE (1). */
static WINAPI HRESULT tt_SHSimulateDrop(void *target, void *data, DWORD keys, const POINTL_ *pt, DWORD *effect)
{
    if (!tt_probe_com_iface(target, 7, true)) return E_INVALIDARG;
    if (data && !tt_probe_com_iface(data, 3, true)) return E_INVALIDARG;
    if ((pt && !tt_mem_readable(pt, sizeof *pt)) || (effect && !tt_mem_writable(effect, sizeof *effect))) return E_INVALIDARG;
    POINTL_ at = { 0, 0 };
    if (pt && !tt_probe_peek_copy(&at, pt, sizeof at)) return E_INVALIDARG;
    DWORD own = 1 | 2 | 4;   /* DROPEFFECT_COPY | DROPEFFECT_MOVE | DROPEFFECT_LINK */
    DWORD *e = effect ? effect : &own, allowed = own;
    if (effect && !tt_probe_peek_copy(&allowed, effect, sizeof allowed)) return E_INVALIDARG;
    call<HRESULT>(target, 3 /* IDropTarget::DragEnter */, data, keys, at, e);
    DWORD cur = 0;
    if (!tt_probe_peek_copy(&cur, e, sizeof cur)) return E_INVALIDARG;
    if (cur) {
        if (!tt_probe_poke_copy(e, &allowed, sizeof allowed)) return E_INVALIDARG;
        return call<HRESULT>(target, 6 /* Drop */, data, keys, at, e);
    }
    call<HRESULT>(target, 5 /* DragLeave */);
    return S_FALSE;   /* TRUE */
}

/* IUnknown_HandleIRestrict (#190): IRestrict::IsRestricted of the object's restriction handler service */
namespace {
TT_GUID(SID_SRestrictionHandler_, 0xd12f26b2, 0xd90a, 0x11d0, 0x83, 0x0d, 0x00, 0xaa, 0x00, 0x5b, 0x43, 0x83);
TT_GUID(IID_IRestrict_, 0xd12f26b1, 0xd90a, 0x11d0, 0x83, 0x0d, 0x00, 0xaa, 0x00, 0x5b, 0x43, 0x83);
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
/* Windows 11 touches result before anything else (NULL faults) and answers E_NOTIMPL for a NULL object or
 * one without IServiceProvider; QueryService's failure comes back as is */
static WINAPI HRESULT tt_IUnknown_HandleIRestrict(IUnknown *obj, const GUID *id, DWORD action, VARIANT *args, DWORD *result)
{
    if (!result || !tt_mem_writable(result, sizeof *result)) {
        ULONG_PTR info[2] = { 1, (ULONG_PTR)result };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return E_INVALIDARG;
    }
    if (!tt_probe_com_iface(obj, 3, true)) return E_NOTIMPL;
    void *sp = nullptr;
    HRESULT qhr;
    GUID g_sp = IID_IServiceProvider_;
    { tt::AppCall app; qhr = obj->QueryInterface(g_sp, &sp); }
    if (failed(qhr) || !sp) return E_NOTIMPL;
    tt::CallRefs refs;
    refs.hold(sp, release_safe);
    if (!tt_probe_com_iface(sp, 4, true)) return E_NOTIMPL;
    void *r = nullptr;
    GUID g_sid = SID_SRestrictionHandler_, g_ir = IID_IRestrict_;
    HRESULT hr = call<HRESULT>(sp, 3 /* QueryService */, &g_sid, &g_ir, &r);
    if (!failed(hr) && r) refs.hold(r, release_safe);
    refs.undo(sp);
    if (failed(hr) || !r) return failed(hr) ? hr : E_NOINTERFACE;
    if (!tt_probe_com_iface(r, 4, true)) return E_FAIL;
    return call<HRESULT>(r, 3 /* IsRestricted */, id, action, args, result);
}

/* SHIsExpandableFolder (#195): S_OK when the item's IQueryInfo reports QIF_DONTEXPANDFOLDER's opposite (flag 2,
 * "expandable"), S_FALSE when it has no IQueryInfo or not the flag */
namespace {
TT_GUID(IID_IQueryInfo_, 0x00021500, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IContextMenu_, 0x000214e4, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
}
static WINAPI HRESULT tt_SHIsExpandableFolder(void *folder, const void *pidl)
{
    if (!tt_probe_com_iface(folder, 11, true) || !pidl || !tt_mem_readable(pidl, 2)) return E_INVALIDARG;
    void *qi = nullptr;
    GUID g_qi = IID_IQueryInfo_;
    if (failed(call<HRESULT>(folder, 10 /* IShellFolder::GetUIObjectOf */, (HWND)nullptr, (UINT)1, &pidl, &g_qi,
                             (UINT *)nullptr, &qi)) || !qi)
        return S_FALSE;
    tt::CallRefs refs;
    refs.hold(qi, release_safe);
    if (!tt_probe_com_iface(qi, 5, true)) return S_FALSE;
    DWORD flags = 0;
    HRESULT hr = call<HRESULT>(qi, 4 /* IQueryInfo::GetInfoFlags */, &flags);
    return failed(hr) ? hr : (flags & 2) ? S_OK : S_FALSE;
}

/* SHInvokeCommand (#363): InvokeCommand on the item's context menu. The verb is a string, an integer verb (the
 * command's offset, as InvokeCommand takes it), or NULL: the menu's default item (CMF_DEFAULTONLY), whose menu ID
 * minus the first ID (1) is its offset (Wine passes the ID itself, one too high). No default item: E_FAIL. */
namespace { struct CMINVOKECOMMANDINFO_ { DWORD cbSize, fMask; HWND hwnd; const char *verb, *params, *dir; int show; DWORD hotkey; HANDLE icon; }; }
static WINAPI HRESULT tt_SHInvokeCommand(HWND hwnd, void *folder, const void *pidl, const char *verb)
{
    if (!tt_probe_com_iface(folder, 11, true)) return E_FAIL;
    if ((ULONG_PTR)verb >> 16 && !tt_peek_len(verb, nullptr)) return E_INVALIDARG;
    void *cm = nullptr;
    GUID g_cm = IID_IContextMenu_;
    HRESULT hr = call<HRESULT>(folder, 10 /* GetUIObjectOf */, hwnd, (UINT)1, &pidl, &g_cm, (UINT *)nullptr, &cm);
    if (failed(hr) || !cm) return failed(hr) ? hr : E_FAIL;
    tt::CallRefs refs;
    refs.hold(cm, release_safe);
    if (!tt_probe_com_iface(cm, 5, true)) return E_FAIL;
    HMENU menu = SHL_API("user32", CreatePopupMenu, HMENU)();
    if (!menu) return E_OUTOFMEMORY;
    refs.hold(menu, [](void *m) { SHL_API("user32", DestroyMenu, BOOL, HMENU)((HMENU)m); });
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
    TT_X(SHPackDispParams), TT_X(IUnknown_CPContainerInvokeParam), TT_X(SHPropertyBag_ReadLONG),
    { "#493", (void *)tt_SHPropertyBag_ReadType }, { "#494", (void *)tt_SHPropertyBag_ReadStr },
    { "#495", (void *)tt_SHPropertyBag_WriteStr }, { "#497", (void *)tt_SHPropertyBag_WriteLONG },
    { "#498", (void *)tt_SHPropertyBag_ReadBOOLOld }, { "#499", (void *)tt_SHPropertyBag_WriteBOOL },
    { "#505", (void *)tt_SHPropertyBag_ReadGUID }, { "#506", (void *)tt_SHPropertyBag_WriteGUID },
    { "#507", (void *)tt_SHPropertyBag_ReadDWORD }, { "#508", (void *)tt_SHPropertyBag_WriteDWORD },
    { "#520", (void *)tt_SHPropertyBag_ReadBSTR }, { "#521", (void *)tt_SHPropertyBag_ReadPOINTL },
    { "#522", (void *)tt_SHPropertyBag_WritePOINTL }, { "#523", (void *)tt_SHPropertyBag_ReadRECTL },
    { "#524", (void *)tt_SHPropertyBag_WriteRECTL }, { "#525", (void *)tt_SHPropertyBag_ReadPOINTS },
    { "#526", (void *)tt_SHPropertyBag_WritePOINTS }, { "#527", (void *)tt_SHPropertyBag_ReadSHORT },
    { "#528", (void *)tt_SHPropertyBag_WriteSHORT }, { "#529", (void *)tt_SHPropertyBag_ReadInt },
    { "#530", (void *)tt_SHPropertyBag_WriteInt }, { "#531", (void *)tt_SHPropertyBag_ReadStream },
    { "#532", (void *)tt_SHPropertyBag_WriteStream }, { "#534", (void *)tt_SHPropertyBag_ReadBOOL },
    { "#535", (void *)tt_SHPropertyBag_Delete })
