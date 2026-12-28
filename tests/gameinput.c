/* Windows.Gaming.Input (src/wgi.cpp, src/winrt.cpp) and winmm joysticks (src/winmm_joy.cpp) on
 * synthetic controllers (tests/fake_gi.py: an Xbox 360 pad, then a flight stick and a racing wheel with
 * force feedback, src/wgi_ff.cpp, whose evdev uploads come back in event12.ff),
 * through the SDK's windows.gaming.input.h and mmsystem.h. */
#define COBJMACROS
#define INITGUID
#define WIDL_using_Windows_Foundation
#define WIDL_using_Windows_Foundation_Collections
#define WIDL_using_Windows_Foundation_Numerics
#define WIDL_using_Windows_Gaming_Input
#define WIDL_using_Windows_Gaming_Input_Custom
#define WIDL_using_Windows_Gaming_Input_ForceFeedback
#define WIDL_using_Windows_Gaming_UI
#include <windows.h>
#include <initguid.h>
#include <mmsystem.h>
#include <xinput.h>
#include <stdlib.h>
#include <errno.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.gaming.input.h>
#include <windows.gaming.input.custom.h>
#include <windows.gaming.input.forcefeedback.h>
#include <windows.gaming.ui.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#ifndef E_ILLEGAL_METHOD_CALL
#define E_ILLEGAL_METHOD_CALL ((HRESULT)0x8000000E)
#endif
#ifndef E_ILLEGAL_DELEGATE_ASSIGNMENT
#define E_ILLEGAL_DELEGATE_ASSIGNMENT ((HRESULT)0x80000018)
#endif

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(expr, want) do { HRESULT hr_ = (expr); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #expr, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

static void touch(const char *f) { HANDLE h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }

static HRESULT factory(const WCHAR *cls, REFIID iid, void **out)
{
    HSTRING s = NULL;
    WindowsCreateString(cls, (UINT32)wcslen(cls), &s);
    HRESULT hr = RoGetActivationFactory(s, iid, out);
    WindowsDeleteString(s);
    return hr;
}
static int class_is(IInspectable *o, const WCHAR *name)
{
    HSTRING s = NULL;
    if (IInspectable_GetRuntimeClassName(o, &s) != S_OK) return 0;
    int r = !wcscmp(WindowsGetStringRawBuffer(s, NULL), name);
    WindowsDeleteString(s);
    return r;
}
static int has_iface(void *o, REFIID iid)
{
    IUnknown *u = NULL;
    if (IUnknown_QueryInterface((IUnknown *)o, iid, (void **)&u) != S_OK) return 0;
    IUnknown_Release(u);
    return 1;
}

/* ------------------------------------------------------------------ event handlers */
typedef struct { IEventHandler_IInspectable iface; volatile LONG calls; IInspectable *last; LONG refs; } Handler;
static HRESULT WINAPI h_qi(IEventHandler_IInspectable *This, REFIID iid, void **out) { *out = This; IEventHandler_IInspectable_AddRef(This); (void)iid; return S_OK; }
static ULONG WINAPI h_addref(IEventHandler_IInspectable *This) { return InterlockedIncrement(&((Handler *)This)->refs); }
static ULONG WINAPI h_release(IEventHandler_IInspectable *This) { return InterlockedDecrement(&((Handler *)This)->refs); }
static HRESULT WINAPI h_invoke(IEventHandler_IInspectable *This, IInspectable *sender, IInspectable *args)
{
    Handler *h = (Handler *)This;
    CHECK(sender == NULL && args != NULL);
    if (h->last) IInspectable_Release(h->last);
    IInspectable_AddRef(args);
    h->last = args;
    InterlockedIncrement(&h->calls);
    return S_OK;
}
static IEventHandler_IInspectableVtbl h_vtbl = { h_qi, h_addref, h_release, h_invoke };
static Handler pad_added = { { &h_vtbl } }, pad_removed = { { &h_vtbl } }, raw_added = { { &h_vtbl } }, raw_removed = { { &h_vtbl } };
static int wait_calls(volatile LONG *c, LONG n, DWORD ms) { DWORD t0 = GetTickCount(); while (*c < n && GetTickCount() - t0 < ms) Sleep(10); return *c >= n; }

/* ------------------------------------------------------------------ RoGetActivationFactory and the statics */

static IGamepadStatics *pads;
static IGamepadStatics2 *pads2;
static IRawGameControllerStatics *raws;
static IRacingWheelStatics *wheels;
static IRacingWheelStatics2 *wheels2;
static IFlightStickStatics *sticks;
static IArcadeStickStatics *arcades;
static IGameControllerFactoryManagerStatics *fm_statics;
static IGameControllerFactoryManagerStatics2 *fm_statics2;
static EventRegistrationToken t_pad_added, t_pad_removed, t_raw_added, t_raw_removed;

/* ------------------------------------------------------------------ custom controller factory mocks */

/* direct custom controller: implements IGameController + IGameControllerInputSink */
typedef struct {
    IGameController gc;
    IGameControllerInputSink sink;
    volatile LONG refs;
    volatile LONG resumed_calls, suspended_calls;
    UINT64 resumed_ts, suspended_ts;
    int reentrant_addref;
    int addref_reentered_ok;
    ICustomGameControllerFactory *reentrant_factory;
} CustomCtrl;

static CustomCtrl *ctrl_from_sink(IGameControllerInputSink *s)
{
    return (CustomCtrl *)((char *)s - offsetof(CustomCtrl, sink));
}
static HRESULT WINAPI cc_qi(IGameController *This, REFIID iid, void **out)
{
    CustomCtrl *c = (CustomCtrl *)This;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IInspectable) || IsEqualGUID(iid, &IID_IGameController)) {
        InterlockedIncrement(&c->refs);
        *out = &c->gc;
        return S_OK;
    }
    if (IsEqualGUID(iid, &IID_IGameControllerInputSink)) {
        InterlockedIncrement(&c->refs);
        *out = &c->sink;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cc_addref(IGameController *This)
{
    CustomCtrl *c = (CustomCtrl *)This;
    ULONG r = InterlockedIncrement(&c->refs);
    if (c->reentrant_addref && fm_statics2 && c->reentrant_factory) {
        c->reentrant_addref = 0;
        IGameController *nested = NULL;
        if (IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(
                fm_statics2, c->reentrant_factory, &c->gc, &nested) == S_OK && nested == &c->gc) {
            IGameController_Release(nested);
            c->addref_reentered_ok = 1;
        }
    }
    return r;
}
static ULONG WINAPI cc_release(IGameController *This) { return InterlockedDecrement(&((CustomCtrl *)This)->refs); }
static HRESULT WINAPI cc_get_iids(IGameController *This, ULONG *c, IID **g) { (void)This; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI cc_class_name(IGameController *This, HSTRING *n) { (void)This; return WindowsCreateString(L"Test.CustomCtrl", 15, n); }
static HRESULT WINAPI cc_trust(IGameController *This, TrustLevel *t) { (void)This; *t = BaseTrust; return S_OK; }
static HRESULT WINAPI cc_add_ev(IGameController *This, void *h, EventRegistrationToken *t) { (void)This; (void)h; if (t) t->value = 1; return S_OK; }
static HRESULT WINAPI cc_rem_ev(IGameController *This, EventRegistrationToken t) { (void)This; (void)t; return S_OK; }
static HRESULT WINAPI cc_get_headset(IGameController *This, IHeadset **v) { (void)This; if (!v) return E_POINTER; *v = NULL; return S_OK; }
static HRESULT WINAPI cc_get_wireless(IGameController *This, boolean *v) { (void)This; if (!v) return E_POINTER; *v = 0; return S_OK; }
static HRESULT WINAPI cc_get_user(IGameController *This, __x_ABI_CWindows_CSystem_CIUser **v) { (void)This; if (!v) return E_POINTER; *v = NULL; return S_OK; }
static IGameControllerVtbl cc_gc_vtbl = {
    cc_qi, cc_addref, cc_release, cc_get_iids, cc_class_name, cc_trust,
    (void *)cc_add_ev, cc_rem_ev, (void *)cc_add_ev, cc_rem_ev, (void *)cc_add_ev, cc_rem_ev,
    cc_get_headset, cc_get_wireless, cc_get_user,
};
static HRESULT WINAPI ccs_qi(IGameControllerInputSink *This, REFIID iid, void **out) { return cc_qi(&ctrl_from_sink(This)->gc, iid, out); }
static ULONG WINAPI ccs_addref(IGameControllerInputSink *This) { return cc_addref(&ctrl_from_sink(This)->gc); }
static ULONG WINAPI ccs_release(IGameControllerInputSink *This) { return cc_release(&ctrl_from_sink(This)->gc); }
static HRESULT WINAPI ccs_get_iids(IGameControllerInputSink *This, ULONG *c, IID **g) { return cc_get_iids(&ctrl_from_sink(This)->gc, c, g); }
static HRESULT WINAPI ccs_class_name(IGameControllerInputSink *This, HSTRING *n) { return cc_class_name(&ctrl_from_sink(This)->gc, n); }
static HRESULT WINAPI ccs_trust(IGameControllerInputSink *This, TrustLevel *t) { return cc_trust(&ctrl_from_sink(This)->gc, t); }
static HRESULT WINAPI ccs_resumed(IGameControllerInputSink *This, UINT64 ts)
{
    CustomCtrl *c = ctrl_from_sink(This);
    c->resumed_ts = ts;
    InterlockedIncrement(&c->resumed_calls);
    return S_OK;
}
static HRESULT WINAPI ccs_suspended(IGameControllerInputSink *This, UINT64 ts)
{
    CustomCtrl *c = ctrl_from_sink(This);
    c->suspended_ts = ts;
    InterlockedIncrement(&c->suspended_calls);
    return S_OK;
}
static IGameControllerInputSinkVtbl cc_sink_vtbl = {
    ccs_qi, ccs_addref, ccs_release, ccs_get_iids, ccs_class_name, ccs_trust,
    ccs_resumed, ccs_suspended,
};

/* inner-only custom controller: implements IInspectable + IGameControllerInputSink (NO IGameController) */
typedef struct {
    IGameControllerInputSink sink;
    volatile LONG refs;
    volatile LONG resumed_calls, suspended_calls;
    UINT64 resumed_ts, suspended_ts;
    IGameController *outer_for_teardown;
    int teardown_reentry_ok;
} InnerSinkCtrl;

static HRESULT WINAPI is_qi(IGameControllerInputSink *This, REFIID iid, void **out)
{
    InnerSinkCtrl *c = (InnerSinkCtrl *)This;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IInspectable) || IsEqualGUID(iid, &IID_IGameControllerInputSink)) {
        InterlockedIncrement(&c->refs);
        *out = &c->sink;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI is_addref(IGameControllerInputSink *This) { return InterlockedIncrement(&((InnerSinkCtrl *)This)->refs); }
static ULONG WINAPI is_release(IGameControllerInputSink *This)
{
    InnerSinkCtrl *c = (InnerSinkCtrl *)This;
    ULONG r = InterlockedDecrement(&c->refs);
    if (r == 0 && c->outer_for_teardown) {
        IGameController *outer = c->outer_for_teardown;
        c->outer_for_teardown = NULL;
        void *p = (void *)1;
        HSTRING hs = (HSTRING)1;
        TrustLevel tl = 7;
        /* releasing an outer ref inside inner teardown must not recursively delete outer,
         * and outer must see inner detached rather than dispatching into dying inner */
        IGameController_Release(outer);
        HRESULT hr_qi = IGameController_QueryInterface(outer, &IID_IGameControllerInputSink, &p);
        HRESULT hr_cn = IGameController_GetRuntimeClassName(outer, &hs);
        HRESULT hr_tl = IGameController_GetTrustLevel(outer, &tl);
        if (hr_qi == E_NOINTERFACE && p == NULL && hr_cn == E_UNEXPECTED && hs == NULL && hr_tl == E_UNEXPECTED)
            c->teardown_reentry_ok = 1;
    }
    return r;
}
static HRESULT WINAPI is_get_iids(IGameControllerInputSink *This, ULONG *c, IID **g)
{
    (void)This;
    IID *arr = (IID *)CoTaskMemAlloc(2 * sizeof(IID));
    if (!arr) return E_OUTOFMEMORY;
    arr[0] = IID_IGameControllerInputSink;
    arr[1] = IID_IGameControllerBatteryInfo;   /* duplicate of outer IID to verify dedup */
    *c = 2;
    *g = arr;
    return S_OK;
}
static HRESULT WINAPI is_class_name(IGameControllerInputSink *This, HSTRING *n) { (void)This; return WindowsCreateString(L"Test.InnerSink", 14, n); }
static HRESULT WINAPI is_trust(IGameControllerInputSink *This, TrustLevel *t) { (void)This; *t = BaseTrust; return S_OK; }
static HRESULT WINAPI is_resumed(IGameControllerInputSink *This, UINT64 ts)
{
    InnerSinkCtrl *c = (InnerSinkCtrl *)This;
    c->resumed_ts = ts;
    InterlockedIncrement(&c->resumed_calls);
    return S_OK;
}
static HRESULT WINAPI is_suspended(IGameControllerInputSink *This, UINT64 ts)
{
    InnerSinkCtrl *c = (InnerSinkCtrl *)This;
    c->suspended_ts = ts;
    InterlockedIncrement(&c->suspended_calls);
    return S_OK;
}
static IGameControllerInputSinkVtbl inner_sink_vtbl = {
    is_qi, is_addref, is_release, is_get_iids, is_class_name, is_trust,
    is_resumed, is_suspended,
};

typedef struct {
    ICustomGameControllerFactory iface;
    volatile LONG refs;
    volatile LONG create_calls, added_calls, removed_calls;
    IGameControllerProvider *provider;
    IGameController *last_added, *last_removed;
    IInspectable *obj_to_return;   /* NULL when fail_create != 0 */
    int fail_create;
    int test_reentrant;
    int reentrant_ok;
    int removed_after_suspend;
    CustomCtrl *direct_ctrl;
    InnerSinkCtrl *inner_ctrl;
} CustomFactory;

static HRESULT WINAPI cf_qi(ICustomGameControllerFactory *This, REFIID iid, void **out)
{
    CustomFactory *f = (CustomFactory *)This;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IInspectable) || IsEqualGUID(iid, &IID_ICustomGameControllerFactory)) {
        InterlockedIncrement(&f->refs);
        *out = &f->iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(ICustomGameControllerFactory *This) { return InterlockedIncrement(&((CustomFactory *)This)->refs); }
static ULONG WINAPI cf_release(ICustomGameControllerFactory *This) { return InterlockedDecrement(&((CustomFactory *)This)->refs); }
static HRESULT WINAPI cf_get_iids(ICustomGameControllerFactory *This, ULONG *c, IID **g) { (void)This; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI cf_class_name(ICustomGameControllerFactory *This, HSTRING *n) { (void)This; return WindowsCreateString(L"Test.CustomFactory", 18, n); }
static HRESULT WINAPI cf_trust(ICustomGameControllerFactory *This, TrustLevel *t) { (void)This; *t = BaseTrust; return S_OK; }
static HRESULT WINAPI cf_create(ICustomGameControllerFactory *This, IGameControllerProvider *prov, IInspectable **out)
{
    CustomFactory *f = (CustomFactory *)This;
    InterlockedIncrement(&f->create_calls);
    if (f->provider) IGameControllerProvider_Release(f->provider);
    if (prov) IGameControllerProvider_AddRef(prov);
    f->provider = prov;
    if (f->test_reentrant && pads) {
        /* re-entrant call back into WGI while inside CreateGameController must not deadlock */
        IVectorView_Gamepad *v = NULL;
        if (IGamepadStatics_get_Gamepads(pads, &v) == S_OK && v) {
            IVectorView_Gamepad_Release(v);
            f->reentrant_ok = 1;
        }
    }
    if (f->fail_create) { *out = NULL; return E_FAIL; }
    IInspectable_AddRef(f->obj_to_return);
    *out = f->obj_to_return;
    return S_OK;
}
static HRESULT WINAPI cf_added(ICustomGameControllerFactory *This, IGameController *gc)
{
    CustomFactory *f = (CustomFactory *)This;
    if (f->last_added) IGameController_Release(f->last_added);
    if (gc) IGameController_AddRef(gc);
    f->last_added = gc;
    if (f->test_reentrant && fm_statics2 && gc) {
        /* TryGetFactoryControllerFromGameController must work re-entrantly inside OnGameControllerAdded */
        IGameController *got = NULL;
        if (IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, This, gc, &got) == S_OK && got == gc) {
            IGameController_Release(got);
            f->reentrant_ok |= 2;
        }
    }
    InterlockedIncrement(&f->added_calls);
    return S_OK;
}
static HRESULT WINAPI cf_removed(ICustomGameControllerFactory *This, IGameController *gc)
{
    CustomFactory *f = (CustomFactory *)This;
    if (f->last_removed) IGameController_Release(f->last_removed);
    if (gc) IGameController_AddRef(gc);
    f->last_removed = gc;
    if (f->direct_ctrl && f->direct_ctrl->suspended_calls == 1) f->removed_after_suspend = 1;
    if (f->inner_ctrl && f->inner_ctrl->suspended_calls == 1) f->removed_after_suspend = 1;
    InterlockedIncrement(&f->removed_calls);
    return S_OK;
}
static ICustomGameControllerFactoryVtbl cf_vtbl = {
    cf_qi, cf_addref, cf_release, cf_get_iids, cf_class_name, cf_trust,
    cf_create, cf_added, cf_removed,
};

static CustomCtrl xusb_ctrl = { { &cc_gc_vtbl }, { &cc_sink_vtbl }, 0, 0, 0, 0, 0 };
static InnerSinkCtrl hwid_pad_inner = { { &inner_sink_vtbl }, 0, 0, 0, 0, 0 };
static CustomCtrl stick_ctrl = { { &cc_gc_vtbl }, { &cc_sink_vtbl }, 0, 0, 0, 0, 0 };
static CustomCtrl bogus_ctrl = { { &cc_gc_vtbl }, { &cc_sink_vtbl }, 1, 0, 0, 0, 0 };
/* sloppy QI mock (ignores iid and always returns This): must not crash FromGameController/TryGetFactoryController */
static HRESULT WINAPI sloppy_qi(IGameController *This, REFIID iid, void **out) { (void)iid; *out = This; return S_OK; }
static ULONG WINAPI sloppy_ref(IGameController *This) { (void)This; return 1; }
static IGameControllerVtbl sloppy_vtbl = {
    sloppy_qi, sloppy_ref, sloppy_ref, cc_get_iids, cc_class_name, cc_trust,
    (void *)cc_add_ev, cc_rem_ev, (void *)cc_add_ev, cc_rem_ev, (void *)cc_add_ev, cc_rem_ev,
    cc_get_headset, cc_get_wireless, cc_get_user,
};
static IGameController sloppy_ctrl = { &sloppy_vtbl };

static CustomFactory xusb_factory = { { &cf_vtbl }, 0, 0, 0, 0, NULL, NULL, NULL, (IInspectable *)&xusb_ctrl.gc, 0, 1, 0, 0, &xusb_ctrl, NULL };
static CustomFactory gip_factory = { { &cf_vtbl }, 0, 0, 0, 0, NULL, NULL, NULL, NULL, 1, 0, 0, 0, NULL, NULL };
static CustomFactory failing_factory = { { &cf_vtbl }, 0, 0, 0, 0, NULL, NULL, NULL, NULL, 1, 0, 0, 0, NULL, NULL };
static CustomFactory hwid_pad_factory = { { &cf_vtbl }, 0, 0, 0, 0, NULL, NULL, NULL, (IInspectable *)&hwid_pad_inner.sink, 0, 0, 0, 0, NULL, &hwid_pad_inner };
static CustomFactory stick_factory = { { &cf_vtbl }, 0, 0, 0, 0, NULL, NULL, NULL, (IInspectable *)&stick_ctrl.gc, 0, 0, 0, 0, &stick_ctrl, NULL };

static void test_activation(void)
{
    HSTRING s = NULL;
    IActivationFactory *af = NULL;
    IInspectable *insp = (IInspectable *)1;
    void *p = (void *)1;
    CHECK_HR(RoGetActivationFactory(NULL, &IID_IGamepadStatics, &p), E_INVALIDARG);
    WindowsCreateString(L"Windows.Gaming.Input.Nothing", 28, &s);
    CHECK_HR(RoGetActivationFactory(s, &IID_IActivationFactory, &p), REGDB_E_CLASSNOTREG);
    CHECK(p == NULL);
    CHECK_HR(RoActivateInstance(s, &insp), REGDB_E_CLASSNOTREG);
    CHECK(insp == NULL);
    WindowsDeleteString(s);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_Gamepad, &IID_IGamepadStatics, (void **)&pads), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_Gamepad, &IID_IGamepadStatics2, (void **)&pads2), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_Gamepad, &IID_IRawGameControllerStatics, &p), E_NOINTERFACE);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_RawGameController, &IID_IRawGameControllerStatics, (void **)&raws), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_RacingWheel, &IID_IRacingWheelStatics, (void **)&wheels), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_RacingWheel, &IID_IRacingWheelStatics2, (void **)&wheels2), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_FlightStick, &IID_IFlightStickStatics, (void **)&sticks), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_ArcadeStick, &IID_IArcadeStickStatics, (void **)&arcades), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_Custom_GameControllerFactoryManager, &IID_IGameControllerFactoryManagerStatics, (void **)&fm_statics), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_Custom_GameControllerFactoryManager, &IID_IGameControllerFactoryManagerStatics2, (void **)&fm_statics2), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_Custom_GameControllerFactoryManager, &IID_IGamepadStatics, &p), E_NOINTERFACE);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_Custom_GameControllerFactoryManager, &IID_IActivationFactory, (void **)&af), S_OK);
    if (af) {
        /* Win11 26100 (sweep102 winrt_wgi:5): activation factories fail GetRuntimeClassName with E_ILLEGAL_METHOD_CALL. */
        { HSTRING rcn = (HSTRING)(uintptr_t)1; CHECK_HR(IActivationFactory_GetRuntimeClassName(af, &rcn), (HRESULT)0x8000000E); CHECK(rcn == NULL); }
        CHECK(has_iface(af, &IID_IAgileObject) && has_iface(af, &IID_IInspectable) && has_iface(af, &IID_IUnknown));
        CHECK(has_iface(af, &IID_IGameControllerFactoryManagerStatics) && has_iface(af, &IID_IGameControllerFactoryManagerStatics2));
        CHECK_HR(IActivationFactory_QueryInterface(af, &IID_IActivationFactory, NULL), E_POINTER);
        ULONG n = 0; IID *iids = NULL; TrustLevel tl = 7;
        CHECK_HR(IActivationFactory_GetIids(af, &n, &iids), S_OK);
        CHECK(n == 3 && iids && IsEqualGUID(&iids[1], &IID_IGameControllerFactoryManagerStatics) && IsEqualGUID(&iids[2], &IID_IGameControllerFactoryManagerStatics2));
        CoTaskMemFree(iids);
        CHECK_HR(IActivationFactory_GetTrustLevel(af, &tl), S_OK);
        CHECK(tl == BaseTrust);
        insp = (IInspectable *)1;
        CHECK_HR(IActivationFactory_ActivateInstance(af, &insp), E_NOTIMPL);
        CHECK(insp == NULL);
        IActivationFactory_Release(af);
        af = NULL;
    }
    WindowsCreateString(RuntimeClass_Windows_Gaming_Input_Custom_GameControllerFactoryManager, (UINT32)wcslen(RuntimeClass_Windows_Gaming_Input_Custom_GameControllerFactoryManager), &s);
    CHECK_HR(RoActivateInstance(s, &insp), E_NOTIMPL);
    WindowsDeleteString(s);
    /* the factory: static classes cannot be activated */
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_Gamepad, &IID_IActivationFactory, (void **)&af), S_OK);
    if (af) {
        /* Win11 26100 (sweep102 winrt_wgi:0): activation factories fail GetRuntimeClassName with E_ILLEGAL_METHOD_CALL. */
        { HSTRING rcn = (HSTRING)(uintptr_t)1; CHECK_HR(IActivationFactory_GetRuntimeClassName(af, &rcn), (HRESULT)0x8000000E); CHECK(rcn == NULL); }
        CHECK(has_iface(af, &IID_IAgileObject) && has_iface(af, &IID_IInspectable));
        ULONG n = 0; IID *iids = NULL; TrustLevel tl = 7;
        CHECK_HR(IActivationFactory_GetIids(af, &n, &iids), S_OK);
        CHECK(n == 3 && iids && IsEqualGUID(&iids[1], &IID_IGamepadStatics));
        CoTaskMemFree(iids);
        CHECK_HR(IActivationFactory_GetTrustLevel(af, &tl), S_OK);
        CHECK(tl == BaseTrust);
        CHECK_HR(IActivationFactory_ActivateInstance(af, &insp), E_NOTIMPL);
        IActivationFactory_Release(af);
    }
    WindowsCreateString(RuntimeClass_Windows_Gaming_Input_Gamepad, (UINT32)wcslen(RuntimeClass_Windows_Gaming_Input_Gamepad), &s);
    CHECK_HR(RoActivateInstance(s, &insp), E_NOTIMPL);
    WindowsDeleteString(s);
}

/* Windows.Gaming.UI.GameBar: no Game Bar, so never visible and no input redirected */
static void test_gamebar(void)
{
    IGameBarStatics *gb = NULL;
    IActivationFactory *af = NULL;
    IInspectable *insp = (IInspectable *)1;
    Handler h = { { &h_vtbl } };
    EventRegistrationToken t1 = { 0 }, t2 = { 0 };
    boolean b = 7;
    CHECK_HR(factory(L"Windows.Gaming.UI.GameBar", &IID_IGameBarStatics, (void **)&gb), S_OK);
    if (!gb) return;
    CHECK_HR(IGameBarStatics_get_Visible(gb, &b), S_OK);
    CHECK(b == 0);
    b = 7;
    CHECK_HR(IGameBarStatics_get_IsInputRedirected(gb, &b), S_OK);
    CHECK(b == 0);
    CHECK_HR(IGameBarStatics_get_Visible(gb, NULL), E_POINTER);
    CHECK_HR(IGameBarStatics_add_VisibilityChanged(gb, NULL, &t1), E_INVALIDARG);
    CHECK_HR(IGameBarStatics_add_VisibilityChanged(gb, (IEventHandler_IInspectable *)&h, &t1), S_OK);
    CHECK_HR(IGameBarStatics_add_IsInputRedirectedChanged(gb, (IEventHandler_IInspectable *)&h, &t2), S_OK);
    CHECK(h.refs == 2 && t1.value != t2.value);
    CHECK_HR(IGameBarStatics_remove_VisibilityChanged(gb, t1), S_OK);
    CHECK_HR(IGameBarStatics_remove_IsInputRedirectedChanged(gb, t2), S_OK);
    CHECK(h.refs == 0 && h.calls == 0);
    CHECK_HR(IGameBarStatics_QueryInterface(gb, &IID_IActivationFactory, (void **)&af), S_OK);
    if (af) {
        /* Win11 26100: activation factories fail GetRuntimeClassName with E_ILLEGAL_METHOD_CALL. */
        { HSTRING rcn = (HSTRING)(uintptr_t)1; CHECK_HR(IActivationFactory_GetRuntimeClassName(af, &rcn), (HRESULT)0x8000000E); CHECK(rcn == NULL); }
        CHECK_HR(IActivationFactory_ActivateInstance(af, &insp), E_NOTIMPL);
        IActivationFactory_Release(af);
    }
    IGameBarStatics_Release(gb);
}

static void test_empty_and_events(void)
{
    IVectorView_Gamepad *v = NULL;
    IGamepad *g = (IGamepad *)1;
    UINT32 n = 7, idx = 9;
    boolean found = 1;
    CHECK_HR(IGamepadStatics_get_Gamepads(pads, NULL), E_POINTER);
    CHECK_HR(IGamepadStatics_get_Gamepads(pads, &v), S_OK);
    if (v) {
        CHECK_HR(IVectorView_Gamepad_get_Size(v, &n), S_OK);
        CHECK(n == 0);
        CHECK_HR(IVectorView_Gamepad_GetAt(v, 0, &g), E_BOUNDS);
        CHECK(g == NULL);
        CHECK_HR(IVectorView_Gamepad_IndexOf(v, NULL, &idx, &found), S_OK);
        CHECK(idx == 0 && !found);
        CHECK_HR(IVectorView_Gamepad_GetMany(v, 1, 1, NULL, &n), E_POINTER);
        CHECK_HR(IVectorView_Gamepad_GetMany(v, 1, 0, NULL, &n), E_BOUNDS);
        CHECK_HR(IVectorView_Gamepad_GetMany(v, 0, 1, &g, &n), E_BOUNDS);
        CHECK(n == 0);
        IVectorView_Gamepad_Release(v);
    }
    CHECK_HR(IGamepadStatics_add_GamepadAdded(pads, NULL, &t_pad_added), E_INVALIDARG);
    CHECK_HR(IGamepadStatics_add_GamepadAdded(pads, (IEventHandler_Gamepad *)&pad_added.iface, &t_pad_added), S_OK);
    CHECK_HR(IGamepadStatics_add_GamepadRemoved(pads, (IEventHandler_Gamepad *)&pad_removed.iface, &t_pad_removed), S_OK);
    CHECK_HR(IRawGameControllerStatics_add_RawGameControllerAdded(raws, (IEventHandler_RawGameController *)&raw_added.iface, &t_raw_added), S_OK);
    CHECK_HR(IRawGameControllerStatics_add_RawGameControllerRemoved(raws, (IEventHandler_RawGameController *)&raw_removed.iface, &t_raw_removed), S_OK);
    CHECK(t_pad_added.value && t_pad_removed.value && t_pad_added.value != t_pad_removed.value);
    EventRegistrationToken bogus = { 0x7fffffff };
    CHECK_HR(IGamepadStatics_remove_GamepadAdded(pads, bogus), S_OK);   /* unknown tokens are ignored */
    CHECK(pad_added.refs == 1);   /* the statics keep a reference */
    /* winmm: nothing connected yet (Win11 returns JOYERR_PARMS for unconfigured slots) */
    JOYINFOEX ji = { sizeof ji, JOY_RETURNALL };
    JOYCAPSW jc;
    CHECK(joyGetNumDevs() == 16);
    CHECK(joyGetPosEx(0, &ji) == JOYERR_PARMS);
    CHECK(joyGetDevCapsW(0, &jc, sizeof jc) == JOYERR_PARMS);
    CHECK(joyGetPosEx(16, &ji) == JOYERR_PARMS);
    /* GameControllerFactoryManager: NULL validation and pre-plug custom factory registration */
    if (fm_statics && fm_statics2) {
        static const GUID gip_iid = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
        IGameController *out_gc = (IGameController *)1;
        CHECK_HR(IGameControllerFactoryManagerStatics_RegisterCustomFactoryForGipInterface(fm_statics, NULL, gip_iid), E_INVALIDARG);
        CHECK_HR(IGameControllerFactoryManagerStatics_RegisterCustomFactoryForHardwareId(fm_statics, NULL, 0x045E, 0x028E), E_INVALIDARG);
        CHECK_HR(IGameControllerFactoryManagerStatics_RegisterCustomFactoryForXusbType(fm_statics, NULL, XusbDeviceType_Gamepad, XusbDeviceSubtype_Gamepad), E_INVALIDARG);
        CHECK_HR(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, NULL, NULL, NULL), E_POINTER);
        CHECK_HR(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, NULL, &bogus_ctrl.gc, &out_gc), E_INVALIDARG);
        CHECK(out_gc == NULL);
        out_gc = (IGameController *)1;
        CHECK_HR(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, &xusb_factory.iface, NULL, &out_gc), E_INVALIDARG);
        CHECK(out_gc == NULL);
        out_gc = (IGameController *)1;
        CHECK_HR(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, &xusb_factory.iface, &bogus_ctrl.gc, &out_gc), S_OK);
        CHECK(out_gc == NULL);
        out_gc = (IGameController *)1;
        CHECK_HR(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, &xusb_factory.iface, &sloppy_ctrl, &out_gc), S_OK);
        CHECK(out_gc == NULL);
        {
            IGamepad *sg = (IGamepad *)1;
            CHECK_HR(IGamepadStatics2_FromGameController(pads2, &sloppy_ctrl, &sg), S_OK);
            CHECK(sg == NULL);
        }
        CHECK_HR(IGameControllerFactoryManagerStatics_RegisterCustomFactoryForXusbType(fm_statics, &xusb_factory.iface, XusbDeviceType_Gamepad, XusbDeviceSubtype_Gamepad), S_OK);
        CHECK(xusb_factory.refs == 1);
        /* duplicate registration is idempotent */
        CHECK_HR(IGameControllerFactoryManagerStatics_RegisterCustomFactoryForXusbType(fm_statics, &xusb_factory.iface, XusbDeviceType_Gamepad, XusbDeviceSubtype_Gamepad), S_OK);
        CHECK(xusb_factory.refs == 1);
        CHECK_HR(IGameControllerFactoryManagerStatics_RegisterCustomFactoryForGipInterface(fm_statics, &gip_factory.iface, gip_iid), S_OK);
        CHECK(gip_factory.refs == 1);
        CHECK_HR(IGameControllerFactoryManagerStatics_RegisterCustomFactoryForHardwareId(fm_statics, &failing_factory.iface, 0x045E, 0x028E), S_OK);
        CHECK(failing_factory.refs == 1);
    }
}

/* ------------------------------------------------------------------ the gamepad */

static IGamepad *gamepad;
static IRawGameController *pad_raw;

static void test_gamepad(void)
{
    CHECK(wait_calls(&pad_added.calls, 1, 10000) && wait_calls(&raw_added.calls, 1, 3000));
    if (!pad_added.last || !raw_added.last) return;
    CHECK_HR(IInspectable_QueryInterface(pad_added.last, &IID_IGamepad, (void **)&gamepad), S_OK);
    CHECK_HR(IInspectable_QueryInterface(raw_added.last, &IID_IRawGameController, (void **)&pad_raw), S_OK);
    if (!gamepad || !pad_raw) return;
    /* the list now has it, the same object */
    IVectorView_Gamepad *v = NULL;
    IGamepad *g = NULL;
    UINT32 n = 0, idx = 9;
    boolean found = 0;
    CHECK_HR(IGamepadStatics_get_Gamepads(pads, &v), S_OK);
    CHECK_HR(IVectorView_Gamepad_get_Size(v, &n), S_OK);
    CHECK(n == 1);
    CHECK_HR(IVectorView_Gamepad_GetAt(v, 0, &g), S_OK);
    CHECK(g == gamepad);
    if (g) IGamepad_Release(g);
    CHECK_HR(IVectorView_Gamepad_IndexOf(v, gamepad, &idx, &found), S_OK);
    CHECK(found && idx == 0);
    IIterable_Gamepad *it = NULL;
    IIterator_Gamepad *iter = NULL;
    boolean has = 0;
    CHECK_HR(IVectorView_Gamepad_QueryInterface(v, &IID_IIterable_Gamepad, (void **)&it), S_OK);
    if (it) {
        CHECK_HR(IIterable_Gamepad_First(it, &iter), S_OK);
        if (iter) {
            CHECK_HR(IIterator_Gamepad_get_HasCurrent(iter, &has), S_OK);
            CHECK(has);
            CHECK_HR(IIterator_Gamepad_get_Current(iter, &g), S_OK);
            CHECK(g == gamepad);
            if (g) IGamepad_Release(g);
            CHECK_HR(IIterator_Gamepad_MoveNext(iter, &has), S_OK);
            CHECK(!has);
            CHECK_HR(IIterator_Gamepad_get_Current(iter, &g), E_BOUNDS);
            IIterator_Gamepad_Release(iter);
        }
        IIterable_Gamepad_Release(it);
    }
    IVectorView_Gamepad_Release(v);
    /* interfaces and identity */
    CHECK(class_is((IInspectable *)gamepad, L"Windows.Gaming.Input.Gamepad"));
    CHECK(class_is((IInspectable *)pad_raw, L"Windows.Gaming.Input.RawGameController"));
    CHECK(has_iface(gamepad, &IID_IGamepad2) && has_iface(gamepad, &IID_IGameController) && has_iface(gamepad, &IID_IGameControllerBatteryInfo));
    CHECK(has_iface(gamepad, &IID_IAgileObject) && !has_iface(gamepad, &IID_IRawGameController));
    CHECK(has_iface(pad_raw, &IID_IRawGameController2) && !has_iface(pad_raw, &IID_IGamepad));
    IGameController *gc = NULL;
    IGamepad *from = (IGamepad *)1;
    IRawGameController *rfrom = NULL;
    CHECK_HR(IGamepad_QueryInterface(gamepad, &IID_IGameController, (void **)&gc), S_OK);
    if (gc) {
        boolean wireless = 1;
        IHeadset *hs = (IHeadset *)1;
        CHECK_HR(IGameController_get_IsWireless(gc, &wireless), S_OK);
        CHECK(!wireless);
        CHECK_HR(IGameController_get_Headset(gc, &hs), S_OK);
        CHECK(hs == NULL);
        CHECK_HR(IGameController_get_Headset(gc, NULL), E_POINTER);
        CHECK(!has_iface(gc, &IID_IHeadset));
        {
            Handler hh = { { &h_vtbl } };
            EventRegistrationToken th1 = { 0 }, th2 = { 0 };
            CHECK_HR(IGameController_add_HeadsetConnected(gc, NULL, &th1), E_INVALIDARG);
            CHECK_HR(IGameController_add_HeadsetConnected(gc, (void *)&hh.iface, NULL), E_INVALIDARG);
            CHECK_HR(IGameController_add_HeadsetConnected(gc, (void *)&hh.iface, &th1), S_OK);
            CHECK_HR(IGameController_add_HeadsetDisconnected(gc, (void *)&hh.iface, &th2), S_OK);
            CHECK(hh.refs == 2 && th1.value != th2.value);
            CHECK_HR(IGameController_remove_HeadsetConnected(gc, th1), S_OK);
            CHECK_HR(IGameController_remove_HeadsetDisconnected(gc, th2), S_OK);
            CHECK(hh.refs == 0);
        }
        CHECK_HR(IGameController_get_IsWireless(gc, NULL), E_POINTER);
        CHECK_HR(IGamepadStatics2_FromGameController(pads2, gc, &from), S_OK);
        CHECK(from == gamepad);
        if (from) IGamepad_Release(from);
        CHECK_HR(IRawGameControllerStatics_FromGameController(raws, gc, &rfrom), S_OK);
        CHECK(rfrom == pad_raw);   /* the same device's raw controller */
        if (rfrom) IRawGameController_Release(rfrom);
        IRacingWheel *w = (IRacingWheel *)1;
        CHECK_HR(IRacingWheelStatics2_FromGameController(wheels2, gc, &w), S_OK);
        CHECK(w == NULL);   /* a gamepad is no racing wheel */
        /* custom factory registered pre-plug: XUSB gamepad matched before GamepadAdded fired */
        if (fm_statics && fm_statics2) {
            CHECK(xusb_factory.create_calls == 1 && xusb_factory.added_calls == 1 && xusb_factory.removed_calls == 0);
            CHECK(xusb_factory.last_added == &xusb_ctrl.gc && xusb_factory.reentrant_ok == 3);
            CHECK(xusb_ctrl.resumed_calls == 1 && xusb_ctrl.resumed_ts > 0 && xusb_ctrl.suspended_calls == 0);
            CHECK(failing_factory.create_calls == 1 && failing_factory.added_calls == 0);
            CHECK(gip_factory.create_calls == 0 && gip_factory.added_calls == 0);
            if (xusb_factory.provider) {
                UINT16 pvid = 0, ppid = 0;
                boolean conn = 0;
                GameControllerVersionInfo fv = { 9, 9, 9, 9 }, hv = { 9, 9, 9, 9 };
                CHECK(class_is((IInspectable *)xusb_factory.provider, L"Windows.Gaming.Input.Custom.XusbGameControllerProvider"));
                CHECK(has_iface(xusb_factory.provider, &IID_IGameControllerProvider) && has_iface(xusb_factory.provider, &IID_IXusbGameControllerProvider));
                CHECK(!has_iface(xusb_factory.provider, &IID_IHidGameControllerProvider));
                ULONG ni = 0; IID *iids = NULL; TrustLevel tl = 7;
                CHECK_HR(IGameControllerProvider_GetIids(xusb_factory.provider, &ni, &iids), S_OK);
                CHECK(ni == 2 && iids && IsEqualGUID(&iids[0], &IID_IXusbGameControllerProvider) && IsEqualGUID(&iids[1], &IID_IGameControllerProvider));
                CoTaskMemFree(iids);
                CHECK_HR(IGameControllerProvider_GetTrustLevel(xusb_factory.provider, &tl), S_OK);
                CHECK(tl == BaseTrust);
                CHECK_HR(IGameControllerProvider_get_HardwareVendorId(xusb_factory.provider, &pvid), S_OK);
                CHECK_HR(IGameControllerProvider_get_HardwareProductId(xusb_factory.provider, &ppid), S_OK);
                CHECK_HR(IGameControllerProvider_get_IsConnected(xusb_factory.provider, &conn), S_OK);
                CHECK_HR(IGameControllerProvider_get_FirmwareVersionInfo(xusb_factory.provider, &fv), S_OK);
                CHECK_HR(IGameControllerProvider_get_HardwareVersionInfo(xusb_factory.provider, &hv), S_OK);
                CHECK(pvid == 0x045E && ppid == 0x028E && conn == 1);
                CHECK(fv.Major == 0 && fv.Minor == 0 && fv.Build == 0 && fv.Revision == 0);
                CHECK(hv.Major == 0 && hv.Minor == 0 && hv.Build == 0 && hv.Revision == 0);
                CHECK_HR(IGameControllerProvider_get_HardwareVendorId(xusb_factory.provider, NULL), E_POINTER);
                CHECK_HR(IGameControllerProvider_get_HardwareProductId(xusb_factory.provider, NULL), E_POINTER);
                CHECK_HR(IGameControllerProvider_get_IsConnected(xusb_factory.provider, NULL), E_POINTER);
                CHECK_HR(IGameControllerProvider_get_FirmwareVersionInfo(xusb_factory.provider, NULL), E_POINTER);
                CHECK_HR(IGameControllerProvider_get_HardwareVersionInfo(xusb_factory.provider, NULL), E_POINTER);
            }
            IGameController *fgc = NULL;
            /* guest AddRef() called by TryGetFactoryControllerFromGameController re-enters WGI without deadlocking */
            xusb_ctrl.reentrant_factory = &xusb_factory.iface;
            xusb_ctrl.reentrant_addref = 1;
            CHECK_HR(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, &xusb_factory.iface, gc, &fgc), S_OK);
            CHECK(fgc == &xusb_ctrl.gc && xusb_ctrl.addref_reentered_ok == 1);
            if (fgc) IGameController_Release(fgc);
            /* passing IRawGameController / IGamepad directly without QI to IGameController */
            fgc = NULL;
            CHECK_HR(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, &xusb_factory.iface, (IGameController *)pad_raw, &fgc), S_OK);
            CHECK(fgc == &xusb_ctrl.gc);
            if (fgc) IGameController_Release(fgc);
            /* non-matching and failed factories return S_OK with NULL */
            fgc = (IGameController *)1;
            CHECK_HR(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, &gip_factory.iface, gc, &fgc), S_OK);
            CHECK(fgc == NULL);
            fgc = (IGameController *)1;
            CHECK_HR(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, &failing_factory.iface, gc, &fgc), S_OK);
            CHECK(fgc == NULL);
            /* FromGameController starting from our custom IGameController */
            from = NULL;
            CHECK_HR(IGamepadStatics2_FromGameController(pads2, &xusb_ctrl.gc, &from), S_OK);
            CHECK(from == gamepad);
            if (from) IGamepad_Release(from);
            rfrom = NULL;
            CHECK_HR(IRawGameControllerStatics_FromGameController(raws, &xusb_ctrl.gc, &rfrom), S_OK);
            CHECK(rfrom == pad_raw);
            if (rfrom) IRawGameController_Release(rfrom);
            /* post-plug HardwareId registration with inner-only sink (tests synchronous attach + wrapper) */
            CHECK_HR(IGameControllerFactoryManagerStatics_RegisterCustomFactoryForHardwareId(fm_statics, &hwid_pad_factory.iface, 0x045E, 0x028E), S_OK);
            CHECK(hwid_pad_factory.create_calls == 1 && hwid_pad_factory.added_calls == 1 && hwid_pad_factory.last_added != NULL);
            CHECK(hwid_pad_inner.resumed_calls == 1 && hwid_pad_inner.resumed_ts > 0 && hwid_pad_inner.suspended_calls == 0);
            if (hwid_pad_factory.provider) {
                IHidGameControllerProvider *hp = NULL;
                UINT16 up = 0, uid = 0;
                BYTE rbuf[4] = { 0 };
                CHECK(class_is((IInspectable *)hwid_pad_factory.provider, L"Windows.Gaming.Input.Custom.HidGameControllerProvider"));
                CHECK(!has_iface(hwid_pad_factory.provider, &IID_IXusbGameControllerProvider));
                CHECK_HR(IGameControllerProvider_QueryInterface(hwid_pad_factory.provider, &IID_IHidGameControllerProvider, (void **)&hp), S_OK);
                if (hp) {
                    CHECK_HR(IHidGameControllerProvider_get_UsagePage(hp, &up), S_OK);
                    CHECK_HR(IHidGameControllerProvider_get_UsageId(hp, &uid), S_OK);
                    CHECK(up == 0x0001 && uid == 0x0005);
                    CHECK_HR(IHidGameControllerProvider_get_UsagePage(hp, NULL), E_POINTER);
                    CHECK_HR(IHidGameControllerProvider_get_UsageId(hp, NULL), E_POINTER);
                    CHECK_HR(IHidGameControllerProvider_GetFeatureReport(hp, 0, 4, NULL), E_POINTER);
                    CHECK_HR(IHidGameControllerProvider_SendFeatureReport(hp, 0, 4, NULL), E_POINTER);
                    CHECK_HR(IHidGameControllerProvider_SendOutputReport(hp, 0, 4, NULL), E_POINTER);
                    CHECK_HR(IHidGameControllerProvider_GetFeatureReport(hp, 0, 4, rbuf), E_NOTIMPL);
                    IHidGameControllerProvider_Release(hp);
                }
            }
            if (hwid_pad_factory.last_added) {
                boolean ww = 1; IHeadset *whs = (IHeadset *)1;
                ULONG wni = 0; IID *wiids = NULL;
                CHECK(class_is((IInspectable *)hwid_pad_factory.last_added, L"Test.InnerSink"));
                CHECK(has_iface(hwid_pad_factory.last_added, &IID_IGameControllerBatteryInfo) && has_iface(hwid_pad_factory.last_added, &IID_IGameControllerInputSink));
                CHECK_HR(IGameController_GetIids(hwid_pad_factory.last_added, &wni, &wiids), S_OK);
                CHECK(wni == 3 && wiids && IsEqualGUID(&wiids[0], &IID_IGameController)
                      && IsEqualGUID(&wiids[1], &IID_IGameControllerBatteryInfo)
                      && IsEqualGUID(&wiids[2], &IID_IGameControllerInputSink));
                CoTaskMemFree(wiids);
                CHECK_HR(IGameController_GetIids(hwid_pad_factory.last_added, NULL, &wiids), E_POINTER);
                hwid_pad_inner.outer_for_teardown = hwid_pad_factory.last_added;
                CHECK_HR(IGameController_get_IsWireless(hwid_pad_factory.last_added, &ww), S_OK);
                CHECK(!ww);
                CHECK_HR(IGameController_get_Headset(hwid_pad_factory.last_added, &whs), S_OK);
                CHECK(whs == NULL);
                /* cross-factory lookup: wrapped controller <-> xusb custom controller & builtin gamepad */
                fgc = NULL;
                CHECK_HR(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, &hwid_pad_factory.iface, gc, &fgc), S_OK);
                CHECK(fgc == hwid_pad_factory.last_added);
                if (fgc) IGameController_Release(fgc);
                fgc = NULL;
                CHECK_HR(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, &xusb_factory.iface, hwid_pad_factory.last_added, &fgc), S_OK);
                CHECK(fgc == &xusb_ctrl.gc);
                if (fgc) IGameController_Release(fgc);
                from = NULL;
                CHECK_HR(IGamepadStatics2_FromGameController(pads2, hwid_pad_factory.last_added, &from), S_OK);
                CHECK(from == gamepad);
                if (from) IGamepad_Release(from);
            }
        }
        IGameController_Release(gc);
    }
    CHECK_HR(IGamepadStatics2_FromGameController(pads2, NULL, &from), E_INVALIDARG);
    /* battery: the pad's power supply (tests/fake_gi.py), not the system's battery */
    IGameControllerBatteryInfo *bi = NULL;
    __x_ABI_CWindows_CDevices_CPower_CIBatteryReport *br = NULL;
    CHECK_HR(IGamepad_QueryInterface(gamepad, &IID_IGameControllerBatteryInfo, (void **)&bi), S_OK);
    if (bi) {
        CHECK_HR(IGameControllerBatteryInfo_TryGetBatteryReport(bi, NULL), E_POINTER);
        CHECK_HR(IGameControllerBatteryInfo_TryGetBatteryReport(bi, &br), S_OK);
        CHECK(br != NULL);
        if (br) {
            __x_ABI_CWindows_CSystem_CPower_CBatteryStatus st = 0;
            __FIReference_1_INT32 *ref = NULL;
            INT32 v = 0;
            CHECK(class_is((IInspectable *)br, L"Windows.Devices.Power.BatteryReport"));
            CHECK_HR(__x_ABI_CWindows_CDevices_CPower_CIBatteryReport_get_Status(br, &st), S_OK);
            CHECK(st == BatteryStatus_Discharging);
            CHECK_HR(__x_ABI_CWindows_CDevices_CPower_CIBatteryReport_get_RemainingCapacityInMilliwattHours(br, &ref), S_OK);
            CHECK(ref && __FIReference_1_INT32_get_Value(ref, &v) == S_OK && v == 73);
            if (ref) __FIReference_1_INT32_Release(ref);
            ref = NULL;
            CHECK_HR(__x_ABI_CWindows_CDevices_CPower_CIBatteryReport_get_FullChargeCapacityInMilliwattHours(br, &ref), S_OK);
            CHECK(ref && __FIReference_1_INT32_get_Value(ref, &v) == S_OK && v == 100);   /* a percentage: relative values */
            if (ref) __FIReference_1_INT32_Release(ref);
            ref = (void *)1;
            CHECK_HR(__x_ABI_CWindows_CDevices_CPower_CIBatteryReport_get_ChargeRateInMilliwatts(br, &ref), S_OK);
            CHECK(ref == NULL);   /* not reported by the driver */
            CHECK_HR(__x_ABI_CWindows_CDevices_CPower_CIBatteryReport_get_Status(br, NULL), E_POINTER);
            __x_ABI_CWindows_CDevices_CPower_CIBatteryReport_Release(br);
        }
        IGameControllerBatteryInfo_Release(bi);
    }
    /* the same battery through XInput: a rechargeable at 73% is BATTERY_TYPE_NIMH, full (bug: always
     * wired and full). The reading comes from a battery thread: the call returns the last one and
     * asks for a new one when it is a second old, so a changed charge (20%: low) shows on a later
     * call, never on the one that asked (bug: that call read sysfs itself, on the game's thread,
     * where a controller's battery property can block on a device round trip) */
    {
        XINPUT_BATTERY_INFORMATION xb = { 0xcc, 0xcc };
        DWORD t0 = GetTickCount();
        while ((XInputGetBatteryInformation(0, BATTERY_DEVTYPE_GAMEPAD, &xb) != 0 || xb.BatteryType != BATTERY_TYPE_NIMH) && GetTickCount() - t0 < 3000) Sleep(10);
        CHECK(xb.BatteryType == BATTERY_TYPE_NIMH && xb.BatteryLevel == BATTERY_LEVEL_FULL);
        char cap[MAX_PATH], stp[MAX_PATH]; const char *root = getenv("TITANIA_SYSFS");
        snprintf(cap, sizeof cap, "Z:%s/sys/class/power_supply/pad-battery/capacity", root ? root : "/nonexistent");
        snprintf(stp, sizeof stp, "Z:%s/sys/class/power_supply/pad-battery/status", root ? root : "/nonexistent");
        for (char *c = cap; *c; c++) if (*c == '/') *c = '\\';
        for (char *c = stp; *c; c++) if (*c == '/') *c = '\\';
        FILE *f = fopen(cap, "w");
        CHECK(f != NULL);
        if (!f) printf("  cannot write %s (errno %d)\n", cap, errno);
        if (f) {
            fputs("20\n", f); fclose(f);
            CHECK(XInputGetBatteryInformation(0, BATTERY_DEVTYPE_GAMEPAD, &xb) == 0 && xb.BatteryLevel == BATTERY_LEVEL_FULL);   /* kept for a second */
            /* WGI TryGetBatteryReport uses the same async battery cache (Perf #4): must return cached 73,
             * never perform a synchronous sysfs read returning 20 on the game thread */
            {
                IGameControllerBatteryInfo *bi2 = NULL;
                __x_ABI_CWindows_CDevices_CPower_CIBatteryReport *br2 = NULL;
                __FIReference_1_INT32 *ref2 = NULL; INT32 v2 = -1;
                if (IGamepad_QueryInterface(gamepad, &IID_IGameControllerBatteryInfo, (void **)&bi2) == S_OK && bi2) {
                    CHECK_HR(IGameControllerBatteryInfo_TryGetBatteryReport(bi2, &br2), S_OK);
                    if (br2) {
                        CHECK_HR(__x_ABI_CWindows_CDevices_CPower_CIBatteryReport_get_RemainingCapacityInMilliwattHours(br2, &ref2), S_OK);
                        CHECK(ref2 && __FIReference_1_INT32_get_Value(ref2, &v2) == S_OK && v2 == 73);
                        if (ref2) __FIReference_1_INT32_Release(ref2);
                        __x_ABI_CWindows_CDevices_CPower_CIBatteryReport_Release(br2);
                    }
                    IGameControllerBatteryInfo_Release(bi2);
                }
            }
            Sleep(1100);
            CHECK(XInputGetBatteryInformation(0, BATTERY_DEVTYPE_GAMEPAD, &xb) == 0 && xb.BatteryLevel == BATTERY_LEVEL_FULL);   /* asks, gets the old one */
            t0 = GetTickCount();
            while (XInputGetBatteryInformation(0, BATTERY_DEVTYPE_GAMEPAD, &xb) == 0 && xb.BatteryLevel != BATTERY_LEVEL_LOW && GetTickCount() - t0 < 3000) Sleep(10);
            CHECK(xb.BatteryType == BATTERY_TYPE_NIMH && xb.BatteryLevel == BATTERY_LEVEL_LOW);
            /* once battery_thread refreshed asynchronously, WGI TryGetBatteryReport sees the updated 20 */
            {
                IGameControllerBatteryInfo *bi2 = NULL;
                __x_ABI_CWindows_CDevices_CPower_CIBatteryReport *br2 = NULL;
                __FIReference_1_INT32 *ref2 = NULL; INT32 v2 = -1;
                if (IGamepad_QueryInterface(gamepad, &IID_IGameControllerBatteryInfo, (void **)&bi2) == S_OK && bi2) {
                    CHECK_HR(IGameControllerBatteryInfo_TryGetBatteryReport(bi2, &br2), S_OK);
                    if (br2) {
                        CHECK_HR(__x_ABI_CWindows_CDevices_CPower_CIBatteryReport_get_RemainingCapacityInMilliwattHours(br2, &ref2), S_OK);
                        CHECK(ref2 && __FIReference_1_INT32_get_Value(ref2, &v2) == S_OK && v2 == 20);
                        if (ref2) __FIReference_1_INT32_Release(ref2);
                        __x_ABI_CWindows_CDevices_CPower_CIBatteryReport_Release(br2);
                    }
                    IGameControllerBatteryInfo_Release(bi2);
                }
            }
            /* charging on its USB cable (the fake pad's bus): wired and full, as XInput on Windows
             * reports a cabled pad (bug: NiMH with its charge) */
            if ((f = fopen(stp, "wb"))) { fputs("Charging\n", f); fclose(f); }
            Sleep(1100);
            t0 = GetTickCount();
            while (XInputGetBatteryInformation(0, BATTERY_DEVTYPE_GAMEPAD, &xb) == 0 && xb.BatteryType != BATTERY_TYPE_WIRED && GetTickCount() - t0 < 3000) Sleep(10);
            CHECK(xb.BatteryType == BATTERY_TYPE_WIRED && xb.BatteryLevel == BATTERY_LEVEL_FULL);
            if (xb.BatteryType != BATTERY_TYPE_WIRED) printf("  charging on USB: type %u level %u\n", xb.BatteryType, xb.BatteryLevel);
            if ((f = fopen(stp, "wb"))) { fputs("Discharging\n", f); fclose(f); }
            if ((f = fopen(cap, "w"))) { fputs("73\n", f); fclose(f); }
        }
    }
    /* the reading: A and Menu, left stick right/up, left trigger, d-pad left */
    GamepadReading r;
    DWORD t0 = GetTickCount();
    memset(&r, 0, sizeof r);
    while (GetTickCount() - t0 < 5000 && !(r.Buttons & GamepadButtons_A)) { IGamepad_GetCurrentReading(gamepad, &r); Sleep(10); }
    {   /* the reading's time stamp: microseconds on QueryPerformanceCounter's clock, also after the host was
         * suspended (the runner simulates an hour of it; bug: CLOCK_MONOTONIC, behind by the suspended time) */
        LARGE_INTEGER qa, qb; GamepadReading r2;
        QueryPerformanceCounter(&qa); IGamepad_GetCurrentReading(gamepad, &r2); QueryPerformanceCounter(&qb);
        CHECK(r2.Timestamp >= (UINT64)qa.QuadPart / 10 && r2.Timestamp <= (UINT64)qb.QuadPart / 10);
        CHECK(r2.Timestamp >= r.Timestamp);
    }
    CHECK_HR(IGamepad_GetCurrentReading(gamepad, NULL), E_POINTER);
    printf("gamepad: buttons %#x lx %.3f ly %.3f lt %.3f\n", r.Buttons, r.LeftThumbstickX, r.LeftThumbstickY, r.LeftTrigger);
    CHECK(r.Buttons == (GamepadButtons_A | GamepadButtons_Menu | GamepadButtons_DPadLeft));
    CHECK(r.LeftThumbstickX == 1.0 && r.LeftThumbstickY == 1.0 && r.LeftTrigger == 1.0 && r.RightTrigger == 0.0);
    CHECK(fabs(r.RightThumbstickX) < 1e-4 && r.Timestamp != 0);
    /* labels (an Xbox pad) */
    IGamepad2 *g2 = NULL;
    GameControllerButtonLabel lab = 99;
    CHECK_HR(IGamepad_QueryInterface(gamepad, &IID_IGamepad2, (void **)&g2), S_OK);
    if (g2) {
        CHECK_HR(IGamepad2_GetButtonLabel(g2, GamepadButtons_A, &lab), S_OK);
        CHECK(lab == GameControllerButtonLabel_XboxA);
        CHECK_HR(IGamepad2_GetButtonLabel(g2, GamepadButtons_Menu, &lab), S_OK);
        CHECK(lab == GameControllerButtonLabel_XboxMenu);
        CHECK_HR(IGamepad2_GetButtonLabel(g2, GamepadButtons_A | GamepadButtons_B, &lab), E_INVALIDARG);
        CHECK_HR(IGamepad2_GetButtonLabel(g2, GamepadButtons_None, &lab), E_INVALIDARG);
        IGamepad2_Release(g2);
    }
    /* raw view of the pad: the DirectInput numbering */
    INT32 na = 0, nb = 0, ns = 0;
    UINT16 vid = 0, pid = 0;
    IRawGameController_get_AxisCount(pad_raw, &na);
    IRawGameController_get_ButtonCount(pad_raw, &nb);
    IRawGameController_get_SwitchCount(pad_raw, &ns);
    IRawGameController_get_HardwareVendorId(pad_raw, &vid);
    IRawGameController_get_HardwareProductId(pad_raw, &pid);
    CHECK(na == 5 && nb == 10 && ns == 1 && vid == 0x045E && pid == 0x028E);
    boolean btn[10]; GameControllerSwitchPosition sw[1]; DOUBLE ax[5]; UINT64 ts = 0;
    CHECK_HR(IRawGameController_GetCurrentReading(pad_raw, 10, btn, 1, sw, 5, ax, &ts), S_OK);
    CHECK(btn[0] && !btn[1] && btn[7] && sw[0] == GameControllerSwitchPosition_Left && ax[0] == 1.0 && ax[1] == 0.0 && ax[2] == 1.0 && ts);
    CHECK_HR(IRawGameController_GetCurrentReading(pad_raw, 9, btn, 1, sw, 5, ax, &ts), E_INVALIDARG);   /* arrays too small */
    CHECK_HR(IRawGameController_GetCurrentReading(pad_raw, 10, btn, 1, sw, 5, ax, NULL), E_POINTER);
    GameControllerSwitchKind kind = 7;
    CHECK_HR(IRawGameController_GetSwitchKind(pad_raw, 0, &kind), S_OK);
    CHECK(kind == GameControllerSwitchKind_EightWay);
    CHECK_HR(IRawGameController_GetSwitchKind(pad_raw, 1, &kind), E_INVALIDARG);
    CHECK_HR(IRawGameController_GetButtonLabel(pad_raw, 0, &lab), S_OK);
    CHECK_HR(IRawGameController_GetButtonLabel(pad_raw, 10, &lab), E_INVALIDARG);
    IVectorView_ForceFeedbackMotor *motors = NULL;
    CHECK_HR(IRawGameController_get_ForceFeedbackMotors(pad_raw, &motors), S_OK);
    if (motors) { CHECK_HR(IVectorView_ForceFeedbackMotor_get_Size(motors, &n), S_OK); CHECK(n == 0); IVectorView_ForceFeedbackMotor_Release(motors); }
    IRawGameController2 *r2 = NULL;
    HSTRING str = NULL;
    CHECK_HR(IRawGameController_QueryInterface(pad_raw, &IID_IRawGameController2, (void **)&r2), S_OK);
    if (r2) {
        CHECK_HR(IRawGameController2_get_DisplayName(r2, &str), S_OK);
        CHECK(!wcscmp(WindowsGetStringRawBuffer(str, NULL), L"Microsoft X-Box 360 pad"));
        WindowsDeleteString(str);
        CHECK_HR(IRawGameController2_get_NonRoamableId(r2, &str), S_OK);
        CHECK(!wcsncmp(WindowsGetStringRawBuffer(str, NULL), L"{wgi/nrid/", 10));
        WindowsDeleteString(str);
        CHECK_HR(IRawGameController2_get_DisplayName(r2, NULL), E_POINTER);
        IRawGameController2_Release(r2);
    }
    /* vibration: the rumble motors (the runner checks the request arrived); trigger values read back */
    GamepadVibration vib = { 0.5, 0.25, 0.75, 1.5 }, got;
    CHECK_HR(IGamepad_put_Vibration(gamepad, vib), S_OK);
    CHECK_HR(IGamepad_get_Vibration(gamepad, &got), S_OK);
    CHECK(got.LeftMotor == 0.5 && got.RightMotor == 0.25 && got.LeftTrigger == 0.75 && got.RightTrigger == 1.0);   /* clamped */
    CHECK_HR(IGamepad_get_Vibration(gamepad, NULL), E_POINTER);
    /* winmm: the pad is joystick 1 */
    JOYINFOEX ji = { sizeof ji, JOY_RETURNALL | JOY_RETURNPOVCTS };
    CHECK(joyGetPosEx(0, &ji) == JOYERR_NOERROR);
    CHECK(ji.dwXpos == 65535 && ji.dwYpos == 0 && ji.dwZpos == 65535 && ji.dwButtons == 0x81 && ji.dwButtonNumber == 2 && ji.dwPOV == 27000);
}

/* ------------------------------------------------------------------ flight stick, wheel, winmm */

static LONG msgs_move, msgs_down;
static DWORD down_wparam, move_lparam;
static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == MM_JOY2MOVE) { msgs_move++; move_lparam = (DWORD)l; }
    if (m == MM_JOY2BUTTONDOWN) { msgs_down++; down_wparam = (DWORD)w; }
    return DefWindowProcW(h, m, w, l);
}

/* ------------------------------------------------------------------ force feedback (the wheel's motor) */

typedef struct { IAsyncOperationCompletedHandler_ForceFeedbackLoadEffectResult iface; LONG refs, calls; AsyncStatus status; } LoadHandler;
static HRESULT WINAPI lh_qi(IAsyncOperationCompletedHandler_ForceFeedbackLoadEffectResult *This, REFIID iid, void **out) { *out = This; (void)iid; return S_OK; }
static ULONG WINAPI lh_addref(IAsyncOperationCompletedHandler_ForceFeedbackLoadEffectResult *This) { return InterlockedIncrement(&((LoadHandler *)This)->refs); }
static ULONG WINAPI lh_release(IAsyncOperationCompletedHandler_ForceFeedbackLoadEffectResult *This) { return InterlockedDecrement(&((LoadHandler *)This)->refs); }
static HRESULT WINAPI lh_invoke(IAsyncOperationCompletedHandler_ForceFeedbackLoadEffectResult *This, IAsyncOperation_ForceFeedbackLoadEffectResult *op, AsyncStatus st)
{
    LoadHandler *h = (LoadHandler *)This;
    h->calls++; h->status = st; (void)op;
    return S_OK;
}
static IAsyncOperationCompletedHandler_ForceFeedbackLoadEffectResultVtbl lh_vtbl = { lh_qi, lh_addref, lh_release, lh_invoke };

/* loads an effect and returns the load result (-1: the operation failed) */
static int load(IForceFeedbackMotor *m, void *fx)
{
    IAsyncOperation_ForceFeedbackLoadEffectResult *op = NULL;
    ForceFeedbackLoadEffectResult r = -1;
    if (IForceFeedbackMotor_LoadEffectAsync(m, (IForceFeedbackEffect *)fx, &op) != S_OK || !op) return -1;
    if (IAsyncOperation_ForceFeedbackLoadEffectResult_GetResults(op, &r) != S_OK) r = -1;
    IAsyncOperation_ForceFeedbackLoadEffectResult_Release(op);
    return (int)r;
}
/* the result of a completed IAsyncOperation<boolean> (-1: no operation), which it releases; op is read after hr's call */
static int bool_op(HRESULT hr, IAsyncOperation_boolean **op)
{
    boolean b = 7;
    if (hr != S_OK || !*op) return -1;
    if (IAsyncOperation_boolean_GetResults(*op, &b) != S_OK) b = 9;
    IAsyncOperation_boolean_Release(*op);
    *op = NULL;
    return b;
}
static void *activate(const WCHAR *cls)
{
    HSTRING s = NULL;
    IInspectable *o = NULL;
    WindowsCreateString(cls, (UINT32)wcslen(cls), &s);
    if (RoActivateInstance(s, &o) != S_OK) o = NULL;
    WindowsDeleteString(s);
    return o;
}
static int state(void *fx) { ForceFeedbackEffectState st = 9; IForceFeedbackEffect_get_State((IForceFeedbackEffect *)fx, &st); return st; }

/* what a synthetic device's driver received (tests/fake_gi.py's eventN.ff) */
static void read_fflog(const char *name, char *log, size_t size)
{
    char path[MAX_PATH];
    const char *dir = getenv("TITANIA_INPUT_DIR");
    snprintf(path, sizeof path, "Z:%s/%s", dir ? dir : "", name);
    FILE *f = fopen(path, "r");
    log[0] = 0;
    if (f) { log[fread(log, 1, size - 1, f)] = 0; fclose(f); }
}

/* the flight stick has force feedback without FF_GAIN: pause stops the playing effects, resume starts them again */
static void test_stick_ff(IFlightStick *fs)
{
    IGameController *gc = NULL;
    IRawGameController *raw = NULL;
    IVectorView_ForceFeedbackMotor *motors = NULL;
    IForceFeedbackMotor *m = NULL;
    UINT32 n = 0;
    CHECK_HR(IFlightStick_QueryInterface(fs, &IID_IGameController, (void **)&gc), S_OK);
    if (gc) { CHECK_HR(IRawGameControllerStatics_FromGameController(raws, gc, &raw), S_OK); IGameController_Release(gc); }
    if (raw) { CHECK_HR(IRawGameController_get_ForceFeedbackMotors(raw, &motors), S_OK); IRawGameController_Release(raw); }
    if (motors) {
        CHECK_HR(IVectorView_ForceFeedbackMotor_get_Size(motors, &n), S_OK);
        if (n == 1) IVectorView_ForceFeedbackMotor_GetAt(motors, 0, &m);
        IVectorView_ForceFeedbackMotor_Release(motors);
    }
    CHECK(m != NULL);
    if (!m) return;
    IForceFeedbackEffect *cf = activate(L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect");
    IConstantForceEffect *c = NULL;
    IAsyncOperation_boolean *bop = NULL;
    boolean b = 9;
    Vector3 right = { 1, 0, 0 };
    TimeSpan ten_s = { 100000000 };
    if (cf && IForceFeedbackEffect_QueryInterface(cf, &IID_IConstantForceEffect, (void **)&c) == S_OK) {
        CHECK_HR(IConstantForceEffect_SetParameters(c, right, ten_s), S_OK);
        IConstantForceEffect_Release(c);
        CHECK(load(m, cf) == ForceFeedbackLoadEffectResult_Succeeded);
        CHECK_HR(IForceFeedbackEffect_Start(cf), S_OK);
        CHECK_HR(IForceFeedbackMotor_PauseAllEffects(m), S_OK);
        CHECK_HR(IForceFeedbackMotor_get_AreEffectsPaused(m, &b), S_OK);
        CHECK(b == 1 && state(cf) == ForceFeedbackEffectState_Paused);
        CHECK_HR(IForceFeedbackMotor_ResumeAllEffects(m), S_OK);
        CHECK(state(cf) == ForceFeedbackEffectState_Running);
        CHECK(bool_op(IForceFeedbackMotor_TryDisableAsync(m, &bop), &bop) == 0);   /* no device gain to disable with */
        CHECK_HR(IForceFeedbackMotor_get_IsEnabled(m, &b), S_OK);
        CHECK(b == 1);
        CHECK(bool_op(IForceFeedbackMotor_TryResetAsync(m, &bop), &bop) == 1);
        char log[4096];
        read_fflog("event11.ff", log, sizeof log);
        CHECK(strstr(log, "play 0 1\nplay 0 0\nplay 0 1\n") != NULL);
        CHECK(strstr(log, "gain") == NULL);
    }
    if (cf) IForceFeedbackEffect_Release(cf);
    IForceFeedbackMotor_Release(m);
}

static void test_wheel_ff(IRacingWheel *rw)
{
    IForceFeedbackMotor *m = NULL, *m2 = NULL;
    CHECK_HR(IRacingWheel_get_WheelMotor(rw, &m), S_OK);
    CHECK(m != NULL);
    if (!m) return;
    CHECK_HR(IRacingWheel_get_WheelMotor(rw, &m2), S_OK);
    CHECK(m2 == m);   /* one motor per device */
    if (m2) IForceFeedbackMotor_Release(m2);
    CHECK(class_is((IInspectable *)m, L"Windows.Gaming.Input.ForceFeedback.ForceFeedbackMotor"));
    ForceFeedbackEffectAxes axes = 0;
    boolean b = 9;
    DOUBLE g = 0;
    CHECK_HR(IForceFeedbackMotor_get_SupportedAxes(m, &axes), S_OK);
    CHECK(axes == ForceFeedbackEffectAxes_X);
    CHECK_HR(IForceFeedbackMotor_get_IsEnabled(m, &b), S_OK);
    CHECK(b == 1);
    CHECK_HR(IForceFeedbackMotor_get_AreEffectsPaused(m, &b), S_OK);
    CHECK(b == 0);
    CHECK_HR(IForceFeedbackMotor_get_MasterGain(m, &g), S_OK);
    CHECK(g == 1.0);
    CHECK_HR(IForceFeedbackMotor_get_MasterGain(m, NULL), E_POINTER);

    /* the effect classes: constant and ramp activate, periodic and condition need a kind */
    IForceFeedbackEffect *cf = activate(L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect");
    IForceFeedbackEffect *rf = activate(L"Windows.Gaming.Input.ForceFeedback.RampForceEffect");
    CHECK(cf && rf);
    CHECK(activate(L"Windows.Gaming.Input.ForceFeedback.PeriodicForceEffect") == NULL);
    IPeriodicForceEffectFactory *pff = NULL;
    IConditionForceEffectFactory *cff = NULL;
    IPeriodicForceEffect *pf = NULL;
    IConditionForceEffect *cond = NULL;
    CHECK_HR(factory(L"Windows.Gaming.Input.ForceFeedback.PeriodicForceEffect", &IID_IPeriodicForceEffectFactory, (void **)&pff), S_OK);
    CHECK_HR(factory(L"Windows.Gaming.Input.ForceFeedback.ConditionForceEffect", &IID_IConditionForceEffectFactory, (void **)&cff), S_OK);
    if (!cf || !rf || !pff || !cff) { IForceFeedbackMotor_Release(m); return; }
    IForceFeedbackEffect *bad = (void *)1;
    IForceFeedbackEffect *pfx = NULL, *cfx = NULL;
    CHECK_HR(IPeriodicForceEffectFactory_CreateInstance(pff, 5, &bad), E_INVALIDARG);
    CHECK(bad == NULL);
    CHECK_HR(IConditionForceEffectFactory_CreateInstance(cff, 4, &bad), E_INVALIDARG);
    CHECK_HR(IPeriodicForceEffectFactory_CreateInstance(pff, PeriodicForceEffectKind_SineWave, &pfx), S_OK);
    CHECK_HR(IConditionForceEffectFactory_CreateInstance(cff, ConditionForceEffectKind_Spring, &cfx), S_OK);
    if (pfx) { IForceFeedbackEffect_QueryInterface(pfx, &IID_IPeriodicForceEffect, (void **)&pf); IForceFeedbackEffect_Release(pfx); }
    if (cfx) { IForceFeedbackEffect_QueryInterface(cfx, &IID_IConditionForceEffect, (void **)&cond); IForceFeedbackEffect_Release(cfx); }
    CHECK(class_is((IInspectable *)cf, L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect"));
    CHECK(pf && cond && has_iface(pf, &IID_IForceFeedbackEffect) && !has_iface(pf, &IID_IConstantForceEffect));
    if (!pf || !cond) { IForceFeedbackMotor_Release(m); return; }
    PeriodicForceEffectKind pk = 9;
    CHECK_HR(IPeriodicForceEffect_get_Kind(pf, &pk), S_OK);
    CHECK(pk == PeriodicForceEffectKind_SineWave);

    /* constant: 0.5 to the right for 1 s, loaded (handler, results, IAsyncInfo) */
    IConstantForceEffect *c = NULL;
    CHECK_HR(IForceFeedbackEffect_QueryInterface(cf, &IID_IConstantForceEffect, (void **)&c), S_OK);
    Vector3 right = { 0.5f, 0, 0 }, left = { -1, 0, 0 }, full = { 1, 0, 0 };
    TimeSpan one_s = { 10000000 }, two_s = { 20000000 };
    if (c) { CHECK_HR(IConstantForceEffect_SetParameters(c, right, one_s), S_OK); IConstantForceEffect_Release(c); }
    CHECK_HR(IForceFeedbackEffect_Start(cf), E_UNEXPECTED);   /* not loaded */
    CHECK(state(cf) == ForceFeedbackEffectState_Stopped);
    IAsyncOperation_ForceFeedbackLoadEffectResult *op = NULL;
    CHECK_HR(IForceFeedbackMotor_LoadEffectAsync(m, NULL, &op), E_INVALIDARG);
    CHECK_HR(IForceFeedbackMotor_LoadEffectAsync(m, cf, NULL), E_POINTER);
    CHECK_HR(IForceFeedbackMotor_LoadEffectAsync(m, cf, &op), S_OK);
    if (op) {
        LoadHandler h = { { &lh_vtbl }, 0, 0, 0 };
        ForceFeedbackLoadEffectResult r = 9;
        IAsyncInfo *info = NULL;
        AsyncStatus st = 9;
        CHECK_HR(IAsyncOperation_ForceFeedbackLoadEffectResult_put_Completed(op, &h.iface), S_OK);
        CHECK(h.calls == 1 && h.status == Completed);   /* complete already: called at once */
        CHECK_HR(IAsyncOperation_ForceFeedbackLoadEffectResult_put_Completed(op, &h.iface), E_ILLEGAL_DELEGATE_ASSIGNMENT);
        CHECK_HR(IAsyncOperation_ForceFeedbackLoadEffectResult_GetResults(op, &r), S_OK);
        CHECK(r == ForceFeedbackLoadEffectResult_Succeeded);
        CHECK_HR(IAsyncOperation_ForceFeedbackLoadEffectResult_QueryInterface(op, &IID_IAsyncInfo, (void **)&info), S_OK);
        if (info) {
            CHECK_HR(IAsyncInfo_get_Status(info, &st), S_OK);
            CHECK(st == Completed);
            CHECK_HR(IAsyncInfo_Close(info), S_OK);
            CHECK_HR(IAsyncOperation_ForceFeedbackLoadEffectResult_GetResults(op, &r), E_ILLEGAL_METHOD_CALL);
            IAsyncInfo_Release(info);
        }
        IAsyncOperation_ForceFeedbackLoadEffectResult_Release(op);
        CHECK(h.refs == 0);
    }
    /* loaded already; a null Completed handler uses up the one assignment */
    CHECK_HR(IForceFeedbackMotor_LoadEffectAsync(m, cf, &op), S_OK);
    if (op) {
        LoadHandler h = { { &lh_vtbl }, 0, 0, 0 };
        IAsyncOperationCompletedHandler_ForceFeedbackLoadEffectResult *got = (void *)1;
        ForceFeedbackLoadEffectResult r = 9;
        CHECK_HR(IAsyncOperation_ForceFeedbackLoadEffectResult_put_Completed(op, NULL), S_OK);
        CHECK_HR(IAsyncOperation_ForceFeedbackLoadEffectResult_put_Completed(op, &h.iface), E_ILLEGAL_DELEGATE_ASSIGNMENT);
        CHECK(h.calls == 0 && h.refs == 0);
        CHECK_HR(IAsyncOperation_ForceFeedbackLoadEffectResult_get_Completed(op, &got), S_OK);
        CHECK(got == NULL);
        CHECK_HR(IAsyncOperation_ForceFeedbackLoadEffectResult_GetResults(op, &r), S_OK);
        CHECK(r == ForceFeedbackLoadEffectResult_Succeeded);
        IAsyncOperation_ForceFeedbackLoadEffectResult_Release(op);
    }
    CHECK_HR(IForceFeedbackEffect_Start(cf), S_OK);
    CHECK(state(cf) == ForceFeedbackEffectState_Running);
    CHECK_HR(IForceFeedbackEffect_Stop(cf), S_OK);
    CHECK(state(cf) == ForceFeedbackEffectState_Stopped);
    CHECK_HR(IForceFeedbackEffect_put_Gain(cf, 0.5), S_OK);   /* uploaded again */
    CHECK_HR(IForceFeedbackEffect_get_Gain(cf, &g), S_OK);
    CHECK(g == 0.5);
    CHECK_HR(IForceFeedbackMotor_put_MasterGain(m, 0.5), S_OK);   /* every loaded effect again */
    /* pause and resume: the device gain */
    CHECK_HR(IForceFeedbackEffect_Start(cf), S_OK);
    CHECK_HR(IForceFeedbackMotor_PauseAllEffects(m), S_OK);
    CHECK_HR(IForceFeedbackMotor_get_AreEffectsPaused(m, &b), S_OK);
    CHECK(b == 1 && state(cf) == ForceFeedbackEffectState_Paused);
    CHECK_HR(IForceFeedbackMotor_ResumeAllEffects(m), S_OK);
    CHECK(state(cf) == ForceFeedbackEffectState_Running);

    /* periodic: a 50 Hz sine to the left for 2 s; condition: a spring; ramp from right to left */
    CHECK_HR(IPeriodicForceEffect_SetParameters(pf, left, 50, 0.25f, 0, two_s), S_OK);
    CHECK(load(m, pf) == ForceFeedbackLoadEffectResult_Succeeded);
    CHECK_HR(IConditionForceEffect_SetParameters(cond, full, 3, 0.5f, 1, 1, 0, 0), S_OK);
    CHECK(load(m, cond) == ForceFeedbackLoadEffectResult_Succeeded);
    IRampForceEffect *ramp = NULL;
    CHECK_HR(IForceFeedbackEffect_QueryInterface(rf, &IID_IRampForceEffect, (void **)&ramp), S_OK);
    if (ramp) { CHECK_HR(IRampForceEffect_SetParameters(ramp, full, left, one_s), S_OK); IRampForceEffect_Release(ramp); }
    CHECK(load(m, rf) == ForceFeedbackLoadEffectResult_Succeeded);
    IAsyncOperation_boolean *bop = NULL;
    CHECK(bool_op(IForceFeedbackMotor_TryUnloadEffectAsync(m, rf, &bop), &bop) == 1);
    CHECK(bool_op(IForceFeedbackMotor_TryUnloadEffectAsync(m, rf, &bop), &bop) == 0);   /* not loaded any more */
    CHECK_HR(IForceFeedbackMotor_TryUnloadEffectAsync(m, NULL, &bop), E_INVALIDARG);
    CHECK(bool_op(IForceFeedbackMotor_TryDisableAsync(m, &bop), &bop) == 1);
    CHECK_HR(IForceFeedbackMotor_get_IsEnabled(m, &b), S_OK);
    CHECK(b == 0);
    CHECK(bool_op(IForceFeedbackMotor_TryEnableAsync(m, &bop), &bop) == 1);
    CHECK_HR(IForceFeedbackMotor_StopAllEffects(m), S_OK);
    CHECK(state(cf) == ForceFeedbackEffectState_Stopped);
    CHECK(bool_op(IForceFeedbackMotor_TryResetAsync(m, &bop), &bop) == 1);   /* unloads everything */
    CHECK_HR(IForceFeedbackEffect_Start(cf), E_UNEXPECTED);
    CHECK_HR(IForceFeedbackMotor_get_MasterGain(m, &g), S_OK);
    CHECK(g == 1.0);

    /* what the wheel's driver received */
    char log[8192];
    read_fflog("event12.ff", log, sizeof log);
    CHECK(strncmp(log, "gain 65535\n", 11) == 0);   /* the motor's creation: full device gain */
    static const char *const want[] = {
        "upload 0 type 82 dir 49152 len 1000 delay 0 level 16384\n", "play 0 1\n", "play 0 0\n",
        "upload 0 type 82 dir 49152 len 1000 delay 0 level 8192\n",   /* effect gain 0.5 */
        "upload 0 type 82 dir 49152 len 1000 delay 0 level 4096\n",   /* and master gain 0.5 */
        "gain 0\n", "gain 65535\n",
        "upload 1 type 81 dir 16384 len 2000 delay 0 wave 90 period 20 phase 16384 mag 16384 off 0\n",   /* phase: 1/4 cycle */
        "upload 2 type 83 dir 49152 len 0 delay 0 coeff 13028 4836 center 0\n",   /* atan(c)/(pi/2), times the 0.5 gain */
        "upload 3 type 87 dir 49152 len 1000 delay 0 start 16384 end -16384\n", "erase 3\n",
        "play 1 0\n", "play 2 0\n", "erase 0\n", "erase 1\n", "erase 2\n",
    };
    for (size_t i = 0; i < sizeof want / sizeof *want; i++)
        if (!strstr(log, want[i])) { printf("FAIL: event12.ff lacks \"%.*s\"\n", (int)strlen(want[i]) - 1, want[i]); fails++; }

    IForceFeedbackEffect_Release(cf); IForceFeedbackEffect_Release(rf);
    IPeriodicForceEffect_Release(pf); IConditionForceEffect_Release(cond);
    IForceFeedbackMotor_Release(m);
}

static void test_stick_wheel_winmm(void)
{
    UINT32 n = 0;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 10000 && raw_added.calls < 3) Sleep(10);
    CHECK(raw_added.calls == 3 && pad_added.calls == 1);   /* stick and wheel are no gamepads */
    IVectorView_FlightStick *fv = NULL;
    IVectorView_RacingWheel *wv = NULL;
    IVectorView_ArcadeStick *av = NULL;
    IFlightStick *fs = NULL;
    IRacingWheel *rw = NULL;
    CHECK_HR(IFlightStickStatics_get_FlightSticks(sticks, &fv), S_OK);
    CHECK_HR(IRacingWheelStatics_get_RacingWheels(wheels, &wv), S_OK);
    CHECK_HR(IArcadeStickStatics_get_ArcadeSticks(arcades, &av), S_OK);
    if (av) { IVectorView_ArcadeStick_get_Size(av, &n); CHECK(n == 0); IVectorView_ArcadeStick_Release(av); }
    if (fv) { IVectorView_FlightStick_get_Size(fv, &n); CHECK(n == 1); IVectorView_FlightStick_GetAt(fv, 0, &fs); IVectorView_FlightStick_Release(fv); }
    if (wv) { IVectorView_RacingWheel_get_Size(wv, &n); CHECK(n == 1); IVectorView_RacingWheel_GetAt(wv, 0, &rw); IVectorView_RacingWheel_Release(wv); }
    if (fs) {
        FlightStickReading r = { 0 };
        GameControllerSwitchKind k = 0;
        CHECK(class_is((IInspectable *)fs, L"Windows.Gaming.Input.FlightStick"));
        CHECK_HR(IFlightStick_get_HatSwitchKind(fs, &k), S_OK);
        CHECK(k == GameControllerSwitchKind_EightWay);
        t0 = GetTickCount();
        while (GetTickCount() - t0 < 3000 && !(r.Buttons & FlightStickButtons_FirePrimary)) { IFlightStick_GetCurrentReading(fs, &r); Sleep(10); }
        printf("flight stick: buttons %#x hat %d roll %.3f pitch %.3f yaw %.3f throttle %.3f\n", r.Buttons, r.HatSwitch, r.Roll, r.Pitch, r.Yaw, r.Throttle);
        CHECK(r.Buttons == FlightStickButtons_FirePrimary && r.HatSwitch == GameControllerSwitchPosition_UpRight);
        CHECK(r.Roll == 1.0 && fabs(r.Pitch) < 1e-3 && r.Yaw == 1.0 && r.Throttle == 1.0);
        CHECK_HR(IFlightStick_GetCurrentReading(fs, NULL), E_POINTER);
        test_stick_ff(fs);
        if (fm_statics && fm_statics2) {
            /* stick and wheel are not XUSB, so xusb_factory stays at 1 */
            CHECK(xusb_factory.create_calls == 1);
            CHECK_HR(IGameControllerFactoryManagerStatics_RegisterCustomFactoryForHardwareId(fm_statics, &stick_factory.iface, 0x046D, 0xC215), S_OK);
            CHECK(stick_factory.create_calls == 1 && stick_factory.added_calls == 1 && stick_factory.last_added == &stick_ctrl.gc);
            if (stick_factory.provider) {
                IHidGameControllerProvider *hp = NULL;
                UINT16 pvid = 0, ppid = 0, uid = 0;
                CHECK_HR(IGameControllerProvider_get_HardwareVendorId(stick_factory.provider, &pvid), S_OK);
                CHECK_HR(IGameControllerProvider_get_HardwareProductId(stick_factory.provider, &ppid), S_OK);
                CHECK(pvid == 0x046D && ppid == 0xC215);
                if (IGameControllerProvider_QueryInterface(stick_factory.provider, &IID_IHidGameControllerProvider, (void **)&hp) == S_OK && hp) {
                    CHECK_HR(IHidGameControllerProvider_get_UsageId(hp, &uid), S_OK);
                    CHECK(uid == 0x0004);   /* Joystick */
                    IHidGameControllerProvider_Release(hp);
                }
            }
            IGameController *fgc = NULL;
            CHECK_HR(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, &stick_factory.iface, (IGameController *)fs, &fgc), S_OK);
            CHECK(fgc == &stick_ctrl.gc);
            if (fgc) IGameController_Release(fgc);
            if (rw) {
                fgc = (IGameController *)1;
                CHECK_HR(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, &stick_factory.iface, (IGameController *)rw, &fgc), S_OK);
                CHECK(fgc == NULL);
            }
            if (xusb_factory.provider) {
                IXusbGameControllerProvider *xp = NULL;
                if (IGameControllerProvider_QueryInterface(xusb_factory.provider, &IID_IXusbGameControllerProvider, (void **)&xp) == S_OK && xp) {
                    CHECK_HR(IXusbGameControllerProvider_SetVibration(xp, 0.2, 0.1), S_OK);
                    IXusbGameControllerProvider_Release(xp);
                }
            }
        }
        IFlightStick_Release(fs);
    }
    if (rw) {
        RacingWheelReading r = { 0 };
        boolean b = 1;
        DOUBLE angle = 0;
        CHECK(class_is((IInspectable *)rw, L"Windows.Gaming.Input.RacingWheel"));
        CHECK_HR(IRacingWheel_get_HasClutch(rw, &b), S_OK);
        CHECK(!b);
        CHECK_HR(IRacingWheel_get_MaxWheelAngle(rw, &angle), S_OK);
        CHECK(angle > 0);
        test_wheel_ff(rw);
        t0 = GetTickCount();
        while (GetTickCount() - t0 < 3000 && !(r.Buttons & RacingWheelButtons_NextGear)) { IRacingWheel_GetCurrentReading(rw, &r); Sleep(10); }
        printf("racing wheel: buttons %#x wheel %.3f throttle %.3f brake %.3f\n", r.Buttons, r.Wheel, r.Throttle, r.Brake);
        CHECK(r.Buttons == (RacingWheelButtons_NextGear | RacingWheelButtons_DPadDown | RacingWheelButtons_Button2));
        CHECK(r.Wheel == -1.0 && r.Throttle == 1.0 && r.Brake == 0.0);
        CHECK_HR(IRacingWheel_GetButtonLabel(rw, RacingWheelButtons_Button1 | RacingWheelButtons_Button2, NULL), E_POINTER);
        IRacingWheel_Release(rw);
    }
    /* winmm: stick = joystick 2, wheel = joystick 3 */
    JOYCAPSW c;
    JOYCAPSA ca;
    JOYINFOEX ji = { sizeof ji, JOY_RETURNALL };
    JOYINFO jp;
    UINT th = 9;
    CHECK(joyGetDevCapsW(1, NULL, sizeof c) == MMSYSERR_INVALPARAM);
    CHECK(joyGetDevCapsW(1, &c, sizeof c - 1) == JOYERR_PARMS);
    CHECK(joyGetDevCapsW(1, &c, sizeof c) == JOYERR_NOERROR);
    CHECK(c.wMid == 0x046D && c.wPid == 0xC215 && !wcscmp(c.szPname, L"Titania Test Stick") && c.wNumButtons == 3 && c.wNumAxes == 4);
    CHECK(c.wCaps == (JOYCAPS_HASZ | JOYCAPS_HASR | JOYCAPS_HASPOV | JOYCAPS_POV4DIR | JOYCAPS_POVCTS) && c.wXmax == 65535 && c.wMaxButtons == 32);
    CHECK(joyGetDevCapsA(2, &ca, sizeof ca) == JOYERR_NOERROR);
    CHECK(!strcmp(ca.szPname, "Titania Test Racing Wheel") && !strcmp(ca.szRegKey, "DINPUT.DLL"));
    CHECK(joyGetDevCapsW((UINT_PTR)-1, &c, sizeof c) == JOYERR_NOERROR && !wcscmp(c.szRegKey, L"DINPUT.DLL"));
    CHECK(joyGetPosEx(1, NULL) == JOYERR_PARMS);
    ji.dwSize = 8;
    CHECK(joyGetPosEx(1, &ji) == JOYERR_PARMS);
    ji.dwSize = sizeof ji;
    CHECK(joyGetPosEx(1, &ji) == JOYERR_NOERROR);
    CHECK(ji.dwXpos == 65535 && ji.dwZpos == 65535 && ji.dwRpos == 65535 && ji.dwButtons == 1 && ji.dwPOV == 0);   /* up-right in four directions: up */
    ji.dwFlags = JOY_RETURNPOV | JOY_RETURNPOVCTS;
    CHECK(joyGetPosEx(1, &ji) == JOYERR_NOERROR && ji.dwPOV == 4500);
    ji.dwFlags = JOY_RETURNX | JOY_RETURNRAWDATA;
    CHECK(joyGetPosEx(1, &ji) == JOYERR_NOERROR && ji.dwXpos == 65535);   /* raw: offset from the minimum */
    CHECK(joyGetPos(2, &jp) == JOYERR_NOERROR && jp.wXpos == 0 && jp.wZpos == 65535 && jp.wButtons == 2);
    CHECK(joyGetPos(2, NULL) == MMSYSERR_INVALPARAM);
    CHECK(joySetThreshold(1, 70000) == MMSYSERR_INVALPARAM);
    CHECK(joySetThreshold(1, 100) == JOYERR_NOERROR);
    CHECK(joyGetThreshold(1, &th) == JOYERR_NOERROR && th == 100);
    CHECK(joyGetThreshold(16, &th) == MMSYSERR_INVALPARAM);
    /* capture: MM_JOY2MOVE and MM_JOY2BUTTONDOWN to a window */
    WNDCLASSW wc = { 0, wndproc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"gijoy" };
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowW(L"gijoy", L"gi", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(joySetCapture(NULL, 1, 20, TRUE) == JOYERR_PARMS);
    CHECK(joySetCapture(hwnd, 2, 20, TRUE) == JOYERR_PARMS);   /* messages exist for joysticks 1 and 2 */
    CHECK(joySetCapture(hwnd, 1, 20, TRUE) == JOYERR_NOERROR);
    CHECK(joySetCapture(hwnd, 1, 20, TRUE) == JOYERR_NOCANDO);   /* already captured */
    touch("gi-capture");
    t0 = GetTickCount();
    while (GetTickCount() - t0 < 5000 && !(msgs_move && msgs_down)) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        Sleep(5);
    }
    printf("capture: %ld move, %ld button-down (wParam %#lx)\n", msgs_move, msgs_down, down_wparam);
    CHECK(msgs_move >= 1 && LOWORD(move_lparam) == 0);   /* moved to the left; "changed": not every period */
    CHECK(msgs_down == 1 && down_wparam == ((JOY_BUTTON2CHG) | JOY_BUTTON1 | JOY_BUTTON2));
    CHECK(joyReleaseCapture(1) == JOYERR_NOERROR);
    CHECK(joyReleaseCapture(16) == JOYERR_PARMS);
    DestroyWindow(hwnd);
}

static void test_unplug(void)
{
    touch("gi-unplug");
    CHECK(wait_calls(&pad_removed.calls, 1, 5000) && wait_calls(&raw_removed.calls, 1, 3000));
    CHECK(pad_removed.last == (IInspectable *)gamepad);   /* the same object */
    IVectorView_Gamepad *v = NULL;
    UINT32 n = 9;
    CHECK_HR(IGamepadStatics_get_Gamepads(pads, &v), S_OK);
    if (v) { IVectorView_Gamepad_get_Size(v, &n); CHECK(n == 0); IVectorView_Gamepad_Release(v); }
    if (gamepad) {   /* a disconnected gamepad reads neutral */
        GamepadReading r;
        CHECK_HR(IGamepad_GetCurrentReading(gamepad, &r), S_OK);
        CHECK(r.Buttons == 0 && r.LeftThumbstickX == 0);
    }
    if (fm_statics2) {
        CHECK(xusb_ctrl.suspended_calls == 1 && xusb_ctrl.suspended_ts >= xusb_ctrl.resumed_ts);
        CHECK(xusb_factory.removed_calls == 1 && xusb_factory.last_removed == &xusb_ctrl.gc && xusb_factory.removed_after_suspend == 1);
        CHECK(hwid_pad_inner.suspended_calls == 1 && hwid_pad_inner.suspended_ts >= hwid_pad_inner.resumed_ts);
        CHECK(hwid_pad_factory.removed_calls == 1 && hwid_pad_factory.last_removed == hwid_pad_factory.last_added && hwid_pad_factory.removed_after_suspend == 1);
        CHECK(stick_factory.removed_calls == 0);
        if (xusb_factory.provider) {
            boolean conn = 1;
            CHECK_HR(IGameControllerProvider_get_IsConnected(xusb_factory.provider, &conn), S_OK);
            CHECK(conn == 0);
        }
        if (hwid_pad_factory.provider) {
            boolean conn = 1;
            IHidGameControllerProvider *hp = NULL;
            BYTE rbuf[4] = { 0 };
            CHECK_HR(IGameControllerProvider_get_IsConnected(hwid_pad_factory.provider, &conn), S_OK);
            CHECK(conn == 0);
            if (IGameControllerProvider_QueryInterface(hwid_pad_factory.provider, &IID_IHidGameControllerProvider, (void **)&hp) == S_OK && hp) {
                CHECK_HR(IHidGameControllerProvider_GetFeatureReport(hp, 0, 4, rbuf), HRESULT_FROM_WIN32(ERROR_DEVICE_NOT_CONNECTED));
                IHidGameControllerProvider_Release(hp);
            }
        }
        if (stick_factory.provider) {
            boolean conn = 0;
            CHECK_HR(IGameControllerProvider_get_IsConnected(stick_factory.provider, &conn), S_OK);
            CHECK(conn == 1);
        }
        IGameController *fgc = (IGameController *)1;
        CHECK_HR(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(fm_statics2, &xusb_factory.iface, (IGameController *)gamepad, &fgc), S_OK);
        CHECK(fgc == NULL);
        /* release our test's saved references to disconnected custom controllers and verify refcounts drop to 0 */
        if (xusb_factory.last_added) { IGameController_Release(xusb_factory.last_added); xusb_factory.last_added = NULL; }
        if (xusb_factory.last_removed) { IGameController_Release(xusb_factory.last_removed); xusb_factory.last_removed = NULL; }
        if (hwid_pad_factory.last_added) { IGameController_Release(hwid_pad_factory.last_added); hwid_pad_factory.last_added = NULL; }
        if (hwid_pad_factory.last_removed) { IGameController_Release(hwid_pad_factory.last_removed); hwid_pad_factory.last_removed = NULL; }
        CHECK(xusb_ctrl.refs == 0 && hwid_pad_inner.refs == 0 && hwid_pad_inner.teardown_reentry_ok == 1);
    }
    JOYINFOEX ji = { sizeof ji, JOY_RETURNALL };
    CHECK(joyGetPosEx(0, &ji) == JOYERR_UNPLUGGED);
    CHECK(joyGetPosEx(1, &ji) == JOYERR_NOERROR);   /* the others keep their ids */
    CHECK_HR(IGamepadStatics_remove_GamepadAdded(pads, t_pad_added), S_OK);
    CHECK(pad_added.refs == 0);
    CHECK_HR(IGamepadStatics_remove_GamepadRemoved(pads, t_pad_removed), S_OK);
    CHECK_HR(IRawGameControllerStatics_remove_RawGameControllerAdded(raws, t_raw_added), S_OK);
    CHECK_HR(IRawGameControllerStatics_remove_RawGameControllerRemoved(raws, t_raw_removed), S_OK);
    touch("gi-done");
}

int main(void)
{
    RoInitialize(RO_INIT_MULTITHREADED);
    test_activation();
    test_gamebar();
    if (pads && pads2 && raws && wheels && wheels2 && sticks && arcades) {
        test_empty_and_events();
        touch("gi-ready");
        test_gamepad();
        test_stick_wheel_winmm();
        test_unplug();
    } else touch("gi-done");
    if (gamepad) IGamepad_Release(gamepad);
    if (pad_raw) IRawGameController_Release(pad_raw);
    if (xusb_factory.provider) IGameControllerProvider_Release(xusb_factory.provider);
    if (hwid_pad_factory.provider) IGameControllerProvider_Release(hwid_pad_factory.provider);
    if (stick_factory.provider) IGameControllerProvider_Release(stick_factory.provider);
    if (stick_factory.last_added) IGameController_Release(stick_factory.last_added);
    if (fm_statics) IGameControllerFactoryManagerStatics_Release(fm_statics);
    if (fm_statics2) IGameControllerFactoryManagerStatics2_Release(fm_statics2);
    if (!fails) printf("GAMEINPUT OK\n");
    return fails;
}
