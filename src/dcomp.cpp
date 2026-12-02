/*
 * dcomp.dll: DirectComposition (topic 107).
 *
 * A device holds visual trees; a target binds the root of one to a window of ours. What a tree shows is
 * composed into a DXGI swapchain of our own on the target window (made with the factory of the content's
 * D3D11 device: DXVK), so the window's usual presentation path does the rest: a Wayland subsurface for a
 * window of ours, the embed / nested-embed channel when the window is a child of another process's window
 * (Chromium's GPU process under the browser's window under the WebView2 host).
 *
 * Content: DirectComposition surfaces (IDCompositionSurface / IDCompositionVirtualSurface: a D3D11 texture
 * of ours on the device's rendering device, drawn between BeginDraw and EndDraw, kept between draws) and
 * DXGI swapchains made for composition (IDXGIFactory2::CreateSwapChainForComposition: DXVK's "dummy"
 * composition swapchains, which present to no window; src/proton.cpp turns them on). A swapchain's frames
 * reach the screen when it presents: its Present/Present1 go through this file (the swapchain object gets
 * a copy of its vtable with those two entries replaced while it is the content of a visual; the copy keeps
 * every other entry, including the destructors, and the original goes back when it is no visual's content
 * any more), which composes the targets that show it, on the presenting thread (the device may be
 * single-threaded, as Chromium's is). A Commit composes every target of the device.
 *
 * Composition: offsets, the translation of 2D transforms, rectangle clips (visual clips and
 * IDCompositionRectangleClip objects, without rounded corners), the visual order of AddVisual, all as GPU
 * copies (CopySubresourceRegion) into the target's back buffer. Not done: scaling, rotation and skew
 * (the content stays at the translated position, traced once), opacity below 1 and blending of
 * premultiplied alpha over what is below (copied as it is), effects, animations, 3D transforms. Changes
 * apply when composed (Commit or a present of a swapchain shown), not strictly at the Commit that made them.
 * Honest E_NOTIMPL: transform, effect and animation objects, surface factories, CreateSurfaceFromHandle/
 * Hwnd, Scroll; IDCompositionDevice4 and later are not offered (Chromium checks them and goes without).
 */
#include "titania.h"
#include "com.h"
#include "user.h"
#include "xwindow.h"
#include <vector>
#include <algorithm>
#include <math.h>

namespace {
constexpr HRESULT DCOMPOSITION_ERROR_WINDOW_ALREADY_COMPOSED = (HRESULT)0x88980800;
constexpr HRESULT DCOMPOSITION_ERROR_SURFACE_BEING_RENDERED = (HRESULT)0x88980801;
constexpr HRESULT DCOMPOSITION_ERROR_SURFACE_NOT_BEING_RENDERED = (HRESULT)0x88980802;
constexpr HRESULT E_ACCESSDENIED_ = (HRESULT)0x80070005;

TT_GUID(IID_ID3D11Device, 0xdb6f6ddb, 0xac77, 0x4e88, 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40);
TT_GUID(IID_ID3D11Texture2D, 0x6f15aaf2, 0xd208, 0x4e89, 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c);
TT_GUID(IID_IDXGIDevice, 0x54ec77fa, 0x1377, 0x44e6, 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c);
TT_GUID(IID_IDXGIFactory2, 0x50c83a1c, 0xe072, 0x4c48, 0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0);
TT_GUID(IID_IDXGISwapChain1, 0x790a45f7, 0x0d42, 0x4876, 0x98, 0x3a, 0x0a, 0x55, 0xcf, 0xe6, 0xf4, 0xaa);
TT_GUID(IID_IDCompositionDevice, 0xc37ea93a, 0xe7aa, 0x450d, 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3);
TT_GUID(IID_IDCompositionDevice2, 0x75f6468d, 0x1b8e, 0x447c, 0x9b, 0xc6, 0x75, 0xfe, 0xa8, 0x0b, 0x5b, 0x25);
TT_GUID(IID_IDCompositionDesktopDevice, 0x5f4633fe, 0x1e08, 0x4cb8, 0x8c, 0x75, 0xce, 0x24, 0x33, 0x3f, 0x56, 0x02);
TT_GUID(IID_IDCompositionDevice3, 0x0987cb06, 0xf916, 0x48bf, 0x8d, 0x35, 0xce, 0x76, 0x41, 0x78, 0x1b, 0xd9);
TT_GUID(IID_IDCompositionTarget, 0xeacdd04c, 0x117e, 0x4e17, 0x88, 0xf4, 0xd1, 0xb1, 0x2b, 0x0e, 0x3d, 0x89);
TT_GUID(IID_IDCompositionVisual, 0x4d93059d, 0x097b, 0x4651, 0x9a, 0x60, 0xf0, 0xf2, 0x51, 0x16, 0xe2, 0xf3);
TT_GUID(IID_IDCompositionVisual2, 0xe8de1639, 0x4331, 0x4b26, 0xbc, 0x5f, 0x6a, 0x32, 0x1d, 0x34, 0x7a, 0x85);
TT_GUID(IID_IDCompositionVisualDebug, 0xfed2b808, 0x5eb4, 0x43a0, 0xae, 0xa3, 0x35, 0xf6, 0x52, 0x80, 0xf9, 0x1b);
TT_GUID(IID_IDCompositionVisual3, 0x2775f462, 0xb6c1, 0x4015, 0xb0, 0xbe, 0xb3, 0xe7, 0xd6, 0xa4, 0x97, 0x6d);
TT_GUID(IID_IDCompositionSurface, 0xbb8a4953, 0x2c99, 0x4f5a, 0x96, 0xf5, 0x48, 0x19, 0x02, 0x7f, 0xa3, 0xac);
TT_GUID(IID_IDCompositionVirtualSurface, 0xae471c51, 0x5f53, 0x4a24, 0x8d, 0x3e, 0xd0, 0xc3, 0x9c, 0x30, 0xb3, 0xf0);
TT_GUID(IID_IDCompositionClip, 0x64ac3703, 0x9d3f, 0x45ec, 0xa1, 0x09, 0x7c, 0xac, 0x0e, 0x7a, 0x13, 0xa7);
TT_GUID(IID_IDCompositionRectangleClip, 0x9842ad7d, 0xd9cf, 0x4908, 0xae, 0xd7, 0x48, 0xb5, 0x1d, 0xa5, 0xe7, 0xc2);
/* ours: which object a pointer the program hands back really is (never answered to anyone else) */
TT_GUID(IID_tt_dcomp_object, 0x7a1e0d0c, 0x5b9e, 0x4c61, 0x9f, 0x2d, 0x10, 0x7d, 0xc0, 0x4d, 0x50, 0x01);

struct M3x2 { float m11, m12, m21, m22, dx, dy; };
struct RectF { float l, t, r, b; };
struct FrameStats { int64_t last; uint32_t num, den; int64_t now, freq, next; };
struct SwapDesc1 { UINT w, h, format; BOOL stereo; UINT count_s, quality_s, usage, buffers, scaling, effect, alpha, flags; };
static_assert(sizeof(SwapDesc1) == 48);
struct TexDesc { UINT w, h, mips, array, format, count_s, quality_s, usage, bind, cpu, misc; };
static_assert(sizeof(TexDesc) == 44);
struct Box { UINT left, top, front, right, bottom, back; };

/* calls into DXVK's objects by their vtable slots (d3d11.h / dxgi1_6.h; checked against the SDK headers) */
template <class F> F vf(void *o, int slot) { return (F)(*(void ***)o)[slot]; }
ULONG rel(void *o) { return o ? vf<ULONG (WINAPI *)(void *)>(o, 2)(o) : 0; }
void ref(void *o) { if (o) vf<ULONG (WINAPI *)(void *)>(o, 1)(o); }
HRESULT qi(void *o, const GUID &iid, void **out) { *out = NULL; return o ? vf<HRESULT (WINAPI *)(void *, const GUID *, void **)>(o, 0)(o, &iid, out) : E_POINTER; }
enum { DEV_CreateTexture2D = 5, DEV_CreateRenderTargetView = 9, DEV_GetImmediateContext = 40,
       CTX_CopySubresourceRegion = 46, CTX_ClearRenderTargetView = 50,
       TEX_GetDesc = 10, DXGIDEV_GetAdapter = 7, DXGIOBJ_GetParent = 6, FAC_CreateSwapChainForHwnd = 15,
       SC_GetDevice = 7, SC_Present = 8, SC_GetBuffer = 9, SC_ResizeBuffers = 13, SC_GetDesc1 = 18, SC_Present1 = 22 };
enum { DXGI_FORMAT_B8G8R8A8_UNORM = 87 };

/* ------------------------------------------------------------------ interfaces (dcomp.h; overloads in the
 * order MSVC lays them out: the IDCompositionAnimation one first) */
struct IDCompSurface : tt::IUnknown {
    virtual HRESULT WINAPI BeginDraw(const RECT *r, const GUID &iid, void **out, POINT *offset) = 0;
    virtual HRESULT WINAPI EndDraw() = 0;
    virtual HRESULT WINAPI SuspendDraw() = 0;
    virtual HRESULT WINAPI ResumeDraw() = 0;
    virtual HRESULT WINAPI Scroll(const RECT *scroll, const RECT *clip, int dx, int dy) = 0;
};
struct IDCompVirtualSurface : IDCompSurface {
    virtual HRESULT WINAPI Resize(UINT w, UINT h) = 0;
    virtual HRESULT WINAPI Trim(const RECT *rects, UINT n) = 0;
};
struct IDCompRectClip : tt::IUnknown {
#define TT_CLIPPROP(n) virtual HRESULT WINAPI n##A(void *anim) = 0; virtual HRESULT WINAPI n(float v) = 0;
    TT_CLIPPROP(SetLeft) TT_CLIPPROP(SetTop) TT_CLIPPROP(SetRight) TT_CLIPPROP(SetBottom)
    TT_CLIPPROP(SetTopLeftRadiusX) TT_CLIPPROP(SetTopLeftRadiusY) TT_CLIPPROP(SetTopRightRadiusX) TT_CLIPPROP(SetTopRightRadiusY)
    TT_CLIPPROP(SetBottomLeftRadiusX) TT_CLIPPROP(SetBottomLeftRadiusY) TT_CLIPPROP(SetBottomRightRadiusX) TT_CLIPPROP(SetBottomRightRadiusY)
#undef TT_CLIPPROP
};
struct IDCompVisual : tt::IUnknown {
    virtual HRESULT WINAPI SetOffsetXA(void *anim) = 0;
    virtual HRESULT WINAPI SetOffsetX(float v) = 0;
    virtual HRESULT WINAPI SetOffsetYA(void *anim) = 0;
    virtual HRESULT WINAPI SetOffsetY(float v) = 0;
    virtual HRESULT WINAPI SetTransformO(void *t) = 0;
    virtual HRESULT WINAPI SetTransform(const M3x2 &m) = 0;
    virtual HRESULT WINAPI SetTransformParent(IDCompVisual *v) = 0;
    virtual HRESULT WINAPI SetEffect(void *e) = 0;
    virtual HRESULT WINAPI SetBitmapInterpolationMode(int mode) = 0;
    virtual HRESULT WINAPI SetBorderMode(int mode) = 0;
    virtual HRESULT WINAPI SetClipO(tt::IUnknown *clip) = 0;
    virtual HRESULT WINAPI SetClip(const RectF &r) = 0;
    virtual HRESULT WINAPI SetContent(tt::IUnknown *c) = 0;
    virtual HRESULT WINAPI AddVisual(IDCompVisual *v, BOOL above, IDCompVisual *ref) = 0;
    virtual HRESULT WINAPI RemoveVisual(IDCompVisual *v) = 0;
    virtual HRESULT WINAPI RemoveAllVisuals() = 0;
    virtual HRESULT WINAPI SetCompositeMode(int mode) = 0;
    /* IDCompositionVisual2 */
    virtual HRESULT WINAPI SetOpacityMode(int mode) = 0;
    virtual HRESULT WINAPI SetBackFaceVisibility(int v) = 0;
    /* IDCompositionVisualDebug */
    virtual HRESULT WINAPI EnableHeatMap(const float *color) = 0;
    virtual HRESULT WINAPI DisableHeatMap() = 0;
    virtual HRESULT WINAPI EnableRedrawRegions() = 0;
    virtual HRESULT WINAPI DisableRedrawRegions() = 0;
    /* IDCompositionVisual3 */
    virtual HRESULT WINAPI SetDepthMode(int mode) = 0;
    virtual HRESULT WINAPI SetOffsetZA(void *anim) = 0;
    virtual HRESULT WINAPI SetOffsetZ(float v) = 0;
    virtual HRESULT WINAPI SetOpacityA(void *anim) = 0;
    virtual HRESULT WINAPI SetOpacity(float v) = 0;
    virtual HRESULT WINAPI SetTransform3DO(void *t) = 0;
    virtual HRESULT WINAPI SetTransform3D(const float *m4x4) = 0;
    virtual HRESULT WINAPI SetVisible(BOOL v) = 0;
};
struct IDCompTarget : tt::IUnknown { virtual HRESULT WINAPI SetRoot(IDCompVisual *v) = 0; };
typedef HRESULT (WINAPI *notimpl1)(void *, void **);
/* IDCompositionDevice2 (the common part of IDCompositionDesktopDevice and IDCompositionDevice3) */
struct IDCompDevice2 : tt::IUnknown {
    virtual HRESULT WINAPI Commit() = 0;
    virtual HRESULT WINAPI WaitForCommitCompletion() = 0;
    virtual HRESULT WINAPI GetFrameStatistics(FrameStats *s) = 0;
    virtual HRESULT WINAPI CreateVisual(IDCompVisual **out) = 0;
    virtual HRESULT WINAPI CreateSurfaceFactory(tt::IUnknown *dev, void **out) = 0;
    virtual HRESULT WINAPI CreateSurface(UINT w, UINT h, UINT fmt, UINT alpha, IDCompSurface **out) = 0;
    virtual HRESULT WINAPI CreateVirtualSurface(UINT w, UINT h, UINT fmt, UINT alpha, IDCompVirtualSurface **out) = 0;
    virtual HRESULT WINAPI CreateTranslateTransform(void **out) = 0;
    virtual HRESULT WINAPI CreateScaleTransform(void **out) = 0;
    virtual HRESULT WINAPI CreateRotateTransform(void **out) = 0;
    virtual HRESULT WINAPI CreateSkewTransform(void **out) = 0;
    virtual HRESULT WINAPI CreateMatrixTransform(void **out) = 0;
    virtual HRESULT WINAPI CreateTransformGroup(void **in, UINT n, void **out) = 0;
    virtual HRESULT WINAPI CreateTranslateTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateScaleTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateRotateTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateMatrixTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateTransform3DGroup(void **in, UINT n, void **out) = 0;
    virtual HRESULT WINAPI CreateEffectGroup(void **out) = 0;
    virtual HRESULT WINAPI CreateRectangleClip(IDCompRectClip **out) = 0;
    virtual HRESULT WINAPI CreateAnimation(void **out) = 0;
};
struct IDCompDesktopDevice : IDCompDevice2 {
    virtual HRESULT WINAPI CreateTargetForHwnd(HWND h, BOOL topmost, IDCompTarget **out) = 0;
    virtual HRESULT WINAPI CreateSurfaceFromHandle(HANDLE h, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CreateSurfaceFromHwnd(HWND h, tt::IUnknown **out) = 0;
};
struct IDCompDevice3 : IDCompDevice2 {
#define TT_EFFECT(n) virtual HRESULT WINAPI n(void **out) = 0;
    TT_EFFECT(CreateGaussianBlurEffect) TT_EFFECT(CreateBrightnessEffect) TT_EFFECT(CreateColorMatrixEffect) TT_EFFECT(CreateShadowEffect)
    TT_EFFECT(CreateHueRotationEffect) TT_EFFECT(CreateSaturationEffect) TT_EFFECT(CreateTurbulenceEffect) TT_EFFECT(CreateLinearTransferEffect)
    TT_EFFECT(CreateTableTransferEffect) TT_EFFECT(CreateCompositeEffect) TT_EFFECT(CreateBlendEffect) TT_EFFECT(CreateArithmeticCompositeEffect)
    TT_EFFECT(CreateAffineTransform2DEffect)
#undef TT_EFFECT
};
/* IDCompositionDevice (Windows 8) */
struct IDCompDevice1 : tt::IUnknown {
    virtual HRESULT WINAPI Commit() = 0;
    virtual HRESULT WINAPI WaitForCommitCompletion() = 0;
    virtual HRESULT WINAPI GetFrameStatistics(FrameStats *s) = 0;
    virtual HRESULT WINAPI CreateTargetForHwnd(HWND h, BOOL topmost, IDCompTarget **out) = 0;
    virtual HRESULT WINAPI CreateVisual(IDCompVisual **out) = 0;
    virtual HRESULT WINAPI CreateSurface(UINT w, UINT h, UINT fmt, UINT alpha, IDCompSurface **out) = 0;
    virtual HRESULT WINAPI CreateVirtualSurface(UINT w, UINT h, UINT fmt, UINT alpha, IDCompVirtualSurface **out) = 0;
    virtual HRESULT WINAPI CreateSurfaceFromHandle(HANDLE h, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CreateSurfaceFromHwnd(HWND h, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CreateTranslateTransform(void **out) = 0;
    virtual HRESULT WINAPI CreateScaleTransform(void **out) = 0;
    virtual HRESULT WINAPI CreateRotateTransform(void **out) = 0;
    virtual HRESULT WINAPI CreateSkewTransform(void **out) = 0;
    virtual HRESULT WINAPI CreateMatrixTransform(void **out) = 0;
    virtual HRESULT WINAPI CreateTransformGroup(void **in, UINT n, void **out) = 0;
    virtual HRESULT WINAPI CreateTranslateTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateScaleTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateRotateTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateMatrixTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateTransform3DGroup(void **in, UINT n, void **out) = 0;
    virtual HRESULT WINAPI CreateEffectGroup(void **out) = 0;
    virtual HRESULT WINAPI CreateRectangleClip(IDCompRectClip **out) = 0;
    virtual HRESULT WINAPI CreateAnimation(void **out) = 0;
    virtual HRESULT WINAPI CheckDeviceState(BOOL *valid) = 0;
};

/* ------------------------------------------------------------------ state: one lock for all of it (recursive:
 * a compose may release the last reference to an object, whose destructor takes it again) */
pthread_mutex_t lock;
pthread_once_t lock_once = PTHREAD_ONCE_INIT;
void lock_init(void) { pthread_mutexattr_t a; pthread_mutexattr_init(&a); pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE); pthread_mutex_init(&lock, &a); }
struct Lock { Lock() { pthread_once(&lock_once, lock_init); pthread_mutex_lock(&lock); } ~Lock() { pthread_mutex_unlock(&lock); } };

struct Core;
struct Visual;
struct Target;
struct Surface;
struct RectClip;
std::vector<Target *> targets;   /* live ones, every device's */

/* a swapchain that is the content of a visual: its Present/Present1 run through here */
struct Hook { void *sc; void **orig; void **copy; int users; };
std::vector<Hook *> hooks;
enum { VT_COPY = 64 };            /* entries copied: IDXGISwapChain4's 41, DXVK's destructors and some room */
thread_local int presenting;      /* a Present inside our hook (DXVK's Present calling Present1) is not composed twice */
void on_present(void *sc, UINT sync);
HRESULT WINAPI hk_present(void *sc, UINT sync, UINT flags)
{
    void **orig = NULL;
    { Lock l; for (Hook *h : hooks) if (h->sc == sc) orig = h->orig; }
    if (!orig) return E_FAIL;   /* cannot happen: the copy goes only with the hook */
    presenting++;
    HRESULT hr = ((HRESULT (WINAPI *)(void *, UINT, UINT))orig[SC_Present])(sc, sync, flags);
    presenting--;
    if (!presenting && hr >= 0 && !(flags & 1 /* DXGI_PRESENT_TEST */)) on_present(sc, sync);
    return hr;
}
HRESULT WINAPI hk_present1(void *sc, UINT sync, UINT flags, const void *params)
{
    void **orig = NULL;
    { Lock l; for (Hook *h : hooks) if (h->sc == sc) orig = h->orig; }
    if (!orig) return E_FAIL;
    presenting++;
    HRESULT hr = ((HRESULT (WINAPI *)(void *, UINT, UINT, const void *))orig[SC_Present1])(sc, sync, flags, params);
    presenting--;
    if (!presenting && hr >= 0 && !(flags & 1)) on_present(sc, sync);
    return hr;
}
/* under the lock */
void hook_add(void *sc)
{
    for (Hook *h : hooks) if (h->sc == sc) { h->users++; return; }
    void **vt = *(void ***)sc;
    Hook *h = new Hook{ sc, vt, new void *[VT_COPY + 2], 1 };
    memcpy(h->copy, vt - 2, (VT_COPY + 2) * sizeof(void *));   /* offset-to-top and type info come along */
    h->copy[2 + SC_Present] = (void *)hk_present;
    h->copy[2 + SC_Present1] = (void *)hk_present1;
    *(void ***)sc = h->copy + 2;
    hooks.push_back(h);
}
void hook_drop(void *sc)
{
    for (size_t i = 0; i < hooks.size(); i++) {
        Hook *h = hooks[i];
        if (h->sc != sc || --h->users > 0) continue;
        if (*(void ***)sc == h->copy + 2) *(void ***)sc = h->orig;
        hooks.erase(hooks.begin() + (long)i);
        /* the copy stays allocated: another thread may be inside a call through it right now */
        delete h;
        return;
    }
}

/* ------------------------------------------------------------------ the device */
struct DeviceV1; struct DeviceDesktop; struct DeviceV3;
struct Core {
    LONG refs = 1;
    void *d3d = NULL;   /* ID3D11Device of the rendering device (surfaces), NULL: none given */
    DeviceDesktop *desktop; DeviceV1 *v1; DeviceV3 *v3;
};
void core_release(Core *c);
HRESULT core_qi(Core *c, const GUID &iid, void **out);
HRESULT core_commit(Core *c);
HRESULT core_stats(FrameStats *s);
HRESULT core_visual(Core *c, IDCompVisual **out);
HRESULT core_surface(Core *c, UINT w, UINT h, UINT fmt, UINT alpha, bool virt, void **out);
HRESULT core_clip(Core *c, IDCompRectClip **out);
HRESULT core_target(Core *c, HWND h, BOOL topmost, IDCompTarget **out);
HRESULT nimpl(void **out) { if (out) *out = NULL; return E_NOTIMPL; }

#define TT_DEV2_COMMON \
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&core->refs, 1, __ATOMIC_ACQ_REL); } \
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&core->refs, 1, __ATOMIC_ACQ_REL); if (!r) core_release(core); return (ULONG)r; } \
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return core_qi(core, iid, out); } \
    HRESULT WINAPI Commit() override { return core_commit(core); } \
    HRESULT WINAPI WaitForCommitCompletion() override { return S_OK; } \
    HRESULT WINAPI GetFrameStatistics(FrameStats *s) override { return core_stats(s); } \
    HRESULT WINAPI CreateSurface(UINT w, UINT h, UINT f, UINT a, IDCompSurface **out) override { return core_surface(core, w, h, f, a, false, (void **)out); } \
    HRESULT WINAPI CreateVirtualSurface(UINT w, UINT h, UINT f, UINT a, IDCompVirtualSurface **out) override { return core_surface(core, w, h, f, a, true, (void **)out); } \
    HRESULT WINAPI CreateTranslateTransform(void **out) override { return nimpl(out); } \
    HRESULT WINAPI CreateScaleTransform(void **out) override { return nimpl(out); } \
    HRESULT WINAPI CreateRotateTransform(void **out) override { return nimpl(out); } \
    HRESULT WINAPI CreateSkewTransform(void **out) override { return nimpl(out); } \
    HRESULT WINAPI CreateMatrixTransform(void **out) override { return nimpl(out); } \
    HRESULT WINAPI CreateTransformGroup(void **, UINT, void **out) override { return nimpl(out); } \
    HRESULT WINAPI CreateTranslateTransform3D(void **out) override { return nimpl(out); } \
    HRESULT WINAPI CreateScaleTransform3D(void **out) override { return nimpl(out); } \
    HRESULT WINAPI CreateRotateTransform3D(void **out) override { return nimpl(out); } \
    HRESULT WINAPI CreateMatrixTransform3D(void **out) override { return nimpl(out); } \
    HRESULT WINAPI CreateTransform3DGroup(void **, UINT, void **out) override { return nimpl(out); } \
    HRESULT WINAPI CreateEffectGroup(void **out) override { return nimpl(out); } \
    HRESULT WINAPI CreateRectangleClip(IDCompRectClip **out) override { return core_clip(core, out); } \
    HRESULT WINAPI CreateAnimation(void **out) override { return nimpl(out); }

struct DeviceDesktop final : IDCompDesktopDevice {
    Core *core;
    TT_DEV2_COMMON
    HRESULT WINAPI CreateVisual(IDCompVisual **out) override { return core_visual(core, out); }
    HRESULT WINAPI CreateSurfaceFactory(tt::IUnknown *, void **out) override { return nimpl(out); }
    HRESULT WINAPI CreateTargetForHwnd(HWND h, BOOL top, IDCompTarget **out) override { return core_target(core, h, top, out); }
    HRESULT WINAPI CreateSurfaceFromHandle(HANDLE, tt::IUnknown **out) override { return nimpl((void **)out); }
    HRESULT WINAPI CreateSurfaceFromHwnd(HWND, tt::IUnknown **out) override { return nimpl((void **)out); }
};
struct DeviceV3 final : IDCompDevice3 {
    Core *core;
    TT_DEV2_COMMON
    HRESULT WINAPI CreateVisual(IDCompVisual **out) override { return core_visual(core, out); }
    HRESULT WINAPI CreateSurfaceFactory(tt::IUnknown *, void **out) override { return nimpl(out); }
#define TT_EFFECT(n) HRESULT WINAPI n(void **out) override { return nimpl(out); }
    TT_EFFECT(CreateGaussianBlurEffect) TT_EFFECT(CreateBrightnessEffect) TT_EFFECT(CreateColorMatrixEffect) TT_EFFECT(CreateShadowEffect)
    TT_EFFECT(CreateHueRotationEffect) TT_EFFECT(CreateSaturationEffect) TT_EFFECT(CreateTurbulenceEffect) TT_EFFECT(CreateLinearTransferEffect)
    TT_EFFECT(CreateTableTransferEffect) TT_EFFECT(CreateCompositeEffect) TT_EFFECT(CreateBlendEffect) TT_EFFECT(CreateArithmeticCompositeEffect)
    TT_EFFECT(CreateAffineTransform2DEffect)
#undef TT_EFFECT
};
struct DeviceV1 final : IDCompDevice1 {
    Core *core;
    TT_DEV2_COMMON
    HRESULT WINAPI CreateVisual(IDCompVisual **out) override { return core_visual(core, out); }
    HRESULT WINAPI CreateTargetForHwnd(HWND h, BOOL top, IDCompTarget **out) override { return core_target(core, h, top, out); }
    HRESULT WINAPI CreateSurfaceFromHandle(HANDLE, tt::IUnknown **out) override { return nimpl((void **)out); }
    HRESULT WINAPI CreateSurfaceFromHwnd(HWND, tt::IUnknown **out) override { return nimpl((void **)out); }
    HRESULT WINAPI CheckDeviceState(BOOL *valid) override { if (!valid) return E_INVALIDARG; *valid = TRUE; return S_OK; }
};
#undef TT_DEV2_COMMON

HRESULT core_qi(Core *c, const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    void *r = NULL;
    if (iid == IID_IUnknown || iid == IID_IDCompositionDesktopDevice || iid == IID_IDCompositionDevice2) r = c->desktop;
    else if (iid == IID_IDCompositionDevice3) r = c->v3;
    else if (iid == IID_IDCompositionDevice) r = c->v1;
    if (!r) { *out = NULL; return E_NOINTERFACE; }   /* IDCompositionDevice4 and later: not offered */
    __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
    *out = r;
    return S_OK;
}
void core_release(Core *c)
{
    rel(c->d3d);
    delete c->desktop; delete c->v1; delete c->v3;
    delete c;
}

/* ------------------------------------------------------------------ objects of a device */
template <class I> struct Obj : I {
    LONG refs = 1;
    Core *core;
    explicit Obj(Core *c) : core(c) { __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) { Core *c = core; destroy(); if (!__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL)) core_release(c); }
        return (ULONG)r;
    }
    virtual void destroy() = 0;   /* after the interface's methods: not part of the COM vtable the program sees */
    HRESULT answer(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        if (!out) return E_POINTER;
        bool m = iid == IID_IUnknown || iid == IID_tt_dcomp_object;
        for (const GUID *g : iids) m = m || iid == *g;
        if (!m) { *out = NULL; return E_NOINTERFACE; }
        AddRef();
        *out = static_cast<I *>(this);
        return S_OK;
    }
};

struct RectClip final : Obj<IDCompRectClip> {
    RectF r = { -8388608.0f, -8388608.0f, 8388608.0f, 8388608.0f };   /* unset sides: unbounded */
    using Obj::Obj;
    void destroy() override { Lock l; delete this; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return answer(iid, out, { &IID_IDCompositionClip, &IID_IDCompositionRectangleClip }); }
    HRESULT set(float &f, float v) { Lock l; f = v; return S_OK; }
    HRESULT WINAPI SetLeftA(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetLeft(float v) override { return set(r.l, v); }
    HRESULT WINAPI SetTopA(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetTop(float v) override { return set(r.t, v); }
    HRESULT WINAPI SetRightA(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetRight(float v) override { return set(r.r, v); }
    HRESULT WINAPI SetBottomA(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetBottom(float v) override { return set(r.b, v); }
    /* rounded corners: kept as square ones (not drawn) */
#define TT_RADIUS(n) HRESULT WINAPI n##A(void *) override { return E_NOTIMPL; } HRESULT WINAPI n(float v) override { return v < 0 ? E_INVALIDARG : S_OK; }
    TT_RADIUS(SetTopLeftRadiusX) TT_RADIUS(SetTopLeftRadiusY) TT_RADIUS(SetTopRightRadiusX) TT_RADIUS(SetTopRightRadiusY)
    TT_RADIUS(SetBottomLeftRadiusX) TT_RADIUS(SetBottomLeftRadiusY) TT_RADIUS(SetBottomRightRadiusX) TT_RADIUS(SetBottomRightRadiusY)
#undef TT_RADIUS
};

struct Surface final : Obj<IDCompVirtualSurface> {
    void *tex = NULL;   /* ID3D11Texture2D on core->d3d */
    UINT w = 0, h = 0, fmt = 0;
    bool virt = false, drawing = false;
    using Obj::Obj;
    void destroy() override { Lock l; rel(tex); delete this; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!virt && iid == IID_IDCompositionVirtualSurface) { if (out) *out = NULL; return out ? E_NOINTERFACE : E_POINTER; }
        return answer(iid, out, { &IID_IDCompositionSurface, &IID_IDCompositionVirtualSurface });
    }
    HRESULT WINAPI BeginDraw(const RECT *r, const GUID &iid, void **out, POINT *offset) override
    {
        if (!out || !offset) return E_INVALIDARG;
        *out = NULL;
        Lock l;
        if (drawing) return DCOMPOSITION_ERROR_SURFACE_BEING_RENDERED;
        RECT u = r ? *r : RECT{ 0, 0, (LONG)w, (LONG)h };
        if (u.left < 0 || u.top < 0 || u.right > (LONG)w || u.bottom > (LONG)h || u.left >= u.right || u.top >= u.bottom) return E_INVALIDARG;
        HRESULT hr = qi(tex, iid, out);   /* ID3D11Texture2D, IDXGISurface, ID3D11Resource ...: DXVK answers */
        if (hr < 0) return hr;
        offset->x = u.left; offset->y = u.top;   /* the whole texture is the surface: drawing goes at the rectangle's place */
        drawing = true;
        return S_OK;
    }
    HRESULT WINAPI EndDraw() override { Lock l; if (!drawing) return DCOMPOSITION_ERROR_SURFACE_NOT_BEING_RENDERED; drawing = false; return S_OK; }
    HRESULT WINAPI SuspendDraw() override { Lock l; return drawing ? S_OK : DCOMPOSITION_ERROR_SURFACE_NOT_BEING_RENDERED; }
    HRESULT WINAPI ResumeDraw() override { Lock l; return drawing ? S_OK : DCOMPOSITION_ERROR_SURFACE_NOT_BEING_RENDERED; }
    HRESULT WINAPI Scroll(const RECT *, const RECT *, int, int) override { return E_NOTIMPL; }
    HRESULT WINAPI Resize(UINT nw, UINT nh) override;
    HRESULT WINAPI Trim(const RECT *rects, UINT n) override { return !rects && n ? E_INVALIDARG : S_OK; }   /* the memory stays (it is one texture) */
};
/* a D3D11 texture for a surface (copied from `from` where both have pixels) */
void *make_texture(void *d3d, UINT w, UINT h, UINT fmt, void *from)
{
    TexDesc d = { w, h, 1, 1, fmt, 1, 0, 0 /* DEFAULT */, 0x20 | 0x8 /* RENDER_TARGET | SHADER_RESOURCE */, 0, 0 };
    void *t = NULL;
    if (vf<HRESULT (WINAPI *)(void *, const TexDesc *, const void *, void **)>(d3d, DEV_CreateTexture2D)(d3d, &d, NULL, &t) < 0) return NULL;
    void *ctx = NULL;
    vf<void (WINAPI *)(void *, void **)>(d3d, DEV_GetImmediateContext)(d3d, &ctx);
    if (ctx) {
        float zero[4] = { 0, 0, 0, 0 };
        void *rtv = NULL;
        if (vf<HRESULT (WINAPI *)(void *, void *, const void *, void **)>(d3d, DEV_CreateRenderTargetView)(d3d, t, NULL, &rtv) >= 0) {
            vf<void (WINAPI *)(void *, void *, const float *)>(ctx, CTX_ClearRenderTargetView)(ctx, rtv, zero);   /* transparent at first */
            rel(rtv);
        }
        if (from) {
            TexDesc o; vf<void (WINAPI *)(void *, TexDesc *)>(from, TEX_GetDesc)(from, &o);
            Box b = { 0, 0, 0, std::min(o.w, w), std::min(o.h, h), 1 };
            vf<void (WINAPI *)(void *, void *, UINT, UINT, UINT, UINT, void *, UINT, const Box *)>(ctx, CTX_CopySubresourceRegion)(ctx, t, 0, 0, 0, 0, from, 0, &b);
        }
        rel(ctx);
    }
    return t;
}
HRESULT WINAPI Surface::Resize(UINT nw, UINT nh)
{
    Lock l;
    if (!virt) return E_NOTIMPL;
    if (drawing) return DCOMPOSITION_ERROR_SURFACE_BEING_RENDERED;
    if (nw > 16384 || nh > 16384) return E_INVALIDARG;
    if (nw == w && nh == h) return S_OK;
    void *t = nw && nh ? make_texture(core->d3d, nw, nh, fmt, tex) : NULL;
    if (nw && nh && !t) return E_OUTOFMEMORY;
    rel(tex); tex = t; w = nw; h = nh;
    return S_OK;
}

struct Visual final : Obj<IDCompVisual> {
    float ox = 0, oy = 0;
    M3x2 m = { 1, 0, 0, 1, 0, 0 };
    bool has_clip = false; RectF clip = {};
    RectClip *clipobj = NULL;
    tt::IUnknown *content = NULL; bool content_sc = false;   /* a DXGI swapchain (hooked) or one of our surfaces */
    Visual *parent = NULL;
    std::vector<Visual *> kids;   /* bottom to top; each holds a reference */
    Target *target = NULL;        /* the root of this target */
    float opacity = 1; bool visible = true;
    bool warned = false;
    using Obj::Obj;
    void destroy() override;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return answer(iid, out, { &IID_IDCompositionVisual, &IID_IDCompositionVisual2, &IID_IDCompositionVisualDebug, &IID_IDCompositionVisual3 }); }
    HRESULT WINAPI SetOffsetXA(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetOffsetX(float v) override { Lock l; ox = v; return S_OK; }
    HRESULT WINAPI SetOffsetYA(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetOffsetY(float v) override { Lock l; oy = v; return S_OK; }
    HRESULT WINAPI SetTransformO(void *t) override { if (t) return E_INVALIDARG; Lock l; m = { 1, 0, 0, 1, 0, 0 }; return S_OK; }   /* we make no transform objects */
    HRESULT WINAPI SetTransform(const M3x2 &v) override { Lock l; m = v; return S_OK; }
    HRESULT WINAPI SetTransformParent(IDCompVisual *) override { return S_OK; }
    HRESULT WINAPI SetEffect(void *e) override { return e ? E_INVALIDARG : S_OK; }
    HRESULT WINAPI SetBitmapInterpolationMode(int mode) override { return mode < 0 || mode > 2 ? E_INVALIDARG : S_OK; }
    HRESULT WINAPI SetBorderMode(int mode) override { return mode < 0 || mode > 2 ? E_INVALIDARG : S_OK; }
    HRESULT WINAPI SetClipO(tt::IUnknown *c) override;
    HRESULT WINAPI SetClip(const RectF &r) override { Lock l; if (clipobj) { clipobj->Release(); clipobj = NULL; } has_clip = true; clip = r; return S_OK; }
    HRESULT WINAPI SetContent(tt::IUnknown *c) override;
    HRESULT WINAPI AddVisual(IDCompVisual *v, BOOL above, IDCompVisual *refv) override;
    HRESULT WINAPI RemoveVisual(IDCompVisual *v) override;
    HRESULT WINAPI RemoveAllVisuals() override;
    HRESULT WINAPI SetCompositeMode(int mode) override { return mode < 0 || mode > 2 ? E_INVALIDARG : S_OK; }
    HRESULT WINAPI SetOpacityMode(int mode) override { return mode < 0 || mode > 1 ? E_INVALIDARG : S_OK; }
    HRESULT WINAPI SetBackFaceVisibility(int v) override { return v < 0 || v > 1 ? E_INVALIDARG : S_OK; }
    HRESULT WINAPI EnableHeatMap(const float *) override { return S_OK; }
    HRESULT WINAPI DisableHeatMap() override { return S_OK; }
    HRESULT WINAPI EnableRedrawRegions() override { return S_OK; }
    HRESULT WINAPI DisableRedrawRegions() override { return S_OK; }
    HRESULT WINAPI SetDepthMode(int mode) override { return mode < 0 || mode > 2 ? E_INVALIDARG : S_OK; }
    HRESULT WINAPI SetOffsetZA(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetOffsetZ(float) override { return S_OK; }
    HRESULT WINAPI SetOpacityA(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetOpacity(float v) override { Lock l; opacity = v; return S_OK; }
    HRESULT WINAPI SetTransform3DO(void *t) override { if (t) return E_INVALIDARG; Lock l; m = { 1, 0, 0, 1, 0, 0 }; return S_OK; }
    HRESULT WINAPI SetTransform3D(const float *v) override
    {   /* the 2D part of a 4x4 matrix (row vectors: translation in the fourth row) */
        if (!v) return E_INVALIDARG;
        Lock l; m = { v[0], v[1], v[4], v[5], v[12], v[13] };
        return S_OK;
    }
    HRESULT WINAPI SetVisible(BOOL v) override { Lock l; visible = v != FALSE; return S_OK; }
};
/* one of ours (of any device), as the program hands it back; NULL: not ours */
template <class T> T *ours(tt::IUnknown *p)
{
    void *o = NULL;
    if (!p || p->QueryInterface(IID_tt_dcomp_object, &o) < 0 || !o) return NULL;
    ((tt::IUnknown *)o)->Release();
    return static_cast<T *>(static_cast<tt::IUnknown *>(o));   /* the caller made sure of the type by its interface */
}
Visual *as_visual(IDCompVisual *v) { return v ? static_cast<Visual *>(ours<IDCompVisual>(v)) : NULL; }

struct Target final : Obj<IDCompTarget> {
    HWND hwnd = NULL; bool topmost = false;
    Visual *root = NULL;
    void *chain = NULL, *chain_dev = NULL;   /* our swapchain on hwnd, and the D3D11 device it was made with */
    UINT cw = 0, ch = 0;
    using Obj::Obj;
    void destroy() override
    {
        Lock l;
        targets.erase(std::remove(targets.begin(), targets.end(), this), targets.end());
        if (root) { root->target = NULL; root->Release(); }
        rel(chain); rel(chain_dev);
        delete this;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return answer(iid, out, { &IID_IDCompositionTarget }); }
    HRESULT WINAPI SetRoot(IDCompVisual *v) override
    {
        Lock l;
        Visual *nv = as_visual(v);
        if (v && (!nv || nv->core != core)) return E_INVALIDARG;
        if (nv && (nv->parent || (nv->target && nv->target != this))) return E_INVALIDARG;   /* a child, or another target's root */
        if (nv == root) return S_OK;
        if (nv) { nv->AddRef(); nv->target = this; }
        if (root) { root->target = NULL; root->Release(); }
        root = nv;
        return S_OK;
    }
};

void Visual::destroy()
{
    Lock l;
    for (Visual *k : kids) { k->parent = NULL; k->Release(); }
    kids.clear();
    if (clipobj) clipobj->Release();
    if (content) { if (content_sc) hook_drop(content); content->Release(); }
    delete this;
}
HRESULT WINAPI Visual::SetClipO(tt::IUnknown *c)
{
    Lock l;
    RectClip *rc = NULL;
    if (c) {
        void *x = NULL;
        if (c->QueryInterface(IID_IDCompositionRectangleClip, &x) < 0 || !x) return E_INVALIDARG;
        ((tt::IUnknown *)x)->Release();
        rc = static_cast<RectClip *>(ours<IDCompRectClip>(c));
        if (!rc) return E_INVALIDARG;
        rc->AddRef();
    }
    if (clipobj) clipobj->Release();
    clipobj = rc; has_clip = false;
    return S_OK;
}
HRESULT WINAPI Visual::SetContent(tt::IUnknown *c)
{
    Lock l;
    bool sc = false;
    if (c) {
        void *x = NULL;
        Surface *s = NULL;
        if (c->QueryInterface(IID_IDCompositionSurface, &x) >= 0 && x) { ((tt::IUnknown *)x)->Release(); s = static_cast<Surface *>(ours<IDCompVirtualSurface>(c)); if (!s) return E_INVALIDARG; }
        else if (qi(c, IID_IDXGISwapChain1, &x) >= 0 && x) { rel(x); sc = true; }
        else return E_INVALIDARG;
    }
    if (c == content) return S_OK;
    if (c) { c->AddRef(); if (sc) hook_add(c); }
    if (content) { if (content_sc) hook_drop(content); content->Release(); }
    content = c; content_sc = sc;
    return S_OK;
}
bool is_ancestor(Visual *a, Visual *v) { for (int d = 0; v && d < 4096; d++, v = v->parent) if (v == a) return true; return false; }
HRESULT WINAPI Visual::AddVisual(IDCompVisual *v, BOOL above, IDCompVisual *refv)
{
    Lock l;
    Visual *nv = as_visual(v), *rv = refv ? as_visual(refv) : NULL;
    if (!nv || nv->core != core || (refv && (!rv || rv->parent != this))) return E_INVALIDARG;
    if (nv->parent || nv->target || is_ancestor(nv, this)) return E_INVALIDARG;   /* already in a tree, or a loop */
    size_t at;
    /* with no reference: FALSE puts it on top of its siblings, TRUE at the bottom (as documented) */
    if (!rv) at = above ? 0 : kids.size();
    else { at = (size_t)(std::find(kids.begin(), kids.end(), rv) - kids.begin()); if (above) at++; }
    nv->AddRef(); nv->parent = this;
    kids.insert(kids.begin() + (long)at, nv);
    return S_OK;
}
HRESULT WINAPI Visual::RemoveVisual(IDCompVisual *v)
{
    Lock l;
    Visual *nv = as_visual(v);
    auto it = std::find(kids.begin(), kids.end(), nv);
    if (!nv || it == kids.end()) return E_INVALIDARG;
    kids.erase(it);
    nv->parent = NULL;
    nv->Release();
    return S_OK;
}
HRESULT WINAPI Visual::RemoveAllVisuals()
{
    Lock l;
    std::vector<Visual *> k; k.swap(kids);
    for (Visual *x : k) { x->parent = NULL; x->Release(); }
    return S_OK;
}

/* ------------------------------------------------------------------ composition */
struct Item { void *tex; LONG x, y; RECT clip; };   /* tex referenced */
const RECT everything = { -0x40000000, -0x40000000, 0x40000000, 0x40000000 };
RECT isect(RECT a, RECT b) { return { std::max(a.left, b.left), std::max(a.top, b.top), std::min(a.right, b.right), std::min(a.bottom, b.bottom) }; }
LONG rnd(float f) { return f > 1e9f ? 0x40000000 : f < -1e9f ? -0x40000000 : (LONG)lroundf(f); }
/* the swapchain's buffer that holds what it presented last (DXVK rotates the buffers of sequential
 * swapchains: the presented one goes to the end; the others have one buffer); referenced */
void *front_buffer(void *sc)
{
    SwapDesc1 d = {};
    if (vf<HRESULT (WINAPI *)(void *, SwapDesc1 *)>(sc, SC_GetDesc1)(sc, &d) < 0) return NULL;
    bool seq = d.effect == 1 /* SEQUENTIAL */ || d.effect == 3 /* FLIP_SEQUENTIAL */;
    UINT i = seq && d.buffers > 1 ? d.buffers - 1 : 0;
    void *t = NULL;
    vf<HRESULT (WINAPI *)(void *, UINT, const GUID *, void **)>(sc, SC_GetBuffer)(sc, i, &IID_ID3D11Texture2D, &t);
    return t;
}
void collect(Visual *v, LONG px, LONG py, RECT clip, std::vector<Item> &out, void **dev, int depth)
{
    if (!v->visible || depth > 256) return;
    if (!v->warned && (v->m.m11 != 1 || v->m.m22 != 1 || v->m.m12 != 0 || v->m.m21 != 0 || v->opacity < 1)) {
        v->warned = true;
        TT_TRACE("dcomp: visual %p: scale/rotation/opacity (%g %g %g %g, %g) not composed, only the translation\n", (void *)v, v->m.m11, v->m.m12, v->m.m21, v->m.m22, v->opacity);
    }
    LONG x = px + rnd(v->ox + v->m.dx), y = py + rnd(v->oy + v->m.dy);
    /* a clip is in the visual's own space (after its offset and transform) */
    if (v->has_clip) clip = isect(clip, { x + rnd(v->clip.l), y + rnd(v->clip.t), x + rnd(v->clip.r), y + rnd(v->clip.b) });
    if (v->clipobj) { RectF r = v->clipobj->r; clip = isect(clip, { x + rnd(r.l), y + rnd(r.t), x + rnd(r.r), y + rnd(r.b) }); }
    if (v->content && clip.right > clip.left && clip.bottom > clip.top) {
        void *tex = NULL, *d = NULL;
        if (v->content_sc) {
            tex = front_buffer(v->content);
            vf<HRESULT (WINAPI *)(void *, const GUID *, void **)>(v->content, SC_GetDevice)(v->content, &IID_ID3D11Device, &d);
        } else {
            Surface *s = static_cast<Surface *>(ours<IDCompVirtualSurface>(v->content));
            if (s && s->tex && !s->drawing) { tex = s->tex; ref(tex); d = s->core->d3d; ref(d); }
        }
        if (tex && d && (!*dev || *dev == d)) { if (!*dev) { *dev = d; ref(d); } out.push_back({ tex, x, y, clip }); tex = NULL; }
        else if (tex && d) TT_TRACE("dcomp: visual %p: content of another D3D device not composed\n", (void *)v);
        rel(tex); rel(d);
    }
    for (Visual *k : v->kids) collect(k, x, y, clip, out, dev, depth + 1);
}
/* the target's own swapchain on its window, on device dev, at the window's client size; false: none */
bool target_chain(Target *t, void *dev)
{
    tt_window *w = tt_window_get(t->hwnd);
    if (!w || w->destroyed) return false;
    UINT cw = (UINT)std::max(0L, (long)(w->client.right - w->client.left)), ch = (UINT)std::max(0L, (long)(w->client.bottom - w->client.top));
    if (!cw || !ch) return false;
    if (t->chain && t->chain_dev != dev) { rel(t->chain); rel(t->chain_dev); t->chain = t->chain_dev = NULL; }
    if (!t->chain) {
        void *dxgi = NULL, *adapter = NULL, *factory = NULL;
        qi(dev, IID_IDXGIDevice, &dxgi);
        if (dxgi) vf<HRESULT (WINAPI *)(void *, void **)>(dxgi, DXGIDEV_GetAdapter)(dxgi, &adapter);
        if (adapter) vf<HRESULT (WINAPI *)(void *, const GUID *, void **)>(adapter, DXGIOBJ_GetParent)(adapter, &IID_IDXGIFactory2, &factory);
        SwapDesc1 d = { cw, ch, DXGI_FORMAT_B8G8R8A8_UNORM, FALSE, 1, 0, 0x20 /* RENDER_TARGET_OUTPUT */, 2, 0 /* STRETCH */, 4 /* FLIP_DISCARD */, 0, 0 };
        HRESULT hr = factory ? vf<HRESULT (WINAPI *)(void *, void *, HWND, const SwapDesc1 *, const void *, void *, void **)>(factory, FAC_CreateSwapChainForHwnd)(factory, dev, t->hwnd, &d, NULL, NULL, &t->chain) : E_FAIL;
        rel(factory); rel(adapter); rel(dxgi);
        if (hr < 0 || !t->chain) { t->chain = NULL; TT_TRACE("dcomp: no swapchain on window %p: %#x\n", t->hwnd, (unsigned)hr); return false; }
        t->chain_dev = dev; ref(dev);
        t->cw = cw; t->ch = ch;
        TT_TRACE("dcomp: composing into window %p (%ux%u)\n", t->hwnd, cw, ch);
    } else if (cw != t->cw || ch != t->ch) {
        if (vf<HRESULT (WINAPI *)(void *, UINT, UINT, UINT, UINT, UINT)>(t->chain, SC_ResizeBuffers)(t->chain, 0, cw, ch, 0, 0) < 0) return false;
        t->cw = cw; t->ch = ch;
    }
    return true;
}
uint64_t composed;   /* frames composed (test hook) */
void compose(Target *t, UINT sync)
{
    if (!t->root) return;
    std::vector<Item> items;
    void *dev = NULL;
    collect(t->root, 0, 0, everything, items, &dev, 0);
    if (dev && target_chain(t, dev)) {
        void *bb = NULL, *ctx = NULL, *rtv = NULL;
        vf<HRESULT (WINAPI *)(void *, UINT, const GUID *, void **)>(t->chain, SC_GetBuffer)(t->chain, 0, &IID_ID3D11Texture2D, &bb);
        vf<void (WINAPI *)(void *, void **)>(dev, DEV_GetImmediateContext)(dev, &ctx);
        if (bb && ctx) {
            float zero[4] = { 0, 0, 0, 1 };
            if (vf<HRESULT (WINAPI *)(void *, void *, const void *, void **)>(dev, DEV_CreateRenderTargetView)(dev, bb, NULL, &rtv) >= 0) {
                vf<void (WINAPI *)(void *, void *, const float *)>(ctx, CTX_ClearRenderTargetView)(ctx, rtv, zero);
                rel(rtv);
            }
            RECT target = { 0, 0, (LONG)t->cw, (LONG)t->ch };
            for (Item &it : items) {
                TexDesc d; vf<void (WINAPI *)(void *, TexDesc *)>(it.tex, TEX_GetDesc)(it.tex, &d);
                if (d.format != DXGI_FORMAT_B8G8R8A8_UNORM && d.format != 91 /* B8G8R8A8_UNORM_SRGB */) { TT_TRACE("dcomp: content of format %u not composed\n", d.format); continue; }
                RECT r = isect(isect(it.clip, target), { it.x, it.y, it.x + (LONG)d.w, it.y + (LONG)d.h });
                if (r.right <= r.left || r.bottom <= r.top) continue;
                Box b = { (UINT)(r.left - it.x), (UINT)(r.top - it.y), 0, (UINT)(r.right - it.x), (UINT)(r.bottom - it.y), 1 };
                vf<void (WINAPI *)(void *, void *, UINT, UINT, UINT, UINT, void *, UINT, const Box *)>(ctx, CTX_CopySubresourceRegion)(ctx, bb, 0, (UINT)r.left, (UINT)r.top, 0, it.tex, 0, &b);
            }
            vf<HRESULT (WINAPI *)(void *, UINT, UINT)>(t->chain, SC_Present)(t->chain, sync, 0);
            composed++;
        }
        rel(bb); rel(ctx);
    }
    for (Item &it : items) rel(it.tex);
    rel(dev);
}
bool shows(Visual *v, void *sc, int depth)
{
    if (depth > 256) return false;
    if (v->content == sc) return true;
    for (Visual *k : v->kids) if (shows(k, sc, depth + 1)) return true;
    return false;
}
void on_present(void *sc, UINT sync)
{
    Lock l;
    std::vector<Target *> v = targets;
    for (Target *t : v) if (t->root && shows(t->root, sc, 0)) compose(t, sync);
}

HRESULT core_commit(Core *c)
{
    Lock l;
    std::vector<Target *> v;
    for (Target *t : targets) if (t->core == c) v.push_back(t);
    for (Target *t : v) compose(t, 0);
    return S_OK;
}
HRESULT core_stats(FrameStats *s)
{
    if (!s) return E_INVALIDARG;
    int64_t now = (int64_t)tt_qpc_100ns();
    s->freq = 10000000; s->now = now;
    s->num = 60; s->den = 1;
    s->last = now - now % 166667; s->next = s->last + 166667;
    return S_OK;
}
HRESULT core_visual(Core *c, IDCompVisual **out)
{
    if (!out) return E_INVALIDARG;
    Lock l;
    *out = new Visual(c);
    return S_OK;
}
HRESULT core_clip(Core *c, IDCompRectClip **out)
{
    if (!out) return E_INVALIDARG;
    Lock l;
    *out = new RectClip(c);
    return S_OK;
}
HRESULT core_surface(Core *c, UINT w, UINT h, UINT fmt, UINT alpha, bool virt, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    /* B8G8R8A8, R8G8B8A8, R16G16B16A16_FLOAT, R10G10B10A2 as on Windows; alpha: unspecified, premultiplied, ignore */
    if (fmt != 87 && fmt != 28 && fmt != 10 && fmt != 24) return E_INVALIDARG;
    if (alpha > 3 || alpha == 2 /* STRAIGHT */) return E_INVALIDARG;
    if ((!virt && (!w || !h)) || w > 16384 || h > 16384) return E_INVALIDARG;
    if (!c->d3d) return E_INVALIDARG;   /* no rendering device was given to the device */
    Lock l;
    void *t = w && h ? make_texture(c->d3d, w, h, fmt, NULL) : NULL;
    if (w && h && !t) return E_OUTOFMEMORY;
    Surface *s = new Surface(c);
    s->tex = t; s->w = w; s->h = h; s->fmt = fmt; s->virt = virt;
    *out = static_cast<IDCompVirtualSurface *>(s);
    return S_OK;
}
HRESULT core_target(Core *c, HWND h, BOOL topmost, IDCompTarget **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    tt_window *w = tt_window_get(h);
    if (!w || w->destroyed) return h && tt_xwin_owner(h, NULL) ? E_ACCESSDENIED_ : E_INVALIDARG;   /* another process's window, or none */
    Lock l;
    for (Target *t : targets) if (t->hwnd == h && t->topmost == (topmost != FALSE)) return DCOMPOSITION_ERROR_WINDOW_ALREADY_COMPOSED;
    Target *t = new Target(c);
    t->hwnd = h; t->topmost = topmost != FALSE;
    targets.push_back(t);
    *out = t;
    return S_OK;
}

/* the rendering device: an IDXGIDevice (DCompositionCreateDevice) or any IUnknown that is one (2/3); NULL: none */
HRESULT create(tt::IUnknown *dev, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (!iid) return E_INVALIDARG;
    void *d3d = NULL;
    if (dev) {
        if (qi(dev, IID_ID3D11Device, &d3d) < 0 || !d3d) return E_INVALIDARG;   /* only D3D11 rendering devices (no D2D device here) */
    }
    Core *c = new Core();
    c->d3d = d3d;
    c->desktop = new DeviceDesktop(); c->desktop->core = c;
    c->v1 = new DeviceV1(); c->v1->core = c;
    c->v3 = new DeviceV3(); c->v3->core = c;
    HRESULT hr = core_qi(c, *iid, out);
    if (!__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL)) core_release(c);
    return hr;
}
}

/* test hook (TITANIA_TEST_HOOKS=1): frames composed in this process; -3 without test hooks */
static WINAPI int64_t tt_TitaniaDcompTest(void)
{
    const char *v = getenv("TITANIA_TEST_HOOKS");
    if (!v || v[0] != '1') return -3;
    Lock l;
    return (int64_t)composed;
}

static WINAPI HRESULT tt_DCompositionCreateDevice(tt::IUnknown *dxgi_device, const GUID *iid, void **out) { return create(dxgi_device, iid, out); }
static WINAPI HRESULT tt_DCompositionCreateDevice2(tt::IUnknown *rendering, const GUID *iid, void **out) { return create(rendering, iid, out); }
static WINAPI HRESULT tt_DCompositionCreateDevice3(tt::IUnknown *rendering, const GUID *iid, void **out) { return create(rendering, iid, out); }
static WINAPI HRESULT tt_DCompositionCreateSurfaceHandle(DWORD access, void *sa, HANDLE *out) { (void)access; (void)sa; if (out) *out = NULL; return E_NOTIMPL; }
TT_EXPORTS("dcomp", dcomp, TT_X(DCompositionCreateDevice), TT_X(DCompositionCreateDevice2), TT_X(DCompositionCreateDevice3), TT_X(DCompositionCreateSurfaceHandle), TT_X(TitaniaDcompTest))
