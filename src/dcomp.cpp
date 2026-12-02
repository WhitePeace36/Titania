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
 * Composition (below, "composition"): 2D affine transforms and offsets, rectangle clips (as bounding boxes in
 * the target; IDCompositionRectangleClip objects without rounded corners), inherited opacity, premultiplied
 * alpha, the visual order of AddVisual; copies where they suffice, quads drawn otherwise. Not done: 3D
 * transforms, effects, animations. Changes apply when composed (Commit or a present of a swapchain shown),
 * not strictly at the Commit that made them.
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
struct Pipe;
void pipe_free(Pipe *p);
struct Surface;
struct RectClip;
std::vector<Target *> targets;   /* live ones, every device's */

/* a swapchain that is the content of a visual: its Present/Present1 run through here */
struct Hook { void *sc; void **orig; void **copy; int users; };
std::vector<Hook *> hooks;
enum { VT_COPY = 64 };            /* entries copied: IDXGISwapChain4's 41, DXVK's destructors and some room */
thread_local int presenting;      /* a Present inside our hook (DXVK's Present calling Present1) is not composed twice */
void on_present(void *sc, UINT sync);
/* every vtable copy ever made and the vtable it copies (never freed: a thread may be inside a call through a
 * copy while the hook goes); under the lock */
std::vector<std::pair<void **, void **>> copies;
/* the swapchain's own vtable, whether hooked or not (a present racing with hook_drop still goes through) */
void **orig_vtable(void *sc)
{
    void **vt = *(void ***)sc;
    Lock l;
    for (auto &c : copies) if (c.first == vt) return c.second;
    return vt;
}
HRESULT WINAPI hk_present(void *sc, UINT sync, UINT flags)
{
    void **orig = orig_vtable(sc);
    presenting++;
    HRESULT hr = ((HRESULT (WINAPI *)(void *, UINT, UINT))orig[SC_Present])(sc, sync, flags);
    presenting--;
    if (!presenting && hr >= 0 && !(flags & 1 /* DXGI_PRESENT_TEST */)) on_present(sc, sync);
    return hr;
}
HRESULT WINAPI hk_present1(void *sc, UINT sync, UINT flags, const void *params)
{
    void **orig = orig_vtable(sc);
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
    copies.push_back({ h->copy + 2, vt });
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
    UINT w = 0, h = 0, fmt = 0, alpha = 0;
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
    Pipe *pipe = NULL;                       /* drawing on chain_dev (scaled, translucent content) */
    UINT cw = 0, ch = 0;
    using Obj::Obj;
    void destroy() override
    {
        Lock l;
        targets.erase(std::remove(targets.begin(), targets.end(), this), targets.end());
        if (root) { root->target = NULL; root->Release(); }
        rel(chain); rel(chain_dev);
        pipe_free(pipe);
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

/* ------------------------------------------------------------------ composition
 * Each content becomes an item: its texture, the 2D affine transform from its pixels to the target's (the
 * visuals' transforms and offsets down the tree), the clip (axis-aligned bounds of the clips on the way, in
 * target pixels), the inherited opacity, and whether its alpha counts (premultiplied) or not. An item placed
 * at whole pixels without scale, fully opaque or the first one, is copied (CopySubresourceRegion); the
 * others are drawn as a textured quad with premultiplied blending, in a device context state of our own
 * (SwapDeviceContextState: the program's pipeline state is untouched). */
#include "dcomp_quad.inc"
struct Aff { float a, b, c, d, e, f; };   /* x' = a x + c y + e, y' = b x + d y + f (D2D_MATRIX_3X2_F) */
Aff then(const Aff &x, const Aff &y)      /* x first, then y */
{
    return { x.a * y.a + x.b * y.c, x.a * y.b + x.b * y.d, x.c * y.a + x.d * y.c, x.c * y.b + x.d * y.d,
             x.e * y.a + x.f * y.c + y.e, x.e * y.b + x.f * y.d + y.f };
}
void apply(const Aff &m, float x, float y, float *ox, float *oy) { *ox = m.a * x + m.c * y + m.e; *oy = m.b * x + m.d * y + m.f; }
struct Item { void *tex; Aff m; RECT clip; float opacity; bool opaque; };   /* tex referenced */
const RECT everything = { -0x40000000, -0x40000000, 0x40000000, 0x40000000 };
RECT isect(RECT a, RECT b) { return { std::max(a.left, b.left), std::max(a.top, b.top), std::min(a.right, b.right), std::min(a.bottom, b.bottom) }; }
LONG clampl(float f) { return f > 1e9f ? 0x40000000 : f < -1e9f ? -0x40000000 : (LONG)f; }
/* the bounds of a rectangle of the visual's space in the target's pixels */
RECT bounds(const Aff &m, RectF r)
{
    float xs[4], ys[4];
    apply(m, r.l, r.t, &xs[0], &ys[0]); apply(m, r.r, r.t, &xs[1], &ys[1]); apply(m, r.l, r.b, &xs[2], &ys[2]); apply(m, r.r, r.b, &xs[3], &ys[3]);
    float x0 = std::min(std::min(xs[0], xs[1]), std::min(xs[2], xs[3])), x1 = std::max(std::max(xs[0], xs[1]), std::max(xs[2], xs[3]));
    float y0 = std::min(std::min(ys[0], ys[1]), std::min(ys[2], ys[3])), y1 = std::max(std::max(ys[0], ys[1]), std::max(ys[2], ys[3]));
    return { clampl(floorf(x0)), clampl(floorf(y0)), clampl(ceilf(x1)), clampl(ceilf(y1)) };
}
/* the swapchain's buffer that holds what it presented last (DXVK rotates the buffers of sequential
 * swapchains: the presented one goes to the end; the others have one buffer); referenced */
void *front_buffer(void *sc, bool *opaque)
{
    SwapDesc1 d = {};
    if (vf<HRESULT (WINAPI *)(void *, SwapDesc1 *)>(sc, SC_GetDesc1)(sc, &d) < 0) return NULL;
    bool seq = d.effect == 1 /* SEQUENTIAL */ || d.effect == 3 /* FLIP_SEQUENTIAL */;
    UINT i = seq && d.buffers > 1 ? d.buffers - 1 : 0;
    void *t = NULL;
    vf<HRESULT (WINAPI *)(void *, UINT, const GUID *, void **)>(sc, SC_GetBuffer)(sc, i, &IID_ID3D11Texture2D, &t);
    *opaque = d.alpha != 1 /* DXGI_ALPHA_MODE_PREMULTIPLIED */;
    return t;
}
void collect(Visual *v, const Aff &parent, RECT clip, float opacity, std::vector<Item> &out, void **dev, int depth)
{
    if (!v->visible || depth > 256) return;
    Aff local = { v->m.m11, v->m.m12, v->m.m21, v->m.m22, v->m.dx + v->ox, v->m.dy + v->oy };   /* the transform, then the offset */
    Aff g = then(local, parent);
    opacity *= std::max(0.0f, std::min(1.0f, v->opacity));
    /* a clip is in the visual's own space (where its content is drawn) */
    if (v->has_clip) clip = isect(clip, bounds(g, v->clip));
    if (v->clipobj) clip = isect(clip, bounds(g, v->clipobj->r));
    if (!v->warned && (fabsf(v->m.m12) > 1e-6f || fabsf(v->m.m21) > 1e-6f)) {
        v->warned = true;
        TT_TRACE("dcomp: visual %p is rotated or skewed: its clips are composed as their bounding boxes\n", (void *)v);
    }
    if (v->content && clip.right > clip.left && clip.bottom > clip.top && opacity > 0) {
        void *tex = NULL, *d = NULL;
        bool opaque = false;
        if (v->content_sc) {
            tex = front_buffer(v->content, &opaque);
            vf<HRESULT (WINAPI *)(void *, const GUID *, void **)>(v->content, SC_GetDevice)(v->content, &IID_ID3D11Device, &d);
        } else {
            Surface *s = static_cast<Surface *>(ours<IDCompVirtualSurface>(v->content));
            if (s && s->tex && !s->drawing) { tex = s->tex; ref(tex); d = s->core->d3d; ref(d); opaque = s->alpha == 3 /* IGNORE */; }
        }
        if (tex && d && (!*dev || *dev == d)) { if (!*dev) { *dev = d; ref(d); } out.push_back({ tex, g, clip, opacity, opaque }); tex = NULL; }
        else if (tex && d) TT_TRACE("dcomp: visual %p: content of another D3D device not composed\n", (void *)v);
        rel(tex); rel(d);
    }
    for (Visual *k : v->kids) collect(k, g, clip, opacity, out, dev, depth + 1);
}
/* what drawing an item needs, made once per target device */
struct Pipe { void *dev, *ctx1, *state, *vs, *ps, *cb, *blend, *noblend, *rast, *linear, *point; void *scratch; TexDesc sd; bool ok; };
struct BlendRT { BOOL enable; UINT src, dst, op, srca, dsta, opa; uint8_t mask, pad[3]; };
struct BlendDesc { BOOL a2c, independent; BlendRT rt[8]; };
static_assert(sizeof(BlendDesc) == 264);
struct RastDesc { UINT fill, cull; BOOL ccw; INT bias; float clamp, slope; BOOL depthclip, scissor, ms, aa; };
struct SampDesc { UINT filter, u, v, w; float bias; UINT aniso, cmp; float border[4]; float minlod, maxlod; };
struct BufDesc { UINT size, usage, bind, cpu, misc, stride; };
struct Viewport { float x, y, w, h, mind, maxd; };
enum { DEV_CreateBuffer = 3, DEV_CreateShaderResourceView = 7, DEV_CreateVertexShader = 12, DEV_CreatePixelShader = 15, DEV_CreateBlendState = 20,
       DEV_CreateRasterizerState = 22, DEV_CreateSamplerState = 23, DEV1_CreateDeviceContextState = 47,
       CTX_VSSetConstantBuffers = 7, CTX_PSSetShaderResources = 8, CTX_PSSetShader = 9, CTX_PSSetSamplers = 10, CTX_PSSetConstantBuffers = 16, CTX_VSSetShader = 11, CTX_Draw = 13,
       CTX_IASetPrimitiveTopology = 24, CTX_OMSetRenderTargets = 33, CTX_OMSetBlendState = 35, CTX_RSSetState = 43, CTX_RSSetViewports = 44,
       CTX_RSSetScissorRects = 45, CTX_UpdateSubresource = 48, CTX1_SwapDeviceContextState = 131 };
TT_GUID(IID_ID3D11Device1, 0xa04bfb29, 0x08ef, 0x43d6, 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86);
TT_GUID(IID_ID3D11DeviceContext1, 0xbb2c6faa, 0xb5fb, 0x4082, 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1);
void pipe_free(Pipe *p)
{
    if (!p) return;
    for (void *o : { p->ctx1, p->state, p->vs, p->ps, p->cb, p->blend, p->noblend, p->rast, p->linear, p->point, p->scratch, p->dev }) rel(o);
    delete p;
}
Pipe *pipe_make(void *dev)
{
    Pipe *p = new Pipe();
    p->dev = dev; ref(dev);
    void *d1 = NULL, *ctx = NULL;
    qi(dev, IID_ID3D11Device1, &d1);
    vf<void (WINAPI *)(void *, void **)>(dev, DEV_GetImmediateContext)(dev, &ctx);
    if (ctx) qi(ctx, IID_ID3D11DeviceContext1, &p->ctx1);
    rel(ctx);
    UINT fl = 0xb000 /* D3D_FEATURE_LEVEL_11_0 */;
    bool ok = d1 && p->ctx1
        && vf<HRESULT (WINAPI *)(void *, UINT, const UINT *, UINT, UINT, const GUID *, UINT *, void **)>(d1, DEV1_CreateDeviceContextState)(d1, 0, &fl, 1, 7, &IID_ID3D11Device, NULL, &p->state) >= 0
        && vf<HRESULT (WINAPI *)(void *, const void *, size_t, void *, void **)>(dev, DEV_CreateVertexShader)(dev, quad_vs, sizeof quad_vs, NULL, &p->vs) >= 0
        && vf<HRESULT (WINAPI *)(void *, const void *, size_t, void *, void **)>(dev, DEV_CreatePixelShader)(dev, quad_ps, sizeof quad_ps, NULL, &p->ps) >= 0;
    rel(d1);
    BufDesc bd = { 64, 0 /* DEFAULT */, 4 /* CONSTANT_BUFFER */, 0, 0, 0 };
    ok = ok && vf<HRESULT (WINAPI *)(void *, const BufDesc *, const void *, void **)>(dev, DEV_CreateBuffer)(dev, &bd, NULL, &p->cb) >= 0;
    BlendDesc b = {}; b.rt[0] = { TRUE, 2 /* ONE */, 6 /* INV_SRC_ALPHA */, 1, 2, 6, 1, 0xF, {} };
    ok = ok && vf<HRESULT (WINAPI *)(void *, const BlendDesc *, void **)>(dev, DEV_CreateBlendState)(dev, &b, &p->blend) >= 0;
    b.rt[0].enable = FALSE;
    ok = ok && vf<HRESULT (WINAPI *)(void *, const BlendDesc *, void **)>(dev, DEV_CreateBlendState)(dev, &b, &p->noblend) >= 0;
    RastDesc r = { 3 /* SOLID */, 1 /* NONE */, FALSE, 0, 0, 0, TRUE, TRUE, FALSE, FALSE };
    ok = ok && vf<HRESULT (WINAPI *)(void *, const RastDesc *, void **)>(dev, DEV_CreateRasterizerState)(dev, &r, &p->rast) >= 0;
    SampDesc sl = { 0x15 /* MIN_MAG_MIP_LINEAR */, 3, 3, 3, 0, 1, 1 /* NEVER */, { 0, 0, 0, 0 }, 0, 3.402823466e+38f };
    ok = ok && vf<HRESULT (WINAPI *)(void *, const SampDesc *, void **)>(dev, DEV_CreateSamplerState)(dev, &sl, &p->linear) >= 0;
    sl.filter = 0;   /* MIN_MAG_MIP_POINT */
    ok = ok && vf<HRESULT (WINAPI *)(void *, const SampDesc *, void **)>(dev, DEV_CreateSamplerState)(dev, &sl, &p->point) >= 0;
    p->ok = ok;
    if (!ok) TT_TRACE("dcomp: no drawing pipeline (scaled, rotated, translucent content is copied as it is)\n");
    return p;
}
/* a shader resource view of tex; content made without SHADER_RESOURCE (a swapchain's buffers) goes through
 * a scratch copy first. Referenced, NULL: none */
void *item_srv(Pipe *p, void *ctx, void *tex, const TexDesc &d)
{
    void *src = tex;
    if (!(d.bind & 0x8 /* SHADER_RESOURCE */)) {
        if (!p->scratch || p->sd.w != d.w || p->sd.h != d.h || p->sd.format != d.format) {
            rel(p->scratch); p->scratch = NULL;
            TexDesc sd = { d.w, d.h, 1, 1, d.format, 1, 0, 0, 0x8, 0, 0 };
            if (vf<HRESULT (WINAPI *)(void *, const TexDesc *, const void *, void **)>(p->dev, DEV_CreateTexture2D)(p->dev, &sd, NULL, &p->scratch) < 0) { p->scratch = NULL; return NULL; }
            p->sd = sd;
        }
        Box b = { 0, 0, 0, d.w, d.h, 1 };
        vf<void (WINAPI *)(void *, void *, UINT, UINT, UINT, UINT, void *, UINT, const Box *)>(ctx, CTX_CopySubresourceRegion)(ctx, p->scratch, 0, 0, 0, 0, tex, 0, &b);
        src = p->scratch;
    }
    void *srv = NULL;
    if (vf<HRESULT (WINAPI *)(void *, void *, const void *, void **)>(p->dev, DEV_CreateShaderResourceView)(p->dev, src, NULL, &srv) < 0) return NULL;
    return srv;
}
/* the target's own swapchain on its window, on device dev, at the window's client size; false: none */
bool target_chain(Target *t, void *dev)
{
    tt_window *w = tt_window_get(t->hwnd);
    if (!w || w->destroyed) return false;
    UINT cw = (UINT)std::max(0L, (long)(w->client.right - w->client.left)), ch = (UINT)std::max(0L, (long)(w->client.bottom - w->client.top));
    if (!cw || !ch) return false;
    if (t->chain && t->chain_dev != dev) { rel(t->chain); rel(t->chain_dev); t->chain = t->chain_dev = NULL; pipe_free(t->pipe); t->pipe = NULL; }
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
uint64_t composed, drawn;   /* frames composed, items drawn as quads (test hook) */
bool plain(const Item &it) { return it.m.a == 1 && it.m.d == 1 && it.m.b == 0 && it.m.c == 0 && it.m.e == floorf(it.m.e) && it.m.f == floorf(it.m.f); }
void compose(Target *t, UINT sync)
{
    if (!t->root) return;
    std::vector<Item> items;
    void *dev = NULL;
    collect(t->root, Aff{ 1, 0, 0, 1, 0, 0 }, everything, 1.0f, items, &dev, 0);
    if (dev && target_chain(t, dev)) {
        void *bb = NULL, *ctx = NULL, *rtv = NULL;
        vf<HRESULT (WINAPI *)(void *, UINT, const GUID *, void **)>(t->chain, SC_GetBuffer)(t->chain, 0, &IID_ID3D11Texture2D, &bb);
        vf<void (WINAPI *)(void *, void **)>(dev, DEV_GetImmediateContext)(dev, &ctx);
        if (bb && ctx && vf<HRESULT (WINAPI *)(void *, void *, const void *, void **)>(dev, DEV_CreateRenderTargetView)(dev, bb, NULL, &rtv) >= 0) {
            float black[4] = { 0, 0, 0, 1 };
            vf<void (WINAPI *)(void *, void *, const float *)>(ctx, CTX_ClearRenderTargetView)(ctx, rtv, black);
            RECT target = { 0, 0, (LONG)t->cw, (LONG)t->ch };
            void *prev = NULL;   /* the program's device context state while ours is in place */
            for (size_t n = 0; n < items.size(); n++) {
                Item &it = items[n];
                TexDesc d; vf<void (WINAPI *)(void *, TexDesc *)>(it.tex, TEX_GetDesc)(it.tex, &d);
                if (d.format != DXGI_FORMAT_B8G8R8A8_UNORM && d.format != 91 /* B8G8R8A8_UNORM_SRGB */) { TT_TRACE("dcomp: content of format %u not composed\n", d.format); continue; }
                RECT r = isect(isect(it.clip, target), bounds(it.m, { 0, 0, (float)d.w, (float)d.h }));
                if (r.right <= r.left || r.bottom <= r.top) continue;
                if (plain(it) && it.opacity >= 1 && (it.opaque || n == 0)) {   /* the bottom item lies on opaque black: a copy is the blend */
                    if (prev) { vf<void (WINAPI *)(void *, void *, void **)>(t->pipe->ctx1, CTX1_SwapDeviceContextState)(t->pipe->ctx1, prev, NULL); rel(prev); prev = NULL; }
                    LONG x = (LONG)it.m.e, y = (LONG)it.m.f;
                    Box b = { (UINT)(r.left - x), (UINT)(r.top - y), 0, (UINT)(r.right - x), (UINT)(r.bottom - y), 1 };
                    vf<void (WINAPI *)(void *, void *, UINT, UINT, UINT, UINT, void *, UINT, const Box *)>(ctx, CTX_CopySubresourceRegion)(ctx, bb, 0, (UINT)r.left, (UINT)r.top, 0, it.tex, 0, &b);
                    continue;
                }
                if (!t->pipe) t->pipe = pipe_make(dev);
                Pipe *p = t->pipe;
                if (!p->ok) continue;
                if (!prev) {
                    vf<void (WINAPI *)(void *, void *, void **)>(p->ctx1, CTX1_SwapDeviceContextState)(p->ctx1, p->state, &prev);
                    if (!prev) continue;
                }
                void *srv = item_srv(p, ctx, it.tex, d);
                if (!srv) continue;
                /* the content's corners in clip space; uv over the whole texture */
                float c[16];
                float W = (float)t->cw, H = (float)t->ch;
                float px[4][2] = { { 0, 0 }, { (float)d.w, 0 }, { 0, (float)d.h }, { (float)d.w, (float)d.h } };
                for (int i = 0; i < 4; i++) { float x, y; apply(it.m, px[i][0], px[i][1], &x, &y); c[i * 2] = x / W * 2 - 1; c[i * 2 + 1] = 1 - y / H * 2; }
                c[8] = 0; c[9] = 0; c[10] = 1; c[11] = 1;
                c[12] = it.opacity; c[13] = it.opaque ? 1.0f : 0.0f; c[14] = c[15] = 0;
                vf<void (WINAPI *)(void *, void *, UINT, const void *, const void *, UINT, UINT)>(ctx, CTX_UpdateSubresource)(ctx, p->cb, 0, NULL, c, 0, 0);
                Viewport vp = { 0, 0, W, H, 0, 1 };
                bool scaled = !(it.m.a == 1 && it.m.d == 1 && it.m.b == 0 && it.m.c == 0);
                vf<void (WINAPI *)(void *, UINT, void *const *, void *)>(ctx, CTX_OMSetRenderTargets)(ctx, 1, &rtv, NULL);
                float bf[4] = { 0, 0, 0, 0 };
                vf<void (WINAPI *)(void *, void *, const float *, UINT)>(ctx, CTX_OMSetBlendState)(ctx, it.opaque && it.opacity >= 1 ? p->noblend : p->blend, bf, 0xFFFFFFFF);
                vf<void (WINAPI *)(void *, void *)>(ctx, CTX_RSSetState)(ctx, p->rast);
                vf<void (WINAPI *)(void *, UINT, const Viewport *)>(ctx, CTX_RSSetViewports)(ctx, 1, &vp);
                vf<void (WINAPI *)(void *, UINT, const RECT *)>(ctx, CTX_RSSetScissorRects)(ctx, 1, &r);
                vf<void (WINAPI *)(void *, UINT)>(ctx, CTX_IASetPrimitiveTopology)(ctx, 5 /* TRIANGLESTRIP */);
                vf<void (WINAPI *)(void *, void *, void *const *, UINT)>(ctx, CTX_VSSetShader)(ctx, p->vs, NULL, 0);
                vf<void (WINAPI *)(void *, UINT, UINT, void *const *)>(ctx, CTX_VSSetConstantBuffers)(ctx, 0, 1, &p->cb);
                vf<void (WINAPI *)(void *, void *, void *const *, UINT)>(ctx, CTX_PSSetShader)(ctx, p->ps, NULL, 0);
                vf<void (WINAPI *)(void *, UINT, UINT, void *const *)>(ctx, CTX_PSSetConstantBuffers)(ctx, 0, 1, &p->cb);   /* opacity */
                vf<void (WINAPI *)(void *, UINT, UINT, void *const *)>(ctx, CTX_PSSetShaderResources)(ctx, 0, 1, &srv);
                vf<void (WINAPI *)(void *, UINT, UINT, void *const *)>(ctx, CTX_PSSetSamplers)(ctx, 0, 1, scaled ? &p->linear : &p->point);
                vf<void (WINAPI *)(void *, UINT, UINT)>(ctx, CTX_Draw)(ctx, 4, 0);
                void *none = NULL;
                vf<void (WINAPI *)(void *, UINT, UINT, void *const *)>(ctx, CTX_PSSetShaderResources)(ctx, 0, 1, &none);
                rel(srv);
                drawn++;
            }
            if (prev) { vf<void (WINAPI *)(void *, void *, void **)>(t->pipe->ctx1, CTX1_SwapDeviceContextState)(t->pipe->ctx1, prev, NULL); rel(prev); }
            rel(rtv);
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
    s->tex = t; s->w = w; s->h = h; s->fmt = fmt; s->virt = virt; s->alpha = alpha;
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
    return (int64_t)(composed | drawn << 32);
}

static WINAPI HRESULT tt_DCompositionCreateDevice(tt::IUnknown *dxgi_device, const GUID *iid, void **out) { return create(dxgi_device, iid, out); }
static WINAPI HRESULT tt_DCompositionCreateDevice2(tt::IUnknown *rendering, const GUID *iid, void **out) { return create(rendering, iid, out); }
static WINAPI HRESULT tt_DCompositionCreateDevice3(tt::IUnknown *rendering, const GUID *iid, void **out) { return create(rendering, iid, out); }
static WINAPI HRESULT tt_DCompositionCreateSurfaceHandle(DWORD access, void *sa, HANDLE *out) { (void)access; (void)sa; if (out) *out = NULL; return E_NOTIMPL; }
TT_EXPORTS("dcomp", dcomp, TT_X(DCompositionCreateDevice), TT_X(DCompositionCreateDevice2), TT_X(DCompositionCreateDevice3), TT_X(DCompositionCreateSurfaceHandle), TT_X(TitaniaDcompTest))
