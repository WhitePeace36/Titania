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
 * DXGI swapchains made for composition (IDXGIFactory2::CreateSwapChainForComposition: DXVK has none, so the
 * first DComp device puts ours into that one entry of the loaded dxgi.dll's factory class vtable, once per
 * process; every other entry, and devices that are not D3D11, stay DXGI's). Such a swapchain presents to no
 * window: its Present copies the frame into a front texture and composes the targets that show it, on the
 * presenting thread (the device may be single-threaded, as Chromium's is). A Commit composes the device's
 * targets changed since (or whose window was resized). One compose + present per target at a time, in order.
 * The hook goes in when a running program loads dcomp.dll (Godot makes its swapchain before its DComp device), else
 * at the first DComp device (a load-time import: Chromium and ANGLE make the device first). D3D12 command
 * queues get a swapchain of their own (D12: copied into a window swapchain of the queue's). Composing uses the content device's immediate context: Commit
 * on the rendering thread, or with multithread protection on (ID3D11Multithread), as for any D3D11 use. Lock order: the
 * context before our own lock, always (Ctx, which also says what that cannot cover).
 * Composition (below, "composition"): a Commit takes a snapshot of its targets' trees (Scene), which is what every
 * compose until the next Commit shows; the pixels of surfaces are not part of it (EndDraw's are shown by any
 * compose). Transforms (matrices and objects, 2D and 3D, dcomp_xform.inc) and offsets, rectangle clips (an
 * upright one is a scissor, round corners and rotated ones are cut in the shader, Cut), opacity of whole subtrees (Layer),
 * premultiplied alpha, the visual order of AddVisual; copies where they suffice, quads drawn otherwise. Where a tree leaves
 * its window transparent, what is below shows (Target::alpha). Animated properties
 * (dcomp_anim.h) are evaluated for the frame composed; while something moves, a thread of our own composes it frame by
 * frame (dcomp_animator.inc, also on why that is safe). A visual is flat in 3D, and so is what its parent sees of it
 * (DCOMPOSITION_DEPTH_MODE_TREE): projected quads. Not done: filter effects, visuals that share a 3D space.
 * Contents of one target must be of one D3D11 device (the first one's; others, e.g. another surface factory's, are traced
 * and left out), and a surface from a handle shows nothing. Honest E_NOTIMPL: CreateSurfaceFromHwnd;
 * IDCompositionDevice4 and later are not offered (Chromium checks them and goes without).
 */
#include <setjmp.h>
#include "titania.h"
#include "module_lookup.h"
#include "com.h"
#include "display.h"
#include "user.h"
#include "xwindow.h"
#include "dcomp_math.h"
#include "dcomp_anim.h"
#include "util/guest_copy.h"
#include "util/sysv_lock.h"
#include "util/fiber_tls.h"
#include "util/com_slots.h"
#include "util/guest_probe.h"
#include "util/guest_array.h"
#include "util/plain_lock.h"
#include "util/retire_obj.h"
#include "util/code_ptr.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/crc32.h"
#include "util/endian.h"
#include "util/guid.h"
#include "util/io_threads.h"
#include "util/peek_len.h"
#include "util/rwlock.h"
#include "util/sa_copy.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <algorithm>
#include <math.h>
#include <new>
#include <sys/uio.h>
#include <unistd.h>

void tt_vk_blend_next(HWND h);   /* vulkan.cpp */
void tt_vk_set_blt_hwnd(HWND h, bool blt);   /* vulkan.cpp */
void tt_vk_keep_child(HWND h);
bool tt_vk_window_has_wayland_surface(HWND h);
extern bool tt_d3d_native_owns_vtable_slot(const char *fname, const void *slot_addr, const void *fn);   /* d3d_native.cpp */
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
TT_GUID(IID_IDCompositionEffect, 0xec81b08f, 0xbfcb, 0x4e8d, 0xb1, 0x93, 0xa9, 0x15, 0x58, 0x79, 0x99, 0xe8);
TT_GUID(IID_IDCompositionTransform3D, 0x71185722, 0x246b, 0x41f2, 0xaa, 0xd1, 0x04, 0x43, 0xf7, 0xf4, 0xbf, 0xc2);
TT_GUID(IID_IDCompositionTransform, 0xfd55faa7, 0x37e0, 0x4c20, 0x95, 0xd2, 0x9b, 0xe4, 0x5b, 0xc3, 0x3f, 0x55);
TT_GUID(IID_IDCompositionTranslateTransform, 0x06791122, 0xc6f0, 0x417d, 0x83, 0x23, 0x26, 0x9e, 0x98, 0x7f, 0x59, 0x54);
TT_GUID(IID_IDCompositionScaleTransform, 0x71fde914, 0x40ef, 0x45ef, 0xbd, 0x51, 0x68, 0xb0, 0x37, 0xc3, 0x39, 0xf9);
TT_GUID(IID_IDCompositionRotateTransform, 0x641ed83c, 0xae96, 0x46c5, 0x90, 0xdc, 0x32, 0x77, 0x4c, 0xc5, 0xc6, 0xd5);
TT_GUID(IID_IDCompositionSkewTransform, 0xe57aa735, 0xdcdb, 0x4c72, 0x9c, 0x61, 0x05, 0x91, 0xf5, 0x88, 0x89, 0xee);
TT_GUID(IID_IDCompositionMatrixTransform, 0x16cdff07, 0xc503, 0x419c, 0x83, 0xf2, 0x09, 0x65, 0xc7, 0xaf, 0x1f, 0xa6);
TT_GUID(IID_IDCompositionTranslateTransform3D, 0x91636d4b, 0x9ba1, 0x4532, 0xaa, 0xf7, 0xe3, 0x34, 0x49, 0x94, 0xd7, 0x88);
TT_GUID(IID_IDCompositionScaleTransform3D, 0x2a9e9ead, 0x364b, 0x4b15, 0xa7, 0xc4, 0xa1, 0x99, 0x7f, 0x78, 0xb3, 0x89);
TT_GUID(IID_IDCompositionRotateTransform3D, 0xd8f5b23f, 0xd429, 0x4a91, 0xb5, 0x5a, 0xd2, 0xf4, 0x5f, 0xd7, 0x5b, 0x18);
TT_GUID(IID_IDCompositionMatrixTransform3D, 0x4b3363f0, 0x643b, 0x41b7, 0xb6, 0xe0, 0xcc, 0xf2, 0x2d, 0x34, 0x46, 0x7c);
TT_GUID(IID_IDCompositionEffectGroup, 0xa7929a74, 0xe6b2, 0x4bd6, 0x8b, 0x95, 0x40, 0x40, 0x11, 0x9c, 0xa3, 0x4d);
TT_GUID(IID_IDCompositionFilterEffect, 0x30c421d5, 0x8cb2, 0x4e9f, 0xb1, 0x33, 0x37, 0xbe, 0x27, 0x0d, 0x4a, 0xc2);
TT_GUID(IID_IDCompositionGaussianBlurEffect, 0x45d4d0b7, 0x1bd4, 0x454e, 0x88, 0x94, 0x2b, 0xfa, 0x68, 0x44, 0x30, 0x33);
TT_GUID(IID_IDCompositionBrightnessEffect, 0x6027496e, 0xcb3a, 0x49ab, 0x93, 0x4f, 0xd7, 0x98, 0xda, 0x4f, 0x7d, 0xa6);
TT_GUID(IID_IDCompositionColorMatrixEffect, 0xc1170a22, 0x3ce2, 0x4966, 0x90, 0xd4, 0x55, 0x40, 0x8b, 0xfc, 0x84, 0xc4);
TT_GUID(IID_IDCompositionShadowEffect, 0x4ad18ac0, 0xcfd2, 0x4c2f, 0xbb, 0x62, 0x96, 0xe5, 0x4f, 0xdb, 0x68, 0x79);
TT_GUID(IID_IDCompositionHueRotationEffect, 0x6db9f920, 0x0770, 0x4781, 0xb0, 0xc6, 0x38, 0x19, 0x12, 0xf9, 0xd1, 0x67);
TT_GUID(IID_IDCompositionSaturationEffect, 0xa08debda, 0x3258, 0x4fa4, 0x9f, 0x16, 0x91, 0x74, 0xd3, 0xfe, 0x93, 0xb1);
TT_GUID(IID_IDCompositionTurbulenceEffect, 0xa6a55bda, 0xc09c, 0x49f3, 0x91, 0x93, 0xa4, 0x19, 0x22, 0xc8, 0x97, 0x15);
TT_GUID(IID_IDCompositionLinearTransferEffect, 0x4305ee5b, 0xc4a0, 0x4c88, 0x93, 0x85, 0x67, 0x12, 0x4e, 0x01, 0x76, 0x83);
TT_GUID(IID_IDCompositionTableTransferEffect, 0x9b7e82e2, 0x69c5, 0x4eb4, 0xa5, 0xf5, 0xa7, 0x03, 0x3f, 0x51, 0x32, 0xcd);
TT_GUID(IID_IDCompositionCompositeEffect, 0x576616c0, 0xa231, 0x494d, 0xa3, 0x8d, 0x00, 0xfd, 0x5e, 0xc4, 0xdb, 0x46);
TT_GUID(IID_IDCompositionBlendEffect, 0x33ecdc0a, 0x578a, 0x4a11, 0x9c, 0x14, 0x0c, 0xb9, 0x05, 0x17, 0xf9, 0xc5);
TT_GUID(IID_IDCompositionArithmeticCompositeEffect, 0x3b67dfa8, 0xe3dd, 0x4e61, 0xb6, 0x40, 0x46, 0xc2, 0xf3, 0xd7, 0x39, 0xdc);
TT_GUID(IID_IDCompositionAffineTransform2DEffect, 0x0b74b9e8, 0xcdd6, 0x492f, 0xbb, 0xbc, 0x5e, 0xd3, 0x21, 0x57, 0x02, 0x6d);
TT_GUID(IID_IDCompositionSurfaceFactory, 0xe334bc12, 0x3937, 0x4e02, 0x85, 0xeb, 0xfc, 0xf4, 0xeb, 0x30, 0xd2, 0xc8);
TT_GUID(IID_IDCompositionAnimation, 0xcbfd91d9, 0x51b2, 0x45e4, 0xb3, 0xde, 0xd1, 0x9c, 0xcf, 0xb8, 0x63, 0xc5);
constexpr int DCOMP_SURFACE_HANDLE_KIND = 0x44435348;   /* "DCSH": TT_OBJ_CUSTOM kind for DCompositionCreateSurfaceHandle */
constexpr DWORD COMPOSITIONOBJECT_READ_ = 0x0001;
constexpr DWORD COMPOSITIONOBJECT_WRITE_ = 0x0002;
constexpr DWORD COMPOSITIONOBJECT_ALL_ACCESS_ = COMPOSITIONOBJECT_READ_ | COMPOSITIONOBJECT_WRITE_;
struct SwapChain;
struct DcompSurfaceHandleState {
    DWORD access;
    uint64_t id;
    SwapChain *sc = nullptr;   /* guarded by Lock */
};
uint64_t next_surface_handle_id = 1;

} // namespace

namespace tt_dcomp_com {

using tt_dcomp::M44;   /* D3DMATRIX */
struct M3x2 { float m11, m12, m21, m22, dx, dy; };
struct Vec2F { float x, y; };
struct Vec4F { float x, y, z, w; };
struct M5x4 { float m[5][4]; };
static_assert(sizeof(Vec2F) == 8 && sizeof(Vec4F) == 16 && sizeof(M5x4) == 80);
struct RectF { float l, t, r, b; };
struct FrameStats { int64_t last; uint32_t num, den; int64_t now, freq, next; };
struct SwapDesc1 { UINT w, h, format; BOOL stereo; UINT count_s, quality_s, usage, buffers, scaling, effect, alpha, flags; };
static_assert(sizeof(SwapDesc1) == 48);
struct TexDesc { UINT w, h, mips, array, format, count_s, quality_s, usage, bind, cpu, misc; };
static_assert(sizeof(TexDesc) == 44);
struct Box { UINT left, top, front, right, bottom, back; };

struct Rational { UINT num, den; };
struct ModeDesc { UINT w, h; Rational rate; UINT format, scanline, scaling; };
struct SwapDesc { ModeDesc mode; UINT count_s, quality_s, usage, buffers; HWND window; BOOL windowed; UINT effect, flags; };
struct SwapStats { UINT present_count, refresh_count, sync_refresh_count; alignas(8) int64_t sync_qpc, sync_gpu; };
static_assert(offsetof(SwapStats, sync_qpc) == 16 && offsetof(SwapStats, sync_gpu) == 24 && sizeof(SwapStats) == 32 && alignof(SwapStats) == 8);
struct PresentParams { UINT ndirty; RECT *dirty; RECT *scroll; POINT *offset; };
struct RGBA { float r, g, b, a; };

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
struct IDCompSurfaceFactory : tt::IUnknown {
    virtual HRESULT WINAPI CreateSurface(UINT w, UINT h, UINT fmt, UINT alpha, IDCompSurface **out) = 0;
    virtual HRESULT WINAPI CreateVirtualSurface(UINT w, UINT h, UINT fmt, UINT alpha, IDCompVirtualSurface **out) = 0;
};
struct IDCompAnimation : tt::IUnknown {
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI SetAbsoluteBeginTime(int64_t qpc) = 0;
    virtual HRESULT WINAPI AddCubic(double at, float c0, float c1, float c2, float c3) = 0;
    virtual HRESULT WINAPI AddSinusoidal(double at, float bias, float amplitude, float frequency, float phase) = 0;
    virtual HRESULT WINAPI AddRepeat(double at, double duration) = 0;
    virtual HRESULT WINAPI End(double at, float value) = 0;
};
#define TT_PROP(n) virtual HRESULT WINAPI n##A(void *anim) = 0; virtual HRESULT WINAPI n(float v) = 0;
struct IDCompRectClip : tt::IUnknown {
    TT_PROP(SetLeft) TT_PROP(SetTop) TT_PROP(SetRight) TT_PROP(SetBottom)
    TT_PROP(SetTopLeftRadiusX) TT_PROP(SetTopLeftRadiusY) TT_PROP(SetTopRightRadiusX) TT_PROP(SetTopRightRadiusY)
    TT_PROP(SetBottomLeftRadiusX) TT_PROP(SetBottomLeftRadiusY) TT_PROP(SetBottomRightRadiusX) TT_PROP(SetBottomRightRadiusY)
};
/* IDCompositionTransform : IDCompositionTransform3D : IDCompositionEffect : IUnknown, none with methods */
struct IDCompTransform : tt::IUnknown {};
struct IDCompTranslateTransform : IDCompTransform { TT_PROP(SetOffsetX) TT_PROP(SetOffsetY) };
struct IDCompScaleTransform : IDCompTransform { TT_PROP(SetScaleX) TT_PROP(SetScaleY) TT_PROP(SetCenterX) TT_PROP(SetCenterY) };
struct IDCompRotateTransform : IDCompTransform { TT_PROP(SetAngle) TT_PROP(SetCenterX) TT_PROP(SetCenterY) };
struct IDCompSkewTransform : IDCompTransform { TT_PROP(SetAngleX) TT_PROP(SetAngleY) TT_PROP(SetCenterX) TT_PROP(SetCenterY) };
struct IDCompMatrixTransform : IDCompTransform {
    virtual HRESULT WINAPI SetMatrix(const M3x2 &m) = 0;
    virtual HRESULT WINAPI SetMatrixElementA(int row, int col, void *anim) = 0;
    virtual HRESULT WINAPI SetMatrixElement(int row, int col, float v) = 0;
};
struct IDCompTranslateTransform3D : IDCompTransform { TT_PROP(SetOffsetX) TT_PROP(SetOffsetY) TT_PROP(SetOffsetZ) };
struct IDCompScaleTransform3D : IDCompTransform { TT_PROP(SetScaleX) TT_PROP(SetScaleY) TT_PROP(SetScaleZ) TT_PROP(SetCenterX) TT_PROP(SetCenterY) TT_PROP(SetCenterZ) };
struct IDCompRotateTransform3D : IDCompTransform {
    TT_PROP(SetAngle) TT_PROP(SetAxisX) TT_PROP(SetAxisY) TT_PROP(SetAxisZ) TT_PROP(SetCenterX) TT_PROP(SetCenterY) TT_PROP(SetCenterZ)
};
struct IDCompMatrixTransform3D : IDCompTransform {
    virtual HRESULT WINAPI SetMatrix(const M44 &m) = 0;
    virtual HRESULT WINAPI SetMatrixElementA(int row, int col, void *anim) = 0;
    virtual HRESULT WINAPI SetMatrixElement(int row, int col, float v) = 0;
};
struct IDCompEffectGroup : tt::IUnknown {
    TT_PROP(SetOpacity)
    virtual HRESULT WINAPI SetTransform3D(tt::IUnknown *t) = 0;
};
struct IDCompFilterEffect : tt::IUnknown {
    virtual HRESULT WINAPI SetInput(UINT index, tt::IUnknown *input, UINT flags) = 0;
};
struct IDCompGaussianBlurEffect : IDCompFilterEffect {
    TT_PROP(SetStandardDeviation)
    virtual HRESULT WINAPI SetBorderMode(UINT mode) = 0;
};
struct IDCompBrightnessEffect : IDCompFilterEffect {
    virtual HRESULT WINAPI SetWhitePoint(const Vec2F &pt) = 0;
    virtual HRESULT WINAPI SetBlackPoint(const Vec2F &pt) = 0;
    TT_PROP(SetWhitePointX) TT_PROP(SetWhitePointY)
    TT_PROP(SetBlackPointX) TT_PROP(SetBlackPointY)
};
struct IDCompColorMatrixEffect : IDCompFilterEffect {
    virtual HRESULT WINAPI SetMatrix(const M5x4 &m) = 0;
    virtual HRESULT WINAPI SetMatrixElementA(int row, int col, void *anim) = 0;
    virtual HRESULT WINAPI SetMatrixElement(int row, int col, float v) = 0;
    virtual HRESULT WINAPI SetAlphaMode(UINT mode) = 0;
    virtual HRESULT WINAPI SetClampOutput(BOOL clamp) = 0;
};
struct IDCompShadowEffect : IDCompFilterEffect {
    TT_PROP(SetStandardDeviation)
    virtual HRESULT WINAPI SetColor(const Vec4F &color) = 0;
    TT_PROP(SetRed) TT_PROP(SetGreen) TT_PROP(SetBlue) TT_PROP(SetAlpha)
};
struct IDCompHueRotationEffect : IDCompFilterEffect {
    TT_PROP(SetAngle)
};
struct IDCompSaturationEffect : IDCompFilterEffect {
    TT_PROP(SetSaturation)
};
struct IDCompTurbulenceEffect : IDCompFilterEffect {
    virtual HRESULT WINAPI SetOffset(const Vec2F &offset) = 0;
    virtual HRESULT WINAPI SetBaseFrequency(const Vec2F &freq) = 0;
    virtual HRESULT WINAPI SetSize(const Vec2F &size) = 0;
    virtual HRESULT WINAPI SetNumOctaves(UINT octaves) = 0;
    virtual HRESULT WINAPI SetSeed(UINT seed) = 0;
    virtual HRESULT WINAPI SetNoise(UINT noise) = 0;
    virtual HRESULT WINAPI SetStitchable(BOOL stitchable) = 0;
};
struct IDCompLinearTransferEffect : IDCompFilterEffect {
    TT_PROP(SetRedYIntercept) TT_PROP(SetRedSlope)
    virtual HRESULT WINAPI SetRedDisable(BOOL d) = 0;
    TT_PROP(SetGreenYIntercept) TT_PROP(SetGreenSlope)
    virtual HRESULT WINAPI SetGreenDisable(BOOL d) = 0;
    TT_PROP(SetBlueYIntercept) TT_PROP(SetBlueSlope)
    virtual HRESULT WINAPI SetBlueDisable(BOOL d) = 0;
    TT_PROP(SetAlphaYIntercept) TT_PROP(SetAlphaSlope)
    virtual HRESULT WINAPI SetAlphaDisable(BOOL d) = 0;
    virtual HRESULT WINAPI SetClampOutput(BOOL clamp) = 0;
};
struct IDCompTableTransferEffect : IDCompFilterEffect {
    virtual HRESULT WINAPI SetRedTable(const float *vals, UINT count) = 0;
    virtual HRESULT WINAPI SetGreenTable(const float *vals, UINT count) = 0;
    virtual HRESULT WINAPI SetBlueTable(const float *vals, UINT count) = 0;
    virtual HRESULT WINAPI SetAlphaTable(const float *vals, UINT count) = 0;
    virtual HRESULT WINAPI SetRedDisable(BOOL d) = 0;
    virtual HRESULT WINAPI SetGreenDisable(BOOL d) = 0;
    virtual HRESULT WINAPI SetBlueDisable(BOOL d) = 0;
    virtual HRESULT WINAPI SetAlphaDisable(BOOL d) = 0;
    virtual HRESULT WINAPI SetClampOutput(BOOL clamp) = 0;
    virtual HRESULT WINAPI SetRedTableValueA(UINT idx, void *anim) = 0;
    virtual HRESULT WINAPI SetRedTableValue(UINT idx, float v) = 0;
    virtual HRESULT WINAPI SetGreenTableValueA(UINT idx, void *anim) = 0;
    virtual HRESULT WINAPI SetGreenTableValue(UINT idx, float v) = 0;
    virtual HRESULT WINAPI SetBlueTableValueA(UINT idx, void *anim) = 0;
    virtual HRESULT WINAPI SetBlueTableValue(UINT idx, float v) = 0;
    virtual HRESULT WINAPI SetAlphaTableValueA(UINT idx, void *anim) = 0;
    virtual HRESULT WINAPI SetAlphaTableValue(UINT idx, float v) = 0;
};
struct IDCompCompositeEffect : IDCompFilterEffect {
    virtual HRESULT WINAPI SetMode(UINT mode) = 0;
};
struct IDCompBlendEffect : IDCompFilterEffect {
    virtual HRESULT WINAPI SetMode(UINT mode) = 0;
};
struct IDCompArithmeticCompositeEffect : IDCompFilterEffect {
    virtual HRESULT WINAPI SetCoefficients(const Vec4F &coeffs) = 0;
    virtual HRESULT WINAPI SetClampOutput(BOOL clamp) = 0;
    TT_PROP(SetCoefficient1) TT_PROP(SetCoefficient2) TT_PROP(SetCoefficient3) TT_PROP(SetCoefficient4)
};
struct IDCompAffineTransform2DEffect : IDCompFilterEffect {
    virtual HRESULT WINAPI SetInterpolationMode(UINT mode) = 0;
    virtual HRESULT WINAPI SetBorderMode(UINT mode) = 0;
    virtual HRESULT WINAPI SetTransformMatrix(const M3x2 &m) = 0;
    virtual HRESULT WINAPI SetTransformMatrixElementA(int row, int col, void *anim) = 0;
    virtual HRESULT WINAPI SetTransformMatrixElement(int row, int col, float v) = 0;
    TT_PROP(SetSharpness)
};
#undef TT_PROP
struct IDCompVisual : tt::IUnknown {
    virtual HRESULT WINAPI SetOffsetXA(void *anim) = 0;
    virtual HRESULT WINAPI SetOffsetX(float v) = 0;
    virtual HRESULT WINAPI SetOffsetYA(void *anim) = 0;
    virtual HRESULT WINAPI SetOffsetY(float v) = 0;
    virtual HRESULT WINAPI SetTransformO(tt::IUnknown *t) = 0;
    virtual HRESULT WINAPI SetTransform(const M3x2 &m) = 0;
    virtual HRESULT WINAPI SetTransformParent(IDCompVisual *v) = 0;
    virtual HRESULT WINAPI SetEffect(tt::IUnknown *e) = 0;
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
    virtual HRESULT WINAPI SetTransform3DO(tt::IUnknown *t) = 0;
    virtual HRESULT WINAPI SetTransform3D(const M44 &m) = 0;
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
    virtual HRESULT WINAPI CreateTransformGroup(tt::IUnknown **in, UINT n, void **out) = 0;
    virtual HRESULT WINAPI CreateTranslateTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateScaleTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateRotateTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateMatrixTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateTransform3DGroup(tt::IUnknown **in, UINT n, void **out) = 0;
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
    virtual HRESULT WINAPI CreateTransformGroup(tt::IUnknown **in, UINT n, void **out) = 0;
    virtual HRESULT WINAPI CreateTranslateTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateScaleTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateRotateTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateMatrixTransform3D(void **out) = 0;
    virtual HRESULT WINAPI CreateTransform3DGroup(tt::IUnknown **in, UINT n, void **out) = 0;
    virtual HRESULT WINAPI CreateEffectGroup(void **out) = 0;
    virtual HRESULT WINAPI CreateRectangleClip(IDCompRectClip **out) = 0;
    virtual HRESULT WINAPI CreateAnimation(void **out) = 0;
    virtual HRESULT WINAPI CheckDeviceState(BOOL *valid) = 0;
};

/* IDXGISwapChain4 (dxgi1_5.h), in vtable order */
struct IDXGISwapChain4_ : tt::IUnknown {
    virtual HRESULT WINAPI SetPrivateData(const GUID &g, UINT n, const void *d) = 0;
    virtual HRESULT WINAPI SetPrivateDataInterface(const GUID &g, tt::IUnknown *u) = 0;
    virtual HRESULT WINAPI GetPrivateData(const GUID &g, UINT *n, void *d) = 0;
    virtual HRESULT WINAPI GetParent(const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI GetDevice(const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI Present(UINT sync, UINT flags) = 0;
    virtual HRESULT WINAPI GetBuffer(UINT i, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI SetFullscreenState(BOOL fs, void *output) = 0;
    virtual HRESULT WINAPI GetFullscreenState(BOOL *fs, void **output) = 0;
    virtual HRESULT WINAPI GetDesc(SwapDesc *d) = 0;
    virtual HRESULT WINAPI ResizeBuffers(UINT count, UINT w, UINT h, UINT fmt, UINT flags) = 0;
    virtual HRESULT WINAPI ResizeTarget(const ModeDesc *m) = 0;
    virtual HRESULT WINAPI GetContainingOutput(void **out) = 0;
    virtual HRESULT WINAPI GetFrameStatistics(SwapStats *s) = 0;
    virtual HRESULT WINAPI GetLastPresentCount(UINT *n) = 0;
    virtual HRESULT WINAPI GetDesc1(SwapDesc1 *d) = 0;
    virtual HRESULT WINAPI GetFullscreenDesc(void *d) = 0;
    virtual HRESULT WINAPI GetHwnd(HWND *h) = 0;
    virtual HRESULT WINAPI GetCoreWindow(const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI Present1(UINT sync, UINT flags, const PresentParams *p) = 0;
    virtual BOOL WINAPI IsTemporaryMonoSupported() = 0;
    virtual HRESULT WINAPI GetRestrictToOutput(void **out) = 0;
    virtual HRESULT WINAPI SetBackgroundColor(const RGBA *c) = 0;
    virtual HRESULT WINAPI GetBackgroundColor(RGBA *c) = 0;
    virtual HRESULT WINAPI SetRotation(UINT r) = 0;
    virtual HRESULT WINAPI GetRotation(UINT *r) = 0;
    virtual HRESULT WINAPI SetSourceSize(UINT w, UINT h) = 0;
    virtual HRESULT WINAPI GetSourceSize(UINT *w, UINT *h) = 0;
    virtual HRESULT WINAPI SetMaximumFrameLatency(UINT n) = 0;
    virtual HRESULT WINAPI GetMaximumFrameLatency(UINT *n) = 0;
    virtual HANDLE WINAPI GetFrameLatencyWaitableObject() = 0;
    virtual HRESULT WINAPI SetMatrixTransform(const M3x2 *m) = 0;
    virtual HRESULT WINAPI GetMatrixTransform(M3x2 *m) = 0;
    virtual UINT WINAPI GetCurrentBackBufferIndex() = 0;
    virtual HRESULT WINAPI CheckColorSpaceSupport(UINT cs, UINT *support) = 0;
    virtual HRESULT WINAPI SetColorSpace1(UINT cs) = 0;
    virtual HRESULT WINAPI ResizeBuffers1(UINT count, UINT w, UINT h, UINT fmt, UINT flags, const UINT *masks, tt::IUnknown *const *queues) = 0;
    virtual HRESULT WINAPI SetHDRMetaData(UINT type, UINT size, void *data) = 0;
};

struct IDCompEffectBlob : tt::IUnknown {
    virtual void *WINAPI GetBufferPointer() = 0;
    virtual SIZE_T WINAPI GetBufferSize() = 0;
};

struct IDXGIFactoryMedia_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateSwapChainForCompositionSurfaceHandle(tt::IUnknown *dev, HANDLE hSurface, const SwapDesc1 *desc, void *output, void **out) = 0;
    virtual HRESULT WINAPI CreateDecodeSwapChainForCompositionSurfaceHandle(tt::IUnknown *dev, HANDLE hSurface, const void *desc, void *yuv, void *output, void **out) = 0;
};

} // namespace tt_dcomp_com

namespace {
using namespace tt_dcomp_com;
using namespace tt_dcomp;

constexpr UINT MAX_D3D11_TEX = 16384u;
constexpr UINT MAX_VIRT_SURFACE = 16777216u; /* Win11 IDCompositionVirtualSurface max dimension */
constexpr UINT VIRT_TILE = 512u;             /* fixed-size sparse tile grid cell */
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
template <class T> inline const T *dcomp_ref_ptr(const T &r)
{
    const T *p = &r;
    __asm__("" : "+r"(p));
    return p;
}
static bool WINAPI TT_NOSP __attribute__((noinline, noipa)) dcomp_copy_in(void *dst, const void *src, size_t n)
{
    if (!n) return true;
    if (!src) return false;
    return tt_peek_copy(dst, src, n);
}
template <class T> inline bool dcomp_read(const T *p, T *out) { return dcomp_copy_in(out, p, sizeof(T)); }
template <class T> inline bool dcomp_read_ref(const T &r, T *out) { return dcomp_read(dcomp_ref_ptr(r), out); }
static bool dcomp_vtable_ok(const void *obj)
{
    void *vptr = nullptr, *fn0 = nullptr, *fn1 = nullptr, *fn2 = nullptr;
    if (!obj || !tt_peek_ptr(obj, &vptr) || !vptr) return false;
    if (!tt_peek_ptr(vptr, &fn0) || !tt_code_callable(fn0)) return false;
    if (!tt_peek_ptr((const char *)vptr + sizeof(void *), &fn1) || !tt_code_callable(fn1)) return false;
    if (!tt_peek_ptr((const char *)vptr + 2 * sizeof(void *), &fn2) || !tt_code_callable(fn2)) return false;
    return true;
}

/* calls into DXVK's objects by their vtable slots (d3d11.h / dxgi1_6.h; checked against the SDK headers) */
template <class F> F vf(void *o, int slot)
{
    void *fn = nullptr;
    if (!o || slot < 0 || !tt_peek_com_slot(o, (size_t)slot, &fn, true)) return nullptr;
    return reinterpret_cast<F>(fn);
}
template <class F, class... Args>
auto d11_vf(void *o, int slot, Args &&...args) -> decltype(((F)nullptr)(o, std::forward<Args>(args)...))
{
    using Ret = decltype(((F)nullptr)(o, std::forward<Args>(args)...));
    F fn = vf<F>(o, slot);
    if (!fn) {
        if constexpr (std::is_void_v<Ret>) return;
        else if constexpr (std::is_same_v<Ret, HRESULT>) return E_INVALIDARG;
        else return Ret{};
    }
    tt::AppCall app;
    return fn(o, std::forward<Args>(args)...);
}
ULONG rel(void *o)
{
    auto fn = vf<ULONG (WINAPI *)(void *)>(o, 2);
    if (!fn) return 0;
    tt::AppCall app;
    return fn(o);
}
ULONG ref(void *o)
{
    auto fn = vf<ULONG (WINAPI *)(void *)>(o, 1);
    if (!fn) return 0;
    tt::AppCall app;
    return fn(o);
}
void dcomp_heap_free_unwind(void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); }
void animator_drain_retired_waits();
struct RetiredChain;
RetiredChain *g_retired_chains = NULL;
WINAPI __attribute__((noinline, cold)) void dcomp_drain_retired_chains_slow();
inline void dcomp_drain_retired_chains()
{
    if (__builtin_expect(__atomic_load_n(&g_retired_chains, __ATOMIC_ACQUIRE) != NULL, 0))
        dcomp_drain_retired_chains_slow();
}
struct QiScratch { GUID g; void *res; };
HRESULT qi(void *o, const GUID &iid, void **out)
{
    if (!out || !tt_poke(out, (void *)NULL)) return E_POINTER;
    if (!o) return E_POINTER;
    auto fn = vf<HRESULT (WINAPI *)(void *, const GUID *, void **)>(o, 0);
    if (!fn) return E_NOINTERFACE;
    void *res = NULL;
    HRESULT hr;
    {
        tt::GuestScratch<QiScratch> sc;
        if (!sc) return E_OUTOFMEMORY;
        tt::UnwindUndo sc_u(sc.heap ? (void *)sc.get() : nullptr, dcomp_heap_free_unwind);
        sc->g = iid;
        sc->res = NULL;
        {
            tt::AppCall app;
            hr = fn(o, &sc->g, &sc->res);
        }
        res = sc->res;
        sc_u.end();
    }
    if (res && !tt_poke(out, res)) {
        rel(res);
        return E_POINTER;
    }
    return hr;
}
HRESULT qi_guest(void *o, const GUID &iid, void **out) { return qi(o, iid, out); }
HRESULT d11_create_shader(void *dev, int slot, const void *bc, size_t len, void **out_host)
{
    *out_host = NULL;
    void *gb = tt_heap_alloc(len, false);
    if (!gb) return E_OUTOFMEMORY;
    memcpy(gb, bc, len);
    tt::UnwindUndo gb_u(gb, dcomp_heap_free_unwind);
    tt::GuestScratch<void *> out_s;
    if (!out_s) { gb_u.end(); tt_heap_free(gb); return E_OUTOFMEMORY; }
    tt::UnwindUndo os_u(out_s.heap ? (void *)out_s.get() : nullptr, dcomp_heap_free_unwind);
    *out_s.get() = NULL;
    HRESULT hr = d11_vf<HRESULT (WINAPI *)(void *, const void *, size_t, void *, void **)>(dev, slot, gb, len, nullptr, out_s.get());
    *out_host = *out_s.get();
    os_u.end();
    gb_u.end();
    tt_heap_free(gb);
    return hr;
}
void d11_rel_unwind(void *p) { if (p && !tt_unwind_ending) rel(p); }
using ComNode = tt::ComBoxNode<tt::IUnknown>;
inline void *com_ptr(const ComNode *n) { return n ? (void *)n->ptr : NULL; }
inline ComNode *com_pin(ComNode *n) { if (n) n->pin(); return n; }
inline void com_unpin(ComNode *n) { if (n) n->release(); }
inline void com_unpin_cb(void *p) { if (p && !tt_unwind_ending) static_cast<ComNode *>(p)->release(); }
inline ComNode *com_adopt(void *owned) { return owned ? ComNode::adopt(static_cast<tt::IUnknown *>(owned)) : NULL; }
inline ComNode *com_retain(void *p) { return p ? ComNode::retain(static_cast<tt::IUnknown *>(p)) : NULL; }
struct SrvBox {
    LONG refs = 1;
    ComNode *srv = NULL;   /* cached SRV (guarded by dcomp::lock, created lazily on first draw) */
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            ComNode *s = srv;
            srv = NULL;
            delete this;
            if (!tt_unwind_ending) com_unpin(s);
        }
    }
};
inline SrvBox *srv_box_pin(SrvBox *b) { if (b) b->pin(); return b; }
inline void srv_box_unpin(SrvBox *b) { if (b) b->release(); }
inline void srv_box_unpin_cb(void *p) { if (p && !tt_unwind_ending) static_cast<SrvBox *>(p)->release(); }
inline SrvBox *srv_box_ensure_locked(SrvBox *&slot)
{
    if (!slot) slot = new (std::nothrow) SrvBox();
    return srv_box_pin(slot);
}
enum { DEV_CreateTexture2D = 5, DEV_CreateRenderTargetView = 9, DEV_GetImmediateContext = 40,
       CTX_CopySubresourceRegion = 46, CTX_CopyResource = 47, CTX_ClearRenderTargetView = 50,
       TEX_GetDesc = 10, DXGIDEV_GetAdapter = 7, DXGIOBJ_GetParent = 6, FAC_CreateSwapChainForHwnd = 15,
       SC_GetDevice = 7, SC_Present = 8, SC_GetBuffer = 9, SC_ResizeBuffers = 13, SC_GetDesc1 = 18, SC_Present1 = 22,
       SC2_SetMaximumFrameLatency = 31, SC2_GetFrameLatencyWaitableObject = 33 };
inline void d11_copy_subres(void *ctx, void *dst, UINT dx, UINT dy, void *src, const Box *box)
{
    d11_vf<void (WINAPI *)(void *, void *, UINT, UINT, UINT, UINT, void *, UINT, const Box *)>(
        ctx, CTX_CopySubresourceRegion, dst, 0u, dx, dy, 0u, src, 0u, box);
}
enum { DXGI_FORMAT_B8G8R8A8_UNORM = 87 };

/* ------------------------------------------------------------------ state: one non-recursive lock for all of it
 * (COM releases of dcomp objects stay outside the lock so destructors can take it cleanly and idle_cv waits never hold depth > 1) */
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
struct Lock : tt::ScopedLock {
    __attribute__((always_inline)) Lock() : tt::ScopedLock(lock) {}
    __attribute__((always_inline)) ~Lock() = default;
};
struct SysvLock : tt::SysvScopedLock {
    __attribute__((always_inline)) SysvLock() : tt::SysvScopedLock(lock) {}
    __attribute__((always_inline)) ~SysvLock() = default;
};
pthread_cond_t idle_cv = PTHREAD_COND_INITIALIZER;   /* a target's present is over (Target::presenting) */
int idle_waiters = 0;   /* under lock: gate idle_cv broadcasts so idle frames skip cond broadcast */
void wake_idle() { if (idle_waiters > 0) pthread_cond_broadcast(&idle_cv); }
void idle_wait_unwind(void *p)   /* at_end=true: PlainLock-only */
{
    if (!p) return;
    tt::PlainLock l(lock);
    if (idle_waiters > 0) idle_waiters--;
}
int idle_wait(const struct timespec *until, tt::UnwindUndo &wait_u)
{
    idle_waiters++;
    wait_u.held(&idle_waiters);
    int r = pthread_cond_clockwait(&idle_cv, &lock, CLOCK_MONOTONIC, until);
    wait_u.held(nullptr);
    idle_waiters--;
    return r;
}
struct timespec in_ms(int ms)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    int64_t ns = (int64_t)t.tv_nsec + (int64_t)ms * 1000000LL;
    t.tv_sec += (time_t)(ns / 1000000000LL);
    t.tv_nsec = (long)(ns % 1000000000LL);
    return t;
}

/* A D3D11 device's immediate context, entered (ID3D11Multithread) while its protection is on: what we do there is one
 * piece for the program's other threads, and leaves their pipeline state alone. Without protection the program has only
 * this thread in it.
 * Lock order: the context, then the lock above. A thread of the program may hold the context (Enter) whenever it calls
 * us, so whoever holds the lock must not wait for a context: every path that needs both makes a Ctx first. No path has
 * two contexts, and none waits for another thread's present (idle_cv) with a Ctx. What is left to the program:
 * - It holds one device's context and calls us for content of another one, and another thread the other way round.
 * - It turns the protection on while another of its threads is in here without it (D3D11 asks for that switch before
 *   the threads start). The animator never waits for the lock with a context held, so it is in no such knot.
 * - It switches between our look at the protection and the Enter or Leave next to it (a few instructions). */
TT_GUID(IID_ID3D11Multithread, 0x9b7e4e00, 0x342c, 0x4106, 0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0);
enum { MT_Enter = 3, MT_Leave = 4, MT_SetMultithreadProtected = 5, MT_GetMultithreadProtected = 6 };
void ctx_leave_unwind(void *mt)
{
    if (!mt || tt_unwind_ending) return;
    bool off = !d11_vf<BOOL (WINAPI *)(void *)>(mt, MT_GetMultithreadProtected);
    if (off) d11_vf<BOOL (WINAPI *)(void *, BOOL)>(mt, MT_SetMultithreadProtected, TRUE);
    d11_vf<void (WINAPI *)(void *)>(mt, MT_Leave);
    if (off) d11_vf<BOOL (WINAPI *)(void *, BOOL)>(mt, MT_SetMultithreadProtected, FALSE);
}
struct Ctx {
    void *ctx = NULL, *mt = NULL;   /* referenced; NULL without a device */
    bool in = false;
    tt::UnwindUndo ctx_undo;
    tt::UnwindUndo mt_undo;
    tt::UnwindUndo leave_undo;
    __attribute__((always_inline)) explicit Ctx(void *dev)
        : ctx_undo((void *)nullptr, d11_rel_unwind),
          mt_undo((void *)nullptr, d11_rel_unwind),
          leave_undo((void *)nullptr, ctx_leave_unwind)
    {
        init(dev);
    }
    Ctx(const Ctx &) = delete;
    __attribute__((always_inline)) ~Ctx() { done(); }
    void init(void *dev)
    {
        if (dev) {
            tt::GuestScratch<void *> sc;
            if (sc) {
                tt::UnwindUndo sc_u(sc.heap ? (void *)sc.get() : nullptr, dcomp_heap_free_unwind);
                *sc.get() = NULL;
                d11_vf<void (WINAPI *)(void *, void **)>(dev, DEV_GetImmediateContext, sc.get());
                ctx = *sc.get();
                sc_u.end();
            }
            if (ctx) ctx_undo.held(ctx);
        }
        if (ctx) {
            qi(ctx, IID_ID3D11Multithread, &mt);
            if (mt) mt_undo.held(mt);
        }
        in = is_protected();
        if (in) {
            d11_vf<void (WINAPI *)(void *)>(mt, MT_Enter);
            leave_undo.held(mt);
        }
    }
    void done()
    {
        leave_undo.back();
        if (in) {
            leave_undo.end();
            /* switched off meanwhile: Leave would do nothing then (DXVK) and the context stay ours for good */
            bool off = !is_protected();
            if (off) protect(TRUE);
            d11_vf<void (WINAPI *)(void *)>(mt, MT_Leave);
            if (off) protect(FALSE);
        } else {
            leave_undo.end();
        }
        mt_undo.end();
        rel(mt);
        ctx_undo.end();
        rel(ctx);
    }
    bool is_protected() const { return mt && d11_vf<BOOL (WINAPI *)(void *)>(mt, MT_GetMultithreadProtected); }
    void protect(BOOL on) { d11_vf<BOOL (WINAPI *)(void *, BOOL)>(mt, MT_SetMultithreadProtected, on); }
};

struct Core;
struct Visual;
struct Target;
struct Pipe;
void pipe_free(Pipe *p);
struct Surface;
struct RectClip;
std::vector<Target *> targets;   /* live ones, every device's */
void wake_animator();

/* ------------------------------------------------------------------ composition swapchains
 * IDXGIFactory2::CreateSwapChainForComposition with a D3D11 device makes one of these (dxgi.dll is DXVK's,
 * which has no such swapchain: `install_factory_hook` puts ours into that one vtable entry of its factory
 * class, every other entry and every other kind of device stay DXVK's). The program draws into buffer 0
 * (a texture of ours on its device); Present copies what it drew (the dirty rectangles of Present1) into the
 * front texture and composes the targets showing the swapchain, on the presenting thread. Buffer 0 keeps its
 * content across presents (as a flip-sequential swapchain's buffers hold the previous frames). */
TT_GUID(IID_IDXGIObject, 0xaec22fb8, 0x76f3, 0x4639, 0x9b, 0xe0, 0x28, 0xeb, 0x43, 0xa6, 0x7a, 0x2e);
TT_GUID(IID_IDXGIDeviceSubObject, 0x3d3e0379, 0xf9de, 0x4d58, 0xbb, 0x6c, 0x18, 0xd6, 0x29, 0x92, 0xf1, 0xa6);
TT_GUID(IID_IDXGISwapChain, 0x310d36a0, 0xd2e7, 0x4c0a, 0xaa, 0x04, 0x6a, 0x9d, 0x23, 0xb8, 0x88, 0x6a);
TT_GUID(IID_IDXGISwapChain2, 0xa8be2ac4, 0x199f, 0x4946, 0xb3, 0x31, 0x79, 0x59, 0x9f, 0xb9, 0x8d, 0xe7);
TT_GUID(IID_IDXGISwapChain3, 0x94d99bdb, 0xf1f8, 0x4ab0, 0xb2, 0x36, 0x7d, 0xa0, 0x17, 0x0e, 0xda, 0xb1);
TT_GUID(IID_IDXGISwapChain4, 0x3d585d5a, 0xbd4a, 0x489e, 0xb1, 0xf4, 0x3d, 0xbc, 0xb6, 0x45, 0x2f, 0xfb);
TT_GUID(IID_IDXGIFactory1, 0x770aae78, 0xf26f, 0x4dba, 0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87);
/* live-instance registry: validates guest-supplied COM pointers without calling guest QI */
enum class DCompKind : uint8_t {
    None = 0, SwapChain, Animation, Xform, EffectGroup, RectClip,
    Surface, SurfaceFactory, SurfaceHandle, HwndSurface, FilterEffect, Visual, Target
};
struct DCompLiveEntry {
    void *obj;
    LONG *refs;
    DCompKind kind;
};
struct DCompLiveMap {
    tt::FastRwLock lock;
    std::unordered_map<const void *, DCompLiveEntry> map;
};
static DCompLiveMap *s_dcomp_live = nullptr;
static WINAPI __attribute__((noinline, cold)) DCompLiveMap *dcomp_live_init()
{
    DCompLiveMap *m = new (std::nothrow) DCompLiveMap();
    if (!m) return nullptr;
    DCompLiveMap *exp = nullptr;
    if (!__atomic_compare_exchange_n(&s_dcomp_live, &exp, m, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        delete m;
        return exp;
    }
    return m;
}
void dcomp_live_reg(const void *iface, void *obj, LONG *refs, DCompKind kind)
{
    DCompLiveMap *live = __atomic_load_n(&s_dcomp_live, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!live, 0)) live = dcomp_live_init();
    if (!live) return;
    tt::ScopedFastWrLock l(live->lock);
    auto &m = live->map;
    auto it = m.find(iface);
    if (it != m.end()) { it->second = { obj, refs, kind }; return; }
    if (!tt::try_hash_insert_probe(m)) return;
    m.emplace(iface, DCompLiveEntry{ obj, refs, kind });
}
void dcomp_live_unreg(const void *iface, const LONG *refs)
{
    DCompLiveMap *live = __atomic_load_n(&s_dcomp_live, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!live, 0)) return;
    tt::ScopedFastWrLock l(live->lock);
    auto &m = live->map;
    auto it = m.find(iface);
    if (it != m.end() && it->second.refs == refs) m.erase(it);
}
template <class T> WINAPI TT_NOSP T *dcomp_live_ref(const void *iface, DCompKind kind)
{
    if (!iface) return NULL;
    DCompLiveMap *live = __atomic_load_n(&s_dcomp_live, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!live, 0)) return NULL;
    tt::ScopedFastRdLock l(live->lock);
    auto &m = live->map;
    auto it = m.find(iface);
    if (it == m.end() || it->second.kind != kind) return NULL;
    LONG *rp = it->second.refs;
    LONG cur = __atomic_load_n(rp, __ATOMIC_ACQUIRE);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(rp, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return static_cast<T *>(it->second.obj);
    }
    return NULL;
}
constexpr HRESULT DXGI_ERROR_INVALID_CALL_ = (HRESULT)0x887A0001;
constexpr HRESULT DXGI_ERROR_NOT_FOUND_ = (HRESULT)0x887A0002;
constexpr HRESULT DXGI_ERROR_FRAME_STATISTICS_DISJOINT_ = (HRESULT)0x887A000B;
constexpr HRESULT DXGI_ERROR_WAS_STILL_DRAWING_ = (HRESULT)0x887A000A;
struct SwapChain;
bool compose_showing(SwapChain *sc, UINT sync, bool nowait);
int clock_monitor();
/* a composition swapchain of a D3D12 command queue (VKD3D-Proton): its buffers are resources of ours on the
 * queue's device; a present copies the current one, on the program's queue, into a window swapchain (made through
 * dxgi.dll for that queue: VKD3D-Proton's) on the window of the target that shows it, at the visual's offset
 * (translations only; transparent only if the swapchain is premultiplied: a copy cannot make an IGNORE one's alpha 1, so
 * that one is opaque in the whole window). Godot 4.4/4.5's D3D12 driver needs it (it has no
 * other path once DirectComposition is there; H2 regression of topic 107). Limit: one D3D12 swapchain per target and
 * nothing else in it (a second window swapchain on the same HWND is refused or takes the surface) */
struct D12 {
    pthread_cond_t busy_cv = PTHREAD_COND_INITIALIZER;   /* guarded by dcomp::lock; serializes d12_present/d12_resize off-lock */
    pthread_t busy_owner = 0;
    uint32_t busy_waiters = 0;
    bool busy = false;
    bool busy_pinned = false;
    void *queue = NULL, *dev = NULL, *alloc[3] = {}, *list = NULL, *fence = NULL, *rtv_heap = NULL;   /* referenced */
    tt::ComBoxNode<tt::IUnknown> *bufs[16] = {};
    uint64_t fv = 0, slot_fv[3] = {}; UINT index = 0, frame = 0; HANDLE ev = NULL;
    tt::ComBoxNode<tt::IUnknown> *win = NULL;
    HWND hwnd = NULL; UINT ww = 0, wh = 0, wfmt = 0; bool wblend = false, warned = false;   /* wfmt/wblend: win's format & alpha */
    uint32_t sent_cs_gen = 0, sent_hdr_gen = 0;
};
void d12_unpin_node(void *p) { if (p && !tt_unwind_ending) static_cast<tt::ComBoxNode<tt::IUnknown> *>(p)->release(); }
void d12_drop_busy(void *p)
{
    if (!p) return;
    D12 *d = static_cast<D12 *>(p);
    tt::PlainLock l(lock);
    if (d->busy) {
        if (d->busy_pinned) { tt_pin_drop(&d->busy_cv); d->busy_pinned = false; }
        d->busy = false;
        d->busy_owner = 0;
        if (d->busy_waiters > 0) pthread_cond_broadcast(&d->busy_cv);
    }
}
void d12_drop_waiter(void *p)
{
    if (!p) return;
    D12 *d = static_cast<D12 *>(p);
    tt::PlainLock l(lock);
    if (d->busy_waiters > 0) d->busy_waiters--;
}
bool d12_busy_enter_locked(D12 *d, bool trylock, tt::UnwindUndo &undo, tt::UnwindUndo &wait_undo)
{
    pthread_t me = pthread_self();
    if (d->busy && (d->busy_pinned ? (tt_pin_count(&d->busy_cv) != 0) : pthread_equal(d->busy_owner, me))) return false;   /* refuse same-fiber re-entry (avoid clobbering cmdlist/TLS/bufs) */
    if (trylock) {
        if (d->busy) return false;
    } else {
        if (d->busy && !tt_process_only_exiter()) {
            d->busy_waiters++;
            wait_undo.held(d);
            do {
                tt_cond_wait_look(&d->busy_cv, &lock);
            } while (d->busy && !tt_process_only_exiter());
            d->busy_waiters--;
            wait_undo.end();
        }
        if (d->busy) return false;
    }
    d->busy_pinned = tt_pin_add(&d->busy_cv);
    d->busy_owner = me;
    d->busy = true;
    undo.held(d);
    return true;
}
struct D12BusyExit {
    D12 *d;
    tt::UnwindUndo &undo;
    D12BusyExit(D12 *x, tt::UnwindUndo &u) : d(x), undo(u) {}
    ~D12BusyExit()
    {
        SysvLock l;
        if (d->busy) {
            if (d->busy_pinned) { tt_pin_drop(&d->busy_cv); d->busy_pinned = false; }
            d->busy = false;
            d->busy_owner = 0;
            if (d->busy_waiters > 0) pthread_cond_broadcast(&d->busy_cv);
        }
        undo.end();
    }
    D12BusyExit(const D12BusyExit &) = delete;
    D12BusyExit &operator=(const D12BusyExit &) = delete;
};
template <class F, class... Args>
auto d12_vf(void *o, int slot, Args &&...args) -> decltype(((F)nullptr)(o, std::forward<Args>(args)...))
{
    return d11_vf<F>(o, slot, std::forward<Args>(args)...);
}
ULONG d12_ref(void *o) { return ref(o); }
ULONG d12_rel(void *o) { return rel(o); }
void d12_free(D12 *d);
/* a swapchain of ours on a window goes: the surface this thread makes next is not ours (vulkan.cpp) */
void rel_chain(void *chain) { rel(chain); tt_vk_blend_next(NULL); }
HRESULT d12_present(SwapChain *sc, UINT sync, UINT flags);
HRESULT d12_resize(SwapChain *sc, UINT count, UINT w, UINT h, UINT fmt, UINT flags);
bool shown_busy(SwapChain *sc);
#define DCOMP_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#define DCOMP_K32(name, ...) DCOMP_API("kernel32", name, __VA_ARGS__)
DWORD k32_wait(HANDLE h, DWORD ms) { static void *p; return ((DWORD (WINAPI *)(HANDLE, DWORD))tt_cached_builtin(&p, "kernel32", "WaitForSingleObject"))(h, ms); }
BOOL k32_release_sem(HANDLE h, LONG n, LONG *prev) { static void *p; return ((BOOL (WINAPI *)(HANDLE, LONG, LONG *))tt_cached_builtin(&p, "kernel32", "ReleaseSemaphore"))(h, n, prev); }
BOOL k32_close(HANDLE h) { static void *p; return ((BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&p, "kernel32", "CloseHandle"))(h); }
BOOL k32_gmhex(DWORD fl, const WCHAR *n, HMODULE *out) { static void *p; return ((BOOL (WINAPI *)(DWORD, const WCHAR *, HMODULE *))tt_cached_builtin(&p, "kernel32", "GetModuleHandleExW"))(fl, n, out); }
void *k32_gpa(HMODULE m, const char *n) { static void *p; return ((void *(WINAPI *)(HMODULE, const char *))tt_cached_builtin(&p, "kernel32", "GetProcAddress"))(m, n); }
BOOL k32_vprot(void *a, size_t n, DWORD np, DWORD *op) { return tt_virtual_protect(a, n, np, op) == 0; }
BOOL k32_freelibrary(HMODULE m) { static void *p; return ((BOOL (WINAPI *)(HMODULE))tt_cached_builtin(&p, "kernel32", "FreeLibrary"))(m); }
bool fmt_composable(UINT f) { return f == 87 /* B8G8R8A8 */ || f == 28 /* R8G8B8A8 */ || f == 10 /* R16G16B16A16_FLOAT */ || f == 24 /* R10G10B10A2 */; }
/* a texture for a swapchain buffer: render target and shader resource (+ unordered access if asked) */
void *sc_texture(void *dev, UINT w, UINT h, UINT fmt, UINT usage)
{
    TexDesc d = { w, h, 1, 1, fmt, 1, 0, 0, 0x20 | 0x8 | (usage & 0x400 /* DXGI_USAGE_UNORDERED_ACCESS */ ? 0x80u : 0u), 0, 0 };
    void *t = NULL;
    if (d11_vf<HRESULT (WINAPI *)(void *, const TexDesc *, const void *, void **)>(dev, DEV_CreateTexture2D, &d, nullptr, &t) < 0) return NULL;
    return t;
}
struct SwapChain final : IDXGISwapChain4_ {
    LONG refs = 1;
    ComNode *dev = NULL;
    void *factory = NULL, *output = NULL;   /* referenced: ID3D11Device (host-pinned), the factory, the restrict-to output */
    ComNode *back = NULL, *front = NULL;    /* ID3D11Texture2D: buffer 0, what was presented last (host-pinned for lock-free COM refs) */
    SrvBox *front_srv = NULL;               /* cached SRV for front (guarded by Lock, invalidated on ResizeBuffers/Release) */
    uint32_t getbuf_gen = 0;                /* under Lock: bumped by GetBuffer so ResizeBuffers detects concurrent buffer borrows */
    SwapDesc1 desc = {};
    UINT presents = 0, latency = 1, src_w = 0, src_h = 0, rotation = 1 /* IDENTITY */, colorspace = 0;
    UINT hdr_type = 0;
    uint8_t hdr_meta[72] = {};
    UINT hdr_meta_size = 0;
    uint32_t cs_gen = 0, hdr_gen = 0;
    M3x2 matrix = { 1, 0, 0, 1, 0, 0 };
    RGBA bg = { 0, 0, 0, 0 };
    HANDLE waitable = NULL;   /* the frame latency semaphore (DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT) */
    int latency_debt = 0;     /* under Lock: permits owed after SetMaximumFrameLatency decrease */
    int64_t gone[3] = {}; UINT unseen = 0;   /* under lock: the refreshes that take the last three presents no window showed */
    D12 *d12 = NULL;          /* made with a D3D12 command queue (dev, back, front: NULL) */
    DcompSurfaceHandleState *bound_handle = NULL;   /* guarded by Lock: bound via IDXGIFactoryMedia */
    struct PrivBox {
        LONG refs = 1;
        tt::IUnknown *u;
        explicit PrivBox(tt::IUnknown *p) : u(p) {}
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
        void unpin()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                tt::IUnknown *p = u;
                delete this;
                if (p && dcomp_vtable_ok(p)) {
                    tt::AppCall app;
                    p->Release();
                }
            }
        }
    };
    struct Priv { GUID g; std::unique_ptr<uint8_t[]> data; size_t size = 0; PrivBox *u = NULL; };
    std::vector<Priv> priv;
    SwapChain() = default;
    ~SwapChain() { dcomp_live_unreg(static_cast<IDXGISwapChain4_ *>(this), &refs); }
    void publish() { dcomp_live_reg(static_cast<IDXGISwapChain4_ *>(this), this, &refs, DCompKind::SwapChain); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    static void destroy(void *p)
    {
        auto *self = static_cast<SwapChain *>(p);
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->priv.empty()) {
            Priv pr = std::move(self->priv.back());
            self->priv.pop_back();
            if (pr.u) pr.u->unpin();
        }
        if (D12 *d12_p = self->d12) { self->d12 = NULL; d12_free(d12_p); }
        if (SrvBox *fs_p = self->front_srv) { self->front_srv = NULL; srv_box_unpin(fs_p); }
        if (ComNode *b_p = self->back) { self->back = NULL; com_unpin(b_p); }
        if (ComNode *f_p = self->front) { self->front = NULL; com_unpin(f_p); }
        if (void *out_p = self->output) { self->output = NULL; rel(out_p); }
        if (void *fac_p = self->factory) { self->factory = NULL; rel(fac_p); }
        if (ComNode *dev_p = self->dev) { self->dev = NULL; com_unpin(dev_p); }
        if (HANDLE w_h = self->waitable) { self->waitable = NULL; k32_close(w_h); }
        retry.end();
        delete self;
    }
    static WINAPI __attribute__((noinline, cold)) void release_zero(SwapChain *self)
    {
        {
            SysvLock l;
            if (self->bound_handle) {
                if (self->bound_handle->sc == self) self->bound_handle->sc = NULL;
                self->bound_handle = NULL;
            }
        }
        dcomp_live_unreg(static_cast<IDXGISwapChain4_ *>(self), &self->refs);
        destroy(self);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) release_zero(this);
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)NULL)) return E_POINTER;
        GUID gid;
        if (!dcomp_read_ref(iid, &gid)) return E_POINTER;
        if (gid == IID_IUnknown || gid == IID_IDXGIObject || gid == IID_IDXGIDeviceSubObject || gid == IID_IDXGISwapChain || gid == IID_IDXGISwapChain1
            || gid == IID_IDXGISwapChain2 || gid == IID_IDXGISwapChain3 || gid == IID_IDXGISwapChain4) {
            AddRef();
            if (!tt_poke(out, static_cast<void *>(static_cast<IDXGISwapChain4_ *>(this)))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    Priv *find(const GUID &g) { for (Priv &p : priv) if (p.g == g) return &p; return NULL; }
    HRESULT WINAPI SetPrivateData(const GUID &g, UINT n, const void *d) override
    {
        GUID gid;
        if (!dcomp_read_ref(g, &gid)) return E_INVALIDARG;
        if (n && !d) return E_INVALIDARG;
        std::unique_ptr<uint8_t[]> buf;
        if (d && n) {
            buf.reset(new (std::nothrow) uint8_t[n]);
            if (!buf) return E_OUTOFMEMORY;
            if (!dcomp_copy_in(buf.get(), d, n)) return E_INVALIDARG;
        }
        PrivBox *old_u = NULL;
        {
            SysvLock l;
            Priv *p = find(gid);
            if (!p && d && !tt::try_vec_grow(priv, priv.size() + 1)) return E_OUTOFMEMORY;
            if (p && p->u) { old_u = p->u; p->u = NULL; }
            if (!d) { if (p) priv.erase(priv.begin() + (p - priv.data())); }
            else {
                if (!p) { priv.push_back({ gid, {}, 0, NULL }); p = &priv.back(); }
                p->data = std::move(buf);
                p->size = n;
            }
        }
        if (old_u) old_u->unpin();
        return S_OK;
    }
    HRESULT WINAPI SetPrivateDataInterface(const GUID &g, tt::IUnknown *u) override
    {
        GUID gid;
        if (!dcomp_read_ref(g, &gid)) return E_INVALIDARG;
        tt::SelfPin<SwapChain> pin(this);
        PrivBox *nb = NULL;
        if (u) {
            if (!dcomp_vtable_ok(u)) return E_INVALIDARG;
            nb = new (std::nothrow) PrivBox(u);
            if (!nb) return E_OUTOFMEMORY;
            tt::UnwindUndo drop_nb(nb, [](void *p) { delete static_cast<PrivBox *>(p); });
            {
                tt::AppCall app;
                u->AddRef();
            }
            drop_nb.end();
        }
        PrivBox *old_u = NULL;
        bool oom = false;
        {
            SysvLock l;
            Priv *p = find(gid);
            if (!p && nb && !tt::try_vec_grow(priv, priv.size() + 1)) {
                oom = true;
            } else {
                if (p && p->u) old_u = p->u;
                if (!nb) { if (p) priv.erase(priv.begin() + (p - priv.data())); }
                else {
                    if (!p) { priv.push_back({ gid, {}, 0, NULL }); p = &priv.back(); }
                    p->data.reset(); p->size = 0; p->u = nb;
                }
            }
        }
        if (oom) { nb->unpin(); return E_OUTOFMEMORY; }
        if (old_u) old_u->unpin();
        return S_OK;
    }
    HRESULT WINAPI GetPrivateData(const GUID &g, UINT *n, void *d) override
    {
        GUID gid;
        if (!dcomp_read_ref(g, &gid)) return E_INVALIDARG;
        UINT cap = 0;
        if (!dcomp_read(n, &cap) || !tt_mem_writable(n, sizeof(UINT))) return E_INVALIDARG;
        UINT need = 0;
        bool found = false, is_u = false, oom = false;
        PrivBox *box = NULL;
        std::unique_ptr<uint8_t[]> bytes;
        {
            SysvLock l;
            Priv *p = find(gid);
            if (p) {
                found = true;
                is_u = p->u != NULL;
                need = is_u ? (UINT)sizeof(void *) : (UINT)p->size;
                if (d && cap >= need) {
                    if (is_u) { box = p->u; box->pin(); }
                    else if (need) {
                        bytes.reset(new (std::nothrow) uint8_t[need]);
                        if (!bytes) oom = true;
                        else memcpy(bytes.get(), p->data.get(), need);
                    }
                }
            }
        }
        if (oom) return E_OUTOFMEMORY;
        if (!found) return tt_poke(n, (UINT)0) ? DXGI_ERROR_NOT_FOUND_ : E_INVALIDARG;
        if (!d) return tt_poke(n, need) ? S_OK : E_INVALIDARG;
        if (cap < need) return tt_poke(n, need) ? (HRESULT)0x887A0003 /* DXGI_ERROR_MORE_DATA */ : E_INVALIDARG;
        if (need && !tt_mem_writable(d, need)) {
            if (box) box->unpin();
            return E_INVALIDARG;
        }
        if (box) {
            tt::UnwindUndo drop_box(box, [](void *p) { static_cast<PrivBox *>(p)->unpin(); });
            tt::IUnknown *u = box->u;
            if (!dcomp_vtable_ok(u)) {
                drop_box.end();
                box->unpin();
                return (HRESULT)0x8000FFFF /* E_UNEXPECTED */;
            }
            {
                tt::AppCall app;
                u->AddRef();
            }
            if (!tt_poke_copy(d, &u, sizeof(void *)) || !tt_poke(n, need)) {
                (void)tt_poke_zero(d, sizeof(void *));
                if (dcomp_vtable_ok(u)) {
                    tt::AppCall app;
                    u->Release();
                }
                drop_box.end();
                box->unpin();
                return E_INVALIDARG;
            }
            drop_box.end();
            box->unpin();
            return S_OK;
        } else {
            if (need && !tt_poke_copy(d, bytes.get(), need)) return E_INVALIDARG;
            if (!tt_poke(n, need)) return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetParent(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL)) return E_INVALIDARG;
        GUID gid;
        if (!dcomp_read_ref(iid, &gid)) return E_INVALIDARG;
        return qi_guest(factory, gid, out);
    }
    HRESULT WINAPI TT_NOSP GetDevice(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL)) return E_INVALIDARG;
        GUID gid;
        if (!dcomp_read_ref(iid, &gid)) return E_INVALIDARG;
        return qi_guest(d12 ? d12->queue : com_ptr(dev), gid, out);
    }   /* (D3D12: the queue, as DXGI answers) */
    /* DO_NOT_WAIT: three presents are queued. Never with a waitable object: the program has taken its count for this frame,
     * and it comes back only with the present (that one waits below, for a refresh at most) */
    bool queue_full(UINT flags)
    {
        if (!(flags & 8 /* DXGI_PRESENT_DO_NOT_WAIT */) || waitable) return false;
        SysvLock l;
        return gone[unseen % 3] > tt_vblank_now();
    }
    /* A present that no window showed (no target, minimized, empty) takes its refreshes all the same, three of them are
     * queued (Windows 11 26100, q1440.pace11c and pace12c.*.composition_without_a_target). */
    void pace_unseen(UINT sync, UINT flags)
    {
        if (!sync) return;
        const int mon = std::max(clock_monitor(), 0);
        tt_vblank_info v;
        int64_t oldest;
        {
            SysvLock l;
            tt_vblank_query(mon, std::max(tt_vblank_now(), gone[(unseen + 2) % 3]), &v);
            oldest = gone[unseen % 3] - v.period_ns / 2;   /* (half: the grid may have moved a little since) */
            gone[unseen++ % 3] = v.last_ns + sync * v.period_ns;
        }
        if ((flags & 8) && !waitable) return;
        for (int64_t now; (now = tt_vblank_now()) < oldest;) tt_vblank_wait(mon, now);
    }
    HRESULT present(UINT sync, UINT flags, const PresentParams *p)
    {
        if (sync > 4) return DXGI_ERROR_INVALID_CALL_;
        /* tearing: only with sync 0 and a swapchain made for it, as DXGI checks (review 107 R-L8) */
        if ((flags & 0x200 /* DXGI_PRESENT_ALLOW_TEARING */) && (sync || !(desc.flags & 0x800 /* DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING */))) return DXGI_ERROR_INVALID_CALL_;
        if (flags & 1 /* DXGI_PRESENT_TEST */) return S_OK;
        RECT dirty_sbo[16];
        tt::UnwindUndo dirty_u((void *)nullptr, [](void *p) { if (p && !tt_unwind_ending) delete static_cast<std::vector<RECT> *>(p); });
        struct DirtyHeap {
            std::vector<RECT> *v = NULL;
            tt::UnwindUndo &u;
            explicit DirtyHeap(tt::UnwindUndo &u_) : u(u_) {}
            void reset() { if (v) { u.held(nullptr); delete v; v = NULL; } }
            ~DirtyHeap() { reset(); }
        } dirty_heap(dirty_u);
        RECT *dirty_ptr = NULL;
        UINT dirty_cnt = 0;
        if (p) {
            PresentParams pp{};
            if (!dcomp_read(p, &pp)) return E_INVALIDARG;
            /* pScrollRect also updates pixels outside pDirtyRects, and >1024 dirty rects would truncate: copy full back */
            if (!pp.scroll && pp.ndirty && pp.ndirty <= 1024u && pp.dirty) {
                dirty_cnt = pp.ndirty;
                if (dirty_cnt <= 16u) dirty_ptr = dirty_sbo;
                else {
                    dirty_heap.v = new (std::nothrow) std::vector<RECT>();
                    if (!dirty_heap.v || !tt::try_vec_grow(*dirty_heap.v, dirty_cnt)) return E_OUTOFMEMORY;
                    dirty_heap.u.held(dirty_heap.v);
                    dirty_heap.v->resize(dirty_cnt);
                    dirty_ptr = dirty_heap.v->data();
                }
                if (!dcomp_copy_in(dirty_ptr, pp.dirty, (size_t)dirty_cnt * sizeof(RECT))) return E_INVALIDARG;
            }
        }
        if (queue_full(flags)) return DXGI_ERROR_WAS_STILL_DRAWING_;
        if (d12) { dirty_heap.reset(); return d12_present(this, sync, flags); }
        bool nowait = flags & 8 /* DXGI_PRESENT_DO_NOT_WAIT */;
        if (nowait && shown_busy(this)) return DXGI_ERROR_WAS_STILL_DRAWING_;   /* a window it is shown in is being presented by another thread: it would wait */
        tt::SelfPin<SwapChain> pin(this);
        ComNode *b = NULL, *f = NULL;
        UINT w = 0, h = 0;
        bool has_prev = false;
        {
            SysvLock l;
            b = com_pin(back);
            f = com_pin(front);
            w = desc.w; h = desc.h;
            has_prev = __atomic_load_n(&presents, __ATOMIC_RELAXED) != 0;
        }
        if (!b || !f) { dirty_heap.reset(); com_unpin(b); com_unpin(f); return DXGI_ERROR_INVALID_CALL_; }
        {
            tt::UnwindUndo b_undo(b, com_unpin_cb), f_undo(f, com_unpin_cb);
            {
                Ctx c(com_ptr(dev));
                void *ctx = c.ctx;
                if (!ctx) {
                    dirty_heap.reset();
                    f_undo.end(); com_unpin(f);
                    b_undo.end(); com_unpin(b);
                    return DXGI_ERROR_INVALID_CALL_;
                }
                /* only what the program says it changed, where it says so; everything at the first present */
                if (dirty_cnt && has_prev) {
                    for (UINT i = 0; i < dirty_cnt; i++) {
                        RECT r = dirty_ptr[i];
                        r.left = std::max(r.left, (LONG)0); r.top = std::max(r.top, (LONG)0);
                        r.right = std::min(r.right, (LONG)w); r.bottom = std::min(r.bottom, (LONG)h);
                        if (r.right <= r.left || r.bottom <= r.top) continue;
                        Box box = { (UINT)r.left, (UINT)r.top, 0, (UINT)r.right, (UINT)r.bottom, 1 };
                        d11_copy_subres(ctx, f->ptr, (UINT)r.left, (UINT)r.top, b->ptr, &box);
                    }
                } else d11_vf<void (WINAPI *)(void *, void *, void *)>(ctx, CTX_CopyResource, f->ptr, b->ptr);
            }
            dirty_heap.reset();
            f_undo.end(); com_unpin(f);
            b_undo.end(); com_unpin(b);
            __atomic_add_fetch(&presents, 1, __ATOMIC_RELAXED);
        }
        if (!compose_showing(this, sync, nowait)) pace_unseen(sync, flags);   /* (a target that turned busy since the check above: composed by its presenter) */
        release_waitable();
        return S_OK;
    }
    HRESULT WINAPI Present(UINT sync, UINT flags) override { return present(sync, flags, NULL); }
    HRESULT WINAPI Present1(UINT sync, UINT flags, const PresentParams *p) override { return present(sync, flags, p); }   /* (NULL: everything, as DXVK takes it) */
    HRESULT WINAPI TT_NOSP GetBuffer(UINT i, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL)) return E_INVALIDARG;
        GUID gid;
        if (!dcomp_read_ref(iid, &gid)) return E_INVALIDARG;
        ComNode *buf = NULL;
        {
            Lock l;
            if (i >= desc.buffers) return DXGI_ERROR_INVALID_CALL_;
            if (d12) {
                buf = d12->bufs[i];   /* D3D12: every buffer, host-pinned off-lock */
                if (!buf) return DXGI_ERROR_INVALID_CALL_;
                buf->pin();
            } else if (!i) {
                buf = back;           /* flip model on D3D11: buffer 0 is the one the program draws into */
                if (!buf) return DXGI_ERROR_INVALID_CALL_;
                buf->pin();
                getbuf_gen++;
            } else return DXGI_ERROR_INVALID_CALL_;
        }
        tt::UnwindUndo drop_buf(buf, com_unpin_cb);
        HRESULT hr = qi_guest(buf->ptr, gid, out);
        drop_buf.end();
        buf->release();
        return hr;
    }
    HRESULT WINAPI SetFullscreenState(BOOL fs, void *) override { return fs ? DXGI_ERROR_INVALID_CALL_ : S_OK; }
    HRESULT WINAPI GetFullscreenState(BOOL *fs, void **output_) override
    {
        if ((fs && !tt_mem_writable(fs, sizeof(*fs))) || (output_ && !tt_mem_writable(output_, sizeof(*output_)))) return E_INVALIDARG;
        if (output_ && !tt_poke(output_, (void *)NULL)) return E_INVALIDARG;
        if (fs && !tt_poke(fs, (BOOL)FALSE)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetDesc(SwapDesc *d) override
    {
        if (!d || !tt_mem_writable(d, sizeof *d)) return E_INVALIDARG;
        SwapDesc out;
        memset(&out, 0, sizeof out);
        {
            Lock l;
            out.mode.w = desc.w;
            out.mode.h = desc.h;
            out.mode.format = desc.format;
            out.count_s = desc.count_s;
            out.quality_s = desc.quality_s;
            out.usage = desc.usage;
            out.buffers = desc.buffers;
            out.window = NULL;
            out.windowed = TRUE;
            out.effect = desc.effect;
            out.flags = desc.flags;
        }
        return tt_poke_copy(d, &out, sizeof out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI ResizeBuffers(UINT count, UINT w, UINT h, UINT fmt, UINT flags) override
    {
        if (count == 1 || count > 16 || (fmt && !fmt_composable(fmt)) || w > 16384 || h > 16384) return DXGI_ERROR_INVALID_CALL_;
        if (d12) return d12_resize(this, count, w, h, fmt, flags);
        tt::SelfPin<SwapChain> pin(this);
        for (;;) {
            UINT nw, nh, nf, usage;
            ComNode *probe = NULL;
            {
                SysvLock l;
                /* the program must have let go of buffer 0 (as DXGI requires) */
                probe = com_pin(back);
                nw = w ? w : desc.w; nh = h ? h : desc.h; nf = fmt ? fmt : desc.format; usage = desc.usage;
            }
            ULONG r = 0;
            if (probe) {
                tt::UnwindUndo probe_undo(probe, com_unpin_cb);
                r = ref(probe->ptr);
                rel(probe->ptr);
                probe_undo.end();
                com_unpin(probe);
            }
            if (r > 2) return DXGI_ERROR_INVALID_CALL_;
            void *br = sc_texture(com_ptr(dev), nw, nh, nf, usage);
            tt::UnwindUndo br_undo(br, d11_rel_unwind);
            void *fr = br ? sc_texture(com_ptr(dev), nw, nh, nf, 0) : NULL;
            br_undo.end();
            if (!br || !fr) { rel(br); rel(fr); return E_OUTOFMEMORY; }
            ComNode *b = com_adopt(br);
            if (!b) { rel(fr); return E_OUTOFMEMORY; }
            tt::UnwindUndo b_undo(b, com_unpin_cb);
            ComNode *f = com_adopt(fr);
            if (!f) { b_undo.end(); com_unpin(b); return E_OUTOFMEMORY; }
            tt::UnwindUndo f_undo(f, com_unpin_cb);
            ComNode *chk = NULL;
            uint32_t g0 = 0;
            {
                SysvLock l;
                chk = com_pin(back);
                g0 = getbuf_gen;
            }
            ULONG r2 = 0;
            if (chk) {
                tt::UnwindUndo chk_undo(chk, com_unpin_cb);
                r2 = ref(chk->ptr);
                rel(chk->ptr);
                chk_undo.end();
            }
            ComNode *old_back = NULL, *old_front = NULL;
            SrvBox *old_front_srv = NULL;
            bool retry = false;
            {
                SysvLock l;
                if (back != chk || getbuf_gen != g0 || nw != (w ? w : desc.w) || nh != (h ? h : desc.h) || nf != (fmt ? fmt : desc.format)) {
                    retry = true;
                } else if (r2 <= 2) {
                    old_back = back; old_front = front;
                    old_front_srv = front_srv; front_srv = NULL;
                    back = b; front = f;
                    b_undo.end(); f_undo.end();
                    desc.w = nw; desc.h = nh; desc.format = nf; if (count) desc.buffers = count;
                    desc.flags = (desc.flags & 0x40 /* FRAME_LATENCY_WAITABLE_OBJECT: fixed at creation */) | (flags & ~0x40u);
                    src_w = nw; src_h = nh;
                    __atomic_store_n(&presents, 0, __ATOMIC_RELAXED);   /* the next present copies everything */
                }
            }
            tt::UnwindUndo ob_undo(old_back, com_unpin_cb), of_undo(old_front, com_unpin_cb), ofs_undo(old_front_srv, srv_box_unpin_cb);
            com_unpin(chk);
            if (retry) { ofs_undo.end(); b_undo.end(); com_unpin(b); f_undo.end(); com_unpin(f); continue; }
            if (r2 > 2) { ofs_undo.end(); b_undo.end(); com_unpin(b); f_undo.end(); com_unpin(f); return DXGI_ERROR_INVALID_CALL_; }
            ofs_undo.end(); srv_box_unpin(old_front_srv);
            ob_undo.end(); com_unpin(old_back);
            of_undo.end(); com_unpin(old_front);
            return S_OK;
        }
    }
    HRESULT WINAPI ResizeTarget(const ModeDesc *) override { return DXGI_ERROR_INVALID_CALL_; }   /* no window */
    HRESULT WINAPI GetContainingOutput(void **out) override
    {
        if (out && (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL))) return E_INVALIDARG;
        return DXGI_ERROR_INVALID_CALL_;
    }
    HRESULT WINAPI TT_NOSP GetFrameStatistics(SwapStats *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(*s))) return E_INVALIDARG;
        SwapStats z{};
        if (!tt_poke_copy(s, &z, sizeof z)) return E_INVALIDARG;
        return DXGI_ERROR_FRAME_STATISTICS_DISJOINT_;
    }
    HRESULT WINAPI GetLastPresentCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_INVALIDARG;
        return tt_poke(n, __atomic_load_n(&presents, __ATOMIC_RELAXED)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetDesc1(SwapDesc1 *d) override
    {
        if (!d || !tt_mem_writable(d, sizeof *d)) return E_INVALIDARG;
        SwapDesc1 out;
        { Lock l; out = desc; }
        return tt_poke_copy(d, &out, sizeof out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetFullscreenDesc(void *) override { return DXGI_ERROR_INVALID_CALL_; }
    HRESULT WINAPI GetHwnd(HWND *h) override
    {
        if (h && (!tt_mem_writable(h, sizeof(*h)) || !tt_poke(h, (HWND)NULL))) return E_INVALIDARG;
        return DXGI_ERROR_INVALID_CALL_;
    }
    HRESULT WINAPI GetCoreWindow(const GUID &, void **out) override
    {
        if (out && (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL))) return E_INVALIDARG;
        return DXGI_ERROR_INVALID_CALL_;
    }
    BOOL WINAPI IsTemporaryMonoSupported() override { return FALSE; }
    HRESULT WINAPI GetRestrictToOutput(void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL)) return E_INVALIDARG;
        tt::SelfPin<SwapChain> pin(this);
        void *o = output;
        if (o) {
            ref(o);
            tt::UnwindUndo o_u(o, d11_rel_unwind);
            if (!tt_poke(out, o)) { o_u.end(); rel(o); return E_INVALIDARG; }
            o_u.end();
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetBackgroundColor(const RGBA *c) override { RGBA col; if (!dcomp_read(c, &col)) return E_INVALIDARG; Lock l; bg = col; return S_OK; }
    HRESULT WINAPI TT_NOSP GetBackgroundColor(RGBA *c) override
    {
        if (!c) return E_INVALIDARG;
        RGBA col;
        { Lock l; col = bg; }
        return tt_poke_copy(c, &col, sizeof col) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetRotation(UINT r) override
    {
        if (r != 1) return DXGI_ERROR_INVALID_CALL_;
        Lock l; rotation = r;
        return S_OK;
    }
    HRESULT WINAPI GetRotation(UINT *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(*r))) return E_INVALIDARG;
        UINT v;
        { Lock l; v = rotation; }
        return tt_poke(r, v) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetSourceSize(UINT w, UINT h) override
    {
        Lock l;
        if (!w || !h || w > desc.w || h > desc.h) return E_INVALIDARG;
        src_w = w; src_h = h;
        return S_OK;
    }
    HRESULT WINAPI GetSourceSize(UINT *w, UINT *h) override
    {
        if (!w || !h || !tt_mem_writable(w, sizeof *w) || !tt_mem_writable(h, sizeof *h)) return E_INVALIDARG;
        UINT sw, sh;
        { Lock l; sw = src_w; sh = src_h; }
        return (tt_poke(w, sw) && tt_poke(h, sh)) ? S_OK : E_INVALIDARG;
    }
    void release_waitable()
    {
        if (!waitable) return;
        SysvLock l;
        if (latency_debt > 0) latency_debt--;
        else k32_release_sem(waitable, 1, NULL);
    }
    HRESULT WINAPI SetMaximumFrameLatency(UINT n) override
    {
        if (!(desc.flags & 0x40)) return DXGI_ERROR_INVALID_CALL_;
        if (!n || n > 16) return E_INVALIDARG;
        Lock l;
        if (n > latency) {
            int add = (int)(n - latency);
            if (latency_debt > 0) {
                int absorb = std::min(add, latency_debt);
                latency_debt -= absorb;
                add -= absorb;
            }
            if (add > 0) k32_release_sem(waitable, add, NULL);
        } else if (n < latency) {
            int drop = (int)(latency - n);
            while (drop > 0 && k32_wait(waitable, 0) == 0) drop--;
            latency_debt += drop;
        }
        latency = n;
        return S_OK;
    }
    HRESULT WINAPI GetMaximumFrameLatency(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_INVALIDARG;
        if (!(desc.flags & 0x40)) return DXGI_ERROR_INVALID_CALL_;
        UINT v;
        { Lock l; v = latency; }
        return tt_poke(n, v) ? S_OK : E_INVALIDARG;
    }
    static HANDLE WINAPI TT_NOSP __attribute__((noinline)) dup_waitable(HANDLE w)
    {
        HANDLE self = (HANDLE)(intptr_t)-1, out = NULL;   /* a handle of the program's own, which it closes */
        if (!tt_duplicate_handle_internal(self, w, self, &out, 0, FALSE, 2 /* DUPLICATE_SAME_ACCESS */)) return NULL;
        return out;
    }
    HANDLE WINAPI TT_NOSP GetFrameLatencyWaitableObject() override
    {
        if (!waitable) return NULL;
        return dup_waitable(waitable);
    }
    HRESULT WINAPI TT_NOSP SetMatrixTransform(const M3x2 *m) override
    {
        M3x2 mat;
        if (!dcomp_read(m, &mat)) return E_INVALIDARG;
        if (!all_finite(&mat.m11, 6) || mat.m12 != 0 || mat.m21 != 0 || mat.m11 <= 0 || mat.m22 <= 0) return E_INVALIDARG;   /* scale and translation only, as documented */
        Lock l; matrix = mat; return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetMatrixTransform(M3x2 *m) override
    {
        if (!m || !tt_mem_writable(m, sizeof *m)) return E_INVALIDARG;
        M3x2 mat;
        { Lock l; mat = matrix; }
        return tt_poke_copy(m, &mat, sizeof mat) ? S_OK : E_INVALIDARG;
    }
    UINT WINAPI GetCurrentBackBufferIndex() override
    {
        if (!d12) return 0;
        Lock l;
        return d12->index;
    }
    HRESULT WINAPI TT_NOSP CheckColorSpaceSupport(UINT cs, UINT *support) override
    {
        if (!support || !tt_mem_writable(support, sizeof *support)) return E_INVALIDARG;
        UINT fmt;
        { Lock l; fmt = desc.format; }
        UINT flags = 0;
        if (cs == 0 /* RGB_FULL_G22_NONE_P709 */) {
            flags = 1u /* DXGI_SWAP_CHAIN_COLOR_SPACE_SUPPORT_FLAG_PRESENT */;
        } else if (cs == 1 /* RGB_FULL_G10_NONE_P709 (scRGB) */ && fmt == 10 /* R16G16B16A16_FLOAT */) {
            tt_display_hdr_info hi; tt_display_monitor_hdr(0, &hi);
            flags = 1u | (hi.hdr_enabled ? 2u /* OVERLAY_PRESENT */ : 0u);
        } else if (cs == 12 /* RGB_FULL_G2084_NONE_P2020 (HDR10) */ &&
                   (fmt == 24 /* R10G10B10A2_UNORM */ || fmt == 10 /* R16G16B16A16_FLOAT */)) {
            tt_display_hdr_info hi; tt_display_monitor_hdr(0, &hi);
            flags = 1u | (hi.hdr_enabled ? 2u : 0u);
        }
        return tt_poke(support, flags) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP SetColorSpace1(UINT cs) override
    {
        UINT s = 0;
        CheckColorSpaceSupport(cs, &s);
        if (!s) return E_INVALIDARG;
        { Lock l; colorspace = cs; cs_gen++; }
        return S_OK;
    }
    HRESULT WINAPI ResizeBuffers1(UINT count, UINT w, UINT h, UINT fmt, UINT flags, const UINT *, tt::IUnknown *const *) override { return ResizeBuffers(count, w, h, fmt, flags); }
    HRESULT WINAPI TT_NOSP SetHDRMetaData(UINT type, UINT size, void *data) override
    {
        if (type == 0 /* DXGI_HDR_METADATA_TYPE_NONE */) {
            if (size != 0 || data != NULL) return E_INVALIDARG;
            Lock l; hdr_type = 0; hdr_meta_size = 0; hdr_gen++;
            return S_OK;
        }
        UINT need = (type == 1 /* HDR10 */) ? 28u : (type == 2 /* HDR10PLUS */) ? 72u : 0u;
        uint8_t tmp[72] = {};
        if (!need || !data || size < need || !dcomp_copy_in(tmp, data, need)) return E_INVALIDARG;
        { Lock l; hdr_type = type; hdr_meta_size = need; memcpy(hdr_meta, tmp, need); hdr_gen++; }
        return S_OK;
    }
};
SwapChain *as_swapchain_ref(tt::IUnknown *p) { return dcomp_live_ref<SwapChain>(p, DCompKind::SwapChain); }
/* ------------------------------------------------------------------ D3D12 (see D12) */
TT_GUID(IID_ID3D12CommandQueue, 0x0ec870a6, 0x5d7e, 0x4c22, 0x8c, 0xfc, 0x5b, 0xaa, 0xe0, 0x76, 0x16, 0xed);
TT_GUID(IID_ID3D12Device, 0x189819f1, 0x1db6, 0x4b57, 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7);
TT_GUID(IID_ID3D12Resource, 0x696442be, 0xa72e, 0x4059, 0xbc, 0x79, 0x5b, 0x5c, 0x98, 0x04, 0x0f, 0xad);
TT_GUID(IID_ID3D12CommandAllocator, 0x6102dee4, 0xaf59, 0x4b09, 0xb9, 0x99, 0xb4, 0x4d, 0x73, 0xf0, 0x9b, 0x24);
TT_GUID(IID_ID3D12GraphicsCommandList, 0x5b160d0f, 0xac1b, 0x4185, 0x8b, 0xa8, 0xb3, 0xae, 0x42, 0xa5, 0xa4, 0x55);
TT_GUID(IID_ID3D12Fence, 0x0a753dcf, 0xc4d8, 0x4b91, 0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76);
TT_GUID(IID_ID3D12DescriptorHeap, 0x8efb471d, 0x616c, 0x4f49, 0x90, 0xf7, 0x12, 0x7b, 0xb7, 0x63, 0xfa, 0x51);
/* vtable slots (d3d12.h, checked against mingw's headers) */
enum { Q_GetDevice = 7, Q_ExecuteCommandLists = 10, Q_Signal = 14, D12_CreateCommandAllocator = 9, D12_CreateCommandList = 12,
       D12_CreateDescriptorHeap = 14, D12_CreateRenderTargetView = 20, D12_CreateCommittedResource = 27, D12_CreateFence = 36,
       DH_GetCPUDescriptorHandleForHeapStart = 9, CL_Close = 9, CL_Reset = 10, CL_CopyTextureRegion = 16,
       CL_ResourceBarrier = 26, CL_ClearRenderTargetView = 48, CA_Reset = 8, FN_GetCompletedValue = 8, FN_SetEventOnCompletion = 9,
       SC3_GetCurrentBackBufferIndex = 36, SC3_SetColorSpace1 = 38, SC4_SetHDRMetaData = 40 };
struct HeapProps { UINT type, cpu_page, pool, creation_mask, visible_mask; };
struct ResDesc { UINT dim; alignas(8) uint64_t align; alignas(8) uint64_t width; UINT height; uint16_t depth, mips; UINT format, count, quality, layout, flags; };
struct Barrier { UINT type, flags; void *res; UINT sub, before, after; };
struct CopyLoc { void *res; UINT type; alignas(8) UINT sub; UINT pad[7]; };
struct DescHeapDesc { UINT type, num, flags, mask; };
struct CpuDescHandle { SIZE_T ptr; };
static_assert(sizeof(ResDesc) == 56 && sizeof(HeapProps) == 20 && sizeof(DescHeapDesc) == 16 &&
              sizeof(Barrier) == (sizeof(void *) == 8 ? 32 : 24) && sizeof(CopyLoc) == (sizeof(void *) == 8 ? 48 : 40));
enum { RS_PRESENT = 0, RS_RENDER_TARGET = 0x4, RS_COPY_DEST = 0x400, RS_COPY_SOURCE = 0x800 };
int d12_fail_at = -1;   /* test hook: the next d12_buffers fails at this buffer */
bool d12_make_buffers(void *dev, UINT n, UINT w, UINT h, UINT fmt, UINT usage, tt::ComBoxNode<tt::IUnknown> *out[16])
{
    for (UINT i = 0; i < 16; i++) out[i] = NULL;
    if (n > 16) return false;
    tt::CallRefs nrefs;
    void *fail_res = NULL;
    bool ok = true;
    {
        struct D12BufScratch { HeapProps hp; ResDesc rd; GUID iid; void *res; };
        tt::GuestScratch<D12BufScratch> sc;
        if (!sc) return false;
        tt::UnwindUndo sc_u(sc.heap ? (void *)sc.get() : nullptr, dcomp_heap_free_unwind);
        sc->hp = { 1 /* DEFAULT */, 0, 0, 0, 0 };
        sc->rd = { 3 /* TEXTURE2D */, 0, w, h, 1, 1, fmt, 1, 0, 0, 1u /* ALLOW_RENDER_TARGET */ | (usage & 0x400 ? 4u : 0u) };
        sc->iid = IID_ID3D12Resource;
        for (UINT i = 0; i < n; i++) {
            sc->res = NULL;
            HRESULT hr = d12_vf<HRESULT (WINAPI *)(void *, const HeapProps *, UINT, const ResDesc *, UINT, const void *, const GUID *, void **)>(
                dev, D12_CreateCommittedResource, &sc->hp, 0, &sc->rd, RS_PRESENT, nullptr, &sc->iid, &sc->res);
            void *res = sc->res;
            bool fail_hook = ((int)i == __atomic_load_n(&d12_fail_at, __ATOMIC_RELAXED) &&
                              __atomic_exchange_n(&d12_fail_at, -1, __ATOMIC_RELAXED) == (int)i);
            if (hr < 0 || !res || fail_hook) {
                fail_res = res;
                ok = false;
                break;
            }
            auto *node = tt::ComBoxNode<tt::IUnknown>::adopt(static_cast<tt::IUnknown *>(res));
            if (!node) {
                ok = false;
                break;
            }
            nrefs.hold(node, d12_unpin_node);
            out[i] = node;
        }
        sc_u.end();
    }
    if (!ok) {
        d12_rel(fail_res);
        for (UINT j = 0; j < 16; j++) out[j] = NULL;   /* none or all: nrefs releases all prior nodes */
        return false;
    }
    for (UINT i = 0; i < n; i++) nrefs.give(out[i]);
    return true;
}
bool d12_buffers(SwapChain *sc)
{
    return d12_make_buffers(sc->d12->dev, sc->desc.buffers, sc->desc.w, sc->desc.h, sc->desc.format, sc->desc.usage, sc->d12->bufs);
}
bool d12_init(SwapChain *sc)
{
    D12 *d = sc->d12;
    {
        struct D12InitScratch { GUID iid; DescHeapDesc hd; void *out; };
        tt::GuestScratch<D12InitScratch> gs;
        if (!gs) return false;
        tt::UnwindUndo gs_u(gs.heap ? (void *)gs.get() : nullptr, dcomp_heap_free_unwind);
        gs->iid = IID_ID3D12Device; gs->out = NULL;
        if (d12_vf<HRESULT (WINAPI *)(void *, const GUID *, void **)>(d->queue, Q_GetDevice, &gs->iid, &gs->out) < 0 || !gs->out) { d->dev = NULL; gs_u.end(); return false; }
        d->dev = gs->out;
        gs->iid = IID_ID3D12Fence; gs->out = NULL;
        if (d12_vf<HRESULT (WINAPI *)(void *, uint64_t, UINT, const GUID *, void **)>(d->dev, D12_CreateFence, 0, 0, &gs->iid, &gs->out) < 0) { d->fence = NULL; gs_u.end(); return false; }
        d->fence = gs->out;
        gs->iid = IID_ID3D12CommandAllocator;
        for (void *&a : d->alloc) {
            gs->out = NULL;
            if (d12_vf<HRESULT (WINAPI *)(void *, UINT, const GUID *, void **)>(d->dev, D12_CreateCommandAllocator, 0 /* DIRECT */, &gs->iid, &gs->out) < 0) { a = NULL; gs_u.end(); return false; }
            a = gs->out;
        }
        gs->iid = IID_ID3D12GraphicsCommandList; gs->out = NULL;
        if (d12_vf<HRESULT (WINAPI *)(void *, UINT, UINT, void *, void *, const GUID *, void **)>(d->dev, D12_CreateCommandList, 0, 0, d->alloc[0], nullptr, &gs->iid, &gs->out) < 0) { d->list = NULL; gs_u.end(); return false; }
        d->list = gs->out;
        d12_vf<HRESULT (WINAPI *)(void *)>(d->list, CL_Close);
        gs->hd = { 2 /* RTV */, 1, 0, 0 }; gs->iid = IID_ID3D12DescriptorHeap; gs->out = NULL;
        if (d12_vf<HRESULT (WINAPI *)(void *, const DescHeapDesc *, const GUID *, void **)>(d->dev, D12_CreateDescriptorHeap, &gs->hd, &gs->iid, &gs->out) < 0) d->rtv_heap = NULL;
        else d->rtv_heap = gs->out;
        gs_u.end();
    }
    d->ev = DCOMP_K32("CreateEventW", HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))(NULL, FALSE, FALSE, NULL);
    return d->ev && d12_buffers(sc);
}
/* the queue is done with our copies up to value v */
void d12_wait(D12 *d, uint64_t v)
{
    if (!d->fence || !v || d12_vf<uint64_t (WINAPI *)(void *)>(d->fence, FN_GetCompletedValue) >= v) return;
    if (d12_vf<HRESULT (WINAPI *)(void *, uint64_t, HANDLE)>(d->fence, FN_SetEventOnCompletion, v, d->ev) >= 0) {
        tt::AppCall app;
        k32_wait(d->ev, 5000);
    }
}
static void d12_free_cb(void *p)
{
    auto *d = static_cast<D12 *>(p);
    tt::UnwindUndo retry(d, d12_free_cb, false, true);
    for (auto *&b : d->bufs) { if (auto *bn = b) { b = NULL; d12_unpin_node(bn); } }
    for (void *&a : d->alloc) { if (void *ap = a) { a = NULL; d12_rel(ap); } }
    if (void *h = d->rtv_heap) { d->rtv_heap = NULL; d12_rel(h); }
    if (void *l = d->list) { d->list = NULL; d12_rel(l); }
    if (auto *w = d->win) { d->win = NULL; tt_vk_blend_next(NULL); d12_unpin_node(w); }
    if (void *f = d->fence) { d->fence = NULL; d12_rel(f); }
    if (void *dv = d->dev) { d->dev = NULL; d12_rel(dv); }
    if (void *q = d->queue) { d->queue = NULL; d12_rel(q); }
    if (HANDLE e = d->ev) { d->ev = NULL; k32_close(e); }
    retry.end();
    pthread_cond_destroy(&d->busy_cv);
    delete d;
}
void d12_free(D12 *d)
{
    tt::UnwindUndo cont(d, d12_free_cb, false, true);
    d12_wait(d, d->fv);
    cont.end();
    d12_free_cb(d);
}
HRESULT d12_resize(SwapChain *sc, UINT count, UINT w, UINT h, UINT fmt, UINT flags)
{
    D12 *d = sc->d12;
    tt::UnwindUndo busy_undo((void *)nullptr, d12_drop_busy, true);
    tt::UnwindUndo wait_undo((void *)nullptr, d12_drop_waiter, true);
    uint64_t fv = 0;
    {
        SysvLock l;
        if (!d12_busy_enter_locked(d, false, busy_undo, wait_undo)) return DXGI_ERROR_WAS_STILL_DRAWING_;
        fv = d->fv;
    }
    D12BusyExit busy_exit(d, busy_undo);
    d12_wait(d, fv);   /* (up to 5 s: off all locks) */
    bool busy = false;
    for (UINT i = 0; i < 16; i++) {
        tt::ComBoxNode<tt::IUnknown> *b = NULL;
        {
            SysvLock l;
            if (i >= sc->desc.buffers) break;
            b = d->bufs[i];
            if (b) b->pin();
        }
        if (!b) continue;
        tt::UnwindUndo drop_b(b, d12_unpin_node);
        ULONG r = d12_ref(b->ptr);
        if (r) d12_rel(b->ptr);
        drop_b.end();
        b->release();
        if (r > 2) { busy = true; break; }   /* the program must have let go of them */
    }
    if (busy) return DXGI_ERROR_INVALID_CALL_;
    tt::ComBoxNode<tt::IUnknown> *old_bufs[16] = {};
    UINT nb = 0, nw = 0, nh = 0, nf = 0, usage = 0;
    {
        SysvLock l;
        for (UINT i = 0; i < 16; i++) { old_bufs[i] = d->bufs[i]; d->bufs[i] = NULL; }
        if (count) sc->desc.buffers = count;
        if (w) sc->desc.w = w;
        if (h) sc->desc.h = h;
        if (fmt) sc->desc.format = fmt;
        sc->desc.flags = (sc->desc.flags & 0x40) | (flags & ~0x40u);
        sc->src_w = sc->desc.w; sc->src_h = sc->desc.h;
        d->index = 0;
        nb = sc->desc.buffers; nw = sc->desc.w; nh = sc->desc.h; nf = sc->desc.format; usage = sc->desc.usage;
    }
    {
        tt::CallRefs old_refs;
        for (auto *b : old_bufs) if (b) old_refs.hold(b, d12_unpin_node);
    }
    tt::ComBoxNode<tt::IUnknown> *nbufs[16] = {};
    if (!d12_make_buffers(d->dev, nb, nw, nh, nf, usage, nbufs)) return E_OUTOFMEMORY;
    {
        SysvLock l;
        for (UINT i = 0; i < nb; i++) d->bufs[i] = nbufs[i];
    }
    return S_OK;
}
typedef HRESULT (WINAPI *create_for_composition_t)(void *, tt::IUnknown *, const SwapDesc1 *, void *, void **);
typedef HRESULT (WINAPI *factory_qi_t)(void *, const GUID &, void **);
create_for_composition_t dxvk_create_for_composition;   /* DXVK's own entry (for devices that are not D3D11) */
factory_qi_t dxvk_factory_qi;
enum { FAC_QueryInterface = 0, FAC_CreateSwapChainForComposition = 24 };
TT_GUID(IID_IDXGIFactoryMedia, 0x41e7d1f2, 0xa591, 0x4f7b, 0xa2, 0xe5, 0xfa, 0x9c, 0x84, 0x3e, 0x1c, 0x12);
HRESULT WINAPI hk_create_for_composition(void *factory, tt::IUnknown *device, const SwapDesc1 *d, void *output, void **out);
static void safe_rel(void *o);
struct FactoryMedia final : IDXGIFactoryMedia_ {
    LONG refs = 1;
    void *factory;
    explicit FactoryMedia(void *f) : factory(f) {}
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_zero(FactoryMedia *self)
    {
        void *f = self->factory;
        delete self;
        if (f) { tt::AppCall app; rel(f); }
    }
    [[gnu::noinline, gnu::cold]] static HRESULT WINAPI qi_delegate_cold(FactoryMedia *self, const GUID *iid, void **out)
    {
        /* Delegate IID_IUnknown and all other interfaces to the wrapped DXGI factory for COM identity. */
        factory_qi_t q = __atomic_load_n(&dxvk_factory_qi, __ATOMIC_ACQUIRE);
        if (!q || !self->factory) return E_NOINTERFACE;
        tt::AppCall app;
        return q(self->factory, *iid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_zero(this);
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL)) return E_POINTER;
        GUID gid;
        if (!dcomp_read_ref(iid, &gid)) return E_POINTER;
        if (gid == IID_IDXGIFactoryMedia) {
            AddRef();
            if (!tt_poke(out, static_cast<void *>(static_cast<IDXGIFactoryMedia_ *>(this)))) {
                Release();
                return E_POINTER;
            }
            return S_OK;
        }
        return qi_delegate_cold(this, &iid, out);
    }
    HRESULT WINAPI CreateSwapChainForCompositionSurfaceHandle(tt::IUnknown *device, HANDLE hSurface, const SwapDesc1 *d, void *output, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL)) return DXGI_ERROR_INVALID_CALL_;
        tt::RetireObjPin obj_pin;
        DcompSurfaceHandleState *st = NULL;
        if (hSurface) {
            tt::Ref obj = tt::handle(hSurface, TT_OBJ_CUSTOM);
            if (!obj || obj->u.custom.kind != DCOMP_SURFACE_HANDLE_KIND || !obj->u.custom.data)
                return (HRESULT)0x80070006;   /* E_HANDLE */
            st = (DcompSurfaceHandleState *)obj->u.custom.data;
            if (!(st->access & COMPOSITIONOBJECT_WRITE_)) return E_ACCESSDENIED_;
            tt::NoStop ns;
            obj_pin.adopt_under_nostop(obj);
        }
        tt::UnwindUndo sc_u(nullptr, [](void *p) { if (p && !tt_unwind_ending) safe_rel(p); });
        void *sc_out = NULL;
        HRESULT hr = hk_create_for_composition(factory, device, d, output, &sc_out);
        if (hr >= 0 && sc_out) sc_u.held(sc_out);
        if (hr >= 0 && st && sc_out) {
            SwapChain *sc = as_swapchain_ref(static_cast<tt::IUnknown *>(sc_out));
            if (sc) {
                {
                    SysvLock l;
                    if (st->sc && st->sc != sc && st->sc->bound_handle == st) st->sc->bound_handle = NULL;
                    if (sc->bound_handle && sc->bound_handle != st && sc->bound_handle->sc == sc) sc->bound_handle->sc = NULL;
                    st->sc = sc;
                    sc->bound_handle = st;
                }
                sc->Release();
            }
        }
        if (hr >= 0 && sc_out && !tt_probe_poke_copy(out, &sc_out, sizeof(sc_out))) {
            sc_u.end();
            safe_rel(sc_out);
            obj_pin.reset();
            return E_INVALIDARG;
        }
        sc_u.end();
        obj_pin.reset();
        return hr;
    }
    HRESULT WINAPI CreateDecodeSwapChainForCompositionSurfaceHandle(tt::IUnknown *, HANDLE, const void *, void *, void *, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL)) return E_POINTER;
        return E_NOTIMPL;
    }
};
HRESULT WINAPI hk_factory_qi(void *factory, const GUID &iid, void **out)
{
    GUID gid;
    if (dcomp_read_ref(iid, &gid) && gid == IID_IDXGIFactoryMedia) {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL)) return E_POINTER;
        FactoryMedia *fm = new (std::nothrow) FactoryMedia(nullptr);
        if (!fm) return E_OUTOFMEMORY;
        tt::UnwindUndo fm_u(fm, [](void *p) { if (p && !tt_unwind_ending) static_cast<FactoryMedia *>(p)->Release(); });
        if (factory) {
            ref(factory);
            fm->factory = factory;
        }
        if (!tt_poke(out, static_cast<void *>(static_cast<IDXGIFactoryMedia_ *>(fm)))) {
            fm_u.end();
            fm->Release();
            return E_POINTER;
        }
        fm_u.end();
        return S_OK;
    }
    factory_qi_t q = __atomic_load_n(&dxvk_factory_qi, __ATOMIC_ACQUIRE);
    if (!q) return E_NOINTERFACE;
    tt::AppCall app;
    return q(factory, iid, out);
}
HRESULT WINAPI hk_create_for_composition(void *factory, tt::IUnknown *device, const SwapDesc1 *d, void *output, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL)) return DXGI_ERROR_INVALID_CALL_;
    if (!device || !d) return DXGI_ERROR_INVALID_CALL_;
    SwapDesc1 desc = {};
    if (!dcomp_read(d, &desc)) return DXGI_ERROR_INVALID_CALL_;
    if (!dcomp_vtable_ok(device)) return DXGI_ERROR_INVALID_CALL_;
    void *d3d = NULL, *queue = NULL;
    if ((qi_guest(device, IID_ID3D11Device, &d3d) < 0 || !d3d) && (qi_guest(device, IID_ID3D12CommandQueue, &queue) < 0 || !queue)) {
        tt::AppCall app;
        return dxvk_create_for_composition(factory, device, d, output, out);   /* neither: DXGI's answer */
    }
    tt::UnwindUndo dev_undo(d3d ? d3d : queue, d11_rel_unwind);
    /* as DXGI checks a composition swapchain: flip model, stretch, 2-16 buffers, a size, no multisampling */
    bool ok = (desc.effect == 3 /* FLIP_SEQUENTIAL */ || desc.effect == 4 /* FLIP_DISCARD */) && desc.scaling == 0 /* STRETCH */
        && desc.buffers >= 2 && desc.buffers <= 16 && desc.w && desc.h && desc.w <= 16384 && desc.h <= 16384 && desc.count_s == 1 && !desc.quality_s
        && !desc.stereo && desc.alpha != 2 /* STRAIGHT */ && desc.alpha <= 3 && fmt_composable(desc.format);
    if (!ok) { dev_undo.end(); rel(d3d); rel(queue); TT_TRACE("dcomp: CreateSwapChainForComposition %ux%u format %u effect %u buffers %u refused\n", desc.w, desc.h, desc.format, desc.effect, desc.buffers); return DXGI_ERROR_INVALID_CALL_; }
    if (output && !dcomp_vtable_ok(output)) { dev_undo.end(); rel(d3d); rel(queue); return DXGI_ERROR_INVALID_CALL_; }
    SwapChain *sc = new (std::nothrow) SwapChain();
    if (!sc) { dev_undo.end(); rel(d3d); rel(queue); return E_OUTOFMEMORY; }
    tt::UnwindUndo sc_undo(sc, [](void *p) { if (p && !tt_unwind_ending) static_cast<SwapChain *>(p)->Release(); });
    if (d3d) {
        dev_undo.end();
        sc->dev = com_adopt(d3d);
        if (!sc->dev) { sc_undo.end(); sc->Release(); return E_OUTOFMEMORY; }
    }
    sc->desc = desc; sc->src_w = desc.w; sc->src_h = desc.h;
    if (factory) { ref(factory); sc->factory = factory; }
    if (output) { ref(output); sc->output = output; }
    if (queue) {
        sc->d12 = new (std::nothrow) D12();
        if (!sc->d12) { dev_undo.end(); rel(queue); sc_undo.end(); sc->Release(); return E_OUTOFMEMORY; }
        dev_undo.end();
        sc->d12->queue = queue;
        if (!d12_init(sc)) { sc_undo.end(); sc->Release(); return E_OUTOFMEMORY; }
    } else {
        void *br = sc_texture(com_ptr(sc->dev), desc.w, desc.h, desc.format, desc.usage);
        if (br) sc->back = com_adopt(br);
        void *fr = sc->back ? sc_texture(com_ptr(sc->dev), desc.w, desc.h, desc.format, 0) : NULL;
        if (fr) sc->front = com_adopt(fr);
        if (!sc->back || !sc->front) { sc_undo.end(); sc->Release(); return E_OUTOFMEMORY; }
    }
    if (desc.flags & 0x40) sc->waitable = DCOMP_K32("CreateSemaphoreW", HANDLE (WINAPI *)(void *, LONG, LONG, const WCHAR *))(NULL, 1, 16, NULL);
    if ((desc.flags & 0x40) && !sc->waitable) { sc_undo.end(); sc->Release(); return E_OUTOFMEMORY; }
    sc->publish();
    if (!tt_poke(out, static_cast<void *>(static_cast<IDXGISwapChain4_ *>(sc)))) {
        sc_undo.end();
        sc->Release();
        return E_INVALIDARG;
    }
    sc_undo.end();
    TT_TRACE("dcomp: composition swapchain %p %ux%u format %u alpha mode %u\n", (void *)sc, desc.w, desc.h, desc.format, desc.alpha);
    return S_OK;
}
/* our entry in the factory class's vtable of the loaded dxgi.dll (once per process; the vtable is the class's,
 * so factories made before and after get it). Only when the entry lies in that dxgi.dll (DXVK): a factory of
 * something else (a wrapper, an overlay) is left alone. */
pthread_mutex_t hook_lock = PTHREAD_MUTEX_INITIALIZER;   /* the entry: replaced once */
bool hook_looked;   /* a look is over: no other one */
static void safe_rel(void *o)
{
    void **v = NULL, *rfn = NULL;
    if (o && tt_peek_ptr(o, (void **)&v) && v && tt_peek_ptr(&v[2], &rfn) && tt_code_callable(rfn)) {
        tt::AppCall app;
        ((ULONG (WINAPI *)(void *))rfn)(o);
    }
}
void install_factory_hook(void)
{
    HMODULE m = DCOMP_K32("LoadLibraryW", HMODULE (WINAPI *)(const WCHAR *))((const WCHAR *)u"dxgi.dll");
    if (!m) return;
    void *create = DCOMP_K32("GetProcAddress", void *(WINAPI *)(HMODULE, const char *))(m, "CreateDXGIFactory1");
    if (!create || !tt_code_callable(create)) { TT_TRACE("dcomp: no IDXGIFactory2: composition swapchains are DXGI's\n"); return; }
    void *f = NULL;
    HRESULT hr = E_FAIL;
    {
        struct FactoryArgs { GUID iid; void *f; };
        tt::GuestScratch<FactoryArgs> args;
        if (!args) return;
        args->iid = IID_IDXGIFactory2;
        args->f = NULL;
        tt::UnwindUndo args_undo(args.heap ? (void *)args.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        {
            tt::AppCall app;
            hr = ((HRESULT (WINAPI *)(const GUID *, void **))create)(&args->iid, &args->f);
        }
        f = args->f;
    }
    if (hr < 0 || !f) { TT_TRACE("dcomp: no IDXGIFactory2: composition swapchains are DXGI's\n"); return; }
    void **vt = NULL;
    void *fn = NULL, *qfn = NULL;
    if (!tt_peek_ptr(f, (void **)&vt) || !vt ||
        !tt_peek_ptr(&vt[FAC_CreateSwapChainForComposition], &fn) ||
        !tt_peek_ptr(&vt[FAC_QueryInterface], &qfn)) { safe_rel(f); return; }
    bool own_factory = tt::with_module_by_addr(create, [vt, fn, qfn](tt_module *dm) {
        if (!dm) return false;
        if (tt::find_module_by_addr_locked(vt) == dm &&
            tt::find_module_by_addr_locked(fn) == dm &&
            tt::find_module_by_addr_locked(qfn) == dm)
            return true;
        return dm->builtin &&
               ::tt_d3d_native_owns_vtable_slot(dm->name, &vt[FAC_CreateSwapChainForComposition], fn) &&
               ::tt_d3d_native_owns_vtable_slot(dm->name, &vt[FAC_QueryInterface], qfn);
    });
    if (own_factory) {
        DWORD old = 0;
        tt::SysvScopedLock l(hook_lock);
        void *cur = NULL;
        if (!dxvk_create_for_composition && tt_peek_ptr(&vt[FAC_CreateSwapChainForComposition], &cur) && cur == fn &&
            k32_vprot(&vt[FAC_CreateSwapChainForComposition], sizeof(void *), 0x04 /* PAGE_READWRITE */, &old)) {
            dxvk_create_for_composition = (create_for_composition_t)fn;
            tt_poke<true>(&vt[FAC_CreateSwapChainForComposition], (void *)hk_create_for_composition);
            k32_vprot(&vt[FAC_CreateSwapChainForComposition], sizeof(void *), old, &old);
            TT_TRACE("dcomp: composition swapchains made here (dxgi factory vtable %p)\n", (void *)vt);
        }
        if (!dxvk_factory_qi && tt_peek_ptr(&vt[FAC_QueryInterface], &cur) && cur == qfn &&
            k32_vprot(&vt[FAC_QueryInterface], sizeof(void *), 0x04 /* PAGE_READWRITE */, &old)) {
            __atomic_store_n(&dxvk_factory_qi, (factory_qi_t)qfn, __ATOMIC_RELEASE);
            tt_poke<true>(&vt[FAC_QueryInterface], (void *)hk_factory_qi);
            k32_vprot(&vt[FAC_QueryInterface], sizeof(void *), old, &old);
        }
    } else TT_TRACE("dcomp: the DXGI factory is not dxgi.dll's own: composition swapchains are its own\n");
    safe_rel(f);
}
/* No pthread_once: LoadLibrary takes the loader lock, and dxgi.dll (a wrapper, an overlay) may call anything, also us. Bugs: a
 * thread that held the loader lock waited here for the one that waited for that lock; a device made by dxgi.dll waited for
 * itself. Two threads that come at once both look. */
void factory_hook(void)
{
    static tt::FiberVal<bool> looking;
    if (__builtin_expect(__atomic_load_n(&hook_looked, __ATOMIC_ACQUIRE), 1) || looking.get()) return;
    tt::UnwindUndo left(nullptr, [](void *p) { if (p) looking.set(false); });   /* an exception of dxgi.dll */
    if (looking.set(true)) left.held((void *)1);
    install_factory_hook();
    looking.set(false);
    __atomic_store_n(&hook_looked, true, __ATOMIC_RELEASE);
}

/* D9-1 / PIC-6 (RUN30 part KP): record whether a DXVK D3D9/D3D11 swapchain on an HWND uses a
 * bit-block swap effect (alpha composites on glass) vs flip model (always opaque). Installed
 * lazily ONLY after a window enables DWM glass and only for already-loaded dxgi.dll / d3d9.dll. */
struct DxgiSwapDesc {
    UINT w, h, rate_n, rate_d, fmt, scanline, scaling;
    UINT sample_count, sample_qual;
    UINT usage, count;
    HWND hwnd;
    BOOL windowed;
    UINT swap_effect;
    UINT flags;
};
struct D3DPresentParams {
    UINT w, h, fmt, count, ms_type;
    DWORD ms_qual;
    UINT swap_effect;
    HWND device_window;
    BOOL windowed;
    BOOL auto_ds;
    UINT ds_fmt;
    DWORD flags;
    UINT rate, interval;
};
struct D3DCreationParams {
    UINT adapter, dev_type;
    HWND focus_window;
    DWORD behavior;
};
#ifdef __x86_64__
static_assert(sizeof(DxgiSwapDesc) == 72 && offsetof(DxgiSwapDesc, hwnd) == 48 && offsetof(DxgiSwapDesc, swap_effect) == 60);
static_assert(sizeof(D3DPresentParams) == 64 && offsetof(D3DPresentParams, swap_effect) == 24 && offsetof(D3DPresentParams, device_window) == 32);
static_assert(sizeof(D3DCreationParams) == 24 && offsetof(D3DCreationParams, focus_window) == 8);
#else
static_assert(sizeof(DxgiSwapDesc) == 60 && offsetof(DxgiSwapDesc, hwnd) == 44 && offsetof(DxgiSwapDesc, swap_effect) == 52);
static_assert(sizeof(D3DPresentParams) == 56 && offsetof(D3DPresentParams, swap_effect) == 24 && offsetof(D3DPresentParams, device_window) == 28);
static_assert(sizeof(D3DCreationParams) == 16 && offsetof(D3DCreationParams, focus_window) == 8);
#endif

enum {
    FAC_CreateSwapChain = 10,
    D3D9_CreateDevice = 16, D3D9EX_CreateDeviceEx = 20,
    D3D9DEV_GetCreationParameters = 9, D3D9DEV_CreateAdditionalSwapChain = 13, D3D9DEV_Reset = 16, D3D9DEVEX_ResetEx = 132,
};
typedef HRESULT (WINAPI *dxgi_create_sc_t)(void *, void *, const DxgiSwapDesc *, void **);
typedef HRESULT (WINAPI *dxgi_create_sc_hwnd_t)(void *, void *, HWND, const SwapDesc1 *, const void *, void *, void **);
typedef HRESULT (WINAPI *d3d9_create_dev_t)(void *, UINT, UINT, HWND, DWORD, D3DPresentParams *, void **);
typedef HRESULT (WINAPI *d3d9_create_dev_ex_t)(void *, UINT, UINT, HWND, DWORD, D3DPresentParams *, void *, void **);
typedef HRESULT (WINAPI *d3d9_add_sc_t)(void *, D3DPresentParams *, void **);
typedef HRESULT (WINAPI *d3d9_reset_t)(void *, D3DPresentParams *);
typedef HRESULT (WINAPI *d3d9_reset_ex_t)(void *, D3DPresentParams *, void *);

dxgi_create_sc_t dxvk_create_sc;
dxgi_create_sc_hwnd_t dxvk_create_sc_hwnd;
d3d9_create_dev_t dxvk_d3d9_create_dev, dxvk_d3d9_create_dev_base;
d3d9_create_dev_ex_t dxvk_d3d9_create_dev_ex;
d3d9_add_sc_t dxvk_d3d9_add_sc;
d3d9_reset_t dxvk_d3d9_reset;
d3d9_reset_ex_t dxvk_d3d9_reset_ex;
void *d3d9_ref_fn;
unsigned glass_hook_seq = 1;   /* odd: never matches an even quiescent tt_modtab_seq */
HMODULE dxgi_glass_mod, d3d9_glass_mod, d3d9_dev_mod;
uint64_t dxgi_glass_lt, d3d9_glass_lt;
void **dxgi_glass_slot, **d3d9_glass_slot, **d3d9_dev_slot, **d3d9_dev_ex_slot;

uint64_t module_load_time(HMODULE m)
{
    return tt::with_module_by_addr(m, [](tt_module *dm) -> uint64_t {
        if (!dm || !dm->ldr) return 0;
        int64_t t = 0;
        return tt_peek_copy(&t, &dm->ldr->LoadTime, sizeof t) ? (uint64_t)t : 0;
    });
}
/* caller holds a module ref on ref_fn's module; probes vt[slot] safely before and inside hook_lock */
bool patch_dxvk_slot(void *ref_fn, void **vt, unsigned slot, void **orig_out, void *hook_fn)
{
    void *fn = NULL;
    if (!vt || !tt_peek_ptr(&vt[slot], &fn)) return false;
    if (fn == hook_fn) return __atomic_load_n(orig_out, __ATOMIC_ACQUIRE) != NULL;
    bool own = tt::with_module_by_addr(ref_fn, [vt, slot, fn](tt_module *dm) {
        if (!dm) return false;
        if (tt::find_module_by_addr_locked(vt) == dm && tt::find_module_by_addr_locked(fn) == dm)
            return true;
        return dm->builtin && ::tt_d3d_native_owns_vtable_slot(dm->name, &vt[slot], fn);
    });
    if (!own) return false;
    DWORD old = 0;
    tt::SysvScopedLock l(hook_lock);
    void *cur = NULL;
    if (!tt_peek_ptr(&vt[slot], &cur)) return false;
    if (cur == hook_fn) return __atomic_load_n(orig_out, __ATOMIC_ACQUIRE) != NULL;
    if (cur == fn && k32_vprot(&vt[slot], sizeof(void *), 0x04 /* PAGE_READWRITE */, &old)) {
        __atomic_store_n(orig_out, cur, __ATOMIC_RELEASE);
        bool ok = tt_poke<true>(&vt[slot], hook_fn);
        k32_vprot(&vt[slot], sizeof(void *), old, &old);
        return ok;
    }
    return false;
}
void d3d9_record_pp(void *dev, HWND focus, const D3DPresentParams *pp)
{
    D3DPresentParams p = {};
    if (!pp || !tt_peek_copy(&p, pp, sizeof p)) return;
    HWND h = p.device_window ? p.device_window : focus;
    if (!h && dev) {
        D3DCreationParams cp = {};
        if (d11_vf<HRESULT (WINAPI *)(void *, D3DCreationParams *)>(dev, D3D9DEV_GetCreationParameters, &cp) >= 0)
            h = cp.focus_window;
    }
    if (h) tt_vk_set_blt_hwnd(h, p.swap_effect >= 1 && p.swap_effect <= 3);   /* DISCARD(1), FLIP(2), COPY(3); not FLIPEX(5) */
}
HRESULT WINAPI hk_dxgi_create_sc(void *fac, void *dev, const DxgiSwapDesc *d, void **out)
{
    DxgiSwapDesc s = {};
    if (d && tt_peek_copy(&s, d, sizeof s) && s.hwnd)
        tt_vk_set_blt_hwnd(s.hwnd, s.swap_effect == 0 || s.swap_effect == 1);   /* DISCARD(0), SEQUENTIAL(1) */
    dxgi_create_sc_t fn = __atomic_load_n(&dxvk_create_sc, __ATOMIC_ACQUIRE);
    if (!fn) return E_FAIL;
    tt::AppCall app;
    return fn(fac, dev, d, out);
}
HRESULT WINAPI hk_dxgi_create_sc_hwnd(void *fac, void *dev, HWND hwnd, const SwapDesc1 *d, const void *fs, void *ro, void **out)
{
    SwapDesc1 s = {};
    if (hwnd && d && tt_peek_copy(&s, d, sizeof s))
        tt_vk_set_blt_hwnd(hwnd, s.effect == 0 || s.effect == 1);   /* DISCARD(0), SEQUENTIAL(1) */
    dxgi_create_sc_hwnd_t fn = __atomic_load_n(&dxvk_create_sc_hwnd, __ATOMIC_ACQUIRE);
    if (!fn) return E_FAIL;
    tt::AppCall app;
    return fn(fac, dev, hwnd, d, fs, ro, out);
}
HRESULT WINAPI hk_d3d9_add_sc(void *dev, D3DPresentParams *pp, void **out)
{
    d3d9_record_pp(dev, NULL, pp);
    d3d9_add_sc_t fn = __atomic_load_n(&dxvk_d3d9_add_sc, __ATOMIC_ACQUIRE);
    if (!fn) return E_FAIL;
    tt::AppCall app;
    return fn(dev, pp, out);
}
HRESULT WINAPI hk_d3d9_reset(void *dev, D3DPresentParams *pp)
{
    d3d9_record_pp(dev, NULL, pp);
    d3d9_reset_t fn = __atomic_load_n(&dxvk_d3d9_reset, __ATOMIC_ACQUIRE);
    if (!fn) return E_FAIL;
    tt::AppCall app;
    return fn(dev, pp);
}
HRESULT WINAPI hk_d3d9_reset_ex(void *dev, D3DPresentParams *pp, void *dm)
{
    d3d9_record_pp(dev, NULL, pp);
    d3d9_reset_ex_t fn = __atomic_load_n(&dxvk_d3d9_reset_ex, __ATOMIC_ACQUIRE);
    if (!fn) return E_FAIL;
    tt::AppCall app;
    return fn(dev, pp, dm);
}
void hook_d3d9_dev_vtable(void *dev, bool is_ex)
{
    void *ref = __atomic_load_n(&d3d9_ref_fn, __ATOMIC_ACQUIRE);
    if (!dev || !ref) return;
    DWORD saved_err = tt_get_last_error();
    HMODULE m = NULL;
    if (!k32_gmhex(4 /* FROM_ADDRESS */, (const WCHAR *)ref, &m) || !m) { tt_set_last_error(saved_err); return; }
    void **chk_slot = __atomic_load_n(is_ex ? &d3d9_dev_ex_slot : &d3d9_dev_slot, __ATOMIC_ACQUIRE);
    void *cur = NULL;
    void *want = is_ex ? (void *)hk_d3d9_reset_ex : (void *)hk_d3d9_reset;
    if (__atomic_load_n(&d3d9_dev_mod, __ATOMIC_ACQUIRE) == m && chk_slot && tt_peek_ptr(chk_slot, &cur) && cur == want) {
        k32_freelibrary(m);
        tt_set_last_error(saved_err);
        return;
    }
    void **vt = NULL;
    if (tt_peek_ptr(dev, (void **)&vt) && vt) {
        patch_dxvk_slot(ref, vt, D3D9DEV_CreateAdditionalSwapChain, (void **)&dxvk_d3d9_add_sc, (void *)hk_d3d9_add_sc);
        if (patch_dxvk_slot(ref, vt, D3D9DEV_Reset, (void **)&dxvk_d3d9_reset, (void *)hk_d3d9_reset)) {
            __atomic_store_n(&d3d9_dev_slot, &vt[D3D9DEV_Reset], __ATOMIC_RELEASE);
            __atomic_store_n(&d3d9_dev_mod, m, __ATOMIC_RELEASE);
        }
        if (is_ex && patch_dxvk_slot(ref, vt, D3D9DEVEX_ResetEx, (void **)&dxvk_d3d9_reset_ex, (void *)hk_d3d9_reset_ex)) {
            __atomic_store_n(&d3d9_dev_ex_slot, &vt[D3D9DEVEX_ResetEx], __ATOMIC_RELEASE);
            __atomic_store_n(&d3d9_dev_mod, m, __ATOMIC_RELEASE);
        }
    }
    k32_freelibrary(m);
    tt_set_last_error(saved_err);
}
HRESULT WINAPI hk_d3d9_create_dev(void *d3d, UINT ad, UINT dt, HWND focus, DWORD fl, D3DPresentParams *pp, void **out)
{
    d3d9_record_pp(NULL, focus, pp);
    d3d9_create_dev_t fn = __atomic_load_n(&dxvk_d3d9_create_dev, __ATOMIC_ACQUIRE);
    if (!fn) return E_FAIL;
    HRESULT hr;
    { tt::AppCall app; hr = fn(d3d, ad, dt, focus, fl, pp, out); }
    void *dev = NULL;
    if (hr >= 0 && out && tt_peek_ptr(out, &dev) && dev) hook_d3d9_dev_vtable(dev, false);
    return hr;
}
HRESULT WINAPI hk_d3d9_create_dev_base(void *d3d, UINT ad, UINT dt, HWND focus, DWORD fl, D3DPresentParams *pp, void **out)
{
    d3d9_record_pp(NULL, focus, pp);
    d3d9_create_dev_t fn = __atomic_load_n(&dxvk_d3d9_create_dev_base, __ATOMIC_ACQUIRE);
    if (!fn) return E_FAIL;
    HRESULT hr;
    { tt::AppCall app; hr = fn(d3d, ad, dt, focus, fl, pp, out); }
    void *dev = NULL;
    if (hr >= 0 && out && tt_peek_ptr(out, &dev) && dev) hook_d3d9_dev_vtable(dev, false);
    return hr;
}
HRESULT WINAPI hk_d3d9_create_dev_ex(void *d3d, UINT ad, UINT dt, HWND focus, DWORD fl, D3DPresentParams *pp, void *dm, void **out)
{
    d3d9_record_pp(NULL, focus, pp);
    d3d9_create_dev_ex_t fn = __atomic_load_n(&dxvk_d3d9_create_dev_ex, __ATOMIC_ACQUIRE);
    if (!fn) return E_FAIL;
    HRESULT hr;
    { tt::AppCall app; hr = fn(d3d, ad, dt, focus, fl, pp, dm, out); }
    void *dev = NULL;
    if (hr >= 0 && out && tt_peek_ptr(out, &dev) && dev) hook_d3d9_dev_vtable(dev, true);
    return hr;
}
void hook_glass_d3d(void)
{
    unsigned seq = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!(seq & 1u) && seq == __atomic_load_n(&glass_hook_seq, __ATOMIC_ACQUIRE), 1)) return;
    static tt::FiberVal<bool> glass_hooking;
    if (glass_hooking.get()) return;
    DWORD saved_err = tt_get_last_error();
    tt::UnwindUndo left((void *)(uintptr_t)saved_err, [](void *e) {
        glass_hooking.set(false);
        tt_set_last_error((DWORD)(uintptr_t)e);
    });
    glass_hooking.set(true);
    auto free_mod = [](void *p) { if (p) k32_freelibrary((HMODULE)p); };
    {
        HMODULE m = NULL;
        if (k32_gmhex(0, (const WCHAR *)u"dxgi.dll", &m) && m) {
            tt::UnwindUndo mod_undo(m, free_mod);
            uint64_t lt = module_load_time(m);
            void **slot = __atomic_load_n(&dxgi_glass_slot, __ATOMIC_ACQUIRE);
            void *cur = NULL;
            bool already = __atomic_load_n(&dxgi_glass_mod, __ATOMIC_ACQUIRE) == m &&
                           __atomic_load_n(&dxgi_glass_lt, __ATOMIC_ACQUIRE) == lt &&
                           (!slot || (tt_peek_ptr(slot, &cur) && cur == (void *)hk_dxgi_create_sc));
            if (!already) {
                void *create = k32_gpa(m, "CreateDXGIFactory1");
                void *f = NULL;
                HRESULT hr = E_FAIL;
                void **vt_hit = NULL;
                if (create && tt_code_callable(create)) {
                    struct FactoryArgs { GUID iid; void *f; };
                    tt::GuestScratch<FactoryArgs> args;
                    if (args) {
                        args->iid = IID_IDXGIFactory2;
                        args->f = NULL;
                        tt::UnwindUndo args_undo(args.heap ? (void *)args.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
                        {
                            tt::AppCall app;
                            hr = ((HRESULT (WINAPI *)(const GUID *, void **))create)(&args->iid, &args->f);
                        }
                        f = args->f;
                    }
                }
                if (hr >= 0 && f) {
                    tt::UnwindUndo f_undo(f, safe_rel);
                    void **vt = NULL;
                    if (tt_peek_ptr(f, (void **)&vt) && vt) {
                        if (patch_dxvk_slot(create, vt, FAC_CreateSwapChain, (void **)&dxvk_create_sc, (void *)hk_dxgi_create_sc))
                            vt_hit = &vt[FAC_CreateSwapChain];
                        patch_dxvk_slot(create, vt, FAC_CreateSwapChainForHwnd, (void **)&dxvk_create_sc_hwnd, (void *)hk_dxgi_create_sc_hwnd);
                    }
                    f_undo.end();
                    safe_rel(f);
                }
                __atomic_store_n(&dxgi_glass_slot, vt_hit, __ATOMIC_RELEASE);
                __atomic_store_n(&dxgi_glass_lt, lt, __ATOMIC_RELEASE);
                __atomic_store_n(&dxgi_glass_mod, m, __ATOMIC_RELEASE);
            }
            mod_undo.end();
            k32_freelibrary(m);
        } else {
            __atomic_store_n(&dxgi_glass_mod, (HMODULE)NULL, __ATOMIC_RELEASE);
            __atomic_store_n(&dxgi_glass_slot, (void **)NULL, __ATOMIC_RELEASE);
        }
    }
    {
        HMODULE m = NULL;
        if (k32_gmhex(0, (const WCHAR *)u"d3d9.dll", &m) && m) {
            tt::UnwindUndo mod_undo(m, free_mod);
            uint64_t lt = module_load_time(m);
            void **slot = __atomic_load_n(&d3d9_glass_slot, __ATOMIC_ACQUIRE);
            void *cur = NULL;
            bool already = __atomic_load_n(&d3d9_glass_mod, __ATOMIC_ACQUIRE) == m &&
                           __atomic_load_n(&d3d9_glass_lt, __ATOMIC_ACQUIRE) == lt &&
                           (!slot || (tt_peek_ptr(slot, &cur) && (cur == (void *)hk_d3d9_create_dev || cur == (void *)hk_d3d9_create_dev_base)));
            if (!already) {
                __atomic_store_n(&d3d9_dev_mod, (HMODULE)NULL, __ATOMIC_RELEASE);
                __atomic_store_n(&d3d9_dev_slot, (void **)NULL, __ATOMIC_RELEASE);
                __atomic_store_n(&d3d9_dev_ex_slot, (void **)NULL, __ATOMIC_RELEASE);
                void *c9ex = k32_gpa(m, "Direct3DCreate9Ex");
                void *c9 = k32_gpa(m, "Direct3DCreate9");
                bool ok_c9ex = c9ex && tt_code_callable(c9ex);
                bool ok_c9 = c9 && tt_code_callable(c9);
                void **vt_ex = NULL, **vt_hit = NULL;
                if (ok_c9ex) {
                    __atomic_store_n(&d3d9_ref_fn, c9ex, __ATOMIC_RELEASE);
                    void *d = NULL;
                    HRESULT hr = E_FAIL;
                    {
                        tt::GuestScratch<void *> out_d;
                        if (out_d) {
                            *out_d.get() = NULL;
                            tt::UnwindUndo d_arg_undo(out_d.heap ? (void *)out_d.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
                            {
                                tt::AppCall app;
                                hr = ((HRESULT (WINAPI *)(UINT, void **))c9ex)(32, out_d.get());
                            }
                            d = *out_d.get();
                        }
                    }
                    if (hr >= 0 && d) {
                        tt::UnwindUndo d_undo(d, safe_rel);
                        if (tt_peek_ptr(d, (void **)&vt_ex) && vt_ex) {
                            if (patch_dxvk_slot(c9ex, vt_ex, D3D9_CreateDevice, (void **)&dxvk_d3d9_create_dev, (void *)hk_d3d9_create_dev))
                                vt_hit = &vt_ex[D3D9_CreateDevice];
                            patch_dxvk_slot(c9ex, vt_ex, D3D9EX_CreateDeviceEx, (void **)&dxvk_d3d9_create_dev_ex, (void *)hk_d3d9_create_dev_ex);
                        }
                        d_undo.end();
                        safe_rel(d);
                    }
                }
                if (ok_c9) {
                    if (!ok_c9ex) __atomic_store_n(&d3d9_ref_fn, c9, __ATOMIC_RELEASE);
                    void *d = NULL;
                    {
                        tt::AppCall app;
                        d = ((void *(WINAPI *)(UINT))c9)(32);
                    }
                    if (d) {
                        tt::UnwindUndo d_undo(d, safe_rel);
                        void **vt = NULL;
                        if (tt_peek_ptr(d, (void **)&vt) && vt && vt != vt_ex) {
                            if (patch_dxvk_slot(c9, vt, D3D9_CreateDevice, (void **)&dxvk_d3d9_create_dev_base, (void *)hk_d3d9_create_dev_base) && !vt_hit)
                                vt_hit = &vt[D3D9_CreateDevice];
                        }
                        d_undo.end();
                        safe_rel(d);
                    }
                }
                __atomic_store_n(&d3d9_glass_slot, vt_hit, __ATOMIC_RELEASE);
                __atomic_store_n(&d3d9_glass_lt, lt, __ATOMIC_RELEASE);
                __atomic_store_n(&d3d9_glass_mod, m, __ATOMIC_RELEASE);
            }
            mod_undo.end();
            k32_freelibrary(m);
        } else {
            __atomic_store_n(&d3d9_glass_mod, (HMODULE)NULL, __ATOMIC_RELEASE);
            __atomic_store_n(&d3d9_glass_slot, (void **)NULL, __ATOMIC_RELEASE);
            __atomic_store_n(&d3d9_dev_mod, (HMODULE)NULL, __ATOMIC_RELEASE);
            __atomic_store_n(&d3d9_dev_slot, (void **)NULL, __ATOMIC_RELEASE);
            __atomic_store_n(&d3d9_dev_ex_slot, (void **)NULL, __ATOMIC_RELEASE);
            __atomic_store_n(&d3d9_ref_fn, (void *)NULL, __ATOMIC_RELEASE);
        }
    }
    if (!(seq & 1u) && __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE) == seq)
        __atomic_store_n(&glass_hook_seq, seq, __ATOMIC_RELEASE);
    left.end();
    glass_hooking.set(false);
    tt_set_last_error(saved_err);
}

/* ------------------------------------------------------------------ the device */
struct DeviceV1; struct DeviceDesktop; struct DeviceV3;
struct Core {
    LONG refs = 1;
    void *d3d = NULL;   /* ID3D11Device of the rendering device (surfaces), NULL: none given */
    uint64_t gen = 1;   /* bumped by every change of its objects (under the lock): Commit composes the targets not composed since */
    DeviceDesktop *desktop; DeviceV1 *v1; DeviceV3 *v3;
};
void WINAPI __attribute__((noinline, cold)) core_release(Core *c);
HRESULT WINAPI TT_NOSP core_qi(Core *c, const GUID &iid, void **out);
HRESULT WINAPI core_commit(Core *c);
HRESULT WINAPI TT_NOSP __attribute__((noinline)) core_stats(FrameStats *s);
int64_t next_frame();
HRESULT WINAPI core_visual(Core *c, IDCompVisual **out);
HRESULT WINAPI core_surface(Core *c, void *d3d, UINT w, UINT h, UINT fmt, UINT alpha, bool virt, void **out);   /* d3d: its rendering device */
HRESULT WINAPI core_surface_factory(Core *c, tt::IUnknown *dev, void **out);
HRESULT WINAPI core_clip(Core *c, IDCompRectClip **out);
HRESULT WINAPI core_target(Core *c, HWND h, BOOL topmost, IDCompTarget **out);
HRESULT WINAPI core_surface_from_handle(Core *c, HANDLE h, tt::IUnknown **out);
HRESULT WINAPI core_surface_from_hwnd(Core *c, HWND h, tt::IUnknown **out);
enum XKind { X_TRANSLATE, X_SCALE, X_ROTATE, X_SKEW, X_MATRIX, X_GROUP };
enum FilterKind {
    F_GAUSSIAN_BLUR, F_BRIGHTNESS, F_COLOR_MATRIX, F_SHADOW,
    F_HUE_ROTATION, F_SATURATION, F_TURBULENCE, F_LINEAR_TRANSFER,
    F_TABLE_TRANSFER, F_COMPOSITE, F_BLEND, F_ARITHMETIC_COMPOSITE,
    F_AFFINE_TRANSFORM_2D
};
HRESULT WINAPI core_animation(Core *c, void **out);
std::shared_ptr<const Curve> curve_of(void *animation, Core *c);
HRESULT WINAPI core_effect_group(Core *c, void **out);
HRESULT WINAPI core_filter_effect(Core *c, FilterKind kind, void **out);
HRESULT WINAPI __attribute__((noinline, noipa)) core_xform(Core *c, XKind kind, bool d3, void **out);
HRESULT WINAPI __attribute__((noinline, noipa)) core_xform_group(Core *c, tt::IUnknown **in, UINT n, bool d3, void **out);

#define TT_DEV2_COMMON \
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&core->refs, 1, __ATOMIC_ACQ_REL); } \
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&core->refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) core_release(core); return (ULONG)r; } \
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return core_qi(core, iid, out); } \
    HRESULT WINAPI TT_NOSP Commit() override { return core_commit(core); } \
    HRESULT WINAPI TT_NOSP WaitForCommitCompletion() override { return S_OK; } \
    HRESULT WINAPI TT_NOSP GetFrameStatistics(FrameStats *s) override { return core_stats(s); } \
    HRESULT WINAPI CreateSurface(UINT w, UINT h, UINT f, UINT a, IDCompSurface **out) override { return core_surface(core, core->d3d, w, h, f, a, false, (void **)out); } \
    HRESULT WINAPI CreateVirtualSurface(UINT w, UINT h, UINT f, UINT a, IDCompVirtualSurface **out) override { return core_surface(core, core->d3d, w, h, f, a, true, (void **)out); } \
    HRESULT WINAPI TT_NOSP CreateTranslateTransform(void **out) override { return core_xform(core, X_TRANSLATE, false, out); } \
    HRESULT WINAPI TT_NOSP CreateScaleTransform(void **out) override { return core_xform(core, X_SCALE, false, out); } \
    HRESULT WINAPI TT_NOSP CreateRotateTransform(void **out) override { return core_xform(core, X_ROTATE, false, out); } \
    HRESULT WINAPI TT_NOSP CreateSkewTransform(void **out) override { return core_xform(core, X_SKEW, false, out); } \
    HRESULT WINAPI TT_NOSP CreateMatrixTransform(void **out) override { return core_xform(core, X_MATRIX, false, out); } \
    HRESULT WINAPI TT_NOSP CreateTransformGroup(tt::IUnknown **in, UINT n, void **out) override { return core_xform_group(core, in, n, false, out); } \
    HRESULT WINAPI TT_NOSP CreateTranslateTransform3D(void **out) override { return core_xform(core, X_TRANSLATE, true, out); } \
    HRESULT WINAPI TT_NOSP CreateScaleTransform3D(void **out) override { return core_xform(core, X_SCALE, true, out); } \
    HRESULT WINAPI TT_NOSP CreateRotateTransform3D(void **out) override { return core_xform(core, X_ROTATE, true, out); } \
    HRESULT WINAPI TT_NOSP CreateMatrixTransform3D(void **out) override { return core_xform(core, X_MATRIX, true, out); } \
    HRESULT WINAPI TT_NOSP CreateTransform3DGroup(tt::IUnknown **in, UINT n, void **out) override { return core_xform_group(core, in, n, true, out); } \
    HRESULT WINAPI CreateEffectGroup(void **out) override { return core_effect_group(core, out); } \
    HRESULT WINAPI CreateRectangleClip(IDCompRectClip **out) override { return core_clip(core, out); } \
    HRESULT WINAPI CreateAnimation(void **out) override { return core_animation(core, out); }

struct DeviceDesktop final : IDCompDesktopDevice {
    Core *core;
    TT_DEV2_COMMON
    HRESULT WINAPI CreateVisual(IDCompVisual **out) override { return core_visual(core, out); }
    HRESULT WINAPI CreateSurfaceFactory(tt::IUnknown *dev, void **out) override { return core_surface_factory(core, dev, out); }
    HRESULT WINAPI CreateTargetForHwnd(HWND h, BOOL top, IDCompTarget **out) override { return core_target(core, h, top, out); }
    HRESULT WINAPI CreateSurfaceFromHandle(HANDLE h, tt::IUnknown **out) override { return core_surface_from_handle(core, h, out); }
    HRESULT WINAPI CreateSurfaceFromHwnd(HWND h, tt::IUnknown **out) override { return core_surface_from_hwnd(core, h, out); }
};
struct DeviceV3 final : IDCompDevice3 {
    Core *core;
    TT_DEV2_COMMON
    HRESULT WINAPI CreateVisual(IDCompVisual **out) override { return core_visual(core, out); }
    HRESULT WINAPI CreateSurfaceFactory(tt::IUnknown *dev, void **out) override { return core_surface_factory(core, dev, out); }
    HRESULT WINAPI CreateGaussianBlurEffect(void **out) override { return core_filter_effect(core, F_GAUSSIAN_BLUR, out); }
    HRESULT WINAPI CreateBrightnessEffect(void **out) override { return core_filter_effect(core, F_BRIGHTNESS, out); }
    HRESULT WINAPI CreateColorMatrixEffect(void **out) override { return core_filter_effect(core, F_COLOR_MATRIX, out); }
    HRESULT WINAPI CreateShadowEffect(void **out) override { return core_filter_effect(core, F_SHADOW, out); }
    HRESULT WINAPI CreateHueRotationEffect(void **out) override { return core_filter_effect(core, F_HUE_ROTATION, out); }
    HRESULT WINAPI CreateSaturationEffect(void **out) override { return core_filter_effect(core, F_SATURATION, out); }
    HRESULT WINAPI CreateTurbulenceEffect(void **out) override { return core_filter_effect(core, F_TURBULENCE, out); }
    HRESULT WINAPI CreateLinearTransferEffect(void **out) override { return core_filter_effect(core, F_LINEAR_TRANSFER, out); }
    HRESULT WINAPI CreateTableTransferEffect(void **out) override { return core_filter_effect(core, F_TABLE_TRANSFER, out); }
    HRESULT WINAPI CreateCompositeEffect(void **out) override { return core_filter_effect(core, F_COMPOSITE, out); }
    HRESULT WINAPI CreateBlendEffect(void **out) override { return core_filter_effect(core, F_BLEND, out); }
    HRESULT WINAPI CreateArithmeticCompositeEffect(void **out) override { return core_filter_effect(core, F_ARITHMETIC_COMPOSITE, out); }
    HRESULT WINAPI CreateAffineTransform2DEffect(void **out) override { return core_filter_effect(core, F_AFFINE_TRANSFORM_2D, out); }
};
struct DeviceV1 final : IDCompDevice1 {
    Core *core;
    TT_DEV2_COMMON
    HRESULT WINAPI CreateVisual(IDCompVisual **out) override { return core_visual(core, out); }
    HRESULT WINAPI CreateTargetForHwnd(HWND h, BOOL top, IDCompTarget **out) override { return core_target(core, h, top, out); }
    HRESULT WINAPI CreateSurfaceFromHandle(HANDLE h, tt::IUnknown **out) override { return core_surface_from_handle(core, h, out); }
    HRESULT WINAPI CreateSurfaceFromHwnd(HWND h, tt::IUnknown **out) override { return core_surface_from_hwnd(core, h, out); }
    HRESULT WINAPI CheckDeviceState(BOOL *valid) override
    {
        if (!valid || !tt_mem_writable(valid, sizeof(*valid)) || !tt_poke(valid, (BOOL)TRUE)) return E_INVALIDARG;
        return S_OK;
    }
};
#undef TT_DEV2_COMMON

HRESULT WINAPI TT_NOSP core_qi(Core *c, const GUID &iid, void **out)
{
    if (!out || !tt_poke(out, static_cast<void *>(NULL))) return E_POINTER;
    const GUID *piid = dcomp_ref_ptr(iid);
    GUID gid;
    if (!piid || !tt_peek_copy(&gid, piid, sizeof gid)) return E_POINTER;
    void *r = NULL;
    if (gid == IID_IUnknown || gid == IID_IDCompositionDesktopDevice || gid == IID_IDCompositionDevice2) r = c->desktop;
    else if (gid == IID_IDCompositionDevice3) r = c->v3;
    else if (gid == IID_IDCompositionDevice) r = c->v1;
    if (!r) return E_NOINTERFACE;   /* IDCompositionDevice4 and later: not offered */
    __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
    if (!tt_poke(out, r)) {
        if (!__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL)) core_release(c);
        return E_POINTER;
    }
    return S_OK;
}
void WINAPI __attribute__((noinline, cold)) core_release(Core *c)
{
    void *d3d = c->d3d;
    delete c->desktop; delete c->v1; delete c->v3;
    delete c;
    rel(d3d);
    dcomp_drain_retired_chains();
}
static void core_unref_undo(void *p)
{
    Core *c = static_cast<Core *>(p);
    if (c && !__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL)) core_release(c);
}

static HRESULT WINAPI TT_NOSP __attribute__((noinline)) dcomp_obj_set_ms(Core *c, Val *p, float f)
{
    if (!isfinite(f)) return E_INVALIDARG;
    Lock l;
    c->gen++;
    p->set(f);
    return S_OK;
}
static HRESULT WINAPI __attribute__((noinline)) dcomp_obj_follow_ms(Core *c, Val *p, void *animation)
{
    std::shared_ptr<const Curve> cv = curve_of(animation, c);
    if (!cv) return E_INVALIDARG;   /* none, another device's, or one without segments */
    int64_t nf = next_frame();
    SysvLock l;
    c->gen++;
    p->set(std::move(cv), nf);
    return S_OK;
}
static HRESULT WINAPI TT_NOSP __attribute__((noinline)) dcomp_obj_answer_ms(
    tt::IUnknown *self, const GUID *piid, void **out, const GUID *const *iids, size_t n)
{
    if (!out || !tt_poke(out, static_cast<void *>(NULL))) return E_POINTER;
    GUID gid;
    if (!piid || !tt_peek_copy(&gid, piid, sizeof gid)) return E_POINTER;
    bool m = gid == IID_IUnknown;
    for (size_t i = 0; !m && i < n; i++) m = (gid == *iids[i]);
    if (!m) return E_NOINTERFACE;
    self->AddRef();
    if (!tt_poke(out, static_cast<void *>(self))) { self->Release(); return E_POINTER; }
    return S_OK;
}

/* ------------------------------------------------------------------ objects of a device */
template <class I, DCompKind K> struct Obj : I {
    LONG refs = 1;
    Core *core;
    explicit Obj(Core *c) : core(c) { __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL); }
    ~Obj() { dcomp_live_unreg(static_cast<I *>(this), &refs); }
    void publish()
    {
        if constexpr (K != DCompKind::None)
            dcomp_live_reg(static_cast<I *>(this), static_cast<I *>(this), &refs, K);
    }
    void WINAPI __attribute__((noinline, cold)) release_cold()
    {
        dcomp_live_unreg(static_cast<I *>(this), &refs);
        Core *c = core;
        tt::UnwindUndo core_u(c, core_unref_undo, false, true);
        destroy();
        core_u.end();
        if (!__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL)) core_release(c);
        dcomp_drain_retired_chains();
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) release_cold();
        return (ULONG)r;
    }
    virtual void destroy() = 0;   /* after the interface's methods: not part of the COM vtable the program sees */
    void touch() { core->gen++; }   /* under the lock */
    HRESULT TT_NOSP set(Val &p, float f) { return dcomp_obj_set_ms(core, &p, f); }
    HRESULT follow(Val &p, void *animation) { return dcomp_obj_follow_ms(core, &p, animation); }
    HRESULT answer_gid(const GUID &gid, void **out, std::initializer_list<const GUID *> iids)
    {
        return dcomp_obj_answer_ms(static_cast<I *>(this), &gid, out, iids.begin(), iids.size());
    }
    HRESULT TT_NOSP answer(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        return dcomp_obj_answer_ms(static_cast<I *>(this), dcomp_ref_ptr(iid), out, iids.begin(), iids.size());
    }
};

#include "dcomp_xform.inc"

struct RectClip final : Obj<IDCompRectClip, DCompKind::RectClip> {
    Val v[12] = { { -8388608.0f }, { -8388608.0f }, { 8388608.0f }, { 8388608.0f } };   /* l t r b (unset: unbounded), then the corners' radii x y: tl tr bl br */
    using Obj::Obj;
    void destroy() override { delete this; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return answer(iid, out, { &IID_IDCompositionClip, &IID_IDCompositionRectangleClip }); }
#define TT_CLIPPROP(n, i) HRESULT WINAPI n##A(void *a) override { return follow(v[i], a); } HRESULT WINAPI n(float f) override { return i >= 4 && f < 0 ? E_INVALIDARG : set(v[i], f); }
    TT_CLIPPROP(SetLeft, 0) TT_CLIPPROP(SetTop, 1) TT_CLIPPROP(SetRight, 2) TT_CLIPPROP(SetBottom, 3)
    TT_CLIPPROP(SetTopLeftRadiusX, 4) TT_CLIPPROP(SetTopLeftRadiusY, 5) TT_CLIPPROP(SetTopRightRadiusX, 6) TT_CLIPPROP(SetTopRightRadiusY, 7)
    TT_CLIPPROP(SetBottomLeftRadiusX, 8) TT_CLIPPROP(SetBottomLeftRadiusY, 9) TT_CLIPPROP(SetBottomRightRadiusX, 10) TT_CLIPPROP(SetBottomRightRadiusY, 11)
#undef TT_CLIPPROP
};

struct TileNode { UINT gx, gy; ComNode *tex; TileNode *next; SrvBox *srv = NULL; };
static void free_tiles_unwind(void *p);
static void free_tiles(TileNode *head)
{
    while (head) {
        TileNode *nx = head->next;
        ComNode *t = head->tex;
        SrvBox *s = head->srv;
        delete head;
        tt::UnwindUndo rest_u(nx, free_tiles_unwind);
        tt::UnwindUndo t_u(t, com_unpin_cb);
        if (s) srv_box_unpin(s);
        t_u.end();
        if (t) com_unpin(t);
        rest_u.end();
        head = nx;
    }
}
static void free_tiles_unwind(void *p) { if (p && !tt_unwind_ending) free_tiles(static_cast<TileNode *>(p)); }
static TileNode *find_tile(TileNode *head, UINT gx, UINT gy)
{
    for (TileNode *p = head; p; p = p->next) if (p->gx == gx && p->gy == gy) return p;
    return NULL;
}

struct Surface final : Obj<IDCompVirtualSurface, DCompKind::Surface> {
    ComNode *d3d = NULL, *tex = NULL;   /* referenced (host-pinned): the ID3D11Device that draws it, and its single D3D11Texture2D (non-sparse) */
    SrvBox *tex_srv = NULL;             /* cached SRV for tex (guarded by Lock, invalidated on Resize/destroy) */
    void *draw_tex = NULL;              /* in-flight BeginDraw sub-region texture (sparse virtual surface) */
    RECT draw_rc = {};                  /* in-flight BeginDraw sub-region rect (sparse virtual surface) */
    TileNode *tiles = NULL;             /* committed sparse 512x512 grid tiles (when virt && (w > 16384 || h > 16384)) */
    UINT w = 0, h = 0, fmt = 0, alpha = 0;
    bool virt = false, drawing = false, busy = false;
    bool sparse() const { return virt && (w > MAX_D3D11_TEX || h > MAX_D3D11_TEX); }
    using Obj::Obj;
    void destroy() override
    {
        void *dt = draw_tex;
        TileNode *tl = tiles;
        SrvBox *ts = tex_srv;
        ComNode *tx = tex, *dv = d3d;
        delete this;
        tt::UnwindUndo dv_u(dv, com_unpin_cb), tx_u(tx, com_unpin_cb), ts_u(ts, srv_box_unpin_cb), tl_u(tl, free_tiles_unwind);
        rel(dt);
        tl_u.end(); free_tiles(tl);
        ts_u.end(); srv_box_unpin(ts);
        tx_u.end(); com_unpin(tx);
        dv_u.end(); com_unpin(dv);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL)) return E_POINTER;
        GUID gid;
        if (!dcomp_read_ref(iid, &gid)) return E_POINTER;
        if (!virt && gid == IID_IDCompositionVirtualSurface) return E_NOINTERFACE;
        return answer_gid(gid, out, { &IID_IDCompositionSurface, &IID_IDCompositionVirtualSurface });
    }
    HRESULT WINAPI BeginDraw(const RECT *r, const GUID &iid, void **out, POINT *offset) override;
    HRESULT WINAPI EndDraw() override;
    HRESULT WINAPI SuspendDraw() override { Lock l; touch(); return drawing ? S_OK : DCOMPOSITION_ERROR_SURFACE_NOT_BEING_RENDERED; }
    HRESULT WINAPI ResumeDraw() override { Lock l; touch(); return drawing ? S_OK : DCOMPOSITION_ERROR_SURFACE_NOT_BEING_RENDERED; }
    HRESULT WINAPI Scroll(const RECT *scroll, const RECT *clip, int dx, int dy) override;
    HRESULT WINAPI Resize(UINT nw, UINT nh) override;
    HRESULT WINAPI Trim(const RECT *rects, UINT n) override;
};
/* a D3D11 texture for a surface (copied from `from` where both have pixels) */
void *make_texture(void *d3d, void *ctx, UINT w, UINT h, UINT fmt, void *from)
{
    void *t = sc_texture(d3d, w, h, fmt, 0), *rtv = NULL;
    if (!t || !ctx) return t;
    tt::UnwindUndo t_undo(t, d11_rel_unwind);
    float zero[4] = { 0, 0, 0, 0 };
    if (d11_vf<HRESULT (WINAPI *)(void *, void *, const void *, void **)>(d3d, DEV_CreateRenderTargetView, t, nullptr, &rtv) >= 0 && rtv) {
        tt::UnwindUndo rtv_undo(rtv, d11_rel_unwind);
        d11_vf<void (WINAPI *)(void *, void *, const float *)>(ctx, CTX_ClearRenderTargetView, rtv, zero);   /* transparent at first */
        rtv_undo.end();
        rel(rtv);
    }
    if (from) {
        TexDesc o; d11_vf<void (WINAPI *)(void *, TexDesc *)>(from, TEX_GetDesc, &o);
        Box b = { 0, 0, 0, std::min(o.w, w), std::min(o.h, h), 1 };
        d11_copy_subres(ctx, t, 0, 0, from, &b);
    }
    t_undo.end();
    return t;
}
HRESULT WINAPI Surface::BeginDraw(const RECT *r, const GUID &iid, void **out, POINT *offset)
{
    if (!out || !offset || !tt_mem_writable(out, sizeof *out) || !tt_mem_writable(offset, sizeof *offset) || !tt_poke(out, (void *)NULL)) return E_INVALIDARG;
    GUID gid;
    if (!dcomp_read_ref(iid, &gid)) return E_INVALIDARG;
    RECT ur{};
    if (r && !dcomp_read(r, &ur)) return E_INVALIDARG;
    tt::SelfPin<Surface> pin(this);
    ComNode *t = NULL;
    RECT u{};
    UINT cur_fmt = 0;
    bool use_sparse = false;
    tt::UnwindUndo clear_state(nullptr, [](void *p) {
        if (!p) return;
        tt::PlainLock l(lock);
        Surface *sf = static_cast<Surface *>(p);
        sf->drawing = false;
        sf->busy = false;
    }, true);
    {
        SysvLock l; touch();
        if (drawing || busy) return DCOMPOSITION_ERROR_SURFACE_BEING_RENDERED;
        u = r ? ur : RECT{ 0, 0, (LONG)w, (LONG)h };
        if (u.left < 0 || u.top < 0 || u.right > (LONG)w || u.bottom > (LONG)h || u.left >= u.right || u.top >= u.bottom) return E_INVALIDARG;
        use_sparse = sparse();
        if (use_sparse) {
            if ((UINT)(u.right - u.left) > MAX_D3D11_TEX || (UINT)(u.bottom - u.top) > MAX_D3D11_TEX) return E_INVALIDARG;
            cur_fmt = fmt;
            busy = true;
            clear_state.held(this);
        } else {
            t = com_pin(tex);
            drawing = true;
            clear_state.held(this);
        }
    }
    if (use_sparse) {
        void *dt = NULL;
        {
            /* Keep Ctx (ID3D11Multithread::Enter) strictly off qi_guest so guest SEH unwind cannot deadlock D3D11. */
            Ctx c(com_ptr(d3d));
            dt = make_texture(com_ptr(d3d), c.ctx, (UINT)(u.right - u.left), (UINT)(u.bottom - u.top), cur_fmt, NULL);
        }
        if (!dt) {
            SysvLock l;
            busy = false;
            clear_state.end();
            return E_OUTOFMEMORY;
        }
        void *res = NULL;
        tt::UnwindUndo drop_dt(dt, d11_rel_unwind);
        HRESULT hr = qi_guest(dt, gid, &res);
        if (hr < 0) {
            drop_dt.end();
            rel(dt);
            SysvLock l;
            busy = false;
            clear_state.end();
            return hr;
        }
        POINT pt = { 0, 0 };   /* sparse draw texture covers u directly */
        if (!tt_poke(out, res) || !tt_poke_copy(offset, &pt, sizeof pt)) {
            (void)tt_poke(out, (void *)NULL);
            if (res && dcomp_vtable_ok(res)) rel(res);
            drop_dt.end();
            rel(dt);
            SysvLock l;
            busy = false;
            clear_state.end();
            return E_INVALIDARG;
        }
        {
            SysvLock l;
            draw_tex = dt;
            draw_rc = u;
            drawing = true;
            busy = false;
            clear_state.end();
            touch();
        }
        drop_dt.end();
        return S_OK;
    }
    void *res = NULL;
    tt::UnwindUndo drop_t(t, com_unpin_cb);
    HRESULT hr = qi_guest(com_ptr(t), gid, &res);   /* ID3D11Texture2D, IDXGISurface, ID3D11Resource ...: DXVK answers */
    drop_t.end();
    com_unpin(t);
    if (hr < 0) {
        SysvLock l;
        drawing = false;
        clear_state.end();
        return hr;
    }
    POINT pt = { u.left, u.top };   /* the whole texture is the surface: drawing goes at the rectangle's place */
    if (!tt_poke(out, res) || !tt_poke_copy(offset, &pt, sizeof pt)) {
        (void)tt_poke(out, (void *)NULL);
        if (res && dcomp_vtable_ok(res)) rel(res);
        SysvLock l;
        drawing = false;
        clear_state.end();
        return E_INVALIDARG;
    }
    clear_state.end();
    return S_OK;
}
HRESULT WINAPI Surface::EndDraw()
{
    tt::SelfPin<Surface> pin(this);
    void *dt = NULL;
    RECT rc{};
    UINT cur_fmt = 0;
    tt::UnwindUndo clear_busy(nullptr, [](void *p) {
        if (!p) return;
        tt::PlainLock l(lock);
        static_cast<Surface *>(p)->busy = false;
    }, true);
    {
        SysvLock l;
        touch();
        if (!drawing) return DCOMPOSITION_ERROR_SURFACE_NOT_BEING_RENDERED;
        drawing = false;
        if (!draw_tex) return S_OK;
        dt = draw_tex;
        rc = draw_rc;
        cur_fmt = fmt;
        draw_tex = NULL;
        busy = true;
        clear_busy.held(this);
    }
    tt::UnwindUndo drop_dt(dt, d11_rel_unwind);
    TileNode *added = NULL;
    tt::UnwindUndo drop_added(nullptr, free_tiles_unwind);
    HRESULT hr = S_OK;
    {
        Ctx c(com_ptr(d3d));
        UINT gx0 = (UINT)rc.left / VIRT_TILE, gx1 = (UINT)(rc.right - 1) / VIRT_TILE;
        UINT gy0 = (UINT)rc.top / VIRT_TILE, gy1 = (UINT)(rc.bottom - 1) / VIRT_TILE;
        for (UINT gy = gy0; gy <= gy1 && hr == S_OK; gy++) {
            for (UINT gx = gx0; gx <= gx1; gx++) {
                TileNode *ex = find_tile(tiles, gx, gy);
                void *dst = ex ? com_ptr(ex->tex) : NULL;
                if (!dst) {
                    void *raw = make_texture(com_ptr(d3d), c.ctx, VIRT_TILE, VIRT_TILE, cur_fmt, NULL);
                    ComNode *nt = com_adopt(raw);
                    if (!nt) { hr = E_OUTOFMEMORY; break; }
                    TileNode *nd = new (std::nothrow) TileNode{ gx, gy, nt, added };
                    if (!nd) { com_unpin(nt); hr = E_OUTOFMEMORY; break; }
                    added = nd;
                    drop_added.held(added);
                    dst = nt->ptr;
                }
                if (c.ctx) {
                    UINT cx0 = gx * VIRT_TILE, cy0 = gy * VIRT_TILE;
                    UINT il = std::max<UINT>((UINT)rc.left, cx0), it = std::max<UINT>((UINT)rc.top, cy0);
                    UINT ir = std::min<UINT>((UINT)rc.right, cx0 + VIRT_TILE), ib = std::min<UINT>((UINT)rc.bottom, cy0 + VIRT_TILE);
                    Box b = { il - (UINT)rc.left, it - (UINT)rc.top, 0, ir - (UINT)rc.left, ib - (UINT)rc.top, 1 };
                    d11_copy_subres(c.ctx, dst, il - cx0, it - cy0, dt, &b);
                }
            }
        }
    }
    TileNode *drop = NULL;
    {
        SysvLock l;
        drop_added.end();
        if (hr == S_OK) {
            while (added) {
                TileNode *nx = added->next;
                added->next = tiles;
                tiles = added;
                added = nx;
            }
            touch();
        } else {
            drop = added;
            added = NULL;
        }
        busy = false;
        clear_busy.end();
    }
    drop_dt.end();
    free_tiles(drop);
    rel(dt);
    return hr;
}
HRESULT WINAPI Surface::Trim(const RECT *rects, UINT n)
{
    if (!rects && n) return E_INVALIDARG;
    size_t rbytes = 0;
    if (n && (!tt::checked_mul((size_t)n, sizeof(RECT), &rbytes) || !tt_mem_readable(rects, rbytes))) return E_INVALIDARG;
    std::unique_ptr<RECT[], decltype(&free)> keep(n ? (RECT *)malloc(rbytes) : NULL, free);
    if (n && !keep) return E_OUTOFMEMORY;
    if (n && !dcomp_copy_in(keep.get(), rects, rbytes)) return E_INVALIDARG;
    TileNode *drop = NULL;
    {
        SysvLock l;
        if (tiles) {
            if (drawing || busy) return DCOMPOSITION_ERROR_SURFACE_BEING_RENDERED;
            if (n == 0) {
                drop = tiles;
                tiles = NULL;
                touch();
            } else {
                for (TileNode **pp = &tiles; *pp; ) {
                    TileNode *tl = *pp;
                    LONG cl = (LONG)(tl->gx * VIRT_TILE), ct = (LONG)(tl->gy * VIRT_TILE);
                    LONG cr = (LONG)std::min<uint64_t>((uint64_t)cl + VIRT_TILE, w);
                    LONG cb = (LONG)std::min<uint64_t>((uint64_t)ct + VIRT_TILE, h);
                    bool hit = false;
                    for (UINT k = 0; k < n && !hit; k++)
                        if (keep[k].left < keep[k].right && keep[k].top < keep[k].bottom &&
                            cl < keep[k].right && cr > keep[k].left && ct < keep[k].bottom && cb > keep[k].top)
                            hit = true;
                    if (!hit) { *pp = tl->next; tl->next = drop; drop = tl; touch(); }
                    else pp = &tl->next;
                }
            }
        }
    }
    free_tiles(drop);
    return S_OK;
}
/* the pixels of scroll (NULL: all) moved by dx, dy, as far as they land in clip (NULL: the surface); the others stay */
HRESULT WINAPI Surface::Scroll(const RECT *scroll, const RECT *clip, int dx, int dy)
{
    RECT sr{}, cr{};
    if (scroll && !dcomp_read(scroll, &sr)) return E_INVALIDARG;
    if (clip && !dcomp_read(clip, &cr)) return E_INVALIDARG;
    tt::SelfPin<Surface> pin(this);
    Ctx c(com_ptr(d3d));
    void *ctx = c.ctx;
    void *t = NULL;
    UINT cw = 0, ch = 0, cur_fmt = 0;
    int64_t l0 = 0, t0 = 0, r0 = 0, b0 = 0;
    bool use_sparse = false;
    tt::UnwindUndo clear_busy(nullptr, [](void *p) {
        if (!p) return;
        tt::PlainLock l(lock);
        static_cast<Surface *>(p)->busy = false;
    }, true);
    {
        SysvLock l;
        if (drawing || busy) return DCOMPOSITION_ERROR_SURFACE_BEING_RENDERED;
        const int64_t W = w, H = h;
        r0 = W; b0 = H;   /* where they land */
        if (scroll) { l0 = std::max<int64_t>(l0, sr.left); t0 = std::max<int64_t>(t0, sr.top); r0 = std::min<int64_t>(r0, sr.right); b0 = std::min<int64_t>(b0, sr.bottom); }
        l0 = std::max<int64_t>(l0 + dx, 0); t0 = std::max<int64_t>(t0 + dy, 0); r0 = std::min(r0 + dx, W); b0 = std::min(b0 + dy, H);
        if (clip) { l0 = std::max<int64_t>(l0, cr.left); t0 = std::max<int64_t>(t0, cr.top); r0 = std::min<int64_t>(r0, cr.right); b0 = std::min<int64_t>(b0, cr.bottom); }
        if (l0 >= r0 || t0 >= b0 || (!dx && !dy)) return S_OK;
        if (sparse()) {
            if (!tiles) return S_OK;
            if (!ctx) return DXGI_ERROR_INVALID_CALL_;
            use_sparse = true;
            cur_fmt = fmt;
            busy = true;
            clear_busy.held(this);
        } else {
            if (!tex) return S_OK;
            if (!ctx) return DXGI_ERROR_INVALID_CALL_;
            cw = (UINT)(r0 - l0); ch = (UINT)(b0 - t0);
            cur_fmt = fmt;
            t = com_ptr(tex);
            busy = true;
            clear_busy.held(this);
        }
    }
    if (use_sparse) {
        TileNode *built = NULL;
        tt::UnwindUndo drop_built(nullptr, free_tiles_unwind);
        HRESULT hr = S_OK;
        auto rebuild_cell = [&](UINT gx, UINT gy) {
            if (hr != S_OK || find_tile(built, gx, gy)) return;
            void *raw = make_texture(com_ptr(d3d), ctx, VIRT_TILE, VIRT_TILE, cur_fmt, NULL);
            ComNode *nt = com_adopt(raw);
            if (!nt) { hr = E_OUTOFMEMORY; return; }
            TileNode *nd = new (std::nothrow) TileNode{ gx, gy, nt, built };
            if (!nd) { com_unpin(nt); hr = E_OUTOFMEMORY; return; }
            built = nd;
            drop_built.held(built);
            int64_t cx0 = (int64_t)gx * VIRT_TILE, cy0 = (int64_t)gy * VIRT_TILE;
            int64_t cx1 = cx0 + VIRT_TILE, cy1 = cy0 + VIRT_TILE;
            int64_t il = std::max(cx0, l0), it = std::max(cy0, t0), ir = std::min(cx1, r0), ib = std::min(cy1, b0);
            /* Preserve pixels of existing destination tile outside the scroll landing rect [l0,t0,r0,b0]. */
            if (TileNode *old = find_tile(tiles, gx, gy)) {
                struct Strip { int64_t x0, y0, x1, y1; } strips[4] = {
                    { cx0, cy0, cx1, it }, { cx0, ib, cx1, cy1 }, { cx0, it, il, ib }, { ir, it, cx1, ib }
                };
                for (const Strip &s : strips) {
                    if (s.x0 >= s.x1 || s.y0 >= s.y1) continue;
                    Box b = { (UINT)(s.x0 - cx0), (UINT)(s.y0 - cy0), 0, (UINT)(s.x1 - cx0), (UINT)(s.y1 - cy0), 1 };
                    d11_copy_subres(ctx, nt->ptr, (UINT)(s.x0 - cx0), (UINT)(s.y0 - cy0), com_ptr(old->tex), &b);
                }
            }
            /* Composite shifted pixels from every overlapping source tile into [il,it,ir,ib]. */
            for (TileNode *st = tiles; st; st = st->next) {
                int64_t sx0 = (int64_t)st->gx * VIRT_TILE, sy0 = (int64_t)st->gy * VIRT_TILE;
                int64_t dl = std::max(il, sx0 + dx), dt = std::max(it, sy0 + dy);
                int64_t dr = std::min(ir, sx0 + VIRT_TILE + dx), db = std::min(ib, sy0 + VIRT_TILE + dy);
                if (dl >= dr || dt >= db) continue;
                Box b = { (UINT)(dl - dx - sx0), (UINT)(dt - dy - sy0), 0, (UINT)(dr - dx - sx0), (UINT)(db - dy - sy0), 1 };
                d11_copy_subres(ctx, nt->ptr, (UINT)(dl - cx0), (UINT)(dt - cy0), com_ptr(st->tex), &b);
            }
        };
        for (TileNode *tl = tiles; tl && hr == S_OK; tl = tl->next) {
            int64_t cx0 = (int64_t)tl->gx * VIRT_TILE, cy0 = (int64_t)tl->gy * VIRT_TILE;
            if (cx0 < r0 && cx0 + VIRT_TILE > l0 && cy0 < b0 && cy0 + VIRT_TILE > t0)
                rebuild_cell(tl->gx, tl->gy);
            int64_t dl = std::max(l0, cx0 + dx), dt = std::max(t0, cy0 + dy);
            int64_t dr = std::min(r0, cx0 + VIRT_TILE + dx), db = std::min(b0, cy0 + VIRT_TILE + dy);
            if (dl < dr && dt < db) {
                UINT gx0 = (UINT)(dl / VIRT_TILE), gx1 = (UINT)((dr - 1) / VIRT_TILE);
                UINT gy0 = (UINT)(dt / VIRT_TILE), gy1 = (UINT)((db - 1) / VIRT_TILE);
                for (UINT gy = gy0; gy <= gy1 && hr == S_OK; gy++)
                    for (UINT gx = gx0; gx <= gx1 && hr == S_OK; gx++)
                        rebuild_cell(gx, gy);
            }
        }
        TileNode *drop = NULL;
        {
            SysvLock l;
            drop_built.end();
            if (hr == S_OK) {
                while (built) {
                    TileNode *bn = built;
                    built = bn->next;
                    if (TileNode *ex = find_tile(tiles, bn->gx, bn->gy)) {
                        ComNode *ot = ex->tex;
                        ex->tex = bn->tex;
                        bn->tex = ot;
                        SrvBox *os = ex->srv;
                        ex->srv = bn->srv;
                        bn->srv = os;
                        bn->next = drop;
                        drop = bn;
                    } else {
                        bn->next = tiles;
                        tiles = bn;
                    }
                }
                touch();
            } else {
                drop = built;
                built = NULL;
            }
            busy = false;
            clear_busy.end();
        }
        free_tiles(drop);
        return hr;
    }
    /* D3D11 has no copy within one texture whose parts overlap: over another one, off dcomp::lock */
    HRESULT hr = S_OK;
    void *tmp = sc_texture(com_ptr(d3d), cw, ch, cur_fmt, 0);
    if (!tmp) {
        hr = E_OUTOFMEMORY;
    } else {
        tt::UnwindUndo drop_tmp(tmp, d11_rel_unwind);
        Box from = { (UINT)(l0 - dx), (UINT)(t0 - dy), 0, (UINT)(r0 - dx), (UINT)(b0 - dy), 1 }, all = { 0, 0, 0, cw, ch, 1 };
        d11_copy_subres(ctx, tmp, 0, 0, t, &from);
        d11_copy_subres(ctx, t, (UINT)l0, (UINT)t0, tmp, &all);
        drop_tmp.end();
        rel(tmp);
    }
    {
        SysvLock l;
        busy = false;
        clear_busy.end();
        if (hr == S_OK) touch();
    }
    return hr;
}
/* IDCompositionSurfaceFactory: surfaces of the same composition device drawn with another D3D11 device */
struct SurfaceFactory final : Obj<IDCompSurfaceFactory, DCompKind::SurfaceFactory> {
    void *d3d;   /* referenced */
    SurfaceFactory(Core *c, void *d) : Obj(c), d3d(d) {}
    void destroy() override { void *d = d3d; delete this; rel(d); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return answer(iid, out, { &IID_IDCompositionSurfaceFactory }); }
    HRESULT WINAPI CreateSurface(UINT w, UINT h, UINT f, UINT a, IDCompSurface **out) override { return core_surface(core, d3d, w, h, f, a, false, (void **)out); }
    HRESULT WINAPI CreateVirtualSurface(UINT w, UINT h, UINT f, UINT a, IDCompVirtualSurface **out) override { return core_surface(core, d3d, w, h, f, a, true, (void **)out); }
};
HRESULT WINAPI core_surface_factory(Core *c, tt::IUnknown *dev, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL)) return E_INVALIDARG;
    void *d3d = NULL;
    if (!dev || !dcomp_vtable_ok(dev) || qi_guest(dev, IID_ID3D11Device, &d3d) < 0 || !d3d) return E_INVALIDARG;   /* as DCompositionCreateDevice2: only D3D11 rendering devices */
    auto *sf = new (std::nothrow) SurfaceFactory(c, d3d);
    if (!sf) { rel(d3d); return E_OUTOFMEMORY; }
    sf->publish();
    if (!tt_poke(out, static_cast<void *>(static_cast<IDCompSurfaceFactory *>(sf)))) {
        sf->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}
HRESULT WINAPI Surface::Resize(UINT nw, UINT nh)
{
    if (!virt) return E_NOTIMPL;
    if (nw > MAX_VIRT_SURFACE || nh > MAX_VIRT_SURFACE) return E_INVALIDARG;
    tt::SelfPin<Surface> pin(this);
    bool want_sparse = nw > MAX_D3D11_TEX || nh > MAX_D3D11_TEX;
    if (!nw || !nh) {
        ComNode *drop_tex = NULL;
        SrvBox *drop_srv = NULL;
        TileNode *drop_tiles = NULL;
        {
            SysvLock l;
            if (drawing || busy) return DCOMPOSITION_ERROR_SURFACE_BEING_RENDERED;
            if (nw == w && nh == h) { touch(); return S_OK; }
            drop_tex = tex; tex = NULL;
            drop_srv = tex_srv; tex_srv = NULL;
            drop_tiles = tiles; tiles = NULL;
            w = nw; h = nh;
            touch();
        }
        tt::UnwindUndo dt_u(drop_tiles, free_tiles_unwind), tx_u(drop_tex, com_unpin_cb);
        srv_box_unpin(drop_srv);
        tx_u.end(); com_unpin(drop_tex);
        dt_u.end(); free_tiles(drop_tiles);
        return S_OK;
    }
    if (want_sparse) {
        TileNode *fast_drop = NULL;
        bool fast_done = false;
        {
            SysvLock l;
            if (drawing || busy) return DCOMPOSITION_ERROR_SURFACE_BEING_RENDERED;
            if (nw == w && nh == h) { touch(); return S_OK; }
            if (!tex) {
                bool has_clipped_edge = false;
                for (TileNode *tl = tiles; tl; tl = tl->next) {
                    UINT cx0 = tl->gx * VIRT_TILE, cy0 = tl->gy * VIRT_TILE;
                    if (cx0 < nw && cy0 < nh && ((nw < w && cx0 + VIRT_TILE > nw) || (nh < h && cy0 + VIRT_TILE > nh))) {
                        has_clipped_edge = true;
                        break;
                    }
                }
                if (!has_clipped_edge) {
                    for (TileNode **pp = &tiles; *pp; ) {
                        TileNode *tl = *pp;
                        if (tl->gx * VIRT_TILE >= nw || tl->gy * VIRT_TILE >= nh) { *pp = tl->next; tl->next = fast_drop; fast_drop = tl; }
                        else pp = &tl->next;
                    }
                    w = nw; h = nh;
                    touch();
                    fast_done = true;
                }
            }
        }
        if (fast_done) { free_tiles(fast_drop); return S_OK; }
    }
    Ctx c(com_ptr(d3d));
    void *old_tex = NULL;
    UINT cur_fmt = 0, old_w = 0, old_h = 0;
    tt::UnwindUndo clear_busy(nullptr, [](void *p) {
        if (!p) return;
        tt::PlainLock l(lock);
        static_cast<Surface *>(p)->busy = false;
    }, true);
    {
        SysvLock l;
        if (drawing || busy) return DCOMPOSITION_ERROR_SURFACE_BEING_RENDERED;
        if (nw == w && nh == h) { touch(); return S_OK; }
        old_tex = com_ptr(tex);
        old_w = w; old_h = h;
        cur_fmt = fmt;
        busy = true;
        clear_busy.held(this);
    }
    if (want_sparse) {
        TileNode *built = NULL;
        tt::UnwindUndo drop_built(nullptr, free_tiles_unwind);
        HRESULT hr = S_OK;
        if (old_tex) {
            UINT kw = std::min(old_w, nw), kh = std::min(old_h, nh);
            UINT gx1 = (kw - 1) / VIRT_TILE, gy1 = (kh - 1) / VIRT_TILE;
            for (UINT gy = 0; gy <= gy1 && hr == S_OK; gy++) {
                for (UINT gx = 0; gx <= gx1; gx++) {
                    void *raw = make_texture(com_ptr(d3d), c.ctx, VIRT_TILE, VIRT_TILE, cur_fmt, NULL);
                    ComNode *nt = com_adopt(raw);
                    if (!nt) { hr = E_OUTOFMEMORY; break; }
                    TileNode *nd = new (std::nothrow) TileNode{ gx, gy, nt, built };
                    if (!nd) { com_unpin(nt); hr = E_OUTOFMEMORY; break; }
                    built = nd;
                    drop_built.held(built);
                    if (c.ctx) {
                        UINT cx0 = gx * VIRT_TILE, cy0 = gy * VIRT_TILE;
                        Box b = { cx0, cy0, 0, std::min(cx0 + VIRT_TILE, kw), std::min(cy0 + VIRT_TILE, kh), 1 };
                        d11_copy_subres(c.ctx, nt->ptr, 0, 0, old_tex, &b);
                    }
                }
            }
        } else {
            for (TileNode *tl = tiles; tl && hr == S_OK; tl = tl->next) {
                UINT cx0 = tl->gx * VIRT_TILE, cy0 = tl->gy * VIRT_TILE;
                if (cx0 >= nw || cy0 >= nh) continue;
                if (!((nw < old_w && cx0 + VIRT_TILE > nw) || (nh < old_h && cy0 + VIRT_TILE > nh))) continue;
                void *raw = make_texture(com_ptr(d3d), c.ctx, VIRT_TILE, VIRT_TILE, cur_fmt, NULL);
                ComNode *nt = com_adopt(raw);
                if (!nt) { hr = E_OUTOFMEMORY; break; }
                TileNode *nd = new (std::nothrow) TileNode{ tl->gx, tl->gy, nt, built };
                if (!nd) { com_unpin(nt); hr = E_OUTOFMEMORY; break; }
                built = nd;
                drop_built.held(built);
                if (c.ctx) {
                    Box b = { 0, 0, 0, std::min(VIRT_TILE, nw - cx0), std::min(VIRT_TILE, nh - cy0), 1 };
                    d11_copy_subres(c.ctx, nt->ptr, 0, 0, com_ptr(tl->tex), &b);
                }
            }
        }
        ComNode *drop_tex = NULL;
        SrvBox *drop_srv = NULL;
        TileNode *drop_tiles = NULL;
        {
            SysvLock l;
            drop_built.end();
            if (hr == S_OK) {
                if (old_tex) {
                    drop_tex = tex; tex = NULL;
                    drop_srv = tex_srv; tex_srv = NULL;
                    drop_tiles = tiles; tiles = built; built = NULL;
                } else {
                    for (TileNode **pp = &tiles; *pp; ) {
                        TileNode *tl = *pp;
                        if (tl->gx * VIRT_TILE >= nw || tl->gy * VIRT_TILE >= nh) { *pp = tl->next; tl->next = drop_tiles; drop_tiles = tl; }
                        else pp = &tl->next;
                    }
                    while (built) {
                        TileNode *bn = built; built = bn->next;
                        if (TileNode *ex = find_tile(tiles, bn->gx, bn->gy)) {
                            ComNode *ot = ex->tex; ex->tex = bn->tex; bn->tex = ot;
                            SrvBox *os = ex->srv; ex->srv = bn->srv; bn->srv = os;
                            bn->next = drop_tiles; drop_tiles = bn;
                        } else { bn->next = tiles; tiles = bn; }
                    }
                }
                w = nw; h = nh;
                touch();
            } else {
                drop_tiles = built; built = NULL;
            }
            busy = false;
            clear_busy.end();
        }
        tt::UnwindUndo dt_u(drop_tiles, free_tiles_unwind), tx_u(drop_tex, com_unpin_cb);
        srv_box_unpin(drop_srv);
        tx_u.end(); com_unpin(drop_tex);
        dt_u.end(); free_tiles(drop_tiles);
        return hr;
    }
    void *raw_t = make_texture(com_ptr(d3d), c.ctx, nw, nh, cur_fmt, old_tex);
    ComNode *t = com_adopt(raw_t);
    if (!t) {
        SysvLock l;
        busy = false;
        clear_busy.end();
        return E_OUTOFMEMORY;
    }
    tt::UnwindUndo drop_t(t, com_unpin_cb);
    if (!old_tex && tiles && c.ctx) {
        for (TileNode *tl = tiles; tl; tl = tl->next) {
            UINT cx0 = tl->gx * VIRT_TILE, cy0 = tl->gy * VIRT_TILE;
            if (cx0 >= nw || cy0 >= nh) continue;
            UINT cw = std::min(VIRT_TILE, nw - cx0), ch = std::min(VIRT_TILE, nh - cy0);
            Box b = { 0, 0, 0, cw, ch, 1 };
            d11_copy_subres(c.ctx, t->ptr, cx0, cy0, com_ptr(tl->tex), &b);
        }
    }
    ComNode *drop_tex = NULL;
    SrvBox *drop_srv = NULL;
    TileNode *drop_tiles = NULL;
    {
        SysvLock l;
        drop_tex = tex;
        drop_srv = tex_srv;
        tex_srv = NULL;
        drop_tiles = tiles;
        tiles = NULL;
        tex = t; w = nw; h = nh;
        busy = false;
        clear_busy.end();
        touch();
    }
    drop_t.end();
    tt::UnwindUndo dt_u(drop_tiles, free_tiles_unwind), tx_u(drop_tex, com_unpin_cb);
    srv_box_unpin(drop_srv);
    tx_u.end(); com_unpin(drop_tex);
    dt_u.end(); free_tiles(drop_tiles);
    return S_OK;
}

struct SurfaceHandleContent final : Obj<tt::IUnknown, DCompKind::SurfaceHandle> {
    tt_object *obj = NULL;
    SurfaceHandleContent(Core *c, tt_object *o) : Obj(c), obj(o) {}
    void destroy() override
    {
        tt_object *o = obj;
        { SysvLock l; obj = NULL; }
        if (o) tt_object_release(o);
        delete this;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return answer(iid, out, {});
    }
};

/* typed live-object lookups returning an owned COM ref (NULL: not ours, wrong subclass, or another device) */
RectClip *as_rect_clip_ref(tt::IUnknown *p, Core *owner)
{
    RectClip *rc = static_cast<RectClip *>(dcomp_live_ref<IDCompRectClip>(p, DCompKind::RectClip));
    if (rc && rc->core != owner) { rc->Release(); return NULL; }
    return rc;
}
Surface *as_surface_ref(tt::IUnknown *p, Core *owner)
{
    Surface *s = static_cast<Surface *>(dcomp_live_ref<IDCompVirtualSurface>(p, DCompKind::Surface));
    if (s && s->core != owner) { s->Release(); return NULL; }
    return s;
}
struct HwndSurfaceContent final : Obj<tt::IUnknown, DCompKind::HwndSurface> {
    HWND hwnd = NULL;
    HwndSurfaceContent(Core *c, HWND h) : Obj(c), hwnd(h) {}
    void destroy() override { delete this; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return answer(iid, out, {}); }
};
SurfaceHandleContent *as_surface_handle_ref(tt::IUnknown *p, Core *owner)
{
    SurfaceHandleContent *hc = static_cast<SurfaceHandleContent *>(dcomp_live_ref<tt::IUnknown>(p, DCompKind::SurfaceHandle));
    if (hc && hc->core != owner) { hc->Release(); return NULL; }
    return hc;
}
HwndSurfaceContent *as_hwnd_surface_ref(tt::IUnknown *p, Core *owner)
{
    HwndSurfaceContent *hs = static_cast<HwndSurfaceContent *>(dcomp_live_ref<tt::IUnknown>(p, DCompKind::HwndSurface));
    if (hs && hs->core != owner) { hs->Release(); return NULL; }
    return hs;
}

#include "dcomp_effects.inc"

struct Visual final : Obj<IDCompVisual, DCompKind::Visual> {
    Val ox, oy, opacity = { 1 };
    M3x2 m = { 1, 0, 0, 1, 0, 0 };
    Xform *xf = NULL;             /* the transform object instead of m; referenced */
    M44 m3 = ident44; Xform *xf3 = NULL;   /* IDCompositionVisual3's 3D transform, the same way */
    EffectGroup *group = NULL; Xform *effect = NULL; FilterBase *filter = NULL;   /* the effect: group, transform, or filter effect; referenced */
    int opacity_mode = -1, backface = -1;   /* -1: the parent's */
    bool has_clip = false; RectF clip = {};
    RectClip *clipobj = NULL;
    tt::IUnknown *content = NULL; bool content_sc = false, content_handle = false, content_sh = false;   /* a composition swapchain, surface, or surface handle */
    Visual *parent = NULL;
    std::vector<Visual *> kids;   /* bottom to top; each holds a reference */
    Visual *transform_parent = NULL;          /* non-owning; cleared on destroy */
    std::vector<Visual *> transform_kids;     /* non-owning backlinks for destroy cleanup */
    int snap_idx = -1, snap_end = -1;         /* transient DFS preorder range during resolve_transform_parents (under Lock) */
    Target *target = NULL;        /* the root of this target */
    bool visible = true;
    using Obj::Obj;
    void destroy() override;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return answer(iid, out, { &IID_IDCompositionVisual, &IID_IDCompositionVisual2, &IID_IDCompositionVisualDebug, &IID_IDCompositionVisual3 }); }
    HRESULT WINAPI SetOffsetXA(void *a) override { return follow(ox, a); }
    HRESULT WINAPI SetOffsetX(float v) override { return set(ox, v); }
    HRESULT WINAPI SetOffsetYA(void *a) override { return follow(oy, a); }
    HRESULT WINAPI SetOffsetY(float v) override { return set(oy, v); }
    HRESULT WINAPI SetTransformO(tt::IUnknown *t) override
    {
        Xform *x = t ? as_xform_ref(t, core) : NULL;
        if (t && (!x || x->d3)) { if (x) x->self->Release(); return E_INVALIDARG; }
        Xform *old = NULL;
        { Lock l; touch(); old = xf; xf = x; m = { 1, 0, 0, 1, 0, 0 }; }
        if (old) old->self->Release();
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetTransform(const M3x2 &v) override
    {
        M3x2 mv;
        if (!dcomp_read_ref(v, &mv) || !all_finite(&mv.m11, 6)) return E_INVALIDARG;
        Xform *old = NULL;
        { Lock l; touch(); old = xf; xf = NULL; m = mv; }
        if (old) old->self->Release();
        return S_OK;
    }
    HRESULT WINAPI SetTransformParent(IDCompVisual *v) override;
    HRESULT WINAPI SetEffect(tt::IUnknown *e) override
    {
        EffectGroup *g = e ? as_effect_group_ref(e, core) : NULL;
        Xform *x = (e && !g) ? as_xform_ref(e, core) : NULL;
        FilterBase *f = (e && !g && !x) ? as_filter_effect_ref(e, core) : NULL;
        if (e && !g && !x && !f) return E_INVALIDARG;
        EffectGroup *old_g = NULL;
        Xform *old_e = NULL;
        FilterBase *old_f = NULL;
        { Lock l; touch(); old_g = group; group = g; old_e = effect; effect = x; old_f = filter; filter = f; }
        if (old_g) old_g->Release();
        if (old_e) old_e->self->Release();
        if (old_f) old_f->self->Release();
        return S_OK;
    }
    HRESULT WINAPI SetBitmapInterpolationMode(int mode) override { return mode < -1 || mode > 2 ? E_INVALIDARG : S_OK; }
    HRESULT WINAPI SetBorderMode(int mode) override { return mode < -1 || mode > 2 ? E_INVALIDARG : S_OK; }
    HRESULT WINAPI SetClipO(tt::IUnknown *c) override;
    HRESULT WINAPI TT_NOSP SetClip(const RectF &r) override
    {
        RectF rv;
        if (!dcomp_read_ref(r, &rv) || !all_finite(&rv.l, 4)) return E_INVALIDARG;
        RectClip *old = NULL;
        { Lock l; touch(); old = clipobj; clipobj = NULL; has_clip = true; clip = rv; }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI SetContent(tt::IUnknown *c) override;
    HRESULT WINAPI AddVisual(IDCompVisual *v, BOOL above, IDCompVisual *refv) override;
    HRESULT WINAPI RemoveVisual(IDCompVisual *v) override;
    HRESULT WINAPI RemoveAllVisuals() override;
    HRESULT WINAPI SetCompositeMode(int mode) override { return mode < -1 || mode > 2 ? E_INVALIDARG : S_OK; }
    HRESULT WINAPI SetOpacityMode(int mode) override { if (mode < -1 || mode > 1) return E_INVALIDARG; Lock l; touch(); opacity_mode = mode; return S_OK; }   /* LAYER, MULTIPLY, INHERIT */
    HRESULT WINAPI SetBackFaceVisibility(int v) override { if (v < -1 || v > 1) return E_INVALIDARG; Lock l; touch(); backface = v; return S_OK; }   /* VISIBLE, HIDDEN, INHERIT */
    HRESULT WINAPI EnableHeatMap(const float *) override { return S_OK; }
    HRESULT WINAPI DisableHeatMap() override { return S_OK; }
    HRESULT WINAPI EnableRedrawRegions() override { return S_OK; }
    HRESULT WINAPI DisableRedrawRegions() override { return S_OK; }
    HRESULT WINAPI SetDepthMode(int mode) override
    {
        if (mode < -1 || mode > 3) return E_INVALIDARG;
        if (mode > 0) TT_TRACE("dcomp: visual %p: depth mode %d composed in the tree's order\n", (void *)this, mode);
        return S_OK;
    }
    /* a visual is flat and so is what its parent sees of it (DCOMPOSITION_DEPTH_MODE_TREE): a depth alone moves nothing */
    HRESULT WINAPI SetOffsetZA(void *a) override { return curve_of(a, core) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetOffsetZ(float v) override { return isfinite(v) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetOpacityA(void *a) override { return follow(opacity, a); }
    HRESULT WINAPI SetOpacity(float v) override { return set(opacity, v); }
    HRESULT WINAPI SetTransform3DO(tt::IUnknown *t) override
    {
        Xform *x = t ? as_xform_ref(t, core) : NULL;
        if (t && !x) return E_INVALIDARG;
        Xform *old = NULL;
        { Lock l; touch(); old = xf3; xf3 = x; m3 = ident44; }
        if (old) old->self->Release();
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetTransform3D(const M44 &v) override
    {
        M44 mv;
        if (!dcomp_read_ref(v, &mv) || !all_finite(&mv.m[0][0], 16)) return E_INVALIDARG;
        Xform *old = NULL;
        { Lock l; touch(); old = xf3; xf3 = NULL; m3 = mv; }
        if (old) old->self->Release();
        return S_OK;
    }
    HRESULT WINAPI SetVisible(BOOL v) override { Lock l; touch(); visible = v != FALSE; return S_OK; }
};
Visual *as_visual_ref(IDCompVisual *v) { return static_cast<Visual *>(dcomp_live_ref<IDCompVisual>(v, DCompKind::Visual)); }

/* What a target shows: its tree as the last Commit found it, since a present composes at any time and must not
 * show changes the program has not committed. Flat, parents before their children. */
struct Cut { Hom inv; float v[12]; };   /* a clip the target's pixel grid cannot express: target -> the clip's space, the rectangle and radii (as RectClip::v) */
constexpr int max_cuts = 4;   /* such clips on one visual (gen/gen_dcomp_shaders.py); further ones count as their bounds */
struct Node {
    int parent;                  /* its index, -1: the root */
    int transform_parent;        /* override index for transform inheritance, -1: use parent */
    Hom m; bool turned;          /* the visual's space to its parent's; turned: it shows its back there */
    bool multiply, hide_back;    /* DCOMPOSITION_OPACITY_MODE_MULTIPLY, DCOMPOSITION_BACKFACE_VISIBILITY_HIDDEN */
    bool visible, has_clip; float clip[12];   /* as RectClip::v */
    float opacity;
    tt::IUnknown *content; bool content_sc, content_handle, content_sh;   /* as Visual's; referenced */
    /* in the target (place): the transform, whether it shows its back, the bounds of the clips on the way and those that
     * are more than their bounds (Scene::cuts), the layer it is in (-1: the target) and its opacity there (0: nothing shown) */
    Hom g; bool back; RECT cut; int cuts[max_cuts], ncuts; int layer; float alpha;
};
/* a subtree with an opacity of its own: composed as one picture, which is then faded (its parts may overlap) */
struct Layer { int parent, depth; float alpha; };   /* parent: the layer it is in, -1: the target */
constexpr int max_layers = 8;   /* within each other: each a texture of the target's size; further ones fade their parts one by one */
/* a transform object of which something is animated (or its members'), and what a node's m, clip and opacity come from */
struct Frozen { XKind kind; Val p[16]; std::vector<int> members; M44 m; };
struct Source {
    int node;
    struct { M44 m; int xform; bool ident; } t[3];   /* the visual's transform, its effect's, IDCompositionVisual3's, applied in this order; xform: Scene::xforms, -1: m */
    Val ox, oy, opacity, fade /* the effect group's */, clip[12];
};
/* caller holds Lock */
static SwapChain *node_swapchain_locked(const Node &n)
{
    if (!n.content) return NULL;
    if (n.content_sc) return static_cast<SwapChain *>(static_cast<IDXGISwapChain4_ *>(n.content));
    if (n.content_sh) {
        SurfaceHandleContent *hc = static_cast<SurfaceHandleContent *>(n.content);
        if (hc->obj && hc->obj->type == TT_OBJ_CUSTOM && hc->obj->u.custom.kind == DCOMP_SURFACE_HANDLE_KIND && hc->obj->u.custom.data)
            return static_cast<DcompSurfaceHandleState *>(hc->obj->u.custom.data)->sc;
    }
    return NULL;
}
struct Scene {
    std::vector<Node> nodes; std::vector<Cut> cuts; std::vector<Layer> layers;   /* layers: parents before their children */
    std::vector<Frozen> xforms; std::vector<Source> sources;   /* of the animated nodes, empty: none is */
    int64_t next = never;   /* when the first of their values changes next (QPC) */
    Scene() = default;
    Scene(Scene &&o) : Scene() { *this = std::move(o); }
    Scene &operator=(Scene &&o) { std::swap(nodes, o.nodes); std::swap(cuts, o.cuts); std::swap(layers, o.layers); std::swap(xforms, o.xforms); std::swap(sources, o.sources); std::swap(next, o.next); return *this; }
    ~Scene() { for (Node &n : nodes) if (n.content) n.content->Release(); }
    bool shows(void *content) const
    {
        for (const Node &n : nodes) {
            if (n.content == content) return true;
            if (SwapChain *sc = node_swapchain_locked(n))
                if (static_cast<void *>(static_cast<IDXGISwapChain4_ *>(sc)) == content) return true;
        }
        return false;
    }
};
struct Item { ComNode *tex; Hom m; RECT cut; int cuts[max_cuts]; int ncuts; int layer; float opacity; bool opaque; UINT w, h; SrvBox *srv_box = NULL; void **layer_srv = NULL; };   /* tex/srv_box host-pinned; clips copied by value so compose runs off-lock */
struct TargetJunk {
    void *rtv = NULL, *bb = NULL, *chain = NULL;
    ComNode *adev = NULL, *chain_dev = NULL;
    HANDLE latency = NULL;
    Pipe *pipe = NULL;
    Visual *old_root = NULL;
    Scene scene;
    std::vector<Item> stale_items;
    void release()
    {
        if (tt_unwind_ending) return;
        while (!stale_items.empty()) {
            Item &back = stale_items.back();
            if (SrvBox *sb = back.srv_box) { back.srv_box = NULL; __atomic_signal_fence(__ATOMIC_SEQ_CST); srv_box_unpin(sb); continue; }
            ComNode *tx = back.tex;
            stale_items.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (tx) com_unpin(tx);
        }
        for (void **o : { &rtv, &bb, &chain }) {
            if (void *p = *o) { *o = NULL; __atomic_signal_fence(__ATOMIC_SEQ_CST); rel(p); }
        }
        if (ComNode *p = chain_dev) { chain_dev = NULL; __atomic_signal_fence(__ATOMIC_SEQ_CST); com_unpin(p); }
        if (ComNode *p = adev) { adev = NULL; __atomic_signal_fence(__ATOMIC_SEQ_CST); com_unpin(p); }
        tt_vk_blend_next(NULL);   /* (as rel_chain) */
        if (HANDLE h = latency) { latency = NULL; __atomic_signal_fence(__ATOMIC_SEQ_CST); k32_close(h); }
        if (Pipe *p = pipe) { pipe = NULL; __atomic_signal_fence(__ATOMIC_SEQ_CST); pipe_free(p); }
        while (!scene.nodes.empty()) {
            tt::IUnknown *u = scene.nodes.back().content;
            scene.nodes.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (u) u->Release();
        }
        scene = Scene();
        if (Visual *r = old_root) { old_root = NULL; __atomic_signal_fence(__ATOMIC_SEQ_CST); r->Release(); }
    }
    ~TargetJunk() { release(); }
};
static void target_junk_drop_seh(void *p)
{
    if (!p || tt_unwind_ending) return;
    TargetJunk *j = static_cast<TargetJunk *>(p);
    tt::UnwindUndo retry(j, target_junk_drop_seh, false, true);
    j->release();
    retry.end();
    delete j;
}
struct Target final : Obj<IDCompTarget, DCompKind::Target> {
    HWND hwnd = NULL; bool topmost = false;
    Visual *root = NULL;
    void *chain = NULL; ComNode *chain_dev = NULL;   /* our swapchain on hwnd, and the D3D11 device it was made with (host-pinned) */
    /* chain made for the animator (target_chain): its frame-latency waitable object (NULL: none), and the counts of it
     * that presents of program threads could not take (the animator takes them before its own) */
    bool waitable = false; HANDLE latency = NULL; int debt = 0;
    /* new_chain failed (at fail_w x fail_h): not again before retry (QPC) unless the size changes */
    bool failed = false; UINT fail_w = 0, fail_h = 0; int64_t retry = 0;
    bool switching = false;   /* the animator replaces chain (animator_switch): busy, but a compose is left to it, not waited for */
    Pipe *pipe = NULL;                       /* drawing on chain_dev (scaled, translucent content) */
    void *bb = NULL, *rtv = NULL;            /* chain's buffer 0 and its render target view (kept: review 107 M3) */
    UINT cw = 0, ch = 0;
    /* alpha: chain is one whose transparent pixels show what is below the tree (the window's own pixels, its parent, the
     * desktop), as on Windows. While something opaque covers the whole window it is an opaque one: that costs the
     * compositor no blending, and it can put it on a plane. covered: composes in a row that would do with an opaque
     * one; at cover_after a new one is made (twice as many after each change back, for trees that keep changing) */
    bool alpha = false; UINT covered = 0, cover_after = 30;
    Scene scene;
    Scene spare_scene;                      /* double-buffered reusable commit scratch (nodes always empty off-lock) */
    std::vector<Visual *> commit_vis_order; /* reusable scratch for snapshot/resolve_transform_parents under lock */
    uint64_t scene_gen = 0, composed_gen = 0;   /* core->gen of the Commit that made scene; scene_gen when last composed */
    /* one compose + present of chain at a time, in order (review 107 R-M2): set under the lock when compose hands the
     * chain out, cleared under the lock after its Present; others wait (idle_cv). pending: a compose that could not
     * wait (DO_NOT_WAIT, or the wait timed out), done by the presenting thread after its present. */
    bool presenting = false, pending = false;
    int claims = 0; pthread_t last = {};   /* threads that wait to compose it or are on their way to the context; who presented it last */
    bool unheard = false;   /* last waited for a claim in vain: no more waits until another thread composed */
    /* the animator (dcomp_animator.inc): whether it may use the device adev (host-pinned). ASK: not asked yet, OFF: the
     * program turned the protection off, so it is the one to turn it on again */
    ComNode *adev = NULL; enum { NEVER, ASK, OFF, YES } may = NEVER;
    bool by_animator = false;   /* presenting, and the animator is */
    int64_t frame = 0;     /* the frame (its time, QPC) last composed with animated values */
    int64_t presented = 0; bool steady = false;   /* the same of the program's last Present, and whether it presents every frame (the animator then has nothing to do) */
    LONG in_present = 0;   /* presents of chain under way (test hook: never more than one) */
    /* Reusable per-target compose scratch buffers (exclusively owned by the sole thread in compose_with) */
    std::vector<Item> scratch_items;
    std::vector<Cut> scratch_cuts;
    std::vector<Layer> scratch_layers;
    std::vector<RECT> scratch_holes, scratch_choles;
    std::vector<int> scratch_lcnt;
    uint64_t scratch_cuts_gen = 0;
    /* Threads that found it in `targets` (under the lock) and go on without the lock hold it (holds). They are no COM
     * references: the program's last Release takes it off its window, its root and its contents at once (dead), and the last
     * hold frees the memory. */
    int holds = 0; bool dead = false;
    using Obj::Obj;
    Target *drop(TargetJunk *j) { if (!--holds && dead) { close(j); return this; } return NULL; }   /* under the lock; caller releases j & deletes result outside lock */
    /* detach swapchain & pipe into j under lock so COM Release runs off-lock (preserves Ctx -> lock order) */
    void drop_chain(TargetJunk *j)
    {
        if (rtv) { j->rtv = rtv; rtv = NULL; }
        if (bb) { j->bb = bb; bb = NULL; }
        if (chain) { j->chain = chain; chain = NULL; }
        if (chain_dev) { j->chain_dev = chain_dev; chain_dev = NULL; }
        if (latency) { j->latency = latency; latency = NULL; }
        waitable = false; debt = 0;
    }
    void close(TargetJunk *j)
    {
        if (adev) { j->adev = adev; adev = NULL; }
        drop_chain(j);
        if (pipe) { j->pipe = pipe; pipe = NULL; }
        if (!scratch_items.empty()) j->stale_items.swap(scratch_items);
        if (!scene.nodes.empty()) j->scene = std::move(scene);
        scene = Scene();
    }
    void destroy() override
    {
        animator_drain_retired_waits();
        TargetJunk *junk = new (std::nothrow) TargetJunk();
        TargetJunk fallback;
        TargetJunk *jp = junk ? junk : &fallback;
        Target *del = NULL;
        tt::UnwindUndo junk_u(junk, target_junk_drop_seh, false, true);
        tt::UnwindUndo idle_u((void *)nullptr, idle_wait_unwind, true);
        {
            SysvLock l;
            dead = true;
            targets.erase(std::remove(targets.begin(), targets.end(), this), targets.end());
            jp->old_root = root; root = NULL;
            if (jp->old_root) jp->old_root->target = NULL;
            wake_animator();   /* (nothing left to do for it, maybe) */
            /* the window's next target makes its own swapchain there: this one goes first. (A hold of its own: the wait lets
             * go of the lock, and so the last other hold could free it meanwhile.) */
            holds++;
            struct timespec until = presenting ? in_ms(500) : timespec{};
            while (presenting && !idle_wait(&until, idle_u)) {}
            if (!presenting) close(jp);
            del = drop(jp);
        }
        idle_u.end();
        delete del;
        junk_u.end();
        if (junk) target_junk_drop_seh(junk);
        else fallback.release();
    }
    /* the D3D11 device of what it shows, host-pinned; NULL: nothing yet. (The first content's; compose finds out if another's
     * is the first one visible.) */
    ComNode *device() const;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return answer(iid, out, { &IID_IDCompositionTarget }); }
    [[gnu::noinline]] HRESULT WINAPI set_root_locked(Visual *nv)
    {
        Visual *old = NULL;
        HRESULT hr = S_OK;
        {
            SysvLock l; touch();
            if (nv && (nv->parent || (nv->target && nv->target != this))) { old = nv; hr = E_INVALIDARG; }   /* a child, or another target's root */
            else if (nv == root) { old = nv; }   /* release our extra ref outside the lock */
            else {
                old = root;
                if (nv) nv->target = this;
                if (old) old->target = NULL;
                root = nv;
            }
        }
        if (old) old->Release();
        return hr;
    }
    HRESULT WINAPI SetRoot(IDCompVisual *v) override
    {
        Visual *nv = v ? as_visual_ref(v) : NULL;
        if (v && (!nv || nv->core != core)) { if (nv) nv->Release(); return E_INVALIDARG; }
        return set_root_locked(nv);
    }
};

static void visual_destroy_cb(void *p)
{
    auto *self = static_cast<Visual *>(p);
    tt::UnwindUndo retry(self, visual_destroy_cb, false, true);
    while (!self->kids.empty()) {
        Visual *x = self->kids.back();
        self->kids.pop_back();
        x->Release();
    }
    if (RectClip *c = self->clipobj) { self->clipobj = NULL; c->Release(); }
    if (Xform *x = self->xf) { self->xf = NULL; x->self->Release(); }
    if (Xform *x = self->xf3) { self->xf3 = NULL; x->self->Release(); }
    if (Xform *x = self->effect) { self->effect = NULL; x->self->Release(); }
    if (EffectGroup *g = self->group) { self->group = NULL; g->Release(); }
    if (FilterBase *f = self->filter) { self->filter = NULL; f->self->Release(); }
    if (tt::IUnknown *ct = self->content) { self->content = NULL; ct->Release(); }
    retry.end();
    delete self;
}
void Visual::destroy()
{
    {
        SysvLock l;
        for (Visual *x : kids) x->parent = NULL;
        if (transform_parent) {
            if (transform_parent != this) {
                auto &tk = transform_parent->transform_kids;
                tk.erase(std::remove(tk.begin(), tk.end(), this), tk.end());
            }
            transform_parent = NULL;
        }
        for (Visual *x : transform_kids) x->transform_parent = NULL;
        transform_kids.clear();
    }
    visual_destroy_cb(this);
}
HRESULT WINAPI Visual::SetClipO(tt::IUnknown *c)
{
    RectClip *rc = NULL;
    if (c) {
        rc = as_rect_clip_ref(c, core);
        if (!rc) return E_INVALIDARG;   /* not ours, wrong subclass, or another device's clip (review 107 R-L5) */
    }
    RectClip *old = NULL;
    { Lock l; touch(); old = clipobj; clipobj = rc; has_clip = false; }
    if (old) old->Release();
    return S_OK;
}
[[gnu::noinline]] static HRESULT WINAPI visual_set_content_locked(Visual *self, tt::IUnknown *nc, bool sc, bool sh, bool surf_h)
{
    tt::IUnknown *old = NULL;
    {
        SysvLock l;
        if (nc == self->content) {
            old = nc;   /* release our extra ref outside the lock */
        } else {
            old = self->content;
            self->content = nc;
            self->content_sc = sc;
            self->content_handle = sh;
            self->content_sh = surf_h;
            self->touch();
        }
    }
    if (old) old->Release();
    return S_OK;
}
HRESULT WINAPI Visual::SetContent(tt::IUnknown *c)
{
    dcomp_drain_retired_chains();
    tt::IUnknown *nc = NULL;
    bool sc = false, sh = false, surf_h = false;
    if (c) {
        if (Surface *s = as_surface_ref(c, core)) {
            nc = static_cast<IDCompVirtualSurface *>(s);
        } else if (SurfaceHandleContent *hc = as_surface_handle_ref(c, core)) {
            nc = static_cast<tt::IUnknown *>(hc);
            sh = true;
            surf_h = true;
        } else if (HwndSurfaceContent *hs = as_hwnd_surface_ref(c, core)) {
            nc = static_cast<tt::IUnknown *>(hs);
            sh = true;
        } else if (SwapChain *sw = as_swapchain_ref(c)) {
            nc = static_cast<IDXGISwapChain4_ *>(sw);
            sc = true;
        } else {
            return E_INVALIDARG;   /* a swapchain not made for composition (a window's, or another DXGI's): shown by nobody (review 107 H2) */
        }
    }
    return visual_set_content_locked(this, nc, sc, sh, surf_h);
}
bool is_ancestor(Visual *a, Visual *v) { for (int d = 0; v && d < 4096; d++, v = v->parent) if (v == a) return true; return false; }
HRESULT WINAPI Visual::SetTransformParent(IDCompVisual *v)
{
    Visual *tp = v ? as_visual_ref(v) : NULL;
    if (v && (!tp || tp->core != core)) {
        if (tp) tp->Release();
        return E_INVALIDARG;
    }
    bool oom = false;
    {
        SysvLock l;
        if (tp != transform_parent) {
            if (tp && tp != this && !tt::try_vec_grow(tp->transform_kids, tp->transform_kids.size() + 1)) {
                oom = true;
            } else {
                if (transform_parent && transform_parent != this) {
                    auto &tk = transform_parent->transform_kids;
                    tk.erase(std::remove(tk.begin(), tk.end(), this), tk.end());
                }
                transform_parent = tp;
                if (tp && tp != this) tp->transform_kids.push_back(this);
                touch();
            }
        }
    }
    if (tp) tp->Release();
    return oom ? E_OUTOFMEMORY : S_OK;
}
HRESULT WINAPI Visual::AddVisual(IDCompVisual *v, BOOL above, IDCompVisual *refv)
{
    Visual *nv = as_visual_ref(v), *rv = refv ? as_visual_ref(refv) : NULL;
    if (!nv || nv->core != core || (refv && !rv)) {
        if (nv) nv->Release();
        if (rv) rv->Release();
        return E_INVALIDARG;
    }
    bool ok = false, oom = false;
    {
        SysvLock l; touch();
        if ((!rv || rv->parent == this) && !nv->parent && !nv->target && !is_ancestor(nv, this)) {   /* not already in a tree, nor a loop */
            if (!tt::try_vec_grow(kids, kids.size() + 1)) {
                oom = true;
            } else {
                size_t at;
                /* with no reference: FALSE puts it on top of its siblings, TRUE at the bottom (as documented) */
                if (!rv) at = above ? 0 : kids.size();
                else { at = (size_t)(std::find(kids.begin(), kids.end(), rv) - kids.begin()); if (above) at++; }
                nv->parent = this;
                kids.insert(kids.begin() + (long)at, nv);   /* transfers nv's ref to kids */
                ok = true;
            }
        }
    }
    if (rv) rv->Release();
    if (!ok) { nv->Release(); return oom ? E_OUTOFMEMORY : E_INVALIDARG; }
    return S_OK;
}
HRESULT WINAPI Visual::RemoveVisual(IDCompVisual *v)
{
    Visual *nv = as_visual_ref(v);
    if (!nv) return E_INVALIDARG;
    bool removed = false;
    {
        SysvLock l; touch();
        auto it = std::find(kids.begin(), kids.end(), nv);
        if (it != kids.end()) {
            kids.erase(it);
            nv->parent = NULL;
            removed = true;
        }
    }
    if (removed) nv->Release();
    nv->Release();
    return removed ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI Visual::RemoveAllVisuals()
{
    std::vector<Visual *> k;
    {
        SysvLock l; touch();
        k.swap(kids);
        for (Visual *x : k) x->parent = NULL;
    }
    for (Visual *x : k) x->Release();
    return S_OK;
}

/* ------------------------------------------------------------------ composition
 * Each content becomes an item: its texture, the transform from its pixels to the target's (the
 * visuals' transforms and offsets down the tree), the clip (axis-aligned bounds of the clips on the way, in
 * target pixels; Cuts for what these do not express), the inherited opacity, and whether its alpha counts (premultiplied) or not. An item placed
 * at whole pixels without scale, fully opaque or the first one, is copied (CopySubresourceRegion); the
 * others are drawn as a textured quad with premultiplied blending, in a device context state of our own
 * (SwapDeviceContextState: the program's pipeline state is untouched). Two shader pairs: the plain quad, and one for
 * perspective and the round or rotated clips on the way (gen/gen_dcomp_shaders.py). */
#include "dcomp_quad.inc"
#include "dcomp_general.inc"
const RECT everything = { -0x40000000, -0x40000000, 0x40000000, 0x40000000 };
RECT isect(RECT a, RECT b) { return { std::max(a.left, b.left), std::max(a.top, b.top), std::min(a.right, b.right), std::min(a.bottom, b.bottom) }; }
LONG clampl(float f) { return f > 1e9f ? 0x40000000 : f < -1e9f ? -0x40000000 : isnan(f) ? 0 : (LONG)f; }
/* the bounds of a rectangle of the visual's space in the target's pixels */
RECT bounds(const Hom &m, RectF r)
{
    float x0 = INFINITY, y0 = INFINITY, x1 = -INFINITY, y1 = -INFINITY, p[3];
    int behind = 0;
    for (int i = 0; i < 4; i++) {
        apply(m, i & 1 ? r.r : r.l, i & 2 ? r.b : r.t, p);
        if (!(p[2] > 1e-6f)) { behind++; continue; }
        if (p[2] != 1) { p[0] /= p[2]; p[1] /= p[2]; }
        x0 = std::min(x0, p[0]); x1 = std::max(x1, p[0]); y0 = std::min(y0, p[1]); y1 = std::max(y1, p[1]);
    }
    if (behind) return behind == 4 ? RECT{ 0, 0, 0, 0 } : everything;   /* partly behind the viewer: it may reach anywhere */
    return { clampl(floorf(x0)), clampl(floorf(y0)), clampl(ceilf(x1)), clampl(ceilf(y1)) };
}
/* the frame DirectComposition composes for now: the next one of the clock GetFrameStatistics shows */
int64_t next_frame() { FrameStats st; core_stats(&st); return st.next; }
/* the time animations set since the last Commit begin, asked for when the first one is met */
struct Begin { int64_t t = 0; int64_t get() { if (!t) t = next_frame(); return t; } };
int Xform::freeze(std::vector<Frozen> &out, uint64_t snapshot, Begin &begin)
{
    if (frozen_in == snapshot) return frozen;
    struct Frame { Xform *x; UINT idx; };
    Frame sbo[32];
    std::vector<Frame> heap;
    size_t n = 1;
    sbo[0] = { this, 0 };
    auto at = [&](size_t i) -> Frame & { return heap.empty() ? sbo[i] : heap[i]; };
    while (n) {
        Frame &top = at(n - 1);
        Xform *cur = top.x;
        if (cur->frozen_in == snapshot) { n--; continue; }
        if (top.idx < cur->members.size()) {
            Xform *ch = cur->members.data[top.idx];
            if (ch->frozen_in != snapshot) {
                if (heap.empty()) {
                    if (n < 32) { sbo[n++] = { ch, 0 }; continue; }
                    if (!tt::try_vec_grow(heap, 64)) return -1;
                    heap.assign(sbo, sbo + 32);
                }
                if (!tt::try_vec_grow(heap, n + 1)) return -1;
                if (heap.size() == n) heap.push_back({ ch, 0 });
                else heap[n] = { ch, 0 };
                n++;
                continue;
            }
            top.idx++;
        } else {
            Frozen f = { cur->kind, {}, {}, cur->m };
            for (int i = 0; i < 16; i++) {
                if (cur->p[i].c) cur->p[i].start(begin.get());
                f.p[i] = cur->p[i];
            }
            if (!cur->members.empty()) {
                if (!tt::try_vec_grow(f.members, cur->members.size())) return -1;
                for (Xform *ch : cur->members) f.members.push_back(ch->frozen);
            }
            if (!tt::try_vec_grow(out, out.size() + 1)) return -1;
            cur->frozen_in = snapshot;
            cur->frozen = (int)out.size();
            out.push_back(std::move(f));
            n--;
        }
    }
    return frozen;
}
M44 matrix44(const M3x2 &v) { return { { { v.m11, v.m12, 0, 0 }, { v.m21, v.m22, 0, 0 }, { 0, 0, 1, 0 }, { v.dx, v.dy, 0, 1 } } }; }
/* n's own values at time t */
void sample(const Scene &s, Node &n, const Source &o, int64_t t)
{
    M44 m = ident44;   /* (most visuals have no transform: no products of identities, a Commit samples every visual) */
    bool any = false;
    for (auto &x : o.t) if (!x.ident) { m = then(m, x.xform >= 0 ? s.xforms[(size_t)x.xform].m : x.m); any = true; }
    n.turned = any && turned(m);
    n.m = moved(flat(m), o.ox.at(t), o.oy.at(t));   /* the transforms, then the offset */
    auto unit = [](float f) { return std::max(0.0f, std::min(1.0f, f)); };
    n.opacity = unit(o.opacity.at(t)) * unit(o.fade.at(t));
    for (int i = 0; i < 12; i++) n.clip[i] = i < 4 ? std::max(-8388608.0f, std::min(8388608.0f, o.clip[i].at(t))) : std::max(0.0f, o.clip[i].at(t));   /* (FLT_MAX as "no limit" would overflow) */
}
/* the tree under root as it is now (under the lock); id: this snapshot's number (Xform); false on OOM */
bool snapshot(Scene &s, Visual *root, uint64_t id, Begin &begin, std::vector<Visual *> &vis_order)
{
    struct Frame { Visual *v; int parent; };
    Frame sbo[64];
    std::vector<Frame> heap;
    bool on_heap = false;
    size_t sp = 0;
    sbo[sp++] = { root, -1 };
    while (on_heap ? !heap.empty() : sp > 0) {
        Frame cur;
        if (on_heap) {
            cur = heap.back();
            heap.pop_back();
        } else {
            cur = sbo[--sp];
        }
        Visual *v = cur.v;
        int parent = cur.parent;
        Node n = {};
        Source o = {};
        o.node = (int)s.nodes.size();
        n.parent = parent;
        n.transform_parent = -1;
        n.visible = v->visible;
        n.has_clip = v->has_clip || v->clipobj;
        n.content = v->content; n.content_sc = v->content_sc; n.content_handle = v->content_handle; n.content_sh = v->content_sh;
        bool moves = false;
        auto take = [&](Val &to, Val &from) { if (from.c) { from.start(begin.get()); moves = true; } to = from; };
        take(o.ox, v->ox); take(o.oy, v->oy); take(o.opacity, v->opacity);
        if (v->group) take(o.fade, v->group->opacity);
        else o.fade.v = 1;
        const Node *up = parent >= 0 ? &s.nodes[(size_t)parent] : NULL;
        n.multiply = v->opacity_mode < 0 ? up && up->multiply : v->opacity_mode == 1;
        n.hide_back = v->backface < 0 ? up && up->hide_back : v->backface == 1;
        if (v->clipobj) for (int i = 0; i < 12; i++) take(o.clip[i], v->clipobj->v[i]);
        else for (int i = 0; i < 4; i++) o.clip[i].v = (&v->clip.l)[i];
        Xform *x[3] = { v->xf, v->group ? v->group->xf : v->effect, v->xf3 };
        o.t[0].m = matrix44(v->m); o.t[1].m = ident44; o.t[2].m = v->m3;
        for (int i = 0; i < 3; i++) {
            o.t[i].xform = -1;
            if (x[i]) {
                o.t[i].m = x[i]->matrix(id);
                if (x[i]->moves) {
                    int fi = x[i]->freeze(s.xforms, id, begin);
                    if (fi < 0) return false;
                    o.t[i].xform = fi;
                    moves = true;
                }
            }
            bool is_ident = o.t[i].xform < 0;
            for (int r = 0; is_ident && r < 4; r++)
                for (int c = 0; c < 4; c++)
                    if (!(o.t[i].m.m[r][c] == ident44.m[r][c])) { is_ident = false; break; }
            o.t[i].ident = is_ident;
        }
        const size_t nkids = v->kids.size();
        const size_t cur_n = on_heap ? heap.size() : sp;
        size_t need_n = 0;
        if (__builtin_add_overflow(cur_n, nkids, &need_n)) return false;
        if ((moves && !tt::try_vec_grow(s.sources, s.sources.size() + 1)) ||
            !tt::try_vec_grow(s.nodes, s.nodes.size() + 1) ||
            !tt::try_vec_grow(vis_order, vis_order.size() + 1))
            return false;
        if (nkids && (on_heap || need_n > 64)) {
            if (!on_heap) {
                if (!tt::try_vec_grow(heap, need_n)) return false;
                heap.assign(sbo, sbo + sp);
                sp = 0;
                on_heap = true;
            } else if (!tt::try_vec_grow(heap, need_n)) {
                return false;
            }
        }
        if (n.content) n.content->AddRef();
        if (moves) { s.sources.push_back(o); s.next = begin.get(); }
        else sample(s, n, o, 0);
        s.nodes.push_back(n);
        vis_order.push_back(v);
        for (size_t i = nkids; i-- > 0;) {
            Frame f = { v->kids[i], o.node };
            if (on_heap) heap.push_back(f);
            else sbo[sp++] = f;
        }
    }
    return true;
}
void resolve_transform_parents(Scene &s, const std::vector<Visual *> &vis_order)
{
    const size_t N = vis_order.size();
    bool any_tp = false;
    for (size_t i = 0; i < N; i++) {
        Visual *tp = vis_order[i]->transform_parent;
        if (tp && tp != vis_order[i]) { any_tp = true; break; }
    }
    if (!any_tp) return;
    /* vis_order is DFS preorder (parent < child): each visual's subtree is [snap_idx, snap_end]. */
    for (size_t i = 0; i < N; i++) {
        vis_order[i]->snap_idx = (int)i;
        vis_order[i]->snap_end = (int)i;
    }
    for (size_t i = N; i-- > 1;) {
        int p = s.nodes[i].parent;
        if (p >= 0 && (size_t)p < i) {
            int e = vis_order[i]->snap_end;
            if (vis_order[(size_t)p]->snap_end < e) vis_order[(size_t)p]->snap_end = e;
        }
    }
    for (size_t i = 0; i < N; i++) {
        Visual *tp = vis_order[i]->transform_parent;
        /* Per DComp spec, a non-ancestor TransformParent falls back to the immediate parent. */
        if (!tp || tp == vis_order[i]) continue;
        int p = tp->snap_idx;
        if (p >= 0 && (size_t)p < i && i <= (size_t)tp->snap_end)
            s.nodes[i].transform_parent = p;
    }
    for (size_t i = 0; i < N; i++) {
        vis_order[i]->snap_idx = -1;
        vis_order[i]->snap_end = -1;
    }
}
/* n's clip: its bounds in the target, and as a Cut if it is not just that (round corners, a rotated visual); false on OOM */
bool place_clip(Scene &s, Node &n)
{
    float c[12];
    memcpy(c, n.clip, sizeof c);
    if (!(c[0] < c[2] && c[1] < c[3])) { n.cut = { 0, 0, 0, 0 }; return true; }   /* (the bounds below would turn a reversed one round) */
    n.cut = isect(n.cut, bounds(n.g, { c[0], c[1], c[2], c[3] }));
    if (n.cut.right <= n.cut.left || n.cut.bottom <= n.cut.top) return true;
    bool round = false;
    for (int i = 4; i < 12; i += 2) round |= c[i] > 0 && c[i + 1] > 0;
    bool upright = is_affine(n.g) && ((n.g.m[0][1] == 0 && n.g.m[1][0] == 0) || (n.g.m[0][0] == 0 && n.g.m[1][1] == 0));
    if (!round && upright) return true;
    /* corners that meet on a side shrink together until they fit, as CSS has it (Windows' rule is not documented) */
    float w = c[2] - c[0], h = c[3] - c[1], k = 1;
    for (int i : { 4, 8 }) if (c[i] + c[i + 2] > w) k = std::min(k, w / (c[i] + c[i + 2]));
    for (int i : { 5, 7 }) if (c[i] + c[i + 4] > h) k = std::min(k, h / (c[i] + c[i + 4]));
    for (int i = 4; i < 12; i++) c[i] *= k;
    Cut x;
    memcpy(x.v, c, sizeof c);
    if (!invert(n.g, &x.inv)) { n.alpha = 0; return true; }   /* seen edge-on: no area */
    if (n.ncuts == max_cuts) { TT_TRACE("dcomp: more than %d round or rotated clips on one visual: the inner ones cut to their bounds\n", max_cuts); return true; }
    if (!tt::try_vec_grow(s.cuts, s.cuts.size() + 1)) return false;
    n.cuts[n.ncuts++] = (int)s.cuts.size();
    s.cuts.push_back(x);
    return true;
}
/* each node's place in the target; false on OOM */
bool place(Scene &s)
{
    s.cuts.clear(); s.layers.clear();
    const size_t N = s.nodes.size();
    /* Resolve global transform n.g / n.back honoring transform_parent overrides in arbitrary DAG order */
    uint8_t state_sbo[64];
    std::vector<uint8_t> state_vec;
    uint8_t *state = state_sbo;
    if (N <= 64) {
        memset(state_sbo, 0, N);
    } else {
        if (!tt::try_vec_grow(state_vec, N)) return false;
        state_vec.assign(N, 0);
        state = state_vec.data();
    }
    size_t stk_sbo[64];
    std::vector<size_t> stk_vec;
    for (size_t i = 0; i < N; i++) {
        if (state[i] == 2) continue;
        size_t stk_n = 0;
        stk_vec.clear();
        size_t cur = i;
        while (state[cur] == 0) {
            state[cur] = 1;
            if (stk_vec.empty() && stk_n < 64) {
                stk_sbo[stk_n++] = cur;
            } else {
                if (stk_vec.empty()) {
                    if (!tt::try_vec_grow(stk_vec, 65)) return false;
                    stk_vec.assign(stk_sbo, stk_sbo + 64);
                }
                if (!tt::try_vec_grow(stk_vec, stk_vec.size() + 1)) return false;
                stk_vec.push_back(cur);
            }
            int tp = s.nodes[cur].transform_parent >= 0 ? s.nodes[cur].transform_parent : s.nodes[cur].parent;
            if (tp < 0 || (size_t)tp >= N) break;
            cur = (size_t)tp;
        }
        const size_t *stk_p = stk_vec.empty() ? stk_sbo : stk_vec.data();
        const size_t stk_len = stk_vec.empty() ? stk_n : stk_vec.size();
        for (size_t k = stk_len; k-- > 0;) {
            size_t idx = stk_p[k];
            Node &n = s.nodes[idx];
            int tp = n.transform_parent >= 0 ? n.transform_parent : n.parent;
            if (tp >= 0 && (size_t)tp < N && state[(size_t)tp] == 2) {
                const Node &t = s.nodes[(size_t)tp];
                n.g = then(n.m, t.g);
                n.back = t.back != n.turned;
            } else {
                n.g = n.m;
                n.back = n.turned;
            }
            state[idx] = 2;
        }
    }
    for (Node &n : s.nodes) {
        const Node *p = n.parent >= 0 ? &s.nodes[(size_t)n.parent] : NULL;
        n.cut = p ? p->cut : everything;
        n.ncuts = p ? p->ncuts : 0;
        if (p) memcpy(n.cuts, p->cuts, sizeof n.cuts);
        n.layer = p ? p->layer : -1;
        n.alpha = n.visible ? (p ? p->alpha : 1.0f) * n.opacity : 0;
        int depth = n.layer >= 0 ? s.layers[(size_t)n.layer].depth + 1 : 0;
        if (n.alpha > 0 && n.opacity < 1 && !n.multiply && depth < max_layers) {
            if (!tt::try_vec_grow(s.layers, s.layers.size() + 1)) return false;
            s.layers.push_back({ n.layer, depth, n.alpha });
            n.layer = (int)s.layers.size() - 1; n.alpha = 1;
        }
        if (!all_finite(&n.g.m[0][0], 9)) { n.g = ident33; n.alpha = 0; }   /* (a product of huge factors) */
        if (n.has_clip && !place_clip(s, n)) return false;   /* a clip is in the visual's own space (where its content is drawn) */
    }
    return true;
}
/* busy: a surface of the tree is between BeginDraw and EndDraw (its texture is half drawn: not composed now, review 107 L7) */
void collect(const Scene &s, std::vector<Item> &out, ComNode **dev, bool *busy, bool *oom = NULL)
{
    for (const Node &n : s.nodes) {
        if (!n.content || !(n.alpha > 0) || (n.hide_back && n.back) || n.cut.right <= n.cut.left || n.cut.bottom <= n.cut.top) continue;
        ComNode *tex = NULL, *d = NULL;
        SrvBox **srv_slot = NULL;
        bool opaque = false;
        Hom m = n.g;
        UINT w = 0, h = 0;
        if (SwapChain *sc = node_swapchain_locked(n)) {
            if (__atomic_load_n(&sc->presents, __ATOMIC_RELAXED) && !sc->d12) {   /* nothing presented yet: nothing shown (D3D12: presented by d12_present) */
                tex = sc->front; d = sc->dev; srv_slot = &sc->front_srv;
                opaque = sc->desc.alpha != 1 /* PREMULTIPLIED */;
                w = sc->src_w; h = sc->src_h;
                /* the swapchain's own scale and translation (SetMatrixTransform) come first */
                m = then(affine(sc->matrix.m11, 0, 0, sc->matrix.m22, sc->matrix.dx, sc->matrix.dy), n.g);
            }
        } else if (!n.content_handle) {
            Surface *f = static_cast<Surface *>(static_cast<IDCompVirtualSurface *>(n.content));
            if (f && (f->drawing || f->busy)) *busy = true;
            else if (f && f->tex) { tex = f->tex; d = f->d3d; srv_slot = &f->tex_srv; opaque = f->alpha != 1 /* PREMULTIPLIED; UNSPECIFIED means IGNORE */; w = f->w; h = f->h; }
            else if (f && f->tiles) {
                d = f->d3d; opaque = f->alpha != 1;
                if (d && (!*dev || com_ptr(*dev) == com_ptr(d))) {
                    if (!*dev) *dev = com_pin(d);
                    for (TileNode *tl = f->tiles; tl; tl = tl->next) {
                        UINT x0 = tl->gx * VIRT_TILE, y0 = tl->gy * VIRT_TILE;
                        if (!tl->tex || x0 >= f->w || y0 >= f->h) continue;
                        if (!tt::try_vec_grow(out, out.size() + 1)) { if (oom) *oom = true; return; }
                        Hom tm = then(affine(1, 0, 0, 1, (float)x0, (float)y0), m);
                        Item it = { com_pin(tl->tex), tm, n.cut, {}, n.ncuts, n.layer, n.alpha, opaque,
                                    std::min(VIRT_TILE, f->w - x0), std::min(VIRT_TILE, f->h - y0),
                                    srv_box_ensure_locked(tl->srv), NULL };
                        for (int k = 0; k < n.ncuts && k < max_cuts; k++) it.cuts[k] = n.cuts[k];
                        out.push_back(it);
                    }
                }
                continue;
            }
        }
        if (tex && d && (!*dev || com_ptr(*dev) == com_ptr(d))) {
            if (!tt::try_vec_grow(out, out.size() + 1)) { if (oom) *oom = true; return; }
            if (!*dev) *dev = com_pin(d);
            Item it = { com_pin(tex), m, n.cut, {}, n.ncuts, n.layer, n.alpha, opaque, w, h,
                        srv_slot ? srv_box_ensure_locked(*srv_slot) : NULL, NULL };
            for (int k = 0; k < n.ncuts && k < max_cuts; k++) it.cuts[k] = n.cuts[k];
            out.push_back(it);
        }
        else if (tex && d) TT_TRACE("dcomp: content %p of another D3D device not composed\n", (void *)n.content);
    }
}
/* the scene at time t, if anything moved until then; false on OOM */
bool advance(Scene &s, int64_t t)
{
    if (s.next > t) return true;
    s.next = never;
    for (Frozen &x : s.xforms) {   /* members come before their groups */
        float p[16];
        for (int i = 0; i < 16; i++) { p[i] = x.p[i].at(t); s.next = std::min(s.next, x.p[i].moves(t)); }
        x.m = xform_matrix(x.kind, p);
        for (int i : x.members) x.m = then(x.m, s.xforms[(size_t)i].m);
    }
    for (Source &o : s.sources) {
        sample(s, s.nodes[(size_t)o.node], o, t);
        for (const Val *v : { &o.ox, &o.oy, &o.opacity, &o.fade }) s.next = std::min(s.next, v->moves(t));
        for (const Val &v : o.clip) s.next = std::min(s.next, v.moves(t));
    }
    return place(s);
}
ComNode *Target::device() const
{
    ComNode *d = chain_dev;
    for (size_t i = 0; !d && i < scene.nodes.size(); i++) {
        const Node &n = scene.nodes[i];
        if (!n.content) continue;
        if (SwapChain *sc = node_swapchain_locked(n)) d = sc->dev;   /* (D3D12: none) */
        else if (!n.content_handle) d = static_cast<Surface *>(static_cast<IDCompVirtualSurface *>(n.content))->d3d;
    }
    return com_pin(d);
}
/* what drawing an item needs, made once per target device */
struct Pipe { void *dev, *ctx1, *state, *vs, *ps, *cb, *gvs, *gps, *gcb, *blend, *noblend, *rast, *linear, *point; void *saved_prev; bool ok;
              struct { void *tex, *srv; UINT w, h, fmt; } scratches[4]; uint32_t scratch_next;
              struct { void *tex, *rtv, *srv; UINT w, h; } layers[max_layers]; };   /* layers: by depth, made when first needed */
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
       CTX_RSSetScissorRects = 45, CTX_UpdateSubresource = 48, CTX1_SwapDeviceContextState = 131, CTX1_ClearView = 132 };
TT_GUID(IID_ID3D11Device1, 0xa04bfb29, 0x08ef, 0x43d6, 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86);
TT_GUID(IID_ID3D11DeviceContext1, 0xbb2c6faa, 0xb5fb, 0x4082, 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1);
void pipe_free_unwind(void *q);
void pipe_free(Pipe *p)
{
    if (!p || tt_unwind_ending) return;
    tt::UnwindUndo u(p, pipe_free_unwind);
    for (int i = max_layers; i--;) {
        if (void *srv = p->layers[i].srv) { p->layers[i].srv = NULL; rel(srv); }
        if (void *rtv = p->layers[i].rtv) { p->layers[i].rtv = NULL; rel(rtv); }
        if (void *tex = p->layers[i].tex) { p->layers[i].tex = NULL; rel(tex); }
    }
    for (int i = 4; i--;) {
        if (void *srv = p->scratches[i].srv) { p->scratches[i].srv = NULL; rel(srv); }
        if (void *tex = p->scratches[i].tex) { p->scratches[i].tex = NULL; rel(tex); }
    }
    void **objs[14] = { &p->ctx1, &p->state, &p->vs, &p->ps, &p->cb, &p->gvs, &p->gps, &p->gcb,
                        &p->blend, &p->noblend, &p->rast, &p->linear, &p->point, &p->dev };
    for (void **slot : objs) {
        if (void *o = *slot) { *slot = NULL; rel(o); }
    }
    u.end();
    delete p;
}
void pipe_free_unwind(void *q) { pipe_free(static_cast<Pipe *>(q)); }
void pipe_restore_prev(void *p)
{
    if (!p || tt_unwind_ending) return;
    Pipe *pipe = static_cast<Pipe *>(p);
    if (void *prev = pipe->saved_prev) {
        pipe->saved_prev = NULL;
        d11_vf<void (WINAPI *)(void *, void *, void **)>(pipe->ctx1, CTX1_SwapDeviceContextState, prev, nullptr);
        rel(prev);
    }
}
Pipe *pipe_make(void *dev)
{
    Pipe *p = new (std::nothrow) Pipe();
    if (!p) return NULL;
    tt::UnwindUndo p_undo(p, [](void *x) { if (x && !tt_unwind_ending) pipe_free(static_cast<Pipe *>(x)); });
    ref(dev); p->dev = dev;
    struct PipeScratch { UINT fl; GUID iid; BufDesc bd; BlendDesc b; RastDesc r; SampDesc sl; void *out; };
    tt::GuestScratch<PipeScratch> ps;
    if (!ps) { p->ok = false; p_undo.end(); return p; }
    tt::UnwindUndo ps_u(ps.heap ? (void *)ps.get() : nullptr, dcomp_heap_free_unwind);
    void *d1 = NULL, *ctx = NULL;
    tt::UnwindUndo d1_undo((void *)nullptr, d11_rel_unwind), ctx_undo((void *)nullptr, d11_rel_unwind);
    qi(dev, IID_ID3D11Device1, &d1);
    if (d1) d1_undo.held(d1);
    ps->out = NULL;
    d11_vf<void (WINAPI *)(void *, void **)>(dev, DEV_GetImmediateContext, &ps->out);
    ctx = ps->out;
    if (ctx) {
        ctx_undo.held(ctx);
        qi(ctx, IID_ID3D11DeviceContext1, &p->ctx1);
        ctx_undo.end();
        rel(ctx);
    }
    ps->fl = 0xb000 /* D3D_FEATURE_LEVEL_11_0 */;
    ps->iid = IID_ID3D11Device;
    bool ok = d1 && p->ctx1;
    if (ok) {
        ps->out = NULL;
        ok = d11_vf<HRESULT (WINAPI *)(void *, UINT, const UINT *, UINT, UINT, const GUID *, UINT *, void **)>(d1, DEV1_CreateDeviceContextState, 0u, &ps->fl, 1u, 7u, &ps->iid, nullptr, &ps->out) >= 0;
        p->state = ps->out;
    }
    ok = ok && d11_create_shader(dev, DEV_CreateVertexShader, quad_vs, sizeof quad_vs, &p->vs) >= 0
            && d11_create_shader(dev, DEV_CreatePixelShader, quad_ps, sizeof quad_ps, &p->ps) >= 0;
    d1_undo.end();
    rel(d1);
    ps->bd = { 64, 0 /* DEFAULT */, 4 /* CONSTANT_BUFFER */, 0, 0, 0 };
    if (ok) { ps->out = NULL; ok = d11_vf<HRESULT (WINAPI *)(void *, const BufDesc *, const void *, void **)>(dev, DEV_CreateBuffer, &ps->bd, nullptr, &ps->out) >= 0; p->cb = ps->out; }
    ps->b = {}; ps->b.rt[0] = { TRUE, 2 /* ONE */, 6 /* INV_SRC_ALPHA */, 1, 2, 6, 1, 0xF, {} };
    if (ok) { ps->out = NULL; ok = d11_vf<HRESULT (WINAPI *)(void *, const BlendDesc *, void **)>(dev, DEV_CreateBlendState, &ps->b, &ps->out) >= 0; p->blend = ps->out; }
    ps->b.rt[0].enable = FALSE;
    if (ok) { ps->out = NULL; ok = d11_vf<HRESULT (WINAPI *)(void *, const BlendDesc *, void **)>(dev, DEV_CreateBlendState, &ps->b, &ps->out) >= 0; p->noblend = ps->out; }
    ps->r = { 3 /* SOLID */, 1 /* NONE */, FALSE, 0, 0, 0, TRUE, TRUE, FALSE, FALSE };
    if (ok) { ps->out = NULL; ok = d11_vf<HRESULT (WINAPI *)(void *, const RastDesc *, void **)>(dev, DEV_CreateRasterizerState, &ps->r, &ps->out) >= 0; p->rast = ps->out; }
    ps->sl = { 0x15 /* MIN_MAG_MIP_LINEAR */, 3, 3, 3, 0, 1, 1 /* NEVER */, { 0, 0, 0, 0 }, 0, 3.402823466e+38f };
    if (ok) { ps->out = NULL; ok = d11_vf<HRESULT (WINAPI *)(void *, const SampDesc *, void **)>(dev, DEV_CreateSamplerState, &ps->sl, &ps->out) >= 0; p->linear = ps->out; }
    ps->sl.filter = 0;   /* MIN_MAG_MIP_POINT */
    if (ok) { ps->out = NULL; ok = d11_vf<HRESULT (WINAPI *)(void *, const SampDesc *, void **)>(dev, DEV_CreateSamplerState, &ps->sl, &ps->out) >= 0; p->point = ps->out; }
    ps_u.end();
    p->ok = ok;
    p_undo.end();
    if (!ok) TT_TRACE("dcomp: no drawing pipeline (scaled, rotated, translucent content is copied as it is)\n");
    return p;
}
/* a shader resource view of tex; content made without SHADER_RESOURCE (a swapchain's buffers) goes through
 * a cached scratch copy first. Returns SRV pointer (sets *out_pin when caller must com_unpin, or *out_owned when caller must rel). */
void *item_srv(Pipe *p, void *ctx, const Item &it, void *tex, const TexDesc &d, ComNode **out_pin, bool *out_owned)
{
    *out_pin = NULL;
    *out_owned = false;
    if (!(d.bind & 0x8 /* SHADER_RESOURCE */)) {
        struct SrvScratch { TexDesc sd; Box b; void *out; };
        tt::GuestScratch<SrvScratch> sc;
        if (!sc) return NULL;
        tt::UnwindUndo sc_u(sc.heap ? (void *)sc.get() : nullptr, dcomp_heap_free_unwind);
        int hit = -1, empty = -1;
        for (int i = 0; i < 4; i++) {
            if (p->scratches[i].tex && p->scratches[i].w == d.w && p->scratches[i].h == d.h && p->scratches[i].fmt == d.format) {
                hit = i;
                break;
            }
            if (!p->scratches[i].tex && empty < 0) empty = i;
        }
        int idx = hit >= 0 ? hit : (empty >= 0 ? empty : (int)(p->scratch_next++ & 3u));
        auto &slot = p->scratches[idx];
        if (hit < 0) {
            void *osrv = slot.srv, *otex = slot.tex;
            slot = {};
            tt::UnwindUndo otex_u(otex, d11_rel_unwind);
            rel(osrv);
            otex_u.end();
            rel(otex);
            sc->sd = { d.w, d.h, 1, 1, d.format, 1, 0, 0, 0x8, 0, 0 };
            sc->out = NULL;
            if (d11_vf<HRESULT (WINAPI *)(void *, const TexDesc *, const void *, void **)>(p->dev, DEV_CreateTexture2D, &sc->sd, nullptr, &sc->out) < 0 || !sc->out) {
                sc_u.end();
                return NULL;
            }
            void *ntex = sc->out;
            tt::UnwindUndo ntex_u(ntex, d11_rel_unwind);
            sc->out = NULL;
            if (d11_vf<HRESULT (WINAPI *)(void *, void *, const void *, void **)>(p->dev, DEV_CreateShaderResourceView, ntex, nullptr, &sc->out) < 0 || !sc->out) {
                ntex_u.end();
                rel(ntex);
                sc_u.end();
                return NULL;
            }
            ntex_u.end();
            slot.tex = ntex;
            slot.srv = sc->out;
            slot.w = d.w; slot.h = d.h; slot.fmt = d.format;
        }
        sc->b = { 0, 0, 0, d.w, d.h, 1 };
        d11_copy_subres(ctx, slot.tex, 0, 0, tex, &sc->b);
        sc_u.end();
        return slot.srv;
    }
    if (it.layer_srv) {
        if (*it.layer_srv) return *it.layer_srv;
        tt::GuestScratch<void *> sc;
        if (!sc) return NULL;
        tt::UnwindUndo sc_u(sc.heap ? (void *)sc.get() : nullptr, dcomp_heap_free_unwind);
        *sc.get() = NULL;
        if (d11_vf<HRESULT (WINAPI *)(void *, void *, const void *, void **)>(p->dev, DEV_CreateShaderResourceView, tex, nullptr, sc.get()) < 0) {
            sc_u.end();
            return NULL;
        }
        *it.layer_srv = *sc.get();
        sc_u.end();
        return *it.layer_srv;
    }
    if (it.srv_box) {
        ComNode *cached = NULL;
        { SysvLock l; cached = com_pin(it.srv_box->srv); }
        if (cached) { *out_pin = cached; return cached->ptr; }
        tt::GuestScratch<void *> sc;
        if (!sc) return NULL;
        tt::UnwindUndo sc_u(sc.heap ? (void *)sc.get() : nullptr, dcomp_heap_free_unwind);
        *sc.get() = NULL;
        if (d11_vf<HRESULT (WINAPI *)(void *, void *, const void *, void **)>(p->dev, DEV_CreateShaderResourceView, tex, nullptr, sc.get()) < 0 || !*sc.get()) {
            sc_u.end();
            return NULL;
        }
        void *raw = *sc.get();
        sc_u.end();
        ComNode *ns = com_adopt(raw);
        if (!ns) return NULL;
        { SysvLock l; if (!it.srv_box->srv) it.srv_box->srv = com_pin(ns); }
        *out_pin = ns;
        return ns->ptr;
    }
    tt::GuestScratch<void *> sc;
    if (!sc) return NULL;
    tt::UnwindUndo sc_u(sc.heap ? (void *)sc.get() : nullptr, dcomp_heap_free_unwind);
    *sc.get() = NULL;
    if (d11_vf<HRESULT (WINAPI *)(void *, void *, const void *, void **)>(p->dev, DEV_CreateShaderResourceView, tex, nullptr, sc.get()) < 0) {
        sc_u.end();
        return NULL;
    }
    void *srv = *sc.get();
    sc_u.end();
    *out_owned = true;
    return srv;
}
/* An item as a quad, its scissor r, on a W x H render target: the shaders and their constants. The plain pair takes
 * affine transforms and no clips but r; the general one (made when first needed) perspective and the item's Cuts. */
bool set_shaders(Pipe *p, void *ctx, const std::vector<Cut> &cuts, const Item &it, UINT iw, UINT ih, const TexDesc &d, float W, float H)
{
    bool general = it.ncuts || !is_affine(it.m);
    if (general && !p->gps) {
        bool gok = d11_create_shader(p->dev, DEV_CreateVertexShader, general_vs, sizeof general_vs, &p->gvs) >= 0;
        if (gok) {
            struct GenScratch { BufDesc bd; void *out; };
            tt::GuestScratch<GenScratch> gs;
            if (!gs) {
                gok = false;
            } else {
                tt::UnwindUndo gs_u(gs.heap ? (void *)gs.get() : nullptr, dcomp_heap_free_unwind);
                gs->bd = { 480, 0 /* DEFAULT */, 4 /* CONSTANT_BUFFER */, 0, 0, 0 };
                gs->out = NULL;
                gok = d11_vf<HRESULT (WINAPI *)(void *, const BufDesc *, const void *, void **)>(p->dev, DEV_CreateBuffer, &gs->bd, nullptr, &gs->out) >= 0;
                p->gcb = gs->out;
                gs_u.end();
            }
        }
        gok = gok && d11_create_shader(p->dev, DEV_CreatePixelShader, general_ps, sizeof general_ps, &p->gps) >= 0;
        if (!gok) {
            void *ogvs = p->gvs, *ogcb = p->gcb;
            p->gvs = p->gcb = p->gps = NULL;
            rel(ogvs); rel(ogcb);
            return false;
        }
    }
    float c[120] = {}, *rest = c + (general ? 16 : 8);
    /* the content's corners in clip space; uv over the whole texture */
    for (int i = 0; i < 4; i++) {
        float q[3], *o = c + i * (general ? 4 : 2);
        apply(it.m, i & 1 ? (float)iw : 0, i & 2 ? (float)ih : 0, q);
        o[0] = q[0] / W * 2 - q[2]; o[1] = q[2] - q[1] / H * 2;
        if (general) o[2] = q[2];
    }
    rest[2] = (float)iw / (float)d.w; rest[3] = (float)ih / (float)d.h;
    rest[4] = it.opacity; rest[5] = it.opaque ? 1.0f : 0.0f; rest[6] = (float)it.ncuts;
    for (int i = 0; i < it.ncuts; i++) {
        const Cut &x = cuts[(size_t)it.cuts[i]];
        float *o = c + 24 + i * 24;
        for (int j = 0; j < 3; j++) for (int k = 0; k < 3; k++) o[j * 4 + k] = x.inv.m[k][j];
        memcpy(o + 12, x.v, 4 * sizeof(float));
        for (int k = 0; k < 4; k++) { o[16 + k] = x.v[4 + 2 * k]; o[20 + k] = x.v[5 + 2 * k]; }
    }
    void *cb = general ? p->gcb : p->cb;
    d11_vf<void (WINAPI *)(void *, void *, UINT, const void *, const void *, UINT, UINT)>(ctx, CTX_UpdateSubresource, cb, 0u, nullptr, c, 0u, 0u);
    d11_vf<void (WINAPI *)(void *, void *, void *const *, UINT)>(ctx, CTX_VSSetShader, general ? p->gvs : p->vs, nullptr, 0u);
    d11_vf<void (WINAPI *)(void *, UINT, UINT, void *const *)>(ctx, CTX_VSSetConstantBuffers, 0u, 1u, &cb);
    d11_vf<void (WINAPI *)(void *, void *, void *const *, UINT)>(ctx, CTX_PSSetShader, general ? p->gps : p->ps, nullptr, 0u);
    d11_vf<void (WINAPI *)(void *, UINT, UINT, void *const *)>(ctx, CTX_PSSetConstantBuffers, 0u, 1u, &cb);   /* opacity */
    return true;
}
/* the target's own swapchain on its window, on device dev, at the window's client size; false: none */
/* t's window's client size; false: none (no window, or empty) */
bool client_size(Target *t, UINT *cw, UINT *ch)
{
    tt_window *w = tt_window_get(t->hwnd);
    if (!w || w->destroyed) return false;
    *cw = (UINT)std::max(0L, (long)(w->client.right - w->client.left)); *ch = (UINT)std::max(0L, (long)(w->client.bottom - w->client.top));
    return *cw && *ch;
}
bool fail_chain;   /* test hook: the next new_chain fails */
/* A swapchain on t's window, made with dev; NULL: none, now (one that failed is tried again after half a second or at
 * another size: not at every compose). want: for the animator (*latency: its frame-latency waitable object, NULL: none);
 * alpha: see Target::alpha.
 * Under the lock, or with t busy (presenting) */
void *new_chain(Target *t, void *dev, UINT cw, UINT ch, bool want, bool alpha, HANDLE *latency)
{
    *latency = NULL;
    if (t->failed && cw == t->fail_w && ch == t->fail_h && (int64_t)tt_qpc_100ns() < t->retry) return NULL;
    void *dxgi = NULL, *adapter = NULL, *factory = NULL, *chain = NULL;
    tt::UnwindUndo dxgi_u((void *)nullptr, d11_rel_unwind), adap_u((void *)nullptr, d11_rel_unwind), fac_u((void *)nullptr, d11_rel_unwind);
    HRESULT hr = E_FAIL;
    tt::UnwindUndo ch_u((void *)nullptr, d11_rel_unwind);
    {
        struct ChainScratch { GUID iid; SwapDesc1 d; void *out; };
        tt::GuestScratch<ChainScratch> cs;
        if (!cs) return NULL;
        tt::UnwindUndo cs_u(cs.heap ? (void *)cs.get() : nullptr, dcomp_heap_free_unwind);
        qi(dev, IID_IDXGIDevice, &dxgi);
        if (dxgi) { dxgi_u.held(dxgi); cs->out = NULL; d11_vf<HRESULT (WINAPI *)(void *, void **)>(dxgi, DXGIDEV_GetAdapter, &cs->out); adapter = cs->out; }
        if (adapter) { adap_u.held(adapter); cs->iid = IID_IDXGIFactory2; cs->out = NULL; d11_vf<HRESULT (WINAPI *)(void *, const GUID *, void **)>(adapter, DXGIOBJ_GetParent, &cs->iid, &cs->out); factory = cs->out; }
        if (factory) fac_u.held(factory);
        if (__atomic_exchange_n(&fail_chain, false, __ATOMIC_RELAXED)) { fac_u.end(); rel(factory); factory = NULL; }
        cs->d = { cw, ch, DXGI_FORMAT_B8G8R8A8_UNORM, FALSE, 1, 0, 0x20 /* RENDER_TARGET_OUTPUT */, want ? 3u : 2u, 0 /* STRETCH */, 4 /* FLIP_DISCARD */, 0, want ? 0x40u /* FRAME_LATENCY_WAITABLE_OBJECT */ : 0 };
        if (factory) {
            tt::UnwindUndo blend_u((void *)(uintptr_t)1, [](void *) { tt_vk_blend_next(NULL); });
            tt_vk_blend_next(alpha ? t->hwnd : NULL);   /* (DXGI has no alpha mode for a window's swapchain) */
            cs->out = NULL;
            hr = d11_vf<HRESULT (WINAPI *)(void *, void *, HWND, const SwapDesc1 *, const void *, void *, void **)>(factory, FAC_CreateSwapChainForHwnd, dev, t->hwnd, &cs->d, nullptr, nullptr, &cs->out);
            chain = cs->out;
            if (chain) ch_u.held(chain);
            blend_u.end();
            tt_vk_blend_next(NULL);
        }
        cs_u.end();
    }
    fac_u.end(); rel(factory);
    adap_u.end(); rel(adapter);
    dxgi_u.end(); rel(dxgi);
    if (hr < 0 || !chain) {
        ch_u.end();
        rel(chain);
        if (!t->failed) TT_TRACE("dcomp: no swapchain on window %p (%ux%u): %#x; tried again every half second\n", t->hwnd, cw, ch, (unsigned)hr);
        t->failed = true; t->fail_w = cw; t->fail_h = ch; t->retry = (int64_t)tt_qpc_100ns() + 5000000;
        return NULL;
    }
    t->failed = false;
    if (want) {
        void *sc2 = NULL;
        qi(chain, IID_IDXGISwapChain2, &sc2);
        if (sc2) {
            tt::UnwindUndo sc2_u(sc2, d11_rel_unwind);
            if (d11_vf<HRESULT (WINAPI *)(void *, UINT)>(sc2, SC2_SetMaximumFrameLatency, 2u) >= 0)   /* (two frames queued, the device's default) */
                *latency = d11_vf<HANDLE (WINAPI *)(void *)>(sc2, SC2_GetFrameLatencyWaitableObject);
            sc2_u.end();
            rel(sc2);
        }
    }
    ch_u.end();
    TT_TRACE("dcomp: composing into window %p (%ux%u)%s%s\n", t->hwnd, cw, ch, alpha ? " with alpha" : "", want ? " for the animator" : "");
    return chain;
}
/* one of the items hides all that is below a target of w x h: opaque, upright, not clipped, over every pixel's centre */
bool covers(const std::vector<Item> &items, UINT w, UINT h)
{
    for (const Item &it : items) {
        const auto &m = it.m.m;
        if (!it.opaque || it.opacity < 1 || it.layer >= 0 || it.ncuts || m[0][1] != 0 || m[1][0] != 0 || !is_affine(it.m)) continue;
        float x0 = m[2][0], y0 = m[2][1], x1 = x0 + m[0][0] * (float)it.w, y1 = y0 + m[1][1] * (float)it.h;
        if (std::min(x0, x1) <= 0.25f && std::min(y0, y1) <= 0.25f && std::max(x0, x1) >= (float)w - 0.25f && std::max(y0, y1) >= (float)h - 0.25f &&
            it.cut.left <= 0 && it.cut.top <= 0 && it.cut.right >= (LONG)w && it.cut.bottom >= (LONG)h) return true;
    }
    return false;
}
/* Visible GDI child rectangles in hwnd's client coordinates (off dcomp::lock): for topmost == FALSE targets,
 * punching transparent holes lets GDI children on ww->surface show over the DComp surface; children with their
 * own Vulkan/Wayland subsurface already sit above ww->vk_surface, and WS_EX_NOREDIRECTIONBITMAP children have no GDI bitmap. */
void child_holes(HWND hwnd, UINT cw, UINT ch, std::vector<RECT> &out)
{
    out.clear();
    if (!hwnd || !cw || !ch) return;
    typedef HWND (WINAPI *gw_t)(HWND, UINT);
    static void *gw_s;
    auto gw = (gw_t)tt_cached_builtin(&gw_s, "user32", "GetWindow");
    if (!gw) return;
    RECT lim = { 0, 0, (LONG)cw, (LONG)ch };
    int n = 0;
    for (HWND c = gw(hwnd, 5 /* GW_CHILD */); c && n < 4096; c = gw(c, 2 /* GW_HWNDNEXT */), n++) {
        tt_window *w = tt_window_get(c);
        if (!w || w->destroyed || !w->visible) continue;
        if (w->exstyle & 0x200000u /* WS_EX_NOREDIRECTIONBITMAP */) continue;
        if (tt_vk_window_has_wayland_surface(c)) continue;
        RECT r = isect(tt_rect_load(&w->rect), lim);
        if (r.right > r.left && r.bottom > r.top) {
            if (!tt::try_vec_grow(out, out.size() + 1)) break;
            out.push_back(r);
        }
    }
}
/* Off-lock (caller holds Ctx and t->presenting == true). Mutates chain/cw/ch/latency under brief Lock. */
bool target_chain(Target *t, ComNode *dev_node, bool want, const std::vector<Item> &items, bool force_alpha)
{
    void *dev = com_ptr(dev_node);
    UINT cw, ch;
    if (!client_size(t, &cw, &ch)) return false;
    /* (the pipe can outlive chain_dev: a new chain that could not be made) */
    bool alpha = force_alpha || !covers(items, cw, ch), other = (t->chain_dev && com_ptr(t->chain_dev) != dev) || (t->pipe && t->pipe->dev != dev);
    t->covered = alpha ? 0 : t->covered + 1;
    if (t->chain && !other && t->alpha != alpha) {
        if (alpha) t->cover_after = std::min(t->cover_after * 2, 1u << 20);
        else if (t->covered < t->cover_after && cw == t->cw && ch == t->ch) alpha = true;   /* (not yet) */
    }
    tt::UnwindUndo keep_u((void *)nullptr, [](void *p) { if (p) tt_vk_keep_child(NULL); });
    if (other || (t->chain && t->alpha != alpha)) {
        TargetJunk *junk = new (std::nothrow) TargetJunk();
        TargetJunk fallback;
        TargetJunk *jp = junk ? junk : &fallback;
        {
            SysvLock l;
            t->drop_chain(jp);
            if (other && t->pipe) { jp->pipe = t->pipe; t->pipe = NULL; }
        }
        tt_vk_keep_child(t->hwnd);   /* (until the new chain is made below) */
        keep_u.held((void *)(uintptr_t)1);
        if (junk) target_junk_drop_seh(junk);
        else fallback.release();
    }
    t->alpha = alpha;
    /* Once the animator may present it, a new chain: a frame-latency waitable object, which the animator waits on before it
     * enters the program's context, and a third buffer, so its present in there waits neither for the GPU nor for a
     * buffer. New, so that the count starts right (each present adds one, and before nobody took them); only then,
     * because such a chain ignores the device's maximum frame latency and a third buffer costs every present some CPU
     * time. The animator switches outside the program's context (animator_switch); until then the old chain stays. */
    if (!t->chain) {
        HANDLE latency = NULL;
        void *chain = new_chain(t, dev, cw, ch, want, alpha, &latency);
        keep_u.end();
        tt_vk_keep_child(NULL);
        if (!chain) return false;
        ComNode *old_dev = NULL;
        {
            SysvLock l;
            t->chain = chain;
            old_dev = t->chain_dev; t->chain_dev = com_pin(dev_node);   /* (it may be there still: animator_switch) */
            t->cw = cw; t->ch = ch; t->waitable = want; t->latency = latency;
        }
        com_unpin(old_dev);
    } else if (cw != t->cw || ch != t->ch) {
        keep_u.end();
        void *old_rtv = t->rtv, *old_bb = t->bb;
        t->rtv = t->bb = NULL;   /* (DXGI resizes only buffers nobody holds) */
        rel(old_rtv); rel(old_bb);
        if (d11_vf<HRESULT (WINAPI *)(void *, UINT, UINT, UINT, UINT, UINT)>(t->chain, SC_ResizeBuffers, 0u, cw, ch, 0u, t->waitable ? 0x40u : 0u) < 0) return false;
        { SysvLock l; t->cw = cw; t->ch = ch; }
    } else {
        keep_u.end();
    }
    if (!t->rtv) {
        HRESULT rhr = E_FAIL;
        {
            struct RtvScratch { GUID iid; void *bb; void *rtv; };
            tt::GuestScratch<RtvScratch> rs;
            if (!rs) return false;
            tt::UnwindUndo rs_u(rs.heap ? (void *)rs.get() : nullptr, dcomp_heap_free_unwind);
            rs->iid = IID_ID3D11Texture2D;
            rs->bb = NULL; rs->rtv = NULL;
            d11_vf<HRESULT (WINAPI *)(void *, UINT, const GUID *, void **)>(t->chain, SC_GetBuffer, 0u, &rs->iid, &rs->bb);
            t->bb = rs->bb;
            rhr = t->bb ? d11_vf<HRESULT (WINAPI *)(void *, void *, const void *, void **)>(dev, DEV_CreateRenderTargetView, t->bb, nullptr, &rs->rtv) : E_FAIL;
            t->rtv = rs->rtv;
            rs_u.end();
        }
        if (!t->bb || rhr < 0) {
            void *obb = t->bb; t->bb = t->rtv = NULL; rel(obb);
            return false;
        }
    }
    return true;
}
/* the test hook's copy of the last composed frame (TitaniaDcompTest 3 turns it on) */
bool capturing;
ComNode *shot, *shot_dev; UINT shot_w, shot_h;
enum { CTX_Map = 14, CTX_Unmap = 15 };
/* Runs off dcomp::lock (caller holds Ctx and t->presenting == true). */
void capture(ComNode *dev_node, void *ctx, Target *t)
{
    void *dev = com_ptr(dev_node);
    UINT cw = t->cw, ch = t->ch;
    ComNode *cur = NULL;
    {
        SysvLock l;
        if (shot && com_ptr(shot_dev) == dev && shot_w == cw && shot_h == ch) cur = com_pin(shot);
    }
    if (!cur) {
        TexDesc d = { cw, ch, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, 1, 0, 3 /* STAGING */, 0, 0x20000 /* CPU_ACCESS_READ */, 0 };
        void *raw = NULL;
        if (d11_vf<HRESULT (WINAPI *)(void *, const TexDesc *, const void *, void **)>(dev, DEV_CreateTexture2D, &d, nullptr, &raw) < 0 || !raw) return;
        cur = com_adopt(raw);
        if (!cur) return;
        ComNode *old_s = NULL, *old_d = NULL;
        {
            SysvLock l;
            old_s = shot; old_d = shot_dev;
            shot = com_pin(cur);
            shot_dev = com_pin(dev_node);
            shot_w = cw; shot_h = ch;
        }
        com_unpin(old_s); com_unpin(old_d);
    }
    tt::UnwindUndo cur_u(cur, com_unpin_cb);
    d11_vf<void (WINAPI *)(void *, void *, void *)>(ctx, CTX_CopyResource, cur->ptr, t->bb);
    cur_u.end();
    com_unpin(cur);
}
/* its pixel (BGRA as 0xAARRGGBB), -1: none */
int64_t shot_pixel(UINT x, UINT y)
{
    ComNode *s = NULL, *d = NULL;
    UINT sw = 0, sh = 0;
    {
        SysvLock l;
        if (shot && shot_dev) { s = com_pin(shot); d = com_pin(shot_dev); sw = shot_w; sh = shot_h; }
    }
    if (!s || !d || x >= sw || y >= sh) { com_unpin(s); com_unpin(d); return -1; }
    tt::UnwindUndo s_u(s, com_unpin_cb), d_u(d, com_unpin_cb);
    int64_t r = -1;
    {
        Ctx c(d->ptr);
        struct { uint8_t *p; UINT row, depth; } m = {};
        uint32_t v = 0;
        if (c.ctx && d11_vf<HRESULT (WINAPI *)(void *, void *, UINT, UINT, UINT, void *)>(c.ctx, CTX_Map, s->ptr, 0u, 1u /* READ */, 0u, &m) >= 0) {
            memcpy(&v, m.p + (size_t)y * m.row + x * 4, 4);
            d11_vf<void (WINAPI *)(void *, void *, UINT)>(c.ctx, CTX_Unmap, s->ptr, 0u);
            r = v;
        }
    }
    d_u.end(); s_u.end();
    com_unpin(s); com_unpin(d);
    return r;
}
uint64_t composed, drawn, d12_made;   /* frames composed, items drawn as quads, D3D12 window swapchains made (test hook) */
bool unscaled(const Hom &h) { return h.m[0][0] == 1 && h.m[1][1] == 1 && h.m[0][1] == 0 && h.m[1][0] == 0 && is_affine(h); }
bool plain(const Item &it) { return unscaled(it.m) && it.m.m[2][0] == floorf(it.m.m[2][0]) && it.m.m[2][1] == floorf(it.m.m[2][1]); }
bool is_bgra(UINT f) { return f == DXGI_FORMAT_B8G8R8A8_UNORM || f == 91 /* B8G8R8A8_UNORM_SRGB */; }
/* an item drawn as a quad on rtv (the target or a layer of its size), within r; our context state is in place */
void draw(Target *t, void *ctx, void *rtv, const std::vector<Cut> &cuts, const Item &it, const TexDesc &d, UINT iw, UINT ih, const RECT &r)
{
    Pipe *p = t->pipe;
    ComNode *srv_pin = NULL;
    bool srv_owned = false;
    void *srv = item_srv(p, ctx, it, com_ptr(it.tex), d, &srv_pin, &srv_owned);
    if (!srv) return;
    tt::UnwindUndo pin_u(srv_pin, com_unpin_cb);
    tt::UnwindUndo srv_u(srv_owned ? srv : NULL, d11_rel_unwind);
    float W = (float)t->cw, H = (float)t->ch;
    if (set_shaders(p, ctx, cuts, it, iw, ih, d, W, H)) {
        Viewport vp = { 0, 0, W, H, 0, 1 };
        d11_vf<void (WINAPI *)(void *, UINT, void *const *, void *)>(ctx, CTX_OMSetRenderTargets, 1u, &rtv, nullptr);
        float bf[4] = { 0, 0, 0, 0 };
        d11_vf<void (WINAPI *)(void *, void *, const float *, UINT)>(ctx, CTX_OMSetBlendState, it.opaque && it.opacity >= 1 && !it.ncuts ? p->noblend : p->blend, bf, 0xFFFFFFFFu);
        d11_vf<void (WINAPI *)(void *, void *)>(ctx, CTX_RSSetState, p->rast);
        d11_vf<void (WINAPI *)(void *, UINT, const Viewport *)>(ctx, CTX_RSSetViewports, 1u, &vp);
        d11_vf<void (WINAPI *)(void *, UINT, const RECT *)>(ctx, CTX_RSSetScissorRects, 1u, &r);
        d11_vf<void (WINAPI *)(void *, UINT)>(ctx, CTX_IASetPrimitiveTopology, 5u /* TRIANGLESTRIP */);
        d11_vf<void (WINAPI *)(void *, UINT, UINT, void *const *)>(ctx, CTX_PSSetShaderResources, 0u, 1u, &srv);
        void *samp = unscaled(it.m) ? p->point : p->linear;
        d11_vf<void (WINAPI *)(void *, UINT, UINT, void *const *)>(ctx, CTX_PSSetSamplers, 0u, 1u, &samp);
        d11_vf<void (WINAPI *)(void *, UINT, UINT)>(ctx, CTX_Draw, 4u, 0u);
        void *none = NULL;
        d11_vf<void (WINAPI *)(void *, UINT, UINT, void *const *)>(ctx, CTX_PSSetShaderResources, 0u, 1u, &none);
        __atomic_add_fetch(&drawn, 1, __ATOMIC_RELAXED);
    }
    srv_u.end();
    pin_u.end();
    if (srv_owned) rel(srv);
    if (srv_pin) com_unpin(srv_pin);
}
/* layers that hold one picture need no texture: what they fade it by goes to it (exactly the same then). Items come out
 * with the layer that is left, -1: the target. */
void fold_layers(std::vector<Layer> &layers, std::vector<Item> &items, std::vector<int> &scratch)
{
    int sbo[32];
    int *n = sbo;
    if (layers.size() <= 32) memset(sbo, 0, layers.size() * sizeof(int));
    else { if (!tt::try_vec_grow(scratch, layers.size())) return; scratch.assign(layers.size(), 0); n = scratch.data(); }
    for (Item &it : items) if (it.layer >= 0) n[(size_t)it.layer]++;
    for (size_t i = layers.size(); i-- > 0;) if (n[i] && layers[i].parent >= 0) n[(size_t)layers[i].parent]++;
    auto up = [&](int &layer, float &alpha) { while (layer >= 0 && n[(size_t)layer] == 1) { alpha *= layers[(size_t)layer].alpha; layer = layers[(size_t)layer].parent; } };
    for (Item &it : items) up(it.layer, it.opacity);
    for (Layer &l : layers) up(l.parent, l.alpha);   /* (parents first, and only the parent's own alpha is read: each counts once) */
}
/* the render target of a layer, transparent; NULL: none */
void *layer_open(Target *t, void *ctx, const Layer &l)
{
    auto &x = t->pipe->layers[l.depth];
    if (x.rtv && (x.w != t->cw || x.h != t->ch)) {
        void *osrv = x.srv, *ortv = x.rtv, *otex = x.tex;
        x = {};
        tt::UnwindUndo otex_u(otex, d11_rel_unwind), ortv_u(ortv, d11_rel_unwind);
        rel(osrv);
        ortv_u.end(); rel(ortv);
        otex_u.end(); rel(otex);
    }
    if (!x.rtv) {
        bool lok = false;
        {
            struct LayerScratch { TexDesc d; void *tex; void *rtv; };
            tt::GuestScratch<LayerScratch> ls;
            if (!ls) return NULL;
            tt::UnwindUndo ls_u(ls.heap ? (void *)ls.get() : nullptr, dcomp_heap_free_unwind);
            ls->d = { t->cw, t->ch, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, 1, 0, 0, 0x20 | 0x8 /* RENDER_TARGET | SHADER_RESOURCE */, 0, 0 };
            ls->tex = NULL; ls->rtv = NULL;
            if (d11_vf<HRESULT (WINAPI *)(void *, const TexDesc *, const void *, void **)>(t->pipe->dev, DEV_CreateTexture2D, &ls->d, nullptr, &ls->tex) >= 0 && ls->tex) {
                x.tex = ls->tex;
                if (d11_vf<HRESULT (WINAPI *)(void *, void *, const void *, void **)>(t->pipe->dev, DEV_CreateRenderTargetView, x.tex, nullptr, &ls->rtv) >= 0) {
                    x.rtv = ls->rtv;
                    lok = true;
                }
            }
            ls_u.end();
        }
        if (!lok) { void *otex = x.tex; x = {}; rel(otex); return NULL; }
        x.w = t->cw; x.h = t->ch;
    }
    float zero[4] = { 0, 0, 0, 0 };
    d11_vf<void (WINAPI *)(void *, void *, const float *)>(ctx, CTX_ClearRenderTargetView, x.rtv, zero);
    return x.rtv;
}
/* where drawing goes: from layer `from` to layer `to` (-1: the target); layers left on the way are finished (faded into
 * what they are in), those entered begin empty. The render target, NULL: none (its items are not drawn) */
void *layer_switch(Target *t, void *ctx, const std::vector<Cut> &cuts, std::vector<Layer> &layers, int from, int to)
{
    auto within = [&](int a, int b) { while (a >= 0 && a != b) a = layers[(size_t)a].parent; return a == b; };   /* a is b or in it */
    auto target = [&](int l) { return l < 0 ? t->rtv : t->pipe->layers[layers[(size_t)l].depth].rtv; };
    for (; !within(to, from); from = layers[(size_t)from].parent) {
        const Layer &l = layers[(size_t)from];
        auto &x = t->pipe->layers[l.depth];
        void *into = target(l.parent);
        TexDesc d = { t->cw, t->ch, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, 1, 0, 0, 0x20 | 0x8, 0, 0 };
        RECT all = { 0, 0, (LONG)t->cw, (LONG)t->ch };
        if (x.rtv && into) {
            ComNode tmp_node(static_cast<tt::IUnknown *>(x.tex));
            draw(t, ctx, into, cuts, { &tmp_node, ident33, everything, {}, 0, l.parent, l.alpha, false, t->cw, t->ch, NULL, &x.srv }, d, t->cw, t->ch, all);
        }
    }
    int path[max_layers], n = 0;
    for (int l = to; l != from; l = layers[(size_t)l].parent) path[n++] = l;
    while (n) layer_open(t, ctx, layers[(size_t)path[--n]]);
    return target(to);
}
/* the items into t's swapchain buffer (cleared); runs off dcomp::lock with t->presenting == true */
void draw_items(Target *t, void *dev, void *ctx, std::vector<Item> &items, const std::vector<Cut> &cuts, std::vector<Layer> &layers)
{
    if (!layers.empty()) fold_layers(layers, items, t->scratch_lcnt);
    RECT target = { 0, 0, (LONG)t->cw, (LONG)t->ch };
    void *prev = NULL, *rtv = t->rtv;   /* prev: the program's device context state while ours is in place */
    tt::UnwindUndo prev_u((void *)nullptr, pipe_restore_prev);
    int layer = -1;
    for (size_t n = 0; n < items.size(); n++) {
        Item &it = items[n];
        void *it_tex = com_ptr(it.tex);
        TexDesc d; d11_vf<void (WINAPI *)(void *, TexDesc *)>(it_tex, TEX_GetDesc, &d);
        UINT iw = std::min(it.w, d.w), ih = std::min(it.h, d.h);
        RECT r = isect(isect(it.cut, target), bounds(it.m, { 0, 0, (float)iw, (float)ih }));
        if (r.right <= r.left || r.bottom <= r.top) continue;
        /* a copy where it is the same: whole pixels, no scale, opaque (or on nothing, at the bottom), BGRA as the
         * target; other formats are sampled (review 107 L6). A target with alpha needs an opaque item's alpha to be 1,
         * which only drawing makes it. */
        if (plain(it) && !it.ncuts && it.opacity >= 1 && (it.opaque ? !t->alpha : n == 0) && is_bgra(d.format) && it.layer < 0 && layer < 0) {
            if (prev) {
                t->pipe->saved_prev = NULL;
                prev_u.held(nullptr);
                d11_vf<void (WINAPI *)(void *, void *, void **)>(t->pipe->ctx1, CTX1_SwapDeviceContextState, prev, nullptr);
                rel(prev); prev = NULL;
            }
            LONG x = (LONG)it.m.m[2][0], y = (LONG)it.m.m[2][1];
            Box b = { (UINT)(r.left - x), (UINT)(r.top - y), 0, (UINT)(r.right - x), (UINT)(r.bottom - y), 1 };
            d11_copy_subres(ctx, t->bb, (UINT)r.left, (UINT)r.top, it_tex, &b);
            continue;
        }
        if (!t->pipe) t->pipe = pipe_make(dev);
        if (!t->pipe || !t->pipe->ok) continue;
        if (!prev) {
            d11_vf<void (WINAPI *)(void *, void *, void **)>(t->pipe->ctx1, CTX1_SwapDeviceContextState, t->pipe->state, &prev);
            if (!prev) continue;
            t->pipe->saved_prev = prev;
            prev_u.held(t->pipe);
        }
        if (it.layer != layer) { rtv = layer_switch(t, ctx, cuts, layers, layer, it.layer); layer = it.layer; }
        if (rtv) draw(t, ctx, rtv, cuts, it, d, iw, ih, r);
    }
    if (layer >= 0) layer_switch(t, ctx, cuts, layers, layer, -1);   /* (our state is in place: an item was drawn) */
    if (prev) {
        t->pipe->saved_prev = NULL;
        prev_u.end();
        d11_vf<void (WINAPI *)(void *, void *, void **)>(t->pipe->ctx1, CTX1_SwapDeviceContextState, prev, nullptr);
        rel(prev);
    } else {
        prev_u.end();
    }
}
void target_drop_presenting(void *p)
{
    if (!p) return;
    Target *t = static_cast<Target *>(p);
    tt::PlainLock l(lock);
    if (t->presenting) {
        t->presenting = false;
        t->by_animator = false;
        t->switching = false;
        wake_idle();
    }
}
void target_drop_claim(void *p)
{
    if (!p) return;
    Target *t = static_cast<Target *>(p);
    tt::PlainLock l(lock);
    if (t->claims > 0) {
        t->claims--;
        wake_idle();
    }
}
void target_drop_in_present(void *p)
{
    if (!p) return;
    __atomic_sub_fetch(&static_cast<Target *>(p)->in_present, 1, __ATOMIC_ACQ_REL);
}
/* at_end = true: strictly PlainLock-only (tt_undo_take holds tt_nosuspend across all at_end callbacks,
 * even on normal SEH unwinds — never call Lock, AppCall/COM Release, or delete here). */
struct HoldBatch { std::vector<Target *> v; };
void drop_hold_batch_at_end(void *p)
{
    if (!p) return;
    HoldBatch *b = static_cast<HoldBatch *>(p);
    tt::PlainLock l(lock);
    for (Target *&t : b->v) {
        if (t) {
            if (t->holds > 0) t->holds--;
            t = NULL;
        }
    }
}
void drop_item_vec(void *p)
{
    if (!p || tt_unwind_ending) return;
    auto *v = static_cast<std::vector<Item> *>(p);
    tt::UnwindUndo retry(v, drop_item_vec);
    while (!v->empty()) {
        Item &back = v->back();
        if (SrvBox *sb = back.srv_box) { back.srv_box = NULL; srv_box_unpin(sb); continue; }
        ComNode *tx = back.tex;
        v->pop_back();
        if (tx) com_unpin(tx);
    }
    retry.end();
}
void drop_item_vec_free(void *p)
{
    if (!p || tt_unwind_ending) return;
    auto *v = static_cast<std::vector<Item> *>(p);
    tt::UnwindUndo retry(v, drop_item_vec_free);
    while (!v->empty()) {
        Item &back = v->back();
        if (SrvBox *sb = back.srv_box) { back.srv_box = NULL; srv_box_unpin(sb); continue; }
        ComNode *tx = back.tex;
        v->pop_back();
        if (tx) com_unpin(tx);
    }
    retry.end();
    delete v;
}
void rel_chain_unwind(void *p) { if (p && !tt_unwind_ending) rel_chain(p); }
struct RetiredChain {
    void *chain = NULL;
    RetiredChain *next = NULL;
};
pthread_mutex_t g_retired_chain_pool_mu = PTHREAD_MUTEX_INITIALIZER;
RetiredChain *g_retired_chain_pool = NULL;
int g_retired_chain_pool_n = 0;
[[gnu::noinline]] RetiredChain *retired_chain_alloc(void *ch)
{
    RetiredChain *rc = NULL;
    {
        tt::SysvScopedLock lk(g_retired_chain_pool_mu);
        if (g_retired_chain_pool) {
            rc = g_retired_chain_pool;
            g_retired_chain_pool = rc->next;
            rc->next = NULL;
            g_retired_chain_pool_n--;
        }
    }
    if (!rc) rc = new (std::nothrow) RetiredChain();
    if (rc) rc->chain = ch;
    return rc;
}
[[gnu::noinline]] void retired_chain_recycle(RetiredChain *rc)
{
    if (!rc) return;
    rc->chain = NULL;
    rc->next = NULL;
    {
        tt::SysvScopedLock lk(g_retired_chain_pool_mu);
        if (g_retired_chain_pool_n < 8) {
            rc->next = g_retired_chain_pool;
            g_retired_chain_pool = rc;
            g_retired_chain_pool_n++;
            return;
        }
    }
    delete rc;
}
void dcomp_retire_chain_node(RetiredChain *rc)
{
    RetiredChain *head = __atomic_load_n(&g_retired_chains, __ATOMIC_RELAXED);
    do { rc->next = head; }
    while (!__atomic_compare_exchange_n(&g_retired_chains, &head, rc, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
void dcomp_repush_retired_chains(void *p)
{
    auto *list = static_cast<RetiredChain *>(p);
    if (!list) return;
    RetiredChain *tail = list;
    while (tail->next) tail = tail->next;
    RetiredChain *head = __atomic_load_n(&g_retired_chains, __ATOMIC_RELAXED);
    do { tail->next = head; }
    while (!__atomic_compare_exchange_n(&g_retired_chains, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
WINAPI __attribute__((noinline, cold)) void dcomp_drain_retired_chains_slow()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_chains, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush(nullptr, dcomp_repush_retired_chains, /*at_end=*/true);
    RetiredChain *list = NULL;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_chains, (RetiredChain *)NULL, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        RetiredChain *cur = list;
        void *ch = NULL;
        {
            tt::NoStop ns;
            list = cur->next;
            repush.held(list);
            cur->next = NULL;
            ch = cur->chain;
            cur->chain = NULL;
        }
        retired_chain_recycle(cur);
        if (ch) rel_chain(ch);
    }
    repush.end();
}
void chain_guard_unwind(void *p)
{
    if (p) dcomp_retire_chain_node(static_cast<RetiredChain *>(p));
}
struct ChainGuard {
    RetiredChain *rc_ = NULL;
    tt::UnwindUndo u_;
    __attribute__((always_inline)) explicit ChainGuard(void *init = NULL)
        : rc_(retired_chain_alloc(init)),
          u_(rc_ ? (void *)rc_ : init, rc_ ? chain_guard_unwind : rel_chain_unwind, rc_ != NULL)
    {}
    __attribute__((always_inline)) ~ChainGuard()
    {
        RetiredChain *rc = NULL;
        {
            tt::NoStop ns;
            u_.end();
            rc = rc_;
            rc_ = NULL;
        }
        if (rc) retired_chain_recycle(rc);
    }
    void held(void *ch)
    {
        tt::NoStop ns;
        if (rc_) rc_->chain = ch;
        else u_.held(ch);
    }
    void end()
    {
        RetiredChain *rc = NULL;
        {
            tt::NoStop ns;
            u_.end();
            rc = rc_;
            rc_ = NULL;
        }
        if (rc) retired_chain_recycle(rc);
    }
    ChainGuard(const ChainGuard &) = delete;
    ChainGuard &operator=(const ChainGuard &) = delete;
};
std::vector<Item> *item_drop_pool[8];
int item_drop_pool_n = 0;
/* t's tree, at the next frame's time, into its swapchain (made when there is none); called with lock held and dev's
 * context c entered, returns with lock held. Releases lock across D3D11 chain creation/resize/draw so other threads
 * do not stall on GPU work. Returns the swapchain, referenced (t->presenting stays true, guarded by pres_undo), or NULL. */
void *compose_with(Target *t, ComNode *dev_node, const Ctx &c, ComNode **other, bool is_animator, tt::UnwindUndo &pres_undo)
{
    /* If an earlier thread was terminated inside compose_with after pres_undo dropped presenting,
     * drain leftover pinned ComNode* entries off-lock before reusing t->scratch_items. */
    if (__builtin_expect(!t->scratch_items.empty(), 0)) {
        std::vector<Item> *stale = item_drop_pool_n > 0 ? item_drop_pool[--item_drop_pool_n] : new (std::nothrow) std::vector<Item>();
        if (stale) {
            stale->swap(t->scratch_items);
            pthread_mutex_unlock(&lock);
            {
                tt::UnwindUndo stale_u(stale, drop_item_vec_free);
                while (!stale->empty()) {
                    Item &back = stale->back();
                    if (SrvBox *sb = back.srv_box) { back.srv_box = NULL; srv_box_unpin(sb); continue; }
                    ComNode *tx = back.tex; stale->pop_back(); if (tx) com_unpin(tx);
                }
                stale_u.end();
            }
            pthread_mutex_lock(&lock);
            if (item_drop_pool_n < 8 && stale->capacity() <= 256) item_drop_pool[item_drop_pool_n++] = stale;
            else delete stale;
        } else {
            while (!t->dead && !t->presenting && !t->claims && !t->scratch_items.empty()) {
                Item it = t->scratch_items.back();
                t->scratch_items.pop_back();
                pthread_mutex_unlock(&lock);
                {
                    tt::UnwindUndo tx_u(it.tex, com_unpin_cb);
                    if (it.srv_box) srv_box_unpin(it.srv_box);
                    tx_u.end();
                    if (it.tex) com_unpin(it.tex);
                }
                pthread_mutex_lock(&lock);
            }
        }
        if (t->dead || t->presenting || t->claims) return NULL;
    }
    void *dev = com_ptr(dev_node);
    if (t->scene.nodes.empty() && !t->chain) return NULL;
    int64_t frame = t->scene.next != never ? next_frame() : 0;
    bool oom = false;
    if (frame && !advance(t->scene, frame)) oom = true;
    std::vector<Item> &items = t->scratch_items;
    items.clear();
    ComNode *d = NULL;
    void *out = NULL;
    bool busy = false;
    if (!oom) collect(t->scene, items, &d, &busy, &oom);
    if (!oom && !d && t->chain) d = com_pin(t->chain_dev);
    bool mine = !oom && !busy && com_ptr(d) == dev && c.ctx;
    if (mine) {
        if (t->scene.cuts.empty()) { t->scratch_cuts.clear(); t->scratch_cuts_gen = 0; }
        else if (frame || t->scratch_cuts_gen != t->scene_gen) {
            if (!tt::try_vec_grow(t->scratch_cuts, t->scene.cuts.size())) oom = true;
            else {
                t->scratch_cuts.assign(t->scene.cuts.begin(), t->scene.cuts.end());
                t->scratch_cuts_gen = frame ? 0 : t->scene_gen;
            }
        }
        if (!oom) {
            if (!t->scene.layers.empty() && !tt::try_vec_grow(t->scratch_layers, t->scene.layers.size())) oom = true;
            else t->scratch_layers.assign(t->scene.layers.begin(), t->scene.layers.end());
        }
        if (oom) mine = false;
    }
    if (busy) TT_TRACE("dcomp: target %p: a surface is being drawn, composed at the next commit\n", (void *)t);
    else if (!oom && d && com_ptr(d) != dev) { *other = d; d = NULL; }
    else if (mine) {
        uint64_t snap_gen = t->scene_gen;
        bool want = t->may == Target::YES, topmost = t->topmost;
        HWND hwnd = t->hwnd;
        t->presenting = true;
        t->by_animator = is_animator;
        pres_undo.held(t);
        pthread_mutex_unlock(&lock);
        bool chain_ok = false;
        {
            tt::UnwindUndo items_u(&items, drop_item_vec);
            tt::UnwindUndo d_u(d, com_unpin_cb);
            std::vector<RECT> &holes = t->scratch_holes;
            holes.clear();
            UINT hcw = 0, hch = 0;
            if (!topmost && client_size(t, &hcw, &hch)) child_holes(hwnd, hcw, hch, holes);
            chain_ok = target_chain(t, dev_node, want, items, !holes.empty());
            if (chain_ok) {
                float none[4] = { 0, 0, 0, t->alpha ? 0.0f : 1.0f };
                d11_vf<void (WINAPI *)(void *, void *, const float *)>(c.ctx, CTX_ClearRenderTargetView, t->rtv, none);
                draw_items(t, dev, c.ctx, items, t->scratch_cuts, t->scratch_layers);
                if (!holes.empty()) {
                    RECT lim = { 0, 0, (LONG)t->cw, (LONG)t->ch };
                    std::vector<RECT> &choles = t->scratch_choles;
                    choles.clear();
                    for (const RECT &hr_ : holes) {
                        RECT cr = isect(hr_, lim);
                        if (cr.right > cr.left && cr.bottom > cr.top) {
                            if (!tt::try_vec_grow(choles, choles.size() + 1)) break;
                            choles.push_back(cr);
                        }
                    }
                    if (!choles.empty()) {
                        void *ctx1 = t->pipe ? t->pipe->ctx1 : NULL;
                        if (ctx1) ref(ctx1);
                        else qi(c.ctx, IID_ID3D11DeviceContext1, &ctx1);
                        if (ctx1) {
                            tt::UnwindUndo ctx1_u(ctx1, d11_rel_unwind);
                            float zero[4] = { 0, 0, 0, 0 };
                            RECT rsbo[16];
                            RECT *grects = NULL;
                            void *grects_heap = NULL;
                            size_t nrects = choles.size();
                            uintptr_t umax = tt_probe_user_max();
                            if (nrects <= 16 && (uintptr_t)rsbo <= umax && umax - (uintptr_t)rsbo >= sizeof(rsbo) - 1u) {
                                memcpy(rsbo, choles.data(), nrects * sizeof(RECT));
                                grects = rsbo;
                            } else {
                                size_t rbytes = 0;
                                if (tt::checked_mul(nrects, sizeof(RECT), &rbytes) && rbytes) {
                                    grects_heap = tt_heap_alloc(rbytes, false);
                                    if (grects_heap) { memcpy(grects_heap, choles.data(), rbytes); grects = (RECT *)grects_heap; }
                                }
                            }
                            if (grects) {
                                tt::UnwindUndo gr_u(grects_heap, dcomp_heap_free_unwind);
                                d11_vf<void (WINAPI *)(void *, void *, const float *, const RECT *, UINT)>(ctx1, CTX1_ClearView, t->rtv, zero, grects, (UINT)nrects);
                                gr_u.end();
                                if (grects_heap) tt_heap_free(grects_heap);
                            }
                            ctx1_u.end();
                            rel(ctx1);
                        }
                    }
                }
                if (__atomic_load_n(&capturing, __ATOMIC_RELAXED)) capture(dev_node, c.ctx, t);
                out = t->chain; ref(out);
            }
            ChainGuard out_u(out);
            while (!items.empty()) {
                Item &back = items.back();
                if (SrvBox *sb = back.srv_box) { back.srv_box = NULL; srv_box_unpin(sb); continue; }
                ComNode *tx = back.tex; items.pop_back(); if (tx) com_unpin(tx);
            }
            items_u.end();
            d_u.end();
            com_unpin(d); d = NULL;
            out_u.end();
        }
        pthread_mutex_lock(&lock);
        if (chain_ok) {
            t->composed_gen = snap_gen;
            t->frame = frame;
            composed++;
        } else {
            t->presenting = false;
            t->by_animator = false;
            pres_undo.held(nullptr);
            wake_idle();
            if (frame && t->scene_gen == snap_gen) t->scene.next = frame + 2500000;
        }
        return out;
    }
    /* what an animation came to is still to be shown: at the next frame, or (no size, no swapchain) some later one */
    if (frame && busy) t->scene.next = std::min(t->scene.next, frame);
    if (!items.empty() || d) {
        std::vector<Item> *drop = NULL;
        if (!items.empty()) {
            drop = item_drop_pool_n > 0 ? item_drop_pool[--item_drop_pool_n] : new (std::nothrow) std::vector<Item>();
            if (drop) drop->swap(items);
            else items.clear();
        }
        pthread_mutex_unlock(&lock);
        {
            tt::UnwindUndo d_u(d, com_unpin_cb);
            tt::UnwindUndo drop_u(drop, drop_item_vec_free);
            if (drop) {
                while (!drop->empty()) {
                    Item &back = drop->back();
                    if (SrvBox *sb = back.srv_box) { back.srv_box = NULL; srv_box_unpin(sb); continue; }
                    ComNode *tx = back.tex; drop->pop_back(); if (tx) com_unpin(tx);
                }
                drop_u.end();
            }
            d_u.end();
            com_unpin(d);
        }
        pthread_mutex_lock(&lock);
        if (drop) {
            if (!t->dead && !t->presenting && t->scratch_items.empty() && t->scratch_items.capacity() < drop->capacity())
                t->scratch_items.swap(*drop);
            if (item_drop_pool_n < 8 && drop->capacity() <= 256) item_drop_pool[item_drop_pool_n++] = drop;
            else delete drop;
        }
    }
    return NULL;
}
struct AnimateNeed { bool flags = false, check_prot = false, enable_prot = false; };
bool animate_need_locked(Target *t, ComNode *dev_node, const Ctx &c, AnimateNeed *need);
void animate_commit_locked(Target *t, ComNode *dev_node, const Ctx &c, bool probed_flags, bool single, bool is_prot, ComNode **old_adev);
/* One compose + present per target at a time (review 107 R-M2): a second thread composing, presenting or resizing
 * the same target waits for the first one's present (so frames reach the window in order and nobody draws into or
 * resizes a chain being presented), up to 0.5 s (a present that hangs, or one that waits for the context this thread
 * has entered); one that cannot wait leaves its compose to the presenting thread (pending): deferred, not dropped. The
 * animator is waited for in any case: it presents with the context entered, so this thread has not, and it is quick.
 * The thread that presented last lets one that waits (claims) go first: else one that presents all the time is always
 * back before the other one woke up. But only for 2 ms: that one may be waiting for the context this thread entered (a
 * Present inside Enter), and then not again until another thread composed (unheard): not 2 ms on every Present. */
uint64_t waited, overlaps, unheard_waits;   /* test hook: waits for another thread's present; presents of one target at once (must stay 0) */
struct Ask { UINT sync; bool nowait, present; };   /* present: for a swapchain's Present, not a Commit */
void present_chain(Target *t, void *chain, UINT sync)
{
    tt::UnwindUndo in_u((void *)nullptr, target_drop_in_present, true);
    if (__atomic_add_fetch(&t->in_present, 1, __ATOMIC_ACQ_REL) > 1) __atomic_add_fetch(&overlaps, 1, __ATOMIC_RELAXED);
    in_u.held(t);
    /* a frame the animator did not wait for takes its count all the same (without waiting: else it is the animator's
     * debt), or the animator's waits would not wait. (t->latency stays while this thread presents.) */
    if (t->latency && !t->by_animator && k32_wait(t->latency, 0) != 0)
        __atomic_add_fetch(&t->debt, 1, __ATOMIC_RELAXED);
    d11_vf<HRESULT (WINAPI *)(void *, UINT, UINT)>(chain, SC_Present, sync, 0u);
    in_u.end();
    __atomic_sub_fetch(&t->in_present, 1, __ATOMIC_ACQ_REL);
}
/* t, claimed, composed on this thread of the program if pick() still wants it; dev_node: t->device(), unpinned here. *busy: another
 * thread presents it, try again after its present */
template <class P> void *compose(Target *t, ComNode *dev_node, P pick, const Ask &a, bool late, bool *busy, tt::UnwindUndo &claim_undo, tt::UnwindUndo &pres_undo, bool *left = NULL)
{
    *busy = false;
    bool claimed = true;
    tt::UnwindUndo dev_u(dev_node, com_unpin_cb);
    for (;;) {
        void *out = NULL;
        ComNode *other = NULL, *old_adev = NULL;
        ChainGuard out_u;
        tt::UnwindUndo other_u((void *)nullptr, com_unpin_cb);
        tt::UnwindUndo old_adev_u((void *)nullptr, com_unpin_cb);
        {
            Ctx c(com_ptr(dev_node));
            AnimateNeed an = {};
            bool need_anim = false;
            {
                SysvLock l;
                if (claimed) { claimed = false; t->claims--; claim_undo.held(nullptr); wake_idle(); if (!pthread_equal(t->last, pthread_self())) t->unheard = false; }
                if (t->dead || !pick(t)) {}
                else if (!t->presenting) {
                    out = compose_with(t, dev_node, c, &other, false, pres_undo);
                    if (out) { out_u.held(out); t->last = pthread_self(); }
                    if (other) other_u.held(other);
                    if (out && a.present && t->frame) {
                        FrameStats st;
                        core_stats(&st);
                        t->steady = t->frame - t->presented < (st.next - st.last) * 3 / 2;
                        t->presented = t->frame;
                    }
                    if (!other && dev_node && t->scene.next != never && !t->dead)
                        need_anim = animate_need_locked(t, dev_node, c, &an);
                } else if (late || t->switching || (a.nowait && !t->by_animator)) { t->pending = true; if (left) *left = t->switching || a.nowait; }
                else *busy = true;
            }
            if (need_anim) {
                bool single = false;
                if (an.flags)
                    single = (d11_vf<UINT (WINAPI *)(void *)>(dev_node->ptr, 38 /* DEV_GetCreationFlags */) & 1u) != 0;
                bool is_prot = c.in;
                if (an.check_prot) is_prot = c.is_protected();
                if (!single && c.mt && an.enable_prot && !is_prot) { c.protect(TRUE); is_prot = true; }
                {
                    SysvLock l;
                    if (!t->dead) {
                        animate_commit_locked(t, dev_node, c, an.flags, single, is_prot, &old_adev);
                        if (old_adev) old_adev_u.held(old_adev);
                    }
                }
            }
        }
        old_adev_u.end();
        com_unpin(old_adev);
        dev_u.held(other);
        other_u.end();
        com_unpin(dev_node);
        out_u.end();
        if (!other) { dev_u.end(); return out; }
        dev_node = other;
    }
}
/* t, held, composed and presented; a compose that was left to this thread meanwhile too. false: nothing presented, by
 * nobody it was left to either */
template <class P> bool show(Target *t, P pick, const Ask &a)
{
    dcomp_drain_retired_chains();
    void *chain = NULL;
    struct timespec until = {};
    bool left = false;
    tt::UnwindUndo claim_u((void *)nullptr, target_drop_claim, true);
    tt::UnwindUndo pres_u((void *)nullptr, target_drop_presenting, true);
    tt::UnwindUndo idle_u((void *)nullptr, idle_wait_unwind, true);
    ChainGuard chain_u;
    for (bool late = false, busy = true; busy;) {
        ComNode *dev;
        {
            SysvLock l;
            if (t->claims && !a.nowait && !t->unheard && pthread_equal(t->last, pthread_self())) {
                struct timespec first = in_ms(2);
                while (t->claims && !t->presenting && !t->dead && !idle_wait(&first, idle_u)) {}
                t->unheard = t->claims && !t->presenting && !t->dead;
                unheard_waits += t->unheard;
            }
            t->claims++;
            claim_u.held(t);
            while (t->presenting && !t->switching && !t->dead && !late && (!a.nowait || t->by_animator)) {
                if (!until.tv_sec) { until = in_ms(500); waited++; }
                late = idle_wait(&until, idle_u) != 0;
            }
            dev = t->device();
        }
        chain = compose(t, dev, pick, a, late, &busy, claim_u, pres_u, &left);
        if (chain) chain_u.held(chain);
    }
    if (!chain) {   /* left to the animator, which replaces the chain: the program's sync interval waits all the same */
        for (UINT i = 0; left && !a.nowait && i < a.sync && i < 4; i++) { int mon = clock_monitor(); if (mon >= 0) tt_vblank_wait(mon, tt_vblank_now()); else usleep(16667); }
        return left;
    }
    for (int n = 0; chain; n++) {
        present_chain(t, chain, n ? 0 : a.sync);
        chain_u.held(nullptr);
        rel_chain(chain); chain = NULL;   /* (the last reference if the target went meanwhile) */
        ComNode *dev = NULL;
        bool again;
        {
            SysvLock l;
            t->presenting = false;
            t->by_animator = false;
            pres_u.held(nullptr);
            wake_idle();
            again = t->pending && !t->dead && n < 8;
            if (again) { t->pending = false; t->claims++; claim_u.held(t); dev = t->device(); }
        }
        bool busy;
        if (again) {
            chain = compose(t, dev, [](Target *) { return true; }, { 0, true, false }, true, &busy, claim_u, pres_u);
            if (chain) chain_u.held(chain);
        }
    }
    return true;
}
/* outside the lock (a new thread runs the program's DllMain functions): what animate() wants done */
void *pin_wanted; bool animator_wanted;
void start_animator();
struct HoldState {
    HoldBatch batch;
    TargetJunk junk;
    HoldState *pool_next = nullptr;
};
constexpr size_t HOLD_STATE_POOL_CAP = 16;
struct HoldStatePool {
    HoldState *head = nullptr;
    size_t count = 0;
    bool shutting_down = false;
    ~HoldStatePool()
    {
        HoldState *list = nullptr;
        {
            tt::PlainLock l(lock);
            shutting_down = true;
            list = head;
            head = nullptr;
            count = 0;
        }
        while (list) {
            HoldState *nx = list->pool_next;
            delete list;
            list = nx;
        }
    }
} hold_state_pool;
HoldState *hold_state_alloc_locked()
{
    if (HoldState *st = hold_state_pool.head) {
        hold_state_pool.head = st->pool_next;
        st->pool_next = nullptr;
        hold_state_pool.count--;
        return st;
    }
    return new (std::nothrow) HoldState();
}
void hold_state_free(HoldState *st)
{
    if (!st) return;
    st->batch.v.clear();
    if (st->batch.v.capacity() > HOLD_STATE_POOL_CAP) std::vector<Target *>().swap(st->batch.v);
    if (st->junk.stale_items.capacity() > HOLD_STATE_POOL_CAP) std::vector<Item>().swap(st->junk.stale_items);
    bool keep = false;
    {
        SysvLock l;
        if (!hold_state_pool.shutting_down && hold_state_pool.count < HOLD_STATE_POOL_CAP) {
            st->pool_next = hold_state_pool.head;
            hold_state_pool.head = st;
            hold_state_pool.count++;
            keep = true;
        }
    }
    if (!keep) delete st;
}
void drop_hold_state_end(void *p)
{
    if (!p) return;
    drop_hold_batch_at_end(&static_cast<HoldState *>(p)->batch);
}
void drop_hold_state_drain(HoldState *st)
{
    st->junk.release();
    while (!st->batch.v.empty()) {
        Target *del = NULL;
        {
            SysvLock l;
            if (!st->batch.v.empty()) {
                Target *cur = st->batch.v.back();
                st->batch.v.back() = NULL;
                st->batch.v.pop_back();
                if (cur) del = cur->drop(&st->junk);
            }
        }
        delete del;
        st->junk.release();
    }
}
void drop_hold_state_seh(void *p)
{
    if (!p || tt_unwind_ending) return;
    HoldState *st = static_cast<HoldState *>(p);
    tt::UnwindUndo retry(st, drop_hold_state_seh);
    drop_hold_state_drain(st);
    retry.end();
    tt_nosuspend_enter();
    for (auto *e = tt_undos.top; e-- != tt_undos.e;)
        if (e->obj == st && e->undo == drop_hold_state_end) { e->obj = nullptr; break; }
    tt_nosuspend_leave();
    hold_state_free(st);
}
/* the targets pick() chooses (asked under the lock), the program's sync interval for the first only (one wait for a
 * refresh, review 107 R-L8) */
template <class P> bool show_targets(P pick, Ask a)
{
    bool shown = false;
    /* Heap-allocated HoldState so obj is never on the stack (at_end=true runs even after frame/thread exit):
     * - hover_end (at_end=true, outer): PlainLock-only holds-- on TerminateThread (zero Lock/AppCall/delete).
     * - hover_seh (at_end=false, inner): runs first on normal SEH unwind (outside tt_nosuspend), drains back-to-front
     *   under chained-SEH re-arming, then clears hover_end before recycling state. */
    HoldState *st = NULL;
    tt::UnwindUndo hover_end((void *)nullptr, drop_hold_state_end, true);
    tt::UnwindUndo hover_seh((void *)nullptr, drop_hold_state_seh, false);
    {
        SysvLock l;
        for (Target *t : targets) {
            if (!pick(t)) continue;
            if (!st) {
                st = hold_state_alloc_locked();
                if (!st) break;
                hover_end.held(st);
                hover_seh.held(st);
            }
            if (!tt::try_vec_grow(st->batch.v, st->batch.v.size() + 1)) break;
            t->holds++;
            st->batch.v.push_back(t);
        }
    }
    if (st) {
        while (!st->batch.v.empty()) {
            Target *t = st->batch.v.back();
            if (show(t, pick, a)) { shown = true; a.sync = 0; }
            Target *del = NULL;
            {
                SysvLock l;
                st->batch.v.back() = NULL;
                st->batch.v.pop_back();
                del = t->drop(&st->junk);
            }
            delete del;
            st->junk.release();
        }
        hover_seh.held(nullptr);
        hover_end.held(nullptr);
        hold_state_free(st);
    }
    if (__atomic_load_n(&animator_wanted, __ATOMIC_RELAXED)) start_animator();
    return shown;
}
#include "dcomp_animator.inc"
/* a composition swapchain presented: the targets showing it, with its sync interval (false: none does); nowait (DXGI_PRESENT_DO_NOT_WAIT):
 * false when one of them is being presented by another thread (nothing done: DXGI_ERROR_WAS_STILL_DRAWING) */
bool shown_busy(SwapChain *sc)
{
    SysvLock l;
    tt::IUnknown *me = static_cast<IDXGISwapChain4_ *>(sc);
    for (Target *t : targets) if ((t->presenting || t->claims) && t->scene.shows(me)) return true;   /* (claims: another thread comes first) */
    return false;
}
bool compose_showing(SwapChain *sc, UINT sync, bool nowait)
{
    tt::IUnknown *me = static_cast<IDXGISwapChain4_ *>(sc);
    return show_targets([me](Target *t) { return t->scene.shows(me); }, { sync, nowait, true });
}
/* the client size of t's window differs from its chain's (resized with an unchanged tree: review 107 R-L6) */
bool resized(Target *t)
{
    if (!t->chain) return false;
    tt_window *w = tt_window_get(t->hwnd);
    if (!w || w->destroyed) return false;
    return (UINT)std::max(0L, (long)(w->client.right - w->client.left)) != t->cw || (UINT)std::max(0L, (long)(w->client.bottom - w->client.top)) != t->ch;
}
/* a present of a D3D12 composition swapchain (on the program's thread; see D12) */
HRESULT d12_present(SwapChain *sc, UINT sync, UINT flags)
{
    D12 *d = sc->d12;
    tt::UnwindUndo busy_undo((void *)nullptr, d12_drop_busy, true);
    tt::UnwindUndo wait_undo((void *)nullptr, d12_drop_waiter, true);
    tt::UnwindUndo src_undo((void *)nullptr, d12_unpin_node);
    tt::UnwindUndo win_undo((void *)nullptr, d12_unpin_node);
    tt::ComBoxNode<tt::IUnknown> *src = NULL, *win = NULL;
    UINT slot = 0, cw = 0, ch = 0, src_w = 0, src_h = 0, ww = 0, wh = 0, wfmt = 0;
    SwapDesc1 sd = {};
    HWND h = NULL, cur_hwnd = NULL;
    bool topmost = true, cur_blend = false;
    float fx = 0, fy = 0;
    uint64_t slot_fv = 0, cur_fv = 0;
    {
        SysvLock l;
        if (!d12_busy_enter_locked(d, (flags & 8 /* DXGI_PRESENT_DO_NOT_WAIT */) != 0, busy_undo, wait_undo))
            return DXGI_ERROR_WAS_STILL_DRAWING_;
    }
    D12BusyExit busy_exit(d, busy_undo);
    {
        SysvLock l;
        slot = d->frame % 3;
        if (d->index >= sc->desc.buffers || !d->bufs[d->index]) return DXGI_ERROR_INVALID_CALL_;   /* a failed ResizeBuffers left none */
        src = d->bufs[d->index];   /* host-pinned ref across GPU submit/present: zero guest COM calls under dcomp::lock */
        src->pin();
        src_undo.held(src);
        slot_fv = d->slot_fv[slot];
        cur_fv = d->fv;
        sd = sc->desc;
        src_w = sc->src_w; src_h = sc->src_h;
        tt::IUnknown *me = static_cast<IDXGISwapChain4_ *>(sc);
        for (Target *t : targets) {   /* where a target shows it: its offset there (translations only, see D12); animated: as of now */
            if (t->scene.next != never && t->scene.shows(me)) advance(t->scene, next_frame());
            for (const Node &n : t->scene.nodes) if ((n.content == me || node_swapchain_locked(n) == sc) && n.alpha > 0) { h = t->hwnd; topmost = t->topmost; fx = n.g.m[2][0] / n.g.m[2][2]; fy = n.g.m[2][1] / n.g.m[2][2]; break; }
            if (h) break;
        }
        tt_window *w = h ? tt_window_get(h) : NULL;
        if (w && !w->destroyed) { cw = (UINT)std::max(0L, (long)(w->client.right - w->client.left)); ch = (UINT)std::max(0L, (long)(w->client.bottom - w->client.top)); }
        fx += sc->matrix.dx; fy += sc->matrix.dy;
        win = d->win;
        if (win) { win->pin(); win_undo.held(win); }
        cur_hwnd = d->hwnd; ww = d->ww; wh = d->wh; wfmt = d->wfmt; cur_blend = d->wblend;
    }
    if ((flags & 8 /* DO_NOT_WAIT */) && d->fence && d12_vf<uint64_t (WINAPI *)(void *)>(d->fence, FN_GetCompletedValue) < slot_fv) {
        win_undo.end(); d12_unpin_node(win); tt_vk_blend_next(NULL);
        src_undo.end(); d12_unpin_node(src);
        return DXGI_ERROR_WAS_STILL_DRAWING_;
    }
    const bool empty = !cw || !ch;   /* minimized: nothing to present, but the window's swapchain stays for the restore */
    /* Only PREMULTIPLIED D3D12 swapchains may blend on Wayland (CopyTextureRegion cannot force alpha=1 for IGNORE,
     * so punching holes on IGNORE would corrupt alpha=0 pixels into transparent; keep IGNORE opaque). */
    const bool want_blend = sd.alpha == 1 /* PREMULTIPLIED */;
    static thread_local std::vector<RECT> holes_, clears_;   /* kept: no heap per frame (H9P-12); unused once the window's Present runs */
    std::vector<RECT> &holes = holes_;
    holes.clear();
    if (h && !empty && !topmost && want_blend) child_holes(h, cw, ch, holes);
    bool keep_child = false;
    tt::UnwindUndo keep_u((void *)nullptr, [](void *p) { if (p) tt_vk_keep_child(NULL); });
    if (win && (cur_hwnd != h || wfmt != sd.format || cur_blend != want_blend)) {   /* (shown elsewhere, or nowhere, or format/alpha changed) */
        d12_wait(d, cur_fv);
        tt::ComBoxNode<tt::IUnknown> *old_win = NULL;
        {
            SysvLock l;
            if (d->win == win) { old_win = d->win; d->win = NULL; d->hwnd = NULL; }
        }
        if (h && cur_hwnd == h && !empty) { tt_vk_keep_child(h); keep_child = true; keep_u.held((void *)(uintptr_t)1); }
        tt::UnwindUndo old_win_undo(old_win, d12_unpin_node);
        tt::ComBoxNode<tt::IUnknown> *drop_win = win;
        win = NULL;
        win_undo.held(nullptr);
        d12_unpin_node(drop_win);
        old_win_undo.end();
        d12_unpin_node(old_win);
        tt_vk_blend_next(NULL);
        cur_hwnd = NULL;
    }
    if (h && !win && !empty) {
        SwapDesc1 wd = { cw, ch, sd.format, FALSE, 1, 0, 0x20 /* RENDER_TARGET_OUTPUT */, std::max(2u, std::min(sd.buffers, 3u)), 0 /* STRETCH */, 4 /* FLIP_DISCARD */, 0, sd.flags & 0x800 /* ALLOW_TEARING */ };
        void *nw = NULL;
        tt_vk_blend_next(want_blend ? h : NULL);
        HRESULT hr;
        {
            tt::UnwindUndo vk_undo((void *)(uintptr_t)1, [](void *) { tt_vk_blend_next(NULL); });
            hr = d12_vf<HRESULT (WINAPI *)(void *, void *, HWND, const SwapDesc1 *, const void *, void *, void **)>(
                sc->factory, FAC_CreateSwapChainForHwnd, d->queue, h, &wd, nullptr, nullptr, &nw);
            vk_undo.end();
        }
        tt_vk_blend_next(NULL);
        if (keep_child) { keep_u.end(); tt_vk_keep_child(NULL); keep_child = false; }
        if (hr < 0 || !nw) {
            if (!d->warned) { d->warned = true; TT_TRACE("dcomp: no D3D12 swapchain on window %p: %#x\n", h, (unsigned)hr); }
            h = NULL;
        } else {
            auto *new_win = tt::ComBoxNode<tt::IUnknown>::adopt(static_cast<tt::IUnknown *>(nw));
            if (!new_win) {
                h = NULL;
            } else {
                tt::ComBoxNode<tt::IUnknown> *old_win = NULL;
                {
                    SysvLock l;
                    old_win = d->win;
                    d->win = new_win; d->hwnd = h; d->ww = cw; d->wh = ch; d->wfmt = sd.format; d->wblend = want_blend;
                    d->sent_cs_gen = 0; d->sent_hdr_gen = 0;
                    win = new_win; win->pin(); win_undo.held(win);
                    ww = cw; wh = ch;
                }
                d12_unpin_node(old_win); tt_vk_blend_next(NULL);
                __atomic_add_fetch(&d12_made, 1, __ATOMIC_RELAXED);
                TT_TRACE("dcomp: D3D12 composition swapchain %p shown in window %p (%ux%u)\n", (void *)sc, h, cw, ch);
            }
        }
    } else if (h && win && !empty && (cw != ww || ch != wh)) {
        d12_wait(d, cur_fv);
        if (d12_vf<HRESULT (WINAPI *)(void *, UINT, UINT, UINT, UINT, UINT)>(win->ptr, SC_ResizeBuffers, 0, cw, ch, 0, sd.flags & 0x800) >= 0) {
            SysvLock l;
            if (d->win == win) { d->ww = cw; d->wh = ch; }
            ww = cw; wh = ch;
        }
    }
    if (h && win && !empty) {
        bool send_cs = false, send_hdr = false;
        UINT cs_want = 0, ht_want = 0, hs_want = 0;
        uint8_t hm_want[72] = {};
        {
            SysvLock l;
            if (d->win == win) {
                if (sc->cs_gen != d->sent_cs_gen) {
                    send_cs = true; cs_want = sc->colorspace; d->sent_cs_gen = sc->cs_gen;
                }
                if (sc->hdr_gen != d->sent_hdr_gen) {
                    send_hdr = true; ht_want = sc->hdr_type; hs_want = sc->hdr_meta_size;
                    if (hs_want) memcpy(hm_want, sc->hdr_meta, hs_want);
                    d->sent_hdr_gen = sc->hdr_gen;
                }
            }
        }
        if (send_cs) {
            void *sc3 = NULL;
            if (qi_guest(win->ptr, IID_IDXGISwapChain3, &sc3) >= 0 && sc3) {
                tt::UnwindUndo sc3_undo(sc3, [](void *p) { d12_rel(p); });
                d12_vf<HRESULT (WINAPI *)(void *, UINT)>(sc3, SC3_SetColorSpace1, cs_want);
                sc3_undo.end();
                d12_rel(sc3);
            }
        }
        if (send_hdr) {
            void *sc4 = NULL;
            if (qi_guest(win->ptr, IID_IDXGISwapChain4, &sc4) >= 0 && sc4) {
                tt::UnwindUndo sc4_undo(sc4, [](void *p) { d12_rel(p); });
                d12_vf<HRESULT (WINAPI *)(void *, UINT, UINT, void *)>(sc4, SC4_SetHDRMetaData, ht_want, hs_want, hs_want ? (void *)hm_want : nullptr);
                sc4_undo.end();
                d12_rel(sc4);
            }
        }
    }
    HRESULT hr = S_OK;
    void *dst = NULL;
    if (h && win && !empty) {
        void *sc3 = NULL;
        UINT bi = 0;
        if (qi_guest(win->ptr, IID_IDXGISwapChain3, &sc3) >= 0 && sc3) {
            tt::UnwindUndo sc3_undo(sc3, [](void *p) { d12_rel(p); });
            bi = d12_vf<UINT (WINAPI *)(void *)>(sc3, SC3_GetCurrentBackBufferIndex);
            sc3_undo.end();
            d12_rel(sc3);
        }
        struct GetBufScratch { GUID iid; void *dst; };
        tt::GuestScratch<GetBufScratch> gbs;
        if (gbs) {
            tt::UnwindUndo gbs_u(gbs.heap ? (void *)gbs.get() : nullptr, dcomp_heap_free_unwind);
            gbs->iid = IID_ID3D12Resource; gbs->dst = NULL;
            d12_vf<HRESULT (WINAPI *)(void *, UINT, const GUID *, void **)>(win->ptr, SC_GetBuffer, bi, &gbs->iid, &gbs->dst);
            dst = gbs->dst;
            gbs_u.end();
        }
    }
    if (dst) {
        tt::UnwindUndo dst_undo(dst, [](void *p) { d12_rel(p); });
        d12_wait(d, slot_fv);
        void *list = d->list;
        void *src_p = src->ptr;
        d12_vf<HRESULT (WINAPI *)(void *)>(d->alloc[slot], CA_Reset);
        d12_vf<HRESULT (WINAPI *)(void *, void *, void *)>(list, CL_Reset, d->alloc[slot], nullptr);
        Barrier b[2] = { { 0, 0, src_p, 0xFFFFFFFFu, RS_PRESENT, RS_COPY_SOURCE }, { 0, 0, dst, 0xFFFFFFFFu, RS_PRESENT, RS_COPY_DEST } };
        d12_vf<void (WINAPI *)(void *, UINT, const Barrier *)>(list, CL_ResourceBarrier, 2, b);
        /* the part of the buffer (its source size) that lands in the window */
        LONG ox = isfinite(fx) ? clampl(floorf(fx)) : 0x40000000, oy = isfinite(fy) ? clampl(floorf(fy)) : 0x40000000;
        int64_t sx = std::max<int64_t>(0, -(int64_t)ox), sy = std::max<int64_t>(0, -(int64_t)oy);
        int64_t dx = std::max<int64_t>(0, (int64_t)ox), dy = std::max<int64_t>(0, (int64_t)oy);
        int64_t w = std::min((int64_t)src_w - sx, (int64_t)ww - dx), hh = std::min((int64_t)src_h - sy, (int64_t)wh - dy);
        if (w > 0 && hh > 0) {
            CopyLoc dl = { dst, 0 /* SUBRESOURCE_INDEX */, 0, {} }, sl = { src_p, 0, 0, {} };
            Box box = { (UINT)sx, (UINT)sy, 0, (UINT)(sx + w), (UINT)(sy + hh), 1 };
            d12_vf<void (WINAPI *)(void *, const CopyLoc *, UINT, UINT, UINT, const CopyLoc *, const Box *)>(list, CL_CopyTextureRegion, &dl, (UINT)dx, (UINT)dy, 0, &sl, &box);
        }
        /* Clear any part of the window not covered by the swapchain (DC-3) plus topmost=FALSE child holes (DC-1). */
        std::vector<RECT> &clears = clears_;
        clears.clear();
        auto push_clear = [&](RECT r) {
            if (tt::try_vec_grow(clears, clears.size() + 1)) clears.push_back(r);
        };
        if (w <= 0 || hh <= 0) {
            push_clear({ 0, 0, (LONG)ww, (LONG)wh });
        } else {
            if (dy > 0) push_clear({ 0, 0, (LONG)ww, (LONG)dy });
            if (dy + hh < (int64_t)wh) push_clear({ 0, (LONG)(dy + hh), (LONG)ww, (LONG)wh });
            if (dx > 0) push_clear({ 0, (LONG)dy, (LONG)dx, (LONG)(dy + hh) });
            if (dx + w < (int64_t)ww) push_clear({ (LONG)(dx + w), (LONG)dy, (LONG)ww, (LONG)(dy + hh) });
            RECT wlim = { 0, 0, (LONG)ww, (LONG)wh };
            for (const RECT &hr_ : holes) {
                RECT cr = isect(hr_, wlim);
                if (cr.right > cr.left && cr.bottom > cr.top) push_clear(cr);
            }
        }
        if (!clears.empty() && d->rtv_heap) {
            Barrier br[2] = { { 0, 0, src_p, 0xFFFFFFFFu, RS_COPY_SOURCE, RS_PRESENT }, { 0, 0, dst, 0xFFFFFFFFu, RS_COPY_DEST, RS_RENDER_TARGET } };
            d12_vf<void (WINAPI *)(void *, UINT, const Barrier *)>(list, CL_ResourceBarrier, 2, br);
            CpuDescHandle rtvh = {};
            d12_vf<CpuDescHandle *(WINAPI *)(void *, CpuDescHandle *)>(d->rtv_heap, DH_GetCPUDescriptorHandleForHeapStart, &rtvh);
            d12_vf<void (WINAPI *)(void *, void *, const void *, CpuDescHandle)>(d->dev, D12_CreateRenderTargetView, dst, nullptr, rtvh);
            float zero[4] = { 0, 0, 0, 0 };
            RECT csbo[16];
            RECT *gclears = NULL;
            void *gclears_heap = NULL;
            size_t nclears = clears.size();
            uintptr_t umax = tt_probe_user_max();
            if (nclears <= 16 && (uintptr_t)csbo <= umax && umax - (uintptr_t)csbo >= sizeof(csbo) - 1u) {
                memcpy(csbo, clears.data(), nclears * sizeof(RECT));
                gclears = csbo;
            } else {
                size_t cbytes = 0;
                if (tt::checked_mul(nclears, sizeof(RECT), &cbytes) && cbytes) {
                    gclears_heap = tt_heap_alloc(cbytes, false);
                    if (gclears_heap) { memcpy(gclears_heap, clears.data(), cbytes); gclears = (RECT *)gclears_heap; }
                }
            }
            if (gclears) {
                tt::UnwindUndo gc_u(gclears_heap, dcomp_heap_free_unwind);
                d12_vf<void (WINAPI *)(void *, CpuDescHandle, const float *, UINT, const RECT *)>(list, CL_ClearRenderTargetView, rtvh, zero, (UINT)nclears, gclears);
                gc_u.end();
                if (gclears_heap) tt_heap_free(gclears_heap);
            }
            Barrier done_b = { 0, 0, dst, 0xFFFFFFFFu, RS_RENDER_TARGET, RS_PRESENT };
            d12_vf<void (WINAPI *)(void *, UINT, const Barrier *)>(list, CL_ResourceBarrier, 1, &done_b);
        } else {
            std::swap(b[0].before, b[0].after); std::swap(b[1].before, b[1].after);
            d12_vf<void (WINAPI *)(void *, UINT, const Barrier *)>(list, CL_ResourceBarrier, 2, b);
        }
        d12_vf<HRESULT (WINAPI *)(void *)>(list, CL_Close);
        d12_vf<void (WINAPI *)(void *, UINT, void *const *)>(d->queue, Q_ExecuteCommandLists, 1, &list);
        uint64_t next_fv;
        {
            SysvLock l;
            next_fv = ++d->fv;
            d->slot_fv[slot] = next_fv;
            d->frame++;
        }
        d12_vf<HRESULT (WINAPI *)(void *, void *, uint64_t)>(d->queue, Q_Signal, d->fence, next_fv);
        dst_undo.end();
        d12_rel(dst);
        hr = d12_vf<HRESULT (WINAPI *)(void *, UINT, UINT)>(win->ptr, SC_Present, sync, flags & 0x200 /* ALLOW_TEARING */);
        __atomic_add_fetch(&composed, 1, __ATOMIC_RELAXED);
    }
    if (!dst) sc->pace_unseen(sync, flags);
    win_undo.end(); d12_unpin_node(win); tt_vk_blend_next(NULL);
    src_undo.end(); d12_unpin_node(src);
    {
        SysvLock l;
        if (sc->desc.buffers) d->index = (d->index + 1) % sc->desc.buffers;
    }
    __atomic_add_fetch(&sc->presents, 1, __ATOMIC_RELAXED);
    sc->release_waitable();
    return hr == (HRESULT)0x887A0005 /* DEVICE_REMOVED */ || hr == (HRESULT)0x887A0007 /* DEVICE_RESET */ ? hr : S_OK;
}
/* the device's targets show their trees as they are now; those not composed since (review 107 M3), or whose window
 * was resized, are composed */
HRESULT WINAPI core_commit(Core *c)
{
    dcomp_drain_retired_chains();
    static uint64_t snapshots;
    /* Release old scene node contents right after the lock and before show_targets (so an SEH unwind in
     * show_targets cannot leak them), while preserving spare_scene & commit_vis_order capacities across frames. */
    HRESULT hr = S_OK;
    {
        tt::IUnknown *drop_sbo[32];
        size_t drop_n = 0;
        std::vector<tt::IUnknown *> drop_extra;
        Scene fallback_old;
        {
            SysvLock l;
            Begin begin;
            for (Target *t : targets) {
                if (t->core != c || t->scene_gen == c->gen) continue;
                Scene &s = t->spare_scene;
                s.nodes.clear(); s.cuts.clear(); s.layers.clear(); s.xforms.clear(); s.sources.clear();
                s.next = never;
                t->commit_vis_order.clear();
                bool snap_ok = true;
                if (t->root) {
                    snap_ok = snapshot(s, t->root, ++snapshots, begin, t->commit_vis_order);
                    if (snap_ok) resolve_transform_parents(s, t->commit_vis_order);
                    t->commit_vis_order.clear();
                }
                if (snap_ok) snap_ok = (s.next == never) ? place(s) : advance(s, s.next);
                if (__builtin_expect(!snap_ok, 0)) {
                    fallback_old = std::move(s);
                    s = Scene();
                    hr = E_OUTOFMEMORY;
                    break;
                }
                std::swap(t->scene, s);
                t->scene_gen = c->gen;
                bool oom = false;
                for (Node &n : s.nodes) {
                    if (!n.content) continue;
                    if (drop_n < 32) {
                        drop_sbo[drop_n++] = n.content;
                    } else if (tt::try_vec_grow(drop_extra, drop_extra.size() + 1u)) {
                        drop_extra.push_back(n.content);
                    } else {
                        oom = true;
                        break;
                    }
                    n.content = NULL;
                }
                if (__builtin_expect(oom, 0)) {
                    fallback_old = std::move(s);
                    s = Scene();
                    hr = E_OUTOFMEMORY;
                    break;
                }
                s.nodes.clear(); s.cuts.clear(); s.layers.clear(); s.xforms.clear(); s.sources.clear();
                s.next = never;
            }
        }
        for (size_t i = 0; i < drop_n; i++) drop_sbo[i]->Release();
        for (tt::IUnknown *u : drop_extra) u->Release();
    }
    if (hr < 0) return hr;
    show_targets([c](Target *t) { return t->core == c && (t->composed_gen != t->scene_gen || resized(t) || (t->scene.next != never && t->may != Target::YES)); }, { 0, false, false });
    return S_OK;
}
int clock_monitor()
{
    int mon = tt_wl_focus_monitor();
    return mon < 0 && tt_wl_monitor_count() > 0 ? 0 : mon;
}
/* the refresh of the output of this process's focus window (without the focus: tt_wl_focus_monitor), 60 Hz without outputs
 * (review 107 L8); times in QPC units */
HRESULT WINAPI TT_NOSP core_stats(FrameStats *s)
{
    if (!s) return E_INVALIDARG;
    uintptr_t a = (uintptr_t)s, last = a + sizeof(FrameStats) - 1u;
    if (__builtin_expect(last < a || (((a ^ last) >> 12) != 0 && !tt_touch_write_byte((void *)last)), 0))
        return E_INVALIDARG;
    int64_t mono = tt_vblank_now(), bias = tt_suspend_bias_ns_at(mono);
    int64_t now = (mono + bias) / 100;
    FrameStats out = {};
    out.freq = 10000000; out.now = now;
    out.num = 60; out.den = 1;
    out.last = now - now % 166667; out.next = out.last + 166667;
    int mon = clock_monitor();
    if (mon >= 0) {
        tt_vblank_info vi = {};
        tt_vblank_query(mon, mono, &vi);
        if (vi.period_ns > 0 && vi.refresh_mhz > 0) {
            out.num = (UINT)vi.refresh_mhz; out.den = 1000;
            out.last = (vi.last_ns + bias) / 100;   /* (the same number for the whole frame: animations begin at one) */
            out.next = out.last + vi.period_ns / 100;
        }
    }
    if (!tt_poke_copy(s, &out, sizeof out)) return E_INVALIDARG;
    return S_OK;
}
HRESULT WINAPI core_visual(Core *c, IDCompVisual **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (IDCompVisual *)NULL)) return E_INVALIDARG;
    auto *v = new (std::nothrow) Visual(c);
    if (!v) return E_OUTOFMEMORY;
    v->publish();
    if (!tt_poke(out, static_cast<IDCompVisual *>(v))) { v->Release(); return E_INVALIDARG; }
    return S_OK;
}
HRESULT WINAPI core_clip(Core *c, IDCompRectClip **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (IDCompRectClip *)NULL)) return E_INVALIDARG;
    auto *rc = new (std::nothrow) RectClip(c);
    if (!rc) return E_OUTOFMEMORY;
    rc->publish();
    if (!tt_poke(out, static_cast<IDCompRectClip *>(rc))) { rc->Release(); return E_INVALIDARG; }
    return S_OK;
}
HRESULT WINAPI core_surface(Core *c, void *d3d, UINT w, UINT h, UINT fmt, UINT alpha, bool virt, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL)) return E_INVALIDARG;
    /* B8G8R8A8, R8G8B8A8, R16G16B16A16_FLOAT, R10G10B10A2 as on Windows; alpha: unspecified, premultiplied, ignore */
    if (fmt != 87 && fmt != 28 && fmt != 10 && fmt != 24) return E_INVALIDARG;
    if (alpha > 3 || alpha == 2 /* STRAIGHT */) return E_INVALIDARG;
    if (!virt && (!w || !h)) return E_INVALIDARG;
    UINT max_dim = virt ? MAX_VIRT_SURFACE : MAX_D3D11_TEX;
    if (w > max_dim || h > max_dim) return E_INVALIDARG;
    if (!d3d) return E_INVALIDARG;   /* no rendering device was given to the device */
    bool is_sparse = virt && (w > MAX_D3D11_TEX || h > MAX_D3D11_TEX);
    void *t = NULL;
    if (w && h && !is_sparse) {
        Ctx x(d3d);
        t = make_texture(d3d, x.ctx, w, h, fmt, NULL);
        if (!t) return E_OUTOFMEMORY;
    }
    Surface *s = new (std::nothrow) Surface(c);
    if (!s) { rel(t); return E_OUTOFMEMORY; }
    s->d3d = com_retain(d3d);
    s->tex = com_adopt(t);
    if (!s->d3d || (t && !s->tex)) { s->Release(); return E_OUTOFMEMORY; }
    s->w = w; s->h = h; s->fmt = fmt; s->virt = virt; s->alpha = alpha;
    s->publish();
    if (!tt_poke(out, static_cast<void *>(static_cast<IDCompVirtualSurface *>(s)))) {
        s->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}
HRESULT WINAPI core_target(Core *c, HWND h, BOOL topmost, IDCompTarget **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (IDCompTarget *)NULL)) return E_INVALIDARG;
    tt_window *w = tt_window_get(h);
    if (!w || w->destroyed) return h && tt_xwin_owner(h, NULL) ? E_ACCESSDENIED_ : E_INVALIDARG;   /* another process's window, or none */
    Target *t = NULL;
    {
        SysvLock l;
        for (Target *e : targets) if (e->hwnd == h && e->topmost == (topmost != FALSE)) return DCOMPOSITION_ERROR_WINDOW_ALREADY_COMPOSED;
        if (!tt::try_vec_grow(targets, targets.size() + 1)) return E_OUTOFMEMORY;
        t = new (std::nothrow) Target(c);
        if (!t) return E_OUTOFMEMORY;
        t->hwnd = h; t->topmost = topmost != FALSE;
        t->publish();
        targets.push_back(t);
    }
    if (!tt_poke(out, static_cast<IDCompTarget *>(t))) { t->Release(); return E_INVALIDARG; }
    return S_OK;
}
HRESULT WINAPI core_surface_from_handle(Core *c, HANDLE h, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (tt::IUnknown *)NULL)) return E_POINTER;
    if (!h) return (HRESULT)0x80070006;   /* E_HANDLE */
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != DCOMP_SURFACE_HANDLE_KIND || !o->u.custom.data)
        return (HRESULT)0x80070006;       /* E_HANDLE */
    SurfaceHandleContent *hc = new (std::nothrow) SurfaceHandleContent(c, o.get());
    if (!hc) return E_OUTOFMEMORY;
    o.release();   /* ownership of the object reference transferred to hc */
    hc->publish();
    if (!tt_poke(out, static_cast<tt::IUnknown *>(hc))) {
        hc->Release();
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI core_surface_from_hwnd(Core *c, HWND h, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (tt::IUnknown *)NULL)) return E_INVALIDARG;
    tt_window *w = tt_window_get(h);
    if (!h || !w || w->destroyed) return h && tt_xwin_owner(h, NULL) ? E_ACCESSDENIED_ : E_INVALIDARG;
    HwndSurfaceContent *hs = new (std::nothrow) HwndSurfaceContent(c, h);
    if (!hs) return E_OUTOFMEMORY;
    hs->publish();
    if (!tt_poke(out, static_cast<tt::IUnknown *>(hs))) {
        hs->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

/* the rendering device: an IDXGIDevice (DCompositionCreateDevice) or any IUnknown that is one (2/3); NULL: none */
HRESULT create(tt::IUnknown *dev, const GUID *iid, void **out, bool is_v2_or_3 = false)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)NULL)) return E_INVALIDARG;
    GUID req{};
    if (!iid || !dcomp_read(iid, &req)) return E_INVALIDARG;
    /* TITANIA_DCOMP=0: no DirectComposition, as before topic 107 (Chromium then presents to its window itself) */
    const char *env = getenv("TITANIA_DCOMP");
    if (env && !strcmp(env, "0")) return E_NOTIMPL;
    if (!(req == IID_IUnknown || req == IID_IDCompositionDesktopDevice || req == IID_IDCompositionDevice2 ||
          req == IID_IDCompositionDevice3 || req == IID_IDCompositionDevice))
        return E_NOINTERFACE;
    if (is_v2_or_3 && !dev && (req == IID_IUnknown || req == IID_IDCompositionDevice2 || req == IID_IDCompositionDevice3))
        return E_NOINTERFACE;
    dcomp_drain_retired_chains();
    factory_hook();   /* composition swapchains (made before the program needs one) */
    void *d3d = NULL;
    if (dev) {
        if (!dcomp_vtable_ok(dev) || qi_guest(dev, IID_ID3D11Device, &d3d) < 0 || !d3d) return E_INVALIDARG;   /* only D3D11 rendering devices (no D2D device here) */
    }
    Core *c = new (std::nothrow) Core();
    if (!c) { rel(d3d); return E_OUTOFMEMORY; }
    c->d3d = d3d;
    c->desktop = new (std::nothrow) DeviceDesktop();
    c->v1 = new (std::nothrow) DeviceV1();
    c->v3 = new (std::nothrow) DeviceV3();
    if (!c->desktop || !c->v1 || !c->v3) { core_release(c); return E_OUTOFMEMORY; }
    c->desktop->core = c;
    c->v1->core = c;
    c->v3->core = c;
    HRESULT hr = core_qi(c, req, out);
    if (!__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL)) core_release(c);
    return hr;
}
}

/* the loader: dcomp.dll was loaded (a program that makes its composition swapchain before its DComp device: Godot's
 * D3D12 driver; review 107 R-L7) */
void tt_dcomp_attach(void)
{
    const char *env = getenv("TITANIA_DCOMP");
    if (!env || strcmp(env, "0")) factory_hook();
}
void tt_dcomp_window_changed(void) { wake_animator(); }
void tt_dcomp_hook_glass_d3d(void) { hook_glass_d3d(); }

static __attribute__((noinline)) int64_t dcomp_test_h46_animator_due_seh()
{
    /* H46-COM-05: animator_drop_due_seh chained-SEH re-arming, boxed TargetJunk, del-before-release, due_end clearing. */
    static jmp_buf h46_jb;
    static int h46_rel[6], h46_ord[8], h46_ord_n, h46_jumps, h46_retry_seen;
    memset(h46_rel, 0, sizeof(h46_rel));
    memset(h46_ord, 0, sizeof(h46_ord));
    h46_ord_n = 0; h46_jumps = 0; h46_retry_seen = 0;
    struct H46Mock final : tt::IUnknown {
        int idx, jump_val;
        H46Mock(int i, int jv) : idx(i), jump_val(jv) {}
        HRESULT WINAPI QueryInterface(const GUID &, void **o) override { if (o) *o = NULL; return E_NOINTERFACE; }
        ULONG WINAPI AddRef() override { return 1; }
        ULONG WINAPI Release() override
        {
            h46_rel[idx]++;
            if (h46_ord_n < 8) h46_ord[h46_ord_n++] = idx;
            if (jump_val) {
                int jv = jump_val;
                jump_val = 0;
                _longjmp(h46_jb, jv);
            }
            return 0;
        }
    };
    Core core;
    H46Mock mDev1(0, 2), mAdev1(1, 3), mCont1(2, 0), mDev0(3, 0), mCdev0(4, 0), mCont0(5, 0);
    ComNode *dev1 = new (std::nothrow) ComNode(&mDev1);
    ComNode *adev1 = new (std::nothrow) ComNode(&mAdev1);
    ComNode *dev0 = new (std::nothrow) ComNode(&mDev0);
    ComNode *cdev0 = new (std::nothrow) ComNode(&mCdev0);
    Target *t0 = new (std::nothrow) Target(&core);
    Target *t1 = new (std::nothrow) Target(&core);
    AnimatorDueBatch *b = new (std::nothrow) AnimatorDueBatch();
    if (!dev1 || !adev1 || !dev0 || !cdev0 || !t0 || !t1 || !b) {
        delete dev1; delete adev1; delete dev0; delete cdev0; delete t0; delete t1; delete b;
        return -1;
    }
    t1->dead = true; t1->holds = 1; t1->adev = adev1;
    Node n1 = {}; n1.content = &mCont1; t1->scene.nodes.push_back(n1);
    t0->dead = true; t0->holds = 1; t0->chain_dev = cdev0;
    Node n0 = {}; n0.content = &mCont0; t0->scene.nodes.push_back(n0);
    b->v.push_back({ t0, dev0 });
    b->v.push_back({ t1, dev1 });
    auto run_inner = +[](AnimatorDueBatch *batch) __attribute__((noinline)) {
        tt::UnwindUndo due_end(batch, animator_drop_due_end, true);
        tt::UnwindUndo due_seh(batch, animator_drop_due_seh, false);
        _longjmp(h46_jb, 1);
    };
    unsigned saved_locks = tt_unwind_locks.n;
#if !TT_64
    uintptr_t saved_fs0 = tt_undo_chain();
#endif
    int rc = _setjmp(h46_jb);
    if (rc == 0) {
        run_inner(b);
    } else {
        h46_jumps++;
        tt_unwind_locks.n = saved_locks;
#if !TT_64
        tt_undo_chain_set(saved_fs0);
#endif
        if (rc == 2 || rc == 3) {
            for (auto *e = tt_undos.top; e-- != tt_undos.e;) {
                if (e->obj == b && e->undo == animator_drop_due_seh) { h46_retry_seen++; break; }
                if (e->obj == b && e->undo == animator_drop_due_end) break;
            }
        }
        if (h46_jumps <= 4) tt_undo_left();
    }
    bool ok = (h46_jumps == 3 && h46_retry_seen == 2 && h46_ord_n == 6);
    for (int i = 0; i < 6; i++) if (h46_rel[i] != 1 || h46_ord[i] != i) ok = false;
    return ok ? 1 : 0;
}

static __attribute__((noinline)) int64_t dcomp_test_h46_drop_item_vec()
{
    /* H46-COM-05: drop_item_vec_free & drop_item_vec chained-SEH re-arming back-to-front drain. */
    static jmp_buf h46v_jb;
    static int h46v_rel[3], h46v_ord[4], h46v_ord_n, h46v_jumps;
    struct H46VecMock final : tt::IUnknown {
        int idx, jump_val;
        H46VecMock(int i, int jv) : idx(i), jump_val(jv) {}
        HRESULT WINAPI QueryInterface(const GUID &, void **o) override { if (o) *o = NULL; return E_NOINTERFACE; }
        ULONG WINAPI AddRef() override { return 1; }
        ULONG WINAPI Release() override
        {
            h46v_rel[idx]++;
            if (h46v_ord_n < 4) h46v_ord[h46v_ord_n++] = idx;
            if (jump_val) {
                int jv = jump_val;
                jump_val = 0;
                _longjmp(h46v_jb, jv);
            }
            return 0;
        }
    };
    auto run_case = [](bool free_vec) -> bool {
        memset(h46v_rel, 0, sizeof(h46v_rel));
        memset(h46v_ord, 0, sizeof(h46v_ord));
        h46v_ord_n = 0; h46v_jumps = 0;
        H46VecMock m0(0, 0), m1(1, 3), m2(2, 2);
        ComNode *c0 = new (std::nothrow) ComNode(&m0);
        ComNode *c1 = new (std::nothrow) ComNode(&m1);
        ComNode *c2 = new (std::nothrow) ComNode(&m2);
        std::vector<Item> local_v;
        std::vector<Item> *v = free_vec ? new (std::nothrow) std::vector<Item>() : &local_v;
        if (!c0 || !c1 || !c2 || !v) {
            delete c0; delete c1; delete c2;
            if (free_vec) delete v;
            return false;
        }
        v->resize(3);
        (*v)[0].tex = c0; (*v)[1].tex = c1; (*v)[2].tex = c2;
        auto run_inner = +[](std::vector<Item> *vp, bool fv) __attribute__((noinline)) {
            tt::UnwindUndo u(vp, fv ? drop_item_vec_free : drop_item_vec);
            _longjmp(h46v_jb, 1);
        };
        unsigned saved_locks = tt_unwind_locks.n;
#if !TT_64
        uintptr_t saved_fs0 = tt_undo_chain();
#endif
        int rc = _setjmp(h46v_jb);
        if (rc == 0) {
            run_inner(v, free_vec);
        } else {
            h46v_jumps++;
            tt_unwind_locks.n = saved_locks;
#if !TT_64
            tt_undo_chain_set(saved_fs0);
#endif
            if (h46v_jumps <= 4) tt_undo_left();
        }
        bool ok = (h46v_jumps == 3 && h46v_ord_n == 3 &&
                   h46v_rel[0] == 1 && h46v_rel[1] == 1 && h46v_rel[2] == 1 &&
                   h46v_ord[0] == 2 && h46v_ord[1] == 1 && h46v_ord[2] == 0);
        if (!free_vec && !local_v.empty()) ok = false;
        return ok;
    };
    return (run_case(true) && run_case(false)) ? 1 : 0;
}

static __attribute__((noinline)) int64_t dcomp_test_h25_compose_longjmp()
{
    /* H25 RD #5: compose_with else-branch must heap-box drop across non-SEH longjmp. */
    static jmp_buf h25_jb;
    static int h25_rel_a, h25_rel_b, h25_off_stack;
    static uintptr_t h25_sp_ref;
    h25_rel_a = 0; h25_rel_b = 0; h25_off_stack = 0;
    h25_sp_ref = (uintptr_t)__builtin_frame_address(0);
    struct MockTex final : tt::IUnknown {
        int which;
        explicit MockTex(int w) : which(w) {}
        HRESULT WINAPI QueryInterface(const GUID &, void **o) override { if (o) *o = NULL; return E_NOINTERFACE; }
        ULONG WINAPI AddRef() override { return 1; }
        ULONG WINAPI Release() override
        {
            if (which == 0) {
                h25_rel_a++;
                for (auto *e = tt_undos.top; e-- != tt_undos.e;) {
                    if (e->undo == drop_item_vec_free && e->obj) {
                        uintptr_t p = (uintptr_t)e->obj;
                        uintptr_t diff = p > h25_sp_ref ? p - h25_sp_ref : h25_sp_ref - p;
                        if (diff > 65536u) h25_off_stack = 1;
                        break;
                    }
                }
                _longjmp(h25_jb, 1);
            }
            h25_rel_b++;
            return 0;
        }
    };
    Core core;
    MockTex mtA(0), mtB(1), mDev1(2), mDev2(3);
    ComNode *d1 = new (std::nothrow) ComNode(&mDev1);
    ComNode *d2 = new (std::nothrow) ComNode(&mDev2);
    ComNode *txA = new (std::nothrow) ComNode(&mtA);
    ComNode *txB = new (std::nothrow) ComNode(&mtB);
    Target *t = new (std::nothrow) Target(&core);
    if (!d1 || !d2 || !txA || !txB || !t) {
        delete d1; delete d2; delete txA; delete txB; delete t;
        return -1;
    }
    txA->refs = 0; txB->refs = 0;   /* collect() pins 0 -> 1 so drop triggers Release() */
    Surface sA(&core), sB(&core);
    sA.d3d = d1; sA.tex = txA; sA.w = 64; sA.h = 64;
    sB.d3d = d1; sB.tex = txB; sB.w = 64; sB.h = 64;
    Node nA = {}, nB = {};
    nA.content = static_cast<IDCompVirtualSurface *>(&sA); nA.alpha = 1.0f; nA.cut = { 0, 0, 64, 64 };
    nB.content = static_cast<IDCompVirtualSurface *>(&sB); nB.alpha = 1.0f; nB.cut = { 0, 0, 64, 64 };
    t->scene.nodes.push_back(nA);
    t->scene.nodes.push_back(nB);
    Ctx empty_ctx(NULL);
    ComNode *other = NULL;
    auto run_inner = +[](Target *tgt, ComNode *dev2, const Ctx &c, ComNode **oth) __attribute__((noinline)) {
        tt::UnwindUndo pres_u((void *)nullptr, target_drop_presenting, true);
        pthread_mutex_lock(&lock);
        compose_with(tgt, dev2, c, oth, false, pres_u);
        pthread_mutex_unlock(&lock);
    };
    volatile unsigned saved_locks = tt_unwind_locks.n;
#if !TT_64
    volatile uintptr_t saved_fs0 = tt_undo_chain();
#endif
    volatile int jumped = 0;
    if (!_setjmp(h25_jb)) {
        run_inner(t, d2, empty_ctx, &other);
    } else {
        jumped = 1;
        tt_unwind_locks.n = saved_locks;
#if !TT_64
        tt_undo_chain_set(saved_fs0);
#endif
    }
    auto clobber = []() __attribute__((noinline)) {
        volatile unsigned char z[4096];
        for (size_t i = 0; i < sizeof z; i++) z[i] = 0xCCu;
    };
    clobber();
    tt_undo_left();
    if (other) other->release();
    t->scene.nodes.clear();
    delete t;
    delete d1;
    delete d2;
    return (jumped == 1 && h25_rel_a == 1 && h25_rel_b == 1 && h25_off_stack == 1) ? 1 : 0;
}

/* test hook (TITANIA_TEST_HOOKS=1): 0: frames composed | items drawn << 32; 1, 2: see below; 3: keep a copy of each
 * composed frame from now on, 4: no more, 6: no more but keep the last; 5: the animator's thread is there, 7: how often
 * it looked what to do; 8: fairness waits that ran out (2 ms); 9: targets whose swapchain has alpha; 10: the next swapchain cannot be made; 0x40000000 | y << 14 | x: a pixel of it; -3 without test hooks */
static WINAPI int64_t tt_TitaniaDcompTest(int what)
{
    const char *v = getenv("TITANIA_TEST_HOOKS");
    if (!v || v[0] != '1') return -3;
    if (what & 0x40000000) return shot_pixel((UINT)what & 0x3FFF, (UINT)what >> 14 & 0x3FFF);
    if (what == 15) return dcomp_test_h46_animator_due_seh();
    if (what == 16) return dcomp_test_h46_drop_item_vec();
    if (what == 12) return dcomp_test_h25_compose_longjmp();
    if (what == 13) {
        /* H31/H57: inspect FactoryMedia::CreateSwapChainForCompositionSurfaceHandle obj_pin entry & raw_obj refs. */
        static tt_object *h31_surf_obj = nullptr;
        for (auto *e = tt_undos.top; e-- != tt_undos.e;) {
            if (e->undo == tt_retire_obj_at_end && e->obj) {
                auto *n = static_cast<tt_retire_obj_node *>(e->obj);
                if (n->obj && n->obj->type == TT_OBJ_CUSTOM && n->obj->u.custom.kind == DCOMP_SURFACE_HANDLE_KIND) {
                    h31_surf_obj = n->obj;
                    int r = __atomic_load_n(&h31_surf_obj->refs, __ATOMIC_ACQUIRE);
                    return ((int64_t)r << 2) | (e->at_end ? 2 : 0) | 1;
                }
            }
        }
        tt_retire_obj_drain();
        tt_object *o = h31_surf_obj;
        h31_surf_obj = nullptr;
        return o ? ((int64_t)__atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) << 2) : 0;
    }
    if (what == 14) {
        return (int64_t)(uintptr_t)(void *)static_cast<IDXGIFactoryMedia_ *>(new (std::nothrow) FactoryMedia(NULL));
    }
    ComNode *old_shot = NULL, *old_shot_dev = NULL;
    int64_t ret = 0;
    {
        SysvLock l;
        if (what == 7) return (int64_t)animator_turns;
        if (what == 1) return (int64_t)(waited | __atomic_load_n(&overlaps, __ATOMIC_RELAXED) << 32);   /* waits for another present, overlapping presents */
        if (what == 5) return animator_runs;
        if (what == 8) return (int64_t)unheard_waits;
        if (what == 9) return std::count_if(targets.begin(), targets.end(), [](Target *t) { return t->chain && t->alpha; });
        if (what == 3 || what == 4 || what == 6) { __atomic_store_n(&capturing, what == 3, __ATOMIC_RELAXED); if (what == 4) { old_shot = shot; shot = NULL; old_shot_dev = shot_dev; shot_dev = NULL; } }
        else if (what == 10) __atomic_store_n(&fail_chain, true, __ATOMIC_RELAXED);
        else if (what == 11) return (int64_t)(uintptr_t)(void *)&hk_create_for_composition;
        else if (what >= 100) { __atomic_store_n(&d12_fail_at, what - 100, __ATOMIC_RELAXED); }
        else if (what == 2) return (int64_t)__atomic_load_n(&d12_made, __ATOMIC_RELAXED);
        else ret = (int64_t)(composed | __atomic_load_n(&drawn, __ATOMIC_RELAXED) << 32);
    }
    com_unpin(old_shot); com_unpin(old_shot_dev);
    return ret;
}

static WINAPI HRESULT tt_DCompositionCreateDevice(tt::IUnknown *dxgi_device, const GUID *iid, void **out) { return create(dxgi_device, iid, out); }
static WINAPI HRESULT tt_DCompositionCreateDevice2(tt::IUnknown *rendering, const GUID *iid, void **out) { return create(rendering, iid, out, true); }
static WINAPI HRESULT tt_DCompositionCreateDevice3(tt::IUnknown *rendering, const GUID *iid, void **out) { return create(rendering, iid, out, true); }
struct DcompSecAttr { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; };
static WINAPI HRESULT tt_DCompositionCreateSurfaceHandle(DWORD desiredAccess, void *securityAttributes, HANDLE *surfaceHandle)
{
    dcomp_drain_retired_chains();
    if (!surfaceHandle || !tt_mem_writable(surfaceHandle, sizeof(HANDLE)) || !tt_poke(surfaceHandle, (HANDLE)NULL)) return E_INVALIDARG;
    /* ACCESS_SYSTEM_SECURITY (0x01000000) requires SeSecurityPrivilege -> HRESULT_FROM_NT(STATUS_PRIVILEGE_NOT_HELD). */
    if (desiredAccess & 0x01000000u) return (HRESULT)0xD0000061u;
    if (!desiredAccess || (desiredAccess & ~COMPOSITIONOBJECT_ALL_ACCESS_) != 0) return E_INVALIDARG;
    tt_sa_copy sa_own = {};
    const void *sa_p = nullptr;
    if (securityAttributes) {
        DcompSecAttr sa {};
        if (!tt_peek_copy(&sa, securityAttributes, sizeof(sa))) return E_INVALIDARG;
        if (sa.nLength < sizeof(DcompSecAttr)) return E_INVALIDARG;
        sa_p = &sa;
        if (sa_own.check(sa_p) != 0) return E_INVALIDARG;
    }
    const char *env = getenv("TITANIA_DCOMP");
    if (!env || strcmp(env, "0")) factory_hook();
    DcompSurfaceHandleState *st = new (std::nothrow) DcompSurfaceHandleState {
        desiredAccess, __atomic_fetch_add(&next_surface_handle_id, 1, __ATOMIC_RELAXED), nullptr
    };
    if (!st) return E_OUTOFMEMORY;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete st; return E_OUTOFMEMORY; }
    o->u.custom.kind = DCOMP_SURFACE_HANDLE_KIND;
    o->u.custom.data = st;
    o->u.custom.destroy = [](void *p) {
        auto *s = (DcompSurfaceHandleState *)p;
        if (!s) return;
        {
            SysvLock l;
            if (s->sc) {
                if (s->sc->bound_handle == s) s->sc->bound_handle = NULL;
                s->sc = NULL;
            }
        }
        delete s;
    };
    if (sa_p) tt_object_created(o, sa_p);   /* (its snapshotted descriptor) */
    tt::Ref hold(tt_object_try_ref(o) ? o : nullptr);
    HANDLE h = tt_handle_alloc_sa(o, sa_p);
    if (!h) { tt_object_release(o); return E_OUTOFMEMORY; }
    if (!tt_poke_copy(surfaceHandle, &h, sizeof(h))) {
        tt_handle_close_if(h, hold.get());
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_DCompositionAttachMouseDragToHwnd(void *visual, HWND hwnd, BOOL enable)
{
    (void)enable;
    if (!visual || !tt_mem_readable(visual, sizeof(void *))) return E_INVALIDARG;
    tt_window *w = tt_window_get(hwnd);
    if (!w || w->destroyed) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_DCompositionAttachMouseWheelToHwnd(void *visual, HWND hwnd, BOOL enable)
{
    (void)enable;
    if (!visual || !tt_mem_readable(visual, sizeof(void *))) return E_INVALIDARG;
    tt_window *w = tt_window_get(hwnd);
    if (!w || w->destroyed) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_dcomp_DwmEnableMMCSS(BOOL fEnable)
{
    typedef LONG (WINAPI *fn_t)(BOOL);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "dwmapi", "DwmEnableMMCSS");
    return fn ? (HRESULT)fn(fEnable) : S_OK;
}

static WINAPI HRESULT tt_dcomp_DwmFlush(void)
{
    typedef LONG (WINAPI *fn_t)(void);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "dwmapi", "DwmFlush");
    return fn ? (HRESULT)fn() : S_OK;
}

static WINAPI HRESULT tt_dcomp_DwmpEnableDDASupport(void) { return S_OK; }
static WINAPI HRESULT tt_dcomp_DllCanUnloadNow(void) { return S_FALSE; }

static WINAPI HRESULT tt_dcomp_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    (void)rclsid; (void)riid;
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv)) || !tt_poke(ppv, (void *)nullptr)) return E_POINTER;
    return (HRESULT)0x80040111u /* CLASS_E_CLASSNOTAVAILABLE */;
}

static WINAPI HRESULT tt_dcomp_DllGetActivationFactory(void *activatableClassId, void **factory)
{
    (void)activatableClassId;
    if (!factory || !tt_mem_writable(factory, sizeof(*factory)) || !tt_poke(factory, (void *)nullptr)) return E_POINTER;
    return (HRESULT)0x80040111u /* CLASS_E_CLASSNOTAVAILABLE */;
}

namespace {

constexpr uint32_t DCOMP_EFF_MAGIC = 0x44434544u; /* 'DCED' */
constexpr GUID IID_ID3D10Blob_dc = { 0x8ba5fb08, 0x5195, 0x40e2, { 0xac, 0x58, 0x0d, 0x98, 0x9c, 0x3a, 0x01, 0x02 } };
constexpr GUID IID_IDCompEffectDesc_dc = { 0x64636564, 0x7469, 0x4100, { 0x80, 0x01, 0x65, 0x66, 0x66, 0x65, 0x63, 0x74 } };

pthread_mutex_t g_dcomp_eff_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<void *> g_dcomp_eff_objs;

struct GuestBlobBuf {
    uint8_t *p = nullptr;
    size_t n = 0;
    GuestBlobBuf() = default;
    GuestBlobBuf(const GuestBlobBuf &) = delete;
    GuestBlobBuf &operator=(const GuestBlobBuf &) = delete;
    GuestBlobBuf(GuestBlobBuf &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
    GuestBlobBuf &operator=(GuestBlobBuf &&o) noexcept
    {
        if (this != &o) { if (p) tt_heap_free(p); p = o.p; n = o.n; o.p = nullptr; o.n = 0; }
        return *this;
    }
    ~GuestBlobBuf() { if (p) tt_heap_free(p); }
    bool alloc(size_t sz)
    {
        if (!sz) { if (p) tt_heap_free(p); p = nullptr; n = 0; return true; }
        auto *q = (uint8_t *)tt_heap_alloc(sz, false);
        if (!q) return false;
        if (p) tt_heap_free(p);
        p = q; n = sz;
        return true;
    }
    bool assign(const void *src, size_t sz)
    {
        if (!alloc(sz)) return false;
        if (sz) memcpy(p, src, sz);
        return true;
    }
    uint8_t *data() const { return p; }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
};

struct DCompEffectObj final : IDCompEffectBlob {
    LONG refs_ = 1;
    const GuestBlobBuf hlsl_;
    const GuestBlobBuf dxbc_;
    const uint32_t flags_ = 0; /* bit 0: compiled */

    DCompEffectObj(GuestBlobBuf &&h, GuestBlobBuf &&d, uint32_t fl)
        : hlsl_(std::move(h)), dxbc_(std::move(d)), flags_(fl) {}
    bool register_live()
    {
        tt::SysvScopedLock l(g_dcomp_eff_mu);
        if (!tt::try_hash_insert_probe(g_dcomp_eff_objs)) return false;
        g_dcomp_eff_objs.insert(static_cast<IDCompEffectBlob *>(this));
        return true;
    }
    ~DCompEffectObj()
    {
        tt::SysvScopedLock l(g_dcomp_eff_mu);
        g_dcomp_eff_objs.erase(static_cast<IDCompEffectBlob *>(this));
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        GUID gid;
        if (!dcomp_read_ref(iid, &gid)) return E_INVALIDARG;
        if (tt_guid_eq(gid, IID_IUnknown) || tt_guid_eq(gid, IID_ID3D10Blob_dc) || tt_guid_eq(gid, IID_IDCompEffectDesc_dc)) {
            AddRef();
            if (!tt_poke(out, static_cast<void *>(static_cast<IDCompEffectBlob *>(this)))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    bool try_grab()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    void drop()
    {
        if (__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL) == 0) delete this;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_RELAXED); }
    static WINAPI __attribute__((noinline, cold)) void destroy_zero(DCompEffectObj *self) { delete self; }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(r == 0, 0)) destroy_zero(this);
        return (ULONG)r;
    }
    void *WINAPI GetBufferPointer() override
    {
        if (!dxbc_.empty()) return dxbc_.data();
        return hlsl_.empty() ? nullptr : hlsl_.data();
    }
    SIZE_T WINAPI GetBufferSize() override
    {
        return !dxbc_.empty() ? dxbc_.size() : hlsl_.size();
    }
};

struct DCompSerBlob final : IDCompEffectBlob {
    LONG refs_ = 1;
    GuestBlobBuf data_;

    explicit DCompSerBlob(GuestBlobBuf &&d) : data_(std::move(d)) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        GUID gid;
        if (!dcomp_read_ref(iid, &gid)) return E_INVALIDARG;
        if (tt_guid_eq(gid, IID_IUnknown) || tt_guid_eq(gid, IID_ID3D10Blob_dc)) {
            AddRef();
            if (!tt_poke(out, static_cast<void *>(static_cast<IDCompEffectBlob *>(this)))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_RELAXED); }
    static WINAPI __attribute__((noinline, cold)) void destroy_zero(DCompSerBlob *self) { delete self; }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(r == 0, 0)) destroy_zero(this);
        return (ULONG)r;
    }
    void *WINAPI GetBufferPointer() override { return data_.empty() ? nullptr : data_.data(); }
    SIZE_T WINAPI GetBufferSize() override { return data_.size(); }
};

DCompEffectObj *dcomp_pin_effect(void *p)
{
    if (!p) return nullptr;
    tt::SysvScopedLock l(g_dcomp_eff_mu);
    if (!g_dcomp_eff_objs.count(p)) return nullptr;
    auto *obj = static_cast<DCompEffectObj *>(static_cast<IDCompEffectBlob *>(p));
    return obj->try_grab() ? obj : nullptr;
}

} // namespace

static WINAPI HRESULT tt_CreateEffectDescription(void *a1, void **ppOut)
{
    if (!ppOut || !tt_mem_writable(ppOut, sizeof(*ppOut)) || !tt_poke(ppOut, (void *)nullptr)) return E_POINTER;
    static const char kDefaultHlsl[] = "float4 main(float4 pos : SV_POSITION) : SV_TARGET { return float4(1,1,1,1); }";
    GuestBlobBuf src;
    if (!a1) {
        if (!src.assign(kDefaultHlsl, sizeof(kDefaultHlsl) - 1)) return E_OUTOFMEMORY;
    } else {
        size_t len = 0;
        if (!tt_peek_len((const char *)a1, &len) || len == 0) return E_INVALIDARG;
        if (!src.alloc(len)) return E_OUTOFMEMORY;
        if (!tt_peek_copy(src.data(), a1, len)) return E_INVALIDARG;
    }
    auto *obj = new (std::nothrow) DCompEffectObj(std::move(src), {}, 0u);
    if (!obj || !obj->register_live()) { if (obj) obj->Release(); return E_OUTOFMEMORY; }
    if (!tt_poke(ppOut, static_cast<void *>(static_cast<IDCompEffectBlob *>(obj)))) { obj->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_CompileEffectDescription(void *a1, void **ppOut)
{
    if (!ppOut || !tt_mem_writable(ppOut, sizeof(*ppOut)) || !tt_poke(ppOut, (void *)nullptr)) return E_POINTER;
    DCompEffectObj *src_obj = dcomp_pin_effect(a1);
    if (!src_obj) return E_INVALIDARG;
    tt::CallRefs refs;
    auto *hlsl = new (std::nothrow) GuestBlobBuf();
    bool oom = !hlsl || !hlsl->assign(src_obj->hlsl_.data(), src_obj->hlsl_.size());
    src_obj->drop();
    if (oom) { delete hlsl; return E_OUTOFMEMORY; }
    refs.hold(hlsl, [](void *p) { delete static_cast<GuestBlobBuf *>(p); });
    if (hlsl->empty()) return E_INVALIDARG;

    typedef HRESULT (WINAPI *d3dc_t)(const void *, SIZE_T, const char *, const void *, void *,
                                     const char *, const char *, UINT, UINT, void **, void **);
    auto pCompile = DCOMP_API("d3dcompiler_47", "D3DCompile", d3dc_t);
    if (!pCompile) return E_FAIL;
    void *code_blob = nullptr, *err_blob = nullptr;
    HRESULT hr = pCompile(hlsl->data(), hlsl->size(), "dcomp_effect.hlsl", nullptr, nullptr,
                          "main", "ps_4_0", 0, 0, &code_blob, &err_blob);
    if (code_blob) {
        refs.hold(code_blob, [](void *p) {
            if (tt_probe_com_slots(p, { 2 }, false)) {
                tt::AppCall app;
                static_cast<tt::IUnknown *>(p)->Release();
            }
        });
    }
    if (err_blob) {
        if (tt_probe_com_slots(err_blob, { 2 }, false)) {
            tt::AppCall app;
            static_cast<tt::IUnknown *>(err_blob)->Release();
        }
    }
    if (hr < 0 || !code_blob) return hr < 0 ? hr : E_FAIL;

    if (!tt_probe_com_slots(code_blob, { 3, 4 }, false)) return E_FAIL;
    void *bp = nullptr;
    SIZE_T bsz = 0;
    {
        tt::AppCall app;
        auto *b = static_cast<IDCompEffectBlob *>(code_blob);
        bp = b->GetBufferPointer();
        bsz = b->GetBufferSize();
    }
    if (!bp || !bsz || !tt_mem_readable(bp, bsz)) return E_FAIL;
    auto *dxbc = new (std::nothrow) GuestBlobBuf();
    if (!dxbc || !dxbc->assign(bp, bsz)) { delete dxbc; return E_OUTOFMEMORY; }
    refs.hold(dxbc, [](void *p) { delete static_cast<GuestBlobBuf *>(p); });
    refs.undo(code_blob);

    auto *out_obj = new (std::nothrow) DCompEffectObj(std::move(*hlsl), std::move(*dxbc), 1u);
    if (!out_obj || !out_obj->register_live()) { if (out_obj) out_obj->Release(); return E_OUTOFMEMORY; }
    if (!tt_poke(ppOut, static_cast<void *>(static_cast<IDCompEffectBlob *>(out_obj)))) { out_obj->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_SerializeEffectDescription(void *a1, void **ppOut)
{
    if (!ppOut || !tt_mem_writable(ppOut, sizeof(*ppOut)) || !tt_poke(ppOut, (void *)nullptr)) return E_POINTER;
    DCompEffectObj *obj = dcomp_pin_effect(a1);
    if (!obj) return E_INVALIDARG;
    size_t hlen = obj->hlsl_.size(), dlen = obj->dxbc_.size();
    uint32_t flags = obj->flags_;
    size_t total = 0;
    if (hlen > UINT32_MAX || dlen > UINT32_MAX ||
        !tt::checked_add((size_t)24u, hlen, &total) || !tt::checked_add(total, dlen, &total)) {
        obj->drop();
        return E_OUTOFMEMORY;
    }
    GuestBlobBuf wire;
    if (!wire.alloc(total)) { obj->drop(); return E_OUTOFMEMORY; }
    tt_wr32_le(wire.data() + 0, DCOMP_EFF_MAGIC);
    tt_wr32_le(wire.data() + 4, 1u);
    tt_wr32_le(wire.data() + 8, flags);
    tt_wr32_le(wire.data() + 12, (uint32_t)hlen);
    tt_wr32_le(wire.data() + 16, (uint32_t)dlen);
    tt_wr32_le(wire.data() + 20, 0u);
    if (hlen) memcpy(wire.data() + 24u, obj->hlsl_.data(), hlen);
    if (dlen) memcpy(wire.data() + 24u + hlen, obj->dxbc_.data(), dlen);
    obj->drop();
    uint32_t crc = tt_crc32(wire.data(), wire.size());
    tt_wr32_le(wire.data() + 20, crc);

    auto *blob = new (std::nothrow) DCompSerBlob(std::move(wire));
    if (!blob) return E_OUTOFMEMORY;
    if (!tt_poke(ppOut, static_cast<void *>(static_cast<IDCompEffectBlob *>(blob)))) { blob->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_DeserializeEffectDescription(void *a1, void **ppOut)
{
    if (!ppOut || !tt_mem_writable(ppOut, sizeof(*ppOut)) || !tt_poke(ppOut, (void *)nullptr)) return E_POINTER;
    if (!a1 || !tt_probe_com_slots(a1, { 3, 4 }, false)) return E_INVALIDARG;
    void *bp = nullptr;
    SIZE_T bsz = 0;
    {
        tt::AppCall app;
        auto *b = static_cast<IDCompEffectBlob *>(a1);
        bp = b->GetBufferPointer();
        bsz = b->GetBufferSize();
    }
    if (!bp || bsz < 24u || !tt_mem_readable(bp, bsz)) return E_INVALIDARG;
    std::vector<uint8_t> wire;
    if (!tt::try_vec_grow(wire, bsz)) return E_OUTOFMEMORY;
    wire.resize(bsz);
    if (!tt_peek_copy(wire.data(), bp, bsz)) return E_INVALIDARG;

    uint32_t magic = tt_rd32_le(wire.data() + 0);
    uint32_t ver   = tt_rd32_le(wire.data() + 4);
    uint32_t flags = tt_rd32_le(wire.data() + 8);
    uint32_t hlen  = tt_rd32_le(wire.data() + 12);
    uint32_t dlen  = tt_rd32_le(wire.data() + 16);
    uint32_t want_crc = tt_rd32_le(wire.data() + 20);
    size_t expect_sz = 0;
    if (magic != DCOMP_EFF_MAGIC || ver != 1u ||
        !tt::checked_add((size_t)24u, (size_t)hlen, &expect_sz) ||
        !tt::checked_add(expect_sz, (size_t)dlen, &expect_sz) ||
        expect_sz != wire.size())
        return E_INVALIDARG;
    tt_wr32_le(wire.data() + 20, 0u);
    if (tt_crc32(wire.data(), wire.size()) != want_crc) return E_INVALIDARG;

    GuestBlobBuf hlsl, dxbc;
    if ((hlen && !hlsl.assign(wire.data() + 24u, hlen)) ||
        (dlen && !dxbc.assign(wire.data() + 24u + hlen, dlen)))
        return E_OUTOFMEMORY;
    auto *obj = new (std::nothrow) DCompEffectObj(std::move(hlsl), std::move(dxbc), flags);
    if (!obj || !obj->register_live()) { if (obj) obj->Release(); return E_OUTOFMEMORY; }
    if (!tt_poke(ppOut, static_cast<void *>(static_cast<IDCompEffectBlob *>(obj)))) { obj->Release(); return E_POINTER; }
    return S_OK;
}

TT_EXPORTS("dcomp", dcomp,
    TT_X(CompileEffectDescription),
    TT_X(CreateEffectDescription),
    TT_X(DCompositionAttachMouseDragToHwnd),
    TT_X(DCompositionAttachMouseWheelToHwnd),
    TT_X(DCompositionCreateDevice),
    TT_X(DCompositionCreateDevice2),
    TT_X(DCompositionCreateDevice3),
    TT_X(DCompositionCreateSurfaceHandle),
    TT_X(DeserializeEffectDescription),
    { "DllCanUnloadNow", (void *)tt_dcomp_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_dcomp_DllGetActivationFactory },
    { "DllGetClassObject", (void *)tt_dcomp_DllGetClassObject },
    { "DwmEnableMMCSS", (void *)tt_dcomp_DwmEnableMMCSS },
    { "DwmFlush", (void *)tt_dcomp_DwmFlush },
    { "DwmpEnableDDASupport", (void *)tt_dcomp_DwmpEnableDDASupport },
    TT_X(SerializeEffectDescription),
    TT_X(TitaniaDcompTest))
