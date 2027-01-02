/*
 * ddraw.dll: DirectDraw 1-7 for 2D games (surfaces, flip chains, blits, colour keys, palettes, clippers,
 * GetDC, emulated display modes). Direct3D (IDirect3D1-7) is not here: QueryInterface answers E_NOINTERFACE.
 *
 * Presentation goes through GDI. Every surface whose format GDI understands (8-bit paletted, 555, 565,
 * 24- and 32-bit RGB) lives in a top-down DIB section with a memory DC, so GetDC is that DC and showing the
 * primary is one BitBlt into the window's DC (GDI converts the format, the 8-bit colour table is the
 * palette); the window's frame goes to the compositor as GDI frames do (wl_shm, docs/arch/window.md). A
 * display mode is emulated (ChangeDisplaySettings): the window covers the emulated screen, and the
 * compositor scales the fullscreen surface to the output. Why not DXVK's d3d9 (a texture and a quad per
 * present): the GDI path needs no Vulkan, keeps GDI drawing into the window (dialogs, GetDC on the window)
 * working, and leaves the window's Vulkan subsurface to d7vk, which renders Direct3D 3-7 through DXVK on
 * top of this DirectDraw (it loads the "real" ddraw as ddraw_.dll, then system32\ddraw.dll: both names
 * resolve to this builtin; a native ddraw.dll such as d7vk wins over it, src/loader.cpp).
 *
 * Presents: Flip shows the new front buffer, waiting for the next vblank of src/vblank.cpp's grid when the
 * previous flip was within the same refresh (DDFLIP_NOVSYNC: never; DDFLIP_INTERVALn: n refreshes).
 * Writes to the primary itself (Blt, BltFast, Unlock, ReleaseDC, palette changes) are shown at once, at most
 * every 4 ms: those coming faster collect their damage and a helper thread shows them 4 ms after the
 * previous present (games that draw a frame as hundreds of small blits onto the primary).
 *
 * Objects: one core object per DirectDraw object, surface, palette and clipper. The versioned interfaces
 * of a core object are members (tear-offs) sharing its reference count; IDirectDraw2/4/7 and
 * IDirectDrawSurface1-7 only append methods, so one class serves all of them with the version in a field
 * (IDirectDraw's SetDisplayMode has fewer arguments: its own class). A complex surface's attached
 * surfaces (back buffers) count their references on the root, which frees the whole chain. A global
 * recursive lock serialises DirectDraw (AcquireDDThreadLock takes it too).
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/unwind_lock.h"
#include "util/rwlock.h"
#include "util/unwind_undo.h"
#include "util/dib.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/mem_block.h"
#include "util/try_alloc.h"
#define TT_NOSP __attribute__((no_stack_protector))
#include "util/com_slots.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/take_msg.h"
#include "module_lookup.h"
#include "com.h"
#include "user.h"
extern WINAPI void tt_vblank_scanline(int mon, uint32_t vactive_override, uint32_t *line, bool *in_vb);   /* vblank.cpp */
#include "display.h"
extern void tt_user_monitor_native_size(int mon, int *w, int *h);
#include <pthread.h>
#include <time.h>
#include <algorithm>
#include <cmath>
#include <memory>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <string>

bool tt_pe_version_string(const char *unix_path, const char16_t *key, std::string &out);   /* version.cpp */

namespace tt_ddraw_com {

struct DDCOLORKEY { DWORD lo, hi; };
struct DDPIXELFORMAT { DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask; };
struct DDSCAPS2 { DWORD dwCaps, dwCaps2, dwCaps3, dwCaps4; };
/* DDSURFACEDESC2; DDSURFACEDESC is the same up to ddsCaps.dwCaps (its DDSCAPS has one DWORD) */
struct DDSD2 {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;                      /* or dwLinearSize */
    DWORD dwBackBufferCount;          /* or dwDepth */
    DWORD dwMipMapCount;              /* or dwZBufferBitDepth, dwRefreshRate */
    DWORD dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DDCOLORKEY ckDestOverlay, ckDestBlt, ckSrcOverlay, ckSrcBlt;
    DDPIXELFORMAT pf;
    DDSCAPS2 caps;
    DWORD dwTextureStage;
};
constexpr DWORD SD1_SIZE = TT_64 ? 120 : 108, SD2_SIZE = TT_64 ? 136 : 124;
static_assert(sizeof(DDSD2) == SD2_SIZE && offsetof(DDSD2, caps) == (TT_64 ? 112 : 104));
struct DDBLTFX {
    DWORD dwSize, dwDDFX, dwROP, dwDDROP, dwRotationAngle, dwZBufferOpCode, dwZBufferLow, dwZBufferHigh, dwZBufferBaseDest, dwZDestConstBitDepth;
    union { DWORD dwZDestConst; void *p1; };
    DWORD dwZSrcConstBitDepth;
    union { DWORD dwZSrcConst; void *p2; };
    DWORD dwAlphaEdgeBlendBitDepth, dwAlphaEdgeBlend, dwReserved, dwAlphaDestConstBitDepth;
    union { DWORD dwAlphaDestConst; void *p3; };
    DWORD dwAlphaSrcConstBitDepth;
    union { DWORD dwAlphaSrcConst; void *p4; };
    union { DWORD dwFillColor; DWORD dwFillDepth; void *p5; };
    DDCOLORKEY ckDest, ckSrc;
};
static_assert(sizeof(DDBLTFX) == (TT_64 ? 128 : 100) && offsetof(DDBLTFX, dwFillColor) == (TT_64 ? 104 : 80));
struct DDCAPS {   /* DDCAPS_DX7; DX3 is 316 bytes, DX5 364 */
    DWORD dwSize, dwCaps, dwCaps2, dwCKeyCaps, dwFXCaps, dwFXAlphaCaps, dwPalCaps, dwSVCaps, dwAlpha[6], dwZBufferBitDepths,
        dwVidMemTotal, dwVidMemFree, dwMaxVisibleOverlays, dwCurrVisibleOverlays, dwNumFourCCCodes, dwAlign[5], dwRops[8],
        ddsOldCaps, dwStretch[6], dwReserved[3], dwSVBCaps, dwSVBCKeyCaps, dwSVBFXCaps, dwSVBRops[8], dwVSBCaps, dwVSBCKeyCaps,
        dwVSBFXCaps, dwVSBRops[8], dwSSBCaps, dwSSBCKeyCaps, dwSSBFXCaps, dwSSBRops[8], dwMaxVideoPorts, dwCurrVideoPorts,
        dwSVBCaps2, dwNLVBCaps, dwNLVBCaps2, dwNLVBCKeyCaps, dwNLVBFXCaps, dwNLVBRops[8];
    DDSCAPS2 ddsCaps;
};
static_assert(sizeof(DDCAPS) == 380 && offsetof(DDCAPS, ddsOldCaps) == 132);
struct alignas(8) DDDEVICEIDENTIFIER2 {
    char szDriver[512], szDescription[512];
    DWORD liDriverVersion[2];
    DWORD dwVendorId, dwDeviceId, dwSubSysId, dwRevision;
    GUID guidDeviceIdentifier;
    DWORD dwWHQLLevel;
};
static_assert(sizeof(DDDEVICEIDENTIFIER2) == 1072);
struct PALETTEENTRY { BYTE r, g, b, flags; };
struct RGNDATAHEADER { DWORD dwSize, iType, nCount, nRgnSize; RECT rcBound; };

typedef HRESULT (WINAPI *ENUMMODES1)(void *desc, void *ctx);
typedef HRESULT (WINAPI *ENUMSURF)(void *surf, void *desc, void *ctx);
using A = uintptr_t;

struct ISurf : tt::IUnknown {
    virtual HRESULT WINAPI AddAttachedSurface(void *s) = 0;
    virtual HRESULT WINAPI AddOverlayDirtyRect(RECT *r) = 0;
    virtual HRESULT WINAPI Blt(RECT *dr, void *src, RECT *sr, DWORD flags, DDBLTFX *fx) = 0;
    virtual HRESULT WINAPI BltBatch(void *b, DWORD n, DWORD flags) = 0;
    virtual HRESULT WINAPI BltFast(DWORD x, DWORD y, void *src, RECT *sr, DWORD flags) = 0;
    virtual HRESULT WINAPI DeleteAttachedSurface(DWORD flags, void *s) = 0;
    virtual HRESULT WINAPI EnumAttachedSurfaces(void *ctx, ENUMSURF cb) = 0;
    virtual HRESULT WINAPI EnumOverlayZOrders(DWORD flags, void *ctx, ENUMSURF cb) = 0;
    virtual HRESULT WINAPI Flip(void *target, DWORD flags) = 0;
    virtual HRESULT WINAPI GetAttachedSurface(DDSCAPS2 *caps, void **out) = 0;
    virtual HRESULT WINAPI GetBltStatus(DWORD flags) = 0;
    virtual HRESULT WINAPI GetCaps(DDSCAPS2 *caps) = 0;
    virtual HRESULT WINAPI GetClipper(void **out) = 0;
    virtual HRESULT WINAPI GetColorKey(DWORD flags, DDCOLORKEY *key) = 0;
    virtual HRESULT WINAPI GetDC(HDC *out) = 0;
    virtual HRESULT WINAPI GetFlipStatus(DWORD flags) = 0;
    virtual HRESULT WINAPI GetOverlayPosition(LONG *x, LONG *y) = 0;
    virtual HRESULT WINAPI GetPalette(void **out) = 0;
    virtual HRESULT WINAPI GetPixelFormat(DDPIXELFORMAT *pf) = 0;
    virtual HRESULT WINAPI GetSurfaceDesc(DDSD2 *d) = 0;
    virtual HRESULT WINAPI Initialize(void *dd, DDSD2 *d) = 0;
    virtual HRESULT WINAPI IsLost() = 0;
    virtual HRESULT WINAPI Lock(RECT *r, DDSD2 *d, DWORD flags, HANDLE ev) = 0;
    virtual HRESULT WINAPI ReleaseDC(HDC dc) = 0;
    virtual HRESULT WINAPI Restore() = 0;
    virtual HRESULT WINAPI SetClipper(void *c) = 0;
    virtual HRESULT WINAPI SetColorKey(DWORD flags, DDCOLORKEY *key) = 0;
    virtual HRESULT WINAPI SetOverlayPosition(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI SetPalette(void *p) = 0;
    virtual HRESULT WINAPI Unlock(void *r) = 0;
    virtual HRESULT WINAPI UpdateOverlay(RECT *sr, void *dst, RECT *dr, DWORD flags, void *fx) = 0;
    virtual HRESULT WINAPI UpdateOverlayDisplay(DWORD flags) = 0;
    virtual HRESULT WINAPI UpdateOverlayZOrder(DWORD flags, void *ref) = 0;
    /* IDirectDrawSurface2 */
    virtual HRESULT WINAPI GetDDInterface(void **out) = 0;
    virtual HRESULT WINAPI PageLock(DWORD flags) = 0;
    virtual HRESULT WINAPI PageUnlock(DWORD flags) = 0;
    /* IDirectDrawSurface3 */
    virtual HRESULT WINAPI SetSurfaceDesc(DDSD2 *d, DWORD flags) = 0;
    /* IDirectDrawSurface4 */
    virtual HRESULT WINAPI SetPrivateData(const GUID &tag, void *data, DWORD size, DWORD flags) = 0;
    virtual HRESULT WINAPI GetPrivateData(const GUID &tag, void *buf, DWORD *size) = 0;
    virtual HRESULT WINAPI FreePrivateData(const GUID &tag) = 0;
    virtual HRESULT WINAPI GetUniquenessValue(DWORD *v) = 0;
    virtual HRESULT WINAPI ChangeUniquenessValue() = 0;
    /* IDirectDrawSurface7 */
    virtual HRESULT WINAPI SetPriority(DWORD p) = 0;
    virtual HRESULT WINAPI GetPriority(DWORD *p) = 0;
    virtual HRESULT WINAPI SetLOD(DWORD l) = 0;
    virtual HRESULT WINAPI GetLOD(DWORD *l) = 0;
};

struct ITex1 : tt::IUnknown {   /* IDirect3DTexture */
    virtual HRESULT WINAPI Initialize(A, A) = 0;
    virtual HRESULT WINAPI GetHandle(A, A) = 0;
    virtual HRESULT WINAPI PaletteChanged(DWORD start, DWORD count) = 0;
    virtual HRESULT WINAPI Load(void *src) = 0;
    virtual HRESULT WINAPI Unload() = 0;
};
struct ITex2 : tt::IUnknown {   /* IDirect3DTexture2 */
    virtual HRESULT WINAPI GetHandle(A, A) = 0;
    virtual HRESULT WINAPI PaletteChanged(DWORD start, DWORD count) = 0;
    virtual HRESULT WINAPI Load(void *src) = 0;
};

struct IPal : tt::IUnknown {
    virtual HRESULT WINAPI GetCaps(DWORD *caps) = 0;
    virtual HRESULT WINAPI GetEntries(DWORD flags, DWORD base, DWORD n, PALETTEENTRY *e) = 0;
    virtual HRESULT WINAPI Initialize(void *dd, DWORD flags, PALETTEENTRY *e) = 0;
    virtual HRESULT WINAPI SetEntries(DWORD flags, DWORD base, DWORD n, PALETTEENTRY *e) = 0;
};

struct IClip : tt::IUnknown {
    virtual HRESULT WINAPI GetClipList(RECT *r, void *rgn, DWORD *size) = 0;
    virtual HRESULT WINAPI GetHWnd(HWND *out) = 0;
    virtual HRESULT WINAPI Initialize(void *dd, DWORD flags) = 0;
    virtual HRESULT WINAPI IsClipListChanged(BOOL *changed) = 0;
    virtual HRESULT WINAPI SetClipList(void *rgn, DWORD flags) = 0;
    virtual HRESULT WINAPI SetHWnd(DWORD flags, HWND h) = 0;
};

/* IDirectDraw up to SetCooperativeLevel; then IDirectDraw's SetDisplayMode (3 arguments) or IDirectDraw2's (5) */
struct IDDBase : tt::IUnknown {
    virtual HRESULT WINAPI Compact() = 0;
    virtual HRESULT WINAPI CreateClipper(DWORD flags, void **out, void *outer) = 0;
    virtual HRESULT WINAPI CreatePalette(DWORD flags, PALETTEENTRY *e, void **out, void *outer) = 0;
    virtual HRESULT WINAPI CreateSurface(DDSD2 *d, void **out, void *outer) = 0;
    virtual HRESULT WINAPI DuplicateSurface(void *s, void **out) = 0;
    virtual HRESULT WINAPI EnumDisplayModes(DWORD flags, DDSD2 *d, void *ctx, ENUMMODES1 cb) = 0;
    virtual HRESULT WINAPI EnumSurfaces(DWORD flags, DDSD2 *d, void *ctx, ENUMSURF cb) = 0;
    virtual HRESULT WINAPI FlipToGDISurface() = 0;
    virtual HRESULT WINAPI GetCaps(DDCAPS *hal, DDCAPS *hel) = 0;
    virtual HRESULT WINAPI GetDisplayMode(DDSD2 *d) = 0;
    virtual HRESULT WINAPI GetFourCCCodes(DWORD *n, DWORD *codes) = 0;
    virtual HRESULT WINAPI GetGDISurface(void **out) = 0;
    virtual HRESULT WINAPI GetMonitorFrequency(DWORD *f) = 0;
    virtual HRESULT WINAPI GetScanLine(DWORD *l) = 0;
    virtual HRESULT WINAPI GetVerticalBlankStatus(BOOL *b) = 0;
    virtual HRESULT WINAPI Initialize(GUID *g) = 0;
    virtual HRESULT WINAPI RestoreDisplayMode() = 0;
    virtual HRESULT WINAPI SetCooperativeLevel(HWND h, DWORD flags) = 0;
};
struct IDD1 : IDDBase {
    virtual HRESULT WINAPI SetDisplayMode(DWORD w, DWORD h, DWORD bpp) = 0;
    virtual HRESULT WINAPI WaitForVerticalBlank(DWORD flags, HANDLE ev) = 0;
};
struct IDD7 : IDDBase {
    virtual HRESULT WINAPI SetDisplayMode(DWORD w, DWORD h, DWORD bpp, DWORD rate, DWORD flags) = 0;
    virtual HRESULT WINAPI WaitForVerticalBlank(DWORD flags, HANDLE ev) = 0;
    virtual HRESULT WINAPI GetAvailableVidMem(DDSCAPS2 *caps, DWORD *total, DWORD *free) = 0;
    virtual HRESULT WINAPI GetSurfaceFromDC(HDC dc, void **out) = 0;
    virtual HRESULT WINAPI RestoreAllSurfaces() = 0;
    virtual HRESULT WINAPI TestCooperativeLevel() = 0;
    virtual HRESULT WINAPI GetDeviceIdentifier(DDDEVICEIDENTIFIER2 *id, DWORD flags) = 0;
    virtual HRESULT WINAPI StartModeTest(SIZE *modes, DWORD n, DWORD flags) = 0;
    virtual HRESULT WINAPI EvaluateMode(DWORD flags, DWORD *timeout) = 0;
};

struct ID3D1 : tt::IUnknown {   /* IDirect3D */
    virtual HRESULT WINAPI Initialize(A) = 0;
    virtual HRESULT WINAPI EnumDevices(A, A) = 0;
    virtual HRESULT WINAPI CreateLight(A, A) = 0;
    virtual HRESULT WINAPI CreateMaterial(A, A) = 0;
    virtual HRESULT WINAPI CreateViewport(A, A) = 0;
    virtual HRESULT WINAPI FindDevice(A, A) = 0;
};
struct ID3D2 : tt::IUnknown {   /* IDirect3D2 */
    virtual HRESULT WINAPI EnumDevices(A, A) = 0;
    virtual HRESULT WINAPI CreateLight(A, A) = 0;
    virtual HRESULT WINAPI CreateMaterial(A, A) = 0;
    virtual HRESULT WINAPI CreateViewport(A, A) = 0;
    virtual HRESULT WINAPI FindDevice(A, A) = 0;
    virtual HRESULT WINAPI CreateDevice(A, A, void **out) = 0;
};
struct ID3D3 : tt::IUnknown {   /* IDirect3D3 */
    virtual HRESULT WINAPI EnumDevices(A, A) = 0;
    virtual HRESULT WINAPI CreateLight(A, A) = 0;
    virtual HRESULT WINAPI CreateMaterial(A, A) = 0;
    virtual HRESULT WINAPI CreateViewport(A, A) = 0;
    virtual HRESULT WINAPI FindDevice(A, A) = 0;
    virtual HRESULT WINAPI CreateDevice(A, A, void **out, A) = 0;
    virtual HRESULT WINAPI CreateVertexBuffer(A, void **out, A, A) = 0;
    virtual HRESULT WINAPI EnumZBufferFormats(A, A, A) = 0;
    virtual HRESULT WINAPI EvictManagedTextures() = 0;
};
struct ID3D7 : tt::IUnknown {   /* IDirect3D7 */
    virtual HRESULT WINAPI EnumDevices(A, A) = 0;
    virtual HRESULT WINAPI CreateDevice(const GUID &clsid, void *surface, void **out) = 0;
    virtual HRESULT WINAPI CreateVertexBuffer(A, A, A) = 0;
    virtual HRESULT WINAPI EnumZBufferFormats(A, A, A) = 0;
    virtual HRESULT WINAPI EvictManagedTextures() = 0;
};

struct IDev7 : tt::IUnknown {
    virtual HRESULT WINAPI GetCaps(void *desc) = 0;
    virtual HRESULT WINAPI EnumTextureFormats(void *cb, void *ctx) = 0;
    virtual HRESULT WINAPI BeginScene() = 0;
    virtual HRESULT WINAPI EndScene() = 0;
    virtual HRESULT WINAPI GetDirect3D(void **out) = 0;
    virtual HRESULT WINAPI SetRenderTarget(void *surface, DWORD flags) = 0;
    virtual HRESULT WINAPI GetRenderTarget(void **out) = 0;
    virtual HRESULT WINAPI Clear(DWORD count, RECT *rects, DWORD flags, DWORD color, float z, DWORD stencil) = 0;
    virtual HRESULT WINAPI SetTransform(DWORD state, const float *matrix) = 0;
    virtual HRESULT WINAPI GetTransform(DWORD state, float *matrix) = 0;
    virtual HRESULT WINAPI SetViewport(const void *vp) = 0;
    virtual HRESULT WINAPI MultiplyTransform(DWORD state, const float *matrix) = 0;
    virtual HRESULT WINAPI GetViewport(void *vp) = 0;
    virtual HRESULT WINAPI SetMaterial(const void *mat) = 0;
    virtual HRESULT WINAPI GetMaterial(void *mat) = 0;
    virtual HRESULT WINAPI SetLight(DWORD idx, const void *light) = 0;
    virtual HRESULT WINAPI GetLight(DWORD idx, void *light) = 0;
    virtual HRESULT WINAPI SetRenderState(DWORD state, DWORD value) = 0;
    virtual HRESULT WINAPI GetRenderState(DWORD state, DWORD *value) = 0;
    virtual HRESULT WINAPI BeginStateBlock() = 0;
    virtual HRESULT WINAPI EndStateBlock(DWORD *handle) = 0;
    virtual HRESULT WINAPI PreLoad(void *surface) = 0;
    virtual HRESULT WINAPI DrawPrimitive(DWORD ptype, DWORD fvf, void *verts, DWORD vcount, DWORD flags) = 0;
    virtual HRESULT WINAPI DrawIndexedPrimitive(DWORD ptype, DWORD fvf, void *verts, DWORD vcount, WORD *indices, DWORD icount, DWORD flags) = 0;
    virtual HRESULT WINAPI SetClipStatus(const void *status) = 0;
    virtual HRESULT WINAPI GetClipStatus(void *status) = 0;
    virtual HRESULT WINAPI DrawPrimitiveStrided(DWORD ptype, DWORD fvf, const void *strided, DWORD vcount, DWORD flags) = 0;
    virtual HRESULT WINAPI DrawIndexedPrimitiveStrided(DWORD ptype, DWORD fvf, const void *strided, DWORD vcount, WORD *indices, DWORD icount, DWORD flags) = 0;
    virtual HRESULT WINAPI DrawPrimitiveVB(DWORD ptype, void *vb, DWORD start_v, DWORD vcount, DWORD flags) = 0;
    virtual HRESULT WINAPI DrawIndexedPrimitiveVB(DWORD ptype, void *vb, DWORD start_v, DWORD vcount, WORD *indices, DWORD icount, DWORD flags) = 0;
    virtual HRESULT WINAPI ComputeSphereVisibility(const void *centers, const float *radii, DWORD count, DWORD flags, DWORD *ret) = 0;
    virtual HRESULT WINAPI GetTexture(DWORD stage, void **surface) = 0;
    virtual HRESULT WINAPI SetTexture(DWORD stage, void *surface) = 0;
    virtual HRESULT WINAPI GetTextureStageState(DWORD stage, DWORD type, DWORD *value) = 0;
    virtual HRESULT WINAPI SetTextureStageState(DWORD stage, DWORD type, DWORD value) = 0;
    virtual HRESULT WINAPI ValidateDevice(DWORD *passes) = 0;
    virtual HRESULT WINAPI ApplyStateBlock(DWORD handle) = 0;
    virtual HRESULT WINAPI CaptureStateBlock(DWORD handle) = 0;
    virtual HRESULT WINAPI DeleteStateBlock(DWORD handle) = 0;
    virtual HRESULT WINAPI CreateStateBlock(DWORD sb_type, DWORD *handle) = 0;
    virtual HRESULT WINAPI Load(void *dst, POINT *dst_point, void *src, RECT *src_rect, DWORD flags) = 0;
    virtual HRESULT WINAPI LightEnable(DWORD idx, BOOL enable) = 0;
    virtual HRESULT WINAPI GetLightEnable(DWORD idx, BOOL *enable) = 0;
    virtual HRESULT WINAPI SetClipPlane(DWORD idx, const float *plane) = 0;
    virtual HRESULT WINAPI GetClipPlane(DWORD idx, float *plane) = 0;
    virtual HRESULT WINAPI GetInfo(DWORD info_id, void *info, DWORD info_size) = 0;
};

struct IClassFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(void *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};

} // namespace tt_ddraw_com

namespace {
using namespace tt_ddraw_com;

/* ------------------------------------------------------------------ SDK definitions (ddraw.h) */

#define DDH(c) ((HRESULT)(0x88760000u | (c)))
enum : HRESULT {
    DD_OK = 0, DDERR_ALREADYINITIALIZED = DDH(5), DDERR_CANNOTATTACHSURFACE = DDH(10), DDERR_CANNOTDETACHSURFACE = DDH(20),
    DDERR_GENERIC = E_FAIL, DDERR_INVALIDCAPS = DDH(100), DDERR_INVALIDCLIPLIST = DDH(110), DDERR_INVALIDMODE = DDH(120),
    DDERR_INVALIDOBJECT = DDH(130), DDERR_INVALIDPARAMS = E_INVALIDARG, DDERR_INVALIDPIXELFORMAT = DDH(145),
    DDERR_INVALIDRECT = DDH(150), DDERR_NOCLIPLIST = DDH(205), DDERR_NOCOOPERATIVELEVELSET = DDH(212), DDERR_NOCOLORKEY = DDH(215),
    DDERR_NOCOLORKEYHW = DDH(220), DDERR_NOEXCLUSIVEMODE = DDH(225), DDERR_NOTFOUND = DDH(255), DDERR_NOOVERLAYHW = DDH(260), DDERR_NORASTEROPHW = DDH(280), DDERR_OUTOFMEMORY = E_OUTOFMEMORY,
    DDERR_SURFACEALREADYATTACHED = DDH(410), DDERR_SURFACEBUSY = DDH(430), DDERR_SURFACELOST = DDH(450),
    DDERR_SURFACENOTATTACHED = DDH(460), DDERR_UNSUPPORTED = E_NOTIMPL, DDERR_VERTICALBLANKINPROGRESS = DDH(537),
    DDERR_INVALIDDIRECTDRAWGUID = DDH(561), DDERR_PRIMARYSURFACEALREADYEXISTS = DDH(564), DDERR_REGIONTOOSMALL = DDH(566),
    DDERR_CLIPPERISUSINGHWND = DDH(567), DDERR_NOCLIPPERATTACHED = DDH(568), DDERR_NOHWND = DDH(569), DDERR_HWNDALREADYSET = DDH(571), DDERR_NOPALETTEATTACHED = DDH(572),
    DDERR_BLTFASTCANTCLIP = DDH(574), DDERR_NOTAOVERLAYSURFACE = DDH(580), DDERR_EXCLUSIVEMODEALREADYSET = DDH(581),
    DDERR_NOTFLIPPABLE = DDH(582), DDERR_CANTDUPLICATE = DDH(583), DDERR_NOTLOCKED = DDH(584), DDERR_CANTCREATEDC = DDH(585),
    DDERR_NODC = DDH(586), DDERR_NOTPALETTIZED = DDH(589), DDERR_INVALIDSURFACETYPE = DDH(592), DDERR_NOFOCUSWINDOW = DDH(602), DDERR_DCALREADYCREATED = DDH(620), DDERR_MOREDATA = DDH(690),
    DDERR_NOTONMIPMAPSUBLEVEL = DDH(603),
    D3DERR_ZBUFFER_NOTPRESENT = DDH(2070), D3DERR_INVALIDPRIMITIVETYPE = DDH(736), D3DERR_INVALIDVERTEXTYPE = DDH(737),
    D3DERR_SCENE_IN_SCENE = DDH(760), D3DERR_SCENE_NOT_IN_SCENE = DDH(761),
    D3DERR_INBEGIN = DDH(770), D3DERR_NOTINBEGIN = DDH(771),
    D3DERR_INBEGINSTATEBLOCK = DDH(2101), D3DERR_NOTINBEGINSTATEBLOCK = DDH(2102),
    DDERR_NOTINITIALIZED = (HRESULT)0x800401F0,
};
enum : DWORD {
    DDSCL_FULLSCREEN = 0x1, DDSCL_ALLOWREBOOT = 0x2, DDSCL_NOWINDOWCHANGES = 0x4, DDSCL_NORMAL = 0x8, DDSCL_EXCLUSIVE = 0x10,
    DDSCL_ALLOWMODEX = 0x40, DDSCL_SETFOCUSWINDOW = 0x80, DDSCL_SETDEVICEWINDOW = 0x100, DDSCL_CREATEDEVICEWINDOW = 0x200,
    DDSCL_MULTITHREADED = 0x400, DDSCL_FPUSETUP = 0x800, DDSCL_FPUPRESERVE = 0x1000,
    DDSD_CAPS = 0x1, DDSD_HEIGHT = 0x2, DDSD_WIDTH = 0x4, DDSD_PITCH = 0x8, DDSD_BACKBUFFERCOUNT = 0x20, DDSD_ZBUFFERBITDEPTH = 0x40,
    DDSD_LPSURFACE = 0x800, DDSD_PIXELFORMAT = 0x1000, DDSD_CKDESTOVERLAY = 0x2000, DDSD_CKDESTBLT = 0x4000,
    DDSD_CKSRCOVERLAY = 0x8000, DDSD_CKSRCBLT = 0x10000, DDSD_MIPMAPCOUNT = 0x20000, DDSD_REFRESHRATE = 0x40000, DDSD_LINEARSIZE = 0x80000,
    DDSCAPS_ALPHA = 0x2, DDSCAPS_BACKBUFFER = 0x4, DDSCAPS_COMPLEX = 0x8, DDSCAPS_FLIP = 0x10, DDSCAPS_FRONTBUFFER = 0x20,
    DDSCAPS_OFFSCREENPLAIN = 0x40, DDSCAPS_OVERLAY = 0x80, DDSCAPS_PALETTE = 0x100, DDSCAPS_PRIMARYSURFACE = 0x200,
    DDSCAPS_SYSTEMMEMORY = 0x800, DDSCAPS_TEXTURE = 0x1000, DDSCAPS_3DDEVICE = 0x2000, DDSCAPS_VIDEOMEMORY = 0x4000,
    DDSCAPS_VISIBLE = 0x8000, DDSCAPS_WRITEONLY = 0x10000, DDSCAPS_ZBUFFER = 0x20000, DDSCAPS_OWNDC = 0x40000,
    DDSCAPS_MIPMAP = 0x400000, DDSCAPS_ALLOCONLOAD = 0x04000000, DDSCAPS_LOCALVIDMEM = 0x10000000, DDSCAPS_NONLOCALVIDMEM = 0x20000000,
    DDSCAPS2_TEXTUREMANAGE = 0x10, DDSCAPS2_CUBEMAP = 0x200,
    DDSCAPS2_CUBEMAP_POSITIVEX = 0x400, DDSCAPS2_CUBEMAP_NEGATIVEX = 0x800,
    DDSCAPS2_CUBEMAP_POSITIVEY = 0x1000, DDSCAPS2_CUBEMAP_NEGATIVEY = 0x2000,
    DDSCAPS2_CUBEMAP_POSITIVEZ = 0x4000, DDSCAPS2_CUBEMAP_NEGATIVEZ = 0x8000,
    DDSCAPS2_CUBEMAP_ALLFACES = 0xFC00,
    DDSCAPS2_MIPMAPSUBLEVEL = 0x10000, DDSCAPS2_D3DTEXTUREMANAGE = 0x20000,
    DDPF_ALPHAPIXELS = 0x1, DDPF_ALPHA = 0x2, DDPF_FOURCC = 0x4, DDPF_PALETTEINDEXED4 = 0x8, DDPF_PALETTEINDEXED8 = 0x20, DDPF_RGB = 0x40, DDPF_ZBUFFER = 0x400,
    DDPF_LUMINANCE = 0x20000, DDPF_BUMPLUMINANCE = 0x40000, DDPF_BUMPDUDV = 0x80000,
    DDBLT_ASYNC = 0x200, DDBLT_COLORFILL = 0x400, DDBLT_DDFX = 0x800, DDBLT_KEYDEST = 0x2000, DDBLT_KEYDESTOVERRIDE = 0x4000,
    DDBLT_KEYSRC = 0x8000, DDBLT_KEYSRCOVERRIDE = 0x10000, DDBLT_ROP = 0x20000, DDBLT_WAIT = 0x1000000, DDBLT_DEPTHFILL = 0x2000000,
    DDBLT_DONOTWAIT = 0x8000000,
    DDBLTFAST_SRCCOLORKEY = 0x1, DDBLTFAST_DESTCOLORKEY = 0x2, DDBLTFAST_WAIT = 0x10, DDBLTFAST_DONOTWAIT = 0x20,
    DDBLTFX_MIRRORLEFTRIGHT = 0x2, DDBLTFX_MIRRORUPDOWN = 0x4, DDBLTFX_NOTEARING = 0x8,
    DDFLIP_WAIT = 0x1, DDFLIP_EVEN = 0x2, DDFLIP_ODD = 0x4, DDFLIP_NOVSYNC = 0x8, DDFLIP_DONOTWAIT = 0x20, DDFLIP_INTERVALMASK = 0x0F000000,
    DDLOCK_WAIT = 0x1, DDLOCK_EVENT = 0x2, DDLOCK_READONLY = 0x10, DDLOCK_WRITEONLY = 0x20,
    DDCKEY_COLORSPACE = 0x1, DDCKEY_DESTBLT = 0x2, DDCKEY_DESTOVERLAY = 0x4, DDCKEY_SRCBLT = 0x8, DDCKEY_SRCOVERLAY = 0x10,
    DDPCAPS_4BIT = 0x1, DDPCAPS_8BITENTRIES = 0x2, DDPCAPS_8BIT = 0x4, DDPCAPS_INITIALIZE = 0x8, DDPCAPS_PRIMARYSURFACE = 0x10,
    DDPCAPS_ALLOW256 = 0x40, DDPCAPS_VSYNC = 0x80, DDPCAPS_1BIT = 0x100, DDPCAPS_2BIT = 0x200, DDPCAPS_ALPHA = 0x400,
    DDWAITVB_BLOCKBEGIN = 0x1, DDWAITVB_BLOCKBEGINEVENT = 0x2, DDWAITVB_BLOCKEND = 0x4,
    DDEDM_REFRESHRATES = 0x1, DDEDM_STANDARDVGAMODES = 0x2,
    DDENUM_ATTACHEDSECONDARYDEVICES = 0x1, DDENUM_DETACHEDSECONDARYDEVICES = 0x2, DDENUM_NONDISPLAYDEVICES = 0x4,
    DDENUMSURFACES_ALL = 0x1, DDENUMSURFACES_MATCH = 0x2, DDENUMSURFACES_NOMATCH = 0x4, DDENUMSURFACES_CANBECREATED = 0x8,
    DDENUMSURFACES_DOESEXIST = 0x10,
    DDSPD_IUNKNOWNPOINTER = 0x1,
    DDCAPS_BLT = 0x40, DDCAPS_BLTSTRETCH = 0x200, DDCAPS_GDI = 0x400, DDCAPS_PALETTE = 0x8000, DDCAPS_PALETTEVSYNC = 0x10000,
    DDCAPS_READSCANLINE = 0x20000, DDCAPS_COLORKEY = 0x400000, DDCAPS_BLTCOLORFILL = 0x4000000, DDCAPS_BLTDEPTHFILL = 0x10000000,
    DDCAPS_CANCLIP = 0x20000000, DDCAPS_CANCLIPSTRETCHED = 0x40000000, DDCAPS_CANBLTSYSMEM = 0x80000000,
    DDCAPS2_NOPAGELOCKREQUIRED = 0x800, DDCAPS2_WIDESURFACES = 0x1000, DDCAPS2_CANRENDERWINDOWED = 0x80000,
    DDCAPS2_FLIPINTERVAL = 0x200000, DDCAPS2_FLIPNOVSYNC = 0x400000,
    DDCKEYCAPS_DESTBLT = 0x1, DDCKEYCAPS_DESTBLTCLRSPACE = 0x2, DDCKEYCAPS_SRCBLT = 0x200, DDCKEYCAPS_SRCBLTCLRSPACE = 0x400,
    DDFXCAPS_BLTMIRRORLEFTRIGHT = 0x40, DDFXCAPS_BLTMIRRORUPDOWN = 0x80, DDFXCAPS_BLTSHRINKX = 0x400, DDFXCAPS_BLTSHRINKXN = 0x800,
    DDFXCAPS_BLTSHRINKY = 0x1000, DDFXCAPS_BLTSHRINKYN = 0x2000, DDFXCAPS_BLTSTRETCHX = 0x4000, DDFXCAPS_BLTSTRETCHXN = 0x8000,
    DDFXCAPS_BLTSTRETCHY = 0x10000, DDFXCAPS_BLTSTRETCHYN = 0x20000,
};
#define DDCREATE_HARDWAREONLY ((GUID *)(uintptr_t)1)
#define DDCREATE_EMULATIONONLY ((GUID *)(uintptr_t)2)

TT_GUID(IID_IDirectDraw, 0x6C14DB80, 0xA733, 0x11CE, 0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60);
TT_GUID(IID_IDirectDraw2, 0xB3A6F3E0, 0x2B43, 0x11CF, 0xA2, 0xDE, 0x00, 0xAA, 0x00, 0xB9, 0x33, 0x56);
TT_GUID(IID_IDirectDraw3, 0x618f8ad4, 0x8b7a, 0x11d0, 0x8f, 0xcc, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(IID_IDirectDraw4, 0x9c59509a, 0x39bd, 0x11d1, 0x8c, 0x4a, 0x00, 0xc0, 0x4f, 0xd9, 0x30, 0xc5);
TT_GUID(IID_IDirectDraw7, 0x15e65ec0, 0x3b9c, 0x11d2, 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b);
TT_GUID(IID_IDirectDrawSurface, 0x6C14DB81, 0xA733, 0x11CE, 0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60);
TT_GUID(IID_IDirectDrawSurface2, 0x57805885, 0x6eec, 0x11cf, 0x94, 0x41, 0xa8, 0x23, 0x03, 0xc1, 0x0e, 0x27);
TT_GUID(IID_IDirectDrawSurface3, 0xDA044E00, 0x69B2, 0x11D0, 0xA1, 0xD5, 0x00, 0xAA, 0x00, 0xB8, 0xDF, 0xBB);
TT_GUID(IID_IDirectDrawSurface4, 0x0B2B8630, 0xAD35, 0x11D0, 0x8E, 0xA6, 0x00, 0x60, 0x97, 0x97, 0xEA, 0x5B);
TT_GUID(IID_IDirectDrawSurface7, 0x06675a80, 0x3b9b, 0x11d2, 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b);
TT_GUID(IID_IDirectDrawPalette, 0x6C14DB84, 0xA733, 0x11CE, 0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60);
TT_GUID(IID_IDirectDrawClipper, 0x6C14DB85, 0xA733, 0x11CE, 0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60);
TT_GUID(CLSID_DirectDraw, 0xD7B70EE0, 0x4340, 0x11CF, 0xB0, 0x63, 0x00, 0x20, 0xAF, 0xC2, 0xCD, 0x35);
TT_GUID(CLSID_DirectDraw7, 0x3C305196, 0x50DB, 0x11D3, 0x9C, 0xFE, 0x00, 0xC0, 0x4F, 0xD9, 0x30, 0xC5);
TT_GUID(CLSID_DirectDrawClipper, 0x593817A0, 0x7DB3, 0x11CF, 0xA2, 0xDE, 0x00, 0xAA, 0x00, 0xb9, 0x33, 0x56);
TT_GUID(IID_IDirect3D,  0x3bba0080, 0x2421, 0x11cf, 0xa3, 0x1a, 0x00, 0xaa, 0x00, 0xb9, 0x33, 0x56);
TT_GUID(IID_IDirect3D2, 0x6aae1ec1, 0x662a, 0x11d0, 0x88, 0x9d, 0x00, 0xaa, 0x00, 0xbb, 0xb7, 0x6a);
TT_GUID(IID_IDirect3D7, 0xf5049e77, 0x4861, 0x11d2, 0xa4, 0x07, 0x00, 0xa0, 0xc9, 0x06, 0x29, 0xa8);
TT_GUID(IID_IDirect3D3, 0xbb223240, 0xe72b, 0x11d0, 0xa9, 0xb4, 0x00, 0xaa, 0x00, 0xc0, 0x99, 0x3e);
TT_GUID(IID_IDirect3DDevice7, 0xf5049e79, 0x4861, 0x11d2, 0xa4, 0x07, 0x00, 0xa0, 0xc9, 0x06, 0x29, 0xa8);
TT_GUID(IID_IDirect3DTexture, 0x2cdcd9e0, 0x25a0, 0x11cf, 0xa3, 0x1a, 0x00, 0xaa, 0x00, 0xb9, 0x33, 0x56);
TT_GUID(IID_IDirect3DTexture2, 0x93281502, 0x8cf8, 0x11d0, 0x89, 0xab, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29);
TT_GUID(IID_IDirect3DHALDevice, 0x84e63de0, 0x46aa, 0x11cf, 0x81, 0x6f, 0x00, 0x00, 0xc0, 0x20, 0x15, 0x6e);
TT_GUID(IID_IDirect3DTnLHalDevice, 0xf5049e78, 0x4861, 0x11d2, 0xa4, 0x07, 0x00, 0xa0, 0xc9, 0x06, 0x29, 0xa8);
TT_GUID(IID_IDirect3DRGBDevice, 0xa4665c60, 0x2673, 0x11cf, 0xa3, 0x1a, 0x00, 0xaa, 0x00, 0xb9, 0x33, 0x56);
TT_GUID(IID_IDirect3DRefDevice, 0x50936643, 0x13e9, 0x11d1, 0x89, 0xaa, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29);
TT_GUID(IID_IDirect3DMMXDevice, 0x881949a1, 0xd6f3, 0x11d0, 0x89, 0xab, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29);

typedef BOOL (WINAPI *ENUMDDA)(GUID *, char *, char *, void *);
typedef BOOL (WINAPI *ENUMDDW)(GUID *, WCHAR *, WCHAR *, void *);
typedef BOOL (WINAPI *ENUMDDEXA)(GUID *, char *, char *, void *, HMONITOR);
typedef BOOL (WINAPI *ENUMDDEXW)(GUID *, WCHAR *, WCHAR *, void *, HMONITOR);

/* ------------------------------------------------------------------ Win32 entry points (builtins) */

typedef void *HGDIOBJ;
struct BIH { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG xppm, yppm; DWORD clrUsed, clrImportant; };
struct BMI { BIH h; DWORD colors[256]; };
struct DEVMODEW_ {
    WCHAR dmDeviceName[32]; WORD dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra; DWORD dmFields;
    POINT dmPosition; DWORD dmDisplayOrientation, dmDisplayFixedOutput; short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    WCHAR dmFormName[32]; WORD dmLogPixels; DWORD dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
};
struct W32 {
    HDC (WINAPI *GetDC)(HWND);
    int (WINAPI *ReleaseDC)(HWND, HDC);
    BOOL (WINAPI *GetClientRect)(HWND, RECT *);
    BOOL (WINAPI *ClientToScreen)(HWND, POINT *);
    BOOL (WINAPI *IsWindow)(HWND);
    LONG (WINAPI *GetWindowLongW)(HWND, int);
    LONG (WINAPI *SetWindowLongW)(HWND, int, LONG);
    LONG_PTR (WINAPI *GetWindowLongPtrW)(HWND, int);
    LONG_PTR (WINAPI *SetWindowLongPtrW)(HWND, int, LONG_PTR);
    LONG_PTR (WINAPI *GetWindowLongPtrA)(HWND, int);
    LONG_PTR (WINAPI *SetWindowLongPtrA)(HWND, int, LONG_PTR);
    BOOL (WINAPI *IsWindowUnicode)(HWND);
    LRESULT (WINAPI *CallWindowProcW)(void *, HWND, UINT, WPARAM, LPARAM);
    LRESULT (WINAPI *CallWindowProcA)(void *, HWND, UINT, WPARAM, LPARAM);
    LRESULT (WINAPI *SendMessageW)(HWND, UINT, WPARAM, LPARAM);
    BOOL (WINAPI *PostMessageW)(HWND, UINT, WPARAM, LPARAM);
    BOOL (WINAPI *ShowWindow)(HWND, int);
    BOOL (WINAPI *IsIconic)(HWND);
    BOOL (WINAPI *InvalidateRect)(HWND, const RECT *, BOOL);
    BOOL (WINAPI *ClipCursor)(const RECT *);
    UINT_PTR (WINAPI *SetTimer)(HWND, UINT_PTR, UINT, void *);
    BOOL (WINAPI *KillTimer)(HWND, UINT_PTR);
    BOOL (WINAPI *PeekMessageW)(void *, HWND, UINT, UINT, UINT);
    DWORD (WINAPI *GetWindowThreadProcessId)(HWND, DWORD *);
    DWORD (WINAPI *GetCurrentThreadId)(void);
    ULONG (WINAPI *GdiEntry13)(void);
    BOOL (WINAPI *GetWindowRect)(HWND, RECT *);
    BOOL (WINAPI *SetWindowPos)(HWND, HWND, int, int, int, int, UINT);
    BOOL (WINAPI *SetForegroundWindow)(HWND);
    HWND (WINAPI *SetActiveWindow)(HWND);
    HWND (WINAPI *SetFocus)(HWND);
    HWND (WINAPI *GetForegroundWindow)(void);
    WORD (WINAPI *RegisterClassW)(const void *);
    HWND (WINAPI *CreateWindowExW)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
    BOOL (WINAPI *DestroyWindow)(HWND);
    void *DefWindowProcW;
    int (WINAPI *GetSystemMetrics)(int);
    LONG (WINAPI *ChangeDisplaySettingsExW)(const WCHAR *, DEVMODEW_ *, HWND, DWORD, void *);
    BOOL (WINAPI *EnumDisplaySettingsW)(const WCHAR *, DWORD, DEVMODEW_ *);
    HGDIOBJ (WINAPI *CreateDIBSection)(HDC, const BMI *, UINT, void **, HANDLE, DWORD);
    NTSTATUS (WINAPI *D3DKMTCreateDCFromMemory)(void *);
    NTSTATUS (WINAPI *D3DKMTDestroyDCFromMemory)(const void *);
    HDC (WINAPI *CreateCompatibleDC)(HDC);
    HGDIOBJ (WINAPI *SelectObject)(HDC, HGDIOBJ);
    BOOL (WINAPI *DeleteDC)(HDC);
    BOOL (WINAPI *DeleteObject)(HGDIOBJ);
    UINT (WINAPI *SetDIBColorTable)(HDC, UINT, UINT, const DWORD *);
    BOOL (WINAPI *BitBlt)(HDC, int, int, int, int, HDC, int, int, DWORD);
    HANDLE (WINAPI *CreateThread)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
    HANDLE (WINAPI *CreateEventW)(void *, BOOL, BOOL, const WCHAR *);
    BOOL (WINAPI *SetEvent)(HANDLE);
    DWORD (WINAPI *WaitForSingleObject)(HANDLE, DWORD);
    BOOL (WINAPI *CloseHandle)(HANDLE);
    void *(WINAPI *VirtualAlloc)(void *, SIZE_T, DWORD, DWORD);
};
W32 w32;
#define DD_CACHED_BUILTIN(dll, name) ({ static void *tt_cached_slot_ = nullptr; tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); })
static bool g_w32_done;
static WINAPI __attribute__((noinline, cold)) void w32_load_ms()
{
    if (__atomic_load_n(&g_w32_done, __ATOMIC_ACQUIRE)) return;
#define U(fn) w32.fn = (decltype(w32.fn))DD_CACHED_BUILTIN("user32", #fn)
#define G(fn) w32.fn = (decltype(w32.fn))DD_CACHED_BUILTIN("gdi32", #fn)
#define K(fn) w32.fn = (decltype(w32.fn))DD_CACHED_BUILTIN("kernel32", #fn)
    U(GetDC); U(ReleaseDC); U(GetClientRect); U(ClientToScreen); U(IsWindow); U(GetWindowLongW); U(SetWindowLongW); U(GetWindowRect);
    U(GetWindowLongPtrW); U(SetWindowLongPtrW); U(GetWindowLongPtrA); U(SetWindowLongPtrA); U(IsWindowUnicode);
    U(CallWindowProcW); U(CallWindowProcA); U(SendMessageW); U(PostMessageW); U(ShowWindow); U(IsIconic); U(InvalidateRect);
    U(ClipCursor); U(SetTimer); U(KillTimer); U(PeekMessageW); U(GetWindowThreadProcessId);
    U(SetWindowPos); U(SetForegroundWindow); U(SetActiveWindow); U(SetFocus); U(GetForegroundWindow); U(RegisterClassW); U(CreateWindowExW); U(DestroyWindow);
    w32.DefWindowProcW = DD_CACHED_BUILTIN("user32", "DefWindowProcW");
    U(GetSystemMetrics); U(ChangeDisplaySettingsExW); U(EnumDisplaySettingsW);
    G(CreateDIBSection); G(D3DKMTCreateDCFromMemory); G(D3DKMTDestroyDCFromMemory);
    G(CreateCompatibleDC); G(SelectObject); G(DeleteDC); G(DeleteObject); G(SetDIBColorTable); G(BitBlt);
    G(GdiEntry13);
    K(CreateThread); K(CreateEventW); K(SetEvent); K(WaitForSingleObject); K(CloseHandle); K(VirtualAlloc); K(GetCurrentThreadId);
#undef U
#undef G
#undef K
    __atomic_store_n(&g_w32_done, true, __ATOMIC_RELEASE);
}
static inline __attribute__((always_inline)) void w32_load()
{
    if (__builtin_expect(!__atomic_load_n(&g_w32_done, __ATOMIC_ACQUIRE), 0)) w32_load_ms();
}

/* Real Windows ddraw.dll keeps COM vtables in writable .data; copy each class vtable once into a PAGE_READWRITE page. */
void patch_rw_vtbl(void *obj, size_t nslots)
{
    w32_load();
    if (!w32.VirtualAlloc) return;
    void *ro = *(void **)obj;
    if (!ro) return;
    size_t need = 0, need_bytes = 0;
    if (!tt::checked_add(nslots, (size_t)2u, &need) ||
        !tt::checked_mul(need, sizeof(void *), &need_bytes) ||
        need_bytes > SIZE_MAX - 4095u)
        return;
    static pthread_mutex_t vt_lock = PTHREAD_MUTEX_INITIALIZER;
    static void **page = nullptr;
    static size_t used = 0, cap = 0;
    static std::unordered_map<void *, void *> *vt_map = nullptr;
    tt::SysvScopedLock l(vt_lock);
    if (!vt_map) {
        vt_map = new (std::nothrow) std::unordered_map<void *, void *>();
        if (!vt_map) return;
    }
    auto it = vt_map->find(ro);
    if (it != vt_map->end()) { *(void **)obj = it->second; return; }
    if (!tt::try_hash_insert_probe(*vt_map)) return;
    if (!page || cap - used < need) {
        size_t alloc_bytes = (need_bytes + 4095u) & ~(size_t)4095u;
        void **np = (void **)w32.VirtualAlloc(nullptr, alloc_bytes, 0x3000 /* MEM_COMMIT|MEM_RESERVE */, 0x04 /* PAGE_READWRITE */);
        if (!np) return;
        page = np;
        used = 0;
        cap = alloc_bytes / sizeof(void *);
    }
    void **dst = page + used + 2;
    page[used] = nullptr; page[used + 1] = nullptr;
    memcpy(dst, ro, nslots * sizeof(void *));
    used += need;
    (*vt_map)[ro] = dst;
    *(void **)obj = dst;
}

bool dd_code_ptr_ok(const void *p)
{
    return tt_code_callable(p);
}

static inline __attribute__((always_inline)) bool dd_readable(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (__builtin_expect(last < a, 0)) return false;
    uint8_t b;
    if (__builtin_expect((a | 4095u) >= last, 1))
        return tt_peek_u8((const void *)a, &b);
    return tt_mem_readable(p, n);
}
static inline __attribute__((always_inline)) bool dd_writable(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (__builtin_expect(last < a, 0)) return false;
    if (__builtin_expect((a | 4095u) >= last, 1))
        return tt_touch_write_byte((void *)a);
    return tt_mem_writable(p, n);
}

tt::CallMutex g_lock;
static void dd_lock_drop(void *v)
{
    if (v) {
        ((tt::CallMutex *)v)->unlock();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (tt_nosuspend > 0 && --tt_nosuspend == 0) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_unwind_leave_ms();
        }
    }
}
static WINAPI __attribute__((noinline, cold)) void dd_lock_wait_ms(tt::CallMutex *m)
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (--tt_nosuspend == 0) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_unwind_leave_ms();
    }
    tt::may_end();
    for (bool got = false; !got; ) {
        tt::NoStop s;
        if ((got = m->wait())) tt_nosuspend_enter();
    }
}
struct DdLockGuard {
    tt::CallMutex *m;
    tt::CallEntry entry;
    __attribute__((always_inline)) explicit DdLockGuard(tt::CallMutex *mu) : m(mu), entry(dd_lock_drop)
    {
        tt_nosuspend_enter();
        if (__builtin_expect(!m->try_lock(), 0))
            dd_lock_wait_ms(m);
        entry.held(m);
        entry.set_region(true);
        entry.mark();
    }
    __attribute__((always_inline)) ~DdLockGuard()
    {
        entry.pop();
        m->unlock();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (--tt_nosuspend == 0) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_unwind_leave_ms();
        }
    }
    DdLockGuard(const DdLockGuard &) = delete;
    DdLockGuard &operator=(const DdLockGuard &) = delete;
};
struct Guard : DdLockGuard {
    __attribute__((always_inline)) Guard() : DdLockGuard(&g_lock) {}
    __attribute__((always_inline)) ~Guard() = default;
};
/* PlainLock equivalent for tt::CallMutex during at_end=true TerminateThread unwinds. */
struct PlainDdLock {
    tt::CallMutex *m;
    explicit PlainDdLock(tt::CallMutex *mu) : m(mu)
    {
        if (!m->try_lock()) {
            for (;;) {
                uint32_t c = m->state.load(std::memory_order_relaxed);
                if (!c || c == 4) {
                    if (m->state.compare_exchange_strong(c, 2, std::memory_order_acquire, std::memory_order_relaxed)) break;
                    continue;
                }
                if (c == 1 && !m->state.compare_exchange_strong(c, 2, std::memory_order_relaxed)) continue;
                tt_futex_wait((uint32_t *)&m->state, 2, nullptr);
            }
            m->owner.store(tt_cur_fiber_id_get(), std::memory_order_relaxed);
            m->depth = 1;
        }
    }
    ~PlainDdLock() { m->unlock(); }
    PlainDdLock(const PlainDdLock &) = delete;
    PlainDdLock &operator=(const PlainDdLock &) = delete;
};

int64_t now_ns() { return tt_vblank_now(); }
bool rect_empty(const RECT &r) { return r.right <= r.left || r.bottom <= r.top; }
RECT rect_and(const RECT &a, const RECT &b)
{
    RECT r = { std::max(a.left, b.left), std::max(a.top, b.top), std::min(a.right, b.right), std::min(a.bottom, b.bottom) };
    if (rect_empty(r)) r = {};
    return r;
}
RECT rect_or(const RECT &a, const RECT &b)
{
    if (rect_empty(a)) return b;
    if (rect_empty(b)) return a;
    return { std::min(a.left, b.left), std::min(a.top, b.top), std::max(a.right, b.right), std::max(a.bottom, b.bottom) };
}

/* ------------------------------------------------------------------ pixel formats */

enum Kind { K_PAL4, K_PAL8, K_RGB, K_RAW /* opaque per-pixel data: luminance, bump, z, YUV */, K_BLOCK /* DXTn */ };
struct Fmt {
    Kind kind;
    int bpp;                 /* bits per pixel (K_BLOCK: per 4x4 block / 16) */
    DWORD masks[4];          /* r, g, b, a (K_RGB) */
    bool dib;                /* GDI can hold it (a DIB section: GetDC, presentable) */
};
DDPIXELFORMAT pf_rgb(int bpp, DWORD r, DWORD g, DWORD b)
{
    DDPIXELFORMAT p = { sizeof(DDPIXELFORMAT), DDPF_RGB, 0, (DWORD)bpp, r, g, b, 0 };
    if (bpp == 8) { p.dwFlags |= DDPF_PALETTEINDEXED8; p.dwRBitMask = p.dwGBitMask = p.dwBBitMask = 0; }
    return p;
}
/* the display's format at a mode depth (16: 565, as Windows drivers report it) */
DDPIXELFORMAT pf_display(int bpp)
{
    switch (bpp) {
    case 8: return pf_rgb(8, 0, 0, 0);
    case 16: return pf_rgb(16, 0xF800, 0x07E0, 0x001F);
    case 24: return pf_rgb(24, 0xFF0000, 0xFF00, 0xFF);
    default: return pf_rgb(32, 0xFF0000, 0xFF00, 0xFF);
    }
}
constexpr DWORD fourcc(char a, char b, char c, char d) { return (DWORD)(BYTE)a | (DWORD)(BYTE)b << 8 | (DWORD)(BYTE)c << 16 | (DWORD)(BYTE)d << 24; }
/* the format a DDPIXELFORMAT describes, or false (DDERR_INVALIDPIXELFORMAT) */
bool fmt_from_pf(const DDPIXELFORMAT &p, Fmt *f)
{
    *f = {};
    if (p.dwSize != 0 && p.dwSize != sizeof(DDPIXELFORMAT)) return false;
    if (p.dwFlags & DDPF_FOURCC) {
        switch (p.dwFourCC) {
        case fourcc('D', 'X', 'T', '1'): f->kind = K_BLOCK; f->bpp = 4; return true;
        case fourcc('D', 'X', 'T', '2'): case fourcc('D', 'X', 'T', '3'): case fourcc('D', 'X', 'T', '4'): case fourcc('D', 'X', 'T', '5'):
            f->kind = K_BLOCK; f->bpp = 8; return true;
        case fourcc('Y', 'U', 'Y', '2'): case fourcc('U', 'Y', 'V', 'Y'): f->kind = K_RAW; f->bpp = 16; return true;
        default: return false;
        }
    }
    DWORD bpp = p.dwRGBBitCount;
    if (bpp != 4 && bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32) return false;
    f->bpp = (int)bpp;
    if (p.dwFlags & DDPF_PALETTEINDEXED4) { if (bpp != 4) return false; f->kind = K_PAL4; f->dib = true; return true; }
    if (bpp == 4) return false;
    if (p.dwFlags & DDPF_ZBUFFER) {   /* depth (+ stencil): 16, 24 or 32 bits, the depth mask inside them (0: all) */
        if (bpp == 8 || (bpp < 32 && (p.dwGBitMask /* dwZBitMask */ >> bpp))) return false;
        if (bpp == 24) f->bpp = 32;   /* X8D24: 4 bytes per pixel as on Windows (the format still says 24 bits) */
        f->kind = K_RAW; return true;
    }
    if (p.dwFlags & DDPF_PALETTEINDEXED8) { if (bpp != 8) return false; f->kind = K_PAL8; f->dib = true; return true; }
    if (p.dwFlags & DDPF_RGB) {
        f->kind = K_RGB;
        f->masks[0] = p.dwRBitMask; f->masks[1] = p.dwGBitMask; f->masks[2] = p.dwBBitMask;
        f->masks[3] = (p.dwFlags & DDPF_ALPHAPIXELS) ? p.dwRGBAlphaBitMask : 0;
        DWORD all = f->masks[0] | f->masks[1] | f->masks[2] | f->masks[3];
        if (bpp < 32 && (all >> bpp)) return false;
        if (!f->masks[0] || !f->masks[1] || !f->masks[2]) {   /* RGB without masks: 8-bit R3G3B2 or alpha-only are not GDI's */
            if (bpp == 8) { f->kind = K_RAW; return true; }
            return false;
        }
        /* GDI keeps 555/565 (16), 888 (24, only BI_RGB's order) and 8888 (32): BI_BITFIELDS for the masks */
        f->dib = bpp == 16 || bpp == 32 || (bpp == 24 && f->masks[0] == 0xFF0000 && f->masks[1] == 0xFF00 && f->masks[2] == 0xFF);
        return true;
    }
    if (p.dwFlags & (DDPF_ZBUFFER | DDPF_LUMINANCE | DDPF_BUMPDUDV | DDPF_BUMPLUMINANCE | DDPF_ALPHA)) { f->kind = K_RAW; return true; }
    return false;
}
int fmt_bytes(const Fmt &f) { return f.bpp / 8; }
LONG fmt_pitch(const Fmt &f, DWORD w)
{
    if (f.kind == K_BLOCK) {
        uint64_t p = (((uint64_t)w + 3u) / 4u) * (f.bpp == 4 ? 8u : 16u);
        return p <= (uint64_t)INT32_MAX ? (LONG)p : 0;
    }
    uint64_t stride = 0;
    return (tt_dib_stride(w, (uint32_t)f.bpp, &stride) && stride <= (uint64_t)INT32_MAX) ? (LONG)stride : 0;
}
DWORD fmt_rows(const Fmt &f, DWORD h) { return f.kind == K_BLOCK ? (DWORD)(((uint64_t)h + 3u) / 4u) : h; }

inline uint32_t rd_pal4(const uint8_t *row, LONG x) { return (row[(size_t)x >> 1] >> ((x & 1) ? 0 : 4)) & 0xFu; }
inline void wr_pal4(uint8_t *row, LONG x, uint32_t v)
{
    uint8_t &b = row[(size_t)x >> 1];
    b = (x & 1) ? (uint8_t)((b & 0xF0u) | (v & 0xFu)) : (uint8_t)((b & 0x0Fu) | ((v & 0xFu) << 4));
}
inline uint32_t rd_px(const uint8_t *p, int B)
{
    switch (B) {
    case 1: return *p;
    case 2: return *(const uint16_t *)p;
    case 3: return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16;
    default: return *(const uint32_t *)p;
    }
}
inline void wr_px(uint8_t *p, int B, uint32_t v)
{
    switch (B) {
    case 1: *p = (uint8_t)v; break;
    case 2: *(uint16_t *)p = (uint16_t)v; break;
    case 3: p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); break;
    default: *(uint32_t *)p = v; break;
    }
}
/* a channel's value scaled to 8 bits */
inline uint32_t chan_get(uint32_t px, DWORD mask)
{
    if (!mask) return 0;
    int sh = __builtin_ctz(mask), bits = __builtin_popcount(mask);
    uint32_t v = (px & mask) >> sh;
    if (bits >= 8) return v >> (bits - 8);
    uint32_t r = v << (8 - bits);
    for (int b = bits; b < 8; b += bits) r |= r >> bits;   /* replicate the high bits into the low ones */
    return r & 0xFF;
}
inline uint32_t chan_put(uint32_t v8, DWORD mask)
{
    if (!mask) return 0;
    int sh = __builtin_ctz(mask), bits = __builtin_popcount(mask);
    uint32_t v = bits >= 8 ? v8 << (bits - 8) : v8 >> (8 - bits);
    return (v << sh) & mask;
}

/* ------------------------------------------------------------------ objects */

struct DirectDraw;
struct Surface;
struct Palette;
struct Clipper;
void dd_internal_release(DirectDraw *d);

/* surface memory: plain memory wrapped on demand via D3DKMTCreateDCFromMemory (or DIB section fallback);
 * shared by DuplicateSurface, rotated by Flip */
struct KmtCreateDc { void *pMemory; UINT Format, Width, Height, Pitch; HDC hDeviceDc; const uint8_t *pColorTable; HDC hDc; HGDIOBJ hBitmap; };
struct KmtDestroyDc { HDC hDc; HGDIOBJ hBitmap; };
struct Storage {
    LONG refs = 1;
    uint8_t *bits = nullptr;
    LONG pitch = 0;
    size_t size = 0;
    HGDIOBJ bmp = nullptr;
    uint8_t *dib_bits = nullptr;   /* non-null when bmp is a shadow DIB separate from bits (fallback path) */
    LONG dib_pitch = 0;
    DWORD dib_h = 0;
    HDC dc = nullptr;
    HGDIOBJ old_bmp = nullptr;
    unsigned pal_applied = 0;      /* palette version the DIB's colour table has (8-bit) */
    bool client = false;           /* SetSurfaceDesc's memory: not ours to free */
    bool kmt = false;              /* dc+bmp created via D3DKMTCreateDCFromMemory directly over bits */
};
UINT kmt_format_for(const Fmt &f)
{
    if (f.kind == K_PAL8) return 41; /* D3DDDIFMT_P8 */
    if (f.kind != K_RGB) return 0;
    DWORD r = f.masks[0], g = f.masks[1], b = f.masks[2], a = f.masks[3];
    if (f.bpp == 24 && r == 0xFF0000u && g == 0xFF00u && b == 0xFFu) return 20;
    if (f.bpp == 32) {
        if (r == 0x000000FFu && g == 0x0000FF00u && b == 0x00FF0000u) return a ? 32 : 33;
        return a ? 21 : 22;   /* Win11 GetDC wraps 32-bit RGB (X8R8G8B8, A8R8G8B8, A2R10G10B10) as BI_RGB KMT */
    }
    if (f.bpp == 16) {
        if (r == 0xF800u && g == 0x07E0u && b == 0x001Fu) return 23;
        if (r == 0x7C00u && g == 0x03E0u && b == 0x001Fu) return a ? 25 : 24;
        if (r == 0x0F00u && g == 0x00F0u && b == 0x000Fu) return a ? 26 : 30;
    }
    return 0;
}
HGDIOBJ make_dib(const Fmt &f, DWORD w, DWORD h, void **out_bits)
{
    w32_load();
    BMI bi = {};
    bi.h.biSize = sizeof(BIH); bi.h.biWidth = (LONG)w; bi.h.biHeight = -(LONG)h; bi.h.biPlanes = 1; bi.h.biBitCount = (WORD)f.bpp;
    if (f.kind == K_RGB && f.bpp == 16) {
        bi.h.biCompression = 3 /* BI_BITFIELDS */;
        bi.colors[0] = f.masks[0]; bi.colors[1] = f.masks[1]; bi.colors[2] = f.masks[2];
    } else if (f.kind == K_PAL8 || f.kind == K_PAL4) {
        int n = f.kind == K_PAL4 ? 16 : 256;
        bi.h.clrUsed = (DWORD)n;
        for (int i = 0; i < n; i++) bi.colors[i] = 0;
    }
    return w32.CreateDIBSection(nullptr, &bi, 0, out_bits, nullptr, 0);
}
Storage *storage_new(const Fmt &f, DWORD w, DWORD h, bool align8 = false)
{
    LONG base_pitch = fmt_pitch(f, w);
    if (base_pitch <= 0) return nullptr;
    uint64_t pitch64 = (f.kind != K_BLOCK && align8) ? (((uint64_t)base_pitch + 7u) & ~7ull) : (uint64_t)base_pitch;
    uint64_t rows = fmt_rows(f, h);
    if (pitch64 > (uint64_t)INT32_MAX || (rows && pitch64 > 0x7FFFFFFFull / rows)) return nullptr;
    Storage *s = new (std::nothrow) Storage();
    if (!s) return nullptr;
    s->pitch = (LONG)pitch64;
    s->size = (size_t)(pitch64 * rows);
    if (f.dib && !kmt_format_for(f) && s->pitch == base_pitch) {
        void *bits = nullptr;
        s->bmp = make_dib(f, w, h, &bits);
        if (!s->bmp || !bits) { delete s; return nullptr; }
        s->bits = (uint8_t *)bits;   /* zeroed (anonymous memory) */
        return s;
    }
    s->bits = (uint8_t *)tt_heap_alloc(s->size ? s->size : 1, true);
    if (!s->bits) { delete s; return nullptr; }
    return s;
}
void storage_release(Storage *s)
{
    if (!s || --s->refs > 0) return;
    if (s->kmt) {
        if (s->dc && s->bmp && w32.D3DKMTDestroyDCFromMemory) {
            KmtDestroyDc kd = { s->dc, s->bmp };
            w32.D3DKMTDestroyDCFromMemory(&kd);
        }
    } else {
        if (s->dc) { w32.SelectObject(s->dc, s->old_bmp); w32.DeleteDC(s->dc); }
        if (s->bmp) w32.DeleteObject(s->bmp);
    }
    if ((!s->bmp || s->dib_bits || s->kmt) && !s->client) tt_heap_free(s->bits);
    delete s;
}
HDC storage_dc(Storage *s)
{
    if (!s->bmp) return nullptr;
    if (!s->dc) {
        s->dc = w32.CreateCompatibleDC(nullptr);
        if (s->dc) s->old_bmp = w32.SelectObject(s->dc, s->bmp);
    }
    return s->dc;
}

/* ---- interfaces (vtable order of ddraw.h) */

class SurfIface final : public ISurf {
public:
    Surface *s = nullptr;
    int ver = 0;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI qi_from(const GUID &iid, void **out, void *caller);
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI AddAttachedSurface(void *s) override;
    HRESULT WINAPI AddOverlayDirtyRect(RECT *) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI Blt(RECT *dr, void *src, RECT *sr, DWORD flags, DDBLTFX *fx) override;
    HRESULT WINAPI BltBatch(void *, DWORD, DWORD) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI BltFast(DWORD x, DWORD y, void *src, RECT *sr, DWORD flags) override;
    HRESULT WINAPI DeleteAttachedSurface(DWORD flags, void *s) override;
    HRESULT WINAPI EnumAttachedSurfaces(void *ctx, ENUMSURF cb) override;
    HRESULT WINAPI EnumOverlayZOrders(DWORD, void *, ENUMSURF) override { return DDERR_NOTAOVERLAYSURFACE; }
    HRESULT WINAPI Flip(void *target, DWORD flags) override;
    HRESULT WINAPI GetAttachedSurface(DDSCAPS2 *caps, void **out) override;
    HRESULT WINAPI GetBltStatus(DWORD flags) override;
    HRESULT WINAPI GetCaps(DDSCAPS2 *caps) override;
    HRESULT WINAPI GetClipper(void **out) override;
    HRESULT WINAPI GetColorKey(DWORD flags, DDCOLORKEY *key) override;
    HRESULT WINAPI GetDC(HDC *out) override;
    HRESULT WINAPI GetFlipStatus(DWORD flags) override;
    HRESULT WINAPI GetOverlayPosition(LONG *, LONG *) override { return DDERR_NOTAOVERLAYSURFACE; }
    HRESULT WINAPI GetPalette(void **out) override;
    HRESULT WINAPI GetPixelFormat(DDPIXELFORMAT *pf) override;
    HRESULT WINAPI GetSurfaceDesc(DDSD2 *d) override;
    HRESULT WINAPI Initialize(void *, DDSD2 *) override { return DDERR_ALREADYINITIALIZED; }
    HRESULT WINAPI TT_NOSP IsLost() override;
    HRESULT WINAPI Lock(RECT *r, DDSD2 *d, DWORD flags, HANDLE ev) override;
    HRESULT WINAPI ReleaseDC(HDC dc) override;
    HRESULT WINAPI Restore() override;
    HRESULT WINAPI SetClipper(void *c) override;
    HRESULT WINAPI SetColorKey(DWORD flags, DDCOLORKEY *key) override;
    HRESULT WINAPI SetOverlayPosition(LONG, LONG) override { return DDERR_NOTAOVERLAYSURFACE; }
    HRESULT WINAPI SetPalette(void *p) override;
    HRESULT WINAPI Unlock(void *r) override;
    HRESULT WINAPI UpdateOverlay(RECT *, void *, RECT *, DWORD, void *) override { return DDERR_NOTAOVERLAYSURFACE; }
    HRESULT WINAPI UpdateOverlayDisplay(DWORD) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI UpdateOverlayZOrder(DWORD, void *) override { return DDERR_NOTAOVERLAYSURFACE; }
    HRESULT WINAPI GetDDInterface(void **out) override;
    HRESULT WINAPI PageLock(DWORD) override { return DD_OK; }
    HRESULT WINAPI PageUnlock(DWORD) override { return DD_OK; }
    HRESULT WINAPI SetSurfaceDesc(DDSD2 *d, DWORD flags) override;
    HRESULT WINAPI SetPrivateData(const GUID &tag, void *data, DWORD size, DWORD flags) override;
    HRESULT WINAPI GetPrivateData(const GUID &tag, void *buf, DWORD *size) override;
    HRESULT WINAPI FreePrivateData(const GUID &tag) override;
    HRESULT WINAPI GetUniquenessValue(DWORD *v) override;
    HRESULT WINAPI ChangeUniquenessValue() override;
    HRESULT WINAPI SetPriority(DWORD p) override;
    HRESULT WINAPI GetPriority(DWORD *p) override;
    HRESULT WINAPI SetLOD(DWORD l) override;
    HRESULT WINAPI GetLOD(DWORD *l) override;
};
const int VERS[5] = { 1, 2, 3, 4, 7 };
int ver_index(int v) { return v == 7 ? 4 : v - 1; }

struct PrivData {
    GUID tag = {};
    std::unique_ptr<uint8_t[], decltype(&free)> data{ nullptr, free };
    size_t size = 0;
    tt::IUnknown *unk = nullptr;
};

/* Direct3D shells for d7vk ("Direct3D shells" below). */
bool from_wrapper(void *ret);
class Tex1Iface final : public ITex1 {
public:
    Surface *s = nullptr;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Initialize(A, A) override { return DDERR_ALREADYINITIALIZED; }
    HRESULT WINAPI GetHandle(A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI PaletteChanged(DWORD, DWORD) override { return DD_OK; }
    HRESULT WINAPI Load(void *src) override;
    HRESULT WINAPI Unload() override { return DD_OK; }
};
class Tex2Iface final : public ITex2 {
public:
    Surface *s = nullptr;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetHandle(A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI PaletteChanged(DWORD, DWORD) override { return DD_OK; }
    HRESULT WINAPI Load(void *src) override;
};

struct Surface {
    SurfIface ifs[5];
    SurfIface ex_inner_ifs[2];              /* inner ddraw tear-offs returned by ddrawex IDirectDraw4::GetSurfaceFromDC */
    DirectDraw *dd;
    int creator_ver = 1;                    /* IDirectDraw version that created this surface (for GetDDInterface) */
    int tex_ref_ver = 0;                    /* surface interface version whose refcount Tex1/Tex2 share */
    int dd_ref_ver = 0;                     /* 4 or 7: parent interface refcount held by this root surface */
    Surface *root;                  /* complex surfaces count references on the root of their chain */
    LONG refs = 1;
    LONG iface_refs[5] = {};        /* per-interface refcounts on root (IDirectDrawSurface 1/2/3/4/7) */
    DDSD2 desc = {};                /* dwSize unused; caps, size, format, colour keys */
    Fmt fmt = {};
    Storage *st = nullptr;
    std::vector<Surface *> attached;        /* GetAttachedSurface/EnumAttachedSurfaces order */
    std::vector<int> attached_ver;          /* 0: part of the complex surface (back buffer, mip level; no reference of its
                                             * own), else the interface version AddAttachedSurface came through (only
                                             * that version's DeleteAttachedSurface detaches it, as Windows) */
    std::vector<Surface *> chain;           /* root of a flip chain: front, back buffers */
    Palette *pal = nullptr;
    Clipper *clip = nullptr;
    bool locked = false, dc_out = false, lost = false, client_mem = false;
    bool created_frontbuffer = false;       /* standalone v1 surface created with DDSCAPS_FRONTBUFFER */
    bool created_backbuffer = false;        /* standalone v1 surface created with DDSCAPS_BACKBUFFER */
    DWORD lock_flags = 0;
    RECT lock_rect = {};
    DWORD uniq = 1, priority = 0, lod = 0;
    std::vector<PrivData> priv;
    std::vector<Surface *> parents;         /* surfaces it is explicitly attached to (a z-buffer may have several) */
    Tex1Iface tex1;                         /* IDirect3DTexture/2 for d7vk (references count on the surface) */
    Tex2Iface tex2;
    Surface *next_retired = nullptr;
    ~Surface();
};

/* Direct live-instance registries + CAS try_addref() owning pins (no raw vptr checks). */
static pthread_rwlock_t g_dd_live_lock = PTHREAD_RWLOCK_INITIALIZER;
template <class T>
struct LazyLiveTable {
    T *ptr = nullptr;
    static WINAPI __attribute__((noinline, cold)) T *init_cold(T **slot)
    {
        T *p = new (std::nothrow) T();
        if (!p) return nullptr;
        T *exp = nullptr;
        if (!__atomic_compare_exchange_n(slot, &exp, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            delete p;
            return exp;
        }
        return p;
    }
    __attribute__((always_inline)) T *get(bool create = false)
    {
        T *p = __atomic_load_n(&ptr, __ATOMIC_ACQUIRE);
        if (__builtin_expect(p != nullptr, 1)) return p;
        return create ? init_cold(&ptr) : nullptr;
    }
};
static LazyLiveTable<std::unordered_map<const void *, Surface *>> g_live_surfs;
static LazyLiveTable<std::unordered_map<const void *, Surface *>> g_live_texs;
static LazyLiveTable<std::unordered_set<const void *>> g_live_pals;
static LazyLiveTable<std::unordered_set<const void *>> g_live_clips;
static inline __attribute__((always_inline)) std::unordered_map<const void *, Surface *> *live_surfs(bool create = false) { return g_live_surfs.get(create); }
static inline __attribute__((always_inline)) std::unordered_map<const void *, Surface *> *live_texs(bool create = false) { return g_live_texs.get(create); }
static inline __attribute__((always_inline)) std::unordered_set<const void *> *live_pals(bool create = false) { return g_live_pals.get(create); }
static inline __attribute__((always_inline)) std::unordered_set<const void *> *live_clips(bool create = false) { return g_live_clips.get(create); }
template <class M, class K, class V>
static bool map_try_set(M &m, const K &k, V &&v)
{
    auto it = m.find(k);
    if (it != m.end()) { it->second = std::forward<V>(v); return true; }
    if (!tt::try_hash_insert_probe(m)) return false;
    m.emplace(k, std::forward<V>(v));
    return true;
}
template <class M, class K, class V>
static bool WINAPI __attribute__((noinline, cold)) map_try_insert_ms(M &m, const K &k, const V &v)
{
    if (!tt::try_hash_insert_probe(m)) return false;
    m.emplace(k, v);
    return true;
}
static void dd_free_guest_heap(void *p) { if (p) tt_heap_free(p); }
template <class T> struct GuestHeapBuf {
    T *p = nullptr;
    tt::UnwindUndo undo;
    [[gnu::always_inline]] GuestHeapBuf() : undo(nullptr, dd_free_guest_heap) {
        p = (T *)tt_heap_alloc(sizeof(T), true);
        if (p) undo.held(p);
    }
    [[gnu::always_inline]] ~GuestHeapBuf() {
        if (p) {
            undo.end();
            tt_heap_free(p);
        }
    }
    GuestHeapBuf(const GuestHeapBuf &) = delete;
    GuestHeapBuf &operator=(const GuestHeapBuf &) = delete;
};
static inline ULONG surf_release(Surface *s);
static bool surf_try_addref(Surface *s)
{
    Surface *r = __atomic_load_n(&s->root, __ATOMIC_ACQUIRE);
    LONG c = __atomic_load_n(&r->refs, __ATOMIC_ACQUIRE);
    while (c > 0) {
        if (__atomic_compare_exchange_n(&r->refs, &c, c + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return true;
    }
    return false;
}
struct SurfPin {
    Surface *p = nullptr;
    SurfPin() = default;
    explicit SurfPin(Surface *s) : p(s) {}
    SurfPin(const SurfPin &) = delete;
    SurfPin &operator=(const SurfPin &) = delete;
    SurfPin(SurfPin &&o) noexcept : p(o.p) { o.p = nullptr; }
    SurfPin &operator=(SurfPin &&o) noexcept { if (this != &o) { reset(); p = o.p; o.p = nullptr; } return *this; }
    __attribute__((always_inline)) ~SurfPin() { reset(); }
    __attribute__((always_inline)) void reset() { if (p) { Surface *q = p; p = nullptr; surf_release(q); } }
    Surface *get() const { return p; }
    Surface *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};
static bool surface_reg(Surface *s)
{
    tt::SysvScopedWrLock l(g_dd_live_lock);
    auto *sm = live_surfs(true);
    auto *tm = live_texs(true);
    if (!sm || !tm) return false;
    const void *skeys[7] = {
        static_cast<const ISurf *>(&s->ifs[0]), static_cast<const ISurf *>(&s->ifs[1]),
        static_cast<const ISurf *>(&s->ifs[2]), static_cast<const ISurf *>(&s->ifs[3]),
        static_cast<const ISurf *>(&s->ifs[4]),
        static_cast<const ISurf *>(&s->ex_inner_ifs[0]), static_cast<const ISurf *>(&s->ex_inner_ifs[1]),
    };
    const void *tkeys[2] = { static_cast<const ITex1 *>(&s->tex1), static_cast<const ITex2 *>(&s->tex2) };
    size_t si = 0, ti = 0;
    for (; si < 7; si++) {
        if (!tt::try_hash_insert_probe(*sm)) goto fail;
        sm->emplace(skeys[si], s);
    }
    for (; ti < 2; ti++) {
        if (!tt::try_hash_insert_probe(*tm)) goto fail;
        tm->emplace(tkeys[ti], s);
    }
    return true;
fail:
    for (size_t i = 0; i < si; i++) sm->erase(skeys[i]);
    for (size_t i = 0; i < ti; i++) tm->erase(tkeys[i]);
    return false;
}
static void surface_unreg(Surface *s)
{
    tt::SysvScopedWrLock l(g_dd_live_lock);
    if (auto *sm = live_surfs()) {
        for (int i = 0; i < 5; i++) sm->erase(static_cast<const ISurf *>(&s->ifs[i]));
        sm->erase(static_cast<const ISurf *>(&s->ex_inner_ifs[0]));
        sm->erase(static_cast<const ISurf *>(&s->ex_inner_ifs[1]));
    }
    if (auto *tm = live_texs()) {
        tm->erase(static_cast<const ITex1 *>(&s->tex1));
        tm->erase(static_cast<const ITex2 *>(&s->tex2));
    }
}
Surface::~Surface()
{
    surface_unreg(this);
}
static Surface * WINAPI TT_NOSP __attribute__((noinline)) to_surface_raw(void *p)
{
    tt::ScopedRdLock l(g_dd_live_lock);
    auto *m = live_surfs();
    if (!m) return nullptr;
    auto it = m->find(p);
    if (it == m->end() || !surf_try_addref(it->second)) return nullptr;
    return it->second;
}
static inline __attribute__((always_inline)) SurfPin to_surface(void *p)
{
    return p ? SurfPin(to_surface_raw(p)) : SurfPin{};
}
void *surf_iface(Surface *s, int ver) { return static_cast<ISurf *>(&s->ifs[ver_index(ver)]); }

/* palette versions from one counter: a DIB's colour table names the palette state it has (bug: two palettes both at
 * version 1 compared equal, a surface that switched palettes kept the old colours) */
unsigned g_pal_version;
unsigned next_pal_version()
{
    unsigned v;
    while (!(v = __atomic_add_fetch(&g_pal_version, 1, __ATOMIC_RELAXED))) {}
    return v;
}
struct Palette final : public IPal {
    LONG refs = 1;
    DirectDraw *dd = nullptr;
    int dd_ref_ver = 0;
    DWORD flags = 0;
    int count = 0;
    PALETTEENTRY e[256] = {};
    unsigned version = next_pal_version();
    Palette() = default;
    bool publish()
    {
        tt::SysvScopedWrLock l(g_dd_live_lock);
        auto *s = live_pals(true);
        if (!s || !tt::try_hash_insert_probe(*s)) return false;
        s->insert(static_cast<const IPal *>(this));
        return true;
    }
    void unpublish() { tt::SysvScopedWrLock l(g_dd_live_lock); if (auto *s = live_pals()) s->erase(static_cast<const IPal *>(this)); }
    ~Palette() { unpublish(); }
    bool try_addref()
    {
        LONG c = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (c > 0) {
            if (__atomic_compare_exchange_n(&refs, &c, c + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetCaps(DWORD *caps) override;
    HRESULT WINAPI GetEntries(DWORD flags, DWORD base, DWORD n, PALETTEENTRY *e) override;
    HRESULT WINAPI Initialize(void *, DWORD, PALETTEENTRY *) override { return DDERR_ALREADYINITIALIZED; }
    HRESULT WINAPI SetEntries(DWORD flags, DWORD base, DWORD n, PALETTEENTRY *e) override;
};
struct PalPin {
    Palette *p = nullptr;
    PalPin() = default;
    explicit PalPin(Palette *x) : p(x) {}
    PalPin(const PalPin &) = delete;
    PalPin &operator=(const PalPin &) = delete;
    PalPin(PalPin &&o) noexcept : p(o.p) { o.p = nullptr; }
    PalPin &operator=(PalPin &&o) noexcept { if (this != &o) { reset(); p = o.p; o.p = nullptr; } return *this; }
    ~PalPin() { reset(); }
    void reset() { if (p) { Palette *q = p; p = nullptr; q->Release(); } }
    Palette *detach() { Palette *r = p; p = nullptr; return r; }
    Palette *get() const { return p; }
    Palette *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};
static Palette * WINAPI TT_NOSP __attribute__((noinline)) to_palette_raw(void *p)
{
    tt::ScopedRdLock l(g_dd_live_lock);
    auto *s = live_pals();
    if (!s || !s->count(p)) return nullptr;
    Palette *pal = static_cast<Palette *>(static_cast<IPal *>(p));
    return pal->try_addref() ? pal : nullptr;
}
static inline __attribute__((always_inline)) PalPin to_palette(void *p)
{
    return p ? PalPin(to_palette_raw(p)) : PalPin{};
}

struct Clipper final : public IClip {
    LONG refs = 1;
    void *orig_vptr = nullptr;
    HWND hwnd = nullptr;
    bool initialized = true;
    std::vector<RECT> rects;
    bool has_list = false;
    Clipper() = default;
    bool publish()
    {
        tt::SysvScopedWrLock l(g_dd_live_lock);
        auto *s = live_clips(true);
        if (!s || !tt::try_hash_insert_probe(*s)) return false;
        s->insert(static_cast<const IClip *>(this));
        return true;
    }
    void unpublish() { tt::SysvScopedWrLock l(g_dd_live_lock); if (auto *s = live_clips()) s->erase(static_cast<const IClip *>(this)); }
    ~Clipper() { unpublish(); }
    bool try_addref()
    {
        LONG c = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (c > 0) {
            if (__atomic_compare_exchange_n(&refs, &c, c + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetClipList(RECT *r, void *rgn, DWORD *size) override;
    HRESULT WINAPI GetHWnd(HWND *out) override;
    HRESULT WINAPI Initialize(void *dd, DWORD flags) override;
    HRESULT WINAPI IsClipListChanged(BOOL *changed) override;
    HRESULT WINAPI SetClipList(void *rgn, DWORD flags) override;
    HRESULT WINAPI SetHWnd(DWORD flags, HWND h) override;
    /* the clip rectangles in screen coordinates (hwnd: its client area); false: no list at all */
    bool clip_rects(std::vector<RECT> &out, bool *oom = nullptr) const;
};
struct ClipPin {
    Clipper *p = nullptr;
    ClipPin() = default;
    explicit ClipPin(Clipper *x) : p(x) {}
    ClipPin(const ClipPin &) = delete;
    ClipPin &operator=(const ClipPin &) = delete;
    ClipPin(ClipPin &&o) noexcept : p(o.p) { o.p = nullptr; }
    ClipPin &operator=(ClipPin &&o) noexcept { if (this != &o) { reset(); p = o.p; o.p = nullptr; } return *this; }
    ~ClipPin() { reset(); }
    void reset() { if (p) { Clipper *q = p; p = nullptr; q->Release(); } }
    Clipper *detach() { Clipper *r = p; p = nullptr; return r; }
    Clipper *get() const { return p; }
    Clipper *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};
WINAPI TT_NOSP bool clipper_valid(const Clipper *c)
{
    if (!c) return false;
    tt::ScopedRdLock l(g_dd_live_lock);
    auto *s = live_clips();
    return s && s->count(static_cast<const IClip *>(c)) != 0;
}
static Clipper * WINAPI TT_NOSP __attribute__((noinline)) to_clipper_raw(void *p)
{
    tt::ScopedRdLock l(g_dd_live_lock);
    auto *s = live_clips();
    if (!s || !s->count(p)) return nullptr;
    Clipper *cl = static_cast<Clipper *>(static_cast<IClip *>(p));
    return cl->try_addref() ? cl : nullptr;
}
static inline __attribute__((always_inline)) ClipPin to_clipper(void *p)
{
    return p ? ClipPin(to_clipper_raw(p)) : ClipPin{};
}

template <class B> class DDImpl : public B {
public:
    DirectDraw *d = nullptr;
    int ver = 0;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI qi_from(const GUID &iid, void **out, void *caller);
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Compact() override { return DD_OK; }
    HRESULT WINAPI CreateClipper(DWORD flags, void **out, void *outer) override;
    HRESULT WINAPI CreatePalette(DWORD flags, PALETTEENTRY *e, void **out, void *outer) override;
    HRESULT WINAPI CreateSurface(DDSD2 *d, void **out, void *outer) override;
    HRESULT WINAPI DuplicateSurface(void *s, void **out) override;
    HRESULT WINAPI EnumDisplayModes(DWORD flags, DDSD2 *d, void *ctx, ENUMMODES1 cb) override;
    HRESULT WINAPI EnumSurfaces(DWORD flags, DDSD2 *d, void *ctx, ENUMSURF cb) override;
    HRESULT WINAPI FlipToGDISurface() override;
    HRESULT WINAPI GetCaps(DDCAPS *hal, DDCAPS *hel) override;
    HRESULT WINAPI GetDisplayMode(DDSD2 *d) override;
    HRESULT WINAPI GetFourCCCodes(DWORD *n, DWORD *codes) override;
    HRESULT WINAPI GetGDISurface(void **out) override;
    HRESULT WINAPI GetMonitorFrequency(DWORD *f) override;
    HRESULT WINAPI TT_NOSP GetScanLine(DWORD *l) override;
    HRESULT WINAPI TT_NOSP GetVerticalBlankStatus(BOOL *b) override;
    HRESULT WINAPI Initialize(GUID *g) override;
    HRESULT WINAPI RestoreDisplayMode() override;
    HRESULT WINAPI SetCooperativeLevel(HWND h, DWORD flags) override;
    HRESULT WINAPI WaitForVerticalBlank(DWORD flags, HANDLE ev) override;
    HRESULT set_coop(HWND h, DWORD flags, struct WinOps &ops, bool &need_dev);
};
class DD1Iface final : public DDImpl<IDD1> {
public:
    HRESULT WINAPI SetDisplayMode(DWORD w, DWORD h, DWORD bpp) override;
};
class DD7Iface final : public DDImpl<IDD7> {
public:
    HRESULT WINAPI SetDisplayMode(DWORD w, DWORD h, DWORD bpp, DWORD rate, DWORD flags) override;
    HRESULT WINAPI GetAvailableVidMem(DDSCAPS2 *caps, DWORD *total, DWORD *free) override;
    HRESULT WINAPI GetSurfaceFromDC(HDC dc, void **out) override;
    HRESULT WINAPI RestoreAllSurfaces() override;
    HRESULT WINAPI TestCooperativeLevel() override;
    HRESULT WINAPI GetDeviceIdentifier(DDDEVICEIDENTIFIER2 *id, DWORD flags) override;
    HRESULT WINAPI StartModeTest(SIZE *, DWORD, DWORD) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI EvaluateMode(DWORD, DWORD *) override { return DDERR_UNSUPPORTED; }
};

class D3D1Iface final : public ID3D1 {
public:
    DirectDraw *d = nullptr;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Initialize(A) override { return DDERR_ALREADYINITIALIZED; }
    HRESULT WINAPI EnumDevices(A cb, A ctx) override;
    HRESULT WINAPI CreateLight(A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI CreateMaterial(A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI CreateViewport(A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI FindDevice(A search, A result) override;
};
class D3D2Iface final : public ID3D2 {
public:
    DirectDraw *d = nullptr;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI EnumDevices(A cb, A ctx) override;
    HRESULT WINAPI CreateLight(A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI CreateMaterial(A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI CreateViewport(A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI FindDevice(A search, A result) override;
    HRESULT WINAPI CreateDevice(A, A, void **out) override { if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr; return E_NOINTERFACE; }
};
/* both share the DirectDraw object's reference count (as Windows' IDirect3D7 shares IDirectDraw7's) */
class D3D3Iface final : public ID3D3 {
public:
    DirectDraw *d = nullptr;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI EnumDevices(A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI CreateLight(A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI CreateMaterial(A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI CreateViewport(A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI FindDevice(A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI CreateDevice(A, A, void **out, A) override { if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr; return DDERR_UNSUPPORTED; }
    HRESULT WINAPI CreateVertexBuffer(A, void **out, A, A) override { if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr; return DDERR_UNSUPPORTED; }
    HRESULT WINAPI EnumZBufferFormats(A, A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI EvictManagedTextures() override { return DD_OK; }   /* nothing is managed here */
};
class D3D7Iface final : public ID3D7 {
public:
    DirectDraw *d = nullptr;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI EnumDevices(A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI CreateDevice(const GUID &clsid, void *surface, void **out) override;
    HRESULT WINAPI CreateVertexBuffer(A, A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI EnumZBufferFormats(A, A, A) override { return DDERR_UNSUPPORTED; }
    HRESULT WINAPI EvictManagedTextures() override { return DD_OK; }
};

struct DirectDraw {
    DD1Iface i1;
    DD7Iface i2, i3, i4, i7;        /* i3: IDirectDraw3 (IDirectDraw2 + GetSurfaceFromDC), ddrawex's objects only */
    D3D1Iface d3d1;
    D3D2Iface d3d2;
    D3D3Iface d3d3;
    D3D7Iface d3d7;
    LONG refs = 1;                  /* total application references across all interfaces */
    LONG ref1 = 0, ref2 = 0, ref3 = 0, ref4 = 0, ref7 = 0;
    LONG internal = 1;              /* + objects that point here; the application's references count as one */
    bool initialized = true;
    bool ex = false;                /* made by ddrawex's IDirectDrawFactory: answers IDirectDraw3 */
    bool is_dd7 = false;            /* created via DirectDrawCreateEx / CLSID_DirectDraw7 */
    bool emulation_only = false;    /* created with DDCREATE_EMULATIONONLY */
    bool hardware_only = false;     /* created with DDCREATE_HARDWAREONLY */
    int d3d_ref_ver = 0;            /* DD interface version whose refcount D3D1-3 share */
    HWND hwnd = nullptr;            /* SetCooperativeLevel's window */
    HWND focus_hwnd = nullptr;      /* DDSCL_SETFOCUSWINDOW window */
    HWND device_hwnd = nullptr;     /* DirectDrawDeviceWnd created by DDSCL_CREATEDEVICEWINDOW */
    HDC device_dc = nullptr;        /* cached screen DC returned by export GetSurfaceFromDC */
    DWORD coop = 0;
    bool mode_set = false;          /* this object called SetDisplayMode */
    bool mode_suspended = false;    /* mode temporarily restored to desktop on focus loss */
    bool ddraw1_coop = false;       /* IDirectDraw1::SetCooperativeLevel succeeded -> don't restore mode on NORMAL */
    bool in_set_coop = false;       /* recursion guard for WM_ACTIVATEAPP during SetCooperativeLevel */
    DWORD saved_w = 0, saved_h = 0, saved_bpp = 0, saved_rate = 0;
    bool win_saved = false;         /* exclusive window was configured (subclass / topmost / clip) */
    LONG saved_style = 0, saved_exstyle = 0;
    RECT saved_rect = {};
    Surface *primary = nullptr;
    Surface *gdi_surface = nullptr;
    std::vector<Surface *> surfaces;
    /* presents of writes to the primary: pending damage (primary coordinates), last present */
    RECT pending = {};
    int64_t last_present = 0, last_flip = 0;
    DirectDraw *next_retired = nullptr;
};
DirectDraw *g_exclusive;       /* the DirectDraw object in exclusive mode */
void *dd_iface(DirectDraw *d, int ver)
{
    switch (ver) {
    case 1: return static_cast<IDD1 *>(&d->i1);
    case 2: return static_cast<IDD7 *>(&d->i2);
    case 3: return static_cast<IDD7 *>(&d->i3);
    case 4: return static_cast<IDD7 *>(&d->i4);
    default: return static_cast<IDD7 *>(&d->i7);
    }
}

/* ------------------------------------------------------------------ display modes */

struct Mode { DWORD w, h; };
/* SJ-WSI-08: Resolve the active monitor for a DirectDraw window instead of hardcoding monitor 0. */
static WINAPI __attribute__((noinline, cold)) int dd_monitor_hwnd_multi_ms(HWND h, int nmon)
{
    if (h) {
        tt_window *w = tt_window_get(h), *slow = w;
        bool step = false;
        while (w && !__atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) && w->parent) {
            w = tt_window_get(w->parent);
            if (step && slow && slow->parent) slow = tt_window_get(slow->parent);
            step = !step;
            if (w && w == slow) break;
        }
        if (w) {
            struct tt_wl_window *wl = __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE);
            int i = wl ? tt_wl_window_monitor(wl) : -1;
            if (i < 0 && w->fullscreen) i = w->fs_monitor;
            if (i >= 0 && i < nmon) return i;
            RECT r = tt_rect_load(&w->rect);
            LONG cx = r.left + (r.right - r.left) / 2;
            LONG cy = r.top + (r.bottom - r.top) / 2;
            for (int k = 0; k < nmon; k++) {
                RECT mr = tt_user_monitor_rect(k);
                if (cx >= mr.left && cx < mr.right && cy >= mr.top && cy < mr.bottom) return k;
            }
        }
    }
    int f = tt_wl_focus_monitor();
    return (f >= 0 && f < nmon) ? f : 0;
}
static WINAPI TT_NOSP __attribute__((noinline, noipa)) int dd_monitor_hwnd(HWND h)
{
    int nmon = tt_wl_monitor_count();
    if (__builtin_expect(nmon <= 1, 1)) return 0;
    return dd_monitor_hwnd_multi_ms(h, nmon);
}
static WINAPI TT_NOSP __attribute__((noinline, noipa)) int dd_monitor(const DirectDraw *d)
{
    HWND h = d ? d->hwnd : nullptr;
    if (d && !(d->coop & DDSCL_EXCLUSIVE) && !h && d->primary && d->primary->clip && d->primary->clip->hwnd)
        h = d->primary->clip->hwnd;
    return dd_monitor_hwnd(h);
}
DWORD native_w() { int w = 0, h = 0; tt_user_monitor_native_size(0, &w, &h); return (DWORD)(w > 0 ? w : 1920); }
DWORD native_h() { int w = 0, h = 0; tt_user_monitor_native_size(0, &w, &h); return (DWORD)(h > 0 ? h : 1080); }
DWORD refresh_hz(int mon = 0) { tt_monitor *m = tt_wl_monitor(mon); DWORD r = (DWORD)((m->refresh_mhz + 500) / 1000); return r ? r : 60; }
/* user32's emulated modes plus the low resolutions DirectDraw games ask for, all no larger than the output */
std::vector<Mode> mode_list()
{
    w32_load();
    std::vector<Mode> v;
    DWORD nw = native_w(), nh = native_h();
    static const Mode low[] = { { 320, 200 }, { 320, 240 }, { 400, 300 }, { 512, 384 }, { 640, 400 }, { 640, 480 }, { 800, 600 } };
    for (const Mode &m : low) {
        if (m.w <= nw && m.h <= nh && tt::try_vec_grow(v, v.size() + 1u)) v.push_back(m);
    }
    tt::GuestScratch<DEVMODEW_> dm;
    if (dm && w32.EnumDisplaySettingsW) {
        for (DWORD i = 0; i < 64; i++) {
            memset(dm.get(), 0, sizeof(DEVMODEW_)); dm->dmSize = sizeof(DEVMODEW_);
            if (!w32.EnumDisplaySettingsW(nullptr, i, dm.get())) break;
            if (!tt::try_vec_grow(v, v.size() + 1u)) break;
            v.push_back({ dm->dmPelsWidth, dm->dmPelsHeight });
        }
    }
    if (tt::try_vec_grow(v, v.size() + 1u)) v.push_back({ nw, nh });
    std::sort(v.begin(), v.end(), [](const Mode &a, const Mode &b) { return a.w != b.w ? a.w < b.w : a.h < b.h; });
    v.erase(std::unique(v.begin(), v.end(), [](const Mode &a, const Mode &b) { return a.w == b.w && a.h == b.h; }), v.end());
    return v;
}
/* the display mode SetDisplayMode set: one per process, as the mode is the display's on Windows (every DirectDraw
 * object sees it; user32 reports it, colour depth included, to this process only) */
struct { bool set; DWORD w, h, bpp, rate; } g_mode;
ULONG g_disp_uniq = 0;
struct { ULONG uniq; DWORD w, h, bpp; } g_desk_mode_cache;
int g_applying_mode = 0;
extern std::vector<DirectDraw *> g_ddraws;
void lose_all_surfaces();
/* detect an external ChangeDisplaySettings (via GdiEntry13 display uniqueness); returns true if mode changed */
static WINAPI __attribute__((noinline, cold, noipa)) bool sync_display_mode_changed_ms(ULONG u)
{
    g_disp_uniq = u;
    g_desk_mode_cache.uniq = 0;
    g_mode.set = false;
    lose_all_surfaces();
    return true;
}
static WINAPI TT_NOSP __attribute__((noinline, noipa)) bool sync_display_mode_locked()
{
    if (g_applying_mode > 0) return false;
    w32_load();
    ULONG u = w32.GdiEntry13 ? w32.GdiEntry13() : 0;
    if (!u) return false;
    if (!g_disp_uniq) { g_disp_uniq = u; return false; }
    if (__builtin_expect(u == g_disp_uniq, 1)) return false;
    return sync_display_mode_changed_ms(u);
}
static WINAPI __attribute__((noinline, cold, noipa)) void current_mode_query_ms(DWORD *w, DWORD *h, DWORD *bpp)
{
    tt::GuestScratch<DEVMODEW_> dm;
    if (dm && w32.EnumDisplaySettingsW) {
        dm->dmSize = sizeof(DEVMODEW_);
        if (w32.EnumDisplaySettingsW(nullptr, (DWORD)-1 /* ENUM_CURRENT_SETTINGS */, dm.get()) && dm->dmPelsWidth && dm->dmPelsHeight) {
            DWORD qw = dm->dmPelsWidth, qh = dm->dmPelsHeight, qb = dm->dmBitsPerPel ? dm->dmBitsPerPel : 32;
            *w = qw; *h = qh; *bpp = qb;
            if (g_applying_mode == 0 && g_disp_uniq) {
                g_desk_mode_cache.uniq = g_disp_uniq;
                g_desk_mode_cache.w = qw;
                g_desk_mode_cache.h = qh;
                g_desk_mode_cache.bpp = qb;
            }
            return;
        }
    }
    *w = (DWORD)w32.GetSystemMetrics(0 /* SM_CXSCREEN */); *h = (DWORD)w32.GetSystemMetrics(1 /* SM_CYSCREEN */);
    *bpp = 32;
}
/* the mode the application sees now */
WINAPI TT_NOSP __attribute__((noinline, noipa)) void current_mode(DirectDraw *, DWORD *w, DWORD *h, DWORD *bpp)
{
    w32_load();
    sync_display_mode_locked();
    if (g_mode.set) { *w = g_mode.w; *h = g_mode.h; *bpp = g_mode.bpp; return; }
    if (__builtin_expect(g_applying_mode == 0 && g_disp_uniq && g_desk_mode_cache.uniq == g_disp_uniq &&
                         g_desk_mode_cache.w && g_desk_mode_cache.h, 1)) {
        *w = g_desk_mode_cache.w; *h = g_desk_mode_cache.h; *bpp = g_desk_mode_cache.bpp;
        return;
    }
    current_mode_query_ms(w, h, bpp);
}
static void apply_mode_undo_cb(void *p)
{
    if (!p) return;
    PlainDdLock g(&g_lock);
    if (g_applying_mode > 0) g_applying_mode--;
}
bool apply_mode(DWORD w, DWORD h, DWORD bpp)   /* user32's emulation (0 width: the native mode); call OUTSIDE g_lock */
{
    tt::GuestScratch<DEVMODEW_> dm;
    if (w) {
        if (!dm) return false;
        dm->dmSize = sizeof(DEVMODEW_);
        dm->dmFields = 0x40000 | 0x80000 | 0x100000;   /* DM_BITSPERPEL | DM_PELSWIDTH | DM_PELSHEIGHT */
        dm->dmPelsWidth = w; dm->dmPelsHeight = h; dm->dmBitsPerPel = bpp;
    }
    tt::UnwindUndo mode_undo((void *)nullptr, apply_mode_undo_cb, /*at_end=*/true);
    {
        Guard g;
        g_applying_mode++;
        g_desk_mode_cache.uniq = 0;
        mode_undo.held((void *)1);
    }
    bool ok = w32.ChangeDisplaySettingsExW(nullptr, w ? dm.get() : nullptr, nullptr, w ? 4 /* CDS_FULLSCREEN */ : 0, nullptr) == 0;
    {
        ULONG u = (ok && w32.GdiEntry13) ? w32.GdiEntry13() : 0;
        Guard g;
        if (ok && u) g_disp_uniq = u;
        if (g_applying_mode > 0) g_applying_mode--;
        mode_undo.end();
    }
    return ok;
}
/* drain a queued WM_DISPLAYCHANGE on h (optionally delivering it synchronously) -- call OUTSIDE g_lock */
void deliver_or_drain_display_change(HWND h, bool send_sync, DWORD w, DWORD h_px, DWORD bpp)
{
    if (!h || !w32.IsWindow || !w32.IsWindow(h)) return;
    struct { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; POINT pt; } msg{};
    if (w32.PeekMessageW && w32.GetWindowThreadProcessId && w32.GetCurrentThreadId &&
        w32.GetWindowThreadProcessId(h, nullptr) == w32.GetCurrentThreadId()) {
        while (tt_user_take_msg(&msg, h, 0x7E /* WM_DISPLAYCHANGE */, 0x7E)) {}
    }
    if (send_sync && w32.SendMessageW)
        w32.SendMessageW(h, 0x7E /* WM_DISPLAYCHANGE */, (WPARAM)bpp, (LPARAM)((h_px << 16) | (w & 0xFFFF)));
}

/* exclusive mode window subclassing & sizing (Windows 11 parity):
 * DirectDraw subclasses the exclusive window (GWLP_WNDPROC), never strips WS_CAPTION/WS_THICKFRAME
 * or WS_EX_WINDOWEDGE, resizes to the fullscreen rect, sets WS_EX_TOPMOST/WS_VISIBLE when foreground,
 * restores the display mode & minimizes on focus loss, and re-applies topmost via a 1.5s timer. */
enum { GWL_STYLE_ = -16, GWL_EXSTYLE_ = -20, GWLP_WNDPROC_ = -4,
       WS_MAXIMIZE_ = 0x01000000, WS_VISIBLE_ = 0x10000000, WS_MINIMIZE_ = 0x20000000, WS_EX_TOPMOST_ = 0x8,
       SWP_NOSIZE_ = 0x1, SWP_NOMOVE_ = 0x2, SWP_NOZORDER_ = 0x4, SWP_NOACTIVATE_ = 0x10,
       SWP_FRAMECHANGED_ = 0x20, SWP_SHOWWINDOW_ = 0x40, SWP_STATECHANGED_ = 0x8000,
       DDRAW_TOPMOST_TIMER_ = 0x44445257u };

struct SubclassEntry {
    HWND hwnd = nullptr;
    LONG_PTR orig = 0;
    bool ansi = false;
    DirectDraw *dd = nullptr;
    bool active = false;
    bool timer_on = false;
    bool in_focus_change = false;
    uint32_t wp_changing_seq = 0;
};
std::vector<SubclassEntry> g_subclasses;

static SubclassEntry *find_subclass_locked(HWND h)
{
    for (auto &e : g_subclasses) if (e.hwnd == h) return &e;
    return nullptr;
}

static void subclass_scrub_dd_locked(DirectDraw *d)
{
    for (auto &e : g_subclasses)
        if (e.dd == d) { e.dd = nullptr; e.active = false; }
}

static void clear_focus_change_cb(void *vh)
{
    if (!vh) return;
    PlainDdLock g(&g_lock);
    if (SubclassEntry *e = find_subclass_locked((HWND)vh)) e->in_focus_change = false;
}

static LRESULT WINAPI ddraw_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    LONG_PTR orig = 0;
    bool found = false;
    bool ansi = false;
    bool active = false;
    bool no_win_chg = false;
    {
        Guard g;
        SubclassEntry *e = find_subclass_locked(h);
        if (e) {
            found = true;
            orig = e->orig;
            ansi = e->ansi;
            active = e->active && e->dd && (e->dd->coop & DDSCL_EXCLUSIVE);
            no_win_chg = e->dd && (e->dd->coop & DDSCL_NOWINDOWCHANGES);
            if (msg == 0x82 /* WM_NCDESTROY */) {
                g_subclasses.erase(g_subclasses.begin() + (e - g_subclasses.data()));
            }
        }
    }
    if (!found)
        return w32.DefWindowProcW ? ((LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))w32.DefWindowProcW)(h, msg, wp, lp) : 0;
    auto call_orig = [&](UINT m, WPARAM w, LPARAM l) -> LRESULT {
        if (!orig) return 0;
        return ansi ? (w32.CallWindowProcA ? w32.CallWindowProcA((void *)orig, h, m, w, l) : 0)
                    : (w32.CallWindowProcW ? w32.CallWindowProcW((void *)orig, h, m, w, l) : 0);
    };

    if (msg == 0x113 /* WM_TIMER */ && wp == DDRAW_TOPMOST_TIMER_) {
        if (active && !no_win_chg && w32.GetWindowLongW && w32.SetWindowPos) {
            LONG ex = w32.GetWindowLongW(h, GWL_EXSTYLE_);
            if (!(ex & WS_EX_TOPMOST_))
                w32.SetWindowPos(h, (HWND)(intptr_t)-1 /* HWND_TOPMOST */, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_ | SWP_NOACTIVATE_);
        }
        return 0;
    }

    if (msg == 0x7E /* WM_DISPLAYCHANGE */) {
        if (active && !no_win_chg && w32.SetWindowPos) {
            int nw = (int)(uint16_t)(lp & 0xFFFF), nh = (int)(uint16_t)((lp >> 16) & 0xFFFF);
            if (nw > 0 && nh > 0)
                w32.SetWindowPos(h, nullptr, 0, 0, nw, nh, SWP_NOZORDER_ | SWP_NOACTIVATE_);
        }
        return call_orig(msg, wp, lp);
    }

    if (msg == 0x06 /* WM_ACTIVATE */) {
        LRESULT res = call_orig(msg, wp, lp);
        if (active && !no_win_chg) {
            WORD state = (WORD)(wp & 0xFFFF);
            if (state == 0 /* WA_INACTIVE */) {
                bool restore_now = false;
                DWORD dw = 0, dh = 0, dbpp = 32;
                {
                    Guard g;
                    SubclassEntry *e = find_subclass_locked(h);
                    if (e && e->active && e->dd && (e->dd->coop & DDSCL_EXCLUSIVE)) {
                        DirectDraw *dd = e->dd;
                        for (Surface *s : dd->surfaces)
                            if (s->desc.caps.dwCaps & DDSCAPS_VIDEOMEMORY) s->lost = true;
                        if (dd->mode_set && !dd->mode_suspended) {
                            dd->mode_suspended = true;
                            g_mode.set = false;
                            dw = native_w(); dh = native_h(); dbpp = 32;
                            restore_now = true;
                        }
                    }
                }
                if (restore_now) {
                    apply_mode(0, 0, 0);
                    if (w32.SetWindowPos) w32.SetWindowPos(h, nullptr, 0, 0, (int)dw, (int)dh, SWP_NOZORDER_ | SWP_NOACTIVATE_);
                    deliver_or_drain_display_change(h, true, dw, dh, dbpp);
                }
            } else if (!((wp >> 16) & 0xFFFF)) {
                /* Window activated (not minimized): restore fullscreen rect if resized while exclusive */
                bool do_resize = false;
                DWORD sw = 0, sh = 0, sbpp = 32;
                tt::UnwindUndo fc_undo(nullptr, clear_focus_change_cb, /*at_end=*/true);
                {
                    Guard g;
                    SubclassEntry *e = find_subclass_locked(h);
                    if (e && e->active && e->dd && (e->dd->coop & DDSCL_EXCLUSIVE) && !e->in_focus_change) {
                        current_mode(e->dd, &sw, &sh, &sbpp);
                        RECT cur = {};
                        if (sw && sh && (!w32.GetWindowRect || !w32.GetWindowRect(h, &cur) ||
                                         cur.left != 0 || cur.top != 0 || cur.right != (LONG)sw || cur.bottom != (LONG)sh)) {
                            e->in_focus_change = true;
                            fc_undo.held((void *)h);
                            do_resize = true;
                        }
                    }
                }
                if (do_resize) {
                    if (w32.SetWindowPos) w32.SetWindowPos(h, nullptr, 0, 0, (int)sw, (int)sh, SWP_NOZORDER_ | SWP_NOACTIVATE_);
                    Guard g;
                    if (SubclassEntry *e = find_subclass_locked(h)) e->in_focus_change = false;
                    fc_undo.end();
                }
            }
        }
        return res;
    }

    if (msg == 0x08 /* WM_KILLFOCUS */) {
        LRESULT res = call_orig(msg, wp, lp);
        if (active && !no_win_chg) {
            bool do_min = false;
            tt::UnwindUndo fc_undo(nullptr, clear_focus_change_cb, /*at_end=*/true);
            {
                Guard g;
                if (SubclassEntry *e = find_subclass_locked(h)) {
                    if (e->active && e->dd && (e->dd->coop & DDSCL_EXCLUSIVE) && !e->in_focus_change &&
                        w32.GetWindowLongW && (w32.GetWindowLongW(h, GWL_STYLE_) & WS_VISIBLE_) &&
                        (!w32.IsIconic || !w32.IsIconic(h))) {
                        e->in_focus_change = true;
                        fc_undo.held((void *)h);
                        do_min = true;
                    }
                }
            }
            if (do_min) {
                if (w32.ShowWindow) w32.ShowWindow(h, 2 /* SW_SHOWMINIMIZED */);
                call_orig(0x1C /* WM_ACTIVATEAPP */, 0, 0);
                Guard g;
                if (SubclassEntry *e = find_subclass_locked(h)) e->in_focus_change = false;
                fc_undo.end();
            }
        }
        return res;
    }

    if (msg == 0x1C /* WM_ACTIVATEAPP */) {
        if (active && !no_win_chg) {
            if (!wp) {
                /* Focus lost: minimize visible exclusive window if not already minimized by WM_KILLFOCUS */
                bool do_min = false;
                tt::UnwindUndo fc_undo(nullptr, clear_focus_change_cb, /*at_end=*/true);
                {
                    Guard g;
                    if (SubclassEntry *e = find_subclass_locked(h)) {
                        if (e->active && e->dd && (e->dd->coop & DDSCL_EXCLUSIVE) && !e->in_focus_change &&
                            w32.GetWindowLongW && (w32.GetWindowLongW(h, GWL_STYLE_) & WS_VISIBLE_) &&
                            (!w32.IsIconic || !w32.IsIconic(h))) {
                            e->in_focus_change = true;
                            fc_undo.held((void *)h);
                            do_min = true;
                        }
                    }
                }
                if (do_min) {
                    if (w32.ShowWindow) w32.ShowWindow(h, 2 /* SW_SHOWMINIMIZED */);
                    Guard g;
                    if (SubclassEntry *e = find_subclass_locked(h)) e->in_focus_change = false;
                    fc_undo.end();
                }
                return call_orig(msg, wp, lp);
            } else {
                /* Focus gained: resize to fullscreen (and re-apply suspended mode if any) without forcing topmost */
                bool do_act = false, reapply = false;
                DWORD sw = 0, sh = 0, sbpp = 32, srate = 0, apply_w = 0, apply_h = 0, apply_bpp = 0;
                tt::UnwindUndo fc_undo(nullptr, clear_focus_change_cb, /*at_end=*/true);
                {
                    Guard g;
                    if (SubclassEntry *e = find_subclass_locked(h)) {
                        if (e->active && e->dd && (e->dd->coop & DDSCL_EXCLUSIVE) && !e->in_focus_change) {
                            DirectDraw *dd = e->dd;
                            e->in_focus_change = true;
                            fc_undo.held((void *)h);
                            do_act = true;
                            if (dd->mode_set && (dd->mode_suspended || !g_mode.set)) {
                                dd->mode_suspended = false;
                                bool native = dd->saved_w == native_w() && dd->saved_h == native_h() && dd->saved_bpp == 32;
                                apply_w = native ? 0 : dd->saved_w;
                                apply_h = native ? 0 : dd->saved_h;
                                apply_bpp = dd->saved_bpp;
                                sw = dd->saved_w; sh = dd->saved_h; sbpp = dd->saved_bpp; srate = dd->saved_rate;
                                reapply = true;
                            } else {
                                current_mode(dd, &sw, &sh, &sbpp);
                            }
                        }
                    }
                }
                if (do_act) {
                    bool applied = false;
                    if (reapply) {
                        applied = apply_mode(apply_w, apply_h, apply_bpp);
                        Guard g;
                        if (applied) g_mode = { true, sw, sh, sbpp, srate };
                        else if (SubclassEntry *e = find_subclass_locked(h)) if (e->dd) e->dd->mode_suspended = true;
                    }
                    if (w32.SetWindowPos && sw && sh)
                        w32.SetWindowPos(h, nullptr, 0, 0, (int)sw, (int)sh,
                                         SWP_NOZORDER_ | SWP_NOACTIVATE_ | SWP_SHOWWINDOW_);
                    if (applied) deliver_or_drain_display_change(h, true, sw, sh, sbpp);
                    Guard g;
                    if (SubclassEntry *e = find_subclass_locked(h)) e->in_focus_change = false;
                    fc_undo.end();
                }
                return call_orig(msg, wp, lp);
            }
        }
        return call_orig(msg, wp, lp);
    }

    if (msg == 0x112 /* WM_SYSCOMMAND */ && (wp & 0xFFF0) == 0xF030 /* SC_MAXIMIZE */) {
        uint32_t seq_before = 0;
        {
            Guard g;
            if (SubclassEntry *e = find_subclass_locked(h)) seq_before = e->wp_changing_seq;
        }
        LRESULT res = call_orig(msg, wp, lp);
        if (active && !no_win_chg && w32.SetWindowPos) {
            bool still_active = false;
            uint32_t seq_after = 0;
            DWORD sw = 0, sh = 0, sbpp = 32;
            {
                Guard g;
                if (SubclassEntry *e = find_subclass_locked(h); e && e->active && e->dd) {
                    still_active = true;
                    seq_after = e->wp_changing_seq;
                    current_mode(e->dd, &sw, &sh, &sbpp);
                }
            }
            /* On a mapped Wayland surface ShowWindow(SW_SHOWMAXIMIZED) waits for an async compositor configure
             * instead of emitting WM_WINDOWPOSCHANGING/CHANGED + WM_SIZE(SIZE_MAXIMIZED) synchronously (Win11). */
            if (still_active && seq_after == seq_before && sw && sh &&
                w32.GetWindowLongW && (w32.GetWindowLongW(h, GWL_STYLE_) & WS_MAXIMIZE_))
                w32.SetWindowPos(h, nullptr, 0, 0, (int)sw, (int)sh,
                                 SWP_NOZORDER_ | SWP_NOACTIVATE_ | SWP_FRAMECHANGED_ | SWP_STATECHANGED_);
        }
        return res;
    }

    if (msg == 0x46 /* WM_WINDOWPOSCHANGING */) {
        {
            Guard g;
            if (SubclassEntry *e = find_subclass_locked(h)) e->wp_changing_seq++;
        }
        LRESULT res = call_orig(msg, wp, lp);
        /* Restoring an exclusive window whose mode was suspended or externally changed: re-apply saved mode */
        if (active && !no_win_chg) {
            struct WinPos_ { HWND hwnd, after; int x, y, cx, cy; UINT flags; };
            auto *wp_s = (WinPos_ *)lp;
            if (wp_s && tt_mem_readable(wp_s, sizeof(*wp_s))) {
                WinPos_ wp_copy = *wp_s;
                bool not_iconic = !w32.IsIconic || !w32.IsIconic(h);
                bool is_restore = not_iconic &&
                                  (((wp_copy.flags & SWP_STATECHANGED_) && !(wp_copy.flags & SWP_NOSIZE_) && wp_copy.cx > 0 && wp_copy.cy > 0) ||
                                   ((wp_copy.flags & SWP_SHOWWINDOW_) != 0));
                if (is_restore) {
                    bool reapply = false;
                    DWORD sw = 0, sh = 0, sbpp = 32, srate = 0, apply_w = 0, apply_h = 0, apply_bpp = 0;
                    tt::UnwindUndo fc_undo(nullptr, clear_focus_change_cb, /*at_end=*/true);
                    {
                        Guard g;
                        SubclassEntry *e = find_subclass_locked(h);
                        if (e && e->active && e->dd && (e->dd->coop & DDSCL_EXCLUSIVE) && !e->in_focus_change &&
                            e->dd->mode_set && (e->dd->mode_suspended || !g_mode.set)) {
                            DirectDraw *dd = e->dd;
                            e->in_focus_change = true;
                            fc_undo.held((void *)h);
                            dd->mode_suspended = false;
                            bool native = dd->saved_w == native_w() && dd->saved_h == native_h() && dd->saved_bpp == 32;
                            apply_w = native ? 0 : dd->saved_w;
                            apply_h = native ? 0 : dd->saved_h;
                            apply_bpp = dd->saved_bpp;
                            sw = dd->saved_w; sh = dd->saved_h; sbpp = dd->saved_bpp; srate = dd->saved_rate;
                            reapply = true;
                        }
                    }
                    if (reapply) {
                        bool applied = apply_mode(apply_w, apply_h, apply_bpp);
                        {
                            Guard g;
                            if (applied) g_mode = { true, sw, sh, sbpp, srate };
                            else if (SubclassEntry *e = find_subclass_locked(h)) if (e->dd) e->dd->mode_suspended = true;
                        }
                        if (w32.SetWindowPos)
                            w32.SetWindowPos(h, (HWND)(intptr_t)-1 /* HWND_TOPMOST */, 0, 0, (int)sw, (int)sh,
                                             SWP_NOACTIVATE_ | SWP_FRAMECHANGED_ | SWP_STATECHANGED_);
                        if (applied) deliver_or_drain_display_change(h, true, sw, sh, sbpp);
                        call_orig(0x1C /* WM_ACTIVATEAPP */, 1, 0);
                        if (tt_mem_writable(wp_s, sizeof(*wp_s))) {
                            wp_s->x = 0; wp_s->y = 0; wp_s->cx = (int)sw; wp_s->cy = (int)sh;
                            wp_s->flags &= ~(UINT)(SWP_NOMOVE_ | SWP_NOSIZE_);
                        }
                        Guard g;
                        if (SubclassEntry *e = find_subclass_locked(h)) e->in_focus_change = false;
                        fc_undo.end();
                    }
                }
            }
        }
        return res;
    }

    return call_orig(msg, wp, lp);
}
TT_IMAGE_PROCS("ddraw", wndproc_ddraw, (void *)ddraw_wndproc)

static void subclass_install(DirectDraw *d, HWND h)
{
    if (!h || !w32.IsWindow || !w32.IsWindow(h)) return;
    {
        Guard g;
        if (SubclassEntry *e = find_subclass_locked(h)) {
            e->dd = d;
            e->active = true;
            return;
        }
    }
    bool ansi = w32.IsWindowUnicode ? !w32.IsWindowUnicode(h) : false;
    auto gwlp = ansi ? w32.GetWindowLongPtrA : w32.GetWindowLongPtrW;
    auto swlp = ansi ? w32.SetWindowLongPtrA : w32.SetWindowLongPtrW;
    if (!gwlp || !swlp) return;
    LONG_PTR orig = gwlp(h, GWLP_WNDPROC_);
    if (!orig) return;
    bool already_self = tt_builtin_thunk_target((const void *)orig) == (const void *)ddraw_wndproc;
    bool inserted = false;
    if (!already_self) {
        Guard g;
        if (SubclassEntry *e = find_subclass_locked(h)) {
            e->dd = d;
            e->active = true;
            return;
        }
        if (!tt::try_vec_grow(g_subclasses, g_subclasses.size() + 1)) return;
        g_subclasses.push_back({ h, orig, ansi, d, true, false, false });
        inserted = true;
    }
    LONG_PTR prev = swlp(h, GWLP_WNDPROC_, (LONG_PTR)ddraw_wndproc);
    bool restore_prev = false;
    {
        Guard g;
        SubclassEntry *e = find_subclass_locked(h);
        if (!prev) {
            if (inserted && e && e->dd == d && e->orig == orig)
                g_subclasses.erase(g_subclasses.begin() + (e - g_subclasses.data()));
            return;
        }
        bool prev_self = tt_builtin_thunk_target((const void *)prev) == (const void *)ddraw_wndproc;
        if (e) {
            if (!prev_self) e->orig = prev;
            if (inserted || !e->dd) { e->dd = d; e->active = true; }
        } else if (!prev_self) {
            if (tt::try_vec_grow(g_subclasses, g_subclasses.size() + 1))
                g_subclasses.push_back({ h, prev, ansi, d, true, false, false });
            else
                restore_prev = true;
        }
    }
    if (restore_prev) swlp(h, GWLP_WNDPROC_, prev);
}

static void subclass_remove(DirectDraw *d, HWND h, bool destroying_dd)
{
    if (!h) return;
    LONG_PTR orig = 0;
    bool ansi = false, had_timer = false, found = false;
    {
        Guard g;
        SubclassEntry *e = find_subclass_locked(h);
        if (e && (!d || e->dd == d)) {
            orig = e->orig; ansi = e->ansi; had_timer = e->timer_on;
            e->timer_on = false;
            e->active = false;
            if (destroying_dd) e->dd = nullptr;
            found = true;
        }
    }
    if (!found) return;
    if (had_timer && w32.KillTimer && w32.IsWindow && w32.IsWindow(h))
        w32.KillTimer(h, DDRAW_TOPMOST_TIMER_);
    if (!w32.IsWindow || !w32.IsWindow(h)) {
        Guard g;
        if (SubclassEntry *e = find_subclass_locked(h))
            g_subclasses.erase(g_subclasses.begin() + (e - g_subclasses.data()));
        return;
    }
    auto gwlp = ansi ? w32.GetWindowLongPtrA : w32.GetWindowLongPtrW;
    auto swlp = ansi ? w32.SetWindowLongPtrA : w32.SetWindowLongPtrW;
    if (!gwlp || !swlp) return;
    LONG_PTR cur = gwlp(h, GWLP_WNDPROC_);
    if (tt_builtin_thunk_target((const void *)cur) == (const void *)ddraw_wndproc) {
        swlp(h, GWLP_WNDPROC_, orig);
        Guard g;
        if (SubclassEntry *e = find_subclass_locked(h))
            g_subclasses.erase(g_subclasses.begin() + (e - g_subclasses.data()));
    }
}

/* A window change decided under g_lock and made after it: SetWindowPos/SendMessage send messages to the window's
 * thread, which may re-enter DirectDraw (a deadlock with g_lock held). */
struct WinOp {
    enum Kind { NONE, COVER, UNCOVER, RESIZE_ONLY, DISPLAY_CHANGE, APPLY_MODE } kind = NONE;
    DirectDraw *dd = nullptr;
    HWND h = nullptr;
    RECT r = {};
    DWORD disp_w = 0, disp_h = 0, disp_bpp = 0;
    bool sub_install = false, sub_remove = false, sub_destroying = false;
    bool no_win_changes = false;
    bool clip_set = false, clip_clear = false;
    bool send_disp = false;
    bool force_topmost = false;
    void run() const
    {
        if (kind == NONE) return;
        if (kind == APPLY_MODE) {
            apply_mode(disp_w, disp_h, disp_bpp);
            return;
        }
        if (sub_install && h) subclass_install(dd, h);
        if (kind == COVER && h && w32.IsWindow && w32.IsWindow(h)) {
            if (!no_win_changes) {
                HWND fg = w32.GetForegroundWindow ? w32.GetForegroundWindow() : nullptr;
                /* Win11: promote to topmost/visible when h already holds foreground (never on NULL
                 * foreground during async cross-thread SetForegroundWindow) or when clearing
                 * DDSCL_NOWINDOWCHANGES on an already-exclusive window. */
                bool was_fg = (fg == h);
                bool make_topmost = was_fg || force_topmost;
                bool unmaxed = false;
                if (w32.GetWindowLongW && w32.ShowWindow && (w32.GetWindowLongW(h, GWL_STYLE_) & WS_MAXIMIZE_)) {
                    w32.ShowWindow(h, 4 /* SW_SHOWNOACTIVATE */);
                    unmaxed = true;
                    /* Resize before activating so WM_MOVE + WM_SIZE precede the activating SetWindowPos
                     * (WM_WINDOWPOSCHANGING -> WM_ACTIVATE -> WM_SETFOCUS), matching Win11 order. */
                    if (w32.SetWindowPos)
                        w32.SetWindowPos(h, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top,
                                         SWP_NOZORDER_ | SWP_NOACTIVATE_);
                }
                if (w32.SetWindowPos) {
                    UINT swp = make_topmost ? ((UINT)SWP_SHOWWINDOW_ | (was_fg ? (UINT)SWP_NOACTIVATE_ : 0u)) : 0u;
                    w32.SetWindowPos(h, make_topmost ? (HWND)(intptr_t)-1 /* HWND_TOPMOST */ : (HWND)0 /* HWND_TOP */,
                                     r.left, r.top, r.right - r.left, r.bottom - r.top, swp);
                }
                if (!was_fg && w32.SetForegroundWindow)
                    w32.SetForegroundWindow(h);
                if (unmaxed && !was_fg && (!w32.GetForegroundWindow || w32.GetForegroundWindow() != h)) {
                    if (w32.SetActiveWindow) w32.SetActiveWindow(h);
                    if (w32.SetFocus) w32.SetFocus(h);
                }
                if (make_topmost && w32.SetTimer) {
                    w32.SetTimer(h, DDRAW_TOPMOST_TIMER_, 1500, nullptr);
                    Guard g;
                    if (SubclassEntry *e = find_subclass_locked(h)) e->timer_on = true;
                }
            }
            if (clip_set && w32.ClipCursor) {
                tt::GuestScratch<RECT> cr;
                if (cr) { *cr.get() = r; w32.ClipCursor(cr.get()); }
            }
        } else if (kind == UNCOVER) {
            if (clip_clear && w32.ClipCursor) w32.ClipCursor(nullptr);
            if (h && w32.IsWindow && w32.IsWindow(h)) {
                if (!no_win_changes && w32.SetWindowPos)
                    w32.SetWindowPos(h, (HWND)(intptr_t)-2 /* HWND_NOTOPMOST */, 0, 0, 0, 0,
                                     SWP_NOMOVE_ | SWP_NOSIZE_ | SWP_NOACTIVATE_);
                if (sub_remove) subclass_remove(dd, h, sub_destroying);
            } else if (sub_remove && h) {
                subclass_remove(dd, h, sub_destroying);
            }
        } else if (kind == RESIZE_ONLY && h && w32.IsWindow && w32.IsWindow(h)) {
            if (!no_win_changes && w32.SetWindowPos)
                w32.SetWindowPos(h, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top,
                                 SWP_NOZORDER_ | SWP_NOACTIVATE_);
            if (clip_set && w32.ClipCursor) {
                tt::GuestScratch<RECT> cr;
                if (cr) { *cr.get() = r; w32.ClipCursor(cr.get()); }
            }
        }
        if (send_disp && h)
            deliver_or_drain_display_change(h, true, disp_w, disp_h, disp_bpp);
    }
};
struct WinOps {
    WinOp op[4]; int n = 0;
    void add(const WinOp &o) { if (o.kind != WinOp::NONE && n < 4) op[n++] = o; }
    void run() const { for (int i = 0; i < n; i++) op[i].run(); }   /* called without g_lock */
};
/* back to the desktop's mode, if d set the mode; defers ChangeDisplaySettingsExW outside g_lock via ops */
bool restore_mode(DirectDraw *d, WinOps *ops, DWORD *out_w = nullptr, DWORD *out_h = nullptr, DWORD *out_bpp = nullptr)
{
    if (!d->mode_set) return false;
    d->mode_set = false;
    d->mode_suspended = false;
    DWORD ow, oh, obpp;
    current_mode(d, &ow, &oh, &obpp);
    g_mode.set = false;
    if (ops) {
        WinOp mo;
        mo.kind = WinOp::APPLY_MODE;
        ops->add(mo);
    }
    DWORD nw = native_w(), nh = native_h(), nbpp = 32;
    if (out_w) *out_w = nw;
    if (out_h) *out_h = nh;
    if (out_bpp) *out_bpp = nbpp;
    bool changed = (ow != nw || oh != nh || obpp != nbpp);
    if (changed) lose_all_surfaces();   /* only a real change (the native mode set: none) */
    return changed;
}
WinOp cover_screen(DirectDraw *d, bool force_topmost = false)
{
    WinOp op;
    if (!d->hwnd || !w32.IsWindow(d->hwnd)) return op;
    DWORD w, h, bpp;
    current_mode(d, &w, &h, &bpp);
    d->win_saved = true;
    op.kind = WinOp::COVER;
    op.dd = d;
    op.h = d->hwnd;
    op.r = { 0, 0, (LONG)w, (LONG)h };
    op.sub_install = true;
    op.no_win_changes = (d->coop & DDSCL_NOWINDOWCHANGES) != 0;
    op.clip_set = true;
    op.force_topmost = force_topmost;
    return op;
}
WinOp resize_screen(DirectDraw *d, HWND h, bool send_disp, DWORD w, DWORD h_px, DWORD bpp, bool clip)
{
    WinOp op;
    if (!h || !w32.IsWindow(h)) return op;
    op.kind = WinOp::RESIZE_ONLY;
    op.dd = d;
    op.h = h;
    op.r = { 0, 0, (LONG)w, (LONG)h_px };
    op.no_win_changes = (d->coop & DDSCL_NOWINDOWCHANGES) != 0;
    op.clip_set = clip;
    op.send_disp = send_disp;
    op.disp_w = w; op.disp_h = h_px; op.disp_bpp = bpp;
    return op;
}
WinOp notify_display_change(HWND h, DWORD w, DWORD h_px, DWORD bpp)
{
    WinOp op;
    if (!h || !w32.IsWindow(h)) return op;
    op.kind = WinOp::DISPLAY_CHANGE;
    op.h = h;
    op.send_disp = true;
    op.disp_w = w; op.disp_h = h_px; op.disp_bpp = bpp;
    return op;
}
WinOp uncover_screen(DirectDraw *d, bool no_win_changes = false, bool destroying_dd = false)
{
    WinOp op;
    if (!d->win_saved) return op;
    d->win_saved = false;
    if (!d->hwnd) return op;
    op.kind = WinOp::UNCOVER;
    op.dd = d;
    op.h = d->hwnd;
    op.sub_remove = true;
    op.sub_destroying = destroying_dd;
    op.no_win_changes = no_win_changes;
    op.clip_clear = true;
    return op;
}

/* ------------------------------------------------------------------ presentation */

Surface *front_of(Surface *s) { return s->root->chain.empty() ? s->root : s->root->chain[0]; }
bool is_primary_chain(Surface *s) { return s->dd->primary && s->root == s->dd->primary->root; }
/* 8-bit: the DIB's colour table follows the surface's palette (else the primary's) */
void sync_palette(Surface *s, Storage *st)
{
    if ((s->fmt.kind != K_PAL8 && s->fmt.kind != K_PAL4) || !st->bmp) return;
    Palette *p = s->pal ? s->pal : (s->root->pal ? s->root->pal : (s->dd->primary ? s->dd->primary->pal : nullptr));
    unsigned v = p ? p->version : 0;
    if (st->pal_applied == v && v) return;
    int n = s->fmt.kind == K_PAL4 ? 16 : 256;
    DWORD t[256];
    for (int i = 0; i < n; i++) t[i] = p && i < p->count ? (DWORD)p->e[i].r << 16 | (DWORD)p->e[i].g << 8 | p->e[i].b : 0;
    if (HDC dc = storage_dc(st)) { w32.SetDIBColorTable(dc, 0, (UINT)n, t); st->pal_applied = v; }
}
/* the window the primary is shown in, and its client area in screen (= primary) coordinates */
HWND present_window(DirectDraw *d, RECT *client)
{
    HWND w = nullptr;
    Surface *p = d->primary;
    if (!(d->coop & DDSCL_EXCLUSIVE) && p && p->clip && p->clip->hwnd) w = p->clip->hwnd;
    if (!w) w = d->hwnd;
    if (!w || !w32.IsWindow(w)) return nullptr;
    RECT c; w32.GetClientRect(w, &c);
    POINT o = { 0, 0 }; w32.ClientToScreen(w, &o);
    *client = { o.x, o.y, o.x + c.right, o.y + c.bottom };
    return w;
}
static bool client_surface_span_ok(const Surface *s, bool write)
{
    if (!s->st || !s->st->bits) return false;
    DWORD rows = fmt_rows(s->fmt, s->desc.dwHeight);
    if (!rows) return true;
    size_t row_need = (size_t)fmt_pitch(s->fmt, s->desc.dwWidth);
    size_t span = (size_t)(rows - 1) * (size_t)s->st->pitch + row_need;
    return write ? dd_writable(s->st->bits, span) : dd_readable(s->st->bits, span);
}
/* ensure a GDI DC+bitmap exists for s and reflects s->st->bits (D3DKMTCreateDCFromMemory directly over bits, or shadow DIB fallback) */
bool ensure_dib_synced(Surface *s)
{
    if (s->st->client && !client_surface_span_ok(s, true)) return false;
    if (!s->st->bmp) {
        if (!s->fmt.dib) return false;
        w32_load();
        UINT kfmt = kmt_format_for(s->fmt);
        if (kfmt && w32.D3DKMTCreateDCFromMemory && w32.CreateCompatibleDC && s->st->bits &&
            s->st->pitch >= fmt_pitch(s->fmt, s->desc.dwWidth)) {
            HDC ref = w32.CreateCompatibleDC(nullptr);
            if (ref) {
                KmtCreateDc kd = { s->st->bits, kfmt, s->desc.dwWidth, s->desc.dwHeight, (UINT)s->st->pitch, ref, nullptr, nullptr, nullptr };
                NTSTATUS st = w32.D3DKMTCreateDCFromMemory(&kd);
                w32.DeleteDC(ref);
                if (st == 0 && kd.hDc && kd.hBitmap) {
                    s->st->dc = kd.hDc;
                    s->st->bmp = kd.hBitmap;
                    s->st->kmt = true;
                    return true;
                }
            }
        }
        void *dbits = nullptr;
        HGDIOBJ bmp = make_dib(s->fmt, s->desc.dwWidth, s->desc.dwHeight, &dbits);
        if (!bmp || !dbits) return false;
        s->st->bmp = bmp;
        s->st->dib_bits = (uint8_t *)dbits;
        s->st->dib_pitch = fmt_pitch(s->fmt, s->desc.dwWidth);
        s->st->dib_h = s->desc.dwHeight;
    }
    if (s->st->dib_bits) {
        LONG row_bytes = std::min(s->st->pitch, s->st->dib_pitch);
        for (DWORD y = 0; y < s->st->dib_h; y++) {
            uint8_t *dst_row = s->st->dib_bits + (size_t)y * s->st->dib_pitch;
            const uint8_t *src_row = s->st->bits + (size_t)y * s->st->pitch;
            if (s->st->client) {
                if (!tt_peek_copy(dst_row, src_row, (size_t)row_bytes)) return false;
            } else {
                memcpy(dst_row, src_row, (size_t)row_bytes);
            }
        }
    }
    return true;
}
void dd_internal_addref(DirectDraw *d);
void dd_internal_release(DirectDraw *d);
/* Prepared GDI present executed outside g_lock (avoids g_lock -> GDI_LOCK/WL_LOCK AB/BA & stalls). */
struct PresentJob {
    HWND w = nullptr;
    RECT r = {}, client = {};
    HDC src = nullptr;
    Storage *st = nullptr;
    DirectDraw *d = nullptr;
    void WINAPI __attribute__((noinline, cold)) run_slow()
    {
        HDC dst = w32.GetDC(w);
        if (dst) {
            w32.BitBlt(dst, r.left - client.left, r.top - client.top, r.right - r.left, r.bottom - r.top,
                       src, r.left, r.top, 0x00CC0020 /* SRCCOPY */);
            w32.ReleaseDC(w, dst);
        }
        {
            Guard g;
            storage_release(st);
        }
        dd_internal_release(d);
        w = nullptr; src = nullptr; st = nullptr; d = nullptr;
    }
    __attribute__((always_inline)) void run()
    {
        if (__builtin_expect(w != nullptr && src != nullptr, 0)) run_slow();
    }
    void cancel()
    {
        if (!w && !st && !d) return;
        Storage *s_rel = st;
        DirectDraw *d_rel = d;
        w = nullptr; src = nullptr; st = nullptr; d = nullptr;
        if (s_rel) {
            Guard g;
            storage_release(s_rel);
        }
        if (d_rel) dd_internal_release(d_rel);
    }
};
/* prepare a rectangle (primary coordinates) of the primary's front buffer to blit after dropping g_lock */
PresentJob prepare_present(DirectDraw *d, RECT r)
{
    PresentJob job;
    Surface *p = d->primary;
    if (!p) { d->pending = {}; return job; }
    Surface *f = front_of(p);
    /* Never blit from the primary while it is CPU-locked or has a live GetDC; keep pending damage for Unlock/ReleaseDC. */
    if (f->locked || f->dc_out) {
        d->pending = rect_or(d->pending, r);
        return job;
    }
    d->pending = {};
    d->last_present = now_ns();
    RECT client;
    HWND w = present_window(d, &client);
    if (!w || !ensure_dib_synced(f)) return job;
    r = rect_and(r, { 0, 0, (LONG)f->desc.dwWidth, (LONG)f->desc.dwHeight });
    r = rect_and(r, client);
    if (rect_empty(r)) return job;
    sync_palette(f, f->st);
    HDC src = storage_dc(f->st);
    if (!src) return job;
    f->st->refs++;
    dd_internal_addref(d);
    job.w = w; job.r = r; job.client = client; job.src = src; job.st = f->st; job.d = d;
    return job;
}

/* deferred presents: a helper thread shows damage that came within 4 ms of the previous present */
constexpr int64_t MIN_PRESENT_NS = 4000000;
HANDLE g_flush_ev;
std::vector<DirectDraw *> g_ddraws;   /* live DirectDraw objects (the flusher's list) */
void lose_all_surfaces()
{
    for (DirectDraw *o : g_ddraws)
        for (Surface *s : o->surfaces) if (s->desc.caps.dwCaps & DDSCAPS_VIDEOMEMORY) s->lost = true;
}
DWORD WINAPI flusher(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    std::vector<PresentJob> jobs;
    for (;;) {
        w32.WaitForSingleObject(ev, 0xFFFFFFFF);
        for (;;) {
            int64_t wait = -1;
            PresentJob one;
            jobs.clear();
            {
                Guard g;
                int64_t now = now_ns();
                for (DirectDraw *d : g_ddraws) {
                    if (rect_empty(d->pending)) continue;
                    if (d->primary) {
                        Surface *f = front_of(d->primary);
                        if (f->locked || f->dc_out) continue;
                    }
                    int64_t due = d->last_present + MIN_PRESENT_NS;
                    if (due <= now) {
                        if (tt::try_vec_grow(jobs, jobs.size() + 1)) {
                            PresentJob j = prepare_present(d, d->pending);
                            if (j.w) jobs.push_back(j);
                        } else if (jobs.empty() && !one.w) {
                            one = prepare_present(d, d->pending);
                        } else {
                            if (wait < 0 || MIN_PRESENT_NS < wait) wait = MIN_PRESENT_NS;
                            break;
                        }
                    } else if (wait < 0 || due - now < wait) wait = due - now;
                }
            }
            one.run();
            for (auto &j : jobs) j.run();
            jobs.clear();
            if (wait < 0) break;
            struct timespec ts = { 0, (long)wait };
            nanosleep(&ts, nullptr);
        }
    }
    return 0;
}
/* the primary changed in r (primary coordinates); returns a PresentJob to run after dropping g_lock */
PresentJob primary_damage(Surface *s, const RECT &r)
{
    DirectDraw *d = s->dd;
    if (!is_primary_chain(s) || s != front_of(s)) return {};
    d->pending = rect_or(d->pending, r);
    if (now_ns() - d->last_present >= MIN_PRESENT_NS) return prepare_present(d, d->pending);
    if (!g_flush_ev) {
        HANDLE ev = w32.CreateEventW ? w32.CreateEventW(nullptr, FALSE, FALSE, nullptr) : nullptr;
        HANDLE t = (ev && w32.CreateThread) ? w32.CreateThread(nullptr, 0, flusher, ev, 0, nullptr) : nullptr;
        if (!t) {
            if (ev && w32.CloseHandle) w32.CloseHandle(ev);
            return prepare_present(d, d->pending);
        }
        g_flush_ev = ev;
        if (w32.CloseHandle) w32.CloseHandle(t);
    }
    w32.SetEvent(g_flush_ev);
    return {};
}
static void WINAPI __attribute__((noinline, cold)) primary_damage_out(Surface *s, const RECT *r, PresentJob *pj)
{
    *pj = primary_damage(s, *r);
}
RECT full_rect(Surface *s) { return { 0, 0, (LONG)s->desc.dwWidth, (LONG)s->desc.dwHeight }; }

/* ------------------------------------------------------------------ lifetime */

static uint32_t g_ddraw_retired_pending = 0;
static void WINAPI __attribute__((noinline, cold)) ddraw_drain_retired_ms();
static inline void ddraw_drain_retired()
{
    if (__builtin_expect(__atomic_load_n(&g_ddraw_retired_pending, __ATOMIC_ACQUIRE) != 0, 0))
        ddraw_drain_retired_ms();
}

void dd_internal_addref(DirectDraw *d) { __atomic_add_fetch(&d->internal, 1, __ATOMIC_ACQ_REL); }
static void dd_internal_destroy_final(DirectDraw *d)
{
    HDC dev_dc = nullptr;
    {
        Guard g;
        subclass_scrub_dd_locked(d);
        dev_dc = d->device_dc; d->device_dc = nullptr;
        g_ddraws.erase(std::remove(g_ddraws.begin(), g_ddraws.end(), d), g_ddraws.end());
        delete d;
    }
    if (dev_dc && w32.ReleaseDC) w32.ReleaseDC(nullptr, dev_dc);
    ddraw_drain_retired();
}
void dd_internal_release(DirectDraw *d)
{
    if (__atomic_sub_fetch(&d->internal, 1, __ATOMIC_ACQ_REL)) return;
    dd_internal_destroy_final(d);
}
static void dd_internal_release_cb(void *p) { if (p) dd_internal_release(static_cast<DirectDraw *>(p)); }
static void dd_destroy_hwnd_cb(void *p) { if (p && !tt_unwind_ending && w32.DestroyWindow) w32.DestroyWindow((HWND)p); }
static void dd_release_dc_cb(void *p) { if (p && !tt_unwind_ending && w32.ReleaseDC) w32.ReleaseDC(nullptr, (HDC)p); }
struct DdPin {
    DirectDraw *d;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit DdPin(DirectDraw *x) : d(x), undo((void *)nullptr, dd_internal_release_cb)
    {
        dd_internal_addref(d);
        undo.held(d);
    }
    __attribute__((always_inline)) ~DdPin()
    {
        undo.end();
        dd_internal_release(d);
    }
    DdPin(const DdPin &) = delete;
    DdPin &operator=(const DdPin &) = delete;
};
/* the application released its last reference: as Windows, the display mode and the window come back */
void WINAPI __attribute__((noinline, cold)) dd_last_release(DirectDraw *d)
{
    tt::UnwindUndo rel_undo(d, dd_internal_release_cb);
    tt::UnwindUndo dc_undo((void *)nullptr, dd_release_dc_cb);
    tt::UnwindUndo dev_undo((void *)nullptr, dd_destroy_hwnd_cb);
    WinOps ops;
    HWND dev_h = nullptr;
    HDC dev_dc = nullptr;
    bool resurrected = false;
    {
        Guard g;
        if (__atomic_load_n(&d->refs, __ATOMIC_ACQUIRE) > 0) {
            resurrected = true;
        } else {
            if (!g_exclusive || g_exclusive == d) restore_mode(d, &ops);
            ops.add(uncover_screen(d, (d->coop & DDSCL_NOWINDOWCHANGES) != 0, true));
            for (auto &e : g_subclasses) if (e.dd == d) e.active = false;
            dev_h = d->device_hwnd; d->device_hwnd = nullptr;
            dev_dc = d->device_dc; d->device_dc = nullptr;
            if (dev_dc) dc_undo.held((void *)dev_dc);
            if (dev_h) dev_undo.held((void *)dev_h);
            d->focus_hwnd = nullptr;
            if (g_exclusive == d) g_exclusive = nullptr;
            d->coop = 0;
        }
    }
    if (!resurrected) {
        ops.run();
        {
            Guard g;
            if (__atomic_load_n(&d->refs, __ATOMIC_ACQUIRE) <= 0)
                subclass_scrub_dd_locked(d);
        }
        dc_undo.end();
        if (dev_dc && w32.ReleaseDC) w32.ReleaseDC(nullptr, dev_dc);
        dev_undo.end();
        if (dev_h && w32.DestroyWindow) w32.DestroyWindow(dev_h);
    }
    rel_undo.end();
    dd_internal_release(d);
}
static inline LONG *dd_ref_ptr(DirectDraw *d, int ver)
{
    switch (ver) {
    case 1: return &d->ref1;
    case 2: return &d->ref2;
    case 3: return &d->ref3;
    case 4: return &d->ref4;
    default: return &d->ref7;
    }
}
/* Serialize 0->1 resurrection (e.g. GetDDInterface after last app Release) with dd_last_release so every
 * 0->1 transition pairs 1:1 with dd_last_release's dd_internal_release(d). */
static LONG WINAPI __attribute__((noinline, cold)) dd_resurrect_addref(DirectDraw *d)
{
    Guard g;
    LONG c = __atomic_load_n(&d->refs, __ATOMIC_ACQUIRE);
    for (;;) {
        if (c <= 0) {
            dd_internal_addref(d);
            if (__atomic_compare_exchange_n(&d->refs, &c, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return 1;
            dd_internal_release(d);
        } else {
            if (__atomic_compare_exchange_n(&d->refs, &c, c + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return c + 1;
        }
    }
}
ULONG WINAPI dd_iface_addref(DirectDraw *d, int ver)
{
    LONG c = __atomic_load_n(&d->refs, __ATOMIC_ACQUIRE);
    LONG tr = 0;
    while (c > 0) {
        if (__atomic_compare_exchange_n(&d->refs, &c, c + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            tr = c + 1;
            break;
        }
    }
    if (__builtin_expect(!tr, 0)) tr = dd_resurrect_addref(d);
    LONG ir = __atomic_add_fetch(dd_ref_ptr(d, ver), 1, __ATOMIC_ACQ_REL);
    return (ULONG)(d->ex ? tr : ir);
}
ULONG WINAPI dd_iface_release(DirectDraw *d, int ver)
{
    bool ex = d->ex;
    LONG ir = __atomic_sub_fetch(dd_ref_ptr(d, ver), 1, __ATOMIC_ACQ_REL);
    LONG c = __atomic_load_n(&d->refs, __ATOMIC_ACQUIRE);
    LONG tr = 0;
    while (c > 0) {
        if (__atomic_compare_exchange_n(&d->refs, &c, c - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            tr = c - 1;
            if (!tr) dd_last_release(d);
            break;
        }
    }
    return (ULONG)(ex ? (tr < 0 ? 0 : tr) : (ir < 0 ? 0 : ir));
}

void surface_destroy(Surface *s, std::vector<std::pair<Surface *, int>> &out_children,
                     std::vector<Palette *> &out_pals, std::vector<tt::IUnknown *> &out_unks);
/* root and the surfaces of its complex structure (back buffers, mipmap levels), root first */
bool complex_members(Surface *root, std::vector<Surface *> &all)
{
    all.clear();
    if (!tt::try_vec_grow(all, 1)) return false;
    all.push_back(root);
    for (Surface *m : root->chain)
        if (m->root == root && std::find(all.begin(), all.end(), m) == all.end()) {
            if (!tt::try_vec_grow(all, all.size() + 1)) return false;
            all.push_back(m);
        }
    for (size_t k = 0; k < all.size(); k++)
        for (size_t i = 0; i < all[k]->attached.size(); i++)
            if (!all[k]->attached_ver[i] && all[k]->attached[i]->root == root &&
                std::find(all.begin(), all.end(), all[k]->attached[i]) == all.end()) {
                if (!tt::try_vec_grow(all, all.size() + 1)) return false;
                all.push_back(all[k]->attached[i]);
            }
    return true;
}
/* p's explicit attachment of c off p's list (no reference is released) */
void detach_from(Surface *p, Surface *c)
{
    for (size_t i = 0; i < p->attached.size(); i++)
        if (p->attached[i] == c && p->attached_ver[i]) { p->attached.erase(p->attached.begin() + (long)i); p->attached_ver.erase(p->attached_ver.begin() + (long)i); return; }
}
void palette_release(Palette *p) { if (p) p->Release(); }
static inline ULONG surf_addref(Surface *s) { return (ULONG)__atomic_add_fetch(&s->root->refs, 1, __ATOMIC_ACQ_REL); }
static inline ULONG surf_iface_addref(Surface *s, int ver)
{
    Surface *r = s->root;
    Surface *cnt = (ver == 7) ? r : s;
    LONG tr = __atomic_add_fetch(&r->refs, 1, __ATOMIC_ACQ_REL);
    LONG ir = __atomic_add_fetch(&cnt->iface_refs[ver_index(ver)], 1, __ATOMIC_ACQ_REL);
    return (ULONG)(r->dd->ex ? tr : ir);
}
static inline ULONG surf_release_impl(Surface *s, int iface_ver);
struct SurfReleaseCleanup {
    DirectDraw *d = nullptr;
    int rv = 0;
    HWND paint_h = nullptr;
    std::vector<std::pair<DirectDraw *, int>> extra_dds;
    std::vector<HWND> extra_paints;
    std::vector<std::pair<Surface *, int>> children;
    std::vector<Palette *> pals;
    std::vector<tt::IUnknown *> unks;
};
static constexpr size_t kSurfCleanupEmSlots = 8;
alignas(SurfReleaseCleanup) static unsigned char surf_cleanup_em_buf[kSurfCleanupEmSlots][sizeof(SurfReleaseCleanup)];
static bool surf_cleanup_em_busy[kSurfCleanupEmSlots] = {};
static __thread SurfReleaseCleanup *tl_surf_cleanup = nullptr;
static SurfReleaseCleanup *surf_cleanup_alloc()
{
    if (auto *st = new (std::nothrow) SurfReleaseCleanup()) return st;
    for (size_t i = 0; i < kSurfCleanupEmSlots; i++) {
        if (!__atomic_exchange_n(&surf_cleanup_em_busy[i], true, __ATOMIC_ACQ_REL))
            return new (surf_cleanup_em_buf[i]) SurfReleaseCleanup();
    }
    return nullptr;
}
static void surf_cleanup_free(SurfReleaseCleanup *st)
{
    uintptr_t p = reinterpret_cast<uintptr_t>(st);
    uintptr_t base = reinterpret_cast<uintptr_t>(surf_cleanup_em_buf);
    if (p >= base && p < base + sizeof(surf_cleanup_em_buf)) {
        size_t i = (p - base) / sizeof(SurfReleaseCleanup);
        st->~SurfReleaseCleanup();
        __atomic_store_n(&surf_cleanup_em_busy[i], false, __ATOMIC_RELEASE);
    } else {
        delete st;
    }
}
static void surf_cleanup_collect_locked(SurfReleaseCleanup *st, Surface *r)
{
    DirectDraw *dd = r->dd;
    int v = r->dd_ref_ver;
    r->dd_ref_ver = 0;
    if (dd && v) {
        if (!st->d) { st->d = dd; st->rv = v; }
        else if (tt::try_vec_grow(st->extra_dds, st->extra_dds.size() + 1)) st->extra_dds.push_back({ dd, v });
    }
    if (dd && dd->primary == r && dd->mode_set && dd->hwnd && w32.IsWindow && w32.IsWindow(dd->hwnd)) {
        if (!st->paint_h) st->paint_h = dd->hwnd;
        else if (tt::try_vec_grow(st->extra_paints, st->extra_paints.size() + 1)) st->extra_paints.push_back(dd->hwnd);
    }
    surface_destroy(r, st->children, st->pals, st->unks);
}
static void surf_release_cleanup_drain(void *p)
{
    auto *st = static_cast<SurfReleaseCleanup *>(p);
    tt::UnwindUndo undo(st, surf_release_cleanup_drain);
    for (;;) {
        if (!st->children.empty()) {
            auto c = st->children.back();
            st->children.pop_back();
            tl_surf_cleanup = st;
            surf_release_impl(c.first, c.second);
            tl_surf_cleanup = nullptr;
            continue;
        }
        if (st->paint_h) {
            HWND h = st->paint_h;
            st->paint_h = nullptr;
            if (w32.PostMessageW) w32.PostMessageW(h, 0x0F /* WM_PAINT */, 0, 0);
            continue;
        }
        if (!st->extra_paints.empty()) {
            HWND h = st->extra_paints.back();
            st->extra_paints.pop_back();
            if (h && w32.PostMessageW) w32.PostMessageW(h, 0x0F /* WM_PAINT */, 0, 0);
            continue;
        }
        if (!st->pals.empty()) {
            Palette *pal = st->pals.back();
            st->pals.pop_back();
            palette_release(pal);
            continue;
        }
        if (st->d && st->rv) {
            DirectDraw *dd = st->d;
            int v = st->rv;
            st->d = nullptr;
            st->rv = 0;
            dd_iface_release(dd, v);
            continue;
        }
        if (!st->extra_dds.empty()) {
            auto dd = st->extra_dds.back();
            st->extra_dds.pop_back();
            if (dd.first && dd.second) dd_iface_release(dd.first, dd.second);
            continue;
        }
        if (!st->unks.empty()) {
            tt::IUnknown *u = st->unks.back();
            st->unks.pop_back();
            if (!tt_unwind_ending && u && tt_probe_com_slots(u, { 2 }, false)) {
                tt::AppCall app;
                u->Release();
            }
            continue;
        }
        break;
    }
    undo.end();
    surf_cleanup_free(st);
}
static void WINAPI __attribute__((noinline, cold)) surf_destroy_last(Surface *r)
{
    if (SurfReleaseCleanup *cur = tl_surf_cleanup) {
        Guard g;
        surf_cleanup_collect_locked(cur, r);
        return;
    }
    if (auto *st = surf_cleanup_alloc()) {
        {
            Guard g;
            surf_cleanup_collect_locked(st, r);
        }
        surf_release_cleanup_drain(st);
    } else {
        DirectDraw *d = nullptr;
        int rv = 0;
        HWND paint_h = nullptr;
        std::vector<std::pair<Surface *, int>> out_children;
        std::vector<Palette *> out_pals;
        std::vector<tt::IUnknown *> out_unks;
        {
            Guard g;
            d = r->dd;
            rv = r->dd_ref_ver;
            r->dd_ref_ver = 0;
            if (d->primary == r && d->mode_set && d->hwnd && w32.IsWindow && w32.IsWindow(d->hwnd))
                paint_h = d->hwnd;
            surface_destroy(r, out_children, out_pals, out_unks);
        }
        /* surface_destroy just freed Surface; retry boxed cleanup BEFORE any guest-capable release. */
        if (auto *st2 = surf_cleanup_alloc()) {
            st2->d = d;
            st2->rv = rv;
            st2->paint_h = paint_h;
            st2->children = std::move(out_children);
            st2->pals = std::move(out_pals);
            st2->unks = std::move(out_unks);
            surf_release_cleanup_drain(st2);
        } else {
            /* shortcut: >8 concurrent OOM threads after Surface free cannot box vectors; grow kSurfCleanupEmSlots if needed */
            if (paint_h && w32.PostMessageW)
                w32.PostMessageW(paint_h, 0x0F /* WM_PAINT */, 0, 0);
            while (!out_pals.empty()) {
                Palette *p = out_pals.back();
                out_pals.pop_back();
                if (out_pals.empty()) std::vector<Palette *>().swap(out_pals);
                palette_release(p);
            }
            if (d && rv) dd_iface_release(d, rv);
            while (!out_children.empty()) {
                auto c = out_children.back();
                out_children.pop_back();
                if (out_children.empty()) std::vector<std::pair<Surface *, int>>().swap(out_children);
                surf_release_impl(c.first, c.second);
            }
            while (!out_unks.empty()) {
                tt::IUnknown *u = out_unks.back();
                out_unks.pop_back();
                if (out_unks.empty()) std::vector<tt::IUnknown *>().swap(out_unks);
                if (!tt_unwind_ending && u && tt_probe_com_slots(u, { 2 }, false)) { tt::AppCall app; u->Release(); }
            }
        }
    }
    ddraw_drain_retired();
}
static inline ULONG surf_release_impl(Surface *s, int iface_ver)
{
    Surface *r = s->root;
    Surface *cnt = (iface_ver == 7) ? r : s;
    bool ex = r->dd->ex;
    LONG ir = iface_ver ? __atomic_sub_fetch(&cnt->iface_refs[ver_index(iface_ver)], 1, __ATOMIC_ACQ_REL) : 0;
    LONG n = __atomic_sub_fetch(&r->refs, 1, __ATOMIC_ACQ_REL);
    if (__builtin_expect(!n, 0)) surf_destroy_last(r);
    LONG ret = !n ? 0 : (!iface_ver || ex) ? n : ir;
    return (ULONG)(ret < 0 ? 0 : ret);
}
static inline ULONG surf_release(Surface *s) { return surf_release_impl(s, 0); }
static inline ULONG surf_iface_release(Surface *s, int ver) { return surf_release_impl(s, ver); }
static bool is_dataexchange(const Surface *s)
{
    return s->dd->ex && (s->desc.caps.dwCaps & (DDSCAPS_SYSTEMMEMORY | DDSCAPS_VIDEOMEMORY)) == (DDSCAPS_SYSTEMMEMORY | DDSCAPS_VIDEOMEMORY);
}
static Surface *manual_flip_head(Surface *s)
{
    if (!s->chain.empty() || !(s->desc.caps.dwCaps & DDSCAPS_FLIP) || (s->desc.caps.dwCaps & DDSCAPS_ZBUFFER)) return nullptr;
    for (Surface *c : s->attached) if (!(c->desc.caps.dwCaps & DDSCAPS_ZBUFFER)) return nullptr;
    Surface *cur = s;
    std::unordered_set<Surface *> visited;
    for (;;) {
        Surface *next = nullptr;
        for (Surface *p : cur->parents) if (!(p->desc.caps.dwCaps & DDSCAPS_ZBUFFER)) { next = p; break; }
        if (!next || next == s) break;
        if (cur != s) {
            if (visited.empty()) {
                if (!tt::try_hash_insert_probe(visited)) break;
                visited.insert(cur);
            }
            if (visited.count(next) || !tt::try_hash_insert_probe(visited)) break;
            visited.insert(next);
        }
        cur = next;
    }
    return cur != s ? cur : nullptr;
}
static void prune_dead_exclusive()
{
    if (!g_exclusive || !g_exclusive->hwnd) return;
    w32_load();
    if (w32.IsWindow && !w32.IsWindow(g_exclusive->hwnd)) {
        g_exclusive->coop &= ~DDSCL_EXCLUSIVE;
        g_exclusive->hwnd = nullptr;
        g_exclusive->win_saved = false;
        g_exclusive = nullptr;
    }
}
static bool has_flip_link(Surface *s)
{
    for (Surface *c : s->attached) if (!(c->desc.caps.dwCaps & DDSCAPS_ZBUFFER)) return true;
    for (Surface *p : s->parents) if (!(p->desc.caps.dwCaps & DDSCAPS_ZBUFFER)) return true;
    return false;
}
static void clear_manual_flip_caps_if_unlinked(Surface *s)
{
    if (!s->chain.empty() || has_flip_link(s)) return;
    s->desc.caps.dwCaps &= ~(DDSCAPS_FLIP | DDSCAPS_FRONTBUFFER);
    if (!s->created_backbuffer) s->desc.caps.dwCaps &= ~DDSCAPS_BACKBUFFER;
}
void surface_free_one(Surface *s, std::vector<std::pair<Surface *, int>> *out_children = nullptr,
                      std::vector<Palette *> *out_pals = nullptr,
                      std::vector<tt::IUnknown *> *out_unks = nullptr)
{
    surface_unreg(s);
    DirectDraw *d = s->dd;
    std::vector<std::pair<Surface *, int>> explicit_children;
    for (size_t i = 0; i < s->attached.size(); i++)
        if (s->attached_ver[i]) {
            Surface *c = s->attached[i];
            int cver = s->attached_ver[i];
            bool was_flip_link = !(c->desc.caps.dwCaps & DDSCAPS_ZBUFFER);
            c->parents.erase(std::remove(c->parents.begin(), c->parents.end(), s), c->parents.end());
            if (was_flip_link) clear_manual_flip_caps_if_unlinked(c);
            if (out_children) {
                if (tt::try_vec_grow(*out_children, out_children->size() + 1))
                    out_children->push_back({ c, cver });
            } else if (tt::try_vec_grow(explicit_children, explicit_children.size() + 1)) {
                explicit_children.push_back({ c, cver });
            }
        }
    s->attached.clear(); s->attached_ver.clear();
    if (!out_children) for (const auto &c : explicit_children) surf_release_impl(c.first, c.second);
    bool s_is_flip_child = !(s->desc.caps.dwCaps & DDSCAPS_ZBUFFER);
    for (Surface *p : s->parents) {
        detach_from(p, s);        /* an explicitly attached surface going away */
        if (s_is_flip_child) clear_manual_flip_caps_if_unlinked(p);
    }
    s->parents.clear();
    if (s->pal) {
        if (out_pals) {
            if (tt::try_vec_grow(*out_pals, out_pals->size() + 1)) out_pals->push_back(s->pal);
        } else {
            palette_release(s->pal);
        }
        s->pal = nullptr;
    }
    if (s->clip) s->clip->Release();
    storage_release(s->st);
    for (PrivData &p : s->priv) if (p.unk) {
        if (out_unks) {
            if (tt::try_vec_grow(*out_unks, out_unks->size() + 1)) out_unks->push_back(p.unk);
        } else if (!tt_unwind_ending && tt_probe_com_slots(p.unk, { 2 }, false)) { tt::AppCall app; p.unk->Release(); }
    }
    d->surfaces.erase(std::remove(d->surfaces.begin(), d->surfaces.end(), s), d->surfaces.end());
    if (d->primary == s) { d->primary = nullptr; d->gdi_surface = nullptr; }
    else if (d->gdi_surface == s) d->gdi_surface = d->primary;
    delete s;
    dd_internal_release(d);
}
void surface_destroy(Surface *root, std::vector<std::pair<Surface *, int>> &out_children,
                     std::vector<Palette *> &out_pals, std::vector<tt::IUnknown *> &out_unks)
{
    std::vector<Surface *> all;
    complex_members(root, all);
    /* Unlink implicit links from any explicit flip children back into this complex chain BEFORE freeing members. */
    for (Surface *m : all) {
        for (size_t i = 0; i < m->attached.size(); i++) {
            if (!m->attached_ver[i]) continue;
            Surface *x = m->attached[i];
            if (x->desc.caps.dwCaps & DDSCAPS_ZBUFFER) continue;
            for (size_t k = x->attached.size(); k-- > 0;)
                if (!x->attached_ver[k] && x->attached[k]->root == root) {
                    x->attached.erase(x->attached.begin() + (long)k);
                    x->attached_ver.erase(x->attached_ver.begin() + (long)k);
                }
        }
    }
    /* the members' links to each other go first; their explicit attachments (z-buffers) stay to be released */
    for (Surface *c : all)
        for (size_t i = c->attached.size(); i-- > 0;)
            if (!c->attached_ver[i]) { c->attached.erase(c->attached.begin() + (long)i); c->attached_ver.erase(c->attached_ver.begin() + (long)i); }
    for (size_t i = all.size(); i-- > 1;) surface_free_one(all[i], &out_children, &out_pals, &out_unks);
    surface_free_one(root, &out_children, &out_pals, &out_unks);
}

Surface *surface_new(DirectDraw *d, int ver)
{
    Surface *s = new (std::nothrow) Surface();
    if (!s) return nullptr;
    for (int i = 0; i < 5; i++) { s->ifs[i].s = s; s->ifs[i].ver = VERS[i]; patch_rw_vtbl(&s->ifs[i], 49); }
    s->ex_inner_ifs[0].s = s; s->ex_inner_ifs[0].ver = 1; patch_rw_vtbl(&s->ex_inner_ifs[0], 49);
    s->ex_inner_ifs[1].s = s; s->ex_inner_ifs[1].ver = 4; patch_rw_vtbl(&s->ex_inner_ifs[1], 49);
    s->tex1.s = s; s->tex2.s = s;
    patch_rw_vtbl(&s->tex1, 8); patch_rw_vtbl(&s->tex2, 6);
    s->dd = d; s->root = s; s->creator_ver = ver;
    s->iface_refs[ver_index(ver < 4 ? 1 : ver)] = 1;
    if (!tt::try_vec_grow(d->surfaces, d->surfaces.size() + 1)) { delete s; return nullptr; }
    dd_internal_addref(d);
    d->surfaces.push_back(s);
    return s;
}

/* ------------------------------------------------------------------ surface descriptions */

/* desc as the caller passed it: dwSize must be one of the two (or exactly the version's when strict) */
bool desc_size_ok(const DDSD2 *d, int ver, bool strict)
{
    DWORD sz = 0;
    if (!d || !tt_peek_u32(d, &sz)) return false;
    bool ok = strict ? (sz == (ver >= 4 ? SD2_SIZE : SD1_SIZE)) : (sz == SD1_SIZE || sz == SD2_SIZE);
    return ok && tt_mem_readable(d, sz);
}
static inline size_t desc_out_bytes(DWORD size, bool v2)
{
    if (!v2 && size < SD2_SIZE) return offsetof(DDSD2, caps) + sizeof(DWORD);
    return size >= SD2_SIZE ? SD2_SIZE : offsetof(DDSD2, dwTextureStage);
}
static inline bool desc_poke(DDSD2 *out, const DDSD2 &d, DWORD size, bool v2)
{
    size_t n = desc_out_bytes(size, v2);
    return dd_writable(out, n) && tt_poke_copy_raw(out, &d, n);
}
static inline void WINAPI desc_write(DDSD2 *out, const DDSD2 &d, DWORD size, bool v2)
{
    if (!v2 && size < SD2_SIZE) {
        tt_block_move(out, &d, offsetof(DDSD2, caps));
        out->caps.dwCaps = d.caps.dwCaps;
    } else if (size >= SD2_SIZE) {
        tt_block_move(out, &d, sizeof(DDSD2));
    } else {
        /* v2 layout with caller-supplied non-standard dwSize < SD2_SIZE (e.g. DD7 sysmem texture Lock):
         * populate DDSURFACEDESC2 fields including ddsCaps.dwCaps2 while leaving dwTextureStage untouched. */
        tt_block_move(out, &d, offsetof(DDSD2, dwTextureStage));
    }
}
static inline void WINAPI TT_NOSP desc_out(Surface *s, DDSD2 *out, bool v2 = false)
{
    DWORD size = out->dwSize;
    bool is_v2 = v2 || size >= SD2_SIZE;
    DDSD2 d;
    tt_block_move(&d, &s->desc, sizeof(DDSD2));
    d.dwSize = size;
    d.dwFlags |= DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    d.dwFlags &= ~DDSD_LPSURFACE;
    if (s->fmt.kind == K_BLOCK) { d.dwFlags = (d.dwFlags & ~DDSD_PITCH) | DDSD_LINEARSIZE; d.lPitch = (LONG)s->st->size; }
    else { d.dwFlags |= DDSD_PITCH; d.lPitch = s->st->pitch; }
    if (s->desc.caps.dwCaps & DDSCAPS_ZBUFFER) {
        if (!is_v2) {
            d.dwFlags = (d.dwFlags & ~DDSD_PIXELFORMAT) | DDSD_ZBUFFERBITDEPTH;
            d.dwMipMapCount = s->desc.pf.dwRGBBitCount;
        } else {
            d.dwFlags = (d.dwFlags & ~DDSD_ZBUFFERBITDEPTH) | DDSD_PIXELFORMAT;
            if (!(s->desc.dwFlags & DDSD_MIPMAPCOUNT)) d.dwMipMapCount = 0;
        }
    }
    d.lpSurface = nullptr;
    desc_write(out, d, size, v2);
}

/* ------------------------------------------------------------------ CreateSurface */

HRESULT create_surface(DirectDraw *d, int ver, DDSD2 *in, void **out, void *outer)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return DDERR_INVALIDPARAMS;
    if (outer) { tt_poke(out, static_cast<void *>(nullptr)); return CLASS_E_NOAGGREGATION; }
    if (!d->initialized) { tt_poke(out, static_cast<void *>(nullptr)); return DDERR_NOTINITIALIZED; }
    if (!d->coop) return DDERR_NOCOOPERATIVELEVELSET;
    if (!in) return DDERR_INVALIDPARAMS;
    if (!tt_poke(out, static_cast<void *>(nullptr))) return DDERR_INVALIDPARAMS;
    if (!desc_size_ok(in, ver, true)) return DDERR_INVALIDPARAMS;
    DDSD2 req = {};
    if (!tt_peek_copy(&req, in, ver >= 4 ? SD2_SIZE : offsetof(DDSD2, caps) + 4)) return DDERR_INVALIDPARAMS;
    /* Windows reads ddsCaps.dwCaps even when DDSD_CAPS is not set in dwFlags. */
    DWORD caps = req.caps.dwCaps;
    DWORD caps2 = ver >= 4 ? req.caps.dwCaps2 : 0;
    /* DirectDrawEx allows DDSCAPS_SYSTEMMEMORY | DDSCAPS_VIDEOMEMORY (DDSCAPS_DATAEXCHANGE). */
    if (!d->ex && (caps & DDSCAPS_SYSTEMMEMORY) && (caps & DDSCAPS_VIDEOMEMORY)) return DDERR_INVALIDCAPS;
    if (caps & DDSCAPS_OVERLAY) return DDERR_NOOVERLAYHW;
    if (caps2 & (DDSCAPS2_TEXTUREMANAGE | DDSCAPS2_D3DTEXTUREMANAGE)) {
        if (!(caps & DDSCAPS_TEXTURE) || (caps & (DDSCAPS_SYSTEMMEMORY | DDSCAPS_VIDEOMEMORY))) return DDERR_INVALIDCAPS;
        caps |= DDSCAPS_SYSTEMMEMORY;
    }
    if ((caps & DDSCAPS_WRITEONLY) && !((caps & DDSCAPS_TEXTURE) && (caps2 & (DDSCAPS2_TEXTUREMANAGE | DDSCAPS2_D3DTEXTUREMANAGE))))
        return DDERR_INVALIDCAPS;
    if ((caps & DDSCAPS_ALLOCONLOAD) && !(caps & DDSCAPS_TEXTURE)) return DDERR_INVALIDCAPS;
    if ((caps & (DDSCAPS_BACKBUFFER | DDSCAPS_FRONTBUFFER)) == (DDSCAPS_BACKBUFFER | DDSCAPS_FRONTBUFFER)) return DDERR_INVALIDCAPS;
    /* IDirectDraw (v1) allows standalone FRONTBUFFER/BACKBUFFER surfaces (manual flip chains); v2/4/7 forbid them. */
    if (ver >= 2 && (caps & (DDSCAPS_BACKBUFFER | DDSCAPS_FRONTBUFFER))) return DDERR_INVALIDCAPS;
    if ((req.dwFlags & DDSD_CKSRCBLT) && req.ckSrcBlt.lo != req.ckSrcBlt.hi) return DDERR_NOCOLORKEYHW;
    if ((req.dwFlags & DDSD_CKDESTBLT) && req.ckDestBlt.lo != req.ckDestBlt.hi) return DDERR_NOCOLORKEYHW;
    bool primary = caps & DDSCAPS_PRIMARYSURFACE;
    if (primary && (caps & (DDSCAPS_TEXTURE | DDSCAPS_BACKBUFFER))) return DDERR_INVALIDCAPS;
    bool flip = caps & DDSCAPS_FLIP;
    DWORD backs = (req.dwFlags & DDSD_BACKBUFFERCOUNT) ? req.dwBackBufferCount : 0;
    if (flip) {
        if (!(caps & DDSCAPS_COMPLEX) || !backs) return DDERR_INVALIDCAPS;
        if (primary && (caps & DDSCAPS_FRONTBUFFER)) return DDERR_INVALIDCAPS;
        if (backs > 16) return DDERR_INVALIDPARAMS;
        if (primary && !(d->coop & DDSCL_EXCLUSIVE)) return DDERR_NOEXCLUSIVEMODE;
    } else if (backs) return DDERR_INVALIDCAPS;
    /* mipmaps (Windows, Wine's ddraw tests): a texture only; DDSCAPS_COMPLEX makes the chain, without it there is one
     * level and DDSD_MIPMAPCOUNT is refused; COMPLEX alone (no flip chain, mipmaps or cube map) is invalid */
    const bool mip = caps & DDSCAPS_MIPMAP;
    const bool cubemap = ver >= 4 && (caps2 & DDSCAPS2_CUBEMAP) != 0;
    const DWORD cube_faces = cubemap ? (caps2 & DDSCAPS2_CUBEMAP_ALLFACES) : 0;
    if (ver >= 4 && !cubemap && (caps2 & DDSCAPS2_CUBEMAP_ALLFACES)) return DDERR_INVALIDCAPS;
    if (cubemap) {
        /* Unmanaged cubemaps require HAL DDSCAPS2_CUBEMAP (refused with DDERR_INVALIDCAPS); managed DD7 cubemaps succeed. */
        if (ver < 7 || !(caps2 & (DDSCAPS2_TEXTUREMANAGE | DDSCAPS2_D3DTEXTUREMANAGE)) ||
            !(caps & DDSCAPS_TEXTURE) || !(caps & DDSCAPS_COMPLEX) || flip || primary)
            return DDERR_INVALIDCAPS;
        if (!cube_faces) return DDERR_INVALIDPARAMS;
    }
    if (mip && (!(caps & DDSCAPS_TEXTURE) || flip || primary)) return DDERR_INVALIDCAPS;
    if ((caps & DDSCAPS_COMPLEX) && !flip && !mip && !cubemap) return DDERR_INVALIDCAPS;
    if (mip && (req.dwFlags & DDSD_MIPMAPCOUNT) && !(caps & DDSCAPS_COMPLEX)) return DDERR_INVALIDCAPS;
    if (mip && (req.dwFlags & DDSD_MIPMAPCOUNT) && !req.dwMipMapCount) return DDERR_INVALIDPARAMS;
    DWORD w, h;
    Fmt f;
    DDPIXELFORMAT pf;
    if (primary) {
        if (req.dwFlags & (DDSD_WIDTH | DDSD_HEIGHT)) return DDERR_INVALIDPARAMS;
        if (d->primary) return DDERR_PRIMARYSURFACEALREADYEXISTS;
        DWORD bpp;
        current_mode(d, &w, &h, &bpp);
        pf = pf_display((int)bpp);
    } else {
        if (!(req.dwFlags & DDSD_WIDTH) || !(req.dwFlags & DDSD_HEIGHT) || !req.dwWidth || !req.dwHeight) return DDERR_INVALIDPARAMS;
        w = req.dwWidth; h = req.dwHeight;
        if (w > (DWORD)INT32_MAX || h > (DWORD)INT32_MAX) return DDERR_INVALIDPARAMS;
        if (req.dwFlags & DDSD_PIXELFORMAT) {
            pf = req.pf;
            /* a z-buffer has a depth format, and a depth format is only for a z-buffer */
            if (((caps & DDSCAPS_ZBUFFER) != 0) != ((pf.dwFlags & DDPF_ZBUFFER) != 0)) return DDERR_INVALIDPIXELFORMAT;
            if ((caps & DDSCAPS_ZBUFFER) && d->emulation_only && pf.dwRGBBitCount != 16 && pf.dwRGBBitCount != 32)
                return DDERR_INVALIDPIXELFORMAT;
        } else if (caps & DDSCAPS_ZBUFFER) {
            if (!(req.dwFlags & DDSD_ZBUFFERBITDEPTH)) return DDERR_INVALIDPARAMS;
            DWORD z = req.dwMipMapCount;   /* dwZBufferBitDepth */
            if (z != 16 && z != 32 && (d->emulation_only || z != 24)) return DDERR_INVALIDPIXELFORMAT;
            pf = { sizeof(DDPIXELFORMAT), DDPF_ZBUFFER, 0, z, 0, z == 16 ? 0xFFFFu : z == 24 ? 0xFFFFFFu : 0xFFFFFFFFu, 0, 0 };
        } else {
            DWORD mw, mh, bpp;
            current_mode(d, &mw, &mh, &bpp);
            pf = pf_display((int)bpp);
        }
    }
    if (!fmt_from_pf(pf, &f)) return DDERR_INVALIDPIXELFORMAT;
    if (!fmt_pitch(f, w)) return DDERR_INVALIDPARAMS;
    pf.dwSize = sizeof(DDPIXELFORMAT);
    if (f.kind == K_BLOCK && (caps & (DDSCAPS_PRIMARYSURFACE | DDSCAPS_3DDEVICE))) return DDERR_INVALIDPIXELFORMAT;
    if (!(caps & (DDSCAPS_SYSTEMMEMORY | DDSCAPS_VIDEOMEMORY))) caps |= d->emulation_only ? DDSCAPS_SYSTEMMEMORY : DDSCAPS_VIDEOMEMORY;
    if (caps & DDSCAPS_VIDEOMEMORY) caps |= DDSCAPS_LOCALVIDMEM;
    if (primary) caps |= DDSCAPS_VISIBLE;
    if ((f.kind == K_PAL8 || f.kind == K_PAL4) && primary) caps |= DDSCAPS_PALETTE;
    bool use_client = (req.dwFlags & DDSD_LPSURFACE) != 0;
    if (use_client) {
        if ((caps & DDSCAPS_VIDEOMEMORY) || primary || flip || mip || cubemap) return DDERR_INVALIDCAPS;
        if (ver < 4) return DDERR_INVALIDPARAMS;
        if (!(req.dwFlags & DDSD_PITCH) || !req.lpSurface) return DDERR_INVALIDPARAMS;
        if (req.lPitch < fmt_pitch(f, w) || (req.lPitch & 3) || (uint64_t)req.lPitch * fmt_rows(f, h) > 0x7FFFFFFFull) return DDERR_INVALIDPARAMS;
    }

    /* mipmap levels: down to 1x1 for IDirectDraw7, until the smaller side is 1 for older interfaces; at most as many
     * as halving the larger side to 1 gives */
    DWORD levels = 1;
    if (mip && (caps & DDSCAPS_COMPLEX)) {
        auto log2i = [](DWORD v) { DWORD l = 0; while (v >>= 1) l++; return l; };
        DWORD most = log2i(std::max(w, h)) + 1;
        levels = (req.dwFlags & DDSD_MIPMAPCOUNT) ? req.dwMipMapCount : ver == 7 ? most : log2i(std::min(w, h)) + 1;
        if (levels > most) return DDERR_INVALIDPARAMS;
    }

    DWORD face_bits[6];
    size_t nfaces = 0;
    if (cubemap) {
        static const DWORD kCubeFaces[6] = {
            DDSCAPS2_CUBEMAP_POSITIVEX, DDSCAPS2_CUBEMAP_NEGATIVEX,
            DDSCAPS2_CUBEMAP_POSITIVEY, DDSCAPS2_CUBEMAP_NEGATIVEY,
            DDSCAPS2_CUBEMAP_POSITIVEZ, DDSCAPS2_CUBEMAP_NEGATIVEZ,
        };
        for (DWORD fb : kCubeFaces) if (cube_faces & fb) face_bits[nfaces++] = fb;
    } else {
        face_bits[nfaces++] = 0;
    }

    std::vector<Surface *> made;
    DWORD per_face = flip ? 1 + backs : levels;
    size_t total_surfs = 0;
    if (!tt::checked_mul(nfaces, (size_t)per_face, &total_surfs) || !tt::try_vec_grow(made, total_surfs))
        return DDERR_OUTOFMEMORY;
    auto cleanup_made = [&] {
        for (Surface *m : made) { m->attached.clear(); m->attached_ver.clear(); m->chain.clear(); surface_free_one(m); }
    };
    for (size_t fi = 0; fi < nfaces; fi++) {
        for (DWORD i = 0; i < per_face; i++) {
            Surface *s = surface_new(d, ver);
            if (!s) { cleanup_made(); return DDERR_OUTOFMEMORY; }
            const DWORD lw = mip ? std::max(w >> i, 1u) : w, lh = mip ? std::max(h >> i, 1u) : h;
            s->desc.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PITCH | DDSD_PIXELFORMAT;
            s->desc.dwWidth = lw; s->desc.dwHeight = lh;
            s->desc.pf = pf;
            s->desc.caps = req.caps;
            if (cubemap)
                s->desc.caps.dwCaps2 = (s->desc.caps.dwCaps2 & ~DDSCAPS2_CUBEMAP_ALLFACES) | face_bits[fi];
            if (mip) {
                s->desc.dwFlags |= DDSD_MIPMAPCOUNT; s->desc.dwMipMapCount = levels - i;
                if (i) s->desc.caps.dwCaps2 |= DDSCAPS2_MIPMAPSUBLEVEL;
            }
            DWORD c = caps;
            if (flip) {
                c |= DDSCAPS_FLIP | DDSCAPS_COMPLEX;
                if (i == 0) { c |= DDSCAPS_FRONTBUFFER; s->desc.dwFlags |= DDSD_BACKBUFFERCOUNT; s->desc.dwBackBufferCount = backs; }
                else {
                    c &= ~(DDSCAPS_PRIMARYSURFACE | DDSCAPS_VISIBLE | DDSCAPS_FRONTBUFFER);
                    if (i == 1) c |= DDSCAPS_BACKBUFFER;
                }
            }
            s->desc.caps.dwCaps = c;
            s->created_frontbuffer = !flip && (caps & DDSCAPS_FRONTBUFFER) != 0;
            s->created_backbuffer = !flip && (caps & DDSCAPS_BACKBUFFER) != 0;
            if (req.dwFlags & DDSD_CKSRCBLT) { s->desc.dwFlags |= DDSD_CKSRCBLT; s->desc.ckSrcBlt = req.ckSrcBlt; }
            if (req.dwFlags & DDSD_CKDESTBLT) { s->desc.dwFlags |= DDSD_CKDESTBLT; s->desc.ckDestBlt = req.ckDestBlt; }
            if ((req.dwFlags & DDSD_ZBUFFERBITDEPTH) && (caps & DDSCAPS_ZBUFFER)) { s->desc.dwFlags |= DDSD_ZBUFFERBITDEPTH; s->desc.dwMipMapCount = pf.dwRGBBitCount; }
            if (ver >= 4 && (req.dwFlags & 0x100000 /* DDSD_TEXTURESTAGE */)) { s->desc.dwFlags |= 0x100000; s->desc.dwTextureStage = req.dwTextureStage; }
            s->fmt = f;
            if (use_client) {
                Storage *st = new (std::nothrow) Storage();
                if (st) {
                    st->bits = (uint8_t *)req.lpSurface; st->pitch = req.lPitch;
                    st->size = (size_t)req.lPitch * fmt_rows(f, lh); st->client = true;
                    s->client_mem = true;
                }
                s->st = st;
            } else {
                bool align8 = (c & DDSCAPS_VIDEOMEMORY) != 0 || (!TT_64 && !(c & DDSCAPS_TEXTURE));
                s->st = storage_new(f, lw, lh, align8);
            }
            made.push_back(s);
            if (!s->st) { cleanup_made(); return DDERR_OUTOFMEMORY; }
        }
    }
    Surface *root = made[0];
    for (size_t i = 1; i < made.size(); i++) __atomic_store_n(&made[i]->root, root, __ATOMIC_RELEASE);
    if (flip) {
        if (!tt::try_vec_grow(root->chain, made.size())) { cleanup_made(); return DDERR_OUTOFMEMORY; }
        root->chain = made;
        DWORD n = (DWORD)made.size();
        for (DWORD i = 0; i < n; i++) {   /* each buffer has the next one attached; the last has the front */
            if (!tt::try_vec_grow(made[i]->attached, made[i]->attached.size() + 1) ||
                !tt::try_vec_grow(made[i]->attached_ver, made[i]->attached_ver.size() + 1)) {
                cleanup_made();
                return DDERR_OUTOFMEMORY;
            }
            made[i]->attached.push_back(made[(i + 1) % n]);
            made[i]->attached_ver.push_back(0);
        }
    } else if (cubemap) {
        /* Windows attaches non-root cubemap faces in reverse order (NEGZ..NEGX) before POSX mip level 1. */
        if (!tt::try_vec_grow(root->attached, nfaces) || !tt::try_vec_grow(root->attached_ver, nfaces)) {
            cleanup_made();
            return DDERR_OUTOFMEMORY;
        }
        for (size_t fi = nfaces; fi-- > 1;) {
            root->attached.push_back(made[fi * per_face]);
            root->attached_ver.push_back(0);
        }
        for (size_t fi = 0; fi < nfaces; fi++) {
            size_t base = fi * per_face;
            for (DWORD i = 0; i + 1 < per_face; i++) {
                if (!tt::try_vec_grow(made[base + i]->attached, made[base + i]->attached.size() + 1) ||
                    !tt::try_vec_grow(made[base + i]->attached_ver, made[base + i]->attached_ver.size() + 1)) {
                    cleanup_made();
                    return DDERR_OUTOFMEMORY;
                }
                made[base + i]->attached.push_back(made[base + i + 1]);
                made[base + i]->attached_ver.push_back(0);
            }
        }
    } else {
        DWORD n = (DWORD)made.size();
        for (DWORD i = 0; i + 1 < n; i++) {   /* each mipmap level has the next smaller one attached */
            if (!tt::try_vec_grow(made[i]->attached, made[i]->attached.size() + 1) ||
                !tt::try_vec_grow(made[i]->attached_ver, made[i]->attached_ver.size() + 1)) {
                cleanup_made();
                return DDERR_OUTOFMEMORY;
            }
            made[i]->attached.push_back(made[i + 1]);
            made[i]->attached_ver.push_back(0);
        }
    }
    for (Surface *m : made) {
        if (!surface_reg(m)) { cleanup_made(); return DDERR_OUTOFMEMORY; }
    }
    void *iface_out = surf_iface(root, ver < 4 ? 1 : ver);
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, iface_out)) {
        cleanup_made();
        return DDERR_INVALIDPARAMS;
    }
    if (primary) { d->primary = root; d->gdi_surface = root; }
    if (ver == 4 || ver == 7) { root->dd_ref_ver = ver; dd_iface_addref(d, ver); }
    return DD_OK;
}

/* ------------------------------------------------------------------ blits */

struct Key { bool on; DWORD lo, hi; };
inline bool key_hit(const Key &k, uint32_t v) { return v >= k.lo && v <= k.hi; }
/* a pixel of src as XRGB (for blits between formats) */
inline uint32_t to_xrgb(const Fmt &f, const PALETTEENTRY *pal, uint32_t v)
{
    if (f.kind == K_PAL8) {
        if (pal) { const PALETTEENTRY &e = pal[v & 0xFFu]; return (uint32_t)e.r << 16 | (uint32_t)e.g << 8 | e.b; }
        return (v & 0xFFu) * 0x010101u;
    }
    if (f.kind == K_PAL4) {
        if (!pal) return 0;
        const PALETTEENTRY &e = pal[v & 0xFu];
        return (uint32_t)e.r << 16 | (uint32_t)e.g << 8 | e.b;
    }
    return chan_get(v, f.masks[0]) << 16 | chan_get(v, f.masks[1]) << 8 | chan_get(v, f.masks[2]) | (f.masks[3] ? chan_get(v, f.masks[3]) << 24 : 0xFF000000u);
}
inline uint32_t from_xrgb(const Fmt &f, uint32_t c)
{
    return chan_put((c >> 16) & 0xFF, f.masks[0]) | chan_put((c >> 8) & 0xFF, f.masks[1]) | chan_put(c & 0xFF, f.masks[2]) | chan_put(c >> 24, f.masks[3]);
}
const PALETTEENTRY *palette_of(Surface *s)
{
    Palette *p = s->pal ? s->pal : (s->root->pal ? s->root->pal : (s->dd->primary ? s->dd->primary->pal : nullptr));
    return p ? p->e : nullptr;
}
DWORD fmt_value_mask(const Fmt &f) { return f.bpp >= 32 ? 0xFFFFFFFFu : (1u << f.bpp) - 1; }
DWORD fmt_key_mask(const Fmt &f) { return f.kind == K_RGB ? (f.masks[0] | f.masks[1] | f.masks[2] | f.masks[3]) : fmt_value_mask(f); }

/* nearest-neighbour stretch/mirror blit of sr (src) to dr (dst), drawing only inside clip (dst coordinates).
 * sbits: the source's pixels (a copy of them when source and destination share storage, taken once for all clip
 * rectangles: bug, the second rectangle read rows the first had written). Sizes in 64 bits: a clipped destination
 * may span the whole LONG range (bug: dw overflowed). Fault-safe when either surface uses client memory. */
HRESULT blit(Surface *dst, const RECT &dr, Surface *src, const RECT &sr, const RECT &clip, const Key &sk, const Key &dk, bool mirror_x, bool mirror_y,
             const uint8_t *sbits)
{
    const int dB = fmt_bytes(dst->fmt), sB = fmt_bytes(src->fmt);
    const int64_t dw = (int64_t)dr.right - dr.left, dh = (int64_t)dr.bottom - dr.top, sw = (int64_t)sr.right - sr.left, sh = (int64_t)sr.bottom - sr.top;
    const bool convert = !(dst->fmt.kind == src->fmt.kind && dst->fmt.bpp == src->fmt.bpp &&
                           (dst->fmt.kind != K_RGB || !memcmp(dst->fmt.masks, src->fmt.masks, sizeof dst->fmt.masks)));
    const PALETTEENTRY *spal = convert ? palette_of(src) : nullptr;
    const DWORD vmask = fmt_value_mask(src->fmt), skmask = fmt_key_mask(src->fmt), dkmask = fmt_key_mask(dst->fmt);
    /* the source rows/columns each destination row/column takes (skip LUT & divisions for 1:1 unmirrored blits) */
    const bool x_1to1 = (sw == dw && !mirror_x);
    const bool y_1to1 = (sh == dh && !mirror_y);
    const LONG x_off = sr.left - dr.left;
    const LONG y_off = sr.top - dr.top;
    LONG sbo_col[2048];
    std::unique_ptr<LONG, decltype(&free)> heap_col(nullptr, free);
    LONG *col_ptr = nullptr;
    if (!x_1to1) {
        size_t col_n = (size_t)(clip.right - clip.left);
        if (col_n <= 2048u) {
            col_ptr = sbo_col;
        } else {
            size_t col_bytes = 0;
            if (!tt::checked_mul(col_n, sizeof(LONG), &col_bytes)) return DDERR_OUTOFMEMORY;
            heap_col.reset((LONG *)malloc(col_bytes ? col_bytes : 1));
            if (!heap_col) return DDERR_OUTOFMEMORY;
            col_ptr = heap_col.get();
        }
        for (LONG x = clip.left; x < clip.right; x++) {
            int64_t i = (int64_t)x - dr.left;
            if (mirror_x) i = dw - 1 - i;
            col_ptr[(size_t)(x - clip.left)] = sr.left + (LONG)(i * sw / dw);
        }
    }
    LONG spitch = src->st->pitch;
    const bool pal4_s = src->fmt.kind == K_PAL4, pal4_d = dst->fmt.kind == K_PAL4;
    const bool plain = !convert && !sk.on && !dk.on && x_1to1 && !pal4_s && !pal4_d;
    const bool src_client = src->st->client && (sbits == src->st->bits);
    const bool dst_client = dst->st->client;
    size_t s_lo = 0, s_bytes = 0, d_lo = 0, d_bytes = 0;
    std::unique_ptr<uint8_t, decltype(&free)> sbuf(nullptr, free), dbuf(nullptr, free);
    if (src_client) {
        s_lo = pal4_s ? ((size_t)sr.left >> 1) : (size_t)sr.left * (size_t)sB;
        size_t s_hi = pal4_s ? ((size_t)(sr.right + 1) >> 1) : (size_t)sr.right * (size_t)sB;
        s_bytes = s_hi - s_lo;
        sbuf.reset((uint8_t *)malloc(s_bytes ? s_bytes : 1));
        if (!sbuf) return DDERR_OUTOFMEMORY;
    }
    if (dst_client) {
        d_lo = pal4_d ? ((size_t)clip.left >> 1) : (size_t)clip.left * (size_t)dB;
        size_t d_hi = pal4_d ? ((size_t)(clip.right + 1) >> 1) : (size_t)clip.right * (size_t)dB;
        d_bytes = d_hi - d_lo;
        dbuf.reset((uint8_t *)malloc(d_bytes ? d_bytes : 1));
        if (!dbuf) return DDERR_OUTOFMEMORY;
    }
    for (LONG y = clip.top; y < clip.bottom; y++) {
        LONG sy;
        if (y_1to1) {
            sy = y + y_off;
        } else {
            int64_t j = (int64_t)y - dr.top;
            if (mirror_y) j = dh - 1 - j;
            sy = sr.top + (LONG)(j * sh / dh);
        }
        const uint8_t *srow_raw = sbits + (ptrdiff_t)sy * spitch;
        uint8_t *drow_raw = dst->st->bits + (ptrdiff_t)y * dst->st->pitch;
        const uint8_t *srow = srow_raw;
        if (src_client) {
            if (!tt_peek_copy(sbuf.get(), srow_raw + s_lo, s_bytes)) return DDERR_INVALIDPARAMS;
            srow = sbuf.get() - s_lo;
        }
        if (plain) {
            size_t nbytes = (size_t)(clip.right - clip.left) * (size_t)dB;
            size_t sx0 = (size_t)(clip.left + x_off) * (size_t)sB;
            if (dst_client) {
                if (!tt_poke_copy(drow_raw + d_lo, srow + sx0, nbytes)) return DDERR_INVALIDPARAMS;
            } else {
                memcpy(drow_raw + (size_t)clip.left * (size_t)dB, srow + sx0, nbytes);
            }
            continue;
        }
        uint8_t *drow = drow_raw;
        if (dst_client) {
            if (sk.on || dk.on || pal4_d) {
                if (!tt_peek_copy(dbuf.get(), drow_raw + d_lo, d_bytes)) return DDERR_INVALIDPARAMS;
            }
            drow = dbuf.get() - d_lo;
        }
        for (LONG x = clip.left; x < clip.right; x++) {
            LONG sx = x_1to1 ? (x + x_off) : col_ptr[(size_t)(x - clip.left)];
            uint32_t v = pal4_s ? rd_pal4(srow, sx) : (rd_px(srow + (size_t)sx * sB, sB) & vmask);
            if (sk.on && key_hit(sk, v & skmask)) continue;
            if (pal4_d) {
                if (dk.on && !key_hit(dk, rd_pal4(drow, x))) continue;
                if (convert) v = from_xrgb(dst->fmt, to_xrgb(src->fmt, spal, v));
                wr_pal4(drow, x, v);
            } else {
                uint8_t *dp = drow + (size_t)x * dB;
                if (dk.on && !key_hit(dk, rd_px(dp, dB) & dkmask)) continue;
                if (convert) v = from_xrgb(dst->fmt, to_xrgb(src->fmt, spal, v));
                wr_px(dp, dB, v);
            }
        }
        if (dst_client && !tt_poke_copy(drow_raw + d_lo, dbuf.get(), d_bytes)) return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
/* keep: bits of each pixel the fill leaves alone (a depth fill keeps the stencil) */
HRESULT fill(Surface *dst, const RECT &r, DWORD value, DWORD keep = 0)
{
    const bool pal4 = dst->fmt.kind == K_PAL4;
    if (dst->st->client) {
        const int B = pal4 ? 1 : fmt_bytes(dst->fmt);
        size_t lo = pal4 ? ((size_t)r.left >> 1) : (size_t)r.left * (size_t)B;
        size_t hi = pal4 ? ((size_t)(r.right + 1) >> 1) : (size_t)r.right * (size_t)B;
        size_t nbytes = hi - lo;
        std::unique_ptr<uint8_t, decltype(&free)> row_buf((uint8_t *)malloc(nbytes ? nbytes : 1), free);
        if (!row_buf) return DDERR_OUTOFMEMORY;
        uint8_t *drow = row_buf.get() - lo;
        for (LONG y = r.top; y < r.bottom; y++) {
            uint8_t *raw = dst->st->bits + (ptrdiff_t)y * dst->st->pitch + lo;
            if (keep || pal4) {
                if (!tt_peek_copy(row_buf.get(), raw, nbytes)) return DDERR_INVALIDPARAMS;
            }
            if (pal4) {
                for (LONG x = r.left; x < r.right; x++)
                    wr_pal4(drow, x, keep ? ((rd_pal4(drow, x) & keep) | value) : value);
            } else if (keep) {
                uint8_t *p = row_buf.get();
                for (LONG x = r.left; x < r.right; x++, p += B) wr_px(p, B, (rd_px(p, B) & keep) | value);
            } else if (B == 1) {
                memset(row_buf.get(), (int)(value & 0xFF), nbytes);
            } else {
                uint8_t *p = row_buf.get();
                for (LONG x = r.left; x < r.right; x++, p += B) wr_px(p, B, value);
            }
            if (!tt_poke_copy(raw, row_buf.get(), nbytes)) return DDERR_INVALIDPARAMS;
        }
        return DD_OK;
    }
    if (pal4) {
        for (LONG y = r.top; y < r.bottom; y++) {
            uint8_t *row = dst->st->bits + (ptrdiff_t)y * dst->st->pitch;
            for (LONG x = r.left; x < r.right; x++)
                wr_pal4(row, x, keep ? ((rd_pal4(row, x) & keep) | value) : value);
        }
        return DD_OK;
    }
    const int B = fmt_bytes(dst->fmt);
    for (LONG y = r.top; y < r.bottom; y++) {
        uint8_t *row = dst->st->bits + (ptrdiff_t)y * dst->st->pitch + (size_t)r.left * B;
        if (keep) { for (LONG x = r.left; x < r.right; x++, row += B) wr_px(row, B, (rd_px(row, B) & keep) | value); continue; }
        if (B == 1) { memset(row, (int)(value & 0xFF), (size_t)(r.right - r.left)); continue; }
        for (LONG x = r.left; x < r.right; x++, row += B) wr_px(row, B, value);
    }
    return DD_OK;
}
/* the rectangles a blit to s may touch (surface coordinates), from its clipper; false: no clipper */
bool clip_list(Surface *s, std::vector<RECT> &out, bool *oom = nullptr)
{
    if (oom) *oom = false;
    out.clear();
    if (!s->clip) return false;
    std::vector<RECT> rs;
    if (!s->clip->clip_rects(rs, oom)) return false;
    RECT full = full_rect(s);
    if (s->clip->hwnd && !is_primary_chain(s)) {   /* a window clipper on an offscreen surface: its client size from 0,0 */
        for (RECT &r : rs) { r = { 0, 0, r.right - r.left, r.bottom - r.top }; }
    }
    if (!tt::try_vec_grow(out, rs.size())) { if (oom) *oom = true; return false; }
    for (const RECT &r : rs) { RECT c = rect_and(r, full); if (!rect_empty(c)) out.push_back(c); }
    return true;
}
bool busy(Surface *s) { return s->locked || s->dc_out; }

static HRESULT WINAPI __attribute__((noinline)) do_blt_complex(
    Surface *dst, RECT *pdr, Surface *src, RECT *psr, DWORD flags, DDBLTFX *fx, int blt_ver, PresentJob *pj)
{
    if (dst->fmt.kind == K_BLOCK || (src && src->fmt.kind == K_BLOCK)) {
        /* compressed: whole-surface copies of the same format only */
        if (!src || pdr || psr || (flags & ~(DDBLT_WAIT | DDBLT_ASYNC | DDBLT_DONOTWAIT)) || src->fmt.kind != dst->fmt.kind || src->fmt.bpp != dst->fmt.bpp ||
            src->desc.dwWidth != dst->desc.dwWidth || src->desc.dwHeight != dst->desc.dwHeight) return DDERR_UNSUPPORTED;
        size_t n = std::min(dst->st->size, src->st->size);
        if (n) {
            if (dst->st->client && src->st->client) {
                if (!tt_copy_guest(dst->st->bits, src->st->bits, n))
                    return DDERR_INVALIDPARAMS;
            } else if (src->st->client) {
                if (!dd_readable(src->st->bits, n) || !tt_peek_copy(dst->st->bits, src->st->bits, n))
                    return DDERR_INVALIDPARAMS;
            } else if (dst->st->client) {
                if (!tt_poke_copy(dst->st->bits, src->st->bits, n))
                    return DDERR_INVALIDPARAMS;
            } else if (src->st != dst->st) {
                memcpy(dst->st->bits, src->st->bits, n);
            }
        }
        dst->uniq++;
        return DD_OK;
    }
    RECT dr = pdr ? *pdr : full_rect(dst);
    if (dr.left >= dr.right || dr.top >= dr.bottom) return DDERR_INVALIDRECT;
    if (dst->clip && !dst->clip->hwnd && !dst->clip->has_list) return DDERR_NOCLIPLIST;
    std::vector<RECT> clips_vec;
    RECT sbo_clip = dr;
    const RECT *clip_ptr = &sbo_clip;
    size_t clip_cnt = 1;
    bool clip_oom = false;
    bool clipped = dst->clip ? clip_list(dst, clips_vec, &clip_oom) : false;
    if (clip_oom) return DDERR_OUTOFMEMORY;
    RECT full = full_rect(dst);
    if (!clipped) {
        if (dr.left < 0 || dr.top < 0 || dr.right > full.right || dr.bottom > full.bottom) return DDERR_INVALIDRECT;
    } else {
        clip_ptr = clips_vec.data();
        clip_cnt = clips_vec.size();
    }
    const bool zbuf = dst->desc.caps.dwCaps & DDSCAPS_ZBUFFER;
    bool is_fill = false;
    DWORD fillv = 0;
    if (flags & (DDBLT_COLORFILL | DDBLT_DEPTHFILL)) {
        if ((flags & DDBLT_ROP) || src) return DDERR_INVALIDPARAMS;
        if (flags & DDBLT_COLORFILL) flags &= ~DDBLT_DEPTHFILL;
        if (zbuf != ((flags & DDBLT_DEPTHFILL) != 0)) return DDERR_INVALIDPARAMS;
        is_fill = true; fillv = (flags & DDBLT_DEPTHFILL) ? fx->dwFillDepth : fx->dwFillColor;
    } else if (flags & DDBLT_ROP) {
        switch (fx->dwROP) {
        case 0x00CC0020: break;                                           /* SRCCOPY */
        case 0x00000042: is_fill = true; fillv = 0; break;                /* BLACKNESS */
        case 0x00FF0062: is_fill = true; fillv = 0xFFFFFFFF; break;       /* WHITENESS */
        default: return DDERR_NORASTEROPHW;
        }
        if (is_fill && zbuf) flags |= DDBLT_DEPTHFILL;
    }
    if (is_fill && (flags & DDBLT_DEPTHFILL)) {
        DWORD zmask = dst->desc.pf.dwGBitMask & fmt_value_mask(dst->fmt);
        if (!zmask) zmask = fmt_value_mask(dst->fmt);
        fillv = (fillv << __builtin_ctz(zmask)) & zmask;
        for (size_t ci = 0; ci < clip_cnt; ci++) { RECT r = rect_and(clip_ptr[ci], dr); if (!rect_empty(r)) { HRESULT fr = fill(dst, r, fillv, ~zmask & fmt_value_mask(dst->fmt)); if (fr != DD_OK) return fr; } }
    } else if (is_fill) {
        if ((dst->fmt.kind == K_PAL8 || dst->fmt.kind == K_PAL4) && (flags & DDBLT_ROP) && fillv) fillv = fmt_value_mask(dst->fmt);
        fillv &= fmt_value_mask(dst->fmt);
        for (size_t ci = 0; ci < clip_cnt; ci++) { RECT r = rect_and(clip_ptr[ci], dr); if (!rect_empty(r)) { HRESULT fr = fill(dst, r, fillv); if (fr != DD_OK) return fr; } }
    } else {
        if (!src) return DDERR_INVALIDPARAMS;
        RECT sr = psr ? *psr : full_rect(src);
        RECT sfull = full_rect(src);
        if (sr.left < 0 || sr.top < 0 || sr.right > sfull.right || sr.bottom > sfull.bottom || sr.left >= sr.right || sr.top >= sr.bottom) return DDERR_INVALIDRECT;
        if ((dst->fmt.kind == K_PAL8 || dst->fmt.kind == K_PAL4) && src->fmt.kind != dst->fmt.kind) return DDERR_UNSUPPORTED;
        if ((dst->fmt.kind == K_RAW || src->fmt.kind == K_RAW) && (dst->fmt.kind != src->fmt.kind || dst->fmt.bpp != src->fmt.bpp)) return DDERR_UNSUPPORTED;
        Key sk = {}, dk = {};
        if (flags & DDBLT_KEYSRC) {
            if (!(src->desc.dwFlags & DDSD_CKSRCBLT)) return DDERR_INVALIDPARAMS;
            sk = { true, src->desc.ckSrcBlt.lo, src->desc.ckSrcBlt.hi };
        } else if (flags & DDBLT_KEYSRCOVERRIDE) sk = { true, fx->ckSrc.lo, fx->ckSrc.hi };
        if (flags & DDBLT_KEYDEST) {
            if (!(dst->desc.dwFlags & DDSD_CKDESTBLT)) return DDERR_INVALIDPARAMS;
            if (blt_ver < 4) dk = { true, src->desc.ckDestBlt.lo, src->desc.ckDestBlt.hi };
            else dk = { true, dst->desc.ckDestBlt.lo, dst->desc.ckDestBlt.hi };
        } else if (flags & DDBLT_KEYDESTOVERRIDE) dk = { true, fx->ckDest.lo, fx->ckDest.hi };
        if (sk.on) { sk.lo &= fmt_key_mask(src->fmt); sk.hi &= fmt_key_mask(src->fmt); if (sk.hi < sk.lo) sk.hi = sk.lo; }
        if (dk.on) { dk.lo &= fmt_key_mask(dst->fmt); dk.hi &= fmt_key_mask(dst->fmt); if (dk.hi < dk.lo) dk.hi = dk.lo; }
        bool mx = false, my = false;
        if (flags & DDBLT_DDFX) {
            if (fx->dwDDFX & ~(DDBLTFX_MIRRORLEFTRIGHT | DDBLTFX_MIRRORUPDOWN | DDBLTFX_NOTEARING)) return DDERR_UNSUPPORTED;
            mx = fx->dwDDFX & DDBLTFX_MIRRORLEFTRIGHT; my = fx->dwDDFX & DDBLTFX_MIRRORUPDOWN;
        }
        std::unique_ptr<uint8_t, decltype(&free)> tmp(nullptr, free);
        const uint8_t *sbits = src->st->bits;
        if (src->st == dst->st) {
            LONG sp = src->st->pitch;
            size_t last_row_off = (size_t)(sr.bottom - 1 - sr.top) * (size_t)sp;
            size_t row_need = std::max((size_t)sp, (size_t)fmt_pitch(src->fmt, (DWORD)sr.right));
            size_t span = last_row_off + row_need;
            const uint8_t *base = src->st->bits + (size_t)sr.top * (size_t)sp;
            if (src->st->client && !dd_readable(base, span)) return DDERR_INVALIDPARAMS;
            uint8_t *buf = (uint8_t *)malloc(span ? span : 1);
            if (!buf) return DDERR_OUTOFMEMORY;
            tmp.reset(buf);
            if (src->st->client) {
                if (!tt_peek_copy(buf, base, span)) return DDERR_INVALIDPARAMS;
            } else {
                memcpy(buf, base, span);
            }
            sbits = buf - (ptrdiff_t)sr.top * sp;
        }
        for (size_t ci = 0; ci < clip_cnt; ci++) { RECT r = rect_and(clip_ptr[ci], dr); if (!rect_empty(r)) { HRESULT br = blit(dst, dr, src, sr, r, sk, dk, mx, my, sbits); if (br != DD_OK) return br; } }
    }
    dst->uniq++;
    if (pj) *pj = primary_damage(dst, dr);
    return DD_OK;
}

static inline void dd_row_copy_inline(uint8_t *dst, const uint8_t *src, size_t n)
{
    __asm__ volatile("cld\n\trep movsb" : "+D"(dst), "+S"(src), "+c"(n) : : "memory");
}
static inline void dd_row_fill8_inline(uint8_t *dst, uint8_t val, size_t n)
{
    __asm__ volatile("cld\n\trep stosb" : "+D"(dst), "+c"(n) : "a"(val) : "memory");
}

static HRESULT WINAPI TT_NOSP do_blt(Surface *dst, RECT *pdr, Surface *src, RECT *psr, DWORD flags, DDBLTFX *fx, int blt_ver = 7, PresentJob *pj = nullptr)
{
    if (dst->lost || (src && src->lost)) return DDERR_SURFACELOST;
    const DWORD fx_flags = DDBLT_DDFX | DDBLT_COLORFILL | DDBLT_DEPTHFILL | DDBLT_ROP | DDBLT_KEYDESTOVERRIDE | DDBLT_KEYSRCOVERRIDE;
    if ((flags & fx_flags) && (!fx || fx->dwSize != sizeof(DDBLTFX))) return DDERR_INVALIDPARAMS;
    if ((flags & (DDBLT_KEYSRC | DDBLT_KEYSRCOVERRIDE)) == (DDBLT_KEYSRC | DDBLT_KEYSRCOVERRIDE)) return DDERR_INVALIDPARAMS;
    if ((flags & (DDBLT_KEYDEST | DDBLT_KEYDESTOVERRIDE)) == (DDBLT_KEYDEST | DDBLT_KEYDESTOVERRIDE)) return DDERR_INVALIDPARAMS;
    if ((flags & (DDBLT_WAIT | DDBLT_DONOTWAIT)) == (DDBLT_WAIT | DDBLT_DONOTWAIT)) return DDERR_INVALIDPARAMS;
    if (busy(dst) || (src && busy(src))) return DDERR_SURFACEBUSY;

    /* Fast 0-spill path: unclipped non-client non-block non-PAL4 plain copy or color fill */
    const DWORD fast_ign = DDBLT_WAIT | DDBLT_ASYNC | DDBLT_DONOTWAIT;
    if (__builtin_expect(!dst->clip && !dst->st->client && dst->fmt.kind != K_BLOCK && dst->fmt.kind != K_PAL4 &&
                         (!src || src->fmt.kind != K_BLOCK), 1)) {
        RECT full = full_rect(dst);
        RECT dr = pdr ? *pdr : full;
        if (dr.left < 0 || dr.top < 0 || dr.right > full.right || dr.bottom > full.bottom || dr.left >= dr.right || dr.top >= dr.bottom)
            return DDERR_INVALIDRECT;
        if ((flags & ~fast_ign) == DDBLT_COLORFILL && !src && !(dst->desc.caps.dwCaps & DDSCAPS_ZBUFFER)) {
            DWORD fillv = fx->dwFillColor & fmt_value_mask(dst->fmt);
            const int B = fmt_bytes(dst->fmt);
            const LONG w = dr.right - dr.left;
            for (LONG y = dr.top; y < dr.bottom; y++) {
                uint8_t *row = dst->st->bits + (ptrdiff_t)y * dst->st->pitch + (size_t)dr.left * (size_t)B;
                if (B == 1) dd_row_fill8_inline(row, (uint8_t)fillv, (size_t)w);
                else for (LONG x = 0; x < w; x++, row += B) wr_px(row, B, fillv);
            }
            dst->uniq++;
            if (__builtin_expect(pj != nullptr && is_primary_chain(dst) && dst == front_of(dst), 0))
                primary_damage_out(dst, &dr, pj);
            return DD_OK;
        }
        const DWORD op_flags = flags & ~fast_ign;
        if ((op_flags == 0 || op_flags == DDBLT_KEYSRC || op_flags == DDBLT_KEYSRCOVERRIDE) &&
            src && !src->st->client && src->st != dst->st &&
            src->fmt.kind == dst->fmt.kind && src->fmt.bpp == dst->fmt.bpp &&
            (dst->fmt.kind != K_RGB || (dst->fmt.masks[0] == src->fmt.masks[0] && dst->fmt.masks[1] == src->fmt.masks[1] &&
                                        dst->fmt.masks[2] == src->fmt.masks[2] && dst->fmt.masks[3] == src->fmt.masks[3]))) {
            RECT sfull = full_rect(src);
            RECT sr = psr ? *psr : sfull;
            if (sr.left < 0 || sr.top < 0 || sr.right > sfull.right || sr.bottom > sfull.bottom || sr.left >= sr.right || sr.top >= sr.bottom)
                return DDERR_INVALIDRECT;
            if ((dr.right - dr.left) == (sr.right - sr.left) && (dr.bottom - dr.top) == (sr.bottom - sr.top)) {
                const int B = fmt_bytes(dst->fmt);
                const LONG w = dr.right - dr.left;
                const LONG h = dr.bottom - dr.top;
                if (op_flags == 0) {
                    const size_t nbytes = (size_t)w * (size_t)B;
                    for (LONG i = 0; i < h; i++) {
                        uint8_t *drow = dst->st->bits + (ptrdiff_t)(dr.top + i) * dst->st->pitch + (size_t)dr.left * (size_t)B;
                        const uint8_t *srow = src->st->bits + (ptrdiff_t)(sr.top + i) * src->st->pitch + (size_t)sr.left * (size_t)B;
                        dd_row_copy_inline(drow, srow, nbytes);
                    }
                    dst->uniq++;
                    if (__builtin_expect(pj != nullptr && is_primary_chain(dst) && dst == front_of(dst), 0))
                        primary_damage_out(dst, &dr, pj);
                    return DD_OK;
                }
                if (B == 1 || B == 2 || B == 4) {
                    DWORD lo, hi;
                    if (op_flags == DDBLT_KEYSRC) {
                        if (!(src->desc.dwFlags & DDSD_CKSRCBLT)) return DDERR_INVALIDPARAMS;
                        lo = src->desc.ckSrcBlt.lo;
                        hi = src->desc.ckSrcBlt.hi;
                    } else {
                        lo = fx->ckSrc.lo;
                        hi = fx->ckSrc.hi;
                    }
                    const DWORD vmask = fmt_value_mask(src->fmt);
                    const DWORD skmask = fmt_key_mask(src->fmt);
                    lo &= skmask;
                    hi &= skmask;
                    if (hi < lo) hi = lo;
                    const ptrdiff_t dpitch = dst->st->pitch;
                    const ptrdiff_t spitch = src->st->pitch;
                    uint8_t *drow = dst->st->bits + (ptrdiff_t)dr.top * dpitch + (size_t)dr.left * (size_t)B;
                    const uint8_t *srow = src->st->bits + (ptrdiff_t)sr.top * spitch + (size_t)sr.left * (size_t)B;
                    if (B == 1) {
                        const uint8_t vm = (uint8_t)vmask, km = (uint8_t)skmask, klo = (uint8_t)lo, khi = (uint8_t)hi;
                        if (klo == khi && vm == 0xFFu && km == 0xFFu) {
                            for (LONG i = 0; i < h; i++, drow += dpitch, srow += spitch)
                                for (LONG x = 0; x < w; x++) { uint8_t v = srow[x]; if (v != klo) drow[x] = v; }
                        } else if (klo == khi) {
                            for (LONG i = 0; i < h; i++, drow += dpitch, srow += spitch)
                                for (LONG x = 0; x < w; x++) { uint8_t v = srow[x] & vm; if ((v & km) != klo) drow[x] = v; }
                        } else {
                            for (LONG i = 0; i < h; i++, drow += dpitch, srow += spitch)
                                for (LONG x = 0; x < w; x++) { uint8_t v = srow[x] & vm, k = v & km; if (k < klo || k > khi) drow[x] = v; }
                        }
                    } else if (B == 2) {
                        const uint16_t vm = (uint16_t)vmask, km = (uint16_t)skmask, klo = (uint16_t)lo, khi = (uint16_t)hi;
                        if (klo == khi) {
                            for (LONG i = 0; i < h; i++, drow += dpitch, srow += spitch)
                                for (LONG x = 0; x < w; x++) {
                                    uint16_t v; memcpy(&v, srow + (size_t)x * 2u, 2u);
                                    v &= vm;
                                    if ((v & km) != klo) memcpy(drow + (size_t)x * 2u, &v, 2u);
                                }
                        } else {
                            for (LONG i = 0; i < h; i++, drow += dpitch, srow += spitch)
                                for (LONG x = 0; x < w; x++) {
                                    uint16_t v; memcpy(&v, srow + (size_t)x * 2u, 2u);
                                    v &= vm;
                                    uint16_t k = v & km;
                                    if (k < klo || k > khi) memcpy(drow + (size_t)x * 2u, &v, 2u);
                                }
                        }
                    } else {
                        if (lo == hi) {
                            for (LONG i = 0; i < h; i++, drow += dpitch, srow += spitch)
                                for (LONG x = 0; x < w; x++) {
                                    uint32_t v; memcpy(&v, srow + (size_t)x * 4u, 4u);
                                    v &= vmask;
                                    if ((v & skmask) != lo) memcpy(drow + (size_t)x * 4u, &v, 4u);
                                }
                        } else {
                            for (LONG i = 0; i < h; i++, drow += dpitch, srow += spitch)
                                for (LONG x = 0; x < w; x++) {
                                    uint32_t v; memcpy(&v, srow + (size_t)x * 4u, 4u);
                                    v &= vmask;
                                    uint32_t k = v & skmask;
                                    if (k < lo || k > hi) memcpy(drow + (size_t)x * 4u, &v, 4u);
                                }
                        }
                    }
                    dst->uniq++;
                    if (__builtin_expect(pj != nullptr && is_primary_chain(dst) && dst == front_of(dst), 0))
                        primary_damage_out(dst, &dr, pj);
                    return DD_OK;
                }
            }
        }
    }
    return do_blt_complex(dst, pdr, src, psr, flags, fx, blt_ver, pj);
}

/* ------------------------------------------------------------------ surface methods */

HRESULT WINAPI TT_NOSP SurfIface::QueryInterface(const GUID &iid, void **out)
{
    return qi_from(iid, out, __builtin_return_address(0));
}
HRESULT WINAPI SurfIface::qi_from(const GUID &iid, void **out, void *caller)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    const GUID g = *piid;
    int v = 0;
    if (g == IID_IUnknown) v = ver;
    else if (g == IID_IDirectDrawSurface) v = 1;
    else if (g == IID_IDirectDrawSurface2) v = 2;
    else if (g == IID_IDirectDrawSurface3) v = 3;
    else if (g == IID_IDirectDrawSurface4) v = 4;
    else if (g == IID_IDirectDrawSurface7) v = 7;
    if (!v) {
        /* IDirect3DTexture/2: the shells d7vk loads textures through (only for it); IDirect3DDevice*, gamma/colour
         * control: not here */
        if ((g == IID_IDirect3DTexture || g == IID_IDirect3DTexture2) && from_wrapper(caller)) {
            int expected = 0;
            __atomic_compare_exchange_n(&s->tex_ref_ver, &expected, ver, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
            int tv = __atomic_load_n(&s->tex_ref_ver, __ATOMIC_ACQUIRE);
            surf_iface_addref(s, tv ? tv : ver);
            *out = g == IID_IDirect3DTexture ? (void *)static_cast<ITex1 *>(&s->tex1) : (void *)static_cast<ITex2 *>(&s->tex2);
            return S_OK;
        }
        if (g == IID_IDirect3DRGBDevice && (s->desc.caps.dwCaps & DDSCAPS_3DDEVICE) && !s->dd->is_dd7)
            return E_OUTOFMEMORY;
        return E_NOINTERFACE;
    }
    if (this == &s->ex_inner_ifs[0] || this == &s->ex_inner_ifs[1]) {
        if (v == 1) *out = static_cast<ISurf *>(&s->ex_inner_ifs[0]);
        else if (v == 4) *out = static_cast<ISurf *>(&s->ex_inner_ifs[1]);
        else *out = surf_iface(s, v);
    } else {
        *out = surf_iface(s, v);
    }
    surf_iface_addref(s, v);
    return S_OK;
}
ULONG SurfIface::AddRef() { return surf_iface_addref(s, ver); }
ULONG SurfIface::Release() { return surf_iface_release(s, ver); }

static bool collect_manual_flip_chain(Surface *front, std::vector<Surface *> &ch)
{
    ch.clear();
    if (!tt::try_vec_grow(ch, 1)) return false;
    ch.push_back(front);
    /* Follow outgoing non-zbuffer attachments forward from front. */
    for (;;) {
        Surface *cur = ch.back(), *next = nullptr;
        for (Surface *c : cur->attached)
            if (!(c->desc.caps.dwCaps & DDSCAPS_ZBUFFER) && std::find(ch.begin(), ch.end(), c) == ch.end()) { next = c; break; }
        if (!next) break;
        if (!tt::try_vec_grow(ch, ch.size() + 1)) return false;
        ch.push_back(next);
    }
    /* Follow incoming non-zbuffer parent links backward from front so a chain
     * built as back1 -> front -> back2 includes back1 as well as back2. */
    for (Surface *cur = front;;) {
        Surface *prev = nullptr;
        for (Surface *p : cur->parents)
            if (!(p->desc.caps.dwCaps & DDSCAPS_ZBUFFER) && std::find(ch.begin(), ch.end(), p) == ch.end()) { prev = p; break; }
        if (!prev) break;
        if (!tt::try_vec_grow(ch, ch.size() + 1)) return false;
        ch.push_back(prev);
        cur = prev;
    }
    return true;
}
HRESULT SurfIface::AddAttachedSurface(void *p)
{
    auto ap = to_surface(p);
    Guard g;
    Surface *a = ap.get();
    if (!a || a == s) return DDERR_INVALIDPARAMS;
    /* attached through this interface version already: SURFACEALREADYATTACHED; through another one: CANNOTATTACH */
    for (size_t i = 0; i < s->attached.size(); i++)
        if (s->attached[i] == a) return s->attached_ver[i] == ver ? DDERR_SURFACEALREADYATTACHED : DDERR_CANNOTATTACHSURFACE;
    if (a->root != a || !a->chain.empty()) return DDERR_CANNOTATTACHSURFACE;   /* part of a complex surface */
    if (!(a->desc.caps.dwCaps & DDSCAPS_ZBUFFER) && !(s->desc.caps.dwCaps & DDSCAPS_ZBUFFER) &&
        std::find(s->parents.begin(), s->parents.end(), a) != s->parents.end())
        return DDERR_SURFACEALREADYATTACHED;
    if (a->desc.dwWidth != s->desc.dwWidth || a->desc.dwHeight != s->desc.dwHeight) return DDERR_CANNOTATTACHSURFACE;
    if (a->desc.caps.dwCaps & DDSCAPS_ZBUFFER) {
        if (s->desc.caps.dwCaps & DDSCAPS_ZBUFFER) return DDERR_CANNOTATTACHSURFACE;
        if (!tt::try_vec_grow(s->attached, s->attached.size() + 1) ||
            !tt::try_vec_grow(s->attached_ver, s->attached_ver.size() + 1) ||
            !tt::try_vec_grow(a->parents, a->parents.size() + 1))
            return DDERR_OUTOFMEMORY;
        s->attached.push_back(a); s->attached_ver.push_back(ver);
        a->parents.push_back(s);
        surf_iface_addref(a, ver);
        return DD_OK;
    }
    if (ver >= 7) return DDERR_CANNOTATTACHSURFACE;
    /* Attaching a standalone surface into an existing complex flip chain (DirectDraw 1: inserts after s). */
    if (!(s->desc.caps.dwCaps & DDSCAPS_ZBUFFER) && !s->root->chain.empty()) {
        if (a->fmt.kind != s->fmt.kind || a->fmt.bpp != s->fmt.bpp) return DDERR_CANNOTATTACHSURFACE;
        if (has_flip_link(a)) return DDERR_CANNOTATTACHSURFACE;
        size_t flip_idx = s->attached.size();
        for (size_t i = 0; i < s->attached.size(); i++)
            if (!(s->attached[i]->desc.caps.dwCaps & DDSCAPS_ZBUFFER)) { flip_idx = i; break; }
        if (flip_idx == s->attached.size() || s->attached_ver[flip_idx] != 0) return DDERR_CANNOTATTACHSURFACE;
        if (!tt::try_vec_grow(a->parents, a->parents.size() + 1) ||
            !tt::try_vec_grow(a->attached, a->attached.size() + 1) ||
            !tt::try_vec_grow(a->attached_ver, a->attached_ver.size() + 1) ||
            !tt::try_vec_grow(s->root->chain, s->root->chain.size() + 1))
            return DDERR_OUTOFMEMORY;
        Surface *nxt = s->attached[flip_idx];
        s->attached[flip_idx] = a;
        s->attached_ver[flip_idx] = ver;
        a->parents.push_back(s);
        a->attached.push_back(nxt);
        a->attached_ver.push_back(0);
        auto it = std::find(s->root->chain.begin(), s->root->chain.end(), s);
        if (it != s->root->chain.end()) s->root->chain.insert(it + 1, a);
        s->root->desc.dwBackBufferCount++;
        a->desc.caps.dwCaps |= DDSCAPS_FLIP;
        if ((s->desc.caps.dwCaps & (DDSCAPS_PRIMARYSURFACE | DDSCAPS_FRONTBUFFER)) &&
            !(a->desc.caps.dwCaps & (DDSCAPS_PRIMARYSURFACE | DDSCAPS_FRONTBUFFER)))
            a->desc.caps.dwCaps |= DDSCAPS_BACKBUFFER;
        surf_iface_addref(a, ver);
        return DD_OK;
    }
    /* Manual flip chain (DirectDraw 1-4: attaching standalone same-size surfaces). */
    if ((s->desc.caps.dwCaps & DDSCAPS_ZBUFFER) || s->root != s || !s->chain.empty()) return DDERR_CANNOTATTACHSURFACE;
    if (a->fmt.kind != s->fmt.kind || a->fmt.bpp != s->fmt.bpp) return DDERR_CANNOTATTACHSURFACE;
    if (((s->desc.caps.dwCaps | a->desc.caps.dwCaps) & DDSCAPS_PRIMARYSURFACE) && !(s->dd->coop & DDSCL_EXCLUSIVE))
        return DDERR_NOEXCLUSIVEMODE;
    /* Refuse if a is already part of a flip chain or s already has a non-zbuffer child. */
    if (has_flip_link(a)) return DDERR_CANNOTATTACHSURFACE;
    for (Surface *c : s->attached) if (!(c->desc.caps.dwCaps & DDSCAPS_ZBUFFER)) return DDERR_CANNOTATTACHSURFACE;
    if (!tt::try_vec_grow(s->attached, s->attached.size() + 1) ||
        !tt::try_vec_grow(s->attached_ver, s->attached_ver.size() + 1) ||
        !tt::try_vec_grow(a->parents, a->parents.size() + 1))
        return DDERR_OUTOFMEMORY;
    bool s_had_flip = (s->desc.caps.dwCaps & DDSCAPS_FLIP) != 0;
    s->attached.push_back(a); s->attached_ver.push_back(ver);
    a->parents.push_back(s);
    surf_iface_addref(a, ver);
    const DWORD flip_roles = DDSCAPS_PRIMARYSURFACE | DDSCAPS_FRONTBUFFER | DDSCAPS_BACKBUFFER;
    if ((s->desc.caps.dwCaps | a->desc.caps.dwCaps) & flip_roles) {
        s->desc.caps.dwCaps |= DDSCAPS_FLIP;
        a->desc.caps.dwCaps |= DDSCAPS_FLIP;
        if (s->desc.caps.dwCaps & DDSCAPS_PRIMARYSURFACE) s->desc.caps.dwCaps |= DDSCAPS_FRONTBUFFER;
        if (a->desc.caps.dwCaps & DDSCAPS_PRIMARYSURFACE) a->desc.caps.dwCaps |= DDSCAPS_FRONTBUFFER;
        if (s_had_flip && !(a->desc.caps.dwCaps & DDSCAPS_PRIMARYSURFACE)) a->desc.caps.dwCaps &= ~DDSCAPS_FRONTBUFFER;
    }
    return DD_OK;
}
HRESULT SurfIface::DeleteAttachedSurface(DWORD flags, void *p)
{
    Surface *rel = nullptr;
    HRESULT hr = DDERR_SURFACENOTATTACHED;
    auto ap = p ? to_surface(p) : SurfPin{};
    {
        Guard g;
        if (flags) return DDERR_INVALIDPARAMS;
        if (!p) return DDERR_CANNOTDETACHSURFACE;   /* NULL detaches nothing (Wine's answer, the testable reference) */
        Surface *a = ap.get();
        if (!a) return DDERR_INVALIDPARAMS;   /* bug: an invalid pointer was taken for NULL and detached the first surface */
        for (size_t i = 0; i < s->attached.size(); i++) {
            if (s->attached[i] != a) continue;
            if (!s->attached_ver[i]) return DDERR_CANNOTDETACHSURFACE;   /* part of the complex surface */
            if (s->attached_ver[i] != ver) return DDERR_SURFACENOTATTACHED;
            Surface *x = s->attached[i];
            bool was_flip_link = !(x->desc.caps.dwCaps & DDSCAPS_ZBUFFER);
            if (was_flip_link && !s->root->chain.empty()) {
                Surface *nxt = nullptr;
                for (size_t k = 0; k < x->attached.size(); k++)
                    if (!x->attached_ver[k] && !(x->attached[k]->desc.caps.dwCaps & DDSCAPS_ZBUFFER)) {
                        nxt = x->attached[k];
                        x->attached.erase(x->attached.begin() + (long)k);
                        x->attached_ver.erase(x->attached_ver.begin() + (long)k);
                        break;
                    }
                if (nxt) {
                    s->attached[i] = nxt;
                    s->attached_ver[i] = 0;
                    if (ver == 1 && s == s->root) surf_iface_addref(nxt, ver);
                } else {
                    s->attached.erase(s->attached.begin() + (long)i);
                    s->attached_ver.erase(s->attached_ver.begin() + (long)i);
                }
                s->root->chain.erase(std::remove(s->root->chain.begin(), s->root->chain.end(), x), s->root->chain.end());
                if (s->root->desc.dwBackBufferCount > 0) s->root->desc.dwBackBufferCount--;
                x->parents.erase(std::remove(x->parents.begin(), x->parents.end(), s), x->parents.end());
                clear_manual_flip_caps_if_unlinked(x);
                rel = x; hr = DD_OK;
                break;
            }
            /* Manual flip ring (s -> x -> nxt): splice nxt onto s so the ring stays intact (Win11). */
            if (was_flip_link) {
                Surface *nxt = nullptr;
                int nxt_ver = 0;
                for (size_t k = 0; k < x->attached.size(); k++)
                    if (!(x->attached[k]->desc.caps.dwCaps & DDSCAPS_ZBUFFER) && x->attached[k] != s) {
                        nxt = x->attached[k];
                        if (!tt::try_vec_grow(nxt->parents, nxt->parents.size() + 1)) return DDERR_OUTOFMEMORY;
                        nxt_ver = x->attached_ver[k];
                        x->attached.erase(x->attached.begin() + (long)k);
                        x->attached_ver.erase(x->attached_ver.begin() + (long)k);
                        break;
                    }
                if (nxt) {
                    s->attached[i] = nxt;
                    s->attached_ver[i] = nxt_ver ? nxt_ver : ver;
                    nxt->parents.erase(std::remove(nxt->parents.begin(), nxt->parents.end(), x), nxt->parents.end());
                    nxt->parents.push_back(s);
                    x->parents.erase(std::remove(x->parents.begin(), x->parents.end(), s), x->parents.end());
                    if (s->desc.caps.dwCaps & (DDSCAPS_PRIMARYSURFACE | DDSCAPS_FRONTBUFFER))
                        nxt->desc.caps.dwCaps |= DDSCAPS_BACKBUFFER;
                    clear_manual_flip_caps_if_unlinked(x);
                    rel = x; hr = DD_OK;
                    break;
                } else if (ver == 1) {
                    /* Win11 ddraw1 re-attach quirk: deleting the tail of a 3+ surface manual flip ring
                     * adds an extra ref to the ring head when closing the ring. */
                    if (Surface *wrap = manual_flip_head(x); wrap && wrap != s)
                        surf_iface_addref(wrap, ver);
                }
            }
            s->attached.erase(s->attached.begin() + (long)i); s->attached_ver.erase(s->attached_ver.begin() + (long)i);
            x->parents.erase(std::find(x->parents.begin(), x->parents.end(), s));
            if (was_flip_link) {
                clear_manual_flip_caps_if_unlinked(s);
                clear_manual_flip_caps_if_unlinked(x);
            }
            rel = x; hr = DD_OK;
            break;
        }
        /* Implicit reverse/wrap-around link of a manual flip attachment cannot be detached from the attached side. */
        if (!rel && !(s->desc.caps.dwCaps & DDSCAPS_ZBUFFER) &&
            (std::find(s->parents.begin(), s->parents.end(), a) != s->parents.end() || manual_flip_head(s) == a))
            return DDERR_CANNOTDETACHSURFACE;
    }
    if (rel) surf_iface_release(rel, ver);
    return hr;
}
struct EnumSurfList {
    std::vector<Surface *> items;
    size_t next = 0;
    int sv = 1;
};
static void enum_surf_list_undo(void *p)
{
    auto *st = static_cast<EnumSurfList *>(p);
    tt::UnwindUndo undo(st, enum_surf_list_undo);
    while (st->next < st->items.size()) {
        Surface *cur = st->items[st->next++];
        surf_iface_release(cur, st->sv);
    }
    undo.end();
    delete st;
}
static HRESULT run_enum_surf_list(EnumSurfList *st, int ver, void *ctx, ENUMSURF cb)
{
    tt::UnwindUndo undo(st, enum_surf_list_undo);
    GuestHeapBuf<DDSD2> go;
    if (!go.p) { undo.end(); enum_surf_list_undo(st); return DDERR_OUTOFMEMORY; }
    while (st->next < st->items.size()) {
        Surface *cur = st->items[st->next];
        memset(go.p, 0, sizeof(DDSD2));
        go.p->dwSize = ver >= 4 ? SD2_SIZE : SD1_SIZE;
        { Guard g; desc_out(cur, go.p); }
        /* Advance next before invoking cb: the callback owns the reference it is given. */
        st->next++;
        HRESULT r = 0;
        { tt::AppCall app; r = cb(surf_iface(cur, st->sv), go.p, ctx); }
        if (!r) break;
    }
    undo.end();
    enum_surf_list_undo(st);
    return DD_OK;
}
HRESULT SurfIface::EnumAttachedSurfaces(void *ctx, ENUMSURF cb)
{
    if (!dd_code_ptr_ok((const void *)cb)) return DDERR_INVALIDPARAMS;
    auto *st = new (std::nothrow) EnumSurfList();
    if (!st) return DDERR_OUTOFMEMORY;
    st->sv = ver;
    bool ok = true;
    {
        Guard g;
        if (!tt::try_vec_grow(st->items, s->attached.size())) ok = false;
        else { st->items = s->attached; for (Surface *a : st->items) surf_iface_addref(a, ver); }
    }
    if (!ok) { delete st; return DDERR_OUTOFMEMORY; }
    return run_enum_surf_list(st, ver, ctx, cb);
}
HRESULT SurfIface::GetAttachedSurface(DDSCAPS2 *caps, void **out)
{
    if (!caps || !out || !tt_mem_writable(out, sizeof(*out))) return DDERR_INVALIDPARAMS;
    DDSCAPS2 cval = {};
    size_t csz = ver >= 4 ? sizeof(DDSCAPS2) : sizeof(DWORD);
    if (!tt_peek_copy(&cval, caps, csz) || !tt_poke(out, static_cast<void *>(nullptr))) return DDERR_INVALIDPARAMS;
    DWORD want = cval.dwCaps, want2 = ver >= 4 ? cval.dwCaps2 : 0;
    Surface *hit_s = nullptr;
    void *res = nullptr;
    {
        Guard g;
        Surface *hit = nullptr;
        for (Surface *a : s->attached)
            if ((a->desc.caps.dwCaps & want) == want && (a->desc.caps.dwCaps2 & want2) == want2) {
                if (hit) return DDERR_INVALIDPARAMS;   /* more than one matches */
                hit = a;
            }
        if (Surface *wrap = manual_flip_head(s))
            if ((wrap->desc.caps.dwCaps & want) == want && (wrap->desc.caps.dwCaps2 & want2) == want2) {
                if (hit && hit != wrap) return DDERR_INVALIDPARAMS;
                hit = wrap;
            }
        if (!hit) return DDERR_NOTFOUND;
        sync_display_mode_locked();
        if (s->lost || hit->lost) return DDERR_SURFACELOST;
        hit_s = hit;
        res = surf_iface(hit, ver);
        surf_iface_addref(hit, ver);
    }
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, res)) {
        surf_iface_release(hit_s, ver);
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}

HRESULT TT_NOSP SurfIface::Blt(RECT *dr, void *srcp, RECT *sr, DWORD flags, DDBLTFX *fx)
{
    RECT dr_v = {}, sr_v = {};
    DDBLTFX fx_v = {};
    if (dr) {
        if (!dd_readable(dr, sizeof(RECT))) return DDERR_INVALIDPARAMS;
        tt_block_move(&dr_v, dr, sizeof(RECT));
    }
    if (sr) {
        if (!dd_readable(sr, sizeof(RECT))) return DDERR_INVALIDPARAMS;
        tt_block_move(&sr_v, sr, sizeof(RECT));
    }
    const DWORD fx_flags = DDBLT_DDFX | DDBLT_COLORFILL | DDBLT_DEPTHFILL | DDBLT_ROP | DDBLT_KEYDESTOVERRIDE | DDBLT_KEYSRCOVERRIDE;
    bool use_fx = false;
    if (flags & fx_flags) {
        if (!fx || !dd_readable(fx, sizeof(DDBLTFX))) return DDERR_INVALIDPARAMS;
        tt_block_move(&fx_v, fx, sizeof(DDBLTFX));
        use_fx = true;
    }
    PresentJob pj;
    HRESULT hr;
    auto sp = srcp ? to_surface(srcp) : SurfPin{};
    if (srcp && !sp) return DDERR_INVALIDPARAMS;
    {
        Guard g;
        hr = do_blt(s, dr ? &dr_v : nullptr, sp.get(), sr ? &sr_v : nullptr, flags, use_fx ? &fx_v : nullptr, ver, &pj);
    }
    pj.run();
    return hr;
}
HRESULT TT_NOSP SurfIface::BltFast(DWORD x, DWORD y, void *srcp, RECT *psr, DWORD flags)
{
    RECT sr_in = {};
    if (psr) {
        if (!dd_readable(psr, sizeof(RECT))) return DDERR_INVALIDPARAMS;
        tt_block_move(&sr_in, psr, sizeof(RECT));
    }
    PresentJob pj;
    HRESULT hr;
    auto sp = to_surface(srcp);
    if (!sp) return DDERR_INVALIDPARAMS;
    {
        Guard g;
        Surface *src = sp.get();
        if (flags & ~(DDBLTFAST_SRCCOLORKEY | DDBLTFAST_DESTCOLORKEY | DDBLTFAST_WAIT | DDBLTFAST_DONOTWAIT)) return DDERR_INVALIDPARAMS;
        if ((flags & (DDBLTFAST_SRCCOLORKEY | DDBLTFAST_DESTCOLORKEY)) == (DDBLTFAST_SRCCOLORKEY | DDBLTFAST_DESTCOLORKEY)) return DDERR_INVALIDPARAMS;
        if (s->clip) return DDERR_BLTFASTCANTCLIP;
        RECT sr = psr ? sr_in : full_rect(src);
        if (sr.left < 0 || sr.top < 0 || sr.left >= sr.right || sr.top >= sr.bottom || sr.right > (LONG)src->desc.dwWidth || sr.bottom > (LONG)src->desc.dwHeight)
            return DDERR_INVALIDRECT;
        if ((int64_t)x + (sr.right - sr.left) > s->desc.dwWidth || (int64_t)y + (sr.bottom - sr.top) > s->desc.dwHeight) return DDERR_INVALIDRECT;
        RECT dr = { (LONG)x, (LONG)y, (LONG)x + (sr.right - sr.left), (LONG)y + (sr.bottom - sr.top) };
        DWORD bf = (flags & DDBLTFAST_SRCCOLORKEY ? (DWORD)DDBLT_KEYSRC : 0u) | (flags & DDBLTFAST_DESTCOLORKEY ? (DWORD)DDBLT_KEYDEST : 0u);
        hr = do_blt(s, &dr, src, &sr, bf, nullptr, ver, &pj);
        /* BltFast with a key the surface does not have copies everything (DirectDraw ignores the flag) */
        if (hr == DDERR_INVALIDPARAMS && bf) hr = do_blt(s, &dr, src, &sr, 0, nullptr, ver, &pj);
    }
    pj.run();
    return hr;
}

struct FlipWaitState { Surface *s; DirectDraw *d; PresentJob pj; FlipWaitState *next_retired = nullptr; };
static constexpr unsigned FLIP_WAIT_POOL_CAP = 64;
static FlipWaitState *g_flip_wait_pool[FLIP_WAIT_POOL_CAP];
static int32_t g_flip_wait_pool_n = 0;
static uint32_t g_flip_wait_pool_hint = 0;

static FlipWaitState *flip_wait_try_pop(void)
{
    if (__atomic_load_n(&g_flip_wait_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_flip_wait_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < FLIP_WAIT_POOL_CAP; i++) {
        unsigned idx = (start + i) & (FLIP_WAIT_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_flip_wait_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (FlipWaitState *st = __atomic_exchange_n(&g_flip_wait_pool[idx], (FlipWaitState *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_flip_wait_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_flip_wait_pool_hint, idx, __ATOMIC_RELAXED);
            *st = { nullptr, nullptr, {}, nullptr };
            return st;
        }
    }
    return nullptr;
}
static bool flip_wait_try_push(FlipWaitState *st)
{
    if (!st) return false;
    if (__atomic_load_n(&g_flip_wait_pool_n, __ATOMIC_RELAXED) >= (int32_t)FLIP_WAIT_POOL_CAP) return false;
    *st = { nullptr, nullptr, {}, nullptr };
    unsigned start = __atomic_load_n(&g_flip_wait_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < FLIP_WAIT_POOL_CAP; i++) {
        unsigned idx = (start + i) & (FLIP_WAIT_POOL_CAP - 1u);
        if (__atomic_load_n(&g_flip_wait_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        FlipWaitState *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_flip_wait_pool[idx], &exp, st, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_flip_wait_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_flip_wait_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}
static void flip_wait_free(FlipWaitState *st)
{
    if (st && !flip_wait_try_push(st)) delete st;
}
static FlipWaitState *g_retired_flip_waits = nullptr;
static Surface *g_retired_flip_surfs = nullptr;
static DirectDraw *g_retired_flip_dds = nullptr;

static void flip_wait_repush_list(FlipWaitState *list)
{
    if (!list) return;
    FlipWaitState *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    FlipWaitState *h = __atomic_load_n(&g_retired_flip_waits, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_flip_waits, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    __atomic_store_n(&g_ddraw_retired_pending, 1u, __ATOMIC_RELEASE);
}
static void flip_surf_repush_list(Surface *list)
{
    if (!list) return;
    Surface *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    Surface *h = __atomic_load_n(&g_retired_flip_surfs, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_flip_surfs, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    __atomic_store_n(&g_ddraw_retired_pending, 1u, __ATOMIC_RELEASE);
}
static void flip_dd_repush_list(DirectDraw *list)
{
    if (!list) return;
    DirectDraw *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    DirectDraw *h = __atomic_load_n(&g_retired_flip_dds, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_flip_dds, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    __atomic_store_n(&g_ddraw_retired_pending, 1u, __ATOMIC_RELEASE);
}
static void surf_release_at_end(void *x)
{
    if (!x) return;
    Surface *r = static_cast<Surface *>(x)->root;
    if (__atomic_sub_fetch(&r->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        r->next_retired = nullptr;
        flip_surf_repush_list(r);
    }
}
static void dd_internal_release_at_end(void *x)
{
    if (!x) return;
    auto *d = static_cast<DirectDraw *>(x);
    if (__atomic_sub_fetch(&d->internal, 1, __ATOMIC_ACQ_REL) == 0) {
        d->next_retired = nullptr;
        flip_dd_repush_list(d);
    }
}
static void flip_wait_end_cleanup(void *x)
{
    if (!x) return;
    auto *st = static_cast<FlipWaitState *>(x);
    st->next_retired = nullptr;
    flip_wait_repush_list(st);
}
static void flip_wait_cleanup(void *x)
{
    auto *st = static_cast<FlipWaitState *>(x);
    if (!st) return;
    Surface *ps = st->s; DirectDraw *pd = st->d;
    PresentJob pj = st->pj;
    st->s = nullptr; st->d = nullptr; st->pj = {};
    flip_wait_free(st);
    pj.cancel();
    if (pd) dd_internal_release(pd);
    if (ps) surf_release(ps);
}
/* Drained strictly from unlocked ddraw entry points / SEH drain (never inside TT_RETIRE_DRAIN_HOOK, as surf_destroy_last runs guest COM/WndProc). */
static void WINAPI __attribute__((noinline, cold)) ddraw_drain_retired_ms()
{
    if (__builtin_expect(!__atomic_load_n(&g_ddraw_retired_pending, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush_w((void *)nullptr, [](void *p) { flip_wait_repush_list(static_cast<FlipWaitState *>(p)); }, /*at_end=*/true);
    tt::UnwindUndo repush_s((void *)nullptr, [](void *p) { flip_surf_repush_list(static_cast<Surface *>(p)); }, /*at_end=*/true);
    tt::UnwindUndo repush_d((void *)nullptr, [](void *p) { flip_dd_repush_list(static_cast<DirectDraw *>(p)); }, /*at_end=*/true);
    FlipWaitState *wlist = nullptr;
    Surface *slist = nullptr;
    DirectDraw *dlist = nullptr;
    {
        tt::NoStop ns;
        __atomic_store_n(&g_ddraw_retired_pending, 0u, __ATOMIC_RELEASE);
        wlist = __atomic_exchange_n(&g_retired_flip_waits, (FlipWaitState *)nullptr, __ATOMIC_ACQ_REL);
        slist = __atomic_exchange_n(&g_retired_flip_surfs, (Surface *)nullptr, __ATOMIC_ACQ_REL);
        dlist = __atomic_exchange_n(&g_retired_flip_dds, (DirectDraw *)nullptr, __ATOMIC_ACQ_REL);
        repush_w.held(wlist);
        repush_s.held(slist);
        repush_d.held(dlist);
    }
    while (wlist) {
        FlipWaitState *cur = wlist;
        {
            tt::NoStop ns;
            wlist = cur->next_retired;
            repush_w.held(wlist);
            cur->next_retired = nullptr;
        }
        flip_wait_cleanup(cur);
    }
    repush_w.end();
    while (slist) {
        Surface *cur = slist;
        {
            tt::NoStop ns;
            slist = cur->next_retired;
            repush_s.held(slist);
            cur->next_retired = nullptr;
        }
        surf_destroy_last(cur);
    }
    repush_s.end();
    while (dlist) {
        DirectDraw *cur = dlist;
        {
            tt::NoStop ns;
            dlist = cur->next_retired;
            repush_d.held(dlist);
            cur->next_retired = nullptr;
        }
        dd_internal_destroy_final(cur);
    }
    repush_d.end();
}
static void ddraw_drain_retired_cb(void *) { ddraw_drain_retired(); }

HRESULT SurfIface::Flip(void *target, DWORD flags)
{
    if (__builtin_expect(__atomic_load_n(&g_ddraw_retired_pending, __ATOMIC_ACQUIRE) != 0, 0))
        ddraw_drain_retired();
    int64_t wait_from = 0, due = 0;
    int intervals = 0, flip_mon = 0;
    bool do_wait = false;
    DirectDraw *d = nullptr;
    Surface *r = nullptr;
    PresentJob pj;
    auto tp = target ? to_surface(target) : SurfPin{};
    tt::UnwindUndo drain_seh((void *)1, ddraw_drain_retired_cb, /*at_end=*/false);
    tt::UnwindUndo d_undo((void *)nullptr, dd_internal_release_at_end, /*at_end=*/true);
    tt::UnwindUndo s_undo((void *)nullptr, surf_release_at_end, /*at_end=*/true);
    {
        Guard g;
        r = s->root;
        std::vector<Surface *> manual_ch;
        std::vector<Surface *> *chp = nullptr;
        if ((s->desc.caps.dwCaps & DDSCAPS_FLIP) && !r->chain.empty()) {
            if (s != r->chain[0]) return DDERR_NOTFLIPPABLE;   /* only the front buffer flips */
            chp = &r->chain;
        } else if ((s->desc.caps.dwCaps & (DDSCAPS_FLIP | DDSCAPS_FRONTBUFFER)) == (DDSCAPS_FLIP | DDSCAPS_FRONTBUFFER)) {
            if (!collect_manual_flip_chain(s, manual_ch)) return DDERR_OUTOFMEMORY;
            if (manual_ch.size() < 2) return DDERR_NOTFLIPPABLE;
            chp = &manual_ch;
        } else {
            return DDERR_NOTFLIPPABLE;
        }
        if ((flags & (DDFLIP_WAIT | DDFLIP_DONOTWAIT)) == (DDFLIP_WAIT | DDFLIP_DONOTWAIT)) return DDERR_INVALIDPARAMS;
        if ((flags & (DDFLIP_EVEN | DDFLIP_ODD)) == (DDFLIP_EVEN | DDFLIP_ODD)) return DDERR_INVALIDPARAMS;
        if (s->lost) return DDERR_SURFACELOST;
        std::vector<Surface *> &ch = *chp;
        for (Surface *c : ch) if (busy(c)) return DDERR_SURFACEBUSY;
        bool primary = is_primary_chain(s);
        if (primary && !(s->dd->coop & DDSCL_EXCLUSIVE)) return DDERR_NOEXCLUSIVEMODE;
        if (target) {
            Surface *t = tp.get();
            if (!t) return DDERR_INVALIDPARAMS;
            if (t == s || std::find(ch.begin(), ch.end(), t) == ch.end()) return DDERR_NOTFLIPPABLE;
            std::swap(s->st, t->st);
            if (primary) {
                if (s->dd->gdi_surface == s) s->dd->gdi_surface = t;
                else if (s->dd->gdi_surface == t) s->dd->gdi_surface = s;
            }
            t->uniq++;
        } else {
            Storage *first = ch[0]->st;
            for (size_t i = 0; i + 1 < ch.size(); i++) { ch[i]->st = ch[i + 1]->st; ch[i]->uniq++; }
            ch.back()->st = first;
            ch.back()->uniq++;
            if (primary && s->dd->gdi_surface) {
                auto it = std::find(ch.begin(), ch.end(), s->dd->gdi_surface);
                if (it != ch.end()) {
                    size_t idx = (size_t)(it - ch.begin());
                    s->dd->gdi_surface = ch[(idx + ch.size() - 1) % ch.size()];
                }
            }
        }
        s->uniq++;
        if (!primary) return DD_OK;
        /* one flip per refresh (DDFLIP_INTERVALn: n), unless DDFLIP_NOVSYNC */
        d = s->dd;
        flip_mon = dd_monitor(d);
        if (!(flags & DDFLIP_NOVSYNC)) {
            intervals = (int)((flags & DDFLIP_INTERVALMASK) >> 24);
            if (intervals < 1) intervals = 1;
            wait_from = d->last_flip;
        }
        if (wait_from) {
            due = wait_from;
            for (int i = 0; i < intervals; i++) due = tt_vblank_next(flip_mon, due);
            if (now_ns() < due) {
                /* Wait off-lock so other threads keep blitting; pin s and d across the wait. */
                surf_addref(s);
                s_undo.held(s);
                dd_internal_addref(d);
                d_undo.held(d);
                do_wait = true;
            }
        }
        if (!do_wait && d->primary == r) {
            d->last_flip = now_ns();
            pj = prepare_present(d, full_rect(s));
        }
    }
    if (do_wait) {
        auto drop_s_atomic = [&]() {
            Surface *root = s->root;
            bool last = false;
            {
                tt::NoStop ns;
                s_undo.end();
                last = (__atomic_sub_fetch(&root->refs, 1, __ATOMIC_ACQ_REL) == 0);
            }
            if (__builtin_expect(last, 0)) surf_destroy_last(root);
        };
        auto drop_d_atomic = [&]() {
            bool last = false;
            {
                tt::NoStop ns;
                d_undo.end();
                last = (__atomic_sub_fetch(&d->internal, 1, __ATOMIC_ACQ_REL) == 0);
            }
            if (__builtin_expect(last, 0)) dd_internal_destroy_final(d);
        };
        tt::UnwindUndo wait_undo((void *)nullptr, flip_wait_end_cleanup, /*at_end=*/true);
        FlipWaitState *wst = nullptr;
        {
            tt::NoStop ns;
            wst = flip_wait_try_pop();
            if (!wst) wst = new (std::nothrow) FlipWaitState{ nullptr, nullptr, {}, nullptr };
            if (wst) wait_undo.held(wst);
        }
        if (wst) {
            tp.reset();
            for (int i = 0; i < intervals && now_ns() < due; i++) tt_vblank_wait(flip_mon, i ? now_ns() : wait_from);
            {
                Guard g;
                if (d->primary == r && !s->lost) {
                    d->last_flip = now_ns();
                    wst->pj = prepare_present(d, full_rect(s));
                }
            }
            /* Release s first (outside g_lock); wait_undo and d_undo keep wst, d, and wst->pj protected if PrivData::unk->Release unwinds. */
            drop_s_atomic();
            {
                tt::NoStop ns;
                wait_undo.end();
                pj = wst->pj;
                wst->pj = {};
                if (flip_wait_try_push(wst)) wst = nullptr;
            }
            delete wst;
            drop_d_atomic();
        } else {
            wait_undo.end();
            tp.reset();
            for (int i = 0; i < intervals && now_ns() < due; i++) tt_vblank_wait(flip_mon, i ? now_ns() : wait_from);
            drop_s_atomic();
            {
                Guard g;
                if (d->primary == r && !d->primary->lost) {
                    d->last_flip = now_ns();
                    pj = prepare_present(d, full_rect(d->primary));
                }
            }
            drop_d_atomic();
        }
    }
    drain_seh.end();
    pj.run();
    return DD_OK;
}
HRESULT SurfIface::GetBltStatus(DWORD flags)
{
    if (flags != 1 /* DDGBS_CANBLT */ && flags != 2 /* DDGBS_ISBLTDONE */) return DDERR_INVALIDPARAMS;
    return DD_OK;
}
HRESULT SurfIface::GetFlipStatus(DWORD flags)
{
    if (flags != 1 /* DDGFS_CANFLIP */ && flags != 2 /* DDGFS_ISFLIPDONE */) return DDERR_INVALIDPARAMS;
    Guard g;
    if (!(s->desc.caps.dwCaps & DDSCAPS_FLIP)) return DDERR_NOTFLIPPABLE;
    return DD_OK;
}
HRESULT TT_NOSP SurfIface::GetCaps(DDSCAPS2 *caps)
{
    size_t csz = ver >= 4 ? sizeof(DDSCAPS2) : sizeof(DWORD);
    if (!caps || !dd_writable(caps, csz)) return DDERR_INVALIDPARAMS;
    DDSCAPS2 out_c;
    { Guard g; out_c = s->desc.caps; }
    return dd_writable(caps, csz) && tt_poke_copy_raw(caps, &out_c, csz) ? DD_OK : DDERR_INVALIDPARAMS;
}
HRESULT SurfIface::GetClipper(void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return DDERR_INVALIDPARAMS;
    if (!tt_poke(out, (void *)nullptr)) return DDERR_INVALIDPARAMS;
    Clipper *got = nullptr;
    {
        Guard g;
        if (!s->clip) return DDERR_NOCLIPPERATTACHED;
        s->clip->AddRef();
        got = s->clip;
    }
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)static_cast<IClip *>(got))) {
        got->Release();
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
HRESULT TT_NOSP SurfIface::SetClipper(void *p)
{
    ClipPin c = p ? to_clipper(p) : ClipPin{};
    if (p && !c) return DDERR_INVALIDPARAMS;
    Clipper *old = nullptr;
    {
        Guard g;
        old = s->clip;
        s->clip = c.detach();
    }
    if (old) old->Release();
    return DD_OK;
}
TT_NOSP HRESULT SurfIface::GetColorKey(DWORD flags, DDCOLORKEY *key)
{
    if (!key || !tt_mem_writable(key, sizeof(*key))) return DDERR_INVALIDPARAMS;
    DDCOLORKEY out_k;
    {
        Guard g;
        DWORD f = flags == DDCKEY_SRCBLT ? DDSD_CKSRCBLT : flags == DDCKEY_DESTBLT ? DDSD_CKDESTBLT :
                  flags == DDCKEY_SRCOVERLAY ? DDSD_CKSRCOVERLAY : flags == DDCKEY_DESTOVERLAY ? (DWORD)DDSD_CKDESTOVERLAY : 0u;
        if (!f) return DDERR_INVALIDPARAMS;
        if (!(s->desc.dwFlags & f)) return DDERR_NOCOLORKEY;
        out_k = f == DDSD_CKSRCBLT ? s->desc.ckSrcBlt : f == DDSD_CKDESTBLT ? s->desc.ckDestBlt : f == DDSD_CKSRCOVERLAY ? s->desc.ckSrcOverlay : s->desc.ckDestOverlay;
    }
    return tt_mem_writable(key, sizeof(out_k)) && tt_poke_copy(key, &out_k, sizeof(out_k)) ? DD_OK : DDERR_INVALIDPARAMS;
}
TT_NOSP HRESULT SurfIface::SetColorKey(DWORD flags, DDCOLORKEY *key)
{
    DDCOLORKEY k = {};
    if (key && !tt_peek_copy(&k, key, sizeof(DDCOLORKEY))) return DDERR_INVALIDPARAMS;
    Guard g;
    DWORD which = flags & ~DDCKEY_COLORSPACE;
    DWORD f = which == DDCKEY_SRCBLT ? DDSD_CKSRCBLT : which == DDCKEY_DESTBLT ? DDSD_CKDESTBLT :
              which == DDCKEY_SRCOVERLAY ? DDSD_CKSRCOVERLAY : which == DDCKEY_DESTOVERLAY ? (DWORD)DDSD_CKDESTOVERLAY : 0u;
    if (!f) return DDERR_INVALIDPARAMS;
    if (ver == 7 && (s->desc.caps.dwCaps2 & DDSCAPS2_MIPMAPSUBLEVEL)) return DDERR_NOTONMIPMAPSUBLEVEL;   /* DD7: top level only */
    if (f == DDSD_CKSRCOVERLAY || f == DDSD_CKDESTOVERLAY) return DDERR_NOTAOVERLAYSURFACE;
    if (!key) {
        s->desc.dwFlags &= ~f;
        if (f == DDSD_CKSRCBLT) s->desc.ckSrcBlt = {};
        return DD_OK;
    }
    if (!(flags & DDCKEY_COLORSPACE)) k.hi = k.lo;   /* one colour: the high value is the low one */
    else if (k.lo != k.hi) return DDERR_NOCOLORKEYHW;
    if (f == DDSD_CKSRCBLT) s->desc.ckSrcBlt = k; else s->desc.ckDestBlt = k;
    s->desc.dwFlags |= f;
    return DD_OK;
}
HRESULT SurfIface::GetDC(HDC *out)
{
    if (!out || !tt_mem_writable(out, sizeof(HDC))) return DDERR_INVALIDPARAMS;
    HDC dc = nullptr;
    bool clear_out = false;
    bool newly_acquired = false;
    HRESULT hr = DD_OK;
    {
        Guard g;
        if (s->dc_out) {
            if (is_dataexchange(s) && s->st->dc) dc = s->st->dc;
            else hr = DDERR_DCALREADYCREATED;
        } else {
            clear_out = true;
            if (s->lost) hr = DDERR_SURFACELOST;
            else if (s->locked && !(s->lock_flags & DDLOCK_READONLY) && !is_dataexchange(s)) hr = DDERR_SURFACEBUSY;
            /* Vista+ / Win11 26100: GetDC is unsupported on 4444 and ABGR/XBGR 8888 surfaces */
            else if (s->fmt.kind == K_RGB &&
                     ((s->fmt.bpp == 16 && s->fmt.masks[0] == 0x0f00u && s->fmt.masks[1] == 0x00f0u && s->fmt.masks[2] == 0x000fu) ||
                      (s->fmt.bpp == 32 && s->fmt.masks[0] == 0x000000ffu && s->fmt.masks[1] == 0x0000ff00u && s->fmt.masks[2] == 0x00ff0000u)))
                hr = DDERR_CANTCREATEDC;
            else if (!ensure_dib_synced(s)) hr = DDERR_CANTCREATEDC;
            else {
                sync_palette(s, s->st);
                dc = storage_dc(s->st);
                if (!dc) hr = DDERR_CANTCREATEDC;
                else { s->dc_out = true; newly_acquired = true; }
            }
        }
    }
    if (hr != DD_OK) {
        if (clear_out) tt_poke(out, (HDC)nullptr);
        return hr;
    }
    if (!tt_poke(out, dc)) {
        if (newly_acquired) { Guard g; s->dc_out = false; }
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
HRESULT TT_NOSP SurfIface::ReleaseDC(HDC dc)
{
    PresentJob pj;
    {
        Guard g;
        if (!s->dc_out) {
            if (is_dataexchange(s) && s->st->dc && dc == s->st->dc) return DD_OK;
            return DDERR_NODC;
        }
        if (dc != s->st->dc) return DDERR_INVALIDPARAMS;
        if (s->st->dib_bits) {
            LONG row_bytes = std::min(s->st->pitch, s->st->dib_pitch);
            for (DWORD y = 0; y < s->st->dib_h; y++) {
                uint8_t *dst_row = s->st->bits + (size_t)y * s->st->pitch;
                const uint8_t *src_row = s->st->dib_bits + (size_t)y * s->st->dib_pitch;
                if (s->st->client) {
                    if (!tt_poke_copy(dst_row, src_row, (size_t)row_bytes)) {
                        s->dc_out = false;
                        return DDERR_INVALIDPARAMS;
                    }
                } else {
                    dd_row_copy_inline(dst_row, src_row, (size_t)row_bytes);
                }
            }
        }
        s->dc_out = false;
        s->uniq++;
        if (__builtin_expect(is_primary_chain(s) && s == front_of(s), 0)) {
            RECT fr = full_rect(s);
            primary_damage_out(s, &fr, &pj);
        }
    }
    pj.run();
    return DD_OK;
}
HRESULT SurfIface::GetPalette(void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<void *>(nullptr))) return DDERR_INVALIDPARAMS;
    Palette *got = nullptr;
    {
        Guard g;
        /* a back buffer reports its chain's palette; a mipmap sublevel has none (Windows) */
        Palette *p = s->pal ? s->pal : (s->root != s && !(s->desc.caps.dwCaps2 & DDSCAPS2_MIPMAPSUBLEVEL) ? s->root->pal : nullptr);
        if (!p) return DDERR_NOPALETTEATTACHED;
        p->AddRef();
        got = p;
    }
    void *res = static_cast<IPal *>(got);
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, res)) {
        got->Release();
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
HRESULT TT_NOSP SurfIface::SetPalette(void *pp)
{
    PalPin p = pp ? to_palette(pp) : PalPin{};
    if (pp && !p) return DDERR_INVALIDPARAMS;
    Palette *old_pal = nullptr;
    PresentJob pj;
    {
        Guard g;
        if (ver == 7 && (s->desc.caps.dwCaps2 & DDSCAPS2_MIPMAPSUBLEVEL)) return DDERR_NOTONMIPMAPSUBLEVEL;   /* DD7: top level only */
        if (s->lost) return DDERR_SURFACELOST;
        if (p && (p->flags & DDPCAPS_ALPHA) && !(s->desc.caps.dwCaps & DDSCAPS_TEXTURE)) return DDERR_INVALIDSURFACETYPE;
        if (p && s->fmt.kind != K_PAL8 && s->fmt.kind != K_PAL4) return DDERR_INVALIDPIXELFORMAT;
        old_pal = s->pal;
        s->pal = p.detach();
        s->uniq++;
        s->st->pal_applied = 0;
        if (__builtin_expect(is_primary_chain(s), 0)) {
            for (Surface *c : s->root->chain) c->st->pal_applied = 0;
            Surface *fr_s = front_of(s);
            fr_s->st->pal_applied = 0;
            RECT fr = full_rect(s);
            primary_damage_out(fr_s, &fr, &pj);
        }
    }
    pj.run();
    palette_release(old_pal);
    return DD_OK;
}
HRESULT TT_NOSP SurfIface::GetPixelFormat(DDPIXELFORMAT *pf)
{
    if (!pf || !dd_writable(pf, sizeof(*pf))) return DDERR_INVALIDPARAMS;
    DDPIXELFORMAT tmp;
    { Guard g; tt_block_move(&tmp, &s->desc.pf, sizeof(DDPIXELFORMAT)); }
    return dd_writable(pf, sizeof(DDPIXELFORMAT)) && tt_poke_copy_raw(pf, &tmp, sizeof(DDPIXELFORMAT)) ? DD_OK : DDERR_INVALIDPARAMS;
}
HRESULT TT_NOSP SurfIface::GetSurfaceDesc(DDSD2 *d)
{
    DWORD dsize = 0;
    if (!d || !tt_peek_u32(d, &dsize)) return DDERR_INVALIDPARAMS;
    if (dsize != (ver >= 4 ? SD2_SIZE : SD1_SIZE)) return DDERR_INVALIDPARAMS;
    if (!dd_writable(d, desc_out_bytes(dsize, false))) return DDERR_INVALIDPARAMS;
    DDSD2 tmp;
    tmp.dwSize = dsize;
    { Guard g; desc_out(s, &tmp); }
    return desc_poke(d, tmp, dsize, false) ? DD_OK : DDERR_INVALIDPARAMS;
}
static WINAPI TT_NOSP __attribute__((noinline, noipa)) bool excl_fg_lost(DirectDraw *d)
{
    if (!(d->coop & DDSCL_EXCLUSIVE) || !d->hwnd || !w32.GetForegroundWindow) return false;
    HWND fg = w32.GetForegroundWindow();
    /* NULL foreground (e.g. during async cross-thread SetForegroundWindow) means exclusive focus is lost. */
    if (fg == d->hwnd || (d->focus_hwnd && fg == d->focus_hwnd) || (d->device_hwnd && fg == d->device_hwnd)) return false;
    for (Surface *s : d->surfaces) if (s->desc.caps.dwCaps & DDSCAPS_VIDEOMEMORY) s->lost = true;
    return true;
}
HRESULT TT_NOSP SurfIface::IsLost()
{
    Guard g;
    sync_display_mode_locked();
    excl_fg_lost(s->dd);
    return s->lost ? DDERR_SURFACELOST : DD_OK;
}
HRESULT SurfIface::Restore()
{
    Guard g;
    if (excl_fg_lost(s->dd) && (s->desc.caps.dwCaps & DDSCAPS_VIDEOMEMORY)) return (HRESULT)DDH(587) /* DDERR_WRONGMODE */;
    Surface *r = s->root;
    if (r == s->dd->primary) {   /* a primary that no longer matches the display mode is in the wrong mode */
        DWORD w, h, bpp;
        current_mode(s->dd, &w, &h, &bpp);
        if (w != s->desc.dwWidth || h != s->desc.dwHeight || bpp != s->desc.pf.dwRGBBitCount) return (HRESULT)DDH(587) /* DDERR_WRONGMODE */;
    }
    std::vector<Surface *> all;   /* the whole complex surface: flip chain, mipmap levels */
    if (!complex_members(r, all)) return DDERR_OUTOFMEMORY;
    for (Surface *c : all) c->lost = false;
    return DD_OK;
}
HRESULT TT_NOSP SurfIface::Lock(RECT *pr, DDSD2 *d, DWORD flags, HANDLE ev)
{
    (void)ev;
    DWORD dsize = 0;
    if (!d || !tt_peek_u32(d, &dsize)) return DDERR_INVALIDPARAMS;
    if (!dd_writable(d, desc_out_bytes(dsize, ver >= 4))) return DDERR_INVALIDPARAMS;
    RECT in_r = {};
    if (pr && !tt_peek_copy(&in_r, pr, sizeof(RECT))) return DDERR_INVALIDPARAMS;
    DDSD2 tmp;
    tmp.dwSize = dsize;
    HRESULT hr = DD_OK;
    bool clear_ptr = false;
    {
        Guard g;
        bool ignore_size = s->creator_ver == 7 && (s->desc.caps.dwCaps & DDSCAPS_TEXTURE) && !(s->desc.caps.dwCaps & DDSCAPS_VIDEOMEMORY);
        if (!ignore_size && dsize != SD1_SIZE && dsize != SD2_SIZE) return DDERR_INVALIDPARAMS;
        clear_ptr = true;
        if (s->lost) { hr = DDERR_SURFACELOST; }
        else if (s->locked || (s->dc_out && !is_dataexchange(s))) { hr = DDERR_SURFACEBUSY; }
        else {
            RECT r = full_rect(s);
            if (pr) {
                if (in_r.left < 0 || in_r.top < 0 || in_r.left > in_r.right || in_r.top > in_r.bottom ||
                    in_r.right > (LONG)s->desc.dwWidth || in_r.bottom > (LONG)s->desc.dwHeight) {
                    if (!ignore_size) hr = DDERR_INVALIDPARAMS;
                } else {
                    r = in_r;
                    if (s->fmt.kind == K_BLOCK && (s->desc.caps.dwCaps & DDSCAPS_VIDEOMEMORY) && ((r.left | r.top | r.right | r.bottom) & 3))
                        hr = DDERR_INVALIDPARAMS;
                }
            }
            if (hr == DD_OK) {
                s->locked = true; s->lock_rect = r; s->lock_flags = flags;
                desc_out(s, &tmp, ver >= 4);
                if (s->fmt.kind == K_BLOCK) tmp.lpSurface = s->st->bits + (size_t)(r.top / 4) * s->st->pitch + (size_t)(r.left / 4) * (s->fmt.bpp == 4 ? 8 : 16);
                else if (s->fmt.kind == K_PAL4) tmp.lpSurface = s->st->bits + (size_t)r.top * s->st->pitch + (size_t)r.left / 2;
                else tmp.lpSurface = s->st->bits + (size_t)r.top * s->st->pitch + (size_t)r.left * (size_t)fmt_bytes(s->fmt);
            }
        }
    }
    if (hr != DD_OK) {
        if (clear_ptr && dd_writable(&d->lpSurface, sizeof(d->lpSurface))) tt_poke(&d->lpSurface, static_cast<void *>(nullptr));
        return hr;
    }
    if (!desc_poke(d, tmp, dsize, ver >= 4)) {
        Guard g;
        s->locked = false;
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
HRESULT TT_NOSP SurfIface::Unlock(void *)
{
    PresentJob pj;
    {
        Guard g;
        if (!s->locked) return DDERR_NOTLOCKED;
        s->locked = false;
        if (!(s->lock_flags & DDLOCK_READONLY)) {
            s->uniq++;
            if (__builtin_expect(is_primary_chain(s) && s == front_of(s), 0))
                primary_damage_out(s, &s->lock_rect, &pj);
        } else if (__builtin_expect(is_primary_chain(s) && s == front_of(s) && !rect_empty(s->dd->pending), 0)) {
            primary_damage_out(s, &s->dd->pending, &pj);
        }
    }
    pj.run();
    return DD_OK;
}
HRESULT SurfIface::GetDDInterface(void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return DDERR_INVALIDPARAMS;
    void *res = nullptr;
    {
        Guard g;
        int v = s->creator_ver ? s->creator_ver : (ver == 7 ? 7 : ver == 4 ? 4 : 1);
        res = dd_iface(s->dd, v);
        ((tt::IUnknown *)res)->AddRef();
    }
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, res)) {
        ((tt::IUnknown *)res)->Release();
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
HRESULT SurfIface::SetSurfaceDesc(DDSD2 *d, DWORD flags)
{
    DWORD dsize = 0;
    if (!d || flags || !tt_peek_u32(d, &dsize)) return DDERR_INVALIDPARAMS;
    if (dsize != (ver >= 4 ? SD2_SIZE : SD1_SIZE)) return DDERR_INVALIDPARAMS;
    size_t copy_sz = ver >= 4 ? SD2_SIZE : offsetof(DDSD2, caps) + sizeof(DWORD);
    DDSD2 req = {};
    if (!tt_peek_copy(&req, d, copy_sz)) return DDERR_INVALIDPARAMS;
    Guard g;
    bool sys_mip = (s->desc.caps.dwCaps & (DDSCAPS_SYSTEMMEMORY | DDSCAPS_MIPMAP)) == (DDSCAPS_SYSTEMMEMORY | DDSCAPS_MIPMAP);
    if ((!sys_mip && (s->root != s || !s->root->chain.empty())) || (s->desc.caps.dwCaps & DDSCAPS_PRIMARYSURFACE) ||
        !(s->desc.caps.dwCaps & DDSCAPS_SYSTEMMEMORY) ||
        (s->desc.caps.dwCaps2 & (DDSCAPS2_TEXTUREMANAGE | DDSCAPS2_D3DTEXTUREMANAGE)))
        return DDERR_INVALIDSURFACETYPE;
    const DWORD ok = DDSD_LPSURFACE | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PITCH | DDSD_PIXELFORMAT | DDSD_CAPS;
    if (!(req.dwFlags & DDSD_LPSURFACE) || (req.dwFlags & ~ok) || !req.lpSurface) return DDERR_INVALIDPARAMS;
    if ((req.dwFlags & DDSD_CAPS) && req.caps.dwCaps != 0) return DDERR_INVALIDCAPS;
    if (busy(s)) return DDERR_SURFACEBUSY;
    if (((req.dwFlags & DDSD_WIDTH) != 0) != ((req.dwFlags & DDSD_PITCH) != 0)) return DDERR_INVALIDPARAMS;
    DWORD w = req.dwFlags & DDSD_WIDTH ? req.dwWidth : s->desc.dwWidth, h = req.dwFlags & DDSD_HEIGHT ? req.dwHeight : s->desc.dwHeight;
    if (!w || !h || w > (DWORD)INT32_MAX || h > (DWORD)INT32_MAX) return DDERR_INVALIDPARAMS;
    Fmt f = s->fmt;
    DDPIXELFORMAT pf = s->desc.pf;
    if (req.dwFlags & DDSD_PIXELFORMAT) { if (!fmt_from_pf(req.pf, &f)) return DDERR_INVALIDPIXELFORMAT; pf = req.pf; }
    LONG min_pitch = fmt_pitch(f, w);
    LONG pitch = req.dwFlags & DDSD_PITCH ? req.lPitch : s->st->pitch;
    uint64_t rows = fmt_rows(f, h);
    uint64_t span = rows ? (rows - 1u) * (uint64_t)pitch + (uint64_t)min_pitch : 0;
    if (!min_pitch || pitch <= 0 || (pitch & 3) || (uint64_t)pitch * rows > 0x7FFFFFFFull || span > 0x7FFFFFFFull)
        return DDERR_INVALIDPARAMS;
    Storage *st = new (std::nothrow) Storage();
    if (!st) return E_OUTOFMEMORY;
    st->bits = (uint8_t *)req.lpSurface; st->pitch = pitch; st->size = (size_t)pitch * fmt_rows(f, h); st->client = true;
    storage_release(s->st);
    s->st = st; s->fmt = f; s->desc.pf = pf; s->desc.dwWidth = w; s->desc.dwHeight = h; s->client_mem = true;
    s->uniq++;
    return DD_OK;
}
HRESULT SurfIface::SetPrivateData(const GUID &tag, void *data, DWORD size, DWORD flags)
{
    const GUID *ptag = tt_refiid_ptr(tag);
    GUID g_tag;
    if (!ptag || !tt_peek_copy(&g_tag, ptag, sizeof(GUID))) return DDERR_INVALIDPARAMS;
    if (!data || (flags & ~DDSPD_IUNKNOWNPOINTER)) return DDERR_INVALIDPARAMS;
    tt::SelfPin pin(this);
    PrivData p;
    p.tag = g_tag;
    if (flags & DDSPD_IUNKNOWNPOINTER) {
        if (size != sizeof(void *)) return DDERR_INVALIDPARAMS;
        if (!tt_probe_com_slots(data, { 1, 2 }, false)) return DDERR_INVALIDPARAMS;
        p.unk = (tt::IUnknown *)data;
        { tt::AppCall app; p.unk->AddRef(); }
    } else if (size) {
        if (!tt_mem_readable(data, size)) return DDERR_INVALIDPARAMS;
        uint8_t *copy = (uint8_t *)malloc(size);
        if (!copy) return E_OUTOFMEMORY;
        if (!tt_peek_copy(copy, data, size)) { free(copy); return DDERR_INVALIDPARAMS; }
        p.data.reset(copy);
        p.size = size;
    }
    tt::IUnknown *old_unk = nullptr;
    bool oom = false;
    {
        Guard g;
        bool replaced = false;
        for (size_t i = 0; i < s->priv.size(); i++)
            if (s->priv[i].tag == g_tag) {
                old_unk = s->priv[i].unk;
                s->priv[i] = std::move(p);
                replaced = true;
                break;
            }
        if (!replaced) {
            if (!tt::try_vec_grow(s->priv, s->priv.size() + 1)) { oom = true; old_unk = p.unk; }
            else s->priv.push_back(std::move(p));
        }
    }
    if (old_unk && tt_probe_com_slots(old_unk, { 2 }, false)) {
        tt::AppCall app;
        old_unk->Release();
    }
    return oom ? E_OUTOFMEMORY : DD_OK;
}
HRESULT SurfIface::GetPrivateData(const GUID &tag, void *buf, DWORD *size)
{
    const GUID *ptag = tt_refiid_ptr(tag);
    GUID g_tag;
    if (!ptag || !tt_peek_copy(&g_tag, ptag, sizeof(GUID))) return DDERR_INVALIDPARAMS;
    DWORD cap = 0;
    if (size) {
        if (!tt_mem_writable(size, sizeof(DWORD)) || !tt_peek_u32(size, &cap)) return DDERR_INVALIDPARAMS;
    }
    HRESULT hr = DDERR_NOTFOUND;
    DWORD need = 0;
    bool is_unk = false;
    void *unk_out = nullptr;
    std::unique_ptr<uint8_t[], decltype(&free)> tmp(nullptr, free);
    {
        Guard g;
        for (PrivData &p : s->priv) {
            if (!(p.tag == g_tag)) continue;
            if (!size) { hr = DDERR_INVALIDPARAMS; break; }
            need = p.unk ? (DWORD)sizeof(void *) : (DWORD)p.size;
            if (cap < need) { hr = DDERR_MOREDATA; break; }
            if (!buf) { hr = DDERR_INVALIDPARAMS; break; }
            is_unk = p.unk != nullptr;
            if (is_unk) unk_out = p.unk;
            else if (need) {
                uint8_t *copy = (uint8_t *)malloc(need);
                if (!copy) { hr = E_OUTOFMEMORY; break; }
                memcpy(copy, p.data.get(), need);
                tmp.reset(copy);
            }
            hr = DD_OK;
            break;
        }
    }
    if (hr == DDERR_MOREDATA) { if (tt_mem_writable(size, sizeof(DWORD))) tt_poke(size, need); return DDERR_MOREDATA; }
    if (hr != DD_OK) return hr;
    if (need && !tt_mem_writable(buf, need)) return DDERR_INVALIDPARAMS;
    /* Win11 26100 parity: IDirectDrawSurface7::GetPrivateData does not AddRef IUnknown. */
    if (!tt_mem_writable(size, sizeof(DWORD)) || !tt_poke(size, need)) return DDERR_INVALIDPARAMS;
    if (is_unk) { if (!tt_poke(static_cast<void **>(buf), unk_out)) return DDERR_INVALIDPARAMS; }
    else if (need && !tt_poke_copy(buf, tmp.get(), need)) return DDERR_INVALIDPARAMS;
    return DD_OK;
}
TT_NOSP HRESULT SurfIface::FreePrivateData(const GUID &tag)
{
    const GUID *ptag = tt_refiid_ptr(tag);
    GUID g_tag;
    if (!ptag || !tt_peek_copy(&g_tag, ptag, sizeof(GUID))) return DDERR_INVALIDPARAMS;
    tt::IUnknown *old_unk = nullptr;
    bool found = false;
    {
        Guard g;
        for (size_t i = 0; i < s->priv.size(); i++)
            if (s->priv[i].tag == g_tag) {
                old_unk = s->priv[i].unk;
                s->priv.erase(s->priv.begin() + (long)i);
                found = true;
                break;
            }
    }
    if (old_unk && tt_probe_com_slots(old_unk, { 2 }, false)) {
        tt::AppCall app;
        old_unk->Release();
    }
    return found ? DD_OK : DDERR_NOTFOUND;
}
HRESULT SurfIface::GetUniquenessValue(DWORD *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return DDERR_INVALIDPARAMS;
    DWORD u;
    { Guard g; u = s->uniq; }
    *v = u;
    return DD_OK;
}
HRESULT SurfIface::ChangeUniquenessValue() { Guard g; if (!++s->uniq) s->uniq = 1; return DD_OK; }
bool managed(Surface *s) { return s->desc.caps.dwCaps2 & (DDSCAPS2_TEXTUREMANAGE | DDSCAPS2_D3DTEXTUREMANAGE); }
static HRESULT surf_priority_check(Surface *s)
{
    if (!(s->desc.caps.dwCaps & DDSCAPS_TEXTURE)) return DDERR_INVALIDOBJECT;
    if (!managed(s)) return DDERR_INVALIDPARAMS;
    if (s->desc.caps.dwCaps2 & DDSCAPS2_MIPMAPSUBLEVEL) return DDERR_INVALIDPARAMS;
    if ((s->desc.caps.dwCaps2 & DDSCAPS2_CUBEMAP) && !(s->desc.caps.dwCaps2 & DDSCAPS2_CUBEMAP_POSITIVEX))
        return DDERR_INVALIDPARAMS;
    return DD_OK;
}
HRESULT SurfIface::SetPriority(DWORD p) { Guard g; HRESULT hr = surf_priority_check(s); if (hr != DD_OK) return hr; s->priority = p; return DD_OK; }
HRESULT SurfIface::GetPriority(DWORD *p)
{
    if (!p || !tt_mem_writable(p, sizeof(*p))) return DDERR_INVALIDPARAMS;
    DWORD val = 0;
    { Guard g; HRESULT hr = surf_priority_check(s); if (hr != DD_OK) return hr; val = s->priority; }
    return tt_poke(p, val) ? DD_OK : DDERR_INVALIDPARAMS;
}
HRESULT SurfIface::SetLOD(DWORD l) { Guard g; if (!managed(s)) return DDERR_INVALIDOBJECT; s->lod = l; return DD_OK; }
HRESULT SurfIface::GetLOD(DWORD *l)
{
    if (!l || !tt_mem_writable(l, sizeof(*l))) return DDERR_INVALIDPARAMS;
    DWORD val = 0;
    { Guard g; if (!managed(s)) return DDERR_INVALIDOBJECT; val = s->lod; }
    return tt_poke(l, val) ? DD_OK : DDERR_INVALIDPARAMS;
}

/* ------------------------------------------------------------------ palettes */

/* ------------------------------------------------------------------ Direct3D shells (for d7vk)
 *
 * d7vk renders Direct3D 3-7 itself (on DXVK's d3d9), but as a proxy it asks the DirectDraw below it for IDirect3D3
 * and IDirect3D7, a device (IDirect3D7::CreateDevice), IDirect3DTexture/2 on surfaces, and forwards texture loads
 * (IDirect3DDevice7::Load, IDirect3DTexture(2)::Load) and EvictManagedTextures to them. These shells are exactly
 * that: the loads are real (surface data, mipmap levels, palette, colour key, with Windows' rules), every other
 * method answers DDERR_UNSUPPORTED. Anyone else gets E_NOINTERFACE for them (they would draw nothing): a program,
 * and other native ddraw.dll wrappers (DDrawCompat-style fixes), which then see no Direct3D as on the builtin alone.
 * d7vk: the calling module is a native ddraw.dll whose version resource says ProductName "DXVK" (d7vk's version.rc;
 * d7vk identifies itself the same way), remembered per module. */
bool from_wrapper(void *ret)
{
    uint8_t *mod_base = nullptr;
    std::string unix_path;
    bool path_ok = true;
    bool is_native_ddraw = tt::with_module_by_addr(ret, [&](tt_module *m) {
        if (!m || m->builtin || strcasecmp(m->name, "ddraw.dll")) return false;
        mod_base = m->base;
        if (m->unix_path) {
            size_t n = strlen(m->unix_path);
            if (tt::try_str_reserve(unix_path, n)) unix_path.assign(m->unix_path, n);
            else path_ok = false;
        }
        return true;
    });
    if (!is_native_ddraw || !path_ok) return false;
    static uint8_t *known_base;   /* the last module asked about (under g_lock) and its answer */
    static char *known_path;
    static size_t known_len, known_cap;
    static bool known_d7vk;
    Guard g;
    if (known_base != mod_base || known_len != unix_path.size() ||
        (known_len && memcmp(known_path, unix_path.data(), known_len) != 0)) {
        std::string product;
        bool is_d7vk = !unix_path.empty() && tt_pe_version_string(unix_path.c_str(), u"ProductName", product) && product == "DXVK";
        known_d7vk = is_d7vk;
        size_t need = unix_path.size() + 1;
        if (need > known_cap) {
            char *p = (char *)realloc(known_path, need);
            if (p) { known_path = p; known_cap = need; }
        }
        if (need <= known_cap) {
            memcpy(known_path, unix_path.c_str(), need);
            known_len = unix_path.size();
            known_base = mod_base;
        } else {
            known_base = nullptr;
            known_len = 0;
        }
    }
    return known_d7vk;
}
Surface *mip_next(Surface *s)
{
    for (size_t i = 0; i < s->attached.size(); i++)
        if (!s->attached_ver[i] && (s->attached[i]->desc.caps.dwCaps2 & DDSCAPS2_MIPMAPSUBLEVEL)) return s->attached[i];
    return nullptr;
}
DWORD mip_count(Surface *s) { DWORD n = 0; for (; s; s = mip_next(s)) n++; return n; }
bool same_format(Surface *a, Surface *b)
{
    return a->fmt.kind == b->fmt.kind && a->fmt.bpp == b->fmt.bpp && !memcmp(a->fmt.masks, b->fmt.masks, sizeof a->fmt.masks);
}
/* the next smaller level's coordinates (Windows: a point and the rectangle's start halve, its end rounds up) */
void halve(RECT &r, POINT &p) { p.x /= 2; p.y /= 2; r.left /= 2; r.top /= 2; r.right = (r.right + 1) / 2; r.bottom = (r.bottom + 1) / 2; }
/* r of src to p in dst, same format, inside both (checked by the caller); compressed: whole 4x4 blocks. */
HRESULT copy_rect(Surface *dst, POINT p, Surface *src, const RECT &r)
{
    LONG sx = r.left, sy = r.top, w = r.right - r.left, h = r.bottom - r.top, dx = p.x, dy = p.y;
    if (w <= 0 || h <= 0) return DD_OK;
    const bool any_client = src->st->client || dst->st->client;
    if (src->fmt.kind == K_PAL4) {
        size_t slo = (size_t)sx >> 1, shi = (size_t)(sx + w + 1) >> 1, sn = shi - slo;
        size_t dlo = (size_t)dx >> 1, dhi = (size_t)(dx + w + 1) >> 1, dn = dhi - dlo;
        uintptr_t s_lo = (uintptr_t)src->st->bits + (size_t)sy * src->st->pitch + slo;
        uintptr_t s_hi = (uintptr_t)src->st->bits + (size_t)(sy + h - 1) * src->st->pitch + shi;
        uintptr_t d_lo = (uintptr_t)dst->st->bits + (size_t)dy * dst->st->pitch + dlo;
        uintptr_t d_hi = (uintptr_t)dst->st->bits + (size_t)(dy + h - 1) * dst->st->pitch + dhi;
        bool rev_y = (dst->st->bits == src->st->bits && dy > sy) || (s_lo < d_hi && d_lo < s_hi && d_lo > s_lo);
        LONG y_start = rev_y ? h - 1 : 0, y_end = rev_y ? -1 : h, y_step = rev_y ? -1 : 1;
        if (any_client) {
            std::unique_ptr<uint8_t, decltype(&free)> sbuf((uint8_t *)malloc(sn ? sn : 1), free);
            std::unique_ptr<uint8_t, decltype(&free)> dbuf((uint8_t *)malloc(dn ? dn : 1), free);
            if (!sbuf || !dbuf) return DDERR_OUTOFMEMORY;
            for (LONG y = y_start; y != y_end; y += y_step) {
                const uint8_t *sraw = src->st->bits + (size_t)(sy + y) * src->st->pitch + slo;
                uint8_t *draw = dst->st->bits + (size_t)(dy + y) * dst->st->pitch + dlo;
                if (!tt_peek_copy(sbuf.get(), sraw, sn)) return DDERR_INVALIDPARAMS;
                if (!tt_peek_copy(dbuf.get(), draw, dn)) return DDERR_INVALIDPARAMS;
                const uint8_t *srow = sbuf.get() - slo;
                uint8_t *drow = dbuf.get() - dlo;
                for (LONG x = 0; x < w; x++) wr_pal4(drow, dx + x, rd_pal4(srow, sx + x));
                if (!tt_poke_copy(draw, dbuf.get(), dn)) return DDERR_INVALIDPARAMS;
            }
            dst->uniq++;
            return DD_OK;
        }
        for (LONG y = y_start; y != y_end; y += y_step) {
            const uint8_t *srow = src->st->bits + (size_t)(sy + y) * src->st->pitch;
            uint8_t *drow = dst->st->bits + (size_t)(dy + y) * dst->st->pitch;
            uintptr_t rs_lo = (uintptr_t)srow + slo, rs_hi = (uintptr_t)srow + shi;
            uintptr_t rd_lo = (uintptr_t)drow + dlo, rd_hi = (uintptr_t)drow + dhi;
            bool rev_x = (rs_lo < rd_hi && rd_lo < rs_hi) &&
                         (rd_lo > rs_lo || (rd_lo == rs_lo && (dx & 1) > (sx & 1)));
            if (rev_x) {
                for (LONG x = w - 1; x >= 0; x--) wr_pal4(drow, dx + x, rd_pal4(srow, sx + x));
            } else {
                for (LONG x = 0; x < w; x++) wr_pal4(drow, dx + x, rd_pal4(srow, sx + x));
            }
        }
        dst->uniq++;
        return DD_OK;
    }
    size_t bpx;
    if (src->fmt.kind == K_BLOCK) { bpx = src->fmt.bpp == 4 ? 8 : 16; sx /= 4; sy /= 4; dx /= 4; dy /= 4; w = (w + 3) / 4; h = (h + 3) / 4; }
    else bpx = (size_t)fmt_bytes(src->fmt);
    size_t nbytes = (size_t)w * bpx;
    uintptr_t s_lo = (uintptr_t)src->st->bits + (size_t)sy * src->st->pitch + (size_t)sx * bpx;
    uintptr_t s_hi = (uintptr_t)src->st->bits + (size_t)(sy + h - 1) * src->st->pitch + (size_t)sx * bpx + nbytes;
    uintptr_t d_lo = (uintptr_t)dst->st->bits + (size_t)dy * dst->st->pitch + (size_t)dx * bpx;
    uintptr_t d_hi = (uintptr_t)dst->st->bits + (size_t)(dy + h - 1) * dst->st->pitch + (size_t)dx * bpx + nbytes;
    bool rev_y = (dst->st->bits == src->st->bits && dy > sy) || (s_lo < d_hi && d_lo < s_hi && d_lo > s_lo);
    LONG y_start = rev_y ? h - 1 : 0, y_end = rev_y ? -1 : h, y_step = rev_y ? -1 : 1;
    if (any_client) {
        std::unique_ptr<uint8_t, decltype(&free)> row_buf((uint8_t *)malloc(nbytes ? nbytes : 1), free);
        if (!row_buf) return DDERR_OUTOFMEMORY;
        for (LONG y = y_start; y != y_end; y += y_step) {
            const uint8_t *sraw = src->st->bits + (size_t)(sy + y) * src->st->pitch + (size_t)sx * bpx;
            uint8_t *draw = dst->st->bits + (size_t)(dy + y) * dst->st->pitch + (size_t)dx * bpx;
            if (!tt_peek_copy(row_buf.get(), sraw, nbytes)) return DDERR_INVALIDPARAMS;
            if (!tt_poke_copy(draw, row_buf.get(), nbytes)) return DDERR_INVALIDPARAMS;
        }
        dst->uniq++;
        return DD_OK;
    }
    for (LONG y = y_start; y != y_end; y += y_step)
        memmove(dst->st->bits + (size_t)(dy + y) * dst->st->pitch + (size_t)dx * bpx, src->st->bits + (size_t)(sy + y) * src->st->pitch + (size_t)sx * bpx,
                nbytes);
    dst->uniq++;
    return DD_OK;
}
bool load_state_ok(Surface *a, HRESULT *hr)
{
    if (a->lost) { *hr = DDERR_SURFACELOST; return false; }
    if (busy(a)) { *hr = DDERR_SURFACEBUSY; return false; }
    return true;
}
void copy_palette(Surface *dst, Surface *src)
{
    memcpy(dst->pal->e, src->pal->e, sizeof dst->pal->e);
    dst->pal->version = next_pal_version();
}
/* IDirect3DDevice7::Load: src_rect (default: all of src) to dst_point (default 0,0) in dst, every mipmap level of dst
 * from the source level of the same size on (the rectangle and point scaled down to it); the palette's colours when
 * dst has one; the source colour key, or none when src has none */
HRESULT device_load(Surface *dst, const POINT *dpt, Surface *src, const RECT *srect)
{
    if (!dst || !src) return DDERR_INVALIDPARAMS;
    if ((dst->desc.caps.dwCaps2 | src->desc.caps.dwCaps2) & DDSCAPS2_MIPMAPSUBLEVEL) return DDERR_INVALIDPARAMS;   /* top levels only */
    HRESULT hr;
    if (!load_state_ok(dst, &hr) || !load_state_ok(src, &hr)) return hr;
    if (!same_format(dst, src)) return DDERR_INVALIDPARAMS;
    RECT r = srect ? *srect : full_rect(src);
    POINT p = dpt ? *dpt : POINT{ 0, 0 };
    if (r.left < 0 || r.top < 0 || r.left >= r.right || r.top >= r.bottom || r.right > (LONG)src->desc.dwWidth || r.bottom > (LONG)src->desc.dwHeight)
        return DDERR_INVALIDPARAMS;
    Surface *s = src;
    while (s && (s->desc.dwWidth != dst->desc.dwWidth || s->desc.dwHeight != dst->desc.dwHeight)) { s = mip_next(s); halve(r, p); }
    if (!s || mip_count(s) < mip_count(dst)) return DDERR_INVALIDPARAMS;   /* no source level for every destination level */
    if (p.x < 0 || p.y < 0 || p.x + (r.right - r.left) > (LONG)dst->desc.dwWidth || p.y + (r.bottom - r.top) > (LONG)dst->desc.dwHeight) return DDERR_INVALIDPARAMS;
    for (Surface *d = dst; d && s; d = mip_next(d), s = mip_next(s), halve(r, p)) {
        if (!load_state_ok(d, &hr) || !load_state_ok(s, &hr)) return hr;
        RECT c = { r.left, r.top, std::min(r.right, (LONG)s->desc.dwWidth), std::min(r.bottom, (LONG)s->desc.dwHeight) };
        c.right = std::min(c.right, c.left + (LONG)d->desc.dwWidth - p.x); c.bottom = std::min(c.bottom, c.top + (LONG)d->desc.dwHeight - p.y);
        if (!rect_empty(c)) { HRESULT cr = copy_rect(d, p, s, c); if (cr != DD_OK) return cr; }
    }
    if (dst->pal && src->pal) copy_palette(dst, src);
    if (src->desc.dwFlags & DDSD_CKSRCBLT) { dst->desc.dwFlags |= DDSD_CKSRCBLT; dst->desc.ckSrcBlt = src->desc.ckSrcBlt; }
    else dst->desc.dwFlags &= ~DDSD_CKSRCBLT;
    return DD_OK;
}
/* IDirect3DTexture(2)::Load: all of src (every level) into dst; a palette in src needs one in dst; the source colour
 * key when src has one (dst keeps its own otherwise) */
WINAPI TT_NOSP HRESULT texture_load(Surface *dst, Surface *src)
{
    if (!src) return DDERR_INVALIDPARAMS;
    if (src == dst) return DD_OK;
    HRESULT hr;
    if (!load_state_ok(dst, &hr) || !load_state_ok(src, &hr)) return hr;
    if (src->pal && !dst->pal) return DDERR_NOPALETTEATTACHED;
    if (!same_format(dst, src) || src->desc.dwWidth != dst->desc.dwWidth || src->desc.dwHeight != dst->desc.dwHeight) return DDERR_INVALIDPARAMS;
    for (Surface *d = dst, *s = src; d && s && d->desc.dwWidth == s->desc.dwWidth && d->desc.dwHeight == s->desc.dwHeight; d = mip_next(d), s = mip_next(s)) {
        if (!load_state_ok(d, &hr) || !load_state_ok(s, &hr)) return hr;
        HRESULT cr = copy_rect(d, POINT{ 0, 0 }, s, full_rect(s)); if (cr != DD_OK) return cr;
    }
    if (dst->pal && src->pal) copy_palette(dst, src);
    if (src->desc.dwFlags & DDSD_CKSRCBLT) { dst->desc.dwFlags |= DDSD_CKSRCBLT; dst->desc.ckSrcBlt = src->desc.ckSrcBlt; }
    return DD_OK;
}
static Surface * WINAPI TT_NOSP __attribute__((noinline)) tex_surface_raw(void *p)
{
    tt::ScopedRdLock l(g_dd_live_lock);
    auto *m = live_texs();
    if (!m) return nullptr;
    auto it = m->find(p);
    if (it == m->end() || !surf_try_addref(it->second)) return nullptr;
    return it->second;
}
static inline __attribute__((always_inline)) SurfPin tex_surface(void *p)
{
    return p ? SurfPin(tex_surface_raw(p)) : SurfPin{};
}
static inline __attribute__((always_inline)) int surf_tex_ref_ver(Surface *s)
{
    int v = __atomic_load_n(&s->tex_ref_ver, __ATOMIC_ACQUIRE);
    return v ? v : 1;
}
HRESULT WINAPI TT_NOSP Tex1Iface::QueryInterface(const GUID &iid, void **out) { return s->ifs[ver_index(surf_tex_ref_ver(s))].qi_from(iid, out, __builtin_return_address(0)); }
ULONG Tex1Iface::AddRef() { return surf_iface_addref(s, surf_tex_ref_ver(s)); }
ULONG Tex1Iface::Release() { return surf_iface_release(s, surf_tex_ref_ver(s)); }
HRESULT TT_NOSP Tex1Iface::Load(void *src) { auto sp = tex_surface(src); Guard g; return texture_load(s, sp.get()); }
HRESULT WINAPI TT_NOSP Tex2Iface::QueryInterface(const GUID &iid, void **out) { return s->ifs[ver_index(surf_tex_ref_ver(s))].qi_from(iid, out, __builtin_return_address(0)); }
ULONG Tex2Iface::AddRef() { return surf_iface_addref(s, surf_tex_ref_ver(s)); }
ULONG Tex2Iface::Release() { return surf_iface_release(s, surf_tex_ref_ver(s)); }
HRESULT TT_NOSP Tex2Iface::Load(void *src) { auto sp = tex_surface(src); Guard g; return texture_load(s, sp.get()); }

/* Direct3D 7 device ABI structs */
struct D3DPrimCaps7_ { DWORD dwSize, misc, raster, zcmp, srcb, dstb, acmp, shade, texcaps, texflt, texbld, texaddr, sw, sh; };
struct D3DDeviceDesc7_ {
    DWORD dwDevCaps;
    D3DPrimCaps7_ dpcLineCaps;
    D3DPrimCaps7_ dpcTriCaps;
    DWORD dwDeviceRenderBitDepth, dwDeviceZBufferBitDepth;
    DWORD dwMinTextureWidth, dwMinTextureHeight, dwMaxTextureWidth, dwMaxTextureHeight;
    DWORD dwMaxTextureRepeat, dwMaxTextureAspectRatio, dwMaxAnisotropy;
    float dvGuardBandLeft, dvGuardBandTop, dvGuardBandRight, dvGuardBandBottom, dvExtentsAdjust;
    DWORD dwStencilCaps, dwFVFCaps, dwTextureOpCaps;
    WORD wMaxTextureBlendStages, wMaxSimultaneousTextures;
    DWORD dwMaxActiveLights;
    float dvMaxVertexW;
    GUID deviceGUID;
    WORD wMaxUserClipPlanes, wMaxVertexBlendMatrices;
    DWORD dwVertexProcessingCaps;
    DWORD dwReserved1, dwReserved2, dwReserved3, dwReserved4;
};
struct D3DViewport7_ { DWORD dwX, dwY, dwWidth, dwHeight; float dvMinZ, dvMaxZ; };
struct D3DMaterial7_ { float diffuse[4], ambient[4], specular[4], emissive[4], power; };
struct D3DLight7_ {
    DWORD dltType;
    float diffuse[4], specular[4], ambient[4];
    float pos[3], dir[3];
    float range, falloff, atten0, atten1, atten2, theta, phi;
};
struct D3DClipStatus7_ { DWORD dwFlags, dwStatus; float minx, maxx, miny, maxy, minz, maxz; };
#pragma pack(push, 4)
struct D3DPtrStride7_ { void *lpvData; DWORD dwStride; };
struct D3DStridedData7_ { D3DPtrStride7_ position, normal, diffuse, specular, tex[8]; };
#pragma pack(pop)
static_assert(sizeof(D3DDeviceDesc7_) == 236 && sizeof(D3DViewport7_) == 24 && sizeof(D3DMaterial7_) == 68 &&
              sizeof(D3DLight7_) == 104 && sizeof(D3DClipStatus7_) == 32 &&
              sizeof(D3DPtrStride7_) == sizeof(void *) + sizeof(DWORD));

/* the device IDirect3D7::CreateDevice gives: its own reference count, holding the DirectDraw object and the target */
class Device7 final : public IDev7 {
    static constexpr DWORD kMaxStages = 8;
    static constexpr DWORD kMaxClipPlanes = 6;
    struct Mat4 { float m[16]; };
    struct LightEntry { D3DLight7_ light{}; bool enabled = false; };
    struct StateBlock {
        DWORD sb_type = 0; /* 0 = recorded, 1 = ALL, 2 = PIXELSTATE, 3 = VERTEXSTATE */
        bool has_rs = false, has_tss = false, has_tex = false, has_vp = false, has_mat = false, has_clip = false;
        std::unordered_map<DWORD, DWORD> rs;
        std::unordered_map<DWORD, DWORD> tss[kMaxStages];
        std::unordered_map<DWORD, Mat4> transforms;
        std::unordered_map<DWORD, D3DLight7_> lights;
        std::unordered_map<DWORD, bool> light_enables;
        DWORD tex_mask = 0;
        Surface *tex[kMaxStages] = {};
        D3DViewport7_ vp{};
        D3DMaterial7_ mat{};
        DWORD clip_mask = 0;
        float clip_planes[kMaxClipPlanes][4] = {};
        StateBlock() = default;
        ~StateBlock() { clear_tex(); }
        void clear_tex()
        {
            for (DWORD i = 0; i < kMaxStages; i++) {
                if (tex[i]) { surf_release(tex[i]); tex[i] = nullptr; }
            }
            tex_mask = 0;
        }
        StateBlock(const StateBlock &) = delete;
        StateBlock &operator=(const StateBlock &) = delete;
    };

    static Mat4 identity_mat()
    {
        Mat4 id{};
        id.m[0] = id.m[5] = id.m[10] = id.m[15] = 1.0f;
        return id;
    }
    static Mat4 mul_mat(const Mat4 &a, const Mat4 &b)
    {
        Mat4 r{};
        for (int i = 0; i < 4; i++)
            for (int j = 0; j < 4; j++)
                r.m[i * 4 + j] = a.m[i * 4 + 0] * b.m[0 * 4 + j] + a.m[i * 4 + 1] * b.m[1 * 4 + j] +
                                 a.m[i * 4 + 2] * b.m[2 * 4 + j] + a.m[i * 4 + 3] * b.m[3 * 4 + j];
        return r;
    }
    static D3DLight7_ default_light()
    {
        D3DLight7_ l{};
        l.dltType = 3 /* D3DLIGHT_DIRECTIONAL */;
        l.diffuse[0] = l.diffuse[1] = l.diffuse[2] = 1.0f;
        l.dir[2] = 1.0f;
        return l;
    }
    static DWORD default_render_state(DWORD rs)
    {
        switch (rs) {
        case 7 /* ZENABLE */: return 1;
        case 8 /* FILLMODE */: return 3 /* SOLID */;
        case 9 /* SHADEMODE */: return 2 /* GOURAUD */;
        case 14 /* ZWRITEENABLE */: return 1;
        case 15 /* ALPHATESTENABLE */: return 0;
        case 16 /* LASTPIXEL */: return 1;
        case 19 /* SRCBLEND */: return 2 /* ONE */;
        case 20 /* DESTBLEND */: return 1 /* ZERO */;
        case 22 /* CULLMODE */: return 3 /* CCW */;
        case 23 /* ZFUNC */: return 4 /* LESSEQUAL */;
        case 24 /* ALPHAREF */: return 0;
        case 25 /* ALPHAFUNC */: return 8 /* ALWAYS */;
        case 26 /* DITHERENABLE */: return 0;
        case 27 /* ALPHABLENDENABLE */: return 0;
        case 28 /* FOGENABLE */: return 0;
        case 29 /* SPECULARENABLE */: return 0;
        case 35 /* FOGTABLEMODE */: return 0;
        case 36 /* FOGSTART */: return 0;
        case 37 /* FOGEND */: return 0x3F800000u; /* 1.0f */
        case 38 /* FOGDENSITY */: return 0x3F800000u;
        case 52 /* STENCILENABLE */: return 0;
        case 53 /* STENCILFAIL */: case 54 /* ZFAIL */: case 55 /* PASS */: return 1 /* KEEP */;
        case 56 /* STENCILFUNC */: return 8 /* ALWAYS */;
        case 58 /* STENCILMASK */: case 59 /* STENCILWRITEMASK */: return 0xFFFFFFFFu;
        case 60 /* TEXTUREFACTOR */: return 0xFFFFFFFFu;
        case 136 /* CLIPPING */: return 1;
        case 137 /* LIGHTING */: return 1;
        case 141 /* COLORVERTEX */: return 1;
        case 145 /* DIFFUSEMATERIALSOURCE */: return 1;
        case 146 /* SPECULARMATERIALSOURCE */: return 2;
        case 147 /* AMBIENTMATERIALSOURCE */: return 0;
        case 148 /* EMISSIVEMATERIALSOURCE */: return 0;
        default: return 0;
        }
    }
    static DWORD default_tss(DWORD stage, DWORD type)
    {
        switch (type) {
        case 1 /* COLOROP */: return stage == 0 ? 4 /* MODULATE */ : 1 /* DISABLE */;
        case 2 /* COLORARG1 */: return 2 /* TEXTURE */;
        case 3 /* COLORARG2 */: return 1 /* CURRENT */;
        case 4 /* ALPHAOP */: return stage == 0 ? 2 /* SELECTARG1 */ : 1 /* DISABLE */;
        case 5 /* ALPHAARG1 */: return 2 /* TEXTURE */;
        case 6 /* ALPHAARG2 */: return 1 /* CURRENT */;
        case 11 /* TEXCOORDINDEX */: return stage;
        case 12 /* ADDRESS */: case 13 /* ADDRESSU */: case 14 /* ADDRESSV */: return 1 /* WRAP */;
        case 16 /* MAGFILTER */: case 17 /* MINFILTER */: return 1 /* POINT */;
        case 18 /* MIPFILTER */: return 1 /* NONE */;
        case 21 /* MAXANISOTROPY */: return 1;
        default: return 0;
        }
    }
    static DWORD pack_argb_to_fmt(DWORD argb, const Fmt &f)
    {
        if (f.kind != K_RGB) return argb & fmt_value_mask(f);
        DWORD a = (argb >> 24) & 0xFFu, r = (argb >> 16) & 0xFFu, g = (argb >> 8) & 0xFFu, b = argb & 0xFFu;
        auto put = [](DWORD v, DWORD mask) -> DWORD {
            if (!mask) return 0;
            int sh = __builtin_ctz(mask);
            int bits = __builtin_popcount(mask);
            DWORD scaled = (bits >= 8) ? v : (v >> (8 - bits));
            return (scaled << sh) & mask;
        };
        return put(r, f.masks[0]) | put(g, f.masks[1]) | put(b, f.masks[2]) | put(a, f.masks[3]);
    }
    static bool is_pixel_rs(DWORD rs)
    {
        return rs == 7 || rs == 8 || rs == 9 || rs == 14 || rs == 15 || rs == 16 || rs == 19 || rs == 20 ||
               rs == 23 || rs == 24 || rs == 25 || rs == 26 || rs == 27 || rs == 28 || rs == 29 ||
               (rs >= 34 && rs <= 38) || (rs >= 52 && rs <= 60) || rs == 128;
    }
    static bool is_vertex_rs(DWORD rs)
    {
        return rs == 22 || rs == 28 || rs == 29 || rs == 36 || rs == 37 || rs == 38 ||
               (rs >= 136 && rs <= 152);
    }
    static bool valid_prim_type(DWORD pt) { return pt >= 1 && pt <= 6; }
    static bool valid_fvf(DWORD fvf)
    {
        DWORD pos = fvf & 0x0Eu /* D3DFVF_POSITION_MASK */;
        return pos == 0x02u /* XYZ */ || pos == 0x04u /* XYZRHW */ || pos == 0x06u /* XYZB1 */ ||
               pos == 0x08u /* XYZB2 */ || pos == 0x0Au /* XYZB3 */ || pos == 0x0Cu /* XYZB4 */ ||
               pos == 0x0Eu /* XYZB5 */;
    }

    tt::CallMutex dev_mtx_;
    GUID dev_guid_ = IID_IDirect3DHALDevice;
    bool d7vk_shell_ = false;
    bool in_scene_ = false;
    D3DViewport7_ vp_{};
    D3DMaterial7_ mat_{};
    D3DClipStatus7_ clip_status_{ 0, 0, 2048.0f, 0.0f, 2048.0f, 0.0f, 1.0f, 0.0f };
    float clip_planes_[kMaxClipPlanes][4] = {};
    std::unordered_map<DWORD, Mat4> transforms_;
    std::unordered_map<DWORD, LightEntry> lights_;
    std::unordered_map<DWORD, DWORD> render_states_;
    std::unordered_map<DWORD, DWORD> tss_[kMaxStages];
    Surface *textures_[kMaxStages] = {};
    bool recording_ = false;
    std::unique_ptr<StateBlock> rec_sb_;
    DWORD next_sb_handle_ = 1;
    std::unordered_map<DWORD, std::unique_ptr<StateBlock>> state_blocks_;

public:
    LONG refs = 1;
    DirectDraw *d;
    Surface *target;
    Device7(DirectDraw *dd, Surface *t, const GUID &guid = IID_IDirect3DHALDevice, bool d7vk_shell = false)
        : dev_guid_(guid), d7vk_shell_(d7vk_shell), d(dd), target(t)
    {
        d->i7.AddRef();
        surf_addref(t);
        vp_ = { 0, 0, t->desc.dwWidth, t->desc.dwHeight, 0.0f, 1.0f };
    }
    ~Device7()
    {
        state_blocks_.clear();
        rec_sb_.reset();
        for (DWORD i = 0; i < kMaxStages; i++) {
            if (textures_[i]) { surf_release(textures_[i]); textures_[i] = nullptr; }
        }
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        if (!tt_poke(out, (void *)nullptr)) return E_POINTER;
        GUID g;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_peek_copy(&g, piid, sizeof g)) return E_POINTER;
        if (g != IID_IUnknown && g != IID_IDirect3DDevice7) return E_NOINTERFACE;
        AddRef();
        if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)static_cast<IDev7 *>(this))) {
            Release();
            return E_POINTER;
        }
        return S_OK;
    }
    static void WINAPI __attribute__((noinline, cold)) destroy_last(Device7 *dev)
    {
        Surface *t = dev->target;
        DirectDraw *dd = dev->d;
        delete dev;
        surf_release(t);
        dd->i7.Release();
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG n = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!n, 0)) destroy_last(this);
        return (ULONG)(n < 0 ? 0 : n);
    }

    HRESULT WINAPI TT_NOSP GetCaps(void *pdesc) override
    {
        if (!pdesc || !tt_mem_writable(pdesc, sizeof(D3DDeviceDesc7_))) return DDERR_INVALIDPARAMS;
        D3DDeviceDesc7_ desc{};
        desc.dwDevCaps = 0x0001055Bu; /* FLOATTLVERTEX|SORTINCREASINGZ|SORTEXACT|TLVERTEXSYSTEMMEMORY|TEXTURESYSTEMMEMORY|DRAWPRIMTLVERTEX|HWTRANSFORMANDLIGHT */
        desc.dpcLineCaps.dwSize = sizeof(D3DPrimCaps7_);
        desc.dpcLineCaps.misc = 0x3Eu;
        desc.dpcLineCaps.raster = 0x101u;
        desc.dpcLineCaps.zcmp = 0xFFu;
        desc.dpcLineCaps.srcb = desc.dpcLineCaps.dstb = 0x1FFFu;
        desc.dpcLineCaps.acmp = 0xFFu;
        desc.dpcLineCaps.shade = 0xFFFFu;
        desc.dpcLineCaps.texcaps = 0x27u; /* PERSPECTIVE|POW2|ALPHA|TRANSPARENCY */
        desc.dpcLineCaps.texflt = 0x3Fu;
        desc.dpcLineCaps.texbld = 0xFFu;
        desc.dpcLineCaps.texaddr = 0x3Fu;
        desc.dpcTriCaps = desc.dpcLineCaps;
        desc.dwDeviceRenderBitDepth = 0xF00u; /* 8|16|24|32 */
        desc.dwDeviceZBufferBitDepth = 0xD00u; /* 16|24|32 */
        desc.dwMinTextureWidth = desc.dwMinTextureHeight = 1;
        desc.dwMaxTextureWidth = desc.dwMaxTextureHeight = 4096;
        desc.dwMaxTextureRepeat = 8192;
        desc.dwMaxTextureAspectRatio = 4096;
        desc.dwMaxAnisotropy = 16;
        desc.dvGuardBandLeft = -32768.0f;
        desc.dvGuardBandTop = -32768.0f;
        desc.dvGuardBandRight = 32768.0f;
        desc.dvGuardBandBottom = 32768.0f;
        desc.dwStencilCaps = 0xFFu;
        desc.dwFVFCaps = 8u; /* 8 texcoords */
        desc.dwTextureOpCaps = 0x00FFFFFFu;
        desc.wMaxTextureBlendStages = (WORD)kMaxStages;
        desc.wMaxSimultaneousTextures = (WORD)kMaxStages;
        desc.dwMaxActiveLights = 8;
        desc.dvMaxVertexW = 1e10f;
        desc.deviceGUID = dev_guid_;
        desc.wMaxUserClipPlanes = (WORD)kMaxClipPlanes;
        desc.wMaxVertexBlendMatrices = 4;
        desc.dwVertexProcessingCaps = 0x3Bu; /* TEXGEN|MATERIALSOURCE7|VERTEXFOG|DIRECTIONALLIGHTS|POSITIONALLIGHTS|LOCALVIEWER */
        return tt_mem_writable(pdesc, sizeof(desc)) && tt_poke_copy(pdesc, &desc, sizeof(desc)) ? DD_OK : DDERR_INVALIDPARAMS;
    }

    HRESULT WINAPI TT_NOSP EnumTextureFormats(void *cb_p, void *ctx) override
    {
        if (!dd_code_ptr_ok(cb_p)) return DDERR_INVALIDPARAMS;
        typedef HRESULT (WINAPI *enum_pf_cb_t)(DDPIXELFORMAT *, void *);
        enum_pf_cb_t cb = (enum_pf_cb_t)cb_p;
        static const DDPIXELFORMAT fmts[] = {
            { sizeof(DDPIXELFORMAT), DDPF_RGB, 0, 32, 0x00FF0000u, 0x0000FF00u, 0x000000FFu, 0 },
            { sizeof(DDPIXELFORMAT), DDPF_RGB | DDPF_ALPHAPIXELS, 0, 32, 0x00FF0000u, 0x0000FF00u, 0x000000FFu, 0xFF000000u },
            { sizeof(DDPIXELFORMAT), DDPF_RGB, 0, 16, 0xF800u, 0x07E0u, 0x001Fu, 0 },
            { sizeof(DDPIXELFORMAT), DDPF_RGB | DDPF_ALPHAPIXELS, 0, 16, 0x7C00u, 0x03E0u, 0x001Fu, 0x8000u },
            { sizeof(DDPIXELFORMAT), DDPF_RGB | DDPF_ALPHAPIXELS, 0, 16, 0x0F00u, 0x00F0u, 0x000Fu, 0xF000u },
            { sizeof(DDPIXELFORMAT), DDPF_RGB, 0, 24, 0x00FF0000u, 0x0000FF00u, 0x000000FFu, 0 },
        };
        tt::SelfPin pin(this);
        GuestHeapBuf<DDPIXELFORMAT> gpf;
        if (!gpf.p) return DDERR_OUTOFMEMORY;
        for (const auto &f : fmts) {
            *gpf.p = f;
            HRESULT r = 0;
            { tt::AppCall app; r = cb(gpf.p, ctx); }
            if (r == 0 /* D3DENUMRET_CANCEL */) break;
        }
        return DD_OK;
    }

    HRESULT WINAPI BeginScene() override
    {
        if (d7vk_shell_) return DDERR_UNSUPPORTED;   /* d7vk draws itself (tests/ddraw.c:1750) */
        DdLockGuard l(&dev_mtx_);
        if (in_scene_) return D3DERR_SCENE_IN_SCENE;
        in_scene_ = true;
        return DD_OK;
    }
    HRESULT WINAPI EndScene() override
    {
        DdLockGuard l(&dev_mtx_);
        if (!in_scene_) return D3DERR_SCENE_NOT_IN_SCENE;
        in_scene_ = false;
        return DD_OK;
    }
    HRESULT WINAPI GetDirect3D(void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return DDERR_INVALIDPARAMS;
        d->d3d7.AddRef();
        if (!tt_poke(out, static_cast<void *>(static_cast<ID3D7 *>(&d->d3d7)))) {
            d->d3d7.Release();
            return DDERR_INVALIDPARAMS;
        }
        return DD_OK;
    }
    HRESULT WINAPI SetRenderTarget(void *surface, DWORD flags) override
    {
        if (flags) return DDERR_INVALIDPARAMS;
        auto sp = to_surface(surface);
        if (!sp) return DDERR_INVALIDPARAMS;
        Surface *ns = nullptr;
        DWORD w = 0, h = 0;
        {
            Guard g;
            ns = sp.get();
            if (ns->dd != d) return DDERR_INVALIDPARAMS;
            if (!(ns->desc.caps.dwCaps & DDSCAPS_3DDEVICE)) return DDERR_INVALIDCAPS;
            if (ns->fmt.kind != K_RGB) return DDERR_INVALIDPIXELFORMAT;
            w = ns->desc.dwWidth;
            h = ns->desc.dwHeight;
            surf_addref(ns);
        }
        Surface *old_t = nullptr;
        {
            DdLockGuard l(&dev_mtx_);
            old_t = target;
            target = ns;
            vp_ = { 0, 0, w, h, 0.0f, 1.0f };
        }
        if (old_t) surf_release(old_t);
        return DD_OK;
    }
    HRESULT WINAPI GetRenderTarget(void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return DDERR_INVALIDPARAMS;
        Surface *t = nullptr;
        { DdLockGuard l(&dev_mtx_); t = target; surf_iface_addref(t, 7); }
        void *res = surf_iface(t, 7);
        if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, res)) {
            surf_iface_release(t, 7);
            return DDERR_INVALIDPARAMS;
        }
        return DD_OK;
    }
    HRESULT WINAPI Clear(DWORD count, RECT *rects, DWORD flags, DWORD color, float z, DWORD stencil) override
    {
        if (count && !rects) return DDERR_INVALIDPARAMS;
        if (!count && rects) return DDERR_INVALIDPARAMS;
        if (!(flags & 7u /* TARGET|ZBUFFER|STENCIL */) || (flags & ~7u)) return DDERR_INVALIDPARAMS;
        if ((flags & 2u /* D3DCLEAR_ZBUFFER */) && (z < 0.0f || z > 1.0f || !(z == z))) return DDERR_INVALIDPARAMS;
        if (count) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)count, sizeof(RECT), &bytes) || !tt_mem_readable(rects, bytes))
                return DDERR_INVALIDPARAMS;
        }
        Surface *t = nullptr;
        D3DViewport7_ vp{};
        {
            DdLockGuard l(&dev_mtx_);
            t = target;
            surf_addref(t);
            vp = vp_;
        }
        RECT vp_rc = { (LONG)vp.dwX, (LONG)vp.dwY, (LONG)(vp.dwX + vp.dwWidth), (LONG)(vp.dwY + vp.dwHeight) };
        constexpr DWORD kChunk = 64;
        RECT chunk[kChunk];
        HRESULT hr = DD_OK;
        DWORD total = count ? count : 1u;
        PresentJob pj;
        RECT damage{};
        bool cleared_target = false;
        bool damage_done = false;
        for (DWORD off = 0; off < total && hr == DD_OK; ) {
            DWORD n = 1;
            if (count) {
                n = (count - off > kChunk) ? kChunk : (count - off);
                if (!tt_peek_copy(chunk, rects + off, (size_t)n * sizeof(RECT))) {
                    hr = DDERR_INVALIDPARAMS;
                    break;
                }
            } else {
                chunk[0] = vp_rc;
            }
            {
                Guard g;
                Surface *zbuf = nullptr;
                for (Surface *a : t->attached) {
                    if (a && (a->desc.caps.dwCaps & DDSCAPS_ZBUFFER)) { zbuf = a; break; }
                }
                if ((flags & (2u | 4u)) && !zbuf) {
                    hr = D3DERR_ZBUFFER_NOTPRESENT;
                } else {
                    if ((flags & 1u /* D3DCLEAR_TARGET */) && t->st && t->st->bits) {
                        RECT full = full_rect(t);
                        RECT bound = rect_and(full, vp_rc);
                        DWORD px = pack_argb_to_fmt(color, t->fmt);
                        bool chunk_t = false;
                        for (DWORD i = 0; i < n; i++) {
                            RECT cl = rect_and(chunk[i], bound);
                            if (!rect_empty(cl)) {
                                HRESULT fr = fill(t, cl, px);
                                if (fr != DD_OK) { hr = fr; break; }
                                damage = rect_or(damage, cl);
                                chunk_t = true;
                            }
                        }
                        if (chunk_t) {
                            t->uniq++;
                            cleared_target = true;
                        }
                    }
                    if (hr == DD_OK && (flags & (2u | 4u)) && zbuf && zbuf->st && zbuf->st->bits) {
                        RECT full = full_rect(zbuf);
                        RECT bound = rect_and(full, vp_rc);
                        DWORD vm = fmt_value_mask(zbuf->fmt);
                        DWORD zmask = zbuf->desc.pf.dwGBitMask & vm;
                        if (!zmask) zmask = vm;
                        DWORD smask = zbuf->desc.pf.dwBBitMask & vm;
                        DWORD val = 0, keep = vm;
                        if (flags & 2u) {
                            int sh = __builtin_ctz(zmask);
                            DWORD maxz = zmask >> sh;
                            DWORD zv = (DWORD)((double)z * (double)maxz + 0.5);
                            if (zv > maxz) zv = maxz;
                            val |= (zv << sh) & zmask;
                            keep &= ~zmask;
                        }
                        if ((flags & 4u) && smask) {
                            int sh = __builtin_ctz(smask);
                            val |= (stencil << sh) & smask;
                            keep &= ~smask;
                        }
                        bool chunk_z = false;
                        for (DWORD i = 0; i < n; i++) {
                            RECT cl = rect_and(chunk[i], bound);
                            if (!rect_empty(cl)) {
                                HRESULT fr = fill(zbuf, cl, val, keep);
                                if (fr != DD_OK) { hr = fr; break; }
                                chunk_z = true;
                            }
                        }
                        if (chunk_z) zbuf->uniq++;
                    }
                }
                if (cleared_target && (off + n >= total || hr != DD_OK)) {
                    pj = primary_damage(t, damage);
                    damage_done = true;
                }
            }
            off += n;
        }
        if (cleared_target && !damage_done) {
            Guard g;
            pj = primary_damage(t, damage);
        }
        pj.run();
        surf_release(t);
        return hr;
    }
    HRESULT WINAPI TT_NOSP SetTransform(DWORD state, const float *matrix) override
    {
        Mat4 m{};
        if (!matrix || !tt_peek_copy(&m, matrix, sizeof(m))) return DDERR_INVALIDPARAMS;
        DdLockGuard l(&dev_mtx_);
        auto &tbl = (recording_ && rec_sb_) ? rec_sb_->transforms : transforms_;
        auto it = tbl.find(state);
        if (__builtin_expect(it != tbl.end(), 1)) {
            tt_block_move(&it->second, &m, sizeof(m));
            return DD_OK;
        }
        return map_try_insert_ms(tbl, state, m) ? DD_OK : DDERR_OUTOFMEMORY;
    }
    HRESULT WINAPI TT_NOSP GetTransform(DWORD state, float *matrix) override
    {
        if (!matrix || !tt_mem_writable(matrix, sizeof(Mat4))) return DDERR_INVALIDPARAMS;
        Mat4 m;
        {
            DdLockGuard l(&dev_mtx_);
            auto it = transforms_.find(state);
            m = (it != transforms_.end()) ? it->second : identity_mat();
        }
        return tt_mem_writable(matrix, sizeof(m)) && tt_poke_copy(matrix, &m, sizeof(m)) ? DD_OK : DDERR_INVALIDPARAMS;
    }
    HRESULT WINAPI MultiplyTransform(DWORD state, const float *matrix) override
    {
        Mat4 rhs{};
        if (!matrix || !tt_peek_copy(&rhs, matrix, sizeof(rhs))) return DDERR_INVALIDPARAMS;
        DdLockGuard l(&dev_mtx_);
        auto it = transforms_.find(state);
        Mat4 cur = (it != transforms_.end()) ? it->second : identity_mat();
        Mat4 res = mul_mat(rhs, cur);
        if (recording_ && rec_sb_) return map_try_set(rec_sb_->transforms, state, res) ? DD_OK : DDERR_OUTOFMEMORY;
        return map_try_set(transforms_, state, res) ? DD_OK : DDERR_OUTOFMEMORY;
    }
    HRESULT WINAPI TT_NOSP SetViewport(const void *vp) override
    {
        D3DViewport7_ v;
        if (!vp || !tt_peek_copy(&v, vp, sizeof(v))) return DDERR_INVALIDPARAMS;
        if (v.dwWidth == 0 || v.dwHeight == 0) return DDERR_INVALIDPARAMS;
        DdLockGuard l(&dev_mtx_);
        if (recording_ && rec_sb_) { rec_sb_->has_vp = true; tt_block_move(&rec_sb_->vp, &v, sizeof(v)); return DD_OK; }
        tt_block_move(&vp_, &v, sizeof(v));
        return DD_OK;
    }
    HRESULT WINAPI TT_NOSP GetViewport(void *vp) override
    {
        if (!vp || !dd_writable(vp, sizeof(D3DViewport7_))) return DDERR_INVALIDPARAMS;
        D3DViewport7_ v;
        { DdLockGuard l(&dev_mtx_); tt_block_move(&v, &vp_, sizeof(v)); }
        return dd_writable(vp, sizeof(v)) && tt_poke_copy(vp, &v, sizeof(v)) ? DD_OK : DDERR_INVALIDPARAMS;
    }
    HRESULT WINAPI TT_NOSP SetMaterial(const void *mat) override
    {
        D3DMaterial7_ m;
        if (!mat || !tt_peek_copy(&m, mat, sizeof(m))) return DDERR_INVALIDPARAMS;
        DdLockGuard l(&dev_mtx_);
        if (recording_ && rec_sb_) { rec_sb_->has_mat = true; tt_block_move(&rec_sb_->mat, &m, sizeof(m)); return DD_OK; }
        tt_block_move(&mat_, &m, sizeof(m));
        return DD_OK;
    }
    HRESULT WINAPI TT_NOSP GetMaterial(void *mat) override
    {
        if (!mat || !dd_writable(mat, sizeof(D3DMaterial7_))) return DDERR_INVALIDPARAMS;
        D3DMaterial7_ m;
        { DdLockGuard l(&dev_mtx_); tt_block_move(&m, &mat_, sizeof(m)); }
        return dd_writable(mat, sizeof(m)) && tt_poke_copy(mat, &m, sizeof(m)) ? DD_OK : DDERR_INVALIDPARAMS;
    }
    HRESULT WINAPI SetLight(DWORD idx, const void *light) override
    {
        D3DLight7_ lt{};
        if (!light || !tt_peek_copy(&lt, light, sizeof(lt))) return DDERR_INVALIDPARAMS;
        if (lt.dltType < 1 || lt.dltType > 3) return DDERR_INVALIDPARAMS;
        if (lt.dltType != 3 /* D3DLIGHT_DIRECTIONAL */) {
            if (lt.atten0 < 0.0f || lt.atten1 < 0.0f || lt.atten2 < 0.0f) return DDERR_INVALIDPARAMS;
        }
        DdLockGuard l(&dev_mtx_);
        if (recording_ && rec_sb_) return map_try_set(rec_sb_->lights, idx, lt) ? DD_OK : DDERR_OUTOFMEMORY;
        auto it = lights_.find(idx);
        if (it != lights_.end()) { it->second.light = lt; return DD_OK; }
        if (!tt::try_hash_insert_probe(lights_)) return DDERR_OUTOFMEMORY;
        lights_.emplace(idx, LightEntry{ lt, false });
        return DD_OK;
    }
    HRESULT WINAPI TT_NOSP GetLight(DWORD idx, void *light) override
    {
        if (!light || !tt_mem_writable(light, sizeof(D3DLight7_))) return DDERR_INVALIDPARAMS;
        D3DLight7_ lt;
        {
            DdLockGuard l(&dev_mtx_);
            auto it = lights_.find(idx);
            if (it == lights_.end()) return DDERR_INVALIDPARAMS;
            lt = it->second.light;
        }
        return tt_mem_writable(light, sizeof(lt)) && tt_poke_copy(light, &lt, sizeof(lt)) ? DD_OK : DDERR_INVALIDPARAMS;
    }
    HRESULT WINAPI LightEnable(DWORD idx, BOOL enable) override
    {
        DdLockGuard l(&dev_mtx_);
        if (recording_ && rec_sb_) return map_try_set(rec_sb_->light_enables, idx, enable != 0) ? DD_OK : DDERR_OUTOFMEMORY;
        auto it = lights_.find(idx);
        if (it == lights_.end()) {
            if (!tt::try_hash_insert_probe(lights_)) return DDERR_OUTOFMEMORY;
            LightEntry entry{};
            entry.light = default_light();
            entry.enabled = (enable != 0);
            lights_.emplace(idx, entry);
        } else {
            it->second.enabled = (enable != 0);
        }
        return DD_OK;
    }
    HRESULT WINAPI GetLightEnable(DWORD idx, BOOL *enable) override
    {
        if (!enable || !tt_mem_writable(enable, sizeof(BOOL))) return DDERR_INVALIDPARAMS;
        BOOL en = FALSE;
        {
            DdLockGuard l(&dev_mtx_);
            auto it = lights_.find(idx);
            if (it == lights_.end()) return DDERR_INVALIDPARAMS;
            en = it->second.enabled ? TRUE : FALSE;
        }
        return tt_mem_writable(enable, sizeof(en)) && tt_poke(enable, en) ? DD_OK : DDERR_INVALIDPARAMS;
    }
    HRESULT WINAPI SetRenderState(DWORD state, DWORD value) override
    {
        DdLockGuard l(&dev_mtx_);
        if (recording_ && rec_sb_) {
            if (!map_try_set(rec_sb_->rs, state, value)) return DDERR_OUTOFMEMORY;
            rec_sb_->has_rs = true;
            return DD_OK;
        }
        return map_try_set(render_states_, state, value) ? DD_OK : DDERR_OUTOFMEMORY;
    }
    HRESULT WINAPI GetRenderState(DWORD state, DWORD *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(DWORD))) return DDERR_INVALIDPARAMS;
        DWORD v = 0;
        {
            DdLockGuard l(&dev_mtx_);
            auto it = render_states_.find(state);
            v = (it != render_states_.end()) ? it->second : default_render_state(state);
        }
        return tt_mem_writable(value, sizeof(v)) && tt_poke(value, v) ? DD_OK : DDERR_INVALIDPARAMS;
    }
    HRESULT WINAPI BeginStateBlock() override
    {
        std::unique_ptr<StateBlock> sb(new (std::nothrow) StateBlock());
        if (!sb) return DDERR_OUTOFMEMORY;
        DdLockGuard l(&dev_mtx_);
        if (recording_) return D3DERR_INBEGINSTATEBLOCK;
        rec_sb_ = std::move(sb);
        recording_ = true;
        return DD_OK;
    }
    HRESULT WINAPI EndStateBlock(DWORD *handle) override
    {
        if (!handle || !tt_mem_writable(handle, sizeof(DWORD))) return DDERR_INVALIDPARAMS;
        DWORD h = 0;
        {
            DdLockGuard l(&dev_mtx_);
            if (!recording_ || !rec_sb_) return D3DERR_NOTINBEGINSTATEBLOCK;
            if (!tt::try_hash_insert_probe(state_blocks_)) return DDERR_OUTOFMEMORY;
            h = next_sb_handle_++;
            if (h == 0) h = next_sb_handle_++;
            state_blocks_.emplace(h, std::move(rec_sb_));
            recording_ = false;
        }
        if (!tt_mem_writable(handle, sizeof(DWORD)) || !tt_poke(handle, h)) {
            DeleteStateBlock(h);
            return DDERR_INVALIDPARAMS;
        }
        return DD_OK;
    }
    HRESULT WINAPI CreateStateBlock(DWORD sb_type, DWORD *handle) override
    {
        if (!handle || !tt_mem_writable(handle, sizeof(DWORD))) return DDERR_INVALIDPARAMS;
        if (sb_type < 1 || sb_type > 3) return DDERR_INVALIDPARAMS;
        std::unique_ptr<StateBlock> sb(new (std::nothrow) StateBlock());
        if (!sb) return DDERR_OUTOFMEMORY;
        DWORD h = 0;
        HRESULT hr = DD_OK;
        {
            DdLockGuard l(&dev_mtx_);
            do {
                if (recording_) { hr = D3DERR_INBEGINSTATEBLOCK; break; }
                sb->sb_type = sb_type;
                auto rs_matches = [sb_type](DWORD rs) {
                    return sb_type == 1 || (sb_type == 2 && is_pixel_rs(rs)) || (sb_type == 3 && is_vertex_rs(rs));
                };
                sb->has_rs = true;
                for (DWORD rs = 1; rs <= 160; rs++) {
                    if (!rs_matches(rs)) continue;
                    auto it = render_states_.find(rs);
                    DWORD val = (it != render_states_.end()) ? it->second : default_render_state(rs);
                    if (!map_try_set(sb->rs, rs, val)) { hr = DDERR_OUTOFMEMORY; break; }
                }
                if (hr != DD_OK) break;
                for (const auto &kv : render_states_) {
                    if (rs_matches(kv.first) && !map_try_set(sb->rs, kv.first, kv.second)) { hr = DDERR_OUTOFMEMORY; break; }
                }
                if (hr != DD_OK) break;
                if (sb_type == 1 || sb_type == 2) {
                    sb->has_tss = true;
                    for (DWORD s = 0; s < kMaxStages && hr == DD_OK; s++) {
                        for (DWORD t = 1; t <= 24; t++) {
                            auto it = tss_[s].find(t);
                            DWORD val = (it != tss_[s].end()) ? it->second : default_tss(s, t);
                            if (!map_try_set(sb->tss[s], t, val)) { hr = DDERR_OUTOFMEMORY; break; }
                        }
                        if (hr != DD_OK) break;
                        for (const auto &kv : tss_[s])
                            if (!map_try_set(sb->tss[s], kv.first, kv.second)) { hr = DDERR_OUTOFMEMORY; break; }
                    }
                    if (hr != DD_OK) break;
                }
                if (sb_type == 1) {
                    sb->has_tex = true;
                    for (DWORD s = 0; s < kMaxStages; s++) {
                        sb->tex_mask |= (1u << s);
                        sb->tex[s] = textures_[s];
                        if (sb->tex[s]) surf_addref(sb->tex[s]);
                    }
                    sb->has_vp = true; sb->vp = vp_;
                    sb->has_mat = true; sb->mat = mat_;
                    static constexpr DWORD kStdTransforms[] = { 1, 2, 3, 4, 5, 6, 16, 17, 18, 19, 20, 21, 22, 23 };
                    for (DWORD tid : kStdTransforms) {
                        auto it = transforms_.find(tid);
                        Mat4 m = (it != transforms_.end()) ? it->second : identity_mat();
                        if (!map_try_set(sb->transforms, tid, m)) { hr = DDERR_OUTOFMEMORY; break; }
                    }
                    if (hr != DD_OK) break;
                    for (const auto &kv : transforms_)
                        if (!map_try_set(sb->transforms, kv.first, kv.second)) { hr = DDERR_OUTOFMEMORY; break; }
                    if (hr != DD_OK) break;
                }
                if (sb_type == 1 || sb_type == 3) {
                    for (const auto &kv : lights_) {
                        if (!map_try_set(sb->lights, kv.first, kv.second.light) ||
                            !map_try_set(sb->light_enables, kv.first, kv.second.enabled)) {
                            hr = DDERR_OUTOFMEMORY;
                            break;
                        }
                    }
                    if (hr != DD_OK) break;
                    sb->has_clip = true;
                    sb->clip_mask = (1u << kMaxClipPlanes) - 1u;
                    memcpy(sb->clip_planes, clip_planes_, sizeof(clip_planes_));
                }
                if (!tt::try_hash_insert_probe(state_blocks_)) { hr = DDERR_OUTOFMEMORY; break; }
                h = next_sb_handle_++;
                if (h == 0) h = next_sb_handle_++;
                state_blocks_.emplace(h, std::move(sb));
            } while (0);
        }
        if (hr != DD_OK) return hr;
        if (!tt_mem_writable(handle, sizeof(DWORD)) || !tt_poke(handle, h)) {
            DeleteStateBlock(h);
            return DDERR_INVALIDPARAMS;
        }
        return DD_OK;
    }
    HRESULT WINAPI ApplyStateBlock(DWORD handle) override
    {
        Surface *drop[kMaxStages] = {};
        HRESULT hr = DD_OK;
        {
            DdLockGuard l(&dev_mtx_);
            auto it = state_blocks_.find(handle);
            if (it == state_blocks_.end()) return DDERR_INVALIDPARAMS;
            const StateBlock &sb = *it->second;
            if (sb.sb_type != 0) {
                for (auto rit = render_states_.begin(); rit != render_states_.end(); ) {
                    bool match = (sb.sb_type == 1) || (sb.sb_type == 2 && is_pixel_rs(rit->first)) ||
                                 (sb.sb_type == 3 && is_vertex_rs(rit->first));
                    if (match && sb.rs.find(rit->first) == sb.rs.end()) rit = render_states_.erase(rit);
                    else ++rit;
                }
                if (sb.sb_type == 1 || sb.sb_type == 2) {
                    for (DWORD s = 0; s < kMaxStages; s++) {
                        for (auto tit = tss_[s].begin(); tit != tss_[s].end(); ) {
                            if (sb.tss[s].find(tit->first) == sb.tss[s].end()) tit = tss_[s].erase(tit);
                            else ++tit;
                        }
                    }
                }
                if (sb.sb_type == 1) {
                    for (auto mit = transforms_.begin(); mit != transforms_.end(); ) {
                        if (sb.transforms.find(mit->first) == sb.transforms.end()) mit = transforms_.erase(mit);
                        else ++mit;
                    }
                }
            }
            for (const auto &kv : sb.rs)
                if (!map_try_set(render_states_, kv.first, kv.second)) { hr = DDERR_OUTOFMEMORY; goto apply_unlock; }
            for (DWORD s = 0; s < kMaxStages; s++)
                for (const auto &kv : sb.tss[s])
                    if (!map_try_set(tss_[s], kv.first, kv.second)) { hr = DDERR_OUTOFMEMORY; goto apply_unlock; }
            for (const auto &kv : sb.transforms)
                if (!map_try_set(transforms_, kv.first, kv.second)) { hr = DDERR_OUTOFMEMORY; goto apply_unlock; }
            for (const auto &kv : sb.lights) {
                auto lit = lights_.find(kv.first);
                if (lit != lights_.end()) lit->second.light = kv.second;
                else if (tt::try_hash_insert_probe(lights_)) lights_.emplace(kv.first, LightEntry{ kv.second, false });
                else { hr = DDERR_OUTOFMEMORY; goto apply_unlock; }
            }
            for (const auto &kv : sb.light_enables) {
                auto lit = lights_.find(kv.first);
                if (lit == lights_.end()) {
                    if (!tt::try_hash_insert_probe(lights_)) { hr = DDERR_OUTOFMEMORY; goto apply_unlock; }
                    lights_.emplace(kv.first, LightEntry{ default_light(), kv.second });
                } else {
                    lit->second.enabled = kv.second;
                }
            }
            if (sb.has_vp) vp_ = sb.vp;
            if (sb.has_mat) mat_ = sb.mat;
            if (sb.clip_mask) {
                for (DWORD i = 0; i < kMaxClipPlanes; i++)
                    if (sb.clip_mask & (1u << i)) memcpy(clip_planes_[i], sb.clip_planes[i], sizeof(clip_planes_[i]));
            }
            for (DWORD s = 0; s < kMaxStages; s++) {
                if (sb.tex_mask & (1u << s)) {
                    drop[s] = textures_[s];
                    textures_[s] = sb.tex[s];
                    if (textures_[s]) surf_addref(textures_[s]);
                }
            }
        apply_unlock:;
        }
        for (DWORD s = 0; s < kMaxStages; s++) if (drop[s]) surf_release(drop[s]);
        return hr;
    }
    HRESULT WINAPI TT_NOSP CaptureStateBlock(DWORD handle) override
    {
        Surface *drop[kMaxStages] = {};
        {
            DdLockGuard l(&dev_mtx_);
            auto it = state_blocks_.find(handle);
            if (it == state_blocks_.end()) return DDERR_INVALIDPARAMS;
            StateBlock *sbp = it->second.get();
            if (!sbp) return DDERR_INVALIDPARAMS;
            StateBlock &sb = *sbp;
            for (auto &kv : sb.rs) {
                auto cur = render_states_.find(kv.first);
                kv.second = (cur != render_states_.end()) ? cur->second : default_render_state(kv.first);
            }
            for (DWORD s = 0; s < kMaxStages; s++) {
                for (auto &kv : sb.tss[s]) {
                    auto cur = tss_[s].find(kv.first);
                    kv.second = (cur != tss_[s].end()) ? cur->second : default_tss(s, kv.first);
                }
            }
            for (auto &kv : sb.transforms) {
                auto cur = transforms_.find(kv.first);
                kv.second = (cur != transforms_.end()) ? cur->second : identity_mat();
            }
            for (auto &kv : sb.lights) {
                auto cur = lights_.find(kv.first);
                if (cur != lights_.end()) kv.second = cur->second.light;
            }
            for (auto &kv : sb.light_enables) {
                auto cur = lights_.find(kv.first);
                kv.second = (cur != lights_.end()) ? cur->second.enabled : false;
            }
            if (sb.has_vp) sb.vp = vp_;
            if (sb.has_mat) sb.mat = mat_;
            for (DWORD i = 0; i < kMaxClipPlanes; i++)
                if (sb.clip_mask & (1u << i)) memcpy(sb.clip_planes[i], clip_planes_[i], sizeof(clip_planes_[i]));
            for (DWORD s = 0; s < kMaxStages; s++) {
                if (sb.tex_mask & (1u << s)) {
                    drop[s] = sb.tex[s];
                    sb.tex[s] = textures_[s];
                    if (sb.tex[s]) surf_addref(sb.tex[s]);
                }
            }
        }
        for (DWORD s = 0; s < kMaxStages; s++) if (drop[s]) surf_release(drop[s]);
        return DD_OK;
    }
    HRESULT WINAPI DeleteStateBlock(DWORD handle) override
    {
        std::unique_ptr<StateBlock> victim;
        {
            DdLockGuard l(&dev_mtx_);
            auto it = state_blocks_.find(handle);
            if (it == state_blocks_.end()) return DDERR_INVALIDPARAMS;
            victim = std::move(it->second);
            state_blocks_.erase(it);
        }
        return DD_OK;
    }
    HRESULT WINAPI PreLoad(void *surface) override
    {
        auto sp = to_surface(surface);
        if (!sp) return DDERR_INVALIDPARAMS;
        Guard g;
        return (sp->dd == d) ? DD_OK : DDERR_INVALIDPARAMS;
    }
    HRESULT WINAPI DrawPrimitive(DWORD ptype, DWORD fvf, void *verts, DWORD vcount, DWORD) override
    {
        if (!valid_prim_type(ptype)) return D3DERR_INVALIDPRIMITIVETYPE;
        if (!valid_fvf(fvf)) return D3DERR_INVALIDVERTEXTYPE;
        if (vcount && (!verts || !tt_mem_readable(verts, 1))) return DDERR_INVALIDPARAMS;
        return DD_OK;
    }
    HRESULT WINAPI DrawIndexedPrimitive(DWORD ptype, DWORD fvf, void *verts, DWORD vcount, WORD *indices, DWORD icount, DWORD) override
    {
        if (!valid_prim_type(ptype)) return D3DERR_INVALIDPRIMITIVETYPE;
        if (!valid_fvf(fvf)) return D3DERR_INVALIDVERTEXTYPE;
        if (vcount && (!verts || !tt_mem_readable(verts, 1))) return DDERR_INVALIDPARAMS;
        size_t ibytes = 0;
        if (icount && (!indices || !tt::checked_mul((size_t)icount, sizeof(WORD), &ibytes) || !tt_mem_readable(indices, ibytes)))
            return DDERR_INVALIDPARAMS;
        return DD_OK;
    }
    HRESULT WINAPI TT_NOSP SetClipStatus(const void *status) override
    {
        D3DClipStatus7_ cs{};
        if (!status || !tt_peek_copy(&cs, status, sizeof(cs))) return DDERR_INVALIDPARAMS;
        DdLockGuard l(&dev_mtx_);
        if (cs.dwFlags & 1u /* STATUS */) clip_status_.dwStatus = cs.dwStatus;
        if (cs.dwFlags & 2u /* EXTENTS2 */) { clip_status_.minx = cs.minx; clip_status_.maxx = cs.maxx; clip_status_.miny = cs.miny; clip_status_.maxy = cs.maxy; }
        if (cs.dwFlags & 4u /* EXTENTS3 */) { clip_status_.minz = cs.minz; clip_status_.maxz = cs.maxz; }
        clip_status_.dwFlags = cs.dwFlags;
        return DD_OK;
    }
    HRESULT WINAPI TT_NOSP GetClipStatus(void *status) override
    {
        if (!status || !tt_mem_writable(status, sizeof(D3DClipStatus7_))) return DDERR_INVALIDPARAMS;
        D3DClipStatus7_ cs;
        { DdLockGuard l(&dev_mtx_); cs = clip_status_; }
        return tt_mem_writable(status, sizeof(cs)) && tt_poke_copy(status, &cs, sizeof(cs)) ? DD_OK : DDERR_INVALIDPARAMS;
    }
    HRESULT WINAPI TT_NOSP DrawPrimitiveStrided(DWORD ptype, DWORD fvf, const void *strided, DWORD vcount, DWORD) override
    {
        if (!valid_prim_type(ptype)) return D3DERR_INVALIDPRIMITIVETYPE;
        if (!valid_fvf(fvf)) return D3DERR_INVALIDVERTEXTYPE;
        D3DPtrStride7_ pos{};
        if (!strided || !tt_peek_copy(&pos, strided, sizeof(pos))) return DDERR_INVALIDPARAMS;
        if (vcount && (!pos.lpvData || !tt_mem_readable(pos.lpvData, 1))) return DDERR_INVALIDPARAMS;
        return DD_OK;
    }
    HRESULT WINAPI TT_NOSP DrawIndexedPrimitiveStrided(DWORD ptype, DWORD fvf, const void *strided, DWORD vcount, WORD *indices, DWORD icount, DWORD) override
    {
        if (!valid_prim_type(ptype)) return D3DERR_INVALIDPRIMITIVETYPE;
        if (!valid_fvf(fvf)) return D3DERR_INVALIDVERTEXTYPE;
        D3DPtrStride7_ pos{};
        if (!strided || !tt_peek_copy(&pos, strided, sizeof(pos))) return DDERR_INVALIDPARAMS;
        if (vcount && (!pos.lpvData || !tt_mem_readable(pos.lpvData, 1))) return DDERR_INVALIDPARAMS;
        size_t ibytes = 0;
        if (icount && (!indices || !tt::checked_mul((size_t)icount, sizeof(WORD), &ibytes) || !tt_mem_readable(indices, ibytes)))
            return DDERR_INVALIDPARAMS;
        return DD_OK;
    }
    HRESULT WINAPI DrawPrimitiveVB(DWORD ptype, void *vb, DWORD, DWORD, DWORD) override
    {
        if (!valid_prim_type(ptype)) return D3DERR_INVALIDPRIMITIVETYPE;
        if (!vb || !tt_probe_com_iface(vb, 3, true)) return DDERR_INVALIDPARAMS;
        return DD_OK;
    }
    HRESULT WINAPI DrawIndexedPrimitiveVB(DWORD ptype, void *vb, DWORD, DWORD, WORD *indices, DWORD icount, DWORD) override
    {
        if (!valid_prim_type(ptype)) return D3DERR_INVALIDPRIMITIVETYPE;
        if (!vb || !tt_probe_com_iface(vb, 3, true)) return DDERR_INVALIDPARAMS;
        size_t ibytes = 0;
        if (icount && (!indices || !tt::checked_mul((size_t)icount, sizeof(WORD), &ibytes) || !tt_mem_readable(indices, ibytes)))
            return DDERR_INVALIDPARAMS;
        return DD_OK;
    }
    HRESULT WINAPI ComputeSphereVisibility(const void *centers, const float *radii, DWORD count, DWORD flags, DWORD *ret) override
    {
        if (flags) return DDERR_INVALIDPARAMS;
        if (!count) return DD_OK;
        size_t cbytes = 0, rbytes = 0, obytes = 0;
        if (!centers || !radii || !ret ||
            !tt::checked_mul((size_t)count, 3 * sizeof(float), &cbytes) || !tt_mem_readable(centers, cbytes) ||
            !tt::checked_mul((size_t)count, sizeof(float), &rbytes) || !tt_mem_readable(radii, rbytes) ||
            !tt::checked_mul((size_t)count, sizeof(DWORD), &obytes) || !tt_mem_writable(ret, obytes))
            return DDERR_INVALIDPARAMS;
        Mat4 wvp;
        {
            DdLockGuard l(&dev_mtx_);
            auto get_m = [&](DWORD k) { auto it = transforms_.find(k); return it != transforms_.end() ? it->second : identity_mat(); };
            wvp = mul_mat(mul_mat(get_m(1 /* WORLD */), get_m(2 /* VIEW */)), get_m(3 /* PROJECTION */));
        }
        /* Extract 6 clip planes in object space from WVP columns: left/right/top/bottom/front/back */
        float planes[6][4] = {
            { wvp.m[3] + wvp.m[0], wvp.m[7] + wvp.m[4], wvp.m[11] + wvp.m[8],  wvp.m[15] + wvp.m[12] }, /* LEFT: x >= -w */
            { wvp.m[3] - wvp.m[0], wvp.m[7] - wvp.m[4], wvp.m[11] - wvp.m[8],  wvp.m[15] - wvp.m[12] }, /* RIGHT: x <= w */
            { wvp.m[3] - wvp.m[1], wvp.m[7] - wvp.m[5], wvp.m[11] - wvp.m[9],  wvp.m[15] - wvp.m[13] }, /* TOP: y <= w */
            { wvp.m[3] + wvp.m[1], wvp.m[7] + wvp.m[5], wvp.m[11] + wvp.m[9],  wvp.m[15] + wvp.m[13] }, /* BOTTOM: y >= -w */
            { wvp.m[2],            wvp.m[6],            wvp.m[10],             wvp.m[14]             }, /* FRONT: z >= 0 */
            { wvp.m[3] - wvp.m[2], wvp.m[7] - wvp.m[6], wvp.m[11] - wvp.m[10], wvp.m[15] - wvp.m[14] }, /* BACK: z <= w */
        };
        for (int p = 0; p < 6; p++) {
            float len = sqrtf(planes[p][0]*planes[p][0] + planes[p][1]*planes[p][1] + planes[p][2]*planes[p][2]);
            if (len > 0.0f) { for (int k = 0; k < 4; k++) planes[p][k] /= len; }
        }
        const char *cbytes_p = (const char *)centers;
        const char *rbytes_p = (const char *)radii;
        char *obytes_p = (char *)ret;
        for (DWORD i = 0; i < count; i++) {
            float c[3] = {};
            float r = 0.0f;
            if (!tt_peek_copy(c, cbytes_p + (size_t)i * 3 * sizeof(float), sizeof(c)) ||
                !tt_peek_copy(&r, rbytes_p + (size_t)i * sizeof(float), sizeof(r)))
                return DDERR_INVALIDPARAMS;
            DWORD vis = 0;
            bool any_outside = false, any_intersect = false;
            for (int p = 0; p < 6; p++) {
                float dist = planes[p][0]*c[0] + planes[p][1]*c[1] + planes[p][2]*c[2] + planes[p][3];
                unsigned shift = (unsigned)(p + 1) * 2u; /* bits 2..3 left, 4..5 right, 6..7 top, 8..9 bottom, 10..11 near, 12..13 far */
                if (dist < -r) {
                    vis |= (2u << shift); /* D3DVIS_OUTSIDE_<PLANE> */
                    any_outside = true;
                } else if (dist < r) {
                    vis |= (1u << shift); /* D3DVIS_INTERSECT_<PLANE> */
                    any_intersect = true;
                }
            }
            if (any_outside) vis |= 2u;       /* D3DVIS_OUTSIDE_FRUSTUM */
            else if (any_intersect) vis |= 1u; /* D3DVIS_INTERSECT_FRUSTUM */
            if (!tt_poke_copy(obytes_p + (size_t)i * sizeof(DWORD), &vis, sizeof(vis)))
                return DDERR_INVALIDPARAMS;
        }
        return DD_OK;
    }
    HRESULT WINAPI TT_NOSP GetTexture(DWORD stage, void **surface) override
    {
        if (!surface || !dd_writable(surface, sizeof(*surface)) || !tt_poke(surface, static_cast<void *>(nullptr))) return DDERR_INVALIDPARAMS;
        if (stage >= kMaxStages) return DDERR_INVALIDPARAMS;
        Surface *s = nullptr;
        {
            DdLockGuard l(&dev_mtx_);
            s = textures_[stage];
            if (s) surf_iface_addref(s, 7);
        }
        if (s && (!dd_writable(surface, sizeof(*surface)) || !tt_poke(surface, static_cast<void *>(surf_iface(s, 7))))) {
            surf_iface_release(s, 7);
            return DDERR_INVALIDPARAMS;
        }
        return DD_OK;
    }
    HRESULT WINAPI SetTexture(DWORD stage, void *surface) override
    {
        if (stage >= kMaxStages) return DDERR_INVALIDPARAMS;
        Surface *ns = nullptr;
        if (surface) {
            auto sp = to_surface(surface);
            if (!sp) return DDERR_INVALIDPARAMS;
            Guard g;
            if (sp->dd != d) return DDERR_INVALIDPARAMS;
            ns = sp.get();
            surf_addref(ns);
        }
        Surface *old = nullptr;
        {
            DdLockGuard l(&dev_mtx_);
            if (recording_ && rec_sb_) {
                old = rec_sb_->tex[stage];
                rec_sb_->tex[stage] = ns;
                rec_sb_->tex_mask |= (1u << stage);
                rec_sb_->has_tex = true;
            } else {
                old = textures_[stage];
                textures_[stage] = ns;
            }
        }
        if (old) surf_release(old);
        return DD_OK;
    }
    HRESULT WINAPI GetTextureStageState(DWORD stage, DWORD type, DWORD *value) override
    {
        if (stage >= kMaxStages || !value || !tt_mem_writable(value, sizeof(DWORD))) return DDERR_INVALIDPARAMS;
        DWORD v = 0;
        {
            DdLockGuard l(&dev_mtx_);
            auto it = tss_[stage].find(type);
            v = (it != tss_[stage].end()) ? it->second : default_tss(stage, type);
        }
        return tt_poke(value, v) ? DD_OK : DDERR_INVALIDPARAMS;
    }
    HRESULT WINAPI SetTextureStageState(DWORD stage, DWORD type, DWORD value) override
    {
        if (stage >= kMaxStages) return DDERR_INVALIDPARAMS;
        DdLockGuard l(&dev_mtx_);
        if (recording_ && rec_sb_) {
            if (!map_try_set(rec_sb_->tss[stage], type, value)) return DDERR_OUTOFMEMORY;
            rec_sb_->has_tss = true;
            return DD_OK;
        }
        return map_try_set(tss_[stage], type, value) ? DD_OK : DDERR_OUTOFMEMORY;
    }
    HRESULT WINAPI ValidateDevice(DWORD *passes) override
    {
        if (!passes || !tt_mem_writable(passes, sizeof(DWORD)) || !tt_poke(passes, (DWORD)1)) return DDERR_INVALIDPARAMS;
        return DD_OK;
    }
    HRESULT WINAPI Load(void *dst, POINT *dst_point, void *src, RECT *src_rect, DWORD flags) override
    {
        if (flags) return DDERR_INVALIDPARAMS;   /* cube map faces: no cube maps here */
        POINT dpt_loc = {};
        RECT srect_loc = {};
        if (dst_point && !tt_peek_copy(&dpt_loc, dst_point, sizeof(POINT))) return DDERR_INVALIDPARAMS;
        if (src_rect && !tt_peek_copy(&srect_loc, src_rect, sizeof(RECT))) return DDERR_INVALIDPARAMS;
        auto ds = to_surface(dst), ss = to_surface(src);
        if ((dst && !ds) || (src && !ss)) return DDERR_INVALIDPARAMS;
        Guard g;
        return device_load(ds.get(), dst_point ? &dpt_loc : nullptr, ss.get(), src_rect ? &srect_loc : nullptr);
    }
    HRESULT WINAPI TT_NOSP SetClipPlane(DWORD idx, const float *plane) override
    {
        float eq[4];
        if (idx >= kMaxClipPlanes || !plane || !tt_peek_copy(eq, plane, sizeof(eq))) return DDERR_INVALIDPARAMS;
        DdLockGuard l(&dev_mtx_);
        if (recording_ && rec_sb_) {
            rec_sb_->has_clip = true;
            rec_sb_->clip_mask |= (1u << idx);
            memcpy(rec_sb_->clip_planes[idx], eq, sizeof(eq));
            return DD_OK;
        }
        memcpy(clip_planes_[idx], eq, sizeof(eq));
        return DD_OK;
    }
    HRESULT WINAPI TT_NOSP GetClipPlane(DWORD idx, float *plane) override
    {
        if (idx >= kMaxClipPlanes || !plane || !tt_mem_writable(plane, 4 * sizeof(float))) return DDERR_INVALIDPARAMS;
        float eq[4];
        { DdLockGuard l(&dev_mtx_); memcpy(eq, clip_planes_[idx], sizeof(eq)); }
        return tt_mem_writable(plane, sizeof(eq)) && tt_poke_copy(plane, eq, sizeof(eq)) ? DD_OK : DDERR_INVALIDPARAMS;
    }
    HRESULT WINAPI GetInfo(DWORD info_id, void *info, DWORD info_size) override
    {
        if (!info || !info_size || !tt_mem_writable(info, info_size)) return DDERR_INVALIDPARAMS;
        if (info_id >= 1 && info_id <= 3) {
            return tt_poke_zero(info, info_size) ? DD_OK : DDERR_INVALIDPARAMS;
        }
        return S_FALSE;
    }
};

static int dd_d3d_ref_ver(DirectDraw *d, int fallback)
{
    int v = __atomic_load_n(&d->d3d_ref_ver, __ATOMIC_ACQUIRE);
    return v ? v : fallback;
}
HRESULT D3D1Iface::QueryInterface(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_POINTER; }
    if (*piid == IID_IDirect3D || *piid == IID_IUnknown) { AddRef(); *out = static_cast<ID3D1 *>(this); return S_OK; }
    return d->i1.qi_from(*piid, out, __builtin_return_address(0));
}
ULONG D3D1Iface::AddRef() { return dd_iface_addref(d, dd_d3d_ref_ver(d, 1)); }
ULONG D3D1Iface::Release() { return dd_iface_release(d, dd_d3d_ref_ver(d, 1)); }

/* Direct3D 1/2 device descriptors (Win11 26100 ABI: V1=172B, V2=204B, V3=252B; Search=92B; Result=364/428/524B). */
static const GUID IID_IDirect3DRampDevice_ = { 0xF2086B20, 0x259F, 0x11CF, { 0xA3, 0x1A, 0x00, 0xAA, 0x00, 0xB9, 0x33, 0x56 } };
static const GUID IID_IDirect3DRGBDevice_  = { 0xA4665C60, 0x2673, 0x11CF, { 0xA3, 0x1A, 0x00, 0xAA, 0x00, 0xB9, 0x33, 0x56 } };
static const GUID IID_IDirect3DMMXDevice_  = { 0x881949A1, 0xD6F3, 0x11D0, { 0x89, 0xAB, 0x00, 0xA0, 0xC9, 0x05, 0x41, 0x29 } };

struct D3DPrimCaps_ { DWORD dwSize, misc, raster, zcmp, srcb, dstb, acmp, shade, texcaps, texflt, texbld, texaddr, sw, sh; };
struct D3DTransCaps_ { DWORD dwSize, dwCaps; };
struct D3DLightCaps_ { DWORD dwSize, dwCaps, dwLightingModel, dwNumLights; };
struct D3DDevDesc_ {
    DWORD dwSize, dwFlags, dcmColorModel, dwDevCaps;
    D3DTransCaps_ dtc;
    BOOL bClipping;
    D3DLightCaps_ dlc;
    D3DPrimCaps_ line, tri;
    DWORD rbd, zbd, maxb, maxv;
    DWORD extra_v2[8];
    DWORD extra_v3[12];
};
static_assert(sizeof(D3DPrimCaps_) == 56 && sizeof(D3DDevDesc_) == 252);

static void fill_d3d_sw_desc(D3DDevDesc_ &hal, D3DDevDesc_ &hel, DWORD desc_sz, int kind)
{
    memset(&hal, 0, sizeof hal);
    memset(&hel, 0, sizeof hel);
    hal.dwSize = desc_sz;
    hal.dtc.dwSize = sizeof(D3DTransCaps_);
    hal.dlc.dwSize = sizeof(D3DLightCaps_);
    hal.line.dwSize = sizeof(D3DPrimCaps_);
    hal.tri.dwSize = sizeof(D3DPrimCaps_);

    hel.dwSize = desc_sz;
    hel.dwFlags = 0x7DFu; /* D3DDD_COLORMODEL|DEVCAPS|TRANSFORMCAPS|LIGHTINGCAPS|BCLIPPING|TRICAPS|DEVICERENDERBITDEPTH|DEVICEZBUFFERBITDEPTH|MAXBUFFERSIZE|MAXVERTEXCOUNT */
    hel.dcmColorModel = (kind == 0) ? 1u /* D3DCOLOR_MONO */ : 2u /* D3DCOLOR_RGB */;
    hel.dwDevCaps = 0x55Bu; /* FLOATTLVERTEX|SORTINCREASINGZ|SORTEXACT|EXECUTESYSTEMMEMORY|TLVERTEXSYSTEMMEMORY|TEXTURESYSTEMMEMORY|DRAWPRIMTLVERTEX */
    hel.dtc.dwSize = sizeof(D3DTransCaps_);
    hel.dtc.dwCaps = 1u /* D3DTRANSFORMCAPS_CLIP */;
    hel.bClipping = TRUE;
    hel.dlc.dwSize = sizeof(D3DLightCaps_);
    hel.dlc.dwCaps = 0xFu; /* POINT|SPOT|DIRECTIONAL|PARALLELPOINT */
    hel.dlc.dwLightingModel = (kind == 0) ? 2u /* D3DLIGHTINGMODEL_MONO */ : 1u /* D3DLIGHTINGMODEL_RGB */;
    hel.line.dwSize = sizeof(D3DPrimCaps_);
    hel.line.texcaps = 3u; /* D3DPTEXTURECAPS_POW2 | D3DPTEXTURECAPS_PERSPECTIVE */
    hel.tri.dwSize = sizeof(D3DPrimCaps_);
    hel.tri.texcaps = 3u;
    hel.rbd = 0xF00u; /* 8|16|24|32 */
    hel.zbd = 0x400u; /* DDBD_16 */
    hel.maxv = 65535;
}

static HRESULT d3d_enum_devices_impl(int ver, void *cb_p, void *ctx)
{
    if (!dd_code_ptr_ok(cb_p)) return DDERR_INVALIDPARAMS;
    typedef HRESULT (WINAPI *enum_cb_t)(GUID *, char *, char *, void *, void *, void *);
    enum_cb_t cb = (enum_cb_t)cb_p;
    DWORD desc_sz = (ver >= 2) ? 204u : 172u;
    static const struct { const GUID *guid; const char *desc, *name; int kind; } devs[] = {
        { &IID_IDirect3DRampDevice_, "Microsoft Direct3D Mono(Ramp) Software Emulation", "Ramp Emulation", 0 },
        { &IID_IDirect3DRGBDevice_,  "Microsoft Direct3D RGB Software Emulation",        "RGB Emulation",  1 },
    };
    struct D3dEnumDevBuf {
        GUID g;
        char dstr[80];
        char nstr[32];
        D3DDevDesc_ hal, hel;
    };
    GuestHeapBuf<D3dEnumDevBuf> eb;
    if (!eb.p) return DDERR_OUTOFMEMORY;
    for (const auto &dv : devs) {
        eb.p->g = *dv.guid;
        snprintf(eb.p->dstr, sizeof eb.p->dstr, "%s", dv.desc);
        snprintf(eb.p->nstr, sizeof eb.p->nstr, "%s", dv.name);
        fill_d3d_sw_desc(eb.p->hal, eb.p->hel, desc_sz, dv.kind);
        HRESULT r = 0;
        { tt::AppCall app; r = cb(&eb.p->g, eb.p->dstr, eb.p->nstr, &eb.p->hal, &eb.p->hel, ctx); }
        if (r == 0 /* D3DENUMRET_CANCEL */) break;
    }
    return DD_OK;
}

static HRESULT d3d_find_device_impl(int ver, void *search_p, void *result_p)
{
    if (!search_p || !result_p) return DDERR_INVALIDPARAMS;
    uint8_t sbuf[92];
    DWORD s_sz = 0, r_sz = 0, s_flags = 0;
    if (!tt_peek_copy(sbuf, search_p, sizeof sbuf) || !tt_peek_u32(result_p, &r_sz)) return DDERR_INVALIDPARAMS;
    memcpy(&s_sz, sbuf, sizeof(DWORD));
    if (s_sz != 92) return DDERR_INVALIDPARAMS;
    DWORD slot_sz = (r_sz == 364) ? 172u : (r_sz == 428) ? 204u : (r_sz == 524) ? 252u : 0u;
    if (!slot_sz || !tt_mem_writable(result_p, r_sz)) return DDERR_INVALIDPARAMS;
    memcpy(&s_flags, sbuf + 4, sizeof(DWORD));
    GUID s_guid;
    memcpy(&s_guid, sbuf + 16, sizeof(GUID));

    int kind = 1;
    GUID match = IID_IDirect3DRGBDevice_;
    if (s_flags & 2u /* D3DFDS_GUID */) {
        if (s_guid == IID_IDirect3DRampDevice_) { kind = 0; match = IID_IDirect3DRampDevice_; }
        else if (s_guid == IID_IDirect3DRGBDevice_) { kind = 1; match = IID_IDirect3DRGBDevice_; }
        else if (ver >= 2 && s_guid == IID_IDirect3DMMXDevice_) { kind = 2; match = IID_IDirect3DMMXDevice_; }
        else return DDERR_NOTFOUND;
    }
    DWORD desc_sz = (ver >= 2) ? 204u : 172u;
    DWORD copy_n = std::min(desc_sz, slot_sz);
    D3DDevDesc_ hal, hel;
    /* Win11 26100 parity (ddraw2.c:14849-14852): dwSize reports interface desc_sz (204 on D3D2) even for 364B v1 results,
     * while clamping the copy to copy_n = min(desc_sz, slot_sz) so the caller's result buffer is never overrun. */
    fill_d3d_sw_desc(hal, hel, desc_sz, kind);
    uint8_t local_out[524] = {};
    memcpy(local_out + 4, &match, sizeof(GUID));
    memcpy(local_out + 20, &hal, copy_n);
    memcpy(local_out + 20 + slot_sz, &hel, copy_n);
    return tt_mem_writable(result_p, r_sz) && tt_poke_copy((uint8_t *)result_p + 4, local_out + 4, r_sz - 4) ? DD_OK : DDERR_INVALIDPARAMS;
}

HRESULT D3D1Iface::EnumDevices(A cb, A ctx) { return d3d_enum_devices_impl(1, (void *)cb, (void *)ctx); }
HRESULT D3D1Iface::FindDevice(A search, A result) { return d3d_find_device_impl(1, (void *)search, (void *)result); }
HRESULT D3D2Iface::QueryInterface(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_POINTER; }
    if (*piid == IID_IDirect3D2 || *piid == IID_IUnknown) { AddRef(); *out = static_cast<ID3D2 *>(this); return S_OK; }
    return d->i2.qi_from(*piid, out, __builtin_return_address(0));
}
ULONG D3D2Iface::AddRef() { return dd_iface_addref(d, dd_d3d_ref_ver(d, 2)); }
ULONG D3D2Iface::Release() { return dd_iface_release(d, dd_d3d_ref_ver(d, 2)); }
HRESULT D3D2Iface::EnumDevices(A cb, A ctx) { return d3d_enum_devices_impl(2, (void *)cb, (void *)ctx); }
HRESULT D3D2Iface::FindDevice(A search, A result) { return d3d_find_device_impl(2, (void *)search, (void *)result); }
HRESULT D3D3Iface::QueryInterface(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_POINTER; }
    if (*piid == IID_IDirect3D3 || *piid == IID_IUnknown) { AddRef(); *out = static_cast<ID3D3 *>(this); return S_OK; }
    return d->i4.qi_from(*piid, out, __builtin_return_address(0));
}
ULONG D3D3Iface::AddRef() { return dd_iface_addref(d, dd_d3d_ref_ver(d, 4)); }
ULONG D3D3Iface::Release() { return dd_iface_release(d, dd_d3d_ref_ver(d, 4)); }
HRESULT D3D7Iface::QueryInterface(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_POINTER; }
    if (*piid == IID_IDirect3D7 || *piid == IID_IUnknown) { AddRef(); *out = static_cast<ID3D7 *>(this); return S_OK; }
    return d->i7.qi_from(*piid, out, __builtin_return_address(0));
}
ULONG D3D7Iface::AddRef() { return d->i7.AddRef(); }
ULONG D3D7Iface::Release() { return d->i7.Release(); }
/* the target: a 3D render target of this DirectDraw object, not palettized (Windows); the device types d7vk asks for */
HRESULT D3D7Iface::CreateDevice(const GUID &clsid, void *surface, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return DDERR_INVALIDPARAMS;
    *out = nullptr;
    const GUID *pclsid = tt_refiid_ptr(clsid);
    if (!pclsid || !tt_mem_readable(pclsid, sizeof(GUID))) return DDERR_INVALIDPARAMS;
    const GUID cid = *pclsid;
    if (cid != IID_IDirect3DHALDevice && cid != IID_IDirect3DTnLHalDevice && cid != IID_IDirect3DRGBDevice &&
        cid != IID_IDirect3DRefDevice && cid != IID_IDirect3DMMXDevice) return DDERR_INVALIDPARAMS;
    auto tp = to_surface(surface);
    Device7 *dev = nullptr;
    {
        Guard g;
        Surface *t = tp.get();
        if (!t || t->dd != d) return DDERR_INVALIDPARAMS;
        if (!(t->desc.caps.dwCaps & DDSCAPS_3DDEVICE)) return DDERR_INVALIDCAPS;
        if (t->fmt.kind != K_RGB) return DDERR_INVALIDPIXELFORMAT;
        dev = new (std::nothrow) Device7(d, t, cid, true);
        if (!dev) return DDERR_OUTOFMEMORY;
    }
    if (!tt_poke(out, (void *)static_cast<IDev7 *>(dev))) {
        dev->Release();
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}

HRESULT Palette::QueryInterface(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    if (*piid == IID_IUnknown || *piid == IID_IDirectDrawPalette) { AddRef(); *out = static_cast<IPal *>(this); return S_OK; }
    return E_NOINTERFACE;
}
static void WINAPI __attribute__((noinline, cold)) palette_destroy_last(Palette *p)
{
    p->unpublish();
    DirectDraw *d = p->dd;
    int rv = p->dd_ref_ver;
    delete p;
    if (d) {
        if (rv) dd_iface_release(d, rv);
        dd_internal_release(d);
    }
}
ULONG Palette::Release()
{
    LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
    if (__builtin_expect(!r, 0)) palette_destroy_last(this);
    return (ULONG)r;
}
HRESULT Palette::GetCaps(DWORD *caps)
{
    if (!caps || !dd_writable(caps, sizeof(*caps))) return DDERR_INVALIDPARAMS;
    DWORD c;
    {
        Guard g;
        c = flags & ~DDPCAPS_INITIALIZE;
        if (dd && dd->primary && dd->primary->pal == this) c |= DDPCAPS_PRIMARYSURFACE;
    }
    return dd_writable(caps, sizeof(*caps)) && tt_poke(caps, c) ? DD_OK : DDERR_INVALIDPARAMS;
}
HRESULT Palette::GetEntries(DWORD f, DWORD base, DWORD n, PALETTEENTRY *out)
{
    if (!out || f || base >= (DWORD)count || n > (DWORD)count - base) return DDERR_INVALIDPARAMS;
    size_t bytes = (flags & DDPCAPS_8BITENTRIES) ? (size_t)n : (size_t)n * sizeof *out;
    if (bytes && !tt_mem_writable(out, bytes)) return DDERR_INVALIDPARAMS;
    PALETTEENTRY tmp[256];
    { Guard g; if (n) memcpy(tmp, e + base, n * sizeof tmp[0]); }
    if (flags & DDPCAPS_8BITENTRIES) {
        BYTE btmp[256];
        for (DWORD i = 0; i < n; i++) btmp[i] = tmp[i].r;
        if (n && (!tt_mem_writable(out, n) || !tt_poke_copy(out, btmp, n))) return DDERR_INVALIDPARAMS;
    } else if (n && (!tt_mem_writable(out, bytes) || !tt_poke_copy(out, tmp, bytes))) {
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
HRESULT Palette::SetEntries(DWORD f, DWORD base, DWORD n, PALETTEENTRY *in)
{
    if (!in || f || base >= (DWORD)count || n > (DWORD)count - base) return DDERR_INVALIDPARAMS;
    size_t bytes = (flags & DDPCAPS_8BITENTRIES) ? (size_t)n : (size_t)n * sizeof *in;
    PALETTEENTRY tmp[256];
    if (flags & DDPCAPS_8BITENTRIES) {
        BYTE btmp[256];
        if (n && !tt_peek_copy(btmp, in, n)) return DDERR_INVALIDPARAMS;
        for (DWORD i = 0; i < n; i++) tmp[i] = { btmp[i], 0, 0, 0 };
    } else if (n && !tt_peek_copy(tmp, in, bytes)) {
        return DDERR_INVALIDPARAMS;
    }
    PresentJob pj;
    {
        Guard g;
        if (n) memcpy(e + base, tmp, n * sizeof tmp[0]);
        if ((flags & DDPCAPS_8BIT) && !(flags & DDPCAPS_ALLOW256)) {
            e[0] = { 0, 0, 0, 0 };
            e[255] = { 255, 255, 255, 0 };
        }
        version = next_pal_version();
        /* the display palette: the primary shows the new colours at once */
        if (dd && dd->primary && dd->primary->pal == this) pj = primary_damage(front_of(dd->primary), full_rect(dd->primary));
    }
    pj.run();
    return DD_OK;
}

/* ------------------------------------------------------------------ clippers */

HRESULT Clipper::QueryInterface(const GUID &iid, void **out)
{
    if (!clipper_valid(this)) return DDERR_INVALIDPARAMS;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    if (*piid == IID_IUnknown || *piid == IID_IDirectDrawClipper) { AddRef(); *out = static_cast<IClip *>(this); return S_OK; }
    return E_NOINTERFACE;
}
ULONG TT_NOSP Clipper::AddRef()
{
    tt::ScopedRdLock l(g_dd_live_lock);
    auto *clips = live_clips();
    if (!clips || !clips->count(static_cast<const IClip *>(this))) return 0;
    LONG r = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
    while (r > 0) {
        if (__atomic_compare_exchange_n(&refs, &r, r + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return (ULONG)(r + 1);
    }
    return 0;
}
static WINAPI __attribute__((noinline, cold)) ULONG clipper_release_last_cold(Clipper *self)
{
    LONG r = 0;
    bool should_delete = false;
    {
        tt::SysvScopedWrLock l(g_dd_live_lock);
        auto *clips = live_clips();
        void *cur_vptr = nullptr;
        if (!clips || !clips->count(static_cast<const IClip *>(self)) || !tt_peek_ptr(self, &cur_vptr) || cur_vptr != self->orig_vptr) return 0;
        r = __atomic_load_n(&self->refs, __ATOMIC_ACQUIRE);
        while (r > 0) {
            if (__atomic_compare_exchange_n(&self->refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                r -= 1;
                if (!r) { clips->erase(static_cast<const IClip *>(self)); should_delete = true; }
                break;
            }
        }
        if (r < 0) return 0;
    }
    if (should_delete) delete self;
    return (ULONG)r;
}
ULONG TT_NOSP Clipper::Release()
{
    {
        tt::ScopedRdLock l(g_dd_live_lock);
        auto *clips = live_clips();
        void *cur_vptr = nullptr;
        if (!clips || !clips->count(static_cast<const IClip *>(this)) || !tt_peek_ptr(this, &cur_vptr) || cur_vptr != orig_vptr) return 0;
        LONG r = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (r > 1) {
            if (__atomic_compare_exchange_n(&refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return (ULONG)(r - 1);
        }
        if (r <= 0) return 0;
    }
    return clipper_release_last_cold(this);
}
bool Clipper::clip_rects(std::vector<RECT> &out, bool *oom) const
{
    if (oom) *oom = false;
    out.clear();
    if (hwnd) {
        w32_load();
        if (!w32.IsWindow(hwnd)) return true;
        RECT c; w32.GetClientRect(hwnd, &c);
        POINT o = { 0, 0 }; w32.ClientToScreen(hwnd, &o);
        if (!tt::try_vec_grow(out, 1)) { if (oom) *oom = true; return false; }
        out.push_back({ o.x, o.y, o.x + c.right, o.y + c.bottom });
        return true;
    }
    if (!has_list) return false;
    if (!tt::try_vec_grow(out, rects.size())) { if (oom) *oom = true; return false; }
    out = rects;
    return true;
}
HRESULT Clipper::GetClipList(RECT *r, void *rgn, DWORD *size)
{
    DWORD cap = 0;
    if (!clipper_valid(this) || !size || !tt_mem_writable(size, sizeof(DWORD)) || !tt_peek_u32(size, &cap))
        return DDERR_INVALIDPARAMS;
    RECT clip_r = {};
    if (r && !tt_peek_copy(&clip_r, r, sizeof(RECT))) return DDERR_INVALIDPARAMS;
    std::vector<RECT> rs;
    {
        Guard g;
        if (!initialized) return DDERR_NOTINITIALIZED;
        if (hwnd) { w32_load(); if (!w32.IsWindow(hwnd)) return E_FAIL; }
        bool oom = false;
        if (!clip_rects(rs, &oom)) return oom ? DDERR_OUTOFMEMORY : DDERR_NOCLIPLIST;
    }
    if (r) {
        std::vector<RECT> k;
        if (!tt::try_vec_grow(k, rs.size())) return DDERR_OUTOFMEMORY;
        for (const RECT &x : rs) { RECT c = rect_and(x, clip_r); if (!rect_empty(c)) k.push_back(c); }
        rs.swap(k);
    }
    DWORD need = (DWORD)(sizeof(RGNDATAHEADER) + rs.size() * sizeof(RECT));
    if (!rgn) return tt_mem_writable(size, sizeof(DWORD)) && tt_poke(size, need) ? DD_OK : DDERR_INVALIDPARAMS;
    if (cap < need) {
        if (!tt_mem_writable(size, sizeof(DWORD)) || !tt_poke(size, need)) return DDERR_INVALIDPARAMS;
        return DDERR_REGIONTOOSMALL;
    }
    if (!tt_mem_writable(rgn, need)) return DDERR_INVALIDPARAMS;
    RGNDATAHEADER hdr = {};
    hdr.dwSize = sizeof hdr;
    hdr.iType = 1 /* RDH_RECTANGLES */;
    hdr.nCount = (DWORD)rs.size();
    hdr.nRgnSize = (DWORD)(rs.size() * sizeof(RECT));
    for (const RECT &x : rs) hdr.rcBound = rect_or(hdr.rcBound, x);
    if (!tt_poke_copy(rgn, &hdr, sizeof hdr)) return DDERR_INVALIDPARAMS;
    if (!rs.empty() && !tt_poke_copy((uint8_t *)rgn + sizeof hdr, rs.data(), rs.size() * sizeof(RECT)))
        return DDERR_INVALIDPARAMS;
    return tt_mem_writable(size, sizeof(DWORD)) && tt_poke(size, need) ? DD_OK : DDERR_INVALIDPARAMS;
}
HRESULT Clipper::GetHWnd(HWND *out)
{
    if (!clipper_valid(this) || !out || !tt_mem_writable(out, sizeof(*out))) return DDERR_INVALIDPARAMS;
    HWND h = nullptr;
    {
        Guard g;
        if (!initialized) return DDERR_NOTINITIALIZED;
        h = hwnd;
    }
    return tt_poke(out, h) ? DD_OK : DDERR_INVALIDPARAMS;
}
HRESULT Clipper::Initialize(void *, DWORD flags)
{
    if (!clipper_valid(this) || flags) return DDERR_INVALIDPARAMS;
    Guard g;
    if (initialized) return DDERR_ALREADYINITIALIZED;
    initialized = true;
    return DD_OK;
}
HRESULT Clipper::IsClipListChanged(BOOL *changed)
{
    if (!clipper_valid(this) || !changed || !tt_mem_writable(changed, sizeof(*changed))) return DDERR_INVALIDPARAMS;
    return tt_poke(changed, (BOOL)FALSE) ? DD_OK : DDERR_INVALIDPARAMS;
}
HRESULT Clipper::SetClipList(void *rgn, DWORD flags)
{
    if (!clipper_valid(this) || flags) return DDERR_INVALIDPARAMS;
    std::vector<RECT> tmp;
    bool bad_rgn = false;
    if (rgn) {
        RGNDATAHEADER h;
        if (!tt_peek_copy(&h, rgn, sizeof h)) return DDERR_INVALIDCLIPLIST;
        if (h.dwSize != sizeof h || h.iType != 1) {
            bad_rgn = true;
        } else if (h.nCount) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)h.nCount, sizeof(RECT), &bytes) ||
                !tt_mem_readable((const uint8_t *)rgn + sizeof(RGNDATAHEADER), bytes))
                return DDERR_INVALIDCLIPLIST;
            if (h.nCount > tmp.max_size() || !tt::try_alloc_probe(bytes)) return E_OUTOFMEMORY;
            tmp.reserve(h.nCount);
            tmp.resize(h.nCount);
            const RECT *r = (const RECT *)((const uint8_t *)rgn + sizeof(RGNDATAHEADER));
            if (!tt_peek_copy(tmp.data(), r, bytes)) return DDERR_INVALIDCLIPLIST;
        }
    }
    Guard g;
    if (!initialized) return DDERR_NOTINITIALIZED;
    if (hwnd) return DDERR_CLIPPERISUSINGHWND;
    if (!rgn) { rects.clear(); has_list = false; return DD_OK; }
    if (bad_rgn) return DDERR_INVALIDCLIPLIST;
    rects.swap(tmp);
    has_list = true;
    return DD_OK;
}
HRESULT Clipper::SetHWnd(DWORD flags, HWND h)
{
    if (!clipper_valid(this) || flags) return DDERR_INVALIDPARAMS;
    Guard g;
    if (!initialized) return DDERR_NOTINITIALIZED;
    w32_load();
    if (h && !w32.IsWindow(h)) return DDERR_INVALIDPARAMS;
    hwnd = h;
    return DD_OK;
}
Clipper *clipper_new()
{
    Clipper *c = new (std::nothrow) Clipper();
    if (!c) return nullptr;
    patch_rw_vtbl(c, 9);
    c->orig_vptr = *(void **)c;
    return c;
}

/* ------------------------------------------------------------------ DirectDraw methods */

template <class B> HRESULT WINAPI TT_NOSP DDImpl<B>::QueryInterface(const GUID &iid, void **out)
{
    return qi_from(iid, out, __builtin_return_address(0));
}
template <class B> HRESULT WINAPI DDImpl<B>::qi_from(const GUID &iid, void **out, void *caller)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    const GUID g = *piid;
    int v = 0;
    if (g == IID_IUnknown) v = ver;
    else if (g == IID_IDirectDraw) v = 1;
    else if (g == IID_IDirectDraw2) v = 2;
    else if (g == IID_IDirectDraw3 && d->ex) v = 3;   /* plain ddraw: E_NOINTERFACE, as Windows */
    else if (g == IID_IDirectDraw4) v = 4;
    else if (g == IID_IDirectDraw7) v = 7;
    if (!v) {
        if (!d->is_dd7 && (g == IID_IDirect3D || g == IID_IDirect3D2 ||
                           (g == IID_IDirect3D3 && __atomic_load_n(&d->d3d_ref_ver, __ATOMIC_ACQUIRE) != 0))) {
            int expected = 0;
            __atomic_compare_exchange_n(&d->d3d_ref_ver, &expected, ver, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
            if (g == IID_IDirect3D) { d->d3d1.AddRef(); *out = static_cast<ID3D1 *>(&d->d3d1); }
            else if (g == IID_IDirect3D2) { d->d3d2.AddRef(); *out = static_cast<ID3D2 *>(&d->d3d2); }
            else { d->d3d3.AddRef(); *out = static_cast<ID3D3 *>(&d->d3d3); }
            return S_OK;
        }
        /* Direct3D 3-7 is d7vk's, which sits on top of this DirectDraw: the shells it needs, only for it */
        if ((g == IID_IDirect3D3 || g == IID_IDirect3D7) && from_wrapper(caller)) {
            if (g == IID_IDirect3D3) { d->d3d3.AddRef(); *out = static_cast<ID3D3 *>(&d->d3d3); }
            else { d->d3d7.AddRef(); *out = static_cast<ID3D7 *>(&d->d3d7); }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    *out = dd_iface(d, v);
    dd_iface_addref(d, v);
    return S_OK;
}
template <class B> ULONG DDImpl<B>::AddRef() { return dd_iface_addref(d, ver); }
template <class B> ULONG DDImpl<B>::Release() { return dd_iface_release(d, ver); }
template <class B> HRESULT DDImpl<B>::CreateClipper(DWORD flags, void **out, void *outer)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return DDERR_INVALIDPARAMS;
    *out = nullptr;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (flags) return DDERR_INVALIDPARAMS;
    Clipper *c = clipper_new();
    if (!c) return DDERR_OUTOFMEMORY;
    if (!c->publish()) { delete c; return DDERR_OUTOFMEMORY; }
    if (!tt_poke(out, (void *)static_cast<IClip *>(c))) {
        c->Release();
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
template <class B> HRESULT DDImpl<B>::CreatePalette(DWORD flags, PALETTEENTRY *e, void **out, void *outer)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return DDERR_INVALIDPARAMS;
    *out = nullptr;
    if (outer) return CLASS_E_NOAGGREGATION;
    {
        Guard g;
        if (!d->initialized) return DDERR_NOTINITIALIZED;
        if (!d->coop) return DDERR_NOCOOPERATIVELEVELSET;
    }
    if (!e) return DDERR_INVALIDPARAMS;
    DWORD size = flags & (DDPCAPS_1BIT | DDPCAPS_2BIT | DDPCAPS_4BIT | DDPCAPS_8BIT);
    if (!size || (size & (size - 1))) return DDERR_INVALIDPARAMS;
    if ((flags & DDPCAPS_8BITENTRIES) && (flags & DDPCAPS_8BIT)) return DDERR_INVALIDPARAMS;
    if (flags & ~(size | DDPCAPS_8BITENTRIES | DDPCAPS_INITIALIZE | DDPCAPS_PRIMARYSURFACE | DDPCAPS_ALLOW256 | DDPCAPS_VSYNC | DDPCAPS_ALPHA)) return DDERR_INVALIDPARAMS;
    int count = size == DDPCAPS_8BIT ? 256 : size == DDPCAPS_4BIT ? 16 : size == DDPCAPS_2BIT ? 4 : 2;
    size_t ebytes = (flags & DDPCAPS_8BITENTRIES) ? (size_t)count : (size_t)count * sizeof *e;
    if (!tt_mem_readable(e, ebytes)) return DDERR_INVALIDPARAMS;
    PALETTEENTRY tmp[256] = {};
    if (flags & DDPCAPS_8BITENTRIES) {
        BYTE raw[256];
        if (!tt_peek_copy(raw, e, (size_t)count)) return DDERR_INVALIDPARAMS;
        for (int i = 0; i < count; i++) tmp[i] = { raw[i], 0, 0, 0 };
    } else {
        if (!tt_peek_copy(tmp, e, ebytes)) return DDERR_INVALIDPARAMS;
    }
    if ((flags & DDPCAPS_8BIT) && !(flags & DDPCAPS_ALLOW256)) {
        tmp[0] = { 0, 0, 0, 0 };
        tmp[255] = { 255, 255, 255, 0 };
    }
    Palette *p = new (std::nothrow) Palette();
    if (!p) return DDERR_OUTOFMEMORY;
    {
        Guard g;
        if (!d->initialized) { delete p; return DDERR_NOTINITIALIZED; }
        if (!d->coop) { delete p; return DDERR_NOCOOPERATIVELEVELSET; }
        patch_rw_vtbl(p, 7);
        p->dd = d; dd_internal_addref(d);
        if (ver == 4 || ver == 7) { p->dd_ref_ver = ver; dd_iface_addref(d, ver); }
        p->flags = flags;
        p->count = count;
        memcpy(p->e, tmp, (size_t)count * sizeof tmp[0]);
        if (!p->publish()) {
            if (p->dd_ref_ver) dd_iface_release(d, p->dd_ref_ver);
            dd_internal_release(d);
            delete p;
            return DDERR_OUTOFMEMORY;
        }
    }
    if (!tt_poke(out, (void *)static_cast<IPal *>(p))) {
        palette_release(p);
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
template <class B> HRESULT DDImpl<B>::CreateSurface(DDSD2 *desc, void **out, void *outer)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return DDERR_INVALIDPARAMS;
    if (outer) { tt_poke(out, (void *)nullptr); return CLASS_E_NOAGGREGATION; }
    DDSD2 req_buf = {};
    bool has_req = false;
    if (desc && desc_size_ok(desc, ver, true)) {
        size_t n = ver >= 4 ? SD2_SIZE : offsetof(DDSD2, caps) + sizeof(DWORD);
        has_req = tt_peek_copy(&req_buf, desc, n);
    }
    void *res = nullptr;
    bool clear_out = false;
    HRESULT hr = DD_OK;
    {
        Guard g;
        if (!d->initialized) { clear_out = true; hr = DDERR_NOTINITIALIZED; }
        else if (!d->coop) { hr = DDERR_NOCOOPERATIVELEVELSET; }
        else if (!desc) { hr = DDERR_INVALIDPARAMS; }
        else if (!has_req) { clear_out = true; hr = DDERR_INVALIDPARAMS; }
        else { clear_out = true; hr = create_surface(d, ver, &req_buf, &res, nullptr); }
    }
    if (hr != DD_OK) {
        if (clear_out) tt_poke(out, (void *)nullptr);
        return hr;
    }
    if (!tt_poke(out, res)) {
        if (res) ((tt::IUnknown *)res)->Release();
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
template <class B> HRESULT DDImpl<B>::DuplicateSurface(void *sp, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return DDERR_INVALIDPARAMS;
    *out = nullptr;
    auto pin = to_surface(sp);
    Surface *n = nullptr;
    int sv = ver < 4 ? 1 : ver;
    {
        Guard g;
        Surface *s = pin.get();
        if (!s || s->dd != d) return DDERR_INVALIDPARAMS;
        if ((s->desc.caps.dwCaps & (DDSCAPS_PRIMARYSURFACE | DDSCAPS_FLIP | DDSCAPS_COMPLEX)) || s->client_mem) return DDERR_CANTDUPLICATE;
        n = surface_new(d, ver);
        if (!n) return DDERR_OUTOFMEMORY;
        n->desc = s->desc; n->fmt = s->fmt; n->st = s->st; s->st->refs++;
        n->desc.dwFlags &= ~(DDSD_CKSRCBLT | DDSD_CKDESTBLT);
        if (!surface_reg(n)) {
            surface_free_one(n);
            return DDERR_OUTOFMEMORY;
        }
        if (ver == 4 || ver == 7) { n->dd_ref_ver = ver; dd_iface_addref(d, ver); }
    }
    if (!tt_poke(out, surf_iface(n, sv))) {
        surf_iface_release(n, sv);
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
void fill_mode_desc(DDSD2 *o, DWORD size, DWORD w, DWORD h, DWORD bpp, DWORD rate)
{
    memset(o, 0, size);
    o->dwSize = size;
    o->dwFlags = DDSD_HEIGHT | DDSD_WIDTH | DDSD_PITCH | DDSD_PIXELFORMAT | DDSD_REFRESHRATE;
    o->dwWidth = w; o->dwHeight = h;
    DDPIXELFORMAT pf = pf_display((int)bpp);
    Fmt f; fmt_from_pf(pf, &f);
    o->lPitch = fmt_pitch(f, w);
    o->dwMipMapCount = rate;   /* dwRefreshRate */
    o->pf = pf;
}
template <class B> HRESULT DDImpl<B>::EnumDisplayModes(DWORD flags, DDSD2 *filter, void *ctx, ENUMMODES1 cb)
{
    if (!dd_code_ptr_ok((const void *)cb) || (flags & ~(DDEDM_REFRESHRATES | DDEDM_STANDARDVGAMODES))) return DDERR_INVALIDPARAMS;
    DDSD2 filt = {};
    if (filter) {
        if (!desc_size_ok(filter, ver, true)) return DDERR_INVALIDPARAMS;
        if (!tt_peek_copy(&filt, filter, ver >= 4 ? SD2_SIZE : offsetof(DDSD2, caps) + sizeof(DWORD)))
            return DDERR_INVALIDPARAMS;
    }
    Mode mode_buf[80];
    size_t nmodes = 0;
    {
        std::vector<Mode> mv = mode_list();
        nmodes = std::min(mv.size(), sizeof(mode_buf) / sizeof(mode_buf[0]));
        if (nmodes) memcpy(mode_buf, mv.data(), nmodes * sizeof(Mode));
    }
    DWORD size = ver >= 4 ? SD2_SIZE : SD1_SIZE;
    /* DDEDM_REFRESHRATES: every mode at 60 Hz and at the output's rate (the modes are emulated, any rate works) */
    int mon = 0;
    { Guard g; mon = dd_monitor(d); }
    DWORD mon_hz = refresh_hz(mon);
    DWORD rates[2] = { 0, 0 }; int nrates = 1;
    if (flags & DDEDM_REFRESHRATES) { rates[0] = 60; if (mon_hz != 60) rates[nrates++] = mon_hz; }
    static const DWORD depths[] = { 8, 16, 32 };
    GuestHeapBuf<DDSD2> go;
    if (!go.p) return DDERR_OUTOFMEMORY;
    for (DWORD bpp : depths)
        for (size_t mi = 0; mi < nmodes; mi++) {
            const Mode &m = mode_buf[mi];
            for (int k = 0; k < nrates; k++) {
                DWORD rate = rates[k];
                if (filter) {
                    if ((filt.dwFlags & DDSD_WIDTH) && filt.dwWidth != m.w) continue;
                    if ((filt.dwFlags & DDSD_HEIGHT) && filt.dwHeight != m.h) continue;
                    if ((filt.dwFlags & DDSD_PIXELFORMAT) && filt.pf.dwRGBBitCount != bpp) continue;
                    if ((filt.dwFlags & DDSD_REFRESHRATE) && filt.dwMipMapCount) {
                        if (flags & DDEDM_REFRESHRATES) {
                            if (filt.dwMipMapCount != rate) continue;
                        } else if (filt.dwMipMapCount != 60 && filt.dwMipMapCount != mon_hz) {
                            continue;
                        }
                    }
                }
                fill_mode_desc(go.p, size, m.w, m.h, bpp, rate);
                HRESULT r = 0;
                { tt::AppCall app; r = cb(go.p, ctx); }
                if (!r) return DD_OK;   /* DDENUMRET_CANCEL */
            }
        }
    return DD_OK;
}
bool desc_match(Surface *s, const DDSD2 *f)
{
    if ((f->dwFlags & DDSD_CAPS) && (s->desc.caps.dwCaps & f->caps.dwCaps) != f->caps.dwCaps) return false;
    if ((f->dwFlags & DDSD_WIDTH) && s->desc.dwWidth != f->dwWidth) return false;
    if ((f->dwFlags & DDSD_HEIGHT) && s->desc.dwHeight != f->dwHeight) return false;
    if ((f->dwFlags & DDSD_PIXELFORMAT) && (s->desc.pf.dwFlags != f->pf.dwFlags || s->desc.pf.dwRGBBitCount != f->pf.dwRGBBitCount)) return false;
    return true;
}
template <class B> HRESULT DDImpl<B>::EnumSurfaces(DWORD flags, DDSD2 *filter, void *ctx, ENUMSURF cb)
{
    if (!dd_code_ptr_ok((const void *)cb)) return DDERR_INVALIDPARAMS;
    DWORD how = flags & (DDENUMSURFACES_ALL | DDENUMSURFACES_MATCH | DDENUMSURFACES_NOMATCH);
    if (how && (how & (how - 1))) return DDERR_INVALIDPARAMS;
    if (flags & DDENUMSURFACES_CANBECREATED) {
        if (how != DDENUMSURFACES_MATCH || !filter || !desc_size_ok(filter, ver, true)) return DDERR_INVALIDPARAMS;
        DDSD2 req = {};
        if (!tt_peek_copy(&req, filter, ver >= 4 ? SD2_SIZE : offsetof(DDSD2, caps) + sizeof(DWORD)))
            return DDERR_INVALIDPARAMS;
        bool has_size = (req.dwFlags & (DDSD_WIDTH | DDSD_HEIGHT)) == (DDSD_WIDTH | DDSD_HEIGHT);
        Mode mode_buf[80];
        size_t nmodes = 0;
        if (has_size) {
            mode_buf[0] = { req.dwWidth, req.dwHeight };
            nmodes = 1;
        } else {
            std::vector<Mode> mv = mode_list();
            nmodes = std::min(mv.size(), sizeof(mode_buf) / sizeof(mode_buf[0]));
            if (nmodes) memcpy(mode_buf, mv.data(), nmodes * sizeof(Mode));
        }
        tt::UnwindUndo dd_undo(nullptr, [](void *x) { if (x) dd_internal_release(static_cast<DirectDraw *>(x)); });
        dd_internal_addref(d);
        dd_undo.held(d);
        GuestHeapBuf<DDSD2> go;
        if (!go.p) { dd_undo.end(); dd_internal_release(d); return DDERR_OUTOFMEMORY; }
        for (size_t mi = 0; mi < nmodes; mi++) {
            const Mode &m = mode_buf[mi];
            DDSD2 tryd = req;
            tryd.dwSize = ver >= 4 ? SD2_SIZE : SD1_SIZE;
            tryd.dwFlags |= DDSD_WIDTH | DDSD_HEIGHT;
            tryd.dwWidth = m.w; tryd.dwHeight = m.h;
            void *surf = nullptr;
            HRESULT hr;
            { Guard g; hr = create_surface(d, ver, &tryd, &surf, nullptr); }
            if (hr < 0 || !surf) continue;
            memset(go.p, 0, sizeof(DDSD2));
            go.p->dwSize = ver >= 4 ? SD2_SIZE : SD1_SIZE;
            if (auto sp = to_surface(surf)) { Guard g; desc_out(sp.get(), go.p); }
            ((tt::IUnknown *)surf)->Release();
            HRESULT r = 0;
            { tt::AppCall app; r = cb(nullptr, go.p, ctx); }
            if (!r) break;
        }
        dd_undo.end();
        dd_internal_release(d);
        return DD_OK;
    }
    if (!(flags & DDENUMSURFACES_DOESEXIST)) return DDERR_INVALIDPARAMS;
    if (!how) how = DDENUMSURFACES_MATCH;
    DDSD2 filt = {};
    if (how != DDENUMSURFACES_ALL) {
        if (!filter || !desc_size_ok(filter, ver, true)) return DDERR_INVALIDPARAMS;
        if (!tt_peek_copy(&filt, filter, ver >= 4 ? SD2_SIZE : offsetof(DDSD2, caps) + sizeof(DWORD)))
            return DDERR_INVALIDPARAMS;
    }
    int sv = ver == 7 ? 7 : ver == 4 ? 4 : 1;
    auto *st = new (std::nothrow) EnumSurfList();
    if (!st) return DDERR_OUTOFMEMORY;
    st->sv = sv;
    bool oom = false;
    {
        Guard g;
        for (Surface *s : d->surfaces)
            if (how == DDENUMSURFACES_ALL || desc_match(s, &filt) == (how == DDENUMSURFACES_MATCH)) {
                if (!tt::try_vec_grow(st->items, st->items.size() + 1)) { oom = true; break; }
                st->items.push_back(s);
                surf_iface_addref(s, sv);
            }
    }
    if (oom) { enum_surf_list_undo(st); return DDERR_OUTOFMEMORY; }
    return run_enum_surf_list(st, ver, ctx, cb);
}
template <class B> HRESULT DDImpl<B>::FlipToGDISurface()
{
    PresentJob pj;
    {
        Guard g;
        Surface *p = d->primary;
        if (!p) return DDERR_NOTFOUND;
        if (!(p->desc.caps.dwCaps & DDSCAPS_FLIP)) return DDERR_NOTFLIPPABLE;
        std::vector<Surface *> manual_ch;
        std::vector<Surface *> *chp = nullptr;
        if (!p->chain.empty()) {
            chp = &p->chain;
        } else if (p->desc.caps.dwCaps & DDSCAPS_FRONTBUFFER) {
            if (!collect_manual_flip_chain(p, manual_ch)) return DDERR_OUTOFMEMORY;
            if (manual_ch.size() >= 2) chp = &manual_ch;
        }
        if (!chp) return DDERR_NOTFLIPPABLE;
        std::vector<Surface *> &ch = *chp;
        if (p->lost) return DDERR_SURFACELOST;
        for (Surface *c : ch) {
            if (c->lost) return DDERR_SURFACELOST;
            if (busy(c)) return DDERR_SURFACEBUSY;
        }
        if (d->gdi_surface && d->gdi_surface != p) {
            auto it = std::find(ch.begin(), ch.end(), d->gdi_surface);
            if (it != ch.end()) {
                size_t n = ch.size(), shift = (size_t)(it - ch.begin());
                if (shift > 0) {
                    size_t a = n, b = shift;
                    while (b) { size_t t = a % b; a = b; b = t; }
                    for (size_t c = 0; c < a; c++) {
                        Storage *saved = ch[c]->st;
                        size_t dst = c;
                        for (;;) {
                            size_t src = dst + shift;
                            if (src >= n) src -= n;
                            if (src == c) break;
                            ch[dst]->st = ch[src]->st;
                            dst = src;
                        }
                        ch[dst]->st = saved;
                    }
                }
                for (size_t i = 0; i < n; i++) ch[i]->uniq++;
            }
            d->gdi_surface = p;
        }
        pj = prepare_present(d, full_rect(p));
    }
    pj.run();
    return DD_OK;
}
size_t dd_used_vidmem(DirectDraw *d)
{
    size_t used = 0;
    for (Surface *s : d->surfaces) if (s->desc.caps.dwCaps & DDSCAPS_VIDEOMEMORY) used += s->st->size;
    return used;
}
void fill_caps(DDCAPS *c, DWORD size, bool is_hel, DirectDraw *d, int ver)
{
    DDCAPS x = {};
    x.dwSize = size;
    /* Win11 26100: DDCREATE_HARDWAREONLY zeroes HEL caps on i386 for all versions (v1-v7),
     * and on x64 for v4/v7 while preserving HEL caps on x64 v1/v2. */
    if ((!is_hel && d->emulation_only) || (is_hel && d->hardware_only && (!TT_64 || ver >= 4))) {
        memcpy(c, &x, size);
        return;
    }
    x.dwCaps = DDCAPS_BLT | DDCAPS_BLTSTRETCH | DDCAPS_GDI | DDCAPS_PALETTE | DDCAPS_PALETTEVSYNC | DDCAPS_READSCANLINE | DDCAPS_COLORKEY |
               DDCAPS_BLTCOLORFILL | DDCAPS_BLTDEPTHFILL | DDCAPS_CANCLIP | DDCAPS_CANCLIPSTRETCHED | DDCAPS_CANBLTSYSMEM;
    x.dwCaps2 = DDCAPS2_NOPAGELOCKREQUIRED | DDCAPS2_WIDESURFACES | DDCAPS2_CANRENDERWINDOWED | DDCAPS2_FLIPINTERVAL | DDCAPS2_FLIPNOVSYNC;
    x.dwCKeyCaps = DDCKEYCAPS_SRCBLT | DDCKEYCAPS_DESTBLT | DDCKEYCAPS_SRCBLTCLRSPACE | DDCKEYCAPS_DESTBLTCLRSPACE;
    x.dwFXCaps = DDFXCAPS_BLTMIRRORLEFTRIGHT | DDFXCAPS_BLTMIRRORUPDOWN | DDFXCAPS_BLTSHRINKX | DDFXCAPS_BLTSHRINKXN | DDFXCAPS_BLTSHRINKY |
                 DDFXCAPS_BLTSHRINKYN | DDFXCAPS_BLTSTRETCHX | DDFXCAPS_BLTSTRETCHXN | DDFXCAPS_BLTSTRETCHY | DDFXCAPS_BLTSTRETCHYN;
    x.dwPalCaps = DDPCAPS_8BIT | DDPCAPS_PRIMARYSURFACE | DDPCAPS_VSYNC;
    x.dwZBufferBitDepths = is_hel ? 0x400u : (0x400u | 0x200u | 0x100u);   /* DDBD_16 | DDBD_24 | DDBD_32 */
    DWORD vtot = 256u << 20;
    size_t vused = dd_used_vidmem(d);
    x.dwVidMemTotal = vtot; x.dwVidMemFree = vused >= vtot ? 0 : vtot - (DWORD)vused;
    x.dwRops[0xCC >> 5] |= 1u << (0xCC & 31);   /* SRCCOPY */
    x.dwRops[0x00 >> 5] |= 1u << (0x00 & 31);   /* BLACKNESS */
    x.dwRops[0xFF >> 5] |= 1u << (0xFF & 31);   /* WHITENESS */
    x.dwSVBCaps = x.dwVSBCaps = x.dwSSBCaps = DDCAPS_BLT | DDCAPS_BLTSTRETCH | DDCAPS_COLORKEY | DDCAPS_BLTCOLORFILL | DDCAPS_CANCLIP | DDCAPS_CANCLIPSTRETCHED;
    x.dwSVBCKeyCaps = x.dwVSBCKeyCaps = x.dwSSBCKeyCaps = x.dwCKeyCaps;
    x.dwSVBFXCaps = x.dwVSBFXCaps = x.dwSSBFXCaps = x.dwFXCaps;
    memcpy(x.dwSVBRops, x.dwRops, sizeof x.dwRops); memcpy(x.dwVSBRops, x.dwRops, sizeof x.dwRops); memcpy(x.dwSSBRops, x.dwRops, sizeof x.dwRops);
    if (is_hel) {
        x.ddsCaps.dwCaps = DDSCAPS_FLIP | DDSCAPS_OFFSCREENPLAIN | DDSCAPS_PALETTE | DDSCAPS_PRIMARYSURFACE | DDSCAPS_TEXTURE | DDSCAPS_ZBUFFER | DDSCAPS_MIPMAP;
    } else {
        x.ddsCaps.dwCaps = DDSCAPS_BACKBUFFER | DDSCAPS_COMPLEX | DDSCAPS_FLIP | DDSCAPS_FRONTBUFFER | DDSCAPS_OFFSCREENPLAIN | DDSCAPS_PALETTE |
                           DDSCAPS_PRIMARYSURFACE | DDSCAPS_SYSTEMMEMORY | DDSCAPS_VIDEOMEMORY | DDSCAPS_VISIBLE | DDSCAPS_LOCALVIDMEM |
                           DDSCAPS_TEXTURE | DDSCAPS_MIPMAP | DDSCAPS_ZBUFFER | DDSCAPS_3DDEVICE;
    }
    x.ddsOldCaps = x.ddsCaps.dwCaps;
    memcpy(c, &x, size);
}
template <class B> HRESULT DDImpl<B>::GetCaps(DDCAPS *hal, DDCAPS *hel)
{
    if (!hal && !hel) return DDERR_INVALIDPARAMS;
    DWORD hal_sz = 0, hel_sz = 0;
    auto check_caps = [](DDCAPS *c, DWORD &sz) -> bool {
        if (!c) return true;
        if (!tt_mem_readable(c, sizeof(DWORD))) return false;
        memcpy(&sz, c, sizeof(DWORD));
        return (sz == 316 || sz == 364 || sz == 380) && tt_mem_writable(c, sz);
    };
    if (!check_caps(hal, hal_sz) || !check_caps(hel, hel_sz)) return DDERR_INVALIDPARAMS;
    DDCAPS hal_out = {}, hel_out = {};
    {
        Guard g;
        if (hal) fill_caps(&hal_out, hal_sz, false, d, ver);
        if (hel) fill_caps(&hel_out, hel_sz, true, d, ver);
    }
    if (hal && !tt_poke_copy(hal, &hal_out, hal_sz)) return DDERR_INVALIDPARAMS;
    if (hel && !tt_poke_copy(hel, &hel_out, hel_sz)) return DDERR_INVALIDPARAMS;
    return DD_OK;
}
template <class B> HRESULT DDImpl<B>::GetDisplayMode(DDSD2 *o)
{
    if (!o || !tt_mem_readable(o, sizeof(DWORD))) return DDERR_INVALIDPARAMS;
    DWORD in_sz = 0;
    memcpy(&in_sz, o, sizeof(DWORD));
    if ((in_sz != SD1_SIZE && in_sz != SD2_SIZE) || !tt_mem_writable(o, in_sz)) return DDERR_INVALIDPARAMS;
    DWORD w = 0, h = 0, bpp = 0, rate = 0;
    {
        Guard g;
        current_mode(d, &w, &h, &bpp);
        rate = g_mode.set && g_mode.rate ? g_mode.rate : refresh_hz(dd_monitor(d));
    }
    DDSD2 tmp = {};
    fill_mode_desc(&tmp, in_sz, w, h, bpp, rate);
    tmp.dwSize = ver >= 4 ? SD2_SIZE : SD1_SIZE;
    return tt_poke_copy(o, &tmp, in_sz) ? DD_OK : DDERR_INVALIDPARAMS;
}
template <class B> HRESULT DDImpl<B>::GetFourCCCodes(DWORD *n, DWORD *codes)
{
    if (!n || !tt_mem_writable(n, sizeof(DWORD))) return DDERR_INVALIDPARAMS;
    static const DWORD cc[] = { fourcc('D', 'X', 'T', '1'), fourcc('D', 'X', 'T', '2'), fourcc('D', 'X', 'T', '3'), fourcc('D', 'X', 'T', '4'),
                                fourcc('D', 'X', 'T', '5'), fourcc('Y', 'U', 'Y', '2'), fourcc('U', 'Y', 'V', 'Y') };
    DWORD k = sizeof cc / sizeof cc[0];
    DWORD want = 0;
    if (!tt_peek_u32(n, &want)) return DDERR_INVALIDPARAMS;
    DWORD copy_n = std::min(want, k);
    if (codes && copy_n) {
        size_t bytes = (size_t)copy_n * sizeof(DWORD);
        if (!tt_mem_writable(codes, bytes) || !tt_poke_copy(codes, cc, bytes)) return DDERR_INVALIDPARAMS;
    }
    return tt_poke(n, k) ? DD_OK : DDERR_INVALIDPARAMS;
}
template <class B> HRESULT DDImpl<B>::GetGDISurface(void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return DDERR_INVALIDPARAMS;
    *out = nullptr;
    Surface *f = nullptr;
    int sv = ver == 7 ? 7 : ver == 4 ? 4 : 1;
    {
        Guard g;
        if (!d->primary) return DDERR_NOTFOUND;
        f = d->gdi_surface ? d->gdi_surface : d->primary;   /* the surface GDI draws on */
        surf_iface_addref(f, sv);
    }
    if (!tt_poke(out, surf_iface(f, sv))) {
        surf_iface_release(f, sv);
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
template <class B> HRESULT DDImpl<B>::GetMonitorFrequency(DWORD *f)
{
    if (!f || !tt_mem_writable(f, sizeof(*f))) return DDERR_INVALIDPARAMS;
    int mon = 0;
    { Guard g; mon = dd_monitor(d); }
    return tt_poke(f, refresh_hz(mon)) ? DD_OK : DDERR_INVALIDPARAMS;
}
/* scan lines from the unified vblank grid helper (vblank.cpp, TIME-11) */
static WINAPI TT_NOSP __attribute__((noinline, noipa)) void scan_position(DirectDraw *d, DWORD *line, bool *in_vb)
{
    DWORD w, h, bpp;
    current_mode(d, &w, &h, &bpp);
    uint32_t l = 0;
    tt_vblank_scanline(dd_monitor(d), h, &l, in_vb);
    *line = l;
}
template <class B> HRESULT TT_NOSP DDImpl<B>::GetScanLine(DWORD *l)
{
    if (!l) return DDERR_INVALIDPARAMS;
    DWORD line = 0;
    bool vb = false;
    { Guard g; scan_position(d, &line, &vb); }
    if (!tt_probe_poke_copy(l, &line, sizeof(line))) return DDERR_INVALIDPARAMS;
    return vb ? DDERR_VERTICALBLANKINPROGRESS : DD_OK;
}
template <class B> HRESULT TT_NOSP DDImpl<B>::GetVerticalBlankStatus(BOOL *b)
{
    if (!b) return DDERR_INVALIDPARAMS;
    DWORD l = 0;
    bool vb = false;
    { Guard g; scan_position(d, &l, &vb); }
    BOOL out = vb ? TRUE : FALSE;
    return tt_probe_poke_copy(b, &out, sizeof(out)) ? DD_OK : DDERR_INVALIDPARAMS;
}
template <class B> HRESULT DDImpl<B>::Initialize(GUID *gd)
{
    Guard g;
    if (d->initialized) return DDERR_ALREADYINITIALIZED;
    if (gd && gd != DDCREATE_HARDWAREONLY && gd != DDCREATE_EMULATIONONLY) return DDERR_INVALIDDIRECTDRAWGUID;
    d->emulation_only = (gd == DDCREATE_EMULATIONONLY);
    d->hardware_only = (gd == DDCREATE_HARDWAREONLY);
    d->initialized = true;
    return DD_OK;
}
template <class B> HRESULT DDImpl<B>::RestoreDisplayMode()
{
    DdPin pin(d);
    WinOps ops;
    {
        Guard g;
        if (!d->initialized) return DDERR_NOTINITIALIZED;
        prune_dead_exclusive();
        if (g_exclusive && g_exclusive != d) return DDERR_NOEXCLUSIVEMODE;
        DWORD nw = 0, nh = 0, nbpp = 32;
        if (restore_mode(d, &ops, &nw, &nh, &nbpp)) {
            if (d->coop & DDSCL_EXCLUSIVE) ops.add(resize_screen(d, d->hwnd, true, nw, nh, nbpp, true));
            else ops.add(notify_display_change(d->hwnd, nw, nh, nbpp));
        }
    }
    ops.run();
    return DD_OK;
}
static HWND create_device_window()
{
    w32_load();
    if (!w32.RegisterClassW || !w32.CreateWindowExW || !w32.DefWindowProcW) return nullptr;
    static const WCHAR cls[] = { 'D','i','r','e','c','t','D','r','a','w','D','e','v','i','c','e','W','n','d',0 };
    struct { UINT style; void *wndproc; int cbCls, cbWnd; HINSTANCE inst; HICON ico; HCURSOR cur; HBRUSH bg; const WCHAR *menu, *cls; } wc{};
    wc.wndproc = w32.DefWindowProcW; wc.cls = cls;
    w32.RegisterClassW(&wc);
    return w32.CreateWindowExW(0, cls, cls, 0x80000000u /* WS_POPUP */, 0, 0, 100, 100, nullptr, nullptr, nullptr, nullptr);
}
static void clear_in_set_coop_cb(void *p)
{
    if (!p) return;
    PlainDdLock g(&g_lock);
    static_cast<DirectDraw *>(p)->in_set_coop = false;
}
template <class B> HRESULT DDImpl<B>::SetCooperativeLevel(HWND h, DWORD flags)
{
    DdPin pin(d);
    WinOps ops;
    HWND destroy_dev = nullptr;
    bool need_dev = false;
    bool dev_nohwnd = false;
    if ((flags & DDSCL_CREATEDEVICEWINDOW) && (flags & DDSCL_SETFOCUSWINDOW) && !h &&
        (flags & DDSCL_EXCLUSIVE) && (flags & DDSCL_FULLSCREEN) && !(flags & DDSCL_NORMAL)) {
        dev_nohwnd = true;
    }
    if (dev_nohwnd) {
        HWND dev = create_device_window();
        bool init = false;
        {
            Guard g;
            init = d->initialized;
            if (!init) { destroy_dev = dev; }
            else {
                if (d->device_hwnd) destroy_dev = d->device_hwnd;
                d->device_hwnd = dev;
            }
        }
        if (destroy_dev && w32.DestroyWindow) w32.DestroyWindow(destroy_dev);
        return init ? DDERR_NOHWND : DDERR_NOTINITIALIZED;
    }
    HRESULT hr = set_coop(h, flags, ops, need_dev);
    tt::UnwindUndo dev_undo((void *)nullptr, dd_destroy_hwnd_cb);
    if (need_dev) {
        HWND dev = create_device_window();
        Guard g;
        prune_dead_exclusive();
        if (g_exclusive && g_exclusive != d) {
            destroy_dev = dev;
            hr = DDERR_EXCLUSIVEMODEALREADYSET;
        } else {
            if (d->coop & DDSCL_EXCLUSIVE) ops.add(uncover_screen(d, (flags & DDSCL_NOWINDOWCHANGES) != 0, false));
            if (d->device_hwnd) destroy_dev = d->device_hwnd;
            d->device_hwnd = dev;
            d->hwnd = dev ? dev : h;
            if (flags & DDSCL_SETFOCUSWINDOW) d->focus_hwnd = h;
            d->coop = flags;
            if (ver == 1) d->ddraw1_coop = true;
            g_exclusive = d;
            ops.add(cover_screen(d, false));
        }
        if (destroy_dev) dev_undo.held((void *)destroy_dev);
    } else if (hr >= 0 && !(flags & (DDSCL_EXCLUSIVE | DDSCL_SETFOCUSWINDOW))) {
        Guard g;
        destroy_dev = d->device_hwnd; d->device_hwnd = nullptr;
        d->focus_hwnd = nullptr;
        if (destroy_dev) dev_undo.held((void *)destroy_dev);
    }
    tt::UnwindUndo coop_undo((void *)nullptr, clear_in_set_coop_cb, /*at_end=*/true);
    bool outer_excl = false;
    if (hr == DD_OK && (flags & DDSCL_EXCLUSIVE)) {
        Guard g;
        outer_excl = !d->in_set_coop;
        if (outer_excl) {
            d->in_set_coop = true;
            coop_undo.held(d);
        }
    }
    ops.run();
    if (outer_excl) {
        Guard g;
        d->in_set_coop = false;
        coop_undo.end();
        if (__atomic_load_n(&d->refs, __ATOMIC_ACQUIRE) > 0 && !(d->coop & DDSCL_EXCLUSIVE) &&
            (!g_exclusive || g_exclusive == d)) {
            d->hwnd = need_dev && d->device_hwnd ? d->device_hwnd : h;
            d->coop = flags;
            g_exclusive = d;
        }
    }
    dev_undo.end();
    if (destroy_dev && w32.DestroyWindow) w32.DestroyWindow(destroy_dev);
    return hr;
}
template <class B> HRESULT DDImpl<B>::set_coop(HWND h, DWORD flags, WinOps &ops, bool &need_dev)
{
    Guard g;
    if (!d->initialized) return DDERR_NOTINITIALIZED;
    w32_load();
    const DWORD known = DDSCL_FULLSCREEN | DDSCL_ALLOWREBOOT | DDSCL_NOWINDOWCHANGES | DDSCL_NORMAL | DDSCL_EXCLUSIVE | DDSCL_ALLOWMODEX |
                        DDSCL_SETFOCUSWINDOW | DDSCL_SETDEVICEWINDOW | DDSCL_CREATEDEVICEWINDOW | DDSCL_MULTITHREADED | DDSCL_FPUSETUP | DDSCL_FPUPRESERVE;
    if (flags & ~known) return DDERR_INVALIDPARAMS;
    bool excl = flags & DDSCL_EXCLUSIVE, norm = flags & DDSCL_NORMAL, mkdev = flags & DDSCL_CREATEDEVICEWINDOW;
    if (mkdev) {
        if (!excl || !(flags & DDSCL_FULLSCREEN) || norm) return DDERR_INVALIDPARAMS;
        if (flags & DDSCL_SETFOCUSWINDOW) {
            if (!h) return DDERR_NOHWND;
            if (!w32.IsWindow(h)) return DDERR_INVALIDPARAMS;
        } else if (!d->focus_hwnd) {
            return DDERR_NOFOCUSWINDOW;
        }
        prune_dead_exclusive();
        if (g_exclusive && g_exclusive != d) return DDERR_EXCLUSIVEMODEALREADYSET;
        need_dev = true;
        return DD_OK;
    }
    if (flags & DDSCL_SETFOCUSWINDOW) {
        if (flags & ~(DDSCL_SETFOCUSWINDOW | DDSCL_NOWINDOWCHANGES)) return DDERR_INVALIDPARAMS;
        if (d->coop & DDSCL_EXCLUSIVE) return DDERR_HWNDALREADYSET;
        if (h && !w32.IsWindow(h)) return DDERR_INVALIDPARAMS;
        d->focus_hwnd = h;
        if (!d->hwnd) d->hwnd = h;
        if (ver == 1) d->ddraw1_coop = true;
        return DD_OK;
    }
    if (!excl && !norm) return DDERR_INVALIDPARAMS;
    if (excl && !(flags & DDSCL_FULLSCREEN)) return DDERR_INVALIDPARAMS;
    if (excl && !h) return DDERR_INVALIDPARAMS;
    if (h && !w32.IsWindow(h)) return DDERR_INVALIDPARAMS;
    prune_dead_exclusive();
    if (excl && g_exclusive && g_exclusive != d) return DDERR_EXCLUSIVEMODEALREADYSET;
    if (ver == 1) d->ddraw1_coop = true;
    bool was_excl = d->coop & DDSCL_EXCLUSIVE;
    bool cleared_no_win_chg = was_excl && (d->coop & DDSCL_NOWINDOWCHANGES) && !(flags & DDSCL_NOWINDOWCHANGES) && h == d->hwnd;
    HWND old_hwnd = d->hwnd;
    if (was_excl && h != old_hwnd && excl) ops.add(uncover_screen(d, (flags & DDSCL_NOWINDOWCHANGES) != 0, false));
    if (was_excl && !excl) {
        ops.add(uncover_screen(d, (flags & DDSCL_NOWINDOWCHANGES) != 0, false));
        if (g_exclusive == d) g_exclusive = nullptr;
        if (!d->ddraw1_coop && !(flags & DDSCL_FULLSCREEN))
            for (Surface *s : d->surfaces) if (s->desc.caps.dwCaps & DDSCAPS_VIDEOMEMORY) s->lost = true;
    }
    if (!was_excl && excl)
        for (Surface *s : d->surfaces) if (s->desc.caps.dwCaps & DDSCAPS_VIDEOMEMORY) s->lost = true;
    d->hwnd = h;
    d->coop = flags;
    if (was_excl && !excl && !d->ddraw1_coop && d->mode_set) {
        DWORD nw = 0, nh = 0, nbpp = 32;
        if (restore_mode(d, &ops, &nw, &nh, &nbpp)) {
            HWND target = h ? h : old_hwnd;
            if (target && !(flags & DDSCL_NOWINDOWCHANGES))
                ops.add(resize_screen(d, target, true, nw, nh, nbpp, false));
            else if (target)
                ops.add(notify_display_change(target, nw, nh, nbpp));
        }
    }
    if (excl) { g_exclusive = d; ops.add(cover_screen(d, cleared_no_win_chg)); }
    return DD_OK;
}
HRESULT set_display_mode(DirectDraw *d, DWORD w, DWORD h, DWORD bpp, DWORD rate, DWORD flags)
{
    DdPin pin(d);
    WinOps ops;
    bool native = false;
    DWORD ow = 0, oh = 0, obpp = 0;
    {
        Guard g;
        if (!d->initialized) return DDERR_NOTINITIALIZED;
        if (flags & ~1u /* DDSDM_STANDARDVGAMODE */) return DDERR_INVALIDPARAMS;
        if (!w || !h || !bpp) return DDERR_INVALIDPARAMS;
        prune_dead_exclusive();
        if (g_exclusive && g_exclusive != d) return DDERR_NOEXCLUSIVEMODE;
        if (bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32) return DDERR_INVALIDMODE;
        /* any refresh rate: the mode is emulated, the output keeps its own (a 60 Hz request on a 144 Hz monitor) */
        bool known = false;
        for (const Mode &m : mode_list()) known |= m.w == w && m.h == h;
        if (!known) return DDERR_INVALIDMODE;
        native = w == native_w() && h == native_h() && bpp == 32;
        current_mode(d, &ow, &oh, &obpp);
    }
    if (!apply_mode(native ? 0 : w, native ? 0 : h, bpp)) return DDERR_INVALIDMODE;
    {
        Guard g;
        if (!d->initialized) return DDERR_NOTINITIALIZED;
        prune_dead_exclusive();
        if (g_exclusive && g_exclusive != d) return DDERR_NOEXCLUSIVEMODE;
        g_mode = { true, w, h, bpp, rate };
        d->mode_set = true;
        d->mode_suspended = false;
        d->saved_w = w; d->saved_h = h; d->saved_bpp = bpp; d->saved_rate = rate;
        if (ow != w || oh != h || obpp != bpp) {
            lose_all_surfaces();
            if (d->coop & DDSCL_EXCLUSIVE) ops.add(resize_screen(d, d->hwnd, true, w, h, bpp, true));
            else ops.add(notify_display_change(d->hwnd, w, h, bpp));
        } else if (d->coop & DDSCL_EXCLUSIVE) {
            ops.add(resize_screen(d, d->hwnd, false, w, h, bpp, true));
        }
    }
    ops.run();
    return DD_OK;
}
HRESULT DD1Iface::SetDisplayMode(DWORD w, DWORD h, DWORD bpp) { return set_display_mode(d, w, h, bpp, 0, 0); }
HRESULT DD7Iface::SetDisplayMode(DWORD w, DWORD h, DWORD bpp, DWORD rate, DWORD flags) { return set_display_mode(d, w, h, bpp, rate, flags); }
template <class B> HRESULT DDImpl<B>::WaitForVerticalBlank(DWORD flags, HANDLE ev)
{
    (void)ev;
    if (flags == DDWAITVB_BLOCKBEGINEVENT) return DDERR_UNSUPPORTED;
    if (flags != DDWAITVB_BLOCKBEGIN && flags != DDWAITVB_BLOCKEND) return DDERR_INVALIDPARAMS;
    int mon = 0;
    { Guard g; mon = dd_monitor(d); }
    tt_vblank_wait(mon, now_ns());
    if (flags == DDWAITVB_BLOCKEND) {   /* to the first visible line after the blank */
        DWORD l; bool vb = true;
        for (int i = 0; i < 1000 && vb; i++) {
            { Guard g; scan_position(d, &l, &vb); }
            if (vb) { struct timespec ts = { 0, 50000 }; nanosleep(&ts, nullptr); }
        }
    }
    return DD_OK;
}
HRESULT DD7Iface::GetAvailableVidMem(DDSCAPS2 *caps, DWORD *total, DWORD *freem)
{
    size_t csz = ver >= 4 ? sizeof(DDSCAPS2) : sizeof(DWORD);
    if (!caps || (!total && !freem) || !tt_mem_readable(caps, csz)) return DDERR_INVALIDPARAMS;
    if (total && !tt_mem_writable(total, sizeof(*total))) return DDERR_INVALIDPARAMS;
    if (freem && !tt_mem_writable(freem, sizeof(*freem))) return DDERR_INVALIDPARAMS;
    DWORD t = 256u << 20, fr = 0;
    {
        Guard g;
        size_t used = 0;
        for (Surface *s : d->surfaces) if (s->desc.caps.dwCaps & DDSCAPS_VIDEOMEMORY) used += s->st->size;
        fr = used >= t ? 0 : t - (DWORD)used;
    }
    if (total) *total = t;
    if (freem) *freem = fr;
    return DD_OK;
}
HRESULT DD7Iface::GetSurfaceFromDC(HDC dc, void **out)
{
    HRESULT bad_hr = ver == 3 ? E_POINTER : DDERR_INVALIDPARAMS;
    if (!out || !tt_mem_writable(out, sizeof(void *))) return bad_hr;
    *out = nullptr;
    Surface *found = nullptr;
    void *res = nullptr;
    int sv = (ver == 7) ? 7 : 1;
    {
        Guard g;
        for (Surface *s : d->surfaces)
            if (s->dc_out && s->st->dc && s->st->dc == dc) {
                found = s;
                if (d->ex && ver == 4) { res = static_cast<ISurf *>(&s->ex_inner_ifs[0]); sv = 1; }
                else { res = surf_iface(s, sv); }
                surf_iface_addref(s, sv);
                break;
            }
    }
    if (!found) return DDERR_NOTFOUND;
    if (!tt_poke(out, res)) {
        surf_iface_release(found, sv);
        return bad_hr;
    }
    return DD_OK;
}
HRESULT DD7Iface::RestoreAllSurfaces()
{
    Guard g;
    if (excl_fg_lost(d)) return DD_OK;
    /* each surface as its Restore; a primary of another display mode stays lost (DDERR_WRONGMODE, ignored as Windows) */
    DWORD w, h, bpp;
    current_mode(d, &w, &h, &bpp);
    for (Surface *s : d->surfaces) {
        Surface *r = s->root;
        if (r == d->primary && (w != r->desc.dwWidth || h != r->desc.dwHeight || bpp != r->desc.pf.dwRGBBitCount)) continue;
        s->lost = false;
    }
    return DD_OK;
}
HRESULT DD7Iface::TestCooperativeLevel()
{
    Guard g;
    prune_dead_exclusive();
    if (g_exclusive && g_exclusive != d && (d->coop & DDSCL_EXCLUSIVE)) return DDERR_NOEXCLUSIVEMODE;
    if (g_exclusive && g_exclusive != d) return DDERR_EXCLUSIVEMODEALREADYSET;
    if (excl_fg_lost(d)) return DDERR_NOEXCLUSIVEMODE;
    return DD_OK;
}
HRESULT DD7Iface::GetDeviceIdentifier(DDDEVICEIDENTIFIER2 *id, DWORD flags)
{
    size_t n = ver == 7 ? (offsetof(DDDEVICEIDENTIFIER2, dwWHQLLevel) + sizeof(DWORD)) : offsetof(DDDEVICEIDENTIFIER2, dwWHQLLevel);
    if (!id || (flags & ~1u /* DDGDI_GETHOSTIDENTIFIER */) || !tt_mem_writable(id, n)) return DDERR_INVALIDPARAMS;
    tt_display_adapter a;
    tt_display_adapter_info(&a);
    DDDEVICEIDENTIFIER2 o = {};
    /* the vendor's user-mode driver, as DXVK names it for D3D9 in a process of this bitness, and the adapter's name (bug: "titania.dll",
     * "Titania Display Adapter") */
    snprintf(o.szDriver, sizeof o.szDriver, "%s", a.ven == 0x10DE ? "nvd3dum.dll" : a.ven == 0x1002 ? (TT_64 ? "aticfx64.dll" : "aticfx32.dll") :
             a.ven == 0x8086 ? (TT_64 ? "igdumd64.dll" : "igdumd32.dll") : "vga.dll");
    snprintf(o.szDescription, sizeof o.szDescription, "%s", a.name[0] ? a.name : "Microsoft Basic Display Adapter");
    o.liDriverVersion[0] = (DWORD)(TT_DISPLAY_DRIVER_VERSION & 0xFFFFFFFFu);
    o.liDriverVersion[1] = (DWORD)(TT_DISPLAY_DRIVER_VERSION >> 32);
    o.dwVendorId = a.ven; o.dwDeviceId = a.dev; o.dwSubSysId = (DWORD)a.sdev << 16 | a.sven; o.dwRevision = a.rev;
    o.guidDeviceIdentifier = { 0xD7B71E3E, 0x4340, 0x11CF, { 0xA0, 0x5B, 0x5E, 0x84, (BYTE)(a.ven >> 8), (BYTE)a.ven, (BYTE)(a.dev >> 8), (BYTE)a.dev } };
    o.dwWHQLLevel = 1;
    return tt_poke_copy(id, &o, n) ? DD_OK : DDERR_INVALIDPARAMS;
}

DirectDraw *dd_new(int init_ver = 1)
{
    DirectDraw *d = new (std::nothrow) DirectDraw();
    if (!d) return nullptr;
    d->i1.d = d; d->i1.ver = 1; patch_rw_vtbl(&d->i1, 23);
    d->i2.d = d; d->i2.ver = 2; patch_rw_vtbl(&d->i2, 30);
    d->i3.d = d; d->i3.ver = 3; patch_rw_vtbl(&d->i3, 30);
    d->i4.d = d; d->i4.ver = 4; patch_rw_vtbl(&d->i4, 30);
    d->i7.d = d; d->i7.ver = 7; patch_rw_vtbl(&d->i7, 30);
    d->d3d1.d = d; d->d3d2.d = d;
    d->d3d3.d = d; d->d3d7.d = d;
    d->is_dd7 = (init_ver == 7);
    *dd_ref_ptr(d, init_ver) = 1;
    bool ok = false;
    {
        Guard g;
        if (tt::try_vec_grow(g_ddraws, g_ddraws.size() + 1)) {
            g_ddraws.push_back(d);
            ok = true;
        }
    }
    if (!ok) { delete d; return nullptr; }
    return d;
}

} // namespace

/* ------------------------------------------------------------------ exports */

HRESULT WINAPI tt_DirectDrawCreate(GUID *guid, void **out, void *outer)
{
    ddraw_drain_retired();
    if (outer) return CLASS_E_NOAGGREGATION;
    if (!out || !tt_mem_writable(out, sizeof(void *))) return DDERR_INVALIDPARAMS;
    if (!tt_poke(out, (void *)nullptr)) return DDERR_INVALIDPARAMS;
    if (guid && guid != DDCREATE_HARDWAREONLY && guid != DDCREATE_EMULATIONONLY) return DDERR_INVALIDDIRECTDRAWGUID;
    w32_load();
    DirectDraw *d = dd_new();
    if (!d) return DDERR_OUTOFMEMORY;
    d->emulation_only = (guid == DDCREATE_EMULATIONONLY);
    d->hardware_only = (guid == DDCREATE_HARDWAREONLY);
    void *iface = dd_iface(d, 1);
    if (!tt_mem_writable(out, sizeof(void *)) || !tt_poke(out, iface)) {
        dd_iface_release(d, 1);
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
HRESULT WINAPI tt_DirectDrawCreateEx(GUID *guid, void **out, const GUID *iid, void *outer)
{
    ddraw_drain_retired();
    if (outer) return CLASS_E_NOAGGREGATION;
    if (!out || !tt_mem_writable(out, sizeof(void *))) return DDERR_INVALIDPARAMS;
    if (!tt_poke(out, (void *)nullptr)) return DDERR_INVALIDPARAMS;
    GUID giid;
    if (!iid || !tt_peek_copy(&giid, iid, sizeof giid) || !(giid == IID_IDirectDraw7)) return DDERR_INVALIDPARAMS;
    if (guid && guid != DDCREATE_HARDWAREONLY && guid != DDCREATE_EMULATIONONLY) return DDERR_INVALIDDIRECTDRAWGUID;
    w32_load();
    DirectDraw *d = dd_new(7);
    if (!d) return DDERR_OUTOFMEMORY;
    d->emulation_only = (guid == DDCREATE_EMULATIONONLY);
    d->hardware_only = (guid == DDCREATE_HARDWAREONLY);
    void *iface = dd_iface(d, 7);
    if (!tt_mem_writable(out, sizeof(void *)) || !tt_poke(out, iface)) {
        dd_iface_release(d, 7);
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
HRESULT WINAPI tt_DirectDrawCreateClipper(DWORD flags, void **out, void *outer)
{
    if (outer) return CLASS_E_NOAGGREGATION;
    if (!out || !tt_mem_writable(out, sizeof(void *))) return DDERR_INVALIDPARAMS;
    if (!tt_poke(out, (void *)nullptr)) return DDERR_INVALIDPARAMS;
    if (flags) return DDERR_INVALIDPARAMS;
    w32_load();
    Clipper *c = clipper_new();
    if (!c) return DDERR_OUTOFMEMORY;
    if (!c->publish()) { delete c; return DDERR_OUTOFMEMORY; }
    void *iface = static_cast<IClip *>(c);
    if (!tt_mem_writable(out, sizeof(void *)) || !tt_poke(out, iface)) {
        c->Release();
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}
struct dd_enum_strings_a {
    char desc[sizeof("Primary Display Driver")];
    char name[sizeof("display")];
};
static dd_enum_strings_a *dd_alloc_enum_strings_a(void)
{
    dd_enum_strings_a *s = (dd_enum_strings_a *)tt_heap_alloc(sizeof *s, false);
    if (!s) return nullptr;
    memcpy(s->desc, "Primary Display Driver", sizeof s->desc);
    memcpy(s->name, "display", sizeof s->name);
    return s;
}
static void dd_free_enum_strings_a(void *p) { if (p) tt_heap_free(p); }
HRESULT WINAPI TT_NOSP tt_DirectDrawEnumerateA(ENUMDDA cb, void *ctx)
{
    if (!dd_code_ptr_ok((const void *)cb)) return DDERR_INVALIDPARAMS;
    tt::UnwindUndo undo(nullptr, dd_free_enum_strings_a);
    dd_enum_strings_a *s = dd_alloc_enum_strings_a();
    if (!s) return DDERR_OUTOFMEMORY;
    undo.held(s);
    { tt::AppCall app; cb(nullptr, s->desc, s->name, ctx); }
    undo.end();
    tt_heap_free(s);
    return DD_OK;
}
/* DirectDrawEnumerateW is not implemented on Windows: checks callback first, then returns DDERR_UNSUPPORTED. */
HRESULT WINAPI tt_DirectDrawEnumerateW(ENUMDDW cb, void *ctx)
{
    (void)ctx;
    return cb ? DDERR_UNSUPPORTED : DDERR_INVALIDPARAMS;
}
static const DWORD enum_ex_flags = DDENUM_ATTACHEDSECONDARYDEVICES | DDENUM_DETACHEDSECONDARYDEVICES | DDENUM_NONDISPLAYDEVICES;
HRESULT WINAPI TT_NOSP tt_DirectDrawEnumerateExA(ENUMDDEXA cb, void *ctx, DWORD flags)
{
    if ((flags & ~enum_ex_flags) || !dd_code_ptr_ok((const void *)cb)) return DDERR_INVALIDPARAMS;
    tt::UnwindUndo undo(nullptr, dd_free_enum_strings_a);
    dd_enum_strings_a *s = dd_alloc_enum_strings_a();
    if (!s) return DDERR_OUTOFMEMORY;
    undo.held(s);
    { tt::AppCall app; cb(nullptr, s->desc, s->name, ctx, nullptr); }
    undo.end();
    tt_heap_free(s);
    return DD_OK;
}
/* DirectDrawEnumerateExW is not implemented on Windows: returns DDERR_UNSUPPORTED without calling back. */
HRESULT WINAPI tt_DirectDrawEnumerateExW(ENUMDDEXW cb, void *ctx, DWORD flags)
{
    (void)cb; (void)ctx; (void)flags;
    return DDERR_UNSUPPORTED;
}
/* the class objects for CLSID_DirectDraw(7) (an uninitialised object: Initialize first) and the clipper */
namespace {
using tt_ddraw_com::IClassFactory_;
class DDFactory final : public IClassFactory_ {
public:
    int kind = 0;   /* 0 DirectDraw, 1 DirectDraw7, 2 clipper */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IClassFactory) { *out = this; return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI CreateInstance(void *outer, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (outer) return CLASS_E_NOAGGREGATION;
        w32_load();
        if (kind == 2) {
            Clipper *c = clipper_new();
            if (!c) return E_OUTOFMEMORY;
            c->initialized = false;
            if (!c->publish()) { delete c; return E_OUTOFMEMORY; }
            HRESULT hr = c->QueryInterface(*piid, out);
            c->Release();
            return hr;
        }
        DirectDraw *d = dd_new(kind ? 7 : 1);
        if (!d) return E_OUTOFMEMORY;
        d->initialized = false;
        tt::IUnknown *u = (tt::IUnknown *)dd_iface(d, kind ? 7 : 1);
        HRESULT hr = u->QueryInterface(*piid, out);
        u->Release();
        return hr;
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};
DDFactory g_factories[3];
}
HRESULT WINAPI tt_ddraw_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!clsid || !iid || !tt_mem_readable(clsid, sizeof(GUID)) || !tt_mem_readable(iid, sizeof(GUID))) return E_INVALIDARG;
    int k = *clsid == CLSID_DirectDraw ? 0 : *clsid == CLSID_DirectDraw7 ? 1 : *clsid == CLSID_DirectDrawClipper ? 2 : -1;
    if (k < 0) return (HRESULT)0x80040111;   /* CLASS_E_CLASSNOTAVAILABLE */
    g_factories[k].kind = k;
    return g_factories[k].QueryInterface(*iid, out);
}
HRESULT WINAPI tt_ddraw_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI __attribute__((noinline, cold)) void acquire_dd_lock_slow(void)
{
    if (__builtin_expect(!g_lock.try_lock(), 0)) {
        for (bool got = false; !got; ) {
            tt::NoStop s;
            got = g_lock.wait();
        }
    }
}
void WINAPI tt_AcquireDDThreadLock(void)
{
    uint64_t self = tt_cur_fiber_id;
    if (__builtin_expect(self != 0, 1)) {
        if (__builtin_expect(g_lock.owner.load(std::memory_order_relaxed) == self, 0)) { g_lock.depth++; return; }
        uint32_t c = 0;
        if (__builtin_expect(g_lock.state.load(std::memory_order_relaxed) == 0 &&
                             g_lock.state.compare_exchange_strong(c, 1, std::memory_order_acquire, std::memory_order_relaxed), 1)) {
            g_lock.owner.store(self, std::memory_order_relaxed);
            g_lock.depth = 1;
            return;
        }
    }
    acquire_dd_lock_slow();
}
void WINAPI tt_ReleaseDDThreadLock(void)
{
    if (__builtin_expect(g_lock.owned_by_self(), 1))
        g_lock.unlock();
}
HRESULT WINAPI tt_SetAppCompatData(DWORD, DWORD) { return DD_OK; }
/* GetSurfaceFromDC (the export): the IDirectDrawSurface (v1) a DC of ours belongs to */
HRESULT WINAPI tt_ddraw_GetSurfaceFromDC(HDC dc, void **out, HDC *hdc)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return DDERR_INVALIDPARAMS;
    *out = nullptr;
    if (!hdc || !tt_mem_writable(hdc, sizeof(HDC))) return DDERR_INVALIDPARAMS;
    *hdc = nullptr;
    if (!dc) return DDERR_NOTFOUND;
    DirectDraw *found_dd = nullptr;
    void *found_surf = nullptr;
    HDC cached_dc = nullptr;
    {
        Guard g;
        for (DirectDraw *d : g_ddraws) {
            for (Surface *s : d->surfaces) {
                if (s->dc_out && s->st->dc && s->st->dc == dc) {
                    found_dd = d;
                    found_surf = surf_iface(s, 1);
                    surf_iface_addref(s, 1);
                    cached_dc = d->device_dc;
                    if (!cached_dc) dd_internal_addref(d);
                    break;
                }
            }
            if (found_surf) break;
        }
    }
    if (!found_surf) return DDERR_NOTFOUND;
    if (!cached_dc) {
        HDC gdc = w32.GetDC ? w32.GetDC(nullptr) : dc;
        HDC extra = nullptr;
        {
            Guard g;
            if (found_dd->device_dc) {
                extra = (gdc != dc) ? gdc : nullptr;
                cached_dc = found_dd->device_dc;
            } else {
                if (gdc != dc) found_dd->device_dc = gdc;
                cached_dc = gdc;
            }
        }
        if (extra && w32.ReleaseDC) w32.ReleaseDC(nullptr, extra);
        dd_internal_release(found_dd);
    }
    *out = found_surf;
    *hdc = cached_dc;
    return DD_OK;
}
/* Called by ddrawex!IDirectDrawFactory::CreateDirectDraw (p123_com_classes.cpp) so DirectDraw
 * objects created through ddrawex answer IID_IDirectDraw3, while plain ddraw keeps E_NOINTERFACE. */
void tt_ddraw_enable_dd3(void *dd)
{
    Guard g;
    for (DirectDraw *d : g_ddraws)
        if (dd == dd_iface(d, 1) || dd == dd_iface(d, 2) || dd == dd_iface(d, 4) || dd == dd_iface(d, 7)) { d->ex = true; return; }
}

namespace {
struct DSoundHelperEntry {
    void *wndproc;
    DWORD pid;
};
std::unordered_map<HWND, DSoundHelperEntry> g_dsound_helpers;
uint32_t g_dsound_helpers_live = 0;
struct D3dImAlloc {
    size_t sz;
    uint64_t gen;
};
pthread_mutex_t g_d3dim_alloc_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<void *, D3dImAlloc> g_d3dim_allocs;
uint64_t g_d3dim_alloc_gen = 0;

DirectDraw *to_ddraw_locked(void *p)
{
    if (!p) return nullptr;
    for (DirectDraw *d : g_ddraws) {
        if (p == dd_iface(d, 1) || p == dd_iface(d, 2) || p == dd_iface(d, 3) || p == dd_iface(d, 4) || p == dd_iface(d, 7))
            return __atomic_load_n(&d->refs, __ATOMIC_ACQUIRE) > 0 ? d : nullptr;
    }
    return nullptr;
}
} // namespace

extern "C" void tt_ddraw_window_destroyed(HWND h)
{
    if (!h || !__atomic_load_n(&g_dsound_helpers_live, __ATOMIC_ACQUIRE)) return;
    Guard g;
    g_dsound_helpers.erase(h);
    __atomic_store_n(&g_dsound_helpers_live, g_dsound_helpers.empty() ? 0u : 1u, __ATOMIC_RELEASE);
}

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static void WINAPI TT_NOSP __attribute__((noinline, cold)) dd_raise_av(ULONG_PTR rw, ULONG_PTR addr)
{
    ULONG_PTR info[2] = { rw, addr };
    tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
}

static HRESULT WINAPI TT_NOSP tt_DDInternalLock(void *lpSurfLcl, void **lpBits)
{
    /* Win11 dereferences lpSurfLcl directly without a NULL check. */
    if (!lpSurfLcl) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    if (lpBits) {
        if (!dd_writable(lpBits, sizeof(void *))) return DDERR_INVALIDPARAMS;
        *lpBits = nullptr;
    }
    void *bits = nullptr;
    auto sp = to_surface(lpSurfLcl);
    if (!sp) return DDERR_INVALIDPARAMS;
    {
        Guard g;
        Surface *s = sp.get();
        if (s->lost) return DDERR_SURFACELOST;
        if (s->locked) return DDERR_SURFACEBUSY;
        s->locked = true;
        bits = s->st ? s->st->bits : nullptr;
    }
    if (lpBits) *lpBits = bits;
    return DD_OK;
}

static HRESULT WINAPI TT_NOSP tt_DDInternalUnlock(void *lpSurfLcl)
{
    if (!lpSurfLcl) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    auto sp = to_surface(lpSurfLcl);
    if (!sp) return DDERR_INVALIDPARAMS;
    Guard g;
    Surface *s = sp.get();
    if (!s->locked) return DDERR_NOTLOCKED;
    s->locked = false;
    s->uniq++;
    return DD_OK;
}

static HRESULT WINAPI tt_DSoundHelp(HWND hwnd, void *wndproc, DWORD pid)
{
    /* Win11 26100: invalid/NULL hwnd -> DDERR_NOHWND (0x88760239), NULL wndproc -> DDERR_INVALIDPARAMS. */
    w32_load();
    if (!hwnd || (w32.IsWindow && !w32.IsWindow(hwnd))) return DDERR_NOHWND;
    if (!wndproc || !dd_code_ptr_ok(wndproc)) return DDERR_INVALIDPARAMS;
    Guard g;
    auto it = g_dsound_helpers.find(hwnd);
    if (it == g_dsound_helpers.end()) {
        if (!tt::try_hash_insert_probe(g_dsound_helpers)) return DDERR_OUTOFMEMORY;
        g_dsound_helpers.emplace(hwnd, DSoundHelperEntry{ wndproc, pid });
    } else {
        it->second = { wndproc, pid };
    }
    __atomic_store_n(&g_dsound_helpers_live, 1u, __ATOMIC_RELEASE);
    return DD_OK;
}

/* ---- d3dim.dll / d3dim700.dll Direct3D Immediate-Mode exports ---- */

static HRESULT WINAPI tt_D3DMalloc(void **p_return, size_t size)
{
    /* Win11 x86 d3dim/d3dim700 return DDERR_OUTOFMEMORY (0x8007000E) for NULL out-pointer. */
    void *z = nullptr;
    if (!p_return || !tt_probe_poke_copy(p_return, &z, sizeof z)) return DDERR_OUTOFMEMORY;
    size_t alloc_sz = size ? size : 1;
    void *p = tt_heap_alloc(alloc_sz, true);
    if (!p) return DDERR_OUTOFMEMORY;
    uint64_t gen = 0;
    {
        tt::SysvScopedLock l(g_d3dim_alloc_mu);
        if (!tt::try_hash_insert_probe(g_d3dim_allocs)) {
            l.unlock();
            tt_heap_free(p);
            return DDERR_OUTOFMEMORY;
        }
        gen = ++g_d3dim_alloc_gen;
        g_d3dim_allocs.emplace(p, D3dImAlloc{ alloc_sz, gen });
    }
    if (!tt_probe_poke_copy(p_return, &p, sizeof p)) {
        bool owned = false;
        {
            tt::SysvScopedLock l(g_d3dim_alloc_mu);
            auto it = g_d3dim_allocs.find(p);
            if (it != g_d3dim_allocs.end() && it->second.gen == gen) {
                g_d3dim_allocs.erase(it);
                owned = true;
            }
        }
        if (owned) tt_heap_free(p);
        return DDERR_OUTOFMEMORY;
    }
    return DD_OK;
}

static void WINAPI tt_D3DFree(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        tt::ScopedLock l(g_d3dim_alloc_mu);
        owned = g_d3dim_allocs.erase(p) > 0;
    }
    if (owned) tt_heap_free(p);
}

static HRESULT WINAPI tt_D3DRealloc(void **p_return, size_t size)
{
    if (!p_return) return DDERR_INVALIDPARAMS;
    void *old_p = nullptr;
    NTSTATUS pst = 0;
    if (!tt_probe_peek_copy(&old_p, p_return, sizeof old_p) || !tt_probe_write_range(p_return, sizeof *p_return, &pst))
        return DDERR_INVALIDPARAMS;
    if (!old_p) return tt_D3DMalloc(p_return, size);
    if (size == 0) {
        void *z = nullptr;
        if (!tt_probe_poke_copy(p_return, &z, sizeof z)) return DDERR_INVALIDPARAMS;
        tt_D3DFree(old_p);
        return DD_OK;
    }
    void *np = nullptr;
    {
        tt::SysvScopedLock l(g_d3dim_alloc_mu);
        auto it = g_d3dim_allocs.find(old_p);
        if (it == g_d3dim_allocs.end()) return DDERR_INVALIDPARAMS;
        size_t old_sz = it->second.sz;
        np = tt_heap_realloc(old_p, size, true);
        if (!np) return DDERR_OUTOFMEMORY;
        if (size > old_sz) memset((BYTE *)np + old_sz, 0, size - old_sz);
        if (np != old_p) {
            uint64_t gen = ++g_d3dim_alloc_gen;
            auto nh = g_d3dim_allocs.extract(it);
            nh.key() = np;
            nh.mapped() = { size, gen };
            auto res = g_d3dim_allocs.insert(std::move(nh));
            if (!res.inserted) res.position->second = { size, gen };
        } else {
            it->second.sz = size;
        }
    }
    if (!tt_probe_poke_copy(p_return, &np, sizeof np)) {
        bool owned = false;
        {
            tt::SysvScopedLock l(g_d3dim_alloc_mu);
            owned = g_d3dim_allocs.erase(np) > 0;
        }
        if (owned) tt_heap_free(np);
        return DDERR_INVALIDPARAMS;
    }
    return DD_OK;
}

static HRESULT WINAPI tt_d3dim_Direct3DCreate(void *lpDD, void **lplpD3D, void *pUnkOuter)
{
    if (!lpDD) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    if (pUnkOuter) return CLASS_E_NOAGGREGATION;
    if (!lplpD3D || !tt_mem_writable(lplpD3D, sizeof(void *))) return DDERR_INVALIDPARAMS;
    *lplpD3D = nullptr;
    void *out_d3d = nullptr;
    {
        Guard g;
        DirectDraw *d = to_ddraw_locked(lpDD);
        if (!d) return DDERR_INVALIDPARAMS;
        d->d3d1.AddRef();
        out_d3d = static_cast<tt_ddraw_com::ID3D1 *>(&d->d3d1);
    }
    *lplpD3D = out_d3d;
    return DD_OK;
}

static HRESULT WINAPI tt_d3dim700_Direct3DCreate(void *lpDD, void **lplpD3D, void *pUnkOuter)
{
    if (pUnkOuter) return CLASS_E_NOAGGREGATION;
    if (!lplpD3D || !tt_mem_writable(lplpD3D, sizeof(void *))) return DDERR_INVALIDPARAMS;
    *lplpD3D = nullptr;
    void *out_d3d = nullptr;
    {
        Guard g;
        DirectDraw *d = to_ddraw_locked(lpDD);
        if (!d) return DDERR_INVALIDPARAMS;
        d->d3d7.AddRef();
        out_d3d = static_cast<tt_ddraw_com::ID3D7 *>(&d->d3d7);
    }
    *lplpD3D = out_d3d;
    return DD_OK;
}

static HRESULT WINAPI tt_Direct3DCreateDevice(const GUID *rclsid, void *lpD3D, void *lpDDS, void **lplpD3DDevice, void *pUnkOuter)
{
    (void)lpD3D;
    if (pUnkOuter) return CLASS_E_NOAGGREGATION;
    if (!rclsid || !lplpD3DDevice) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    if (!tt_mem_writable(lplpD3DDevice, sizeof(void *))) return DDERR_INVALIDPARAMS;
    *lplpD3DDevice = nullptr;
    if (!tt_mem_readable(rclsid, sizeof(GUID))) return DDERR_INVALIDPARAMS;
    GUID clsid{};
    memcpy(&clsid, rclsid, sizeof(GUID));
    if (clsid != IID_IDirect3DHALDevice && clsid != IID_IDirect3DTnLHalDevice && clsid != IID_IDirect3DRGBDevice &&
        clsid != IID_IDirect3DRefDevice && clsid != IID_IDirect3DMMXDevice)
        return DDERR_INVALIDPARAMS;
    void *out_dev = nullptr;
    auto tp = to_surface(lpDDS);
    if (!tp) return DDERR_INVALIDPARAMS;
    {
        Guard g;
        Surface *t = tp.get();
        if (!t->dd) return DDERR_INVALIDPARAMS;
        if (!(t->desc.caps.dwCaps & DDSCAPS_3DDEVICE)) return DDERR_INVALIDCAPS;
        if (t->fmt.kind != K_RGB) return DDERR_INVALIDPIXELFORMAT;
        Device7 *dev = new (std::nothrow) Device7(t->dd, t, clsid);
        if (!dev) return DDERR_OUTOFMEMORY;
        out_dev = static_cast<tt_ddraw_com::IDev7 *>(dev);
    }
    *lplpD3DDevice = out_dev;
    return DD_OK;
}

static HRESULT WINAPI tt_Direct3DCreateTexture(void *lpD3D, void *lpDDS, void **lplpD3DTexture, void *pUnkOuter)
{
    (void)lpD3D;
    if (pUnkOuter) return CLASS_E_NOAGGREGATION;
    if (!lpDDS) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    if (!lplpD3DTexture || !tt_mem_writable(lplpD3DTexture, sizeof(void *))) return DDERR_INVALIDPARAMS;
    *lplpD3DTexture = nullptr;
    void *out_tex = nullptr;
    auto sp = to_surface(lpDDS);
    if (!sp) return DDERR_INVALIDPARAMS;
    {
        Guard g;
        Surface *s = sp.get();
        s->tex1.AddRef();
        out_tex = static_cast<tt_ddraw_com::ITex1 *>(&s->tex1);
    }
    *lplpD3DTexture = out_tex;
    return DD_OK;
}

static HRESULT WINAPI tt_Direct3DGetSWRastZPixFmts(void *pDDSD, DWORD *pdwCount)
{
    if (!pdwCount) { dd_raise_av(1, 0); return DDERR_INVALIDPARAMS; }
    if (!tt_mem_writable(pdwCount, sizeof(DWORD))) return DDERR_INVALIDPARAMS;
    static const tt_ddraw_com::DDPIXELFORMAT kFmts[2] = {
        { sizeof(tt_ddraw_com::DDPIXELFORMAT), DDPF_ZBUFFER, 0, 16, 0, 0xFFFFu, 0, 0 },
        { sizeof(tt_ddraw_com::DDPIXELFORMAT), DDPF_ZBUFFER, 0, 32, 0, 0xFFFFFFFFu, 0, 0 },
    };
    if (!pDDSD) {
        *pdwCount = 2;
        return DD_OK;
    }
    DWORD want = *pdwCount;
    DWORD n = want < 2 ? want : 2;
    size_t bytes = (size_t)n * sizeof(tt_ddraw_com::DDPIXELFORMAT);
    if (bytes && !tt_mem_writable(pDDSD, bytes)) return DDERR_INVALIDPARAMS;
    if (bytes) memcpy(pDDSD, kFmts, bytes);
    *pdwCount = n;
    return DD_OK;
}

static HRESULT WINAPI tt_Direct3D_HALCleanUp(void *pHalCallbacks, DWORD dwPid)
{
    (void)dwPid;
    if (!pHalCallbacks) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    if (!tt_mem_readable(pHalCallbacks, sizeof(void *))) return DDERR_INVALIDPARAMS;
    return DD_OK;
}

static HRESULT WINAPI tt_FlushD3DDevices(void *lpDDS)
{
    if (!lpDDS) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    auto sp = to_surface(lpDDS);
    if (!sp) return DDERR_INVALIDPARAMS;
    Guard g;
    sp->uniq++;
    return DD_OK;
}

static HRESULT WINAPI tt_FlushD3DDevices2(void *lpDDS)
{
    return tt_FlushD3DDevices(lpDDS);
}

static HRESULT WINAPI tt_PaletteAssociateNotify(void *lpPal, DWORD dwPaletteHandle, DWORD dwFlags, void *lpDDS)
{
    (void)dwPaletteHandle; (void)dwFlags;
    if (!lpDDS) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    auto sp = to_surface(lpDDS);
    if (!sp) return DDERR_INVALIDPARAMS;
    auto pp = lpPal ? to_palette(lpPal) : PalPin{};
    if (lpPal && !pp) return DDERR_INVALIDPARAMS;
    Guard g;
    if (pp) pp->version = next_pal_version();
    sp->uniq++;
    return DD_OK;
}

static HRESULT WINAPI tt_PaletteUpdateNotify(void *lpPal, DWORD dwPaletteHandle, DWORD dwStart, DWORD dwCount, void *lpEntries)
{
    (void)dwPaletteHandle;
    if (!lpPal) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    if (dwStart > 256 || dwCount > 256 - dwStart) return DDERR_INVALIDPARAMS;
    tt_ddraw_com::PALETTEENTRY tmp[256];
    if (dwCount) {
        size_t bytes = (size_t)dwCount * sizeof(tt_ddraw_com::PALETTEENTRY);
        if (!lpEntries || !tt_mem_readable(lpEntries, bytes)) return DDERR_INVALIDPARAMS;
        memcpy(tmp, lpEntries, bytes);
    }
    auto pp = to_palette(lpPal);
    if (!pp) return DDERR_INVALIDPARAMS;
    Guard g;
    if (dwCount) memcpy(&pp->e[dwStart], tmp, (size_t)dwCount * sizeof(tt_ddraw_com::PALETTEENTRY));
    pp->version = next_pal_version();
    return DD_OK;
}

static HRESULT WINAPI tt_SurfaceFlipNotify(void *lpDDS)
{
    if (!lpDDS) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    auto sp = to_surface(lpDDS);
    if (!sp) return DDERR_INVALIDPARAMS;
    Guard g;
    sp->uniq++;
    for (Surface *c : sp->root->chain) c->uniq++;
    return DD_OK;
}

static HRESULT WINAPI tt_d3dim700_CreateTexture(void *lpDDS)
{
    if (!lpDDS) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    auto sp = to_surface(lpDDS);
    if (!sp) return DDERR_INVALIDPARAMS;
    Guard g;
    sp->uniq++;
    return DD_OK;
}

static HRESULT WINAPI tt_d3dim700_DestroyTexture(void *lpDDS)
{
    if (!lpDDS) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    auto sp = to_surface(lpDDS);
    if (!sp) return DDERR_INVALIDPARAMS;
    Guard g;
    sp->priority = 0;
    sp->lod = 0;
    sp->uniq++;
    return DD_OK;
}

static HRESULT WINAPI tt_D3DTextureUpdate(void *lpDDS)
{
    if (!lpDDS) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    auto sp = to_surface(lpDDS);
    if (!sp) return DDERR_INVALIDPARAMS;
    Guard g;
    sp->uniq++;
    return DD_OK;
}

static HRESULT WINAPI tt_D3DBreakVBLock(void *lpDDS)
{
    if (!lpDDS) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    auto sp = to_surface(lpDDS);
    if (!sp) return DDERR_INVALIDPARAMS;
    Guard g;
    if (sp->locked) {
        sp->locked = false;
        sp->uniq++;
    }
    return DD_OK;
}

static HRESULT WINAPI tt_d3dim700_GetLOD(void *lpDDS, DWORD *lpdwLOD)
{
    if (!lpDDS) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    if (!lpdwLOD || !tt_mem_writable(lpdwLOD, sizeof(DWORD))) return DDERR_INVALIDPARAMS;
    auto sp = to_surface(lpDDS);
    if (!sp) return DDERR_INVALIDPARAMS;
    DWORD lod = 0;
    {
        Guard g;
        lod = sp->lod;
    }
    *lpdwLOD = lod;
    return DD_OK;
}

static HRESULT WINAPI tt_d3dim700_SetLOD(void *lpDDS, DWORD dwLOD)
{
    if (!lpDDS) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    auto sp = to_surface(lpDDS);
    if (!sp) return DDERR_INVALIDPARAMS;
    Guard g;
    sp->lod = dwLOD;
    sp->uniq++;
    return DD_OK;
}

static HRESULT WINAPI tt_d3dim700_GetPriority(void *lpDDS, DWORD *lpdwPriority)
{
    if (!lpDDS) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    if (!lpdwPriority || !tt_mem_writable(lpdwPriority, sizeof(DWORD))) return DDERR_INVALIDPARAMS;
    auto sp = to_surface(lpDDS);
    if (!sp) return DDERR_INVALIDPARAMS;
    DWORD prio = 0;
    {
        Guard g;
        prio = sp->priority;
    }
    *lpdwPriority = prio;
    return DD_OK;
}

static HRESULT WINAPI tt_d3dim700_SetPriority(void *lpDDS, DWORD dwPriority)
{
    if (!lpDDS) { dd_raise_av(0, 0); return DDERR_INVALIDPARAMS; }
    auto sp = to_surface(lpDDS);
    if (!sp) return DDERR_INVALIDPARAMS;
    Guard g;
    sp->priority = dwPriority;
    sp->uniq++;
    return DD_OK;
}

TT_EXPORTS("ddraw", ddraw, TT_X(DirectDrawCreate), TT_X(DirectDrawCreateEx), TT_X(DirectDrawCreateClipper), TT_X(DirectDrawEnumerateA),
    TT_X(DirectDrawEnumerateW), TT_X(DirectDrawEnumerateExA), TT_X(DirectDrawEnumerateExW), TT_X(AcquireDDThreadLock), TT_X(ReleaseDDThreadLock),
    TT_X(SetAppCompatData), TT_X(DDInternalLock), TT_X(DDInternalUnlock), TT_X(DSoundHelp),
    { "DllGetClassObject", (void *)tt_ddraw_DllGetClassObject }, { "DllCanUnloadNow", (void *)tt_ddraw_DllCanUnloadNow },
    { "GetSurfaceFromDC", (void *)tt_ddraw_GetSurfaceFromDC })

TT_EXPORTS("d3dim", d3dim,
    TT_X(D3DFree), TT_X(D3DMalloc), TT_X(D3DRealloc),
    { "Direct3DCreate", (void *)tt_d3dim_Direct3DCreate },
    TT_X(Direct3DCreateDevice), TT_X(Direct3DCreateTexture), TT_X(Direct3DGetSWRastZPixFmts),
    TT_X(Direct3D_HALCleanUp), TT_X(FlushD3DDevices), TT_X(FlushD3DDevices2),
    TT_X(PaletteAssociateNotify), TT_X(PaletteUpdateNotify), TT_X(SurfaceFlipNotify))

TT_EXPORTS("d3dim700", d3dim700,
    { "CreateTexture", (void *)tt_d3dim700_CreateTexture },
    TT_X(D3DBreakVBLock), TT_X(D3DFree), TT_X(D3DMalloc), TT_X(D3DRealloc), TT_X(D3DTextureUpdate),
    { "DestroyTexture", (void *)tt_d3dim700_DestroyTexture },
    { "Direct3DCreate", (void *)tt_d3dim700_Direct3DCreate },
    TT_X(Direct3DCreateDevice), TT_X(Direct3D_HALCleanUp), TT_X(FlushD3DDevices),
    { "GetLOD", (void *)tt_d3dim700_GetLOD }, { "GetPriority", (void *)tt_d3dim700_GetPriority },
    TT_X(PaletteAssociateNotify), TT_X(PaletteUpdateNotify),
    { "SetLOD", (void *)tt_d3dim700_SetLOD }, { "SetPriority", (void *)tt_d3dim700_SetPriority },
    TT_X(SurfaceFlipNotify))
